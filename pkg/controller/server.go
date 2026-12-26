package controller

import (
	"cmp"
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"slices"
	"time"

	"github.com/spiffe/go-spiffe/v2/spiffegrpc/grpccredentials"
	"github.com/spiffe/go-spiffe/v2/spiffetls/tlsconfig"
	"golang.org/x/time/rate"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/grpc/status"

	pb "github.com/isochore/rhodamine/api/proto/v1alpha1"
)

const (
	maxReportSize = 64 << 10
	// A new connection repeats the authentication, and spreads the clients over the
	// replicas.
	maxConnectionAge = time.Hour
)

// server sends the configuration to nodes and gateways.
type server struct {
	pb.UnimplementedControlPlaneServer
	listener     net.Listener
	credentials  credentials.TransportCredentials
	authenticate authenticator
	store        *store
	registry     *registry
}

// NeedLeaderElection returns false: each replica serves streams.
func (*server) NeedLeaderElection() bool { return false }

// Start serves until ctx is done.
func (s *server) Start(ctx context.Context) error {
	g := grpc.NewServer(
		grpc.Creds(s.credentials),
		grpc.ConnectionTimeout(10*time.Second),
		grpc.MaxRecvMsgSize(maxReportSize),
		grpc.MaxConcurrentStreams(4),
		grpc.KeepaliveParams(keepalive.ServerParameters{
			MaxConnectionAge: maxConnectionAge, MaxConnectionAgeGrace: 10 * time.Second,
			Time: 30 * time.Second, Timeout: 10 * time.Second,
		}),
		grpc.KeepaliveEnforcementPolicy(keepalive.EnforcementPolicy{MinTime: 10 * time.Second, PermitWithoutStream: true}),
	)
	pb.RegisterControlPlaneServer(g, s)
	stop := context.AfterFunc(ctx, g.Stop)
	defer stop()
	if err := g.Serve(s.listener); err != nil && !errors.Is(err, grpc.ErrServerStopped) {
		return fmt.Errorf("serving gRPC: %w", err)
	}
	return nil
}

func serverCredentials(opts Options, store *store) credentials.TransportCredentials {
	if s := opts.SPIFFE; s != nil {
		return grpccredentials.MTLSServerCredentials(s.SVID, s.Bundle, tlsconfig.AuthorizeMemberOf(s.TrustDomain))
	}
	host := "controller." + opts.Namespace
	leaves := &leafSource{store: store, names: []string{host, host + ".svc", host + ".svc." + opts.ClusterDomain}}
	return credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS13, GetCertificate: leaves.certificate})
}

// StreamNodeConfig sends a snapshot and then the changes to one node or gateway.
func (s *server) StreamNodeConfig(stream grpc.BidiStreamingServer[pb.NodeReport, pb.ConfigDelta]) error {
	ctx := stream.Context()
	id, err := s.authenticate(ctx)
	if err != nil {
		authenticationFailures.WithLabelValues(status.Code(err).String()).Inc()
		return err
	}
	role, name := pb.Hello_ROLE_NODE, "node"
	if id.gateway {
		role, name = pb.Hello_ROLE_GATEWAY, "gateway"
	}
	first, err := stream.Recv()
	if err != nil {
		return err
	}
	hello := first.GetHello()
	switch {
	case hello == nil:
		return status.Error(codes.InvalidArgument, "the first message must be hello")
	case hello.Role != role:
		return status.Errorf(codes.PermissionDenied, "the credentials permit the role %v, not %v", role, hello.Role)
	}
	streams.WithLabelValues(name).Inc()
	defer streams.WithLabelValues(name).Dec()

	if !id.gateway {
		session := rand.Text()
		if err := s.registry.connect(ctx, id.node, session, hello); err != nil {
			return publicError(ctx, id, err)
		}
		defer s.registry.disconnect(ctx, id.node, session)
	}

	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	// Recv returns when this handler returns, and that ends the goroutine.
	go func() { cancel(s.receive(ctx, stream, id)) }()
	return publicError(ctx, id, s.send(ctx, stream, id))
}

// publicError keeps the details of an internal error in the log.
func publicError(ctx context.Context, id identity, err error) error {
	if errors.Is(err, io.EOF) {
		return nil // the client closed the stream
	}
	if _, ok := status.FromError(err); ok || errors.Is(err, context.Canceled) {
		return err
	}
	slog.ErrorContext(ctx, "a configuration stream ended", "node", id.node, "error", err)
	return status.Error(codes.Unavailable, "the controller cannot complete the request now")
}

// receive stores the reports of a client until the stream ends.
func (s *server) receive(ctx context.Context, stream grpc.BidiStreamingServer[pb.NodeReport, pb.ConfigDelta], id identity) error {
	limit := rate.NewLimiter(rate.Every(time.Second), 10)
	for {
		report, err := stream.Recv()
		if err != nil {
			return err
		}
		if err := limit.Wait(ctx); err != nil {
			return err
		}
		keys, sandboxes := report.GetKeys(), report.GetSandboxes()
		if keys == nil && sandboxes == nil {
			continue // events and receipts are for the agent
		}
		if id.gateway {
			return status.Error(codes.PermissionDenied, "a gateway cannot report the state of a node")
		}
		if keys != nil {
			err = s.registry.publish(ctx, id.node, keys.GetKeys())
		} else {
			err = s.registry.setSandboxes(ctx, id.node, sandboxes.GetUids())
		}
		if err != nil {
			return err
		}
	}
}

// send blocks while the client is slow. It then continues with the newest state, so
// a slow client uses no more memory than a fast one.
func (s *server) send(ctx context.Context, stream grpc.BidiStreamingServer[pb.NodeReport, pb.ConfigDelta], id identity) error {
	var prev view
	for {
		st, changed := s.store.get()
		if st != nil {
			cur := st.view(id)
			messages := deltas(prev, cur)
			// The watch for nodes can be later than the watch for Secrets.
			if !id.gateway && (st.known[id.node] == nil || slices.ContainsFunc(messages, hasPrivateKey)) {
				if err := s.registry.checkNode(ctx, id.node); err != nil {
					return cmp.Or(context.Cause(ctx), err)
				}
			}
			for _, d := range messages {
				if err := stream.Send(d); err != nil {
					return err
				}
				sentResources.Add(float64(len(d.Upserts) + len(d.Removed)))
			}
			prev = cur
		}
		select {
		case <-changed:
		case <-ctx.Done():
			return context.Cause(ctx)
		}
	}
}

func hasPrivateKey(d *pb.ConfigDelta) bool {
	return slices.ContainsFunc(d.Upserts, func(r *pb.Resource) bool {
		return r.GetGeneveKey() != nil || r.GetInterceptionCa() != nil || r.GetCredential() != nil
	})
}
