package enforcer

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"time"

	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/go-spiffe/v2/spiffetls/tlsconfig"
	"github.com/spiffe/go-spiffe/v2/workloadapi"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/keepalive"
	"k8s.io/apimachinery/pkg/util/wait"

	pb "github.com/isoyuki/laminar/api/proto/v1alpha1"
)

const maxConfigMessage = 64 << 20

// Controller receives the configuration from the controller.
type Controller struct {
	Address string
	// Security returns the credentials for one connection.
	Security func() ([]grpc.DialOption, error)
	Version  string
	Store    *Store
	Metrics  *Metrics
	Log      *slog.Logger
}

// TokenSecurity authenticates with a ServiceAccount token. It reads both files
// for each connection, because Kubernetes changes them.
func TokenSecurity(caFile, tokenFile string) func() ([]grpc.DialOption, error) {
	return func() ([]grpc.DialOption, error) {
		ca, err := os.ReadFile(caFile)
		if err != nil {
			return nil, fmt.Errorf("reading the CA of the controller: %w", err)
		}
		roots := x509.NewCertPool()
		if !roots.AppendCertsFromPEM(ca) {
			return nil, fmt.Errorf("%s has no certificate", caFile)
		}
		token, err := os.ReadFile(tokenFile)
		if err != nil {
			return nil, fmt.Errorf("reading the ServiceAccount token: %w", err)
		}
		return []grpc.DialOption{
			grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13})),
			grpc.WithPerRPCCredentials(bearerToken(strings.TrimSpace(string(token)))),
		}, nil
	}
}

// SPIFFESecurity authenticates with an SVID and accepts only the given
// controller ID. The caller closes source.
func SPIFFESecurity(source *workloadapi.X509Source, controllerID string) (func() ([]grpc.DialOption, error), error) {
	id, err := spiffeid.FromString(controllerID)
	if err != nil {
		return nil, fmt.Errorf("parsing the SPIFFE ID of the controller: %w", err)
	}
	return func() ([]grpc.DialOption, error) {
		config := tlsconfig.MTLSClientConfig(source, source, tlsconfig.AuthorizeID(id))
		config.MinVersion = tls.VersionTLS13
		return []grpc.DialOption{grpc.WithTransportCredentials(credentials.NewTLS(config))}, nil
	}, nil
}

type bearerToken string

func (t bearerToken) GetRequestMetadata(context.Context, ...string) (map[string]string, error) {
	return map[string]string{"authorization": "Bearer " + string(t)}, nil
}

func (bearerToken) RequireTransportSecurity() bool { return true }

// Run keeps a stream to the controller until ctx ends. The Store keeps the last
// configuration while there is no connection.
func (c *Controller) Run(ctx context.Context) {
	newBackoff := func() wait.Backoff {
		return wait.Backoff{Duration: time.Second, Factor: 2, Jitter: 0.5, Steps: 6, Cap: 30 * time.Second}
	}
	backoff := newBackoff()
	for {
		synced, err := c.stream(ctx)
		c.Metrics.connected.Set(0)
		if ctx.Err() != nil {
			return
		}
		if synced {
			backoff = newBackoff()
		}
		delay := backoff.Step()
		c.Log.Warn("no connection to the controller", "error", err, "retry_in", delay)
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
	}
}

// stream reads the configuration until the connection fails. synced reports
// whether it received a full snapshot.
func (c *Controller) stream(ctx context.Context) (synced bool, err error) {
	security, err := c.Security()
	if err != nil {
		return false, err
	}
	conn, err := grpc.NewClient(c.Address, append(security,
		grpc.WithKeepaliveParams(keepalive.ClientParameters{Time: 30 * time.Second, Timeout: 10 * time.Second}),
		grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(maxConfigMessage)),
	)...)
	if err != nil {
		return false, fmt.Errorf("connecting to the controller: %w", err)
	}
	defer conn.Close() //nolint:errcheck // the stream already has the error that matters

	stream, err := pb.NewControlPlaneClient(conn).StreamNodeConfig(ctx)
	if err != nil {
		return false, fmt.Errorf("opening the configuration stream: %w", err)
	}
	// A failed send gives only io.EOF, and Recv then returns the status of the stream.
	_ = stream.Send(&pb.NodeReport{Report: &pb.NodeReport_Hello{Hello: &pb.Hello{Role: pb.Hello_ROLE_GATEWAY, Version: c.Version}}})

	snapshot := map[string]*pb.Resource{}
	for {
		d, err := stream.Recv()
		if err != nil {
			return synced, fmt.Errorf("reading the configuration: %w", err)
		}
		switch {
		case synced:
			err = c.Store.change(d)
		case d.Synced:
			applyDelta(snapshot, d)
			err = c.Store.replace(snapshot)
			synced, snapshot = true, nil
			c.Metrics.connected.Set(1)
			c.Log.Info("received the configuration")
		default:
			applyDelta(snapshot, d)
		}
		if err != nil {
			c.Log.Error("part of the configuration is not valid", "error", err)
		}
	}
}
