// Package configstream keeps the stream that gives the configuration of the
// controller to an agent or an enforcer.
package configstream

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"os"
	"strings"
	"time"

	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/go-spiffe/v2/spiffetls/tlsconfig"
	"github.com/spiffe/go-spiffe/v2/workloadapi"
	"golang.org/x/sync/errgroup"
	"google.golang.org/grpc"
	"google.golang.org/grpc/backoff"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/protobuf/proto"
	"k8s.io/apimachinery/pkg/util/wait"

	pb "github.com/isochore/rhodamine/api/proto/v1alpha1"
)

const (
	maxMessage = 64 << 20
	// connectTimeout is for TCP and TLS. The CNI can give the address of a controller
	// that stopped, and a new attempt then gets one that runs. The default of gRPC is
	// 20 seconds.
	connectTimeout = 5 * time.Second
)

// MaxDelta is the size at which a message is sent. One resource can be larger.
const MaxDelta = 1 << 20

// MaxAddresses is the limit for the addresses in a Hello.
const MaxAddresses = 256

// MaxSandboxes is the limit for the pods in a Sandboxes.
const MaxSandboxes = 1024

// Divide returns the messages for upserts and then for removed, at least one. The last
// message has the mark that the snapshot or the update is complete.
func Divide(upserts []*pb.Resource, removed []string) []*pb.ConfigDelta {
	const header = 8 // more than the tag and the length of an element
	out := []*pb.ConfigDelta{{}}
	size := 0
	last := func(add int) *pb.ConfigDelta {
		if size > 0 && size+add > MaxDelta {
			out, size = append(out, &pb.ConfigDelta{}), 0
		}
		size += add
		return out[len(out)-1]
	}
	for _, r := range upserts {
		d := last(proto.Size(r) + header)
		d.Upserts = append(d.Upserts, r)
	}
	for _, name := range removed {
		d := last(len(name) + header)
		d.Removed = append(d.Removed, name)
	}
	out[len(out)-1].Synced = true
	return out
}

// Options tell a client how to connect to the controller.
type Options struct {
	Address string
	// CAFile and TokenFile are read again for each connection, because Kubernetes changes them.
	CAFile, TokenFile string
	// SpiffeSocket selects SPIFFE in place of the CA and the token.
	SpiffeSocket string
	SpiffeID     string // of the controller
}

// Client keeps one stream to the controller. It never calls Configure and
// Disconnected at the same time.
type Client struct {
	Options
	Hello *pb.Hello
	// Report sends more reports until the context ends or a send fails. It runs
	// once for each stream. It can be nil.
	Report func(ctx context.Context, send func(*pb.NodeReport) error) error
	// Configure gets all resources by name, after a full snapshot and after each
	// complete update. In an incomplete update, a guard and the dictionary can have
	// different epochs. Configure can keep the map.
	Configure func(resources map[string]*pb.Resource)
	// Disconnected runs after each stream and after each failure to open one.
	Disconnected func()
	Log          *slog.Logger
}

// Run connects again after each failure until ctx ends. It returns an error only
// if it cannot use SPIFFE.
func (c *Client) Run(ctx context.Context) error {
	security := c.tokenSecurity
	if c.SpiffeSocket != "" {
		id, err := spiffeid.FromString(c.SpiffeID)
		if err != nil {
			return fmt.Errorf("parsing the SPIFFE ID of the controller: %w", err)
		}
		source, err := SVIDSource(ctx, "unix://"+c.SpiffeSocket, c.Log)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("reading the SVID: %w", err)
		}
		defer source.Close() //nolint:errcheck // the stream does not use it now
		config := tlsconfig.MTLSClientConfig(source, source, tlsconfig.AuthorizeID(id))
		config.MinVersion = tls.VersionTLS13
		security = func() ([]grpc.DialOption, error) {
			return []grpc.DialOption{grpc.WithTransportCredentials(credentials.NewTLS(config))}, nil
		}
	}
	backoff := newBackoff()
	for {
		synced, err := c.stream(ctx, security)
		c.Disconnected()
		if ctx.Err() != nil {
			return nil
		}
		if synced {
			backoff = newBackoff()
		}
		delay := backoff.Step()
		c.Log.Warn("no connection to the controller", "error", err, "retry_in", delay)
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(delay):
		}
	}
}

// SVIDSource waits until the Workload API at address gives an SVID, and then keeps the
// SVID and the bundles current. It logs each failure of the Workload API.
func SVIDSource(ctx context.Context, address string, log *slog.Logger) (*workloadapi.X509Source, error) {
	// By default, gRPC waits for up to 2 minutes, and an SVID can end in that time.
	connect := grpc.ConnectParams{Backoff: backoff.DefaultConfig, MinConnectTimeout: 20 * time.Second}
	connect.Backoff.MaxDelay = 5 * time.Second
	return workloadapi.NewX509Source(ctx, workloadapi.WithClientOptions(
		workloadapi.WithAddr(address),
		workloadapi.WithDialOptions(grpc.WithConnectParams(connect)),
		workloadapi.WithLogger(workloadLog{log}),
	))
}

// workloadLog gives the messages of the Workload API client to slog. The client tries
// again after each error.
type workloadLog struct{ *slog.Logger }

func (l workloadLog) Debugf(format string, args ...any) { l.Debug(fmt.Sprintf(format, args...)) }
func (l workloadLog) Infof(format string, args ...any)  { l.Info(fmt.Sprintf(format, args...)) }
func (l workloadLog) Warnf(format string, args ...any)  { l.Warn(fmt.Sprintf(format, args...)) }
func (l workloadLog) Errorf(format string, args ...any) {
	l.Warn("no SVID from the SPIFFE Workload API", "error", fmt.Sprintf(format, args...))
}

func newBackoff() wait.Backoff {
	return wait.Backoff{Duration: time.Second, Factor: 2, Jitter: 0.5, Steps: 6, Cap: 30 * time.Second}
}

// stream reads the configuration until the connection fails. synced reports
// whether it received a full snapshot.
func (c *Client) stream(ctx context.Context, security func() ([]grpc.DialOption, error)) (synced bool, err error) {
	options, err := security()
	if err != nil {
		return false, err
	}
	conn, err := grpc.NewClient(c.Address, append(options,
		grpc.WithKeepaliveParams(keepalive.ClientParameters{Time: 30 * time.Second, Timeout: 10 * time.Second}),
		grpc.WithConnectParams(grpc.ConnectParams{Backoff: backoff.DefaultConfig, MinConnectTimeout: connectTimeout}),
		grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(maxMessage)),
	)...)
	if err != nil {
		return false, fmt.Errorf("connecting to the controller: %w", err)
	}
	defer conn.Close() //nolint:errcheck // the stream already has the error that matters

	g, ctx := errgroup.WithContext(ctx)
	stream, err := pb.NewControlPlaneClient(conn).StreamNodeConfig(ctx)
	if err != nil {
		return false, fmt.Errorf("opening the configuration stream: %w", err)
	}
	g.Go(func() error {
		err := stream.Send(&pb.NodeReport{Report: &pb.NodeReport_Hello{Hello: c.Hello}})
		if err == nil && c.Report != nil {
			err = c.Report(ctx, stream.Send)
		}
		// io.EOF tells that the stream ended. Only Recv returns the reason.
		if err != nil && !errors.Is(err, io.EOF) {
			return fmt.Errorf("sending a report: %w", err)
		}
		return nil
	})
	g.Go(func() error {
		resources := map[string]*pb.Resource{}
		for {
			d, err := stream.Recv()
			if err != nil {
				return fmt.Errorf("reading the configuration: %w", err)
			}
			for _, r := range d.Upserts {
				resources[r.Name] = r
			}
			for _, name := range d.Removed {
				delete(resources, name)
			}
			if d.Synced {
				synced = true
				c.Configure(maps.Clone(resources))
			}
		}
	})
	err = g.Wait()
	return synced, err
}

func (c *Client) tokenSecurity() ([]grpc.DialOption, error) {
	ca, err := os.ReadFile(c.CAFile)
	if err != nil {
		return nil, fmt.Errorf("reading the CA of the controller: %w", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		return nil, fmt.Errorf("%s has no certificate", c.CAFile)
	}
	token, err := os.ReadFile(c.TokenFile)
	if err != nil {
		return nil, fmt.Errorf("reading the ServiceAccount token: %w", err)
	}
	return []grpc.DialOption{
		grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13})),
		grpc.WithPerRPCCredentials(bearerToken(strings.TrimSpace(string(token)))),
	}, nil
}

type bearerToken string

func (t bearerToken) GetRequestMetadata(context.Context, ...string) (map[string]string, error) {
	return map[string]string{"authorization": "Bearer " + string(t)}, nil
}

func (bearerToken) RequireTransportSecurity() bool { return true }
