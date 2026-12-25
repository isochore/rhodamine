package grpclease_test

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/metadata"

	"github.com/isochore/rhodamine/sdk/go/grpclease"
	"github.com/isochore/rhodamine/sdk/go/lease"
)

// service runs one function for unary calls and for streams. The answer is an
// error, because a health response has no text.
type service struct {
	healthpb.UnimplementedHealthServer
	answer func(ctx context.Context) error
}

func (s service) Check(ctx context.Context, _ *healthpb.HealthCheckRequest) (*healthpb.HealthCheckResponse, error) {
	return nil, s.answer(ctx)
}

func (s service) Watch(_ *healthpb.HealthCheckRequest, stream healthpb.Health_WatchServer) error {
	return s.answer(stream.Context())
}

func serve(t *testing.T, s service, opts ...grpc.ServerOption) string {
	t.Helper()
	listener, err := new(net.ListenConfig).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := grpc.NewServer(opts...)
	healthpb.RegisterHealthServer(server, s)
	done := make(chan error, 1)
	go func() { done <- server.Serve(listener) }()
	t.Cleanup(func() {
		server.Stop()
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	return listener.Addr().String()
}

func dial(t *testing.T, address string, opts ...grpc.DialOption) healthpb.HealthClient {
	t.Helper()
	conn, err := grpc.NewClient(address, append(opts, grpc.WithTransportCredentials(insecure.NewCredentials()))...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return healthpb.NewHealthClient(conn)
}

func unary(ctx context.Context, client healthpb.HealthClient) error {
	_, err := client.Check(ctx, &healthpb.HealthCheckRequest{})
	return err
}

func stream(ctx context.Context, client healthpb.HealthClient) error {
	watch, err := client.Watch(ctx, &healthpb.HealthCheckRequest{})
	if err != nil {
		return err
	}
	_, err = watch.Recv()
	return err
}

func TestConcurrentCallsKeepTheirLeases(t *testing.T) {
	for name, call := range map[string]func(context.Context, healthpb.HealthClient) error{"unary": unary, "stream": stream} {
		t.Run(name, func(t *testing.T) {
			upstream := dial(t, serve(t, service{answer: func(ctx context.Context) error {
				return fmt.Errorf("leases %q", metadata.ValueFromIncomingContext(ctx, lease.Header))
			}}), grpc.WithChainUnaryInterceptor(grpclease.UnaryClientInterceptor), grpc.WithChainStreamInterceptor(grpclease.StreamClientInterceptor))

			const calls = 64
			var together sync.WaitGroup
			together.Add(calls)
			server := dial(t, serve(t, service{answer: func(ctx context.Context) error {
				together.Done()
				together.Wait()
				// The interceptor must replace this value and not add a second one.
				if lease.FromContext(ctx) != "" {
					ctx = metadata.AppendToOutgoingContext(ctx, lease.Header, "old")
				}
				return call(ctx, upstream)
			}}, grpc.ChainUnaryInterceptor(grpclease.UnaryServerInterceptor), grpc.ChainStreamInterceptor(grpclease.StreamServerInterceptor)))

			var wg sync.WaitGroup
			for i := range calls {
				wg.Go(func() {
					ctx, want := t.Context(), "leases []"
					if i != 0 {
						value := fmt.Sprintf("%032x", i)
						ctx, want = metadata.AppendToOutgoingContext(ctx, lease.Header, value), fmt.Sprintf("leases [%q]", value)
					}
					if err := call(ctx, server); err == nil || !strings.HasSuffix(err.Error(), want) {
						t.Errorf("call %d: %v, want %s", i, err, want)
					}
				})
			}
			wg.Wait()
		})
	}
}
