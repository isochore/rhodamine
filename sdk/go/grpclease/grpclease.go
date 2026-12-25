// Package grpclease carries the lease of an inbound gRPC call to the outbound
// calls and HTTP requests that the application sends for it.
package grpclease

import (
	"context"

	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"

	"github.com/isochore/rhodamine/sdk/go/lease"
)

func inbound(ctx context.Context) context.Context {
	var value string
	if values := metadata.ValueFromIncomingContext(ctx, lease.Header); len(values) != 0 {
		value = values[0]
	}
	return lease.NewContext(ctx, value)
}

func outbound(ctx context.Context) context.Context {
	value := lease.FromContext(ctx)
	if value == "" {
		return ctx
	}
	md, ok := metadata.FromOutgoingContext(ctx)
	if !ok {
		md = metadata.MD{}
	}
	md.Set(lease.Header, value)
	return metadata.NewOutgoingContext(ctx, md)
}

// UnaryServerInterceptor puts the lease of each inbound call into its context.
func UnaryServerInterceptor(ctx context.Context, req any, _ *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
	return handler(inbound(ctx), req)
}

// StreamServerInterceptor puts the lease of each inbound stream into its context.
func StreamServerInterceptor(srv any, stream grpc.ServerStream, _ *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
	return handler(srv, serverStream{stream, inbound(stream.Context())})
}

type serverStream struct {
	grpc.ServerStream
	ctx context.Context
}

func (s serverStream) Context() context.Context { return s.ctx }

// UnaryClientInterceptor adds the lease of the context to each outbound call.
func UnaryClientInterceptor(ctx context.Context, method string, req, reply any, conn *grpc.ClientConn, invoke grpc.UnaryInvoker, opts ...grpc.CallOption) error {
	return invoke(outbound(ctx), method, req, reply, conn, opts...)
}

// StreamClientInterceptor adds the lease of the context to each outbound stream.
func StreamClientInterceptor(ctx context.Context, desc *grpc.StreamDesc, conn *grpc.ClientConn, method string, open grpc.Streamer, opts ...grpc.CallOption) (grpc.ClientStream, error) {
	return open(outbound(ctx), desc, conn, method, opts...)
}
