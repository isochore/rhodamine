package controller

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"net"
	"net/url"
	"testing"
	"time"

	"github.com/spiffe/go-spiffe/v2/bundle/x509bundle"
	"github.com/spiffe/go-spiffe/v2/spiffegrpc/grpccredentials"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/go-spiffe/v2/spiffetls/tlsconfig"
	"github.com/spiffe/go-spiffe/v2/svid/x509svid"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pb "github.com/isochore/rhodamine/api/proto/v1alpha1"
)

func newSVID(t *testing.T, ca authority, id string) *x509svid.SVID {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	uri, err := url.Parse(id)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := sign(&x509.Certificate{
		URIs: []*url.URL{uri}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}, ca.certificate, key, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	return &x509svid.SVID{ID: spiffeid.RequireFromString(id), Certificates: []*x509.Certificate{leaf.certificate}, PrivateKey: leaf.key}
}

func TestSPIFFE(t *testing.T) {
	createNode(t, "spiffe-1")
	ca, err := newAuthority("spire", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	other, err := newAuthority("other", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	domain := spiffeid.RequireTrustDomainFromString("example.org")
	bundle := x509bundle.FromX509Authorities(domain, []*x509.Certificate{ca.certificate})
	opts := testOptions(nil)
	opts.SPIFFE = &SPIFFE{SVID: newSVID(t, ca, "spiffe://example.org/rhodamine/controller"), Bundle: bundle, TrustDomain: domain}
	if opts.Listener, err = (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	st := newStore()
	st.publish(states()(peers(1, "a")))
	srv := &server{
		listener: opts.Listener, credentials: serverCredentials(opts, st), authenticate: spiffeAuthenticator, store: st,
		registry: &registry{client: cluster.client, live: cluster.client, opts: opts},
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error)
	go func() { done <- srv.Start(ctx) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	})

	tests := []struct {
		name string
		svid *x509svid.SVID
		role pb.Hello_Role
		want codes.Code
	}{
		{"node", newSVID(t, ca, "spiffe://example.org/rhodamine/node/spiffe-1"), pb.Hello_ROLE_NODE, codes.OK},
		{"gateway", newSVID(t, ca, "spiffe://example.org/rhodamine/gateway"), pb.Hello_ROLE_GATEWAY, codes.OK},
		{"node_as_gateway", newSVID(t, ca, "spiffe://example.org/rhodamine/node/spiffe-1"), pb.Hello_ROLE_GATEWAY, codes.PermissionDenied},
		{"node_absent", newSVID(t, ca, "spiffe://example.org/rhodamine/node/absent"), pb.Hello_ROLE_NODE, codes.PermissionDenied},
		{"node_with_path", newSVID(t, ca, "spiffe://example.org/rhodamine/node/spiffe-1/x"), pb.Hello_ROLE_NODE, codes.PermissionDenied},
		{"workload", newSVID(t, ca, "spiffe://example.org/ns/default/sa/app"), pb.Hello_ROLE_NODE, codes.PermissionDenied},
		{"other_ca", newSVID(t, other, "spiffe://example.org/rhodamine/node/spiffe-1"), pb.Hello_ROLE_NODE, codes.Unavailable},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			conn, err := grpc.NewClient(opts.Listener.Addr().String(), grpc.WithTransportCredentials(
				grpccredentials.MTLSClientCredentials(tt.svid, bundle, tlsconfig.AuthorizeMemberOf(domain))))
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = conn.Close() }()
			streamCtx, cancel := context.WithTimeout(t.Context(), timeout)
			defer cancel()
			stream, err := pb.NewControlPlaneClient(conn).StreamNodeConfig(streamCtx)
			if err == nil {
				if err = stream.Send(hello(tt.role)); err == nil {
					_, err = stream.Recv()
				}
			}
			if got := status.Code(err); got != tt.want {
				t.Errorf("status = %v, want %v", err, tt.want)
			}
		})
	}
}
