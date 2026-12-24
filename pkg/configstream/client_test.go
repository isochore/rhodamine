package configstream

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/spiffe/go-spiffe/v2/bundle/x509bundle"
	"github.com/spiffe/go-spiffe/v2/proto/spiffe/workload"
	"github.com/spiffe/go-spiffe/v2/spiffegrpc/grpccredentials"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/go-spiffe/v2/spiffetls/tlsconfig"
	"github.com/spiffe/go-spiffe/v2/svid/x509svid"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/testing/protocmp"

	pb "github.com/isoyuki/laminar/api/proto/v1alpha1"
)

// controller records what each stream sends, sends its deltas, and ends the
// stream with an error.
type controller struct {
	pb.UnimplementedControlPlaneServer

	reports int // to read before the deltas
	deltas  []*pb.ConfigDelta
	end     error
	streams chan []string
}

func (c *controller) StreamNodeConfig(stream pb.ControlPlane_StreamNodeConfigServer) error {
	md, _ := metadata.FromIncomingContext(stream.Context())
	got := md.Get("authorization")
	for range c.reports {
		r, err := stream.Recv()
		if err != nil {
			return err
		}
		got = append(got, fmt.Sprintf("%T", r.Report))
	}
	c.streams <- got
	for _, d := range c.deltas {
		if err := stream.Send(d); err != nil {
			return err
		}
	}
	return c.end
}

func issue(t *testing.T, template, parent *x509.Certificate, signer *ecdsa.PrivateKey) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template.SerialNumber = big.NewInt(1)
	template.NotBefore, template.NotAfter = time.Now().Add(-time.Minute), time.Now().Add(time.Hour)
	template.BasicConstraintsValid = true
	template.KeyUsage |= x509.KeyUsageDigitalSignature
	if parent == nil {
		parent, signer = template, key
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent, key.Public(), signer)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
}

func newAuthority(t *testing.T) tls.Certificate {
	return issue(t, &x509.Certificate{IsCA: true, KeyUsage: x509.KeyUsageCertSign, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}}, nil, nil)
}

func serve(t *testing.T, server *grpc.Server, network, address string) string {
	t.Helper()
	listener, err := new(net.ListenConfig).Listen(t.Context(), network, address)
	if err != nil {
		t.Fatal(err)
	}
	go server.Serve(listener) //nolint:errcheck // Stop ends it
	t.Cleanup(server.Stop)
	return listener.Addr().String()
}

// start returns a client of c that adds its calls to events.
func start(t *testing.T, c *controller, creds credentials.TransportCredentials) (client *Client, events chan string) {
	t.Helper()
	c.streams = make(chan []string, 8)
	server := grpc.NewServer(grpc.Creds(creds))
	pb.RegisterControlPlaneServer(server, c)
	events = make(chan string, 8)
	return &Client{
		Options: Options{Address: serve(t, server, "tcp", "127.0.0.1:0")},
		Hello:   &pb.Hello{},
		Configure: func(resources map[string]*pb.Resource) {
			events <- fmt.Sprint(slices.Sorted(maps.Keys(resources)))
			clear(resources) // The receiver owns the map.
		},
		Disconnected: func() { events <- "disconnected" },
		Log:          slog.New(slog.DiscardHandler),
	}, events
}

func writeFile(t *testing.T, path string, content []byte) {
	t.Helper()
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
}

// useToken gives a token to the client and makes it trust ca.
func useToken(t *testing.T, client *Client, ca tls.Certificate) {
	t.Helper()
	dir := t.TempDir()
	client.CAFile, client.TokenFile = filepath.Join(dir, "ca.crt"), filepath.Join(dir, "token")
	writeFile(t, client.CAFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Certificate[0]}))
	writeFile(t, client.TokenFile, []byte("first\n"))
}

func upsert(names ...string) (resources []*pb.Resource) {
	for _, name := range names {
		resources = append(resources, &pb.Resource{Name: name})
	}
	return resources
}

func sendKeys(ctx context.Context, send func(*pb.NodeReport) error) error {
	if err := send(&pb.NodeReport{Report: &pb.NodeReport_Keys{Keys: &pb.PublicKeys{}}}); err != nil {
		return err
	}
	<-ctx.Done()
	return nil
}

func TestRunConnectsAgain(t *testing.T) {
	t.Parallel()
	ca := newAuthority(t)
	server := &controller{
		reports: 2,
		deltas: []*pb.ConfigDelta{
			{Upserts: upsert("a", "b")},
			{Upserts: upsert("c"), Removed: []string{"a"}, Synced: true},
			{Upserts: upsert("d"), Removed: []string{"b"}, Synced: true},
		},
		end: status.Error(codes.Unavailable, "restart"),
	}
	client, events := start(t, server, credentials.NewServerTLSFromCert(&ca))
	useToken(t, client, ca)
	client.Report = sendKeys
	disconnected := client.Disconnected
	client.Disconnected = func() {
		writeFile(t, client.TokenFile, []byte("second"))
		disconnected()
	}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- client.Run(ctx) }()
	for _, token := range []string{"Bearer first", "Bearer second"} {
		want := []string{token, "*laminarv1alpha1.NodeReport_Hello", "*laminarv1alpha1.NodeReport_Keys"}
		if diff := cmp.Diff(want, <-server.streams); diff != "" {
			t.Errorf("the controller got other data (-want +got):\n%s", diff)
		}
		for _, want := range []string{"[b c]", "[c d]", "disconnected"} {
			if got := <-events; got != want {
				t.Errorf("event = %s, want %s", got, want)
			}
		}
	}
	cancel()
	if err := <-done; err != nil {
		t.Errorf("Run() = %v, want nil after cancellation", err)
	}
}

func TestConnectTimeout(t *testing.T) {
	t.Parallel()
	client, events := start(t, &controller{}, credentials.NewServerTLSFromCert(new(newAuthority(t))))
	useToken(t, client, newAuthority(t))
	silent, err := new(net.ListenConfig).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close() //nolint:errcheck // the test ends
	client.Address = silent.Addr().String()
	go client.Run(t.Context()) //nolint:errcheck // The context ends it.
	select {
	case <-events:
	case <-time.After(2 * connectTimeout):
		t.Errorf("the client waits more than %s for an address that does not answer", 2*connectTimeout)
	}
}

func TestDivide(t *testing.T) {
	large := func(name string) *pb.Resource {
		return &pb.Resource{Name: name + strings.Repeat("x", MaxDelta/2)}
	}
	upserts := []*pb.Resource{large("a"), large("b"), {Name: "c"}}
	removed := []string{"d", large("e").Name}
	for _, tt := range []struct {
		name     string
		snapshot bool
		want     []*pb.ConfigDelta
	}{
		{"snapshot", true, []*pb.ConfigDelta{{Upserts: upserts[:1]}, {Upserts: upserts[1:], Removed: removed[:1]}, {Removed: removed[1:], Synced: true}}},
		{"update", false, []*pb.ConfigDelta{{Upserts: upserts[:1], Synced: true}, {Upserts: upserts[1:], Removed: removed[:1], Synced: true}, {Removed: removed[1:], Synced: true}}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if diff := cmp.Diff(tt.want, Divide(upserts, removed, tt.snapshot), protocmp.Transform()); diff != "" {
				t.Errorf("messages (-want +got):\n%s", diff[:min(len(diff), 1000)])
			}
		})
	}
	if got := Divide(nil, nil, true); len(got) != 1 || !got[0].Synced {
		t.Errorf("messages of an empty snapshot = %v, want one with synced = true", got)
	}
}

func TestStreamResult(t *testing.T) {
	t.Parallel()
	ca := newAuthority(t)
	tests := []struct {
		name    string
		deltas  []*pb.ConfigDelta
		prepare func(*testing.T, *Client)
		synced  bool
		code    codes.Code
		text    string
		streams int
	}{
		{"after_snapshot", []*pb.ConfigDelta{{Synced: true}}, nil, true, codes.PermissionDenied, "not a node", 1},
		{"in_snapshot", []*pb.ConfigDelta{{}}, nil, false, codes.PermissionDenied, "not a node", 1},
		// The client must not send its token to this server.
		{"wrong_ca", nil, func(t *testing.T, c *Client) { useToken(t, c, newAuthority(t)) }, false, codes.Unavailable, "x509: ", 0},
		{"no_ca", nil, func(t *testing.T, c *Client) { writeFile(t, c.CAFile, []byte("text")) }, false, codes.Unknown, "has no certificate", 0},
		{"no_token", nil, func(_ *testing.T, c *Client) { c.TokenFile += "x" }, false, codes.Unknown, "reading the ServiceAccount token", 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			server := &controller{deltas: tt.deltas, end: status.Error(codes.PermissionDenied, "not a node")}
			client, _ := start(t, server, credentials.NewServerTLSFromCert(&ca))
			useToken(t, client, ca)
			if tt.prepare != nil {
				tt.prepare(t, client)
			}
			// The send fails, and the error must still have the reason of the server.
			client.Report = func(_ context.Context, send func(*pb.NodeReport) error) error {
				for {
					if err := send(&pb.NodeReport{}); err != nil {
						return err
					}
				}
			}
			synced, err := client.stream(t.Context(), client.tokenSecurity)
			if synced != tt.synced || status.Code(err) != tt.code || !strings.Contains(err.Error(), tt.text) {
				t.Errorf("stream() = %v, %v, want %v and %v with %q", synced, err, tt.synced, tt.code, tt.text)
			}
			if got := len(server.streams); got != tt.streams {
				t.Errorf("the controller got %d streams, want %d", got, tt.streams)
			}
		})
	}
}

// workloadAPI gives one SVID to each client.
type workloadAPI struct {
	workload.UnimplementedSpiffeWorkloadAPIServer

	response *workload.X509SVIDResponse
}

func (w workloadAPI) FetchX509SVID(_ *workload.X509SVIDRequest, stream workload.SpiffeWorkloadAPI_FetchX509SVIDServer) error {
	if err := stream.Send(w.response); err != nil {
		return err
	}
	<-stream.Context().Done()
	return nil
}

// controllerID is the SPIFFE ID in the SVID of serveWorkloadAPI.
const controllerID = "spiffe://example.org/controller"

// serveWorkloadAPI returns the socket of a Workload API and the credentials of a
// controller with the same SVID.
func serveWorkloadAPI(t *testing.T) (socket string, creds credentials.TransportCredentials) {
	t.Helper()
	domain := spiffeid.RequireTrustDomainFromString("example.org")
	ca := newAuthority(t)
	leaf := issue(t, &x509.Certificate{
		URIs:        []*url.URL{{Scheme: "spiffe", Host: "example.org", Path: "/controller"}},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}, ca.Leaf, ca.PrivateKey.(*ecdsa.PrivateKey))
	key, err := x509.MarshalPKCS8PrivateKey(leaf.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	svid, err := x509svid.ParseRaw(leaf.Certificate[0], key)
	if err != nil {
		t.Fatal(err)
	}
	api := grpc.NewServer()
	workload.RegisterSpiffeWorkloadAPIServer(api, workloadAPI{response: &workload.X509SVIDResponse{Svids: []*workload.X509SVID{{
		SpiffeId: controllerID, X509Svid: leaf.Certificate[0], X509SvidKey: key, Bundle: ca.Certificate[0],
	}}}})
	return serve(t, api, "unix", filepath.Join(t.TempDir(), "s")),
		grpccredentials.MTLSServerCredentials(svid, x509bundle.FromX509Authorities(domain, []*x509.Certificate{ca.Leaf}), tlsconfig.AuthorizeMemberOf(domain))
}

func TestSVIDSourceTriesAgain(t *testing.T) {
	t.Parallel()
	socket := filepath.Join(t.TempDir(), "s")
	listener, err := new(net.ListenConfig).Listen(t.Context(), "unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close() //nolint:errcheck // the test does not use it now
	var attempts atomic.Int64
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			attempts.Add(1)
			conn.Close() //nolint:errcheck // the client gets a failure in each case
		}
	}()
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), time.Hour)
		defer cancel()
		var log bytes.Buffer
		if _, err := SVIDSource(ctx, "unix://"+socket, slog.New(slog.NewTextHandler(&log, nil))); !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("SVIDSource() = %v, want %v", err, context.DeadlineExceeded)
		}
		// The default backoff of gRPC makes about 40 attempts.
		if got := attempts.Load(); got < 500 {
			t.Errorf("%d attempts in one hour, want 500 or more", got)
		}
		if got := log.String(); !strings.Contains(got, "level=WARN") || !strings.Contains(got, "error reading server preface") {
			t.Errorf("log = %q, want a warning with the reason", got)
		}
	})
}

func TestSPIFFE(t *testing.T) {
	t.Parallel()
	socket, creds := serveWorkloadAPI(t)

	for name, want := range map[string]string{controllerID: "[a]", "spiffe://example.org/other": "disconnected"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			client, events := start(t, &controller{deltas: []*pb.ConfigDelta{{Upserts: upsert("a"), Synced: true}}}, creds)
			client.SpiffeSocket, client.SpiffeID = socket, name
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- client.Run(ctx) }()
			if got := <-events; got != want {
				t.Errorf("event = %s, want %s", got, want)
			}
			cancel()
			if err := <-done; err != nil {
				t.Errorf("Run() = %v, want nil after cancellation", err)
			}
		})
	}

	client := Client{Options: Options{SpiffeSocket: socket, SpiffeID: "controller"}}
	if err := client.Run(t.Context()); err == nil {
		t.Error("Run() with a bad SPIFFE ID = nil, want an error")
	}
}
