package enforcer

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	pb "github.com/isoyuki/laminar/api/proto/v1alpha1"
	"github.com/isoyuki/laminar/pkg/lattice"
)

var (
	nodeKey = ed25519.NewKeyFromSeed(make([]byte, 32))
	clean   = lattice.Bottom
	// tainted has customer data (bit 0) and untrusted input.
	tainted = lattice.Label{Secrecy: 192, Compartments: 1}
)

func resources() []*pb.Resource {
	guard := func(name string, change func(*pb.SinkGuard)) *pb.SinkGuard {
		g := &pb.SinkGuard{Name: "prod/ledger/" + name, Bounds: &pb.Guard{MaxSecrecy: 64, MinIntegrity: 128}}
		if change != nil {
			change(g)
		}
		return g
	}
	redirect := func(binding string) func(*pb.SinkGuard) {
		return func(g *pb.SinkGuard) {
			g.Action, g.Binding = pb.SinkGuard_ACTION_REDIRECT_TO_DECLASSIFIER, binding
		}
	}
	now := time.Now()
	return []*pb.Resource{
		{Name: "dictionary", Kind: &pb.Resource_Dictionary{Dictionary: &pb.Dictionary{Epoch: 1, Bits: map[string]uint32{"CustomerPII": 0}}}},
		{Name: "key/node-a/live/1", Kind: &pb.Resource_PublicKey{PublicKey: &pb.PublicKey{
			Node: "node-a", Epoch: 1, Key: nodeKey.Public().(ed25519.PublicKey),
			NotBeforeUnixMs: now.Add(-time.Minute).UnixMilli(), NotAfterUnixMs: now.Add(time.Hour).UnixMilli(),
		}}},
		{Name: "binding/prod/sync", Kind: &pb.Resource_Binding{Binding: &pb.DeclassifierBinding{Namespace: "prod", Name: "sync", Endpoint: "http://validator.prod.svc:8080/"}}},
		{Name: "binding/prod/async", Kind: &pb.Resource_Binding{Binding: &pb.DeclassifierBinding{Namespace: "prod", Name: "async"}}},
		{Name: "policyset/1", Kind: &pb.Resource_PolicySet{PolicySet: &pb.PolicySet{Rules: []*pb.Rule{{SinkGuards: []*pb.SinkGuard{
			guard("all", nil),
			guard("changes", func(g *pb.SinkGuard) { g.HttpMethods = []string{"POST", "DELETE"} }),
			guard("payout", func(g *pb.SinkGuard) { g.McpTools = []string{"payout*"} }),
			guard("audit", func(g *pb.SinkGuard) { g.Audit = true }),
			guard("sync", redirect("prod/sync")),
			guard("async", redirect("prod/async")),
			guard("no-binding", redirect("prod/deleted")),
			guard("bad", func(g *pb.SinkGuard) { g.Bounds.MaxSecrecy = 256 }),
		}}}}}},
		// A different pod still has an older policy with a stricter version of this guard.
		{Name: "policyset/2", Kind: &pb.Resource_PolicySet{PolicySet: &pb.PolicySet{Rules: []*pb.Rule{{SinkGuards: []*pb.SinkGuard{
			guard("two-versions", func(g *pb.SinkGuard) { g.Bounds = lattice.Unguarded.Proto() }),
			guard("two-versions", nil),
		}}}}}},
		{Name: "ca", Kind: &pb.Resource_InterceptionCa{InterceptionCa: &pb.InterceptionCA{KeyPem: []byte("secret")}}},
	}
}

type controlPlane struct {
	pb.UnimplementedControlPlaneServer

	token  string
	deltas chan *pb.ConfigDelta // nil ends the stream
}

func (c *controlPlane) StreamNodeConfig(stream pb.ControlPlane_StreamNodeConfigServer) error {
	md, _ := metadata.FromIncomingContext(stream.Context())
	if got := md.Get("authorization"); !slices.Equal(got, []string{"Bearer " + c.token}) {
		return status.Errorf(codes.Unauthenticated, "token = %q", got)
	}
	report, err := stream.Recv()
	if err != nil {
		return err
	}
	if report.GetHello().GetRole() != pb.Hello_ROLE_GATEWAY {
		return status.Errorf(codes.InvalidArgument, "role = %v", report.GetHello().GetRole())
	}
	for {
		select {
		case <-stream.Context().Done():
			return nil
		case d := <-c.deltas:
			if d == nil {
				return status.Error(codes.Unavailable, "restart")
			}
			if err := stream.Send(d); err != nil {
				return err
			}
		}
	}
}

// certificate is a self-signed certificate for 127.0.0.1, in PEM.
type certificate struct{ cert, key []byte }

func newCertificate(t *testing.T) certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	cert, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return certificate{
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private}),
	}
}

func (c certificate) write(t *testing.T, certFile, keyFile string) {
	t.Helper()
	writeFile(t, certFile, string(c.cert))
	writeFile(t, keyFile, string(c.key))
}

// startController returns a control plane with TLS, and the options to connect to it.
func startController(t *testing.T) (*controlPlane, string, func() ([]grpc.DialOption, error)) {
	t.Helper()
	cert := newCertificate(t)
	dir := t.TempDir()
	caFile, tokenFile := filepath.Join(dir, "ca.crt"), filepath.Join(dir, "token")
	writeFile(t, caFile, string(cert.cert))
	writeFile(t, tokenFile, "sa-token\n")
	pair, err := tls.X509KeyPair(cert.cert, cert.key)
	if err != nil {
		t.Fatal(err)
	}

	c := &controlPlane{token: "sa-token", deltas: make(chan *pb.ConfigDelta)}
	server := grpc.NewServer(grpc.Creds(credentials.NewServerTLSFromCert(&pair)))
	pb.RegisterControlPlaneServer(server, c)
	return c, serve(t, server), TokenSecurity(caFile, tokenFile)
}

func serve(t *testing.T, server *grpc.Server) string {
	t.Helper()
	listener, err := new(net.ListenConfig).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go server.Serve(listener) //nolint:errcheck // Stop ends it
	t.Cleanup(server.Stop)
	return listener.Addr().String()
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// newServer returns an enforcer with the test resources and a client for it.
func newServer(t *testing.T, change func(*Server)) (*Server, authv3.AuthorizationClient) {
	t.Helper()
	s := &Server{Store: NewStore(1000), Metrics: NewMetrics(prometheus.NewRegistry()), Log: slog.New(slog.DiscardHandler)}
	snapshot := map[string]*pb.Resource{}
	applyDelta(snapshot, &pb.ConfigDelta{Upserts: resources()})
	if err := s.Store.replace(snapshot); err == nil || !strings.Contains(err.Error(), "prod/ledger/bad") {
		t.Fatalf("replace() = %v, want only an error for the guard prod/ledger/bad", err)
	}
	if change != nil {
		change(s)
	}
	server := grpc.NewServer()
	authv3.RegisterAuthorizationServer(server, s)
	conn, err := grpc.NewClient(serve(t, server), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return s, authv3.NewAuthorizationClient(conn)
}

func envelope(t *testing.T, l lattice.Label, method string, change func(*pb.FlowEnvelope)) string {
	t.Helper()
	b, binding := l.WithEpoch(1).Bytes(), lattice.HTTPBinding(method, "ledger.prod:8080", "/v1?a=b")
	e := &pb.FlowEnvelope{
		KeyEpoch: 1, Label: b[:], IssuedAtUnixMs: time.Now().UnixMilli(), Nonce: make([]byte, 16), BindingSha256: binding[:],
		SourceWorkloadId: "spiffe://cluster.local/ns/prod/sa/agent", AttestingNodeId: "node-a",
	}
	if _, err := rand.Read(e.Nonce); err != nil {
		t.Fatal(err)
	}
	if change != nil {
		change(e)
	}
	if err := lattice.Sign(nodeKey, e); err != nil {
		t.Fatal(err)
	}
	h, err := lattice.EncodeHeader(e)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func checkRequest(method, flow string, extensions map[string]string) *authv3.CheckRequest {
	headers := map[string]string{":authority": "ledger.prod:8080", "x-laminar-label-secrecy": "0", "x-laminar-other": "x", "x-other": "x"}
	if flow != "" {
		headers[lattice.FlowHeader] = flow
	}
	return &authv3.CheckRequest{Attributes: &authv3.AttributeContext{
		ContextExtensions: extensions,
		Request: &authv3.AttributeContext_Request{Http: &authv3.AttributeContext_HttpRequest{
			Method: method, Host: "ledger.prod:8080", Path: "/v1?a=b", Protocol: "HTTP/1.1", Headers: headers,
		}},
	}}
}

func sink(names ...string) map[string]string {
	for i := range names {
		names[i] = "prod/ledger/" + names[i]
	}
	return map[string]string{sinkExtension: strings.Join(names, ", ")}
}

func check(t *testing.T, client authv3.AuthorizationClient, r *authv3.CheckRequest) (int, *authv3.CheckResponse) {
	t.Helper()
	response, err := client.Check(t.Context(), r)
	if err != nil {
		t.Fatal(err)
	}
	if response.GetOkResponse() != nil {
		return http.StatusOK, response
	}
	return int(response.GetDeniedResponse().GetStatus().GetCode()), response
}

func TestCheck(t *testing.T) {
	_, client := newServer(t, nil)
	deleteName := func(e *pb.FlowEnvelope) { e.AttestingNodeId = "node-b" }
	for _, tt := range []struct {
		name       string
		label      lattice.Label
		method     string
		change     func(*pb.FlowEnvelope)
		extensions map[string]string
		want       int
	}{
		{"clean", clean, "POST", nil, sink("all"), 200},
		{"tainted", tainted, "POST", nil, sink("all"), 403},
		{"route_without_guards", tainted, "POST", nil, nil, 200},
		{"method_in_condition", tainted, "DELETE", nil, sink("changes"), 403},
		{"method_not_in_condition", tainted, "GET", nil, sink("changes"), 200},
		{"second_guard", tainted, "POST", nil, sink("audit", "all"), 403},
		{"audit", tainted, "POST", nil, sink("audit"), 200},
		{"unknown_guard", clean, "GET", nil, sink("all", "none"), 403},
		{"empty_guard", clean, "GET", nil, map[string]string{sinkExtension: ""}, 403},
		{"guard_that_is_not_valid", clean, "GET", nil, sink("bad"), 403},
		{"two_versions_of_a_guard", tainted, "GET", nil, sink("two-versions"), 403},
		{"unknown_mode", clean, "GET", nil, map[string]string{modeExtension: "Ingress"}, 403},
		{"declassifier", tainted, "POST", nil, sink("sync"), 428},
		{"declassifier_and_deny", tainted, "POST", nil, sink("sync", "all", "async"), 403},
		{"deleted_binding", tainted, "POST", nil, sink("no-binding"), 403},
		{"other_binding", clean, "GET", func(e *pb.FlowEnvelope) { e.BindingSha256[0] ^= 1 }, sink("all"), 403},
		{"other_node", clean, "GET", deleteName, sink("all"), 403},
		{"other_key_epoch", clean, "GET", func(e *pb.FlowEnvelope) { e.KeyEpoch = 2 }, sink("all"), 403},
		{"old", clean, "GET", func(e *pb.FlowEnvelope) { e.IssuedAtUnixMs -= 6000 }, sink("all"), 403},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, response := check(t, client, checkRequest(tt.method, envelope(t, tt.label, tt.method, tt.change), tt.extensions))
			if got != tt.want {
				t.Errorf("Check() = %d %q, want %d", got, response.GetDeniedResponse().GetBody(), tt.want)
			}
		})
	}
}

func TestCheckRejectsReplay(t *testing.T) {
	s, client := newServer(t, nil)
	r := checkRequest("GET", envelope(t, clean, "GET", nil), sink("all"))
	if got, _ := check(t, client, r); got != 200 {
		t.Fatalf("first Check() = %d, want 200", got)
	}
	if got, _ := check(t, client, r); got != 403 {
		t.Errorf("second Check() = %d, want 403", got)
	}
	if got := testutil.ToFloat64(s.Metrics.rejections.WithLabelValues("replay")); got != 1 {
		t.Errorf("rejections = %v, want 1", got)
	}
}

func TestCheckReportsAudit(t *testing.T) {
	s, client := newServer(t, nil)
	check(t, client, checkRequest("GET", envelope(t, tainted, "GET", nil), sink("audit")))
	if got := testutil.ToFloat64(s.Metrics.violations.WithLabelValues("prod/ledger/audit", "audit")); got != 1 {
		t.Errorf("violations = %v, want 1", got)
	}
}

func TestCheckWithoutEnvelope(t *testing.T) {
	_, client := newServer(t, func(s *Server) { s.External = lattice.Label{Secrecy: 0, Integrity: 100} })
	garbage := envelope(t, clean, "GET", func(e *pb.FlowEnvelope) { e.KeyEpoch = 9 })
	mode := func(value string, extensions map[string]string) map[string]string {
		extensions[modeExtension] = value
		return extensions
	}
	for _, tt := range []struct {
		name string
		r    *authv3.CheckRequest
		want int
	}{
		{"default_denies", checkRequest("GET", "", map[string]string{}), 403},
		{"internal_denies", checkRequest("GET", "", mode("internal", map[string]string{})), 403},
		{"optional_uses_the_external_label", checkRequest("GET", "", mode("optional", sink("all"))), 403},
		{"optional_without_guard", checkRequest("GET", "", mode("optional", map[string]string{})), 200},
		{"optional_verifies_an_envelope", checkRequest("GET", garbage, mode("optional", map[string]string{})), 403},
		{"optional_uses_the_label_of_an_envelope", checkRequest("GET", envelope(t, clean, "GET", nil), mode("optional", sink("all"))), 200},
		{"ingress_ignores_a_good_envelope", checkRequest("GET", envelope(t, clean, "GET", nil), mode("ingress", sink("all"))), 403},
		{"ingress_ignores_a_bad_envelope", checkRequest("GET", garbage, mode("ingress", map[string]string{})), 200},
	} {
		if got, _ := check(t, client, tt.r); got != tt.want {
			t.Errorf("%s: Check() = %d, want %d", tt.name, got, tt.want)
		}
	}
	raw := checkRequest("GET", garbage, mode("optional", map[string]string{}))
	h := raw.Attributes.Request.Http
	h.HeaderMap = &corev3.HeaderMap{}
	for k, v := range h.Headers {
		h.HeaderMap.Headers = append(h.HeaderMap.Headers, &corev3.HeaderValue{Key: k, RawValue: []byte(v)})
	}
	h.Headers = nil
	if got, _ := check(t, client, raw); got != 403 {
		t.Errorf("Check() with a bad envelope in raw headers = %d, want 403", got)
	}
}

func TestCheckMCPTools(t *testing.T) {
	_, client := newServer(t, nil)
	call := func(tool string) string {
		return fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":%q}}`, tool)
	}
	type http = authv3.AttributeContext_HttpRequest
	for _, tt := range []struct {
		name, method string
		change       func(*http)
		want         int
	}{
		{"guarded_tool", "POST", func(h *http) { h.Body = call("payout_now") }, 403},
		{"other_tool", "POST", func(h *http) { h.Body = call("list") }, 200},
		{"raw_body", "POST", func(h *http) { h.RawBody = []byte(call("payout")) }, 403},
		{"get_without_body", "GET", func(*http) {}, 200},
		{"get_without_body_http2", "GET", func(h *http) { h.Protocol = "HTTP/2" }, 200},
		{"get_with_a_body_that_envoy_did_not_send", "GET", func(h *http) { h.Headers["content-length"] = "10" }, 403},
		{"get_with_a_body_that_envoy_received", "GET", func(h *http) { h.Protocol, h.Size = "HTTP/2", 10 }, 403},
		{"post_without_body", "POST", func(h *http) { h.Headers["content-length"] = "0" }, 200},
		{"post_with_a_body_that_envoy_did_not_send", "POST", func(h *http) { h.Headers["content-length"] = "10" }, 403},
		{"post_that_does_not_announce_a_body", "POST", func(*http) {}, 403},
		{"post_http2", "POST", func(h *http) { h.Protocol = "HTTP/2" }, 403},
		{"truncated_body", "POST", func(h *http) {
			h.Body = `{"jsonrpc":"2.0","method":"tools/list"}`
			h.Headers[partialBodyHeader] = "true"
		}, 403},
		{"not_json", "POST", func(h *http) { h.Body = "a=b" }, 403},
	} {
		r := checkRequest(tt.method, envelope(t, tainted, tt.method, nil), sink("payout"))
		tt.change(r.Attributes.Request.Http)
		if got, _ := check(t, client, r); got != tt.want {
			t.Errorf("%s: Check() = %d, want %d", tt.name, got, tt.want)
		}
	}
}

func TestCheckHeaders(t *testing.T) {
	values := func(options []*corev3.HeaderValueOption) map[string]string {
		m := map[string]string{}
		for _, o := range options {
			m[o.Header.Key] = o.Header.Value
		}
		return m
	}
	_, client := newServer(t, nil)
	_, response := check(t, client, checkRequest("GET", envelope(t, tainted, "GET", nil), nil))
	ok := response.GetOkResponse()
	slices.Sort(ok.HeadersToRemove)
	if want := []string{"x-laminar-flow-bin", "x-laminar-label-secrecy", "x-laminar-lease", "x-laminar-other"}; !slices.Equal(ok.HeadersToRemove, want) || len(ok.Headers) != 0 {
		t.Errorf("remove %q and set %v, want to remove %q", ok.HeadersToRemove, ok.Headers, want)
	}

	_, client = newServer(t, func(s *Server) { s.ForwardLabel = true })
	declassified := lattice.Declassify(tainted, lattice.Transform{MinSecrecy: 255})
	_, response = check(t, client, checkRequest("GET", envelope(t, declassified, "GET", nil), nil))
	ok = response.GetOkResponse()
	want := map[string]string{
		"x-laminar-label-secrecy": "192", "x-laminar-label-integrity": "0", "x-laminar-label-compartments": "CustomerPII",
		"x-laminar-label-workload": "spiffe://cluster.local/ns/prod/sa/agent", "x-laminar-label-declassified": "true",
	}
	if got := values(ok.Headers); !maps.Equal(got, want) || slices.Contains(ok.HeadersToRemove, "x-laminar-label-secrecy") {
		t.Errorf("set %v and remove %q, want to set %v", got, ok.HeadersToRemove, want)
	}

	for name, want := range map[string]string{
		"sync":  "http://validator.prod.svc:8080/",
		"async": "/apis/laminar.yukiku.me/v1alpha1/namespaces/prod/declassifierbindings/async",
	} {
		_, response := check(t, client, checkRequest("GET", envelope(t, tainted, "GET", nil), sink(name)))
		if got := values(response.GetDeniedResponse().GetHeaders())[declassifierHeader]; got != want {
			t.Errorf("%s: %s = %q, want %q", name, declassifierHeader, got, want)
		}
	}
}

// TestPolicyExamples has the examples of RFC section 6.
func TestPolicyExamples(t *testing.T) {
	const egress = "external-internet-egress"
	trusted := lattice.Label{Secrecy: 64, Integrity: 128}
	for _, language := range []string{"cedar", "rego"} {
		_, client := newServer(t, func(s *Server) {
			var err error
			if s.Policies, err = NewPolicyDir(t.Context(), "testdata/"+language); err != nil {
				t.Fatal(err)
			}
		})
		for _, tt := range []struct {
			name   string
			label  lattice.Label
			method string
			route  string
			want   int
		}{
			{"trusted_change", trusted, "POST", "ledger", 200},
			{"untrusted_change", lattice.Label{Integrity: 127}, "POST", "ledger", 403},
			{"untrusted_read", lattice.Label{Integrity: 0}, "GET", "ledger", 200},
			{"egress", trusted, "GET", egress, 200},
			{"secret_egress", lattice.Label{Secrecy: 65, Integrity: 255}, "GET", egress, 403},
			{"compartment_egress", lattice.Label{Integrity: 255, Compartments: 1}, "GET", egress, 403},
			{"secret_to_other_route", lattice.Label{Secrecy: 192, Integrity: 255, Compartments: 1}, "GET", "ledger", 200},
			{"no_route_name", trusted, "GET", "", 403},
		} {
			got, response := check(t, client, checkRequest(tt.method, envelope(t, tt.label, tt.method, nil), map[string]string{routeExtension: tt.route}))
			if got != tt.want {
				t.Errorf("%s %s: Check() = %d %q, want %d", language, tt.name, got, response.GetDeniedResponse().GetBody(), tt.want)
			}
		}
	}
}

func TestLogHasNoTextFromTheRequest(t *testing.T) {
	var log strings.Builder
	dir := t.TempDir()
	s, client := newServer(t, func(s *Server) { s.Log = slog.New(slog.NewJSONHandler(&log, nil)) })
	for file, policy := range map[string]string{
		"p.cedar": `permit (principal, action, resource) when { action.missing };`,
		"p.rego":  "package laminar\nallow if to_number(input.action) == 1",
	} {
		writeFile(t, filepath.Join(dir, file), policy)
		var err error
		if s.Policies, err = NewPolicyDir(t.Context(), dir); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(filepath.Join(dir, file)); err != nil {
			t.Fatal(err)
		}
		r := checkRequest("SECRET", "", map[string]string{routeExtension: "ledger", modeExtension: "optional"})
		r.Attributes.Request.Http.Path = "/SECRET"
		r.Attributes.Request.Http.Host = "SECRET.example"
		if got, _ := check(t, client, r); got != 403 {
			t.Errorf("%s: Check() = %d, want 403", file, got)
		}
		r.Attributes.Request.Http.Headers[lattice.FlowHeader] = "SECRET"
		check(t, client, r)
	}
	if got := log.String(); strings.Count(got, "denied a request") != 4 || !strings.Contains(got, `"route":"ledger"`) || strings.Contains(got, "SECRET") {
		t.Errorf("the log has text from the request, or it has no entry:\n%s", got)
	}
}

func TestServerTLS(t *testing.T) {
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	if _, err := ServerTLS(certFile, keyFile); err == nil {
		t.Error("ServerTLS() without files = nil error")
	}
	first, second := newCertificate(t), newCertificate(t)
	first.write(t, certFile, keyFile)
	config, err := ServerTLS(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	address := serve(t, grpc.NewServer(grpc.Creds(credentials.NewTLS(config))))
	connect := func(c certificate) error {
		roots := x509.NewCertPool()
		roots.AppendCertsFromPEM(c.cert)
		conn, err := (&tls.Dialer{Config: &tls.Config{RootCAs: roots, NextProtos: []string{"h2"}}}).DialContext(t.Context(), "tcp", address)
		if err != nil {
			return err
		}
		return conn.Close()
	}
	if err := connect(first); err != nil {
		t.Errorf("connection with the first certificate: %v", err)
	}
	second.write(t, certFile, keyFile)
	if err := connect(second); err != nil {
		t.Errorf("connection after the certificate changed: %v", err)
	}
	if err := connect(first); err == nil {
		t.Error("the server still has the old certificate")
	}
}

func TestPolicyDir(t *testing.T) {
	dir := t.TempDir()
	if _, err := NewPolicyDir(t.Context(), dir); err == nil {
		t.Error("NewPolicyDir() of an empty directory = nil error")
	}
	file := filepath.Join(dir, "p.cedar")
	permits := func(d *PolicyDir) bool {
		return d.permits(t.Context(), policyInput{method: "GET", route: "r", compartments: []string{"a"}}) == nil
	}
	writeFile(t, file, `permit (principal, action, resource);`)
	d, err := NewPolicyDir(t.Context(), dir)
	if err != nil || !permits(d) {
		t.Fatalf("NewPolicyDir() = %v, or the policy does not permit", err)
	}

	writeFile(t, file, `permit (principal`)
	if err := d.reload(t.Context()); err == nil || !permits(d) {
		t.Errorf("reload() of a bad policy = %v, want an error and the old policy", err)
	}
	writeFile(t, file, `permit (principal, action, resource); forbid (principal, action, resource) when { context.missing };`)
	if err := d.reload(t.Context()); err != nil || permits(d) {
		t.Errorf("reload() = %v, or a forbid policy that fails has no effect", err)
	}
	writeFile(t, file, `permit (principal, action, resource);`)
	writeFile(t, filepath.Join(dir, "p.rego"), "package laminar\nallow if input.context.laminar.compartments[_] == \"b\"")
	if err := d.reload(t.Context()); err != nil || permits(d) {
		t.Errorf("reload() = %v, or Cedar permits without Rego", err)
	}
}

func TestControllerKeepsTheConfiguration(t *testing.T) {
	controller, address, security := startController(t)
	store := NewStore(10)
	s := &Server{Store: store, Metrics: NewMetrics(prometheus.NewRegistry()), Log: slog.New(slog.DiscardHandler)}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		(&Controller{Address: address, Security: security, Store: store, Metrics: s.Metrics, Log: s.Log}).Run(ctx)
	}()
	defer func() { cancel(); <-done }()

	status := func(guard string) int {
		response, err := s.Check(t.Context(), checkRequest("GET", envelope(t, clean, "GET", nil), sink(guard)))
		if err != nil {
			t.Fatal(err)
		}
		if response.GetOkResponse() != nil {
			return 200
		}
		return int(response.GetDeniedResponse().GetStatus().GetCode())
	}
	eventually := func(what, guard string, want int) {
		t.Helper()
		deadline := time.Now().Add(10 * time.Second)
		for status(guard) != want {
			if time.Now().After(deadline) {
				t.Fatalf("%s: the status of guard %q is %d, want %d", what, guard, status(guard), want)
			}
			time.Sleep(time.Millisecond)
		}
	}
	if got := status("all"); got != 503 {
		t.Errorf("status before the snapshot = %d, want 503", got)
	}

	all := resources()
	controller.deltas <- &pb.ConfigDelta{Upserts: all[:3]}
	controller.deltas <- &pb.ConfigDelta{Upserts: all[3:], Synced: true}
	eventually("snapshot", "all", 200)

	added := &pb.Resource{Name: "policyset/3", Kind: &pb.Resource_PolicySet{PolicySet: &pb.PolicySet{Rules: []*pb.Rule{{
		SinkGuards: []*pb.SinkGuard{{Name: "prod/ledger/new"}},
	}}}}}
	controller.deltas <- &pb.ConfigDelta{Upserts: []*pb.Resource{added}, Removed: []string{"policyset/2"}, Synced: true}
	eventually("new guard", "new", 200)
	eventually("removed guard", "two-versions", 403)

	controller.deltas <- nil
	for testutil.ToFloat64(s.Metrics.connected) != 0 {
		time.Sleep(time.Millisecond)
	}
	if got := status("new"); got != 200 {
		t.Errorf("status without a connection = %d, want 200", got)
	}
	controller.deltas <- &pb.ConfigDelta{Upserts: all, Synced: true}
	eventually("guard that the second snapshot does not have", "new", 403)
	eventually("guard that the second snapshot has", "two-versions", 200)
}

func TestReplaceRemovesKeys(t *testing.T) {
	s, _ := newServer(t, nil)
	r := checkRequest("GET", envelope(t, clean, "GET", nil), nil)
	if err := s.Store.replace(nil); err != nil {
		t.Fatal(err)
	}
	response, err := s.Check(t.Context(), r)
	if err != nil || !strings.Contains(response.GetStatus().GetMessage(), string(lattice.ErrUnknownKey)) {
		t.Errorf("Check() with a deleted key = %v, %v, want the reason %s", response, err, lattice.ErrUnknownKey)
	}
}

func TestBundle(t *testing.T) {
	s, _ := newServer(t, nil)
	tokenFile := filepath.Join(t.TempDir(), "token")
	writeFile(t, tokenFile, "secret\n")
	server := httptest.NewServer(BundleHandler(s.Store, tokenFile, s.Log))
	defer server.Close()
	get := func(token, etag string) (*http.Response, []byte) {
		t.Helper()
		r, err := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL+"/v1/bundle", http.NoBody)
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Authorization", token)
		r.Header.Set("If-None-Match", etag)
		response, err := server.Client().Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close() //nolint:errcheck // a read error is reported below
		body, err := io.ReadAll(response.Body)
		if err != nil {
			t.Fatal(err)
		}
		return response, body
	}
	response, body := get("Bearer secret", "")
	var bundle pb.ConfigDelta
	if err := proto.Unmarshal(body, &bundle); err != nil || response.StatusCode != http.StatusOK || !bundle.Synced {
		t.Fatalf("GET /v1/bundle = %d, %v, %v, want a synced ConfigDelta", response.StatusCode, &bundle, err)
	}
	if len(bundle.Upserts) != len(resources())-1 || strings.Contains(string(body), "secret") {
		t.Errorf("the bundle has %d resources, or it has the interception CA", len(bundle.Upserts))
	}
	if second, _ := get("Bearer secret", response.Header.Get("ETag")); second.StatusCode != http.StatusNotModified {
		t.Errorf("GET /v1/bundle with the ETag = %d, want 304", second.StatusCode)
	}
	for _, token := range []string{"", "Bearer ", "Bearer secret2", "secret"} {
		if response, _ := get(token, ""); response.StatusCode != http.StatusUnauthorized {
			t.Errorf("GET /v1/bundle with authorization %q = %d, want 401", token, response.StatusCode)
		}
	}
	writeFile(t, tokenFile, "\n")
	if response, _ := get("Bearer ", ""); response.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("GET /v1/bundle with an empty token file = %d, want 503", response.StatusCode)
	}
}
