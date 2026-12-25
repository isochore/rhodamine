package enforcer

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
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
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/protobuf/proto"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	pb "github.com/isochore/rhodamine/api/proto/v1alpha1"
	"github.com/isochore/rhodamine/api/v1alpha1"
	"github.com/isochore/rhodamine/pkg/configstream"
	"github.com/isochore/rhodamine/pkg/lattice"
	"github.com/isochore/rhodamine/pkg/policy"
)

var (
	nodeKey = ed25519.NewKeyFromSeed(make([]byte, 32))
	clean   = lattice.Bottom
	// tainted has customer data (bit 0) and untrusted input.
	tainted = lattice.Label{Secrecy: 192, Compartments: 1}
	gateway = netip.MustParseAddrPort("10.96.0.10:8080")
)

// prefixes give the address of the gateway to the first rule of a policy set.
func prefixes() []*pb.Prefix {
	return []*pb.Prefix{{Address: destination(gateway)[:16], Length: 128, Port: uint32(gateway.Port()), Protocol: 6, Rule: 1}}
}

func destination(to netip.AddrPort) []byte {
	addr := to.Addr().As16()
	return binary.BigEndian.AppendUint16(addr[:], to.Port())
}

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
		{Name: "policyset/1", Kind: &pb.Resource_PolicySet{PolicySet: &pb.PolicySet{Prefixes: prefixes(), Rules: []*pb.Rule{{SinkGuards: []*pb.SinkGuard{
			guard("all", nil),
			guard("changes", func(g *pb.SinkGuard) { g.HttpMethods = []string{"POST", "DELETE"} }),
			guard("payout", func(g *pb.SinkGuard) { g.McpTools = []string{"payout*"} }),
			guard("field", func(g *pb.SinkGuard) { g.JsonFields = []*pb.JsonField{{Name: "mcp_servers"}} }),
			guard("audit", func(g *pb.SinkGuard) { g.Audit = true }),
			guard("sync", redirect("prod/sync")),
			guard("async", redirect("prod/async")),
			guard("no-binding", redirect("prod/deleted")),
			guard("bad", func(g *pb.SinkGuard) { g.Bounds.MaxSecrecy = 256 }),
			guard("credential", func(g *pb.SinkGuard) {
				redirect("prod/sync")(g)
				g.CredentialNames = []string{"ledger.prod"}
			}),
			guard("credential-audit", func(g *pb.SinkGuard) { g.Audit, g.CredentialNames = true, []string{"ledger.prod"} }),
		}}}}}},
		{Name: "policyset/2", Kind: &pb.Resource_PolicySet{PolicySet: &pb.PolicySet{Prefixes: prefixes(), Rules: []*pb.Rule{{SinkGuards: []*pb.SinkGuard{
			guard("deleted", nil),
		}}}}}},
		{Name: "ca", Kind: &pb.Resource_InterceptionCa{InterceptionCa: &pb.InterceptionCA{KeyPem: []byte("secret")}}},
	}
}

func byName(resources []*pb.Resource) map[string]*pb.Resource {
	m := map[string]*pb.Resource{}
	for _, r := range resources {
		m[r.Name] = r
	}
	return m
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
	if err := s.Store.replace(byName(resources())); err == nil || !strings.Contains(err.Error(), "prod/ledger/bad") {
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
		Destination: destination(gateway),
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
	headers := map[string]string{":authority": "ledger.prod:8080", "x-rhodamine-label-secrecy": "0", "x_rhodamine_label_workload": "x", "x-rhodamine-other": "x", "x-other": "x"}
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
		{"route_without_guards", clean, "GET", nil, nil, 403},
		{"method_in_condition", tainted, "DELETE", nil, sink("changes"), 403},
		{"method_not_in_condition", tainted, "GET", nil, sink("changes"), 200},
		{"second_guard", tainted, "POST", nil, sink("audit", "all"), 403},
		{"audit", tainted, "POST", nil, sink("audit"), 200},
		{"unknown_guard", clean, "GET", nil, sink("all", "none"), 403},
		{"empty_guard", clean, "GET", nil, map[string]string{sinkExtension: ""}, 403},
		{"guard_that_is_not_valid", clean, "GET", nil, sink("bad"), 403},
		{"guard_with_a_credential", clean, "GET", nil, sink("sync", "credential"), 403},
		{"credential_in_audit_mode", clean, "GET", nil, sink("credential-audit"), 200},
		{"unknown_mode", clean, "GET", nil, map[string]string{modeExtension: "Ingress"}, 403},
		{"declassifier", tainted, "POST", nil, sink("sync"), 428},
		{"declassifier_and_deny", tainted, "POST", nil, sink("sync", "all", "async"), 403},
		// The Envoy filter does not have the body when it decides about the other guard.
		{"declassifier_and_tool", tainted, "POST", nil, sink("payout", "sync"), 428},
		{"deny_and_tool", tainted, "POST", nil, sink("payout", "changes"), 403},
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

// Some frameworks take the method from these headers.
func TestCheckMethodOverride(t *testing.T) {
	_, guards := newServer(t, nil)
	clients := map[string]authv3.AuthorizationClient{}
	for _, language := range []string{"cedar", "rego"} {
		_, clients[language] = newServer(t, func(s *Server) {
			var err error
			if s.Policies, err = NewPolicyDir(t.Context(), "testdata/"+language); err != nil {
				t.Fatal(err)
			}
		})
	}
	for _, tt := range []struct {
		name, header, value     string
		wantGuard, wantPolicies int
	}{
		{"change", "x-http-method-override", "DELETE", 403, 403},
		{"change_in_lower_case", "x-method-override", "delete", 403, 403},
		{"change_in_a_list", "x-http-method", "GET, DELETE", 403, 403},
		{"read", "x-http-method", "HEAD", 200, 200},
		{"not_known", "x-http-method", "HEAD!", 403, 403},
		{"too_many_for_the_policies", "x-http-method", strings.Repeat("GET,", maxMethods), 200, 403},
	} {
		send := func(client authv3.AuthorizationClient, guard string) int {
			extensions := sink(guard)
			extensions[routeExtension] = "ledger"
			r := checkRequest("GET", envelope(t, tainted, "GET", nil), extensions)
			r.Attributes.Request.Http.Headers[tt.header] = tt.value
			got, _ := check(t, client, r)
			return got
		}
		if got := send(guards, "changes"); got != tt.wantGuard {
			t.Errorf("%s: Check() with a guard = %d, want %d", tt.name, got, tt.wantGuard)
		}
		for language, client := range clients {
			if got := send(client, "audit"); got != tt.wantPolicies {
				t.Errorf("%s: Check() with %s = %d, want %d", tt.name, language, got, tt.wantPolicies)
			}
		}
	}
}

// A server can use the envelope of each request that it receives. The proxy signs the
// authority that the application selects, so only the destination shows the server.
func TestCheckRejectsAnEnvelopeForADifferentServer(t *testing.T) {
	block := func(blocks ...v1alpha1.CIDR) v1alpha1.Destination { return v1alpha1.Destination{CIDRBlocks: blocks} }
	compile := func(name string, target v1alpha1.Destination) *pb.Resource {
		t.Helper()
		set, err := policy.Compile(policy.Input{
			Policies: []*v1alpha1.FlowLatticePolicy{{
				ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "ledger"},
				Spec:       v1alpha1.FlowLatticePolicySpec{SinkGuards: []v1alpha1.SinkGuard{{Name: v1alpha1.ItemName(name), Target: target}}},
			}},
			Services: map[types.NamespacedName]policy.Service{{Namespace: "prod", Name: "gateway"}: {
				Groups: [][]netip.Prefix{{netip.PrefixFrom(gateway.Addr(), 32)}, {netip.MustParsePrefix("10.0.1.7/32")}},
				Ports:  []policy.ServicePort{{Number: 8080, Protocol: 6}, {Number: 10080, Protocol: 6, Group: 1}},
			}},
		})
		if err != nil {
			t.Fatal(err)
		}
		return &pb.Resource{Name: "policyset/" + name, Kind: &pb.Resource_PolicySet{PolicySet: set}}
	}
	except := block("10.0.0.0/8")
	except.ExcludeCIDRs = []v1alpha1.CIDR{"10.96.0.0/12"}
	port := block("0.0.0.0/0")
	port.Ports = []int32{443}
	all := append(resources(),
		compile("service", v1alpha1.Destination{KubernetesService: &v1alpha1.ServiceReference{Name: "gateway"}}),
		compile("except", except), compile("port", port), compile("ipv4", block("0.0.0.0/0")), compile("ipv6", block("fd00::/8")),
		compile("name", v1alpha1.Destination{DNSPatterns: []v1alpha1.DNSPattern{"gateway.prod.svc"}}))
	s, client := newServer(t, nil)
	if err := s.Store.replace(byName(all)); err == nil || strings.Contains(err.Error(), "service") {
		t.Fatalf("replace() = %v, want only an error for the guard prod/ledger/bad", err)
	}
	for _, tt := range []struct {
		name, authority, destination string
		guards                       []string
		want                         int
	}{
		{"service", "ledger.prod:8080", "10.96.0.10:8080", []string{"service"}, 200},
		{"endpoint", "ledger.prod:8080", "10.0.1.7:10080", []string{"service"}, 200},
		{"other_server_with_its_authority", "other.dev:8080", "10.96.0.11:8080", []string{"service"}, 403},
		{"other_server_with_the_authority_of_the_gateway", "ledger.prod:8080", "10.96.0.11:8080", []string{"service"}, 403},
		{"other_port", "ledger.prod:8080", "10.96.0.10:8081", []string{"service"}, 403},
		{"port_of_the_service_at_the_endpoint", "ledger.prod:8080", "10.0.1.7:8080", []string{"service"}, 403},
		{"no_destination", "ledger.prod:8080", "", []string{"service"}, 403},
		{"no_guard", "ledger.prod:8080", "10.96.0.10:8080", nil, 403},
		{"guard_with_a_dns_name", "ledger.prod:8080", "10.96.0.10:8080", []string{"name"}, 403},
		{"second_guard", "ledger.prod:8080", "10.96.0.10:8080", []string{"name", "service"}, 200},
		{"block", "ledger.prod:8080", "10.1.2.3:8080", []string{"except"}, 200},
		{"excluded_block", "ledger.prod:8080", "10.96.0.10:8080", []string{"except"}, 403},
		{"block_with_a_port", "ledger.prod:8080", "10.96.0.10:443", []string{"port"}, 200},
		{"block_with_a_different_port", "ledger.prod:8080", "10.96.0.10:8080", []string{"port"}, 403},
		{"ipv6", "ledger.prod:8080", "[fd00::1]:8080", []string{"ipv6"}, 200},
		{"ipv6_and_an_ipv4_block", "ledger.prod:8080", "[fd00::1]:8080", []string{"ipv4"}, 403},
	} {
		for _, mode := range []string{"internal", "optional"} {
			extensions := map[string]string{}
			if tt.guards != nil {
				extensions = sink(slices.Clone(tt.guards)...)
			}
			extensions[modeExtension] = mode
			r := checkRequest("GET", envelope(t, clean, "GET", func(e *pb.FlowEnvelope) {
				binding := lattice.HTTPBinding("GET", tt.authority, "/v1?a=b")
				e.BindingSha256, e.Destination = binding[:], nil
				if tt.destination != "" {
					e.Destination = destination(netip.MustParseAddrPort(tt.destination))
				}
			}), extensions)
			r.Attributes.Request.Http.Host = tt.authority
			got, response := check(t, client, r)
			body := response.GetDeniedResponse().GetBody()
			if got != tt.want || strings.HasPrefix(body, "envelope rejected: destination") != (got == 403) {
				t.Errorf("%s in the mode %s: Check() = %d %q, want %d", tt.name, mode, got, body, tt.want)
			}
		}
	}
	if got := testutil.ToFloat64(s.Metrics.rejections.WithLabelValues("destination")); got != 20 {
		t.Errorf("rejections = %v, want 20", got)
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
		{"get_that_a_server_can_use_as_post", "GET", func(h *http) { h.Headers["x-http-method-override"] = "POST" }, 403},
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
		{"other_tool_with_a_different_charset", "POST", func(h *http) {
			h.Body = call("list")
			h.Headers["content-type"] = "application/json; charset=utf-7"
		}, 403},
	} {
		r := checkRequest(tt.method, envelope(t, tainted, tt.method, nil), sink("payout"))
		tt.change(r.Attributes.Request.Http)
		if got, _ := check(t, client, r); got != tt.want {
			t.Errorf("%s: Check() = %d, want %d", tt.name, got, tt.want)
		}
	}
}

func TestCheckJSONFields(t *testing.T) {
	_, client := newServer(t, nil)
	for _, tt := range []struct {
		name, method, contentType, body, partial string
		want                                     int
	}{
		{"field", "POST", "application/json", `{"mcp_servers":[]}`, "false", 403},
		{"other_field", "POST", "application/json", `{"model":"a"}`, "false", 200},
		{"truncated_body", "POST", "application/json", `{"model":"a"}`, "true", 403},
		{"other_type", "POST", "text/plain", `{"model":"a"}`, "false", 403},
		{"body_that_envoy_did_not_send", "POST", "application/json", "", "false", 403},
		{"get_without_body", "GET", "", "", "false", 200},
	} {
		r := checkRequest(tt.method, envelope(t, tainted, tt.method, nil), sink("field"))
		h := r.Attributes.Request.Http
		h.Body, h.Headers["content-type"], h.Headers[partialBodyHeader] = tt.body, tt.contentType, tt.partial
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
	_, response := check(t, client, checkRequest("GET", envelope(t, tainted, "GET", nil), sink("changes")))
	ok := response.GetOkResponse()
	slices.Sort(ok.HeadersToRemove)
	if want := []string{"x-rhodamine-flow-bin", "x-rhodamine-label-secrecy", "x-rhodamine-lease", "x-rhodamine-other", "x_rhodamine_label_workload"}; !slices.Equal(ok.HeadersToRemove, want) || len(ok.Headers) != 0 {
		t.Errorf("remove %q and set %v, want to remove %q", ok.HeadersToRemove, ok.Headers, want)
	}

	_, client = newServer(t, func(s *Server) { s.ForwardLabel = true })
	declassified := lattice.Declassify(tainted, lattice.Transform{MinSecrecy: 255})
	_, response = check(t, client, checkRequest("GET", envelope(t, declassified, "GET", nil), sink("changes")))
	ok = response.GetOkResponse()
	want := map[string]string{
		"x-rhodamine-label-secrecy": "192", "x-rhodamine-label-integrity": "0", "x-rhodamine-label-compartments": "CustomerPII",
		"x-rhodamine-label-workload": "spiffe://cluster.local/ns/prod/sa/agent", "x-rhodamine-label-declassified": "true",
	}
	if got := values(ok.Headers); !maps.Equal(got, want) || slices.Contains(ok.HeadersToRemove, "x-rhodamine-label-secrecy") {
		t.Errorf("set %v and remove %q, want to set %v", got, ok.HeadersToRemove, want)
	}

	for name, want := range map[string]string{
		"sync":  "http://validator.prod.svc:8080/",
		"async": "/apis/rhodamine.isochore.github.io/v1alpha1/namespaces/prod/declassifierbindings/async",
	} {
		_, response := check(t, client, checkRequest("GET", envelope(t, tainted, "GET", nil), sink(name)))
		if got := values(response.GetDeniedResponse().GetHeaders())[declassifierHeader]; got != want {
			t.Errorf("%s: %s = %q, want %q", name, declassifierHeader, got, want)
		}
	}
}

// TestPolicyExamples has the examples of the gateway guide.
func TestPolicyExamples(t *testing.T) {
	guide, err := os.ReadFile("../../docs/guides/gateways.md")
	if err != nil {
		t.Fatal(err)
	}
	const egress = "external-internet-egress"
	trusted := lattice.Label{Secrecy: 64, Integrity: 128}
	for _, language := range []string{"cedar", "rego"} {
		example, err := os.ReadFile("testdata/" + language + "/gateway." + language)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Contains(guide, example) {
			t.Errorf("docs/guides/gateways.md has a different %s example", language)
		}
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
			// The guard has the address of the gateway, and only the policy denies.
			extensions := sink("audit")
			extensions[routeExtension] = tt.route
			got, response := check(t, client, checkRequest(tt.method, envelope(t, tt.label, tt.method, nil), extensions))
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
		"p.rego":  "package rhodamine\nallow if to_number(input.action) == 1",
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
		return d.permits(t.Context(), policyInput{methods: []string{"GET"}, route: "r", compartments: []string{"a"}}) == nil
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
	writeFile(t, filepath.Join(dir, "p.rego"), "package rhodamine\nallow if input.context.rhodamine.compartments[_] == \"b\"")
	if err := d.reload(t.Context()); err != nil || permits(d) {
		t.Errorf("reload() = %v, or Cedar permits without Rego", err)
	}
}

func TestControllerClient(t *testing.T) {
	s := &Server{Store: NewStore(10), Metrics: NewMetrics(prometheus.NewRegistry()), Log: slog.New(slog.DiscardHandler)}
	client := ControllerClient(configstream.Options{}, "test", s.Store, s.Metrics, s.Log)
	expect := func(step string, connected float64, want map[string]int) {
		t.Helper()
		if got := testutil.ToFloat64(s.Metrics.connected); got != connected {
			t.Errorf("%s: rhodamine_enforcer_controller_connected = %v, want %v", step, got, connected)
		}
		for guard, code := range want {
			response, err := s.Check(t.Context(), checkRequest("GET", envelope(t, clean, "GET", nil), sink(guard)))
			if err != nil {
				t.Fatal(err)
			}
			got := 200
			if response.GetOkResponse() == nil {
				got = int(response.GetDeniedResponse().GetStatus().GetCode())
			}
			if got != code {
				t.Errorf("%s: the status of guard %q is %d, want %d", step, guard, got, code)
			}
		}
	}
	if client.Hello.Role != pb.Hello_ROLE_GATEWAY {
		t.Errorf("role = %v, want ROLE_GATEWAY", client.Hello.Role)
	}
	expect("no configuration", 0, map[string]int{"all": 503})

	client.Configure(byName(resources()))
	expect("snapshot", 1, map[string]int{"all": 200, "deleted": 200, "new": 403})

	changed := byName(resources())
	delete(changed, "policyset/2")
	changed["policyset/3"] = &pb.Resource{Name: "policyset/3", Kind: &pb.Resource_PolicySet{PolicySet: &pb.PolicySet{Prefixes: prefixes(), Rules: []*pb.Rule{{
		SinkGuards: []*pb.SinkGuard{{Name: "prod/ledger/new"}},
	}}}}}
	client.Configure(changed)
	expect("change", 1, map[string]int{"all": 200, "deleted": 403, "new": 200})

	client.Disconnected()
	expect("no connection", 0, map[string]int{"all": 200, "new": 200})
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
