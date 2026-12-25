//go:build envoy

// Package envoy tests the enforcer and the Envoy filter in a real Envoy. Use
// run.sh to start it.
package envoy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"maps"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"

	pb "github.com/isochore/rhodamine/api/proto/v1alpha1"
	"github.com/isochore/rhodamine/pkg/lattice"
)

const (
	defaultImage = "envoyproxy/envoy:distroless-v1.40.2"
	authority    = "ledger.prod:8080"
	path         = "/v1/payouts?a=b"
)

var (
	nodeKey = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, 32))
	clean   = lattice.Bottom
	tainted = lattice.Label{Secrecy: 192, Compartments: 1}
	// destination is 10.96.0.10:8080, the address of the gateway in the guards.
	destination = []byte("\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xff\xff\x0a\x60\x00\x0a\x1f\x90")
)

func snapshot() *pb.ConfigDelta {
	bounds := lattice.Guard{MaxSecrecy: 64, MinIntegrity: 128}.Proto()
	prefixes := []*pb.Prefix{{Address: destination[:16], Length: 128, Port: 8080, Protocol: 6, Rule: 1}}
	return &pb.ConfigDelta{Synced: true, Upserts: []*pb.Resource{
		{Name: "dictionary", Kind: &pb.Resource_Dictionary{Dictionary: &pb.Dictionary{Epoch: 1, Bits: map[string]uint32{"CustomerPII": 0}}}},
		{Name: "key/node-a/live/1", Kind: &pb.Resource_PublicKey{PublicKey: &pb.PublicKey{
			Node: "node-a", Epoch: 1, Key: nodeKey.Public().(ed25519.PublicKey), NotAfterUnixMs: time.Now().Add(time.Hour).UnixMilli(),
		}}},
		{Name: "binding/prod/async", Kind: &pb.Resource_Binding{Binding: &pb.DeclassifierBinding{Namespace: "prod", Name: "async"}}},
		{Name: "policyset/1", Kind: &pb.Resource_PolicySet{PolicySet: &pb.PolicySet{Prefixes: prefixes, Rules: []*pb.Rule{{SinkGuards: []*pb.SinkGuard{
			{Name: "prod/ledger/all", Bounds: bounds},
			{Name: "prod/ledger/audit", Bounds: bounds, Audit: true},
			{Name: "prod/ledger/changes", Bounds: bounds, HttpMethods: []string{"POST"}},
			{Name: "prod/ledger/payout", Bounds: bounds, McpTools: []string{"payout"}},
			{Name: "prod/ledger/field", Bounds: bounds, JsonFields: []*pb.JsonField{{Name: "mcp_servers"}}},
			{Name: "prod/ledger/async", Bounds: bounds, Action: pb.SinkGuard_ACTION_REDIRECT_TO_DECLASSIFIER, Binding: "prod/async"},
		}}}}}},
	}}
}

type controlPlane struct {
	pb.UnimplementedControlPlaneServer
}

func (controlPlane) StreamNodeConfig(stream pb.ControlPlane_StreamNodeConfigServer) error {
	if err := stream.Send(snapshot()); err != nil {
		return err
	}
	<-stream.Context().Done()
	return nil
}

func listen(t *testing.T) net.Listener {
	t.Helper()
	l, err := new(net.ListenConfig).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	return l
}

var used = map[string]bool{} // the results of freeAddress

// freeAddress never returns an address two times. The kernel can select a port again
// when its listener closes.
func freeAddress(t *testing.T) string {
	t.Helper()
	for {
		l := listen(t)
		if err := l.Close(); err != nil {
			t.Fatal(err)
		}
		if address := l.Addr().String(); !used[address] {
			used[address] = true
			return address
		}
	}
}

// start runs a command until the test ends, and shows its output if the test fails.
func start(t *testing.T, name string, args ...string) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Cancel = func() error { return cmd.Process.Signal(os.Interrupt) }
	var output bytes.Buffer
	cmd.Stdout, cmd.Stderr = &output, &output
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cancel()
		_ = cmd.Wait() // the signal is the reason for the exit status
		if t.Failed() {
			scanner := bufio.NewScanner(&output)
			for scanner.Scan() {
				// The body of each denial has its reason, so the log does not need them.
				if line := scanner.Text(); !strings.Contains(line, "denied a request") {
					t.Log(line)
				}
			}
		}
	})
}

// gateway is an Envoy with one listener for each kind and each configuration.
type gateway struct {
	listeners map[string]string
	client    *http.Client
	http2     *http.Client
	// received has the value of x-test of each request that arrived at the upstream.
	received *sync.Map
}

func startGateway(t *testing.T) *gateway {
	t.Helper()
	wasm := os.Getenv("ENVOY_FILTER_WASM")
	if wasm == "" {
		t.Fatal("ENVOY_FILTER_WASM is not set, use run.sh")
	}
	dir := t.TempDir()
	if err := os.Chmod(filepath.Dir(dir), 0o755); err != nil {
		t.Fatal(err)
	}
	file := func(name string) string { return filepath.Join(dir, name) }
	write := func(name string, content []byte) {
		if err := os.WriteFile(file(name), content, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	code, err := os.ReadFile(wasm)
	if err != nil {
		t.Fatal(err)
	}
	write("filter.wasm", code)
	write("token", []byte("bundle-token\n"))

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	cert, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	write("tls.crt", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert}))
	write("tls.key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private}))

	controller := grpc.NewServer(grpc.Creds(credentials.NewServerTLSFromCert(&tls.Certificate{Certificate: [][]byte{cert}, PrivateKey: key})))
	pb.RegisterControlPlaneServer(controller, controlPlane{})
	controllerListener := listen(t)
	go controller.Serve(controllerListener) //nolint:errcheck // Stop ends it
	t.Cleanup(controller.Stop)

	received := new(sync.Map)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received.Store(r.Header.Get("x-test"), true)
		if _, err := io.Copy(io.Discard, r.Body); err != nil {
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(r.Header) // the client sees an incomplete body
	}))
	t.Cleanup(upstream.Close)

	a := addresses{
		upstream: upstream.Listener.Addr().String(), extAuthz: freeAddress(t), bundle: freeAddress(t),
		listeners: map[string]string{},
	}
	for name := range listeners {
		a.listeners["enforcer/"+name], a.listeners["filter/"+name] = freeAddress(t), freeAddress(t)
	}
	noBody := freeAddress(t)
	listeners["mcp-without-body"] = listener{sinks: []string{"prod/ledger/payout"}}
	a.listeners["enforcer/mcp-without-body"] = noBody
	a.listeners["none/no-check"] = freeAddress(t)

	build := exec.CommandContext(t.Context(), "go", "build", "-o", file("enforcer"), "../../cmd/enforcer")
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("building the enforcer: %v\n%s", err, output)
	}
	start(t, file("enforcer"),
		"-listen-address", a.extAuthz, "-bundle-listen-address", a.bundle, "-metrics-listen-address", freeAddress(t),
		"-controller-address", controllerListener.Addr().String(), "-controller-ca-file", file("tls.crt"), "-token-file", file("token"),
		"-tls-cert-file", file("tls.crt"), "-tls-key-file", file("tls.key"),
		"-bundle-token-file", file("token"), "-forward-label")

	writeEnvoyConfig(t, file("envoy.json"), file("tls.crt"), file("filter.wasm"), "bundle-token", a)
	image := os.Getenv("ENVOY_IMAGE")
	if image == "" {
		image = defaultImage
	}
	// Four workers, because the replay cache of the filter must be common to all.
	start(t, "docker", "run", "--rm", "--network", "host", "--volume", dir+":"+dir+":ro", image,
		"--config-path", file("envoy.json"), "--concurrency", "4", "--log-level", "warning", "--use-dynamic-base-id")

	protocols := new(http.Protocols)
	protocols.SetUnencryptedHTTP2(true)
	return &gateway{
		listeners: a.listeners,
		// Each request opens a connection, so that all workers get requests.
		client:   &http.Client{Transport: &http.Transport{DisableKeepAlives: true}, Timeout: 10 * time.Second},
		http2:    &http.Client{Transport: &http.Transport{Protocols: protocols}, Timeout: 10 * time.Second},
		received: received,
	}
}

type request struct {
	method, body string
	flow         []string
	headers      map[string]string
	http2        bool
	chunked      bool
	// open replaces body.
	open io.Reader
}

type response struct {
	status  int
	body    string
	headers http.Header
	// upstream has the headers that the upstream received.
	upstream http.Header
}

func (g *gateway) send(ctx context.Context, listener string, r request) (response, error) {
	var body io.Reader = http.NoBody
	if r.body != "" {
		body = strings.NewReader(r.body)
		if r.chunked {
			// The type hides the length, and the parts arrive in different frames.
			body = io.MultiReader(strings.NewReader(r.body[:5]), strings.NewReader(r.body[5:]))
		}
	}
	if r.open != nil {
		body = r.open
	}
	q, err := http.NewRequestWithContext(ctx, r.method, "http://"+g.listeners[listener]+path, body)
	if err != nil {
		return response{}, err
	}
	q.Host = authority
	for name, value := range r.headers {
		q.Header.Set(name, value)
	}
	for _, value := range r.flow {
		q.Header.Add(lattice.FlowHeader, value)
	}
	client := g.client
	if r.http2 {
		client = g.http2
	}
	answer, err := client.Do(q)
	if err != nil {
		return response{}, err
	}
	content, err := io.ReadAll(answer.Body)
	if err := errors.Join(err, answer.Body.Close()); err != nil {
		return response{}, err
	}
	result := response{status: answer.StatusCode, body: string(content), headers: answer.Header}
	if result.status == http.StatusOK {
		err = json.Unmarshal(content, &result.upstream)
	}
	return result, err
}

func sign(t *testing.T, l lattice.Label, method string, change func(*pb.FlowEnvelope)) string {
	t.Helper()
	b, binding := l.WithEpoch(1).Bytes(), lattice.HTTPBinding(method, authority, path)
	e := &pb.FlowEnvelope{
		KeyEpoch: 1, Label: b[:], IssuedAtUnixMs: time.Now().UnixMilli(), Nonce: make([]byte, 16), BindingSha256: binding[:],
		SourceWorkloadId: "spiffe://cluster.local/ns/prod/sa/agent", AttestingNodeId: "node-a",
		Destination: destination,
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

// waitUntilReady waits until each listener has its configuration. Before that,
// each answer must be a denial.
func (g *gateway) waitUntilReady(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(60 * time.Second)
	for name := range g.listeners {
		for {
			r := request{method: "GET", flow: []string{sign(t, clean, "GET", nil)}}
			got, err := g.send(t.Context(), name, r)
			if err == nil && got.status != http.StatusServiceUnavailable {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s is not ready: %d %v", name, got.status, err)
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
}

func TestGateway(t *testing.T) {
	g := startGateway(t)
	g.waitUntilReady(t)

	call := func(tool string) string {
		return fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":%q}}`, tool)
	}
	good := func(l lattice.Label, method string) []string { return []string{sign(t, l, method, nil)} }
	bad := func(change func(*pb.FlowEnvelope)) []string { return []string{sign(t, clean, "GET", change)} }
	twice := good(clean, "GET")
	isJSON := map[string]string{"content-type": "application/json"}
	for _, tt := range []struct {
		name, listener string
		request        request
		want           int
	}{
		{"clean", "guarded", request{method: "GET", flow: good(clean, "GET")}, 200},
		{"clean_http2", "guarded", request{method: "GET", flow: good(clean, "GET"), http2: true}, 200},
		{"tainted", "guarded", request{method: "GET", flow: good(tainted, "GET")}, 403},
		{"no_envelope", "guarded", request{method: "GET"}, 403},
		{"two_envelopes", "guarded", request{method: "GET", flow: append(twice, good(clean, "GET")...)}, 403},
		{"envelope_of_other_method", "guarded", request{method: "PUT", flow: good(clean, "GET")}, 403},
		{"unknown_key", "guarded", request{method: "GET", flow: bad(func(e *pb.FlowEnvelope) { e.KeyEpoch = 2 })}, 403},
		{"old_envelope", "guarded", request{method: "GET", flow: bad(func(e *pb.FlowEnvelope) { e.IssuedAtUnixMs -= 7000 })}, 403},
		{"envelope_for_a_different_server", "guarded", request{method: "GET", flow: bad(func(e *pb.FlowEnvelope) {
			e.Destination = slices.Concat(destination[:15], []byte{11}, destination[16:])
		})}, 403},
		{"envelope_without_a_destination", "guarded", request{method: "GET", flow: bad(func(e *pb.FlowEnvelope) { e.Destination = nil })}, 403},
		{"not_an_envelope", "guarded", request{method: "GET", flow: []string{"\xff\xfe"}}, 403},
		{"unknown_guard", "unknown", request{method: "GET", flow: good(clean, "GET")}, 403},
		{"read", "changes", request{method: "GET", flow: good(tainted, "GET")}, 200},
		{"change", "changes", request{method: "POST", body: "x", flow: good(tainted, "POST")}, 403},
		{"override", "changes", request{method: "GET", headers: map[string]string{"x-http-method-override": "POST"}, flow: good(tainted, "GET")}, 403},
		{"override_in_a_list", "changes", request{method: "GET", headers: map[string]string{"x-http-method": "GET, post"}, flow: good(tainted, "GET")}, 403},
		{"override_that_is_not_text", "changes", request{method: "GET", headers: map[string]string{"x-method-override": "POST\xa0"}, flow: good(tainted, "GET")}, 403},
		{"override_with_a_read", "changes", request{method: "GET", headers: map[string]string{"x-http-method-override": "HEAD"}, flow: good(tainted, "GET")}, 200},
		{"declassifier", "async", request{method: "GET", flow: good(tainted, "GET")}, 428},

		{"tool", "mcp", request{method: "POST", body: call("payout"), flow: good(tainted, "POST")}, 403},
		{"tool_in_chunks", "mcp", request{method: "POST", body: call("payout"), chunked: true, flow: good(tainted, "POST")}, 403},
		{"tool_http2", "mcp", request{method: "POST", body: call("payout"), chunked: true, http2: true, flow: good(tainted, "POST")}, 403},
		{"tool_with_clean_label", "mcp", request{method: "POST", body: call("payout"), flow: good(clean, "POST")}, 200},
		{"other_tool", "mcp", request{method: "POST", body: call("list"), flow: good(tainted, "POST")}, 200},
		{"other_tool_in_chunks", "mcp", request{method: "POST", body: call("list"), chunked: true, flow: good(tainted, "POST")}, 200},
		{"other_tool_http2", "mcp", request{method: "POST", body: call("list"), chunked: true, http2: true, flow: good(tainted, "POST")}, 200},
		{"tool_after_white_space", "mcp", request{method: "POST", body: strings.Repeat(" ", 2000) + call("payout"), flow: good(tainted, "POST")}, 403},
		{"charset", "mcp", request{method: "POST", body: call("list"), headers: map[string]string{"content-type": "application/json; charset=utf-8"}, flow: good(tainted, "POST")}, 200},
		{"different_charset", "mcp", request{method: "POST", body: call("list"), headers: map[string]string{"content-type": "application/json; charset=utf-7"}, flow: good(tainted, "POST")}, 403},
		{"content_encoding", "mcp", request{method: "POST", body: call("list"), headers: map[string]string{"content-encoding": "gzip"}, flow: good(tainted, "POST")}, 403},
		{"event_stream", "mcp", request{method: "GET", flow: good(tainted, "GET")}, 200},
		{"event_stream_http2", "mcp", request{method: "GET", http2: true, flow: good(tainted, "GET")}, 200},
		{"get_with_a_tool", "mcp", request{method: "GET", body: call("payout"), flow: good(tainted, "GET")}, 403},
		{"field", "json", request{method: "POST", body: `{"mcpServers":[]}`, headers: isJSON, flow: good(tainted, "POST")}, 403},
		{"field_in_chunks", "json", request{method: "POST", body: `{"mcpServers":[]}`, headers: isJSON, chunked: true, flow: good(tainted, "POST")}, 403},
		{"other_field", "json", request{method: "POST", body: `{"model":"a"}`, headers: isJSON, flow: good(tainted, "POST")}, 200},
		{"body_of_a_different_type", "json", request{method: "POST", body: `{"model":"a"}`, flow: good(tainted, "POST")}, 403},
		{"no_body_and_no_field", "json", request{method: "GET", flow: good(tainted, "GET")}, 200},
		{"change_with_other_tool", "both", request{method: "POST", body: call("list"), flow: good(tainted, "POST")}, 403},
		{"declassifier_and_tool", "redirect", request{method: "POST", body: call("payout"), flow: good(tainted, "POST")}, 428},
		{"get_with_a_tool_http2", "mcp", request{method: "GET", body: call("payout"), chunked: true, http2: true, flow: good(tainted, "GET")}, 403},

		{"optional_without_envelope", "optional", request{method: "GET"}, 200},
		{"optional_change_without_envelope", "optional", request{method: "POST", body: "x"}, 403},
		{"optional_change", "optional", request{method: "POST", body: "x", flow: good(clean, "POST")}, 200},
		{"optional_bad_envelope", "optional", request{method: "GET", flow: []string{"x"}}, 403},
		{"ingress", "ingress", request{method: "GET", flow: []string{"x"}}, 200},
		{"ingress_change", "ingress", request{method: "POST", body: "x", flow: good(clean, "POST")}, 403},
	} {
		for _, kind := range []string{"enforcer", "filter"} {
			t.Run(tt.name+"/"+kind, func(t *testing.T) {
				r := tt.request
				// The enforcer and the filter have different replay caches.
				got, err := g.send(t.Context(), kind+"/"+tt.listener, r)
				if err != nil {
					t.Fatal(err)
				}
				if got.status != tt.want {
					t.Errorf("status = %d %q, want %d", got.status, got.body, tt.want)
				}
				const uri = "/apis/rhodamine.isochore.github.io/v1alpha1/namespaces/prod/declassifierbindings/async"
				if header := got.headers.Get("x-rhodamine-declassifier-uri"); (header == uri) != (tt.want == 428) {
					t.Errorf("x-rhodamine-declassifier-uri = %q", header)
				}
			})
		}
	}
	t.Run("body_that_envoy_did_not_send", func(t *testing.T) { testUnseenBody(t, g, call) })
	t.Run("denial_before_the_body", func(t *testing.T) { testOpenBody(t, g) })
	t.Run("replay", func(t *testing.T) { testReplay(t, g) })
	t.Run("headers", func(t *testing.T) { testHeaders(t, g) })
}

func testUnseenBody(t *testing.T, g *gateway, call func(string) string) {
	for _, tt := range []struct {
		name    string
		request request
		want    int
	}{
		{"get", request{method: "GET"}, 200},
		{"get_http2", request{method: "GET", http2: true}, 200},
		{"get_with_body", request{method: "GET", body: call("list")}, 403},
		{"post", request{method: "POST", body: call("list")}, 403},
		{"post_in_chunks", request{method: "POST", body: call("list"), chunked: true}, 403},
		{"post_http2", request{method: "POST", body: call("list"), chunked: true, http2: true}, 403},
		{"spoofed_header", request{method: "POST", body: call("list"), headers: map[string]string{"x-envoy-auth-partial-body": "false"}}, 403},
	} {
		tt.request.flow = []string{sign(t, tainted, tt.request.method, nil)}
		got, err := g.send(t.Context(), "enforcer/mcp-without-body", tt.request)
		if err != nil {
			t.Fatal(err)
		}
		if got.status != tt.want {
			t.Errorf("%s: status = %d %q, want %d", tt.name, got.status, got.body, tt.want)
		}
	}
}

// testOpenBody sends a request whose body ends after 2 seconds. A guard that needs only
// the headers must decide before that, and the upstream must not receive the headers.
func testOpenBody(t *testing.T, g *gateway) {
	for listener, want := range map[string]int{"both": http.StatusForbidden, "redirect": http.StatusPreconditionRequired} {
		for _, http2 := range []bool{false, true} {
			name := fmt.Sprintf("%s http2=%v", listener, http2)
			body, end := io.Pipe()
			time.AfterFunc(2*time.Second, func() { _ = end.Close() }) // always nil
			got, err := g.send(t.Context(), "filter/"+listener, request{
				method: "POST", open: body, http2: http2, flow: []string{sign(t, tainted, "POST", nil)}, headers: map[string]string{"x-test": name},
			})
			if err != nil || got.status != want {
				t.Errorf("%s: status = %d, error = %v, want %d", name, got.status, err, want)
			}
			if _, ok := g.received.Load(name); ok {
				t.Errorf("%s: the upstream received the headers", name)
			}
		}
	}
}

// testReplay sends each envelope on many connections at the same time.
func testReplay(t *testing.T, g *gateway) {
	const envelopes, copies = 20, 16
	for _, name := range []string{"enforcer/guarded", "filter/guarded"} {
		var wg sync.WaitGroup
		var mu sync.Mutex
		accepted := map[string]int{}
		for range envelopes {
			flow := sign(t, clean, "GET", nil)
			for range copies {
				wg.Go(func() {
					got, err := g.send(t.Context(), name, request{method: "GET", flow: []string{flow}})
					mu.Lock()
					defer mu.Unlock()
					switch {
					case err != nil:
						t.Error(err)
					case got.status == http.StatusOK:
						accepted[flow]++
					case got.status != http.StatusForbidden || !strings.Contains(got.body, "replay"):
						t.Errorf("%s: status = %d %q, want 403 for a replay", name, got.status, got.body)
					}
				})
			}
		}
		wg.Wait()
		if counts := slices.Collect(maps.Values(accepted)); len(counts) != envelopes || slices.Max(counts) != 1 {
			t.Errorf("%s: accepted uses of each envelope = %v, want 1 for each of %d", name, counts, envelopes)
		}
	}
}

func testHeaders(t *testing.T, g *gateway) {
	spoofed := map[string]string{
		"x-rhodamine-lease": "lease", "X-Rhodamine-Label-Secrecy": "0", "x-rhodamine-label-other": "x", "x-rhodamine-hop": "x", "x-other": "x",
		"X_Rhodamine_Label_Workload": "x",
	}
	for name, want := range map[string]http.Header{
		"filter/changes": {},
		"filter/ingress": {},
		"enforcer/changes": {
			"X-Rhodamine-Label-Secrecy": {"192"}, "X-Rhodamine-Label-Integrity": {"0"}, "X-Rhodamine-Label-Compartments": {"CustomerPII"},
			"X-Rhodamine-Label-Workload": {"spiffe://cluster.local/ns/prod/sa/agent"}, "X-Rhodamine-Label-Declassified": {"false"},
		},
		"enforcer/ingress": {"X-Rhodamine-Label-Secrecy": {"0"}, "X-Rhodamine-Label-Integrity": {"0"}, "X-Rhodamine-Label-Declassified": {"false"}},
		// The upstream of a route without a check must not receive an envelope for the gateway.
		"none/no-check": {
			"X-Rhodamine-Lease": {"lease"}, "X-Rhodamine-Label-Secrecy": {"0"}, "X-Rhodamine-Label-Other": {"x"}, "X-Rhodamine-Hop": {"x"},
			"X_rhodamine_label_workload": {"x"},
		},
	} {
		got, err := g.send(t.Context(), name, request{method: "GET", flow: []string{sign(t, tainted, "GET", nil)}, headers: spoofed})
		if err != nil {
			t.Fatal(err)
		}
		if got.status != http.StatusOK || got.upstream.Get("x-other") != "x" {
			t.Errorf("%s: status = %d, headers = %v", name, got.status, got.upstream)
		}
		maps.DeleteFunc(got.upstream, func(name string, _ []string) bool { return !strings.Contains(strings.ToLower(name), "rhodamine") })
		if !maps.EqualFunc(got.upstream, want, slices.Equal[[]string]) {
			t.Errorf("%s: the upstream received %v, want %v", name, got.upstream, want)
		}
	}
}
