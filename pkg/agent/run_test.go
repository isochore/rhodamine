//go:build linux

package agent

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"flag"
	"log/slog"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"

	pb "github.com/isochore/rhodamine/api/proto/v1alpha1"
	"github.com/isochore/rhodamine/pkg/configstream"
)

var wireBinary = flag.String("wire", "", "path of the wire proxy for the tests that need it")

// testController sends its resources at the start of each stream.
type testController struct {
	pb.UnimplementedControlPlaneServer
	resources []*pb.Resource
	hellos    chan *pb.Hello
}

func (c *testController) StreamNodeConfig(stream pb.ControlPlane_StreamNodeConfigServer) error {
	r, err := stream.Recv()
	if err != nil {
		return err
	}
	c.hellos <- r.GetHello()
	if err := stream.Send(&pb.ConfigDelta{Upserts: c.resources, Synced: true}); err != nil {
		return err
	}
	<-stream.Context().Done()
	return nil
}

func startController(t *testing.T, c *testController) configstream.Options {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour), IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	o := configstream.Options{CAFile: filepath.Join(t.TempDir(), "ca.crt"), TokenFile: filepath.Join(t.TempDir(), "token")}
	for path, content := range map[string][]byte{
		o.CAFile: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), o.TokenFile: []byte("token"),
	} {
		if err := os.WriteFile(path, content, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := grpc.NewServer(grpc.Creds(credentials.NewServerTLSFromCert(&tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key})))
	pb.RegisterControlPlaneServer(server, c)
	go server.Serve(listener) //nolint:errcheck // Stop ends it
	t.Cleanup(server.Stop)
	o.Address = listener.Addr().String()
	return o
}

// The controller reads the first message at the start of a stream, so the agent starts a
// new one after it attached to the Geneve device, and after the node has a new address.
func TestRun(t *testing.T) {
	requireRoot(t)
	r, socket := startRuntime(t)
	o := testOptions(t, socket)
	o.Geneve, o.MetricsAddress = true, "127.0.0.1:0"
	c := &testController{resources: []*pb.Resource{geneveKey(7)}, hellos: make(chan *pb.Hello, 8)}
	o.Controller = startController(t, c)
	p := makePod(t, o, "a")
	r.sandboxes[p.sandbox] = p.status("a", "10.0.0.2")
	addGeneve(t)
	bridge := addDummy(t, "agenttest1", "10.244.9.1/24")

	begin := time.Now()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- Run(ctx, o, slog.New(slog.NewTextHandler(t.Output(), nil))) }()
	hello := func() *pb.Hello {
		t.Helper()
		select {
		case h := <-c.hellos:
			return h
		case err := <-done:
			t.Fatalf("Run() = %v", err)
		case <-time.After(20 * time.Second):
			t.Fatal("the agent does not start a stream")
		}
		return nil
	}
	h := hello()
	if h.Capabilities.Geneve {
		t.Error("the first hello reports Geneve before the agent has a key")
	}
	caps := h.Capabilities
	if !slices.Contains(h.Addresses, "10.244.9.1") || slices.Contains(h.Addresses, "127.0.0.1") {
		t.Errorf("the addresses are %v, want 10.244.9.1 and no loopback address", h.Addresses)
	}
	if caps.Kernel == "" || h.Role != pb.Hello_ROLE_NODE {
		t.Errorf("the first hello is %v", h)
	}
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		t.Fatal(err)
	}
	if h.BootId+"\n" != string(boot) {
		t.Errorf("the boot ID is %q, want %q", h.BootId, boot)
	}
	if since := h.EnforcedSince.AsTime(); since.Before(begin.Truncate(10*time.Millisecond)) || since.After(time.Now()) {
		t.Errorf("the start of the enforcement is %v, want a time after %v", since, begin)
	}
	if h = hello(); !h.Capabilities.Geneve {
		t.Error("the second hello does not report Geneve")
	}
	addAddress(t, bridge, "10.244.9.2/24")
	if h = hello(); !slices.Contains(h.Addresses, "10.244.9.2") {
		t.Errorf("the addresses are %v, want also 10.244.9.2", h.Addresses)
	}
	if err := withAgent(filepath.Join(o.StateDir, SocketName), func(local pb.NodeLocalClient) error {
		for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(10 * time.Millisecond) {
			list, err := local.ListPods(ctx, &pb.ListPodsRequest{})
			if err != nil || len(list.Pods) == 1 {
				return err
			}
			if time.Now().After(deadline) {
				t.Error("the pod is not registered")
				return nil
			}
		}
	}); err != nil {
		t.Error(err)
	}
	cancel()
	if err := <-done; err != nil {
		t.Errorf("Run() = %v after the end of the context", err)
	}
}

func TestWire(t *testing.T) {
	if *wireBinary == "" {
		t.Skip("the test needs -wire")
	}
	n := newNode(t)
	listener, err := listenLocal(filepath.Join(n.opts.StateDir, SocketName))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	served := make(chan error, 1)
	go func() { served <- n.serveLocal(ctx, listener) }()
	defer func() {
		cancel()
		if err := <-served; err != nil {
			t.Errorf("serveLocal() = %v", err)
		}
	}()
	start := func() *exec.Cmd {
		t.Helper()
		cmd := exec.CommandContext(ctx, *wireBinary, "--node-name=node-a", "--state-dir="+n.opts.StateDir, "--pin-path="+n.opts.PinPath,
			"--metrics-listen-address=127.0.0.1:0", "--health-listen-address=127.0.0.1:0", "--resolver=127.0.0.1", "--drain-seconds=0")
		cmd.Stdout, cmd.Stderr = t.Output(), t.Output()
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		return cmd
	}
	// until runs the loop after each message, and never at a later time. Only a
	// confirmation of the proxy can thus change a pod.
	until := func(what string, ok func() bool) {
		t.Helper()
		deadline := time.After(20 * time.Second)
		for {
			n.mu.Lock()
			done := ok()
			n.mu.Unlock()
			if done {
				return
			}
			select {
			case <-n.wake:
				n.step(0)
			case <-deadline:
				t.Fatalf("no result in 20 seconds: %s", what)
			}
		}
	}
	n.set(policySet("set/1", pb.Granularity_GRANULARITY_SANDBOX), policySet("set/2", pb.Granularity_GRANULARITY_LEASE), podConfig("a", "set/1", secret))
	p := n.pod("a", "10.0.0.2")
	n.trigger()
	first := start()
	entry := func(set string) func() bool {
		return func() bool {
			e, ok := n.entry(p)
			return ok && n.Agent.registry.policies[set] != nil && e.Policy == n.Agent.registry.policies[set].id
		}
	}
	until("the proxy confirms a new pod", entry("set/1"))
	n.set(podConfig("a", "set/2", secret))
	until("the proxy confirms a new policy set", entry("set/2"))

	if err := first.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	first.Wait() //nolint:errcheck // the test killed it
	until("the agent knows that the proxy is gone", func() bool { return n.wire == nil })
	second := start()
	until("a new proxy confirms the pod", func() bool { return n.echoed(n.pods()[p.uid]) })

	n.remove(p)
	n.trigger()
	until("the proxy releases a removed pod", func() bool { return n.pods()[p.uid].released })
	if got := testutil.ToFloat64(n.metrics.echoTimeouts); got != 0 {
		t.Errorf("the timeouts are %v, want 0", got)
	}
	if err := second.Process.Signal(os.Interrupt); err != nil {
		t.Fatal(err)
	}
	if err := second.Wait(); err != nil {
		t.Errorf("the proxy stops with %v", err)
	}
}
