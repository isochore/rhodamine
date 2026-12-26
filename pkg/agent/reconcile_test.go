//go:build linux

package agent

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/link"
	"github.com/fsnotify/fsnotify"
	"github.com/google/go-cmp/cmp"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sync/errgroup"
	"golang.org/x/sys/unix"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/proto"
	cri "k8s.io/cri-api/pkg/apis/runtime/v1"

	pb "github.com/isochore/rhodamine/api/proto/v1alpha1"
	"github.com/isochore/rhodamine/pkg/datapath"
	"github.com/isochore/rhodamine/pkg/lattice"
	limits "github.com/isochore/rhodamine/pkg/policy"
)

// testRuntime is a container runtime. The test changes it only between scans.
type testRuntime struct {
	cri.UnimplementedRuntimeServiceServer
	sandboxes  map[string]*cri.PodSandboxStatusResponse // by ID
	containers []*cri.Container
	err        error  // of ListContainers
	onList     func() // runs in ListContainers
	onScan     func() // runs in ListPodSandbox
}

// testImages has the digest of a container image as its name. The ID of a container is this
// digest and a number.
type testImages struct {
	cri.UnimplementedImageServiceServer
}

func (testImages) ImageStatus(_ context.Context, q *cri.ImageStatusRequest) (*cri.ImageStatusResponse, error) {
	return &cri.ImageStatusResponse{Image: &cri.Image{Id: q.Image.Image}}, nil
}

func (r *testRuntime) ContainerStatus(_ context.Context, q *cri.ContainerStatusRequest) (*cri.ContainerStatusResponse, error) {
	image, _, _ := strings.Cut(q.ContainerId, "/")
	return &cri.ContainerStatusResponse{Status: &cri.ContainerStatus{ImageRef: image}}, nil
}

func (r *testRuntime) ListContainers(_ context.Context, q *cri.ListContainersRequest) (*cri.ListContainersResponse, error) {
	r.onList()
	out := &cri.ListContainersResponse{}
	for _, c := range r.containers {
		if uid, ok := q.Filter.LabelSelector[podUIDLabel]; (!ok || uid == c.Labels[podUIDLabel]) &&
			(q.Filter.PodSandboxId == "" || q.Filter.PodSandboxId == c.PodSandboxId) {
			out.Containers = append(out.Containers, c)
		}
	}
	return out, r.err
}

func (r *testRuntime) addContainer(p *testPod, state cri.ContainerState) {
	r.containers = append(r.containers, &cri.Container{State: state, Labels: map[string]string{podUIDLabel: p.uid}})
}

func (r *testRuntime) ListPodSandbox(context.Context, *cri.ListPodSandboxRequest) (*cri.ListPodSandboxResponse, error) {
	r.onScan()
	out := &cri.ListPodSandboxResponse{}
	for id, s := range r.sandboxes {
		out.Items = append(out.Items, &cri.PodSandbox{Id: id, Metadata: s.Status.Metadata, Annotations: s.Status.Annotations, State: cri.PodSandboxState_SANDBOX_READY})
	}
	return out, nil
}

func (r *testRuntime) PodSandboxStatus(_ context.Context, q *cri.PodSandboxStatusRequest) (*cri.PodSandboxStatusResponse, error) {
	return r.sandboxes[q.PodSandboxId], nil
}

// node is an agent with the real datapath. Its loop does not run: the test calls
// step with the time that it needs.
type node struct {
	*Agent
	t        *testing.T
	runtime  *testRuntime
	registry *prometheus.Registry
	config   map[string]*pb.Resource
	watcher  *fsnotify.Watcher
	start    time.Time
}

func requireRoot(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("the test needs root")
	}
}

func tempDir(t *testing.T, parent string) string {
	t.Helper()
	dir, err := os.MkdirTemp(parent, "agent-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		// The files of a cgroup do not let RemoveAll succeed.
		if err := removeTree(dir); err != nil {
			t.Errorf("removing %s: %v", dir, err)
		}
	})
	return dir
}

func removeTree(dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if e.IsDir() {
			if err := removeTree(filepath.Join(dir, e.Name())); err != nil {
				return err
			}
		} else {
			os.Remove(filepath.Join(dir, e.Name())) //nolint:errcheck // the kernel owns the files of a cgroup
		}
	}
	return os.Remove(dir)
}

func startRuntime(t *testing.T) (*testRuntime, string) {
	t.Helper()
	r := &testRuntime{sandboxes: map[string]*cri.PodSandboxStatusResponse{}, onList: func() {}, onScan: func() {}}
	socket := filepath.Join(t.TempDir(), "runtime.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	server := grpc.NewServer()
	cri.RegisterRuntimeServiceServer(server, r)
	cri.RegisterImageServiceServer(server, testImages{})
	go server.Serve(listener) //nolint:errcheck // Stop ends it
	t.Cleanup(server.Stop)
	return r, socket
}

func testOptions(t *testing.T, socket string) Options {
	t.Helper()
	cgroups := tempDir(t, "/sys/fs/cgroup")
	if err := os.Mkdir(filepath.Join(cgroups, "kubepods"), 0o755); err != nil {
		t.Fatal(err)
	}
	return Options{
		Node: "node-a", Version: "test", StateDir: t.TempDir(), PinPath: tempDir(t, "/sys/fs/bpf"), CgroupRoot: cgroups,
		KubeletDir: t.TempDir(), RuntimeSocket: socket, BlockUnregistered: true,
	}
}

func newNode(t *testing.T, options ...func(*Options)) *node {
	t.Helper()
	n := nodeWithoutAgent(t)
	for _, change := range options {
		change(&n.opts)
	}
	n.boot(n.opts)
	return n
}

func nodeWithoutAgent(t *testing.T) *node {
	t.Helper()
	requireRoot(t)
	r, socket := startRuntime(t)
	return &node{
		Agent: &Agent{opts: testOptions(t, socket)},
		t:     t, runtime: r, start: time.Now(), config: map[string]*pb.Resource{},
	}
}

// boot starts an agent on the state that an earlier agent left.
func (n *node) boot(o Options) {
	n.t.Helper()
	n.registry = prometheus.NewRegistry()
	n.Agent = &Agent{
		opts: o, log: slog.New(slog.NewTextHandler(n.t.Output(), nil)), kubepods: filepath.Join(o.CgroupRoot, "kubepods"),
		wake: make(chan struct{}, 1), changed: make(chan struct{}, 1), reportChanged: make(chan struct{}, 1), lost: n.start, endStream: func() {},
	}
	var err error
	if n.Agent.runtime, err = newRuntimeClient(o.RuntimeSocket); err != nil {
		n.t.Fatal(err)
	}
	if err := n.load(n.t.Context()); err != nil {
		n.t.Fatal(err)
	}
	d := n.datapath
	n.t.Cleanup(func() { d.Close() }) //nolint:errcheck // a second call after shutdown
	n.metrics = newMetrics(n.registry, n.Agent)
	if n.events, err = newEventLog(n.t.Context(), o.Node, o.Version, n.registry); err != nil {
		n.t.Fatal(err)
	}
	if n.watcher, err = fsnotify.NewWatcher(); err != nil {
		n.t.Fatal(err)
	}
	if err := n.recover(); err != nil {
		n.t.Fatal(err)
	}
}

// restart replaces the agent and leaves the kernel and the disk as they are.
func (n *node) restart() {
	n.t.Helper()
	if err := n.datapath.Close(); err != nil {
		n.t.Fatal(err)
	}
	n.boot(n.opts)
}

// step runs the loop once at a time after the start.
func (n *node) step(after time.Duration) time.Duration {
	n.t.Helper()
	if err := n.scan(n.t.Context(), n.watcher); err != nil {
		n.t.Fatal(err)
	}
	return n.reconcile(n.t.Context(), n.start.Add(after))
}

func (n *node) set(resources ...*pb.Resource) {
	for _, r := range resources {
		n.config[r.Name] = r
	}
	n.setConfig(maps.Clone(n.config))
}

// testPod is a pod that the kubelet and the runtime made.
type testPod struct {
	uid, sandbox, cgroup, netns string
	id                          uint64
}

// pod makes a cgroup, a network namespace, and a sandbox.
func (n *node) pod(name string, ips ...string) *testPod {
	n.t.Helper()
	p := makePod(n.t, n.opts, name)
	n.runtime.sandboxes[p.sandbox] = p.status(name, ips...)
	return p
}

func makePod(t *testing.T, o Options, name string) *testPod {
	t.Helper()
	p := &testPod{uid: name + "-uid", sandbox: name + "-sandbox"}
	p.cgroup = filepath.Join(o.CgroupRoot, "kubepods", "pod"+p.uid)
	if err := os.Mkdir(p.cgroup, 0o755); err != nil {
		t.Fatal(err)
	}
	var err error
	if p.id, err = cgroupID(p.cgroup); err != nil {
		t.Fatal(err)
	}

	// A new network namespace needs a thread of its own.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	home, err := netns.Get()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = home.Close() }()
	file := filepath.Base(o.CgroupRoot) + "-" + name
	space, err := netns.NewNamed(file)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = space.Close() }()
	t.Cleanup(func() {
		if err := netns.DeleteNamed(file); err != nil {
			t.Errorf("removing the network namespace %s: %v", file, err)
		}
	})
	if err := netns.Set(home); err != nil {
		t.Fatal(err)
	}
	p.netns = "/run/netns/" + file
	return p
}

func (p *testPod) status(name string, ips ...string) *cri.PodSandboxStatusResponse {
	s := &cri.PodSandboxStatusResponse{
		Status: &cri.PodSandboxStatus{
			Metadata: &cri.PodSandboxMetadata{Uid: p.uid, Namespace: "claims", Name: name},
			Network:  &cri.PodSandboxNetworkStatus{Ip: ips[0]},
		},
		Info: map[string]string{"info": `{"runtimeSpec":{"linux":{"namespaces":[{"type":"network","path":"` + p.netns + `"}]}}}`},
	}
	for _, ip := range ips[1:] {
		s.Status.Network.AdditionalIps = append(s.Status.Network.AdditionalIps, &cri.PodIP{Ip: ip})
	}
	return s
}

// container starts a container as the kubelet does, with a file for its termination message.
func (n *node) container(p *testPod, image string) *cri.Container {
	n.t.Helper()
	dir := filepath.Join(n.opts.KubeletDir, "pods", p.uid, "containers", "main")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		n.t.Fatal(err)
	}
	f, err := os.CreateTemp(dir, "")
	if err != nil {
		n.t.Fatal(err)
	}
	defer f.Close() //nolint:errcheck // the file stays empty
	c := &cri.Container{Id: image + "/" + filepath.Base(f.Name()), PodSandboxId: p.sandbox, Labels: map[string]string{podUIDLabel: p.uid}}
	n.runtime.containers = append(n.runtime.containers, c)
	return c
}

func (n *node) remove(p *testPod) {
	n.t.Helper()
	delete(n.runtime.sandboxes, p.sandbox)
	if err := os.Remove(p.cgroup); err != nil {
		n.t.Fatal(err)
	}
}

func policySet(name string, g pb.Granularity) *pb.Resource {
	return &pb.Resource{Name: name, Kind: &pb.Resource_PolicySet{PolicySet: &pb.PolicySet{
		Policies: []string{"claims/" + name}, Granularity: g,
		Rules: []*pb.Rule{{Index: 1}}, Prefixes: []*pb.Prefix{{Address: make([]byte, 16), Rule: 1}},
	}}}
}

func podConfig(name, set string, initial lattice.Label) *pb.Resource {
	uid := name + "-uid"
	return &pb.Resource{Name: "pod/" + uid, Kind: &pb.Resource_Pod{Pod: &pb.Pod{
		Uid: uid, Namespace: "claims", Name: name, PolicySet: set, Initial: initial.Proto(),
	}}}
}

func namespaceDefault(set string) *pb.Resource {
	return &pb.Resource{Name: "ns/claims", Kind: &pb.Resource_NamespaceDefault{NamespaceDefault: &pb.NamespaceDefault{
		Namespace: "claims", PolicySet: set, Initial: secret.Proto(),
	}}}
}

var secret = lattice.Label{Secrecy: 192, Compartments: 1}

// attach connects a wire proxy that does not confirm anything on its own.
func (n *node) attach() *wireSession {
	s := &wireSession{cancel: func() {}, changed: make(chan struct{}, 1), sent: map[string]*pb.Resource{}}
	n.wireAttached(s)
	return s
}

// confirm answers for the last version of a pod.
func (n *node) confirm(p *testPod) {
	n.podState(&pb.PodState{Name: "pod/" + p.uid, State: pb.PodState_STATE_LISTENING, Generation: n.pods()[p.uid].resource.GetPod().GetGeneration()})
}

func (n *node) release(p *testPod) {
	n.podState(&pb.PodState{Name: "pod/" + p.uid, State: pb.PodState_STATE_RELEASED})
}

func (n *node) pods() map[string]*pod { return n.Agent.registry.pods }

// entry returns the kernel entry of a pod. The result is false also for a pending pod.
func (n *node) entry(p *testPod) (datapath.Pod, bool) {
	n.t.Helper()
	pods, err := n.datapath.Pods()
	if err != nil {
		n.t.Fatal(err)
	}
	e, ok := pods[p.id]
	return e, ok && e.Flags&datapath.Pending == 0
}

func (n *node) registered(step string, p *testPod, want bool) datapath.Pod {
	n.t.Helper()
	e, ok := n.entry(p)
	if ok != want {
		n.t.Fatalf("%s: the pod %s is registered = %t, want %t", step, p.uid, ok, want)
	}
	return e
}

func (n *node) policy(name string) uint32 {
	n.t.Helper()
	set := n.Agent.registry.policies[name]
	if set == nil {
		n.t.Fatalf("the policy set %s has no ID", name)
	}
	return set.id
}

// governed returns a pod that the proxy confirmed.
func (n *node) governed(name, set string, ips ...string) *testPod {
	n.t.Helper()
	p := n.pod(name, ips...)
	n.set(podConfig(name, set, secret))
	n.step(0)
	n.confirm(p)
	n.step(0)
	n.registered("after the confirmation", p, true)
	return p
}

func (n *node) peers() map[netip.Addr]datapath.Peer {
	n.t.Helper()
	peers, err := n.datapath.Peers()
	if err != nil {
		n.t.Fatal(err)
	}
	return peers
}

func TestNewPodWaitsForWire(t *testing.T) {
	n := newNode(t)
	p := n.pod("a", "10.0.0.2", "fd00::2")
	n.set(policySet("set/1", pb.Granularity_GRANULARITY_SANDBOX), podConfig("a", "set/1", secret))
	n.step(0)
	n.registered("without a proxy", p, false)

	s := n.attach()
	n.step(0)
	n.registered("without a confirmation", p, false)
	var order []string
	for _, d := range n.wireDeltas(s) {
		for _, r := range d.Upserts {
			order = append(order, r.Name)
		}
	}
	if want := []string{"set/1", "pod/" + p.uid}; !cmp.Equal(order, want) {
		t.Errorf("the proxy gets %v, want %v", order, want)
	}
	current := n.pods()[p.uid]
	if got := n.datapath.Label(current.slot); got != secret {
		t.Errorf("the label before the registration is %v, want %v", got, secret)
	}
	n.podState(&pb.PodState{Name: "pod/" + p.uid, State: pb.PodState_STATE_LISTENING, Generation: current.resource.GetPod().Generation - 1})
	n.step(time.Hour)
	n.registered("after the confirmation of an older version", p, false)
	if got := testutil.ToFloat64(n.metrics.echoTimeouts); got != 1 {
		t.Errorf("the timeouts are %v, want 1", got)
	}
	if got := testutil.ToFloat64(n.events.events.WithLabelValues("KIND_UNREGISTERED", "true")); got != 1 {
		t.Errorf("the events for a pod without a network are %v, want 1", got)
	}

	n.confirm(p)
	n.step(time.Hour)
	want := datapath.Pod{Slot: current.slot, Policy: n.policy("set/1"), NodeNetns: current.sandbox.nodeNetns}
	if got := n.registered("after the confirmation", p, true); got != want || got.NodeNetns == 0 {
		t.Errorf("the entry is %+v, want %+v with the network namespace of the node", got, want)
	}
	local := datapath.Peer{Slot: current.slot}
	if diff := cmp.Diff(map[netip.Addr]datapath.Peer{netip.MustParseAddr("10.0.0.2"): local, netip.MustParseAddr("fd00::2"): local}, n.peers(), cmp.Comparer(func(a, b netip.Addr) bool { return a == b })); diff != "" {
		t.Errorf("the addresses differ (-want +got):\n%s", diff)
	}
}

// A new pod waits for the controller, also in the short time between two streams.
func TestUnknownPod(t *testing.T) {
	n := newNode(t)
	n.set(policySet("set/all", pb.Granularity_GRANULARITY_SANDBOX), namespaceDefault("set/all"))
	n.controllerLost()
	p := n.pod("a", "10.0.0.2")
	n.attach()
	n.step(unknownPodDelay - time.Second)
	if n.pods()[p.uid].resource != nil {
		t.Fatal("the pod got the default of its namespace before the end of the delay")
	}
	n.step(time.Minute)
	if got := n.pods()[p.uid].resource.GetPod().GetPolicySet(); got != "set/all" {
		t.Errorf("the policy set after the delay is %q, want set/all", got)
	}

	other := n.pod("b", "10.0.0.3")
	n.set(namespaceDefault(""))
	n.confirm(p)
	n.step(time.Hour)
	n.registered("a new pod while the policies are not valid", other, false)
	n.registered("a pod that has its last valid policies", p, false)
}

func TestUngovernedPodDoesNotWait(t *testing.T) {
	n := newNode(t)
	n.set(podConfig("a", "", lattice.Bottom))
	p, unknown := n.pod("a", "10.0.0.2"), n.pod("b", "10.0.0.3")
	n.step(0)
	if e := n.registered("without a policy and a proxy", p, true); e.Policy != 0 || e.NodeNetns != 0 {
		t.Errorf("the entry is %+v, want no policy set", e)
	}
	n.registered("before the controller sends the pod", unknown, false)
	n.step(time.Minute)
	n.registered("without an answer from the controller", unknown, true)
	if peers := n.peers(); len(peers) != 0 {
		t.Errorf("the governed addresses are %v, want none", peers)
	}
}

func TestGovernedPodDoesNotWaitWithAllow(t *testing.T) {
	n := newNode(t, func(o *Options) { o.BlockUnregistered = false })
	n.set(policySet("set/1", pb.Granularity_GRANULARITY_SANDBOX), podConfig("a", "set/1", secret))
	p := n.pod("a", "10.0.0.2")
	n.step(0)
	if e := n.registered("without a proxy", p, true); e.Policy != n.policy("set/1") {
		t.Errorf("the entry is %+v, want the policy set of the pod", e)
	}
}

// Without the address of a pod, the kernel can lose the label of a packet.
func TestPodWithoutAddress(t *testing.T) {
	n := newNode(t)
	n.set(policySet("set/1", pb.Granularity_GRANULARITY_SANDBOX), podConfig("a", "set/1", secret), podConfig("b", "", lattice.Bottom))
	n.attach()
	p, open := n.pod("a", "10.0.0.2", "not an address"), n.pod("b", "not an address")
	n.step(0)
	n.confirm(p)
	n.step(0)
	n.registered("without its second address", p, false)

	n.registered("without a policy", open, true)
	n.set(podConfig("b", "set/1", secret))
	n.step(0)
	n.confirm(open)
	n.step(0)
	if e := n.registered("with its first policy", open, true); e.Policy != n.policy("set/1") {
		t.Errorf("the entry of a pod with a network is %+v, want the policy set", e)
	}
}

// The addresses of a pod in the host network belong to the node.
func TestHostNetworkPod(t *testing.T) {
	n := newNode(t)
	n.set(policySet("set/1", pb.Granularity_GRANULARITY_LEASE), podConfig("a", "set/1", secret))
	n.attach()
	p := n.pod("a", "10.0.0.2")
	n.runtime.sandboxes[p.sandbox].Status.Linux = &cri.LinuxPodSandboxStatus{Namespaces: &cri.Namespace{Options: &cri.NamespaceOption{Network: cri.NamespaceMode_NODE}}}
	n.step(0)
	n.confirm(p)
	n.step(0)
	want := datapath.Pod{Slot: n.pods()[p.uid].slot, Policy: n.policy("set/1"), Flags: datapath.LeaseScope}
	if e := n.registered("after the confirmation", p, true); e != want || len(n.peers()) != 0 || n.pods()[p.uid].steered != (steering{}) {
		t.Errorf("the entry is %+v with the addresses %v and the steering %+v, want only %+v", e, n.peers(), n.pods()[p.uid].steered, want)
	}
}

func TestReuseTimeWaitPorts(t *testing.T) {
	n := newNode(t)
	setting := func(netns string) string {
		t.Helper()
		out, err := exec.CommandContext(t.Context(), "nsenter", "--net="+netns, "cat", "/proc/sys/net/ipv4/tcp_tw_reuse").Output()
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(string(out))
	}
	const node = "/proc/self/ns/net"
	before := setting(node)
	n.set(policySet("set/1", pb.Granularity_GRANULARITY_SANDBOX), podConfig("open", "", lattice.Bottom))
	n.attach()
	open, older := n.pod("open", "10.0.0.2"), n.governed("older", "set/1", "10.0.0.3")
	initial := setting(open.netns)
	if got := setting(older.netns); got != initial || initial == "1" {
		t.Fatalf("without the option: tcp_tw_reuse = %s, want %s", got, initial)
	}

	n.opts.ReuseTimeWaitPorts = true
	n.restart()
	n.attach()
	newer := n.governed("newer", "set/1", "10.0.0.4")
	for name, tt := range map[string]struct{ netns, want string }{
		"older pod": {older.netns, "1"}, "newer pod": {newer.netns, "1"}, "pod without a policy": {open.netns, initial}, "node": {node, before},
	} {
		if got := setting(tt.netns); got != tt.want {
			t.Errorf("%s: tcp_tw_reuse = %s, want %s", name, got, tt.want)
		}
	}
}

func TestPolicyChange(t *testing.T) {
	n := newNode(t)
	n.set(policySet("set/1", pb.Granularity_GRANULARITY_SANDBOX), policySet("set/2", pb.Granularity_GRANULARITY_SANDBOX))
	n.attach()
	p := n.governed("a", "set/1", "10.0.0.2")
	old := n.policy("set/1")

	n.set(podConfig("a", "set/2", secret))
	n.step(time.Second)
	n.step(3900 * time.Millisecond)
	if e := n.registered("before the timeout", p, true); e.Policy != old {
		t.Errorf("the policy set changed before the confirmation of the proxy")
	}
	n.step(4 * time.Second)
	if e := n.registered("after the timeout", p, true); e.Policy != n.policy("set/2") {
		t.Errorf("a proxy without an answer stops the new policy set")
	}

	sets := func() []uint32 {
		ids, err := n.datapath.Policies()
		if err != nil {
			t.Fatal(err)
		}
		return ids
	}
	n.step(4*time.Second + policyGrace - time.Millisecond)
	if !slices.Contains(sets(), old) {
		t.Error("the old policy set is gone before 30 seconds")
	}
	n.step(4*time.Second + policyGrace)
	if slices.Contains(sets(), old) {
		t.Error("the old policy set stays after 30 seconds")
	}
}

func TestClosedPolicySet(t *testing.T) {
	n := newNode(t)
	if !n.caps.TaskScope {
		t.Skip("the kernel does not support TaskScope")
	}
	open, closed := policySet("set/open", pb.Granularity_GRANULARITY_SANDBOX), policySet("set/closed", pb.Granularity_GRANULARITY_TASK)
	closed.GetPolicySet().Rules = []*pb.Rule{{Index: 1}, {Index: 2, OpaqueAudit: &pb.Guard{Closed: true}}}
	n.set(open, closed)
	n.attach()
	p := n.governed("a", "set/closed", "10.0.0.2")
	if e := n.registered("closed", p, true); e.Flags != datapath.Closed|datapath.TaskScope {
		t.Errorf("the flags of the entry = %#x", e.Flags)
	}
	n.set(podConfig("a", "set/open", secret))
	n.step(time.Second)
	if e := n.registered("before the answer of the proxy", p, true); e.Flags != datapath.Closed|datapath.TaskScope|datapath.TaskJoin {
		t.Errorf("the flags of the entry with the old policy set = %#x", e.Flags)
	}
	n.confirm(p)
	n.step(2 * time.Second)
	if e := n.registered("open", p, true); e.Flags != datapath.TaskScope|datapath.TaskJoin {
		t.Errorf("the flags of the entry with the new policy set = %#x", e.Flags)
	}
}

func TestScopeChange(t *testing.T) {
	n := newNode(t)
	if !n.caps.TaskScope {
		t.Skip("the kernel does not support TaskScope")
	}
	n.set(
		policySet("set/pod", pb.Granularity_GRANULARITY_SANDBOX), policySet("set/task", pb.Granularity_GRANULARITY_TASK),
		policySet("set/lease", pb.Granularity_GRANULARITY_LEASE),
	)
	n.attach()
	p := n.governed("a", "set/pod", "10.0.0.2")
	expect := func(step, set string, flags uint32) {
		t.Helper()
		if e := n.registered(step, p, true); e.Policy != n.policy(set) || e.Flags != flags {
			t.Errorf("%s: the entry has the policy set %d and the flags %#x, want %d and %#x", step, e.Policy, e.Flags, n.policy(set), flags)
		}
	}
	both := datapath.TaskScope | datapath.TaskJoin

	n.set(podConfig("a", "set/task", secret))
	n.step(time.Second)
	expect("before the proxy knows of TaskScope", "set/pod", both)
	n.step(4 * time.Second)
	expect("the proxy does not answer", "set/task", both)
	n.confirm(p)
	n.step(5 * time.Second)
	expect("the proxy uses TaskScope", "set/task", datapath.TaskScope)
	n.attach() // A new proxy knows the scope from its start.
	n.step(6 * time.Second)
	expect("a new proxy", "set/task", datapath.TaskScope)
	n.confirm(p)

	n.set(podConfig("a", "set/lease", secret))
	n.step(7 * time.Second)
	expect("the proxy still uses TaskScope", "set/task", both)
	n.confirm(p)
	n.step(8 * time.Second)
	expect("LeaseScope", "set/lease", both|datapath.LeaseScope)
}

// The preemption mode can change before the agent starts again.
func TestLeaveTaskScopeWithoutHooks(t *testing.T) {
	n := newNode(t)
	if !n.caps.TaskScope || n.caps.SkipsHooks {
		t.Skip("the kernel does not support TaskScope")
	}
	n.set(policySet("set/task", pb.Granularity_GRANULARITY_TASK))
	n.attach()
	p := n.governed("a", "set/task", "10.0.0.2")
	for _, skips := range []bool{false, true} {
		n.caps.SkipsHooks = skips
		n.limitScope(n.Agent.registry.policies["set/task"].resource.GetPolicySet()) // as in recoverConfig
		n.step(time.Second)
		n.confirm(p)
		n.step(time.Second)
		if e := n.registered("in TaskScope", p, true); (e.Flags == datapath.TaskScope) == skips {
			t.Errorf("the kernel can skip a hook = %t: the entry of the pod is %+v", skips, e)
		}
		if got := n.capabilities(); got.TaskScope == skips || got.SkipsHooks != skips {
			t.Errorf("the kernel can skip a hook = %t: the capabilities are %v", skips, got)
		}
	}
}

// The proxy and the kernel must use the same scope on a kernel without TaskScope.
func TestTaskScopeWithoutSupport(t *testing.T) {
	expect := func(step string, a *Agent) {
		t.Helper()
		if got := a.registry.policies["set/task"].resource.GetPolicySet().Granularity; got != pb.Granularity_GRANULARITY_SANDBOX {
			t.Errorf("%s: the scope is %v, want SandboxScope", step, got)
		}
	}
	saved := policySet("set/task", pb.Granularity_GRANULARITY_TASK)
	saved.GetPolicySet().KernelId = 1
	a := newTestAgent()
	a.registry.policies = map[string]*policy{}
	if err := a.recoverConfig([]*pb.Resource{saved}, nil, []uint32{1}, map[uint32]bool{}); err != nil {
		t.Fatal(err)
	}
	expect("a saved policy set", a)

	n := newNode(t)
	n.caps.TaskScope = false
	n.set(policySet("set/task", pb.Granularity_GRANULARITY_TASK))
	n.attach()
	p := n.governed("a", "set/task", "10.0.0.2")
	expect("a new policy set", n.Agent)
	if e, _ := n.entry(p); e.Flags != 0 {
		t.Errorf("the entry has the flags %#x, want 0", e.Flags)
	}
}

// The address of a removed pod must never give its label to the next pod.
func TestAddressReuse(t *testing.T) {
	const ip = "10.0.0.2"
	addr := netip.MustParseAddr(ip)
	for _, together := range []bool{true, false} {
		name := "new_pod_before_removal"
		if together {
			name = "new_pod_with_removal"
		}
		t.Run(name, func(t *testing.T) {
			n := newNode(t)
			n.set(policySet("set/1", pb.Granularity_GRANULARITY_SANDBOX))
			s := n.attach()
			first := n.governed("first", "set/1", ip)
			n.wireDeltas(s)
			slot := n.pods()[first.uid].slot
			expect := func(step string, want uint32) {
				t.Helper()
				if got := n.peers()[addr]; got.Slot != want {
					t.Errorf("%s: the address has the slot %d, want %d", step, got.Slot, want)
				}
			}
			expect("first pod", slot)

			// The runtime gives the address free before the kubelet removes the cgroup.
			delete(n.runtime.sandboxes, first.sandbox)
			if together {
				n.remove(first)
			} else {
				// The kernel can still send data that the pod wrote before its end.
				n.step(0)
				expect("stopped pod", slot)
			}
			second := n.governed("second", "set/1", ip)
			next := n.pods()[second.uid].slot
			if next == slot {
				t.Fatalf("the new pod has the reserved slot %d", slot)
			}
			for range 20 { // The order of a map is random.
				n.Agent.registry.config = newConfig(n.config)
				n.step(0)
				expect("both pods", next)
			}
			if !together {
				n.remove(first)
				n.step(0)
				expect("after the removal", next)
			}
			n.registered("the removed pod", first, false)

			reserved := func(step string, want bool) {
				t.Helper()
				if _, ok := n.pods()[first.uid]; ok != want {
					t.Errorf("%s: the slot is reserved = %t, want %t", step, ok, want)
				}
			}
			n.step(time.Hour)
			reserved("before the proxy released it", true)
			removed := false
			for _, d := range n.wireDeltas(s) {
				removed = removed || slices.Contains(d.Removed, "pod/"+first.uid)
			}
			if !removed {
				t.Error("the proxy does not know that the pod is gone")
			}
			n.release(first)
			n.step(time.Second)
			reserved("in the first minute", true)
			n.step(time.Hour)
			reserved("later", false)
		})
	}
}

func TestPeers(t *testing.T) {
	n := newNode(t)
	peer := func(ip string, geneve bool) *pb.Resource {
		return &pb.Resource{Name: "peer/" + ip, Kind: &pb.Resource_Peer{Peer: &pb.Peer{Ip: ip, Geneve: geneve}}}
	}
	service := func(name string, ips, geneve []string) *pb.Resource {
		return &pb.Resource{Name: "service/" + name, Kind: &pb.Resource_Service{Service: &pb.Service{ClusterIps: ips, GeneveIps: geneve}}}
	}
	expect := func(step string, want map[string]datapath.Peer) {
		t.Helper()
		n.step(0)
		got := map[string]datapath.Peer{}
		for a, p := range n.peers() {
			got[a.String()] = p
		}
		if diff := cmp.Diff(want, got); diff != "" {
			t.Errorf("%s: the addresses differ (-want +got):\n%s", step, diff)
		}
	}
	n.set(peer("10.0.1.1", false), peer("10.0.1.2", true), service("one", []string{"10.1.0.1", "fd01::1"}, []string{"fd01::1"}), service("two", []string{"10.0.1.2"}, nil))
	expect("first configuration", map[string]datapath.Peer{
		"10.0.1.1": {}, "10.0.1.2": {Geneve: true}, "10.1.0.1": {Service: true}, "fd01::1": {Service: true, Geneve: true},
	})
	delete(n.config, "peer/10.0.1.2")
	n.set(peer("10.0.1.1", true), service("one", []string{"10.1.0.1"}, []string{"10.1.0.1"}))
	expect("changes", map[string]datapath.Peer{
		"10.0.1.1": {Geneve: true}, "10.0.1.2": {Service: true}, "10.1.0.1": {Service: true, Geneve: true},
	})
	n.restart()
	n.set()
	expect("a new agent", map[string]datapath.Peer{
		"10.0.1.1": {Geneve: true}, "10.0.1.2": {Service: true}, "10.1.0.1": {Service: true, Geneve: true},
	})
}

// A file in a volume gives its label at the first open. The pod gets the label directly
// if a container could have read the file before the kernel saw it.
func TestVolumeLabel(t *testing.T) {
	label := lattice.Label{Secrecy: 100}
	tests := []struct {
		name  string
		mount volumeMount // nil = tmpfs
		// change runs before the first step of the agent, or before a second one.
		change func(n *node, p *testPod, open func())
		later  bool
		want   lattice.Label // before the first open
	}{
		{name: "new_pod", want: lattice.Bottom},
		{name: "btrfs_subvolume", mount: btrfsSubvolume, want: lattice.Bottom},
		{name: "hook_that_the_kernel_can_skip", change: func(n *node, _ *testPod, _ func()) { n.caps.SkipsHooks = true }, want: label},
		{name: "directory_of_the_node", mount: func(t *testing.T, dir string) string {
			bindMount(t, t.TempDir(), dir)
			return dir
		}, want: label},
		{name: "file_system_in_the_volume", mount: func(t *testing.T, dir string) string {
			nested := filepath.Join(tmpfs(t, dir), "nested")
			if err := os.Mkdir(nested, 0o755); err != nil {
				t.Fatal(err)
			}
			return tmpfs(t, nested)
		}, want: label},
		{name: "other_volume_with_the_name", mount: func(t *testing.T, dir string) string {
			other := filepath.Join(filepath.Dir(filepath.Dir(dir)), "vendor~driver", filepath.Base(dir))
			if err := os.MkdirAll(other, 0o755); err != nil {
				t.Fatal(err)
			}
			tmpfs(t, other)
			return tmpfs(t, dir)
		}, want: label},
		{name: "container", change: func(n *node, p *testPod, _ func()) {
			n.runtime.addContainer(p, cri.ContainerState_CONTAINER_CREATED)
		}, want: label},
		{name: "runtime_error", change: func(n *node, _ *testPod, _ func()) { n.runtime.err = errors.New("no runtime") }, want: label},
		{name: "open_during_the_check", change: func(n *node, _ *testPod, open func()) { n.runtime.onList = open }, want: label},
		{
			name: "container_after_the_check", later: true, want: lattice.Bottom,
			change: func(n *node, p *testPod, _ func()) {
				n.runtime.addContainer(p, cri.ContainerState_CONTAINER_CREATED)
			},
		},
		{name: "restart", change: func(n *node, _ *testPod, _ func()) { n.restart(); n.attach() }, later: true, want: lattice.Bottom},
		{
			name: "new_label_after_the_check", later: true, want: lattice.Label{Secrecy: 50},
			change: func(n *node, _ *testPod, _ func()) { n.set(podWithVolume("a", "set/1", lattice.Label{Secrecy: 50})) },
		},
		{
			name: "new_label_after_a_restart", later: true, want: lattice.Label{Secrecy: 50},
			change: func(n *node, _ *testPod, _ func()) {
				n.restart()
				n.set(podWithVolume("a", "set/1", lattice.Label{Secrecy: 50}))
				n.attach()
			},
		},
		{
			name: "restart_with_a_container", later: true, want: label,
			change: func(n *node, p *testPod, _ func()) {
				n.runtime.sandboxes[p.sandbox] = p.status("a", "10.0.0.2")
				n.step(0)
				n.runtime.addContainer(p, cri.ContainerState_CONTAINER_CREATED)
				n.restart()
				n.attach()
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			n := newNode(t)
			n.set(policySet("set/1", pb.Granularity_GRANULARITY_SANDBOX), podWithVolume("a", "set/1", label))
			n.attach()
			p := makePod(t, n.opts, "a")
			if tt.mount == nil {
				tt.mount = tmpfs
			}
			open := n.volume(p, tt.mount)
			n.step(0)
			if _, held := n.held(p); held {
				t.Error("the pod has an entry before the kubelet makes its sandbox")
			}
			for _, dir := range []string{"sandbox", "container"} {
				if err := os.Mkdir(filepath.Join(p.cgroup, dir), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			if tt.later {
				n.step(0)
			}
			if tt.change != nil {
				tt.change(n, p, open)
			}
			n.step(0)
			entry, held := n.held(p)
			if !held || n.pods()[p.uid].registered {
				t.Fatal("the pod is not pending")
			}
			if got := n.datapath.Label(entry.Slot); got != tt.want {
				t.Errorf("the label is %v before the first open, want %v", got, tt.want)
			}
			open()
			if got := n.datapath.Label(entry.Slot); got != label {
				t.Errorf("the label is %v after the first open, want %v", got, label)
			}
			n.runtime.sandboxes[p.sandbox] = p.status("a", "10.0.0.2")
			n.step(0)
			n.registered("without a confirmation", p, false)
			n.confirm(p)
			n.step(0)
			if e := n.registered("after the confirmation", p, true); e.Slot != entry.Slot || e.NodeNetns == 0 {
				t.Errorf("the entry is %+v, want the slot %d and the network namespace of the node", e, entry.Slot)
			}
		})
	}
}

func TestPendingPodEnds(t *testing.T) {
	n := newNode(t)
	n.set(policySet("set/1", pb.Granularity_GRANULARITY_SANDBOX), podConfig("a", "set/1", secret))
	n.attach()
	p := n.pod("a", "10.0.0.2")
	n.step(0)
	if _, held := n.held(p); !held {
		t.Fatal("the pod is not pending")
	}
	n.remove(p)
	n.step(0)
	if e, held := n.held(p); held {
		t.Errorf("the kernel has the entry %+v of a pod that ended", e)
	}
}

// The kernel did not see the files that a pod without a policy opened.
func TestVolumeLabelOfFirstPolicy(t *testing.T) {
	n := newNode(t)
	label := lattice.Label{Secrecy: 100}
	n.set(policySet("set/1", pb.Granularity_GRANULARITY_SANDBOX), podWithVolume("a", "", label))
	n.attach()
	p := n.pod("a", "10.0.0.2")
	n.volume(p, tmpfs)
	n.step(0)
	slot := n.registered("without a policy", p, true).Slot
	if got := n.datapath.Label(slot); got != lattice.Bottom {
		t.Errorf("the label is %v without a policy, want none", got)
	}
	n.set(podWithVolume("a", "set/1", label))
	n.step(0)
	if e := n.registered("with a policy that the proxy did not confirm", p, true); e.Policy != 0 {
		t.Errorf("the entry is %+v, want no policy", e)
	}
	if got := n.datapath.Label(slot); got != label {
		t.Errorf("the label is %v with a policy, want %v", got, label)
	}
}

var _ = [1]int{}[maxNamespaceEntries-2*limits.MaxEntries]

// largeSet has more than a fifth of the entries that the rules map of a node can have.
func largeSet(namespace, name string) *pb.Resource {
	r := policySet(name, pb.Granularity_GRANULARITY_SANDBOX)
	set := r.GetPolicySet()
	set.Policies, set.Prefixes = []string{namespace + "/p"}, make([]*pb.Prefix, 60_000)
	for i := range set.Prefixes {
		address := netip.AddrFrom4([4]byte{10, 1, byte(i >> 8), byte(i)}).As16()
		set.Prefixes[i] = &pb.Prefix{Address: address[:], Length: 128, Rule: 1}
	}
	return r
}

// change replaces the policy set of pods in the configuration.
func (n *node) change(set *pb.Resource, old string, pods ...string) {
	delete(n.config, old)
	resources := []*pb.Resource{set}
	for _, name := range pods {
		resources = append(resources, podConfig(name, set.Name, lattice.Bottom))
	}
	n.set(resources...)
}

// A user who changes a large policy many times must not use the space of the policies
// in a different namespace.
func TestPolicySpaceOfNamespace(t *testing.T) {
	n := newNode(t)
	n.attach()
	a := n.pod("a", "10.0.0.2")
	for i, name := range []string{"v1", "v2", "v3", "v4", "v5"} {
		n.change(largeSet("claims", name), "v"+strconv.Itoa(i), "a")
		n.step(0)
		n.confirm(a)
		n.step(0)
	}
	other := podConfig("b", "w1", lattice.Bottom)
	other.GetPod().Namespace = "other"
	n.set(largeSet("other", "w1"), other)
	b := n.pod("b", "10.0.0.3")
	n.step(0)
	n.confirm(b)
	n.step(0)
	if e := n.registered("in a different namespace", b, true); e.Policy != n.policy("w1") {
		t.Errorf("the entry in a different namespace is %+v, want the policy set w1", e)
	}
	if e := n.registered("without space", a, true); e.Policy != n.policy("v2") {
		t.Errorf("the entry of a pod that runs is %+v, want the last policy set with space", e)
	}

	n.set(podConfig("c", "v5", lattice.Bottom))
	c := n.pod("c", "10.0.0.4")
	n.step(0)
	n.registered("a new pod without space", c, false)
	n.step(policyGrace)
	n.step(policyGrace)
	n.confirm(a)
	n.confirm(c)
	n.step(policyGrace)
	for _, p := range []*testPod{a, c} {
		if e := n.registered("after the end of an old set", p, true); e.Policy != n.policy("v5") {
			t.Errorf("the entry of %s is %+v, want the policy set v5", p.uid, e)
		}
	}
}

// The proxy did not confirm v2 before v3 arrives. No pod can keep v2, because v3 needs
// its space.
func TestPolicySpaceOfUnconfirmedSet(t *testing.T) {
	n := newNode(t)
	n.attach()
	a := n.pod("a", "10.0.0.2")
	n.change(largeSet("claims", "v1"), "", "a")
	n.step(0)
	n.confirm(a)
	n.step(0)
	n.change(largeSet("claims", "v2"), "v1", "a", "b")
	b := n.pod("b", "10.0.0.3")
	n.step(0)
	n.change(largeSet("claims", "v3"), "v2", "a", "b")
	for _, after := range []time.Duration{0, 0, policyGrace, policyGrace} {
		n.step(after)
	}
	n.confirm(a)
	n.confirm(b)
	n.step(policyGrace)
	for _, p := range []*testPod{a, b} {
		if e := n.registered("after the end of the unconfirmed set", p, true); e.Policy != n.policy("v3") {
			t.Errorf("the entry of %s is %+v, want the policy set v3", p.uid, e)
		}
	}
}

// After a restart without the saved configuration, only the kernel knows the policy set.
func TestUnknownPolicyStays(t *testing.T) {
	n := newNode(t)
	n.attach()
	n.set(policySet("v1", pb.Granularity_GRANULARITY_SANDBOX), podConfig("a", "v1", lattice.Bottom))
	p := n.pod("a", "10.0.0.2")
	n.step(0)
	n.confirm(p)
	n.step(0)
	want := n.registered("before the restart", p, true)
	if err := os.Remove(filepath.Join(n.opts.StateDir, configFile)); err != nil {
		t.Fatal(err)
	}
	n.restart()
	n.set(podConfig("a", "missing", lattice.Bottom))
	n.step(0)
	n.step(time.Hour)
	if got := n.registered("without its new policy set", p, true); got != want || got.Policy == 0 {
		t.Errorf("the entry is %+v, want %+v", got, want)
	}
}

func TestNewContainerWithoutPolicySpace(t *testing.T) {
	n, p, config := attestedPod(t)
	n.step(0)
	n.step(0)
	n.confirm(p)
	n.step(0)
	n.registered("before the change", p, true)
	if !n.attested(p) {
		t.Fatal("the declassifier is not attested")
	}
	for _, name := range []string{"v1", "v2", "v3"} {
		config = proto.CloneOf(config)
		config.GetPod().PolicySet = name
		n.set(largeSet("claims", name), config)
		n.step(0)
		n.confirm(p)
		n.step(0)
	}
	n.newContainer(t.Context(), p.cgroup)
	if n.attested(p) {
		t.Error("the declassifier is attested with the images from before the new container")
	}
}

var goodImage = "sha256:" + strings.Repeat("a", 64)

// attestedPod makes a declassifier with an image of its binding.
func attestedPod(t *testing.T) (n *node, p *testPod, config *pb.Resource) {
	t.Helper()
	n = newNode(t)
	config = podConfig("a", "set/1", lattice.Bottom)
	config.GetPod().Binding, config.GetPod().ServiceAccount = "claims/b", "sa"
	n.set(
		policySet("set/1", pb.Granularity_GRANULARITY_SANDBOX), config,
		&pb.Resource{Name: "binding/claims/b", Kind: &pb.Resource_Binding{Binding: &pb.DeclassifierBinding{
			Namespace: "claims", Name: "b", ServiceAccount: "sa", ImageDigests: []string{goodImage},
		}}},
	)
	n.attach()
	p = n.pod("a", "10.0.0.2")
	n.container(p, goodImage)
	return n, p, config
}

func (n *node) attested(p *testPod) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.Agent.registry.view["pod/"+p.uid].GetPod().GetAttested()
}

func TestNewContainerWithoutBinding(t *testing.T) {
	n, p, config := attestedPod(t)
	n.step(0)
	n.step(0)
	if !n.attested(p) {
		t.Fatal("the declassifier is not attested")
	}
	n.set(podConfig("a", "set/1", lattice.Bottom))
	n.step(0)
	n.newContainer(t.Context(), p.cgroup)
	n.set(config)
	n.reconcile(t.Context(), n.start)
	if n.attested(p) {
		t.Error("the images from before the new container attested the pod")
	}
}

// A new container can have an image that is not in the binding. The wire proxy must know
// that before the runtime answers.
func TestNewContainerOfDeclassifier(t *testing.T) {
	tests := []struct {
		name string
		lost bool // the kernel lost the event of the new cgroup
	}{{"event", false}, {"lost_event", true}}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			n, p, _ := attestedPod(t)
			wait := func(what string, want bool) {
				t.Helper()
				for end := time.Now().Add(3 * time.Second); n.attested(p) != want; time.Sleep(time.Millisecond) {
					if time.Now().After(end) {
						t.Fatalf("%s: the pod is attested = %t, want %t", what, !want, want)
					}
				}
			}
			ctx, cancel := context.WithCancel(t.Context())
			var g errgroup.Group
			t.Cleanup(func() {
				cancel()
				if err := g.Wait(); err != nil {
					t.Error(err)
				}
			})
			blocked, answer := make(chan struct{}, 100), make(chan struct{})
			var block atomic.Bool
			n.runtime.onList = func() {
				if block.Load() {
					blocked <- struct{}{}
					<-answer
				}
			}
			g.Go(func() error { return n.watch(ctx, n.watcher) })
			g.Go(func() error { return n.loop(ctx, n.watcher) })
			wait("at the start", true)

			// This answer of the runtime does not have the new container.
			block.Store(true)
			n.rescan()
			<-blocked
			if tt.lost {
				n.watcher.Errors <- fsnotify.ErrEventOverflow
			} else if err := os.Mkdir(filepath.Join(p.cgroup, "new"), 0o755); err != nil {
				t.Fatal(err)
			}
			wait("while the runtime does not answer", false)
			answer <- struct{}{}
			<-blocked
			if n.attested(p) {
				t.Error("an old answer of the runtime attested the pod")
			}
			block.Store(false)
			close(answer)
			wait("after a new answer of the runtime", true)
		})
	}
}

// The agent must end the attestation also if it cannot complete the change of the pod.
func TestAttestationEnds(t *testing.T) {
	tests := []struct {
		name   string
		change func(n *node, p *testPod, config *pb.Resource)
	}{
		{"no_configuration", func(n *node, _ *testPod, config *pb.Resource) {
			delete(n.config, config.Name)
			n.set(namespaceDefault("")) // the policies of the namespace are not valid
			n.step(time.Hour)
		}},
		{"no_configuration_after_restart", func(n *node, _ *testPod, config *pb.Resource) {
			n.restart()
			delete(n.config, config.Name)
			n.set(namespaceDefault(""))
			n.step(time.Hour)
		}},
		{"configuration_not_valid", func(n *node, _ *testPod, config *pb.Resource) {
			config = proto.CloneOf(config)
			config.GetPod().ImageOverridden, config.GetPod().Initial = true, &pb.Label{Secrecy: 1000}
			n.set(config)
			n.step(0)
		}},
		{"new_container_while_the_kernel_fails", func(n *node, p *testPod, _ *pb.Resource) {
			n.datapath.Close() //nolint:errcheck // each call after this fails
			n.set(dictionary(2, map[string]uint32{"PII": 1}))
			n.newContainer(t.Context(), p.cgroup)
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			n, p, config := attestedPod(t)
			n.set(dictionary(1, map[string]uint32{"PII": 0}))
			for range 3 {
				n.step(0)
				n.confirm(p)
			}
			n.registered("before the change", p, true)
			if !n.attested(p) {
				t.Fatal("the declassifier is not attested")
			}
			tt.change(n, p, config)
			if n.attested(p) {
				t.Error("the declassifier is attested after the change")
			}
		})
	}
}

// A container can leave a file in an emptyDir for the next one, so each image that ran in the pod
// must be in the binding. The kubelet keeps only the last container that stopped.
func TestImageHistory(t *testing.T) {
	const other = "sha256:0000000000000000000000000000000000000000000000000000000000000000"
	see := func(n *node, p *testPod) {
		n.step(0)
		n.step(0)
		n.confirm(p)
		n.step(0)
	}
	replace := func(n *node, p *testPod, image string) {
		n.container(p, image)
		c := &n.runtime.containers
		*c = (*c)[max(0, len(*c)-2):]
	}
	tests := []struct {
		name string
		run  func(n *node, p *testPod, config *pb.Resource)
		want bool
	}{
		{"crashes", func(n *node, p *testPod, _ *pb.Resource) {
			for range 4 {
				replace(n, p, goodImage)
				see(n, p)
			}
		}, true},
		{"crashes_and_restarts_of_the_agent", func(n *node, p *testPod, _ *pb.Resource) {
			for range 4 {
				replace(n, p, goodImage)
				n.restart()
				n.attach()
				see(n, p)
			}
		}, true},
		{"crashes_and_restarts_of_the_agent_before_the_registration", func(n *node, p *testPod, _ *pb.Resource) {
			for range 4 {
				replace(n, p, goodImage)
				n.restart()
				n.attach()
				n.step(0)
				n.step(0)
			}
		}, true},
		{"other_image", func(n *node, p *testPod, _ *pb.Resource) {
			for _, image := range []string{other, goodImage, goodImage} {
				replace(n, p, image)
				see(n, p)
			}
		}, false},
		{"other_image_and_restart_of_the_agent", func(n *node, p *testPod, _ *pb.Resource) {
			replace(n, p, other)
			see(n, p)
			replace(n, p, goodImage)
			replace(n, p, goodImage)
			n.restart()
			n.attach()
		}, false},
		{"other_image_and_lost_state", func(n *node, p *testPod, config *pb.Resource) {
			for _, image := range []string{other, goodImage, goodImage} {
				replace(n, p, image)
				see(n, p)
			}
			if err := os.Remove(filepath.Join(n.opts.StateDir, configFile)); err != nil {
				t.Fatal(err)
			}
			n.restart()
			n.set(config)
			n.attach()
		}, false},
		{"other_image_that_the_agent_did_not_see", func(n *node, p *testPod, _ *pb.Resource) {
			for _, image := range []string{other, goodImage, goodImage} {
				replace(n, p, image)
			}
		}, false},
		{"other_image_before_the_binding", func(n *node, p *testPod, config *pb.Resource) {
			n.set(podConfig("a", "set/1", lattice.Bottom))
			see(n, p)
			for _, image := range []string{other, goodImage, goodImage} {
				replace(n, p, image)
				see(n, p)
			}
			n.set(config)
		}, false},
		{"other_image_in_an_old_sandbox", func(n *node, p *testPod, _ *pb.Resource) {
			n.container(p, other).PodSandboxId = "old"
		}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			n, p, config := attestedPod(t)
			n.step(0)
			n.step(0)
			if !n.attested(p) {
				t.Fatal("the declassifier is not attested")
			}
			tt.run(n, p, config)
			see(n, p)
			if got := n.attested(p); got != tt.want {
				t.Errorf("the pod is attested = %t, want %t", got, tt.want)
			}
		})
	}
}

// A user can change the image of a container many times, and the agent saves the history.
func TestImageHistoryLimit(t *testing.T) {
	n, p, _ := attestedPod(t)
	for i := range 2 * maxImages {
		n.container(p, fmt.Sprintf("sha256:%064x", i))
	}
	n.step(0)
	n.step(0)
	n.mu.Lock()
	defer n.mu.Unlock()
	h := n.Agent.registry.pods[p.uid].history
	if len(h.Images) != maxImages || h.Seen != maxImages || h.Made != 2*maxImages+1 {
		t.Errorf("the history has %d images, %d of %d containers, want %d images", len(h.Images), h.Seen, h.Made, maxImages)
	}
}

// The configuration and the wire proxy can wake the loop many times in a second.
func TestWakeDoesNotDelayScan(t *testing.T) {
	n := newNode(t)
	p := n.pod("a", "10.0.0.2")
	delete(n.runtime.sandboxes, p.sandbox) // the agent has to look for it again
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	const want = 5
	var scans atomic.Int32
	n.runtime.onScan = func() {
		if scans.Add(1) == want {
			cancel()
		}
	}
	go func() {
		for ctx.Err() == nil {
			n.trigger()
			time.Sleep(time.Millisecond)
		}
	}()
	if err := n.loop(ctx, n.watcher); err != nil {
		t.Fatal(err)
	}
	if got := scans.Load(); got < want {
		t.Errorf("the loop read the pods %d times, want %d", got, want)
	}
}

// A pod that ran before the programs keeps its network until the first configuration.
func TestOlderPod(t *testing.T) {
	n := nodeWithoutAgent(t)
	running, second, gone := n.pod("running", "192.0.2.2"), n.pod("second", "10.0.0.3"), n.pod("gone", "10.0.0.4")
	created, exited := n.pod("created", "10.0.0.5"), n.pod("exited", "10.0.0.6")
	n.volume(running, tmpfs)
	n.runtime.addContainer(running, cri.ContainerState_CONTAINER_RUNNING)
	n.runtime.addContainer(running, cri.ContainerState_CONTAINER_RUNNING)
	n.runtime.addContainer(second, cri.ContainerState_CONTAINER_EXITED)
	n.runtime.addContainer(second, cri.ContainerState_CONTAINER_RUNNING)
	n.runtime.addContainer(gone, cri.ContainerState_CONTAINER_RUNNING)
	n.runtime.addContainer(created, cri.ContainerState_CONTAINER_CREATED)
	n.runtime.addContainer(exited, cri.ContainerState_CONTAINER_EXITED)
	stop := n.traffic(running)

	noRuntime := errors.New("no runtime")
	n.runtime.err = noRuntime
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	if err := Run(ctx, n.opts, slog.New(slog.DiscardHandler)); err == nil {
		t.Error("the agent runs, but it does not know the pods that have a network")
	}
	n.runtime.err = nil

	// The first agent stops before the end of Load, and the next one finds other pods.
	n.boot(n.opts)
	if err := errors.Join(n.datapath.Close(), os.Remove(filepath.Join(n.opts.PinPath, "enforced"))); err != nil {
		t.Fatal(err)
	}
	n.remove(gone)
	n.boot(n.opts)
	want := map[uint64]datapath.Pod{running.id: {Slot: 1}, second.id: {Slot: 2}}
	if pods, err := n.datapath.Pods(); err != nil || !maps.Equal(pods, want) {
		t.Errorf("the kernel has the pods %v, %v, want %v", pods, err, want)
	}

	later := n.pod("later", "10.0.0.7")
	n.runtime.addContainer(later, cri.ContainerState_CONTAINER_RUNNING)
	n.runtime.err = noRuntime
	for _, step := range []string{"after the first start", "after a restart"} {
		n.step(time.Minute)
		for _, p := range []*testPod{running, second} {
			e := n.registered(step, p, true)
			if got := n.datapath.Label(e.Slot); e.Policy != 0 || got != lattice.Bottom {
				t.Errorf("%s: the entry of %s is %+v with the label %v, want no policy set and no label", step, p.uid, e, got)
			}
		}
		for _, p := range []*testPod{created, exited, later} {
			n.registered(step, p, false)
		}
		n.restart()
	}

	n.attach()
	n.set(policySet("set/1", pb.Granularity_GRANULARITY_SANDBOX), podWithVolume("running", "set/1", secret))
	n.step(0)
	e := n.registered("with a configuration that the proxy did not confirm", running, true)
	if got := n.datapath.Label(e.Slot); got != secret {
		t.Errorf("the label is %v, want the label %v of a volume that the pod could have read", got, secret)
	}
	stop()
	n.confirm(running)
	n.step(0)
	if e := n.registered("with a configuration", running, true); e.Policy != n.policy("set/1") || e.NodeNetns == 0 {
		t.Errorf("the entry is %+v with a configuration, want the policy set of the pod and the network namespace of the node", e)
	}
}

// The saved configuration stays if only the pins are gone. The labels are then new.
func TestRestartWithoutPins(t *testing.T) {
	n := newNode(t)
	n.set(policySet("set/1", pb.Granularity_GRANULARITY_SANDBOX))
	n.attach()
	p := n.governed("a", "set/1", "10.0.0.2")
	n.runtime.addContainer(p, cri.ContainerState_CONTAINER_RUNNING)
	if err := datapath.Cleanup(n.opts.PinPath, netnsDir); err != nil {
		t.Fatal(err)
	}
	n.restart()
	n.step(0)
	if got := n.datapath.Label(n.registered("without the pins", p, true).Slot); got != secret {
		t.Errorf("the label is %v, want the initial label %v", got, secret)
	}
}

// traffic sends one datagram after the other from a pod to the node and back until stop.
// No datagram can be lost.
func (n *node) traffic(p *testPod) (stop func()) {
	n.t.Helper()
	// Without an address, udev changes the random one later, and the pod sends to the old one.
	script := `ip link add agenttest1 address 02:00:00:00:00:01 type veth peer name eth0 netns "$0"
		ip address add 192.0.2.1/30 dev agenttest1 && ip link set agenttest1 up
		ip -n "$0" address add 192.0.2.2/30 dev eth0 && ip -n "$0" link set eth0 up`
	if out, err := exec.CommandContext(n.t.Context(), "sh", "-ec", script, filepath.Base(p.netns)).CombinedOutput(); err != nil {
		n.t.Fatalf("connecting the pod: %v: %s", err, out)
	}
	n.t.Cleanup(func() { exec.Command("ip", "link", "delete", "agenttest1").Run() }) //nolint:errcheck // the namespace can be gone
	server, err := net.ListenPacket("udp", "192.0.2.1:0")
	if err != nil {
		n.t.Fatal(err)
	}
	client := p.dial(n.t, server.LocalAddr())
	exchange := func() error {
		buf := make([]byte, 1)
		deadline := time.Now().Add(5 * time.Second)
		if err := errors.Join(server.SetDeadline(deadline), client.SetDeadline(deadline)); err != nil {
			return err
		}
		if _, err := client.Write(buf); err != nil {
			return err
		}
		_, from, err := server.ReadFrom(buf)
		if err != nil {
			return err
		}
		if _, err := server.WriteTo(buf, from); err != nil {
			return err
		}
		_, err = client.Read(buf)
		return err
	}
	var end atomic.Bool
	done := make(chan struct{})
	go func() {
		defer close(done)
		sent, lost := 0, 0
		for ; !end.Load(); sent++ {
			time.Sleep(time.Millisecond)
			if err := exchange(); err != nil {
				if lost++; lost == 1 {
					n.t.Errorf("a datagram is lost after %d: %v", sent, err)
				}
			}
		}
		n.t.Logf("%d of %d datagrams are lost", lost, sent)
	}()
	stop = sync.OnceFunc(func() {
		end.Store(true)
		<-done
		client.Close() //nolint:errcheck // it has no data
		server.Close() //nolint:errcheck // it has no data
	})
	n.t.Cleanup(stop)
	return stop
}

// dial opens a UDP socket that belongs to the pod.
func (p *testPod) dial(t *testing.T, to net.Addr) net.Conn {
	t.Helper()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	home, err := netns.Get()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = home.Close() }()
	space, err := netns.GetFromPath(p.netns)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = space.Close() }()
	own, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		t.Fatal(err)
	}
	// The kernel finds the pod of a packet from the cgroup of the process that made the socket.
	enter := func(cgroup string) error { return os.WriteFile(filepath.Join(cgroup, "cgroup.procs"), []byte("0"), 0) }
	err = errors.Join(enter(p.cgroup), netns.Set(space))
	conn, dialErr := net.Dial("udp", to.String())
	err = errors.Join(err, dialErr, netns.Set(home), enter(filepath.Join("/sys/fs/cgroup", strings.TrimPrefix(strings.TrimSpace(string(own)), "0::"))))
	if err != nil {
		t.Fatal(err)
	}
	return conn
}

func podWithVolume(name, set string, label lattice.Label) *pb.Resource {
	r := podConfig(name, set, lattice.Bottom)
	r.GetPod().Volumes = map[string]*pb.Label{"token": label.Proto()}
	return r
}

// volumeMount mounts a file system at the directory of a volume. The result is the
// directory for its file.
type volumeMount func(t *testing.T, dir string) string

func tmpfs(t *testing.T, dir string) string {
	t.Helper()
	if err := unix.Mount("tmpfs", dir, "tmpfs", 0, ""); err != nil {
		t.Fatal(err)
	}
	unmountAtEnd(t, dir)
	return dir
}

func bindMount(t *testing.T, source, dir string) {
	t.Helper()
	if err := unix.Mount(source, dir, "", unix.MS_BIND, ""); err != nil {
		t.Fatal(err)
	}
	unmountAtEnd(t, dir)
}

func unmountAtEnd(t *testing.T, dir string) {
	t.Cleanup(func() {
		if err := unix.Unmount(dir, 0); err != nil {
			t.Errorf("unmounting %s: %v", dir, err)
		}
	})
}

// btrfsSubvolume mounts a subvolume, for which stat returns a device of its own.
func btrfsSubvolume(t *testing.T, dir string) string {
	t.Helper()
	run := func(name string, args ...string) {
		t.Helper()
		if out, err := exec.CommandContext(t.Context(), name, args...).CombinedOutput(); err != nil {
			t.Fatalf("%s %v: %v: %s", name, args, err, out)
		}
	}
	image, root := filepath.Join(t.TempDir(), "image"), t.TempDir()
	run("truncate", "--size=128M", image)
	run("mkfs.btrfs", "--quiet", image)
	run("mount", image, root)
	unmountAtEnd(t, root)
	subvolume := filepath.Join(root, "subvolume")
	run("btrfs", "subvolume", "create", subvolume)
	bindMount(t, subvolume, dir)
	return dir
}

// volume mounts the volume token of a pod. The result opens a file of it in the pod.
func (n *node) volume(p *testPod, mount volumeMount) (open func()) {
	n.t.Helper()
	dir := filepath.Join(n.opts.KubeletDir, "pods", p.uid, "volumes", "kubernetes.io~secret", "token")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		n.t.Fatal(err)
	}
	file := filepath.Join(mount(n.t, dir), "token")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		n.t.Fatal(err)
	}
	return func() {
		n.t.Helper()
		if out, err := p.command(n.t, "cat", file).CombinedOutput(); err != nil {
			n.t.Fatalf("reading %s in the pod: %v: %s", file, err, out)
		}
	}
}

// command runs in the cgroup of a container of the pod.
func (p *testPod) command(t *testing.T, name string, args ...string) *exec.Cmd {
	t.Helper()
	cgroup, err := os.Open(filepath.Join(p.cgroup, "container"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cgroup.Close() })
	c := exec.CommandContext(t.Context(), name, args...)
	c.SysProcAttr = &unix.SysProcAttr{UseCgroupFD: true, CgroupFD: int(cgroup.Fd())}
	return c
}

// held returns the entry of a pod, and true if the entry is pending.
func (n *node) held(p *testPod) (datapath.Pod, bool) {
	n.t.Helper()
	pods, err := n.datapath.Pods()
	if err != nil {
		n.t.Fatal(err)
	}
	e := pods[p.id]
	return e, e.Flags&datapath.Pending != 0
}

func TestRestart(t *testing.T) {
	n := newNode(t)
	n.set(policySet("set/1", pb.Granularity_GRANULARITY_SANDBOX), policySet("set/all", pb.Granularity_GRANULARITY_SANDBOX), namespaceDefault("set/all"))
	n.attach()
	p, gone := n.governed("a", "set/1", "10.0.0.2"), n.governed("gone", "set/1", "10.0.0.3")
	n.remove(gone)
	n.step(0)
	before, slot := n.registered("before the restart", p, true), n.pods()[gone.uid].slot
	generation := n.pods()[p.uid].resource.GetPod().Generation
	label := lattice.Label{Secrecy: 64, Compartments: 1 << 5}
	n.datapath.Join(before.Slot, label)

	n.restart()
	n.step(0)
	if after := n.registered("without a proxy and a controller", p, true); after != before {
		t.Errorf("the entry is %+v after the restart, want %+v", after, before)
	}
	if got, want := n.datapath.Label(before.Slot), secret.Join(label); got != want {
		t.Errorf("the label is %v after the restart, want %v", got, want)
	}
	if got := n.pods()[p.uid].resource.GetPod().Generation; got < generation {
		t.Errorf("the generation is %d after the restart, want at least %d", got, generation)
	}
	next := n.pod("next", "10.0.0.4")
	n.step(unknownPodDelay)
	n.step(time.Minute)
	if got := n.pods()[next.uid]; got.slot == slot || got.resource.GetPod().GetPolicySet() != "set/all" {
		t.Errorf("the new pod has the slot %d and %v, want a slot other than %d and the default of the namespace", got.slot, got.resource, slot)
	}
}

// The UID of a static pod is not in the configuration, and only the runtime tells that a pod is
// static. A new agent must not use the default of the namespace before the runtime answers.
func TestStaticPod(t *testing.T) {
	n := newNode(t)
	n.attach()
	mirror := podConfig("a", "set/1", lattice.Bottom)
	mirror.Name, mirror.GetPod().Uid = "pod/mirror-uid", "mirror-uid"
	n.set(policySet("set/1", pb.Granularity_GRANULARITY_SANDBOX), policySet("set/all", pb.Granularity_GRANULARITY_SANDBOX), namespaceDefault("set/all"), mirror)
	p := n.pod("a", "10.0.0.2")
	n.runtime.sandboxes[p.sandbox].Status.Annotations = map[string]string{configSource: "file"}
	n.step(0)
	n.confirm(p)
	n.step(0)
	want := n.registered("before the restart", p, true)
	if id := n.policy("set/1"); want.Policy != id {
		t.Fatalf("the pod has the policy set %d, want %d of its mirror pod", want.Policy, id)
	}

	n.restart()
	n.set()
	later := time.Now().Add(time.Hour)
	for _, step := range []string{"before the runtime answers", "after the runtime answers"} {
		n.reconcile(t.Context(), later)
		if got := n.registered(step, p, true); got != want {
			t.Errorf("%s: the entry is %+v, want %+v", step, got, want)
		}
		if got := n.datapath.Label(want.Slot); got != lattice.Bottom {
			t.Errorf("%s: the label is %v, want %v", step, got, lattice.Bottom)
		}
		if err := n.scan(t.Context(), n.watcher); err != nil {
			t.Fatal(err)
		}
	}
}

func dictionary(epoch uint32, bits map[string]uint32) *pb.Resource {
	return &pb.Resource{Name: "dictionary", Kind: &pb.Resource_Dictionary{Dictionary: &pb.Dictionary{Epoch: epoch, Bits: bits}}}
}

// The controller can skip an epoch for a slow stream, and an agent can stop during two changes.
func TestSkippedDictionaryEpoch(t *testing.T) {
	data, err := os.ReadFile("../../test/vectors/dictionary.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors []struct {
		Name        string
		Epochs      []map[string]uint32
		Sent        map[string]uint32
		Label, Want uint64
	}
	if err := json.Unmarshal(data, &vectors); err != nil {
		t.Fatal(err)
	}
	for _, v := range vectors {
		for _, stops := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/stops=%t", v.Name, stops), func(t *testing.T) {
				n := newNode(t)
				n.attach()
				p := n.pod("a", "10.0.0.2")
				n.set(policySet("set/1", pb.Granularity_GRANULARITY_SANDBOX), dictionary(1, v.Epochs[0]),
					podConfig("a", "set/1", lattice.Label{Compartments: v.Label}))
				n.step(0)
				n.confirm(p)
				n.step(0)
				slot := n.registered("in the first epoch", p, true).Slot
				if stops {
					n.restart()
				}
				n.set(dictionary(3, v.Sent))
				n.step(time.Second)
				if got := n.datapath.Label(slot).Compartments; got != v.Want {
					t.Errorf("the compartments are %b after the third epoch, want %b", got, v.Want)
				}
			})
		}
	}
}

func TestDictionaryChange(t *testing.T) {
	n := newNode(t)
	moves := func() (count uint32) {
		m, err := ebpf.LoadPinnedMap(filepath.Join(n.opts.PinPath, "moves"), nil)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = m.Close() }()
		if err := m.Lookup(uint32(0), &count); err != nil {
			t.Fatal(err)
		}
		return count
	}
	n.set(policySet("set/1", pb.Granularity_GRANULARITY_SANDBOX), policySet("set/2", pb.Granularity_GRANULARITY_SANDBOX),
		dictionary(1, map[string]uint32{"PII": 0, "Card": 2}))
	n.attach()
	p := n.governed("a", "set/1", "10.0.0.2")
	slot := n.pods()[p.uid].slot
	n.set(dictionary(2, map[string]uint32{"PII": 0, "Card": 2, "New": 5}))
	n.step(0)
	if got := moves(); got != 0 {
		t.Errorf("the labels moved %d times for a new compartment, want 0", got)
	}

	n.set(dictionary(3, map[string]uint32{"PII": 1, "Card": 3, "New": 5}))
	n.step(time.Second)
	if got := n.datapath.Label(slot).Compartments; got != 0b11 {
		t.Errorf("the compartments are %b after the change, want 11", got)
	}
	// The controller sends no new policy set while the policies are not valid, and
	// the old set can still add a bit of the old dictionary.
	n.datapath.Join(slot, lattice.Label{Compartments: 1 << 2})
	n.step(time.Hour)
	if !n.Agent.registry.dirty {
		t.Error("the agent saved the new dictionary while a pod uses the old one")
	}
	n.set(podConfig("a", "set/2", lattice.Label{Secrecy: 192, Compartments: 1 << 1}))
	n.step(time.Hour)
	n.confirm(p)
	for i := range 10 {
		n.step(time.Hour + time.Duration(i)*time.Second)
	}
	if got := n.datapath.Label(slot).Compartments; got != 0b1111 {
		t.Errorf("the compartments are %b after the change of the policy set, want 1111", got)
	}
	if got := moves(); got != 2 {
		t.Errorf("the labels moved %d times, want 2, because each time ends connections", got)
	}
	if n.Agent.registry.dirty {
		t.Error("the agent does not save its configuration after the change")
	}
}

func geneveKey(epoch uint32) *pb.Resource {
	return &pb.Resource{Name: "geneve/key", Kind: &pb.Resource_GeneveKey{GeneveKey: &pb.GeneveKey{
		Epoch: epoch, Key: make([]byte, 16), NotAfterUnixMs: time.Now().Add(time.Hour).UnixMilli(),
	}}}
}

func TestGeneveKeys(t *testing.T) {
	n := newNode(t)
	if !n.caps.Tcx {
		t.Skip("the kernel does not support tcx")
	}
	epochs := func() []uint32 {
		m, err := ebpf.LoadPinnedMap(filepath.Join(n.opts.PinPath, "geneve_keys"), nil)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = m.Close() }()
		var got []uint32
		var k uint32
		var v []byte
		for entries := m.Iterate(); entries.Next(&k, &v); {
			got = append(got, binary.NativeEndian.Uint32(v[24:]))
		}
		slices.Sort(got)
		return got
	}
	key := func(name string, epoch uint32) *pb.Resource {
		k := geneveKey(epoch)
		k.Name = name
		return k
	}
	for _, tt := range []struct {
		name string
		keys []*pb.Resource
		want []uint32
	}{
		{"first", []*pb.Resource{key("k/7", 7)}, []uint32{7}},
		{"overlap", []*pb.Resource{key("k/7", 7), key("k/8", 8)}, []uint32{7, 8}},
		{"next", []*pb.Resource{key("k/8", 8)}, []uint32{8}},
		{"none", nil, nil},
	} {
		n.config = map[string]*pb.Resource{}
		n.set(tt.keys...)
		n.step(0)
		if got := epochs(); !slices.Equal(got, tt.want) {
			t.Errorf("%s: the kernel has the keys %v, want %v", tt.name, got, tt.want)
		}
	}
}

func addGeneve(t *testing.T) *netlink.Geneve {
	t.Helper()
	g := &netlink.Geneve{LinkAttrs: netlink.LinkAttrs{Name: "agenttest0"}, FlowBased: true, Dport: 6991}
	if err := netlink.LinkAdd(g); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { netlink.LinkDel(g) }) //nolint:errcheck // the test can delete it first
	return g
}

func TestGeneveDevice(t *testing.T) {
	n := newNode(t, func(o *Options) { o.Geneve = true })
	if !n.caps.Tcx {
		t.Skip("the kernel does not support tcx")
	}
	streams := 0
	n.endStream = func() { streams++ }
	ctx, cancel := context.WithCancel(t.Context())
	watching := make(chan error, 1)
	go func() { watching <- n.watchLinks(ctx) }()
	defer func() {
		cancel()
		if err := <-watching; err != nil {
			t.Errorf("watchLinks() = %v", err)
		}
	}()
	// expect follows the messages of the kernel, as the loop does.
	expect := func(step string, index, wantStreams int) {
		t.Helper()
		deadline := time.After(10 * time.Second)
		for n.Agent.registry.geneveLink != index {
			select {
			case <-n.wake:
				n.step(0)
			case <-deadline:
				t.Fatalf("%s: the programs are on the device %d, want %d", step, n.Agent.registry.geneveLink, index)
			}
		}
		if got := n.listPods().Capabilities.Geneve; got != (index != 0) || streams != wantStreams {
			t.Errorf("%s: the capability is %t after %d new streams, want %t after %d", step, got, streams, index != 0, wantStreams)
		}
	}
	n.set(geneveKey(7))
	expect("no device", 0, 0)
	first := addGeneve(t)
	expect("new device", first.Index, 1)
	if err := netlink.LinkDel(first); err != nil {
		t.Fatal(err)
	}
	expect("device gone", 0, 2)
	second := addGeneve(t)
	expect("next device", second.Index, 3)
}

// The controller must not tell other nodes to send labels to this node.
func TestGeneveAttachFails(t *testing.T) {
	n := newNode(t, func(o *Options) { o.Geneve = true })
	if !n.caps.Tcx {
		t.Skip("the kernel does not support tcx")
	}
	g := addGeneve(t)
	// The kernel has a maximum number of programs for each device, and each must be different.
	var links []link.Link
	for {
		program, err := ebpf.NewProgram(&ebpf.ProgramSpec{
			Type: ebpf.SchedCLS, License: "GPL", Instructions: asm.Instructions{asm.Mov.Imm(asm.R0, -1), asm.Return()},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = program.Close() }()
		l, err := link.AttachTCX(link.TCXOptions{Interface: g.Index, Program: program, Attach: ebpf.AttachTCXIngress})
		if err != nil {
			break
		}
		defer func() { _ = l.Close() }()
		links = append(links, l)
	}
	n.set(geneveKey(7))
	n.step(0)
	if n.capabilities().Geneve || testutil.ToFloat64(n.metrics.errors.WithLabelValues("geneve")) != 1 {
		t.Fatalf("the node reports Geneve = %t with %d other programs, want an error", n.capabilities().Geneve, len(links))
	}
	if err := links[0].Close(); err != nil {
		t.Fatal(err)
	}
	n.step(0)
	if !n.capabilities().Geneve {
		t.Error("the agent does not attach the programs again")
	}
}
