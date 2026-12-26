//go:build linux

package datapath

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"

	pb "github.com/isochore/rhodamine/api/proto/v1alpha1"
	"github.com/isochore/rhodamine/pkg/lattice"
)

const (
	cgroupFS = "/sys/fs/cgroup"
	bpfFS    = "/sys/fs/bpf"
	policyID = 7
)

func TestMain(m *testing.M) {
	if path := os.Getenv(controlEnv); path != "" {
		if err := serveCalls(path); err != nil {
			fmt.Fprintln(os.Stderr, "test process:", err)
			os.Exit(1)
		}
		return
	}
	os.Exit(m.Run())
}

// node is a node with its own cgroup tree, pins, and network. Its processes have
// one interface each, on one bridge.
type node struct {
	*Datapath
	cfg      Config
	caps     Capabilities
	netns    string // of the node
	bridge   *netlink.Handle
	index    int // of the bridge
	host     map[*process]netlink.Link
	next     int
	mu       sync.Mutex
	received []Event

	stopEvents func()
}

type nodeOption func(*Config, *Capabilities)

func newNode(t testing.TB, options ...nodeOption) *node {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("the test needs root")
	}
	caps, err := Probe()
	if err != nil {
		t.Fatal(err)
	}
	// The agent does not use TaskScope then.
	caps.TaskScope = caps.TaskScope && !caps.SkipsHooks
	n := &node{caps: caps, host: map[*process]netlink.Link{}}
	root := makeCgroup(t, cgroupFS, "datapath-*")
	space := startProcess(t, processConfig{name: "bridge", cgroup: root})
	n.netns, n.bridge = space.netns, handleAt(t, space.netns)
	netnsDir := t.TempDir()
	n.cfg = Config{
		PinPath: pinDir(t, netnsDir), CgroupRoot: root,
		KubepodsCgroupID: inode(t, mkdir(t, root, "kubepods")), BlockUnregistered: true,
		HostNetns: netnsCookie(t, n.netns), MaxPods: 256, NetnsDir: netnsDir, Sandboxes: true,
	}
	if withoutTracing {
		n.caps.SkipsTracing = true
	}
	for _, o := range options {
		o(&n.cfg, &n.caps)
	}
	n.load(t)

	br := &netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: "br0"}}
	if err := n.bridge.LinkAdd(br); err != nil {
		t.Fatal(err)
	}
	if err := n.bridge.LinkSetUp(br); err != nil {
		t.Fatal(err)
	}
	n.index = br.Index
	return n
}

// load loads the datapath as a new agent does, and reads its events.
func (n *node) load(t testing.TB) {
	t.Helper()
	d, err := Load(n.cfg, n.caps)
	if v := new(ebpf.VerifierError); errors.As(err, &v) {
		t.Logf("the end of the verifier log: %-60v", v)
	}
	if err != nil {
		t.Fatalf("Load() = %v", err)
	}
	if withoutTracing {
		detachTracing(t, d)
	}
	if n.stopEvents != nil {
		n.stopEvents() // Two readers of one ring buffer damage its position.
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- d.Events(ctx, func(e Event) {
			n.mu.Lock()
			defer n.mu.Unlock()
			n.received = append(n.received, e)
		})
	}()
	t.Cleanup(func() {
		if err := d.Close(); err != nil {
			t.Errorf("Close() = %v", err)
		}
	})
	n.stopEvents = sync.OnceFunc(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Events() = %v", err)
		}
	})
	t.Cleanup(n.stopEvents)
	n.Datapath = d
}

// event waits for an event that matches.
func (n *node) event(t testing.TB, match func(Event) bool) Event {
	t.Helper()
	var found Event
	eventually(t, "the event", func() bool {
		n.mu.Lock()
		defer n.mu.Unlock()
		for _, e := range n.received {
			if match(e) {
				found = e
				return true
			}
		}
		return false
	})
	return found
}

// pod is a process below kubepods.
type pod struct {
	*process
	cgroup string
	id     uint64
	slot   uint32
}

// pod starts a pod that the agent does not know. The class is the QoS class, and
// empty for Guaranteed.
func (n *node) pod(t testing.TB, name, class string) *pod {
	t.Helper()
	parent := filepath.Join(n.cfg.CgroupRoot, "kubepods", class)
	if err := os.MkdirAll(parent, 0o755); err != nil {
		t.Fatal(err)
	}
	cgroup := mkdir(t, parent, "pod-"+name)
	p := &pod{cgroup: cgroup, id: inode(t, cgroup)}
	p.process = n.start(t, processConfig{name: name, cgroup: mkdir(t, cgroup, "container")})
	if err := os.Symlink(p.netns, filepath.Join(n.cfg.NetnsDir, name)); err != nil {
		t.Fatal(err)
	}
	return p
}

// governed starts a pod and registers it with a policy set.
func (n *node) governed(t testing.TB, name string, flags uint32, limits ...Limits) *pod {
	t.Helper()
	p := n.pod(t, name, "burstable")
	id, err := NodeNetns(p.netns, n.netns)
	if err != nil {
		t.Fatal(err)
	}
	n.register(t, p, Pod{Slot: uint32(n.next), Policy: policyID, Flags: flags, NodeNetns: id}, limits...)
	for _, addr := range []netip.Addr{p.v4, p.v6} {
		if err := n.SetLocalPeer(addr, p.slot); err != nil {
			t.Fatal(err)
		}
	}
	return p
}

func (n *node) register(t testing.TB, p *pod, entry Pod, limits ...Limits) {
	t.Helper()
	n.Reset(entry.Slot)
	for _, l := range limits {
		if err := n.SetLimits(p.id, entry.Slot, l); err != nil {
			t.Fatal(err)
		}
	}
	if err := n.SetPod(p.id, entry); err != nil {
		t.Fatal(err)
	}
	p.slot = entry.Slot
}

// external starts a process that is not in a pod.
func (n *node) external(t testing.TB, name string) *process {
	t.Helper()
	return n.start(t, processConfig{name: name, cgroup: n.cfg.CgroupRoot})
}

// start connects a new process to the bridge.
func (n *node) start(t testing.TB, c processConfig) *process {
	t.Helper()
	p := startProcess(t, c)
	p.v4, p.v6 = n.plug(t, p, "eth0")
	return p
}

// plug gives a process an interface on the bridge.
func (n *node) plug(t testing.TB, p *process, device string) (v4, v6 netip.Addr) {
	t.Helper()
	n.next++
	v4 = netip.AddrFrom4([4]byte{10, 0, 0, byte(n.next)})
	v6 = netip.AddrFrom16([16]byte{0: 0xfd, 15: byte(n.next)})
	space, err := netns.GetFromPath(p.netns)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = space.Close() }()
	veth := &netlink.Veth{
		LinkAttrs: netlink.LinkAttrs{Name: fmt.Sprintf("veth%d", n.next), MasterIndex: n.index, Flags: net.FlagUp},
		PeerName:  device, PeerNamespace: netlink.NsFd(space),
	}
	if err := n.bridge.LinkAdd(veth); err != nil {
		t.Fatal(err)
	}
	n.host[p] = veth
	h := handleAt(t, p.netns)
	for _, name := range []string{"lo", device} {
		l, err := h.LinkByName(name)
		if err != nil {
			t.Fatal(err)
		}
		if name == device {
			for _, prefix := range []netip.Prefix{netip.PrefixFrom(v4, 16), netip.PrefixFrom(v6, 64)} {
				addr := &netlink.Addr{IPNet: ipNet(prefix), Flags: unix.IFA_F_NODAD}
				if err := h.AddrAdd(l, addr); err != nil {
					t.Fatal(err)
				}
			}
		}
		if err := h.LinkSetUp(l); err != nil {
			t.Fatal(err)
		}
	}
	return v4, v6
}

// guard returns a policy set with one rule for all destinations in prefix.
func guard(prefix string, r *pb.Rule) *pb.PolicySet {
	r.Index = 1
	p := netip.MustParsePrefix(prefix)
	length := p.Bits()
	if p.Addr().Is4() {
		length += 96
	}
	addr := p.Addr().As16()
	return &pb.PolicySet{
		Rules:    []*pb.Rule{r},
		Prefixes: []*pb.Prefix{{Address: addr[:], Length: uint32(length), Rule: 1}},
	}
}

// denySecret accepts only labels without secrecy.
func denySecret() *pb.Rule {
	g := lattice.Guard{AllowedCompartments: ^uint64(0)}.Proto()
	return &pb.Rule{Enforce: g, OpaqueEnforce: g}
}

func (n *node) policy(t testing.TB, id uint32, sets ...*pb.PolicySet) {
	t.Helper()
	all := &pb.PolicySet{}
	for _, s := range sets {
		offset := uint32(len(all.Rules))
		for _, r := range s.Rules {
			r.Index += offset
			all.Rules = append(all.Rules, r)
		}
		for _, p := range s.Prefixes {
			p.Rule += offset
			all.Prefixes = append(all.Prefixes, p)
		}
	}
	if err := n.WritePolicy(id, all); err != nil {
		t.Fatal(err)
	}
}

func (n *node) direct(slot uint32) lattice.Label { return n.at(slot).direct.load() }

var secret = lattice.Label{Secrecy: 128, Integrity: 255, Compartments: 1 << 3}

func handleAt(t testing.TB, path string) *netlink.Handle {
	t.Helper()
	space, err := netns.GetFromPath(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = space.Close() }()
	h, err := netlink.NewHandleAt(space, unix.NETLINK_ROUTE)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(h.Close)
	return h
}

func ipNet(p netip.Prefix) *net.IPNet {
	return &net.IPNet{IP: p.Addr().AsSlice(), Mask: net.CIDRMask(p.Bits(), p.Addr().BitLen())}
}

func netnsCookie(t testing.TB, path string) uint64 {
	t.Helper()
	cookie, err := NetnsCookie(path)
	if err != nil {
		t.Fatal(err)
	}
	return cookie
}

func inode(t testing.TB, path string) uint64 {
	t.Helper()
	var s unix.Stat_t
	if err := unix.Stat(path, &s); err != nil {
		t.Fatal(err)
	}
	return s.Ino
}

func mkdir(t testing.TB, elements ...string) string {
	t.Helper()
	path := filepath.Join(elements...)
	if err := os.Mkdir(path, 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

func pinDir(t testing.TB, netnsDir string) string {
	t.Helper()
	dir, err := os.MkdirTemp(bpfFS, "datapath-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := Cleanup(dir, netnsDir); err != nil {
			t.Errorf("Cleanup() = %v", err)
		}
	})
	return dir
}

// makeCgroup makes a cgroup that disappears with all its processes.
func makeCgroup(t testing.TB, parent, pattern string) string {
	t.Helper()
	dir, err := os.MkdirTemp(parent, pattern)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.WriteFile(filepath.Join(dir, "cgroup.kill"), []byte("1"), 0); err != nil {
			t.Error(err)
		}
		eventually(t, "the end of the processes", func() bool { return removeCgroup(dir) == nil })
	})
	return dir
}

func removeCgroup(dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if e.IsDir() {
			if err := removeCgroup(filepath.Join(dir, e.Name())); err != nil {
				return err
			}
		}
	}
	return os.Remove(dir)
}

// eventually waits longer than a system call, so a test can report the error of the call.
func eventually(t testing.TB, what string, done func() bool) {
	t.Helper()
	for end := time.Now().Add(ioTimeout + 5*time.Second); !done(); time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("timeout before %s", what)
		}
	}
}
