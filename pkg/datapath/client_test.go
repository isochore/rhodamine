//go:build linux

package datapath

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"path/filepath"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	pb "github.com/isochore/rhodamine/api/proto/v1alpha1"
	"github.com/isochore/rhodamine/pkg/lattice"
)

var nodeAddrs = []netip.Prefix{netip.MustParsePrefix("10.0.255.1/16"), netip.MustParsePrefix("fd00::ffff/64")}

// nodeProcess starts a process in the network namespace of the node.
func (n *node) nodeProcess(t *testing.T, name, cgroup string) *process {
	t.Helper()
	p := startProcess(t, processConfig{name: name, cgroup: cgroup, netns: n.netns})
	p.v4, p.v6 = nodeAddrs[0].Addr(), nodeAddrs[1].Addr()
	for _, a := range nodeAddrs {
		addr := &netlink.Addr{IPNet: ipNet(a), Flags: unix.IFA_F_NODAD}
		if err := n.bridge.AddrReplace(&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Index: n.index}}, addr); err != nil {
			t.Fatal(err)
		}
	}
	return p
}

func (n *node) kubelet(t *testing.T) *process {
	t.Helper()
	return n.nodeProcess(t, "kubelet", n.cfg.CgroupRoot)
}

// hostPod starts a pod in the network namespace of the node.
func (n *node) hostPod(t *testing.T) *process {
	t.Helper()
	return n.nodeProcess(t, "host pod", mkdir(t, n.cfg.CgroupRoot, "kubepods", "pod-host"))
}

// ask connects a client to a listener and sends a request.
func ask(t *testing.T, client *sock, listener *sock, to netip.Addr) (accepted *sock) {
	t.Helper()
	if err := client.connect(netip.AddrPortFrom(to, listener.addr(t).Port())); err != nil {
		t.Fatalf("%s: connect() = %v", client.p.name, err)
	}
	accepted, _ = listener.accept(t)
	if err := client.send("request"); err != nil {
		t.Fatal(err)
	}
	accepted.mustReceive(t, "request")
	return accepted
}

// The kubelet gets the replies to its probes, also from a pod with a label.
func TestNodeClient(t *testing.T) {
	n := newNode(t)
	kubelet := n.kubelet(t)
	n.policy(t, policyID, guard(everyIPv4, denySecret()), guard(everyIPv6, denySecret()))
	p := n.governed(t, "pod", 0)
	for _, tt := range []struct {
		name       string
		listen, to netip.Addr
	}{
		{"IPv4", p.v4, p.v4},
		{"IPv6", p.v6, p.v6},
		{"IPv4 with a listener for IPv6", netip.IPv6Unspecified(), p.v4},
	} {
		t.Run(tt.name, func(t *testing.T) {
			n.Reset(p.slot)
			listener := p.listen(t, unix.SOCK_STREAM, tt.listen, 0)
			for _, when := range []string{"before the reply", "before the connection"} {
				client := kubelet.socket(t, familyOf(tt.to), unix.SOCK_STREAM, 0)
				server := ask(t, client, listener, tt.to)
				n.Join(p.slot, secret)
				for _, reply := range []string{"first", "second"} {
					if err := server.send(reply); err != nil {
						t.Errorf("the label rose %s: send() = %v", when, err)
					}
					client.mustReceive(t, reply)
				}
			}
		})
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	for _, e := range n.received {
		if e.Kind == EventViolation {
			t.Errorf("the event of a permitted reply: %+v", e)
		}
	}
}

// Only the socket of a process of the node is an exception to the guards.
func TestOtherClients(t *testing.T) {
	t.Run("with process hooks", func(t *testing.T) { testOtherClients(t, newNode(t)) })
	t.Run("without process hooks", func(t *testing.T) {
		testOtherClients(t, newNode(t, func(_ *Config, c *Capabilities) { c.Hooks, c.TaskScope = HooksNone, false }))
	})
}

func testOtherClients(t *testing.T, n *node) {
	kubelet, hostPod := n.kubelet(t), n.hostPod(t)
	n.policy(t, policyID, guard(everyIPv4, denySecret()))
	p := n.governed(t, "pod", 0)
	listener := p.listen(t, unix.SOCK_STREAM, p.v4, 0)

	// The node replaces the source address of a client of a node port.
	forwarded := n.external(t, "client of a node port")
	eth0, err := handleAt(t, forwarded.netns).LinkByName("eth0")
	if err != nil {
		t.Fatal(err)
	}
	if err := handleAt(t, forwarded.netns).AddrAdd(eth0, &netlink.Addr{IPNet: ipNet(nodeAddrs[0])}); err != nil {
		t.Fatal(err)
	}
	inPod := handleAt(t, p.netns)
	own, err := inPod.LinkByName("eth0")
	if err != nil {
		t.Fatal(err)
	}

	denied := func(t *testing.T, client, server *sock) {
		t.Helper()
		n.Join(p.slot, secret)
		if err := server.send("secret"); err != nil && !errors.Is(err, unix.EPERM) {
			t.Errorf("send() = %v", err)
		}
		client.mustNotReceive(t, "from a pod with a label")
		if err := server.send("secret"); n.caps.Hooks != HooksNone && !errors.Is(err, unix.EPERM) {
			t.Errorf("the second send() = %v, want EPERM", err)
		}
	}
	t.Run("pod in the host network", func(t *testing.T) {
		client := hostPod.socket(t, unix.AF_INET, unix.SOCK_STREAM, 0)
		denied(t, client, ask(t, client, listener, p.v4))
	})
	t.Run("client of a node port", func(t *testing.T) {
		n.Reset(p.slot)
		if err := inPod.NeighSet(&netlink.Neigh{
			LinkIndex: own.Attrs().Index, State: netlink.NUD_PERMANENT,
			IP: net.IP(nodeAddrs[0].Addr().AsSlice()), HardwareAddr: eth0.Attrs().HardwareAddr,
		}); err != nil {
			t.Fatal(err)
		}
		client := forwarded.socket(t, unix.AF_INET, unix.SOCK_STREAM, 0)
		forwarded.must(t, Call{Op: "bind", FD: client.fd, Family: unix.AF_INET, Addr: netip.AddrPortFrom(nodeAddrs[0].Addr(), 0)})
		kubelet.listen(t, unix.SOCK_STREAM, netip.IPv4Unspecified(), client.addr(t).Port())
		denied(t, client, ask(t, client, listener, p.v4))
	})
	t.Run("server on the node", func(t *testing.T) {
		n.Reset(p.slot)
		if err := inPod.NeighDel(&netlink.Neigh{LinkIndex: own.Attrs().Index, IP: net.IP(nodeAddrs[0].Addr().AsSlice())}); err != nil {
			t.Fatal(err)
		}
		server := kubelet.listen(t, unix.SOCK_STREAM, kubelet.v4, 0)
		client := p.socket(t, unix.AF_INET, unix.SOCK_STREAM, 0)
		remote := ask(t, client, server, kubelet.v4)
		denied(t, remote, client)
		if err := p.socket(t, unix.AF_INET, unix.SOCK_STREAM, 0).connect(server.addr(t)); !errors.Is(err, unix.EPERM) {
			t.Errorf("connect() with a label = %v, want EPERM", err)
		}
	})
}

// The exception for a client on the node ends with its connection, also if the socket of the
// pod stays open and gets a different use.
func TestReusedSocket(t *testing.T) {
	t.Run("with process hooks", func(t *testing.T) { testReusedSocket(t, newNode(t)) })
	t.Run("without process hooks", func(t *testing.T) {
		testReusedSocket(t, newNode(t, func(_ *Config, c *Capabilities) { c.Hooks, c.TaskScope = HooksNone, false }))
	})
}

func testReusedSocket(t *testing.T, n *node) {
	internal := lattice.Label{Secrecy: 64, Integrity: 255}
	permitInternal := lattice.Guard{MaxSecrecy: internal.Secrecy, AllowedCompartments: ^uint64(0)}.Proto()
	kubelet, outside := n.kubelet(t), n.external(t, "outside")
	n.policy(t, policyID,
		guard(everyIPv4, &pb.Rule{Enforce: permitInternal, OpaqueEnforce: permitInternal}),
		guard(netip.PrefixFrom(kubelet.v4, 32).String(), denySecret()))
	p, open := n.governed(t, "pod", 0), n.pod(t, "without a policy", "burstable")
	n.register(t, open, Pod{Slot: uint32(n.next)})
	listener := p.listen(t, unix.SOCK_STREAM, p.v4, 0)

	// accept returns the socket of a connection that has the exception.
	accept := func(t *testing.T) *sock {
		t.Helper()
		n.Reset(p.slot)
		client := kubelet.socket(t, unix.AF_INET, unix.SOCK_STREAM, 0)
		s := ask(t, client, listener, p.v4)
		n.Join(p.slot, internal)
		if err := s.send("reply"); err != nil {
			t.Fatal(err)
		}
		client.mustReceive(t, "reply")
		return s
	}
	acceptOwn := func(t *testing.T) *sock {
		t.Helper()
		n.Reset(p.slot)
		return ask(t, p.socket(t, unix.AF_INET, unix.SOCK_STREAM, 0), listener, p.v4)
	}
	for _, tt := range []struct {
		name   string
		accept func(*testing.T) *sock
		by     *process
		server *process
	}{
		{"from a client on the node to a server outside", accept, p.process, outside},
		{"by a pod without a policy", accept, open.process, outside},
		{"from the pod itself to a server on the node", acceptOwn, p.process, kubelet},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s := tt.accept(t)
			s.disconnect(t)
			other := s
			if tt.by != p.process {
				other = &sock{tt.by, tt.by.must(t, Call{Op: "inherit", FD: s.fd, Value: p.pid}).N, s.family}
			}
			server := tt.server.listen(t, unix.SOCK_STREAM, tt.server.v4, 0)
			if err := other.connect(server.addr(t)); err != nil {
				t.Fatal(err)
			}
			remote, _ := server.accept(t)
			if err := s.send("public"); err != nil {
				t.Fatal(err)
			}
			remote.mustReceive(t, "public")
			n.Join(p.slot, secret)
			if err := s.send("secret"); n.caps.Hooks != HooksNone && !errors.Is(err, unix.EPERM) {
				t.Errorf("send() = %v, want EPERM", err)
			}
			remote.mustNotReceive(t, "after the label increased")
		})
	}
	t.Run("to a listener", func(t *testing.T) {
		s := accept(t)
		s.disconnect(t)
		s.bind(t, netip.AddrPortFrom(p.v4, 0))
		if err := p.do(Call{Op: "listen", FD: s.fd, Value: 1}).err(); errors.Is(err, unix.EINVAL) {
			t.Skip("the kernel does not let a socket listen after a connection")
		} else if err != nil {
			t.Fatal(err)
		}
		n.Join(p.slot, secret)
		outside.socket(t, unix.AF_INET, unix.SOCK_STREAM, 0).mustNotConnect(t, s.addr(t), "after the label increased")
	})
}

func TestNodeClientInTaskScope(t *testing.T) {
	n, p, source, sink := taskNode(t)
	n.policy(t, policyID,
		guard(netip.PrefixFrom(source.v4, 32).String(), &pb.Rule{Source: secret.Proto()}), guard(everyIPv4, denySecret()))
	kubelet := n.kubelet(t)
	listener := p.listen(t, unix.SOCK_STREAM, p.v4, 0)
	fromKubelet := kubelet.socket(t, unix.AF_INET, unix.SOCK_STREAM, 0)
	fromSink := sink.socket(t, unix.AF_INET, unix.SOCK_STREAM, 0)
	toKubelet, toSink := ask(t, fromKubelet, listener, p.v4), ask(t, fromSink, listener, p.v4)

	client, remote := open(t, p.process, source, unix.SOCK_STREAM)
	if err := remote.send("secret"); err != nil {
		t.Fatal(err)
	}
	client.mustReceive(t, "secret")
	if err := toKubelet.send("reply"); err != nil {
		t.Errorf("send() to the kubelet = %v", err)
	}
	fromKubelet.mustReceive(t, "reply")
	if err := toSink.send("secret"); err != nil {
		t.Errorf("the first send() to a different client = %v", err)
	}
	fromSink.mustNotReceive(t, "from a process with a label")
	if err := toSink.send("secret"); !errors.Is(err, unix.EPERM) {
		t.Errorf("the second send() to a different client = %v, want EPERM", err)
	}
	if got := n.Label(p.slot); got != lattice.Bottom {
		t.Errorf("the label of the pod = %+v, want the bottom label", got)
	}
}

// The wire proxy has only CAP_SYS_ADMIN when it runs the program.
func TestNodeClientProgram(t *testing.T) {
	n := newNode(t)
	kubelet, wire := n.kubelet(t), n.hostPod(t)
	n.policy(t, policyID, guard(everyIPv4, denySecret()))
	p := n.governed(t, "pod", 0)
	check := func(from, to netip.AddrPort) int {
		data := make([]byte, 14)
		for _, a := range []netip.AddrPort{from, to} {
			addr := a.Addr().As16()
			data = append(data, addr[:]...)
		}
		data = binary.BigEndian.AppendUint16(data, from.Port())
		data = binary.BigEndian.AppendUint16(data, to.Port())
		return wire.must(t, Call{Op: "node_client", Path: filepath.Join(n.cfg.PinPath, programDir, coreProgNodeClient), Data: data}).N
	}
	for _, to := range []netip.Addr{p.v4, p.v6} {
		listener := p.listen(t, unix.SOCK_STREAM, to, 0)
		for _, tt := range []struct {
			client *process
			want   int
		}{{kubelet, 1}, {wire, 0}} {
			client := tt.client.socket(t, familyOf(to), unix.SOCK_STREAM, 0)
			ask(t, client, listener, to)
			if got := check(listener.addr(t), client.addr(t)); got != tt.want {
				t.Errorf("node_client for %s at %s = %d, want %d", tt.client.name, client.addr(t), got, tt.want)
			}
		}
	}
	server := kubelet.listen(t, unix.SOCK_STREAM, netip.IPv4Unspecified(), 0)
	if got := check(netip.AddrPortFrom(p.v4, 1), netip.AddrPortFrom(kubelet.v4, server.addr(t).Port())); got != 0 {
		t.Errorf("node_client for a listener = %d, want 0", got)
	}
}

func TestNodeNetns(t *testing.T) {
	n := newNode(t)
	pod, other := n.external(t, "pod"), n.external(t, "other")
	var ids []uint32
	for _, path := range []string{n.netns, other.netns, n.netns, other.netns} {
		id, err := NodeNetns(pod.netns, path)
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	if ids[0] == 0 || ids[1] == 0 || ids[0] == ids[1] || ids[0] != ids[2] || ids[1] != ids[3] {
		t.Errorf("NodeNetns() = %v for two namespaces, want two values that stay equal", ids)
	}
}
