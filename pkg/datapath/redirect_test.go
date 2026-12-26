//go:build linux

package datapath

import (
	"errors"
	"math"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"

	pb "github.com/isochore/rhodamine/api/proto/v1alpha1"
	"github.com/isochore/rhodamine/pkg/lattice"
)

const (
	wirePort    = 15480
	wireDNSPort = 15481
)

var (
	loopback4 = netip.MustParseAddr("127.0.0.1")
	loopback6 = netip.MustParseAddr("::1")
)

// wire starts a process in the network namespace of a pod, but not in its
// cgroup, as the wire proxy does.
func (n *node) wire(t *testing.T, p *pod) *process {
	t.Helper()
	return startProcess(t, processConfig{name: "wire", cgroup: n.cfg.CgroupRoot, netns: p.netns})
}

func (n *node) mark(t *testing.T, s *sock, f coreFlow) {
	t.Helper()
	s.p.must(t, Call{Op: "mark", FD: s.fd, Path: filepath.Join(n.cfg.PinPath, coreMapProxied), Flow: f})
}

// proxy opens a listener as the wire proxy does.
func (n *node) proxy(t *testing.T, w *process, typ int, addr netip.Addr, port uint16) *sock {
	t.Helper()
	s := w.socket(t, familyOf(addr), typ, 0)
	n.mark(t, s, coreFlow{})
	s.bind(t, netip.AddrPortFrom(addr, port))
	if typ == unix.SOCK_STREAM {
		s.listen(t, 128)
	}
	return s
}

// accepted returns the flow of a connection that the wire proxy accepted. The
// cookie is 0 if it has none.
func (n *node) accepted(t *testing.T, s *sock) coreFlow {
	t.Helper()
	return s.p.must(t, Call{Op: "flow", FD: s.fd, Path: filepath.Join(n.cfg.PinPath, coreMapProxied)}).Flow
}

func (n *node) beat(t *testing.T) {
	t.Helper()
	now, err := bootTime()
	if err != nil {
		t.Fatal(err)
	}
	if err := n.core.Maps[coreMapHeartbeat].Put(uint32(0), uint64(now)); err != nil {
		t.Fatal(err)
	}
}

func flowKey(t *testing.T, p *process, from netip.AddrPort, dport uint16, protocol uint8) coreFlowKey {
	t.Helper()
	return coreFlowKey{
		Netns: netnsCookie(t, p.netns), Saddr: newAddr(from.Addr()), Sport: from.Port(), Dport: dport, Protocol: protocol,
	}
}

// flow returns the entry of a client, and false if it does not exist.
func (n *node) flow(t *testing.T, p *process, from netip.AddrPort, dport uint16, protocol uint8) (coreFlow, bool) {
	t.Helper()
	var f coreFlow
	err := n.core.Maps[coreMapFlows].Lookup(flowKey(t, p, from, dport, protocol), &f)
	if err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
		t.Fatal(err)
	}
	return f, err == nil
}

func TestRedirect(t *testing.T) {
	n := newNode(t)
	server := n.external(t, "server")
	n.policy(t, policyID, guard(everyIPv4, &pb.Rule{Redirect: true}), guard(everyIPv6, &pb.Rule{Redirect: true}), guard("192.0.2.0/24", &pb.Rule{}))
	named := netip.MustParseAddr("192.0.2.7")
	n.putFQDN(t, policyID, netip.AddrPortFrom(named, 8080), &pb.Rule{Index: 4, Redirect: true})
	p := n.governed(t, "client", 0)
	w := n.wire(t, p)
	listeners := map[bool]*sock{
		true:  n.proxy(t, w, unix.SOCK_STREAM, loopback4, wirePort),
		false: n.proxy(t, w, unix.SOCK_STREAM, loopback6, wirePort),
	}
	tests := []struct {
		name     string
		family   int
		protocol int
		to       netip.Addr
		rules    [4]uint32
	}{
		{"IPv4", unix.AF_INET, unix.IPPROTO_TCP, server.v4, [4]uint32{0, 1}},
		{"IPv6", unix.AF_INET6, unix.IPPROTO_TCP, server.v6, [4]uint32{0, 2}},
		{"mapped", unix.AF_INET6, unix.IPPROTO_TCP, mapped(server.v4), [4]uint32{0, 1}},
		{"MPTCP", unix.AF_INET, unix.IPPROTO_MPTCP, server.v4, [4]uint32{0, 1}},
		{"rule by name", unix.AF_INET, unix.IPPROTO_TCP, named, [4]uint32{0, 3, 4}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := p.do(Call{Op: "socket", Family: tt.family, Type: unix.SOCK_STREAM, Protocol: tt.protocol}).err()
			if tt.protocol == unix.IPPROTO_MPTCP && errors.Is(err, unix.EPROTONOSUPPORT) {
				t.Skip("the kernel has no MPTCP")
			}
			client := p.socket(t, tt.family, unix.SOCK_STREAM, tt.protocol)
			to := netip.AddrPortFrom(tt.to, 8080)
			if err := client.connect(to); err != nil {
				t.Fatalf("connect() = %v", err)
			}
			conn, from := listeners[tt.to.Unmap().Is4()].accept(t)
			f := n.accepted(t, conn)
			if entry, ok := n.flow(t, w, from, wirePort, unix.IPPROTO_TCP); !ok || entry.Cookie != f.Cookie || f.Cookie == 0 {
				t.Errorf("the entry in flows = %+v, %t, want that of the accepted socket: %+v", entry, ok, f)
			}
			if tt.protocol == unix.IPPROTO_TCP && f.Cookie != client.cookie(t) {
				t.Errorf("the cookie of the flow = %d, want %d", f.Cookie, client.cookie(t))
			}
			if f.Daddr.netip() != tt.to.Unmap() || swapPort(f.Dport) != 8080 || f.Rules != tt.rules || f.CgroupId != p.id || f.Policy != policyID {
				t.Errorf("the flow = %+v, want %s with the rules %v", f, to, tt.rules)
			}
			if got := client.peer(t); got != to {
				t.Errorf("getpeername() = %s, want %s", got, to)
			}
			if err := client.send("request"); err != nil {
				t.Fatal(err)
			}
			conn.mustReceive(t, "request")
			if err := conn.send("reply"); err != nil {
				t.Fatal(err)
			}
			client.mustReceive(t, "reply")
		})
	}
}

func TestFailOpen(t *testing.T) {
	n := newNode(t)
	server := n.external(t, "server")
	rule := denySecret()
	rule.Enforce, rule.Redirect, rule.FailOpen = nil, true, true
	n.policy(t, policyID, guard(everyIPv4, rule))
	p := n.governed(t, "client", 0)
	n.Join(p.slot, secret)
	to := server.listen(t, unix.SOCK_STREAM, server.v4, 0).addr(t)

	client := p.socket(t, unix.AF_INET, unix.SOCK_STREAM, 0)
	if err := client.connect(to); err != nil {
		t.Fatalf("connect() without the proxy = %v", err)
	}
	if err := client.send("data"); err != nil {
		t.Errorf("send() without the proxy = %v", err)
	}
	if e := n.event(t, func(e Event) bool { return e.Kind == EventFailOpen }); e.Blocked || e.Remote != to {
		t.Errorf("the event = %+v, want a flow to %s that is not blocked", e, to)
	}

	// Direct packets are opaque when the proxy is alive.
	n.beat(t)
	if err := client.send("data"); n.caps.Hooks != HooksNone && !errors.Is(err, unix.EPERM) {
		t.Errorf("send() with a live proxy = %v, want EPERM", err)
	}
	if err := p.socket(t, unix.AF_INET, unix.SOCK_STREAM, 0).connect(to); !errors.Is(err, unix.ECONNREFUSED) {
		t.Errorf("connect() with a live proxy = %v, want ECONNREFUSED from the loopback address", err)
	}
}

// The proxy of a governed peer refuses a direct connection, and the label of the
// flow would be lost.
func TestNoFailOpenToPeer(t *testing.T) {
	n := newNode(t)
	n.policy(t, policyID, guard(everyIPv4, &pb.Rule{Redirect: true, FailOpen: true}))
	client, server := n.governed(t, "client", 0), n.governed(t, "server", 0)
	to := server.listen(t, unix.SOCK_STREAM, server.v4, 0).addr(t)
	if err := client.socket(t, unix.AF_INET, unix.SOCK_STREAM, 0).connect(to); !errors.Is(err, unix.ECONNREFUSED) {
		t.Errorf("connect() to a peer without the proxy = %v, want ECONNREFUSED from the loopback address", err)
	}
}

func TestDNSRedirect(t *testing.T) {
	n := newNode(t)
	n.policy(t, policyID, guard("192.0.2.0/24", &pb.Rule{}))
	p := n.governed(t, "client", 0)
	w := n.wire(t, p)
	resolver := n.proxy(t, w, unix.SOCK_DGRAM, loopback4, wireDNSPort)
	to := netip.MustParseAddrPort("10.0.0.10:53")
	for _, connected := range []bool{false, true} {
		client := p.socket(t, unix.AF_INET, unix.SOCK_DGRAM, 0)
		var err error
		if connected {
			if err = client.connect(to); err == nil {
				err = client.send("query")
			}
		} else {
			err = client.sendTo("query", to)
		}
		if err != nil {
			t.Fatalf("connected = %t: sending a query: %v", connected, err)
		}
		from := resolver.mustReceive(t, "query")
		f, ok := n.flow(t, w, from, wireDNSPort, unix.IPPROTO_UDP)
		if !ok || f.Cookie != client.cookie(t) {
			t.Fatalf("connected = %t: the flow = %+v, %t", connected, f, ok)
		}
		if got := netip.AddrPortFrom(f.Daddr.netip(), swapPort(f.Dport)); got != to {
			t.Errorf("connected = %t: the flow goes to %s, want %s", connected, got, to)
		}
		if err := resolver.sendTo("answer", from); err != nil {
			t.Fatal(err)
		}
		if got := client.mustReceive(t, "answer"); got != to {
			t.Errorf("connected = %t: the answer comes from %s, want %s", connected, got, to)
		}
		client.close(t)
		if f, ok := n.flow(t, w, from, wireDNSPort, unix.IPPROTO_UDP); ok {
			t.Errorf("connected = %t: the flow after close(): %+v", connected, f)
		}
	}
}

func TestSteering(t *testing.T) {
	n := newNode(t)
	n.policy(t, policyID, guard("192.0.2.0/24", &pb.Rule{}))
	p := n.governed(t, "server", 0)
	peer, other := n.external(t, "peer"), n.external(t, "other")
	if err := n.SetPeer(peer.v4, false); err != nil {
		t.Fatal(err)
	}
	application := p.listen(t, unix.SOCK_STREAM, netip.IPv4Unspecified(), 8080)
	w := n.wire(t, p)
	proxy := w.listen(t, unix.SOCK_STREAM, loopback4, 0)
	w.must(t, Call{
		Op: "steer", FD: proxy.fd, Path: filepath.Join(n.cfg.PinPath, coreMapListeners),
		Addr: netip.AddrPortFrom(p.v4, 0),
	})

	reaches := func(from *process, want *sock) {
		t.Helper()
		to := netip.AddrPortFrom(p.v4, 8080)
		client := from.socket(t, unix.AF_INET, unix.SOCK_STREAM, 0)
		if err := client.connect(to); err != nil {
			t.Fatalf("%s: connect() = %v", from.name, err)
		}
		conn, peer := want.accept(t)
		if peer.Addr() != from.v4 && from.v4.IsValid() {
			t.Errorf("%s: the connection comes from %s", from.name, peer)
		}
		if got := conn.addr(t); got != to {
			t.Errorf("%s: the local address is %s, want %s", from.name, got, to)
		}
	}
	reaches(peer, application)
	for range 2 { // The second call replaces the program in place.
		if err := n.AttachNetns(p.netns, false); err != nil {
			t.Fatal(err)
		}
		reaches(peer, proxy)
		reaches(other, application)
	}
	// The proxy itself connects from the address of the pod.
	upstream := w.socket(t, unix.AF_INET, unix.SOCK_STREAM, 0)
	w.must(t, Call{Op: "bind", FD: upstream.fd, Family: unix.AF_INET, Addr: netip.AddrPortFrom(p.v4, 0)})
	if err := upstream.connect(netip.AddrPortFrom(p.v4, 8080)); err != nil {
		t.Fatal(err)
	}
	application.accept(t)

	if err := n.AttachNetns(p.netns, true); err != nil {
		t.Fatal(err)
	}
	reaches(other, proxy)
	if err := n.DetachNetns(p.netns); err != nil {
		t.Fatal(err)
	}
	netns, err := os.Open(p.netns)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = netns.Close() }()
	// The kernel frees a link some milliseconds after the removal of its pin.
	eventually(t, "the end of the program", func() bool {
		r, err := link.QueryPrograms(link.QueryOptions{Target: int(netns.Fd()), Attach: ebpf.AttachSkLookup})
		return err == nil && len(r.Programs) == 0
	})
	reaches(peer, application)
}

func fqdnKey(policy uint32, to netip.AddrPort) coreRuleKey {
	return coreRuleKey{Prefixlen: ruleKeyBits + 128, Policy: policy, Port: swapPort(to.Port()), Protocol: unix.IPPROTO_TCP, Addr: newAddr(to.Addr())}
}

// putFQDN writes a rule that comes from a DNS answer, as the wire proxy does.
func (n *node) putFQDN(t testing.TB, policy uint32, to netip.AddrPort, r *pb.Rule) (remove func()) {
	t.Helper()
	compiled, err := compileRule(r)
	if err != nil {
		t.Fatal(err)
	}
	key := fqdnKey(policy, to)
	m := n.core.Maps[coreMapFqdnRules]
	if err := m.Put(key, coreFqdnRule{Rule: compiled}); err != nil {
		t.Fatal(err)
	}
	return func() {
		t.Helper()
		if err := m.Delete(key); err != nil {
			t.Fatal(err)
		}
	}
}

// An open connection keeps its FQDN rule. A new connection does not get it.
func TestFQDNRuleOfOpenConnection(t *testing.T) {
	n := newNode(t)
	server := n.external(t, "server")
	n.policy(t, policyID, guard("192.0.2.0/24", &pb.Rule{}))
	p := n.governed(t, "client", 0)
	listener := server.listen(t, unix.SOCK_STREAM, server.v4, 0)
	to := listener.addr(t)
	source := lattice.Label{Integrity: 64}
	rule := denySecret()
	rule.Index, rule.Source = 1, source.Proto()
	remove := n.putFQDN(t, policyID, to, rule)
	client := p.socket(t, unix.AF_INET, unix.SOCK_STREAM, 0)
	if err := client.connect(to); err != nil {
		t.Fatal(err)
	}
	conn, _ := listener.accept(t)
	remove()

	if err := conn.send("page"); err != nil {
		t.Fatal(err)
	}
	client.mustReceive(t, "page")
	if got := n.Label(p.slot); got != source {
		t.Errorf("the label after the data = %+v, want %+v", got, source)
	}
	n.Join(p.slot, secret)
	if err := client.send("secret"); err != nil {
		t.Logf("send() = %v", err)
	}
	conn.mustNotReceive(t, "secret after the end of the rule")
	if err := p.socket(t, unix.AF_INET, unix.SOCK_STREAM, 0).connect(to); err != nil {
		t.Errorf("connect() after the end of the rule = %v", err)
	}
}

// An accepted connection keeps the FQDN rule that it had for its first data.
func TestFQDNRuleOfAcceptedConnection(t *testing.T) {
	n := newNode(t)
	client := n.external(t, "client")
	n.policy(t, policyID, guard("192.0.2.0/24", &pb.Rule{}))
	p := n.governed(t, "server", 0)
	listener := p.listen(t, unix.SOCK_STREAM, p.v4, 0)
	s := client.socket(t, unix.AF_INET, unix.SOCK_STREAM, 0)
	if err := s.connect(listener.addr(t)); err != nil {
		t.Fatal(err)
	}
	conn, from := listener.accept(t)
	source := lattice.Label{Integrity: 64}
	receive := func(when string) {
		t.Helper()
		n.Reset(p.slot)
		if err := s.send("data"); err != nil {
			t.Fatal(err)
		}
		conn.mustReceive(t, "data")
		if got := n.Label(p.slot); got != source {
			t.Errorf("%s: the label = %+v, want %+v", when, got, source)
		}
	}
	remove := n.putFQDN(t, policyID, from, &pb.Rule{Index: 1, Source: source.Proto()})
	receive("with the rule")
	remove()
	receive("after the end of the rule")
}

// The FQDN rule of a socket has the compartment bits of the time when the socket
// got it.
func TestFQDNRuleAfterMove(t *testing.T) {
	n := newNode(t)
	server := n.external(t, "server")
	n.policy(t, policyID, guard("192.0.2.0/24", &pb.Rule{}))
	n.policy(t, policyID+1, guard("192.0.2.0/24", &pb.Rule{}))
	p := n.governed(t, "client", 0)
	listener := server.listen(t, unix.SOCK_STREAM, server.v4, 0)
	to := listener.addr(t)
	start := lattice.Label{Secrecy: 1, Integrity: 255} // The bottom label needs no rule.
	n.Join(p.slot, start)
	remove := n.putFQDN(t, policyID, to, &pb.Rule{Index: 1})
	open := func() (client, conn *sock) {
		client = p.socket(t, unix.AF_INET, unix.SOCK_STREAM, 0)
		if err := client.connect(to); err != nil {
			t.Fatal(err)
		}
		conn, _ = listener.accept(t)
		return client, conn
	}
	outbound, outboundConn := open()
	inbound, inboundConn := open()
	remove()
	passes := func(when string, from, to *sock) {
		t.Helper()
		if err := from.send("data"); err != nil {
			t.Errorf("%s: send() = %v", when, err)
		}
		if got, _, err := to.receive(); err != nil || got != "data" {
			t.Errorf("%s: received %q, %v", when, got, err)
		}
	}
	stops := func(when string, from, to *sock) {
		t.Helper()
		_ = from.send("data") // The kernel can put the data in its buffer.
		to.mustNotReceive(t, when)
	}

	if err := n.SetPod(p.id, Pod{Slot: p.slot, Policy: policyID + 1}); err != nil {
		t.Fatal(err)
	}
	passes("new policy", outbound, outboundConn)
	passes("new policy", inboundConn, inbound)

	source := lattice.Label{Secrecy: 1, Integrity: 64}
	remove = n.putFQDN(t, policyID+1, to, &pb.Rule{Index: 1, Source: source.Proto()})
	if err := n.MoveCompartments(nil); err != nil {
		t.Fatal(err)
	}
	passes("new rule after a move", outbound, outboundConn)
	passes("new rule after a move", inboundConn, inbound)
	remove()
	n.Reset(p.slot)
	n.Join(p.slot, start)
	passes("after the end of the new rule", outbound, outboundConn)
	passes("after the end of the new rule", inboundConn, inbound)
	if got := n.Label(p.slot); got != source {
		t.Errorf("the label after the end of the new rule = %+v, want %+v", got, source)
	}

	if err := n.MoveCompartments(nil); err != nil {
		t.Fatal(err)
	}
	n.load(t)
	stops("no new rule after a move", outbound, outboundConn)
	stops("no new rule after a move", inboundConn, inbound)
	n.event(t, func(e Event) bool { return e.Kind == EventViolation && e.Blocked && e.Remote == to })
	outbound, outboundConn = open()
	passes("new connection", outbound, outboundConn)
}

func TestCopyFQDN(t *testing.T) {
	n := newNode(t)
	to := netip.MustParseAddrPort("192.0.2.1:443")
	rule := func(source, allowed uint64) *pb.Rule {
		return &pb.Rule{
			Index: 1, Source: &pb.Label{Integrity: 255, Compartments: source},
			Enforce: &pb.Guard{MaxSecrecy: 255, AllowedCompartments: allowed},
		}
	}
	const moved, removed, stays, movedTo = 1 << 0, 1 << 1, 1 << 2, 1 << 4
	n.putFQDN(t, 1, to, rule(moved|removed|stays, moved|removed|stays))
	n.putFQDN(t, 2, to, rule(1<<20, 1<<20))
	n.putFQDN(t, 6, to, rule(1<<63, math.MaxUint64))
	for _, tt := range []struct {
		name            string
		from, to        uint32
		bits            map[uint32]uint32
		source, allowed uint64
	}{
		{"the newer rule stays", 1, 2, nil, 1 << 20, 1 << 20},
		{"same dictionary", 1, 3, nil, moved | removed | stays, moved | removed | stays},
		{"different dictionary", 1, 4, map[uint32]uint32{0: 4, 2: 2}, moved | movedTo | removed | stays, movedTo | stays},
		{"no common compartment", 1, 5, map[uint32]uint32{}, moved | removed | stays, 0},
		{"guard for all compartments", 6, 7, map[uint32]uint32{0: 4}, 1 << 63, math.MaxUint64},
	} {
		if err := n.CopyFQDN(tt.from, tt.to, tt.bits); err != nil {
			t.Fatal(err)
		}
		var got coreFqdnRule
		if err := n.core.Maps[coreMapFqdnRules].Lookup(fqdnKey(tt.to, to), &got); err != nil {
			t.Fatal(err)
		}
		if source, allowed := got.Rule.Source.Compartments, got.Rule.Guards[coreGuardKindGUARD_ENFORCE].Allowed; source != tt.source || allowed != tt.allowed {
			t.Errorf("%s: the source has %b and the guard %b, want %b and %b", tt.name, source, allowed, tt.source, tt.allowed)
		}
		if got.Rule.Guards[coreGuardKindGUARD_AUDIT].Allowed != math.MaxUint64 {
			t.Errorf("%s: a guard that does not exist denies compartments", tt.name)
		}
	}
}

// The traffic between two governed pods goes through the proxy, or it needs the
// bottom label.
func TestGovernedPeer(t *testing.T) {
	n := newNode(t)
	n.policy(t, policyID, guard("192.0.2.0/24", &pb.Rule{}))
	client, server := n.governed(t, "client", 0), n.governed(t, "server", 0)
	w := n.wire(t, client)
	proxy := n.proxy(t, w, unix.SOCK_STREAM, loopback4, wirePort)
	if err := client.socket(t, unix.AF_INET, unix.SOCK_STREAM, 0).connect(netip.AddrPortFrom(server.v4, 80)); err != nil {
		t.Fatal(err)
	}
	proxy.accept(t)

	receiver := server.listen(t, unix.SOCK_DGRAM, server.v4, 0)
	sender := client.socket(t, unix.AF_INET, unix.SOCK_DGRAM, 0)
	if err := sender.sendTo("public", receiver.addr(t)); err != nil {
		t.Errorf("send() with the bottom label = %v", err)
	}
	receiver.mustReceive(t, "public")
	n.Join(client.slot, secret)
	if err := sender.sendTo("secret", receiver.addr(t)); !errors.Is(err, unix.EPERM) {
		t.Errorf("send() with a secret = %v, want EPERM", err)
	}
}

func TestEventTime(t *testing.T) {
	n := newNode(t)
	n.policy(t, policyID, guard(everyIPv4, denySecret()))
	p := n.governed(t, "client", 0)
	n.Join(p.slot, secret)
	before := time.Now()
	_ = p.socket(t, unix.AF_INET, unix.SOCK_STREAM, 0).connect(netip.MustParseAddrPort("10.0.9.9:80"))
	e := n.event(t, func(e Event) bool { return e.Kind == EventViolation })
	if e.Time.Before(before.Add(-time.Second)) || e.Time.After(time.Now().Add(time.Second)) {
		t.Errorf("the time of the event = %s, want about %s", e.Time, before)
	}
}
