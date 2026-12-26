//go:build linux

package datapath

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"

	pb "github.com/isochore/rhodamine/api/proto/v1alpha1"
	"github.com/isochore/rhodamine/pkg/lattice"
)

const (
	stampToProxy   = 0x6c770001
	stampFromProxy = 0x6c770002
	stampHandshake = 0x6c770003
)

// redirectNode returns a node with a pod whose TCP connections and DNS queries go
// to the proxy w.
func redirectNode(t *testing.T) (n *node, p *pod, w *process) {
	t.Helper()
	n = newNode(t)
	n.policy(t, policyID, guard(everyIPv4, &pb.Rule{Redirect: true}), guard(everyIPv6, &pb.Rule{Redirect: true}))
	p = n.governed(t, "client", 0)
	return n, p, n.wire(t, p)
}

// neighbor starts a governed pod in the network namespace of p.
func (n *node) neighbor(t *testing.T, p *pod) *pod {
	t.Helper()
	cgroup := mkdir(t, n.cfg.CgroupRoot, "kubepods", "pod-neighbor")
	other := &pod{id: inode(t, cgroup), process: startProcess(t, processConfig{name: "neighbor", cgroup: cgroup, netns: p.netns})}
	n.register(t, other, Pod{Slot: 40, Policy: policyID})
	return other
}

// dial opens a connection to an application in TaskScope as the wire proxy does.
func (n *node) dial(t *testing.T, w *process, p *pod, to netip.AddrPort, l lattice.Label) *sock {
	t.Helper()
	s := w.socket(t, familyOf(to.Addr()), unix.SOCK_STREAM, 0)
	n.mark(t, s, coreFlow{Daddr: newAddr(to.Addr()), Dport: swapPort(to.Port()), Policy: policyID, CgroupId: p.id})
	n.setFlowLabel(t, s.cookie(t), p, l, ebpf.UpdateNoExist)
	if err := s.connect(to); err != nil {
		t.Fatal(err)
	}
	return s
}

// flowEnded is FLOW_ENDED of flow.h, for a cookie that counts up.
const flowEnded = 1 << 62

// flows returns the entries of the flows that are open, or of those that ended and have a mark.
func (n *node) flows(t *testing.T, ended bool) map[coreFlowKey]coreFlow {
	t.Helper()
	found := map[coreFlowKey]coreFlow{}
	var k coreFlowKey
	var f coreFlow
	entries := n.core.Maps[coreMapFlows].Iterate()
	for entries.Next(&k, &f) {
		if (f.Cookie>>63 != f.Cookie>>62&1) == ended {
			found[k] = f
		}
	}
	if err := entries.Err(); err != nil {
		t.Fatal(err)
	}
	return found
}

func (n *node) mustHaveNoFlow(t *testing.T, when string) {
	t.Helper()
	if open := n.flows(t, false); len(open) != 0 {
		t.Errorf("%s: the flows %+v stay", when, open)
	}
}

func TestWithoutProxy(t *testing.T) {
	n, p, _ := redirectNode(t)
	for _, addr := range []string{"10.0.9.9", "::ffff:10.0.9.9", "fd00::9:9"} {
		for _, port := range []uint16{80, 53} {
			to := netip.AddrPortFrom(netip.MustParseAddr(addr), port)
			if err := p.socket(t, familyOf(to.Addr()), unix.SOCK_STREAM, 0).connect(to); !errors.Is(err, unix.ECONNREFUSED) {
				t.Errorf("connect(%s) = %v, want ECONNREFUSED", to, err)
			}
		}
	}
	n.mustHaveNoFlow(t, "after the errors")

	// The socket can then have a local connection, which does not go to the proxy.
	server := p.listen(t, unix.SOCK_STREAM, loopback4, 0)
	client := p.socket(t, unix.AF_INET, unix.SOCK_STREAM, 0)
	if err := client.connect(netip.MustParseAddrPort("10.0.9.9:80")); !errors.Is(err, unix.ECONNREFUSED) {
		t.Fatalf("connect() = %v, want ECONNREFUSED", err)
	}
	if err := client.connect(server.addr(t)); err != nil {
		t.Fatal(err)
	}
	conn, _ := server.accept(t)
	if err := conn.send("local"); err != nil {
		t.Fatal(err)
	}
	client.mustReceive(t, "local")
}

// A different process in the network namespace can take the ports of the proxy
// while the proxy is not there. It must exchange no data with a client.
func TestForeignListener(t *testing.T) {
	n, p, w := redirectNode(t)
	other := n.wire(t, p)
	for _, tt := range []struct{ loopback, to netip.Addr }{
		{loopback4, netip.MustParseAddr("10.0.9.9")},
		{loopback6, netip.MustParseAddr("fd00::9:9")},
	} {
		query, family := netip.AddrPortFrom(tt.to, 53), familyOf(tt.to)
		open := p.socket(t, family, unix.SOCK_DGRAM, 0)
		if err := open.connect(query); err != nil {
			t.Fatal(err)
		}
		resolver := n.proxy(t, w, unix.SOCK_DGRAM, tt.loopback, wireDNSPort)
		if err := open.send("first"); err != nil {
			t.Fatal(err)
		}
		from := resolver.mustReceive(t, "first")
		resolver.close(t)

		resolver = other.listen(t, unix.SOCK_DGRAM, tt.loopback, wireDNSPort)
		if err := open.send("query"); err != nil {
			t.Fatal(err)
		}
		unconnected := p.socket(t, family, unix.SOCK_DGRAM, 0)
		if err := unconnected.sendTo("query", query); err != nil {
			t.Fatal(err)
		}
		resolver.mustNotReceive(t, "listener of a different process")
		if err := resolver.sendTo("false answer", from); err != nil {
			t.Fatal(err)
		}
		open.mustNotReceive(t, "answer from a different process")
		for _, s := range []*sock{resolver, open, unconnected} {
			s.close(t)
		}

		for port, proxyPort := range map[uint16]uint16{80: wirePort, 53: wireDNSPort} {
			listener := other.listen(t, unix.SOCK_STREAM, tt.loopback, proxyPort)
			client := p.socket(t, family, unix.SOCK_STREAM, 0)
			client.mustNotConnect(t, netip.AddrPortFrom(tt.to, port), "listener of a different process")
			listener.mustNotAccept(t, "listener of a different process")
			client.close(t)
			listener.close(t)
		}
	}
	n.mustHaveNoFlow(t, "after the end of the clients")
}

// Both ends send a SYN, so the port needs no listener.
func TestForeignSimultaneousOpen(t *testing.T) {
	_, p, w := redirectNode(t)
	bind := func(p *process, port uint16) *sock {
		s := p.socket(t, unix.AF_INET, unix.SOCK_STREAM, 0)
		s.set(t, unix.SOL_SOCKET, unix.SO_REUSEPORT, 1)
		s.bind(t, netip.AddrPortFrom(loopback4, port))
		return s
	}
	// The kernel refuses a SYN to a port without a listener. A full backlog drops it.
	listener := bind(w, 0)
	listener.listen(t, 1)
	for range 2 {
		if err := w.socket(t, unix.AF_INET, unix.SOCK_STREAM, 0).connect(listener.addr(t)); err != nil {
			t.Fatal(err)
		}
	}
	client := bind(p.process, listener.addr(t).Port())
	bind(w, wirePort).mustNotConnect(t, client.addr(t), "full backlog")
	client.mustNotConnect(t, netip.MustParseAddrPort("10.0.9.9:80"), "SYN from a different process")
}

// A process gets the address and port of a client that ended.
func TestFlowOfEarlierClient(t *testing.T) {
	n, p, w := redirectNode(t)
	other := n.wire(t, p)
	proxy := n.proxy(t, w, unix.SOCK_STREAM, loopback4, wirePort)
	client := p.socket(t, unix.AF_INET, unix.SOCK_STREAM, 0)
	if err := client.connect(netip.MustParseAddrPort("10.0.9.9:80")); err != nil {
		t.Fatal(err)
	}
	first, from := proxy.accept(t)
	client.abort(t)

	second := other.socket(t, unix.AF_INET, unix.SOCK_STREAM, 0)
	second.bind(t, from)
	if err := second.connect(netip.AddrPortFrom(loopback4, wirePort)); err != nil {
		t.Fatal(err)
	}
	conn, got := proxy.accept(t)
	if got != from {
		t.Fatalf("the second connection comes from %s, want %s", got, from)
	}
	if f := n.accepted(t, conn); f.Cookie != 0 {
		t.Errorf("the flow of the second connection = %+v, want none", f)
	}
	if f := n.accepted(t, first); f.CgroupId != p.id {
		t.Errorf("the flow of the first connection = %+v, want pod %d", f, p.id)
	}
	if err := second.send("data"); err != nil {
		t.Fatal(err)
	}
	conn.mustNotReceive(t, "data of a process that is not governed")

	resolver := n.proxy(t, w, unix.SOCK_DGRAM, loopback4, wireDNSPort)
	client = p.socket(t, unix.AF_INET, unix.SOCK_DGRAM, 0)
	if err := client.sendTo("query", netip.MustParseAddrPort("10.0.9.9:53")); err != nil {
		t.Fatal(err)
	}
	from = resolver.mustReceive(t, "query")
	client.close(t)
	second = other.socket(t, unix.AF_INET, unix.SOCK_DGRAM, 0)
	second.bind(t, from)
	if err := second.sendTo("query", netip.AddrPortFrom(loopback4, wireDNSPort)); err != nil {
		t.Fatal(err)
	}
	resolver.mustNotReceive(t, "query of a process that is not governed")
	n.mustHaveNoFlow(t, "after the end of the clients")
}

// A new connection gets the addresses and the ports of one that ended a second before. It
// must not get the label or the destination of that one.
func TestReusedTuple(t *testing.T) {
	n, p, _, sink := taskNode(t)
	n.policy(t, policyID+1,
		guard("192.0.2.0/24", &pb.Rule{Redirect: true}), guard("2001:db8::/32", &pb.Rule{Redirect: true}),
		guard(netip.PrefixFrom(sink.v4, 32).String(), denySecret()))
	if err := n.SetPod(p.id, Pod{Slot: p.slot, Policy: policyID + 1, Flags: TaskScope}); err != nil {
		t.Fatal(err)
	}
	const port = 40000
	err := inNetns(p.netns, func() error {
		return errors.Join(
			os.WriteFile("/proc/sys/net/ipv4/ip_local_port_range", fmt.Appendf(nil, "%d %[1]d", port), 0),
			os.WriteFile("/proc/sys/net/ipv4/tcp_tw_reuse", []byte("0"), 0)) // as on GKE
	})
	if err := errors.Join(err, ReuseTimeWaitPorts(p.netns)); err != nil {
		t.Fatal(err)
	}
	w := n.wire(t, p)
	for _, tt := range []struct{ own, loopback, remote netip.Addr }{
		{p.v4, loopback4, redirected},
		{p.v6, loopback6, netip.MustParseAddr("2001:db8::1")},
	} {
		family := familyOf(tt.own)
		application := p.listen(t, unix.SOCK_STREAM, tt.own, 8080)
		proxy := n.proxy(t, w, unix.SOCK_STREAM, tt.loopback, wirePort)
		for i, l := range []lattice.Label{secret, lattice.Bottom} {
			worker := p.spawn(t)
			upstream := n.dial(t, w, p, application.addr(t), l)
			if err := upstream.send("request"); err != nil {
				t.Fatal(err)
			}
			fd := worker.must(t, Call{Op: "inherit", FD: application.fd, Value: p.pid}).N
			conn, from := (&sock{worker, fd, family}).accept(t)
			conn.mustReceive(t, "request")
			if got, want := canSend(t, worker, sink), l == lattice.Bottom; got != want || from.Port() != port {
				t.Errorf("connection %d from %s: the process can send = %t, want %t", i, from, got, want)
			}

			client, to := worker.socket(t, family, unix.SOCK_STREAM, 0), netip.AddrPortFrom(tt.remote, uint16(80+i))
			if err := errors.Join(client.connect(to), client.send("request")); err != nil {
				t.Fatal(err)
			}
			server, from := proxy.accept(t)
			server.mustReceive(t, "request")
			f := n.accepted(t, server)
			if f.Cookie != client.cookie(t) || swapPort(f.Dport) != to.Port() || from.Port() != port {
				t.Errorf("connection %d from %s: the flow = %+v, want %s", i, from, f, to)
			}
			if got, ok := n.flowLabel(t, f.Cookie, fromProcess); !ok || got != l {
				t.Errorf("connection %d from %s: the label = %+v, %t, want %+v", i, from, got, ok, l)
			}

			// The end that closes first keeps the port in TIME_WAIT.
			for _, s := range []*sock{upstream, conn, client, server} {
				s.close(t)
			}
			n.mustHaveNoFlow(t, "after the end of the connections")
			time.Sleep(1100 * time.Millisecond)
		}
	}
}

// Two processes in one network namespace can use one source port with different
// addresses. The proxy must not mix their flows.
func TestFlowsWithEqualPorts(t *testing.T) {
	n, p, w := redirectNode(t)
	other := n.neighbor(t, p)
	for _, tt := range []struct {
		typ         int
		protocol    uint8
		port, proxy uint16
	}{
		{unix.SOCK_STREAM, unix.IPPROTO_TCP, 80, wirePort},
		{unix.SOCK_DGRAM, unix.IPPROTO_UDP, 53, wireDNSPort},
	} {
		listener := n.proxy(t, w, tt.typ, loopback4, tt.proxy)
		connect := func(client *sock, to string) (from netip.AddrPort) {
			t.Helper()
			if err := client.connect(netip.AddrPortFrom(netip.MustParseAddr(to), tt.port)); err != nil {
				t.Fatal(err)
			}
			if tt.typ == unix.SOCK_STREAM {
				_, from = listener.accept(t)
				return from
			}
			if err := client.send("query"); err != nil {
				t.Fatal(err)
			}
			return listener.mustReceive(t, "query")
		}
		check := func(from netip.AddrPort, p *pod, to string) {
			t.Helper()
			f, ok := n.flow(t, w, from, tt.proxy, tt.protocol)
			if !ok || f.CgroupId != p.id || f.Daddr.netip().String() != to {
				t.Errorf("the flow of %s = %+v, %t, want pod %d to %s", from, f, ok, p.id, to)
			}
		}
		first := p.socket(t, unix.AF_INET, tt.typ, 0)
		fromFirst := connect(first, "10.0.9.1")
		second := other.socket(t, unix.AF_INET, tt.typ, 0)
		from := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.2"), fromFirst.Port())
		second.bind(t, from)
		if got := connect(second, "10.0.9.2"); got != from {
			t.Fatalf("the source of the second flow = %s, want %s", got, from)
		}
		check(fromFirst, p, "10.0.9.1")
		check(from, other, "10.0.9.2")
		second.close(t)
		check(fromFirst, p, "10.0.9.1")
	}
}

// Two UDP sockets can have the same address. Only the first one can use it for DNS.
func TestSharedDNSAddress(t *testing.T) {
	n, p, w := redirectNode(t)
	other, outside := n.neighbor(t, p), n.wire(t, p)
	resolver := n.proxy(t, w, unix.SOCK_DGRAM, loopback4, wireDNSPort)
	query, local := netip.MustParseAddrPort("10.0.9.9:53"), netip.AddrPortFrom(loopback4, 5353)
	share := func(p *process) *sock {
		s := p.socket(t, unix.AF_INET, unix.SOCK_DGRAM, 0)
		s.set(t, unix.SOL_SOCKET, unix.SO_REUSEADDR, 1)
		s.bind(t, local)
		return s
	}
	first := share(p.process)
	if err := first.sendTo("first", query); err != nil {
		t.Fatal(err)
	}
	resolver.mustReceive(t, "first")
	governed := share(other.process)
	if err := governed.sendTo("second", query); !errors.Is(err, unix.EPERM) {
		t.Errorf("sendto() of a different pod = %v, want EPERM", err)
	}
	ungoverned := share(outside)
	if err := ungoverned.sendTo("third", netip.AddrPortFrom(loopback4, wireDNSPort)); err != nil {
		t.Fatal(err)
	}
	resolver.mustNotReceive(t, "query from the address of a different client")
	if f, ok := n.flow(t, w, local, wireDNSPort, unix.IPPROTO_UDP); !ok || f.Cookie != first.cookie(t) {
		t.Errorf("the flow = %+v, %t, want that of the first socket", f, ok)
	}
	// The kernel gives a datagram to the socket that came last.
	for _, s := range []*sock{ungoverned, governed} {
		if err := resolver.sendTo("answer", local); err != nil {
			t.Fatal(err)
		}
		s.mustNotReceive(t, "answer for a different client")
		s.close(t)
	}
	if err := resolver.sendTo("answer", local); err != nil {
		t.Fatal(err)
	}
	first.mustReceive(t, "answer")
}

// The socket has one entry, also if its packets have different source addresses.
func TestDNSFromTwoAddresses(t *testing.T) {
	n, p, w := redirectNode(t)
	client := p.socket(t, unix.AF_INET6, unix.SOCK_DGRAM, 0)
	var sources []netip.AddrPort
	for _, tt := range []struct {
		loopback netip.Addr
		to       string
	}{{loopback4, "[::ffff:10.0.9.9]:53"}, {loopback6, "[fd00::9:9]:53"}} {
		resolver := n.proxy(t, w, unix.SOCK_DGRAM, tt.loopback, wireDNSPort)
		if err := client.sendTo("query", netip.MustParseAddrPort(tt.to)); err != nil {
			t.Fatal(err)
		}
		sources = append(sources, resolver.mustReceive(t, "query"))
	}
	if _, ok := n.flow(t, w, sources[1], wireDNSPort, unix.IPPROTO_UDP); !ok {
		t.Errorf("no flow of %s", sources[1])
	}
	// The next query of the socket goes to a different server.
	if err := client.sendTo("query", netip.MustParseAddrPort("[fd00::9:8]:53")); err != nil {
		t.Fatal(err)
	}
	if f, _ := n.flow(t, w, sources[1], wireDNSPort, unix.IPPROTO_UDP); f.Daddr.netip().String() != "fd00::9:8" {
		t.Errorf("the flow of the last query = %+v, want fd00::9:8", f)
	}
	client.close(t)
	n.mustHaveNoFlow(t, "after close()")
}

// Two threads can send from one socket at the same time, each with its own source address.
func TestDNSFromTwoThreads(t *testing.T) {
	n, p, w := redirectNode(t)
	n.proxy(t, w, unix.SOCK_DGRAM, loopback4, wireDNSPort)
	client := p.socket(t, unix.AF_INET, unix.SOCK_DGRAM, 0)
	var group sync.WaitGroup
	for thread := range 2 {
		group.Go(func() {
			r := p.do(Call{
				Op: "scatter", FD: client.fd, Family: unix.AF_INET, Type: 1 + thread, Value: 1 << 15,
				Addr: netip.MustParseAddrPort("10.0.9.9:53"), Data: []byte("query"),
			})
			if err := r.err(); err != nil {
				t.Error(err)
			}
		})
	}
	group.Wait()
	client.close(t)
	n.mustHaveNoFlow(t, "after close()")
}

func TestManyFlows(t *testing.T) {
	t.Run("usual", func(t *testing.T) { testManyFlows(t, func() {}) })
	// The kernel sends a delayed ACK from the interrupt of the timer. On some kernels, the end of a
	// flow then comes while this CPU is in a change of the map.
	t.Run("slow changes", func(t *testing.T) { testManyFlows(t, func() { slowInserts(t) }) })
}

func testManyFlows(t *testing.T, prepare func()) {
	n, p, w := redirectNode(t)
	proxy := n.proxy(t, w, unix.SOCK_STREAM, loopback4, wirePort)
	const clients, rounds = 16, 32
	// The clients do not wait for accept(), and a full queue of the listener loses packets.
	proxy.listen(t, clients*rounds)
	prepare()
	var group sync.WaitGroup
	for client := range clients {
		group.Go(func() {
			for round := range rounds {
				to := netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 0, 100 + byte(client), byte(round)}), 80)
				r := p.do(Call{Op: "socket", Family: unix.AF_INET, Type: unix.SOCK_STREAM})
				s := &sock{p.process, r.N, unix.AF_INET}
				if err := errors.Join(r.err(), s.connect(to), s.send(to.Addr().String()), p.do(Call{Op: "close", FD: s.fd}).err()); err != nil {
					t.Errorf("connection to %s: %v", to, err)
				}
			}
		})
	}
	var accepted []*sock
	for range clients * rounds {
		conn, _ := proxy.accept(t)
		f := n.accepted(t, conn)
		if got, _, err := conn.receive(); err != nil || f.Cookie == 0 || f.Daddr.netip().String() != got {
			t.Errorf("the flow %+v of a connection to %q, %v", f, got, err)
		}
		accepted = append(accepted, conn)
	}
	group.Wait()
	for _, conn := range accepted {
		conn.close(t)
	}
	eventually(t, "the end of the flows", func() bool { return len(n.flows(t, false)) == 0 })
	t.Logf("%d of %d flows have a mark", len(n.flows(t, true)), clients*rounds)
}

// slowInserts makes the kernel need about a millisecond to add an entry to a hash map, while it
// blocks the interrupts of the CPU. Since Linux 6.1, the kernel uses a different allocator.
func slowInserts(t *testing.T) {
	t.Helper()
	trace(t, "bpf_map_kmalloc_node", ebpf.AttachTraceFEntry, asm.Instructions{
		asm.Mov.Imm(asm.R6, 40000),
		asm.FnKtimeGetNs.Call().WithSymbol("again"),
		asm.Sub.Imm(asm.R6, 1),
		asm.JNE.Imm(asm.R6, 0, "again"),
		asm.Mov.Imm(asm.R0, 0),
		asm.Return(),
	})
}

// A program that cannot delete the entry of a flow changes its cookie. A new flow then replaces
// the entry, and deletes the labels of the earlier one.
func TestFlowAfterMark(t *testing.T) {
	n, p, w := redirectNode(t)
	const cookie = 1 << 40
	for _, tt := range []struct {
		name        string
		typ         int
		protocol    uint8
		port, proxy uint16
		accepted    uint8
	}{
		{"TCP", unix.SOCK_STREAM, unix.IPPROTO_TCP, 80, wirePort, 0},
		{"accepted TCP", unix.SOCK_STREAM, unix.IPPROTO_TCP, 81, wirePort, 1},
		{"UDP", unix.SOCK_DGRAM, unix.IPPROTO_UDP, 53, wireDNSPort, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			proxy := n.proxy(t, w, tt.typ, loopback4, tt.proxy)
			defer proxy.close(t)
			client := p.socket(t, unix.AF_INET, tt.typ, 0)
			client.bind(t, netip.AddrPortFrom(loopback4, 0))
			from, to := client.addr(t), netip.AddrPortFrom(netip.MustParseAddr("10.0.9.9"), tt.port)
			old := coreFlow{Cookie: cookie | flowEnded, Accepted: tt.accepted, CgroupId: p.id}
			if err := n.core.Maps[coreMapFlows].Put(flowKey(t, w, from, tt.proxy, tt.protocol), old); err != nil {
				t.Fatal(err)
			}
			for _, direction := range []coreFlowDirection{fromProcess, toProcess} {
				if err := n.core.Maps[coreMapFlowLabels].Put(coreFlowLabelKey{Cookie: cookie, Direction: uint32(direction)}, coreFlowLabel{}); err != nil {
					t.Fatal(err)
				}
			}
			if err := errors.Join(client.connect(to), client.send("data")); err != nil {
				t.Fatal(err)
			}
			if f, _ := n.flow(t, w, from, tt.proxy, tt.protocol); f.Cookie != client.cookie(t) || f.Daddr != newAddr(to.Addr()) {
				t.Errorf("the flow = %+v, want the cookie %d and the destination %s", f, client.cookie(t), to)
			}
			// The proxy can still read the label of a connection that it accepted.
			if _, ok := n.flowLabel(t, cookie, fromProcess); ok != (tt.accepted == 1) {
				t.Errorf("the label from the earlier process exists = %t", ok)
			}
			if _, ok := n.flowLabel(t, cookie, toProcess); ok {
				t.Error("the label to the earlier process stays")
			}
			client.close(t)
		})
	}
}

// A different thread of the socket can delete the entry first. Its memory can then have the new
// entry of this socket, which must not get a mark.
func TestNoMarkAfterDelete(t *testing.T) {
	n, p, w := redirectNode(t)
	client := p.socket(t, unix.AF_INET6, unix.SOCK_DGRAM, 0)
	send := func(to string) {
		t.Helper()
		if err := client.sendTo("query", netip.MustParseAddrPort(to)); err != nil {
			t.Fatal(err)
		}
	}
	resolver := n.proxy(t, w, unix.SOCK_DGRAM, loopback4, wireDNSPort)
	send("[::ffff:10.0.9.9]:53")
	first := resolver.mustReceive(t, "query")
	second := netip.AddrPortFrom(loopback6, first.Port())
	key := func(from netip.AddrPort) coreFlowKey { return flowKey(t, w, from, wireDNSPort, unix.IPPROTO_UDP) }
	n.replaceInDelete(t, ebpf.AttachTraceFEntry, coreMapFlows, key(first), key(second), coreFlow{Cookie: client.cookie(t), CgroupId: p.id})
	n.proxy(t, w, unix.SOCK_DGRAM, loopback6, wireDNSPort)
	send("[fd00::9:9]:53")
	if f, _ := n.flow(t, w, second, wireDNSPort, unix.IPPROTO_UDP); f.Cookie != client.cookie(t) {
		t.Errorf("the flow of the open socket = %+v, want the cookie %d", f, client.cookie(t))
	}
}

// replaceInDelete adds a program that runs before or after the function of the kernel that deletes
// the key from a hash map. The program deletes the key and then adds a different entry.
func (n *node) replaceInDelete(t *testing.T, when ebpf.AttachType, name string, deleted, added, value any) {
	t.Helper()
	m := n.core.Maps[name]
	stack := int16(0)
	put := func(v any) (int16, asm.Instructions) {
		data, err := binary.Append(nil, binary.NativeEndian, v)
		if err != nil {
			t.Fatal(err)
		}
		stack -= int16(len(data)+7) &^ 7
		var code asm.Instructions
		for i := 0; i < len(data); i += 4 {
			word := int64(int32(binary.NativeEndian.Uint32(data[i:])))
			code = append(code, asm.StoreImm(asm.R10, stack+int16(i), word, asm.Word))
		}
		return stack, code
	}
	at := func(r asm.Register, offset int16) asm.Instructions {
		return asm.Instructions{asm.Mov.Reg(r, asm.R10), asm.Add.Imm(r, int32(offset))}
	}
	want, code := put(deleted)
	key, more := put(added)
	code = append(code, more...)
	entry, more := put(value)
	code = append(code, more...)
	size := int16(m.KeySize())
	got := stack - (size+7)&^7
	code = append(code, asm.LoadMem(asm.R3, asm.R1, 8, asm.DWord)) // the key of the kernel
	code = append(code, at(asm.R1, got)...)
	code = append(code, asm.Mov.Imm(asm.R2, int32(size)), asm.FnProbeReadKernel.Call())
	for i := int16(0); i < size; i += 4 {
		code = append(code, asm.LoadMem(asm.R1, asm.R10, got+i, asm.Word), asm.LoadMem(asm.R2, asm.R10, want+i, asm.Word), asm.JNE.Reg(asm.R1, asm.R2, "end"))
	}
	code = append(append(code, asm.LoadMapPtr(asm.R1, m.FD())), at(asm.R2, want)...)
	code = append(append(code, asm.FnMapDeleteElem.Call(), asm.LoadMapPtr(asm.R1, m.FD())), at(asm.R2, key)...)
	code = append(append(code, at(asm.R3, entry)...), asm.Mov.Imm(asm.R4, 0), asm.FnMapUpdateElem.Call())
	trace(t, "htab_map_delete_elem", when, append(code, asm.Mov.Imm(asm.R0, 0).WithSymbol("end"), asm.Return()))
}

// trace adds a program to a function of the kernel.
func trace(t *testing.T, function string, when ebpf.AttachType, code asm.Instructions) {
	t.Helper()
	program, err := ebpf.NewProgram(&ebpf.ProgramSpec{Type: ebpf.Tracing, AttachType: when, AttachTo: function, License: "GPL", Instructions: code})
	if err != nil {
		t.Skip(err)
	}
	defer func() { _ = program.Close() }()
	l, err := link.AttachTracing(link.TracingOptions{Program: program})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
}

// The client ends before the proxy accepts its connection.
func TestFlowOfClosedClient(t *testing.T) {
	n, p, source, _ := proxiedNode(t)
	w := n.wire(t, p)
	proxy := n.proxy(t, w, unix.SOCK_STREAM, loopback4, wirePort)
	in, remote := open(t, p.process, source, unix.SOCK_STREAM)
	if err := remote.send("secret"); err != nil {
		t.Fatal(err)
	}
	in.mustReceive(t, "secret")
	client := p.socket(t, unix.AF_INET, unix.SOCK_STREAM, 0)
	cookie := client.cookie(t)
	if err := client.connect(netip.AddrPortFrom(redirected, 80)); err != nil {
		t.Fatal(err)
	}
	if err := client.send("secret"); err != nil {
		t.Fatal(err)
	}
	client.close(t)
	eventually(t, "the end of the flow", func() bool { return len(n.flows(t, false)) == 0 })
	conn, _ := proxy.accept(t)
	if f := n.accepted(t, conn); f.Cookie != cookie || f.CgroupId != p.id {
		t.Errorf("the flow = %+v, want the cookie %d", f, cookie)
	}
	if l, ok := n.flowLabel(t, cookie, fromProcess); !ok || l != secret {
		t.Errorf("the label = %+v, %t, want %+v", l, ok, secret)
	}
	conn.mustReceive(t, "secret")
}

// The proxy never sees these clients, so only the kernel can delete their labels.
func TestLabelsWithoutProxy(t *testing.T) {
	n, p, _, _ := proxiedNode(t)
	w := n.wire(t, p)
	empty := func(when string) {
		t.Helper()
		var k coreFlowLabelKey
		var l coreFlowLabel
		if n.core.Maps[coreMapFlowLabels].Iterate().Next(&k, &l) {
			t.Errorf("%s: the label of %+v stays", when, k)
		}
	}
	web := netip.AddrPortFrom(redirected, 80)
	if err := p.socket(t, unix.AF_INET, unix.SOCK_STREAM, 0).connect(web); !errors.Is(err, unix.ECONNREFUSED) {
		t.Errorf("connect() = %v, want ECONNREFUSED", err)
	}
	empty("refused connection")

	proxy := w.socket(t, unix.AF_INET, unix.SOCK_STREAM, 0)
	n.mark(t, proxy, coreFlow{})
	proxy.bind(t, netip.AddrPortFrom(loopback4, wirePort))
	proxy.listen(t, 1)
	for range 2 {
		if err := w.socket(t, unix.AF_INET, unix.SOCK_STREAM, 0).connect(netip.AddrPortFrom(loopback4, wirePort)); err != nil {
			t.Fatal(err)
		}
	}
	client := p.socket(t, unix.AF_INET, unix.SOCK_STREAM, 0)
	client.mustNotConnect(t, web, "full backlog")
	if _, ok := n.flowLabel(t, client.cookie(t), fromProcess); !ok {
		t.Error("the client has no label before its end")
	}
	client.close(t)
	empty("full backlog")

	resolver := n.proxy(t, w, unix.SOCK_DGRAM, loopback4, wireDNSPort)
	client = p.socket(t, unix.AF_INET, unix.SOCK_DGRAM, 0)
	if err := client.sendTo("query", netip.AddrPortFrom(redirected, 53)); err != nil {
		t.Fatal(err)
	}
	resolver.mustReceive(t, "query")
	client.close(t)
	empty("query without an answer")
	n.mustHaveNoFlow(t, "query without an answer")
}

// The proxy ends a connection before the application accepts it. The label must stay
// with the data.
func TestLabelOfClosedProxy(t *testing.T) {
	n, p, _, sink := taskNode(t)
	w := n.wire(t, p)
	for _, deferred := range []bool{false, true} {
		t.Run(fmt.Sprintf("deferred accept is %t", deferred), func(t *testing.T) {
			listener := p.socket(t, unix.AF_INET, unix.SOCK_STREAM, 0)
			if deferred {
				// The first data ends the handshake.
				listener.set(t, unix.IPPROTO_TCP, unix.TCP_DEFER_ACCEPT, 5)
			}
			listener.bind(t, netip.AddrPortFrom(p.v4, 0))
			listener.listen(t, 128)
			upstream := n.dial(t, w, p, listener.addr(t), secret)
			cookie := upstream.cookie(t)
			if err := upstream.send("secret"); err != nil {
				t.Fatal(err)
			}
			upstream.close(t)
			eventually(t, "the end of the flow", func() bool {
				_, ok := n.flowLabel(t, cookie, toProcess)
				return !ok
			})
			worker := p.spawn(t)
			fd := worker.must(t, Call{Op: "inherit", FD: listener.fd, Value: p.pid}).N
			conn, _ := (&sock{worker, fd, unix.AF_INET}).accept(t)
			if !canSend(t, worker, sink) {
				t.Error("the process cannot send before it reads the data")
			}
			conn.mustReceive(t, "secret")
			if canSend(t, worker, sink) {
				t.Error("the process that has the data can send it")
			}
		})
	}
}

// The proxy can end a connection after the ingress program passed the data of the
// handshake, and before the accepted socket gets the label.
func TestLostLabelOfHandshake(t *testing.T) {
	n, p, _, sink := taskNode(t)
	w := n.wire(t, p)
	for _, lost := range []string{coreMapFlowLabels, coreMapFlows} {
		t.Run(lost, func(t *testing.T) {
			listener := p.deferred(t)
			to := listener.addr(t)
			upstream := n.dial(t, w, p, to, secret)
			if lost == coreMapFlows {
				n.deleteInHandshake(t, lost, flowKey(t, w, upstream.addr(t), to.Port(), unix.IPPROTO_TCP))
			} else {
				n.deleteInHandshake(t, lost, coreFlowLabelKey{Cookie: upstream.cookie(t), Direction: uint32(toProcess)})
			}
			if err := upstream.send("secret"); err != nil {
				t.Fatal(err)
			}
			conn, _ := listener.accept(t)
			if got, _, err := conn.receive(); !errors.Is(err, unix.EPERM) {
				t.Errorf("receive() = %q, %v, want EPERM", got, err)
			}
			if err := conn.send("data"); !errors.Is(err, unix.EPERM) {
				t.Errorf("send() = %v, want EPERM", err)
			}
			if !canSend(t, p.process, sink) {
				t.Error("the process has a label, but it did not get the data")
			}
		})
	}
}

// deleteInHandshake adds a program that runs after the ingress program and deletes an
// entry when the data of a handshake passes.
func (n *node) deleteInHandshake(t *testing.T, name string, key any) {
	t.Helper()
	data, err := binary.Append(nil, binary.NativeEndian, key)
	if err != nil {
		t.Fatal(err)
	}
	start := -int16(len(data))
	code := asm.Instructions{
		asm.LoadMem(asm.R2, asm.R1, 32, asm.Word), // priority of struct __sk_buff
		asm.JNE.Imm(asm.R2, stampHandshake, "end"),
	}
	for i := 0; i < len(data); i += 4 {
		value := int64(int32(binary.NativeEndian.Uint32(data[i:])))
		code = append(code, asm.StoreImm(asm.R10, start+int16(i), value, asm.Word))
	}
	other, err := ebpf.NewProgram(&ebpf.ProgramSpec{
		Type: ebpf.CGroupSKB, AttachType: ebpf.AttachCGroupInetIngress, License: "GPL",
		Instructions: append(code,
			asm.LoadMapPtr(asm.R1, n.core.Maps[name].FD()),
			asm.Mov.Reg(asm.R2, asm.R10),
			asm.Add.Imm(asm.R2, int32(start)),
			asm.FnMapDeleteElem.Call(),
			asm.Mov.Imm(asm.R0, 1).WithSymbol("end"),
			asm.Return(),
		),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = other.Close() })
	l, err := link.AttachCgroup(link.CgroupOptions{
		Path: n.cfg.CgroupRoot, Attach: ebpf.AttachCGroupInetIngress, Program: other,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
}

// If a different CPU makes the accepted socket first, the kernel gives the data of the
// handshake to the ingress program again. The data needs its label there too.
func TestHandshakeDataAgain(t *testing.T) {
	n, p, _, _ := taskNode(t)
	c := n.programCall(t, p, coreProgIngress)
	c.Interface, c.Value = 1, 1
	c.Data = packet(p.v4, p.v4, unix.IPPROTO_TCP, tcp(1, 2, "secret"))
	for priority, want := range map[uint32]int{0: pass, stampFromProxy: drop, stampHandshake: drop} {
		c.Priority = priority
		if got := p.must(t, c).N; got != want {
			t.Errorf("ingress with the priority %#x = %d, want %d", priority, got, want)
		}
	}
}

// The agent did not write the address of the pod, so only the flow leads to the pod.
func TestAcceptWithoutAddress(t *testing.T) {
	n, p, _, sink := taskNode(t)
	if err := n.DeletePeer(p.v4); err != nil {
		t.Fatal(err)
	}
	listener := p.deferred(t)
	upstream := n.dial(t, n.wire(t, p), p, listener.addr(t), secret)
	if err := upstream.send("secret"); err != nil {
		t.Fatal(err)
	}
	conn, _ := listener.accept(t)
	conn.mustReceive(t, "secret")
	if canSend(t, p.process, sink) {
		t.Error("the process that has the data can send it")
	}
	if err := conn.send("answer"); err != nil {
		t.Fatal(err)
	}
	if l, ok := n.flowLabel(t, upstream.cookie(t), fromProcess); !ok || l != secret {
		t.Errorf("the label of the answer = %+v, %t, want %+v", l, ok, secret)
	}
}

// The application sends first, so it has no data from the proxy.
func TestLabelOfServerGreeting(t *testing.T) {
	n, p, source, _ := taskNode(t)
	w := n.wire(t, p)
	in, remote := open(t, p.process, source, unix.SOCK_STREAM)
	if err := remote.send("secret"); err != nil {
		t.Fatal(err)
	}
	in.mustReceive(t, "secret")
	listener := p.listen(t, unix.SOCK_STREAM, p.v4, 0)
	upstream := n.dial(t, w, p, listener.addr(t), lattice.Bottom)
	conn, _ := listener.accept(t)
	if err := conn.send("greeting"); err != nil {
		t.Fatal(err)
	}
	upstream.mustReceive(t, "greeting")
	if l, ok := n.flowLabel(t, upstream.cookie(t), fromProcess); !ok || l != secret {
		t.Errorf("the label of the greeting = %+v, %t, want %+v", l, ok, secret)
	}
}

// A reset has no label, but the application must get it.
func TestAbortOfProxy(t *testing.T) {
	n, p, _, _ := proxiedNode(t)
	w := n.wire(t, p)
	listener := p.listen(t, unix.SOCK_STREAM, p.v4, 0)
	upstream := n.dial(t, w, p, listener.addr(t), secret)
	inbound, _ := listener.accept(t)
	proxy := n.proxy(t, w, unix.SOCK_STREAM, loopback4, wirePort)
	outbound := p.socket(t, unix.AF_INET, unix.SOCK_STREAM, 0)
	if err := outbound.connect(netip.AddrPortFrom(redirected, 80)); err != nil {
		t.Fatal(err)
	}
	conn, _ := proxy.accept(t)
	for name, s := range map[string]struct{ application, proxy *sock }{"inbound": {inbound, upstream}, "outbound": {outbound, conn}} {
		received := make(chan Result, 1)
		go func() { received <- p.do(Call{Op: "recvmsg", FD: s.application.fd}) }()
		s.proxy.abort(t)
		if err := (<-received).err(); !errors.Is(err, unix.ECONNRESET) {
			t.Errorf("%s: recvmsg() = %v, want ECONNRESET", name, err)
		}
	}

	// The proxy deletes the label at the end of a connection.
	key := coreFlowLabelKey{Cookie: outbound.cookie(t), Direction: uint32(fromProcess)}
	if err := n.core.Maps[coreMapFlowLabels].Delete(key); err != nil {
		t.Fatal(err)
	}
	if err := outbound.send("late"); !errors.Is(err, unix.EPIPE) {
		t.Errorf("send() after the end = %v, want EPIPE", err)
	}
}

// CAP_NET_RAW permits a process to set SO_PRIORITY to each value.
func TestForgedStamp(t *testing.T) {
	n, p, w := redirectNode(t)
	other := n.wire(t, p)
	resolver := n.proxy(t, w, unix.SOCK_DGRAM, loopback4, wireDNSPort)
	client := p.socket(t, unix.AF_INET, unix.SOCK_DGRAM, 0)
	if err := client.sendTo("query", netip.MustParseAddrPort("10.0.9.9:53")); err != nil {
		t.Fatal(err)
	}
	from := resolver.mustReceive(t, "query")
	for stamp, to := range map[int]netip.AddrPort{stampToProxy: resolver.addr(t), stampFromProxy: from, stampHandshake: from} {
		s := other.socket(t, unix.AF_INET, unix.SOCK_DGRAM, 0)
		s.set(t, unix.SOL_SOCKET, unix.SO_PRIORITY, stamp)
		if err := s.sendTo("forged", to); !errors.Is(err, unix.EPERM) {
			t.Errorf("sendto() with the priority %#x = %v, want EPERM", stamp, err)
		}
	}
	resolver.mustNotReceive(t, "query with a forged stamp")
	client.mustNotReceive(t, "answer with a forged stamp")
}

// A raw socket sends the next segment of a connection of a different process.
func TestRawSegment(t *testing.T) {
	n, p, w := redirectNode(t)
	proxy := n.proxy(t, w, unix.SOCK_STREAM, loopback4, wirePort)
	for name, attacker := range map[string]*process{"governed": n.neighbor(t, p).process, "not governed": n.wire(t, p)} {
		client := p.socket(t, unix.AF_INET, unix.SOCK_STREAM, 0)
		if err := client.connect(netip.MustParseAddrPort("10.0.9.9:80")); err != nil {
			t.Fatal(err)
		}
		conn, from := proxy.accept(t)
		sequence := func(queue int) uint32 {
			return uint32(p.must(t, Call{Op: "sequence", FD: client.fd, Value: queue}).N)
		}
		segment := tcp(from.Port(), wirePort, "forged")
		const pushAck, receiveQueue, sendQueue = 0x18, 1, 2 // of linux/tcp.h
		segment[13] = pushAck
		binary.BigEndian.PutUint32(segment[4:], sequence(sendQueue))
		binary.BigEndian.PutUint32(segment[8:], sequence(receiveQueue))
		binary.BigEndian.PutUint16(segment[14:], math.MaxUint16) // window
		binary.BigEndian.PutUint16(segment[16:], tcpChecksum(from.Addr(), loopback4, segment))
		raw := attacker.socket(t, unix.AF_INET, unix.SOCK_RAW, unix.IPPROTO_RAW)
		data := packet(from.Addr(), loopback4, unix.IPPROTO_TCP, segment)[14:]
		want := error(nil)
		if name == "governed" {
			want = unix.EPERM
		}
		if err := raw.sendTo(string(data), netip.AddrPortFrom(loopback4, 0)); !errors.Is(err, want) {
			t.Errorf("%s: sendto() of a raw socket = %v, want %v", name, err, want)
		}
		conn.mustNotReceive(t, "segment from a raw socket, "+name)
		if err := client.send("genuine"); err != nil {
			t.Fatal(err)
		}
		conn.mustReceive(t, "genuine")
	}
}

func tcpChecksum(src, dst netip.Addr, segment []byte) uint16 {
	pseudo := append(append(src.AsSlice(), dst.AsSlice()...), 0, unix.IPPROTO_TCP, 0, byte(len(segment)))
	sum := uint32(0)
	for _, b := range [][]byte{pseudo, segment} {
		for i, v := range b {
			sum += uint32(v) << (8 * (1 - i%2))
		}
	}
	for sum > math.MaxUint16 {
		sum = sum>>16 + sum&math.MaxUint16
	}
	return ^uint16(sum)
}

// A governed process cannot select a port of the proxy itself, and it must not wait
// for an answer.
func TestPortsOfProxy(t *testing.T) {
	n, p, w := redirectNode(t)
	n.proxy(t, w, unix.SOCK_STREAM, loopback4, wirePort)
	n.proxy(t, w, unix.SOCK_DGRAM, loopback4, wireDNSPort)
	web, dns := netip.AddrPortFrom(loopback4, wirePort), netip.AddrPortFrom(loopback4, wireDNSPort)
	if err := p.socket(t, unix.AF_INET, unix.SOCK_STREAM, 0).connect(web); !errors.Is(err, unix.EPERM) {
		t.Errorf("connect(%s) = %v, want EPERM", web, err)
	}
	if err := p.socket(t, unix.AF_INET, unix.SOCK_DGRAM, 0).sendTo("query", dns); !errors.Is(err, unix.EPERM) {
		t.Errorf("sendto(%s) = %v, want EPERM", dns, err)
	}
	n.event(t, func(e Event) bool {
		return e.Kind == EventViolation && e.Blocked && e.Remote == web && e.PID == uint32(p.pid)
	})

	// A local client can have the port of the proxy as its source.
	server := p.listen(t, unix.SOCK_STREAM, loopback4, 0)
	client := w.socket(t, unix.AF_INET, unix.SOCK_STREAM, 0)
	client.bind(t, netip.AddrPortFrom(netip.MustParseAddr("127.0.0.3"), wirePort))
	if err := client.connect(server.addr(t)); err != nil {
		t.Fatal(err)
	}
	conn, _ := server.accept(t)
	if err := conn.send("reply"); err != nil {
		t.Fatal(err)
	}
	client.mustReceive(t, "reply")
}

// A different sockops program can remove the flag that calls sock_ops at the end of
// a connection.
func TestFlowWithoutStateCallback(t *testing.T) {
	n, p, w := redirectNode(t)
	other, err := ebpf.NewProgram(&ebpf.ProgramSpec{
		Type: ebpf.SockOps, License: "GPL",
		Instructions: asm.Instructions{
			asm.LoadMem(asm.R2, asm.R1, 0, asm.Word),
			asm.JNE.Imm(asm.R2, 4, "end"), // BPF_SOCK_OPS_ACTIVE_ESTABLISHED_CB
			asm.Mov.Imm(asm.R2, 0),
			asm.FnSockOpsCbFlagsSet.Call(),
			asm.Mov.Imm(asm.R0, 1).WithSymbol("end"),
			asm.Return(),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = other.Close() }()
	l, err := link.AttachCgroup(link.CgroupOptions{
		Path: filepath.Join(n.cfg.CgroupRoot, "kubepods"), Attach: ebpf.AttachCGroupSockOps, Program: other,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	proxy := n.proxy(t, w, unix.SOCK_STREAM, loopback4, wirePort)
	client := p.socket(t, unix.AF_INET, unix.SOCK_STREAM, 0)
	if err := client.connect(netip.MustParseAddrPort("10.0.9.9:80")); err != nil {
		t.Fatal(err)
	}
	proxy.accept(t)
	client.close(t)
	n.mustHaveNoFlow(t, "after close()")

	// The entry of a connection that the proxy did not accept stays.
	client = p.socket(t, unix.AF_INET, unix.SOCK_STREAM, 0)
	client.bind(t, netip.AddrPortFrom(loopback4, 0))
	from := client.addr(t)
	stale := coreFlow{Cookie: 1}
	key := flowKey(t, p.process, from, wirePort, unix.IPPROTO_TCP)
	if err := n.core.Maps[coreMapFlows].Put(key, stale); err != nil {
		t.Fatal(err)
	}
	client.mustNotConnect(t, netip.MustParseAddrPort("10.0.9.9:80"), "entry of a different socket")
	if f, _ := n.flow(t, p.process, from, wirePort, unix.IPPROTO_TCP); f != stale {
		t.Errorf("the entry = %+v, want %+v", f, stale)
	}
}
