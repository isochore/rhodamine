//go:build linux

package datapath

import (
	"errors"
	"fmt"
	"math"
	"net/netip"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"

	pb "github.com/isochore/rhodamine/api/proto/v1alpha1"
	"github.com/isochore/rhodamine/pkg/lattice"
)

const (
	everyIPv4 = "0.0.0.0/0"
	everyIPv6 = "::/0"

	noHooks = "the kernel does not support eBPF programs for system calls"
)

func mapped(a netip.Addr) netip.Addr { return netip.AddrFrom16(a.As16()) }

func TestGuardOnConnect(t *testing.T) {
	n := newNode(t)
	server := n.external(t, "server")
	n.policy(t, policyID, guard(everyIPv4, denySecret()), guard(everyIPv6, denySecret()))
	p := n.governed(t, "client", 0)

	tests := []struct {
		name   string
		family int
		typ    int
		to     netip.Addr
	}{
		{"TCP over IPv4", unix.AF_INET, unix.SOCK_STREAM, server.v4},
		{"TCP over IPv6", unix.AF_INET6, unix.SOCK_STREAM, server.v6},
		{"TCP to a mapped address", unix.AF_INET6, unix.SOCK_STREAM, mapped(server.v4)},
		{"UDP over IPv4", unix.AF_INET, unix.SOCK_DGRAM, server.v4},
		{"UDP over IPv6", unix.AF_INET6, unix.SOCK_DGRAM, server.v6},
		{"UDP to a mapped address", unix.AF_INET6, unix.SOCK_DGRAM, mapped(server.v4)},
	}
	for _, label := range []lattice.Label{lattice.Bottom, secret} {
		n.Join(p.slot, label)
		var want error
		if label != lattice.Bottom {
			want = unix.EPERM
		}
		for _, tt := range tests {
			listener := server.listen(t, tt.typ, tt.to.Unmap(), 0)
			to := netip.AddrPortFrom(tt.to, listener.addr(t).Port())
			if err := p.socket(t, tt.family, tt.typ, 0).connect(to); !errors.Is(err, want) {
				t.Errorf("%s: connect() with label %+v = %v, want %v", tt.name, label, err, want)
			}
			if tt.typ == unix.SOCK_DGRAM {
				if err := p.socket(t, tt.family, tt.typ, 0).sendTo("x", to); !errors.Is(err, want) {
					t.Errorf("%s: sendto() with label %+v = %v, want %v", tt.name, label, err, want)
				}
			}
		}
	}
	e := n.event(t, func(e Event) bool { return e.Kind == EventViolation && e.Protocol == unix.IPPROTO_TCP })
	if !e.Blocked || e.CgroupID != p.id || e.PID != uint32(p.pid) || e.Rule != 1 || e.Label != secret || e.Remote.Addr() != server.v4 {
		t.Errorf("the event of the first violation = %+v", e)
	}
}

// The taint arrives when the sockets are already open.
func TestGuardOnOpenSocket(t *testing.T) {
	for _, hooks := range []bool{true, false} {
		name := "with process hooks"
		if !hooks {
			name = "without process hooks"
		}
		t.Run(name, func(t *testing.T) {
			n := newNode(t, func(_ *Config, c *Capabilities) {
				if !hooks {
					c.Hooks, c.TaskScope = HooksNone, false
				}
			})
			server := n.external(t, "server")
			n.policy(t, policyID, guard(everyIPv4, denySecret()))
			p := n.governed(t, "client", 0)
			for _, typ := range []int{unix.SOCK_STREAM, unix.SOCK_DGRAM} {
				receiver := server.listen(t, typ, server.v4, 0)
				client := p.socket(t, unix.AF_INET, typ, 0)
				if err := client.connect(receiver.addr(t)); err != nil {
					t.Fatal(err)
				}
				if err := client.send("public"); err != nil {
					t.Fatal(err)
				}
				if typ == unix.SOCK_STREAM {
					receiver, _ = receiver.accept(t)
				}
				receiver.mustReceive(t, "public")

				n.Join(p.slot, secret)
				err := client.send("secret")
				if n.caps.Hooks != HooksNone && !errors.Is(err, unix.EPERM) {
					t.Errorf("send() on socket type %d = %v, want EPERM", typ, err)
				}
				receiver.mustNotReceive(t, fmt.Sprintf("socket type %d", typ))
				n.Reset(p.slot)
			}
		})
	}
}

func TestGuardOnRawSocket(t *testing.T) {
	n := newNode(t)
	server := n.external(t, "server")
	n.policy(t, policyID, guard(everyIPv4, denySecret()))
	p := n.governed(t, "client", 0)
	echo := string([]byte{8, 0, 0, 0, 0, 0, 0, 0})
	raw := p.socket(t, unix.AF_INET, unix.SOCK_RAW, unix.IPPROTO_ICMP)
	if err := raw.sendTo(echo, netip.AddrPortFrom(server.v4, 0)); err != nil {
		t.Errorf("send() with the bottom label = %v", err)
	}
	n.Join(p.slot, secret)
	if err := raw.sendTo(echo, netip.AddrPortFrom(server.v4, 0)); !errors.Is(err, unix.EPERM) {
		t.Errorf("send() with a secret = %v, want EPERM", err)
	}
}

// The kernel puts the data of an ICMP error into the error queue of a socket, and no hook of
// the receiver sees it. The label of the sender would be lost.
func TestICMPError(t *testing.T) {
	n := newNode(t)
	if err := n.setGeneve(coreVarGeneveSends, true); err != nil {
		t.Fatal(err)
	}
	n.policy(t, policyID, guard("192.0.2.0/24", denySecret()))
	from, to := n.governed(t, "sender", 0), n.governed(t, "receiver", 0)
	for _, tt := range []struct {
		from, to                 netip.Addr
		protocol, level, recvErr int
		echo                     []byte
	}{
		{from.v4, to.v4, unix.IPPROTO_ICMP, unix.IPPROTO_IP, unix.IP_RECVERR, withChecksum([]byte{8, 0, 0, 0, 0, 0, 0, 0})},
		{from.v6, to.v6, unix.IPPROTO_ICMPV6, unix.IPPROTO_IPV6, unix.IPV6_RECVERR, []byte{128, 0, 0, 0, 0, 0, 0, 0}},
	} {
		n.Reset(from.slot)
		n.Reset(to.slot)
		family, closed := familyOf(tt.to), netip.AddrPortFrom(tt.from, 9)
		client := to.listen(t, unix.SOCK_DGRAM, tt.to, 0)
		client.set(t, tt.level, tt.recvErr, 1)
		raw := from.socket(t, family, unix.SOCK_RAW, tt.protocol)
		message := string(unreachable(client.addr(t), closed, "data"))
		if err := raw.sendTo(message, netip.AddrPortFrom(tt.to, 0)); err != nil {
			t.Errorf("sending an ICMP error to %s without a label = %v", tt.to, err)
		}
		client.mustHaveError(t, "data")

		n.Join(from.slot, secret)
		if err := raw.sendTo(message, netip.AddrPortFrom(tt.to, 0)); !errors.Is(err, unix.EPERM) {
			t.Errorf("sending an ICMP error to %s with a secret = %v, want EPERM", tt.to, err)
		}
		client.mustHaveNoError(t, "after an ICMP error with a secret")
		if got := n.Label(to.slot); got != lattice.Bottom {
			t.Errorf("the label of the receiver = %+v, want the bottom label", got)
		}

		// The errors of the kernel contain only the data of their receiver.
		if err := client.sendTo("own", closed); err != nil {
			t.Fatal(err)
		}
		client.mustHaveError(t, "own")
		if err := raw.sendTo(string(tt.echo), netip.AddrPortFrom(tt.to, 0)); err != nil {
			t.Errorf("sending an echo request to %s with a secret = %v", tt.to, err)
		}
	}
}

// A pod sends a packet to itself, and gives the address of a different host as the source.
// The kernel answers to that host with the data of the packet, and not from a socket of the pod.
func TestAnswerToForgedSource(t *testing.T) {
	n := newNode(t)
	if err := n.setGeneve(coreVarGeneveSends, true); err != nil {
		t.Fatal(err)
	}
	outside := n.external(t, "outside")
	n.policy(t, policyID, guard(netip.PrefixFrom(outside.v4, 32).String(), denySecret()), guard(netip.PrefixFrom(outside.v6, 128).String(), denySecret()))
	p, other := n.governed(t, "pod", 0), n.governed(t, "other pod", 0)

	for _, victim := range []*process{outside, other.process} {
		for _, own := range []netip.Addr{p.v4, p.v6} {
			n.Reset(p.slot)
			address, level, recvErr := victim.v4, unix.IPPROTO_IP, unix.IP_RECVERR
			if own.Is6() {
				address, level, recvErr = victim.v6, unix.IPPROTO_IPV6, unix.IPV6_RECVERR
			}
			// The pod binds the same port, so it must not be one that the kernel selects for a socket.
			receiver := victim.listen(t, unix.SOCK_DGRAM, address, 7000)
			receiver.set(t, level, recvErr, 1)
			source, closed := receiver.addr(t), netip.AddrPortFrom(own, 9)
			var send func(data string) error
			if own.Is6() {
				// This needs no capability.
				s := p.socket(t, unix.AF_INET6, unix.SOCK_DGRAM, 0)
				s.set(t, unix.IPPROTO_IPV6, unix.IPV6_FREEBIND, 1)
				s.bind(t, source)
				send = func(data string) error { return s.sendTo(data, closed) }
			} else {
				s := p.socket(t, unix.AF_INET, unix.SOCK_RAW, unix.IPPROTO_RAW)
				send = func(data string) error {
					const etherHeader = 14
					datagram := packet(address, own, unix.IPPROTO_UDP, udp(source.Port(), closed.Port(), data))
					return s.sendTo(string(datagram[etherHeader:]), netip.AddrPortFrom(own, 0))
				}
			}
			if err := send("public"); err != nil {
				t.Errorf("sending from %s without a label = %v", source, err)
			}
			receiver.mustHaveError(t, "public")
			n.Join(p.slot, secret)
			if err := send("secret"); !errors.Is(err, unix.EPERM) {
				t.Errorf("sending from %s with a secret = %v, want EPERM", source, err)
			}
			receiver.mustHaveNoError(t, "after the label increased")
			if err := p.socket(t, familyOf(own), unix.SOCK_DGRAM, 0).sendTo("secret", closed); err != nil {
				t.Errorf("sending from the pod to itself = %v", err)
			}
		}
	}
	e := n.event(t, func(e Event) bool { return e.Kind == EventViolation && e.Remote.Addr() == outside.v4 })
	if !e.Blocked || e.CgroupID != p.id || e.Protocol != unix.IPPROTO_ICMP || e.Label != secret {
		t.Errorf("the event of the answer = %+v", e)
	}
}

func TestInvisibleFamilies(t *testing.T) {
	n := newNode(t)
	if n.caps.Hooks == HooksNone {
		t.Skip(noHooks)
	}
	n.policy(t, policyID, guard(everyIPv4, denySecret()))
	governed := n.governed(t, "governed", 0)
	ungoverned := n.pod(t, "ungoverned", "besteffort")
	n.register(t, ungoverned, Pod{Slot: 40})
	unknown := n.pod(t, "unknown", "besteffort")
	external := n.external(t, "external")
	tests := []struct {
		p                *process
		family, protocol int
		want             error
	}{
		{governed.process, unix.AF_PACKET, 0, unix.EPERM},
		{governed.process, unix.AF_VSOCK, 0, unix.EPERM},
		{governed.process, unix.AF_UNIX, 0, nil},
		{governed.process, unix.AF_NETLINK, 0, nil},
		{ungoverned.process, unix.AF_PACKET, 0, nil},
		{unknown.process, unix.AF_PACKET, 0, unix.EPERM},
		{external, unix.AF_PACKET, 0, nil},
		{governed.process, unix.AF_INET, unix.IPPROTO_SMC, unix.EPERM},
		{governed.process, unix.AF_INET6, unix.IPPROTO_SMC, unix.EPERM},
		{governed.process, unix.AF_INET, 1000, unix.EPERM},
		{unknown.process, unix.AF_INET, unix.IPPROTO_SMC, unix.EPERM},
		{ungoverned.process, unix.AF_INET, 1000, unix.EINVAL},
		{external, unix.AF_INET, 1000, unix.EINVAL},
	}
	for _, tt := range tests {
		typ := unix.SOCK_DGRAM
		if tt.protocol != 0 {
			typ = unix.SOCK_STREAM
		}
		if err := tt.p.do(Call{Op: "socket", Family: tt.family, Type: typ, Protocol: tt.protocol}).err(); !errors.Is(err, tt.want) {
			t.Errorf("%s: socket(%d, %d) = %v, want %v", tt.p.name, tt.family, tt.protocol, err, tt.want)
		}
	}

	// A socket can be older than the first policy of its pod.
	packets := ungoverned.socket(t, unix.AF_PACKET, unix.SOCK_DGRAM, 0)
	smc := ungoverned.do(Call{Op: "socket", Family: unix.AF_INET, Type: unix.SOCK_STREAM, Protocol: unix.IPPROTO_SMC})
	n.register(t, ungoverned, Pod{Slot: 40, Policy: policyID})
	if err := packets.send("secret"); !errors.Is(err, unix.EPERM) {
		t.Errorf("send() on an older AF_PACKET socket = %v, want EPERM", err)
	}
	if !errors.Is(smc.err(), unix.EPROTONOSUPPORT) {
		if err := (&sock{p: ungoverned.process, fd: smc.N}).send("secret"); !errors.Is(err, unix.EPERM) {
			t.Errorf("send() on an older SMC socket = %v, want EPERM", err)
		}
	}

	// The packet hooks see each protocol that has a number in the IP header.
	for _, family := range []int{unix.AF_INET, unix.AF_INET6} {
		for protocol := 1; protocol <= unix.IPPROTO_RAW; protocol++ {
			r := governed.do(Call{Op: "socket", Family: family, Type: unix.SOCK_RAW, Protocol: protocol})
			if r.err() != nil {
				t.Errorf("socket(%d, SOCK_RAW, %d) = %v", family, protocol, r.err())
				continue
			}
			governed.must(t, Call{Op: "close", FD: r.N})
		}
		err := governed.do(Call{Op: "socket", Family: family, Type: unix.SOCK_STREAM, Protocol: unix.IPPROTO_MPTCP}).err()
		if errors.Is(err, unix.EPERM) {
			t.Errorf("socket(%d, SOCK_STREAM, IPPROTO_MPTCP) = %v", family, err)
		}
	}
}

// After its handshake, SMC sends no packets. Without process hooks, only the handshake
// shows it. This is also true for a socket that is older than the registration.
func TestSMC(t *testing.T) {
	n := newNode(t, func(_ *Config, c *Capabilities) { c.Hooks, c.TaskScope = HooksNone, false })
	sink := n.external(t, "sink")
	n.policy(t, policyID, guard(everyIPv4, denySecret()))
	p := n.governed(t, "governed", 0)
	open := func(t *testing.T, p *process, flags int) *sock {
		r := p.do(Call{Op: "socket", Family: unix.AF_INET, Type: unix.SOCK_STREAM | flags, Protocol: unix.IPPROTO_SMC})
		if errors.Is(r.err(), unix.EPROTONOSUPPORT) {
			t.Skip("the kernel has no IPPROTO_SMC")
		}
		if r.err() != nil {
			t.Fatal(r.err())
		}
		return &sock{p: p, fd: r.N, family: unix.AF_INET}
	}
	for _, tt := range []struct{ from, to *process }{{p.process, sink}, {sink, p.process}} {
		t.Run(tt.from.name, func(t *testing.T) {
			client, listener := open(t, tt.from, unix.SOCK_NONBLOCK), open(t, tt.to, 0)
			listener.bind(t, netip.AddrPortFrom(tt.to.v4, 0))
			listener.listen(t, 1)
			if err := client.connect(listener.addr(t)); !errors.Is(err, unix.EINPROGRESS) {
				t.Fatal(err)
			}
			listener.mustNotAccept(t, "with SMC")
			n.event(t, func(e Event) bool { return e.Kind == EventViolation && e.Blocked && e.Remote.Addr() == sink.v4 })
		})
	}
}

// A container of a Guaranteed pod is one level higher, and a process can make
// more cgroups below its own.
func TestCgroupLevels(t *testing.T) {
	for _, class := range []string{"", "burstable"} {
		n := newNode(t)
		n.policy(t, policyID, guard(everyIPv4, denySecret()))
		server := n.external(t, "server")
		p := n.pod(t, "client", class)
		n.register(t, p, Pod{Slot: 1, Policy: policyID})
		n.Join(1, secret)
		child := n.start(t, processConfig{name: "child", cgroup: mkdir(t, p.cgroup, "container", "child")})
		for _, client := range []*process{p.process, child} {
			to := server.listen(t, unix.SOCK_STREAM, server.v4, 0).addr(t)
			if err := client.socket(t, unix.AF_INET, unix.SOCK_STREAM, 0).connect(to); !errors.Is(err, unix.EPERM) {
				t.Errorf("class %q: connect() from %s = %v, want EPERM", class, client.name, err)
			}
		}
	}
}

func TestAudit(t *testing.T) {
	n := newNode(t)
	server := n.external(t, "server")
	rule := denySecret()
	rule.Audit, rule.OpaqueAudit, rule.Enforce, rule.OpaqueEnforce = rule.Enforce, rule.OpaqueEnforce, nil, nil
	n.policy(t, policyID, guard(everyIPv4, rule))
	p := n.governed(t, "client", 0)
	n.Join(p.slot, secret)
	listener := server.listen(t, unix.SOCK_STREAM, server.v4, 0)
	client := p.socket(t, unix.AF_INET, unix.SOCK_STREAM, 0)
	if err := client.connect(listener.addr(t)); err != nil {
		t.Fatalf("connect() = %v", err)
	}
	if err := client.send("audited"); err != nil {
		t.Fatalf("send() = %v", err)
	}
	conn, _ := listener.accept(t)
	conn.mustReceive(t, "audited")
	if e := n.event(t, func(e Event) bool { return e.Kind == EventViolation }); e.Blocked || e.Rule != 1 {
		t.Errorf("the event = %+v, want a violation of rule 1 that is not blocked", e)
	}
}

// The kernel applies a closed guard also to a pod with the lowest label. The proxy applies
// its own guards.
func TestClosedGuard(t *testing.T) {
	closed := lattice.Guard{MaxSecrecy: math.MaxUint8, AllowedCompartments: math.MaxUint64, Closed: true}.Proto()
	for _, tt := range []struct {
		name   string
		rule   *pb.Rule
		flags  uint32
		blocks bool
	}{
		{"enforce", &pb.Rule{Redirect: true, OpaqueEnforce: closed}, Closed, true},
		{"enforce for a process", &pb.Rule{Redirect: true, OpaqueEnforce: closed}, Closed | TaskScope, true},
		{"audit", &pb.Rule{Redirect: true, OpaqueAudit: closed}, Closed, false},
		{"audit for a process", &pb.Rule{Redirect: true, OpaqueAudit: closed}, Closed | TaskScope, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			n := newNode(t)
			if tt.flags&TaskScope != 0 && !n.caps.TaskScope {
				t.Skip("the kernel does not support TaskScope")
			}
			server := n.external(t, "server")
			p := n.governed(t, "client", tt.flags)
			check := func(what string, receiver *sock) {
				t.Helper()
				if tt.blocks {
					receiver.mustNotReceive(t, what)
				} else {
					receiver.mustReceive(t, "x")
				}
			}
			var clients, receivers []*sock
			for _, typ := range []int{unix.SOCK_STREAM, unix.SOCK_DGRAM} {
				receiver := server.listen(t, typ, server.v4, 0)
				client := p.socket(t, unix.AF_INET, typ, 0)
				if err := client.connect(receiver.addr(t)); err != nil {
					t.Fatal(err)
				}
				if typ == unix.SOCK_STREAM {
					receiver, _ = receiver.accept(t)
				}
				clients, receivers = append(clients, client), append(receivers, receiver)
			}
			n.policy(t, policyID, guard(everyIPv4, tt.rule))

			for i, client := range clients {
				if err := client.send("x"); tt.blocks && n.caps.Hooks != HooksNone && !errors.Is(err, unix.EPERM) {
					t.Errorf("send() on the open socket %d = %v, want EPERM", i, err)
				}
				check(fmt.Sprintf("open socket %d", i), receivers[i])
			}
			receiver := server.listen(t, unix.SOCK_DGRAM, server.v4, 0)
			client := p.socket(t, unix.AF_INET, unix.SOCK_DGRAM, 0)
			if err := client.sendTo("x", receiver.addr(t)); tt.blocks != errors.Is(err, unix.EPERM) {
				t.Errorf("sendto() = %v", err)
			}
			check("a datagram", receiver)
			if e := n.event(t, func(e Event) bool { return e.Kind == EventViolation }); e.Blocked != tt.blocks || e.Rule != 1 {
				t.Errorf("the event = %+v, want a violation of rule 1", e)
			}

			proxy := n.proxy(t, n.wire(t, p), unix.SOCK_STREAM, loopback4, wirePort)
			if err := p.socket(t, unix.AF_INET, unix.SOCK_STREAM, 0).connect(netip.AddrPortFrom(server.v4, 80)); err != nil {
				t.Errorf("connect() through the proxy = %v", err)
			}
			proxy.accept(t)
		})
	}
}

func TestUnregistered(t *testing.T) {
	for _, block := range []bool{true, false} {
		n := newNode(t, func(c *Config, _ *Capabilities) { c.BlockUnregistered = block })
		server := n.external(t, "server")
		p := n.pod(t, "new", "burstable")
		listener := server.listen(t, unix.SOCK_DGRAM, server.v4, 0)
		client := p.socket(t, unix.AF_INET, unix.SOCK_DGRAM, 0)
		err := client.sendTo("early", listener.addr(t))
		if block != errors.Is(err, unix.EPERM) {
			t.Errorf("BlockUnregistered = %t: send() = %v", block, err)
		}
		if !block {
			listener.mustReceive(t, "early")
		}
		if e := n.event(t, func(e Event) bool { return e.Kind == EventUnregistered }); e.Blocked != block || e.CgroupID != p.id {
			t.Errorf("BlockUnregistered = %t: the event = %+v", block, e)
		}

		local := p.listen(t, unix.SOCK_DGRAM, netip.MustParseAddr("127.0.0.1"), 0)
		if err := client.sendTo("local", local.addr(t)); err != nil {
			t.Errorf("BlockUnregistered = %t: send() to the loopback address = %v", block, err)
		}
		local.mustReceive(t, "local")
	}
}

// A pending pod has the network of an unregistered pod, but it gets the labels of its
// volumes.
func TestPending(t *testing.T) {
	for _, block := range []bool{true, false} {
		for _, flags := range []uint32{0, TaskScope} {
			n := newNode(t, func(c *Config, _ *Capabilities) { c.BlockUnregistered = block })
			if n.caps.Hooks == HooksNone {
				t.Skip(noHooks)
			}
			if flags != 0 && !n.caps.TaskScope {
				continue
			}
			server := n.external(t, "server")
			n.policy(t, policyID, guard(everyIPv4, denySecret()))
			p := n.governed(t, "pending", flags|Pending)
			volume := makeVolume(t)
			if err := n.SetVolume(p.id, device(t, volume), secret); err != nil {
				t.Fatal(err)
			}
			listener := server.listen(t, unix.SOCK_DGRAM, server.v4, 0)
			reader := p.spawn(t)
			client := reader.socket(t, unix.AF_INET, unix.SOCK_DGRAM, 0)
			connectAndSend := func(when string) {
				t.Helper()
				if err := client.connect(listener.addr(t)); err != nil {
					t.Fatalf("block %t, flags %d, %s: connect() = %v", block, flags, when, err)
				}
				if err := client.send(when); block != errors.Is(err, unix.EPERM) {
					t.Errorf("block %t, flags %d, %s: send() = %v", block, flags, when, err)
				}
				if !block {
					listener.mustReceive(t, when)
				}
			}
			var packets *sock
			if !block {
				packets = reader.socket(t, unix.AF_PACKET, unix.SOCK_DGRAM, 0)
				if err := packets.send("packet"); !errors.Is(err, unix.ENXIO) { // It has no interface.
					t.Errorf("flags %d: send() on a packet socket = %v, want ENXIO", flags, err)
				}
			}
			connectAndSend("before the open")
			reader.must(t, Call{Op: "open", Path: filepath.Join(volume, "file")})
			connectAndSend("after the open")
			n.event(t, func(e Event) bool { return e.Kind == EventUnregistered && e.Blocked == block && e.CgroupID == p.id })

			if err := n.SetPod(p.id, Pod{Slot: p.slot, Policy: policyID, Flags: flags}); err != nil {
				t.Fatal(err)
			}
			if err := client.send("secret"); !errors.Is(err, unix.EPERM) {
				t.Errorf("block %t, flags %d: send() of the registered pod = %v, want EPERM", block, flags, err)
			}
			if packets != nil {
				if err := packets.send("packet"); !errors.Is(err, unix.EPERM) {
					t.Errorf("flags %d: send() on the packet socket of the registered pod = %v, want EPERM", flags, err)
				}
			}
			if canSend(t, reader, server) {
				t.Errorf("block %t, flags %d: the process that read the volume can send", block, flags)
			}
			if got := canSend(t, p.process, server); got != (flags == TaskScope) {
				t.Errorf("block %t, flags %d: a different process can send = %t", block, flags, got)
			}
		}
	}
}

// A pod in the network namespace of the host is never blocked.
func TestUnregisteredHostNetwork(t *testing.T) {
	n := newNode(t)
	server := n.external(t, "server")
	listener := server.listen(t, unix.SOCK_DGRAM, server.v4, 0)
	if err := n.hostPod(t).socket(t, unix.AF_INET, unix.SOCK_DGRAM, 0).sendTo("static pod", listener.addr(t)); err != nil {
		t.Errorf("send() = %v", err)
	}
	listener.mustReceive(t, "static pod")
}

// The kernel sees no lease, so its input also raises the direct label. The wire
// proxy raises only the label of the pod for input that has a lease.
func TestDirectLabel(t *testing.T) {
	n := newNode(t)
	server := n.external(t, "server")
	fromPeer, fromFile, fromLease := lattice.Label{Integrity: 20}, secret, lattice.Label{Integrity: 255, Compartments: 1 << 9}
	n.policy(t, policyID, guard(everyIPv4, &pb.Rule{Source: fromPeer.Proto()}))
	p := n.governed(t, "client", 0)
	n.at(p.slot).all.join(fromLease)

	receiver := p.listen(t, unix.SOCK_DGRAM, p.v4, 0)
	if err := server.socket(t, unix.AF_INET, unix.SOCK_DGRAM, 0).sendTo("row", receiver.addr(t)); err != nil {
		t.Fatal(err)
	}
	receiver.mustReceive(t, "row")
	want := fromPeer
	if n.caps.Hooks != HooksNone {
		volume := makeVolume(t)
		if err := n.SetVolume(p.id, device(t, volume), fromFile); err != nil {
			t.Fatal(err)
		}
		p.must(t, Call{Op: "open", Path: filepath.Join(volume, "file")})
		want = want.Join(fromFile)
	}
	if got := n.direct(p.slot); got != want {
		t.Errorf("the direct label = %+v, want %+v", got, want)
	}
	if got := n.Label(p.slot); got != want.Join(fromLease) {
		t.Errorf("the label = %+v, want %+v", got, want.Join(fromLease))
	}
}

func TestIngressTaint(t *testing.T) {
	n := newNode(t)
	server := n.external(t, "server")
	source := lattice.Label{Integrity: 0, Lineage: lattice.Lineage("web")}
	n.policy(t, policyID, guard(everyIPv4, &pb.Rule{Source: source.Proto()}))

	for _, typ := range []int{unix.SOCK_STREAM, unix.SOCK_DGRAM} {
		p := n.governed(t, fmt.Sprintf("client%d", typ), 0)
		listener := server.listen(t, typ, server.v4, 0)
		client := p.socket(t, unix.AF_INET, typ, 0)
		if err := client.connect(listener.addr(t)); err != nil {
			t.Fatal(err)
		}
		sender := listener
		if typ == unix.SOCK_STREAM {
			sender, _ = listener.accept(t)
		} else if err := sender.connect(client.addr(t)); err != nil {
			t.Fatal(err)
		}
		if got := n.Label(p.slot); got != lattice.Bottom {
			t.Errorf("type %d: the label before the first data = %+v", typ, got)
		}
		for range 2 {
			if err := sender.send("web page"); err != nil {
				t.Fatal(err)
			}
			client.mustReceive(t, "web page")
			if got := n.Label(p.slot); got != source {
				t.Errorf("type %d: the label after the data = %+v, want %+v", typ, got, source)
			}
		}
		n.event(t, func(e Event) bool { return e.Kind == EventLabelChange && e.CgroupID == p.id && e.Label == source })
		n.mu.Lock()
		count := 0
		for _, e := range n.received {
			if e.Kind == EventLabelChange && e.CgroupID == p.id {
				count++
			}
		}
		n.mu.Unlock()
		if count != 1 {
			t.Errorf("type %d: %d label change events, want 1", typ, count)
		}
	}
}
