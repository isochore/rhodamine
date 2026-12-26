//go:build linux

package datapath

import (
	"errors"
	"math"
	"net/netip"
	"path/filepath"
	"testing"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"

	pb "github.com/isochore/rhodamine/api/proto/v1alpha1"
	"github.com/isochore/rhodamine/pkg/lattice"
)

// fill adds entries to a map until it has no space.
func fill[K any](t *testing.T, m *ebpf.Map, key func(i uint32) K) {
	t.Helper()
	value := make([]byte, m.ValueSize())
	for i := range m.MaxEntries() + 1 {
		if err := m.Update(key(i), value, ebpf.UpdateNoExist); errors.Is(err, unix.E2BIG) {
			return
		} else if err != nil {
			t.Fatal(err)
		}
	}
	t.Fatalf("the map %s accepts more than %d entries", m, m.MaxEntries())
}

// A flow that the datapath cannot record must not go through.
func TestFullFlows(t *testing.T) {
	n := newNode(t)
	n.policy(t, policyID, guard(everyIPv4, &pb.Rule{Redirect: true}))
	p := n.governed(t, "client", 0)
	w := n.wire(t, p)
	proxy, resolver := n.proxy(t, w, unix.SOCK_STREAM, loopback4, wirePort), n.proxy(t, w, unix.SOCK_DGRAM, loopback4, wireDNSPort)
	fill(t, n.core.Maps[coreMapFlows], func(i uint32) coreFlowKey { return coreFlowKey{Netns: uint64(i) + 1<<32} })
	full := func(to netip.AddrPort) func(Event) bool {
		return func(e Event) bool { return e.Kind == EventMapFull && e.Blocked && e.Remote == to }
	}

	query := netip.MustParseAddrPort("10.0.9.9:53")
	if err := p.socket(t, unix.AF_INET, unix.SOCK_DGRAM, 0).sendTo("query", query); !errors.Is(err, unix.EPERM) {
		t.Errorf("sending a query = %v, want EPERM", err)
	}
	resolver.mustNotReceive(t, "query without space for its flow")
	n.event(t, full(query))

	web := netip.MustParseAddrPort("10.0.9.9:80")
	p.socket(t, unix.AF_INET, unix.SOCK_STREAM, 0).mustNotConnect(t, web, "without space for the flow")
	proxy.mustNotAccept(t, "without space for the flow")
	n.event(t, full(web))
}

// Data from the wire proxy that has no known label must not reach the application.
func TestFullFlowsInbound(t *testing.T) {
	n, p, _, _ := taskNode(t)
	w := n.wire(t, p)
	listener := p.listen(t, unix.SOCK_STREAM, p.v4, 0)
	fill(t, n.core.Maps[coreMapFlows], func(i uint32) coreFlowKey { return coreFlowKey{Netns: uint64(i) + 1<<32} })
	send := func() {
		t.Helper()
		if err := n.dial(t, w, p, listener.addr(t), secret).send("secret"); err != nil {
			t.Fatal(err)
		}
	}
	send()
	conn, _ := listener.accept(t)
	conn.mustNotReceive(t, "data without a flow")

	// The data ends the handshake, and the kernel has no socket for it before that.
	listener.set(t, unix.IPPROTO_TCP, unix.TCP_DEFER_ACCEPT, 5)
	send()
	listener.mustNotAccept(t, "data without a flow")
}

func TestFullTaskSocks(t *testing.T) {
	n, p, source, _ := taskNode(t)
	to := source.listen(t, unix.SOCK_STREAM, source.v4, 0).addr(t)
	fill(t, n.core.Maps[coreMapTaskSocks], func(i uint32) uint64 { return uint64(i) + 1<<40 })
	if err := p.socket(t, unix.AF_INET, unix.SOCK_STREAM, 0).connect(to); !errors.Is(err, unix.EPERM) {
		t.Errorf("connect() = %v, want EPERM", err)
	}
	n.event(t, func(e Event) bool { return e.Kind == EventMapFull && e.Remote == to })
}

// An accepted socket without space for its entry can get a new one later, which does not
// have the label of the data and does not lead to the proxy.
func TestFullTaskSocksOnAccept(t *testing.T) {
	top := lattice.Label{Secrecy: math.MaxUint8, Compartments: math.MaxUint64}
	for _, tt := range []struct {
		name  string
		lost  bool // the label of the data, before the socket gets it
		stays bool // the label of the answer, because the kernel does not delete it
		want  lattice.Label
	}{
		{"with the label of the data", false, false, secret},
		{"without the label of the data", true, false, top},
		{"with a label of the answer that stays", false, true, secret},
	} {
		t.Run(tt.name, func(t *testing.T) {
			n, p, _, _ := taskNode(t)
			listener := p.deferred(t)
			w := n.wire(t, p)
			// This comes before the handshake, which waits for its data only 7 seconds.
			socks, key := n.core.Maps[coreMapTaskSocks], func(i uint32) uint64 { return uint64(i) + 1<<40 }
			fill(t, socks, key)
			upstream := n.dial(t, w, p, listener.addr(t), secret)
			if tt.lost {
				n.deleteInHandshake(t, coreMapFlowLabels, coreFlowLabelKey{Cookie: upstream.cookie(t), Direction: uint32(toProcess)})
			}
			if tt.stays {
				answer := coreFlowLabelKey{Cookie: upstream.cookie(t), Direction: uint32(fromProcess)}
				if err := n.core.Maps[coreMapFlowLabels].Delete(answer); err != nil {
					t.Fatal(err)
				}
				n.replaceInDelete(t, ebpf.AttachTraceFExit, coreMapFlowLabels, answer, answer, coreFlowLabel{})
			}
			if err := upstream.send("secret"); err != nil {
				t.Fatal(err)
			}
			conn, _ := listener.accept(t)
			n.event(t, func(e Event) bool { return e.Kind == EventMapFull && e.CgroupID == p.id })
			if err := socks.Delete(key(0)); err != nil {
				t.Fatal(err)
			}
			conn.mustReceive(t, "secret")
			if got := n.Label(p.slot); got != tt.want {
				t.Errorf("the label of the pod that has the data = %+v, want %+v", got, tt.want)
			}
			if err := conn.send("answer"); err != nil {
				t.Fatal(err)
			}
			if l, ok := n.flowLabel(t, upstream.cookie(t), fromProcess); ok != tt.stays || ok && l != top {
				t.Errorf("the proxy finds the label %+v for the answer, %t", l, ok)
			}
		})
	}
}

// Without space for the label of a process, the pod gets it.
func TestFullTasks(t *testing.T) {
	n, p, source, _ := taskNode(t)
	client, remote := open(t, p.process, source, unix.SOCK_STREAM)
	fill(t, n.core.Maps[coreMapTasks], func(i uint32) uint64 { return uint64(i) })
	if err := remote.send("secret"); err != nil {
		t.Fatal(err)
	}
	client.mustReceive(t, "secret")
	if got := n.Label(p.slot); got != secret {
		t.Errorf("the label of the pod = %+v, want %+v", got, secret)
	}
}

// A process without an entry could get a label while the kernel copies its memory to the child.
func TestFullTasksFork(t *testing.T) {
	n, p, source, _ := taskNode(t)
	labeled := n.start(t, processConfig{name: "container with the secret", cgroup: mkdir(t, p.cgroup, "second")})
	client, remote := open(t, labeled, source, unix.SOCK_STREAM)
	if err := remote.send("secret"); err != nil {
		t.Fatal(err)
	}
	client.mustReceive(t, "secret")
	fill(t, n.core.Maps[coreMapTasks], func(i uint32) uint64 { return uint64(i) })
	if err := p.do(Call{Op: "spawn"}).err(); !errors.Is(err, unix.ENOMEM) {
		t.Errorf("a process without an entry: starting a process = %v, want ENOMEM", err)
	}
	n.event(t, func(e Event) bool { return e.Kind == EventMapFull && e.Blocked && e.CgroupID == p.id })
	if got := n.Label(p.slot); got != lattice.Bottom {
		t.Errorf("the label of the pod before the process with the secret starts a process = %+v, want none", got)
	}
	labeled.spawn(t)
	if got := n.Label(p.slot); got != secret {
		t.Errorf("the label of the pod after this = %+v, want %+v", got, secret)
	}
}

func TestFullEvents(t *testing.T) {
	n := newNode(t)
	n.policy(t, policyID, guard(everyIPv4, &pb.Rule{}))
	p := n.governed(t, "client", 0)
	n.Join(p.slot, secret)
	run := n.runner(t, p, coreProgEgress)
	const packets = 1 << 14 // with an event for each, because the ports differ
	func() {
		n.mu.Lock() // stops the reader
		defer n.mu.Unlock()
		for port := range uint16(packets) {
			if got := run(packet(p.v4, netip.MustParseAddr("10.0.0.1"), unix.IPPROTO_TCP, tcp(1, port, "")), 1).N; got != drop {
				t.Fatalf("egress for port %d = %d, want %d", port, got, drop)
			}
		}
	}()
	lost, err := n.LostEvents()
	if err != nil || lost == 0 {
		t.Fatalf("LostEvents() = %d, %v, want more than 0", lost, err)
	}
	eventually(t, "each event is read or counted", func() bool {
		n.mu.Lock()
		defer n.mu.Unlock()
		read := uint64(0)
		for _, e := range n.received {
			if e.Kind == EventViolation {
				read++
			}
		}
		return read+lost == packets
	})
	n.load(t)
	if got, err := n.LostEvents(); err != nil || got != lost {
		t.Errorf("LostEvents() after a restart = %d, %v, want %d", got, err, lost)
	}
}

// Without an entry, no program sees the end of the file.
func TestFullFiles(t *testing.T) {
	n, _ := hookNode(t)
	dir := makeVolume(t)
	path := filepath.Join(dir, "file")
	p := n.governed(t, "client", 0, volumeLimits(t, dir, noSecret))
	files, key := n.core.Maps[coreMapFiles], func(i uint32) uint64 { return uint64(i) }
	fill(t, files, key)
	p.mustNotOpenForWrite(t, path, "without space for the file")
	n.event(t, func(e Event) bool { return e.Kind == EventMapFull && e.Blocked && e.CgroupID == p.id })
	p.must(t, Call{Op: "open", Path: path})
	audited := n.governed(t, "audited", 0, volumeLimits(t, dir, onlyAudit))
	audited.openForWrite(t, path)
	if err := files.Delete(key(0)); err != nil {
		t.Fatal(err)
	}
	audited.must(t, Call{Op: "close", FD: audited.openForWrite(t, path)})
	if n.Join(audited.slot, secret); !n.Exceeded(audited.slot) {
		t.Error("Exceeded() = false in a pod with a guard that only audits and an open file without an entry")
	}
	p.openForWrite(t, path)
}
