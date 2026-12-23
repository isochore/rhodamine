//go:build linux

package datapath

import (
	"errors"
	"net/netip"
	"testing"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"

	pb "github.com/isoyuki/laminar/api/proto/v1alpha1"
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
	proxy, resolver := w.listen(t, unix.SOCK_STREAM, loopback4, wirePort), w.listen(t, unix.SOCK_DGRAM, loopback4, wireDNSPort)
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

	// The proxy finds no entry for the connection, and resets it.
	web := netip.MustParseAddrPort("10.0.9.9:80")
	if err := p.socket(t, unix.AF_INET, unix.SOCK_STREAM, 0).connect(web); err != nil {
		t.Fatal(err)
	}
	_, from := proxy.accept(t)
	if f, err := n.flow(t, w, from.Port(), unix.AF_INET, unix.IPPROTO_TCP); !errors.Is(err, ebpf.ErrKeyNotExist) {
		t.Errorf("the flow = %+v, %v, want no entry", f, err)
	}
	n.event(t, full(web))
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

// Without space for the label of a process, the pod gets it.
func TestFullTasks(t *testing.T) {
	n, p, source, _ := taskNode(t)
	client, remote := open(t, p.process, source, unix.SOCK_STREAM)
	fill(t, n.core.Maps[coreMapTasks], func(i uint32) uint32 { return i + 1<<30 })
	if err := remote.send("secret"); err != nil {
		t.Fatal(err)
	}
	client.mustReceive(t, "secret")
	if got := n.Label(p.slot); got != secret {
		t.Errorf("the label of the pod = %+v, want %+v", got, secret)
	}
}
