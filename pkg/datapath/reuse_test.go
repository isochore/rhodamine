//go:build linux

package datapath

import (
	"errors"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"

	"github.com/isochore/rhodamine/pkg/lattice"
)

// race calls write on a different CPU while a program reads the maps.
func race(t *testing.T, run func(data []byte, repeat int) Result, data []byte, write func() error) {
	t.Helper()
	stop, done := make(chan struct{}), make(chan error, 1)
	go func() {
		for {
			select {
			case <-stop:
				done <- nil
				return
			default:
			}
			if err := write(); err != nil {
				done <- err
				return
			}
		}
	}()
	for end := time.Now().Add(3 * time.Second); time.Now().Before(end); {
		run(data, 100_000)
	}
	close(stop)
	if err := <-done; err != nil {
		t.Error(err)
	}
}

// The kernel gives the element of a replaced entry to the next new entry, also while
// a program reads it. No program can use the new value for the old key.
func TestReusedElements(t *testing.T) {
	mine, other := lattice.Label{Integrity: 255, Compartments: 1}, lattice.Label{Integrity: 255, Compartments: 2}

	t.Run("FQDN rule", func(t *testing.T) {
		n := newNode(t)
		n.policy(t, policyID, guard(everyIPv4, denySecret()))
		p := n.governed(t, "client", 0)
		remote := netip.MustParseAddr("10.101.7.9")
		entry := func(addr netip.Addr, source lattice.Label) (coreRuleKey, coreFqdnRule) {
			r := denySecret()
			r.Source = source.Proto()
			compiled, err := compileRule(r)
			if err != nil {
				t.Fatal(err)
			}
			return fqdnKey(policyID, netip.AddrPortFrom(addr, 443)), coreFqdnRule{Rule: compiled}
		}
		key, rule := entry(remote, mine)
		otherKey, otherRule := entry(remote.Next(), other)
		m := n.core.Maps[coreMapFqdnRules]
		data := packet(remote, p.v4, unix.IPPROTO_TCP, tcp(443, 1, "data"))
		race(t, n.runner(t, p, coreProgIngress), data, func() error {
			return errors.Join(m.Put(key, rule), m.Put(otherKey, otherRule))
		})
		if got := n.Label(p.slot); got != mine {
			t.Errorf("the label of the pod = %+v, want %+v", got, mine)
		}
	})

	t.Run("pod", func(t *testing.T) {
		n := newNode(t)
		rule := denySecret()
		rule.Source = mine.Proto()
		n.policy(t, policyID, guard(everyIPv4, rule))
		p, neighbor := n.governed(t, "client", 0), n.governed(t, "neighbor", 0)
		netns := uint32(0)
		data := packet(netip.MustParseAddr("10.101.7.9"), p.v4, unix.IPPROTO_TCP, tcp(443, 1, "data"))
		race(t, n.runner(t, p, coreProgIngress), data, func() error {
			netns++
			return errors.Join(
				n.SetPod(p.id, Pod{Slot: p.slot, Policy: policyID, NodeNetns: netns}),
				n.SetPod(neighbor.id, Pod{Slot: neighbor.slot, Policy: policyID, NodeNetns: netns}))
		})
		if got := n.Label(p.slot); got != mine {
			t.Errorf("the label of the pod = %+v, want %+v", got, mine)
		}
		if got := n.Label(neighbor.slot); got != lattice.Bottom {
			t.Errorf("the label of the other pod = %+v, want the bottom label", got)
		}
	})
}

// The kernel replaces an entry of a hash map in two steps, and a lookup between them does
// not find the key. On arm64, a second lookup can also find none. The entries that a
// program must always find thus change in place, or they are in a trie.
func TestReplacedEntry(t *testing.T) {
	mustNotHave := func(t *testing.T, n *node, wrong func(Event) bool) {
		t.Helper()
		n.mu.Lock()
		defer n.mu.Unlock()
		if i := slices.IndexFunc(n.received, wrong); i >= 0 {
			t.Errorf("a program used the wrong entry: the event is %+v", n.received[i])
		}
	}
	remote := netip.MustParseAddr("10.101.7.9")

	for name, class := range map[string]string{"pod": "burstable", "guaranteed pod": ""} {
		t.Run(name, func(t *testing.T) {
			n := newNode(t)
			p := n.pod(t, "ungoverned", class)
			n.register(t, p, Pod{Slot: 100})
			// The kernel now refuses each write of user space.
			if err := n.core.Maps[coreMapPods].Freeze(); err != nil {
				t.Fatal(err)
			}
			// Cleanup would also write to it.
			if err := n.core.Maps[coreMapPods].Unpin(); err != nil {
				t.Fatal(err)
			}
			netns := uint32(0)
			data := packet(p.v4, remote, unix.IPPROTO_TCP, tcp(1, 443, "data"))
			race(t, n.runner(t, p, coreProgEgress), data, func() error {
				netns++
				return n.SetPod(p.id, Pod{Slot: 100, NodeNetns: netns})
			})
			mustNotHave(t, n, func(e Event) bool { return e.Kind == EventUnregistered })
			pods, err := n.Pods()
			if want := (Pod{Slot: 100, NodeNetns: netns}); err != nil || pods[p.id] != want {
				t.Errorf("the entry = %+v, %v, want %+v", pods[p.id], err, want)
			}
		})
	}

	t.Run("old policy set of a pending pod", func(t *testing.T) {
		n := newNode(t)
		n.policy(t, policyID, guard(everyIPv4, denySecret()))
		p := n.governed(t, "client", 0)
		n.Join(p.slot, secret)
		data := packet(p.v4, remote, unix.IPPROTO_TCP, tcp(1, 443, "data"))
		race(t, n.runner(t, p, coreProgEgress), data, func() error {
			for _, pod := range []Pod{{Slot: p.slot, Flags: Pending}, {Slot: p.slot, Policy: policyID, Flags: Pending}, {Slot: p.slot}} {
				if err := n.SetPod(p.id, pod); err != nil {
					return err
				}
			}
			return nil
		})
		mustNotHave(t, n, func(e Event) bool { return e.Rule != 0 })
	})

	t.Run("volume", func(t *testing.T) {
		n := newNode(t)
		if err := errors.Join(n.SetVolume(1, 2, secret), n.core.Maps[coreMapVolumes].Freeze(), n.SetVolume(1, 2, secret)); err != nil {
			t.Fatal(err)
		}
		if err := n.SetVolume(1, 2, lattice.Bottom); !errors.Is(err, ErrOtherLabel) {
			t.Errorf("SetVolume() with a different label = %v, want %v", err, ErrOtherLabel)
		}
	})

	t.Run("FQDN rule", func(t *testing.T) {
		n := newNode(t)
		set := guard(everyIPv4, denySecret())
		external := denySecret()
		external.Index = 2
		set.Rules = append(set.Rules, external)
		set.Prefixes[0].Rule = external.Index
		n.policy(t, policyID, set)
		p := n.governed(t, "client", 0)
		n.Join(p.slot, secret)
		// The race alone cannot show a miss of a hash map if no other key is in the bucket.
		if got := n.core.Maps[coreMapFqdnRules].Type(); got != ebpf.LPMTrie {
			t.Errorf("the type of the map = %v, want %v", got, ebpf.LPMTrie)
		}
		to := netip.AddrPortFrom(remote, 443)
		put := func() { n.putFQDN(t, policyID, to, set.Rules[0]) }
		put()
		data := packet(p.v4, remote, unix.IPPROTO_TCP, tcp(1, 443, "data"))
		race(t, n.runner(t, p, coreProgEgress), data, func() error { put(); return nil })
		mustNotHave(t, n, func(e Event) bool { return e.Rule == external.Index })
	})
}
