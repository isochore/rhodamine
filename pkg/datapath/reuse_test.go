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

	"github.com/isoyuki/laminar/pkg/lattice"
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
		entry := func(addr netip.Addr, source lattice.Label) (coreFqdnKey, coreFqdnRule) {
			r := denySecret()
			r.Source = source.Proto()
			compiled, err := compileRule(r)
			if err != nil {
				t.Fatal(err)
			}
			return coreFqdnKey{Policy: policyID, Port: swapPort(443), Protocol: unix.IPPROTO_TCP, Addr: newAddr(addr)}, coreFqdnRule{Rule: compiled}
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

// neighbor returns a key that is in the bucket of key.
func neighbor[K comparable](t *testing.T, m *ebpf.Map, key K, value any, candidate func(n uint32) K) K {
	t.Helper()
	count := m.MaxEntries() / 2
	for first := uint32(1); ; first += count {
		if first > 100*count {
			t.Fatal("no key is in the same bucket")
		}
		candidates := make([]K, count)
		for i := range candidates {
			candidates[i] = candidate(first + uint32(i))
			if err := m.Put(candidates[i], value); err != nil {
				t.Fatal(err)
			}
		}
		// A new entry is the first one of its bucket.
		next := func(k K) (after K) {
			if err := errors.Join(m.Put(k, value), m.NextKey(k, &after)); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
				t.Fatal(err)
			}
			return after
		}
		other := next(key)
		if slices.Contains(candidates, other) && next(other) == key {
			return other
		}
		if err := deleteKeys(m, candidates); err != nil {
			t.Fatal(err)
		}
	}
}

// The kernel replaces an entry in two steps. A lookup that is at a different entry of
// the bucket between the steps does not find the key.
func TestReplacedEntry(t *testing.T) {
	replace := func(m *ebpf.Map, value any, keys ...any) func() error {
		return func() error {
			for _, key := range keys {
				if err := m.Put(key, value); err != nil {
					return err
				}
				time.Sleep(50 * time.Microsecond) // The two lookups of a program are closer.
			}
			return nil
		}
	}
	mustNotHave := func(t *testing.T, n *node, wrong func(Event) bool) {
		t.Helper()
		n.mu.Lock()
		defer n.mu.Unlock()
		if i := slices.IndexFunc(n.received, wrong); i >= 0 {
			t.Errorf("a program did not find the entry: the event is %+v", n.received[i])
		}
	}
	remote := netip.MustParseAddr("10.101.7.9")

	for name, class := range map[string]string{"pod": "burstable", "guaranteed pod": ""} {
		t.Run(name, func(t *testing.T) {
			n := newNode(t)
			p := n.pod(t, "ungoverned", class)
			n.register(t, p, Pod{Slot: 100})
			m, value := n.core.Maps[coreMapPods], corePod{Slot: 100}
			other := neighbor(t, m, p.id, value, func(n uint32) uint64 { return uint64(n) })
			data := packet(p.v4, remote, unix.IPPROTO_TCP, tcp(1, 443, "data"))
			race(t, n.runner(t, p, coreProgEgress), data, replace(m, value, other, p.id))
			mustNotHave(t, n, func(e Event) bool { return e.Kind == EventUnregistered })
		})
	}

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
		rule, err := compileRule(set.Rules[0])
		if err != nil {
			t.Fatal(err)
		}
		m, value := n.core.Maps[coreMapFqdnRules], coreFqdnRule{Rule: rule}
		key := coreFqdnKey{Policy: policyID, Port: swapPort(443), Protocol: unix.IPPROTO_TCP, Addr: newAddr(remote)}
		other := neighbor(t, m, key, value, func(n uint32) coreFqdnKey {
			other := key
			other.Policy = policyID + n
			return other
		})
		data := packet(p.v4, remote, unix.IPPROTO_TCP, tcp(1, 443, "data"))
		race(t, n.runner(t, p, coreProgEgress), data, replace(m, value, other, key))
		mustNotHave(t, n, func(e Event) bool { return e.Rule == external.Index })
	})
}
