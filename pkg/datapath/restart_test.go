//go:build linux

package datapath

import (
	"errors"
	"io/fs"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"

	pb "github.com/isochore/rhodamine/api/proto/v1alpha1"
	"github.com/isochore/rhodamine/pkg/lattice"
)

// flood sends one packet after the other until stop. No packet can leave.
func flood(t *testing.T, client *sock, to netip.AddrPort) (stop func()) {
	t.Helper()
	var end atomic.Bool
	done := make(chan int)
	go func() {
		passed := 0
		for !end.Load() {
			if err := client.sendTo("secret", to); !errors.Is(err, unix.EPERM) {
				passed++
			}
		}
		done <- passed
	}()
	return func() {
		t.Helper()
		end.Store(true)
		if passed := <-done; passed != 0 {
			t.Errorf("%d packets passed", passed)
		}
	}
}

func TestRestart(t *testing.T) {
	n := newNode(t)
	server := n.external(t, "server")
	n.policy(t, policyID, guard(everyIPv4, denySecret()))
	p := n.governed(t, "client", 0)
	n.Join(p.slot, secret)
	if err := n.AttachNetns(p.netns, true); err != nil {
		t.Fatal(err)
	}
	receiver := server.listen(t, unix.SOCK_DGRAM, server.v4, 0)
	stop := flood(t, p.socket(t, unix.AF_INET, unix.SOCK_DGRAM, 0), receiver.addr(t))
	want, err := n.Pods()
	if err != nil {
		t.Fatal(err)
	}
	for range 5 {
		n.load(t)
	}
	stop()
	receiver.mustNotReceive(t, "after the restarts")
	if got := n.Label(p.slot); got != secret {
		t.Errorf("the label after the restart = %+v, want %+v", got, secret)
	}
	if got, err := n.Pods(); err != nil || len(got) != 1 || !maps.Equal(got, want) {
		t.Errorf("Pods() = %+v, %v, want %+v", got, err, want)
	}
	if policies, err := n.Policies(); err != nil || !slices.Equal(policies, []uint32{policyID}) {
		t.Errorf("Policies() = %v, %v, want %d", policies, err, policyID)
	}
}

// The start of the enforcement stays as long as the pins, also if a load replaces
// other maps.
func TestEnforcedSince(t *testing.T) {
	start := time.Now()
	n := newNode(t)
	first := n.EnforcedSince()
	if first.Before(start.Truncate(10*time.Millisecond)) || first.After(time.Now()) {
		t.Errorf("EnforcedSince() = %v, want a time after %v", first, start)
	}
	links, err := os.ReadDir(filepath.Join(n.cfg.PinPath, linkDir))
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range links {
		if info, err := l.Info(); err != nil || first.Before(info.ModTime()) {
			t.Errorf("EnforcedSince() = %v, before the attachment of %s: %v, %v", first, l.Name(), info, err)
		}
	}
	for _, size := range []int{n.cfg.MaxPods, 2 * n.cfg.MaxPods} {
		n.cfg.MaxPods = size
		n.load(t)
		if got := n.EnforcedSince(); !got.Equal(first) {
			t.Errorf("EnforcedSince() after a restart with %d pods = %v, want %v", size, got, first)
		}
	}
	if err := Cleanup(n.cfg.PinPath); err != nil {
		t.Fatal(err)
	}
	n.load(t)
	if got := n.EnforcedSince(); !got.After(first) {
		t.Errorf("EnforcedSince() after Cleanup = %v, want a time after %v", got, first)
	}
}

// A different map size replaces the maps, the same as a new layout. All labels
// must move, and also those that change during the move.
func TestMigration(t *testing.T) {
	n := newNode(t, func(c *Config, _ *Capabilities) { c.MaxPods = wireSlots })
	source := n.external(t, "source")
	set := guard(everyIPv4, denySecret())
	want := lattice.Bottom
	var senders []*sock
	for i := range 64 + 255 {
		l := lattice.Label{Integrity: 255, Compartments: 1 << i}
		if i >= 64 {
			l = lattice.Label{Integrity: uint8(254 + 64 - i)}
		}
		want = want.Join(l)
		sender := source.listen(t, unix.SOCK_DGRAM, source.v4, 0)
		prefix := guard(netip.PrefixFrom(source.v4, 32).String(), &pb.Rule{}).Prefixes[0]
		prefix.Protocol, prefix.Port, prefix.Rule = unix.IPPROTO_UDP, uint32(sender.addr(t).Port()), uint32(i)+2
		set.Rules = append(set.Rules, &pb.Rule{Index: prefix.Rule, Source: l.Proto()})
		set.Prefixes = append(set.Prefixes, prefix)
		senders = append(senders, sender)
	}
	if err := n.WritePolicy(policyID, set); err != nil {
		t.Fatal(err)
	}
	tainted := n.governed(t, "tainted", 0)
	n.Join(tainted.slot, secret)
	stop := flood(t, tainted.socket(t, unix.AF_INET, unix.SOCK_DGRAM, 0), netip.AddrPortFrom(source.v4, 9))
	var receivers []*sock
	var addresses []netip.AddrPort
	var slots []uint32
	for _, name := range []string{"a", "b", "c", "d", "e", "f"} {
		p := n.governed(t, name, 0)
		r := p.listen(t, unix.SOCK_DGRAM, p.v4, 0)
		receivers, addresses, slots = append(receivers, r), append(addresses, r.addr(t)), append(slots, p.slot)
	}

	var rounds atomic.Int32
	done := make(chan error)
	go func() {
		for _, sender := range senders {
			for i, r := range receivers {
				if err := sender.sendTo("x", addresses[i]); err != nil {
					done <- err
					return
				}
				if _, _, err := r.receive(); err != nil {
					done <- err
					return
				}
			}
			rounds.Add(1)
		}
		done <- nil
	}()
	for _, size := range []int{2 * wireSlots, 3 * wireSlots, 32} {
		joins := startWireJoins(t, n)
		n.cfg.MaxPods = size
		n.load(t)
		t.Logf("%d labels: %d of %d rounds, %d joins of the wire proxy", size, rounds.Load(), len(senders), joins.count.Load())
		joins.check(t, n)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	stop()
	for _, slot := range slots {
		if got := n.Label(slot); got != want {
			t.Errorf("the label of slot %d = %+v, want %+v", slot, got, want)
		}
	}
	if got := n.Label(tainted.slot); got != secret {
		t.Errorf("the label of the tainted pod = %+v, want %+v", got, secret)
	}
	if got := len(n.labels); got != 3*wireSlots {
		t.Errorf("the number of slots = %d, want %d", got, 3*wireSlots)
	}
	for _, dir := range []string{n.cfg.PinPath, filepath.Join(n.cfg.PinPath, linkDir)} {
		if pins, err := filepath.Glob(filepath.Join(dir, "*"+nextSuffix)); err != nil || len(pins) != 0 {
			t.Errorf("incomplete pins: %v, %v", pins, err)
		}
	}
}

const wireSlots = 8192

// wireJoins joins labels as the wire proxy does: it maps the pinned labels, and
// it accepts a join only if the labels are not retired after it.
type wireJoins struct {
	stop     atomic.Bool
	count    atomic.Int64
	done     chan error
	accepted []lattice.Label // by slot
}

func startWireJoins(t *testing.T, n *node) *wireJoins {
	t.Helper()
	w := &wireJoins{done: make(chan error, 1), accepted: make([]lattice.Label, wireSlots)}
	for slot := uint32(wireSlots / 2); slot < wireSlots; slot++ {
		n.Reset(slot)
		w.accepted[slot] = lattice.Bottom
	}
	go func() { w.done <- w.run(filepath.Join(n.cfg.PinPath, coreMapLabels)) }()
	return w
}

func (w *wireJoins) run(pin string) error {
	labels, unmap, err := mapPinnedLabels(pin)
	if err != nil {
		return err
	}
	defer func() { unmap() }()
	const limit = (64 + 2*255) * wireSlots / 2 // each slot has this number of different changes
	start := time.Now()
	for step := 0; !w.stop.Load() && step < limit; step++ {
		slot := wireSlots/2 + step%(wireSlots/2)
		var l lattice.Label
		switch change := step / (wireSlots / 2); {
		case change < 64:
			l = lattice.Label{Integrity: 255, Compartments: 1 << change}
		case change < 64+255:
			l = lattice.Label{Integrity: 255, Secrecy: uint8(change - 63)}
		default:
			l = lattice.Label{Integrity: uint8(64 + 2*255 - 1 - change)}
		}
		// The pauses become longer, so the changes do not end before a slow migration.
		pause := time.Duration(step) * 4 * time.Microsecond * limit / time.Duration(limit-step)
		for time.Since(start) < pause && !w.stop.Load() {
			continue
		}
		for {
			labels[slot].direct.join(l)
			labels[slot].all.join(l)
			// The operations of sync/atomic are sequentially consistent.
			if labels[retiredSlot].all.tiers.Load() == 0 {
				break
			}
			unmap()
			if labels, unmap, err = mapPinnedLabels(pin); err != nil {
				return err
			}
		}
		w.accepted[slot] = w.accepted[slot].Join(l)
		w.count.Add(1)
	}
	return nil
}

func mapPinnedLabels(pin string) ([]podLabel, func(), error) {
	m, err := ebpf.LoadPinnedMap(pin, nil)
	if err != nil {
		return nil, func() {}, err
	}
	defer func() { _ = m.Close() }()
	size := int(m.MaxEntries()) * int(unsafe.Sizeof(podLabel{}))
	memory, err := unix.Mmap(m.FD(), 0, size, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	if err != nil {
		return nil, func() {}, err
	}
	labels := unsafe.Slice((*podLabel)(unsafe.Pointer(&memory[0])), m.MaxEntries())
	return labels, func() { _ = unix.Munmap(memory) }, nil
}

func (w *wireJoins) check(t *testing.T, n *node) {
	t.Helper()
	w.stop.Store(true)
	if err := <-w.done; err != nil {
		t.Error(err)
	}
	lost := 0
	for slot := uint32(wireSlots / 2); slot < wireSlots; slot++ {
		if want := w.accepted[slot]; n.Label(slot) != want || n.direct(slot) != want {
			lost++
		}
	}
	if lost != 0 {
		t.Errorf("%d labels do not have each join that the wire proxy accepted", lost)
	}
}

// A map of the wire proxy other than the labels has a new layout. The proxy needs
// one mark for all of its maps. The state of its flows is in four maps, which are
// valid only together.
func TestMigrationOfOtherMap(t *testing.T) {
	rule, value := fqdnKey(9, netip.MustParseAddrPort("192.0.2.1:443")), coreFqdnRule{ExpiresNs: 3}
	for _, tt := range []struct {
		name, layout string // of the pinned map
		keepsFlows   bool
	}{
		{coreMapFqdnRules, coreMapFqdnRules, true},
		{coreMapProxied, coreMapSocks, false},
		{coreMapFlowLabels, coreMapFlowLabels, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			n := newNode(t)
			n.Reset(5)
			n.Join(5, secret)
			labels, unmap, err := mapPinnedLabels(filepath.Join(n.cfg.PinPath, coreMapLabels))
			if err != nil {
				t.Fatal(err)
			}
			defer unmap()
			spec, err := loadCore()
			if err != nil {
				t.Fatal(err)
			}
			layout := spec.Maps[tt.layout]
			layout.MaxEntries /= 2
			old, err := ebpf.NewMap(layout)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = old.Close() }()
			pin := filepath.Join(n.cfg.PinPath, tt.name)
			if err := errors.Join(os.Remove(pin), old.Pin(pin)); err != nil {
				t.Fatal(err)
			}
			if tt.keepsFlows {
				if err := old.Put(rule, value); err != nil {
					t.Fatal(err)
				}
			}
			flow, label := coreFlowKey{Netns: 1}, coreFlowLabelKey{Cookie: 1}
			if err := errors.Join(n.core.Maps[coreMapFlows].Put(flow, coreFlow{Cookie: 1}), n.core.Maps[coreMapFlowLabels].Put(label, coreFlowLabel{})); err != nil {
				t.Fatal(err)
			}
			before := map[string]*ebpf.Map{}
			for _, name := range flowMaps {
				before[name] = n.core.Maps[name]
			}
			n.load(t)
			if labels[retiredSlot].all.tiers.Load() == 0 {
				t.Error("the old labels are not retired")
			}
			if got := n.labels[retiredSlot].all.tiers.Load(); got != 0 {
				t.Errorf("the mark of the new labels = %d, want 0", got)
			}
			if got := n.Label(5); got != secret {
				t.Errorf("the label after the migration = %+v, want %+v", got, secret)
			}
			if tt.keepsFlows {
				var key coreRuleKey
				var got coreFqdnRule
				// A lookup also finds an entry with a shorter prefix.
				m := n.core.Maps[tt.name]
				if err := errors.Join(m.NextKey(nil, &key), m.Lookup(rule, &got)); err != nil || key != rule || got != value {
					t.Errorf("the entry after the migration = %+v, %+v, %v, want %+v, %+v", key, got, err, rule, value)
				}
			}
			for name, m := range before {
				if got := mapID(t, m) == mapID(t, n.core.Maps[name]); got != tt.keepsFlows {
					t.Errorf("%s is the same map = %t, want %t", name, got, tt.keepsFlows)
				}
			}
			if err := n.core.Maps[coreMapFlows].Lookup(flow, &coreFlow{}); (err == nil) != tt.keepsFlows {
				t.Errorf("the flow after the migration: %v", err)
			}
		})
	}
}

// Versions after this one add fields to the labels.
func TestMigrationToLongerLabels(t *testing.T) {
	newNode(t)
	spec, err := loadCore()
	if err != nil {
		t.Fatal(err)
	}
	layout := spec.Maps[coreMapLabels]
	layout.Key, layout.Value = nil, nil
	create := func() *ebpf.Map {
		layout.ValueSize += 8
		m, err := ebpf.NewMap(layout)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = m.Close() })
		return m
	}
	const slot = uint32(5)
	old, longer := create(), create()
	put := func(l lattice.Label) {
		value := make([]byte, old.ValueSize())
		writeLabel(value, l)
		if err := old.Put(slot, value); err != nil {
			t.Fatal(err)
		}
	}
	get := func(m *ebpf.Map, slot uint32) lattice.Label {
		value, err := m.LookupBytes(slot)
		if err != nil {
			t.Fatal(err)
		}
		return readLabel(value)
	}
	put(lattice.Bottom)
	c, err := newMapCopy(coreMapLabels, old, longer)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.start(); err != nil {
		t.Fatal(err)
	}
	put(secret)
	tx := transaction{copies: []mapCopy{*c}}
	if err := tx.finishCopies(); err != nil {
		t.Fatal(err)
	}
	if got := get(longer, slot); got != secret {
		t.Errorf("the label after the migration = %+v, want %+v", got, secret)
	}
	if get(old, retiredSlot) == (lattice.Label{}) {
		t.Error("the old labels are not retired")
	}
	if err := tx.rollback(); err != nil {
		t.Fatal(err)
	}
	if got := get(old, retiredSlot); got != (lattice.Label{}) {
		t.Errorf("the mark of the old labels after a rollback = %+v, want none", got)
	}
}

// The first upgrade makes the limits. The earlier labels can have more slots than the
// configuration, and more than earlier limits.
func TestLoadWithoutLimits(t *testing.T) {
	n := newNode(t)
	slots, pin := len(n.labels), filepath.Join(n.cfg.PinPath, coreMapLimits)
	n.cfg.MaxPods = slots / 2
	spec, err := loadCore()
	if err != nil {
		t.Fatal(err)
	}
	smaller := spec.Maps[coreMapLimits]
	smaller.MaxEntries = uint32(n.cfg.MaxPods)
	for _, exists := range []bool{false, true} {
		if err := os.Remove(pin); err != nil {
			t.Fatal(err)
		}
		if exists {
			m, err := ebpf.NewMap(smaller)
			if err != nil {
				t.Fatal(err)
			}
			if err := errors.Join(m.Pin(pin), m.Close()); err != nil {
				t.Fatal(err)
			}
		}
		n.load(t)
		if len(n.labels) != slots || len(n.limits) != slots {
			t.Errorf("%d labels and %d limits, want %d", len(n.labels), len(n.limits), slots)
		}
	}
}

func mapID(t *testing.T, m *ebpf.Map) ebpf.MapID {
	t.Helper()
	info, err := m.Info()
	if err != nil {
		t.Fatal(err)
	}
	id, _ := info.ID()
	return id
}

// An agent stops in the middle of a migration, and the next one starts.
func TestInterruptedMigration(t *testing.T) {
	for _, committed := range []bool{false, true} {
		n := newNode(t)
		server := n.external(t, "server")
		n.policy(t, policyID, guard(everyIPv4, denySecret()))
		p := n.governed(t, "client", 0)
		n.Join(p.slot, secret)
		stop := flood(t, p.socket(t, unix.AF_INET, unix.SOCK_DGRAM, 0), netip.AddrPortFrom(server.v4, 9))

		n.cfg.MaxPods *= 2
		tx, err := newTransaction(n.cfg.PinPath)
		if err != nil {
			t.Fatal(err)
		}
		d := &Datapath{pinPath: n.cfg.PinPath, caps: n.caps}
		if err := d.load(tx, n.cfg, inode(t, n.cfg.CgroupRoot)); err != nil {
			t.Fatal(err)
		}
		next := filepath.Join(n.cfg.PinPath, coreMapLabels+nextSuffix)
		for _, step := range tx.done {
			if _, err := os.Lstat(next); !committed || errors.Is(err, fs.ErrNotExist) {
				break
			}
			if err := step(); err != nil {
				t.Fatal(err)
			}
		}
		// The end of a process closes its files.
		if err := d.Close(); err != nil {
			t.Fatal(err)
		}

		n.load(t)
		stop()
		if got := n.Label(p.slot); got != secret {
			t.Errorf("committed = %t: the label = %+v, want %+v", committed, got, secret)
		}
		if got := n.labels[retiredSlot].all.tiers.Load(); got != 0 {
			t.Errorf("committed = %t: the mark = %d, want 0", committed, got)
		}
		for _, dir := range []string{n.cfg.PinPath, filepath.Join(n.cfg.PinPath, linkDir)} {
			if pins, err := filepath.Glob(filepath.Join(dir, "*"+nextSuffix)); err != nil || len(pins) != 0 {
				t.Errorf("committed = %t: incomplete pins: %v, %v", committed, pins, err)
			}
		}
	}
}

// After an error, the programs and maps of the earlier agent stay.
func TestLoadError(t *testing.T) {
	n := newNode(t)
	server := n.external(t, "server")
	n.policy(t, policyID, guard(everyIPv4, denySecret()))
	p := n.governed(t, "client", 0)
	n.Join(p.slot, secret)
	stop := flood(t, p.socket(t, unix.AF_INET, unix.SOCK_DGRAM, 0), netip.AddrPortFrom(server.v4, 9))
	pins := func() []string {
		var all []string
		for _, dir := range []string{"*", "links/*"} {
			found, err := filepath.Glob(filepath.Join(n.cfg.PinPath, dir))
			if err != nil {
				t.Fatal(err)
			}
			all = append(all, found...)
		}
		return all
	}
	before := pins()

	// The last link has a wrong type, so all other steps are complete.
	last := filepath.Join(n.cfg.PinPath, linkDir, coreProgSteerPeers)
	m, err := n.core.Maps[coreMapPods].Clone() // Pin moves an existing pin.
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = m.Close() }()
	if err := m.Pin(last); err != nil {
		t.Fatal(err)
	}
	cfg := n.cfg
	cfg.MaxPods *= 2
	if d, err := Load(cfg, n.caps); err == nil {
		t.Errorf("Load() with a damaged pin = nil, want an error. Close() = %v", d.Close())
	}
	if err := os.Remove(last); err != nil {
		t.Fatal(err)
	}
	if after := pins(); !slices.Equal(after, before) {
		t.Errorf("the pins after the error = %v, want %v", after, before)
	}
	stop()
	n.load(t)
	if got := n.Label(p.slot); got != secret {
		t.Errorf("the label after the error = %+v, want %+v", got, secret)
	}
}

// The address of a pod moves to a different node, and then the agent removes the
// pod. The address must be governed at each moment.
func TestPeerMove(t *testing.T) {
	n := newNode(t)
	n.policy(t, policyID, guard("192.0.2.0/24", &pb.Rule{}))
	p, moving := n.governed(t, "client", 0), n.governed(t, "moving", 0)
	n.Join(p.slot, secret)
	stop := flood(t, p.socket(t, unix.AF_INET, unix.SOCK_DGRAM, 0), netip.AddrPortFrom(moving.v4, 9))
	for range 100 {
		if err := n.SetPeer(moving.v4, false); err != nil {
			t.Fatal(err)
		}
		if err := n.DeletePod(moving.id); err != nil {
			t.Fatal(err)
		}
		if err := n.SetPod(moving.id, Pod{Slot: moving.slot, Policy: policyID}); err != nil {
			t.Fatal(err)
		}
		if err := n.SetLocalPeer(moving.v4, moving.slot); err != nil {
			t.Fatal(err)
		}
	}
	stop()
}

func TestDeletePod(t *testing.T) {
	n := newNode(t)
	n.policy(t, policyID, guard("192.0.2.0/24", &pb.Rule{}))
	p, other := n.governed(t, "client", 0), n.governed(t, "other", 0)
	for id, slot := range map[uint64]uint32{p.id: p.slot, other.id: other.slot} {
		if err := n.SetVolume(id, unix.Mkdev(8, 1), secret); err != nil {
			t.Fatal(err)
		}
		if err := n.SetLimits(id, slot, Limits{Hidden: noSecret}); err != nil {
			t.Fatal(err)
		}
		if err := n.core.Maps[coreMapFlows].Put(coreFlowKey{Netns: id}, coreFlow{CgroupId: id}); err != nil {
			t.Fatal(err)
		}
		if err := n.core.Maps[coreMapFlowLabels].Put(coreFlowLabelKey{Cookie: id}, coreFlowLabel{CgroupId: id}); err != nil {
			t.Fatal(err)
		}
	}
	if err := n.DeletePolicy(policyID); err == nil {
		t.Error("DeletePolicy() of a policy set in use = nil, want an error")
	}
	if err := n.DeletePod(p.id); err != nil {
		t.Fatal(err)
	}
	peers, err := n.Peers()
	if want := map[netip.Addr]Peer{other.v4: {Slot: other.slot}, other.v6: {Slot: other.slot}}; err != nil || !maps.Equal(peers, want) {
		t.Errorf("Peers() = %v, %v, want %v", peers, err, want)
	}
	if n.Join(p.slot, secret); n.Exceeded(p.slot) {
		t.Error("Exceeded() = true in the slot of the deleted pod, want false")
	}
	for name, count := range map[string]int{
		coreMapPods: 1, coreMapVolumes: 1, coreMapVolumeLimits: 1, coreMapWriters: 1, coreMapFlows: 1, coreMapFlowLabels: 1,
	} {
		var key, value []byte
		got := 0
		for entries := n.core.Maps[name].Iterate(); entries.Next(&key, &value); {
			got++
		}
		if got != count {
			t.Errorf("%s has %d entries, want %d", name, got, count)
		}
	}
}
