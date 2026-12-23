//go:build linux

package datapath

import (
	"errors"
	"fmt"
	"net/netip"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"

	"github.com/isoyuki/laminar/pkg/lattice"
)

// Flags of a pod. SetPod adds TaskJoin when a pod leaves TaskScope.
const (
	TaskScope  = uint32(corePodFlagPOD_TASK_SCOPE)
	LeaseScope = uint32(corePodFlagPOD_LEASE_SCOPE)
	TaskJoin   = uint32(corePodFlagPOD_TASK_JOIN)
)

// Pod is the kernel entry of a pod.
type Pod struct {
	Slot   uint32 // of the label; 0 is reserved
	Policy uint32 // 0 = ungoverned
	Flags  uint32
}

// SetPod registers a pod, or changes its entry in one atomic step. If the pod
// leaves TaskScope, its entry gets the flags TaskScope and TaskJoin: the kernel
// still uses the label of each process, and new labels go to the pod. The label
// of the pod is complete when SetPod returns nil.
func (d *Datapath) SetPod(cgroupID uint64, p Pod) error {
	if err := d.checkSlot(p.Slot); err != nil {
		return fmt.Errorf("pod %d: %w", cgroupID, err)
	}
	if p.Flags&TaskScope != 0 && !d.caps.TaskScope {
		return fmt.Errorf("pod %d: the kernel does not support TaskScope", cgroupID)
	}
	m := d.core.Maps[coreMapPods]
	var old corePod
	if err := m.Lookup(cgroupID, &old); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
		return fmt.Errorf("reading pod %d: %w", cgroupID, err)
	}
	leaves := old.Flags&TaskScope != 0 && p.Flags&TaskScope == 0
	if leaves {
		p.Flags |= TaskScope | TaskJoin
	}
	if err := m.Put(cgroupID, corePod{Slot: p.Slot, Policy: p.Policy, Flags: p.Flags}); err != nil {
		return fmt.Errorf("writing pod %d: %w", cgroupID, err)
	}
	if !leaves {
		return nil
	}
	if err := d.joinTasks(cgroupID, p.Slot); err != nil {
		return fmt.Errorf("joining the processes of pod %d: %w", cgroupID, err)
	}
	return nil
}

// joinTasks joins the label of each process of a pod into the pod, also of a
// process that stopped after it sent data to the wire proxy.
func (d *Datapath) joinTasks(cgroupID uint64, slot uint32) error {
	// A program that read the old flags can still write the label of a process.
	if err := waitForPrograms(); err != nil {
		return err
	}
	if _, err := matches(d.core.Maps[coreMapTasks], func(_ *uint32, t *coreTask) bool {
		if t.CgroupId == cgroupID {
			d.Join(slot, t.Label.lattice())
		}
		return false
	}); err != nil {
		return err
	}
	_, err := matches(d.core.Maps[coreMapFlows], func(_ *coreFlowKey, f *coreFlow) bool {
		if f.CgroupId == cgroupID {
			d.Join(slot, f.Sender.lattice())
		}
		return false
	})
	return err
}

func (d *Datapath) checkSlot(slot uint32) error {
	if slot == retiredSlot || int64(slot) >= int64(len(d.labels)) {
		return fmt.Errorf("the label slot is %d, want 1 to %d", slot, len(d.labels)-1)
	}
	return nil
}

// Pods returns the registered pods by cgroup ID.
func (d *Datapath) Pods() (map[uint64]Pod, error) {
	pods := map[uint64]Pod{}
	var id uint64
	var p corePod
	entries := d.core.Maps[coreMapPods].Iterate()
	for entries.Next(&id, &p) {
		pods[id] = Pod{Slot: p.Slot, Policy: p.Policy, Flags: p.Flags}
	}
	if err := entries.Err(); err != nil {
		return nil, fmt.Errorf("reading the pods: %w", err)
	}
	return pods, nil
}

// DeletePod removes the state of a pod that has no processes. The label stays in
// its slot. The entry goes last, so a call after an error is complete.
func (d *Datapath) DeletePod(cgroupID uint64) error {
	pods, err := d.Pods()
	if err != nil {
		return err
	}
	if err := d.deletePodState(cgroupID, pods); err != nil {
		return fmt.Errorf("removing pod %d: %w", cgroupID, err)
	}
	return nil
}

func (d *Datapath) deletePodState(cgroupID uint64, pods map[uint64]Pod) error {
	m := d.core.Maps
	if err := deleteMatches(m[coreMapVolumes], func(k *coreVolumeKey, _ *coreLabel) bool { return k.CgroupId == cgroupID }); err != nil {
		return err
	}
	flows, err := matches(m[coreMapFlows], func(_ *coreFlowKey, f *coreFlow) bool { return f.CgroupId == cgroupID })
	if err != nil {
		return err
	}
	for _, name := range []string{coreMapFlowLabels, coreMapFlows} {
		if err := deleteKeys(m[name], flows); err != nil {
			return err
		}
	}
	entry, ok := pods[cgroupID]
	if !ok {
		return nil
	}
	delete(pods, cgroupID)
	shared := false
	for _, p := range pods {
		shared = shared || p.Slot == entry.Slot
	}
	// The address can already belong to a different pod.
	if !shared {
		if err := deleteMatches(m[coreMapPeers], func(_ *coreAddr, p *corePeer) bool { return p.Slot == entry.Slot }); err != nil {
			return err
		}
	}
	return deleteKeys(m[coreMapPods], []uint64{cgroupID})
}

// SetVolume sets the label that the first open of a file on a device adds. dev is
// the st_dev value of the file system. DeletePod removes the entry.
func (d *Datapath) SetVolume(cgroupID, dev uint64, l lattice.Label) error {
	key := coreVolumeKey{CgroupId: cgroupID, Dev: unix.Major(dev)<<20 | unix.Minor(dev)}
	if err := d.core.Maps[coreMapVolumes].Put(key, newLabel(l)); err != nil {
		return fmt.Errorf("writing a volume of pod %d: %w", cgroupID, err)
	}
	return nil
}

// SetPeer adds the address of a governed pod on a different node. An entry for
// a pod on this node changes in one atomic step. The label of an existing remote
// peer stays.
func (d *Datapath) SetPeer(addr netip.Addr) error {
	var p corePeer
	err := d.core.Maps[coreMapPeers].Lookup(newAddr(addr), &p)
	if err == nil && p.Slot == 0 {
		return nil
	}
	if err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
		return fmt.Errorf("reading the peer %s: %w", addr, err)
	}
	return d.putPeer(addr, corePeer{Label: newLabel(lattice.Bottom)})
}

// SetLocalPeer adds or replaces the address of a governed pod on this node.
func (d *Datapath) SetLocalPeer(addr netip.Addr, slot uint32) error {
	if err := d.checkSlot(slot); err != nil {
		return fmt.Errorf("peer %s: %w", addr, err)
	}
	return d.putPeer(addr, corePeer{Label: newLabel(lattice.Bottom), Slot: slot})
}

func (d *Datapath) putPeer(addr netip.Addr, p corePeer) error {
	if !addr.IsValid() {
		return errors.New("the address of a peer is not valid")
	}
	if err := d.core.Maps[coreMapPeers].Put(newAddr(addr), p); err != nil {
		return fmt.Errorf("writing the peer %s: %w", addr, err)
	}
	return nil
}

// DeletePeer removes an address, which is then ungoverned.
func (d *Datapath) DeletePeer(addr netip.Addr) error {
	if err := deleteKeys(d.core.Maps[coreMapPeers], []coreAddr{newAddr(addr)}); err != nil {
		return fmt.Errorf("removing the peer %s: %w", addr, err)
	}
	return nil
}

// Peers returns the label slot of each peer. The slot is 0 for a pod on a
// different node.
func (d *Datapath) Peers() (map[netip.Addr]uint32, error) {
	peers := map[netip.Addr]uint32{}
	var a coreAddr
	var p corePeer
	entries := d.core.Maps[coreMapPeers].Iterate()
	for entries.Next(&a, &p) {
		peers[a.netip()] = p.Slot
	}
	if err := entries.Err(); err != nil {
		return nil, fmt.Errorf("reading the peers: %w", err)
	}
	return peers, nil
}

// matches returns the keys of the entries that match.
func matches[K, V any](m *ebpf.Map, match func(*K, *V) bool) ([]K, error) {
	var keys []K
	var k K
	var v V
	entries := m.Iterate()
	for entries.Next(&k, &v) {
		if match(&k, &v) {
			keys = append(keys, k)
		}
	}
	if err := entries.Err(); err != nil {
		return nil, fmt.Errorf("reading %s: %w", m, err)
	}
	return keys, nil
}

func deleteMatches[K, V any](m *ebpf.Map, match func(*K, *V) bool) error {
	keys, err := matches(m, match)
	if err != nil {
		return err
	}
	return deleteKeys(m, keys)
}

// deleteKeys accepts keys that a program or the wire proxy deleted before.
func deleteKeys[K any](m *ebpf.Map, keys []K) error {
	for i := range keys {
		if err := m.Delete(keys[i]); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			return fmt.Errorf("deleting from %s: %w", m, err)
		}
	}
	return nil
}
