//go:build linux

package datapath

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"unsafe"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"

	"github.com/isochore/rhodamine/pkg/lattice"
)

// Flags of a pod. SetPod adds TaskJoin when a pod leaves TaskScope. The network treats
// a pod with Pending as unregistered, but its processes get labels, also from volumes.
// A pod needs Closed if a guard of its policy set accepts no label.
const (
	TaskScope  = uint32(corePodFlagPOD_TASK_SCOPE)
	LeaseScope = uint32(corePodFlagPOD_LEASE_SCOPE)
	TaskJoin   = uint32(corePodFlagPOD_TASK_JOIN)
	Pending    = uint32(corePodFlagPOD_PENDING)
	Closed     = uint32(corePodFlagPOD_CLOSED)
)

// Pod is the kernel entry of a pod.
type Pod struct {
	Slot      uint32 // of the label; 0 is reserved
	Policy    uint32 // 0 = ungoverned
	Flags     uint32
	NodeNetns uint32 // from NodeNetns; 0 = the guards also apply to replies to processes of the node
}

// SetPod registers a pod, or changes its entry in place. If the pod leaves
// TaskScope, its entry gets the flags TaskScope and TaskJoin: the kernel still uses
// the label of each process, and new labels go to the pod. The label of the pod is
// complete when SetPod returns nil.
func (d *Datapath) SetPod(cgroupID uint64, p Pod) error {
	if err := d.checkSlot(p.Slot); err != nil {
		return fmt.Errorf("pod %d: %w", cgroupID, err)
	}
	if p.Flags&TaskScope != 0 && !d.caps.TaskScope {
		return fmt.Errorf("pod %d: the kernel does not support TaskScope", cgroupID)
	}
	if p.Flags&TaskScope != 0 && !d.tasks {
		if err := transact(d.pinPath, d.attachLateTasks); err != nil {
			return fmt.Errorf("pod %d: %w", cgroupID, err)
		}
	}
	m := d.core.Maps[coreMapPods]
	var old corePod
	err := m.Lookup(cgroupID, &old)
	if err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
		return fmt.Errorf("reading pod %d: %w", cgroupID, err)
	}
	leaves := old.Flags&TaskScope != 0 && p.Flags&TaskScope == 0
	if leaves {
		p.Flags |= TaskScope | TaskJoin
	}
	entry := corePod{Slot: p.Slot, Policy: p.Policy, Flags: p.Flags, NodeNetns: p.NodeNetns}
	if entry == old && !leaves {
		return nil
	}
	if old == (corePod{}) {
		err = d.put(m, cgroupID, entry)
	} else {
		err = d.changePod(cgroupID, old, entry)
	}
	if err != nil {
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

// changePod does not replace the entry, because a program could then find no pod. A
// program reads the slot and the policy set in one step, and the flags in a different one.
func (d *Datapath) changePod(cgroupID uint64, old, entry corePod) error {
	change := func(entry corePod) error {
		return errors.Join(
			d.core.Variables[coreVarChangedPodId].Set(cgroupID),
			d.core.Variables[coreVarChangedPod].Set(entry),
			d.run(coreProgChangePod))
	}
	// A pod that gets its network must not use it with the old policy set.
	if old.Flags&^entry.Flags&Pending != 0 {
		pending := entry
		pending.Flags = old.Flags
		if err := errors.Join(change(pending), waitForPrograms()); err != nil {
			return err
		}
	}
	return change(entry)
}

// joinTasks joins the label of each process of a pod into the pod, also of a
// process that stopped after it sent data to the wire proxy.
func (d *Datapath) joinTasks(cgroupID uint64, slot uint32) error {
	// A program that read the old flags can still write the label of a process.
	if err := waitForPrograms(); err != nil {
		return err
	}
	if _, err := matches(d.core.Maps[coreMapTasks], func(_ *uint64, t *coreTask) bool {
		if t.CgroupId == cgroupID {
			d.Join(slot, t.Label.lattice())
		}
		return false
	}); err != nil {
		return err
	}
	_, err := matches(d.core.Maps[coreMapFlowLabels], func(k *coreFlowLabelKey, l *coreFlowLabel) bool {
		if l.CgroupId == cgroupID && k.Direction == uint32(coreFlowDirectionFLOW_FROM_PROCESS) {
			d.Join(slot, l.Label.lattice())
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
		pods[id] = Pod{Slot: p.Slot, Policy: p.Policy, Flags: p.Flags, NodeNetns: p.NodeNetns}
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
	d.settled = false
	if err := deleteMatches(m[coreMapVolumes], func(k *coreVolumeKey, _ *coreLabel) bool { return k.CgroupId == cgroupID }); err != nil {
		return err
	}
	if err := deleteMatches(m[coreMapFlows], func(_ *coreFlowKey, f *coreFlow) bool { return f.CgroupId == cgroupID }); err != nil {
		return err
	}
	if err := deleteMatches(m[coreMapFlowLabels], func(_ *coreFlowLabelKey, l *coreFlowLabel) bool { return l.CgroupId == cgroupID }); err != nil {
		return err
	}
	entry, ok := pods[cgroupID]
	if !ok {
		return nil
	}
	delete(pods, cgroupID)
	// A different pod can still read data that this pod sent to a Unix socket.
	if _, err := matches(m[coreMapUnixSocks], func(_ *uint64, ends *coreUnixEnds) bool {
		if p, ok := pods[ends.Peer]; ok && ends.Owner == cgroupID {
			d.Join(p.Slot, d.Label(entry.Slot))
		}
		return false
	}); err != nil {
		return err
	}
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

// ErrOtherLabel tells that a volume has a label, and that it stays. A program could find
// no label while the kernel replaces it.
var ErrOtherLabel = errors.New("the volume has a different label")

// SetVolume sets the label that the first open of a file on a device adds. dev is
// the device of the superblock as unix.Mkdev returns it. This is the number in
// /proc/self/mountinfo, and not always st_dev. DeletePod removes the entry. After
// ErrOtherLabel, the caller must join the label into the pod.
func (d *Datapath) SetVolume(cgroupID, dev uint64, l lattice.Label) error {
	m := d.core.Maps[coreMapVolumes]
	key := coreVolumeKey{CgroupId: cgroupID, Dev: unix.Major(dev)<<20 | unix.Minor(dev)}
	var old coreLabel
	err := m.Lookup(key, &old)
	if errors.Is(err, ebpf.ErrKeyNotExist) {
		err = d.put(m, key, newLabel(l))
	} else if err == nil && old != newLabel(l) {
		err = ErrOtherLabel
	}
	if err != nil {
		return fmt.Errorf("writing a volume of pod %d: %w", cgroupID, err)
	}
	return nil
}

// SetPeer adds or changes the address of a governed pod on a different node.
// geneve tells whether that node adds and reads the Geneve option. This replaces an
// entry for a pod on this node, and a program at the same time can find none. The
// label of an existing remote peer stays.
func (d *Datapath) SetPeer(addr netip.Addr, geneve bool) error {
	return d.setRemote(addr, corePeerFlagPEER_GENEVE*corePeerFlag(toUint32(geneve)))
}

// SetService adds or changes the address of a Service that has a governed pod.
// geneve tells whether each endpoint is a governed pod on a node that adds and
// reads the Geneve option, and whether a reply has the address of this pod as its
// destination on this node.
func (d *Datapath) SetService(addr netip.Addr, geneve bool) error {
	return d.setRemote(addr, corePeerFlagPEER_SERVICE|corePeerFlagPEER_GENEVE*corePeerFlag(toUint32(geneve)))
}

func (d *Datapath) setRemote(addr netip.Addr, flags corePeerFlag) error {
	p, err := d.peer(addr)
	if err != nil {
		return err
	}
	if p == nil || p.Slot != 0 {
		return d.putPeer(addr, corePeer{Label: newLabel(lattice.Bottom), Flags: uint32(flags)})
	}
	err = errors.Join(
		d.core.Variables[coreVarChangedPeer].Set(newAddr(addr)),
		d.core.Variables[coreVarChangedFlags].Set(uint32(flags)))
	if err == nil {
		err = d.run(coreProgChangePeer)
	}
	if err != nil {
		return fmt.Errorf("changing the peer %s: %w", addr, err)
	}
	return nil
}

// SetLocalPeer adds or replaces the address of a governed pod on this node. An
// entry that has this slot does not change, because it can have labels that the
// pod did not receive yet.
func (d *Datapath) SetLocalPeer(addr netip.Addr, slot uint32) error {
	if err := d.checkSlot(slot); err != nil {
		return fmt.Errorf("peer %s: %w", addr, err)
	}
	p, err := d.peer(addr)
	if err != nil || (p != nil && p.Slot == slot) {
		return err
	}
	return d.putPeer(addr, corePeer{Label: newLabel(lattice.Bottom), Slot: slot})
}

// peer returns the entry of an address, or nil.
func (d *Datapath) peer(addr netip.Addr) (*corePeer, error) {
	var p corePeer
	if err := d.core.Maps[coreMapPeers].Lookup(newAddr(addr), &p); errors.Is(err, ebpf.ErrKeyNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, fmt.Errorf("reading the peer %s: %w", addr, err)
	}
	return &p, nil
}

func (d *Datapath) putPeer(addr netip.Addr, p corePeer) error {
	if !addr.IsValid() {
		return errors.New("the address of a peer is not valid")
	}
	if err := d.put(d.core.Maps[coreMapPeers], newAddr(addr), p); err != nil {
		return fmt.Errorf("writing the peer %s: %w", addr, err)
	}
	return nil
}

// DeletePeer removes an address, which is then ungoverned.
func (d *Datapath) DeletePeer(addr netip.Addr) error {
	d.settled = false
	if err := deleteKeys(d.core.Maps[coreMapPeers], []coreAddr{newAddr(addr)}); err != nil {
		return fmt.Errorf("removing the peer %s: %w", addr, err)
	}
	return nil
}

// Peer is the entry of the address of a governed pod or its Service.
type Peer struct {
	Slot    uint32 // of a pod on this node; 0 = a different node, or a Service
	Service bool
	Geneve  bool // as in SetPeer and SetService
}

// Peers returns the entries that SetPeer, SetService, and SetLocalPeer wrote.
func (d *Datapath) Peers() (map[netip.Addr]Peer, error) {
	peers := map[netip.Addr]Peer{}
	var a coreAddr
	var p corePeer
	entries := d.core.Maps[coreMapPeers].Iterate()
	for entries.Next(&a, &p) {
		peers[a.netip()] = Peer{
			Slot: p.Slot, Service: p.Flags&uint32(corePeerFlagPEER_SERVICE) != 0, Geneve: p.Flags&uint32(corePeerFlagPEER_GENEVE) != 0,
		}
	}
	if err := entries.Err(); err != nil {
		return nil, fmt.Errorf("reading the peers: %w", err)
	}
	return peers, nil
}

// put writes an entry of a map that no other process and no program writes. The
// kernel gives a released element to a new entry immediately, so each program that
// can still read the element must end before the next write.
func (d *Datapath) put(m *ebpf.Map, key, value any) error {
	if !d.settled {
		if err := waitForPrograms(); err != nil {
			return fmt.Errorf("waiting for the programs: %w", err)
		}
		d.settled = true
	}
	err := m.Update(key, value, ebpf.UpdateNoExist)
	if !errors.Is(err, ebpf.ErrKeyExist) {
		return err
	}
	d.settled = false
	return m.Put(key, value)
}

// matches returns the keys of the entries that match.
func matches[K, V any](m *ebpf.Map, match func(*K, *V) bool) ([]K, error) {
	var keys []K
	var k K
	var v V
	entries := m.Iterate()
	for entries.Next(&k, &v) {
		raw := unsafe.Slice((*byte)(unsafe.Pointer(&v)), unsafe.Sizeof(v)) //nolint:gosec // the bytes of v, which has no pointers
		exists, err := readAgain(m, &k, raw)
		if err != nil {
			return nil, fmt.Errorf("reading %s: %w", m, err)
		}
		if exists && match(&k, &v) {
			keys = append(keys, k)
		}
	}
	if err := entries.Err(); err != nil {
		return nil, fmt.Errorf("reading %s: %w", m, err)
	}
	return keys, nil
}

// readAgain reads an entry until two results are equal. value is the first result. The
// kernel copies a value without a lock, and a different CPU can put a new entry into
// the element at the same time. It returns false if the entry is gone.
func readAgain(m *ebpf.Map, key any, value []byte) (bool, error) {
	for again := make([]byte, len(value)); ; copy(value, again) {
		if err := m.Lookup(key, again); errors.Is(err, ebpf.ErrKeyNotExist) {
			return false, nil
		} else if err != nil {
			return false, err
		}
		if bytes.Equal(value, again) {
			return true, nil
		}
	}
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
