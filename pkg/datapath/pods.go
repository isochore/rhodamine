//go:build linux

package datapath

import (
	"bytes"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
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
	Sandbox    = uint32(corePodFlagPOD_SANDBOX) // SetGuest gave the pod its border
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
// its slot. The entry goes last, so a call after an error is complete. The cgroup
// must not get a new registration, because the entries of its open files can stay.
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
	if err := d.forgetBorders(); err != nil {
		return err
	}
	if err := errors.Join(
		deleteMatches(m[coreMapVolumes], func(k *coreVolumeKey, _ *coreLabel) bool { return k.CgroupId == cgroupID }),
		deleteMatches(m[coreMapVolumeLimits], func(k *coreVolumeKey, _ *coreVolumeLimits) bool { return k.CgroupId == cgroupID }),
		d.deleteWriters(func(id *uint64, _ *coreWriter) bool { return *id == cgroupID }),
	); err != nil {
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
		d.resetLimits(entry.Slot)
	}
	return deleteKeys(m[coreMapPods], []uint64{cgroupID})
}

// kernelDevice returns the number of a device in the kernel.
func kernelDevice(dev uint64) uint64 { return uint64(unix.Major(dev))<<20 | uint64(unix.Minor(dev)) }

// ErrOtherLabel tells that a volume has a label, and that it stays. A program could find
// no label while the kernel replaces it.
var ErrOtherLabel = errors.New("the volume has a different label")

// SetVolume sets the label that the first open of a file on a device adds. dev is
// the device of the superblock as unix.Mkdev returns it. This is the number in
// /proc/self/mountinfo, and not always st_dev. DeletePod removes the entry. After
// ErrOtherLabel, the caller must join the label into the pod.
func (d *Datapath) SetVolume(cgroupID, dev uint64, l lattice.Label) error {
	m := d.core.Maps[coreMapVolumes]
	key := volumeKey(cgroupID, dev)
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

func volumeKey(cgroupID, dev uint64) coreVolumeKey {
	return coreVolumeKey{CgroupId: cgroupID, Dev: uint32(kernelDevice(dev))}
}

// Bounds are the bounds of the guards of a volume. The zero value has no guard.
type Bounds struct {
	Enforce, Audit lattice.Guard
	Rule           uint32 // index in the policy set, for the events; 0 = no guard
}

// Meet returns the bounds of a and b together.
func (b Bounds) Meet(o Bounds) Bounds {
	switch {
	case o.Rule == 0:
		return b
	case b.Rule == 0:
		return o
	}
	return Bounds{b.Enforce.Meet(o.Enforce), b.Audit.Meet(o.Audit), o.Rule}
}

func (b Bounds) limits() (out [coreLimitKindLIMIT_KINDS]coreLimit) {
	if b.Rule == 0 {
		return out
	}
	for kind, g := range map[coreLimitKind]lattice.Guard{coreLimitKindLIMIT_ENFORCE: b.Enforce, coreLimitKindLIMIT_AUDIT: b.Audit} {
		if g != lattice.Unguarded {
			out[kind] = coreLimit{
				Secrecy: 255 - g.MaxSecrecy, Integrity: g.MinIntegrity, Denied: ^g.AllowedCompartments, Rule: b.Rule,
			}
		}
	}
	return out
}

// hiddenVolumes is the device of Limits.Hidden in volume_limits. No file system has it.
const hiddenVolumes = 0

// Limits are the bounds of all volumes of a pod.
type Limits struct {
	Volumes map[uint64]Bounds // by the device that SetVolume describes
	Hidden  Bounds            // of the volumes whose writes the programs do not see
}

// SetLimits sets the bounds for the data that a pod can write to its volumes. They replace all
// earlier bounds, and they limit the data that the pod gets while it has a writable file. They
// limit it until the end of the pod if the programs do not see each file: for Hidden, and for a
// volume that got its first bounds while the pod was running. SetLimits returns after each
// program uses the new bounds. The label can be over them, so the caller must examine Exceeded.
func (d *Datapath) SetLimits(cgroupID uint64, slot uint32, l Limits) error {
	if err := d.setLimits(cgroupID, slot, l); err != nil {
		return fmt.Errorf("writing the limits of pod %d: %w", cgroupID, err)
	}
	d.checkLimits(slot)
	return nil
}

func (d *Datapath) setLimits(cgroupID uint64, slot uint32, l Limits) error {
	if err := d.checkSlot(slot); err != nil {
		return err
	}
	m := d.core.Maps
	var w coreWriter
	found, err := contains(m[coreMapWriters], cgroupID, &w)
	if err != nil {
		return err
	}
	known := found && w.Slot == slot // the registration of the pod can have stopped after SetLimits
	earlier := map[coreVolumeKey]coreVolumeLimits{}
	if _, err := matches(m[coreMapVolumeLimits], func(k *coreVolumeKey, v *coreVolumeLimits) bool {
		if k.CgroupId == cgroupID {
			earlier[*k] = *v
		}
		return false
	}); err != nil {
		return err
	}
	all, volumes := Bounds{}, make(map[coreVolumeKey]coreVolumeLimits, len(l.Volumes)+1)
	add := func(dev uint64, b Bounds) {
		all = all.Meet(b)
		if v := (coreVolumeLimits{Limits: b.limits()}); v != (coreVolumeLimits{}) {
			volumes[volumeKey(cgroupID, dev)] = v
		}
	}
	add(hiddenVolumes, l.Hidden)
	for dev, b := range l.Volumes {
		add(dev, b)
	}
	if !found && len(earlier)+len(volumes) == 0 {
		d.resetLimits(slot) // Without process hooks, a new agent finds no writer.
		return nil
	}
	if !d.volumes && d.caps.Hooks != HooksNone {
		if err := transact(d.pinPath, d.attachVolumePrograms); err != nil {
			return err
		}
	}
	// The limits have the bounds of the volumes that the pod opened, and a restart must not add more.
	if known && w.LimitsId == d.limitsID && maps.Equal(earlier, volumes) {
		return nil
	}
	runs, err := contains(m[coreMapPods], cgroupID, new(corePod))
	if err != nil {
		return err
	}
	if !known {
		// The end of a file of an earlier pod must not change the limits in the slot.
		if err := d.deleteWriters(func(_ *uint64, w *coreWriter) bool { return w.Slot == slot }); err != nil {
			return err
		}
		if err := d.put(m[coreMapWriters], cgroupID, coreWriter{Slot: slot, Always: toUint32(runs)}); err != nil {
			return err
		}
	}
	change := coreWriterChange{CgroupId: cgroupID, Always: toUint32(l.Hidden.Rule != 0)}
	for kind, limit := range all.limits() {
		change.Limits[kind] = limit
	}
	for key := range volumes {
		if _, ok := earlier[key]; !ok && runs {
			change.Always = 1 // The programs did not count the files from before the first bounds.
		}
	}
	apply := func() error {
		return errors.Join(d.core.Variables[coreVarChangedWriter].Set(change), d.run(coreProgChangeWriter))
	}
	// If a later step fails, the writer has no limits_id, so the next call writes all bounds again.
	if err := apply(); err != nil {
		return err
	}
	for key, v := range volumes {
		if _, ok := earlier[key]; ok {
			// Without the lock, the kernel replaces the entry, and a program could find none.
			err = m[coreMapVolumeLimits].Update(key, v, ebpf.UpdateExist|ebpf.UpdateLock)
		} else {
			err = d.put(m[coreMapVolumeLimits], key, v)
		}
		if err != nil {
			return err
		}
		delete(earlier, key)
	}
	d.settled = false
	if err := deleteKeys(m[coreMapVolumeLimits], slices.Collect(maps.Keys(earlier))); err != nil {
		return err
	}
	if err := waitForPrograms(); err != nil { // a program can still open a file with the old bounds
		return err
	}
	change.LimitsId = d.limitsID
	return errors.Join(apply(), waitForPrograms())
}

// DeleteLimits ends the limits of a pod that has no policy. The programs do not count its files
// from now on.
func (d *Datapath) DeleteLimits(cgroupID uint64, slot uint32) error {
	err := d.deleteWriters(func(id *uint64, _ *coreWriter) bool { return *id == cgroupID })
	if err != nil {
		return fmt.Errorf("deleting the limits of pod %d: %w", cgroupID, err)
	}
	d.resetLimits(slot)
	return nil
}

// deleteWriters returns when no program can change the limits of these writers.
func (d *Datapath) deleteWriters(match func(*uint64, *coreWriter) bool) error {
	m := d.core.Maps[coreMapWriters]
	ids, err := matches(m, match)
	if err != nil || len(ids) == 0 {
		return err
	}
	return errors.Join(deleteKeys(m, ids), waitForPrograms())
}

func contains(m *ebpf.Map, key, value any) (bool, error) {
	err := m.Lookup(key, value)
	if errors.Is(err, ebpf.ErrKeyNotExist) {
		return false, nil
	}
	return err == nil, err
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
