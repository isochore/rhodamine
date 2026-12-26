//go:build linux

package datapath

import (
	"encoding/binary"
	"fmt"
	"sync/atomic"
	"unsafe"

	"github.com/cilium/ebpf"

	"github.com/isochore/rhodamine/pkg/lattice"
)

// sharedLabel is a label that the programs and the wire proxy raise at the same
// time as this process.
type sharedLabel struct {
	tiers, compartments atomic.Uint64
}

// podLabel has the layout of struct pod_label in bpf/abi.h.
type podLabel struct {
	all, direct sharedLabel
}

// podLimits has the layout of a value in the map limits. Only the programs change it.
type podLimits [coreLimitKindLIMIT_KINDS]struct{ tiers, denied atomic.Uint64 }

// A different size does not compile. It would give a pod the label of another pod.
var (
	_ = [1]struct{}{}[unsafe.Sizeof(podLabel{})-unsafe.Sizeof(corePodLabel{})]
	_ = [1]struct{}{}[unsafe.Sizeof(podLimits{})-unsafe.Sizeof([coreLimitKindLIMIT_KINDS]coreLimit{})]
)

func (l *sharedLabel) load() lattice.Label {
	return fromWords(l.tiers.Load(), l.compartments.Load())
}

func (l *sharedLabel) join(add lattice.Label) {
	l.compartments.Or(add.Compartments)
	for {
		old := l.tiers.Load()
		joined, _ := words(fromWords(old, 0).Join(add))
		if joined == old || l.tiers.CompareAndSwap(old, joined) {
			return
		}
	}
}

func (l *sharedLabel) reset() {
	tiers, compartments := words(lattice.Bottom)
	l.tiers.Store(tiers)
	l.compartments.Store(compartments)
}

// words returns the memory of a label in the kernel, which is little-endian.
func words(l lattice.Label) (tiers, compartments uint64) {
	return uint64(l.Secrecy) | uint64(l.Integrity)<<8 | uint64(l.Flags)<<16 | uint64(l.Lineage)<<32, l.Compartments
}

func fromWords(tiers, compartments uint64) lattice.Label {
	return lattice.Label{
		Secrecy: uint8(tiers), Integrity: uint8(tiers >> 8), Flags: uint16(tiers >> 16), Lineage: uint32(tiers >> 32),
		Compartments: compartments,
	}
}

func readLabel(b []byte) lattice.Label {
	return fromWords(binary.LittleEndian.Uint64(b), binary.LittleEndian.Uint64(b[8:]))
}

func writeLabel(b []byte, l lattice.Label) {
	tiers, compartments := words(l)
	binary.LittleEndian.PutUint64(b, tiers)
	binary.LittleEndian.PutUint64(b[8:], compartments)
}

func (l coreLabel) lattice() lattice.Label {
	return lattice.Label{
		Secrecy: l.Secrecy, Integrity: l.Integrity, Flags: l.Flags, Lineage: l.Lineage, Compartments: l.Compartments,
	}
}

func newLabel(l lattice.Label) coreLabel {
	return coreLabel{
		Secrecy: l.Secrecy, Integrity: l.Integrity, Flags: l.Flags, Lineage: l.Lineage, Compartments: l.Compartments,
	}
}

// at returns the label in a slot. The reserved slot is an error of the caller, as
// is a slot after the end.
func (d *Datapath) at(slot uint32) *podLabel {
	if slot == retiredSlot {
		panic("datapath: slot 0 has no label")
	}
	return &d.labels[slot]
}

// Label returns the label of the pod in a slot. It includes all leases.
func (d *Datapath) Label(slot uint32) lattice.Label { return d.at(slot).all.load() }

// Join raises the label in a slot with input that belongs to no lease. The limits do not refuse
// it, so the caller must examine Exceeded.
func (d *Datapath) Join(slot uint32, l lattice.Label) {
	p := d.at(slot)
	p.direct.join(l)
	p.all.join(l)
	d.checkLimits(slot)
}

func (d *Datapath) checkLimits(slot uint32) {
	l := d.at(slot).all.load()
	for i := range d.limits[slot] {
		limit := &d.limits[slot][i]
		tiers, denied := limit.tiers.Load(), limit.denied.Load()
		if l.Secrecy > 255-uint8(tiers) || l.Integrity < uint8(tiers>>8) || l.Compartments&denied != 0 {
			d.exceeded[slot] = true
		}
	}
}

// Exceeded tells if this process gave the pod in a slot a label over its limits, or limits below
// its label, since the last call. The pod could write to a volume at that time.
func (d *Datapath) Exceeded(slot uint32) bool {
	exceeded := d.exceeded[slot]
	delete(d.exceeded, slot)
	return exceeded
}

// Reset prepares a slot for a new pod. No registered pod can have the slot.
func (d *Datapath) Reset(slot uint32) {
	p := d.at(slot)
	p.direct.reset()
	p.all.reset()
	d.resetLimits(slot)
	delete(d.exceeded, slot)
}

func (d *Datapath) resetLimits(slot uint32) {
	for i := range d.limits[slot] {
		d.limits[slot][i].tiers.Store(0)
		d.limits[slot][i].denied.Store(0)
	}
}

// MoveCompartments adds the new bit of each compartment in moved, which has the
// new bit by the old bit, to all labels in the kernel. A policy set with the old
// bits can still add old bits after that. An open connection that has only an FQDN
// rule from before the call stops, because the rule has the old bits. This is also
// necessary if compartments only disappeared, so moved can be empty.
func (d *Datapath) MoveCompartments(moved map[uint32]uint32) error {
	var added [64]uint64
	for from, to := range moved {
		if int64(from) >= int64(len(added)) || to >= 64 {
			return fmt.Errorf("compartment bit %d cannot move to %d", from, to)
		}
		added[from] = 1 << to
	}
	var count uint32
	moves := d.core.Maps[coreMapMoves]
	if err := moves.Lookup(uint32(0), &count); err != nil {
		return fmt.Errorf("moving compartments: %w", err)
	}
	if err := moves.Put(uint32(0), count+1); err != nil {
		return fmt.Errorf("moving compartments: %w", err)
	}
	if err := d.core.Variables[coreVarMovedBits].Set(added); err != nil {
		return fmt.Errorf("moving compartments: %w", err)
	}
	// A program that read the entry of a pod before the caller changed it can still
	// add old bits.
	if err := waitForPrograms(); err != nil {
		return fmt.Errorf("moving compartments: %w", err)
	}
	if err := d.run(coreProgMoveCompartments); err != nil {
		return fmt.Errorf("moving compartments: %w", err)
	}
	return nil
}

// run starts a program that changes a map for the agent.
func (d *Datapath) run(program string) error {
	// The kernel accepts only a packet with an Ethernet header.
	_, err := d.core.Programs[program].Run(&ebpf.RunOptions{Data: make([]byte, 14)})
	return err
}
