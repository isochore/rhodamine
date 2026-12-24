//go:build linux

package datapath

import (
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"unsafe"

	"github.com/cilium/ebpf"
)

// labelOffsets are the positions of the labels in the values of a map. The
// programs raise these labels at any time.
var labelOffsets = map[string][]uintptr{
	coreMapLabels:    {unsafe.Offsetof(corePodLabel{}.All), unsafe.Offsetof(corePodLabel{}.Direct)},
	coreMapTasks:     {unsafe.Offsetof(coreTask{}.Label)},
	coreMapPeers:     {unsafe.Offsetof(corePeer{}.Label)},
	coreMapTaskSocks: {unsafe.Offsetof(coreTaskSock{}.Sent), unsafe.Offsetof(coreTaskSock{}.Received)},
}

// flowMaps have the state of the flows through the wire proxy. A part of it is in
// socket storage, which cannot move to a new map. If one of these maps is new, all
// are new and empty, and the wire proxy ends its connections.
var flowMaps = []string{coreMapFlows, coreMapFlowLabels, coreMapProxied, coreMapSocks}

// wireMaps are the other maps that the wire proxy opens.
var wireMaps = []string{
	coreMapFlows, coreMapFlowLabels, coreMapProxied, coreMapRules, coreMapFqdnRules, coreMapListeners, coreMapHeartbeat,
}

// retiredSlot is the slot of the labels that has the mark LABELS_RETIRED of abi.h.
const retiredSlot = uint32(0)

// mapCopy moves the entries of a map to a map with a different size. A new
// version can only add fields to the end of a value.
type mapCopy struct {
	name     string
	old, new *ebpf.Map
	prefix   []byte // of each new key
}

// newMapCopy returns nil for the maps that keep no taint of a subject.
func newMapCopy(name string, old, m *ebpf.Map) (*mapCopy, error) {
	if slices.Contains(flowMaps, name) {
		return nil, nil
	}
	switch m.Type() {
	case ebpf.Hash, ebpf.Array, ebpf.LPMTrie:
	default:
		return nil, nil
	}
	var prefix []byte
	// An earlier version had a hash map here, with the keys of the trie without their length.
	if name == coreMapFqdnRules && old.Type() == ebpf.Hash {
		prefix = binary.NativeEndian.AppendUint32(nil, old.KeySize()*8)
	}
	supported := (old.Type() == m.Type() || prefix != nil) && uint32(len(prefix))+old.KeySize() == m.KeySize() && old.ValueSize() <= m.ValueSize()
	// An empty value in the place of a label would be the wrong label.
	for _, offset := range labelOffsets[name] {
		supported = supported && uint32(offset) < old.ValueSize()
	}
	if !supported {
		return nil, fmt.Errorf("the layout changed from %s to %s, and no conversion exists", old, m)
	}
	return &mapCopy{name, old, m, prefix}, nil
}

// start copies all entries before a program uses the new map.
func (c mapCopy) start() error {
	return c.each(func(key, from, to []byte) error {
		clear(to)
		copy(to, from)
		return c.new.Put(key, to)
	})
}

// join adds new entries, and joins the labels of the others. It reports whether
// it could have overwritten a change. The old programs still run, so such a change
// is also in the old map, and the next call finds it.
func (c mapCopy) join() (bool, error) {
	raced := false
	err := c.each(func(key, from, to []byte) error {
		err := c.new.Lookup(key, to)
		if errors.Is(err, ebpf.ErrKeyNotExist) {
			clear(to)
			copy(to, from)
			err = c.new.Update(key, to, ebpf.UpdateNoExist)
			if errors.Is(err, ebpf.ErrKeyExist) {
				raced = true
				return nil
			}
			return err
		}
		if err != nil {
			return err
		}
		grew := false
		for _, offset := range labelOffsets[c.name] {
			now := readLabel(to[offset:])
			if joined := now.Join(readLabel(from[offset:])); joined != now {
				writeLabel(to[offset:], joined)
				grew = true
			}
		}
		if !grew {
			return nil
		}
		raced = true
		return c.new.Put(key, to)
	})
	return raced, err
}

func (c mapCopy) each(f func(key, from, to []byte) error) error {
	key, from, to := make([]byte, c.old.KeySize()), make([]byte, c.old.ValueSize()), make([]byte, c.new.ValueSize())
	entries := c.old.Iterate()
	for entries.Next(&key, &from) {
		if exists, err := readAgain(c.old, key, from); err != nil {
			return err
		} else if !exists {
			continue
		}
		if err := f(slices.Concat(c.prefix, key), from, to); err != nil {
			return err
		}
	}
	return entries.Err()
}

// finishCopies ends when the new maps have each label that a program or the wire
// proxy wrote into the old maps.
func (t *transaction) finishCopies() error {
	for _, c := range t.copies {
		if c.name != coreMapLabels {
			continue
		}
		// The old value can be shorter than corePodLabel.
		active, retired := make([]byte, c.old.ValueSize()), make([]byte, c.old.ValueSize())
		retired[0] = 1
		t.undo = append(t.undo, func() error { return c.old.Put(retiredSlot, active) })
		if err := c.old.Put(retiredSlot, retired); err != nil {
			return fmt.Errorf("retiring the labels: %w", err)
		}
	}
	for raced := len(t.copies) > 0; raced; {
		// A program that started before its replacement was attached must end. This is
		// also the memory barrier between the mark and the read of the labels.
		if err := waitForPrograms(); err != nil {
			return fmt.Errorf("waiting for the old programs: %w", err)
		}
		raced = false
		for _, c := range t.copies {
			r, err := c.join()
			if err != nil {
				return fmt.Errorf("copying the map %s: %w", c.name, err)
			}
			raced = raced || r
		}
	}
	return nil
}

// waitForPrograms waits for a grace period of RCU. The kernel does that in
// maybe_wait_bpf_programs after each update of an outer map.
func waitForPrograms() error {
	spec := &ebpf.MapSpec{Type: ebpf.Array, KeySize: 4, ValueSize: 4, MaxEntries: 1}
	inner, err := ebpf.NewMap(spec)
	if err != nil {
		return err
	}
	defer func() { _ = inner.Close() }()
	outer, err := ebpf.NewMap(&ebpf.MapSpec{Type: ebpf.ArrayOfMaps, KeySize: 4, ValueSize: 4, MaxEntries: 1, InnerMap: spec})
	if err != nil {
		return err
	}
	defer func() { _ = outer.Close() }()
	return outer.Put(uint32(0), inner)
}
