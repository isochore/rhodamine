//go:build linux

package datapath

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/ringbuf"
	"golang.org/x/sys/unix"

	"github.com/isochore/rhodamine/pkg/lattice"
)

// EventKind is the reason for an event.
type EventKind uint8

// Kinds of events.
const (
	EventViolation    = EventKind(coreEventKindEVENT_VIOLATION)
	EventLabelChange  = EventKind(coreEventKindEVENT_LABEL_CHANGE)
	EventUnregistered = EventKind(coreEventKindEVENT_UNREGISTERED)
	EventFailOpen     = EventKind(coreEventKindEVENT_FAIL_OPEN)
	EventMapFull      = EventKind(coreEventKindEVENT_MAP_FULL)
	EventUnixStream   = EventKind(coreEventKindEVENT_UNIX_STREAM)
	EventKey          = EventKind(coreEventKindEVENT_KEY)
)

// Event is a report of a program.
type Event struct {
	Time     time.Time
	Kind     EventKind
	CgroupID uint64
	Label    lattice.Label
	Remote   netip.AddrPort
	Protocol uint8
	PID      uint32 // 0 if the program ran for a packet
	Rule     uint32 // index in the policy set, or 0
	Blocked  bool
}

// Events calls f for each event until ctx ends.
func (d *Datapath) Events(ctx context.Context, f func(Event)) error {
	reader, err := ringbuf.NewReader(d.core.Maps[coreMapEvents])
	if err != nil {
		return fmt.Errorf("opening the events: %w", err)
	}
	stop := context.AfterFunc(ctx, func() { _ = reader.Close() }) // Close only unmaps memory.
	defer func() {
		if stop() {
			_ = reader.Close()
		}
	}()
	var record ringbuf.Record
	for {
		if err := reader.ReadInto(&record); errors.Is(err, ringbuf.ErrClosed) {
			return nil
		} else if err != nil {
			return fmt.Errorf("reading an event: %w", err)
		}
		var e coreEvent
		if _, err := binary.Decode(record.RawSample, binary.NativeEndian, &e); err != nil {
			return fmt.Errorf("decoding an event: %w", err)
		}
		now, err := bootTime()
		if err != nil {
			return err
		}
		f(Event{
			Time: time.Now().Add(time.Duration(e.TimeNs) - now), Kind: EventKind(e.Kind),
			CgroupID: e.CgroupId, Label: e.Label.lattice(),
			Remote: netip.AddrPortFrom(e.Daddr.netip(), swapPort(e.Dport)), Protocol: e.Protocol,
			PID: e.Pid, Rule: e.Rule, Blocked: e.Blocked != 0,
		})
	}
}

// LostEvents returns the number of events that the programs could not report,
// because Events did not read the earlier ones. The count includes the time of
// earlier agents.
func (d *Datapath) LostEvents() (uint64, error) {
	var lost uint64
	if err := d.core.Maps[coreMapLostEvents].Lookup(uint32(0), &lost); err != nil {
		return 0, fmt.Errorf("reading the number of lost events: %w", err)
	}
	return lost, nil
}

// SkippedRuns returns the number of calls for which the kernel did not run a program,
// because it preempted a different thread in the same program.
func (d *Datapath) SkippedRuns() (map[string]uint64, error) {
	skipped := map[string]uint64{}
	for name, p := range d.core.Programs {
		if p.Type() != ebpf.Tracing && p.Type() != ebpf.LSM {
			continue
		}
		stats, err := p.Stats()
		if err != nil {
			return nil, fmt.Errorf("reading the statistics of %s: %w", name, err)
		}
		skipped[name] = stats.RecursionMisses
	}
	return skipped, nil
}

// bootTime returns the clock of the programs.
func bootTime() (time.Duration, error) {
	var now unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_BOOTTIME, &now); err != nil {
		return 0, fmt.Errorf("reading the clock: %w", err)
	}
	return time.Duration(now.Nano()), nil
}
