//go:build linux

package datapath

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/ringbuf"
	"golang.org/x/sys/unix"
	"golang.org/x/time/rate"
)

const (
	// holdInterval is the time between two searches for stopped processes without an event.
	holdInterval = time.Second
	// holdShare is the time that the calls for runtimes can use in one second. They hold a
	// lock that all pods need, and one pod can make events without an end.
	holdShare = 100 * time.Millisecond
	// holdEvents is the number of events for which the ring buffer has space.
	holdEvents = 1 << 12
)

// WatchRuntimes calls f after the runtime of a sandbox stopped, and at regular times, until
// ctx ends. f must call ReleaseRuntimes. When it returns, no new sandbox can start until the
// next agent.
func (d *Datapath) WatchRuntimes(ctx context.Context, f func()) error {
	reader, err := ringbuf.NewReader(d.core.Maps[coreMapHolds])
	if err != nil {
		return fmt.Errorf("opening the events of runtimes: %w", err)
	}
	stop := context.AfterFunc(ctx, func() { _ = reader.Close() }) // Close only unmaps memory.
	defer func() {
		if stop() {
			_ = reader.Close()
		}
	}()
	var record ringbuf.Record
	share := rate.NewLimiter(rate.Limit(holdShare), int(holdShare))
	for {
		f()
		var err error
		for used := d.used - d.first; used > 0 && err == nil; used -= holdShare {
			if err := d.permitSandboxes(); err != nil { // The wait can be long.
				return err
			}
			err = share.WaitN(ctx, int(min(used, holdShare)))
		}
		if err != nil {
			break // The end of ctx is the only error.
		}
		if d.first >= holdShare {
			continue // More sandboxes can wait.
		}
		reader.SetDeadline(time.Now().Add(holdInterval))
		err = reader.ReadInto(&record)
		// One call is sufficient for all events.
		for n := 0; err == nil && n < holdEvents && reader.AvailableBytes() > 0; n++ {
			err = reader.ReadInto(&record)
		}
		if errors.Is(err, ringbuf.ErrClosed) {
			break
		} else if err != nil && !errors.Is(err, os.ErrDeadlineExceeded) {
			return fmt.Errorf("reading an event of a runtime: %w", err)
		}
	}
	d.ended = true
	if err := errors.Join(d.core.Variables[coreVarAgentBeat].Set(uint64(0)), waitForPrograms()); err != nil {
		return fmt.Errorf("ending the stops of runtimes: %w", err)
	}
	// A runtime that started before can still stop.
	for end := time.Now().Add(cleanupTime); d.sandboxes && (d.first >= holdShare || time.Now().Before(end)); time.Sleep(cleanupTime / 20) {
		f()
	}
	f()
	return nil
}

// ReleaseRuntimes makes the border of each sandbox whose runtime stopped, and lets the
// runtime continue. After an error, the runtime waits for the next call. One pod can stop
// thousands of processes, so each call releases only one process of a network namespace. A
// call ends early if many sandboxes start.
func (d *Datapath) ReleaseRuntimes() error {
	start := time.Now()
	d.first = 0
	defer func() { d.used = time.Since(start) }()
	if err := d.permitSandboxes(); err != nil {
		return err
	}
	m := d.core.Maps[coreMapHeld]
	entries, err := readHeld(m)
	if err != nil {
		return err
	}
	// The file of a network namespace is older than the stop of its first process.
	pods := sync.OnceValues(func() (map[uint64]string, error) { return netnsPaths(d.netnsDir) })
	var errs []error
	seen := map[uint64]bool{}
	for key, h := range entries {
		p, err := openProcess(key)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		switch {
		case p == nil:
			err = deleteKeys(m, []coreHeldKey{key})
		case h.Passes != 0 || !d.sandboxes: // The signal of an earlier call can come before the stop.
			err = p.release(m, key, h)
		case !seen[h.Netns] && d.first < holdShare:
			seen[h.Netns] = true
			if err = d.prepare(p, h, pods); err == nil {
				err = p.release(m, key, h)
			}
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("process %d: %w", key.Process, err))
		}
		p.close()
		errs = append(errs, d.permitSandboxes())
	}
	if d.made >= forgetInterval {
		errs = append(errs, d.forgetBorders())
	}
	return errors.Join(errs...)
}

// permitSandboxes permits new sandboxes for some seconds. Later, they get an error, because the
// kubelet cannot always clean up a runtime that is stopped for minutes.
func (d *Datapath) permitSandboxes() error {
	if d.ended {
		return nil
	}
	now, err := bootTime()
	if err != nil {
		return err
	}
	return d.core.Variables[coreVarAgentBeat].Set(uint64(now))
}

// releaseAll lets all stopped processes continue. The programs that stop them have no pin,
// but they can run for a short time.
func releaseAll(m *ebpf.Map) error {
	stopped := false
	for end := time.Now().Add(cleanupTime); ; time.Sleep(cleanupTime / 20) {
		entries, err := readHeld(m)
		if err != nil {
			return err
		}
		stopped = stopped || len(entries) > 0
		for key, h := range entries {
			p, err := openProcess(key)
			if err != nil {
				return err
			}
			if p != nil {
				err = p.release(m, key, h)
			}
			p.close()
			if err != nil {
				return err
			}
		}
		if !stopped || time.Now().After(end) {
			return nil
		}
	}
}

func readHeld(m *ebpf.Map) (map[coreHeldKey]coreHeld, error) {
	held := map[coreHeldKey]coreHeld{}
	var key coreHeldKey
	var h coreHeld
	entries := m.Iterate()
	for entries.Next(&key, &h) {
		held[key] = h
	}
	if err := entries.Err(); err != nil {
		return nil, fmt.Errorf("reading the stopped processes: %w", err)
	}
	return held, nil
}

// prepare does the work for which a process stopped.
func (d *Datapath) prepare(p *nodeProcess, h coreHeld, pods func() (map[uint64]string, error)) error {
	if h.Kind == uint32(coreHoldKindHOLD_SOCKET) {
		return errors.Join(p.restrictSocket(h.Object, d.core.Programs[coreProgIsApproved]), d.restoreAddresses(p.path("task", strconv.Itoa(p.thread), "ns", "net"), h.Netns))
	}
	if h.Kind == uint32(coreHoldKindHOLD_TAP) { // For an address, the kernel examined the process.
		if runtime, err := p.isRuntime(); err != nil || !runtime {
			return err
		}
	}
	paths, err := pods()
	if err != nil || paths[h.Netns] == "" { // The runtime can also start a sandbox that is not a pod.
		return err
	}
	return d.makeBorder(paths[h.Netns], h)
}

// isRuntime reports whether the process is the runtime of a sandbox, which is a shim of
// containerd or its child. Other programs, for example those of the CNI, can also make a tap
// device.
func (p *nodeProcess) isRuntime() (bool, error) {
	stat, err := readStat(p.path("stat"))
	if err != nil {
		return false, err
	}
	for _, id := range []int{p.id, stat.parent} {
		args, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(id), "cmdline"))
		if err != nil && !errors.Is(err, fs.ErrNotExist) { // The parent can be in a different PID namespace.
			return false, err
		}
		program, _, _ := bytes.Cut(args, []byte{0})
		if strings.HasPrefix(filepath.Base(string(program)), "containerd-shim-") {
			return true, nil
		}
	}
	return false, nil
}

// nodeProcess is a process of the node that does not change when its number is used again.
type nodeProcess struct {
	id, thread, fd int
}

// openProcess returns nil if the thread ended.
func openProcess(key coreHeldKey) (*nodeProcess, error) {
	p := &nodeProcess{id: int(key.Process), thread: int(key.Thread)}
	fd, err := unix.PidfdOpen(p.id, 0)
	if errors.Is(err, unix.ESRCH) {
		return nil, nil
	} else if err != nil {
		return nil, fmt.Errorf("opening the process %d: %w", p.id, err)
	}
	p.fd = fd
	stat, err := readStat(p.path("task", strconv.Itoa(p.thread), "stat"))
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, unix.ESRCH) || (err == nil && stat.start != key.Start) {
		p.close()
		return nil, nil
	} else if err != nil {
		p.close()
		return nil, err
	}
	return p, nil
}

func (p *nodeProcess) close() {
	if p != nil {
		_ = unix.Close(p.fd)
	}
}

func (p *nodeProcess) path(elements ...string) string {
	return filepath.Join(append([]string{"/proc", strconv.Itoa(p.id)}, elements...)...)
}

type stat struct {
	parent int
	start  uint64
}

func readStat(path string) (stat, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return stat{}, err
	}
	// The name of the program can contain spaces and brackets.
	fields := bytes.Fields(data[bytes.LastIndexByte(data, ')')+1:])
	const parentField, startField = 1, 19
	if len(fields) <= startField {
		return stat{}, fmt.Errorf("%s has no start time", path)
	}
	parent, err := strconv.Atoi(string(fields[parentField]))
	if err != nil {
		return stat{}, fmt.Errorf("reading the parent in %s: %w", path, err)
	}
	start, err := strconv.ParseUint(string(fields[startField]), 10, 64)
	if err != nil {
		return stat{}, fmt.Errorf("reading the start time in %s: %w", path, err)
	}
	return stat{parent: parent, start: start}, nil
}

// release lets the process continue. The entry must change first.
func (p *nodeProcess) release(m *ebpf.Map, key coreHeldKey, h coreHeld) error {
	h.Passes = 1
	if err := m.Update(key, h, ebpf.UpdateExist); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
		return fmt.Errorf("writing the state: %w", err)
	}
	if err := unix.PidfdSendSignal(p.fd, unix.SIGCONT, nil, 0); err != nil && !errors.Is(err, unix.ESRCH) {
		return fmt.Errorf("sending SIGCONT: %w", err)
	}
	return nil
}

// restrictSocket gives a packet socket of the process a filter that the process cannot remove.
func (p *nodeProcess) restrictSocket(cookie uint64, filter *ebpf.Program) error {
	files, err := os.ReadDir(p.path("fd"))
	if err != nil {
		return err
	}
	var failed error
	for _, f := range files {
		target, err := os.Readlink(p.path("fd", f.Name()))
		if err != nil || !strings.HasPrefix(target, "socket:") {
			continue
		}
		number, err := strconv.Atoi(f.Name())
		if err != nil {
			return err
		}
		fd, err := unix.PidfdGetfd(p.fd, number, 0)
		if err != nil {
			failed = err
			continue
		}
		c, err := unix.GetsockoptUint64(fd, unix.SOL_SOCKET, unix.SO_COOKIE)
		found := err == nil && c == cookie
		if found {
			err = lockFilter(fd, filter)
		}
		_ = unix.Close(fd)
		if found {
			return err
		}
	}
	return errors.Join(errors.New("the process has no file for its packet socket"), failed)
}

func lockFilter(fd int, filter *ebpf.Program) error {
	if locked, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_LOCK_FILTER); err != nil || locked == 1 {
		return err
	}
	if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_ATTACH_BPF, filter.FD()); err != nil {
		return fmt.Errorf("attaching the filter: %w", err)
	}
	if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_LOCK_FILTER, 1); err != nil {
		return fmt.Errorf("locking the filter: %w", err)
	}
	return nil
}
