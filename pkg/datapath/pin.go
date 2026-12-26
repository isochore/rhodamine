//go:build linux

package datapath

import (
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"
)

const (
	linkDir    = "links"
	programDir = "programs" // programs that the wire proxy runs
	// enforcedPin exists after the first complete Load.
	enforcedPin = "enforced"
	// nextSuffix marks a pin that replaces an older one at commit.
	nextSuffix = "_next"
)

// attachment is a program and the place where it runs.
type attachment struct {
	name    string // file name of the pinned link
	program *ebpf.Program
	attach  func() (link.Link, error)
	// inPlace reports whether an earlier link has the same target and can get
	// the new program. It is nil if the kernel cannot replace the program.
	inPlace func(*link.Info) bool
}

// transaction replaces pinned maps and links. Until commit, rollback puts the
// earlier state back.
type transaction struct {
	dir    string
	first  bool // no Load was complete
	undo   []func() error
	done   []func() error
	copies []mapCopy
	links  map[string]bool // names that apply wrote
	used   map[string]bool // names of the maps that the earlier programs use
}

func newTransaction(dir string) (*transaction, error) {
	for _, sub := range []string{linkDir, programDir} {
		if err := os.MkdirAll(filepath.Join(dir, sub), 0o700); err != nil {
			return nil, err
		}
	}
	_, err := os.Lstat(filepath.Join(dir, enforcedPin))
	first := errors.Is(err, fs.ErrNotExist)
	if err != nil && !first {
		return nil, err
	}
	if err := recoverPins(dir, first); err != nil {
		return nil, fmt.Errorf("recovering from an interrupted change: %w", err)
	}
	return &transaction{dir: dir, first: first, links: map[string]bool{}, used: map[string]bool{}}, nil
}

// recoverPins ends the commit of an agent that stopped. The labels are the last
// map that commit renames. After that, the maps of the new programs are in use. If the
// first Load stopped, no pin stays: its label slots belong to pods that can be gone.
func recoverPins(dir string, first bool) error {
	_, err := os.Lstat(filepath.Join(dir, coreMapLabels+nextSuffix))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	links := filepath.Join(dir, linkDir)
	if err != nil {
		next, err := filepath.Glob(filepath.Join(links, "*"+nextSuffix))
		if err != nil {
			return err
		}
		for _, pin := range next {
			if err := os.Rename(pin, strings.TrimSuffix(pin, nextSuffix)); err != nil {
				return err
			}
		}
	}
	complete := func(name string) bool { return !first && !strings.HasSuffix(name, nextSuffix) }
	return errors.Join(removePins(links, complete), removePins(filepath.Join(dir, programDir), complete), removePins(dir, complete))
}

// load creates the programs and maps of spec. It uses the maps in shared and the
// pinned maps again. If the size of a map changed, it copies the entries. A map that no
// earlier program used starts empty, because no program kept its entries correct.
func (t *transaction) load(spec *ebpf.CollectionSpec, shared map[string]*ebpf.Map) (*ebpf.Collection, error) {
	reuse, stale := map[string]*ebpf.Map{}, map[string]*ebpf.Map{}
	for name, m := range spec.Maps {
		if strings.HasPrefix(name, ".") {
			continue
		}
		if s := shared[name]; s != nil {
			m.MaxEntries, reuse[name] = s.MaxEntries(), s
			continue
		}
		pinned, err := ebpf.LoadPinnedMap(filepath.Join(t.dir, name), nil)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("opening the map %s: %w", name, err)
		}
		t.finally(pinned.Close)
		m.MaxEntries = max(m.MaxEntries, pinned.MaxEntries())
		if t.keeps(name) && m.Compatible(pinned) == nil {
			reuse[name] = pinned
		} else {
			stale[name] = pinned
		}
	}
	retire := func(name string) {
		if m := reuse[name]; m != nil {
			delete(reuse, name)
			stale[name] = m
		}
	}
	// A slot is an index in both maps, and the labels can be older than the limits.
	labels, limits := spec.Maps[coreMapLabels], spec.Maps[coreMapLimits]
	limits.MaxEntries = max(limits.MaxEntries, labels.MaxEntries)
	if m := reuse[coreMapLimits]; m != nil && m.MaxEntries() < limits.MaxEntries {
		retire(coreMapLimits)
	}
	if slices.ContainsFunc(flowMaps, func(name string) bool { return reuse[name] == nil }) {
		for _, name := range flowMaps {
			retire(name)
		}
	}
	// One mark in the labels tells the wire proxy that one of its maps is gone.
	if slices.ContainsFunc(wireMaps, func(name string) bool { return stale[name] != nil }) {
		retire(coreMapLabels)
	}
	coll, err := ebpf.NewCollectionWithOptions(spec, ebpf.CollectionOptions{MapReplacements: reuse})
	if err != nil {
		return nil, fmt.Errorf("loading the programs: %w", err)
	}
	names := slices.DeleteFunc(slices.Collect(maps.Keys(coll.Maps)), func(name string) bool {
		return strings.HasPrefix(name, ".") || reuse[name] != nil
	})
	// The wire proxy opens the labels first, so they must change last.
	if i := slices.Index(names, coreMapLabels); i >= 0 {
		names = append(slices.Delete(names, i, i+1), coreMapLabels)
	}
	for _, name := range names {
		if err := t.pinMap(name, coll.Maps[name], stale[name]); err != nil {
			coll.Close()
			return nil, fmt.Errorf("map %s: %w", name, err)
		}
	}
	return coll, nil
}

func (t *transaction) pinMap(name string, m, old *ebpf.Map) error {
	path := filepath.Join(t.dir, name)
	pin := path
	if old != nil {
		pin += nextSuffix
		if !t.keeps(name) {
			// The next Load must not find the old entries, also if this one fails.
			if err := m.Pin(pin); err != nil {
				return err
			}
			return os.Rename(pin, path)
		}
		c, err := newMapCopy(name, old, m)
		if err != nil {
			return err
		}
		if c != nil {
			if err := c.start(); err != nil {
				return fmt.Errorf("copying entries: %w", err)
			}
			t.copies = append(t.copies, *c)
		}
		t.done = append(t.done, func() error { return os.Rename(pin, path) })
	}
	if err := m.Pin(pin); err != nil {
		return err
	}
	t.undo = append(t.undo, func() error { return os.Remove(pin) })
	return nil
}

// findMaps finds the maps that the programs of the links and the pinned programs use. An older
// agent removes the links that it does not know, but it keeps their maps. The name is
// sufficient: after an interrupted change, a program can use a map whose pin has a newer map.
func (t *transaction) findMaps(links map[string]*link.Info) error {
	find := func(p *ebpf.Program, err error) (names []string, _ error) {
		if err != nil {
			return nil, err
		}
		defer func() { _ = p.Close() }()
		program, err := p.Info()
		if err != nil {
			return nil, err
		}
		ids, _ := program.MapIDs()
		for _, id := range ids {
			m, err := ebpf.NewMapFromID(id)
			if err != nil {
				return nil, err
			}
			info, err := m.Info()
			if err := errors.Join(err, m.Close()); err != nil {
				return nil, err
			}
			t.used[info.Name] = true
			names = append(names, info.Name)
		}
		return names, nil
	}
	counts := true // file_open counts the files of volumes
	for name, info := range links {
		names, err := find(ebpf.NewProgramFromID(info.Program))
		if err != nil {
			return fmt.Errorf("reading the maps of the link %s: %w", name, err)
		}
		counts = counts && (name != coreProgFileOpen || slices.Contains(names, coreMapVolumeLimits))
	}
	pins, err := filepath.Glob(filepath.Join(t.dir, programDir, "*"))
	if err != nil {
		return err
	}
	for _, pin := range pins {
		if _, err := find(ebpf.LoadPinnedProgram(pin, nil)); err != nil {
			return fmt.Errorf("reading the maps of %s: %w", pin, err)
		}
	}
	if !counts { // An older agent stopped before it replaced the other programs.
		for _, name := range []string{coreMapFiles, coreMapWriters, coreMapLimits, coreMapVolumeLimits} {
			delete(t.used, name)
		}
	}
	return nil
}

// keptMaps have correct entries also if no link or pinned program used them. The kernel removes
// a socket that closes. An entry of held has the start time of its process. The filter of a
// packet socket uses open_borders without a link.
var keptMaps = []string{coreMapListeners, coreMapGuestListeners, coreMapHeld, coreMapOpenBorders}

// keeps reports whether the entries of an earlier map are correct.
func (t *transaction) keeps(name string) bool {
	return t.used[name[:min(len(name), unix.BPF_OBJ_NAME_LEN-1)]] || slices.Contains(keptMaps, name)
}

// pinProgram pins a program that has no link.
func (t *transaction) pinProgram(name string, p *ebpf.Program) error {
	path := filepath.Join(t.dir, programDir, name)
	pin := path + nextSuffix
	if err := p.Pin(pin); err != nil {
		return fmt.Errorf("pinning the program %s: %w", name, err)
	}
	t.undo = append(t.undo, func() error { return os.Remove(pin) })
	t.done = append(t.done, func() error { return os.Rename(pin, path) })
	return nil
}

// apply attaches a program, or replaces the program of an earlier link. If maps
// are in copy, the old program continues to run next to the new one.
func (t *transaction) apply(a attachment) error {
	t.links[a.name] = true
	path := filepath.Join(t.dir, linkDir, a.name)
	old, err := link.LoadPinnedLink(path, nil)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("opening the link %s: %w", a.name, err)
	}
	pin := path
	if old != nil {
		t.finally(old.Close)
		// The old program must continue to raise the labels in the old maps. The
		// sk_lookup programs write no label.
		if a.inPlace != nil && (len(t.copies) == 0 || a.program.Type() == ebpf.SkLookup) {
			info, err := old.Info()
			if err != nil {
				return fmt.Errorf("reading the link %s: %w", a.name, err)
			}
			if a.inPlace(info) {
				return t.update(a, old, info.Program)
			}
		}
		pin += nextSuffix
	}
	l, err := a.attach()
	if err != nil {
		return fmt.Errorf("attaching %s: %w", a.name, err)
	}
	t.finally(l.Close)
	if err := l.Pin(pin); err != nil {
		return fmt.Errorf("pinning the link %s: %w", a.name, err)
	}
	t.undo = append(t.undo, func() error { return os.Remove(pin) })
	if old != nil {
		t.done = append(t.done, func() error { return os.Rename(pin, path) })
	}
	return nil
}

func (t *transaction) update(a attachment, l link.Link, id ebpf.ProgramID) error {
	old, err := ebpf.NewProgramFromID(id)
	if err != nil {
		return fmt.Errorf("opening the program of %s: %w", a.name, err)
	}
	t.finally(old.Close)
	if err := l.Update(a.program); err != nil {
		return fmt.Errorf("updating the link %s: %w", a.name, err)
	}
	t.undo = append(t.undo, func() error { return l.Update(old) })
	return nil
}

// commit makes the new state permanent. The maps come first: if the process stops
// here, the new programs still run and the next agent finds their maps.
func (t *transaction) commit() error {
	var errs []error
	for _, step := range t.done {
		errs = append(errs, step())
	}
	return errors.Join(errs...)
}

// rollback runs the last step first, because an early step closes the links and
// programs that a later one uses.
func (t *transaction) rollback() error {
	var errs []error
	for _, step := range slices.Backward(t.undo) {
		errs = append(errs, step())
	}
	return errors.Join(errs...)
}

// transact runs f, and keeps its changes only if it returns nil.
func transact(dir string, f func(*transaction) error) error {
	t, err := newTransaction(dir)
	if err != nil {
		return err
	}
	if err := f(t); err != nil {
		return errors.Join(err, t.rollback())
	}
	return t.commit()
}

// finally runs f after both outcomes.
func (t *transaction) finally(f func() error) {
	t.done = append(t.done, f)
	t.undo = append(t.undo, f)
}

// removePins deletes the pins in dir that keep rejects. The kernel detaches a
// program when its last reference is gone.
func removePins(dir string, keep func(name string) bool) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	var errs []error
	for _, e := range entries {
		if !e.IsDir() && !keep(e.Name()) {
			errs = append(errs, os.Remove(filepath.Join(dir, e.Name())))
		}
	}
	return errors.Join(errs...)
}

// enforcedSince returns the end of the first complete Load, which is the time of a pin
// that only this function makes. The other pins are older than the last attachment, or
// new after an update. m can be any map.
func enforcedSince(pinPath string, m *ebpf.Map) (time.Time, error) {
	path := filepath.Join(pinPath, enforcedPin)
	info, err := os.Stat(path)
	if errors.Is(err, fs.ErrNotExist) {
		if err := pinCopy(m, path); err != nil {
			return time.Time{}, fmt.Errorf("recording the start of the enforcement: %w", err)
		}
		info, err = os.Stat(path)
	}
	if err != nil {
		return time.Time{}, fmt.Errorf("reading the start of the enforcement: %w", err)
	}
	return info.ModTime(), nil
}

// pinCopy adds a pin. Pin moves the pin that a map has already.
func pinCopy(m *ebpf.Map, path string) error {
	c, err := m.Clone()
	if err != nil {
		return err
	}
	return errors.Join(c.Pin(path), c.Close())
}

// cleanupTime is longer than the kernel needs to detach a program without a pin.
const cleanupTime = time.Second

// Cleanup removes all pins. The kernel then detaches the programs, also if a
// process has an open Datapath. On a kernel without tcx, a filter stays at the
// interfaces of the pods. It then finds no pod and does nothing. netnsDir is
// Config.NetnsDir.
func Cleanup(pinPath, netnsDir string) error {
	found := map[string]*ebpf.Map{}
	var errs []error
	for _, name := range []string{coreMapPods, coreMapHeld, coreMapBorders, coreMapOpenBorders} {
		m, err := ebpf.LoadPinnedMap(filepath.Join(pinPath, name), nil)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		} else if err != nil {
			errs = append(errs, err)
			continue
		}
		defer m.Close() //nolint:errcheck // nothing uses the map later
		found[name] = m
	}
	if found[coreMapBorders] != nil && found[coreMapOpenBorders] != nil && found[coreMapHeld] != nil {
		errs = append(errs, openAll(pinPath, netnsDir, found))
	}
	errs = append(errs, os.RemoveAll(pinPath))
	if pods := found[coreMapPods]; pods != nil {
		errs = append(errs, deleteMatches(pods, func(*uint64, *corePod) bool { return true }))
	}
	if held := found[coreMapHeld]; held != nil {
		errs = append(errs, releaseAll(held))
	}
	if err := errors.Join(errs...); err != nil {
		return fmt.Errorf("removing pins: %w", err)
	}
	return nil
}
