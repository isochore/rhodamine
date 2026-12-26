//go:build linux

package datapath

import (
	"errors"
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"
)

// Config has the properties of the node that the programs need.
type Config struct {
	PinPath           string // directory below a BPF file system
	CgroupRoot        string // cgroup v2 file system
	KubepodsCgroupID  uint64
	BlockUnregistered bool
	HostNetns         uint64 // cookie
	MaxPods           int    // number of label slots, with the unused slot 0
	NetnsDir          string // has a file for each network namespace of a pod
	// Sandboxes stops the runtimes of sandboxes until they have a border. This process must
	// be in the PID namespace of the node. It has no effect without BlockUnregistered.
	Sandboxes bool
	// OlderPods returns the cgroup IDs of the pods that have a network already. The
	// first Load registers them without a policy set before it attaches a program.
	OlderPods func() ([]uint64, error)
}

const maxMaxPods = 1 << 16

func (c Config) validate() error {
	switch {
	case !filepath.IsAbs(c.PinPath):
		return fmt.Errorf("the pin path %q is not absolute", c.PinPath)
	case !filepath.IsAbs(c.CgroupRoot):
		return fmt.Errorf("the cgroup root %q is not absolute", c.CgroupRoot)
	case c.KubepodsCgroupID == 0:
		return errors.New("the kubepods cgroup ID is zero")
	case c.HostNetns == 0:
		return errors.New("the network namespace cookie of the host is zero")
	case c.MaxPods < 2 || c.MaxPods > maxMaxPods:
		return fmt.Errorf("the number of pods is %d, want 2 to %d", c.MaxPods, maxMaxPods)
	}
	return nil
}

// Datapath gives access to the programs and maps of the node. Only one goroutine
// can change pods, policies, and links. The label functions and Events are safe
// for concurrent use.
type Datapath struct {
	pinPath  string
	caps     Capabilities
	since    time.Time
	core     *ebpf.Collection
	geneve   *ebpf.Collection // nil if the kernel has no tcx
	memory   [][]byte         // of labels and limits
	labels   []podLabel       // view of the map labels
	limits   []podLimits      // view of the map limits
	limitsID uint32           // of the map limits
	settled  bool             // no program can still read an element that this process released
	tasks    bool             // lateTaskPrograms are attached
	volumes  bool             // volumePrograms are attached

	exceeded map[uint32]bool // the slots for Exceeded

	netnsDir  string
	sandboxes bool // the runtimes of sandboxes stop
	guards    bool // borderHooks are attached
	ended     bool // WatchRuntimes ended

	// used is the time of the last ReleaseRuntimes, and first is its part for the first borders
	// of sandboxes. The kernel needs some milliseconds for each program of a border, but a
	// network namespace gets a first border only one time.
	used, first time.Duration
	made        int // the number of first borders since the last forgetBorders
}

// taskPrograms run only on kernels that support TaskScope.
var taskPrograms = []string{
	coreProgSocketGetsockopt, coreProgSocketRecvmsg,
}

// lateTaskPrograms run for each send, read, write, and new process on the node. They are
// thus not attached before the first pod is in TaskScope. TaskFree deletes what
// TaskAlloc makes, so it is the first one.
var lateTaskPrograms = []string{
	coreProgTaskFree, coreProgProcessExit, coreProgProcessFork, coreProgTaskAlloc, coreProgSendEnd, coreProgFilePermission,
}

// volumePrograms run for each change of a file system on the node. They are thus not attached
// before the first pod has a guarded volume. FileFree deletes what FileOpen makes, so it is
// the first one. Some kernels do not have all of these hooks.
var volumePrograms = []string{
	coreProgFileFree, coreProgFileReceive, coreProgInodeCreate, coreProgInodeLink, coreProgInodeUnlink, coreProgInodeSymlink,
	coreProgInodeMkdir, coreProgInodeRmdir, coreProgInodeMknod, coreProgInodeRename, coreProgInodeSetattr,
	coreProgInodeSetxattr, coreProgInodeRemovexattr, coreProgInodeSetAcl, coreProgInodeRemoveAcl,
	coreProgInodeFileSetattr, coreProgFileIoctl, coreProgFileIoctlCompat, coreProgMmapFile,
}

// hookPrograms use the entries that the process hooks make.
var hookPrograms = []string{
	coreProgKeyFree, coreProgUnixSeqpacketRead, coreProgUnixStreamRead, coreProgUnixStreamSplice,
}

// Load attaches the programs. If the pins of an earlier agent exist, it keeps
// their maps and replaces their programs without a gap. After an error, the
// earlier programs continue to run.
func Load(cfg Config, caps Capabilities) (*Datapath, error) {
	if err := cfg.validate(); err != nil {
		return nil, fmt.Errorf("checking the configuration: %w", err)
	}
	var cgroup unix.Stat_t
	if err := unix.Stat(cfg.CgroupRoot, &cgroup); err != nil {
		return nil, fmt.Errorf("reading the cgroup %s: %w", cfg.CgroupRoot, err)
	}
	d := &Datapath{
		pinPath: cfg.PinPath, netnsDir: cfg.NetnsDir, caps: caps, exceeded: map[uint32]bool{},
		sandboxes: cfg.Sandboxes && cfg.BlockUnregistered && caps.Sandboxes(),
	}
	links := map[string]bool{}
	err := transact(cfg.PinPath, func(t *transaction) error {
		links = t.links
		return d.load(t, cfg, cgroup.Ino)
	})
	if err == nil && !d.sandboxes {
		err = openAll(cfg.PinPath, cfg.NetnsDir, d.core.Maps)
	}
	if err == nil {
		err = removePins(filepath.Join(cfg.PinPath, linkDir), func(name string) bool { return links[name] })
	}
	if err == nil {
		err = d.forgetBorders()
	}
	if err == nil {
		d.since, err = enforcedSince(cfg.PinPath, d.core.Maps[coreMapHeartbeat])
	}
	if err != nil {
		return nil, errors.Join(err, d.Close())
	}
	return d, nil
}

// EnforcedSince returns the time since which the programs enforce without a break.
func (d *Datapath) EnforcedSince() time.Time { return d.since }

func (d *Datapath) load(t *transaction, cfg Config, cgroupID uint64) error {
	earlier, err := t.pinnedLinks()
	if err != nil {
		return err
	}
	if err := t.findMaps(earlier); err != nil {
		return err
	}
	spec, err := d.coreSpec(cfg, earlier)
	if err != nil {
		return err
	}
	if d.core, err = t.load(spec, nil); err != nil {
		return err
	}
	if d.caps.Tcx {
		geneve, err := loadGeneve()
		if err != nil {
			return fmt.Errorf("reading the Geneve programs: %w", err)
		}
		if d.geneve, err = t.load(geneve, d.core.Maps); err != nil {
			return err
		}
	}
	if d.labels, err = view[podLabel](d, coreMapLabels); err != nil {
		return err
	}
	if d.limits, err = view[podLimits](d, coreMapLimits); err != nil {
		return err
	}
	limits, err := d.core.Maps[coreMapLimits].Info()
	if err != nil {
		return fmt.Errorf("reading the map of the limits: %w", err)
	}
	id, ok := limits.ID()
	if !ok {
		return errors.New("the map of the limits has no ID")
	}
	d.limitsID = uint32(id)
	if t.first && cfg.OlderPods != nil {
		if err := d.addOlderPods(cfg.OlderPods); err != nil {
			return fmt.Errorf("registering the older pods: %w", err)
		}
	}
	if err := t.pinProgram(coreProgNodeClient, d.core.Programs[coreProgNodeClient]); err != nil {
		return err
	}
	for _, name := range slices.Sorted(maps.Keys(d.core.Programs)) {
		if name == coreProgNodeClient || slices.Contains(lateTaskPrograms, name) || slices.Contains(volumePrograms, name) || slices.Contains(borderHooks, name) {
			continue
		}
		a := attachment{name: name, program: d.core.Programs[name]}
		at := spec.Programs[name].AttachType
		switch a.program.Type() {
		case ebpf.SkLookup, ebpf.SchedCLS, ebpf.SocketFilter:
			continue
		case ebpf.LSM, ebpf.Tracing:
			a.attach = func() (link.Link, error) { return attachHook(a.program) }
		default:
			a.attach = func() (link.Link, error) {
				return link.AttachCgroup(link.CgroupOptions{Path: cfg.CgroupRoot, Attach: at, Program: a.program})
			}
			a.inPlace = func(i *link.Info) bool { return i.Cgroup() != nil && i.Cgroup().CgroupId == cgroupID }
		}
		if err := t.apply(a); err != nil {
			return err
		}
	}
	if earlier[coreProgSendEnd] != nil && d.caps.TaskScope {
		if err := d.attachLateTasks(t); err != nil {
			return err
		}
	}
	if earlier[coreProgFileFree] != nil && d.caps.Hooks != HooksNone {
		if err := d.attachVolumePrograms(t); err != nil {
			return err
		}
	}
	if earlier[coreProgPacketOption] != nil && d.sandboxes {
		if err := d.attachBorderHooks(t); err != nil {
			return err
		}
	}
	if err := d.updateNetns(t, earlier); err != nil {
		return err
	}
	for _, name := range []string{geneveProgGeneveIngress, geneveProgGeneveEgress} {
		info, ok := earlier[name]
		if !ok {
			continue
		}
		index := tcxDevice(info)
		if index == 0 {
			t.links[name] = true // The device is gone. The pin keeps the state until AttachGeneve.
			continue
		}
		if err := d.applyGeneve(t, name, index); err != nil {
			return err
		}
	}
	if d.sandboxes && len(t.copies) > 0 {
		if err := d.blockGuests(t, earlier); err != nil {
			return err
		}
	}
	if err := t.finishCopies(); err != nil {
		return err
	}
	if err := d.updateCopies(t, earlier); err != nil {
		return err
	}
	if d.sandboxes {
		if err := d.updateBorders(t, earlier); err != nil {
			return err
		}
	}
	// The copy has the mark of the old labels. An agent that stopped can have left
	// it in labels that this one uses again.
	if err := d.core.Maps[coreMapLabels].Put(retiredSlot, corePodLabel{}); err != nil {
		return fmt.Errorf("activating the labels: %w", err)
	}
	return nil
}

func (d *Datapath) attachLateTasks(t *transaction) error {
	err := d.attachHooks(t, lateTaskPrograms)
	d.tasks = err == nil
	return err
}

func (d *Datapath) attachVolumePrograms(t *transaction) error {
	err := d.attachHooks(t, volumePrograms)
	d.volumes = err == nil
	return err
}

func (d *Datapath) attachHooks(t *transaction, names []string) error {
	for _, name := range names {
		p := d.core.Programs[name]
		if p == nil {
			continue // coreSpec found that the kernel does not have this hook.
		}
		if err := t.apply(attachment{name: name, program: p, attach: func() (link.Link, error) { return attachHook(p) }}); err != nil {
			return err
		}
	}
	return nil
}

func (d *Datapath) addOlderPods(list func() ([]uint64, error)) error {
	ids, err := list()
	if err != nil {
		return err
	}
	for i, id := range ids {
		slot := uint32(i + 1)
		if err := d.SetPod(id, Pod{Slot: slot}); err != nil {
			return err
		}
		d.Reset(slot)
	}
	return nil
}

// coreSpec selects the programs for the kernel and sets the sizes and constants.
func (d *Datapath) coreSpec(cfg Config, earlier map[string]*link.Info) (*ebpf.CollectionSpec, error) {
	spec, err := loadCore()
	if err != nil {
		return nil, fmt.Errorf("reading the programs: %w", err)
	}
	var pids unix.Stat_t
	if d.sandboxes {
		if err := unix.Stat("/proc/self/ns/pid", &pids); err != nil {
			return nil, fmt.Errorf("reading the PID namespace: %w", err)
		}
	}
	for name, value := range map[string]any{
		coreVarNodePidnsDev:      kernelDevice(pids.Dev),
		coreVarNodePidnsIno:      pids.Ino,
		coreVarKubepodsId:        cfg.KubepodsCgroupID,
		coreVarHostNetns:         cfg.HostNetns,
		coreVarBlockUnregistered: cfg.BlockUnregistered,
		coreVarSkipsTracing:      d.caps.SkipsTracing,
		coreVarGeneveReads:       toUint32(earlier[geneveProgGeneveIngress] != nil),
		coreVarGeneveSends:       toUint32(earlier[geneveProgGeneveEgress] != nil),
	} {
		if err := spec.Variables[name].Set(value); err != nil {
			return nil, fmt.Errorf("setting %s: %w", name, err)
		}
	}
	for _, name := range []string{coreMapPods, coreMapLabels, coreMapLimits} {
		spec.Maps[name].MaxEntries = uint32(cfg.MaxPods)
	}
	var unused []string
	if !d.caps.TaskScope {
		unused = slices.Concat(taskPrograms, lateTaskPrograms)
	}
	if !d.sandboxes {
		unused = slices.Concat(unused, guestPrograms, borderHooks)
	}
	if d.caps.Hooks == HooksNone {
		unused = slices.Concat(unused, hookPrograms)
	}
	for _, name := range unused {
		delete(spec.Programs, name)
	}
	for name, p := range spec.Programs {
		if p.Type != ebpf.LSM {
			continue
		}
		switch d.caps.Hooks {
		case HooksNone:
			delete(spec.Programs, name)
		case HooksFmodRet:
			useFmodRet(p)
		}
	}
	if d.caps.Hooks == HooksNone {
		return spec, nil
	}
	if err := adaptVolumePrograms(spec); err != nil {
		return nil, fmt.Errorf("reading the hooks of the kernel: %w", err)
	}
	return spec, nil
}

// view returns the memory of an array map, whose values have the layout of T.
func view[T any](d *Datapath, name string) ([]T, error) {
	m := d.core.Maps[name]
	size := int(m.MaxEntries()) * int(unsafe.Sizeof(*new(T)))
	memory, err := unix.Mmap(m.FD(), 0, size, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	if err != nil {
		return nil, fmt.Errorf("mapping the %s: %w", name, err)
	}
	d.memory = append(d.memory, memory)
	return unsafe.Slice((*T)(unsafe.Pointer(&memory[0])), m.MaxEntries()), nil //nolint:gosec // The map has this size.
}

// Close releases the maps and programs. The pins keep them active. No other
// function can run at the same time or later.
func (d *Datapath) Close() error {
	for _, c := range []*ebpf.Collection{d.core, d.geneve} {
		if c != nil {
			c.Close()
		}
	}
	var errs []error
	for _, memory := range d.memory {
		errs = append(errs, unix.Munmap(memory))
	}
	d.memory, d.labels, d.limits = nil, nil, nil
	if err := errors.Join(errs...); err != nil {
		return fmt.Errorf("unmapping the labels: %w", err)
	}
	return nil
}

// pinnedLinks returns the links that an earlier agent attached.
func (t *transaction) pinnedLinks() (map[string]*link.Info, error) {
	paths, err := filepath.Glob(filepath.Join(t.dir, linkDir, "*"))
	if err != nil {
		return nil, err
	}
	links := make(map[string]*link.Info, len(paths))
	for _, path := range paths {
		name := filepath.Base(path)
		l, err := link.LoadPinnedLink(path, nil)
		if err != nil {
			return nil, fmt.Errorf("opening the link %s: %w", name, err)
		}
		info, err := l.Info()
		if err := errors.Join(err, l.Close()); err != nil {
			return nil, fmt.Errorf("reading the link %s: %w", name, err)
		}
		links[name] = info
	}
	return links, nil
}

// updateCopies gives the interfaces of the pods the new program. The old one uses the old
// labels, so this must be after the new labels are complete. It can also raise the labels
// of peers, which must then move again.
func (d *Datapath) updateCopies(t *transaction, earlier map[string]*link.Info) error {
	for name, info := range earlier {
		if !strings.HasPrefix(name, copyPrefix) || tcxDevice(info) == 0 {
			continue
		}
		l, err := link.LoadPinnedLink(filepath.Join(t.dir, linkDir, name), nil)
		if err != nil {
			return fmt.Errorf("opening the link %s: %w", name, err)
		}
		t.finally(l.Close)
		t.links[name] = true
		if err := t.update(attachment{name: name, program: d.core.Programs[coreProgCopyPages]}, l, info.Program); err != nil {
			return err
		}
	}
	return t.finishCopies()
}

// updateNetns gives the network namespaces of the earlier agent the new programs.
func (d *Datapath) updateNetns(t *transaction, earlier map[string]*link.Info) error {
	for name, info := range earlier {
		if !strings.HasPrefix(name, steerPrefix) || info.NetNs() == nil || info.NetNs().NetnsInode == 0 {
			continue
		}
		p, err := ebpf.NewProgramFromID(info.Program)
		if err != nil {
			return fmt.Errorf("opening the program of %s: %w", name, err)
		}
		old, err := p.Info()
		if err := errors.Join(err, p.Close()); err != nil {
			return fmt.Errorf("reading the program of %s: %w", name, err)
		}
		if err := t.apply(attachment{
			name: name, program: d.steerProgram(old.Name == coreProgSteerAll),
			inPlace: func(*link.Info) bool { return true },
		}); err != nil {
			return err
		}
	}
	return nil
}
