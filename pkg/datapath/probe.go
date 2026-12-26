//go:build linux

package datapath

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"
)

// Hooks is the method that attaches the process hooks.
type Hooks uint8

// Methods from the weakest to the preferred one.
const (
	HooksNone Hooks = iota
	HooksFmodRet
	HooksLSM
)

func (h Hooks) String() string {
	switch h {
	case HooksFmodRet:
		return "fmod_ret"
	case HooksLSM:
		return "lsm"
	default:
		return "none"
	}
}

// Capabilities are the functions of the running kernel that select a tier
// of the datapath.
type Capabilities struct {
	Hooks Hooks
	// SkipsTracing is true if a thread can stop in a tracing program. The kernel then skips
	// this program for the other threads on the same CPU.
	SkipsTracing bool
	// SkipsHooks is true if the same applies to the process hooks, so that no label can
	// depend on them.
	SkipsHooks bool
	// TaskScope is true if the kernel has the functions for TaskScope. A label is complete
	// only if SkipsHooks is false.
	TaskScope bool
	Tcx       bool // needed for Geneve
	Kernel    string
}

// ErrAtomics is the error for a kernel that cannot run the programs.
var ErrAtomics = errors.New("the BPF JIT compiler of the kernel is not active, or it has no atomic operations that return a value; on arm64, they need Linux 5.18 or a later version")

const loopbackIndex = 1

// Probe finds the capabilities of the running kernel.
func Probe() (Capabilities, error) {
	var name unix.Utsname
	if err := unix.Uname(&name); err != nil {
		return Capabilities{}, fmt.Errorf("reading the kernel release: %w", err)
	}
	caps := Capabilities{Kernel: unix.ByteSliceToString(name.Release[:])}
	for _, h := range []Hooks{HooksLSM, HooksFmodRet} {
		runs, err := hookRuns(h)
		if err != nil {
			return Capabilities{}, fmt.Errorf("probing %s hooks: %w", h, err)
		}
		if runs {
			caps.Hooks = h
			break
		}
	}
	if err := probeAtomics(); err != nil {
		return Capabilities{}, err
	}
	types, err := btf.LoadKernelSpec()
	if err != nil {
		return Capabilities{}, fmt.Errorf("reading the types of the kernel: %w", err)
	}
	if err := caps.ReadTypes(types); err != nil {
		return Capabilities{}, err
	}
	_, err = link.QueryPrograms(link.QueryOptions{Target: loopbackIndex, Attach: ebpf.AttachTCXIngress})
	switch {
	case err == nil:
		caps.Tcx = true
	case !errors.Is(err, unix.EINVAL) && !errors.Is(err, ebpf.ErrNotSupported):
		return Capabilities{}, fmt.Errorf("probing tcx: %w", err)
	}
	return caps, nil
}

// ReadTypes sets the fields that depend on Hooks and on the types of the kernel. It needs
// privileges only to find that a kernel with a dynamic preemption does not skip a program.
func (c *Capabilities) ReadTypes(types *btf.Spec) error {
	skips, lsmRuns, err := probeSkips(types)
	if err != nil {
		return fmt.Errorf("probing the preemption: %w", err)
	}
	c.SkipsTracing = skips
	c.SkipsHooks = skips && (c.Hooks == HooksFmodRet || c.Hooks == HooksLSM && !lsmRuns)
	if c.Hooks == HooksNone {
		return nil
	}
	if c.TaskScope, err = hasTaskScope(types); err != nil {
		return fmt.Errorf("probing TaskScope: %w", err)
	}
	return nil
}

// probeAtomics returns ErrAtomics if the JIT compiler does not compile an atomic
// operation that returns a value. Some kernels then use the interpreter, which
// cannot run all programs.
func probeAtomics() error {
	or := asm.FetchOr.Mem(asm.RFP, asm.R0, asm.DWord, -8)
	or.Constant = int64(asm.FetchOr >> 8) // The library writes 0, which is a different operation.
	prog, err := ebpf.NewProgram(&ebpf.ProgramSpec{
		Type: ebpf.SocketFilter, License: "GPL",
		Instructions: asm.Instructions{
			asm.Mov.Imm(asm.R0, 0),
			asm.StoreMem(asm.RFP, -8, asm.R0, asm.DWord),
			or,
			asm.Return(),
		},
	})
	if err != nil {
		return fmt.Errorf("%w: %w", ErrAtomics, err)
	}
	defer func() { _ = prog.Close() }()
	info, err := prog.Info()
	if err != nil {
		return fmt.Errorf("reading the size of a program: %w", err)
	}
	if _, err := info.JitedSize(); err != nil {
		return ErrAtomics
	}
	return nil
}

// hookRuns attaches a program to socket_create and opens a socket. A successful
// attach is not sufficient: the kernel also accepts an LSM program if bpf is not
// in the active LSM list, but does not run it.
func hookRuns(h Hooks) (bool, error) {
	calls, err := ebpf.NewMap(&ebpf.MapSpec{Type: ebpf.Array, KeySize: 4, ValueSize: 4, MaxEntries: 1})
	if err != nil {
		return false, err
	}
	defer func() { _ = calls.Close() }()
	spec := &ebpf.ProgramSpec{
		Type: ebpf.LSM, AttachType: ebpf.AttachLSMMac, AttachTo: "socket_create", License: "GPL",
		Instructions: asm.Instructions{
			asm.LoadMapValue(asm.R1, calls.FD(), 0),
			asm.StoreImm(asm.R1, 0, 1, asm.Word),
			asm.Mov.Imm(asm.R0, 0),
			asm.Return(),
		},
	}
	if h == HooksFmodRet {
		useFmodRet(spec)
	}
	prog, err := ebpf.NewProgram(spec)
	if err != nil {
		return false, ignoreUnsupported(err)
	}
	defer func() { _ = prog.Close() }()
	l, err := attachHook(prog)
	if err != nil {
		return false, ignoreUnsupported(err)
	}
	defer func() { _ = l.Close() }()
	fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return false, err
	}
	defer func() { _ = unix.Close(fd) }()
	var ran uint32
	if err := calls.Lookup(uint32(0), &ran); err != nil {
		return false, err
	}
	return ran != 0, nil
}

// ignoreUnsupported hides the errors of a kernel that does not have the hook.
func ignoreUnsupported(err error) error {
	for _, target := range []error{ebpf.ErrNotSupported, btf.ErrNotFound, unix.EINVAL} {
		if errors.Is(err, target) {
			return nil
		}
	}
	return err
}

// hasTaskScope reports whether each send on a socket calls the sendmsg hook, and
// whether the kernel has the tracepoint for its end. Before splice_to_socket, sendfile
// did not call the hook.
func hasTaskScope(types *btf.Spec) (bool, error) {
	for _, name := range []string{"splice_to_socket", "btf_trace_sock_send_length"} {
		if _, err := types.AnyTypesByName(name); errors.Is(err, btf.ErrNotFound) {
			return false, nil
		} else if err != nil {
			return false, err
		}
	}
	return true, nil
}

// Values of preempt_dynamic_mode in the kernel.
const (
	preemptNone      = 0
	preemptVoluntary = 1
)

// probeSkips reports whether the kernel can skip a tracing program, and whether it always
// runs an LSM program. If the result is not known, the kernel can skip it.
func probeSkips(types *btf.Spec) (skips, lsmRuns bool, err error) {
	var task *btf.Struct
	if err := types.TypeByName("task_struct", &task); err != nil {
		return false, false, err
	}
	// The field exists only with CONFIG_PREEMPT_RCU. Without it, the lock that the kernel
	// holds around each program also stops the preemption.
	skips = slices.ContainsFunc(task.Members, func(m btf.Member) bool { return m.Name == "rcu_read_lock_nesting" })
	symbols, err := os.Open("/proc/kallsyms")
	if err != nil {
		return false, false, err
	}
	defer func() { _ = symbols.Close() }()
	var mode uint64
	lines := bufio.NewScanner(symbols)
	for lines.Scan() {
		switch f := strings.Fields(lines.Text()); f[2] {
		case "__bpf_prog_enter_recur":
			lsmRuns = true // A different function has the test, and it is only for tracing programs.
		case "preempt_dynamic_mode":
			if _, err := fmt.Sscanf(f[0], "%x", &mode); err != nil {
				return false, false, err
			}
		}
	}
	if err := lines.Err(); err != nil {
		return false, false, err
	}
	if !skips || mode == 0 {
		return skips, lsmRuns, nil
	}
	value, err := readKernel(mode)
	if errors.Is(err, os.ErrPermission) {
		return true, lsmRuns, nil
	}
	return value != preemptNone && value != preemptVoluntary, lsmRuns, err
}

// readKernel reads 4 bytes of kernel memory. The result is a negative number if this fails.
func readKernel(addr uint64) (uint32, error) {
	prog, err := ebpf.NewProgram(&ebpf.ProgramSpec{
		Type: ebpf.SchedCLS, License: "GPL",
		Instructions: asm.Instructions{
			asm.Mov.Reg(asm.R1, asm.RFP),
			asm.Add.Imm(asm.R1, -8),
			asm.Mov.Imm(asm.R2, 4),
			asm.LoadImm(asm.R3, int64(addr), asm.DWord),
			asm.FnProbeReadKernel.Call(),
			asm.JNE.Imm(asm.R0, 0, "exit"), // with a negative number
			asm.LoadMem(asm.R0, asm.RFP, -8, asm.Word),
			asm.Return().WithSymbol("exit"),
		},
	})
	if err != nil {
		return 0, err
	}
	defer func() { _ = prog.Close() }()
	return prog.Run(&ebpf.RunOptions{Data: make([]byte, 14)})
}

// voidHooks have no result that a program can change. The value is the function that calls the hook.
var voidHooks = map[string]string{
	"sk_free_security": "security_sk_free", "task_free": "security_task_free", "file_free_security": "security_file_free",
}

// useFmodRet changes an LSM program to a program on the function that calls the
// LSM hooks. The arguments and the result have the same meaning.
func useFmodRet(p *ebpf.ProgramSpec) {
	p.Type = ebpf.Tracing
	if function, ok := voidHooks[p.AttachTo]; ok {
		p.AttachType, p.AttachTo = ebpf.AttachTraceFEntry, function
		return
	}
	p.AttachType = ebpf.AttachModifyReturn
	p.AttachTo = "security_" + strings.TrimSuffix(p.AttachTo, "_security")
}

// adaptVolumePrograms removes the programs for hooks that the kernel does not have, and finds
// the arguments of inode_setattr and mmap_file.
func adaptVolumePrograms(spec *ebpf.CollectionSpec) error {
	types, err := btf.LoadKernelSpec()
	if err != nil {
		return err
	}
	for _, name := range volumePrograms {
		p := spec.Programs[name]
		function := p.AttachTo
		if p.Type == ebpf.LSM {
			function = "bpf_lsm_" + function
		}
		var hook *btf.Func
		if err := types.TypeByName(function, &hook); errors.Is(err, btf.ErrNotFound) {
			delete(spec.Programs, name)
			continue
		} else if err != nil {
			return err
		}
		// The variable is true if the function has this number of arguments.
		v, count := "", 0
		switch name {
		case coreProgInodeSetattr:
			v, count = coreVarSetattrHasIdmap, 3
		case coreProgMmapFile:
			v, count = coreVarMmapHasReqprot, 4
		}
		if proto, ok := hook.Type.(*btf.FuncProto); ok && v != "" {
			if err := spec.Variables[v].Set(len(proto.Params) == count); err != nil {
				return err
			}
		}
	}
	return nil
}

func attachHook(p *ebpf.Program) (link.Link, error) {
	if p.Type() == ebpf.LSM {
		return link.AttachLSM(link.LSMOptions{Program: p})
	}
	return link.AttachTracing(link.TracingOptions{Program: p})
}
