//go:build linux

package datapath

import (
	"errors"
	"fmt"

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

// Capabilities are the functions of the running kernel that select a tier of
// RFC section 3.2.
type Capabilities struct {
	Hooks     Hooks
	TaskScope bool
	Tcx       bool // needed for Geneve
	Kernel    string
}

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
	if caps.Hooks != HooksNone {
		var err error
		if caps.TaskScope, err = hasTaskScope(); err != nil {
			return Capabilities{}, fmt.Errorf("probing TaskScope: %w", err)
		}
	}
	_, err := link.QueryPrograms(link.QueryOptions{Target: loopbackIndex, Attach: ebpf.AttachTCXIngress})
	switch {
	case err == nil:
		caps.Tcx = true
	case !errors.Is(err, unix.EINVAL) && !errors.Is(err, ebpf.ErrNotSupported):
		return Capabilities{}, fmt.Errorf("probing tcx: %w", err)
	}
	return caps, nil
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

// hasTaskScope reports whether each send on a socket calls the sendmsg hook.
// Before splice_to_socket, sendfile did not.
func hasTaskScope() (bool, error) {
	types, err := btf.LoadKernelSpec()
	if err != nil {
		return false, err
	}
	for _, name := range []string{"splice_to_socket", "sock_splice_read"} {
		if _, err := types.AnyTypesByName(name); errors.Is(err, btf.ErrNotFound) {
			return false, nil
		} else if err != nil {
			return false, err
		}
	}
	return true, nil
}

// useFmodRet changes an LSM program to a program on the function that calls the
// LSM hooks. The arguments and the result have the same meaning.
func useFmodRet(p *ebpf.ProgramSpec) {
	p.Type = ebpf.Tracing
	p.AttachType = ebpf.AttachModifyReturn
	p.AttachTo = "security_" + p.AttachTo
}

func attachHook(p *ebpf.Program) (link.Link, error) {
	if p.Type() == ebpf.LSM {
		return link.AttachLSM(link.LSMOptions{Program: p})
	}
	return link.AttachTracing(link.TracingOptions{Program: p})
}
