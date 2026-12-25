//go:build linux

package agent

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"slices"
	"strings"

	"github.com/cilium/ebpf/btf"
	"golang.org/x/sys/unix"

	"github.com/isochore/rhodamine/pkg/datapath"
)

// CheckResult is the output of the check command.
type CheckResult struct {
	Kernel       string `json:"kernel"`
	Architecture string `json:"architecture"`
	Hooks        string `json:"hooks"` // None, FmodRet, or LSM
	// HooksReliable is false if the kernel can skip the hooks, or if it hides this.
	HooksReliable bool `json:"hooksReliable"`
	TaskScope     bool `json:"taskScope"`
	// UnixStreams is false if two governed pods cannot connect their Unix sockets.
	UnixStreams bool `json:"unixStreams"`
	Geneve      bool `json:"geneve"`
	// Probed is false if the result comes only from the type information of the
	// kernel, because the process has no privileges to load a program.
	Probed   bool     `json:"probed"`
	Problems []string `json:"problems,omitempty"`
}

// Check finds the capabilities of this node. It works without privileges, but
// then it cannot read the list of active LSMs and the mode of the preemption.
func Check() (CheckResult, error) {
	var uts unix.Utsname
	if err := unix.Uname(&uts); err != nil {
		return CheckResult{}, fmt.Errorf("reading the kernel release: %w", err)
	}
	r := CheckResult{Kernel: unix.ByteSliceToString(uts.Release[:]), Architecture: runtime.GOARCH, Hooks: "None"}
	var fs unix.Statfs_t
	if err := unix.Statfs("/sys/fs/cgroup", &fs); err != nil || fs.Type != unix.CGROUP2_SUPER_MAGIC {
		r.Problems = append(r.Problems, "the node does not use cgroup v2")
	}
	spec, err := btf.LoadKernelSpec()
	if err != nil {
		r.Problems = append(r.Problems, "the kernel has no BTF (CONFIG_DEBUG_INFO_BTF)")
		return r, nil
	}
	has := func(function string) bool {
		var f *btf.Func
		return spec.TypeByName(function, &f) == nil
	}
	caps, err := datapath.Probe()
	r.Probed = err == nil
	// Linux 5.18 also added this function. The functions of the JIT compiler are not a
	// sign, because Linux 5.15.y got some of them without the atomic operations.
	if errors.Is(err, datapath.ErrAtomics) || err != nil && runtime.GOARCH == "arm64" && !has("bpf_arch_text_copy") {
		r.Problems = append(r.Problems, datapath.ErrAtomics.Error())
		return r, nil
	}
	if errors.Is(err, os.ErrPermission) {
		var cmdline []byte
		if cmdline, err = os.ReadFile("/proc/cmdline"); err != nil {
			return r, fmt.Errorf("reading the kernel command line: %w", err)
		}
		caps = datapath.Capabilities{Tcx: has("tcx_prog_attach")}
		switch {
		case has("bpf_lsm_file_open") && lsmEnabled(string(cmdline)):
			caps.Hooks = datapath.HooksLSM
		case has("bpf_trampoline_link_prog") && has("register_ftrace_direct"):
			caps.Hooks = datapath.HooksFmodRet
		}
		err = caps.ReadTypes(spec)
	}
	if err != nil {
		return r, fmt.Errorf("probing the kernel: %w", err)
	}
	r.Hooks = map[datapath.Hooks]string{datapath.HooksNone: "None", datapath.HooksFmodRet: "FmodRet", datapath.HooksLSM: "LSM"}[caps.Hooks]
	r.HooksReliable = caps.Hooks != datapath.HooksNone && !caps.SkipsHooks
	r.TaskScope, r.Geneve = caps.TaskScope && r.HooksReliable, caps.Tcx
	r.UnixStreams = caps.Hooks == datapath.HooksNone || !caps.SkipsTracing
	return r, nil
}

// lsmEnabled reports whether the boot parameters activate the BPF LSM.
func lsmEnabled(cmdline string) bool {
	for _, field := range strings.Fields(cmdline) {
		if list, ok := strings.CutPrefix(field, "lsm="); ok {
			return slices.Contains(strings.Split(list, ","), "bpf")
		}
	}
	return false
}
