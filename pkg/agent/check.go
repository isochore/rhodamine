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

	pb "github.com/isochore/rhodamine/api/proto/v1alpha1"
	"github.com/isochore/rhodamine/pkg/datapath"
)

// CheckResult is the output of the check command.
type CheckResult struct {
	Kernel       string `json:"kernel"`
	Architecture string `json:"architecture"`
	Hooks        string `json:"hooks"` // None, FmodRet, or LSM
	TaskScope    bool   `json:"taskScope"`
	Geneve       bool   `json:"geneve"`
	// Probed is false if the result comes only from the type information of the
	// kernel, because the process has no privileges to load a program.
	Probed   bool     `json:"probed"`
	Problems []string `json:"problems,omitempty"`
}

// Check finds the capabilities of this node. It works without privileges, but
// then it cannot read the list of active LSMs.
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
	if err == nil {
		c := Capabilities(caps, true)
		r.Hooks = map[pb.Capabilities_Hooks]string{
			pb.Capabilities_HOOKS_NONE: "None", pb.Capabilities_HOOKS_FMOD_RET: "FmodRet", pb.Capabilities_HOOKS_LSM: "LSM",
		}[c.Hooks]
		r.TaskScope, r.Geneve, r.Probed = c.TaskScope, c.Geneve, true
		return r, nil
	}
	// Linux 5.18 also added this function. The functions of the JIT compiler are not a
	// sign, because Linux 5.15.y got some of them without the atomic operations.
	if errors.Is(err, datapath.ErrAtomics) || runtime.GOARCH == "arm64" && !has("bpf_arch_text_copy") {
		r.Problems = append(r.Problems, datapath.ErrAtomics.Error())
		return r, nil
	}
	if !errors.Is(err, os.ErrPermission) {
		return r, fmt.Errorf("probing the kernel: %w", err)
	}
	cmdline, err := os.ReadFile("/proc/cmdline")
	if err != nil {
		return r, fmt.Errorf("reading the kernel command line: %w", err)
	}
	switch {
	case has("bpf_lsm_file_open") && lsmEnabled(string(cmdline)):
		r.Hooks = "LSM"
	case has("bpf_trampoline_link_prog") && has("register_ftrace_direct"):
		r.Hooks = "FmodRet"
	}
	r.Geneve = has("tcx_prog_attach")
	r.TaskScope = r.Hooks != "None" && has("splice_to_socket") && has("sock_splice_read")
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
