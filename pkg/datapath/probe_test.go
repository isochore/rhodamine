//go:build linux

package datapath

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
)

// clang writes the forward types of an object in an order that can be different
// after each build. The generated files are then not the same.
func TestObjectsHaveNoForwardTypes(t *testing.T) {
	for name, load := range map[string]func() (*ebpf.CollectionSpec, error){"core": loadCore, "geneve": loadGeneve, "cni": loadCni} {
		spec, err := load()
		if err != nil {
			t.Fatal(err)
		}
		for typ, err := range spec.Types.All() {
			if err != nil {
				t.Fatal(err)
			}
			if fwd, ok := typ.(*btf.Fwd); ok {
				t.Errorf("%s has the forward type %s", name, fwd.Name)
			}
		}
	}
}

// Tests skip functions that Probe does not find. This test makes sure that it
// finds each function that the kernel release has.
func TestProbe(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("the test needs root")
	}
	release, err := os.ReadFile("/proc/sys/kernel/osrelease")
	if err != nil {
		t.Fatal(err)
	}
	var major, minor int
	if _, err := fmt.Sscanf(string(release), "%d.%d", &major, &minor); err != nil {
		t.Fatal(err)
	}
	since := func(a, b int) bool { return major > a || major == a && minor >= b }
	got, err := Probe()
	if runtime.GOARCH == "arm64" && !since(5, 18) {
		if !errors.Is(err, ErrAtomics) {
			t.Errorf("Probe() = %v, want %v", err, ErrAtomics)
		}
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	active, err := os.ReadFile("/sys/kernel/security/lsm")
	if err != nil {
		t.Fatal(err)
	}
	// TestSkippedRuns examines SkipsTracing.
	want := Capabilities{Kernel: got.Kernel, Tcx: since(6, 6), SkipsTracing: got.SkipsTracing}
	if runtime.GOARCH == "amd64" || since(6, 4) {
		want.Hooks, want.SkipsHooks = HooksFmodRet, got.SkipsTracing
		if slices.Contains(strings.Split(strings.TrimSpace(string(active)), ","), "bpf") {
			want.Hooks, want.SkipsHooks = HooksLSM, got.SkipsTracing && !since(6, 1)
		}
		want.TaskScope = since(6, 6)
	}
	if got != want {
		t.Errorf("Probe() = %+v, want %+v", got, want)
	}
}
