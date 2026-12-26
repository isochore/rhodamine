//go:build linux

package agent

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/vishvananda/netlink"

	pb "github.com/isochore/rhodamine/api/proto/v1alpha1"
	"github.com/isochore/rhodamine/pkg/datapath"
	"github.com/isochore/rhodamine/pkg/lattice"
)

// runtimeArgument makes this program the runtime of a sandbox, which removes the addresses of
// its pod.
const runtimeArgument = "start-sandbox"

func TestMain(m *testing.M) {
	if slices.Contains(os.Args, runtimeArgument) {
		if err := removeAddresses("eth0"); err != nil {
			_, _ = os.Stderr.WriteString(err.Error())
			os.Exit(1)
		}
		return
	}
	os.Exit(m.Run())
}

func removeAddresses(device string) error {
	l, err := netlink.LinkByName(device)
	if err != nil {
		return err
	}
	addrs, err := netlink.AddrList(l, netlink.FAMILY_V4)
	if err != nil {
		return err
	}
	for _, a := range addrs {
		if err := netlink.AddrDel(l, &netlink.Addr{IPNet: a.IPNet}); err != nil {
			return err
		}
	}
	return nil
}

// startSandbox runs the runtime of a sandbox. It waits for the agent.
func (n *node) startSandbox(p *testPod, address string) {
	n.t.Helper()
	space := filepath.Base(p.netns)
	for _, args := range [][]string{
		{"link", "add", "eth0", "type", "dummy"},
		{"address", "add", address + "/24", "dev", "eth0"},
		{"link", "set", "eth0", "up"},
	} {
		if out, err := exec.CommandContext(n.t.Context(), "ip", append([]string{"-n", space}, args...)...).CombinedOutput(); err != nil {
			n.t.Fatalf("ip %v: %v: %s", args, err, out)
		}
	}
	self, err := os.Executable()
	if err != nil {
		n.t.Fatal(err)
	}
	program := filepath.Join(n.t.TempDir(), "runsc") // The kernel stops only a program with this name.
	if err := os.Symlink(self, program); err != nil {
		n.t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(n.t.Context())
	done := make(chan error, 1)
	go func() { done <- n.datapath.WatchRuntimes(ctx, n.releaseRuntimes) }()
	limited, stop := context.WithTimeout(n.t.Context(), 10*time.Second)
	defer stop()
	out, err := exec.CommandContext(
		limited, "nsenter", "--net="+p.netns, "bash", "-c", `exec -a containerd-shim-test "$0" "$1"`, program, runtimeArgument,
	).CombinedOutput()
	if err != nil {
		n.t.Errorf("the runtime = %v: %s", err, out)
	}
	cancel()
	if err := <-done; err != nil {
		n.t.Errorf("WatchRuntimes() = %v", err)
	}
}

func TestSandbox(t *testing.T) {
	const address = "10.0.0.2"
	volume := lattice.Label{Secrecy: 100}
	tests := []struct {
		name        string
		granularity pb.Granularity
		off         bool
		flags       uint32
		label       lattice.Label
	}{
		{name: "sandbox_scope", granularity: pb.Granularity_GRANULARITY_SANDBOX, flags: datapath.Sandbox, label: volume},
		// The pod is in TaskScope until the agent knows of its border.
		{name: "task_scope", granularity: pb.Granularity_GRANULARITY_TASK, flags: datapath.Sandbox | joinedTasks, label: volume},
		{name: "lease_scope", granularity: pb.Granularity_GRANULARITY_LEASE, flags: datapath.Sandbox | datapath.LeaseScope, label: volume},
		{name: "off", granularity: pb.Granularity_GRANULARITY_TASK, off: true, flags: datapath.TaskScope, label: lattice.Bottom},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			n := newNode(t, func(o *Options) { o.Sandboxes = !tt.off })
			if !n.caps.Sandboxes() {
				t.Skip("the kernel does not support sandboxes")
			}
			n.set(policySet("set/1", tt.granularity), podWithVolume("a", "set/1", volume))
			n.attach()
			p := makePod(t, n.opts, "a")
			n.volume(p, tmpfs)
			if err := os.Mkdir(filepath.Join(p.cgroup, "sandbox"), 0o755); err != nil {
				t.Fatal(err)
			}
			n.step(0)
			n.startSandbox(p, address)
			n.runtime.sandboxes[p.sandbox] = p.status("a", address)
			n.step(0)
			if got := n.pods()[p.uid].resource.GetPod().GetSandbox(); got == tt.off {
				t.Errorf("the proxy knows of a sandbox: %t, want %t", got, !tt.off)
			}
			n.confirm(p)
			n.step(0)
			expect := func(step string) {
				t.Helper()
				e := n.registered(step, p, true)
				if e.Flags != tt.flags {
					t.Errorf("%s: the entry has the flags %#x, want %#x", step, e.Flags, tt.flags)
				}
				if got := n.datapath.Label(e.Slot); got != tt.label {
					t.Errorf("%s: the label is %v, want %v", step, got, tt.label)
				}
				var want []string
				if !tt.off {
					want = []string{p.uid}
				}
				if got := n.Agent.registry.sandboxes(); !cmp.Equal(got, want) {
					t.Errorf("%s: the pods with a border are %v, want %v", step, got, want)
				}
			}
			expect("after the start")
			n.restart()
			expect("after a restart of the agent")
			n.step(0)
			expect("after the first scan of the new agent")
		})
	}
}

// A pod of a different runtime class, and a pod that is older than the agent, have no border.
func TestPodWithoutBorder(t *testing.T) {
	n := newNode(t, func(o *Options) { o.Sandboxes = true })
	n.set(policySet("set/1", pb.Granularity_GRANULARITY_SANDBOX))
	n.attach()
	p := n.governed("a", "set/1", "10.0.0.2")
	if e, _ := n.entry(p); e.Flags != 0 {
		t.Errorf("the entry has the flags %#x, want 0", e.Flags)
	}
	if got := n.Agent.registry.sandboxes(); got != nil {
		t.Errorf("the pods with a border are %v, want none", got)
	}
}
