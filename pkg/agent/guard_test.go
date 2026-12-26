//go:build linux

package agent

import (
	"bufio"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	cri "k8s.io/cri-api/pkg/apis/runtime/v1"

	pb "github.com/isochore/rhodamine/api/proto/v1alpha1"
	"github.com/isochore/rhodamine/pkg/datapath"
	"github.com/isochore/rhodamine/pkg/lattice"
)

func maxSecrecy(level uint8) lattice.Guard {
	return lattice.Guard{MaxSecrecy: level, AllowedCompartments: math.MaxUint64}
}

// claimSet has a rule with one guard for each pattern, and the rule 1 without a guard.
func claimSet(name string, patterns ...string) *pb.Resource {
	r := policySet(name, pb.Granularity_GRANULARITY_SANDBOX)
	set := r.GetPolicySet()
	for i, pattern := range patterns {
		index, bounds := uint32(i+2), maxSecrecy(uint8(50-10*i)).Proto()
		set.Rules = append(set.Rules, &pb.Rule{
			Index: index, OpaqueEnforce: bounds, OpaqueAudit: lattice.Unguarded.Proto(),
			SinkGuards: []*pb.SinkGuard{{Name: "claims/p/" + pattern, Bounds: bounds}},
		})
		set.Claims = append(set.Claims, &pb.ClaimRule{Pattern: pattern, Rule: index})
	}
	return r
}

func TestClaimBounds(t *testing.T) {
	set := &policy{resource: claimSet("set/1", "data-*", "data-1", "logs")}
	for claim, want := range map[string]struct {
		rule    uint32
		secrecy uint8
	}{
		"data-2":  {2, 50},
		"data-1":  {3, 40},
		"data-10": {2, 50},
		"data":    {0, 255},
		"logs":    {4, 30},
		"logs-1":  {0, 255},
		anyClaim:  {4, 30},
	} {
		b, err := claimBounds(set, claim)
		if got := b.Meet(datapath.Bounds{}).Enforce; err != nil || b.Rule != want.rule || want.rule != 0 && got != maxSecrecy(want.secrecy) {
			t.Errorf("claimBounds(%q) = %+v, %v, want the rule %d with the secrecy %d", claim, b, err, want.rule, want.secrecy)
		}
	}
	if b, err := claimBounds(nil, "data-1"); err != nil || b.Rule != 0 {
		t.Errorf("claimBounds() = %+v, %v without a policy set, want no guard", b, err)
	}
	set.resource.GetPolicySet().Claims[0].Rule = 9
	if _, err := claimBounds(set, "data-1"); err == nil {
		t.Error("claimBounds() succeeded with a rule that does not exist")
	}
}

func TestVolumeGuard(t *testing.T) {
	label := lattice.Label{Secrecy: 100}
	config := func(set string, claims map[string]string) *pb.Resource {
		r := podWithVolume("a", set, label)
		r.GetPod().Claims = claims
		return r
	}
	const (
		withFile = iota // the limit applies while a file is open for write
		always
		none
	)
	guarded := claimSet("set/1", "data")
	tests := []struct {
		name   string
		mount  volumeMount // nil = tmpfs
		pod    *pb.Resource
		first  *pb.Resource              // the policy set before guarded
		change func(n *node, p *testPod) // runs after the registration
		want   int
	}{
		{name: "new pod", want: withFile},
		{name: "directory of the node", mount: func(t *testing.T, dir string) string {
			bindMount(t, t.TempDir(), dir)
			return dir
		}, want: always},
		{name: "volume that is not known", pod: config("set/1", map[string]string{"data": ""}), want: always},
		{name: "claim without a guard", pod: config("set/1", map[string]string{"logs": "pv-1"}), want: none},
		{name: "claim that the pod only reads", pod: config("set/1", nil), want: none},
		{name: "container after the entry", change: func(n *node, p *testPod) {
			n.runtime.addContainer(p, cri.ContainerState_CONTAINER_RUNNING)
			n.step(0)
		}, want: withFile},
		{name: "restart", change: func(n *node, p *testPod) {
			n.runtime.addContainer(p, cri.ContainerState_CONTAINER_RUNNING)
			n.restart()
			n.set()
			n.step(0)
		}, want: withFile},
		{name: "guard for a running pod", first: claimSet("set/1"), change: func(n *node, p *testPod) {
			n.set(claimSet("set/2", "data"), config("set/2", map[string]string{"data": "pv-1"}))
			n.step(0)
			n.confirm(p)
			n.step(0)
		}, want: always},
		{name: "end of the guard", change: func(n *node, p *testPod) {
			n.set(claimSet("set/2"), config("set/2", map[string]string{"data": "pv-1"}))
			n.step(0)
			n.confirm(p)
			n.step(0)
		}, want: none},
		{name: "end of the policy", change: func(n *node, _ *testPod) {
			n.set(config("", nil))
			n.step(0)
		}, want: none},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			n := newNode(t)
			if tt.pod == nil {
				tt.pod = config("set/1", map[string]string{"data": "pv-1"})
			}
			if tt.first == nil {
				tt.first = guarded
			}
			if tt.mount == nil {
				tt.mount = tmpfs
			}
			n.set(tt.first, tt.pod)
			n.attach()
			p := makePod(t, n.opts, "a")
			n.volume(p, tmpfs)
			secretFile := filepath.Join(n.opts.KubeletDir, "pods", p.uid, "volumes", "kubernetes.io~secret", "token", "token")
			file := filepath.Join(n.claim(p, tt.mount), "file")
			n.runtime.sandboxes[p.sandbox] = p.status("a", "10.0.0.2")
			n.step(0)
			n.confirm(p)
			n.step(0)
			n.registered("after the confirmation", p, true)
			if tt.change != nil {
				tt.change(n, p)
			}
			slot := n.registered("before the first file", p, true).Slot

			closeFile, err := p.write(t, file)
			if err != nil {
				t.Fatalf("a pod without a label cannot write to the volume: %v", err)
			}
			join := func() bool { return p.command(t, "cat", secretFile).Run() == nil }
			if got := join(); got != (tt.want == none) {
				t.Errorf("a pod with an open file can read the secret = %t, want %t", got, tt.want == none)
			}
			closeFile()
			if got := join(); got != (tt.want != always) {
				t.Errorf("a pod without an open file can read the secret = %t, want %t", got, tt.want != always)
			}
			if tt.want == always {
				if got := n.datapath.Label(slot); got.Secrecy > 50 {
					t.Errorf("the label is %v, but the pod can write to the volume", got)
				}
				return
			}
			if closeFile, err = p.write(t, file); err == nil {
				closeFile()
			}
			if (err == nil) != (tt.want == none) {
				t.Errorf("writing to the volume with the label %v: %v, want an error = %t", label, err, tt.want != none)
			}
		})
	}
}

// claim makes the volume pv-1 and the containers of p.
func (n *node) claim(p *testPod, mount volumeMount) (dir string) {
	n.t.Helper()
	dir = filepath.Join(n.opts.KubeletDir, "pods", p.uid, "volumes", "kubernetes.io~csi", "pv-1", "mount")
	for _, d := range []string{dir, filepath.Join(p.cgroup, "sandbox"), filepath.Join(p.cgroup, "container")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			n.t.Fatal(err)
		}
	}
	return mount(n.t, dir)
}

// write opens a file for write in a container of the pod. The file stays open until the test
// calls the returned function.
func (p *testPod) write(t *testing.T, file string) (func(), error) {
	t.Helper()
	c := p.command(t, "sh", "-c", `exec 3>>"$0" && echo && read -r _`, file)
	in, errIn := c.StdinPipe()
	out, errOut := c.StdoutPipe()
	if errIn != nil || errOut != nil {
		t.Fatal(errIn, errOut)
	}
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	if _, err := bufio.NewReader(out).ReadByte(); err != nil {
		return nil, c.Wait()
	}
	return func() {
		_ = in.Close()
		_ = c.Wait() // read fails at the end of the input
	}, nil
}

func isViolation(e *pb.Event) bool { return e.Kind == pb.Event_KIND_VIOLATION }

// The report has each pod that got its label before the programs could see its files.
func TestPodWithoutVolumeGuard(t *testing.T) {
	own := podWithVolume("a", "set/1", lattice.Label{Secrecy: 100})
	own.GetPod().Claims = map[string]string{"data": "pv-1"}
	for _, tt := range []struct {
		name   string
		pod    *pb.Resource
		change func(n *node, p *testPod)
		want   string // the end of the reason; empty = no event
	}{
		{name: "new pod", pod: own},
		{name: "container before the entry", pod: own, change: func(n *node, p *testPod) {
			n.runtime.addContainer(p, cri.ContainerState_CONTAINER_CREATED)
		}, want: startAgain},
		{name: "hook that the kernel can skip", pod: own, change: func(n *node, _ *testPod) { n.caps.SkipsHooks = true }, want: notCorrected},
		{name: "default of the namespace", pod: namespaceDefault("set/1"), want: notCorrected},
	} {
		t.Run(tt.name, func(t *testing.T) {
			n := newNode(t)
			n.set(claimSet("set/1", "data"), tt.pod)
			n.attach()
			p := n.pod("a", "10.0.0.2")
			n.volume(p, tmpfs)
			n.claim(p, tmpfs)
			if tt.change != nil {
				tt.change(n, p)
			}
			n.step(0)
			n.step(time.Minute)
			n.confirm(p)
			n.step(time.Minute)
			n.registered("after the confirmation", p, true)
			n.mustReport(tt.want, "claims/p/data")
		})
	}
}

// The end of the reason of an event for a pod that can write to a volume.
const (
	startAgain   = "start the pod again"
	notCorrected = "a new start does not correct this"
)

// mustReport examines the only violation, or that there is none if reason is empty.
func (n *node) mustReport(reason string, guards ...string) {
	n.t.Helper()
	events, _, _ := n.events.subscribe(10, false, isViolation)
	switch {
	case reason == "" && len(events) == 0:
	case reason == "" || len(events) != 1:
		n.t.Errorf("the violations are %v, want one = %t", events, reason != "")
	case events[0].Blocked || events[0].Pod != "a" || !slices.Equal(events[0].Rules, guards) || !strings.HasSuffix(events[0].Reason, reason):
		n.t.Errorf("the event is %v, want a violation of the guards %v that was not blocked, with the reason %q", events[0], guards, reason)
	}
}

// The kernel cannot refuse a label that the agent gives to a pod.
func TestLabelOverVolumeGuard(t *testing.T) {
	config := func(set string) *pb.Resource {
		r := podConfig("a", set, lattice.Label{Secrecy: 45})
		r.GetPod().Claims = map[string]string{"data": "pv-1"}
		return r
	}
	for name, change := range map[string]func(n *node){
		"new annotation of a Secret": func(n *node) {
			r := config("set/1")
			r.GetPod().Volumes = map[string]*pb.Label{"token": {Secrecy: 100}}
			n.set(r)
		},
		"ephemeral container": func(n *node) {
			r := config("set/1")
			r.GetPod().Initial = &pb.Label{Secrecy: 100}
			n.set(r)
		},
		"lower bounds": func(n *node) { n.set(claimSet("set/2", "other", "data"), config("set/2")) },
	} {
		for _, open := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s, open file = %t", name, open), func(t *testing.T) {
				n := newNode(t)
				n.set(claimSet("set/1", "data"), config("set/1"))
				n.attach()
				p := makePod(t, n.opts, "a")
				n.volume(p, tmpfs)
				file := filepath.Join(n.claim(p, tmpfs), "file")
				n.runtime.sandboxes[p.sandbox] = p.status("a", "10.0.0.2")
				step := func() {
					n.step(0)
					n.confirm(p)
					n.step(0)
				}
				step()
				n.registered("after the confirmation", p, true)
				closeFile, err := p.write(t, file)
				if err != nil {
					t.Fatal(err)
				}
				want := startAgain
				if !open {
					want = ""
					closeFile()
				}
				change(n)
				step()
				n.mustReport(want, "claims/p/data")
				if open {
					closeFile()
				}
				if _, err := p.write(t, file); err == nil {
					t.Error("the pod can open the file for write after the change")
				}
			})
		}
	}
}

// A pod without a label must be able to write also while the agent changes its policy.
func TestWriteDuringChangeOfPolicy(t *testing.T) {
	n := newNode(t)
	r := podConfig("a", "set/1", lattice.Bottom)
	r.GetPod().Claims = map[string]string{"data": "pv-1"}
	n.set(claimSet("set/1", "data"), r)
	n.attach()
	p := makePod(t, n.opts, "a")
	n.volume(p, tmpfs)
	file := filepath.Join(n.claim(p, tmpfs), "file")
	n.runtime.sandboxes[p.sandbox] = p.status("a", "10.0.0.2")
	n.step(0)
	n.confirm(p)
	n.step(0)
	n.registered("after the confirmation", p, true)
	c := p.command(t, "sh", "-c", `while ! [ -e "$0.end" ]; do : >>"$0" || exit 1; done`, file)
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	for range 10 {
		n.set(podConfig("a", "", lattice.Bottom))
		n.step(0)
		n.set(r)
		n.step(0)
		n.confirm(p)
		n.step(0)
	}
	if err := errors.Join(os.WriteFile(file+".end", nil, 0o600), c.Wait()); err != nil {
		t.Errorf("a process that opens a file again and again: %v", err)
	}
}

// The label of a pod that ends can increase, but no process of the pod gets data with it.
func TestVolumeGuardAtEndOfPod(t *testing.T) {
	for name, end := range map[string]func(n *node, p *testPod){
		"the controller removed the pod": func(n *node, p *testPod) {
			delete(n.config, "pod/"+p.uid)
			n.set(claimSet("set/2", "data"), namespaceDefault("set/2"))
		},
		"the sandbox stopped": func(n *node, p *testPod) {
			delete(n.runtime.sandboxes, p.sandbox)
			r := podConfig("a", "set/1", secret)
			r.GetPod().Claims = map[string]string{"data": ""}
			n.set(r)
		},
	} {
		t.Run(name, func(t *testing.T) {
			n := newNode(t)
			r := podConfig("a", "set/1", lattice.Bottom)
			r.GetPod().Claims = map[string]string{"data": ""}
			n.set(claimSet("set/1", "data"), r)
			n.attach()
			p := n.pod("a", "10.0.0.2")
			n.claim(p, tmpfs)
			n.step(0)
			n.confirm(p)
			n.step(0)
			slot := n.registered("after the confirmation", p, true).Slot
			end(n, p)
			n.step(time.Minute)
			n.confirm(p)
			n.step(time.Minute)
			n.step(time.Minute)
			if got := n.datapath.Label(slot); got != secret {
				t.Errorf("the label is %v, want %v", got, secret)
			}
			n.mustReport("")
		})
	}
}

func TestVolumeGuardNames(t *testing.T) {
	n := newNode(t)
	n.set(claimSet("set/1"))
	n.attach()
	p := n.governed("a", "set/1", "10.0.0.2")
	n.claim(p, tmpfs)
	r := podConfig("a", "set/2", secret)
	r.GetPod().Claims = map[string]string{"data-1": "", "logs": ""}
	n.set(claimSet("set/2", "data-*", "logs", "other"), r)
	n.step(0)
	if got := n.pods()[p.uid].bounds; len(got) != 0 {
		t.Errorf("the bounds are %v while the kernel has the rules of the old set, want none", got)
	}
	n.confirm(p)
	n.step(0)
	n.step(0)

	want := []string{"claims/p/data-*", "claims/p/logs"}
	n.mustReport(notCorrected, want...)
	// The limit of the kernel has the rule of only one volume.
	for claim, b := range n.pods()[p.uid].bounds {
		e := n.kernelEvent(datapath.Event{Kind: datapath.EventViolation, CgroupID: p.id, Rule: b.Rule, Label: secret, Blocked: true})
		if !slices.Equal(e.Rules, want) {
			t.Errorf("the event for the claim %q has the guards %v, want %v", claim, e.Rules, want)
		}
	}
	for range 100 { // the order of two keys in a map changes in only one of 8 iterations
		pod := n.pods()[p.uid]
		if err := n.syncGuards(pod, r.GetPod(), true); err != nil {
			t.Fatal(err)
		}
		if pod.hidden.Rule != 3 {
			t.Fatalf("the bounds of all claims have the rule %d, want that of the last claim", pod.hidden.Rule)
		}
	}
}
