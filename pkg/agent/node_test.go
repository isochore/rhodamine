package agent

import (
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"google.golang.org/protobuf/testing/protocmp"

	pb "github.com/isochore/rhodamine/api/proto/v1alpha1"
)

func TestScanPods(t *testing.T) {
	const uuid = "163fcdb6-3ec5-45f1-b177-8f46aa0700f2"
	const static = "6ac0dd91aaa6e169d475f315e1112f8a"
	escaped := strings.ReplaceAll(uuid, "-", "_")
	tests := []struct {
		name, kubepods string
		pods           map[string]string // UID to directory
	}{
		{"systemd", "kubepods.slice", map[string]string{
			uuid:   "kubepods-burstable.slice/kubepods-burstable-pod" + escaped + ".slice",
			static: "kubepods-pod" + static + ".slice",
		}},
		{"cgroupfs", "kubepods", map[string]string{uuid: "besteffort/pod" + uuid, static: "pod" + static}},
		{"kind_systemd", "kubelet.slice/kubelet-kubepods.slice", map[string]string{
			uuid: "kubelet-kubepods-besteffort.slice/kubelet-kubepods-besteffort-pod" + escaped + ".slice",
		}},
		{"kind_cgroupfs", "kubelet/kubepods", map[string]string{uuid: "burstable/pod" + uuid}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root := t.TempDir()
			for _, dir := range tt.pods {
				if err := os.MkdirAll(filepath.Join(root, tt.kubepods, dir, "cri-containerd-0.scope"), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.MkdirAll(filepath.Join(root, "system.slice", "cron.service"), 0o755); err != nil {
				t.Fatal(err)
			}
			kubepods, err := findKubepods(root)
			if err != nil || kubepods != filepath.Join(root, tt.kubepods) {
				t.Fatalf("findKubepods() = %q, %v, want %q", kubepods, err, tt.kubepods)
			}
			got, _, err := scanPods(kubepods)
			if err != nil {
				t.Fatal(err)
			}
			if len(got) != len(tt.pods) {
				t.Errorf("scanPods() = %v, want %v", got, tt.pods)
			}
			for uid, dir := range tt.pods {
				if want := filepath.Join(kubepods, dir); got[uid].path != want || got[uid].id == 0 {
					t.Errorf("scanPods()[%q] = %+v, want path %q", uid, got[uid], want)
				}
			}
		})
	}
}

func TestNetnsPath(t *testing.T) {
	info := func(path string) string {
		return `{"runtimeSpec":{"linux":{"namespaces":[{"type":"pid"},{"type":"network","path":"` + path + `"}]}}}`
	}
	tests := []struct{ name, info, want string }{
		{"var_run", info("/var/run/netns/cni-1"), "/run/netns/cni-1"},
		{"run", info("/run/netns/cni-1"), "/run/netns/cni-1"},
		{"outside", info("/proc/1/ns/net"), ""},
		{"traversal", info("/run/netns/../../etc/passwd"), ""},
		{"directory", info("/run/netns/"), ""},
		{"no_network", `{"runtimeSpec":{}}`, ""},
		{"not_json", "x", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := netnsPath(tt.info)
			if got != tt.want || (err == nil) != (tt.want != "") {
				t.Errorf("netnsPath(%q) = %q, %v, want %q", tt.info, got, err, tt.want)
			}
		})
	}
}

func TestAttest(t *testing.T) {
	good, other := "sha256:"+strings.Repeat("a", 64), "sha256:"+strings.Repeat("b", 64)
	binding := func(change func(*pb.DeclassifierBinding)) *pb.DeclassifierBinding {
		b := &pb.DeclassifierBinding{Namespace: "claims", ServiceAccount: "verifier", ImageDigests: []string{good}}
		change(b)
		return b
	}
	same := func(*pb.DeclassifierBinding) {}
	pod := &pb.Pod{Namespace: "claims", ServiceAccount: "verifier"}
	history := func(images ...[]string) *pb.ContainerHistory {
		h := &pb.ContainerHistory{Seen: 9, Made: 9}
		for _, digests := range images {
			h.Images = append(h.Images, &pb.ContainerHistory_Image{Digests: digests})
		}
		return h
	}
	tests := []struct {
		name    string
		binding *pb.DeclassifierBinding
		pod     *pb.Pod
		history *pb.ContainerHistory
		ok      bool
	}{
		{"match", binding(same), pod, history([]string{other, good}), true},
		{"spiffe_match", binding(func(b *pb.DeclassifierBinding) { b.SpiffeId = "spiffe://td/ns/claims/sa/verifier" }), pod, history([]string{good}), true},
		{"spiffe_differs", binding(func(b *pb.DeclassifierBinding) { b.SpiffeId = "spiffe://td/ns/x/sa/verifier" }), pod, history([]string{good}), false},
		{"no_binding", nil, pod, history([]string{good}), false},
		{"other_namespace", binding(func(b *pb.DeclassifierBinding) { b.Namespace = "x" }), pod, history([]string{good}), false},
		{"other_service_account", binding(same), &pb.Pod{Namespace: "claims", ServiceAccount: "default"}, history([]string{good}), false},
		{"image_overridden", binding(same), &pb.Pod{Namespace: "claims", ServiceAccount: "verifier", ImageOverridden: true}, history([]string{good}), false},
		{"second_image_differs", binding(same), pod, history([]string{good}, []string{other}), false},
		{"image_without_digest", binding(same), pod, history(nil), false},
		{"container_not_seen", binding(same), pod, &pb.ContainerHistory{Made: 2, Seen: 1, Images: history([]string{good}).Images}, false},
		{"no_history", binding(same), pod, nil, false},
		{"no_container", binding(same), pod, &pb.ContainerHistory{}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := attest(tt.binding, tt.pod, "td", tt.history)
			if (err == nil) != tt.ok {
				t.Fatalf("attest() = %v, %v, want success %t", got, err, tt.ok)
			}
			if tt.ok && !cmp.Equal(got, []string{good}) {
				t.Errorf("attest() = %v, want %v", got, good)
			}
		})
	}
}

func TestDigests(t *testing.T) {
	d := "sha256:" + strings.Repeat("0", 64)
	got := digests([]string{"ghcr.io/x/y@" + d, d, "ghcr.io/x/y:v1", "x@sha256:12", ""})
	if want := []string{d}; !cmp.Equal(got, want) {
		t.Errorf("digests() = %v, want %v", got, want)
	}
}

func TestResolve(t *testing.T) {
	c := newConfig(map[string]*pb.Resource{
		"pod/a": {Name: "pod/a", Kind: &pb.Resource_Pod{Pod: &pb.Pod{Uid: "a", Namespace: "claims", Name: "agent", PolicySet: "policy/1"}}},
		"ns/claims": {Name: "ns/claims", Kind: &pb.Resource_NamespaceDefault{NamespaceDefault: &pb.NamespaceDefault{
			Namespace: "claims", PolicySet: "policy/all", Initial: &pb.Label{Secrecy: 192},
		}}},
		"ns/kube-system": {Name: "ns/kube-system", Kind: &pb.Resource_NamespaceDefault{NamespaceDefault: &pb.NamespaceDefault{
			Namespace: "kube-system", PolicySet: "policy/all",
		}}},
		"ns/broken": {Name: "ns/broken", Kind: &pb.Resource_NamespaceDefault{NamespaceDefault: &pb.NamespaceDefault{Namespace: "broken"}}},
	})
	bootstrap := []string{"rhodamine-system", "kube-system"}
	tests := []struct {
		name     string
		config   *config
		sandbox  sandbox
		expected bool
		want     *pb.Pod // nil = wait
	}{
		{"own_configuration", c, sandbox{uid: "a", namespace: "claims", name: "agent"}, true, c.pods["a"]},
		{"static_pod_with_other_uid", c, sandbox{uid: "s", namespace: "claims", name: "agent", static: true}, true, c.pods["a"]},
		{"same_name_but_new_pod", c, sandbox{uid: "b", namespace: "claims", name: "agent"}, true, nil},
		{"new_pod_waits", c, sandbox{uid: "b", namespace: "claims", name: "b"}, true, nil},
		{
			"new_pod_after_delay", c,
			sandbox{uid: "b", namespace: "claims", name: "b"},
			false,
			&pb.Pod{Uid: "b", Namespace: "claims", Name: "b", PolicySet: "policy/all", Initial: &pb.Label{Secrecy: 192}, Claims: map[string]string{"*": ""}},
		},
		{"namespace_can_have_a_new_policy", c, sandbox{uid: "b", namespace: "web", name: "b"}, true, nil},
		{"static_pod_can_have_a_new_policy", c, sandbox{uid: "b", namespace: "web", name: "b", static: true}, true, nil},
		{"namespace_without_policy", c, sandbox{uid: "b", namespace: "web", name: "b"}, false, &pb.Pod{Uid: "b", Namespace: "web", Name: "b"}},
		{"bootstrap_namespace_without_policy", c, sandbox{uid: "b", namespace: "rhodamine-system", name: "b"}, true, &pb.Pod{Uid: "b", Namespace: "rhodamine-system", Name: "b"}},
		{"bootstrap_namespace_with_policy", c, sandbox{uid: "b", namespace: "kube-system", name: "b"}, true, nil},
		{"invalid_policies", c, sandbox{uid: "b", namespace: "broken", name: "b"}, false, nil},
		{"no_configuration", nil, sandbox{uid: "b", namespace: "web", name: "b"}, false, nil},
		{"bootstrap", nil, sandbox{uid: "b", namespace: "rhodamine-system", name: "b"}, false, &pb.Pod{Uid: "b", Namespace: "rhodamine-system", Name: "b"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := tt.config.resolve(&tt.sandbox, bootstrap, tt.expected)
			if diff := cmp.Diff(tt.want, got, protocmp.Transform()); diff != "" {
				t.Errorf("resolve() differs (-want +got):\n%s", diff)
			}
		})
	}
}

func TestMovedBits(t *testing.T) {
	old := map[string]uint32{"PII": 0, "Card": 1, "Same": 3}
	tests := []struct {
		name    string
		current map[string]uint32
		want    map[uint32]uint32
	}{
		{"no change", old, nil},
		{"new compartment", map[string]uint32{"PII": 0, "Card": 1, "Same": 3, "New": 2}, nil},
		{"moved", map[string]uint32{"PII": 1, "Card": 0, "Same": 3}, map[uint32]uint32{0: 1, 1: 0}},
		{"removed", map[string]uint32{"PII": 0, "Same": 3, "New": 1}, map[uint32]uint32{}},
	}
	for _, tt := range tests {
		if got := movedBits(old, tt.current); !maps.Equal(got, tt.want) || (got == nil) != (tt.want == nil) {
			t.Errorf("%s: movedBits() = %v, want %v", tt.name, got, tt.want)
		}
	}
}

func TestSaveConfig(t *testing.T) {
	dir := t.TempDir()
	if got, err := loadConfig(dir); got != nil || err != nil {
		t.Fatalf("loadConfig() = %v, %v, want nothing", got, err)
	}
	peer := func(ip string) *pb.Resource {
		return &pb.Resource{Name: "peer/" + ip, Kind: &pb.Resource_Peer{Peer: &pb.Peer{Ip: ip}}}
	}
	kept := peer("10.0.0.1")
	encoded, err := saveConfig(dir, []*pb.Resource{kept, peer("10.0.0.2")}, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := []*pb.Resource{peer("10.0.0.3"), kept}
	if encoded, err = saveConfig(dir, want, encoded); err != nil || len(encoded) != len(want) {
		t.Fatalf("saveConfig() = %d encodings, %v, want %d", len(encoded), err, len(want))
	}
	info, err := os.Stat(filepath.Join(dir, configFile))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("the saved configuration has mode %v, %v, want 0600", info.Mode(), err)
	}
	got, err := loadConfig(dir)
	if diff := cmp.Diff(want, got, protocmp.Transform()); err != nil || diff != "" {
		t.Errorf("loadConfig() = %v, differs (-want +got):\n%s", err, diff)
	}
}
