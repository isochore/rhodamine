package controller

import (
	"fmt"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/isochore/rhodamine/api/v1alpha1"
	"github.com/isochore/rhodamine/pkg/lattice"
	"github.com/isochore/rhodamine/pkg/policy"
)

func TestAnnotatedLabel(t *testing.T) {
	dictionary := &v1alpha1.CompartmentDictionary{Spec: v1alpha1.CompartmentDictionarySpec{
		Compartments: []v1alpha1.Compartment{{Name: "PII", BitIndex: 0}, {Name: "Card", BitIndex: 5}},
	}}
	const s, i, c = v1alpha1.AnnotationSecrecy, v1alpha1.AnnotationIntegrity, v1alpha1.AnnotationCompartments
	lineage := lattice.Lineage("secret/ns/a")
	tests := []struct {
		name        string
		annotations map[string]string
		want        lattice.Label
		found       bool
		wantErr     bool
	}{
		{"none", map[string]string{"other": "1"}, lattice.Bottom, false, false},
		{"all", map[string]string{s: "192", i: " 128 ", c: "PII, Card,"}, lattice.Label{Secrecy: 192, Integrity: 128, Compartments: 1 | 1<<5, Lineage: lineage}, true, false},
		{"secrecy_only", map[string]string{s: "64"}, lattice.Label{Secrecy: 64, Integrity: 255, Lineage: lineage}, true, false},
		{"secrecy_not_valid", map[string]string{s: "256"}, lattice.Label{Secrecy: 255, Integrity: 255, Lineage: lineage}, true, true},
		{"integrity_not_valid", map[string]string{i: "high"}, lattice.Label{Integrity: 0, Lineage: lineage}, true, true},
		{"compartment_not_known", map[string]string{c: "PII,Typo"}, lattice.Label{Integrity: 255, Compartments: ^uint64(0), Lineage: lineage}, true, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, found, err := policy.AnnotatedLabel(&metav1.ObjectMeta{Annotations: tt.annotations}, dictionary, "secret/ns/a")
			if got != tt.want || found != tt.found || (err != nil) != tt.wantErr {
				t.Errorf("AnnotatedLabel(%v) = %+v, %v, %v, want %+v, %v, error %v", tt.annotations, got, found, err, tt.want, tt.found, tt.wantErr)
			}
		})
	}
}

func TestPodLabels(t *testing.T) {
	label := func(bit int) lattice.Label { return lattice.Label{Integrity: 255, Compartments: 1 << bit} }
	name := func(n string) types.NamespacedName { return types.NamespacedName{Namespace: "ns", Name: n} }
	secrets := objectLabels{name("s0"): label(0), name("s1"): label(1), name("s2"): label(2), name("s3"): label(3), {Namespace: "other", Name: "s4"}: label(4)}
	bound, unbound, scratch := label(5), label(6), label(7)
	claims := map[types.NamespacedName]claim{name("bound"): {"pv-1", bound}, name("unbound"): {"", unbound}, name("pod-scratch"): {"pv-2", scratch}}

	envFrom := func(secret string) []corev1.EnvFromSource {
		return []corev1.EnvFromSource{{SecretRef: &corev1.SecretEnvSource{LocalObjectReference: corev1.LocalObjectReference{Name: secret}}}}
	}
	env := func(secret string) []corev1.EnvVar {
		return []corev1.EnvVar{{Name: "A", Value: "1"}, {Name: "B", ValueFrom: &corev1.EnvVarSource{SecretKeyRef: &corev1.SecretKeySelector{LocalObjectReference: corev1.LocalObjectReference{Name: secret}}}}}
	}
	secretVolume := func(volume, secret string) corev1.Volume {
		return corev1.Volume{Name: volume, VolumeSource: corev1.VolumeSource{Secret: &corev1.SecretVolumeSource{SecretName: secret}}}
	}
	claimVolume := func(volume, claim string) corev1.Volume {
		return corev1.Volume{Name: volume, VolumeSource: corev1.VolumeSource{PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: claim}}}
	}
	projection := func(secret string) corev1.VolumeProjection {
		return corev1.VolumeProjection{Secret: &corev1.SecretProjection{LocalObjectReference: corev1.LocalObjectReference{Name: secret}}}
	}
	tests := []struct {
		name    string
		spec    corev1.PodSpec
		initial uint64
		volumes map[string]uint64
	}{
		{"none", corev1.PodSpec{Containers: []corev1.Container{{Env: env("absent"), EnvFrom: envFrom("s4")}}}, 0, nil},
		{"environment", corev1.PodSpec{
			InitContainers:      []corev1.Container{{EnvFrom: envFrom("s0")}},
			Containers:          []corev1.Container{{Env: env("s1")}},
			EphemeralContainers: []corev1.EphemeralContainer{{EphemeralContainerCommon: corev1.EphemeralContainerCommon{Env: env("s2")}}},
		}, 0b111, nil},
		{"secret_volumes", corev1.PodSpec{Volumes: []corev1.Volume{
			secretVolume("a", "s0"), secretVolume("b", "absent"),
			{Name: "c", VolumeSource: corev1.VolumeSource{Projected: &corev1.ProjectedVolumeSource{Sources: []corev1.VolumeProjection{projection("s1"), {}, projection("s2")}}}},
		}}, 0, map[string]uint64{"a": 1, "c": 0b110}},
		{"claims", corev1.PodSpec{Volumes: []corev1.Volume{
			claimVolume("a", "bound"), claimVolume("b", "unbound"), claimVolume("c", "absent"),
			{Name: "scratch", VolumeSource: corev1.VolumeSource{Ephemeral: &corev1.EphemeralVolumeSource{}}},
		}}, 1 << 6, map[string]uint64{"pv-1": 1 << 5, "pv-2": 1 << 7}},
		// The agent finds a volume only by its directory name.
		{"name_collision", corev1.PodSpec{Volumes: []corev1.Volume{claimVolume("a", "bound"), secretVolume("pv-1", "s0")}}, 1 << 5, map[string]uint64{"pv-1": 1}},
		{"name_collision_without_label", corev1.PodSpec{Volumes: []corev1.Volume{
			{Name: "pv-2", VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{Medium: corev1.StorageMediumMemory}}},
			{Name: "scratch", VolumeSource: corev1.VolumeSource{Ephemeral: &corev1.EphemeralVolumeSource{}}},
		}}, 1 << 7, nil},
		{"claim_with_the_name_of_its_volume", corev1.PodSpec{Volumes: []corev1.Volume{claimVolume("pv-1", "bound")}}, 0, map[string]uint64{"pv-1": 1 << 5}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			initial, volumes := podLabels(&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "pod"}, Spec: tt.spec}, secrets, claims)
			if initial.Compartments != tt.initial {
				t.Errorf("initial = %b, want %b", initial.Compartments, tt.initial)
			}
			got := map[string]uint64{}
			for key, l := range volumes {
				got[key] = l.Compartments
			}
			want := tt.volumes
			if want == nil {
				want = map[string]uint64{}
			}
			if diff := cmp.Diff(want, got); diff != "" {
				t.Errorf("volumes (-want +got):\n%s", diff)
			}
		})
	}
}

func TestWritableClaims(t *testing.T) {
	claimVolume := func(volume, claim string, readOnly bool) corev1.Volume {
		return corev1.Volume{Name: volume, VolumeSource: corev1.VolumeSource{PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: claim, ReadOnly: readOnly}}}
	}
	name := func(n string) types.NamespacedName { return types.NamespacedName{Namespace: "ns", Name: n} }
	claims := map[types.NamespacedName]claim{name("bound"): {volume: "pv-1"}, name("unbound"): {}, name("pod-scratch"): {volume: "pv-2"}, name("taken"): {volume: "token"}, name("read"): {volume: "pv-3"}}
	got := writableClaims(&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "pod"}, Spec: corev1.PodSpec{Volumes: []corev1.Volume{
		claimVolume("a", "bound", false), claimVolume("b", "unbound", false), claimVolume("c", "absent", false), claimVolume("d", "taken", false), claimVolume("e", "read", true),
		{Name: "scratch", VolumeSource: corev1.VolumeSource{Ephemeral: &corev1.EphemeralVolumeSource{}}},
		{Name: "token", VolumeSource: corev1.VolumeSource{Secret: &corev1.SecretVolumeSource{SecretName: "token"}}},
	}}}, claims)
	want := map[string]string{"bound": "pv-1", "unbound": "", "absent": "", "taken": "", "pod-scratch": "pv-2"}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("writable claims (-want +got):\n%s", diff)
	}
}

func TestPodLabelsWithManyVolumes(t *testing.T) {
	p := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "ns"}}
	for i := range 12000 {
		p.Spec.Volumes = append(p.Spec.Volumes, corev1.Volume{Name: fmt.Sprint("e", i)}, corev1.Volume{Name: fmt.Sprint("c", i), VolumeSource: corev1.VolumeSource{
			PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: "a"},
		}})
	}
	start := time.Now()
	podLabels(p, nil, map[types.NamespacedName]claim{{Namespace: "ns", Name: "a"}: {"pv-1", lattice.Bottom}})
	if got := time.Since(start); got > time.Second {
		t.Errorf("podLabels needs %v, want 1 s at most", got)
	}
}

func TestPrivileged(t *testing.T) {
	add := func(names ...corev1.Capability) *corev1.SecurityContext {
		return &corev1.SecurityContext{Capabilities: &corev1.Capabilities{Add: names}}
	}
	container := func(s *corev1.SecurityContext) corev1.PodSpec {
		return corev1.PodSpec{Containers: []corev1.Container{{}, {SecurityContext: s}}}
	}
	yes, no := true, false
	runtimeClass := func(name string) corev1.PodSpec { return corev1.PodSpec{RuntimeClassName: &name} }
	tests := []struct {
		name string
		spec corev1.PodSpec
		want bool
	}{
		{"normal", container(&corev1.SecurityContext{Privileged: &no}), false},
		{"baseline_capabilities", container(add(baselineCapabilities...)), false},
		{"dropped", container(&corev1.SecurityContext{Capabilities: &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}}}), false},
		{"host_network", corev1.PodSpec{HostNetwork: true}, false},
		{"host_pid", corev1.PodSpec{HostPID: true}, true},
		{"privileged", container(&corev1.SecurityContext{Privileged: &yes}), true},
		{"net_admin", container(add("CHOWN", "NET_ADMIN")), true},
		{"sys_module", container(add("SYS_MODULE")), true},
		{"all", container(add("ALL")), true},
		{"not_a_known_name", container(add("cap_net_admin")), true},
		{"host_ipc", corev1.PodSpec{HostIPC: true}, true},
		{"host_path", corev1.PodSpec{Volumes: []corev1.Volume{{}, {VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/"}}}}}, true},
		{"init_container", corev1.PodSpec{InitContainers: []corev1.Container{{SecurityContext: add("BPF")}}}, true},
		{"ephemeral_container", corev1.PodSpec{EphemeralContainers: []corev1.EphemeralContainer{{EphemeralContainerCommon: corev1.EphemeralContainerCommon{SecurityContext: add("BPF")}}}}, true},
		{"node_kernel_runtime", runtimeClass("nvidia"), false},
		{"sandbox_runtime", runtimeClass("kata-qemu"), true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := privileged(&corev1.Pod{Spec: tt.spec}, []string{"runc", "nvidia"}); got != tt.want {
				t.Errorf("privileged = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestImageOverridden(t *testing.T) {
	exec := &corev1.ExecAction{Command: []string{"/bin/sh"}}
	probe := &corev1.Probe{ProbeHandler: corev1.ProbeHandler{Exec: exec}}
	http := &corev1.Probe{ProbeHandler: corev1.ProbeHandler{HTTPGet: &corev1.HTTPGetAction{Path: "/"}}}
	mount := func(volume string, m corev1.VolumeMount) corev1.Container {
		m.Name = volume
		return corev1.Container{VolumeMounts: []corev1.VolumeMount{m}}
	}
	tests := map[string]struct {
		container corev1.Container
		want      bool
	}{
		"normal":           {corev1.Container{Image: "i", LivenessProbe: http, Lifecycle: &corev1.Lifecycle{PreStop: &corev1.LifecycleHandler{Sleep: &corev1.SleepAction{Seconds: 1}}}}, false},
		"command":          {corev1.Container{Command: []string{"sh"}}, true},
		"args":             {corev1.Container{Args: []string{"--mode"}}, true},
		"working_dir":      {corev1.Container{WorkingDir: "/tmp"}, true},
		"env":              {corev1.Container{Env: []corev1.EnvVar{{Name: "LD_PRELOAD"}}}, true},
		"env_from":         {corev1.Container{EnvFrom: []corev1.EnvFromSource{{}}}, true},
		"liveness_probe":   {corev1.Container{LivenessProbe: probe}, true},
		"readiness_probe":  {corev1.Container{ReadinessProbe: probe}, true},
		"startup_probe":    {corev1.Container{StartupProbe: probe}, true},
		"post_start":       {corev1.Container{Lifecycle: &corev1.Lifecycle{PostStart: &corev1.LifecycleHandler{Exec: exec}}}, true},
		"pre_stop":         {corev1.Container{Lifecycle: &corev1.Lifecycle{PreStop: &corev1.LifecycleHandler{Exec: exec}}}, true},
		"device":           {corev1.Container{VolumeDevices: []corev1.VolumeDevice{{Name: "claim"}}}, true},
		"config_map":       {mount("config", corev1.VolumeMount{MountPath: "/etc/app"}), true},
		"token":            {mount("config", corev1.VolumeMount{MountPath: accountPath}), false},
		"token_file":       {mount("config", corev1.VolumeMount{MountPath: accountPath, SubPath: "token"}), true},
		"below_token":      {mount("config", corev1.VolumeMount{MountPath: accountPath + "/x"}), true},
		"empty_dir":        {mount("empty", corev1.VolumeMount{MountPath: "/tmp"}), false},
		"empty_dir_file":   {mount("empty", corev1.VolumeMount{MountPath: "/app/program", SubPath: "program"}), true},
		"empty_dir_expand": {mount("empty", corev1.VolumeMount{MountPath: "/app/program", SubPathExpr: "$(NAME)"}), true},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			spec := corev1.PodSpec{Volumes: []corev1.Volume{
				{Name: "empty", VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}},
				{Name: "config", VolumeSource: corev1.VolumeSource{ConfigMap: &corev1.ConfigMapVolumeSource{}}},
			}}
			spec.Containers = []corev1.Container{{}, tt.container}
			if got := imageOverridden(&corev1.Pod{Spec: spec}); got != tt.want {
				t.Errorf("imageOverridden with a container = %v, want %v", got, tt.want)
			}
			spec.Containers, spec.InitContainers = nil, []corev1.Container{tt.container}
			if got := imageOverridden(&corev1.Pod{Spec: spec}); got != tt.want {
				t.Errorf("imageOverridden with an init container = %v, want %v", got, tt.want)
			}
		})
	}
	if !imageOverridden(&corev1.Pod{Spec: corev1.PodSpec{EphemeralContainers: []corev1.EphemeralContainer{{}}}}) {
		t.Error("imageOverridden with an ephemeral container = false, want true")
	}
}
