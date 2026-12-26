package controller

import (
	"net/netip"
	"slices"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	pb "github.com/isochore/rhodamine/api/proto/v1alpha1"
	"github.com/isochore/rhodamine/pkg/lattice"
)

// objectLabels has the labels of the annotated Secrets and PersistentVolumeClaims.
type objectLabels map[types.NamespacedName]lattice.Label

// claim is the part of a PersistentVolumeClaim that a pod needs.
type claim struct {
	volume string // name of the PersistentVolume; empty = not bound
	label  lattice.Label
}

// claimOf returns the name of the PersistentVolumeClaim of a volume, or an empty string.
func claimOf(p *corev1.Pod, v *corev1.Volume) string {
	switch {
	case v.PersistentVolumeClaim != nil:
		return v.PersistentVolumeClaim.ClaimName
	case v.Ephemeral != nil:
		return p.Name + "-" + v.Name
	}
	return ""
}

// directories has the names in the kubelet of the volumes that are not a claim.
func directories(p *corev1.Pod) map[string]bool {
	taken := make(map[string]bool, len(p.Spec.Volumes))
	for i := range p.Spec.Volumes {
		v := &p.Spec.Volumes[i]
		taken[v.Name] = claimOf(p, v) == ""
	}
	return taken
}

// writableClaims returns the volumes of the claims that p can write to, by the name of the
// claim. The agent cannot find a volume without a name.
func writableClaims(p *corev1.Pod, claims map[types.NamespacedName]claim) map[string]string {
	out, taken := map[string]string{}, directories(p)
	for i := range p.Spec.Volumes {
		v := &p.Spec.Volumes[i]
		name := claimOf(p, v)
		if name == "" || v.PersistentVolumeClaim != nil && v.PersistentVolumeClaim.ReadOnly {
			continue
		}
		volume := claims[types.NamespacedName{Namespace: p.Namespace, Name: name}].volume
		if taken[volume] {
			volume = ""
		}
		out[name] = volume
	}
	return out
}

// podLabels returns the label that a pod has at its start, and the labels of its
// volumes. The key of a volume is the name of its directory in the kubelet.
func podLabels(p *corev1.Pod, secrets objectLabels, claims map[types.NamespacedName]claim) (initial lattice.Label, volumes map[string]*pb.Label) {
	initial = lattice.Bottom
	named := map[string]lattice.Label{}
	addVolume := func(key string, l lattice.Label) {
		if old, ok := named[key]; ok {
			l = l.Join(old)
		}
		named[key] = l
	}
	secret := func(name string) (lattice.Label, bool) {
		l, ok := secrets[types.NamespacedName{Namespace: p.Namespace, Name: name}]
		return l, ok
	}

	taken := directories(p)

	environment := func(env []corev1.EnvVar, from []corev1.EnvFromSource) {
		for _, e := range env {
			if e.ValueFrom != nil && e.ValueFrom.SecretKeyRef != nil {
				if l, ok := secret(e.ValueFrom.SecretKeyRef.Name); ok {
					initial = initial.Join(l)
				}
			}
		}
		for _, f := range from {
			if f.SecretRef != nil {
				if l, ok := secret(f.SecretRef.Name); ok {
					initial = initial.Join(l)
				}
			}
		}
	}
	for _, c := range slices.Concat(p.Spec.InitContainers, p.Spec.Containers) {
		environment(c.Env, c.EnvFrom)
	}
	for _, c := range p.Spec.EphemeralContainers {
		environment(c.Env, c.EnvFrom)
	}

	for _, v := range p.Spec.Volumes {
		switch {
		case v.Secret != nil:
			if l, ok := secret(v.Secret.SecretName); ok {
				addVolume(v.Name, l)
			}
		case v.Projected != nil:
			for _, s := range v.Projected.Sources {
				if s.Secret != nil {
					if l, ok := secret(s.Secret.Name); ok {
						addVolume(v.Name, l)
					}
				}
			}
		case v.PersistentVolumeClaim != nil, v.Ephemeral != nil:
			c, ok := claims[types.NamespacedName{Namespace: p.Namespace, Name: claimOf(p, &v)}]
			switch {
			case !ok || c.label == lattice.Bottom:
			// The agent would use the directory of the other volume if the claim has none, for
			// example because it is a block device.
			case c.volume == "" || taken[c.volume]:
				initial = initial.Join(c.label)
			default:
				addVolume(c.volume, c.label)
			}
		}
	}
	volumes = make(map[string]*pb.Label, len(named))
	for key, l := range named {
		volumes[key] = l.Proto()
	}
	return initial, volumes
}

// accountPath is where the API server mounts the ServiceAccount token of each pod.
const accountPath = "/var/run/secrets/kubernetes.io/serviceaccount"

// imageOverridden reports whether the specification of a pod changes the program of an
// image or its input. The digest of the image then does not tell what the pod does.
func imageOverridden(p *corev1.Pod) bool {
	empty := map[string]bool{}
	for _, v := range p.Spec.Volumes {
		empty[v.Name] = v.EmptyDir != nil
	}
	mount := func(m corev1.VolumeMount) bool {
		return m.MountPath != accountPath && !empty[m.Name] || m.SubPath != "" || m.SubPathExpr != ""
	}
	probe := func(p *corev1.Probe) bool { return p != nil && p.Exec != nil }
	hook := func(h *corev1.LifecycleHandler) bool { return h != nil && h.Exec != nil }
	return len(p.Spec.EphemeralContainers) > 0 ||
		slices.ContainsFunc(slices.Concat(p.Spec.InitContainers, p.Spec.Containers), func(c corev1.Container) bool {
			return len(c.Command) > 0 || len(c.Args) > 0 || c.WorkingDir != "" || len(c.Env) > 0 || len(c.EnvFrom) > 0 ||
				probe(c.LivenessProbe) || probe(c.ReadinessProbe) || probe(c.StartupProbe) ||
				c.Lifecycle != nil && (hook(c.Lifecycle.PostStart) || hook(c.Lifecycle.PreStop)) ||
				len(c.VolumeDevices) > 0 || slices.ContainsFunc(c.VolumeMounts, mount)
		})
}

// baselineCapabilities has the capabilities that a container can add at the Pod
// Security level baseline.
var baselineCapabilities = []corev1.Capability{
	"AUDIT_WRITE", "CHOWN", "DAC_OVERRIDE", "FOWNER", "FSETID", "KILL", "MKNOD",
	"NET_BIND_SERVICE", "SETFCAP", "SETGID", "SETPCAP", "SETUID", "SYS_CHROOT",
}

// sandbox returns the runtime class of a pod if its containers can have their own
// kernel or network stack. Their packets have no socket on the node, so the guards apply
// only at a border. The names of the other classes are in nodeKernelClasses.
func sandbox(p *corev1.Pod, nodeKernelClasses []string) string {
	if class := value(p.Spec.RuntimeClassName, ""); !slices.Contains(nodeKernelClasses, class) {
		return class
	}
	return ""
}

// privileged reports whether a pod has a property that can let it avoid the guards.
// A pod in the host network namespace has different rules, so hostNetwork is not such
// a privilege. Behind a border, the capabilities have an effect only in the sandbox.
func privileged(p *corev1.Pod, border bool) bool {
	has := func(s *corev1.SecurityContext) bool {
		return s != nil && (value(s.Privileged, false) || !border && s.Capabilities != nil && slices.ContainsFunc(s.Capabilities.Add, func(c corev1.Capability) bool {
			return !slices.Contains(baselineCapabilities, c)
		}))
	}
	return p.Spec.HostPID || p.Spec.HostIPC ||
		slices.ContainsFunc(p.Spec.Volumes, func(v corev1.Volume) bool { return v.HostPath != nil }) ||
		slices.ContainsFunc(slices.Concat(p.Spec.InitContainers, p.Spec.Containers), func(c corev1.Container) bool { return has(c.SecurityContext) }) ||
		slices.ContainsFunc(p.Spec.EphemeralContainers, func(c corev1.EphemeralContainer) bool { return has(c.SecurityContext) })
}

// terminated reports whether the containers of a pod stopped, so that its address
// can belong to a different pod.
func terminated(p *corev1.Pod) bool {
	return p.Status.Phase == corev1.PodSucceeded || p.Status.Phase == corev1.PodFailed
}

// oldestStart returns the start of the oldest container that runs now, in seconds.
// It is 0 if no container runs.
func oldestStart(p *corev1.Pod) int64 {
	var oldest int64
	for _, containers := range [][]corev1.ContainerStatus{p.Status.InitContainerStatuses, p.Status.ContainerStatuses, p.Status.EphemeralContainerStatuses} {
		for i := range containers {
			if r := containers[i].State.Running; r != nil && (oldest == 0 || r.StartedAt.Unix() < oldest) {
				oldest = r.StartedAt.Unix()
			}
		}
	}
	return oldest
}

func hasStarted(p *corev1.Pod) bool {
	return oldestStart(p) != 0 || p.Status.Phase == corev1.PodRunning
}

// unenforced returns the reason why the kernel did not see all traffic of a pod that
// runs. since is the start of the enforcement on its node, or nil.
func unenforced(p *corev1.Pod, since *metav1.Time) string {
	start := oldestStart(p)
	switch {
	case since == nil && hasStarted(p):
		return "is on a node without an agent"
	// The start of a container has no fraction of a second.
	case since != nil && start != 0 && start < since.Unix():
		return "started before the agent"
	}
	return ""
}

func podAddrs(p *corev1.Pod) []netip.Addr {
	addrs := make([]netip.Addr, 0, len(p.Status.PodIPs))
	for _, ip := range p.Status.PodIPs {
		if addr, err := netip.ParseAddr(ip.IP); err == nil {
			addrs = append(addrs, addr.Unmap())
		}
	}
	return addrs
}
