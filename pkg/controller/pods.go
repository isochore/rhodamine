package controller

import (
	"fmt"
	"math"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	pb "github.com/isoyuki/laminar/api/proto/v1alpha1"
	"github.com/isoyuki/laminar/api/v1alpha1"
	"github.com/isoyuki/laminar/pkg/lattice"
	"github.com/isoyuki/laminar/pkg/policy"
)

// objectLabels has the labels of the annotated Secrets and PersistentVolumeClaims.
type objectLabels map[types.NamespacedName]lattice.Label

// annotatedLabel reads the label annotations of an object. A value that is not
// valid gives the strictest value, and an error.
func annotatedLabel(o metav1.Object, dictionary *v1alpha1.CompartmentDictionary, source string) (label lattice.Label, found bool, err error) {
	annotations := o.GetAnnotations()
	label = lattice.Bottom
	var faults []string
	if v, ok := annotations[v1alpha1.AnnotationSecrecy]; ok {
		found = true
		n, err := strconv.ParseUint(strings.TrimSpace(v), 10, 8)
		if err != nil {
			n = math.MaxUint8
			faults = append(faults, v1alpha1.AnnotationSecrecy)
		}
		label.Secrecy = uint8(n)
	}
	if v, ok := annotations[v1alpha1.AnnotationIntegrity]; ok {
		found = true
		n, err := strconv.ParseUint(strings.TrimSpace(v), 10, 8)
		if err != nil {
			n = 0
			faults = append(faults, v1alpha1.AnnotationIntegrity)
		}
		label.Integrity = uint8(n)
	}
	if v, ok := annotations[v1alpha1.AnnotationCompartments]; ok {
		found = true
		var names []v1alpha1.CompartmentName
		for name := range strings.SplitSeq(v, ",") {
			if name = strings.TrimSpace(name); name != "" {
				names = append(names, v1alpha1.CompartmentName(name))
			}
		}
		mask, known := policy.Compartments(dictionary, names)
		if !known {
			mask = math.MaxUint64
			faults = append(faults, v1alpha1.AnnotationCompartments)
		}
		label.Compartments = mask
	}
	if !found {
		return lattice.Bottom, false, nil
	}
	label.Lineage = lattice.Lineage(source)
	if len(faults) > 0 {
		err = fmt.Errorf("%s has a value that is not valid in %s; the strictest value applies", source, strings.Join(faults, ", "))
	}
	return label, true, err
}

// claim is the part of a PersistentVolumeClaim that a pod needs.
type claim struct {
	volume string // name of the PersistentVolume; empty = not bound
	label  lattice.Label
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

	taken := func(directory string) bool {
		return slices.ContainsFunc(p.Spec.Volumes, func(v corev1.Volume) bool {
			return v.Name == directory && v.PersistentVolumeClaim == nil && v.Ephemeral == nil
		})
	}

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
			name := p.Name + "-" + v.Name
			if v.PersistentVolumeClaim != nil {
				name = v.PersistentVolumeClaim.ClaimName
			}
			c, ok := claims[types.NamespacedName{Namespace: p.Namespace, Name: name}]
			switch {
			case !ok:
			// The agent would use the directory of the other volume if the claim has none, for
			// example because it is a block device.
			case c.volume == "" || taken(c.volume):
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
// kernel or network stack. Their packets have no socket on the node, so no guard
// applies. The names of the other classes are in nodeKernelClasses.
func sandbox(p *corev1.Pod, nodeKernelClasses []string) string {
	if class := value(p.Spec.RuntimeClassName, ""); !slices.Contains(nodeKernelClasses, class) {
		return class
	}
	return ""
}

// privileged reports whether a pod has a property that can let it avoid the guards.
// A pod in the host network namespace has different rules, so hostNetwork is not such
// a privilege.
func privileged(p *corev1.Pod, nodeKernelClasses []string) bool {
	has := func(s *corev1.SecurityContext) bool {
		return s != nil && (value(s.Privileged, false) || s.Capabilities != nil && slices.ContainsFunc(s.Capabilities.Add, func(c corev1.Capability) bool {
			return !slices.Contains(baselineCapabilities, c)
		}))
	}
	return p.Spec.HostPID || p.Spec.HostIPC || sandbox(p, nodeKernelClasses) != "" ||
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

// unenforced returns the reason why the kernel did not see all traffic of a pod that
// runs. since is the start of the enforcement on its node, or nil.
func unenforced(p *corev1.Pod, since *metav1.Time) string {
	start := oldestStart(p)
	switch {
	case since == nil && (start != 0 || p.Status.Phase == corev1.PodRunning):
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

// runtimeUIDs returns the UID that the container runtime uses for each static pod.
// The kubelet writes it to an annotation of the mirror pod.
//
// A user who can make pods can also write this annotation. So the value has no
// effect if it is the UID of a pod in the API, or if two pods have it. The agent
// then finds the static pod by its namespace and name.
func runtimeUIDs(pods []*corev1.Pod, nodes map[string]*corev1.Node) map[types.UID]types.UID {
	uids := make(map[types.UID]struct{}, len(pods))
	for _, p := range pods {
		uids[p.UID] = struct{}{}
	}
	claims := map[types.UID]int{}
	out := map[types.UID]types.UID{}
	for _, p := range pods {
		value := types.UID(p.Annotations[corev1.MirrorPodAnnotationKey])
		if value == "" || strings.Trim(string(value), "0123456789abcdef-") != "" || !ownedByNode(p, nodes[p.Spec.NodeName]) {
			continue
		}
		claims[value]++
		if _, taken := uids[value]; !taken {
			out[p.UID] = value
		}
	}
	for pod, value := range out {
		if claims[value] > 1 {
			delete(out, pod)
		}
	}
	return out
}

func ownedByNode(p *corev1.Pod, node *corev1.Node) bool {
	return node != nil && slices.ContainsFunc(p.OwnerReferences, func(o metav1.OwnerReference) bool {
		return o.APIVersion == "v1" && o.Kind == "Node" && o.Name == node.Name && o.UID == node.UID
	})
}
