package controller

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	pb "github.com/isochore/rhodamine/api/proto/v1alpha1"
	"github.com/isochore/rhodamine/api/v1alpha1"
	"github.com/isochore/rhodamine/pkg/configstream"
)

func egressPolicy(namespace, name, app string, change func(*v1alpha1.FlowLatticePolicy)) *v1alpha1.FlowLatticePolicy {
	p := &v1alpha1.FlowLatticePolicy{
		ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name},
		Spec: v1alpha1.FlowLatticePolicySpec{
			WorkloadSelector: metav1.LabelSelector{MatchLabels: map[string]string{"app": app}},
			SinkGuards: []v1alpha1.SinkGuard{{
				Name:   "egress",
				Target: v1alpha1.Destination{CIDRBlocks: []v1alpha1.CIDR{"0.0.0.0/0"}},
				Bounds: v1alpha1.LatticeBounds{MaxSecrecyTier: 64},
			}},
		},
	}
	if change != nil {
		change(p)
	}
	return p
}

func annotated(secrecy, compartments string) map[string]string {
	return map[string]string{v1alpha1.AnnotationSecrecy: secrecy, v1alpha1.AnnotationCompartments: compartments}
}

// condition returns an error if an object does not have a condition for its
// generation.
func condition(o client.Object, conditions []metav1.Condition, name string, want metav1.ConditionStatus, reason string) error {
	c := meta.FindStatusCondition(conditions, name)
	if c == nil || c.Status != want || c.Reason != reason || c.ObservedGeneration != o.GetGeneration() {
		return fmt.Errorf("condition %s of %s = %+v, want %s with the reason %s", name, o.GetName(), c, want, reason)
	}
	return nil
}

func get(ctx context.Context, o client.Object) error {
	return cluster.client.Get(ctx, client.ObjectKeyFromObject(o), o)
}

func TestStream(t *testing.T) {
	ctx := t.Context()
	createNode(t, "stream-1")
	createNode(t, "stream-2")
	ns := createNamespace(t, "stream")

	create(t, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "env", Annotations: annotated("128", "PII")}})
	create(t, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "file", Annotations: annotated("192", "Card")}})
	pvc := create(t, &corev1.PersistentVolumeClaim{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "data", Annotations: annotated("255", "")},
		Spec: corev1.PersistentVolumeClaimSpec{
			AccessModes: []corev1.PersistentVolumeAccessMode{corev1.ReadWriteOnce},
			Resources:   corev1.VolumeResourceRequirements{Requests: corev1.ResourceList{corev1.ResourceStorage: resource.MustParse("1Gi")}},
		},
	})
	service := create(t, &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "db"},
		Spec:       corev1.ServiceSpec{Ports: []corev1.ServicePort{{Port: 5432, Protocol: corev1.ProtocolTCP}}},
	})
	port := int32(15432)
	create(t, &discoveryv1.EndpointSlice{
		ObjectMeta:  metav1.ObjectMeta{Namespace: ns, Name: "db-1", Labels: map[string]string{discoveryv1.LabelServiceName: "db"}},
		AddressType: discoveryv1.AddressTypeIPv4,
		Ports:       []discoveryv1.EndpointPort{{Name: new(""), Port: &port, Protocol: new(corev1.ProtocolTCP)}},
		Endpoints:   []discoveryv1.Endpoint{{Addresses: []string{"10.1.2.1"}}},
	})
	p := create(t, egressPolicy(ns, "db-client", "client", func(p *v1alpha1.FlowLatticePolicy) {
		p.Spec.Sources = []v1alpha1.Source{{
			Name: "db", Match: v1alpha1.Destination{KubernetesService: &v1alpha1.ServiceReference{Name: "db"}},
			ApplyLabel: v1alpha1.LatticeLabel{SecrecyTier: 192, IntegrityTier: 128, Compartments: []v1alpha1.CompartmentName{"PII"}},
		}}
	}))
	create(t, egressPolicy(ns, "db-server", "db", nil))

	workload := createPod(t, ns, "client", "stream-1", "10.1.1.1", func(p *corev1.Pod) {
		p.Spec.InitContainers = []corev1.Container{{Name: "init", Image: "image", EnvFrom: []corev1.EnvFromSource{
			{SecretRef: &corev1.SecretEnvSource{LocalObjectReference: corev1.LocalObjectReference{Name: "env"}}},
		}}}
		p.Spec.Volumes = []corev1.Volume{
			{Name: "secret", VolumeSource: corev1.VolumeSource{Secret: &corev1.SecretVolumeSource{SecretName: "file"}}},
			{Name: "claim", VolumeSource: corev1.VolumeSource{PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: "data"}}},
		}
	})
	createPod(t, ns, "db", "stream-2", "10.1.2.1", nil)
	ungoverned := createPod(t, ns, "other", "stream-1", "10.1.1.2", nil)

	first := startAgent(t, 0, "stream-1")
	second := startAgent(t, 1, "stream-2")

	podOf := func(resources map[string]*pb.Resource, uid types.UID) *pb.Pod {
		return resources["pod/"+string(uid)].GetPod()
	}
	first.check(t, func(resources map[string]*pb.Resource) error {
		pod := podOf(resources, workload.UID)
		set := resources[pod.GetPolicySet()].GetPolicySet()
		if set == nil || !slices.Equal(set.Policies, []string{ns + "/db-client"}) {
			return fmt.Errorf("policy set of the pod = %v, want %s/db-client", set, ns)
		}
		// The claim is not bound, so its label applies from the start.
		if pod.Initial.Secrecy != 255 || pod.Initial.Compartments != 1 {
			return fmt.Errorf("initial label = %v, want secrecy 255 and compartments 1", pod.Initial)
		}
		if v := pod.Volumes["secret"]; len(pod.Volumes) != 1 || v.GetSecrecy() != 192 || v.GetCompartments() != 2 {
			return fmt.Errorf("volumes = %v, want secret with secrecy 192 and compartments 2", pod.Volumes)
		}
		if other := podOf(resources, ungoverned.UID); other == nil || other.PolicySet != "" {
			return fmt.Errorf("pod without a policy = %v, want an empty policy set", other)
		}
		if got := resources["peer/10.1.2.1"].GetPeer(); got.GetNode() != "stream-2" {
			return fmt.Errorf("peer = %v, want the node stream-2", got)
		}
		if resources["peer/10.1.1.2"] != nil {
			return errors.New("a pod without a policy is a peer")
		}
		governed := resources["service/"+ns+"/db"].GetService()
		if governed == nil || !slices.Equal(governed.ClusterIps, []string{service.Spec.ClusterIP}) || len(governed.Ports) != 1 ||
			governed.Ports[0] != 5432 || len(governed.Endpoints) != 1 || !slices.Equal(governed.Endpoints[0].Ips, []string{"10.1.2.1"}) || governed.Endpoints[0].Ports[5432] != 15432 {
			return fmt.Errorf("service = %v, want port 5432 of %s to 10.1.2.1:15432", governed, service.Spec.ClusterIP)
		}
		def := resources["namespace/"+ns].GetNamespaceDefault()
		if set := resources[def.GetPolicySet()].GetPolicySet(); len(set.GetPolicies()) != 2 || def.Initial.Secrecy != 255 || def.Initial.Compartments != 3 {
			return fmt.Errorf("namespace default = %v with %v, want both policies and the join of all labels", def, set.GetPolicies())
		}
		if resources["settings"].GetSettings().GetTrustDomain() != "example.org" || resources["dictionary"].GetDictionary().GetBits()["PII"] != 0 {
			return errors.New("the settings or the dictionary are not correct")
		}
		return nil
	})
	second.check(t, func(resources map[string]*pb.Resource) error {
		if podOf(resources, workload.UID) != nil {
			return errors.New("a node received the pod of a different node")
		}
		for _, name := range names(resources, "policyset/") {
			if policies := resources[name].GetPolicySet().Policies; slices.Equal(policies, []string{ns + "/db-client"}) {
				return errors.New("a node received a policy set that it does not need")
			}
		}
		return nil
	})

	// When the claim is bound, the key of its label is the name of the PersistentVolume.
	pvc.Spec.VolumeName = "pv-1"
	if err := cluster.client.Update(ctx, pvc); err != nil {
		t.Fatal(err)
	}
	first.check(t, func(resources map[string]*pb.Resource) error {
		pod := podOf(resources, workload.UID)
		if pod.Initial.Secrecy != 128 || pod.Volumes["pv-1"].GetSecrecy() != 255 {
			return fmt.Errorf("initial = %v, volumes = %v, want secrecy 128 and the volume pv-1", pod.Initial, pod.Volumes)
		}
		return nil
	})

	eventually(t, func() error {
		if err := get(ctx, p); err != nil {
			return err
		}
		if p.Status.SelectedPods != 1 {
			return fmt.Errorf("selectedPods = %d, want 1", p.Status.SelectedPods)
		}
		return errors.Join(
			condition(p, p.Status.Conditions, v1alpha1.ConditionAccepted, metav1.ConditionTrue, "Accepted"),
			condition(p, p.Status.Conditions, v1alpha1.ConditionResolvedRefs, metav1.ConditionTrue, "ResolvedRefs"),
		)
	})

	if err := cluster.client.Delete(ctx, workload, client.GracePeriodSeconds(0)); err != nil {
		t.Fatal(err)
	}
	first.check(t, func(resources map[string]*pb.Resource) error {
		if podOf(resources, workload.UID) != nil || resources["peer/10.1.1.1"] != nil {
			return errors.New("the resources of a deleted pod are still there")
		}
		return nil
	})
}

func TestGateway(t *testing.T) {
	createNode(t, "gateway-1")
	ns := createNamespace(t, "gateway")
	create(t, egressPolicy(ns, "p", "app", nil))
	createPod(t, ns, "app", "gateway-1", "10.2.1.1", nil)
	pod := createPod(t, systemNamespace, "enforcer-1", "gateway-1", "10.2.1.2", func(p *corev1.Pod) { p.Spec.ServiceAccountName = "enforcer" })
	r := start(t, 1, token(t, "enforcer", Audience, pod), hello(pb.Hello_ROLE_GATEWAY))
	r.check(t, func(resources map[string]*pb.Resource) error {
		for name := range resources {
			kind, _, _ := strings.Cut(name, "/")
			if !slices.Contains([]string{"dictionary", "key", "policyset", "binding"}, kind) {
				return fmt.Errorf("a gateway received %s", name)
			}
		}
		for _, name := range names(resources, "policyset/") {
			if slices.Equal(resources[name].GetPolicySet().Policies, []string{ns + "/p"}) {
				return nil
			}
		}
		return errors.New("the policy set of the policy is absent")
	})

	key := &pb.NodeReport{Report: &pb.NodeReport_Keys{Keys: &pb.PublicKeys{}}}
	if err := r.stream.Send(key); err != nil {
		t.Fatal(err)
	}
	eventually(t, func() error {
		r.mu.Lock()
		defer r.mu.Unlock()
		if status.Code(r.err) != codes.PermissionDenied {
			return fmt.Errorf("error of a gateway that publishes a key = %w, want PermissionDenied", r.err)
		}
		return nil
	})
}

func TestAuthentication(t *testing.T) {
	createNode(t, "auth-1")
	agent := createPod(t, systemNamespace, "agent-auth", "auth-1", "", func(p *corev1.Pod) { p.Spec.ServiceAccountName = "agent" })
	other := createPod(t, systemNamespace, "other-auth", "auth-1", "", func(p *corev1.Pod) { p.Spec.ServiceAccountName = "other" })
	deleted := createPod(t, systemNamespace, "agent-deleted", "auth-1", "", func(p *corev1.Pod) { p.Spec.ServiceAccountName = "agent" })
	deletedToken := token(t, "agent", Audience, deleted)
	if err := cluster.client.Delete(t.Context(), deleted, client.GracePeriodSeconds(0)); err != nil {
		t.Fatal(err)
	}
	unscheduled := createPod(t, systemNamespace, "agent-unscheduled", "", "", func(p *corev1.Pod) { p.Spec.ServiceAccountName = "agent" })
	valid := token(t, "agent", Audience, agent)
	keys := func(k *pb.PublicKey) *pb.NodeReport {
		return &pb.NodeReport{Report: &pb.NodeReport_Keys{Keys: &pb.PublicKeys{Keys: []*pb.PublicKey{k}}}}
	}
	badHello := func(change func(*pb.Hello)) []*pb.NodeReport {
		h := hello(pb.Hello_ROLE_NODE)
		change(h.GetHello())
		return []*pb.NodeReport{h}
	}
	foreign, _ := newKey(t, "auth-1", pb.Usage_USAGE_LIVE, 1)
	foreign.Node = "auth-2"
	short, _ := newKey(t, "auth-1", pb.Usage_USAGE_LIVE, 1)
	short.Key = short.Key[:31]
	response, _ := newKey(t, "auth-1", pb.Usage_USAGE_RESPONSE, 1)

	tests := []struct {
		name     string
		token    string
		messages []*pb.NodeReport
		want     codes.Code
	}{
		{"no_token", "", nil, codes.Unauthenticated},
		{"not_a_token", "abc", nil, codes.Unauthenticated},
		{"other_audience", token(t, "agent", "https://kubernetes.default.svc", agent), nil, codes.Unauthenticated},
		{"not_bound_to_pod", token(t, "agent", Audience, nil), nil, codes.Unauthenticated},
		{"deleted_pod", deletedToken, nil, codes.Unauthenticated},
		{"pod_without_node", token(t, "agent", Audience, unscheduled), nil, codes.Unauthenticated},
		{"other_service_account", token(t, "other", Audience, other), nil, codes.PermissionDenied},
		{"gateway_role_for_agent", valid, []*pb.NodeReport{hello(pb.Hello_ROLE_GATEWAY)}, codes.PermissionDenied},
		{"no_hello", valid, []*pb.NodeReport{keys(response)}, codes.InvalidArgument},
		{"long_boot_id", valid, badHello(func(h *pb.Hello) { h.BootId = strings.Repeat("a", 257) }), codes.InvalidArgument},
		{"invalid_start_of_enforcement", valid, badHello(func(h *pb.Hello) { h.EnforcedSince.Nanos = -1 }), codes.InvalidArgument},
		{"address_with_zone", valid, badHello(func(h *pb.Hello) { h.Addresses = []string{"fd00::1%" + strings.Repeat("a", 100)} }), codes.InvalidArgument},
		{"block_in_place_of_address", valid, badHello(func(h *pb.Hello) { h.Addresses = []string{"10.0.0.0/8"} }), codes.InvalidArgument},
		{"too_many_addresses", valid, badHello(func(h *pb.Hello) { h.Addresses = slices.Repeat([]string{"10.0.0.1"}, 257) }), codes.InvalidArgument},
		{"key_of_other_node", valid, []*pb.NodeReport{hello(pb.Hello_ROLE_NODE), keys(foreign)}, codes.PermissionDenied},
		{"short_key", valid, []*pb.NodeReport{hello(pb.Hello_ROLE_NODE), keys(short)}, codes.InvalidArgument},
		{"response_key", valid, []*pb.NodeReport{hello(pb.Hello_ROLE_NODE), keys(response)}, codes.InvalidArgument},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), timeout)
			defer cancel()
			stream := dial(ctx, t, 0, tt.token)
			for _, m := range tt.messages {
				if err := stream.Send(m); err != nil {
					break // Recv returns the status
				}
			}
			var err error
			for err == nil {
				_, err = stream.Recv()
			}
			if got := status.Code(err); got != tt.want {
				t.Errorf("status = %v, want %v", err, tt.want)
			}
		})
	}
}

func TestAuthenticationLimit(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), timeout)
	defer cancel()
	streams := []grpc.BidiStreamingClient[pb.NodeReport, pb.ConfigDelta]{dial(ctx, t, 0, "abc"), dial(ctx, t, 0, "abc")}
	got := map[codes.Code]int{}
	for _, s := range streams {
		_, err := s.Recv()
		got[status.Code(err)]++
	}
	if diff := cmp.Diff(map[codes.Code]int{codes.Unauthenticated: 1, codes.ResourceExhausted: 1}, got); diff != "" {
		t.Errorf("status of two streams from one address (-want +got):\n%s", diff)
	}
}

func (r *receiver) publish(t *testing.T, keys ...*pb.PublicKey) {
	t.Helper()
	if err := r.stream.Send(&pb.NodeReport{Report: &pb.NodeReport_Keys{Keys: &pb.PublicKeys{Keys: keys}}}); err != nil {
		t.Fatalf("sending keys: %v", err)
	}
}

func TestKeys(t *testing.T) {
	ctx := t.Context()
	node := createNode(t, "keys-1")
	createNode(t, "keys-2")
	first, second := startAgent(t, 0, "keys-1"), startAgent(t, 1, "keys-2")
	flowNode := &v1alpha1.FlowNode{ObjectMeta: metav1.ObjectMeta{Name: "keys-1"}}

	live, private := newKey(t, "keys-1", pb.Usage_USAGE_LIVE, 1)
	stored, _ := newKey(t, "keys-1", pb.Usage_USAGE_STORED, 1)
	first.publish(t, live, stored)
	// The stream of the other node is on the other replica.
	second.check(t, func(resources map[string]*pb.Resource) error {
		got := resources["key/keys-1/live/1"].GetPublicKey()
		if got.GetNode() != "keys-1" || string(got.GetKey()) != string(live.Key) {
			return fmt.Errorf("live key = %v, want the key of keys-1", got)
		}
		return validFor(got, 23*time.Hour, 25*time.Hour)
	})

	next, _ := newKey(t, "keys-1", pb.Usage_USAGE_LIVE, 2)
	first.publish(t, next)
	second.check(t, func(resources map[string]*pb.Resource) error {
		if resources["key/keys-1/live/2"] == nil {
			return errors.New("the new live key is absent")
		}
		return errors.Join(
			validFor(resources["key/keys-1/live/1"].GetPublicKey(), 9*time.Minute, 11*time.Minute),
			validFor(resources["key/keys-1/stored/1"].GetPublicKey(), 7*24*time.Hour, 9*24*time.Hour),
		)
	})

	if err := get(ctx, flowNode); err != nil {
		t.Fatal(err)
	}
	if c := flowNode.Status.Capabilities; c == nil || c.Hooks != v1alpha1.HooksFmodRet || c.Kernel != "6.8.0" || !c.Geneve {
		t.Errorf("capabilities = %+v, want those of the hello message", c)
	}
	if s := flowNode.Status; s.BootID != "boot" || s.EnforcedSince == nil || s.EnforcedSince.Unix() != 1_800_000_000 {
		t.Errorf("boot %q with the enforcement since %v, want the values of the hello message", s.BootID, s.EnforcedSince)
	}
	if got, want := flowNode.Status.Addresses, []string{"10.244.0.1", "10.244.0.2"}; !slices.Equal(got, want) {
		t.Errorf("addresses = %v, want %v", got, want)
	}
	if err := condition(flowNode, flowNode.Status.Conditions, v1alpha1.ConditionConnected, metav1.ConditionTrue, "StreamOpen"); err != nil {
		t.Error(err)
	}
	if err := condition(flowNode, flowNode.Status.Conditions, v1alpha1.ConditionFunctionsAvailable, metav1.ConditionFalse, "NoTaskScope"); err != nil {
		t.Error(err)
	}

	// Two nodes cannot have the same key, also if both have the private key.
	second.publish(t, signedKey(private, "keys-2", pb.Usage_USAGE_LIVE, 1))
	eventually(t, func() error {
		second.mu.Lock()
		defer second.mu.Unlock()
		if status.Code(second.err) != codes.PermissionDenied {
			return fmt.Errorf("error = %w, want PermissionDenied", second.err)
		}
		return nil
	})

	// The storage key stays after the node, because brokers have its messages.
	if err := cluster.client.Delete(ctx, node); err != nil {
		t.Fatal(err)
	}
	eventually(t, func() error {
		if err := get(ctx, flowNode); err != nil {
			return err
		}
		for _, k := range flowNode.Status.Keys {
			if !k.Retired {
				return fmt.Errorf("the key %s %d is not retired", k.Usage, k.Epoch)
			}
		}
		return condition(flowNode, flowNode.Status.Conditions, v1alpha1.ConditionConnected, metav1.ConditionFalse, "NodeDeleted")
	})
	eventually(t, func() error { // the end of the stream can change the object at the same time
		if err := get(ctx, flowNode); err != nil {
			return err
		}
		for i := range flowNode.Status.Keys {
			flowNode.Status.Keys[i].NotAfter = metav1.NewTime(time.Now().Add(-time.Second))
		}
		return cluster.client.Status().Update(ctx, flowNode)
	})
	eventually(t, func() error {
		if err := get(ctx, flowNode); !apierrors.IsNotFound(err) {
			return fmt.Errorf("reading the FlowNode after its last key ended: %w, want NotFound", err)
		}
		return nil
	})
}

func TestSandboxes(t *testing.T) {
	createNode(t, "sandboxes")
	pod := createPod(t, systemNamespace, "agent-sandboxes", "sandboxes", "", func(p *corev1.Pod) { p.Spec.ServiceAccountName = "agent" })
	connect := func(boot string, supported bool) *receiver {
		first := hello(pb.Hello_ROLE_NODE)
		first.GetHello().BootId, first.GetHello().Capabilities.Sandboxes = boot, supported
		return start(t, 0, token(t, "agent", Audience, pod), first)
	}
	check := func(supported bool, want ...string) {
		t.Helper()
		eventually(t, func() error {
			n := &v1alpha1.FlowNode{ObjectMeta: metav1.ObjectMeta{Name: "sandboxes"}}
			if err := get(t.Context(), n); err != nil {
				return err
			}
			if got := n.Status; !slices.Equal(got.Sandboxes, want) || got.Capabilities.Sandboxes != supported {
				return fmt.Errorf("sandboxes = %v with support = %v, want %v and %v", got.Sandboxes, got.Capabilities.Sandboxes, want, supported)
			}
			return nil
		})
	}
	report := func(r *receiver, uids ...string) {
		t.Helper()
		if err := r.stream.Send(&pb.NodeReport{Report: &pb.NodeReport_Sandboxes{Sandboxes: &pb.Sandboxes{Uids: uids}}}); err != nil {
			t.Fatal(err)
		}
	}
	r := connect("a", true)
	report(r, "p", "q")
	check(true, "p", "q")
	report(r, "q")
	check(true, "q")
	connect("a", true)
	check(true, "q")
	report(connect("b", true), "q") // the machine started again
	check(true, "q")
	connect("c", true)
	check(true)
	r = connect("c", true)
	report(r, "q")
	check(true, "q")
	connect("c", false)
	check(false)

	report(r, make([]string, configstream.MaxSandboxes+1)...)
	eventually(t, func() error {
		r.mu.Lock()
		defer r.mu.Unlock()
		if status.Code(r.err) != codes.InvalidArgument {
			return fmt.Errorf("error = %w, want InvalidArgument", r.err)
		}
		return nil
	})
}

func validFor(k *pb.PublicKey, low, high time.Duration) error {
	if left := time.Until(time.UnixMilli(k.GetNotAfterUnixMs())); left < low || left > high {
		return fmt.Errorf("the key %v %d is valid for %v, want %v to %v", k.GetUsage(), k.GetEpoch(), left, low, high)
	}
	return nil
}

func TestDictionaryEpoch(t *testing.T) {
	ctx := t.Context()
	createNode(t, "epoch-1")
	r := startAgent(t, 0, "epoch-1")
	d := &v1alpha1.CompartmentDictionary{ObjectMeta: metav1.ObjectMeta{Name: v1alpha1.DictionaryName}}
	eventually(t, func() error { // the leader stores the first epoch
		if err := get(ctx, d); err != nil {
			return err
		}
		if d.Status.Current == nil || d.Status.Current.Epoch != d.Spec.Epoch {
			return fmt.Errorf("current epoch = %v, want %d", d.Status.Current, d.Spec.Epoch)
		}
		return nil
	})
	first, previous := d.Spec.Epoch, d.Spec.Compartments[2].BitIndex // an earlier run changes them
	for i, bit := range []int32{40, 41} {
		epoch := first + int32(i) + 1
		eventually(t, func() error {
			if err := get(ctx, d); err != nil {
				return err
			}
			d.Spec.Epoch = epoch
			d.Spec.Compartments[2].BitIndex = bit
			return cluster.client.Update(ctx, d)
		})
		r.check(t, func(resources map[string]*pb.Resource) error {
			got := resources["dictionary"].GetDictionary()
			if got.GetEpoch() != uint32(epoch) || got.PreviousEpoch != uint32(epoch-1) || got.Bits["Moved"] != uint32(bit) || got.PreviousBits["Moved"] != uint32(previous) {
				return fmt.Errorf("dictionary = %v, want epoch %d with the bit %d, and epoch %d with the bit %d", got, epoch, bit, epoch-1, previous)
			}
			return nil
		})
		previous = bit
	}

	// The API server does not compare a new object with the deleted one.
	current, lowest := first+2, fmt.Sprintf("the lowest permitted epoch is %d", first+3)
	for _, tt := range []struct {
		name            string
		epoch           int32
		bit             int32
		status          metav1.ConditionStatus
		reason, message string
		wantEpoch       int32
		want, previous  uint32 // bits
	}{
		{"low_epoch", first, 7, metav1.ConditionFalse, "ChangeNotPermitted", lowest, current, 41, 40},
		{"same_epoch_and_moved_bit", current, 7, metav1.ConditionFalse, "ChangeNotPermitted", lowest, current, 41, 40},
		{"same_epoch_and_same_bits", current, 41, metav1.ConditionTrue, "Accepted", "", current, 41, 40},
		{"high_epoch", current + 1, 7, metav1.ConditionTrue, "Accepted", "", current + 1, 7, 41},
	} {
		if err := cluster.client.Delete(ctx, d); err != nil {
			t.Fatal(err)
		}
		d = &v1alpha1.CompartmentDictionary{ObjectMeta: metav1.ObjectMeta{Name: d.Name}, Spec: *d.Spec.DeepCopy()}
		d.Spec.Epoch, d.Spec.Compartments[2].BitIndex = tt.epoch, tt.bit
		if err := cluster.client.Create(ctx, d); err != nil {
			t.Fatal(err)
		}
		eventually(t, func() error {
			if err := get(ctx, d); err != nil {
				return err
			}
			if err := condition(d, d.Status.Conditions, v1alpha1.ConditionAccepted, tt.status, tt.reason); err != nil {
				return fmt.Errorf("%s: %w", tt.name, err)
			}
			if c := meta.FindStatusCondition(d.Status.Conditions, v1alpha1.ConditionAccepted); !strings.Contains(c.Message, tt.message) || d.Status.Current.Epoch != tt.wantEpoch {
				return fmt.Errorf("%s: message = %q and current epoch = %d, want %q and %d", tt.name, c.Message, d.Status.Current.Epoch, tt.message, tt.wantEpoch)
			}
			return nil
		})
		r.check(t, func(resources map[string]*pb.Resource) error {
			got := resources["dictionary"].GetDictionary()
			if got.GetEpoch() != uint32(tt.wantEpoch) || got.PreviousEpoch != uint32(tt.wantEpoch-1) || got.Bits["Moved"] != tt.want || got.PreviousBits["Moved"] != tt.previous {
				return fmt.Errorf("%s: dictionary = %v, want the epoch %d with the bit %d, and the previous bit %d", tt.name, got, tt.wantEpoch, tt.want, tt.previous)
			}
			return nil
		})
	}
}

func TestGrant(t *testing.T) {
	ctx := t.Context()
	createNode(t, "grant-1")
	granted, denied := createNamespace(t, "granted"), createNamespace(t, "denied")
	eventually(t, func() error {
		d := &v1alpha1.CompartmentDictionary{ObjectMeta: metav1.ObjectMeta{Name: v1alpha1.DictionaryName}}
		if err := get(ctx, d); err != nil {
			return err
		}
		d.Spec.DeclassifierGrants = []v1alpha1.DeclassifierGrant{{
			Namespace: granted,
			Transform: v1alpha1.Transform{MaxIntegrityUpgradeTo: 128, MinSecrecyFloor: 64, RemovableCompartments: []v1alpha1.CompartmentName{"PII"}},
		}}
		return cluster.client.Update(ctx, d)
	})
	newBinding := func(namespace, name string) *v1alpha1.DeclassifierBinding {
		return create(t, &v1alpha1.DeclassifierBinding{
			ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name},
			Spec: v1alpha1.DeclassifierBindingSpec{
				WorkloadSelector: v1alpha1.DeclassifierSelector{
					ServiceAccountName:   "declassifier",
					RequiredImageDigests: []v1alpha1.ImageDigest{v1alpha1.ImageDigest("sha256:" + strings.Repeat("a", 64))},
				},
				Endpoint:            &v1alpha1.DeclassifierEndpoint{ServiceName: "validator", Port: 8080, Path: "/v1"},
				PermittedTransforms: v1alpha1.Transform{MaxIntegrityUpgradeTo: 255, MinSecrecyFloor: 0, RemovableCompartments: []v1alpha1.CompartmentName{"PII", "Card"}},
			},
		})
	}
	redirect := func(p *v1alpha1.FlowLatticePolicy) {
		p.Spec.SinkGuards[0].OnViolation = v1alpha1.ViolationResponse{Action: v1alpha1.RedirectToDeclassifier, DeclassifierBindingRef: "b"}
	}
	limited, second, without := newBinding(granted, "b"), newBinding(granted, "c"), newBinding(denied, "b")
	create(t, egressPolicy(granted, "p", "app", redirect))
	unresolved := create(t, egressPolicy(denied, "p", "app", redirect))
	pod := createPod(t, granted, "declassifier", "grant-1", "10.3.1.1", func(p *corev1.Pod) {
		p.Spec.ServiceAccountName = "declassifier"
		p.Spec.Containers[0].Args = []string{"--mode"}
	})
	r := startAgent(t, 1, "grant-1")
	r.check(t, func(resources map[string]*pb.Resource) error {
		b := resources["binding/"+granted+"/b"].GetBinding()
		if b.GetMaxIntegrity() != 128 || b.GetMinSecrecy() != 64 || b.GetRemovableCompartments() != 1 {
			return fmt.Errorf("binding = %v, want the limits of the grant: 128, 64, 1", b)
		}
		if want := "http://validator." + granted + ".svc.cluster.local:8080/v1"; b.Endpoint != want {
			return fmt.Errorf("endpoint = %q, want %q", b.Endpoint, want)
		}
		if got := names(resources, "binding/"); len(got) != 1 {
			return fmt.Errorf("bindings = %v, want only that of the pod", got)
		}
		if p := resources["pod/"+string(pod.UID)].GetPod(); p.GetBinding() != granted+"/b" || !p.GetImageOverridden() {
			return fmt.Errorf("pod = %v, want the binding %s/b and imageOverridden", p, granted)
		}
		return nil
	})
	eventually(t, func() error {
		if err := errors.Join(get(ctx, limited), get(ctx, second), get(ctx, without), get(ctx, unresolved)); err != nil {
			return err
		}
		return errors.Join(
			condition(limited, limited.Status.Conditions, v1alpha1.ConditionAccepted, metav1.ConditionTrue, "Granted"),
			condition(second, second.Status.Conditions, v1alpha1.ConditionAccepted, metav1.ConditionFalse, "ServiceAccountConflict"),
			condition(without, without.Status.Conditions, v1alpha1.ConditionAccepted, metav1.ConditionFalse, "NoGrant"),
			condition(unresolved, unresolved.Status.Conditions, v1alpha1.ConditionResolvedRefs, metav1.ConditionFalse, "UnresolvedBinding"),
		)
	})
}

func TestInterceptionCA(t *testing.T) {
	ctx := t.Context()
	createNode(t, "intercept-1")
	createNode(t, "intercept-2")
	ns := createNamespace(t, "intercept")
	p := create(t, egressPolicy(ns, "p", "app", func(p *v1alpha1.FlowLatticePolicy) {
		p.Spec.SinkGuards[0].Target.TLS = &v1alpha1.TLSOptions{Mode: v1alpha1.TLSIntercept}
	}))
	createPod(t, ns, "app", "intercept-1", "10.4.1.1", nil)
	with, without := startAgent(t, 0, "intercept-1"), startAgent(t, 1, "intercept-2")
	config := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "rhodamine-interception-ca"}}
	with.check(t, func(resources map[string]*pb.Resource) error {
		if err := get(ctx, config); err != nil {
			return err
		}
		ca := resources["interception-ca"].GetInterceptionCa()
		if len(ca.GetKeyPem()) == 0 || string(ca.GetCertificatePem()) != config.Data["ca.crt"] {
			return errors.New("the CA of the node and the CA in the ConfigMap are not the same")
		}
		return nil
	})
	without.check(t, func(resources map[string]*pb.Resource) error {
		if resources["interception-ca"] != nil {
			return errors.New("a node without a pod for this mode has the key of the CA")
		}
		return nil
	})
	if err := cluster.client.Delete(ctx, p); err != nil {
		t.Fatal(err)
	}
	eventually(t, func() error {
		if err := get(ctx, config); !apierrors.IsNotFound(err) {
			return fmt.Errorf("reading the ConfigMap without a policy: %w, want NotFound", err)
		}
		return nil
	})
}

// The kernel programs of a node continue to run after its stream ends.
func TestGeneveOfPeer(t *testing.T) {
	createNode(t, "geneve-1")
	createNode(t, "geneve-2")
	ns := createNamespace(t, "geneve")
	create(t, egressPolicy(ns, "p", "app", nil))
	watcher := startAgent(t, 0, "geneve-1")
	addPeer := func(name, ip string) {
		createPod(t, ns, name, "geneve-2", ip, func(p *corev1.Pod) { p.Labels["app"] = "app" })
	}
	check := func(want bool, ips ...string) {
		t.Helper()
		watcher.check(t, func(resources map[string]*pb.Resource) error {
			for _, ip := range ips {
				if p := resources["peer/"+ip].GetPeer(); p == nil || p.Geneve != want {
					return fmt.Errorf("peer %s = %v, want geneve = %v", ip, p, want)
				}
			}
			return nil
		})
	}
	addPeer("a", "10.7.1.1")
	check(false, "10.7.1.1")
	t.Run("stream_open", func(t *testing.T) {
		startAgent(t, 1, "geneve-2")
		check(true, "10.7.1.1")
	})
	flowNode := &v1alpha1.FlowNode{ObjectMeta: metav1.ObjectMeta{Name: "geneve-2"}}
	eventually(t, func() error {
		if err := get(t.Context(), flowNode); err != nil {
			return err
		}
		return condition(flowNode, flowNode.Status.Conditions, v1alpha1.ConditionConnected, metav1.ConditionFalse, "StreamClosed")
	})
	addPeer("b", "10.7.1.2") // the state with this peer is newer than the end of the stream
	check(true, "10.7.1.1", "10.7.1.2")
}

// An agent attaches its Geneve programs only after it has a key.
func TestGeneveKeyBeforeGeneve(t *testing.T) {
	createNode(t, "no-geneve")
	pod := createPod(t, systemNamespace, "agent-no-geneve", "no-geneve", "", func(p *corev1.Pod) { p.Spec.ServiceAccountName = "agent" })
	first := hello(pb.Hello_ROLE_NODE)
	first.GetHello().Capabilities.Geneve = false
	start(t, 0, token(t, "agent", Audience, pod), first).check(t, func(resources map[string]*pb.Resource) error {
		if len(names(resources, "geneve/")) == 0 {
			return errors.New("the node has no Geneve key")
		}
		return nil
	})
}

// The sequence of an operator after the compromise of a node: delete the node, and
// then delete the Secret of the Geneve keys.
func TestCompromisedNode(t *testing.T) {
	compromised := createNode(t, "compromised")
	createNode(t, "good-1")
	createNode(t, "good-2")
	thief := startAgent(t, 0, "compromised")
	good := []*receiver{startAgent(t, 0, "good-1"), startAgent(t, 1, "good-2")}
	epochs := func(resources map[string]*pb.Resource) []uint32 {
		var out []uint32
		for _, name := range names(resources, "geneve/") {
			out = append(out, resources[name].GetGeneveKey().Epoch)
		}
		return out
	}
	var old uint32
	for _, agent := range append(good, thief) {
		agent.check(t, func(resources map[string]*pb.Resource) error {
			got := epochs(resources)
			if len(got) != 1 || got[0] >= uint32(time.Now().Unix()) {
				return fmt.Errorf("the epochs are %v, want one epoch before now", got)
			}
			old = got[0]
			return nil
		})
	}

	if err := cluster.client.Delete(t.Context(), compromised); err != nil {
		t.Fatal(err)
	}
	eventually(t, func() error {
		thief.mu.Lock()
		defer thief.mu.Unlock()
		if status.Code(thief.err) != codes.PermissionDenied {
			return fmt.Errorf("error of the stream = %w, want PermissionDenied", thief.err)
		}
		return nil
	})
	reg := &registry{client: cluster.client, live: cluster.client}
	key, _ := newKey(t, "compromised", pb.Usage_USAGE_STORED, 9)
	if err := reg.publish(t.Context(), "compromised", []*pb.PublicKey{key}); status.Code(err) != codes.PermissionDenied {
		t.Errorf("publish of a node that does not exist = %v, want PermissionDenied", err)
	}

	secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: systemNamespace, Name: geneveSecret}}
	if err := cluster.client.Delete(t.Context(), secret); err != nil {
		t.Fatal(err)
	}
	for _, agent := range good {
		agent.check(t, func(resources map[string]*pb.Resource) error {
			if got := epochs(resources); len(got) != 1 || got[0] <= old {
				return fmt.Errorf("the epochs are %v, want one epoch after %d", got, old)
			}
			return nil
		})
	}
	if got := epochs(thief.resources); !slices.Equal(got, []uint32{old}) {
		t.Errorf("the epochs of the compromised node are %v, want only %d", got, old)
	}
}

// A selector that the API server accepts but that is not valid selects all pods.
func TestInvalidSelectorFailsClosed(t *testing.T) {
	createNode(t, "selector-1")
	ns := createNamespace(t, "selector")
	p := create(t, egressPolicy(ns, "p", "app", func(p *v1alpha1.FlowLatticePolicy) {
		p.Spec.WorkloadSelector = metav1.LabelSelector{MatchExpressions: []metav1.LabelSelectorRequirement{{Key: "app", Operator: "in", Values: []string{"x"}}}}
	}))
	pod := createPod(t, ns, "any", "selector-1", "10.5.1.1", nil)
	startAgent(t, 0, "selector-1").check(t, func(resources map[string]*pb.Resource) error {
		if resources["pod/"+string(pod.UID)].GetPod().GetPolicySet() == "" {
			return errors.New("the pod has no policy set")
		}
		return nil
	})
	eventually(t, func() error {
		if err := get(t.Context(), p); err != nil {
			return err
		}
		return condition(p, p.Status.Conditions, v1alpha1.ConditionAccepted, metav1.ConditionFalse, "InvalidSelector")
	})
}

// The kubelet writes the UID of a static pod to its mirror pod. A user who can make pods can also
// write this annotation, with the UID of a pod that is deleted but whose containers still run.
func TestMirrorPod(t *testing.T) {
	node := createNode(t, "mirror-1")
	ns, other := createNamespace(t, "mirror"), createNamespace(t, "mirror-other")
	mirror := func(uid types.UID) func(*corev1.Pod) {
		return func(p *corev1.Pod) {
			p.Annotations = map[string]string{corev1.MirrorPodAnnotationKey: string(uid)}
			p.OwnerReferences = []metav1.OwnerReference{{APIVersion: "v1", Kind: "Node", Name: node.Name, UID: node.UID}}
		}
	}
	deleted := func(name string) types.UID {
		p := createPod(t, ns, name, node.Name, "10.6.1.1", nil)
		if err := cluster.client.Delete(t.Context(), p, client.GracePeriodSeconds(0)); err != nil {
			t.Fatal(err)
		}
		return p.UID
	}
	first, second := deleted("first"), deleted("second")
	pods := []*corev1.Pod{
		createPod(t, other, "other", node.Name, "10.6.1.3", mirror(first)),
		createPod(t, ns, "second", node.Name, "10.6.1.4", mirror(second)),
		createPod(t, ns, "static", node.Name, "10.6.1.2", mirror("0123456789abcdef0123456789abcdef")),
	}

	startAgent(t, 0, node.Name).check(t, func(resources map[string]*pb.Resource) error {
		for _, p := range pods {
			if uid := p.Annotations[corev1.MirrorPodAnnotationKey]; resources["pod/"+uid] != nil {
				return fmt.Errorf("pod/%s = %v, want no pod", uid, resources["pod/"+uid])
			}
			if got := resources["pod/"+string(p.UID)].GetPod(); got.GetName() != p.Name || got.GetUid() != string(p.UID) {
				return fmt.Errorf("pod/%s = %v, want the pod %s", p.UID, got, p.Name)
			}
		}
		return nil
	})
}
