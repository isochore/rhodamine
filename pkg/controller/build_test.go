package controller

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/netip"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/testing/protocmp"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	toolscache "k8s.io/client-go/tools/cache"
	fcache "k8s.io/client-go/tools/cache/testing"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"

	pb "github.com/isochore/rhodamine/api/proto/v1alpha1"
	"github.com/isochore/rhodamine/api/v1alpha1"
	"github.com/isochore/rhodamine/pkg/lattice"
	"github.com/isochore/rhodamine/pkg/policy"
)

// memoryCache is the cache of the manager with a source in memory.
type memoryCache struct {
	cache.Cache
	stores map[reflect.Type]toolscache.Store
	live   secretReader
}

// secretReader has the data of one Secret.
type secretReader struct {
	client.Reader
	secret *corev1.Secret
	err    error
	reads  int
}

func (r *secretReader) Get(_ context.Context, key client.ObjectKey, o client.Object, _ ...client.GetOption) error {
	r.reads++
	if r.err != nil {
		return r.err
	}
	out, ok := o.(*corev1.Secret)
	if !ok || key != client.ObjectKeyFromObject(r.secret) {
		return fmt.Errorf("no data for %T %s", o, key)
	}
	r.secret.DeepCopyInto(out)
	return nil
}

func newMemoryCache(tb testing.TB) *memoryCache {
	tb.Helper()
	scheme := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(scheme); err != nil {
		tb.Fatal(err)
	}
	if err := v1alpha1.AddToScheme(scheme); err != nil {
		tb.Fatal(err)
	}
	mapper := meta.NewDefaultRESTMapper(nil)
	for gvk := range scheme.AllKnownTypes() {
		mapper.Add(gvk, meta.RESTScopeNamespace)
	}
	secret := &metav1.PartialObjectMetadata{}
	secret.SetGroupVersionKind(corev1.SchemeGroupVersion.WithKind("Secret"))
	kinds := []client.Object{
		&v1alpha1.FlowLatticePolicy{}, &v1alpha1.CompartmentDictionary{}, &v1alpha1.DeclassifierBinding{}, &v1alpha1.FlowNode{},
		&corev1.Pod{}, &corev1.Service{}, &corev1.Node{}, &corev1.PersistentVolumeClaim{}, &discoveryv1.EndpointSlice{}, secret,
	}
	m := &memoryCache{stores: map[reflect.Type]toolscache.Store{}}
	var err error
	m.Cache, err = cache.New(&rest.Config{Host: "http://127.0.0.1:0"}, cache.Options{
		Scheme: scheme, Mapper: mapper, HTTPClient: http.DefaultClient,
		NewInformer: func(_ toolscache.ListerWatcher, o runtime.Object, resync time.Duration, indexers toolscache.Indexers) toolscache.SharedIndexInformer {
			informer := toolscache.NewSharedIndexInformer(fcache.NewFakeControllerSource(), o, resync, indexers)
			m.stores[reflect.TypeOf(o)] = informer.GetStore()
			return informer
		},
	})
	if err != nil {
		tb.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error)
	go func() { done <- m.Start(ctx) }()
	tb.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			tb.Error(err)
		}
	})
	for _, o := range kinds {
		if _, err := m.GetInformer(ctx, o); err != nil {
			tb.Fatal(err)
		}
	}
	if !m.WaitForCacheSync(ctx) {
		tb.Fatal("the cache did not start")
	}
	return m
}

// put adds or replaces objects.
func (m *memoryCache) put(tb testing.TB, objects ...client.Object) {
	tb.Helper()
	for _, o := range objects {
		if err := m.stores[reflect.TypeOf(o)].Update(o); err != nil {
			tb.Fatal(err)
		}
	}
}

// storeEpoch does the work of the leader.
func (m *memoryCache) storeEpoch(tb testing.TB, epoch int32, bits map[string]int32, removed ...string) {
	tb.Helper()
	data, err := json.Marshal(dictionaryRecord{Current: &v1alpha1.DictionaryEpoch{Epoch: epoch, Bits: bits}, Removed: removed})
	if err != nil {
		tb.Fatal(err)
	}
	o := metav1.ObjectMeta{Namespace: systemNamespace, Name: dictionarySecret, ResourceVersion: fmt.Sprint(epoch, removed)}
	m.live.secret = &corev1.Secret{ObjectMeta: o, Data: map[string][]byte{dictionaryFile: data}}
	m.put(tb, &metav1.PartialObjectMetadata{ObjectMeta: o})
}

func newBuilder(m *memoryCache) *stateBuilder {
	return &stateBuilder{
		cached: m, live: &m.live, opts: Options{Namespace: systemNamespace},
		settings: policy.Settings{InternalCIDRs: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}},
	}
}

func newDictionary(epoch, bit int32) *v1alpha1.CompartmentDictionary {
	return &v1alpha1.CompartmentDictionary{ObjectMeta: metav1.ObjectMeta{Name: v1alpha1.DictionaryName}, Spec: v1alpha1.CompartmentDictionarySpec{
		Epoch: epoch, Compartments: []v1alpha1.Compartment{{Name: "PII", BitIndex: bit}}, DeclassifierGrants: []v1alpha1.DeclassifierGrant{{Namespace: "ns"}},
	}}
}

func build(tb testing.TB, b *stateBuilder) *state {
	tb.Helper()
	st, err := b.build(tb.Context(), time.Now())
	if err != nil {
		tb.Fatal(err)
	}
	return st
}

func testPod(name, version string, change func(*corev1.Pod)) *corev1.Pod {
	p := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: name, UID: types.UID(name), ResourceVersion: version, Labels: map[string]string{"app": "app"}},
		Spec: corev1.PodSpec{NodeName: "n", ServiceAccountName: "declassifier", Volumes: []corev1.Volume{
			{Name: "token", VolumeSource: corev1.VolumeSource{Secret: &corev1.SecretVolumeSource{SecretName: "token"}}},
			{Name: "data", VolumeSource: corev1.VolumeSource{PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: "data"}}},
		}},
		Status: corev1.PodStatus{Phase: corev1.PodRunning, PodIPs: []corev1.PodIP{{IP: "10.0.0.1"}}},
	}
	if change != nil {
		change(p)
	}
	return p
}

// A builder uses the results of the build before. After each change, its state must
// be the same as the state of a builder that has no results.
func TestBuildAfterChange(t *testing.T) {
	m := newMemoryCache(t)
	object := func(name, version string) metav1.ObjectMeta {
		generation, err := strconv.ParseInt(version, 10, 64)
		if err != nil {
			t.Fatal(err)
		}
		return metav1.ObjectMeta{Namespace: "ns", Name: name, UID: types.UID(name), ResourceVersion: version, Generation: generation}
	}
	secret := func(version, secrecy string) client.Object {
		o := &metav1.PartialObjectMetadata{ObjectMeta: object("token", version)}
		o.Annotations = annotated(secrecy, "PII")
		return o
	}
	volume := func(version, name string) client.Object {
		o := &corev1.PersistentVolumeClaim{ObjectMeta: object("data", version), Spec: corev1.PersistentVolumeClaimSpec{VolumeName: name}}
		o.Annotations = annotated("200", "")
		return o
	}
	flowPolicy := func(version string, mode v1alpha1.GranularityMode, block v1alpha1.CIDR) client.Object {
		return egressPolicy("ns", "p", "app", func(p *v1alpha1.FlowLatticePolicy) {
			p.ObjectMeta = object("p", version)
			p.Spec.GranularityMode, p.Spec.SinkGuards[0].Target.CIDRBlocks[0] = mode, block
			p.Spec.SinkGuards[0].Bounds.AllowedCompartments = []v1alpha1.CompartmentName{"PII"}
			p.Spec.SinkGuards[0].Target.KubernetesService = &v1alpha1.ServiceReference{Name: "s"}
		})
	}
	service := func(version, address string) client.Object {
		return &corev1.Service{ObjectMeta: object("s", version), Spec: corev1.ServiceSpec{ClusterIP: address, Ports: []corev1.ServicePort{{Port: 80}}}}
	}
	m.storeEpoch(t, 1, map[string]int32{"PII": 0})
	m.put(t, newDictionary(1, 0), testPod("a", "1", nil), testPod("b", "1", func(p *corev1.Pod) { p.Status.PodIPs[0].IP = "10.0.0.2" }))
	reused := newBuilder(m)
	last := build(t, reused)

	for _, tt := range []struct {
		name   string
		object client.Object
	}{
		{"new_policy", flowPolicy("1", v1alpha1.SandboxScope, "0.0.0.0/0")},
		{"secret_label", secret("1", "100")},
		{"other_secret_label", secret("2", "101")},
		{"claim_without_volume", volume("1", "")},
		{"claim_with_volume", volume("2", "pv")},
		{"binding", &v1alpha1.DeclassifierBinding{ObjectMeta: object("b", "1"), Spec: v1alpha1.DeclassifierBindingSpec{WorkloadSelector: v1alpha1.DeclassifierSelector{ServiceAccountName: "declassifier"}}}},
		{"pod_address", testPod("a", "2", func(p *corev1.Pod) { p.Status.PodIPs[0].IP = "10.0.0.3" })},
		{"pod_node", testPod("a", "3", func(p *corev1.Pod) { p.Spec.NodeName = "other" })},
		{"policy_mode", flowPolicy("2", v1alpha1.ContextLeaseScope, "0.0.0.0/0")},
		{"policy_that_does_not_compile", flowPolicy("3", v1alpha1.ContextLeaseScope, "10.0.0.0/99")},
		{"policy_that_compiles_again", flowPolicy("4", v1alpha1.ContextLeaseScope, "0.0.0.0/0")},
		{"service_of_policy", service("1", "10.1.0.1")},
		{"address_of_service", service("2", "10.1.0.2")},
		{"dictionary", newDictionary(2, 5)},
		{"dictionary_with_equal_bits", newDictionary(3, 5)},
		{"node_with_geneve", &v1alpha1.FlowNode{ObjectMeta: object("other", "1"), Status: v1alpha1.FlowNodeStatus{Capabilities: &v1alpha1.NodeCapabilities{Geneve: true}}}},
		{"claim_guard", egressPolicy("ns", "claims", "app", func(p *v1alpha1.FlowLatticePolicy) {
			p.Spec.SinkGuards[0].Target = v1alpha1.Destination{PersistentVolumeClaims: []v1alpha1.ClaimPattern{"data", "scratch"}}
		})},
		{"claim_with_a_different_volume", volume("3", "pv-2")},
		{"claim_without_a_label", &corev1.PersistentVolumeClaim{ObjectMeta: object("data", "4"), Spec: corev1.PersistentVolumeClaimSpec{VolumeName: "pv-2"}}},
		{"pod_without_policy", testPod("a", "4", func(p *corev1.Pod) { p.Labels = nil })},
		{"pod_that_stopped", testPod("b", "2", func(p *corev1.Pod) { p.Status.Phase = corev1.PodFailed })},
	} {
		t.Run(tt.name, func(t *testing.T) {
			m.put(t, tt.object)
			if d, ok := tt.object.(*v1alpha1.CompartmentDictionary); ok {
				m.storeEpoch(t, d.Spec.Epoch, map[string]int32{"PII": d.Spec.Compartments[0].BitIndex})
			}
			got, want := build(t, reused), build(t, newBuilder(m))
			if got.global == last.global && len(got.nodes) == len(last.nodes) && got.nodes["n"] == last.nodes["n"] && got.nodes["other"] == last.nodes["other"] {
				t.Error("the change has no effect on the state")
			}
			last = got
			all := func(s *state) map[string]map[string]*pb.Resource {
				out := map[string]map[string]*pb.Resource{"global": s.global.all(), "gateway": s.gateway.all()}
				for name, segment := range s.nodes {
					out["node/"+name] = segment.all()
				}
				return out
			}
			if diff := cmp.Diff(all(want), all(got), protocmp.Transform()); diff != "" {
				t.Errorf("state (-new builder +builder with results):\n%s", diff)
			}
		})
	}
}

// kube-proxy accepts a node port at each local address of a node, for example at the
// address of the CNI bridge.
func TestNodePortAddresses(t *testing.T) {
	m := newMemoryCache(t)
	flowNode := func(name string, addrs ...string) *v1alpha1.FlowNode {
		return &v1alpha1.FlowNode{ObjectMeta: metav1.ObjectMeta{Name: name}, Status: v1alpha1.FlowNodeStatus{Addresses: addrs}}
	}
	m.put(t, testPod("a", "1", nil), egressPolicy("ns", "p", "app", func(p *v1alpha1.FlowLatticePolicy) {
		p.Spec.SinkGuards = nil
		p.Spec.Sources = []v1alpha1.Source{{
			Name: "records", Match: v1alpha1.Destination{KubernetesService: &v1alpha1.ServiceReference{Name: "s"}},
			ApplyLabel: v1alpha1.LatticeLabel{SecrecyTier: 128, IntegrityTier: 200},
		}}
	}),
		&corev1.Service{ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "s"}, Spec: corev1.ServiceSpec{
			ClusterIP: "10.1.0.1", Ports: []corev1.ServicePort{{Port: 80, NodePort: 30080}},
		}},
		&corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "n"}, Status: corev1.NodeStatus{Addresses: []corev1.NodeAddress{
			{Address: "10.2.0.1"}, {Address: "198.51.100.1"}, {Address: "host.example.com"},
		}}},
		&corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "other"}},
		flowNode("n", "10.2.0.1", "10.244.0.1", "203.0.113.1", "invalid"),
		flowNode("other", "10.244.0.1", "10.244.1.1"),
		flowNode("deleted", "10.244.2.1"))
	source := []string{"ns/p/records"}
	want := map[string][]string{
		"10.2.0.1/32": source, "10.244.0.1/32": source, "10.244.1.1/32": source,
		"198.51.100.1/32": source, "203.0.113.1/32": source, "fe80::/10": source,
	}
	st := build(t, newBuilder(m))
	if diff := cmp.Diff(want, sourcesAt(st, 30080)); diff != "" {
		t.Errorf("sources at the node port (-want +got):\n%s", diff)
	}
	// A false report must not remove the default external label of an external address.
	want = map[string][]string{"::/0": {"external"}, "10.0.0.0/8": nil}
	if diff := cmp.Diff(want, sourcesAt(st, 0)); diff != "" {
		t.Errorf("sources for all ports (-want +got):\n%s", diff)
	}
}

// A client can use each address of the pod or the node that has an endpoint, and an
// EndpointSlice has only one of them. A pod that is not an endpoint adds no rule.
func TestEndpointAddresses(t *testing.T) {
	m := newMemoryCache(t)
	pod := func(name string, hostPort int32, change func(*corev1.Pod), ips ...string) *corev1.Pod {
		return testPod(name, "1", func(p *corev1.Pod) {
			p.Labels, p.Status.PodIPs = nil, nil
			for _, ip := range ips {
				p.Status.PodIPs = append(p.Status.PodIPs, corev1.PodIP{IP: ip})
			}
			p.Spec.Containers = []corev1.Container{{Ports: []corev1.ContainerPort{{ContainerPort: 8080, HostPort: hostPort}}}}
			change(p)
		})
	}
	endpoint := func(address string, ready bool) discoveryv1.Endpoint {
		return discoveryv1.Endpoint{Addresses: []string{address}, Conditions: discoveryv1.EndpointConditions{Ready: &ready}}
	}
	m.put(t, testPod("a", "1", nil), egressPolicy("ns", "p", "app", func(p *v1alpha1.FlowLatticePolicy) {
		p.Spec.SinkGuards = nil
		p.Spec.Sources = []v1alpha1.Source{{Name: "records", Match: v1alpha1.Destination{KubernetesService: &v1alpha1.ServiceReference{Name: "s"}}}}
	}),
		&corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "n"}, Status: corev1.NodeStatus{Addresses: []corev1.NodeAddress{{Address: "10.2.0.1"}}}},
		&corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "other"}, Status: corev1.NodeStatus{Addresses: []corev1.NodeAddress{{Address: "10.2.0.2"}}}},
		&v1alpha1.FlowNode{ObjectMeta: metav1.ObjectMeta{Name: "n"}, Status: v1alpha1.FlowNodeStatus{Addresses: []string{"10.244.0.1"}}},
		pod("ready", 18080, func(p *corev1.Pod) {
			p.Spec.NodeName = "other"
			p.Spec.Containers[0].Ports = append(p.Spec.Containers[0].Ports,
				corev1.ContainerPort{ContainerPort: 8080, HostPort: 18081, HostIP: "10.2.0.2"},
				corev1.ContainerPort{ContainerPort: 8080, HostPort: 18082, HostIP: "203.0.113.1"}, // not an address of the node
				corev1.ContainerPort{ContainerPort: 9090, HostPort: 19090})
		}, "10.244.1.9", "fd00::9"),
		pod("not-ready", 18083, func(*corev1.Pod) {}, "10.244.0.8", "fd00::8"),
		pod("ended", 18084, func(p *corev1.Pod) { p.Status.Phase = corev1.PodSucceeded }, "10.244.0.8", "fd00::7"),
		pod("network", 8080, func(p *corev1.Pod) { p.Spec.HostNetwork = true }, "10.2.0.1"),
		pod("no-endpoint", 18085, func(p *corev1.Pod) { p.Namespace = "tenant" }, "10.244.0.6", "fd00::6"),
		&corev1.Service{ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "s"}, Spec: corev1.ServiceSpec{ClusterIP: "None", Ports: []corev1.ServicePort{{Port: 80}}}},
		&discoveryv1.EndpointSlice{
			ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "s", Labels: map[string]string{discoveryv1.LabelServiceName: "s"}},
			Ports:      []discoveryv1.EndpointPort{{Port: new(int32(8080))}},
			Endpoints:  []discoveryv1.Endpoint{endpoint("10.244.1.9", true), endpoint("10.244.0.8", false), endpoint("10.2.0.1", true), endpoint("192.0.2.1", true)},
		})
	st := build(t, newBuilder(m))
	got := map[uint32][]string{}
	for _, port := range []uint32{8080, 18080, 18081, 18082, 18083, 18084, 18085, 19090} {
		got[port] = slices.Sorted(maps.Keys(sourcesAt(st, port)))
	}
	want := map[uint32][]string{
		8080:  {"10.2.0.1/32", "10.244.0.1/32", "10.244.0.8/32", "10.244.1.9/32", "192.0.2.1/32", "fd00::8/128", "fd00::9/128", "fe80::/10"},
		18080: {"10.2.0.2/32", "fe80::/10"},
		18081: {"10.2.0.2/32"},
		18082: nil,
		18083: {"10.2.0.1/32", "10.244.0.1/32", "fe80::/10"},
		18084: nil,
		18085: nil,
		19090: nil,
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("addresses at each port (-want +got):\n%s", diff)
	}
}

// sourcesAt returns the sources of each prefix that a policy set has for a port.
func sourcesAt(st *state, port uint32) map[string][]string {
	out := map[string][]string{}
	for _, r := range st.global.all() {
		set := r.GetPolicySet()
		for _, p := range set.GetPrefixes() {
			if p.Port == port {
				addr, bits := netip.AddrFrom16([16]byte(p.Address)), int(p.Length)
				if addr.Is4In6() {
					addr, bits = addr.Unmap(), bits-96
				}
				out[netip.PrefixFrom(addr, bits).String()] = set.Rules[p.Rule-1].Sources
			}
		}
	}
	return out
}

// The lists of the cache have no order, and the compilation of a set needs much time.
func TestBuildWithoutChange(t *testing.T) {
	m := newMemoryCache(t)
	m.put(t, egressPolicy("ns", "p", "app", func(p *v1alpha1.FlowLatticePolicy) {
		p.Spec.SinkGuards[0].Target.KubernetesService = &v1alpha1.ServiceReference{Name: "s"}
	}), &corev1.Service{ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "s"}, Spec: corev1.ServiceSpec{ClusterIP: "10.1.0.1", Ports: []corev1.ServicePort{{Port: 80, NodePort: 30080}}}})
	for i := range 10 {
		name := fmt.Sprint(i)
		m.put(t, &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: name}, Status: corev1.NodeStatus{Addresses: []corev1.NodeAddress{{Address: "10.2.0." + name}}}},
			&discoveryv1.EndpointSlice{
				ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: name, UID: types.UID(name), Labels: map[string]string{discoveryv1.LabelServiceName: "s"}},
				Ports:      []discoveryv1.EndpointPort{{Name: new(""), Port: new(int32(8080))}},
				Endpoints:  []discoveryv1.Endpoint{{Addresses: []string{"10.3.0." + name}}},
			})
	}
	b := newBuilder(m)
	first := build(t, b)
	sets := b.compiled
	if second := build(t, b); second.global != first.global || !maps.Equal(b.compiled, sets) {
		t.Error("the builder compiled a policy set again")
	}
}

// A pod with a policy that does not compile must not look like a pod without a policy.
func TestPodWithInvalidPolicy(t *testing.T) {
	m := newMemoryCache(t)
	m.put(t, testPod("a", "1", nil), testPod("other", "1", func(p *corev1.Pod) { p.Labels, p.Status.PodIPs[0].IP = nil, "10.0.0.2" }),
		egressPolicy("ns", "p", "app", func(p *v1alpha1.FlowLatticePolicy) {
			p.Spec.GranularityMode = v1alpha1.ContextLeaseScope
			p.Spec.SinkGuards[0].Target.CIDRBlocks = []v1alpha1.CIDR{"10.0.0.0/99"}
		}))
	st := build(t, newBuilder(m))
	want := map[string]*pb.Resource{
		"namespace/ns": {Name: "namespace/ns", Kind: &pb.Resource_NamespaceDefault{NamespaceDefault: &pb.NamespaceDefault{
			Namespace: "ns", Initial: lattice.Bottom.Proto(),
		}}},
		"peer/10.0.0.1": {Name: "peer/10.0.0.1", Kind: &pb.Resource_Peer{Peer: &pb.Peer{Ip: "10.0.0.1", Node: "n", LeaseScope: true}}},
	}
	got := maps.Clone(st.global.all())
	delete(got, "settings")
	if diff := cmp.Diff(want, got, protocmp.Transform()); diff != "" {
		t.Errorf("resources for all nodes (-want +got):\n%s", diff)
	}
	if got, want := names(st.nodes["n"].all(), ""), []string{"pod/other"}; !slices.Equal(got, want) {
		t.Errorf("resources of the node = %v, want %v", got, want)
	}
}

// An invalid policy must not remove the guards of the other policies from the gateways.
func TestGatewayWithInvalidPolicy(t *testing.T) {
	m := newMemoryCache(t)
	m.put(t, egressPolicy("ns", "good", "app", nil), egressPolicy("ns", "bad", "app", func(p *v1alpha1.FlowLatticePolicy) {
		p.Spec.WorkloadSelector.MatchLabels["app"] = "not valid"
		p.Spec.SinkGuards[0].Target.CIDRBlocks = []v1alpha1.CIDR{"10.0.0.0/99"}
	}))
	st := build(t, newBuilder(m))
	guards := map[string]bool{}
	for _, r := range st.gateway.all() {
		for _, rule := range r.GetPolicySet().GetRules() {
			for _, g := range rule.SinkGuards {
				guards[g.Name] = true
			}
		}
	}
	if diff := cmp.Diff(map[string]bool{"ns/good/egress": true}, guards); diff != "" {
		t.Errorf("guards of the gateway (-want +got):\n%s", diff)
	}

	got := map[string]string{}
	for _, p := range st.report.policies {
		next := p.object.DeepCopy()
		setPolicyConditions(next, p, nil)
		c := meta.FindStatusCondition(next.Status.Conditions, v1alpha1.ConditionAccepted)
		message, _, _ := strings.Cut(c.Message, "\n")
		got[p.object.Name] = c.Reason + ": " + message
	}
	const fault = "ns/bad/egress: invalid CIDR address: 10.0.0.0/99"
	want := map[string]string{"bad": "Invalid: " + fault, "good": "Invalid: a different policy of the namespace is not valid: " + fault}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("Accepted (-want +got):\n%s", diff)
	}
}

// largePolicy has 256 blocks. With the entry for 0.0.0.0/0, and for TCP and UDP, it has
// 514 entries for each port, and 3 more.
func largePolicy(name string, age int64, ports int) *v1alpha1.FlowLatticePolicy {
	return egressPolicy("ns", name, "", func(p *v1alpha1.FlowLatticePolicy) {
		p.UID, p.CreationTimestamp = types.UID(name), metav1.Unix(1000-age, 0)
		p.Spec.WorkloadSelector.MatchLabels = map[string]string{name: "1"}
		target := &p.Spec.SinkGuards[0].Target
		target.CIDRBlocks = nil
		for i := range 256 {
			target.CIDRBlocks = append(target.CIDRBlocks, v1alpha1.CIDR(fmt.Sprintf("192.0.%d.0/24", i)))
		}
		for i := range ports {
			target.Ports = append(target.Ports, int32(i+1))
		}
	})
}

func accepted(st *state) map[string]string {
	out := map[string]string{}
	for _, p := range st.report.policies {
		next := p.object.DeepCopy()
		setPolicyConditions(next, p, nil)
		c := meta.FindStatusCondition(next.Status.Conditions, v1alpha1.ConditionAccepted)
		out[p.object.Name] = strings.TrimSpace(fmt.Sprint(c.Status, " ", c.Reason, " ", c.Message))
	}
	return out
}

// checkSets compares the names of the policies in the set of each pod.
func checkSets(t *testing.T, st *state, want map[string]string) {
	t.Helper()
	got := map[string]string{}
	for _, segment := range st.nodes {
		for _, r := range segment.all() {
			if p := r.GetPod(); p != nil {
				set := segment.all()[p.PolicySet]
				if set == nil {
					t.Errorf("the node does not have the policy set of %s", p.Name)
				}
				got[p.Name] = strings.ReplaceAll(strings.Join(set.GetPolicySet().GetPolicies(), ""), "ns/", "")
			}
		}
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("policies of the pods (-want +got):\n%s", diff)
	}
}

// acceptedForOne is the condition of a policy with one pod that has the default set.
const acceptedForOne = "True Accepted 1 of the selected pods have all policies of the namespace, because the default set and the sets of its pods together have more than 65536 entries or 4 MiB"

// A pod whose own set does not fit gets all policies of the namespace. A new pod must
// not take the space of an older one.
func TestPolicySetsOfNamespace(t *testing.T) {
	m := newMemoryCache(t)
	secret := &metav1.PartialObjectMetadata{ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "token", Annotations: annotated("100", "")}}
	binding := &v1alpha1.DeclassifierBinding{ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "b"}, Spec: v1alpha1.DeclassifierBindingSpec{WorkloadSelector: v1alpha1.DeclassifierSelector{ServiceAccountName: "declassifier"}}}
	pod := func(name string, age int64, node string, policies ...string) *corev1.Pod {
		return testPod(name, "1", func(p *corev1.Pod) {
			p.CreationTimestamp, p.Spec.NodeName, p.Labels = metav1.Unix(1000-age, 0), node, map[string]string{}
			for _, name := range policies {
				p.Labels[name] = "1"
			}
		})
	}
	// Each one has 10283 entries, and 6 of them fit: 3 in the default, 2 in the set of the
	// oldest pods, and 1. Without the default, all sets of the pods would fit.
	m.storeEpoch(t, 1, map[string]int32{"PII": 0})
	m.put(t, newDictionary(1, 0), secret, binding, enforcedNode("n", "boot"), largePolicy("p", 9, 20), largePolicy("q", 8, 20), largePolicy("r", 7, 20),
		pod("z-first", 6, "n", "p", "q"), pod("y-same", 5, "n", "p", "q"), pod("x-too-large", 4, "n", "q", "r"), pod("w-smaller", 3, "n", "r"),
		pod("v-no-node", 100, "", "p", "r"), pod("u-unknown-node", 100, "absent", "p", "r"))
	b := newBuilder(m)
	check := func(want map[string]string) *state {
		t.Helper()
		st := build(t, b)
		checkSets(t, st, want)
		return st
	}
	want := map[string]string{"z-first": "pq", "y-same": "pq", "x-too-large": "pqr", "w-smaller": "r", "u-unknown-node": "pqr"}
	st := check(want)
	other := st.nodes["n"].resources["pod/x-too-large"].GetPod()
	if other.PolicySet != st.global.resources["namespace/ns"].GetNamespaceDefault().GetPolicySet() || other.Binding != "ns/b" || other.Volumes["token"].GetSecrecy() != 100 {
		t.Errorf("pod without its own set = %v, want the default set of the namespace, and its own binding and volume labels", other)
	}
	if diff := cmp.Diff(map[string]string{"p": "True Accepted", "q": acceptedForOne, "r": acceptedForOne}, accepted(st)); diff != "" {
		t.Errorf("Accepted (-want +got):\n%s", diff)
	}

	m.put(t, pod("a-newer", 2, "n", "p", "r"), largePolicy("o", 1, 1))
	want["a-newer"], want["x-too-large"], want["u-unknown-node"] = "opqr", "opqr", "opqr"
	check(want)
	stopped := pod("y-same", 5, "n", "p", "q")
	stopped.Status.Phase = corev1.PodSucceeded
	first := stopped.DeepCopy()
	first.Name = "z-first"
	m.put(t, stopped, first)
	delete(want, "z-first")
	delete(want, "y-same")
	want["x-too-large"] = "qr"
	check(want)
}

// A few policies with large rules need few entries and much memory.
func TestPolicySetBytes(t *testing.T) {
	m := newMemoryCache(t)
	policies := []string{"p", "q", "r"}
	wide := func(name string, age int64) *v1alpha1.FlowLatticePolicy {
		p := largePolicy(name, age, 1)
		guards := make([]v1alpha1.SinkGuard, 64)
		for i := range guards {
			guards[i] = v1alpha1.SinkGuard{Name: v1alpha1.ItemName(fmt.Sprint(i)), Target: v1alpha1.Destination{CIDRBlocks: []v1alpha1.CIDR{v1alpha1.CIDR(fmt.Sprintf("192.0.%d.0/24", i))}}}
			if i < 8 { // Each of the 57 rules has these guards, with 4 KiB each.
				guards[i].Target.CIDRBlocks[0] = "0.0.0.0/0"
				for range 64 {
					guards[i].Target.MCPTools = append(guards[i].Target.MCPTools, v1alpha1.MCPToolPattern(strings.Repeat("t", 64)))
				}
			}
		}
		p.Spec.SinkGuards = guards
		return p
	}
	m.put(t, enforcedNode("n", "boot"), largePolicy("r", 7, 1), largePolicy("q", 8, 1), wide("p", 9))
	want := map[string]string{"first": "p", "second": "pqr", "third": "pqr", "fourth": "pqr"}
	for i, labels := range []string{"p", "pq", "pr", "qr"} {
		m.put(t, testPod([]string{"first", "second", "third", "fourth"}[i], "1", func(p *corev1.Pod) {
			p.CreationTimestamp, p.Labels = metav1.Unix(int64(i), 0), map[string]string{}
			for _, name := range policies {
				if strings.Contains(labels, name) {
					p.Labels[name] = "1"
				}
			}
		}))
	}
	b := newBuilder(m)
	checkSets(t, build(t, b), want)
	// 3 for the gateways, the default, and the one of the second pod.
	if got := len(b.compiled); got != 5 {
		t.Errorf("%d policy sets, want 5: no set after the first one that is too large", got)
	}

	// The default is now too large, and must not use the space of the first pod.
	m.put(t, wide("q", 8), wide("r", 7))
	st := build(t, newBuilder(m))
	checkSets(t, st, map[string]string{"first": "p"})
	const message = "the policy set is too large: "
	if diff := cmp.Diff(map[string]string{
		"p": "False TooLarge all policies of the namespace together: " + message + "it needs more than 4 MiB",
		"q": "False TooLarge all policies of the namespace together: " + message + "it needs more than 4 MiB",
		"r": "False TooLarge " + message + "the sets of the namespace need more than 4 MiB",
	}, accepted(st)); diff != "" {
		t.Errorf("Accepted (-want +got):\n%s", diff)
	}
}

func TestTooLargePolicies(t *testing.T) {
	pod := func(name, policy string) *corev1.Pod {
		return testPod(name, "1", func(p *corev1.Pod) { p.Labels = map[string]string{policy: "1"} })
	}
	reference := largePolicy("q", 1, 1)
	reference.Spec.SinkGuards[0].Target = v1alpha1.Destination{KubernetesService: &v1alpha1.ServiceReference{Namespace: "a", Name: "s"}}
	reference.Spec.SinkGuards = append(reference.Spec.SinkGuards, v1alpha1.SinkGuard{Name: "small", Target: v1alpha1.Destination{KubernetesService: &v1alpha1.ServiceReference{Namespace: "a", Name: "small"}}})
	invalid := largePolicy("q", 1, 0)
	invalid.Spec.SinkGuards[0].Target.CIDRBlocks = []v1alpha1.CIDR{"10.0.0.0/99"}
	tests := []struct {
		name   string
		newest *v1alpha1.FlowLatticePolicy
		pods   []string // that nodes get
		want   map[string]string
	}{
		{"fits", largePolicy("q", 1, 63), []string{"pod/a", "pod/b"}, map[string]string{"p": acceptedForOne, "q": acceptedForOne}},
		{
			"newest_is_not_valid", invalid,
			[]string{"pod/a"},
			map[string]string{
				"p": "False Invalid a different policy of the namespace is not valid: ns/q/egress: invalid CIDR address: 10.0.0.0/99",
				"q": "False Invalid ns/q/egress: invalid CIDR address: 10.0.0.0/99",
			},
		},
		{
			"newest_does_not_fit", largePolicy("q", 1, 64),
			[]string{"pod/a"},
			map[string]string{
				"p": "False TooLarge all policies of the namespace together: the policy set is too large: it needs 65798 entries or more, and the limit of the namespace permits 65536",
				"q": "False TooLarge the policy set is too large: it needs 32899 entries or more, and the limit of the namespace permits 32637",
			},
		},
		{
			"service_of_other_namespace", reference,
			[]string{"pod/a"},
			map[string]string{
				"p": "False TooLarge all policies of the namespace together: the policy set is too large: it needs 102902 entries or more, and the limit of the namespace permits 65536; the Service a/s has 70000 entries",
				"q": "False TooLarge the policy set is too large: it needs 70003 entries or more, and the limit of the namespace permits 32637; the Service a/s has 70000 entries",
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := newMemoryCache(t)
			large, _ := governedService("a", "s", 0, "", func(s *corev1.Service) { s.Spec.ExternalIPs, s.Spec.Ports = externalIPs(7000), portRange(10) })
			small, _ := governedService("a", "small", 0, "", func(s *corev1.Service) { s.Spec.ExternalIPs, s.Spec.Ports = externalIPs(2), portRange(1) })
			oldest := largePolicy("p", 9, 64)
			m.put(t, enforcedNode("n", "boot"), tt.newest, oldest, pod("a", "p"), pod("b", "q"), large, small)
			st := build(t, newBuilder(m))
			if got := names(st.nodes["n"].all(), "pod/"); !slices.Equal(got, tt.pods) {
				t.Errorf("pods of the node = %v, want %v", got, tt.pods)
			}
			if got := len(st.gateway.all()); got != len(tt.pods) {
				t.Errorf("a gateway has %d policy sets, want %d", got, len(tt.pods))
			}
			if set := st.global.resources["namespace/ns"].GetNamespaceDefault().GetPolicySet(); (set != "") != (len(tt.pods) == 2) {
				t.Errorf("the default of the namespace has the policy set %q", set)
			}
			if diff := cmp.Diff(tt.want, accepted(st)); diff != "" {
				t.Errorf("Accepted (-want +got):\n%s", diff)
			}
		})
	}
}

func TestPodsConfinedCondition(t *testing.T) {
	m := newMemoryCache(t)
	m.put(t, enforcedNode("n", "boot"), enforcedFlowNode("n", "boot", 0), egressPolicy("ns", "app", "app", nil), egressPolicy("ns", "other", "other", nil),
		egressPolicy("ns", "invalid", "invalid", func(p *v1alpha1.FlowLatticePolicy) { p.Spec.SinkGuards[0].Target.CIDRBlocks[0] = "10.0.0.0/99" }))
	hostPID := func(app string) func(*corev1.Pod) {
		return func(p *corev1.Pod) { p.Labels["app"], p.Spec.HostPID = app, true }
	}
	for i := range 6 {
		m.put(t, testPod(fmt.Sprint("p", i), "1", hostPID("app")))
	}
	m.put(t, testPod("normal", "1", nil), testPod("invalid", "1", hostPID("invalid")), testPod("without-policy", "1", hostPID("")),
		testPod("no-node", "1", func(p *corev1.Pod) { p.Spec.HostPID, p.Spec.NodeName = true, "" }),
		testPod("stopped", "1", func(p *corev1.Pod) { p.Spec.HostPID, p.Status.Phase = true, corev1.PodFailed }))
	b := newBuilder(m)
	check := func(want map[string]string, pods float64) {
		t.Helper()
		st := build(t, b)
		got := map[string]string{}
		for _, p := range st.report.policies {
			next := p.object.DeepCopy()
			setPolicyConditions(next, p, nil)
			c := meta.FindStatusCondition(next.Status.Conditions, v1alpha1.ConditionPodsConfined)
			_, count, _ := strings.Cut(c.Message, "guards: ")
			got[p.object.Name] = fmt.Sprintln(c.Status, c.Reason, count)
		}
		if diff := cmp.Diff(want, got); diff != "" {
			t.Errorf("PodsConfined (-want +got):\n%s", diff)
		}
		eventually(t, func() error { // the replicas set the same metric
			build(t, b)
			if got := testutil.ToFloat64(unconfinedPods); got != pods {
				return fmt.Errorf("rhodamine_controller_unconfined_pods = %v, want %v", got, pods)
			}
			return nil
		})
	}
	want := map[string]string{
		"app":     "False UnconfinedPods 6 (p0 has a privilege, p1 has a privilege, p2 has a privilege, p3 has a privilege, p4 has a privilege, ...)\n",
		"invalid": "False UnconfinedPods 1 (invalid has a privilege)\n",
		"other":   "True PodsConfined \n",
	}
	check(want, 7)
	m.put(t, testPod("p0", "2", nil))
	m.put(t, testPod("p1", "2", func(p *corev1.Pod) { p.Spec.RuntimeClassName = new("kata") }))
	m.put(t, testPod("p2", "2", func(p *corev1.Pod) { p.Status.ContainerStatuses = []corev1.ContainerStatus{running(-1)} }))
	m.put(t, testPod("p3", "2", func(p *corev1.Pod) { p.Spec.NodeName = "without-agent" }))
	m.put(t, testPod("other", "1", func(p *corev1.Pod) { p.Spec.NodeName, p.Labels["app"] = "without-agent", "" }))
	want["app"] = "False UnconfinedPods 5 (p1 has the runtime class kata on a node without support for sandboxes (agent.sandboxes), p2 started before the agent, p3 is on a node without an agent, p4 has a privilege, p5 has a privilege)\n"
	check(want, 6)
}

func enforcedNode(name, boot string) *corev1.Node {
	return &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: name}, Status: corev1.NodeStatus{NodeInfo: corev1.NodeSystemInfo{BootID: boot}}}
}

func enforcedFlowNode(name, boot string, since float64) *v1alpha1.FlowNode {
	return &v1alpha1.FlowNode{ObjectMeta: metav1.ObjectMeta{Name: name}, Status: v1alpha1.FlowNodeStatus{
		BootID: boot, EnforcedSince: new(metav1.NewTime(time.UnixMilli(int64(since * 1000)))),
	}}
}

// running has the status of a container that started at a time in seconds.
func running(start int64) corev1.ContainerStatus {
	return corev1.ContainerStatus{State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{StartedAt: metav1.Unix(start, 0)}}}
}

func TestPodWithoutEnforcement(t *testing.T) {
	const before, without = "started before the agent", "is on a node without an agent"
	exited := corev1.ContainerStatus{State: corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{StartedAt: metav1.Unix(9, 0)}}}
	flowNode := enforcedFlowNode("n", "a", 10.5)
	ended := flowNode.DeepCopy()
	setCondition(&ended.Status.Conditions, 1, v1alpha1.ConditionConnected, false, "StreamClosed", "")
	noTime := enforcedFlowNode("n", "a", 0)
	noTime.Status.EnforcedSince = nil
	tests := []struct {
		name     string
		boot     string // of the Node
		flowNode *v1alpha1.FlowNode
		phase    corev1.PodPhase
		init     []corev1.ContainerStatus
		main     []corev1.ContainerStatus
		want     string
	}{
		{"new_container", "a", flowNode, corev1.PodRunning, nil, []corev1.ContainerStatus{running(11)}, ""},
		{"same_second", "a", flowNode, corev1.PodRunning, nil, []corev1.ContainerStatus{running(10)}, ""},
		{"older_container", "a", flowNode, corev1.PodRunning, nil, []corev1.ContainerStatus{running(20), running(9)}, before},
		{"older_sidecar", "a", flowNode, corev1.PodRunning, []corev1.ContainerStatus{running(9)}, []corev1.ContainerStatus{running(20)}, before},
		{"older_container_ended", "a", flowNode, corev1.PodRunning, []corev1.ContainerStatus{exited}, []corev1.ContainerStatus{running(20)}, ""},
		{"stream_ended", "a", ended, corev1.PodRunning, nil, []corev1.ContainerStatus{running(11)}, ""},
		{"no_agent", "a", nil, corev1.PodRunning, nil, []corev1.ContainerStatus{running(11)}, without},
		{"no_agent_and_init_container", "a", nil, corev1.PodPending, []corev1.ContainerStatus{running(11)}, nil, without},
		{"no_agent_and_crash", "a", nil, corev1.PodRunning, nil, []corev1.ContainerStatus{exited}, without},
		{"no_agent_and_no_container", "a", nil, corev1.PodPending, nil, []corev1.ContainerStatus{{}}, ""},
		{"machine_restarted", "b", flowNode, corev1.PodRunning, nil, []corev1.ContainerStatus{running(11)}, without},
		{"no_boot_id", "", enforcedFlowNode("n", "", 10), corev1.PodRunning, nil, []corev1.ContainerStatus{running(11)}, without},
		{"no_time", "a", noTime, corev1.PodRunning, nil, []corev1.ContainerStatus{running(11)}, without},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := newMemoryCache(t)
			m.put(t, egressPolicy("ns", "app", "app", nil), enforcedNode("n", tt.boot), testPod("p", "1", func(p *corev1.Pod) {
				p.Status.Phase, p.Status.InitContainerStatuses, p.Status.ContainerStatuses = tt.phase, tt.init, tt.main
			}))
			if tt.flowNode != nil {
				m.put(t, tt.flowNode)
			}
			var want []string
			if tt.want != "" {
				want = []string{"p " + tt.want}
			}
			if got := build(t, newBuilder(m)).report.policies[0].unconfined; !slices.Equal(got, want) {
				t.Errorf("unconfined pods = %q, want %q", got, want)
			}
		})
	}
}

func TestSandboxConfined(t *testing.T) {
	const class = "p has the runtime class kata "
	node := func(supported bool, uids ...string) *v1alpha1.FlowNode {
		n := enforcedFlowNode("n", "a", 10)
		n.Status.Capabilities, n.Status.Sandboxes = &v1alpha1.NodeCapabilities{Sandboxes: supported}, uids
		return n
	}
	other := node(true, "p")
	other.Name = "other"
	add := func(p *corev1.Pod) {
		p.Spec.Containers = []corev1.Container{{SecurityContext: &corev1.SecurityContext{Capabilities: &corev1.Capabilities{Add: []corev1.Capability{"NET_ADMIN"}}}}}
	}
	tests := []struct {
		name    string
		node    *v1alpha1.FlowNode
		started bool
		change  func(*corev1.Pod)
		want    string
	}{
		{"not_supported", node(false), false, nil, class + "on a node without support for sandboxes (agent.sandboxes)"},
		{"waits_for_its_start", node(true), false, nil, ""},
		{"no_border", node(true, "other"), true, nil, class + "and started without a border"},
		{"border", node(true, "other", "p"), true, nil, ""},
		{"capability_behind_border", node(true, "p"), true, add, ""},
		{"capability_without_border", node(true), true, add, "p has a privilege"},
		{"privilege_behind_border", node(true, "p"), true, func(p *corev1.Pod) { p.Spec.HostPID = true }, "p has a privilege"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := newMemoryCache(t)
			m.put(t, egressPolicy("ns", "app", "app", func(p *v1alpha1.FlowLatticePolicy) { p.Spec.GranularityMode = v1alpha1.TaskScope }),
				egressPolicy("ns", "sandbox-scope", "app", nil), enforcedNode("n", "a"), enforcedNode("other", "a"), other)
			b := newBuilder(m)
			m.put(t, testPod("p", "1", func(p *corev1.Pod) {
				p.Spec.RuntimeClassName, p.Status.Phase = new("kata"), corev1.PodPending
				if tt.started {
					p.Status.Phase, p.Status.ContainerStatuses = corev1.PodRunning, []corev1.ContainerStatus{running(11)}
				}
				if tt.change != nil {
					tt.change(p)
				}
			}))
			build(t, b)
			m.put(t, tt.node) // the pod did not change
			st := build(t, b)
			var want []string
			if tt.want != "" {
				want = []string{tt.want}
			}
			if got := st.report.policies[0].unconfined; !slices.Equal(got, want) {
				t.Errorf("unconfined pods = %q, want %q", got, want)
			}
			const note = "SandboxScope applies to 1 of the selected pods, because the node does not see the processes in their sandbox"
			if diff := cmp.Diff(map[string]string{"app": "True Accepted " + note, "sandbox-scope": "True Accepted"}, accepted(st)); diff != "" {
				t.Errorf("Accepted (-want +got):\n%s", diff)
			}
		})
	}
}

// The metric and the condition must agree, also if a build uses earlier results.
func TestRejectedPolicies(t *testing.T) {
	m := newMemoryCache(t)
	invalid := func(p *v1alpha1.FlowLatticePolicy) { p.Spec.SinkGuards[0].Target.CIDRBlocks[0] = "10.0.0.0/99" }
	second := func(p *v1alpha1.FlowLatticePolicy) { p.Generation = 2 }
	m.put(t, egressPolicy("ns", "good", "app", nil), egressPolicy("ns", "invalid", "other", invalid),
		egressPolicy("selector", "p", "not valid", nil),
		egressPolicy("compartment", "p", "app", func(p *v1alpha1.FlowLatticePolicy) {
			p.Spec.SinkGuards[0].Bounds.AllowedCompartments = []v1alpha1.CompartmentName{"PII"}
		}),
		egressPolicy("accepted", "warning", "app", func(p *v1alpha1.FlowLatticePolicy) {
			p.Spec.SinkGuards[0].Target.ExcludeCIDRs = []v1alpha1.CIDR{"0.0.0.0/0"}
		}),
		egressPolicy("accepted", "unresolved", "app", func(p *v1alpha1.FlowLatticePolicy) {
			p.Spec.SinkGuards[0].Target.KubernetesService = &v1alpha1.ServiceReference{Name: "absent"}
			p.Spec.SinkGuards[0].OnViolation = v1alpha1.ViolationResponse{Action: v1alpha1.RedirectToDeclassifier, DeclassifierBindingRef: "absent"}
		}))
	b := newBuilder(m)
	check := func(want ...string) {
		t.Helper()
		var got []string
		for _, p := range build(t, b).report.policies {
			next := p.object.DeepCopy()
			setPolicyConditions(next, p, nil)
			if c := meta.FindStatusCondition(next.Status.Conditions, v1alpha1.ConditionAccepted); c.Status == metav1.ConditionFalse {
				got = append(got, next.Namespace+"/"+next.Name+" "+c.Reason)
			}
		}
		slices.Sort(got)
		if diff := cmp.Diff(want, got); diff != "" {
			t.Errorf("policies that are not accepted (-want +got):\n%s", diff)
		}
		eventually(t, func() error { // the replicas set the same metric
			build(t, b)
			if got := testutil.ToFloat64(rejectedPolicies); got != float64(len(want)) {
				return fmt.Errorf("rhodamine_controller_rejected_policies = %v, want %v", got, len(want))
			}
			return nil
		})
	}
	const compartment, selector = "compartment/p UnknownCompartment", "selector/p InvalidSelector"
	check(compartment, "ns/good Invalid", "ns/invalid Invalid", selector)
	check(compartment, "ns/good Invalid", "ns/invalid Invalid", selector)
	m.put(t, egressPolicy("ns", "invalid", "other", second))
	check(compartment, selector)
	m.put(t, newDictionary(1, 0))
	m.storeEpoch(t, 1, map[string]int32{"PII": 0})
	check(selector)
	m.put(t, egressPolicy("selector", "p", "app", second))
	check()
}

// A replica must not use an epoch that is not in the record.
func TestEpochBeforeTheLeaderStoresIt(t *testing.T) {
	m := newMemoryCache(t)
	m.storeEpoch(t, 1, map[string]int32{"PII": 0})
	secret := &metav1.PartialObjectMetadata{ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "token", Annotations: annotated("128", "PII")}}
	m.put(t, newDictionary(2, 5), secret, testPod("a", "1", nil), egressPolicy("ns", "p", "app", nil))
	b := newBuilder(m)
	policySet := func(st *state) *pb.PolicySet {
		return st.global.resources[st.global.resources["namespace/ns"].GetNamespaceDefault().PolicySet].GetPolicySet()
	}
	var last *state
	for _, stored := range []bool{false, true} {
		want := &pb.Dictionary{Epoch: 1, Bits: map[string]uint32{"PII": 0}}
		if stored {
			m.storeEpoch(t, 2, map[string]int32{"PII": 5})
			want = &pb.Dictionary{Epoch: 2, Bits: map[string]uint32{"PII": 5}}
		}
		st := build(t, b)
		if diff := cmp.Diff(want, st.global.resources["dictionary"].GetDictionary(), protocmp.Transform()); diff != "" {
			t.Errorf("dictionary with stored = %v (-want +got):\n%s", stored, diff)
		}
		if got := st.nodes["n"].resources["pod/a"].GetPod().Volumes["token"].GetCompartments(); got != 1<<want.Bits["PII"] {
			t.Errorf("compartments of the volume with stored = %v: %b, want the bit %d", stored, got, want.Bits["PII"])
		}
		if got := st.report.stored != nil; got != stored {
			t.Errorf("the status gets a result = %v, want %v", got, stored)
		}
		if got := policySet(st).GetDictionaryEpoch(); got != want.Epoch {
			t.Errorf("epoch of the policy set with stored = %v: %d, want %d", stored, got, want.Epoch)
		}
		last = st
	}
	// A new compartment does not increase the epoch, and it must not change the sets.
	m.storeEpoch(t, 2, map[string]int32{"PII": 5, "New": 6})
	if st := build(t, newBuilder(m)); !proto.Equal(policySet(last), policySet(st)) {
		t.Errorf("policy set after a new compartment = %v, want %v", policySet(st), policySet(last))
	}
}

// The nodes need the name of a removed compartment for their labels, but no policy can use it.
func TestRemovedCompartment(t *testing.T) {
	m := newMemoryCache(t)
	bits := map[string]int32{"PII": 0, "Old": 1}
	m.storeEpoch(t, 1, bits, "Old")
	dictionary := newDictionary(1, 0)
	m.put(t, dictionary, egressPolicy("ns", "p", "app", func(p *v1alpha1.FlowLatticePolicy) {
		p.Spec.SinkGuards[0].Bounds.AllowedCompartments = []v1alpha1.CompartmentName{"PII", "Old"}
	}))
	b := newBuilder(m)
	check := func(step string, allowed uint64) {
		t.Helper()
		resources := build(t, b).global.resources
		if got, want := resources["dictionary"].GetDictionary().GetBits(), map[string]uint32{"PII": 0, "Old": 1}; !maps.Equal(got, want) {
			t.Errorf("%s: the nodes get the compartments %v, want %v", step, got, want)
		}
		set := resources[resources["namespace/ns"].GetNamespaceDefault().PolicySet].GetPolicySet()
		i := slices.IndexFunc(set.Rules, func(r *pb.Rule) bool { return len(r.SinkGuards) == 1 })
		if got := set.Rules[i].SinkGuards[0].Bounds.AllowedCompartments; got != allowed {
			t.Errorf("%s: the guard permits the compartments %b, want %b", step, got, allowed)
		}
	}
	check("removed", 0b01)
	returned := dictionary.DeepCopy()
	returned.Spec.Compartments = append(returned.Spec.Compartments, v1alpha1.Compartment{Name: "Old", BitIndex: 1})
	m.put(t, returned)
	m.storeEpoch(t, 1, bits)
	check("returned", 0b11)
	if err := m.stores[reflect.TypeOf(returned)].Delete(returned); err != nil {
		t.Fatal(err)
	}
	check("without the object", 0)
}

func TestReconcileWaits(t *testing.T) {
	m := newMemoryCache(t)
	m.put(t, newDictionary(1, 0))
	r := &stateReconciler{builder: newBuilder(m), store: newStore(), built: make(chan event.GenericEvent, 1)}
	reconcile := func() (time.Duration, *state) {
		t.Helper()
		result, err := r.Reconcile(t.Context(), ctrl.Request{})
		if err != nil {
			t.Fatal(err)
		}
		st, _ := r.store.get()
		return result.RequeueAfter, st
	}
	if _, st := reconcile(); st != nil {
		t.Error("the state does not wait for the epochs of the dictionary")
	}

	m.storeEpoch(t, 1, map[string]int32{"PII": 0})
	r.next = time.Time{}
	start := time.Now()
	_, st := reconcile()
	end := time.Now()
	if st == nil {
		t.Fatal("no state")
	}
	if !r.next.After(start) || r.next.After(end.Add(buildIdle*end.Sub(start))) {
		t.Errorf("the next build starts %v after a build of %v or less, want %d times the build", r.next.Sub(end), end.Sub(start), buildIdle)
	}
	r.next = time.Now().Add(time.Hour)
	if wait, next := reconcile(); wait <= time.Hour-time.Minute || wait > time.Hour || next != st {
		t.Errorf("the reconciler waits %v and has a new state = %v, want about 1 h and the same state", wait, next != st)
	}
}

const (
	benchNodes      = 1000
	benchPods       = 30000
	benchServices   = 2000
	benchPolicies   = 200
	benchNamespaces = benchPolicies
)

func benchMeta(namespace, name string) metav1.ObjectMeta {
	return metav1.ObjectMeta{Namespace: namespace, Name: name, UID: types.UID(namespace + "-" + name), ResourceVersion: "1", Generation: 1}
}

func benchPod(i, version int) *corev1.Pod {
	p := &corev1.Pod{ObjectMeta: benchMeta(fmt.Sprintf("team-%d", i%benchNamespaces), fmt.Sprintf("app-%d-7d9c5b8f6d-%d", i%10, i))}
	p.ResourceVersion = strconv.Itoa(version)
	p.CreationTimestamp = metav1.Unix(int64(i), 0)
	p.Labels = map[string]string{
		"app.kubernetes.io/name": "app-" + strconv.Itoa(i/benchNamespaces%10), "app.kubernetes.io/part-of": "agents",
		"pod-template-hash": "7d9c5b8f6d", "version": strconv.Itoa(version),
	}
	p.OwnerReferences = []metav1.OwnerReference{{APIVersion: "apps/v1", Kind: "ReplicaSet", Name: "app-7d9c5b8f6d", UID: "r"}}
	p.Spec = corev1.PodSpec{
		NodeName: fmt.Sprintf("node-%d", i%benchNodes), ServiceAccountName: "agent",
		Containers: []corev1.Container{{
			Name: "main", Image: "registry.example/app:1", Args: []string{"--serve"},
			Env: []corev1.EnvVar{{Name: "MODE", Value: "a"}, {Name: "TOKEN", ValueFrom: &corev1.EnvVarSource{SecretKeyRef: &corev1.SecretKeySelector{LocalObjectReference: corev1.LocalObjectReference{Name: "secret-0"}, Key: "k"}}}},
		}, {Name: "sidecar", Image: "registry.example/sidecar:1"}},
		Volumes: []corev1.Volume{
			{Name: "kube-api-access", VolumeSource: corev1.VolumeSource{Projected: &corev1.ProjectedVolumeSource{Sources: []corev1.VolumeProjection{{ServiceAccountToken: &corev1.ServiceAccountTokenProjection{}}}}}},
			{Name: "credentials", VolumeSource: corev1.VolumeSource{Secret: &corev1.SecretVolumeSource{SecretName: "secret-1"}}},
		},
	}
	p.Status = corev1.PodStatus{Phase: corev1.PodRunning, PodIPs: []corev1.PodIP{{IP: benchAddr(10, i)}, {IP: fmt.Sprintf("fd00::%x", i+1)}}}
	return p
}

func benchAddr(network, i int) string {
	return fmt.Sprintf("%d.%d.%d.%d", network, i>>16, i>>8&255, i&255)
}

func benchObjects() []client.Object {
	var out []client.Object
	for i := range benchNodes {
		n := &corev1.Node{ObjectMeta: benchMeta("", fmt.Sprintf("node-%d", i))}
		n.Status.Addresses = []corev1.NodeAddress{{Type: corev1.NodeInternalIP, Address: benchAddr(172, i)}}
		f := &v1alpha1.FlowNode{ObjectMeta: benchMeta("", n.Name)}
		for epoch := range 4 {
			f.Status.Keys = append(f.Status.Keys, v1alpha1.NodeKey{
				Usage: v1alpha1.KeyLive, Epoch: int64(epoch), PublicKey: make([]byte, publicKeySize), NotAfter: metav1.NewTime(time.Now().Add(time.Hour)),
			})
		}
		out = append(out, n, f)
	}
	for i := range benchPods {
		out = append(out, benchPod(i, 1))
	}
	port := discoveryv1.EndpointPort{Name: new("http"), Port: new(int32(8080)), Protocol: new(corev1.ProtocolTCP)}
	for i := range benchServices {
		s := &corev1.Service{ObjectMeta: benchMeta(fmt.Sprintf("team-%d", i%benchNamespaces), fmt.Sprintf("app-%d", i/benchNamespaces))}
		s.Spec.ClusterIPs = []string{benchAddr(11, i)}
		s.Spec.Ports = []corev1.ServicePort{{Name: "http", Port: 80, Protocol: corev1.ProtocolTCP}}
		e := &discoveryv1.EndpointSlice{ObjectMeta: benchMeta(s.Namespace, s.Name+"-x"), Ports: []discoveryv1.EndpointPort{port}}
		e.Labels = map[string]string{discoveryv1.LabelServiceName: s.Name}
		for pod := i; pod < benchPods; pod += benchServices {
			e.Endpoints = append(e.Endpoints, discoveryv1.Endpoint{Addresses: []string{benchAddr(10, pod)}, Conditions: discoveryv1.EndpointConditions{Ready: new(true)}})
		}
		out = append(out, s, e)
	}
	for i := range benchPolicies {
		namespace := fmt.Sprintf("team-%d", i%benchNamespaces)
		p := egressPolicy(namespace, "policy", "", func(p *v1alpha1.FlowLatticePolicy) {
			p.ObjectMeta = benchMeta(p.Namespace, p.Name)
			p.Spec.WorkloadSelector = metav1.LabelSelector{MatchLabels: map[string]string{"app.kubernetes.io/part-of": "agents"}}
			p.Spec.Sources = []v1alpha1.Source{{
				Name:       "records",
				Match:      v1alpha1.Destination{KubernetesService: &v1alpha1.ServiceReference{Name: "app-1"}},
				ApplyLabel: v1alpha1.LatticeLabel{SecrecyTier: 128, IntegrityTier: 200, Compartments: []v1alpha1.CompartmentName{"PII"}},
			}}
		})
		for s := range 10 {
			secret := &metav1.PartialObjectMetadata{ObjectMeta: benchMeta(namespace, fmt.Sprintf("secret-%d", s))}
			if s < 2 {
				secret.Annotations = annotated("128", "PII")
			}
			out = append(out, secret)
		}
		out = append(out, p)
	}
	return append(out, newDictionary(1, 0))
}

// BenchmarkBuild changes one pod before each build.
func BenchmarkBuild(b *testing.B) {
	objects := newMemoryCache(b)
	objects.put(b, benchObjects()...)
	objects.storeEpoch(b, 1, map[string]int32{"PII": 0})
	builder := newBuilder(objects)
	st := build(b, builder)
	b.Logf("%d resources for all nodes, %d nodes", len(st.global.resources), len(st.nodes))
	b.ReportAllocs()
	for i := 0; b.Loop(); i++ {
		objects.put(b, benchPod(i%benchPods, i+2))
		build(b, builder)
	}
}
