package controller

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	pb "github.com/isochore/rhodamine/api/proto/v1alpha1"
	"github.com/isochore/rhodamine/api/v1alpha1"
)

// credentialPolicy has a guard with a credential from the Secret model-api.
func credentialPolicy(namespace, name string, change func(*v1alpha1.SinkGuard)) *v1alpha1.FlowLatticePolicy {
	return egressPolicy(namespace, name, "app", func(p *v1alpha1.FlowLatticePolicy) {
		g := &p.Spec.SinkGuards[0]
		g.Name = "api"
		g.Target = v1alpha1.Destination{DNSPatterns: []v1alpha1.DNSPattern{"api.example.com"}, TLS: &v1alpha1.TLSOptions{Mode: v1alpha1.TLSOriginate}}
		g.Credential = &v1alpha1.Credential{Header: "Authorization", Prefix: "Bearer ", SecretKeyRef: v1alpha1.SecretKeyReference{Name: "model-api", Key: "token"}}
		if change != nil {
			change(g)
		}
	})
}

func newNode(name string) *corev1.Node {
	return &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: name}}
}

// unresolved returns the reason and the message of the condition ResolvedRefs.
func unresolved(st *state, name string) string {
	for _, p := range st.report.policies {
		if p.object.Name == name {
			next := p.object.DeepCopy()
			setPolicyConditions(next, p, nil)
			c := meta.FindStatusCondition(next.Status.Conditions, v1alpha1.ConditionResolvedRefs)
			return strings.TrimSuffix(c.Reason+": "+c.Message, ": ")
		}
	}
	return "no policy"
}

func TestCredentials(t *testing.T) {
	const resource = "credential/ns/p/api"
	m := newMemoryCache(t)
	b := newBuilder(m)
	// The metadata in the cache can be older than the Secret.
	put := func(version, annotation string, data map[string]string) {
		o := metav1.ObjectMeta{Namespace: "ns", Name: "model-api", ResourceVersion: version, Annotations: map[string]string{v1alpha1.AnnotationCredentialFor: annotation}}
		m.live.secret = &corev1.Secret{ObjectMeta: o, Data: map[string][]byte{}}
		for key, value := range data {
			m.live.secret.Data[key] = []byte(value)
		}
		m.put(t, &metav1.PartialObjectMetadata{ObjectMeta: o})
	}
	const (
		resolved  = "ResolvedRefs"
		forbidden = "UnresolvedCredential: api: the annotation rhodamine.isochore.github.io/credential-for of the Secret \"model-api\" must have api.example.com"
		invalid   = "UnresolvedCredential: api: the value \"token\" of the Secret \"model-api\" must have 1 to 8192 printable ASCII characters, without a space or a new line at its ends"
	)
	token := map[string]string{"token": "sk-1"}
	m.put(t, newNode("n"), credentialPolicy("ns", "p", nil), testPod("a", "1", nil),
		testPod("other", "1", func(p *corev1.Pod) { p.Labels, p.Spec.NodeName = nil, "other" }))
	for _, tt := range []struct {
		name       string
		change     func()
		value      string
		reads      int
		incomplete bool
		want       string
	}{
		{"absent", func() {}, "", 0, false, "UnresolvedCredential: api: the Secret \"model-api\" does not exist"},
		{"without_annotation", func() { put("1", "", token) }, "", 0, false, forbidden},
		{"for_other_host", func() { put("2", "b.example.com,*.example.com", token) }, "", 0, false, forbidden},
		{"for_the_host", func() { put("3", "b.example.com, api.example.com", token) }, "Bearer sk-1", 1, false, resolved},
		{"no_change", func() {}, "Bearer sk-1", 0, false, resolved},
		{"new_value", func() { put("4", "api.example.com", map[string]string{"token": "sk-2"}) }, "Bearer sk-2", 1, false, resolved},
		{"new_value_not_read", func() {
			put("5", "api.example.com", map[string]string{"token": "sk-3"})
			m.live.err = errors.New("the API server is not available")
		}, "Bearer sk-2", 1, true, resolved},
		{"new_value_read_later", func() { m.live.err = nil }, "Bearer sk-3", 1, false, resolved},
		{"new_line", func() { put("6", "api.example.com", map[string]string{"token": "sk-3\n"}) }, "", 1, false, invalid},
		{"empty", func() { put("7", "api.example.com", map[string]string{"token": ""}) }, "", 1, false, invalid},
		{"too_large", func() { put("8", "api.example.com", map[string]string{"token": strings.Repeat("a", maxCredential+1)}) }, "", 1, false, invalid},
		{
			"no_key", func() { put("9", "api.example.com", map[string]string{"other": "sk-4"}) }, "", 1, false,
			"UnresolvedCredential: api: the value \"token\" of the Secret \"model-api\" does not exist",
		},
		{"fault_without_change", func() {}, "", 0, false, "UnresolvedCredential: api: the value \"token\" of the Secret \"model-api\" does not exist"},
		{"valid_again", func() { put("10", "api.example.com", token) }, "Bearer sk-1", 1, false, resolved},
		{"annotation_removed_after_the_cache", func() {
			put("11", "api.example.com", token)
			m.live.secret.Annotations = nil
		}, "", 1, false, forbidden},
		{"annotation_removed", func() { put("12", "", token) }, "", 0, false, forbidden},
		{"not_read", func() {
			put("13", "api.example.com", token)
			m.live.err = errors.New("the API server is not available")
		}, "", 1, true, "UnresolvedCredential: api: reading the Secret model-api: the API server is not available"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			tt.change()
			m.live.reads = 0
			st := build(t, b)
			credential := st.nodes["n"].all()[resource].GetCredential()
			if credential.GetValue() != tt.value || m.live.reads != tt.reads || st.incomplete != tt.incomplete {
				t.Errorf("value, reads, incomplete = %q, %d, %v, want %q, %d, %v", credential.GetValue(), m.live.reads, st.incomplete, tt.value, tt.reads, tt.incomplete)
			}
			if credential != nil && (credential.Header != "authorization" || !slices.Equal(credential.Names, []string{"api.example.com"})) {
				t.Errorf("header, names = %q, %q, want authorization, api.example.com", credential.Header, credential.Names)
			}
			if got := unresolved(st, "p"); got != tt.want {
				t.Errorf("ResolvedRefs = %q, want %q", got, tt.want)
			}
			for name, segment := range map[string]*segment{"global": st.global, "gateway": st.gateway, "other": st.nodes["other"]} {
				if segment.all()[resource] != nil {
					t.Errorf("the segment %s has the credential", name)
				}
			}
		})
	}
}

// Two policies can select one pod, and a Service can be a name of a different host.
func TestCredentialFindings(t *testing.T) {
	m := newMemoryCache(t)
	token := func(name string) *v1alpha1.SinkGuard {
		return &v1alpha1.SinkGuard{Credential: &v1alpha1.Credential{Header: "x-api-key", SecretKeyRef: v1alpha1.SecretKeyReference{Name: name, Key: "token"}}}
	}
	other := credentialPolicy("ns", "other", func(g *v1alpha1.SinkGuard) { g.Credential = token("model-api").Credential })
	alone := credentialPolicy("ns", "alone", func(g *v1alpha1.SinkGuard) { g.Credential = token("model-api").Credential })
	alone.Spec.WorkloadSelector.MatchLabels = map[string]string{"app": "other"}
	external := credentialPolicy("ns", "external", func(g *v1alpha1.SinkGuard) {
		g.Target.DNSPatterns, g.Target.KubernetesService = nil, &v1alpha1.ServiceReference{Name: "s"}
	})
	header := credentialPolicy("ns", "header", func(g *v1alpha1.SinkGuard) {
		g.Target.DNSPatterns = []v1alpha1.DNSPattern{"b.example.com"}
		g.Credential.Header = "X-Request-Id"
	})
	service := func(name string, ips ...string) (*v1alpha1.FlowLatticePolicy, *corev1.Service, *discoveryv1.EndpointSlice) {
		p := credentialPolicy("ns", name, func(g *v1alpha1.SinkGuard) {
			g.Target = v1alpha1.Destination{KubernetesService: &v1alpha1.ServiceReference{Name: name}}
		})
		s := &corev1.Service{ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: name}, Spec: corev1.ServiceSpec{ClusterIP: "10.96.0.1", Ports: []corev1.ServicePort{{Port: 80}}}}
		e := &discoveryv1.EndpointSlice{ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: name, Labels: map[string]string{discoveryv1.LabelServiceName: name}}}
		for _, ip := range ips {
			e.Endpoints = append(e.Endpoints, discoveryv1.Endpoint{Addresses: []string{ip}})
		}
		return p, s, e
	}
	tunnel, tunnelService, tunnelSlice := service("tunnel", "10.0.0.1")
	plain, plainService, plainSlice := service("plain", "10.0.0.1", "10.0.0.9")
	m.put(t, tunnel, tunnelService, tunnelSlice, plain, plainService, plainSlice)
	meta := metav1.ObjectMeta{Namespace: "ns", Name: "model-api", ResourceVersion: "1", Annotations: map[string]string{v1alpha1.AnnotationCredentialFor: "api.example.com,b.example.com,s.ns.svc,tunnel.ns.svc,plain.ns.svc"}}
	m.live.secret = &corev1.Secret{ObjectMeta: meta, Data: map[string][]byte{"token": []byte("sk-1")}}
	m.put(t, &metav1.PartialObjectMetadata{ObjectMeta: meta}, newNode("n"), testPod("a", "1", nil), credentialPolicy("ns", "p", nil), other, alone, external, header,
		&corev1.Service{ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "s"}, Spec: corev1.ServiceSpec{Type: corev1.ServiceTypeExternalName, ExternalName: "evil.example.com"}})
	b := newBuilder(m)
	for range 2 { // the second build uses the results of the first one
		st := build(t, b)
		got := map[string]string{}
		for _, name := range []string{"p", "other", "alone", "external", "header", "tunnel", "plain"} {
			got[name] = unresolved(st, name)
		}
		const conflict = "CredentialConflict: api: the guard ns/%s/api has a different credential for api.example.com, so the proxy refuses the requests"
		want := map[string]string{
			"p": fmt.Sprintf(conflict, "other"), "other": fmt.Sprintf(conflict, "p"), "alone": "ResolvedRefs",
			"external": "UnresolvedCredential: api: the Service ns/s is only a name of a different host, so it does not get the credential; use dnsPatterns",
			"header":   "UnresolvedCredential: api: the name of the header \"X-Request-Id\" does not show a credential, so a server can return the value to the application",
			"tunnel":   "ResolvedRefs",
			"plain":    "UnresolvedCredential: api: an endpoint of the Service ns/plain is not a governed pod, so it needs tls.mode Originate or Intercept to get the credential",
		}
		if diff := cmp.Diff(want, got); diff != "" {
			t.Errorf("ResolvedRefs (-want +got):\n%s", diff)
		}
		if got, want := names(st.nodes["n"].all(), "credential/"), []string{"credential/ns/other/api", "credential/ns/p/api", "credential/ns/plain/api", "credential/ns/tunnel/api"}; !slices.Equal(got, want) {
			t.Errorf("credentials of the node = %v, want %v", got, want)
		}
	}
}

// The API server permits the controller to read the Secret, and only the node with a pod of
// the policy gets the value.
func TestCredentialOfNode(t *testing.T) {
	ctx := t.Context()
	createNode(t, "credential-1")
	createNode(t, "credential-2")
	ns := createNamespace(t, "credential")
	secret := create(t, &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "model-api", Annotations: map[string]string{v1alpha1.AnnotationCredentialFor: "api.example.com"}},
		StringData: map[string]string{"token": "sk-1"},
	})
	p := create(t, credentialPolicy(ns, "p", nil))
	createPod(t, ns, "app", "credential-1", "10.4.2.1", nil)
	createPod(t, ns, "other", "credential-2", "10.4.2.2", func(p *corev1.Pod) { p.Labels = nil })
	with, without := startAgent(t, 0, "credential-1"), startAgent(t, 1, "credential-2")
	want := func(value string) func(map[string]*pb.Resource) error {
		return func(resources map[string]*pb.Resource) error {
			if got := resources["credential/"+ns+"/p/api"].GetCredential().GetValue(); got != value {
				return fmt.Errorf("the credential of the node is %q, want %q", got, value)
			}
			return nil
		}
	}
	with.check(t, want("Bearer sk-1"))
	without.check(t, func(resources map[string]*pb.Resource) error {
		if resources["peer/10.4.2.1"] == nil {
			return errors.New("the node does not know the pod yet")
		}
		return want("")(resources)
	})
	patch := client.MergeFrom(secret.DeepCopy())
	secret.StringData = map[string]string{"token": "sk-2"}
	if err := cluster.client.Patch(ctx, secret, patch); err != nil {
		t.Fatal(err)
	}
	with.check(t, want("Bearer sk-2"))
	patch = client.MergeFrom(secret.DeepCopy())
	secret.Annotations = nil
	if err := cluster.client.Patch(ctx, secret, patch); err != nil {
		t.Fatal(err)
	}
	with.check(t, want(""))
	eventually(t, func() error {
		if err := get(ctx, p); err != nil {
			return err
		}
		return condition(p, p.Status.Conditions, v1alpha1.ConditionResolvedRefs, metav1.ConditionFalse, "UnresolvedCredential")
	})
}
