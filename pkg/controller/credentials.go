package controller

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	pb "github.com/isochore/rhodamine/api/proto/v1alpha1"
	"github.com/isochore/rhodamine/api/v1alpha1"
	"github.com/isochore/rhodamine/pkg/policy"
)

// maxCredential is the limit for a value, in bytes. Many servers have this limit for a header.
const maxCredential = 8 << 10

// secretValues has the parts of a Secret that guards use. A complete Secret can have 1 MiB.
type secretValues struct {
	version string
	hosts   []string               // the names in the annotation
	keys    map[string]secretValue // the keys that a guard names
}

// secretValue is a text, or the reason why the data is not a credential.
type secretValue struct{ text, fault string }

// secretUse is a guard that names a Secret.
type secretUse struct {
	report *policyReport
	guard  *v1alpha1.SinkGuard
	hosts  []string // the names that get the credential
	needs  []string // the names that the annotation must have
}

func (u secretUse) key() string { return u.guard.Credential.SecretKeyRef.Key }

func (u secretUse) isPermitted(hosts []string) bool {
	return !slices.ContainsFunc(u.needs, func(name string) bool { return !slices.Contains(hosts, name) })
}

func (u secretUse) fail(format string, args ...any) {
	p := u.report.object
	u.report.findings = append(slices.Clip(u.report.findings), policy.Finding{
		Policy: p.Namespace + "/" + p.Name, Item: string(u.guard.Name), Code: policy.UnresolvedCredential, Message: fmt.Sprintf(format, args...),
	})
}

// credentialResource returns the name of the resource for a guard, <namespace>/<policy>/<guard>.
func credentialResource(guard string) string { return "credential/" + guard }

// addCredentials reads the credentials of the guards. Each guard without one gets a finding.
// The result is false if the API server did not return a Secret.
func (s *pass) addCredentials(ctx context.Context, secrets []metav1.PartialObjectMetadata) (complete bool) {
	uses := map[types.NamespacedName][]secretUse{}
	for i := range s.report.policies {
		r := &s.report.policies[i]
		for j := range r.object.Spec.SinkGuards {
			g := &r.object.Spec.SinkGuards[j]
			// The lint has a finding for the header.
			if g.Credential == nil || !policy.IsCredentialHeader(g.Credential.Header) {
				continue
			}
			name := types.NamespacedName{Namespace: r.object.Namespace, Name: g.Credential.SecretKeyRef.Name}
			hosts, needs := policy.CredentialNames(r.object, g, s.b.settings.ClusterDomain)
			uses[name] = append(uses[name], secretUse{r, g, hosts, needs})
		}
	}
	found := map[types.NamespacedName]*metav1.PartialObjectMetadata{}
	for i := range secrets {
		if name := client.ObjectKeyFromObject(&secrets[i]); uses[name] != nil {
			found[name] = &secrets[i]
		}
	}
	complete = true
	byName := func(a, b types.NamespacedName) int { return cmp.Compare(a.String(), b.String()) }
	for _, name := range slices.SortedFunc(maps.Keys(uses), byName) {
		if o := found[name]; o != nil {
			if err := s.addSecret(ctx, o, uses[name]); err != nil {
				s.faults["credential/"+name.String()] = fmt.Sprintf("the credentials in the namespace %s do not change now: %v", name.Namespace, err)
				complete = false
			}
			continue
		}
		for _, u := range uses[name] {
			u.fail("the Secret %q does not exist", name.Name)
		}
	}
	return complete
}

// addSecret adds the credentials from one Secret. It does not read the Secret if the
// annotation permits none of the guards.
func (s *pass) addSecret(ctx context.Context, o *metav1.PartialObjectMetadata, uses []secretUse) error {
	notPermitted := func(u secretUse) {
		u.fail("the annotation %s of the Secret %q must have %s", v1alpha1.AnnotationCredentialFor, o.Name, strings.Join(u.needs, ", "))
	}
	var permitted []secretUse
	for _, u := range uses {
		if u.isPermitted(credentialHosts(o)) {
			permitted = append(permitted, u)
		} else {
			notPermitted(u)
		}
	}
	name := client.ObjectKeyFromObject(o)
	values := s.b.values[name]
	isUnknown := func(u secretUse) bool {
		_, known := values.keys[u.key()]
		return !known || values.version != o.ResourceVersion
	}
	var err error
	if slices.ContainsFunc(permitted, isUnknown) {
		var next secretValues
		if next, err = readValues(ctx, s.b.live, name, permitted); err == nil {
			values = next
		}
	}
	for _, u := range permitted {
		s.values[name] = values
		value, known := values.keys[u.key()]
		switch {
		case !known:
			u.fail("%v", err)
		case !u.isPermitted(values.hosts): // the metadata in the cache is older
			notPermitted(u)
		case value.fault != "":
			u.fail("the value %q of the Secret %q %s", u.key(), o.Name, value.fault)
		case u.isExternalName(s):
		default:
			c := u.guard.Credential
			resource := credentialResource(u.report.object.Namespace + "/" + u.report.object.Name + "/" + string(u.guard.Name))
			s.credentials[resource] = &pb.Resource{Name: resource, Kind: &pb.Resource_Credential{Credential: &pb.Credential{
				Header: strings.ToLower(c.Header), Value: c.Prefix + value.text, Names: u.hosts,
			}}}
		}
	}
	return err
}

// isExternalName reports whether the Service of the guard has the addresses of a different host.
// The lint has a finding for it.
func (u secretUse) isExternalName(s *pass) bool {
	ref := u.guard.Target.KubernetesService
	return ref != nil && s.resolved[policy.ServiceName(u.report.object, ref)].IsExternalName()
}

// addPlainEndpoints adds a finding for each guard with a Service that has an endpoint without
// TLS and without a tunnel. The proxy does not send the credential to such an endpoint.
func (s *pass) addPlainEndpoints() {
	isPlain := func(p *pb.Peer) bool { return p == nil }
	for i := range s.report.policies {
		r := &s.report.policies[i]
		for j := range r.object.Spec.SinkGuards {
			g := &r.object.Spec.SinkGuards[j]
			isWithoutTLS := func(f policy.Finding) bool {
				return f.Code == policy.CredentialWithoutTLS && f.Item == string(g.Name)
			}
			if !slices.ContainsFunc(r.findings, isWithoutTLS) {
				continue
			}
			service := policy.ServiceName(r.object, g.Target.KubernetesService)
			if s.anyEndpoint(s.in.slices[service], isPlain) {
				secretUse{report: r, guard: g}.fail("an endpoint of the Service %s is not a governed pod, so it needs tls.mode Originate or Intercept to get the credential", service)
			}
		}
	}
}

func readValues(ctx context.Context, r client.Reader, name types.NamespacedName, uses []secretUse) (secretValues, error) {
	secret, err := readSecret(ctx, r, name.Namespace, name.Name)
	if err != nil {
		return secretValues{}, err
	}
	out := secretValues{version: secret.ResourceVersion, hosts: credentialHosts(secret), keys: map[string]secretValue{}}
	for _, u := range uses {
		data, exists := secret.Data[u.key()]
		isInvalid := func(b byte) bool { return b < ' ' || b > '~' }
		switch text := string(data); {
		case !exists:
			out.keys[u.key()] = secretValue{fault: "does not exist"}
		case text == "" || len(text) > maxCredential || strings.TrimSpace(text) != text || slices.ContainsFunc(data, isInvalid):
			out.keys[u.key()] = secretValue{fault: fmt.Sprintf("must have 1 to %d printable ASCII characters, without a space or a new line at its ends", maxCredential)}
		default:
			out.keys[u.key()] = secretValue{text: text}
		}
	}
	return out, nil
}

// credentialHosts returns the names for which a Secret permits its use as a credential.
func credentialHosts(o metav1.Object) []string {
	names := strings.Split(o.GetAnnotations()[v1alpha1.AnnotationCredentialFor], ",")
	for i := range names {
		names[i] = strings.TrimSpace(names[i])
	}
	return names
}

// addConflicts adds the conflicts between the policies of one pod.
func addConflicts(policies []*policyReport, findings []policy.Finding) {
	for _, f := range findings {
		for _, r := range policies {
			if f.Code == policy.CredentialConflict && f.Policy == r.object.Namespace+"/"+r.object.Name && !slices.Contains(r.findings, f) {
				r.findings = append(slices.Clip(r.findings), f)
			}
		}
	}
}
