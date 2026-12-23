package controller

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	pb "github.com/isoyuki/laminar/api/proto/v1alpha1"
	"github.com/isoyuki/laminar/api/v1alpha1"
	"github.com/isoyuki/laminar/pkg/lattice"
	"github.com/isoyuki/laminar/pkg/policy"
)

// stateBuilder makes a state from the objects in the cache. It is not safe for
// concurrent use.
type stateBuilder struct {
	cached   client.Reader
	live     client.Reader // for the data of Secrets, which the cache does not have
	opts     Options
	settings policy.Settings

	prev     *state
	compiled map[string]*compiled
	pods     map[types.UID]*podResources // for the labels in secrets and claims
	secrets  objectLabels
	claims   map[types.NamespacedName]claim
	own      map[string]*corev1.Secret // own Secrets, by name
	faults   map[string]string
}

// compiled is a policy set and the input that it depends on.
type compiled struct {
	inputs   []string
	services map[types.NamespacedName]policy.Service

	resource  *pb.Resource
	bindings  []string
	intercept bool
	lease     bool
	findings  []policy.Finding // only for a set of one policy
	err       error
}

// report has the results that the status of the objects shows.
type report struct {
	policies []policyReport
	bindings []bindingReport
	stored   *dictionaryReport // nil = the leader did not store the change yet
}

type dictionaryReport struct {
	object *v1alpha1.CompartmentDictionary
	record dictionaryRecord
	err    error
}

type policyReport struct {
	object     *v1alpha1.FlowLatticePolicy
	selector   labels.Selector
	selected   int32
	unconfined []string // names of selected pods and the causes, with the oldest first
	findings   []policy.Finding
	err        error
}

// faults returns the reasons to not accept the policy.
func (r *policyReport) faults() []policy.Finding {
	var out []policy.Finding
	if r.err != nil {
		out = append(out, policy.Finding{Code: "Invalid", Message: r.err.Error()})
	}
	for _, f := range r.findings {
		if f.Code == policy.InvalidSelector || f.Code == policy.UnknownCompartment {
			out = append(out, f)
		}
	}
	return out
}

type bindingReport struct {
	object    *v1alpha1.DeclassifierBinding
	effective *v1alpha1.Transform // nil = no effect
	resource  *pb.DeclassifierBinding
	reason    string
	message   string
}

func (r bindingReport) name() string { return r.object.Namespace + "/" + r.object.Name }

// objects has the lists that a state depends on.
type objects struct {
	policies  []*v1alpha1.FlowLatticePolicy
	bindings  []*v1alpha1.DeclassifierBinding
	flowNodes []*v1alpha1.FlowNode
	pods      []*corev1.Pod
	services  []*corev1.Service
	slices    map[types.NamespacedName][]*discoveryv1.EndpointSlice
	nodes     map[string]*corev1.Node
}

// list returns pointers to the objects in the cache. Do not change them.
func list[T any, L client.ObjectList](ctx context.Context, r client.Reader, l L, items func(L) []T) ([]*T, error) {
	if err := r.List(ctx, l, client.UnsafeDisableDeepCopy); err != nil {
		return nil, fmt.Errorf("listing %T: %w", l, err)
	}
	values := items(l)
	out := make([]*T, len(values))
	for i := range values {
		out[i] = &values[i]
	}
	return out, nil
}

func (b *stateBuilder) listObjects(ctx context.Context) (objects, error) {
	var o objects
	var errs [7]error
	o.policies, errs[0] = list(ctx, b.cached, &v1alpha1.FlowLatticePolicyList{}, func(l *v1alpha1.FlowLatticePolicyList) []v1alpha1.FlowLatticePolicy { return l.Items })
	o.bindings, errs[1] = list(ctx, b.cached, &v1alpha1.DeclassifierBindingList{}, func(l *v1alpha1.DeclassifierBindingList) []v1alpha1.DeclassifierBinding { return l.Items })
	o.flowNodes, errs[2] = list(ctx, b.cached, &v1alpha1.FlowNodeList{}, func(l *v1alpha1.FlowNodeList) []v1alpha1.FlowNode { return l.Items })
	o.pods, errs[3] = list(ctx, b.cached, &corev1.PodList{}, func(l *corev1.PodList) []corev1.Pod { return l.Items })
	o.services, errs[4] = list(ctx, b.cached, &corev1.ServiceList{}, func(l *corev1.ServiceList) []corev1.Service { return l.Items })
	nodes, err := list(ctx, b.cached, &corev1.NodeList{}, func(l *corev1.NodeList) []corev1.Node { return l.Items })
	errs[5] = err
	endpoints, err := list(ctx, b.cached, &discoveryv1.EndpointSliceList{}, func(l *discoveryv1.EndpointSliceList) []discoveryv1.EndpointSlice { return l.Items })
	errs[6] = err

	o.nodes = make(map[string]*corev1.Node, len(nodes))
	for _, n := range nodes {
		o.nodes[n.Name] = n
	}
	o.slices = map[types.NamespacedName][]*discoveryv1.EndpointSlice{}
	for _, s := range endpoints {
		name := types.NamespacedName{Namespace: s.Namespace, Name: s.Labels[discoveryv1.LabelServiceName]}
		o.slices[name] = append(o.slices[name], s)
	}
	slices.SortFunc(o.policies, func(a, b *v1alpha1.FlowLatticePolicy) int {
		return cmp.Or(cmp.Compare(a.Namespace, b.Namespace), cmp.Compare(a.Name, b.Name))
	})
	slices.SortFunc(o.bindings, func(a, b *v1alpha1.DeclassifierBinding) int {
		return cmp.Or(cmp.Compare(a.Namespace, b.Namespace), cmp.Compare(a.Name, b.Name))
	})
	// The newest pod has an address that two pods report.
	slices.SortFunc(o.pods, func(a, b *corev1.Pod) int {
		return cmp.Or(a.CreationTimestamp.Compare(b.CreationTimestamp.Time), cmp.Compare(a.UID, b.UID))
	})
	return o, errors.Join(errs[:]...)
}

// build returns the state for the objects in the cache.
func (b *stateBuilder) build(ctx context.Context, now time.Time) (*state, error) {
	o, err := b.listObjects(ctx)
	if err != nil {
		return nil, err
	}
	secrets, err := b.listSecrets(ctx)
	if err != nil {
		return nil, err
	}
	own, err := b.readOwnSecrets(ctx, secrets)
	if err != nil {
		return nil, err
	}
	dictionary, stored, err := b.dictionary(ctx, own.dictionary)
	if err != nil {
		return nil, err
	}
	faults := map[string]string{}
	claims, err := b.listClaims(ctx, dictionary, faults)
	if err != nil {
		return nil, err
	}

	next := &state{version: 1, nodes: map[string]*segment{}, known: o.nodes}
	if b.prev != nil {
		next.version = b.prev.version + 1
	}
	p := &pass{
		b:          b,
		in:         o,
		dictionary: dictionary,
		record:     own.dictionary,
		report:     report{stored: stored},
		secrets:    secretLabels(secrets, dictionary, faults),
		claims:     claims,
		resolved:   b.resolve(o),
		sets:       map[string]*compiled{},
		pods:       make(map[types.UID]*podResources, len(b.pods)),
		peers:      map[netip.Addr]*pb.Resource{},
		intercept:  map[string]struct{}{},
		global:     map[string]*pb.Resource{},
		gateway:    map[string]*pb.Resource{},
		nodes:      map[string]map[string]*pb.Resource{},
	}
	if !maps.Equal(p.secrets, b.secrets) || !maps.Equal(p.claims, b.claims) {
		b.pods = nil
	}
	p.addCommon(now)
	p.addBindings()
	p.addNamespaces()
	p.addPods()
	p.addServices()

	next.authorities = own.authorities
	maps.Copy(p.global, own.geneveResources())
	if len(own.interception) > 0 {
		ca := signer(own.interception, now)
		for node := range p.intercept {
			p.nodes[node][interceptionResource] = &pb.Resource{Name: interceptionResource, Kind: &pb.Resource_InterceptionCa{
				InterceptionCa: &pb.InterceptionCA{CertificatePem: ca.certPEM, KeyPem: ca.keyPEM},
			}}
		}
	}
	next.report = p.report

	if b.prev == nil {
		b.prev = &state{}
	}
	segmentOf := func(prev *segment, resources map[string]*pb.Resource) *segment {
		intern(prev.all(), resources)
		return prev.next(next.version, resources)
	}
	next.global = segmentOf(b.prev.global, p.global)
	next.gateway = segmentOf(b.prev.gateway, p.gateway)
	for name, resources := range p.nodes {
		next.nodes[name] = segmentOf(b.prev.nodes[name], resources)
	}
	b.prev, b.compiled = next, p.sets
	b.pods, b.secrets, b.claims = p.pods, p.secrets, p.claims
	b.logFaults(faults)
	policySets.Set(float64(len(p.sets)))
	rejected := 0
	for i := range next.report.policies {
		if len(next.report.policies[i].faults()) > 0 {
			rejected++
		}
	}
	rejectedPolicies.Set(float64(rejected))
	return next, nil
}

// errDictionaryNotStored delays the state. A state without the compartments would
// give pods labels that are too strict, and a label cannot become weaker.
var errDictionaryNotStored = errors.New("the leader did not store the epochs of the dictionary yet")

// dictionary returns the dictionary that applies. It is nil if there is no object.
func (b *stateBuilder) dictionary(ctx context.Context, record dictionaryRecord) (*v1alpha1.CompartmentDictionary, *dictionaryReport, error) {
	object := &v1alpha1.CompartmentDictionary{}
	if err := b.cached.Get(ctx, types.NamespacedName{Name: v1alpha1.DictionaryName}, object); apierrors.IsNotFound(err) {
		return nil, nil, nil
	} else if err != nil {
		return nil, nil, fmt.Errorf("reading the dictionary: %w", err)
	}
	if record.Current == nil {
		return nil, nil, errDictionaryNotStored
	}
	applied := record.apply(object)
	next, err := record.accept(object.Spec)
	if !equality.Semantic.DeepEqual(next, record) {
		return applied, nil, nil
	}
	return applied, &dictionaryReport{object, record, err}, nil
}

func (b *stateBuilder) logFaults(faults map[string]string) {
	for name, message := range faults {
		if b.faults[name] != message {
			slog.Warn(message)
		}
	}
	b.faults = faults
}

func (b *stateBuilder) listSecrets(ctx context.Context) ([]metav1.PartialObjectMetadata, error) {
	l := &metav1.PartialObjectMetadataList{}
	l.SetGroupVersionKind(corev1.SchemeGroupVersion.WithKind("SecretList"))
	if err := b.cached.List(ctx, l, client.UnsafeDisableDeepCopy); err != nil {
		return nil, fmt.Errorf("listing the metadata of Secrets: %w", err)
	}
	return l.Items, nil
}

func secretLabels(secrets []metav1.PartialObjectMetadata, d *v1alpha1.CompartmentDictionary, faults map[string]string) objectLabels {
	out := objectLabels{}
	for i := range secrets {
		o := &secrets[i]
		source := "secret/" + o.Namespace + "/" + o.Name
		label, found, err := annotatedLabel(o, d, source)
		if err != nil {
			faults[source] = err.Error()
		}
		if found {
			out[client.ObjectKeyFromObject(o)] = label
		}
	}
	return out
}

func (b *stateBuilder) listClaims(ctx context.Context, d *v1alpha1.CompartmentDictionary, faults map[string]string) (map[types.NamespacedName]claim, error) {
	items, err := list(ctx, b.cached, &corev1.PersistentVolumeClaimList{}, func(l *corev1.PersistentVolumeClaimList) []corev1.PersistentVolumeClaim { return l.Items })
	if err != nil {
		return nil, err
	}
	out := make(map[types.NamespacedName]claim, len(items))
	for _, o := range items {
		source := "persistentvolumeclaim/" + o.Namespace + "/" + o.Name
		label, found, err := annotatedLabel(o, d, source)
		if err != nil {
			faults[source] = err.Error()
		}
		if found {
			out[client.ObjectKeyFromObject(o)] = claim{o.Spec.VolumeName, label}
		}
	}
	return out, nil
}

// resolve returns the addresses of the Services that policies refer to.
func (b *stateBuilder) resolve(o objects) map[types.NamespacedName]policy.Service {
	referenced := map[types.NamespacedName]struct{}{}
	for _, p := range o.policies {
		for _, name := range policy.References(p, b.settings.ClusterDomain) {
			referenced[name] = struct{}{}
		}
	}
	var nodes []netip.Addr
	for _, n := range o.nodes {
		for _, a := range n.Status.Addresses {
			if addr, err := netip.ParseAddr(a.Address); err == nil {
				nodes = append(nodes, addr.Unmap())
			}
		}
	}
	out := make(map[types.NamespacedName]policy.Service, len(referenced))
	for _, s := range o.services {
		name := client.ObjectKeyFromObject(s)
		if _, ok := referenced[name]; ok {
			out[name] = policy.ResolveService(s, o.slices[name], nodes)
		}
	}
	return out
}

// pass has the data of one build.
type pass struct {
	b          *stateBuilder
	in         objects
	dictionary *v1alpha1.CompartmentDictionary
	record     dictionaryRecord
	secrets    objectLabels
	claims     map[types.NamespacedName]claim
	resolved   map[types.NamespacedName]policy.Service

	report    report
	sets      map[string]*compiled
	pods      map[types.UID]*podResources
	granted   map[string]*bindingReport
	peers     map[netip.Addr]*pb.Resource
	intercept map[string]struct{} // nodes that need the interception CA

	global  map[string]*pb.Resource
	gateway map[string]*pb.Resource
	nodes   map[string]map[string]*pb.Resource
}

// addCommon adds the resources that do not depend on pods.
func (s *pass) addCommon(now time.Time) {
	add := func(gateway bool, r *pb.Resource) {
		s.global[r.Name] = r
		if gateway {
			s.gateway[r.Name] = r
		}
	}
	internal := make([]string, 0, len(s.b.settings.InternalCIDRs))
	for _, block := range s.b.settings.InternalCIDRs {
		internal = append(internal, block.String())
	}
	add(false, &pb.Resource{Name: "settings", Kind: &pb.Resource_Settings{Settings: &pb.Settings{
		TrustDomain: s.b.opts.TrustDomain, ClusterDomain: s.b.settings.ClusterDomain, InternalCidrs: internal,
	}}})
	if s.dictionary != nil {
		add(true, s.record.resource())
	}
	for _, n := range s.in.flowNodes {
		for _, k := range n.Status.Keys {
			if r := keyResource(n.Name, k); k.NotAfter.After(now) {
				add(true, r)
			}
		}
	}
	for _, p := range s.in.policies {
		selector, err := metav1.LabelSelectorAsSelector(&p.Spec.WorkloadSelector)
		if err != nil {
			selector = labels.Everything() // The lint reports the error.
		}
		s.report.policies = append(s.report.policies, policyReport{object: p, selector: selector})
	}
}

// addBindings computes the effective transform of each binding.
func (s *pass) addBindings() {
	grants := map[string]v1alpha1.Transform{}
	if s.dictionary != nil {
		for _, g := range s.dictionary.Spec.DeclassifierGrants {
			grants[g.Namespace] = g.Transform
		}
	}
	accounts := map[types.NamespacedName]string{}
	s.granted = map[string]*bindingReport{}
	for _, b := range s.in.bindings {
		r := bindingReport{object: b}
		account := types.NamespacedName{Namespace: b.Namespace, Name: b.Spec.WorkloadSelector.ServiceAccountName}
		grant, granted := grants[b.Namespace]
		switch other, taken := accounts[account]; {
		case taken:
			r.reason = "ServiceAccountConflict"
			r.message = fmt.Sprintf("the binding %s has the same serviceAccountName", other)
		case !granted:
			r.reason = "NoGrant"
			r.message = "the CompartmentDictionary has no grant for this namespace"
		default:
			accounts[account] = b.Name
			r.effective, r.resource = s.effective(b, grant)
			r.reason = "Granted"
		}
		s.report.bindings = append(s.report.bindings, r)
	}
	for i := range s.report.bindings {
		if r := &s.report.bindings[i]; r.effective != nil {
			s.granted[r.name()] = r
			resource := r.asResource()
			s.gateway[resource.Name] = resource
		}
	}
}

func (r *bindingReport) asResource() *pb.Resource {
	return &pb.Resource{Name: "binding/" + r.name(), Kind: &pb.Resource_Binding{Binding: r.resource}}
}

// effective is the intersection of a binding and a grant. A compartment that is not
// in the dictionary cannot be removed.
func (s *pass) effective(b *v1alpha1.DeclassifierBinding, grant v1alpha1.Transform) (*v1alpha1.Transform, *pb.DeclassifierBinding) {
	transform := func(t v1alpha1.Transform) lattice.Transform {
		mask, _ := policy.Compartments(s.dictionary, t.RemovableCompartments)
		return lattice.Transform{MinSecrecy: uint8(t.MinSecrecyFloor), MaxIntegrity: uint8(t.MaxIntegrityUpgradeTo), Removable: mask}
	}
	limit := transform(b.Spec.PermittedTransforms).Meet(transform(grant))
	out := &v1alpha1.Transform{MaxIntegrityUpgradeTo: int32(limit.MaxIntegrity), MinSecrecyFloor: int32(limit.MinSecrecy)}
	for _, c := range s.dictionary.Spec.Compartments {
		if limit.Removable&(1<<c.BitIndex) != 0 {
			out.RemovableCompartments = append(out.RemovableCompartments, c.Name)
		}
	}
	resource := &pb.DeclassifierBinding{
		Namespace:             b.Namespace,
		Name:                  b.Name,
		ServiceAccount:        b.Spec.WorkloadSelector.ServiceAccountName,
		SpiffeId:              b.Spec.WorkloadSelector.SPIFFEID,
		MaxIntegrity:          uint32(limit.MaxIntegrity),
		MinSecrecy:            uint32(limit.MinSecrecy),
		RemovableCompartments: limit.Removable,
	}
	for _, digest := range b.Spec.WorkloadSelector.RequiredImageDigests {
		resource.ImageDigests = append(resource.ImageDigests, string(digest))
	}
	if e := b.Spec.Endpoint; e != nil {
		resource.Endpoint = fmt.Sprintf("http://%s.%s.svc.%s:%d%s", e.ServiceName, b.Namespace, s.b.settings.ClusterDomain, e.Port, e.Path)
	}
	return out, resource
}

// addNamespaces adds each policy to the gateways, and the default of each namespace
// that has a policy. A node uses the default for a new pod when the controller is not
// available.
func (s *pass) addNamespaces() {
	byNamespace := map[string][]*policyReport{}
	for i := range s.report.policies {
		r := &s.report.policies[i]
		byNamespace[r.object.Namespace] = append(byNamespace[r.object.Namespace], r)
		// A gateway has one set for each policy, so that an invalid policy does not remove
		// the guards of the others.
		set := s.compile([]*policyReport{r})
		if set.err == nil {
			s.gateway[set.resource.Name] = set.resource
		}
		r.findings = set.findings
	}
	initial := map[string]lattice.Label{}
	join := func(namespace string, l lattice.Label) {
		if _, ok := byNamespace[namespace]; ok {
			if old, ok := initial[namespace]; ok {
				l = l.Join(old)
			}
			initial[namespace] = l
		}
	}
	for name, l := range s.secrets {
		join(name.Namespace, l)
	}
	for name, c := range s.claims {
		join(name.Namespace, c.label)
	}
	for namespace, policies := range byNamespace {
		// If the set does not compile, its name is empty. The agent then does not register
		// a pod that has no resource. Without the default, it would register the pod
		// without guards.
		set := s.compile(policies)
		if set.err == nil {
			s.addSet(s.global, set)
		}
		label, ok := initial[namespace]
		if !ok {
			label = lattice.Bottom
		}
		s.global["namespace/"+namespace] = &pb.Resource{
			Name: "namespace/" + namespace,
			Kind: &pb.Resource_NamespaceDefault{NamespaceDefault: &pb.NamespaceDefault{
				Namespace: namespace, PolicySet: set.resource.GetName(), Initial: label.Proto(),
			}},
		}
	}
}

// addSet adds a policy set and its bindings to the resources of a client.
func (s *pass) addSet(resources map[string]*pb.Resource, set *compiled) {
	resources[set.resource.Name] = set.resource
	for _, name := range set.bindings {
		s.addBinding(resources, name)
	}
}

func (s *pass) addBinding(resources map[string]*pb.Resource, name string) {
	if r := s.granted[name]; r != nil {
		resources["binding/"+name] = r.asResource()
	}
}

// compile returns the policy set for policies in one namespace. It uses the result
// of the previous build if no input changed.
func (s *pass) compile(policies []*policyReport) *compiled {
	var key strings.Builder
	for _, r := range policies {
		key.WriteString(r.object.Namespace + "/" + r.object.Name + ",")
	}
	if c := s.sets[key.String()]; c != nil {
		return c
	}
	in := policy.Input{Dictionary: s.dictionary, Services: map[types.NamespacedName]policy.Service{}, Settings: s.b.settings}
	var inputs []string
	if s.dictionary != nil {
		inputs = append(inputs, fmt.Sprint(*s.record.Current))
	}
	for _, r := range policies {
		inputs = append(inputs, version(r.object))
		in.Policies = append(in.Policies, r.object)
		for _, name := range policy.References(r.object, s.b.settings.ClusterDomain) {
			if service, ok := s.resolved[name]; ok {
				in.Services[name] = service
			}
		}
	}
	c := s.b.compiled[key.String()]
	if c == nil || !slices.Equal(c.inputs, inputs) || !maps.EqualFunc(c.services, in.Services, func(a, b policy.Service) bool {
		return slices.Equal(a.Addresses, b.Addresses) && slices.Equal(a.Names, b.Names)
	}) {
		c = compileSet(in)
		c.inputs, c.services = inputs, in.Services
	}
	s.sets[key.String()] = c
	for _, r := range policies {
		switch {
		case c.err == nil || r.err != nil:
		case len(policies) == 1:
			r.err = c.err
		default: // Each policy was alone before, so this one is valid.
			r.err = fmt.Errorf("a different policy of the namespace is not valid: %w", c.err)
		}
	}
	return c
}

func version(o metav1.Object) string {
	return string(o.GetUID()) + "@" + strconv.FormatInt(o.GetGeneration(), 10)
}

func compileSet(in policy.Input) *compiled {
	defer observe(compileSeconds, time.Now())
	mode, _ := policy.Granularity(in.Policies)
	c := &compiled{lease: mode == pb.Granularity_GRANULARITY_LEASE}
	if len(in.Policies) == 1 {
		c.findings = policy.Lint(in)
	}
	set, err := policy.Compile(in)
	if err != nil {
		slog.Error("a policy is not valid, so nodes do not register its pods", "error", err)
		c.err = err
		return c
	}
	name, err := policy.Name(set)
	if err != nil {
		c.err = err
		return c
	}
	c.resource = &pb.Resource{Name: name, Kind: &pb.Resource_PolicySet{PolicySet: set}}
	for _, rule := range set.Rules {
		c.intercept = c.intercept || slices.Contains(rule.Tls, pb.TlsMode_TLS_MODE_INTERCEPT)
		for _, g := range rule.SinkGuards {
			if g.Binding != "" {
				c.bindings = append(c.bindings, g.Binding)
			}
		}
	}
	slices.Sort(c.bindings)
	c.bindings = slices.Compact(c.bindings)
	return c
}

// addPods adds each pod to its node, and each governed address to the peers.
func (s *pass) addPods() {
	byNamespace := map[string][]*policyReport{}
	for i := range s.report.policies {
		r := &s.report.policies[i]
		byNamespace[r.object.Namespace] = append(byNamespace[r.object.Namespace], r)
	}
	uids := runtimeUIDs(s.in.pods, s.in.nodes)
	geneve, enforced := map[string]bool{}, map[string]*metav1.Time{}
	for _, n := range s.in.flowNodes {
		geneve[n.Name], enforced[n.Name] = hasGeneve(n), enforcedSince(n, s.in.nodes[n.Name])
	}
	candidates := map[types.NamespacedName]string{}
	for name, r := range s.granted {
		candidates[types.NamespacedName{Namespace: r.object.Namespace, Name: r.object.Spec.WorkloadSelector.ServiceAccountName}] = name
	}
	var unconfined int
	for _, p := range s.in.pods {
		if terminated(p) {
			continue
		}
		var selected []*policyReport
		for _, r := range byNamespace[p.Namespace] {
			if r.selector.Matches(labels.Set(p.Labels)) {
				r.selected++
				selected = append(selected, r)
			}
		}
		var set *compiled
		if len(selected) > 0 {
			set = s.compile(selected)
		}
		if p.Spec.NodeName == "" {
			continue
		}
		s.addPod(p, podInput{
			version: p.ResourceVersion,
			uid:     cmp.Or(uids[p.UID], p.UID),
			binding: candidates[types.NamespacedName{Namespace: p.Namespace, Name: p.Spec.ServiceAccountName}],
			set:     set,
			geneve:  geneve[p.Spec.NodeName],
		})
		if len(selected) == 0 {
			continue
		}
		var cause string
		if class := sandbox(p, s.b.opts.NodeKernelRuntimeClasses); class != "" {
			cause = "has the runtime class " + class
		} else if s.pods[p.UID].privileged {
			cause = "has a privilege"
		} else if cause = unenforced(p, enforced[p.Spec.NodeName]); cause == "" {
			continue
		}
		unconfined++
		for _, r := range selected {
			r.unconfined = append(r.unconfined, p.Name+" "+cause)
		}
	}
	unconfinedPods.Set(float64(unconfined))
	for _, r := range s.peers {
		s.global[r.Name] = r
	}
}

// podResources has the resources of a pod and the input that they depend on.
type podResources struct {
	input      podInput
	pod        *pb.Resource
	addrs      []netip.Addr
	peers      []*pb.Resource // one for each address of a governed pod
	privileged bool
}

type podInput struct {
	version string
	uid     types.UID
	binding string
	set     *compiled // nil = no policy selects the pod
	geneve  bool      // the node of the pod reads the Geneve option
}

func (s *pass) addPod(p *corev1.Pod, in podInput) {
	pod := s.b.pods[p.UID]
	if pod == nil || pod.input != in {
		pod = s.newPod(p, in)
	}
	s.pods[p.UID] = pod
	for i, peer := range pod.peers {
		s.peers[pod.addrs[i]] = peer
	}
	if in.set != nil && in.set.err != nil {
		return // The agent uses the default of the namespace, which has no policy set.
	}
	resources := s.nodes[p.Spec.NodeName]
	if resources == nil {
		resources = map[string]*pb.Resource{}
		s.nodes[p.Spec.NodeName] = resources
	}
	resources[pod.pod.Name] = pod.pod
	if in.binding != "" {
		s.addBinding(resources, in.binding)
	}
	if in.set != nil {
		s.addSet(resources, in.set)
		if in.set.intercept {
			s.intercept[p.Spec.NodeName] = struct{}{}
		}
	}
}

func (s *pass) newPod(p *corev1.Pod, in podInput) *podResources {
	initial, volumes := podLabels(p, s.secrets, s.claims)
	pod := &pb.Pod{
		Uid:               string(in.uid),
		Namespace:         p.Namespace,
		Name:              p.Name,
		ServiceAccount:    p.Spec.ServiceAccountName,
		HostNetwork:       p.Spec.HostNetwork,
		Initial:           initial.Proto(),
		Volumes:           volumes,
		Binding:           in.binding,
		CommandOverridden: commandOverridden(p),
	}
	if in.set != nil {
		pod.PolicySet = in.set.resource.GetName()
	}
	out := &podResources{input: in, addrs: podAddrs(p), privileged: privileged(p, s.b.opts.NodeKernelRuntimeClasses)}
	for _, addr := range out.addrs {
		ip := addr.String()
		pod.Ips = append(pod.Ips, ip)
		// The address of a host-network pod is the address of the node.
		if in.set != nil && !p.Spec.HostNetwork {
			out.peers = append(out.peers, &pb.Resource{Name: "peer/" + ip, Kind: &pb.Resource_Peer{
				Peer: &pb.Peer{Ip: ip, Node: p.Spec.NodeName, LeaseScope: in.set.lease, Geneve: in.geneve},
			}})
		}
	}
	out.pod = &pb.Resource{Name: "pod/" + string(in.uid), Kind: &pb.Resource_Pod{Pod: pod}}
	return out
}

// addServices adds each Service that has a governed endpoint. The proxy selects
// the endpoint of a TCP port, because it needs the identity of the peer. For other
// protocols, the kernel needs only the addresses.
func (s *pass) addServices() {
	for _, svc := range s.in.services {
		endpointSlices := s.in.slices[client.ObjectKeyFromObject(svc)]
		frontends := policy.Frontends(svc)
		if len(frontends) == 0 || !s.anyEndpoint(endpointSlices, func(p *pb.Peer) bool { return p != nil }) {
			continue
		}
		out := &pb.Service{}
		for _, addr := range frontends {
			out.ClusterIps = append(out.ClusterIps, addr.String())
		}
		// kube-proxy replaces the source of a packet to an external address, and the
		// receiver then cannot verify the label.
		if !s.anyEndpoint(endpointSlices, func(p *pb.Peer) bool { return !p.GetGeneve() }) {
			for _, addr := range policy.ClusterIPs(svc) {
				out.GeneveIps = append(out.GeneveIps, addr.String())
			}
		}
		for _, port := range svc.Spec.Ports {
			if port.Protocol == corev1.ProtocolTCP || port.Protocol == "" {
				out.Ports = append(out.Ports, &pb.Service_Port{Port: uint32(port.Port), Endpoints: endpoints(endpointSlices, port.Name)})
			}
		}
		resource := "service/" + svc.Namespace + "/" + svc.Name
		s.global[resource] = &pb.Resource{Name: resource, Kind: &pb.Resource_Service{Service: out}}
	}
}

// anyEndpoint reports whether f is true for an endpoint of any protocol, also if it is
// not ready or terminates: kube-proxy can use it if no other is ready. The peer is nil
// if the endpoint is not a governed pod.
func (s *pass) anyEndpoint(all []*discoveryv1.EndpointSlice, f func(*pb.Peer) bool) bool {
	for _, slice := range all {
		for _, e := range slice.Endpoints {
			for _, ip := range e.Addresses {
				addr, _ := netip.ParseAddr(ip) // the zero value is not a peer
				if f(s.peers[addr.Unmap()].GetPeer()) {
					return true
				}
			}
		}
	}
	return false
}

// endpoints returns the ready endpoints of a TCP port. If there are none, it returns
// those that terminate but serve, the same as kube-proxy.
func endpoints(all []*discoveryv1.EndpointSlice, port string) []*pb.Service_Endpoint {
	var ready, serving []*pb.Service_Endpoint
	for _, slice := range all {
		for _, p := range slice.Ports {
			if p.Port == nil || value(p.Name, "") != port || value(p.Protocol, corev1.ProtocolTCP) != corev1.ProtocolTCP {
				continue
			}
			for _, e := range slice.Endpoints {
				for _, ip := range e.Addresses {
					addr, err := netip.ParseAddr(ip)
					if err != nil {
						continue
					}
					endpoint := &pb.Service_Endpoint{Ip: addr.Unmap().String(), Port: uint32(*p.Port)}
					if value(e.Conditions.Ready, true) {
						ready = append(ready, endpoint)
					} else if value(e.Conditions.Serving, false) {
						serving = append(serving, endpoint)
					}
				}
			}
		}
	}
	if len(ready) == 0 {
		ready = serving
	}
	slices.SortFunc(ready, func(a, b *pb.Service_Endpoint) int {
		return cmp.Or(cmp.Compare(a.Ip, b.Ip), cmp.Compare(a.Port, b.Port))
	})
	return slices.CompactFunc(ready, func(a, b *pb.Service_Endpoint) bool { return a.Ip == b.Ip && a.Port == b.Port })
}

func value[T any](p *T, absent T) T {
	if p == nil {
		return absent
	}
	return *p
}
