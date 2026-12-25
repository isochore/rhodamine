package policy

import (
	"errors"
	"fmt"
	"math/big"
	"math/rand/v2"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/testing/protocmp"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	pb "github.com/isochore/rhodamine/api/proto/v1alpha1"
	"github.com/isochore/rhodamine/api/v1alpha1"
	"github.com/isochore/rhodamine/pkg/lattice"
)

var testDictionary = &v1alpha1.CompartmentDictionary{Spec: v1alpha1.CompartmentDictionarySpec{
	Epoch:        1,
	Compartments: []v1alpha1.Compartment{{Name: "PII", BitIndex: 0}, {Name: "Card", BitIndex: 1}, {Name: "Keys", BitIndex: 63}},
}}

func newPolicy(name string, sources []v1alpha1.Source, guards ...v1alpha1.SinkGuard) *v1alpha1.FlowLatticePolicy {
	return &v1alpha1.FlowLatticePolicy{
		ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: name},
		Spec:       v1alpha1.FlowLatticePolicySpec{Sources: sources, SinkGuards: guards},
	}
}

func settings() Settings {
	return Settings{
		ClusterDomain: "cluster.local",
		InternalCIDRs: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("fc00::/7")},
	}
}

func mustCompile(t *testing.T, in Input) *pb.PolicySet {
	t.Helper()
	set, err := Compile(in)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	return set
}

// lookup does the longest-prefix match of the kernel in one port space.
func lookup(set *pb.PolicySet, addr netip.Addr, s space) *pb.Rule {
	var best *pb.Prefix
	for _, p := range set.Prefixes {
		prefix := netip.PrefixFrom(netip.AddrFrom16([16]byte(p.Address)), int(p.Length))
		if p.Port == uint32(s.port) && p.Protocol == uint32(s.protocol) &&
			prefix.Contains(netip.AddrFrom16(addr.As16())) && (best == nil || p.Length > best.Length) {
			best = p
		}
	}
	if best == nil {
		return nil
	}
	return set.Rules[best.Rule-1]
}

// result is the effect of a flow, in the form that the kernel and the proxy use.
type result struct {
	Source   lattice.Label
	Guards   [4]lattice.Guard
	Items    []string
	TLS      []pb.TlsMode
	Redirect bool
	FailOpen bool
}

func newResult() result {
	r := result{Source: lattice.Bottom, FailOpen: true}
	for i := range r.Guards {
		r.Guards[i] = lattice.Unguarded
	}
	return r
}

func (r *result) finish() {
	slices.Sort(r.Items)
	r.Items = slices.Compact(r.Items)
	slices.Sort(r.TLS)
	r.TLS = slices.Compact(r.TLS)
	r.FailOpen = r.FailOpen && r.Redirect
}

func (r *result) add(t *testing.T, rule *pb.Rule) {
	if rule == nil {
		return
	}
	source, err := lattice.LabelFromProto(rule.Source)
	if err != nil {
		t.Fatal(err)
	}
	r.Source = r.Source.Join(source)
	for i, g := range []*pb.Guard{rule.Enforce, rule.Audit, rule.OpaqueEnforce, rule.OpaqueAudit} {
		guard, err := lattice.GuardFromProto(g)
		if err != nil {
			t.Fatal(err)
		}
		r.Guards[i] = r.Guards[i].Meet(guard)
	}
	r.Items = append(r.Items, rule.Sources...)
	for _, g := range rule.SinkGuards {
		r.Items = append(r.Items, g.Name)
	}
	r.TLS = append(r.TLS, rule.Tls...)
	r.Redirect = r.Redirect || rule.Redirect
	r.FailOpen = r.FailOpen && (rule.FailOpen || !rule.Redirect)
}

func (r *result) addTLS(d v1alpha1.Destination) {
	if d.TLS != nil {
		r.TLS = append(r.TLS, map[v1alpha1.TLSMode]pb.TlsMode{
			v1alpha1.TLSOriginate: pb.TlsMode_TLS_MODE_ORIGINATE,
			v1alpha1.TLSIntercept: pb.TlsMode_TLS_MODE_INTERCEPT,
		}[d.TLS.Mode])
	}
}

// direct evaluates each source and each guard, without prefixes.
func direct(in Input, addr netip.Addr, s space) result {
	out := newResult()
	matched := false
	lease := in.Policies[0].Spec.GranularityMode == v1alpha1.ContextLeaseScope
	external, explicit := lattice.Bottom, false
	for _, p := range in.Policies {
		if d := p.Spec.DefaultExternalLabel; d != nil {
			external, explicit = external.Join(directLabel(*d, "external")), true
		}
		for _, src := range p.Spec.Sources {
			if !directMatch(in, src.Match, addr, s) {
				continue
			}
			name := fmt.Sprintf("ns/%s/%s", p.Name, src.Name)
			out.Source = out.Source.Join(directLabel(src.ApplyLabel, name))
			out.Items = append(out.Items, name)
			out.addTLS(src.Match)
			blocks := src.Match
			blocks.KubernetesService = nil
			matched = matched || len(blocks.Ports) == 0 && directMatch(in, blocks, addr, s)
			if lease || src.Match.TLS != nil || src.Match.Protocol != "" {
				out.Redirect, out.FailOpen = true, false
			}
		}
		for _, g := range p.Spec.SinkGuards {
			if !directMatch(in, g.Target, addr, s) {
				continue
			}
			out.Items = append(out.Items, fmt.Sprintf("ns/%s/%s", p.Name, g.Name))
			out.addTLS(g.Target)
			bounds := lattice.Guard{
				MaxSecrecy:          uint8(g.Bounds.MaxSecrecyTier),
				MinIntegrity:        uint8(g.Bounds.MinIntegrityTier),
				AllowedCompartments: directLabel(v1alpha1.LatticeLabel{Compartments: g.Bounds.AllowedCompartments}, "").Compartments,
			}
			mode := 0
			if p.Spec.EnforcementMode == v1alpha1.Audit {
				mode = 1
			}
			out.Guards[2+mode] = out.Guards[2+mode].Meet(bounds)
			l7 := len(g.Target.HTTPMethods) > 0 || g.OnViolation.Action == v1alpha1.RedirectToDeclassifier
			if !l7 && !lease {
				out.Guards[mode] = out.Guards[mode].Meet(bounds)
			}
			if lease || l7 || g.Target.TLS != nil || g.Target.Protocol != "" {
				out.Redirect = true
				originate := g.Target.TLS != nil && g.Target.TLS.Mode == v1alpha1.TLSOriginate
				out.FailOpen = out.FailOpen && g.FailureMode == v1alpha1.FailOpenWithAlert && !originate && (l7 || !lease)
			}
		}
	}
	internal := slices.ContainsFunc(in.Settings.InternalCIDRs, func(b netip.Prefix) bool { return b.Contains(addr) })
	if !matched && !internal {
		if !explicit {
			external = directLabel(v1alpha1.LatticeLabel{}, "external")
		}
		out.Source = out.Source.Join(external)
		out.Items = append(out.Items, "external")
		if lease {
			out.Redirect, out.FailOpen = true, false
		}
	}
	out.finish()
	return out
}

func directLabel(l v1alpha1.LatticeLabel, name string) lattice.Label {
	out := lattice.Label{Secrecy: uint8(l.SecrecyTier), Integrity: uint8(l.IntegrityTier), Lineage: lattice.Lineage(name)}
	for _, c := range l.Compartments {
		out.Compartments |= map[v1alpha1.CompartmentName]uint64{"PII": 1, "Card": 2, "Keys": 1 << 63}[c]
	}
	return out
}

func directMatch(in Input, d v1alpha1.Destination, addr netip.Addr, s space) bool {
	anyOf := func(blocks []v1alpha1.CIDR) bool {
		return slices.ContainsFunc(blocks, func(b v1alpha1.CIDR) bool { return netip.MustParsePrefix(string(b)).Contains(addr) })
	}
	inPorts := s.protocol != protoSCTP && slices.Contains(d.Ports, int32(s.port))
	if (len(d.Ports) == 0 || inPorts) && anyOf(d.CIDRBlocks) && !anyOf(d.ExcludeCIDRs) {
		return true
	}
	if d.KubernetesService == nil {
		return false
	}
	service := in.Services[types.NamespacedName{Namespace: "ns", Name: d.KubernetesService.Name}]
	return slices.ContainsFunc(service.Ports, func(p ServicePort) bool {
		return p.Number == s.port && p.Protocol == s.protocol && slices.ContainsFunc(service.Groups[p.Group], func(q netip.Prefix) bool { return q.Contains(addr) }) &&
			(len(d.Ports) == 0 || slices.Contains(d.Ports, int32(p.Service)))
	})
}

// generator makes values from small ranges, so that the parts of a policy overlap.
type generator struct{ *rand.Rand }

func pick[T any](g generator, values ...T) T { return values[g.IntN(len(values))] }

func (g generator) addr() netip.Addr {
	if g.IntN(3) == 0 {
		return netip.AddrFrom16([16]byte{pick[byte](g, 0, 0x20, 0xfd), 15: byte(g.IntN(16))})
	}
	return netip.AddrFrom4([4]byte{pick[byte](g, 10, 10, 11, 203), 0, 0, byte(g.IntN(16))})
}

func (g generator) block() v1alpha1.CIDR {
	addr := g.addr()
	bits := pick(g, 0, 1, 7, 8, addr.BitLen()-4, addr.BitLen()-3, addr.BitLen()-2, addr.BitLen()-1, addr.BitLen())
	return v1alpha1.CIDR(netip.PrefixFrom(addr, bits).Masked().String())
}

func many[T any](g generator, limit int, next func() T) []T {
	var out []T
	for range g.IntN(limit + 1) {
		out = append(out, next())
	}
	return out
}

func (g generator) port() int32 { return pick[int32](g, 80, 443, 9092) }

func (g generator) destination() v1alpha1.Destination {
	d := v1alpha1.Destination{
		CIDRBlocks:   many(g, 3, g.block),
		ExcludeCIDRs: many(g, 3, g.block),
	}
	if g.IntN(2) == 0 {
		d.Ports = many(g, 2, g.port)
	}
	if g.IntN(4) == 0 {
		d.KubernetesService = &v1alpha1.ServiceReference{Name: pick(g, "a", "b", "absent")}
	}
	if g.IntN(6) == 0 {
		d.TLS = &v1alpha1.TLSOptions{Mode: pick(g, v1alpha1.TLSOriginate, v1alpha1.TLSIntercept)}
	}
	if g.IntN(6) == 0 && (d.TLS == nil || d.TLS.Mode != v1alpha1.TLSOriginate) {
		d.Protocol = v1alpha1.ProtocolKafka
	}
	return d
}

func (g generator) tier() int32 { return pick[int32](g, 0, 64, 128, 192, 255) }

func (g generator) compartments() []v1alpha1.CompartmentName {
	return many(g, 2, func() v1alpha1.CompartmentName { return pick[v1alpha1.CompartmentName](g, "PII", "Card", "Keys") })
}

func (g generator) label() v1alpha1.LatticeLabel {
	return v1alpha1.LatticeLabel{SecrecyTier: g.tier(), IntegrityTier: g.tier(), Compartments: g.compartments()}
}

func (g generator) policy(i int) *v1alpha1.FlowLatticePolicy {
	p := newPolicy(fmt.Sprintf("p%d", i), nil)
	p.Spec.EnforcementMode = pick(g, v1alpha1.Audit, v1alpha1.Enforce)
	if g.IntN(3) == 0 {
		label := g.label()
		p.Spec.DefaultExternalLabel = &label
	}
	for j := range g.IntN(4) {
		p.Spec.Sources = append(p.Spec.Sources, v1alpha1.Source{
			Name: v1alpha1.ItemName(fmt.Sprintf("s%d", j)), Match: g.destination(), ApplyLabel: g.label(),
		})
	}
	for j := range g.IntN(4) {
		guard := v1alpha1.SinkGuard{
			Name:        v1alpha1.ItemName(fmt.Sprintf("g%d", j)),
			Target:      g.destination(),
			Bounds:      v1alpha1.LatticeBounds{MaxSecrecyTier: g.tier(), MinIntegrityTier: g.tier(), AllowedCompartments: g.compartments()},
			FailureMode: pick(g, v1alpha1.FailClosed, v1alpha1.FailOpenWithAlert),
		}
		if g.IntN(3) == 0 {
			guard.Target.HTTPMethods = []v1alpha1.HTTPMethod{"POST"}
		}
		if g.IntN(4) == 0 {
			guard.OnViolation = v1alpha1.ViolationResponse{Action: v1alpha1.RedirectToDeclassifier, DeclassifierBindingRef: "b"}
		}
		p.Spec.SinkGuards = append(p.Spec.SinkGuards, guard)
	}
	return p
}

func (g generator) service() Service {
	prefix := func() netip.Prefix {
		addr := g.addr()
		return netip.PrefixFrom(addr, addr.BitLen()-pick(g, 0, 0, 0, 2, 4)).Masked()
	}
	s := Service{Groups: [][]netip.Prefix{many(g, 3, prefix), many(g, 3, prefix)}}
	s.Ports = many(g, 6, func() ServicePort {
		return ServicePort{uint16(g.port()), uint16(g.port()), pick[uint8](g, protoTCP, protoUDP), g.IntN(2)}
	})
	slices.SortFunc(s.Ports, func(a, b ServicePort) int { return int(a.Service) - int(b.Service) })
	return s
}

// The longest-prefix match on the compiled rules gives the same result as the
// evaluation of each source and each guard.
func TestCompileEqualsDirectEvaluation(t *testing.T) {
	for seed := range uint64(1000) {
		g := generator{rand.New(rand.NewPCG(seed, 0))}
		in := Input{
			Dictionary: testDictionary,
			Settings:   settings(),
			Services: map[types.NamespacedName]Service{
				{Namespace: "ns", Name: "a"}: g.service(),
				{Namespace: "ns", Name: "b"}: g.service(),
			},
		}
		for i := range 1 + g.IntN(3) {
			p := g.policy(i)
			if seed%2 == 1 {
				p.Spec.GranularityMode = v1alpha1.ContextLeaseScope
			}
			in.Policies = append(in.Policies, p)
		}
		set := mustCompile(t, in)

		addrs := many(g, 40, g.addr)
		for _, p := range set.Prefixes {
			addrs = append(addrs, netip.AddrFrom16([16]byte(p.Address)).Unmap())
		}
		for _, addr := range addrs {
			for _, s := range []space{{80, protoTCP}, {443, protoUDP}, {9092, protoTCP}, {7, protoTCP}, {80, protoSCTP}} {
				got := newResult()
				got.add(t, lookup(set, addr, space{}))
				got.add(t, lookup(set, addr, s))
				got.finish()
				if diff := cmp.Diff(direct(in, addr, s), got); diff != "" {
					t.Fatalf("seed %d, %v port %v: compiled rules differ from the direct evaluation (-want +got):\n%s", seed, addr, s, diff)
				}
			}
		}
		checkMinimal(t, seed, set)
		if got, limit := len(set.Prefixes)+len(set.Fqdns), SizeOf(in).Entries; got > limit {
			t.Fatalf("seed %d: the set has %d entries, more than the calculated size %d", seed, got, limit)
		}

		shuffled := in
		shuffled.Policies = slices.Clone(in.Policies)
		slices.Reverse(shuffled.Policies)
		if diff := cmp.Diff(set, mustCompile(t, shuffled), protocmp.Transform()); diff != "" {
			t.Fatalf("seed %d: the result depends on the order of the policies:\n%s", seed, diff)
		}
	}
}

// A compromised node can report false addresses. They must not remove a rule or make it weaker.
func TestAddressesOnlyAddRules(t *testing.T) {
	for seed := range uint64(1000) {
		g := generator{rand.New(rand.NewPCG(seed, 1))}
		in := Input{Dictionary: testDictionary, Settings: settings(), Policies: []*v1alpha1.FlowLatticePolicy{g.policy(0), g.policy(1)}}
		compile := func(service Service) *pb.PolicySet {
			in.Services = map[types.NamespacedName]Service{{Namespace: "ns", Name: "a"}: service}
			return mustCompile(t, in)
		}
		service := g.service()
		before := compile(service)
		for i := range service.Groups {
			service.Groups[i] = append(service.Groups[i], hostPrefixes(many(g, 3, g.addr))...)
		}
		after := compile(service)
		for _, addr := range many(g, 40, g.addr) {
			for _, s := range []space{{80, protoTCP}, {443, protoUDP}, {9092, protoTCP}} {
				got, want := newResult(), newResult()
				for _, sp := range []space{{}, s} {
					got.add(t, lookup(after, addr, sp))
					want.add(t, lookup(after, addr, sp))
					want.add(t, lookup(before, addr, sp))
				}
				got.finish()
				want.finish()
				if diff := cmp.Diff(want, got); diff != "" {
					t.Fatalf("seed %d, %v port %v: more addresses removed a part of the rules (-want +got):\n%s", seed, addr, s, diff)
				}
			}
		}
	}
}

// checkMinimal fails if a prefix has the same rule as the next wider prefix.
func checkMinimal(t *testing.T, seed uint64, set *pb.PolicySet) {
	t.Helper()
	for i, rule := range set.Rules {
		if int(rule.Index) != i+1 {
			t.Fatalf("seed %d: rules[%d].index = %d, want %d", seed, i, rule.Index, i+1)
		}
	}
	for _, p := range set.Prefixes {
		var wider *pb.Prefix
		addr := netip.AddrFrom16([16]byte(p.Address))
		for _, q := range set.Prefixes {
			if q.Port == p.Port && q.Protocol == p.Protocol && q.Length < p.Length && (wider == nil || q.Length > wider.Length) &&
				netip.PrefixFrom(netip.AddrFrom16([16]byte(q.Address)), int(q.Length)).Contains(addr) {
				wider = q
			}
		}
		if wider != nil && wider.Rule == p.Rule {
			t.Fatalf("seed %d: %v/%d has the same rule as %d bits", seed, addr, p.Length, wider.Length)
		}
	}
}

func cidrs(blocks ...v1alpha1.CIDR) v1alpha1.Destination {
	return v1alpha1.Destination{CIDRBlocks: blocks}
}

func guard(name v1alpha1.ItemName, target v1alpha1.Destination) v1alpha1.SinkGuard {
	return v1alpha1.SinkGuard{Name: name, Target: target, Bounds: v1alpha1.LatticeBounds{MaxSecrecyTier: 64}}
}

func source(name v1alpha1.ItemName, match v1alpha1.Destination, label v1alpha1.LatticeLabel) v1alpha1.Source {
	return v1alpha1.Source{Name: name, Match: match, ApplyLabel: label}
}

func TestIPv6BlockDoesNotMatchIPv4(t *testing.T) {
	set := mustCompile(t, Input{Policies: []*v1alpha1.FlowLatticePolicy{newPolicy("p", nil, guard("v6", cidrs("::/0")))}, Settings: settings()})
	if rule := lookup(set, netip.MustParseAddr("203.0.113.7"), space{}); rule.GetEnforce() != nil {
		t.Errorf("an IPv4 address has the guard of ::/0: %v", rule)
	}
	if rule := lookup(set, netip.MustParseAddr("2001:db8::1"), space{}); rule.GetEnforce() == nil {
		t.Error("an IPv6 address does not have the guard of ::/0")
	}
	if got := set.Rules[set.ExternalRule-1]; got.Enforce != nil || len(got.Sources) != 1 {
		t.Errorf("external rule = %v, want only the default external label", got)
	}
}

// A block in the mapped form is an IPv4 block.
func TestMappedBlock(t *testing.T) {
	set := mustCompile(t, Input{Policies: []*v1alpha1.FlowLatticePolicy{newPolicy("p", nil, guard("g", cidrs("::ffff:203.0.113.0/120")))}, Settings: settings()})
	if rule := lookup(set, netip.MustParseAddr("203.0.113.7"), space{}); rule.GetEnforce() == nil {
		t.Errorf("rule = %v, want the guard", rule)
	}
}

func TestExternalRule(t *testing.T) {
	target := cidrs("0.0.0.0/0")
	target.ExcludeCIDRs = []v1alpha1.CIDR{"8.0.0.0/8"}
	set := mustCompile(t, Input{Policies: []*v1alpha1.FlowLatticePolicy{newPolicy("p", nil, guard("egress", target))}, Settings: settings()})
	if got := set.Rules[set.ExternalRule-1].SinkGuards; len(got) != 1 || got[0].Name != "ns/p/egress" {
		t.Errorf("guards of the external rule = %v, want ns/p/egress", got)
	}

	all := Settings{InternalCIDRs: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}}
	if set = mustCompile(t, Input{Policies: []*v1alpha1.FlowLatticePolicy{newPolicy("p", nil)}, Settings: all}); set.ExternalRule != 0 {
		t.Errorf("external rule = %d, want 0", set.ExternalRule)
	}
}

func TestNames(t *testing.T) {
	label := v1alpha1.LatticeLabel{SecrecyTier: 128, IntegrityTier: 128}
	withPorts := v1alpha1.Destination{DNSPatterns: []v1alpha1.DNSPattern{"api.example.com"}, Ports: []int32{443}}
	set := mustCompile(t, Input{
		Settings: settings(),
		Services: map[types.NamespacedName]Service{
			{Namespace: "tools", Name: "scraper"}: {Groups: [][]netip.Prefix{{netip.MustParsePrefix("10.1.0.1/32")}}, Ports: []ServicePort{{80, 80, protoTCP, 0}, {81, 81, protoTCP, 0}}},
			{Namespace: "ns", Name: "partner"}:    {Names: []string{"partner.example.net"}},
		},
		Policies: []*v1alpha1.FlowLatticePolicy{newPolicy("p", []v1alpha1.Source{
			source("wide", v1alpha1.Destination{DNSPatterns: []v1alpha1.DNSPattern{"*.example.com"}}, label),
			source("narrow", v1alpha1.Destination{DNSPatterns: []v1alpha1.DNSPattern{"*.eu.example.com", "eu.example.com"}}, label),
			source("port", withPorts, label),
			source("mcp", v1alpha1.Destination{MCPServers: []v1alpha1.MCPServer{
				"mcp://scraper.tools.svc:80", "mcp://mcp.example.org:8443", "mcp://192.0.2.9", "mcp://scraper.tools.svc.cluster.local:81",
			}}, label),
			source("external-name", v1alpha1.Destination{KubernetesService: &v1alpha1.ServiceReference{Name: "partner"}}, label),
		})},
	})
	got := map[string][]string{}
	for _, f := range set.Fqdns {
		got[fmt.Sprintf("%s:%d/%d", f.Pattern, f.Port, f.Protocol)] = set.Rules[f.Rule-1].Sources
	}
	want := map[string][]string{
		"*.example.com:0/0":       {"ns/p/wide"},
		"*.eu.example.com:0/0":    {"ns/p/wide", "ns/p/narrow"},
		"eu.example.com:0/0":      {"ns/p/wide", "ns/p/narrow"},
		"api.example.com:443/6":   {"ns/p/port"},
		"api.example.com:443/17":  {"ns/p/port"},
		"mcp.example.org:8443/6":  {"ns/p/mcp"},
		"mcp.example.org:8443/17": {"ns/p/mcp"},
		"partner.example.net:0/0": {"ns/p/external-name"},
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("names (-want +got):\n%s", diff)
	}
	for _, tt := range []struct {
		addr string
		s    space
	}{{"10.1.0.1", space{80, protoTCP}}, {"10.1.0.1", space{81, protoTCP}}, {"192.0.2.9", space{}}} {
		rule := lookup(set, netip.MustParseAddr(tt.addr), tt.s)
		if !slices.Equal(rule.GetSources(), []string{"ns/p/mcp"}) || !rule.GetRedirect() {
			t.Errorf("rule of %s %v = %v, want the source ns/p/mcp with a redirect", tt.addr, tt.s, rule)
		}
	}
}

// A name has the items of all wildcards that include it.
func TestGuardedNames(t *testing.T) {
	names := func(names ...v1alpha1.DNSPattern) v1alpha1.Destination {
		return v1alpha1.Destination{DNSPatterns: names}
	}
	p := newPolicy("p", []v1alpha1.Source{source("s", names("read.example.com"), v1alpha1.LatticeLabel{})},
		guard("g", names("*.example.com", "write.example.com")))
	set := mustCompile(t, Input{Policies: []*v1alpha1.FlowLatticePolicy{p}, Settings: settings()})
	got := map[string]bool{}
	for _, f := range set.Fqdns {
		got[f.Pattern] = f.Guarded
	}
	want := map[string]bool{"*.example.com": false, "read.example.com": false, "write.example.com": true}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("guarded names (-want +got):\n%s", diff)
	}
}

// The last pattern that matches a claim has all guards for it.
func TestClaims(t *testing.T) {
	claims := func(name v1alpha1.ItemName, secrecy int32, patterns ...v1alpha1.ClaimPattern) v1alpha1.SinkGuard {
		g := guard(name, v1alpha1.Destination{PersistentVolumeClaims: patterns})
		g.Bounds = v1alpha1.LatticeBounds{MaxSecrecyTier: secrecy}
		return g
	}
	audit := newPolicy("b", nil, claims("audit", 5, "data-db-0"))
	audit.Spec.EnforcementMode = v1alpha1.Audit
	for _, scope := range []v1alpha1.GranularityMode{v1alpha1.SandboxScope, v1alpha1.ContextLeaseScope} {
		p := newPolicy("a", nil, claims("wide", 50, "data*"), claims("exact", 60, "data", "reports"), claims("narrow", 40, "data-db-*"), guard("egress", cidrs("0.0.0.0/0")))
		p.Spec.GranularityMode, audit.Spec.GranularityMode = scope, scope
		set := mustCompile(t, Input{Policies: []*v1alpha1.FlowLatticePolicy{p, audit}, Settings: settings()})
		got := map[string]string{}
		for _, name := range []string{"data", "data-web", "data-db-0", "data-db-1", "reports", "other"} {
			var rule *pb.Rule
			for _, c := range set.Claims {
				if prefix, wildcard := strings.CutSuffix(c.Pattern, "*"); prefix == name || wildcard && strings.HasPrefix(name, prefix) {
					rule = set.Rules[c.Rule-1]
				}
			}
			for _, g := range rule.GetSinkGuards() {
				got[name] += g.Name + " "
			}
			for _, g := range []*pb.Guard{rule.GetOpaqueEnforce(), rule.GetOpaqueAudit()} {
				if g != nil {
					got[name] += fmt.Sprint(g.MaxSecrecy, " ")
				}
			}
		}
		want := map[string]string{
			"data": "ns/a/wide ns/a/exact 50 ", "data-web": "ns/a/wide 50 ", "data-db-0": "ns/a/wide ns/a/narrow ns/b/audit 40 5 ",
			"data-db-1": "ns/a/wide ns/a/narrow 40 ", "reports": "ns/a/exact 60 ",
		}
		if diff := cmp.Diff(want, got); diff != "" {
			t.Errorf("%s: guards of the claims (-want +got):\n%s", scope, diff)
		}
	}
}

func TestClaimRuleNumber(t *testing.T) {
	claims := guard("data", v1alpha1.Destination{PersistentVolumeClaims: []v1alpha1.ClaimPattern{"data"}})
	number := func(guards ...v1alpha1.SinkGuard) uint32 {
		p := newPolicy("a", nil, append(guards, claims)...)
		return mustCompile(t, Input{Policies: []*v1alpha1.FlowLatticePolicy{p}, Settings: settings()}).Claims[0].Rule
	}
	if before, after := number(), number(guard("egress", cidrs("192.0.2.0/24"))); before != after {
		t.Errorf("a different destination changes the number of the rule from %d to %d", before, after)
	}
}

// Only the proxy sets a credential, and only at an address that identifies the server.
func TestCredential(t *testing.T) {
	names := []string{"a.data", "a.data.svc", "a.data.svc.cluster.local"}
	in := Input{Settings: settings(), Services: map[types.NamespacedName]Service{{Namespace: "data", Name: "a"}: {
		Groups: [][]netip.Prefix{{netip.MustParsePrefix("10.2.0.1/32")}}, Ports: []ServicePort{{80, 80, protoTCP, 0}}, Names: []string{"lb.example.com"},
	}}}
	in.Settings.ClusterDomain = "cluster.local"
	bounds := lattice.Guard{MaxSecrecy: 64}.Proto()
	closed := lattice.Guard{MaxSecrecy: 64, Closed: true}.Proto()
	for _, tt := range []struct {
		name string
		mode v1alpha1.TLSMode
		// The guard at the external name of the Service.
		enforce *pb.Guard
		names   []string
	}{
		{"plain", v1alpha1.TLSPassthrough, closed, nil},
		{"tls", v1alpha1.TLSOriginate, bounds, names},
	} {
		t.Run(tt.name, func(t *testing.T) {
			g := guard("g", v1alpha1.Destination{KubernetesService: &v1alpha1.ServiceReference{Namespace: "data", Name: "a"}, TLS: &v1alpha1.TLSOptions{Mode: tt.mode}})
			g.Credential = &v1alpha1.Credential{Header: "x-api-key"}
			in.Policies = []*v1alpha1.FlowLatticePolicy{newPolicy("p", nil, g)}
			set := mustCompile(t, in)
			check := func(rule *pb.Rule, enforce *pb.Guard, names []string) {
				t.Helper()
				if !proto.Equal(rule.Enforce, enforce) || !proto.Equal(rule.OpaqueEnforce, closed) || !rule.Redirect || rule.FailOpen || !slices.Equal(rule.SinkGuards[0].CredentialNames, names) {
					t.Errorf("rule = %v, want the guards %v and %v, the proxy, and the names %v", rule, enforce, closed, names)
				}
			}
			check(lookup(set, netip.MustParseAddr("10.2.0.1"), space{80, protoTCP}), bounds, names)
			check(set.Rules[set.Fqdns[0].Rule-1], tt.enforce, tt.names)
		})
	}
}

func TestFoldNames(t *testing.T) {
	for seed := range uint64(200) {
		g := generator{rand.New(rand.NewPCG(seed, 0))}
		patterns := map[string][]int{}
		for i := range 30 {
			name := pick(g, "", "*", "*.") + strings.Join(append(many(g, 3, func() string { return pick(g, "a", "b", "a-b") }), pick(g, "b", "x-b")), ".")
			patterns[name] = append(patterns[name], i)
		}
		want := map[string][]int{}
		for name := range patterns {
			for pattern, items := range patterns {
				if suffix, wildcard := strings.CutPrefix(pattern, "*"); name == pattern || wildcard && strings.HasSuffix(name, suffix) {
					want[name] = append(want[name], items...)
				}
			}
			slices.Sort(want[name])
		}
		got := map[string][]int{}
		if err := foldNames(patterns, func(pattern string, items *big.Int) error {
			got[pattern] = elements(items)
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if diff := cmp.Diff(want, got); diff != "" {
			t.Fatalf("seed %d: items of the names (-want +got):\n%s", seed, diff)
		}
	}
}

// If two items do not agree on a protocol, the traffic is opaque. Different TLS modes
// all apply, because each mode is for different client traffic.
func TestProtocolAndTLSOfRule(t *testing.T) {
	target := func(protocol v1alpha1.Protocol, tls *v1alpha1.TLSOptions) v1alpha1.Destination {
		return v1alpha1.Destination{CIDRBlocks: []v1alpha1.CIDR{"10.0.0.1/32"}, Protocol: protocol, TLS: tls}
	}
	passthrough, originate, intercept := &v1alpha1.TLSOptions{Mode: v1alpha1.TLSPassthrough}, &v1alpha1.TLSOptions{Mode: v1alpha1.TLSOriginate}, &v1alpha1.TLSOptions{Mode: v1alpha1.TLSIntercept}
	tests := []struct {
		name     string
		a, b     v1alpha1.Destination
		protocol pb.Protocol
		tls      []pb.TlsMode
	}{
		{"one_side", target(v1alpha1.ProtocolNATS, nil), target("", intercept), pb.Protocol_PROTOCOL_NATS, []pb.TlsMode{pb.TlsMode_TLS_MODE_INTERCEPT}},
		{"equal", target(v1alpha1.ProtocolKafka, intercept), target(v1alpha1.ProtocolKafka, intercept), pb.Protocol_PROTOCOL_KAFKA, []pb.TlsMode{pb.TlsMode_TLS_MODE_INTERCEPT}},
		{"protocol_conflict", target(v1alpha1.ProtocolNATS, nil), target(v1alpha1.ProtocolKafka, nil), pb.Protocol_PROTOCOL_AUTO, nil},
		{"tls_both", target("", originate), target("", intercept), pb.Protocol_PROTOCOL_AUTO, []pb.TlsMode{pb.TlsMode_TLS_MODE_ORIGINATE, pb.TlsMode_TLS_MODE_INTERCEPT}},
		{"tls_other_order", target("", intercept), target("", originate), pb.Protocol_PROTOCOL_AUTO, []pb.TlsMode{pb.TlsMode_TLS_MODE_ORIGINATE, pb.TlsMode_TLS_MODE_INTERCEPT}},
		{"tls_passthrough", target("", passthrough), target("", originate), pb.Protocol_PROTOCOL_AUTO, []pb.TlsMode{pb.TlsMode_TLS_MODE_ORIGINATE}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			set := mustCompile(t, Input{Policies: []*v1alpha1.FlowLatticePolicy{newPolicy("p", nil, guard("a", tt.a), guard("b", tt.b))}, Settings: settings()})
			rule := lookup(set, netip.MustParseAddr("10.0.0.1"), space{})
			if rule.Protocol != tt.protocol || !slices.Equal(rule.Tls, tt.tls) {
				t.Errorf("protocol, tls = %v, %v, want %v, %v", rule.Protocol, rule.Tls, tt.protocol, tt.tls)
			}
		})
	}
}

// While wire is down, the kernel would send the plain HTTP of the application to the server.
func TestOriginateFailsClosed(t *testing.T) {
	open := func(name v1alpha1.ItemName, mode v1alpha1.TLSMode) v1alpha1.SinkGuard {
		g := guard(name, v1alpha1.Destination{CIDRBlocks: []v1alpha1.CIDR{"10.0.0.1/32"}, TLS: &v1alpha1.TLSOptions{Mode: mode}})
		g.FailureMode = v1alpha1.FailOpenWithAlert
		return g
	}
	tests := []struct {
		name     string
		guards   []v1alpha1.SinkGuard
		failOpen bool
	}{
		{"originate", []v1alpha1.SinkGuard{open("a", v1alpha1.TLSOriginate)}, false},
		{"intercept", []v1alpha1.SinkGuard{open("a", v1alpha1.TLSIntercept)}, true},
		{"originate_and_intercept", []v1alpha1.SinkGuard{open("a", v1alpha1.TLSOriginate), open("b", v1alpha1.TLSIntercept)}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			set := mustCompile(t, Input{Policies: []*v1alpha1.FlowLatticePolicy{newPolicy("p", nil, tt.guards...)}, Settings: settings()})
			rule := lookup(set, netip.MustParseAddr("10.0.0.1"), space{})
			if !rule.Redirect || rule.FailOpen != tt.failOpen {
				t.Errorf("redirect, failOpen = %v, %v, want true, %v", rule.Redirect, rule.FailOpen, tt.failOpen)
			}
		})
	}
}

// Only the proxy knows the lease of a flow. The label in the kernel has the labels of all leases.
func TestLeaseScopeNeedsProxy(t *testing.T) {
	target := cidrs("10.0.0.1/32")
	post := target
	post.HTTPMethods = []v1alpha1.HTTPMethod{"POST"}
	field := target
	field.JSONFields = []v1alpha1.JSONField{{Name: "mcp_servers"}}
	kafka := target
	kafka.Protocol = v1alpha1.ProtocolKafka
	src := []v1alpha1.Source{source("s", target, v1alpha1.LatticeLabel{SecrecyTier: 128})}
	open := func(name v1alpha1.ItemName, target v1alpha1.Destination) v1alpha1.SinkGuard {
		g := guard(name, target)
		g.FailureMode = v1alpha1.FailOpenWithAlert
		return g
	}
	type effect struct{ Redirect, FailOpen, Enforce, OpaqueEnforce bool }
	tests := []struct {
		name           string
		addr           string
		policy         *v1alpha1.FlowLatticePolicy
		sandbox, lease effect
	}{
		{"source", "10.0.0.1", newPolicy("p", src), effect{}, effect{Redirect: true}},
		{"guard", "10.0.0.1", newPolicy("p", nil, guard("g", target)), effect{false, false, true, true}, effect{true, false, false, true}},
		{"open_guard", "10.0.0.1", newPolicy("p", nil, open("g", target)), effect{false, false, true, true}, effect{true, false, false, true}},
		{"open_protocol_guard", "10.0.0.1", newPolicy("p", nil, open("g", kafka)), effect{true, true, true, true}, effect{true, false, false, true}},
		{"open_l7_guard", "10.0.0.1", newPolicy("p", nil, open("g", post)), effect{true, true, false, true}, effect{true, true, false, true}},
		{"open_field_guard", "10.0.0.1", newPolicy("p", nil, open("g", field)), effect{true, true, false, true}, effect{true, true, false, true}},
		{"open_l7_guard_and_source", "10.0.0.1", newPolicy("p", src, open("g", post)), effect{true, true, false, true}, effect{true, false, false, true}},
		{"open_l7_guard_and_guard", "10.0.0.1", newPolicy("p", nil, open("a", post), open("b", target)), effect{true, true, true, true}, effect{true, false, false, true}},
		{"external_label", "203.0.113.7", newPolicy("p", nil), effect{}, effect{Redirect: true}},
		{"no_item", "10.0.0.2", newPolicy("p", nil, guard("g", target)), effect{}, effect{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for mode, want := range map[v1alpha1.GranularityMode]effect{v1alpha1.SandboxScope: tt.sandbox, v1alpha1.ContextLeaseScope: tt.lease} {
				tt.policy.Spec.EnforcementMode, tt.policy.Spec.GranularityMode = v1alpha1.Enforce, mode
				set := mustCompile(t, Input{Policies: []*v1alpha1.FlowLatticePolicy{tt.policy}, Settings: settings()})
				rule := lookup(set, netip.MustParseAddr(tt.addr), space{})
				got := effect{rule.GetRedirect(), rule.GetFailOpen(), rule.GetEnforce() != nil, rule.GetOpaqueEnforce() != nil}
				if got != want {
					t.Errorf("%s: rule = %+v, want %+v", mode, got, want)
				}
			}
		})
	}
}

func TestUnknownCompartmentFailsClosed(t *testing.T) {
	unknown := []v1alpha1.CompartmentName{"PII", "Typo"}
	g := guard("g", cidrs("10.0.0.1/32"))
	g.Bounds.AllowedCompartments = unknown
	set := mustCompile(t, Input{
		Dictionary: testDictionary,
		Policies:   []*v1alpha1.FlowLatticePolicy{newPolicy("p", []v1alpha1.Source{source("s", cidrs("10.0.0.1/32"), v1alpha1.LatticeLabel{Compartments: unknown})}, g)},
		Settings:   settings(),
	})
	rule := lookup(set, netip.MustParseAddr("10.0.0.1"), space{})
	if rule.Source.Compartments != ^uint64(0) || rule.Enforce.AllowedCompartments != 1 {
		t.Errorf("source has %#x and guard permits %#x, want all bits and 0x1", rule.Source.Compartments, rule.Enforce.AllowedCompartments)
	}
}

func TestGranularity(t *testing.T) {
	no := false
	mode := func(m v1alpha1.GranularityMode, strict *bool) *v1alpha1.FlowLatticePolicy {
		p := newPolicy(strings.ToLower(string(m)), nil)
		p.Spec.GranularityMode, p.Spec.StrictHeapIsolation = m, strict
		return p
	}
	sandbox, task := mode(v1alpha1.SandboxScope, nil), mode(v1alpha1.TaskScope, nil)
	lease, isolated := mode(v1alpha1.ContextLeaseScope, nil), mode(v1alpha1.ContextLeaseScope, &no)
	tests := []struct {
		name     string
		policies []*v1alpha1.FlowLatticePolicy
		want     pb.Granularity
		strict   bool
	}{
		{"task", []*v1alpha1.FlowLatticePolicy{task}, pb.Granularity_GRANULARITY_TASK, true},
		{"lease_and_task", []*v1alpha1.FlowLatticePolicy{isolated, task}, pb.Granularity_GRANULARITY_LEASE, false},
		{"all", []*v1alpha1.FlowLatticePolicy{task, lease, sandbox}, pb.Granularity_GRANULARITY_SANDBOX, true},
		{"one_strict_lease", []*v1alpha1.FlowLatticePolicy{lease, isolated}, pb.Granularity_GRANULARITY_LEASE, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			set := mustCompile(t, Input{Policies: tt.policies, Settings: settings()})
			if set.Granularity != tt.want || set.StrictHeapIsolation != tt.strict {
				t.Errorf("granularity, strict = %v, %v, want %v, %v", set.Granularity, set.StrictHeapIsolation, tt.want, tt.strict)
			}
		})
	}
}

func TestNameChangesWithContent(t *testing.T) {
	name := func(secrecy int32) string {
		g := guard("g", cidrs("0.0.0.0/0"))
		g.Bounds.MaxSecrecyTier = secrecy
		n, err := Name(mustCompile(t, Input{Policies: []*v1alpha1.FlowLatticePolicy{newPolicy("p", nil, g)}, Settings: settings()}))
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	first, second, other := name(1), name(1), name(2)
	if first != second || first == other {
		t.Errorf("names = %s, %s, %s, want the first two equal and the third different", first, second, other)
	}
}

func TestCompileRejectsInvalidInput(t *testing.T) {
	tests := map[string]*v1alpha1.FlowLatticePolicy{
		"originate": newPolicy("p", nil, guard("g", v1alpha1.Destination{
			CIDRBlocks: []v1alpha1.CIDR{"10.0.0.0/8"}, Protocol: v1alpha1.ProtocolKafka, TLS: &v1alpha1.TLSOptions{Mode: v1alpha1.TLSOriginate},
		})),
		"cidr":  newPolicy("p", nil, guard("g", cidrs("10.0.0.0/33"))),
		"tier":  newPolicy("p", []v1alpha1.Source{source("s", cidrs("10.0.0.0/8"), v1alpha1.LatticeLabel{SecrecyTier: 256})}),
		"mcp":   newPolicy("p", nil, guard("g", v1alpha1.Destination{MCPServers: []v1alpha1.MCPServer{"mcp://host:99999"}})),
		"guard": newPolicy("p", nil, v1alpha1.SinkGuard{Name: "g", Target: cidrs("10.0.0.0/8"), Bounds: v1alpha1.LatticeBounds{MinIntegrityTier: -1}}),
	}
	for name, p := range tests {
		t.Run(name, func(t *testing.T) {
			if set, err := Compile(Input{Policies: []*v1alpha1.FlowLatticePolicy{p}}); err == nil {
				t.Errorf("Compile = %v, want an error", set)
			}
		})
	}
}

func TestCompileLimits(t *testing.T) {
	name := func(name string) types.NamespacedName { return types.NamespacedName{Namespace: "ns", Name: name} }
	service := func(addresses int) Service {
		addrs := make([]netip.Prefix, addresses)
		for i := range addrs {
			addrs[i] = netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 1, byte(i >> 8), byte(i)}), 32)
		}
		return Service{Groups: [][]netip.Prefix{addrs}, Ports: []ServicePort{{80, 80, protoTCP, 0}, {81, 81, protoTCP, 0}}, Names: []string{"a.example.com"}}
	}
	refer := func(target string, ports ...int32) v1alpha1.SinkGuard {
		return guard(v1alpha1.ItemName(target), v1alpha1.Destination{KubernetesService: &v1alpha1.ServiceReference{Name: target}, Ports: ports})
	}
	// The guards of 80 policies are for all addresses, and each guard of one more policy
	// is for a different block. Thus each of the 65 rules has all guards of the others.
	var guards []*v1alpha1.FlowLatticePolicy
	for i := range 81 {
		p := newPolicy(fmt.Sprint("p", i), nil)
		for j := range 64 {
			block := "0.0.0.0/0"
			if i == 0 {
				block = fmt.Sprintf("10.%d.0.0/16", j)
			}
			p.Spec.SinkGuards = append(p.Spec.SinkGuards, guard(v1alpha1.ItemName(fmt.Sprint("g", j)), cidrs(v1alpha1.CIDR(block))))
		}
		guards = append(guards, p)
	}
	policies := func(guards ...v1alpha1.SinkGuard) []*v1alpha1.FlowLatticePolicy {
		return []*v1alpha1.FlowLatticePolicy{newPolicy("p", nil, guards...)}
	}
	const tooMany = "the policy set is too large: it needs %d entries or more, and the limit of the namespace permits 65536; the Service ns/%s has %d entries"
	tests := map[string]struct {
		policies []*v1alpha1.FlowLatticePolicy
		services map[types.NamespacedName]Service
		want     string
	}{
		"at_limit":     {policies(refer("s"), guard("one", cidrs("10.0.0.0/8", "10.0.0.0/9", "10.0.0.0/10"))), map[types.NamespacedName]Service{name("s"): service(MaxEntries/2 - 3)}, ""},
		"service":      {policies(refer("s"), refer("small", 80)), map[types.NamespacedName]Service{name("s"): service(MaxEntries / 2), name("small"): service(3)}, fmt.Sprintf(tooMany, 65539, "s", 65537)},
		"service_port": {policies(refer("s", 80)), map[types.NamespacedName]Service{name("s"): service(MaxEntries / 2)}, ""},
		"bytes":        {guards, nil, "the policy set is too large: it needs more than 4 MiB"},
		"fewer_bytes":  {guards[:40], nil, ""},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			set, err := Compile(Input{Policies: tt.policies, Services: tt.services})
			if tt.want == "" {
				if err != nil {
					t.Fatalf("Compile returned %v", err)
				}
				if got := proto.Size(set); got > MaxSize {
					t.Errorf("the set has %d bytes, more than the limit %d", got, MaxSize)
				}
				return
			}
			if !errors.Is(err, ErrTooLarge) || err.Error() != tt.want {
				t.Errorf("Compile returned %v, want %q", err, tt.want)
			}
		})
	}
}

func BenchmarkCompile(b *testing.B) {
	addrs := make([]netip.Prefix, 5000)
	for i := range addrs {
		addrs[i] = netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 1, byte(i >> 8), byte(i)}), 32)
	}
	in := Input{
		Settings: settings(),
		Services: map[types.NamespacedName]Service{{Namespace: "ns", Name: "a"}: {Groups: [][]netip.Prefix{addrs}, Ports: []ServicePort{{80, 8080, protoTCP, 0}}}},
		Policies: []*v1alpha1.FlowLatticePolicy{newPolicy("p", nil,
			guard("a", v1alpha1.Destination{KubernetesService: &v1alpha1.ServiceReference{Name: "a"}}), guard("b", cidrs("0.0.0.0/0")))},
	}
	for b.Loop() {
		set, err := Compile(in)
		if err != nil {
			b.Fatal(err)
		}
		b.ReportMetric(float64(proto.Size(set)), "bytes/set")
	}
}
