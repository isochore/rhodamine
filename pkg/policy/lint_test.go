package policy

import (
	"fmt"
	"math/rand/v2"
	"net/netip"
	"slices"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/isochore/rhodamine/api/v1alpha1"
	"github.com/isochore/rhodamine/pkg/lattice"
)

func TestLint(t *testing.T) {
	type destination = v1alpha1.Destination
	excluding := func(block v1alpha1.CIDR, excludes ...v1alpha1.CIDR) destination {
		return destination{CIDRBlocks: []v1alpha1.CIDR{block}, ExcludeCIDRs: excludes}
	}
	service := func(name string, ports ...int32) destination {
		return destination{KubernetesService: &v1alpha1.ServiceReference{Name: name}, Ports: ports}
	}
	withMethods := func(d destination, tls v1alpha1.TLSMode) destination {
		d.HTTPMethods = []v1alpha1.HTTPMethod{"POST"}
		if tls != "" {
			d.TLS = &v1alpha1.TLSOptions{Mode: tls}
		}
		return d
	}
	names := func(patterns ...v1alpha1.DNSPattern) destination { return destination{DNSPatterns: patterns} }
	sources := func(match destination, label v1alpha1.LatticeLabel) *v1alpha1.FlowLatticePolicy {
		return newPolicy("p", []v1alpha1.Source{source("s", match, label)})
	}
	unguarded := guard("g", cidrs("10.0.0.0/8"))
	unguarded.Bounds = v1alpha1.LatticeBounds{MaxSecrecyTier: 255, AllowedCompartments: []v1alpha1.CompartmentName{"PII", "Card", "Keys"}}
	typo := guard("g", cidrs("10.0.0.0/8"))
	typo.Bounds.AllowedCompartments = []v1alpha1.CompartmentName{"Typo"}
	selector := newPolicy("p", nil)
	selector.Spec.WorkloadSelector.MatchExpressions = []metav1.LabelSelectorRequirement{{Key: "a", Operator: "in"}}
	credential := func(target destination, secret string) v1alpha1.SinkGuard {
		g := guard("g", target)
		g.Credential = &v1alpha1.Credential{Header: "x-api-key", SecretKeyRef: v1alpha1.SecretKeyReference{Name: secret}}
		return g
	}
	withTLS := func(d destination) destination {
		d.TLS = &v1alpha1.TLSOptions{Mode: v1alpha1.TLSOriginate}
		return d
	}
	unguardedAPI := credential(withTLS(names("api.example.com")), "a")
	unguardedAPI.Bounds = unguarded.Bounds
	claims := func(secrecy, integrity int32, patterns ...v1alpha1.ClaimPattern) *v1alpha1.FlowLatticePolicy {
		g := guard("g", destination{PersistentVolumeClaims: patterns})
		g.Bounds = v1alpha1.LatticeBounds{MaxSecrecyTier: secrecy, MinIntegrityTier: integrity}
		return newPolicy("p", nil, g)
	}
	untrusted := v1alpha1.LatticeLabel{}
	secret := v1alpha1.LatticeLabel{SecrecyTier: 128}
	trusted := v1alpha1.LatticeLabel{IntegrityTier: 128}

	tests := []struct {
		name   string
		policy *v1alpha1.FlowLatticePolicy
		want   []Code
	}{
		{"valid", newPolicy("p", []v1alpha1.Source{source("s", names("*.example.com"), untrusted)}, guard("g", excluding("0.0.0.0/0", "10.0.0.0/8", "192.168.0.0/16"))), nil},
		{"selector", selector, []Code{InvalidSelector}},
		{"compartment", newPolicy("p", nil, typo), []Code{UnknownCompartment}},
		{"service_absent", newPolicy("p", nil, guard("g", service("absent"))), []Code{UnresolvedService}},
		{"service_port_absent", newPolicy("p", nil, guard("g", service("ledger", 81))), []Code{UnresolvedService}},
		{"service", newPolicy("p", nil, guard("g", service("ledger", 443))), nil},
		{"excluded_by_one", newPolicy("p", nil, guard("g", excluding("10.1.0.0/16", "10.0.0.0/8"))), []Code{NeverMatches}},
		{"excluded_by_halves", newPolicy("p", nil, guard("g", excluding("10.0.0.0/8", "10.0.0.0/9", "10.128.0.0/9"))), []Code{NeverMatches}},
		{"exclude_in_exclude", newPolicy("p", nil, guard("g", excluding("0.0.0.0/0", "10.0.0.0/8", "10.1.0.0/16"))), []Code{OverlappingExcludes}},
		{"exclude_outside", newPolicy("p", nil, guard("g", excluding("10.0.0.0/8", "192.168.0.0/16"))), []Code{OverlappingExcludes}},
		{"exclude_other_family", newPolicy("p", nil, guard("g", excluding("::/0", "10.0.0.0/8"))), []Code{OverlappingExcludes}},
		{"no_effect", newPolicy("p", nil, unguarded), []Code{NoEffect}},
		{"wildcard_secrecy", sources(names("*.example.com"), secret), []Code{WildcardSecrecy}},
		{"exact_secrecy", sources(names("db.example.com"), secret), nil},
		{"trusted_name", sources(names("api.example.com"), trusted), []Code{StricterDefaultLabel}},
		{"trusted_cluster_name", sources(names("db.data.svc.cluster.local"), trusted), nil},
		{"trusted_block", sources(cidrs("203.0.113.0/24"), trusted), nil},
		{"trusted_block_port", sources(destination{CIDRBlocks: []v1alpha1.CIDR{"203.0.113.0/24"}, Ports: []int32{443}}, trusted), []Code{StricterDefaultLabel}},
		{"trusted_internal_port", sources(destination{CIDRBlocks: []v1alpha1.CIDR{"10.1.0.0/16"}, Ports: []int32{443}}, trusted), nil},
		{"method_on_tls_service", newPolicy("p", nil, guard("g", withMethods(service("ledger"), ""))), []Code{MethodNeedsTLSMode}},
		{"method_on_http_port", newPolicy("p", nil, guard("g", withMethods(service("ledger", 80), ""))), nil},
		{"method_with_originate", newPolicy("p", nil, guard("g", withMethods(service("ledger"), v1alpha1.TLSOriginate))), nil},
		{"method_passthrough", newPolicy("p", nil, guard("g", withMethods(service("ledger"), v1alpha1.TLSPassthrough))), []Code{MethodNeedsTLSMode}},
		{"tool_on_tls_port", newPolicy("p", nil, guard("g", destination{MCPServers: []v1alpha1.MCPServer{"mcp://mcp.example.com:8443"}, MCPTools: []v1alpha1.MCPToolPattern{"delete_*"}})), []Code{MethodNeedsTLSMode}},
		{"field_on_tls_port", newPolicy("p", nil, guard("g", destination{DNSPatterns: []v1alpha1.DNSPattern{"api.example.com"}, Ports: []int32{443}, JSONFields: []v1alpha1.JSONField{{Name: "a"}}})), []Code{MethodNeedsTLSMode}},
		{"credential_without_bounds", newPolicy("p", nil, unguardedAPI), nil},
		{"credential_without_tls", newPolicy("p", nil, credential(service("ledger"), "a")), []Code{CredentialWithoutTLS}},
		{"credential_with_tls", newPolicy("p", nil, credential(withTLS(service("ledger")), "a")), nil},
		{"credential_of_external_name", newPolicy("p", nil, credential(withTLS(service("external")), "a")), []Code{UnresolvedCredential}},
		{"credential_conflict", newPolicy("p", nil, credential(withTLS(names("api.example.com", "a.example.com")), "a"), credential(withTLS(names("api.example.com")), "b")), []Code{CredentialConflict, CredentialConflict}},
		{"same_credential", newPolicy("p", nil, credential(withTLS(names("api.example.com")), "a"), credential(withTLS(names("api.example.com")), "a")), nil},
		{"credential_of_other_port", newPolicy("p", nil, credential(withTLS(destination{DNSPatterns: []v1alpha1.DNSPattern{"api.example.com"}, Ports: []int32{443}}), "a"),
			credential(withTLS(destination{DNSPatterns: []v1alpha1.DNSPattern{"api.example.com"}, Ports: []int32{8443}}), "b")), nil},
		{"claim", claims(64, 128, "data-*"), nil},
		{"claim_absent", claims(200, 0, "reports"), nil},
		{"claim_below_bounds", claims(65, 128, "data-*"), []Code{ClaimBelowBounds}},
		{"claim_with_higher_integrity", claims(64, 127, "data-0"), []Code{ClaimBelowBounds}},
		{"claim_above_bounds", claims(63, 128, "*"), []Code{ClaimBelowBounds, ClaimAboveBounds}},
		{"claim_without_label", claims(1, 255, "scratch"), []Code{ClaimBelowBounds}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			findings := Lint(Input{
				Policies:   []*v1alpha1.FlowLatticePolicy{tt.policy},
				Dictionary: testDictionary,
				Settings:   settings(),
				Claims: map[types.NamespacedName]lattice.Label{
					{Namespace: "ns", Name: "data-0"}: {Secrecy: 64, Integrity: 128}, {Namespace: "ns", Name: "scratch"}: lattice.Bottom,
					{Namespace: "other", Name: "reports"}: {Secrecy: 200},
				},
				Services: map[types.NamespacedName]Service{{Namespace: "ns", Name: "ledger"}: {
					Groups: [][]netip.Prefix{{netip.MustParsePrefix("10.2.0.1/32")}}, Ports: []ServicePort{{80, 80, protoTCP, 0}, {443, 443, protoTCP, 0}},
				}, {Namespace: "ns", Name: "external"}: {Names: []string{"api.example.com"}}},
			})
			var got []Code
			for _, f := range findings {
				got = append(got, f.Code)
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("Lint = %v, want the codes %v", findings, tt.want)
			}
		})
	}
}

func TestBlocks(t *testing.T) {
	contains := func(a, b netip.Prefix) bool { return a.Overlaps(b) && a.Bits() <= b.Bits() }
	// covers is the definition: one block has p, or the blocks have both halves of p.
	var covers func(blocks []netip.Prefix, p netip.Prefix) bool
	covers = func(blocks []netip.Prefix, p netip.Prefix) bool {
		if !slices.ContainsFunc(blocks, p.Overlaps) {
			return false
		}
		if slices.ContainsFunc(blocks, func(b netip.Prefix) bool { return contains(b, p) }) {
			return true
		}
		upper := p.Addr().AsSlice()
		upper[p.Bits()/8] |= 0x80 >> (p.Bits() % 8)
		half, _ := netip.AddrFromSlice(upper)
		return covers(blocks, netip.PrefixFrom(p.Addr(), p.Bits()+1)) && covers(blocks, netip.PrefixFrom(half, p.Bits()+1))
	}
	for seed := range uint64(5000) {
		g := generator{rand.New(rand.NewPCG(seed, 0))}
		blocks, err := parseCIDRs(many(g, 12, g.block))
		if err != nil {
			t.Fatal(err)
		}
		for i, got := range enclosing(blocks) {
			want := -1
			for j, other := range blocks {
				if i != j && contains(other, blocks[i]) && (other != blocks[i] || j < i) {
					want = j
					break
				}
			}
			if got != want {
				t.Fatalf("seed %d: enclosing(%v)[%d] = %d, want %d", seed, blocks, i, got, want)
			}
		}
		others, err := parseCIDRs([]v1alpha1.CIDR{"::/0", "0.0.0.0/0", "::fffe:0:0/95", g.block(), g.block()})
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range others {
			all, some := within(p, union(blocks))
			if wantAll, wantSome := covers(blocks, p), slices.ContainsFunc(blocks, p.Overlaps); all != wantAll || some != wantSome {
				t.Fatalf("seed %d: within(%v, union(%v)) = %t, %t, want %t, %t", seed, p, blocks, all, some, wantAll, wantSome)
			}
		}
	}
}

// One policy must not use the time of the controller for all nodes.
func TestCostAtLimits(t *testing.T) {
	var blocks, onePort, allPorts v1alpha1.Destination
	for i := range 121 {
		blocks.CIDRBlocks = append(blocks.CIDRBlocks, v1alpha1.CIDR(fmt.Sprintf("::/%d", i)))
	}
	for i := range 256 {
		blocks.ExcludeCIDRs = append(blocks.ExcludeCIDRs, v1alpha1.CIDR(fmt.Sprintf("::%x/128", i)))
	}
	service := Service{Groups: [][]netip.Prefix{{netip.MustParsePrefix("10.2.0.1/32")}}}
	for port := uint16(100); port != 0; port++ {
		service.Ports = append(service.Ports, ServicePort{port, port, protoTCP, 0})
	}
	services := map[types.NamespacedName]Service{}
	for i := range 64 {
		name := fmt.Sprint("s", i)
		services[types.NamespacedName{Namespace: "ns", Name: name}] = service
		onePort.MCPServers = append(onePort.MCPServers, v1alpha1.MCPServer(fmt.Sprintf("mcp://%s.ns.svc:%d", name, i+1)))
		allPorts.MCPServers = append(allPorts.MCPServers, v1alpha1.MCPServer(fmt.Sprintf("mcp://%s.ns.svc", name)))
	}
	for name, target := range map[string]v1alpha1.Destination{"blocks": blocks, "one_port": onePort, "all_ports": allPorts} {
		t.Run(name, func(t *testing.T) {
			p := newPolicy("p", nil)
			for i := range 64 {
				item := v1alpha1.ItemName(fmt.Sprint("i", i))
				p.Spec.Sources = append(p.Spec.Sources, source(item, target, v1alpha1.LatticeLabel{}))
				p.Spec.SinkGuards = append(p.Spec.SinkGuards, guard(item, target))
			}
			in := Input{Policies: []*v1alpha1.FlowLatticePolicy{p}, Services: services, Settings: settings()}
			start := time.Now()
			for range 4 {
				SizeOf(in)
			}
			if SizeOf(in).Check(MaxEntries) == nil {
				Lint(in)
			}
			if got := time.Since(start); got > time.Second {
				t.Errorf("5 calls of SizeOf and one of Lint need %v, want 1 s at most", got)
			}
		})
	}
}
