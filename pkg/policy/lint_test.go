package policy

import (
	"net/netip"
	"slices"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/isoyuki/laminar/api/v1alpha1"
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
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			findings := Lint(Input{
				Policies:   []*v1alpha1.FlowLatticePolicy{tt.policy},
				Dictionary: testDictionary,
				Settings:   settings(),
				Services: map[types.NamespacedName]Service{{Namespace: "ns", Name: "ledger"}: {Addresses: []ServiceAddress{
					{80, netip.MustParseAddrPort("10.2.0.1:80"), protoTCP}, {443, netip.MustParseAddrPort("10.2.0.1:443"), protoTCP},
				}}},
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
