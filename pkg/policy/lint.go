package policy

import (
	"fmt"
	"math"
	"net/netip"
	"slices"
	"strings"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/isoyuki/laminar/api/v1alpha1"
	"github.com/isoyuki/laminar/pkg/lattice"
)

// Code identifies the type of a finding.
type Code string

// Types of findings.
const (
	InvalidSelector      Code = "InvalidSelector"
	UnknownCompartment   Code = "UnknownCompartment"
	UnresolvedService    Code = "UnresolvedService"
	NeverMatches         Code = "NeverMatches"
	NoEffect             Code = "NoEffect"
	WildcardSecrecy      Code = "WildcardSecrecy"
	MethodNeedsTLSMode   Code = "MethodNeedsTLSMode"
	OverlappingExcludes  Code = "OverlappingExcludes"
	StricterDefaultLabel Code = "StricterDefaultLabel"
)

// Finding is a fault in a policy.
type Finding struct {
	Policy  string // <namespace>/<name>
	Item    string // name of the source or guard; empty = the policy
	Code    Code
	Message string
}

// tlsPorts are the ports that normally have TLS.
var tlsPorts = []int32{443, 6443, 8443, 9443}

// Lint returns the faults in the policies that Compile accepts but that an operator
// probably does not want.
func Lint(in Input) []Finding {
	var out []Finding
	external, _ := externalLabel(in)
	for _, p := range in.Policies {
		report := func(item v1alpha1.ItemName, code Code, format string, args ...any) {
			out = append(out, Finding{p.Namespace + "/" + p.Name, string(item), code, fmt.Sprintf(format, args...)})
		}
		if _, err := metav1.LabelSelectorAsSelector(&p.Spec.WorkloadSelector); err != nil {
			report("", InvalidSelector, "workloadSelector is not valid and selects all pods: %v", err)
		}
		if p.Spec.DefaultExternalLabel != nil {
			lintCompartments(in, "", p.Spec.DefaultExternalLabel.Compartments, report)
		}
		for i := range p.Spec.Sources {
			s := &p.Spec.Sources[i]
			lintCompartments(in, s.Name, s.ApplyLabel.Compartments, report)
			lintDestination(in, p, s.Name, &s.Match, report)
			lintSource(in, s, external, report)
		}
		for i := range p.Spec.SinkGuards {
			g := &p.Spec.SinkGuards[i]
			lintCompartments(in, g.Name, g.Bounds.AllowedCompartments, report)
			lintDestination(in, p, g.Name, &g.Target, report)
			lintGuard(in, p, g, report)
		}
	}
	return out
}

type reporter func(item v1alpha1.ItemName, code Code, format string, args ...any)

func lintCompartments(in Input, item v1alpha1.ItemName, names []v1alpha1.CompartmentName, report reporter) {
	for _, name := range names {
		if _, known := Compartments(in.Dictionary, []v1alpha1.CompartmentName{name}); !known {
			report(item, UnknownCompartment, "the dictionary does not have the compartment %q", name)
		}
	}
}

func lintDestination(in Input, p *v1alpha1.FlowLatticePolicy, item v1alpha1.ItemName, d *v1alpha1.Destination, report reporter) {
	if in.Services != nil {
		for _, ref := range references(p, d, in.Settings.ClusterDomain) {
			service, ok := in.Services[ref.NamespacedName]
			switch {
			case !ok:
				report(item, UnresolvedService, "the Service %s does not exist", ref)
			case len(service.Names) == 0 && !slices.ContainsFunc(service.Groups, func(g AddressGroup) bool { return slices.ContainsFunc(g.Ports, ref.selects) }):
				report(item, UnresolvedService, "the Service %s has no address for the selected ports", ref)
			}
		}
	}

	blocks, errB := parseCIDRs(d.CIDRBlocks)
	excludes, errE := parseCIDRs(d.ExcludeCIDRs)
	if errB != nil || errE != nil {
		return // Compile reports the error.
	}
	for i, exclude := range excludes {
		if !slices.ContainsFunc(blocks, func(b netip.Prefix) bool { return contains(b, exclude) || contains(exclude, b) }) {
			report(item, OverlappingExcludes, "excludeCIDRs has %s, which is not part of cidrBlocks", d.ExcludeCIDRs[i])
		}
		for j, other := range excludes {
			if i != j && contains(other, exclude) && (other != exclude || j < i) {
				report(item, OverlappingExcludes, "excludeCIDRs has %s, which is part of %s", d.ExcludeCIDRs[i], d.ExcludeCIDRs[j])
				break
			}
		}
	}
	for i, block := range blocks {
		if !covered(block, excludes) {
			continue
		}
		if len(blocks) == 1 && len(d.DNSPatterns) == 0 && d.KubernetesService == nil && len(d.MCPServers) == 0 {
			report(item, NeverMatches, "excludeCIDRs removes all addresses, so this item never matches")
			continue
		}
		report(item, NeverMatches, "excludeCIDRs removes all addresses of %s", d.CIDRBlocks[i])
	}
}

func lintSource(in Input, s *v1alpha1.Source, external lattice.Label, report reporter) {
	secret := s.ApplyLabel.SecrecyTier > 0 || len(s.ApplyLabel.Compartments) > 0
	outside := false
	for _, pattern := range s.Match.DNSPatterns {
		if strings.HasPrefix(string(pattern), "*.") && secret {
			report(s.Name, WildcardSecrecy, "the application can avoid the wildcard %q with a fixed address; use an exact name, a CIDR block, or a Service for a secrecy source", pattern)
		}
		outside = outside || !strings.HasSuffix(string(pattern), "."+in.Settings.ClusterDomain)
	}
	if blocks, err := parseCIDRs(s.Match.CIDRBlocks); err == nil && len(s.Match.Ports) > 0 {
		internal := make([]netip.Prefix, 0, len(in.Settings.InternalCIDRs))
		for _, block := range in.Settings.InternalCIDRs {
			internal = append(internal, mapped(block))
		}
		outside = outside || slices.ContainsFunc(blocks, func(b netip.Prefix) bool { return !covered(b, internal) })
	}
	if outside && (s.ApplyLabel.IntegrityTier > int32(external.Integrity) || s.ApplyLabel.SecrecyTier < int32(external.Secrecy)) {
		report(s.Name, StricterDefaultLabel, "the default external label also applies, because this source matches by DNS name or by port; the result has secrecy %d or higher and integrity %d or lower",
			external.Secrecy, external.Integrity)
	}
}

func lintGuard(in Input, p *v1alpha1.FlowLatticePolicy, g *v1alpha1.SinkGuard, report reporter) {
	if mask, _ := Compartments(in.Dictionary, g.Bounds.AllowedCompartments); g.Bounds.MaxSecrecyTier == math.MaxUint8 &&
		g.Bounds.MinIntegrityTier == 0 && in.Dictionary != nil && mask == allCompartments(in.Dictionary) {
		report(g.Name, NoEffect, "the bounds accept all labels")
	}
	needsHTTP := len(g.Target.HTTPMethods) > 0 || len(g.Target.MCPTools) > 0 || g.OnViolation.Action == v1alpha1.RedirectToDeclassifier
	if !needsHTTP || tlsMode(&g.Target) != 0 {
		return
	}
	ports := slices.Clone(g.Target.Ports)
	for _, ref := range references(p, &g.Target, in.Settings.ClusterDomain) {
		for _, g := range in.Services[ref.NamespacedName].Groups {
			for _, p := range g.Ports {
				if ref.selects(p) {
					ports = append(ports, int32(p.Service))
				}
			}
		}
	}
	for _, url := range g.Target.MCPServers {
		// Compile reports the error.
		if server, err := parseMCPServer(url, in.Settings.ClusterDomain); err == nil {
			ports = append(ports, server.port)
		}
	}
	slices.Sort(ports)
	for _, port := range slices.Compact(ports) {
		if slices.Contains(tlsPorts, port) {
			report(g.Name, MethodNeedsTLSMode, "port %d normally has TLS, and the proxy cannot read a request in TLS; without tls.mode Originate or Intercept, the guard applies to all requests", port)
		}
	}
}

func allCompartments(d *v1alpha1.CompartmentDictionary) uint64 {
	var mask uint64
	for _, c := range d.Spec.Compartments {
		mask |= 1 << (c.BitIndex & 63)
	}
	return mask
}

func parseCIDRs(blocks []v1alpha1.CIDR) ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(blocks))
	for _, block := range blocks {
		prefix, err := parseCIDR(block)
		if err != nil {
			return nil, err
		}
		out = append(out, prefix)
	}
	return out, nil
}

// contains reports whether a contains b. An IPv6 block does not contain IPv4.
func contains(a, b netip.Prefix) bool {
	isIPv4 := func(p netip.Prefix) bool { return p.Bits() >= ipv4Root.Bits() && ipv4Root.Contains(p.Addr()) }
	return a.Bits() <= b.Bits() && a.Contains(b.Addr()) && isIPv4(a) == isIPv4(b)
}

// covered reports whether each address of p is in one of the blocks.
func covered(p netip.Prefix, blocks []netip.Prefix) bool {
	var inside []netip.Prefix
	for _, block := range blocks {
		if contains(block, p) {
			return true
		}
		if contains(p, block) {
			inside = append(inside, block)
		}
	}
	if len(inside) == 0 {
		return false
	}
	low := netip.PrefixFrom(p.Addr(), p.Bits()+1)
	upper := p.Addr().As16()
	upper[p.Bits()/8] |= 0x80 >> (p.Bits() % 8)
	return covered(low, inside) && covered(netip.PrefixFrom(netip.AddrFrom16(upper), p.Bits()+1), inside)
}
