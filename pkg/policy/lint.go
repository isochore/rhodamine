package policy

import (
	"fmt"
	"math"
	"net/netip"
	"slices"
	"strings"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/isochore/rhodamine/api/v1alpha1"
	"github.com/isochore/rhodamine/pkg/lattice"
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
	CredentialWithoutTLS Code = "CredentialWithoutTLS" //nolint:gosec // the name of a finding
	CredentialConflict   Code = "CredentialConflict"   //nolint:gosec // the name of a finding
	UnresolvedCredential Code = "UnresolvedCredential"
	ClaimBelowBounds     Code = "ClaimBelowBounds"
	ClaimAboveBounds     Code = "ClaimAboveBounds"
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
			lintClaims(in, p, g, report)
		}
		out = append(out, CredentialConflicts([]*v1alpha1.FlowLatticePolicy{p}, in.Settings.ClusterDomain)...)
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
			case len(service.Names) == 0 && len(ref.selected(service)) == 0:
				report(item, UnresolvedService, "the Service %s has no address for the selected ports", ref)
			}
		}
	}

	blocks, errB := parseCIDRs(d.CIDRBlocks)
	excludes, errE := parseCIDRs(d.ExcludeCIDRs)
	if errB != nil || errE != nil {
		return // Compile reports the error.
	}
	selected, wider := union(blocks), enclosing(excludes)
	for i, exclude := range excludes {
		if _, some := within(exclude, selected); !some {
			report(item, OverlappingExcludes, "excludeCIDRs has %s, which is not part of cidrBlocks", d.ExcludeCIDRs[i])
		}
		if wider[i] >= 0 {
			report(item, OverlappingExcludes, "excludeCIDRs has %s, which is part of %s", d.ExcludeCIDRs[i], d.ExcludeCIDRs[wider[i]])
		}
	}
	excluded := union(excludes)
	for i, block := range blocks {
		if all, _ := within(block, excluded); !all {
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
			internal = append(internal, native(mapped(block)))
		}
		internal = union(internal)
		outside = outside || slices.ContainsFunc(blocks, func(b netip.Prefix) bool {
			all, _ := within(b, internal)
			return !all
		})
	}
	if outside && (s.ApplyLabel.IntegrityTier > int32(external.Integrity) || s.ApplyLabel.SecrecyTier < int32(external.Secrecy)) {
		report(s.Name, StricterDefaultLabel, "the default external label also applies, because this source matches by DNS name or by port; the result has secrecy %d or higher and integrity %d or lower",
			external.Secrecy, external.Integrity)
	}
}

func lintGuard(in Input, p *v1alpha1.FlowLatticePolicy, g *v1alpha1.SinkGuard, report reporter) {
	if g.Credential != nil && !IsCredentialHeader(g.Credential.Header) {
		report(g.Name, UnresolvedCredential, "the name of the header %q does not show a credential, so a server can return the value to the application", g.Credential.Header)
	}
	if ref := g.Target.KubernetesService; g.Credential != nil && ref != nil {
		service := ServiceName(p, ref)
		if in.Services[service].IsExternalName() {
			report(g.Name, UnresolvedCredential, "the Service %s is only a name of a different host, so it does not get the credential; use dnsPatterns", service)
		} else if tlsMode(&g.Target) == 0 {
			report(g.Name, CredentialWithoutTLS, "without tls.mode Originate or Intercept, only the governed pods of the Service %s get the credential, and a request to a different endpoint gets the status 503", service)
		}
	}
	if mask, _ := Compartments(in.Dictionary, g.Bounds.AllowedCompartments); g.Credential == nil && g.Bounds.MaxSecrecyTier == math.MaxUint8 &&
		g.Bounds.MinIntegrityTier == 0 && in.Dictionary != nil && mask == allCompartments(in.Dictionary) {
		report(g.Name, NoEffect, "the bounds accept all labels")
	}
	needsHTTP := len(g.Target.HTTPMethods) > 0 || len(g.Target.MCPTools) > 0 || len(g.Target.JSONFields) > 0 ||
		g.OnViolation.Action == v1alpha1.RedirectToDeclassifier
	if !needsHTTP || g.Credential != nil || tlsMode(&g.Target) != 0 {
		return
	}
	ports := slices.Clone(g.Target.Ports)
	for _, ref := range references(p, &g.Target, in.Settings.ClusterDomain) {
		for _, p := range ref.selected(in.Services[ref.NamespacedName]) {
			ports = append(ports, int32(p.Service))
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

// lintClaims compares the bounds of a guard with the label that a reader of the volume gets.
func lintClaims(in Input, p *v1alpha1.FlowLatticePolicy, g *v1alpha1.SinkGuard, report reporter) {
	allowed, _ := Compartments(in.Dictionary, g.Bounds.AllowedCompartments)
	secrecy, integrity := g.Bounds.MaxSecrecyTier, g.Bounds.MinIntegrityTier
	var below, above []string
	for name, l := range in.Claims {
		if name.Namespace != p.Namespace || !slices.ContainsFunc(g.Target.PersistentVolumeClaims, func(c v1alpha1.ClaimPattern) bool {
			prefix, wildcard := strings.CutSuffix(string(c), "*")
			return prefix == name.Name || wildcard && strings.HasPrefix(name.Name, prefix)
		}) {
			continue
		}
		if secrecy > int32(l.Secrecy) || integrity < int32(l.Integrity) || allowed&^l.Compartments != 0 {
			below = append(below, name.Name)
		}
		if secrecy < int32(l.Secrecy) || integrity > int32(l.Integrity) || l.Compartments&^allowed != 0 {
			above = append(above, name.Name)
		}
	}
	if len(below) > 0 {
		report(g.Name, ClaimBelowBounds, "the bounds permit data that is more sensitive or less trusted than the label of %s, so a pod that reads the volume gets a label that is too low", first(below))
	}
	if len(above) > 0 {
		report(g.Name, ClaimAboveBounds, "the bounds do not permit the label of %s, so a pod that reads the volume cannot write to it", first(above))
	}
}

// first returns the first name and the number of the others.
func first(claims []string) string {
	name := "the PersistentVolumeClaim " + slices.Min(claims)
	if len(claims) > 1 {
		name += fmt.Sprintf(" and of %d more", len(claims)-1)
	}
	return name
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
		out = append(out, native(prefix))
	}
	return out, nil
}

// native returns an IPv4 block in its 32-bit form. The methods of netip.Prefix then know
// that an IPv6 block does not contain IPv4.
func native(p netip.Prefix) netip.Prefix {
	if p.Bits() >= ipv4Root.Bits() && p.Addr().Is4In6() {
		return netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-ipv4Root.Bits())
	}
	return p
}

// union returns the smallest list of blocks that has the addresses of blocks, in order.
func union(blocks []netip.Prefix) []netip.Prefix {
	var out []netip.Prefix
	for _, p := range slices.SortedFunc(slices.Values(blocks), netip.Prefix.Compare) {
		n := len(out)
		if n > 0 && out[n-1].Overlaps(p) {
			continue
		}
		for ; n > 0 && out[n-1].Bits() == p.Bits(); n-- {
			whole := netip.PrefixFrom(p.Addr(), p.Bits()-1).Masked()
			if !whole.Overlaps(out[n-1]) {
				break
			}
			p = whole
		}
		out = append(out[:n], p)
	}
	return out
}

// within reports whether blocks, a result of union, has all or some addresses of p.
func within(p netip.Prefix, blocks []netip.Prefix) (all, some bool) {
	i, found := slices.BinarySearchFunc(blocks, p, netip.Prefix.Compare)
	all = found || i > 0 && blocks[i-1].Overlaps(p)
	return all, all || i < len(blocks) && blocks[i].Overlaps(p)
}

// enclosing returns, for each block, the index of the first other block that has all its
// addresses, or -1. Of equal blocks, the first one does not count the others.
func enclosing(blocks []netip.Prefix) []int {
	order := make([]int, len(blocks))
	for i := range order {
		order[i] = i
	}
	slices.SortStableFunc(order, func(a, b int) int { return blocks[a].Compare(blocks[b]) })
	out := make([]int, len(blocks))
	var stack []int // the blocks that have the last one
	for _, i := range order {
		for len(stack) > 0 && !blocks[stack[len(stack)-1]].Overlaps(blocks[i]) {
			stack = stack[:len(stack)-1]
		}
		out[i] = -1
		if len(stack) > 0 {
			last := stack[len(stack)-1]
			if out[i] = last; out[last] >= 0 {
				out[i] = min(last, out[last])
			}
		}
		stack = append(stack, i)
	}
	return out
}
