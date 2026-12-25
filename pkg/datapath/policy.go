//go:build linux

package datapath

import (
	"errors"
	"fmt"
	"maps"
	"math"
	"net/netip"
	"slices"

	"github.com/cilium/ebpf"

	pb "github.com/isochore/rhodamine/api/proto/v1alpha1"
	"github.com/isochore/rhodamine/pkg/lattice"
)

// ruleKeyBits is the part of a rule key before the address.
const ruleKeyBits = 64

// WritePolicy adds the rules of a policy set. No pod can use the ID before
// WritePolicy returns nil. After an error, no rule of the set stays.
func (d *Datapath) WritePolicy(id uint32, set *pb.PolicySet) error {
	entries, err := compile(id, set)
	if err != nil {
		return fmt.Errorf("checking policy set %d: %w", id, err)
	}
	m := d.core.Maps[coreMapRules]
	var written []coreRuleKey
	for key, rule := range entries {
		if err := m.Put(key, rule); err != nil {
			return errors.Join(fmt.Errorf("writing policy set %d: %w", id, err), deleteKeys(m, written))
		}
		written = append(written, key)
	}
	return nil
}

// compile checks a policy set and returns its kernel form.
func compile(id uint32, set *pb.PolicySet) (map[coreRuleKey]coreRule, error) {
	if id == 0 {
		return nil, errors.New("the ID 0 is for ungoverned pods")
	}
	rules := make([]coreRule, len(set.GetRules()))
	for i, r := range set.GetRules() {
		if r.GetIndex() != uint32(i)+1 {
			return nil, fmt.Errorf("rule %d has the index %d", i+1, r.GetIndex())
		}
		var err error
		if rules[i], err = compileRule(r); err != nil {
			return nil, fmt.Errorf("rule %d: %w", i+1, err)
		}
	}
	if int64(set.GetExternalRule()) > int64(len(rules)) {
		return nil, fmt.Errorf("the external rule %d does not exist", set.GetExternalRule())
	}
	for _, f := range set.GetFqdns() {
		if err := checkTarget(f.GetPort(), f.GetProtocol(), f.GetRule(), len(rules)); err != nil {
			return nil, fmt.Errorf("pattern %q: %w", f.GetPattern(), err)
		}
	}
	entries := make(map[coreRuleKey]coreRule, len(set.GetPrefixes()))
	for _, p := range set.GetPrefixes() {
		addr, ok := netip.AddrFromSlice(p.GetAddress())
		if !ok || !addr.Is6() {
			return nil, fmt.Errorf("the address %x does not have 16 bytes", p.GetAddress())
		}
		if p.GetLength() > 128 {
			return nil, fmt.Errorf("the prefix length of %s is %d", addr, p.GetLength())
		}
		if netip.PrefixFrom(netip.AddrFrom16(addr.As16()), int(p.GetLength())).Masked().Addr() != addr {
			return nil, fmt.Errorf("the prefix %s/%d has host bits", addr, p.GetLength())
		}
		if err := checkTarget(p.GetPort(), p.GetProtocol(), p.GetRule(), len(rules)); err != nil {
			return nil, fmt.Errorf("prefix %s/%d: %w", addr, p.GetLength(), err)
		}
		key := coreRuleKey{
			Prefixlen: ruleKeyBits + p.GetLength(), Policy: id,
			Port: swapPort(uint16(p.GetPort())), Protocol: uint8(p.GetProtocol()), Addr: newAddr(addr),
		}
		if _, ok := entries[key]; ok {
			return nil, fmt.Errorf("the prefix %s/%d port %d occurs two times", addr, p.GetLength(), p.GetPort())
		}
		entries[key] = rules[p.GetRule()-1]
	}
	return entries, nil
}

func checkTarget(port, protocol, rule uint32, rules int) error {
	switch {
	case port > math.MaxUint16 || protocol > math.MaxUint8:
		return fmt.Errorf("port %d or protocol %d is out of range", port, protocol)
	case (port == 0) != (protocol == 0):
		return fmt.Errorf("port %d and protocol %d must both be set or both be 0", port, protocol)
	case rule == 0 || int64(rule) > int64(rules):
		return fmt.Errorf("rule %d does not exist", rule)
	}
	return nil
}

func compileRule(r *pb.Rule) (coreRule, error) {
	out := coreRule{Index: r.GetIndex()}
	source, err := lattice.LabelFromProto(r.GetSource())
	if err != nil {
		return out, fmt.Errorf("source: %w", err)
	}
	out.Source = newLabel(source)
	for kind, guard := range map[coreGuardKind]*pb.Guard{
		coreGuardKindGUARD_ENFORCE:        r.GetEnforce(),
		coreGuardKindGUARD_AUDIT:          r.GetAudit(),
		coreGuardKindGUARD_OPAQUE_ENFORCE: r.GetOpaqueEnforce(),
		coreGuardKindGUARD_OPAQUE_AUDIT:   r.GetOpaqueAudit(),
	} {
		g, err := lattice.GuardFromProto(guard)
		if err != nil {
			return out, err
		}
		out.Guards[kind].MaxSecrecy = g.MaxSecrecy
		out.Guards[kind].MinIntegrity = g.MinIntegrity
		out.Guards[kind].Allowed = g.AllowedCompartments
		if g.Closed {
			out.Guards[kind].Closed = 1
		}
	}
	if r.GetRedirect() {
		out.Flags |= uint32(coreRuleFlagRULE_REDIRECT)
	}
	if r.GetFailOpen() {
		out.Flags |= uint32(coreRuleFlagRULE_FAIL_OPEN)
	}
	return out, nil
}

// DeletePolicy removes the rules of a policy set that no pod uses.
func (d *Datapath) DeletePolicy(id uint32) error {
	pods, err := d.Pods()
	if err != nil {
		return err
	}
	for cgroup, p := range pods {
		if p.Policy == id {
			return fmt.Errorf("pod %d uses policy set %d", cgroup, id)
		}
	}
	err = errors.Join(
		deleteMatches(d.core.Maps[coreMapRules], func(k *coreRuleKey, _ *coreRule) bool { return k.Policy == id }),
		deleteMatches(d.core.Maps[coreMapFqdnRules], func(k *coreRuleKey, _ *coreFqdnRule) bool { return k.Policy == id }),
	)
	if err != nil {
		return fmt.Errorf("removing policy set %d: %w", id, err)
	}
	return nil
}

// Policies returns the IDs of the policy sets that have rules in the kernel.
func (d *Datapath) Policies() ([]uint32, error) {
	ids := map[uint32]bool{}
	_, err := matches(d.core.Maps[coreMapRules], func(k *coreRuleKey, _ *coreRule) bool { ids[k.Policy] = true; return false })
	if err != nil {
		return nil, err
	}
	_, err = matches(d.core.Maps[coreMapFqdnRules], func(k *coreRuleKey, _ *coreFqdnRule) bool { ids[k.Policy] = true; return false })
	if err != nil {
		return nil, err
	}
	return slices.Sorted(maps.Keys(ids)), nil
}

// CopyFQDN copies the rules that come from DNS answers to a new policy set. The
// wire proxy can already have a newer rule for an address, so that rule stays. If
// the sets use different dictionaries, bits has each compartment that is in both:
// its bit in to by its bit in from. A nil map leaves the compartments as they are.
func (d *Datapath) CopyFQDN(from, to uint32, bits map[uint32]uint32) error {
	m := d.core.Maps[coreMapFqdnRules]
	copies := map[coreRuleKey]coreFqdnRule{}
	if _, err := matches(m, func(k *coreRuleKey, r *coreFqdnRule) bool {
		if k.Policy == from {
			key := *k
			key.Policy = to
			rule := *r
			if bits != nil {
				translate(&rule.Rule, bits)
			}
			copies[key] = rule
		}
		return false
	}); err != nil {
		return err
	}
	for key, rule := range copies {
		// Without the fix of Linux 6.13, a trie ignores UpdateNoExist. A rule that the proxy
		// adds after this lookup is then lost until the next answer.
		err := m.Lookup(key, new(coreFqdnRule))
		if errors.Is(err, ebpf.ErrKeyNotExist) {
			err = m.Update(key, rule, ebpf.UpdateNoExist)
		}
		if err != nil && !errors.Is(err, ebpf.ErrKeyExist) {
			return fmt.Errorf("copying DNS rules to policy set %d: %w", to, err)
		}
	}
	return nil
}

// translate gives a rule the bits of a different dictionary. The source of a policy with
// an unknown compartment has all 64 bits, also those without a name, so it keeps its bits.
func translate(r *coreRule, bits map[uint32]uint32) {
	r.Source.Compartments |= translateBits(r.Source.Compartments, bits)
	for i := range r.Guards {
		// This guard permits all compartments, also the ones that are new.
		if g := &r.Guards[i]; g.Allowed != math.MaxUint64 {
			g.Allowed = translateBits(g.Allowed, bits)
		}
	}
}

func translateBits(compartments uint64, bits map[uint32]uint32) uint64 {
	var out uint64
	for from, to := range bits {
		out |= compartments >> from & 1 << to
	}
	return out
}
