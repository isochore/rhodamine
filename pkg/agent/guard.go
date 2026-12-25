//go:build linux

package agent

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	pb "github.com/isochore/rhodamine/api/proto/v1alpha1"
	"github.com/isochore/rhodamine/pkg/datapath"
	"github.com/isochore/rhodamine/pkg/lattice"
)

// syncGuards sets the bounds for the claims that a pod can write to. The bounds apply to all
// data of the pod if the kernel does not see each file that the pod opens. unseen tells that
// the pod could have opened a file before the kernel had its entry.
func (a *Agent) syncGuards(p *pod, want *pb.Pod, unseen bool) error {
	set := a.registry.policies[want.PolicySet]
	bounds := make(map[string]datapath.Bounds, len(want.Claims))
	guarded := false
	for claim := range want.Claims {
		var err error
		if bounds[claim], err = claimBounds(set, claim); err != nil {
			return err
		}
		guarded = guarded || bounds[claim].Rule != 0
	}
	if p.bounds != nil && maps.Equal(p.bounds, bounds) && !unseen {
		return nil
	}
	if set == nil {
		// DeleteLimits keeps the bounds of the volumes, and a later policy set must not find them.
		if err := a.datapath.SetLimits(p.cgroup.id, p.slot, datapath.Limits{}); err != nil {
			return err
		}
		if err := a.datapath.DeleteLimits(p.cgroup.id, p.slot); err != nil {
			return err
		}
		p.bounds = bounds
		return nil
	}
	var devices map[string]uint64
	if guarded && a.caps.Hooks != datapath.HooksNone && !a.caps.SkipsHooks {
		var err error
		if devices, err = volumeDevices(a.opts.KubeletDir, p.uid); err != nil {
			return err
		}
	}
	limits := datapath.Limits{Volumes: map[uint64]datapath.Bounds{}}
	var hidden datapath.Bounds
	// The bounds of two claims have the rule of the last one, which a restart must not change.
	for _, claim := range slices.Sorted(maps.Keys(want.Claims)) {
		if dev, visible := devices[want.Claims[claim]]; visible {
			limits.Volumes[dev] = limits.Volumes[dev].Meet(bounds[claim])
		} else {
			hidden = hidden.Meet(bounds[claim])
		}
		if unseen {
			limits.Hidden = limits.Hidden.Meet(bounds[claim])
		}
	}
	limits.Hidden = limits.Hidden.Meet(hidden)
	if err := a.datapath.SetLimits(p.cgroup.id, p.slot, limits); err != nil {
		return err
	}
	p.bounds, p.hidden = bounds, hidden
	return nil
}

// reportUnlimited reports a pod that got a label over the bounds of a volume while it could write
// to this volume. The controller removes a pod whose containers stopped. The label of the
// namespace that the pod then gets is not the label of data that it received.
func (a *Agent) reportUnlimited(ctx context.Context, p *pod) {
	set := a.registry.policy(p.entry.Policy)
	ended := p.stopped || p.sent && a.registry.config.own(&p.sandbox) == nil
	if set == nil || ended || !a.datapath.Exceeded(p.slot) {
		return
	}
	label := a.datapath.Label(p.slot)
	guards := p.claimGuards(set, label)
	if len(guards) == 0 {
		return
	}
	reason := "the pod got this label while it could write to the volume; start the pod again"
	if p.hidden.Rule != 0 && !label.Satisfies(p.hidden.Enforce.Meet(p.hidden.Audit)) {
		reason = "the kernel does not see each file that the pod opens in the volume, so the pod can write to it with this label; a new start does not correct this"
	}
	a.events.add(ctx, &pb.Event{
		Kind: pb.Event_KIND_VIOLATION, PodUid: p.uid, Namespace: p.sandbox.namespace, Pod: p.sandbox.name,
		Label: label.Proto(), Rules: guards, Reason: reason,
	})
}

// claimGuards returns the guards of all volumes of p that l does not satisfy.
func (p *pod) claimGuards(set *policy, l lattice.Label) []string {
	var names []string
	for _, b := range p.bounds {
		if rule := set.rule(b.Rule); rule != nil {
			names = append(names, ruleNames(rule, pb.Event_KIND_VIOLATION, l)...)
		}
	}
	slices.Sort(names)
	return slices.Compact(names)
}

// claimBounds returns the bounds for a claim. The rule of the last pattern has all of them.
func claimBounds(set *policy, claim string) (datapath.Bounds, error) {
	var out datapath.Bounds
	for _, c := range set.claims() {
		if prefix, wildcard := strings.CutSuffix(c.Pattern, "*"); claim != anyClaim && claim != prefix && (!wildcard || !strings.HasPrefix(claim, prefix)) {
			continue
		}
		rule := set.rule(c.Rule)
		if rule == nil {
			return out, fmt.Errorf("the pattern %q has the rule %d, which does not exist", c.Pattern, c.Rule)
		}
		enforce, errE := lattice.GuardFromProto(rule.OpaqueEnforce)
		audit, errA := lattice.GuardFromProto(rule.OpaqueAudit)
		if err := errors.Join(errE, errA); err != nil {
			return out, fmt.Errorf("reading the guards of the pattern %q: %w", c.Pattern, err)
		}
		out = out.Meet(datapath.Bounds{Enforce: enforce, Audit: audit, Rule: c.Rule})
	}
	return out, nil
}

func (s *policy) claims() []*pb.ClaimRule {
	if s == nil {
		return nil
	}
	return s.resource.GetPolicySet().GetClaims()
}
