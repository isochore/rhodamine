package controller

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"k8s.io/apimachinery/pkg/api/equality"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/isoyuki/laminar/api/v1alpha1"
	"github.com/isoyuki/laminar/pkg/policy"
)

const (
	maxMessage = 32768 // limit of a condition
	maxNames   = 5     // in the message about privileged pods
)

// statusReconciler writes the status of all policies, bindings, and dictionaries
// from the newest state. Only the leader runs it.
type statusReconciler struct {
	client   client.Client
	store    *store
	settings policy.Settings
}

func (r *statusReconciler) Reconcile(ctx context.Context, _ ctrl.Request) (ctrl.Result, error) {
	st, _ := r.store.get()
	if st == nil {
		return ctrl.Result{}, nil // the first state starts a new request
	}
	var errs []error
	if d := st.report.stored; d != nil {
		next := d.object.DeepCopy()
		next.Status.Current, next.Status.Previous = d.record.Current, d.record.Previous
		reason, message := "Accepted", ""
		if d.err != nil {
			reason, message = "EpochNotPermitted", d.err.Error()
		}
		setCondition(&next.Status.Conditions, next.Generation, v1alpha1.ConditionAccepted, d.err == nil, reason, message)
		errs = append(errs, r.write(ctx, d.object, next))
	}
	bindings := map[string]*bindingReport{}
	for i := range st.report.bindings {
		b := &st.report.bindings[i]
		bindings[b.name()] = b
		next := b.object.DeepCopy()
		next.Status.Effective = b.effective
		setCondition(&next.Status.Conditions, next.Generation, v1alpha1.ConditionAccepted, b.effective != nil, b.reason, b.message)
		errs = append(errs, r.write(ctx, b.object, next))
	}
	for _, p := range st.report.policies {
		next := p.object.DeepCopy()
		next.Status.SelectedPods = p.selected
		r.setPolicyConditions(next, p, st.report, bindings)
		errs = append(errs, r.write(ctx, p.object, next))
	}
	return ctrl.Result{}, errors.Join(errs...)
}

func (r *statusReconciler) setPolicyConditions(next *v1alpha1.FlowLatticePolicy, p policyReport, all report, bindings map[string]*bindingReport) {
	var faults, unresolved, warnings []policy.Finding
	if p.err != nil {
		faults = append(faults, policy.Finding{Code: "Invalid", Message: p.err.Error()})
	}
	for _, f := range policy.Lint(policy.Input{
		Policies:   []*v1alpha1.FlowLatticePolicy{p.object},
		Dictionary: all.dictionary,
		Services:   all.services,
		Settings:   r.settings,
	}) {
		switch f.Code {
		case policy.InvalidSelector, policy.UnknownCompartment:
			faults = append(faults, f)
		case policy.UnresolvedService:
			unresolved = append(unresolved, f)
		default:
			warnings = append(warnings, f)
		}
	}
	for _, g := range p.object.Spec.SinkGuards {
		ref := g.OnViolation.DeclassifierBindingRef
		if ref == "" {
			continue
		}
		if b := bindings[p.object.Namespace+"/"+ref]; b == nil {
			unresolved = append(unresolved, policy.Finding{Item: string(g.Name), Code: "UnresolvedBinding", Message: fmt.Sprintf("the DeclassifierBinding %q does not exist", ref)})
		} else if b.effective == nil {
			unresolved = append(unresolved, policy.Finding{Item: string(g.Name), Code: "UnresolvedBinding", Message: fmt.Sprintf("the DeclassifierBinding %q has no effect: %s", ref, b.message)})
		}
	}
	set := func(condition, reason string, faults, notes []policy.Finding) {
		ok := len(faults) == 0
		if !ok {
			reason, notes = string(faults[0].Code), faults
		}
		setCondition(&next.Status.Conditions, next.Generation, condition, ok, reason, message(notes))
	}
	set(v1alpha1.ConditionAccepted, "Accepted", faults, warnings)
	set(v1alpha1.ConditionResolvedRefs, "ResolvedRefs", unresolved, nil)
	var privileged []policy.Finding
	if n := len(p.privileged); n > 0 {
		names := strings.Join(p.privileged[:min(n, maxNames)], ", ")
		if n > maxNames {
			names += ", ..."
		}
		privileged = append(privileged, policy.Finding{Code: "PrivilegedPods", Message: fmt.Sprintf(
			"selected pods that can avoid the guards, because of privileged, hostPID, hostIPC, a hostPath volume, or an added capability: %d (%s)", n, names)})
	}
	set(v1alpha1.ConditionPodsConfined, "PodsConfined", privileged, nil)
}

func message(findings []policy.Finding) string {
	lines := make([]string, 0, len(findings))
	for _, f := range findings {
		lines = append(lines, strings.TrimPrefix(f.Item+": "+f.Message, ": "))
	}
	text := strings.Join(slices.Compact(lines), "\n")
	return strings.ToValidUTF8(text[:min(len(text), maxMessage)], "")
}

// write patches the status if it changed.
func (r *statusReconciler) write(ctx context.Context, old, next client.Object) error {
	if equality.Semantic.DeepEqual(old, next) {
		return nil
	}
	err := client.IgnoreNotFound(r.client.Status().Patch(ctx, next, client.MergeFrom(old)))
	if err != nil {
		return fmt.Errorf("writing the status of %s: %w", client.ObjectKeyFromObject(old), err)
	}
	return nil
}
