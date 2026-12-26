package cli

import (
	"context"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/spf13/cobra"
	appsv1 "k8s.io/api/apps/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/isochore/rhodamine/api/v1alpha1"
)

const (
	nodeDaemonSet        = "node"
	controllerDeployment = "controller"
	enforcerDeployment   = "enforcer"
)

type componentStatus struct {
	Name    string `json:"name"`
	Ready   int32  `json:"ready"`
	Desired int32  `json:"desired"`
	Image   string `json:"image"`
}

type objectStatus struct {
	Name    string `json:"name"`
	Ready   bool   `json:"ready"`
	Message string `json:"message,omitempty"`
}

type policyStatus struct {
	objectStatus
	Mode         string `json:"mode"`
	Granularity  string `json:"granularity"`
	SelectedPods int32  `json:"selectedPods"`
	// Confined is false if a selected pod can avoid the guards. It has no effect on
	// Healthy, because the policy is in effect for all other pods.
	Confined bool `json:"confined"`
}

type nodeStatus struct {
	objectStatus
	Version      string                     `json:"version"`
	Capabilities *v1alpha1.NodeCapabilities `json:"capabilities,omitempty"`
}

type installation struct {
	Healthy    bool              `json:"healthy"`
	Components []componentStatus `json:"components"`
	Nodes      []nodeStatus      `json:"nodes"`
	Dictionary *objectStatus     `json:"dictionary,omitempty"`
	Policies   []policyStatus    `json:"policies"`
	Bindings   []objectStatus    `json:"bindings"`
}

func statusCommand(o *options) *cobra.Command {
	return &cobra.Command{
		Use: "status", Short: "Show components, nodes, and policies", Args: cobra.NoArgs,
		Long: `Show components, nodes, and policies.

The column CONFINED is false if a policy selects a pod that can avoid the guards,
because of a privilege, a runtime class, or a node without enforcement. The exit
status is 1 if a component, a node, or an object is not ready. Such a pod does not
change the exit status.`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			kube, _, err := o.connect(cmd.ErrOrStderr())
			if err != nil {
				return err
			}
			s, err := readInstallation(cmd.Context(), kube, o.namespace)
			if err != nil {
				return err
			}
			if err := o.print(cmd.OutOrStdout(), s, s.table); err != nil {
				return err
			}
			if !s.Healthy {
				return ErrFindings
			}
			return nil
		},
	}
}

func readInstallation(ctx context.Context, kube client.Client, namespace string) (*installation, error) {
	s := &installation{Components: []componentStatus{}, Nodes: []nodeStatus{}, Policies: []policyStatus{}, Bindings: []objectStatus{}}

	var node appsv1.DaemonSet
	if err := kube.Get(ctx, types.NamespacedName{Namespace: namespace, Name: nodeDaemonSet}, &node); err != nil {
		return nil, fmt.Errorf("reading the DaemonSet %s/%s: %w", namespace, nodeDaemonSet, err)
	}
	image := ""
	if c := agentOf(&node.Spec.Template.Spec); c != nil {
		image = c.Image
	}
	s.Components = append(s.Components, componentStatus{nodeDaemonSet, node.Status.NumberReady, node.Status.DesiredNumberScheduled, image})
	for _, name := range []string{controllerDeployment, enforcerDeployment} {
		var d appsv1.Deployment
		err := kube.Get(ctx, types.NamespacedName{Namespace: namespace, Name: name}, &d)
		if apierrors.IsNotFound(err) && name == enforcerDeployment {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("reading the Deployment %s/%s: %w", namespace, name, err)
		}
		s.Components = append(s.Components, componentStatus{name, d.Status.ReadyReplicas, ptr.Deref(d.Spec.Replicas, 1), d.Spec.Template.Spec.Containers[0].Image})
	}

	var nodes v1alpha1.FlowNodeList
	if err := kube.List(ctx, &nodes); err != nil {
		return nil, fmt.Errorf("listing nodes: %w", err)
	}
	for _, n := range nodes.Items {
		if c := meta.FindStatusCondition(n.Status.Conditions, v1alpha1.ConditionConnected); c != nil && c.Reason == v1alpha1.ReasonNodeDeleted {
			continue
		}
		connected := condition(n.Name, v1alpha1.ConditionConnected, n.Status.Conditions)
		if connected.Ready {
			connected.Message = condition(n.Name, v1alpha1.ConditionFunctionsAvailable, n.Status.Conditions).Message
		}
		s.Nodes = append(s.Nodes, nodeStatus{connected, n.Status.AgentVersion, n.Status.Capabilities})
	}
	var dictionary v1alpha1.CompartmentDictionary
	err := kube.Get(ctx, types.NamespacedName{Name: v1alpha1.DictionaryName}, &dictionary)
	if err != nil && !apierrors.IsNotFound(err) {
		return nil, fmt.Errorf("reading the dictionary: %w", err)
	}
	if err == nil {
		d := condition(dictionary.Name, v1alpha1.ConditionAccepted, dictionary.Status.Conditions)
		s.Dictionary = &d
	}
	var policies v1alpha1.FlowLatticePolicyList
	if err := kube.List(ctx, &policies); err != nil {
		return nil, fmt.Errorf("listing policies: %w", err)
	}
	for _, p := range policies.Items {
		accepted := condition(p.Namespace+"/"+p.Name, v1alpha1.ConditionAccepted, p.Status.Conditions)
		confined := condition(p.Name, v1alpha1.ConditionPodsConfined, p.Status.Conditions)
		if accepted.Ready {
			accepted.Message = confined.Message
		}
		s.Policies = append(s.Policies, policyStatus{
			accepted, string(p.Spec.EnforcementMode), string(p.Spec.GranularityMode), p.Status.SelectedPods, confined.Ready,
		})
	}
	var bindings v1alpha1.DeclassifierBindingList
	if err := kube.List(ctx, &bindings); err != nil {
		return nil, fmt.Errorf("listing declassifier bindings: %w", err)
	}
	for _, b := range bindings.Items {
		s.Bindings = append(s.Bindings, condition(b.Namespace+"/"+b.Name, v1alpha1.ConditionAccepted, b.Status.Conditions))
	}
	s.Healthy = !slices.ContainsFunc(s.Components, func(c componentStatus) bool { return c.Ready < c.Desired || c.Desired == 0 }) &&
		!slices.ContainsFunc(s.Nodes, func(n nodeStatus) bool { return !n.Ready }) &&
		!slices.ContainsFunc(s.Policies, func(p policyStatus) bool { return !p.Ready }) &&
		!slices.ContainsFunc(s.Bindings, func(b objectStatus) bool { return !b.Ready }) &&
		(s.Dictionary == nil || s.Dictionary.Ready)
	return s, nil
}

func condition(name, kind string, conditions []metav1.Condition) objectStatus {
	c := meta.FindStatusCondition(conditions, kind)
	switch {
	case c == nil:
		return objectStatus{Name: name, Message: "no " + kind + " condition"}
	case c.Status == metav1.ConditionTrue:
		return objectStatus{Name: name, Ready: true}
	default:
		return objectStatus{Name: name, Message: c.Reason + ": " + c.Message}
	}
}

func (s *installation) table(w io.Writer) {
	row(w, "COMPONENT", "READY", "IMAGE")
	for _, c := range s.Components {
		row(w, c.Name, fmt.Sprintf("%d/%d", c.Ready, c.Desired), c.Image)
	}
	_, _ = fmt.Fprintln(w)
	row(w, "NODE", "CONNECTED", "HOOKS", "TASKSCOPE", "GENEVE", "SANDBOXES", "KERNEL", "VERSION", "MESSAGE")
	for _, n := range s.Nodes {
		c := n.Capabilities
		if c == nil {
			c = &v1alpha1.NodeCapabilities{}
		}
		row(w, n.Name, n.Ready, c.Hooks, c.TaskScope, c.Geneve, c.Sandboxes, c.Kernel, n.Version, n.Message)
	}
	_, _ = fmt.Fprintln(w)
	row(w, "POLICY", "ACCEPTED", "CONFINED", "MODE", "GRANULARITY", "PODS", "MESSAGE")
	for _, p := range s.Policies {
		row(w, p.Name, p.Ready, p.Confined, p.Mode, p.Granularity, p.SelectedPods, p.Message)
	}
	others := s.Bindings
	if s.Dictionary != nil {
		others = append([]objectStatus{*s.Dictionary}, others...)
	}
	if len(others) == 0 {
		return
	}
	_, _ = fmt.Fprintln(w)
	row(w, "DICTIONARY OR BINDING", "ACCEPTED", "MESSAGE")
	for _, b := range others {
		row(w, strings.TrimPrefix(b.Name, "/"), b.Ready, b.Message)
	}
}
