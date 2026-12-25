package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/apimachinery/pkg/util/wait"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

const (
	cleanupArg = "cleanup"
	// requestTimeout is separate from the timeout of the command, so that the last
	// requests can complete and the error has the names of the nodes.
	requestTimeout = 10 * time.Second
)

func cleanupCommand(o *options) *cobra.Command {
	var timeout time.Duration
	c := &cobra.Command{
		Use: "cleanup", Short: "Remove the pinned programs from each node, before the removal of Rhodamine", Args: cobra.NoArgs,
		Long: `Remove the pinned programs and maps from each node.

Without this step, the kernel continues to enforce the last rules after the
removal of Rhodamine. The command replaces the pods of the DaemonSet with pods that
only remove the programs, so all enforcement stops. When all nodes are clean, it
deletes the DaemonSet. If a node is not clean in time, the DaemonSet stays, and a
second run continues.

"helm uninstall" runs this command before it removes the release. If that failed,
"helm rollback" to the last revision starts Rhodamine again. If you ran the command
yourself, "helm upgrade" does the same.`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			kube, _, err := o.connect(cmd.ErrOrStderr())
			if err != nil {
				return err
			}
			return cleanUp(cmd.Context(), kube, o.namespace, timeout, cmd.ErrOrStderr())
		},
	}
	c.Flags().DurationVar(&timeout, "timeout", 4*time.Minute, "maximum time for all nodes")
	return c
}

// cleanUp changes the DaemonSet, waits until each node removed the programs, and
// deletes the DaemonSet, because Helm cannot change it back. A new pod starts only
// after the old one ended, so no agent can pin the programs again.
func cleanUp(ctx context.Context, kube client.Client, namespace string, timeout time.Duration, log io.Writer) error {
	var node appsv1.DaemonSet
	key := types.NamespacedName{Namespace: namespace, Name: nodeDaemonSet}
	err := kube.Get(ctx, key, &node)
	if apierrors.IsNotFound(err) {
		// The removal of the release after a manual cleanup must not fail.
		_, _ = fmt.Fprintf(log, "the DaemonSet %s does not exist, so no node changed\n", key)
		return nil
	}
	if err != nil {
		return fmt.Errorf("reading the DaemonSet %s: %w", key, err)
	}
	old := node.DeepCopy()
	if err := onlyCleanUp(&node.Spec); err != nil {
		return fmt.Errorf("changing the DaemonSet %s: %w", key, err)
	}
	if err := kube.Patch(ctx, &node, client.MergeFrom(old)); err != nil {
		return fmt.Errorf("changing the DaemonSet %s: %w", key, err)
	}
	generation := node.Generation

	clean, remaining := map[string]bool{}, "the state of the nodes is not known"
	var failed error // of the last request; the API server can be absent for some time
	err = wait.PollUntilContextTimeout(ctx, time.Second, timeout, true, func(context.Context) (bool, error) {
		ctx, cancel := context.WithTimeout(ctx, requestTimeout)
		defer cancel()
		if err := kube.Get(ctx, key, &node); err != nil {
			failed = fmt.Errorf("reading the DaemonSet %s: %w", key, err)
			if apierrors.IsNotFound(err) {
				return false, failed
			}
			return false, nil
		}
		var pods corev1.PodList
		if failed = kube.List(ctx, &pods, client.InNamespace(namespace), client.MatchingLabels(nodeLabels)); failed != nil {
			failed = fmt.Errorf("listing agent pods: %w", failed)
			return false, nil
		}
		nodes := cleanNodes(pods.Items)
		var names []string
		for _, name := range slices.Sorted(maps.Keys(nodes)) {
			switch {
			case !nodes[name]:
				names = append(names, name)
			case !clean[name]:
				clean[name] = true
				_, _ = fmt.Fprintf(log, "node %s is clean\n", name)
			}
		}
		if missing := int(node.Status.DesiredNumberScheduled) - len(nodes); missing > 0 {
			names = append(names, fmt.Sprintf("%d without a pod", missing))
		}
		if len(names) == 0 && node.Status.ObservedGeneration < generation {
			remaining = "the DaemonSet controller did not see the change"
			return false, nil
		}
		remaining = "nodes that are not clean: " + strings.Join(names, ", ")
		return len(names) == 0, nil
	})
	if errors.Is(err, context.DeadlineExceeded) {
		return errors.Join(fmt.Errorf("the cleanup did not complete in %s: %s", timeout, remaining), failed)
	}
	if err != nil {
		return err
	}
	if err := kube.Delete(ctx, &node, client.Preconditions{UID: &old.UID}); client.IgnoreNotFound(err) != nil {
		return fmt.Errorf("deleting the DaemonSet %s: %w", key, err)
	}
	return nil
}

// onlyCleanUp keeps the image, the mounts, and the privileges of the agent, and
// removes all that could make or need a pinned program.
func onlyCleanUp(spec *appsv1.DaemonSetSpec) error {
	c := agentOf(&spec.Template.Spec)
	if c == nil {
		return fmt.Errorf("no container has the name %s", agentContainer)
	}
	agent := *c
	agent.Args = []string{cleanupArg}
	agent.StartupProbe, agent.LivenessProbe, agent.ReadinessProbe = nil, nil, nil
	agent.RestartPolicy = nil // only an init container can have it
	spec.Template.Spec.InitContainers, spec.Template.Spec.Containers = nil, []corev1.Container{agent}
	spec.UpdateStrategy = appsv1.DaemonSetUpdateStrategy{
		Type:          appsv1.RollingUpdateDaemonSetStrategyType,
		RollingUpdate: &appsv1.RollingUpdateDaemonSet{MaxUnavailable: new(intstr.FromString("100%"))},
	}
	return nil
}

// cleanNodes tells for each node with a pod whether the pod removed the programs.
// The exit code is the evidence, because a container without a probe is ready
// before it did its work.
func cleanNodes(pods []corev1.Pod) map[string]bool {
	nodes := map[string]bool{}
	for _, p := range pods {
		if p.Spec.NodeName == "" {
			continue
		}
		c := agentOf(&p.Spec)
		done := p.DeletionTimestamp == nil && c != nil && slices.Equal(c.Args, []string{cleanupArg}) &&
			slices.ContainsFunc(p.Status.ContainerStatuses, func(s corev1.ContainerStatus) bool {
				return s.Name == agentContainer && (succeeded(s.State) || succeeded(s.LastTerminationState))
			})
		other, ok := nodes[p.Spec.NodeName]
		nodes[p.Spec.NodeName] = done && (other || !ok)
	}
	return nodes
}

func succeeded(s corev1.ContainerState) bool {
	return s.Terminated != nil && s.Terminated.ExitCode == 0
}

// agentOf returns the container of the agent, which is a sidecar of the wire
// proxy, or nil.
func agentOf(spec *corev1.PodSpec) *corev1.Container {
	for _, list := range [][]corev1.Container{spec.InitContainers, spec.Containers} {
		for i := range list {
			if list[i].Name == agentContainer {
				return &list[i]
			}
		}
	}
	return nil
}
