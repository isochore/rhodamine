package cli

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/client-go/kubernetes"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

const (
	agentImage    = "ghcr.io/isochore/rhodamine/agent"
	deleteTimeout = 30 * time.Second
)

// poolLabels name the node pool on the managed Kubernetes services.
var poolLabels = []string{
	"cloud.google.com/gke-nodepool", "eks.amazonaws.com/nodegroup", "karpenter.sh/nodepool", "kubernetes.azure.com/agentpool",
}

// nodePool is a group of nodes that have the same kernel.
type nodePool struct {
	Name  string `json:"name"`
	Nodes int    `json:"nodes"`
	node  string // where the check runs
}

// nodeCheck is the output of the check command of the agent.
type nodeCheck struct {
	Kernel        string   `json:"kernel"`
	Architecture  string   `json:"architecture"`
	Hooks         string   `json:"hooks"`
	HooksReliable bool     `json:"hooksReliable"`
	TaskScope     bool     `json:"taskScope"`
	UnixStreams   bool     `json:"unixStreams"`
	Geneve        bool     `json:"geneve"`
	Problems      []string `json:"problems,omitempty"`
}

type poolResult struct {
	nodePool
	Tier string `json:"tier"` // Full, Minimum, or Unsupported
	nodeCheck
}

func checkCommand(o *options) *cobra.Command {
	var image, namespace string
	var timeout time.Duration
	c := &cobra.Command{
		Use: "check", Short: "Find the capability tier of each node pool",
		Long: `Find the capability tier of each node pool.

The command runs one pod without privileges for each group of nodes that have
the same pool, kernel, and architecture. It always deletes the pods. A node that
is not ready is not in the result. The result comes from the type information of
the kernel. If the kernel can change its preemption mode, the result is the one
for the mode "full". The agent does a full probe when it starts, and
"rhodaminectl status" shows that result.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			kube, cfg, err := o.connect(cmd.ErrOrStderr())
			if err != nil {
				return err
			}
			logs, err := kubernetes.NewForConfig(cfg)
			if err != nil {
				return fmt.Errorf("creating the client: %w", err)
			}
			var nodes corev1.NodeList
			if err := kube.List(cmd.Context(), &nodes); err != nil {
				return fmt.Errorf("listing nodes: %w", err)
			}
			pools := nodePools(nodes.Items)
			if len(pools) == 0 {
				return fmt.Errorf("none of the %d nodes is ready", len(nodes.Items))
			}
			ctx, cancel := context.WithTimeout(cmd.Context(), timeout)
			defer cancel()
			results := []poolResult{}
			var errs []error
			for _, pool := range pools {
				check, err := checkNode(ctx, kube, logs, pool.node, namespace, image)
				if err != nil {
					errs = append(errs, fmt.Errorf("checking node pool %s: %w", pool.Name, err))
					continue
				}
				results = append(results, poolResult{pool, tier(check), check})
			}
			if err := o.print(cmd.OutOrStdout(), results, func(w io.Writer) { poolTable(w, results) }); err != nil {
				return err
			}
			if slices.ContainsFunc(results, func(r poolResult) bool { return r.Tier == "Unsupported" }) {
				errs = append(errs, ErrFindings)
			}
			return errors.Join(errs...)
		},
	}
	c.Flags().StringVar(&image, "image", agentImage+":"+o.version, "image of the agent")
	c.Flags().StringVarP(&namespace, "namespace", "n", "default", "namespace for the check pods")
	c.Flags().DurationVar(&timeout, "timeout", 3*time.Minute, "time limit for all pods")
	return c
}

func poolTable(w io.Writer, results []poolResult) {
	row(w, "NODE POOL", "NODES", "TIER", "HOOKS", "TASKSCOPE", "UNIXSTREAMS", "TCX", "KERNEL", "ARCH", "PROBLEMS")
	for _, r := range results {
		row(w, r.Name, r.Nodes, r.Tier, r.Hooks, r.TaskScope, r.UnixStreams, r.Geneve, r.Kernel, r.Architecture, strings.Join(r.Problems, "; "))
	}
}

func tier(c nodeCheck) string {
	switch {
	case len(c.Problems) > 0:
		return "Unsupported"
	case !c.HooksReliable:
		return "Minimum"
	default:
		return "Full"
	}
}

// nodePools groups the ready nodes by pool, kernel, and architecture.
func nodePools(nodes []corev1.Node) []nodePool {
	type key struct{ pool, kernel, arch string }
	pools := map[key]*nodePool{}
	for _, n := range nodes {
		ready := slices.ContainsFunc(n.Status.Conditions, func(c corev1.NodeCondition) bool {
			return c.Type == corev1.NodeReady && c.Status == corev1.ConditionTrue
		})
		if !ready {
			continue
		}
		k := key{kernel: n.Status.NodeInfo.KernelVersion, arch: n.Status.NodeInfo.Architecture}
		for _, label := range poolLabels {
			k.pool = cmp.Or(k.pool, n.Labels[label])
		}
		if pools[k] == nil {
			pools[k] = &nodePool{Name: cmp.Or(k.pool, k.kernel+"/"+k.arch), node: n.Name}
		}
		pools[k].Nodes++
	}
	out := make([]nodePool, 0, len(pools))
	for _, p := range pools {
		out = append(out, *p)
	}
	slices.SortFunc(out, func(a, b nodePool) int { return cmp.Or(cmp.Compare(a.Name, b.Name), cmp.Compare(a.node, b.node)) })
	return out
}

func checkPod(node, namespace, image string) *corev1.Pod {
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			GenerateName: "check-", Namespace: namespace,
			Labels: map[string]string{"app.kubernetes.io/name": "rhodamine", "app.kubernetes.io/component": "check"},
		},
		Spec: corev1.PodSpec{
			NodeName:                     node,
			RestartPolicy:                corev1.RestartPolicyNever,
			ActiveDeadlineSeconds:        new(int64(120)),
			AutomountServiceAccountToken: new(false),
			Tolerations:                  []corev1.Toleration{{Operator: corev1.TolerationOpExists}},
			SecurityContext: &corev1.PodSecurityContext{
				RunAsNonRoot: new(true), RunAsUser: new(int64(65532)), RunAsGroup: new(int64(65532)),
				SeccompProfile: &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault},
			},
			Containers: []corev1.Container{{
				Name: "check", Image: image, Args: []string{"check"},
				TerminationMessagePolicy: corev1.TerminationMessageFallbackToLogsOnError,
				SecurityContext: &corev1.SecurityContext{
					AllowPrivilegeEscalation: new(false), ReadOnlyRootFilesystem: new(true),
					Capabilities: &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}},
				},
			}},
		},
	}
}

func checkNode(ctx context.Context, kube client.Client, logs kubernetes.Interface, node, namespace, image string) (result nodeCheck, err error) {
	pod := checkPod(node, namespace, image)
	if err := kube.Create(ctx, pod); err != nil {
		return result, fmt.Errorf("creating the check pod: %w", err)
	}
	defer func() {
		// The deletion must also run after an interrupt or a timeout.
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), deleteTimeout)
		defer cancel()
		if deleteErr := kube.Delete(ctx, pod, client.GracePeriodSeconds(0)); client.IgnoreNotFound(deleteErr) != nil {
			err = errors.Join(err, fmt.Errorf("deleting the check pod %s/%s: %w", namespace, pod.Name, deleteErr))
		}
	}()
	err = wait.PollUntilContextCancel(ctx, time.Second, true, func(ctx context.Context) (bool, error) {
		if err := kube.Get(ctx, client.ObjectKeyFromObject(pod), pod); err != nil {
			return false, fmt.Errorf("reading the check pod: %w", err)
		}
		if pod.Status.Phase == corev1.PodFailed {
			return false, fmt.Errorf("the check pod failed: %s", podFailure(pod))
		}
		return pod.Status.Phase == corev1.PodSucceeded, nil
	})
	if errors.Is(err, context.DeadlineExceeded) {
		return result, fmt.Errorf("the check pod did not complete: %s", podFailure(pod))
	}
	if err != nil {
		return result, err
	}
	b, err := logs.CoreV1().Pods(namespace).GetLogs(pod.Name, &corev1.PodLogOptions{LimitBytes: new(int64(1 << 16))}).DoRaw(ctx)
	if err != nil {
		return result, fmt.Errorf("reading the log of the check pod: %w", err)
	}
	if err := json.Unmarshal(b, &result); err != nil {
		return result, fmt.Errorf("reading the log of the check pod: %w", err)
	}
	return result, nil
}

func podFailure(pod *corev1.Pod) string {
	for _, s := range pod.Status.ContainerStatuses {
		if t := s.State.Terminated; t != nil {
			return fmt.Sprintf("%s (exit status %d) %s", t.Reason, t.ExitCode, t.Message)
		}
		if w := s.State.Waiting; w != nil {
			return w.Reason + " " + w.Message
		}
	}
	return cmp.Or(pod.Status.Message, string(pod.Status.Phase))
}
