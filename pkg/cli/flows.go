package cli

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"sync"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/sync/errgroup"
	"google.golang.org/protobuf/encoding/protojson"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/remotecommand"
	"k8s.io/streaming/pkg/httpstream"
	"sigs.k8s.io/controller-runtime/pkg/client"

	pb "github.com/isochore/rhodamine/api/proto/v1alpha1"
	"github.com/isochore/rhodamine/api/v1alpha1"
	"github.com/isochore/rhodamine/pkg/lattice"
)

const (
	agentContainer = "agent"
	agentBinary    = "/agent"
	maxLine        = 64 << 20
)

// nodeLabels select the pods of the node DaemonSet.
var nodeLabels = map[string]string{"app.kubernetes.io/name": "rhodamine", "app.kubernetes.io/component": nodeDaemonSet}

// agents runs commands of the agent in the pods of the node DaemonSet.
type agents struct {
	pods   []corev1.Pod
	config *rest.Config
	kube   kubernetes.Interface
}

// findAgents returns the pods with an agent that runs, or only the one on node.
func (o *options) findAgents(ctx context.Context, kube client.Client, cfg *rest.Config, node string) (*agents, error) {
	var pods corev1.PodList
	if err := kube.List(ctx, &pods, client.InNamespace(o.namespace), client.MatchingLabels(nodeLabels)); err != nil {
		return nil, fmt.Errorf("listing agent pods: %w", err)
	}
	pods.Items = slices.DeleteFunc(pods.Items, func(p corev1.Pod) bool {
		return !agentRuns(&p) || (node != "" && p.Spec.NodeName != node)
	})
	if len(pods.Items) == 0 {
		return nil, fmt.Errorf("no agent pod runs in the namespace %s", strings.TrimSpace(o.namespace+" "+node))
	}
	clientset, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		return nil, fmt.Errorf("creating the client: %w", err)
	}
	return &agents{pods: pods.Items, config: cfg, kube: clientset}, nil
}

// agentRuns does not use the phase, because a pod is pending while its agent, which
// is a sidecar, already runs.
func agentRuns(p *corev1.Pod) bool {
	return slices.ContainsFunc(slices.Concat(p.Status.InitContainerStatuses, p.Status.ContainerStatuses), func(s corev1.ContainerStatus) bool {
		return s.Name == agentContainer && s.State.Running != nil
	})
}

// Exec runs a command in a pod. The WebSocket protocol of a command needs Kubernetes 1.30, so an
// older API server gets SPDY.
func Exec(ctx context.Context, cfg *rest.Config, kube kubernetes.Interface, namespace, pod string, o *corev1.PodExecOptions, stdin io.Reader, stdout io.Writer) error {
	var stderr bytes.Buffer
	o.Stdin, o.Stdout, o.Stderr = stdin != nil, true, true
	url := kube.CoreV1().RESTClient().Post().Resource("pods").Namespace(namespace).Name(pod).SubResource("exec").
		VersionedParams(o, scheme.ParameterCodec).URL()
	websocket, err1 := remotecommand.NewWebSocketExecutor(cfg, "GET", url.String())
	spdy, err2 := remotecommand.NewSPDYExecutor(cfg, "POST", url)
	exec, err3 := remotecommand.NewFallbackExecutor(websocket, spdy, func(err error) bool {
		return httpstream.IsUpgradeFailure(err) || httpstream.IsHTTPSProxyError(err)
	})
	if err := errors.Join(err1, err2, err3); err != nil {
		return fmt.Errorf("opening a command stream to %s: %w", pod, err)
	}
	if err := exec.StreamWithContext(ctx, remotecommand.StreamOptions{Stdin: stdin, Stdout: stdout, Stderr: &stderr}); err != nil {
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(stderr.String()))
	}
	return nil
}

func (a *agents) exec(ctx context.Context, pod *corev1.Pod, stdout io.Writer, args ...string) error {
	err := Exec(ctx, a.config, a.kube, pod.Namespace, pod.Name,
		&corev1.PodExecOptions{Container: agentContainer, Command: append([]string{agentBinary}, args...)}, nil, stdout)
	if err != nil && ctx.Err() == nil {
		return fmt.Errorf("running a command on node %s: %w", pod.Spec.NodeName, err)
	}
	return nil
}

// lines runs a command on each node at the same time and gives each output line
// to f. Calls of f do not overlap.
func (a *agents) lines(ctx context.Context, f func([]byte) error, args ...string) error {
	var mu sync.Mutex
	g, ctx := errgroup.WithContext(ctx)
	for i := range a.pods {
		r, w := io.Pipe()
		g.Go(func() error {
			err := a.exec(ctx, &a.pods[i], w, args...)
			w.CloseWithError(err)
			return err
		})
		g.Go(func() error {
			defer func() { _ = r.Close() }()
			scanner := bufio.NewScanner(r)
			scanner.Buffer(nil, maxLine)
			for scanner.Scan() {
				mu.Lock()
				err := f(scanner.Bytes())
				mu.Unlock()
				if err != nil {
					return err
				}
			}
			return scanner.Err()
		})
	}
	return g.Wait()
}

func flowsCommand(o *options) *cobra.Command {
	var req pb.ObserveRequest
	var node string
	var labels bool
	c := &cobra.Command{
		Use: "flows", Short: "Show events and labels of governed pods", Args: cobra.NoArgs,
		Long: `Show violations, label changes, and other events of governed pods.

An event shows an external host name without the labels before its registered
domain, because a pod can put data into them.`,
		Example: `  rhodaminectl flows --follow
  rhodaminectl flows -n claims-prod --pod claims-triage-agent-0
  rhodaminectl flows --labels`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmd.Context()
			if req.Pod != "" && req.Namespace == "" {
				return errors.New("--namespace is necessary with --pod")
			}
			kube, cfg, err := o.connect(cmd.ErrOrStderr())
			if err != nil {
				return err
			}
			if req.Pod != "" && node == "" {
				var pod corev1.Pod
				if err := kube.Get(ctx, types.NamespacedName{Namespace: req.Namespace, Name: req.Pod}, &pod); err != nil {
					return fmt.Errorf("finding the pod: %w", err)
				}
				node = pod.Spec.NodeName
			}
			a, err := o.findAgents(ctx, kube, cfg, node)
			if err != nil {
				return err
			}
			var dictionary v1alpha1.CompartmentDictionary
			if err := kube.Get(ctx, types.NamespacedName{Name: v1alpha1.DictionaryName}, &dictionary); client.IgnoreNotFound(err) != nil {
				return fmt.Errorf("reading the dictionary: %w", err)
			}
			names := compartmentNames(&dictionary)
			if labels {
				return o.showLabels(ctx, cmd.OutOrStdout(), a, &req, names)
			}
			return o.showEvents(ctx, cmd.OutOrStdout(), a.lines, &req, names)
		},
	}
	f := c.Flags()
	f.StringVarP(&req.Namespace, "namespace", "n", "", "show only this namespace")
	f.StringVar(&req.Pod, "pod", "", "show only this pod")
	f.StringVar(&node, "node", "", "show only this node")
	f.Uint32Var(&req.History, "history", 100, "number of recent events of each node to show first")
	f.BoolVarP(&req.Follow, "follow", "f", false, "continue with new events")
	f.BoolVar(&labels, "labels", false, "show the current label of each governed pod")
	return c
}

// lineReader is the method agents.lines.
type lineReader func(ctx context.Context, f func([]byte) error, args ...string) error

func (o *options) showEvents(ctx context.Context, out io.Writer, lines lineReader, req *pb.ObserveRequest, names map[uint32]string) error {
	args := []string{
		"observe", "--history=" + strconv.FormatUint(uint64(req.History), 10), "--follow=" + strconv.FormatBool(req.Follow),
		"--namespace=" + req.Namespace, "--pod=" + req.Pod,
	}
	type event struct {
		*pb.Event
		line []byte // from the agent, which defines the JSON form
	}
	var events []event
	w := tabwriter.NewWriter(out, 0, 0, 3, ' ', 0)
	show := func(e event) error {
		if o.output == outputJSON {
			return json.NewEncoder(out).Encode(json.RawMessage(e.line))
		}
		return eventRow(w, e.Event, names)
	}
	if o.output == outputTable {
		row(w, "TIME", "NODE", "POD", "EVENT", "DESTINATION", "REQUEST", "LABEL", "RULES", "REASON")
	}
	err := lines(ctx, func(line []byte) error {
		e := event{&pb.Event{}, line}
		if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(line, e.Event); err != nil {
			return fmt.Errorf("reading an event: %w", err)
		}
		if !req.Follow {
			e.line = bytes.Clone(line)
			events = append(events, e)
			return nil
		}
		if err := show(e); err != nil {
			return err
		}
		return w.Flush()
	}, args...)
	slices.SortStableFunc(events, func(a, b event) int { return a.Time.AsTime().Compare(b.Time.AsTime()) })
	for _, e := range events {
		if err := show(e); err != nil {
			return err
		}
	}
	return errors.Join(err, w.Flush())
}

func eventRow(w io.Writer, e *pb.Event, names map[uint32]string) error {
	label, err := lattice.LabelFromProto(e.Label)
	if err != nil {
		return fmt.Errorf("reading an event: %w", err)
	}
	kind := strings.TrimPrefix(e.Kind.String(), "KIND_")
	if e.Kind == pb.Event_KIND_VIOLATION && !e.Blocked {
		kind = "AUDIT"
	}
	row(w, e.Time.AsTime().Local().Format(time.TimeOnly+".000"), e.Node, e.Namespace+"/"+e.Pod, kind, e.Destination,
		strings.TrimSpace(e.Method+" "+e.Path), newLabelView(label, names), strings.Join(e.Rules, ","), e.Reason)
	return nil
}

// podLabel is the current label of a governed pod.
type podLabel struct {
	Namespace string    `json:"namespace"`
	Pod       string    `json:"pod"`
	Label     labelView `json:"label"`
	Policies  []string  `json:"policies"`
}

func (o *options) showLabels(ctx context.Context, out io.Writer, a *agents, req *pb.ObserveRequest, names map[uint32]string) error {
	pods := []podLabel{}
	err := a.lines(ctx, func(line []byte) error {
		var list pb.ListPodsResponse
		if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(line, &list); err != nil {
			return fmt.Errorf("reading pods: %w", err)
		}
		for _, e := range list.Pods {
			if e.Pod.PolicySet == "" || (req.Namespace != "" && e.Pod.Namespace != req.Namespace) || (req.Pod != "" && e.Pod.Name != req.Pod) {
				continue
			}
			label, err := lattice.LabelFromProto(e.Label)
			if err != nil {
				return fmt.Errorf("reading pods: %w", err)
			}
			pods = append(pods, podLabel{e.Pod.Namespace, e.Pod.Name, newLabelView(label, names), e.Policies})
		}
		return nil
	}, "observe", "--labels")
	if err != nil {
		return err
	}
	slices.SortFunc(pods, func(a, b podLabel) int { return strings.Compare(a.Namespace+"/"+a.Pod, b.Namespace+"/"+b.Pod) })
	return o.print(out, pods, func(w io.Writer) {
		row(w, "NAMESPACE", "POD", "LABEL", "POLICIES")
		for _, p := range pods {
			row(w, p.Namespace, p.Pod, p.Label, strings.Join(p.Policies, ","))
		}
	})
}
