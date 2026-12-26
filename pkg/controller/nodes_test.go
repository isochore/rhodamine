package controller

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/config"
	"sigs.k8s.io/controller-runtime/pkg/event"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	pb "github.com/isochore/rhodamine/api/proto/v1alpha1"
	"github.com/isochore/rhodamine/api/v1alpha1"
)

func newKey(t *testing.T, node string, usage pb.Usage, epoch uint32) (*pb.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	_, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return signedKey(private, node, usage, epoch), private
}

func signedKey(private ed25519.PrivateKey, node string, usage pb.Usage, epoch uint32) *pb.PublicKey {
	k := &pb.PublicKey{Usage: usage, Epoch: epoch, Key: private.Public().(ed25519.PublicKey)}
	k.Proof = ed25519.Sign(private, proofMessage(node, k))
	return k
}

func TestProofMessage(t *testing.T) {
	data, err := os.ReadFile("../../test/vectors/node_key.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors []struct {
		Node, Usage, Seed, Proof string
		Epoch                    uint32
	}
	if err := json.Unmarshal(data, &vectors); err != nil {
		t.Fatal(err)
	}
	if len(vectors) == 0 {
		t.Error("the file has no vector")
	}
	for _, v := range vectors {
		seed, err := hex.DecodeString(v.Seed)
		if err != nil {
			t.Fatal(err)
		}
		usage := pb.Usage(pb.Usage_value["USAGE_"+v.Usage])
		if got := hex.EncodeToString(signedKey(ed25519.NewKeyFromSeed(seed), v.Node, usage, v.Epoch).Proof); got != v.Proof {
			t.Errorf("proof of the %s key %d of %s = %s, want %s", v.Usage, v.Epoch, v.Node, got, v.Proof)
		}
	}
}

func TestPublishNeedsProof(t *testing.T) {
	const live, stored = pb.Usage_USAGE_LIVE, pb.Usage_USAGE_STORED
	victim, private := newKey(t, "victim", live, 1)
	own, _ := newKey(t, "thief", live, 1)
	change := func(k *pb.PublicKey, f func(*pb.PublicKey)) *pb.PublicKey {
		k = proto.CloneOf(k)
		f(k)
		return k
	}
	tests := map[string]*pb.PublicKey{
		"no_proof":            change(own, func(k *pb.PublicKey) { k.Proof = nil }),
		"key_of_other_node":   change(own, func(k *pb.PublicKey) { k.Key = victim.Key }),
		"proof_of_other_node": victim,
		"other_usage":         change(own, func(k *pb.PublicKey) { k.Usage = stored }),
		"other_epoch":         change(own, func(k *pb.PublicKey) { k.Epoch = 2 }),
		"long_node_name":      signedKey(private, "thief2", live, 1),
	}
	for name, k := range tests {
		t.Run(name, func(t *testing.T) {
			// The registry has no client: the check comes before the first request.
			if err := new(registry).publish(t.Context(), "thief", []*pb.PublicKey{k}); status.Code(err) != codes.InvalidArgument {
				t.Errorf("publish = %v, want InvalidArgument", err)
			}
		})
	}
}

func TestMergeKeys(t *testing.T) {
	const day = 24 * time.Hour
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	r := &registry{opts: Options{EmergencyValidity: day, StorageRetention: 7 * day}}
	key := func(usage v1alpha1.KeyUsage, epoch int64, content string, left time.Duration, retired bool) v1alpha1.NodeKey {
		return v1alpha1.NodeKey{
			Usage: usage, Epoch: epoch, PublicKey: []byte(content), Retired: retired,
			NotBefore: metav1.NewTime(now), NotAfter: metav1.NewTime(now.Add(left)),
		}
	}
	live := func(epoch int64, content string, left time.Duration, retired bool) v1alpha1.NodeKey {
		return key(v1alpha1.KeyLive, epoch, content, left, retired)
	}
	var many []v1alpha1.NodeKey
	for i := range int64(maxNodeKeys) {
		many = append(many, key(v1alpha1.KeyStored, i, "s", time.Duration(i+1)*time.Hour, true))
	}
	tests := []struct {
		name          string
		old, reported []v1alpha1.NodeKey
		want          []v1alpha1.NodeKey
	}{
		{"first", nil, []v1alpha1.NodeKey{live(1, "a", 0, false)}, []v1alpha1.NodeKey{live(1, "a", day, false)}},
		{
			"rotation",
			[]v1alpha1.NodeKey{live(1, "a", 20*time.Hour, false)},
			[]v1alpha1.NodeKey{live(2, "b", 0, false)},
			[]v1alpha1.NodeKey{live(2, "b", day, false), live(1, "a", 10*time.Minute, true)},
		},
		{
			"stored_rotation",
			[]v1alpha1.NodeKey{key(v1alpha1.KeyStored, 1, "a", 8*day, false)},
			[]v1alpha1.NodeKey{key(v1alpha1.KeyStored, 2, "b", 0, false)},
			[]v1alpha1.NodeKey{key(v1alpha1.KeyStored, 2, "b", 8*day, false), key(v1alpha1.KeyStored, 1, "a", 7*day, true)},
		},
		{
			"other_usage_stays",
			[]v1alpha1.NodeKey{key(v1alpha1.KeyStored, 1, "s", 6*day, false)},
			[]v1alpha1.NodeKey{live(1, "a", 0, false)},
			[]v1alpha1.NodeKey{key(v1alpha1.KeyStored, 1, "s", 6*day, false), live(1, "a", day, false)},
		},
		{"new_stream", []v1alpha1.NodeKey{live(1, "a", 20*time.Hour, false)}, []v1alpha1.NodeKey{live(1, "a", 0, false)}, []v1alpha1.NodeKey{live(1, "a", 20*time.Hour, false)}},
		{"new_stream_after_outage", []v1alpha1.NodeKey{live(1, "a", time.Hour, false)}, []v1alpha1.NodeKey{live(1, "a", 0, false)}, []v1alpha1.NodeKey{live(1, "a", day, false)}},
		{"restart_with_same_epoch", []v1alpha1.NodeKey{live(1, "a", 20*time.Hour, false)}, []v1alpha1.NodeKey{live(1, "b", 0, false)}, []v1alpha1.NodeKey{live(1, "b", day, false)}},
		{"ended", []v1alpha1.NodeKey{live(1, "a", 0, true)}, []v1alpha1.NodeKey{live(2, "b", 0, false)}, []v1alpha1.NodeKey{live(2, "b", day, false)}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := r.merge("n", tt.old, tt.reported, now)
			if !slices.EqualFunc(got, tt.want, func(a, b v1alpha1.NodeKey) bool {
				return a.Usage == b.Usage && a.Epoch == b.Epoch && string(a.PublicKey) == string(b.PublicKey) && a.Retired == b.Retired && a.NotAfter.Equal(&b.NotAfter)
			}) {
				t.Errorf("merge = %+v, want %+v", got, tt.want)
			}
		})
	}

	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	defer slog.SetDefault(previous)
	got := r.merge("node-a", many[1:], nil, now)
	if len(got) != maxNodeKeys-1 || logs.Len() > 0 {
		t.Errorf("merge below the limit = %d keys with the log %q, want %d keys and no log", len(got), &logs, maxNodeKeys-1)
	}
	got = r.merge("node-a", many, []v1alpha1.NodeKey{live(1, "a", 0, false)}, now)
	if !strings.Contains(logs.String(), "node=node-a removed=1") {
		t.Errorf("log = %q, want the node and one removed key", &logs)
	}
	if len(got) != maxNodeKeys || got[0].Usage != v1alpha1.KeyLive || slices.ContainsFunc(got, func(k v1alpha1.NodeKey) bool { return k.Usage == v1alpha1.KeyStored && k.Epoch == 0 }) {
		t.Errorf("merge above the limit = %d keys, first %s; want %d keys, the new key first, and no key that ends first", len(got), got[0].Usage, maxNodeKeys)
	}
}

func TestFunctionsAvailable(t *testing.T) {
	for _, tt := range []struct {
		hooks  v1alpha1.ProcessHooks
		caps   *pb.Capabilities
		reason string
		action string
	}{
		{v1alpha1.HooksLSM, &pb.Capabilities{TaskScope: true}, "AllAvailable", ""},
		{v1alpha1.HooksFmodRet, &pb.Capabilities{TaskScope: true}, "AllAvailable", ""},
		{v1alpha1.HooksLSM, &pb.Capabilities{}, "NoTaskScope", "TaskScope"},
		{v1alpha1.HooksLSM, &pb.Capabilities{TaskScope: true, SkipsTracing: true}, "UnixStreamsRefused", "Unix stream"},
		{v1alpha1.HooksLSM, &pb.Capabilities{SkipsTracing: true}, "UnixStreamsRefused", "TaskScope"},
		{v1alpha1.HooksFmodRet, &pb.Capabilities{SkipsTracing: true, SkipsHooks: true}, "HooksSkipped", "lsm="},
		{v1alpha1.HooksLSM, &pb.Capabilities{SkipsTracing: true, SkipsHooks: true}, "HooksSkipped", "later kernel"},
		{v1alpha1.HooksNone, &pb.Capabilities{SkipsTracing: true}, "NoHooks", "TaskScope"},
	} {
		n := &v1alpha1.FlowNode{Status: v1alpha1.FlowNodeStatus{Capabilities: &v1alpha1.NodeCapabilities{Hooks: tt.hooks}}}
		setFunctions(n, tt.caps)
		c := n.Status.Conditions[0]
		if available := c.Status == metav1.ConditionTrue; c.Reason != tt.reason || available != (tt.action == "") || !strings.Contains(c.Message, tt.action) {
			t.Errorf("hooks %s, %v: the condition is %+v", tt.hooks, tt.caps, c)
		}
	}
}

func TestRelevant(t *testing.T) {
	flowNode := func(change func(*v1alpha1.FlowNodeStatus)) *v1alpha1.FlowNode {
		n := &v1alpha1.FlowNode{Status: v1alpha1.FlowNodeStatus{
			Capabilities: &v1alpha1.NodeCapabilities{Geneve: true, Sandboxes: true}, BootID: "a", EnforcedSince: new(metav1.Unix(10, 0)),
			Sandboxes: []string{"a"},
		}}
		change(&n.Status)
		return n
	}
	same := flowNode(func(*v1alpha1.FlowNodeStatus) {})
	node := func(boot string, conditions ...corev1.NodeCondition) *corev1.Node {
		return &corev1.Node{Status: corev1.NodeStatus{NodeInfo: corev1.NodeSystemInfo{BootID: boot}, Conditions: conditions}}
	}
	pod := func(phase corev1.PodPhase, starts ...int64) *corev1.Pod {
		p := &corev1.Pod{Status: corev1.PodStatus{Phase: phase}}
		for _, start := range starts {
			p.Status.ContainerStatuses = append(p.Status.ContainerStatuses, running(start))
		}
		return p
	}
	for name, tt := range map[string]struct {
		old, new client.Object
		want     bool
	}{
		"first_report":      {&v1alpha1.FlowNode{}, same, true},
		"geneve_ends":       {same, flowNode(func(s *v1alpha1.FlowNodeStatus) { s.Capabilities.Geneve = false }), true},
		"agent_in_new_boot": {same, flowNode(func(s *v1alpha1.FlowNodeStatus) { s.BootID = "b" }), true},
		"programs_again":    {same, flowNode(func(s *v1alpha1.FlowNodeStatus) { s.EnforcedSince = new(metav1.Unix(11, 0)) }), true},
		"new_address":       {same, flowNode(func(s *v1alpha1.FlowNodeStatus) { s.Addresses = []string{"10.0.0.1"} }), true},
		"sandboxes_end":     {same, flowNode(func(s *v1alpha1.FlowNodeStatus) { s.Capabilities.Sandboxes = false }), true},
		"new_sandbox":       {same, flowNode(func(s *v1alpha1.FlowNodeStatus) { s.Sandboxes = []string{"a", "b"} }), true},
		"only_condition": {same, flowNode(func(s *v1alpha1.FlowNodeStatus) {
			s.Conditions = []metav1.Condition{{Type: v1alpha1.ConditionConnected}}
		}), false},
		"node_restarted":     {node("a"), node("b"), true},
		"node_heartbeat":     {node("a"), node("a", corev1.NodeCondition{LastHeartbeatTime: metav1.Unix(10, 0)}), false},
		"container_starts":   {pod(corev1.PodPending), pod(corev1.PodPending, 10), true},
		"container_restarts": {pod(corev1.PodRunning, 10), pod(corev1.PodRunning, 20), true},
		"second_container":   {pod(corev1.PodRunning, 10), pod(corev1.PodRunning, 10, 20), false},
		"pod_runs":           {pod(corev1.PodPending), pod(corev1.PodRunning), true},
	} {
		t.Run(name, func(t *testing.T) {
			if got := relevant(event.UpdateEvent{ObjectOld: tt.old, ObjectNew: tt.new}); got != tt.want {
				t.Errorf("relevant = %v, want %v", got, tt.want)
			}
		})
	}
}

// The controllers of TestMain do not have the option, and refusals ends the run with an
// error if they try to change a Node.
func TestNodeTaint(t *testing.T) {
	ctx := t.Context()
	const restarted, stopped, ready = "taint-restarted", "taint-stopped", "taint-ready"
	update := func(name string, change func(*corev1.Node)) {
		t.Helper()
		n := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: name}}
		if err := get(ctx, n); err != nil {
			t.Fatal(err)
		}
		change(n)
		status := n.Status
		if err := cluster.client.Update(ctx, n); err != nil {
			t.Fatal(err)
		}
		n.Status = status // the last write, because the controller can react to it
		if err := cluster.client.Status().Update(ctx, n); err != nil {
			t.Fatal(err)
		}
	}
	check := func(name string, waits bool, others ...string) error {
		n := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: name}}
		if err := get(ctx, n); err != nil {
			return err
		}
		// The API server adds this taint to each new node.
		want := append([]string{"example.com/other NoSchedule", corev1.TaintNodeNotReady + " NoSchedule"}, others...)
		if waits {
			want = append(want, v1alpha1.TaintAgentNotReady+" NoExecute", v1alpha1.TaintAgentNotReady+" NoSchedule")
		}
		var got []string
		for _, taint := range n.Spec.Taints {
			got = append(got, taint.Key+" "+string(taint.Effect))
		}
		slices.Sort(got)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			return fmt.Errorf("the taints of %s are %q, want %q", name, got, want)
		}
		return nil
	}
	for name, boot := range map[string]string{restarted: "next", stopped: "boot", ready: "boot"} {
		createNode(t, name)
		update(name, func(n *corev1.Node) {
			n.Status.NodeInfo.BootID = boot
			n.Spec.Taints = append(n.Spec.Taints, corev1.Taint{Key: "example.com/other", Effect: corev1.TaintEffectNoSchedule},
				corev1.Taint{Key: v1alpha1.TaintAgentNotReady, Effect: corev1.TaintEffectNoSchedule},
				corev1.Taint{Key: v1alpha1.TaintAgentNotReady, Effect: corev1.TaintEffectNoExecute})
		})
	}
	for name, connected := range map[string]bool{restarted: true, stopped: false, ready: true} {
		n := create(t, &v1alpha1.FlowNode{ObjectMeta: metav1.ObjectMeta{Name: name}})
		n.Status.BootID, n.Status.EnforcedSince = "boot", new(metav1.Now())
		setCondition(&n.Status.Conditions, n.Generation, v1alpha1.ConditionConnected, connected, "Test", "")
		if err := cluster.client.Status().Update(ctx, n); err != nil {
			t.Fatal(err)
		}
	}
	// The leader handles one object after the other, and it deletes this one.
	last := create(t, &v1alpha1.FlowNode{ObjectMeta: metav1.ObjectMeta{Name: "taint-last"}})
	eventually(t, func() error {
		if err := get(ctx, last); !apierrors.IsNotFound(err) {
			return fmt.Errorf("reading a FlowNode without a node: %w, want NotFound", err)
		}
		return nil
	})
	if err := errors.Join(check(restarted, true), check(stopped, true), check(ready, true)); err != nil {
		t.Errorf("without the option: %v", err)
	}

	opts := testOptions(nil)
	opts.RemoveNodeTaint = true
	direct := &nodeReconciler{&registry{client: cluster.client, live: cluster.client, opts: opts}}
	for _, name := range []string{restarted, stopped} {
		if _, err := direct.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Name: name}}); err != nil {
			t.Fatal(err)
		}
		if err := check(name, true); err != nil {
			t.Error(err)
		}
	}
	stale := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: ready}}
	if err := get(ctx, stale); err != nil {
		t.Fatal(err)
	}
	update(ready, func(n *corev1.Node) {
		n.Spec.Taints = append(n.Spec.Taints, corev1.Taint{Key: "example.com/new", Effect: corev1.TaintEffectNoSchedule})
	})
	if err := errors.Join(direct.removeTaint(ctx, stale), check(ready, true, "example.com/new NoSchedule")); err != nil {
		t.Errorf("with an old version of the node: %v", err)
	}

	if err := applyTemplate(ctx, "node-taint.yaml"); err != nil {
		t.Fatal(err)
	}
	mgr, err := ctrl.NewManager(cluster.controller, ctrl.Options{
		Scheme: cluster.client.Scheme(), Metrics: metricsserver.Options{BindAddress: "0"}, Controller: config.Controller{SkipNameValidation: new(true)},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := addNodeController(mgr, &nodeReconciler{&registry{client: mgr.GetClient(), live: mgr.GetAPIReader(), opts: opts}}); err != nil {
		t.Fatal(err)
	}
	stoppedManager := make(chan error, 1)
	go func() { stoppedManager <- mgr.Start(ctx) }()
	t.Cleanup(func() {
		if err := <-stoppedManager; err != nil {
			t.Error(err)
		}
	})
	eventually(t, func() error { return check(ready, false, "example.com/new NoSchedule") })
	update(restarted, func(n *corev1.Node) { n.Status.NodeInfo.BootID = "boot" })
	eventually(t, func() error { return check(restarted, false) })
	if err := check(stopped, true); err != nil {
		t.Error(err)
	}
}
