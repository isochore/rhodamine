package controller

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strconv"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/util/retry"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	pb "github.com/isochore/rhodamine/api/proto/v1alpha1"
	"github.com/isochore/rhodamine/api/v1alpha1"
	"github.com/isochore/rhodamine/pkg/configstream"
	"github.com/isochore/rhodamine/pkg/lattice"
)

const (
	liveKeyGrace = 10 * time.Minute

	maxReportedKeys = 8
	maxNodeKeys     = 512
	maxReportText   = 256
	publicKeySize   = 32
)

// registry writes the FlowNode objects. The replica that has the stream of a node
// writes the report of that node, so this does not need a leader. The API server
// rejects a write that is based on an old version.
type registry struct {
	client client.Client
	live   client.Reader
	opts   Options
}

// checkNode rejects a node that does not exist, for example because an operator
// deleted it after a compromise. The cache can be older than the node.
func (r *registry) checkNode(ctx context.Context, node string) error {
	err := r.live.Get(ctx, types.NamespacedName{Name: node}, &corev1.Node{})
	if apierrors.IsNotFound(err) {
		return status.Errorf(codes.PermissionDenied, "the node %q does not exist", node)
	}
	if err != nil {
		return fmt.Errorf("reading the node %s: %w", node, err)
	}
	return nil
}

// connect stores the report of a node at the start of a stream.
func (r *registry) connect(ctx context.Context, node, stream string, hello *pb.Hello) error {
	reported := hello.GetCapabilities()
	if len(hello.GetVersion()) > maxReportText || len(hello.GetBootId()) > maxReportText || len(reported.GetKernel()) > maxReportText || len(reported.GetArchitecture()) > maxReportText {
		return status.Error(codes.InvalidArgument, "the hello message has text that is too long")
	}
	var hooks v1alpha1.ProcessHooks
	switch reported.GetHooks() {
	case pb.Capabilities_HOOKS_NONE:
		hooks = v1alpha1.HooksNone
	case pb.Capabilities_HOOKS_FMOD_RET:
		hooks = v1alpha1.HooksFmodRet
	case pb.Capabilities_HOOKS_LSM:
		hooks = v1alpha1.HooksLSM
	default:
		return status.Errorf(codes.InvalidArgument, "the value %d for hooks is not known", reported.GetHooks())
	}
	var since *metav1.Time
	if t := hello.GetEnforcedSince(); t != nil {
		if err := t.CheckValid(); err != nil {
			return status.Errorf(codes.InvalidArgument, "the start of the enforcement: %v", err)
		}
		since = new(metav1.NewTime(t.AsTime()))
	}
	if n := len(hello.GetAddresses()); n > configstream.MaxAddresses {
		return status.Errorf(codes.InvalidArgument, "the hello message has %d addresses, want at most %d", n, configstream.MaxAddresses)
	}
	var addrs []string
	for _, a := range hello.GetAddresses() {
		addr, err := netip.ParseAddr(a)
		if err != nil || addr.Zone() != "" {
			return status.Error(codes.InvalidArgument, "the hello message has an address that is not valid")
		}
		addrs = append(addrs, addr.Unmap().String())
	}
	if err := r.checkNode(ctx, node); err != nil {
		return err
	}
	err := r.client.Create(ctx, &v1alpha1.FlowNode{ObjectMeta: metav1.ObjectMeta{Name: node}})
	if err != nil && !apierrors.IsAlreadyExists(err) {
		return fmt.Errorf("creating the FlowNode %s: %w", node, err)
	}
	return r.update(ctx, node, func(n *v1alpha1.FlowNode) {
		n.Status.AgentVersion = hello.GetVersion()
		n.Status.Capabilities = &v1alpha1.NodeCapabilities{
			Kernel:       reported.GetKernel(),
			Architecture: reported.GetArchitecture(),
			Hooks:        hooks,
			TaskScope:    reported.GetTaskScope(),
			Geneve:       reported.GetGeneve(),
			Sandboxes:    reported.GetSandboxes(),
		}
		if !reported.GetSandboxes() || n.Status.BootID != hello.GetBootId() {
			n.Status.Sandboxes = nil
		}
		n.Status.BootID, n.Status.EnforcedSince, n.Status.Addresses = hello.GetBootId(), since, addrs
		n.Status.Stream = stream
		setCondition(&n.Status.Conditions, n.Generation, v1alpha1.ConditionConnected, true, "StreamOpen", "")
		setFunctions(n, reported)
	})
}

// setFunctions shows the first function that the kernel of a node does not permit. Geneve
// is an option of the installation.
func setFunctions(n *v1alpha1.FlowNode, c *pb.Capabilities) {
	reason, message := "AllAvailable", ""
	switch {
	case n.Status.Capabilities.Hooks == v1alpha1.HooksNone:
		reason, message = "NoHooks", "The kernel does not support the process hooks. A Secret taints a pod at its start."
	case c.GetSkipsHooks():
		reason, message = "HooksSkipped", "The kernel can skip a process hook. A Secret taints a pod at its start, and two governed pods cannot use a Unix stream."
		if n.Status.Capabilities.Hooks == v1alpha1.HooksFmodRet {
			message += " Add bpf to the list lsm= in the boot parameters of the node."
		} else {
			message += " Install a later kernel on the node."
		}
	case c.GetSkipsTracing():
		reason, message = "UnixStreamsRefused", "The kernel can skip the programs that follow a Unix stream. Two governed pods thus cannot use one."
	case !c.GetTaskScope():
		reason, message = "NoTaskScope", "The kernel is older than Linux 6.6."
	}
	if message != "" && !c.GetTaskScope() {
		message += " TaskScope is not available."
	}
	setCondition(&n.Status.Conditions, n.Generation, v1alpha1.ConditionFunctionsAvailable, message == "", reason, message)
}

// setSandboxes stores the pods of a node whose packets go through the guards.
func (r *registry) setSandboxes(ctx context.Context, node string, uids []string) error {
	if len(uids) > configstream.MaxSandboxes {
		return status.Errorf(codes.InvalidArgument, "the report has %d sandboxes, want at most %d", len(uids), configstream.MaxSandboxes)
	}
	if slices.ContainsFunc(uids, func(uid string) bool { return len(uid) > maxReportText }) {
		return status.Error(codes.InvalidArgument, "the report has a UID that is too long")
	}
	return r.update(ctx, node, func(n *v1alpha1.FlowNode) { n.Status.Sandboxes = uids })
}

// hasGeneve reports whether the programs of a node read the Geneve option. The value
// stays after the end of the stream, because the programs continue to run.
func hasGeneve(n *v1alpha1.FlowNode) bool {
	return n.Status.Capabilities != nil && n.Status.Capabilities.Geneve
}

func hasSandboxes(n *v1alpha1.FlowNode) bool {
	return n.Status.Capabilities != nil && n.Status.Capabilities.Sandboxes
}

// enforcedSince returns the start of the enforcement on a node, or nil if the node has no
// enforcement. The end of the stream has no effect, because the programs continue to run
// until the machine stops.
func enforcedSince(n *v1alpha1.FlowNode, node *corev1.Node) *metav1.Time {
	if node == nil || n.Status.BootID == "" || n.Status.BootID != node.Status.NodeInfo.BootID {
		return nil
	}
	return n.Status.EnforcedSince
}

// disconnect reports the end of a stream, if the node has no newer stream.
func (r *registry) disconnect(ctx context.Context, node, stream string) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	err := r.update(ctx, node, func(n *v1alpha1.FlowNode) {
		if n.Status.Stream == stream {
			setCondition(&n.Status.Conditions, n.Generation, v1alpha1.ConditionConnected, false, "StreamClosed", "")
		}
	})
	if client.IgnoreNotFound(err) != nil {
		slog.ErrorContext(ctx, "the FlowNode does not show that the stream ended", "node", node, "error", err)
	}
}

// publish stores the keys that the wire proxy of a node uses now. It retires the
// other keys of the same usage.
func (r *registry) publish(ctx context.Context, node string, keys []*pb.PublicKey) error {
	if len(keys) == 0 || len(keys) > maxReportedKeys {
		return status.Errorf(codes.InvalidArgument, "the report has %d keys, want 1 to %d", len(keys), maxReportedKeys)
	}
	reported := make([]v1alpha1.NodeKey, 0, len(keys))
	for _, k := range keys {
		if k.GetNode() != "" && k.GetNode() != node {
			return status.Errorf(codes.PermissionDenied, "a stream of the node %q cannot publish a key for %q", node, k.GetNode())
		}
		if len(k.GetKey()) != publicKeySize {
			return status.Errorf(codes.InvalidArgument, "a public key has %d bytes, want %d", len(k.GetKey()), publicKeySize)
		}
		out := v1alpha1.NodeKey{Epoch: int64(k.GetEpoch()), PublicKey: k.GetKey()}
		switch k.GetUsage() {
		case pb.Usage_USAGE_LIVE:
			out.Usage = v1alpha1.KeyLive
		case pb.Usage_USAGE_STORED:
			out.Usage = v1alpha1.KeyStored
		default:
			return status.Errorf(codes.InvalidArgument, "a public key cannot have the usage %v", k.GetUsage())
		}
		if !lattice.VerifyStrict(k.GetKey(), proofMessage(node, k), k.GetProof()) {
			return status.Errorf(codes.InvalidArgument, "the %s key %d has no proof that the node has the private key", out.Usage, out.Epoch)
		}
		if slices.ContainsFunc(reported, func(o v1alpha1.NodeKey) bool { return o.Usage == out.Usage && o.Epoch == out.Epoch }) {
			return status.Errorf(codes.InvalidArgument, "the report has two %s keys with the epoch %d", out.Usage, out.Epoch)
		}
		reported = append(reported, out)
	}
	if err := r.checkNode(ctx, node); err != nil {
		return err
	}
	if err := r.checkOwner(ctx, node, reported); err != nil {
		return err
	}
	return r.update(ctx, node, func(n *v1alpha1.FlowNode) {
		n.Status.Keys = r.merge(node, n.Status.Keys, reported, time.Now())
	})
}

// proofMessage returns what a node signs with the private key of k. Without this proof, a
// node could publish the key of a different node before that node, and checkOwner would
// then reject the real owner.
func proofMessage(node string, k *pb.PublicKey) []byte {
	b := append([]byte("rhodamine/node-key/v1\x00"), byte(k.GetUsage()))
	return append(binary.BigEndian.AppendUint32(b, k.GetEpoch()), node...)
}

// checkOwner rejects a key of a different node. A tunnel identifies its peer by the
// key, so one key must not have two nodes.
func (r *registry) checkOwner(ctx context.Context, node string, keys []v1alpha1.NodeKey) error {
	nodes := &v1alpha1.FlowNodeList{}
	if err := r.client.List(ctx, nodes, client.UnsafeDisableDeepCopy); err != nil {
		return fmt.Errorf("listing FlowNodes: %w", err)
	}
	for i := range nodes.Items {
		other := &nodes.Items[i]
		if other.Name == node {
			continue
		}
		for _, k := range keys {
			if slices.ContainsFunc(other.Status.Keys, func(o v1alpha1.NodeKey) bool { return bytes.Equal(o.PublicKey, k.PublicKey) }) {
				return status.Errorf(codes.PermissionDenied, "the %s key %d belongs to a different node", k.Usage, k.Epoch)
			}
		}
	}
	return nil
}

// merge returns the keys of a node after a report.
func (r *registry) merge(node string, old, reported []v1alpha1.NodeKey, now time.Time) []v1alpha1.NodeKey {
	validity := map[v1alpha1.KeyUsage]time.Duration{
		v1alpha1.KeyLive:   r.opts.EmergencyValidity,
		v1alpha1.KeyStored: r.opts.EmergencyValidity + r.opts.StorageRetention,
	}
	rotated := map[v1alpha1.KeyUsage]bool{}
	var out []v1alpha1.NodeKey
	for _, k := range reported {
		rotated[k.Usage] = true
		k.NotBefore, k.NotAfter = metav1.NewTime(now), metav1.NewTime(now.Add(validity[k.Usage]))
		for _, o := range old {
			if o.Usage == k.Usage && o.Epoch == k.Epoch && bytes.Equal(o.PublicKey, k.PublicKey) {
				k.NotBefore = o.NotBefore
				// A report after each new stream must not change the object.
				if !o.Retired && o.NotAfter.Sub(now) > validity[k.Usage]/2 {
					k.NotAfter = o.NotAfter
				}
			}
		}
		out = append(out, k)
	}
	for _, o := range old {
		if slices.ContainsFunc(out, func(k v1alpha1.NodeKey) bool { return k.Usage == o.Usage && k.Epoch == o.Epoch }) {
			continue
		}
		if rotated[o.Usage] {
			o = r.retire(o, now)
		}
		out = append(out, o)
	}
	out = slices.DeleteFunc(out, func(k v1alpha1.NodeKey) bool { return !k.NotAfter.After(now) })
	// The limit removes the retired keys that end first.
	slices.SortStableFunc(out, func(a, b v1alpha1.NodeKey) int {
		if a.Retired != b.Retired {
			if a.Retired {
				return 1
			}
			return -1
		}
		return b.NotAfter.Compare(a.NotAfter.Time)
	})
	if len(out) > maxNodeKeys {
		slog.Warn("the node has too many keys, so verifiers reject the messages of its oldest valid keys", "node", node, "removed", len(out)-maxNodeKeys)
		out = out[:maxNodeKeys]
	}
	return out
}

// retire limits the validity of a key that a node does not use now.
func (r *registry) retire(k v1alpha1.NodeKey, now time.Time) v1alpha1.NodeKey {
	if k.Retired {
		return k
	}
	grace := liveKeyGrace
	if k.Usage == v1alpha1.KeyStored {
		grace = r.opts.StorageRetention
	}
	k.Retired = true
	if end := metav1.NewTime(now.Add(grace)); end.Before(&k.NotAfter) {
		k.NotAfter = end
	}
	return k
}

func (r *registry) update(ctx context.Context, node string, change func(*v1alpha1.FlowNode)) error {
	err := retry.RetryOnConflict(retry.DefaultBackoff, func() error {
		n := &v1alpha1.FlowNode{}
		if err := r.live.Get(ctx, types.NamespacedName{Name: node}, n); err != nil {
			return err
		}
		old := n.DeepCopy()
		change(n)
		if equality.Semantic.DeepEqual(old, n) {
			return nil
		}
		return r.client.Status().Update(ctx, n)
	})
	if err != nil {
		return fmt.Errorf("updating the FlowNode %s: %w", node, err)
	}
	return nil
}

func keyResource(node string, k v1alpha1.NodeKey) *pb.Resource {
	usage, name := pb.Usage_USAGE_LIVE, "live"
	if k.Usage == v1alpha1.KeyStored {
		usage, name = pb.Usage_USAGE_STORED, "stored"
	}
	return &pb.Resource{
		Name: "key/" + node + "/" + name + "/" + strconv.FormatInt(k.Epoch, 10),
		Kind: &pb.Resource_PublicKey{PublicKey: &pb.PublicKey{
			Node:            node,
			Usage:           usage,
			Epoch:           uint32(k.Epoch),
			Key:             k.PublicKey,
			NotBeforeUnixMs: k.NotBefore.UnixMilli(),
			NotAfterUnixMs:  k.NotAfter.UnixMilli(),
		}},
	}
}

// nodeReconciler removes keys that ended, and the FlowNode of a node that went away.
// It keeps the FlowNode until the last storage key ends, because brokers still have
// messages with its signature. It can also remove the taint of a node that waited for
// its agent. Only the leader runs it.
type nodeReconciler struct {
	*registry
}

func (r *nodeReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	n := &v1alpha1.FlowNode{}
	if err := r.client.Get(ctx, req.NamespacedName, n); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	node := &corev1.Node{}
	err := r.client.Get(ctx, req.NamespacedName, node)
	if apierrors.IsNotFound(err) { // the cache can be older than the FlowNode
		err = r.live.Get(ctx, req.NamespacedName, node)
	}
	if client.IgnoreNotFound(err) != nil {
		return ctrl.Result{}, fmt.Errorf("reading the node %s: %w", req.Name, err)
	}
	gone := err != nil
	if r.waitsForAgent(node) && enforcedSince(n, node) != nil && meta.IsStatusConditionTrue(n.Status.Conditions, v1alpha1.ConditionConnected) {
		if err := r.removeTaint(ctx, node); err != nil {
			return ctrl.Result{}, err
		}
	}

	now := time.Now()
	old := n.DeepCopy()
	if gone {
		for i, k := range n.Status.Keys {
			n.Status.Keys[i] = r.retire(k, now)
		}
		setCondition(&n.Status.Conditions, n.Generation, v1alpha1.ConditionConnected, false, v1alpha1.ReasonNodeDeleted, "the storage keys stay valid until the messages of the node end")
	}
	n.Status.Keys = slices.DeleteFunc(n.Status.Keys, func(k v1alpha1.NodeKey) bool { return !k.NotAfter.After(now) })
	if gone && len(n.Status.Keys) == 0 {
		return ctrl.Result{}, client.IgnoreNotFound(r.client.Delete(ctx, n, client.Preconditions{UID: &n.UID, ResourceVersion: &n.ResourceVersion}))
	}
	if !equality.Semantic.DeepEqual(old, n) {
		if err := r.client.Status().Update(ctx, n); err != nil {
			return ctrl.Result{}, fmt.Errorf("updating the FlowNode %s: %w", n.Name, err)
		}
	}
	var next ctrl.Result
	for _, k := range n.Status.Keys {
		if wait := k.NotAfter.Sub(now) + time.Second; next.RequeueAfter == 0 || wait < next.RequeueAfter {
			next.RequeueAfter = wait
		}
	}
	return next, nil
}

func isAgentTaint(t corev1.Taint) bool { return t.Key == v1alpha1.TaintAgentNotReady }

// waitsForAgent reports whether the controller must remove a taint of the node later.
func (r *nodeReconciler) waitsForAgent(o client.Object) bool {
	node, ok := o.(*corev1.Node)
	return ok && r.opts.RemoveNodeTaint && slices.ContainsFunc(node.Spec.Taints, isAgentTaint)
}

// removeTaint does not write over a change of a different client. The event of that
// change starts the next attempt.
func (r *nodeReconciler) removeTaint(ctx context.Context, node *corev1.Node) error {
	old := node.DeepCopy()
	node.Spec.Taints = slices.DeleteFunc(node.Spec.Taints, isAgentTaint)
	err := r.client.Patch(ctx, node, client.MergeFromWithOptions(old, client.MergeFromWithOptimisticLock{}))
	if apierrors.IsConflict(err) || apierrors.IsNotFound(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("removing the taint of the node %s: %w", node.Name, err)
	}
	slog.InfoContext(ctx, "the node has enforcement, so the controller removed its taint", "node", node.Name, "taint", v1alpha1.TaintAgentNotReady)
	return nil
}

func setCondition(conditions *[]metav1.Condition, generation int64, name string, ok bool, reason, message string) {
	value := metav1.ConditionFalse
	if ok {
		value = metav1.ConditionTrue
	}
	meta.SetStatusCondition(conditions, metav1.Condition{
		Type: name, Status: value, ObservedGeneration: generation, Reason: reason, Message: message,
	})
}
