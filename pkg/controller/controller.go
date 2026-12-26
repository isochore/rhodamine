// Package controller compiles the policies of a cluster and sends the
// configuration to the agents and the enforcers.
package controller

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"time"

	"github.com/spiffe/go-spiffe/v2/bundle/x509bundle"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/go-spiffe/v2/svid/x509svid"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	networkingv1 "k8s.io/api/networking/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/util/workqueue"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/config"
	"sigs.k8s.io/controller-runtime/pkg/controller"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/healthz"
	"sigs.k8s.io/controller-runtime/pkg/manager"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/source"

	"github.com/isochore/rhodamine/api/v1alpha1"
	"github.com/isochore/rhodamine/pkg/policy"
)

// Options configures the controller.
type Options struct {
	// Namespace has the controller, the agents, and the enforcers.
	Namespace string
	// Listener receives the gRPC connections.
	Listener net.Listener
	// MetricsAddress serves /metrics, /healthz, and /readyz. "0" disables it.
	MetricsAddress string

	TrustDomain   string
	ClusterDomain string
	// InternalCIDRs are the addresses of the cluster. The controller adds the service
	// ranges that the API server reports.
	InternalCIDRs []netip.Prefix

	// NodeKernelRuntimeClasses are the runtime classes whose containers use the kernel
	// and the network stack of the node. No guard applies to the pods of other classes.
	NodeKernelRuntimeClasses []string
	// RemoveNodeTaint removes the taint TaintAgentNotReady from a node after the start of
	// the enforcement. It needs the permission to patch nodes.
	RemoveNodeTaint bool

	AgentServiceAccount    string
	EnforcerServiceAccount string
	// SPIFFE replaces the ServiceAccount tokens and the CA of the controller.
	SPIFFE *SPIFFE

	// EmergencyValidity is the time that verifiers accept the newest key of a node
	// while the controller does not operate.
	EmergencyValidity time.Duration
	// StorageRetention is the time that verifiers accept a storage key after its
	// rotation.
	StorageRetention time.Duration
}

// SPIFFE has the sources of the Workload API.
type SPIFFE struct {
	SVID        x509svid.Source
	Bundle      x509bundle.Source
	TrustDomain spiffeid.TrustDomain
}

const (
	// buildDelay puts the events of one change into one build.
	buildDelay = 20 * time.Millisecond
	// buildIdle is the time without a build after each build, as a multiple of the time
	// of that build. So the builds of a large cluster use one fifth of a CPU core, and
	// the garbage collection.
	buildIdle = 4
	// buildInterval applies changes that depend only on time.
	buildInterval = 10 * time.Minute
	// readInterval is the time to the next build after the API server did not return a Secret.
	readInterval = 10 * time.Second
)

// New returns a manager that runs the controller.
func New(ctx context.Context, cfg *rest.Config, opts Options) (manager.Manager, error) {
	if opts.EmergencyValidity <= 0 || opts.StorageRetention <= 0 {
		return nil, errors.New("the validity of keys must be more than zero")
	}
	scheme := runtime.NewScheme()
	if err := errors.Join(clientgoscheme.AddToScheme(scheme), v1alpha1.AddToScheme(scheme)); err != nil {
		return nil, fmt.Errorf("registering the API types: %w", err)
	}
	states := newStore()
	ready := func(*http.Request) error {
		if st, _ := states.get(); st == nil || opts.SPIFFE == nil && len(st.authorities) == 0 {
			return errors.New("the first configuration is not complete")
		}
		return nil
	}
	mgr, err := ctrl.NewManager(cfg, ctrl.Options{
		Scheme: scheme,
		Metrics: metricsserver.Options{
			BindAddress: opts.MetricsAddress,
			ExtraHandlers: map[string]http.Handler{
				"/healthz": healthz.CheckHandler{Checker: healthz.Ping},
				"/readyz":  healthz.CheckHandler{Checker: ready},
			},
		},
		Cache:                         cache.Options{DefaultTransform: cache.TransformStripManagedFields()},
		LeaderElection:                true,
		LeaderElectionID:              "controller",
		LeaderElectionNamespace:       opts.Namespace,
		LeaderElectionReleaseOnCancel: true,
		// The names are constants, and a test runs two managers in one process.
		Controller: config.Controller{SkipNameValidation: new(true)},
	})
	if err != nil {
		return nil, fmt.Errorf("creating the manager: %w", err)
	}
	live := mgr.GetAPIReader()
	services, err := serviceCIDRs(ctx, live)
	if err != nil {
		return nil, err
	}
	settings := policy.Settings{ClusterDomain: opts.ClusterDomain, InternalCIDRs: append(services, opts.InternalCIDRs...)}

	nodes := &registry{client: mgr.GetClient(), live: live, opts: opts}
	authenticate := authenticator(spiffeAuthenticator)
	if opts.SPIFFE == nil {
		authenticate = onePerAddress(tokenAuthenticator(mgr.GetClient(), live, opts))
	}
	built := make(chan event.GenericEvent, 1)
	return mgr, errors.Join(
		addStateController(mgr, &stateReconciler{
			builder: &stateBuilder{cached: mgr.GetClient(), live: live, opts: opts, settings: settings},
			store:   states,
			built:   built,
		}),
		addStatusController(mgr, &statusReconciler{client: mgr.GetClient(), store: states}, built),
		addSecretController(mgr, &secretReconciler{client: mgr.GetClient(), live: live, opts: opts}),
		addNodeController(mgr, &nodeReconciler{nodes}),
		mgr.Add(&server{
			listener:     opts.Listener,
			credentials:  serverCredentials(opts, states),
			authenticate: authenticate,
			store:        states,
			registry:     nodes,
		}),
	)
}

// serviceCIDRs returns the service ranges of the cluster. Kubernetes before 1.33
// does not report them.
func serviceCIDRs(ctx context.Context, r client.Reader) ([]netip.Prefix, error) {
	l := &networkingv1.ServiceCIDRList{}
	if err := r.List(ctx, l); meta.IsNoMatchError(err) {
		return nil, nil
	} else if err != nil {
		return nil, fmt.Errorf("listing the service ranges: %w", err)
	}
	var out []netip.Prefix
	for _, item := range l.Items {
		for _, block := range item.Spec.CIDRs {
			prefix, err := netip.ParsePrefix(block)
			if err != nil {
				return nil, fmt.Errorf("the ServiceCIDR %s: %w", item.Name, err)
			}
			out = append(out, prefix)
		}
	}
	return out, nil
}

// stateReconciler publishes a new state after each change. Each replica runs it.
type stateReconciler struct {
	builder *stateBuilder
	store   *store
	built   chan<- event.GenericEvent
	next    time.Time // the earliest start of the next build
}

func (r *stateReconciler) Reconcile(ctx context.Context, _ ctrl.Request) (ctrl.Result, error) {
	now := time.Now()
	if wait := r.next.Sub(now); wait > 0 {
		return ctrl.Result{RequeueAfter: wait}, nil
	}
	defer observe(buildSeconds, now)
	st, err := r.builder.build(ctx, now)
	r.next = time.Now().Add(buildIdle * time.Since(now))
	if errors.Is(err, errDictionaryNotStored) {
		slog.InfoContext(ctx, "the configuration does not change now", "reason", err)
		return ctrl.Result{RequeueAfter: buildInterval}, nil // the Secret of the leader starts a build
	} else if err != nil {
		return ctrl.Result{}, err
	}
	r.store.publish(st)
	select {
	case r.built <- event.GenericEvent{Object: &v1alpha1.CompartmentDictionary{}}:
	default: // the status controller did not start, or has a request
	}
	if st.incomplete {
		return ctrl.Result{RequeueAfter: readInterval}, nil
	}
	return ctrl.Result{RequeueAfter: buildInterval}, nil
}

func addStateController(mgr manager.Manager, r *stateReconciler) error {
	b := ctrl.NewControllerManagedBy(mgr).
		Named("state").
		WithOptions(controller.Options{NeedLeaderElection: new(false)}).
		WithEventFilter(predicate.Funcs{UpdateFunc: relevant}).
		Watches(&corev1.Secret{}, enqueueAll(), builder.OnlyMetadata)
	for _, o := range []client.Object{
		&v1alpha1.FlowLatticePolicy{}, &v1alpha1.CompartmentDictionary{}, &v1alpha1.DeclassifierBinding{}, &v1alpha1.FlowNode{},
		&corev1.Pod{}, &corev1.Service{}, &corev1.Node{}, &corev1.PersistentVolumeClaim{}, &discoveryv1.EndpointSlice{},
	} {
		b = b.Watches(o, enqueueAll())
	}
	return b.Complete(r)
}

// enqueueAll adds the same request for each event, so that one build handles many
// events.
func enqueueAll() handler.EventHandler {
	type queue = workqueue.TypedRateLimitingInterface[ctrl.Request]
	add := func(q queue) { q.AddAfter(ctrl.Request{}, buildDelay) }
	return handler.Funcs{
		CreateFunc: func(_ context.Context, _ event.CreateEvent, q queue) { add(q) },
		UpdateFunc: func(_ context.Context, _ event.UpdateEvent, q queue) { add(q) },
		DeleteFunc: func(_ context.Context, _ event.DeleteEvent, q queue) { add(q) },
	}
}

// relevant ignores updates that cannot change the state. Pods and nodes have many.
func relevant(e event.UpdateEvent) bool {
	switch old := e.ObjectOld.(type) {
	case *corev1.Pod:
		o, ok := e.ObjectNew.(*corev1.Pod)
		return !ok || old.UID != o.UID || old.Spec.NodeName != o.Spec.NodeName || old.Status.Phase != o.Status.Phase || oldestStart(old) != oldestStart(o) ||
			!maps.Equal(old.Labels, o.Labels) || !equality.Semantic.DeepEqual(old.Status.PodIPs, o.Status.PodIPs) ||
			!equality.Semantic.DeepEqual(old.Spec.EphemeralContainers, o.Spec.EphemeralContainers)
	case *corev1.Node:
		o, ok := e.ObjectNew.(*corev1.Node)
		return !ok || old.UID != o.UID || old.Status.NodeInfo.BootID != o.Status.NodeInfo.BootID ||
			!equality.Semantic.DeepEqual(old.Status.Addresses, o.Status.Addresses)
	case *v1alpha1.FlowNode:
		o, ok := e.ObjectNew.(*v1alpha1.FlowNode)
		return !ok || hasGeneve(old) != hasGeneve(o) || hasSandboxes(old) != hasSandboxes(o) || old.Status.BootID != o.Status.BootID ||
			!slices.Equal(old.Status.Sandboxes, o.Status.Sandboxes) ||
			!old.Status.EnforcedSince.Equal(o.Status.EnforcedSince) || !slices.Equal(old.Status.Addresses, o.Status.Addresses) ||
			!equality.Semantic.DeepEqual(old.Status.Keys, o.Status.Keys)
	default:
		return true
	}
}

func addStatusController(mgr manager.Manager, r *statusReconciler, built <-chan event.GenericEvent) error {
	return ctrl.NewControllerManagedBy(mgr).
		Named("status").
		WatchesRawSource(source.Channel(built, handler.EnqueueRequestsFromMapFunc(func(context.Context, client.Object) []ctrl.Request {
			return []ctrl.Request{{}}
		}))).
		Complete(r)
}

func addSecretController(mgr manager.Manager, r *secretReconciler) error {
	return ctrl.NewControllerManagedBy(mgr).
		Named("secrets").
		WatchesRawSource(source.Func(func(_ context.Context, q workqueue.TypedRateLimitingInterface[ctrl.Request]) error {
			q.Add(ctrl.Request{}) // the first request when this replica becomes the leader
			return nil
		})).
		Watches(&v1alpha1.FlowLatticePolicy{}, enqueueAll(), builder.WithPredicates(predicate.GenerationChangedPredicate{})).
		Watches(&v1alpha1.CompartmentDictionary{}, enqueueAll(), builder.WithPredicates(predicate.GenerationChangedPredicate{})).
		// An operator deletes a Secret to replace a key.
		Watches(&corev1.Secret{}, enqueueAll(), builder.OnlyMetadata, onlyDeletion(func(o client.Object) bool {
			return o.GetNamespace() == r.opts.Namespace && slices.Contains(secretNames, o.GetName())
		})).
		Complete(r)
}

func addNodeController(mgr manager.Manager, r *nodeReconciler) error {
	return ctrl.NewControllerManagedBy(mgr).
		Named("nodes").
		For(&v1alpha1.FlowNode{}).
		Watches(&corev1.Node{}, handler.EnqueueRequestsFromMapFunc(func(_ context.Context, o client.Object) []ctrl.Request {
			return []ctrl.Request{{NamespacedName: types.NamespacedName{Name: o.GetName()}}}
		}), builder.WithPredicates(predicate.Funcs{
			CreateFunc: func(e event.CreateEvent) bool { return r.waitsForAgent(e.Object) },
			UpdateFunc: func(e event.UpdateEvent) bool { return r.waitsForAgent(e.ObjectNew) },
		})).
		Complete(r)
}

// onlyDeletion ignores all events but the deletion of an object that filter accepts.
func onlyDeletion(filter func(client.Object) bool) builder.Predicates {
	return builder.WithPredicates(predicate.Funcs{
		CreateFunc:  func(event.CreateEvent) bool { return false },
		UpdateFunc:  func(event.UpdateEvent) bool { return false },
		DeleteFunc:  func(e event.DeleteEvent) bool { return filter(e.Object) },
		GenericFunc: func(event.GenericEvent) bool { return false },
	})
}
