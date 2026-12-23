package controller

import (
	"bytes"
	"cmp"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/types/known/timestamppb"
	authenticationv1 "k8s.io/api/authentication/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/yaml"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"

	pb "github.com/isoyuki/laminar/api/proto/v1alpha1"
	"github.com/isoyuki/laminar/api/v1alpha1"
)

const (
	systemNamespace = "laminar-system"
	timeout         = 30 * time.Second
)

// cluster is an API server and two replicas of the controller.
var cluster struct {
	config     *rest.Config
	client     client.Client
	controller *rest.Config // with the permissions of the controller
	replicas   [2]string    // gRPC addresses
}

func TestMain(m *testing.M) {
	code, err := run(m)
	if err != nil {
		log.Print(err)
		code = 1
	}
	os.Exit(code)
}

func run(m *testing.M) (code int, err error) {
	assets, err := envtest.SetupEnvtestDefaultBinaryAssetsDirectory()
	if err != nil {
		return 0, err
	}
	env := &envtest.Environment{
		CRDDirectoryPaths:           []string{"../../deploy/helm/laminar/crds"},
		ErrorIfCRDPathMissing:       true,
		DownloadBinaryAssets:        true,
		DownloadBinaryAssetsVersion: cmp.Or(os.Getenv("ENVTEST_K8S_VERSION"), "v1.37.0"),
		BinaryAssetsDirectory:       assets,
	}
	if cluster.config, err = env.Start(); err != nil {
		return 0, fmt.Errorf("starting envtest: %w", err)
	}
	defer func() { err = errors.Join(err, env.Stop()) }()

	scheme := runtime.NewScheme()
	if err := errors.Join(clientgoscheme.AddToScheme(scheme), v1alpha1.AddToScheme(scheme)); err != nil {
		return 0, err
	}
	if cluster.client, err = client.New(cluster.config, client.Options{Scheme: scheme}); err != nil {
		return 0, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	var replicas sync.WaitGroup
	defer replicas.Wait()
	defer cancel()

	if err := errors.Join(
		cluster.client.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: systemNamespace}}),
		cluster.client.Create(ctx, &v1alpha1.CompartmentDictionary{
			ObjectMeta: metav1.ObjectMeta{Name: v1alpha1.DictionaryName},
			Spec: v1alpha1.CompartmentDictionarySpec{
				Epoch: 1,
				Compartments: []v1alpha1.Compartment{
					{Name: "PII", BitIndex: 0}, {Name: "Card", BitIndex: 1}, {Name: "Moved", BitIndex: 2},
				},
			},
		}),
	); err != nil {
		return 0, err
	}
	refused := &refusals{}
	if cluster.controller, err = controllerConfig(ctx, env, refused); err != nil {
		return 0, err
	}
	for i := range cluster.replicas {
		listener, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
		if err != nil {
			return 0, err
		}
		cluster.replicas[i] = listener.Addr().String()
		mgr, err := New(ctx, cluster.controller, testOptions(listener))
		if err != nil {
			return 0, err
		}
		replicas.Go(func() {
			if err := mgr.Start(ctx); err != nil {
				log.Printf("replica %d: %v", i, err)
			}
		})
	}
	return m.Run(), refused.err()
}

// controllerConfig has the permissions that the Helm chart gives to the controller.
func controllerConfig(ctx context.Context, env *envtest.Environment, refused *refusals) (*rest.Config, error) {
	if err := applyTemplate(ctx, "rbac.yaml"); err != nil {
		return nil, err
	}
	user, err := env.AddUser(envtest.User{Name: "system:serviceaccount:" + systemNamespace + ":controller"}, nil)
	if err != nil {
		return nil, err
	}
	config := user.Config()
	config.QPS = -1 // the same as ctrl.GetConfig
	config.Wrap(func(next http.RoundTripper) http.RoundTripper {
		return roundTripper(func(req *http.Request) (*http.Response, error) { return refused.record(next.RoundTrip(req)) })
	})
	return config, nil
}

// applyTemplate creates the objects of a template of the Helm chart. All its conditions
// are true.
func applyTemplate(ctx context.Context, name string) error {
	chart, err := os.ReadFile("../../deploy/helm/laminar/templates/" + name)
	if err != nil {
		return err
	}
	chart = regexp.MustCompile(`(?m)^{{-.*}}$`).ReplaceAll(chart, nil)
	d := yaml.NewYAMLOrJSONDecoder(bytes.NewReader(bytes.ReplaceAll(chart, []byte("{{ .Release.Namespace }}"), []byte(systemNamespace))), 4096)
	for {
		o := &unstructured.Unstructured{}
		if err := d.Decode(o); errors.Is(err, io.EOF) {
			return nil
		} else if err != nil {
			return fmt.Errorf("reading the objects of %s: %w", name, err)
		}
		if err := cluster.client.Create(ctx, o); err != nil {
			return err
		}
	}
}

// refusals records the requests for which the controller has no permission. It would only
// log some of them.
type refusals struct {
	mu       sync.Mutex
	messages []string
}

type roundTripper func(*http.Request) (*http.Response, error)

func (f roundTripper) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func (r *refusals) record(res *http.Response, err error) (*http.Response, error) {
	if err != nil || res.StatusCode != http.StatusForbidden {
		return res, err
	}
	body, err := io.ReadAll(res.Body)
	if err := errors.Join(err, res.Body.Close()); err != nil {
		return nil, err
	}
	res.Body = io.NopCloser(bytes.NewReader(body))
	// A namespace that ends also refuses new objects, but with a different text.
	if bytes.Contains(body, []byte("cannot ")) {
		r.mu.Lock()
		defer r.mu.Unlock()
		r.messages = append(r.messages, string(body))
	}
	return res, nil
}

func (r *refusals) err() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.messages) == 0 {
		return nil
	}
	return fmt.Errorf("the ClusterRole of the chart is not sufficient: %s", strings.Join(slices.Compact(r.messages), "\n"))
}

func testOptions(listener net.Listener) Options {
	return Options{
		Namespace:              systemNamespace,
		Listener:               listener,
		MetricsAddress:         "0",
		TrustDomain:            "example.org",
		ClusterDomain:          "cluster.local",
		InternalCIDRs:          []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")},
		AgentServiceAccount:    "agent",
		EnforcerServiceAccount: "enforcer",
		EmergencyValidity:      24 * time.Hour,
		StorageRetention:       7 * 24 * time.Hour,
	}
}

// eventually calls check until it returns nil.
func eventually(t *testing.T, check func() error) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		err := check()
		if err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the condition is not true after %v: %v", timeout, err)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func create[T client.Object](t *testing.T, o T) T {
	t.Helper()
	if err := cluster.client.Create(t.Context(), o); err != nil {
		t.Fatalf("creating %T %s: %v", o, client.ObjectKeyFromObject(o), err)
	}
	t.Cleanup(func() {
		if err := client.IgnoreNotFound(cluster.client.Delete(context.Background(), o, client.GracePeriodSeconds(0))); err != nil {
			t.Errorf("deleting %T %s: %v", o, client.ObjectKeyFromObject(o), err)
		}
	})
	return o
}

// createNamespace returns the name of a new namespace. The API server of the tests never
// completes the deletion of a namespace, so a name cannot occur two times.
func createNamespace(t *testing.T, prefix string) string {
	t.Helper()
	return create(t, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{GenerateName: prefix + "-"}}).Name
}

func createNode(t *testing.T, name string) *corev1.Node {
	t.Helper()
	t.Cleanup(func() { // the controller can keep the FlowNode after the node
		flowNode := &v1alpha1.FlowNode{ObjectMeta: metav1.ObjectMeta{Name: name}}
		if err := client.IgnoreNotFound(cluster.client.Delete(context.Background(), flowNode)); err != nil {
			t.Error(err)
		}
	})
	return create(t, &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: name}})
}

// createPod makes a pod that runs. change can be nil.
func createPod(t *testing.T, namespace, name, node, ip string, change func(*corev1.Pod)) *corev1.Pod {
	t.Helper()
	p := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name, Labels: map[string]string{"app": name}},
		Spec:       corev1.PodSpec{NodeName: node, ServiceAccountName: "default", Containers: []corev1.Container{{Name: "main", Image: "image"}}},
	}
	if change != nil {
		change(p)
	}
	create(t, p)
	p.Status.Phase = corev1.PodRunning
	if ip != "" {
		p.Status.PodIP, p.Status.PodIPs = ip, []corev1.PodIP{{IP: ip}}
	}
	if err := cluster.client.Status().Update(t.Context(), p); err != nil {
		t.Fatalf("updating the status of the pod: %v", err)
	}
	return p
}

// token returns a ServiceAccount token. It is bound to pod if pod is not nil.
func token(t *testing.T, account, audience string, pod *corev1.Pod) string {
	t.Helper()
	sa := &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Namespace: systemNamespace, Name: account}}
	if err := cluster.client.Create(t.Context(), sa); client.IgnoreAlreadyExists(err) != nil {
		t.Fatal(err)
	}
	request := &authenticationv1.TokenRequest{Spec: authenticationv1.TokenRequestSpec{Audiences: []string{audience}}}
	if pod != nil {
		request.Spec.BoundObjectRef = &authenticationv1.BoundObjectReference{APIVersion: "v1", Kind: "Pod", Name: pod.Name, UID: pod.UID}
	}
	if err := cluster.client.SubResource("token").Create(t.Context(), sa, request); err != nil {
		t.Fatalf("requesting a token: %v", err)
	}
	return request.Status.Token
}

// dial opens a stream to a replica. It trusts the CA in the ConfigMap.
func dial(ctx context.Context, t *testing.T, replica int, token string) grpc.BidiStreamingClient[pb.NodeReport, pb.ConfigDelta] {
	t.Helper()
	roots := x509.NewCertPool()
	eventually(t, func() error {
		var config corev1.ConfigMap
		if err := cluster.client.Get(ctx, types.NamespacedName{Namespace: systemNamespace, Name: authorityConfigMap}, &config); err != nil {
			return err
		}
		if !roots.AppendCertsFromPEM([]byte(config.Data[authorityFile])) {
			return errors.New("the ConfigMap has no certificate")
		}
		return nil
	})
	creds := credentials.NewTLS(&tls.Config{RootCAs: roots, ServerName: "controller.laminar-system.svc", MinVersion: tls.VersionTLS13})
	conn, err := grpc.NewClient(cluster.replicas[replica], grpc.WithTransportCredentials(creds))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if token != "" {
		ctx = metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+token)
	}
	stream, err := pb.NewControlPlaneClient(conn).StreamNodeConfig(ctx, grpc.WaitForReady(true))
	if err != nil {
		t.Fatalf("opening the stream: %v", err)
	}
	return stream
}

func hello(role pb.Hello_Role) *pb.NodeReport {
	return &pb.NodeReport{Report: &pb.NodeReport_Hello{Hello: &pb.Hello{
		Role: role, Version: "test", Capabilities: &pb.Capabilities{Kernel: "6.8.0", Architecture: "arm64", Hooks: pb.Capabilities_HOOKS_FMOD_RET, Geneve: true},
		BootId: "boot", EnforcedSince: timestamppb.New(time.Unix(1_800_000_000, 5e8)),
	}}}
}

// receiver applies the messages of a stream in the same way as an agent.
type receiver struct {
	stream grpc.BidiStreamingClient[pb.NodeReport, pb.ConfigDelta]

	mu        sync.Mutex
	synced    bool
	resources map[string]*pb.Resource
	err       error
}

func newReceiver(t *testing.T, stream grpc.BidiStreamingClient[pb.NodeReport, pb.ConfigDelta]) *receiver {
	r := &receiver{stream: stream, resources: map[string]*pb.Resource{}}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			d, err := stream.Recv()
			r.mu.Lock()
			if err != nil {
				r.err = err
				r.mu.Unlock()
				return
			}
			if r.synced && !d.Synced {
				r.err = errors.New("a message after the snapshot has synced = false")
			}
			r.synced = r.synced || d.Synced
			for _, u := range d.Upserts {
				r.resources[u.Name] = u
			}
			for _, name := range d.Removed {
				if r.resources[name] == nil {
					r.err = fmt.Errorf("the controller removed %s, which it did not send", name)
				}
				delete(r.resources, name)
			}
			r.mu.Unlock()
		}
	}()
	t.Cleanup(func() { <-done })
	return r
}

// check calls f with the resources after the snapshot, until it returns nil.
func (r *receiver) check(t *testing.T, f func(map[string]*pb.Resource) error) {
	t.Helper()
	eventually(t, func() error {
		r.mu.Lock()
		defer r.mu.Unlock()
		if r.err != nil {
			return r.err
		}
		if !r.synced {
			return errors.New("the snapshot is not complete")
		}
		return f(r.resources)
	})
}

func names(resources map[string]*pb.Resource, prefix string) []string {
	var out []string
	for name := range resources {
		if strings.HasPrefix(name, prefix) {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return out
}

// startAgent opens the stream of an agent pod on a node.
func startAgent(t *testing.T, replica int, node string) *receiver {
	t.Helper()
	pod := createPod(t, systemNamespace, "agent-"+node, node, "", func(p *corev1.Pod) {
		p.Spec.ServiceAccountName, p.Spec.HostNetwork = "agent", true
	})
	return start(t, replica, token(t, "agent", TokenAudience, pod), hello(pb.Hello_ROLE_NODE))
}

func start(t *testing.T, replica int, token string, first *pb.NodeReport) *receiver {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	stream := dial(ctx, t, replica, token)
	if err := stream.Send(first); err != nil {
		t.Fatalf("sending hello: %v", err)
	}
	r := newReceiver(t, stream)
	t.Cleanup(cancel)
	// All clients have the same address, thus the next one must wait for the authentication.
	eventually(t, func() error {
		r.mu.Lock()
		defer r.mu.Unlock()
		if !r.synced && r.err == nil {
			return errors.New("the stream has no answer")
		}
		return nil
	})
	return r
}
