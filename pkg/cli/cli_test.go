package cli

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/spf13/cobra"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/types/known/timestamppb"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/yaml"

	pb "github.com/isochore/rhodamine/api/proto/v1alpha1"
	"github.com/isochore/rhodamine/api/v1alpha1"
	"github.com/isochore/rhodamine/pkg/agent"
	"github.com/isochore/rhodamine/pkg/lattice"
	"github.com/isochore/rhodamine/pkg/policy"
	"github.com/isochore/rhodamine/pkg/terminal"
)

const (
	testDictionary = `apiVersion: rhodamine.isochore.github.io/v1alpha1
kind: CompartmentDictionary
metadata: {name: default}
spec:
  epoch: 1
  compartments: [{name: CustomerPII, bitIndex: 0}]
`
	testPolicy = `apiVersion: rhodamine.isochore.github.io/v1alpha1
kind: FlowLatticePolicy
metadata: {name: p, namespace: claims}
spec:
  enforcementMode: Enforce
  workloadSelector: {matchLabels: {app: agent}}
  sinkGuards:
    - name: egress
      target: {cidrBlocks: ["0.0.0.0/0"], excludeCIDRs: ["10.0.0.0/8"]}
      bounds: {maxSecrecyTier: 64, allowedCompartments: [], minIntegrityTier: 0}
      onViolation: {action: Deny}
`
)

func run(t *testing.T, args ...string) (string, error) {
	t.Helper()
	var out bytes.Buffer
	c := New("test")
	c.SetArgs(args)
	c.SetOut(&out)
	err := c.ExecuteContext(t.Context())
	return out.String(), err
}

func TestLintFiles(t *testing.T) {
	tests := []struct {
		name, content string
		findings      bool
		failure       bool
		want          string
	}{
		{"valid", testDictionary + "---\n" + testPolicy, false, false, "1 policies, no findings"},
		{"never_matches", testDictionary + "---\n" + strings.Replace(testPolicy, `["10.0.0.0/8"]`, `["0.0.0.0/0"]`, 1), true, false, "NeverMatches"},
		{"unknown_compartment", testDictionary + "---\n" + strings.Replace(testPolicy, "allowedCompartments: []", "allowedCompartments: [Typo]", 1), true, false, "UnknownCompartment"},
		{"invalid_cidr", testDictionary + "---\n" + strings.Replace(testPolicy, "10.0.0.0/8", "10.0.0.0/99", 1), true, false, "Invalid"},
		{"unknown_field", testDictionary + "---\n" + strings.Replace(testPolicy, "bounds:", "bound:", 1), false, true, ""},
		{"no_dictionary", testPolicy, false, false, "1 policies, no findings"},
		{"compartment_without_dictionary", strings.Replace(testPolicy, "allowedCompartments: []", "allowedCompartments: [CustomerPII]", 1), true, false, "UnknownCompartment"},
		{"no_policy", testDictionary, false, true, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			file := filepath.Join(t.TempDir(), "policy.yaml")
			if err := os.WriteFile(file, []byte(tt.content), 0o600); err != nil {
				t.Fatal(err)
			}
			out, err := run(t, "policy", "lint", "-f", file)
			if errors.Is(err, ErrFindings) != tt.findings || (err != nil) != (tt.findings || tt.failure) {
				t.Errorf("lint error = %v, want findings %t, failure %t", err, tt.findings, tt.failure)
			}
			if !strings.Contains(out, tt.want) {
				t.Errorf("lint output = %q, want it to contain %q", out, tt.want)
			}
		})
	}
}

// receiptParts are the inputs of a test receipt.
type receiptParts struct {
	payloadType, keyID, payload string
}

func TestLintClaimsOfCluster(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := errors.Join(clientgoscheme.AddToScheme(scheme), v1alpha1.AddToScheme(scheme)); err != nil {
		t.Fatal(err)
	}
	claim := func(namespace, name, secrecy string) *corev1.PersistentVolumeClaim {
		return &corev1.PersistentVolumeClaim{ObjectMeta: metav1.ObjectMeta{
			Namespace: namespace, Name: name, Annotations: map[string]string{v1alpha1.AnnotationSecrecy: secrecy},
		}}
	}
	guard := v1alpha1.SinkGuard{Name: "volume"}
	guard.Target.PersistentVolumeClaims = []v1alpha1.ClaimPattern{"data-*"}
	guard.Bounds.MaxSecrecyTier = 128
	policies := []client.Object{
		&v1alpha1.FlowLatticePolicy{ObjectMeta: metav1.ObjectMeta{Namespace: "claims", Name: "p"}, Spec: v1alpha1.FlowLatticePolicySpec{SinkGuards: []v1alpha1.SinkGuard{guard}}},
		&v1alpha1.FlowLatticePolicy{ObjectMeta: metav1.ObjectMeta{Namespace: "other", Name: "p"}},
	}
	kube := fake.NewClientBuilder().WithScheme(scheme).WithObjects(policies...).WithObjects(
		claim("claims", "data-0", "64"), claim("claims", "data-1", "128"), claim("other", "data-2", "64"),
	).Build()
	var in policy.Input
	if _, err := completeInput(t.Context(), kube, &in, ""); err != nil {
		t.Fatal(err)
	}
	var got []policy.Code
	for _, f := range policy.Lint(in) {
		if strings.Contains(f.Message, "data-0") {
			got = append(got, f.Code)
		}
	}
	if want := []policy.Code{policy.ClaimBelowBounds}; !slices.Equal(got, want) || len(in.Claims) != 2 {
		t.Errorf("the findings for data-0 are %v with the claims %v, want %v and only the claims of the namespace with a guard", got, in.Claims, want)
	}
}

func signReceipt(t *testing.T, key ed25519.PrivateKey, p receiptParts) []byte {
	t.Helper()
	sig := ed25519.Sign(key, preAuthentication(p.payloadType, []byte(p.payload)))
	b, err := json.Marshal(map[string]any{
		"payloadType": p.payloadType, "payload": []byte(p.payload),
		"signatures": []map[string]any{{"keyid": p.keyID, "sig": sig}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestVerifyReceipt(t *testing.T) {
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize))
	other := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{8}, ed25519.SeedSize))
	input, output := sha256.Sum256([]byte("in")), sha256.Sum256([]byte("out"))
	at := time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC)
	good := receiptParts{payloadType, "node-1/stored/3", `{"_type":"` + statementType + `","predicateType":"` + predicateType + `",
		"subject":[{"name":"output","digest":{"sha256":"` + hex.EncodeToString(output[:]) + `"}}],
		"predicate":{"time":"2026-12-24T00:00:00Z","node":"node-1","keyEpoch":3,"sourceWorkloadId":"spiffe://td/ns/a/sa/b","binding":"claims/v",
		"imageDigests":["sha256:00"],"input":{"digest":{"sha256":"` + hex.EncodeToString(input[:]) + `"}},
		"inputLabel":{"secrecy":192,"integrity":0,"flags":0,"lineage":0,"compartments":"1"},
		"outputLabel":{"secrecy":64,"integrity":128,"flags":2,"lineage":0,"compartments":"0"}}}`}
	node := v1alpha1.FlowNode{
		TypeMeta:   metav1.TypeMeta{APIVersion: v1alpha1.GroupVersion.String(), Kind: "FlowNode"},
		ObjectMeta: metav1.ObjectMeta{Name: "node-1"},
		Status: v1alpha1.FlowNodeStatus{Keys: []v1alpha1.NodeKey{
			{Usage: v1alpha1.KeyLive, Epoch: 4, PublicKey: key.Public().(ed25519.PublicKey), NotBefore: metav1.NewTime(at.Add(-time.Hour)), NotAfter: metav1.NewTime(at.Add(time.Hour))},
			{Usage: v1alpha1.KeyStored, Epoch: 3, PublicKey: key.Public().(ed25519.PublicKey), NotBefore: metav1.NewTime(at.Add(-time.Hour)), NotAfter: metav1.NewTime(at.Add(time.Hour))},
		}},
	}
	dir := t.TempDir()
	write := func(name string, b []byte) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, b, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	nodeYAML, err := yaml.Marshal(node)
	if err != nil {
		t.Fatal(err)
	}
	keys, in, out := write("node.yaml", nodeYAML), write("in", []byte("in")), write("out", []byte("out"))

	with := func(change func(*receiptParts)) receiptParts {
		p := good
		change(&p)
		return p
	}
	replace := func(old, updated string) receiptParts {
		return with(func(p *receiptParts) { p.payload = strings.Replace(p.payload, old, updated, 1) })
	}
	tests := []struct {
		name  string
		key   ed25519.PrivateKey
		parts receiptParts
		args  []string
		ok    bool
	}{
		{"valid", key, good, []string{"--input", in, "--result", out}, true},
		{"other_key", other, good, nil, false},
		{"payload_type", key, with(func(p *receiptParts) { p.payloadType = "text/plain" }), nil, false},
		{"live_key", key, with(func(p *receiptParts) { p.keyID = "node-1/live/4" }), nil, false},
		{"unknown_epoch", key, with(func(p *receiptParts) { p.keyID = "node-1/stored/9" }), nil, false},
		{"other_node_in_key_id", key, with(func(p *receiptParts) { p.keyID = "node-2/stored/3" }), nil, false},
		{"other_node_in_statement", key, replace(`"node":"node-1"`, `"node":"node-2"`), nil, false},
		{"other_epoch_in_statement", key, replace(`"keyEpoch":3`, `"keyEpoch":4`), nil, false},
		{"no_epoch_in_statement", key, replace(`"keyEpoch":3,`, ``), nil, false},
		{"other_statement_type", key, replace(statementType, "https://in-toto.io/Statement/v0.1"), nil, false},
		{"other_predicate_type", key, replace(predicateType, "https://slsa.dev/provenance/v1"), nil, false},
		{"after_key_validity", key, replace("2026-12-24T00:00:00Z", "2026-12-24T01:00:06Z"), nil, false},
		{"label_out_of_range", key, replace(`"secrecy":192`, `"secrecy":256`), nil, false},
		{"other_output", key, good, []string{"--result", in}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			receipt := write("receipt.json", signReceipt(t, tt.key, tt.parts))
			text, err := run(t, append([]string{"receipt", "verify", receipt, "--key-file", keys}, tt.args...)...)
			if (err == nil) != tt.ok {
				t.Errorf("receipt verify = %v, want success %t", err, tt.ok)
			}
			if tt.ok != strings.Contains(text, "valid") {
				t.Errorf("receipt verify output = %q, want a result only for a valid receipt", text)
			}
		})
	}

	// A change of the payload after the signature must fail before the payload is read.
	var env map[string]any
	if err := json.Unmarshal(signReceipt(t, key, good), &env); err != nil {
		t.Fatal(err)
	}
	env["payload"] = base64.StdEncoding.EncodeToString([]byte("not json"))
	b, err := json.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := run(t, "receipt", "verify", write("receipt.json", b), "--key-file", keys); err == nil || !strings.Contains(err.Error(), "signature") {
		t.Errorf("receipt verify of a changed payload = %v, want a signature error", err)
	}
}

// The Rust code of the wire proxy writes this vector.
func TestVerifyReceiptFromWire(t *testing.T) {
	b, err := os.ReadFile("../../test/vectors/receipt.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Node      string
		Epoch     uint32
		PublicKey []byte
		Time      time.Time
		Input     []byte
		Output    []byte
		Receipt   string
	}
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	r, err := verifyReceipt([]byte(v.Receipt), func(node string, epoch uint32) (*v1alpha1.NodeKey, error) {
		if node != v.Node || epoch != v.Epoch {
			t.Errorf("the key ID is for %s and %d, want %s and %d", node, epoch, v.Node, v.Epoch)
		}
		return &v1alpha1.NodeKey{PublicKey: v.PublicKey, NotBefore: metav1.NewTime(v.Time), NotAfter: metav1.NewTime(v.Time)}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	input, output := sha256.Sum256(v.Input), sha256.Sum256(v.Output)
	if r.InputSHA256 != hex.EncodeToString(input[:]) || r.OutputSHA256 != hex.EncodeToString(output[:]) {
		t.Errorf("the receipt has the digests %s and %s, want %x and %x", r.InputSHA256, r.OutputSHA256, input, output)
	}
}

func TestNodePools(t *testing.T) {
	node := func(name, pool, kernel string, ready corev1.ConditionStatus) corev1.Node {
		return corev1.Node{
			ObjectMeta: metav1.ObjectMeta{Name: name, Labels: map[string]string{"cloud.google.com/gke-nodepool": pool}},
			Status: corev1.NodeStatus{
				NodeInfo:   corev1.NodeSystemInfo{KernelVersion: kernel, Architecture: "arm64"},
				Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: ready}},
			},
		}
	}
	got := nodePools([]corev1.Node{
		node("a", "one", "6.8", corev1.ConditionTrue), node("b", "one", "6.8", corev1.ConditionTrue),
		node("c", "one", "6.12", corev1.ConditionTrue), node("d", "", "6.8", corev1.ConditionTrue),
		node("e", "two", "6.8", corev1.ConditionFalse),
	})
	var text []string
	for _, p := range got {
		text = append(text, p.Name+"/"+p.node)
	}
	if want := "6.8/arm64/d one/a one/c"; strings.Join(text, " ") != want {
		t.Errorf("nodePools() = %v, want %s", text, want)
	}
}

func TestRow(t *testing.T) {
	var out bytes.Buffer
	row(&out, "a\x1b[31m", "b\nc\td", "")
	if got, want := out.String(), `a\u001b[31m`+"\t"+`b\u000ac\u0009d`+"\t-\n"; got != want {
		t.Errorf("row() = %q, want %q", got, want)
	}
}

func TestCompartmentNames(t *testing.T) {
	var d v1alpha1.CompartmentDictionary
	d.Spec.Compartments = []v1alpha1.Compartment{{Name: "Refused", BitIndex: 1}}
	d.Status.Current = &v1alpha1.DictionaryEpoch{Epoch: 2, Bits: map[string]int32{"PII": 0, "Removed": 1}}
	got := newLabelView(lattice.Label{Compartments: 0b111}, compartmentNames(&d)).Compartments
	if want := []string{"PII", "Removed", "bit2"}; !slices.Equal(got, want) {
		t.Errorf("compartments = %v, want %v", got, want)
	}
}

func TestCleanUp(t *testing.T) {
	const namespace = "rhodamine-system"
	always := corev1.ContainerRestartPolicyAlways
	mounts := []corev1.VolumeMount{{Name: "bpf", MountPath: "/sys/fs/bpf"}}
	agent := corev1.Container{
		Name: agentContainer, Image: "agent@sha256:1", Args: []string{"run"}, RestartPolicy: &always, VolumeMounts: mounts,
		StartupProbe: &corev1.Probe{}, LivenessProbe: &corev1.Probe{}, ReadinessProbe: &corev1.Probe{},
	}
	exit := func(code int32) corev1.ContainerState {
		return corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{ExitCode: code}}
	}
	running := corev1.ContainerState{Running: &corev1.ContainerStateRunning{}}
	pod := func(node string, spec corev1.PodSpec, state, last corev1.ContainerState) corev1.Pod {
		spec.NodeName = node
		return corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: "node-" + node, Labels: nodeLabels},
			Spec:       spec,
			Status: corev1.PodStatus{ContainerStatuses: []corev1.ContainerStatus{
				{Name: agentContainer, Ready: true, State: state, LastTerminationState: last},
			}},
		}
	}
	tests := []struct {
		name     string
		observed bool
		desired  int32
		pods     func(old, updated corev1.PodSpec) []corev1.Pod
		want     string // part of the error; empty = success
	}{
		{"all_clean", true, 2, func(_, updated corev1.PodSpec) []corev1.Pod {
			return []corev1.Pod{pod("a", updated, exit(0), corev1.ContainerState{}), pod("b", updated, running, exit(0))}
		}, ""},
		{"no_node", true, 0, func(_, _ corev1.PodSpec) []corev1.Pod { return nil }, ""},
		{"old_pod", true, 2, func(old, updated corev1.PodSpec) []corev1.Pod {
			return []corev1.Pod{pod("a", updated, exit(0), corev1.ContainerState{}), pod("b", old, exit(0), exit(0))}
		}, "not clean: b"},
		{"ready_but_not_complete", true, 1, func(_, updated corev1.PodSpec) []corev1.Pod {
			return []corev1.Pod{pod("a", updated, running, corev1.ContainerState{})}
		}, "not clean: a"},
		{"failed", true, 1, func(_, updated corev1.PodSpec) []corev1.Pod {
			return []corev1.Pod{pod("a", updated, exit(1), exit(1))}
		}, "not clean: a"},
		{"no_pod", true, 2, func(_, updated corev1.PodSpec) []corev1.Pod {
			return []corev1.Pod{pod("a", updated, exit(0), corev1.ContainerState{})}
		}, "not clean: 1 without a pod"},
		{"not_observed", false, 0, func(_, _ corev1.PodSpec) []corev1.Pod { return nil }, "did not see the change"},
		{"not_observed_with_pods", false, 1, func(old, _ corev1.PodSpec) []corev1.Pod {
			return []corev1.Pod{pod("a", old, running, corev1.ContainerState{})}
		}, "not clean: a"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			node := &appsv1.DaemonSet{
				ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: nodeDaemonSet, UID: "1"},
				Spec: appsv1.DaemonSetSpec{Template: corev1.PodTemplateSpec{Spec: corev1.PodSpec{
					InitContainers: []corev1.Container{agent}, Containers: []corev1.Container{{Name: "wire"}},
				}}},
			}
			old := *node.Spec.Template.Spec.DeepCopy()
			var last *appsv1.DaemonSet
			deleted := false
			// The API server and the DaemonSet controller react to the change.
			kube := fake.NewClientBuilder().WithObjects(node).WithStatusSubresource(node).WithInterceptorFuncs(interceptor.Funcs{
				Patch: func(ctx context.Context, c client.WithWatch, obj client.Object, patch client.Patch, _ ...client.PatchOption) error {
					if err := c.Patch(ctx, obj, patch); err != nil {
						return err
					}
					changed := obj.(*appsv1.DaemonSet)
					changed.Generation = 2
					if err := c.Update(ctx, changed); err != nil {
						return err
					}
					pods := tt.pods(old, changed.Spec.Template.Spec)
					for i := range pods {
						if err := c.Create(ctx, &pods[i]); err != nil {
							return err
						}
					}
					status := changed.DeepCopy()
					last = status
					status.Status.DesiredNumberScheduled = tt.desired
					if tt.observed {
						status.Status.ObservedGeneration = 2
					}
					return c.Status().Update(ctx, status)
				},
				Delete: func(_ context.Context, _ client.WithWatch, _ client.Object, opts ...client.DeleteOption) error {
					p := (&client.DeleteOptions{}).ApplyOptions(opts).Preconditions
					deleted = p != nil && p.UID != nil && *p.UID == node.UID
					return nil
				},
			}).Build()
			err := cleanUp(t.Context(), kube, namespace, 10*time.Millisecond, io.Discard)
			if (err == nil) != (tt.want == "") || err != nil && !strings.Contains(err.Error(), tt.want) {
				t.Errorf("cleanUp() = %v, want %q", err, tt.want)
			}
			if deleted != (tt.want == "") {
				t.Errorf("the DaemonSet with this UID is deleted = %t, want %t", deleted, tt.want == "")
			}
			want := []corev1.Container{{Name: agentContainer, Image: agent.Image, Args: []string{"cleanup"}, VolumeMounts: mounts}}
			if diff := cmp.Diff(want, last.Spec.Template.Spec.Containers); diff != "" || len(last.Spec.Template.Spec.InitContainers) != 0 {
				t.Errorf("the DaemonSet has the init containers %v and other containers (-want +got):\n%s", last.Spec.Template.Spec.InitContainers, diff)
			}
			if got := last.Spec.UpdateStrategy.RollingUpdate.MaxUnavailable.String(); got != "100%" {
				t.Errorf("maxUnavailable = %s, want 100%%", got)
			}
		})
	}
}

// The command continues when the API server answers again.
func TestCleanUpRetries(t *testing.T) {
	node := &appsv1.DaemonSet{
		ObjectMeta: metav1.ObjectMeta{Namespace: "rhodamine-system", Name: nodeDaemonSet},
		Spec:       appsv1.DaemonSetSpec{Template: corev1.PodTemplateSpec{Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: agentContainer}}}}},
	}
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "rhodamine-system", Name: "node-a", Labels: nodeLabels},
		Spec:       corev1.PodSpec{NodeName: "a", Containers: []corev1.Container{{Name: agentContainer}}},
	}
	// The client returns this error before the end of the context, and does not wrap
	// the error of the context.
	failure := errors.New("client rate limiter Wait returned an error: rate: Wait(n=1) would exceed context deadline")
	for _, tt := range []struct {
		name    string
		objects []client.Object
		fails   func(request int) bool
		want    []string // parts of the error; empty = success
	}{
		{"first", []client.Object{node}, func(n int) bool { return n == 1 }, nil},
		{"all", []client.Object{node, pod}, func(int) bool { return true }, []string{"is not known", failure.Error()}},
		{"after_the_first", []client.Object{node, pod}, func(n int) bool { return n > 1 }, []string{"not clean: a", failure.Error()}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			requests := 0
			kube := fake.NewClientBuilder().WithObjects(tt.objects...).WithInterceptorFuncs(interceptor.Funcs{
				List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
					if requests++; tt.fails(requests) {
						return failure
					}
					return c.List(ctx, list, opts...)
				},
			}).Build()
			err := cleanUp(t.Context(), kube, "rhodamine-system", 1500*time.Millisecond, io.Discard)
			if (err == nil) != (tt.want == nil) {
				t.Errorf("cleanUp() = %v, want the parts %q", err, tt.want)
			}
			for _, part := range tt.want {
				if err != nil && !strings.Contains(err.Error(), part) {
					t.Errorf("cleanUp() = %v, want %q in it", err, part)
				}
			}
		})
	}
}

func TestCleanUpWithoutDaemonSet(t *testing.T) {
	var log bytes.Buffer
	if err := cleanUp(t.Context(), fake.NewClientBuilder().Build(), "rhodamine-system", time.Second, &log); err != nil || !strings.Contains(log.String(), "does not exist") {
		t.Errorf("cleanUp() = %v with the output %q, want success and a message", err, log.String())
	}
}

// The agent is a sidecar, so its pod is pending until the wire proxy starts.
func TestAgentRuns(t *testing.T) {
	running := []corev1.ContainerStatus{{Name: agentContainer, State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}}}}
	stopped := []corev1.ContainerStatus{{Name: agentContainer}}
	tests := []struct {
		name   string
		status corev1.PodStatus
		want   bool
	}{
		{"sidecar", corev1.PodStatus{Phase: corev1.PodPending, InitContainerStatuses: running}, true},
		{"container", corev1.PodStatus{Phase: corev1.PodRunning, ContainerStatuses: running}, true},
		{"stopped", corev1.PodStatus{Phase: corev1.PodRunning, InitContainerStatuses: stopped}, false},
	}
	for _, tt := range tests {
		if got := agentRuns(&corev1.Pod{Status: tt.status}); got != tt.want {
			t.Errorf("%s: agentRuns() = %t, want %t", tt.name, got, tt.want)
		}
	}
}

func TestStatus(t *testing.T) {
	conditions := func(accepted, confined metav1.ConditionStatus) []metav1.Condition {
		return []metav1.Condition{
			{Type: v1alpha1.ConditionAccepted, Status: accepted, Reason: "R1", Message: "accepted message"},
			{Type: v1alpha1.ConditionPodsConfined, Status: confined, Reason: "UnconfinedPods", Message: "1 (a has a privilege)"},
		}
	}
	policy := func(name string, c []metav1.Condition) *v1alpha1.FlowLatticePolicy {
		return &v1alpha1.FlowLatticePolicy{ObjectMeta: metav1.ObjectMeta{Namespace: "claims", Name: name}, Status: v1alpha1.FlowLatticePolicyStatus{Conditions: c}}
	}
	template := corev1.PodTemplateSpec{Spec: corev1.PodSpec{
		InitContainers: []corev1.Container{{Name: agentContainer, Image: "agent:1"}}, Containers: []corev1.Container{{Name: "wire", Image: "wire:1"}},
	}}
	scheme := runtime.NewScheme()
	if err := errors.Join(clientgoscheme.AddToScheme(scheme), v1alpha1.AddToScheme(scheme)); err != nil {
		t.Fatal(err)
	}
	node := func(name string, connected metav1.ConditionStatus, reason string) *v1alpha1.FlowNode {
		c := []metav1.Condition{
			{Type: v1alpha1.ConditionConnected, Status: connected, Reason: reason},
			{Type: v1alpha1.ConditionFunctionsAvailable, Status: metav1.ConditionFalse, Reason: "HooksSkipped", Message: "add bpf"},
		}
		return &v1alpha1.FlowNode{ObjectMeta: metav1.ObjectMeta{Name: name}, Status: v1alpha1.FlowNodeStatus{Conditions: c}}
	}
	tests := []struct {
		name     string
		policy   *v1alpha1.FlowLatticePolicy
		replicas int32 // of the controller, which has 1 pod
		healthy  bool
		want     policyStatus
	}{
		{
			"confined", policy("p", conditions(metav1.ConditionTrue, metav1.ConditionTrue)), 1, true,
			policyStatus{objectStatus: objectStatus{Name: "claims/p", Ready: true}, Confined: true},
		},
		{
			"missing_replica", policy("p", conditions(metav1.ConditionTrue, metav1.ConditionTrue)), 2, false,
			policyStatus{objectStatus: objectStatus{Name: "claims/p", Ready: true}, Confined: true},
		},
		{
			"unconfined_pod", policy("p", conditions(metav1.ConditionTrue, metav1.ConditionFalse)), 1, true,
			policyStatus{objectStatus: objectStatus{Name: "claims/p", Ready: true, Message: "UnconfinedPods: 1 (a has a privilege)"}},
		},
		{
			"not_accepted", policy("p", conditions(metav1.ConditionFalse, metav1.ConditionTrue)), 1, false,
			policyStatus{objectStatus: objectStatus{Name: "claims/p", Message: "R1: accepted message"}, Confined: true},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			system := func(name string) metav1.ObjectMeta {
				return metav1.ObjectMeta{Namespace: "rhodamine-system", Name: name}
			}
			kube := fake.NewClientBuilder().WithScheme(scheme).WithObjects(
				&appsv1.DaemonSet{ObjectMeta: system("node"), Spec: appsv1.DaemonSetSpec{Template: template}, Status: appsv1.DaemonSetStatus{NumberReady: 1, DesiredNumberScheduled: 1}},
				&appsv1.Deployment{
					ObjectMeta: system("controller"), Spec: appsv1.DeploymentSpec{Replicas: &tt.replicas, Template: template},
					Status: appsv1.DeploymentStatus{Replicas: 1, ReadyReplicas: 1},
				},
				tt.policy, node("a", metav1.ConditionTrue, "StreamOpen"), node("b", metav1.ConditionFalse, v1alpha1.ReasonNodeDeleted),
			).Build()
			s, err := readInstallation(t.Context(), kube, "rhodamine-system")
			if err != nil {
				t.Fatal(err)
			}
			if diff := cmp.Diff([]policyStatus{tt.want}, s.Policies, cmp.AllowUnexported(policyStatus{})); diff != "" || s.Healthy != tt.healthy {
				t.Errorf("healthy = %t, want %t; policies (-want +got):\n%s", s.Healthy, tt.healthy, diff)
			}
			want := objectStatus{Name: "a", Ready: true, Message: "HooksSkipped: add bpf"}
			if len(s.Nodes) != 1 || s.Nodes[0].objectStatus != want {
				t.Errorf("the nodes are %+v, want only the node that exists: %+v", s.Nodes, want)
			}
			if got := s.Components[0].Image; got != "agent:1" {
				t.Errorf("the image of the DaemonSet is %q, want that of the agent", got)
			}
		})
	}
}

// nodeLocal is an agent with two events.
type nodeLocal struct {
	pb.UnimplementedNodeLocalServer
}

func (nodeLocal) Observe(_ *pb.ObserveRequest, stream pb.NodeLocal_ObserveServer) error {
	at := time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC)
	return errors.Join(
		stream.Send(&pb.Event{Kind: pb.Event_KIND_LABEL_CHANGE, Time: timestamppb.New(at.Add(time.Second)), Pod: "second"}),
		stream.Send(&pb.Event{Kind: pb.Event_KIND_VIOLATION, Time: timestamppb.New(at), Pod: "first"}),
	)
}

// The JSON form of an audit event needs the kind and the field blocked, although
// both are the zero value.
func TestFlowsJSON(t *testing.T) {
	socket := filepath.Join(t.TempDir(), "a.sock")
	listener, err := new(net.ListenConfig).Listen(t.Context(), "unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	server := grpc.NewServer()
	pb.RegisterNodeLocalServer(server, nodeLocal{})
	go server.Serve(listener) //nolint:errcheck // Stop ends it
	t.Cleanup(server.Stop)

	for _, follow := range []bool{false, true} {
		req := &pb.ObserveRequest{Follow: follow}
		lines := func(ctx context.Context, f func([]byte) error, _ ...string) error {
			var out bytes.Buffer
			if err := agent.Observe(ctx, socket, req, &out); err != nil {
				return err
			}
			scanner := bufio.NewScanner(&out)
			for scanner.Scan() {
				if err := f(append([]byte("\r"), scanner.Bytes()...)); err != nil {
					return err
				}
			}
			return scanner.Err()
		}
		var out bytes.Buffer
		if err := (&options{output: outputJSON}).showEvents(t.Context(), terminal.Writer{Writer: &out}, lines, req, nil); err != nil {
			t.Fatal(err)
		}
		type event struct {
			Pod, Kind string
			Blocked   *bool
		}
		var got []event
		for d := json.NewDecoder(&out); ; {
			var e event
			if err := d.Decode(&e); errors.Is(err, io.EOF) {
				break
			} else if err != nil {
				t.Fatal(err)
			}
			got = append(got, e)
		}
		want := []event{{"first", "KIND_VIOLATION", new(bool)}, {"second", "KIND_LABEL_CHANGE", new(bool)}}
		if follow { // The order of arrival.
			slices.Reverse(want)
		}
		if diff := cmp.Diff(want, got); diff != "" {
			t.Errorf("follow = %t: the events differ (-want +got):\n%s", follow, diff)
		}
	}
}

func TestReference(t *testing.T) {
	b, err := os.ReadFile("../../docs/reference/cli.md")
	if err != nil {
		t.Fatal(err)
	}
	sections := map[string]string{}
	for s := range strings.SplitSeq(string(b), "\n## ") {
		name, text, _ := strings.Cut(s, "\n")
		sections[name] = strings.ReplaceAll(text, "`", "")
	}
	flag := regexp.MustCompile(`(?m)^[ |]+(-\w, )?--[a-z-]+`)
	compare := func(section, usage string) {
		t.Helper()
		text, ok := sections[section]
		if !ok {
			t.Errorf("the reference has no section %q", section)
		}
		var flags [2][]string
		for i, s := range []string{usage, text} {
			for _, f := range flag.FindAllString(s, -1) {
				flags[i] = append(flags[i], strings.Trim(f, " |"))
			}
			slices.Sort(flags[i])
		}
		if diff := cmp.Diff(flags[0], flags[1]); diff != "" {
			t.Errorf("the flags in the section %q differ (-command +reference):\n%s", section, diff)
		}
	}
	var visit func(*cobra.Command)
	visit = func(c *cobra.Command) {
		if c.Runnable() {
			compare(c.CommandPath(), c.LocalNonPersistentFlags().FlagUsages())
		}
		for _, sub := range c.Commands() {
			visit(sub)
		}
	}
	root := New("test")
	compare("Flags of all commands", root.PersistentFlags().FlagUsages())
	visit(root)
}
