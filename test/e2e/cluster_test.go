//go:build e2e

package e2e

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/yaml"

	"github.com/isochore/rhodamine/api/v1alpha1"
	"github.com/isochore/rhodamine/pkg/cli"
)

// poll calls f each second until it returns nil. The error at the timeout is the last
// one of f.
func poll(ctx context.Context, timeout time.Duration, f func(context.Context) error) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	last := errors.New("no result")
	for {
		err := f(ctx)
		if err == nil {
			return nil
		}
		if ctx.Err() == nil {
			last = err
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("after %s: %w", timeout, last)
		case <-time.After(time.Second):
		}
	}
}

func eventually(t *testing.T, timeout time.Duration, what string, f func() error) {
	t.Helper()
	if err := poll(t.Context(), timeout, func(context.Context) error { return f() }); err != nil {
		t.Fatalf("%s: %v", what, err)
	}
}

// pod is a pod that runs.
type pod struct{ namespace, name, ip string }

func (p pod) key() client.ObjectKey { return client.ObjectKey{Namespace: p.namespace, Name: p.name} }

func onNode(name string) func(*corev1.Pod) {
	return func(p *corev1.Pod) {
		p.Spec.NodeSelector = map[string]string{corev1.LabelHostname: name}
		p.Spec.Tolerations = []corev1.Toleration{{Operator: corev1.TolerationOpExists}}
	}
}

func privileged(p *corev1.Pod) {
	p.Spec.Containers[0].SecurityContext = &corev1.SecurityContext{Privileged: new(true)}
}

func readOnlyHost(path string) func(*corev1.Pod) {
	return func(p *corev1.Pod) {
		p.Spec.Volumes = append(p.Spec.Volumes, corev1.Volume{
			Name: "host", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: path}},
		})
		c := &p.Spec.Containers[0]
		c.VolumeMounts = append(c.VolumeMounts, corev1.VolumeMount{Name: "host", MountPath: "/host", ReadOnly: true})
	}
}

// createPod makes a pod with the label app=<name> and waits until it is ready.
func createPod(ctx context.Context, namespace, name string, edits ...func(*corev1.Pod)) (pod, error) {
	p := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name, Labels: map[string]string{"app": name}},
		Spec: corev1.PodSpec{
			AutomountServiceAccountToken:  new(false),
			TerminationGracePeriodSeconds: new(int64(1)),
			// GKE adds a taint to each arm64 node.
			Tolerations: []corev1.Toleration{{Operator: corev1.TolerationOpExists}},
			Containers: []corev1.Container{{
				Name: "main", Image: image,
				ReadinessProbe: &corev1.Probe{
					ProbeHandler:  corev1.ProbeHandler{HTTPGet: &corev1.HTTPGetAction{Path: "/healthz", Port: intstr.FromInt32(8080)}},
					PeriodSeconds: 1,
				},
			}},
		},
	}
	for _, edit := range edits {
		edit(p)
	}
	if err := kube.Create(ctx, p); err != nil {
		return pod{}, err
	}
	err := poll(ctx, 3*time.Minute, func(ctx context.Context) error {
		if err := kube.Get(ctx, client.ObjectKeyFromObject(p), p); err != nil {
			return err
		}
		for _, c := range p.Status.Conditions {
			if c.Type == corev1.PodReady && c.Status == corev1.ConditionTrue {
				return nil
			}
		}
		b, _ := json.Marshal(p.Status.ContainerStatuses)
		return fmt.Errorf("the pod %s/%s is not ready: %s %s", namespace, name, p.Status.Phase, b)
	})
	return pod{namespace, name, p.Status.PodIP}, err
}

func createService(ctx context.Context, namespace, name string, ports ...corev1.ServicePort) error {
	for i := range ports {
		ports[i].Name = fmt.Sprintf("port-%d", i)
	}
	return kube.Create(ctx, &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name},
		Spec:       corev1.ServiceSpec{Selector: map[string]string{"app": name}, Ports: ports},
	})
}

// steps returns the command for steps of test/e2e/pod.
func steps(args ...string) []string { return append([]string{"/e2e"}, args...) }

func (p pod) exec(ctx context.Context, stdin io.Reader, stdout io.Writer, command []string) error {
	if err := cli.Exec(ctx, config, clientset, p.namespace, p.name, &corev1.PodExecOptions{Command: command}, stdin, stdout); err != nil {
		return fmt.Errorf("%s: %w", p.name, err)
	}
	return nil
}

// run returns the output of a command. A command that reads its input needs a line, because
// Kata Containers does not send the end of an input that does not exist.
func (p pod) run(ctx context.Context, stdin string, command []string) (string, error) {
	var in io.Reader
	if stdin != "" { // The container runtime can lose the end of an empty input.
		in = strings.NewReader(stdin)
	}
	var out bytes.Buffer
	err := p.exec(ctx, in, &out, command)
	return strings.TrimSpace(out.String()), err
}

// expect runs steps, and compares the output or the error with want.
func (p pod) expect(t *testing.T, want string, args ...string) {
	t.Helper()
	if got := p.result(t, args...); !strings.Contains(got, want) {
		t.Errorf("%s: %s = %s, want %q in it", p.name, strings.Join(args, " "), got, want)
	}
}

// denial returns an error if the guards did not stop the steps. An application gets EPERM from
// the kernel of the node. A sandbox gets no answer, or the proxy closes its connection.
func (p pod) denial(t *testing.T, args ...string) error {
	t.Helper()
	out, err := p.run(t.Context(), "text\n", steps(args...))
	wants := []string{denied}
	if sandbox != "" {
		// The guest has no route to an address of an IP version that the pod does not have.
		wants = []string{"imeout", "EOF", "connection reset", "network is unreachable"}
	}
	result := fmt.Sprint(out, err)
	if !slices.ContainsFunc(wants, func(want string) bool { return strings.Contains(result, want) }) {
		return fmt.Errorf("%s: %s = %s, want one of %q in it", p.name, strings.Join(args, " "), result, wants)
	}
	return nil
}

func (p pod) expectDenied(t *testing.T, args ...string) {
	t.Helper()
	if err := p.denial(t, args...); err != nil {
		t.Error(err)
	}
}

func (p pod) result(t *testing.T, args ...string) string {
	t.Helper()
	out, err := p.run(t.Context(), "", steps(args...))
	if err != nil {
		return err.Error()
	}
	return out
}

// session is a program in a pod that uses the standard input.
type session struct {
	in  *io.PipeWriter
	out *bufio.Reader
}

func (p pod) start(t *testing.T, command []string) *session {
	t.Helper()
	inReader, inWriter := io.Pipe()
	outReader, outWriter := io.Pipe()
	s := &session{in: inWriter, out: bufio.NewReader(outReader)}
	go func() {
		err := p.exec(t.Context(), inReader, outWriter, command)
		_ = outWriter.CloseWithError(cmp.Or(err, io.EOF))
	}()
	t.Cleanup(func() { _ = inWriter.Close() })
	return s
}

// send writes a line and returns the line that comes back.
func (s *session) send(t *testing.T, line string) string {
	t.Helper()
	if _, err := fmt.Fprintln(s.in, line); err != nil {
		t.Fatalf("sending %q: %v", line, err)
	}
	reply, err := s.out.ReadString('\n')
	if err != nil {
		t.Fatalf("waiting for the reply to %q: %v", line, err)
	}
	return strings.TrimSpace(reply)
}

// results ends a loop, and returns how many times it saw each result.
func (s *session) results(t *testing.T) map[string]int {
	t.Helper()
	_ = s.in.Close()
	results := map[string]int{}
	if err := json.NewDecoder(s.out).Decode(&results); err != nil {
		t.Fatalf("reading the results of the loop: %v", err)
	}
	return results
}

// namespace makes the namespace of a test.
func namespace(t *testing.T, name, level string) string {
	t.Helper()
	if err := createNamespace(t.Context(), name, "test", level); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx := context.WithoutCancel(t.Context())
		if t.Failed() {
			events, err := rhodaminectl(ctx, "flows", "-n", name)
			t.Logf("events of %s: %v\n%s", name, err, events)
		}
		remove(t, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: name}})
	})
	return name
}

func mustPod(t *testing.T, namespace, name string, edits ...func(*corev1.Pod)) pod {
	t.Helper()
	p, err := createPod(t.Context(), namespace, name, append(edits, func(p *corev1.Pod) {
		// A privileged pod does its work on the node.
		if sandbox != "" && p.Spec.Containers[0].SecurityContext == nil {
			p.Spec.RuntimeClassName = &sandbox
		}
	})...)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// serve makes a pod with the server of test/e2e/pod, and a Service for its ports.
func serve(t *testing.T, namespace, name string, edits ...func(*corev1.Pod)) pod {
	t.Helper()
	if err := createService(
		t.Context(), namespace, name,
		corev1.ServicePort{Port: 80, TargetPort: intstr.FromInt32(8080)},
		corev1.ServicePort{Port: 9000},
		corev1.ServicePort{Port: 9000, Protocol: corev1.ProtocolUDP},
	); err != nil {
		t.Fatal(err)
	}
	p := mustPod(t, namespace, name, edits...)
	waitService(t, name+"."+namespace+":9000")
	return p
}

// waitService waits until both nodes can use the Service. kube-proxy gets the address
// of a pod some time after the pod is ready.
func waitService(t *testing.T, address string) {
	t.Helper()
	for _, p := range outsiders {
		eventually(t, 30*time.Second, "waiting for "+address, func() error {
			_, err := p.run(t.Context(), "", steps("tcp", address))
			return err
		})
	}
}

// policy makes or changes a policy, and waits until the controller accepts it. A pod
// that starts after this has the policy from its first packet.
func policy(t *testing.T, namespace, name, spec string) {
	t.Helper()
	p := &v1alpha1.FlowLatticePolicy{ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name}}
	if _, err := controllerutil.CreateOrUpdate(t.Context(), kube, p, func() error {
		p.Spec = v1alpha1.FlowLatticePolicySpec{}
		return yaml.UnmarshalStrict([]byte(spec), &p.Spec)
	}); err != nil {
		t.Fatal(err)
	}
	waitAccepted(t, p, func() []metav1.Condition { return p.Status.Conditions })
}

func waitAccepted(t *testing.T, o client.Object, conditions func() []metav1.Condition) {
	t.Helper()
	eventually(t, 30*time.Second, "waiting for "+o.GetName(), func() error {
		if err := kube.Get(t.Context(), client.ObjectKeyFromObject(o), o); err != nil {
			return err
		}
		c := meta.FindStatusCondition(conditions(), v1alpha1.ConditionAccepted)
		if c == nil || c.Status != metav1.ConditionTrue || c.ObservedGeneration != o.GetGeneration() {
			return fmt.Errorf("the condition is %+v", c)
		}
		return nil
	})
}

// waitConfined waits until the policy selects a pod and its condition PodsConfined has
// the wanted status.
func waitConfined(t *testing.T, namespace, name string, want metav1.ConditionStatus) {
	t.Helper()
	eventually(t, 30*time.Second, "waiting for the condition PodsConfined of "+name, func() error {
		var p v1alpha1.FlowLatticePolicy
		if err := kube.Get(t.Context(), client.ObjectKey{Namespace: namespace, Name: name}, &p); err != nil {
			return err
		}
		c := meta.FindStatusCondition(p.Status.Conditions, v1alpha1.ConditionPodsConfined)
		if p.Status.SelectedPods == 0 || c == nil || c.Status != want {
			return fmt.Errorf("the policy selects %d pods, and the condition is %+v", p.Status.SelectedPods, c)
		}
		return nil
	})
}

// secret makes a Secret with the key token and a label.
func secret(t *testing.T, namespace, name string, annotations map[string]string) {
	t.Helper()
	if err := kube.Create(t.Context(), &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name, Annotations: annotations},
		StringData: map[string]string{"token": "a-secret"},
	}); err != nil {
		t.Fatal(err)
	}
}

// withSecret gives the pod the label of the Secret from its start.
func withSecret(name string) func(*corev1.Pod) {
	return func(p *corev1.Pod) {
		p.Spec.Containers[0].EnvFrom = []corev1.EnvFromSource{
			{SecretRef: &corev1.SecretEnvSource{LocalObjectReference: corev1.LocalObjectReference{Name: name}}},
		}
	}
}

// withVolume mounts a volume at /data.
func withVolume(source corev1.VolumeSource) func(*corev1.Pod) { return withVolumeAt("data", source) }

// withVolumeAt mounts a volume at the directory name of the root.
func withVolumeAt(name string, source corev1.VolumeSource) func(*corev1.Pod) {
	return func(p *corev1.Pod) {
		p.Spec.Volumes = append(p.Spec.Volumes, corev1.Volume{Name: name, VolumeSource: source})
		c := &p.Spec.Containers[0]
		c.VolumeMounts = append(c.VolumeMounts, corev1.VolumeMount{Name: name, MountPath: "/" + name})
	}
}

func rhodaminectl(ctx context.Context, args ...string) (string, error) {
	var out, stderr bytes.Buffer
	c := cli.New("e2e")
	c.SetArgs(args)
	c.SetOut(&out)
	c.SetErr(&stderr)
	err := c.ExecuteContext(ctx)
	return out.String(), err
}

type label struct {
	Secrecy      int      `json:"secrecy"`
	Integrity    int      `json:"integrity"`
	Compartments []string `json:"compartments"`
}

func (p pod) label(t *testing.T) label {
	t.Helper()
	out, err := rhodaminectl(t.Context(), "flows", "--labels", "-n", p.namespace, "--pod", p.name, "-o", "json")
	if err != nil {
		t.Fatal(err)
	}
	var pods []struct {
		Label label `json:"label"`
	}
	if err := json.Unmarshal([]byte(out), &pods); err != nil {
		t.Fatal(err)
	}
	if len(pods) != 1 {
		t.Fatalf("the agent has %d governed pods with the name %s, want 1", len(pods), p.name)
	}
	return pods[0].Label
}

func (p pod) expectLabel(t *testing.T, secrecy, integrity int, compartments ...string) {
	t.Helper()
	got := p.label(t)
	if got.Secrecy != secrecy || got.Integrity != integrity || strings.Join(got.Compartments, ",") != strings.Join(compartments, ",") {
		t.Errorf("the label of %s is %+v, want S=%d C=%v I=%d", p.name, got, secrecy, compartments, integrity)
	}
}

// waitEvents waits until the events of the pod have each text, and returns the events.
func (p pod) waitEvents(t *testing.T, wants ...string) string {
	t.Helper()
	var out string
	eventually(t, 10*time.Second, "waiting for the events of "+p.name, func() (err error) {
		out, err = rhodaminectl(t.Context(), "flows", "-n", p.namespace, "--pod", p.name)
		for _, want := range wants {
			if err == nil && !strings.Contains(out, want) {
				err = fmt.Errorf("the events do not have %q:\n%s", want, out)
			}
		}
		return err
	})
	return out
}

// remove deletes an object, and returns when it is gone.
func remove(t *testing.T, o client.Object) {
	t.Helper()
	if err := poll(context.WithoutCancel(t.Context()), 2*time.Minute, func(ctx context.Context) error {
		err := kube.Delete(ctx, o)
		if apierrors.IsNotFound(err) {
			return nil
		}
		return cmp.Or(err, fmt.Errorf("%s still exists", o.GetName()))
	}); err != nil {
		t.Error(err)
	}
}

func (p pod) remove(t *testing.T) {
	t.Helper()
	remove(t, &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: p.namespace, Name: p.name}})
}

// TestCommands does not run in parallel. The other tests make policies, and status fails until the controller accepts them.
func TestCommands(t *testing.T) {
	for _, args := range [][]string{{"check", "--image", strings.Replace(image, "/e2e:", "/agent:", 1), "-n", systemNamespace}, {"status"}} {
		out, err := rhodaminectl(t.Context(), args...)
		t.Logf("rhodaminectl %s:\n%s", args[0], out)
		if err != nil {
			t.Errorf("rhodaminectl %s: %v", args[0], err)
		}
	}
}
