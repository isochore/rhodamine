//go:build e2e

package e2e

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/util/yaml"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/isochore/rhodamine/api/v1alpha1"
)

// TestAgentSandbox is the example in docs/guides/agent-sandbox.md.
func TestAgentSandbox(t *testing.T) {
	if sandbox == "" {
		t.Skip("RUNTIME_CLASS is empty, and the guide needs a sandbox")
	}
	t.Parallel()
	const (
		guide    = "agent-sandbox.md"
		attacker = "203.0.113.7:443" // no computer has this address
	)
	installAgentSandbox(t, guide)
	namespace(t, "data", "baseline")
	serve(t, "data", "customers", onNode(nodes[1]))
	ns := namespace(t, "agents", "baseline")
	applyGuide(t, guide, "agents")
	applyGuide(
		t, guide, "agent", "runtimeClassName: gvisor", "runtimeClassName: "+sandbox,
		"image: busybox:1.37\n          command: [sleep, infinity]", "image: "+image,
	)
	var prepared corev1.PodList
	eventually(t, 3*time.Minute, "waiting for a prepared pod with a border", func() error {
		if err := kube.List(t.Context(), &prepared, client.InNamespace(ns)); err != nil {
			return err
		}
		if len(prepared.Items) != 1 {
			return fmt.Errorf("the pool has %d pods, want 1", len(prepared.Items))
		}
		// A claim gets a new pod if the prepared pod has no address for 2 seconds.
		if prepared.Items[0].Status.PodIP == "" {
			return fmt.Errorf("the pod %s has no address", prepared.Items[0].Name)
		}
		var node v1alpha1.FlowNode
		if err := kube.Get(t.Context(), client.ObjectKey{Name: prepared.Items[0].Spec.NodeName}, &node); err != nil {
			return err
		}
		if uid := string(prepared.Items[0].UID); !slices.Contains(node.Status.Sandboxes, uid) {
			return fmt.Errorf("the node has borders for %v, and not for %s", node.Status.Sandboxes, uid)
		}
		return nil
	})

	first := claimSandbox(t, guide, ns, "task-1")
	if first.name != prepared.Items[0].Name {
		t.Errorf("the claim got the pod %s, want the prepared pod %s", first.name, prepared.Items[0].Name)
	}
	first.expectLabel(t, 0, 255)
	if got := first.result(t, "dns", "attacker.example"); strings.Contains(got, "Refused") {
		t.Errorf("before the data: dns = %s", got)
	}
	first.expect(t, "200 ", "http", "GET", "http://customers.data/")
	first.expectLabel(t, 192, 255)
	waitConfined(t, ns, "agents", metav1.ConditionTrue)
	first.expect(t, "Refused", "dns", "attacker.example")
	first.expectDenied(t, "tcp", attacker)
	first.waitEvents(t, attacker, ns+"/agents/internet")

	second := claimSandbox(t, guide, ns, "task-2")
	second.expectLabel(t, 0, 255)
	first.expectLabel(t, 192, 255)
}

// installAgentSandbox makes the objects of the release in the guide that do not exist.
func installAgentSandbox(t *testing.T, guide string) {
	t.Helper()
	text, err := os.ReadFile("../../docs/guides/" + guide)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.Get(regexp.MustCompile(`https://\S+/sandbox-with-extensions\.yaml`).FindString(string(text)))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("%s: %s", resp.Request.URL, resp.Status)
	}
	for d := yaml.NewYAMLOrJSONDecoder(resp.Body, 4096); ; {
		o := &unstructured.Unstructured{}
		if err := d.Decode(&o.Object); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			t.Fatal(err)
		}
		if err := kube.Create(t.Context(), o); err == nil {
			t.Cleanup(func() { remove(t, o) })
		} else if !apierrors.IsAlreadyExists(err) {
			t.Fatal(err)
		}
	}
	eventually(t, 3*time.Minute, "waiting for Agent Sandbox", func() error {
		var d appsv1.Deployment
		if err := kube.Get(t.Context(), client.ObjectKey{Namespace: "agent-sandbox-system", Name: "agent-sandbox-controller"}, &d); err != nil {
			return err
		}
		if d.Status.AvailableReplicas == 0 {
			return fmt.Errorf("the controller has the conditions %+v", d.Status.Conditions)
		}
		return nil
	})
}

// claimSandbox makes the claim of the guide with a different name, and returns its pod.
func claimSandbox(t *testing.T, guide, namespace, name string) pod {
	t.Helper()
	applyGuide(t, guide, name, "task-1", name)
	var claim struct {
		Status struct {
			Conditions []metav1.Condition
			Sandbox    struct{ Name string }
		}
	}
	eventually(t, 3*time.Minute, "waiting for the claim "+name, func() error {
		b, err := clientset.Discovery().RESTClient().Get().
			AbsPath("/apis/extensions.agents.x-k8s.io/v1beta1/namespaces", namespace, "sandboxclaims", name).DoRaw(t.Context())
		if err != nil {
			return err
		}
		if err := json.Unmarshal(b, &claim); err != nil {
			return err
		}
		if !meta.IsStatusConditionTrue(claim.Status.Conditions, "Ready") {
			return fmt.Errorf("the claim has the conditions %+v", claim.Status.Conditions)
		}
		return nil
	})
	return pod{namespace: namespace, name: claim.Status.Sandbox.Name}
}
