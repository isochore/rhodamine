//go:build e2e

package e2e

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// killer returns a pod that can kill the processes of the node.
func killer(t *testing.T, node string) pod {
	t.Helper()
	p := mustPod(t, systemNamespace, "killer", onNode(node), privileged, func(p *corev1.Pod) { p.Spec.HostPID = true })
	t.Cleanup(func() { p.remove(t) })
	return p
}

// restarts returns the number of restarts of a container of Rhodamine on the node, if
// all containers of its pod are ready.
func restarts(t *testing.T, node, container string) (int32, error) {
	var pods corev1.PodList
	if err := kube.List(
		t.Context(), &pods, client.InNamespace(systemNamespace), client.MatchingLabels{"app.kubernetes.io/component": "node"},
		client.MatchingFields{"spec.nodeName": node},
	); err != nil {
		return 0, err
	}
	if len(pods.Items) != 1 {
		return 0, fmt.Errorf("the node has %d pods of Rhodamine", len(pods.Items))
	}
	count := int32(-1)
	for _, s := range slices.Concat(pods.Items[0].Status.InitContainerStatuses, pods.Items[0].Status.ContainerStatuses) {
		if !s.Ready {
			return 0, fmt.Errorf("the container %s is not ready", s.Name)
		}
		if s.Name == container {
			count = s.RestartCount
		}
	}
	return count, nil
}

func waitForRestart(t *testing.T, node, container string, before int32) {
	t.Helper()
	eventually(t, 6*time.Minute, "waiting for the container "+container, func() error {
		after, err := restarts(t, node, container)
		if err == nil && after <= before {
			err = fmt.Errorf("the container has %d restarts", after)
		}
		return err
	})
}

// The kernel must enforce the guards, and permit all other traffic, while no agent runs.
func TestAgentKilled(t *testing.T) {
	ns := namespace(t, "e2e-agent", "baseline")
	policy(t, ns, "client", `
workloadSelector: {matchLabels: {app: client}}
sinkGuards:
  - name: closed
    target: {kubernetesService: {name: closed}}
    bounds: {maxSecrecyTier: 0, minIntegrityTier: 0}
`)
	policy(t, ns, "governed", `workloadSelector: {matchLabels: {app: governed}}`)
	secret(t, ns, "customer", customerData)
	for _, name := range []string{"closed", "open", "governed"} {
		serve(t, ns, name, onNode(nodes[1]))
	}
	sender := mustPod(t, ns, "client", onNode(nodes[0]), withSecret("customer"))
	before, err := restarts(t, nodes[0], "agent")
	if err != nil {
		t.Fatal(err)
	}
	loops := map[string]*session{}
	for _, name := range []string{"closed", "open", "governed"} {
		loops[name] = sender.start(t, steps("loop", "http", "GET", "http://"+name+"/"))
	}
	time.Sleep(time.Second)
	killer(t, nodes[0]).expect(t, "killed", "kill", "/agent", "1")
	waitForRestart(t, nodes[0], "agent", before)
	time.Sleep(time.Second)
	for name, loop := range loops {
		want := "200 "
		if name == "closed" {
			want = denied
			if sandbox != "" {
				want = "imeout" // see denial
			}
		}
		results := loop.results(t)
		t.Logf("%s: %v", name, results)
		for result := range results {
			if !strings.Contains(result, want) {
				t.Errorf("%s: a request had the result %q, want only %q", name, result, want)
			}
		}
	}
	sender.expectLabel(t, customerSecrecy, 255, customerPII)
}

func TestWireKilled(t *testing.T) {
	ns := namespace(t, "e2e-wire", "baseline")
	policy(t, ns, "client", `
workloadSelector: {matchLabels: {app: client}}
sinkGuards:
  - name: closed
    target: {kubernetesService: {name: closed}, httpMethods: [POST]}
    bounds: {maxSecrecyTier: 0, minIntegrityTier: 0}
    failureMode: FailClosed
  - name: open
    target: {kubernetesService: {name: open}, httpMethods: [POST]}
    bounds: {maxSecrecyTier: 0, minIntegrityTier: 0}
    failureMode: FailOpenWithAlert
`)
	// The requests have no names, because DNS queries need the proxy.
	urls := map[string]string{}
	for _, name := range []string{"closed", "open"} {
		serve(t, ns, name, onNode(nodes[1]))
		var s corev1.Service
		if err := kube.Get(t.Context(), client.ObjectKey{Namespace: ns, Name: name}, &s); err != nil {
			t.Fatal(err)
		}
		urls[name] = "http://" + s.Spec.ClusterIP + "/"
	}
	sender := mustPod(t, ns, "client", onNode(nodes[0]))
	for _, url := range urls {
		sender.expect(t, "200 ", "http", "POST", url)
	}
	before, err := restarts(t, nodes[0], "wire")
	if err != nil {
		t.Fatal(err)
	}
	k := killer(t, nodes[0])
	k.start(t, steps("kill", "/wire", "0"))
	eventually(t, time.Minute, "waiting for the flow that fails open", func() error {
		out, err := sender.run(t.Context(), "", steps("http", "POST", urls["open"]))
		if err != nil {
			return err
		}
		if !strings.HasPrefix(out, "200 ") {
			return fmt.Errorf("the reply is %s", out)
		}
		events, err := rhodaminectl(t.Context(), "flows", "-n", ns, "--pod", sender.name)
		if err == nil && !strings.Contains(events, "FAIL_OPEN") {
			err = fmt.Errorf("there is no event FAIL_OPEN:\n%s", events)
		}
		return err
	})
	if out, err := sender.run(t.Context(), "", steps("http", "POST", urls["closed"])); err == nil {
		t.Errorf("a flow that must fail closed has the reply %s", out)
	}
	k.remove(t)
	waitForRestart(t, nodes[0], "wire", before)
	for _, url := range urls {
		sender.expect(t, "200 ", "http", "POST", url)
	}
}
