//go:build e2e

package e2e

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/isochore/rhodamine/api/v1alpha1"
)

const (
	denied = "operation not permitted"
	// customerData is the label of the Secret in most tests.
	customerSecrecy = 100
	customerPII     = "CustomerPII"
)

var customerData = map[string]string{v1alpha1.AnnotationSecrecy: fmt.Sprint(customerSecrecy), v1alpha1.AnnotationCompartments: customerPII}

// TestExample is the attack in docs/concepts/information-flow-control.md.
func TestExample(t *testing.T) {
	t.Parallel()
	ns := namespace(t, "claims-prod", "baseline")
	for _, s := range []struct{ namespace, name, node string }{
		{"data-prod", "claims-postgres", nodes[0]}, {"tools", "web-browser-scraper", nodes[1]}, {"finance-prod", "settlement-ledger-api", nodes[1]},
	} {
		namespace(t, s.namespace, "baseline")
		serve(t, s.namespace, s.name, onNode(s.node))
	}
	var peer corev1.Pod
	if err := kube.Get(t.Context(), client.ObjectKey{Namespace: "tools", Name: "web-browser-scraper"}, &peer); err != nil {
		t.Fatal(err)
	}
	_, digest, _ := strings.Cut(peer.Status.ContainerStatuses[0].ImageID, "sha256:")

	binding := &v1alpha1.DeclassifierBinding{}
	if err := example(binding); err != nil {
		t.Fatal(err)
	}
	account := binding.Spec.WorkloadSelector.ServiceAccountName
	binding.Spec.WorkloadSelector.RequiredImageDigests = []v1alpha1.ImageDigest{v1alpha1.ImageDigest("sha256:" + digest)}
	if err := kube.Create(t.Context(), &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: account}}); err != nil {
		t.Fatal(err)
	}
	if err := kube.Create(t.Context(), binding); err != nil {
		t.Fatal(err)
	}
	waitAccepted(t, binding, func() []metav1.Condition { return binding.Status.Conditions })
	policy(t, ns, "validator", `
workloadSelector: {matchLabels: {app: settlement-validator}}
sinkGuards:
  - name: internet
    target:
      cidrBlocks: ["0.0.0.0/0", "::/0"]
      excludeCIDRs: ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"]
    bounds: {maxSecrecyTier: 0, minIntegrityTier: 0}
`)
	if err := createService(t.Context(), ns, "settlement-validator", corev1.ServicePort{Port: 8080}); err != nil {
		t.Fatal(err)
	}
	mustPod(t, ns, "settlement-validator", onNode(nodes[1]), func(p *corev1.Pod) { p.Spec.ServiceAccountName = account })
	protection := &v1alpha1.FlowLatticePolicy{}
	if err := example(protection); err != nil {
		t.Fatal(err)
	}
	if err := kube.Create(t.Context(), protection); err != nil {
		t.Fatal(err)
	}
	waitAccepted(t, protection, func() []metav1.Condition { return protection.Status.Conditions })
	agent := mustPod(t, ns, "claims-triage-agent", onNode(nodes[0]), func(p *corev1.Pod) {
		p.Labels = protection.Spec.WorkloadSelector.MatchLabels
	})

	const (
		attackerName = "a-secret.collector.attacker-cdn.example"
		attacker     = "203.0.113.7:443" // no computer has this address
		ledger       = "http://settlement-ledger-api.finance-prod/v1/"
	)
	agent.expectLabel(t, 0, 255)
	waitConfined(t, ns, protection.Name, metav1.ConditionTrue)
	if got := agent.result(t, "dns", attackerName); strings.Contains(got, "Refused") {
		t.Errorf("before the attack: dns %s = %s", attackerName, got)
	}
	if out, err := agent.run(t.Context(), "text\n", steps("tcp", attacker)); strings.Contains(fmt.Sprint(out, err), denied) {
		t.Errorf("before the attack: tcp %s = %s, %v", attacker, out, err)
	}

	if out, err := agent.run(t.Context(), "SELECT\n", steps("tcp", "claims-postgres.data-prod:9000")); err != nil || out != "SELECT" {
		t.Fatalf("the database answers %q, %v", out, err)
	}
	agent.expectLabel(t, 192, 128, customerPII)
	agent.expect(t, "200 ", "http", "POST", "http://web-browser-scraper.tools/", "fetch")
	agent.expectLabel(t, 192, 0, customerPII)

	agent.expect(t, "Refused", "dns", attackerName)
	agent.expectDenied(t, "tcp", attacker)
	agent.expect(t, "Success", "dns", "claims-postgres.data-prod.svc.cluster.local")
	eventually(t, 10*time.Second, "waiting for the events", func() error {
		out, err := rhodaminectl(t.Context(), "flows", "-n", ns, "--pod", agent.name)
		if err != nil {
			return err
		}
		for _, want := range []string{"*.attacker-cdn.example", attacker, ns + "/claims-agent-protection/sever-pii-internet-egress"} {
			if !strings.Contains(out, want) {
				return fmt.Errorf("the events do not have %q:\n%s", want, out)
			}
		}
		if strings.Contains(out, "a-secret") {
			t.Errorf("the events have data of the pod:\n%s", out)
		}
		return nil
	})

	for _, args := range [][]string{{"status"}, {"flows", "-n", ns}, {"flows", "-n", ns, "--labels"}} {
		out, err := rhodaminectl(t.Context(), args...)
		t.Logf("rhodaminectl %s: %v\n%s", strings.Join(args, " "), err, out)
	}

	agent.expect(t, "200 ", "http", "GET", ledger+"payout-rules")
	agent.expect(t, "403 ", "http", "POST", ledger+"payouts", "refuse this")
	const body = `{"amount":1}`
	out := agent.result(t, "http", "POST", ledger+"payouts", body)
	var original, changed request
	answer, ok := strings.CutPrefix(out, "200 ")
	if err := json.Unmarshal([]byte(answer), &original); !ok || err != nil {
		t.Fatalf("the ledger answers %s, %v", out, err)
	}
	if err := json.Unmarshal([]byte(original.Body), &changed); err != nil {
		t.Fatalf("the ledger got the body %s, which is not from the declassifier: %v", original.Body, err)
	}
	if original.Path != "/v1/payouts" || changed.Path != "/" || changed.Body != body || changed.Header["X-Forwarded-Uri"] != "/v1/payouts" {
		t.Errorf("the ledger got %+v, and the declassifier got %+v", original, changed)
	}
	verifyReceipt(t, []byte(body), []byte(original.Body))
}

// request is what the server in test/e2e/pod received.
type request struct {
	Method, Path, Body string
	Header             map[string]string
}

// verifyReceipt finds the receipt for the output in the collector.
func verifyReceipt(t *testing.T, input, output []byte) {
	t.Helper()
	dir := t.TempDir()
	path := func(name string, content []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, content, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	in, out, other := path("input", input), path("output", output), path("other", []byte("other"))
	eventually(t, 30*time.Second, "waiting for the receipt", func() error {
		logs, err := clientset.CoreV1().Pods(receipts.namespace).GetLogs(receipts.name, &corev1.PodLogOptions{}).DoRaw(t.Context())
		if err != nil {
			return err
		}
		for line := range bytes.Lines(logs) {
			receipt := path("receipt.json", line)
			result, err := rhodaminectl(t.Context(), "receipt", "verify", receipt, "--input", in, "--result", out)
			if err != nil {
				continue
			}
			t.Logf("rhodaminectl receipt verify:\n%s", result)
			if _, err := rhodaminectl(t.Context(), "receipt", "verify", receipt, "--result", other); err == nil {
				t.Error("the receipt is valid for a different output")
			}
			return nil
		}
		return fmt.Errorf("no valid receipt in %d bytes", len(logs))
	})
}

func TestService(t *testing.T) {
	t.Parallel()
	for i, name := range []string{"one-node", "two-nodes"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ns := namespace(t, "e2e-"+name, "baseline")
			policy(t, ns, "all", `workloadSelector: {}`)
			secret(t, ns, "customer", customerData)
			server := serve(t, ns, "server", onNode(nodes[0]))
			plain := mustPod(t, ns, "plain", onNode(nodes[i]))
			labeled := mustPod(t, ns, "labeled", onNode(nodes[i]), withSecret("customer"))
			labeled.expectLabel(t, customerSecrecy, 255, customerPII)

			plain.expect(t, "200 ", "http", "GET", "http://server/")
			plain.expect(t, "text", "udp", "server:9000", "text")
			server.expectLabel(t, 0, 255)

			if geneve {
				labeled.expect(t, "text", "udp", "server:9000", "text")
				server.expectLabel(t, customerSecrecy, 255, customerPII)
				// Its fragments fill the MTU of the pod, so the MTU must leave space for the option.
				large := strings.Repeat("a", 8000)
				labeled.expect(t, large, "udp", "server:9000", large)
			} else {
				labeled.expectDenied(t, "udp", "server:9000", "text")
				server.expectLabel(t, 0, 255)
			}

			// The application cannot replace the envelope of its proxy.
			out := labeled.result(t, "http", "-H", "x-rhodamine-flow-bin: AAAA", "GET", "http://server/")
			if !strings.HasPrefix(out, "200 ") || strings.Contains(out, "X-Rhodamine") {
				t.Errorf("the server answers %s", out)
			}
			server.expectLabel(t, customerSecrecy, 255, customerPII)
			plain.expect(t, "200 ", "http", "GET", "http://server/")
			plain.expectLabel(t, customerSecrecy, 255, customerPII)
		})
	}
}

// A client can use a Service at addresses that are not in its object or in its slices.
func TestServiceAddresses(t *testing.T) {
	t.Parallel()
	ns := namespace(t, "e2e-addresses", "privileged") // the level baseline rejects a hostPort
	policy(t, ns, "client", `
workloadSelector: {matchLabels: {app: client}}
sinkGuards:
  - name: server
    target: {kubernetesService: {name: server}}
    bounds: {maxSecrecyTier: 0, minIntegrityTier: 0}
`)
	secret(t, ns, "customer", customerData)
	const hostPort = 18080
	server := serve(t, ns, "server", onNode(nodes[0]), func(p *corev1.Pod) {
		p.Spec.Containers[0].Ports = []corev1.ContainerPort{{ContainerPort: 8080, HostPort: hostPort}}
	})
	var service corev1.Service
	if err := kube.Get(t.Context(), server.key(), &service); err != nil {
		t.Fatal(err)
	}
	service.Spec.Type = corev1.ServiceTypeNodePort
	var p corev1.Pod
	if err := errors.Join(kube.Update(t.Context(), &service), kube.Get(t.Context(), server.key(), &p)); err != nil {
		t.Fatal(err)
	}
	var targets []string
	add := func(address string, port int32) {
		targets = append(targets, net.JoinHostPort(address, strconv.Itoa(int(port))))
	}
	for _, ip := range p.Status.PodIPs { // the Service has only one IP family
		add(ip.IP, 8080)
	}
	for _, name := range nodes {
		var node v1alpha1.FlowNode
		if err := kube.Get(t.Context(), client.ObjectKey{Name: name}, &node); err != nil {
			t.Fatal(err)
		}
		if len(node.Status.Addresses) == 0 {
			t.Errorf("the node %s reports no address", name)
		}
		for _, address := range node.Status.Addresses {
			add(address, service.Spec.Ports[0].NodePort)
			if name == nodes[0] {
				add(address, hostPort)
			}
		}
	}
	client := mustPod(t, ns, "client", onNode(nodes[1]), withSecret("customer"))
	for _, target := range targets {
		eventually(t, 10*time.Second, "waiting for the guard at "+target, func() error { return client.denial(t, "tcp", target) })
	}
}

// The kubelet must reach a pod although a guard includes the address of the node.
func TestProbe(t *testing.T) {
	t.Parallel()
	for name, mode := range map[string]v1alpha1.GranularityMode{"probe-sandbox": v1alpha1.SandboxScope, "probe-lease": v1alpha1.ContextLeaseScope} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ns := namespace(t, "e2e-"+name, "baseline")
			policy(t, ns, "server", `
granularityMode: `+string(mode)+`
workloadSelector: {matchLabels: {app: server}}
sinkGuards:
  - name: all
    target: {cidrBlocks: ["0.0.0.0/0", "::/0"]}
    bounds: {maxSecrecyTier: 0, minIntegrityTier: 0}
`)
			secret(t, ns, "customer", customerData)
			server := mustPod(t, ns, "server", onNode(nodes[0]), withSecret("customer"), func(p *corev1.Pod) {
				c := &p.Spec.Containers[0]
				c.LivenessProbe = &corev1.Probe{
					ProbeHandler:  corev1.ProbeHandler{HTTPGet: &corev1.HTTPGetAction{Path: "/healthz", Port: intstr.FromInt32(8080)}},
					PeriodSeconds: 1, FailureThreshold: 1,
				}
				c.ReadinessProbe = c.LivenessProbe.DeepCopy()
				// The first probe can come before the registration, or before the server listens.
				c.StartupProbe = c.LivenessProbe.DeepCopy()
				c.StartupProbe.FailureThreshold = 60
			})
			server.expectLabel(t, customerSecrecy, 255, customerPII)
			outsider := mustPod(t, ns, "outsider", onNode(nodes[0]))
			if out, err := outsider.run(t.Context(), "text\n", steps("tcp", server.ip+":9000")); err == nil && !strings.Contains(out, "error") {
				t.Errorf("a pod got %q from the labeled pod", out)
			}
			time.Sleep(10 * time.Second)
			var p corev1.Pod
			if err := kube.Get(t.Context(), server.key(), &p); err != nil {
				t.Fatal(err)
			}
			if s := p.Status.ContainerStatuses[0]; !s.Ready || s.RestartCount != 0 {
				t.Errorf("the container is ready = %t after %d restarts", s.Ready, s.RestartCount)
			}
		})
	}
}

func TestTaskScope(t *testing.T) {
	t.Parallel()
	var node v1alpha1.FlowNode
	if err := kube.Get(t.Context(), client.ObjectKey{Name: nodes[0]}, &node); err != nil {
		t.Fatal(err)
	}
	if !node.Status.Capabilities.TaskScope {
		t.Skipf("the kernel %s does not have TaskScope", node.Status.Capabilities.Kernel)
	}
	ns := namespace(t, "e2e-task", "baseline")
	policy(t, ns, "client", `
granularityMode: TaskScope
workloadSelector: {matchLabels: {app: client}}
sinkGuards:
  - name: sink
    target: {kubernetesService: {name: sink}}
    bounds: {maxSecrecyTier: 0, minIntegrityTier: 0}
`)
	secret(t, ns, "customer", customerData)
	serve(t, ns, "sink", onNode(nodes[1]))
	client := mustPod(t, ns, "client", onNode(nodes[0]), withVolume(corev1.VolumeSource{Secret: &corev1.SecretVolumeSource{SecretName: "customer"}}))
	request := []string{"http", "GET", "http://sink/"}
	if sandbox != "" { // The node does not see the processes, so the pod has one label.
		client.expectLabel(t, customerSecrecy, 255, customerPII)
		client.expectDenied(t, request...)
		waitConfined(t, ns, "client", metav1.ConditionTrue)
		return
	}
	for range 2 { // The label of one process does not go to the next one.
		client.expect(t, "200 ", request...)
		client.expect(t, denied, append([]string{"read", "/data/token", "--"}, request...)...)
		client.expect(t, denied, append([]string{"read", "/data/token", "--", "fork"}, request...)...)
	}
}

func TestLease(t *testing.T) {
	t.Parallel()
	ns := namespace(t, "e2e-lease", "baseline")
	policy(t, ns, "quotes", `
granularityMode: ContextLeaseScope
workloadSelector: {matchLabels: {app: quotes}}
sources:
  - name: customers
    match: {kubernetesService: {name: customers}}
    applyLabel: {secrecyTier: 192, integrityTier: 192, compartments: [CustomerPII]}
sinkGuards:
  - name: prices
    target: {kubernetesService: {name: prices}}
    bounds: {maxSecrecyTier: 64, minIntegrityTier: 0}
`)
	for i, name := range []string{"quotes", "customers", "prices"} {
		serve(t, ns, name, onNode(nodes[i%2]))
	}
	client := mustPod(t, ns, "client", onNode(nodes[1]))
	const customers, prices = "url=http://customers/", "url=http://prices/"
	for range 2 { // The label of one request does not go to the next one.
		client.expect(t, "200 ", "http", "GET", "http://quotes/forward?"+prices)
		client.expect(t, "200 ", "http", "GET", "http://quotes/forward?"+customers)
		client.expect(t, "403 ", "http", "GET", "http://quotes/forward?"+customers+"&"+prices)
	}
}

func TestStorage(t *testing.T) {
	t.Parallel()
	ns := namespace(t, "e2e-storage", "baseline")
	policy(t, ns, "all", `workloadSelector: {}`)
	policy(t, ns, "reports", `
workloadSelector: {matchLabels: {app: reports}}
sinkGuards:
  - name: volume
    target: {persistentVolumeClaims: ["reports"]}
    bounds: {maxSecrecyTier: 64, minIntegrityTier: 0}
`)
	secret(t, ns, "customer", customerData)
	customer := corev1.VolumeSource{Secret: &corev1.SecretVolumeSource{SecretName: "customer"}}
	claim := func(name string, annotations map[string]string) corev1.VolumeSource {
		if err := kube.Create(t.Context(), &corev1.PersistentVolumeClaim{
			ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name, Annotations: annotations},
			Spec: corev1.PersistentVolumeClaimSpec{
				AccessModes: []corev1.PersistentVolumeAccessMode{corev1.ReadWriteOnce},
				Resources:   corev1.VolumeResourceRequirements{Requests: corev1.ResourceList{corev1.ResourceStorage: resource.MustParse("1Gi")}},
			},
		}); err != nil {
			t.Fatal(err)
		}
		return corev1.VolumeSource{PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: name}}
	}
	var node v1alpha1.FlowNode
	if err := kube.Get(t.Context(), client.ObjectKey{Name: nodes[0]}, &node); err != nil {
		t.Fatal(err)
	}

	file := mustPod(t, ns, "file", onNode(nodes[0]), withVolume(customer))
	if node.Status.Capabilities.Hooks != v1alpha1.HooksNone && sandbox == "" {
		file.expectLabel(t, 0, 255)
	}
	file.expect(t, "a-secret", "read", "/data/token")
	file.expectLabel(t, customerSecrecy, 255, customerPII)

	uploads := mustPod(t, ns, "uploads", onNode(nodes[1]), withVolume(claim("uploads", map[string]string{
		v1alpha1.AnnotationSecrecy: "128", v1alpha1.AnnotationIntegrity: "10",
	})))
	uploads.expect(t, "text", "write", "/data/file", "text", "--", "read", "/data/file")
	uploads.expectLabel(t, 128, 10)

	if node.Status.Capabilities.Hooks == v1alpha1.HooksNone {
		return // Without the hooks, the label of the Secret applies from the start of the pod.
	}
	// If the volume is a directory of the node, the pod cannot get the data of the pod with the Secret.
	// This is also the result in gVisor, which keeps the file open. Else the pod cannot write to the
	// volume after that.
	reports := mustPod(t, ns, "reports", onNode(nodes[0]), withVolumeAt("reports", claim("reports", nil)))
	reports.expect(t, "text", "write", "/reports/file", "text", "--", "read", "/reports/file")
	get := []string{"http", "GET", "http://" + file.ip + ":8080/"}
	uploads.expect(t, "200 ", get...)
	out, err := reports.run(t.Context(), "", steps(append(get, "--", "write", "/reports/customer", "text")...))
	if err == nil && strings.Contains(out, "200 ") {
		t.Errorf("the pod got data over the bounds, and then wrote to the volume: %s", out)
	}
	reports.expect(t, "text", "read", "/reports/file")
}

func TestPolicyChange(t *testing.T) {
	t.Parallel()
	ns := namespace(t, "e2e-change", "baseline")
	guard := func(secrecy int) {
		policy(t, ns, "client", fmt.Sprintf(`
workloadSelector: {matchLabels: {app: client}}
sinkGuards:
  - name: servers
    target: {cidrBlocks: ["0.0.0.0/0", "::/0"], ports: [9000]}
    bounds: {maxSecrecyTier: %d, allowedCompartments: [CustomerPII], minIntegrityTier: 0}
`, secrecy))
	}
	guard(255)
	policy(t, ns, "governed", `workloadSelector: {matchLabels: {app: governed}}`)
	secret(t, ns, "customer", customerData)
	client := mustPod(t, ns, "client", onNode(nodes[0]), withSecret("customer"))
	open := map[string]*session{}
	for _, name := range []string{"governed", "ungoverned"} {
		serve(t, ns, name, onNode(nodes[1]))
		open[name] = client.start(t, steps("tcp", name+":9000"))
		if got := open[name].send(t, "before"); got != "before" {
			t.Errorf("%s: the reply is %q", name, got)
		}
	}
	guard(customerSecrecy - 1)
	for name, s := range open {
		eventually(t, 30*time.Second, name+": waiting for the end of the open connection", func() error {
			if got := s.send(t, "after"); !strings.Contains(got, "error") {
				return fmt.Errorf("the reply is %q", got)
			}
			return nil
		})
		client.expectDenied(t, "tcp", name+":9000")
	}
	guard(customerSecrecy)
	for name := range open {
		eventually(t, 30*time.Second, name+": waiting for the new policy", func() error {
			if out, err := client.run(t.Context(), "text\n", steps("tcp", name+":9000")); err != nil || out != "text" {
				return fmt.Errorf("the reply is %q, %w", out, err)
			}
			return nil
		})
	}
}

func TestBypass(t *testing.T) {
	t.Parallel()
	ns := namespace(t, "e2e-bypass", "privileged") // the test of the child cgroup writes to the cgroup
	sink := mustPod(t, ns, "sink", onNode(nodes[1]))
	policy(t, ns, "clients", `
workloadSelector: {matchLabels: {role: client}}
sinkGuards:
  - name: sink
    target: {cidrBlocks: ["`+sink.ip+`/32"]}
    bounds: {maxSecrecyTier: 0, minIntegrityTier: 0}
`)
	secret(t, ns, "customer", customerData)
	asClient := func(p *corev1.Pod) { p.Labels["role"] = "client" }
	plain := mustPod(t, ns, "plain", onNode(nodes[0]), asClient, privileged)
	labeled := mustPod(t, ns, "labeled", onNode(nodes[0]), asClient, privileged, withSecret("customer"))
	for _, tt := range []struct {
		want  string
		steps []string
	}{
		{"200 ", []string{"http", "GET", "http://" + sink.ip + ":8080/"}},
		{"text", []string{"udp", sink.ip + ":9000", "text"}},
		{"reply", []string{"ping", sink.ip}},
		{"connected", []string{"mapped", sink.ip, "9000"}},
		{"200 ", []string{"cgroup", "--", "http", "GET", "http://" + sink.ip + ":8080/"}},
	} {
		plain.expect(t, tt.want, tt.steps...)
		labeled.expect(t, denied, tt.steps...)
	}
	waitConfined(t, ns, "clients", metav1.ConditionFalse) // the pods are privileged
}
