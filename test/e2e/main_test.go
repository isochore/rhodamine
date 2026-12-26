//go:build e2e

// Package e2e tests Rhodamine in a Kubernetes cluster. It installs the chart, runs
// the tests, and removes the release.
//
// KUBECONFIG selects the cluster and is necessary. REGISTRY and VERSION select the
// images, and HELM_ARGS has more arguments for Helm. RUNTIME_CLASS starts the pods of the
// tests in a sandbox. The package needs helm in PATH, and two nodes that can run pods.
package e2e

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"maps"
	"math/big"
	"net"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	nodev1 "k8s.io/api/node/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/apiutil"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/yaml"

	"github.com/isochore/rhodamine/api/v1alpha1"
)

const (
	systemNamespace    = "rhodamine-system"
	collectorNamespace = "e2e-collector"
	// owned is the label of each namespace that the tests make and delete. Its value is
	// system for the namespace of the release, and test for all others.
	owned = "rhodamine.isochore.github.io/e2e"
	// apiCertificate is a Secret with the certificate for apiNames, and a ConfigMap that lets
	// the wire proxy trust it.
	apiCertificate = "e2e-apis"
)

var apiNames = []string{"api.anthropic.com", "api.openai.com"}

var (
	kube      client.Client
	clientset kubernetes.Interface
	config    *rest.Config
	image     string    // of the pods in the tests
	nodes     [2]string // for the pods in the tests, with different architectures if possible
	geneve    bool      // all nodes have the label option
	sandbox   string    // the runtime class of the pods in the tests, or empty
	receipts  pod       // the OpenTelemetry collector
	outsiders [2]pod    // one pod without a policy on each of the nodes
)

func TestMain(m *testing.M) {
	ctx := context.Background()
	if err := install(ctx); err != nil {
		fmt.Fprintln(os.Stderr, "installing Rhodamine:", err)
		os.Exit(1)
	}
	code := m.Run()
	if err := uninstall(ctx); err != nil {
		fmt.Fprintln(os.Stderr, "removing Rhodamine:", err)
		os.Exit(1)
	}
	os.Exit(code)
}

func install(ctx context.Context) error {
	if os.Getenv("KUBECONFIG") == "" {
		return errors.New("KUBECONFIG is not set")
	}
	registry, version := cmp.Or(os.Getenv("REGISTRY"), "ghcr.io/isochore/rhodamine"), cmp.Or(os.Getenv("VERSION"), "devel")
	image = registry + "/e2e:" + version
	sandbox = os.Getenv("RUNTIME_CLASS")
	log.SetLogger(logr.Discard())

	scheme := runtime.NewScheme()
	err := errors.Join(clientgoscheme.AddToScheme(scheme), v1alpha1.AddToScheme(scheme))
	if err != nil {
		return err
	}
	if config, err = clientcmd.BuildConfigFromFlags("", os.Getenv("KUBECONFIG")); err != nil {
		return err
	}
	config.QPS, config.Burst = 50, 100
	if kube, err = client.New(config, client.Options{Scheme: scheme}); err != nil {
		return err
	}
	if clientset, err = kubernetes.NewForConfig(config); err != nil {
		return err
	}
	if err := selectNodes(ctx); err != nil {
		return err
	}
	if err := deleteNamespaces(ctx, "test"); err != nil {
		return err
	}
	// An earlier run that did not complete leaves its release.
	if err := createNamespace(ctx, systemNamespace, "system", "privileged"); apierrors.IsAlreadyExists(err) {
		var ns corev1.Namespace
		if err := kube.Get(ctx, client.ObjectKey{Name: systemNamespace}, &ns); err != nil {
			return err
		}
		if ns.Labels[owned] != "system" {
			return fmt.Errorf("the namespace %s is not from these tests", systemNamespace)
		}
	} else if err != nil {
		return err
	}
	if err := createCertificate(ctx); err != nil {
		return err
	}
	if err := createNamespace(ctx, collectorNamespace, "test", "baseline"); err != nil {
		return err
	}
	if receipts, err = createPod(ctx, collectorNamespace, "collector", func(p *corev1.Pod) {
		p.Spec.Containers[0].Args = []string{"collector"}
		p.Spec.Containers[0].ReadinessProbe = nil
	}); err != nil {
		return err
	}
	if err := createService(ctx, collectorNamespace, "collector", corev1.ServicePort{Port: 4317}); err != nil {
		return err
	}
	for i, node := range nodes {
		if outsiders[i], err = createPod(ctx, collectorNamespace, fmt.Sprintf("outsider-%d", i), onNode(node)); err != nil {
			return err
		}
	}
	stop := traffic(ctx)
	args := []string{
		"upgrade", "--install", "rhodamine", "../../deploy/helm/rhodamine", "--namespace", systemNamespace, "--wait", "--timeout", "5m",
		"--set", "image.repository=" + registry, "--set", "image.tag=" + version,
		"--set", fmt.Sprintf("agent.sandboxes=%t", sandbox != ""),
		"--set", "agent.env[0].name=OTEL_EXPORTER_OTLP_ENDPOINT",
		"--set", "agent.env[0].value=http://collector." + collectorNamespace + ".svc:4317",
		"--set", "wire.rootsConfigMap=" + apiCertificate,
	}
	if err := helm(ctx, append(args, strings.Fields(os.Getenv("HELM_ARGS"))...)...); err != nil {
		return err
	}
	if err := errors.Join(waitForNodes(ctx), stop()); err != nil {
		return err
	}
	dictionary := &v1alpha1.CompartmentDictionary{ObjectMeta: metav1.ObjectMeta{Name: v1alpha1.DictionaryName}}
	_, err = controllerutil.CreateOrUpdate(ctx, kube, dictionary, func() error { return example(dictionary) })
	return err
}

// createCertificate keeps the certificate of an earlier run, because the wire proxy reads
// it only at its start.
func createCertificate(ctx context.Context) error {
	name := metav1.ObjectMeta{Namespace: systemNamespace, Name: apiCertificate}
	secret := &corev1.Secret{ObjectMeta: name, Type: corev1.SecretTypeTLS}
	if err := kube.Get(ctx, client.ObjectKeyFromObject(secret), secret); !apierrors.IsNotFound(err) {
		return err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(0, 1, 0), DNSNames: apiNames,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		return err
	}
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	certificate := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	roots := &corev1.ConfigMap{ObjectMeta: name, Data: map[string]string{"apis.crt": string(certificate)}}
	if _, err := controllerutil.CreateOrUpdate(ctx, kube, roots, func() error {
		roots.Data = map[string]string{"apis.crt": string(certificate)}
		return nil
	}); err != nil {
		return err
	}
	secret.Data = map[string][]byte{
		corev1.TLSCertKey: certificate, corev1.TLSPrivateKeyKey: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private}),
	}
	return kube.Create(ctx, secret)
}

// traffic sends requests between two pods that started before Rhodamine. The result ends
// them and returns an error if one of them failed.
func traffic(ctx context.Context) (stop func() error) {
	in, end := io.Pipe()
	var out bytes.Buffer
	done := make(chan error)
	go func() {
		done <- outsiders[0].exec(ctx, in, &out, steps("loop", "http", "GET", "http://"+net.JoinHostPort(outsiders[1].ip, "8080")+"/"))
	}()
	return func() error {
		_ = end.Close()
		if err := <-done; err != nil {
			return err
		}
		results := map[string]int{}
		if err := json.Unmarshal(out.Bytes(), &results); err != nil {
			return err
		}
		if len(results) != 1 || !strings.HasPrefix(slices.Collect(maps.Keys(results))[0], "200 ") {
			return fmt.Errorf("the installation stopped the network of a pod: %v", results)
		}
		return nil
	}
}

// example reads an object of the example in docs/concepts/information-flow-control.md.
func example(o client.Object) error {
	const path = "../../docs/concepts/claims-triage-agent.yaml"
	text, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	gvk, err := apiutil.GVKForObject(o, kube.Scheme())
	if err != nil {
		return err
	}
	for doc := range strings.SplitSeq(string(text), "\n---\n") {
		if strings.Contains(doc, "\nkind: "+gvk.Kind+"\n") {
			return yaml.UnmarshalStrict([]byte(doc), o)
		}
	}
	return fmt.Errorf("%s has no %s", path, gvk.Kind)
}

// uninstall also tests the removal: the chart must remove the programs from each node.
func uninstall(ctx context.Context) error {
	if err := deleteNamespaces(ctx, "test"); err != nil {
		return err
	}
	dictionary := &v1alpha1.CompartmentDictionary{ObjectMeta: metav1.ObjectMeta{Name: v1alpha1.DictionaryName}}
	if err := kube.Delete(ctx, dictionary); err != nil {
		return err
	}
	if err := helm(ctx, "uninstall", "rhodamine", "--namespace", systemNamespace, "--wait", "--timeout", "5m"); err != nil {
		return err
	}
	for _, node := range nodes {
		p, err := createPod(ctx, systemNamespace, "pins-"+node, onNode(node), privileged, readOnlyHost("/sys/fs/bpf"))
		if err != nil {
			return err
		}
		out, err := p.run(ctx, "", steps("list", "/host/rhodamine"))
		if err == nil && out != "" {
			err = fmt.Errorf("the node %s has these pins after the removal: %s", node, strings.Fields(out))
		} else if err != nil && strings.Contains(err.Error(), "no such file") {
			err = nil
		}
		if err != nil {
			return err
		}
	}
	return deleteNamespaces(ctx, "system")
}

func helm(ctx context.Context, args ...string) error {
	c := exec.CommandContext(ctx, "helm", args...)
	c.Stdout, c.Stderr = os.Stdout, os.Stderr
	if err := c.Run(); err != nil {
		return fmt.Errorf("helm %s: %w", args[0], err)
	}
	return nil
}

func selectNodes(ctx context.Context) error {
	var class nodev1.RuntimeClass
	if sandbox != "" {
		if err := kube.Get(ctx, client.ObjectKey{Name: sandbox}, &class); err != nil {
			return err
		}
	}
	var selector client.MatchingLabels
	if class.Scheduling != nil {
		selector = class.Scheduling.NodeSelector
	}
	var list corev1.NodeList
	if err := kube.List(ctx, &list, selector); err != nil {
		return err
	}
	list.Items = slices.DeleteFunc(list.Items, func(n corev1.Node) bool {
		return n.Spec.Unschedulable || slices.ContainsFunc(n.Spec.Taints, func(t corev1.Taint) bool {
			return t.Key == "node-role.kubernetes.io/control-plane"
		})
	})
	if len(list.Items) < 2 {
		return fmt.Errorf("the cluster has %d nodes for pods, and the tests need 2", len(list.Items))
	}
	first, second := list.Items[0], list.Items[1]
	for _, n := range list.Items {
		if n.Status.NodeInfo.Architecture != first.Status.NodeInfo.Architecture {
			second = n
		}
	}
	nodes = [2]string{first.Name, second.Name}
	return nil
}

// waitForNodes returns when the controller has a report from each node.
func waitForNodes(ctx context.Context) error {
	return poll(ctx, 2*time.Minute, func(ctx context.Context) error {
		var all corev1.NodeList
		var list v1alpha1.FlowNodeList
		if err := errors.Join(kube.List(ctx, &all), kube.List(ctx, &list)); err != nil {
			return err
		}
		geneve = len(list.Items) == len(all.Items)
		for _, n := range list.Items {
			if !meta.IsStatusConditionTrue(n.Status.Conditions, "Connected") {
				return fmt.Errorf("the node %s is not connected", n.Name)
			}
			if n.Status.Capabilities == nil {
				return fmt.Errorf("the node %s has no capabilities", n.Name)
			}
			geneve = geneve && n.Status.Capabilities.Geneve
		}
		if len(list.Items) != len(all.Items) {
			return fmt.Errorf("%d of %d nodes are connected", len(list.Items), len(all.Items))
		}
		if !geneve && strings.Contains(os.Getenv("HELM_ARGS"), "agent.geneve=true") {
			return errors.New("a node does not use Geneve")
		}
		return nil
	})
}

func createNamespace(ctx context.Context, name, owner, level string) error {
	return kube.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{
		Name: name, Labels: map[string]string{owned: owner, "pod-security.kubernetes.io/enforce": level},
	}})
}

// deleteNamespaces removes the namespaces of this run and of an earlier one.
func deleteNamespaces(ctx context.Context, owner string) error {
	return poll(ctx, 3*time.Minute, func(ctx context.Context) error {
		var list corev1.NamespaceList
		if err := kube.List(ctx, &list, client.MatchingLabels{owned: owner}); err != nil {
			return err
		}
		for _, n := range list.Items {
			if err := kube.Delete(ctx, &n); client.IgnoreNotFound(err) != nil {
				return err
			}
		}
		if len(list.Items) > 0 {
			return fmt.Errorf("%d namespaces still exist", len(list.Items))
		}
		return nil
	})
}
