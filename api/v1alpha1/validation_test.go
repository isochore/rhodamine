package v1alpha1_test

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"regexp"
	"strings"
	"testing"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	"sigs.k8s.io/yaml"

	"github.com/isochore/rhodamine/api/v1alpha1"
)

var kube client.Client

func TestMain(m *testing.M) {
	os.Exit(run(m))
}

func run(m *testing.M) int {
	assets, err := envtest.SetupEnvtestDefaultBinaryAssetsDirectory()
	if err != nil {
		log.Print(err)
		return 1
	}
	version := os.Getenv("ENVTEST_K8S_VERSION")
	if version == "" {
		version = "v1.37.0"
	}
	env := &envtest.Environment{
		CRDDirectoryPaths:           []string{"../../deploy/helm/rhodamine/crds"},
		ErrorIfCRDPathMissing:       true,
		DownloadBinaryAssets:        true,
		DownloadBinaryAssetsVersion: version,
		BinaryAssetsDirectory:       assets,
	}
	cfg, err := env.Start()
	if err != nil {
		log.Printf("starting envtest: %v", err)
		return 1
	}
	defer func() {
		if err := env.Stop(); err != nil {
			log.Printf("stopping envtest: %v", err)
		}
	}()
	if kube, err = client.New(cfg, client.Options{}); err != nil {
		log.Print(err)
		return 1
	}
	return m.Run()
}

const (
	dictionary = `
apiVersion: rhodamine.isochore.github.io/v1alpha1
kind: CompartmentDictionary
metadata: {name: default}
spec:
  epoch: 1
  compartments:
  - {name: CustomerPII, bitIndex: 0, description: Regulated customer data}
  - {name: PaymentCard, bitIndex: 1}
  declassifierGrants:
  - {namespace: claims-prod, maxIntegrityUpgradeTo: 128, minSecrecyFloor: 64, removableCompartments: []}
`
	binding = `
apiVersion: rhodamine.isochore.github.io/v1alpha1
kind: DeclassifierBinding
metadata: {name: settlement-webhook-validator, namespace: default}
spec:
  workloadSelector:
    serviceAccountName: strict-webhook-schema-verifier
    requiredImageDigests:
    - sha256:8e2a9c4d1f3b5a7c9e0d2f4a6b8c0e1d3f5a7b9c1d3e5f7a9b0c2d4e6f8a0b1c
  endpoint: {serviceName: settlement-validator, port: 8080}
  permittedTransforms: {maxIntegrityUpgradeTo: 128, minSecrecyFloor: 64, removableCompartments: []}
`
	policy = `
apiVersion: rhodamine.isochore.github.io/v1alpha1
kind: FlowLatticePolicy
metadata: {name: claims-agent-protection, namespace: default}
spec:
  enforcementMode: Enforce
  granularityMode: SandboxScope
  workloadSelector:
    matchLabels: {app.kubernetes.io/component: claims-triage-agent}
  defaultExternalLabel: {secrecyTier: 0, integrityTier: 0}
  sources:
  - name: untrusted-external-inputs
    match:
      dnsPatterns: ["*.external-mail-ingest.io", "api.github.com"]
      mcpServers: ["mcp://web-browser-scraper.tools.svc"]
    applyLabel: {secrecyTier: 0, integrityTier: 0}
  - name: customer-claims-db
    match:
      kubernetesService: {name: claims-postgres, namespace: data-prod}
    applyLabel: {secrecyTier: 192, integrityTier: 128, compartments: [CustomerPII]}
  sinkGuards:
  - name: sever-pii-internet-egress
    target:
      cidrBlocks: ["0.0.0.0/0", "::/0"]
      excludeCIDRs: ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"]
    bounds: {maxSecrecyTier: 64, allowedCompartments: [], minIntegrityTier: 0}
    onViolation: {action: Deny}
  - name: guard-payment-settlement-mutations
    target:
      kubernetesService: {name: settlement-ledger-api, namespace: finance-prod}
      httpMethods: [POST, PUT, PATCH, DELETE]
    bounds: {maxSecrecyTier: 192, allowedCompartments: [CustomerPII, PaymentCard], minIntegrityTier: 128}
    onViolation: {action: RedirectToDeclassifier, declassifierBindingRef: settlement-webhook-validator}
    failureMode: FailClosed
`
	credential = `
apiVersion: rhodamine.isochore.github.io/v1alpha1
kind: FlowLatticePolicy
metadata: {name: model-api, namespace: default}
spec:
  workloadSelector:
    matchLabels: {app: agent}
  sinkGuards:
  - name: model-api
    target:
      dnsPatterns: [api.example.com]
      tls: {mode: Originate}
    bounds: {maxSecrecyTier: 192, minIntegrityTier: 0}
    credential:
      header: x-api-key
      secretKeyRef: {name: model-api, key: token}
`
)

// edit replaces one text in a valid manifest.
type edit struct{ old, new string }

func parse(t *testing.T, manifest string, e edit) *unstructured.Unstructured {
	t.Helper()
	if e.old != "" {
		if strings.Count(manifest, e.old) != 1 {
			t.Fatalf("the manifest does not have exactly one %q", e.old)
		}
		manifest = strings.Replace(manifest, e.old, e.new, 1)
	}
	u := &unstructured.Unstructured{}
	if err := yaml.Unmarshal([]byte(manifest), &u.Object); err != nil {
		t.Fatalf("parsing the manifest: %v", err)
	}
	return u
}

func TestCreateValidation(t *testing.T) {
	const (
		target      = `kubernetesService: {name: settlement-ledger-api, namespace: finance-prod}`
		methods     = `httpMethods: [POST, PUT, PATCH, DELETE]`
		sourceMatch = `kubernetesService: {name: claims-postgres, namespace: data-prod}`
		blocks      = `cidrBlocks: ["0.0.0.0/0", "::/0"]` + "\n      " + `excludeCIDRs: ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"]`
		names       = "dnsPatterns: [api.example.com]"
		originate   = "tls: {mode: Originate}"
		selector    = "workloadSelector:\n    matchLabels: {app.kubernetes.io/component: claims-triage-agent}"
	)
	labels := func(n int) string {
		var out []string
		for i := range n {
			out = append(out, fmt.Sprintf("l%d: a", i))
		}
		return "workloadSelector:\n    matchLabels: {" + strings.Join(out, ", ") + "}"
	}
	expressions := func(expressions, values int) string {
		one := "{key: a, operator: NotIn, values: [" + strings.Repeat("a, ", values) + "]}, "
		return "workloadSelector:\n    matchExpressions: [" + strings.Repeat(one, expressions) + "]"
	}
	tests := []struct {
		name     string
		manifest string
		edit     edit
		want     string // part of the error; empty = accepted
	}{
		{"rfc_dictionary", dictionary, edit{}, ""},
		{"rfc_binding", binding, edit{}, ""},
		{"rfc_policy", policy, edit{}, ""},

		{"dictionary_name", dictionary, edit{"name: default}", "name: other}"}, "the name must be default"},
		{"dictionary_epoch_zero", dictionary, edit{"epoch: 1", "epoch: 0"}, "spec.epoch"},
		{"dictionary_bit_range", dictionary, edit{"bitIndex: 1", "bitIndex: 64"}, "bitIndex"},
		{"dictionary_bit_duplicate", dictionary, edit{"bitIndex: 1", "bitIndex: 0"}, "each bitIndex must be unique"},
		{"dictionary_name_duplicate", dictionary, edit{"name: PaymentCard", "name: CustomerPII"}, "Duplicate value"},
		{"dictionary_name_syntax", dictionary, edit{"name: PaymentCard", `name: "a,b"`}, "compartments[1].name"},
		{"dictionary_grant_range", dictionary, edit{"minSecrecyFloor: 64", "minSecrecyFloor: 256"}, "minSecrecyFloor"},

		{"binding_digest", binding, edit{"sha256:8e", "sha256:zz"}, "requiredImageDigests"},
		{"binding_port", binding, edit{"port: 8080", "port: 0"}, "endpoint.port"},
		{"binding_floor_missing", binding, edit{"minSecrecyFloor: 64, ", ""}, "minSecrecyFloor"},
		{"binding_path", binding, edit{"port: 8080", "port: 8080, path: 'x y'"}, "endpoint.path"},

		{"policy_secrecy_range", policy, edit{"secrecyTier: 192", "secrecyTier: 256"}, "secrecyTier"},
		{"policy_integrity_range", policy, edit{"minIntegrityTier: 128", "minIntegrityTier: -1"}, "minIntegrityTier"},
		{"policy_tier_missing", policy, edit{"integrityTier: 128, ", ""}, "integrityTier"},
		{"policy_mode", policy, edit{"enforcementMode: Enforce", "enforcementMode: Off"}, "enforcementMode"},
		{"policy_cidr", policy, edit{`"0.0.0.0/0"`, `"10.0.0.0/99"`}, "cidrBlocks"},
		{"policy_exclude_cidr", policy, edit{`"172.16.0.0/12"`, `"172.16.0.0/33"`}, "excludeCIDRs"},
		{"policy_dns_middle_wildcard", policy, edit{"api.github.com", "api.*.com"}, "dnsPatterns"},
		{"policy_dns_star", policy, edit{"api.github.com", "*"}, "dnsPatterns"},
		{"policy_dns_upper_case", policy, edit{"api.github.com", "API.github.com"}, "dnsPatterns"},
		{"policy_dns_final_dot", policy, edit{"api.github.com", "api.github.com."}, "dnsPatterns"},
		{"policy_mcp_scheme", policy, edit{"mcp://", "https://"}, "mcpServers"},
		{"policy_mcp_port", policy, edit{"tools.svc", "tools.svc:8080"}, ""},
		{"policy_mcp_port_range", policy, edit{"tools.svc", "tools.svc:65536"}, "the port must be 65535 or lower"},
		{"policy_source_name_duplicate", policy, edit{"name: customer-claims-db", "name: untrusted-external-inputs"}, "Duplicate value"},
		{"policy_guard_name_duplicate", policy, edit{"name: guard-payment-settlement-mutations", "name: sever-pii-internet-egress"}, "Duplicate value"},
		{"policy_no_criterion", policy, edit{target, `ports: [80]`}, "at least one of cidrBlocks"},
		{"policy_empty_criterion", policy, edit{target, `cidrBlocks: []`}, "cidrBlocks"},
		{"policy_exclude_without_block", policy, edit{target, target + "\n      excludeCIDRs: [10.0.0.0/8]"}, "excludeCIDRs needs cidrBlocks"},
		{"policy_method_in_source", policy, edit{sourceMatch, sourceMatch + "\n      httpMethods: [GET]"}, "valid only in a sink guard"},
		{"policy_tool_in_source", policy, edit{sourceMatch, sourceMatch + "\n      mcpTools: [fetch]"}, "valid only in a sink guard"},
		{"policy_field_in_source", policy, edit{sourceMatch, sourceMatch + "\n      jsonFields: [{name: a}]"}, "valid only in a sink guard"},
		{"policy_fields", policy, edit{methods, methods + "\n      jsonFields: [{name: mcp_servers}, {name: type, values: [\"web_*\", \"true\"]}]"}, ""},
		{"policy_fields_with_protocol", policy, edit{methods, "jsonFields: [{name: a}]\n      protocol: NATS"}, "need HTTP"},
		{"policy_field_of_separators", policy, edit{methods, methods + "\n      jsonFields: [{name: \"_- \"}]"}, "jsonFields"},
		{"policy_field_not_ascii", policy, edit{methods, methods + "\n      jsonFields: [{name: Überweisung}]"}, "jsonFields"},
		{"policy_field_value_with_space", policy, edit{methods, methods + "\n      jsonFields: [{name: a, values: [\"a b\"]}]"}, "values"},
		{"policy_field_twice", policy, edit{methods, methods + "\n      jsonFields: [{name: a}, {name: a}]"}, "Duplicate value"},
		{"policy_claims", policy, edit{blocks, `persistentVolumeClaims: [reports, "data-db-*", "*"]`}, ""},
		{"policy_claims_in_source", policy, edit{sourceMatch, "persistentVolumeClaims: [reports]"}, "valid only in a sink guard"},
		{"policy_claims_with_blocks", policy, edit{blocks, blocks + "\n      persistentVolumeClaims: [reports]"}, "must have no other field"},
		{"policy_claims_with_ports", policy, edit{blocks, "persistentVolumeClaims: [reports]\n      ports: [80]"}, "must have no other field"},
		{"policy_claims_with_tls", policy, edit{blocks, "persistentVolumeClaims: [reports]\n      tls: {mode: Passthrough}"}, "must have no other field"},
		{"policy_claims_with_wildcard_at_start", policy, edit{blocks, `persistentVolumeClaims: ["*-db"]`}, "persistentVolumeClaims"},
		{"policy_claims_upper_case", policy, edit{blocks, "persistentVolumeClaims: [Reports]"}, "persistentVolumeClaims"},
		{"policy_claims_with_declassifier", policy, edit{target + "\n      " + methods, "persistentVolumeClaims: [reports]"}, "need the action Deny"},
		{"policy_claims_with_open_failure", policy, edit{blocks, "persistentVolumeClaims: [reports]\n    failureMode: FailOpenWithAlert"}, "need the action Deny"},
		{"policy_protocol_in_source", policy, edit{sourceMatch, sourceMatch + "\n      protocol: Kafka\n      ports: [9092]"}, ""},
		{"policy_protocol_with_originate", policy, edit{sourceMatch, sourceMatch + "\n      protocol: Kafka\n      tls: {mode: Originate}"}, "tls.mode Originate needs HTTP"},
		{"policy_protocol_with_passthrough", policy, edit{sourceMatch, sourceMatch + "\n      protocol: NATS\n      tls: {mode: Passthrough}"}, ""},
		{"policy_protocol_with_methods", policy, edit{methods, methods + "\n      protocol: NATS"}, "need HTTP"},
		{"policy_method_syntax", policy, edit{"POST, PUT", "post, PUT"}, "httpMethods"},
		{"policy_port_range", policy, edit{methods, methods + "\n      ports: [65536]"}, "ports"},
		{"policy_tls_mode", policy, edit{methods, methods + "\n      tls: {mode: Originate}"}, ""},
		{"policy_redirect_without_binding", policy, edit{", declassifierBindingRef: settlement-webhook-validator", ""}, "declassifierBindingRef is necessary"},
		{"policy_deny_with_binding", policy, edit{"action: RedirectToDeclassifier", "action: Deny"}, "declassifierBindingRef is necessary"},
		{"policy_heap_isolation", policy, edit{"granularityMode: SandboxScope", "strictHeapIsolation: false"}, "strictHeapIsolation: false needs"},
		{"policy_heap_isolation_lease", policy, edit{"granularityMode: SandboxScope", "granularityMode: ContextLeaseScope\n  strictHeapIsolation: false"}, ""},
		{"policy_selector_missing", policy, edit{selector, ""}, "workloadSelector"},
		{"policy_selector_labels", policy, edit{selector, labels(64)}, ""},
		{"policy_selector_many_labels", policy, edit{selector, labels(65)}, "64 items at most"},
		{"policy_selector_expressions", policy, edit{selector, expressions(64, 64)}, ""},
		{"policy_selector_many_expressions", policy, edit{selector, expressions(65, 1)}, "64 items at most"},
		{"policy_selector_many_values", policy, edit{selector, expressions(1, 65)}, "64 items at most"},

		{"credential", credential, edit{}, ""},
		{"credential_prefix", credential, edit{"header: x-api-key", "header: Authorization\n      prefix: 'Bearer '"}, ""},
		{"credential_prefix_with_new_line", credential, edit{"header: x-api-key", "header: x-api-key\n      prefix: \"Bearer\\n\""}, "prefix"},
		{"credential_intercept", credential, edit{"Originate", "Intercept"}, ""},
		{"credential_of_service", credential, edit{names + "\n      " + originate, "kubernetesService: {name: a}"}, ""},
		{"credential_of_service_and_blocks", credential, edit{names + "\n      " + originate, "kubernetesService: {name: a}\n      cidrBlocks: [10.0.0.0/8]"}, "need tls.mode Originate or Intercept"},
		{"credential_without_tls", credential, edit{originate, "ports: [443]"}, "need tls.mode Originate or Intercept"},
		{"credential_with_passthrough", credential, edit{"Originate", "Passthrough"}, "need tls.mode Originate or Intercept"},
		{"credential_with_blocks", credential, edit{names, names + "\n      cidrBlocks: [160.79.104.0/23]"}, ""},
		{"credential_of_blocks", credential, edit{names, "cidrBlocks: [160.79.104.0/23]"}, "needs dnsPatterns or kubernetesService"},
		{"credential_of_claims", credential, edit{names + "\n      " + originate, "persistentVolumeClaims: [reports]"}, "needs dnsPatterns or kubernetesService"},
		{"credential_of_wildcard", credential, edit{names, `dnsPatterns: ["*.example.com"]`}, "needs exact names"},
		{"credential_with_methods", credential, edit{names, names + "\n      httpMethods: [GET]"}, "applies to all requests"},
		{"credential_with_fields", credential, edit{names, names + "\n      jsonFields: [{name: a}]"}, "applies to all requests"},
		{"credential_with_mcp_server", credential, edit{names, names + "\n      mcpServers: ['mcp://api.example.com']"}, "applies to all requests"},
		{"credential_with_open_failure", credential, edit{"credential:", "failureMode: FailOpenWithAlert\n    credential:"}, "FailOpenWithAlert is not valid"},
		{"credential_in_bad_header", credential, edit{"x-api-key", "'x-api-key:'"}, "header"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := kube.Create(t.Context(), parse(t, tt.manifest, tt.edit), client.DryRunAll)
			check(t, err, tt.want)
		})
	}
}

func TestCredentialHeaderVectors(t *testing.T) {
	b, err := os.ReadFile("../../test/vectors/sink.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Names []struct {
			Name   string
			Want   bool
			Header *bool
		} `json:"is_identity"`
	}
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	isHeader := regexp.MustCompile(`^[A-Za-z0-9-]+$`)
	for _, c := range v.Names {
		want := "credential.header"
		if isHeader.MatchString(c.Name) && c.Want && (c.Header == nil || *c.Header) {
			want = ""
		}
		t.Run(c.Name, func(t *testing.T) {
			u := parse(t, credential, edit{"header: x-api-key", fmt.Sprintf("header: %q", c.Name)})
			check(t, kube.Create(t.Context(), u, client.DryRunAll), want)
		})
	}
}

func TestDictionaryEpochRule(t *testing.T) {
	const swapped = "\n- {name: CustomerPII, bitIndex: 1}\n- {name: PaymentCard, bitIndex: 0}"
	tests := []struct {
		name, spec string
		want       string
	}{
		{"add", "epoch: 5\ncompartments: [{name: CustomerPII, bitIndex: 0}, {name: PaymentCard, bitIndex: 1}, {name: New, bitIndex: 2}]", ""},
		{"remove", "epoch: 5\ncompartments: [{name: CustomerPII, bitIndex: 0}]", "increase epoch"},
		{"move", "epoch: 5\ncompartments:" + swapped, "increase epoch"},
		{"move_new_epoch", "epoch: 6\ncompartments:" + swapped, ""},
		{"remove_new_epoch", "epoch: 6\ncompartments: []", ""},
		{"decrease", "epoch: 4\ncompartments: [{name: CustomerPII, bitIndex: 0}, {name: PaymentCard, bitIndex: 1}]", "epoch must not decrease"},
		{"same_low_bits", "epoch: 261\ncompartments: []", "less than 256"},
	}
	u := parse(t, dictionary, edit{"epoch: 1", "epoch: 5"})
	if err := kube.Create(t.Context(), u); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := kube.Delete(context.Background(), u); err != nil {
			t.Error(err)
		}
	})
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			next := u.DeepCopy()
			var spec map[string]any
			if err := yaml.Unmarshal([]byte(tt.spec), &spec); err != nil {
				t.Fatal(err)
			}
			next.Object["spec"] = spec
			check(t, kube.Update(t.Context(), next, client.DryRunAll), tt.want)
		})
	}
}

func TestPolicyDefaults(t *testing.T) {
	u := parse(t, policy, edit{"  enforcementMode: Enforce\n  granularityMode: SandboxScope\n", ""})
	guards, _, err := unstructured.NestedSlice(u.Object, "spec", "sinkGuards")
	if err != nil {
		t.Fatal(err)
	}
	delete(guards[0].(map[string]any), "onViolation")
	if err := unstructured.SetNestedSlice(u.Object, guards, "spec", "sinkGuards"); err != nil {
		t.Fatal(err)
	}
	if err := kube.Create(t.Context(), u, client.DryRunAll); err != nil {
		t.Fatal(err)
	}
	data, err := yaml.Marshal(u.Object)
	if err != nil {
		t.Fatal(err)
	}
	var p v1alpha1.FlowLatticePolicy
	if err := yaml.UnmarshalStrict(data, &p); err != nil {
		t.Fatalf("the Go type does not accept the object: %v", err)
	}
	got := fmt.Sprint(p.Spec.EnforcementMode, " ", p.Spec.GranularityMode, " ", *p.Spec.StrictHeapIsolation, " ",
		p.Spec.SinkGuards[0].OnViolation.Action, " ", p.Spec.SinkGuards[0].FailureMode)
	if want := "Enforce SandboxScope true Deny FailClosed"; got != want {
		t.Errorf("defaults = %q, want %q", got, want)
	}
}

func check(t *testing.T, err error, want string) {
	t.Helper()
	switch {
	case want == "" && err != nil:
		t.Errorf("the API server rejected the object: %v", err)
	case want != "" && err == nil:
		t.Errorf("the API server accepted the object, want an error with %q", want)
	case want != "" && !strings.Contains(err.Error(), want):
		t.Errorf("error = %v, want %q", err, want)
	}
}
