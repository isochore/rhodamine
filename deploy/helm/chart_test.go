package helm

import (
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"sigs.k8s.io/yaml"
)

// The reference must have each value of the chart one time, with its default.
func TestReference(t *testing.T) {
	values, err := os.ReadFile("rhodamine/values.yaml")
	if err != nil {
		t.Fatal(err)
	}
	reference, err := os.ReadFile("../../docs/reference/helm-values.md")
	if err != nil {
		t.Fatal(err)
	}
	var want map[string]any
	if err := yaml.Unmarshal(values, &want); err != nil {
		t.Fatal(err)
	}
	got := map[string]any{}
	for _, row := range regexp.MustCompile("(?m)^\\| `([^`]+)` \\| `([^`]+)` \\|").FindAllStringSubmatch(string(reference), -1) {
		parent, name := got, row[1]
		for section, rest, ok := strings.Cut(name, "."); ok; section, rest, ok = strings.Cut(name, ".") {
			child, _ := parent[section].(map[string]any)
			if child == nil {
				child = map[string]any{}
				parent[section] = child
			}
			parent, name = child, rest
		}
		var value any
		if err := yaml.Unmarshal([]byte(row[2]), &value); err != nil {
			t.Errorf("%s: %v", row[1], err)
		}
		if _, ok := parent[name]; ok {
			t.Errorf("the reference has %s more than one time", row[1])
		}
		parent[name] = value
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("the values differ (-chart +reference):\n%s", diff)
	}
}

// Without the value, the components must not have the privileges that sandboxes need.
func TestSandboxPrivileges(t *testing.T) {
	render := func(args ...string) []string {
		out, err := exec.CommandContext(t.Context(), "helm", append([]string{"template", "rhodamine", "rhodamine"}, args...)...).Output()
		if err != nil {
			t.Fatalf("helm template %v: %v", args, err)
		}
		return strings.Split(string(out), "\n")
	}
	without := func(lines, other []string) (out []string) {
		for _, line := range lines {
			if !slices.Contains(other, line) {
				out = append(out, strings.TrimSpace(line))
			}
		}
		return out
	}
	normal, sandboxes := render(), render("--set", "agent.sandboxes=true")
	if diff := cmp.Diff([]string{
		"capabilities: {drop: [ALL], add: [SYS_ADMIN, NET_ADMIN]}",
		"capabilities: {drop: [ALL], add: [SYS_ADMIN]}",
	}, without(normal, sandboxes)); diff != "" {
		t.Errorf("lines only without the value (-want +got):\n%s", diff)
	}
	if diff := cmp.Diff([]string{
		"# The runtime of a sandbox is a process of the node.",
		"hostPID: true",
		"- --sandboxes",
		"capabilities: {drop: [ALL], add: [SYS_ADMIN, NET_ADMIN, SYS_PTRACE]}",
		"capabilities: {drop: [ALL], add: [SYS_ADMIN, NET_RAW, NET_BIND_SERVICE]}",
	}, without(sandboxes, normal)); diff != "" {
		t.Errorf("lines only with the value (-want +got):\n%s", diff)
	}
}
