package helm

import (
	"os"
	"regexp"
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
