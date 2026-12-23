package v1alpha1_test

import (
	"errors"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/isoyuki/laminar/api/v1alpha1"
	compiler "github.com/isoyuki/laminar/pkg/policy"
)

var (
	yamlBlock     = regexp.MustCompile("(?ms)^ *```yaml\n(.*?)^ *```")
	yamlSeparator = regexp.MustCompile(`(?m)^ *---$`)
)

// Each example in the documents must be valid, and lint must find nothing in the
// policies. The examples share one dictionary.
func TestExamples(t *testing.T) {
	examples := map[string][]*unstructured.Unstructured{}
	dictionary := &v1alpha1.CompartmentDictionary{}
	for _, root := range []string{"../../docs", "../../examples"} {
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			var texts []string
			switch filepath.Ext(path) {
			case ".md":
				for _, block := range yamlBlock.FindAllStringSubmatch(string(data), -1) {
					texts = append(texts, yamlSeparator.Split(block[1], -1)...)
				}
			case ".yaml":
				texts = yamlSeparator.Split(string(data), -1)
			}
			for _, text := range texts {
				// The objects of other projects need CRDs that this test does not have.
				if !strings.Contains(text, "laminar.yukiku.me/") || !strings.Contains(text, "kind:") {
					continue
				}
				o := parse(t, text, edit{})
				examples[path] = append(examples[path], o)
				if o.GetKind() == "CompartmentDictionary" {
					part := &v1alpha1.CompartmentDictionary{}
					convert(t, o, part)
					dictionary.Spec.Compartments = append(dictionary.Spec.Compartments, part.Spec.Compartments...)
				}
			}
			return nil
		})
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			t.Fatal(err)
		}
	}
	if len(examples) == 0 {
		t.Fatal("the documents have no examples")
	}

	settings := compiler.Settings{ClusterDomain: "cluster.local"}
	for _, block := range compiler.DefaultInternalCIDRs {
		settings.InternalCIDRs = append(settings.InternalCIDRs, netip.MustParsePrefix(block))
	}
	for path, objects := range examples {
		for _, o := range objects {
			t.Run(path+"/"+o.GetKind()+"/"+o.GetName(), func(t *testing.T) {
				if namespaced, err := kube.IsObjectNamespaced(o); err != nil {
					t.Fatal(err)
				} else if namespaced {
					o.SetNamespace(metav1.NamespaceDefault)
				}
				if err := kube.Create(t.Context(), o, client.DryRunAll, client.FieldValidation(metav1.FieldValidationStrict)); err != nil {
					t.Fatal(err)
				}
				if o.GetKind() != "FlowLatticePolicy" {
					return
				}
				p := &v1alpha1.FlowLatticePolicy{}
				convert(t, o, p)
				in := compiler.Input{Policies: []*v1alpha1.FlowLatticePolicy{p}, Dictionary: dictionary, Settings: settings}
				if _, err := compiler.Compile(in); err != nil {
					t.Error(err)
				}
				for _, f := range compiler.Lint(in) {
					t.Errorf("lint: %+v", f)
				}
			})
		}
	}
}

func convert(t *testing.T, from *unstructured.Unstructured, to any) {
	t.Helper()
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(from.Object, to); err != nil {
		t.Fatal(err)
	}
}
