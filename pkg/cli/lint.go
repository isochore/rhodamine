package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"

	"github.com/spf13/cobra"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	utilyaml "k8s.io/apimachinery/pkg/util/yaml"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/yaml"

	"github.com/isochore/rhodamine/api/v1alpha1"
	"github.com/isochore/rhodamine/pkg/lattice"
	"github.com/isochore/rhodamine/pkg/policy"
)

// codeInvalid is a policy that the controller or the API server rejects.
const codeInvalid policy.Code = "Invalid"

type finding struct {
	Policy  string      `json:"policy"`
	Item    string      `json:"item,omitempty"`
	Code    policy.Code `json:"code"`
	Message string      `json:"message"`
}

func lintCommand(o *options) *cobra.Command {
	var files, internal []string
	var clusterDomain, namespace string
	var fromCluster bool
	c := &cobra.Command{
		Use: "lint", Short: "Validate policies and report guards that cannot match", Args: cobra.NoArgs,
		Long: `Validate policies and report guards that cannot match.

Without --filename, the command reads the policies from the cluster. With
--filename, it reads FlowLatticePolicy and CompartmentDictionary objects from
files and does not need a cluster. Add --from-cluster to use the dictionary, the
Services, and the PersistentVolumeClaims of the cluster, and to let the API
server validate the files.

The exit status is 1 if there is a finding.`,
		Example: `  rhodaminectl policy lint -f policy.yaml -f dictionary.yaml
  rhodaminectl policy lint -f policy.yaml --from-cluster
  rhodaminectl policy lint -n claims-prod`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			in := policy.Input{Settings: policy.Settings{ClusterDomain: clusterDomain}}
			for _, cidr := range internal {
				p, err := netip.ParsePrefix(cidr)
				if err != nil {
					return fmt.Errorf("invalid --internal-cidrs %q: %w", cidr, err)
				}
				in.Settings.InternalCIDRs = append(in.Settings.InternalCIDRs, p)
			}
			for _, name := range files {
				if err := readPolicies(cmd.InOrStdin(), name, &in); err != nil {
					return err
				}
			}
			var findings []finding
			if fromCluster || len(files) == 0 {
				kube, _, err := o.connect(cmd.ErrOrStderr())
				if err != nil {
					return err
				}
				if findings, err = completeInput(cmd.Context(), kube, &in, namespace); err != nil {
					return err
				}
			}
			if len(files) > 0 && len(in.Policies) == 0 {
				return errors.New("the files have no FlowLatticePolicy")
			}
			findings = append(findings, lint(in)...)
			err := o.print(cmd.OutOrStdout(), findings, func(w io.Writer) {
				if len(findings) == 0 {
					_, _ = fmt.Fprintf(w, "%d policies, no findings\n", len(in.Policies))
					return
				}
				row(w, "POLICY", "ITEM", "FINDING", "MESSAGE")
				for _, f := range findings {
					row(w, f.Policy, f.Item, f.Code, f.Message)
				}
			})
			if err == nil && len(findings) > 0 {
				return ErrFindings
			}
			return err
		},
	}
	f := c.Flags()
	f.StringSliceVarP(&files, "filename", "f", nil, "file with policies and a dictionary; - is the standard input")
	f.BoolVar(&fromCluster, "from-cluster", false, "with --filename, use the dictionary, the Services, and the PersistentVolumeClaims of the cluster")
	f.StringVarP(&namespace, "namespace", "n", "", "read only the policies of this namespace from the cluster")
	f.StringVar(&clusterDomain, "cluster-domain", "cluster.local", "DNS domain of the cluster")
	f.StringSliceVar(&internal, "internal-cidrs", policy.DefaultInternalCIDRs, "address blocks that do not get the default external label; use the value of the controller")
	return c
}

// lint checks each policy alone, so that one invalid policy does not hide the
// findings of the others.
func lint(in policy.Input) []finding {
	findings := []finding{}
	for _, p := range in.Policies {
		one := in
		one.Policies = []*v1alpha1.FlowLatticePolicy{p}
		if _, err := policy.Compile(one); err != nil {
			findings = append(findings, finding{Policy: p.Namespace + "/" + p.Name, Code: codeInvalid, Message: err.Error()})
		}
	}
	for _, f := range policy.Lint(in) {
		findings = append(findings, finding(f))
	}
	return findings
}

// readPolicies adds the objects of a YAML or JSON file to in. A field that does
// not exist is an error, because the API server would remove it.
func readPolicies(stdin io.Reader, name string, in *policy.Input) error {
	r := stdin
	if name != "-" {
		f, err := os.Open(name)
		if err != nil {
			return fmt.Errorf("reading policies: %w", err)
		}
		defer func() { _ = f.Close() }()
		r = f
	}
	docs := utilyaml.NewYAMLReader(bufio.NewReader(r))
	for {
		doc, err := docs.Read()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("reading %s: %w", name, err)
		}
		var kind metav1.TypeMeta
		if err := yaml.Unmarshal(doc, &kind); err != nil {
			return fmt.Errorf("reading %s: %w", name, err)
		}
		if kind.APIVersion != v1alpha1.GroupVersion.String() {
			continue
		}
		switch kind.Kind {
		case "FlowLatticePolicy":
			p := &v1alpha1.FlowLatticePolicy{}
			if err := yaml.UnmarshalStrict(doc, p); err != nil {
				return fmt.Errorf("reading %s: %w", name, err)
			}
			if p.Namespace == "" {
				p.Namespace = metav1.NamespaceDefault
			}
			in.Policies = append(in.Policies, p)
		case "CompartmentDictionary":
			in.Dictionary = &v1alpha1.CompartmentDictionary{}
			if err := yaml.UnmarshalStrict(doc, in.Dictionary); err != nil {
				return fmt.Errorf("reading %s: %w", name, err)
			}
		}
	}
}

// completeInput reads the dictionary, the Services, and the labels of the
// PersistentVolumeClaims from the cluster. It also reads the policies if in has
// none. If in has policies, the API server validates them, and the result has its
// errors.
func completeInput(ctx context.Context, kube client.Client, in *policy.Input, namespace string) ([]finding, error) {
	var findings []finding
	if len(in.Policies) == 0 {
		var list v1alpha1.FlowLatticePolicyList
		if err := kube.List(ctx, &list, client.InNamespace(namespace)); err != nil {
			return nil, fmt.Errorf("listing policies: %w", err)
		}
		for i := range list.Items {
			in.Policies = append(in.Policies, &list.Items[i])
		}
	} else {
		for _, p := range in.Policies {
			candidate := p.DeepCopy()
			candidate.Name, candidate.GenerateName = "", "lint-"
			err := kube.Create(ctx, candidate, client.DryRunAll)
			switch {
			case apierrors.IsInvalid(err) || apierrors.IsBadRequest(err):
				findings = append(findings, finding{Policy: p.Namespace + "/" + p.Name, Code: codeInvalid, Message: err.Error()})
			case err != nil:
				return nil, fmt.Errorf("validating policy %s/%s: %w", p.Namespace, p.Name, err)
			}
		}
	}
	if in.Dictionary == nil {
		d := &v1alpha1.CompartmentDictionary{}
		err := kube.Get(ctx, types.NamespacedName{Name: v1alpha1.DictionaryName}, d)
		if client.IgnoreNotFound(err) != nil {
			return nil, fmt.Errorf("reading the dictionary: %w", err)
		}
		if err == nil {
			in.Dictionary = d
		}
	}
	return findings, errors.Join(resolveServices(ctx, kube, in), readClaims(ctx, kube, in))
}

// readClaims reads the labels of the PersistentVolumeClaims for the policies that need them.
func readClaims(ctx context.Context, kube client.Client, in *policy.Input) error {
	in.Claims = map[types.NamespacedName]lattice.Label{}
	done := map[string]bool{}
	for _, p := range in.Policies {
		if done[p.Namespace] || !policy.GuardsClaims(p) {
			continue
		}
		done[p.Namespace] = true
		var claims corev1.PersistentVolumeClaimList
		if err := kube.List(ctx, &claims, client.InNamespace(p.Namespace)); err != nil {
			return fmt.Errorf("listing the PersistentVolumeClaims of the namespace %s: %w", p.Namespace, err)
		}
		for i := range claims.Items {
			c := &claims.Items[i]
			// The controller reports an annotation that is not valid.
			in.Claims[client.ObjectKeyFromObject(c)], _, _ = policy.AnnotatedLabel(c, in.Dictionary, c.Name)
		}
	}
	return nil
}

func resolveServices(ctx context.Context, kube client.Client, in *policy.Input) error {
	in.Services = map[types.NamespacedName]policy.Service{}
	for _, p := range in.Policies {
		for _, ref := range policy.References(p, in.Settings.ClusterDomain) {
			if _, done := in.Services[ref]; done {
				continue
			}
			var svc corev1.Service
			err := kube.Get(ctx, ref, &svc)
			if apierrors.IsNotFound(err) {
				continue
			}
			if err != nil {
				return fmt.Errorf("reading Service %s: %w", ref, err)
			}
			var slices discoveryv1.EndpointSliceList
			if err := kube.List(ctx, &slices, client.InNamespace(ref.Namespace), client.MatchingLabels{discoveryv1.LabelServiceName: ref.Name}); err != nil {
				return fmt.Errorf("reading the endpoints of Service %s: %w", ref, err)
			}
			endpoints := make([]*discoveryv1.EndpointSlice, len(slices.Items))
			for i := range slices.Items {
				endpoints[i] = &slices.Items[i]
			}
			in.Services[ref] = policy.ResolveService(&svc, endpoints, nil, nil)
		}
	}
	return nil
}
