// Package cli has the commands of rhodaminectl.
package cli

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"
	"k8s.io/apimachinery/pkg/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/isochore/rhodamine/api/v1alpha1"
	"github.com/isochore/rhodamine/pkg/terminal"
)

const (
	outputTable = "table"
	outputJSON  = "json"
)

// ErrFindings means that a command ran, and that its result is negative.
var ErrFindings = errors.New("the check found problems")

// options are the flags that all commands have.
type options struct {
	kubeconfig, context, namespace, output, version string
}

// New returns the root command.
func New(version string) *cobra.Command {
	o := &options{version: version}
	root := &cobra.Command{
		Use: "rhodaminectl", Short: "Examine and check a Rhodamine installation",
		SilenceUsage: true, SilenceErrors: true, Args: cobra.NoArgs,
		PersistentPreRunE: func(*cobra.Command, []string) error {
			if o.output != outputTable && o.output != outputJSON {
				return fmt.Errorf("invalid --output %q: must be %s or %s", o.output, outputTable, outputJSON)
			}
			return nil
		},
	}
	root.SetOut(terminal.Writer{Writer: os.Stdout})
	root.SetErr(terminal.Writer{Writer: os.Stderr})
	f := root.PersistentFlags()
	f.StringVar(&o.kubeconfig, "kubeconfig", "", "path of the kubeconfig file")
	f.StringVar(&o.context, "context", "", "context in the kubeconfig file")
	f.StringVar(&o.namespace, "system-namespace", "rhodamine-system", "namespace of the Rhodamine components")
	f.StringVarP(&o.output, "output", "o", outputTable, "output format: table or json")
	policy := &cobra.Command{Use: "policy", Short: "Work with policies", Args: cobra.NoArgs}
	policy.AddCommand(lintCommand(o))
	receipt := &cobra.Command{Use: "receipt", Short: "Work with declassification receipts", Args: cobra.NoArgs}
	receipt.AddCommand(verifyCommand(o))
	root.AddCommand(checkCommand(o), statusCommand(o), flowsCommand(o), policy, receipt, cleanupCommand(o), &cobra.Command{
		Use: "version", Short: "Show the version of rhodaminectl", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return o.print(cmd.OutOrStdout(), map[string]string{"version": version}, func(w io.Writer) { _, _ = fmt.Fprintln(w, version) })
		},
	})
	return root
}

// connect returns a client for the cluster that the flags select. The client writes the
// warnings of the API server.
func (o *options) connect(warnings io.Writer) (client.Client, *rest.Config, error) {
	rules := clientcmd.NewDefaultClientConfigLoadingRules()
	rules.ExplicitPath = o.kubeconfig
	cfg, err := clientcmd.NewNonInteractiveDeferredLoadingClientConfig(rules, &clientcmd.ConfigOverrides{CurrentContext: o.context}).ClientConfig()
	if err != nil {
		return nil, nil, fmt.Errorf("loading the kubeconfig: %w", err)
	}
	cfg.WarningHandler = rest.NewWarningWriter(warnings, rest.WarningWriterOptions{Deduplicate: true})
	scheme := runtime.NewScheme()
	if err := errors.Join(clientgoscheme.AddToScheme(scheme), v1alpha1.AddToScheme(scheme)); err != nil {
		return nil, nil, fmt.Errorf("creating the client: %w", err)
	}
	c, err := client.New(cfg, client.Options{Scheme: scheme})
	if err != nil {
		return nil, nil, fmt.Errorf("creating the client: %w", err)
	}
	return c, cfg, nil
}

// print writes v as JSON, or calls table with a writer that aligns columns.
func (o *options) print(out io.Writer, v any, table func(io.Writer)) error {
	if o.output == outputJSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		if err := enc.Encode(v); err != nil {
			return fmt.Errorf("writing the output: %w", err)
		}
		return nil
	}
	w := tabwriter.NewWriter(out, 0, 0, 3, ' ', 0)
	table(w)
	if err := w.Flush(); err != nil {
		return fmt.Errorf("writing the output: %w", err)
	}
	return nil
}

// row writes one line. A cell must not start a new cell or a new line.
func row(w io.Writer, cells ...any) {
	text := make([]string, len(cells))
	for i, c := range cells {
		text[i] = cmp.Or(terminal.Escape(fmt.Sprint(c), ""), "-")
	}
	_, _ = fmt.Fprintln(w, strings.Join(text, "\t"))
}
