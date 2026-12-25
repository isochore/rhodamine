package enforcer

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"github.com/cedar-policy/cedar-go"
	"github.com/open-policy-agent/opa/v1/rego"
	"github.com/open-policy-agent/opa/v1/topdown"
)

const (
	regoQuery      = "data.rhodamine.allow"
	reloadInterval = 5 * time.Second
	// A header can have thousands of methods, and each one needs an evaluation.
	maxMethods = 8
)

// policyInput is what Cedar and OPA know about a request.
type policyInput struct {
	workload, route            string
	methods                    []string // the result of requestMethods
	secrecyTier, integrityTier uint8
	compartments               []string
	declassified               bool
}

// PolicyDir has the Cedar policies (*.cedar) and the Rego modules (*.rego) of a
// directory. If it has both, both must permit a request.
type PolicyDir struct {
	path    string
	current atomic.Pointer[policies]
}

type policies struct {
	digest [sha256.Size]byte
	cedar  *cedar.PolicySet
	rego   *rego.PreparedEvalQuery
}

// NewPolicyDir reads the policies in a directory.
func NewPolicyDir(ctx context.Context, path string) (*PolicyDir, error) {
	d := &PolicyDir{path: path}
	d.current.Store(&policies{})
	if err := d.reload(ctx); err != nil {
		return nil, err
	}
	return d, nil
}

// Run reads the directory again at regular intervals until ctx ends. If the new
// policies are not valid, the last valid ones stay active. It polls, because a
// ConfigMap volume changes through a symbolic link and not through its files.
func (d *PolicyDir) Run(ctx context.Context, metrics *Metrics, log *slog.Logger) {
	ticker := time.NewTicker(reloadInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		if err := d.reload(ctx); err != nil {
			metrics.policiesValid.Set(0)
			log.Error("the last valid policies stay active", "error", err)
			continue
		}
		metrics.policiesValid.Set(1)
	}
}

func (d *PolicyDir) reload(ctx context.Context) error {
	files, err := os.ReadDir(d.path)
	if err != nil {
		return fmt.Errorf("reading the policy directory: %w", err)
	}
	sources := map[string][]byte{}
	digest := sha256.New()
	for _, f := range files {
		name := f.Name()
		if ext := filepath.Ext(name); ext != ".cedar" && ext != ".rego" {
			continue
		}
		b, err := os.ReadFile(filepath.Join(d.path, name))
		if err != nil {
			return fmt.Errorf("reading a policy: %w", err)
		}
		sources[name] = b
		_, _ = fmt.Fprintf(digest, "%q %d\n%s", name, len(b), b) // a hash never returns an error
	}
	if len(sources) == 0 {
		return fmt.Errorf("%s has no .cedar or .rego file", d.path)
	}
	next := &policies{digest: [sha256.Size]byte(digest.Sum(nil))}
	if next.digest == d.current.Load().digest {
		return nil
	}
	if err := next.compile(ctx, sources); err != nil {
		return err
	}
	d.current.Store(next)
	return nil
}

func (p *policies) compile(ctx context.Context, sources map[string][]byte) error {
	var modules []func(*rego.Rego)
	var errs []error
	for name, source := range sources {
		if filepath.Ext(name) == ".rego" {
			modules = append(modules, rego.Module(name, string(source)))
			continue
		}
		list, err := cedar.NewPolicyListFromBytes(name, source)
		if err != nil {
			errs = append(errs, fmt.Errorf("parsing %s: %w", name, err))
			continue
		}
		if p.cedar == nil {
			p.cedar = cedar.NewPolicySet()
		}
		for i, policy := range list {
			p.cedar.Add(cedar.PolicyID(fmt.Sprintf("%s#%d", name, i)), policy)
		}
	}
	if len(modules) > 0 {
		query, err := rego.New(append(modules, rego.Query(regoQuery), rego.StrictBuiltinErrors(true))...).PrepareForEval(ctx)
		if err != nil {
			errs = append(errs, fmt.Errorf("compiling the Rego modules: %w", err))
		}
		p.rego = &query
	}
	return errors.Join(errs...)
}

// permits returns nil if the policies permit each method that the server can use.
// They compare the case of letters, and frameworks ignore it.
func (d *PolicyDir) permits(ctx context.Context, in policyInput) error {
	if n := len(in.methods); n == 0 || n > maxMethods {
		return fmt.Errorf("the method or an override header is not valid, or the request has more than %d methods", maxMethods)
	}
	p := d.current.Load()
	for _, method := range in.methods {
		if err := p.permits(ctx, "http:"+strings.ToUpper(method), in); err != nil {
			return err
		}
	}
	return nil
}

// permits returns nil if all policy languages permit the action. An error in a
// policy denies the request, because Cedar ignores a forbid policy that fails.
// The text of such an error can contain values from the request, so the result has
// only the location.
func (p *policies) permits(ctx context.Context, action string, in policyInput) error {
	if p.cedar != nil {
		compartments := make([]cedar.Value, len(in.compartments))
		for i, name := range in.compartments {
			compartments[i] = cedar.String(name)
		}
		decision, diagnostic := cedar.Authorize(p.cedar, cedar.EntityMap{}, cedar.Request{
			Principal: cedar.NewEntityUID("Workload", cedar.String(in.workload)),
			Action:    cedar.NewEntityUID("Action", cedar.String(action)),
			Resource:  cedar.NewEntityUID("GatewayRoute", cedar.String(in.route)),
			Context: cedar.NewRecord(cedar.RecordMap{"rhodamine": cedar.NewRecord(cedar.RecordMap{
				"secrecy_tier":       cedar.Long(in.secrecyTier),
				"integrity_tier":     cedar.Long(in.integrityTier),
				"compartments":       cedar.NewSet(compartments...),
				"source_workload_id": cedar.String(in.workload),
				"declassified":       cedar.Boolean(in.declassified),
			})}),
		})
		var ids []string
		for _, e := range diagnostic.Errors {
			ids = append(ids, string(e.PolicyID))
		}
		if len(ids) > 0 {
			return fmt.Errorf("evaluation failed in the Cedar policies %q", ids)
		}
		for _, r := range diagnostic.Reasons {
			ids = append(ids, string(r.PolicyID))
		}
		if decision != cedar.Allow {
			return fmt.Errorf("denied by the Cedar policies %q", ids)
		}
	}
	if p.rego != nil {
		result, err := p.rego.Eval(ctx, rego.EvalInput(map[string]any{
			"principal": in.workload,
			"action":    action,
			"resource":  in.route,
			"context": map[string]any{"rhodamine": map[string]any{
				"secrecy_tier":       int(in.secrecyTier),
				"integrity_tier":     int(in.integrityTier),
				"compartments":       in.compartments,
				"source_workload_id": in.workload,
				"declassified":       in.declassified,
			}},
		}))
		var failure *topdown.Error
		if errors.As(err, &failure) {
			return fmt.Errorf("evaluation of %s failed at %s: %s", regoQuery, failure.Location, failure.Code)
		}
		if err != nil {
			return fmt.Errorf("evaluation of %s failed", regoQuery)
		}
		if !result.Allowed() {
			return fmt.Errorf("%s is not true", regoQuery)
		}
	}
	return nil
}
