// Package enforcer is the policy decision point for gateways. It implements the
// Envoy ext_authz API, and it serves the bundle that the Envoy filter needs.
//
// Envoy must send all x-laminar-* headers to the enforcer, so do not exclude
// them in allowed_headers or disallowed_headers. A guard with an MCP tool
// condition also needs with_request_body. These per-route context_extensions
// select the checks:
//
//   - laminar.sink: names of sink guards, <namespace>/<policy>/<guard>, with a
//     comma between them
//   - laminar.route: the name of the route in Cedar and OPA. It is necessary if
//     the enforcer has a policy directory.
//   - laminar.mode: "internal" (default) denies a request without an envelope,
//     "optional" gives it the external label, and "ingress" gives the external
//     label to each request and ignores envelopes. Use "ingress" only for traffic
//     from outside the cluster.
package enforcer

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"sync"

	"google.golang.org/protobuf/proto"

	pb "github.com/isoyuki/laminar/api/proto/v1alpha1"
	"github.com/isoyuki/laminar/pkg/lattice"
)

type sinkGuard struct {
	*pb.SinkGuard
	bounds lattice.Guard
}

// Store has the last configuration from the controller.
type Store struct {
	verifier *lattice.Verifier

	// mu makes a decision use the keys, the dictionary, and the guards of one configuration.
	mu           sync.RWMutex
	synced       bool
	resources    map[string]*pb.Resource
	guards       map[string][]sinkGuard
	bindings     map[string]*pb.DeclassifierBinding
	compartments [64]string
	bundle       []byte
	etag         string
}

// NewStore returns an empty Store that keeps at most maxNonces nonces of live envelopes.
func NewStore(maxNonces int) *Store {
	return &Store{verifier: lattice.NewVerifier(maxNonces), resources: map[string]*pb.Resource{}}
}

// Synced reports whether the Store has received a full snapshot.
func (s *Store) Synced() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.synced
}

// Bundle returns the configuration for the Envoy filter and its entity tag. The
// bundle is nil before the first snapshot.
func (s *Store) Bundle() (bundle []byte, etag string) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.bundle, s.etag
}

// replace changes the configuration to the resources of a snapshot. Its error
// lists the resources that are not valid. They have no effect, so an envelope or
// a route that needs one of them is denied.
func (s *Store) replace(resources map[string]*pb.Resource) error {
	resources = maps.Clone(resources)
	maps.DeleteFunc(resources, func(_ string, r *pb.Resource) bool { return !isGatewayResource(r) })

	s.mu.Lock()
	defer s.mu.Unlock()
	for name, r := range s.resources {
		if k := r.GetPublicKey(); k != nil && resources[name] == nil {
			s.verifier.DeleteKey(k.Node, k.Usage, k.Epoch)
		}
	}
	s.resources = resources
	s.guards = map[string][]sinkGuard{}
	s.bindings = map[string]*pb.DeclassifierBinding{}
	bundle := &pb.ConfigDelta{Synced: true}
	dictionary := &pb.Dictionary{}
	var errs []error
	for _, name := range slices.Sorted(maps.Keys(resources)) {
		r := resources[name]
		bundle.Upserts = append(bundle.Upserts, r)
		switch kind := r.Kind.(type) {
		case *pb.Resource_Dictionary:
			dictionary = kind.Dictionary
		case *pb.Resource_PublicKey:
			errs = append(errs, s.verifier.SetKey(kind.PublicKey))
		case *pb.Resource_Binding:
			s.bindings[kind.Binding.Namespace+"/"+kind.Binding.Name] = kind.Binding
		case *pb.Resource_PolicySet:
			for _, rule := range kind.PolicySet.Rules {
				for _, g := range rule.SinkGuards {
					errs = append(errs, s.addGuard(g))
				}
			}
		}
	}
	errs = append(errs, s.setDictionary(dictionary))

	b, err := proto.MarshalOptions{Deterministic: true}.Marshal(bundle)
	if err != nil {
		return errors.Join(append(errs, fmt.Errorf("encoding the bundle: %w", err))...)
	}
	sum := sha256.Sum256(b)
	s.bundle, s.etag, s.synced = b, `"`+hex.EncodeToString(sum[:])+`"`, true
	return errors.Join(errs...)
}

// change applies a message that follows a snapshot.
func (s *Store) change(d *pb.ConfigDelta) error {
	s.mu.RLock()
	resources := maps.Clone(s.resources)
	s.mu.RUnlock()
	applyDelta(resources, d)
	return s.replace(resources)
}

func applyDelta(resources map[string]*pb.Resource, d *pb.ConfigDelta) {
	for _, r := range d.Upserts {
		resources[r.Name] = r
	}
	for _, name := range d.Removed {
		delete(resources, name)
	}
}

func isGatewayResource(r *pb.Resource) bool {
	switch r.GetKind().(type) {
	case *pb.Resource_Dictionary, *pb.Resource_PublicKey, *pb.Resource_Binding, *pb.Resource_PolicySet:
		return true
	}
	return false
}

// addGuard keeps each variant of a guard. While a policy changes, the policy sets
// of different pods can have different versions, and a subject must satisfy all.
func (s *Store) addGuard(g *pb.SinkGuard) error {
	bounds, err := lattice.GuardFromProto(g.Bounds)
	if err != nil {
		return fmt.Errorf("sink guard %q: %w", g.Name, err)
	}
	same := func(o sinkGuard) bool { return proto.Equal(o.SinkGuard, g) }
	if !slices.ContainsFunc(s.guards[g.Name], same) {
		s.guards[g.Name] = append(s.guards[g.Name], sinkGuard{g, bounds})
	}
	return nil
}

func (s *Store) setDictionary(d *pb.Dictionary) error {
	if err := s.verifier.SetDictionary(d); err != nil {
		return err
	}
	s.compartments = [64]string{}
	for name, bit := range d.Bits {
		s.compartments[bit] = name
	}
	return nil
}

// compartmentNames returns the names of the compartments in mask. A bit without
// a name can be present after a compartment is removed from the dictionary.
func (s *Store) compartmentNames(mask uint64) []string {
	names := []string{}
	for bit, name := range s.compartments {
		if mask>>bit&1 == 0 {
			continue
		}
		if name == "" {
			name = "unknown:" + strconv.Itoa(bit)
		}
		names = append(names, name)
	}
	return names
}
