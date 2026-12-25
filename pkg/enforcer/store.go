// Package enforcer is the policy decision point for gateways. It implements the
// Envoy ext_authz API, and it serves the bundle that the Envoy filter needs.
//
// Envoy must send all x-laminar-* headers, and the headers that replace the
// method, to the enforcer. Do not exclude them in allowed_headers or
// disallowed_headers. A guard with an MCP tool condition also needs
// with_request_body. These per-route context_extensions select the checks:
//
//   - laminar.sink: names of sink guards, <namespace>/<policy>/<guard>, with a
//     comma between them. If a request has an envelope, the target of one guard must
//     have the address of the gateway. Otherwise a server could use the envelopes
//     that it receives at the gateway.
//   - laminar.route: the name of the route in Cedar and OPA. It is necessary if
//     the enforcer has a policy directory.
//   - laminar.mode: "internal" (default) denies a request without an envelope,
//     "optional" gives it the external label, and "ingress" gives the external
//     label to each request and ignores envelopes. Use "ingress" only for traffic
//     from outside the cluster.
package enforcer

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"syscall"

	"google.golang.org/protobuf/proto"

	pb "github.com/isoyuki/laminar/api/proto/v1alpha1"
	"github.com/isoyuki/laminar/pkg/lattice"
)

type sinkGuard struct {
	*pb.SinkGuard
	bounds lattice.Guard
}

// namedGuard has all variants of a guard, and the policy sets with its addresses.
type namedGuard struct {
	name     string
	variants []sinkGuard
	sets     []*pb.PolicySet
}

// contains reports whether the guard applies to a TCP connection to a destination in
// an envelope. The rule for the port and the rule for all ports apply together, the
// same as in the kernel.
func (g *namedGuard) contains(destination []byte) bool {
	if len(destination) != 18 {
		return false
	}
	addr := netip.AddrFrom16([16]byte(destination[:16]))
	port := uint32(binary.BigEndian.Uint16(destination[16:]))
	isGuard := func(o *pb.SinkGuard) bool { return o.Name == g.name }
	return slices.ContainsFunc(g.sets, func(set *pb.PolicySet) bool {
		return slices.ContainsFunc(guardsOf(set, addr, port, syscall.IPPROTO_TCP), isGuard) ||
			slices.ContainsFunc(guardsOf(set, addr, 0, 0), isGuard)
	})
}

// guardsOf returns the guards of the longest prefix that contains addr. A policy set
// can have 65,536 prefixes, and it is sorted.
func guardsOf(set *pb.PolicySet, addr netip.Addr, port, protocol uint32) []*pb.SinkGuard {
	for length := 128; length >= 0; length-- {
		prefix, _ := addr.Prefix(length)
		address := prefix.Addr().As16()
		i, found := slices.BinarySearchFunc(set.Prefixes, uint32(length), func(p *pb.Prefix, length uint32) int {
			return cmp.Or(cmp.Compare(p.Port, port), cmp.Compare(p.Protocol, protocol),
				bytes.Compare(p.Address, address[:]), cmp.Compare(p.Length, length))
		})
		if found {
			return set.Rules[set.Prefixes[i].Rule-1].SinkGuards
		}
	}
	return nil
}

// Store has the last configuration from the controller.
type Store struct {
	verifier *lattice.Verifier

	// mu makes a decision use the keys, the dictionary, and the guards of one configuration.
	mu           sync.RWMutex
	synced       bool
	resources    map[string]*pb.Resource
	guards       map[string]*namedGuard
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

// replace changes the configuration to these resources and keeps the map. Its
// error lists the resources that are not valid. They have no effect, so an
// envelope or a route that needs one of them is denied.
func (s *Store) replace(resources map[string]*pb.Resource) error {
	maps.DeleteFunc(resources, func(_ string, r *pb.Resource) bool { return !isGatewayResource(r) })

	s.mu.Lock()
	defer s.mu.Unlock()
	for name, r := range s.resources {
		if k := r.GetPublicKey(); k != nil && resources[name] == nil {
			s.verifier.DeleteKey(k.Node, k.Usage, k.Epoch)
		}
	}
	s.resources = resources
	s.guards = map[string]*namedGuard{}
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
					errs = append(errs, s.addGuard(kind.PolicySet, g))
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

func isGatewayResource(r *pb.Resource) bool {
	switch r.GetKind().(type) {
	case *pb.Resource_Dictionary, *pb.Resource_PublicKey, *pb.Resource_Binding, *pb.Resource_PolicySet:
		return true
	}
	return false
}

// addGuard keeps each variant of a guard. If a large change needs more than one
// message, the new set of a policy arrives before the removal of the old one, and a
// subject must satisfy both.
func (s *Store) addGuard(set *pb.PolicySet, g *pb.SinkGuard) error {
	bounds, err := lattice.GuardFromProto(g.Bounds)
	if err != nil {
		return fmt.Errorf("sink guard %q: %w", g.Name, err)
	}
	named := s.guards[g.Name]
	if named == nil {
		named = &namedGuard{name: g.Name}
		s.guards[g.Name] = named
	}
	same := func(o sinkGuard) bool { return proto.Equal(o.SinkGuard, g) }
	if !slices.ContainsFunc(named.variants, same) {
		named.variants = append(named.variants, sinkGuard{g, bounds})
	}
	if !slices.Contains(named.sets, set) {
		named.sets = append(named.sets, set)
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

// compartmentNames returns the names of the compartments in mask. A bit can have no
// name, because a label in use keeps the old bit of a moved compartment.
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
