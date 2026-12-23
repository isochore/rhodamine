package controller

import (
	"cmp"
	"slices"
	"strings"
	"sync"

	"google.golang.org/protobuf/proto"

	pb "github.com/isoyuki/laminar/api/proto/v1alpha1"
)

// maxChunk is the size at which a message is sent. The limit of a gRPC client is
// 4 MiB, so there is space for one large policy set.
const maxChunk = 1 << 20

// segment is an immutable set of resources that has the same content for each
// client that receives it.
type segment struct {
	version   uint64
	resources map[string]*pb.Resource
	// touched has the names that differ from the segment with the version base. All
	// clients share it, so an update does not compare all resources for each client.
	base    uint64
	touched []string
}

// next returns s if resources has the same content.
func (s *segment) next(version uint64, resources map[string]*pb.Resource) *segment {
	n := &segment{version: version, resources: resources}
	touched := n.compare(s)
	if s != nil {
		if len(touched) == 0 {
			return s
		}
		n.base, n.touched = s.version, touched
	}
	return n
}

func (s *segment) compare(prev *segment) []string {
	var names []string
	for name, r := range s.all() {
		if prev.all()[name] != r {
			names = append(names, name)
		}
	}
	for name := range prev.all() {
		if s.all()[name] == nil {
			names = append(names, name)
		}
	}
	return names
}

func (s *segment) all() map[string]*pb.Resource {
	if s == nil {
		return nil
	}
	return s.resources
}

// touchedSince returns the names that differ from prev.
func (s *segment) touchedSince(prev *segment) []string {
	switch {
	case s == prev:
		return nil
	case s != nil && prev != nil && s.base == prev.version:
		return s.touched
	default:
		return s.compare(prev)
	}
}

// state is the configuration of the cluster at one time. It is immutable.
type state struct {
	version uint64
	global  *segment            // for each node
	nodes   map[string]*segment // for one node: its pods, and what they need
	geneve  *segment            // for each node that adds the Geneve option
	gateway *segment

	authorities []authority // CA of the server certificate
	report      report
}

// identity is an authenticated client.
type identity struct {
	gateway bool
	node    string // empty for a gateway
}

// view is what one client receives.
type view []*segment

func (s *state) view(id identity, geneve bool) view {
	switch {
	case s == nil:
		return nil
	case id.gateway:
		return view{s.gateway}
	case geneve:
		return view{s.global, s.nodes[id.node], s.geneve}
	default:
		return view{s.global, s.nodes[id.node], nil}
	}
}

func (v view) get(name string) *pb.Resource {
	for _, s := range v {
		if r := s.all()[name]; r != nil {
			return r
		}
	}
	return nil
}

// kinds has the order of upserts: a resource comes after the resources that it
// refers to.
var kinds = []string{"settings", "dictionary", "key", "geneve", "interception-ca", "binding", "policyset", "service", "peer", "namespace", "pod"}

func compareNames(a, b string) int {
	kind := func(name string) int {
		prefix, _, _ := strings.Cut(name, "/")
		return slices.Index(kinds, prefix)
	}
	return cmp.Or(cmp.Compare(kind(a), kind(b)), cmp.Compare(a, b))
}

// deltas returns the messages that change prev to cur. If prev is nil, they are a
// snapshot.
func deltas(prev, cur view) []*pb.ConfigDelta {
	var names []string
	for i, s := range cur {
		if prev == nil {
			names = append(names, s.touchedSince(nil)...)
		} else {
			names = append(names, s.touchedSince(prev[i])...)
		}
	}
	slices.SortFunc(names, compareNames)

	var out []*pb.ConfigDelta
	chunk, size := &pb.ConfigDelta{}, 0
	add := func(n int) {
		if size > 0 && size+n > maxChunk {
			out = append(out, chunk)
			chunk, size = &pb.ConfigDelta{}, 0
		}
		size += n
	}
	var removed []string
	for _, name := range slices.Compact(names) {
		r := cur.get(name)
		switch {
		case r == nil:
			removed = append(removed, name)
		case r != prev.get(name):
			add(proto.Size(r) + 8)
			chunk.Upserts = append(chunk.Upserts, r)
		}
	}
	for _, name := range removed {
		add(len(name) + 8)
		chunk.Removed = append(chunk.Removed, name)
	}
	if size > 0 || prev == nil {
		out = append(out, chunk)
	}
	for i, d := range out {
		d.Synced = prev != nil || i == len(out)-1
	}
	return out
}

// store has the newest state. A reader that is slow misses states between two
// reads, so no queue is necessary.
type store struct {
	mu      sync.Mutex
	current *state
	changed chan struct{}
}

func newStore() *store { return &store{changed: make(chan struct{})} }

// get returns the newest state, and a channel that closes when a newer one exists.
func (s *store) get() (*state, <-chan struct{}) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.current, s.changed
}

func (s *store) publish(next *state) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.current = next
	close(s.changed)
	s.changed = make(chan struct{})
}

// intern replaces each resource that is equal to the resource with the same name in
// a pool, so that a comparison of pointers finds the changes.
func intern(pool, resources map[string]*pb.Resource) {
	for name, r := range resources {
		if old := pool[name]; old != nil && old != r && proto.Equal(old, r) {
			resources[name] = old
		}
	}
}
