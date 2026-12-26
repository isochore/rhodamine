package agent

import (
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"time"

	"google.golang.org/protobuf/proto"

	pb "github.com/isochore/rhodamine/api/proto/v1alpha1"
)

const (
	configFile = "config.pb"
	// localPrefix marks the pods of this node in the saved configuration.
	localPrefix = "local/"
	// unknownPodDelay is the time that a pod waits for its own configuration
	// before it gets the default of its namespace, or no policy set if the
	// namespace has no default. A static pod whose mirror pod
	// the API server rejects never gets one. A new pod also waits this time after
	// the end of a stream, because each stream ends after some time.
	unknownPodDelay = 5 * time.Second
)

// config is the configuration from the controller, indexed by kind.
type config struct {
	resources  map[string]*pb.Resource
	pods       map[string]*pb.Pod // by UID
	namesakes  map[string]*pb.Pod // by namespace/name
	defaults   map[string]*pb.NamespaceDefault
	policies   map[string]*pb.PolicySet
	bindings   map[string]*pb.DeclassifierBinding
	peers      map[string]*pb.Peer // by IP
	services   []*pb.Service
	geneveKeys []*pb.GeneveKey
	dictionary *pb.Dictionary
	settings   *pb.Settings
}

func newConfig(resources map[string]*pb.Resource) *config {
	c := &config{
		resources: resources,
		pods:      map[string]*pb.Pod{},
		namesakes: map[string]*pb.Pod{},
		defaults:  map[string]*pb.NamespaceDefault{},
		policies:  map[string]*pb.PolicySet{},
		bindings:  map[string]*pb.DeclassifierBinding{},
		peers:     map[string]*pb.Peer{},
	}
	for name, r := range resources {
		switch k := r.Kind.(type) {
		case *pb.Resource_Pod:
			c.pods[k.Pod.Uid] = k.Pod
			c.namesakes[k.Pod.Namespace+"/"+k.Pod.Name] = k.Pod
		case *pb.Resource_NamespaceDefault:
			c.defaults[k.NamespaceDefault.Namespace] = k.NamespaceDefault
		case *pb.Resource_PolicySet:
			c.policies[name] = k.PolicySet
		case *pb.Resource_Binding:
			c.bindings[k.Binding.Namespace+"/"+k.Binding.Name] = k.Binding
		case *pb.Resource_Peer:
			c.peers[k.Peer.Ip] = k.Peer
		case *pb.Resource_Service:
			c.services = append(c.services, k.Service)
		case *pb.Resource_GeneveKey:
			c.geneveKeys = append(c.geneveKeys, k.GeneveKey)
		case *pb.Resource_Dictionary:
			c.dictionary = k.Dictionary
		case *pb.Resource_Settings:
			c.settings = k.Settings
		}
	}
	return c
}

// anyClaim is the claim of a pod whose volumes are not known. All guards for claims apply.
const anyClaim = "*"

// own returns the configuration that the controller sent for a pod, or nil. A static pod
// has a different UID in the API, but the same name.
func (c *config) own(s *sandbox) *pb.Pod {
	if p := c.pods[s.uid]; p != nil || !s.static {
		return p
	}
	return c.namesakes[s.namespace+"/"+s.name]
}

// resolve returns the configuration of a pod on this node, or nil if the pod
// must wait. A nil c means that the agent has no configuration yet. expected tells
// that the controller can still send the pod.
func (c *config) resolve(s *sandbox, bootstrap []string, expected bool) *pb.Pod {
	own := &pb.Pod{Uid: s.uid, Namespace: s.namespace, Name: s.name}
	if c == nil {
		if slices.Contains(bootstrap, s.namespace) {
			return own
		}
		return nil
	}
	if p := c.own(s); p != nil {
		return p
	}
	d := c.defaults[s.namespace]
	// A namespace without a default can have its first policy in the next configuration.
	// The controller and the pod network do not wait for that.
	if expected && (d != nil || !slices.Contains(bootstrap, s.namespace)) {
		return nil
	}
	if d == nil {
		return own
	}
	// Without a policy set, the policies of the namespace are not valid.
	if d.PolicySet == "" {
		return nil
	}
	own.PolicySet, own.Initial, own.Claims = d.PolicySet, d.Initial, map[string]string{anyClaim: ""}
	return own
}

// commonBits maps the bit of each compartment that is in both dictionaries from
// the old one to the current one.
func commonBits(old, current map[string]uint32) map[uint32]uint32 {
	bits := map[uint32]uint32{}
	for name, from := range old {
		if to, ok := current[name]; ok && from < 64 && to < 64 {
			bits[from] = to
		}
	}
	return bits
}

// movedBits returns the compartments whose bit changed. The result is nil if each
// compartment of the old dictionary keeps its bit.
func movedBits(old, current map[string]uint32) map[uint32]uint32 {
	bits := commonBits(old, current)
	removed := len(bits) < len(old)
	maps.DeleteFunc(bits, func(from, to uint32) bool { return from == to })
	if len(bits) == 0 && !removed {
		return nil
	}
	return bits
}

// saveConfig writes the configuration to a file that only root can read,
// because it contains the interception and Geneve keys, and credentials. The result has the
// encoding of each resource, for the next call. Almost all resources of a large cluster stay the same.
// The key is the pointer, so the caller must not change a resource in place.
func saveConfig(dir string, resources []*pb.Resource, last map[*pb.Resource][]byte) (map[*pb.Resource][]byte, error) {
	encoded := make(map[*pb.Resource][]byte, len(resources))
	size := 0
	for _, r := range resources {
		b, ok := last[r]
		if !ok {
			var err error
			if b, err = proto.Marshal(&pb.ConfigDelta{Upserts: []*pb.Resource{r}}); err != nil {
				return nil, fmt.Errorf("saving the configuration: %w", err)
			}
		}
		encoded[r] = b
		size += len(b)
	}
	// Protobuf joins the lists of messages that follow each other.
	all := make([]byte, 0, size)
	for _, r := range resources {
		all = append(all, encoded[r]...)
	}
	path := filepath.Join(dir, configFile)
	if err := os.WriteFile(path+".tmp", all, 0o600); err != nil {
		return nil, fmt.Errorf("saving the configuration: %w", err)
	}
	if err := os.Rename(path+".tmp", path); err != nil {
		return nil, fmt.Errorf("saving the configuration: %w", err)
	}
	return encoded, nil
}

// loadConfig reads the saved configuration. It returns nil if there is none.
func loadConfig(dir string) ([]*pb.Resource, error) {
	b, err := os.ReadFile(filepath.Join(dir, configFile))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("loading the configuration: %w", err)
	}
	var d pb.ConfigDelta
	if err := proto.Unmarshal(b, &d); err != nil {
		return nil, fmt.Errorf("loading the configuration: %w", err)
	}
	return d.Upserts, nil
}
