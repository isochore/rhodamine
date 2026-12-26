//go:build linux

package agent

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	pb "github.com/isochore/rhodamine/api/proto/v1alpha1"
	"github.com/isochore/rhodamine/pkg/datapath"
	"github.com/isochore/rhodamine/pkg/lattice"
)

// recover reads the state that an earlier agent left in the pinned maps and in
// the saved configuration, and registers the pod of the agent itself.
func (a *Agent) recover() error {
	entries, err := a.datapath.Pods()
	if err != nil {
		return fmt.Errorf("recovering pods: %w", err)
	}
	policies, err := a.datapath.Policies()
	if err != nil {
		return fmt.Errorf("recovering policy sets: %w", err)
	}
	peers, err := a.datapath.Peers()
	if err != nil {
		return fmt.Errorf("recovering peers: %w", err)
	}
	now := time.Now()
	r := &a.registry
	r.pods, r.policies, r.peers = map[string]*pod{}, map[string]*policy{}, peers
	r.linksChanged = true
	r.generation = uint64(now.UnixNano())

	saved, err := loadConfig(a.opts.StateDir)
	if err != nil {
		a.log.Error("the saved configuration is not usable", "error", err)
	}
	known := map[uint32]bool{}
	if saved != nil {
		if err := a.recoverConfig(saved, entries, policies, known); err != nil {
			return err
		}
	}
	for _, id := range policies {
		r.nextPolicy = max(r.nextPolicy, id)
		if !known[id] {
			r.policies[orphanPrefix+strconv.FormatUint(uint64(id), 10)] = &policy{id: id}
		}
	}

	cgroups, _, err := scanPods(a.kubepods)
	if err != nil {
		return err
	}
	owner := make(map[uint64]string, len(cgroups))
	for uid, c := range cgroups {
		owner[c.id] = uid
	}
	for _, p := range r.pods {
		delete(entries, p.cgroup.id)
	}
	for id, entry := range entries {
		p := &pod{uid: owner[id], cgroup: podCgroup{id: id}, seen: now, slot: entry.Slot, joined: lattice.Bottom}
		if entry.Flags&datapath.Pending == 0 {
			p.registered, p.entry = true, entry
		}
		if p.uid == "" || r.pods[p.uid] != nil {
			p.uid, p.gone = "cgroup-"+strconv.FormatUint(id, 10), now
			p.leave()
		}
		r.pods[p.uid] = p
	}
	for _, res := range saved {
		local := res.GetPod()
		if p := r.pods[local.GetUid()]; p != nil && strings.HasPrefix(res.Name, localPrefix) {
			p.history = local.History
		}
	}
	return a.registerSelf(cgroups, now)
}

func (a *Agent) recoverConfig(saved []*pb.Resource, entries map[uint64]datapath.Pod, inKernel []uint32, known map[uint32]bool) error {
	r := &a.registry
	resources := map[string]*pb.Resource{}
	used := make(map[uint32]bool, len(entries))
	for _, e := range entries {
		used[e.Slot] = true
	}
	for _, res := range saved {
		local := res.GetPod()
		if !strings.HasPrefix(res.Name, localPrefix) || local == nil {
			resources[res.Name] = res
			continue
		}
		r.generation = max(r.generation, local.Generation)
		entry, ok := entries[local.CgroupId]
		if !ok && !used[local.Slot] {
			// Only the slot and its label are left of this pod.
			r.pods[local.Uid] = &pod{uid: local.Uid, slot: local.Slot, joined: lattice.Bottom, seen: time.Now(), gone: time.Now()}
		}
		if !ok || entry.Slot != local.Slot || entry.Flags&datapath.Pending != 0 {
			continue
		}
		p, err := recoverPod(local, entry)
		if err != nil {
			return err
		}
		p.sandbox.border = a.hasSandboxes() && entry.Flags&datapath.Sandbox != 0
		r.pods[p.uid] = p
		// This also puts the new program into the pinned link.
		if entry.Policy != 0 && !local.HostNetwork {
			if err := a.steer(p, p.steering(entry.Flags)); err != nil {
				a.fail("steer", err, "namespace", local.Namespace, "pod", local.Name)
			}
		}
	}
	for name, res := range resources {
		set := res.GetPolicySet()
		if set == nil || set.KernelId == 0 {
			continue
		}
		a.limitScope(set)
		// The kernel maps are empty after a change of their layout.
		if !slices.Contains(inKernel, set.KernelId) {
			if err := a.datapath.WritePolicy(set.KernelId, set); err != nil {
				return fmt.Errorf("recovering policy set %s: %w", name, err)
			}
		}
		known[set.KernelId] = true
		r.nextPolicy = max(r.nextPolicy, set.KernelId)
		r.policies[name] = &policy{id: set.KernelId, resource: res}
	}
	r.config = newConfig(resources)
	r.dictionary = r.config.dictionary
	a.events.settings.Store(r.config.settings)
	return nil
}

func recoverPod(local *pb.Pod, entry datapath.Pod) (*pod, error) {
	p := &pod{
		uid: local.Uid, cgroup: podCgroup{id: local.CgroupId}, seen: time.Now(),
		slot: entry.Slot, registered: true, entry: entry, volumes: map[string]lattice.Label{},
		joined: lattice.Bottom, // the pins can be newer than the saved configuration
		sandbox: sandbox{
			uid: local.Uid, namespace: local.Namespace, name: local.Name,
			netns: local.NetnsPath, nodeNetns: entry.NodeNetns, ips: local.Ips, hostNetwork: local.HostNetwork,
		},
		resource: &pb.Resource{Name: podPrefix + local.Uid, Kind: &pb.Resource_Pod{Pod: local}},
	}
	if entry.Policy == 0 {
		return p, nil
	}
	for name, l := range local.Volumes {
		var err error
		if p.volumes[name], err = lattice.LabelFromProto(l); err != nil {
			return nil, fmt.Errorf("recovering pod %s: %w", local.Uid, err)
		}
	}
	return p, nil
}

// registerSelf gives the agent a network before its first connection.
func (a *Agent) registerSelf(cgroups map[string]podCgroup, now time.Time) error {
	if a.opts.PodUID == "" {
		return nil
	}
	c, ok := cgroups[a.opts.PodUID]
	if !ok {
		return fmt.Errorf("the agent pod %s has no cgroup below %s", a.opts.PodUID, a.kubepods)
	}
	p := a.registry.pods[a.opts.PodUID]
	if p == nil {
		p = &pod{uid: a.opts.PodUID, cgroup: c, seen: now, joined: lattice.Bottom}
		a.registry.pods[p.uid] = p
	}
	if p.registered {
		return nil
	}
	if err := a.allocate(p); err != nil {
		return err
	}
	entry := datapath.Pod{Slot: p.slot}
	if err := a.datapath.SetPod(c.id, entry); err != nil {
		return fmt.Errorf("registering the agent: %w", err)
	}
	p.registered, p.entry = true, entry
	return nil
}

func (a *Agent) save() error {
	r := &a.registry
	resources := make([]*pb.Resource, 0, len(r.config.resources)+len(r.pods))
	for name, res := range r.config.resources {
		if set := r.policies[name]; set != nil {
			res = set.resource
		}
		resources = append(resources, res)
	}
	for name, set := range r.policies {
		if _, ok := r.config.resources[name]; !ok && set.resource != nil {
			resources = append(resources, set.resource)
		}
	}
	for _, p := range r.pods {
		if p.slot == 0 {
			continue
		}
		local := p.resource.GetPod()
		if local == nil {
			local = &pb.Pod{Uid: p.uid, Slot: p.slot}
		}
		resources = append(resources, &pb.Resource{Name: localPrefix + p.uid, Kind: &pb.Resource_Pod{Pod: local}})
	}
	encoded, err := saveConfig(a.opts.StateDir, resources, r.encoded)
	if err != nil {
		return err
	}
	r.encoded = encoded
	return nil
}
