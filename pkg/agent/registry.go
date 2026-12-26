//go:build linux

package agent

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"

	pb "github.com/isochore/rhodamine/api/proto/v1alpha1"
	"github.com/isochore/rhodamine/pkg/configstream"
	"github.com/isochore/rhodamine/pkg/datapath"
	"github.com/isochore/rhodamine/pkg/lattice"
)

const (
	podPrefix    = "pod/"
	orphanPrefix = "orphan/"

	// echoTimeout limits the wait for the wire proxy.
	echoTimeout = 3 * time.Second
	// policyGrace keeps a policy set after its last use, for connections that
	// are between the kernel and the wire proxy.
	policyGrace = 30 * time.Second
	// maxNamespaceEntries limits the rules of the policy sets of one namespace, with the
	// old ones. Fast changes of one namespace could otherwise fill the map of the node.
	// It is 2 * policy.MaxEntries, but the import would make the agent 9 MB larger.
	maxNamespaceEntries = 1 << 17
	// goneGrace reserves the label slot of a pod without a cgroup, because the
	// kubelet can make the cgroup of the same pod again.
	goneGrace = time.Minute
)

// registry is the state of the pods on this node. Agent.mu protects it.
type registry struct {
	config       *config // nil before the first configuration
	pods         map[string]*pod
	policies     map[string]*policy // by resource name
	peers        map[netip.Addr]datapath.Peer
	geneveKeys   map[uint32]datapath.GeneveKey // nil = not known
	geneveLink   int                           // the device that has the programs, or 0
	linksChanged bool                          // a Geneve device appeared or disappeared
	dictionary   *pb.Dictionary                // the one that the live labels use
	generation   uint64
	nextPolicy   uint32
	view         map[string]*pb.Resource // for the wire proxy; nil before the first configuration
	dirty        bool                    // the saved configuration is old
	encoded      map[*pb.Resource][]byte // of the saved configuration
}

type policy struct {
	id       uint32
	resource *pb.Resource      // nil for a set that only the kernel maps have
	bits     map[string]uint32 // dictionary of the rules; nil if it is not known
	unused   time.Time
}

type pod struct {
	uid      string
	cgroup   podCgroup
	sandbox  sandbox
	stopped  bool                 // the runtime can give the addresses of the sandbox to another pod
	history  *pb.ContainerHistory // never changes in place
	known    bool                 // the history includes all containers
	starts   uint64               // number of the cgroups of new containers
	seen     time.Time
	gone     time.Time // when the cgroup disappeared
	released bool      // the wire proxy does not use the slot
	stale    []uint64  // removed cgroups that are still in the pods map

	slot       uint32 // 0 = none
	joined     lattice.Label
	volumes    map[string]lattice.Label
	bounds     map[string]datapath.Bounds // by claim; nil = the kernel can have others
	hidden     datapath.Bounds            // of the claims whose files the kernel does not see
	registered bool
	entry      datapath.Pod
	steered    steering
	pending    uint32 // policy set that waits for the wire proxy
	policyErr  string // why the pod does not have the policy set of the configuration

	resource  *pb.Resource
	echo      uint64
	waitSince time.Time
	late      bool
	sent      bool // the controller sent the configuration of this pod
	attestErr string
}

// steering is the namespace that sends inbound connections to the wire proxy.
type steering struct {
	netns      string
	allClients bool
	border     bool // the programs of the border do this
}

func (p *pod) name() string { return podPrefix + p.uid }

// leave ends the registration of the current cgroup. The slot and its label stay.
func (p *pod) leave() {
	if p.slot != 0 {
		p.stale = append(p.stale, p.cgroup.id)
	}
	p.registered, p.entry, p.volumes, p.bounds, p.sandbox, p.pending = false, datapath.Pod{}, nil, nil, sandbox{}, 0
	p.known = false
}

func (r *registry) resetEchoes() {
	for _, p := range r.pods {
		p.echo = 0
	}
}

// echo records that the wire proxy applied a pod resource. An echo of an older
// generation must not release a newer change.
func (r *registry) echo(name string, generation uint64) bool {
	p := r.pods[strings.TrimPrefix(name, podPrefix)]
	if p == nil || p.resource == nil || p.resource.GetPod().Generation != generation {
		return false
	}
	p.echo = generation
	return true
}

// release records that the wire proxy does not use the slot of a removed pod.
func (r *registry) release(name string) bool {
	p := r.pods[strings.TrimPrefix(name, podPrefix)]
	if p == nil || p.gone.IsZero() {
		return false
	}
	p.released = true
	return true
}

// sandboxes returns the UIDs of the pods with a border. The controller shows a pod that is not
// in the list as not confined.
func (r *registry) sandboxes() []string {
	var uids []string
	for _, p := range r.pods {
		if p.sandbox.border {
			uids = append(uids, p.uid)
		}
	}
	slices.Sort(uids)
	return uids[:min(len(uids), configstream.MaxSandboxes)]
}

// retiredNames returns the removed pods that the wire proxy has not released.
func (r *registry) retiredNames() []string {
	var names []string
	for _, p := range r.pods {
		if !p.gone.IsZero() && !p.released {
			names = append(names, p.name())
		}
	}
	return names
}

// fail reports an operation that the next reconcile does again.
func (a *Agent) fail(operation string, err error, args ...any) {
	a.metrics.errors.WithLabelValues(operation).Inc()
	a.log.Error("the "+operation+" operation failed", append(args, "error", err)...)
}

// reconcile brings the kernel and the wire proxy to the wanted state. It
// returns the time until the next run.
func (a *Agent) reconcile(ctx context.Context, now time.Time) time.Duration {
	a.mu.Lock()
	defer a.mu.Unlock()
	r := &a.registry
	next := idleInterval
	for _, p := range r.pods {
		if !p.known {
			a.endAttestation(p)
		}
	}
	if r.config != nil {
		// Without the new bits, a label looks lower to the new rules.
		if err := a.syncDictionary(); err != nil {
			a.fail("dictionary", err)
			return time.Second
		}
		// Peers come before pods, because traffic to an unknown peer loses its
		// label. For the same reason, an address of a removed pod changes here,
		// before its pod entry goes away.
		a.syncPeers()
		a.syncGeneve()
	}
	for _, p := range r.pods {
		if err := a.unregister(p); err != nil {
			a.fail("unregister", err, "uid", p.uid)
			next = min(next, time.Second)
			continue
		}
		if !p.gone.IsZero() {
			if now.Sub(p.gone) >= goneGrace && (p.slot == 0 || p.released) {
				delete(r.pods, p.uid)
				r.dirty = true
			}
			continue
		}
		if !a.syncPod(ctx, p, now) {
			since := p.seen
			if !p.waitSince.IsZero() {
				since = p.waitSince
			}
			next = min(next, max(pendingInterval, now.Sub(since)/10))
		}
	}
	// A pod can also get the label of a pod that ended.
	for _, p := range r.pods {
		a.reportUnlimited(ctx, p)
	}
	if r.config == nil {
		return next
	}
	// The pods of this node that are new or gone change their entries.
	a.syncPeers()
	a.collectPolicies(now)
	a.buildView()
	if a.wire != nil {
		a.wire.notify()
	}
	// The saved configuration does not have the old bits of a policy set, so a
	// restart must find the old dictionary.
	if r.dirty && !r.hasOldBits() {
		if err := a.save(); err != nil {
			a.fail("save", err)
		} else {
			r.dirty = false
		}
	}
	return next
}

// syncDictionary adds the new bit of each moved compartment to the live labels.
// A pod can join old bits until it leaves its old policy set, so apply does the
// same for the set of the pod.
func (a *Agent) syncDictionary() error {
	r := &a.registry
	d, old := r.config.dictionary, r.dictionary.GetBits()
	if r.dictionary == nil {
		old = d.GetPreviousBits()
	}
	// The earlier passes wrote these sets.
	for _, set := range r.policies {
		if set.resource != nil && set.bits == nil {
			set.bits = old
		}
	}
	if d == nil || d == r.dictionary {
		return nil
	}
	if r.dictionary == nil || d.Epoch > r.dictionary.Epoch {
		if moved := movedBits(old, d.Bits); moved != nil {
			a.log.Info("compartments moved or disappeared", "epoch", d.Epoch, "moved", len(moved))
			if err := a.datapath.MoveCompartments(moved); err != nil {
				return err
			}
		}
	}
	r.dictionary = d
	return nil
}

// moved returns the compartments whose bit changed after the agent wrote a policy
// set, or nil.
func (r *registry) moved(id uint32) map[uint32]uint32 {
	for _, set := range r.policies {
		if set.id == id {
			return movedBits(set.bits, r.dictionary.GetBits())
		}
	}
	return nil
}

func (r *registry) hasOldBits() bool {
	for _, p := range r.pods {
		if p.registered && r.moved(p.entry.Policy) != nil {
			return true
		}
	}
	return false
}

// currentBits maps the compartments of a policy set to the current dictionary. The
// result is nil if the set has the current bits. This also applies to a set that
// only the kernel maps have: an earlier agent wrote it while compartments moved,
// because the agent does not save its state at that time.
func (r *registry) currentBits(id uint32) map[uint32]uint32 {
	current := r.dictionary.GetBits()
	for _, set := range r.policies {
		if set.id == id && set.bits != nil && !maps.Equal(set.bits, current) {
			return commonBits(set.bits, current)
		}
	}
	return nil
}

// syncPeers writes the addresses of all governed pods and of their Services. An
// address can move between a pod of this node and a pod of a different node in any
// order, so the comparison has the complete entry.
func (a *Agent) syncPeers() {
	r := &a.registry
	wanted := make(map[netip.Addr]datapath.Peer, len(r.config.peers))
	add := func(ip string, p datapath.Peer) {
		addr, err := netip.ParseAddr(ip)
		if err != nil {
			a.fail("peer", err)
			return
		}
		wanted[addr.Unmap()] = p
	}
	addLocal := func(stopped bool) {
		for _, p := range r.pods {
			if p.stopped == stopped && p.gone.IsZero() && p.registered && p.entry.Policy != 0 && !p.sandbox.hostNetwork {
				for _, ip := range p.sandbox.ips {
					add(ip, datapath.Peer{Slot: p.slot})
				}
			}
		}
	}
	// If an address has more than one owner, the last one here is correct.
	for _, s := range r.config.services {
		for _, ip := range s.ClusterIps {
			add(ip, datapath.Peer{Service: true, Geneve: slices.Contains(s.GeneveIps, ip)})
		}
	}
	addLocal(true)
	for ip, p := range r.config.peers {
		add(ip, datapath.Peer{Geneve: p.Geneve})
	}
	addLocal(false)
	for addr, p := range wanted {
		if err := a.setPeer(addr, p); err != nil {
			a.fail("peer", err, "address", addr)
		}
	}
	for addr := range r.peers {
		if _, ok := wanted[addr]; ok {
			continue
		}
		if err := a.datapath.DeletePeer(addr); err != nil {
			a.fail("peer", err, "address", addr)
			continue
		}
		delete(r.peers, addr)
	}
}

// setPeer replaces the entry of an address in one step, so that the address
// never looks ungoverned.
func (a *Agent) setPeer(addr netip.Addr, p datapath.Peer) error {
	if current, ok := a.registry.peers[addr]; ok && current == p {
		return nil
	}
	var err error
	switch {
	case p.Slot != 0:
		err = a.datapath.SetLocalPeer(addr, p.Slot)
	case p.Service:
		err = a.datapath.SetService(addr, p.Geneve)
	default:
		err = a.datapath.SetPeer(addr, p.Geneve)
	}
	if err != nil {
		return err
	}
	a.registry.peers[addr] = p
	return nil
}

// unregister removes the kernel state of the removed cgroups of a pod.
func (a *Agent) unregister(p *pod) error {
	if len(p.stale) == 0 {
		return nil
	}
	if err := a.steer(p, steering{}); err != nil {
		return err
	}
	for len(p.stale) > 0 {
		if err := a.datapath.DeletePod(p.stale[0]); err != nil {
			return err
		}
		p.stale = p.stale[1:]
	}
	// The kernel side also removed each peer with this slot.
	for addr, peer := range a.registry.peers {
		if peer.Slot == p.slot {
			delete(a.registry.peers, addr)
		}
	}
	return nil
}

// syncPod brings one pod to the wanted state. The result is false if the pod
// waits for something.
func (a *Agent) syncPod(ctx context.Context, p *pod, now time.Time) bool {
	r := &a.registry
	var want *pb.Pod
	if p.sandbox.uid == "" {
		want = a.starting(p)
	} else {
		// Without the ID of the sandbox, the runtime did not tell this agent yet if the pod is static.
		expected := p.sandbox.id == "" || now.Sub(p.seen) < unknownPodDelay && (a.connected || now.Sub(a.lost) < unknownPodDelay)
		want = r.config.resolve(&p.sandbox, a.opts.BootstrapNamespaces, expected)
		p.sent = p.sent || r.config != nil && r.config.own(&p.sandbox) != nil
	}
	digests := a.attest(p, want)
	if want == nil {
		return p.registered
	}
	log := a.log.With("namespace", want.Namespace, "pod", want.Name)
	want = a.loadPolicy(p, want)
	if want == nil {
		return false
	}
	if err := a.prepare(p, want); err != nil {
		a.fail("register", err, "namespace", want.Namespace, "pod", want.Name)
		return false
	}
	set := r.policies[want.PolicySet]
	entry := datapath.Pod{Slot: p.slot}
	var steer steering
	if set != nil {
		entry.Policy, entry.NodeNetns = set.id, p.sandbox.nodeNetns
		entry.Flags = podFlags(set.resource.GetPolicySet())
		steer = p.steering(entry.Flags)
	}
	if p.sandbox.border {
		entry.Flags = entry.Flags&^datapath.TaskScope | datapath.Sandbox
	}
	if !p.registered && set != nil {
		if err := a.hold(ctx, p, want, entry); err != nil {
			a.fail("register", err, "namespace", want.Namespace, "pod", want.Name)
			return false
		}
	}
	if p.sandbox.uid == "" {
		return false
	}
	if err := a.changeScope(p, entry.Flags); err != nil {
		a.fail("register", err, "namespace", want.Namespace, "pod", want.Name)
		return false
	}
	a.describe(p, want, digests)
	known := want.Binding == "" || p.known
	if entry.Flags&joinedTasks == datapath.TaskScope && p.entry.Flags&joinedTasks == joinedTasks && !a.echoed(p) {
		entry.Flags |= joinedTasks
	}
	if p.registered && p.entry == entry && p.steered == steer {
		p.waitSince, p.late, p.pending = time.Time{}, false, 0
		return known
	}
	p.pending = entry.Policy
	if set != nil && !a.confirmed(ctx, p, now, log) {
		return false
	}
	err := a.apply(p, entry, steer)
	if err == nil {
		err = a.syncGuards(p, want, false)
	}
	if err != nil {
		a.fail("register", err, "namespace", want.Namespace, "pod", want.Name)
		return false
	}
	log.Info("the pod is registered", "policy_set", want.PolicySet, "slot", p.slot)
	p.waitSince, p.late, p.pending = time.Time{}, false, 0
	return known
}

// steering returns the steering of a pod with a policy set.
func (p *pod) steering(flags uint32) steering {
	if p.sandbox.hostNetwork {
		return steering{}
	}
	return steering{netns: p.sandbox.netns, allClients: flags&datapath.LeaseScope != 0, border: p.sandbox.border}
}

// attest compares a pod with its binding, and returns nil if the pod is not a declassifier. The
// old attestation ends immediately, because each later step for the pod can fail.
func (a *Agent) attest(p *pod, want *pb.Pod) []string {
	r := &a.registry
	var matched []string
	switch {
	case want == nil:
		if p.resource.GetPod().GetAttested() {
			a.log.Warn("the declassifier is not attested", "namespace", p.sandbox.namespace, "pod", p.sandbox.name,
				"reason", "the pod has no valid configuration")
		}
	case want.Binding != "" && p.known:
		var err error
		reason := ""
		if matched, err = attest(r.config.bindings[want.Binding], want, r.config.settings.GetTrustDomain(), p.history); err != nil {
			reason = err.Error()
		}
		if reason != "" && reason != p.attestErr {
			a.log.Warn("the declassifier is not attested", "namespace", want.Namespace, "pod", want.Name,
				"binding", want.Binding, "reason", reason)
		}
		p.attestErr = reason
	}
	if matched == nil {
		a.endAttestation(p)
	}
	return matched
}

// endAttestation tells the wire proxy that the program of a pod is not known. It does not wait
// for the end of the reconcile, which an error can prevent.
func (a *Agent) endAttestation(p *pod) {
	r := &a.registry
	if !p.resource.GetPod().GetAttested() {
		return
	}
	v := proto.CloneOf(p.resource.GetPod())
	r.generation++
	v.Attested, v.ImageDigests, v.Generation = false, nil, r.generation
	p.resource, r.dirty = &pb.Resource{Name: p.name(), Kind: &pb.Resource_Pod{Pod: v}}, true
	if r.view[p.name()] != nil {
		r.view[p.name()] = p.resource
		if a.wire != nil {
			a.wire.notify()
		}
	}
}

// starting returns the configuration of a new pod that has no sandbox in the list of
// the runtime yet. That list gets a sandbox after its network is complete, and the
// containers can start immediately after that. The cgroup of the sandbox appears
// earlier, and the kubelet mounts all volumes before it makes the sandbox.
func (a *Agent) starting(p *pod) *pb.Pod {
	if p.registered || a.registry.config == nil {
		return nil
	}
	want := a.registry.config.pods[p.uid]
	if want == nil || want.PolicySet == "" || !hasChild(p.cgroup.path) {
		return nil
	}
	return want
}

// hold lets the kernel see the files that a new pod opens before the pod has a
// network. A container that exists at this time could have opened a file before, so
// the pod gets the labels directly. The state of the container is not sufficient,
// because the runtime changes it some time after the process starts.
func (a *Agent) hold(ctx context.Context, p *pod, want *pb.Pod, entry datapath.Pod) error {
	entry.Flags |= datapath.Pending
	if p.entry == entry {
		return nil
	}
	if err := a.datapath.SetPod(p.cgroup.id, entry); err != nil {
		return err
	}
	if p.entry == (datapath.Pod{}) && len(p.volumes)+len(p.bounds) > 0 {
		containers, err := a.runtime.containers(ctx, p.uid)
		if err != nil {
			a.fail("containers", err, "uid", p.uid)
		}
		if len(containers) > 0 || err != nil {
			for _, label := range p.volumes {
				a.datapath.Join(p.slot, label)
			}
			if err := a.syncGuards(p, want, true); err != nil {
				return err
			}
		}
	}
	p.entry = entry
	return nil
}

// joinedTasks keeps the label of each process and gives each new label to the pod.
const joinedTasks = datapath.TaskScope | datapath.TaskJoin

// changeScope runs before the wire proxy gets the policy set of a registered pod
// that enters or leaves TaskScope. The proxy and the kernel do not change at the
// same time, so until the end of the change the labels of the processes are also in
// the label of the pod.
func (a *Agent) changeScope(p *pod, flags uint32) error {
	if !p.registered || (p.entry.Flags^flags)&datapath.TaskScope == 0 {
		return nil
	}
	between := p.entry
	between.Flags &= datapath.Closed
	if flags&datapath.TaskScope != 0 {
		between.Flags |= joinedTasks
	}
	if err := a.datapath.SetPod(p.cgroup.id, between); err != nil {
		return err
	}
	p.entry = between
	return nil
}

// loadPolicy writes the policy set of a pod. If this is not possible, a registered pod
// continues with its last set, and a new pod waits. Neither keeps a set that it did not
// use yet, because the next attempt can need its space. The result is nil if the pod
// must stay as it is.
func (a *Agent) loadPolicy(p *pod, want *pb.Pod) *pb.Pod {
	r := &a.registry
	var err error
	if want.PolicySet != "" && r.policies[want.PolicySet] == nil {
		err = a.writePolicy(want)
	}
	if err == nil {
		p.policyErr = ""
		return want
	}
	if reason := err.Error(); reason != p.policyErr {
		p.policyErr = reason
		a.fail("policy", err, "namespace", want.Namespace, "pod", want.Name, "registered", p.registered)
	} else {
		a.metrics.errors.WithLabelValues("policy").Inc()
	}
	if !p.registered {
		if p.entry.Policy != 0 {
			p.leave()
			p.resource = nil
		}
		return nil
	}
	last := ""
	for name, set := range r.policies {
		if set.id == p.entry.Policy && set.resource != nil {
			last = name
		}
	}
	if last == "" && p.entry.Policy != 0 {
		return nil
	}
	want = proto.CloneOf(want)
	want.PolicySet = last
	return want
}

// prepare writes the label of a pod and the rules from DNS answers. This happens before
// the wire proxy gets the pod, because the proxy reads the same maps.
func (a *Agent) prepare(p *pod, want *pb.Pod) error {
	r := &a.registry
	if p.slot == 0 {
		if err := a.allocate(p); err != nil {
			return err
		}
	}
	initial, err := lattice.LabelFromProto(want.Initial)
	if err != nil {
		return err
	}
	if joined := p.joined.Join(initial); joined != p.joined {
		a.datapath.Join(p.slot, initial)
		p.joined = joined
	}
	if want.PolicySet == "" {
		return a.syncGuards(p, want, false)
	}
	set := r.policies[want.PolicySet]
	if old := p.entry.Policy; p.registered && old != 0 && old != set.id && p.pending != set.id {
		if err := a.datapath.CopyFQDN(old, set.id, r.currentBits(old)); err != nil {
			return err
		}
	}
	if err := a.syncVolumes(p, want); err != nil {
		return err
	}
	if p.registered && p.entry.Policy != set.id {
		return nil // The kernel still reports events with the rules of the old set.
	}
	return a.syncGuards(p, want, false)
}

func (a *Agent) allocate(p *pod) error {
	used := make(map[uint32]bool, len(a.registry.pods))
	for _, other := range a.registry.pods {
		used[other.slot] = true
	}
	for slot := uint32(1); slot < maxPods; slot++ {
		if !used[slot] {
			a.datapath.Reset(slot)
			p.slot, p.joined = slot, lattice.Bottom
			return nil
		}
	}
	return fmt.Errorf("all %d label slots are in use", maxPods-1)
}

func (a *Agent) writePolicy(want *pb.Pod) error {
	r, name := &a.registry, want.PolicySet
	source := r.config.policies[name]
	if source == nil {
		return fmt.Errorf("policy set %s is not in the configuration", name)
	}
	entries := len(source.Prefixes)
	for _, set := range r.policies {
		// All policies of a set are in the namespace of its pods.
		s := set.resource.GetPolicySet()
		if len(s.GetPolicies()) > 0 && strings.HasPrefix(s.Policies[0], want.Namespace+"/") {
			entries += len(s.Prefixes)
		}
	}
	if entries > maxNamespaceEntries {
		return fmt.Errorf("policy set %s has no space: the current and the old policy sets of the namespace would have %d entries, and %d is the limit", name, entries, maxNamespaceEntries)
	}
	set := proto.CloneOf(source)
	set.KernelId = r.nextPolicy + 1
	a.limitScope(set)
	if err := a.datapath.WritePolicy(set.KernelId, set); err != nil {
		return fmt.Errorf("writing policy set %s: %w", name, err)
	}
	r.nextPolicy = set.KernelId
	r.policies[name] = &policy{id: set.KernelId, resource: &pb.Resource{Name: name, Kind: &pb.Resource_PolicySet{PolicySet: set}}}
	r.dirty = true
	return nil
}

// syncVolumes sets the label that the first open of a volume adds. The label
// goes directly to the pod if the kernel can miss that open, if the pod could
// have read the volume before, or if the device already has a different label. The node
// does not see each open in a sandbox.
func (a *Agent) syncVolumes(p *pod, want *pb.Pod) error {
	var devices map[string]uint64
	for name, l := range want.Volumes {
		label, err := lattice.LabelFromProto(l)
		if err != nil {
			return err
		}
		if old, ok := p.volumes[name]; ok && old == label {
			continue
		}
		if devices == nil && p.entry == (datapath.Pod{}) && !p.sandbox.border && a.caps.Hooks != datapath.HooksNone && !a.caps.SkipsHooks {
			if devices, err = volumeDevices(a.opts.KubeletDir, p.uid); err != nil {
				return err
			}
		}
		dev, visible := devices[name]
		if visible {
			err := a.datapath.SetVolume(p.cgroup.id, dev, label)
			if err != nil && !errors.Is(err, datapath.ErrOtherLabel) {
				return fmt.Errorf("labeling volume %s: %w", name, err)
			}
			visible = err == nil
		}
		if !visible {
			a.datapath.Join(p.slot, label)
		}
		if p.volumes == nil {
			p.volumes = map[string]lattice.Label{}
		}
		p.volumes[name] = label
	}
	return nil
}

// describe updates the resource for the wire proxy. digests is nil if the pod is not attested.
func (a *Agent) describe(p *pod, want *pb.Pod, digests []string) {
	r := &a.registry
	v := proto.CloneOf(want)
	v.Uid, v.Slot, v.CgroupId = p.uid, p.slot, p.cgroup.id
	v.NetnsPath, v.HostNetwork, v.Sandbox = p.sandbox.netns, p.sandbox.hostNetwork, p.sandbox.border
	if !v.HostNetwork {
		v.Ips = p.sandbox.ips
	}
	v.Attested, v.ImageDigests, v.History = digests != nil, digests, p.history
	if old := p.resource.GetPod(); old != nil {
		v.Generation = old.Generation
		if proto.Equal(old, v) {
			return
		}
	}
	r.generation++
	v.Generation = r.generation
	p.resource, r.dirty = &pb.Resource{Name: p.name(), Kind: &pb.Resource_Pod{Pod: v}}, true
}

// limitScope replaces TaskScope with SandboxScope if the kernel does not support it. The wire
// proxy must know this, because the kernel then gives it no label of a process.
func (a *Agent) limitScope(set *pb.PolicySet) {
	if set.Granularity == pb.Granularity_GRANULARITY_TASK && (!a.caps.TaskScope || a.caps.SkipsHooks) {
		set.Granularity = pb.Granularity_GRANULARITY_SANDBOX
	}
}

func podFlags(set *pb.PolicySet) uint32 {
	var flags uint32
	if slices.ContainsFunc(set.GetRules(), func(r *pb.Rule) bool {
		return r.GetOpaqueEnforce().GetClosed() || r.GetOpaqueAudit().GetClosed()
	}) {
		flags = datapath.Closed
	}
	switch set.GetGranularity() {
	case pb.Granularity_GRANULARITY_LEASE:
		flags |= datapath.LeaseScope
	case pb.Granularity_GRANULARITY_TASK:
		flags |= datapath.TaskScope
	}
	return flags
}

func (a *Agent) echoed(p *pod) bool {
	return a.wire != nil && p.echo == p.resource.GetPod().Generation
}

// confirmed reports whether the kernel can use the new entry of a governed pod.
// A registered pod does not wait longer than echoTimeout, because the wire proxy
// must not delay a new policy. In Block mode a new pod waits without a limit,
// because it has no network until then.
func (a *Agent) confirmed(ctx context.Context, p *pod, now time.Time, log *slog.Logger) bool {
	if a.echoed(p) {
		return true
	}
	if p.waitSince.IsZero() {
		p.waitSince = now
	}
	timeout := now.Sub(p.waitSince) >= echoTimeout
	if timeout && !p.late {
		p.late = true
		a.metrics.echoTimeouts.Inc()
		log.Warn("the wire proxy did not confirm the pod", "attached", a.wire != nil, "registered", p.registered)
		if !p.registered && a.opts.BlockUnregistered {
			a.events.add(ctx, &pb.Event{
				Kind: pb.Event_KIND_UNREGISTERED, Blocked: true,
				PodUid: p.uid, Namespace: p.sandbox.namespace, Pod: p.sandbox.name,
				Reason: "the pod has no network because the wire proxy did not confirm it",
			})
		}
	}
	if p.registered {
		return a.wire == nil || timeout
	}
	return !a.opts.BlockUnregistered
}

// apply changes the entry of a pod in the kernel.
func (a *Agent) apply(p *pod, entry datapath.Pod, steer steering) error {
	if p.steered != steer {
		if err := a.steer(p, steer); err != nil {
			return err
		}
	}
	old := p.entry.Policy
	// DNS answers can arrive between the first copy and this change.
	if p.registered && old != 0 && entry.Policy != 0 && old != entry.Policy {
		if err := a.datapath.CopyFQDN(old, entry.Policy, a.registry.currentBits(old)); err != nil {
			return err
		}
	}
	// The kernel finds the labels of direct packets with the address of the pod, so a new
	// pod gets no network without it. A pod that has a network must get its guards.
	var addressErr error
	if entry.Policy != 0 && !p.sandbox.hostNetwork && !p.stopped {
		addressErr = a.setAddresses(p)
	}
	if addressErr != nil && !p.registered {
		return addressErr
	}
	if err := a.datapath.SetPod(p.cgroup.id, entry); err != nil {
		return err
	}
	if moved := a.registry.moved(old); moved != nil && old != entry.Policy {
		if err := a.datapath.MoveCompartments(moved); err != nil {
			return err
		}
	}
	p.registered, p.entry = true, entry
	return addressErr
}

func (a *Agent) setAddresses(p *pod) error {
	for _, ip := range p.sandbox.ips {
		addr, err := netip.ParseAddr(ip)
		if err != nil {
			return fmt.Errorf("reading the address of the pod: %w", err)
		}
		if err := a.setPeer(addr.Unmap(), datapath.Peer{Slot: p.slot}); err != nil {
			return err
		}
	}
	return nil
}

func (a *Agent) steer(p *pod, to steering) error {
	if p.steered.netns != "" && p.steered.netns != to.netns {
		if err := a.datapath.DetachNetns(p.steered.netns); err != nil {
			return err
		}
		p.steered = steering{}
	}
	if to.netns != "" && !to.border {
		if err := a.datapath.AttachNetns(to.netns, to.allClients); err != nil {
			return err
		}
	}
	if to.netns != "" && a.opts.ReuseTimeWaitPorts {
		if err := datapath.ReuseTimeWaitPorts(to.netns); err != nil {
			a.log.Warn("the pod does not use ports in TIME_WAIT again, which limits its new connections",
				"namespace", p.sandbox.namespace, "pod", p.sandbox.name, "error", err)
		}
	}
	p.steered = to
	return nil
}

func (a *Agent) collectPolicies(now time.Time) {
	r := &a.registry
	used := map[uint32]bool{}
	for _, p := range r.pods {
		used[p.pending], used[p.entry.Policy] = true, true
	}
	for name, set := range r.policies {
		switch {
		case used[set.id]:
			set.unused = time.Time{}
		case set.unused.IsZero():
			set.unused = now
		case now.Sub(set.unused) >= policyGrace:
			if err := a.datapath.DeletePolicy(set.id); err != nil {
				a.fail("policy", err, "policy_set", name)
				continue
			}
			delete(r.policies, name)
			r.dirty = true
		}
	}
}

// buildView selects the resources of the wire proxy. A resource that did not
// change keeps its pointer.
func (a *Agent) buildView() {
	r := &a.registry
	view := make(map[string]*pb.Resource, len(r.config.resources))
	for name, res := range r.config.resources {
		switch res.Kind.(type) {
		case *pb.Resource_Pod, *pb.Resource_PolicySet, *pb.Resource_NamespaceDefault, *pb.Resource_GeneveKey:
		default:
			view[name] = res
		}
	}
	for name, set := range r.policies {
		if set.resource != nil {
			view[name] = set.resource
		}
	}
	for _, p := range r.pods {
		if p.resource != nil {
			view[p.name()] = p.resource
		}
	}
	r.view = view
}
