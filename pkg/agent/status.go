//go:build linux

package agent

import (
	"net/netip"
	"runtime"
	"slices"
	"strconv"
	"strings"

	"github.com/prometheus/client_golang/prometheus"
	"golang.org/x/sys/unix"
	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/isochore/rhodamine/api/proto/v1alpha1"
	"github.com/isochore/rhodamine/pkg/datapath"
	"github.com/isochore/rhodamine/pkg/lattice"
)

type metrics struct {
	errors       *prometheus.CounterVec
	echoTimeouts prometheus.Counter
}

func newMetrics(reg prometheus.Registerer, a *Agent) *metrics {
	m := &metrics{
		errors: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "rhodamine_agent_errors_total", Help: "Operations that failed and that the agent does again.",
		}, []string{"operation"}),
		echoTimeouts: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "rhodamine_agent_wire_confirmation_timeouts_total",
			Help: "Pod changes that the wire proxy did not confirm in 3 seconds.",
		}),
	}
	reg.MustRegister(m.errors, m.echoTimeouts)
	reg.MustRegister(lostEvents(a.datapath.LostEvents), skippedRuns(a.datapath.SkippedRuns))
	gauge := func(name, help string, labels prometheus.Labels, value func() float64) {
		reg.MustRegister(prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: name, Help: help, ConstLabels: labels}, func() float64 {
			a.mu.Lock()
			defer a.mu.Unlock()
			return value()
		}))
	}
	gauge("rhodamine_agent_controller_connected", "1 if the agent has a synced stream to the controller.", nil,
		func() float64 { return float64(btoi(a.connected)) })
	gauge("rhodamine_agent_wire_connected", "1 if the wire proxy is attached.", nil,
		func() float64 { return float64(btoi(a.wire != nil)) })
	gauge("rhodamine_agent_label_slots", "Label slots of the node.", nil,
		func() float64 { return maxPods - 1 })
	for _, state := range []podState{podUngoverned, podGoverned, podWaiting, podRemoved} {
		gauge("rhodamine_agent_pods", "Pods of the node by registration state.", prometheus.Labels{"state": string(state)},
			func() float64 {
				n := 0
				for _, p := range a.registry.pods {
					n += btoi(p.state() == state)
				}
				return float64(n)
			})
	}
	return m
}

type podState string

const (
	podUngoverned podState = "ungoverned"
	podGoverned   podState = "governed"
	podWaiting    podState = "waiting"
	podRemoved    podState = "removed"
)

func (p *pod) state() podState {
	switch {
	case !p.gone.IsZero():
		return podRemoved
	case !p.registered:
		return podWaiting
	case p.entry.Policy == 0:
		return podUngoverned
	default:
		return podGoverned
	}
}

// lostEvents is a counter that the kernel keeps.
type lostEvents func() (uint64, error)

var lostEventsDesc = prometheus.NewDesc("rhodamine_events_lost_total",
	"Events that the kernel could not give to the agent, because the buffer was full.", nil, nil)

func (lostEvents) Describe(ch chan<- *prometheus.Desc) { ch <- lostEventsDesc }

func (f lostEvents) Collect(ch chan<- prometheus.Metric) {
	n, err := f()
	if err != nil {
		ch <- prometheus.NewInvalidMetric(lostEventsDesc, err)
		return
	}
	ch <- prometheus.MustNewConstMetric(lostEventsDesc, prometheus.CounterValue, float64(n))
}

// skippedRuns has a counter of the kernel for each program.
type skippedRuns func() (map[string]uint64, error)

var skippedRunsDesc = prometheus.NewDesc("rhodamine_program_runs_skipped_total",
	"Calls for which the kernel did not run a program, because it preempted a different thread in the same program.", []string{"program"}, nil)

func (skippedRuns) Describe(ch chan<- *prometheus.Desc) { ch <- skippedRunsDesc }

func (f skippedRuns) Collect(ch chan<- prometheus.Metric) {
	programs, err := f()
	if err != nil {
		ch <- prometheus.NewInvalidMetric(skippedRunsDesc, err)
		return
	}
	for name, n := range programs {
		ch <- prometheus.MustNewConstMetric(skippedRunsDesc, prometheus.CounterValue, float64(n), name)
	}
}

// capabilities returns what the node can do now. The caller holds Agent.mu.
func (a *Agent) capabilities() *pb.Capabilities {
	return Capabilities(a.caps, a.registry.geneveLink != 0, a.hasSandboxes())
}

// Capabilities returns the message form of the capabilities of a node.
func Capabilities(c datapath.Capabilities, geneve, sandboxes bool) *pb.Capabilities {
	hooks := map[datapath.Hooks]pb.Capabilities_Hooks{
		datapath.HooksLSM:     pb.Capabilities_HOOKS_LSM,
		datapath.HooksFmodRet: pb.Capabilities_HOOKS_FMOD_RET,
	}
	return &pb.Capabilities{
		Kernel: c.Kernel, Hooks: hooks[c.Hooks], TaskScope: c.TaskScope && !c.SkipsHooks,
		Geneve: geneve && c.Tcx, Sandboxes: sandboxes, Architecture: runtime.GOARCH, SkipsHooks: c.SkipsHooks, SkipsTracing: c.SkipsTracing,
	}
}

func (a *Agent) listPods() *pb.ListPodsResponse {
	a.mu.Lock()
	defer a.mu.Unlock()
	r := &a.registry
	out := &pb.ListPodsResponse{Capabilities: a.capabilities(), ControllerConnected: a.connected, WireConnected: a.wire != nil}
	for _, p := range r.pods {
		if !p.registered || p.resource == nil {
			continue
		}
		e := &pb.ListPodsResponse_Entry{Pod: p.resource.GetPod(), Label: a.datapath.Label(p.slot).Proto()}
		if set := r.policies[e.Pod.PolicySet]; set != nil {
			e.Policies = set.resource.GetPolicySet().Policies
		}
		out.Pods = append(out.Pods, e)
	}
	slices.SortFunc(out.Pods, func(x, y *pb.ListPodsResponse_Entry) int {
		return strings.Compare(x.Pod.Namespace+"/"+x.Pod.Name, y.Pod.Namespace+"/"+y.Pod.Name)
	})
	return out
}

var (
	protocolNames = map[uint8]string{unix.IPPROTO_TCP: "tcp", unix.IPPROTO_UDP: "udp", unix.IPPROTO_ICMP: "icmp", unix.IPPROTO_ICMPV6: "icmpv6", unix.IPPROTO_FRAGMENT: "fragment"}

	eventKinds = map[datapath.EventKind]pb.Event_Kind{
		datapath.EventViolation:    pb.Event_KIND_VIOLATION,
		datapath.EventLabelChange:  pb.Event_KIND_LABEL_CHANGE,
		datapath.EventUnregistered: pb.Event_KIND_UNREGISTERED,
		datapath.EventFailOpen:     pb.Event_KIND_FAIL_OPEN,
		datapath.EventMapFull:      pb.Event_KIND_MAP_FULL,
		datapath.EventUnixStream:   pb.Event_KIND_VIOLATION,
		datapath.EventKey:          pb.Event_KIND_VIOLATION,
	}
)

// kernelEvent adds the names of the pod and of the guards to a kernel event.
func (a *Agent) kernelEvent(e datapath.Event) *pb.Event {
	out := &pb.Event{
		Time: timestamppb.New(e.Time), Kind: eventKinds[e.Kind], Blocked: e.Blocked,
		Label: e.Label.Proto(), Pid: e.PID, Protocol: protocolNames[e.Protocol],
	}
	switch e.Kind {
	case datapath.EventUnixStream:
		out.Reason = "one of the two pods can write to a volume with a guard, so it cannot get a Unix stream from a different pod"
		if a.caps.SkipsTracing {
			out.Reason = "the kernel can skip the programs that follow a Unix stream between two pods"
		}
	case datapath.EventKey:
		out.Reason = "the pod cannot use a kernel key that a different pod or the node made"
	}
	if e.Protocol == unix.IPPROTO_FRAGMENT {
		out.Reason = "a sandbox cannot send or receive the fragments of a packet"
	}
	if e.Protocol != 0 && out.Protocol == "" {
		out.Protocol = strconv.Itoa(int(e.Protocol))
	}
	if e.Remote.IsValid() && !e.Remote.Addr().Unmap().IsUnspecified() {
		out.Destination = netip.AddrPortFrom(e.Remote.Addr().Unmap(), e.Remote.Port()).String()
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, p := range a.registry.pods {
		if p.cgroup.id != e.CgroupID {
			continue
		}
		out.PodUid, out.Namespace, out.Pod = p.uid, p.sandbox.namespace, p.sandbox.name
		set := a.registry.policy(p.entry.Policy)
		if rule := set.rule(e.Rule); rule != nil {
			out.Rules = ruleNames(rule, out.Kind, e.Label)
		}
		// The limit of a pod is for all its volumes, but it has the rule of only one.
		for _, b := range p.bounds {
			if e.Rule != 0 && b.Rule == e.Rule {
				out.Rules = p.claimGuards(set, e.Label)
			}
		}
		break
	}
	return out
}

func (r *registry) policy(id uint32) *policy {
	for _, set := range r.policies {
		if set.id == id {
			return set
		}
	}
	return nil
}

// rule returns nil if the set does not have the rule.
func (s *policy) rule(index uint32) *pb.Rule {
	if s == nil {
		return nil
	}
	if rules := s.resource.GetPolicySet().GetRules(); index > 0 && int(index) <= len(rules) {
		return rules[index-1]
	}
	return nil
}

// ruleNames returns the sources of a label change, or the guards that a label
// does not satisfy.
func ruleNames(rule *pb.Rule, kind pb.Event_Kind, label lattice.Label) []string {
	if kind == pb.Event_KIND_LABEL_CHANGE {
		return rule.Sources
	}
	var names []string
	for _, g := range rule.SinkGuards {
		if bounds, err := lattice.GuardFromProto(g.Bounds); err != nil || !label.Satisfies(bounds) {
			names = append(names, g.Name)
		}
	}
	if len(names) > 0 {
		return names
	}
	// A guard with a credential refuses each label if the traffic avoids the proxy.
	for _, g := range rule.SinkGuards {
		if len(g.CredentialNames) > 0 {
			names = append(names, g.Name)
		}
	}
	return names
}
