// Package policy compiles FlowLatticePolicy objects to the rules that agents and
// gateways apply, and reports faults in policies. It has no Kubernetes client.
package policy

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"math"
	"math/big"
	"math/bits"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"google.golang.org/protobuf/proto"
	"k8s.io/apimachinery/pkg/types"
	netutils "k8s.io/utils/net"

	pb "github.com/isochore/rhodamine/api/proto/v1alpha1"
	"github.com/isochore/rhodamine/api/v1alpha1"
	"github.com/isochore/rhodamine/pkg/lattice"
)

// Limits for one namespace. Without them, a user who can write policies or Services in
// one namespace could stop the configuration of all nodes.
const (
	// MaxEntries is the limit for the entries of the sets that nodes get, with the
	// default set, and also for the sets of the gateways. A node permits two times this
	// number, because it keeps old sets for some time. Its rules map has 262,144.
	MaxEntries = 1 << 16
	// MaxServicePorts is the limit for the pairs of an address and a port of all Services.
	MaxServicePorts = 1 << 16
	// MaxExternalIPs is the limit for the external addresses of all Services, and for the
	// rejected Services of which nodes get the cluster addresses. The peers map of a node
	// has 262,144 addresses.
	MaxExternalIPs = 1 << 12
	// MaxSize is the limit for the policy sets that MaxEntries counts together, and for
	// one Service, in bytes.
	MaxSize = 4 << 20
)

// ErrTooLarge means that a policy set is above a limit.
var ErrTooLarge = errors.New("the policy set is too large")

// externalSource is the name of the default external label in rules and lineage.
const externalSource = "external"

// Input is all data that a policy set depends on.
type Input struct {
	Policies   []*v1alpha1.FlowLatticePolicy
	Dictionary *v1alpha1.CompartmentDictionary // nil = no compartments
	// Services has the Services that References returns. Lint does not report absent
	// Services if the map is nil.
	Services map[types.NamespacedName]Service
	// Claims has the labels of the PersistentVolumeClaims in the namespaces of the
	// policies, and lattice.Bottom for a claim without a label. Only Lint uses it.
	Claims   map[types.NamespacedName]lattice.Label
	Settings Settings
}

// DefaultInternalCIDRs has the private and link-local blocks. The link-local blocks
// have the metadata servers and the DNS caches of nodes.
var DefaultInternalCIDRs = []string{
	"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16", "fc00::/7", "fe80::/10",
}

// Settings are properties of the cluster.
type Settings struct {
	// InternalCIDRs are the addresses that do not get the default external label.
	InternalCIDRs []netip.Prefix
	ClusterDomain string
}

// Name returns the resource name of a policy set. It changes with the content.
func Name(set *pb.PolicySet) (string, error) {
	data, err := proto.MarshalOptions{Deterministic: true}.Marshal(set)
	if err != nil {
		return "", fmt.Errorf("encoding the policy set: %w", err)
	}
	sum := sha256.Sum256(data)
	return "policyset/" + hex.EncodeToString(sum[:16]), nil
}

// Compartments returns the bits of names. known is false if the dictionary does not
// have one of them.
func Compartments(d *v1alpha1.CompartmentDictionary, names []v1alpha1.CompartmentName) (mask uint64, known bool) {
	known = true
	for _, name := range names {
		i := -1
		if d != nil {
			i = slices.IndexFunc(d.Spec.Compartments, func(c v1alpha1.Compartment) bool { return c.Name == name })
		}
		if i < 0 {
			known = false
			continue
		}
		mask |= 1 << (d.Spec.Compartments[i].BitIndex & 63)
	}
	return mask, known
}

// Label returns the label for data from the named source. If a compartment is not
// in the dictionary, the label has all compartments, so that no guard accepts the
// data by mistake.
func Label(d *v1alpha1.CompartmentDictionary, l v1alpha1.LatticeLabel, source string) (lattice.Label, error) {
	mask, known := Compartments(d, l.Compartments)
	if !known {
		mask = math.MaxUint64
	}
	secrecy, errS := tier(l.SecrecyTier)
	integrity, errI := tier(l.IntegrityTier)
	return lattice.Label{
		Secrecy:      secrecy,
		Integrity:    integrity,
		Compartments: mask,
		Lineage:      lattice.Lineage(source),
	}, errors.Join(errS, errI)
}

func tier(v int32) (uint8, error) {
	if v < 0 || v > math.MaxUint8 {
		return 0, fmt.Errorf("tier %d is not in the range 0 to 255", v)
	}
	return uint8(v), nil
}

// item is one source or one guard.
type item struct {
	name     string
	source   *lattice.Label
	guard    *pb.SinkGuard
	bounds   lattice.Guard
	proxied  bool // the guard needs the proxy, so the kernel applies it only to opaque traffic
	redirect bool
	protocol pb.Protocol
	tls      pb.TlsMode
}

// closed returns the guard without its credential. No label satisfies the result.
func (it item) closed() item {
	it.bounds.Closed = true
	it.guard = &pb.SinkGuard{Name: it.guard.Name, Audit: it.guard.Audit, Bounds: it.bounds.Proto()}
	return it
}

// space is a port and an IP protocol. The zero value is all ports.
type space struct {
	port     uint16
	protocol uint8
}

// Size is an upper limit for the entries of a policy set. An entry is one address
// block or one name, for one port and one protocol.
type Size struct {
	Entries int
	service types.NamespacedName // the Service with the most entries
	largest int                  // the entries of this Service
}

// Add returns the size of a set for the policies of s and of other.
func (s Size) Add(other Size) Size {
	total := s.Entries + other.Entries
	if other.largest > s.largest {
		s = other
	}
	s.Entries = total
	return s
}

// Check returns ErrTooLarge if s has more than left entries.
func (s Size) Check(left int) error {
	switch {
	case s.Entries <= left:
		return nil
	case s.largest == 0:
		return fmt.Errorf("%w: it needs %d entries or more, and the limit of the namespace permits %d", ErrTooLarge, s.Entries, left)
	default:
		return fmt.Errorf("%w: it needs %d entries or more, and the limit of the namespace permits %d; the Service %s has %d entries", ErrTooLarge, s.Entries, left, s.service, s.largest)
	}
}

// SizeOf returns the size of the set for in without the work of Compile. It does not
// count all Services of a policy that has more entries than MaxEntries.
func SizeOf(in Input) Size {
	var out Size
	for _, p := range in.Policies {
		out.Entries += 2 + len(in.Settings.InternalCIDRs) // the default external label
		add := func(d *v1alpha1.Destination) {
			blocks := len(d.CIDRBlocks) + len(d.ExcludeCIDRs)
			if blocks > 0 && len(d.Ports) > 0 {
				blocks++ // for 0.0.0.0/0, because ::/0 must not match IPv4
			}
			out.Entries += max(1, 2*len(d.Ports)) * (blocks + len(d.DNSPatterns))
			for _, ref := range references(p, d, in.Settings.ClusterDomain) {
				if out.Entries > MaxEntries {
					return
				}
				service := in.Services[ref.NamespacedName]
				n := max(1, 2*len(ref.ports)) * len(service.Names)
				for _, port := range ref.selected(service) {
					n += len(service.Groups[port.Group])
				}
				if service.TooLarge {
					n = MaxEntries + 1
				}
				out = out.Add(Size{n, ref.NamespacedName, n})
			}
			out.Entries += len(d.MCPServers)*2*max(1, len(d.Ports)) + len(d.PersistentVolumeClaims)
		}
		for i := range p.Spec.Sources {
			add(&p.Spec.Sources[i].Match)
		}
		for i := range p.Spec.SinkGuards {
			add(&p.Spec.SinkGuards[i].Target)
		}
	}
	return out
}

type compiler struct {
	in       Input
	size     int // of the rules and names, in bytes
	items    []item
	external int // index of the item for the default external label
	sources  big.Int
	scratch  big.Int
	prefixes map[space]marks
	names    map[space]map[string][]int
	claims   map[string][]int // by the reversed pattern, for foldNames
	rules    map[[sha256.Size]byte]uint32
	set      *pb.PolicySet
}

// Compile combines the policies that select a pod. The result does not depend on
// the order of the policies.
func Compile(in Input) (*pb.PolicySet, error) {
	if err := SizeOf(in).Check(MaxEntries); err != nil {
		return nil, err
	}
	in.Policies = slices.SortedFunc(slices.Values(in.Policies), func(a, b *v1alpha1.FlowLatticePolicy) int {
		return cmp.Or(cmp.Compare(a.Namespace, b.Namespace), cmp.Compare(a.Name, b.Name))
	})
	c := &compiler{
		in:       in,
		prefixes: map[space]marks{},
		names:    map[space]map[string][]int{},
		claims:   map[string][]int{},
		rules:    map[[sha256.Size]byte]uint32{},
		set:      &pb.PolicySet{},
	}
	for _, p := range in.Policies {
		c.set.Policies = append(c.set.Policies, p.Namespace+"/"+p.Name)
	}
	c.set.Granularity, c.set.StrictHeapIsolation = Granularity(in.Policies)
	if in.Dictionary != nil {
		c.set.DictionaryEpoch = uint32(in.Dictionary.Spec.Epoch)
	}
	if err := errors.Join(c.addItems(), c.addExternal()); err != nil {
		return nil, err
	}
	if err := c.emit(); err != nil {
		return nil, err
	}
	return c.set, nil
}

// GuardsClaims reports whether p has a guard for a PersistentVolumeClaim.
func GuardsClaims(p *v1alpha1.FlowLatticePolicy) bool {
	return slices.ContainsFunc(p.Spec.SinkGuards, func(g v1alpha1.SinkGuard) bool { return len(g.Target.PersistentVolumeClaims) > 0 })
}

// Granularity returns the strictest mode of the policies that select a pod.
func Granularity(policies []*v1alpha1.FlowLatticePolicy) (mode pb.Granularity, strictHeapIsolation bool) {
	// The protobuf values are not in the order of strictness.
	strictness := []pb.Granularity{pb.Granularity_GRANULARITY_SANDBOX, pb.Granularity_GRANULARITY_LEASE, pb.Granularity_GRANULARITY_TASK}
	strictest := len(strictness) - 1
	var leases, isolated int
	for _, p := range policies {
		mode := pb.Granularity_GRANULARITY_SANDBOX
		switch p.Spec.GranularityMode {
		case v1alpha1.TaskScope:
			mode = pb.Granularity_GRANULARITY_TASK
		case v1alpha1.ContextLeaseScope:
			mode = pb.Granularity_GRANULARITY_LEASE
			leases++
			if p.Spec.StrictHeapIsolation != nil && !*p.Spec.StrictHeapIsolation {
				isolated++
			}
		}
		strictest = min(strictest, slices.Index(strictness, mode))
	}
	return strictness[strictest], leases == 0 || isolated < leases
}

func (c *compiler) addItems() error {
	var errs []error
	for _, p := range c.in.Policies {
		for i := range p.Spec.Sources {
			s := &p.Spec.Sources[i]
			name := itemName(p, s.Name)
			label, err := Label(c.in.Dictionary, s.ApplyLabel, name)
			c.sources.SetBit(&c.sources, len(c.items), 1)
			errs = append(errs, wrap(name, err), wrap(name, c.addItem(p, &s.Match, item{name: name, source: &label})))
		}
		for i := range p.Spec.SinkGuards {
			g := &p.Spec.SinkGuards[i]
			it, err := c.guardItem(p, g)
			errs = append(errs, wrap(it.name, err), wrap(it.name, c.addItem(p, &g.Target, it)))
		}
	}
	return errors.Join(errs...)
}

func wrap(item string, err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("%s: %w", item, err)
}

func itemName(p *v1alpha1.FlowLatticePolicy, name v1alpha1.ItemName) string {
	return p.Namespace + "/" + p.Name + "/" + string(name)
}

func (c *compiler) guardItem(p *v1alpha1.FlowLatticePolicy, g *v1alpha1.SinkGuard) (item, error) {
	name := itemName(p, g.Name)
	secrecy, errS := tier(g.Bounds.MaxSecrecyTier)
	integrity, errI := tier(g.Bounds.MinIntegrityTier)
	allowed, _ := Compartments(c.in.Dictionary, g.Bounds.AllowedCompartments)
	bounds := lattice.Guard{MaxSecrecy: secrecy, MinIntegrity: integrity, AllowedCompartments: allowed}
	guard := &pb.SinkGuard{
		Name:     name,
		Audit:    p.Spec.EnforcementMode == v1alpha1.Audit,
		Bounds:   bounds.Proto(),
		FailOpen: g.FailureMode == v1alpha1.FailOpenWithAlert,
	}
	guard.CredentialNames, _ = CredentialNames(p, g, c.in.Settings.ClusterDomain)
	for _, method := range g.Target.HTTPMethods {
		guard.HttpMethods = append(guard.HttpMethods, string(method))
	}
	for _, tool := range g.Target.MCPTools {
		guard.McpTools = append(guard.McpTools, string(tool))
	}
	for _, field := range g.Target.JSONFields {
		values := make([]string, len(field.Values))
		for i, value := range field.Values {
			values[i] = string(value)
		}
		guard.JsonFields = append(guard.JsonFields, &pb.JsonField{Name: field.Name, Values: values})
	}
	declassify := g.OnViolation.Action == v1alpha1.RedirectToDeclassifier
	if declassify {
		guard.Action = pb.SinkGuard_ACTION_REDIRECT_TO_DECLASSIFIER
		guard.Binding = p.Namespace + "/" + g.OnViolation.DeclassifierBindingRef
	}
	// The kernel would refuse the connection before the proxy could send the request to
	// the declassifier.
	proxied := declassify || len(guard.HttpMethods) > 0 || len(guard.McpTools) > 0 || len(guard.JsonFields) > 0
	redirect := proxied || g.Credential != nil
	return item{name: name, guard: guard, bounds: bounds, proxied: proxied, redirect: redirect}, errors.Join(errS, errI)
}

// addItem stores it, and marks the addresses and names that d selects.
func (c *compiler) addItem(p *v1alpha1.FlowLatticePolicy, d *v1alpha1.Destination, it item) error {
	switch d.Protocol {
	case v1alpha1.ProtocolKafka:
		it.protocol = pb.Protocol_PROTOCOL_KAFKA
	case v1alpha1.ProtocolNATS:
		it.protocol = pb.Protocol_PROTOCOL_NATS
	}
	it.tls = tlsMode(d)
	it.redirect = it.redirect || len(d.MCPServers) > 0 || it.protocol != 0 || it.tls != 0
	index := len(c.items)
	c.items = append(c.items, it)
	// Without TLS, only the addresses of a Service show who the server is.
	other := index
	if len(it.guard.GetCredentialNames()) > 0 && it.tls == pb.TlsMode_TLS_MODE_PASSTHROUGH {
		other = len(c.items)
		c.items = append(c.items, it.closed())
	}

	var errs []error
	if it.protocol != 0 && it.tls == pb.TlsMode_TLS_MODE_ORIGINATE {
		errs = append(errs, fmt.Errorf("tls.mode Originate needs HTTP, so protocol must not be %s", d.Protocol))
	}
	spaces := portSpaces(d.Ports)
	for _, s := range spaces {
		for _, block := range d.CIDRBlocks {
			prefix, err := parseCIDR(block)
			errs = append(errs, err)
			m := c.space(s).at(prefix)
			m.blocks = append(m.blocks, other)
		}
		for _, block := range d.ExcludeCIDRs {
			prefix, err := parseCIDR(block)
			errs = append(errs, err)
			m := c.space(s).at(prefix)
			m.excluded = append(m.excluded, other)
		}
		for _, pattern := range d.DNSPatterns {
			c.addName(s, string(pattern), other)
		}
	}
	for _, pattern := range d.PersistentVolumeClaims {
		key := reversed(string(pattern))
		c.claims[key] = append(c.claims[key], index)
	}
	for _, ref := range references(p, d, c.in.Settings.ClusterDomain) {
		c.addService(ref, index, other)
	}
	for _, url := range d.MCPServers {
		server, err := parseMCPServer(url, c.in.Settings.ClusterDomain)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		for _, s := range portSpaces(server.ports(d)) {
			switch {
			case server.addr.IsValid():
				c.addAddress(s, hostPrefix(server.addr), index)
			case server.name != "":
				c.addName(s, server.name, index)
			}
		}
	}
	return errors.Join(errs...)
}

func (c *compiler) space(s space) marks {
	if c.prefixes[s] == nil {
		c.prefixes[s] = marks{}
	}
	return c.prefixes[s]
}

func (c *compiler) addAddress(s space, addr netip.Prefix, item int) {
	m := c.space(s).at(mapped(addr))
	m.addresses = append(m.addresses, item)
}

func (c *compiler) addName(s space, pattern string, item int) {
	if c.names[s] == nil {
		c.names[s] = map[string][]int{}
	}
	c.names[s][pattern] = append(c.names[s][pattern], item)
}

// addService marks the addresses of a Service for item, and its names for named.
func (c *compiler) addService(ref reference, item, named int) {
	service := c.in.Services[ref.NamespacedName]
	for _, port := range ref.selected(service) {
		for _, addr := range service.Groups[port.Group] {
			c.addAddress(space{port.Number, port.Protocol}, addr, item)
		}
	}
	for _, name := range service.Names {
		for _, s := range portSpaces(ref.ports) {
			c.addName(s, name, named)
		}
	}
}

func portSpaces(ports []int32) []space {
	if len(ports) == 0 {
		return []space{{}}
	}
	spaces := make([]space, 0, 2*len(ports))
	for _, port := range ports {
		spaces = append(spaces, space{uint16(port), protoTCP}, space{uint16(port), protoUDP})
	}
	return spaces
}

func tlsMode(d *v1alpha1.Destination) pb.TlsMode {
	if d.TLS == nil {
		return pb.TlsMode_TLS_MODE_PASSTHROUGH
	}
	switch d.TLS.Mode {
	case v1alpha1.TLSOriginate:
		return pb.TlsMode_TLS_MODE_ORIGINATE
	case v1alpha1.TLSIntercept:
		return pb.TlsMode_TLS_MODE_INTERCEPT
	default:
		return pb.TlsMode_TLS_MODE_PASSTHROUGH
	}
}

// parseCIDR accepts the same text as the API server, and returns the 128-bit form.
func parseCIDR(block v1alpha1.CIDR) (netip.Prefix, error) {
	_, network, err := netutils.ParseCIDRSloppy(string(block))
	if err != nil {
		return ipv6Root, err
	}
	addr, _ := netip.AddrFromSlice(network.IP)
	ones, length := network.Mask.Size()
	return netip.PrefixFrom(netip.AddrFrom16(addr.As16()), 128-length+ones), nil
}

// ServiceName returns the Service that ref selects in the policy p.
func ServiceName(p *v1alpha1.FlowLatticePolicy, ref *v1alpha1.ServiceReference) types.NamespacedName {
	return types.NamespacedName{Namespace: cmp.Or(ref.Namespace, p.Namespace), Name: ref.Name}
}

// mcpServer has a Service, an address, or a DNS name.
type mcpServer struct {
	service types.NamespacedName
	addr    netip.Addr
	name    string
	port    int32 // 0 = not set
}

// ports returns the port of the URL, or the ports of the destination.
func (s mcpServer) ports(d *v1alpha1.Destination) []int32 {
	if s.port != 0 {
		return []int32{s.port}
	}
	return d.Ports
}

func parseMCPServer(url v1alpha1.MCPServer, clusterDomain string) (mcpServer, error) {
	var out mcpServer
	rest, ok := strings.CutPrefix(string(url), "mcp://")
	host, port, hasPort := strings.Cut(rest, ":")
	if !ok || host == "" {
		return out, fmt.Errorf("%q is not a URL of an MCP server", url)
	}
	if hasPort {
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || n == 0 {
			return out, fmt.Errorf("the port of %q is not valid", url)
		}
		out.port = int32(n)
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		out.addr = addr
		return out, nil
	}
	inCluster, isService := strings.CutSuffix(strings.TrimSuffix(host, "."+clusterDomain), ".svc")
	name, namespace, _ := strings.Cut(inCluster, ".")
	switch {
	case !isService:
		out.name = host
	case namespace == "" || strings.Contains(namespace, "."):
		out.name = inCluster + ".svc." + clusterDomain
	default:
		out.service = types.NamespacedName{Namespace: namespace, Name: name}
	}
	return out, nil
}

// reference is a Service that a destination selects, with its service ports.
type reference struct {
	types.NamespacedName
	ports []int32 // empty = all
}

// selected returns the ports of s that r selects.
func (r reference) selected(s Service) []ServicePort {
	if len(r.ports) == 0 {
		return s.Ports
	}
	var out []ServicePort
	for _, port := range r.ports {
		i, _ := slices.BinarySearchFunc(s.Ports, port, func(p ServicePort, port int32) int { return cmp.Compare(int32(p.Service), port) })
		for ; i < len(s.Ports) && int32(s.Ports[i].Service) == port; i++ {
			out = append(out, s.Ports[i])
		}
	}
	return out
}

func references(p *v1alpha1.FlowLatticePolicy, d *v1alpha1.Destination, clusterDomain string) []reference {
	var out []reference
	if d.KubernetesService != nil {
		out = append(out, reference{ServiceName(p, d.KubernetesService), d.Ports})
	}
	for _, url := range d.MCPServers {
		// Compile reports the error.
		if server, err := parseMCPServer(url, clusterDomain); err == nil && server.service.Name != "" {
			out = append(out, reference{server.service, server.ports(d)})
		}
	}
	return out
}

// References returns the Services that p refers to.
func References(p *v1alpha1.FlowLatticePolicy, clusterDomain string) []types.NamespacedName {
	var names []types.NamespacedName
	add := func(d *v1alpha1.Destination) {
		for _, ref := range references(p, d, clusterDomain) {
			names = append(names, ref.NamespacedName)
		}
	}
	for i := range p.Spec.Sources {
		add(&p.Spec.Sources[i].Match)
	}
	for i := range p.Spec.SinkGuards {
		add(&p.Spec.SinkGuards[i].Target)
	}
	return names
}

// addExternal adds the default external label as a source for all addresses that
// are not internal. effective removes it where another source matches.
func (c *compiler) addExternal() error {
	label, err := externalLabel(c.in)
	c.external = len(c.items)
	c.items = append(c.items, item{name: externalSource, source: &label})
	for _, root := range []netip.Prefix{ipv4Root, ipv6Root} {
		m := c.space(space{}).at(root)
		m.blocks = append(m.blocks, c.external)
	}
	for _, block := range c.in.Settings.InternalCIDRs {
		m := c.space(space{}).at(mapped(block))
		m.excluded = append(m.excluded, c.external)
	}
	return err
}

// externalLabel is the join of the default external labels of all policies.
func externalLabel(in Input) (lattice.Label, error) {
	var errs []error
	out, found := lattice.Bottom, false
	for _, p := range in.Policies {
		if p.Spec.DefaultExternalLabel == nil {
			continue
		}
		label, err := Label(in.Dictionary, *p.Spec.DefaultExternalLabel, externalSource)
		errs = append(errs, wrap(p.Namespace+"/"+p.Name+": defaultExternalLabel", err))
		out, found = out.Join(label), true
	}
	if !found {
		out = lattice.Label{Lineage: lattice.Lineage(externalSource)}
	}
	return out, errors.Join(errs...)
}

// effective removes the default external label from a set that has a source.
func (c *compiler) effective(set *big.Int) {
	if c.scratch.And(set, &c.sources).Sign() != 0 {
		set.SetBit(set, c.external, 0)
	}
}

func (c *compiler) emit() error {
	// The claims come first, so other destinations do not change the numbers of their rules. After such
	// a change, the agent would apply the bounds of all volumes of a pod again.
	err := foldNames(c.claims, func(pattern string, items *big.Int) error {
		claim := &pb.ClaimRule{Pattern: reversed(pattern), Rule: c.rule(items)}
		c.set.Claims = append(c.set.Claims, claim)
		return c.grow(claim)
	})
	if err != nil {
		return err
	}
	bySpace := func(a, b space) int {
		return cmp.Or(cmp.Compare(a.port, b.port), cmp.Compare(a.protocol, b.protocol))
	}
	for _, s := range slices.SortedFunc(maps.Keys(c.prefixes), bySpace) {
		err := fold(c.prefixes[s], c.effective, func(p netip.Prefix, set *big.Int, redundant bool) error {
			if s == (space{}) && p == ipv4Root && set.Sign() != 0 {
				c.set.ExternalRule = c.rule(set)
			}
			if redundant {
				return nil
			}
			address := p.Addr().As16()
			prefix := &pb.Prefix{
				Address:  address[:],
				Length:   uint32(p.Bits()),
				Port:     uint32(s.port),
				Protocol: uint32(s.protocol),
				Rule:     c.rule(set),
			}
			c.set.Prefixes = append(c.set.Prefixes, prefix)
			return c.grow(prefix)
		})
		if err != nil {
			return err
		}
	}
	for _, s := range slices.SortedFunc(maps.Keys(c.names), bySpace) {
		err := foldNames(c.names[s], func(pattern string, items *big.Int) error {
			isGuard := func(i int) bool { return c.items[i].guard != nil }
			name := &pb.FqdnRule{
				Pattern:  pattern,
				Port:     uint32(s.port),
				Protocol: uint32(s.protocol),
				Rule:     c.rule(items),
				Guarded:  !strings.HasPrefix(pattern, "*") && slices.ContainsFunc(c.names[s][pattern], isGuard),
			}
			c.set.Fqdns = append(c.set.Fqdns, name)
			return c.grow(name)
		})
		if err != nil {
			return err
		}
	}
	return nil
}

// grow adds the size of a part of the set. It fails before the set uses much memory,
// because each prefix can have a rule with all items.
func (c *compiler) grow(part proto.Message) error {
	const header = 4
	if c.size += proto.Size(part) + header; c.size > MaxSize {
		return fmt.Errorf("%w: it needs more than %d MiB", ErrTooLarge, MaxSize>>20)
	}
	return nil
}

// rule returns the index of the rule for a set of items. An empty set has a rule
// also: it stops a wider prefix.
func (c *compiler) rule(set *big.Int) uint32 {
	key := sha256.Sum256(set.Bytes())
	if index, ok := c.rules[key]; ok {
		return index
	}
	var (
		source                = lattice.Bottom
		guards                [4]*lattice.Guard // enforce, audit, opaque enforce, opaque audit
		protocols             uint8
		mustClose, redirected bool
		rule                  = &pb.Rule{Index: uint32(len(c.set.Rules) + 1)}
		// Only the proxy knows the lease of a flow. The kernel compares a guard with the
		// label of the pod, which has the labels of all leases.
		lease = c.set.Granularity == pb.Granularity_GRANULARITY_LEASE
	)
	meet := func(i int, g lattice.Guard) {
		if guards[i] != nil {
			g = guards[i].Meet(g)
		}
		guards[i] = &g
	}
	for _, i := range elements(set) {
		it := &c.items[i]
		protocols |= 1 << it.protocol
		if it.tls != 0 && !slices.Contains(rule.Tls, it.tls) {
			rule.Tls = append(rule.Tls, it.tls)
		}
		redirected = redirected || it.redirect || lease
		// The kernel cannot add TLS, so it would send the data of an Originate item as plain text.
		// In the lease scope, a flow without the proxy would not have the guards of the other
		// items, and all leases would get its source label.
		mustClose = mustClose || it.redirect && !it.guard.GetFailOpen() ||
			it.tls == pb.TlsMode_TLS_MODE_ORIGINATE || lease && !it.proxied
		if it.source != nil {
			source = source.Join(*it.source)
			rule.Sources = append(rule.Sources, it.name)
			continue
		}
		rule.SinkGuards = append(rule.SinkGuards, it.guard)
		mode := 0
		if it.guard.Audit {
			mode = 1
		}
		if !it.proxied && !lease {
			meet(mode, it.bounds)
		}
		opaque := it.bounds
		// Only the proxy can set the credential.
		opaque.Closed = opaque.Closed || len(it.guard.CredentialNames) > 0
		meet(2+mode, opaque)
	}
	rule.Source = source.Proto()
	for i, field := range []**pb.Guard{&rule.Enforce, &rule.Audit, &rule.OpaqueEnforce, &rule.OpaqueAudit} {
		if guards[i] != nil {
			*field = guards[i].Proto()
		}
	}
	rule.Redirect = redirected
	rule.FailOpen = redirected && !mustClose
	slices.Sort(rule.Tls)
	// If two items do not agree on the protocol, the proxy handles the traffic as
	// opaque, and all guards apply.
	if protocols &^= 1; bits.OnesCount8(protocols) == 1 {
		rule.Protocol = pb.Protocol(bits.TrailingZeros8(protocols))
	}
	c.set.Rules = append(c.set.Rules, rule)
	c.rules[key] = rule.Index
	c.size += proto.Size(rule)
	return rule.Index
}
