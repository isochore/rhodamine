package policy

import (
	"cmp"
	"net/netip"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
)

// IP protocol numbers.
const (
	protoTCP  = 6
	protoUDP  = 17
	protoSCTP = 132
)

// Service has each address at which a client can reach a Kubernetes Service.
type Service struct {
	// Groups are lists of addresses with the same ports. A list of all pairs could be
	// much larger than the objects in the API.
	Groups [][]netip.Prefix
	// Ports is in the order of the service ports.
	Ports []ServicePort
	// Names are DNS names outside the cluster: an external name, or the host names of
	// a load balancer.
	Names []string
}

// ServicePort is a port of a Service, and its number at the addresses of a group.
type ServicePort struct {
	Service  uint16
	Number   uint16
	Protocol uint8
	Group    int
}

// Equal reports whether a policy set for s is also correct for other.
func (s Service) Equal(other Service) bool {
	return slices.Equal(s.Names, other.Names) && slices.Equal(s.Ports, other.Ports) &&
		slices.EqualFunc(s.Groups, other.Groups, slices.Equal[[]netip.Prefix])
}

// ResolveService returns the addresses of a Service: the service port on its
// cluster, external, and load balancer addresses, the node port on each node, and
// the target port on each endpoint. It includes endpoints that are not ready,
// because clients can still reach them.
func ResolveService(svc *corev1.Service, endpoints []*discoveryv1.EndpointSlice, nodes []netip.Prefix) Service {
	var out Service
	if svc.Spec.Type == corev1.ServiceTypeExternalName {
		if name := normalizeName(svc.Spec.ExternalName); name != "" {
			out.Names = []string{name}
		}
		return out
	}
	for _, ingress := range svc.Status.LoadBalancer.Ingress {
		if name := normalizeName(ingress.Hostname); name != "" {
			out.Names = append(out.Names, name)
		}
	}
	slices.Sort(out.Names)
	add := func(addrs []netip.Prefix, ports []ServicePort) {
		if len(addrs) == 0 || len(ports) == 0 {
			return
		}
		for _, p := range ports {
			p.Group = len(out.Groups)
			out.Ports = append(out.Ports, p)
		}
		out.Groups = append(out.Groups, addrs)
	}
	var service, node []ServicePort
	named := map[string]ServicePort{} // the API server permits each name one time
	for _, port := range svc.Spec.Ports {
		p := ServicePort{Service: uint16(port.Port), Number: uint16(port.Port), Protocol: protocolNumber(port.Protocol)}
		service = append(service, p)
		named[port.Name] = p
		if p.Number = uint16(port.NodePort); p.Number != 0 {
			node = append(node, p)
		}
	}
	add(hostPrefixes(append(ClusterIPs(svc), ExternalIPs(svc)...)), service)
	add(nodes, node)
	for _, slice := range endpoints {
		var addrs []netip.Prefix
		for _, endpoint := range slice.Endpoints {
			addrs = append(addrs, hostPrefixes(parseAddrs(endpoint.Addresses))...)
		}
		var targets []ServicePort
		for _, target := range slice.Ports {
			p, ok := named[value(target.Name)]
			if ok && target.Port != nil && protocolNumber(value(target.Protocol)) == p.Protocol {
				p.Number = uint16(*target.Port)
				targets = append(targets, p)
			}
		}
		add(addrs, targets)
	}
	slices.SortStableFunc(out.Ports, func(a, b ServicePort) int { return cmp.Compare(a.Service, b.Service) })
	return out
}

func value[T any](p *T) (v T) {
	if p != nil {
		v = *p
	}
	return v
}

// ClusterIPs returns the addresses of svc in the cluster.
func ClusterIPs(svc *corev1.Service) []netip.Addr {
	if len(svc.Spec.ClusterIPs) == 0 {
		return parseAddrs([]string{svc.Spec.ClusterIP})
	}
	return parseAddrs(svc.Spec.ClusterIPs)
}

// ExternalIPs returns the external and load balancer addresses of svc.
func ExternalIPs(svc *corev1.Service) []netip.Addr {
	addrs := parseAddrs(svc.Spec.ExternalIPs)
	for _, ingress := range svc.Status.LoadBalancer.Ingress {
		addrs = append(addrs, parseAddrs([]string{ingress.IP})...)
	}
	return addrs
}

func protocolNumber(p corev1.Protocol) uint8 {
	switch p {
	case corev1.ProtocolUDP:
		return protoUDP
	case corev1.ProtocolSCTP:
		return protoSCTP
	default:
		return protoTCP
	}
}

// parseAddrs ignores values that are not addresses, such as "None".
func parseAddrs(values []string) []netip.Addr {
	addrs := make([]netip.Addr, 0, len(values))
	for _, value := range values {
		if addr, err := netip.ParseAddr(value); err == nil {
			addrs = append(addrs, addr.Unmap().WithZone(""))
		}
	}
	return addrs
}

func hostPrefixes(addrs []netip.Addr) []netip.Prefix {
	out := make([]netip.Prefix, len(addrs))
	for i, addr := range addrs {
		out[i] = hostPrefix(addr)
	}
	return out
}

func normalizeName(name string) string {
	return strings.ToLower(strings.TrimSuffix(name, "."))
}
