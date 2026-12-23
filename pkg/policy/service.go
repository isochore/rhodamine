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
	Addresses []ServiceAddress
	// Names are DNS names outside the cluster: an external name, or the host names of
	// a load balancer.
	Names []string
}

// ServiceAddress is one address of a Service port.
type ServiceAddress struct {
	ServicePort uint16
	Address     netip.AddrPort
	Protocol    uint8
}

// ResolveService returns the addresses of a Service: the service port on its
// cluster, external, and load balancer addresses, the node port on each node, and
// the target port on each endpoint. It includes endpoints that are not ready,
// because clients can still reach them.
func ResolveService(svc *corev1.Service, endpoints []*discoveryv1.EndpointSlice, nodes []netip.Addr) Service {
	var out Service
	if svc.Spec.Type == corev1.ServiceTypeExternalName {
		if name := normalizeName(svc.Spec.ExternalName); name != "" {
			out.Names = []string{name}
		}
		return out
	}
	frontends := Frontends(svc)
	for _, ingress := range svc.Status.LoadBalancer.Ingress {
		if name := normalizeName(ingress.Hostname); name != "" {
			out.Names = append(out.Names, name)
		}
	}
	for _, port := range svc.Spec.Ports {
		add := func(addr netip.Addr, number int32) {
			out.Addresses = append(out.Addresses, ServiceAddress{
				ServicePort: uint16(port.Port),
				Address:     netip.AddrPortFrom(addr, uint16(number)),
				Protocol:    protocolNumber(port.Protocol),
			})
		}
		for _, addr := range frontends {
			add(addr, port.Port)
		}
		if port.NodePort != 0 {
			for _, addr := range nodes {
				add(addr, port.NodePort)
			}
		}
		for _, slice := range endpoints {
			for _, target := range slice.Ports {
				if target.Port == nil || !samePort(target, port) {
					continue
				}
				for _, endpoint := range slice.Endpoints {
					for _, addr := range parseAddrs(endpoint.Addresses) {
						add(addr, *target.Port)
					}
				}
			}
		}
	}
	slices.SortFunc(out.Addresses, func(a, b ServiceAddress) int {
		return cmp.Or(a.Address.Compare(b.Address), cmp.Compare(a.Protocol, b.Protocol), cmp.Compare(a.ServicePort, b.ServicePort))
	})
	out.Addresses = slices.Compact(out.Addresses)
	slices.Sort(out.Names)
	return out
}

// ClusterIPs returns the addresses of svc in the cluster.
func ClusterIPs(svc *corev1.Service) []netip.Addr {
	if len(svc.Spec.ClusterIPs) == 0 {
		return parseAddrs([]string{svc.Spec.ClusterIP})
	}
	return parseAddrs(svc.Spec.ClusterIPs)
}

// Frontends returns the addresses that serve the service ports of svc.
func Frontends(svc *corev1.Service) []netip.Addr {
	addrs := append(ClusterIPs(svc), parseAddrs(svc.Spec.ExternalIPs)...)
	for _, ingress := range svc.Status.LoadBalancer.Ingress {
		addrs = append(addrs, parseAddrs([]string{ingress.IP})...)
	}
	return addrs
}

func samePort(target discoveryv1.EndpointPort, port corev1.ServicePort) bool {
	var name string
	if target.Name != nil {
		name = *target.Name
	}
	protocol := corev1.ProtocolTCP
	if target.Protocol != nil {
		protocol = *target.Protocol
	}
	return name == port.Name && protocolNumber(protocol) == protocolNumber(port.Protocol)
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

func normalizeName(name string) string {
	return strings.ToLower(strings.TrimSuffix(name, "."))
}
