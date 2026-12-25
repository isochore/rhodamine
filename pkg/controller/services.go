package controller

import (
	"fmt"
	"maps"
	"net/netip"
	"slices"

	"google.golang.org/protobuf/proto"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	"k8s.io/apimachinery/pkg/labels"
	"sigs.k8s.io/controller-runtime/pkg/client"

	pb "github.com/isochore/rhodamine/api/proto/v1alpha1"
	"github.com/isochore/rhodamine/pkg/policy"
)

// frontend is an address and a port of a Service.
type frontend struct {
	netip.AddrPort
	protocol corev1.Protocol
}

// addServices adds each Service that has a governed endpoint, or that selects a governed
// pod. The proxy selects the endpoint of a TCP port, because it needs the identity of the
// peer. For other protocols, the kernel needs only the addresses.
//
// The nodes get a Service before its first endpoint is ready. The CNI could otherwise know
// the endpoint before the node of a client does. If the node of the endpoint also does not
// know the address of this client yet, no proxy sees the connection, and its label is lost.
func (s *pass) addServices() {
	permitted := s.externalIPs()
	owned := map[frontend]struct{}{}
	pairs, external, blocked := map[string]int{}, map[string]int{}, map[string]int{} // by namespace
	rejected := 0
	for _, svc := range s.in.services {
		endpointSlices := s.in.slices[client.ObjectKeyFromObject(svc)]
		reachable := s.anyEndpoint(endpointSlices, func(p *pb.Peer) bool { return p != nil })
		governed := reachable || s.selectsGoverned(svc)
		ips := policy.ExternalIPs(svc)
		slices.SortFunc(ips, netip.Addr.Compare)
		ips = slices.DeleteFunc(slices.Compact(ips), func(ip netip.Addr) bool { return !permitted[ip] })
		if !governed && len(ips) == 0 {
			continue
		}
		clusterIPs := policy.ClusterIPs(svc)
		resource := "service/" + svc.Namespace + "/" + svc.Name
		reject := func(reason string) {
			if !governed {
				return
			}
			rejected++
			s.faults[resource] = "governed pods cannot send labels to " + resource + ": " + reason
			// The kernel needs the cluster addresses to stop a packet that would lose its label.
			if blocked[svc.Namespace]++; blocked[svc.Namespace] <= policy.MaxExternalIPs {
				out := &pb.Service{}
				for _, addr := range clusterIPs {
					out.ClusterIps = append(out.ClusterIps, addr.String())
				}
				s.global[resource] = &pb.Resource{Name: resource, Kind: &pb.Resource_Service{Service: out}}
			}
		}
		n := (len(clusterIPs) + len(ips)) * len(svc.Spec.Ports)
		if pairs[svc.Namespace]+n > policy.MaxServicePorts || external[svc.Namespace]+len(ips) > policy.MaxExternalIPs {
			reject(fmt.Sprintf("the Services of the namespace have more than %d pairs of an address and a port, or more than %d external addresses", policy.MaxServicePorts, policy.MaxExternalIPs))
			continue
		}
		pairs[svc.Namespace] += n
		external[svc.Namespace] += len(ips)
		ips = own(owned, svc.Spec.Ports, ips)
		frontends := slices.Concat(clusterIPs, ips)
		if !governed || len(frontends) == 0 {
			continue
		}
		out := &pb.Service{Endpoints: endpoints(svc, endpointSlices)}
		for _, addr := range frontends {
			out.ClusterIps = append(out.ClusterIps, addr.String())
		}
		// kube-proxy replaces the source of a packet to an external address, and the
		// receiver then cannot verify the label.
		if reachable && !s.anyEndpoint(endpointSlices, func(p *pb.Peer) bool { return !p.GetGeneve() }) {
			for _, addr := range clusterIPs {
				out.GeneveIps = append(out.GeneveIps, addr.String())
			}
		}
		for _, port := range svc.Spec.Ports {
			if isTCP(port.Protocol) {
				out.Ports = append(out.Ports, uint32(port.Port))
			}
		}
		if proto.Size(out) > policy.MaxSize {
			reject(fmt.Sprintf("it has endpoints and ports with more than %d MiB", policy.MaxSize>>20))
			continue
		}
		s.global[resource] = &pb.Resource{Name: resource, Kind: &pb.Resource_Service{Service: out}}
	}
	rejectedServices.Set(float64(rejected))
}

// externalIPs returns the external addresses that Services can have. A user who can
// change a Service can add each address to it, and would get the traffic for a cluster
// IP or a pod. The address of a node is normal in externalIPs.
func (s *pass) externalIPs() map[netip.Addr]bool {
	out := map[netip.Addr]bool{}
	for _, svc := range s.in.services {
		for _, ip := range policy.ExternalIPs(svc) {
			out[ip] = true
		}
	}
	for _, svc := range s.in.services {
		for _, ip := range policy.ClusterIPs(svc) {
			delete(out, ip)
		}
	}
	for _, p := range s.in.pods {
		if len(out) == 0 {
			break
		}
		if !terminated(p) && !p.Spec.HostNetwork {
			for _, ip := range podAddrs(p) {
				delete(out, ip)
			}
		}
	}
	return out
}

// own gives ips to a Service, but not an address that has a port of an older Service.
func own(owned map[frontend]struct{}, ports []corev1.ServicePort, ips []netip.Addr) []netip.Addr {
	key := func(ip netip.Addr, p corev1.ServicePort) frontend {
		return frontend{netip.AddrPortFrom(ip, uint16(p.Port)), p.Protocol}
	}
	ips = slices.DeleteFunc(ips, func(ip netip.Addr) bool {
		return slices.ContainsFunc(ports, func(p corev1.ServicePort) bool {
			_, taken := owned[key(ip, p)]
			return taken
		})
	})
	for _, ip := range ips {
		for _, p := range ports {
			owned[key(ip, p)] = struct{}{}
		}
	}
	return ips
}

func (s *pass) selectsGoverned(svc *corev1.Service) bool {
	selector := labels.SelectorFromSet(svc.Spec.Selector)
	return len(svc.Spec.Selector) > 0 && slices.ContainsFunc(s.governed[svc.Namespace], func(l labels.Set) bool { return selector.Matches(l) })
}

// anyEndpoint reports whether f is true for an endpoint of any protocol, also if it is
// not ready or terminates: kube-proxy can use it if no other is ready. The peer is nil
// if the endpoint is not a governed pod.
func (s *pass) anyEndpoint(all []*discoveryv1.EndpointSlice, f func(*pb.Peer) bool) bool {
	for _, slice := range all {
		for _, e := range slice.Endpoints {
			for _, ip := range e.Addresses {
				addr, _ := netip.ParseAddr(ip) // the zero value is not a peer
				if f(s.peers[addr.Unmap()].GetPeer()) {
					return true
				}
			}
		}
	}
	return false
}

// endpoints returns the ready endpoints of each TCP port. If a port has none, it
// returns those that terminate but serve, the same as kube-proxy.
func endpoints(svc *corev1.Service, all []*discoveryv1.EndpointSlice) []*pb.Service_Endpoints {
	named := map[string]uint32{}
	for _, p := range svc.Spec.Ports {
		if isTCP(p.Protocol) {
			named[p.Name] = uint32(p.Port)
		}
	}
	type group struct {
		ports          map[uint32]uint32
		ready, serving []string
	}
	groups := make([]group, 0, len(all))
	hasReady := map[uint32]bool{}
	for _, slice := range all {
		g := group{ports: map[uint32]uint32{}}
		for _, p := range slice.Ports {
			if port, ok := named[value(p.Name, "")]; ok && p.Port != nil && isTCP(value(p.Protocol, "")) {
				g.ports[port] = uint32(*p.Port)
			}
		}
		for _, e := range slice.Endpoints {
			for _, ip := range e.Addresses {
				addr, err := netip.ParseAddr(ip)
				if err != nil {
					continue
				}
				if value(e.Conditions.Ready, true) {
					g.ready = append(g.ready, addr.Unmap().String())
				} else if value(e.Conditions.Serving, false) {
					g.serving = append(g.serving, addr.Unmap().String())
				}
			}
		}
		if len(g.ready) > 0 {
			for port := range g.ports {
				hasReady[port] = true
			}
		}
		groups = append(groups, g)
	}

	merged := map[string]*pb.Service_Endpoints{}
	add := func(ports map[uint32]uint32, ips []string) {
		if len(ports) == 0 || len(ips) == 0 {
			return
		}
		key := fmt.Sprint(ports) // sorted by key
		if merged[key] == nil {
			merged[key] = &pb.Service_Endpoints{Ports: ports}
		}
		merged[key].Ips = append(merged[key].Ips, ips...)
	}
	for _, g := range groups {
		add(maps.Clone(g.ports), g.ready)
		maps.DeleteFunc(g.ports, func(port, _ uint32) bool { return hasReady[port] })
		add(g.ports, g.serving)
	}
	out := make([]*pb.Service_Endpoints, 0, len(merged))
	for _, key := range slices.Sorted(maps.Keys(merged)) {
		e := merged[key]
		slices.Sort(e.Ips)
		e.Ips = slices.Compact(e.Ips)
		out = append(out, e)
	}
	return out
}

func isTCP(p corev1.Protocol) bool { return p == corev1.ProtocolTCP || p == "" }
