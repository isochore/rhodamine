package policy

import (
	"errors"
	"net/netip"
	"slices"
	"testing"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/isochore/rhodamine/api/v1alpha1"
)

// The slices of the two IP families have the same pods, and each address counts one time.
func TestResolveServiceOfTwoFamilies(t *testing.T) {
	prefixes := hostPrefixes(parseAddrs([]string{"10.1.0.1", "10.1.0.2", "fd00::1", "fd00::2"}))
	hosts := map[netip.Addr][]Host{}
	var endpoints []*discoveryv1.EndpointSlice
	for family := range 2 {
		slice := &discoveryv1.EndpointSlice{Ports: []discoveryv1.EndpointPort{{Port: new(int32(8080))}}}
		for pod := range 2 {
			addr := prefixes[2*family+pod].Addr()
			hosts[addr] = []Host{{Addresses: []netip.Prefix{prefixes[pod], prefixes[2+pod]}}}
			slice.Endpoints = append(slice.Endpoints, discoveryv1.Endpoint{Addresses: []string{addr.String()}})
		}
		endpoints = append(endpoints, slice)
	}
	svc := &corev1.Service{Spec: corev1.ServiceSpec{Ports: []corev1.ServicePort{{Port: 80}}}}
	want := Service{Groups: [][]netip.Prefix{prefixes}, Ports: []ServicePort{{80, 8080, protoTCP, 0}}}
	if got := ResolveService(svc, endpoints, nil, hosts); !got.Equal(want) {
		t.Errorf("ResolveService = %v, want %v", got, want)
	}
}

// A tenant can write many host ports and slices. The rules are complete, or SizeOf rejects them.
func TestResolveServiceWithManyHostPorts(t *testing.T) {
	name := types.NamespacedName{Namespace: "ns", Name: "s"}
	in := Input{Policies: []*v1alpha1.FlowLatticePolicy{newPolicy("p", []v1alpha1.Source{{Match: v1alpha1.Destination{KubernetesService: &v1alpha1.ServiceReference{Name: name.Name}}}})}}
	svc := &corev1.Service{Spec: corev1.ServiceSpec{Ports: []corev1.ServicePort{{Name: "a", Port: 80}, {Name: "b", Port: 81}}}}
	pod, node := hostPrefix(netip.MustParseAddr("10.1.0.1")), hostPrefix(netip.MustParseAddr("10.9.0.1"))
	tests := []struct {
		name      string
		hostPorts int // the last one has an address
		endpoints int // all with the same pod
		want      error
	}{
		{name: "no_address", hostPorts: MaxEntries - 1, endpoints: 1},
		{name: "same_pod", hostPorts: 1, endpoints: MaxEntries * 2, want: ErrTooLarge},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			hostPorts := make([]HostPort, tt.hostPorts)
			for i := range hostPorts {
				hostPorts[i].Port = corev1.ContainerPort{ContainerPort: 8080, HostPort: int32(i + 1)}
			}
			hostPorts[tt.hostPorts-1].Addresses = []netip.Prefix{node}
			slice := &discoveryv1.EndpointSlice{
				Ports:     []discoveryv1.EndpointPort{{Name: new("a"), Port: new(int32(8080))}, {Name: new("b"), Port: new(int32(8080))}},
				Endpoints: slices.Repeat([]discoveryv1.Endpoint{{Addresses: []string{pod.Addr().String()}}}, tt.endpoints),
			}
			got := ResolveService(svc, []*discoveryv1.EndpointSlice{slice}, nil, map[netip.Addr][]Host{pod.Addr(): {{Addresses: []netip.Prefix{pod}, HostPorts: hostPorts}}})
			in.Services = map[types.NamespacedName]Service{name: got}
			if err := SizeOf(in).Check(MaxEntries); !errors.Is(err, tt.want) {
				t.Errorf("SizeOf(in).Check(MaxEntries) = %v, want %v", err, tt.want)
			}
			if tt.want == nil && !slices.ContainsFunc(got.Groups, func(g []netip.Prefix) bool { return slices.Contains(g, node) }) {
				t.Errorf("the Service has no address of the node: %v", got)
			}
		})
	}
}

func TestResolveService(t *testing.T) {
	endpointPort := func(name string, port int32) discoveryv1.EndpointPort {
		return discoveryv1.EndpointPort{Name: &name, Port: &port}
	}
	endpoints := []*discoveryv1.EndpointSlice{
		{
			Ports:     []discoveryv1.EndpointPort{endpointPort("http", 8080), endpointPort("metrics", 9090)},
			Endpoints: []discoveryv1.Endpoint{{Addresses: []string{"10.1.0.1"}}},
		},
		{ // the name of a target port can have a different number on other pods
			Ports:     []discoveryv1.EndpointPort{endpointPort("http", 8081)},
			Endpoints: []discoveryv1.Endpoint{{Addresses: []string{"fd00::1", "not-an-address"}}},
		},
	}
	hosts := func(addrs ...string) []netip.Prefix { return hostPrefixes(parseAddrs(addrs)) }
	nodes := hosts("10.9.0.1")
	port := corev1.ServicePort{Name: "http", Port: 80, NodePort: 30080, Protocol: corev1.ProtocolTCP}
	ports := func(numbers ...uint16) []ServicePort {
		var out []ServicePort
		for group, number := range numbers {
			out = append(out, ServicePort{80, number, protoTCP, group})
		}
		return out
	}
	hostPort := func(port int32, protocol corev1.Protocol) HostPort {
		return HostPort{corev1.ContainerPort{ContainerPort: port, HostPort: port + 1000, Protocol: protocol}, nodes}
	}
	dualStack := []Host{{Addresses: hosts("10.1.0.1", "fd00::1"), HostPorts: []HostPort{
		hostPort(8081, corev1.ProtocolTCP), hostPort(8081, corev1.ProtocolUDP), hostPort(8082, corev1.ProtocolTCP),
	}}}
	tests := []struct {
		name  string
		svc   corev1.Service
		hosts map[netip.Addr][]Host
		want  Service
	}{
		{
			name: "all_addresses",
			svc: corev1.Service{
				Spec: corev1.ServiceSpec{
					Type: corev1.ServiceTypeLoadBalancer, ClusterIP: "10.2.0.1", ClusterIPs: []string{"10.2.0.1", "fd02::1"},
					ExternalIPs: []string{"198.51.100.1"}, Ports: []corev1.ServicePort{port},
				},
				Status: corev1.ServiceStatus{LoadBalancer: corev1.LoadBalancerStatus{Ingress: []corev1.LoadBalancerIngress{{IP: "203.0.113.1"}, {Hostname: "LB.example.com."}}}},
			},
			want: Service{
				Names: []string{"lb.example.com"},
				Groups: [][]netip.Prefix{
					hosts("10.2.0.1", "198.51.100.1", "203.0.113.1", "fd02::1"), hosts("10.1.0.1"), hosts("fd00::1"), nodes,
				},
				Ports: ports(80, 8080, 8081, 30080),
			},
		},
		{
			name: "headless",
			svc:  corev1.Service{Spec: corev1.ServiceSpec{ClusterIP: "None", ClusterIPs: []string{"None"}, Ports: []corev1.ServicePort{{Name: "http", Port: 80}}}},
			want: Service{Groups: [][]netip.Prefix{hosts("10.1.0.1"), hosts("fd00::1")}, Ports: ports(8080, 8081)},
		},
		{
			name:  "all_addresses_of_a_pod",
			svc:   corev1.Service{Spec: corev1.ServiceSpec{ClusterIP: "None", Ports: []corev1.ServicePort{{Name: "http", Port: 80}}}},
			hosts: map[netip.Addr][]Host{netip.MustParseAddr("fd00::1"): dualStack},
			want:  Service{Groups: [][]netip.Prefix{hosts("10.1.0.1"), nodes, hosts("10.1.0.1", "fd00::1")}, Ports: ports(8080, 9081, 8081)},
		},
		{
			name: "external_name",
			svc:  corev1.Service{Spec: corev1.ServiceSpec{Type: corev1.ServiceTypeExternalName, ExternalName: "db.example.com"}},
			want: Service{Names: []string{"db.example.com"}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := ResolveService(&tt.svc, endpoints, nodes, tt.hosts)
			if !got.Equal(tt.want) {
				t.Errorf("ResolveService = %v, want %v", got, tt.want)
			}
		})
	}
}
