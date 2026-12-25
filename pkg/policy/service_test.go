package policy

import (
	"net/netip"
	"testing"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
)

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
	nodes := []netip.Addr{netip.MustParseAddr("10.9.0.1")}
	port := corev1.ServicePort{Name: "http", Port: 80, NodePort: 30080, Protocol: corev1.ProtocolTCP}
	ports := func(numbers ...uint16) []ServicePort {
		var out []ServicePort
		for group, number := range numbers {
			out = append(out, ServicePort{80, number, protoTCP, group})
		}
		return out
	}
	tests := []struct {
		name string
		svc  corev1.Service
		want Service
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
				Groups: [][]netip.Addr{
					parseAddrs([]string{"10.2.0.1", "fd02::1", "198.51.100.1", "203.0.113.1"}), nodes, parseAddrs([]string{"10.1.0.1"}), parseAddrs([]string{"fd00::1"}),
				},
				Ports: ports(80, 30080, 8080, 8081),
			},
		},
		{
			name: "headless",
			svc:  corev1.Service{Spec: corev1.ServiceSpec{ClusterIP: "None", ClusterIPs: []string{"None"}, Ports: []corev1.ServicePort{{Name: "http", Port: 80}}}},
			want: Service{Groups: [][]netip.Addr{parseAddrs([]string{"10.1.0.1"}), parseAddrs([]string{"fd00::1"})}, Ports: ports(8080, 8081)},
		},
		{
			name: "external_name",
			svc:  corev1.Service{Spec: corev1.ServiceSpec{Type: corev1.ServiceTypeExternalName, ExternalName: "db.example.com"}},
			want: Service{Names: []string{"db.example.com"}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := ResolveService(&tt.svc, endpoints, nodes)
			if !got.Equal(tt.want) {
				t.Errorf("ResolveService = %v, want %v", got, tt.want)
			}
		})
	}
}
