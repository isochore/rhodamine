package controller

import (
	"fmt"
	"net/netip"
	"slices"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/testing/protocmp"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	pb "github.com/isochore/rhodamine/api/proto/v1alpha1"
	"github.com/isochore/rhodamine/api/v1alpha1"
	"github.com/isochore/rhodamine/pkg/policy"
)

func TestServices(t *testing.T) {
	m := newMemoryCache(t)
	pod := func(name, node, ip, app string) *corev1.Pod {
		return testPod(name, "1", func(p *corev1.Pod) { p.Spec.NodeName, p.Status.PodIPs[0].IP, p.Labels["app"] = node, ip, app })
	}
	m.put(t, egressPolicy("ns", "p", "app", nil),
		&v1alpha1.FlowNode{ObjectMeta: metav1.ObjectMeta{Name: "n"}, Status: v1alpha1.FlowNodeStatus{Capabilities: &v1alpha1.NodeCapabilities{Geneve: true}}},
		pod("a", "n", "10.0.0.1", "app"), pod("b", "n", "10.0.0.2", "app"), pod("no-policy", "n", "10.0.0.3", "other"), pod("no-geneve", "other", "10.0.0.4", "app"),
		testPod("host-network", "1", func(p *corev1.Pod) { p.Spec.HostNetwork, p.Labels["host"] = true, "yes" }))
	const a, b, noPolicy, noGeneve = "10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4"
	udp := corev1.ServicePort{Name: "dns", Port: 53, Protocol: corev1.ProtocolUDP}
	tcp := corev1.ServicePort{Name: "http", Port: 80}
	http := &pb.Service{Ports: []uint32{80}, Endpoints: []*pb.Service_Endpoints{{Ips: []string{a}, Ports: map[uint32]uint32{80: 8080}}}, GeneveIps: []string{"10.1.0.1", "fd00::1"}}
	ips := []string{"10.1.0.1", "fd00::1"} // not the external addresses
	tests := []struct {
		name      string
		ports     []corev1.ServicePort
		selector  map[string]string
		endpoints []string // the first one is ready, and the others terminate
		want      *pb.Service
	}{
		{"tcp", []corev1.ServicePort{tcp}, nil, []string{a, b}, http},
		{"udp_only", []corev1.ServicePort{udp}, nil, []string{a, b}, &pb.Service{GeneveIps: ips}},
		{"tcp_and_udp", []corev1.ServicePort{tcp, udp}, nil, []string{a}, http},
		{"endpoint_without_policy", []corev1.ServicePort{udp}, nil, []string{a, noPolicy}, &pb.Service{}},
		{"node_without_geneve", []corev1.ServicePort{udp}, nil, []string{a, noGeneve}, &pb.Service{}},
		{"endpoint_without_pod", []corev1.ServicePort{udp}, nil, []string{a, "192.0.2.1"}, &pb.Service{}},
		{"no_governed_endpoint", []corev1.ServicePort{udp}, nil, []string{noPolicy}, nil},
		{"no_endpoint", []corev1.ServicePort{udp}, nil, nil, nil},
		{"governed_pod_before_endpoint", []corev1.ServicePort{tcp, udp}, map[string]string{"app": "app"}, nil, &pb.Service{Ports: []uint32{80}}},
		{"other_pod_before_endpoint", []corev1.ServicePort{tcp}, map[string]string{"app": "other"}, nil, nil},
		{"host_network_before_endpoint", []corev1.ServicePort{tcp}, map[string]string{"host": "yes"}, nil, nil},
	}
	external := func(i int) []string { return []string{fmt.Sprint("192.0.2.", i), fmt.Sprint("192.0.3.", i)} }
	for i, tt := range tests {
		s := &corev1.Service{ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: tt.name}, Spec: corev1.ServiceSpec{Selector: tt.selector, ClusterIPs: ips, ExternalIPs: external(i)[:1], Ports: tt.ports}}
		s.Status.LoadBalancer.Ingress = []corev1.LoadBalancerIngress{{IP: external(i)[1]}}
		slice := &discoveryv1.EndpointSlice{
			ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: tt.name, Labels: map[string]string{discoveryv1.LabelServiceName: tt.name}},
			Ports:      []discoveryv1.EndpointPort{{Name: new("http"), Port: new(int32(8080))}, {Name: new("dns"), Port: new(int32(53)), Protocol: new(corev1.ProtocolUDP)}},
		}
		for i, ip := range tt.endpoints {
			slice.Endpoints = append(slice.Endpoints, discoveryv1.Endpoint{Addresses: []string{ip}, Conditions: discoveryv1.EndpointConditions{Ready: new(i == 0), Serving: new(true), Terminating: new(i > 0)}})
		}
		m.put(t, s, slice)
	}
	st := build(t, newBuilder(m))
	for i, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.want != nil {
				tt.want = proto.CloneOf(tt.want)
				tt.want.ClusterIps = slices.Concat(ips, external(i))
			}
			if diff := cmp.Diff(tt.want, st.global.resources["service/ns/"+tt.name].GetService(), protocmp.Transform()); diff != "" {
				t.Errorf("service (-want +got):\n%s", diff)
			}
		})
	}
}

// governedService returns a Service and its only endpoint.
func governedService(namespace, name string, age int64, endpoint string, change func(*corev1.Service)) (*corev1.Service, *discoveryv1.EndpointSlice) {
	s := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name, UID: types.UID(namespace + name), CreationTimestamp: metav1.Unix(1000-age, 0)},
		Spec:       corev1.ServiceSpec{Ports: []corev1.ServicePort{{Port: 80, Protocol: corev1.ProtocolTCP}}},
	}
	change(s)
	return s, &discoveryv1.EndpointSlice{
		ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name, Labels: map[string]string{discoveryv1.LabelServiceName: name}},
		Ports:      []discoveryv1.EndpointPort{{Port: new(int32(8080))}}, Endpoints: []discoveryv1.Endpoint{{Addresses: []string{endpoint}}},
	}
}

func externalIPs(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = netip.AddrFrom4([4]byte{192, 0, byte(i >> 8), byte(i)}).String()
	}
	return out
}

func portRange(n int) []corev1.ServicePort {
	out := make([]corev1.ServicePort, n)
	for i := range out {
		out[i] = corev1.ServicePort{Name: fmt.Sprint(i), Port: int32(i + 1), Protocol: corev1.ProtocolTCP}
	}
	return out
}

func TestAddressOfDifferentService(t *testing.T) {
	const pod, stopped, node = "10.0.0.1", "10.0.0.2", "10.9.0.1"
	port := func(number int32, protocol corev1.Protocol) []corev1.ServicePort {
		return []corev1.ServicePort{{Port: number, Protocol: protocol}}
	}
	tests := []struct {
		name  string
		older corev1.ServiceSpec // of a Service without a governed endpoint
		spec  corev1.ServiceSpec
		want  []string
	}{
		{"cluster_ip_of_older", corev1.ServiceSpec{ClusterIP: "10.1.0.1", Ports: port(80, "TCP")}, corev1.ServiceSpec{ExternalIPs: []string{"10.1.0.1", "192.0.2.1"}}, []string{"192.0.2.1"}},
		{"other_port_of_cluster_ip", corev1.ServiceSpec{ClusterIP: "10.1.0.1", Ports: port(81, "TCP")}, corev1.ServiceSpec{ExternalIPs: []string{"10.1.0.1", "192.0.2.1"}}, []string{"192.0.2.1"}},
		{"address_of_pod", corev1.ServiceSpec{}, corev1.ServiceSpec{ExternalIPs: []string{pod, "192.0.2.1"}}, []string{"192.0.2.1"}},
		{"address_of_stopped_pod", corev1.ServiceSpec{}, corev1.ServiceSpec{ExternalIPs: []string{stopped}}, []string{stopped}},
		{"address_of_node", corev1.ServiceSpec{}, corev1.ServiceSpec{ExternalIPs: []string{node}}, []string{node}},
		{"external_ip_of_older", corev1.ServiceSpec{ExternalIPs: []string{"192.0.2.1"}, Ports: port(80, "TCP")}, corev1.ServiceSpec{ExternalIPs: []string{"192.0.2.1", "192.0.2.2"}}, []string{"192.0.2.2"}},
		{"other_port_of_external_ip", corev1.ServiceSpec{ExternalIPs: []string{"192.0.2.1"}, Ports: port(81, "TCP")}, corev1.ServiceSpec{ExternalIPs: []string{"192.0.2.1"}}, []string{"192.0.2.1"}},
		{"other_protocol_of_external_ip", corev1.ServiceSpec{ExternalIPs: []string{"192.0.2.1"}, Ports: port(80, "UDP")}, corev1.ServiceSpec{ExternalIPs: []string{"192.0.2.1"}}, []string{"192.0.2.1"}},
		{"address_twice", corev1.ServiceSpec{}, corev1.ServiceSpec{ExternalIPs: []string{"192.0.2.1", "192.0.2.1"}}, []string{"192.0.2.1"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := newMemoryCache(t)
			older, _ := governedService("a", "older", 2, "", func(s *corev1.Service) { s.Spec = tt.older })
			newer, slice := governedService("a", "a", 1, pod, func(s *corev1.Service) { s.Spec.ClusterIP, s.Spec.ExternalIPs = "10.1.0.9", tt.spec.ExternalIPs })
			m.put(t, egressPolicy("ns", "p", "app", nil), testPod("pod", "1", nil), newer, older, slice,
				testPod("stopped", "1", func(p *corev1.Pod) { p.Status.PodIPs[0].IP, p.Status.Phase = stopped, corev1.PodSucceeded }),
				testPod("host-network", "1", func(p *corev1.Pod) { p.Status.PodIPs[0].IP, p.Spec.HostNetwork = node, true }))
			got := build(t, newBuilder(m)).global.resources["service/a/a"].GetService().GetClusterIps()
			if want := append([]string{"10.1.0.9"}, tt.want...); !slices.Equal(got, want) {
				t.Errorf("addresses = %v, want %v", got, want)
			}
		})
	}
}

// Services of one namespace must not use the space that the others need.
func TestServiceLimits(t *testing.T) {
	const pod = "10.0.0.1"
	ports := func(external, ports int) func(*corev1.Service) {
		return func(s *corev1.Service) {
			s.Spec.ExternalIPs, s.Spec.Ports = externalIPs(external), portRange(ports)
		}
	}
	clusterIP := func(i int) string { return fmt.Sprintf("10.1.0.%d", i+1) }
	tests := []struct {
		name string
		// from the oldest to the newest
		services []func(*corev1.Service)
		want     []string
	}{
		{"all_pairs", []func(*corev1.Service){ports(1023, 64)}, []string{"service/a/z0"}},
		{"too_many_pairs", []func(*corev1.Service){ports(1, 1), ports(1024, 64), ports(1, 65)}, []string{"service/a/z0", "service/a/x2"}},
		{"pairs_together", []func(*corev1.Service){ports(1000, 40), ports(1000, 40), ports(1, 1)}, []string{"service/a/z0", "service/a/x2"}},
		{"all_addresses", []func(*corev1.Service){ports(4096, 1)}, []string{"service/a/z0"}},
		{"too_many_addresses", []func(*corev1.Service){ports(4097, 1)}, nil},
		{"addresses_together", []func(*corev1.Service){ports(4000, 1), ports(97, 1), ports(96, 1)}, []string{"service/a/z0", "service/a/x2"}},
		{"addresses_without_port", []func(*corev1.Service){ports(4097, 0)}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := newMemoryCache(t)
			m.put(t, egressPolicy("ns", "p", "app", nil), testPod("pod", "1", nil))
			for i, change := range slices.Backward(tt.services) { // not in the order of the age
				s, slice := governedService("a", fmt.Sprintf("%c%d", 'z'-i, i), int64(10-i), pod, change)
				s.Spec.ClusterIP = clusterIP(i)
				for j := range s.Spec.ExternalIPs { // no address of a different Service
					s.Spec.ExternalIPs[j] = fmt.Sprintf("192.%d.%d.%d", i, j>>8, j&255)
				}
				m.put(t, s, slice)
			}
			s, slice := governedService("b", "other", 0, pod, ports(1, 1))
			s.Spec.ExternalIPs[0] = "203.0.113.1"
			m.put(t, s, slice)
			b := newBuilder(m)
			resources := build(t, b).global.resources
			if resources["service/b/other"] == nil {
				t.Error("the Service of the other namespace is absent")
			}
			var got []string
			for i := range tt.services {
				name := fmt.Sprintf("service/a/%c%d", 'z'-i, i)
				s := resources[name].GetService()
				if len(s.GetClusterIps()) > 1 {
					got = append(got, name)
				} else if want := (&pb.Service{ClusterIps: []string{clusterIP(i)}}); !proto.Equal(s, want) {
					// The kernel needs this address to stop a packet that would lose its label.
					t.Errorf("%s = %v, want %v", name, s, want)
				}
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("complete services = %v, want %v", got, tt.want)
			}
			if got, want := len(b.faults), len(tt.services)-len(tt.want); got != want {
				t.Errorf("faults = %v, want %d", b.faults, want)
			}
			eventually(t, func() error { // the replicas set the same metric
				build(t, b)
				if got, want := testutil.ToFloat64(rejectedServices), float64(len(tt.services)-len(tt.want)); got != want {
					return fmt.Errorf("rhodamine_controller_rejected_services = %v, want %v", got, want)
				}
				return nil
			})
		})
	}
}

// The addresses of rejected Services must not use the space of the other namespaces.
func TestRejectedServicesLimit(t *testing.T) {
	const pod = "10.0.0.1"
	m := newMemoryCache(t)
	m.put(t, egressPolicy("ns", "p", "app", nil), testPod("pod", "1", nil))
	for i := range policy.MaxExternalIPs + 2 {
		s, slice := governedService("a", fmt.Sprintf("s%d", i), int64(-i), pod, func(s *corev1.Service) { s.Spec.ClusterIP = fmt.Sprintf("10.1.%d.%d", i>>8, i&255) })
		if i == 0 {
			s.Spec.Ports = portRange(policy.MaxServicePorts)
		}
		m.put(t, s, slice)
	}
	if got, want := len(names(build(t, newBuilder(m)).global.all(), "service/a/")), policy.MaxExternalIPs+1; got != want {
		t.Errorf("nodes get %d Services, want %d", got, want)
	}
}

// The size of the message must not be a product of ports and endpoints.
func TestServiceWithManyPortsAndEndpoints(t *testing.T) {
	m := newMemoryCache(t)
	s, slice := governedService("a", "s", 0, "10.0.0.1", func(s *corev1.Service) { s.Spec.ClusterIP, s.Spec.Ports = "10.1.0.1", portRange(20000) })
	slice.Ports = nil
	for i := range 20000 {
		slice.Ports = append(slice.Ports, discoveryv1.EndpointPort{Name: new(fmt.Sprint(i)), Port: new(int32(8080))})
	}
	for i := range 999 {
		slice.Endpoints = append(slice.Endpoints, discoveryv1.Endpoint{Addresses: []string{fmt.Sprintf("10.2.%d.%d", i>>8, i&255)}})
	}
	m.put(t, egressPolicy("ns", "p", "app", nil), testPod("pod", "1", nil), s, slice)
	got := build(t, newBuilder(m)).global.resources["service/a/s"].GetService()
	if len(got.GetPorts()) != 20000 || len(got.GetEndpoints()) != 1 || len(got.Endpoints[0].Ports) != 20000 || len(got.Endpoints[0].Ips) != 1000 {
		t.Errorf("service has %d ports and %d groups of endpoints, want 20000 ports and one group with 1000 endpoints", len(got.GetPorts()), len(got.GetEndpoints()))
	}

	for i := range 300 {
		more := slice.DeepCopy()
		more.Name = fmt.Sprint("s-", i)
		for j := range more.Endpoints {
			more.Endpoints[j].Addresses[0] = netip.AddrFrom16([16]byte{0xfd, 14: byte(i), 1: byte(i >> 8), 13: byte(j >> 8), 15: byte(j)}).String()
		}
		m.put(t, more)
	}
	b := newBuilder(m)
	want := &pb.Service{ClusterIps: []string{"10.1.0.1"}}
	if got := build(t, b).global.resources["service/a/s"].GetService(); !proto.Equal(got, want) || len(b.faults) != 1 {
		t.Errorf("a Service above %d MiB has %d endpoints and the faults %v, want only its address and one fault", policy.MaxSize>>20, len(got.GetEndpoints()), b.faults)
	}
}

func TestEndpoints(t *testing.T) {
	yes, no := true, false
	svc := &corev1.Service{Spec: corev1.ServiceSpec{Ports: []corev1.ServicePort{{Name: "http", Port: 80, Protocol: "TCP"}, {Name: "admin", Port: 81}, {Name: "dns", Port: 53, Protocol: "UDP"}}}}
	slice := func(ports map[string]int32, endpoints ...discoveryv1.Endpoint) *discoveryv1.EndpointSlice {
		s := &discoveryv1.EndpointSlice{Endpoints: endpoints}
		for name, port := range ports {
			protocol := corev1.ProtocolTCP
			if name == "dns" {
				protocol = corev1.ProtocolUDP
			}
			s.Ports = append(s.Ports, discoveryv1.EndpointPort{Name: &name, Port: &port, Protocol: &protocol})
		}
		return s
	}
	endpoint := func(ip string, ready, serving *bool) discoveryv1.Endpoint {
		return discoveryv1.Endpoint{Addresses: []string{ip}, Conditions: discoveryv1.EndpointConditions{Ready: ready, Serving: serving}}
	}
	http := map[string]int32{"http": 8080}
	both := map[string]int32{"http": 8080, "admin": 8081, "dns": 53, "other": 1}
	udp := slice(http, endpoint("10.0.0.1", &yes, nil))
	udp.Ports[0].Protocol = new(corev1.ProtocolUDP)
	tests := []struct {
		name   string
		slices []*discoveryv1.EndpointSlice
		want   []*pb.Service_Endpoints
	}{
		{
			"ready_only",
			[]*discoveryv1.EndpointSlice{
				slice(http, endpoint("10.0.0.2", nil, nil), endpoint("10.0.0.1", &yes, &yes), endpoint("10.0.0.3", &no, &yes)),
				slice(http, endpoint("10.0.0.1", &yes, nil), endpoint("name", &yes, nil)), slice(map[string]int32{"other": 1}, endpoint("10.0.0.4", &yes, nil)),
			},
			[]*pb.Service_Endpoints{{Ips: []string{"10.0.0.1", "10.0.0.2"}, Ports: map[uint32]uint32{80: 8080}}},
		},
		{"other_protocol", []*discoveryv1.EndpointSlice{udp}, []*pb.Service_Endpoints{}},
		{
			"terminating",
			[]*discoveryv1.EndpointSlice{slice(http, endpoint("10.0.0.1", &no, &yes), endpoint("10.0.0.2", &no, &no))},
			[]*pb.Service_Endpoints{{Ips: []string{"10.0.0.1"}, Ports: map[uint32]uint32{80: 8080}}},
		},
		{
			"terminating_for_one_port",
			[]*discoveryv1.EndpointSlice{slice(http, endpoint("10.0.0.1", &yes, &yes)), slice(both, endpoint("10.0.0.2", &no, &yes))},
			[]*pb.Service_Endpoints{{Ips: []string{"10.0.0.1"}, Ports: map[uint32]uint32{80: 8080}}, {Ips: []string{"10.0.0.2"}, Ports: map[uint32]uint32{81: 8081}}},
		},
		{
			"other_number",
			[]*discoveryv1.EndpointSlice{slice(both, endpoint("10.0.0.1", &yes, nil)), slice(map[string]int32{"http": 9090, "dns": 9091}, endpoint("::ffff:10.0.0.2", &yes, nil))},
			[]*pb.Service_Endpoints{{Ips: []string{"10.0.0.1"}, Ports: map[uint32]uint32{80: 8080, 81: 8081}}, {Ips: []string{"10.0.0.2"}, Ports: map[uint32]uint32{80: 9090}}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for range 2 {
				if diff := cmp.Diff(tt.want, endpoints(svc, tt.slices), protocmp.Transform()); diff != "" {
					t.Errorf("endpoints (-want +got):\n%s", diff)
				}
				slices.Reverse(tt.slices)
			}
		})
	}
}
