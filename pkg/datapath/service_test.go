//go:build linux

package datapath

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	pb "github.com/isoyuki/laminar/api/proto/v1alpha1"
	"github.com/isoyuki/laminar/pkg/lattice"
)

var serviceAddr = netip.MustParseAddr("10.96.0.1")

// service is a Service with one endpoint. The CNI programs at the device of the
// client change its address, as kube-proxy does.
type service struct {
	a, b           *geneveNode // of the client and of the server
	client, server *pod
	from, to       *sock
	addr           netip.AddrPort
}

func newService(t *testing.T, a, b *geneveNode, client, server *pod) *service {
	t.Helper()
	for name, addr := range map[string]netip.Addr{cniVarService: serviceAddr, cniVarEndpoint: server.v4} {
		if err := a.cni.Variables[name].Set(binary.NativeEndian.Uint32(addr.AsSlice())); err != nil {
			t.Fatal(err)
		}
	}
	device := a.host[client.process].Attrs().Index
	a.attach(t, cniProgToService, device, ebpf.AttachTCXIngress)
	a.attach(t, cniProgFromService, device, ebpf.AttachTCXEgress)
	client.route(t, serviceAddr, server.v4)
	s := &service{a: a, b: b, client: client, server: server}
	s.from, s.to = client.listen(t, unix.SOCK_DGRAM, client.v4, 0), server.listen(t, unix.SOCK_DGRAM, server.v4, 0)
	s.addr = netip.AddrPortFrom(serviceAddr, s.to.addr(t).Port())
	return s
}

func (p *process) route(t *testing.T, to, gateway netip.Addr) {
	t.Helper()
	h := handleAt(t, p.netns)
	eth0, err := h.LinkByName("eth0")
	if err != nil {
		t.Fatal(err)
	}
	if err := h.RouteAdd(&netlink.Route{
		LinkIndex: eth0.Attrs().Index, Dst: ipNet(netip.PrefixFrom(to, to.BitLen())), Gw: net.IP(gateway.AsSlice()),
	}); err != nil {
		t.Fatal(err)
	}
}

// reset removes the labels of both pods, and what the nodes know about them.
func (s *service) reset(t *testing.T, geneve bool) {
	t.Helper()
	s.a.Reset(s.client.slot)
	s.b.Reset(s.server.slot)
	for _, n := range []*geneveNode{s.a, s.b} {
		for _, addr := range []netip.Addr{s.client.v4, s.server.v4, serviceAddr} {
			if err := n.DeletePeer(addr); err != nil {
				t.Fatal(err)
			}
		}
	}
	err := errors.Join(s.a.SetLocalPeer(s.client.v4, s.client.slot), s.b.SetLocalPeer(s.server.v4, s.server.slot), s.a.SetService(serviceAddr, geneve))
	if s.a != s.b {
		err = errors.Join(err, s.a.SetPeer(s.server.v4, true), s.b.SetPeer(s.client.v4, true))
	}
	if err != nil {
		t.Fatal(err)
	}
}

// ask sends a request. It returns the address of the client that the server gets.
func (s *service) ask(t *testing.T, from *sock) netip.AddrPort {
	t.Helper()
	if err := from.sendTo("request", s.addr); err != nil {
		t.Fatalf("sending to the Service = %v", err)
	}
	return s.to.mustReceive(t, "request")
}

// reply sends data with a label to the client.
func (s *service) reply(t *testing.T, l lattice.Label, to netip.AddrPort) {
	t.Helper()
	s.b.Join(s.server.slot, l)
	if err := s.to.sendTo("reply", to); err != nil {
		t.Fatalf("sending a reply = %v", err)
	}
}

func (s *service) want(t *testing.T, client, server lattice.Label) {
	t.Helper()
	if got := s.a.Label(s.client.slot); got != client {
		t.Errorf("the label of the client = %+v, want %+v", got, client)
	}
	if got := s.b.Label(s.server.slot); got != server {
		t.Errorf("the label of the server = %+v, want %+v", got, server)
	}
}

func TestService(t *testing.T) {
	for _, place := range []string{"same node", "different node"} {
		t.Run(place, func(t *testing.T) { testService(t, place == "different node") })
	}
}

func testService(t *testing.T, remote bool) {
	a, b := geneveNodes(t)
	a.enable(t)
	b.enable(t)
	client, server := a.own, b.own
	if !remote {
		b, client, server = a, a.governed(t, "client", 0), a.governed(t, "server", 0)
	}
	s := newService(t, a, b, client, server)

	t.Run("request", func(t *testing.T) {
		s.reset(t, true)
		a.Join(client.slot, secret)
		s.ask(t, s.from)
		s.want(t, secret, secret)
	})
	t.Run("request from a raw socket", func(t *testing.T) {
		s.reset(t, true)
		a.Join(client.slot, secret)
		raw := client.socket(t, unix.AF_INET, unix.SOCK_RAW, unix.IPPROTO_UDP)
		if err := raw.sendTo(string(udp(s.from.addr(t).Port(), s.addr.Port(), "request")), netip.AddrPortFrom(serviceAddr, 0)); err != nil {
			t.Fatal(err)
		}
		s.to.mustReceive(t, "request")
		s.want(t, secret, secret)
	})
	t.Run("no label", func(t *testing.T) {
		s.reset(t, true)
		s.reply(t, lattice.Bottom, s.ask(t, s.from))
		s.from.mustReceive(t, "reply")
		s.want(t, lattice.Bottom, lattice.Bottom)
	})
	for _, geneve := range []bool{true, false} {
		t.Run(fmt.Sprintf("reply, geneve = %t", geneve), func(t *testing.T) {
			s.reset(t, geneve)
			s.reply(t, secret, s.ask(t, s.from))
			if from := s.from.mustReceive(t, "reply"); from != s.addr {
				t.Errorf("the source of the reply = %s, want %s", from, s.addr)
			}
			s.want(t, secret, secret)
		})
		t.Run(fmt.Sprintf("Service known after the request, geneve = %t", geneve), func(t *testing.T) {
			s.reset(t, geneve)
			if err := a.DeletePeer(serviceAddr); err != nil {
				t.Fatal(err)
			}
			to := s.ask(t, s.from)
			if err := a.SetService(serviceAddr, geneve); err != nil {
				t.Fatal(err)
			}
			s.reply(t, secret, to)
			s.from.mustReceive(t, "reply")
			s.want(t, secret, secret)
		})
	}
	t.Run("Service not known", func(t *testing.T) {
		s.reset(t, false)
		if err := a.DeletePeer(serviceAddr); err != nil {
			t.Fatal(err)
		}
		s.reply(t, secret, s.ask(t, s.from))
		s.from.mustReceive(t, "reply")
		s.want(t, secret, secret)
	})
	if remote {
		testRemoteService(t, s)
	}
	t.Run("TaskScope", func(t *testing.T) {
		if !a.caps.TaskScope {
			t.Skip("the kernel does not support TaskScope")
		}
		s.reset(t, true)
		if err := a.SetPod(client.id, Pod{Slot: client.slot, Policy: policyID, Flags: TaskScope}); err != nil {
			t.Fatal(err)
		}
		worker := client.spawn(t)
		from := worker.listen(t, unix.SOCK_DGRAM, client.v4, 0)
		s.reply(t, secret, s.ask(t, from))
		from.mustReceive(t, "reply")
		var got coreTask
		if err := a.core.Maps[coreMapTasks].Lookup(uint32(worker.pid), &got); err != nil || got.Label.lattice() != secret {
			t.Errorf("the label of the process = %+v, %v, want %+v", got.Label, err, secret)
		}
		s.want(t, lattice.Bottom, secret)
	})
}

func testRemoteService(t *testing.T, s *service) {
	t.Run("source that the node does not know", func(t *testing.T) {
		s.reset(t, true)
		if err := s.b.DeletePeer(s.client.v4); err != nil {
			t.Fatal(err)
		}
		s.a.Join(s.client.slot, secret)
		if err := s.from.sendTo("data", s.to.addr(t)); err != nil {
			t.Fatal(err)
		}
		s.to.mustReceive(t, "data")
		s.want(t, secret, secret)
	})
	t.Run("new endpoint on a node without Geneve", func(t *testing.T) {
		s.reset(t, true)
		if err := s.a.SetPeer(s.server.v4, false); err != nil {
			t.Fatal(err)
		}
		s.a.Join(s.client.slot, secret)
		if err := s.from.sendTo("request", s.addr); err != nil {
			t.Fatal(err)
		}
		s.to.mustNotReceive(t, "from a pod with a label")
		s.a.event(t, func(e Event) bool {
			return e.Kind == EventViolation && e.Blocked && e.Label == secret && e.Remote.Addr() == s.server.v4
		})
	})
	t.Run("new Geneve device", func(t *testing.T) {
		s.reset(t, true)
		s.reply(t, lattice.Bottom, s.ask(t, s.from))
		s.from.mustReceive(t, "reply")
		to := s.ask(t, s.from)
		if err := s.a.bridge.LinkDel(&netlink.Geneve{LinkAttrs: netlink.LinkAttrs{Index: s.a.device}}); err != nil {
			t.Fatal(err)
		}
		s.a.addDevice(t)
		time.Sleep(maxLabelAge)
		s.reply(t, secret, to)
		s.from.mustNotReceive(t, "from a Service without the programs of Geneve")
		s.a.event(t, func(e Event) bool { return e.Kind == EventViolation && e.Blocked && e.Remote == s.addr })
		s.a.enable(t)
		s.reply(t, secret, to)
		s.from.mustReceive(t, "reply")
		s.want(t, secret, secret)
	})
}

// The hooks at the socket must be sufficient without a CNI.
func TestServiceWithoutGeneve(t *testing.T) {
	n := newNode(t)
	n.policy(t, policyID, guard(everyIPv4, &pb.Rule{}))
	client, server := n.governed(t, "client", 0), n.external(t, "server")
	if err := n.SetService(serviceAddr, false); err != nil {
		t.Fatal(err)
	}
	client.route(t, serviceAddr, server.v4)
	proxy := n.proxy(t, n.wire(t, client), unix.SOCK_STREAM, loopback4, wirePort)
	web := netip.AddrPortFrom(serviceAddr, 80)
	send := func() error { return client.socket(t, unix.AF_INET, unix.SOCK_DGRAM, 0).sendTo("request", web) }
	raw := func() error {
		return client.socket(t, unix.AF_INET, unix.SOCK_RAW, unix.IPPROTO_UDP).sendTo(string(udp(1, 80, "request")), netip.AddrPortFrom(serviceAddr, 0))
	}
	if err := errors.Join(send(), raw()); err != nil {
		t.Errorf("sending without a label = %v", err)
	}
	n.Join(client.slot, secret)
	for name, send := range map[string]func() error{"UDP": send, "raw": raw} {
		if err := send(); !errors.Is(err, unix.EPERM) {
			t.Errorf("%s: sending with a label = %v, want EPERM", name, err)
		}
	}
	if err := client.socket(t, unix.AF_INET, unix.SOCK_STREAM, 0).connect(web); err != nil {
		t.Fatalf("connect() = %v", err)
	}
	proxy.accept(t)
}

// A connection can be older than the address of the peer. Geneve does not carry
// its label.
func TestTCPWithoutProxy(t *testing.T) {
	t.Run("with process hooks", func(t *testing.T) { testTCPWithoutProxy(t, newNode(t)) })
	t.Run("without process hooks", func(t *testing.T) {
		testTCPWithoutProxy(t, newNode(t, func(_ *Config, c *Capabilities) { c.Hooks, c.TaskScope = HooksNone, false }))
	})
}

func testTCPWithoutProxy(t *testing.T, n *node) {
	if err := n.setGeneve(coreVarGeneveSends, true); err != nil {
		t.Fatal(err)
	}
	n.policy(t, policyID, guard(everyIPv4, &pb.Rule{}))
	client, server := n.governed(t, "client", 0), n.governed(t, "server", 0)
	for _, p := range []*pod{client, server} {
		if err := n.DeletePeer(p.v4); err != nil {
			t.Fatal(err)
		}
	}
	near, far := open(t, client.process, server.process, unix.SOCK_STREAM)
	if err := errors.Join(n.SetLocalPeer(client.v4, client.slot), n.SetLocalPeer(server.v4, server.slot)); err != nil {
		t.Fatal(err)
	}
	if err := far.send("data"); err != nil {
		t.Errorf("sending without a label = %v", err)
	}
	near.mustReceive(t, "data")

	n.Join(server.slot, secret)
	err := far.send("secret")
	if n.caps.Hooks != HooksNone && !errors.Is(err, unix.EPERM) {
		t.Errorf("sending with a label = %v, want EPERM", err)
	}
	near.mustNotReceive(t, "from a pod with a label")
	if got := n.Label(client.slot); got != lattice.Bottom {
		t.Errorf("the label of the client = %+v, want the bottom label", got)
	}
}

// The MTU of the pod has space for the Geneve header, but not for the option.
func TestGeneveFragments(t *testing.T) {
	a, b := geneveNodes(t)
	a.enable(t)
	b.enable(t)
	h := handleAt(t, a.own.netns)
	eth0, err := h.LinkByName("eth0")
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(h.LinkSetMTU(eth0, 1450), a.SetPeer(b.own.v4, true), b.SetPeer(a.own.v4, true)); err != nil {
		t.Fatal(err)
	}
	a.Join(a.own.slot, secret)
	receiver := b.own.listen(t, unix.SOCK_DGRAM, b.own.v4, 0)
	data := strings.Repeat("x", 4000)
	if err := a.own.socket(t, unix.AF_INET, unix.SOCK_DGRAM, 0).sendTo(data, receiver.addr(t)); err != nil {
		t.Fatal(err)
	}
	receiver.mustReceive(t, data)
	if got := b.Label(b.own.slot); got != secret {
		t.Errorf("the label of the receiver = %+v, want %+v", got, secret)
	}
}
