//go:build linux

package datapath

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/link"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"

	pb "github.com/isochore/rhodamine/api/proto/v1alpha1"
	"github.com/isochore/rhodamine/pkg/lattice"
)

const (
	packetSocket = "packet socket"
	tapDevice    = "tap device"
)

func removeAllAddresses(index int) error {
	l, err := netlink.LinkByIndex(index)
	if err != nil {
		return err
	}
	addrs, err := addresses(l, netlink.FAMILY_ALL)
	if err != nil {
		return err
	}
	for _, a := range addrs {
		if a.IP.IsLinkLocalUnicast() {
			continue
		}
		if err := netlink.AddrDel(l, &netlink.Addr{IPNet: a.IPNet}); err != nil {
			return fmt.Errorf("removing %s: %w", a, err)
		}
	}
	return nil
}

func openTap(name string) (int, error) {
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return 0, err
	}
	r, err := unix.NewIfreq(name)
	if err != nil {
		return 0, err
	}
	r.SetUint16(unix.IFF_TAP | unix.IFF_NO_PI | unix.IFF_VNET_HDR)
	if err := unix.IoctlIfreq(fd, unix.TUNSETIFF, r); err != nil {
		return 0, fmt.Errorf("making the tap device: %w", err)
	}
	return fd, unix.IoctlSetInt(fd, unix.TUNSETOFFLOAD, unix.TUN_F_CSUM|unix.TUN_F_TSO4|unix.TUN_F_TSO6)
}

func pump(from, to int) {
	for data := make([]byte, 1<<17); ; {
		n, err := unix.Read(from, data)
		if errors.Is(err, unix.EBADF) {
			return
		}
		if n > 0 {
			_, _ = unix.Write(to, data[:n]) // The network can refuse or lose a frame.
		}
	}
}

// guest is a pod whose process copies the frames between the network and a different
// network stack, as a sandbox does.
type guest struct {
	*pod
	runtime *process // starts the sandbox
	stack   *process // the application, with the address of the pod
	device  *sock    // the packet socket or the tap device
}

// ReleaseRuntimes runs in the network of the node, as the agent does.
func (n *node) ReleaseRuntimes() error { return inNetns(n.netns, n.Datapath.ReleaseRuntimes) }

// watch releases the runtimes, as the agent does.
func (n *node) watch(t testing.TB) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	d := n.Datapath
	go func() {
		done <- d.WatchRuntimes(ctx, func() {
			if err := inNetns(n.netns, d.ReleaseRuntimes); err != nil {
				t.Errorf("ReleaseRuntimes() = %v", err)
			}
		})
	}()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("WatchRuntimes() = %v", err)
		}
	})
}

// sandbox starts a pod with a guest that the agent does not know. watch must run.
func (n *node) sandbox(t testing.TB, name, kind string, prepare ...func(p *pod)) *guest {
	t.Helper()
	g := &guest{pod: n.pod(t, name, "burstable")}
	for _, f := range prepare {
		f(g.pod)
	}
	g.runtime = n.starter(t, g.pod)
	g.device = g.open(t, kind, "eth0")
	g.stack = startProcess(t, processConfig{name: name + " guest", cgroup: n.cfg.CgroupRoot})
	g.stack.v4, g.stack.v6 = g.v4, g.v6
	outside := startProcess(t, processConfig{name: "outside of the guest", cgroup: n.cfg.CgroupRoot})
	connectStack(t, g.stack, outside, "eth0", linkAt(t, g.netns, "eth0").Attrs().HardwareAddr)
	// The pod must not send with a packet socket in a network namespace without a border.
	inner := outside.packets(t, linkAt(t, outside.netns, "eth0"))
	outer := outside.must(t, Call{Op: "inherit", FD: g.device.fd, Value: g.pid}).N
	outside.must(t, Call{Op: "pump", FD: outer, File: inner.fd})
	return g
}

// packets returns a socket for the frames of an interface.
func (p *process) packets(t testing.TB, l netlink.Link) *sock {
	t.Helper()
	s := p.socket(t, unix.AF_PACKET, unix.SOCK_RAW, 0)
	s.set(t, unix.SOL_PACKET, unix.PACKET_VNET_HDR, 1)
	p.must(t, Call{Op: "bind", FD: s.fd, Family: unix.AF_PACKET, Interface: uint32(l.Attrs().Index)})
	return s
}

// open gives the process of the pod a device for the frames of an interface.
func (g *guest) open(t testing.TB, kind, name string) *sock {
	t.Helper()
	h, link := handleAt(t, g.netns), linkAt(t, g.netns, name)
	if kind == packetSocket {
		g.runtime.must(t, Call{Op: "remove addresses", Interface: uint32(link.Attrs().Index)})
		return g.take(t, g.runtime.packets(t, link))
	}
	s := &sock{p: g.runtime, fd: g.runtime.must(t, Call{Op: "tap", Path: "tap-" + name}).N}
	tap := linkAt(t, g.netns, "tap-"+name)
	mirror(t, h, link, tap)
	mirror(t, h, tap, link)
	if err := h.LinkSetUp(tap); err != nil {
		t.Fatal(err)
	}
	return g.take(t, s)
}

// starter returns the runtime that starts the sandbox of a pod.
func (n *node) starter(t testing.TB, p *pod) *process {
	t.Helper()
	if err := n.permitSandboxes(); err != nil {
		t.Fatal(err)
	}
	return startProcess(t, processConfig{name: "runtime", cgroup: n.cfg.CgroupRoot, netns: p.netns, program: "containerd-shim-test"})
}

// take moves a file from a different process into the pod.
func (p *pod) take(t testing.TB, s *sock) *sock {
	t.Helper()
	fd := p.must(t, Call{Op: "inherit", FD: s.fd, Value: s.p.pid}).N
	s.close(t)
	return &sock{p: p.process, fd: fd}
}

// guest starts a guest with a policy set.
func (n *node) guest(t testing.TB, name, kind string, flags uint32) *guest {
	t.Helper()
	g := n.sandbox(t, name, kind)
	n.registerGuest(t, g, flags)
	return g
}

func (n *node) registerGuest(t testing.TB, g *guest, flags uint32) {
	t.Helper()
	id, err := NodeNetns(g.netns, n.netns)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := n.SetGuest(g.netns, g.id); err != nil || !ok {
		t.Fatalf("SetGuest() = %t, %v, want a border", ok, err)
	}
	n.register(t, g.pod, Pod{Slot: uint32(n.next), Policy: policyID, Flags: flags | Sandbox, NodeNetns: id})
	for _, addr := range []netip.Addr{g.v4, g.v6} {
		if err := n.SetLocalPeer(addr, g.slot); err != nil {
			t.Fatal(err)
		}
	}
}

// mirror sends each frame that arrives at one interface to a different one, as Kata does.
func mirror(t testing.TB, h *netlink.Handle, from, to netlink.Link) {
	t.Helper()
	index := from.Attrs().Index
	ingress := &netlink.Ingress{QdiscAttrs: netlink.QdiscAttrs{
		LinkIndex: index, Handle: netlink.MakeHandle(0xffff, 0), Parent: netlink.HANDLE_INGRESS,
	}}
	if err := h.QdiscAdd(ingress); err != nil {
		t.Fatal(err)
	}
	if err := h.FilterAdd(&netlink.MatchAll{
		FilterAttrs: netlink.FilterAttrs{
			LinkIndex: index, Parent: netlink.MakeHandle(0xffff, 0), Priority: 1, Protocol: unix.ETH_P_ALL,
		},
		Actions: []netlink.Action{netlink.NewMirredAction(to.Attrs().Index)},
	}); err != nil {
		t.Fatal(err)
	}
}

// connectStack gives the address of the pod to the guest, and one interface for all other hosts.
func connectStack(t testing.TB, stack, outside *process, peer string, mac []byte) {
	t.Helper()
	space, err := netns.GetFromPath(outside.netns)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = space.Close() }()
	h := handleAt(t, stack.netns)
	eth0 := &netlink.Veth{
		LinkAttrs: netlink.LinkAttrs{Name: "eth0", HardwareAddr: mac}, PeerName: peer, PeerNamespace: netlink.NsFd(space),
	}
	if err := h.LinkAdd(eth0); err != nil {
		t.Fatal(err)
	}
	for _, prefix := range []netip.Prefix{netip.PrefixFrom(stack.v4, 16), netip.PrefixFrom(stack.v6, 64)} {
		if err := h.AddrAdd(eth0, &netlink.Addr{IPNet: ipNet(prefix), Flags: unix.IFA_F_NODAD}); err != nil {
			t.Fatal(err)
		}
	}
	if err := handleAt(t, outside.netns).LinkSetUp(linkAt(t, outside.netns, peer)); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"lo", "eth0"} {
		if err := h.LinkSetUp(linkAt(t, stack.netns, name)); err != nil {
			t.Fatal(err)
		}
	}
	for _, all := range []string{everyIPv4, everyIPv6} {
		if err := h.RouteAdd(&netlink.Route{LinkIndex: eth0.Index, Dst: ipNet(netip.MustParsePrefix(all))}); err != nil {
			t.Fatal(err)
		}
	}
}

// newGuestNode skips a test before it loads the programs if the kernel cannot run it.
func newGuestNode(t *testing.T, kind string, options ...nodeOption) *node {
	t.Helper()
	if _, err := os.Stat("/dev/net/tun"); err != nil && kind == tapDevice {
		t.Skip("the kernel has no tap devices")
	}
	return newNode(t, append(options, func(_ *Config, c *Capabilities) {
		if !c.Sandboxes() {
			t.Skip("the kernel does not support sandboxes")
		}
	})...)
}

func eachGuest(t *testing.T, f func(t *testing.T, n *node, kind string)) {
	for _, kind := range []string{packetSocket, tapDevice} {
		t.Run(kind, func(t *testing.T) {
			n := newGuestNode(t, kind)
			n.watch(t)
			f(t, n, kind)
		})
	}
}

// The guards of a pod apply to the frames of its guest.
func TestGuest(t *testing.T) {
	eachGuest(t, func(t *testing.T, n *node, kind string) {
		server := n.external(t, "server")
		n.policy(t, policyID, guard(everyIPv4, denySecret()), guard(everyIPv6, denySecret()))
		g := n.guest(t, "guest", kind, 0)
		for _, to := range []netip.Addr{server.v4, server.v6} {
			for _, typ := range []int{unix.SOCK_STREAM, unix.SOCK_DGRAM} {
				name := fmt.Sprintf("type %d to %s", typ, to)
				receiver := server.listen(t, typ, to, 0)
				client := g.stack.socket(t, familyOf(to), typ, 0)
				if err := client.connect(receiver.addr(t)); err != nil {
					t.Fatalf("%s: connect() = %v", name, err)
				}
				if err := client.send("public"); err != nil {
					t.Fatalf("%s: send() = %v", name, err)
				}
				listener := receiver
				if typ == unix.SOCK_STREAM {
					receiver, _ = receiver.accept(t)
				}
				from := receiver.mustReceive(t, "public")
				if typ == unix.SOCK_STREAM {
					from = receiver.peer(t)
				}
				if want := g.address(to); from.Addr() != want {
					t.Errorf("%s: the source = %s, want %s", name, from, want)
				}
				if err := receiver.sendTo("reply", from); err != nil {
					t.Fatal(err)
				}
				client.mustReceive(t, "reply")

				n.Join(g.slot, secret)
				if err := client.send("secret"); err != nil {
					t.Fatal(err)
				}
				receiver.mustNotReceive(t, name)
				if typ == unix.SOCK_STREAM {
					g.stack.socket(t, familyOf(to), typ, 0).mustNotConnect(t, listener.addr(t), name)
				}
				e := n.event(t, func(e Event) bool { return e.Kind == EventViolation && e.Remote == listener.addr(t) })
				if !e.Blocked || e.CgroupID != g.id || e.Label != secret {
					t.Errorf("%s: the event = %+v, want a blocked flow of the pod %d with %+v", name, e, g.id, secret)
				}
				n.Reset(g.slot)
			}
		}
	})
}

// forgetNeighbors makes the guest ask for the addresses of its neighbors now, and not some
// seconds later.
func (g *guest) forgetNeighbors(t testing.TB) {
	t.Helper()
	h, index := handleAt(t, g.stack.netns), linkAt(t, g.stack.netns, "eth0").Attrs().Index
	neighbors, err := h.NeighList(index, unix.AF_UNSPEC)
	if err != nil {
		t.Fatal(err)
	}
	for _, neighbor := range neighbors {
		_ = h.NeighDel(&neighbor) // The kernel keeps those for multicast.
	}
}

// address returns the address of the family of other.
func (p *process) address(other netip.Addr) netip.Addr {
	if other.Is4() {
		return p.v4
	}
	return p.v6
}

// The label of a source must be in the pod before the guest can read the data.
func TestGuestSource(t *testing.T) {
	eachGuest(t, func(t *testing.T, n *node, kind string) {
		server := n.external(t, "server")
		source := lattice.Label{Integrity: 64}
		n.policy(t, policyID,
			guard(netip.PrefixFrom(server.v4, 32).String(), &pb.Rule{Source: source.Proto()}),
			guard(netip.PrefixFrom(server.v6, 128).String(), &pb.Rule{Source: source.Proto()}))
		g := n.guest(t, "guest", kind, TaskScope) // No process can have the label.
		for _, remote := range []netip.Addr{server.v4, server.v6} {
			for _, inbound := range []bool{false, true} {
				from, to := g.stack, server
				if inbound {
					from, to = to, from
				}
				for _, typ := range []int{unix.SOCK_STREAM, unix.SOCK_DGRAM} {
					n.Reset(g.slot)
					listener := to.listen(t, typ, to.address(remote), 0)
					client := from.socket(t, familyOf(remote), typ, 0)
					if err := client.connect(listener.addr(t)); err != nil {
						t.Fatalf("connect() to %s = %v", listener.addr(t), err)
					}
					if err := client.send("data"); err != nil {
						t.Fatal(err)
					}
					if typ == unix.SOCK_STREAM {
						listener, _ = listener.accept(t)
					}
					listener.mustReceive(t, "data")
					want := source
					if typ == unix.SOCK_DGRAM && !inbound {
						want = lattice.Bottom
					}
					if got := n.Label(g.slot); got != want {
						t.Errorf("type %d, %s, inbound %t: the label = %+v, want %+v", typ, remote, inbound, got, want)
					}
				}
			}
		}
	})
}

// The programs of the border mark the frames that a guest can get. A sender that controls its
// network must not be able to do this.
func TestMarkOfSender(t *testing.T) {
	eachGuest(t, func(t *testing.T, n *node, kind string) {
		server := n.external(t, "server")
		source := lattice.Label{Integrity: 64}
		n.policy(t, policyID, guard(everyIPv4, &pb.Rule{Source: source.Proto()}))
		index := byte(4) // the last digit of FRAME_TO_SOCKET, or of FRAME_TO_TAP
		if kind == tapDevice {
			index = 5
		}
		g := n.sandbox(t, "guest", kind, func(p *pod) {
			p.v4 = netip.AddrFrom4([4]byte{10, 0, index, 0x6c})
			addr := &netlink.Addr{IPNet: ipNet(netip.PrefixFrom(p.v4, 32))}
			if err := handleAt(t, p.netns).AddrAdd(linkAt(t, p.netns, "eth0"), addr); err != nil {
				t.Fatal(err)
			}
		})
		n.registerGuest(t, g, 0)
		receiver := g.stack.listen(t, unix.SOCK_DGRAM, g.v4, 0)
		sender := server.socket(t, unix.AF_INET, unix.SOCK_DGRAM, 0)
		send := func(name string) {
			t.Helper()
			n.Reset(g.slot)
			if err := sender.sendTo("data", receiver.addr(t)); err != nil {
				t.Fatal(err)
			}
			receiver.mustReceive(t, "data")
			if got := n.Label(g.slot); got != source {
				t.Errorf("%s: the label = %+v, want %+v", name, got, source)
			}
		}
		send("no mark")
		marks := []uint32{0x6c770001, 0x6c770002, 0x6c770003, 0x6c770004, 0x6c770005}
		for _, mark := range marks {
			const tcIndex = 44 // in struct __sk_buff
			filter := attachTC(
				t, server.netns, "eth0", ebpf.AttachTCXEgress,
				asm.Mov.Imm(asm.R2, int32(0x6c00|mark&0xff)), asm.StoreMem(asm.R1, tcIndex, asm.R2, asm.Word),
				asm.Mov.Imm(asm.R0, -1), // TCX_PASS changes the field again
			)
			sender.set(t, unix.SOL_SOCKET, unix.SO_MARK, int(mark))
			send(fmt.Sprintf("mark %#x", mark))
			if err := filter.Close(); err != nil {
				t.Fatal(err)
			}
		}

		// Some CNIs give a frame of the node to a pod without a change of its mark.
		sender = n.hostPod(t).socket(t, unix.AF_INET, unix.SOCK_DGRAM, 0)
		send("pod in the network of the node")
		host := n.host[g.process].Attrs()
		attachTC(
			t, n.netns, host.Name, ebpf.AttachTCXEgress,
			asm.Mov.Imm(asm.R1, int32(host.Index)), asm.Mov.Imm(asm.R2, 1), asm.FnRedirect.Call(), // to the ingress
		)
		attachTC(
			t, n.netns, host.Name, ebpf.AttachTCXIngress,
			asm.Mov.Imm(asm.R1, int32(host.Index)), asm.Mov.Imm(asm.R2, 0), asm.FnRedirectPeer.Call(),
		)
		for _, mark := range marks {
			sender.set(t, unix.SOL_SOCKET, unix.SO_MARK, int(mark))
			send(fmt.Sprintf("mark %#x of the node", mark))
		}

		// The kernel copies a part of a source route to tc_index after TC_ACT_OK.
		plain := attachTC(t, n.netns, "br0", ebpf.AttachTCXEgress, asm.Mov.Imm(asm.R0, 0))
		sender.set(t, unix.SOL_SOCKET, unix.SO_MARK, 0x6c770002)
		send("TC_ACT_OK")
		frames := g.stack.packets(t, linkAt(t, g.stack.netns, "eth0"))
		const looseSourceRoute = 131
		route := append([]byte{looseSourceRoute, 7, 4}, g.v4.AsSlice()...)
		sender.p.must(t, Call{
			Op: "setsockopt", FD: sender.fd, Family: unix.IPPROTO_IP, Type: unix.IP_OPTIONS, Data: append(route, 0),
		})
		if err := sender.sendTo("source route", receiver.addr(t)); err != nil {
			t.Fatal(err)
		}
		if err := plain.Close(); err != nil {
			t.Fatal(err)
		}
		push := asm.Instructions{
			asm.Mov.Reg(asm.R1, asm.R6), asm.Mov.Imm(asm.R2, int32(swapPort(unix.ETH_P_8021Q))), asm.Mov.Imm(asm.R3, 0),
			asm.FnSkbVlanPush.Call(),
		}
		attachTC(
			t, n.netns, "br0", ebpf.AttachTCXEgress,
			slices.Concat(asm.Instructions{asm.Mov.Reg(asm.R6, asm.R1)}, push, push, asm.Instructions{asm.Mov.Imm(asm.R0, 0)})...,
		)
		if err := sender.sendTo("behind two tags", receiver.addr(t)); err != nil {
			t.Fatal(err)
		}
		if err := server.socket(t, unix.AF_INET, unix.SOCK_DGRAM, 0).sendTo("last", receiver.addr(t)); err != nil {
			t.Fatal(err)
		}
		if _, seen := sniff(t, frames, "last", []string{"source route", "behind two tags"}); len(seen) > 0 {
			t.Errorf("the guest got the frames %q, whose tc_index is from the source route of a socket", seen)
		}
	})
}

// tags are the VLAN tags of a frame. The kernel removes two with the ID 0: the first one before
// the programs, and the second one after them.
var tags = [][]uint16{nil, {unix.ETH_P_8021Q, unix.ETH_P_8021Q}}

func tagged(frame []byte, tags []uint16) []byte {
	f := slices.Clone(frame[:12])
	for _, protocol := range tags {
		f = binary.BigEndian.AppendUint32(f, uint32(protocol)<<16)
	}
	return append(f, frame[12:]...)
}

// The host stack of the pod must not answer a packet whose false source is the guest, because
// the answer has data of the sender and no label.
func TestReflection(t *testing.T) {
	eachGuest(t, func(t *testing.T, n *node, kind string) {
		attacker := n.external(t, "attacker")
		n.policy(t, policyID)
		g := n.guest(t, "guest", kind, 0)
		eth0 := linkAt(t, g.netns, "eth0")
		var linkLocal netip.Addr
		h := handleAt(t, g.netns)
		eventually(t, "the link-local address", func() bool {
			addrs, err := complete(func() ([]netlink.Addr, error) { return h.AddrList(eth0, unix.AF_INET6) })
			if err != nil {
				t.Fatal(err)
			}
			for _, a := range addrs {
				if a.IP.IsLinkLocalUnicast() && a.Flags&unix.IFA_F_TENTATIVE == 0 {
					linkLocal, _ = netip.AddrFromSlice(a.IP)
				}
			}
			return linkLocal.IsValid()
		})
		allNodes := netip.MustParseAddr("ff02::1")
		echo := func(content string) []byte {
			m := append([]byte{128, 0, 0, 0, 0, 1, 0, 1}, content...)
			copy(m[2:], sumWithAddresses(g.v6, allNodes, unix.IPPROTO_ICMPV6, m))
			return m
		}
		headers := func(next byte, data []byte) []byte { // more than the programs read
			h := bytes.Repeat([]byte{unix.IPPROTO_DSTOPTS, 0, 1, 4, 0, 0, 0, 0}, 8)
			h[len(h)-8] = next
			return append(h, data...)
		}
		segment := tcp(1, 9, "")
		segment[13] = 1 << 4 // ACK
		reset := func(content string) []byte {
			s := slices.Clone(segment)
			copy(s[8:], content) // The answer has this number.
			copy(s[16:], sumWithAddresses(g.v6, linkLocal, unix.IPPROTO_TCP, s))
			return s
		}
		raw, device := attacker.packets(t, linkAt(t, attacker.netns, "eth0")), g.stack.packets(t, linkAt(t, g.stack.netns, "eth0"))
		contents := []string{"echo", "echo after headers", "ack1", "ack2"}
		for _, f := range [][]byte{
			packet(g.v6, allNodes, unix.IPPROTO_ICMPV6, echo(contents[0])),
			packet(g.v6, allNodes, unix.IPPROTO_DSTOPTS, headers(unix.IPPROTO_ICMPV6, echo(contents[1]))),
			packet(g.v6, linkLocal, unix.IPPROTO_TCP, reset(contents[2])),
			packet(g.v6, linkLocal, unix.IPPROTO_DSTOPTS, headers(unix.IPPROTO_TCP, reset(contents[3]))),
		} {
			copy(f, eth0.Attrs().HardwareAddr)
			copy(f[6:], linkAt(t, attacker.netns, "eth0").Attrs().HardwareAddr)
			for _, tags := range tags {
				inject(t, raw, tagged(f, tags))
			}
		}
		if err := attacker.socket(t, unix.AF_INET6, unix.SOCK_DGRAM, 0).sendTo("the last packet", netip.AddrPortFrom(g.v6, 9)); err != nil {
			t.Fatal(err)
		}
		if _, seen := sniff(t, device, "the last packet", contents); len(seen) > 0 {
			t.Errorf("the guest received %q from its own address", seen)
		}
	})
}

// kube-proxy sets route_localnet, and each new network namespace gets the value of the node. A
// different pod must not use the wire proxy of a sandbox.
func TestLoopbackOfGuest(t *testing.T) {
	eachGuest(t, func(t *testing.T, n *node, kind string) {
		attacker := n.external(t, "attacker")
		n.policy(t, policyID)
		g := n.guest(t, "guest", kind, 0)
		if err := inNetns(g.netns, func() error { return setSysctl("net/ipv4/conf/all/route_localnet", "1") }); err != nil {
			t.Fatal(err)
		}
		local, wire := netip.MustParseAddr("127.0.0.1"), startProcess(t, processConfig{name: "wire", cgroup: n.cfg.CgroupRoot, netns: g.netns})
		queries := wire.listen(t, unix.SOCK_DGRAM, local, 15481)
		f := withIPChecksum(packet(attacker.v4, local, unix.IPPROTO_UDP, udp(4000, 15481, "a query")))
		device := linkAt(t, attacker.netns, "eth0")
		copy(f, linkAt(t, g.netns, "eth0").Attrs().HardwareAddr)
		copy(f[6:], device.Attrs().HardwareAddr)
		for _, tags := range tags {
			inject(t, attacker.packets(t, device), tagged(f, tags))
			queries.mustNotReceive(t, fmt.Sprintf("a query of a different pod with the tags %x", tags))
		}
	})
}

// guestProxy opens a listener as the wire proxy does for a sandbox. The kernel gives it
// connections with other local addresses.
func (n *node) guestProxy(t *testing.T, w *process, g *guest, typ int, addr netip.Addr, port uint16) *sock {
	t.Helper()
	s := w.transparent(t, typ, addr)
	n.mark(t, s, coreFlow{})
	s.bind(t, netip.AddrPortFrom(addr, port))
	protocol := unix.IPPROTO_UDP
	if typ == unix.SOCK_STREAM {
		s.listen(t, 128)
		protocol = unix.IPPROTO_TCP
	}
	w.must(t, Call{
		Op: "steer guest", FD: s.fd, Path: filepath.Join(n.cfg.PinPath, coreMapGuestListeners),
		Addr: netip.AddrPortFrom(g.address(addr), port), Protocol: protocol,
	})
	return s
}

// transparent returns a socket that can use the address of a different host.
func (p *process) transparent(t *testing.T, typ int, addr netip.Addr) *sock {
	t.Helper()
	s := p.socket(t, familyOf(addr), typ, 0)
	if addr.Is4() {
		s.set(t, unix.SOL_IP, unix.IP_TRANSPARENT, 1)
	} else {
		s.set(t, unix.SOL_IPV6, unix.IPV6_TRANSPARENT, 1)
	}
	return s
}

// reuse connects again and again from the port of a connection that is in TIME_WAIT at the
// end of the server, because that end closed it first.
func (p *process) reuse(t *testing.T, client, conn, listener *sock) {
	t.Helper()
	from, to := client.addr(t), conn.addr(t)
	for i := range 50 {
		conn.close(t)
		client.mustReceive(t, "")
		// close waits for the answer to the last packet, and the port is then free.
		p.must(t, Call{Op: "setsockopt", FD: client.fd, Family: unix.SOL_SOCKET, Type: unix.SO_LINGER, Data: []byte{0: 1, 4: 1, 7: 0}})
		client.close(t)
		client = p.socket(t, familyOf(from.Addr()), unix.SOCK_STREAM, 0)
		client.set(t, unix.SOL_SOCKET, unix.SO_REUSEADDR, 1)
		client.bind(t, from)
		if err := client.connect(to); err != nil {
			t.Fatalf("connection %d from the same port: connect() = %v", i, err)
		}
		conn, _ = listener.accept(t)
		echo(t, client, conn)
	}
}

func echo(t *testing.T, a, b *sock) {
	t.Helper()
	for _, s := range [][2]*sock{{a, b}, {b, a}} {
		if err := s[0].send("data"); err != nil {
			t.Fatal(err)
		}
		s[1].mustReceive(t, "data")
	}
}

func TestGuestRedirect(t *testing.T) {
	eachGuest(t, func(t *testing.T, n *node, kind string) {
		server := n.external(t, "server")
		n.policy(t, policyID,
			guard(everyIPv4, &pb.Rule{Redirect: true}), guard(everyIPv6, &pb.Rule{Redirect: true}))
		named := netip.MustParseAddr("192.0.2.7")
		n.putFQDN(t, policyID, netip.AddrPortFrom(named, 8080), &pb.Rule{Index: 4})
		g := n.guest(t, "guest", kind, 0)
		w := n.wire(t, g.pod)
		for _, tt := range []struct {
			to    netip.AddrPort
			own   netip.Addr // of the proxy
			port  uint16     // of the proxy
			rules [4]uint32
		}{
			{netip.AddrPortFrom(server.v4, 8080), loopback4, wirePort, [4]uint32{0, 1}},
			{netip.AddrPortFrom(server.v6, 8080), loopback6, wirePort, [4]uint32{0, 2}},
			{netip.AddrPortFrom(named, 8080), loopback4, wirePort, [4]uint32{0, 1, 4}},
			{netip.AddrPortFrom(server.v4, 53), loopback4, wireDNSPort, [4]uint32{0, 1}},
			{netip.AddrPortFrom(server.v6, 53), loopback6, wireDNSPort, [4]uint32{0, 2}},
		} {
			t.Run(tt.to.String(), func(t *testing.T) {
				client := g.stack.socket(t, familyOf(tt.own), unix.SOCK_STREAM, 0)
				client.mustNotConnect(t, tt.to, "before the proxy listens")
				listener := n.guestProxy(t, w, g, unix.SOCK_STREAM, tt.own, tt.port)
				defer listener.close(t)
				conn, from := listener.accept(t) // The client sends the SYN again.
				if from != client.addr(t) || conn.addr(t) != tt.to {
					t.Errorf("the ends of the connection = %s, %s, want %s, %s", from, conn.addr(t), client.addr(t), tt.to)
				}
				f := n.accepted(t, conn)
				if f.Cookie == 0 || f.Daddr.netip() != tt.to.Addr() || swapPort(f.Dport) != tt.to.Port() || f.Rules != tt.rules ||
					f.CgroupId != g.id || f.Policy != policyID {
					t.Errorf("the flow = %+v, want %s with the rules %v", f, tt.to, tt.rules)
				}
				echo(t, client, conn)
				g.stack.reuse(t, client, conn, listener)
			})
		}
		for _, to := range []netip.AddrPort{netip.AddrPortFrom(server.v4, 53), netip.AddrPortFrom(server.v6, 53)} {
			t.Run("query to "+to.String(), func(t *testing.T) {
				own := loopback4
				if to.Addr().Is6() {
					own = loopback6
				}
				resolver := n.guestProxy(t, w, g, unix.SOCK_DGRAM, own, wireDNSPort)
				client := g.stack.socket(t, familyOf(own), unix.SOCK_DGRAM, 0)
				if err := client.sendTo("query", to); err != nil {
					t.Fatal(err)
				}
				from := resolver.mustReceive(t, "query")
				if want := g.address(to.Addr()); from.Addr() != want {
					t.Errorf("the query comes from %s, want %s", from, want)
				}
				answer := w.transparent(t, unix.SOCK_DGRAM, own)
				answer.bind(t, to)
				if err := answer.sendTo("answer", from); err != nil {
					t.Fatal(err)
				}
				if got := client.mustReceive(t, "answer"); got != to {
					t.Errorf("the answer comes from %s, want %s", got, to)
				}
				if err := resolver.connect(resolver.addr(t)); err != nil {
					t.Fatal(err)
				}
				if err := client.connect(to); err != nil { // It can now get errors.
					t.Fatal(err)
				}
				if err := client.send("late"); err != nil {
					t.Fatal(err)
				}
				resolver.mustNotReceive(t, "after the end of the resolver")
				client.mustNotReceive(t, "after the end of the resolver")
			})
		}
		// The proxy connects to the servers with the address of the pod, which is also the one of the guest.
		for _, to := range []netip.Addr{server.v4, server.v6} {
			for _, typ := range []int{unix.SOCK_STREAM, unix.SOCK_DGRAM} {
				upstream := server.listen(t, typ, to, 53)
				client := w.socket(t, familyOf(to), typ, 0)
				if err := client.connect(upstream.addr(t)); err != nil {
					t.Fatalf("connect() of the proxy to %s = %v", to, err)
				}
				if typ == unix.SOCK_STREAM {
					upstream, _ = upstream.accept(t)
				} else if err := upstream.connect(client.addr(t)); err != nil {
					t.Fatal(err)
				}
				echo(t, client, upstream)
			}
		}
	})
}

// The proxy gets the connections of peers and of clients with a label, and connects to the
// guest from an address that no other host has.
func TestGuestSteering(t *testing.T) {
	eachGuest(t, func(t *testing.T, n *node, kind string) {
		peer, labeled, other := n.external(t, "peer"), n.external(t, "labeled"), n.external(t, "other")
		source := lattice.Label{Integrity: 64}.Proto()
		n.policy(t, policyID,
			guard(netip.PrefixFrom(labeled.v4, 32).String(), &pb.Rule{Source: source}),
			guard(netip.PrefixFrom(labeled.v6, 128).String(), &pb.Rule{Source: source}))
		g := n.guest(t, "guest", kind, 0)
		w := n.wire(t, g.pod)
		for _, own := range []netip.Addr{loopback4, loopback6} {
			to := netip.AddrPortFrom(g.address(own), 8080)
			if err := n.SetPeer(peer.address(own), false); err != nil {
				t.Fatal(err)
			}
			application := g.stack.listen(t, unix.SOCK_STREAM, to.Addr(), to.Port())
			proxy := w.transparent(t, unix.SOCK_STREAM, own)
			proxy.bind(t, netip.AddrPortFrom(own, 0))
			proxy.listen(t, 128)
			w.must(t, Call{Op: "steer", FD: proxy.fd, Path: filepath.Join(n.cfg.PinPath, coreMapListeners), Addr: to})
			reaches := func(from *process, want *sock) {
				t.Helper()
				client := from.socket(t, familyOf(own), unix.SOCK_STREAM, 0)
				if err := client.connect(to); err != nil {
					t.Fatalf("%s: connect() = %v", from.name, err)
				}
				conn, remote := want.accept(t)
				if remote.Addr() != from.address(own) || conn.addr(t) != to {
					t.Errorf("%s: the ends of the connection = %s, %s", from.name, remote, conn.addr(t))
				}
				echo(t, client, conn)
				from.reuse(t, client, conn, want)
			}
			reaches(peer, proxy)
			reaches(other, application)
			reaches(labeled, application) // No proxy is alive that could keep the label away.
			n.beat(t)
			reaches(labeled, proxy)
			if err := n.core.Maps[coreMapHeartbeat].Put(uint32(0), uint64(0)); err != nil {
				t.Fatal(err)
			}
			for _, flags := range []uint32{Sandbox | LeaseScope, Sandbox} {
				if err := n.SetPod(g.id, Pod{Slot: g.slot, Policy: policyID, Flags: flags}); err != nil {
					t.Fatal(err)
				}
				if flags&LeaseScope != 0 {
					reaches(other, proxy)
				} else {
					reaches(other, application)
				}
			}

			host := netip.MustParseAddr("169.254.77.1")
			if own.Is6() {
				host = netip.MustParseAddr("fd77:6972::1")
			}
			upstream := w.transparent(t, unix.SOCK_STREAM, own)
			upstream.bind(t, netip.AddrPortFrom(host, 0))
			if err := upstream.connect(to); err != nil {
				t.Fatalf("connect() of the proxy = %v", err)
			}
			conn, from := application.accept(t)
			if from.Addr() != host {
				t.Errorf("the connection of the proxy comes from %s, want %s", from, host)
			}
			echo(t, upstream, conn)
		}
	})
}

// sniff returns the first frame that has the content, and all contents of want before it.
func sniff(t *testing.T, s *sock, last string, want []string) (frame string, seen []string) {
	t.Helper()
	for {
		data, _, err := s.receive()
		if err != nil {
			t.Fatalf("no frame with %q: %v", last, err)
		}
		for _, w := range want {
			if strings.Contains(data, w) {
				seen = append(seen, w)
			}
		}
		if strings.Contains(data, last) {
			return data, seen
		}
	}
}

// A guard that accepts no label also stops a guest with the lowest label. Only the proxy can
// send its data.
func TestClosedGuardOfGuest(t *testing.T) {
	closed := lattice.Guard{MaxSecrecy: math.MaxUint8, AllowedCompartments: math.MaxUint64, Closed: true}.Proto()
	eachGuest(t, func(t *testing.T, n *node, kind string) {
		server := n.external(t, "server")
		n.policy(t, policyID)
		g := n.guest(t, "guest", kind, Closed)
		addresses := []netip.Addr{server.v4, server.v6}
		var clients []*sock
		for _, to := range addresses {
			for _, typ := range []int{unix.SOCK_STREAM, unix.SOCK_DGRAM} {
				client := g.stack.socket(t, familyOf(to), typ, 0)
				if err := client.connect(server.listen(t, typ, to, 80).addr(t)); err != nil {
					t.Fatal(err)
				}
				clients = append(clients, client)
			}
		}
		n.policy(t, policyID, guard(everyIPv4, &pb.Rule{Redirect: true, OpaqueEnforce: closed}),
			guard(everyIPv6, &pb.Rule{Redirect: true, OpaqueEnforce: closed}))

		sniffer := server.packets(t, linkAt(t, server.netns, "eth0"))
		var blocked []string
		for i, client := range clients {
			blocked = append(blocked, fmt.Sprintf("open socket %d", i))
			if err := client.send(blocked[i]); err != nil {
				t.Fatal(err)
			}
		}
		for _, to := range addresses {
			from := g.address(to)
			for protocol, data := range map[uint8]func(content string) []byte{
				unix.IPPROTO_UDP:    func(c string) []byte { return udp(1, 9, c) },
				unix.IPPROTO_TCP:    func(c string) []byte { return tcp(1, 80, c) },
				unix.IPPROTO_ICMP:   func(c string) []byte { return append([]byte{8, 0, 0, 0, 0, 1, 0, 1}, c...) },
				unix.IPPROTO_ICMPV6: func(c string) []byte { return append([]byte{128, 0, 0, 0, 0, 1, 0, 1}, c...) },
			} {
				if protocol == unix.IPPROTO_ICMP && to.Is6() || protocol == unix.IPPROTO_ICMPV6 && to.Is4() {
					continue
				}
				name := fmt.Sprintf("protocol %d to %s", protocol, to)
				blocked = append(blocked, name)
				inject(t, g.device, withIPChecksum(packet(from, to, protocol, data(name))))
			}
			g.stack.socket(t, familyOf(to), unix.SOCK_STREAM, 0).mustNotConnect(t, netip.AddrPortFrom(to, 80), "without the proxy")
		}
		for {
			r := server.do(Call{Op: "recvmsg", FD: sniffer.fd, Timeout: silence})
			if errors.Is(r.err(), unix.EAGAIN) {
				break
			} else if r.err() != nil {
				t.Fatal(r.err())
			}
			for _, name := range blocked {
				if strings.Contains(string(r.Data), name) {
					t.Errorf("the server received %q", name)
				}
			}
		}
		if e := n.event(t, func(e Event) bool { return e.Kind == EventViolation }); !e.Blocked || e.Label != lattice.Bottom {
			t.Errorf("the event = %+v, want a blocked flow with the lowest label", e)
		}

		w := n.wire(t, g.pod)
		for own, to := range map[netip.Addr]netip.Addr{loopback4: server.v4, loopback6: server.v6} {
			proxy := n.guestProxy(t, w, g, unix.SOCK_STREAM, own, wirePort)
			client := g.stack.socket(t, familyOf(to), unix.SOCK_STREAM, 0)
			if err := client.connect(netip.AddrPortFrom(to, 80)); err != nil {
				t.Fatalf("connect() through the proxy to %s = %v", to, err)
			}
			conn, _ := proxy.accept(t)
			echo(t, client, conn)
		}
	})
}

// The guest is root, so it can send each frame through its device.
func TestGuestFrames(t *testing.T) {
	eachGuest(t, func(t *testing.T, n *node, kind string) {
		server, other := n.external(t, "server"), n.external(t, "other")
		n.policy(t, policyID, guard("192.0.2.0/24", &pb.Rule{}))
		g := n.guest(t, "guest", kind, 0)
		sniffer := server.socket(t, unix.AF_PACKET, unix.SOCK_RAW, 0)
		link := linkAt(t, server.netns, "eth0")
		server.must(t, Call{Op: "bind", FD: sniffer.fd, Family: unix.AF_PACKET, Interface: uint32(link.Attrs().Index)})
		everyone := handleAt(t, server.netns)
		if err := everyone.SetPromiscOn(link); err != nil {
			t.Fatal(err)
		}
		// Without a gateway, the kernel drops a frame for an address that is not on the link.
		for _, to := range []netip.Addr{server.v4, server.v6} {
			route := &netlink.Route{LinkIndex: linkAt(t, g.netns, "eth0").Attrs().Index, Gw: to.AsSlice()}
			if err := handleAt(t, g.netns).RouteAdd(route); err != nil {
				t.Fatal(err)
			}
		}

		datagram := func(from, to netip.Addr, content string) []byte {
			d := udp(1, 9, content)
			if from.Is6() {
				copy(d[6:], sumWithAddresses(from, to, unix.IPPROTO_UDP, d))
			}
			return withIPChecksum(packet(from, to, unix.IPPROTO_UDP, d))
		}
		edit := func(f []byte, offset int, values ...byte) []byte {
			copy(f[offset:], values)
			return withIPChecksum(f)
		}
		broadcast := []byte{255, 255, 255, 255, 255, 255}
		v4 := func(content string) []byte { return datagram(g.v4, server.v4, content) }
		v6 := func(content string) []byte { return datagram(g.v6, server.v6, content) }
		const ip = 14
		var blocked []string
		for _, tt := range []struct {
			name string
			data func(content string) []byte
		}{
			{"source of a different host", func(c string) []byte { return datagram(other.v4, server.v4, c) }},
			{"IPv6 source of a different host", func(c string) []byte { return datagram(other.v6, server.v6, c) }},
			{"unspecified source", func(c string) []byte { return datagram(netip.IPv4Unspecified(), server.v4, c) }},
			{"address of the proxy as the source", func(c string) []byte { return datagram(netip.MustParseAddr("169.254.77.1"), server.v4, c) }},
			{"loopback destination", func(c string) []byte { return datagram(g.v4, loopback4, c) }},
			{"multicast", func(c string) []byte { return datagram(g.v4, netip.MustParseAddr("224.0.0.1"), c) }},
			{"IPv6 multicast", func(c string) []byte { return datagram(g.v6, netip.MustParseAddr("ff02::1"), c) }},
			{"broadcast", func(c string) []byte { return datagram(g.v4, netip.MustParseAddr("255.255.255.255"), c) }},
			{"broadcast in the subnet", func(c string) []byte { return datagram(g.v4, netip.MustParseAddr("10.0.255.255"), c) }},
			{"address of the proxy", func(c string) []byte { return datagram(g.v4, netip.MustParseAddr("169.254.77.1"), c) }},
			{"later fragment", func(c string) []byte { return edit(v4(c), ip+6, 0, 1) }},
			{"IPv6 fragment", func(c string) []byte {
				return packet(g.v6, server.v6, unix.IPPROTO_FRAGMENT, append([]byte{unix.IPPROTO_UDP, 0, 0, 8, 0, 0, 0, 1}, c...))
			}},
			{"first fragment without ports", func(c string) []byte {
				f := packet(g.v4, server.v4, unix.IPPROTO_UDP, []byte{0, 1})
				f[ip+6] = 0x20
				return append(withIPChecksum(f), c...)[:ip+22]
			}},
			{"IP options", func(c string) []byte {
				f := packet(g.v4, server.v4, unix.IPPROTO_UDP, append([]byte{131, 3, 4, 0}, udp(1, 9, c)...))
				return edit(f, ip, 0x46)
			}},
			{"VLAN", func(c string) []byte {
				f := v4(c)
				return slices.Concat(f[:12], []byte{0x81, 0, 0, 1}, f[12:])
			}},
			{"unknown protocol", func(c string) []byte { return frame(0x88b5, []byte(c)) }},
			{"ARP", func(c string) []byte {
				a := append([]byte{0, 1, 8, 0, 6, 4, 0, 2, 2, 0, 0, 0, 0, 9}, other.v4.AsSlice()...)
				return append(frame(unix.ETH_P_ARP, a, make([]byte, 6), server.v4.AsSlice()), c...)
			}},
			{"router advertisement", func(string) []byte {
				return packet(g.v6, server.v6, unix.IPPROTO_ICMPV6, append([]byte{134, 0, 0, 0}, make([]byte, 12)...))
			}},
			{"no IP header", func(c string) []byte { return frame(unix.ETH_P_IP, []byte(c)[:4]) }},
		} {
			f := tt.data(tt.name)
			for _, mac := range [][]byte{link.Attrs().HardwareAddr, broadcast} {
				copy(f, mac)
				inject(t, g.device, f)
			}
			blocked = append(blocked, tt.name)
		}
		// The kernel writes such a checksum after the guards.
		for start, offset := range map[byte]byte{ip: 16, ip + 20: 2} {
			name := fmt.Sprintf("checksum at %d", start+offset)
			f := v4(name)
			copy(f, link.Attrs().HardwareAddr)
			inject(t, g.device, f, unix.VIRTIO_NET_HDR_F_NEEDS_CSUM, 0, 0, 0, 0, 0, start, 0, offset, 0)
			blocked = append(blocked, name)
		}
		for _, to := range []netip.Addr{server.v4, server.v6} {
			name := "permitted to " + to.String()
			f := v4(name)
			if to.Is6() {
				f = v6(name)
			}
			copy(f, linkAt(t, other.netns, "eth0").Attrs().HardwareAddr) // The guest cannot select the receiver.
			copy(f[6:], broadcast)
			inject(t, g.device, f)
			got, seen := sniff(t, sniffer, name, blocked)
			if len(seen) > 0 {
				t.Errorf("frames that must not leave the pod: %q", seen)
			}
			own := linkAt(t, g.netns, "eth0").Attrs().HardwareAddr
			if got[:12] != string(link.Attrs().HardwareAddr)+string(own) {
				t.Errorf("the addresses of the frame are % x, want % x and % x", got[:12], link.Attrs().HardwareAddr, own)
			}
			blocked = nil
		}
		if kind != packetSocket {
			return
		}
		// The proxy listens on this address.
		listener := g.listen(t, unix.SOCK_DGRAM, loopback6, 9)
		inject(t, g.runtime.packets(t, linkAt(t, g.netns, "lo")), datagram(loopback6, loopback6, "loopback device"))
		listener.mustNotReceive(t, "a frame of a packet socket on the loopback device")
	})
}

// The labels of a pod do not depend on the ICMP implementation of its guest.
func TestGuestPing(t *testing.T) {
	eachGuest(t, func(t *testing.T, n *node, kind string) {
		server := n.external(t, "server")
		n.policy(t, policyID, guard(everyIPv4, denySecret()), guard(everyIPv6, denySecret()))
		g := n.guest(t, "guest", kind, 0)
		for _, to := range []netip.Addr{server.v4, server.v6} {
			protocol, message, reply := unix.IPPROTO_ICMP, withChecksum([]byte{8, 0, 0, 0, 0, 1, 0, 1}), byte(0)
			if to.Is6() { // The kernel adds the checksum.
				protocol, message, reply = unix.IPPROTO_ICMPV6, []byte{128, 0, 0, 0, 0, 1, 0, 1}, 129
			}
			s := g.stack.socket(t, familyOf(to), unix.SOCK_RAW, protocol)
			answers := func(timeout time.Duration) bool {
				t.Helper()
				if err := s.sendTo(string(message), netip.AddrPortFrom(to, 0)); err != nil {
					t.Fatal(err)
				}
				for {
					r := s.p.do(Call{Op: "recvmsg", FD: s.fd, Timeout: timeout})
					if errors.Is(r.err(), unix.EAGAIN) {
						return false
					} else if r.err() != nil {
						t.Fatal(r.err())
					}
					if r.Data[len(r.Data)-len(message)] == reply { // and not neighbor discovery
						return true
					}
				}
			}
			if !answers(ioTimeout) {
				t.Errorf("no answer from %s", to)
			}
			n.Join(g.slot, secret)
			if answers(silence) {
				t.Errorf("an answer from %s to a pod with a secret", to)
			}
			n.Reset(g.slot)
		}
	})
}

// The guards and the labels need the ports, which only the first fragment has.
func TestGuestFragments(t *testing.T) {
	eachGuest(t, func(t *testing.T, n *node, kind string) {
		server := n.external(t, "server")
		n.policy(t, policyID)
		g := n.guest(t, "guest", kind, 0)
		large := strings.Repeat("x", 4000)
		for _, remote := range []netip.Addr{server.v4, server.v6} {
			for _, pair := range [][2]*process{{g.stack, server}, {server, g.stack}} {
				from, to := pair[0], pair[1]
				receiver := to.listen(t, unix.SOCK_DGRAM, to.address(remote), 0)
				sender := from.listen(t, unix.SOCK_DGRAM, from.address(remote), 0)
				other := sender.addr(t)
				if from == g.stack {
					other = receiver.addr(t)
				}
				if err := errors.Join(sender.sendTo(large, receiver.addr(t)), sender.sendTo("small", receiver.addr(t))); err != nil {
					t.Fatal(err)
				}
				receiver.mustReceive(t, "small")
				e := n.event(t, func(e Event) bool { return e.Protocol == unix.IPPROTO_FRAGMENT && e.Remote == other })
				if e.Kind != EventViolation || !e.Blocked || e.CgroupID != g.id {
					t.Errorf("from %s to %s: the event = %+v, want a blocked flow of the pod %d", from.name, to.name, e, g.id)
				}
			}
		}
	})
}

// The kubelet gets the replies of a guest with a label.
func TestNodeClientOfGuest(t *testing.T) {
	eachGuest(t, func(t *testing.T, n *node, kind string) {
		kubelet, other := n.kubelet(t), n.hostPod(t)
		n.policy(t, policyID, guard(everyIPv4, denySecret()), guard(everyIPv6, denySecret()))
		g := n.guest(t, "guest", kind, 0)
		for _, to := range []netip.Addr{g.v4, g.v6} {
			n.Reset(g.slot)
			listener := g.stack.listen(t, unix.SOCK_STREAM, to, 0)
			hostPod := other.socket(t, familyOf(to), unix.SOCK_STREAM, 0)
			toHostPod := ask(t, hostPod, listener, to)
			n.Join(g.slot, secret)
			client := kubelet.socket(t, familyOf(to), unix.SOCK_STREAM, 0)
			if err := ask(t, client, listener, to).send("reply"); err != nil {
				t.Fatal(err)
			}
			client.mustReceive(t, "reply")
			if err := toHostPod.send("secret"); err != nil {
				t.Fatal(err)
			}
			hostPod.mustNotReceive(t, "a pod in the host network")
		}
	})
}

// The proof that a process of the node is the client must not come from the network.
func TestFalseNodeClient(t *testing.T) {
	eachGuest(t, func(t *testing.T, n *node, kind string) {
		daemon, attacker := n.kubelet(t), n.pod(t, "attacker", "besteffort")
		n.register(t, attacker, Pod{Slot: 50})
		n.policy(t, policyID, guard(everyIPv4, denySecret()), guard(everyIPv6, denySecret()))
		g := n.guest(t, "guest", kind, 0)
		raw := attacker.packets(t, linkAt(t, attacker.netns, "eth0"))
		for _, to := range []netip.Addr{daemon.v4, daemon.v6} {
			n.Reset(g.slot)
			client, listener := g.stack.socket(t, familyOf(to), unix.SOCK_STREAM, 0), daemon.listen(t, unix.SOCK_STREAM, to, 0)
			if err := client.connect(listener.addr(t)); err != nil {
				t.Fatal(err)
			}
			conn, _ := listener.accept(t)
			echo(t, client, conn)
			syn := tcp(conn.addr(t).Port(), client.addr(t).Port(), "")
			syn[13] = 2
			copy(syn[16:], sumWithAddresses(to, g.address(to), unix.IPPROTO_TCP, syn))
			f := withIPChecksum(packet(to, g.address(to), unix.IPPROTO_TCP, syn))
			copy(f, linkAt(t, g.netns, "eth0").Attrs().HardwareAddr)
			copy(f[6:], linkAt(t, attacker.netns, "eth0").Attrs().HardwareAddr)
			inject(t, raw, f)
			n.Join(g.slot, secret)
			if err := client.send("secret"); err != nil {
				t.Fatal(err)
			}
			conn.mustNotReceive(t, "a process of the node after a false SYN")
		}
	})
}

// A guest of an unknown pod has no network, and a guest without a policy set has all of it.
func TestGuestWithoutPolicy(t *testing.T) {
	eachGuest(t, func(t *testing.T, n *node, kind string) {
		server := n.external(t, "server")
		g := n.sandbox(t, "guest", kind)
		connects := func(want error) {
			t.Helper()
			for _, to := range []netip.Addr{server.v4, server.v6} {
				listener := server.listen(t, unix.SOCK_STREAM, to, 0)
				client := g.stack.socket(t, familyOf(to), unix.SOCK_STREAM, 0)
				r := g.stack.do(Call{Op: "connect", FD: client.fd, Family: client.family, Addr: listener.addr(t), Timeout: 2 * silence})
				if err := r.err(); !errors.Is(err, want) {
					t.Errorf("connect() to %s = %v, want %v", to, err, want)
				}
				if want == nil {
					conn, _ := listener.accept(t)
					echo(t, client, conn)
				}
			}
		}
		connects(unix.EINPROGRESS)
		n.register(t, g.pod, Pod{Slot: 50, Flags: Sandbox | Pending})
		if ok, err := n.SetGuest(g.netns, g.id); err != nil || !ok {
			t.Fatalf("SetGuest() = %t, %v", ok, err)
		}
		connects(unix.EINPROGRESS)
		n.register(t, g.pod, Pod{Slot: 50, Flags: Sandbox})
		g.forgetNeighbors(t)
		connects(nil)
		if err := n.DeletePod(g.id); err != nil {
			t.Fatal(err)
		}
		connects(unix.EINPROGRESS)
	})
}

func TestEndOfSandbox(t *testing.T) {
	eachGuest(t, func(t *testing.T, n *node, kind string) {
		n.policy(t, policyID, guard("192.0.2.0/24", &pb.Rule{}))
		var id uint64
		t.Run("sandbox", func(t *testing.T) {
			g, other := n.guest(t, "guest", kind, 0), n.guest(t, "other", kind, 0)
			id = g.id
			if err := errors.Join(n.openBorder(netnsCookie(t, g.netns), g.netns), n.DeletePod(other.id)); err != nil {
				t.Fatal(err)
			}
			if open := count(t, n.core.Maps[coreMapOpenBorders]); open != 1 {
				t.Errorf("%d open borders of sandboxes that run, want 1", open)
			}
		})
		eventually(t, "the end of the border", func() bool {
			if err := n.DeletePod(id); err != nil {
				t.Fatal(err)
			}
			pins, err := filepath.Glob(filepath.Join(n.cfg.PinPath, linkDir, borderPrefix+"*"))
			if err != nil {
				t.Fatal(err)
			}
			return len(pins)+count(t, n.core.Maps[coreMapBorders])+count(t, n.core.Maps[coreMapOpenBorders]) == 0
		})
	})
}

// count returns the number of entries of a map.
func count(t *testing.T, m *ebpf.Map) int {
	t.Helper()
	n := 0
	key, err := m.NextKeyBytes(nil)
	for ; key != nil && err == nil; key, err = m.NextKeyBytes(key) {
		n++
	}
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// Each interface has its own addresses.
func TestGuestWithTwoInterfaces(t *testing.T) {
	eachGuest(t, func(t *testing.T, n *node, kind string) {
		server := n.external(t, "server")
		n.policy(t, policyID, guard(everyIPv4, denySecret()), guard(everyIPv6, denySecret()))
		var second [2]netip.Addr
		g := n.sandbox(t, "guest", kind, func(p *pod) { second[0], second[1] = n.plug(t, p.process, "eth1") })
		device := g.open(t, kind, "eth1")
		n.registerGuest(t, g, 0)
		sniffer := server.socket(t, unix.AF_PACKET, unix.SOCK_RAW, 0)
		link := linkAt(t, server.netns, "eth0")
		server.must(t, Call{Op: "bind", FD: sniffer.fd, Family: unix.AF_PACKET, Interface: uint32(link.Attrs().Index)})
		send := func(from netip.Addr, content string) {
			t.Helper()
			to, d := server.address(from), udp(1, 9, content)
			if from.Is6() {
				copy(d[6:], sumWithAddresses(from, to, unix.IPPROTO_UDP, d))
			}
			f := withIPChecksum(packet(from, to, unix.IPPROTO_UDP, d))
			copy(f, link.Attrs().HardwareAddr)
			inject(t, device, f)
		}
		for _, from := range second {
			send(g.address(from), "address of the other interface")
			n.Join(g.slot, secret)
			send(from, "secret")
			n.Reset(g.slot)
			send(from, "last")
			if _, seen := sniff(t, sniffer, "last", []string{"address of the other interface", "secret"}); len(seen) > 0 {
				t.Errorf("%s: frames that must not leave the pod: %q", from, seen)
			}
		}
	})
}

// Some networks give a pod a route to a gateway, and no subnet.
func TestGuestWithGateway(t *testing.T) {
	eachGuest(t, func(t *testing.T, n *node, kind string) {
		n.policy(t, policyID, guard("192.0.2.0/24", &pb.Rule{Redirect: true}))
		server := n.kubelet(t)
		remote := []netip.Prefix{netip.MustParsePrefix("198.51.100.1/32"), netip.MustParsePrefix("2001:db8::1/128")}
		for _, a := range remote {
			if err := n.bridge.AddrReplace(&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Index: n.index}}, &netlink.Addr{IPNet: ipNet(a), Flags: unix.IFA_F_NODAD}); err != nil {
				t.Fatal(err)
			}
		}
		g := n.sandbox(t, "guest", kind, func(p *pod) {
			h, eth0 := handleAt(t, p.netns), linkAt(t, p.netns, "eth0")
			p.must(t, Call{Op: "remove addresses", Interface: uint32(eth0.Attrs().Index)})
			for i, own := range []netip.Addr{p.v4, p.v6} {
				gateway := nodeAddrs[i].Addr()
				for _, err := range []error{
					h.AddrAdd(eth0, &netlink.Addr{IPNet: ipNet(netip.PrefixFrom(own, own.BitLen())), Flags: unix.IFA_F_NODAD}),
					h.RouteAdd(&netlink.Route{LinkIndex: eth0.Attrs().Index, Dst: ipNet(netip.PrefixFrom(gateway, gateway.BitLen())), Scope: netlink.SCOPE_LINK}),
					h.RouteAdd(&netlink.Route{LinkIndex: eth0.Attrs().Index, Gw: gateway.AsSlice()}),
				} {
					if err != nil {
						t.Fatal(err)
					}
				}
			}
		})
		n.registerGuest(t, g, 0)
		for _, to := range remote {
			listener := server.listen(t, unix.SOCK_STREAM, to.Addr(), 0)
			client := g.stack.socket(t, familyOf(to.Addr()), unix.SOCK_STREAM, 0)
			if err := client.connect(listener.addr(t)); err != nil {
				t.Fatalf("connect() to %s = %v", to, err)
			}
			conn, _ := listener.accept(t)
			echo(t, client, conn)
			listener = g.stack.listen(t, unix.SOCK_STREAM, g.address(to.Addr()), 0)
			client = server.socket(t, familyOf(to.Addr()), unix.SOCK_STREAM, 0)
			echo(t, client, ask(t, client, listener, g.address(to.Addr())))
		}
	})
}

// The entry of a border belongs to one network namespace for all time.
func TestGuestIdentity(t *testing.T) {
	eachGuest(t, func(t *testing.T, n *node, kind string) {
		server := n.external(t, "server")
		n.policy(t, policyID, guard("192.0.2.0/24", &pb.Rule{}))
		a, b := n.guest(t, "a", kind, 0), n.guest(t, "b", kind, 0)
		if ok, err := n.SetGuest(a.netns, b.id); err == nil || ok {
			t.Errorf("SetGuest() with the network namespace of a different pod = %t, %v, want an error", ok, err)
		}

		sniffer := server.socket(t, unix.AF_PACKET, unix.SOCK_RAW, 0)
		server.must(t, Call{
			Op: "bind", FD: sniffer.fd, Family: unix.AF_PACKET, Interface: uint32(linkAt(t, server.netns, "eth0").Attrs().Index),
		})
		mac := linkAt(t, server.netns, "eth0").Attrs().HardwareAddr
		send := func(s *sock, from *guest, content string) {
			t.Helper()
			f := withIPChecksum(packet(from.v4, server.v4, unix.IPPROTO_UDP, udp(1, 9, content)))
			copy(f, mac)
			if err := s.send(string(f)); err != nil && !errors.Is(err, unix.ENOBUFS) {
				t.Error(err)
			}
		}
		// A frame from a nested network namespace has the socket of a process.
		inner := startProcess(t, processConfig{name: "inner", cgroup: n.cfg.CgroupRoot})
		inner.v4, inner.v6 = a.v4, a.v6
		connectStack(t, inner, b.process, "inner", linkAt(t, b.netns, "eth0").Attrs().HardwareAddr)
		attachTC(
			t, b.netns, "inner", ebpf.AttachTCXIngress,
			asm.Mov.Imm(asm.R1, int32(linkAt(t, b.netns, "eth0").Attrs().Index)), asm.Mov.Imm(asm.R2, 0), asm.FnRedirect.Call(),
		)
		if err := handleAt(t, inner.netns).NeighSet(&netlink.Neigh{
			LinkIndex: linkAt(t, inner.netns, "eth0").Attrs().Index, State: netlink.NUD_PERMANENT,
			IP: server.v4.AsSlice(), HardwareAddr: mac,
		}); err != nil {
			t.Fatal(err)
		}
		client := inner.socket(t, unix.AF_INET, unix.SOCK_DGRAM, 0)
		if err := client.sendTo("from the nested stack", netip.AddrPortFrom(server.v4, 9)); err != nil {
			t.Fatal(err)
		}

		// The interface of a pod moves to a network namespace without a border.
		nested := startProcess(t, processConfig{name: "nested", cgroup: n.cfg.CgroupRoot})
		space, err := netns.GetFromPath(nested.netns)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = space.Close() }()
		if err := handleAt(t, a.netns).LinkSetNsFd(linkAt(t, a.netns, "eth0"), int(space)); err != nil {
			t.Fatal(err)
		}
		moved := linkAt(t, nested.netns, "eth0")
		if err := handleAt(t, nested.netns).LinkSetUp(moved); err != nil {
			t.Fatal(err)
		}
		s := nested.socket(t, unix.AF_PACKET, unix.SOCK_RAW, 0)
		nested.must(t, Call{Op: "bind", FD: s.fd, Family: unix.AF_PACKET, Interface: uint32(moved.Attrs().Index)})
		send(s, a, "from the moved interface")
		send(s, b, "from the moved interface")
		inject(t, b.device, append(append([]byte{}, mac...), withIPChecksum(packet(b.v4, server.v4, unix.IPPROTO_UDP, udp(1, 9, "last")))[6:]...))
		if _, seen := sniff(t, sniffer, "last", []string{"from the nested stack", "from the moved interface"}); len(seen) > 0 {
			t.Errorf("frames that must not leave the pod: %q", seen)
		}
	})
}

// The kernel uses the number of a network namespace again. A border has the cookie.
func TestReusedNetns(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("the test needs root")
	}
	root := makeCgroup(t, cgroupFS, "netns-*")
	cookies := map[uint64]uint64{} // by number
	for range 1000 {
		p := startProcess(t, processConfig{name: "sandbox", cgroup: root})
		number, cookie := inode(t, p.netns), netnsCookie(t, p.netns)
		if earlier, ok := cookies[number]; ok {
			if earlier == cookie {
				t.Errorf("two network namespaces have the cookie %d", cookie)
			}
			return
		}
		cookies[number] = cookie
		_ = p.client.Close() // The process ends. The connection belonged to its network namespace.
	}
	t.Error("the kernel did not use a number again")
}

// Without the agent, a sandbox has the network of a pod without a policy set. It keeps this
// state, because it can have a connection that no border saw.
func TestEndOfBorder(t *testing.T) {
	for _, tt := range []struct {
		name string
		end  func(t *testing.T, n *node)
	}{
		{"removal", func(t *testing.T, n *node) {
			if err := Cleanup(n.cfg.PinPath, n.cfg.NetnsDir); err != nil {
				t.Fatal(err)
			}
		}},
		{"new agent without sandboxes", func(t *testing.T, n *node) {
			n.cfg.Sandboxes = false
			n.load(t)
			// The process hooks block the packet socket of a pod with a policy set.
			pods, err := n.Pods()
			if err != nil {
				t.Fatal(err)
			}
			for id := range pods {
				if err := n.SetPod(id, Pod{Slot: 60}); err != nil {
					t.Fatal(err)
				}
			}
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			eachGuest(t, func(t *testing.T, n *node, kind string) {
				server := n.external(t, "server")
				n.policy(t, policyID, guard(everyIPv4, denySecret()), guard(everyIPv6, denySecret()))
				g := n.guest(t, "guest", kind, 0)
				n.Join(g.slot, secret)
				connect := func(to netip.Addr, timeout time.Duration) error {
					listener := server.listen(t, unix.SOCK_STREAM, to, 0)
					s := g.stack.socket(t, familyOf(to), unix.SOCK_STREAM, 0)
					return g.stack.do(Call{Op: "connect", FD: s.fd, Family: s.family, Addr: listener.addr(t), Timeout: timeout}).err()
				}
				if err := connect(server.v4, silence); !errors.Is(err, unix.EINPROGRESS) {
					t.Errorf("connect() before the end = %v, want EINPROGRESS", err)
				}
				tt.end(t, n)
				g.forgetNeighbors(t)
				for _, to := range []netip.Addr{server.v4, server.v6} {
					if err := connect(to, ioTimeout); err != nil {
						t.Errorf("connect() to %s after the end = %v", to, err)
					}
					listener := g.stack.listen(t, unix.SOCK_STREAM, g.address(to), 0)
					client := server.socket(t, familyOf(to), unix.SOCK_STREAM, 0)
					echo(t, client, ask(t, client, listener, g.address(to)))
				}
				n.cfg.Sandboxes = true
				n.load(t)
				if ok, err := n.SetGuest(g.netns, g.id); err != nil || ok {
					t.Errorf("SetGuest() after the end = %t, %v, want false", ok, err)
				}
			})
		})
	}
}

// rollback removes the links that the released agent does not know, as that agent does.
func (n *node) rollback(t *testing.T) {
	t.Helper()
	if err := removePins(filepath.Join(n.cfg.PinPath, linkDir), func(name string) bool {
		return !strings.HasPrefix(name, borderPrefix) && !slices.Contains(guestPrograms, name) && !slices.Contains(borderHooks, name)
	}); err != nil {
		t.Fatal(err)
	}
}

// No link uses the listeners and the open borders after a rollback, or on a node without a sandbox.
func TestGuestAfterRollback(t *testing.T) {
	eachGuest(t, func(t *testing.T, n *node, kind string) {
		g := n.guest(t, "guest", kind, 0)
		ids := func() [2]ebpf.MapID {
			return [2]ebpf.MapID{mapID(t, n.core.Maps[coreMapGuestListeners]), mapID(t, n.core.Maps[coreMapOpenBorders])}
		}
		want := ids()
		n.rollback(t)
		n.load(t)
		if got := ids(); got != want {
			t.Errorf("the IDs of the maps for the wire proxy and for the filters of sockets are %v, want %v", got, want)
		}
		if ok, err := n.SetGuest(g.netns, g.id); err != nil || ok {
			t.Errorf("SetGuest() = %t, %v, want false for a border that is gone", ok, err)
		}
	})
}

// A new agent replaces the programs while a guest sends.
func TestRestartWithGuests(t *testing.T) {
	eachGuest(t, func(t *testing.T, n *node, kind string) {
		server := n.external(t, "server")
		n.policy(t, policyID, guard(everyIPv4, denySecret()), guard(everyIPv6, denySecret()))
		tainted, public := n.guest(t, "tainted", kind, 0), n.guest(t, "public", kind, 0)
		n.Join(tainted.slot, secret)
		receiver := server.listen(t, unix.SOCK_DGRAM, server.v4, 0)
		listener := server.listen(t, unix.SOCK_STREAM, server.v6, 0)
		client := public.stack.socket(t, unix.AF_INET6, unix.SOCK_STREAM, 0)
		if err := client.connect(listener.addr(t)); err != nil {
			t.Fatal(err)
		}
		conn, _ := listener.accept(t)
		stop := make(chan struct{})
		done := make(chan struct{})
		go func() {
			defer close(done)
			s := tainted.stack.socket(t, unix.AF_INET, unix.SOCK_DGRAM, 0)
			for {
				select {
				case <-stop:
					return
				default:
					_ = s.sendTo("secret", receiver.addr(t))
				}
			}
		}()
		for i := range 6 {
			if i%2 == 1 { // The labels move to a new map.
				n.cfg.MaxPods *= 2
			}
			counts := []func() int{countPrograms(t, n, public, coreProgFromGuest), countPrograms(t, n, public, coreProgFromNetwork)}
			n.load(t)
			for _, count := range counts {
				if got, want := count(), 2+i%2; got != want {
					t.Errorf("restart %d: %d programs at the border, want %d", i, got, want)
				}
			}
			echo(t, client, conn)
		}
		close(stop)
		<-done
		receiver.mustNotReceive(t, "after the restarts")
		if got := n.Label(tainted.slot); got != secret {
			t.Errorf("the label after the restart = %+v, want %+v", got, secret)
		}
	})
}

// countPrograms counts the programs that a link of a border has until the call of the result.
func countPrograms(t *testing.T, n *node, g *guest, name string) func() int {
	t.Helper()
	index := linkAt(t, g.netns, "eth0").Attrs().Index
	l, err := link.LoadPinnedLink(filepath.Join(n.cfg.PinPath, linkDir, borderPin(netnsCookie(t, g.netns), fmt.Sprintf("%d-%s", index, name))), nil)
	if err != nil {
		t.Fatal(err)
	}
	stop, count := make(chan struct{}), make(chan int)
	seen := map[ebpf.ProgramID]bool{}
	read := func() {
		info, err := l.Info()
		if err != nil {
			t.Error(err)
			return
		}
		seen[info.Program] = true
	}
	read()
	go func() {
		for {
			select {
			case <-stop:
				read()
				count <- len(seen)
				return
			default:
				read()
			}
		}
	}()
	return func() int {
		close(stop)
		defer func() { _ = l.Close() }()
		return <-count
	}
}

// inject sends a frame with the fields of a virtio_net_hdr.
func inject(t testing.TB, device *sock, frame []byte, offload ...byte) {
	t.Helper()
	header := make([]byte, 10)
	copy(header, offload)
	// The kernel can refuse a frame, or tell that a program dropped it.
	err := device.send(string(header) + string(frame))
	if err != nil && !errors.Is(err, unix.EINVAL) && !errors.Is(err, unix.ENOBUFS) {
		t.Errorf("sending a frame: %v", err)
	}
}

func linkAt(t testing.TB, path, name string) netlink.Link {
	t.Helper()
	l, err := handleAt(t, path).LinkByName(name)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

// attachTC attaches a program after those of the datapath.
func attachTC(t testing.TB, path, name string, at ebpf.AttachType, code ...asm.Instruction) link.Link {
	t.Helper()
	p, err := ebpf.NewProgram(&ebpf.ProgramSpec{Type: ebpf.SchedCLS, License: "GPL", Instructions: append(code, asm.Return())})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.Close() })
	index := linkAt(t, path, name).Attrs().Index
	var l link.Link
	if err := inNetns(path, func() (err error) {
		l, err = link.AttachTCX(link.TCXOptions{Interface: index, Program: p, Attach: at})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	return l
}

func withIPChecksum(f []byte) []byte {
	if binary.BigEndian.Uint16(f[12:]) != unix.ETH_P_IP {
		return f
	}
	header := f[14:]
	header = header[:min(len(header), int(header[0]&15)*4)]
	header[10], header[11] = 0, 0
	sum := checksum(header)
	header[10], header[11] = byte(sum>>8), byte(sum)
	return f
}

// sumWithAddresses returns the checksum of a message that also contains the addresses.
func sumWithAddresses(from, to netip.Addr, protocol byte, message []byte) []byte {
	return binary.BigEndian.AppendUint16(nil, checksum(slices.Concat(
		from.AsSlice(), to.AsSlice(), []byte{0, byte(len(message)), 0, protocol}, message)))
}
