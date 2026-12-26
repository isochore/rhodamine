//go:build linux

package datapath

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cilium/ebpf/link"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
)

// transfer sends pages from a pod with a low label. The pod then gets a secret and puts
// it into the same pages, before the receiver reads. It returns the data of the receiver.
func (n *node) transfer(t testing.TB, p *pod, typ int, server *process, to netip.Addr, method string, size, segment int) string {
	t.Helper()
	n.Reset(p.slot)
	receiver := server.listen(t, typ, to, 0)
	sender := p.socket(t, familyOf(to), typ, 0)
	if err := sender.connect(receiver.addr(t)); err != nil {
		t.Fatal(err)
	}
	if typ == unix.SOCK_STREAM {
		receiver, _ = receiver.accept(t)
	}
	// The packet must not wait for the entry of the neighbor.
	if err := sender.send("first"); err != nil {
		t.Fatal(err)
	}
	receiver.mustReceive(t, "first")
	if segment != 0 {
		sender.set(t, unix.IPPROTO_UDP, unix.UDP_SEGMENT, segment)
	}
	file := p.file(t, strings.Repeat("p", size))
	if err := sender.sendPages(method, file, size); err != nil {
		t.Fatal(err)
	}
	n.Join(p.slot, secret)
	p.write(t, file, strings.Repeat("s", size))
	got := ""
	for len(got) < size {
		data, _, err := receiver.receive()
		if err != nil {
			t.Fatalf("receive() = %v after %d bytes", err, len(got))
		}
		got += data
	}
	return got
}

func mustBePublic(t testing.TB, when, data string) {
	t.Helper()
	if i := strings.Index(data, "s"); i >= 0 {
		t.Errorf("%s: the byte %d of %d is from after the change of the label", when, i, len(data))
	}
}

// A packet can refer to the memory of the pod, which the receiver reads later.
func TestSharedPages(t *testing.T) {
	n := newNode(t)
	server := n.external(t, "server")
	n.policy(t, policyID, guard(everyIPv4, denySecret()), guard(everyIPv6, denySecret()))
	p := n.governed(t, "client", 0)
	if err := n.AttachNetns(p.netns, false); err != nil {
		t.Fatal(err)
	}
	for _, to := range []netip.Addr{server.v4, server.v6} {
		for _, method := range []string{"sendfile", "vmsplice", "zerocopy"} {
			for _, tt := range []struct {
				name               string
				typ, size, segment int
			}{
				{"TCP", unix.SOCK_STREAM, 100, 0},
				{"TCP with GSO", unix.SOCK_STREAM, 5000, 0},
				{"UDP", unix.SOCK_DGRAM, 100, 0},
				{"UDP in fragments", unix.SOCK_DGRAM, 4000, 0},
				{"UDP with GSO", unix.SOCK_DGRAM, 4000, 1000},
			} {
				t.Run(fmt.Sprintf("%s with %s to %s", tt.name, method, to), func(t *testing.T) {
					mustBePublic(t, "in the packet", n.transfer(t, p, tt.typ, server, to, method, tt.size, tt.segment))
				})
			}
		}
	}
}

// A packet can wait for the address of its neighbor between the check of the label and
// the copy of its pages.
func TestPagesThatWait(t *testing.T) {
	n := newNode(t)
	server := n.external(t, "server")
	n.policy(t, policyID, guard(everyIPv4, denySecret()), guard(everyIPv6, denySecret()))
	p := n.governed(t, "client", 0)
	if err := n.AttachNetns(p.netns, false); err != nil {
		t.Fatal(err)
	}
	h := handleAt(t, server.netns)
	device, err := h.LinkByName("eth0")
	if err != nil {
		t.Fatal(err)
	}
	type wait struct {
		name     string
		receiver *sock
		file     int
		to       netip.Prefix
	}
	var waits []wait
	for _, method := range []string{"sendfile", "vmsplice", "zerocopy"} {
		for _, size := range []int{100, 4000} {
			for _, prefix := range []netip.Prefix{netip.PrefixFrom(server.v4, 16), netip.PrefixFrom(server.v6, 64)} {
				addr := prefix.Addr().AsSlice()
				addr[len(addr)-1] = byte(200 + len(waits))
				to, _ := netip.AddrFromSlice(addr)
				w := wait{name: fmt.Sprintf("%d bytes with %s to %s", size, method, to), to: netip.PrefixFrom(to, prefix.Bits())}
				unspecified := netip.IPv4Unspecified()
				if to.Is6() {
					unspecified = netip.IPv6Unspecified()
				}
				w.receiver = server.listen(t, unix.SOCK_DGRAM, unspecified, 0)
				target := netip.AddrPortFrom(to, w.receiver.addr(t).Port())
				sender := p.socket(t, familyOf(to), unix.SOCK_DGRAM, 0)
				w.file = p.file(t, strings.Repeat("p", size))
				if err := errors.Join(sender.connect(target), sender.sendPages(method, w.file, size), sender.send("own copy")); err != nil {
					t.Fatalf("%s: %v", w.name, err)
				}
				waits = append(waits, w)
			}
		}
	}
	n.Join(p.slot, secret)
	for _, w := range waits {
		p.write(t, w.file, strings.Repeat("s", 4000))
		if err := h.AddrAdd(device, &netlink.Addr{IPNet: ipNet(w.to), Flags: unix.IFA_F_NODAD}); err != nil {
			t.Fatal(err)
		}
	}
	for _, w := range waits {
		for data := ""; data != "own copy"; {
			if data, _, err = w.receiver.receive(); err != nil {
				t.Fatalf("%s: receive() = %v", w.name, err)
			}
			mustBePublic(t, w.name, data)
		}
	}
}

// TCP moves pages to a different packet of the connection.
func TestPagesInOtherPacket(t *testing.T) {
	n := newNode(t)
	server := n.external(t, "server")
	n.policy(t, policyID, guard(everyIPv4, denySecret()))
	p := n.governed(t, "client", 0)
	if err := n.AttachNetns(p.netns, false); err != nil {
		t.Fatal(err)
	}
	const size = 60000
	for range 5 {
		n.Reset(p.slot)
		listener := server.listen(t, unix.SOCK_STREAM, server.v4, 0)
		sender := p.socket(t, unix.AF_INET, unix.SOCK_STREAM, 0)
		sender.set(t, unix.SOL_SOCKET, unix.SO_SNDBUFFORCE, 8<<20)
		if err := sender.connect(listener.addr(t)); err != nil {
			t.Fatal(err)
		}
		receiver, _ := listener.accept(t)
		file := p.file(t, strings.Repeat("p", size))
		for range 16 {
			if err := errors.Join(sender.send(strings.Repeat("p", size)), sender.sendPages("sendfile", file, size)); err != nil {
				t.Fatal(err)
			}
		}
		read := func(limit int) (got string) {
			for len(got) < limit {
				r := server.do(Call{Op: "read", FD: receiver.fd, Value: 1 << 16, Timeout: silence})
				if len(r.Data) == 0 {
					break
				}
				got += string(r.Data)
			}
			return got
		}
		read(5 * size)
		time.Sleep(silence / 4)
		n.Join(p.slot, secret)
		p.write(t, file, strings.Repeat("s", size))
		data := read(32 * size)
		if data == "" {
			t.Error("no data was in the queue of the receiver")
		}
		mustBePublic(t, "in the queue of the receiver", data)
	}
}

func TestLargeSendfile(t *testing.T) {
	n := newNode(t)
	server := n.external(t, "server")
	n.policy(t, policyID, guard(everyIPv4, denySecret()), guard(everyIPv6, denySecret()))
	p := n.governed(t, "client", 0)
	if err := n.AttachNetns(p.netns, false); err != nil {
		t.Fatal(err)
	}
	const size = 64 << 20
	content := make([]byte, size)
	for i := range content {
		content[i] = byte(i ^ i>>8 ^ i>>16)
	}
	want := sha256.Sum256(content)
	file := p.file(t, string(content))
	for _, to := range []netip.Addr{server.v4, server.v6} {
		listener := server.listen(t, unix.SOCK_STREAM, to, 0)
		sender := p.socket(t, familyOf(to), unix.SOCK_STREAM, 0)
		if err := sender.connect(listener.addr(t)); err != nil {
			t.Fatal(err)
		}
		receiver, _ := listener.accept(t)
		sent := make(chan error, 1)
		go func() {
			sent <- errors.Join(sender.sendPages("sendfile", file, size), p.do(Call{Op: "close", FD: sender.fd}).err())
		}()
		got := server.must(t, Call{Op: "digest", FD: receiver.fd})
		if err := <-sent; err != nil {
			t.Error(err)
		}
		if got.N != size || string(got.Data) != string(want[:]) {
			t.Errorf("%s: %d bytes with the digest %x, want %d bytes with the digest %x", to, got.N, got.Data, size, want)
		}
	}
}

// copyLinks returns the links of the program for shared pages, by the name of the pin.
func (n *node) copyLinks(t testing.TB) map[string]link.ID {
	t.Helper()
	links := map[string]link.ID{}
	pins, err := filepath.Glob(filepath.Join(n.cfg.PinPath, linkDir, copyPrefix+"*"))
	for _, pin := range pins {
		l, e := link.LoadPinnedLink(pin, nil)
		if e != nil {
			t.Fatal(e)
		}
		info, e := l.Info()
		if err = errors.Join(err, e, l.Close()); err == nil {
			links[filepath.Base(pin)] = info.ID
		}
	}
	if err != nil {
		t.Fatal(err)
	}
	return links
}

func TestInterfacesWithSharedPages(t *testing.T) {
	n := newNode(t)
	server := n.external(t, "server")
	n.policy(t, policyID, guard(everyIPv4, denySecret()))
	p, gone := n.governed(t, "client", 0), n.governed(t, "gone", 0)
	attach := func(p *pod) {
		t.Helper()
		if err := n.AttachNetns(p.netns, false); err != nil {
			t.Fatal(err)
		}
	}
	attach(gone)
	attach(p)

	space, err := netns.GetFromPath(server.netns)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = space.Close() }()
	h := handleAt(t, p.netns)
	if err := h.LinkAdd(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "eth1"}, PeerName: "eth1", PeerNamespace: netlink.NsFd(space)}); err != nil {
		t.Fatal(err)
	}
	for addr, h := range map[string]*netlink.Handle{"10.1.0.1/24": h, "10.1.0.2/24": handleAt(t, server.netns)} {
		device, err := h.LinkByName("eth1")
		if err != nil {
			t.Fatal(err)
		}
		if err := errors.Join(h.AddrAdd(device, &netlink.Addr{IPNet: ipNet(netip.MustParsePrefix(addr))}), h.LinkSetUp(device)); err != nil {
			t.Fatal(err)
		}
	}
	attach(p) // for the new interface
	check := func(when string) {
		t.Helper()
		for _, to := range []netip.Addr{server.v4, netip.MustParseAddr("10.1.0.2")} {
			mustBePublic(t, when, n.transfer(t, p, unix.SOCK_STREAM, server, to, "sendfile", 5000, 0))
		}
	}
	check("before a restart")

	links, want := n.copyLinks(t), 0
	for _, p := range []*pod{p, gone} {
		devices, err := handleAt(t, p.netns).LinkList()
		if err != nil {
			t.Fatal(err)
		}
		want += len(devices) - 1 // without lo. Some kernels also add a tunnel, for example sit0.
	}
	if n.caps.Tcx && len(links) != want {
		t.Errorf("%d links, want %d", len(links), want)
	}
	deleted, err := handleAt(t, gone.netns).LinkByName("eth0")
	if err != nil {
		t.Fatal(err)
	}
	if err := n.bridge.LinkDel(n.host[gone.process]); err != nil {
		t.Fatal(err)
	}
	for _, size := range []int{n.cfg.MaxPods, 2 * n.cfg.MaxPods} {
		n.Reset(p.slot) // The kernel detaches the earlier LSM programs a short time after the load.
		n.cfg.MaxPods = size
		n.load(t)
		check(fmt.Sprintf("after a restart with %d pods", size))
	}
	attach(p)
	check("after the attachment again")
	maps.DeleteFunc(links, func(pin string, _ link.ID) bool {
		return strings.HasPrefix(pin, netnsPin(copyPrefix, gone.netns)) && strings.HasSuffix(pin, fmt.Sprintf("-%d", deleted.Attrs().Index))
	})
	if got := n.copyLinks(t); !maps.Equal(got, links) {
		t.Errorf("the links after the restarts = %v, want %v", got, links)
	}

	if err := errors.Join(n.DetachNetns(p.netns), n.DetachNetns(gone.netns)); err != nil {
		t.Fatal(err)
	}
	if got := n.copyLinks(t); len(got) != 0 {
		t.Errorf("the links after DetachNetns = %v, want none", got)
	}
	eventually(t, "a new attachment", func() bool { return n.AttachNetns(p.netns, false) == nil })
	if err := Cleanup(n.cfg.PinPath, n.cfg.NetnsDir); err != nil {
		t.Fatal(err)
	}
	receiver := server.listen(t, unix.SOCK_DGRAM, server.v4, 0)
	sender := p.socket(t, unix.AF_INET, unix.SOCK_DGRAM, 0)
	if err := sender.connect(receiver.addr(t)); err != nil {
		t.Fatal(err)
	}
	file := p.file(t, "secret")
	eventually(t, "a packet with a label after Cleanup", func() bool {
		err := sender.sendPages("sendfile", file, 6)
		return err == nil && string(server.do(Call{Op: "read", FD: receiver.fd, Value: 6, Timeout: silence}).Data) == "secret"
	})
}

// The kernel divides a datagram after egress. The parts have no port, and they pass
// because they do not refer to the memory of the pod.
func TestFragmentsWithLabel(t *testing.T) {
	n := newNode(t)
	server := n.external(t, "server")
	n.policy(t, policyID, guard("192.0.2.0/24", denySecret()))
	p := n.governed(t, "client", 0)
	n.Join(p.slot, secret)
	if err := n.AttachNetns(p.netns, false); err != nil {
		t.Fatal(err)
	}
	for _, to := range []netip.Addr{server.v4, server.v6} {
		receiver := server.listen(t, unix.SOCK_DGRAM, to, 0)
		data := strings.Repeat("s", 4000)
		if err := p.socket(t, familyOf(to), unix.SOCK_DGRAM, 0).sendTo(data, receiver.addr(t)); err != nil {
			t.Fatal(err)
		}
		receiver.mustReceive(t, data)
	}
}
