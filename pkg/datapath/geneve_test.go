//go:build linux

package datapath

import (
	"encoding/binary"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	pb "github.com/isochore/rhodamine/api/proto/v1alpha1"
	"github.com/isochore/rhodamine/pkg/lattice"
)

//go:generate go tool bpf2go -tags linux -target bpfel -output-suffix _test -no-global-types cni ../../bpf/cni_test.bpf.c -- -O2 -Wall -Wextra -Werror -mcpu=v3 -I/usr/include/aarch64-linux-gnu -I/usr/include/x86_64-linux-gnu

// geneveNode is a node with a CNI that sends all traffic of its pods through a
// Geneve device to the other node.
type geneveNode struct {
	*node
	device   int
	underlay int
	cni      *ebpf.Collection
	own      *pod
}

var firstKey = GeneveKey{Epoch: 1, Key: [16]byte{1, 2, 3}, NotAfter: time.Now().Add(time.Hour)}

// maxLabelAge is more than the time in which a label that arrived is valid for
// other packets.
const maxLabelAge = 1100 * time.Millisecond

// geneveNodes returns two nodes in one kernel. Each has its own datapath and one
// governed pod.
func geneveNodes(t *testing.T) (a, b *geneveNode) {
	t.Helper()
	a, b = &geneveNode{node: newNode(t)}, &geneveNode{node: newNode(t)}
	if !a.caps.Tcx {
		t.Skip("the kernel does not support tcx")
	}
	b.next = 100
	wires := [2]string{"under0", "under1"}
	if err := inNetns(a.netns, func() error {
		h, err := unix.Open(b.netns, unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if err != nil {
			return err
		}
		defer func() { _ = unix.Close(h) }()
		return a.bridge.LinkAdd(&netlink.Veth{
			LinkAttrs: netlink.LinkAttrs{Name: wires[0]}, PeerName: wires[1], PeerNamespace: netlink.NsFd(h),
		})
	}); err != nil {
		t.Fatal(err)
	}
	addresses := [2]netip.Addr{netip.MustParseAddr("172.16.0.1"), netip.MustParseAddr("172.16.0.2")}
	for i, n := range []*geneveNode{a, b} {
		under, err := n.bridge.LinkByName(wires[i])
		if err != nil {
			t.Fatal(err)
		}
		if err := n.bridge.AddrAdd(under, &netlink.Addr{IPNet: ipNet(netip.PrefixFrom(addresses[i], 24))}); err != nil {
			t.Fatal(err)
		}
		if err := n.bridge.LinkSetUp(under); err != nil {
			t.Fatal(err)
		}
		n.underlay = under.Attrs().Index

		spec, err := loadCni()
		if err != nil {
			t.Fatal(err)
		}
		other := net.IP(addresses[1-i].AsSlice()).To4()
		if err := spec.Variables[cniVarRemoteAddress].Set(binary.BigEndian.Uint32(other)); err != nil {
			t.Fatal(err)
		}
		if n.cni, err = ebpf.NewCollection(spec); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(n.cni.Close)
		n.addDevice(t)

		n.policy(t, policyID, guard("192.0.2.0/24", &pb.Rule{}))
		n.keys(t, firstKey)
		n.own = n.governed(t, "pod", 0)
		n.connect(t, n.own.process)
	}
	return a, b
}

// addDevice makes the Geneve device of the CNI.
func (n *geneveNode) addDevice(t *testing.T) {
	t.Helper()
	tunnel := &netlink.Geneve{LinkAttrs: netlink.LinkAttrs{Name: "geneve0", MasterIndex: n.index}, Dport: 6081, FlowBased: true}
	if err := n.bridge.LinkAdd(tunnel); err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(n.bridge.LinkSetMaster(tunnel, &netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Index: n.index}}),
		n.bridge.LinkSetUp(tunnel), n.cni.Variables[cniVarTunnelIndex].Set(uint32(tunnel.Index))); err != nil {
		t.Fatal(err)
	}
	n.device = tunnel.Index
	n.attach(t, cniProgFromTunnel, n.device, ebpf.AttachTCXIngress)
}

// attach attaches a program of the CNI to a device of the node.
func (n *geneveNode) attach(t *testing.T, program string, device int, at ebpf.AttachType) link.Link {
	t.Helper()
	var l link.Link
	if err := inNetns(n.netns, func() (err error) {
		l, err = link.AttachTCX(link.TCXOptions{Interface: device, Program: n.cni.Programs[program], Attach: at, Anchor: link.Head()})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	return l
}

// connect sends the traffic of a pod to the tunnel.
func (n *geneveNode) connect(t *testing.T, p *process) {
	t.Helper()
	n.attach(t, cniProgFromPod, n.host[p].Attrs().Index, ebpf.AttachTCXIngress)
}

func (n *geneveNode) enable(t *testing.T) {
	t.Helper()
	if err := inNetns(n.netns, func() error { return n.AttachGeneve(n.device) }); err != nil {
		t.Fatal(err)
	}
}

func (n *geneveNode) keys(t *testing.T, keys ...GeneveKey) {
	t.Helper()
	if err := n.SetGeneveKeys(keys); err != nil {
		t.Fatal(err)
	}
}

// attachOther attaches a second version of the egress program. Its labels are only l.
func (n *geneveNode) attachOther(t *testing.T, slot uint32, l lattice.Label, anchor link.Anchor) link.Link {
	t.Helper()
	spec, err := loadGeneve()
	if err != nil {
		t.Fatal(err)
	}
	shared := maps.Clone(n.core.Maps)
	delete(shared, coreMapLabels)
	spec.Maps[coreMapLabels].MaxEntries = n.core.Maps[coreMapLabels].MaxEntries()
	shared[geneveMapGeneveKeys] = n.geneve.Maps[geneveMapGeneveKeys]
	pins := &transaction{dir: pinDir(t, t.TempDir())}
	other, err := pins.load(spec, shared)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(other.Close)
	value := coreLabel{Secrecy: l.Secrecy, Integrity: l.Integrity, Compartments: l.Compartments}
	if err := other.Maps[coreMapLabels].Put(slot, corePodLabel{All: value, Direct: value}); err != nil {
		t.Fatal(err)
	}
	var second link.Link
	if err := inNetns(n.netns, func() (err error) {
		second, err = link.AttachTCX(link.TCXOptions{
			Interface: n.device, Program: other.Programs[geneveProgGeneveEgress], Attach: ebpf.AttachTCXEgress, Anchor: anchor,
		})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return second
}

func TestGeneve(t *testing.T) {
	a, b := geneveNodes(t)
	client, server := a.own, b.own
	unknown := a.pod(t, "unknown", "burstable")
	a.register(t, unknown, Pod{Slot: 50})
	ungoverned := a.pod(t, "ungoverned", "burstable")
	a.register(t, ungoverned, Pod{Slot: 51})
	a.connect(t, unknown.process)
	a.connect(t, ungoverned.process)
	if err := errors.Join(a.SetPeer(server.v4, true), a.SetPeer(server.v6, true), b.SetPeer(client.v4, true), b.SetPeer(client.v6, true), b.SetPeer(unknown.v4, true)); err != nil {
		t.Fatal(err)
	}
	a.Join(client.slot, secret)

	send := func(from *pod, to netip.Addr) error {
		t.Helper()
		receiver := server.listen(t, unix.SOCK_DGRAM, to, 0)
		defer receiver.close(t)
		if err := from.socket(t, familyOf(to), unix.SOCK_DGRAM, 0).sendTo("data", receiver.addr(t)); err != nil {
			return err
		}
		_, _, err := receiver.receive()
		return err
	}
	lose := func(when string, from *pod) {
		t.Helper()
		receiver := server.listen(t, unix.SOCK_DGRAM, server.v4, 0)
		defer receiver.close(t)
		if err := from.socket(t, unix.AF_INET, unix.SOCK_DGRAM, 0).sendTo("data", receiver.addr(t)); err != nil {
			t.Errorf("%s: sendto() = %v", when, err)
		}
		receiver.mustNotReceive(t, when)
	}
	if err := send(client, server.v4); !errors.Is(err, unix.EPERM) {
		t.Errorf("sending a secret without the option = %v, want EPERM", err)
	}
	a.enable(t)
	b.enable(t)

	for _, to := range []netip.Addr{server.v4, server.v6} {
		b.Reset(server.slot)
		if err := send(client, to); err != nil {
			t.Errorf("sending to %s = %v", to, err)
		}
		if got := b.Label(server.slot); got != secret {
			t.Errorf("the label of the receiver for %s = %+v, want %+v", to, got, secret)
		}
	}
	var own uint32
	if err := b.cni.Variables[cniVarOwnOptions].Get(&own); err != nil || own == 0 {
		t.Errorf("the option of the CNI arrived %d times, %v", own, err)
	}
	if err := send(ungoverned, server.v4); err != nil {
		t.Errorf("sending from an ungoverned pod = %v", err)
	}
	lose("governed address without the option", unknown)
	b.event(t, func(e Event) bool { return e.Kind == EventViolation && e.Blocked && e.Remote.Addr() == unknown.v4 })

	b.Reset(server.slot)
	l := b.attach(t, cniProgTamper, b.underlay, ebpf.AttachTCXIngress)
	lose("changed label", client)
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	if got := b.Label(server.slot); got != lattice.Bottom {
		t.Errorf("the label after a changed option = %+v, want the bottom label", got)
	}

	// During an upgrade, two versions run, and the packet gets one option with both labels.
	partial := lattice.Label{Integrity: 20, Compartments: 1 << 9}
	for name, anchor := range map[string]link.Anchor{"first": link.Head(), "last": link.Tail()} {
		b.Reset(server.slot)
		second := a.attachOther(t, client.slot, partial, anchor)
		if err := send(client, server.v4); err != nil {
			t.Errorf("sending with a second version that runs %s = %v", name, err)
		}
		if got, want := b.Label(server.slot), secret.Join(partial); got != want {
			t.Errorf("the label with a second version that runs %s = %+v, want %+v", name, got, want)
		}
		var size uint32
		if err := b.cni.Variables[cniVarOptionsSize].Get(&size); err != nil || size != 8+32 {
			t.Errorf("the options with a second version that runs %s have %d bytes, %v, want 40", name, size, err)
		}
		if err := second.Close(); err != nil {
			t.Fatal(err)
		}
	}

	// The sender uses the older key until it is near its end.
	second := GeneveKey{Epoch: 2, Key: [16]byte{9}, NotAfter: firstKey.NotAfter.Add(time.Hour)}
	a.keys(t, firstKey, second)
	if err := send(client, server.v4); err != nil {
		t.Errorf("sending when only the sender has the next key = %v", err)
	}
	other := second
	other.Key[0]++
	b.keys(t, firstKey, other)
	ending := firstKey
	ending.NotAfter = time.Now().Add(10 * time.Second)
	a.keys(t, ending, second)
	lose("different key", client)
	b.keys(t, firstKey, second)
	if err := send(client, server.v4); err != nil {
		t.Errorf("sending with the next key = %v", err)
	}

	// After a compromise, the new epoch is higher, and its index can be the same.
	replacement := GeneveKey{Epoch: 1 << 30, Key: [16]byte{7}, NotAfter: second.NotAfter}
	b.keys(t, replacement)
	lose("replaced key", client)
	a.keys(t, firstKey)
	lose("removed key", client)
	a.keys(t, replacement)
	if err := send(client, server.v4); err != nil {
		t.Errorf("sending with the key after a compromise = %v", err)
	}
	if err := a.SetGeneveKeys([]GeneveKey{second, replacement}); err == nil {
		t.Error("SetGeneveKeys() of two keys with an even epoch = nil, want an error")
	}

	// A new agent keeps the programs active.
	a.load(t)
	b.load(t)
	if err := send(client, server.v4); err != nil {
		t.Errorf("sending after a restart = %v", err)
	}
}

// No packet is lost while the nodes get new keys, one after the other.
func TestGeneveRotation(t *testing.T) {
	a, b := geneveNodes(t)
	key := func(epoch uint32, end time.Duration) GeneveKey {
		return GeneveKey{Epoch: epoch, Key: [16]byte{byte(epoch)}, NotAfter: time.Now().Add(end)}
	}
	client, server := a.own, b.own
	for _, n := range []*geneveNode{a, b} {
		n.keys(t, key(1, time.Hour))
		n.enable(t)
	}
	if err := errors.Join(a.SetPeer(server.v4, true), b.SetPeer(client.v4, true)); err != nil {
		t.Fatal(err)
	}
	a.Join(client.slot, secret)
	listener := server.listen(t, unix.SOCK_DGRAM, server.v4, 0)
	sender, to := client.socket(t, unix.AF_INET, unix.SOCK_DGRAM, 0), listener.addr(t)

	var received atomic.Uint64
	var end atomic.Bool
	done := make(chan error, 1)
	go func() {
		for !end.Load() {
			if err := sender.sendTo("secret", to); err != nil {
				done <- err
				return
			}
			if _, _, err := listener.receive(); err != nil {
				done <- err
				return
			}
			received.Add(1)
		}
		done <- nil
	}()
	// The packets that use the earlier keys must arrive before the next change.
	settle := func() {
		t.Helper()
		before := received.Load()
		eventually(t, "more packets", func() bool { return received.Load() > before+10 || len(done) > 0 })
	}
	for epoch := uint32(1); epoch < 30 && len(done) == 0; epoch++ {
		nodes := []*geneveNode{a, b}
		if epoch%2 == 0 {
			slices.Reverse(nodes)
		}
		for _, keys := range [][]GeneveKey{
			{key(epoch, time.Hour), key(epoch+1, 2*time.Hour)},
			{key(epoch, 10*time.Second), key(epoch+1, 2*time.Hour)},
			{key(epoch+1, time.Hour)},
		} {
			for _, n := range nodes {
				n.keys(t, keys...)
			}
			settle()
		}
	}
	end.Store(true)
	if err := <-done; err != nil {
		t.Errorf("packet %d is lost: %v", received.Load(), err)
	}
}

// Both nodes start without Geneve, and get it one after the other.
func TestGeneveOnOneNode(t *testing.T) {
	a, b := geneveNodes(t)
	setPeer := func(n, other *geneveNode, geneve bool) {
		t.Helper()
		if err := n.SetPeer(other.own.v4, geneve); err != nil {
			t.Fatal(err)
		}
	}
	setPeer(a, b, false)
	setPeer(b, a, false)
	// check sends data from a pod that has the label l. The other node does not
	// know an earlier label of the pod.
	check := func(when string, from, to *geneveNode, l lattice.Label, denied bool) {
		t.Helper()
		sender, receiver := from.own, to.own
		from.Reset(sender.slot)
		to.Reset(receiver.slot)
		from.Join(sender.slot, l)
		peers, err := to.Peers()
		if err := errors.Join(err, to.DeletePeer(sender.v4)); err != nil {
			t.Fatal(err)
		}
		setPeer(to, from, peers[sender.v4].Geneve)
		listener := receiver.listen(t, unix.SOCK_DGRAM, receiver.v4, 0)
		defer listener.close(t)
		err = sender.socket(t, unix.AF_INET, unix.SOCK_DGRAM, 0).sendTo("data", listener.addr(t))
		if denied {
			if !errors.Is(err, unix.EPERM) {
				t.Errorf("%s: sending %+v = %v, want EPERM", when, l, err)
			}
			return
		}
		if err != nil {
			t.Fatalf("%s: sending %+v = %v", when, l, err)
		}
		listener.mustReceive(t, "data")
		if got := to.Label(receiver.slot); got != l {
			t.Errorf("%s: the label of the receiver = %+v, want %+v", when, got, l)
		}
	}

	a.enable(t)
	setPeer(b, a, true)
	const one = "only the first node has Geneve"
	check(one, a, b, lattice.Bottom, false)
	check(one, a, b, secret, true)
	check(one, b, a, lattice.Bottom, false)
	check(one, b, a, secret, true)

	b.enable(t)
	const unknown = "the first node does not know that the second one has Geneve"
	check(unknown, a, b, secret, true)
	check(unknown, b, a, secret, false)
	setPeer(a, b, true)
	check("both nodes have Geneve", a, b, secret, false)
	check("both nodes have Geneve", b, a, secret, false)

	// The first node stops its use of the option. It must still read it.
	if err := a.DetachGeneve(); err != nil {
		t.Fatal(err)
	}
	for _, when := range []string{"after DetachGeneve()", "after DetachGeneve() and a restart"} {
		check(when, a, b, secret, true)
		check(when, b, a, secret, false)
		a.load(t)
	}
	setPeer(b, a, false)
	check("the second node knows that the first one stopped", a, b, lattice.Bottom, false)
	check("the second node knows that the first one stopped", b, a, secret, true)
	a.enable(t)
	setPeer(b, a, true)
	check("after a new AttachGeneve()", a, b, secret, false)
	check("after a new AttachGeneve()", b, a, secret, false)

	// The CNI makes its device again. Without the programs, a new label does not
	// arrive, and the node must not use the label that it knows.
	for _, restart := range []bool{false, true} {
		when := fmt.Sprintf("with a new device, restart = %t", restart)
		check(when, b, a, lattice.Bottom, false)
		if err := a.bridge.LinkDel(&netlink.Geneve{LinkAttrs: netlink.LinkAttrs{Index: a.device}}); err != nil {
			t.Fatal(err)
		}
		if restart {
			a.load(t)
			a.load(t)
		}
		a.addDevice(t)
		time.Sleep(maxLabelAge)
		b.Join(b.own.slot, secret)
		sender, listener := b.own.socket(t, unix.AF_INET, unix.SOCK_DGRAM, 0), a.own.listen(t, unix.SOCK_DGRAM, a.own.v4, 0)
		if err := sender.sendTo("data", listener.addr(t)); err != nil {
			t.Fatal(err)
		}
		listener.mustNotReceive(t, when)
		from := netip.AddrPortFrom(b.own.v4, sender.addr(t).Port())
		a.event(t, func(e Event) bool { return e.Kind == EventViolation && e.Blocked && e.Remote == from })
		listener.close(t)
		a.enable(t)
		check(when, a, b, secret, false)
		check(when, b, a, secret, false)
	}
}

// A process can read a packet a long time after the packet arrived.
func TestGeneveLateRead(t *testing.T) {
	a, b := geneveNodes(t)
	if !b.caps.TaskScope {
		t.Skip("the kernel does not support TaskScope")
	}
	a.enable(t)
	b.enable(t)
	if err := errors.Join(a.SetPeer(b.own.v4, true), b.SetPeer(a.own.v4, true)); err != nil {
		t.Fatal(err)
	}
	a.Join(a.own.slot, secret)
	for _, when := range []string{"before TaskScope", "in TaskScope"} {
		reader := b.own.spawn(t)
		receiver, sender := reader.listen(t, unix.SOCK_DGRAM, b.own.v4, 0), a.own.listen(t, unix.SOCK_DGRAM, a.own.v4, 0)
		if err := errors.Join(sender.connect(receiver.addr(t)), receiver.connect(sender.addr(t)), sender.send("data")); err != nil {
			t.Fatal(err)
		}
		time.Sleep(maxLabelAge)
		if err := b.SetPod(b.own.id, Pod{Slot: b.own.slot, Policy: policyID, Flags: TaskScope}); err != nil {
			t.Fatal(err)
		}
		receiver.mustReceive(t, "data")
		if got, err := b.taskLabel(reader); err != nil || got != secret {
			t.Errorf("packet %s: the label of the process = %+v, %v, want %+v", when, got, err, secret)
		}
	}
}

// SetPeer changes the Geneve state while packets join labels into the peer.
func TestChangePeer(t *testing.T) {
	n := newNode(t)
	writer := n.mover(t)
	addr := netip.MustParseAddr("192.0.2.1")
	for round := range 20 {
		if err := n.core.Maps[coreMapPeers].Put(newAddr(addr), corePeer{Label: coreLabel{Integrity: 5, Compartments: 1}, SeenNs: 1}); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() {
			// Each move needs the bit of the move before it.
			for i := range uint32(63) {
				if err := writer.MoveCompartments(map[uint32]uint32{i: i + 1}); err != nil {
					done <- err
					return
				}
			}
			done <- nil
		}()
		for moving, geneve := true, true; moving; geneve = !geneve {
			select {
			case err := <-done:
				if err != nil {
					t.Fatal(err)
				}
				moving = false
			default:
			}
			if err := n.SetPeer(addr, geneve); err != nil {
				t.Fatal(err)
			}
			if peers, err := n.Peers(); err != nil || peers[addr] != (Peer{Geneve: geneve}) {
				t.Fatalf("Peers() = %v, %v, want Geneve = %t for %s", peers, err, geneve, addr)
			}
		}
		var got corePeer
		if err := n.core.Maps[coreMapPeers].Lookup(newAddr(addr), &got); err != nil {
			t.Fatal(err)
		}
		if want := (coreLabel{Integrity: 5, Compartments: ^uint64(0)}); got.Label != want || got.SeenNs != 1 {
			t.Fatalf("round %d: the peer = %+v, want the label %+v", round, got, want)
		}
	}
}

func TestAttachGeneveToOtherDevice(t *testing.T) {
	n := newNode(t)
	if !n.caps.Tcx {
		t.Skip("the kernel does not support tcx")
	}
	if err := inNetns(n.netns, func() error { return n.AttachGeneve(n.index) }); err == nil {
		t.Error("AttachGeneve() of a bridge = nil, want an error")
	}
}
