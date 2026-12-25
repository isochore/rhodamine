//go:build linux

package datapath

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"

	pb "github.com/isochore/rhodamine/api/proto/v1alpha1"
	"github.com/isochore/rhodamine/pkg/lattice"
)

const (
	drop = 0
	pass = 1
)

// packet returns an Ethernet frame. The transport header is the start of data.
func packet(src, dst netip.Addr, protocol uint8, data []byte) []byte {
	if src.Is4() {
		ip := make([]byte, 20)
		ip[0], ip[8], ip[9] = 0x45, 64, protocol
		binary.BigEndian.PutUint16(ip[2:], uint16(20+len(data)))
		copy(ip[12:], src.AsSlice())
		copy(ip[16:], dst.AsSlice())
		return frame(unix.ETH_P_IP, ip, data)
	}
	ip := make([]byte, 40)
	ip[0], ip[6], ip[7] = 0x60, protocol, 64
	binary.BigEndian.PutUint16(ip[4:], uint16(len(data)))
	copy(ip[8:], src.AsSlice())
	copy(ip[24:], dst.AsSlice())
	return frame(unix.ETH_P_IPV6, ip, data)
}

func frame(protocol uint16, parts ...[]byte) []byte {
	f := binary.BigEndian.AppendUint16(make([]byte, 12), protocol)
	for _, p := range parts {
		f = append(f, p...)
	}
	return f
}

func tcp(src, dst uint16, payload string) []byte {
	h := make([]byte, 20)
	binary.BigEndian.PutUint16(h, src)
	binary.BigEndian.PutUint16(h[2:], dst)
	h[12] = 5 << 4
	return append(h, payload...)
}

func udp(src, dst uint16, payload string) []byte {
	h := make([]byte, 8)
	binary.BigEndian.PutUint16(h, src)
	binary.BigEndian.PutUint16(h[2:], dst)
	binary.BigEndian.PutUint16(h[4:], uint16(8+len(payload)))
	return append(h, payload...)
}

// unreachable returns the ICMP error for a UDP datagram from src to dst.
func unreachable(src, dst netip.AddrPort, payload string) []byte {
	const etherHeader = 14
	quoted := packet(src.Addr(), dst.Addr(), unix.IPPROTO_UDP, udp(src.Port(), dst.Port(), payload))[etherHeader:]
	if src.Addr().Is6() {
		return append([]byte{1, 4, 0, 0, 0, 0, 0, 0}, quoted...) // The kernel adds the checksum.
	}
	return withChecksum(append([]byte{3, 3, 0, 0, 0, 0, 0, 0}, quoted...))
}

// withChecksum completes an ICMP message for IPv4.
func withChecksum(message []byte) []byte {
	binary.BigEndian.PutUint16(message[2:], checksum(message))
	return message
}

func checksum(data []byte) uint16 {
	var sum uint32
	for i, b := range data {
		sum += uint32(b) << (8 * (1 - i%2))
	}
	sum = sum>>16 + sum&0xffff
	return ^uint16(sum + sum>>16)
}

// programCall is a run of a packet program in the cgroup of a pod.
func (n *node) programCall(t testing.TB, p *pod, program string) Call {
	t.Helper()
	info, err := n.core.Programs[program].Info()
	if err != nil {
		t.Fatal(err)
	}
	id, _ := info.ID()
	link, err := handleAt(t, p.netns).LinkByName("eth0")
	if err != nil {
		t.Fatal(err)
	}
	return Call{Op: "run", Program: uint32(id), Interface: uint32(link.Attrs().Index)}
}

func (n *node) runner(t testing.TB, p *pod, program string) func(data []byte, repeat int) Result {
	t.Helper()
	c := n.programCall(t, p, program)
	return func(data []byte, repeat int) Result {
		t.Helper()
		c.Data, c.Value = data, repeat
		return p.must(t, c)
	}
}

func TestEgressRules(t *testing.T) {
	n := newNode(t)
	const (
		deny   = 1
		permit = 2
	)
	set := &pb.PolicySet{Rules: []*pb.Rule{denySecret(), {}}}
	for i, r := range set.Rules {
		r.Index = uint32(i) + 1
	}
	for _, p := range []struct {
		prefix         string
		protocol, port uint32
		rule           uint32
	}{
		{"10.1.0.0/16", 0, 0, deny},
		{"10.1.2.0/24", 0, 0, permit},
		{"10.1.2.0/24", unix.IPPROTO_TCP, 443, deny},
		{"10.1.2.3/32", unix.IPPROTO_TCP, 443, permit},
		{"10.1.9.0/24", unix.IPPROTO_TCP, 443, permit},
		{"fd01::/32", 0, 0, deny},
		{"fd01:0:1::/48", 0, 0, permit},
		{"fd01:0:1::/48", unix.IPPROTO_TCP, 443, deny},
		{"0.0.0.0/8", 0, 0, deny}, // for a DNS query, the rule of the address 0.0.0.0 is that of the internet
	} {
		one := guard(p.prefix, &pb.Rule{}).Prefixes[0]
		one.Protocol, one.Port, one.Rule = p.protocol, p.port, p.rule
		set.Prefixes = append(set.Prefixes, one)
	}
	if err := n.WritePolicy(policyID, set); err != nil {
		t.Fatal(err)
	}
	p := n.governed(t, "client", 0)
	n.Join(p.slot, secret)
	run := n.runner(t, p, coreProgEgress)

	v4, v6 := netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("fd00::1")
	to := func(dst string, protocol uint8, data []byte) []byte {
		d := netip.MustParseAddr(dst)
		if d.Is4() {
			return packet(v4, d, protocol, data)
		}
		return packet(v6, d, protocol, data)
	}
	edit := func(b []byte, offset int, values ...byte) []byte {
		copy(b[offset:], values)
		return b
	}
	https, http := tcp(1, 443, ""), tcp(1, 80, "")
	extended := func(next, final uint8, header []byte, data []byte) []byte {
		header[0] = final
		return to("fd01:0:1::9", next, append(header, data...))
	}
	deep := http
	for range 7 {
		deep = append([]byte{unix.IPPROTO_DSTOPTS, 0, 1, 4, 0, 0, 0, 0}, deep...)
	}
	const l3 = 14 // length of the Ethernet header
	withOptions := func(options ...byte) []byte {
		return edit(to("10.1.2.9", unix.IPPROTO_IGMP, append(options, make([]byte, 8)...)), l3, 0x45+byte(len(options)/4))
	}

	tests := []struct {
		name string
		data []byte
		want int
	}{
		{"no rule", to("10.2.0.1", unix.IPPROTO_TCP, http), pass},
		{"DNS query over UDP", to("10.2.0.1", unix.IPPROTO_UDP, udp(1, 53, "")), drop},
		{"DNS query over TCP", to("10.2.0.1", unix.IPPROTO_TCP, tcp(1, 53, "data")), drop},
		{"short prefix", to("10.1.1.1", unix.IPPROTO_TCP, http), drop},
		{"protocol without ports", to("10.1.1.1", unix.IPPROTO_ICMP, make([]byte, 8)), drop},
		{"longest prefix", to("10.1.2.9", unix.IPPROTO_TCP, http), pass},
		{"exact port", to("10.1.2.9", unix.IPPROTO_TCP, https), drop},
		{"exact port of a different protocol", to("10.1.2.9", unix.IPPROTO_UDP, udp(1, 443, "")), pass},
		{"longest prefix for the exact port", to("10.1.2.3", unix.IPPROTO_TCP, https), pass},
		{"exact port permits and all ports deny", to("10.1.9.9", unix.IPPROTO_TCP, https), drop},
		{"IPv6 short prefix", to("fd01::1", unix.IPPROTO_TCP, http), drop},
		{"IPv6 longest prefix", to("fd01:0:1::9", unix.IPPROTO_TCP, http), pass},
		{"IPv6 exact port", to("fd01:0:1::9", unix.IPPROTO_TCP, https), drop},

		{"extension header", extended(unix.IPPROTO_DSTOPTS, unix.IPPROTO_TCP, make([]byte, 8), http), pass},
		{"extension header, exact port", extended(unix.IPPROTO_DSTOPTS, unix.IPPROTO_TCP, make([]byte, 8), https), drop},
		{"first fragment", extended(unix.IPPROTO_FRAGMENT, unix.IPPROTO_TCP, []byte{0, 0, 0, 1, 0, 0, 0, 0}, http), pass},
		{"first fragment, exact port", extended(unix.IPPROTO_FRAGMENT, unix.IPPROTO_TCP, []byte{0, 0, 0, 1, 0, 0, 0, 0}, https), drop},
		{"next fragment", extended(unix.IPPROTO_FRAGMENT, unix.IPPROTO_TCP, []byte{0, 0, 0, 8, 0, 0, 0, 0}, http), drop},
		{"source route", extended(unix.IPPROTO_ROUTING, unix.IPPROTO_TCP, []byte{0, 0, 4, 1, 0, 0, 0, 0}, http), drop},
		{"too many extension headers", to("fd01:0:1::9", unix.IPPROTO_DSTOPTS, deep), drop},
		{"extension header after the end", to("fd01:0:1::9", unix.IPPROTO_DSTOPTS, []byte{unix.IPPROTO_TCP, 255}), drop},

		{"IPv4 first fragment", edit(to("10.1.2.9", unix.IPPROTO_TCP, http), l3+6, 0x20, 0), pass},
		{"IPv4 next fragment", edit(to("10.1.2.9", unix.IPPROTO_TCP, http), l3+6, 0, 1), drop},
		{"IPv4 options", edit(to("10.1.2.9", unix.IPPROTO_TCP, append(make([]byte, 4), http...)), l3, 0x46), drop},
		{"IGMP with Router Alert", withOptions(0x94, 4, 0, 0), pass},
		{"IGMP with a source route", withOptions(0x83, 7, 4, 10, 2, 0, 1, 0), drop},
		{"IGMP with an empty source route", withOptions(0x83, 3, 4, 0), drop},
		{"IGMP with Router Alert and a source route", withOptions(0x94, 4, 0, 0, 0x83, 7, 4, 10, 2, 0, 1, 0), drop},
		{"IPv4 header length below the minimum", edit(to("10.1.2.9", unix.IPPROTO_TCP, http), l3, 0x44), drop},
		{"wrong version", edit(to("10.1.2.9", unix.IPPROTO_TCP, http), l3, 0x65), drop},
		{"short TCP header", to("10.1.2.9", unix.IPPROTO_TCP, http[:19]), drop},
		{"short UDP header", to("10.1.2.9", unix.IPPROTO_UDP, make([]byte, 3)), drop},
	}
	for _, tt := range tests {
		if got := run(tt.data, 1).N; got != tt.want {
			t.Errorf("%s: egress = %d, want %d", tt.name, got, tt.want)
		}
	}
}

type vectorGuard struct {
	MaxSecrecy          uint8  `json:"max_secrecy"`
	MinIntegrity        uint8  `json:"min_integrity"`
	AllowedCompartments uint64 `json:"allowed_compartments"`
	Closed              bool   `json:"closed"`
}

// The eBPF code must agree with the vectors of the Go code and the Rust code.
func TestLabelVectors(t *testing.T) {
	data, err := os.ReadFile("../../test/vectors/label.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors struct {
		Join      []struct{ A, B, Want lattice.Label }
		Satisfies []struct {
			Label lattice.Label
			Guard vectorGuard
			Want  bool
		}
	}
	if err := json.Unmarshal(data, &vectors); err != nil {
		t.Fatal(err)
	}
	n := newNode(t)
	n.policy(t, policyID, guard(everyIPv4, &pb.Rule{}))
	p := n.governed(t, "client", 0)
	set := func(l lattice.Label) {
		n.Reset(p.slot)
		n.Join(p.slot, l)
	}
	use := func(id uint32, r *pb.Rule, flags uint32) {
		n.policy(t, id, guard(everyIPv4, r))
		if err := n.SetPod(p.id, Pod{Slot: p.slot, Policy: id, Flags: flags}); err != nil {
			t.Fatal(err)
		}
	}
	remote := netip.MustParseAddr("192.0.2.1")
	ingress, egress := n.runner(t, p, coreProgIngress), n.runner(t, p, coreProgEgress)
	for i, v := range vectors.Join {
		use(uint32(100+i), &pb.Rule{Source: v.B.Proto()}, 0)
		set(v.A)
		ingress(packet(remote, p.v4, unix.IPPROTO_UDP, udp(1, 2, "x")), 1)
		if got := n.Label(p.slot); got != v.Want {
			t.Errorf("the join of %+v and %+v = %+v, want %+v", v.A, v.B, got, v.Want)
		}
	}
	for i, v := range vectors.Satisfies {
		g := lattice.Guard(v.Guard).Proto()
		var flags uint32
		if g.Closed {
			flags = Closed
		}
		use(uint32(200+i), &pb.Rule{Enforce: g, OpaqueEnforce: g}, flags)
		set(v.Label)
		if got := egress(packet(p.v4, remote, unix.IPPROTO_UDP, udp(1, 2, "x")), 1).N == pass; got != v.Want {
			t.Errorf("%+v satisfies %+v = %t, want %t", v.Label, v.Guard, got, v.Want)
		}
	}
}

// All CPUs raise one label, half of them through the programs. A part of the label
// that is set must not disappear before the next reset.
func TestConcurrentJoins(t *testing.T) {
	n := newNode(t)
	source := func(i int) lattice.Label {
		return lattice.Label{Secrecy: uint8(i), Integrity: 255 - uint8(i), Lineage: 1 << i, Compartments: 1 << i}
	}
	workers := min(max(2, runtime.NumCPU()-1), 32)
	var sets []*pb.PolicySet
	want := lattice.Bottom
	for i := range workers {
		sets = append(sets, guard(fmt.Sprintf("10.3.0.%d/32", i), &pb.Rule{Source: source(i).Proto()}))
		want = want.Join(source(i))
	}
	n.policy(t, policyID, sets...)
	p := n.governed(t, "client", 0)
	call := n.programCall(t, p, coreProgIngress)
	call.Value = 100_000

	var done sync.WaitGroup
	var stop atomic.Bool
	defer func() { stop.Store(true); done.Wait() }()
	for i := range workers {
		done.Go(func() {
			for !stop.Load() {
				if i%2 == 0 {
					n.Join(p.slot, source(i))
					continue
				}
				c := call
				c.Data = packet(netip.AddrFrom4([4]byte{10, 3, 0, byte(i)}), p.v4, unix.IPPROTO_UDP, udp(1, 2, "x"))
				if err := p.do(c).err(); err != nil {
					t.Error(err)
					return
				}
			}
		})
	}
	for round := range 20_000 {
		n.Reset(p.slot)
		now := lattice.Bottom
		for end := time.Now().Add(5 * time.Second); now != want; {
			next := n.Label(p.slot)
			if now.Join(next) != next {
				t.Fatalf("round %d: the label changed from %+v to %+v", round, now, next)
			}
			if now = next; time.Now().After(end) {
				t.Fatalf("round %d: the label = %+v, want %+v", round, now, want)
			}
		}
	}
}

// mover returns a second user of the maps that can only call MoveCompartments.
func (n *node) mover(t *testing.T) *Datapath {
	t.Helper()
	spec, err := loadCore()
	if err != nil {
		t.Fatal(err)
	}
	maps.DeleteFunc(spec.Programs, func(name string, _ *ebpf.ProgramSpec) bool { return name != coreProgMoveCompartments })
	c, err := (&transaction{dir: pinDir(t, t.TempDir())}).load(spec, n.core.Maps)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	return &Datapath{core: c}
}

// Two instances of the program raise all labels at the same time. Each adds
// different bits, and no bit can disappear.
func TestMoveCompartments(t *testing.T) {
	n := newNode(t)
	writer := n.mover(t)

	old := coreLabel{Secrecy: 7, Integrity: 9, Lineage: 1 << 5, Compartments: 1<<2 | 1<<3}
	entries := []struct {
		name       string
		key, value any
		labels     func(lookup func(any)) []coreLabel
	}{
		{coreMapLabels, uint32(255), corePodLabel{All: old, Direct: old}, func(lookup func(any)) []coreLabel {
			var v corePodLabel
			lookup(&v)
			return []coreLabel{v.All, v.Direct}
		}},
		{coreMapTasks, uint64(1), coreTask{Label: old}, func(lookup func(any)) []coreLabel {
			var v coreTask
			lookup(&v)
			return []coreLabel{v.Label}
		}},
		{coreMapTaskSocks, uint64(1), coreTaskSock{Sent: old, Received: old}, func(lookup func(any)) []coreLabel {
			var v coreTaskSock
			lookup(&v)
			return []coreLabel{v.Sent, v.Received}
		}},
		{coreMapFlowLabels, coreFlowLabelKey{Cookie: 1}, coreFlowLabel{Label: old}, func(lookup func(any)) []coreLabel {
			var v coreFlowLabel
			lookup(&v)
			return []coreLabel{v.Label}
		}},
		{coreMapPeers, newAddr(loopback4), corePeer{Label: old}, func(lookup func(any)) []coreLabel {
			var v corePeer
			lookup(&v)
			return []coreLabel{v.Label}
		}},
	}
	want := old
	want.Compartments |= 1<<5 | 1<<6
	for round := range 100 {
		for _, e := range entries {
			if err := n.core.Maps[e.name].Put(e.key, e.value); err != nil {
				t.Fatal(err)
			}
		}
		errs := make(chan error, 2)
		go func() { errs <- n.MoveCompartments(map[uint32]uint32{3: 5}) }()
		go func() { errs <- writer.MoveCompartments(map[uint32]uint32{2: 6}) }()
		if err := errors.Join(<-errs, <-errs); err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			labels := e.labels(func(value any) {
				if err := n.core.Maps[e.name].Lookup(e.key, value); err != nil {
					t.Fatal(err)
				}
			})
			for i, got := range labels {
				if got != want {
					t.Fatalf("round %d: label %d in %s = %+v, want %+v", round, i, e.name, got, want)
				}
			}
		}
	}
	if err := n.MoveCompartments(map[uint32]uint32{3: 64}); err == nil {
		t.Error("MoveCompartments() to bit 64 = nil, want an error")
	}
}

// The result is the time of one run of a program. A process that is not in a pod
// shows the time of the test function of the kernel itself.
func BenchmarkPrograms(b *testing.B) {
	n := newNode(b)
	set := guard(everyIPv4, &pb.Rule{})
	for i := range 1000 {
		one := guard(fmt.Sprintf("10.%d.%d.0/24", 100+i/256, i%256), &pb.Rule{}).Prefixes
		set.Prefixes = append(set.Prefixes, one...)
	}
	n.policy(b, policyID, set)
	host := &pod{process: n.external(b, "host")}
	ungoverned := n.pod(b, "ungoverned", "burstable")
	n.register(b, ungoverned, Pod{Slot: 100})
	bottom, tainted := n.governed(b, "bottom", 0), n.governed(b, "tainted", 0)
	n.Join(tainted.slot, secret)
	limited := n.governed(b, "limited", 0, Limits{Hidden: noSecret})
	remote, named := netip.MustParseAddr("10.101.7.9"), netip.MustParseAddr("10.101.7.10")
	n.putFQDN(b, policyID, netip.AddrPortFrom(named, 443), &pb.Rule{})
	for _, program := range []string{coreProgEgress, coreProgIngress} {
		for _, bb := range []struct {
			name   string
			pod    *pod
			remote netip.Addr
		}{
			{"host", host, remote},
			{"ungoverned", ungoverned, remote},
			{"bottom", bottom, remote},
			{"tainted", tainted, remote},
			{"tainted, DNS rule", tainted, named},
			{"limited", limited, remote},
		} {
			b.Run(program+"/"+bb.name, func(b *testing.B) {
				run := n.runner(b, bb.pod, program)
				data := packet(bb.pod.v4, bb.remote, unix.IPPROTO_TCP, tcp(1, 443, "data"))
				if program == coreProgIngress {
					data = packet(bb.remote, bb.pod.v4, unix.IPPROTO_TCP, tcp(443, 1, "data"))
				}
				b.ResetTimer()
				if got := run(data, b.N).N; got != pass {
					b.Fatalf("%s = %d, want %d", program, got, pass)
				}
			})
		}
	}
}
