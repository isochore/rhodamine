//go:build linux

package datapath

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	pb "github.com/isochore/rhodamine/api/proto/v1alpha1"
	"github.com/isochore/rhodamine/pkg/lattice"
)

const hidden = "text in a header"

// inOption returns a segment without data that has the text in a TCP option.
func inOption() []byte {
	const experimental = 253
	segment := append(tcp(1, 2, ""), experimental, byte(2+len(hidden)))
	segment = append(segment, hidden...)
	segment = append(segment, 0, 0) // the end of the options
	segment[12] = byte(len(segment)/4) << 4
	return segment
}

// destinationOptions returns an IPv6 extension header with the text.
func destinationOptions() []byte {
	const unknown = 0x1e // The receiver ignores this type.
	header := append([]byte{0, 0, unknown, byte(len(hidden))}, hidden...)
	header = append(header, 1, 2, 0, 0) // padding
	header[1] = byte(len(header)/8 - 1)
	return header
}

// Each function sends a text to the receiver and returns what the receiver can read.
var headers = map[string]func(t *testing.T, receiver, sender *process) string{
	"raw socket": func(t *testing.T, receiver, sender *process) string {
		return readRaw(t, receiver, sender, sender.v4, receiver.v4, inOption())
	},
	"raw socket for IPv6": func(t *testing.T, receiver, sender *process) string {
		return readRaw(t, receiver, sender, sender.v6, receiver.v6, inOption())
	},
	"raw socket and data": func(t *testing.T, receiver, sender *process) string {
		return readRaw(t, receiver, sender, sender.v4, receiver.v4, tcp(1, 2, hidden))
	},
	"extension header": func(t *testing.T, receiver, sender *process) string {
		listener := receiver.listen(t, unix.SOCK_STREAM, receiver.v6, 0)
		listener.set(t, unix.IPPROTO_IPV6, unix.IPV6_RECVDSTOPTS, 1)
		client := sender.socket(t, unix.AF_INET6, unix.SOCK_STREAM, 0)
		sender.must(t, Call{
			Op: "setsockopt", FD: client.fd, Family: unix.IPPROTO_IPV6, Type: unix.IPV6_DSTOPTS, Data: destinationOptions(),
		})
		return connectTo(t, client, listener).get(t, unix.IPPROTO_IPV6, unix.IPV6_2292PKTOPTIONS)
	},
	"saved SYN": func(t *testing.T, receiver, sender *process) string {
		listener := receiver.listen(t, unix.SOCK_STREAM, receiver.v4, 0)
		listener.set(t, unix.IPPROTO_TCP, unix.TCP_SAVE_SYN, 1)
		client := sender.socket(t, unix.AF_INET, unix.SOCK_STREAM, 0)
		return connectTo(t, client, listener).get(t, unix.IPPROTO_TCP, unix.TCP_SAVED_SYN)
	},
}

func readRaw(t *testing.T, receiver, sender *process, from, to netip.Addr, segment []byte) string {
	t.Helper()
	reader := receiver.socket(t, familyOf(to), unix.SOCK_RAW, unix.IPPROTO_TCP)
	writer := sender.socket(t, familyOf(to), unix.SOCK_RAW, unix.IPPROTO_RAW)
	const etherHeader = 14
	data := packet(from, to, unix.IPPROTO_TCP, segment)[etherHeader:]
	if err := writer.sendTo(string(data), netip.AddrPortFrom(to, 0)); err != nil {
		t.Fatal(err)
	}
	got, _, err := reader.receive()
	if err != nil {
		t.Fatal(err)
	}
	return got
}

// connectTo returns the accepted socket.
func connectTo(t *testing.T, client, listener *sock) *sock {
	t.Helper()
	if err := client.connect(listener.addr(t)); err != nil {
		t.Fatal(err)
	}
	accepted, _ := listener.accept(t)
	return accepted
}

// A sender can put data into the headers of a packet, and some sockets give it to a process.
func TestHeaders(t *testing.T) {
	n := newNode(t)
	sender := n.external(t, "sender")
	n.policy(t, policyID, guard(everyIPv4, &pb.Rule{Source: secret.Proto()}), guard(everyIPv6, &pb.Rule{Source: secret.Proto()}))
	i := 0
	for name, read := range headers {
		t.Run(name, func(t *testing.T) {
			i++
			p := n.governed(t, fmt.Sprintf("receiver%d", i), 0)
			for _, to := range []netip.Addr{p.v4, p.v6} {
				client := sender.socket(t, familyOf(to), unix.SOCK_STREAM, 0)
				accepted := connectTo(t, client, p.listen(t, unix.SOCK_STREAM, to, 0))
				client.close(t)
				accepted.mustReceive(t, "")
			}
			if got := n.Label(p.slot); got != lattice.Bottom {
				t.Fatalf("the label after connections without data = %+v", got)
			}
			if got := read(t, p.process, sender); name != "saved SYN" && !strings.Contains(got, hidden) || got == "" {
				t.Fatalf("the receiver got %q", got)
			}
			if got := n.Label(p.slot); got != secret {
				t.Errorf("the label = %+v, want %+v", got, secret)
			}
		})
	}
}

func TestTaskScopeHeaders(t *testing.T) {
	n, p, source, sink := taskNode(t)
	n.policy(t, policyID,
		guard(netip.PrefixFrom(source.v4, 32).String(), &pb.Rule{Source: secret.Proto()}),
		guard(netip.PrefixFrom(source.v6, 128).String(), &pb.Rule{Source: secret.Proto()}),
		guard(netip.PrefixFrom(sink.v4, 32).String(), denySecret()))
	for name, read := range headers {
		t.Run(name, func(t *testing.T) {
			worker, idle := p.spawn(t), p.spawn(t)
			if read(t, worker, source) == "" {
				t.Fatal("the receiver got nothing")
			}
			if canSend(t, worker, sink) {
				t.Error("the process that has the text can send it")
			}
			if !canSend(t, idle, sink) {
				t.Error("a process without the text cannot send")
			}
		})
	}
}
