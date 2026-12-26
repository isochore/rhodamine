//go:build linux

package datapath

import (
	"errors"
	"fmt"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/isochore/rhodamine/pkg/lattice"
)

var unixTypes = map[string]int{"stream": unix.SOCK_STREAM, "seqpacket": unix.SOCK_SEQPACKET, "datagram": unix.SOCK_DGRAM}

func unixNode(t *testing.T) *node {
	t.Helper()
	n := newNode(t)
	if n.caps.Hooks == HooksNone {
		t.Skip(noHooks)
	}
	n.policy(t, policyID, guard(everyIPv4, denySecret()))
	return n
}

// unixTypes returns the types that two governed pods can use.
func (n *node) unixTypes() map[string]int {
	if n.caps.SkipsTracing {
		return map[string]int{"datagram": unix.SOCK_DGRAM}
	}
	return unixTypes
}

// connectionNode is for the tests of connections between two governed pods.
func connectionNode(t *testing.T) *node {
	t.Helper()
	n := unixNode(t)
	if n.caps.SkipsTracing {
		t.Skip("the kernel can skip the programs for connections between pods")
	}
	return n
}

// serveUnix returns a socket of server and its path.
func serveUnix(t *testing.T, server *process, typ int) (s *sock, path string) {
	t.Helper()
	path = filepath.Join(t.TempDir(), "socket")
	s = server.socket(t, unix.AF_UNIX, typ, 0)
	server.must(t, Call{Op: "bind", FD: s.fd, Family: unix.AF_UNIX, Path: path})
	if typ != unix.SOCK_DGRAM {
		s.listen(t, 8)
	}
	return s, path
}

// openUnix returns both ends of a connection from client, and the path of the server.
func openUnix(t *testing.T, client, server *process, typ int) (local, remote *sock, path string) {
	t.Helper()
	remote, path = serveUnix(t, server, typ)
	local = client.socket(t, unix.AF_UNIX, typ, 0)
	client.must(t, Call{Op: "connect", FD: local.fd, Family: unix.AF_UNIX, Path: path})
	if typ != unix.SOCK_DGRAM {
		remote, _ = remote.accept(t)
	}
	return local, remote, path
}

func TestUnixSocket(t *testing.T) {
	n := unixNode(t)
	scopes := map[string]uint32{"sandbox": 0, "lease": LeaseScope}
	if n.caps.TaskScope {
		scopes["task"] = TaskScope
	}
	servers := map[string]*pod{}
	for name, flags := range scopes {
		servers[name] = n.governed(t, name+"-server", flags)
	}
	for from, flags := range scopes {
		client := n.governed(t, from+"-client", flags)
		for to, server := range servers {
			for name, typ := range n.unixTypes() {
				t.Run(from+" to "+to+" "+name, func(t *testing.T) {
					n.Reset(client.slot)
					n.Reset(server.slot)
					local, remote, _ := openUnix(t, client.process, server.process, typ)
					n.Join(client.slot, secret)
					if err := local.send("secret"); err != nil {
						t.Fatal(err)
					}
					if got := n.Label(server.slot); got != secret {
						t.Errorf("the label of the server before it reads the data = %+v, want %+v", got, secret)
					}
					if got := n.direct(server.slot); got != secret {
						t.Errorf("the direct label of the server = %+v, want %+v", got, secret)
					}
					remote.mustReceive(t, "secret")
				})
			}
		}
	}
}

// The kernel makes the socket of the server in the process of the client.
func TestUnixSocketAnswer(t *testing.T) {
	n := connectionNode(t)
	client, server := n.governed(t, "client", 0), n.governed(t, "server", 0)
	for _, name := range []string{"stream", "seqpacket"} {
		n.Reset(client.slot)
		n.Reset(server.slot)
		local, remote, _ := openUnix(t, client.process, server.process, unixTypes[name])
		n.Join(server.slot, secret)
		if err := remote.send("secret"); err != nil {
			t.Fatal(err)
		}
		if got := n.Label(client.slot); got != secret {
			t.Errorf("%s: the label of the client = %+v, want %+v", name, got, secret)
		}
		local.mustReceive(t, "secret")
	}
}

// Governed pods use the sockets of the node and of pods without a policy.
func TestUnixSocketWithoutLabel(t *testing.T) {
	n := unixNode(t)
	ungoverned := n.pod(t, "ungoverned", "besteffort")
	n.register(t, ungoverned, Pod{Slot: 40})
	client := n.governed(t, "client", 0)
	n.Join(client.slot, secret)
	external := n.external(t, "node")
	for name, typ := range unixTypes {
		for _, server := range []*process{external, ungoverned.process} {
			local, remote, _ := openUnix(t, client.process, server, typ)
			if err := local.send("request"); err != nil {
				t.Fatalf("%s to %s: %v", name, server.name, err)
			}
			remote.mustReceive(t, "request")
			if typ == unix.SOCK_DGRAM {
				continue
			}
			if err := remote.send("answer"); err != nil {
				t.Fatalf("%s from %s: %v", name, server.name, err)
			}
			local.mustReceive(t, "answer")
		}
	}
	if got := n.Label(ungoverned.slot); got != lattice.Bottom {
		t.Errorf("the label of the ungoverned pod = %+v, want the bottom label", got)
	}
}

// A call that sends can wait for space and copy its data later than its hook. The reader
// thus gets the label that the sender has at the time of the read.
func TestUnixSocketLateLabel(t *testing.T) {
	n := connectionNode(t)
	client, server := n.governed(t, "client", 0), n.governed(t, "server", 0)
	for _, tt := range []struct{ name, read string }{{"stream", "recvmsg"}, {"stream", "splice"}, {"seqpacket", "recvmsg"}} {
		n.Reset(client.slot)
		n.Reset(server.slot)
		local, remote, _ := openUnix(t, client.process, server.process, unixTypes[tt.name])
		if err := local.send("data"); err != nil {
			t.Fatal(err)
		}
		if got := n.Label(server.slot); got != lattice.Bottom {
			t.Errorf("%s: the label of the server = %+v, want the bottom label", tt.name, got)
		}
		n.Join(client.slot, secret)
		server.must(t, Call{Op: tt.read, FD: remote.fd})
		if got := n.Label(server.slot); got != secret {
			t.Errorf("%s: the label of the server after %s = %+v, want %+v", tt.name, tt.read, got, secret)
		}
	}
}

// A page that sendfile gives to a different pod could change after the read. Before Linux
// 6.5, the kernel does not call the hook for sendmsg, and only the reader joins the label.
func TestUnixSocketSendfile(t *testing.T) {
	n := connectionNode(t)
	client, server := n.governed(t, "client", 0), n.governed(t, "server", 0)
	file := client.file(t, "secret")
	local, remote, _ := openUnix(t, client.process, server.process, unix.SOCK_STREAM)
	n.Join(client.slot, secret)
	err := local.sendPages("sendfile", file, len("secret"))
	if n.caps.TaskScope { // the hook sees each call
		if !errors.Is(err, unix.EINVAL) {
			t.Errorf("sendfile() to a different pod = %v, want EINVAL", err)
		}
		local, remote, _ = openUnix(t, client.process, client.spawn(t), unix.SOCK_STREAM)
		if err := local.sendPages("sendfile", file, len("secret")); err != nil {
			t.Fatal(err)
		}
		remote.mustReceive(t, "secret")
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	remote.mustReceive(t, "secret")
	if got := n.Label(server.slot); got != secret {
		t.Errorf("the label of the server = %+v, want %+v", got, secret)
	}
}

// In TaskScope, a different pod gets the label of the process, and the pod of the process does not.
func TestUnixSocketTaskScope(t *testing.T) {
	n := unixNode(t)
	if !n.caps.TaskScope {
		t.Skip("the kernel does not support TaskScope")
	}
	volume := makeVolume(t)
	p, other := n.governed(t, "pod", TaskScope), n.governed(t, "other", 0)
	if err := n.SetVolume(p.id, device(t, volume), secret); err != nil {
		t.Fatal(err)
	}
	for name, typ := range n.unixTypes() {
		n.Reset(other.slot)
		worker := p.spawn(t)
		inPod, local, _ := openUnix(t, worker, p.process, typ)
		outside, remote, _ := openUnix(t, worker, other.process, typ)
		worker.must(t, Call{Op: "open", Path: filepath.Join(volume, "file")})
		for _, s := range []*sock{inPod, outside} {
			if err := s.send("secret"); err != nil {
				t.Fatal(err)
			}
		}
		if got := n.Label(other.slot); got != secret {
			t.Errorf("%s: the label of the other pod = %+v, want %+v", name, got, secret)
		}
		local.mustReceive(t, "secret")
		remote.mustReceive(t, "secret")
		if got := n.Label(p.slot); got != lattice.Bottom {
			t.Errorf("%s: the label of the pod = %+v, want the bottom label", name, got)
		}
	}
}

// Two pods with one file could exchange data that no hook sees.
func TestUnixSocketWithFile(t *testing.T) {
	n := unixNode(t)
	node := n.external(t, "node")
	a, b := n.governed(t, "a", 0), n.governed(t, "b", 0)
	for name, typ := range unixTypes {
		for _, tt := range []struct {
			from, to *process
			want     error
		}{
			{a.process, b.process, unix.EPERM},
			{a.process, a.spawn(t), nil},
			{a.process, node, nil},
			{node, b.process, nil},
		} {
			if _, ok := n.unixTypes()[name]; !ok && tt.want != nil {
				continue
			}
			local, remote, path := openUnix(t, tt.from, tt.to, typ)
			send := Call{Op: "sendfd", FD: local.fd, Data: []byte("file"), Value: local.fd}
			if typ == unix.SOCK_DGRAM { // without a connection
				send.FD, send.Family, send.Path = tt.from.socket(t, unix.AF_UNIX, typ, 0).fd, unix.AF_UNIX, path
			}
			if err := tt.from.do(send).err(); !errors.Is(err, tt.want) {
				t.Errorf("%s: sending a file from %s to %s = %v, want %v", name, tt.from.name, tt.to.name, err, tt.want)
			} else if got := err == nil && tt.to.must(t, Call{Op: "recvfd", FD: remote.fd}).N >= 0; got != (tt.want == nil) {
				t.Errorf("%s: %s received a file = %t", name, tt.to.name, got)
			}
			if err := local.send("data"); err != nil {
				t.Errorf("%s: sending data after a file = %v", name, err)
			}
			remote.mustReceive(t, "data")
		}
	}
}

// If two messages of sendmmsg have one address, the kernel calls socket_sendmsg only for the first one.
func TestUnixSocketWithFileInSecondMessage(t *testing.T) {
	n := unixNode(t)
	a, b := n.governed(t, "a", 0), n.governed(t, "b", 0)
	for name, typ := range n.unixTypes() {
		if typ == unix.SOCK_STREAM {
			continue
		}
		local, remote, path := openUnix(t, a.process, b.process, typ)
		r := a.do(Call{Op: "sendmmsg", FD: local.fd, Path: path, Data: []byte("data"), Value: local.fd})
		t.Logf("%s: sendmmsg() = %d, %v", name, r.N, r.err())
		for {
			r := b.do(Call{Op: "recvfd", FD: remote.fd, Timeout: silence})
			if r.err() != nil {
				break
			}
			if r.N >= 0 {
				t.Errorf("%s: a different pod received a file", name)
			}
		}
	}
}

// connect() calls the same hook as a datagram.
func TestUnixSocketConnectAfterFile(t *testing.T) {
	n := unixNode(t)
	a, b := n.governed(t, "a", 0), n.governed(t, "b", 0)
	_, own := serveUnix(t, a.process, unix.SOCK_DGRAM)
	_, other := serveUnix(t, b.process, unix.SOCK_DGRAM)
	s := a.socket(t, unix.AF_UNIX, unix.SOCK_DGRAM, 0)
	if err := a.do(Call{Op: "thread", Calls: []Call{
		{Op: "sendfd", FD: s.fd, Family: unix.AF_UNIX, Path: own, Data: []byte("file"), Value: s.fd},
		{Op: "connect", FD: s.fd, Family: unix.AF_UNIX, Path: other},
	}}).err(); err != nil {
		t.Error(err)
	}
}

// The data of a message can be newer than the hook of its sender and the start of its reader.
func TestUnixSocketWaitingReader(t *testing.T) {
	n := unixNode(t)
	client, server := n.governed(t, "client", 0), n.governed(t, "server", 0)
	for name, typ := range n.unixTypes() {
		n.Reset(client.slot)
		n.Reset(server.slot)
		local, remote, _ := openUnix(t, client.process, server.process, typ)
		page := client.stall(t)
		received, sent := make(chan Result, 1), make(chan Result, 1)
		go func() { received <- server.do(Call{Op: "recvmsg", FD: remote.fd}) }()
		eventually(t, "the reader", func() bool { return server.waits(t, unix.SYS_RECVFROM) })
		go func() { sent <- client.do(Call{Op: "send stalled", FD: local.fd, File: page, Value: len("secret")}) }()
		client.must(t, Call{Op: "wait for stall", File: page})
		n.Join(client.slot, secret)
		client.must(t, Call{Op: "resume", File: page, Data: []byte("secret")})
		if r := <-sent; r.err() != nil {
			t.Fatalf("%s: send() = %v", name, r.err())
		}
		if r := <-received; string(r.Data) != "secret" {
			t.Fatalf("%s: received %q, %v", name, r.Data, r.err())
		}
		if got := n.Label(server.slot); got != secret {
			t.Errorf("%s: the label of the server = %+v, want %+v", name, got, secret)
		}
	}
}

// If the kernel can skip the programs that run when the data arrives, two governed pods have no connection.
func TestUnixSocketWithoutConnections(t *testing.T) {
	n := newNode(t, func(_ *Config, c *Capabilities) { c.SkipsTracing = true })
	if n.caps.Hooks == HooksNone {
		t.Skip(noHooks)
	}
	n.policy(t, policyID, guard(everyIPv4, denySecret()))
	client := n.governed(t, "client", 0)
	for i, name := range []string{"stream", "seqpacket"} {
		server := n.pod(t, name, "besteffort")
		entry := Pod{Slot: uint32(40 + i)}
		n.register(t, server, entry)
		local, remote, path := openUnix(t, client.process, server.process, unixTypes[name])
		if err := local.send("data"); err != nil {
			t.Fatal(err)
		}
		remote.mustReceive(t, "data")
		entry.Policy = policyID
		if err := n.SetPod(server.id, entry); err != nil {
			t.Fatal(err)
		}
		for _, s := range []*sock{local, remote} {
			if err := s.send("data"); !errors.Is(err, unix.EPERM) {
				t.Errorf("%s: send() from %s after the server got a policy = %v, want EPERM", name, s.p.name, err)
			}
		}
		connect := Call{Op: "connect", FD: client.socket(t, unix.AF_UNIX, unixTypes[name], 0).fd, Family: unix.AF_UNIX, Path: path}
		if err := client.do(connect).err(); !errors.Is(err, unix.EPERM) {
			t.Errorf("%s: connect() = %v, want EPERM", name, err)
		}
		for _, id := range []uint64{client.id, server.id} {
			n.event(t, func(e Event) bool { return e.Kind == EventUnixStream && e.Blocked && e.CgroupID == id })
		}
	}
}

// Only two governed pods need the programs that the kernel can skip.
func TestUnixSocketWithSkippedPrograms(t *testing.T) {
	n := newNode(t, func(_ *Config, c *Capabilities) { c.SkipsTracing = true })
	if n.caps.Hooks == HooksNone {
		t.Skip(noHooks)
	}
	n.policy(t, policyID, guard(everyIPv4, denySecret()))
	ungoverned := n.pod(t, "ungoverned", "besteffort")
	n.register(t, ungoverned, Pod{Slot: 40})
	peers := []*process{ungoverned.process, n.external(t, "node"), n.hostPod(t)}
	scopes := map[string]uint32{"sandbox": 0, "lease": LeaseScope}
	if n.caps.TaskScope {
		scopes["task"] = TaskScope
	}
	for scope, flags := range scopes {
		p := n.governed(t, scope, flags)
		second := n.start(t, processConfig{name: "container of the same pod", cgroup: mkdir(t, p.cgroup, "second")})
		n.Join(p.slot, secret)
		for name, typ := range unixTypes {
			for _, peer := range append(peers, second) {
				for _, ends := range [][2]*process{{p.process, peer}, {peer, p.process}} {
					local, remote, _ := openUnix(t, ends[0], ends[1], typ)
					if err := local.send("request"); err != nil {
						t.Fatalf("%s scope, %s from %s to %s: %v", scope, name, ends[0].name, ends[1].name, err)
					}
					remote.mustReceive(t, "request")
					if typ == unix.SOCK_DGRAM {
						continue
					}
					if err := remote.send("answer"); err != nil {
						t.Fatalf("%s scope, %s from %s to %s: the answer: %v", scope, name, ends[0].name, ends[1].name, err)
					}
					local.mustReceive(t, "answer")
				}
			}
		}
	}
}

// The label of a pod is not known before its registration.
func TestUnixSocketUnregistered(t *testing.T) {
	for _, block := range []bool{true, false} {
		n := newNode(t, func(c *Config, _ *Capabilities) { c.BlockUnregistered = block })
		if n.caps.Hooks == HooksNone {
			t.Skip(noHooks)
		}
		n.policy(t, policyID, guard(everyIPv4, denySecret()))
		governed, fresh := n.governed(t, "governed", 0), n.pod(t, "new", "burstable")
		node, host := n.external(t, "node"), n.hostPod(t)
		for name, typ := range unixTypes {
			for _, tt := range []struct {
				from, to *process
				blocked  bool
			}{
				{fresh.process, governed.process, block},
				{governed.process, fresh.process, block},
				{fresh.process, fresh.spawn(t), false},
				{fresh.process, node, false},
				{node, fresh.process, false},
				{host, governed.process, false},
				{governed.process, host, false},
			} {
				_, path := serveUnix(t, tt.to, typ)
				s := tt.from.socket(t, unix.AF_UNIX, typ, 0)
				calls := []Call{{Op: "connect", FD: s.fd, Family: unix.AF_UNIX, Path: path}}
				if typ == unix.SOCK_DGRAM {
					calls = append(calls, Call{Op: "send", FD: s.fd, Family: unix.AF_UNIX, Path: path, Data: []byte("data")})
				}
				for _, call := range calls {
					if err := tt.from.do(call).err(); tt.blocked != errors.Is(err, unix.EPERM) || !tt.blocked && err != nil {
						t.Errorf("block = %t, %s: %s() from %s to %s = %v", block, name, call.Op, tt.from.name, tt.to.name, err)
					}
				}
			}
		}
		if e := n.event(t, func(e Event) bool { return e.Kind == EventUnregistered }); e.Blocked != block || e.CgroupID != fresh.id {
			t.Errorf("block = %t: the event = %+v", block, e)
		}
	}
}

// The label of a pod must reach data that a different pod did not read before the end of the pod.
func TestUnixSocketOfDeletedPod(t *testing.T) {
	n := connectionNode(t)
	client, server := n.governed(t, "client", 0), n.governed(t, "server", 0)
	local, remote, _ := openUnix(t, client.process, server.process, unix.SOCK_STREAM)
	if err := local.send("data"); err != nil {
		t.Fatal(err)
	}
	n.Join(client.slot, secret)
	local.close(t)
	if err := n.DeletePod(client.id); err != nil {
		t.Fatal(err)
	}
	remote.mustReceive(t, "data")
	if got := n.Label(server.slot); got != secret {
		t.Errorf("the label of the server = %+v, want %+v", got, secret)
	}
}

func TestUnixSocketCleanup(t *testing.T) {
	n := unixNode(t)
	client, server := n.governed(t, "client", 0), n.pod(t, "server", "besteffort")
	n.register(t, server, Pod{Slot: 40})
	entries := func() int {
		found, err := matches(n.core.Maps[coreMapUnixSocks], func(*uint64, *coreUnixEnds) bool { return true })
		if err != nil {
			t.Fatal(err)
		}
		return len(found)
	}
	local, remote, _ := openUnix(t, client.process, server.process, unix.SOCK_STREAM)
	inPod, _, _ := openUnix(t, client.process, client.spawn(t), unix.SOCK_STREAM)
	if got := entries(); got != 2 {
		t.Errorf("the map has %d entries, want one for each end of the connection between the pods", got)
	}
	for _, s := range []*sock{local, remote, inPod} {
		s.close(t)
	}
	eventually(t, "the end of the entries", func() bool { return entries() == 0 })

	fill(t, n.core.Maps[coreMapUnixSocks], func(i uint32) uint64 { return 1<<63 + uint64(i) })
	_, path := serveUnix(t, server.process, unix.SOCK_STREAM)
	connect := Call{Op: "connect", FD: client.socket(t, unix.AF_UNIX, unix.SOCK_STREAM, 0).fd, Family: unix.AF_UNIX, Path: path}
	if err := client.do(connect).err(); !errors.Is(err, unix.EPERM) {
		t.Errorf("connect() without space = %v, want EPERM", err)
	}
	n.event(t, func(e Event) bool { return e.Kind == EventMapFull && e.CgroupID == client.id })
}

// A pod that can write to a guarded volume must be able to refuse data. The programs of a
// connection cannot do this.
func TestUnixSocketWithVolumeGuard(t *testing.T) {
	n := unixNode(t)
	other := n.governed(t, "other", 0)
	for _, flags := range volumeScopes(n) {
		dir := makeVolume(t)
		p := n.governed(t, fmt.Sprintf("client%d", flags), flags, volumeLimits(t, dir, noSecret))
		for name, typ := range map[string]int{"stream": unix.SOCK_STREAM, "seqpacket": unix.SOCK_SEQPACKET} {
			for _, ends := range [][2]*process{{p.process, other.process}, {other.process, p.process}} {
				_, path := serveUnix(t, ends[1], typ)
				connect := Call{Op: "connect", FD: ends[0].socket(t, unix.AF_UNIX, typ, 0).fd, Family: unix.AF_UNIX, Path: path}
				if err := ends[0].do(connect).err(); !errors.Is(err, unix.EPERM) {
					t.Errorf("flags %d: %s: connect() from %s to %s = %v, want EPERM", flags, name, ends[0].name, ends[1].name, err)
				}
			}
		}
		n.event(t, func(e Event) bool { return e.Kind == EventUnixStream && e.Blocked && e.CgroupID == p.id })

		n.Reset(other.slot)
		local, remote, _ := openUnix(t, other.process, p.process, unix.SOCK_DGRAM)
		n.Join(other.slot, secret)
		file := p.openForWrite(t, filepath.Join(dir, "file"))
		if err := local.send("secret"); !errors.Is(err, unix.EPERM) {
			t.Errorf("flags %d: a datagram to a pod with an open file = %v, want EPERM", flags, err)
		}
		p.must(t, Call{Op: "close", FD: file})
		if err := local.send("secret"); err != nil {
			t.Fatal(err)
		}
		remote.mustReceive(t, "secret")
		p.mustNotOpenForWrite(t, filepath.Join(dir, "file"), fmt.Sprintf("flags %d", flags))
	}
}

// A guard that only audits refuses no connection. The guard that then refuses data is newer than
// the connection. The data that is already in the socket arrives, so the pod must get its label.
func TestUnixSocketBeforeVolumeGuard(t *testing.T) {
	n := connectionNode(t)
	client, server := n.governed(t, "client", 0), n.governed(t, "server", 0, Limits{Hidden: onlyAudit})
	openUnix(t, client.process, server.process, unix.SOCK_SEQPACKET)
	openUnix(t, server.process, client.process, unix.SOCK_STREAM)
	local, remote, _ := openUnix(t, client.process, server.spawn(t), unix.SOCK_STREAM)
	if err := local.send("data"); err != nil {
		t.Fatal(err)
	}
	if err := n.SetLimits(server.id, server.slot, Limits{Hidden: noSecret}); err != nil {
		t.Fatal(err)
	}
	for _, end := range []*sock{local, remote} {
		if err := end.send("data"); !errors.Is(err, unix.EPERM) {
			t.Errorf("send() in %s after the guard = %v, want EPERM", end.p.name, err)
		}
	}
	for _, p := range []*pod{client, server} {
		n.event(t, func(e Event) bool { return e.Kind == EventUnixStream && e.Blocked && e.CgroupID == p.id })
	}
	n.Join(client.slot, secret)
	go remote.p.do(Call{Op: "recvmsg", FD: remote.fd})
	eventually(t, "the end of the reader", func() bool { return errors.Is(unix.Kill(remote.p.pid, 0), unix.ESRCH) })
	if got := n.Label(server.slot); got != secret {
		t.Errorf("the label of the server = %+v, want %+v", got, secret)
	}
	n.event(t, func(e Event) bool {
		return e.Kind == EventViolation && !e.Blocked && e.CgroupID == server.id && e.Rule == noSecret.Rule && e.Label == secret
	})
}
