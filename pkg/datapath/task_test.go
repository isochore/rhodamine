//go:build linux

package datapath

import (
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"

	pb "github.com/isoyuki/laminar/api/proto/v1alpha1"
	"github.com/isoyuki/laminar/pkg/lattice"
)

// taskNode returns a node with a pod in TaskScope. Data from the source taints a
// process, and the sink accepts no taint.
func taskNode(t *testing.T) (n *node, p *pod, source, sink *process) {
	t.Helper()
	n = newNode(t)
	if !n.caps.TaskScope {
		t.Skip("the kernel does not support TaskScope")
	}
	source, sink = n.external(t, "source"), n.external(t, "sink")
	n.policy(t, policyID,
		guard(netip.PrefixFrom(source.v4, 32).String(), &pb.Rule{Source: secret.Proto()}),
		guard(netip.PrefixFrom(sink.v4, 32).String(), denySecret()))
	return n, n.governed(t, "workers", TaskScope), source, sink
}

// canSend reports whether a process can send data to the sink.
func canSend(t *testing.T, p, sink *process) bool {
	t.Helper()
	to := sink.listen(t, unix.SOCK_STREAM, sink.v4, 0).addr(t)
	err := p.socket(t, unix.AF_INET, unix.SOCK_STREAM, 0).connect(to)
	if err != nil && !errors.Is(err, unix.EPERM) {
		t.Fatalf("%s: connect() = %v", p.name, err)
	}
	return err == nil
}

// open returns both ends of a connection from p.
func open(t *testing.T, p, server *process, typ int) (client, remote *sock) {
	t.Helper()
	remote = server.listen(t, typ, server.v4, 0)
	client = p.socket(t, unix.AF_INET, typ, 0)
	if err := client.connect(remote.addr(t)); err != nil {
		t.Fatal(err)
	}
	if typ == unix.SOCK_STREAM {
		remote, _ = remote.accept(t)
	} else if err := remote.connect(client.addr(t)); err != nil {
		t.Fatal(err)
	}
	return client, remote
}

func TestTaskScope(t *testing.T) {
	n, p, source, sink := taskNode(t)
	for _, tt := range []struct {
		op  string
		typ int
	}{
		{"recvmsg", unix.SOCK_STREAM},
		{"read", unix.SOCK_STREAM},
		{"splice", unix.SOCK_STREAM},
		{"recvmsg", unix.SOCK_DGRAM},
		{"read", unix.SOCK_DGRAM},
	} {
		worker, idle := p.spawn(t), p.spawn(t)
		client, remote := open(t, worker, source, tt.typ)
		if err := remote.send("secret"); err != nil {
			t.Fatal(err)
		}
		if !canSend(t, worker, sink) {
			t.Errorf("%s, type %d: a process cannot send before it reads the data", tt.op, tt.typ)
		}
		if got := string(worker.must(t, Call{Op: tt.op, FD: client.fd}).Data); got != "secret" {
			t.Fatalf("%s, type %d: received %q", tt.op, tt.typ, got)
		}
		if canSend(t, worker, sink) {
			t.Errorf("%s, type %d: the process that has the data can send it", tt.op, tt.typ)
		}
		if canSend(t, worker.spawn(t), sink) {
			t.Errorf("%s, type %d: a child of the process can send", tt.op, tt.typ)
		}
		if !canSend(t, idle, sink) || !canSend(t, p.process, sink) {
			t.Errorf("%s, type %d: a process without the data cannot send", tt.op, tt.typ)
		}
	}
	if got := n.Label(p.slot); got != lattice.Bottom {
		t.Errorf("the label of the pod = %+v, want the bottom label", got)
	}
}

// The hook of a blocked process runs before the data arrives.
func TestTaskScopeBlockedReader(t *testing.T) {
	n, p, source, sink := taskNode(t)
	for _, typ := range []int{unix.SOCK_STREAM, unix.SOCK_DGRAM} {
		worker := p.spawn(t)
		client, remote := open(t, worker, source, typ)
		received := make(chan Result)
		go func() { received <- worker.do(Call{Op: "recvmsg", FD: client.fd}) }()
		eventually(t, "the reader", func() bool {
			found, err := matches(n.core.Maps[coreMapTaskSocks], func(_ *uint64, s *coreTaskSock) bool {
				return s.Reader == uint32(worker.pid)
			})
			return err == nil && len(found) == 1
		})
		if err := remote.send("secret"); err != nil {
			t.Fatal(err)
		}
		if r := <-received; string(r.Data) != "secret" {
			t.Fatalf("type %d: received %q, %v", typ, r.Data, r.err())
		}
		if canSend(t, worker, sink) {
			t.Errorf("type %d: the process that has the data can send it", typ)
		}
	}
}

// Two processes read one socket, so the next data cannot belong to one of them.
func TestTaskScopeSharedSocket(t *testing.T) {
	n, p, source, sink := taskNode(t)
	first, remote := open(t, p.process, source, unix.SOCK_STREAM)
	child := p.spawn(t)
	second := child.must(t, Call{Op: "inherit", FD: first.fd, Value: p.pid}).N
	for i, read := range []func() Result{
		func() Result { return p.do(Call{Op: "recvmsg", FD: first.fd}) },
		func() Result { return child.do(Call{Op: "recvmsg", FD: second}) },
	} {
		if err := remote.send("secret"); err != nil {
			t.Fatal(err)
		}
		if r := read(); string(r.Data) != "secret" {
			t.Fatalf("reader %d received %q, %v", i, r.Data, r.err())
		}
	}
	if canSend(t, p.process, sink) || canSend(t, child, sink) {
		t.Error("a reader of the socket can send")
	}
	if err := remote.send("secret"); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the label of the pod", func() bool { return n.Label(p.slot) == secret })
}

func TestTaskScopeOpenSocket(t *testing.T) {
	_, p, source, sink := taskNode(t)
	worker := p.spawn(t)
	client, remote := open(t, worker, sink, unix.SOCK_STREAM)
	in, from := open(t, worker, source, unix.SOCK_STREAM)
	if err := from.send("secret"); err != nil {
		t.Fatal(err)
	}
	in.mustReceive(t, "secret")
	if err := client.send("secret"); !errors.Is(err, unix.EPERM) {
		t.Errorf("send() on an open socket = %v, want EPERM", err)
	}
	remote.mustNotReceive(t, "secret on an open socket")
}

// Data that comes through the proxy has its label in flow_labels, and the proxy
// finds the label of the sender in flows.
func TestTaskScopeProxied(t *testing.T) {
	n, p, source, sink := taskNode(t)
	redirected := netip.MustParseAddr("192.0.2.1")
	n.policy(t, policyID+1,
		guard("192.0.2.1/32", &pb.Rule{Redirect: true}),
		guard(netip.PrefixFrom(source.v4, 32).String(), &pb.Rule{Source: secret.Proto()}),
		guard(netip.PrefixFrom(sink.v4, 32).String(), denySecret()))
	if err := n.SetPod(p.id, Pod{Slot: p.slot, Policy: policyID + 1, Flags: TaskScope}); err != nil {
		t.Fatal(err)
	}
	w := n.wire(t, p)
	proxy := w.listen(t, unix.SOCK_STREAM, loopback4, wirePort)
	worker := p.spawn(t)
	client := worker.socket(t, unix.AF_INET, unix.SOCK_STREAM, 0)
	if err := client.connect(netip.AddrPortFrom(redirected, 80)); err != nil {
		t.Fatal(err)
	}
	conn, from := proxy.accept(t)
	f, err := n.flow(t, w, from.Port(), unix.AF_INET, unix.IPPROTO_TCP)
	if err != nil {
		t.Fatal(err)
	}
	if f.Sender.lattice() != lattice.Bottom {
		t.Errorf("the sender at connect() = %+v", f.Sender)
	}

	var cookie uint64
	if err := inNetns(w.netns, func() error { cookie = netnsCookie(t); return nil }); err != nil {
		t.Fatal(err)
	}
	key := coreFlowKey{Netns: cookie, Port: from.Port(), Family: unix.AF_INET, Protocol: unix.IPPROTO_TCP}
	if err := n.core.Maps[coreMapFlowLabels].Put(key, newLabel(secret)); err != nil {
		t.Fatal(err)
	}
	if err := conn.send("secret"); err != nil {
		t.Fatal(err)
	}
	client.mustReceive(t, "secret")
	if canSend(t, worker, sink) {
		t.Error("the process that has the data can send it")
	}
	if err := client.send("reply"); err != nil {
		t.Fatal(err)
	}
	conn.mustReceive(t, "reply")
	if f, err = n.flow(t, w, from.Port(), unix.AF_INET, unix.IPPROTO_TCP); err != nil || f.Sender.lattice() != secret {
		t.Errorf("the sender after send() = %+v, %v, want %+v", f.Sender, err, secret)
	}
	if got := n.Label(p.slot); got != lattice.Bottom {
		t.Errorf("the label of the pod = %+v, want the bottom label", got)
	}
}

func TestTaskScopeWithoutMPTCP(t *testing.T) {
	_, p, _, _ := taskNode(t)
	err := p.do(Call{Op: "socket", Family: unix.AF_INET, Type: unix.SOCK_STREAM, Protocol: unix.IPPROTO_MPTCP}).err()
	if !errors.Is(err, unix.ENOPROTOOPT) {
		t.Errorf("socket() = %v, want ENOPROTOOPT", err)
	}
}

// A process that has a secret can never send it while the scope of its pod changes.
func TestLeaveTaskScope(t *testing.T) {
	n, p, source, sink := taskNode(t)
	worker := p.spawn(t)
	client, remote := open(t, worker, source, unix.SOCK_STREAM)
	if err := remote.send("secret"); err != nil {
		t.Fatal(err)
	}
	client.mustReceive(t, "secret")
	receiver := sink.listen(t, unix.SOCK_DGRAM, sink.v4, 0)
	stop := flood(t, worker.socket(t, unix.AF_INET, unix.SOCK_DGRAM, 0), receiver.addr(t))
	for range 20 {
		if err := n.SetPod(p.id, Pod{Slot: p.slot, Policy: policyID, Flags: TaskScope}); err != nil {
			t.Fatal(err)
		}
		n.Reset(p.slot)
		if err := n.SetPod(p.id, Pod{Slot: p.slot, Policy: policyID, Flags: LeaseScope}); err != nil {
			t.Fatal(err)
		}
		if n.Label(p.slot) != secret || n.direct(p.slot) != secret {
			t.Fatalf("the labels of the pod = %+v and %+v, want %+v", n.Label(p.slot), n.direct(p.slot), secret)
		}
	}
	stop()
	receiver.mustNotReceive(t, "after the changes of the scope")
	if pods, err := n.Pods(); err != nil || pods[p.id].Flags != LeaseScope|TaskScope|TaskJoin {
		t.Errorf("Pods() = %+v, %v, want the flags of a pod that left TaskScope", pods, err)
	}
	if canSend(t, p.spawn(t), sink) {
		t.Error("a new process can send")
	}
}

// Data that no process has at the change of the scope must also reach the pod.
func TestLeaveTaskScopeWithData(t *testing.T) {
	n, _, source, _ := taskNode(t)
	connect := func(t *testing.T, p *pod) (accepted func() *sock, remote *sock) {
		listener := p.listen(t, unix.SOCK_STREAM, p.v4, 0)
		remote = source.socket(t, unix.AF_INET, unix.SOCK_STREAM, 0)
		if err := remote.connect(listener.addr(t)); err != nil {
			t.Fatal(err)
		}
		return func() *sock { conn, _ := listener.accept(t); return conn }, remote
	}
	send := func(t *testing.T, s *sock) {
		if err := s.send("secret"); err != nil {
			t.Fatal(err)
		}
	}
	for name, prepare := range map[string]func(t *testing.T, p *pod) (finish func()){
		"unread": func(t *testing.T, p *pod) func() {
			client, remote := open(t, p.process, source, unix.SOCK_STREAM)
			send(t, remote)
			return func() { client.mustReceive(t, "secret") }
		},
		"not accepted": func(t *testing.T, p *pod) func() {
			accept, remote := connect(t, p)
			send(t, remote)
			return func() { accept().mustReceive(t, "secret") }
		},
		"blocked reader": func(t *testing.T, p *pod) func() {
			client, remote := open(t, p.process, source, unix.SOCK_STREAM)
			received := make(chan Result, 1)
			go func() { received <- p.do(Call{Op: "recvmsg", FD: client.fd}) }()
			eventually(t, "the reader", func() bool {
				found, err := matches(n.core.Maps[coreMapTaskSocks], func(_ *uint64, s *coreTaskSock) bool {
					return s.Reader == uint32(p.pid)
				})
				return err == nil && len(found) == 1
			})
			return func() {
				send(t, remote)
				if r := <-received; string(r.Data) != "secret" {
					t.Errorf("received %q, %v", r.Data, r.err())
				}
			}
		},
		"sent to the wire proxy": func(t *testing.T, p *pod) func() {
			err := n.core.Maps[coreMapFlows].Put(coreFlowKey{Port: 1}, coreFlow{CgroupId: p.id, Sender: newLabel(secret)})
			if err != nil {
				t.Fatal(err)
			}
			return func() {}
		},
	} {
		t.Run(name, func(t *testing.T) {
			p := n.governed(t, name, TaskScope)
			finish := prepare(t, p)
			if got := n.Label(p.slot); got != lattice.Bottom {
				t.Fatalf("the label of the pod in TaskScope = %+v", got)
			}
			if err := n.SetPod(p.id, Pod{Slot: p.slot, Policy: policyID}); err != nil {
				t.Fatal(err)
			}
			finish()
			if n.Label(p.slot) != secret || n.direct(p.slot) != secret {
				t.Errorf("the labels of the pod = %+v and %+v, want %+v", n.Label(p.slot), n.direct(p.slot), secret)
			}
		})
	}
}

// The labels of ended processes and closed sockets must not fill the maps.
func TestTaskScopeCleanup(t *testing.T) {
	n, p, source, _ := taskNode(t)
	worker := p.spawn(t)
	client, remote := open(t, worker, source, unix.SOCK_STREAM)
	if err := remote.send("secret"); err != nil {
		t.Fatal(err)
	}
	client.mustReceive(t, "secret")
	if err := n.core.Maps[coreMapTasks].Lookup(uint32(worker.pid), &coreTask{}); err != nil {
		t.Fatalf("the label of the process: %v", err)
	}
	if err := unix.Kill(worker.pid, unix.SIGKILL); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the end of the entries", func() bool {
		err := n.core.Maps[coreMapTasks].Lookup(uint32(worker.pid), &coreTask{})
		var cookie uint64
		var state coreTaskSock
		return errors.Is(err, ebpf.ErrKeyNotExist) && !n.core.Maps[coreMapTaskSocks].Iterate().Next(&cookie, &state)
	})
}

func TestVolume(t *testing.T) {
	for _, flags := range []uint32{0, TaskScope} {
		n := newNode(t)
		if flags != 0 && !n.caps.TaskScope {
			continue
		}
		volume, other := makeVolume(t), makeVolume(t)
		sink := n.external(t, "sink")
		n.policy(t, policyID, guard(everyIPv4, denySecret()))
		p := n.governed(t, "client", flags)
		if err := n.SetVolume(p.id, device(t, volume), secret); err != nil {
			t.Fatal(err)
		}
		reader := p.spawn(t)
		reader.must(t, Call{Op: "open", Path: filepath.Join(other, "file")})
		if !canSend(t, reader, sink) {
			t.Error("a process cannot send after it read a file on a different volume")
		}
		reader.must(t, Call{Op: "open", Path: filepath.Join(volume, "file")})
		if canSend(t, reader, sink) {
			t.Error("a process can send after it read the volume")
		}
		if got := canSend(t, p.process, sink); got != (flags == TaskScope) {
			t.Errorf("flags %d: a different process can send = %t", flags, got)
		}
	}
}

func device(t *testing.T, path string) uint64 {
	t.Helper()
	var s unix.Stat_t
	if err := unix.Stat(path, &s); err != nil {
		t.Fatal(err)
	}
	return s.Dev
}

// makeVolume mounts a file system with one file.
func makeVolume(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := unix.Mount("tmpfs", dir, "tmpfs", 0, ""); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := unix.Unmount(dir, 0); err != nil {
			t.Error(err)
		}
	})
	if err := os.WriteFile(filepath.Join(dir, "file"), []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}
