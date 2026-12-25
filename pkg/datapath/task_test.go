//go:build linux

package datapath

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"

	pb "github.com/isochore/rhodamine/api/proto/v1alpha1"
	"github.com/isochore/rhodamine/pkg/lattice"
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

// isTask reports whether key is the one of a process in tasks.
func isTask(key uint64, p *process) bool {
	const pidBits = 22
	return key&(1<<pidBits-1) == uint64(p.pid)
}

// taskLabel returns ebpf.ErrKeyNotExist if the process has no entry.
func (n *node) taskLabel(p *process) (l lattice.Label, err error) {
	err = ebpf.ErrKeyNotExist
	if _, e := matches(n.core.Maps[coreMapTasks], func(key *uint64, t *coreTask) bool {
		if isTask(*key, p) {
			l, err = t.Label.lattice(), nil
		}
		return false
	}); e != nil {
		return l, e
	}
	return l, err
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
				return isTask(s.Reader, worker)
			})
			return err == nil && len(found) == 1
		})
		if !canSend(t, worker, sink) {
			t.Errorf("type %d: the process cannot send before the data arrives", typ)
		}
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

// The number of a reader that ended can belong to a different process when the next data arrives.
func TestTaskScopeReusedNumber(t *testing.T) {
	const lastPID = "/proc/sys/kernel/ns_last_pid"
	if _, err := os.Stat(lastPID); err != nil {
		t.Skip("the kernel cannot select the number of a process")
	}
	n, p, source, sink := taskNode(t)
	for _, parent := range []*pod{p, n.governed(t, "other", TaskScope)} {
		client, remote := open(t, p.process, source, unix.SOCK_STREAM)
		reader := p.spawn(t)
		inherited := reader.must(t, Call{Op: "inherit", FD: client.fd, Value: p.pid}).N
		if err := reader.do(Call{Op: "recvmsg", FD: inherited, Timeout: silence}).err(); !errors.Is(err, unix.EAGAIN) {
			t.Fatalf("recvmsg() without data = %v", err)
		}
		if err := unix.Kill(reader.pid, unix.SIGKILL); err != nil {
			t.Fatal(err)
		}
		eventually(t, "the end of the reader", func() bool { return errors.Is(unix.Kill(reader.pid, 0), unix.ESRCH) })

		var next *process
		eventually(t, "a process with the same number", func() bool {
			if err := os.WriteFile(lastPID, []byte(strconv.Itoa(reader.pid-1)), 0); err != nil {
				t.Fatal(err)
			}
			next = parent.spawn(t)
			return next.pid == reader.pid
		})
		idle := next.socket(t, unix.AF_INET, unix.SOCK_DGRAM, 0)
		next.do(Call{Op: "recvmsg", FD: idle.fd, Timeout: silence})
		if err := remote.send("secret"); err != nil {
			t.Fatal(err)
		}
		client.mustReceive(t, "secret")
		if !canSend(t, next, sink) {
			t.Errorf("a new process of the pod %s got the label of data that it did not receive", parent.name)
		}
	}
}

func TestTaskScopeExec(t *testing.T) {
	_, p, source, sink := taskNode(t)
	worker := p.spawn(t)
	client, remote := open(t, worker, source, unix.SOCK_STREAM)
	if err := remote.send("secret"); err != nil {
		t.Fatal(err)
	}
	client.mustReceive(t, "secret")
	replaced := control(t, "new program", func(path string) error {
		worker.do(Call{Op: "exec", Path: path})
		return nil
	})
	if replaced.pid != worker.pid {
		t.Fatalf("the number of the process = %d, want %d", replaced.pid, worker.pid)
	}
	replaced.netns, replaced.v4 = worker.netns, worker.v4
	if canSend(t, replaced, sink) {
		t.Error("the process can send after exec()")
	}
}

// A call that waits for space copies data that is newer than its hook.
func TestTaskScopeLabelDuringSend(t *testing.T) {
	const size = 64 << 20 // more than the buffers of both sockets
	n, p, source, sink := proxiedNode(t)
	other := n.governed(t, "other", 0)
	proxy := n.proxy(t, n.wire(t, p), unix.SOCK_STREAM, loopback4, wirePort)
	for name, connect := range map[string]func(t *testing.T, worker *process) (client, remote *sock){
		"direct": func(t *testing.T, worker *process) (client, remote *sock) {
			return open(t, worker, sink, unix.SOCK_STREAM)
		},
		"through the proxy": func(t *testing.T, worker *process) (client, remote *sock) {
			client = worker.socket(t, unix.AF_INET, unix.SOCK_STREAM, 0)
			if err := client.connect(netip.AddrPortFrom(redirected, 80)); err != nil {
				t.Fatal(err)
			}
			remote, _ = proxy.accept(t)
			return client, remote
		},
		"Unix socket": func(t *testing.T, worker *process) (client, remote *sock) {
			client, remote, _ = openUnix(t, worker, other.process, unix.SOCK_STREAM)
			return client, remote
		},
	} {
		if name == "Unix socket" && n.caps.SkipsTracing {
			continue
		}
		for _, writers := range []int{1, 2} {
			t.Run(fmt.Sprintf("%s, %d writers", name, writers), func(t *testing.T) {
				n.Reset(p.slot)
				worker := p.spawn(t)
				labeled, secrets := open(t, worker, source, unix.SOCK_STREAM)
				client, remote := connect(t, worker)
				fd := client.fd
				if writers == 2 {
					// The first process has a call on the socket until its end.
					first := p.spawn(t)
					inherited := first.must(t, Call{Op: "inherit", FD: fd, Value: worker.pid}).N
					go first.do(Call{Op: "send memory", FD: inherited, Value: size})
					eventually(t, "the first call", func() bool { return first.waits(t, unix.SYS_SENDMSG) })
				}
				sent := make(chan Result, 1)
				go func() { sent <- worker.do(Call{Op: "send memory", FD: fd, Value: size}) }()
				eventually(t, "the call", func() bool { return worker.waits(t, unix.SYS_SENDMSG) })
				if err := secrets.send("secret"); err != nil {
					t.Fatal(err)
				}
				labeled.mustReceive(t, "secret")
				worker.must(t, Call{Op: "change memory", Data: []byte("secret")})
				got := remote.p.do(Call{Op: "drain", FD: remote.fd, Data: []byte("secret"), Timeout: silence})
				received := len(got.Data) != 0
				switch name {
				case "direct":
					if received {
						t.Error("the sink received the secret")
					}
				case "through the proxy":
					l, _ := n.flowLabel(t, client.cookie(t), fromProcess)
					if l = l.Join(n.Label(p.slot)); received && l != secret {
						t.Errorf("the proxy finds the label %+v for the secret", l)
					}
				case "Unix socket":
					if l := n.Label(other.slot); received && l != secret {
						t.Errorf("the other pod received the secret with the label %+v", l)
					}
				}
				if name != "direct" && writers == 1 && !received {
					t.Errorf("the data did not arrive after %d bytes", got.N)
				}
				if l := n.Label(p.slot); name != "Unix socket" && writers == 1 && l != lattice.Bottom {
					t.Errorf("the label of the pod = %+v, want the bottom label", l)
				}
			})
		}
	}
}

// If two messages of sendmmsg have one address, the kernel calls the hook only for the first one.
func TestTaskScopeSecondMessage(t *testing.T) {
	n, p, source, sink := taskNode(t)
	worker := p.spawn(t)
	labeled, secrets := open(t, worker, source, unix.SOCK_STREAM)
	remote := sink.listen(t, unix.SOCK_DGRAM, sink.v4, 0)
	fd, page := worker.socket(t, unix.AF_INET, unix.SOCK_DGRAM, 0).fd, worker.stall(t)
	sent := make(chan Result, 1)
	go func() {
		sent <- worker.do(Call{
			Op: "send stalled second", FD: fd, File: page, Addr: remote.addr(t), Data: []byte("first"), Value: len("secret"),
		})
	}()
	worker.must(t, Call{Op: "wait for stall", File: page})
	if err := secrets.send("secret"); err != nil {
		t.Fatal(err)
	}
	labeled.mustReceive(t, "secret")
	worker.must(t, Call{Op: "resume", File: page, Data: []byte("secret")})
	if r := <-sent; r.N == 0 {
		t.Fatalf("sendmmsg() = %v", r.err())
	}
	remote.mustReceive(t, "first")
	remote.mustNotReceive(t, "after a new label of the sender")
	if l := n.Label(p.slot); l != lattice.Bottom {
		t.Errorf("the label of the pod = %+v, want the bottom label", l)
	}
}

// These programs would make some system calls of each process on the node slower.
func TestTaskScopeAttachesLatePrograms(t *testing.T) {
	n := newNode(t)
	if !n.caps.TaskScope {
		t.Skip("the kernel does not support TaskScope")
	}
	n.policy(t, policyID, guard(everyIPv4, denySecret()))
	for _, step := range []struct {
		name string
		do   func()
		want bool
	}{
		{"a pod in SandboxScope", func() { n.governed(t, "sandbox", 0) }, false},
		{"a pod in TaskScope", func() { n.governed(t, "tasks", TaskScope) }, true},
		{"a restart", func() { n.load(t) }, true},
	} {
		step.do()
		for _, name := range lateTaskPrograms {
			if _, err := os.Stat(filepath.Join(n.cfg.PinPath, linkDir, name)); (err == nil) != step.want {
				t.Errorf("after %s: %s: %v, want attached = %t", step.name, name, err, step.want)
			}
		}
	}
}

// The programs that see the end of a call can be different from those that saw its start.
func TestTaskScopeSendDuringRestart(t *testing.T) {
	n, p, source, sink := taskNode(t)
	for _, labeled := range []bool{true, false} {
		worker := p.spawn(t)
		client, remote := open(t, worker, sink, unix.SOCK_STREAM)
		inherited := p.must(t, Call{Op: "inherit", FD: client.fd, Value: worker.pid}).N
		go worker.do(Call{Op: "send memory", FD: client.fd, Value: 64 << 20})
		eventually(t, "the call", func() bool { return worker.waits(t, unix.SYS_SENDMSG) })
		n.load(t)
		if labeled {
			from, secrets := open(t, worker, source, unix.SOCK_STREAM)
			if err := secrets.send("secret"); err != nil {
				t.Fatal(err)
			}
			from.mustReceive(t, "secret")
			worker.must(t, Call{Op: "change memory", Data: []byte("secret")})
		} else {
			if err := unix.Kill(worker.pid, unix.SIGKILL); err != nil {
				t.Fatal(err)
			}
			eventually(t, "the end of the process", func() bool { return errors.Is(unix.Kill(worker.pid, 0), unix.ESRCH) })
			go p.do(Call{Op: "send", FD: inherited, Data: []byte("secret")})
		}
		got := sink.do(Call{Op: "drain", FD: remote.fd, Data: []byte("secret"), Timeout: silence})
		if received := len(got.Data) != 0; received == labeled {
			t.Errorf("the sink received data = %t, the label of the process increased = %t", received, labeled)
		}
	}
}

// Data that a process sent before it read the secret is not secret.
func TestTaskScopeLabelAfterSend(t *testing.T) {
	const size = 1 << 20
	n, p, source, sink := taskNode(t)
	worker := p.spawn(t)
	labeled, secrets := open(t, worker, source, unix.SOCK_STREAM)
	client, remote := open(t, worker, sink, unix.SOCK_STREAM)
	sent := client.p.must(t, Call{Op: "send memory", FD: client.fd, Value: size, Type: unix.MSG_DONTWAIT}).N
	if err := secrets.send("secret"); err != nil {
		t.Fatal(err)
	}
	labeled.mustReceive(t, "secret")
	if got := sink.do(Call{Op: "drain", FD: remote.fd, Data: []byte("secret"), Timeout: silence}).N; got != sent {
		t.Errorf("the sink received %d bytes, want %d", got, sent)
	}
	if canSend(t, worker, sink) {
		t.Error("the process can send after it read the secret")
	}
	if l := n.Label(p.slot); l != lattice.Bottom {
		t.Errorf("the label of the pod = %+v, want the bottom label", l)
	}
}

// A packet can refer to the memory of the process until the end of the socket.
func TestTaskScopeSharedPages(t *testing.T) {
	const size, calls = 32 << 10, 8 // more than the buffer of the receiver
	n, p, source, sink := taskNode(t)
	if err := n.AttachNetns(p.netns, false); err != nil {
		t.Fatal(err)
	}
	for _, method := range []string{"sendfile", "vmsplice", "zerocopy"} {
		for _, closed := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, closed = %t", method, closed), func(t *testing.T) {
				n.Reset(p.slot)
				worker := p.spawn(t)
				labeled, secrets := open(t, worker, source, unix.SOCK_STREAM)
				client, remote := open(t, worker, sink, unix.SOCK_STREAM)
				cookie := client.cookie(t)
				client.set(t, unix.SOL_SOCKET, unix.SO_SNDBUF, size*calls)
				file := worker.file(t, strings.Repeat("p", size))
				for range calls {
					if err := client.sendPages(method, file, size); err != nil {
						t.Fatal(err)
					}
				}
				drain := Call{Op: "drain", FD: remote.fd, Data: []byte("s"), Timeout: silence}
				want := secret
				if closed {
					want = lattice.Bottom
					client.close(t)
					if got := sink.must(t, drain).N; got != size*calls {
						t.Errorf("the sink received %d bytes, want %d", got, size*calls)
					}
					remote.close(t)
					eventually(t, "the end of the socket", func() bool {
						return errors.Is(n.core.Maps[coreMapTaskSocks].Lookup(cookie, new(coreTaskSock)), ebpf.ErrKeyNotExist)
					})
				}
				if err := secrets.send("secret"); err != nil {
					t.Fatal(err)
				}
				labeled.mustReceive(t, "secret")
				if got := n.Label(p.slot); got != want {
					t.Errorf("the label of the pod = %+v, want %+v", got, want)
				}
				if closed {
					return
				}
				worker.write(t, file, strings.Repeat("s", size))
				if got := sink.must(t, drain); len(got.Data) != 0 {
					t.Error("the sink received data from after the change of the label")
				}
			})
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

// The data of an accepted connection can arrive before the socket has an entry. The first
// read is then not always the first step that makes the entry.
func TestTaskScopeAcceptedSocket(t *testing.T) {
	_, p, source, sink := taskNode(t)
	for _, tt := range []struct {
		name  string
		first func(t *testing.T, conn *sock)
		want  string
	}{
		{"read", func(*testing.T, *sock) {}, "secret"},
		{"send before the read", func(t *testing.T, conn *sock) {
			if err := conn.send("greeting"); err != nil {
				t.Fatal(err)
			}
		}, "secret"},
		{"read of a child before the read", func(t *testing.T, conn *sock) {
			child := conn.p.spawn(t)
			fd := child.must(t, Call{Op: "inherit", FD: conn.fd, Value: conn.p.pid}).N
			child.must(t, Call{Op: "recvmsg", FD: fd, Value: 1})
			if canSend(t, child, sink) {
				t.Error("the child that has data can send it")
			}
		}, "ecret"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			worker := p.spawn(t)
			listener := worker.deferred(t)
			remote := source.socket(t, unix.AF_INET, unix.SOCK_STREAM, 0)
			if err := errors.Join(remote.connect(listener.addr(t)), remote.send("secret")); err != nil {
				t.Fatal(err)
			}
			conn, _ := listener.accept(t)
			tt.first(t, conn)
			if !canSend(t, worker, sink) {
				t.Error("the process cannot send before it reads the data")
			}
			conn.mustReceive(t, tt.want)
			if canSend(t, worker, sink) {
				t.Error("the process that has the data can send it")
			}
		})
	}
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

// flowLabel returns the label of the data in one direction, and false if it does
// not exist.
func (n *node) flowLabel(t *testing.T, cookie uint64, direction coreFlowDirection) (lattice.Label, bool) {
	t.Helper()
	var l coreFlowLabel
	err := n.core.Maps[coreMapFlowLabels].Lookup(coreFlowLabelKey{Cookie: cookie, Direction: uint32(direction)}, &l)
	if err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
		t.Fatal(err)
	}
	return l.Label.lattice(), err == nil
}

// setFlowLabel writes the label of the data to a process, as the wire proxy does.
func (n *node) setFlowLabel(t *testing.T, cookie uint64, p *pod, l lattice.Label, flags ebpf.MapUpdateFlags) {
	t.Helper()
	key := coreFlowLabelKey{Cookie: cookie, Direction: uint32(toProcess)}
	if err := n.core.Maps[coreMapFlowLabels].Update(key, coreFlowLabel{Label: newLabel(l), CgroupId: p.id}, flags); err != nil {
		t.Fatal(err)
	}
}

const (
	fromProcess = coreFlowDirectionFLOW_FROM_PROCESS
	toProcess   = coreFlowDirectionFLOW_TO_PROCESS
)

// proxiedNode returns a node for TaskScope whose policy redirects 192.0.2.1 and all
// DNS queries.
func proxiedNode(t *testing.T) (n *node, p *pod, source, sink *process) {
	t.Helper()
	n, p, source, sink = taskNode(t)
	n.policy(t, policyID+1,
		guard("192.0.2.1/32", &pb.Rule{Redirect: true}),
		guard(netip.PrefixFrom(source.v4, 32).String(), &pb.Rule{Source: secret.Proto()}),
		guard(netip.PrefixFrom(sink.v4, 32).String(), denySecret()))
	if err := n.SetPod(p.id, Pod{Slot: p.slot, Policy: policyID + 1, Flags: TaskScope}); err != nil {
		t.Fatal(err)
	}
	return n, p, source, sink
}

var redirected = netip.MustParseAddr("192.0.2.1")

// Data that comes through the proxy has its label in flow_labels, and the proxy
// finds the label of the data from the process there.
func TestTaskScopeProxied(t *testing.T) {
	n, p, _, sink := proxiedNode(t)
	w := n.wire(t, p)
	for _, tt := range []struct {
		typ         int
		port, proxy uint16
	}{{unix.SOCK_STREAM, 80, wirePort}, {unix.SOCK_STREAM, 53, wireDNSPort}, {unix.SOCK_DGRAM, 53, wireDNSPort}} {
		proxy := n.proxy(t, w, tt.typ, loopback4, tt.proxy)
		worker := p.spawn(t)
		client := worker.socket(t, unix.AF_INET, tt.typ, 0)
		cookie := client.cookie(t)
		if err := client.connect(netip.AddrPortFrom(redirected, tt.port)); err != nil {
			t.Fatal(err)
		}
		if err := client.send("request"); err != nil {
			t.Fatal(err)
		}
		conn := proxy
		if tt.typ == unix.SOCK_STREAM {
			conn, _ = proxy.accept(t)
			if got := n.accepted(t, conn).Cookie; got != cookie {
				t.Errorf("%+v: the cookie of the flow = %d, want %d", tt, got, cookie)
			}
		}
		from := conn.mustReceive(t, "request")
		if l, ok := n.flowLabel(t, cookie, fromProcess); !ok || l != lattice.Bottom {
			t.Errorf("%+v: the label of the request = %+v, %t", tt, l, ok)
		}

		n.setFlowLabel(t, cookie, p, secret, ebpf.UpdateExist)
		if !canSend(t, worker, sink) {
			t.Errorf("%+v: the process cannot send before the data arrives", tt)
		}
		if err := conn.sendTo("secret", from); err != nil {
			t.Fatal(err)
		}
		client.mustReceive(t, "secret")
		if canSend(t, worker, sink) {
			t.Errorf("%+v: the process that has the data can send it", tt)
		}
		if err := client.send("reply"); err != nil {
			t.Fatal(err)
		}
		conn.mustReceive(t, "reply")
		if l, ok := n.flowLabel(t, cookie, fromProcess); !ok || l != secret {
			t.Errorf("%+v: the label of the reply = %+v, %t, want %+v", tt, l, ok, secret)
		}
		second := worker.socket(t, unix.AF_INET, tt.typ, 0)
		if err := errors.Join(second.connect(netip.AddrPortFrom(redirected, tt.port)), second.send("secret")); err != nil {
			t.Fatal(err)
		}
		if l, ok := n.flowLabel(t, second.cookie(t), fromProcess); !ok || l != secret {
			t.Errorf("%+v: the label of the first data = %+v, %t, want %+v", tt, l, ok, secret)
		}

		client.close(t)
		eventually(t, "the end of the flow", func() bool {
			_, ok := n.flowLabel(t, cookie, toProcess)
			return !ok
		})
		// The proxy reads the label after the end of a connection. It finds the flow
		// of a query only while the socket is open.
		if _, ok := n.flowLabel(t, cookie, fromProcess); ok != (tt.typ == unix.SOCK_STREAM) {
			t.Errorf("%+v: the label of the data from the process after the end = %t", tt, ok)
		}
	}
	if got := n.Label(p.slot); got != lattice.Bottom {
		t.Errorf("the label of the pod = %+v, want the bottom label", got)
	}
}

// The kernel has no labels for the flows that are open when a pod enters TaskScope.
// It gives none of their data to a process, and the proxy finds no label. A new
// connection and the next query of a socket have labels.
func TestEnterTaskScope(t *testing.T) {
	n, _, _, sink := proxiedNode(t)
	p := n.governed(t, "sandbox", 0)
	w := n.wire(t, p)
	setScope := func(flags uint32) {
		t.Helper()
		if err := n.SetPod(p.id, Pod{Slot: p.slot, Policy: policyID + 1, Flags: flags}); err != nil {
			t.Fatal(err)
		}
	}
	setScope(0)
	web, dns := netip.AddrPortFrom(redirected, 80), netip.AddrPortFrom(redirected, 53)
	proxy, resolver := n.proxy(t, w, unix.SOCK_STREAM, loopback4, wirePort), n.proxy(t, w, unix.SOCK_DGRAM, loopback4, wireDNSPort)
	connect := func() (client, conn *sock) {
		t.Helper()
		client = p.socket(t, unix.AF_INET, unix.SOCK_STREAM, 0)
		if err := client.connect(web); err != nil {
			t.Fatal(err)
		}
		conn, _ = proxy.accept(t)
		return client, conn
	}
	query := func(client *sock) (from netip.AddrPort) {
		t.Helper()
		if err := client.sendTo("query", dns); err != nil {
			t.Fatal(err)
		}
		return resolver.mustReceive(t, "query")
	}
	client, conn := connect()
	querier := p.socket(t, unix.AF_INET, unix.SOCK_DGRAM, 0)
	from := query(querier)

	setScope(TaskScope)
	if err := errors.Join(conn.send("secret"), resolver.sendTo("secret", from)); err != nil {
		t.Fatal(err)
	}
	client.mustNotReceive(t, "open connection")
	querier.mustNotReceive(t, "answer to an earlier query")
	if err := client.send("request"); err != nil {
		t.Fatal(err)
	}
	conn.mustReceive(t, "request")
	if l, ok := n.flowLabel(t, client.cookie(t), fromProcess); ok {
		t.Errorf("the open connection has the label %+v, want none", l)
	}

	client, conn = connect()
	query(querier)
	for s, answer := range map[*sock]func() error{
		client:  func() error { return conn.send("secret") },
		querier: func() error { return resolver.sendTo("secret", from) },
	} {
		n.setFlowLabel(t, s.cookie(t), p, secret, ebpf.UpdateExist)
		if err := answer(); err != nil {
			t.Fatal(err)
		}
		s.mustReceive(t, "secret")
	}
	if canSend(t, p.process, sink) {
		t.Error("the process that has the data can send it")
	}
}

// A socket and a process keep the labels from the time before the registration.
func TestPendingTaskScope(t *testing.T) {
	n := newNode(t, func(c *Config, _ *Capabilities) { c.BlockUnregistered = false })
	if !n.caps.TaskScope {
		t.Skip("the kernel does not support TaskScope")
	}
	source, sink := n.external(t, "source"), n.external(t, "sink")
	n.policy(t, policyID,
		guard(netip.PrefixFrom(source.v4, 32).String(), &pb.Rule{Source: secret.Proto()}),
		guard(netip.PrefixFrom(sink.v4, 32).String(), denySecret()))
	p := n.governed(t, "pending", TaskScope|Pending)
	worker := p.spawn(t)
	client, remote := open(t, worker, source, unix.SOCK_DGRAM)
	if err := remote.send("secret"); err != nil {
		t.Fatal(err)
	}
	client.mustReceive(t, "secret")
	asking := p.spawn(t)
	question, answer := open(t, asking, source, unix.SOCK_STREAM)
	if err := errors.Join(question.send("question"), answer.send("secret")); err != nil {
		t.Fatal(err)
	}
	question.mustReceive(t, "secret")
	client, remote = open(t, worker, sink, unix.SOCK_DGRAM)
	if err := client.send("secret"); err != nil {
		t.Fatal(err)
	}
	remote.mustReceive(t, "secret")

	if err := n.SetPod(p.id, Pod{Slot: p.slot, Policy: policyID, Flags: TaskScope}); err != nil {
		t.Fatal(err)
	}
	if canSend(t, worker, sink) || canSend(t, asking, sink) {
		t.Error("a process that has the data can send it")
	}
	if !canSend(t, p.process, sink) {
		t.Error("a different process cannot send")
	}
	shared := &sock{p.process, p.must(t, Call{Op: "inherit", FD: client.fd, Value: worker.pid}).N, unix.AF_INET}
	if err := shared.send("later"); !errors.Is(err, unix.EPERM) {
		t.Errorf("send() on the socket of the process that has the data = %v, want EPERM", err)
	}
}

// The data of a pending pod can come from a node with Geneve, and its label did not arrive.
// Each read must fail, because the first one makes the entry of the socket.
func TestPendingTaskScopeWithoutLabel(t *testing.T) {
	n := newNode(t, func(c *Config, _ *Capabilities) { c.BlockUnregistered = false })
	if !n.caps.TaskScope {
		t.Skip("the kernel does not support TaskScope")
	}
	far := n.external(t, "far")
	n.policy(t, policyID)
	if err := errors.Join(n.setGeneve(coreVarGeneveReads, true), n.SetPeer(far.v4, true)); err != nil {
		t.Fatal(err)
	}
	client, remote := open(t, n.governed(t, "pending", TaskScope|Pending).process, far, unix.SOCK_DGRAM)
	if err := remote.send("data"); err != nil {
		t.Fatal(err)
	}
	for i := range 2 {
		if got, _, err := client.receive(); !errors.Is(err, unix.EPERM) {
			t.Errorf("read %d = %q, %v, want EPERM", i+1, got, err)
		}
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
					return isTask(s.Reader, p.process)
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
			key := coreFlowLabelKey{Cookie: 1, Direction: uint32(fromProcess)}
			err := n.core.Maps[coreMapFlowLabels].Put(key, coreFlowLabel{Label: newLabel(secret), CgroupId: p.id})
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
	if _, err := n.taskLabel(worker); err != nil {
		t.Fatalf("the label of the process: %v", err)
	}
	if err := unix.Kill(worker.pid, unix.SIGKILL); err != nil {
		t.Fatal(err)
	}
	hasSockets := func() bool {
		var cookie uint64
		var state coreTaskSock
		return n.core.Maps[coreMapTaskSocks].Iterate().Next(&cookie, &state)
	}
	eventually(t, "the end of the entries", func() bool {
		_, err := n.taskLabel(worker)
		return errors.Is(err, ebpf.ErrKeyNotExist) && !hasSockets()
	})

	// The application never accepts the connection.
	listener := p.listen(t, unix.SOCK_STREAM, p.v4, 0)
	n.dial(t, n.wire(t, p), p, listener.addr(t), lattice.Bottom)
	eventually(t, "the entry of the socket", hasSockets)
	listener.close(t)
	eventually(t, "the end of the entry", func() bool { return !hasSockets() })
}

// If the label cannot join the pod, no process starts and no state of it stays.
func TestTaskScopeRefusedFork(t *testing.T) {
	n, p, _, _ := taskNode(t)
	pods := n.core.Maps[coreMapPods]
	var entry corePod
	if err := pods.Lookup(p.id, &entry); err != nil {
		t.Fatal(err)
	}
	entry.Slot, entry.Flags = uint32(len(n.labels)), entry.Flags|TaskJoin
	if err := pods.Put(p.id, entry); err != nil {
		t.Fatal(err)
	}
	if err := p.do(Call{Op: "spawn"}).err(); !errors.Is(err, unix.ENOMEM) {
		t.Errorf("starting a process = %v, want ENOMEM", err)
	}
	if _, err := matches(n.core.Maps[coreMapTasks], func(key *uint64, task *coreTask) bool {
		if task.CgroupId == p.id && (!isTask(*key, p.process) || task.Exposed != 0) {
			t.Errorf("the entry %#x stays: %+v", *key, *task)
		}
		return false
	}); err != nil {
		t.Fatal(err)
	}
}

func TestVolume(t *testing.T) {
	for _, tt := range []struct {
		flags uint32
		name  string
	}{{0, "file"}, {TaskScope, "file"}, {0, "pipe"}} {
		n := newNode(t)
		if n.caps.Hooks == HooksNone {
			t.Skip(noHooks)
		}
		if tt.flags != 0 && !n.caps.TaskScope {
			continue
		}
		volume, other := makeVolume(t), makeVolume(t)
		pipe := filepath.Join(volume, "pipe")
		if err := unix.Mkfifo(pipe, 0o600); err != nil {
			t.Fatal(err)
		}
		sink := n.external(t, "sink")
		n.policy(t, policyID, guard(everyIPv4, denySecret()))
		p := n.governed(t, "client", tt.flags)
		if err := n.SetVolume(p.id, device(t, volume), secret); err != nil {
			t.Fatal(err)
		}
		reader := p.spawn(t)
		reader.must(t, Call{Op: "open", Path: filepath.Join(other, "file")})
		if !canSend(t, reader, sink) {
			t.Error("a process cannot send after it read a file on a different volume")
		}
		if tt.name == "pipe" {
			written := make(chan error)
			go func() { written <- os.WriteFile(pipe, []byte("secret"), 0) }()
			defer func() {
				if err := <-written; err != nil {
					t.Error(err)
				}
			}()
		}
		reader.must(t, Call{Op: "open", Path: filepath.Join(volume, tt.name)})
		if canSend(t, reader, sink) {
			t.Errorf("a process can send after it read a %s of the volume", tt.name)
		}
		if got := canSend(t, p.process, sink); got != (tt.flags == TaskScope) {
			t.Errorf("flags %d: a different process can send = %t", tt.flags, got)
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
