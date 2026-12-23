//go:build linux

package datapath

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/rpc"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

// controlEnv has the Unix socket on which a child of the test binary gets its
// system calls.
const controlEnv = "DATAPATH_TEST_CONTROL"

const (
	// ioTimeout is for data that must arrive, and silence for data that must not.
	ioTimeout = 10 * time.Second
	silence   = 200 * time.Millisecond
)

// Call is one system call in a test process.
type Call struct {
	Op                     string
	FD                     int
	Family, Type, Protocol int
	Addr                   netip.AddrPort
	Data                   []byte
	Path                   string
	Program, Interface     uint32
	Value                  int
}

// Result is the outcome of a Call.
type Result struct {
	N     int
	Data  []byte
	Addr  netip.AddrPort
	Errno unix.Errno
	Error string
}

func (r Result) err() error {
	switch {
	case r.Errno != 0:
		return r.Errno
	case r.Error != "":
		return errors.New(r.Error)
	default:
		return nil
	}
}

// Remote runs the system calls of the test in this process.
type Remote struct{}

// Do runs one system call.
func (Remote) Do(c Call, r *Result) error {
	if err := execute(c, r); err != nil && !errors.As(err, &r.Errno) {
		r.Error = err.Error()
	}
	return nil
}

func execute(c Call, r *Result) (err error) {
	switch c.Op {
	case "pid":
		r.N = os.Getpid()
	case "socket":
		if r.N, err = unix.Socket(c.Family, c.Type|unix.SOCK_CLOEXEC, c.Protocol); err != nil {
			return err
		}
		return errors.Join(setTimeout(r.N, unix.SO_RCVTIMEO, ioTimeout), setTimeout(r.N, unix.SO_SNDTIMEO, ioTimeout))
	case "bind":
		return unix.Bind(c.FD, sockaddr(c.Family, c.Addr))
	case "listen":
		return unix.Listen(c.FD, 128)
	case "accept":
		var from unix.Sockaddr
		if r.N, from, err = unix.Accept(c.FD); err == nil {
			r.Addr = addrPort(from)
		}
		return err
	case "connect":
		return unix.Connect(c.FD, sockaddr(c.Family, c.Addr))
	case "send":
		if c.Addr.IsValid() {
			return unix.Sendto(c.FD, c.Data, 0, sockaddr(c.Family, c.Addr))
		}
		r.N, err = unix.Write(c.FD, c.Data)
		return err
	case "recvmsg", "read", "splice":
		return receive(c, r)
	case "silence":
		if err := setTimeout(c.FD, unix.SO_RCVTIMEO, silence); err != nil {
			return err
		}
		c.Op = "recvmsg"
		return errors.Join(receive(c, r), setTimeout(c.FD, unix.SO_RCVTIMEO, ioTimeout))
	case "close":
		return unix.Close(c.FD)
	case "getpeername":
		peer, err := unix.Getpeername(c.FD)
		if err == nil {
			r.Addr = addrPort(peer)
		}
		return err
	case "getsockname":
		local, err := unix.Getsockname(c.FD)
		if err == nil {
			r.Addr = addrPort(local)
		}
		return err
	case "setsockopt":
		return unix.SetsockoptInt(c.FD, c.Family, c.Type, c.Value)
	case "open":
		r.Data, err = os.ReadFile(c.Path)
		return err
	case "steer":
		m, err := ebpf.LoadPinnedMap(c.Path, nil)
		if err != nil {
			return err
		}
		defer func() { _ = m.Close() }()
		return m.Put(newAddr(c.Addr.Addr()), uint32(c.FD))
	case "inherit": // the socket FD of the process Value
		other, err := unix.PidfdOpen(c.Value, 0)
		if err != nil {
			return err
		}
		defer func() { _ = unix.Close(other) }()
		r.N, err = unix.PidfdGetfd(other, c.FD, 0)
		return err
	case "spawn":
		cmd := exec.Command("/proc/self/exe")
		cmd.Env = []string{controlEnv + "=" + c.Path}
		cmd.Stderr = os.Stderr
		if err := cmd.Start(); err != nil {
			return err
		}
		go func() { _ = cmd.Wait() }()
	case "run":
		return runProgram(c, r)
	default:
		return fmt.Errorf("unknown operation %q", c.Op)
	}
	return nil
}

func setTimeout(fd, option int, d time.Duration) error {
	timeout := unix.NsecToTimeval(d.Nanoseconds())
	return unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, option, &timeout)
}

func receive(c Call, r *Result) (err error) {
	buf := make([]byte, 2048)
	switch c.Op {
	case "recvmsg":
		var from unix.Sockaddr
		if r.N, from, err = unix.Recvfrom(c.FD, buf, 0); err != nil {
			return err
		}
		if from != nil {
			r.Addr = addrPort(from)
		}
	case "read":
		if r.N, err = unix.Read(c.FD, buf); err != nil {
			return err
		}
	case "splice":
		var pipe [2]int
		if err := unix.Pipe2(pipe[:], unix.O_CLOEXEC); err != nil {
			return err
		}
		defer func() { _, _ = unix.Close(pipe[0]), unix.Close(pipe[1]) }()
		n, err := unix.Splice(c.FD, nil, pipe[1], nil, len(buf), 0)
		if err != nil {
			return err
		}
		if r.N, err = unix.Read(pipe[0], buf[:n]); err != nil {
			return err
		}
	}
	r.Data = buf[:r.N]
	return nil
}

// runProgram runs a cgroup_skb program from this process, so the packet belongs
// to the cgroup of this process.
func runProgram(c Call, r *Result) error {
	p, err := ebpf.NewProgramFromID(ebpf.ProgramID(c.Program))
	if err != nil {
		return err
	}
	defer func() { _ = p.Close() }()
	context := make([]byte, 192) // struct __sk_buff
	binary.NativeEndian.PutUint32(context[40:], c.Interface)
	verdict, err := p.Run(&ebpf.RunOptions{Data: c.Data, Context: context, Repeat: uint32(c.Value)})
	r.N = int(verdict)
	return err
}

func sockaddr(family int, a netip.AddrPort) unix.Sockaddr {
	if family == unix.AF_INET {
		return &unix.SockaddrInet4{Addr: a.Addr().Unmap().As4(), Port: int(a.Port())}
	}
	return &unix.SockaddrInet6{Addr: a.Addr().As16(), Port: int(a.Port())}
}

func addrPort(s unix.Sockaddr) netip.AddrPort {
	switch s := s.(type) {
	case *unix.SockaddrInet4:
		return netip.AddrPortFrom(netip.AddrFrom4(s.Addr), uint16(s.Port))
	case *unix.SockaddrInet6:
		return netip.AddrPortFrom(netip.AddrFrom16(s.Addr), uint16(s.Port))
	default:
		return netip.AddrPort{}
	}
}

// serveCalls is the main function of a test process.
func serveCalls(path string) error {
	conn, err := net.Dial("unix", path)
	if err != nil {
		return err
	}
	server := rpc.NewServer()
	if err := server.Register(Remote{}); err != nil {
		return err
	}
	server.ServeConn(conn)
	return nil
}

// process is a child of the test that runs system calls.
type process struct {
	name   string
	client *rpc.Client
	pid    int
	netns  string
	v4, v6 netip.Addr
}

type processConfig struct {
	name   string
	cgroup string
	netns  string // empty: a new network namespace
}

func startProcess(t testing.TB, c processConfig) *process {
	t.Helper()
	cgroup, err := os.Open(c.cgroup)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cgroup.Close() }()
	return control(t, c.name, func(path string) error {
		cmd := exec.Command("/proc/self/exe")
		cmd.Env = []string{controlEnv + "=" + path}
		cmd.Stderr = os.Stderr
		cmd.SysProcAttr = &unix.SysProcAttr{UseCgroupFD: true, CgroupFD: int(cgroup.Fd()), Pdeathsig: unix.SIGKILL}
		start := cmd.Start
		if c.netns == "" {
			cmd.SysProcAttr.Cloneflags = unix.CLONE_NEWNET
		} else {
			start = func() error { return inNetns(c.netns, cmd.Start) }
		}
		if err := start(); err != nil {
			return err
		}
		t.Cleanup(func() { _ = cmd.Wait() })
		return nil
	})
}

// spawn starts a child of p.
func (p *process) spawn(t testing.TB) *process {
	t.Helper()
	child := control(t, p.name+" child", func(path string) error {
		return p.do(Call{Op: "spawn", Path: path}).err()
	})
	child.netns, child.v4, child.v6 = p.netns, p.v4, p.v6
	return child
}

func control(t testing.TB, name string, start func(path string) error) *process {
	t.Helper()
	path := filepath.Join(t.TempDir(), "control")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	if err := listener.SetDeadline(time.Now().Add(30 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := start(path); err != nil {
		t.Fatalf("starting %s: %v", name, err)
	}
	conn, err := listener.Accept()
	if err != nil {
		t.Fatalf("starting %s: %v", name, err)
	}
	p := &process{name: name, client: rpc.NewClient(conn)}
	t.Cleanup(func() { _ = p.client.Close() })
	p.pid = p.must(t, Call{Op: "pid"}).N
	p.netns = fmt.Sprintf("/proc/%d/ns/net", p.pid)
	return p
}

// do runs a call. A process that a program killed gives an error.
func (p *process) do(c Call) Result {
	var r Result
	if err := p.client.Call("Remote.Do", c, &r); err != nil {
		r.Error = err.Error()
	}
	return r
}

func (p *process) must(t testing.TB, c Call) Result {
	t.Helper()
	r := p.do(c)
	if err := r.err(); err != nil {
		t.Fatalf("%s: %s: %v", p.name, c.Op, err)
	}
	return r
}

// inNetns runs f in a network namespace.
func inNetns(path string, f func() error) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	own, err := os.Open("/proc/thread-self/ns/net")
	if err != nil {
		return err
	}
	defer func() { _ = own.Close() }()
	other, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() { _ = other.Close() }()
	if err := unix.Setns(int(other.Fd()), unix.CLONE_NEWNET); err != nil {
		return err
	}
	err = f()
	if back := unix.Setns(int(own.Fd()), unix.CLONE_NEWNET); back != nil {
		runtime.LockOSThread() // The thread must not run other goroutines.
		return errors.Join(err, back)
	}
	return err
}

// sock is a socket in a test process.
type sock struct {
	p      *process
	fd     int
	family int
}

func familyOf(a netip.Addr) int {
	if a.Is4() {
		return unix.AF_INET
	}
	return unix.AF_INET6
}

func (p *process) socket(t testing.TB, family, typ, protocol int) *sock {
	t.Helper()
	return &sock{p, p.must(t, Call{Op: "socket", Family: family, Type: typ, Protocol: protocol}).N, family}
}

// listen returns a bound socket. The port 0 selects a free port.
func (p *process) listen(t testing.TB, typ int, addr netip.Addr, port uint16) *sock {
	t.Helper()
	s := p.socket(t, familyOf(addr), typ, 0)
	p.must(t, Call{Op: "bind", FD: s.fd, Family: s.family, Addr: netip.AddrPortFrom(addr, port)})
	if typ == unix.SOCK_STREAM {
		p.must(t, Call{Op: "listen", FD: s.fd})
	}
	return s
}

func (s *sock) connect(to netip.AddrPort) error {
	return s.p.do(Call{Op: "connect", FD: s.fd, Family: s.family, Addr: to}).err()
}

func (s *sock) send(data string) error {
	return s.p.do(Call{Op: "send", FD: s.fd, Data: []byte(data)}).err()
}

func (s *sock) sendTo(data string, to netip.AddrPort) error {
	return s.p.do(Call{Op: "send", FD: s.fd, Family: s.family, Data: []byte(data), Addr: to}).err()
}

func (s *sock) receive() (string, netip.AddrPort, error) {
	r := s.p.do(Call{Op: "recvmsg", FD: s.fd})
	return string(r.Data), r.Addr, r.err()
}

func (s *sock) mustReceive(t testing.TB, want string) netip.AddrPort {
	t.Helper()
	got, from, err := s.receive()
	if err != nil || got != want {
		t.Fatalf("%s: receive() = %q, %v, want %q", s.p.name, got, err, want)
	}
	return from
}

// mustNotReceive checks that no data arrives.
func (s *sock) mustNotReceive(t testing.TB, when string) {
	t.Helper()
	r := s.p.do(Call{Op: "silence", FD: s.fd})
	if err := r.err(); !errors.Is(err, unix.EAGAIN) {
		t.Errorf("%s: %s received %q, %v, want EAGAIN", when, s.p.name, r.Data, err)
	}
}

func (s *sock) accept(t testing.TB) (*sock, netip.AddrPort) {
	t.Helper()
	r := s.p.must(t, Call{Op: "accept", FD: s.fd})
	return &sock{s.p, r.N, s.family}, r.Addr
}

func (s *sock) addr(t testing.TB) netip.AddrPort {
	t.Helper()
	return s.p.must(t, Call{Op: "getsockname", FD: s.fd}).Addr
}

func (s *sock) peer(t testing.TB) netip.AddrPort {
	t.Helper()
	return s.p.must(t, Call{Op: "getpeername", FD: s.fd}).Addr
}

func (s *sock) close(t testing.TB) {
	t.Helper()
	s.p.must(t, Call{Op: "close", FD: s.fd})
}
