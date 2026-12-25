//go:build linux

package datapath

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/rpc"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
	"unsafe"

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

// lastFile is the file that the earlier call of a thread opened.
const lastFile = -1

// Call is one system call in a test process.
type Call struct {
	Op                     string
	FD                     int
	File                   int // the source of the data
	Family, Type, Protocol int
	Addr                   netip.AddrPort
	Data                   []byte
	Path                   string // also of a Unix socket
	Program, Interface     uint32
	Priority               uint32 // of the packet
	Value                  int
	Timeout                time.Duration
	Flow                   coreFlow
	Calls                  []Call // of one thread
}

// Result is the outcome of a Call.
type Result struct {
	N     int
	Data  []byte
	Addr  netip.AddrPort
	Flow  coreFlow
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
	err := unix.EINTR
	for err == unix.EINTR { // from a signal of the Go runtime
		r.Errno, r.Error = 0, ""
		if failed := executeFor(c, r); failed != nil && !errors.As(failed, &r.Errno) {
			r.Error = failed.Error()
		}
		err = r.Errno
	}
	return nil
}

// executeFor limits the time of the call if it has a timeout.
func executeFor(c Call, r *Result) error {
	if c.Timeout == 0 {
		return execute(c, r)
	}
	for _, option := range []int{unix.SO_RCVTIMEO, unix.SO_SNDTIMEO} {
		if err := setTimeout(c.FD, option, c.Timeout); err != nil {
			return err
		}
		defer func() { _ = setTimeout(c.FD, option, ioTimeout) }()
	}
	return execute(c, r)
}

func execute(c Call, r *Result) (err error) {
	switch c.Op {
	case "socket":
		if r.N, err = unix.Socket(c.Family, c.Type|unix.SOCK_CLOEXEC, c.Protocol); err != nil {
			return err
		}
		return errors.Join(setTimeout(r.N, unix.SO_RCVTIMEO, ioTimeout), setTimeout(r.N, unix.SO_SNDTIMEO, ioTimeout))
	case "bind":
		return unix.Bind(c.FD, c.sockaddr())
	case "listen":
		return unix.Listen(c.FD, c.Value)
	case "accept":
		var from unix.Sockaddr
		if r.N, from, err = unix.Accept(c.FD); err == nil {
			r.Addr = addrPort(from)
		}
		return err
	case "connect":
		if !c.hasAddr() {
			return disconnect(c.FD)
		}
		return unix.Connect(c.FD, c.sockaddr())
	case "send":
		if c.hasAddr() {
			return unix.Sendto(c.FD, c.Data, 0, c.sockaddr())
		}
		r.N, err = unix.Write(c.FD, c.Data)
		return err
	case "send memory": // Value bytes, with flags in Type
		if err := mapMemory(c.Value); err != nil {
			return err
		}
		r.N, err = unix.SendmsgN(c.FD, memory, nil, nil, c.Type)
		return err
	case "change memory": // its last bytes
		copy(memory[len(memory)-len(c.Data):], c.Data)
	case "socketpair": // sends one byte through a new pair of Unix sockets
		pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
		if err != nil {
			return err
		}
		_, sent := unix.Write(pair[0], []byte("x"))
		_, received := unix.Read(pair[1], make([]byte, 1))
		return errors.Join(sent, received, unix.Close(pair[0]), unix.Close(pair[1]))
	case "drain": // returns Data if it arrives
		data := make([]byte, 1<<20)
		for rest := 0; ; {
			n, err := unix.Read(c.FD, data[rest:])
			if err == unix.EINTR { // from a signal of the Go runtime
				continue
			}
			if err != nil || n == 0 {
				return nil
			}
			r.N += n
			if bytes.Contains(data[:rest+n], c.Data) {
				r.Data = c.Data
			}
			rest = copy(data, data[max(0, rest+n-len(c.Data)):rest+n])
		}
	case "scatter": // Value datagrams, each from a different address of 127.<Type>.0.0/16
		for i := range c.Value {
			from := unix.PktInfo4(&unix.Inet4Pktinfo{Spec_dst: [4]byte{127, byte(c.Type), byte(i >> 8), byte(i)}})
			if err := unix.Sendmsg(c.FD, c.Data, from, c.sockaddr(), 0); err != nil && !errors.Is(err, unix.EPERM) {
				return err
			}
		}
	case "file": // in memory
		if r.N, err = unix.MemfdCreate("test", unix.MFD_CLOEXEC); err != nil {
			return err
		}
		_, err = unix.Pwrite(r.N, c.Data, 0)
		return err
	case "write":
		_, err = unix.Pwrite(c.FD, c.Data, 0)
		return err
	case "sendfile", "vmsplice", "zerocopy":
		return sendPages(c)
	case "digest": // of all data until the end of the connection
		h := sha256.New()
		n, err := io.Copy(h, reader(c.FD))
		r.N, r.Data = int(n), h.Sum(nil)
		return err
	case "sendfd": // the file descriptor Value
		var to unix.Sockaddr
		if c.hasAddr() {
			to = c.sockaddr()
		}
		return unix.Sendmsg(c.FD, c.Data, unix.UnixRights(c.Value), to, 0)
	case "sendmmsg": // two messages, and the second one has the file descriptor Value
		r.N, err = sendWithFile(c)
		return err
	case "recvfd":
		return receiveFD(c, r)
	case "thread":
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		for _, call := range c.Calls {
			if call.FD == lastFile {
				call.FD = r.N
			}
			if err := execute(call, r); err != nil {
				return fmt.Errorf("%s: %w", call.Op, err)
			}
		}
	case "unshare files": // The thread ends with the call.
		runtime.LockOSThread()
		return unix.Unshare(unix.CLONE_FILES)
	case "crowd": // repeats Calls for one second in threads that share a CPU
		return crowd(c)
	case "stall", "send stalled", "send stalled second", "set stalled attribute", "wait for stall", "resume":
		return stall(c, r)
	case "recvmsg", "read", "splice":
		return receive(c, r)
	case "recverr": // the data in the error queue
		timeout := cmp.Or(c.Timeout, ioTimeout)
		if _, err := unix.Poll([]unix.PollFd{{Fd: int32(c.FD)}}, int(timeout.Milliseconds())); err != nil {
			return err
		}
		r.Data = make([]byte, 8192)
		r.N, _, _, _, err = unix.Recvmsg(c.FD, r.Data, make([]byte, 512), unix.MSG_ERRQUEUE)
		r.Data = r.Data[:max(r.N, 0)]
		return err
	case "close":
		return unix.Close(c.FD)
	case "abort":
		if err := unix.SetsockoptLinger(c.FD, unix.SOL_SOCKET, unix.SO_LINGER, &unix.Linger{Onoff: 1}); err != nil {
			return err
		}
		return unix.Close(c.FD)
	case "cookie":
		cookie, err := unix.GetsockoptUint64(c.FD, unix.SOL_SOCKET, unix.SO_COOKIE)
		r.N = int(cookie)
		return err
	case "sequence": // of the next byte in the queue Value
		if err := unix.SetsockoptInt(c.FD, unix.IPPROTO_TCP, unix.TCP_REPAIR, 1); err != nil {
			return err
		}
		if err := unix.SetsockoptInt(c.FD, unix.IPPROTO_TCP, unix.TCP_REPAIR_QUEUE, c.Value); err != nil {
			return err
		}
		r.N, err = unix.GetsockoptInt(c.FD, unix.IPPROTO_TCP, unix.TCP_QUEUE_SEQ)
		const offWithoutProbe = -1
		return errors.Join(err, unix.SetsockoptInt(c.FD, unix.IPPROTO_TCP, unix.TCP_REPAIR, offWithoutProbe))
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
		if c.Data != nil {
			return unix.SetsockoptString(c.FD, c.Family, c.Type, string(c.Data))
		}
		return unix.SetsockoptInt(c.FD, c.Family, c.Type, c.Value)
	case "getsockopt":
		return getsockopt(c, r)
	case "add key", "request key", "keyctl":
		return inKeyThread(func() error { return useKey(c, r) })
	case "open":
		r.Data, err = os.ReadFile(c.Path)
		return err
	case "open file": // with the flags in Type
		r.N, err = unix.Open(c.Path, c.Type|unix.O_CLOEXEC, 0o600)
		return err
	case "open files": // Value files for write, until the end of the process
		if err := unix.Setrlimit(unix.RLIMIT_NOFILE, &unix.Rlimit{Cur: uint64(2 * c.Value), Max: uint64(2 * c.Value)}); err != nil {
			return err
		}
		for range c.Value {
			if _, err := unix.Open(c.Path, unix.O_WRONLY|unix.O_CLOEXEC, 0); err != nil {
				return err
			}
		}
	case "read file":
		return readFile(c.Path)
	case "ioctl":
		return unix.IoctlSetPointerInt(c.FD, uint(c.Value), 0)
	case "change":
		return changeVolume(c)
	case "map", "unmap": // the first page of the file, shared if Type has no flags
		return mapFile(c)
	case "copy stalled":
		return copyStalled(c)
	case "write pipe": // Value bytes from the pipe File
		_, err = unix.Splice(c.File, nil, c.FD, nil, c.Value, 0)
		return err
	case "write pipe async", "register buffer", "read into buffer":
		return useRing(c)
	case "steer", "steer guest": // Addr has the port of the proxy
		m, err := ebpf.LoadPinnedMap(c.Path, nil)
		if err != nil {
			return err
		}
		defer func() { _ = m.Close() }()
		addr := newAddr(c.Addr.Addr())
		if c.Op == "steer" {
			return m.Put(addr, uint32(c.FD))
		}
		return m.Put(coreGuestListener{Guest: addr, Port: c.Addr.Port(), Protocol: uint8(c.Protocol)}, uint32(c.FD))
	case "mark", "flow":
		m, err := ebpf.LoadPinnedMap(c.Path, nil)
		if err != nil {
			return err
		}
		defer func() { _ = m.Close() }()
		if c.Op == "flow" {
			return m.Lookup(uint32(c.FD), &r.Flow)
		}
		return m.Put(uint32(c.FD), c.Flow)
	case "inherit": // the socket FD of the process Value
		other, err := unix.PidfdOpen(c.Value, 0)
		if err != nil {
			return err
		}
		defer func() { _ = unix.Close(other) }()
		r.N, err = unix.PidfdGetfd(other, c.FD, 0)
		return err
	case "remove addresses": // of Interface, as the program Path or as the runtime of gVisor
		if err := setThreadName(cmp.Or(c.Path, "runsc")); err != nil {
			return err
		}
		return removeAllAddresses(int(c.Interface))
	case "tap": // with the name Path
		r.N, err = openTap(c.Path)
		return err
	case "vsock guest": // with the CID Interface, to the port Value of the node
		r.N, err = connectAsGuest(uint64(c.Interface), uint32(c.Value), c.File == 1)
		return err
	case "pump": // copies the frames between FD and File until the process ends
		go pump(c.FD, c.File)
		go pump(c.File, c.FD)
	case "spawn":
		cmd := exec.Command("/proc/self/exe")
		cmd.Env = []string{controlEnv + "=" + c.Path}
		cmd.Stderr = os.Stderr
		if err := cmd.Start(); err != nil {
			return err
		}
		go func() { _ = cmd.Wait() }()
	case "clone": // a process with the flags in Type that ends immediately
		pid, _, errno := unix.RawSyscall(unix.SYS_CLONE, uintptr(c.Type|int(unix.SIGCHLD)), 0, 0)
		if errno != 0 {
			return errno
		}
		if pid == 0 {
			_, _, _ = unix.RawSyscall(unix.SYS_EXIT_GROUP, 0, 0, 0)
		}
		_, err = unix.Wait4(int(pid), nil, 0, nil)
		return err
	case "bind and end": // Value times, in a child that the parent ends some time later
		to := unix.RawSockaddrLinklayer{Family: unix.AF_PACKET, Ifindex: int32(c.Interface)}
		for i := range c.Value {
			pid, _, errno := unix.RawSyscall(unix.SYS_CLONE, uintptr(unix.SIGCHLD), 0, 0)
			if errno != 0 {
				return errno
			}
			if pid == 0 {
				_, _, _ = unix.RawSyscall(unix.SYS_BIND, uintptr(c.FD), uintptr(unsafe.Pointer(&to)), unix.SizeofSockaddrLinklayer)
				_, _, _ = unix.RawSyscall(unix.SYS_EXIT_GROUP, 0, 0, 0)
			}
			time.Sleep(time.Duration(i%1000) * time.Microsecond)
			if err := unix.Kill(int(pid), unix.SIGKILL); err != nil {
				return err
			}
			if _, err := unix.Wait4(int(pid), nil, 0, nil); err != nil {
				return err
			}
		}
	case "start gvisor": // as its runtime
		if err := setThreadName("runsc"); err != nil {
			return err
		}
		cmd := exec.Command("/proc/self/exe", "-test.run=^$")
		cmd.Env = []string{} // without controlEnv
		if err := cmd.Start(); err != nil {
			return err
		}
		return cmd.Wait()
	case "exec":
		return execFromThread(c.Path)
	case "run":
		return runProgram(c, r)
	case "node_client":
		return runNodeClient(c, r)
	default:
		return fmt.Errorf("unknown operation %q", c.Op)
	}
	return nil
}

// setThreadName gives the thread the name of a program. The thread ends with the call.
func setThreadName(name string) error {
	runtime.LockOSThread()
	p, err := unix.BytePtrFromString(name)
	if err != nil {
		return err
	}
	return unix.Prctl(unix.PR_SET_NAME, uintptr(unsafe.Pointer(p)), 0, 0, 0)
}

// execFromThread starts the test binary again in this process. The thread that calls
// exec is not the first one, so the kernel makes it the new leader of the process.
func execFromThread(path string) error {
	failed := make(chan error)
	var start func()
	start = func() {
		runtime.LockOSThread()
		if unix.Gettid() == os.Getpid() {
			go start()
			select {}
		}
		failed <- unix.Exec("/proc/self/exe", []string{"test"}, []string{controlEnv + "=" + path})
	}
	go start()
	return <-failed
}

// keyCalls run in one thread, because a session keyring belongs to a thread.
var keyCalls = sync.OnceValue(func() chan<- func() {
	calls := make(chan func())
	go func() {
		runtime.LockOSThread()
		for call := range calls {
			call()
		}
	}()
	return calls
})

func inKeyThread(f func() error) error {
	done := make(chan error)
	keyCalls() <- func() { done <- f() }
	return <-done
}

// useKey adds a key to the keyring Value, requests a key, or runs the command Type for the key FD.
func useKey(c Call, r *Result) (err error) {
	switch {
	case c.Op == "add key":
		r.N, err = unix.AddKey("user", c.Path, c.Data, c.Value)
	case c.Op == "request key": // from a program of the node, with Data
		r.N, err = unix.RequestKey("user", c.Path, string(c.Data), 0)
	case c.Type == unix.KEYCTL_JOIN_SESSION_KEYRING && c.Path == "": // The function of x/sys always gives a name.
		n, _, errno := unix.Syscall(unix.SYS_KEYCTL, unix.KEYCTL_JOIN_SESSION_KEYRING, 0, 0)
		if errno != 0 {
			return errno
		}
		r.N = int(n)
	case c.Type == unix.KEYCTL_JOIN_SESSION_KEYRING:
		r.N, err = unix.KeyctlJoinSessionKeyring(c.Path)
	case c.Type == unix.KEYCTL_SEARCH:
		r.N, err = unix.KeyctlSearch(c.FD, "user", c.Path, 0)
	case c.Type == unix.KEYCTL_READ || c.Type == unix.KEYCTL_DESCRIBE:
		r.Data = make([]byte, 4096)
		r.N, err = unix.KeyctlBuffer(c.Type, c.FD, r.Data, 0)
		r.Data = r.Data[:max(r.N, 0)]
	default:
		r.N, err = unix.KeyctlInt(c.Type, c.FD, c.Value, 0, 0)
	}
	return err
}

type reader int

func (r reader) Read(p []byte) (int, error) {
	n, err := unix.Read(int(r), p)
	if n == 0 && err == nil {
		return 0, io.EOF
	}
	return max(n, 0), err
}

// sendPages sends the first bytes of a file without a copy. The number is in Value.
func sendPages(c Call) error {
	if c.Op == "sendfile" {
		for offset := int64(0); offset < int64(c.Value); {
			if _, err := unix.Sendfile(c.FD, c.File, &offset, c.Value-int(offset)); err != nil {
				return err
			}
		}
		return nil
	}
	pages, err := unix.Mmap(c.File, 0, c.Value, unix.PROT_READ, unix.MAP_SHARED)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Munmap(pages) }()
	if c.Op == "zerocopy" {
		if err := unix.SetsockoptInt(c.FD, unix.SOL_SOCKET, unix.SO_ZEROCOPY, 1); err != nil {
			return err
		}
		return unix.Sendto(c.FD, pages, unix.MSG_ZEROCOPY, nil)
	}
	var pipe [2]int
	if err := unix.Pipe2(pipe[:], unix.O_CLOEXEC); err != nil {
		return err
	}
	defer func() { _, _ = unix.Close(pipe[0]), unix.Close(pipe[1]) }()
	part := unix.Iovec{Base: &pages[0]}
	part.SetLen(len(pages))
	if _, err := unix.Vmsplice(pipe[1], []unix.Iovec{part}, 0); err != nil {
		return err
	}
	_, err = unix.Splice(pipe[0], nil, c.FD, nil, len(pages), 0)
	return err
}

// disconnect ends the connection of a socket, so that the socket can connect again.
func disconnect(fd int) error {
	to := unix.RawSockaddr{Family: unix.AF_UNSPEC}
	if _, _, errno := unix.Syscall(unix.SYS_CONNECT, uintptr(fd), uintptr(unsafe.Pointer(&to)), unix.SizeofSockaddrInet4); errno != 0 {
		return errno
	}
	return nil
}

func getsockopt(c Call, r *Result) error {
	r.Data = make([]byte, 256)
	size := uint32(len(r.Data))
	if _, _, errno := unix.Syscall6(unix.SYS_GETSOCKOPT, uintptr(c.FD), uintptr(c.Family), uintptr(c.Type),
		uintptr(unsafe.Pointer(&r.Data[0])), uintptr(unsafe.Pointer(&size)), 0); errno != 0 {
		return errno
	}
	r.Data = r.Data[:size]
	return nil
}

func setTimeout(fd, option int, d time.Duration) error {
	timeout := unix.NsecToTimeval(d.Nanoseconds())
	return unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, option, &timeout)
}

func receive(c Call, r *Result) (err error) {
	buf := make([]byte, cmp.Or(c.Value, 8192))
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

func sendWithFile(c Call) (int, error) {
	to := unix.RawSockaddrUnix{Family: unix.AF_UNIX}
	for i := range len(c.Path) {
		to.Path[i] = int8(c.Path[i])
	}
	return sendTwo(c.FD, unsafe.Pointer(&to), unix.SizeofSockaddrUnix, [2][]byte{c.Data, c.Data}, unix.UnixRights(c.Value))
}

// sendTwo sends two messages to one address. The second one has the control data.
func sendTwo(fd int, to unsafe.Pointer, size uint32, data [2][]byte, control []byte) (int, error) {
	var messages [2]struct {
		unix.Msghdr
		size uint32
	}
	for i := range messages {
		m := &messages[i].Msghdr
		m.Name, m.Namelen, m.Iov = (*byte)(to), size, &unix.Iovec{Base: &data[i][0]}
		m.Iov.SetLen(len(data[i]))
		m.SetIovlen(1)
	}
	if len(control) > 0 {
		messages[1].Control = &control[0]
		messages[1].SetControllen(len(control))
	}
	n, _, errno := unix.Syscall6(unix.SYS_SENDMMSG, uintptr(fd), uintptr(unsafe.Pointer(&messages)), 2, 0, 0, 0)
	if errno != 0 {
		return 0, errno
	}
	return int(n), nil
}

func crowd(c Call) error {
	const threads = 16
	var all, one unix.CPUSet
	if err := unix.SchedGetaffinity(0, &all); err != nil {
		return err
	}
	for cpu := 0; one.Count() == 0; cpu++ {
		if all.IsSet(cpu) {
			one.Set(cpu)
		}
	}
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(2 * threads))
	end := time.Now().Add(time.Second)
	failed := make(chan error)
	for range threads {
		go func() {
			runtime.LockOSThread() // The thread ends with this goroutine.
			err := unix.SchedSetaffinity(0, &one)
			for err == nil && time.Now().Before(end) {
				for _, call := range c.Calls {
					err = errors.Join(err, execute(call, new(Result)))
				}
			}
			failed <- err
		}()
	}
	var err error
	for range threads {
		err = errors.Join(err, <-failed)
	}
	return err
}

// memory is the data of a send that a different thread changes.
var memory []byte

func mapMemory(size int) (err error) {
	memory, err = unix.Mmap(-1, 0, size, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANONYMOUS)
	return err
}

// stalled has a page of memory for each userfaultfd. A send of this page waits in its copy.
var stalled sync.Map

func stall(c Call, r *Result) error {
	const (
		apiVersion    = 0xaa
		uffdAPI       = 0xc018aa3f
		uffdRegister  = 0xc020aa00
		uffdCopy      = 0xc028aa03
		uffdOfMissing = 1
	)
	fd, size := c.File, uint64(os.Getpagesize())
	control := func(request uintptr, argument unsafe.Pointer) error {
		if _, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), request, uintptr(argument)); errno != 0 {
			return errno
		}
		return nil
	}
	if c.Op == "stall" {
		n, _, errno := unix.Syscall(unix.SYS_USERFAULTFD, unix.O_CLOEXEC|unix.O_NONBLOCK, 0, 0) // poll needs O_NONBLOCK
		if errno != 0 {
			return errno
		}
		r.N, fd = int(n), int(n)
		page, err := unix.Mmap(-1, 0, int(size), unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANONYMOUS)
		if err != nil {
			return err
		}
		stalled.Store(fd, page)
		return errors.Join(
			control(uffdAPI, unsafe.Pointer(&[3]uint64{apiVersion})),
			control(uffdRegister, unsafe.Pointer(&[4]uint64{uint64(uintptr(unsafe.Pointer(&page[0]))), size, uffdOfMissing})))
	}
	value, _ := stalled.Load(fd)
	page, ok := value.([]byte)
	if !ok {
		return unix.EBADF
	}
	switch c.Op {
	case "send stalled":
		n, err := unix.Write(c.FD, page[:c.Value])
		r.N = n
		return err
	case "send stalled second": // after Data
		to := unix.RawSockaddrInet4{Family: unix.AF_INET, Addr: c.Addr.Addr().As4(), Port: swapPort(c.Addr.Port())}
		n, err := sendTwo(c.FD, unsafe.Pointer(&to), unix.SizeofSockaddrInet4, [2][]byte{c.Data, page[:c.Value]}, nil)
		r.N = n
		return err
	case "set stalled attribute": // the value is on the page, and also the name if Type is not 0
		path, err := unix.BytePtrFromString(c.Path)
		if err != nil {
			return err
		}
		name := &append([]byte(newAttribute), 0)[0]
		if c.Type != 0 {
			name = &page[0]
		}
		if _, _, errno := unix.Syscall6(unix.SYS_SETXATTR, uintptr(unsafe.Pointer(path)), uintptr(unsafe.Pointer(name)),
			uintptr(unsafe.Pointer(&page[len(newAttribute)+1])), 1, 0, 0); errno != 0 {
			return errno
		}
		return nil
	case "wait for stall":
		n, err := unix.Poll([]unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}, int(ioTimeout.Milliseconds()))
		if err == nil && n == 0 {
			err = unix.ETIMEDOUT
		}
		return err
	default:
		data := make([]byte, size)
		copy(data, c.Data)
		return control(uffdCopy, unsafe.Pointer(&[5]uint64{
			uint64(uintptr(unsafe.Pointer(&page[0]))), uint64(uintptr(unsafe.Pointer(&data[0]))), size,
		}))
	}
}

// receiveFD returns -1 if the message has no file descriptor.
func receiveFD(c Call, r *Result) error {
	r.Data = make([]byte, 8192)
	control := make([]byte, unix.CmsgSpace(4))
	n, size, _, _, err := unix.Recvmsg(c.FD, r.Data, control, unix.MSG_CMSG_CLOEXEC)
	if err != nil {
		return err
	}
	r.Data, r.N = r.Data[:n], -1
	messages, err := unix.ParseSocketControlMessage(control[:size])
	if err != nil || len(messages) == 0 {
		return err
	}
	fds, err := unix.ParseUnixRights(&messages[0])
	if err == nil && len(fds) > 0 {
		r.N = fds[0]
	}
	return err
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
	binary.NativeEndian.PutUint32(context[32:], c.Priority)
	binary.NativeEndian.PutUint32(context[40:], c.Interface)
	verdict, err := p.Run(&ebpf.RunOptions{Data: c.Data, Context: context, Repeat: uint32(c.Value)})
	r.N = int(verdict)
	return err
}

// runNodeClient has only the capability of the wire proxy.
func runNodeClient(c Call, r *Result) error {
	runtime.LockOSThread() // The thread ends with this goroutine.
	header := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var sets [2]unix.CapUserData
	sets[0].Effective = 1 << unix.CAP_SYS_ADMIN
	sets[0].Permitted = sets[0].Effective
	if err := unix.Capset(&header, &sets[0]); err != nil {
		return err
	}
	p, err := ebpf.LoadPinnedProgram(c.Path, nil)
	if err != nil {
		return err
	}
	defer func() { _ = p.Close() }()
	found, err := p.Run(&ebpf.RunOptions{Data: c.Data})
	r.N = int(found)
	return err
}

func (c Call) hasAddr() bool { return c.Addr.IsValid() || c.Path != "" }

func (c Call) sockaddr() unix.Sockaddr {
	switch c.Family {
	case unix.AF_UNIX:
		return &unix.SockaddrUnix{Name: c.Path}
	case unix.AF_VSOCK:
		return &unix.SockaddrVM{CID: c.Interface, Port: uint32(c.Value)}
	case unix.AF_PACKET:
		return &unix.SockaddrLinklayer{Protocol: swapPort(unix.ETH_P_ALL), Ifindex: int(c.Interface)}
	case unix.AF_INET:
		return &unix.SockaddrInet4{Addr: c.Addr.Addr().Unmap().As4(), Port: int(c.Addr.Port())}
	default:
		return &unix.SockaddrInet6{Addr: c.Addr.Addr().As16(), Port: int(c.Addr.Port())}
	}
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
	name    string
	cgroup  string
	netns   string  // empty: a new network namespace
	program string  // empty: the name of the test
	flags   uintptr // of clone()
	userns  bool    // a new user namespace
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
		if c.program != "" { // The kernel and the agent read the name from different places.
			cmd.Path = filepath.Join(filepath.Dir(path), c.program)
			cmd.Args = []string{cmd.Path}
			if err := os.Symlink("/proc/self/exe", cmd.Path); err != nil {
				return err
			}
		}
		cmd.Env = []string{controlEnv + "=" + path}
		cmd.Stderr = os.Stderr
		cmd.SysProcAttr = &unix.SysProcAttr{UseCgroupFD: true, CgroupFD: int(cgroup.Fd()), Pdeathsig: unix.SIGKILL}
		start := cmd.Start
		cmd.SysProcAttr.Cloneflags = c.flags
		if c.netns == "" {
			cmd.SysProcAttr.Cloneflags |= unix.CLONE_NEWNET
		} else {
			start = func() error { return inNetns(c.netns, cmd.Start) }
		}
		if c.userns {
			cmd.SysProcAttr.Cloneflags |= unix.CLONE_NEWUSER
			ids := []syscall.SysProcIDMap{{Size: 1}}
			cmd.SysProcAttr.UidMappings, cmd.SysProcAttr.GidMappings = ids, ids
		}
		if err := start(); err != nil {
			return err
		}
		t.Cleanup(func() { _, _ = cmd.Process.Kill(), cmd.Wait() }) // It can be stopped.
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
	conn, err := listener.AcceptUnix()
	if err != nil {
		t.Fatalf("starting %s: %v", name, err)
	}
	p := &process{name: name, client: rpc.NewClient(conn)}
	t.Cleanup(func() { _ = p.client.Close() })
	raw, err := conn.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var peer *unix.Ucred
	err = errors.Join(raw.Control(func(fd uintptr) { peer, err = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED) }), err)
	if err != nil {
		t.Fatal(err)
	}
	p.pid = int(peer.Pid)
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

// stall returns a page of memory. A call that reads it waits.
func (p *process) stall(t testing.TB) int {
	t.Helper()
	r := p.do(Call{Op: "stall"})
	if errors.Is(r.err(), unix.ENOSYS) {
		t.Skip("the kernel has no userfaultfd")
	}
	if err := r.err(); err != nil {
		t.Fatal(err)
	}
	return r.N
}

// waits returns true if a thread of the process waits in the system call.
func (p *process) waits(t testing.TB, number int) bool {
	t.Helper()
	return p.hasThread(t, "syscall", strconv.Itoa(number)+" ")
}

// hasThread returns true if a file in /proc of one thread starts with the text.
func (p *process) hasThread(t testing.TB, file, prefix string) bool {
	t.Helper()
	threads, err := filepath.Glob(fmt.Sprintf("/proc/%d/task/*/%s", p.pid, file))
	if err != nil {
		t.Fatal(err)
	}
	for _, thread := range threads {
		// A thread can end after the search.
		if state, err := os.ReadFile(thread); err == nil && strings.HasPrefix(string(state), prefix) {
			return true
		}
	}
	return false
}

func (p *process) must(t testing.TB, c Call) Result {
	t.Helper()
	r := p.do(c)
	if err := r.err(); err != nil {
		t.Fatalf("%s: %s: %v", p.name, c.Op, err)
	}
	return r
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
	s.bind(t, netip.AddrPortFrom(addr, port))
	if typ == unix.SOCK_STREAM {
		s.listen(t, 128)
	}
	return s
}

// deferred returns a socket that accepts a connection after its first data arrived.
func (p *process) deferred(t testing.TB) *sock {
	t.Helper()
	s := p.socket(t, unix.AF_INET, unix.SOCK_STREAM, 0)
	s.set(t, unix.IPPROTO_TCP, unix.TCP_DEFER_ACCEPT, 5)
	s.bind(t, netip.AddrPortFrom(p.v4, 0))
	s.listen(t, 128)
	return s
}

func (s *sock) bind(t testing.TB, addr netip.AddrPort) {
	t.Helper()
	s.p.must(t, Call{Op: "bind", FD: s.fd, Family: s.family, Addr: addr})
}

func (s *sock) listen(t testing.TB, backlog int) {
	t.Helper()
	s.p.must(t, Call{Op: "listen", FD: s.fd, Value: backlog})
}

func (s *sock) set(t testing.TB, level, option, value int) {
	t.Helper()
	s.p.must(t, Call{Op: "setsockopt", FD: s.fd, Family: level, Type: option, Value: value})
}

// get returns the value of an option that is not a number.
func (s *sock) get(t testing.TB, level, option int) string {
	t.Helper()
	return string(s.p.must(t, Call{Op: "getsockopt", FD: s.fd, Family: level, Type: option}).Data)
}

func (s *sock) cookie(t testing.TB) uint64 {
	t.Helper()
	return uint64(s.p.must(t, Call{Op: "cookie", FD: s.fd}).N)
}

func (s *sock) connect(to netip.AddrPort) error {
	return s.p.do(Call{Op: "connect", FD: s.fd, Family: s.family, Addr: to}).err()
}

func (s *sock) disconnect(t testing.TB) {
	t.Helper()
	s.p.must(t, Call{Op: "connect", FD: s.fd})
}

func (s *sock) send(data string) error {
	return s.p.do(Call{Op: "send", FD: s.fd, Data: []byte(data)}).err()
}

func (s *sock) sendTo(data string, to netip.AddrPort) error {
	return s.p.do(Call{Op: "send", FD: s.fd, Family: s.family, Data: []byte(data), Addr: to}).err()
}

// file returns the descriptor of a file in memory.
func (p *process) file(t testing.TB, data string) int {
	t.Helper()
	return p.must(t, Call{Op: "file", Data: []byte(data)}).N
}

func (p *process) write(t testing.TB, file int, data string) {
	t.Helper()
	p.must(t, Call{Op: "write", FD: file, Data: []byte(data)})
}

// sendPages sends the start of a file with a method that does not copy its pages.
func (s *sock) sendPages(method string, file, size int) error {
	return s.p.do(Call{Op: method, FD: s.fd, File: file, Value: size}).err()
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
	r := s.p.do(Call{Op: "recvmsg", FD: s.fd, Timeout: silence})
	if err := r.err(); !errors.Is(err, unix.EAGAIN) {
		t.Errorf("%s: %s received %q, %v, want EAGAIN", when, s.p.name, r.Data, err)
	}
}

func (s *sock) mustHaveError(t testing.TB, want string) {
	t.Helper()
	r := s.p.do(Call{Op: "recverr", FD: s.fd})
	if err := r.err(); err != nil || string(r.Data) != want {
		t.Errorf("%s: the error queue has %q, %v, want %q", s.p.name, r.Data, err, want)
	}
}

func (s *sock) mustHaveNoError(t testing.TB, when string) {
	t.Helper()
	r := s.p.do(Call{Op: "recverr", FD: s.fd, Timeout: silence})
	if err := r.err(); !errors.Is(err, unix.EAGAIN) {
		t.Errorf("%s: the error queue of %s has %q, %v, want EAGAIN", when, s.p.name, r.Data, err)
	}
}

// mustNotAccept checks that no connection arrives.
func (s *sock) mustNotAccept(t testing.TB, when string) {
	t.Helper()
	r := s.p.do(Call{Op: "accept", FD: s.fd, Timeout: silence})
	if err := r.err(); !errors.Is(err, unix.EAGAIN) {
		t.Errorf("%s: %s accepted a connection from %s, %v, want EAGAIN", when, s.p.name, r.Addr, err)
	}
}

// mustNotConnect checks that no answer arrives.
func (s *sock) mustNotConnect(t testing.TB, to netip.AddrPort, when string) {
	t.Helper()
	r := s.p.do(Call{Op: "connect", FD: s.fd, Family: s.family, Addr: to, Timeout: silence})
	// EALREADY: a signal of the Go runtime started the call again.
	if err := r.err(); !errors.Is(err, unix.EINPROGRESS) && !errors.Is(err, unix.EALREADY) {
		t.Errorf("%s: %s: connect(%s) = %v, want EINPROGRESS", when, s.p.name, to, err)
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

// abort resets the connection.
func (s *sock) abort(t testing.TB) {
	t.Helper()
	s.p.must(t, Call{Op: "abort", FD: s.fd})
}

func (s *sock) close(t testing.TB) {
	t.Helper()
	s.p.must(t, Call{Op: "close", FD: s.fd})
}
