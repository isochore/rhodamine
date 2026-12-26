//go:build linux

package datapath

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"runtime"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	vhostVsock = "/dev/vhost-vsock"

	virtioRequest  = 1
	virtioResponse = 2
	virtioReset    = 3
)

// guestPorts are for the connections of the guests in this process.
var guestPorts atomic.Uint32

func vhost[T any](fd int, request uintptr, value T) error {
	if _, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), request, uintptr(unsafe.Pointer(&value))); errno != 0 {
		return fmt.Errorf("ioctl %#x: %w", request, errno)
	}
	return nil
}

// connectAsGuest sends a request to a port of the node as the kernel of a virtual machine
// does, and returns the operation of the answer. kernelThread selects the type of the
// worker, which older kernels do not permit.
func connectAsGuest(cid uint64, port uint32, kernelThread bool) (int, error) {
	const (
		pages   = 8
		buffer  = 4096
		header  = 44
		size    = 2 // of a queue
		used    = 1024
		avail   = 512
		stream  = 1
		receive = 0
		send    = 1

		setFeatures, setOwner, setMemory              = 0x4008af00, 0xaf01, 0x4008af03
		setVringNumber, setVringAddress, setVringBase = 0x4008af10, 0x4028af11, 0x4008af12
		setVringKick, setVringCall                    = 0x4008af20, 0x4008af21
		setGuestCID, setRunning, setForkFromOwner     = 0x4008af60, 0x4004af61, 0x4001af84
	)
	fd, err := unix.Open(vhostVsock, unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return 0, err
	}
	defer func() { _ = unix.Close(fd) }()
	runtime.LockOSThread() // The thread ends with the call.
	// The kernel cannot start the worker while a signal of the runtime of Go is pending.
	if err := unix.PthreadSigmask(unix.SIG_BLOCK, &unix.Sigset_t{Val: [16]uint64{1 << (unix.SIGURG - 1)}}, nil); err != nil {
		return 0, err
	}
	if kernelThread {
		err := vhost(fd, setForkFromOwner, uint8(0))
		if errors.Is(err, unix.EPERM) { // Without this option, the kernel looks for the owner first.
			err = unix.ENOTTY
		}
		if err != nil {
			return 0, err
		}
	}
	memory, err := unix.Mmap(-1, 0, pages*buffer, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANONYMOUS)
	if err != nil {
		return 0, err
	}
	defer func() { _ = unix.Munmap(memory) }()
	base := uint64(uintptr(unsafe.Pointer(&memory[0])))
	if err := vhost(fd, setOwner, 0); err != nil {
		return 0, err
	}
	// The addresses of the guest start at 0.
	if err := vhost(fd, setMemory, struct {
		regions, _                 uint32
		guest, size, user, options uint64
	}{regions: 1, size: pages * buffer, user: base}); err != nil {
		return 0, err
	}
	if err := errors.Join(vhost(fd, setFeatures, uint64(1<<32)), vhost(fd, setGuestCID, cid)); err != nil {
		return 0, err
	}
	kick, err := unix.Eventfd(0, unix.EFD_CLOEXEC)
	if err != nil {
		return 0, err
	}
	defer func() { _ = unix.Close(kick) }()
	call, err := unix.Eventfd(0, unix.EFD_CLOEXEC)
	if err != nil {
		return 0, err
	}
	defer func() { _ = unix.Close(call) }()

	const writable = 2
	le := binary.LittleEndian
	for queue := range uint32(2) {
		ring := memory[queue*buffer:]
		data := uint64(2+queue) * buffer
		length, flags := uint32(buffer), uint16(writable)
		if queue == send {
			length, flags = header, 0
			packet := memory[data:]
			le.PutUint64(packet, cid)
			le.PutUint64(packet[8:], unix.VMADDR_CID_HOST)
			le.PutUint32(packet[16:], guestPorts.Add(1))
			le.PutUint32(packet[20:], port)
			le.PutUint16(packet[28:], stream)
			le.PutUint16(packet[30:], virtioRequest)
			le.PutUint32(packet[36:], 1<<16) // space for the data
		}
		le.PutUint64(ring, data)
		le.PutUint32(ring[8:], length)
		le.PutUint16(ring[12:], flags)
		le.PutUint16(ring[avail+2:], 1) // one descriptor, with the number 0
		start := base + uint64(queue)*buffer
		type state struct{ queue, value uint32 }
		for _, err := range []error{
			vhost(fd, setVringNumber, state{queue, size}),
			vhost(fd, setVringBase, state{queue, 0}),
			vhost(fd, setVringAddress, struct {
				queue, flags                        uint32
				descriptors, used, available, guest uint64
			}{queue: queue, descriptors: start, used: start + used, available: start + avail}),
			vhost(fd, setVringKick, state{queue, uint32(kick)}),
			vhost(fd, setVringCall, state{queue, uint32(call)}),
		} {
			if err != nil {
				return 0, err
			}
		}
	}
	if err := vhost(fd, setRunning, int32(1)); err != nil {
		return 0, err
	}
	if _, err := unix.Write(kick, []byte{1, 0, 0, 0, 0, 0, 0, 0}); err != nil {
		return 0, err
	}
	for end := time.Now().Add(ioTimeout); time.Now().Before(end); time.Sleep(time.Millisecond) {
		index := (*uint32)(unsafe.Pointer(&memory[receive*buffer+used])) // after the flags
		if atomic.LoadUint32(index)>>16 == 1 {
			return int(le.Uint16(memory[2*buffer+30:])), nil
		}
	}
	return 0, errors.New("the node did not answer")
}

// A guest can reach each process of the node that listens on AF_VSOCK, and no program at an
// interface sees the data.
func TestVsock(t *testing.T) {
	if _, err := os.Stat(vhostVsock); err != nil {
		t.Skip("the kernel has no vhost-vsock")
	}
	n := newGuestNode(t, packetSocket)
	n.watch(t)
	const port, cid = 0x7001, 0x7001
	listener := n.external(t, "process of the node").vsock(t)
	listener.p.must(t, Call{Op: "bind", FD: listener.fd, Family: unix.AF_VSOCK, Interface: unix.VMADDR_CID_ANY, Value: port})
	listener.listen(t, 128)
	other := n.pod(t, "other", "besteffort")
	n.register(t, other, Pod{Slot: 40})
	p := n.pod(t, "guest", "burstable")

	// The hooks are not there before the first border, so this shows that the guest can connect.
	guestConnects := func(when string, want int) {
		t.Helper()
		for _, kernelThread := range []bool{false, true} {
			r := p.do(Call{Op: "vsock guest", Value: port, Interface: cid, File: int(toUint32(kernelThread))})
			if kernelThread && errors.Is(r.err(), unix.ENOTTY) {
				continue // The kernel has only one type.
			}
			if r.err() != nil || r.N != want {
				t.Errorf("%s, kernel thread = %t: the answer to the guest = %d, %v, want %d", when, kernelThread, r.N, r.err(), want)
			}
		}
	}
	podConnects := func(cid uint32) error {
		t.Helper()
		s := other.vsock(t)
		return other.do(Call{Op: "connect", FD: s.fd, Family: unix.AF_VSOCK, Interface: cid, Value: port, Path: "vsock"}).err()
	}
	guestConnects("before the border", virtioResponse)
	if err := podConnects(cid); errors.Is(err, unix.EPERM) {
		t.Errorf("connect() of a pod before the border = %v", err)
	}
	n.starter(t, p).must(t, step(t, p, packetSocket))
	guestConnects("with the border", virtioReset)
	if err := podConnects(cid); !errors.Is(err, unix.EPERM) {
		t.Errorf("connect() of a pod to a guest = %v, want EPERM", err)
	}
	if err := podConnects(unix.VMADDR_CID_LOCAL); err != nil {
		t.Errorf("connect() of a pod to the loopback address = %v", err)
	}
}

func (p *process) vsock(t *testing.T) *sock {
	t.Helper()
	return &sock{p, p.must(t, Call{Op: "socket", Family: unix.AF_VSOCK, Type: unix.SOCK_STREAM}).N, unix.AF_VSOCK}
}
