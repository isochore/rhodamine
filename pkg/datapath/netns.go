//go:build linux

package datapath

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
)

const (
	steerPrefix = "steer-"
	copyPrefix  = "copy-"
)

// netnsPin returns the start of the name of each pin for a network namespace.
func netnsPin(prefix, path string) string {
	sum := sha256.Sum256([]byte(path))
	return prefix + hex.EncodeToString(sum[:16])
}

func (d *Datapath) steerProgram(allClients bool) *ebpf.Program {
	if allClients {
		return d.core.Programs[coreProgSteerAll]
	}
	return d.core.Programs[coreProgSteerPeers]
}

// AttachNetns steers the inbound TCP connections of a network namespace to the
// wire proxy: those from governed pods, or those from all clients. A second call
// can change the clients in one atomic step. It also attaches the program that copies
// the shared pages of packets to each interface that the network namespace has now.
func (d *Datapath) AttachNetns(path string, allClients bool) error {
	space, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("opening the network namespace: %w", err)
	}
	defer func() { _ = space.Close() }()
	var stat unix.Stat_t
	if err := unix.Fstat(int(space.Fd()), &stat); err != nil {
		return fmt.Errorf("reading the network namespace %s: %w", path, err)
	}
	a := attachment{
		name: netnsPin(steerPrefix, path), program: d.steerProgram(allClients),
		inPlace: func(i *link.Info) bool { return i.NetNs() != nil && uint64(i.NetNs().NetnsInode) == stat.Ino },
	}
	a.attach = func() (link.Link, error) { return link.AttachNetNs(int(space.Fd()), a.program) }
	if err := transact(d.pinPath, func(t *transaction) error {
		if err := t.apply(a); err != nil {
			return err
		}
		return inNetns(path, func() error { return d.attachCopies(t, fmt.Sprintf("%s-%d", netnsPin(copyPrefix, path), stat.Ino)) })
	}); err != nil {
		return fmt.Errorf("network namespace %s: %w", path, err)
	}
	return nil
}

func (d *Datapath) attachCopies(t *transaction, pin string) error {
	p := d.core.Programs[coreProgCopyPages]
	devices, err := complete(netlink.LinkList)
	if err != nil {
		return fmt.Errorf("listing the interfaces: %w", err)
	}
	for _, device := range devices {
		index := device.Attrs().Index
		switch {
		case index == loopbackIndex:
			continue
		case d.caps.Tcx:
			err = t.apply(attachment{
				name: fmt.Sprintf("%s-%d", pin, index), program: p,
				attach: func() (link.Link, error) {
					return link.AttachTCX(link.TCXOptions{Interface: index, Program: p, Attach: ebpf.AttachTCXEgress, Anchor: link.Head()})
				},
				inPlace: func(i *link.Info) bool { return tcxDevice(i) == index },
			})
		default:
			err = attachFilter(index, p)
		}
		if err != nil {
			return fmt.Errorf("interface %s: %w", device.Attrs().Name, err)
		}
	}
	return nil
}

// complete repeats a list that is not complete because the network changed at the same time.
// For example, the kernel can end the check of a new IPv6 address at each moment.
func complete[T any](list func() ([]T, error)) ([]T, error) {
	// A pod can make a list long, and change it without an end.
	for end := time.Now().Add(holdShare / 2); time.Now().Before(end); {
		if all, err := list(); !errors.Is(err, netlink.ErrDumpInterrupted) {
			return all, err
		}
	}
	return list()
}

// attachFilter replaces the filter of an earlier call in one atomic step.
func attachFilter(index int, p *ebpf.Program) error {
	err := netlink.QdiscAdd(&netlink.GenericQdisc{
		QdiscAttrs: netlink.QdiscAttrs{LinkIndex: index, Handle: netlink.MakeHandle(0xffff, 0), Parent: netlink.HANDLE_CLSACT},
		QdiscType:  "clsact",
	})
	if err != nil && !errors.Is(err, unix.EEXIST) {
		return fmt.Errorf("adding the qdisc clsact: %w", err)
	}
	if err := netlink.FilterReplace(&netlink.BpfFilter{
		FilterAttrs: netlink.FilterAttrs{
			LinkIndex: index, Parent: netlink.HANDLE_MIN_EGRESS, Handle: 1, Priority: 1, Protocol: unix.ETH_P_ALL,
		},
		Fd: p.FD(), Name: coreProgCopyPages, DirectAction: true,
	}); err != nil {
		return fmt.Errorf("attaching the filter: %w", err)
	}
	return nil
}

// NodeNetns returns the value of Pod.NodeNetns for a pod. The arguments are the
// files of the network namespaces of the pod and of the node.
func NodeNetns(pod, node string) (uint32, error) {
	id, err := netnsID(pod, node)
	if err != nil {
		return 0, fmt.Errorf("finding the ID of the network namespace %s in %s: %w", node, pod, err)
	}
	return uint32(id) + 1, nil
}

func netnsID(of, other string) (int, error) {
	from, err := netns.GetFromPath(of)
	if err != nil {
		return 0, err
	}
	defer func() { _ = from.Close() }()
	to, err := netns.GetFromPath(other)
	if err != nil {
		return 0, err
	}
	defer func() { _ = to.Close() }()
	h, err := netlink.NewHandleAt(from, unix.NETLINK_ROUTE)
	if err != nil {
		return 0, err
	}
	defer h.Close()
	if id, err := h.GetNetNsIdByFd(int(to)); err != nil || id >= 0 {
		return id, err
	}
	// With the ID -1, the kernel selects a free one.
	if err := h.SetNetNsIdByFd(int(to), -1); err != nil && !errors.Is(err, unix.EEXIST) {
		return 0, err
	}
	id, err := h.GetNetNsIdByFd(int(to))
	if err == nil && id < 0 {
		err = errors.New("the kernel gave no ID")
	}
	return id, err
}

// DetachNetns stops the programs of AttachNetns. The network namespace can be gone. A
// filter stays on a kernel without tcx, but it does nothing for a pod without a policy set.
func (d *Datapath) DetachNetns(path string) error {
	pins, err := filepath.Glob(filepath.Join(d.pinPath, linkDir, netnsPin(copyPrefix, path)+"-*"))
	for _, pin := range append(pins, filepath.Join(d.pinPath, linkDir, netnsPin(steerPrefix, path))) {
		if e := os.Remove(pin); !errors.Is(e, fs.ErrNotExist) {
			err = errors.Join(err, e)
		}
	}
	if err != nil {
		return fmt.Errorf("detaching from the network namespace %s: %w", path, err)
	}
	return nil
}

// ReuseTimeWaitPorts permits a new TCP connection in a network namespace to use the port of
// one that is in TIME_WAIT for more than a second. All clients of a pod connect to its
// application from the address of the pod, and all destinations share the address of the
// proxy. Without this, the ports of the pod are thus the limit for all of them together.
func ReuseTimeWaitPorts(path string) error {
	if err := inNetns(path, func() error { return setSysctl("net/ipv4/tcp_tw_reuse", "1") }); err != nil {
		return fmt.Errorf("network namespace %s: %w", path, err)
	}
	return nil
}

// setSysctl changes a value of the present network namespace.
func setSysctl(name, value string) error {
	// The container of the agent has a read-only /proc/sys.
	config, err := unix.Fsopen("proc", unix.FSOPEN_CLOEXEC)
	if err != nil {
		return fmt.Errorf("opening procfs: %w", err)
	}
	defer func() { _ = unix.Close(config) }()
	if err := unix.FsconfigCreate(config); err != nil {
		return fmt.Errorf("making procfs: %w", err)
	}
	proc, err := unix.Fsmount(config, unix.FSMOUNT_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("mounting procfs: %w", err)
	}
	defer func() { _ = unix.Close(proc) }()
	return os.WriteFile(fmt.Sprintf("/proc/thread-self/fd/%d/sys/%s", proc, name), []byte(value), 0)
}

// NetnsCookie returns the number of a network namespace. The kernel never uses it again.
func NetnsCookie(path string) (cookie uint64, err error) {
	err = inNetns(path, func() error {
		fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			return err
		}
		defer func() { _ = unix.Close(fd) }()
		cookie, err = unix.GetsockoptUint64(fd, unix.SOL_SOCKET, unix.SO_NETNS_COOKIE)
		return err
	})
	if err != nil {
		return 0, fmt.Errorf("reading the network namespace %s: %w", path, err)
	}
	return cookie, nil
}

// inNetns runs f in a network namespace.
func inNetns(path string, f func() error) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	own, err := netns.Get()
	if err != nil {
		return err
	}
	defer func() { _ = own.Close() }()
	other, err := netns.GetFromPath(path)
	if err != nil {
		return err
	}
	defer func() { _ = other.Close() }()
	if err := netns.Set(other); err != nil {
		return err
	}
	defer func() {
		if err := netns.Set(own); err != nil {
			panic(fmt.Sprintf("the thread stays in the network namespace %s: %v", path, err))
		}
	}()
	return f()
}
