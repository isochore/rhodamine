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

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
)

const steerPrefix = "steer-"

func steerPin(path string) string {
	sum := sha256.Sum256([]byte(path))
	return steerPrefix + hex.EncodeToString(sum[:16])
}

func (d *Datapath) steerProgram(allClients bool) *ebpf.Program {
	if allClients {
		return d.core.Programs[coreProgSteerAll]
	}
	return d.core.Programs[coreProgSteerPeers]
}

// AttachNetns steers the inbound TCP connections of a network namespace to the
// wire proxy: those from governed pods, or those from all clients. A second call
// can change the clients in one atomic step.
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
		name: steerPin(path), program: d.steerProgram(allClients),
		inPlace: func(i *link.Info) bool { return i.NetNs() != nil && uint64(i.NetNs().NetnsInode) == stat.Ino },
	}
	a.attach = func() (link.Link, error) { return link.AttachNetNs(int(space.Fd()), a.program) }
	if err := transact(d.pinPath, func(t *transaction) error { return t.apply(a) }); err != nil {
		return fmt.Errorf("network namespace %s: %w", path, err)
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

// DetachNetns stops the steering. The network namespace can be gone.
func (d *Datapath) DetachNetns(path string) error {
	err := os.Remove(filepath.Join(d.pinPath, linkDir, steerPin(path)))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("detaching from the network namespace %s: %w", path, err)
	}
	return nil
}
