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
	netns, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("opening the network namespace: %w", err)
	}
	defer func() { _ = netns.Close() }()
	var stat unix.Stat_t
	if err := unix.Fstat(int(netns.Fd()), &stat); err != nil {
		return fmt.Errorf("reading the network namespace %s: %w", path, err)
	}
	a := attachment{
		name: steerPin(path), program: d.steerProgram(allClients),
		inPlace: func(i *link.Info) bool { return i.NetNs() != nil && uint64(i.NetNs().NetnsInode) == stat.Ino },
	}
	a.attach = func() (link.Link, error) { return link.AttachNetNs(int(netns.Fd()), a.program) }
	if err := transact(d.pinPath, func(t *transaction) error { return t.apply(a) }); err != nil {
		return fmt.Errorf("network namespace %s: %w", path, err)
	}
	return nil
}

// DetachNetns stops the steering. The network namespace can be gone.
func (d *Datapath) DetachNetns(path string) error {
	err := os.Remove(filepath.Join(d.pinPath, linkDir, steerPin(path)))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("detaching from the network namespace %s: %w", path, err)
	}
	return nil
}
