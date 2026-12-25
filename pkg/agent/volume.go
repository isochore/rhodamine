//go:build linux

package agent

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

const csiPlugin = "kubernetes.io~csi"

// volumeDevices returns the superblock device of each volume of a pod that has
// a file system of its own. The keys are the directory names of the kubelet.
// These volumes are not in the result, because one device does not identify them:
// a volume that shares its file system with the node, a volume with a mount of a
// different file system in it, and two volumes with one name.
func volumeDevices(kubeletDir, uid string) (map[string]uint64, error) {
	if !filepath.IsLocal(uid) {
		return nil, fmt.Errorf("pod UID %q is not a file name", uid)
	}
	podDir := filepath.Join(kubeletDir, "pods", uid)
	node, err := mountID(podDir)
	if err != nil {
		return nil, fmt.Errorf("reading volumes: %w", err)
	}
	directories, err := filepath.Glob(filepath.Join(podDir, "volumes", "*", "*"))
	if err != nil {
		return nil, fmt.Errorf("reading volumes: %w", err)
	}
	ids := make(map[string][]uint64, len(directories))
	for _, dir := range directories {
		name := filepath.Base(dir)
		if filepath.Base(filepath.Dir(dir)) == csiPlugin {
			dir = filepath.Join(dir, "mount")
		}
		id, err := mountID(dir)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("reading volumes: %w", err)
		}
		ids[name] = append(ids[name], id)
	}
	// The kernel gives the ID of a removed mount to a new one. The table is thus read
	// after the IDs: an ID in it can be wrong only if the volume itself went away.
	mounts, err := readMounts()
	if err != nil {
		return nil, fmt.Errorf("reading volumes: %w", err)
	}
	devices := make(map[string]uint64, len(ids))
	for name, found := range ids {
		if m, ok := mounts[found[0]]; ok && len(found) == 1 && m.dev != mounts[node].dev && !mounts.mixed(found[0]) {
			devices[name] = m.dev
		}
	}
	return devices, nil
}

func mountID(path string) (uint64, error) {
	var s unix.Statx_t
	if err := unix.Statx(unix.AT_FDCWD, path, 0, unix.STATX_MNT_ID, &s); err != nil {
		return 0, &fs.PathError{Op: "statx", Path: path, Err: err}
	}
	return s.Mnt_id, nil
}

type mount struct {
	parent uint64 // ID of a mount
	// dev is the device of the superblock, which the kernel compares. st_dev is a
	// different number for a subvolume of btrfs and for a snapshot of CephFS.
	dev uint64
}

// mountTable has the mounts that this process sees, by their ID.
type mountTable map[uint64]mount

func readMounts() (mountTable, error) {
	data, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return nil, err
	}
	mounts := mountTable{}
	for line := range strings.Lines(string(data)) {
		var id, parent uint64
		var major, minor uint32
		if _, err := fmt.Sscanf(line, "%d %d %d:%d", &id, &parent, &major, &minor); err != nil {
			return nil, fmt.Errorf("parsing the mount %q: %w", line, err)
		}
		mounts[id] = mount{parent, unix.Mkdev(major, minor)}
	}
	return mounts, nil
}

// mixed reports whether a mount below the mount id has a different file system.
func (t mountTable) mixed(id uint64) bool {
	for _, m := range t {
		if m.dev == t[id].dev {
			continue
		}
		// The limit ends a loop of parents, which a change during the read can make.
		for p, n := m.parent, 0; p != 0 && n < len(t); p, n = t[p].parent, n+1 {
			if p == id {
				return true
			}
		}
	}
	return false
}
