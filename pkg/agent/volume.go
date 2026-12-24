//go:build linux

package agent

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
)

const csiPlugin = "kubernetes.io~csi"

// volumeDevices returns the superblock device of each volume of a pod that has
// a file system of its own. The keys are the directory names of the kubelet.
// A volume that shares its file system with the node is not in the result,
// because its device does not identify it.
func volumeDevices(kubeletDir, uid string) (map[string]uint64, error) {
	if !filepath.IsLocal(uid) {
		return nil, fmt.Errorf("pod UID %q is not a file name", uid)
	}
	podDir := filepath.Join(kubeletDir, "pods", uid)
	node, err := device(podDir)
	if err != nil {
		return nil, fmt.Errorf("reading volumes: %w", err)
	}
	directories, err := filepath.Glob(filepath.Join(podDir, "volumes", "*", "*"))
	if err != nil {
		return nil, fmt.Errorf("reading volumes: %w", err)
	}
	devices := make(map[string]uint64, len(directories))
	for _, dir := range directories {
		name := filepath.Base(dir)
		if filepath.Base(filepath.Dir(dir)) == csiPlugin {
			dir = filepath.Join(dir, "mount")
		}
		dev, err := device(dir)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("reading volumes: %w", err)
		}
		if dev != node {
			devices[name] = dev
		}
	}
	return devices, nil
}

func device(path string) (uint64, error) {
	info, err := os.Stat(path)
	if err != nil {
		return 0, err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, fmt.Errorf("no device number for %s", path)
	}
	return st.Dev, nil
}
