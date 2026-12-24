package agent

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
)

// The kubelet writes "pod<uid>" with the cgroupfs driver and
// "<parent>-pod<uid>.slice" with the systemd driver, with "_" for "-".
var podDirectory = regexp.MustCompile(`(?:^|-)pod([0-9A-Za-z_-]+?)(?:\.slice)?$`)

// podUID returns the UID of the pod that owns a cgroup directory.
func podUID(directory string) (string, bool) {
	m := podDirectory.FindStringSubmatch(directory)
	if m == nil {
		return "", false
	}
	return strings.ReplaceAll(m[1], "_", "-"), true
}

func isKubepods(directory string) bool {
	name := strings.TrimSuffix(directory, ".slice")
	return name == "kubepods" || strings.HasSuffix(name, "-kubepods")
}

// maxKubepodsDepth covers a kubelet with --cgroup-root, as in kind.
const maxKubepodsDepth = 3

// findKubepods returns the parent cgroup of all pods.
func findKubepods(root string) (string, error) {
	level := []string{root}
	for range maxKubepodsDepth {
		var next []string
		for _, parent := range level {
			entries, err := os.ReadDir(parent)
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			if err != nil {
				return "", fmt.Errorf("finding the kubepods cgroup: %w", err)
			}
			for _, e := range entries {
				if !e.IsDir() {
					continue
				}
				path := filepath.Join(parent, e.Name())
				if isKubepods(e.Name()) {
					return path, nil
				}
				next = append(next, path)
			}
		}
		level = next
	}
	return "", fmt.Errorf("no kubepods cgroup below %s", root)
}

type podCgroup struct {
	path string
	id   uint64
}

// scanPods returns the cgroup of each pod by UID, and the directories that
// contain pod cgroups.
func scanPods(kubepods string) (map[string]podCgroup, []string, error) {
	pods := map[string]podCgroup{}
	parents := []string{kubepods}
	entries, err := os.ReadDir(kubepods)
	if err != nil {
		return nil, nil, fmt.Errorf("reading pod cgroups: %w", err)
	}
	for _, e := range entries {
		if _, isPod := podUID(e.Name()); e.IsDir() && !isPod {
			parents = append(parents, filepath.Join(kubepods, e.Name()))
		}
	}
	for _, parent := range parents {
		entries, err := os.ReadDir(parent)
		if err != nil {
			return nil, nil, fmt.Errorf("reading pod cgroups: %w", err)
		}
		for _, e := range entries {
			uid, isPod := podUID(e.Name())
			if !e.IsDir() || !isPod {
				continue
			}
			path := filepath.Join(parent, e.Name())
			id, err := cgroupID(path)
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			if err != nil {
				return nil, nil, err
			}
			pods[uid] = podCgroup{path: path, id: id}
		}
	}
	return pods, parents, nil
}

// cgroupID returns the kernel ID of a cgroup, which is its inode number on
// cgroup v2.
func cgroupID(path string) (uint64, error) {
	var st syscall.Stat_t
	if err := syscall.Stat(path, &st); err != nil {
		return 0, &fs.PathError{Op: "stat", Path: path, Err: err}
	}
	return st.Ino, nil
}

// hasChild reports whether a pod has the cgroup of a container or of its sandbox.
func hasChild(podCgroup string) bool {
	entries, err := os.ReadDir(podCgroup)
	return err == nil && slices.ContainsFunc(entries, fs.DirEntry.IsDir)
}
