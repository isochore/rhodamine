//go:build linux

package agent

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"time"

	"github.com/fsnotify/fsnotify"
	cri "k8s.io/cri-api/pkg/apis/runtime/v1"

	pb "github.com/isochore/rhodamine/api/proto/v1alpha1"
	"github.com/isochore/rhodamine/pkg/datapath"
	"github.com/isochore/rhodamine/pkg/lattice"
)

// scan reads the pods of the node from the cgroups and the container runtime.
func (a *Agent) scan(ctx context.Context, watcher *fsnotify.Watcher) error {
	cgroups, parents, err := scanPods(a.kubepods)
	if err != nil {
		return err
	}
	for _, dir := range parents {
		if err := watcher.Add(dir); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("watching %s: %w", dir, err)
		}
	}
	added := a.mergeCgroups(cgroups, time.Now())
	for _, dir := range added {
		if err := watcher.Add(dir); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("watching %s: %w", dir, err)
		}
	}
	ready, err := a.runtime.ready(ctx)
	if err != nil {
		return err
	}
	var errs []error
	for _, s := range a.changedSandboxes(ready) {
		// One broken sandbox must not stop the registration of the others.
		inspected, err := a.runtime.inspect(ctx, s)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if !inspected.hostNetwork {
			if inspected.nodeNetns, err = datapath.NodeNetns(inspected.netns, "/proc/self/ns/net"); err != nil {
				a.log.Warn("the guards of the pod also apply to its answers to the kubelet",
					"namespace", inspected.namespace, "pod", inspected.name, "error", err)
			}
		}
		if err := a.setSandbox(inspected); err != nil {
			errs = append(errs, err)
		}
	}
	a.reportAgain()
	for uid, d := range a.declassifiers() {
		history, err := a.runtime.history(ctx, uid, d.history)
		if err == nil {
			// The files come after the list, so that they include each container in it.
			history.Made, err = madeContainers(a.opts.KubeletDir, uid)
		}
		if err != nil {
			errs = append(errs, err)
		}
		a.mu.Lock()
		if p := a.registry.pods[uid]; p != nil {
			if err == nil {
				p.history = history
			}
			// The answer can be older than a new container.
			p.known = err == nil && p.starts == d.starts
		}
		a.mu.Unlock()
	}
	return errors.Join(errs...)
}

// setSandbox gives a sandbox to its pod. If the runtime waited for a border, the border then
// belongs to the pod.
func (a *Agent) setSandbox(s sandbox) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	p := a.registry.pods[s.uid]
	if p == nil {
		return nil
	}
	if a.hasSandboxes() && !s.hostNetwork {
		var err error
		if s.border, err = a.datapath.SetGuest(s.netns, p.cgroup.id); err != nil {
			return fmt.Errorf("reading the border of the pod %s/%s: %w", s.namespace, s.name, err)
		}
	}
	if s.border {
		p.volumes = nil // syncVolumes joins their labels
	}
	p.sandbox = s
	return nil
}

// olderPods returns the cgroup IDs of the pods that have a container that runs. A pod
// without one has no connection to keep, and its next container must wait for the guards.
// After a restart of the machine, the runtime still has the containers from before it.
func (a *Agent) olderPods(ctx context.Context) ([]uint64, error) {
	cgroups, _, err := scanPods(a.kubepods)
	if err != nil {
		return nil, err
	}
	containers, err := a.runtime.containers(ctx, "")
	if err != nil {
		return nil, err
	}
	var older []uint64
	for _, c := range containers {
		uid := c.Labels[podUIDLabel]
		if p, ok := cgroups[uid]; ok && c.State == cri.ContainerState_CONTAINER_RUNNING {
			older = append(older, p.id)
			delete(cgroups, uid) // one slot for each pod
		}
	}
	return older, nil
}

// mergeCgroups records new and removed pods, and returns the new directories.
func (a *Agent) mergeCgroups(cgroups map[string]podCgroup, now time.Time) []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	r := &a.registry
	var added []string
	for uid, c := range cgroups {
		p := r.pods[uid]
		if p == nil {
			p = &pod{uid: uid, cgroup: c, seen: now, joined: lattice.Bottom}
			r.pods[uid] = p
			added = append(added, c.path)
			continue
		}
		if p.cgroup.path != c.path || p.cgroup.id != c.id {
			added = append(added, c.path)
		}
		if p.cgroup.id != c.id {
			p.leave()
		}
		p.cgroup, p.gone, p.released = c, time.Time{}, false
	}
	for uid, p := range r.pods {
		if _, ok := cgroups[uid]; !ok && p.gone.IsZero() {
			p.leave()
			p.gone, p.resource, r.dirty = now, nil, true
			if a.wire != nil && a.wire.synced {
				if _, ok := a.wire.sent[p.name()]; !ok {
					a.wire.sent[p.name()] = nil
				}
			}
		}
	}
	return added
}

func (a *Agent) changedSandboxes(ready map[string]*cri.PodSandbox) []*cri.PodSandbox {
	a.mu.Lock()
	defer a.mu.Unlock()
	var changed []*cri.PodSandbox
	for uid, p := range a.registry.pods {
		s := ready[uid]
		p.stopped = s == nil
		if s != nil && p.gone.IsZero() && p.sandbox.id != s.Id {
			changed = append(changed, s)
		}
	}
	return changed
}

type declassifier struct {
	history *pb.ContainerHistory
	starts  uint64
}

// declassifiers returns each pod that needs attestation, by UID.
func (a *Agent) declassifiers() map[string]declassifier {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := map[string]declassifier{}
	for uid, p := range a.registry.pods {
		if p.resource.GetPod().GetBinding() != "" && p.sandbox.id != "" {
			out[uid] = declassifier{history: p.history, starts: p.starts}
		}
	}
	return out
}

// newContainer ends the attestation of the pod with this cgroup until the runtime gives
// its images again. If the path is empty, it does so for all pods. A pod without a binding
// can get one later, so the agent must also ask for its images again.
func (a *Agent) newContainer(ctx context.Context, cgroup string) {
	a.mu.Lock()
	attested := false
	for _, p := range a.registry.pods {
		if cgroup == "" || p.cgroup.path == cgroup {
			attested = attested || p.known
			p.known = false
			p.starts++
		}
	}
	a.mu.Unlock()
	if attested {
		a.reconcile(ctx, time.Now())
	}
}
