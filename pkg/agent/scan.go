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

	"github.com/isoyuki/laminar/pkg/datapath"
	"github.com/isoyuki/laminar/pkg/lattice"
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
	older, err := a.olderPods(ctx)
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
		inspected.older = older[inspected.uid]
		if !inspected.hostNetwork {
			if inspected.nodeNetns, err = datapath.NodeNetns(inspected.netns, "/proc/self/ns/net"); err != nil {
				a.log.Warn("the guards of the pod also apply to its answers to the kubelet",
					"namespace", inspected.namespace, "pod", inspected.name, "error", err)
			}
		}
		a.mu.Lock()
		if p := a.registry.pods[inspected.uid]; p != nil {
			p.sandbox = inspected
		}
		a.mu.Unlock()
	}
	for uid, d := range a.declassifiers() {
		images, err := a.runtime.imageDigests(ctx, d.sandbox)
		if err != nil {
			errs = append(errs, err)
		}
		a.mu.Lock()
		// After an error, images is nil and the pod is not attested. The answer can be
		// older than a new container.
		if p := a.registry.pods[uid]; p != nil && p.starts == d.starts {
			p.images = images
		}
		a.mu.Unlock()
	}
	return errors.Join(errs...)
}

// olderPods returns the pods that ran before the kernel had the programs, by UID. They
// had a network, and the first configuration can come late. After that configuration,
// the result is empty.
func (a *Agent) olderPods(ctx context.Context) (map[string]bool, error) {
	a.mu.Lock()
	configured := a.registry.config != nil
	a.mu.Unlock()
	if configured {
		return nil, nil
	}
	containers, err := a.runtime.containers(ctx, "")
	if err != nil {
		return nil, err
	}
	older := map[string]bool{}
	for _, c := range containers {
		if c.State != cri.ContainerState_CONTAINER_CREATED && time.Unix(0, c.CreatedAt).Before(a.datapath.EnforcedSince()) {
			older[c.Labels[podUIDLabel]] = true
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
	sandbox string
	starts  uint64
}

// declassifiers returns each pod that needs attestation, by UID.
func (a *Agent) declassifiers() map[string]declassifier {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := map[string]declassifier{}
	for uid, p := range a.registry.pods {
		if p.resource.GetPod().GetBinding() != "" && p.sandbox.id != "" {
			out[uid] = declassifier{sandbox: p.sandbox.id, starts: p.starts}
		}
	}
	return out
}

// newContainer ends the attestation of the pod with this cgroup until the runtime gives
// its images again. If the path is empty, it does so for all pods. A pod without a binding
// can get one later, so its old images must also go.
func (a *Agent) newContainer(ctx context.Context, cgroup string) {
	a.mu.Lock()
	attested := false
	for _, p := range a.registry.pods {
		if cgroup == "" || p.cgroup.path == cgroup {
			attested = attested || p.images != nil
			p.images = nil
			p.starts++
		}
	}
	a.mu.Unlock()
	if attested {
		a.reconcile(ctx, time.Now())
	}
}
