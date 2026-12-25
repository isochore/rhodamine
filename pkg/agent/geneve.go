//go:build linux

package agent

import (
	"context"
	"fmt"
	"maps"
	"time"

	"github.com/vishvananda/netlink"

	"github.com/isochore/rhodamine/pkg/datapath"
)

// watchLinks tells the loop when a Geneve device appears or disappears. The CNI can
// make its device again at any time.
func (a *Agent) watchLinks(ctx context.Context) error {
	for ctx.Err() == nil {
		if err := a.followLinks(ctx); err != nil {
			return err
		}
	}
	return nil
}

// followLinks returns nil when messages were lost, or when ctx ends.
func (a *Agent) followLinks(ctx context.Context) error {
	done, updates := make(chan struct{}), make(chan netlink.LinkUpdate)
	defer close(done)
	if err := netlink.LinkSubscribeWithOptions(updates, done, netlink.LinkSubscribeOptions{
		ErrorCallback: func(err error) {
			if ctx.Err() == nil {
				a.log.Warn("messages about network devices were lost", "error", err)
			}
		},
	}); err != nil {
		return fmt.Errorf("watching network devices: %w", err)
	}
	// The device can be older than the subscription.
	a.checkLinks()
	for {
		select {
		case <-ctx.Done():
			return nil
		case u, ok := <-updates:
			if !ok {
				return nil
			}
			if _, isGeneve := u.Link.(*netlink.Geneve); isGeneve {
				a.checkLinks()
			}
		}
	}
}

func (a *Agent) checkLinks() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.registry.linksChanged = true
	a.trigger()
}

// syncGeneve writes the keys and attaches the programs to the Geneve device of the
// CNI. Without an attached device, the kernel must not expect that a label can
// travel with a packet, and the controller must know that.
func (a *Agent) syncGeneve() {
	r := &a.registry
	// A node that stopped the use of Geneve continues to read labels, so it needs
	// the keys. A node without tcx cannot use them.
	if a.caps.Tcx {
		if err := a.syncGeneveKeys(); err != nil {
			a.fail("geneve", err)
			return
		}
	}
	use := a.opts.Geneve && a.caps.Tcx
	if !r.linksChanged || (use && len(r.geneveKeys) == 0) {
		return
	}
	index := 0
	if use {
		var err error
		if index, err = geneveDevice(); err != nil {
			a.fail("geneve", err)
			return
		}
	}
	r.linksChanged = false
	if index != 0 && index != r.geneveLink {
		if err := a.datapath.AttachGeneve(index); err != nil {
			a.fail("geneve", err)
			index, r.linksChanged = 0, true
		}
	}
	if index == 0 {
		if err := a.datapath.DetachGeneve(); err != nil {
			a.fail("geneve", err)
			r.linksChanged = true
		}
	}
	if (index != 0) != (r.geneveLink != 0) {
		a.log.Info("the use of Geneve changed", "active", index != 0, "device", index)
		a.endStream()
	}
	r.geneveLink = index
}

func (a *Agent) syncGeneveKeys() error {
	r := &a.registry
	keys := make(map[uint32]datapath.GeneveKey, len(r.config.geneveKeys))
	list := make([]datapath.GeneveKey, 0, len(r.config.geneveKeys))
	for _, k := range r.config.geneveKeys {
		if len(k.Key) != 16 {
			return fmt.Errorf("the key %d has %d bytes", k.Epoch, len(k.Key))
		}
		key := datapath.GeneveKey{Epoch: k.Epoch, Key: [16]byte(k.Key), NotAfter: time.UnixMilli(k.NotAfterUnixMs)}
		keys[k.Epoch], list = key, append(list, key)
	}
	if r.geneveKeys != nil && maps.Equal(r.geneveKeys, keys) {
		return nil
	}
	if err := a.datapath.SetGeneveKeys(list); err != nil {
		return err
	}
	r.geneveKeys = keys
	return nil
}

// geneveDevice returns the index of the Geneve device that accepts metadata for
// each packet, or 0.
func geneveDevice() (int, error) {
	links, err := netlink.LinkList()
	if err != nil {
		return 0, fmt.Errorf("finding the Geneve device: %w", err)
	}
	for _, l := range links {
		if g, ok := l.(*netlink.Geneve); ok && g.FlowBased {
			return g.Index, nil
		}
	}
	return 0, nil
}
