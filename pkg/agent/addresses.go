//go:build linux

package agent

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/isochore/rhodamine/pkg/configstream"
)

// ipvsDevice has the address of each Service if kube-proxy uses IPVS. It gives none of them
// a node port.
const ipvsDevice = "kube-ipvs0"

// watchAddresses reports a change of the addresses of the node. The CNI can add the address
// of its bridge with the first pod.
func (a *Agent) watchAddresses(ctx context.Context) error {
	ticker := time.NewTicker(idleInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			a.checkAddresses()
		}
	}
}

// checkAddresses starts a new stream after a change, because the controller reads the
// addresses only at the start of a stream.
func (a *Agent) checkAddresses() {
	addrs, err := localAddresses()
	if err != nil {
		a.fail("addresses", err)
		return
	}
	reported := addrs[:min(len(addrs), configstream.MaxAddresses)]
	a.mu.Lock()
	defer a.mu.Unlock()
	if slices.Equal(reported, a.addresses) {
		return
	}
	if len(reported) < len(addrs) {
		a.log.Warn("the node has too many addresses, so guards do not apply to a node port at the other ones", "addresses", len(addrs), "reported", len(reported))
	}
	a.addresses = reported
	a.endStream()
}

// localAddresses returns the addresses at which the node accepts a node port. kube-proxy
// uses the local routing table for that, which can also have an address of no device. The
// controller knows the link-local IPv6 block, and each pod can add an address to it.
func localAddresses() ([]string, error) {
	ipvs := 0
	link, err := netlink.LinkByName(ipvsDevice)
	if err == nil {
		ipvs = link.Attrs().Index
	} else if !errors.As(err, new(netlink.LinkNotFoundError)) {
		return nil, fmt.Errorf("finding the device of IPVS: %w", err)
	}
	routes, err := netlink.RouteListFiltered(netlink.FAMILY_ALL, &netlink.Route{Table: unix.RT_TABLE_LOCAL, Type: unix.RTN_LOCAL}, netlink.RT_FILTER_TABLE|netlink.RT_FILTER_TYPE)
	if err != nil {
		return nil, fmt.Errorf("reading the local addresses: %w", err)
	}
	var addrs []netip.Addr
	for _, r := range routes {
		if r.Dst == nil || (ipvs != 0 && r.LinkIndex == ipvs) {
			continue
		}
		ones, bits := r.Dst.Mask.Size()
		addr, ok := netip.AddrFromSlice(r.Dst.IP)
		if ok && ones == bits && !addr.IsLoopback() && (addr.Is4() || !addr.IsLinkLocalUnicast()) {
			addrs = append(addrs, addr)
		}
	}
	slices.SortFunc(addrs, netip.Addr.Compare)
	out := make([]string, 0, len(addrs))
	for _, addr := range slices.Compact(addrs) {
		out = append(out, addr.String())
	}
	return out, nil
}
