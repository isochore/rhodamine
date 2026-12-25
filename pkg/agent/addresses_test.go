//go:build linux

package agent

import (
	"net"
	"slices"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

func addDummy(t *testing.T, name string, addrs ...string) netlink.Link {
	t.Helper()
	link := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: name}}
	if err := netlink.LinkAdd(link); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { netlink.LinkDel(link) }) //nolint:errcheck // the test can delete it first
	if err := netlink.LinkSetUp(link); err != nil {
		t.Fatal(err)
	}
	for _, a := range addrs {
		addAddress(t, link, a)
	}
	return link
}

func addAddress(t *testing.T, link netlink.Link, address string) {
	t.Helper()
	addr, err := netlink.ParseAddr(address)
	if err != nil {
		t.Fatal(err)
	}
	addr.Flags = unix.IFA_F_NODAD
	if err := netlink.AddrAdd(link, addr); err != nil {
		t.Fatal(err)
	}
}

func TestLocalAddresses(t *testing.T) {
	requireRoot(t)
	before, err := localAddresses()
	if err != nil {
		t.Fatal(err)
	}
	// Some CNIs give the same address to the device of each pod.
	first := addDummy(t, "agenttest1", "10.244.9.1/24", "fd00:9::1/64", "fe80::9/64")
	addDummy(t, "agenttest2", "10.244.9.1/32", "fe80::a/64")
	addDummy(t, ipvsDevice, "10.96.0.1/32")
	// The agent of a cloud can add a route for the address of a load balancer.
	for _, route := range []string{"192.0.2.9/32", "192.0.2.128/25"} {
		_, dst, err := net.ParseCIDR(route)
		if err != nil {
			t.Fatal(err)
		}
		if err := netlink.RouteAdd(&netlink.Route{LinkIndex: first.Attrs().Index, Dst: dst, Table: unix.RT_TABLE_LOCAL, Type: unix.RTN_LOCAL, Scope: netlink.SCOPE_HOST}); err != nil {
			t.Fatal(err)
		}
	}
	want := []string{"10.244.9.1", "192.0.2.9", "fd00:9::1"}
	var added []string
	// The kernel adds the route of an IPv6 address after the address.
	for deadline := time.Now().Add(5 * time.Second); !slices.Equal(added, want) && time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		got, err := localAddresses()
		if err != nil {
			t.Fatal(err)
		}
		added = slices.DeleteFunc(got, func(a string) bool { return slices.Contains(before, a) })
	}
	if !slices.Equal(added, want) {
		t.Errorf("localAddresses() has %v after the changes, want %v", added, want)
	}
}
