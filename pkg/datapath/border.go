//go:build linux

package datapath

import (
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/link"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

const (
	borderPrefix = "border-"

	// guestMark is GUEST_MARK of abi.h. guestTable has the route for packets with this mark.
	guestMark     = 0x6c770001
	guestTable    = 0x6c77
	guestPriority = 0x6c77

	// copiedRoute is added to the metric of a route that the agent copies.
	copiedRoute = 256

	// maxBorder is the number of addresses and interfaces of one sandbox. All sandboxes share
	// the map.
	maxBorder = 64

	// freeDevices is the number of interfaces that the limit for runtimes permits in each first
	// border. The kernel can add some tunnel devices to each network namespace.
	freeDevices = 8

	// forgetInterval is the number of first borders after which the agent removes old entries. A
	// pod gets a new network namespace each time its sandbox starts again.
	forgetInterval = 32
)

// guestPrograms run at the border of a sandbox. They need tcx.
var guestPrograms = []string{
	coreProgFromGuest, coreProgFromNetwork, coreProgFromProxy, coreProgToProxy, coreProgSteerSandbox,
	coreProgIsApproved, coreProgHoldAddress, coreProgHoldTap, coreProgRefuseGvisor,
}

// borderHooks run for each socket of the node. They are thus not attached before the first border.
var borderHooks = []string{coreProgGuestConnect, coreProgVsockConnect, coreProgPacketOption, coreProgHoldSocket}

// errLate tells that a guest has a device that is older than its border.
var errLate = errors.New("the sandbox used the network before its border existed")

// Sandboxes reports whether the kernel can apply a policy set to a pod whose containers have
// their own network stack. The stop of a runtime must not depend on a hook that the kernel skips.
func (c Capabilities) Sandboxes() bool { return c.Hooks != HooksNone && !c.SkipsHooks && c.Tcx }

// makeBorder attaches the programs to each interface in the network namespace of a stopped
// runtime. No frame of the guest passes before SetGuest. After an error, the runtime waits for
// the next call: a neighbor can cause one, for example with router advertisements.
func (d *Datapath) makeBorder(path string, h coreHeld) error {
	var open uint32
	if err := d.core.Maps[coreMapOpenBorders].Lookup(h.Netns, &open); !errors.Is(err, ebpf.ErrKeyNotExist) {
		return err // The guest used the network without a border.
	}
	earlier, err := d.borders(h.Netns)
	if err != nil {
		return err
	}
	if len(earlier) == 0 {
		d.made++
	}
	err = inNetns(path, func() error {
		if len(earlier) == 0 {
			if err := checkUnused(); err != nil {
				return err
			}
		}
		entries, devices, err := findGuest(h)
		if err != nil {
			return err
		}
		all := maps.Clone(entries)
		maps.Copy(all, earlier)
		if len(all) > maxBorder {
			return fmt.Errorf("the sandbox has more than %d addresses and interfaces", maxBorder)
		}
		start := time.Now()
		hasIPv6 := false
		for key, b := range entries {
			hasIPv6 = hasIPv6 || (key.Ifindex == 0 && key.Addr.netip().Is6())
			old, ok := earlier[key]
			b.CgroupId, b.Kept = old.CgroupId, max(b.Kept, old.Kept)
			if ok && b == old {
				continue
			}
			if key.Ifindex != 0 && b.Kept != old.Kept { // The runtime does not stop again at this interface.
				entries[key] = b
				continue
			}
			if err := d.put(d.core.Maps[coreMapBorders], key, b); err != nil {
				return err
			}
		}
		if err := transact(d.pinPath, func(t *transaction) error {
			if err := d.attachBorderHooks(t); err != nil {
				return err
			}
			for _, index := range devices {
				if err := d.attachBorder(t, h.Netns, index); err != nil {
					return err
				}
			}
			return d.steerSandbox(t, h.Netns)
		}); err != nil {
			return err
		}
		if err := routeToProxy(hasIPv6); err != nil {
			return err
		}
		if h.Kind == uint32(coreHoldKindHOLD_ADDRESS) {
			if err := keepAddresses(int(h.Object)); err != nil {
				return err
			}
			key := coreBorderKey{Netns: h.Netns, Ifindex: uint32(h.Object)}
			if err := d.put(d.core.Maps[coreMapBorders], key, entries[key]); err != nil {
				return err
			}
		}
		if len(earlier) == 0 {
			d.first += time.Since(start) * time.Duration(min(len(devices), freeDevices)) / time.Duration(len(devices))
		}
		return nil
	})
	if errors.Is(err, errLate) { // The guest uses the network already, so the next call lets the runtime continue.
		err = errors.Join(err, d.openBorder(h.Netns, path))
	}
	if err != nil {
		return fmt.Errorf("making the border: %w", err)
	}
	return nil
}

func isTap(l netlink.Link) bool { return l.Type() == "tuntap" || l.Type() == "tun" }

// findGuest returns the entries for the present network namespace, and its interfaces. The
// tap devices belong to the guest.
func findGuest(h coreHeld) (map[coreBorderKey]coreBorder, []int, error) {
	links, err := complete(netlink.LinkList)
	if err != nil {
		return nil, nil, fmt.Errorf("listing the interfaces: %w", err)
	}
	addrs, err := addresses(nil, netlink.FAMILY_ALL)
	if err != nil {
		return nil, nil, fmt.Errorf("listing the addresses: %w", err)
	}
	entries := map[coreBorderKey]coreBorder{}
	owners := map[int]coreBorder{}
	for _, l := range links {
		if isTap(l) {
			continue
		}
		index := l.Attrs().Index
		b := coreBorder{Ifindex: uint32(index), Tap: uint8(toUint32(h.Kind == uint32(coreHoldKindHOLD_TAP)))}
		b.Kept = uint8(toUint32(h.Kind == uint32(coreHoldKindHOLD_ADDRESS) && h.Object == uint64(index)))
		copy(b.Mac[:], l.Attrs().HardwareAddr)
		entries[coreBorderKey{Netns: h.Netns, Ifindex: b.Ifindex}] = b
		owners[index] = b
	}
	for _, a := range addrs {
		ip, ok := netip.AddrFromSlice(a.IP)
		if b, owned := owners[a.LinkIndex]; ok && owned && ip.Unmap().IsGlobalUnicast() {
			entries[coreBorderKey{Netns: h.Netns, Addr: newAddr(ip.Unmap())}] = b
		}
	}
	return entries, slices.Collect(maps.Keys(owners)), nil
}

// checkUnused returns an error if a runtime prepared the present network namespace before it
// stopped the first time. The packet socket can also be of a DHCP client, which closes it later.
func checkUnused() error {
	sockets, err := os.ReadFile("/proc/thread-self/net/packet")
	if err != nil {
		return err
	}
	links, err := complete(netlink.LinkList)
	if err != nil {
		return fmt.Errorf("listing the interfaces: %w", err)
	}
	if slices.ContainsFunc(links, isTap) {
		return errLate
	}
	if strings.Count(string(sockets), "\n") > 1 { // The first line is the title.
		return errors.New("a packet socket is older than the border")
	}
	return nil
}

func (d *Datapath) attachBorderHooks(t *transaction) error {
	if d.guards {
		return nil
	}
	if err := d.attachHooks(t, borderHooks); err != nil {
		return err
	}
	d.guards = true
	return nil
}

func borderPin(netns uint64, rest string) string {
	return fmt.Sprintf("%s%d-%s", borderPrefix, netns, rest)
}

func (d *Datapath) attachBorder(t *transaction, netns uint64, index int) error {
	hooks := map[string]ebpf.AttachType{coreProgFromNetwork: ebpf.AttachTCXIngress, coreProgFromGuest: ebpf.AttachTCXEgress}
	if index == loopbackIndex {
		hooks = map[string]ebpf.AttachType{coreProgToProxy: ebpf.AttachTCXIngress, coreProgFromProxy: ebpf.AttachTCXEgress}
	}
	for name, at := range hooks {
		p := d.core.Programs[name]
		if err := t.apply(attachment{
			name: borderPin(netns, fmt.Sprintf("%d-%s", index, name)), program: p,
			attach: func() (link.Link, error) {
				return link.AttachTCX(link.TCXOptions{Interface: index, Program: p, Attach: at, Anchor: link.Head()})
			},
			inPlace: func(i *link.Info) bool { return tcxDevice(i) == index },
		}); err != nil {
			return err
		}
	}
	return nil
}

// steerSandbox attaches the program that selects the sockets of the wire proxy to the
// present network namespace.
func (d *Datapath) steerSandbox(t *transaction, netns uint64) error {
	space, err := os.Open("/proc/thread-self/ns/net")
	if err != nil {
		return err
	}
	defer func() { _ = space.Close() }()
	p := d.core.Programs[coreProgSteerSandbox]
	return t.apply(attachment{
		name: borderPin(netns, coreProgSteerSandbox), program: p,
		attach:  func() (link.Link, error) { return link.AttachNetNs(int(space.Fd()), p) },
		inPlace: func(i *link.Info) bool { return !isDetached(i) },
	})
}

// isDetached reports whether the target of a link of a border is gone.
func isDetached(i *link.Info) bool {
	return tcxDevice(i) == 0 && (i.NetNs() == nil || i.NetNs().NetnsInode == 0)
}

// keepAddresses adds each IPv4 address of an interface again with a different length, and
// copies the routes to its networks. gVisor removes the addresses, and the kernel removes
// the routes to their networks, and all IPv4 routes and neighbors together with the last
// address. The host stack needs them for the next hop of a packet.
func keepAddresses(index int) error {
	l, err := netlink.LinkByIndex(index)
	if err != nil {
		return fmt.Errorf("reading the interface %d: %w", index, err)
	}
	addrs, err := addresses(l, netlink.FAMILY_V4)
	if err != nil {
		return fmt.Errorf("listing the addresses of %s: %w", l.Attrs().Name, err)
	}
	for _, a := range addrs {
		length := 32
		if ones, _ := a.Mask.Size(); ones == length {
			length--
		}
		if err := addAddress(l, a.IP, length); err != nil {
			return err
		}
	}
	routes, err := complete(func() ([]netlink.Route, error) { return netlink.RouteList(l, netlink.FAMILY_ALL) })
	if err != nil {
		return fmt.Errorf("listing the routes of %s: %w", l.Attrs().Name, err)
	}
	for _, r := range routes {
		if r.Protocol != unix.RTPROT_KERNEL {
			continue
		}
		r.Protocol, r.Src = unix.RTPROT_STATIC, nil
		r.Priority += copiedRoute
		if err := netlink.RouteReplace(&r); err != nil {
			return fmt.Errorf("copying the route to %s: %w", r.Dst, err)
		}
	}
	return nil
}

func addresses(l netlink.Link, family int) ([]netlink.Addr, error) {
	return complete(func() ([]netlink.Addr, error) { return netlink.AddrList(l, family) })
}

func addAddress(l netlink.Link, ip net.IP, length int) error {
	size := 8 * net.IPv6len
	if ip.To4() != nil {
		size = 8 * net.IPv4len
	}
	err := netlink.AddrAdd(l, &netlink.Addr{
		IPNet: &net.IPNet{IP: ip, Mask: net.CIDRMask(length, size)}, Flags: unix.IFA_F_NODAD | unix.IFA_F_NOPREFIXROUTE,
	})
	if err != nil && !errors.Is(err, unix.EEXIST) {
		return fmt.Errorf("adding the address %s to %s: %w", ip, l.Attrs().Name, err)
	}
	return nil
}

// restoreAddresses adds the addresses that gVisor removed. The host stack answers ARP and
// neighbor discovery for them, and the wire proxy connects from them.
func (d *Datapath) restoreAddresses(path string, netns uint64) error {
	entries, err := d.borders(netns)
	if err != nil {
		return err
	}
	return inNetns(path, func() error {
		for key, b := range entries {
			if key.Ifindex != 0 || b.Tap != 0 {
				continue
			}
			l, err := netlink.LinkByIndex(int(b.Ifindex))
			if err != nil {
				return fmt.Errorf("reading the interface %d: %w", b.Ifindex, err)
			}
			present, err := addresses(l, netlink.FAMILY_ALL)
			if err != nil {
				return fmt.Errorf("listing the addresses of %s: %w", l.Attrs().Name, err)
			}
			ip := key.Addr.netip()
			if slices.ContainsFunc(present, func(a netlink.Addr) bool { return a.IP.Equal(ip.AsSlice()) }) {
				continue
			}
			if err := addAddress(l, ip.AsSlice(), ip.BitLen()); err != nil {
				return err
			}
		}
		return nil
	})
}

// routeToProxy gives the packets with the mark GUEST_MARK to the local host.
func routeToProxy(hasIPv6 bool) error {
	if err := setSysctl("net/ipv4/conf/lo/accept_local", "1"); err != nil {
		return err
	}
	all := map[int]string{netlink.FAMILY_V4: "0.0.0.0/0"}
	if hasIPv6 {
		all[netlink.FAMILY_V6] = "::/0"
	}
	for family, prefix := range all {
		r := netlink.NewRule()
		r.Family, r.Mark, r.Table, r.Priority = family, guestMark, guestTable, guestPriority
		if err := netlink.RuleAdd(r); err != nil && !errors.Is(err, unix.EEXIST) {
			return fmt.Errorf("adding the rule for %s: %w", prefix, err)
		}
		_, dst, err := net.ParseCIDR(prefix)
		if err != nil {
			return err
		}
		if err := netlink.RouteReplace(&netlink.Route{
			LinkIndex: loopbackIndex, Table: guestTable, Dst: dst, Type: unix.RTN_LOCAL, Scope: unix.RT_SCOPE_HOST,
		}); err != nil {
			return fmt.Errorf("adding the route for %s: %w", prefix, err)
		}
	}
	return nil
}

// borders returns the entries of a network namespace.
func (d *Datapath) borders(netns uint64) (map[coreBorderKey]coreBorder, error) {
	found := map[coreBorderKey]coreBorder{}
	_, err := matches(d.core.Maps[coreMapBorders], func(k *coreBorderKey, b *coreBorder) bool {
		if k.Netns == netns {
			found[*k] = *b
		}
		return false
	})
	return found, err
}

// SetGuest gives the border of a network namespace to a pod. It returns false if the
// network namespace has no border. A pod with a border needs the flag Sandbox.
func (d *Datapath) SetGuest(path string, cgroupID uint64) (bool, error) {
	netns, err := NetnsCookie(path)
	if err != nil {
		return false, err
	}
	entries, err := d.borders(netns)
	if err != nil {
		return false, err
	}
	for key, b := range entries {
		if b.CgroupId == cgroupID {
			continue
		}
		if b.CgroupId != 0 {
			return false, fmt.Errorf("the network namespace %s of pod %d belongs to pod %d", path, cgroupID, b.CgroupId)
		}
		b.CgroupId = cgroupID
		if err := d.put(d.core.Maps[coreMapBorders], key, b); err != nil {
			return false, fmt.Errorf("writing the border of pod %d: %w", cgroupID, err)
		}
	}
	return len(entries) > 0, nil
}

// forgetBorders removes the entries of the network namespaces that are gone.
func (d *Datapath) forgetBorders() error {
	d.made = 0
	pins, err := filepath.Glob(filepath.Join(d.pinPath, linkDir, borderPrefix+"*"))
	if err != nil {
		return err
	}
	alive := map[uint64]bool{}
	for _, pin := range pins {
		l, err := link.LoadPinnedLink(pin, nil)
		if err != nil {
			return fmt.Errorf("opening the link %s: %w", pin, err)
		}
		info, err := l.Info()
		if err := errors.Join(err, l.Close()); err != nil {
			return fmt.Errorf("reading the link %s: %w", pin, err)
		}
		if isDetached(info) {
			err = os.Remove(pin)
		} else {
			var netns uint64
			netns, err = strconv.ParseUint(strings.Split(filepath.Base(pin), "-")[1], 10, 64)
			alive[netns] = true
		}
		if err != nil {
			return err
		}
	}
	d.settled = false
	if err := deleteMatches(d.core.Maps[coreMapBorders], func(k *coreBorderKey, _ *coreBorder) bool { return !alive[k.Netns] }); err != nil {
		return err
	}
	open, err := matches(d.core.Maps[coreMapOpenBorders], func(*uint64, *uint32) bool { return true })
	if err != nil || len(open) == 0 {
		return err
	}
	paths, err := netnsPaths(d.netnsDir)
	if err != nil {
		return err
	}
	return deleteKeys(d.core.Maps[coreMapOpenBorders], slices.DeleteFunc(open, func(netns uint64) bool { return paths[netns] != "" }))
}

// openBorder ends the border of a guest that continues to run. Its frames then pass as if
// the agent did not exist. path can be empty if the network namespace is not known.
func (d *Datapath) openBorder(netns uint64, path string) error {
	entries, err := d.borders(netns)
	if err != nil {
		return err
	}
	d.settled = false
	return openBorder(d.pinPath, d.core.Maps, netns, path, entries)
}

func openBorder(pinPath string, m map[string]*ebpf.Map, netns uint64, path string, entries map[coreBorderKey]coreBorder) error {
	// The filter of a packet socket stays, and it needs this entry.
	if err := m[coreMapOpenBorders].Put(netns, uint32(1)); err != nil {
		return fmt.Errorf("opening the border %d: %w", netns, err)
	}
	pins, err := filepath.Glob(filepath.Join(pinPath, linkDir, borderPin(netns, "*")))
	for _, pin := range pins {
		if e := os.Remove(pin); !errors.Is(e, fs.ErrNotExist) {
			err = errors.Join(err, e)
		}
	}
	err = errors.Join(err, deleteKeys(m[coreMapBorders], slices.Collect(maps.Keys(entries))))
	if path != "" {
		err = errors.Join(err, inNetns(path, func() error { return removeAddresses(entries) }))
	}
	if err != nil {
		return fmt.Errorf("opening the border %d: %w", netns, err)
	}
	return nil
}

// removeAddresses removes the addresses that keepAddresses and restoreAddresses added. The
// host stack must not answer the connections of the guest.
func removeAddresses(entries map[coreBorderKey]coreBorder) error {
	var errs []error
	for key, b := range entries {
		if key.Ifindex == 0 || b.Tap != 0 {
			continue
		}
		l, err := netlink.LinkByIndex(int(b.Ifindex))
		if err != nil {
			errs = append(errs, err)
			continue
		}
		addrs, err := addresses(l, netlink.FAMILY_ALL)
		errs = append(errs, err)
		for _, a := range addrs {
			ones, size := a.Mask.Size()
			if a.Flags&unix.IFA_F_NOPREFIXROUTE != 0 && ones >= size-1 {
				errs = append(errs, netlink.AddrDel(l, &a))
			}
		}
	}
	return errors.Join(errs...)
}

// openAll ends all borders.
func openAll(pinPath, netnsDir string, m map[string]*ebpf.Map) error {
	entries := map[uint64]map[coreBorderKey]coreBorder{}
	if _, err := matches(m[coreMapBorders], func(k *coreBorderKey, b *coreBorder) bool {
		if entries[k.Netns] == nil {
			entries[k.Netns] = map[coreBorderKey]coreBorder{}
		}
		entries[k.Netns][*k] = *b
		return false
	}); err != nil || len(entries) == 0 {
		return err
	}
	paths, err := netnsPaths(netnsDir)
	errs := []error{err}
	for netns, e := range entries {
		errs = append(errs, openBorder(pinPath, m, netns, paths[netns], e))
	}
	return errors.Join(errs...)
}

// netnsPaths returns the files in dir by the cookie of their network namespace.
func netnsPaths(dir string) (map[uint64]string, error) {
	files, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	paths := map[uint64]string{}
	for _, f := range files {
		path := filepath.Join(dir, f.Name())
		// The runtime can remove the network namespace at any time, and its file stays for some time.
		if netns, err := NetnsCookie(path); err == nil {
			paths[netns] = path
		}
	}
	return paths, nil
}

// blockGuests stops the frames of all guests. Only one program decides about a frame, so an
// old and a new program cannot raise the labels in both maps while the labels move.
func (d *Datapath) blockGuests(t *transaction, earlier map[string]*link.Info) error {
	block, err := ebpf.NewProgram(&ebpf.ProgramSpec{
		Type: ebpf.SchedCLS, License: "GPL",
		Instructions: asm.Instructions{asm.Mov.Imm(asm.R0, 2), asm.Return()}, // TC_ACT_SHOT
	})
	if err != nil {
		return fmt.Errorf("blocking the guests: %w", err)
	}
	t.finally(block.Close)
	return t.updateBorders(earlier, func(name string) *ebpf.Program {
		if name == coreProgFromNetwork || name == coreProgFromGuest {
			return block
		}
		return nil
	})
}

// updateBorders gives the borders of the earlier agent the new programs.
func (d *Datapath) updateBorders(t *transaction, earlier map[string]*link.Info) error {
	return t.updateBorders(earlier, func(name string) *ebpf.Program { return d.core.Programs[name] })
}

func (t *transaction) updateBorders(earlier map[string]*link.Info, program func(name string) *ebpf.Program) error {
	for name, info := range earlier {
		if !strings.HasPrefix(name, borderPrefix) || isDetached(info) {
			continue
		}
		p := program(name[strings.LastIndexByte(name, '-')+1:])
		if p == nil {
			continue
		}
		l, err := link.LoadPinnedLink(filepath.Join(t.dir, linkDir, name), nil)
		if err != nil {
			return fmt.Errorf("opening the link %s: %w", name, err)
		}
		t.finally(l.Close)
		t.links[name] = true
		if err := t.update(attachment{name: name, program: p}, l, info.Program); err != nil {
			return err
		}
	}
	return nil
}
