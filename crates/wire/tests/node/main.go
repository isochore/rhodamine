//go:build linux

// Command node makes a node for the integration tests of the wire proxy: the real
// eBPF programs, and processes that have their own cgroups and network namespaces.
// It reads requests as JSON from stdin, and it removes everything at the end of stdin.
package main

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
	"google.golang.org/protobuf/proto"

	pb "github.com/isochore/rhodamine/api/proto/v1alpha1"
	"github.com/isochore/rhodamine/pkg/datapath"
	"github.com/isochore/rhodamine/pkg/lattice"
)

type request struct {
	Op   string `json:"op"`
	Name string `json:"name"` // of a process

	Slot, Policy, Flags uint32
	Set                 []byte // PolicySet
	IP                  netip.Addr
	All                 bool // clients
	Sandbox             bool // the containers have their own network stack
	MaxPods             int
	MaxSecrecy          uint8 // of the data in the volumes

	call
}

type call struct {
	FD   int
	UDP  bool
	To   netip.AddrPort
	Port uint16 // local
	Data []byte
}

type reply struct {
	Error  string `json:",omitempty"`
	PID    int
	FD     int
	Data   []byte
	Cgroup uint64
	Netns  string
	IP     string
	Pins   string
}

type process struct {
	pid    int
	netns  string // of the pod
	cgroup uint64 // of the pod
	in     *json.Encoder
	out    *json.Decoder
}

type node struct {
	proxy     int    // the parent process
	home      string // the cgroup of the proxy before the test
	config    datapath.Config
	caps      datapath.Capabilities
	datapath  *datapath.Datapath
	bridge    *netlink.Handle
	index     int
	uplink    netlink.Link // in the network namespace of the proxy
	processes map[string]*process
}

func main() {
	run := serve
	if len(os.Args) > 1 {
		run = application
	}
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "test node:", err)
		os.Exit(1)
	}
}

func serve() (err error) {
	n := &node{proxy: os.Getppid(), processes: map[string]*process{}}
	defer func() { err = errors.Join(err, n.close()) }()
	if err := n.open(); err != nil {
		return err
	}
	in, out := json.NewDecoder(os.Stdin), json.NewEncoder(os.Stdout)
	if err := out.Encode(reply{Pins: n.config.PinPath}); err != nil {
		return err
	}
	for {
		var q request
		if err := in.Decode(&q); errors.Is(err, io.EOF) {
			return nil
		} else if err != nil {
			return err
		}
		r, err := n.do(q)
		if err != nil {
			r.Error = err.Error()
		}
		if err := out.Encode(r); err != nil {
			return err
		}
	}
}

func (n *node) open() (err error) {
	if n.caps, err = datapath.Probe(); err != nil {
		return err
	}
	c := &n.config
	c.Sandboxes = n.caps.Sandboxes()
	if c.NetnsDir, err = os.MkdirTemp("", "wire-*"); err != nil {
		return err
	}
	if c.CgroupRoot, err = os.MkdirTemp("/sys/fs/cgroup", "wire-*"); err != nil {
		return err
	}
	if c.PinPath, err = os.MkdirTemp("/sys/fs/bpf", "wire-*"); err != nil {
		return err
	}
	if c.KubepodsCgroupID, err = makeCgroup(c.CgroupRoot, "kubepods"); err != nil {
		return err
	}
	// In a cluster, the programs see the sockets of the proxy too.
	home, err := os.ReadFile(fmt.Sprintf("/proc/%d/cgroup", n.proxy))
	if err != nil {
		return err
	}
	n.home = filepath.Join("/sys/fs/cgroup", strings.TrimPrefix(strings.TrimSpace(string(home)), "0::"))
	if err := n.moveProxy(c.CgroupRoot); err != nil {
		return err
	}
	if c.HostNetns, err = cookie(); err != nil {
		return err
	}
	c.BlockUnregistered = true
	if err := n.load(64); err != nil {
		return err
	}
	return n.makeBridge()
}

func (n *node) moveProxy(cgroup string) error {
	return os.WriteFile(filepath.Join(cgroup, "cgroup.procs"), []byte(strconv.Itoa(n.proxy)), 0)
}

func (n *node) load(maxPods int) (err error) {
	n.config.MaxPods = maxPods
	if n.datapath != nil {
		if err := n.datapath.Close(); err != nil {
			return err
		}
	}
	n.datapath, err = datapath.Load(n.config, n.caps)
	return err
}

func (n *node) makeBridge() error {
	space, err := n.start("bridge", n.config.CgroupRoot, unix.CLONE_NEWNET)
	if err != nil {
		return err
	}
	if n.bridge, err = handle(space.pid); err != nil {
		return err
	}
	bridge := &netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: "br0", Flags: net.FlagUp}}
	if err := n.bridge.LinkAdd(bridge); err != nil {
		return err
	}
	n.index = bridge.Index
	return n.bridge.LinkSetUp(bridge)
}

func (n *node) close() error {
	var err error
	if n.datapath != nil {
		err = errors.Join(n.datapath.Close(), datapath.Cleanup(n.config.PinPath, n.config.NetnsDir))
	}
	if n.config.NetnsDir != "" {
		err = errors.Join(err, os.RemoveAll(n.config.NetnsDir))
	}
	if n.uplink != nil {
		// The kernel deletes it later than the processes, and then the next test has two routes.
		err = errors.Join(err, netlink.LinkDel(n.uplink))
	}
	root := n.config.CgroupRoot
	if root == "" {
		return err
	}
	if n.home != "" {
		if e := n.moveProxy(n.home); e != nil && !errors.Is(e, unix.ESRCH) {
			return errors.Join(err, e)
		}
	}
	err = errors.Join(err, os.WriteFile(filepath.Join(root, "cgroup.kill"), []byte("1"), 0))
	for range 1000 {
		if removeCgroup(root) == nil {
			return err
		}
		time.Sleep(time.Millisecond) // The kernel ends the processes in the background.
	}
	return errors.Join(err, removeCgroup(root))
}

func (n *node) do(q request) (r reply, err error) {
	switch q.Op {
	case "external":
		return n.connect(q.Name, n.config.CgroupRoot, q.Policy)
	case "pod":
		pod := filepath.Join(n.config.CgroupRoot, "kubepods", "pod-"+q.Name)
		id, err := makeCgroup(filepath.Dir(pod), filepath.Base(pod))
		if err != nil {
			return r, err
		}
		container := filepath.Join(pod, "container")
		if err := os.Mkdir(container, 0o755); err != nil {
			return r, err
		}
		if q.Sandbox {
			r, err = n.sandbox(q.Name, container, q.Policy)
		} else {
			r, err = n.connect(q.Name, container, q.Policy)
		}
		if err == nil {
			r.Cgroup, n.processes[q.Name].cgroup = id, id
		}
		return r, err
	case "hostPod":
		return n.hostPod(q.Name, q.IP)
	case "register":
		p := n.processes[q.Name]
		pods, err := n.datapath.Pods()
		if err != nil {
			return r, err
		}
		if _, known := pods[p.cgroup]; !known {
			n.datapath.Reset(q.Slot)
		}
		isGuest, err := n.datapath.SetGuest(p.netns, p.cgroup)
		if err != nil {
			return r, err
		}
		if isGuest {
			q.Flags |= datapath.Sandbox
		}
		err = n.datapath.SetPod(p.cgroup, datapath.Pod{Slot: q.Slot, Policy: q.Policy, Flags: q.Flags})
		return r, errors.Join(err, n.datapath.SetLocalPeer(q.IP, q.Slot))
	case "limit":
		var limits datapath.Limits
		if q.MaxSecrecy != math.MaxUint8 {
			guard := lattice.Unguarded
			guard.MaxSecrecy = q.MaxSecrecy
			limits.Hidden = datapath.Bounds{Enforce: guard, Audit: lattice.Unguarded, Rule: 2}
		}
		return r, n.datapath.SetLimits(n.processes[q.Name].cgroup, q.Slot, limits)
	case "attach":
		return r, n.datapath.AttachNetns(n.processes[q.Name].netns, q.All)
	case "policy":
		set := &pb.PolicySet{}
		if err := proto.Unmarshal(q.Set, set); err != nil {
			return r, err
		}
		return r, n.datapath.WritePolicy(q.Policy, set)
	case "reload":
		return r, n.load(q.MaxPods)
	default: // a call to a process
		p := n.processes[q.Name]
		if p == nil {
			return r, fmt.Errorf("there is no process %q", q.Name)
		}
		if err := p.in.Encode(q); err != nil {
			return r, err
		}
		err := p.out.Decode(&r)
		return r, err
	}
}

// sandbox starts a pod whose process has a different network stack with the address of the
// pod, as in a virtual machine.
func (n *node) sandbox(name, cgroup string, number uint32) (r reply, err error) {
	runtime := name + " runtime"
	if r, err = n.connect(runtime, cgroup, number); err != nil {
		return r, err
	}
	outer := n.processes[runtime]
	if err := os.Symlink(outer.netns, filepath.Join(n.config.NetnsDir, name)); err != nil {
		return r, err
	}
	// The first call permits sandboxes. Then the kernel stops the runtime until it has a border.
	if err := n.datapath.ReleaseRuntimes(); err != nil {
		return r, err
	}
	if err := outer.in.Encode(request{Op: "tap"}); err != nil {
		return r, err
	}
	done := make(chan error, 1)
	go func() {
		var made reply
		err := outer.out.Decode(&made)
		if made.Error != "" {
			err = errors.New(made.Error)
		}
		done <- err
	}()
	for made := false; !made; {
		if err := n.datapath.ReleaseRuntimes(); err != nil {
			return r, err
		}
		select {
		case err := <-done:
			if err != nil {
				return r, err
			}
			made = true
		case <-time.After(time.Millisecond):
		}
	}
	inner, err := n.start(name, n.config.CgroupRoot, unix.CLONE_NEWNET)
	if err != nil {
		return r, err
	}
	inner.netns = outer.netns
	r.PID = inner.pid
	return r, connectStack(outer.pid, inner.pid)
}

// connectStack gives the address of a pod to a different network stack, and one interface for
// all other hosts. The frames go between the interfaces as with Kata Containers.
func connectStack(outer, inner int) error {
	target, err := netns.GetFromPid(outer)
	if err != nil {
		return err
	}
	defer func() { _ = target.Close() }()
	pod, err := handle(outer)
	if err != nil {
		return err
	}
	defer pod.Close()
	guest, err := handle(inner)
	if err != nil {
		return err
	}
	defer guest.Close()
	eth0, err := pod.LinkByName("eth0")
	if err != nil {
		return err
	}
	addrs, err := pod.AddrList(eth0, netlink.FAMILY_V4)
	if err != nil {
		return err
	}
	own := &netlink.Veth{
		LinkAttrs: netlink.LinkAttrs{Name: "eth0", HardwareAddr: eth0.Attrs().HardwareAddr},
		PeerName:  "guest", PeerNamespace: netlink.NsFd(target),
	}
	if err := guest.LinkAdd(own); err != nil {
		return err
	}
	if err := guest.AddrAdd(own, &netlink.Addr{IPNet: addrs[0].IPNet}); err != nil {
		return err
	}
	peer, err := pod.LinkByName("guest")
	if err != nil {
		return err
	}
	lo, err := guest.LinkByName("lo")
	if err != nil {
		return err
	}
	if err := errors.Join(
		mirror(pod, eth0, peer), mirror(pod, peer, eth0), pod.LinkSetUp(peer), guest.LinkSetUp(lo), guest.LinkSetUp(own),
	); err != nil {
		return err
	}
	_, everyone, err := net.ParseCIDR("0.0.0.0/0")
	if err != nil {
		return err
	}
	return guest.RouteAdd(&netlink.Route{LinkIndex: own.Index, Dst: everyone})
}

// mirror sends each frame that arrives at one interface to a different one.
func mirror(h *netlink.Handle, from, to netlink.Link) error {
	index := from.Attrs().Index
	ingress := &netlink.Ingress{QdiscAttrs: netlink.QdiscAttrs{
		LinkIndex: index, Handle: netlink.MakeHandle(0xffff, 0), Parent: netlink.HANDLE_INGRESS,
	}}
	if err := h.QdiscAdd(ingress); err != nil {
		return err
	}
	return h.FilterAdd(&netlink.MatchAll{
		FilterAttrs: netlink.FilterAttrs{
			LinkIndex: index, Parent: netlink.MakeHandle(0xffff, 0), Priority: 1, Protocol: unix.ETH_P_ALL,
		},
		Actions: []netlink.Action{netlink.NewMirredAction(to.Attrs().Index)},
	})
}

// connect starts a process with an address on the bridge.
func (n *node) connect(name, cgroup string, number uint32) (r reply, err error) {
	p, err := n.start(name, cgroup, unix.CLONE_NEWNET)
	if err != nil {
		return r, err
	}
	target, err := netns.GetFromPid(p.pid)
	if err != nil {
		return r, err
	}
	defer func() { _ = target.Close() }()
	veth := &netlink.Veth{
		LinkAttrs: netlink.LinkAttrs{Name: fmt.Sprintf("veth%d", number), MasterIndex: n.index, Flags: net.FlagUp},
		PeerName:  "eth0", PeerNamespace: netlink.NsFd(target),
	}
	if err := n.bridge.LinkAdd(veth); err != nil {
		return r, err
	}
	h, err := handle(p.pid)
	if err != nil {
		return r, err
	}
	defer h.Close()
	ip := net.IPv4(10, 0, 0, byte(number))
	for _, name := range []string{"lo", "eth0"} {
		l, err := h.LinkByName(name)
		if err != nil {
			return r, err
		}
		if name == "eth0" {
			addr := &netlink.Addr{IPNet: &net.IPNet{IP: ip, Mask: net.CIDRMask(16, 32)}}
			if err := h.AddrAdd(l, addr); err != nil {
				return r, err
			}
		}
		if err := h.LinkSetUp(l); err != nil {
			return r, err
		}
	}
	return reply{PID: p.pid, Netns: p.netns, IP: ip.String()}, nil
}

// hostPod starts a pod in the network namespace of the proxy, and gives that
// namespace an address on the bridge and a route to a pod.
func (n *node) hostPod(name string, to netip.Addr) (r reply, err error) {
	home, err := netns.Get()
	if err != nil {
		return r, err
	}
	defer func() { _ = home.Close() }()
	veth := &netlink.Veth{
		LinkAttrs: netlink.LinkAttrs{Name: "node", MasterIndex: n.index, Flags: net.FlagUp},
		PeerName:  fmt.Sprintf("wire%d", os.Getpid()), PeerNamespace: netlink.NsFd(home),
		// Without an address, udev changes the random one later, and the pod sends to the old one.
		PeerHardwareAddr: net.HardwareAddr{2, 0, 0, 0, 0, 1},
	}
	if err := n.bridge.LinkAdd(veth); err != nil {
		return r, err
	}
	l, err := netlink.LinkByName(veth.PeerName)
	if err != nil {
		return r, err
	}
	n.uplink = l
	one := net.CIDRMask(32, 32)
	ip := net.IPv4(10, 0, 255, 254)
	if err := netlink.AddrAdd(l, &netlink.Addr{IPNet: &net.IPNet{IP: ip, Mask: one}}); err != nil {
		return r, err
	}
	if err := netlink.LinkSetUp(l); err != nil {
		return r, err
	}
	route := &netlink.Route{
		LinkIndex: l.Attrs().Index, Scope: netlink.SCOPE_LINK, Dst: &net.IPNet{IP: to.AsSlice(), Mask: one},
	}
	if err := netlink.RouteAdd(route); err != nil {
		return r, err
	}
	kubepods := filepath.Join(n.config.CgroupRoot, "kubepods")
	if _, err := makeCgroup(kubepods, "pod-"+name); err != nil {
		return r, err
	}
	p, err := n.start(name, filepath.Join(kubepods, "pod-"+name), 0)
	if err != nil {
		return r, err
	}
	return reply{PID: p.pid, IP: ip.String()}, nil
}

func (n *node) start(name, path string, flags uintptr) (*process, error) {
	cgroup, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = cgroup.Close() }()
	cmd := exec.Command("/proc/self/exe", "application")
	cmd.Args[0] = "containerd-shim-test"
	cmd.Stderr = os.Stderr
	cmd.SysProcAttr = &unix.SysProcAttr{
		UseCgroupFD: true, CgroupFD: int(cgroup.Fd()), Cloneflags: flags, Pdeathsig: unix.SIGKILL,
	}
	in, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	p := &process{pid: cmd.Process.Pid, in: json.NewEncoder(in), out: json.NewDecoder(out)}
	p.netns = fmt.Sprintf("/proc/%d/ns/net", p.pid)
	n.processes[name] = p
	return p, nil
}

func handle(pid int) (*netlink.Handle, error) {
	target, err := netns.GetFromPid(pid)
	if err != nil {
		return nil, err
	}
	defer func() { _ = target.Close() }()
	return netlink.NewHandleAt(target)
}

func cookie() (uint64, error) {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return 0, err
	}
	defer func() { _ = unix.Close(fd) }()
	return unix.GetsockoptUint64(fd, unix.SOL_SOCKET, unix.SO_NETNS_COOKIE)
}

func makeCgroup(parent, name string) (uint64, error) {
	path := filepath.Join(parent, name)
	if err := os.Mkdir(path, 0o755); err != nil {
		return 0, err
	}
	var s unix.Stat_t
	err := unix.Stat(path, &s)
	return s.Ino, err
}

func removeCgroup(path string) error {
	entries, err := os.ReadDir(path)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if e.IsDir() {
			if err := removeCgroup(filepath.Join(path, e.Name())); err != nil {
				return err
			}
		}
	}
	return os.Remove(path)
}

// application is the main function of a process in a pod. Its system calls run in its cgroup.
func application() error {
	in, out := json.NewDecoder(os.Stdin), json.NewEncoder(os.Stdout)
	for {
		var q request
		if err := in.Decode(&q); errors.Is(err, io.EOF) {
			return nil
		} else if err != nil {
			return err
		}
		r, err := q.run()
		if err != nil {
			r.Error = err.Error()
		}
		if err := out.Encode(r); err != nil {
			return err
		}
	}
}

func (q request) run() (r reply, err error) {
	switch q.Op {
	case "dial", "listen":
		r.FD, err = q.socket()
		return r, err
	case "capture":
		r.FD, err = capture()
		return r, err
	case "accept":
		r.FD, _, err = unix.Accept4(q.FD, unix.SOCK_CLOEXEC)
		return r, err
	case "write":
		_, err = unix.Write(q.FD, q.Data)
		return r, err
	case "read":
		data := make([]byte, 64<<10)
		n, err := unix.Read(q.FD, data)
		r.Data = data[:max(n, 0)]
		return r, err
	case "close":
		return r, unix.Close(q.FD)
	case "tap":
		r.FD, err = openTap()
		return r, err
	default:
		return r, fmt.Errorf("the operation %q is not known", q.Op)
	}
}

// capture returns a socket with all packets of the network namespace.
func capture() (int, error) {
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_DGRAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return 0, err
	}
	if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUFFORCE, 64<<20); err != nil {
		return 0, err
	}
	all := binary.BigEndian.AppendUint16(nil, unix.ETH_P_ALL)
	return fd, unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: binary.NativeEndian.Uint16(all)})
}

func openTap() (int, error) {
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return 0, err
	}
	r, err := unix.NewIfreq("tap0")
	if err != nil {
		return 0, err
	}
	r.SetUint16(unix.IFF_TAP | unix.IFF_NO_PI)
	return fd, unix.IoctlIfreq(fd, unix.TUNSETIFF, r)
}

func (q request) socket() (int, error) {
	kind := unix.SOCK_STREAM
	if q.UDP {
		kind = unix.SOCK_DGRAM
	}
	fd, err := unix.Socket(unix.AF_INET, kind|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return 0, err
	}
	if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_REUSEADDR, 1); err != nil {
		return 0, err
	}
	if q.Op == "listen" || q.Port != 0 {
		if err := unix.Bind(fd, &unix.SockaddrInet4{Port: int(q.Port)}); err != nil {
			return 0, err
		}
	}
	switch {
	case q.Op == "dial":
		err = unix.Connect(fd, &unix.SockaddrInet4{Addr: q.To.Addr().As4(), Port: int(q.To.Port())})
	case !q.UDP:
		err = unix.Listen(fd, 128)
	}
	return fd, err
}
