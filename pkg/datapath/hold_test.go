//go:build linux

package datapath

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// step returns a call that stops the runtime of a sandbox.
func step(t *testing.T, p *pod, kind string) Call {
	t.Helper()
	if kind == tapDevice {
		return Call{Op: "tap", Path: "tap0"}
	}
	return Call{Op: "remove addresses", Interface: uint32(linkAt(t, p.netns, "eth0").Attrs().Index)}
}

func (p *process) isStopped(t *testing.T) bool {
	t.Helper()
	status, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", p.pid))
	if err != nil {
		t.Fatal(err)
	}
	return bytes.Contains(status, []byte("State:\tT"))
}

// stopped starts a call that stops the process.
func (p *process) stopped(t *testing.T, c Call) <-chan Result {
	t.Helper()
	done := make(chan Result, 1)
	go func() { done <- p.do(c) }()
	eventually(t, "the stop", func() bool { return p.isStopped(t) })
	select {
	case r := <-done:
		t.Fatalf("%s = %v before the end of the stop", c.Op, r.err())
	case <-time.After(silence):
	}
	return done
}

// release lets a call end, as the agent does. The programs of two agents can each stop it.
func (n *node) release(t *testing.T, done <-chan Result) {
	t.Helper()
	for range 20 {
		if err := n.ReleaseRuntimes(); err != nil {
			t.Fatalf("ReleaseRuntimes() = %v", err)
		}
		select {
		case r := <-done:
			if err := r.err(); err != nil {
				t.Fatalf("the call after the stop = %v", err)
			}
			return
		case <-time.After(silence / 2):
		}
	}
	t.Fatal("the runtime waits after 20 calls of ReleaseRuntimes")
}

func (n *node) hasBorder(t *testing.T, netns string) bool {
	t.Helper()
	entries, err := n.borders(netnsCookie(t, netns))
	if err != nil {
		t.Fatal(err)
	}
	return len(entries) > 0
}

func (n *node) heldProcesses(t *testing.T) int {
	t.Helper()
	held, err := readHeld(n.core.Maps[coreMapHeld])
	if err != nil {
		t.Fatal(err)
	}
	return len(held)
}

// A fault of the agent, or its removal, must not leave a stopped runtime.
func TestStoppedRuntime(t *testing.T) {
	for _, kind := range []string{packetSocket, tapDevice} {
		for _, tt := range []struct {
			name   string
			end    func(t *testing.T, n *node)
			border bool
		}{
			{"release", func(*testing.T, *node) {}, true},
			{"new agent", func(t *testing.T, n *node) { n.load(t) }, true},
			{"new agent after a rollback", func(t *testing.T, n *node) { n.rollback(t); n.load(t) }, true},
			{"new agent after the last step of the earlier one", func(t *testing.T, n *node) {
				held, err := readHeld(n.core.Maps[coreMapHeld])
				if err != nil {
					t.Fatal(err)
				}
				for key, h := range held {
					pods := func() (map[uint64]string, error) { return netnsPaths(n.cfg.NetnsDir) }
					if err := n.prepare(&nodeProcess{id: int(key.Process), thread: int(key.Thread)}, h, pods); err != nil {
						t.Fatal(err)
					}
					h.Passes = 1
					if err := n.core.Maps[coreMapHeld].Put(key, h); err != nil {
						t.Fatal(err)
					}
				}
				n.load(t)
			}, true},
			{"new agent without sandboxes", func(t *testing.T, n *node) { n.cfg.Sandboxes = false; n.load(t) }, false},
			{"removal", func(t *testing.T, n *node) {
				if err := Cleanup(n.cfg.PinPath, n.cfg.NetnsDir); err != nil {
					t.Fatal(err)
				}
			}, false},
		} {
			t.Run(kind+"/"+tt.name, func(t *testing.T) {
				n := newGuestNode(t, kind)
				p := n.pod(t, "guest", "burstable")
				runtime := n.starter(t, p)
				done := runtime.stopped(t, step(t, p, kind))
				tt.end(t, n)
				if tt.name != "removal" {
					n.release(t, done)
				} else if err := (<-done).err(); err != nil {
					t.Errorf("the call after the stop = %v", err)
				}
				if got := n.hasBorder(t, p.netns); got != tt.border {
					t.Errorf("the pod has a border: %t, want %t", got, tt.border)
				}
			})
		}
	}
}

// resume sends SIGCONT to a process without an end, as a pod with hostPID can.
func resume(t *testing.T, p *process) {
	t.Helper()
	ctx, stop := context.WithCancel(t.Context())
	var group sync.WaitGroup
	for range 4 {
		group.Go(func() {
			for ctx.Err() == nil {
				_ = unix.Kill(p.pid, unix.SIGCONT)
			}
		})
	}
	t.Cleanup(func() { stop(); group.Wait() })
}

// A pod can change a long list all the time, and the agent holds a lock during the list.
func TestIncompleteList(t *testing.T) {
	start := time.Now()
	if _, err := complete(func() ([]int, error) {
		time.Sleep(holdShare / 4)
		return nil, netlink.ErrDumpInterrupted
	}); !errors.Is(err, netlink.ErrDumpInterrupted) {
		t.Errorf("complete() = %v, want %v", err, netlink.ErrDumpInterrupted)
	}
	if used := time.Since(start); used > 2*holdShare {
		t.Errorf("complete() needs %s, want at most %s", used, 2*holdShare)
	}
}

// A neighbor can change the addresses of a new sandbox all the time with router advertisements.
// This must not start the sandbox without a border.
func TestBorderDuringChanges(t *testing.T) {
	n := newGuestNode(t, packetSocket)
	p := n.pod(t, "guest", "burstable")
	h, lo := handleAt(t, p.netns), linkAt(t, p.netns, "lo")
	address := func(i int) *netlink.Addr { // Such an address needs no entry in the border.
		return &netlink.Addr{IPNet: ipNet(netip.PrefixFrom(netip.AddrFrom4([4]byte{169, 254, byte(i >> 8), byte(i)}), 32))}
	}
	for i := range 4000 {
		if err := h.AddrAdd(lo, address(i)); err != nil {
			t.Fatal(err)
		}
	}
	done := n.starter(t, p).stopped(t, step(t, p, packetSocket))
	ctx, stop := context.WithCancel(t.Context())
	var group sync.WaitGroup
	for i := range 4 {
		h := handleAt(t, p.netns)
		group.Go(func() {
			for ctx.Err() == nil {
				if err := errors.Join(h.AddrDel(lo, address(i)), h.AddrAdd(lo, address(i))); err != nil {
					t.Error(err)
					return
				}
			}
		})
	}
	err := n.ReleaseRuntimes()
	if err != nil && !errors.Is(err, netlink.ErrDumpInterrupted) {
		t.Errorf("ReleaseRuntimes() = %v, want %v", err, netlink.ErrDumpInterrupted)
	}
	t.Logf("the call during the changes = %v", err)
	stop()
	group.Wait()
	n.release(t, done)
	if !n.hasBorder(t, p.netns) {
		t.Error("the pod has no border")
	}
}

// Only the agent can let a runtime continue. A pod with hostPID can send SIGCONT too.
func TestContinuedRuntime(t *testing.T) {
	for _, kind := range []string{packetSocket, tapDevice} {
		t.Run(kind, func(t *testing.T) {
			n := newGuestNode(t, kind)
			p := n.pod(t, "guest", "burstable")
			runtime := n.starter(t, p)
			resume(t, runtime)
			run := func(c Call) {
				t.Helper()
				done := make(chan Result, 1)
				go func() { done <- runtime.do(c) }()
				select {
				case r := <-done:
					t.Fatalf("%s = %v before the release", c.Op, r.err())
				case <-time.After(silence):
				}
				n.release(t, done)
			}
			run(step(t, p, kind))
			if !n.hasBorder(t, p.netns) {
				t.Fatal("the pod has no border")
			}
			if kind == tapDevice {
				run(Call{Op: "tap", Path: "tap1"}) // It can be for an interface that is new.
				return
			}
			addrs, err := handleAt(t, p.netns).AddrList(linkAt(t, p.netns, "eth0"), netlink.FAMILY_V4)
			if err != nil || len(addrs) == 0 {
				t.Errorf("the runtime removed the addresses before the agent kept them: %v, %v", addrs, err)
			}
			s := runtime.socket(t, unix.AF_PACKET, unix.SOCK_RAW, 0)
			run(Call{Op: "bind", FD: s.fd, Family: unix.AF_PACKET, Interface: uint32(linkAt(t, p.netns, "eth0").Attrs().Index)})
			remove := Call{Op: "setsockopt", FD: s.fd, Family: unix.SOL_SOCKET, Type: unix.SO_DETACH_FILTER}
			if err := runtime.do(remove).err(); !errors.Is(err, unix.EPERM) {
				t.Errorf("removing the filter of the packet socket = %v, want EPERM", err)
			}
		})
	}
}

// A pod can make events without an end. The other work for the pods of the node needs the
// lock that the agent holds during each call.
func TestShareOfRuntimes(t *testing.T) {
	n := newGuestNode(t, tapDevice)
	p := n.pod(t, "guest", "burstable")
	runtime := n.starter(t, p)
	runtime.stopped(t, step(t, p, tapDevice))
	resume(t, runtime)
	for _, pass := range []time.Duration{holdShare / 20, 3 * holdShare} {
		ctx, cancel := context.WithCancel(t.Context())
		time.AfterFunc(2*time.Second, func() {
			defer cancel()
			var beat uint64
			now, err := bootTime()
			if err := errors.Join(err, n.core.Variables[coreVarAgentBeat].Get(&beat)); err != nil {
				t.Error(err)
			} else if age := now - time.Duration(beat); age > 3*holdInterval/2 {
				t.Errorf("no new sandbox can start during the wait after a call of %s: the last sign of life is %s old", pass, age)
			}
		})
		var inside time.Duration
		if err := n.WatchRuntimes(ctx, func() {
			if ctx.Err() == nil {
				time.Sleep(pass)
				n.used = pass
				inside += pass // A slow computer can need more, and then permits fewer calls.
			}
		}); err != nil {
			t.Fatal(err)
		}
		if inside > 4*holdShare {
			t.Errorf("the calls of %s needed %s of 2 seconds, want at most %s", pass, inside, 4*holdShare)
		}
		n.ended = false
	}
	if err := n.ReleaseRuntimes(); err != nil {
		t.Errorf("ReleaseRuntimes() = %v", err)
	}
}

func TestStartOfManySandboxes(t *testing.T) {
	n := newGuestNode(t, tapDevice)
	var calls []<-chan Result
	for i := range 20 {
		p := n.pod(t, fmt.Sprintf("guest%d", i), "burstable")
		calls = append(calls, n.starter(t, p).stopped(t, step(t, p, tapDevice)))
	}
	ctx, cancel := context.WithCancel(t.Context())
	start := time.Now()
	var all, inside, longest time.Duration
	go func() {
		for _, call := range calls {
			if err := (<-call).err(); err != nil {
				t.Errorf("the call after the stop = %v", err)
			}
		}
		all = time.Since(start)
		cancel()
	}()
	if err := n.WatchRuntimes(ctx, func() {
		if ctx.Err() != nil {
			return
		}
		if err := n.ReleaseRuntimes(); err != nil {
			t.Errorf("ReleaseRuntimes() = %v", err)
		}
		inside, longest = inside+n.used, max(longest, n.used)
	}); err != nil {
		t.Fatal(err)
	}
	// A call can start the last border just before the end of its time.
	if most := 2*holdShare + inside/4; longest > most {
		t.Errorf("one call needed %s, want at most %s", longest, most)
	}
	if all-inside > holdInterval {
		t.Errorf("the start needed %s, but the calls only %s", all, inside)
	}
}

// A process with hostPID can make network namespaces without an end, and a pod can make
// interfaces before the first border.
func TestLimitOfRuntimes(t *testing.T) {
	n := newGuestNode(t, tapDevice)
	p, large, other := n.pod(t, "guest", "burstable"), n.pod(t, "large", "burstable"), n.pod(t, "other", "burstable")
	if err := os.Remove(filepath.Join(n.cfg.NetnsDir, "other")); err != nil {
		t.Fatal(err)
	}
	for i := range 5 * freeDevices {
		if err := handleAt(t, large.netns).LinkAdd(&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: fmt.Sprintf("dummy%d", i)}}); err != nil {
			t.Fatal(err)
		}
	}
	for i, tt := range []struct {
		name string
		pod  *pod
		free [2]float64 // the least and the largest part of the time that has no limit
	}{
		{"first border", p, [2]float64{0.5, 1}},
		{"first border with many interfaces", large, [2]float64{0.05, 0.25}},
		{"later work", p, [2]float64{}},
		{"network namespace that is not from the runtime", other, [2]float64{}},
	} {
		n.starter(t, tt.pod).stopped(t, Call{Op: "tap", Path: fmt.Sprintf("tap%d", i)})
		if err := n.ReleaseRuntimes(); err != nil {
			t.Fatalf("ReleaseRuntimes() = %v", err)
		}
		if free := float64(n.first) / float64(n.used); free < tt.free[0] || free > tt.free[1] {
			t.Errorf("%s: %s of %s have no limit, want a part from %v", tt.name, n.first, n.used, tt.free)
		}
	}
}

// One pod can stop thousands of processes, and the other pods then wait for the lock.
func TestOneRuntimeInEachCall(t *testing.T) {
	n := newGuestNode(t, tapDevice)
	p, other := n.pod(t, "guest", "burstable"), n.pod(t, "other", "burstable")
	for _, p := range []*pod{p, other} { // A first border can need all the time of a call.
		n.release(t, n.starter(t, p).stopped(t, step(t, p, tapDevice)))
	}
	ended := make(chan string, 4)
	for i, p := range []*pod{p, p, p, other} {
		done := n.starter(t, p).stopped(t, Call{Op: "tap", Path: fmt.Sprintf("tap%d", i+1)})
		go func() {
			if err := (<-done).err(); err != nil {
				t.Errorf("the call after the stop = %v", err)
			}
			ended <- p.name
		}()
	}
	for _, want := range []map[string]int{{"guest": 1, "other": 1}, {"guest": 1}, {"guest": 1}} {
		if err := n.ReleaseRuntimes(); err != nil {
			t.Fatalf("ReleaseRuntimes() = %v", err)
		}
		got := map[string]int{}
		for deadline := time.After(2 * silence); deadline != nil; {
			select {
			case name := <-ended:
				got[name]++
			case <-deadline:
				deadline = nil
			}
		}
		if !maps.Equal(got, want) {
			t.Errorf("one call released %v, want %v", got, want)
		}
	}
}

// All sandboxes share the map of the borders, and a pod can select the number of its addresses.
func TestSizeOfBorder(t *testing.T) {
	n := newGuestNode(t, tapDevice)
	small, large := n.pod(t, "small", "burstable"), n.pod(t, "large", "burstable")
	addresses := func(p *pod, change func(h *netlink.Handle, l netlink.Link, a *netlink.Addr) error) {
		t.Helper()
		h, eth0 := handleAt(t, p.netns), linkAt(t, p.netns, "eth0")
		for i := range maxBorder {
			prefix := netip.PrefixFrom(netip.AddrFrom4([4]byte{11, 1, 0, byte(i)}), 32)
			if err := change(h, eth0, &netlink.Addr{IPNet: ipNet(prefix)}); err != nil {
				t.Fatal(err)
			}
		}
	}
	runtime := n.starter(t, small)
	n.release(t, runtime.stopped(t, Call{Op: "tap", Path: "tap0"}))
	addresses(small, (*netlink.Handle).AddrAdd)
	addresses(large, (*netlink.Handle).AddrAdd)

	calls := []<-chan Result{
		runtime.stopped(t, Call{Op: "tap", Path: "tap1"}), n.starter(t, large).stopped(t, Call{Op: "tap", Path: "tap0"}),
	}
	if err := n.ReleaseRuntimes(); err == nil {
		t.Error("ReleaseRuntimes() = nil, want an error for two sandboxes with too many addresses")
	}
	if n.first != 0 {
		t.Errorf("the borders with an error have no limit for %s", n.first)
	}
	time.Sleep(silence)
	for i, p := range []*pod{small, large} {
		select {
		case r := <-calls[i]:
			t.Errorf("%s: the call = %v, but the border does not have the addresses", p.name, r.err())
		default:
		}
		if got, want := n.hasBorder(t, p.netns), p == small; got != want {
			t.Errorf("%s: the pod has a border: %t, want %t", p.name, got, want)
		}
		addresses(p, (*netlink.Handle).AddrDel)
	}
	for i, p := range []*pod{small, large} {
		n.release(t, calls[i])
		if !n.hasBorder(t, p.netns) {
			t.Errorf("%s: the pod has no border", p.name)
		}
	}
}

// A process in the network of a sandbox can end at each moment of the work of the agent.
func TestEndOfProcessInSandbox(t *testing.T) {
	n := newGuestNode(t, packetSocket)
	p := n.pod(t, "guest", "burstable")
	runtime := n.starter(t, p)
	n.release(t, runtime.stopped(t, step(t, p, packetSocket)))
	s := runtime.socket(t, unix.AF_PACKET, unix.SOCK_RAW, 0)
	done := make(chan error, 1)
	go func() {
		done <- runtime.do(Call{Op: "bind and end", FD: s.fd, Interface: uint32(linkAt(t, p.netns, "eth0").Attrs().Index), Value: 5000}).err()
	}()
	failures := 0
	for {
		if n.ReleaseRuntimes() != nil {
			failures++
		}
		select {
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
			t.Logf("%d calls of ReleaseRuntimes had an error", failures)
			if !n.hasBorder(t, p.netns) {
				t.Error("the sandbox lost its border")
			}
			return
		default:
		}
	}
}

// The errno with which the kernel makes a call again must not go to the program.
func TestThreadsOfRuntime(t *testing.T) {
	n := newGuestNode(t, packetSocket)
	n.watch(t)
	p := n.pod(t, "guest", "burstable")
	runtime := n.starter(t, p)
	runtime.must(t, step(t, p, packetSocket))
	eth0 := uint32(linkAt(t, p.netns, "eth0").Attrs().Index)
	var group sync.WaitGroup
	for range 8 {
		s := runtime.socket(t, unix.AF_PACKET, unix.SOCK_RAW, 0)
		group.Go(func() {
			for range 10 {
				if err := runtime.do(Call{Op: "bind", FD: s.fd, Family: unix.AF_PACKET, Interface: eth0}).err(); err != nil {
					t.Errorf("bind() = %v", err)
				}
			}
		})
	}
	group.Wait()
}

// Without an agent, a sandbox fails at a step after which its runtime can try again.
func TestRuntimeAfterAgent(t *testing.T) {
	for _, kind := range []string{packetSocket, tapDevice} {
		for _, crash := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/crash=%t", kind, crash), func(t *testing.T) {
				n := newGuestNode(t, kind)
				release := func() {
					if err := n.ReleaseRuntimes(); err != nil {
						t.Errorf("ReleaseRuntimes() = %v", err)
					}
				}
				p, next := n.pod(t, "guest", "burstable"), n.pod(t, "next", "burstable")
				runtime, nextRuntime := n.starter(t, p), n.starter(t, next)
				isolated := startProcess(t, processConfig{name: "gofer", cgroup: n.cfg.CgroupRoot, flags: unix.CLONE_NEWNET})
				// Some kernels add tunnel devices to each network namespace.
				if err := inNetns(fmt.Sprintf("/proc/%d/ns/net", isolated.pid), func() error {
					return netlink.LinkAdd(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "one"}, PeerName: "two"})
				}); err != nil {
					t.Fatal(err)
				}
				start := func(p *process) error { return p.do(Call{Op: "start gvisor"}).err() }
				if err := start(runtime); err != nil {
					t.Fatalf("the start of gVisor = %v", err)
				}
				done := runtime.stopped(t, step(t, p, kind))
				ended := make(chan error, 1)
				if crash {
					ended <- n.core.Variables[coreVarAgentBeat].Set(uint64(1))
				} else {
					ctx, cancel := context.WithCancel(t.Context())
					cancel()
					go func() { ended <- n.WatchRuntimes(ctx, release) }()
				}
				eventually(t, "an error for a new sandbox", func() bool { return errors.Is(start(nextRuntime), unix.EPERM) })
				if err := start(isolated); err != nil {
					t.Errorf("the start of a process of gVisor without a network = %v", err)
				}
				nextRuntime.spawn(t)
				if kind == tapDevice {
					if err := nextRuntime.do(step(t, next, kind)).err(); !errors.Is(err, unix.EPERM) {
						t.Errorf("a tap device without an agent = %v, want EPERM", err)
					}
				} else if !crash { // The agent waits for a runtime that started before.
					nextRuntime.must(t, step(t, next, kind))
				}
				if err := <-ended; err != nil {
					t.Fatal(err)
				}
				n.load(t)
				release()
				// The kernel detaches the programs of the earlier agent later.
				eventually(t, "a new sandbox with the next agent", func() bool { return start(nextRuntime) == nil })
				eventually(t, "a border from the next agent", func() bool {
					call := make(chan error, 1)
					go func() { call <- nextRuntime.do(step(t, next, kind)).err() }()
					for {
						release()
						select {
						case err := <-call:
							return err == nil
						case <-time.After(time.Millisecond):
						}
					}
				})
				if err := (<-done).err(); err != nil {
					t.Errorf("the call after the stop = %v", err)
				}
				for _, p := range []*pod{p, next} {
					if !n.hasBorder(t, p.netns) {
						t.Errorf("the pod %s has no border", p.name)
					}
				}
			})
		}
	}
}

// The kubelet can delete a pod while its runtime is stopped.
func TestEndOfStoppedRuntime(t *testing.T) {
	n := newGuestNode(t, packetSocket)
	p := n.pod(t, "guest", "burstable")
	runtime := n.starter(t, p)
	runtime.stopped(t, step(t, p, packetSocket))
	if err := unix.Kill(runtime.pid, unix.SIGKILL); err != nil {
		t.Fatal(err)
	}
	if _, err := unix.Wait4(runtime.pid, nil, 0, nil); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the end of the entry", func() bool {
		if err := n.ReleaseRuntimes(); err != nil {
			t.Fatalf("ReleaseRuntimes() = %v", err)
		}
		return n.heldProcesses(t) == 0
	})
	if n.hasBorder(t, p.netns) {
		t.Error("the pod has a border")
	}
}

// A process can end its threads without an end. Their entries must not stay in the map, which
// all pods of the node share.
func TestEndOfThread(t *testing.T) {
	n := newGuestNode(t, packetSocket)
	p := n.pod(t, "guest", "burstable")
	runtime := n.starter(t, p)
	for _, name := range []string{"eth0", "lo"} { // The main thread of a Go program does not end.
		n.release(t, runtime.stopped(t, Call{Op: "remove addresses", Interface: uint32(linkAt(t, p.netns, name).Attrs().Index)}))
	}
	eventually(t, "the end of the entry", func() bool {
		if err := n.ReleaseRuntimes(); err != nil {
			t.Fatalf("ReleaseRuntimes() = %v", err)
		}
		held, err := readHeld(n.core.Maps[coreMapHeld])
		if err != nil {
			t.Fatal(err)
		}
		for key := range held {
			if key.Thread != key.Process {
				return false
			}
		}
		return true
	})
}

// A device that is older than the border can get frames that have no label. A guest with an
// older tap device runs already. A packet socket can be of a DHCP client, and a neighbor can
// make it stay open.
func TestLateBorder(t *testing.T) {
	for _, tt := range []struct{ kind, earlier string }{
		{packetSocket, packetSocket}, {tapDevice, packetSocket}, {tapDevice, tapDevice},
	} {
		t.Run(tt.kind+" after "+tt.earlier, func(t *testing.T) {
			n := newGuestNode(t, tt.kind)
			p := n.pod(t, "guest", "burstable")
			runtime := n.starter(t, p)
			var client int
			if tt.earlier == packetSocket {
				if err := inNetns(p.netns, func() (err error) {
					client, err = unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, 0)
					return err
				}); err != nil {
					t.Fatal(err)
				}
			} else {
				if err := inNetns(n.netns, func() error {
					fd, err := openTap("late")
					if err != nil {
						return err
					}
					t.Cleanup(func() { _ = unix.Close(fd) })
					l, err := netlink.LinkByName("late")
					if err != nil {
						return err
					}
					return netlink.LinkSetNsPid(l, p.pid)
				}); err != nil {
					t.Fatal(err)
				}
			}
			done := runtime.stopped(t, step(t, p, tt.kind))
			if err := n.ReleaseRuntimes(); err == nil {
				t.Error("ReleaseRuntimes() = nil, want an error for the earlier device")
			}
			if tt.earlier == packetSocket {
				select {
				case r := <-done:
					t.Fatalf("the call = %v before the border exists", r.err())
				case <-time.After(silence):
				}
				if err := unix.Close(client); err != nil {
					t.Fatal(err)
				}
			}
			n.release(t, done)
			if got, want := n.hasBorder(t, p.netns), tt.earlier == packetSocket; got != want {
				t.Errorf("the pod has a border: %t, want %t", got, want)
			}
		})
	}
}

// A sandbox can start again without an end, and each time it gets a new network namespace.
func TestEntriesOfEndedSandboxes(t *testing.T) {
	n := newGuestNode(t, tapDevice)
	m := n.core.Maps[coreMapBorders]
	for i := range m.MaxEntries() - maxBorder {
		if err := m.Put(coreBorderKey{Netns: 1<<40 + uint64(i)}, coreBorder{}); err != nil {
			t.Fatal(err)
		}
	}
	n.made = forgetInterval - 1
	p := n.pod(t, "guest", "burstable")
	n.release(t, n.starter(t, p).stopped(t, step(t, p, tapDevice)))
	entries, err := matches(m, func(*coreBorderKey, *coreBorder) bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	if !n.hasBorder(t, p.netns) || len(entries) > maxBorder {
		t.Errorf("the map has %d entries, want only those of the new sandbox", len(entries))
	}
}

// Each process of an attacker can have its own network namespace. The agent must not examine
// the files of all pods for each of them.
func TestManyNetworkNamespaces(t *testing.T) {
	n := newGuestNode(t, tapDevice)
	const others = 8
	var pods []*pod
	for i := range 1 + others {
		p := n.pod(t, fmt.Sprintf("other%d", i), "burstable")
		if err := os.Remove(filepath.Join(n.cfg.NetnsDir, p.name)); err != nil {
			t.Fatal(err)
		}
		pods = append(pods, p)
	}
	for i := range 20000 {
		if err := os.Symlink("/dev/null", filepath.Join(n.cfg.NetnsDir, strconv.Itoa(i))); err != nil {
			t.Fatal(err)
		}
	}
	pass := func(pods []*pod) time.Duration {
		t.Helper()
		var calls []<-chan Result
		for _, p := range pods {
			calls = append(calls, n.starter(t, p).stopped(t, step(t, p, tapDevice)))
		}
		if err := n.ReleaseRuntimes(); err != nil {
			t.Fatalf("ReleaseRuntimes() = %v", err)
		}
		for _, call := range calls {
			if err := (<-call).err(); err != nil {
				t.Errorf("the call after the stop = %v", err)
			}
		}
		return n.used
	}
	if one, all := pass(pods[:1]), pass(pods[1:]); all > others/2*one {
		t.Errorf("a call for %d network namespaces needs %s, and for one %s", others, all, one)
	}
}

// The configuration of containerd can select a program for gVisor that has a different name, or
// that starts gVisor. Each other program must not wait for an agent. A pod that sees the
// processes of the node must not fill the map with processes that have these names.
func TestProgramNames(t *testing.T) {
	n := newGuestNode(t, packetSocket)
	for _, tt := range []struct {
		parent, program string
		pod, want       bool
	}{
		{"containerd-shim-runsc-v1", "runsc", false, true},
		{"containerd-shim-runsc-v1", "runsc-debug", false, true},
		{"wrapper", "runsc", false, true},
		{"containerd", "plugin", false, false},
		{"containerd-shim-runsc-v1", "runsc", true, false},
	} {
		name := fmt.Sprintf("%s from %s, pod=%t", tt.program, tt.parent, tt.pod)
		p := n.pod(t, name, "burstable")
		cgroup := n.cfg.CgroupRoot
		if tt.pod {
			cgroup = p.cgroup
		}
		c := step(t, p, packetSocket)
		c.Path = tt.program
		child := startProcess(t, processConfig{name: name, program: tt.parent, cgroup: cgroup, netns: p.netns}).spawn(t)
		done := make(chan Result, 1)
		go func() { done <- child.do(c) }()
		stopped := false
		for ended := false; !ended; {
			select {
			case r := <-done:
				if ended = true; r.err() != nil {
					t.Fatalf("%s: %v", name, r.err())
				}
			case <-time.After(silence):
				if !child.isStopped(t) {
					continue
				}
				stopped = true
				if err := n.ReleaseRuntimes(); err != nil {
					t.Fatalf("ReleaseRuntimes() = %v", err)
				}
			}
		}
		if stopped != tt.want {
			t.Errorf("%s: the process stopped: %t, want %t", name, stopped, tt.want)
		}
		if got := n.hasBorder(t, p.netns); got != tt.want {
			t.Errorf("%s: the pod has a border: %t, want %t", name, got, tt.want)
		}
	}
}

// A program of the node that is not the runtime of a sandbox, for example a plugin of the
// CNI, continues without a border. A process of a container cannot stop.
func TestOtherProcesses(t *testing.T) {
	eachGuest(t, func(t *testing.T, n *node, kind string) {
		p := n.pod(t, "pod", "burstable")
		for _, tt := range []struct {
			name, program string
			c             processConfig
		}{
			{"plugin", "plugin", processConfig{cgroup: n.cfg.CgroupRoot, netns: p.netns}},
			{"process of a container", "runsc", processConfig{cgroup: p.cgroup, netns: p.netns, flags: unix.CLONE_NEWPID}},
		} {
			tt.c.name = tt.name
			if tt.c.flags != 0 {
				tt.c.program = "containerd-shim-test"
			}
			other := startProcess(t, tt.c)
			c := step(t, p, kind)
			c.Path = tt.program
			if kind == tapDevice {
				c.Path = "other%d"
			}
			stopped := n.heldProcesses(t)
			other.must(t, c)
			if tt.c.flags != 0 && n.heldProcesses(t) != stopped {
				t.Errorf("%s: it stopped", tt.name)
			}
		}
		if n.hasBorder(t, p.netns) {
			t.Error("the pod has a border")
		}
	})
}

// The shim starts gVisor as a child, and is the runtime of Kata Containers itself.
func TestIsRuntime(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("the test needs root")
	}
	for program, want := range map[string]bool{"containerd-shim-test-v1": true, "containerd": false} {
		shim := startProcess(t, processConfig{name: program, cgroup: "/sys/fs/cgroup", program: program})
		for _, p := range []*process{shim, shim.spawn(t)} {
			if got, err := (&nodeProcess{id: p.pid}).isRuntime(); err != nil || got != want {
				t.Errorf("%s: isRuntime() = %t, %v, want %t", p.name, got, err, want)
			}
		}
	}
}

func TestNoStopWithoutBlocking(t *testing.T) {
	for _, kind := range []string{packetSocket, tapDevice} {
		t.Run(kind, func(t *testing.T) {
			n := newGuestNode(t, kind, func(c *Config, _ *Capabilities) { c.BlockUnregistered = false })
			p := n.pod(t, "guest", "burstable")
			n.starter(t, p).must(t, step(t, p, kind))
		})
	}
}

// The packet socket of a guest gets a frame only after the border. The filter stays.
func TestPacketSocketFilter(t *testing.T) {
	n := newGuestNode(t, packetSocket)
	n.watch(t)
	g := n.sandbox(t, "guest", packetSocket)
	for name, want := range map[string]struct {
		c    Call
		want error
	}{
		"replacing the filter":   {Call{Op: "setsockopt", Family: unix.SOL_SOCKET, Type: unix.SO_DETACH_FILTER}, unix.EPERM},
		"locking a filter":       {Call{Op: "setsockopt", Family: unix.SOL_SOCKET, Type: unix.SO_LOCK_FILTER, Value: 1}, unix.EPERM},
		"unlocking the filter":   {Call{Op: "setsockopt", Family: unix.SOL_SOCKET, Type: unix.SO_LOCK_FILTER}, unix.EPERM},
		"sending without tc":     {Call{Op: "setsockopt", Family: unix.SOL_PACKET, Type: unix.PACKET_QDISC_BYPASS, Value: 1}, unix.EPERM},
		"sending from a ring":    {Call{Op: "setsockopt", Family: unix.SOL_PACKET, Type: unix.PACKET_TX_RING, Data: make([]byte, 16)}, unix.EPERM},
		"limiting the queue":     {Call{Op: "setsockopt", Family: unix.SOL_SOCKET, Type: unix.SO_RCVBUF, Value: 1 << 16}, nil},
		"getting the statistics": {Call{Op: "setsockopt", Family: unix.SOL_PACKET, Type: unix.PACKET_AUXDATA, Value: 1}, nil},
	} {
		want.c.FD = g.device.fd
		if err := g.do(want.c).err(); !errors.Is(err, want.want) {
			t.Errorf("%s = %v, want %v", name, err, want.want)
		}
	}
	container := startProcess(t, processConfig{name: "container", cgroup: g.cgroup, netns: g.netns, flags: unix.CLONE_NEWPID})
	for _, family := range []int{unix.AF_PACKET, unix.AF_XDP} {
		if err := container.do(Call{Op: "socket", Family: family, Type: unix.SOCK_RAW}).err(); !errors.Is(err, unix.EPERM) {
			t.Errorf("a second socket of the family %d = %v, want EPERM", family, err)
		}
	}
	err := g.runtime.do(Call{Op: "socket", Family: unix.AF_XDP, Type: unix.SOCK_RAW}).err()
	if !errors.Is(err, unix.EPERM) && !errors.Is(err, unix.EAFNOSUPPORT) { // not each kernel has the family
		t.Errorf("an AF_XDP socket of the runtime = %v, want EPERM", err)
	}
	n.registerGuest(t, g, 0)
	if err := container.do(Call{Op: "socket", Family: unix.AF_PACKET, Type: unix.SOCK_RAW}).err(); !errors.Is(err, unix.EPERM) {
		t.Errorf("a second packet socket of a registered pod = %v, want EPERM", err)
	}
}

// The kernel gives no frame to a packet socket before the agent restricted it.
func TestPacketSocketQueue(t *testing.T) {
	n := newGuestNode(t, packetSocket)
	server, p := n.external(t, "server"), n.pod(t, "guest", "burstable")
	runtime := n.starter(t, p)
	n.release(t, runtime.stopped(t, step(t, p, packetSocket)))
	all := int(swapPort(unix.ETH_P_ALL))
	if err := runtime.do(Call{Op: "socket", Family: unix.AF_PACKET, Type: unix.SOCK_RAW, Protocol: all}).err(); !errors.Is(err, unix.EPERM) {
		t.Errorf("a packet socket that gets frames before bind = %v, want EPERM", err)
	}
	s := runtime.socket(t, unix.AF_PACKET, unix.SOCK_RAW, 0)
	// A different process with this socket can do this between the two calls of the agent.
	for _, option := range []int{unix.SO_ATTACH_FILTER, unix.SO_ATTACH_BPF, unix.SO_DETACH_FILTER} {
		if err := runtime.do(Call{Op: "setsockopt", FD: s.fd, Family: unix.SOL_SOCKET, Type: option}).err(); !errors.Is(err, unix.EPERM) {
			t.Errorf("the option %d before the filter of the agent = %v, want EPERM", option, err)
		}
	}
	done := runtime.stopped(t, Call{Op: "bind", FD: s.fd, Family: unix.AF_PACKET, Interface: uint32(linkAt(t, p.netns, "eth0").Attrs().Index)})
	if err := server.socket(t, unix.AF_INET, unix.SOCK_DGRAM, 0).sendTo("early", netip.AddrPortFrom(p.v4, 9)); err != nil {
		t.Fatal(err)
	}
	n.release(t, done)
	s.mustNotReceive(t, "a frame from before the filter")

	// A thread can have a table of files that the agent does not see.
	runtime.stopped(t, Call{Op: "thread", Calls: []Call{
		{Op: "unshare files"},
		{Op: "socket", Family: unix.AF_PACKET, Type: unix.SOCK_RAW},
		{Op: "bind", FD: lastFile, Family: unix.AF_PACKET, Interface: uint32(linkAt(t, p.netns, "eth0").Attrs().Index)},
	}})
	if err := n.ReleaseRuntimes(); err == nil {
		t.Error("ReleaseRuntimes() = nil, want an error for a packet socket without the filter")
	}
	time.Sleep(silence)
	if !runtime.isStopped(t) || !n.hasBorder(t, p.netns) {
		t.Error("the process continues, or the sandbox lost its border")
	}
}
