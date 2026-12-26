//go:build linux

// Package agent registers the pods of one node in the kernel datapath and gives
// the wire proxy its configuration.
package agent

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/fsnotify/fsnotify"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"golang.org/x/sync/errgroup"
	"golang.org/x/sys/unix"
	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/isochore/rhodamine/api/proto/v1alpha1"
	"github.com/isochore/rhodamine/pkg/configstream"
	"github.com/isochore/rhodamine/pkg/datapath"
)

const (
	// SocketName is the name of the agent socket in the state directory.
	SocketName = "agent.sock"

	idleInterval    = 5 * time.Second
	pendingInterval = 10 * time.Millisecond // a new pod waits for its network
	shutdownTimeout = 5 * time.Second

	// maxPods is the number of label slots, which is more than a node can have pods.
	maxPods = 4096
)

// Options configure the agent.
type Options struct {
	Node, PodUID, Version string
	Controller            configstream.Options
	StateDir              string // /run/rhodamine
	PinPath               string // /sys/fs/bpf/rhodamine
	CgroupRoot            string
	KubeletDir            string // /var/lib/kubelet
	RuntimeSocket         string
	MetricsAddress        string
	BlockUnregistered     bool
	// BootstrapNamespaces have pods that get a network before the agent has a
	// configuration, because the agent needs them to get one.
	BootstrapNamespaces []string
	Geneve              bool
	ReuseTimeWaitPorts  bool
	// Sandboxes has the same effect as in datapath.Config.
	Sandboxes bool
}

// Agent registers the pods of one node in the kernel datapath.
type Agent struct {
	opts     Options
	log      *slog.Logger
	datapath *datapath.Datapath
	caps     datapath.Capabilities
	bootID   string
	runtime  *runtimeClient
	events   *eventLog
	metrics  *metrics
	kubepods string

	wake          chan struct{} // the configuration or the wire proxy changed
	changed       chan struct{} // the pod cgroups changed
	reportChanged chan struct{}

	mu        sync.Mutex
	registry  registry
	connected bool
	lost      time.Time          // the start of the time without a controller
	endStream context.CancelFunc // of the stream to the controller
	addresses []string           // see localAddresses
	wire      *wireSession
	wireKeys  *pb.PublicKeys
}

// Run starts the agent and blocks until ctx ends. The kernel continues to
// enforce the last rules after Run returns.
func Run(ctx context.Context, opts Options, log *slog.Logger) error {
	reg := prometheus.NewRegistry()
	reg.MustRegister(collectors.NewGoCollector(), collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))
	kubepods, err := findKubepods(opts.CgroupRoot)
	if err != nil {
		return err
	}
	a := &Agent{
		opts: opts, log: log, kubepods: kubepods,
		wake: make(chan struct{}, 1), changed: make(chan struct{}, 1), reportChanged: make(chan struct{}, 1),
		lost: time.Now(), endStream: func() {},
	}
	if a.runtime, err = newRuntimeClient(opts.RuntimeSocket); err != nil {
		return err
	}
	defer a.runtime.conn.Close() //nolint:errcheck // the process ends
	if err := a.load(ctx); err != nil {
		return err
	}
	defer func() {
		if err := a.datapath.Close(); err != nil {
			log.Error("the datapath did not close", "error", err)
		}
	}()
	a.metrics = newMetrics(reg, a)
	if a.events, err = newEventLog(ctx, opts.Node, opts.Version, reg); err != nil {
		return err
	}
	defer func() {
		// ctx is done here, and the last events still have to leave.
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), shutdownTimeout)
		defer cancel()
		if err := a.events.close(ctx); err != nil {
			log.Warn("some events were not exported", "error", err)
		}
	}()
	if err := a.recover(); err != nil {
		return err
	}
	listener, err := listenLocal(filepath.Join(opts.StateDir, SocketName))
	if err != nil {
		return err
	}
	a.checkAddresses()
	watcher, err := fsnotify.NewWatcher()
	if err != nil {
		return fmt.Errorf("watching cgroups: %w", err)
	}
	defer watcher.Close() //nolint:errcheck // the process ends

	g, ctx := errgroup.WithContext(ctx)
	g.Go(func() error { return a.serveLocal(ctx, listener) })
	g.Go(func() error { return a.serveMetrics(ctx, reg) })
	g.Go(func() error {
		return a.datapath.Events(ctx, func(e datapath.Event) { a.events.add(ctx, a.kernelEvent(e)) })
	})
	g.Go(func() error { return a.datapath.WatchRuntimes(ctx, a.releaseRuntimes) })
	g.Go(func() error { return a.followController(ctx) })
	g.Go(func() error { return a.watchLinks(ctx) })
	g.Go(func() error { return a.watchAddresses(ctx) })
	g.Go(func() error { return a.watch(ctx, watcher) })
	g.Go(func() error { return a.loop(ctx, watcher) })
	return g.Wait()
}

// load attaches the programs, or replaces those of an earlier agent.
func (a *Agent) load(ctx context.Context) error {
	caps, err := datapath.Probe()
	if err != nil {
		return fmt.Errorf("probing the kernel: %w", err)
	}
	a.caps = caps
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return fmt.Errorf("reading the boot ID: %w", err)
	}
	a.bootID = strings.TrimSpace(string(boot))
	id, err := cgroupID(a.kubepods)
	if err != nil {
		return err
	}
	netns, err := netnsCookie()
	if err != nil {
		return err
	}
	a.datapath, err = datapath.Load(datapath.Config{
		PinPath:           a.opts.PinPath,
		CgroupRoot:        a.opts.CgroupRoot,
		KubepodsCgroupID:  id,
		BlockUnregistered: a.opts.BlockUnregistered,
		HostNetns:         netns,
		MaxPods:           maxPods,
		NetnsDir:          netnsDir,
		Sandboxes:         a.opts.Sandboxes,
		OlderPods:         func() ([]uint64, error) { return a.olderPods(ctx) },
	}, caps)
	if err != nil {
		return fmt.Errorf("loading the datapath: %w", err)
	}
	a.log.Info("the datapath is active", "capabilities", caps, "kubepods", a.kubepods, "since", a.datapath.EnforcedSince())
	if a.opts.Geneve && !caps.Tcx {
		a.log.Warn("the kernel does not support tcx, so packets between nodes have no label")
	}
	if a.opts.Sandboxes && !a.hasSandboxes() {
		a.log.Warn("the node does not support sandboxes, because this needs Linux 6.6, process hooks that the kernel does not skip, and --unregistered-pods=Block")
	}
	return nil
}

// hasSandboxes reports whether the runtime of a sandbox waits for a border.
func (a *Agent) hasSandboxes() bool {
	return a.opts.Sandboxes && a.opts.BlockUnregistered && a.caps.Sandboxes()
}

// releaseRuntimes lets the runtimes that stopped continue.
func (a *Agent) releaseRuntimes() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := a.datapath.ReleaseRuntimes(); err != nil {
		a.fail("sandbox", err)
	}
}

// netnsCookie identifies the network namespace of the node, which is also that
// of the agent.
func netnsCookie() (uint64, error) {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return 0, fmt.Errorf("reading the network namespace: %w", err)
	}
	defer unix.Close(fd) //nolint:errcheck // the socket has no data
	cookie, err := unix.GetsockoptUint64(fd, unix.SOL_SOCKET, unix.SO_NETNS_COOKIE)
	if err != nil {
		return 0, fmt.Errorf("reading the network namespace: %w", err)
	}
	return cookie, nil
}

// followController keeps the stream to the controller. The controller reads the
// first message only at the start of a stream, so a change of it starts a new one.
func (a *Agent) followController(ctx context.Context) error {
	for ctx.Err() == nil {
		stream, cancel := context.WithCancel(ctx)
		a.mu.Lock()
		a.endStream = cancel
		hello := &pb.Hello{
			Role: pb.Hello_ROLE_NODE, Version: a.opts.Version, Capabilities: a.capabilities(),
			BootId: a.bootID, EnforcedSince: timestamppb.New(a.datapath.EnforcedSince()),
			Addresses: a.addresses,
		}
		a.mu.Unlock()
		client := &configstream.Client{
			Options: a.opts.Controller, Hello: hello, Report: a.report,
			Configure: a.setConfig, Disconnected: a.controllerLost, Log: a.log,
		}
		err := client.Run(stream)
		cancel()
		if err != nil {
			return err
		}
	}
	return nil
}

// watch does not wait for the container runtime: the wire proxy must know immediately
// that a declassifier has a new container, because its image can be different.
func (a *Agent) watch(ctx context.Context, watcher *fsnotify.Watcher) error {
	for {
		select {
		case <-ctx.Done():
			return nil
		case e := <-watcher.Events:
			if !e.Has(fsnotify.Create) && !e.Has(fsnotify.Remove) {
				continue
			}
			if e.Has(fsnotify.Create) {
				a.newContainer(ctx, filepath.Dir(e.Name))
			}
		case err := <-watcher.Errors:
			a.log.Warn("cgroup events were lost", "error", err)
			a.newContainer(ctx, "")
		}
		a.rescan()
	}
}

// loop scans the pods and changes the registry. It runs after each change of the
// configuration, of the pod cgroups, or of the wire proxy.
func (a *Agent) loop(ctx context.Context, watcher *fsnotify.Watcher) error {
	due := time.Now() // the next scan
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		scan := true
		select {
		case <-ctx.Done():
			return nil
		case <-a.wake:
			scan = !time.Now().Before(due)
		case <-a.changed:
		case <-timer.C:
		}
		if scan {
			if err := a.scan(ctx, watcher); err != nil {
				a.fail("scan", err)
			}
		}
		now := time.Now()
		// A wake-up must not delay the scan: a new pod has no network before it.
		if next := now.Add(a.reconcile(ctx, now)); scan || next.Before(due) {
			due = next
		}
		timer.Reset(time.Until(due))
	}
}

func (a *Agent) trigger() {
	select {
	case a.wake <- struct{}{}:
	default:
	}
}

func (a *Agent) rescan() {
	select {
	case a.changed <- struct{}{}:
	default:
	}
}

func (a *Agent) reportAgain() {
	select {
	case a.reportChanged <- struct{}{}:
	default:
	}
}

func (a *Agent) setConfig(resources map[string]*pb.Resource) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.connected {
		a.log.Info("connected to the controller", "resources", len(resources))
	}
	a.connected = true
	c := newConfig(resources)
	a.registry.config, a.registry.dirty = c, true
	a.events.settings.Store(c.settings)
	a.trigger()
}

func (a *Agent) controllerLost() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.connected {
		a.connected, a.lost = false, time.Now()
	}
	a.trigger()
}

// report sends the public keys of the wire proxy and the list of the sandboxes, and sends
// each of them again after a change.
func (a *Agent) report(ctx context.Context, send func(*pb.NodeReport) error) error {
	var sentKeys *pb.PublicKeys
	var sentSandboxes []string
	for first := true; ; first = false {
		a.mu.Lock()
		keys, sandboxes := a.wireKeys, a.registry.sandboxes()
		a.mu.Unlock()
		if keys != nil && keys != sentKeys {
			if err := send(&pb.NodeReport{Report: &pb.NodeReport_Keys{Keys: keys}}); err != nil {
				return err
			}
			sentKeys = keys
		}
		if a.hasSandboxes() && (first || !slices.Equal(sandboxes, sentSandboxes)) {
			if err := send(&pb.NodeReport{Report: &pb.NodeReport_Sandboxes{Sandboxes: &pb.Sandboxes{Uids: sandboxes}}}); err != nil {
				return err
			}
			sentSandboxes = sandboxes
		}
		select {
		case <-ctx.Done():
			return nil
		case <-a.reportChanged:
		}
	}
}

func (a *Agent) wireAttached(s *wireSession) {
	a.log.Info("the wire proxy attached")
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.wire != nil {
		a.wire.cancel()
	}
	a.wire = s
	a.registry.resetEchoes()
	a.trigger()
}

func (a *Agent) wireDetached(s *wireSession) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.wire != s {
		return
	}
	a.log.Warn("the wire proxy detached")
	a.wire = nil
	a.registry.resetEchoes()
	a.trigger()
}

func (a *Agent) wireDeltas(s *wireSession) []*pb.ConfigDelta {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.registry.view == nil {
		return nil
	}
	return s.deltas(a.registry.view, a.registry.retiredNames())
}

func (a *Agent) wireReport(ctx context.Context, r *pb.NodeReport) {
	switch report := r.Report.(type) {
	case *pb.NodeReport_Keys:
		a.mu.Lock()
		a.wireKeys = report.Keys
		a.mu.Unlock()
		a.reportAgain()
	case *pb.NodeReport_Event:
		a.events.add(ctx, report.Event)
	case *pb.NodeReport_Receipt:
		a.events.addReceipt(ctx, report.Receipt)
	case *pb.NodeReport_PodState:
		a.podState(report.PodState)
	default:
		a.log.Warn("the wire proxy sent an unknown report")
	}
}

func (a *Agent) podState(s *pb.PodState) {
	a.mu.Lock()
	defer a.mu.Unlock()
	switch s.State {
	case pb.PodState_STATE_LISTENING:
		if a.registry.echo(s.Name, s.Generation) {
			a.trigger()
		}
	case pb.PodState_STATE_RELEASED:
		if a.registry.release(s.Name) {
			a.trigger()
		}
	default:
		a.log.Warn("the wire proxy sent an unknown pod state", "pod", s.Name, "state", s.State)
	}
}

func (a *Agent) serveMetrics(ctx context.Context, reg *prometheus.Registry) error {
	mux := http.NewServeMux()
	mux.Handle("/metrics", promhttp.HandlerFor(reg, promhttp.HandlerOpts{}))
	mux.HandleFunc("/healthz", func(http.ResponseWriter, *http.Request) {})
	mux.HandleFunc("/readyz", func(w http.ResponseWriter, _ *http.Request) {
		a.mu.Lock()
		defer a.mu.Unlock()
		if a.registry.config == nil {
			http.Error(w, "no configuration from the controller", http.StatusServiceUnavailable)
		}
	})
	server := &http.Server{
		Addr: a.opts.MetricsAddress, Handler: mux,
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second,
		WriteTimeout: 30 * time.Second, IdleTimeout: time.Minute,
		BaseContext: func(net.Listener) context.Context { return ctx },
	}
	g, ctx := errgroup.WithContext(ctx)
	g.Go(func() error {
		if err := server.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
			return fmt.Errorf("serving metrics: %w", err)
		}
		return nil
	})
	g.Go(func() error {
		<-ctx.Done()
		return server.Close()
	})
	return g.Wait()
}

// Cleanup removes the pinned programs and the saved state. Enforcement stops when
// the pins are gone, also if an agent still runs.
func Cleanup(pinPath, stateDir string) error {
	if err := datapath.Cleanup(pinPath, netnsDir); err != nil {
		return fmt.Errorf("removing the pinned programs: %w", err)
	}
	if err := os.Remove(filepath.Join(stateDir, configFile)); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("removing the saved configuration: %w", err)
	}
	return nil
}
