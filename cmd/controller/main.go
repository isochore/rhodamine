// Command controller compiles the policies of a cluster and sends the configuration
// to the agents and the enforcers.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/go-logr/logr"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/go-spiffe/v2/workloadapi"
	ctrl "sigs.k8s.io/controller-runtime"

	"github.com/isoyuki/laminar/api/v1alpha1"
	"github.com/isoyuki/laminar/pkg/controller"
	"github.com/isoyuki/laminar/pkg/policy"
)

func main() {
	if err := run(ctrl.SetupSignalHandler()); err != nil {
		slog.Error("the controller stopped", "error", err)
		os.Exit(1)
	}
}

func run(ctx context.Context) error {
	var (
		opts                      controller.Options
		address, socket, logLevel string
		internal, runtimeClasses  string
		level                     slog.Level
	)
	flag.StringVar(&address, "grpc-address", ":9443", "address for the streams of agents and enforcers")
	flag.StringVar(&opts.MetricsAddress, "metrics-address", ":9466", "address for /metrics, /healthz, and /readyz")
	flag.StringVar(&opts.Namespace, "namespace", os.Getenv("POD_NAMESPACE"), "namespace of the controller, the agents, and the enforcers")
	flag.StringVar(&opts.TrustDomain, "trust-domain", "cluster.local", "SPIFFE trust domain of the workloads")
	flag.StringVar(&opts.ClusterDomain, "cluster-domain", "cluster.local", "DNS domain of the cluster")
	flag.StringVar(&internal, "internal-cidrs", strings.Join(policy.DefaultInternalCIDRs, ","), "address blocks that do not get the default external label; include the ranges of pods and nodes")
	flag.StringVar(&runtimeClasses, "node-kernel-runtime-classes", "nvidia,nvidia-cdi,nvidia-legacy", "runtime classes whose containers use the kernel and the network stack of the node; the condition PodsConfined is false for a pod with a different class")
	flag.BoolVar(&opts.RemoveNodeTaint, "remove-node-taint", false, "remove the taint "+v1alpha1.TaintAgentNotReady+" from a node after the start of the enforcement; this needs the permission to patch nodes")
	flag.StringVar(&opts.AgentServiceAccount, "agent-service-account", "agent", "ServiceAccount of the agents")
	flag.StringVar(&opts.EnforcerServiceAccount, "enforcer-service-account", "enforcer", "ServiceAccount of the enforcers")
	flag.StringVar(&socket, "spiffe-endpoint-socket", "", "URL of the SPIFFE Workload API, such as unix:///run/spire/agent.sock; if it is set, clients must use an SVID")
	flag.DurationVar(&opts.EmergencyValidity, "key-emergency-validity", 24*time.Hour, "time that verifiers accept the newest key of a node while the controller does not operate")
	flag.DurationVar(&opts.StorageRetention, "storage-key-retention", 7*24*time.Hour, "time that verifiers accept a storage key after its rotation")
	flag.StringVar(&logLevel, "log-level", "info", "debug, info, warn, or error")
	flag.Parse()

	if flag.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q", flag.Arg(0))
	}
	if err := level.UnmarshalText([]byte(logLevel)); err != nil {
		return fmt.Errorf("reading --log-level: %w", err)
	}
	handler := slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: level})
	slog.SetDefault(slog.New(handler))
	ctrl.SetLogger(logr.FromSlogHandler(handler))

	if opts.Namespace == "" {
		return errors.New("--namespace or POD_NAMESPACE is necessary")
	}
	opts.NodeKernelRuntimeClasses = strings.Split(runtimeClasses, ",")
	for block := range strings.SplitSeq(internal, ",") {
		prefix, err := netip.ParsePrefix(strings.TrimSpace(block))
		if err != nil {
			return fmt.Errorf("reading --internal-cidrs: %w", err)
		}
		opts.InternalCIDRs = append(opts.InternalCIDRs, prefix)
	}
	if socket != "" {
		domain, err := spiffeid.TrustDomainFromString(opts.TrustDomain)
		if err != nil {
			return fmt.Errorf("reading --trust-domain: %w", err)
		}
		source, err := workloadapi.NewX509Source(ctx, workloadapi.WithClientOptions(workloadapi.WithAddr(socket)))
		if err != nil {
			return fmt.Errorf("getting an SVID: %w", err)
		}
		defer func() {
			if err := source.Close(); err != nil {
				slog.Warn("the connection to the SPIFFE Workload API did not close", "error", err)
			}
		}()
		opts.SPIFFE = &controller.SPIFFE{SVID: source, Bundle: source, TrustDomain: domain}
	}

	cfg, err := ctrl.GetConfig()
	if err != nil {
		return fmt.Errorf("reading the Kubernetes configuration: %w", err)
	}
	if opts.Listener, err = (&net.ListenConfig{}).Listen(ctx, "tcp", address); err != nil {
		return fmt.Errorf("listening for streams: %w", err)
	}
	mgr, err := controller.New(ctx, cfg, opts)
	if err != nil {
		return err
	}
	return mgr.Start(ctx)
}
