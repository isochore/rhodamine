//go:build linux

// Command agent registers the pods of one node in the kernel datapath and gives
// the wire proxy its configuration.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/spf13/cobra"

	pb "github.com/isochore/rhodamine/api/proto/v1alpha1"
	"github.com/isochore/rhodamine/pkg/agent"
	"github.com/isochore/rhodamine/pkg/terminal"
)

var version = "devel" // set by the linker

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	err := command().ExecuteContext(ctx)
	stop()
	if err != nil {
		slog.New(slog.NewJSONHandler(os.Stderr, nil)).Error("the agent stopped", "error", err)
		os.Exit(1)
	}
}

func command() *cobra.Command {
	root := &cobra.Command{
		Use: "agent", Short: "Node agent of Rhodamine", Version: version,
		SilenceUsage: true, SilenceErrors: true, Args: cobra.NoArgs,
	}
	root.SetOut(terminal.Writer{Writer: os.Stdout})
	stateDir := root.PersistentFlags().String("state-dir", "/run/rhodamine", "directory of the agent socket and the saved configuration")
	pinPath := root.PersistentFlags().String("pin-path", "/sys/fs/bpf/rhodamine", "directory of the pinned programs and maps")
	root.AddCommand(runCommand(stateDir, pinPath), observeCommand(stateDir), checkCommand(), &cobra.Command{
		Use: "cleanup", Short: "Remove the pinned programs, which stops the enforcement", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error { return agent.Cleanup(*pinPath, *stateDir) },
	})
	return root
}

func runCommand(stateDir, pinPath *string) *cobra.Command {
	o := agent.Options{Version: version, PodUID: os.Getenv("POD_UID")}
	var logLevel slog.Level
	var unregistered string
	c := &cobra.Command{
		Use: "run", Short: "Load the datapath and register the pods of this node", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			o.StateDir, o.PinPath = *stateDir, *pinPath
			switch unregistered {
			case "Block":
				o.BlockUnregistered = true
			case "Allow":
			default:
				return fmt.Errorf("invalid --unregistered-pods %q: must be Block or Allow", unregistered)
			}
			switch {
			case o.Node == "":
				return errors.New("--node-name or NODE_NAME is necessary")
			case o.Controller.SpiffeSocket != "" && o.Controller.SpiffeID == "":
				return errors.New("--controller-spiffe-id is necessary with --spiffe-socket")
			}
			log := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: logLevel}))
			return agent.Run(cmd.Context(), o, log)
		},
	}
	f := c.Flags()
	f.StringVar(&o.Node, "node-name", os.Getenv("NODE_NAME"), "name of this node; the default is NODE_NAME")
	f.StringVar(&o.Controller.Address, "controller-address", "controller.rhodamine-system.svc:9443", "address of the controller")
	f.StringVar(&o.Controller.CAFile, "controller-ca-file", "/etc/rhodamine/ca/ca.crt", "CA certificate of the controller")
	f.StringVar(&o.Controller.TokenFile, "token-file", "/var/run/secrets/rhodamine/token", "ServiceAccount token for the audience rhodamine-controller")
	f.StringVar(&o.Controller.SpiffeSocket, "spiffe-socket", "", "path of the SPIFFE Workload API socket; it replaces the CA and the token")
	f.StringVar(&o.Controller.SpiffeID, "controller-spiffe-id", "", "SPIFFE ID of the controller")
	f.StringVar(&o.CgroupRoot, "cgroup-root", "/sys/fs/cgroup", "mount point of the cgroup v2 hierarchy of the node")
	f.StringVar(&o.KubeletDir, "kubelet-dir", "/var/lib/kubelet", "root directory of the kubelet")
	f.StringVar(&o.RuntimeSocket, "runtime-socket", "/run/containerd/containerd.sock", "CRI socket of the container runtime")
	f.StringVar(&o.MetricsAddress, "metrics-listen-address", ":9464", "address of /metrics, /healthz, and /readyz")
	f.StringVar(&unregistered, "unregistered-pods", "Block", "packets of a pod that is not registered yet: Block or Allow")
	f.StringSliceVar(&o.BootstrapNamespaces, "bootstrap-namespaces", []string{"rhodamine-system", "kube-system"},
		"namespaces with pods that get a network before the agent has a configuration")
	f.BoolVar(&o.Geneve, "geneve", false, "add the label to the packets of the Geneve device of the CNI")
	f.BoolVar(&o.ReuseTimeWaitPorts, "reuse-time-wait-ports", true, "set net.ipv4.tcp_tw_reuse to 1 in the network of each governed pod")
	f.BoolVar(&o.Sandboxes, "sandboxes", false,
		"apply the policies to pods whose containers have their own network stack; the agent must be in the PID namespace of the node")
	f.TextVar(&logLevel, "log-level", slog.LevelInfo, "minimum level of log messages: DEBUG, INFO, WARN, or ERROR")
	return c
}

func observeCommand(stateDir *string) *cobra.Command {
	var req pb.ObserveRequest
	var labels bool
	c := &cobra.Command{
		Use: "observe", Short: "Write the events of this node as JSON lines", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			socket := filepath.Join(*stateDir, agent.SocketName)
			if labels {
				return agent.ListPods(cmd.Context(), socket, cmd.OutOrStdout())
			}
			return agent.Observe(cmd.Context(), socket, &req, cmd.OutOrStdout())
		},
	}
	c.Flags().StringVar(&req.Namespace, "namespace", "", "show only events of this namespace")
	c.Flags().StringVar(&req.Pod, "pod", "", "show only events of this pod")
	c.Flags().Uint32Var(&req.History, "history", 100, "number of recent events to show first")
	c.Flags().BoolVar(&req.Follow, "follow", false, "continue with new events")
	c.Flags().BoolVar(&labels, "labels", false, "show the pods of this node with their labels")
	return c
}

func checkCommand() *cobra.Command {
	return &cobra.Command{
		Use: "check", Short: "Write the capabilities of this node as JSON", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			result, err := agent.Check()
			if err != nil {
				return err
			}
			return json.NewEncoder(cmd.OutOrStdout()).Encode(result)
		},
	}
}
