package agent

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	cri "k8s.io/cri-api/pkg/apis/runtime/v1"
)

const (
	runtimeTimeout = 5 * time.Second
	netnsDir       = "/run/netns"
	// configSource is "file" or "http" for a static pod.
	configSource = "kubernetes.io/config.source"
	// podUIDLabel is on each container that the kubelet makes.
	podUIDLabel = "io.kubernetes.pod.uid"
)

// sandbox is a pod as the container runtime sees it.
type sandbox struct {
	id, uid, namespace, name string
	netns                    string
	nodeNetns                uint32 // of the node in netns; 0 = not known
	ips                      []string
	hostNetwork, static      bool
	older                    bool // a container started before the programs; known only until the first configuration
}

// runtimeClient reads pod sandboxes from the container runtime.
type runtimeClient struct {
	conn    *grpc.ClientConn
	service cri.RuntimeServiceClient
	images  cri.ImageServiceClient
}

func newRuntimeClient(socket string) (*runtimeClient, error) {
	conn, err := grpc.NewClient("unix://"+socket, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		return nil, fmt.Errorf("connecting to the container runtime: %w", err)
	}
	return &runtimeClient{conn: conn, service: cri.NewRuntimeServiceClient(conn), images: cri.NewImageServiceClient(conn)}, nil
}

// ready returns the newest ready sandbox of each pod, by UID.
func (r *runtimeClient) ready(ctx context.Context) (map[string]*cri.PodSandbox, error) {
	ctx, cancel := context.WithTimeout(ctx, runtimeTimeout)
	defer cancel()
	list, err := r.service.ListPodSandbox(ctx, &cri.ListPodSandboxRequest{Filter: &cri.PodSandboxFilter{
		State: &cri.PodSandboxStateValue{State: cri.PodSandboxState_SANDBOX_READY},
	}})
	if err != nil {
		return nil, fmt.Errorf("listing pod sandboxes: %w", err)
	}
	newest := make(map[string]*cri.PodSandbox, len(list.Items))
	for _, s := range list.Items {
		uid := s.GetMetadata().GetUid()
		if old := newest[uid]; old == nil || cmp.Compare(s.CreatedAt, old.CreatedAt) > 0 {
			newest[uid] = s
		}
	}
	return newest, nil
}

// inspect returns the network namespace and the addresses of a sandbox.
func (r *runtimeClient) inspect(ctx context.Context, s *cri.PodSandbox) (sandbox, error) {
	ctx, cancel := context.WithTimeout(ctx, runtimeTimeout)
	defer cancel()
	res, err := r.service.PodSandboxStatus(ctx, &cri.PodSandboxStatusRequest{PodSandboxId: s.Id, Verbose: true})
	if err != nil {
		return sandbox{}, fmt.Errorf("reading pod sandbox %s: %w", s.Id, err)
	}
	source := s.Annotations[configSource]
	out := sandbox{
		id: s.Id, uid: s.GetMetadata().GetUid(), namespace: s.GetMetadata().GetNamespace(), name: s.GetMetadata().GetName(),
		static:      source != "" && source != "api",
		hostNetwork: res.GetStatus().GetLinux().GetNamespaces().GetOptions().GetNetwork() == cri.NamespaceMode_NODE,
	}
	if out.hostNetwork {
		return out, nil
	}
	if out.netns, err = netnsPath(res.Info["info"]); err != nil {
		return sandbox{}, fmt.Errorf("reading pod sandbox %s: %w", s.Id, err)
	}
	network := res.GetStatus().GetNetwork()
	if network.GetIp() != "" {
		out.ips = append(out.ips, network.GetIp())
	}
	for _, ip := range network.GetAdditionalIps() {
		out.ips = append(out.ips, ip.Ip)
	}
	return out, nil
}

// netnsPath reads the network namespace from the verbose status, which has the
// same runtimeSpec field in containerd and CRI-O.
func netnsPath(info string) (string, error) {
	var v struct {
		RuntimeSpec struct {
			Linux struct {
				Namespaces []struct{ Type, Path string }
			}
		}
	}
	if err := json.Unmarshal([]byte(info), &v); err != nil {
		return "", fmt.Errorf("parsing the runtime status: %w", err)
	}
	for _, ns := range v.RuntimeSpec.Linux.Namespaces {
		if ns.Type != "network" {
			continue
		}
		name, ok := strings.CutPrefix(filepath.Clean(strings.TrimPrefix(ns.Path, "/var")), netnsDir+"/")
		if !ok || !filepath.IsLocal(name) {
			return "", fmt.Errorf("network namespace %q is not below %s", ns.Path, netnsDir)
		}
		return filepath.Join(netnsDir, name), nil
	}
	return "", fmt.Errorf("the runtime status has no network namespace")
}

// containers returns the containers of a pod, or of all pods if uid is empty.
func (r *runtimeClient) containers(ctx context.Context, uid string) ([]*cri.Container, error) {
	ctx, cancel := context.WithTimeout(ctx, runtimeTimeout)
	defer cancel()
	filter := &cri.ContainerFilter{}
	if uid != "" {
		filter.LabelSelector = map[string]string{podUIDLabel: uid}
	}
	list, err := r.service.ListContainers(ctx, &cri.ListContainersRequest{Filter: filter})
	if err != nil {
		return nil, fmt.Errorf("listing containers: %w", err)
	}
	return list.Containers, nil
}

// imageDigests returns the digests of the image of each container in a sandbox.
// A digest is that of the manifest or, for an image that did not come from a
// registry, that of the configuration. Each identifies the content.
func (r *runtimeClient) imageDigests(ctx context.Context, sandboxID string) ([][]string, error) {
	ctx, cancel := context.WithTimeout(ctx, runtimeTimeout)
	defer cancel()
	list, err := r.service.ListContainers(ctx, &cri.ListContainersRequest{Filter: &cri.ContainerFilter{PodSandboxId: sandboxID}})
	if err != nil {
		return nil, fmt.Errorf("listing containers: %w", err)
	}
	containers := make([][]string, 0, len(list.Containers))
	for _, c := range list.Containers {
		status, err := r.service.ContainerStatus(ctx, &cri.ContainerStatusRequest{ContainerId: c.Id})
		if err != nil {
			return nil, fmt.Errorf("reading container %s: %w", c.Id, err)
		}
		image, err := r.images.ImageStatus(ctx, &cri.ImageStatusRequest{Image: &cri.ImageSpec{Image: status.GetStatus().GetImageRef()}})
		if err != nil {
			return nil, fmt.Errorf("reading the image of container %s: %w", c.Id, err)
		}
		refs := append([]string{status.GetStatus().GetImageRef(), image.GetImage().GetId()}, image.GetImage().GetRepoDigests()...)
		containers = append(containers, digests(refs))
	}
	return containers, nil
}
