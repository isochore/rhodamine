# Installation

This document describes the requirements of Rhodamine, the installation with Helm, and the settings that depend on your cluster. [Getting started](getting-started.md) has the shorter steps for a local cluster.

The commands use the Helm release `rhodamine` in the namespace `rhodamine-system`. Do the steps in the root directory of the repository.

## Requirements

| Item | Requirement |
| :--- | :--- |
| Kubernetes | 1.29 or later. Helm rejects the chart on an older version. |
| Linux on amd64 | 5.15 or later |
| Linux on arm64 | 5.18 or later |
| Kernel configuration | `CONFIG_CGROUP_BPF`, `CONFIG_DEBUG_INFO_BTF`, and `CONFIG_KEYS`. Before Linux 6.6, also `CONFIG_NET_SCH_INGRESS` and `CONFIG_NET_CLS_BPF`, as a module or in the kernel. |
| cgroups | cgroup v2 |
| bpf file system | Mounted at `/sys/fs/bpf`. On a machine, systemd does this. In a node of kind, [do it yourself](getting-started.md#start-a-cluster). |
| Container runtime | A CRI socket on each node. The default of the chart is the socket of containerd. |
| Ports of each node | 9464 is free for the agent, and 9465 and 9468 are free for the wire proxy |
| Ports in a governed pod | The application does not use 15480 and 15481 |

Activate the BPF LSM on each node if you can. See [Process hooks](#process-hooks).

Some functions need more: labels for one process, and labels for UDP between governed pods. [Capabilities of a node](concepts/architecture.md#capabilities-of-a-node) has these requirements. A cluster can have nodes with different capabilities.

The chart needs no other project. It has no admission webhook, so cert-manager is not necessary.

### Process hooks

The process hooks are programs that see the operations of a process, for example the first read of a Secret. The agent uses LSM programs if the BPF LSM is active, and `fmod_ret` programs if it is not. A kernel with the preemption mode `full` or `lazy` can [skip some programs](limits.md#preemption-in-the-kernel). The agent does not depend on such a program, so some functions are off:

| Preemption mode | BPF LSM active | BPF LSM not active |
| :--- | :--- | :--- |
| `none`, `voluntary` | All functions | All functions |
| `full`, `lazy` | Two governed pods cannot use a [connection between their Unix sockets](limits.md#unix-sockets-of-two-pods). | The same. A pod also gets the labels of its Secrets and volumes at its start, and `TaskScope` is not available. |

`TaskScope` also needs Linux 6.6. On Linux 5.15, the last column also applies if the BPF LSM is active.

These are the default settings of some kernels for amd64 in December 2026. They are from the configuration of each kernel:

| Kernel | Mode | BPF LSM |
| :--- | :--- | :--- |
| Container-Optimized OS, Linux 6.6 and 6.12 | `none` | Active |
| Debian 13, Linux 6.12 | `voluntary` | Active |
| Ubuntu 24.04 `generic`, Linux 6.8 and 6.17 | `voluntary` | Not active |
| Ubuntu 24.04 `generic`, Linux 7.0 | `lazy` | Active |
| Ubuntu 24.04 `gcp`, Linux 7.0 | `lazy`, but the kernel cannot skip a program, because it does not have `CONFIG_PREEMPT_RCU`. All functions are available. | Active |
| Fedora 43, Linux 7.3 | `lazy` | Active |
| Talos Linux, Linux 7.3 | `lazy` | Active |

To find the mode of a node, read this file. The active mode is in parentheses:

```sh
sudo cat /sys/kernel/debug/sched/preempt
```

If the file does not exist, the kernel has only the mode of its configuration. The agent finds the result in all cases. [`rhodaminectl status`](reference/cli.md#rhodaminectl-status) shows it after the installation.

To activate the BPF LSM, do these steps on the node:

1. Read the list of the active security modules. If it contains `bpf`, stop here.

   ```sh
   cat /sys/kernel/security/lsm
   ```

2. Add this list and `bpf` to the boot parameters of the kernel. The parameter replaces the default list, so keep all other names. For example:

   ```text
   lsm=lockdown,capability,landlock,yama,apparmor,bpf
   ```

3. [Restart the machine](#restart-a-machine).

The file with the mode can also show `none` or `voluntary`. The boot parameter `preempt=none` or `preempt=voluntary` then makes all functions available, also without the BPF LSM. From Linux 7.0, amd64 and arm64 do not have these modes.

### Permissions

The person who installs Rhodamine must be an administrator of the cluster, because the chart has cluster roles and pods with privileges. [Security](operations/security.md#privileges-of-the-components) describes each privilege.

The pods `node` use the network of the node, `hostPath` volumes, and added capabilities. The namespace must thus have the Pod Security level `privileged`. GKE permits the priority class of these pods outside `kube-system` only with a `ResourceQuota`, which the chart makes.

## Step 1: Get the images and rhodaminectl

There are two sources of the images and the chart: the repository and a release.

### From the repository

Build the images, and push them to a registry that your nodes can read. Use the version of the chart as the tag. `docker-bake.hcl` selects the names of the images:

```sh
export REGISTRY=registry.example/rhodamine VERSION=0.4.0-beta.1
docker buildx bake --push --set '*.platform=linux/amd64,linux/arm64'
```

Then build `rhodaminectl`:

```sh
go build -ldflags "-X main.version=$VERSION" -o bin/ ./cmd/rhodaminectl
```

Write the address of the registry in a file `values.yaml`. The later steps add more values to this file:

```yaml
image:
  repository: registry.example/rhodamine
```

If the registry is private, make a Secret of the type `kubernetes.io/dockerconfigjson` in the namespace `rhodamine-system`, and set `imagePullSecrets`.

### From a release

A release publishes the images in `ghcr.io/isochore/rhodamine` and the chart in `oci://ghcr.io/isochore/rhodamine/charts/rhodamine`. The chart selects the images of its own version, so you need no value for them.

`rhodaminectl` is a file of the GitHub release, for example `rhodaminectl-linux-amd64`. There are files for Linux and macOS on amd64 and arm64. The file `checksums.txt` has their SHA-256 values. Save the program as `bin/rhodaminectl` for the commands of this document. It selects the image of its own version for `rhodaminectl check`, so `--image` is not necessary.

The images, the chart, and the files have signatures of [cosign](https://docs.sigstore.dev/cosign/). [After a release](contributing/release.md#after-a-release) has a command that verifies the signature of an image. They also have a signed record of the workflow and the commit that made them. The [GitHub CLI](https://cli.github.com) verifies this record:

```sh
gh attestation verify bin/rhodaminectl --repo isochore/rhodamine
gh attestation verify oci://ghcr.io/isochore/rhodamine/agent:0.4.0-beta.1 --repo isochore/rhodamine
```

## Step 2: Examine the nodes

```sh
bin/rhodaminectl check --image registry.example/rhodamine/agent:0.4.0-beta.1
```

The command runs one pod without privileges on each type of node, and deletes it. It shows a tier for each node pool, and the exit status is 1 if a tier is `Unsupported`. If a kernel can change its preemption mode, the agent can find a higher tier than this command. [`rhodaminectl check`](reference/cli.md#rhodaminectl-check) describes the output.

The pods run in the namespace `default` and have no `imagePullSecrets`. For a private registry, add the Secret to the ServiceAccount `default` of the namespace that you select with `--namespace`.

## Step 3: Select the values

The defaults are correct for a cluster with private addresses, containerd, and the DNS domain `cluster.local`. Examine these conditions:

| Condition | Value |
| :--- | :--- |
| The DNS domain of the cluster is not `cluster.local` | `clusterDomain` |
| Pods or nodes have addresses outside the private ranges, or a private range is outside your control | `internalCIDRs`. See [Internal addresses](#internal-addresses). |
| The CRI socket is not `/run/containerd/containerd.sock` | `agent.runtimeSocket`. For CRI-O, use `/var/run/crio/crio.sock`. |
| The directory of the kubelet is not `/var/lib/kubelet` | `agent.kubeletDir` |
| The controller, the CNI, or SPIRE needs a pod in a namespace other than `kube-system` | `agent.bootstrapNamespaces`. See [Namespaces without governed pods](operations/security.md#namespaces-without-governed-pods). |
| Pods with a label must send UDP to governed pods | `agent.geneve`. See [Geneve](#geneve). |
| Pods with gVisor or Kata Containers need guards | `agent.sandboxes`. See [Sandboxes](#sandboxes). |
| Servers have certificates from a private CA | `wire.rootsConfigMap`. See [Add a private CA](guides/tls-interception.md#add-a-private-ca). |
| An Envoy or Istio gateway must verify labels | `enforcer.enabled`. See [Enforcer](#enforcer). |
| Events must go to an OpenTelemetry collector | `agent.env`. See [Events and receipts](operations/observability.md#events-and-receipts). |

[Helm values](reference/helm-values.md) has all values.

## Step 4: Install the chart

1. Make the namespace:

   ```sh
   kubectl create namespace rhodamine-system
   kubectl label namespace rhodamine-system pod-security.kubernetes.io/enforce=privileged
   ```

2. Install the chart from the repository:

   ```sh
   helm install rhodamine deploy/helm/rhodamine --namespace rhodamine-system --values values.yaml --wait --timeout 10m
   ```

   For a published release, use its version:

   ```sh
   helm install rhodamine oci://ghcr.io/isochore/rhodamine/charts/rhodamine --version 0.4.0-beta.1 \
     --namespace rhodamine-system --values values.yaml --wait --timeout 10m
   ```

Helm installs the CustomResourceDefinitions first. A pod `node` waits until the controller makes the ConfigMap `ca`.

The pods that run keep their network during the installation. A pod that starts while the agent loads its programs, or later, has no network until the agent gets its first configuration. The same applies to a pod of which no container runs at that time. The exceptions are the pods in the network of the node and in the [bootstrap namespaces](operations/security.md#namespaces-without-governed-pods).

If the controller never started, the ConfigMap `ca` does not exist and the agents do not start. The nodes then have [no enforcement](#nodes-without-the-agent), and all pods have a network.

The agents start without the controller in two cases: with SPIFFE, because they do not need this ConfigMap, and if the ConfigMap stayed from an earlier installation. `helm uninstall` does not delete it. New pods outside the bootstrap namespaces then have no network until the controller operates.

The installation adds no guard. A pod has a label and guards only if a [policy](concepts/policies.md) selects it.

## Step 5: Verify the installation

```sh
bin/rhodaminectl status
```

The exit status is 0 if each component is ready and each node has a connection to the controller. The columns `HOOKS`, `TASKSCOPE`, `GENEVE`, and `SANDBOXES` show what each node can do. [`rhodaminectl status`](reference/cli.md#rhodaminectl-status) describes the output, and [The pod `node` of Rhodamine does not start](operations/troubleshooting.md#the-pod-node-of-rhodamine-does-not-start) has the corrections.

Before you write the first policy, start the pods again that it will select. A pod that started before the agent gets the labels of its Secrets and volumes, but not those of its earlier network traffic.

The [checklist for production](operations/security.md#checklist-for-production) has the settings to examine before you use the guards as a security boundary.

## Nodes without the agent

The agent loads the eBPF programs at its start. Until then, the kernel of the node has no enforcement: a pod has a network, but no label and no guard. The value `agent.unregisteredPods: Block` is a function of these programs, so it has no effect at this time. When only the agent stops, the programs stay active.

| Condition | What to do |
| :--- | :--- |
| A new node, for example from an autoscaler | Give a [taint](#taint-for-new-nodes) to the node pool |
| A restart of the machine | Do the [procedure for a restart](#restart-a-machine) |
| `node.affinity` excludes the node, or the agent cannot run on it | Keep the governed pods away from the node with a node selector or a taint |

The condition [`PodsConfined`](concepts/policies.md#pods-without-enforcement) of a policy is false if a selected pod runs on such a node. It is also false if a container of the pod started before the enforcement on the node. The correction is to delete the pod. The new pod starts with a label and guards.

### Taint for new nodes

The controller can remove the taint `startup-taint.cluster-autoscaler.kubernetes.io/rhodamine-agent-not-ready` from a node. It does this when the agent has a connection and the node has enforcement in this boot of the machine:

1. Set this value. It gives the controller the permission `patch` for nodes, so it is off by default:

   ```yaml
   controller:
     removeNodeTaint: true
   ```

2. Configure the node pool so that each new node starts with this taint and the effect `NoSchedule`. Do not use a different prefix: the cluster autoscaler ignores a taint with this prefix when it decides if a new node helps a pending pod. With a different prefix, a pod that does not tolerate the taint starts no node.

The pods `node` tolerate all taints, so they start on the new node before the governed pods. The controller removes the taint with each effect. If the value is `false`, a different tool must remove the taint.

If the `Node` object stays after a restart of the machine, the taint does not come back. Use the [procedure for a restart](#restart-a-machine).

Give the taint only to the node pools for governed pods. The controller and the cluster DNS need a node pool without it: the agent resolves the DNS name of the controller, and then connects to it. If these pods cannot start, no agent gets a connection, and the taint stays.

### Restart a machine

The programs are only in the memory of the kernel, and the kubelet can start other pods before the agent. Move the pods to other nodes first:

1. Move the pods. This also prevents new pods on the node:

   ```sh
   kubectl drain node-a --ignore-daemonsets --delete-emptydir-data
   ```

2. Restart the machine.
3. Wait until the agent loaded its programs and has a new connection. This time must then be later than the restart:

   ```sh
   kubectl get flownode node-a -o jsonpath='{.status.enforcedSince}'
   ```

   Do not use the column `CONNECTED` of `rhodaminectl status` for this. It can stay `true` for 40 seconds after the machine stopped.
4. Permit new pods:

   ```sh
   kubectl uncordon node-a
   ```

## Settings for the cluster

### CNI

Rhodamine operates at the sockets of a pod, so it does not replace the CNI and needs no change in it. Only [Geneve](#geneve) depends on the CNI.

The repository has test environments for these networks:

| Network | Test environment |
| :--- | :--- |
| The default CNI of kind | `hack/kind.sh up` |
| Cilium 1.20.6 with Geneve | `hack/kind.sh up cilium` |
| Antrea 2.8.0 with Geneve | `hack/kind.sh up antrea` |
| OVN-Kubernetes 1.4 with Geneve | `hack/kind.sh up ovn-kubernetes` |
| Calico 3.33.1 with VXLAN | `hack/kind.sh up calico` |
| Flannel 0.29.0 with VXLAN | `hack/kind.sh up flannel` |
| GKE with Dataplane V2, with nodes for amd64 and arm64 | `test/gke/cluster.sh up` |

Do not write a policy that selects the pods of the CNI. [Namespaces without governed pods](operations/security.md#namespaces-without-governed-pods) has the reason.

### SELinux

SELinux can stay in the mode `Enforcing`, and no value is necessary. The chart gives the SELinux type `spc_t` to the agent and the wire proxy. The other pods of Rhodamine and the governed pods keep the type `container_t`. On a node without SELinux, the setting has no effect. [Privileges of the components](operations/security.md#privileges-of-the-components) has the reason for this type.

The end-to-end tests passed on one node with CentOS Stream 10, Linux 6.12, container-selinux 2.251.0, CRI-O 1.37.5, and Kubernetes 1.37.4. They passed with the two values of the CRI-O option `hostnetwork_disable_selinux`. OpenShift is not tested.

`rhodaminectl check` causes one denial in the audit log: `{ map }` for `/sys/kernel/btf/vmlinux`. It has no effect on the result of the command.

### Geneve

Without Geneve, a pod with a label cannot send UDP to a governed pod. TCP needs no setting. The function has these requirements:

* Each node has Linux 6.6 or later. The column `TCX` of `rhodaminectl check` is then `true`.
* The CNI uses Geneve tunnels, with one device for all peers.
* The packets have 32 bytes of free space for the label option. Add the MTU of the pods, the headers of the tunnel, and these 32 bytes. The sum must not be larger than the MTU of the network between the nodes. [Traffic between governed pods](limits.md#traffic-between-governed-pods) describes the effect of a larger value.

The headers of the tunnel have 50 bytes if the nodes use IPv4, and 70 bytes if they use IPv6. OVN-Kubernetes adds 8 bytes. These are the settings for a network between the nodes that uses IPv4 and has the MTU 1500:

| CNI | Highest MTU of the pods | Setting |
| :--- | ---: | :--- |
| Cilium | 1418 | `tunnelProtocol: geneve` and `MTU: 1468` in the Helm values. Cilium subtracts the headers of the tunnel. |
| Antrea | 1418 | `defaultMTU: 1418` in `antrea-agent.conf`. Without this setting, Antrea uses 1450. |
| OVN-Kubernetes | 1410 | `mtu` in the Helm values. Its default is 1400, so no change is necessary. |

A pod gets the MTU at its start. After you change the setting, start the pods again.

Then set this value of Rhodamine:

```yaml
agent:
  geneve: true
```

The column `GENEVE` of `rhodaminectl status` must then be `true` for each node.

### Sandboxes

The containers of a pod with the runtime class of gVisor or Kata Containers have their own network stack. The guards apply to such a pod only with a value of Rhodamine that is off by default. It has these requirements:

* Each node that runs such pods has Linux 6.6 or later, and its kernel cannot skip the [process hooks](#process-hooks). The columns `TASKSCOPE` and `TCX` of `rhodaminectl check` are then `true`.
* `agent.unregisteredPods` is `Block`, which is the default.
* If Cilium replaces `kube-proxy`, its Helm value `socketLB.hostNamespaceOnly` is `true`. A sandbox [needs this](https://docs.cilium.io/en/stable/network/kubernetes/kata/) also without Rhodamine. Without it, Cilium translates the address of a Service only for the sockets of the node.
* You permit these [privileges](operations/security.md#privileges-for-sandboxes) for the pods `node`: `hostPID`, `CAP_SYS_PTRACE` for the agent, and `CAP_NET_RAW` and `CAP_NET_BIND_SERVICE` for the wire proxy.

Set this value:

```yaml
agent:
  sandboxes: true
```

The column `SANDBOXES` of `rhodaminectl status` must then be `true` for each of these nodes. Start the pods with a sandbox again, because the guards apply only from the start of a pod.

The end-to-end tests passed with these runtimes:

* gVisor `release-20261225.0` and Kata Containers 4.5.0, with QEMU and with Cloud Hypervisor, on k3s
* GKE Sandbox, on GKE 1.36.6 with Dataplane V2

The guide [Agent Sandbox](guides/agent-sandbox.md) has an example in which each task of an agent gets its own pod.

If you set the value to `false` later, the agent removes its programs from the sandboxes. Then delete the pods with a sandbox that a policy selects. The network of such a pod has no guards with Kata Containers, and does not operate with gVisor.

### Internal addresses

Data from an address outside the cluster gets the [default external label](concepts/policies.md#default-external-label). The value `internalCIDRs` has the address blocks to which this label does not apply. If the list is empty, the controller uses these blocks:

* `10.0.0.0/8`, `172.16.0.0/12`, and `192.168.0.0/16`
* `100.64.0.0/10`
* `169.254.0.0/16`, which has the metadata servers and the DNS caches of nodes
* `fc00::/7` and `fe80::/10`

Set the list in these conditions:

* Pods or nodes have addresses outside these blocks. Data from them then has integrity 0.
* A part of these blocks is outside your control, for example the network of a partner. Data from it then gets no label.

Your list replaces all of these blocks. It must have the ranges of the pods and the nodes. Without the link-local block, data from the DNS caches and the metadata servers gets the label. From Kubernetes 1.33, the controller reads the range of the Services from the cluster. On an older version, add this range also:

```yaml
internalCIDRs:
  - 10.40.0.0/20 # nodes
  - 10.44.0.0/16 # pods
  - 10.45.0.0/20 # Services
  - 169.254.0.0/16
```

Give the same list to `rhodaminectl policy lint --internal-cidrs`.

## Certificates

The components need no certificate from you. The controller makes its CA in the Secret `controller-ca`, writes the certificate of the CA to the ConfigMap `ca`, and replaces both before their end. The nodes make their own keys. [Keys](operations/security.md#keys) has the times.

You supply these certificates if you use the function:

| Function | Certificate | Value |
| :--- | :--- | :--- |
| Connections of the wire proxy to servers with a private CA | Certificates of the CA in a ConfigMap | `wire.rootsConfigMap` |
| Enforcer | Server certificate in a Secret | `enforcer.tlsSecret` |

The applications need the [interception CA](guides/tls-interception.md) if a policy uses the TLS mode `Intercept`. The controller makes this CA.

### SPIFFE

With `spiffe.enabled: true`, the controller, the agents, and the enforcers authenticate with X.509-SVIDs, and the controller accepts no ServiceAccount tokens. This has these requirements:

* An agent of SPIRE and the SPIFFE CSI driver `csi.spiffe.io` run on each node, also on the nodes of the control plane.
* The name of the socket in the volume of the driver is `spire-agent.sock`. This is the default of the Helm chart of SPIRE.
* The namespaces of the SPIRE server and of the CSI driver are in `agent.bootstrapNamespaces`.
* SPIRE has an entry for each of these SPIFFE IDs:

| Pods | ServiceAccount in `rhodamine-system` | Path of the SPIFFE ID |
| :--- | :--- | :--- |
| `controller` | `controller` | `/rhodamine/controller` |
| `node` | `agent` | `/rhodamine/node/<name of the Kubernetes node>` |
| `enforcer` | `enforcer` | `/rhodamine/gateway` |

The controller finds the node only from its ID, so each node must have its own entry. An entry with the name of a different node gives one node the identity of the other one. Rhodamine uses the first SVID that SPIRE gives, so no other entry must select these pods. The default entry of the SPIRE chart is only for pods without a different entry.

These steps install SPIRE and make the entries. They are tested with version 0.31.2 of the chart, which has SPIRE 1.16.1:

1. Write the values of SPIRE to `spire.yaml`. Use your own names in `clusterName`, `trustDomain`, and `caSubject`, because the chart rejects its example values. The tolerations are necessary for the nodes of the control plane:

   ```yaml
   global:
     spire:
       recommendations: {enabled: true}
       namespaces: {create: true}
       clusterName: production
       trustDomain: prod.example.org
       caSubject: {country: JP, organization: Example Insurance, commonName: prod.example.org}
   spire-agent:
     tolerations: [{operator: Exists}]
   spiffe-csi-driver:
     tolerations: [{operator: Exists}]
   ```

2. Install the two charts:

   ```sh
   repo=https://spiffe.github.io/helm-charts-hardened/
   helm install spire-crds spire-crds --repo $repo --version 0.6.1 --namespace spire-mgmt --create-namespace
   helm install spire spire --repo $repo --version 0.31.2 --namespace spire-mgmt --values spire.yaml --wait
   ```

3. Apply an entry for each component. `className` is `<namespace>-<name>` of the Helm release of SPIRE:

   ```yaml
   apiVersion: spire.spiffe.io/v1alpha1
   kind: ClusterSPIFFEID
   metadata:
     name: rhodamine-controller
   spec:
     className: spire-mgmt-spire
     spiffeIDTemplate: "spiffe://{{ .TrustDomain }}/rhodamine/controller"
     namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: rhodamine-system}}
     podSelector: {matchLabels: {app.kubernetes.io/component: controller}}
   ---
   apiVersion: spire.spiffe.io/v1alpha1
   kind: ClusterSPIFFEID
   metadata:
     name: rhodamine-node
   spec:
     className: spire-mgmt-spire
     spiffeIDTemplate: "spiffe://{{ .TrustDomain }}/rhodamine/node/{{ .PodSpec.NodeName }}"
     namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: rhodamine-system}}
     podSelector: {matchLabels: {app.kubernetes.io/component: node}}
   ---
   apiVersion: spire.spiffe.io/v1alpha1
   kind: ClusterSPIFFEID
   metadata:
     name: rhodamine-enforcer
   spec:
     className: spire-mgmt-spire
     spiffeIDTemplate: "spiffe://{{ .TrustDomain }}/rhodamine/gateway"
     namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: rhodamine-system}}
     podSelector: {matchLabels: {app.kubernetes.io/component: enforcer}}
   ```

4. Set these values of Rhodamine. With the values of step 1, the SPIRE server is in `spire-server`, and the CSI driver is in `spire-system`:

   ```yaml
   spiffe:
     enabled: true
     trustDomain: prod.example.org
   agent:
     bootstrapNamespaces: [kube-system, spire-server, spire-system]
   ```

The components read each new SVID without a restart. If SPIRE stops, open streams between the components continue, also after the end of an SVID. A component that starts at that time waits for its SVID and writes `no SVID from the SPIFFE Workload API`. It has these effects:

* A pod `node` is not ready. Its node keeps its labels and guards and registers new pods from the saved configuration. The flows between governed pods through its new wire proxy fail, because the other nodes do not have its keys.
* After a restart of the machine, the node has no saved configuration. New pods outside the bootstrap namespaces have no network.
* A pod of the controller restarts until it has an SVID. Kubernetes waits up to 5 minutes between two restarts. If SPIRE operates again and you cannot wait, delete the pod.

`spiffe.trustDomain` is also the trust domain in the [IDs of the workloads](guides/declassification.md), which Rhodamine writes in each label that it signs. Rhodamine makes these IDs from the namespace and the ServiceAccount of the pod, and does not read them from SPIRE.

## Enforcer

The enforcer is an `ext_authz` service that verifies the labels of requests at a gateway. [Gateways](guides/gateways.md) describes the configuration of Envoy.

1. Make a server certificate with the DNS name `enforcer.rhodamine-system.svc`, and store it in a Secret:

   ```sh
   kubectl create secret tls enforcer-tls --namespace rhodamine-system --cert=tls.crt --key=tls.key
   ```

2. Only for the Envoy filter: make a bearer token in the key `token` of a Secret:

   ```sh
   kubectl create secret generic enforcer-token --namespace rhodamine-system \
     --from-literal=token="$(openssl rand -hex 32)"
   ```

3. Set the values, and [upgrade](operations/upgrade.md#do-the-upgrade) the release:

   ```yaml
   enforcer:
     enabled: true
     tlsSecret: enforcer-tls
     bundleTokenSecret: enforcer-token
   ```

The Service `enforcer` has the port 9191 for Envoy. With a token, it also has the port 9192 for the filter. Without `enforcer.tlsSecret`, Helm rejects the values unless `enforcer.plainText` is `true`.

## Remove Rhodamine

> [!WARNING]
> Do not delete the DaemonSet `node` or the namespace before `helm uninstall`. The kernel of each node continues to enforce the last rules until a job of the chart removes the programs.

[Remove Rhodamine](operations/upgrade.md#remove-rhodamine) has the steps.

## Related documents

* [Helm values](reference/helm-values.md)
* [Upgrade](operations/upgrade.md)
* [Troubleshooting](operations/troubleshooting.md)
* [Limits](limits.md)
