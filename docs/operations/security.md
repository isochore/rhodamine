# Security

This document is for the operator of a cluster. It describes the privileges and the keys of the components, and what a person with a given access can do. It also gives the settings for a production cluster. [Architecture](../concepts/architecture.md) describes the components. To report a vulnerability, see [SECURITY.md](../../SECURITY.md).

## What Rhodamine trusts

Rhodamine gives its guarantees only if these parts are correct:

* the kernel of each node
* the Kubernetes control plane, the kubelet, and the container runtime
* SPIRE, if you use SPIFFE IDs
* the controller, the agent, and the wire proxy

It does not trust the containers of a pod, the sidecars, or the network.

## Privileges of the components

| Component | User | Linux capabilities | Network | Kubernetes access |
| :--- | :--- | :--- | :--- | :--- |
| agent | 0 | `CAP_SYS_ADMIN`, `CAP_NET_ADMIN` | Network of the node | No access to the API. A ServiceAccount token for the audience `rhodamine-controller`. |
| wire proxy | 0 | `CAP_SYS_ADMIN` | Network of the node | None |
| controller | 65532 | None | Pod network | See [Controller](#controller) |
| enforcer | 65532 | None | Pod network | No access to the API. A ServiceAccount token for the audience `rhodamine-controller`. |
| cleanup, only while you remove the release | 65532 | None | Network of the node | See [Cleanup job](#cleanup-job) |

With `spiffe.enabled: true`, the agent and the enforcer have an X.509-SVID in place of the token. With `agent.sandboxes: true`, the agent and the wire proxy have the [privileges for sandboxes](#privileges-for-sandboxes) in addition.

Kubernetes gives added capabilities only to a process with the user ID 0. The agent and the wire proxy thus run with this ID. They are two containers of the DaemonSet `node`. All containers have a root file system that is read-only, and the seccomp profile `RuntimeDefault`. The agent and the wire proxy have the SELinux type `spc_t`. SELinux does not permit the type of a normal container, `container_t`, to make eBPF maps or to connect to the socket of the agent.

### Agent

The agent loads programs into the kernel and is equal to root on its node.

| Privilege | Reason |
| :--- | :--- |
| `CAP_SYS_ADMIN` | Finds the programs of an earlier agent by their ID and replaces them. It also includes the permission to load programs, and to enter the network namespace of a pod. There, the agent attaches a program to the interfaces and sets [`net.ipv4.tcp_tw_reuse`](../limits.md#new-connections-of-a-pod). The kernel includes `CAP_BPF` and `CAP_PERFMON` in it, so these two have no effect in addition. |
| `CAP_NET_ADMIN` | Attaches programs to cgroups, network namespaces, the interfaces of pods, and the Geneve device, and makes the map of the listeners |
| AppArmor `Unconfined` | The default profile of containerd denies all writes below `/sys/fs/bpf` |
| `/sys/fs/bpf` | Keeps the programs and the maps when the agent stops |
| `/sys/fs/cgroup`, read-only | Finds the pods of the node |
| Directory of the CRI socket (`agent.runtimeSocket`) | Reads the UID, the addresses, the network namespace, and the image digests of each pod. A client of this socket can also start and stop containers. |
| `/run/netns`, read-only | Opens the network namespace of a pod |
| `/var/lib/kubelet/pods`, read-only | Finds the file system of each volume, and the number of containers that the kubelet made in a pod. This directory also contains the Secrets of the pods of the node. |
| `/run/rhodamine` | Keeps the last configuration, and the socket for the wire proxy |

### Wire proxy

| Privilege | Reason |
| :--- | :--- |
| `CAP_SYS_ADMIN` | Enters the network namespace of a pod to open its sockets there. It also includes the permission to open the pinned maps. |
| `/sys/fs/bpf/rhodamine` | Reads and writes labels. The container does not have the other directories of `/sys/fs/bpf`, for example the maps of the CNI. |
| `/run/netns` and `/run/rhodamine`, read-only | Opens the network namespaces, and connects to the agent |

The proxy reads traffic that an attacker can select. If an attacker controls the proxy process, the attacker controls the labels of the node. The proxy is thus written in Rust, has a memory limit for each pod, and has no Kubernetes credentials.

### Privileges for sandboxes

The value [`agent.sandboxes`](../installation.md#sandboxes) is `false` by default. With `true`, the DaemonSet `node` has these privileges in addition:

| Privilege | Reason | Effect |
| :--- | :--- | :--- |
| `hostPID: true` for the pod `node` | The runtime of a sandbox is a process of the node. The agent finds it, and sends it a signal after the guards for its pod exist. | The agent and the wire proxy see all processes of the node, with their arguments. Because both have the user ID 0, they can also stop each of these processes. |
| `CAP_SYS_PTRACE` for the agent | Takes a copy of the packet socket from the runtime to attach a filter, and opens the network namespace of a runtime that stopped | The agent can read and change the memory and the open files of each process of the node. It is equal to root on its node also without this capability. |
| `CAP_NET_RAW` for the wire proxy | Accepts connections in the network of a pod whose addresses belong to the sandbox (`IP_TRANSPARENT`) | An attacker who controls the proxy can also read and forge the packets of the node, for example those of a pod that no policy selects. |
| `CAP_NET_BIND_SERVICE` for the wire proxy | Answers a DNS query of a sandbox from the port of the DNS server | The proxy can open ports below 1024. |

### Controller

The controller has these permissions in the full cluster:

| Resource | Verbs | Reason |
| :--- | :--- | :--- |
| `flowlatticepolicies`, `declassifierbindings`, `compartmentdictionaries` | `get`, `list`, `watch`, and `patch` of the status | Compiles policies and reports their conditions |
| `flownodes` | `get`, `list`, `watch`, `create`, `delete`, and `update` of the status | Stores the public keys and the capabilities of the nodes |
| `pods`, `nodes`, `services`, `endpointslices`, `persistentvolumeclaims`, `servicecidrs` | `get`, `list`, `watch` | Resolves the targets of a policy and the labels of the pods |
| `secrets` | `list`, `watch` (metadata only), and `get` | Reads the annotations. Reads the value of a Secret only if a guard has it as its `credential`, and only if the annotation of the Secret permits the hosts of this guard. |
| `configmaps` | `list` (metadata only) and `create` for all names, `patch` and `delete` for `rhodamine-interception-ca` | Publishes the interception CA in the namespaces that use it |
| `tokenreviews` | `create` | Authenticates the agents and the enforcers |

If `controller.removeNodeTaint` is `true`, the controller also has the permission `patch` for `nodes`. RBAC cannot limit it to one taint. A person who controls the controller can then change the labels and the taints of each node, and thus the nodes on which pods run.

It has these permissions in its own namespace:

| Resource | Verbs | Reason |
| :--- | :--- | :--- |
| `secrets` | `create` for all names; `get` and `update` for `controller-ca`, `geneve-key`, `interception-ca`, and `dictionary-epochs` | Stores its keys and the state of the compartments |
| `configmaps` | `patch` for `ca` | Publishes the CA of the controller for the agents and the enforcers |
| `leases` | `create` for all names; `get` and `update` for `controller` | Selects the leader |
| `events` | `create`, `patch` | Reports a change of the leader |

> [!WARNING]
> RBAC cannot limit the permission `list` to metadata. A person who controls the controller, or who has a token for its ServiceAccount, can thus read the data of all Secrets in the cluster. The permission `get` adds nothing to this.

### Cleanup job

The kernel continues to use the rules when no agent runs. `helm uninstall` thus starts the job `cleanup`, which removes the programs from each node and then deletes the DaemonSet. Its ServiceAccount has `get`, `patch`, and `delete` for the DaemonSet `node`, and `list` for pods, in the namespace of Rhodamine.

These permissions are equal to root on each node. The ServiceAccount, its Role, and its RoleBinding are thus hooks of the chart: Helm creates them for the removal, and deletes them when the job is complete. If the job fails, they stay. Then correct the cause and start `helm uninstall` again.

### Local access to the agent

The agent has a Unix socket at `/run/rhodamine/agent.sock` with the mode 0600. It has no other authentication. `rhodaminectl flows` starts a command in the container of the agent, and thus needs the permission `create` for `pods/exec` in the namespace of Rhodamine. This permission is equal to root on all nodes. Give it only to the administrators of the nodes.

Before Kubernetes 1.35, the permission `get` for `pods/exec` is also sufficient to start a command, because a WebSocket connection starts with a `GET` request. A role that can read all resources contains this permission. Do not bind such a role in the namespace of Rhodamine or in the full cluster.

## Keys

| Key | Owner | Location | Rotation | Validity after rotation |
| :--- | :--- | :--- | :--- | :--- |
| Live key, Ed25519 | wire proxy | Memory | 30 minutes | 10 minutes |
| Storage key, Ed25519 | wire proxy | Memory | 24 hours | 7 days (`keys.storageRetention`) |
| Geneve key, SipHash | controller | Secret `geneve-key`, and all nodes | 24 hours | 10 minutes |
| Controller CA, ECDSA P-256 | controller | Secret `controller-ca` | 243 days | Until its end, 365 days after its creation |
| Interception CA, ECDSA P-256 | controller | Secret `interception-ca`, and each node that has a pod with the TLS mode `Intercept` | 243 days | Until its end, 365 days after its creation |
| Server certificate of the controller | controller | Memory | 24 hours at most | |
| Interception certificates | wire proxy | Memory | 24 hours at most | |
| Credential of a guard | You | Your Secret, the memory of the controller, and each node that has a pod with this guard | You | Some seconds |
| Tokens and TLS certificate of the enforcer | You | Your Secrets | You | |

The private keys of the nodes are never in the Kubernetes API. A restart of the wire proxy makes new keys. The public keys are in the status of the `FlowNode` objects.

A CA goes to the clients 61 days before it signs. A workload that reads the ConfigMap `rhodamine-interception-ca` one time at its start must thus start again at least one time in each 60 days.

If the controller does not operate, the nodes continue to use their last keys. The other nodes accept these keys for `keys.emergencyValidity`, which is 24 hours by default. A longer time also increases the time that a stolen key is valid.

### Replace a key after a disclosure

| Key | Procedure | Effect |
| :--- | :--- | :--- |
| Live key and storage key of a node | Delete the `FlowNode` object of the node. Then delete the pod of the DaemonSet `node` on this node. | The other nodes and the gateways reject the old keys immediately, also for stored messages in brokers. Flows of the node through the proxy fail until the proxy has new keys. |
| Geneve key | Delete the Secret `geneve-key` | The controller makes a new key immediately. UDP packets between governed pods on different nodes are lost until all nodes have the new key. TCP continues. |
| Controller CA | Delete the Secret `controller-ca` | The controller makes a new CA immediately. An agent cannot connect again until the kubelet updates the ConfigMap in its pod. |
| Interception CA | Delete the Secret `interception-ca` | The controller makes a new CA immediately. Applications that have the old CA reject the new certificates until they read the ConfigMap again. |

Obey the sequence for the keys of a node. If you delete the pod first, you then delete the new keys together with the `FlowNode` object. The agent sends them again only at the next rotation or connection.

### Replace a node after an attack

If an attacker had root on a node, do these steps in this sequence:

1. Stop the machine. If you need it for an analysis, disconnect it from the network. A machine that can connect to the API server can use the credentials of its kubelet to make its `Node` object again.
2. Delete the `Node` object. The controller ends the stream of this node and rejects each new connection. Before it sends a private key to a node, it reads the `Node` object from the API server. The node thus cannot get the new keys of step 4 or publish a key.
3. Delete the `FlowNode` object with the same name. Without this step, the live key stays valid for 10 minutes. The storage key stays valid for 7 days, because brokers can have messages of the node.
4. Delete the Secrets `geneve-key` and `interception-ca`. UDP packets between governed pods on different nodes are lost until all nodes have the new Geneve key. TCP continues.
5. Start the applications again that read the interception CA only at their start.
6. Replace the Secrets of the pods that were on the node.

The condition `Connected` of the `FlowNode` object becomes false after step 2, but this does not show that the stream ended. You do not have to wait between the steps.

### Identity of an agent

An agent authenticates to the controller with a ServiceAccount token or an X.509-SVID. For a token, the controller asks the API server, and accepts it only if all of these conditions are true:

* The audience is `rhodamine-controller`.
* The ServiceAccount is `agent` or `enforcer` in the namespace of the controller.
* The token belongs to a pod that exists, and that has this ServiceAccount.

The node name comes from this pod. An agent can publish keys only for its own node. It sends each public key with a signature of the private key over the node name, the usage, and the epoch. The controller thus rejects the public key of a different node. With SPIFFE, the ID must be `/rhodamine/node/<node>` or `/rhodamine/gateway` in the trust domain.

With tokens, the controller does one authentication at a time for each client address. It rejects a second stream with the code `ResourceExhausted`. After a failure, the address stays in use for one second. This limits the number of tokens that the API server must examine for a client without credentials.

A pod in the host network has the address of its node. It can thus stop a new stream of the agent of this node. The agent continues with its last configuration and tries again.

## What a person with access can do

### Control of a governed pod

This is the attacker for whom Rhodamine is made. The attacker runs code in a container of the pod, without added capabilities. The attacker can do these things:

* Send data to each destination whose guards accept the label of the pod.
* Increase the label of the pod, and thus stop its own traffic.
* Encode data in the time between packets, or in the selection of permitted destinations.
* Write data to a volume. Rhodamine checks this only for a PersistentVolumeClaim with a [guard](../guides/secrets-and-volumes.md#limit-the-data-in-a-volume).
* Open files in a volume with a guard until the map for these files is full. Other pods can then not open such a file for write.
* Write data to the standard output. The log collector of the cluster can send it to a system that no guard protects.
* Use all of the memory limit of its pod in the wire proxy. The connections of this pod then fail.
* Make a destination stricter for other pods of the node that have the same policies. The pod does this with false DNS answers. See [DNS](../limits.md#dns).
* Fill a map of the kernel that all pods of the node use. New flows of other pods then fail. See [Kernel and scale](../limits.md#kernel-and-scale).
* Get the external label at a gateway whose route has the mode `optional` or `ingress`. A [guard at the source](../guides/gateways.md#guard-at-the-source) stops this.
* In `ContextLeaseScope`, send the data of one request with the lease of a later one. See [Attacks on the process](../guides/context-leases.md#attacks-on-the-process).

The attacker cannot lower a label, change a rule, sign an envelope, or use a socket type that the guards do not see. Node privileges change this, as the next section describes.

### Governed pods with privileges

> [!WARNING]
> A governed pod with one of these [privileges or runtime classes](../concepts/policies.md#pods-with-privileges) can avoid the guards. A normal container has none of them.

The kernel finds the pod of a packet from the socket of the packet. A process with `CAP_NET_ADMIN` in the network namespace of the pod can make packets without such a socket:

* It can make a tunnel device. The guards see only the inner address, and the packets leave the pod in the tunnel.
* It can write packets to `/dev/net/tun` and let the kernel forward them.
* It can add a NAT rule. The wire proxy opens its connections in the network namespace of the pod. The rule thus changes the destination of a plain request that a guard permitted. The tunnel to a governed pod detects this, because it checks the key of the other node.

Before Linux 6.6, such a process can also remove the filter that [copies shared memory](../internals/datapath-flows.md#memory-that-a-packet-shares-with-its-sender) into a packet. It can then change data after the check of the label.

Use the Pod Security level `baseline` or `restricted` for each namespace with governed pods. Both reject all of these settings:

```yaml
apiVersion: v1
kind: Namespace
metadata:
  name: claims-prod
  labels:
    pod-security.kubernetes.io/enforce: baseline
```

The init container of a service mesh needs `CAP_NET_ADMIN`. If you use such a mesh together with Rhodamine, use the CNI mode of the mesh. The pods then do not need the capability.

A `hostPath` volume can contain the socket of the container runtime or the files of the agent. A process that can use them controls the node.

The condition `PodsConfined` of the policy and the metric `rhodamine_controller_unconfined_pods` report a pod with one of these privileges or runtime classes. The guards of the policy stay in effect for the traffic that the kernel can assign to the pod.

A governed pod with `hostNetwork: true` has more limits. Its connections go through the guards, but it is never blocked before its registration. It also does not receive the labels of other governed pods through the wire proxy.

### RBAC on the resources of Rhodamine

| Permission | What it permits |
| :--- | :--- |
| Write `FlowLatticePolicy` in a namespace | Remove or change the guards and the sources of the pods in the namespace. Fast changes can fill the [maps of a node](../limits.md#kernel-and-scale), and this can stop new pods and DNS queries of other namespaces. A new address of a DNS name in their guards can then have no guard. |
| Write `DeclassifierBinding` in a namespace | Select the program that can lower a label, within the grants of the cluster |
| Write `CompartmentDictionary` | Give each namespace the permission to lower labels. Remove compartments. |
| Write `flownodes/status` | Add a public key for a node, and then sign each label as this node. This is equal to the control of all labels. |
| Write annotations of Secrets and PersistentVolumeClaims | Remove the label for new pods. With the permission to write a policy in the same namespace, send the value of a Secret to a different host. |
| Write a Service that a policy refers to | Add addresses to the sources and the guards of the policy, also in a different namespace. A gateway then accepts envelopes for these addresses, if a route names the guard. With many addresses, the policies are above a [limit](../limits.md#policies-and-services-of-one-namespace), and new pods can be without a network. |
| Create or change pods in a namespace | Start a pod that no policy selects, and read the Secrets of the namespace in it |
| `pods/exec` and `pods/attach` in the namespace of a declassifier | Run a different program in the pod, or send input to its program. Rhodamine compares the digest of the image, and not the process, so this program can lower a label within the grant. |
| Create pods or tokens for the ServiceAccount `agent` in the namespace of Rhodamine | Authenticate as a node, and publish keys for it |
| Create pods or tokens for the ServiceAccount `cleanup` in the namespace of Rhodamine, while you remove the release | Change the DaemonSet `node`, and run code as root on each node |
| Create pods or tokens for the ServiceAccount `controller` in the namespace of Rhodamine | Read all Secrets of the cluster |
| Write the Secrets in the namespace of Rhodamine | Replace each key of the controller |

A person who can create pods in a namespace can thus avoid each policy that selects pods by their labels. Use a policy with `workloadSelector: {}` in each namespace that has sensitive data. [Policies](../concepts/policies.md#more-than-one-policy) has an example. Only a person who can write policies can then start a pod without guards.

These permissions let a person read data from a governed pod, and Rhodamine does not see it: `pods/exec`, `pods/attach`, `pods/portforward`, `pods/log`, and `pods/ephemeralcontainers`. The data goes from the kubelet to the API server, and not through the network of the pod. The process that `kubectl exec` starts is in the pod, so its own network traffic has the guards.

### Root on a node

A person with root on a node, or an attacker who leaves a container, controls all labels of this node. The attacker can also do these things to other nodes:

* Sign an envelope with each label for all pods of the cluster. The receiver knows the node that signed the envelope, but it does not compare the node with the workload ID.
* Read the Geneve key, and send packets with the label and the address of a pod of a different node.
* Read the key of the interception CA, if a policy uses the TLS mode `Intercept`. A node without such a pod can get the key also, because it can make a mirror pod that the policy selects. This CA is the same for the full cluster. With access to the network path, the attacker can read the TLS traffic of each application that trusts the CA.
* Read the Secrets that the kubelet gave to the pods of the node, and the credentials of the guards for these pods.
* Report the address of a pod of a different node, or an external address, as the address of its own pod. The proxies of all nodes then expect the compromised node at this address. TCP connections from governed pods to the address fail. If the attacker also controls the network path, the attacker receives their data.
* Report external addresses, or addresses of a different node, as addresses of its own node. A policy for a Service then also applies to them at the numbers of its node ports. See [Node and node](../internals/threat-model.md#2-node-and-node).
* If a pod of the controller runs on the node, use its ServiceAccount token to read all Secrets of the cluster. Run the controller on nodes that have no pods of tenants. The values `controller.nodeSelector` and `controller.tolerations` select these nodes.

The attacker cannot sign with the key of a different node, change the policies, or lower a label on a different node.

The nodes of your cluster can have different levels of trust. If they do, use the workload ID in a Cedar or Rego policy only together with a different condition. A node with a low level of trust can sign an envelope with each workload ID.

Do not run code that you do not trust on the same nodes as sensitive workloads. A sandbox with a different kernel, such as Kata Containers or gVisor, makes it more difficult to leave the container. Rhodamine applies the guards to a pod in such a sandbox only with the value [`agent.sandboxes`](#privileges-for-sandboxes). Without it, the controller reports the pod as one that can avoid the guards. See [Sandbox runtimes](../limits.md#sandbox-runtimes) and [Governed pods with privileges](#governed-pods-with-privileges).

## Network policies

Rhodamine does not replace NetworkPolicy. A NetworkPolicy limits which pods can connect. Rhodamine limits which data can go through a permitted connection. The wire proxy keeps the address of the pod and the destination port, so your existing policies continue to apply.

The wire proxy uses a connection between two governed pods again for the next connection of the application, until 60 seconds after its start. If your CNI keeps the open connections after a change of a NetworkPolicy, the change thus applies to all new connections only after 60 seconds.

Permit these connections:

| From | To | Port | Function |
| :--- | :--- | ---: | :--- |
| Nodes, enforcers | controller | 9443 | Configuration |
| Envoy gateways | enforcer | 9191 | `ext_authz` |
| Envoy filter | enforcer | 9192 | Configuration of the filter |
| Monitoring | agent | 9464 | Metrics |
| Monitoring | wire proxy | 9465 | Metrics |
| Monitoring | controller | 9466 | Metrics |
| Monitoring | enforcer | 9467 | Metrics |

The ports for metrics have no authentication and use plain HTTP. The agent and the wire proxy listen on all addresses of the node. Most CNIs do not apply a NetworkPolicy to the network of the node. Use the firewall of the nodes to limit these two ports to your monitoring system.

The `ext_authz` port also has no authentication. A client that can connect to it can use a copied envelope before the gateway receives the original. Permit only the gateway.

Events go to an OpenTelemetry collector if you set `OTEL_EXPORTER_OTLP_ENDPOINT` in `agent.env`. An event contains names of pods, addresses, paths of internal requests, and labels. Protect the collector and its storage in the same way as an audit log.

A receipt of a declassification can be lost after the output left. The wire proxy waits only until the receipt is in its queue in memory. [Lost receipts](../reference/events.md#lost-receipts) has the conditions. Do not use the receipts as the only proof that each declassification is known.

## Namespaces without governed pods

Do not write a policy that selects pods in these namespaces:

* the namespace of Rhodamine
* `kube-system`
* the namespaces of the CNI, the CSI drivers, SPIRE, and the log collectors

A policy sends the traffic of these pods through the wire proxy, and the wire proxy needs these pods to start. After a restart of all nodes, both would wait for each other.

After a restart of a node, the directory `/run` is empty, and the agent has no saved configuration. Until its first connection to the controller, it registers only these pods:

* the pods of the namespaces in `agent.bootstrapNamespaces`. The default is `kube-system`. The namespace of Rhodamine is always included.
* the pods in the network of the node
* the pods that have a running container when the agent loads the programs into the kernel

Add each namespace that has a pod which the controller, the agent, or the pod network needs. Examples are the namespaces of the SPIRE server and of the SPIFFE CSI driver.

> [!NOTE]
> A pod in a bootstrap namespace can use the network before its policy arrives. Do not run applications with sensitive data in these namespaces.

A pod that no policy selects has no label. If a governed pod sends data to it, the label is lost, and it can send the data to all destinations. Add a guard for each destination without a policy that must not receive sensitive data.

## Checklist for production

| Check | Command or setting |
| :--- | :--- |
| Each node supports the necessary functions | `rhodaminectl check` before the installation, and `kubectl get flownodes` after it |
| New pods are blocked until their registration | `agent.unregisteredPods: Block`, which is the default |
| Each namespace with sensitive data has a policy with `workloadSelector: {}` | `rhodaminectl status` |
| All policies are in effect | The condition `Accepted` of each policy is true, and the mode is `Enforce` |
| No governed pod can avoid the guards | The condition `PodsConfined` of each policy is true |
| Pods cannot read the kernel log | `kernel.dmesg_restrict=1` on each node. See [Limits](../limits.md#data-that-rhodamine-does-not-see). |
| No guard against an attacker has `FailOpenWithAlert` | [Failure mode](../concepts/policies.md#failure-mode) |
| Namespaces with governed pods have Pod Security `baseline` or `restricted` | `kubectl get namespaces -L pod-security.kubernetes.io/enforce` |
| Only administrators can write `compartmentdictionaries`, `flownodes`, and `flownodes/status` | `kubectl auth can-i --list --as <user>` |
| Only administrators can create pods and tokens, read Secrets, and `get` or `create` `pods/exec`, in the namespace of Rhodamine | The same command with `--namespace rhodamine-system` |
| Secrets are encrypted in etcd | The configuration of your control plane. The Secrets of the controller contain CA keys. |
| Users cannot set `externalIPs` of a Service | Start the API server with the admission plugin `DenyServiceExternalIPs`. Such a Service can receive the traffic for an address that belongs to a different workload. |
| Each namespace of a tenant has a limit for the number of its policies | A ResourceQuota with `count/flowlatticepolicies.rhodamine.isochore.github.io`. The controller and all nodes keep the policies of all namespaces in memory. |
| Two controller replicas on different nodes | `controller.replicas` is 2 by default. The scheduler can still put both on one node, so examine `kubectl get pods --namespace rhodamine-system --output wide`. |
| The clocks of the nodes are synchronized | The alert `RhodamineClockDifference` in [Observability](observability.md#alerts) |
| Only the monitoring system can connect to the ports 9464 to 9467 | NetworkPolicy, and the firewall of the nodes |
| The internal address ranges are correct | `internalCIDRs` contains the ranges of pods and nodes, and no address outside your control. Before Kubernetes 1.33, it must also contain the range of the Services. If the list is empty, the controller uses all private and link-local ranges. |
| The cloud metadata server has a source or a guard | See [Limits](../limits.md#cloud-metadata-server) |
| Images come from a registry that you trust, with a digest | `image.repository`, and `image.digests` for each component |
| Alerts exist for violations, for lost events, and for a node without a connection | [Observability](observability.md) |

## Related documents

* [Architecture](../concepts/architecture.md)
* [Limits](../limits.md)
* [Policies](../concepts/policies.md)
* [Gateways](../guides/gateways.md)
* [Observability](observability.md)
* [Troubleshooting](troubleshooting.md)
