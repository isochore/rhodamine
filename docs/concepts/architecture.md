# Architecture

Rhodamine has a control plane in one namespace and two programs on each node. The control plane compiles policies. The node programs give a [label](labels.md) to the data that each pod receives, and stop the flows that a guard does not accept. A pod that at least one policy selects is a governed pod.

This document describes the components, the start of a pod, and the path of a packet and of an HTTP request. It also gives the behavior when a component stops. [Design decisions](../internals/design-decisions.md) has the reasons for the design. [Kernel datapath](../internals/datapath.md), [Wire proxy](../internals/wire-proxy.md), and [Control plane](../internals/control-plane.md) describe each part in detail, and [Wire formats](../internals/wire-formats.md) has the layouts.

## Components

```mermaid
flowchart TB
    API["Kubernetes API"]
    subgraph SYS["Namespace rhodamine-system"]
        CTRL["controller"]
        ENF["enforcer (optional)"]
    end
    subgraph NODE["Worker node"]
        AGENT["agent"]
        WIRE["wire proxy"]
        KERNEL["eBPF programs and maps"]
        subgraph POD["Network namespace of a governed pod"]
            APP["application"]
            LISTEN["listeners of the wire proxy"]
        end
    end
    PEER["wire proxy of a different node"]
    GW["Envoy gateway"]

    API <-->|"policies, pods, status"| CTRL
    CTRL -->|"configuration, gRPC over TLS"| AGENT
    CTRL -->|"public keys, guards"| ENF
    AGENT -->|"configuration, Unix socket"| WIRE
    AGENT -->|"rules, labels of new pods"| KERNEL
    WIRE <-->|"labels in shared memory"| KERNEL
    APP -->|"connect, send, receive, open"| KERNEL
    KERNEL -->|"redirect"| LISTEN
    LISTEN --- WIRE
    WIRE <-->|"TLS 1.3 tunnel with labels"| PEER
    WIRE -->|"request with a signed label"| GW
    GW -->|"check"| ENF
```

| Component | Runs as | Function |
| :--- | :--- | :--- |
| controller | Deployment | Compiles policies into policy sets, and finds the label of each pod at its start. It stores the public keys of the nodes, and sends the configuration to the agents and the enforcers. Each replica can serve them, and writes the `FlowNode` objects of its agents. Only the leader writes the status of the other objects, the Secrets of Rhodamine, and the ConfigMaps with CA certificates. |
| agent | Container of the DaemonSet `node` | Loads the eBPF programs, registers the pods of its node, writes rules to the kernel, and collects the events. It is the only client of the controller on a node. |
| wire proxy | Container of the DaemonSet `node` | Reads HTTP, gRPC, Model Context Protocol (MCP), Agent2Agent (A2A), CloudEvents, Kafka, NATS, and DNS. It applies the guards that need the content of a request, and signs labels. |
| eBPF programs | In the kernel of each node | Join labels and apply guards at each packet and at each connection. They continue to run when the agent stops. |
| enforcer | Deployment, optional | Verifies signed labels for an Envoy gateway. See [Gateways](../guides/gateways.md). |
| Envoy filter | WebAssembly module in Envoy, optional | Verifies signed labels in the gateway itself. |

### Trust between the components

| Component | Trusts | Does not trust |
| :--- | :--- | :--- |
| controller | The Kubernetes API | The node name in a message. It reads the name from the credential of the agent. |
| agent | The controller, which it authenticates with a CA certificate or a [SPIFFE](https://spiffe.io) ID. Also the kernel, the kubelet, and the container runtime of the node. | The applications |
| wire proxy | The agent, through a Unix socket that only root can open. The public keys from the controller. The wire proxy of a different node, for the pods of that node. | The applications, their headers, and all other network peers |
| eBPF programs | The agent and the wire proxy, which write to the maps | The applications |
| enforcer | The controller | The clients of the gateway |

The wire proxy parses data that an attacker can select. It thus has no Kubernetes credentials, and the agent gives it only the configuration of its node. The [security document](../operations/security.md) has the privileges of each component.

## From a policy to a rule

The controller reads the policies, the dictionary, the Services and their endpoints, the pods, the nodes, and the metadata of Secrets and PersistentVolumeClaims. It reads the value of a Secret only for a guard with a `credential`. After a change, it compiles all policies that select a pod into one policy set and sends the differences to the nodes.

A policy set does not change. For a new version, the agent does these steps:

1. It writes the rules of the new set to the kernel. The old set stays in use.
2. It sends the new set to the wire proxy, and waits for the confirmation. For a pod that runs, it waits 3 seconds at most.
3. It changes the set of the pod with one write.
4. It removes the old set 30 seconds after its last use.

A packet thus gets the rules of the old set or of the new set, and never a mixture. The new set also applies to open connections.

## State in the kernel

The agent pins the programs and the maps in `/sys/fs/bpf/rhodamine`. These maps have the most important state:

| Map | Content |
| :--- | :--- |
| `pods` | For each pod cgroup: the slot of its label, its policy set, and its scope |
| `labels` | For each slot: the label of the pod and its direct label |
| `rules` | For each policy set, port, protocol, and address block: the source label and the guards |
| `fqdn_rules` | The same for each address in a DNS answer |
| `peers` | The addresses of all governed pods of the cluster |
| `flows` | For each connection that goes to the wire proxy: the original destination |
| `proxied` | The mark of each listener of the wire proxy, and the original destination of each connection that it accepted |

A slot is the position of a pod in the map `labels`. [Direct label](labels.md#direct-label) describes the second label.

A map that contains labels has no automatic removal of old entries, because that would remove a label without a report. If such a map is full, the operation fails, and the agent reports the event `MAP_FULL`.

The wire proxy maps the array `labels` into its memory. It reads a label without a system call, and the kernel and the proxy see each change of the other immediately.

## Start of a pod

A pod must not send data before its label and its rules exist. The kernel thus drops the packets of a pod until the agent registers it. This is the value `Block` of `agent.unregisteredPods`, which is the default.

```mermaid
sequenceDiagram
    participant R as Container runtime
    participant A as agent
    participant K as Kernel
    participant W as wire proxy
    R->>K: Makes the cgroup and the network namespace
    K-->>A: Reports the new cgroup
    A->>R: Asks for the UID, the addresses, and the network namespace
    Note over A: Finds the configuration of the pod
    A->>K: Writes the rules, the initial label, and the labels of the volumes
    A->>W: Sends the pod and its policy set
    W->>K: Opens its listeners in the network namespace
    W-->>A: Confirms
    A->>K: Steers inbound connections, and writes the entry of the pod
    Note over K: The pod has a network
```

The containers of the pod can start while this occurs. An application that connects too early does not get an error, because TCP and DNS clients send lost packets again. The first probe of the kubelet can fail: TCP sends its packet again after one second, and this is also the default timeout of a probe. [A probe fails](../operations/troubleshooting.md#a-probe-fails) has the correction.

The agent finds the configuration in this order:

1. The controller sent the pod with this UID. It also sends a pod that no policy selects. Such a pod has no policy set, and thus no guards. For a [static pod](../guides/secrets-and-volumes.md#static-pods-and-mirror-pods), the agent uses the namespace and the name in place of the UID.
2. The agent knows no policy of the namespace, and the namespace is that of Rhodamine or is in `agent.bootstrapNamespaces`. The agent registers the pod immediately, without a policy set.
3. The controller did not send the pod in 5 seconds. The agent does not wait if its last connection to the controller ended more than 5 seconds ago. The pod gets the default of its namespace. This is a policy set with all policies of the namespace, and the join of the labels of all annotated Secrets and PersistentVolumeClaims in it. If the agent knows no policy of the namespace, the pod gets no policy set.
4. A policy of the namespace does not compile. The controller does not send a pod that this policy selects, and the default of the namespace has no policy set. The policies of a namespace can also be above a [limit](../limits.md#policies-and-services-of-one-namespace). The same then applies to each pod for which the controller has no policy set. The agent does not register such a pod, and the pod stays without a network. A pod that runs keeps its last policy set, but it is not an attested [declassifier](../guides/declassification.md).

An agent that never had a configuration registers only these pods, without a policy set:

* the pods in the namespace of Rhodamine and in the namespaces of `agent.bootstrapNamespaces`. The default is `kube-system`. The controller, the CNI, and the cluster DNS can thus start on a new cluster.
* the pods that have a running container when the agent loads the programs into the kernel. An installation thus does not stop them. They get their policy set after the first configuration arrives.

The container runtime can give the address of a stopped pod to a new pod while the stopped pod still exists in the API. If two pods have the same address, the kernel uses the label of the pod that runs.

A pod in the host network namespace is never blocked. Otherwise, a stopped agent could stop the CNI or a static API server.

## Path of a packet

The eBPF programs find the pod of a packet from the cgroup of its socket. A process that makes a child cgroup thus stays in its pod.

This is the check for each packet that leaves a governed pod:

```mermaid
flowchart TD
    P["Packet leaves the pod"] --> LO{"Loopback?"}
    LO -->|yes| PASS["Send"]
    LO -->|no| PARSE{"Can the program read it?"}
    PARSE -->|no| DROP["Drop"]
    PARSE -->|yes| BOTTOM{"Does the pod have a label?"}
    BOTTOM -->|no| PASS
    BOTTOM -->|yes| PEER{"To a governed pod?"}
    PEER -->|yes| CARRY{"Does Geneve carry the label?<br/>(not for TCP)"}
    CARRY -->|no| DROP
    PEER -->|no| RULE{"Do all guards accept the label?"}
    CARRY -->|yes| RULE
    RULE -->|yes| PASS
    RULE -->|no| DROP
```

The check runs for each packet and not only at the start of a connection. If the label of a pod increases, a connection that was open before that stops at its next packet. The check also includes raw IP sockets.

If a guard in the mode `Audit` does not accept the label, the kernel reports the packet and sends it. For the same pod, destination, and rule, the kernel sends one event each second at most.

For a packet that arrives, the kernel joins the source label of the sender before the application can read the data:

* the labels of all sources that select the address
* the label of the sending pod, if it is a governed pod
* the default external label, if no source replaces it

A packet without data, such as a TCP acknowledgment, does not change the label.

### Connections

The kernel does the same check when the application connects or sends a UDP message. The application then gets the error `EPERM` immediately, and not a timeout. At this time, the kernel also selects the path:

| Destination | Path |
| :--- | :--- |
| A guard or a source needs the content of the request | wire proxy |
| TCP to a governed pod, or to a Service that has a governed pod | wire proxy, and then a tunnel |
| Port 53 | wire proxy |
| All other destinations | Direct |

The [policy document](policies.md#failure-mode) lists the guards and the sources that need the proxy.

For a connection to the proxy, the kernel saves the original destination and changes the destination to `127.0.0.1:15480`, or to `127.0.0.1:15481` for DNS. These are listeners of the wire proxy in the network namespace of the pod. The application still sees the original address. The node has no open port for the proxy.

The kernel keeps the original destination in `flows` only while the socket of the application is open. When the wire proxy accepts the connection, the kernel copies the entry to the accepted socket. The proxy uses this copy and not the address of the client. A different process that later uses the same address and port thus cannot get the identity of the application.

A different process in the same network namespace can take one of the ports while the proxy does not run. The wire proxy thus marks its listeners, and the kernel writes a stamp on each packet between an application and the proxy. The kernel uses the field `priority` of the packet for this. If the stamp of a packet is absent, or if the socket is not one of the proxy, the kernel drops the data. If no process has the port, the application gets `ECONNREFUSED`. If a different process has the port, the connection of the application gets no answer and fails with a timeout.

### Direct path and Geneve

A packet that goes directly to a governed pod has no space for a label. The kernel thus permits it only if the sender has no label. A pod with a label can send TCP to a governed pod through the tunnel of the wire proxy, but it cannot send UDP.

If the CNI has a Geneve device, Rhodamine can add the label to each packet that is not TCP as a Geneve option. With TCP, only the wire proxy carries a label. The option makes a packet 32 bytes larger, so [the MTU of the pods must be lower](../limits.md#traffic-between-governed-pods). The program runs at the Geneve device of the node. The option has an authentication tag, so a sender on the underlay network cannot forge it. The receiver joins the label before the pod gets the packet.

This needs Linux 6.6 and `agent.geneve: true`, and each node reports if it can do it. The kernel then permits a direct packet with a label if both nodes use the option. Such a receiver also drops a packet that comes from a governed pod of such a sender without a correct option. The kernel gives a direct packet to a pod only if a correct option from the same address arrived in the last second. A receiver that lost its programs thus cannot use an old label for a longer time. See [New Geneve device of the CNI](../limits.md#new-geneve-device-of-the-cni).

For UDP to a Service, `kube-proxy` or the CNI selects the endpoint outside the pod, and the pod sees only the address of the Service. A pod with a label can thus send such a packet only to a cluster address. Each endpoint must be a governed pod on a node with Geneve. A reply also shows only the address of the Service. Before the address of the sender changes, the kernel stores the label of each direct packet at the destination address. If the source of a packet is a Service or an unknown address, the receiver also gets this stored label. See [Addresses of a Service](../limits.md#addresses-of-a-service).

If you change `agent.geneve` to `false`, the node stops only the program that adds the option. The program that reads it stays until the node restarts, because other nodes can send labels until they know the change.

## Path of an HTTP request

This example has a governed client and a governed server on two nodes:

```mermaid
sequenceDiagram
    participant C as Client application
    participant WA as wire proxy, node A
    participant WB as wire proxy, node B
    participant S as Server application
    C->>WA: Request. The kernel changes the destination.
    Note over WA: Removes x-rhodamine-* headers<br/>Finds the lease, the method, and the MCP tool<br/>Compares the label with the guards
    WA->>WB: Opens a TLS 1.3 tunnel, sends its label
    Note over WB: Checks that the key belongs to<br/>the node of the client address
    WA->>WB: Request with an envelope
    Note over WB: Verifies the envelope<br/>Joins its label into the server
    WB->>S: Request
    S->>WB: Response
    Note over WB: Reads the label of the server<br/>Compares it with the guards for the client
    WB->>WA: Response with an envelope
    Note over WA: Joins the label of the response into the client
    WA->>C: Response
```

### Outbound

1. The proxy accepts the connection and reads the original destination from its socket. It resets a connection that has none.
2. It finds the protocol from the first bytes: HTTP/1, HTTP/2, TLS, or a protocol that it does not know. A server can speak first, so the proxy opens the connection to the server before it knows the protocol. The guards of the destination must accept the label for each type of traffic. The proxy does this immediately for a server that is not a governed pod, and after 10 milliseconds without data for a governed pod.
3. For each HTTP request, it removes all `x-rhodamine-*` headers of the application. It keeps the value of `x-rhodamine-lease`, which selects the [lease](../guides/context-leases.md).
4. It reads the label and compares it with each guard of the destination. If a guard does not accept the label, the proxy answers with HTTP 403, or sends the request to a [declassifier](../guides/declassification.md).
5. It selects an endpoint of the Service and connects to it from the network namespace of the pod. The server thus sees the address of the pod, and a NetworkPolicy continues to apply. If the pod is new, the node of the server possibly does not know its address, and the application answers in place of the proxy. The proxy sends no data in this condition, and tries again for about 3 seconds.
6. It compares the label again, because the connection took time, and sends the request. If the destination is in the cluster, it adds an [envelope](../internals/envelope.md) with the label. An envelope binds a label to one message. It does not send labels to destinations outside the cluster.
7. While it sends the body, it compares the label for each part. If the label increases above a guard, the proxy resets the request.
8. It joins the source label of the server and the label in the response before the application receives the first byte.

If the proxy cannot read the traffic, for example TLS of the application, it copies the bytes. All guards of the destination then apply, as if each condition on the request matched.

### Inbound

1. The kernel gives a connection from a governed pod to the listener of the wire proxy. The destination port does not change. In `ContextLeaseScope`, the kernel gives the connections of all clients to the proxy, because each request needs a lease.
2. The proxies authenticate each other with the Ed25519 keys of their nodes. The receiver checks that the key belongs to the node of the client address. If the address of a new client did not arrive from the controller, the receiver waits for it. The connection also gives the two proxies a secret key, which authenticates the envelopes in it. Each side sends its label first, and sends it again before the first data after a change. When a connection ends, the client side keeps the tunnel for 10 to 20 seconds. The next connection of the same pod to the same endpoint can use it, and starts with its own label. A tunnel gets no new connection 60 seconds after its start.
3. The proxy refuses a connection from a governed pod that has no tunnel. This can occur in the first seconds of a new pod, when the node of the client does not know its address. The client must then connect again.
4. For each HTTP request, the proxy verifies the envelope: the authentication code, the method, the host, the path, and the time. For a request without a tunnel, the envelope has a signature of the node, and the proxy also verifies that nobody used the envelope before. It answers with HTTP 403 if a check fails.
5. It joins the label into the server or into a new lease, and sends the request to the application. The application sees the address of its own pod as the client. In a sandbox, it sees `169.254.77.1` or `fd77:6972::1`. The header `x-forwarded-for` has the address of the client.
6. The response takes the same path. The guards of the server for the address of the client apply to it.
7. When the application closes its connection, the proxy completes the open requests and closes the connection of the client.

A connection that is not HTTP uses the same tunnel. The label then applies to the connection, and moves in both directions.

A client without a policy connects directly to the server, except in `ContextLeaseScope`.

## When a component stops

| Component | Continues | Stops |
| :--- | :--- | :--- |
| controller | All labels and guards. The agents keep the last configuration, also after a restart, because they have a copy in `/run/rhodamine`. | Changes of policies, Services, and pod addresses do not arrive. After 5 seconds, a new pod gets the default of its namespace. The status of objects does not change. |
| agent | All labels and guards of registered pods, and the wire proxy with its last configuration | New pods have no network. Events are not exported. Changes do not arrive. A declassifier cannot lower a label, because only the agent knows its image. |
| wire proxy | The kernel checks, and all direct flows | The flows that need the proxy fail, and open connections through it end. See [Failure mode](policies.md#failure-mode) for `FailOpenWithAlert`. |
| enforcer | The Envoy filter, with its last configuration | A gateway with `ext_authz` denies all requests. |
| Kubernetes API | The same as for the controller | The same as for the controller. A stream to an agent ends after 1 hour at most, and the agent cannot authenticate again with a ServiceAccount token. |

### Time limits without the controller

The nodes continue to sign with the last keys that the controller distributed. The other nodes accept them until `keys.emergencyValidity` ends, which is 24 hours by default. After that, the flows between governed pods through the proxy fail. Direct flows continue.

If Geneve is active, the newest key stays valid for its normal time of 24 hours and for the emergency time. After that, UDP between governed pods on different nodes stops.

### Restart of the wire proxy

The proxy keeps its keys, leases, and connections only in memory. When it receives `SIGTERM`, it lets the open connections complete, and accepts new ones during this time. It then closes its listeners. After 25 seconds (`wire.drainSeconds`), it closes all connections that are left. The new process makes new keys, and is ready when the controller distributed them. A request in a lease that started before the restart carries the label of the pod, because the new process does not know the lease.

### Restart and update of the agent

A new agent replaces each program in one step, and the maps stay. Pods keep their labels, and open connections continue. If the memory layout of a map changed, the agent copies the map. The old and the new programs run together until the copy is complete.

The programs also continue to run when the DaemonSet `node` does not exist. `helm uninstall` thus starts a Job that removes them from each node before Helm deletes the DaemonSet. After that, the pods have no labels and no guards. See [Remove Rhodamine](../operations/upgrade.md#remove-rhodamine).

## Capabilities of a node

The agent examines the kernel at its start and does not compare version numbers. The columns of `kubectl get flownodes` show the result. The condition `FunctionsAvailable` is true if the kernel permits all functions, except for Geneve, which is an option of the installation.

| Capability | Needs | Without it |
| :--- | :--- | :--- |
| Process hooks | A kernel with the BPF LSM (Linux Security Module), or with `fmod_ret` programs. `fmod_ret` needs `CONFIG_FUNCTION_TRACER`, and Linux 6.4 on arm64. | A pod gets the labels of its Secrets and volumes at its registration, and not at the first read. The bounds of a [guard for a volume](../limits.md#guards-for-volumes) apply to all data of the pod. `AF_PACKET` sockets are not blocked. Data in a Unix socket between two pods has no label. Two pods can exchange data through the [keys of the kernel](../limits.md#keys-of-the-kernel). |
| Reliable process hooks | The BPF LSM, or a kernel that cannot [preempt a program](../limits.md#preemption-in-the-kernel). The LSM of Linux 5.15 is not sufficient. | The hooks stop most operations, but the labels do not depend on them. The effect is the same as in the row above. |
| `TaskScope` | Reliable process hooks and Linux 6.6 | The pod uses `SandboxScope`. |
| Unix sockets of two governed pods | A kernel that cannot preempt a program, and no [guard for a volume](../limits.md#guards-for-volumes) with `Enforce` that one of the pods can write to | [`connect` fails](../limits.md#unix-sockets-of-two-pods) for the types `SOCK_STREAM` and `SOCK_SEQPACKET`. |
| Geneve | `tcx`, which is in Linux 6.6 | A pod with a label cannot send UDP to a governed pod. |
| Sandboxes | Reliable process hooks, `tcx`, and [`agent.sandboxes: true`](../installation.md#sandboxes) | No guard applies to a pod with [gVisor or Kata Containers](../limits.md#sandbox-runtimes). |

All nodes need Linux 5.15 on amd64 or Linux 5.18 on arm64, cgroup v2, and BTF (the type information of the kernel). The command `rhodaminectl check` examines a cluster before the installation.

## Related documents

* [Labels](labels.md)
* [Policies](policies.md)
* [Security](../operations/security.md)
* [Limits](../limits.md)
* [Observability](../operations/observability.md)
* [Threat model](../internals/threat-model.md)
* [Design decisions](../internals/design-decisions.md)
