# Control plane

This document is for contributors who change the controller or the agent, and for security reviewers. It describes how a policy becomes a policy set, how each node gets its configuration, and how the agent registers pods. It also describes identity, keys, epochs, events, and status.

[Architecture](../concepts/architecture.md) has the components, the sequence for the start of a pod, and the behavior when a component stops. The controller is in `pkg/controller`, the compiler in `pkg/policy`, and the agent in `pkg/agent`.

## Principles

1. The controller does not make a decision for a flow. The nodes and the gateways decide with the last configuration that they have.
2. A configuration describes a state and not a change of a state. A client that missed messages gets the full state again.
3. Each value that a node uses for a decision has a version in its name or an epoch. Two versions can exist at the same time.
4. Private keys of a node stay on the node.

## Controller

### Replicas

Each replica watches the same objects, compiles the same state, and serves the streams of agents and enforcers. A second replica thus continues at once if one stops. Some writes need one writer, so they are only for the leader:

| Task | Replica |
| :--- | :--- |
| Watch, compile, serve streams | Each |
| Status of a `FlowNode` | The replica that has the stream of this node |
| Status of policies, bindings, and the dictionary | Leader |
| Secrets with keys and the epochs, ConfigMaps with CA certificates | Leader |
| End of retired keys, deletion of `FlowNode` objects | Leader |

Two replicas must not compile different sets from the same objects. The compiler thus has no random part, sorts its input, and names a set by its content. The epoch of the dictionary is the only state that depends on history. A replica uses a new epoch only after the leader stored it.

### Inputs

| Object | Used for |
| :--- | :--- |
| `FlowLatticePolicy` | Rules |
| `CompartmentDictionary` | Bits of the compartments |
| `DeclassifierBinding`, and the grants in the dictionary | Transforms that a node permits |
| `Pod` | Selection by policies, initial label, addresses, host ports |
| `Secret` (only metadata), `PersistentVolumeClaim` | Labels from annotations, the volume of each claim, and the hosts that can get a credential |
| `Secret` (one key), if the annotation permits it | The `credential` of a guard |
| `Service`, `EndpointSlice` | Addresses in `kubernetesService`, governed Services |
| `Node` | Node names, node addresses for node ports, removal of nodes |
| `FlowNode` | Public keys, capabilities, more node addresses for node ports |

### Build of a state

A change of an object starts a build after 20 milliseconds, so many changes give one build. After a build, the controller waits for four times the duration of that build. The builds thus use at most one fifth of a CPU, and the delay increases with the size of the cluster.

```text
build:
    dictionary = the accepted dictionary (see "Epochs of the dictionary")
    resolve each Service that a policy names, and each governed Service
    for each namespace with policies:
        default set = compile(all policies of the namespace)
        for each pod of the namespace, oldest first:
            set = compile(the policies that select the pod)
            if the namespace has no space for set: set = default set
    pods, peers, keys, bindings = from the other objects
    state = immutable segments: one for all nodes, one for each node, one for gateways
    replace the present state by one pointer
```

A set is compiled again only if one of its policies, the dictionary, or one of its Services changed. Each part of the configuration is a resource with a name and content. If the content did not change, the new state uses the same object as the old one. A comparison of two states thus compares only pointers for most resources.

### Policy compiler

The compiler makes one policy set from all policies that select a pod.

| Property | Combination |
| :--- | :--- |
| Sources for the same address | Join of the labels |
| Guards for the same address or the same claim | Meet of the bounds, separate for `Enforce` and `Audit` |
| Scope | The strictest: `SandboxScope`, then `ContextLeaseScope`, then `TaskScope` |
| Isolated heap in `ContextLeaseScope` | Only if all policies that set this scope permit it |
| Default external label | Join of all values. Without a value, it is public and untrusted. |
| `FailOpenWithAlert` | Only if each source and guard of the rule that needs the wire proxy permits it, and none has the TLS mode `Originate` |
| Protocol of a destination | Only if all values are equal. If not, the data is opaque. |
| Name that the dictionary does not have | In a source: all compartments. In a guard: not permitted. |

The steps are:

1. Change each source and each guard into items with address blocks, names, and ports. A Service becomes the cluster IPs with the service port and the [endpoints](#addresses-of-the-endpoints) with the target port. The [addresses of the nodes](#addresses-of-the-nodes) with the node port, external addresses, and the names of a load balancer are also included.
2. Add the default external label as a source for all addresses except the internal blocks.
3. [Fold](datapath.md#folded-prefixes) the prefixes of each port, and fold the wildcards of the names in the same way.
4. Make one rule for each different set of items, with the join, the meets, and the flags.
5. Name the set with the first 16 bytes of the SHA-256 of its content.

A guard for a PersistentVolumeClaim has no address. The set has a list of patterns for the names of claims, each with the number of its rule. The compiler folds these patterns in the same way as the names of DNS: the rule of the longest pattern that matches also has the guards of the shorter ones.

If a set has such patterns, the configuration of each pod also has the claims that the pod can write to. Each claim has its name and the name of its volume. The agent compares the names with the patterns. A new claim that a pattern matches thus does not change the set.

The result has no reference to a policy object, except the names of the guards for events. A gateway gets one set for each policy and not a combination, because a route names its guards one by one.

### Services and external addresses

A Service is a governed address if its selector matches a governed pod. This is true before an endpoint is ready, because a client can connect at the same moment as the first endpoint. [Services and replies](datapath-flows.md#services-and-replies) has the reason.

A user who can write a Service can put each address into it. If the controller trusted this, the user could make an address of a different team governed, or put it under a guard. These rules apply to an external address of a Service:

* The controller ignores it if it is a cluster IP or the address of a pod.
* If two Services have the same address, port, and protocol, the older Service has it.

### Addresses of the nodes

`kube-proxy` accepts a node port at each address in the local routing table of a node. The status of the `Node` object has only some of them. The address of the CNI bridge is one that it does not have, and pods on all nodes can connect to it.

Each agent thus reads this table every 5 seconds and reports the addresses. Most CNIs give the same address to the devices of all pods, so a new pod does not change the report. The agent does not report these addresses:

* Loopback addresses, because no guard applies to them.
* Link-local IPv6 addresses. Each device has a different one, and only its own link can use it. The compiler uses `fe80::/10` in their place.
* The addresses of the device `kube-ipvs0`. `kube-proxy` puts the address of each Service there, and gives them no node port.

A compromised node can report false addresses. The controller uses a reported address only for node ports, host ports, and endpoints in the network of the node. A rule for a Service always has a port, and a lookup [combines it with the rule for all ports](datapath.md#lookup). The report can thus add a source or a guard to an address, but cannot remove one. The default external label also stays, because it is in the rule for all ports.

Alternative: a rule for all internal blocks with the port. It needs no report. But it also applies to each server that has the same port number, for example a node port of a different cluster.

### Addresses of the endpoints

An `EndpointSlice` object has the addresses of one IP family. If a Service has only IPv4, no slice has the IPv6 addresses of its pods, but a client can connect to them.

The compiler thus finds the pod or the node that has the address of an endpoint, and adds its other addresses. It does not use the field `targetRef`, because a slice from a user or from the API server can omit it.

| Address of the endpoint | Added addresses |
| :--- | :--- |
| A pod | All addresses in `status.podIPs`, with the target port. For each `hostPort` that goes to the target port, the addresses of its node. A `hostIP` limits them to this address. |
| A node, for a pod in its network | All [addresses of the node](#addresses-of-the-nodes), with the target port |
| Neither of them | None |

Each pod and each node also has `fe80::/10`. With some CNIs, the pods of a node share one link.

The addresses come from the kubelet and not from the owner of the pod. A `hostPort` adds rules only at the addresses of the node on which the pod runs. Only policies that refer to a Service with this pod get these rules. It cannot remove a guard, a source, or the default external label.

### Limits for a namespace

Each node has the sets of its pods and the default set of each namespace with a policy. A user of one namespace could fill the memory of all nodes with policies. The controller thus gives each namespace a budget, and older objects keep their space. A pod that finds no space for its own set gets the default set of the namespace. This set has each guard of the pod, but the source of a different policy can replace the default external label.

[Policies and Services of one namespace](../limits.md#policies-and-services-of-one-namespace) has the numbers and the three effects.

### No admission webhook

Common Expression Language (CEL) rules in the CRDs validate the objects, and the condition `Accepted` reports the faults that need other objects.

Alternative: a webhook that writes the initial label into each pod. Reasons against it: the initial label does not need it, because a pod has no network until the agent has its label. A webhook adds a certificate, and all pods depend on its availability. Static pods do not go through it.

## Stream to a node

Agents and enforcers open the gRPC stream `StreamNodeConfig` to a replica, in both directions. The stream uses TLS 1.3 and ends after one hour, so that a client authenticates again and the replicas share the streams.

```mermaid
sequenceDiagram
    participant A as agent
    participant C as controller
    A->>C: Hello: role, capabilities, boot ID, start of the enforcement, addresses
    Note over C: Compares the role with the credential<br/>Reads the Node object if the node is new
    C->>A: Changes to an empty state
    C->>A: Last part of the snapshot, synced = true
    Note over A: Removes each resource that is not in the snapshot
    A->>C: Public keys with a proof
    loop After each build
        C->>A: Added, changed, and removed resources, synced = true on the last part
    end
    A->>C: New keys, new capabilities
```

The controller compares the state that the client has with the present state, and sends the difference. It has no queue for a client. If a client is slow, the next message has the difference to the newest state. The client does not see the states in between.

A large difference is divided into messages of about 1 MiB. The kinds of the resources have a fixed order: settings, dictionary, keys, bindings, policy sets, Services, peers, namespaces, and then pods. A pod thus arrives after the policy set that it names.

Only the last message of the snapshot and of each update has `synced = true`. The agent and the enforcer apply an update when this message arrives. Before that, the new dictionary can be present with policy sets of the previous epoch, and their bits then have different meanings.

The stream has no message that confirms a configuration. A lost message is not possible in one stream, and a new stream starts with a snapshot. The controller thus does not know if a node applied a change. Two other mechanisms have this function where it is necessary:

* A new key is not used at once. The owner signs with it 10 seconds after it receives its own key from the controller.
* The wire proxy confirms each pod to the agent. See [Registration](#registration).

After an error, a client waits for 1 to 30 seconds with a random part, and connects again.

### Data for each node

| Resource | Receiver |
| :--- | :--- |
| Settings, dictionary, public keys, bindings, governed addresses, governed Services | All nodes |
| Default of each namespace with a policy | All nodes, because each node can get a pod of it |
| Pods and their policy sets | The node of the pod |
| Geneve keys | Nodes |
| Interception CA with its private key | Nodes with a pod that uses the TLS mode `Intercept` |
| Credential of a guard | Nodes with a pod that this guard applies to |
| Dictionary, public keys, bindings, one set for each policy | Gateways |

Before the controller sends a private key or a credential, it reads the `Node` object from the API server and not from its cache. A deleted node thus cannot get a new key, also if its stream is still open.

The credential is not in the policy set. A new value in the Secret thus needs no new rules in the kernel. The controller watches only the metadata of Secrets, and reads the Secret again when its version changes. If the API server does not answer, the nodes keep the last value, and the controller tries again after 10 seconds.

### Copy on the node

The agent writes the configuration to `/run/rhodamine/config.pb` after each change. The file has the mode 0600, because it can contain the Geneve keys, the interception CA, and the credentials of guards. The agent writes a temporary file and renames it, so the file is always complete.

The file lets an agent start without a controller. It also has the slot, the cgroup, and the network namespace of each registered pod. `/run` is in memory, so the file does not stay after a restart of the machine.

### Scale

| Quantity | Behavior |
| :--- | :--- |
| Pods with a policy | Each node has the address of each governed pod in the cluster. The limit is 262,144 addresses. |
| Nodes | Each replica has one stream for each of its nodes. Two public keys of each node, and the retired ones, go to all nodes. |
| Change of one pod | One small message to each node |
| Change of the dictionary | All policy sets change. |

[Kernel and scale](../limits.md#kernel-and-scale) has the limits of a node, and [Performance](../performance.md) has measurements.

## Agent

### Discovery

The agent finds pods without the API server:

1. The kernel reports each new and each deleted directory below the cgroup `kubepods`. The name of the directory has the UID of the pod.
2. The agent asks the container runtime, through its CRI socket, for the sandbox with this UID. The answer has the network namespace, the addresses, and the image digests of the containers. The agent keeps the digests of a declassifier for as long as the pod exists.
3. The configuration from the controller has the policy set and the initial label for this UID. A static pod has a different UID in the API, so the agent compares its namespace and its name. The runtime tells which pods are static.

The agent also examines all cgroups again at intervals, because the kernel can lose notifications.

| Alternative | Reason against it |
| :--- | :--- |
| Plugin in the CNI chain | It changes the CNI configuration of the node, which the CNI owns and can write again. Pods in the host network do not call it. |
| Plugin for the container runtime (NRI) | Not all runtimes have it active. |
| Pod objects from the API server | The agent would need API credentials. The address of a pod arrives there after its start. |

A pod is not lost if the agent is late. The kernel drops its packets until the registration. See [Pods that are not registered](datapath-flows.md#pods-that-are-not-registered).

### Registration

The agent does these steps for a new pod. [Start of a pod](../concepts/architecture.md#start-of-a-pod) has the diagram, and the sequence in which the agent looks for a configuration.

```text
register(pod):
    config = configuration for the UID of the pod
    write the policy set of config to the kernel, if it is not there
    slot = a free slot; labels[slot] = initial label of config
    write the labels and the guards of the volumes
    pods[cgroup] = {slot, no policy set, PENDING}       # processes get labels, no network
    send (pod, policy set, slot, generation) to the wire proxy
    wait until the wire proxy confirms this generation
    attach the sk_lookup program to the network namespace
    net.ipv4.tcp_tw_reuse = 1 in the network namespace  # with agent.reuseTimeWaitPorts
    peers[address] = slot
    pods[cgroup] = {slot, policy set}                   # the pod has a network
```

The generation is a number that increases with each change of the pod. It tells which change the wire proxy confirmed. For a new pod, the agent waits without a limit, because the listeners must exist before the first connection. For a pod that runs, it waits for 3 seconds at most. A wire proxy that does not operate can thus not stop a stricter policy in the kernel.

`tcp_tw_reuse` is the only setting of the pod that the agent changes. Without it, the ports of the pod limit its [new connections](../limits.md#new-connections-of-a-pod). `/proc/sys` is read-only in the container of the agent, so the agent opens its own procfs without a mount point. If this fails, the agent writes a warning and continues, because the setting has no effect on the guards.

When a pod ends, the agent removes its entries, tells the wire proxy, and waits until it released the pod. The slot is free only then. An old connection of the wire proxy thus never joins a label into the slot of a new pod.

### Restart

A new agent continues with the state in the kernel:

1. It reads the pods, the policy sets, and the peers from the pinned maps.
2. It reads its copy of the configuration. For each pod whose cgroup and slot are equal in both, it continues with this pod. The copy also has the images that ran in each declassifier.
3. Each pod stays registered with its rules until the agent finds it in the runtime. Before that, the agent does not know if a pod without a configuration is static.
4. A policy set that is only in the kernel is removed after no pod uses it.
5. It registers its own pod without a policy set. Its connection to the controller needs a network.

The labels are not part of these steps. They stay in the array, and the agent never writes them again for a pod that is registered.

### Interface to the wire proxy

The agent has a gRPC service on the Unix socket `/run/rhodamine/agent.sock`, which only root can open. The wire proxy gets a view of the configuration there: its own pods with their policy sets, and the common resources. It does not get the Geneve keys or the resources of other pods. In the other direction, it sends its public keys, the confirmation of pods, events, and receipts.

The agent is thus the only client of the controller on a node. The process that parses data of attackers has no credential for the control plane.

## Identity of a node

An agent has one of these credentials:

| Credential | The controller reads the node name from |
| :--- | :--- |
| ServiceAccount token for the audience `rhodamine-controller`, bound to the pod of the agent | The pod object, which the controller reads from the API server |
| X.509-SVID of SPIFFE | The path `/rhodamine/node/<node>` of the SPIFFE ID |

The name of a node is never read from a message. For the token, the API server confirms the signature, the audience, the ServiceAccount, and the UID of the pod. The API server gives a kubelet such a token only for a pod on its own node. An attacker with one node thus cannot get the token of a different one.

The agent authenticates the controller with the CA in the ConfigMap `ca`, or with a SPIFFE ID. The CA of the controller has a new certificate before the old one ends, and publishes it before it signs. An agent reads the file again for each connection.

Without SPIFFE, the trust is limited to one cluster, because only its API server can check the token. [Identity of an agent](../operations/security.md#identity-of-an-agent) has all conditions, and [SPIFFE](../installation.md#spiffe) has the configuration.

## Keys

| Key | Made by | Private part is in | Public part or copy goes to |
| :--- | :--- | :--- | :--- |
| Live key, Ed25519 | Wire proxy | Memory of the wire proxy | `FlowNode`, all nodes, gateways |
| Storage key, Ed25519 | Wire proxy | Memory of the wire proxy | The same |
| Geneve key, SipHash | Controller | Secret `geneve-key` | All nodes, as a shared secret |
| Controller CA, ECDSA P-256 | Controller | Secret `controller-ca` | ConfigMap `ca` |
| Interception CA, ECDSA P-256 | Controller | Secret `interception-ca` | ConfigMap `rhodamine-interception-ca`, and the private key to some nodes |

The live key signs envelopes and authenticates the tunnel. It changes each 30 minutes, so a stolen key has a short use. The storage key signs data that stays in a broker, and declassification receipts. Its public part must stay for as long as the data. One key for both functions would need the long time for all envelopes. [Keys](../operations/security.md#keys) has the times and the procedures after an attack.

### Life of a node key

```mermaid
stateDiagram-v2
    [*] --> Pending: the wire proxy makes the key
    Pending --> Current: it arrives from the controller, and 10 s end
    Current --> Retired: the next key becomes current
    Retired --> [*]: 10 minutes, or the storage retention
    Current --> [*]: the emergency validity ends without the controller
```

1. The wire proxy makes a key pair and sends the public key with a proof. The proof is a signature of the new key over its usage, its epoch, and the node name. A node can thus not publish the public key of a different node as its own.
2. The controller adds the key to the status of the `FlowNode`. The end of its validity is the emergency validity from now, 24 hours by default.
3. All nodes and gateways get the key. The owner also gets it back, and then knows that the controller distributed it.
4. The owner uses the key 10 seconds later. A node that gets the key later than this rejects the envelopes until the key arrives.
5. When the owner publishes the next key, the controller sets the end of the old one: 10 minutes for a live key, the storage retention for a storage key.

The epoch of a node key is the Unix time in seconds at its creation. A wire proxy that starts again thus never uses an old epoch, although it stores nothing. A verifier finds a key by node, usage, and epoch.

If the controller is not available, step 3 does not occur, and the owner continues with the present key. The other nodes accept it until the emergency validity ends. This time is the compromise between a failure of the controller and the use of a stolen key.

If a `Node` object is deleted, the controller retires its keys. The `FlowNode` object stays until the last storage key ends, because brokers can still have messages of this node.

### Shared keys

The Geneve key has a new epoch each 24 hours, 5 minutes before the nodes start to use it. The old key stays valid for 10 minutes. The nodes keep only the keys that the controller sends, so a deleted Secret removes the key from all nodes.

A new CA certificate exists for some weeks before the controller signs with it. Clients that read the bundle in this time trust the new certificate before they see it.

## Epochs of the dictionary

A label has bits, and the dictionary gives a name to each bit. If a compartment moves to a different bit, all labels in the system have the old meaning. [Change of the dictionary](../concepts/label-algorithms.md#change-of-the-dictionary) has the two translations and the reason why they are safe. This section describes the sequence.

The controller accepts a dictionary only in these conditions. A Secret has the accepted epoch, the one before it, and the names of the removed compartments with their last bits. A user thus cannot avoid the rule with a deletion of the object.

| Change | Condition |
| :--- | :--- |
| Only new names on free bits | The epoch does not decrease. |
| A name is removed or moves. A removed name that returns with a different bit also moves. | The epoch increases by at least 1. |
| Each change | The epoch increases by 255 at most, because a label has only its low 8 bits. |
| A name gets a bit that it did not have | The bit is not the last bit of a removed name. |

If the conditions are not true, the stored dictionary stays in use, and the condition of the object is `ChangeNotPermitted`.

The last rule has no end. A label in use keeps its bits until the pod ends, and other pods can join it. No component knows when the last label with a bit is gone. If a different name got the bit, a guard for this name would permit the data of the removed compartment.

The nodes and the gateways get the removed names together with the names in use. An agent can miss an epoch, because the controller sends only the newest state to a slow node. An agent that stopped during two changes also misses one. It then translates its labels from an older epoch, and must find each name of that epoch. The nodes thus also keep the dictionary after you delete the object. The policy compiler gets only the names in use. A removed name in a policy or in an annotation is thus the same as an unknown name.

After the change, the nodes do not change at the same time. Each step keeps the labels correct:

1. The controller sends the new dictionary and new policy sets. A set has the epoch of its bits.
2. The agent increases the number in `moves`, and waits for all running programs. The program `move_compartments` then adds the new bit of each moved compartment to each label in the kernel. Without this step, a label looks lower to the new rules than it is.
3. The agent writes the new sets to the kernel, and sends them to the wire proxy with the dictionary. The wire proxy adds the new bits to its leases and connections.
4. Each pod gets its new set. Before this, the guards of the old set permit a compartment that was removed, if their policy permitted it.
5. Until step 4, the rules of the old set added labels with old bits. The agent thus does step 2 again after the last pod of an old set changed.

A rule from a DNS answer in the storage of a socket has no name of a policy, so nothing can translate it. It is valid only for one value of `moves`. After a move, the kernel denies the packets of such a connection, and the application connects again.

Between nodes, each label has its epoch. A receiver translates a label of the previous epoch by name, and rejects an older one. Two changes of the dictionary in a short time can thus make stored messages unreadable. [Change the epoch of the dictionary](../operations/upgrade.md#change-the-epoch-of-the-dictionary) has the procedure.

## Events and receipts

```mermaid
flowchart LR
    K["eBPF programs"] -->|"ring buffer"| A["agent: redact, store"]
    W["wire proxy"] -->|"Unix socket"| A
    A -->|"OTLP"| O["collector"]
    A -->|"Unix socket"| L["rhodaminectl flows"]
```

| Step | Rule | Reason |
| :--- | :--- | :--- |
| Kernel | One event each second for the same pod, destination, rule, and kind. Label changes are always sent. | A pod that sends packets without end cannot hide the events of others. |
| Wire proxy | A queue for 8192 events, and 1024 for one pod | The same |
| Agent | The last 4096 events in memory | `rhodaminectl flows` shows them without a collector. |
| Export | OpenTelemetry protocol (OTLP), only with a configured endpoint | |

A lost event has no effect on a decision. The kernel and the wire proxy count lost events.

An event can be a second path for data: a pod can put data into the host name of a request that a guard denies. The event then takes this name to the log system. The agent thus redacts each event before it stores it:

| Field | Rule |
| :--- | :--- |
| Host name outside the cluster | Only the registered domain stays, for example `*.example.com`. |
| Text that is not a host name | `*` |
| Path | Without the query. Empty if the destination is outside the cluster. |
| HTTP method | A method that HTTP does not define becomes `_OTHER`. |
| Header values, body | Never in an event |

One log has a name that a pod can select: the wire proxy writes the topic of a Kafka batch with rejected records, because an operator needs it to find the producer. If the broker makes topics automatically, protect this log in the same way as the data.

A receipt is a signed statement about a declassification. The wire proxy puts the receipt into the queue before it lowers a label. If there is no space, the declassification fails. [Receipt](wire-formats.md#receipt) has the format.

[Conditions, events, and receipts](../reference/events.md) has all fields.

## Status

| Object | Conditions | Written from |
| :--- | :--- | :--- |
| `FlowLatticePolicy` | `Accepted`, `ResolvedRefs`, `PodsConfined` | The last build |
| `DeclassifierBinding` | `Accepted`, and the effective transform | The last build |
| `CompartmentDictionary` | `Accepted`, the present and the previous epoch | The stored epochs |
| `FlowNode` | `Connected`, `FunctionsAvailable`, public keys, capabilities, boot ID, addresses | The stream of the node |

A condition shows what the controller compiled, and not what each node applied. The condition `Connected` becomes false when the stream ends, but the programs on the node continue.

`PodsConfined` compares the start of each container with the start of the enforcement on its node. It also examines the specification of the pod for settings that can avoid the programs, for example `privileged`. [Status conditions](../concepts/policies.md#status-conditions) describes them for users.

## Related documents

* [Architecture](../concepts/architecture.md)
* [Kernel datapath](datapath.md)
* [Wire proxy](wire-proxy.md)
* [Wire formats](wire-formats.md)
* [Threat model](threat-model.md)
* [Design decisions](design-decisions.md)
* [Security](../operations/security.md)
