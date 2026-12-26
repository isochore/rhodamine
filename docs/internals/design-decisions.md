# Design decisions

This document records why Rhodamine has its present design. Each section has a question, the decision, and the alternatives with their faults. Read it before you propose a change of the design.

A decision about a mechanism has only its reason here. These documents describe the mechanisms: [Lattice](../concepts/lattice.md), [Label algorithms](../concepts/label-algorithms.md), [Kernel datapath](datapath.md), [Wire proxy](wire-proxy.md), [Wire formats](wire-formats.md), and [Control plane](control-plane.md).

| Group | Subject |
| :--- | :--- |
| [Labels](#labels) | What has a label, and what a label contains |
| [Kernel datapath](#kernel-datapath) | Where the guards apply, and how the kernel keeps a label |
| [Wire proxy](#wire-proxy) | How the proxy gets traffic, and what it does with traffic that it cannot read |
| [Wire formats](#wire-formats) | How a label moves between nodes, gateways, and brokers |
| [Control plane](#control-plane) | How a node gets its rules and its identity |
| [Declassification](#declassification) | Who can lower a label |

## Labels

### What has a label?

The default subject is the pod. The kernel finds the pod of a process from the nearest known ancestor cgroup.

| Alternative | What goes wrong |
| :--- | :--- |
| One label for each container | The containers of a pod share loopback, IPC, and `emptyDir` volumes. Two containers could exchange data without a join. |
| The cgroup of the process itself | A process can create a child cgroup, and it then has no label. |

### What has a label in `TaskScope`?

The subject is a process with all its threads. A child process starts with the label of its parent.

| Alternative | What goes wrong |
| :--- | :--- |
| One label for each thread | Threads share memory, so data moves between them without a join. |
| A child process without a label | A process reads data, forks, and sends the data from the child. |

### When does a label go down?

Only an attested declassifier lowers a label. No restart, time limit, or command lowers the label of a pod.

| Alternative | What goes wrong |
| :--- | :--- |
| A new label for each start of a container | The data can still be in an `emptyDir` volume or in a different container of the pod. |
| A label that ends after some time | Nothing shows that the application removed the data. |

### How does a lease include the labels of other leases?

The high-water mark of a lease keeps the label of each lease that was active at the same time. [High-water mark for leases](../concepts/label-algorithms.md#high-water-mark-for-leases) has the proof.

| Alternative | What goes wrong |
| :--- | :--- |
| Only the label of the request itself | Requests in one process share memory. A hijacked process can send the data of one request in a different one. |
| The labels of the leases that are active now | A lease that ends takes its label away, but its data stays in memory for the leases that continue. |

### Where does input without a lease go?

It goes into the direct label of the pod, which each lease includes. Examples are Secrets, volumes, and a connection to PostgreSQL.

| Alternative | What goes wrong |
| :--- | :--- |
| Only the label of the pod, which a lease does not use | A guard for the data of a database does not apply to a request that carries this data. |
| The leases that are active at this time | A pool of connections or a cache gives the data to a later request. |

### How does a label show its sources?

`lineage` is a Bloom filter of 32 bits. Its join is a bitwise OR, so it has the same laws as the label. It has no function in a guard.

| Alternative | What goes wrong |
| :--- | :--- |
| A hash of the sources in their sequence | The value depends on the order and the number of the joins. Two nodes with the same data get different values. |
| A list of sources | It has no fixed size, and the kernel cannot join it with one atomic operation. |

### Where is the audit mode?

It is a property of a guard at the sink.

Alternative: a flag in the label. A message with this flag turns off the enforcement at its receiver.

### What label does an unknown peer have?

Each address outside the cluster gives `defaultExternalLabel`, with integrity 0. Only a source with `cidrBlocks` and without `ports` can replace it.

| Alternative | What goes wrong |
| :--- | :--- |
| Only the listed sources give a label | A website that is not in the policy gives no label, and an attacker selects such a website. |
| A source with a DNS name can also replace the default | An attacker can influence a DNS answer, and thus select a weaker label for an address. |
| A source with a Service or a port can also replace it | A Service selects only its own ports. The other ports of the address then have no label. |

### What applies if two policies disagree?

All sources and all guards apply. Each guard keeps the mode of its policy, and the pod gets the strictest scope. A second policy can thus not remove a guard of the first one.

### Can a compartment move to a different bit?

Yes, if the administrator increases the epoch of the dictionary. Live labels then get the new bit and keep the old one. Only the bit of a removed compartment is not available, until the administrator [releases it](../operations/upgrade.md#use-the-bit-of-a-removed-compartment-again).

| Alternative | What goes wrong |
| :--- | :--- |
| Never use a bit again | A label has 64 bits. Two compartments could not exchange their bits, and a cluster could not replace compartments for its full life. |
| Give the bit of a removed compartment to a different one, and change the labels with this bit to all 64 compartments | A label in the kernel has no epoch, and the agent changes the labels more than one time. A pod that has only the new compartment would also get all 64. |
| Send only the compartments in use to the nodes | An agent that missed an epoch does not find the new bit of a compartment that moved and was then removed. The old bit in its labels can have a different name now. |
| Remove the old bit from live labels | A component with the old epoch can still join the old bit. A mistake in the sequence would lower a label. |
| Permit the change without an epoch | An old label gets a new meaning without a report. |

## Kernel datapath

### Where does the kernel apply a guard?

It checks each packet that leaves the cgroup of the pod. It also checks `connect` and `sendmsg`, so that the application gets an error immediately.

| Alternative | What goes wrong |
| :--- | :--- |
| Only at `connect` | A connection that was open before the label increased stays usable. |
| At the network device of each pod | The program there knows the pod, but not the process or the original destination of a packet. The application gets no error. Rhodamine has such programs only for a [sandbox](#how-does-the-kernel-apply-a-guard-to-a-sandbox), whose packets have no socket. |
| Only for IPv4 | An IPv6 socket, or an IPv4 address in an IPv6 socket, avoids the guard. All keys thus use one form for both families. |

### How does the kernel apply a guard to a sandbox?

A pod with gVisor or Kata Containers has a guest with its own network stack. Programs at the interfaces of the pod apply the guards to its frames, and the runtime waits until they exist. [Border of a sandbox](datapath-flows.md#border-of-a-sandbox) describes them.

| Alternative | What goes wrong |
| :--- | :--- |
| Programs at the end of the interface that is in the network namespace of the node | A CNI can avoid this device. Cilium sends a packet directly to the interface of the pod, and other CNIs have their own programs there. |
| Generic XDP in front of the packet socket of gVisor | The packets that a CNI redirects do not go through it. In a test, it decreased the throughput from 47.7 to 31.1 Gbit/s. |
| A different runtime class with a proxy in the guest | The attacker is root in the guest and can stop this proxy. |
| No stop, and a check of the time in place of it | A guest can send data in the time between the start of its device and the registration of the pod. |
| A refusal of the first system call of the runtime, in place of a stop | The runtime ends, and the kubelet starts it again only after a delay. After such an error, the shim of gVisor waits without end, and the kubelet cannot delete the pod. |
| A stop also when no agent operates | The kubelet ends its request after 4 minutes. The shim of gVisor then waits without end. A new sandbox thus gets an error at a step after which its runtime can clean up. |
| The border for each sandbox without a value of the chart | The agent needs access to all processes of the node. A cluster without sandboxes does not need this privilege. |

### How does the kernel find the rule for an address?

The compiler folds the prefixes: the entry of a prefix contains the effect of each rule that includes this prefix. One lookup of the longest prefix then gives the complete result. [Folding of rules](../concepts/lattice.md#folding-of-rules) has the algebra.

| Alternative | What goes wrong |
| :--- | :--- |
| The longest prefix without folding | A source for one address hides the guard on `0.0.0.0/0`. |
| No policy set in the key | The rules of each policy apply to all pods of the node. |
| The port after the address in the key | A prefix tree compares the bits from the left, so a rule for an address block and one port is not possible. |

### Where does the kernel keep a label?

A hash map gives the pod its slot, and an array in shared memory has the labels. Only the agent deletes an entry, after the end of the pod.

| Alternative | What goes wrong |
| :--- | :--- |
| A map that removes the oldest entries (LRU) | The kernel removes a label without a report when the map is full. |
| The storage of the cgroup | The packet hooks cannot read it, and it is slow for the proxy. |

### How do two writers change one label?

They use an atomic OR and a compare-and-swap loop. If the loop does not complete in 8 attempts, the packet is dropped.

Alternative: read, change, and write. Two CPUs at the same time can lose one change, and a lost change is a lost label.

### What occurs if the kernel cannot decide?

The operation fails. This applies to a full map, a packet that the program cannot parse, and a label that it does not find.

Alternative: permit the operation. An attacker fills a map or makes an unusual packet to remove the guards.

### When does a new pod get its network?

The kernel drops its packets until the agent registered its label and its rules. TCP and DNS clients send the packets again, so an application normally sees only a delay.

| Alternative | What goes wrong |
| :--- | :--- |
| Permit the traffic until the registration | The pod can send a mounted Secret before its label exists. The setting `Allow` has this risk. |
| Register pods that run in the same way | At the installation, all pods of a node would lose their network. The agent thus registers them before it attaches the programs. |
| Count each container that the runtime lists as one that runs | After a restart of the machine, the list has containers of the last boot. Their pods would start without guards. |
| Write the entry of a pod before its address | A packet between these two steps loses its label. |

### Which hooks see a process?

The kernel programs use BPF LSM if it is active. If not, the same bytecode uses `fmod_ret`. No label depends on a program that the kernel [can skip](datapath-flows.md#programs-that-the-kernel-can-skip).

| Alternative | What goes wrong |
| :--- | :--- |
| Only BPF LSM | It needs a boot parameter that many managed nodes do not have. |
| `fmod_ret` also for the labels of a kernel that preempts programs | The kernel skips the hook for some operations, and the label is lost without a report. |
| A program that switches the preemption off for itself (`bpf_preempt_disable`) | The kernel counts the run before the first instruction, so a thread can still stop between the two. |
| `kprobe` programs | The kernel skips them too, if a different program runs on the same CPU. |
| No `TaskScope` on a kernel that preempts programs | Distributions use the mode `lazy`. The LSM hooks are sufficient, except for a connection between the Unix sockets of two pods. |
| A setting that permits these connections | The label of the data can be lost, and no component can report it. |
| Only cgroup hooks | They do not see the first read of a file or an `AF_PACKET` socket. This is the result on a node without both functions. |

### Why can two pods have no Unix stream in some conditions?

The receiver must have the label of the data before it reads the data. A reader can wait in the kernel, and only tracing programs run between its wait and the copy. On a kernel that [can skip them](datapath-flows.md#programs-that-the-kernel-can-skip), `connect` thus fails between two governed pods.

| Alternative | What goes wrong |
| :--- | :--- |
| Join the label of the sender to the other pod in `socket_sendmsg` | The hook runs before the copy. Until the end of the copy, the label of the sender can increase: the call waits for space or for a page, a different thread reads a Secret, or a packet arrives. |
| The same, and a join to the other pod for each increase during a call | A file, a packet, and the wire proxy increase the label at different places. Each of them must know all pods with an open call. This is a list of connected pods in the kernel, which is large and can be full. |
| A program at the end of `sendmsg` | It is a tracing program, and it runs after the reader can have the data. |
| A hook for each message | For `SOCK_SEQPACKET`, `sendmmsg` calls `socket_sendmsg` one time for all messages with equal addresses. Before Linux 6.5, `sendfile` calls no hook. |

A pod that can write to a [volume with a guard](datapath-flows.md#guards-of-volumes) must be able to refuse data. A tracing program can only stop the process. `connect` thus also fails for such a pod. Datagrams have an LSM hook that can refuse the message.

### Where does the kernel apply the guard of a volume?

It examines the label at the open for write. While the file is open, the bounds of the volume are a limit for the data that the pod gets. A shared mapping of the file, and a named pipe, keep this limit until the end of the pod. A pod that does not write has no limit.

| Alternative | What goes wrong |
| :--- | :--- |
| Examine the label at each `write` | A mapping, `io_uring`, and direct I/O write without this hook or after it. A thread can also read a secret while a `write` copies its memory. A `write` of 4 KiB to a `tmpfs` file needed 433 ns in place of 357 ns (+21 %). In a governed pod without a guard, it needed 34 ns more. |
| The same, and no shared mapping for write | SQLite fails with `disk I/O error`. Kafka and Prometheus also use such mappings for their indexes. |
| End the limit of a shared mapping with its file | The kernel can write to a page of the mapping after the end of the file, for example for a buffer of `io_uring`. No hook sees the release of a page. |
| Refuse the locks of a reader over the bounds | The pages in memory and `inotify` stay as [traces of a read](../limits.md#guards-for-volumes). Applications that use locks for read, such as SQLite, fail. |
| A limit for the complete life of each pod that mounts the claim | A pod that only reads the volume, or that writes one time at its start, can never get data over the bounds. This limit applies only if the kernel does not see each open. |
| Raise the label of the volume | Each pod that read the volume before has a label that is too low. A label in the kernel is also not on the storage, so the next node does not know it. |
| Compare only a join that increases the label of the pod | A refused join can leave the label over the bounds. A second packet with the same label then arrives, and the file is still open. |

### How does the agent know what a kernel can do?

It loads small test programs and reports the result in the `FlowNode` object. The version of the kernel is not used, because distributions add functions to older versions. A test program cannot show a rare condition such as a skipped program. The agent thus reads the types and the preemption mode of the kernel, and uses the strict result if it cannot.

### How does UDP carry a label between nodes?

A Geneve option carries it, for all protocols except TCP. The kernel accepts such a packet only if the address sent a valid option in the last second.

| Alternative | What goes wrong |
| :--- | :--- |
| The option also for TCP | The receiver gets the label of the full pod, and not the label of one request. A full segment also becomes larger than the MTU. |
| A tag of 32 bits | An attacker who can send packets between the nodes can try all values. The tag has 64 bits. |
| One setting for the full cluster | During an update, a node with the option sends labels to a node that does not read them. The property thus belongs to the node of each pod. |
| The last known label, without a limit of time | If the CNI makes its device again, the receiver uses an old label for all later packets. |
| A join when the packet goes to a Service | The label of a reply can be lost if the Service gets its first governed pod at this time. The label is thus stored at the address of the destination. |

### Do the guards apply to replies to the kubelet?

No guard applies to a TCP reply to a process of the node that is not in a pod. The program finds the socket of the client on the node to make this decision.

| Alternative | What goes wrong |
| :--- | :--- |
| Apply all guards | The probes of a labeled pod fail, and its container starts again without end. |
| Use the address of the node | A client of a node port has the same address, and it can be outside the cluster. |

### How does an update keep the labels?

The programs and the maps are pinned. A new agent replaces each program with one atomic operation. If the layout of a map changes, both versions run until the new map has all labels.

| Alternative | What goes wrong |
| :--- | :--- |
| Remove the old programs, then load the new ones | Pods have no guards between the two steps. |
| Start with empty maps | Each pod loses its label. |

### Who compiles the kernel programs?

A maintainer compiles them, and the objects are in the repository. A build of the agent thus does not need `clang`, and a node does not need a compiler or the source of its kernel.

## Wire proxy

### Where are the sockets of the proxy?

One proxy for each node opens its sockets in the network namespace of each pod. This needs `CAP_SYS_ADMIN`.

| Alternative | What goes wrong |
| :--- | :--- |
| A listener in the network of the node | The address `127.0.0.1` is the loopback interface of the pod, so the kernel cannot send the traffic there. Other clients could connect to an open port of the node. The upstream connection would have the address of the node, and a NetworkPolicy would not find the pod. |
| A sidecar in each pod | The sidecar has the same trust as the pod, and a label must not depend on a container of the application. Each pod would also need a change. |

### How does the proxy know who made a connection?

The kernel copies the identity to the socket that the proxy accepts. The packets also have a stamp in `skb->priority`. It shows that the sender is a known client or a socket of the proxy.

| Alternative | What goes wrong |
| :--- | :--- |
| Find the client with its address and port | A later connection with the same address and port gets the identity of the earlier one. |
| Put the stamp into `skb->mark` | `kube-proxy`, CNIs, and service meshes use this field. |

### Who talks to the controller?

Only the agent does. The proxy reads traffic that an attacker selects, so it has no credentials for Kubernetes.

### How does the proxy read HTTPS?

A policy selects one of three modes: opaque, TLS that the proxy starts, or interception. The default is opaque.

| Alternative | What goes wrong |
| :--- | :--- |
| Probes on the TLS library of the application | A hijacked process can use its own TLS code, and the probes do not see it. |
| Interception for each connection | Each application must trust a CA whose key is on the nodes. A person with this key can read the traffic of all of them. |

### What applies to traffic that the proxy cannot read?

All guards of the destination apply, also a guard for one HTTP method. The tunnel tells the receiver that the data is opaque.

| Alternative | What goes wrong |
| :--- | :--- |
| Ignore a guard with a condition | An application uses HTTPS to avoid the guard for `POST`. |
| Let each side find the protocol itself | The two sides can read the same bytes in different ways. |

### Which flows of a lease go through the proxy?

All TCP flows that have a source, a guard, or the default external label. Only the proxy knows the lease of a request.

Alternative: only the flows with a condition on the request. The kernel joins the other sources into the label of the pod. Each later request of each lease then has this label.

### What occurs if the proxy stops?

Its flows fail. The operator can select `FailOpenWithAlert` for one guard, but [some flows always fail](threat-model.md#failures). For example, the kernel cannot add TLS, so plain HTTP would go to a server that must get HTTPS.

### Does a receiver accept a governed pod without a tunnel?

No. It closes the connection, and the client connects again.

Alternative: accept it with the lowest label. The node of the sender can learn the address of a new governed pod too late. The label of the sender is then lost.

### Why does the proxy read DNS?

A name in a query is data that leaves the pod, and an answer is data that enters it. Rules with a DNS name also need the addresses.

| Alternative | What goes wrong |
| :--- | :--- |
| Permit port 53 to the DNS server of the cluster | An application sends data as the name of a host, and the DNS server gives it to the name server of an attacker. |
| Ignore the content of an answer | The DNS server is in the cluster, so a `TXT` record from outside gives no label. |
| Find the addresses of an exact name only from queries | An application connects to a fixed address without a query. The proxy thus resolves each exact name at regular intervals. |

### What limits one pod in the shared proxy?

Each pod has its own limit for memory, for events, and for stored nonces. The probes of the kubelet use an address of their own. Without these limits, one pod could stop the proxy for the full node.

## Wire formats

### What does a signature cover?

It covers a byte string with a fixed layout. It does not cover the protobuf bytes, because two correct encoders can make different bytes for one message.

### When does an envelope have a signature, and when a MAC?

An envelope in a tunnel has a MAC with a key of this tunnel and this direction. All other envelopes have a signature of the node.

| Alternative | What goes wrong |
| :--- | :--- |
| A signature in each envelope | It needs more than 50 times the CPU time of a MAC. With it, the maximum request rate through two proxies was 40 to 46 % lower. |
| Nothing in the tunnel, because TLS protects it | The application writes a part of the data in the tunnel. If the two proxies read an HTTP message differently, the application can put its own envelope into it. |
| A field that tells which of the two it is | An attacker selects the field. The receiver thus decides from its own connection. |
| A MAC also for a gateway | All owners of the key can make the same MAC, so it does not prove which node made it. |

### How does a node know a different node?

Both ends of a tunnel use the Ed25519 keys of the nodes as raw public keys (RFC 7250). The controller distributes the keys, and one key belongs to one node only.

| Alternative | What goes wrong |
| :--- | :--- |
| X.509 certificates from a CA | A certificate stays valid until its end, or it needs a system for revocation. An administrator removes a raw key immediately with the `FlowNode` object. |
| The certificates of a service mesh | They identify a workload, and not the node that makes the label. Rhodamine must also operate without a mesh. |

### How does a receiver detect a copy of an envelope?

The envelope has a nonce, and a receiver outside a tunnel keeps each nonce for the time in which the envelope is valid.

| Alternative | What goes wrong |
| :--- | :--- |
| Bind the envelope to the header `traceparent` | Each proxy on the path changes this header. |
| Only a time | A copy is valid until this time ends. |

### Why does an envelope name its destination?

A gateway accepts an envelope only if it names the gateway.

Alternative: only the method, the host, and the path. The application selects all of them. A server could use the envelope of its client to send its own data to a gateway.

### How long is the envelope of a stored message valid?

It has a different key, with a life of 7 days by default. Its signature includes the topic, the event ID, and the digest of the payload.

| Alternative | What goes wrong |
| :--- | :--- |
| The time window of live traffic | A broker can deliver a message hours later, and each such message would be too old. |
| A long life for all keys | A stolen key for live traffic stays valid for the same time. |

### What occurs with a message that has a false envelope?

The proxy rejects only this message.

| Alternative | What goes wrong |
| :--- | :--- |
| Close the connection | The consumer reads the same Kafka record again and stops there. One producer could block each consumer. |
| Deliver it with a default label | A person who damages the envelope removes the label. |

### Does an external server get a label?

No. A label shows which data a pod has, and an external server cannot verify it. A broker for which a policy sets the protocol is the exception, because its consumer cannot get the label in a different way.

### Why does the proxy limit the Kafka version?

It offers `Produce` and `Fetch` up to version 12. Later versions replace the topic name with an ID. A client can learn this ID on a connection that the proxy does not see.

## Control plane

### Why is there no admission webhook?

CEL rules in the CRDs validate the objects, and the node waits for the label of each new pod.

Alternative: a webhook that writes the label into each pod. A static pod does not go through a webhook. If the webhook stops, the cluster cannot start pods, or it starts them without a label. The webhook also needs a certificate.

### How does the agent find the pods of its node?

It reads the complete state from the cgroups and from the container runtime. It does this after each change of a cgroup, and at least each 5 seconds.

| Alternative | What goes wrong |
| :--- | :--- |
| Only events | A lost event leaves a pod without its label until the agent starts again. A complete read corrects this. |
| A watch on the Kubernetes API | The agent would need permissions for the API. The kernel must also know a static pod when the API server does not operate. |

### How does a node prove its name?

The controller reads the name from the ServiceAccount token or from the SVID (the X.509 certificate from SPIFFE). The node also signs each public key that it reports with the related private key.

| Alternative | What goes wrong |
| :--- | :--- |
| The name in the message | Each node can report keys for a different node. |
| A public key without a proof | A node reports the key of a different node first, and the controller then rejects the owner. |

### How does a node get a changed policy?

A policy set does not change. The agent writes a new set, waits up to 3 seconds for the proxy, and changes one reference. The old rules stay for a short time.

| Alternative | What goes wrong |
| :--- | :--- |
| Change the rules in the map one after the other | A packet between two changes sees a part of each policy. |
| Change the kernel without the proxy | The two apply different policies to one flow. |

### What occurs with an incorrect policy?

A new pod that it selects gets no network. A pod that runs keeps its last rules.

| Alternative | What goes wrong |
| :--- | :--- |
| Ignore the policy | A spelling mistake removes the guards of a pod. |
| Block the pods that run | A spelling mistake stops an application in production. |

### What does a new pod get when the controller does not answer?

If the node has a configuration, the pod waits for 5 seconds. It then gets all policies of its namespace and the labels of all annotated Secrets and volumes in it.

| Alternative | What goes wrong |
| :--- | :--- |
| No policy | A pod that starts during a failure of the controller has no guards. |
| No network until the controller answers | A failure of the controller stops each scale-up in the cluster. |

### Why does each namespace have a budget?

All nodes keep the policy sets and the addresses of the Services. Without a budget, a tenant could stop the configuration of all nodes. The oldest objects keep their space, so a new object cannot remove the guards of an old one.

### Where is the epoch of the dictionary?

The controller keeps it in a Secret, together with the compartments. A CEL rule compares only two versions of one object. A user could otherwise delete the dictionary and create it again with a different meaning for a bit.

### Does the controller change the `Node` objects?

Only with `controller.removeNodeTaint`, which is off by default. The taint keeps pods away from a node until the agent started. To remove it, the controller needs the permission `patch` for nodes. A person who controls the controller can then select the node of each pod.

### Why do the agent and the proxy share one pod?

The proxy reads the maps of its agent, so both must have the same version. The agent is a native sidecar: it starts before the proxy and stops after it. It can thus export the last events.

### Is a container of Rhodamine `privileged`?

No. The containers on a node have only [added capabilities](../operations/security.md). The chart mounts the network namespaces, the directories of the pods, and the directory of the runtime with `HostToContainer`. The components only read these mounts.

| Alternative | What goes wrong |
| :--- | :--- |
| `mountPropagation: Bidirectional` | Kubernetes rejects a pod with this value if the container is not `privileged`. |

### What does a gateway do without an envelope?

It denies the request, unless the route has a different mode. An error in a Cedar or Rego policy also denies the request.

| Alternative | What goes wrong |
| :--- | :--- |
| Use the label of external data | A governed pod starts its own TLS to the gateway, and the proxy cannot add an envelope. The gateway would treat secret data as public data. |
| Ignore a policy with an error | Cedar ignores a `forbid` policy that fails, and the request is then permitted. |

### Why are there two components for gateways?

The enforcer is an `ext_authz` service and supports Cedar and Rego. The Envoy filter has only the lattice check, but it needs no network call for each request.

### What can an event contain?

It contains no header value and no body. The agent also removes the part of an external name that a pod can select. A blocked request can contain the data, and an event must not carry it out.

## Declassification

### Who permits a declassifier?

An administrator writes a grant in the cluster-scoped dictionary. The binding of a tenant has an effect only within this grant.

Alternative: only the binding in the namespace. A tenant gives its own program the permission to lower each label.

### How does a node know the program of a declassifier?

It compares the digest of each image that ran in the pod, and also the fields of the pod that can change the program. The attestation ends when a new container starts, when the pod has no valid configuration, and when the agent stops.

Alternative: only the digest of the image. The field `command`, a variable, a probe, or a file in a volume can start a different program in the same image.

Alternative: only the images of the containers that the runtime has now. A container with a different image can leave a program in an `emptyDir`, and the kubelet removes old containers. The agent thus keeps a record of the images. To find a container that is not in the record, it counts the files for termination messages. The kubelet makes one file for each container, and removes them only with the pod. The restart count of a container is not sufficient: it starts again at zero after the kubelet removed all containers with this name.

### Who calculates the label of the output?

The nodes calculate it from their own copy of the binding, and the declassifier can only ask for a smaller change.

Alternative: the declassifier sends the label. A program with a fault gives a label below the grant.

### What does a declassifier see?

It sees all data that goes to the sink. The proxy removes the other parts, sorts the headers by name, and denies a request with trailers.

Alternative: send the original headers to the sink. An application hides data in a part that the declassifier does not see. The order of 20 headers can carry about 60 bits.

### Does a guard apply to the path to the declassifier?

No. The binding is the permission to send the data to it. The proxy uses only a tunnel to a governed pod, so the label goes with the data.

### When does the output leave the node?

It leaves after the receipt is in the queue. If the queue is full, the output keeps the label of the input. A confirmation from storage outside the node would add its delay to each request, so [a receipt can be lost](../reference/events.md#lost-receipts) if the node stops.

### What if a person must decide?

A binding without an endpoint gives the status 428 to the client. The client then starts a separate procedure, because a connection cannot stay open until a person decides.

## Related documents

* [Threat model](threat-model.md)
* [Information flow control](../concepts/information-flow-control.md)
* [Limits](../limits.md)
