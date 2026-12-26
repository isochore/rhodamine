# Threat model

This document is for a person who reviews the security of Rhodamine. It lists the assets, the attackers, and the borders between the parts that trust each other. For each border, it has the attacks, the defences, and what remains possible.

It does not contain procedures. [Security](../operations/security.md) has the privileges, the keys, and the steps for an operator. [Limits](../limits.md) has each known limit with a correction. [Information flow control](../concepts/information-flow-control.md) explains the model.

## Assets

| Asset | Damage if an attacker controls it |
| :--- | :--- |
| Data with secrecy, in a pod or on the network | It goes to a sink that must not get it. |
| State behind an internal API | Untrusted input changes it, for example with a payment. |
| Labels in the kernel, in leases, and in envelopes | A lower label gives a subject more authority. |
| Policies, the dictionary, and grants | A guard, a source, or a compartment disappears. |
| Private keys of the nodes | The attacker signs labels as this node. |
| Shared keys: Geneve key, interception CA, controller CA | The attacker forges labels of UDP, reads TLS, or becomes the controller. |
| Receipts and events | An operation has no trace, or an event carries data out. |

## Trusted components

Rhodamine gives its guarantees only if these parts are correct:

* the kernel of each node
* the Kubernetes control plane, the kubelet, the container runtime, and SPIRE, if you use it
* the controller, the agent, and the wire proxy

These parts are not trusted: the containers of an application, its sidecars, and all peers on the network.

The trust in a node is limited to its own pods. A node decides the labels of its pods, and the other nodes accept them. It can raise a label on a different node with the data that it sends, but it cannot lower one.

## Attackers

| Attacker | What the attacker can do at the start |
| :--- | :--- |
| Code in a governed pod | Run each program in a container without added capabilities. Read all data of the pod. Know the policies and the design of Rhodamine. |
| Person with access to one namespace | Create pods and Services in the namespace, and read its Secrets. |
| Governed peer | Send requests and responses to governed pods, from the same node or a different one. |
| Person on the network | Read, change, and send packets between nodes, and between a pod and an external server. |
| Compromised node | Run code as root on one node, with its keys and its Secrets. |
| Compromised declassifier | Select each output of an attested program. |
| Administrator of the cluster | Write each object of the API. |

The attacker for whom Rhodamine is made is the first one. A prompt injection, an SSRF, or a vulnerable library gives this position. The attacker wants to send data past a guard, or to change state with low integrity.

The administrator is trusted. A person who controls the Kubernetes API can remove each policy.

## Borders

```mermaid
flowchart LR
    subgraph NA["Node A"]
        subgraph PA["Governed pod"]
            APP["Application"]
        end
        TA["Kernel programs, agent, wire proxy"]
        APP -->|"1"| TA
    end
    subgraph NB["Node B"]
        TB["Kernel programs, agent, wire proxy"]
        subgraph PB["Governed pod"]
            PEER["Application"]
        end
        subgraph PD["Declassifier pod"]
            DEC["Attested program"]
        end
        TB --- PEER
        TB -->|"5"| DEC
    end
    TA <-->|"2: tunnel, Geneve"| TB
    CTRL["Controller"]
    TA <-->|"3"| CTRL
    TB <-->|"3"| CTRL
    USER["Person with access to a namespace"] -->|"4"| CTRL
    TA -->|"6: signed envelope"| GW["Gateway or broker"]
    TA -->|"7: no label"| EXT["External server"]
```

### 1. Application and node

The application runs on the kernel that enforces its guards, and it sends its traffic to the wire proxy of the node.

| Attack | Defence | What remains |
| :--- | :--- | :--- |
| Use a connection that was open before the label increased | The check is for each packet, and for each part of a body in the proxy | None |
| Use a raw socket, an `AF_PACKET`, `AF_VSOCK`, or SMC socket, or an IPv4 address in an IPv6 socket | The packet hook sees raw sockets, and drops the handshake of SMC. A process hook denies the socket families and protocols that the packet hook does not see. Both address forms have one key. | On a node without [reliable process hooks](../limits.md#preemption-in-the-kernel), `CAP_NET_RAW` can give an `AF_PACKET` socket without a guard. |
| Let the kernel send the data, as an ICMP error or as the answer to a false source address | The guards for the source address apply to each packet of a pod to itself. A pod with a label cannot send an ICMP error to a governed pod. | A permitted host that [answers to a false address](../limits.md#data-that-rhodamine-does-not-see). Use a CNI that drops such packets. |
| Receive data in the headers of a packet, for example in TCP options | A packet without data also gives the label of its sender if a process can read text from its headers. | Some numbers in the headers, which are a [covert channel](#covert-and-side-channels) |
| Change the data of a packet after the check, through memory from `sendfile`, `splice`, or `MSG_ZEROCOPY` | A program at each interface of the pod copies the data and applies the guards again. | An interface that the pod got after its registration, and [other conditions](../limits.md#data-that-rhodamine-does-not-see). Before Linux 6.6, `CAP_NET_ADMIN` can remove the program. |
| Create a child cgroup to lose the label | The kernel finds the pod from the ancestor cgroup | None |
| Write data to a volume that a pod with a lower label reads | A guard for the PersistentVolumeClaim refuses the open for write, or the data while a file is open. | A volume without a guard, and the [limits of these guards](../limits.md#guards-for-volumes). |
| Send data to a different pod through a Unix socket in a shared volume | The other pod gets the label before it can read the data. A process hook denies messages with files between governed pods. | A pod without a policy, and a node without [reliable process hooks](../limits.md#preemption-in-the-kernel). See [Limits](../limits.md#data-that-rhodamine-does-not-see). |
| Send data to a different pod through a key of the kernel (`add_key`, `keyctl`) | A process hook refuses the key of a governed pod to each other pod. A governed pod cannot use a user keyring or a key of the node. | A node without [reliable process hooks](../limits.md#preemption-in-the-kernel). The number, the size, and the state of the keys are a [covert channel](#covert-and-side-channels). |
| Send data from the node with `request_key`, which starts a program on the node | A process hook refuses the call. | The same nodes |
| Use an operation for which the kernel skips a program after a preemption | With the BPF LSM, no label and no guard depends on a program that the kernel can skip. | The process hooks of a node without the BPF LSM, on a kernel with the preemption mode `full` or `lazy`. The agent then does not use them for a label, and the condition `FunctionsAvailable` is false. |
| Send data before the pod has a label | The packets of an unregistered pod are dropped, and it cannot use the Unix socket of a different pod | A pod that ran before the agent. The condition `PodsConfined` reports it. |
| Put data into the name of a DNS query | The proxy gets all traffic to port 53, and an external name is a flow to the internet. For an exact name in a guard, the proxy sends its own query. | A pod whose label the guard accepts can still send queries. The [time and the number](../limits.md#dns) of the queries for an exact name are visible. |
| Send a false `x-rhodamine-*` header or envelope | The proxy removes the headers of the application. An envelope in a tunnel has a MAC with a key that the application does not have. | None |
| Take the port of the proxy while it does not run | The proxy marks its sockets, and the kernel puts a stamp on each packet between a client and such a socket. It drops data without the stamp. | The connections of the pod fail. |
| Use the address and port of a closed connection to get its identity | The proxy identifies a flow by the accepted socket, and not by the address | A DNS query over UDP. This has an effect only in `TaskScope`. |
| Exploit the parser of the proxy | It is a program in Rust with no Kubernetes credentials and with a memory limit for each pod | A successful attack controls the labels of the node. |
| Use an override header, such as `x-http-method-override` | The guard also examines the method in these headers | A different convention of the server is not known. |
| Use a network stack of its own, with a capability such as `CAP_NET_ADMIN` | None in the kernel. `PodsConfined` reports the pod. | The guards do not apply. Use the Pod Security level `baseline`. |
| Use the network stack of a sandbox runtime | With `agent.sandboxes`, the programs at the [border of the sandbox](#sandboxes). | Without this value, no guard applies. `PodsConfined` reports the pod. |
| Send the data of one request with the lease of a later one | None. The memory of the process is not visible. | Use `SandboxScope` for code that you do not trust. |

The kernel finds a pod from the socket of a packet. The packets of a tunnel device have no such socket on the node, so no guard applies to them. The packets of a sandbox have no such socket either, and the next section has their guards.

#### Sandboxes

A pod with gVisor or Kata Containers has a second kernel, the guest. The attacker is root in the guest, and can thus send and read each frame at its network device. The attacker can also control the process of gVisor on the node, which is in the cgroup of the pod and has one `AF_PACKET` socket. The programs at the [border](datapath-flows.md#border-of-a-sandbox) of the guest see all its frames:

| Attack | Defence | What remains |
| :--- | :--- | :--- |
| Use the network before the guards exist | The runtime stops when it makes its network device, and its call continues only after the border exists. A signal of a different process does not change this. The stop uses a hook that the kernel cannot skip. | A sandbox that started before the agent, and one whose runtime the agent [does not know](../limits.md#limits-with-agentsandboxes). `PodsConfined` reports them. |
| Send a frame from the guest with a false source, a false MAC address, a VLAN tag, or an unusual protocol | A frame needs an address of its own interface as the source. The host stack selects its next receiver, and the border answers ARP and neighbor discovery. All other frames are dropped. | None |
| Send data in a fragment without a port | The border drops all fragments | Protocols that need [fragments](../limits.md#limits-with-agentsandboxes) |
| Read a frame that is for the wire proxy, or that the guards did not see yet | The packet socket gets only frames with a mark of the border, and its process cannot remove this filter or lock a different one. The tap device gets a frame only after the border. | None |
| Send around the border with a socket option, with `AF_XDP`, or with pages that change after the check | The kernel refuses these options and this family. The border copies the pages of a virtual machine before the check. | None |
| Put the marks of the border on a frame, so that the guest gets it without a label | A frame needs a value in two fields, `mark` and `tc_index`. The kernel clears `mark` when a frame leaves the network of a pod. A pod in the network of the node can set `mark`. A socket can set `tc_index` only in an IPv4 packet with options. The border drops such a packet, and each packet behind two VLAN tags. | A pod in the network of the node with `CAP_NET_ADMIN` can add a filter that sets both fields. The border does not see the options of a packet in an IPIP tunnel to the guest whose device has a `tc` program. Only such a pod or an administrator can make this device. |
| Send a packet that has the guest as its false source, so that the host stack of the pod gives the data to the guest without a label | The border drops each packet from the network with an address of the guest as the source. The guest gets only TCP and UDP from the host stack. | None |
| Send a false `SYN`, so that a process of the node becomes a client of the guest and gets its data | The socket of the process must wait for an answer to its own `SYN` | None |
| Use the identity of a different pod, through a nested network namespace, a moved interface, or a number that the kernel uses again | The border belongs to a cookie, which the kernel never uses again, and to an interface in this network namespace | None |
| Connect to a process of the node, or to a pod, through `AF_VSOCK` | On a node with a border, the kernel refuses each `AF_VSOCK` connection from a guest with a border, and from a pod to a guest. | A process of the node that is not in a pod can connect to a guest, and this gives no label. A pod in the network of the node can also do this before the agent registered it, because it can be the runtime of a sandbox. |
| Leave the guest, and control the process of gVisor | It is in the cgroup of the pod, so the other rows of this document apply to its own sockets. | None in the network |
| Leave the guest, and control the virtual machine monitor of Kata Containers | None. By default, this process has all capabilities on the node. | The attacker has [root on the node](../operations/security.md#root-on-a-node). |

Without the defence for `AF_VSOCK`, a guest of Kata Containers with QEMU sent data to a pod that no policy selected, and to a process of the node. A pod also sent data to the guest without a label. The project measured this on Linux 7.0. Cloud Hypervisor and gVisor do not give the guest this family.

From Linux 7.0, `/proc/sys/net/vsock/child_ns_mode` with the value `local` gives each new network namespace its own `AF_VSOCK` addresses. Rhodamine does not depend on it, because it is off by default and older kernels do not have it.

### 2. Node and node

The person on the network and the compromised node are on this border.

| Attack | Defence | What remains |
| :--- | :--- | :--- |
| Read or change data between governed pods | TLS 1.3 with the keys of both nodes | UDP and Geneve have no encryption from Rhodamine. Use the encryption of the CNI. |
| Forge a label in the Geneve option | A tag of 64 bits over the label, the addresses, and the VNI | The key is the same on all nodes, so one compromised node can forge each option. |
| Send an envelope again | Without a tunnel, a receiver keeps each nonce, and it rejects an envelope whose time differs from its clock by more than 5 seconds. In a tunnel, the MAC has a key of this tunnel only. | A gateway with more than one replica accepts an envelope one time for each replica. |
| Use an envelope for a different message | The signature covers the method, the host, the path, and the destination, or the digest of a stored message | The body of an HTTP request is not in the signature. Use TLS to a gateway. |
| Pretend to be the node of a pod | The client checks that the key belongs to the node of the destination pod. The server checks the node of the client address. | A compromised node can report a false address for its own pod. |
| Report a false address of the node, or write one into the status of its `Node` object | The controller uses it only for the ports of a Service. An address of a Service can add a source or a guard. It cannot remove one, make a label weaker, or replace the default external label. | The node selects the addresses, also external ones. A report has at most 256, but the status has no limit. A policy for a Service then also applies to them at the numbers of its node ports, host ports, and target ports: Rhodamine denies more connections to these ports, and gives more data the label of the Service. The addresses also use entries of each namespace that refers to the Service. Above the [limit](../limits.md#policies-and-services-of-one-namespace), a new pod has no network, or it gets all policies of the namespace. The source of a different policy can then replace the default external label. |
| Sign with the key of a different node | The controller accepts a public key only from its owner | None |
| Sign a label for a workload of a different node | None. The receiver knows the node, but does not compare it with the workload. | A compromised node can name each workload. Do not use the workload ID alone in a Cedar or Rego policy. |

A compromised node controls the labels of its own pods, and [Root on a node](../operations/security.md#root-on-a-node) lists what it can do to others. It cannot lower a label on a different node. Run hostile code on nodes that have no governed pods with sensitive data.

### 3. Node and controller

| Attack | Defence | What remains |
| :--- | :--- | :--- |
| Read the configuration of a different node, or publish a key for it | The node name comes from the token or the SVID (the X.509 certificate from SPIFFE), and not from the message. A public key needs a signature of its private key. | None |
| Pretend to be the controller | TLS with the CA of the controller, or a SPIFFE ID | A person who can write the Secret `controller-ca` |
| Continue after the removal of the node | The controller ends the stream, and reads the `Node` object before it sends a private key or a credential | A live key stays valid for 10 minutes if you do not delete the `FlowNode` object. |
| Use all authentications of the API server | One authentication at a time for each client address | A pod in the host network can delay the agent of its node. |
| Take the ServiceAccount token of the controller | Run the controller on nodes without pods of tenants | The token can read all Secrets. RBAC cannot limit `list` to metadata. |
| Use a policy to send a Secret to a host of the attacker | The annotation of the Secret must have each host of the guard | A person who can write the policy and the annotation |

### 4. Namespace and cluster

A tenant writes policies, bindings, and Services in one namespace.

| Attack | Defence | What remains |
| :--- | :--- | :--- |
| Lower labels with a binding of its own | A binding has an effect only within a grant of the cluster | None without a grant |
| Start a pod that no policy selects | None in Rhodamine. A policy with `workloadSelector: {}` selects each pod. | A namespace without such a policy |
| Write a very large policy or Service | A limit for each namespace | A tenant can fill [some maps of a node](../limits.md#kernel-and-scale). |
| Give a Service the address of a different workload | An address stays with its first owner | A Service can name an external address that is not in the cluster. Use the admission plugin `DenyServiceExternalIPs`. |
| Take a port of a node with `hostPort` | It adds rules only to policies that refer to a Service with this pod, and cannot remove one | The policies for this Service also apply to the port at each address of the node. The level `baseline` rejects `hostPort`. |
| Write a policy that does not compile | Only new pods that it selects are blocked. A pod that runs keeps its rules. | The pods of its own namespace |
| Delete a policy | None. Limit write access with RBAC. | The guards of this policy disappear. The labels stay. |

### 5. Declassifier

| Attack | Defence | What remains |
| :--- | :--- | :--- |
| Run a different program with the identity of the declassifier | The attestation compares the digest of each image that ran in the pod, and the fields of the pod | A person with `pods/exec` in the pod, and [three inputs](../guides/declassification.md#step-2-deploy-the-declassifier) that the agent does not examine |
| Ask for a label below the grant | Both nodes calculate the clamp from their own copy of the binding | None |
| Send the input to a different place | The declassifier is a governed pod with the label of its input, and its guards apply | A policy without a guard for it |
| Return data that is not correct, or data of an earlier request | None. Rhodamine does not examine the content. | The output has the lower label. Review the program. |
| Hide data from the declassifier, in a header or a trailer | The proxy removes what the declassifier does not see, sorts the headers, and refuses trailers | About two bits for each request, in the HTTP version and the form of the target |

### 6. Gateways and brokers

A gateway and a broker are not in the trust of the label. They carry a signed envelope, and they cannot change it.

| Attack | Defence | What remains |
| :--- | :--- | :--- |
| Remove the envelope to get a lower label | A route in the mode `internal` denies a request without an envelope | In the modes `optional` and `ingress`, the client needs a guard at the source. For a message without an envelope, a consumer gets only the label of the source. |
| Use the envelope of a client for data of the server | The envelope names its destination, and the gateway accepts only its own address | A guard with a wide address block accepts more servers. |
| Send an old message of a topic for a new one | The signature covers the topic, the event ID, and the digest of the payload | A broker can deliver the same message again. |
| Block a topic with a record that is not valid | The proxy removes only this record | The consumer sees a gap in the offsets. |
| Give data to a consumer in the name of a topic or in the metadata of an offset | None. Only messages have an envelope. | The consumer gets only the label of the source. |
| Connect to the sink without the gateway | None in the gateway | [Protect the path to the sink](../guides/gateways.md#protect-the-path-to-the-sink). |

### 7. External servers

An external server gets no label, except a broker for which a policy sets the protocol. The guard at the source is thus the only protection for data that goes to it.

| Attack | Defence | What remains |
| :--- | :--- | :--- |
| Send instructions to an application | The data gets the default external label, with integrity 0. The guards of the internal sinks then stop changes. | The application can still make each request that its guards permit. |
| Let an application send data to a permitted API with the key of the attacker | A guard with a [`credential`](../concepts/policies.md#credential-of-a-destination) removes the key of the application, and sets the key of the operator | A key in a [part of the request](../limits.md#credentials) that the proxy does not examine |
| Let an application use a function of a permitted API that connects to other servers, for example a web search | A guard with [`jsonFields`](../concepts/policies.md#fields-of-a-json-body) stops the known functions for data with a label | A function that the list does not have. Turn off the functions at the provider. |
| Read the credential of a guard from the network of the pod | The proxy sends it only with TLS or in the tunnel to a governed pod | None |
| Return the credential of a guard to the application | The header must have a name for a credential, so it cannot be one that servers usually return. The proxy does not examine an answer. | Use a credential only for a server that does not return the headers of a request. |
| Send instructions in a DNS record | An answer about an external name that has other data than addresses, for example a `TXT` record, gives the pod the same label. An answer to a query for an alias or a control record does the same. | The aliases and the control records in an answer for an address. See [DNS](../limits.md#dns). |
| Give credentials to a pod from the metadata server of a cloud | None by default, because its address is internal | [Cloud metadata server](../limits.md#cloud-metadata-server) has the correction. |
| Give a false address for a name with a guard | A rule from a DNS answer only makes a policy stricter | One pod can [block an address](../limits.md#dns) for other pods with the same policies. |

## Paths that Rhodamine does not see

These paths carry data without a label, and no guard applies to them:

* `kubectl exec`, `attach`, and `port-forward`, and the logs of a container
* the termination message of a container, and some answers to probes, which the kubelet copies to the API
* a write to a volume without a guard, and a shared store with data of more than one type
* a Unix socket of a pod without a policy, or of a process of the node
* the kernel log, if each process of the node can read it
* a file system that is mounted in a volume after the registration of the pod
* a pod that no policy selects, after it received data
* a process of the node that is not in a pod, for example a proxy that `systemd` starts
* the API server of k3s, which is a process of the node and serves `pods/proxy`
* an address that `kube-proxy` replaces, for example at a node port

[Data that Rhodamine does not see](../limits.md#data-that-rhodamine-does-not-see) and [Node ports and replaced source addresses](../limits.md#node-ports-and-replaced-source-addresses) have the correction for each of them.

An event of Rhodamine is also a possible path, because a pod selects the name and the path of a blocked request. The agent thus removes parts of them [before an event leaves the node](../reference/events.md#fields).

## Failures

A failure must not let data pass a guard. The rule is to fail closed. The table has the result for each failure, and the exceptions that an operator can select.

| Failure | Result | Exception |
| :--- | :--- | :--- |
| The agent stops | The programs and the rules stay in the kernel. New pods have no network, and declassifiers cannot lower a label. | `agent.unregisteredPods: Allow` permits new pods without guards. |
| The controller stops | The nodes use the last configuration, also after a restart of the agent. After 5 seconds, a new pod gets all policies and all labels of its namespace. | None |
| The controller stops for longer than `keys.emergencyValidity` | The keys end, and flows between governed pods through the proxy fail. | None |
| The wire proxy stops | The flows that need it fail. The kernel applies the other guards. | A guard with `FailOpenWithAlert`. The kernel then sends the flow after 3 seconds and reports it. |
| The clocks differ by more than 5 seconds | The receiver rejects live envelopes and counts them. | None |
| A map of the kernel is full | The operation fails, and the agent reports it. | None |
| A policy does not compile | New pods that it selects have no network. Pods that run keep their rules, but a declassifier cannot lower a label. | `agent.unregisteredPods: Allow` |
| The machine restarts | The labels in the kernel are lost. `PodsConfined` reports a pod that started before the agent. | A volume can still contain data from before. |
| The queue for events is full | Events are lost and counted. The guards stay. A declassification without space for its receipt fails. | None |

`FailOpenWithAlert` never applies to these flows, because the kernel cannot replace the proxy for them:

* a flow to a governed pod, because its label would be lost
* a destination with `tls.mode: Originate`, because the kernel cannot add TLS
* in `ContextLeaseScope`, a destination with a source, the default external label, or a guard without a condition on the request. The kernel does not know the lease.

[When a component stops](../concepts/architecture.md#when-a-component-stops) and [Failure mode](../concepts/policies.md#failure-mode) have more details.

## Covert and side channels

Rhodamine controls the data in messages. An attacker who controls a governed pod, and who has a receiver outside, can also use these channels. [Noninterference](../concepts/information-flow-control.md#noninterference) explains why they stay open.

| Channel | What the attacker needs | How to make it smaller |
| :--- | :--- | :--- |
| Time between permitted packets, and their size | A destination whose guard accepts the label | Permit few destinations. |
| Selection of a permitted destination, a path, or a header | The same | The same |
| Numbers in the headers of TCP packets from an external sender, for example the window. A process in the pod reads them with `TCP_INFO`, and the pod gets no label. | An open connection to this sender | Permit few destinations. |
| The rise of a label, which stops the traffic of a second pod | Two governed pods, of which one can use the internet | Give the first pod a guard for the second one. Limit the number of pods. |
| Traces of a read in a volume, for example the positions of locks for read. A guard does not close this channel. [Guards for volumes](../limits.md#guards-for-volumes) has the list. | A second pod that uses the same volume | If you do not trust the code of the two pods, do not mount the volume in a pod with a higher label. |
| Load of the CPU, the caches, or a map of the kernel | A second pod on the same node | Run sensitive pods on their own nodes. |
| Counters and limits of the node that all pods can read or reach. Examples are the quota of the keys of a user (`/proc/key-users`), the free memory, and the free disk space. | The same | The same. For the quota, use the seccomp profile `RuntimeDefault`. A pod with `hostUsers: false` cannot read the quota of other pods, but a pod without it can read the quota of all pods. |
| The state of a key of the kernel. The kernel tells a process with the number of a key if this key expired or does not exist, before it runs a hook. | The same | The seccomp profile `RuntimeDefault` refuses the system calls. `hostUsers: false` does not close this channel. |
| The page cache and the futexes of a file in an image layer that two pods share | The same, with the same image layer | The same |
| Hardware side channels | The same | The same |

The bandwidth of these channels depends on the system. The project measured two of them on Linux 7.0. Two programs sent 770 kbit/s through `/proc/key-users`. The positions of locks carried 10,000 bytes in 30 ms. Do not use Rhodamine as the only protection for a small secret, such as a key, against code that you do not trust. Such a secret has only some hundred bits, and a slow channel can carry them.

## Report a gap

A flow that this document or [Limits](../limits.md) says is not possible is a vulnerability. [SECURITY.md](../../SECURITY.md) describes how to report it. The tests in [Tests for a bypass](../contributing/testing.md#tests-for-a-bypass) cover the known attacks on the first border.

## Related documents

* [Security](../operations/security.md)
* [Limits](../limits.md)
* [Design decisions](design-decisions.md)
* [Kernel datapath](datapath.md)
* [Wire proxy](wire-proxy.md)
* [Wire formats](wire-formats.md)
* [Control plane](control-plane.md)
