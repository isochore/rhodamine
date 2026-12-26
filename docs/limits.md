# Limits

This document has the known limits of Rhodamine, the effect of each limit, and what you can do. The first sections have the conditions in which data can go out of a pod without its label or without a guard. The later sections have the limits of protocols and sizes, where Rhodamine stops the traffic.

## Data that Rhodamine does not see

| Limit | Effect | What to do |
| :--- | :--- | :--- |
| A pod that no policy selects has no label. | If a governed pod sends data to it, the label is lost. The pod can send the data to all destinations. | Use a policy with `workloadSelector: {}` in each namespace with sensitive data. Add a guard for each destination without a policy. |
| A node has no enforcement until an agent starts on it. The conditions are a new node, a restart of the machine, and a node on which the agent cannot run. | A pod on the node has a network, but no label and no guard. When the agent starts, the pod gets the labels of its Secrets and volumes, and not those of its earlier network traffic. The condition `PodsConfined` of the policy is false. | See [Nodes without the agent](installation.md#nodes-without-the-agent). Delete each pod that started before the agent. |
| Rhodamine checks writes only to a PersistentVolumeClaim that a [guard](guides/secrets-and-volumes.md#limit-the-data-in-a-volume) selects. A named pipe is part of its volume. | A pod with a high label can write data to a different volume that has a lower declared label. A second pod then reads the data with the lower label. | Add a guard for the claim. See [Guards for volumes](#guards-for-volumes) for its limits. If you do not use a guard, give the claim the highest label of the pods that write to it. Use one volume for each type of data. |
| A Unix socket has no address, so no guard applies to it. If two governed pods use one Unix socket in a shared volume, the receiver gets the label of the sender. A pod without a policy, or a process of the node, does not get it. | A pod with a label can send data to such a socket. Data from the socket gives no label to the pod. | Give a policy to each pod that shares a volume with a governed pod. Do not mount the socket of a process of the node if this process sends data to other hosts. |
| Before Linux 6.5, no program sees `sendfile` and `splice` to a Unix socket. If the receiver also uses `splice`, it gets a page of the sender. | The sender can write new data into this page. The label of this data does not go to the receiver. | Use Linux 6.5 or a later version if two governed pods share a volume. |
| The agent finds the file systems of a volume when it registers the pod. A file system that is mounted in the volume later has no label. The kernel makes such a mount for an NFS export in a different export (`crossmnt`), and for a ZFS snapshot below `.zfs/snapshot`. A storage driver can also mount a volume again after a failure. | A pod that reads these files keeps its label. | Use a separate volume for each NFS export, and do not use `crossmnt`. Set `snapdir=disabled` for ZFS (OpenZFS 2.3 or later). Delete the pod if a driver mounts its volume again. |
| A cache or a database gives its declared label to each reader. | Rhodamine does not know which record a pod reads. | Use one store for each type of data. |
| The kubelet carries the data of `kubectl exec`, `attach`, and `port-forward`, and the logs of a container. | No guard applies to this data. | Limit these permissions with RBAC. Protect the log collector in the same way as the data. |
| The kubelet copies text from a pod to the Kubernetes API. Examples are the termination message, the output of an `exec` probe that fails, and the status message of a gRPC probe. Another example is the body of an HTTP probe that redirects to a different host. | A pod with a label can put data into its status or into an `Event` object. No guard applies to this data. | Limit the permission to read pods and events. Protect a tool that exports events in the same way as the data. |
| A PersistentVolumeClaim that is a copy of a different claim (`dataSource`, `dataSourceRef`), or of a VolumeSnapshot, does not get the annotations of the original. | The copy has no label, and a pod that reads it keeps its label. | Write the annotations in the manifest of the copy. |
| ConfigMaps, image pull Secrets, `hostPath` and `emptyDir` volumes, and Secrets from a CSI driver have no label. | A pod that reads them keeps its label. | Put sensitive data in a Secret or a PersistentVolumeClaim with annotations. |
| All pods of a node write to one kernel log. If `kernel.dmesg_restrict` is 0, a container without a seccomp profile can read it. | A governed pod can write text into the log, for example with an audit message. This needs `CAP_AUDIT_WRITE`, which many container runtimes give by default. A different pod can read the text without its label. | Set `kernel.dmesg_restrict=1` on each node. |
| Rhodamine does not see that a pod reads a Secret from the Kubernetes API. | The pod does not get the label of the Secret. | Add a source for the address of the API server. |
| A server that is not a governed pod can send data in an ICMP error. The kernel puts it into the error queue of a socket (`IP_RECVERR`), and no program sees the pod that reads it. | A process that uses this data as input does not get the label of the source. The server must know the addresses and the ports of an open socket of the pod. | Use only the type and the code of an error, and not its data. |
| A pod sends a packet with a false source address to a host that its guards permit. This needs `CAP_NET_RAW`, or an IPv6 socket with `IPV6_FREEBIND`. | The kernel of this host sends its answer to the false address, and the answer can contain the data. The data can thus arrive at a host that the guards do not permit, or at a governed pod without its label. | Use a CNI that drops packets with a false source address. |
| The kernel copies the memory of `sendfile`, `splice`, and `MSG_ZEROCOPY` only at some interfaces. The pod had them at its registration or at the last start of the agent. It does not do this for a pod that uses the network of the node. | A pod can send data through a different interface and change it after the check of the label. A receiver on the same node can then get data that the guards do not permit. | Do not add an interface to a governed pod that runs. Do not use the network of the node for governed pods. |
| A kernel can lose the mark of this memory when TCP moves data to a different packet. The corrections are in Linux 5.15.208, 6.1.174, 6.6.141, and 6.12.91. | The same as in the row above, for TCP. In a test with Linux 6.12 from September 2025, a receiver got changed data in 120 of 171 connections. | Update the kernel of the nodes. |
| A TCP packet without data gives no label, but a process can read some numbers from its headers. Examples are the window and the segment size (`TCP_INFO`), the hop limit, and the IPv6 flow label. The position of urgent data and the cookie of TCP Fast Open are also such numbers. A process can also switch the option `TCP_SAVE_SYN` on while a connection arrives, and then read the options of this first packet. | An external sender can give up to 16 bytes to a process in the pod with each packet. In the second case, it can give 40 bytes with each connection. The label of the pod does not change. The two sides must cooperate. | Limit the permitted destinations and the clients of a pod that runs code that you do not trust. |
| A pod that can send to a destination can encode data in the time between packets, or in the selection of the destination. | The guard permits the packets. | Limit the permitted destinations. |
| A pod with a label can send data to a second pod or keep it back. The label of the second pod rises or stays, and an external server can see if this pod can still send. | The first pod sends one bit to the server through each such pod. See [A rising label as a channel](concepts/information-flow-control.md#a-rising-label-as-a-channel). | Give the first pod a guard for each pod that can use the internet. Limit the number of pods that a user can start. |
| Rhodamine does not examine the content of data. | A label is correct only if the policies and the annotations describe the sources correctly. | Examine the events in the mode `Audit` before you use `Enforce`. |
| A declassifier can return data that it did not change correctly. | The proxy limits the label that a declassifier can lower, but it does not check the content. | Review the code of the declassifier. Keep the [receipts](guides/declassification.md#receipts). |
| The agent refuses a declassifier if it does not know the image of each container that ran in the pod. | A pod with only permitted images is also refused after [some restarts](guides/declassification.md#step-3-add-the-binding). | Delete the pod. |
| The destination of a declassified request sees the HTTP version and the [form of the target](guides/declassification.md#request). The declassifier does not see them. | An application can send about two bits of data with each request, and the declassifier cannot examine them. | Use a guard with the action `Deny` if this is too much for your data. |

### Cloud metadata server

The address `169.254.169.254` is in the default value of `internalCIDRs`. The data of the metadata server of a cloud provider, for example credentials, thus gives no label to a pod. Block this address with a NetworkPolicy, or add a source for it:

```yaml
sources:
  - name: metadata
    match:
      cidrBlocks: ["169.254.169.254/32"]
    applyLabel:
      secrecyTier: 192
      integrityTier: 255
```

A guard with `cidrBlocks: ["0.0.0.0/0"]` includes this address.

## Privileges and trust

| Limit | Effect | What to do |
| :--- | :--- | :--- |
| A governed pod can have `privileged`, `hostPID`, `hostIPC`, a `hostPath` volume, or an added capability such as `CAP_NET_ADMIN`. | The pod can avoid the guards. | Use the Pod Security level `baseline` for the namespaces of governed pods. Monitor the condition `PodsConfined` of each policy. |
| A governed pod ran before the agent loaded its programs, for example after a restart of the machine. | The label of the pod does not contain its traffic from that time, and no later step can find it. The condition `PodsConfined` of the policy is false while the container from that time runs. The pod also has no guards until the agent gets its first configuration. This includes a container that starts again before that. In tests on GKE with a controller that runs, the configuration arrived 0.2 to 10.2 seconds after the agent loaded its programs. A volume can still have data from that time after a restart of the container. | Use the [taint and the procedure for a restart](installation.md#nodes-without-the-agent). Delete the pod to get a correct label. |
| Kubernetes gives the start of a container in full seconds, and the clock of the node can change. | The condition `PodsConfined` does not find a container that started less than one second before the enforcement. After a step of the clock, the comparison can be incorrect. | After a restart of a machine, delete the pods that ran before the agent. |
| The init container of a service mesh needs `CAP_NET_ADMIN`. | The pod has a privilege that can avoid the guards. | Use the CNI mode of the mesh. |
| A pod with a label sends a UDP datagram that is larger than the MTU. The data comes from `sendfile`, `splice`, `MSG_ZEROCOPY`, or more than one call (`MSG_MORE`, `UDP_CORK`). | The kernel drops the datagram, and Rhodamine makes no event. The kernel cannot find the guard for a part of a datagram without a port. | Send the datagram with one call of `sendmsg`, or use smaller datagrams. |
| A node has no process hooks, or its kernel [can skip them](#preemption-in-the-kernel). | A container with the capability `CAP_NET_RAW`, which many container runtimes give by default, can open `AF_PACKET` sockets. No guard applies to their packets. The packets can also go to the wire proxy as data of a different process of the same network namespace. Data in a Unix socket between two pods has no label. Two pods can also exchange data through the [keys of the kernel](#keys-of-the-kernel). | [Activate the BPF LSM](installation.md#process-hooks) on the node. If you cannot, use the Pod Security level `restricted`, which removes this capability and needs a seccomp profile. The profile `RuntimeDefault` refuses `add_key` and `keyctl`. |
| A pod runs in a sandbox with its own network stack, such as gVisor or Kata Containers (`runtimeClassName`), and `agent.sandboxes` is `false` or the node does not support it. | Rhodamine cannot apply the guards to the pod. With some runtimes, a pod that a policy selects has no network, or its containers stop. The condition `PodsConfined` of the policy is false. This condition does not find a sandbox that is the default runtime of the node, because the pod then has no `runtimeClassName`. | See [Sandbox runtimes](#sandbox-runtimes). |
| A pod uses the network of the node (`hostNetwork: true`). | The pod is never blocked before its registration. It does not get the labels of other governed pods through the wire proxy. No guard and no source applies to loopback addresses, and `kube-proxy` can accept a node port there. | Do not use the network of the node for governed pods. The level `baseline` rejects it. |
| A person has root on a node. | The person controls the labels of this node, and can sign an envelope with each label and each workload ID. | See [Root on a node](operations/security.md#root-on-a-node). |
| The controller has the permission to list Secrets. | RBAC cannot limit this permission to metadata. | Limit the access to the namespace of Rhodamine. |
| A person can change or delete a `FlowLatticePolicy`. | The person can remove its guards. | Limit write access with RBAC. |
| A person can change the annotations of a Secret or a PersistentVolumeClaim. | New pods do not get the label. | Limit write access with RBAC. |

### Sandbox runtimes

The containers of a pod with gVisor or Kata Containers have their own network stack, and no socket on the node belongs to their packets. With the value [`agent.sandboxes`](installation.md#sandboxes), programs at the network device of the sandbox apply the guards and the labels. Such a pod has [the limits of a sandbox](#limits-with-agentsandboxes).

Without this value, or on a node without its requirements, a policy has these results. They are from tests with containerd 2.2.1 on one node with Linux 7.0 and process hooks:

| Runtime | Result for a pod that a policy selects |
| :--- | :--- |
| gVisor `release-20261224.0` | The pod has no network. The sandbox sends all packets through an `AF_PACKET` socket, and the process hooks do not permit this socket in a governed pod. |
| gVisor with the option `network = "host"` | The pod has a network, and the guards apply to it. TCP between the pod and other governed pods operates. |
| Kata Containers 4.5.0 with QEMU | The containers stop 20 to 30 seconds after the start, and the pod does not start again. The runtime controls the virtual machine through an `AF_VSOCK` socket in the cgroup of the pod. The process hooks do not permit this socket in a governed pod. |
| Kata Containers 4.5.0 with Cloud Hypervisor or Dragonball | The pod has a network, and no guard applies to it. It can send data with each label to each destination. |

A pod that no policy selects starts and has a network with each of these runtimes.

Do not use Rhodamine as the protection for such a pod. Set the value, or run the pod on different nodes, do not select it with a policy, and limit its network with a NetworkPolicy. If the containers of a runtime class use the network stack of the node, add the name of the class to the chart value `controller.nodeKernelRuntimeClasses`. The condition `PodsConfined` is false for each other class that has no guards, also if its handler is `runc`.

#### Limits with `agent.sandboxes`

If a row does not name a different pod or process, its limit applies to a pod in a sandbox that a policy selects:

| Limit | Effect | What to do |
| :--- | :--- | :--- |
| The guards apply only if the agent prepared the network of the sandbox before the sandbox used it. The agent cannot do this for a sandbox that started before the agent, before the value was `true`, or by a runtime that it does not know. It knows the programs that a program with the name `containerd-shim-*` starts, and gVisor also from the name `runsc`. | The pod has the result of the table above, and `PodsConfined` is false. | Delete the pod. If a script starts a gVisor program with a different name, use `exec` in the script. The project tests only containerd. |
| The sandbox cannot use a network device that is not a packet socket or a tap device. Examples are the XDP modes of gVisor, and the `macvtap`, VFIO, and SR-IOV devices of Kata Containers. | gVisor has no network in this mode. No guard applies to a device of Kata Containers that does not go through the network namespace of the pod. | Use the default network mode of the runtime. |
| gVisor can use a process on the node as its network, with the option `netgofer=proxy`. Such a pod has no border. | The guards apply to the sockets of this process, but `PodsConfined` is false. | Use the default network mode of the runtime. |
| The network model `l3forwarding` of Kata Containers is not supported. The host stack then sends the packets to the virtual machine, and not the border. | The guest gets the later fragments of a packet without a label. The connections through the wire proxy do not operate. | Use the model `tcfilter`, which is the default. |
| A sandbox needs the agent for its start, also if no policy selects the pod. | While no agent operates on the node, the pod stays in `ContainerCreating` and the kubelet tries again. If the agent ends exactly during the start of a pod with gVisor and stays away for 4 minutes, the pod needs a repair. This also applies to a pod that starts without an agent, if the program of gVisor has a name other than `runsc`. | See [A pod in a sandbox does not start](operations/troubleshooting.md#a-pod-in-a-sandbox-does-not-start). |
| A process of the node, or of a pod with `hostPID`, that makes a tap device in the network of a pod stops until the agent examined it. This also applies to other software than the runtime of a sandbox, for example KubeVirt. | With an agent, the process continues after some milliseconds. If a debugger traces the process, the debugger gets the signal for the stop, and it selects when the process continues. While no agent operates on the node, the process gets the error `EPERM`, so a new virtual machine does not start. | Start the virtual machine again when the agent operates. |
| A pod with `hostPID: true` can make tap devices without an end, or with 4,096 processes. Without `CAP_NET_ADMIN`, it can do this in a network of its own user namespaces. The node cannot distinguish these processes from the runtime of Kata Containers, which can be in the cgroup of the pod. | The agent uses 10 % of its time for such processes, so a new sandbox can wait for 2 more seconds at each stop of its runtime. A change of a pod can wait for 0.3 seconds. If 4,096 threads are in this call at the same time, no new sandbox starts on the node. With `CAP_NET_ADMIN`, the pod can also make 60 interfaces or 20,000 addresses in its network. A new sandbox can then wait for 7 seconds, and a change of a pod for 0.8 seconds. If such a process has 1,000,000 open files, these times are 20 seconds and 2 seconds. | Use the Pod Security level `baseline`, which rejects both permissions. |
| A pod with `CAP_NET_RAW` can send router advertisements without an end to the pods in its layer 2 network. Each one can change the addresses of a new sandbox while the agent reads them. | The start of the sandbox can wait for 2 more seconds at each stop of its runtime. The sandbox does not start without a border. | Remove the capability `NET_RAW` from the pods, or use a CNI that gives each pod its own link to the node. |
| The border of a sandbox has space for 64 addresses and interfaces, because all sandboxes of the node share one map. Addresses from router advertisements are also in this number. | A sandbox that has more of them does not start. If the number increases later, a new network device of Kata Containers waits until it is 64 or less. | Use fewer addresses for the pod. |
| A packet socket in the network of a sandbox gets only the frames for the guest, also if a process of the node opens it. | Programs such as `tcpdump` fail there with `EPERM`. | Capture the packets in the network of the node, at the interface of the pod. |
| A sandbox with gVisor cannot receive an IPv4 packet that has options in its header. A process in the network of the node could select these options so that they look like the mark of the border. In a sandbox with Kata Containers, this applies only to packets from the wire proxy. | The packet does not arrive, also if no policy selects the pod. There is no event. | Do not use IPv4 options, for example a source route or `ping -R`. |
| A sandbox cannot send or receive the fragments of a packet. A guest could read a fragment without the first one, which has the port and thus the label. | A UDP datagram above the MTU does not arrive, in the two directions. The event is a `VIOLATION` with the protocol `fragment`. | Use TCP, or datagrams below the MTU. |
| Multicast and broadcast packets of a sandbox do not leave it. | Protocols such as mDNS do not operate. | Use unicast. |
| A guard cannot give an error to the application, because the node does not see its system calls. | A denied packet disappears, so the application waits until its own time limit. If the connection goes through the wire proxy, it opens and then closes. | Set a time limit for connections in the application. Read the [events](reference/events.md). |
| Datagrams that a sandbox sends before the agent registered the pod can wait in the guest for some seconds, because the guest gets no answer to its ARP request. A normal pod gets `EPERM` in this time. | The datagrams leave together after the registration, with the label of that time. This is correct, because the application had no answer when it sent them. | None is necessary. |
| The node does not see the processes in a sandbox. | `TaskScope` operates as `SandboxScope`, which is stricter, and the condition `Accepted` tells it. The labels of all Secrets and volumes apply from the start of the pod, and not from the first read. | Use one pod for each task. Mount only the Secrets that the pod needs. |
| A pod that starts from a snapshot of a different pod has the memory and the files of that pod. Examples are GKE Pod Snapshots and `runsc restore`. | The new pod has only the labels of its own Secrets and volumes, so its guards do not stop the data in the memory. | Make a snapshot only of a pod without a label. See [Snapshots](guides/agent-sandbox.md#snapshots). |
| A connection from a governed client comes from the wire proxy of the node. | The application sees the address `169.254.77.1` or `fd77:6972::1` as its client. | Use the header `X-Forwarded-For` for HTTP. |
| The programs of the guest that are not in a container also use the network of the pod. The guest image of Kata Containers 4.5.0 has a time service that connects to the NTP servers of Ubuntu. | Some seconds after its start, the pod gets the label of these servers. Without a source for their addresses, this is the integrity 0. | Do not permit the connection in a NetworkPolicy. The configuration of the service also has the clock of the node. As an alternative, add `systemd.mask=chrony.service systemd.mask=chronyd.service` to `kernel_params` in the configuration of the runtime. |
| On a node with a guarded sandbox, no process of a registered pod can connect to a virtual machine through `AF_VSOCK`, except for the runtime of a sandbox. A virtual machine with guards cannot open an `AF_VSOCK` connection to the node. | Software that uses such a connection, for example to a virtual machine of KubeVirt, fails with `EPERM`. | Run it on a different node. |
| A process of the node that is not in a pod can connect to a virtual machine through `AF_VSOCK`. A pod with `hostNetwork` can do this until the agent registers it, because the node cannot know yet if the pod is the runtime of a sandbox. | The data gives no label to the pod of the virtual machine. | Do not permit pods with `hostNetwork` that you do not trust. |
| With Kata Containers 4.5.0, a pod with QEMU cannot start while a pod with Cloud Hypervisor runs on the same node. This is a [fault of Kata Containers](https://github.com/kata-containers/kata-containers/issues/13731), also without Rhodamine. | The pod stays in `ContainerCreating` with the error `Failed to get "consistent read" lock`. | Use one virtual machine monitor for each node. |

## Labels and scopes

| Limit | Effect | What to do |
| :--- | :--- | :--- |
| A label does not go down. | In `SandboxScope`, a pod keeps its label until you delete the pod. A container that starts again has the same label. | Use one pod for each task with sensitive data, or use a different scope. |
| Rhodamine does not know the data that a pod received before a policy selected it. | The pod has the labels of its Secrets and volumes, but not the labels of earlier network traffic. A process can have an open socket that the packet hooks do not see, for example with `AF_PACKET` or SMC. The data that it receives there continues to have no label. | Start the pod again after you add the first policy. |
| The labels are in the memory of the kernel. A restart of the machine deletes them. | A pod that starts again on the node has only the labels of its Secrets and volumes. It loses the labels of its earlier network traffic. The data in its `emptyDir` volumes stays, because the pod was not removed from the node. | Drain the node before a restart. After a restart without a drain, delete the governed pods of the node. An `emptyDir` volume with `medium: Memory` loses its data at the restart. |
| In `TaskScope`, processes of one pod can exchange data through files, shared memory, keys of the kernel, Unix sockets, and loopback connections. | The label does not move with this data. | Use `TaskScope` only if the processes do not exchange sensitive data. |
| In `TaskScope`, a process can send an open file to a different process. | Only the process that opened the file has the label. | Use `SandboxScope` for programs that do this. |
| In `TaskScope`, a process or a connection can end while data for it arrives. | A new process or a new connection can get the label of this data. Its label can then be too high, but not too low. | Start the process again. |
| In `TaskScope`, the kernel can have no space for the state of a socket that an application accepts from the wire proxy. | The pod gets the label of the data. If the label is lost at the same time, the pod gets the highest label, and each guard that limits labels stops its data. The connection ends. | Monitor the event `MAP_FULL`. Delete the pod if its label is too high. See [Kernel and scale](#kernel-and-scale). |
| In `TaskScope`, the kernel can read the memory of a process after a call that sends data. This applies to `sendfile`, `splice`, `vmsplice`, and `MSG_ZEROCOPY`. | Each new label of the process also joins the pod, until the socket is closed. If the connection goes through the wire proxy, this continues until the end of the process. The label of the pod stays. | In a process that also reads sensitive data, use `write` or `send`. Many web servers have an option for this, for example `sendfile off` in NGINX. |
| In `TaskScope`, a process sends data to a Unix socket of a different governed pod. | Each new label of the process also joins its pod, until the end of the process. | Use one process for the socket and a different process for the sensitive data. |
| In `TaskScope`, a call that sends data can wait for space in the socket while its process gets a new label. | The new label applies to all data in the queue of the socket, also to data from before the change. A guard can then stop the connection. | Read the sensitive data after the end of the call. |
| In `TaskScope`, a call that sends data can be older than the change of the pod to `TaskScope`. | The call can still wait after the wire proxy confirmed the new policies. A new label of the process then does not apply to the data that this call copies later. | Start the pods again after you change their scope to `TaskScope`. |
| In `TaskScope`, MPTCP sockets are not available. | The kernel returns `ENOPROTOOPT`, and an application with a fallback uses TCP. | None is necessary for most applications. |
| `TaskScope` needs Linux 6.6 and process hooks that the kernel [does not skip](#preemption-in-the-kernel). | On other nodes, the pod uses `SandboxScope`, which is stricter. | Examine the column `TaskScope` of `kubectl get flownodes`. |
| In `ContextLeaseScope`, a process can keep data after a lease ends. | A later lease does not have the label of the data. An attacker who controls the process can use this. | Use `SandboxScope` for code that you do not trust. |
| In `ContextLeaseScope`, data on a connection that is not HTTP goes into the direct label. | Each lease gets this label. | Use a lease only for servers that get sensitive data through HTTP. |
| In `ContextLeaseScope`, work after the response and background tasks have no lease. | The request carries the label of the pod. | Complete the outbound requests before the response. |

[Context leases](guides/context-leases.md#limits) has more details of the last three limits.

## Guards for volumes

A [guard for a PersistentVolumeClaim](guides/secrets-and-volumes.md#limit-the-data-in-a-volume) has two rules. A pod with a label over the bounds cannot open a file of the volume for write. While a pod has such a file open, it gets no data over the bounds.

| Limit | Effect | What to do |
| :--- | :--- | :--- |
| A pod keeps a log file or a database open in the volume. | The pod cannot get data over the bounds. The operation that brings the data fails. | Use a second pod for this data, or a claim with a higher label and a guard with the same values. |
| A pod makes a shared mapping (`mmap` with `MAP_SHARED`) of a file that is open for write. SQLite in WAL mode, LMDB, bbolt, Kafka, and Prometheus do this. | The bounds apply to all data of the pod until you delete it, also after the pod closed the file. The kernel can write to a page of the mapping after the end of the file, and no program sees this. | The same |
| A pod opens a named pipe (FIFO) of the volume for write. | The same as for a shared mapping. The pipe can keep a page of the memory of the pod, for example from `vmsplice`. The pod can change this page after it closed the pipe. An open that fails has the same effect. | The same |
| A refused operation can leave the label over the bounds while the file is open. In `TaskScope`, one process can have such a label while a different process of the pod has a file open. | The pod or the process gets no more data with this label until all these files are closed. After that, it cannot open a file of the volume for write again. | Start the pod or the process again. |
| The kernel cannot see the files of some volumes. [Time of the label](guides/secrets-and-volumes.md#time-of-the-label) has the conditions. Examples are a volume on the disk of the node, a block device, and a node without process hooks. | The bounds apply to all data of the pod from its registration to its end, also if the pod does not write. In Kata Containers, a container with a Secret over the bounds does not start. | Use a storage driver that gives each claim its own file system. Activate the BPF LSM on the nodes. |
| The kernel cannot see the files of the volume, and the label of the pod is over the bounds from its start. An example is an annotated Secret in an environment variable. | The kernel cannot refuse the writes of the pod. The event is a `VIOLATION` with `blocked: false`. A new pod has the same condition. | Use such a storage driver, or remove the Secret from the environment. |
| A pod ran before a volume got its first guard, or before the agent knew its volumes. It can have an open file that the kernel did not count. A guard that you remove and add again has the same effect, and also an upgrade after a [rollback](operations/upgrade.md#roll-back). | The bounds apply to all data of the pod from this time to its end. If the label is over the bounds already, the pod can write this data to the volume. The event is a `VIOLATION` with `blocked: false`. The condition `PodsConfined` does not include it. | Delete the pod. The new pod starts with the guard. |
| A change gives a pod a label over the bounds while it has a file of the volume open for write. Examples are a new annotation on its Secret, lower bounds of the guard, and an ephemeral container with a Secret. | The kernel cannot refuse this label. The pod can write the data to this file until it closes the file. The event is a `VIOLATION` with `blocked: false`. The node does not report this for a pod that is deleted already, for example with `kubectl delete --force`. | Delete the pod. |
| The guard does not apply to data that is in the volume already. It also does not apply to a pod without a policy, or to a process of the node. | The volume can contain data over the bounds. | Examine the data before you add the guard. Give a policy to each pod that mounts the claim. |
| A pod without a policy gives a file or a directory of the volume to a governed pod that does not mount the claim. | The governed pod can write all its data there. The node does not report this. | Give a policy to each pod of the node that can get such a file. |
| A pod that can write to a volume with a guard in the mode `Enforce` uses the Unix socket of a different governed pod. | `connect` fails for some types. See [Unix sockets of two pods](#unix-sockets-of-two-pods). | Use datagrams or TCP, or mount the claim with `readOnly: true`. |
| In `TaskScope`, processes of one pod can exchange data without a label. | A process with a low label can write the data of a different process to the volume. | Use `SandboxScope` for a pod that writes to a volume with a guard. |
| In `TaskScope`, a process starts a process that shares its table of open files (`CLONE_FILES` without `CLONE_THREAD`). The pod can write to a volume with a guard in the mode `Enforce`. | The call fails with `EPERM`. Two such processes from before this guard, or from its mode `Audit`, continue. One of them can then write its data to a file that the other one opens. | None is necessary for most applications. Threads, `fork`, and `posix_spawn` do not use this combination. |
| A pod over the bounds opens a file for read and write, but only reads it. SQLite does this without `mode=ro`. An `ioctl` that only reads the file, for example from `lsattr` or `filefrag`, has the same result. | The open or the `ioctl` fails with `EPERM`. The node reports a `VIOLATION`, although the pod wrote nothing. The commands of `isatty` and `FIOCLEX` pass without an event. | Open the file only for read. |
| A pod in the bounds uses such an `ioctl` on a file or a directory that is open only for read. | The kernel counts the file as open for write until the pod closes it. The kernel reads the argument of the command after the check. | Close the file before the pod gets data over the bounds. |
| A pod over the bounds that can read the volume leaves traces there. These are the positions of its locks for read, the pages in memory (`mincore`), the access time, and the events of `inotify`. Other traces are futexes in a shared page of a file, file leases (`F_SETLEASE`), and the write hint of a file (`F_SET_RW_HINT`). A named pipe shows its size (`F_SETPIPE_SZ`) and if it has a reader. A server of a FUSE file system gets the number and the argument of some `ioctl` commands, for example `TCGETS`. | A second pod that cooperates can decode the traces. The positions of locks can carry some hundred KB each second. | If you do not trust the code of the two pods, do not mount the volume in a pod with a higher label. |
| On CephFS, some versions of Linux send `O_TRUNC` to the server before the kernel examines the open. Linux 5.15 does this, and Linux 7.0 does not. | A pod over the bounds can make a file empty, although its open fails with `EPERM`. A second pod can see this. | Mount the claim with `readOnly: true` in a pod that only reads. |
| The time and the size of the writes, and the free space of a file system, depend on the data that a pod had before. | A second pod can read this as a small quantity of data. | Use one volume for each type of data. |
| A pod with a guard runs in gVisor. The runtime keeps a file open for write after the application closes it. | After the first write to the volume, the pod gets no data over the bounds until its end. | Use a second pod for this data, or a runtime class of Kata Containers. |
| An agent with a version before 0.5.0 does not know guards for volumes. | The guard [has no effect](operations/upgrade.md#different-versions-at-the-same-time) on its node. | Upgrade the agents of all nodes before you add the guard. |

The kernel counts the files of these volumes that are open for write in a map with [131,072 entries](#kernel-and-scale). If the map is full, an open for write fails with `EPERM`. If the guard is in the mode `Audit`, the open succeeds, and the node reports all data over the bounds until you delete the pod. An entry stays until the kernel releases the file, also after the end of its pod. A pod without a policy can thus keep a part of the map in use with files that it got from governed pods.

## Preemption in the kernel

A kernel can stop a thread and start a different one on the same CPU. If the first thread was in a program of Rhodamine, some kernels do not run this program for the second thread. This occurs only if the mode of the preemption is `full` or `lazy`, and only for the programs in this table. The guards and the labels of network packets do not depend on these programs.

| Type of the process hooks | Programs that the kernel can skip | Functions that are off |
| :--- | :--- | :--- |
| `LSM` | Tracing programs | Connections between the Unix sockets of two governed pods |
| `FmodRet` | Tracing programs and the process hooks | The same connections, `TaskScope`, and the label of a Secret or a volume at the first read. The pod gets this label at the registration, and a pod in `TaskScope` uses `SandboxScope`. The hooks stop most operations, but the kernel can permit an operation that they do not see. The effect of such an operation is the same as on a [node without process hooks](#privileges-and-trust). |

Some kernels, for example Linux 5.15, also skip programs of the type `LSM`. The second row then applies to both types.

The condition [`FunctionsAvailable`](reference/events.md#conditions) of the `FlowNode` is false on a node for which a row applies, and its reason names the functions. The metric `rhodamine_program_runs_skipped_total` counts the calls for which a program did not run.

### Modes of the preemption

[Process hooks](installation.md#process-hooks) shows how to read the mode, and has the results for some distributions. `rhodaminectl check` finds a kernel that can have such a mode before the installation.

You can change the mode with `preempt=voluntary` or `preempt=none` in the boot parameters of the node. This needs `CONFIG_PREEMPT_DYNAMIC` and a kernel that has these modes. From Linux 7.0, amd64 and arm64 have only `full` and `lazy`.

The agent reads the mode at its start. If it cannot read it, it uses the behavior for a kernel that skips the programs. Only root on the node can change the mode of a kernel that runs, and [root controls the labels of the node](operations/security.md#root-on-a-node). Start the agent again after such a change.

### Unix sockets of two pods

Two pods can use a Unix socket in a shared volume. The receiver must get the label of the sender before it reads the data. Only tracing programs run at the end of the wait of a reader, and such a program cannot refuse the data. The kernel thus refuses the connections of the types `SOCK_STREAM` and `SOCK_SEQPACKET` between two governed pods in these conditions:

* The kernel can skip the tracing programs.
* One of the two pods can write to a volume with a [guard](#guards-for-volumes) in the mode `Enforce`.

`connect` then fails with `EPERM` (`Operation not permitted`). The event is a `VIOLATION` with a text in `REASON`.

A connection can be older than one of the policies or than the guard. Each `send` and `write` on it then fails with `EPERM`. A new connection also fails.

Data can be in the queue of such a connection before the guard applies. If this data is over the bounds while the pod of the reader has a file open for write, the reader stops with `SIGKILL`. Its pod gets the label. The data can be in the memory of the pod or in a mapped file already, so the event is a `VIOLATION` with `blocked: false`. The same applies to a `send` that started before the guard.

Datagrams continue. The containers of one pod can use all types, in each scope. The rule also does not apply to a connection with a process of the node or with a pod that no policy selects. A pod in the network of the node is a governed pod if a policy selects it. If your pods need such a connection, use TCP, or put the two processes into one pod.

Before Linux 6.5, no program sees `sendfile` to a Unix socket, so it continues on such a connection. If the kernel can skip the programs, this data can go to the other pod without its label. Start the pods again after you add the first policy.

## Keys of the kernel

A [key of the kernel](internals/datapath-flows.md#keys-of-the-kernel) belongs to the pod that made it. `add_key` and `keyctl` fail with `EACCES` or `ENOKEY` for a different key, and the event is a `VIOLATION` with a text in `REASON`. The seccomp profile `RuntimeDefault` refuses these calls, so the limits apply only to a container without this profile.

| Limit | Effect | What to do |
| :--- | :--- | :--- |
| A governed pod shares the user keyrings (`@u`, `@us`) and the persistent keyrings with other pods. | The pod cannot use them. An example is Kerberos with `KEYRING:persistent`. | Use a session keyring or a file. With `hostUsers: false`, the pod has its own user keyrings. |
| `crun` makes the session keyring of a container before the container is in its pod. With the option `no_new_keyring`, a container has the session keyring of the container runtime. | A governed pod cannot use this session keyring. | Make a new one in the container, for example with `keyctl session`. |
| A key is older than the first start of this version of the agent on the node, or than its start after a [rollback](operations/upgrade.md#roll-back). Or a different pod used the key before the policy. | A governed pod cannot use the key. | Make a new session keyring, or start the pod again. |
| `request_key` can start a program on the node. | The call fails in a governed pod if the key does not exist. | Use `add_key`. |

## Policies

| Limit | Effect | What to do |
| :--- | :--- | :--- |
| A policy has 64 sources and 64 guards at most. | The API server rejects a larger policy. | Use more than one policy. |
| A policy selects pods only in its own namespace. | There is no policy for the full cluster. | Add a policy to each namespace. |
| The dictionary has 64 compartments at most, because a label has one bit for each. | The API server rejects a larger dictionary. | Use one compartment for each type of data, and not for each application. |
| The bit of a removed compartment is not available for a different compartment. | The controller refuses the change. The stored compartments stay in use. | Use a free bit. If none is free, [release the reserved bits](operations/upgrade.md#use-the-bit-of-a-removed-compartment-again). |
| One change can increase `spec.epoch` of the dictionary by 255 at most. | The controller refuses a larger step. The stored compartments stay in use. | Use the next number. |
| The wire proxy finds the addresses of a wildcard name only in DNS answers. | A pod that connects to a fixed address without a DNS query does not get the source or the guard. | Use a CIDR block, a Service, or an exact name for a source with secrecy. Add a guard for `0.0.0.0/0` and `::/0`. |
| No guard applies to the TCP replies of a pod to a process of the node outside each pod, for example the kubelet. A guard in the mode `Audit` thus makes no event for such a reply. | A client of a proxy that `systemd` starts on the node can get data from a pod with a label through this proxy. On k3s, the API server is also such a process, so a client of `pods/proxy` can get this data. | Run the proxies of a node as pods. Limit access to the other proxies of the node. On k3s, limit `pods/proxy` with RBAC. |
| This exception does not apply if the process of the node connects to the ClusterIP of a Service, or if it uses MPTCP. | A guard for the addresses of the nodes stops the reply if the label of the pod is too high. | Connect to the address of the pod with TCP. |
| `FailOpenWithAlert` permits flows while the wire proxy does not operate. | The guards with `httpMethods`, `mcpTools`, `jsonFields`, or `RedirectToDeclassifier` have no effect at this time. This does not apply to a flow to a governed pod, which fails. | Do not use it for a guard against an attacker. |
| Some frameworks take the method from a query or form field, for example `_method`. | Guards with `httpMethods`, and Cedar and Rego policies, do not see this method. They see only the method of the request and the headers in [Conditions on the request](concepts/policies.md#conditions-on-the-request). | Turn off this function in the framework, or use a guard without `httpMethods`. |
| A server can decode a JSON body without a `charset` in a different way than as UTF-8, although RFC 8259 permits only UTF-8. | Guards with `mcpTools` or `jsonFields` compare the names that the body has in UTF-8. | Do not give the server a default encoding that is different from UTF-8 for ASCII characters. If you cannot control this, use a guard without these fields. |
| A guard with `jsonFields` examines the members of a JSON body, but not JSON in a text, the query, or a header. | A server that takes a function from one of these places gets the request. | Use a guard without `jsonFields` for such a server. |
| When a node has no connection to the controller for more than 5 seconds, a new pod gets the default of its namespace. | The pod has all policies of the namespace and the labels of all its annotated Secrets and volumes. It keeps this label until you delete it. | Start the pod again when the controller operates. |
| A new pod waits for its configuration, also in a namespace without a policy. The namespaces in `agent.bootstrapNamespaces` are the exception. | The pod has no network until the controller sends the configuration. If the controller is slow, an agent that has a configuration waits 5 seconds at most. | None is necessary if the controller operates. |
| A node can miss the first policy of a namespace. This occurs if the controller does not send a new pod in 5 seconds, or if the node had no connection for that time. | The pod starts without a label and without guards. It gets the policies when the configuration arrives, but not the labels of its earlier network traffic. | Before you write the first policy of a namespace, make sure that all nodes are connected. Then start the pods again. |

### Credentials

These limits apply to a guard with a [`credential`](concepts/policies.md#credential-of-a-destination):

| Limit | Effect | What to do |
| :--- | :--- | :--- |
| A guard sets one header. | An API that needs two secret headers is not supported. | Use a proxy of your own that adds the second header. |
| The proxy finds a credential of the application from the name of a header or a query parameter. | A server can also accept a key in the path, the body, or a message of a WebSocket. It can also use a header or a query parameter with an unusual name, for example `code` of Azure Functions. An attacker can then use a different account. | Read in the documentation of the server how it accepts a key. |
| The proxy removes or refuses each name with a word for an identity, for example `signature` or `key`. | A request that needs such a header or query parameter for a different purpose fails. | Use a different destination for these requests. |
| A server can return the headers of a request. | The application can read the credential in the answer. | Do not use a credential for a server with a function to show requests. |
| Without a TLS mode, only the governed pods of a Service get the credential. | A request to a different endpoint gets the status 503. | Use `tls.mode: Originate`, or a policy that selects the pods of the Service. |
| Without a TLS mode, each governed pod can be an endpoint of the Service. | A person who can change the Service or its endpoints can get the credential. A new governed pod with the address of a deleted endpoint can also get it for a short time. | Use `tls.mode: Originate`, because the server then needs a certificate for the name. Limit write access with RBAC. |
| The guard selects addresses, and different servers can share an address. | A pod cannot connect to the other servers at the address, also without a label. | Use smaller blocks in `cidrBlocks`. |
| A load balancer of a Service can have a host name. | A request to this name is refused for a Service without `tls.mode`. | Use the name of the Service. |
| A node gets a credential when its first pod with the guard starts. | If the controller does not operate, the requests of this pod get the status 503. | Start the controller. |
| A client opens a connection with the TLS mode `Passthrough` or `Intercept`, and sends no data for 500 ms. | An event `VIOLATION` can occur, because the protocol is not known. | None is necessary. |

A person with the permission to write policies in a namespace can use each Secret whose annotation permits the host. This person also selects the header. The API server thus accepts only a name with a word for a credential, because many servers return a header such as `X-Request-Id`. If the server returns the headers of a request, this person can read the value.

### Policies and Services of one namespace

The controller has these limits for each namespace. Without them, a user who can write policies or Services in one namespace could stop the configuration of all nodes. You cannot change the limits.

| Item | Maximum |
| :--- | ---: |
| Entries of policy sets | 65,536 |
| Size of policy sets | 4 MiB |
| Pairs of an address and a port, for all Services | 65,536 |
| External addresses, for all Services | 4,096 |
| Addresses, ports, and endpoints of one Service | 4 MiB |

An entry is an address block, an excluded block, an address of a Service, or a DNS name, for one port and one protocol. It counts for each source and each guard that has it:

* If a source or a guard has `ports`, each block and each name uses two entries for each port: TCP and UDP. If it has a block, Rhodamine adds one entry for each port and protocol.
* A Service uses one entry for each address and port at which a client can connect to it. These are the [addresses that a Service selects](concepts/policies.md#services), so a node port uses one entry for each address of a node, and one for `fe80::/10`. If a cluster has a CNI bridge, each node has at least two addresses. A target port uses one entry for each address of an endpoint, and one for `fe80::/10`. In a cluster with two IP families, a pod has two addresses, also if the Service has only one. A Service whose `EndpointSlice` objects have the same pods many times is also above the limit.
* Each URL in `mcpServers` uses two entries, or two for each port in `ports`. If it has the name of a Service, it also uses the entries of the Service.
* Each policy uses two entries, and one for each block in `internalCIDRs`.

The controller applies the first two limits two times:

* to the policy sets for the nodes together. These are the set with all policies of the namespace, which is the default of the namespace, and the sets of the pods. The default uses the space first. Pods that the same policies select have the same set.
* to the policy sets for the gateways together. A gateway has one set for each policy.

A Service counts if it has an external address, or a governed pod as an endpoint. Its addresses are the cluster addresses and the external addresses. All protocols count.

| Limit | Effect | What to do |
| :--- | :--- | :--- |
| The set with all policies of the namespace is above a limit. | The condition `Accepted` of each policy is false, with the reason `TooLarge`. Nodes do not get this set, so it uses no space. A new pod gets its own set while the sets of the pods are below the limits. Each other new pod has no network. A pod that runs keeps its rules. | Decrease the number of blocks, ports, and references to Services. The message has the number of entries, or a lower number above the limit. |
| The set with all policies and the sets of the pods together are above a limit, but the set with all policies is not. | The oldest pods keep their own sets. Each other pod gets all policies of the namespace, and the message of `Accepted` has the number of these pods. The source of a policy that does not select the pod can then replace `defaultExternalLabel` for an address block, also with a weaker label. Each new policy makes the set with all policies larger, and also the set of each pod that it selects. A younger pod can thus lose its own set. | Use fewer different combinations of policies, or decrease the number of blocks and ports. |
| A policy refers to a Service of a different namespace. | The owner of the Service can add addresses until your policies are above a limit. If there are too many entries, the message has the name of the Service with the most entries. | Refer only to a Service whose owner you trust. |
| The Services of the namespace, or one Service, are above a limit. | The oldest Services keep their space. For each other Service with a governed pod, nodes get only the cluster addresses. A TCP connection of a governed pod to such an address fails, and the kernel stops a UDP packet with a label. A UDP packet without a label arrives, and a pod without a policy can use the Service. If the namespace has more than 4,096 such Services, nodes do not get the addresses of the youngest ones. A UDP packet with a label can arrive there without its label. The log of the controller has the name of each such Service. | Monitor `rhodamine_controller_rejected_services`. Decrease the number of external addresses and ports. |

### Addresses of a Service

If an application connects to the cluster address of a Service, the pod sees only this address. The CNI or `kube-proxy` selects the endpoint outside the network of the pod. A source or a guard with a CIDR block that contains only the endpoints thus has no effect. The data gets no label, and the guard does not stop the flow. The same applies in the other direction. A CIDR block that contains only the cluster address does not apply to a connection to an endpoint.

Use `kubernetesService` for a Service. It selects the cluster address and the endpoints. If you must use a CIDR block, include both ranges.

For a TCP connection to a Service with governed pods, the wire proxy selects the endpoint. It then applies the rules for both addresses.

The proxy uses all ready endpoints of the Service, also those on other nodes, and starts at a random one. For such a connection, the fields `sessionAffinity`, `internalTrafficPolicy`, and `trafficDistribution` of the Service thus have no effect.

An external address of a Service is an address in `externalIPs` or an address of its load balancer. Rhodamine assigns it to the Service if these conditions are true:

* The address is not the cluster address of a Service, and it is not the address of a pod. The address of a node is permitted.
* No older Service has the same address, port, and protocol. If one port of the Service does not satisfy this condition, the Service does not get the address for its other ports.
* The Services of the namespace are below their [limits](#policies-and-services-of-one-namespace).

`kube-proxy` does not have the first condition. If a Service has the address of a pod in `externalIPs`, `kube-proxy` sends the connections for this pod to the endpoints of that Service. The wire proxy finds that the endpoint is a different pod, and sends no data to it. An HTTP client gets the status 502. This stops the TCP connections between governed pods and this pod, also those to its own Service. [Do not permit users to set `externalIPs`](operations/security.md#checklist-for-production).

The controller does not report a Service that loses an address because of the first two conditions. A source or a guard with `kubernetesService` applies to all external addresses of the Service, also if Rhodamine does not assign them to it.

For UDP and the other protocols, the pod sees only the address of the Service, also in a reply. These limits apply:

| Limit | Effect | What to do |
| :--- | :--- | :--- |
| A pod with a label can send such a packet only to the cluster address. Each endpoint must be a governed pod on a node with Geneve. | The kernel stops the other packets. | Use TCP. |
| A Service gets an endpoint on a node without Geneve. | Until the node of the sender gets this change, a packet with a label can go to the new endpoint, and the label is lost. | Enable Geneve on all nodes with governed pods, or use TCP. |
| The source of a packet is a Service, or an address that is not a governed pod. | The receiver can also get the label of a different direct packet to the same pod. The label can be too high, but not too low. In `TaskScope`, only the process that receives the packet gets it. | Use TCP if you need the exact label. |
| With Geneve, a pod sends UDP to a Service and is also the endpoint. | The kernel drops the reply. | Use the loopback address in the pod. |
| The CNI makes its [Geneve device](#new-geneve-device-of-the-cni) again, and the Service also has an endpoint that is not a governed pod. | Until the programs are on the new device, a reply of a governed endpoint can arrive without its label. | Use a policy that selects all endpoints of the Service. |
| The CNI makes its Geneve device again while the agent does not operate. A different governed pod on this node sends packets to the client all the time. | The label of an endpoint on a different node can be lost for more than 1 second. | Before you change the configuration of the CNI on a node, move the governed pods to other nodes. |

### Node ports and replaced source addresses

In these conditions, `kube-proxy` replaces the address of the sender with the address of a node. The label of the sender is then lost, also with Geneve. The first three conditions need `externalTrafficPolicy: Cluster`, which is the default of Kubernetes.

| Limit | Effect | What to do |
| :--- | :--- | :--- |
| A pod connects to a node port. | The sender sees the address of a node, and the endpoint also sees the address of a node. The labels are lost in both directions, also for TCP. | Use the cluster address. Add a guard and a source with `kubernetesService` for each such Service, because they include its node ports. |
| A pod connects to an external address that Rhodamine does not [assign to the Service](#addresses-of-a-service). | The labels are lost in the same way as for a node port. | Use the cluster address. Add a guard and a source with `kubernetesService` for each such Service. |
| A pod sends UDP to an external address or to the load balancer address of a Service. | The kernel stops the packet if the pod has a label. The label of the endpoint is lost in the reply, because the endpoint sends the reply to the address of a node. | Use the cluster address. |
| `kube-proxy` operates with `masqueradeAll`. | The label of a UDP packet to the cluster address is lost in both directions. TCP through the wire proxy keeps its label. | Do not use this setting. If you must use it, use only TCP between governed pods. |

A guard or a source with `kubernetesService` includes the node ports, the host ports, and the endpoints in the network of the node. These limits apply to the addresses of the node for these ports. The setting `nodePortAddresses` applies only to node ports.

| Limit | Effect | What to do |
| :--- | :--- | :--- |
| A node has no agent, or has more than 256 addresses. | The guards and the sources do not apply to the ports at the addresses that the controller does not know. If there are too many addresses, the log of the agent has a warning. | Run the agent on all nodes, or permit node ports only at the addresses of the nodes with the setting `nodePortAddresses` of `kube-proxy`. |
| A node has a local route for a block of addresses. | The agent reports only routes for one address. | Use `nodePortAddresses`. |
| A node gets a new address. | The agent finds it after at most 5 seconds. The rules do not include it until then. | Use `nodePortAddresses`. |

### Open connections and DNS names

A guard or a source with a DNS name applies to the addresses in the DNS answers. The wire proxy keeps an address for 60 seconds after the TTL of the answer. An open connection keeps the rules that it had, also after this time.

If you add a guard with a DNS name, it does not apply to an open connection whose DNS answer ended. A guard with a new wildcard name applies to earlier DNS answers only if a name in the old policies also matched them. An application can keep an address from an earlier answer and connect to it without a new query. The guard applies after the application asks for the name again. To apply it to all connections, start the pods again, or use a CIDR block.

If you add the TLS mode `Originate`, an open connection that does not go through the wire proxy continues to send plain text. The guards still apply to it. Start the pods again. See [Add the mode to a policy that is in use](guides/tls-interception.md#add-the-mode-to-a-policy-that-is-in-use).

If you move a compartment of the dictionary, the kernel cannot translate the rules of such a connection. It drops the packets, and the application must open the connection again. If you remove a compartment, the guard of such a connection continues to permit it. Start the pods again to end these connections.

## Traffic between governed pods

| Limit | Effect | What to do |
| :--- | :--- | :--- |
| Without Geneve, only TCP can carry a label to a governed pod. | A pod with a label cannot send UDP to a governed pod, or to a Service that has a governed pod. The kernel stops the packets. | Use TCP, or use a CNI with a Geneve device on Linux 6.6. |
| A process with a label sends an ICMP message that is not an echo request or an echo reply. | The kernel stops the packet to a governed pod, also with Geneve. ICMP errors from the kernel of a pod or of a router pass. | None is necessary for the usual tools, such as `ping`. |
| Without Geneve, the node of the sender can learn an address too late. This applies to a new governed pod, and to a Service that gets its first governed pod. | A UDP packet with a label can arrive at the pod without its label. The time is the delay of the controller, or the full time that the node has no connection to the controller. The wire proxy of the receiver refuses TCP in this condition, and the client connects again. | Use TCP for sensitive data between governed pods. |
| A new client connects to the address of a new pod, and not to a Service. The node of the client does not know the address of the server, and the node of the server does not know the client. | The label can be lost in both directions, also for TCP. The nodes learn an address when the kubelet reports it and the controller distributes it. When the addresses arrive, the kernel stops the packets of a pod that has a label. | Connect to the cluster address of a Service. The nodes get this address when the controller sees the first governed pod that the Service selects, before the pod is ready. |
| A new client connects to a governed server on a different node, and that node does not know the address of the client. The application of the server then gets the first message of TLS, without data of the client. | If the application closes the connection or answers, the wire proxy of the client tries again for about 3 seconds. If the application sends nothing, for example because it waits for the end of a line, the connection fails after 10 seconds. If the application resets the connection, it fails immediately. An HTTP client then gets the status 502. No label is lost. | Make sure that the client connects again after a failure. |
| With Geneve, a packet arrives while the node registers the new pod that receives it. The node also does not know the pod that sends it. | If the packet is not TCP, the pod can get its data without the label. This is possible only for a packet that is between the Geneve device and the pod at the time of the registration. | Use TCP for sensitive data between governed pods. |
| The clocks of two nodes differ by more than 5 seconds. | The receiver rejects the envelopes of HTTP requests. | Synchronize the clocks. Monitor `rhodamine_wire_clock_difference_seconds`. |
| The Geneve option makes a packet 32 bytes larger. This applies to a packet that is not TCP, from each governed pod to a pod on a different node, also without a label. A packet that fills the MTU of the pod can thus be too large for the network. A datagram that is larger than the MTU consists of such packets. | The kernel divides the outer packet into two parts. If the Geneve device is a port of a bridge or of Open vSwitch, for example with Antrea and OVN-Kubernetes, the kernel drops the packet. The application gets no error. The ICMP message about the size has no valid option, so the node drops it. | Set the MTU of the pods as in [Geneve](installation.md#geneve). TCP through the wire proxy needs no change. |
| The CNI also adds an option with a critical type to its Geneve packets, for example OVN-Kubernetes. The outer Geneve header then loses its critical flag (C) when Rhodamine adds the label option. | Linux and Open vSwitch ignore this flag, so there is no effect on the nodes. A different device that reads the Geneve header cannot see that the packet has a critical option. | None is necessary if only the nodes read the Geneve header. |
| Without the controller, the nodes accept the last keys only for `keys.emergencyValidity`. | After 24 hours by default, the flows between governed pods through the proxy fail. | Monitor the connection to the controller. |

### New Geneve device of the CNI

The programs that add and read the label option are on the Geneve device of the CNI. They process UDP and all other protocols, but not TCP, because the wire proxy carries the labels of TCP. If the CNI deletes this device and makes it again, the programs go away with the old device. The agent gets a message from the kernel and attaches the programs to the new device. If the agent does not operate at this time, it attaches them at its next start.

Until then, the packets that are not TCP, between governed pods on this node and on other nodes, have these results:

| Direction | Result |
| :--- | :--- |
| To a pod on this node | For 1 second at most after the last valid option from an address, a direct packet from this address can arrive with its old label. If the label of the sender increased in this time, the receiver does not get the new label. After this time, the kernel drops the packets. A reply from a [Service](#addresses-of-a-service) has more limits. |
| From a pod on this node | The other node drops the packets, because the option is absent. No label is lost. |

TCP connections through the wire proxy continue, and their labels stay correct.

Before you change the configuration of the CNI on a node, move the governed pods to other nodes.

## Upgrade of Rhodamine

If a new version changes the layout of a map in the kernel, the agent copies the labels. The old and the new programs run during this time. On a kernel with full or lazy preemption (`CONFIG_PREEMPT` or `CONFIG_PREEMPT_LAZY`), a task can stop at the entry of a program during the full copy. The label of this one operation can then be lost. Before Linux 6.6, a packet with memory from `sendfile` can also leave with the old label of the pod. This occurs if the packet waits for the address of its neighbor. If this is not acceptable, move the governed pods to other nodes before such an upgrade. See [Upgrade](operations/upgrade.md).

If a new version permits a different number of pods, the agent also copies the limits of the [guards for volumes](#guards-for-volumes). A pod can open a file of such a volume for write during this copy. It then has no limits until the agent has its configuration, usually for some seconds. If the pod gets data over the bounds in this time, the event is a `VIOLATION` with `blocked: false`. After the copy, the bounds of all volumes of a pod apply while it has a file of one of them open.

`helm uninstall` removes the programs and the maps from each node. After that, the pods have no labels and no guards. If you delete the DaemonSet `node` by a different method, the kernel keeps the programs and the last rules until the machine restarts. See [Remove Rhodamine](operations/upgrade.md#remove-rhodamine).

## HTTP

These limits apply to requests and responses that go through the wire proxy.

| Item | Limit | Effect above the limit |
| :--- | :--- | :--- |
| Body with a CloudEvent, from or to an address in the cluster | 4 MiB | Status 413 for a request, and status 502 for a response |
| JSON body of a `POST` request without an envelope in its header, to a pod with an inbound proxy | 4 MiB | Status 413 |
| MCP response without an envelope in its header | 4 MiB | Status 502 |
| Body for a guard with `mcpTools` | 4 MiB | The proxy cannot read the name of the tool. All guards of the destination with `mcpTools` apply. |
| Body for a guard with `jsonFields` | 4 MiB | The proxy examines the body while it sends the body. The parts before a match [arrive at the server](concepts/policies.md#fields-of-a-json-body). |
| Arrays and objects around a value, for a guard with `jsonFields` | 128 | All guards of the destination with `jsonFields` apply. |
| Request or response of a declassifier | 4 MiB | The violation has the result `Deny` |
| Events in one CloudEvents batch, or MCP and A2A messages in one JSON-RPC batch | 4096 | Status 413 for a request, and status 502 for a response |
| One event of a stream of server-sent events (SSE) | 16 MiB, in the [memory limit of the pod](#wire-proxy) | The stream ends |
| Headers of a message | 64 KiB | The proxy rejects the message |
| Parallel streams on an HTTP/2 connection | 1024 | The client waits |
| Time for the headers of a request | 60 seconds | The connection ends |

The proxy cannot read these types of traffic. The label then applies to the connection, and each guard of the destination applies, also a guard with `httpMethods`, `mcpTools`, or `jsonFields`:

* TLS that the application starts, unless the policy has the TLS mode `Intercept`
* WebSocket and `CONNECT`, after the first request
* protocols that are not HTTP, Kafka, or NATS

An inbound proxy does not send HTTP to the application if it cannot read the headers. It resets a connection with a request line that is not complete in 10 seconds. The same occurs if a client with HTTP/2 sends no data for 500 milliseconds and the server sends its `SETTINGS` first. The proxy does not find HTTP in these cases, and the application can thus get `x-rhodamine-*` headers that the client made:

* TLS of the application
* an application that accepts the PROXY protocol, or a different header before the request
* an application that accepts a request line with text after the version, for example `GET / HTTP/1.1 a`

The proxy starts no lease for such a request. If the application copies a lease ID of the client to an outbound request, this request has the label of the pod.

These limits apply to CloudEvents over HTTP. For both, give the source of the event broker the highest label that the guards of the producers permit:

* The proxy finds an event only by a header that starts with `ce-`, or by a content type that starts with `application/cloudevents`. If an event broker accepts an event without them, for example with the content type `application/json`, the event has no envelope.
* If no policy selects the event broker, a consumer gets the label of an event only with `ContextLeaseScope`. The connection of the event broker does not go through the proxy of a different consumer.

The proxy refuses an event in a format other than JSON, for example Protobuf. See [CloudEvents over HTTP](guides/events-and-storage.md#cloudevents-over-http).

If a client opens a connection to a governed pod and does not send data, the proxy waits 10 milliseconds before it connects the server. A protocol in which the server speaks first, for example MySQL, has this delay at the start of each connection. A connection to a different server does not have it. If the client sends HTTP after this time, the server also sees one connection without data.

The first data of a client can be the start of an HTTP request. The proxy then waits up to 10 seconds for the rest of the first line. An example is a message of 1 to 32 letters or digits without a space and without a line end. If your protocol starts with such a message and the client then waits for an answer, each connection has this delay.

## Kafka and NATS

| Limit | Effect | What to do |
| :--- | :--- | :--- |
| Only messages have an envelope. Other data in the broker has none. Examples are the metadata of a committed offset, the names of topics and groups, and the description of a JetStream stream. The events of a NATS server can have the text of a request. | A pod can give data to a different pod through these fields. The second pod gets only the label of the source. | For code that you do not trust, give the source the highest label that the guards of the producers permit. |
| The proxy supports a part of the protocols of [Kafka](guides/events-and-storage.md#kafka) and [NATS](guides/events-and-storage.md#nats), and it limits the size of a message. | A Kafka client that needs a later version cannot connect. The same applies to a NATS client or server without headers. If a message is too large, the proxy closes the connection. A consumer does not get a Kafka batch that is too large. | Use a client that supports version 12 of `Produce` and `Fetch`, or a NATS version with headers. Decrease the size of the batches and the messages. |
| The proxy removes a Kafka record with an envelope that is not valid. | The offsets have a gap. | Monitor `rhodamine_wire_envelopes_rejected_total`. |
| Kafka with TLS is opaque, unless the policy has the TLS mode `Intercept`. NATS with TLS after the `INFO` line is always opaque. | Messages have no envelope, and a consumer gets only the label of the source. | Use `Intercept` for Kafka. For an opaque broker, give the source the highest label that the guards of the producers permit. |
| The proxy can receive a NATS message before it has the public key of the producer, for example after a new node starts. | The proxy does not deliver the message. JetStream sends it again if the consumer has an acknowledgment policy. NATS without JetStream does not send it again. | Use JetStream for messages that must not be lost. |
| A governed consumer does not get a NATS message if the server changed its subject or its payload. Examples are scheduled messages, counters, and consumers with `headers_only`. | The function `Keys` of the KV clients does not find the keys that a governed pod wrote. | Use `Watch` or `WatchAll` of the KV client. |
| A governed pod can use only [some operations](guides/events-and-storage.md#operations-of-jetstream) of the JetStream API. | It cannot make or restore a snapshot of a stream. | Make backups with a pod that has no policy. |
| The proxy cannot find stored messages in the internal data of a NATS server. Examples are the parts of a snapshot that a pod without a policy requests, and the traffic between the servers of a cluster. The users of the system account can read this traffic, and the users of an account with `cluster_traffic: owner` that of their account. | A governed pod that subscribes to the subject of this data gets stored messages with only the label of the source. | Do not give a governed pod a user of the system account. Do not set `cluster_traffic: owner`. Use a different account for backups. |
| An account of a NATS server can have a destination for message traces (`msg_trace`). The server then copies the headers of a message with a sampled `traceparent` into an event without an envelope. | A governed pod that subscribes to this destination gets the headers with only the label of the source. | Do not give governed pods the permission to subscribe to the destination. |
| The storage key of a node ends 7 days after its rotation. | A governed consumer does not get older messages. | Set `keys.storageRetention` to the retention of the topic. The controller keeps 512 keys at most for each node, so the limit is about 500 days. A wire proxy that starts frequently decreases this time. |

## DNS

| Limit | Effect |
| :--- | :--- |
| A UDP answer can have 4096 bytes. | The client asks again with TCP. |
| A query over TCP can have 4096 bytes. | The proxy closes the connection. |
| Each listener of a pod accepts 512 parallel UDP queries and 64 TCP connections. | The proxy drops more UDP queries, and the client sends them again. More TCP connections wait. Each query over UDP and each TCP connection uses 128 KiB of the memory limit of the pod. |
| The governed pods in the network of a node (`hostNetwork: true`) share one listener. | One of these pods can use all parallel queries. The queries of the others then fail until it stops. |
| The rules from DNS answers for one set of policies have a limit of 16384. Each address uses one rule for each port and protocol. The queries of pods can use 8192 of these rules, and 65536 for all sets of a node. The number of names has the same limits for one set, and a name counts one time for each of its addresses. | A query above a limit fails until older answers end. The other rules are for the exact names, which the proxy resolves. An exact name thus stays available if a pod uses its limit. |
| After a change of the policies, an address keeps a rule on each port that has one. If the set is at the limit for queries, the address gets no rule on a new port. | The source and the guard for the new port do not apply to this address until a query adds the rule. The log of the wire proxy has `the policy set has too many DNS names`. |
| If the DNS server is a governed pod, or a Service with one, the proxy sends each query with TCP. This also applies if the application uses UDP. Each query uses one connection to the server. | The query fails if the server or its Service does not have port 53 with TCP. |
| A chain of `CNAME` records can have 32 names. | The query fails. |
| An answer about an external name can have only addresses, aliases, and control records of DNS. It then does not lower the integrity of the pod, unless the query asks for one of the last two types. The control records are `SOA`, `NS`, and the records of DNSSEC. | The owner of the external name controls the content of these records. An agent that reads the complete answer, for example the output of `dig`, can find instructions in them, and its integrity stays the same. Give an agent only the addresses. |
| The guards for `0.0.0.0/0` do not apply to a query for the address of an exact name that a guard has. | The DNS server and the owner of the name see the time and the number of these queries. They also see which of the names the pod selected. A pod with secret data can send a small number of bits to an owner that cooperates. Use only names of owners that can get this information. |
| The work of the proxy for a query increases with the number of ports that the policies have for the name. | A pod that sends many queries at the same time can delay the other pods of the node. A test with 2 CPUs and 512 parallel queries measured the time for a new connection of a different pod. The median was 27 milliseconds with 1 port, 0.6 seconds with 10,000 ports, and 3.9 seconds with 65,000 ports. For a wildcard name, omit `ports` or give a small number of ports. |
| The pods of a node with the same policies share the rules from DNS answers, and each pod selects its DNS server. | A compromised pod can use its own DNS server to give an address to a name in the policies. The rules of the name then apply to this address for the other pods also, which can block their connections. This ends 60 seconds after the TTL of the answer. The proxy decreases a TTL of more than 1 hour to 1 hour, for the rule and in the answer to the application. The pod can also use all 8192 rules for queries. The queries of the other pods with the same policies then fail for new names. A rule from a DNS answer never makes a policy less strict. A guard cannot limit the DNS servers, because a pod with the lowest label satisfies each guard. Permit port 53 only to the DNS servers of the cluster with a NetworkPolicy. |
| Zone transfers, and classes other than `IN`, are not available. | The proxy refuses the query. |
| A process sends a query with UDP and closes the socket immediately. A different process of the same network namespace can get the same address and port before the proxy reads the query. | The query gets the identity and the label of the second process. In a pod with its own network, this has an effect only in `TaskScope`. |

## Wire proxy

| Limit | Effect | What to do |
| :--- | :--- | :--- |
| `wire.podMemoryMiB` limits the memory for each pod, and not for the node. The default is 512. | If many pods use their full limit, the proxy can use too much memory of the node. The chart sets no memory limit for the container. If you set one and the proxy reaches it, the kernel stops the proxy, and all connections of the node through the proxy end. | Compare the number of governed pods and the limit with the memory of the node. |
| The proxy counts 128 KiB for each connection, and 384 KiB for each HTTP/2 stream. For each tunnel that waits for a connection, it counts 32 KiB. | The real memory can be higher. In a test with clients that did not read the responses, the proxy used 2.4 times the counted memory. | Calculate the memory of the node with this factor if you do not trust the pods. |
| The proxy uses a connection between two pods again for the next connection of the application. | Some CNIs keep the open connections after a change of a NetworkPolicy. With such a CNI, the client can still open new connections to the same port of the same pod for 60 seconds after the change. | To apply the change immediately, delete the client pod or the server pod. |
| A pod reaches its memory limit. | The proxy refuses new connections and messages of this pod. | Monitor `rhodamine_wire_memory_refused_total`, and increase the limit. |
| The connections of the proxy in a pod share the ports of the pod. | The number of new connections each second has a limit. If you set `agent.reuseTimeWaitPorts` to `false`, it can be about 470. | See [New connections of a pod](#new-connections-of-a-pod). |
| Events that the proxy sends to the agent have no confirmation. | If the connection to the agent ends, for example because the agent starts again, events in transit can be lost. The queue has space for 8192 events, and for 1024 events of one pod. New events above a limit are lost. Receipts use the same space. If there is no space for a receipt, the declassification fails. The limit for each pod keeps space for the events of the others. A pod can still fill its own space, and then its later events are lost. The guards stay in effect. | Monitor `rhodamine_wire_reports_dropped_total`, which counts the events above a limit. Events in transit are not counted. |
| Keys, leases, and connections are only in memory. | A restart ends all connections through the proxy in 25 seconds (`wire.drainSeconds`). A connection that starts during this time gets 5 seconds or more to complete its requests. A request with an old lease carries the label of the pod. | Do the update one node after the other. |

### New connections of a pod

The end of a TCP connection that closes first keeps its port for 60 seconds, in the state `TIME_WAIT`. A pod has 28,232 ports for the connections that it opens. With Rhodamine, more connections share them:

* Inbound: the proxy connects to the application from the address of the pod, for all clients. The proxy closes first if the client did so, or if an HTTP response has `Connection: close`. The limit applies to each port of the application.
* Outbound: the connections of the application to the proxy all go to `127.0.0.1:15480`. If the application closes first, the limit applies to all destinations together.

Without a change of the pod, the limit can thus be about 470 new connections each second. Above it, all ports are in use in less than one minute. For an inbound connection, an HTTP client then gets the status 502 with the text `the upstream is not available`, and a different client loses its connection. For an outbound connection, `connect` fails in the application with the error `EADDRNOTAVAIL`. The proxy also needs more CPU for each new connection before that, because the kernel searches for a free port.

To prevent this, the agent sets `net.ipv4.tcp_tw_reuse` to 1 in the network namespace of each governed pod, also for pods that run during an upgrade. A new connection can then use a port again one second after the end of the earlier one. This also applies to connections that the pod opens directly. If you do not want this change, set [`agent.reuseTimeWaitPorts`](reference/helm-values.md#agent) to `false`. The value of the pod then applies:

| `net.ipv4.tcp_tw_reuse` | New connections each second, inbound | New connections each second, outbound |
| :--- | ---: | ---: |
| 1, from the agent | 28,000 | 28,000 |
| 2, the default of Linux | 470 | 28,000 |
| 0, the default of GKE | 470 | 470 |

These values are the number of ports divided by the time that a port is not free. Other limits, for example the CPU, can come first. See [New connections](performance.md#new-connections-between-two-nodes). The kernel uses a port again only for connections with TCP timestamps, which Linux enables by default. If `net.ipv4.tcp_timestamps` is 0 in the pod, the limit is 470 in both directions.

When no policy selects the pod any more, or after the removal of Rhodamine, the value stays until the pod ends.

## Gateways

| Limit | Effect | What to do |
| :--- | :--- | :--- |
| The envelope does not contain a hash of the body, and each replica has its own cache for replay protection. | A person who can read the traffic between the client and the gateway can copy an envelope. For 5 seconds, this person can use the copy with a different body. Each replica that has not received the envelope accepts it one time. | Use TLS between the client and the gateway, with the mode `Originate` or `Intercept`. |
| The enforcer, Envoy, and the wire proxy keep the cache for replay protection only in memory. | A restart empties the cache. The new process accepts a copy of an envelope one time more, until the envelope is 5 seconds old. | Use TLS between the client and the gateway, with the mode `Originate` or `Intercept`. |
| A gateway accepts an envelope for each address in the `target` of the guards that the route names. | If a guard has a wide block, such as `0.0.0.0/0`, a different server in the block can use the envelopes that it receives. | Name only guards with the Service of the gateway. See [Address of the gateway](guides/gateways.md#address-of-the-gateway). |
| In the modes `optional` and `ingress`, a request of a governed pod can get the external label. | The guard at the gateway does not see the label of the pod. | Add a [guard at the source](guides/gateways.md#guard-at-the-source). |
| A receiver does not compare the workload ID in an envelope with the node that signed it. | A node with root access by an attacker can use each workload ID. | Do not use the workload ID as the only condition of a Cedar or Rego policy if your nodes have different levels of trust. |
| A client can connect to the sink without the gateway. | The gateway does not check the request. | See [Protect the path to the sink](guides/gateways.md#protect-the-path-to-the-sink). |
| A gateway answers with the status 428 and the header `x-rhodamine-declassifier-uri` if a request needs a declassifier. If a policy also selects the pods of the gateway, their inbound proxy removes this header, and it removes the envelope of each request. | The client gets the status 428 without the address of the declassifier. The mode `internal` denies the requests of governed pods. | Do not select the pods of the gateway with a policy, or give the address to the client in its configuration. |
| No policy selects the pods of the gateway, and the server behind the gateway does not use `ContextLeaseScope`. The connection then goes to the server without its wire proxy. | The server does not get the label of the client from the envelope. The client gets only the label from its own rules for the gateway. | Add a source and a guard for the address of the gateway to the policies of the client and of the server. The alternative for MCP and A2A calls is `ContextLeaseScope` for the server. The proxy of the server then uses the [envelope in the body](guides/events-and-storage.md#mcp-and-a2a). A client that you do not trust can send a request without it. |
| `defaultExternalLabel` has no effect at a gateway. | A request without an envelope has secrecy 0 and integrity 0 for all policies. | Set `-external-secrecy-tier` and `-external-integrity-tier` of the enforcer. |

## Kernel and scale

Rhodamine needs Linux 5.15 on amd64 or Linux 5.18 on arm64, cgroup v2, and BTF. The command `rhodaminectl check` examines each node pool. [Capabilities of a node](concepts/architecture.md#capabilities-of-a-node) describes the functions that need more.

The maps in the kernel have these sizes for each node. If a map is full, the operation fails closed and the agent reports it.

| Item | Maximum |
| :--- | ---: |
| Pods with a label | 4,095 |
| Rules from addresses and ports, for all sets of policies | 262,144 |
| Rules from DNS answers | 131,072 |
| Addresses of governed pods in the cluster | 262,144 |
| Open flows through the wire proxy | 262,144 |
| Listeners of the wire proxy | 4,096 |
| Volumes with a label | 16,384 |
| Processes in `TaskScope` | 131,072 |
| Sockets in `TaskScope` | 262,144 |
| Ends of connections between Unix sockets of different pods | 65,536 |
| Keys of the kernel that pods made | 65,536 |
| Files that are open for write in volumes with a guard | 131,072 |

All pods of a node share these maps. One pod can fill the maps of the open flows, the Unix sockets, the keys, the files, and the processes and sockets in `TaskScope`. New flows or files of other pods then fail until the pod closes its sockets and files or ends. If the map of the keys is full, `runc` cannot start a container of a governed pod. If the map of the processes is full, a new process in `TaskScope` cannot send data or start a process. Data does not go out without a guard. To limit the number of processes, set `podPidsLimit` of the kubelet. To limit the number of keys of the user `root`, set `kernel.keys.root_maxkeys` to less than 65,536 on each node. The default is 1,000,000. To limit the number of sockets, set a memory limit for each container. On Linux 6.8, each open UDP socket uses 2.7 KB of this limit, so 262,144 sockets need about 700 MB.

The rules come from the policies of all namespaces with pods on the node:

| Limit | Effect | What to do |
| :--- | :--- | :--- |
| The policy sets of one namespace can have 131,072 entries on a node. This number includes the old sets, because the agent keeps an old set for 30 seconds. | If a new set has no space, the pods that run keep their set, and new pods wait for their network. The agent tries again every 5 seconds or more frequently. | Wait 30 seconds between large changes. Monitor `rhodamine_agent_errors_total{operation="policy"}`. The log of the agent has the number of entries. |
| Two namespaces at this limit can fill the map of the rules from addresses and ports together. | A new set of each other namespace then has no space, with the same effect. | If the tenants of a cluster do not trust each other, limit who can write policies. |
| The map of the rules from DNS answers has no limit for each namespace. | Each change of a set copies its rules, and the agent keeps the old set for 30 seconds. A user can thus fill the map for all namespaces of the node. This user needs the permission to write policies in one namespace, and a pod that sends queries. With 8192 rules in the set, queries for new addresses of a name in a policy fail after 7 changes in 30 seconds. After 15 changes, the proxy also cannot add an address of an exact name, and a new address can then have no guard. | Limit who can write policies, as in the row above. Use `cidrBlocks` for a destination that must always have its guard. |

The kernel reports equal events one time in each second at most. If the buffer for events is full, events are lost, but the guards stay in effect. The metric `rhodamine_events_lost_total` has the number of lost events.

## Related documents

* [Threat model](internals/threat-model.md)
* [Information flow control](concepts/information-flow-control.md)
* [Security](operations/security.md)
* [Architecture](concepts/architecture.md)
* [Labels](concepts/labels.md)
* [Policies](concepts/policies.md)
* [Events and storage](guides/events-and-storage.md)
* [Gateways](guides/gateways.md)
