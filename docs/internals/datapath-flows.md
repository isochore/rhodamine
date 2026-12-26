# Kernel datapath: programs and flows

This document continues [Kernel datapath](datapath.md), which has the maps, the rules, and the decision. It describes the hooks, the connections to the wire proxy, and `TaskScope`. It also describes the labels and the guards of volumes, the border of a sandbox, the Geneve option, and the life of the programs.

## Hooks

The programs for cgroups are attached to the root of cgroup v2, so they also see pods that nobody registered.

| Hook | Function | Reason for this hook |
| :--- | :--- | :--- |
| `cgroup_skb/egress` | Applies the guards to each packet that leaves a pod. | It is the last step that still knows the socket and thus the pod. It sees each protocol, and also raw sockets and old connections. |
| `tcx/egress` at each interface of a pod, or a `clsact` filter before Linux 6.6 | `copy_pages` gives a packet its [own copy of the data](#memory-that-a-packet-shares-with-its-sender) and applies the guards again. | A `cgroup_skb` program cannot copy the data. |
| `cgroup_skb/ingress` | Joins the source label before the socket gets the packet. | It runs before the data is in the queue of the socket. |
| `cgroup/connect4`, `connect6` | Applies the guards, and redirects a connection to the wire proxy. Ends the exception for [replies to the node](#replies-to-the-node). | It can return `EPERM` to the application, and it can change the destination before the first packet. |
| `cgroup/sendmsg4`, `sendmsg6` | The same for a UDP socket without `connect`. | Such a socket has a destination for each message. |
| `cgroup/recvmsg4`, `recvmsg6` | Shows the original address of the DNS server as the source of an answer. | A resolver rejects an answer from a different address. |
| `cgroup/getpeername4`, `getpeername6` | Shows the original destination of a redirected connection. | Some libraries compare this address with the one that they used. |
| `sockops` | Makes, copies, and deletes the entries in `flows`. | It is the first step that knows the source port, and it runs before the `SYN` packet. |
| `cgroup/sock_release` | Deletes the entry of a UDP socket, and of a TCP socket if `sockops` did not. | A UDP socket has no states. |
| `sk_lookup` in the network namespace of a pod | Gives inbound connections to the wire proxy. | The destination port does not change, so a NetworkPolicy continues to apply. |
| `socket_create` (LSM) | Denies socket families and protocols that the other programs do not see, such as `AF_PACKET` and SMC. | No later hook sees the packets of such a socket. |
| `socket_sendmsg` (LSM) | Returns `EPERM` for a violation on an open socket. In `TaskScope`, records the label of the process and the start of a [call that sends data](#calls-that-send-data). | It runs in the context of the process that sends. |
| `socket_recvmsg`, `socket_getsockopt` (LSM) | In `TaskScope`, join the label of the socket into the process. | A process can receive data with each of these calls. Three options of `getsockopt` give it data or headers: `TCP_ZEROCOPY_RECEIVE`, `TCP_SAVED_SYN`, and `IPV6_2292PKTOPTIONS`. |
| `file_permission` (LSM) | The same for `splice`. | `splice` does not call the other two hooks. |
| `file_open` (LSM) | Joins the label of a volume at the first open. Applies the [guard of a volume](#guards-of-volumes) to an open for write. | It runs before the process can read, write, or map the file. |
| `file_free_security` (LSM) | Ends the entry in `files`. | It runs after the last use of the file: also after the end of an asynchronous write, and of a write that runs during `close`. |
| `mmap_file` (LSM) | Keeps the limits of a pod until its end, if a process makes a [shared mapping](#shared-mappings) of a file that is open for write. | The kernel can write to a page of the mapping after the end of the file. |
| `file_receive` (LSM) | Applies the guard of a volume as for an open for write, if a process gets an open file from a different process. | It runs for `SCM_RIGHTS` and for `pidfd_getfd`. The file can come from a pod without a policy, or in `TaskScope` from a process with a lower label. |
| `inode_create`, `inode_rename`, `inode_setattr`, and 11 more hooks for names and attributes (LSM) | Apply the guard of a volume to a change that needs no open file. | They run after the kernel copied the arguments of the call. |
| `file_ioctl`, `file_ioctl_compat` (LSM) | Apply the guard of a volume as for an open for write. This includes a directory, and a file that is open only for read. | The kernel copies the argument of the command after the hook, so the file must count until its release. An `ioctl` of the type `T` without data for the kernel passes, because no file system has such a command. `isatty` uses one for each file that Python opens. |
| `unix_stream_connect` (LSM) | Records the two pods of a [connection between Unix sockets](#unix-sockets-between-pods). | It is the only step that knows the listener and both ends. |
| `socket_sendmsg`, `unix_may_send` (LSM) | Join the label of the sender into the pod at the other end of a Unix socket. | `unix_may_send` runs for each datagram, and knows the receiver. |
| `socket_sendmsg`, `socket_connect` (LSM) | Store the address of the message for `unix_may_send`, which must know if a datagram has files. | `unix_may_send` runs for a send and for `connect`, and does not know the message. `sendmmsg` calls `socket_sendmsg` only one time for equal addresses, but it uses one structure for all messages. |
| `unix_stream_read_actor`, `unix_stream_splice_actor` (fentry), `__skb_try_recv_datagram` (fexit) | Join the label of the sender into the reader of a Unix socket. | They run for each part of a stream and for each packet, after the wait for the data and before the process gets it. |
| `key_alloc` (LSM) | Records the pod that makes a [key of the kernel](#keys-of-the-kernel). Refuses a request to a program of the node. | It runs before a process can find the key. |
| `key_permission` (LSM) | Refuses a key that does not belong to the pod. | It runs for each use of a key, also for a search and for `/proc/keys`. |
| `security_key_free` (fentry) | Deletes the record of a key. | Linux 6.12 and later have no LSM hook at this place. |
| `sock_send_length` (tracepoint) | In `TaskScope`, records the end of a [call that sends data](#calls-that-send-data). | No LSM hook sees the end of a call. |
| `task_alloc` (LSM), `sched_process_fork` (tracepoint) | In `TaskScope`, copy the label to a child, and record the end of the copy of its memory. Refuse a process that shares its open files, if a guard of a volume can refuse data for the pod. | `task_alloc` runs before the kernel copies the memory of the parent, and it can stop the `fork`. |
| `sched_process_exit` (tracepoint), `task_free` (LSM) | Delete the label at the end of a process. | `task_free` runs some time after the end. It deletes each entry that the tracepoints did not delete. |
| `sk_free_security` (LSM) | Deletes the record of a Unix socket, and the state of a socket in `TaskScope`. | It runs one time, after the last use of the socket. |
| `tcx/egress`, `tcx/ingress` at the Geneve device | Add and read the [Geneve option](#geneve-option). | Only this device has the outer header. |
| `tcx/egress`, `tcx/ingress` at each interface of a [sandbox](#border-of-a-sandbox), and `sk_lookup` in its network namespace | Apply the guards and the labels to the frames of a guest. | A guest has no socket on the node. |
| `bprm_check_security` (LSM) | Refuse the start of gVisor in the network of a pod if no agent operates. | gVisor can clean up after an error here, but not after an error or a long stop in its next step. |
| `netlink_send`, `tun_dev_create` (LSM) | Stop the runtime of a sandbox until its border exists. | gVisor removes the addresses of an interface, and Kata Containers makes a tap device, before the guest can send. |
| `socket_setsockopt`, `sk_alloc_security` (LSM) | At a border, deny the socket options that avoid `tcx` or change the filter of a packet socket, and the `AF_VSOCK` connections of a guest. | The agent attaches them with the first border, so a node without a sandbox does not run them. |

A fentry program cannot return an error to the caller. If the label cannot join the reader of a Unix socket, the program stops the process with `SIGKILL`.

### Programs that the kernel can skip

The kernel counts the runs of each tracing program on each CPU. If a program starts while it already runs on the same CPU, the kernel skips it, because this is usually a recursion. With `CONFIG_PREEMPT_RCU` and the preemption mode `full` or `lazy`, a thread can lose the CPU in a program. The kernel then skips the program for a different thread, and nothing reports this to the caller. An `fmod_ret` program is also a tracing program. Before Linux 6.2, the kernel also counts LSM programs, and some later versions of Linux 6.1 have the correction.

Thus no label and no guard depends on a program that the kernel can skip. This is the result for the tracing programs that are not a process hook:

| Program | If the kernel skips it |
| :--- | :--- |
| `sock_send_length` | The call stays open until the next call of the thread. The label of the data can be too high, but not too low. |
| `sched_process_fork` | Each new label of the parent also joins the pod, until the end of the child. |
| `sched_process_exit` | `task_free` deletes the entry later. |
| `unix_stream_read_actor`, `unix_stream_splice_actor`, `__skb_try_recv_datagram` | No LSM hook runs between the wait of a reader and its copy. On such a kernel, `unix_stream_connect` thus refuses a connection between two governed pods. `socket_sendmsg` refuses each send on a connection that is older than a policy. |

| `security_key_free` | `key_alloc` replaces the entry when the kernel uses the address again. |

If the kernel can also skip the process hooks, the labels of Secrets and volumes join the pod at the registration, and `TaskScope` becomes `SandboxScope`. The hooks stay attached, because they stop most of the operations that no guard can check.

The agent finds such a kernel at its start:

| Question | Sign |
| :--- | :--- |
| Can a thread lose the CPU in a program? | The type `task_struct` has the field `rcu_read_lock_nesting`, and the variable `preempt_dynamic_mode` does not exist or has a value other than `none` and `voluntary`. |
| Does the kernel count LSM programs? | The function `__bpf_prog_enter_recur` does not exist. A kernel with this function uses it only for the tracing programs. |

If the agent cannot read one of them, it assumes that the kernel can skip the programs. The metric `rhodamine_program_runs_skipped_total` has the counter of the kernel for each program.

These programs are attached to no hook. The agent or the wire proxy starts them with `BPF_PROG_TEST_RUN`:

| Program | Function | Reason |
| :--- | :--- | :--- |
| `change_pod`, `change_peer` | Change words of an entry in place. | See [Replacement of an entry](datapath.md#replacement-of-an-entry) |
| `move_compartments` | Adds the new bit of each moved compartment to all labels in the kernel. | See [Epochs of the dictionary](control-plane.md#epochs-of-the-dictionary) |
| `node_client` | Tells the wire proxy if a client is a process of the node. | See [Replies to the node](#replies-to-the-node) |

### Protocols and addresses

| Traffic | Treatment |
| :--- | :--- |
| IPv4-mapped IPv6 address | The same as the IPv4 address. All keys use the mapped form. |
| MPTCP | The same as TCP, because Go and other runtimes open MPTCP sockets by default. In `TaskScope`, the application gets `ENOPROTOOPT` and uses TCP. The packets of MPTCP belong to subflows, and the kernel cannot find their process. |
| UDP | The rules for the port apply. |
| SCTP | The rules for all ports apply. A rule for a Service also applies to its SCTP ports. A `ports` field selects only TCP and UDP ports. |
| UDP-Lite, DCCP | Only the rules for all ports apply. |
| ICMP and other protocols | Only the rules for all ports apply. The only ICMP messages that can carry a label to a governed pod are echo requests and replies. See [Answers of the kernel](#answers-of-the-kernel). |
| Raw IP socket | The same as each other packet. |
| SMC (shared memory communications) | Denied. SMC makes a TCP connection and then sends its data through shared memory or RDMA, so the packet hooks do not see the data. A process can also change a TCP socket to SMC with the option `TCP_ULP`. The egress program thus drops the `SYN` packet of a socket with SMC. |
| Other protocol with a number above 255 | `socket_create` denies it. The IP header has no such number, so it is not known if the packet hooks see the data. |
| Fragment without ports | Dropped. The kernel divides a packet after the egress program, and joins the parts before the ingress program. A fragment at these hooks is thus from a raw socket. `copy_pages` sees the fragments of the kernel. It drops a fragment without ports only if it must copy the fragment and the pod has a label. |
| Packet that leaves with IPv4 options, or with an IPv6 routing header that has segments left | Dropped. The packet could go to an address that is not in its destination field. IGMP can have the option Router Alert and no other option. |
| IPv6 packet with six or more extension headers, or a packet that is not IP | Dropped |
| Loopback | It stays in the subject, and no guard applies. For a packet with the source address of a different host, see [Answers of the kernel](#answers-of-the-kernel). |

### Unix sockets between pods

Two pods can use one Unix socket in a shared volume, and also in the network namespace of the node. The data has no packet, so the process hooks give its label to the other pod:

| Step | Rule |
| :--- | :--- |
| `connect` | If the two ends are in different pods, `unix_socks` gets an entry for each end. A pod that is [not registered](#pods-that-are-not-registered) cannot connect. |
| Send | The label of the sender joins the pod at the other end. No program sees which process of that pod reads the data, so the pod gets the label also in `TaskScope`. |
| Read from a stream or a `SOCK_SEQPACKET` socket | The present label of the pod that sent the data joins the reader. |
| The pod that sent the data is deleted | Its label joins the pod at the other end if that pod did not read all data. |

The read step is necessary because a call that sends can wait for space in the socket. It then copies data that is newer than its hook. For a datagram, the hook runs after the copy. If the [kernel can skip](#programs-that-the-kernel-can-skip) the programs for this step, two governed pods can use only datagrams.

The programs for the read step cannot refuse the data. If one of the two pods can write to a [volume with a guard](#guards-of-volumes) in the mode `Enforce`, it must refuse data over the bounds. `connect` thus also fails for two such pods, and so does each send on a connection that is older than the guard. Data can be in the queue of this connection before the guard applies. If it is over the bounds, the program joins the label to the pod of the reader and stops the process with `SIGKILL`. The process can have the data already, so the event has `blocked: false`.

The pod of a socket is the pod of the process that made it, with one exception. The kernel makes the socket that a server accepts during the `connect` of the client, so its cgroup is the one of the client. The entry in `unix_socks` has the correct pod.

A connection in one pod has no entry and usually no socket cookie. The programs read the cookie first, so such a connection needs no lookup.

Two governed pods cannot share memory through a Unix socket, because no hook sees later changes of it:

* A message with files (`SCM_RIGHTS`) to a different governed pod fails with `EPERM`.
* `sendfile` and `splice` to a different governed pod fail with `EINVAL`, because they give pages of the sender to the receiver. Programs then usually copy the data. Before Linux 6.5, the programs [cannot see these calls](../limits.md#data-that-rhodamine-does-not-see).

A Unix socket has no address, so no guard applies to it. A pod without a policy and a process of the node have no label. Data to them and from them [has no label](../limits.md#data-that-rhodamine-does-not-see).

### Keys of the kernel

A process can write data into a key of the kernel with `add_key`, and read it with `keyctl`. The pods of a node share these keys. All processes of one user have the same user keyring, and a process can use a key of a different pod by its number.

`keys` thus has the pod of each key. `key_alloc` makes the entry, and `key_permission` applies these rules to the processes of a pod:

| Key | Pod without a policy | Governed pod |
| :--- | :--- | :--- |
| Its own key | Permitted | Permitted, if no different pod used it before |
| A key of a different pod | Permitted, if the key is not governed | Refused |
| A key without an entry: a user keyring, a persistent keyring, or a key of the node | Permitted | Refused |

A pod can make a key before it has a policy. Each entry thus has a state, which starts as `open` and changes one time. The first use by its own pod with a policy changes it to `governed`. The first use by a different pod changes it to `shared`. This is one atomic operation, so a governed pod and a different pod cannot both use a key.

With `hostUsers: false`, the user keyrings are in the user namespace of the pod. They thus belong to the pod.

The hook returns `EACCES`, which is also the error of a key without the necessary permission. With a different error, two pods could send data in the permissions of a key.

The kernel also uses keys in the context of a process. The programs permit two cases:

* A search or a write with the credentials of the kernel, for example to find a user of NFS. The fields `cred` and `real_cred` of the thread are then different.
* A search in a keyring of the kernel, for example for the signature or the encryption key of a file. The kernel says that the process possesses this keyring. A governed pod cannot possess a key without an entry in a different way, except for the session keyring that it got from its parent. The hook refuses this keyring.

`request_key` can start the program `/sbin/request-key` on the node, which sends for example a DNS query with a name from the process. The kernel first makes a key of the type `.request_key_auth` for this program. `key_alloc` refuses this key to a governed pod, except for a request with the credentials of the kernel.

Alternative: refuse `add_key` and `keyctl` to a governed pod. Reason against it: `runc` makes the session keyring of a container in the cgroup of the pod, and the container could not start.

### Answers of the kernel

The kernel answers some packets itself, for example an ICMP echo request, or a datagram to a closed UDP port. An answer can contain the data of the packet. It is not from a socket of a pod, so the egress program does not see it as traffic of a pod. This has two results:

* A pod can send a packet to its own address and give the address of a different host as the source. The kernel of the pod then sends the data to that host. The egress program thus applies the guards for the source address to such a packet. A raw socket or an IPv6 socket with `IPV6_FREEBIND` can send it.
* The kernel puts the data of an ICMP error into the error queue of the socket that the error is for (`IP_RECVERR`). It does not run the ingress program of the receiver, so the label would be lost. A pod with a label thus cannot send an ICMP error to a governed pod. It also cannot send other ICMP messages that the kernel of the receiver uses itself.

An error that the kernel of a pod sends to a different pod contains only data from the receiver. These errors pass, so the path MTU and closed UDP ports operate in the usual way.

### Memory that a packet shares with its sender

With `sendfile`, `splice`, `vmsplice`, and `MSG_ZEROCOPY`, a packet does not contain the data. It refers to the memory of the file or of the process. A `veth` device does not copy this memory, so a receiver on the same node gets the content at the time of its read. A pod could thus send an empty file, read a secret, and write the secret into the same memory. A packet that waits for the address of its neighbor also gets the new content, for each destination.

The program `copy_pages` runs at each interface in the network namespace of a governed pod, immediately before the packet leaves the pod:

```text
if the packet has no shared memory: send it
copy all data into the memory of the packet; if there is no space, drop the packet
full memory barrier
read the label again, and apply the guards again
```

The copy comes before the label. If the pod puts sensitive data into the memory after the copy, the packet does not have this data. If the pod did this before the copy, its label already contains the label of the new data. The second check uses the same functions as the egress program, and it reports only a packet that it drops.

The kernel sets the flag `SKBFL_SHARED_FRAG` for such a packet. For TCP, the program copies only packets with this flag, so data from `send` has no second copy. Not all kernels set the flag for UDP. The program thus copies each other packet that has data outside its linear part. An example is a UDP packet with GSO (generic segmentation offload). It does the same for a packet without a socket, which comes from a network namespace inside the pod. No guard applies to such a packet.

The wire proxy reads the data of a process into its own memory before it reads the label, and it sends from that memory. The loopback interface thus does not need the program.

In `TaskScope`, the second check needs the label that the process has at that time. After such a call, each new label of the process thus [also joins the pod](#calls-that-send-data). If a different process changes the memory, this is an exchange of data between two processes of one pod. The [limits](../limits.md#labels-and-scopes) include this case.

Alternative: deny these system calls. Reason against it: web servers use `sendfile` by default and do not try a different call after an error. Before Linux 6.5, no hook sees the call.

`AttachNetns` attaches the program before the pod is registered, together with the program for `sk_lookup`. It also runs at each start of the agent, and replaces an earlier program in one step. A process in the pod cannot remove a `tcx` link. With `CAP_NET_ADMIN`, it can remove a `clsact` filter.

## Connection to the wire proxy

The connect hook redirects a flow if the wire proxy must read it or must carry its label:

* A rule for the destination needs the content of the request.
* The destination is TCP to a governed pod or to its Service.
* The destination port is 53, with TCP or UDP.

The hook writes the original destination into the storage of the socket. It then changes the destination to a loopback address with the port 15480, or 15481 for DNS. [Architecture](../concepts/architecture.md#connections) describes the result for the application.

The wire proxy must find the original destination of each connection that it accepts. A connection is known by its addresses and ports, but the source port does not exist before `connect`. The programs thus use these steps:

```text
connect hook:        socks[socket] = {destination, rules, redirected}
sockops, connect:    key = (network namespace, source address and port, proxy port)
                     add flows[key] = socks[socket] + socket cookie; fail if an open socket has key
egress, loopback:    if the packet goes to a proxy port and flows has no entry: drop
                     write the stamp "to the proxy"
sockops, accepted:   proxied[accepted socket] = copy of flows[key]
wire proxy:          read proxied[accepted socket]; if it is empty: close
sockops, close:      delete flows[key]
```

The copy is in the storage of the accepted socket. The wire proxy reads it with the file descriptor of the socket, and not with an address. The application can close its socket, and a different process can then get the same source port. The wire proxy still sees the first pod and the first destination.

The entry in `flows` ends when the socket enters `TIME_WAIT`. A later connection with the same addresses and ports thus does not get the label or the destination of the earlier one.

Before Linux 6.7, the kernel refuses to delete an entry if the program interrupted a change of the same map on this CPU. Linux 6.1.63, 6.5.12, 6.6.2, and the later versions of these series have a correction. This occurs if a connection ends in a softirq. In Linux 5.15 before 5.15.75, and in some versions from 5.16 to 6.0, it also occurs if a process preempts a different one. The program then inverts bit 62 of the cookie in the entry. No socket has such a cookie, because the kernel counts the cookies up or down from 0. The next flow with the same key deletes the labels of the earlier flow and replaces the entry. If the kernel refuses this change too, the result is the same as for a full map.

The entry also has the policy set, the cgroup ID of the pod, and the cookie of the initiator. It has the numbers of the rules that matched. The wire proxy uses the numbers to apply the same rules for a DNS name, also if the entry in `fqdn_rules` ended.

The wire proxy opens its own connections in the network namespace of the pod. The programs see the cgroup of the wire proxy, and not the pod, so the guards of the pod do not apply to these packets. The wire proxy applies them itself.

For a DNS query over UDP, no `accept` exists. The egress program makes the entry when the query leaves, and the wire proxy reads it with the source address and port of the query. A socket has one entry. If its source changes, the program makes the new entry and replaces the key in `socks` under a lock. It then deletes the entry of the key that it replaced. Two threads that send from one socket thus leave no entry behind.

### Stamp of a packet

The listeners of the wire proxy are in the network namespace of the pod. If the wire proxy does not run, a process of the pod can open the same port. It would then receive the data of a different process in place of the wire proxy.

The wire proxy marks its listeners with an entry in `proxied`, which only a process with access to the pinned maps can write. The programs then write a value into the field `priority` of each loopback packet, because the loopback device keeps this field. The packet carries the stamp, so the check does not depend on the time when an entry in `flows` is deleted:

| Stamp | Written by | Checked by the receiver |
| :--- | :--- | :--- |
| To the proxy | The egress program, for a redirected socket with an entry in `flows` | The socket that gets the packet must be marked. |
| From the proxy | The egress program, for a marked socket | A redirected socket gets data only with this stamp. |

A process with `CAP_NET_RAW` can set the same field with `SO_PRIORITY`. The egress program thus drops a packet that already has one of these values and is not from a marked socket. A TCP packet without data passes without a stamp, because the kernel sends some of them without a socket.

### Inbound connections

A connection from a governed pod must arrive at the wire proxy of the receiver, which gets the label. A `sk_lookup` program in the network namespace of the pod runs when the kernel looks for the listener of a `SYN` packet:

```text
if the protocol is not TCP: continue
if the source address is the destination address: continue
if the source is not in peers and the pod does not use ContextLeaseScope: continue
if listeners has an entry for the destination address:
    give the connection to this listener
```

The application does not see a difference, and its port stays closed for governed pods. In `ContextLeaseScope`, the connections of all clients go to the wire proxy, because each request needs a lease.

If the entry in `listeners` is absent, the connection goes to the application. No label is lost: the client side of a governed pod sends TLS with the key of its node, and the application cannot complete this handshake. The same occurs if this node does not have the address of a new client in `peers`. The wire proxy of the client then tries again. See [Client that is new](wire-proxy.md#client-that-is-new).

### Services and replies

`kube-proxy` or the CNI selects the endpoint of a Service after the packet left the pod. The programs in the pod thus see only the address of the Service. The controller sends the addresses of a Service as governed addresses when its selector matches a governed pod, also if no endpoint is ready.

Without this rule, a client can connect to the first endpoint before its node knows that the Service is governed. If the node of the server does not know the address of the client at this time, no wire proxy sees the connection.

For TCP, the wire proxy selects the endpoint itself, and nothing more is necessary. For other protocols, two rules apply:

* A subject with a label can send a packet only to a cluster IP. Each endpoint of it must be a governed pod on a node with Geneve. The CNI can select an endpoint that the node does not know yet. The program at the Geneve device thus drops a labeled packet for a governed pod on a node without Geneve.
* A reply also has the address of the Service as its source. Before the source address changes, the node stores the label of each packet at the destination address in `peers`. The ingress program joins this stored label if the source is a Service or an address that is not governed.

A receiver can thus get the label of a different packet to the same pod. The result can be too high, but not too low.

### Replies to the node

The kubelet sends probes to the pods. The answer is TCP to the address of the node, and a guard on `0.0.0.0/0` could stop it. The container would then start again without end.

The programs thus do not apply the guards to a TCP packet if all of these conditions are true:

1. The pod accepted the connection.
2. The socket of the client is in the network namespace of the node.
3. The cgroup of this socket is not below `kubepods`.

The address of the node is not a sufficient condition, because a client of a node port also has it. A pod in the host network is not a process of the node because of the third condition. The map `clients` keeps the result for each connection.

The kernel of the node cannot see the sockets of a [sandbox](#border-of-a-sandbox). The border thus writes the entry when a `SYN` arrives and the socket of the client waits for the answer to it.

An application can disconnect an accepted socket and connect it to a different server, and the socket keeps its cookie. The connect hook thus deletes the entry of the socket. It does this for each process, because a pod can send its socket to a different pod. A listener never uses an entry of `clients`.

For a connection that the wire proxy accepted, the program `node_client` does the same search.

## TaskScope

In `TaskScope`, the subject is a process with all its threads. The label of a process is the join of its entry in `tasks` and the label of the pod in `labels`. The key of the entry contains the start time, because a new process can get the ID of a process that ended.

Network data arrives without a process: the kernel puts it into the queue of a socket, and a process reads it later. The programs thus keep a label for each socket:

```text
ingress packet for a socket s:
    received[s] = received[s] join source label
    if s is shared:              label of the pod     = label of the pod     join source label
    else if s has a reader p:    label of p           = label of p           join source label

process p calls recvmsg on s:
    record p as the reader of s, or mark s as shared if a different process reads it
    label of p = label of p join received[s]

process p calls sendmsg on s:
    end the last call of this thread, if it is still open
    record that p has an open call on s
    sent[s] = sent[s] join label of p join label of the pod
    apply the guards to this label; if a guard rejects it: EPERM
    copy the data into s; the call can wait for space
    sent[s] = sent[s] join label of p
    delete the record of the open call

egress packet of s:
    if the packet has data and a process p has an open call on s:
        apply the guards to sent[s] join label of the pod join label of p
    else:
        apply the guards to sent[s] join label of the pod
```

These cases need the parts of the algorithm that look redundant:

* A process can wait in `recvmsg`. The hook ran before the data arrived. The ingress program thus joins the label also into the recorded reader.
* Two processes can read the same socket after a fork. No hook tells which one gets the next packet, so the label joins the pod.
* TCP sends old data again, and it can send the data of two processes in one packet. The egress program thus uses the join of all labels that the socket sent, and not the label of the present process.
* A call can wait for space in the socket. A second thread can then read a secret and write it into the memory that the call copies next. The egress program thus also uses the label that the process has at that time. See [Calls that send data](#calls-that-send-data).

The programs record the reader before they read the label of the socket. The ingress program writes the label of the socket before it reads the reader. A full memory barrier is between the two steps, so at least one of the two sees the other. The same applies to a process that starts a call and to a program that raises the label of this process.

These rules apply to processes:

| Event | Rule |
| :--- | :--- |
| `fork` | The child starts with the label of the parent. The kernel copies the memory after the hook, so each new label of the parent also joins the pod until the end of the copy. If `tasks` has no space for the child, the label joins the pod. If the parent has no entry, `fork` fails with `ENOMEM`. |
| `exec` | The label stays. The process keeps its open files and its environment. |
| End of a process | Its open calls end, and the entry is deleted. The label of the pod does not get it. |
| Files, shared memory, Unix sockets, loopback connections between processes of the pod | Rhodamine does not follow them. See [Labels and scopes](../limits.md#labels-and-scopes). |

If a pod changes from `TaskScope` to a different scope, the labels of its processes and of its open flows join the pod. If a pod changes to `TaskScope`, each new label joins the process and also the pod. This continues until the wire proxy confirms the new policy set, because the proxy and the kernel do not change at the same time.

### Calls that send data

The present label of a process applies to the packets of a socket only while the process has an open call on this socket. Data that a process sent before it read a secret thus keeps its label. At the end of a call, the label joins `sent` before the record is deleted. A packet that leaves at this time thus sees one of the two. If a process has an open call and no entry in `tasks`, the egress program drops the packet.

For a flow to the wire proxy, the egress program joins the label of the process into `flow_labels` before the proxy gets the packet.

`task_socks` can record the open calls of one process for each socket. In these cases, the programs count in the entry of the process, and each new label of the process also joins the pod:

| Case | End |
| :--- | :--- |
| A second process has an open call on the same socket. | The end of the call |
| A packet refers to the memory of the process: `sendfile`, `splice`, `vmsplice`, `MSG_ZEROCOPY`. | The end of the socket. For a flow to the wire proxy, the end of the process, because the proxy can read the memory later. |
| The process sends data to a Unix socket of a different governed pod. The reader finds only the label of the pod. | The end of the process |
| The process makes a new process. | The end of the copy of the memory |

The programs for the end of a call, for `file_permission`, and for new processes run for each process of the node. The agent thus attaches them immediately before it registers the first pod in `TaskScope`. They stay attached when this pod ends.

`sends` contains the open call of each thread. `sendmmsg` gives the flag `MSG_BATCH` to each message except the last one, and the messages can have no hook of their own. The call thus stays open between them.

If the agent starts again during a call, the programs can miss the end of this call. The next call of the thread, or the end of the thread, then deletes the record. Until then, the socket has a label that can be too high, but not too low.

The kernel threads of `io_uring` belong to the process that made them, and have its process ID and start time. The same rules thus apply to a request in `io_uring`.

### Accepted connections

A connection that an application accepts has no entry in `task_socks` when its first data arrives. For a direct connection, the first read thus evaluates the rules for the client again. It joins the source label before the process gets the data. If this fails, the read returns `EPERM`, and the next read tries the same step again.

A connection from the wire proxy can have the label of a different pod or of a request. The wire proxy and the programs exchange it in `flow_labels`, with one label for each direction of a flow:

| Direction | Written by | Read by |
| :--- | :--- | :--- |
| From the process | The programs, before each `sendmsg` | The wire proxy, after it received the data |
| To the process | The wire proxy, before it sends the data | The programs, when the packet arrives |

The client can close before the application accepts. If the label is lost by this, the entry of the socket denies each use of it. If `task_socks` has no space, the pod gets the label of the data, or the highest label $\top$ if the label is lost. The kernel then also deletes the label in the direction from the process, so the wire proxy closes the connection at the next data.

## Labels of Secrets and volumes

A mounted Secret or PersistentVolumeClaim gives its label at the first `open` of a file in it. The map `volumes` has a label for each pair of pod and device number.

The kubelet mounts each Secret as a separate `tmpfs`, and a PersistentVolumeClaim usually has its own file system. Each of them thus has its own device number. The program compares only this number, and not a path:

* A path can change by a mount, by a symbolic link, or by a rename.
* A file descriptor from a different process still has the same device.

The program reads the number of the superblock (`s_dev`). The agent gets the ID of the mount of each volume with `statx`, and finds the same number for this ID in `/proc/self/mountinfo`. It does not use `st_dev` from `stat`, because some file systems return a different number there. For example, btrfs has one for each subvolume, and CephFS has one for each snapshot.

`mmap` and `read` need an open file, so the check at `open` includes them. An environment variable from a Secret exists at the start of a process, so its label is part of the initial label of the pod.

One number does not identify these volumes:

* A volume with the same device as the directories of the kubelet, for example a directory of the local disk.
* A volume in which a different file system is mounted. Its files have more than one device.

The label of such a volume joins the pod at the registration. The same applies if the mount is not in `mountinfo`, or if the node has no process hooks that [always run](#programs-that-the-kernel-can-skip). It also applies if a container of the pod runs before the entries exist. The agent reads the mounts one time. A file system that is mounted in the volume later thus [gives no label](../limits.md#data-that-rhodamine-does-not-see).

The agent finds a volume by the name of its directory. This is the name of the PersistentVolume for a claim, and the name in the pod for each other volume. If a claim and a different volume have the same name, the controller adds the label of the claim to the initial label. The agent cannot find this case alone, because a block device has no directory there. If the agent finds a name in the directories of two plugins, the label also joins the pod at the registration.

[Secrets and volumes](../guides/secrets-and-volumes.md) has the annotations and the limits.

## Guards of volumes

A guard for a PersistentVolumeClaim must prevent that data over its bounds goes into the volume. Each method to write the content of a file needs an open file with the mode for write: `write`, a shared mapping, `io_uring`, direct I/O, `splice`, and a core dump. The kernel makes this file in `file_open`, and releases it only after the last write. A [shared mapping](#shared-mappings) is the exception. The programs thus do not examine the writes. They keep this rule:

```text
while a pod has a file of a volume open for write:
    a subject of the pod gets only data in the bounds of the volume
```

These are the steps:

| Event | Step |
| :--- | :--- |
| A process opens a file of a volume with a guard for write. | If its label is over the bounds of the volume: `EPERM`. Add the file to `files`, increase the number in `writers`, and join the bounds of the volume into the limits of the pod. Then examine the label again. |
| A subject gets data. | If the label of the data is over the limits: refuse the data, without a join. Join the label. Then examine the limits again. |
| The kernel releases a file. | Delete the entry in `files`, and decrease the number in `writers`. If the number is 0, delete the limits. |
| A process changes a name, a size, or an attribute. | If its label is over the bounds of the volume: `EPERM`. |
| A process uses an `ioctl` on a file or a directory, or gets an open file for write from a different process. | The same steps as for an open for write. The file then counts until its release. |
| A process opens a [named pipe](#named-pipes) for write, or makes a shared mapping of a file that is open for write. | Set the mark `always` in `writers`. The limits then stay until the end of the pod. |

An open and a delivery can occur at the same time. Each of the two writes its own value first, then has a full memory barrier, and then reads the value of the other. At least one of the two thus sees the other and fails.

This can refuse a delivery after its join. The label of the pod is then over the bounds while the file is open. The limits thus apply to the label of each delivery, and not only to a delivery that increases the label of the pod. A second packet with the same data thus also does not arrive.

A pod can have more than one volume with a guard. The limits then have the bounds of the volumes in which it opened a file. A change of a guard sets them to the bounds of all volumes of the pod. The two results are safe, because each open for write examines the bounds of its own volume.

A restart of the agent must not add bounds, because the pod can have a label over them. The agent thus writes nothing if `volume_limits` has the same bounds already. An earlier agent can have stopped before its last write. The entry in `writers` thus has the ID of the map `limits` only if the agent wrote all bounds. The agent removes this ID before the first write and adds it after the last one. A map with a new size has a different ID, so the agent then writes all bounds again.

A file can stay open after the end of its pod, if a different process has it. `files` and `writers` have the cgroup ID of the pod, which no other pod gets. The end of the file thus does not change the limits of the next pod in the same slot.

The map `volume_limits` has the bounds of each volume with a guard. A volume without a guard has no entry there, and the programs do no other step for it.

In `TaskScope`, the label in these steps is the label of the process, and the limits are those of the pod. A process with a higher label must not get a file that a different process opened:

* `file_receive` examines the label of the process that gets an open file for write.
* A process from `fork` has a copy of the open files, and it also has the label of its parent.
* `task_alloc` refuses a process that shares the table of its parent (`CLONE_FILES` without `CLONE_THREAD`). A file that the parent opens later would also be in the child.

### Shared mappings

A system call or a buffer of `io_uring` can hold a page of a shared mapping. The kernel can write to this page after the process removed the mapping and closed the file. The use of the page does not keep the file open, and no hook sees its end. `mmap_file` thus keeps the limits from the start of the mapping. It does not examine the protection of the memory, because `mprotect` can change it later.

A process with its own user namespace can mount an overlay file system that writes to a directory in the volume. The kernel then opens a second file there, and `mmap_file` gets only the file of the overlay. If the pod has an entry in `files`, a shared mapping in such an overlay thus has the same effect.

A private mapping has no effect, because the kernel does not write its pages to the file.

### Named pipes

A pipe does not always copy the data. After `vmsplice`, and after `splice` or `sendfile` from a file in memory, it has a reference to a page of the writer. The writer can change this page after it closed the pipe, and before a reader of a different pod gets the data. No hook sees this. An open for write of a named pipe thus keeps the limits.

### Labels that the kernel cannot refuse

Some labels join a pod directly. This occurs after a change of the annotation of a Secret, and at the end of a pod whose data is in a Unix socket. The agent can also set lower bounds. After each of these steps, the agent compares the label of the pod with its present limits. If the label is over a limit, the pod can write its data to an open file, and the kernel cannot stop this. The agent then sends a `KIND_VIOLATION` with `blocked: false`. A pod that closed its files has no limits, so it gives no event. A pod whose sandbox stopped, or that the controller removed, also gives no event. Its label can increase to the default of the namespace, but it gets no data with this label.

### Files that the programs do not know

The number in `writers` is correct only if the programs see each open. In these cases, the agent sets the mark `always`, and the limits stay until the end of the pod:

* The device number does not identify the volume, or the node has no process hooks that always run. [The section above](#labels-of-secrets-and-volumes) has the conditions.
* A volume of the pod got its first guard while the pod ran. Files from before are not in `files`. The agent sets the mark before it writes the bounds.
* A container of the pod ran before the agent wrote the bounds of its volumes.
* The agent of an older version removed the programs, and the new agent [starts after that](#maps-that-no-program-used). `writers` then has no entry for a pod that runs.

The programs set the mark in two more cases. A file comes from a different pod, and `files` has the entry of that pod. Or `files` has no space and the guard only audits, so the open must not fail.

In the first case of the list, the label can be over the bounds from the start. A new start of the pod does not correct this, and the text of the event tells it.

The programs for `file_free_security`, `file_receive`, `mmap_file`, `ioctl`, names, and attributes run for each process of the node. The agent thus attaches them immediately before the first pod gets a guard for a volume.

`change_writer` is an eBPF program that the agent starts to change the limits. It uses the lock of the entry in `writers`, because the processes of the pod open and close files at the same time.

## Pods that are not registered

The programs find a pod by its cgroup below `kubepods`, also if `pods` has no entry for it. This is a pod that the agent does not know yet. With `agent.unregisteredPods: Block`, these rules apply until the registration:

| Operation | Result |
| :--- | :--- |
| Packet on loopback | Passes |
| Packet of a pod in the host network | Passes. A stopped agent could otherwise stop the CNI or a static API server. |
| All other packets, in both directions | Dropped, and reported as `UNREGISTERED` |
| `connect`, `sendmsg` to an IP address | No error. TCP and DNS clients send the lost packets again. |
| `connect` or a datagram to a Unix socket, if one of the two pods is not registered | `EPERM`, and reported as `UNREGISTERED`. The label of the data is not known. A Unix socket of a process of the node, or of a pod in the host network, has no such limit. |
| `socket` with a family that the programs do not see | `EPERM`. Such a socket would stay open after the registration. |

With `Allow`, the packets pass, and the agent reports them.

The agent writes an entry with the flag `PENDING` as soon as the cgroup of the pod exists. The network continues to treat the pod as not registered, but its processes already get labels. A container that starts early and opens a Secret thus has the label when the network opens.

A pod can have a network without the programs in three cases: the DaemonSet does not run yet on a new node, the machine starts again, or the agent cannot run. The label of such a pod does not contain the data of that time, and no later step can find it. The agent thus reports the boot ID of the machine and the start of the enforcement. The start of the enforcement is the time of the pin `enforced` in `/sys/fs/bpf/rhodamine`. The agent makes this pin one time, so a restart or an update does not change the time. The controller compares both values with the start of each container. [Pods without enforcement](../concepts/policies.md#pods-without-enforcement) describes the condition, and [Taint for new nodes](../installation.md#taint-for-new-nodes) prevents the first case.

When the agent loads the programs for the first time, it registers all pods that have a running container, without a policy set. An installation thus does not stop the pods of a cluster. After a restart of the machine, the runtime still lists the containers of the previous boot. They do not run, so this exception does not apply to them.

## Border of a sandbox

A sandbox is a pod whose containers have their own network stack, the guest. gVisor reads and writes the frames of the guest with an `AF_PACKET` socket at the interface of the pod. Kata Containers connects this interface to a tap device of the virtual machine. With `agent.sandboxes: true`, these programs are the border between the guest and the network:

```text
guest --> from_guest (tcx egress) --+--> guards --> next hop --> CNI
                                    |
                                    +--> loopback, to_proxy --> steer_sandbox --> wire proxy

CNI --> from_network (tcx ingress) --+--> source label, join --> guest
                                     |
                                     +--> host stack --> steer_sandbox --> wire proxy --> from_proxy --> guest
```

| Program | Hook | Function |
| :--- | :--- | :--- |
| `from_guest` | `tcx/egress` at each interface | Applies the steps of [Data that leaves a pod](datapath.md#data-that-leaves-a-pod) to a frame. Gives the flows for the wire proxy to the loopback device. |
| `from_network` | `tcx/ingress` at each interface | Joins the source label, and then gives the frame to the guest. Keeps the frames for the wire proxy in the host stack. Drops a frame that has an address of the guest as its source, because the answer of the host stack would go to the guest. Drops a frame to a loopback address, because `kube-proxy` sets `route_localnet` and the wire proxy has its sockets there. |
| `to_proxy` | `tcx/ingress` at the loopback device | Gives a flow of the guest the stamp of a redirected connection. |
| `steer_sandbox` | `sk_lookup` | Selects the socket of the wire proxy from `guest_listeners` or `listeners`. |
| `from_proxy` | `tcx/egress` at the loopback device | Gives the packets of the wire proxy to the guest. Drops all protocols of the host stack except for TCP and UDP. |
| `is_approved` | Filter of the packet socket | Gives a frame to gVisor only if it has the marks of the border. |

The subject of a frame is the pod in the entry of `borders` for the network namespace and the interface. The key has the cookie of the namespace, because the kernel never uses a cookie again. A frame needs a source address of the same interface.

A frame for the guest goes through `from_network` two times if the border redirects it. The second time, it has a value in `mark` and in `tc_index`. No other packet can have both. The kernel clears `mark` when a frame leaves the network namespace of a pod, but a pod in the network of the node can set it. If a `tcx` program of the CNI returns `TC_ACT_OK`, the kernel copies two bytes of its private data to `tc_index`. For a socket of the node, they are a part of the source route in the IPv4 options. `from_network` and `is_approved` thus drop a marked packet with IPv4 options. The socket of a guest keeps `is_approved` for its full life, so these values must not change in a later version.

The host stack of the network namespace continues to operate. It has the addresses of the pod, so the wire proxy can connect from them, and a NetworkPolicy continues to apply. gVisor removes these addresses from the interface, and the agent adds them again without their routes to a network. The guest sees one MAC address for all hosts, so it cannot select the receiver of a frame.

### Flows of the wire proxy

The conditions for the wire proxy are those of the [connect hook](#connection-to-the-wire-proxy). A normal pod changes the destination in `connect`. A guest does not call it, so `from_guest` sends the first packet to the loopback device with its original destination. The wire proxy accepts it on a listener with `IP_TRANSPARENT`, and reads the original destination from the local address of the socket. The entry in `flows` is not necessary.

If the wire proxy has no socket for a new flow, `from_guest` drops the packet, and the guest sends it again. A program in `tc` could assign the listener to a packet without `sk_lookup`. The kernel then drops a `SYN` whose ports belong to a connection in `TIME_WAIT`, so a guest could not use a port again for one minute.

For an inbound connection, the wire proxy connects to the guest from `169.254.77.1` or `fd77:6972::1`. The loopback address of a normal pod is not possible, because a guest has its own. `from_guest` drops each packet to these addresses that has no socket of the wire proxy.

### Stop of the runtime

A guest must not send a frame before the border exists. The agent gets no notice of a new pod before its runtime starts, so the kernel stops the runtime:

```text
runtime:  removes an address, binds a packet socket, or makes a tap device
program:  if the process is a process of the node in the network namespace of a pod,
          and it removes an address only if it is gVisor (outside of all pods, and its
          name is runsc or the name of its parent is containerd-shim):
              add an entry to held, send SIGSTOP to the thread, return ERESTARTNOINTR
agent:    attach the programs, write borders, attach is_approved to the packet socket
          mark the entry, send SIGCONT
kernel:   makes the call again
program:  if the entry has the mark, and it is for this interface or this socket:
              let the call continue
```

The signal is only a wait. A pod with `hostPID` can also send `SIGCONT`, and a debugger can remove the signal. The kernel then makes the call again, and the process stops again until the entry has the mark. Some kernels send the signal from an interrupt. The program waits for this interrupt, because the process gets the error `ERESTARTNOINTR` if the call ends before.

A packet socket gets no frame before `bind`, because gVisor opens it with the protocol 0. A process that opens it with a different protocol gets `EPERM`.

gVisor stops one time for each interface and one time for each packet socket. Kata Containers stops one time for each tap device. No frame passes until the agent also registered the pod, and thus knows its policies.

The agent holds a lock during this work, and the other work for the pods of the node needs the same lock. One pod can make stops without an end. The agent thus releases only one thread of each network namespace at a time. It uses about 100 ms of each second for this work, and waits outside the lock for the remaining time. It continues to give its sign of life during this wait.

The first border of a sandbox is not in this limit, because many sandboxes can start together. It needs 26 ms or more, because the kernel waits some milliseconds for each program. A network namespace gets a first border only one time, and only if the container runtime made a file for it. A process that makes network namespaces without an end thus stays in the limit. After 100 ms for first borders, the agent releases the lock before it continues with the next sandboxes. A pod can make many interfaces before its first border. If there are more than 8, the limit applies to the time for the others.

| Event | Result |
| :--- | :--- |
| The agent stops in the usual way | It lets all runtimes continue, and waits 1 second for the runtimes that started before. |
| The agent crashes | A stopped runtime waits for the next agent. |
| No agent gives a sign of life for 3 seconds, or the agent stopped in the usual way | A new sandbox gets `EPERM`, and the kubelet tries again: gVisor at the start of its first program, and Kata Containers at the tap device. If the program of gVisor has a name other than `runsc`, it stops at its address and waits for the next agent. The program `runc` has the same parent, so only the name can decide here. |
| The kubelet deletes the pod | `SIGKILL` also ends a stopped process. The agent deletes the entry. |
| The sandbox of a pod starts again | It gets a new network namespace and a new border. The agent deletes the old entries when it removes a pod, or after 32 first borders. |
| The runtime stops after `SIGCONT` of the agent, because the two signals are almost at the same time | The entry stays in `held`, and the agent sends the signal again in the next second. |
| The agent cannot make the border, or cannot restrict a packet socket | The runtime waits, and the agent tries again in the next second. An error must not start a sandbox without a border, because a process or a neighbor can cause one. For example, each router advertisement can change the addresses of the pod while the agent reads them. |
| The sandbox has a tap device that is older than its border | The guest uses the network already, so the runtime continues without a border. An entry in `open_borders` makes sure that this pod does not become confined later. The agent deletes the entry after the end of the network namespace. |
| The network namespace has a packet socket that is older than the border | The runtime waits until the socket closes. A DHCP client can have such a socket for some seconds. |
| The process is not a runtime, for example a plugin of the CNI | It does not stop when it removes an address. When it makes a tap device, it stops, and the agent lets it continue without a border. |
| The process is in a container | It does not stop. It gets `EPERM` for a packet socket if the pod has a border. |
| Removal, or `agent.sandboxes: false` | The agent or the cleanup job lets all runtimes continue and removes the borders. |

The stop is a security border. It thus needs process hooks that the kernel [cannot skip](#programs-that-the-kernel-can-skip), and `agent.unregisteredPods: Block`.

### AF_VSOCK

A virtual machine of QEMU can use `AF_VSOCK`, which has no network namespace and no address of a pod. The kernel makes the socket at the end of the node in a worker of `vhost`, and `sk_alloc_security` refuses it if the machine has a border. In the other direction, `socket_connect` refuses a connection of a pod to a guest. The runtime of the sandbox has no such limit, because it controls the guest through this family. It can be in the cgroup of the pod, and it connects before the registration. A process that is in the network of the node and in a pod without a registration thus has no limit.

## Geneve option

A direct packet between two governed pods has no space for a label. If the CNI uses Geneve, the node can add the label as an option of the outer header. [Architecture](../concepts/architecture.md#direct-path-and-geneve) has the conditions, and [Wire formats](wire-formats.md#geneve-option) has the bytes.

The option is only for packets that are not TCP. The wire proxy carries the labels of TCP, so a full TCP segment does not become larger than the MTU.

```text
tcx/egress, packet p in a tunnel:
    if p is TCP, or its inner source is not a governed pod of this node: continue
    label = present label of the pod
    if p already has an option of Rhodamine: label = label join its label
    if the destination is a governed pod on a node without Geneve and label is not bottom: drop
    add the option (epoch, label, tag); if there is no space for it: drop

tcx/ingress, packet p in a tunnel:
    if p is TCP: continue
    if p has no option:
        if its inner source is a pod of a node that adds the option, or of this node: drop
        continue
    if the tag is not correct, or the key ended: drop and report
    peers[inner source].label      = join with the label;  seen = now
    peers[inner destination].label = join with the label;  seen = now
```

The programs are the first ones at the device, before those of the CNI. They keep the options of the CNI.

The ingress program for the pod runs later and does not see the outer header. It reads the label from `peers`. It accepts a packet from a node with Geneve only if a correct option from the same address arrived in the last second. If the CNI makes its device again, the programs are lost until the agent attaches them to the new device. Without this limit, the ingress program would use an old label for the data of that time.

### Tag, keys, and replay

The tag is SipHash-2-4 ([Aumasson and Bernstein, 2012](https://doi.org/10.1007/978-3-642-34931-7_28)) with a key of 128 bits. It covers the key epoch, the virtual network identifier (VNI), the label, and the two inner addresses. SipHash is made for short messages, and it needs only operations that an eBPF program has. The tag has 64 bits. A tag of 32 bits is weak against an attacker who can send packets on the underlay.

All nodes share the key. The option thus shows that a node of the cluster made it, but not which one. For TCP, the tunnel gives a stronger proof.

The map `geneve_keys` has two keys, at the index epoch modulo 2. A sender uses the older key until 30 seconds before its end, because the other nodes can get the new key later. A receiver accepts each key that has not ended and whose epoch is equal to that in the option.

The option has no protection against replay. An attacker on the underlay who sends an old packet again also sends its old data, and its label is correct for this data. The label can only rise at the receiver, so a replay cannot lower it. The tag does not cover the payload. An attacker who can change packets on the underlay can thus combine old options with new data. Use the encryption of the CNI if the underlay is not trusted.

### Nodes with different settings

During an update, some nodes have Geneve and others do not. Each node reports whether its programs are active, and the controller adds this property to the address of each pod. A node permits a direct packet with a label only if the node of the receiver reads the option.

If the value `agent.geneve` changes to `false`, the node reports this and stops only the program that adds the option. The program that reads it stays until the machine starts again, because other nodes can send labels until they know the change.

## Survival of the programs

An eBPF program stays in the kernel while something refers to it. The agent pins the maps, the links, and the programs in `/sys/fs/bpf/rhodamine`. The guards thus continue if the agent stops, if its container restarts, and if the DaemonSet is deleted.

| Event | State in the kernel |
| :--- | :--- |
| The agent stops | All programs continue with the last rules. New pods have no network. |
| The agent starts | It opens the pins. It replaces the program of a cgroup, network namespace, or `tcx` link in one step. For each other link, it attaches the new program before it removes the old one. It then reads the pods and the policy sets from the maps. |
| The wire proxy stops | Its heartbeat ends. Rules with `FailOpenWithAlert` change after 3 seconds. Redirected connections fail. |
| The wire proxy starts | It opens the pins, deletes the old labels of flows, and makes its listeners again. |
| The agent makes a map again | No frame of a [sandbox](#border-of-a-sandbox) passes until the labels are complete, because only one program decides about a frame. |
| The machine starts again | The BPF file system is empty. All labels in memory are lost. See [Labels and scopes](../limits.md#labels-and-scopes). |
| Removal | A job removes the links and the maps from each node. Before Linux 6.6, a `clsact` filter stays at each interface of a pod until the pod ends. It finds no pod in the map `pods`, so it applies no guard. See [Remove Rhodamine](../operations/upgrade.md#remove-rhodamine). |

Labels are never reset by a restart or an update of Rhodamine.

### Change of a memory layout

A new version can have a different layout of a value. The agent then makes a new map and copies the entries. The programs must join labels during the copy, so the old and the new programs run at the same time:

```text
make the new maps with a temporary name
load the new programs with the new maps
copy all entries
attach the new programs, together with the old ones
set the mark "retired" in slot 0 of the old label array
repeat:
    wait until each program that started before this step ends
    copy the entries again; join each label into the label in the new map
until this pass wrote nothing that a program could change at the same time
remove the old programs
rename the pins of the new maps, the label array last
```

Two rules make this safe:

* The agent copies a label with a read and a write, so it can overwrite a join that a new program did in between. The old programs join the same packet into the old map. The next pass thus finds this label and adds it again.
* The wire proxy reads the mark after each access and a full memory barrier. If the mark is set, the access failed, and the wire proxy opens the pins again. A join that the wire proxy did before the mark is in the old array when the last pass starts.

The maps of the flows are not copied, because the storage of a socket cannot move to a new map. If one of them changed, the open connections through the wire proxy end. [Upgrade](../operations/upgrade.md#change-of-a-memory-layout) describes the effect for the pods.

If the agent stops during the change, the next one finds the temporary names. It completes the change if the label array has its new name, and removes the new maps if not.

A new version can add fields only at the end of a value, and it must not change the size of a key. For each other change, the agent needs a conversion in `pkg/datapath`, or it does not start. No version needs one yet.

After a rollback, the old agent must find the layout that it knows. New data thus goes into a new map, and not into a new field. `TestReleasedLayouts` compares the maps with those of the last release.

On a kernel with full or lazy preemption, the copy can [lose one label](../limits.md#upgrade-of-rhodamine).

### Maps that no program used

An older agent removes the links that it does not know, but it keeps the pins of their maps. After a rollback, no program keeps the entries of these maps correct. For example, an address in `keys` or `files` can then belong to a different object.

At its start, the agent thus finds the maps that the programs of all links and the pinned programs use. It replaces each other map with an empty one, before it attaches a program. If the agent stops after this step, the next one does not find the old entries.

An older agent can also stop after it replaced `file_open` and before it removed the other links. These programs still use the maps, but no program counts the files that the pods open. If the attached `file_open` does not use `volume_limits`, the agent thus also starts with empty maps `files`, `writers`, `limits`, and `volume_limits`.

The map `listeners` is an exception. Only the programs in the network namespaces of the pods use it, and a node can have no pod. Its entries are always correct, because the kernel removes a socket that closes.

## Capabilities

The agent tests each function of the kernel at its start. It does not compare versions, because distributions add functions to old kernels, and because a function can be present but not active.

| Capability | Test |
| :--- | :--- |
| Atomic operations that return a value | Loads a program with such an operation. If this fails, the agent cannot run. |
| LSM programs | Attaches a program to `socket_create`, opens a socket, and reads if the program counted it. The kernel accepts an LSM program also if `bpf` is not in the list of active security modules, but never calls it. |
| `fmod_ret` programs | The same test, if the LSM test fails. The two types use the same bytecode. |
| Programs that always run | Reads the types, the functions, and the preemption mode of the kernel. See [Programs that the kernel can skip](#programs-that-the-kernel-can-skip). |
| `TaskScope` | Process hooks that always run. The type information of the kernel must also have the function `splice_to_socket` and the tracepoint `sock_send_length`. |
| `tcx` | Asks for the programs of the loopback device. |

| Tier | Difference |
| :--- | :--- |
| LSM programs | None |
| `fmod_ret` programs | None if the kernel cannot skip them. If it can, Secrets and volumes join the pod at the registration, and `TaskScope` becomes `SandboxScope`. This tier needs no boot parameter. |
| No process hooks | Secrets and volumes join the pod at the registration. `AF_PACKET` sockets are not blocked, and the agent reports this. Data in a Unix socket between two pods has no label. A violation on an open socket drops the packet, and `sendmsg` returns no error. `TaskScope` becomes `SandboxScope`. |
| No `tcx` | No Geneve option. A pod with a label can send only TCP to a governed pod. `copy_pages` is a `clsact` filter. A [sandbox](#border-of-a-sandbox) has no border. |

Without process hooks, all network guards are still in effect, because the cgroup programs apply them. The controller shows the result in the status of the `FlowNode`. [Capabilities of a node](../concepts/architecture.md#capabilities-of-a-node) has the kernel versions.

## Related documents

* [Kernel datapath](datapath.md)
* [Wire proxy](wire-proxy.md)
* [Wire formats](wire-formats.md)
* [Threat model](threat-model.md)
* [Architecture](../concepts/architecture.md)
* [Limits](../limits.md)
