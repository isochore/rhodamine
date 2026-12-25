# Performance

These are measurements of Laminar 0.4.0-beta.1. They show the cost of each part, and of the complete path between two nodes. A different CPU, network, or type of request changes the values, so [repeat the measurements](#repeat-the-measurements) on your machines before you select their size.

* A pod without a policy has the same latency as before. Its maximum request rate decreases by 3 to 5 %.
* A request between two pods with a policy goes through two proxies. This adds about 0.5 to 0.7 ms to the median latency.
* For small requests, the maximum request rate decreases to about a fifth. The CPU of the nodes is the limit.

## Results and targets

The first column has the design targets. For each group of programs, the table has the slowest one.

| Target | amd64 | arm64 | Result |
| :--- | ---: | ---: | :--- |
| Kernel check of a packet: less than 500 ns | 225 ns | 225 ns | Met |
| Kernel check of a system call: less than 500 ns | 1,109 ns | 1,725 ns | Not met for a `connect` that goes to the wire proxy, met for all others |
| HTTP request through one proxy, p99: less than 1.5 ms added | 0.14 ms | 0.04 ms | Met |
| Sign an envelope: less than 50 µs | 15 µs | 8.4 µs | Met |
| Verify an envelope: less than 50 µs | 54 µs | 43 µs | Not met on amd64 |
| Geneve option: less than 2 µs | 0.29 µs | 0.34 µs | Met |

The option also has a target for its size, 32 bytes, and it meets this target. The targets are for a current server CPU. The [kernel programs](#kernel-programs) ran on one, but the CPU of the amd64 machine in [Test conditions](#test-conditions) is from 2016.

## Test conditions

| | amd64 | arm64 |
| :--- | :--- | :--- |
| Machine | `e2-standard-4` | `c4a-standard-4` |
| CPU | Intel Xeon 2.20 GHz (Broadwell), 4 vCPU on 2 cores | Google Axion (Neoverse V2), 4 vCPU |
| Kernel | 6.12.114, Container-Optimized OS | 6.12.114, Container-Optimized OS |
| Cluster | GKE 1.36.6 with Dataplane V2 | The same cluster |

Each value is the median of 7 runs, except where the text gives a different number. Ranges are the lowest and the highest run.

## Kernel programs

The values in this section are from two other machines with Linux 7.0 and Ubuntu 24.04. The amd64 machine is a `c4-standard-8` (Intel Xeon Platinum 8581C), and the arm64 machine is a `c4a-standard-8` (Google Axion). The policy has 1,001 guards, each for a block of IPv4 addresses.

`BenchmarkPrograms` gives a packet to a program without a network. The time thus contains only the program, and its data is always in the cache of the CPU.

| Pod | Egress, amd64 | Egress, arm64 | Ingress, amd64 | Ingress, arm64 |
| :--- | ---: | ---: | ---: | ---: |
| Process that is not in a pod | 7 ns | 10 ns | 7 ns | 10 ns |
| Pod without a policy | 15 ns | 23 ns | 15 ns | 23 ns |
| Pod with a policy, no label | 36 ns | 49 ns | 135 ns | 139 ns |
| Pod with a policy and a label | 141 ns | 158 ns | 134 ns | 139 ns |
| The same, with a guard for a DNS name | 141 ns | 159 ns | 137 ns | 142 ns |

The times of the programs for system calls come from the statistics of the kernel. Each program has about 30 ns more in these values, which is the cost of the statistics. The pods have a policy and a label.

| System call | amd64, not in a pod | amd64, `SandboxScope` | amd64, `TaskScope` | arm64, not in a pod | arm64, `SandboxScope` | arm64, `TaskScope` |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `connect`, UDP | 32 ns | 124 ns | 139 ns | 37 ns | 150 ns | 173 ns |
| `connect`, TCP | 44 ns | 149 ns | 363 ns | 40 ns | 213 ns | 479 ns |
| `connect`, TCP, to the wire proxy | | 788 ns | 1,109 ns | | 1,280 ns | 1,725 ns |
| `sendto`, UDP, two programs | 53 ns | 164 ns | 204 ns | 76 ns | 233 ns | 283 ns |
| `send`, TCP | 28 ns | 128 ns | 157 ns | 39 ns | 187 ns | 225 ns |
| `recv`, UDP | 31 ns | 42 ns | 95 ns | 39 ns | 63 ns | 116 ns |
| `open`, file outside a volume | 25 ns | 48 ns | 49 ns | 39 ns | 72 ns | 72 ns |
| `open`, file in a volume with a label | | 56 ns | 57 ns | | 82 ns | 86 ns |

A `connect` that goes to the wire proxy does not meet the target of 500 ns. The kernel allocates memory for the state of the new socket, and this is about 60 % of the time. The complete connection needs 45 µs on amd64 and 42 µs on arm64 in this test.

The programs for the Geneve option run for a packet with a label. On amd64, they need 286 ns at the sender and 277 ns at the receiver. On arm64, the values are 327 ns and 340 ns. They also contain the cost of the statistics.

### Rules from DNS answers

A guard or a source with a DNS name gives one rule for each address in the DNS answers, for each port and protocol. If the policies of a pod have more of these rules, each check needs more time. The policies of other pods have no effect: with 60,000 rules in 20 other sets of policies, a program needed 6 ns more at most on amd64.

This table has the times of the programs from the table above, for an address with a rule. An address without a rule needs the same time to within 12 ns.

| Rules from DNS answers | Egress, amd64 | Egress, arm64 | Ingress, amd64 | Ingress, arm64 |
| ---: | ---: | ---: | ---: | ---: |
| 0 | 135 ns | 154 ns | 127 ns | 134 ns |
| 1 | 140 ns | 160 ns | 136 ns | 141 ns |
| 100 | 171 ns | 186 ns | 174 ns | 170 ns |
| 1,000 | 206 ns | 214 ns | 201 ns | 197 ns |
| 10,000 | 219 ns | 225 ns | 216 ns | 209 ns |

The effect on a request is larger, because the rules are not always in the cache of the CPU. In this test, a client in a pod with a label sends 64 bytes over TCP to a server on the same machine. It then waits for the answer. The proxy is not in the path. The client and the server use the same CPU. The table has the median times for a request on an open connection, and for a new connection with one request:

| Rules from DNS answers | Request, amd64 | Request, arm64 | New connection, amd64 | New connection, arm64 |
| ---: | ---: | ---: | ---: | ---: |
| 0 | 5.23 µs | 22.97 µs | 23.2 µs | 81.6 µs |
| 1 | 5.27 µs (+0.7 %) | 22.93 µs (-0.2 %) | 24.0 µs (+3.4 %) | 81.8 µs (+0.3 %) |
| 100 | 5.54 µs (+5.9 %) | 23.58 µs (+2.7 %) | 24.6 µs (+6.0 %) | 84.5 µs (+3.6 %) |
| 1,000 | 5.54 µs (+5.9 %) | 23.85 µs (+3.8 %) | 24.9 µs (+7.2 %) | 85.4 µs (+4.7 %) |
| 10,000 | 5.65 µs (+8.1 %) | 24.03 µs (+4.6 %) | 25.1 µs (+8.3 %) | 85.7 µs (+4.9 %) |

A hash map has the same time for each number of rules. For a request with 10,000 rules, the trie needs about 4 % more than a hash map. [Replacement of an entry](internals/datapath.md#replacement-of-an-entry) has the reason for the trie.

### Copy of shared memory

The program `copy_pages` copies the data of a packet that [shares memory with its sender](internals/datapath-flows.md#memory-that-a-packet-shares-with-its-sender). In this test, a client in a pod with a policy and a label sends to a server without a policy on the same machine, over a `veth` device and a bridge. The amd64 machine is an `n2-standard-8` (Intel Xeon 2.60 GHz), and the arm64 machine is a `c4a-standard-8` (Google Axion), with Linux 7.0. Each value is the median of 15 runs. The two processes use the same CPU for the request, and two different ones for the throughput. The file has 256 MiB and is in memory. A call sends 64 KiB with `send` and 1 MiB with `sendfile`. A UDP packet has 1,400 bytes, and with GSO a call sends 45 of them.

| | amd64, without the program | amd64, with it | arm64, without the program | arm64, with it |
| :--- | ---: | ---: | ---: | ---: |
| Request and answer of 1 byte, TCP, p50 | 9.06 µs | 9.12 µs (+0.7 %) | 21.1 µs | 21.3 µs (+0.8 %) |
| Request and answer of 1 byte, TCP, p99 | 14.0 µs | 14.2 µs (+1.1 %) | 26.7 µs | 26.9 µs (+0.8 %) |
| `send`, TCP | 4.53 GB/s | 4.48 GB/s (-1.1 %) | 6.32 GB/s | 6.16 GB/s (-2.4 %) |
| `read` and `send` of a file, TCP | 2.92 GB/s | 2.88 GB/s (-1.1 %) | 3.55 GB/s | 3.52 GB/s (-0.8 %) |
| `sendfile` of the same file, TCP | 6.34 GB/s | 2.90 GB/s (-54 %) | 7.85 GB/s | 3.68 GB/s (-53 %) |
| UDP | 0.356 GB/s | 0.351 GB/s (-1.4 %) | 0.366 GB/s | 0.356 GB/s (-2.7 %) |
| UDP with GSO | 4.94 GB/s | 4.13 GB/s (-16 %) | 8.52 GB/s | 6.36 GB/s (-25 %) |

`sendfile` has no copy without the program. With the program, it has about the same throughput as `read` and `send`. For the other TCP traffic, more than half of the additional time is the entry of the kernel into a program at the interface: a program with no function adds 0.5 % to the request on amd64 and 1.0 % on arm64. The runs differ by up to 5 % for TCP on arm64, so the smaller values there are not exact.

## Envelopes

The wire proxy uses the Rust code, and the enforcer uses the Go code. The time contains the work on the fields of the envelope and the signature.

| Operation | amd64 | arm64 |
| :--- | ---: | ---: |
| Sign, Rust | 15 µs (14 to 19) | 8.4 µs (8.4 to 8.4) |
| Verify, Rust | 54 µs (48 to 61) | 43 µs (43 to 43) |
| Sign, Go | 40 µs (39 to 42) | 23 µs (23 to 23) |
| Verify, Go | 93 µs (92 to 100) | 52 µs (52 to 52) |

## Wire proxy on one machine

This benchmark runs the client, the server, and the proxies on one machine, so they share its CPU. The latency is for one connection, the request rate for 64 connections, and the throughput for one upload of 1 GiB. With two proxies, the connection between them has TLS, and each request has an envelope.

| | Direct | One proxy | Two proxies |
| :--- | ---: | ---: | ---: |
| amd64, p50 | 72 µs | 167 µs | 499 µs |
| amd64, p99 | 157 µs | 286 µs | 729 µs |
| amd64, requests/s | 74,150 | 24,430 | 6,796 |
| amd64, throughput | 2.0 GB/s | 0.98 GB/s | 0.44 GB/s |
| arm64, p50 | 29 µs | 49 µs | 196 µs |
| arm64, p99 | 41 µs | 79 µs | 271 µs |
| arm64, requests/s | 224,200 | 78,280 | 19,310 |
| arm64, throughput | 5.6 GB/s | 2.7 GB/s | 1.4 GB/s |

## New connections

This test starts each connection when the one before it ended. The time starts with the call `connect` of the client, and ends with the first byte of the answer. For DNS over UDP, it starts with the query. The client, the servers, and the proxies run on one machine in different network namespaces. The round trip between the two nodes is 0.2 ms. The machines are `c4-standard-8` (Intel Xeon Platinum 8581C) and `c4a-standard-8` (Google Axion), with Linux 7.0. Each value is the median of 7 runs with 600 connections, or 5 connections if the server speaks first.

| p50 | Direct | One proxy | Two proxies |
| :--- | ---: | ---: | ---: |
| amd64, HTTP | 522 µs | 582 µs | 464 µs |
| amd64, opaque data | 515 µs | 565 µs | 383 µs |
| amd64, DNS over UDP | 260 µs | 296 µs | 377 µs |
| amd64, TLS of the application | 1.35 ms | 1.26 ms | Not measured |
| amd64, server speaks first | 0.51 ms | 0.57 ms | 11.5 ms |
| arm64, HTTP | 484 µs | 572 µs | 481 µs |
| arm64, opaque data | 478 µs | 547 µs | 389 µs |
| arm64, DNS over UDP | 236 µs | 289 µs | 377 µs |
| arm64, TLS of the application | 1.41 ms | 1.29 ms | Not measured |
| arm64, server speaks first | 0.47 ms | 0.56 ms | 11.5 ms |

With two proxies, a connection uses the [tunnel](internals/wire-proxy.md#one-connection-after-the-other) of an earlier one, so it needs no new TCP connection between the nodes. The first connection of a pod to an endpoint makes the tunnel. For HTTP, it needs 1.3 ms.

The proxy opens the connection to a server that is not a governed pod before the client speaks. TLS of the application is thus faster with one proxy. To a governed pod, the proxy waits 10 ms for the client before it does this.

With the TLS mode `Intercept`, a new connection needs 2.02 ms on amd64 and 2.28 ms on arm64. With `Originate`, the client sends HTTP, and the time is 1.29 ms and 1.30 ms.

A new HTTP connection uses 0.11 ms of CPU time on amd64 and 0.14 ms on arm64 with one proxy. With two proxies, both together use 0.29 ms and 0.33 ms. With 64 clients at the same time, one proxy opens 26,100 HTTP connections per second on amd64 and 21,700 on arm64. Two proxies open 18,500 and 15,700.

## Requests between two nodes

A client sends HTTP/1.1 requests to a Service with one pod on a different node. The server is on amd64 in both tables. The latency is at 1,000 requests/s on 10 connections. The other values are the maximum with 64 connections, and with 8 connections for uploads of 16 MiB.

The client is on amd64:

| | Without Laminar | Without a policy | With a guard |
| :--- | ---: | ---: | ---: |
| p50 | 0.46 ms (0.43 to 0.49) | 0.46 ms (0.45 to 0.48) | 1.16 ms (1.11 to 1.23) |
| p99 | 0.66 ms (0.61 to 0.76) | 0.67 ms (0.63 to 0.69) | 1.76 ms (1.68 to 2.10) |
| Requests/s | 34,104 | 33,018 | 7,850 |
| Requests/s, 4 KiB body | 21,246 | 20,381 | 6,605 |
| Upload | 988 MB/s | 987 MB/s | 966 MB/s |

The client is on arm64:

| | Without Laminar | Without a policy | With a guard |
| :--- | ---: | ---: | ---: |
| p50 | 0.29 ms (0.27 to 0.32) | 0.30 ms (0.28 to 0.31) | 0.77 ms (0.76 to 0.81) |
| p99 | 0.43 ms (0.41 to 0.47) | 0.44 ms (0.40 to 0.46) | 1.09 ms (1.06 to 1.25) |
| Requests/s | 55,932 | 53,205 | 9,273 |
| Requests/s, 4 KiB body | 36,427 | 34,742 | 7,887 |
| Upload | 2,676 MB/s | 2,629 MB/s | 1,015 MB/s |

With the client on amd64, the upload is near 8 Gbit/s in all three cases. The network of the machine is probably the limit there, so this value does not show the cost of the proxies.

The load generator and the server use the same CPU as the proxies. The maximum rates thus apply to the complete machine and not to the proxy.

## CPU and memory

These are the CPU time in millicores (m) and the memory of each container during the test between two nodes. The row for the server side has the higher value of the two clients.

| | No traffic | 1,000 requests/s | Maximum request rate | Maximum upload |
| :--- | ---: | ---: | ---: | ---: |
| `wire`, amd64, client side | 0.3 m, 1.6 MiB | 326 m, 4.3 MiB | 2,396 m, 13 MiB | 2,168 m, 75 MiB |
| `wire`, arm64, client side | 0.2 m, 1.5 MiB | 134 m, 3.5 MiB | 1,213 m, 12 MiB | 644 m, 79 MiB |
| `wire`, amd64, server side | 0.3 m, 1.6 MiB | 324 m, 16 MiB | 2,622 m, 17 MiB | 2,506 m, 47 MiB |
| `agent` | less than 2 m | less than 2 m | less than 2 m | less than 3 m |
| `controller`, each replica | less than 3 m | less than 4 m | less than 4 m | less than 6 m |

The agent uses 36 to 83 MiB, with the highest values in the first minutes after its start. Each replica of the controller uses 15 to 18 MiB. The cluster had 3 nodes and 3 pods with a policy. [Large cluster](#large-cluster) has the values of these two components for 103 nodes.

To estimate the CPU of the proxy, multiply the request rate of a node by the time for each request. This time is 0.31 ms on amd64 and 0.13 ms on arm64 for the client side, and 0.29 ms on amd64 for the server side. A body of 4 KiB adds about 0.05 ms on amd64 and 0.02 ms on arm64.

## Installation and upgrade

This test shows the effect on pods that have no policy. It used 5 runs in a kind cluster with 3 nodes, on the virtual machine with the Apple M4 Pro. During each step, two clients sent an HTTP request each 0.1 s, and two others sent a ping each 0.05 s.

| | Install | Upgrade | Uninstall |
| :--- | ---: | ---: | ---: |
| Duration of the Helm command | 8.9 s | 10.3 s | 7.1 s |
| Lost pings | 0 of 2,861 | 0 of 3,056 | 0 of 2,411 |
| Failed HTTP requests | 0 of 1,356 | 0 of 1,462 | 0 of 1,161 |
| Longest time between two answers | 0.16 s | 0.13 s | 0.14 s |

Without Laminar, the longest time between two answers was 0.12 s. The upgrade changed the settings of the DaemonSet and restarted its pods, but it did not change the images.

### Upgrade with governed pods

This test shows the effect of an upgrade and of a rollback on pods that have a policy. It used a kind cluster with 2 nodes on an `n2-standard-8` machine (Intel Xeon 2.80 GHz, 8 vCPU) with Linux 7.0. The two versions had different images.

A pod on one node sent requests through both wire proxies to pods on the other node. Three HTTP clients each started a request each 10 ms, with a time limit of 10 s. The pod also sent a DNS query each 20 ms. In the columns "open connection", it sent a message each 20 ms on one TCP connection. The proxy then waits for 4/5 of `wire.drainSeconds`, thus 20 s, because this connection does not end.

| | Upgrade, open connection | Rollback, open connection | Upgrade | Rollback |
| :--- | ---: | ---: | ---: | ---: |
| Duration of the Helm command | 46 s (46 to 46) | 45 s (44 to 45) | 7 s (6 to 8) | 6 s (6 to 7) |
| Longest time without an HTTP answer | 2.1 s (2.1 to 3.2) | 2.1 s (2.1 to 2.1) | 3.1 s (2.1 to 3.2) | 2.7 s (2.1 to 3.2) |
| Longest time without a DNS answer | 1.7 s (1.6 to 1.9) | 1.7 s (1.6 to 2.1) | 1.9 s (1.7 to 2.7) | 1.9 s (1.8 to 2.7) |
| Longest time without an answer on the TCP connection | 2.1 s (2.1 to 3.2) | 2.1 s (2.1 to 2.1) | | |
| Failed requests of one HTTP client | 161 of 7,328 | 164 of 7,073 | 186 of 3,245 | 183 of 3,246 |

Values are the median and the range. The tests with an open connection had 3 runs each. Without one, the upgrade had 8 runs, and the rollback had 5. The HTTP times are the longest of each client. These are the reasons for the times:

* The proxy accepts new connections while it waits for the open connection. The time without an answer is thus only the start of the new pod, about 2 s.
* The nodes change one after the other. Traffic between two nodes thus has one interruption for each node.
* A connection to a node without a proxy gets no answer. TCP sends its first packet again each second, so a request can wait for up to 1 s after the start of the new proxy. It is then successful.
* Without an open connection, the controllers and the nodes change at the same time. A controller operates for 5 s after its deletion, so the Service has time to remove its address. Kubernetes 1.29 does not have this function. A new agent can then get the address of a controller that stopped, and it tries again after 5 s. In a test without the setting, this occurred in 3 of 8 upgrades. The longest time without an HTTP answer was then 7.7 s.

Two more versions had a longer value in the map `labels` or in the map `flows`. In 3 upgrades to each, with an open connection, the longest time without an HTTP answer was 2.6 s.

In all these runs, and in the [upgrades that failed](operations/upgrade.md#if-an-upgrade-fails), none of the 1.7 million attempts to send data to a prohibited destination was successful. No packet with data went to it, and no pod lost its label. A pod without a policy had no failed request, and its longest time between two answers was 0.1 s.

## New nodes

This test shows the time that Laminar adds to the start of a node. A Deployment with a policy had pending pods, and the cluster autoscaler of GKE made an `e2-standard-4` spot node for them. The node pool had the [taint for new nodes](installation.md#taint-for-new-nodes). The node pulled all images from a registry in the same region.

The times start when the `Node` object appears. They are the median of 3 runs without Laminar and of 5 runs with it.

| | Without Laminar | With Laminar |
| :--- | ---: | ---: |
| The node is ready | 5 s (4 to 7) | 5 s (4 to 6) |
| The agent runs | | 9 s (8 to 10) |
| The node accepts the pods | 4 s (2 to 4) | 16 s (14 to 18) |
| The wire proxy runs | | 23 s (22 to 27) |
| All processes of the pods run | 21 s (19 to 26) | 29 s (27 to 30) |

A pod on a new node thus starts about 7 seconds later. The agent has a connection only after two slow steps: the download of its image, and the start of the DNS on the new node. From the creation of the pods to their start, the time was 58 s without Laminar and 66 s with it.

In all runs, no packet of a pod went to the destination that its guard denies, and the pods had the correct labels. This also applies after a second scale-up, and after GKE replaced a deleted spot node with a node of the same name.

## Large cluster

This cluster had 103 nodes, 3,000 pods, 1,000 Services, and 300 policies in 100 namespaces. All pods had a policy. 100 of the nodes were `e2-standard-2` spot nodes.

The constant changes were one rollout of 10 pods each 5 s, and one change of a policy each 2 s. They also included one new and one deleted Service each 2 s. The last column has four times this rate.

| | No changes | Constant changes | Four times the rate |
| :--- | ---: | ---: | ---: |
| `controller` with the lease, CPU | 17 m | 401 m | 489 m |
| `controller`, second replica, CPU | 15 m | 284 m | 425 m |
| `controller`, memory | 275 MiB | 285 MiB | 293 MiB |
| `agent`, CPU, median node | 7 m | 99 m | 297 m |
| `agent`, CPU, highest node | 9 m | 145 m | 421 m |
| `agent`, memory, highest node | 63 MiB | 48 MiB | 50 MiB |
| `wire`, CPU, highest node | 9 m | 10 m | 11 m |
| `wire`, memory, highest node | 23 MiB | 23 MiB | 27 MiB |
| Configuration that both replicas send to the nodes | | 1.5 MB/s | 4.1 MB/s |
| Requests of the controllers to the API server | 1/s | 7/s | 22/s |

The pods sent almost no traffic, so the values of `wire` are only the cost of the configuration. The values of the last column are from an older version, which used more CPU. With the constant changes, that version used 448 m for the controller with the lease. The agent of the median node used 127 m.

### Time until a change has an effect

The time for a policy starts when the API server accepts the change. It ends when a pod on the node sees the effect. The time for a new pod starts with its process, and ends with its first permitted packet. The kernel refuses all packets before that.

| | No changes | Constant changes | Four times the rate |
| :--- | ---: | ---: | ---: |
| Policy, one node, p50 | 0.16 s | 0.41 s | 0.39 s |
| Policy, one node, p99 | 0.37 s | 1.4 s | 1.5 s |
| Policy, all nodes, p50 | 0.22 s | 0.76 s | 1.7 s |
| Policy, all nodes, maximum | 0.41 s | 4.9 s | 2.8 s |
| New pod, p90 | | 0.06 s | 0.57 s |
| New pod, p99 | | 0.48 s | 3.4 s |
| New pod, maximum | | 0.80 s | 7.3 s |

During the constant changes for the policies, GKE also lost 10 of the nodes. The values for new pods are from the 3 minutes before that. When all 3,000 pods started at the same time, the p99 value of a new pod was 0.6 s to 0.8 s. The maximum was 3.0 s.

### Failures

| Event | Result |
| :--- | :--- |
| The replica with the lease stops | A different replica has the lease after 1.3 s, and all nodes have a connection after 2.4 s |
| All replicas stop at the same time | All nodes have a connection after 11 s |
| Rollout of the Deployment `controller` | All nodes have a connection after 17 s |
| Change of the DaemonSet `node` with `maxUnavailable: 40%` | Complete after 29 s to 37 s |
| 10 spot nodes stop during the constant changes | GKE replaces them after 121 s to 130 s. The new nodes have a connection after 170 s to 193 s. |

The labels stayed correct in all these tests: no pod sent a packet to a destination that its guard denies.

A new pod has no network until the agent and the wire proxy of its node have its configuration. On the 10 new nodes, the first pods started before the wire proxy, whose image the node downloads after the image of the agent. Their network started 0.4 s to 2.4 s after the start of the proxy. For the pods on these nodes, the time to the first permitted packet was thus 5.2 s (median) and 18 s (maximum). On the other nodes, the values in the same time were 2 ms and 3.3 s.

### Limits and resource requests

The first limit is the time to build the configuration. Each replica builds the configuration of the complete cluster after a change. This needed 85 ms to 115 ms in this cluster. The controller then waits four times as long before the next build, so it builds 2.3 times in each second at most. All builds together use 20 % of a CPU core. More changes do not increase this value, but a larger cluster increases the time until a change has an effect. The second limit is the CPU of the agent, which increases with the rate of the changes.

The requests of the chart apply to a small cluster. For a cluster of this size with constant changes, use these values:

```yaml
controller:
  resources:
    requests: {cpu: 500m, memory: 384Mi}
agent:
  resources:
    requests: {cpu: 300m, memory: 128Mi}
```

Do not set a CPU limit for the agent near these values. In intervals of 30 seconds, one agent used 783 m.

## Not measured

There are no values for these cases:

* Requests with HTTP/2 or gRPC, and the throughput of TCP connections that the proxy forwards without a change
* Requests with TLS interception, and `ContextLeaseScope`

## Repeat the measurements

The benchmarks of the programs and of the envelopes are Go benchmarks. The first one needs root:

```sh
hack/linux.sh go test -exec sudo -run '^$' -bench Programs -count 7 ./pkg/datapath
hack/linux.sh go test -run '^$' -bench SignAndVerify -count 7 ./pkg/lattice
```

The tests for the times of system calls, the Geneve option, rules from DNS answers, and the copy of shared memory are not in the repository.

`BenchmarkSignAndVerify` also contains the time to load a public key. The table in [Envelopes](#envelopes) comes from a program that calls the same functions 20,000 times, and measures the two operations separately.

[Testing](contributing/testing.md#wire-proxy) has the command for the benchmark of the wire proxy. The program for [new connections](#new-connections) is not in the repository. For the path between two nodes, use an HTTP load generator that sends at a constant rate. Examine `laminar_wire_http_requests_total` on both nodes to make sure that the requests used the proxies.
