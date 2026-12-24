# Performance

These are measurements of Laminar 0.4.0-beta.1. They show the cost of each part, and of the complete path between two nodes. A different CPU, network, or type of request changes the values, so [repeat the measurements](#repeat-the-measurements) on your machines before you select their size.

* A pod without a policy has the same latency as before. Its maximum request rate decreases by 3 to 5 %.
* A request between two pods with a policy goes through two proxies. This adds about 0.5 to 0.7 ms to the median latency.
* For small requests, the maximum request rate decreases to about a fifth. The CPU of the nodes is the limit.

## Results and targets

The first column has the design targets. For each group of programs, the table has the slowest one.

| Target | amd64 | arm64 | Result |
| :--- | ---: | ---: | :--- |
| Kernel check of a packet: less than 500 ns | 433 ns | 293 ns | Met |
| Kernel check of a system call: less than 500 ns | Not measured | 388 ns | Met in one of two runs |
| HTTP request through one proxy, p99: less than 1.5 ms added | 0.14 ms | 0.04 ms | Met |
| Sign an envelope: less than 50 µs | 15 µs | 8.4 µs | Met |
| Verify an envelope: less than 50 µs | 54 µs | 43 µs | Not met on amd64 |
| Geneve option: less than 2 µs | Not measured | 0.18 µs | Met |

The option also has a target for its size, 32 bytes, and it meets this target. The targets are for a current server CPU, and the CPU of the amd64 machine is from 2016.

## Test conditions

| | amd64 | arm64 |
| :--- | :--- | :--- |
| Machine | `e2-standard-4` | `c4a-standard-4` |
| CPU | Intel Xeon 2.20 GHz (Broadwell), 4 vCPU on 2 cores | Google Axion (Neoverse V2), 4 vCPU |
| Kernel | 6.12.114, Container-Optimized OS | 6.12.114, Container-Optimized OS |
| Cluster | GKE 1.36.6 with Dataplane V2 | The same cluster |

Each value is the median of 7 runs, except where the text gives a different number. Ranges are the lowest and the highest run.

## Kernel programs

`BenchmarkPrograms` gives a packet to a program without a network, so the time contains only the program. The policy has 1,001 guards, each for a block of IPv4 addresses.

| Pod | Egress, amd64 | Egress, arm64 | Ingress, amd64 | Ingress, arm64 |
| :--- | ---: | ---: | ---: | ---: |
| Process that is not in a pod | 20 ns | 12 ns | 21 ns | 12 ns |
| Pod without a policy | 41 ns | 31 ns | 40 ns | 31 ns |
| Pod with a policy, no label | 100 ns | 73 ns | 371 ns | 235 ns |
| Pod with a policy and a label | 402 ns | 272 ns | 363 ns | 235 ns |
| The same, with a guard for a DNS name | 433 ns | 293 ns | 408 ns | 258 ns |

The times of the programs for system calls come from the statistics of the kernel. They are from a virtual machine with Linux 6.12 on an Apple M4 Pro. About 17 ns of each value is the cost of the statistics.

| System call | Not in a pod | `SandboxScope` | `TaskScope` |
| :--- | ---: | ---: | ---: |
| `connect`, TCP | 36 ns | 155 ns | 388 ns |
| `connect`, UDP | 17 ns | 117 ns | 126 ns |
| `sendto`, UDP | 43 ns | 138 ns | 171 ns |
| `send`, TCP | 21 ns | 106 ns | 136 ns |
| `recv`, UDP | 18 ns | 39 ns | 57 ns |
| `open`, file outside a volume | 22 ns | 45 ns | 46 ns |
| `open`, file in a volume with a label | Not measured | 56 ns | 47 ns |

A second run on the same machine gave higher values, and its slowest one was 549 ns for `connect` with TCP in `TaskScope`. A guard that examines the label of the process is not in these values.

The programs for the Geneve option need 152 ns at the sender and 180 ns at the receiver for a packet with a label. These values are from the same virtual machine.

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

`BenchmarkSignAndVerify` also contains the time to load a public key. The table in [Envelopes](#envelopes) comes from a program that calls the same functions 20,000 times, and measures the two operations separately.

[Testing](contributing/testing.md#wire-proxy) has the command for the benchmark of the wire proxy. The program for [new connections](#new-connections) is not in the repository. For the path between two nodes, use an HTTP load generator that sends at a constant rate. Examine `laminar_wire_http_requests_total` on both nodes to make sure that the requests used the proxies.
