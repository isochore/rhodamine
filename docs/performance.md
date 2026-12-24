# Performance

These are measurements of Laminar 0.4.0-beta.1. They show the cost of each part, and of the complete path between two nodes. A different CPU, network, or type of request changes the values, so [repeat the measurements](#repeat-the-measurements) on your machines before you select their size.

* A pod without a policy has the same latency as before. Its maximum request rate decreases by 3 to 5 %.
* A request between two pods with a policy goes through two proxies. This adds about 0.5 to 0.7 ms to the median latency.
* For small requests, the maximum request rate decreases to about a fifth. The CPU of the nodes is the limit, because each request gets its own signed envelope.

## Results and targets

[Section 11 of the RFC](../RFC.md#11-failure-modes-and-performance-targets) has the targets. For each group of programs, the table has the slowest one.

| Target | amd64 | arm64 | Result |
| :--- | ---: | ---: | :--- |
| Kernel check of a packet: less than 500 ns | 433 ns | 293 ns | Met |
| Kernel check of a system call: less than 500 ns | Not measured | 388 ns | Met in one of two runs |
| HTTP request through one proxy, p99: less than 1.5 ms added | 0.14 ms | 0.04 ms | Met |
| Sign an envelope: less than 50 µs | 15 µs | 8.4 µs | Met |
| Verify an envelope: less than 50 µs | 54 µs | 43 µs | Not met on amd64 |
| Geneve option: less than 2 µs | Not measured | 0.18 µs | Met |

The targets are for a current server CPU, and the CPU of the amd64 machine is from 2016.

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

The agent uses 36 to 83 MiB, with the highest values in the first minutes after its start. Each replica of the controller uses 15 to 18 MiB. The cluster had 3 nodes and 3 pods with a policy, so the values of these two components do not apply to a large cluster.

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

## Not measured

There are no values for these cases:

* HTTP/2 and gRPC, and TCP connections that the proxy forwards without a change
* TLS interception and `ContextLeaseScope`
* A cluster with many nodes, pods, or policies

## Repeat the measurements

The benchmarks of the programs and of the envelopes are Go benchmarks. The first one needs root:

```sh
hack/linux.sh go test -exec sudo -run '^$' -bench Programs -count 7 ./pkg/datapath
hack/linux.sh go test -run '^$' -bench SignAndVerify -count 7 ./pkg/lattice
```

`BenchmarkSignAndVerify` also contains the time to load a public key. The table in [Envelopes](#envelopes) comes from a program that calls the same functions 20,000 times, and measures the two operations separately.

[Testing](contributing/testing.md#wire-proxy) has the command for the benchmark of the wire proxy. For the path between two nodes, use an HTTP load generator that sends at a constant rate. Examine `laminar_wire_http_requests_total` on both nodes to make sure that the requests used the proxies.
