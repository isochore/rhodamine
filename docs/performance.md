# Performance

These are measurements of Rhodamine 0.4.0-beta.1. If a section names a different version, its values are from that version. The measurements show the cost of each part, and of the complete path between two nodes. A different CPU, network, or type of request changes the values, so [repeat the measurements](#repeat-the-measurements) on your machines before you select their size.

* Without a policy, the median latency of a pod increases by 0.04 ms or less. Its maximum request rate decreases by 9 % or less.
* A request between two pods with a policy goes through two proxies. This adds 0.3 to 0.5 ms to the median latency of HTTP/1.1, and 0.5 to 0.8 ms to that of HTTP/2 and unary gRPC.
* For small requests, the maximum rate decreases to about a third with HTTP, and to about a fifth with unary gRPC. The CPU of the nodes is the limit.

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

The rows `send`, TCP and `sendto`, UDP are from a version without the programs that follow the label of a process [during a call](internals/datapath-flows.md#calls-that-send-data). These programs run on a node with a pod in `TaskScope`. In such a pod, they add 0.18 µs to a `send` of 1 byte and 0.19 µs to a `send` of 64 KiB. They add 0.16 µs to a `sendto`. This is 2 to 7 % of the complete call. For a process that is not in a pod, they add 0.03 µs or less. Each `read` and `write` of a file on such a node needs about 10 ns more, also outside of a pod. These values are from an `n2-standard-8` (Intel Xeon 2.80 GHz) with Linux 7.0. Do not compare them with the values in the table. Each one is the difference between the medians of 3 runs, and a run is the fastest of 15 times 4,000 calls or more.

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

The program `copy_pages` copies the data of a packet that [shares memory with its sender](internals/datapath-flows.md#memory-that-a-packet-shares-with-its-sender). In this test, a client in a pod with a policy and a label sends to a server without a policy. Both are on one machine, and the path is a `veth` device and a bridge. The amd64 machine is an `n2-standard-8` (Intel Xeon 2.60 GHz), and the arm64 machine is a `c4a-standard-8` (Google Axion), with Linux 7.0. Each value is the median of 15 runs. The two processes use the same CPU for the request, and two different ones for the throughput. The file has 256 MiB and is in memory. A call sends 64 KiB with `send` and 1 MiB with `sendfile`. A UDP packet has 1,400 bytes, and with GSO a call sends 45 of them.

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

### Unix sockets

The process hooks also run for [Unix sockets](internals/datapath-flows.md#unix-sockets-between-pods). This test sends 64 bytes and reads them, on one CPU of an `n2-standard-8` (Intel Xeon 2.60 GHz) with Linux 7.0 and LSM programs. Each value is the median of 3 runs, and a run is the fastest of 15 times 200,000 messages. The first column has the process hooks without the part for these sockets. The test was not done on arm64.

| | Without this part | With it |
| :--- | ---: | ---: |
| Stream, in one pod | 928 ns | 944 ns (+1.7 %) |
| `SOCK_SEQPACKET`, in one pod | 983 ns | 1,008 ns (+2.5 %) |
| Datagram, in one pod | 1,043 ns | 1,137 ns (+9.0 %) |
| `socket`, `connect`, `accept`, and `close` of both ends, in one pod | 5.50 µs | 5.71 µs (+3.9 %) |
| Stream, processes of the node | 875 ns | 923 ns (+5.5 %) |
| Datagram, processes of the node | 991 ns | 1,117 ns (+13 %) |
| Stream, from one pod to a different pod | 928 ns | 1,045 ns (+13 %) |
| Datagram, from one pod to a different pod | 1,050 ns | 1,304 ns (+24 %) |

### Guards for volumes

The programs for a [guard on a PersistentVolumeClaim](guides/secrets-and-volumes.md#limit-the-data-in-a-volume) attach when the first pod on the node gets such a guard. Without one, a node has none of these costs. `read` and `write` have no program in both cases. This test uses a file of 4 KiB on a `tmpfs`. It opens and closes the file, renames it, maps it, or reads its attributes. It uses one CPU of an `n2-standard-8` (Intel Xeon 2.80 GHz) with Linux 7.0 and LSM programs. Each value is the median of 3 medians of 5 runs, and a run is the fastest of 15 times 50,000 calls. The test was not done on arm64.

| | Node without a guard | Node with a guard |
| :--- | ---: | ---: |
| `open` for read and `close`, process that is not in a pod | 968 ns | 997 ns (+3.0 %) |
| `open` for read and `close`, pod without a guard | 1,031 ns | 1,058 ns (+2.6 %) |
| `open` for read and `close`, volume with a guard | 1,030 ns | 1,086 ns (+5.4 %) |
| `open` for write and `close`, process that is not in a pod | 988 ns | 1,018 ns (+3.0 %) |
| `open` for write and `close`, pod without a guard | 1,051 ns | 1,083 ns (+3.0 %) |
| `open` for write and `close`, volume with a guard | 1,053 ns | 1,333 ns (+27 %) |
| `rename`, process that is not in a pod | 2,016 ns | 2,042 ns (+1.3 %) |
| `rename`, pod without a guard | 2,013 ns | 2,090 ns (+3.8 %) |
| `rename`, volume with a guard | 2,024 ns | 2,107 ns (+4.1 %) |
| `mmap` and `munmap`, shared and for write, process that is not in a pod | 1,806 ns | 1,872 ns (+3.7 %) |
| `mmap` and `munmap`, shared and for write, pod without a guard | 1,796 ns | 1,871 ns (+4.2 %) |
| `mmap` and `munmap`, shared and for write, volume with a guard | 1,763 ns | 1,862 ns (+5.6 %) |
| `mmap` and `munmap`, private, process that is not in a pod | 1,811 ns | 1,831 ns (+1.1 %) |
| `mmap` and `munmap`, private, pod without a guard | 1,785 ns | 1,816 ns (+1.8 %) |
| `mmap` and `munmap`, private, volume with a guard | 1,769 ns | 1,789 ns (+1.1 %) |
| `ioctl` that reads the attributes, process that is not in a pod | 165 ns | 176 ns (+6.7 %) |
| `ioctl` that reads the attributes, pod without a guard | 165 ns | 207 ns (+25 %) |
| `ioctl` that reads the attributes, volume with a guard | 166 ns | 293 ns (+77 %) |

The program `ingress` examines the limits for each packet with a label, also on a node without a guard. In `BenchmarkPrograms` on this machine, it needs 168 ns with a limit, without a limit, and in the version before these guards. These are the fastest of 6 runs. This benchmark repeats the program in the kernel. If the kernel starts the program one time for each packet, it needs 155 ns, and 144 ns in the version before. These are the medians of 3 medians of 7 runs with 200,000 packets each.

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

### Credentials and conditions on a JSON body

This benchmark sends requests with a JSON body through one proxy, on one connection. It ran on a `c4a-standard-8` machine (Google Axion, 8 vCPU) with Linux 7.0, and with a development version of Rhodamine 0.5.0. The body has text with some escapes. The condition `jsonFields` has 5 names, and the label of the pod does not satisfy its guard. The values are the median latency. The server is not a governed pod, so it gets no credential without TLS.

| Function of the guards | HTTP, 1 KiB | HTTP, 100 KiB | HTTP, 10 MiB | TLS to the server, 1 KiB | TLS, 100 KiB | TLS, 10 MiB |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| None of the two | 73 µs | 130 µs | 4.0 ms | 79 µs | 172 µs | 6.8 ms |
| `credential` | - | - | - | 81 µs | 177 µs | 6.8 ms |
| `jsonFields` | 96 µs | 551 µs | 19 ms | 102 µs | 596 µs | 22 ms |
| `credential` and `jsonFields` | - | - | - | 106 µs | 600 µs | 22 ms |

With `jsonFields`, the proxy examines each byte. If the body has 4 MiB at most, it sends no byte before it has the complete body. The time also depends on the content. In a test of this function alone, 10 MiB of short messages needed 54 ms, and 10 MiB with a Base64 image needed 8 ms.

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

## Pods in a sandbox

This test compares a pod in a [sandbox](limits.md#sandbox-runtimes) with a normal pod. The client and the server run on one `n2-standard-8` machine (Intel Xeon 2.60 GHz, 8 vCPU) with Linux 7.0 and k3s 1.37.4. The test used a development version of Rhodamine 0.5.0. The rows with Rhodamine have the value `agent.sandboxes: true`. The runtimes are gVisor `release-20261225.0`, and Kata Containers 4.5.0 with QEMU and with Cloud Hypervisor. The client is in the sandbox, and the server is a normal pod. The answer has 1 KiB. A run has 5,000 requests on one connection and 1,000 new connections, and `iperf3` sends on one connection for 4 s. Each value is the median of 5 runs, or of 9 runs for the normal pod.

These are the median times of an HTTP request on an open connection:

| | Normal pod | gVisor | Kata, QEMU | Kata, Cloud Hypervisor |
| :--- | ---: | ---: | ---: | ---: |
| Without Rhodamine | 101 µs | 235 µs | 143 µs | 164 µs |
| Without a policy | 107 µs | 242 µs | 155 µs | 173 µs |
| With a policy, no proxy | 109 µs | 250 µs | 168 µs | 169 µs |
| One proxy | 203 µs | 381 µs | 224 µs | 237 µs |
| Two proxies | 255 µs | 462 µs | 274 µs | 303 µs |

These are the median times of a request on a new connection:

| | Normal pod | gVisor | Kata, QEMU | Kata, Cloud Hypervisor |
| :--- | ---: | ---: | ---: | ---: |
| Without Rhodamine | 235 µs | 606 µs | 457 µs | 567 µs |
| Without a policy | 247 µs | 628 µs | 467 µs | 563 µs |
| With a policy, no proxy | 252 µs | 655 µs | 461 µs | 544 µs |
| One proxy | 402 µs | 798 µs | 606 µs | 655 µs |
| Two proxies | 591 µs | 1,047 µs | 845 µs | 934 µs |

This is the throughput in Gbit/s, for data that the pod sends and for data that it receives:

| | Normal pod | gVisor | Kata, QEMU | Kata, Cloud Hypervisor |
| :--- | ---: | ---: | ---: | ---: |
| Without Rhodamine | 39.1 and 38.9 | 22.3 and 25.2 | 4.3 and 41.7 | 1.3 and 5.8 |
| Without a policy | 37.9 and 37.9 | 20.9 and 25.5 | 4.3 and 40.0 | 1.4 and 5.6 |
| With a policy, no proxy | 37.8 and 36.9 | 19.0 and 24.8 | 4.3 and 42.5 | 1.2 and 5.4 |
| One proxy | 19.5 and 19.6 | 13.9 and 15.1 | 4.2 and 19.9 | 2.2 and 5.1 |
| Two proxies | 9.7 and 9.5 | 8.1 and 7.8 | 4.0 and 8.7 | 1.9 and 3.9 |

The runs of Kata Containers with Cloud Hypervisor differ from the median by up to 17 %. The reason for its low throughput is not known.

A normal pod has the same values with `agent.sandboxes: false` to within 3 %, which is less than the difference between the runs. With the value `true`, the kernel runs one more program at the start of a process, and one for some socket options. To start a program and wait for its end, the median time is 270 µs with Rhodamine, and 260 µs without it.

## Requests between two nodes

A client sends requests to a Service with one pod on a different node. The server is on amd64 in all tables. The latency is at 1,000 requests/s on 10 connections. The other values are the maximum with 64 connections, and with 8 connections for uploads of 16 MiB. The values in this section and in [CPU and memory](#cpu-and-memory) are from a version without the program [`copy_pages`](#copy-of-shared-memory).

These are the values for HTTP/1.1. The client is on amd64:

| | Without Rhodamine | Without a policy | With a guard |
| :--- | ---: | ---: | ---: |
| p50 | 0.40 ms (0.38 to 0.42) | 0.42 ms (0.39 to 0.45) | 0.85 ms (0.83 to 0.92) |
| p99 | 0.56 ms (0.53 to 0.59) | 0.58 ms (0.56 to 0.66) | 1.20 ms (1.18 to 1.43) |
| Requests/s | 35,484 (34,627 to 35,667) | 33,064 (32,217 to 33,486) | 13,349 (12,913 to 13,571) |
| Requests/s, 4 KiB body | 20,131 (18,543 to 20,703) | 19,111 (18,353 to 19,584) | 8,845 (8,596 to 9,125) |
| Upload | 988 MB/s (983 to 990) | 985 MB/s (978 to 988) | 963 MB/s (948 to 976) |

The client is on arm64:

| | Without Rhodamine | Without a policy | With a guard |
| :--- | ---: | ---: | ---: |
| p50 | 0.25 ms (0.25 to 0.26) | 0.27 ms (0.25 to 0.28) | 0.53 ms (0.51 to 0.56) |
| p99 | 0.37 ms (0.34 to 0.38) | 0.38 ms (0.35 to 0.41) | 0.79 ms (0.76 to 0.82) |
| Requests/s | 53,791 (52,834 to 54,897) | 51,506 (49,898 to 52,118) | 17,550 (17,062 to 17,788) |
| Requests/s, 4 KiB body | 34,296 (33,707 to 35,105) | 32,754 (31,147 to 33,560) | 12,332 (12,016 to 12,994) |
| Upload | 2,664 MB/s (2,193 to 2,676) | 2,595 MB/s (2,455 to 2,646) | 1,107 MB/s (1,047 to 1,134) |

With the client on amd64, an upload of 987 MB/s is near 8 Gbit/s. The network of the machine is probably the limit there, so this value does not show the cost of the proxies.

The load generator and the server use the same CPU as the proxies. The maximum rates thus apply to the complete machine and not to the proxy.

### Other protocols and scopes

The policy has the scope `SandboxScope`, except where the row gives a different one. The rows are:

* gRPC, unary: 128 bytes in each direction, on 8 connections for the maximum rate.
* gRPC, stream: messages of 128 bytes on one stream for each connection. The rate is for 8 streams with 64 messages at a time.
* Opaque TCP: 128 bytes in each direction on an open connection, which the proxy forwards without a change.
* HTTPS: the server has no policy, so only the proxy of the client is in the path. With `Originate`, the client sends HTTP.
* DNS: queries over UDP for different names. The guards contain a DNS name.
* Two servers: the first server sends a request to a second server on the node of the client before it answers. With a lease, it sends the lease of the request on, and the scope is `ContextLeaseScope`.

This table has the latency in ms, with the client on amd64. The columns "without" are without Rhodamine. The latency of HTTP/2 without Rhodamine is the median of 6 runs. In the other run, more than 1 % of the requests were late, so its values are not valid.

| | p50, without | p50, with a guard | p99, without | p99, with a guard |
| :--- | ---: | ---: | ---: | ---: |
| HTTP/1.1, `TaskScope` | 0.40 (0.38 to 0.42) | 0.91 (0.89 to 0.99) | 0.56 (0.53 to 0.59) | 1.31 (1.28 to 1.38) |
| HTTP/1.1, `ContextLeaseScope` | 0.40 (0.38 to 0.42) | 0.91 (0.86 to 0.94) | 0.56 (0.53 to 0.59) | 1.26 (1.23 to 1.32) |
| HTTP/2 | 0.44 (0.43 to 0.46) | 1.11 (1.09 to 1.23) | 0.61 (0.59 to 0.64) | 1.78 (1.58 to 1.91) |
| gRPC, unary | 0.46 (0.46 to 0.48) | 1.24 (1.23 to 1.36) | 0.69 (0.65 to 0.75) | 2.29 (2.21 to 2.35) |
| gRPC, stream | 0.34 (0.34 to 0.38) | 0.77 (0.75 to 0.81) | 0.78 (0.75 to 0.87) | 2.05 (1.77 to 2.57) |
| Opaque TCP | 0.27 (0.26 to 0.32) | 0.49 (0.47 to 0.55) | 0.39 (0.37 to 0.50) | 0.71 (0.70 to 0.84) |
| HTTPS, `Intercept` | 0.41 (0.39 to 0.44) | 0.66 (0.64 to 0.70) | 0.59 (0.56 to 0.63) | 0.95 (0.90 to 1.01) |
| HTTPS, `Originate` | 0.41 (0.39 to 0.44) | 0.64 (0.63 to 0.71) | 0.59 (0.56 to 0.63) | 0.89 (0.87 to 1.07) |
| DNS | 0.27 (0.26 to 0.33) | 0.55 (0.53 to 0.60) | 0.38 (0.37 to 0.48) | 0.86 (0.80 to 0.91) |
| Two servers | 0.76 (0.75 to 0.92) | 1.68 (1.65 to 1.84) | 1.08 (1.04 to 1.30) | 3.16 (3.08 to 3.23) |
| Two servers, with a lease | 0.76 (0.75 to 0.92) | 1.75 (1.72 to 1.79) | 1.08 (1.04 to 1.30) | 2.78 (2.58 to 3.17) |

The client is on arm64:

| | p50, without | p50, with a guard | p99, without | p99, with a guard |
| :--- | ---: | ---: | ---: | ---: |
| HTTP/1.1, `TaskScope` | 0.25 (0.25 to 0.26) | 0.56 (0.55 to 0.61) | 0.37 (0.34 to 0.38) | 0.80 (0.79 to 0.90) |
| HTTP/1.1, `ContextLeaseScope` | 0.25 (0.25 to 0.26) | 0.57 (0.53 to 0.58) | 0.37 (0.34 to 0.38) | 0.79 (0.77 to 0.81) |
| HTTP/2 | 0.29 (0.29 to 0.30) | 0.80 (0.77 to 0.81) | 0.42 (0.40 to 0.43) | 1.11 (1.08 to 1.14) |
| gRPC, unary | 0.31 (0.31 to 0.32) | 0.90 (0.88 to 0.95) | 0.44 (0.41 to 0.47) | 1.41 (1.36 to 1.46) |
| gRPC, stream | 0.23 (0.22 to 0.25) | 0.51 (0.50 to 0.52) | 0.51 (0.49 to 0.57) | 1.15 (1.13 to 1.19) |
| Opaque TCP | 0.18 (0.17 to 0.19) | 0.31 (0.30 to 0.33) | 0.27 (0.26 to 0.30) | 0.49 (0.46 to 0.51) |
| HTTPS, `Intercept` | 0.26 (0.25 to 0.29) | 0.35 (0.34 to 0.39) | 0.38 (0.36 to 0.43) | 0.53 (0.51 to 0.58) |
| HTTPS, `Originate` | 0.26 (0.25 to 0.29) | 0.35 (0.34 to 0.37) | 0.38 (0.36 to 0.43) | 0.52 (0.50 to 0.56) |
| DNS | 0.18 (0.17 to 0.20) | 0.30 (0.29 to 0.34) | 0.27 (0.25 to 0.32) | 0.46 (0.43 to 0.54) |
| Two servers | 0.50 (0.49 to 0.52) | 1.07 (1.03 to 1.13) | 0.70 (0.65 to 0.74) | 2.00 (1.69 to 2.23) |
| Two servers, with a lease | 0.50 (0.49 to 0.52) | 1.10 (1.06 to 1.11) | 0.70 (0.65 to 0.74) | 1.99 (1.83 to 2.04) |

These are the maximum rates in requests or messages each second. All runs are within 9 % of the median.

| | amd64, without | amd64, with a guard | arm64, without | arm64, with a guard |
| :--- | ---: | ---: | ---: | ---: |
| HTTP/1.1 | 35,484 | 13,349 | 53,791 | 17,550 |
| HTTP/1.1, `TaskScope` | 35,484 | 12,540 | 53,791 | 15,857 |
| HTTP/1.1, `ContextLeaseScope` | 35,484 | 12,931 | 53,791 | 15,855 |
| HTTP/2 | 30,421 | 9,425 | 43,077 | 12,028 |
| gRPC, unary | 47,513 | 8,586 | 59,109 | 11,028 |
| gRPC, stream | 84,262 | 41,651 | 137,756 | 58,821 |
| Opaque TCP | 85,253 | 30,486 | 101,499 | 37,979 |
| HTTPS, `Intercept` | 33,690 | 12,798 | 50,291 | 35,263 |
| HTTPS, `Originate` | 33,690 | 13,225 | 50,291 | 35,444 |
| DNS | 36,956 | 16,297 | 38,201 | 33,038 |
| Two servers | 18,028 | 6,126 | 20,598 | 7,048 |
| Two servers, with a lease | 18,028 | 5,820 | 20,598 | 6,587 |

These are the maximum rates of uploads of 16 MiB on 8 connections, in MB/s:

| | amd64, without | amd64, with a guard | arm64, without | arm64, with a guard |
| :--- | ---: | ---: | ---: | ---: |
| HTTP/2 | 981 (978 to 987) | 555 (517 to 562) | 2,470 (2,345 to 2,607) | 622 (612 to 636) |
| Opaque TCP | 990 (983 to 992) | 987 (980 to 987) | 2,698 (2,693 to 2,710) | 1,277 (1,245 to 1,297) |
| HTTPS, `Intercept` | 987 (985 to 990) | 768 (760 to 773) | 2,339 (2,265 to 2,387) | 2,265 (2,248 to 2,295) |
| HTTPS, `Originate` | 987 (985 to 990) | 983 (978 to 988) | 2,339 (2,265 to 2,387) | 2,307 (2,275 to 2,342) |

Without a policy, the median latency of these protocols increases by 0.01 to 0.04 ms, and the maximum rates decrease by 2 to 9 %.

### New connections between two nodes

The client opens a new connection for each HTTP request, with the header `Connection: close`. The proxy at the server then closes its connection to the application first, and the port of this connection stays in the state `TIME_WAIT`. With `agent.reuseTimeWaitPorts`, a new connection can use this port again after one second. [New connections of a pod](limits.md#new-connections-of-a-pod) has the reason for this setting.

The table shows its effect on pods with a guard. Without the setting, these pods have the value 0 for `net.ipv4.tcp_tw_reuse`, which is the default of GKE. The values are the median of 5 runs, at a different time of day than the tables above.

| | amd64, without | amd64, with the setting | arm64, without | arm64, with the setting |
| :--- | ---: | ---: | ---: | ---: |
| 200 connections/s, p50 | 2.00 ms (1.62 to 2.16) | 1.96 ms (1.93 to 2.36) | 1.11 ms (0.96 to 1.18) | 1.10 ms (1.07 to 1.40) |
| 200 connections/s, p99 | 2.69 ms (2.32 to 3.02) | 2.78 ms (2.62 to 3.27) | 1.53 ms (1.41 to 1.68) | 1.48 ms (1.43 to 2.32) |
| 1 client, connections/s | 645 (602 to 722) | 638 (510 to 673) | 1,178 (1,165 to 1,182) | 1,221 (996 to 1,250) |
| 64 clients, connections/s | 1,169 (1,107 to 1,228) | 3,884 (3,579 to 4,072) | 1,087 (939 to 1,109) | 5,573 (5,310 to 5,892) |
| 64 open connections, requests/s | 12,112 (11,948 to 12,754) | 12,140 (11,220 to 12,591) | 16,880 (16,387 to 17,369) | 16,326 (15,538 to 16,996) |

Without Rhodamine, the latency at 200 connections/s was 0.94 ms (p50) from amd64 and 0.63 ms from arm64. The maximum with 64 clients was 6,086 and 2,572 connections/s. The reason for the low maximum from arm64 is not known.

A second test opened 800 connections each second for 2 minutes, in 3 runs:

| Closes first | Client | Failed, without | Failed, with the setting |
| :--- | :--- | ---: | ---: |
| The proxy at the server | amd64 | 15,065 to 18,900 | 0 |
| The proxy at the server | arm64 | 15,308 to 22,516 | 0 |
| The client, with connections to two servers in turn | amd64 | 9,147 to 12,898 | 0 |

A run has 96,000 connections. Without the setting, the failures started after 30 to 50 seconds, when all ports were in use. The connections were also slow then, so the client opened only 65,000 to 79,000 of them.

The next table has the CPU time of the proxy at the server for each new connection, in µs. Without the setting, the time increases with the number of ports in use, because the kernel searches for a free one.

| | amd64, without | amd64, with the setting | arm64, without | arm64, with the setting |
| :--- | ---: | ---: | ---: | ---: |
| 200 connections/s | 607 (536 to 735) | 678 (601 to 822) | 608 (519 to 678) | 607 (577 to 867) |
| 800 connections/s | 5,086 (4,925 to 5,202) | 514 (492 to 548) | 5,191 (4,671 to 5,277) | 493 (458 to 551) |
| Maximum rate, 64 clients | 2,794 (2,497 to 2,918) | 510 (502 to 536) | 3,154 (3,107 to 3,717) | 457 (439 to 478) |

## CPU and memory

These are the CPU time in millicores (m) and the memory of each container during the test between two nodes with HTTP/1.1. The row for the server side has the higher value of the two clients.

| | No traffic | 1,000 requests/s | Maximum request rate | Maximum upload |
| :--- | ---: | ---: | ---: | ---: |
| `wire`, amd64, client side | 0.3 m, 1.5 MiB | 205 m, 4.5 MiB | 2,195 m, 14 MiB | 2,130 m, 74 MiB |
| `wire`, arm64, client side | 0.1 m, 1.5 MiB | 70 m, 3.7 MiB | 1,165 m, 13 MiB | 653 m, 77 MiB |
| `wire`, amd64, server side | 0.3 m, 1.5 MiB | 209 m, 3.9 MiB | 2,606 m, 12 MiB | 2,775 m, 48 MiB |
| `agent` | less than 2 m | less than 2 m | less than 2 m | less than 3 m |
| `controller`, each replica | less than 3 m | less than 4 m | less than 4 m | less than 6 m |

The agent uses 33 to 81 MiB, with the highest values in the first minutes after its start. With `TaskScope`, it also works for each new connection. It used 162 m during 1,100 new connections/s from amd64. Each replica of the controller uses 15 to 18 MiB. The cluster had 3 nodes and 3 pods with a policy. [Large cluster](#large-cluster) has the values of these two components for 103 nodes.

To estimate the CPU of the proxy, multiply the request rate of a node by the time for each request. This table has the times at the maximum rate, in µs:

| | Client side, amd64 | Client side, arm64 | Server side, amd64 |
| :--- | ---: | ---: | ---: |
| HTTP/1.1 | 163 (161 to 170) | 67 (66 to 67) | 160 (159 to 165) |
| HTTP/1.1, `TaskScope` | 180 (178 to 186) | 72 (71 to 73) | 177 (172 to 181) |
| HTTP/1.1, `ContextLeaseScope` | 167 (167 to 171) | 69 (68 to 70) | 169 (167 to 175) |
| HTTP/2 | 257 (251 to 280) | 113 (112 to 116) | 242 (222 to 245) |
| gRPC, unary | 273 (271 to 293) | 127 (124 to 129) | 253 (248 to 268) |
| gRPC, stream | 14 (14 to 14) | 7 (7 to 7) | 14 (14 to 14) |
| Opaque TCP | 68 (66 to 68) | 31 (30 to 31) | 66 (65 to 67) |
| HTTPS, `Intercept` | 189 (187 to 193) | 63 (62 to 64) |  |
| HTTPS, `Originate` | 181 (179 to 184) | 61 (61 to 62) |  |
| Two servers | 352 (347 to 369) | 147 (145 to 148) | 356 (351 to 377) |
| Two servers, with a lease | 361 (359 to 371) | 151 (149 to 153) | 377 (368 to 386) |
| DNS | 142 (141 to 145) | 60 (59 to 60) |  |

The highest memory of `wire` in these tests was 101 MiB, during uploads with `Originate`. The memory for connections stays for later connections, so `wire` can use 40 MiB with a low rate after a test with a high one.

## Installation and upgrade

This test shows the effect on pods that have no policy. It used 5 runs in a kind cluster with 3 nodes, on the virtual machine with the Apple M4 Pro. During each step, two clients sent an HTTP request each 0.1 s, and two others sent a ping each 0.05 s.

| | Install | Upgrade | Uninstall |
| :--- | ---: | ---: | ---: |
| Duration of the Helm command | 8.9 s | 10.3 s | 7.1 s |
| Lost pings | 0 of 2,861 | 0 of 3,056 | 0 of 2,411 |
| Failed HTTP requests | 0 of 1,356 | 0 of 1,462 | 0 of 1,161 |
| Longest time between two answers | 0.16 s | 0.13 s | 0.14 s |

Without Rhodamine, the longest time between two answers was 0.12 s. The upgrade changed the settings of the DaemonSet and restarted its pods, but it did not change the images.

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

An upgrade from 0.4.0-beta.1 to 0.5.0 needs a longer time without the proxy. This test had an open connection and a pod in `TaskScope`. In 4 runs, each with an upgrade, a rollback, and a second upgrade, the Helm command needed 48 to 50 s. The longest time without an HTTP answer was 3.1 to 4.2 s, and without a DNS answer 2.9 to 3.6 s.

Two more versions had a longer value in the map `labels` or in the map `flows`. In 3 upgrades to each, with an open connection, the longest time without an HTTP answer was 2.6 s.

In all these runs, and in the [upgrades that failed](operations/upgrade.md#if-an-upgrade-fails), none of the 1.7 million attempts to send data to a prohibited destination was successful. No packet with data went to it, and no pod lost its label. A pod without a policy had no failed request, and its longest time between two answers was 0.1 s.

## New nodes

This test shows the time that Rhodamine adds to the start of a node. A Deployment with a policy had pending pods, and the cluster autoscaler of GKE made an `e2-standard-4` spot node for them. The node pool had the [taint for new nodes](installation.md#taint-for-new-nodes). The node pulled all images from a registry in the same region.

The times start when the `Node` object appears. They are the median of 3 runs without Rhodamine and of 5 runs with it.

| | Without Rhodamine | With Rhodamine |
| :--- | ---: | ---: |
| The node is ready | 5 s (4 to 7) | 5 s (4 to 6) |
| The agent runs | | 9 s (8 to 10) |
| The node accepts the pods | 4 s (2 to 4) | 16 s (14 to 18) |
| The wire proxy runs | | 23 s (22 to 27) |
| All processes of the pods run | 21 s (19 to 26) | 29 s (27 to 30) |

A pod on a new node thus starts about 7 seconds later. The agent has a connection only after two slow steps: the download of its image, and the start of the DNS on the new node. From the creation of the pods to their start, the time was 58 s without Rhodamine and 66 s with it.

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

* Requests through two proxies with HTTPS, thus with a policy for the client and for the server
* The protocols Kafka and NATS, and requests through an enforcer
* A server on arm64 in the test between two nodes

## Repeat the measurements

The benchmarks of the programs and of the envelopes are Go benchmarks. The first one needs root:

```sh
hack/linux.sh go test -exec sudo -run '^$' -bench Programs -count 7 ./pkg/datapath
hack/linux.sh go test -run '^$' -bench SignAndVerify -count 7 ./pkg/lattice
```

Some tests are not in the repository: the times of system calls, the Geneve option, rules from DNS answers, the copy of shared memory, Unix sockets, and guards for volumes.

`BenchmarkSignAndVerify` also contains the time to load a public key. The table in [Envelopes](#envelopes) comes from a program that calls the same functions 20,000 times, and measures the two operations separately.

[Testing](contributing/testing.md#wire-proxy) has the command for the benchmark of the wire proxy. The programs for [new connections](#new-connections), for [pods in a sandbox](#pods-in-a-sandbox), and for the path between two nodes are not in the repository. For the path, use an HTTP load generator that sends at a constant rate. Examine `rhodamine_wire_http_requests_total` on both nodes to make sure that the requests used the proxies.
