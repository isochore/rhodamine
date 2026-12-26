# Testing

[CONTRIBUTING.md](../../CONTRIBUTING.md#check-your-change) has the checks that each pull request needs. This document describes the tests that need root, a different kernel, or a cluster, and tells you which test to write.

| Test | Command | Needs | Time |
| :--- | :--- | :--- | :--- |
| [Unit tests](#unit-tests) | `go test -race ./...` and `cargo test` | Go, Rust | 1 minute for each, after the first build |
| [Tests with the real kernel](#tests-with-the-real-kernel) | `hack/linux.sh hack/test-root.sh` | Linux, root, Go, Rust, `jq`, `btrfs-progs` | Some minutes |
| [Envoy](#envoy) | `hack/linux.sh test/envoy/run.sh` | Linux, Docker, `wasm32-wasip1`, `jq` | Some minutes for the first build |
| [Kernel matrix](#kernel-matrix) | `hack/linux.sh test/vmtest/run.sh` | Linux, Docker, QEMU, `cpio` | 4 starts for each kernel. With KVM in a virtual machine, a start needs 4 to 13 minutes. |
| [Cluster](#tests-in-a-cluster) | `make kind-up kind-load e2e` | Linux, Docker, Go, Helm | 5 minutes, after the first build of the images |

The virtual machine of `hack/linux.sh` has all of these tools except Helm. The `Makefile` has a target for each test, and `make help` shows them. The workflow `CI` runs them all for each pull request, but the kernel matrix only on amd64.

## Unit tests

`go test ./...` skips each test that needs root, and on macOS it doesn't compile the packages for Linux. `cargo test` on macOS doesn't compile the modules for Linux. A result on macOS thus says nothing about the agent, the datapath, and most of the wire proxy.

The tests of `pkg/controller` and `api/v1alpha1` use the API server of [envtest](https://book.kubebuilder.io/reference/envtest). The first run downloads it. To run the controller with a different version, set `ENVTEST_K8S_VERSION`:

```sh
ENVTEST_K8S_VERSION=v1.36.0 go test ./pkg/controller
```

### Shared vectors

The lattice exists in Go, Rust, and C. The tests of all three read the files in `test/vectors`, so a difference between two languages fails a test. Property tests in `pkg/lattice` and `crates/lattice/tests/laws.rs` also examine the laws of the lattice with random labels. The C code runs in the kernel, so its test `TestLabelVectors` is in `pkg/datapath` and needs root.

## Tests with the real kernel

These tests load the real eBPF programs. `hack/test-root.sh` compiles the wire proxy, and then runs the tests of the datapath, of the agent, and of the wire proxy:

```sh
hack/linux.sh hack/test-root.sh
```

Each test makes its own cgroups, network namespaces, and pin directory, and processes that act as pods. It doesn't disturb an agent on the same machine. If that agent has the option `--sandboxes`, stop it, because it also stops the runtimes of the sandboxes in the tests. For the same reason, run the tests of `pkg/datapath` and `pkg/agent` one after the other, for example with `-p 1`. `TestGuestRedirect` fails while the chart is installed, because its eBPF programs also act on the packets of this test.

### Agent and datapath

To run one test, use `go test`. `-exec sudo` compiles the tests as your user, and only runs them as root:

```sh
hack/linux.sh go test -exec sudo -v -run TestGuardOnRawSocket ./pkg/datapath
```

Without root, these tests are skipped, and `go test` shows `ok`. Use `-v` if you aren't sure that a test ran. `hack/test-root.sh` fails if one of them is skipped. `TestWire` in `pkg/agent` also needs the path of the wire proxy, in the flag `-wire`.

### Wire proxy

The integration tests in `crates/wire/tests/proxy` run the proxy with clients and servers in network namespaces. They have the attribute `ignore`, because they need root. A small Go program in `crates/wire/tests/node` loads the datapath for them.

Some tests add an interface and routes to the network namespace in which the proxy runs. Give each run its own namespace with `unshare`, because two runs in one namespace disturb each other. To run one test, do these steps in a shell on Linux, for example `hack/linux.sh bash`:

```sh
go build -o /dev/null ./crates/wire/tests/node
cargo test -p wire --test proxy --no-run
sudo -E unshare -n sh -c 'ip link set lo up &&
  cargo test -p wire --test proxy -- --ignored drain_waits_for_open_requests'
```

The first two commands compile as your user, and download the modules, because the new namespace has no network. `sudo -E` keeps `HOME`, and `CARGO_TARGET_DIR` from `hack/linux.sh`, so that the last command finds the results.

Two of these tests are benchmarks, and `hack/test-root.sh` skips them. The first one measures requests and throughput without a proxy, with one, and with two. The second one measures requests with a JSON body through guards with a `credential` and `jsonFields`:

```sh
cargo test --release -p wire --test proxy --no-run
sudo -E unshare -n sh -c 'ip link set lo up &&
  cargo test --release -p wire --test proxy -- --ignored --nocapture benchmark'
```

The environment variable `SANDBOX=1` runs the same tests with the applications behind the [border of a sandbox](../internals/datapath-flows.md#border-of-a-sandbox). `hack/test-root.sh` runs them one time with it and one time without it. The tests for processes are not possible in a sandbox.

## Envoy

`test/envoy/run.sh` compiles the filter, starts Envoy in a container, and sends requests through the filter and through the enforcer. The Go tests have the build tag `envoy`, so `go test ./...` doesn't include them. The script gives its arguments to `go test`:

```sh
hack/linux.sh test/envoy/run.sh -v
```

## Kernel matrix

The verifier and the hooks are different in each version of Linux. `test/vmtest/run.sh` starts Linux 5.15, 6.1, 6.6, and 6.12 in QEMU and runs the tests of `pkg/datapath` there. It starts each kernel four times. Two of them have no BPF LSM, because this selects a different type of program for the process hooks. Two of them have the preemption mode `full`, because the kernel can then [skip programs](../internals/datapath-flows.md#programs-that-the-kernel-can-skip).

```sh
hack/linux.sh test/vmtest/run.sh                                            # all kernels
hack/linux.sh test/vmtest/run.sh -r TestProbe 6.12                          # one test on one kernel
hack/linux.sh test/vmtest/run.sh -p 'lsm=capability,bpf preempt=full' 6.12  # one start of one kernel
hack/linux.sh test/vmtest/run.sh 6.1/amd64                                  # one kernel on a different architecture
```

The CI has one job for each start.

The last lines are the summary:

```text
== Linux 6.12 arm64 lsm=capability: PASS, 1 passed, 0 failed, 0 skipped
== Linux 6.12 arm64 lsm=capability preempt=full: PASS, 1 passed, 0 failed, 0 skipped
== Linux 6.12 arm64 lsm=capability,bpf: PASS, 1 passed, 0 failed, 0 skipped
== Linux 6.12 arm64 lsm=capability,bpf preempt=full: PASS, 1 passed, 0 failed, 0 skipped
```

The script uses KVM for the architecture of your machine, and emulates the other one. Without an architecture, Linux 5.15 runs on amd64, because Rhodamine needs Linux 5.18 on arm64. On an ARM machine, it is thus slow, and all other kernels use KVM. The images come from `quay.io/lvh-images/kernel-images` with fixed digests, and stay in `~/.cache/rhodamine-vmtest`.

Run the matrix after each change in `bpf/` or in the loader. A skipped test is correct only if the kernel doesn't have the feature. Examine the number of skipped tests if it increases.

The kernels of the matrix have no TUN devices, so the tests of a sandbox with a tap device run only on the kernel of the machine.

A label must not depend on a tracing program that is not a process hook. If you add such a program, add the test of its function to `TestWithoutTracingPrograms`, which runs tests without these programs.

## Tests in a cluster

These targets make a cluster with two nodes in Docker, and run the tests of `test/e2e` in it:

```sh
make kind-up      # with the default CNI of kind, or for example CNI=cilium
make kind-load    # builds the images and copies them to the nodes
make e2e          # with the same CNI as kind-up
make kind-down
```

The nodes use the kernel of the machine, so the cluster runs on Linux or in the virtual machine. `make e2e` needs Helm on your machine. It installs the chart in the namespace `rhodamine-system`, and removes the release at the end.

The kubeconfig of the cluster is `_output/kubeconfig`. The targets don't change `~/.kube/config`. To run one test, use `go test`:

```sh
KUBECONFIG=$PWD/_output/kubeconfig go test -count=1 -tags e2e -v -run TestService ./test/e2e
```

`TestModelAPIs` applies the policies from the guide [APIs of language models](../guides/model-apis.md), so run it after each change of this guide. A server in the cluster has the name and an address of each provider, through `externalIPs` of a Service. The test sends no request to a provider.

`TestAgentSandbox` does the same with the guide [Agent Sandbox](../guides/agent-sandbox.md), and installs the release that the guide names. It needs the internet and a `RUNTIME_CLASS`.

To use a different version of Kubernetes, set `NODE_IMAGE` for `hack/kind.sh up`. The CI also runs the tests on 1.29, the oldest version that the chart accepts:

```sh
hack/linux.sh env NODE_IMAGE=kindest/node:v1.29.14 hack/kind.sh up
```

`CNI` selects the network of the cluster:

| `CNI` | Network | Label option |
| :--- | :--- | :--- |
| `default` | The default CNI of kind, without tunnels | No |
| `cilium` | Cilium with Geneve | Yes |
| `antrea` | Antrea, with Open vSwitch and Geneve | Yes |
| `ovn-kubernetes` | OVN-Kubernetes, with Open vSwitch and Geneve, and without `kube-proxy` | Yes |
| `calico`, `flannel` | Calico or Flannel with VXLAN | No |

`RUNTIME_CLASS=gvisor` adds [gVisor](https://gvisor.dev) to the nodes, and runs the pods of the tests in it. The tests then set `agent.sandboxes`. Use it for all targets, for example with `export`:

```sh
make kind-up kind-load e2e RUNTIME_CLASS=gvisor
```

For Kata Containers, use a machine with KVM and a cluster in which the runtime class exists. Stop the [time service of the guest](../limits.md#limits-with-agentsandboxes), because the tests compare the labels. The CI doesn't run these tests:

```sh
RUNTIME_CLASS=kata-qemu REGISTRY=registry.example/rhodamine VERSION=devel \
  go test -count=1 -tags e2e -v ./test/e2e
```

For a network with the label option, `make e2e` adds `HELM_ARGS='--set agent.geneve=true'`. Add it also to `go test`. `MTU=1450 hack/kind.sh up antrea` replaces the MTU of the pods, for example to see the effect of a value that is too high.

`test/gke/cluster.sh` makes a private cluster on GKE for the same tests. It costs money, so delete it when you finish. `PROJECT` is the ID of your Google Cloud project:

```sh
PROJECT=my-project test/gke/cluster.sh up
PROJECT=my-project test/gke/cluster.sh tunnel   # access to the API server, until you stop it
PROJECT=my-project test/gke/cluster.sh down
```

`up` also makes an image registry, and shows the kubeconfig of the cluster. Push the images there, and set `KUBECONFIG`, `REGISTRY`, and `VERSION` for `go test`.

To run the tests in GKE Sandbox, add nodes with gVisor. The tests use the nodes that the runtime class selects:

```sh
gcloud container node-pools create sandbox --cluster=rhodamine-e2e --zone=asia-northeast1-b \
  --machine-type=e2-standard-4 --num-nodes=2 --image-type=cos_containerd --sandbox=type=gvisor --spot
RUNTIME_CLASS=gvisor go test -count=1 -tags e2e -v ./test/e2e
```

## Tests for a bypass

An attacker in a pod tries to avoid the hooks. For each of these methods, a test must show that the guard still applies:

| Method | Test |
| :--- | :--- |
| Raw sockets and unusual socket types | `TestGuardOnRawSocket`, `TestInvisibleFamilies` |
| Data in ICMP errors and in answers of the kernel | `TestICMPError`, `TestAnswerToForgedSource` |
| IPv4 addresses in IPv6 sockets | `TestGuardOnConnect`, `TestRedirect` |
| A connection that is open before the label increases | `TestGuardOnOpenSocket`, `stricter_policy_applies_to_open_connections` |
| Data in the headers of a packet | `TestHeaders`, `TestTaskScopeHeaders` |
| Data that changes after the check, through shared memory of a packet | `TestSharedPages`, `TestPagesThatWait`, `TestPagesInOtherPacket` |
| A second connection or a listener on an accepted socket | `TestReusedSocket` |
| Child cgroups | `TestCgroupLevels` |
| A pod with the annotation of a mirror pod | `TestMirrorPod` |
| A Unix socket in a shared volume | `TestUnixSocket`, `TestUnixSocketAnswer`, `TestUnixSocketLateLabel`, `TestUnixSocketWaitingReader`, `TestUnixSocketWithFile`, `TestUnixSocketUnregistered`, `TestUnixSocketWithoutConnections`, `TestUnixSocketWithSkippedPrograms` |
| A key of the kernel: by its number, by the name of its keyring, or in a user keyring | `TestKeysOfPods`, `TestUserKeyring`, `TestKeysBeforePolicy`, `TestKeysOfNode`, `TestFullKeys`, `TestKeyRequest` |
| Data over the bounds in a volume with a guard | `TestVolumeGuard`, `TestVolumeLimit`, `TestVolumeLimitAfterMapping`, `TestVolumeLimitAfterPipe`, `TestVolumeLimitWithHighLabel`, `TestVolumeLimitForAllData`, `TestSetLimits`, `TestVolumeFileFromOtherProcess`, `TestVolumeFileFromOtherPod`, `TestUnixSocketBeforeVolumeGuard`, `TestPodWithoutVolumeGuard`, `guard_of_a_volume_refuses_data` |
| A second volume with the name of a PersistentVolume | `TestPodLabels`, `TestVolumeLabel` |
| A different image in the pod of a declassifier | `TestNewContainerOfDeclassifier`, `TestImageHistory`, `TestAttestationEnds`, `declassifier_lowers_the_label` |
| Forged and replayed envelopes | `envelope_is_valid_one_time_and_for_one_request`, `http_removes_reserved_headers_and_carries_labels` |
| Data in the names of DNS queries | `dns_answers_give_rules_and_labels` |
| Traffic while the agent restarts, and an upgrade after a rollback | `TestRestart`, `TestMigration`, `TestLoadAfterRollback`, `TestRestartWithGuests`, `TestGuestAfterRollback` |
| Frames of a sandbox with false headers or addresses, and its fragments | `TestGuestFrames`, `TestGuestSource`, `TestGuestFragments` |
| Frames for a sandbox with a false source, or for its loopback address | `TestReflection`, `TestFalseNodeClient`, `TestLoopbackOfGuest` |
| Events without an end from the processes of a pod, or more addresses than the border has space for | `TestShareOfRuntimes`, `TestOneRuntimeInEachCall`, `TestSizeOfBorder` |
| Traffic of a sandbox before its border, or after the end of the border | `TestStoppedRuntime`, `TestContinuedRuntime`, `TestThreadsOfRuntime`, `TestEndOfProcessInSandbox`, `TestRuntimeAfterAgent`, `TestPodWithoutBorder`, `TestEndOfBorder` |
| Frames for the wire proxy at the packet socket of a sandbox | `TestPacketSocketFilter`, `TestPacketSocketQueue`, `TestGuestSteering` |
| Marks of the border on the frames of a different pod | `TestMarkOfSender` |
| The network namespace of a different sandbox | `TestGuestIdentity`, `TestReusedNetns`, `TestEndOfSandbox` |
| `AF_VSOCK` between a virtual machine and the node | `TestVsock` |

If you find a new method, don't open a public issue. Follow [SECURITY.md](../../SECURITY.md).

## Security checks of the repository

These checks run on GitHub, in addition to the tests:

| Check | When | What it finds |
| :--- | :--- | :--- |
| Job `Workflows` of `CI`, `make lint-workflows` | Each pull request | Faults in the workflows, with [zizmor](https://docs.zizmor.sh) |
| Job `New dependencies` of `CI` | Each pull request | A new dependency with a known vulnerability |
| [CodeQL](https://codeql.github.com) | Each pull request and each week | Faults in Go, Rust, C, Python, and JavaScript |
| Workflow `Vulnerabilities`, `make vulnerabilities` | Each day | Known vulnerabilities in the dependencies, and in the images of the last release |
| Workflow `Scorecard` | Each change of `main` | Missing protections of the repository, with [OpenSSF Scorecard](https://scorecard.dev) |
| Dependabot | Each week, and for each new vulnerability | Old dependencies |
| Secret scanning | Each push | Keys and tokens. GitHub rejects the push. |

GitHub accepts an action in a workflow only from the list of the repository and with the full hash of its commit. To use an action from a new owner, ask a maintainer to add it to this list.

## Write a test

Write one focused test for each behavior that can break. A correction needs a test that fails without it: remove the correction, and make sure that the test fails for the correct reason.

* Use the lowest level that shows the fault. If the fault is in the compilation of a policy, a table test in `pkg/policy` is sufficient. If it is in the order of two hooks, the test needs a kernel.
* Use the real component in place of a mock: the API server of envtest, the eBPF programs, or a real client of the protocol.
* Don't repeat the implementation in the test. Write the expected result as a constant.
* Wait for a condition and not for a time. A test that needs a sleep or a second try hides a fault.
* Skip a test only if the kernel doesn't have the feature. Write the reason in the call of `t.Skip`.
* For input that an attacker controls, add the cases that are not valid: too long, incomplete, and with a wrong type.

If you change the behavior of the lattice, the envelopes, or the conditions of a guard, change `test/vectors` first. Then correct each language until its tests pass.
