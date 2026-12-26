# Development

This document describes where the code is, how to change each part, and how to examine the programs in the kernel. [CONTRIBUTING.md](../../CONTRIBUTING.md) has the tools that you need and the checks before a pull request. [Architecture](../concepts/architecture.md) describes how the components work together.

## Layout of the repository

| Path | Content |
| :--- | :--- |
| `docs/concepts`, `docs/internals` | The model, the design and its [reasons](../internals/design-decisions.md), the memory layouts, and the wire formats |
| `api/v1alpha1` | Kubernetes API types |
| `api/proto/v1alpha1` | Protobuf messages between the components (`config.proto`), and the envelope of a label (`flow.proto`) |
| `bpf` | eBPF programs in C. `abi.h` has the layouts that C, Go, and Rust share. |
| `cmd` | Main packages of `agent`, `controller`, `enforcer`, and `rhodaminectl` |
| `pkg/agent` | Registers pods, and connects the controller, the kernel, and the wire proxy |
| `pkg/cli` | Commands of `rhodaminectl` |
| `pkg/configstream` | Client for the stream of the controller. The agent and the enforcer use it. |
| `pkg/controller` | Compiles policies for the nodes, and keeps the keys |
| `pkg/datapath` | Loads the eBPF programs, and reads and writes their maps |
| `pkg/enforcer` | Service for Envoy, with Cedar and Rego policies |
| `pkg/lattice`, `crates/lattice` | Labels, envelopes, and their verification, in Go and in Rust |
| `pkg/policy` | Compiler and lint checks for policies, without access to a cluster |
| `crates/wire` | Wire proxy |
| `crates/envoy-filter` | WebAssembly filter for Envoy |
| `sdk` | Lease libraries for Go, Python, and Rust |
| `deploy/helm/rhodamine` | Helm chart and CustomResourceDefinitions |
| `Makefile`, `hack` | Targets for each check, and their scripts: the virtual machine for macOS, and the local cluster |
| `Dockerfile`, `docker-bake.hcl` | Images of the components |
| `.github/workflows` | Checks of a pull request, and the [release](release.md) |
| `website` | [Website](#website) with the content of `docs` |
| `test` | Test vectors, kernel matrix, Envoy test, cluster tests in `test/e2e`, and GKE environment. See [Testing](testing.md). |

## Virtual machine

On macOS, `hack/linux.sh` runs a command in the virtual machine of `hack/lima.yaml`. It's Ubuntu 24.04 with 8 CPUs, 12 GiB of memory, and a disk of 100 GiB. It has Docker, clang, QEMU, bpftool, Go, and Rust. The repository is mounted at the same path as on macOS, so you can edit files on either side.

Open a shell in the repository:

```sh
hack/linux.sh bash
```

The script sets `CARGO_TARGET_DIR` to `~/target` on the disk of the virtual machine, if you don't set it. The mounted directory is slower, and its files in `target` come from a different platform:

```sh
hack/linux.sh cargo test -p wire
```

The virtual machine uses nested virtualization, so that the [kernel matrix](testing.md#kernel-matrix) can use KVM. This needs macOS 15 and an M3 processor or later. On an older Mac, Lima doesn't start the virtual machine. Make it once without this setting:

```sh
limactl start --name rhodamine-dev --set '.nestedVirtualization = false' \
  --set ".param.repo = \"$PWD\"" hack/lima.yaml
```

To use a second virtual machine, set `VM`, for example `VM=rhodamine-test hack/linux.sh uname -r`. Delete one with `limactl delete --force rhodamine-dev`.

## Change the eBPF programs

The compiled programs are in the repository, so the other parts build without clang. After a change in `bpf/`, compile them again and commit the new files in `pkg/datapath`:

```sh
hack/linux.sh go generate ./pkg/datapath
```

`bpf2go` writes the object files and the Go types for the structures in `abi.h`. One object operates on all kernels and on amd64 and arm64, because CO-RE finds the offsets of the kernel fields at load time.

`bpf/vmlinux.h` is short and written by hand. It has only the kernel types and fields that the programs read. Add a field there when a program needs it, and make sure that all supported kernels have it.

`Probe` in `pkg/datapath/probe.go` finds the features of the running kernel, and the loader attaches only the programs that the kernel supports. If a program needs a newer kernel, add its feature there.

A program must pass the verifier of each kernel that has its features, from 5.15. The verifiers are different: a program can pass on 6.12 and fail on 5.15. Run the [kernel matrix](testing.md#kernel-matrix) for each change in `bpf/`.

If two programs each write a value and then read the value of the other one, call `full_barrier` between the two steps. On arm64, an atomic operation has no memory order if the program does not use its result.

### Change a map

The maps stay in the kernel during an upgrade, and the new agent copies the entries if the size of a value changed. `newMapCopy` in `pkg/datapath/copy.go` gives these rules:

* Put new data into a new map if a release has the present layout. An agent of this release can't read a value with a new field after a rollback. If `TestReleasedLayouts` fails, use a new map, or write in [Upgrade](../operations/upgrade.md#roll-back) that no rollback is possible.
* Add a field only at the end of a value. If the size of the key or the type of the map changes, `newMapCopy` returns an error, and the agent does not start. Such a change needs a new conversion there.
* Don't replace an entry of a hash map if a program must always find it. The kernel adds the new element and then removes the old one, and a different arm64 CPU can see the removal first. Change the entry in place with a program, as `change_pod` does, or use a trie.
* If the value has a new label, add its position to `labelOffsets`. The copy joins these labels while the old programs still write to the old map.
* If the wire proxy opens the map, add it to `wireMaps`.
* If no attached program uses a map, it is empty after each start of the agent. See [Maps that no program used](../internals/datapath-flows.md#maps-that-no-program-used).
* If the field is in `struct pod_label`, add it also to `podLabel` in `pkg/datapath/label.go`. The build fails if the sizes are different.
* Change the Rust layout in `crates/wire/src/maps.rs`. The test `layouts_match_abi_h` compares it with `abi.h`:

  ```sh
  hack/linux.sh cargo test -p wire layouts_match_abi_h
  ```

A change of a map layout has an effect on operators. Write it in the description of the pull request, because the [release notes](release.md) must name it.

## Change an API type

Edit the types in `api/v1alpha1`. Then generate the deep copy functions, the CustomResourceDefinitions in the chart, and `docs/reference/api.md`:

```sh
go generate ./api/...
```

A comment on a field becomes its description in `kubectl explain` and in the reference. Put a validation that needs two fields in a CEL rule (`+kubebuilder:validation:XValidation`), so that the API server rejects the object. Checks that need more than one object are in `pkg/policy`.

A new field has an effect only after `pkg/policy` compiles it into a message for the nodes. If an old agent ignores the field, its guard is weaker. `docs/operations/upgrade.md` tells operators when they can use a new field.

## Change a protobuf message

Edit `api/proto/v1alpha1`, and generate the Go code:

```sh
make generate
```

`make verify` compares the messages with the last release, and fails for a change that a component with a different version can't read. It uses the last tag `v*`, and compares nothing if there is no such tag.

Rust has no generated files in the repository. The build scripts of `crates/lattice` and `crates/wire` compile the same `.proto` files, and don't need `protoc`.

Components with different versions run together during an upgrade. Don't change the number or the type of a field, and don't use a number again. `flow.proto` has the envelope that other nodes and other languages read, so its change needs a new version of the envelope.

## Change the lattice

`pkg/lattice` (Go), `crates/lattice` (Rust), and `bpf/label.h` (C) have the same operations. The files in `test/vectors` have inputs and expected results that all of them must agree with. The file `sink.json` does the same for the conditions of HTTP and MCP guards in the wire proxy, the enforcer, and the Envoy filter. `dictionary.json` has the dictionary that the controller sends after some changes, and the label that the agent and the wire proxy must make with it.

`dictionary.json`, `label.json`, and `sink.json` are written by hand. The first command writes `ed25519.json`, `envelope.json`, and `node_key.json` again, and the second one `receipt.json`:

```sh
go run ./test/vectors
UPDATE_VECTORS=1 cargo test -p wire --lib matches_the_vector
```

## Change the wire proxy

`crates/wire/src/lib.rs` divides the modules into two groups. The parsers, for example `kafka` and `jsonrpc`, compile on each platform, and `cargo test` on macOS runs their tests. The modules with `#[cfg(target_os = "linux")]` need sockets, namespaces, and maps of Linux. On macOS, Cargo and Clippy skip them without a message:

```sh
hack/linux.sh cargo clippy -p wire --all-targets -- -D warnings
```

All bytes from a pod or from a different node are input from an attacker. A parser returns an error for them and doesn't panic. Don't write such data to a log, a metric, or an error message. The topic of a rejected Kafka record is the one exception.

## Change the enforcer or the Envoy filter

The enforcer and the filter have the same function in two languages. The filter runs in Envoy, and the enforcer is a service that Envoy asks. Test both in a real Envoy:

```sh
hack/linux.sh test/envoy/run.sh
```

To compile only the filter:

```sh
cargo build --release --package envoy-filter --target wasm32-wasip1
```

The tests of `crates/envoy-filter` run on your own platform with `cargo test -p envoy-filter`, because only `filter.rs` uses the interface of Envoy.

## Change an SDK

The three SDKs do the same: they move the header `x-rhodamine-lease` from an inbound request to the outbound requests that belong to it. Change them together. `sdk/go` is a Go module of its own, so the commands in the root directory don't include it. `sdk/rust` is in the Cargo workspace.

## Run the agent and the wire proxy without a cluster

You can start both on one Linux machine, for example to examine how the programs load. No controller sends a configuration and there are no pods, so no guard is active. For a change that needs traffic, a test is faster: `crates/wire/tests/proxy/node.rs` makes a node with pods, network namespaces, and the real eBPF programs.

Do these steps in the shell of the virtual machine:

```sh
go build -o ~/bin/ ./cmd/agent
cargo build -p wire
sudo mkdir -p /sys/fs/cgroup/dev/kubepods /run/dev
sudo ~/bin/agent check
sudo ~/bin/agent run --node-name dev --cgroup-root /sys/fs/cgroup/dev \
  --pin-path /sys/fs/bpf/dev --state-dir /run/dev \
  --metrics-listen-address 127.0.0.1:19464 --log-level DEBUG
```

`agent check` shows the features of the kernel that Rhodamine can use. The agent then writes `the datapath is active`, and tries to connect to the controller again and again.

Start the wire proxy in a second shell:

```sh
sudo ~/target/debug/wire --node-name dev --pin-path /sys/fs/bpf/dev --state-dir /run/dev \
  --metrics-listen-address 127.0.0.1:19465 --health-listen-address 127.0.0.1:19468 \
  --log-level wire=debug
```

The agent writes `the wire proxy attached`. In a third shell, read the state of the agent:

```sh
sudo ~/bin/agent observe --labels --state-dir /run/dev
```

Stop both with Ctrl+C. The programs stay in the kernel until you remove them:

```sh
sudo ~/bin/agent cleanup --pin-path /sys/fs/bpf/dev --state-dir /run/dev
sudo rmdir /sys/fs/cgroup/dev/kubepods /sys/fs/cgroup/dev
sudo rm -r /run/dev
```

## Examine the programs in the kernel

If the verifier rejects a program, the tests of `pkg/datapath` print the last 60 lines of its log. The last lines have the instruction and the reason. For the full log, change `%-60v` to `%+v` in `load` in `pkg/datapath/node_test.go`.

The programs, the links, and the maps have names in the pin directory. These commands use the directory of the example before. In a cluster, it is `/sys/fs/bpf/rhodamine`:

```sh
sudo bpftool cgroup tree /sys/fs/cgroup/dev
sudo bpftool link show pinned /sys/fs/bpf/dev/links/egress
sudo bpftool prog show name egress
sudo bpftool map show pinned /sys/fs/bpf/dev/labels
sudo bpftool map dump pinned /sys/fs/bpf/dev/rules
```

The dump shows the fields of the structures by name, because the objects have BTF.

To measure the time of a program, let the kernel count its runs. `bpftool prog show` then has the fields `run_time_ns` and `run_cnt`:

```sh
sudo sysctl kernel.bpf_stats_enabled=1
```

To print a value from a program while you work on it, add `bpf_printk` and read the output. Remove it before you commit:

```sh
sudo cat /sys/kernel/tracing/trace_pipe
```

All components write their log to the standard error output. The agent, the controller, and the wire proxy have the flag `--log-level`. The wire proxy also accepts a filter for each module, for example `info,wire::kafka=debug`.

## Website

The directory `website` makes <https://isochore.github.io/rhodamine/> from `docs` with [Starlight](https://starlight.astro.build). The documents stay normal Markdown files that GitHub can show. The sidebar comes from the tables in [docs/README.md](../README.md), so add each new document there.

You need Node.js 24 or later. Look at your change in a browser, and then run the checks:

```sh
make website-dev
make website
```

`make website` fails if a link or an anchor has no target, or if a page loads a file from a different host. The workflow `Website` runs it for each pull request that changes `docs`, and publishes the result of `main`.
