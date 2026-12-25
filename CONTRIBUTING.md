# Contributing to Laminar

Don't report a vulnerability here. Follow [SECURITY.md](SECURITY.md).

## Before you write code

Open an issue first if your change affects one of these:

* the design in [docs/internals](docs/internals) or [docs/concepts](docs/concepts). [Design decisions](docs/internals/design-decisions.md) has the reasons and the alternatives.
* a Kubernetes API in `api/v1alpha1`
* a message in `api/proto/v1alpha1`, or the layout of an eBPF map in `bpf/abi.h`
* a new dependency

For a small correction, open a pull request directly.

Laminar has one maintainer, so an answer can take time. [GOVERNANCE.md](GOVERNANCE.md) describes how decisions happen.

## Set up your machine

You need `make`, Go 1.26, a stable Rust toolchain, [golangci-lint](https://golangci-lint.run) 2, and [Helm](https://helm.sh). The Python SDK needs [uv](https://docs.astral.sh/uv/).

The eBPF programs, the agent, and the wire proxy need Linux. On macOS, install [Lima](https://lima-vm.io) 2 and put `hack/linux.sh` before a command. The script makes the virtual machine `laminar-dev` when you first use it, and runs the command there. On Linux, it runs the command directly. The targets of `make` use the script when they need it.

```sh
hack/linux.sh uname -s
```

[Development](docs/contributing/development.md) has the details of each part.

## Check your change

Run the checks for the parts that you changed. `make help` shows all targets.

```sh
make lint           # Go, Rust, the protobuf messages, and the Helm chart
make test           # Go and Rust, without root
make test-python    # the Python SDK
make test-root      # the agent, the eBPF programs, and the wire proxy, with sudo
make test-envoy     # the enforcer and the Envoy filter in a real Envoy
```

On macOS, `make lint` and `make test` skip most of the wire proxy without a message. For a change in `crates/wire`, also run Cargo on Linux:

```sh
hack/linux.sh cargo clippy --all-targets -- -D warnings
hack/linux.sh cargo test
```

The first run of the Go tests downloads an API server for the tests. `make test-root` needs `jq` and `btrfs-progs`. `make test-envoy` needs Docker, `jq`, and the Rust target `wasm32-wasip1`. The virtual machine has all of these.

[Testing](docs/contributing/testing.md) describes the kernel tests and the tests in a cluster.

Go and Rust have separate implementations of the lattice, the envelopes, and the MCP tool conditions. The files in `test/vectors` keep them equal. If you change one implementation, change the other one and the vectors in the same pull request.

If you change an API type, a protobuf message, or an eBPF program, generate the code again and commit the result:

```sh
make generate
```

On Linux, this needs `clang`, `llvm`, and `libbpf-dev`. CI does it again with the versions of Ubuntu 24.04, and the files must be the same. `make verify` is this check: it fails if a generated file differs from your last commit, or if `go.mod` isn't tidy.

## Write the change

* A correction needs a test that fails without it.
* Security code must fail closed: if it can't decide, it denies.
* Add a code comment only for a reason that the code can't show.
* Write the documentation in the same pull request. Give an example only if you ran it or if a test runs it.
* Write short sentences in simple English. The documentation uses [ASD-STE100](https://www.asd-ste100.org).

## Commit

Use [Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/) with an imperative subject of less than 72 characters and no period at the end. The body tells why you made the change.

```text
fix(enforcer): deny a request with an unknown body
```

### Sign your work

Laminar uses the [Developer Certificate of Origin](https://developercertificate.org/) (DCO). With the line `Signed-off-by`, you state that you wrote the change or have the right to submit it under the [Apache 2.0 license](LICENSE). Each commit needs this line, with your name and an e-mail address that reaches you. Git adds it:

```sh
git commit --signoff
```

If you forgot it, add it to all commits of your branch:

```sh
git rebase --signoff main
```

## Open a pull request

Open it as a draft while you still work on it. Write what was wrong or missing, and why this change is the correct one. Tell which checks you ran and which ones you couldn't run.

By your participation, you agree to the [Code of Conduct](CODE_OF_CONDUCT.md).
