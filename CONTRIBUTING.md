# Contributing to Laminar

Don't report a vulnerability here. Follow [SECURITY.md](SECURITY.md).

## Before you write code

Open an issue first if your change affects one of these:

* the design in [RFC.md](RFC.md)
* a Kubernetes API in `api/v1alpha1`
* a message in `api/proto/v1alpha1`, or the layout of an eBPF map in `bpf/abi.h`
* a new dependency

For a small correction, open a pull request directly.

Laminar has one maintainer, so an answer can take time. [GOVERNANCE.md](GOVERNANCE.md) describes how decisions happen.

## Set up your machine

You need Go 1.26, a stable Rust toolchain, and [golangci-lint](https://golangci-lint.run) 2. The Python SDK needs [uv](https://docs.astral.sh/uv/).

The eBPF programs, the agent, and the wire proxy need Linux. On macOS, install [Lima](https://lima-vm.io) 2 and put `hack/linux.sh` before a command. The script makes the virtual machine `laminar-dev` when you first use it, and runs the command there. On Linux, it runs the command directly.

```sh
hack/linux.sh uname -s
```

[Development](docs/contributing/development.md) has the details of each part.

## Check your change

Run the checks for the parts that you changed. On macOS, set `GOOS=linux` for golangci-lint, because it doesn't see the Linux files otherwise.

```sh
# Go
go test -race ./...
GOOS=linux golangci-lint run

# Rust
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --check

# Go SDK
(cd sdk/go && go test -race ./... && golangci-lint run)

# Python SDK
(cd sdk/python && uv venv && uv pip install -e '.[httpx,requests]' --group dev &&
  .venv/bin/pytest && .venv/bin/mypy && .venv/bin/ruff check . && .venv/bin/ruff format --check .)

# The enforcer and the Envoy filter in a real Envoy
hack/linux.sh test/envoy/run.sh
```

The first run of the Go tests downloads an API server for the tests. The Envoy test needs Docker, `jq`, and the Rust target `wasm32-wasip1`, which the virtual machine has.

[Testing](docs/contributing/testing.md) describes the kernel tests and the tests in a cluster.

Go and Rust have separate implementations of the lattice, the envelopes, and the MCP tool conditions. The files in `test/vectors` keep them equal. If you change one implementation, change the other one and the vectors in the same pull request.

If you change an API type or a protobuf message, generate the code again and commit the result:

```sh
go generate ./api/...
buf generate
```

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
