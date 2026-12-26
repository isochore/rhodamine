# Release

This document is for the maintainer. [GOVERNANCE.md](../../GOVERNANCE.md) tells who decides when a release occurs. Only the latest release gets corrections, so there are no release branches: each release comes from `main`.

A release has these parts:

| Part | Where users get it |
| :--- | :--- |
| Images `controller`, `agent`, `wire`, and `enforcer`, for amd64 and arm64 | `ghcr.io/isochore/rhodamine` |
| `rhodaminectl`, for Linux and macOS on amd64 and arm64 | The files `rhodaminectl-<system>-<architecture>` in the GitHub release, and the image `controller` |
| Helm chart with the CustomResourceDefinitions | `oci://ghcr.io/isochore/rhodamine/charts/rhodamine` |
| Envoy filter | The file `envoy_filter.wasm` in the GitHub release |
| Go SDK | The Go module `github.com/isochore/rhodamine/sdk/go`, from a tag |
| Python SDK and Rust SDK | The directories `sdk/python` and `sdk/rust` at the tag. They aren't in PyPI or on crates.io. |

## Before a release

1. Make sure that the workflow `CI` passed for the last commit on `main`. It runs the tests of [Testing](testing.md) without GKE, and the [kernel matrix](testing.md#kernel-matrix) only on amd64, because the ARM machines of GitHub have no KVM. Run the matrix on an ARM machine if `bpf/` or the loader changed.
2. Find the changes that have an effect on operators. Compare with the last tag, for example `v0.1.0`:

   ```sh
   git diff v0.1.0 -- bpf/abi.h bpf/maps.h                      # layouts of the maps
   git diff v0.1.0 -- deploy/helm/rhodamine/crds                  # Kubernetes API
   git diff v0.1.0 -- deploy/helm/rhodamine/values.yaml           # Helm values
   git diff v0.1.0 -- api/proto                                 # messages between the components
   ```

   `make verify` compares the messages with the last tag and fails for a change that an old component can't read. The workflow `CI` runs it.

3. If a layout of a map changed, do an upgrade from the last release in a local cluster with traffic, and also a rollback. [Upgrade](../operations/upgrade.md) describes the correct results.
4. Examine the comments `unconfirmed` in `docs`. A release must have none:

   ```sh
   grep -rn '[u]nconfirmed:' docs
   ```

## Set the version

Rhodamine uses [Semantic Versioning](https://semver.org). All parts have the same version. Change it in these files:

| File | Field | Example |
| :--- | :--- | :--- |
| `Cargo.toml` | `workspace.package.version`, for the wire proxy, the filter, and the Rust SDK | `0.4.0-beta.1` |
| `sdk/python/pyproject.toml` | `project.version`. Python writes a beta version differently. | `0.4.0b1` |
| `deploy/helm/rhodamine/Chart.yaml` | `version` and `appVersion`. The chart uses `appVersion` as the tag of the images. | `0.4.0-beta.1` |

Update `Cargo.lock`, and make sure that the versions agree:

```sh
cargo update --workspace
make versions
```

The Go programs have no version in a file. The build of the images gets it in the argument `VERSION`. This command shows the names and the tags of the images without a build:

```sh
VERSION=0.4.0-beta.1 docker buildx bake --print
```

## Write the release notes

Write them for a person who operates Rhodamine. Start with the changes that need an action before the upgrade:

* Each map whose layout changed. The steps in [Change of a memory layout](../operations/upgrade.md#change-of-a-memory-layout) depend on this information.
* Each field, value, or flag that is gone or has a different meaning, and what to write in its place.
* A new minimum version of Kubernetes or Linux, or a new privilege of a component.
* If a rollback to the last release is not possible, the reason.

Then describe the new functions and the corrections. If a correction closes a vulnerability, publish its [security advisory](https://github.com/isochore/rhodamine/security/advisories) together with the release and not before.

## Publish

1. Open a pull request with the versions, for example with the title `chore: release v0.4.0-beta.1`, and put the release notes in its description. Merge it when all checks pass.
2. Put a signed tag on the merged commit:

   ```sh
   git tag --sign v0.4.0-beta.1 --message v0.4.0-beta.1
   git push origin v0.4.0-beta.1
   ```

   The tag `v0.4.0-beta.1` starts the workflow `Release`. Only an administrator of the repository can make this tag. The workflow runs the checks of `CI` again, and then waits.

3. Open the run of the workflow, and approve the environment `release`. The workflow pushes the images and the chart to `ghcr.io`. It also makes a draft of the GitHub release with `rhodaminectl`, the Envoy filter, and their checksums. It signs all of these, and records their origin in an attestation. If the tag and the version in the files are different, it stops before the first push.
4. Put the release notes in the draft, and publish it. GitHub then permits no change of the tag and the files.
5. Put the tag of the Go SDK on the same commit. Go finds a module in a subdirectory only by a tag with its path. The Go proxy keeps the first content of a tag, so this step is the last one:

   ```sh
   git tag --sign sdk/go/v0.4.0-beta.1 v0.4.0-beta.1^{} --message sdk/go/v0.4.0-beta.1
   git push origin sdk/go/v0.4.0-beta.1
   ```

At the first release, `ghcr.io` makes the packages private. Change `controller`, `agent`, `wire`, `enforcer`, and `charts/rhodamine` to public in their settings.

[cosign](https://docs.sigstore.dev/cosign/) makes the signatures with the identity of the workflow, so there is no key to keep. The public log of Sigstore records the name of the repository and the tag.

## After a release

1. Install the chart from its published place in an empty cluster, and do the steps of [Getting started](../getting-started.md).
2. Make sure that `rhodaminectl status` shows all nodes, and that the images have the new version:

   ```sh
   docker buildx imagetools inspect ghcr.io/isochore/rhodamine/agent:0.4.0-beta.1
   ```

   The output must have the platforms `linux/amd64` and `linux/arm64`.

3. Examine a signature with cosign 3 or later. Cosign 2 looks for a different format and reports `no signatures found`:

   ```sh
   cosign verify ghcr.io/isochore/rhodamine/agent:0.4.0-beta.1 \
     --certificate-oidc-issuer https://token.actions.githubusercontent.com \
     --certificate-identity https://github.com/isochore/rhodamine/.github/workflows/release.yaml@refs/tags/v0.4.0-beta.1
   ```

4. Verify the attestation of a file and of an image with the [GitHub CLI](https://cli.github.com):

   ```sh
   gh attestation verify rhodaminectl-linux-amd64 --repo isochore/rhodamine
   gh attestation verify oci://ghcr.io/isochore/rhodamine/agent:0.4.0-beta.1 --repo isochore/rhodamine
   ```

5. Add the new maps to the table `released` in `pkg/datapath/restart_test.go`. `TestReleasedLayouts` then fails if a change prevents a rollback to this release.

The workflow `Vulnerabilities` examines the images of the last release each day. It fails if a part of an image has a known vulnerability with a correction. Then update the part and make a new release.

If a release has a fault, you can't correct it, and Go and the image caches of the nodes also keep the first content. Make a new release with a higher patch version. In the notes of the faulty release, write which version replaces it.
