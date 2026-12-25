#!/usr/bin/env bash
# Fails if a part does not have the version of Cargo.toml.
set -euo pipefail
cd "$(dirname "$0")/.."

version=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml)
# Python writes 0.4.0-beta.1 as 0.4.0b1.
python=$(sed 's/-alpha\./a/; s/-beta\./b/; s/-rc\./rc/' <<<"$version")
status=0

expect() {
  grep -qxF "$2" "$1" && return
  echo "$1 does not have the line: $2" >&2
  status=1
}

expect deploy/helm/rhodamine/Chart.yaml "version: $version"
expect deploy/helm/rhodamine/Chart.yaml "appVersion: $version"
expect sdk/python/pyproject.toml "version = \"$python\""
expect sdk/rust/Cargo.toml "version.workspace = true"
exit "$status"
