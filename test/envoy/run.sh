#!/usr/bin/env bash
# Runs the enforcer and the Envoy filter in a real Envoy. It needs Linux, Docker,
# Go, and Rust with the target wasm32-wasip1.
set -euo pipefail
cd "$(dirname "$0")/../.."

cargo build --release --package envoy-filter --target wasm32-wasip1
target=$(cargo metadata --format-version 1 --no-deps | jq -r .target_directory)
ENVOY_FILTER_WASM="$target/wasm32-wasip1/release/envoy_filter.wasm" \
	go test -count=1 -tags envoy ./test/envoy "$@"
