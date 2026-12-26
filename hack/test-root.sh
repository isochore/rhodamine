#!/usr/bin/env bash
# Runs the tests that load the eBPF programs. They need Linux and sudo.
set -euo pipefail
cd "$(dirname "$0")/.."

cargo build --package wire
target=$(cargo metadata --format-version 1 --no-deps | jq -r .target_directory)
log=$(mktemp)
trap 'rm -f "$log"' EXIT
# Each test loads the programs again, which can take more than the usual 10 minutes in total.
go test -v -count=1 -timeout=30m -exec sudo ./pkg/datapath | tee "$log"
go test -v -count=1 -exec sudo ./pkg/agent -wire="$target/debug/wire" | tee -a "$log"
# go test reports ok for a skipped test.
if grep -e '--- SKIP' "$log"; then
	echo "these tests did not run" >&2
	exit 1
fi

# The proxy uses fixed ports, so its tests get a network namespace. That namespace
# has no route to the module proxy. The build as a user fills the module cache.
go build -o /dev/null ./crates/wire/tests/node
test_proxy() { # <environment> <argument>...
	local runner="['sudo', 'env', $1 'PATH=$PATH', 'GOMODCACHE=$(go env GOMODCACHE)', 'unshare', '--net', 'sh', '-c', 'ip link set lo up && exec \"\$0\" \"\$@\"']"
	cargo test --package wire --test proxy --config "target.'cfg(target_os = \"linux\")'.runner = $runner" -- --ignored "${@:2}"
}
# The benchmark checks nothing, and this build has no optimizations. On a slow machine, it fails,
# because the proxy closes its first connection after 60 seconds without a request.
test_proxy "" --skip benchmark
# All governed pods are sandboxes now. The node sees no process of a sandbox, and a sandbox does
# not lose its connections when its policy set changes to TaskScope.
test_proxy "'SANDBOX=1'," --skip benchmark --skip process --skip closed_tunnel
