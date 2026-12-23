#!/usr/bin/env bash
# Runs a command from the root of the repository on Linux: directly on a Linux
# host, or in the virtual machine of lima.yaml on macOS.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
if [[ $(uname -s) == Linux ]]; then
  cd "$root"
  exec "$@"
fi

vm=${VM:-laminar-dev}
case $(limactl list --format '{{.Status}}' "$vm" 2>/dev/null) in
  Running) ;;
  Stopped) limactl start "$vm" >&2 ;;
  *) limactl start --tty=false --name "$vm" --set ".param.repo = \"$root\"" "$root/hack/lima.yaml" >&2 ;;
esac
exec limactl shell --workdir "$root" "$vm" "$@"
