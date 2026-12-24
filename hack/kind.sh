#!/usr/bin/env bash
# Runs a local Kubernetes cluster in containers, with one control plane and one
# worker. It needs Linux, docker, and go.
#
#   hack/kind.sh up [cilium]     the default CNI, or Cilium in Geneve mode
#   hack/kind.sh load <image>... copies local images to the nodes
#   hack/kind.sh down
set -euo pipefail
cd "$(dirname "$0")/.."

name=laminar
kubeconfig=$PWD/_output/kubeconfig
# kind cannot make its lock file in a directory that a Mac shares with the virtual machine.
KUBECONFIG=$(mktemp)
export KUBECONFIG
trap 'rm -f "$KUBECONFIG"' EXIT
node_image=${NODE_IMAGE:-kindest/node:v1.37.0@sha256:a1ed56cfb0e7b93589bdf97c8cd566405a265939e3620fc4f5de89adff580ae5}
kind() { go run sigs.k8s.io/kind@v0.32.0 "$@"; }
helm() { go run helm.sh/helm/v4/cmd/helm@v4.2.3 "$@"; }
kubectl() { docker exec "$name-control-plane" kubectl --kubeconfig=/etc/kubernetes/admin.conf "$@"; }

up() {
	local cni=${1:-default} node
	case $cni in
	default | cilium) ;;
	*) echo "there is no configuration for the CNI $cni" >&2; exit 2 ;;
	esac
	mkdir -p _output
	kind create cluster --name "$name" --image "$node_image" --config - <<-YAML
		kind: Cluster
		apiVersion: kind.x-k8s.io/v1alpha4
		networking: {disableDefaultCNI: $([[ $cni == cilium ]] && echo true || echo false)}
		nodes: [{role: control-plane}, {role: worker}]
	YAML
	cp "$KUBECONFIG" "$kubeconfig"
	# systemd mounts bpffs on a machine, but not in the container of a kind node.
	for node in $(kind get nodes --name "$name"); do
		docker exec "$node" sh -c 'mountpoint -q /sys/fs/bpf || mount -t bpf bpffs /sys/fs/bpf'
	done
	if [[ $cni == cilium ]]; then
		# The label option needs 32 bytes, so the MTU is 1468 and not 1500.
		helm install cilium oci://quay.io/cilium/charts/cilium --version 1.20.6 --namespace kube-system \
			--set tunnelProtocol=geneve --set MTU=1468 --set ipam.mode=kubernetes \
			--set operator.replicas=1 --set envoy.enabled=false --set hubble.enabled=false
	fi
	kubectl wait --for=condition=Ready nodes --all --timeout=5m
	# The tests between nodes need a second node that runs pods.
	kubectl taint nodes "$name-control-plane" node-role.kubernetes.io/control-plane-
	echo "export KUBECONFIG=$kubeconfig"
}

case "${1:-}" in
up) up "${2:-}" ;;
load) kind load docker-image --name "$name" "${@:2}" ;;
down) kind delete cluster --name "$name" && rm -f "$kubeconfig" ;;
*) echo "usage: $0 up [cilium] | load <image>... | down" >&2; exit 2 ;;
esac
