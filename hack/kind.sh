#!/usr/bin/env bash
# Runs a local Kubernetes cluster in containers, with one control plane and one
# worker. It needs Linux, docker, and go.
#
#   hack/kind.sh up [<CNI>]      default, cilium, antrea, ovn-kubernetes, calico, or flannel
#   hack/kind.sh load <image>... copies local images to the nodes
#   hack/kind.sh down
#
# RUNTIME_CLASS=gvisor installs gVisor and makes the runtime class gvisor.
# MTU replaces the MTU of the pods. Cilium, Antrea, and OVN-Kubernetes use Geneve, and
# Calico and Flannel use VXLAN.
set -euo pipefail
cd "$(dirname "$0")/.."

name=${CLUSTER:-rhodamine}
kubeconfig=$PWD/_output/kubeconfig
# kind cannot make its lock file in a directory that a Mac shares with the virtual machine.
KUBECONFIG=$(mktemp)
export KUBECONFIG
trap 'rm -f "$KUBECONFIG"' EXIT
node_image=${NODE_IMAGE:-kindest/node:v1.37.0@sha256:a1ed56cfb0e7b93589bdf97c8cd566405a265939e3620fc4f5de89adff580ae5}
kind() { go run sigs.k8s.io/kind@v0.32.0 "$@"; }
helm() { go run helm.sh/helm/v4/cmd/helm@v4.2.3 "$@"; }
kubectl() { docker exec -i "$name-control-plane" kubectl --kubeconfig=/etc/kubernetes/admin.conf "$@"; }

fetch() { curl -fsSL --retry 5 "$1"; }

# The label option needs 32 bytes, so the default MTU for Cilium and Antrea is not 1500 or
# 1450, but 32 bytes lower. OVN-Kubernetes has sufficient space with its own default.
install_cni() {
	local dir api
	case $1 in
	cilium)
		helm install cilium oci://quay.io/cilium/charts/cilium --version 1.20.6 --namespace kube-system \
			--set tunnelProtocol=geneve --set MTU="${MTU:-1468}" --set ipam.mode=kubernetes \
			--set operator.replicas=1 --set envoy.enabled=false --set hubble.enabled=false
		;;
	antrea)
		fetch https://github.com/antrea-io/antrea/releases/download/v2.8.0/antrea.yml |
			sed "s/^    defaultMTU: 0$/    defaultMTU: ${MTU:-1418}/" | kubectl apply --server-side -f -
		;;
	ovn-kubernetes)
		dir=$(mktemp -d)
		fetch https://github.com/ovn-kubernetes/ovn-kubernetes/archive/refs/tags/v1.4.0.tar.gz | tar xz -C "$dir" --strip-components=1
		api=$(kubectl get node "$name-control-plane" -o jsonpath='{.status.addresses[?(@.type=="InternalIP")].address}')
		helm install ovn-kubernetes "$dir/helm/ovn-kubernetes" --values "$dir/helm/ovn-kubernetes/values-single-node-zone.yaml" \
			--set k8sAPIServer="https://$api:6443" --set mtu="${MTU:-1400}" --set global.image.tag=release-1.4
		rm -r "$dir"
		;;
	calico)
		fetch https://raw.githubusercontent.com/projectcalico/calico/v3.33.1/manifests/calico-vxlan.yaml |
			kubectl apply --server-side -f -
		;;
	flannel)
		# Flannel needs this module for a Service whose endpoint is on the same node, and the
		# plugin `bridge`, which the image of kind does not have.
		docker exec "$name-control-plane" modprobe br_netfilter
		dir=$(mktemp -d)
		fetch "https://github.com/containernetworking/plugins/releases/download/v1.10.0/cni-plugins-linux-$(go env GOARCH)-v1.10.0.tgz" | tar xz -C "$dir"
		for node in $(kind get nodes --name "$name"); do
			docker cp "$dir/bridge" "$node:/opt/cni/bin/"
		done
		rm -r "$dir"
		fetch https://github.com/flannel-io/flannel/releases/download/v0.29.0/kube-flannel.yml | kubectl apply -f -
		;;
	esac
}

install_gvisor() {
	local dir node digest arch
	arch=$(uname -m)
	case $arch in
	x86_64) digest=844c787f2a6a2aaf1df37a6d079e2316b82d519cfc3ae57b551f15d51f631b401e4b2f12f28ee3ded0388e41bfe386bc279453f57f67a88a62c3af9e211dd3f9 ;;
	aarch64) digest=97a2d3a63f0b5edbc8bce586fde05b835771ec62c298e388ab6963a5510c11b4f56303c73baedbf2cdedb77070a18c1de981f45147a74586d34c9ef5dc2c0e34 ;;
	esac
	dir=$(mktemp -d)
	fetch "https://storage.googleapis.com/gvisor/releases/release/20261224.0/$arch/gvisor.tar.zstd" >"$dir/gvisor.tar.zstd"
	sha512sum --check --quiet - <<<"$digest  $dir/gvisor.tar.zstd"
	zstd --decompress --quiet "$dir/gvisor.tar.zstd"
	for node in $(kind get nodes --name "$name"); do
		docker exec -i "$node" tar x --no-same-owner -C /usr/local/bin <"$dir/gvisor.tar"
		docker exec -i "$node" sh -c 'cat >>/etc/containerd/config.toml && systemctl restart containerd' <<-TOML

			[plugins."io.containerd.grpc.v1.cri".containerd.runtimes.runsc]
			  runtime_type = "io.containerd.runsc.v1"
		TOML
	done
	rm -r "$dir"
	kubectl apply -f - <<-YAML
		apiVersion: node.k8s.io/v1
		kind: RuntimeClass
		metadata: {name: gvisor}
		handler: runsc
	YAML
}

up() {
	local cni=${1:-default} node
	case $cni in
	default | cilium | antrea | ovn-kubernetes | calico | flannel) ;;
	*) echo "there is no configuration for the CNI $cni" >&2; exit 2 ;;
	esac
	mkdir -p _output
	# OVN-Kubernetes replaces kube-proxy.
	kind create cluster --name "$name" --image "$node_image" --config - <<-YAML
		kind: Cluster
		apiVersion: kind.x-k8s.io/v1alpha4
		networking:
		  disableDefaultCNI: $([[ $cni == default ]] && echo false || echo true)
		  kubeProxyMode: $([[ $cni == ovn-kubernetes ]] && echo none || echo iptables)
		nodes: [{role: control-plane}, {role: worker}]
	YAML
	cp "$KUBECONFIG" "$kubeconfig"
	# systemd mounts bpffs on a machine, but not in the container of a kind node.
	for node in $(kind get nodes --name "$name"); do
		docker exec "$node" sh -c 'mountpoint -q /sys/fs/bpf || mount -t bpf bpffs /sys/fs/bpf'
	done
	install_cni "$cni"
	kubectl wait --for=condition=Ready nodes --all --timeout=5m
	# The tests between nodes need a second node that runs pods.
	kubectl taint nodes "$name-control-plane" node-role.kubernetes.io/control-plane-
	[[ ${RUNTIME_CLASS:-} != gvisor ]] || install_gvisor
	echo "export KUBECONFIG=$kubeconfig"
}

case "${1:-}" in
up) up "${2:-}" ;;
load) kind load docker-image --name "$name" "${@:2}" ;;
down) kind delete cluster --name "$name" && rm -f "$kubeconfig" ;;
*) echo "usage: $0 up [<CNI>] | load <image>... | down" >&2; exit 2 ;;
esac
