#!/usr/bin/env bash
# Runs the tests of pkg/datapath on other kernels, with and without the BPF LSM, and
# with a kernel that does and does not preempt a thread in a program.
#
#   test/vmtest/run.sh [-r <test regexp>] [-p <kernel parameters>] [<kernel>[/<arch>]...]
#
# The default is all kernels, and four configurations of the parameters for each. Linux
# 5.15 runs on amd64, because the arm64 JIT compiler has no atomic operations before
# 5.18. On 5.15/arm64, only TestProbe passes. Without KVM, or for an architecture that
# is not the one of the host, QEMU emulates the CPU. The script needs Linux, go, docker,
# cpio, and QEMU.
set -euo pipefail

image=quay.io/lvh-images/kernel-images
root=$(cd "$(dirname "$0")/../.." && pwd)
cache=${XDG_CACHE_HOME:-$HOME/.cache}/rhodamine-vmtest
host=$(go env GOHOSTARCH)

digest() {
	case $1 in
	5.15/amd64) echo sha256:82c27735adfde437dabd3a200b2bfc76543b50c392aeb8fdf4b7ffacc3986653 ;;
	5.15/arm64) echo sha256:0681b263d1822767dc3b6928fba200ca962f6b5ebd2acf82fba20af9bd1e6135 ;;
	6.1/amd64) echo sha256:c6afdef85f269f416bbf6ac6f0058ad6bd5f6f6444abe3315882e88ff65f99df ;;
	6.1/arm64) echo sha256:d7a621b8ec6b274fcfa72aa17dff151394e5e1a225301fee2466d88a375d5e47 ;;
	6.6/amd64) echo sha256:f20f02c3bb41509c207a88f83f8d458c8b0199c320854572af885f248ab106d1 ;;
	6.6/arm64) echo sha256:bbb1be862c4423009549180d564398bc142bec62a48bfec240dd8f4d418f328a ;;
	6.12/amd64) echo sha256:cbd38ed5b3087cf9960010dc432a727509a7aac80e2e0f6402d711f0cc888646 ;;
	6.12/arm64) echo sha256:67f21be5d4f3aa6addbb1bbc938ab839bd55fbe49fe16ef0b88402a1b7a7b50a ;;
	*)
		echo "there is no kernel for $1" >&2
		return 1
		;;
	esac
}

# Copies the kernel, the modules for Geneve, tc, and overlayfs in load order, and busybox.
fetch() {
	local ref=$image@$1 dir=$2 container modules module needed n=0
	docker pull --quiet "$ref" >/dev/null
	container=$(docker create "$ref" none 2>/dev/null)
	mkdir -p "$dir.part/root/modules" "$dir.part/image"
	docker cp --quiet "$container:/data/kernels" "$dir.part/image"
	docker cp --quiet "$container:/bin" "$dir.part/root"
	docker cp --quiet "$container:/lib" "$dir.part/root"
	docker rm "$container" >/dev/null
	ln -s lib "$dir.part/root/lib64"
	cp "$dir.part"/image/kernels/*/boot/vmlinuz-* "$dir.part/vmlinuz"
	modules=$(echo "$dir.part"/image/kernels/*/lib/modules/*)
	read -r -d '' -a needed < <(sed -nE 's/^(.*\/(geneve|sch_ingress|cls_bpf|overlay)\.ko):(.*)/\3 \1/p' "$modules/modules.dep") || true
	for module in "${needed[@]}"; do
		cp "$modules/$module" "$dir.part/root/modules/$((n++))-${module##*/}"
	done
	rm -r "$dir.part/image"
	mv "$dir.part" "$dir"
}

boot() {
	local arch=$1 dir=$2 parameters=$3 accel=tcg cpu=max console=ttyS0 run=() qemu machine
	case $arch in
	amd64) qemu=qemu-system-x86_64 machine=q35 ;;
	# QEMU needs much time to calculate the default algorithm for pointer authentication.
	arm64) qemu=qemu-system-aarch64 machine=virt console=ttyAMA0 cpu=max,pauth-impdef=on ;;
	esac
	if [[ $arch == "$host" && -e /dev/kvm ]]; then
		accel=kvm cpu=host
		[[ -w /dev/kvm ]] || run=(sudo)
	fi
	timeout 60m "${run[@]}" "$qemu" -machine "$machine" -accel "$accel" -cpu "$cpu" -smp 4 -m 4G \
		-nodefaults -nographic -serial stdio -no-reboot \
		-kernel "$dir/vmlinuz" -initrd "$work/initrd" \
		-append "console=$console quiet panic=-1 $parameters -- $regexp" </dev/null | tr -d '\r'
}

regexp=.
configurations=(lsm=capability{"",",bpf"}{""," preempt=full"})
while getopts r:p: option; do
	case $option in
	r) regexp=$OPTARG ;;
	p) configurations=("$OPTARG") ;;
	*) exit 2 ;;
	esac
done
shift $((OPTIND - 1))
[[ $# -gt 0 ]] || set -- 5.15 6.1 6.6 6.12
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
failed=0
for target; do
	kernel=${target%/*} arch=${target#"${target%/*}"}
	arch=${arch#/}
	[[ -n $arch ]] || { [[ $kernel == 5.15 ]] && arch=amd64 || arch=$host; }
	sum=$(digest "$kernel/$arch")
	dir=$cache/${sum#sha256:}
	if [[ ! -d $dir ]]; then
		rm -rf "$dir.part"
		fetch "$sum" "$dir"
	fi
	rm -rf "$work/root"
	cp -r "$dir/root" "$work/root"
	mkdir -p "$work"/root/{proc,sys,dev,tmp,test,pkg/datapath}
	cp -r "$root/test/vectors" "$work/root/test"
	cp "$root/test/vmtest/init" "$work/root/init"
	(cd "$root" && CGO_ENABLED=0 GOOS=linux GOARCH=$arch go test -c -o "$work/root/pkg/datapath/datapath.test" ./pkg/datapath)
	(cd "$work/root" && find . | cpio --quiet -o -H newc -R 0:0 | gzip -1) >"$work/initrd"
	for parameters in "${configurations[@]}"; do
		log=$work/log
		boot "$arch" "$dir" "$parameters" | tee "$log" || true
		result=FAIL
		if grep -qx 'exit status 0' "$log"; then result=PASS; else failed=1; fi
		echo "== Linux $kernel $arch $parameters: $result," \
			"$(grep -c '^ *--- PASS' "$log") passed, $(grep -c '^ *--- FAIL' "$log") failed, $(grep -c '^ *--- SKIP' "$log") skipped" |
			tee -a "$work/summary"
	done
done
cat "$work/summary"
exit "$failed"
