// Package datapath loads the eBPF programs of RFC section 4, and reads and
// writes their maps. It works only on Linux. All programs and maps are pinned,
// so enforcement continues when the process stops.
//
// # Build
//
// The compiled programs are in the repository. After a change in bpf/, make
// them again on a Linux host that has clang, llvm-strip, and the packages
// libbpf-dev and linux-libc-dev:
//
//	go generate ./pkg/datapath
//
// On macOS, run the command in the virtual machine of hack/lima.yaml:
//
//	limactl shell --workdir "$PWD" laminar-dev go generate ./pkg/datapath
//
// One little-endian object serves amd64 and arm64, because the programs find
// all kernel offsets with CO-RE.
//
// # Tests
//
// The tests need root. They make cgroups, network namespaces, and sockets:
//
//	go test -exec sudo ./pkg/datapath
//
// test/vmtest/run.sh runs them on other kernels.
package datapath

//go:generate go tool bpf2go -tags linux -target bpfel -type event -type event_kind -type guard_kind -type rule_flag -type pod_flag core ../../bpf/core.bpf.c -- -O2 -Wall -Wextra -Wno-unused-parameter -Werror -mcpu=v3 -I/usr/include/aarch64-linux-gnu -I/usr/include/x86_64-linux-gnu
//go:generate go tool bpf2go -tags linux -target bpfel -type geneve_key geneve ../../bpf/geneve.bpf.c -- -O2 -Wall -Wextra -Wno-unused-parameter -Werror -mcpu=v3 -I/usr/include/aarch64-linux-gnu -I/usr/include/x86_64-linux-gnu
