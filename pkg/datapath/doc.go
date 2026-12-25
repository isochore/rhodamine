// Package datapath loads the eBPF programs of the directory bpf, and reads and
// writes their maps. It works only on Linux. All programs and maps are pinned,
// so enforcement continues when the process stops.
//
// # Build
//
// The compiled programs are in the repository. After a change in bpf/, make
// them again. This needs clang, llvm-strip, and the packages libbpf-dev and
// linux-libc-dev on Linux. On macOS, hack/linux.sh runs a command in a virtual
// machine that has them:
//
//	hack/linux.sh go generate ./pkg/datapath
//
// One little-endian object serves amd64 and arm64, because the programs find
// all kernel offsets with CO-RE.
//
// # Tests
//
// The tests need root. They make cgroups, network namespaces, and sockets:
//
//	hack/linux.sh go test -exec sudo ./pkg/datapath
//
// test/vmtest/run.sh runs them on other kernels.
package datapath

//go:generate go tool bpf2go -tags linux -target bpfel -type label -type limit -type event -type event_kind -type guard_kind -type rule_flag -type pod_flag -type peer_flag -type flow_direction -type limit_kind -type hold_kind core ../../bpf/core.bpf.c -- -O2 -Wall -Wextra -Wno-unused-parameter -Werror -mcpu=v3 -I/usr/include/aarch64-linux-gnu -I/usr/include/x86_64-linux-gnu
//go:generate go tool bpf2go -tags linux -target bpfel -type geneve_key geneve ../../bpf/geneve.bpf.c -- -O2 -Wall -Wextra -Wno-unused-parameter -Werror -mcpu=v3 -I/usr/include/aarch64-linux-gnu -I/usr/include/x86_64-linux-gnu
