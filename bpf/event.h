/* SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause */
#pragma once

#include <stdbool.h>
#include "maps.h"

#define THROTTLE_NS 1000000000ULL

/* The generator of the Go types reads these from BTF. */
const struct event *unused_event __attribute__((unused));
const enum event_kind *unused_event_kind __attribute__((unused));
const enum guard_kind *unused_guard_kind __attribute__((unused));
const enum rule_flag *unused_rule_flag __attribute__((unused));
const enum pod_flag *unused_pod_flag __attribute__((unused));
const enum peer_flag *unused_peer_flag __attribute__((unused));
const enum flow_direction *unused_flow_direction __attribute__((unused));
const enum limit_kind *unused_limit_kind __attribute__((unused));

/* The remote end of a flow. */
struct remote {
	struct addr addr;
	__be16 port; /* 0 if the protocol has no ports */
	__u8 protocol;
	__u8 pad;
};

/*
 * clang 18 declares a type that only members of a structure point to at the end of BTF,
 * and the order of these declarations depends on its memory addresses. These pointers
 * put the full types into BTF, so the objects are the same after each build.
 */
const struct remote *unused_remote __attribute__((unused));
const struct bpf_sock *unused_sock __attribute__((unused));
const struct bpf_flow_keys *unused_flow_keys __attribute__((unused));

struct report {
	__u64 cgroup_id;
	const struct label *label;
	const struct remote *remote;
	__u32 rule;
	__u32 pid;
	__u8 kind;
	__u8 blocked;
};

/* A blocked connection sends packets again, so equal reports have a limit. */
static __always_inline bool is_throttled(const struct report *r, __u64 now)
{
	struct throttle_key key = {
		.cgroup_id = r->cgroup_id,
		.addr = r->remote->addr,
		.port = r->remote->port,
		.rule = r->rule,
		.kind = r->kind,
		.blocked = r->blocked,
	};
	__u64 *last = bpf_map_lookup_elem(&throttle, &key);

	if (last && now - *last < THROTTLE_NS)
		return true;
	bpf_map_update_elem(&throttle, &key, &now, BPF_ANY);
	return false;
}

static __noinline void emit(const struct report *r)
{
	__u64 now = bpf_ktime_get_boot_ns(), *lost;
	struct event *e;
	__u32 zero = 0;

	if (r->kind != EVENT_LABEL_CHANGE && r->kind != EVENT_FAIL_OPEN && is_throttled(r, now))
		return;
	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		lost = bpf_map_lookup_elem(&lost_events, &zero);
		if (lost)
			__sync_fetch_and_add(lost, 1);
		return;
	}
	*e = (struct event){
		.time_ns = now,
		.cgroup_id = r->cgroup_id,
		.dport = r->remote->port,
		.protocol = r->remote->protocol,
		.kind = r->kind,
		.pid = r->pid,
		.rule = r->rule,
		.blocked = r->blocked,
	};
	/* In the initializer, clang would copy these to the stack first. The stack of ingress is almost full. */
	e->label = *r->label;
	e->daddr = r->remote->addr;
	bpf_ringbuf_submit(e, 0);
}
