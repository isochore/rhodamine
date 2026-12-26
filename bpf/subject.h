/* SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause */
/* Finds the pod of a packet or a process. */
#pragma once

#include "vmlinux.h"
#include <bpf/bpf_core_read.h>
#include "label.h"
#include "maps.h"

#define MAX_CGROUP_LEVEL 16

extern void *bpf_cast_to_kern_ctx(void *ctx) __ksym __weak;
extern void *bpf_rdonly_cast(const void *p, __u32 type) __ksym __weak;

const volatile __u64 kubepods_id;
const volatile __u64 host_netns; /* cookie */
const volatile bool block_unregistered;
/*
 * The kernel skips a tracing program if a different thread stopped in it on the same CPU. If
 * this is true, no label can depend on such a program. The kernel runs an lsm program always.
 */
const volatile bool skips_tracing;

/*
 * The level depends on the cgroup namespaces around the node, which user space
 * cannot see. The programs find it with the first pod, and it never changes.
 */
__u32 kubepods_level;

struct subject {
	__u64 cgroup_id;
	struct pod pod; /* policy is 0 if there is no entry */
	bool registered; /* for the network */
};

typedef __u64 (*ancestor_fn)(void *ctx, int level);

static __always_inline __u64 skb_ancestor(void *ctx, int level)
{
	return bpf_skb_ancestor_cgroup_id(ctx, level);
}

static __always_inline __u64 current_ancestor(void *ctx, int level)
{
	return bpf_get_current_ancestor_cgroup_id(level);
}

/* The cgroup of the process that made the socket. ctx can be a pointer without a type. */
static __always_inline __u64 sock_ancestor(void *ctx, int level)
{
	struct cgroup *ancestor, *cgroup = BPF_CORE_READ((struct sock *)ctx, sk_cgrp_data.cgroup);
	__u64 id = 0;

	if (BPF_CORE_READ(cgroup, level) < level)
		return 0;
	if (bpf_core_field_exists(struct cgroup___ids, ancestor_ids)) {
		bpf_probe_read_kernel(&id, sizeof(id),
				      (void *)cgroup + bpf_core_field_offset(struct cgroup___ids, ancestor_ids) + level * 8);
		return id;
	}
	if (bpf_probe_read_kernel(&ancestor, sizeof(ancestor),
				  (void *)cgroup + bpf_core_field_offset(struct cgroup, ancestors) + level * 8))
		return 0;
	return BPF_CORE_READ(ancestor, kn, id);
}

static __always_inline int find_kubepods(void *ctx, ancestor_fn ancestor)
{
	int level = kubepods_level;

	if (level)
		return ancestor(ctx, level) == kubepods_id ? level : 0;
	for (level = 1; level < MAX_CGROUP_LEVEL; level++) {
		__u64 id = ancestor(ctx, level);

		if (id == kubepods_id) {
			kubepods_level = level;
			return level;
		}
		if (!id)
			break;
	}
	return 0;
}

/* change_pod can run at the same time, so each word is read and written one time. */
static __always_inline void copy_pod(struct pod *to, const struct pod *from)
{
	WRITE_ONCE(((__u64 *)to)[0], READ_ONCE(((const __u64 *)from)[0]));
	WRITE_ONCE(((__u64 *)to)[1], READ_ONCE(((const __u64 *)from)[1]));
}

/*
 * Returns false if the packet or the process is not from a pod. A pod is two
 * levels below kubepods, or one level if its QoS class is Guaranteed.
 */
static __always_inline bool find_subject(void *ctx, ancestor_fn ancestor, struct subject *s)
{
	int level = find_kubepods(ctx, ancestor);
	struct pod *pod;
	__u64 id;

	s->registered = false;
	s->pod.policy = 0;
	if (!level)
		return false;
	s->cgroup_id = ancestor(ctx, level + 2);
	pod = s->cgroup_id ? bpf_map_lookup_elem(&pods, &s->cgroup_id) : NULL;
	if (!pod) {
		id = ancestor(ctx, level + 1);
		if (!id)
			return false;
		pod = bpf_map_lookup_elem(&pods, &id);
		if (!s->cgroup_id || pod)
			s->cgroup_id = id;
		if (!pod)
			return true;
	}
	copy_pod(&s->pod, pod);
	s->registered = !(s->pod.flags & POD_PENDING);
	return true;
}

/* Returns true only for a process in a pod that has a policy set. The pod can be pending. */
static __always_inline bool find_governed(struct subject *s)
{
	return find_subject(NULL, current_ancestor, s) && s->pod.policy;
}

static __always_inline struct pod_label *slot_label(__u32 slot)
{
	return slot ? bpf_map_lookup_elem(&labels, &slot) : NULL;
}

typedef struct limit limit_kinds[LIMIT_KINDS];

/* Returns the limits of a pod by kind. A caller that gets NULL must refuse the data. */
static __always_inline limit_kinds *slot_limits(__u32 slot)
{
	return slot ? bpf_map_lookup_elem(&limits, &slot) : NULL;
}

static __always_inline __u32 current_tgid(void)
{
	return bpf_get_current_pid_tgid() >> 32;
}

/*
 * A new process can get the number of a process that ended, so the key also has the start
 * time. The number has 22 bits. The start time has 42 bits, in units of 2^20 ns. Each
 * thread has its own start time, but exec gives the one of the leader to a new leader.
 */
static __always_inline __u64 task_key(const struct task_struct *task)
{
	return task->group_leader->start_boottime >> 20 << 22 | task->tgid;
}

static __always_inline __u64 current_task_key(void)
{
	return task_key(bpf_get_current_task_btf());
}

/* A new process has no number in task_alloc. Its first entry thus has the address of its thread as the key. */
static __always_inline struct task *inherited_task(void)
{
	__u64 key = (__u64)bpf_get_current_task();

	return bpf_map_lookup_elem(&tasks, &key);
}

/* The label of the calling process. Returns -1 if the slot does not exist. */
static __always_inline int process_label(const struct pod *pod, struct label *out)
{
	struct pod_label *l = slot_label(pod->slot);

	*out = bottom;
	if (!l)
		return -1;
	merge(out, &l->all);
	if (pod->flags & POD_TASK_SCOPE) {
		__u64 key = current_task_key();
		struct task *task = bpf_map_lookup_elem(&tasks, &key);

		if (!task)
			task = inherited_task();
		if (task)
			merge(out, &task->label);
	}
	return 0;
}

static __always_inline __u64 skb_netns(struct __sk_buff *skb)
{
	return BPF_CORE_READ((struct sk_buff *)skb, sk, __sk_common.skc_net.net, net_cookie);
}
