/* SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause */
/*
 * Unix sockets between two pods. Their data has no packet. The sender joins its label
 * into the pod at the other end, because the label of a pod does not always have the
 * label of its process. The reader of a connection joins the label of the sender, because
 * a call that sends can wait and then copy data that is newer than its hook.
 */
#pragma once

#include "task.h"

#define SOL_SOCKET 1
#define SCM_CREDENTIALS 2

/*
 * Returns NULL if both ends of the connection are in one pod. Only a connection between
 * two pods has an entry. The other sockets usually have no cookie, so they need no lookup.
 */
static __always_inline struct unix_ends *find_ends(const struct sock *sk)
{
	__u64 cookie = BPF_CORE_READ(sk, __sk_common.skc_cookie.counter);

	return cookie ? bpf_map_lookup_elem(&unix_socks, &cookie) : NULL;
}

/* Returns false if the pod is not governed. It then has no label. */
static __always_inline bool find_pod(__u64 cgroup_id, struct subject *s)
{
	struct pod *pod = bpf_map_lookup_elem(&pods, &cgroup_id);

	if (!pod)
		return false;
	s->cgroup_id = cgroup_id;
	copy_pod(&s->pod, pod);
	return s->pod.policy;
}

/*
 * Returns true if the message can contain files. Two pods with one file could exchange
 * data without a message.
 */
static __always_inline bool has_files(const struct msghdr *msg)
{
	__u64 size = BPF_CORE_READ(msg, msg_controllen);
	struct cmsghdr first = {};

	if (!size)
		return false;
	bpf_probe_read_kernel(&first, sizeof(first), BPF_CORE_READ(msg, msg_control));
	return first.cmsg_level != SOL_SOCKET || first.cmsg_type != SCM_CREDENTIALS || first.cmsg_len + 7 < size;
}

/*
 * unix_may_send knows the receiver of a datagram but not the message. sendmmsg uses one
 * structure for all its messages, and calls socket_sendmsg one time for equal addresses.
 */
static __always_inline bool note_message(const struct msghdr *msg)
{
	__u64 *note = bpf_task_storage_get(&datagrams, bpf_get_current_task_btf(), 0, BPF_LOCAL_STORAGE_GET_F_CREATE);

	if (note)
		*note = (__u64)msg;
	return note;
}

static __always_inline bool can_send_files(void)
{
	__u64 *note = bpf_task_storage_get(&datagrams, bpf_get_current_task_btf(), 0, 0);

	return !note || (*note && has_files((const struct msghdr *)*note));
}

/*
 * Returns true if the pods cannot have a connection. The reader must join the newest label of
 * the sender. Only tracing programs see it, and they cannot refuse the data.
 */
static __always_inline bool blocks_connection(const struct subject *s, const struct subject *to)
{
	return skips_tracing || refuses_data(s) || refuses_data(to);
}

/* Returns true for a pod that the agent does not know yet. A pod in the network of the node stays unknown. */
static __always_inline bool is_unknown(const struct subject *s, const struct sock *sk)
{
	return !s->registered && !s->pod.policy && BPF_CORE_READ(sk, __sk_common.skc_net.net, net_cookie) != host_netns;
}

/* Returns true if the data must not go from one pod to the other, because the label of one of them is not known. */
static __always_inline bool blocks_unknown(const struct subject *s, const struct sock *sk, const struct subject *to,
					   const struct sock *other)
{
	struct remote none = {};

	if (!is_unknown(s, sk)) {
		if (!is_unknown(to, other))
			return false;
		s = to;
	}
	report_unregistered(s, &none);
	return block_unregistered;
}

/* Joins the label of the calling process s into a pod. No program sees which process reads the data. */
static __always_inline int join_receiver(const struct subject *s, const struct subject *to)
{
	struct remote none = {};
	struct label l;

	return process_label(&s->pod, &l) ? -1 : join_pod(to, &l, &none, 0, 0);
}

/*
 * Joins the label of a pod into the calling process, before the process gets data from it.
 * fentry cannot deny the call. The data can be in memory that other processes of the pod share,
 * and in a file of a volume, so an event for data over the limits does not tell that it is blocked.
 */
static __always_inline void join_sender(__u64 cgroup_id)
{
	struct verdict v = {};
	struct remote none = {};
	struct subject s, from = {};
	struct pod_label *own, *l;
	limit_kinds *limits;

	if (!find_governed(&s) || cgroup_id == s.cgroup_id || !find_pod(cgroup_id, &from))
		return;
	own = slot_label(s.pod.slot);
	l = slot_label(from.pod.slot);
	limits = slot_limits(s.pod.slot);
	if (limits && l) {
		v.audited = exceeds(&l->all, &(*limits)[LIMIT_ENFORCE]);
		v.rule = (*limits)[LIMIT_ENFORCE].rule;
		if (!v.audited && !join_current(&s, &l->all, &none))
			return;
		report_verdict(&s, &l->all, &none, &v, current_tgid());
	}
	if (own)
		raise_pod(&s, own, l ? &l->all : &top, &none, 0, 0);
	bpf_send_signal(SIGKILL);
}
