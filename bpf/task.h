/* SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause */
/*
 * TaskScope: the subject is a process. The label of a process is the join of its
 * entry in tasks and the label of the pod. If data has no one process that
 * receives it, the pod gets the label.
 */
#pragma once

#include "flow.h"
#include "peer.h"
#include "policy.h"

/* The initiator of a connection from the proxy with data that lost its label. */
#define INITIATOR_LOST (~0ULL)

static __always_inline struct task_sock *task_sock_get(__u64 cookie)
{
	struct task_sock *t = bpf_map_lookup_elem(&task_socks, &cookie), new = {};

	if (t)
		return t;
	new.sent = bottom;
	new.received = bottom;
	bpf_map_update_elem(&task_socks, &cookie, &new, BPF_NOEXIST);
	return bpf_map_lookup_elem(&task_socks, &cookie);
}

static __always_inline struct task *task_get(const struct subject *s, __u64 key)
{
	struct task *t = bpf_map_lookup_elem(&tasks, &key), new = {.cgroup_id = s->cgroup_id};

	if (t)
		return t;
	new.label = bottom;
	bpf_map_update_elem(&tasks, &key, &new, BPF_NOEXIST);
	return bpf_map_lookup_elem(&tasks, &key);
}

/* Joins src into the calling process, or into its pod if the pod is not in TaskScope. */
static __always_inline int join_current(const struct subject *s, const struct label *src, const struct remote *from)
{
	bool in_task = (s->pod.flags & (POD_TASK_SCOPE | POD_TASK_JOIN)) == POD_TASK_SCOPE;
	struct task *t = in_task ? task_get(s, current_task_key()) : NULL;

	if (!t)
		return join_pod(s, src, from, 0, current_tgid());
	return join(&t->label, src) < 0 ? -1 : 0;
}

/*
 * Assigns the label of data that arrived on a socket. A process can wait in
 * recvmsg after its hook ran, so the label goes to the recorded reader now.
 */
static __always_inline int assign_received(const struct subject *s, struct task_sock *t, const struct label *src,
					   const struct remote *from)
{
	struct task *task;
	__u64 reader;

	if (join(&t->received, src) < 0)
		return -1;
	if (READ_ONCE(t->flags) & TASK_SOCK_SHARED)
		return join_pod(s, src, from, 0, 0);
	reader = READ_ONCE(t->reader);
	if (!reader)
		return 0;
	/* If the reader ends now, a new process can get this label: too high, never too low. */
	task = bpf_map_lookup_elem(&tasks, &reader);
	return task && join(&task->label, src) < 0 ? -1 : 0;
}

/*
 * Records the calling process as the reader. The atomic operations order the
 * record before the read of t->received, so a label cannot pass between them.
 */
static __always_inline void set_reader(const struct subject *s, struct task_sock *t)
{
	__u64 key = current_task_key(), old = READ_ONCE(t->reader);

	if (!task_get(s, key)) {
		__sync_fetch_and_or(&t->flags, TASK_SOCK_SHARED);
		return;
	}
	if (old == key)
		return;
	if (old && bpf_map_lookup_elem(&tasks, &old)) {
		__sync_fetch_and_or(&t->flags, TASK_SOCK_SHARED);
		return;
	}
	if (__sync_val_compare_and_swap(&t->reader, old, key) != old)
		__sync_fetch_and_or(&t->flags, TASK_SOCK_SHARED);
}

struct endpoints {
	struct remote remote;
	struct addr local;
};

/*
 * Returns false if the socket has no peer. sk can be a pointer without a type,
 * so all reads go through a helper.
 */
static __always_inline bool read_endpoints(const struct sock *sk, struct endpoints *e)
{
	if (BPF_CORE_READ(sk, __sk_common.skc_family) == AF_INET) {
		set_mapped(&e->remote.addr, BPF_CORE_READ(sk, __sk_common.skc_daddr));
		set_mapped(&e->local, BPF_CORE_READ(sk, __sk_common.skc_rcv_saddr));
	} else {
		BPF_CORE_READ_INTO(&e->remote.addr, sk, __sk_common.skc_v6_daddr);
		BPF_CORE_READ_INTO(&e->local, sk, __sk_common.skc_v6_rcv_saddr);
	}
	e->remote.port = BPF_CORE_READ(sk, __sk_common.skc_dport);
	e->remote.protocol = wire_protocol(BPF_CORE_READ(sk, sk_protocol));
	e->remote.pad = 0;
	return e->remote.port != 0;
}

static __always_inline bool is_inet(const struct sock *sk)
{
	__u16 family = BPF_CORE_READ(sk, __sk_common.skc_family);

	return family == AF_INET || family == AF_INET6;
}

static __always_inline bool is_mptcp(const struct sock *sk)
{
	return BPF_CORE_READ(sk, sk_protocol) == MPTCP;
}

/*
 * The source is not a governed pod, but the packet can be a reply from a Service.
 * The labels for the address of this pod arrived with the real source address.
 */
static __always_inline int merge_arrived(const struct peer *service, const struct addr *to, struct label *l)
{
	struct peer *self = bpf_map_lookup_elem(&peers, to);

	if (service && geneve_reads && READ_ONCE(service->flags) & PEER_GENEVE && (!self || !is_recent(self)))
		return -1;
	if (self)
		merge(l, &self->label);
	return 0;
}

/*
 * Adds the label of data that comes from an address without the proxy. Returns
 * -1 if the sender is a governed pod and its label did not arrive. If one of the
 * nodes does not use Geneve, the node of the sender permits only the bottom label.
 * to is the address of the pod, or NULL if the ingress hook accepted the data before.
 */
static __always_inline int merge_peer(struct sock_state *state, __u32 policy, const struct remote *from,
				      const struct addr *to, struct sources *out)
{
	struct rule_key key = make_key(policy, from);
	struct label *l = &out->label;
	struct peer *peer;

	if (merge_sources(&key, state, out))
		return -1;
	/* The node of the sender permits TCP without the proxy only with the bottom label. */
	if (from->protocol == IPPROTO_TCP)
		return 0;
	peer = bpf_map_lookup_elem(&peers, &from->addr);
	if (!peer || READ_ONCE(peer->flags) & PEER_SERVICE)
		return to ? merge_arrived(peer, to, l) : 0;
	if (peer->slot) {
		struct pod_label *sender = slot_label(peer->slot);

		if (!sender)
			return -1;
		merge(l, &sender->all);
		return 0;
	}
	if (geneve_reads && READ_ONCE(peer->flags) & PEER_GENEVE && !(to ? is_recent(peer) : READ_ONCE(peer->seen_ns) != 0))
		return -1;
	merge(l, &peer->label);
	return 0;
}

/* Runs before the calling process can read data from a socket. */
static __always_inline bool before_receive(const struct subject *s, const struct sock *sk, __u64 cookie)
{
	struct endpoints e = {};
	struct sources src = {.label = bottom};
	struct task_sock *t;

	/* The hooks see the MPTCP socket, and the packets belong to its subflows. */
	if (is_mptcp(sk) || !cookie)
		return false;
	t = task_sock_get(cookie);
	if (!t) {
		report_full(s, &bottom, &e.remote);
		return false;
	}
	if (READ_ONCE(t->initiator) == INITIATOR_LOST)
		return false;
	set_reader(s, t);
	/*
	 * Data can arrive before the entry, if the pod accepted the connection or was pending.
	 * The entry can also be from a send or from a different reader.
	 */
	if (!(READ_ONCE(t->flags) & TASK_SOCK_COMPLETE)) {
		if (read_endpoints(sk, &e) && !is_loopback(&e.remote.addr) && !is_equal(&e.remote.addr, &e.local) &&
		    merge_peer(NULL, s->pod.policy, &e.remote, NULL, &src))
			return false;
		if (join(&t->received, &src.label) < 0)
			return false;
		__sync_fetch_and_or(&t->flags, TASK_SOCK_COMPLETE);
	}
	merge(&src.label, &t->received);
	return !join_current(s, &src.label, &e.remote);
}

/* Runs before a process sends data. l is the label of the process. */
static __always_inline bool before_send(const struct subject *s, struct sock *sk, const struct remote *to,
					const struct label *l)
{
	struct task_sock *t;
	struct label *sent;
	__u64 initiator;

	if (is_mptcp(sk))
		return false;
	t = task_sock_get(bpf_get_socket_cookie(sk));
	if (!t) {
		report_full(s, l, to);
		return false;
	}
	if (join(&t->sent, l) < 0)
		return false;
	initiator = READ_ONCE(t->initiator);
	if (initiator == INITIATOR_LOST)
		return false;
	if (!initiator)
		return true;
	/*
	 * The proxy deleted the label at the end of the connection, or it finds no label and
	 * ends it. If it deletes the label now, a new flow can get l: too high, never too low.
	 */
	sent = find_flow_label(initiator, FLOW_FROM_PROCESS);
	return !sent || join(sent, l) >= 0;
}
