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

#define CLONE_FILES 0x400
#define CLONE_THREAD 0x10000
#define MAY_READ 4
#define SIGKILL 9
#define MSG_BATCH 0x40000
#define MSG_ZEROCOPY 0x4000000
#define MSG_SPLICE_PAGES 0x8000000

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

/* Returns the entry of the calling process. key is current_task_key. */
static __always_inline struct task *task_get(const struct subject *s, __u64 key)
{
	struct task *t = bpf_map_lookup_elem(&tasks, &key), *inherited, new = {.cgroup_id = s->cgroup_id};

	if (t)
		return t;
	new.label = bottom;
	inherited = inherited_task();
	if (inherited)
		merge(&new.label, &inherited->label);
	bpf_map_update_elem(&tasks, &key, &new, BPF_NOEXIST);
	return bpf_map_lookup_elem(&tasks, &key);
}

/* Runs when the memory of a new process is complete, or when it does not start. */
static __always_inline void end_fork(const struct task_struct *child)
{
	__u64 key = (__u64)child, parent;
	struct task *t = bpf_map_lookup_elem(&tasks, &key);

	if (!t)
		return;
	parent = __sync_lock_test_and_set(&t->parent, 0);
	t = parent ? bpf_map_lookup_elem(&tasks, &parent) : NULL;
	if (t)
		__sync_fetch_and_sub(&t->exposed, 1);
}

/* Joins src into a process. A call increases exposed before it reads the label, so one of the two sees the other. */
static __always_inline int join_task(const struct subject *s, struct task *t, const struct label *src,
				     const struct remote *from, __u32 pid)
{
	limit_kinds *limits = slot_limits(s->pod.slot);

	if (!limits || (!is_below(src, &t->label) && is_refused(s->cgroup_id, limits, src, from, pid)) ||
	    join(&t->label, src) < 0)
		return -1;
	full_barrier();
	if (is_refused(s->cgroup_id, limits, src, from, pid))
		return -1;
	return READ_ONCE(t->exposed) ? join_pod(s, src, from, 0, pid) : 0;
}

/* Joins src into the calling process, or into its pod if the pod is not in TaskScope. */
static __always_inline int join_current(const struct subject *s, const struct label *src, const struct remote *from)
{
	bool in_task = (s->pod.flags & (POD_TASK_SCOPE | POD_TASK_JOIN)) == POD_TASK_SCOPE;
	struct task *t = in_task ? task_get(s, current_task_key()) : NULL;

	if (!t)
		return join_pod(s, src, from, 0, current_tgid());
	return join_task(s, t, src, from, current_tgid());
}

/* A call of this process sends data that the programs cannot follow. Returns false if the process has no entry. */
static __always_inline bool expose_current(const struct subject *s)
{
	struct remote none = {};
	struct task *t;

	if (!(s->pod.flags & POD_TASK_SCOPE))
		return true;
	t = task_get(s, current_task_key());
	if (!t) {
		report_full(s, &bottom, &none);
		return false;
	}
	__sync_fetch_and_add(&t->exposed, 1);
	full_barrier();
	return true;
}

/*
 * Assigns the label of data that arrived on a socket. A process can wait in
 * recvmsg after its hook ran, so the label goes to the recorded reader now.
 */
static __always_inline int assign_received(const struct subject *s, struct task_sock *t, const struct label *src,
					   const struct remote *from)
{
	limit_kinds *limits = slot_limits(s->pod.slot);
	struct task *task;
	__u64 reader;

	/* Without this, the process could not read the other data of the socket. */
	if (!limits || (!is_below(src, &t->received) && is_refused(s->cgroup_id, limits, src, from, 0)) ||
	    join(&t->received, src) < 0)
		return -1;
	full_barrier();
	if (READ_ONCE(t->flags) & TASK_SOCK_SHARED)
		return join_pod(s, src, from, 0, 0);
	reader = READ_ONCE(t->reader);
	if (!reader)
		return 0;
	/* If the reader ends now, a new process can get this label: too high, never too low. */
	task = bpf_map_lookup_elem(&tasks, &reader);
	return task ? join_task(s, task, src, from, 0) : 0;
}

/*
 * Records the calling process as the reader. The caller then reads t->received, and
 * assign_received does the two steps in the opposite order, so one of the two sees the other.
 */
static __always_inline void set_reader(const struct subject *s, struct task_sock *t)
{
	__u64 key = current_task_key(), old = READ_ONCE(t->reader);

	if (!task_get(s, key) ||
	    (old != key && ((old && bpf_map_lookup_elem(&tasks, &old)) ||
			    __sync_val_compare_and_swap(&t->reader, old, key) != old)))
		__sync_fetch_and_or(&t->flags, TASK_SOCK_SHARED);
	full_barrier();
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

/*
 * Joins the label of a process into the label of its data on a flow with the proxy. It
 * comes after the join into t->sent, which start_labels reads after it set the initiator.
 * The proxy deletes the label at the end of the connection, or it finds no label and ends
 * it. If it deletes the label now, a new flow can get l: too high, never too low.
 */
static __always_inline bool join_proxied(const struct task_sock *t, const struct label *l)
{
	struct label *sent;
	__u64 initiator;

	full_barrier();
	initiator = READ_ONCE(t->initiator);
	if (!initiator)
		return true;
	sent = find_flow_label(initiator, FLOW_FROM_PROCESS);
	return !sent || join(sent, l) >= 0;
}

/*
 * No packet of a socket exists after its end. The proxy is an exception, because it can
 * read the memory of the process later.
 */
static __always_inline void release_memory(const struct task_sock *t)
{
	__u64 key = t->memory;
	struct task *task;

	if (!key || t->initiator)
		return;
	task = bpf_map_lookup_elem(&tasks, &key);
	if (task)
		__sync_fetch_and_sub(&task->exposed, 1);
}

static __always_inline struct send *find_send(__u64 flags)
{
	return bpf_task_storage_get(&sends, bpf_get_current_task_btf(), 0, flags);
}

/* Joins the label of the calling process into the data that a socket sent. */
static __always_inline bool join_sent_data(struct task_sock *t, const struct task *task)
{
	struct label l = bottom;

	full_barrier();
	merge(&l, &task->label);
	return join(&t->sent, &l) >= 0 && join_proxied(t, &l);
}

/*
 * The packets of the last call of this thread can leave later, so the socket gets the
 * label that the process has now. If this fails, the call stays open: the egress program
 * continues to use the label of the process, and drops the packets if it does not exist.
 */
static __always_inline bool end_send(struct send *send)
{
	struct task_sock *t;
	struct task *task;
	__u64 cookie, key;

	if (!send || !send->cookie)
		return true;
	key = current_task_key();
	cookie = send->cookie;
	task = bpf_map_lookup_elem(&tasks, &key);
	t = bpf_map_lookup_elem(&task_socks, &cookie);
	if (!task || (t && !join_sent_data(t, task)))
		return false;
	send->cookie = 0;
	if (!send->counted) {
		__sync_fetch_and_sub(&task->exposed, 1);
	} else if (t) {
		bpf_spin_lock(&t->lock);
		t->calls--;
		bpf_spin_unlock(&t->lock);
	}
	return true;
}

/*
 * A call can copy data that is newer than its hook. While it runs, the egress program thus
 * uses the present label of the process. The socket has space for one process. If a different
 * process has a call at the same time, each new label of that process also joins the pod.
 */
static __always_inline void start_send(struct send *send, __u64 cookie, struct task_sock *t, __u64 key,
				       struct task *task)
{
	bpf_spin_lock(&t->lock);
	send->counted = !t->calls || t->writer == key;
	if (send->counted) {
		t->writer = key;
		t->calls++;
	}
	bpf_spin_unlock(&t->lock);
	send->cookie = cookie;
	if (!send->counted)
		__sync_fetch_and_add(&task->exposed, 1);
}

/* Runs before a process sends data. Adds the label of the process to l. */
static __always_inline bool before_send(const struct subject *s, struct sock *sk, const struct msghdr *msg,
					const struct remote *to, struct label *l)
{
	__u64 key = current_task_key();
	struct task_sock *t;
	struct send *send;
	struct task *task;
	__u64 cookie;

	if (is_mptcp(sk))
		return false;
	cookie = bpf_get_socket_cookie(sk);
	t = task_sock_get(cookie);
	task = task_get(s, key);
	send = find_send(BPF_LOCAL_STORAGE_GET_F_CREATE);
	if (!t || !task || !send) {
		report_full(s, l, to);
		return false;
	}
	/* The end of the last call can be missing. */
	if (!end_send(send))
		return false;
	start_send(send, cookie, t, key, task);
	send->batch = !!(msg->msg_flags & MSG_BATCH);
	/* The process can change this memory until the last packet of the socket left the pod. */
	if (msg->msg_flags & (MSG_ZEROCOPY | MSG_SPLICE_PAGES)) {
		__sync_fetch_and_add(&task->exposed, 1);
		if (__sync_val_compare_and_swap(&t->memory, 0, key) == key)
			__sync_fetch_and_sub(&task->exposed, 1);
	}
	full_barrier();
	merge(l, &task->label);
	return join(&t->sent, l) >= 0 && join_proxied(t, l) && READ_ONCE(t->initiator) != INITIATOR_LOST;
}

/*
 * Adds the label of a process that has a call on the socket. A call joins its label into
 * t->sent before it ends, so read t->sent after this function. Returns -1 if the label is
 * not known.
 */
static __always_inline int merge_writer(const struct task_sock *t, struct label *out)
{
	struct task *task;
	__u64 writer;

	if (READ_ONCE(t->calls)) {
		writer = READ_ONCE(t->writer);
		task = bpf_map_lookup_elem(&tasks, &writer);
		if (task)
			merge(out, &task->label);
		else if (READ_ONCE(t->calls))
			return -1;
	}
	full_barrier();
	return 0;
}
