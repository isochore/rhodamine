/* SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause */
/*
 * TaskScope: the subject is a process. The label of a process is the join of its
 * entry in tasks and the label of the pod. If data has no one process that
 * receives it, the pod gets the label.
 */
#pragma once

#include "policy.h"

static __always_inline struct task_sock *task_sock_get(__u64 cookie, bool *created)
{
	struct task_sock *t = bpf_map_lookup_elem(&task_socks, &cookie), new = {};

	if (created)
		*created = !t;
	if (t)
		return t;
	new.sent = bottom;
	new.received = bottom;
	bpf_map_update_elem(&task_socks, &cookie, &new, BPF_NOEXIST);
	return bpf_map_lookup_elem(&task_socks, &cookie);
}

static __always_inline struct task *task_get(const struct subject *s, __u32 tgid)
{
	struct task *t = bpf_map_lookup_elem(&tasks, &tgid), new = {.cgroup_id = s->cgroup_id};

	if (t)
		return t;
	new.label = bottom;
	bpf_map_update_elem(&tasks, &tgid, &new, BPF_NOEXIST);
	return bpf_map_lookup_elem(&tasks, &tgid);
}

/* Joins src into the calling process. */
static __always_inline int join_current(const struct subject *s, const struct label *src, const struct remote *from)
{
	struct task *t = s->pod.flags & POD_TASK_JOIN ? NULL : task_get(s, current_tgid());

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
	__u32 reader;

	if (join(&t->received, src) < 0)
		return -1;
	if (READ_ONCE(t->shared))
		return join_pod(s, src, from, 0, 0);
	reader = READ_ONCE(t->reader);
	if (!reader)
		return 0;
	task = bpf_map_lookup_elem(&tasks, &reader);
	return task && join(&task->label, src) < 0 ? -1 : 0;
}

/*
 * Records the calling process as the reader. The atomic operations order the
 * record before the read of t->received, so a label cannot pass between them.
 */
static __always_inline void set_reader(const struct subject *s, struct task_sock *t)
{
	__u32 tgid = current_tgid(), old = READ_ONCE(t->reader);

	if (!task_get(s, tgid)) {
		__sync_fetch_and_or(&t->shared, 1);
		return;
	}
	if (old == tgid)
		return;
	if (old && bpf_map_lookup_elem(&tasks, &old)) {
		__sync_fetch_and_or(&t->shared, 1);
		return;
	}
	if (__sync_val_compare_and_swap(&t->reader, old, tgid) != old)
		__sync_fetch_and_or(&t->shared, 1);
}

struct endpoints {
	struct remote remote;
	struct addr local;
	__u16 local_port; /* host byte order */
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
	e->local_port = BPF_CORE_READ(sk, __sk_common.skc_num);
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

static __always_inline __u16 packet_family(const struct addr *a)
{
	return is_mapped(a) ? AF_INET : AF_INET6;
}

/*
 * Sets the key of a connection between the application and the proxy. Returns
 * false if the connection cannot be one.
 */
static __always_inline bool proxied_key(const struct endpoints *e, __u64 netns, struct flow_key *key)
{
	*key = (struct flow_key){
		.netns = netns,
		.family = packet_family(&e->remote.addr),
		.protocol = e->remote.protocol,
	};
	if (is_loopback(&e->remote.addr) &&
	    e->remote.port == bpf_htons(e->remote.protocol == IPPROTO_UDP ? WIRE_DNS_PORT : WIRE_PORT)) {
		key->port = e->local_port;
		return true;
	}
	if (e->remote.protocol == IPPROTO_TCP && is_equal(&e->remote.addr, &e->local)) {
		key->port = bpf_ntohs(e->remote.port);
		key->inbound = 1;
		return true;
	}
	return false;
}

static __always_inline __u64 sock_netns(const struct sock *sk)
{
	return BPF_CORE_READ(sk, __sk_common.skc_net.net, net_cookie);
}

/*
 * Adds the label of data that comes from an address without the proxy. Returns
 * -1 if the sender is a governed pod and its label did not arrive. If Geneve is
 * not active, the node of the sender permits only the bottom label.
 */
static __always_inline int merge_peer(const struct matches *m, const struct remote *from, struct label *l,
				      __u32 *rule)
{
	struct peer *peer = bpf_map_lookup_elem(&peers, &from->addr);

	*rule = merge_sources(m, l);
	if (!peer)
		return 0;
	if (peer->slot) {
		struct pod_label *sender = slot_label(peer->slot);

		if (!sender)
			return -1;
		merge(l, &sender->all);
		return 0;
	}
	if (geneve_active && !READ_ONCE(peer->known))
		return -1;
	merge(l, &peer->label);
	return 0;
}

/* Runs before the calling process can read data from a socket. */
static __always_inline bool before_receive(const struct subject *s, const struct sock *sk, __u64 cookie)
{
	struct endpoints e = {};
	struct label src = bottom;
	struct flow_key key;
	struct label *l;
	struct task_sock *t;
	bool created;

	/* The hooks see the MPTCP socket, and the packets belong to its subflows. */
	if (is_mptcp(sk) || !cookie)
		return false;
	t = task_sock_get(cookie, &created);
	if (!t) {
		report_full(s, &bottom, &e.remote);
		return false;
	}
	set_reader(s, t);
	if (read_endpoints(sk, &e)) {
		if (proxied_key(&e, sock_netns(sk), &key)) {
			l = bpf_map_lookup_elem(&flow_labels, &key);
			if (l)
				merge(&src, l);
		} else if (created && !is_loopback(&e.remote.addr)) {
			struct matches m;
			__u32 rule;

			/* The packets of an accepted socket had no entry until now. */
			find_rules(s->pod.policy, &e.remote, NULL, &m);
			if (merge_peer(&m, &e.remote, &src, &rule))
				return false;
		}
	}
	if (READ_ONCE(t->shared) && join_pod(s, &src, &e.remote, 0, current_tgid()))
		return false;
	merge(&src, &t->received);
	return !join_current(s, &src, &e.remote);
}

/* Runs before a process sends data. l is the label of the process. */
static __always_inline bool before_send(const struct subject *s, struct sock *sk, const struct endpoints *e,
					const struct label *l)
{
	struct task_sock *t;
	struct flow_key key;
	struct flow *flow;

	if (is_mptcp(sk))
		return false;
	t = task_sock_get(bpf_get_socket_cookie(sk), NULL);
	if (!t) {
		report_full(s, l, &e->remote);
		return false;
	}
	if (join(&t->sent, l) < 0)
		return false;
	if (!proxied_key(e, sock_netns(sk), &key))
		return true;
	flow = bpf_map_lookup_elem(&flows, &key);
	return !flow || join(&flow->sender, l) >= 0;
}
