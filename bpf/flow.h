/* SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause */
/* The flows between the processes of a pod and the wire proxy. */
#pragma once

#include "packet.h"
#include "subject.h"

#define LOOPBACK_IFINDEX 1

/*
 * The egress program writes one of these values into skb->priority of a loopback
 * packet, and the loopback device keeps it. A different process in the network
 * namespace can thus not take the place of the proxy or of its client.
 */
#define STAMP_TO_PROXY 0x6c770001
#define STAMP_FROM_PROXY 0x6c770002
/*
 * The ingress program writes this value into data from the proxy that ends a handshake.
 * The data had a label, and the accepted socket must get it. The program can see the
 * packet again, if a different CPU made the socket.
 */
#define STAMP_HANDSHAKE 0x6c770003

static __always_inline bool is_wire_port(__u32 port)
{
	return port == WIRE_PORT || port == WIRE_DNS_PORT;
}

static __always_inline struct bpf_sock *full_sock(struct __sk_buff *skb)
{
	struct bpf_sock *sk = skb->sk;

	return sk ? bpf_sk_fullsock(sk) : NULL;
}

/* Returns true if the wire proxy opened the socket, or accepted it from one of its listeners. */
static __always_inline bool is_proxied(struct bpf_sock *sk)
{
	return bpf_sk_storage_get(&proxied, sk, 0, 0) != NULL;
}

/*
 * Writes the stamp of the proxy. Returns false if a different socket has a stamp,
 * because CAP_NET_RAW is sufficient to set SO_PRIORITY.
 */
static __always_inline bool stamp_proxy(struct __sk_buff *skb)
{
	struct bpf_sock *sk = full_sock(skb);

	if (sk && is_proxied(sk)) {
		skb->priority = STAMP_FROM_PROXY;
		return true;
	}
	return skb->priority < STAMP_TO_PROXY || skb->priority > STAMP_HANDSHAKE;
}

/*
 * Checks the stamp of a packet that arrived. The packets of TCP without a payload
 * pass, because the kernel also sends them without the socket of the proxy.
 */
static __always_inline bool is_stamp_valid(struct __sk_buff *skb)
{
	struct bpf_sock *sk = full_sock(skb);
	__u32 stamp = skb->priority;
	struct packet p = {};

	if (!sk)
		return true;
	if (stamp == STAMP_TO_PROXY)
		return is_proxied(sk);
	if (is_wire_port(sk->src_port) && is_proxied(sk))
		return !parse(skb, AT_INGRESS, &p) && !p.payload;
	if (stamp == STAMP_FROM_PROXY && sk->protocol == IPPROTO_UDP) {
		struct flow_key key = {
			.netns = skb_netns(skb),
			.sport = sk->src_port,
			.dport = WIRE_DNS_PORT,
			.protocol = IPPROTO_UDP,
		};
		struct flow *f;

		if (parse(skb, AT_INGRESS, &p))
			return false;
		key.saddr = p.local;
		f = bpf_map_lookup_elem(&flows, &key);
		return f && f->cookie == bpf_get_socket_cookie(skb);
	}
	return true;
}

static __always_inline struct label *find_flow_label(__u64 cookie, __u32 direction)
{
	struct flow_label_key key = {.cookie = cookie, .direction = direction};
	struct flow_label *l = bpf_map_lookup_elem(&flow_labels, &key);

	return l ? &l->label : NULL;
}

/* Joins the label of the data to a process into l. Returns -1 if it does not exist. */
__noinline int merge_label_to(__u64 cookie, struct label *l)
{
	struct flow_label_key key = {.cookie = cookie, .direction = FLOW_TO_PROCESS};
	struct label copy;

	if (!l)
		return -1;
	if (read_entry(&flow_labels, &key, (__u64 *)&copy, sizeof(copy) / 8) != 1)
		return -1;
	merge(l, &copy);
	return 0;
}

static __always_inline bool make_flow_label(__u64 cookie, __u32 direction, __u64 cgroup_id)
{
	struct flow_label_key key = {.cookie = cookie, .direction = direction};
	struct flow_label l = {.label = bottom, .cgroup_id = cgroup_id};

	bpf_map_update_elem(&flow_labels, &key, &l, BPF_NOEXIST);
	return find_flow_label(cookie, direction) != NULL;
}

/* Returns false if the label stays. See delete_flow. */
static __always_inline bool delete_flow_label(__u64 cookie, __u32 direction)
{
	struct flow_label_key key = {.cookie = cookie, .direction = direction};

	return !bpf_map_delete_elem(&flow_labels, &key) || !bpf_map_lookup_elem(&flow_labels, &key);
}

/* Deletes the labels that only the programs delete. The proxy deletes the label of the data that it reads. */
static __always_inline bool delete_flow_labels(__u64 cookie, bool accepted)
{
	bool deleted = delete_flow_label(cookie, FLOW_TO_PROCESS);

	return (accepted || delete_flow_label(cookie, FLOW_FROM_PROCESS)) && deleted;
}

static __always_inline bool join_sent(const struct task_sock *t, __u64 cookie)
{
	struct label *l = find_flow_label(cookie, FLOW_FROM_PROCESS);

	return l && join(l, &t->sent) >= 0;
}

/*
 * Makes the labels of a flow that a process starts. A process that sends at the
 * same time finds the initiator, or its label is already in t->sent.
 */
static __always_inline bool start_labels(struct task_sock *t, __u64 cookie, __u64 cgroup_id)
{
	if (!make_flow_label(cookie, FLOW_FROM_PROCESS, cgroup_id) || !make_flow_label(cookie, FLOW_TO_PROCESS, cgroup_id))
		return false;
	__sync_lock_test_and_set(&t->initiator, cookie);
	return join_sent(t, cookie);
}

/* The kernel counts the cookies up or down from 0, so their two highest bits are equal until this mark. */
#define FLOW_ENDED (1ULL << 62)

static __always_inline bool has_ended(__u64 cookie)
{
	return (cookie ^ (cookie << 1)) >> 63;
}

#define ENOENT 2

/*
 * Before Linux 6.7, the kernel refuses a delete if the program interrupted a change of the map
 * on this CPU. This occurs in a softirq, and in some versions before Linux 6.1 also in a process
 * that preempted a different one. The entry then stays with a mark until the next flow with the
 * same key. The mark comes after the delete, because this flow can replace the entry immediately.
 * After -ENOENT, the memory can already have a new entry of the same socket.
 */
static __always_inline void delete_flow(const struct flow_key *key, __u64 cookie, bool keep)
{
	struct flow *f = bpf_map_lookup_elem(&flows, key);
	int err; /* Before Linux 6.4, the high bits of the result are not correct. */

	if (!f || f->cookie != cookie)
		return;
	err = keep ? -1 : bpf_map_delete_elem(&flows, key);
	if (err && err != -ENOENT)
		__sync_val_compare_and_swap(&f->cookie, cookie, cookie ^ FLOW_ENDED);
}

/*
 * Does not run in a softirq. Returns false if a different socket has the entry, if the map is
 * full, or if the kernel refuses the change. A socket that connects again keeps its cookie. If
 * its first entry has a mark, this function can delete its labels, and it then gets no data.
 */
static __always_inline bool add_flow(const struct flow_key *key, const struct flow *flow)
{
	struct flow *old;
	__u64 ended;

	if (!bpf_map_update_elem(&flows, key, flow, BPF_NOEXIST))
		return true;
	old = bpf_map_lookup_elem(&flows, key);
	if (!old)
		return false;
	ended = READ_ONCE(old->cookie);
	/* Only one socket gets the entry. The cookie is 0 until the update, because the destination is old. */
	if (!has_ended(ended) || __sync_val_compare_and_swap(&old->cookie, ended, 0) != ended)
		return false;
	delete_flow_labels(ended ^ FLOW_ENDED, old->accepted);
	if (!bpf_map_update_elem(&flows, key, flow, BPF_EXIST))
		return true;
	__sync_val_compare_and_swap(&old->cookie, 0, ended);
	return false;
}

/* Deletes the entry of a socket in flows, and its labels. */
static __always_inline void end_flow(struct sock_state *state, __u64 cookie)
{
	struct flow_key key = state->key;
	struct flow *f;
	bool deleted;

	if (!key.protocol)
		return;
	f = bpf_map_lookup_elem(&flows, &key);
	deleted = delete_flow_labels(cookie, f && f->cookie == cookie && f->accepted);
	delete_flow(&key, cookie, !deleted);
	state->key.protocol = 0;
}
