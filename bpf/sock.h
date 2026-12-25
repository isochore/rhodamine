/* SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause */
/* Finds the socket at the other end of a connection. */
#pragma once

#include "packet.h"
#include "subject.h"

_Static_assert(sizeof(struct tcp_ends) == sizeof(((struct bpf_sock_tuple *)0)->ipv6), "tcp_ends is an IPv6 tuple");

/* Returns the size of the tuple. */
static __always_inline __u32 make_tuple(const struct tcp_ends *e, struct bpf_sock_tuple *t)
{
	__builtin_memcpy(&t->ipv6, e, sizeof(t->ipv6));
	if (!is_mapped(&e->daddr))
		return sizeof(t->ipv6);
	t->ipv4.saddr = e->saddr.w[3];
	t->ipv4.daddr = e->daddr.w[3];
	t->ipv4.sport = e->sport;
	t->ipv4.dport = e->dport;
	return sizeof(t->ipv4);
}

/* Finds the socket of the client. A client that the node only forwards has none. */
static __always_inline bool is_node_client(struct __sk_buff *skb, const struct tcp_ends *e, __u64 netns)
{
	struct bpf_sock_tuple tuple;
	__u32 size = make_tuple(e, &tuple);
	struct bpf_sock *sk;
	bool found;

	sk = bpf_sk_lookup_tcp(skb, &tuple, size, netns, 0);
	if (!sk)
		return false;
	found = sk->state != BPF_TCP_LISTEN && kubepods_level &&
		bpf_sk_ancestor_cgroup_id(sk, kubepods_level) != kubepods_id;
	bpf_sk_release(sk);
	return found;
}

/*
 * Returns true if the pod accepted the connection of the packet from a process of
 * the node. A SYN-ACK belongs to the listener. An entry in clients is then from an
 * earlier connection of the same socket.
 */
static __always_inline bool replies_to_node(struct __sk_buff *skb, struct bpf_sock *sk, const struct subject *s,
					    const struct packet *p, enum hook at)
{
	struct tcp_ends ends = {.saddr = p->local, .daddr = p->remote.addr, .dport = p->remote.port};
	__u64 cookie = bpf_get_socket_cookie(skb), kind;
	bool found;
	int known = 0;

	if (!sk || p->remote.protocol != IPPROTO_TCP || !s->pod.node_netns)
		return false;
	if (at == AT_TC || sk->state != BPF_TCP_LISTEN) {
		known = read_entry(&clients, &cookie, &kind, 1);
		if (known <= 0)
			return false;
		/* tc has no bpf_sk_ancestor_cgroup_id. The packet goes through egress again. */
		if (kind != CLIENT_UNKNOWN || at == AT_TC)
			return kind == CLIENT_NODE;
	}
	ends.sport = bpf_htons(sk->src_port);
	found = is_node_client(skb, &ends, s->pod.node_netns - 1);
	kind = found ? CLIENT_NODE : CLIENT_OTHER;
	if (known)
		bpf_map_update_elem(&clients, &cookie, &kind, BPF_EXIST);
	return found;
}
