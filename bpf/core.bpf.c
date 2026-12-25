/* SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause */
/* The programs of docs/internals/datapath.md. */
#include "vmlinux.h"
#include <linux/bpf.h>
#include <linux/pkt_cls.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "sock.h"
#include "unix.h"
#include "border.h"
#include "volume.h"

#define EPERM 1
#define ENOMEM 12
#define EACCES 13
#define EINVAL 22
#define ENOPROTOOPT 92

#define AF_UNIX 1
#define AF_NETLINK 16
#define AF_ALG 38
#define TCP_SAVED_SYN 28
#define TCP_ZEROCOPY_RECEIVE 35

#define SOCK_STREAM 1
#define SOCK_DGRAM 2

#define KEY_NEED_WRITE 3
#define KEY_NEED_SEARCH 4
#define KEY_POSSESSED 1ULL
#define KEY_FLAG_IN_QUOTA (1 << 2)

#define DROP 0
#define PASS 1

char _license[] SEC("license") = "Dual BSD/GPL";

/*
 * The verifier must see one constant on each path of an LSM program. Clang can
 * compute the value from the condition, and then the range is not known.
 */
#define RETURN_ERRNO(condition, errno)                          \
	do {                                                    \
		if (condition) {                                \
			int ret;                                \
			asm volatile("%0 = %1" : "=r"(ret) : "i"(-(errno))); \
			return ret;                             \
		}                                               \
	} while (0)

/* A pod that the agent does not know yet. */
static __always_inline int unregistered(struct __sk_buff *skb, const struct subject *s, struct packet *p, enum hook at)
{
	if (skb->ifindex == LOOPBACK_IFINDEX || skb_netns(skb) == host_netns)
		return PASS;
	parse(skb, at, p);
	report_unregistered(s, &p->remote);
	return block_unregistered ? DROP : PASS;
}

/*
 * Gives a socket the entry of its last packet and deletes the one before it. Two threads
 * can send from one socket at the same time. Each entry must exist before this step, so
 * that the thread that replaces its key also deletes it.
 */
static __always_inline void replace_key(struct sock_state *state, const struct flow_key *key, __u64 cookie)
{
	struct bpf_spin_lock *lock = &((struct locked_state *)state)->lock;
	struct flow_key last;

	bpf_spin_lock(lock);
	last = state->key;
	state->key = *key;
	bpf_spin_unlock(lock);
	if (last.protocol && (last.sport != key->sport || !is_equal(&last.saddr, &key->saddr)))
		delete_flow(&last, cookie, false);
}

/*
 * The source of a UDP packet is not known in the hooks of the socket, so the
 * packet to the proxy records the original destination. Two sockets can have one
 * address with SO_REUSEADDR, and only the first one gets the entry.
 */
static __always_inline bool record_dns(struct __sk_buff *skb, const struct subject *s, struct sock_state *state,
				       const struct flow_key *key)
{
	struct remote to = {.addr = state->flow.daddr, .port = state->flow.dport, .protocol = IPPROTO_UDP};
	__u64 cookie = bpf_get_socket_cookie(skb);
	struct task_sock *t;
	struct flow *f;
	bool added;

	state->flow.cookie = cookie;
	added = add_flow(key, &state->flow);
	f = bpf_map_lookup_elem(&flows, key);
	if (!f) {
		report_full(s, &bottom, &to);
		return false;
	}
	if (f->cookie != cookie)
		return false;
	replace_key(state, key, cookie);
	/* The socket can have a new destination. */
	if (!added && bpf_map_update_elem(&flows, key, &state->flow, BPF_EXIST))
		return false;
	if (!(s->pod.flags & POD_TASK_SCOPE))
		return true;
	t = bpf_map_lookup_elem(&task_socks, &cookie);
	if (!t)
		return false;
	if (READ_ONCE(t->initiator))
		return join_sent(t, cookie);
	if (start_labels(t, cookie, s->cgroup_id))
		return true;
	report_full(s, &bottom, &to);
	return false;
}

/* Writes the stamp of a redirected socket. The packets need an entry in flows. */
static __always_inline int stamp_client(struct __sk_buff *skb, const struct subject *s, const struct packet *p)
{
	struct bpf_sock *sk = full_sock(skb);
	struct sock_state *state;

	if (!sk)
		return DROP;
	if (!is_loopback(&p->remote.addr) || !is_wire_port(bpf_ntohs(p->remote.port)))
		return PASS;
	state = bpf_sk_storage_get(&socks, sk, 0, 0);
	if (sk->type == SOCK_STREAM && sk->protocol == IPPROTO_TCP) {
		/* sock_ops made the entry before the SYN. A local client can have the port too. */
		if (!state || !state->key.protocol)
			return sk->state == BPF_TCP_SYN_SENT ? DROP : PASS;
	} else if (sk->type == SOCK_DGRAM && sk->protocol == IPPROTO_UDP && p->remote.port == bpf_htons(WIRE_DNS_PORT)) {
		struct flow_key key = {
			.netns = skb_netns(skb),
			.saddr = p->local,
			.sport = sk->src_port,
			.dport = WIRE_DNS_PORT,
			.protocol = IPPROTO_UDP,
		};

		if (!state || !state->redirected || !record_dns(skb, s, state, &key))
			return DROP;
	} else {
		/* A raw socket can send with the address of a different client. */
		return DROP;
	}
	skb->priority = STAMP_TO_PROXY;
	return PASS;
}

static __always_inline bool is_own(const struct subject *s, const struct addr *a)
{
	struct peer *self = bpf_map_lookup_elem(&peers, a);

	return self && self->slot == s->pod.slot;
}

/*
 * A direct packet to a governed pod arrives without its label, unless both nodes
 * use Geneve and the source address leads to the label. With TCP, only the proxy
 * carries a label.
 */
static __always_inline bool carries_label(const struct subject *s, const struct packet *p, const struct peer *to,
					  const struct label *l)
{
	struct pod_label *slot;

	if (p->remote.protocol == IPPROTO_TCP || p->unlabeled || !gets_label(to) || !is_own(s, &p->local))
		return false;
	slot = slot_label(s->pod.slot);
	return slot && is_below(l, &slot->all);
}

static __always_inline struct sock_state *find_state(struct bpf_sock *sk)
{
	return sk ? bpf_sk_storage_get(&socks, sk, 0, 0) : NULL;
}

/*
 * The label of the data that a socket of a pod sends. Returns -1 if it is not known. A
 * packet without payload has no data of a call that runs now.
 */
static __always_inline int packet_label(struct __sk_buff *skb, const struct subject *s, bool payload, struct label *out)
{
	struct pod_label *slot = slot_label(s->pod.slot);

	*out = bottom;
	if (!slot)
		return -1;
	merge(out, &slot->all);
	if (s->pod.flags & POD_TASK_SCOPE) {
		__u64 cookie = bpf_get_socket_cookie(skb);
		struct task_sock *t = bpf_map_lookup_elem(&task_socks, &cookie);

		if (!t)
			return 0;
		if (payload && merge_writer(t, out))
			return -1;
		merge(out, &t->sent);
	}
	return 0;
}

/* TaskScope: the proxy finds the label of the data in flow_labels. */
static __always_inline bool label_proxied(struct __sk_buff *skb)
{
	__u64 cookie = bpf_get_socket_cookie(skb);
	struct task_sock *t = bpf_map_lookup_elem(&task_socks, &cookie);
	struct label l = bottom;

	if (!t || !READ_ONCE(t->initiator))
		return true;
	return !merge_writer(t, &l) && (is_bottom(&l) || join_proxied(t, &l));
}

/* Applies the guards for the remote end of a packet. */
static __always_inline int check_packet(struct __sk_buff *skb, const struct subject *s, const struct packet *p,
					enum hook at)
{
	struct verdict v = {};
	struct bpf_sock *sk;
	struct peer *peer;
	struct label l;
	bool labeled;

	if (packet_label(skb, s, p->payload, &l))
		return DROP;
	peer = bpf_map_lookup_elem(&peers, &p->remote.addr);
	labeled = !is_bottom(&l);
	if (labeled || s->pod.flags & POD_CLOSED) {
		struct rule_key key = make_key(s->pod.policy, &p->remote);
		struct sock_state *state;

		sk = is_frame(at) ? NULL : full_sock(skb);
		state = find_state(sk);
		if (peer && labeled && !carries_label(s, p, peer, &l))
			v.denied = true;
		else
			check_rules(&key, state, &l, select_route(&p->remote, peer, false), &v);
		if ((v.denied || v.audited) &&
		    (is_frame(at) ? guest_replies_to_node(skb, s, p) : replies_to_node(skb, sk, s, p, at)))
			return PASS;
	}
	/* The receiver sees a different source address if this is a reply from a Service. */
	if (peer && peer->slot && p->remote.protocol != IPPROTO_TCP && !v.denied)
		v.denied = join_peer(peer, &l) < 0;
	/* In tc, the event of the audit exists already. */
	if (at != AT_TC || v.denied)
		report_verdict(s, &l, &p->remote, &v, 0);
	return v.denied ? DROP : PASS;
}

/*
 * A packet that the pod sends to itself can have the address of a different host as its
 * source. The kernel then sends its answer to that host. The answer can contain the data,
 * and it does not come from a socket of the pod. Replaces p with this answer.
 */
static __always_inline bool find_answer(const struct subject *s, struct packet *p)
{
	struct addr own = p->remote.addr;

	if (is_loopback(&p->local) || is_equal(&p->local, &own) || is_own(s, &p->local))
		return false;
	p->remote = (struct remote){.addr = p->local, .protocol = IPPROTO_ICMP};
	p->local = own;
	p->unlabeled = true;
	return true;
}

/* A raw socket also gets the packets of TCP, and it gives all their headers to the process. */
static __always_inline bool is_tcp(const struct bpf_sock *sk)
{
	return sk && sk->protocol == IPPROTO_TCP && sk->type == SOCK_STREAM;
}

/*
 * SMC starts with a TCP connection and then sends its data through shared memory or RDMA.
 * A process can also change a TCP socket to SMC with the option TCP_ULP.
 */
static __always_inline bool starts_smc(struct __sk_buff *skb)
{
	struct tcp_sock *sk = (struct tcp_sock *)BPF_CORE_READ((struct sk_buff *)skb, sk);

	return is_tcp(full_sock(skb)) && bpf_core_field_exists(sk->syn_smc) && BPF_CORE_READ_BITFIELD_PROBED(sk, syn_smc);
}

SEC("cgroup_skb/egress")
int egress(struct __sk_buff *skb)
{
	struct packet p = {};
	struct subject s;

	if (skb->ifindex == LOOPBACK_IFINDEX && !stamp_proxy(skb))
		return DROP;
	if (!find_subject(skb, skb_ancestor, &s))
		return PASS;
	if (!s.registered)
		return unregistered(skb, &s, &p, AT_EGRESS);
	if (!s.pod.policy)
		return PASS;
	if (parse(skb, AT_EGRESS, &p))
		return DROP;
	if (skb->ifindex == LOOPBACK_IFINDEX) {
		if (stamp_client(skb, &s, &p) == DROP)
			return DROP;
		if (s.pod.flags & POD_TASK_SCOPE && p.payload && !label_proxied(skb))
			return DROP;
		if (!find_answer(&s, &p))
			return PASS;
	}
	if (p.syn && starts_smc(skb)) {
		report_verdict(&s, &bottom, &p.remote, &(struct verdict){.denied = true}, 0);
		return DROP;
	}
	return check_packet(skb, &s, &p, AT_EGRESS);
}

/*
 * Returns false if the pod cannot change the data of the packet. Not all kernels set
 * the flag for UDP, and a packet without a socket comes from a different namespace.
 */
static __always_inline bool has_shared_pages(struct __sk_buff *skb)
{
	struct sk_buff *b = (struct sk_buff *)skb;
	struct skb_shared_info *info;
	struct sock *sk;

	if ((void *)(long)skb->data_end - (void *)(long)skb->data == skb->len)
		return false;
	/* Linux 6.2 can read this memory without a helper, which is faster. */
	if (bpf_ksym_exists(bpf_rdonly_cast)) {
		b = bpf_cast_to_kern_ctx(skb);
		info = bpf_rdonly_cast(b->head + b->end, bpf_core_type_id_kernel(struct skb_shared_info));
		sk = b->sk;
		return !sk || sk->sk_protocol != IPPROTO_TCP || info->flags & SKBFL_SHARED_FRAG;
	}
	info = (struct skb_shared_info *)(BPF_CORE_READ(b, head) + BPF_CORE_READ(b, end));
	return BPF_CORE_READ(b, sk, sk_protocol) != IPPROTO_TCP || BPF_CORE_READ(info, flags) & SKBFL_SHARED_FRAG;
}

/* This is also true for a packet of a virtual machine that refers to the memory of the machine. */
static __always_inline bool refers_to_pages(struct __sk_buff *skb)
{
	struct sk_buff *b = bpf_cast_to_kern_ctx(skb);
	struct skb_shared_info *info = bpf_rdonly_cast(b->head + b->end, bpf_core_type_id_kernel(struct skb_shared_info));

	return info->flags & SKBFL_SHARED_FRAG;
}

/*
 * With sendfile(), splice(), and MSG_ZEROCOPY, a packet refers to pages that the pod can
 * change after egress. The receiver can read them much later. This function gives the
 * packet its own copy and then applies the guards again.
 */
static __always_inline int copy_shared(struct __sk_buff *skb)
{
	struct packet p = {};
	struct subject s;
	struct label l;
	bool governed;

	if (!has_shared_pages(skb))
		return TC_ACT_UNSPEC;
	governed = find_subject(skb, skb_ancestor, &s) && s.pod.policy;
	/* A packet from an inner network namespace has no socket here. */
	if (!governed && skb->sk)
		return TC_ACT_UNSPEC;
	if (bpf_skb_pull_data(skb, skb->len))
		return TC_ACT_SHOT; /* TCP sends the data again. */
	if (!governed)
		return TC_ACT_UNSPEC;
	/* A pod raises its label before it writes the new data. */
	full_barrier();
	/* The guards need the port, which only the first fragment has. */
	if (parse(skb, AT_TC, &p))
		return packet_label(skb, &s, true, &l) || !is_bottom(&l) ? TC_ACT_SHOT : TC_ACT_UNSPEC;
	return check_packet(skb, &s, &p, AT_TC) == DROP ? TC_ACT_SHOT : TC_ACT_UNSPEC;
}

SEC("tc")
int copy_pages(struct __sk_buff *skb)
{
	return copy_shared(skb);
}

/* With TCP_SAVE_SYN, a process can read all headers of the first packet of a client. */
static __always_inline bool saves_syn(struct __sk_buff *skb, const struct bpf_sock *sk)
{
	struct tcp_sock *listener;

	if (sk->state != BPF_TCP_LISTEN)
		return false;
	listener = (struct tcp_sock *)BPF_CORE_READ((struct sk_buff *)skb, sk);
	return BPF_CORE_READ_BITFIELD_PROBED(listener, save_syn);
}

/* An accepted connection has no state from the connect hook. */
static __always_inline int keep_accepted(struct bpf_sock *sk, const struct rule_key *key)
{
	struct sock_state *state;

	if (!sk || sk->protocol != IPPROTO_TCP || sk->state == BPF_TCP_LISTEN)
		return 0;
	state = bpf_sk_storage_get(&socks, sk, 0, BPF_SK_STORAGE_GET_F_CREATE);
	return state ? record_rules(key, state, true) : -1;
}

/* TaskScope: finds the process that gets the label of a packet. */
static __always_inline int receive_task(struct __sk_buff *skb, const struct subject *s, const struct bpf_sock *sk,
					const struct packet *p, const struct label *src, bool fqdn)
{
	__u64 cookie = bpf_get_socket_cookie(skb);
	struct task_sock *t = bpf_map_lookup_elem(&task_socks, &cookie);

	if (s->pod.flags & POD_TASK_JOIN)
		return join_pod(s, src, &p->remote, 0, 0);
	/*
	 * The packet can be the last one of the handshake, and then the socket is
	 * the listener. The first recvmsg of the accepted socket finds the label
	 * again. An FQDN rule can end before that, so the pod gets its label now.
	 */
	if (!t && is_tcp(sk))
		return fqdn ? join_pod(s, src, &p->remote, 0, 0) : 0;
	if (!t)
		t = task_sock_get(cookie);
	if (!t)
		return join_pod(s, src, &p->remote, 0, 0);
	return assign_received(s, t, src, &p->remote);
}

/* TaskScope: data from the proxy has its label in flow_labels. */
static __always_inline int receive_proxied(struct __sk_buff *skb, const struct subject *s, struct bpf_sock *sk,
					   const struct packet *p)
{
	__u64 cookie = bpf_get_socket_cookie(skb);
	struct task_sock *t = bpf_map_lookup_elem(&task_socks, &cookie);
	__u64 initiator = t ? READ_ONCE(t->initiator) : 0;
	struct label src = bottom;

	if (sk->state == BPF_TCP_LISTEN) {
		limit_kinds *limits = slot_limits(s->pod.slot);
		struct label *l;
		/* The data ends the handshake. sock_ops gives the label to the accepted socket. */
		struct flow_key key = {
			.netns = skb_netns(skb),
			.saddr = p->remote.addr,
			.sport = bpf_ntohs(p->remote.port),
			.dport = sk->src_port,
			.protocol = IPPROTO_TCP,
		};
		struct flow *f = bpf_map_lookup_elem(&flows, &key);

		l = f ? find_flow_label(f->cookie, FLOW_TO_PROCESS) : NULL;
		if (!limits || !l || is_refused(s->cgroup_id, limits, l, &p->remote, 0))
			return DROP;
		skb->priority = STAMP_HANDSHAKE;
		return PASS;
	}
	if (!initiator || merge_label_to(initiator, &src))
		return DROP;
	return receive_task(skb, s, sk, p, &src, false) ? DROP : PASS;
}

/* A redirected socket gets data only from the proxy. */
static __always_inline int receive_local(struct __sk_buff *skb, const struct subject *s)
{
	bool stamped = skb->priority == STAMP_FROM_PROXY || skb->priority == STAMP_HANDSHAKE;
	struct bpf_sock *sk = full_sock(skb);
	struct sock_state *state;
	struct packet p = {};

	if (!sk)
		return DROP;
	if (stamped && !(s->pod.flags & POD_TASK_SCOPE))
		return PASS;
	if (!stamped) {
		state = bpf_sk_storage_get(&socks, sk, 0, 0);
		if (!state || !state->redirected)
			return PASS;
	}
	if (parse(skb, AT_INGRESS, &p))
		return DROP;
	if (!p.payload)
		return PASS;
	if (stamped)
		return receive_proxied(skb, s, sk, &p);
	return p.remote.protocol == IPPROTO_UDP && !is_wire_port(bpf_ntohs(p.remote.port)) ? PASS : DROP;
}

SEC("cgroup_skb/ingress")
int ingress(struct __sk_buff *skb)
{
	struct packet p = {};
	struct sources src = {.label = bottom};
	struct sock_state *state;
	struct rule_key key;
	struct bpf_sock *sk;
	struct subject s;

	if (skb->ifindex == LOOPBACK_IFINDEX && !is_stamp_valid(skb))
		return DROP;
	if (!find_subject(skb, skb_ancestor, &s))
		return PASS;
	if (!s.registered)
		return unregistered(skb, &s, &p, AT_INGRESS);
	if (!s.pod.policy)
		return PASS;
	if (skb->ifindex == LOOPBACK_IFINDEX)
		return receive_local(skb, &s);
	if (parse(skb, AT_INGRESS, &p))
		return DROP;
	sk = full_sock(skb);
	if (!p.payload && is_tcp(sk) && !saves_syn(skb, sk))
		return PASS;

	state = find_state(sk);
	key = make_key(s.pod.policy, &p.remote);
	if (merge_peer(state, s.pod.policy, &p.remote, &p.local, &src)) {
		struct verdict v = {.denied = true};

		report_verdict(&s, &src.label, &p.remote, &v, 0);
		return DROP;
	}
	if (!state && src.has_fqdn && keep_accepted(sk, &key))
		return DROP;
	if (is_bottom(&src.label) && !src.label.lineage)
		return PASS;
	if (s.pod.flags & POD_TASK_SCOPE)
		return receive_task(skb, &s, sk, &p, &src.label, src.has_fqdn) ? DROP : PASS;
	return join_pod(&s, &src.label, &p.remote, src.rule, 0) ? DROP : PASS;
}

static __always_inline void redirect(struct bpf_sock_addr *ctx, const struct remote *to, bool v6)
{
	if (v6 && is_mapped(&to->addr)) {
		ctx->user_ip6[3] = bpf_htonl(INADDR_LOOPBACK);
	} else if (v6) {
		ctx->user_ip6[0] = 0;
		ctx->user_ip6[1] = 0;
		ctx->user_ip6[2] = 0;
		ctx->user_ip6[3] = bpf_htonl(1);
	} else {
		ctx->user_ip4 = bpf_htonl(INADDR_LOOPBACK);
	}
	ctx->user_port = bpf_htons(to->port == bpf_htons(DNS_PORT) ? WIRE_DNS_PORT : WIRE_PORT);
}

/* Returns true if the wire proxy must get the flow. */
static __always_inline bool needs_proxy(int modes, const struct peer *peer, bool *failed_open)
{
	modes &= REDIRECT_OPEN | REDIRECT_CLOSED;
	/* Without the proxy, a flow to a peer would lose its label. */
	if (!peer && modes == REDIRECT_OPEN && !wire_is_alive()) {
		*failed_open = true;
		return false;
	}
	return modes || peer;
}

static __always_inline bool save_state(struct bpf_sock_addr *ctx, const struct subject *s, const struct remote *to,
				       const struct rule_key *key, bool has_fqdn, bool proxied, bool connect)
{
	bool create = proxied || (connect && has_fqdn);
	struct sock_state *state;

	if (!ctx->sk)
		return !create;
	state = bpf_sk_storage_get(&socks, ctx->sk, 0, create ? BPF_SK_STORAGE_GET_F_CREATE : 0);
	if (!state)
		return !create;
	if (!connect && !proxied)
		return true;
	if (record_rules(key, state, connect))
		return false;
	state->redirected = proxied;
	if (!proxied)
		return true;
	state->flow.daddr = to->addr;
	state->flow.dport = to->port;
	state->flow.policy = s->pod.policy;
	state->flow.cgroup_id = s->cgroup_id;
	return true;
}

/* Returns 0 for -EPERM. */
static __always_inline int outbound(struct bpf_sock_addr *ctx, bool v6, bool connect)
{
	struct remote to = {.port = ctx->user_port, .protocol = wire_protocol(ctx->protocol)};
	bool failed_open = false, proxied, proxiable;
	struct verdict v = {};
	struct rule_key key;
	struct subject s;
	struct peer *peer;
	struct label l;
	int modes = 0;
	__u32 pid;

	/*
	 * An accepted socket can disconnect and connect again, and a process of a different
	 * pod can do it. The new connection has no client.
	 */
	if (connect && to.protocol == IPPROTO_TCP) {
		__u64 cookie = bpf_get_socket_cookie(ctx);

		bpf_map_delete_elem(&clients, &cookie);
	}
	/* The packets of an unregistered pod are dropped, so that it tries again. */
	if (!find_governed(&s) || !s.registered)
		return PASS;
	if (v6) {
		to.addr.w[0] = ctx->user_ip6[0];
		to.addr.w[1] = ctx->user_ip6[1];
		to.addr.w[2] = ctx->user_ip6[2];
		to.addr.w[3] = ctx->user_ip6[3];
	} else {
		set_mapped(&to.addr, ctx->user_ip4);
	}
	if (process_label(&s.pod, &l))
		return DROP;
	if (connect && (s.pod.flags & POD_TASK_SCOPE)) {
		struct task_sock *t = task_sock_get(bpf_get_socket_cookie(ctx));

		if (!t) {
			report_full(&s, &l, &to);
			return DROP;
		}
		/* The ingress program sees all data of the connection. */
		__sync_fetch_and_or(&t->flags, TASK_SOCK_COMPLETE);
	}
	pid = current_tgid();
	peer = bpf_map_lookup_elem(&peers, &to.addr);
	if (is_loopback(&to.addr) || (peer && peer->slot == s.pod.slot)) {
		struct sock_state *state = ctx->sk ? bpf_sk_storage_get(&socks, ctx->sk, 0, 0) : NULL;

		if (connect && state)
			state->redirected = 0;
		/* The packet would have no entry in flows, and connect() would wait for an answer. */
		v.denied = is_loopback(&to.addr) && is_wire_port(bpf_ntohs(to.port));
		report_verdict(&s, &l, &to, &v, pid);
		return v.denied ? DROP : PASS;
	}

	key = make_key(s.pod.policy, &to);
	proxiable = is_proxiable(&to);
	if (connect || proxiable)
		modes = find_modes(&key);
	proxied = proxiable && needs_proxy(modes, peer, &failed_open);
	check_rules(&key, NULL, &l, select_route(&to, peer, proxied), &v);
	if (peer && !proxied && !gets_label(peer) && !is_bottom(&l))
		v.denied = true;
	report_verdict(&s, &l, &to, &v, pid);
	if (v.denied)
		return DROP;
	if (failed_open) {
		struct report r = {
			.cgroup_id = s.cgroup_id,
			.label = &l,
			.remote = &to,
			.pid = pid,
			.kind = EVENT_FAIL_OPEN,
		};

		emit(&r);
	}
	if (!save_state(ctx, &s, &to, &key, modes & HAS_FQDN, proxied, connect))
		return DROP;
	if (proxied)
		redirect(ctx, &to, v6);
	return PASS;
}

SEC("cgroup/connect4")
int connect4(struct bpf_sock_addr *ctx)
{
	return outbound(ctx, false, true);
}

SEC("cgroup/connect6")
int connect6(struct bpf_sock_addr *ctx)
{
	return outbound(ctx, true, true);
}

SEC("cgroup/sendmsg4")
int sendmsg4(struct bpf_sock_addr *ctx)
{
	return outbound(ctx, false, false);
}

SEC("cgroup/sendmsg6")
int sendmsg6(struct bpf_sock_addr *ctx)
{
	return outbound(ctx, true, false);
}

/* Shows the original address of a flow that the proxy got. */
static __always_inline int restore_address(struct bpf_sock_addr *ctx, bool v6)
{
	struct addr shown;
	struct sock_state *state;
	struct flow *flow = NULL;

	if (ctx->user_port != bpf_htons(WIRE_PORT) && ctx->user_port != bpf_htons(WIRE_DNS_PORT))
		return PASS;
	if (v6) {
		shown.w[0] = ctx->user_ip6[0];
		shown.w[1] = ctx->user_ip6[1];
		shown.w[2] = ctx->user_ip6[2];
		shown.w[3] = ctx->user_ip6[3];
	} else {
		set_mapped(&shown, ctx->user_ip4);
	}
	if (!is_loopback(&shown) || !ctx->sk)
		return PASS;
	state = bpf_sk_storage_get(&socks, ctx->sk, 0, 0);
	if (state && state->redirected) {
		flow = &state->flow;
	} else if (ctx->protocol == MPTCP) {
		/* The state is at the subflow, and this is the MPTCP socket. */
		struct bpf_sock *sk = ctx->sk;
		struct flow_key key = {
			.netns = bpf_get_netns_cookie(ctx),
			.sport = sk->src_port,
			.dport = bpf_ntohs(ctx->user_port),
			.protocol = IPPROTO_TCP,
		};

		if (sk->family == AF_INET) {
			set_mapped(&key.saddr, sk->src_ip4);
		} else {
			key.saddr.w[0] = sk->src_ip6[0];
			key.saddr.w[1] = sk->src_ip6[1];
			key.saddr.w[2] = sk->src_ip6[2];
			key.saddr.w[3] = sk->src_ip6[3];
		}
		flow = bpf_map_lookup_elem(&flows, &key);
	}
	if (!flow)
		return PASS;
	if (v6) {
		ctx->user_ip6[0] = flow->daddr.w[0];
		ctx->user_ip6[1] = flow->daddr.w[1];
		ctx->user_ip6[2] = flow->daddr.w[2];
		ctx->user_ip6[3] = flow->daddr.w[3];
	} else {
		ctx->user_ip4 = flow->daddr.w[3];
	}
	ctx->user_port = flow->dport;
	return PASS;
}

SEC("cgroup/recvmsg4")
int recvmsg4(struct bpf_sock_addr *ctx)
{
	return restore_address(ctx, false);
}

SEC("cgroup/recvmsg6")
int recvmsg6(struct bpf_sock_addr *ctx)
{
	return restore_address(ctx, true);
}

SEC("cgroup/getpeername4")
int getpeername4(struct bpf_sock_addr *ctx)
{
	return restore_address(ctx, false);
}

SEC("cgroup/getpeername6")
int getpeername6(struct bpf_sock_addr *ctx)
{
	return restore_address(ctx, true);
}

static __always_inline void read_local(struct bpf_sock_ops *ctx, struct addr *local)
{
	if (ctx->family == AF_INET) {
		set_mapped(local, ctx->local_ip4);
		return;
	}
	local->w[0] = ctx->local_ip6[0];
	local->w[1] = ctx->local_ip6[1];
	local->w[2] = ctx->local_ip6[2];
	local->w[3] = READ_ONCE(ctx->local_ip6[3]); /* see steer */
}

static __always_inline void read_remote(struct bpf_sock_ops *ctx, struct addr *remote)
{
	if (ctx->family == AF_INET) {
		set_mapped(remote, ctx->remote_ip4);
		return;
	}
	remote->w[0] = ctx->remote_ip6[0];
	remote->w[1] = ctx->remote_ip6[1];
	remote->w[2] = ctx->remote_ip6[2];
	remote->w[3] = READ_ONCE(ctx->remote_ip6[3]); /* see steer */
}

/*
 * Makes the entry of a connection that a governed pod accepted, and returns the slot of
 * the pod, or 0. splice_read of TaskScope can read the cookie of a socket but not make one.
 */
static __always_inline __u32 accept_client(struct bpf_sock_ops *ctx)
{
	__u64 cookie = bpf_get_socket_cookie(ctx);
	__u64 unknown = CLIENT_UNKNOWN;
	struct peer *self;
	struct addr local;

	read_local(ctx, &local);
	self = bpf_map_lookup_elem(&peers, &local);
	if (!self || !self->slot)
		return 0;
	bpf_map_update_elem(&clients, &cookie, &unknown, BPF_NOEXIST);
	return self->slot;
}

/*
 * TaskScope: the application accepted a connection from the proxy. The proxy can end it
 * between the ingress program, which passed the data of the handshake, and this step. Its
 * label is then lost, and no process can use the socket.
 */
static __always_inline bool accept_task(struct bpf_sock_ops *ctx, const struct flow *flow, __u32 slot, bool has_data)
{
	struct task_sock t = {.sent = bottom, .received = bottom, .initiator = flow->cookie};
	struct subject s = {.cgroup_id = flow->cgroup_id, .pod.slot = slot};
	struct pod_label *pod = slot_label(slot);
	__u64 cookie = bpf_get_socket_cookie(ctx);
	struct remote from = {};
	struct label *answer;

	if (merge_label_to(flow->cookie, &t.received) && has_data)
		t.initiator = INITIATOR_LOST;
	if (!bpf_map_update_elem(&task_socks, &cookie, &t, BPF_ANY))
		return true;
	/*
	 * The socket can get a new entry later. It has no label for the data and no initiator,
	 * so the pod gets the label, and the proxy must find none for the answer. If the delete
	 * fails, the proxy finds the highest label. The pod can read the data now, so a limit
	 * cannot stop this join.
	 */
	report_full(&s, &t.received, &from);
	if (!delete_flow_label(flow->cookie, FLOW_FROM_PROCESS)) {
		answer = find_flow_label(flow->cookie, FLOW_FROM_PROCESS);
		if (answer)
			join(answer, &top);
	}
	if (pod)
		raise_pod(&s, pod, t.initiator == INITIATOR_LOST ? &top : &t.received, &from, 0, 0);
	return false;
}

/*
 * The proxy accepted a connection from a guest. No socket on the node started it, so
 * flows has no entry, and the ends of the connection are the original ones.
 */
static __always_inline void accept_guest(struct bpf_sock_ops *ctx, struct bpf_sock *sk, const struct flow_key *ends,
					 struct flow *flow)
{
	struct border *b = find_border(ends->netns, &ends->saddr);
	struct remote to = {.port = bpf_htons(ends->dport), .protocol = IPPROTO_TCP};
	struct sock_state *state;
	struct rule_key key;
	struct pod *pod;

	pod = b ? bpf_map_lookup_elem(&pods, &b->cgroup_id) : NULL;
	state = pod ? bpf_sk_storage_get(&socks, sk, 0, BPF_SK_STORAGE_GET_F_CREATE) : NULL;
	if (!state)
		return;
	read_local(ctx, &to.addr);
	key = make_key(pod->policy, &to);
	if (record_rules(&key, state, false))
		return;
	*flow = (struct flow){
		.daddr = to.addr,
		.dport = to.port,
		.policy = key.policy,
		.cgroup_id = b->cgroup_id,
		.cookie = bpf_get_socket_cookie(ctx),
	};
	__builtin_memcpy(flow->rules, state->flow.rules, sizeof(flow->rules));
}

/* Connects an accepted socket to the flow of its client, which can close at any time. */
static __always_inline void accept_flow(struct bpf_sock_ops *ctx, __u32 slot)
{
	bool has_data = BPF_CORE_READ((struct bpf_sock_ops_kern *)ctx, skb, priority) == STAMP_HANDSHAKE;
	struct flow_key key = {.protocol = IPPROTO_TCP};
	struct bpf_sock *sk = ctx->sk;
	struct flow *copy, *f, flow;

	if (!sk)
		return;
	copy = bpf_sk_storage_get(&proxied, sk, 0, 0);
	key.netns = bpf_get_netns_cookie(ctx);
	key.sport = bpf_ntohl(ctx->remote_port);
	key.dport = ctx->local_port;
	read_remote(ctx, &key.saddr);
	if (read_entry(&flows, &key, (__u64 *)&flow, sizeof(flow) / 8) != 1 || !flow.cookie || has_ended(flow.cookie)) {
		if (copy)
			accept_guest(ctx, sk, &key, copy);
		if (copy || !has_data)
			return;
		flow = (struct flow){.cookie = INITIATOR_LOST};
	}
	if (copy)
		*copy = flow;
	else if (!accept_task(ctx, &flow, slot, has_data))
		return;
	f = bpf_map_lookup_elem(&flows, &key);
	if (f)
		f->accepted = 1;
}

/*
 * Records the original destination when the source port is known. Without an entry,
 * the egress program drops the packets of a client, and the ingress program drops
 * the data from the proxy.
 */
static __always_inline void start_flow(struct bpf_sock_ops *ctx)
{
	struct flow_key key = {.protocol = IPPROTO_TCP};
	__u64 cookie = bpf_get_socket_cookie(ctx);
	struct bpf_sock *sk = ctx->sk;
	struct task_sock *t = NULL;
	struct sock_state *state;
	bool from_proxy = false;
	struct flow *flow;

	if (!sk)
		return;
	state = bpf_sk_storage_get(&socks, sk, 0, 0);
	if (state && state->redirected) {
		flow = &state->flow;
		t = bpf_map_lookup_elem(&task_socks, &cookie);
	} else {
		flow = bpf_sk_storage_get(&proxied, sk, 0, 0);
		if (!flow)
			return;
		state = bpf_sk_storage_get(&socks, sk, 0, BPF_SK_STORAGE_GET_F_CREATE);
		if (!state)
			return;
		from_proxy = true;
	}
	key.netns = bpf_get_netns_cookie(ctx);
	key.sport = ctx->local_port;
	key.dport = bpf_ntohl(ctx->remote_port);
	read_local(ctx, &key.saddr);
	end_flow(state, cookie);
	flow->cookie = cookie;
	if (add_flow(&key, flow)) {
		state->key = key;
		bpf_sock_ops_cb_flags_set(ctx, ctx->bpf_sock_ops_cb_flags | BPF_SOCK_OPS_STATE_CB_FLAG);
		if (from_proxy ? make_flow_label(cookie, FLOW_FROM_PROCESS, flow->cgroup_id)
			       : !t || start_labels(t, cookie, flow->cgroup_id))
			return;
		end_flow(state, cookie);
	}
	struct subject s = {.cgroup_id = flow->cgroup_id};
	struct remote to = {.addr = flow->daddr, .port = flow->dport, .protocol = IPPROTO_TCP};

	report_full(&s, &bottom, &to);
}

SEC("sockops")
int sock_ops(struct bpf_sock_ops *ctx)
{
	struct sock_state *state;

	switch (ctx->op) {
	case BPF_SOCK_OPS_PASSIVE_ESTABLISHED_CB:
		accept_flow(ctx, accept_client(ctx));
		break;
	case BPF_SOCK_OPS_TCP_CONNECT_CB:
		start_flow(ctx);
		break;
	case BPF_SOCK_OPS_STATE_CB:
		if (ctx->args[1] != BPF_TCP_CLOSE || !ctx->sk)
			break;
		state = bpf_sk_storage_get(&socks, ctx->sk, 0, 0);
		if (state)
			end_flow(state, bpf_get_socket_cookie(ctx));
	}
	return PASS;
}

SEC("cgroup/sock_release")
int sock_release(struct bpf_sock *ctx)
{
	struct sock_state *state = bpf_sk_storage_get(&socks, ctx, 0, 0);
	__u64 cookie = bpf_get_socket_cookie(ctx);
	struct flow *f;

	if (!state || !state->key.protocol)
		return PASS;
	if (state->key.protocol == IPPROTO_TCP) {
		/*
		 * sock_ops ends the flow, unless a different program removed the flag.
		 * The last packet of the handshake can still be in a queue.
		 */
		if (BPF_CORE_READ((struct tcp_sock *)ctx, bpf_sock_ops_cb_flags) & BPF_SOCK_OPS_STATE_CB_FLAG)
			return PASS;
		f = bpf_map_lookup_elem(&flows, &state->key);
		if (!f || !f->accepted)
			return PASS;
	}
	end_flow(state, cookie);
	return PASS;
}

static __always_inline void read_addresses(struct bpf_sk_lookup *ctx, struct addr *local, struct addr *remote)
{
	/*
	 * For IPv4, these fields are zero. Without a separate load of the last word,
	 * clang selects the address of the field, and the verifier rejects that.
	 */
	local->w[0] = ctx->local_ip6[0];
	local->w[1] = ctx->local_ip6[1];
	local->w[2] = ctx->local_ip6[2];
	local->w[3] = READ_ONCE(ctx->local_ip6[3]);
	remote->w[0] = ctx->remote_ip6[0];
	remote->w[1] = ctx->remote_ip6[1];
	remote->w[2] = ctx->remote_ip6[2];
	remote->w[3] = READ_ONCE(ctx->remote_ip6[3]);
	if (ctx->family == AF_INET) {
		set_mapped(local, ctx->local_ip4);
		set_mapped(remote, ctx->remote_ip4);
	}
}

/* Selects the socket of the proxy. Without one, the kernel looks for a socket. */
static __always_inline int select_listener(struct bpf_sk_lookup *ctx, struct bpf_sock *listener)
{
	long err;

	if (!listener)
		return SK_PASS;
	err = bpf_sk_assign(ctx, listener, 0);
	bpf_sk_release(listener);
	return err ? SK_DROP : SK_PASS;
}

/*
 * Steers inbound connections to the proxy. The proxy connects to the application
 * from the address of the pod, so equal addresses are not steered.
 */
static __always_inline int steer(struct bpf_sk_lookup *ctx, bool all_clients)
{
	struct addr local, remote;

	if (ctx->protocol != IPPROTO_TCP)
		return SK_PASS;
	read_addresses(ctx, &local, &remote);
	if (is_equal(&local, &remote) || (!all_clients && !bpf_map_lookup_elem(&peers, &remote)))
		return SK_PASS;
	return select_listener(ctx, find_entry(&listeners, &local));
}

SEC("sk_lookup")
int steer_peers(struct bpf_sk_lookup *ctx)
{
	return steer(ctx, false);
}

SEC("sk_lookup")
int steer_all(struct bpf_sk_lookup *ctx)
{
	return steer(ctx, true);
}

/*
 * The sockets that a governed pod can use. The cgroup hooks do not see the data of others.
 * They see each protocol that has a number in the IP header, and the subflows of MPTCP.
 */
static __always_inline bool is_visible(int family, int protocol)
{
	switch (family) {
	case AF_INET:
	case AF_INET6:
		return protocol <= IPPROTO_RAW || protocol == MPTCP;
	case AF_UNIX:
	case AF_NETLINK:
	case AF_ALG:
		return true;
	}
	return false;
}

/*
 * The network of a sandbox needs sockets that are not visible. The border applies the
 * policy to a packet socket. The runtime of a virtual machine controls it with AF_VSOCK.
 */
static __always_inline bool is_from_runtime(const struct subject *s, int family, __u64 netns)
{
	return family == AF_PACKET ? has_border(netns)
				   : family == AF_VSOCK && s->pod.flags & POD_SANDBOX && netns == host_netns;
}

static __always_inline void report_socket(const struct subject *s, enum event_kind kind)
{
	struct remote none = {};
	struct label l = bottom;
	struct report r = {
		.cgroup_id = s->cgroup_id,
		.label = &l,
		.remote = &none,
		.pid = current_tgid(),
		.kind = kind,
		.blocked = true,
	};

	if (s->registered)
		process_label(&s->pod, &l);
	emit(&r);
}

/*
 * The loader attaches the lsm programs to security_* functions with fmod_ret if
 * the BPF LSM is not active. bpf_sk_storage_get is not available there.
 */
SEC("lsm/socket_create")
int BPF_PROG(socket_create, int family, int type, int protocol, int kern)
{
	struct bpf_pidns_info id;
	struct subject s;

	/*
	 * Frames of AF_XDP do not go through the programs of the border. A packet socket with a
	 * protocol gets frames before bind, and a process of a container must not have one.
	 */
	if (node_pidns_ino && !kern && (family == AF_PACKET || family == AF_XDP) && has_border(current_netns()))
		RETURN_ERRNO(family == AF_XDP || protocol ||
				     bpf_get_ns_current_pid_tgid(node_pidns_dev, node_pidns_ino, &id, sizeof(id)),
			     EPERM);
	if (kern || !find_subject(NULL, current_ancestor, &s))
		return 0;
	if (!s.registered) {
		/* A packet socket that opens now would stay open after registration. */
		if (!block_unregistered || is_visible(family, protocol))
			return 0;
		if (current_netns() == host_netns)
			return 0;
	} else {
		if (!s.pod.policy)
			return 0;
		/* The packets of MPTCP belong to subflows, which have no process. */
		RETURN_ERRNO((s.pod.flags & POD_TASK_SCOPE) && protocol == MPTCP, ENOPROTOOPT);
		if (is_visible(family, protocol) || is_from_runtime(&s, family, current_netns()))
			return 0;
	}
	report_socket(&s, EVENT_VIOLATION);
	RETURN_ERRNO(true, EPERM);
	return 0;
}

/*
 * Records a connection between two pods. The kernel makes the socket of the server in the
 * process of the client, so the cgroup of that socket is not the one of the server.
 */
SEC("lsm/unix_stream_connect")
int BPF_PROG(unix_stream_connect, struct sock *sk, struct sock *listener, struct sock *accepted)
{
	struct unix_ends client, server;
	struct remote none = {};
	struct subject s, to;
	__u64 cookie;

	if (!find_subject(NULL, current_ancestor, &s) || !find_subject(listener, sock_ancestor, &to) ||
	    s.cgroup_id == to.cgroup_id)
		return 0;
	RETURN_ERRNO(blocks_unknown(&s, sk, &to, listener), EPERM);
	if (s.pod.policy && to.pod.policy && blocks_connection(&s, &to)) {
		report_socket(&s, EVENT_UNIX_STREAM);
		RETURN_ERRNO(true, EPERM);
	}
	client.owner = server.peer = s.cgroup_id;
	client.peer = server.owner = to.cgroup_id;
	cookie = bpf_get_socket_cookie(sk);
	if (!bpf_map_update_elem(&unix_socks, &cookie, &client, BPF_ANY)) {
		cookie = bpf_get_socket_cookie(accepted);
		if (!bpf_map_update_elem(&unix_socks, &cookie, &server, BPF_ANY))
			return 0;
	}
	if (!s.pod.policy && !to.pod.policy)
		return 0;
	report_full(&s, &bottom, &none);
	RETURN_ERRNO(true, EPERM);
	return 0;
}

/* unix_may_send runs for connect too. Without this note, it uses the last message of the thread. */
SEC("lsm/socket_connect")
int BPF_PROG(socket_connect, struct socket *sock)
{
	struct sock *sk = sock->sk;

	if (sk && sk->__sk_common.skc_family == AF_UNIX && sock->type == SOCK_DGRAM)
		note_message(NULL);
	return 0;
}

/* Runs for each datagram, after the kernel copied its data, and for connect. */
SEC("lsm/unix_may_send")
int BPF_PROG(unix_may_send, struct socket *sock, struct socket *other)
{
	struct sock *receiver = BPF_CORE_READ(other, sk);
	struct subject s, to;

	/* Most datagrams stay in one container. */
	if (bpf_get_current_cgroup_id() == BPF_CORE_READ(receiver, sk_cgrp_data.cgroup, kn, id))
		return 0;
	if (!find_subject(NULL, current_ancestor, &s) || !find_subject(receiver, sock_ancestor, &to) ||
	    s.cgroup_id == to.cgroup_id)
		return 0;
	RETURN_ERRNO(blocks_unknown(&s, BPF_CORE_READ(sock, sk), &to, receiver), EPERM);
	if (!s.pod.policy || !to.pod.policy)
		return 0;
	if (can_send_files()) {
		report_socket(&s, EVENT_VIOLATION);
		RETURN_ERRNO(true, EPERM);
	}
	RETURN_ERRNO(join_receiver(&s, &to), EPERM);
	return 0;
}

/* Runs before a process gets a part of a stream. */
SEC("fentry/unix_stream_read_actor")
int BPF_PROG(unix_stream_read, struct sk_buff *skb)
{
	struct unix_ends *ends = find_ends(BPF_CORE_READ(skb, sk));

	if (ends)
		join_sender(ends->owner);
	return 0;
}

SEC("fentry/unix_stream_splice_actor")
int BPF_PROG(unix_stream_splice, struct sk_buff *skb)
{
	struct unix_ends *ends = find_ends(BPF_CORE_READ(skb, sk));

	if (ends)
		join_sender(ends->owner);
	return 0;
}

/* Runs after the wait of a reader for a packet, and before the process gets the data. */
SEC("fexit/__skb_try_recv_datagram")
int BPF_PROG(unix_seqpacket_read, struct sock *sk, void *queue, unsigned int flags, int *off, int *err, void *last,
	     struct sk_buff *skb)
{
	struct unix_ends *ends;

	if (!skb || sk->__sk_common.skc_family != AF_UNIX)
		return 0;
	ends = find_ends(BPF_CORE_READ(skb, sk));
	if (ends)
		join_sender(ends->owner);
	return 0;
}

/* The egress hook finds the client, because the programs here cannot. */
static __always_inline bool can_be_node_client(struct sock *sk)
{
	__u64 cookie = bpf_get_socket_cookie(sk);
	__u64 *client = bpf_map_lookup_elem(&clients, &cookie);

	return client && *client != CLIENT_OTHER;
}

SEC("lsm/socket_sendmsg")
int BPF_PROG(socket_sendmsg, struct socket *sock, struct msghdr *msg)
{
	struct unix_ends *ends = NULL;
	struct subject s, receiver;
	struct endpoints e = {};
	struct verdict v = {};
	struct rule_key key;
	struct peer *peer;
	struct sock *sk;
	struct label l;
	bool connected, noted = true;

	sk = sock->sk;
	if (!sk)
		return 0;
	if (sk->__sk_common.skc_family == AF_UNIX) {
		if (sock->type == SOCK_DGRAM)
			noted = note_message(msg);
		ends = find_ends(sk);
		if (noted && !ends)
			return 0;
	}
	if (!find_governed(&s))
		return 0;
	RETURN_ERRNO(!noted, ENOMEM);
	if (ends) {
		if (!find_pod(ends->peer, &receiver))
			return 0;
		/* The connection can be older than the policy of a pod, or than the guard of its volume. */
		if (blocks_connection(&s, &receiver) || has_files(msg)) {
			report_socket(&s, has_files(msg) ? EVENT_VIOLATION : EVENT_UNIX_STREAM);
			RETURN_ERRNO(true, EPERM);
		}
		/* The sender can change these pages later. EINVAL tells a program to copy the data. */
		RETURN_ERRNO(msg->msg_flags & MSG_SPLICE_PAGES, EINVAL);
		/* The reader finds only the label of the pod. */
		RETURN_ERRNO(!expose_current(&s), EPERM);
		RETURN_ERRNO(join_receiver(&s, &receiver), EPERM);
		return 0;
	}
	/* The socket can be older than the registration of the pod. */
	if (s.registered && !is_visible(sk->__sk_common.skc_family, sk->sk_protocol) &&
	    !is_from_runtime(&s, sk->__sk_common.skc_family, sock_netns(sk))) {
		report_socket(&s, EVENT_VIOLATION);
		RETURN_ERRNO(true, EPERM);
	}
	if (!is_inet(sk))
		return 0;
	RETURN_ERRNO(process_label(&s.pod, &l), EPERM);
	connected = read_endpoints(sk, &e);
	if (s.pod.flags & POD_TASK_SCOPE)
		RETURN_ERRNO(!before_send(&s, sk, msg, &e.remote, &l), EPERM);

	/*
	 * The data of a pending pod can stay in the socket until the pod is registered,
	 * so before_send records its label. Other hooks see an explicit destination.
	 * They also see each packet.
	 */
	if (!s.registered || !connected || msg->msg_name || is_loopback(&e.remote.addr) ||
	    is_equal(&e.remote.addr, &e.local) || (is_bottom(&l) && !(s.pod.flags & POD_CLOSED)))
		return 0;
	peer = bpf_map_lookup_elem(&peers, &e.remote.addr);
	v.denied = peer && e.remote.protocol == IPPROTO_TCP;
	key = make_key(s.pod.policy, &e.remote);
	check_rules(&key, NULL, &l, select_route(&e.remote, peer, false), &v);
	if ((v.denied || v.audited) && can_be_node_client(sk))
		return 0;
	report_verdict(&s, &l, &e.remote, &v, current_tgid());
	RETURN_ERRNO(v.denied, EPERM);
	return 0;
}

/* If this program does not run, the call stays open until the next one: the label is too high, not too low. */
SEC("tp_btf/sock_send_length")
int BPF_PROG(send_end)
{
	struct send *send = find_send(0);

	if (send && !send->batch)
		end_send(send);
	return 0;
}

SEC("lsm/socket_recvmsg")
int BPF_PROG(socket_recvmsg, struct socket *sock)
{
	struct subject s;
	struct sock *sk;

	if (!find_governed(&s) || !(s.pod.flags & POD_TASK_SCOPE))
		return 0;
	sk = sock->sk;
	if (!sk || !is_inet(sk))
		return 0;
	RETURN_ERRNO(!before_receive(&s, sk, bpf_get_socket_cookie(sk)), EPERM);
	return 0;
}

/* These options give received data or headers to the process without a call of recvmsg. */
SEC("lsm/socket_getsockopt")
int BPF_PROG(socket_getsockopt, struct socket *sock, int level, int optname)
{
	struct subject s;
	struct sock *sk;

	if (!(level == IPPROTO_TCP && (optname == TCP_ZEROCOPY_RECEIVE || optname == TCP_SAVED_SYN)) &&
	    !(level == IPPROTO_IPV6 && optname == IPV6_2292PKTOPTIONS))
		return 0;
	if (!find_governed(&s) || !(s.pod.flags & POD_TASK_SCOPE))
		return 0;
	sk = sock->sk;
	if (!sk || !is_inet(sk))
		return 0;
	RETURN_ERRNO(!before_receive(&s, sk, bpf_get_socket_cookie(sk)), EPERM);
	return 0;
}

/* sock_release does not see a socket that the application never accepted. */
SEC("lsm/sk_free_security")
int BPF_PROG(socket_free, struct sock *sk)
{
	__u64 cookie = sk->__sk_common.skc_cookie.counter;
	struct task_sock *t;

	if (!cookie)
		return 0;
	if (sk->__sk_common.skc_family == AF_UNIX) {
		bpf_map_delete_elem(&unix_socks, &cookie);
		return 0;
	}
	t = bpf_map_lookup_elem(&task_socks, &cookie);
	if (!t)
		return 0;
	release_memory(t);
	bpf_map_delete_elem(&task_socks, &cookie);
	return 0;
}

/* splice() from a socket does not call the recvmsg hook. read() calls the two hooks. */
SEC("lsm/file_permission")
int BPF_PROG(file_permission, struct file *file, int mask)
{
	struct socket *sock = bpf_sock_from_file(file);
	struct subject s;
	struct sock *sk;

	if (!sock || !(mask & MAY_READ) || !find_governed(&s) || !(s.pod.flags & POD_TASK_SCOPE))
		return 0;
	sk = sock->sk;
	if (!sk || !is_inet(sk))
		return 0;
	RETURN_ERRNO(!before_receive(&s, sk, bpf_get_socket_cookie(sk)), EPERM);
	return 0;
}

SEC("lsm/file_open")
int BPF_PROG(file_open, struct file *file)
{
	struct remote none = {};
	struct subject s;
	struct label *l;

	if (!find_governed(&s))
		return 0;
	l = find_volume(&volumes, &s, file->f_inode->i_sb->s_dev);
	RETURN_ERRNO(l && join_current(&s, l, &none), EPERM);
	RETURN_ERRNO(file->f_mode & FMODE_WRITE && !start_writes(&s, file), EPERM);
	return 0;
}

SEC("lsm/file_free_security")
int BPF_PROG(file_free, struct file *file)
{
	end_writes(file);
	return 0;
}

static __always_inline bool blocks_change_of(const struct super_block *sb)
{
	struct volume_limits *v;
	struct subject s;

	if (!find_governed(&s))
		return false;
	v = find_volume(&volume_limits, &s, BPF_CORE_READ(sb, s_dev));
	return v && blocks_change(&s, v);
}

/* From now on, the calling process can write to the file. */
static __always_inline bool blocks_writes(const struct file *file)
{
	struct subject s;

	return find_governed(&s) && !start_writes(&s, file);
}

/*
 * A pod without a policy, which has no entry for the file, can have sent it. In TaskScope, the
 * process can also have a higher label than the one that opened the file.
 */
SEC("lsm/file_receive")
int BPF_PROG(file_receive, struct file *file)
{
	RETURN_ERRNO(file->f_mode & FMODE_WRITE && blocks_writes(file), EPERM);
	return 0;
}

/* The kernel copied the name, the value, and the arguments of the call before each of these hooks. */
#define CHANGE_HOOK(hook, sb, ...)                              \
	SEC("lsm/" #hook)                                       \
	int BPF_PROG(hook, __VA_ARGS__)                         \
	{                                                       \
		RETURN_ERRNO(blocks_change_of(sb), EPERM);      \
		return 0;                                       \
	}

/* Linux 6.12 and the function of fmod_ret since 6.1 have a different first argument. */
const volatile bool setattr_has_idmap;

CHANGE_HOOK(inode_create, dir->i_sb, struct inode *dir)
CHANGE_HOOK(inode_link, dir->i_sb, struct dentry *old, struct inode *dir)
CHANGE_HOOK(inode_unlink, dir->i_sb, struct inode *dir)
CHANGE_HOOK(inode_symlink, dir->i_sb, struct inode *dir)
CHANGE_HOOK(inode_mkdir, dir->i_sb, struct inode *dir)
CHANGE_HOOK(inode_rmdir, dir->i_sb, struct inode *dir)
CHANGE_HOOK(inode_mknod, dir->i_sb, struct inode *dir)
CHANGE_HOOK(inode_rename, dir->i_sb, struct inode *dir)
CHANGE_HOOK(inode_setattr, BPF_CORE_READ((struct dentry *)(setattr_has_idmap ? second : first), d_sb), void *first, void *second)
CHANGE_HOOK(inode_setxattr, dentry->d_sb, void *idmap, struct dentry *dentry)
CHANGE_HOOK(inode_removexattr, dentry->d_sb, void *idmap, struct dentry *dentry)
CHANGE_HOOK(inode_set_acl, dentry->d_sb, void *idmap, struct dentry *dentry)
CHANGE_HOOK(inode_remove_acl, dentry->d_sb, void *idmap, struct dentry *dentry)
CHANGE_HOOK(inode_file_setattr, dentry->d_sb, struct dentry *dentry)

/*
 * Commands of the type 'T' are for terminals and open files, and no file system has one that
 * changes a file. isatty uses one for each file that an application opens. The other commands
 * have no common sign for a change: EXT4_IOC_SWAP_BOOT has no direction. The kernel copies
 * their argument after this hook, so the file counts as open for write.
 */
static __always_inline bool blocks_command(const struct file *file, unsigned int cmd)
{
	/* FUSE also sends the data of a command with this flag to its server. */
	const unsigned int ioc_write = 1U << 30;

	return (cmd & (ioc_write | 0xff00)) != 'T' << 8 && blocks_writes(file);
}

SEC("lsm/file_ioctl")
int BPF_PROG(file_ioctl, struct file *file, unsigned int cmd)
{
	RETURN_ERRNO(blocks_command(file, cmd), EPERM);
	return 0;
}

SEC("lsm/file_ioctl_compat")
int BPF_PROG(file_ioctl_compat, struct file *file, unsigned int cmd)
{
	RETURN_ERRNO(blocks_command(file, cmd), EPERM);
	return 0;
}

/* An lsm program also gets the protection that the process requested. */
const volatile bool mmap_has_reqprot;

/* The protection has no function here, because mprotect can change it later. */
SEC("lsm/mmap_file")
int BPF_PROG(mmap_file, struct file *file, unsigned long prot, unsigned long third, unsigned long fourth)
{
	if (file && (mmap_has_reqprot ? fourth : third) & MAP_SHARED && file->f_mode & FMODE_WRITE)
		keep_limits(file);
	return 0;
}

/*
 * A new process in TaskScope starts with the label of its parent. The kernel copies the memory
 * after this hook, so each new label of the parent also joins the pod until process_fork.
 */
SEC("lsm/task_alloc")
int BPF_PROG(task_alloc, struct task_struct *child, unsigned long clone_flags)
{
	struct task *from, new = {};
	__u64 key = (__u64)child;
	struct remote none = {};
	struct subject s;
	bool full;

	if (!find_governed(&s) || !(s.pod.flags & POD_TASK_SCOPE))
		return 0;
	/* A process could write to a file that a different process opens later. */
	RETURN_ERRNO((clone_flags & (CLONE_FILES | CLONE_THREAD)) == CLONE_FILES &&
		     refuses_data(&s), EPERM);
	new.label = bottom;
	new.cgroup_id = s.cgroup_id;
	if (clone_flags & CLONE_THREAD) {
		/* The new thread cannot find the inherited entry. */
		from = inherited_task();
		if (!from || task_get(&s, current_task_key()))
			return 0;
		merge(&new.label, &from->label);
		RETURN_ERRNO(join_pod(&s, &new.label, &none, 0, current_tgid()), ENOMEM);
		return 0;
	}
	from = task_get(&s, current_task_key());
	if (!from) {
		report_full(&s, &bottom, &none);
		RETURN_ERRNO(true, ENOMEM);
	}
	new.parent = current_task_key();
	__sync_fetch_and_add(&from->exposed, 1);
	full_barrier();
	merge(&new.label, &from->label);
	full = bpf_map_update_elem(&tasks, &key, &new, BPF_ANY);
	if ((full || (s.pod.flags & POD_TASK_JOIN)) && join_pod(&s, &new.label, &none, 0, current_tgid())) {
		/* If this is an fmod_ret program, the kernel does not call task_free for this process. */
		end_fork(child);
		bpf_map_delete_elem(&tasks, &key);
		RETURN_ERRNO(true, ENOMEM);
	}
	return 0;
}

SEC("tp_btf/sched_process_fork")
int BPF_PROG(process_fork, struct task_struct *parent, struct task_struct *child)
{
	end_fork(child);
	return 0;
}

/* Runs for each thread, some time after its end. It also deletes what the tracepoints did not delete. */
SEC("lsm/task_free")
int BPF_PROG(task_free, struct task_struct *task)
{
	__u64 key = (__u64)task;

	end_fork(task);
	bpf_map_delete_elem(&tasks, &key);
	if (task->group_leader == task) {
		key = task_key(task);
		bpf_map_delete_elem(&tasks, &key);
	}
	return 0;
}

SEC("tp_btf/sched_process_exit")
int BPF_PROG(process_exit, struct task_struct *task)
{
	__u64 key;

	/* The agent can start again during a call, and no program then sees its end. */
	end_send(find_send(0));
	if (task->signal->live.counter)
		return 0;
	key = task_key(task);
	bpf_map_delete_elem(&tasks, &key);
	return 0;
}

/* The user keyrings have no group. The pods without a user namespace share those of the node. */
static __always_inline bool is_user_keyring(const struct key *key)
{
	return BPF_CORE_READ(key, gid.val) == (__u32)-1;
}

/* With a key of this type, a program of the node completes a request, for example with a DNS query. */
static __always_inline bool is_request(const struct key *key)
{
	const char *name = BPF_CORE_READ(key, type, name);
	char start[] = ".request", found[sizeof(start) - 1];

	return !bpf_probe_read_kernel(found, sizeof(found), name) && !__builtin_memcmp(found, start, sizeof(found));
}

/* The kernel uses its own credentials to find a name or a user, for example for NFS. */
static __always_inline bool has_kernel_credentials(void)
{
	struct task_struct *task = bpf_get_current_task_btf();

	return task->cred != task->real_cred;
}

SEC("lsm/key_alloc")
int BPF_PROG(key_alloc, struct key *key)
{
	struct key_owner owner = {};
	struct remote none = {};
	__u64 id = (__u64)key;
	struct subject s;

	/* The kernel can skip key_free. */
	bpf_map_delete_elem(&keys, &id);
	if (!find_subject(NULL, current_ancestor, &s) ||
	    (is_user_keyring(key) && !BPF_CORE_READ(bpf_get_current_task_btf(), cred, user_ns, level)))
		return 0;
	if (s.pod.policy && is_request(key) && !has_kernel_credentials()) {
		report_socket(&s, EVENT_KEY);
		RETURN_ERRNO(true, EACCES);
	}
	owner.cgroups[0] = bpf_get_current_ancestor_cgroup_id(kubepods_level + 1);
	owner.cgroups[1] = bpf_get_current_ancestor_cgroup_id(kubepods_level + 2);
	owner.state = s.pod.policy ? KEY_GOVERNED : KEY_OPEN;
	/* A governed pod cannot use a key without an entry. */
	if (!bpf_map_update_elem(&keys, &id, &owner, BPF_ANY) || !s.pod.policy)
		return 0;
	report_full(&s, &bottom, &none);
	RETURN_ERRNO(true, ENOMEM);
	return 0;
}

SEC("fentry/security_key_free")
int BPF_PROG(key_free, struct key *key)
{
	__u64 id = (__u64)key;

	bpf_map_delete_elem(&keys, &id);
	return 0;
}

static __always_inline bool can_use_key(const struct subject *s, __u64 ref, __u32 need)
{
	struct task_struct *task = bpf_get_current_task_btf();
	__u64 id = ref & ~KEY_POSSESSED, old, new;
	struct key *key = (struct key *)id;
	bool governed = s->pod.policy, own, search;
	struct key_owner *owner;

	if (has_kernel_credentials() && (need == KEY_NEED_SEARCH || need == KEY_NEED_WRITE))
		return true;
	/* The kernel searches its keyrings with the credentials of the process, for example to check a signature. */
	search = need == KEY_NEED_SEARCH && (ref & KEY_POSSESSED) && !is_user_keyring(key) &&
		 key != BPF_CORE_READ(task, cred, session_keyring);
	owner = bpf_map_lookup_elem(&keys, &id);
	if (!owner)
		return !governed || search;
	if (search && !(BPF_CORE_READ(key, flags) & KEY_FLAG_IN_QUOTA))
		return true;
	own = s->cgroup_id == owner->cgroups[0] || s->cgroup_id == owner->cgroups[1];
	if (own != governed)
		return own;
	new = own ? KEY_GOVERNED : KEY_SHARED;
	old = __sync_val_compare_and_swap(&owner->state, KEY_OPEN, new);
	return old == KEY_OPEN || old == new;
}

SEC("lsm/key_permission")
int key_permission(__u64 *ctx)
{
	struct subject s;
	__u64 ref;

	if (!find_subject(NULL, current_ancestor, &s))
		return 0;
	/* The type of this argument is not complete, so the verifier does not permit a load. */
	bpf_probe_read_kernel(&ref, sizeof(ref), ctx);
	if (can_use_key(&s, ref, ctx[2]))
		return 0;
	report_socket(&s, EVENT_KEY);
	/* The kernel gives the same error if the permissions of the key do not agree. */
	RETURN_ERRNO(true, EACCES);
	return 0;
}

/* Finds a client on the node for the wire proxy, which accepts connections for a pod with a lease. */
SEC("cgroup/skb")
int node_client(struct __sk_buff *skb)
{
	struct tcp_ends ends;

	return !bpf_skb_load_bytes(skb, 0, &ends, sizeof(ends)) && is_node_client(skb, &ends, BPF_F_CURRENT_NETNS);
}

struct addr changed_peer;
__u32 changed_flags;

/*
 * Changes one field of a peer. User space can only replace the full entry, and
 * then a join at the same time is lost. The agent starts this program.
 */
SEC("tc")
int change_peer(struct __sk_buff *skb)
{
	struct addr key = changed_peer;
	struct peer *peer = bpf_map_lookup_elem(&peers, &key);

	if (peer)
		WRITE_ONCE(peer->flags, changed_flags);
	return 0;
}

__u64 changed_pod_id;
struct pod changed_pod;

/*
 * Changes a pod. User space can only replace the full entry, and then a program can find
 * no pod (see find_entry). The agent starts this program.
 */
SEC("tc")
int change_pod(struct __sk_buff *skb)
{
	__u64 id = changed_pod_id;
	struct pod *pod = bpf_map_lookup_elem(&pods, &id);

	if (pod)
		copy_pod(pod, &changed_pod);
	return 0;
}

struct writer_change {
	__u64 cgroup_id;
	__u32 always;
	__u32 limits_id;
	struct limit limits[LIMIT_KINDS]; /* the bounds of all volumes of the pod */
} changed_writer;

/* Changes the limits of a pod while its processes open and close files. The agent starts this program. */
SEC("tc")
int change_writer(struct __sk_buff *skb)
{
	const struct limit no_limit = {};
	__u64 id = changed_writer.cgroup_id;
	struct writer *w = bpf_map_lookup_elem(&writers, &id);
	limit_kinds *limits = w ? slot_limits(w->slot) : NULL;

	if (!limits)
		return 0;
	bpf_spin_lock(&w->lock);
	w->always |= changed_writer.always;
	w->limits_id = changed_writer.limits_id;
	w->enforced = !!changed_writer.limits[LIMIT_ENFORCE].rule;
	if (w->files || w->always) {
		(*limits)[LIMIT_ENFORCE] = changed_writer.limits[LIMIT_ENFORCE];
		(*limits)[LIMIT_AUDIT] = changed_writer.limits[LIMIT_AUDIT];
	} else {
		(*limits)[LIMIT_ENFORCE] = (*limits)[LIMIT_AUDIT] = no_limit;
	}
	bpf_spin_unlock(&w->lock);
	return 0;
}

/* The new bit of each compartment that moved, by its old bit. 0 = it did not move. */
__u64 moved_bits[64];

static __always_inline void move_compartments_of(struct label *l)
{
	__u64 old = READ_ONCE(l->compartments), add = 0;

	if (!old)
		return;
	for (int i = 0; i < 64; i++)
		add |= moved_bits[i] & -(old >> i & 1);
	if (add & ~old)
		__sync_fetch_and_or(&l->compartments, add);
}

static long move_pod(void *map, const __u32 *slot, struct pod_label *l, void *ctx)
{
	move_compartments_of(&l->direct);
	move_compartments_of(&l->all);
	return 0;
}

static long move_task(void *map, const __u64 *key, struct task *t, void *ctx)
{
	move_compartments_of(&t->label);
	return 0;
}

static long move_task_sock(void *map, const __u64 *cookie, struct task_sock *t, void *ctx)
{
	move_compartments_of(&t->sent);
	move_compartments_of(&t->received);
	return 0;
}

static long move_flow_label(void *map, const struct flow_label_key *key, struct flow_label *l, void *ctx)
{
	move_compartments_of(&l->label);
	return 0;
}

static long move_peer(void *map, const struct addr *key, struct peer *p, void *ctx)
{
	move_compartments_of(&p->label);
	return 0;
}

/*
 * The agent starts this program with BPF_PROG_TEST_RUN, because user space has no
 * atomic access to these labels. A syscall program is sleepable, and Linux 5.15
 * permits only preallocated maps in a sleepable program.
 */
SEC("tc")
int move_compartments(struct __sk_buff *skb)
{
	bpf_for_each_map_elem(&labels, move_pod, NULL, 0);
	bpf_for_each_map_elem(&tasks, move_task, NULL, 0);
	bpf_for_each_map_elem(&task_socks, move_task_sock, NULL, 0);
	bpf_for_each_map_elem(&flow_labels, move_flow_label, NULL, 0);
	bpf_for_each_map_elem(&peers, move_peer, NULL, 0);
	return 0;
}

#include "guest.h"
