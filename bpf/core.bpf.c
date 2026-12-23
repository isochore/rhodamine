/* SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause */
/* The programs of RFC section 4.3. */
#include "vmlinux.h"
#include <linux/bpf.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "task.h"

#define EPERM 1
#define ENOPROTOOPT 92

#define AF_UNIX 1
#define AF_NETLINK 16
#define AF_ALG 38
#define TCP_ZEROCOPY_RECEIVE 35
#define SIGKILL 9
#define LOOPBACK_IFINDEX 1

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

/* Section 4.4: a pod that the agent does not know yet. */
static __always_inline int unregistered(struct __sk_buff *skb, const struct subject *s, bool egress)
{
	struct packet p = {};
	struct report r = {
		.cgroup_id = s->cgroup_id,
		.label = &bottom,
		.remote = &p.remote,
		.kind = EVENT_UNREGISTERED,
		.blocked = block_unregistered,
	};

	if (skb->ifindex == LOOPBACK_IFINDEX || skb_netns(skb) == host_netns)
		return PASS;
	parse(skb, egress, &p);
	emit(&r);
	return block_unregistered ? DROP : PASS;
}

static __always_inline struct bpf_sock *full_sock(struct __sk_buff *skb)
{
	struct bpf_sock *sk = skb->sk;

	return sk ? bpf_sk_fullsock(sk) : NULL;
}

/*
 * The source port of a connected UDP socket is not known in the connect hook, so
 * the first packet to the DNS listener records the original destination.
 */
static __always_inline int record_dns(struct __sk_buff *skb, const struct subject *s)
{
	struct bpf_sock *sk = full_sock(skb);
	struct sock_state *state;
	struct flow_key key = {};

	if (!sk || sk->protocol != IPPROTO_UDP)
		return PASS;
	state = bpf_sk_storage_get(&socks, sk, 0, 0);
	if (!state || !state->redirected)
		return PASS;
	if (s->pod.flags & POD_TASK_SCOPE) {
		__u64 cookie = bpf_get_socket_cookie(skb);
		struct task_sock *t = bpf_map_lookup_elem(&task_socks, &cookie);

		if (!t)
			return DROP;
		state->flow.sender = t->sent;
	}
	key.netns = skb_netns(skb);
	key.port = sk->src_port;
	key.family = packet_family(&state->flow.daddr);
	key.protocol = IPPROTO_UDP;
	if (bpf_map_update_elem(&flows, &key, &state->flow, BPF_ANY)) {
		struct remote to = {
			.addr = state->flow.daddr, .port = state->flow.dport, .protocol = IPPROTO_UDP};

		report_full(s, &bottom, &to);
		return DROP;
	}
	state->recorded_port = key.port;
	return PASS;
}

/*
 * A direct packet to a governed pod arrives without its label, unless Geneve is
 * active and the source address leads to the label.
 */
static __always_inline bool carries_label(const struct subject *s, const struct packet *p, const struct label *l)
{
	struct peer *self;
	struct pod_label *slot;

	if (!geneve_active)
		return false;
	self = bpf_map_lookup_elem(&peers, &p->local);
	if (!self || self->slot != s->pod.slot)
		return false;
	slot = slot_label(s->pod.slot);
	return slot && is_below(l, &slot->all);
}

/* An open connection keeps its FQDN rules after the map entries end. */
static __always_inline void update_fqdn_rules(struct sock_state *state, __u32 policy, const struct matches *m)
{
	bool stale = state->policy != policy || state->moves != m->moves;

#pragma clang loop unroll(full)
	for (int i = 0; i < 2; i++) {
		const struct rule *r = m->rule[2 + i];

		if (r && r != &state->fqdn[i] && (stale || r->index != state->fqdn[i].index))
			copy_rule(&state->fqdn[i], r);
	}
	if (stale) {
		state->policy = policy;
		WRITE_ONCE(state->moves, m->moves);
	}
}

/*
 * Returns -1 if compartments moved after the socket got its rule, and no newer
 * rule exists. The application must then make a new connection.
 */
static __always_inline int find_packet_rules(struct bpf_sock *sk, __u32 policy, const struct remote *to,
					     struct matches *m)
{
	struct sock_state *state = sk ? bpf_sk_storage_get(&socks, sk, 0, 0) : NULL;

	find_rules(policy, to, state, m);
	if (!state)
		return 0;
	if (READ_ONCE(state->moves) != m->moves && (m->rule[2] == &state->fqdn[0] || m->rule[3] == &state->fqdn[1]))
		return -1;
	update_fqdn_rules(state, policy, m);
	return 0;
}

SEC("cgroup_skb/egress")
int egress(struct __sk_buff *skb)
{
	struct verdict v = {};
	struct packet p = {};
	struct matches m;
	struct subject s;
	struct pod_label *slot;
	struct label l = bottom;

	if (!find_subject(skb, skb_ancestor, &s))
		return PASS;
	if (!s.registered)
		return unregistered(skb, &s, true);
	if (!s.pod.policy)
		return PASS;
	if (skb->ifindex == LOOPBACK_IFINDEX)
		return record_dns(skb, &s);
	if (parse(skb, true, &p))
		return DROP;

	slot = slot_label(s.pod.slot);
	if (!slot)
		return DROP;
	merge(&l, &slot->all);
	if (s.pod.flags & POD_TASK_SCOPE) {
		__u64 cookie = bpf_get_socket_cookie(skb);
		struct task_sock *t = bpf_map_lookup_elem(&task_socks, &cookie);

		if (t)
			merge(&l, &t->sent);
	}
	if (is_bottom(&l))
		return PASS;

	if (bpf_map_lookup_elem(&peers, &p.remote.addr) && !carries_label(&s, &p, &l)) {
		v.denied = true;
	} else {
		if (find_packet_rules(full_sock(skb), s.pod.policy, &p.remote, &m))
			v.denied = true;
		else
			check_rules(&m, &l, &p.remote, false, &v);
	}
	report_verdict(&s, &l, &p.remote, &v, 0);
	return v.denied ? DROP : PASS;
}

/* An accepted connection has no state from the connect hook. */
static __always_inline int keep_fqdn_rules(struct bpf_sock *sk, __u32 policy, const struct matches *m)
{
	struct sock_state *state;

	if (!has_fqdn_rule(m) || !sk || sk->protocol != IPPROTO_TCP || sk->state == BPF_TCP_LISTEN)
		return 0;
	state = bpf_sk_storage_get(&socks, sk, 0, BPF_SK_STORAGE_GET_F_CREATE);
	if (!state)
		return -1;
	update_fqdn_rules(state, policy, m);
	return 0;
}

/* TaskScope: finds the process that gets the label of a packet. */
static __always_inline int receive_task(struct __sk_buff *skb, const struct subject *s, const struct packet *p,
					const struct label *src, bool fqdn)
{
	__u64 cookie = bpf_get_socket_cookie(skb);
	struct task_sock *t = bpf_map_lookup_elem(&task_socks, &cookie);

	if (s->pod.flags & POD_TASK_JOIN)
		return join_pod(s, src, &p->remote, 0, 0);
	/*
	 * Nothing releases the entry of a TCP socket that the application does
	 * not accept. The first recvmsg makes it and finds the label again. An
	 * FQDN rule can end before that, so the pod gets its label now.
	 */
	if (!t && p->remote.protocol == IPPROTO_TCP)
		return fqdn ? join_pod(s, src, &p->remote, 0, 0) : 0;
	if (!t)
		t = task_sock_get(cookie, NULL);
	if (!t)
		return join_pod(s, src, &p->remote, 0, 0);
	return assign_received(s, t, src, &p->remote);
}

/* TaskScope: data from the proxy has its label in flow_labels. */
static __always_inline int receive_proxied(struct __sk_buff *skb, const struct subject *s)
{
	struct bpf_sock *sk = full_sock(skb);
	struct endpoints e = {};
	struct packet p = {};
	struct flow_key key;
	struct label *l, src = bottom;

	if (!sk || parse(skb, false, &p) || !p.payload)
		return PASS;
	e.remote = p.remote;
	e.local = p.local;
	e.local_port = sk->src_port;
	if (!proxied_key(&e, skb_netns(skb), &key))
		return PASS;
	l = bpf_map_lookup_elem(&flow_labels, &key);
	if (!l)
		return PASS;
	merge(&src, l);
	return receive_task(skb, s, &p, &src, false) ? DROP : PASS;
}

SEC("cgroup_skb/ingress")
int ingress(struct __sk_buff *skb)
{
	struct packet p = {};
	struct bpf_sock *sk;
	struct matches m;
	struct subject s;
	struct label src = bottom;
	__u32 rule;

	if (!find_subject(skb, skb_ancestor, &s))
		return PASS;
	if (!s.registered)
		return unregistered(skb, &s, false);
	if (!s.pod.policy)
		return PASS;
	if (skb->ifindex == LOOPBACK_IFINDEX)
		return s.pod.flags & POD_TASK_SCOPE ? receive_proxied(skb, &s) : PASS;
	if (parse(skb, false, &p))
		return DROP;
	if (!p.payload)
		return PASS;

	sk = full_sock(skb);
	if (find_packet_rules(sk, s.pod.policy, &p.remote, &m) || merge_peer(&m, &p.remote, &src, &rule)) {
		struct verdict v = {.denied = true};

		report_verdict(&s, &src, &p.remote, &v, 0);
		return DROP;
	}
	if (keep_fqdn_rules(sk, s.pod.policy, &m))
		return DROP;
	if (is_bottom(&src) && !src.lineage)
		return PASS;
	if (s.pod.flags & POD_TASK_SCOPE)
		return receive_task(skb, &s, &p, &src, has_fqdn_rule(&m)) ? DROP : PASS;
	return join_pod(&s, &src, &p.remote, rule, 0) ? DROP : PASS;
}

static __always_inline void redirect(struct bpf_sock_addr *ctx, const struct addr *to, bool v6, __u16 port)
{
	if (!v6) {
		ctx->user_ip4 = bpf_htonl(INADDR_LOOPBACK);
	} else {
		bool mapped = is_mapped(to);

		ctx->user_ip6[0] = 0;
		ctx->user_ip6[1] = 0;
		ctx->user_ip6[2] = mapped ? MAPPED_PREFIX : 0;
		ctx->user_ip6[3] = mapped ? bpf_htonl(INADDR_LOOPBACK) : bpf_htonl(1);
	}
	ctx->user_port = bpf_htons(port);
}

/* Returns true if the wire proxy must get the flow. */
static __always_inline bool needs_proxy(const struct matches *m, const struct remote *to, const struct peer *peer,
					bool *failed_open)
{
	int modes = 0;

	if (!is_proxiable(to))
		return false;
#pragma clang loop unroll(full)
	for (int i = 0; i < RULE_MATCHES; i++)
		modes |= redirect_mode(m->rule[i], false);
	if (to->port == bpf_htons(DNS_PORT))
		modes |= redirect_mode(m->rule[MATCH_EXTERNAL], true);
	if (modes == REDIRECT_OPEN && !wire_is_alive()) {
		*failed_open = true;
		return false;
	}
	return modes || peer;
}

static __always_inline bool save_state(struct bpf_sock_addr *ctx, const struct subject *s, const struct remote *to,
				       const struct matches *m, const struct label *l, bool proxied, bool connect)
{
	bool create = proxied || (connect && has_fqdn_rule(m));
	struct sock_state *state;

	if (!ctx->sk)
		return !create;
	state = bpf_sk_storage_get(&socks, ctx->sk, 0, create ? BPF_SK_STORAGE_GET_F_CREATE : 0);
	if (!state)
		return !create;
	if (connect) {
		state->redirected = proxied;
		copy_rule(&state->fqdn[0], m->rule[2]);
		copy_rule(&state->fqdn[1], m->rule[3]);
		state->policy = s->pod.policy;
		state->moves = m->moves;
	}
	if (!proxied)
		return true;
	state->redirected = 1;
	state->flow.daddr = to->addr;
	state->flow.dport = to->port;
	state->flow.policy = s->pod.policy;
	state->flow.cgroup_id = s->cgroup_id;
	state->flow.sender = *l;
#pragma clang loop unroll(full)
	for (int i = 0; i < RULE_MATCHES; i++)
		state->flow.rules[i] = rule_index(m->rule[i]);
	return true;
}

/* Returns 0 for -EPERM. */
static __always_inline int outbound(struct bpf_sock_addr *ctx, bool v6, bool connect)
{
	struct remote to = {.port = ctx->user_port, .protocol = wire_protocol(ctx->protocol)};
	bool failed_open = false, proxied;
	struct verdict v = {};
	struct matches m;
	struct subject s;
	struct peer *peer;
	struct label l;
	__u32 pid;

	/* The packets of an unregistered pod are dropped, so that it tries again. */
	if (!find_governed(&s))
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
	if (connect && (s.pod.flags & POD_TASK_SCOPE) && !task_sock_get(bpf_get_socket_cookie(ctx), NULL)) {
		report_full(&s, &l, &to);
		return DROP;
	}
	peer = bpf_map_lookup_elem(&peers, &to.addr);
	if (is_loopback(&to.addr) || (peer && peer->slot == s.pod.slot))
		return PASS;

	pid = current_tgid();
	find_rules(s.pod.policy, &to, NULL, &m);
	proxied = needs_proxy(&m, &to, peer, &failed_open);
	check_rules(&m, &l, &to, proxied, &v);
	if (peer && !proxied && !geneve_active && !is_bottom(&l))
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
	if (!save_state(ctx, &s, &to, &m, &l, proxied, connect))
		return DROP;
	if (proxied)
		redirect(ctx, &to.addr, v6, to.port == bpf_htons(DNS_PORT) ? WIRE_DNS_PORT : WIRE_PORT);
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
		struct flow_key key = {
			.netns = bpf_get_netns_cookie(ctx),
			.port = ctx->sk->src_port,
			.family = packet_family(&shown),
			.protocol = IPPROTO_TCP,
		};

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

/*
 * Records the original destination when the source port is known. The proxy
 * deletes the entry at the end of the connection. If the proxy does not accept
 * it, the state changes from SYN_SENT to CLOSE.
 */
SEC("sockops")
int sock_ops(struct bpf_sock_ops *ctx)
{
	struct flow_key key = {.protocol = IPPROTO_TCP};
	struct sock_state *state;
	bool failed = false;

	switch (ctx->op) {
	case BPF_SOCK_OPS_PASSIVE_ESTABLISHED_CB:
		/* splice_read of TaskScope can read a cookie but not make one. */
		bpf_get_socket_cookie(ctx);
		return PASS;
	case BPF_SOCK_OPS_TCP_CONNECT_CB:
		break;
	case BPF_SOCK_OPS_STATE_CB:
		if (ctx->args[0] != BPF_TCP_SYN_SENT || ctx->args[1] != BPF_TCP_CLOSE)
			return PASS;
		failed = true;
		break;
	default:
		return PASS;
	}
	if (!ctx->sk)
		return PASS;
	state = bpf_sk_storage_get(&socks, ctx->sk, 0, 0);
	if (!state || !state->redirected)
		return PASS;
	key.netns = bpf_get_netns_cookie(ctx);
	key.port = ctx->local_port;
	key.family = packet_family(&state->flow.daddr);
	if (failed) {
		bpf_map_delete_elem(&flows, &key);
		return PASS;
	}
	/* The proxy resets a connection that has no entry. */
	if (bpf_map_update_elem(&flows, &key, &state->flow, BPF_ANY)) {
		struct subject s = {.cgroup_id = state->flow.cgroup_id};
		struct remote to = {
			.addr = state->flow.daddr, .port = state->flow.dport, .protocol = IPPROTO_TCP};

		report_full(&s, &bottom, &to);
		return PASS;
	}
	bpf_sock_ops_cb_flags_set(ctx, ctx->bpf_sock_ops_cb_flags | BPF_SOCK_OPS_STATE_CB_FLAG);
	return PASS;
}

SEC("cgroup/sock_release")
int sock_release(struct bpf_sock *ctx)
{
	__u64 cookie = bpf_get_socket_cookie(ctx);
	struct sock_state *state;

	bpf_map_delete_elem(&task_socks, &cookie);
	if (ctx->protocol != IPPROTO_UDP)
		return PASS;
	state = bpf_sk_storage_get(&socks, ctx, 0, 0);
	if (state && state->recorded_port) {
		struct flow_key key = {
			.netns = bpf_get_netns_cookie(ctx),
			.port = state->recorded_port,
			.family = packet_family(&state->flow.daddr),
			.protocol = IPPROTO_UDP,
		};

		bpf_map_delete_elem(&flows, &key);
		bpf_map_delete_elem(&flow_labels, &key);
	}
	return PASS;
}

/*
 * Steers inbound connections to the proxy. The proxy connects to the application
 * from the address of the pod, so equal addresses are not steered.
 */
static __always_inline int steer(struct bpf_sk_lookup *ctx, bool all_clients)
{
	struct addr local, remote;
	struct bpf_sock *listener;
	long err;

	if (ctx->protocol != IPPROTO_TCP)
		return SK_PASS;
	/*
	 * For IPv4, these fields are zero. Without a separate load of the last word,
	 * clang selects the address of the field, and the verifier rejects that.
	 */
	local.w[0] = ctx->local_ip6[0];
	local.w[1] = ctx->local_ip6[1];
	local.w[2] = ctx->local_ip6[2];
	local.w[3] = READ_ONCE(ctx->local_ip6[3]);
	remote.w[0] = ctx->remote_ip6[0];
	remote.w[1] = ctx->remote_ip6[1];
	remote.w[2] = ctx->remote_ip6[2];
	remote.w[3] = READ_ONCE(ctx->remote_ip6[3]);
	if (ctx->family == AF_INET) {
		set_mapped(&local, ctx->local_ip4);
		set_mapped(&remote, ctx->remote_ip4);
	}
	if (is_equal(&local, &remote) || (!all_clients && !bpf_map_lookup_elem(&peers, &remote)))
		return SK_PASS;
	listener = bpf_map_lookup_elem(&listeners, &local);
	if (!listener)
		return SK_PASS;
	err = bpf_sk_assign(ctx, listener, 0);
	bpf_sk_release(listener);
	return err ? SK_DROP : SK_PASS;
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

/* The families that a governed pod can use. The cgroup hooks do not see others. */
static __always_inline bool is_visible(int family)
{
	switch (family) {
	case AF_UNIX:
	case AF_INET:
	case AF_INET6:
	case AF_NETLINK:
	case AF_ALG:
		return true;
	}
	return false;
}

static __always_inline void report_family(const struct subject *s)
{
	struct remote none = {};
	struct label l = bottom;
	struct verdict v = {.denied = true};

	if (s->registered)
		process_label(&s->pod, &l);
	report_verdict(s, &l, &none, &v, current_tgid());
}

/*
 * The loader attaches the lsm programs to security_* functions with fmod_ret if
 * the BPF LSM is not active. bpf_sk_storage_get is not available there.
 */
SEC("lsm/socket_create")
int BPF_PROG(socket_create, int family, int type, int protocol, int kern)
{
	struct subject s;
	struct task_struct *task;

	if (kern || !find_subject(NULL, current_ancestor, &s))
		return 0;
	if (!s.registered) {
		/* A packet socket that opens now would stay open after registration. */
		if (!block_unregistered || is_visible(family))
			return 0;
		task = (struct task_struct *)bpf_get_current_task();
		if (BPF_CORE_READ(task, nsproxy, net_ns, net_cookie) == host_netns)
			return 0;
	} else {
		if (!s.pod.policy)
			return 0;
		/* The packets of MPTCP belong to subflows, which have no process. */
		RETURN_ERRNO((s.pod.flags & POD_TASK_SCOPE) && protocol == MPTCP, ENOPROTOOPT);
		if (is_visible(family))
			return 0;
	}
	report_family(&s);
	RETURN_ERRNO(true, EPERM);
	return 0;
}

SEC("lsm/socket_sendmsg")
int BPF_PROG(socket_sendmsg, struct socket *sock, struct msghdr *msg)
{
	struct endpoints e = {};
	struct verdict v = {};
	struct matches m;
	struct subject s;
	struct sock *sk;
	struct label l;
	bool connected;

	if (!find_governed(&s))
		return 0;
	sk = sock->sk;
	if (!sk)
		return 0;
	if (!is_inet(sk)) {
		/* The socket can be older than the registration of the pod. */
		if (is_visible(sk->__sk_common.skc_family))
			return 0;
		report_family(&s);
		RETURN_ERRNO(true, EPERM);
	}
	RETURN_ERRNO(process_label(&s.pod, &l), EPERM);
	connected = read_endpoints(sk, &e);
	if (s.pod.flags & POD_TASK_SCOPE)
		RETURN_ERRNO(!before_send(&s, sk, &e, &l), EPERM);

	/* Other hooks see an explicit destination. They also see each packet. */
	if (!connected || msg->msg_name || is_bottom(&l) || is_loopback(&e.remote.addr) ||
	    is_equal(&e.remote.addr, &e.local))
		return 0;
	find_rules(s.pod.policy, &e.remote, NULL, &m);
	check_rules(&m, &l, &e.remote, false, &v);
	report_verdict(&s, &l, &e.remote, &v, current_tgid());
	RETURN_ERRNO(v.denied, EPERM);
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

/* This option maps received data into the process without a call of recvmsg. */
SEC("lsm/socket_getsockopt")
int BPF_PROG(socket_getsockopt, struct socket *sock, int level, int optname)
{
	struct subject s;
	struct sock *sk;

	if (level != IPPROTO_TCP || optname != TCP_ZEROCOPY_RECEIVE)
		return 0;
	if (!find_governed(&s) || !(s.pod.flags & POD_TASK_SCOPE))
		return 0;
	sk = sock->sk;
	if (!sk || !is_inet(sk))
		return 0;
	RETURN_ERRNO(!before_receive(&s, sk, bpf_get_socket_cookie(sk)), EPERM);
	return 0;
}

/* splice() from a socket does not call the recvmsg hook. fentry cannot deny it. */
SEC("fentry/sock_splice_read")
int BPF_PROG(socket_splice_read, struct file *file)
{
	struct socket *sock = file->private_data;
	struct subject s;
	struct sock *sk;

	if (!find_governed(&s) || !(s.pod.flags & POD_TASK_SCOPE))
		return 0;
	sk = BPF_CORE_READ(sock, sk);
	if (!is_inet(sk))
		return 0;
	if (!before_receive(&s, sk, BPF_CORE_READ(sk, __sk_common.skc_cookie.counter)))
		bpf_send_signal(SIGKILL);
	return 0;
}

SEC("lsm/file_open")
int BPF_PROG(file_open, struct file *file)
{
	struct volume_key key = {};
	struct remote none = {};
	struct subject s;
	struct label *l;

	if (!find_governed(&s))
		return 0;
	key.cgroup_id = s.cgroup_id;
	key.dev = file->f_inode->i_sb->s_dev;
	l = bpf_map_lookup_elem(&volumes, &key);
	if (!l)
		return 0;
	if (s.pod.flags & POD_TASK_SCOPE)
		RETURN_ERRNO(join_current(&s, l, &none), EPERM);
	else
		RETURN_ERRNO(join_pod(&s, l, &none, 0, current_tgid()), EPERM);
	return 0;
}

/* The child of a process in TaskScope starts with the label of its parent. */
SEC("tp_btf/sched_process_fork")
int BPF_PROG(process_fork, struct task_struct *parent, struct task_struct *child)
{
	__u32 from = parent->tgid, to = child->tgid;
	struct task *task, copy = {};
	struct remote none = {};
	struct subject s;
	bool full;

	if (from == to)
		return 0;
	task = bpf_map_lookup_elem(&tasks, &from);
	if (!task)
		return 0;
	copy.label = bottom;
	copy.cgroup_id = task->cgroup_id;
	merge(&copy.label, &task->label);
	full = bpf_map_update_elem(&tasks, &to, &copy, BPF_ANY);
	if (find_governed(&s) && (full || (s.pod.flags & POD_TASK_JOIN)))
		join_pod(&s, &copy.label, &none, 0, from);
	return 0;
}

SEC("tp_btf/sched_process_exit")
int BPF_PROG(process_exit, struct task_struct *task)
{
	__u32 tgid = task->tgid;

	if (!task->signal->live.counter)
		bpf_map_delete_elem(&tasks, &tgid);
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

static long move_task(void *map, const __u32 *tgid, struct task *t, void *ctx)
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

static long move_flow(void *map, const struct flow_key *key, struct flow *f, void *ctx)
{
	move_compartments_of(&f->sender);
	return 0;
}

static long move_flow_label(void *map, const struct flow_key *key, struct label *l, void *ctx)
{
	move_compartments_of(l);
	return 0;
}

static long move_peer(void *map, const struct addr *key, struct peer *p, void *ctx)
{
	move_compartments_of(&p->label);
	return 0;
}

/*
 * Section 8.4. The agent starts this program with BPF_PROG_TEST_RUN, because user
 * space has no atomic access to these labels. A syscall program is sleepable, and
 * Linux 5.15 permits only preallocated maps in a sleepable program.
 */
SEC("tc")
int move_compartments(struct __sk_buff *skb)
{
	bpf_for_each_map_elem(&labels, move_pod, NULL, 0);
	bpf_for_each_map_elem(&tasks, move_task, NULL, 0);
	bpf_for_each_map_elem(&task_socks, move_task_sock, NULL, 0);
	bpf_for_each_map_elem(&flows, move_flow, NULL, 0);
	bpf_for_each_map_elem(&flow_labels, move_flow_label, NULL, 0);
	bpf_for_each_map_elem(&peers, move_peer, NULL, 0);
	return 0;
}
