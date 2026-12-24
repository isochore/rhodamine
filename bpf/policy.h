/* SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause */
/* The rules of RFC section 4.2. */
#pragma once

#include "packet.h"
#include "subject.h"

#define DNS_PORT 53

_Static_assert(sizeof(struct fqdn_key) == sizeof(struct rule_key) - offsetof(struct rule_key, policy),
	       "fqdn_key is the end of rule_key");

/* 1 if this node adds the Geneve option, and if it reads the option. */
volatile __u32 geneve_sends, geneve_reads;

/* A pod on this node finds the label of the sender through the address. */
static __always_inline bool gets_label(const struct peer *peer)
{
	return geneve_sends && (peer->slot || READ_ONCE(peer->flags) & PEER_GENEVE);
}

struct verdict {
	__u32 rule; /* the rule of the denial, or of the audit result */
	/* Not bool: clang then computes the result without a branch, and the verifier does not know its range. */
	__u8 denied;
	__u8 audited;
	__u8 pad[2];
};

/* The route of the traffic, which selects the guards of a rule. */
enum route {
	ROUTE_DIRECT,	 /* the proxy never gets this traffic */
	ROUTE_BYPASS,	 /* the proxy did not get it, or it stopped */
	ROUTE_PROXY,
};

static __always_inline bool wire_is_alive(void)
{
	__u32 zero = 0;
	__u64 *last = bpf_map_lookup_elem(&heartbeat, &zero);
	__u64 beat = last ? READ_ONCE(*last) : 0;

	return beat && bpf_ktime_get_boot_ns() < beat + HEARTBEAT_TIMEOUT_NS;
}

static __always_inline __u32 count_moves(void)
{
	__u32 zero = 0, *count = bpf_map_lookup_elem(&moves, &zero);

	return count ? READ_ONCE(*count) : 0;
}

/* The key in fqdn_rules, and after prefixlen in rules. */
static __always_inline struct rule_key make_key(__u32 policy, const struct remote *to)
{
	return (struct rule_key){
		.prefixlen = RULE_KEY_BITS + 128,
		.policy = policy,
		.port = to->port,
		.protocol = to->protocol,
		.addr = to->addr,
	};
}

static __always_inline void match_all_ports(struct rule_key *key)
{
	key->port = ANY_PORT;
	key->protocol = 0;
}

/*
 * Returns the same as read_entry. The wire proxy replaces these rules at any time. The
 * function is not global, because Linux 6.1 then does not accept the key.
 */
static __noinline int read_fqdn_rule(const struct rule_key *key, struct rule *copy)
{
	return read_entry(&fqdn_rules, &key->policy, (__u64 *)copy, sizeof(*copy) / 8);
}

/* A DNS query can carry data out of the cluster, so the external rule applies too. */
static __always_inline const struct rule *find_external_rule(struct rule_key *key)
{
	match_all_ports(key);
	set_mapped(&key->addr, 0);
	return bpf_map_lookup_elem(&rules, key);
}

/*
 * A packet that does not go through the proxy is opaque. If the proxy stopped
 * and the rule is fail-open, only the guards without an L7 condition apply.
 */
static __always_inline bool is_relaxed(const struct rule *r)
{
	return (r->flags & RULE_FAIL_OPEN) && !wire_is_alive();
}

/*
 * The next functions are global, and each does one step for one rule. The
 * verifier checks them one time and does not follow each combination of rules.
 */

__noinline int add_source(const struct rule *r, struct label *l, __u32 *first)
{
	if (!r || !l || !first)
		return 0;
	if (!*first && !is_bottom(&r->source))
		*first = r->index;
	merge(l, &r->source);
	return 0;
}

__noinline int check_rule(const struct rule *r, const struct label *l, enum route route, struct verdict *v)
{
	const struct guard *enforce, *audit;

	if (!r || !l || !v || v->denied)
		return 0;
	enforce = &r->guards[GUARD_OPAQUE_ENFORCE];
	audit = &r->guards[GUARD_OPAQUE_AUDIT];
	if (route == ROUTE_PROXY || (route == ROUTE_BYPASS && is_relaxed(r))) {
		enforce = &r->guards[GUARD_ENFORCE];
		audit = &r->guards[GUARD_AUDIT];
	}
	if (!satisfies(l, enforce)) {
		v->denied = true;
		v->rule = r->index;
	} else if (!v->audited && !satisfies(l, audit)) {
		v->audited = true;
		v->rule = r->index;
	}
	return 0;
}

#define REDIRECT_OPEN 1
#define REDIRECT_CLOSED 2
#define HAS_FQDN 4

__noinline int redirect_mode(const struct rule *r, bool always)
{
	if (!r)
		return always ? REDIRECT_CLOSED : 0;
	if (!always && !(r->flags & RULE_REDIRECT))
		return 0;
	return r->flags & RULE_FAIL_OPEN ? REDIRECT_OPEN : REDIRECT_CLOSED;
}

__noinline int rule_index(const struct rule *r)
{
	return r ? r->index : 0;
}

/* What the rules say about data from a remote address. */
struct sources {
	struct label label;
	__u32 rule; /* the first rule that adds taint */
	__u32 has_fqdn;
};

/*
 * The next functions apply the rules for an address: exact port, all ports, and
 * the same from fqdn_rules. An FQDN rule that changes in each attempt fails closed.
 */

/*
 * An open connection keeps its FQDN rules in state after the map entries end. Returns
 * -1 also if compartments moved after the socket got its rule, and no newer rule
 * exists. The application must then make a new connection.
 */
static __always_inline int find_fqdn_rule(const struct rule_key *key, struct sock_state *state, int i, __u32 moves,
					  struct rule *copy)
{
	int found = read_fqdn_rule(key, copy);

	if (!state || found < 0)
		return found;
	if (found) {
		if (state->policy != key->policy || state->moves != moves || state->fqdn[i].index != copy->index)
			state->fqdn[i] = *copy;
		return 1;
	}
	if (!state->fqdn[i].index)
		return 0;
	*copy = state->fqdn[i];
	return READ_ONCE(state->moves) == moves ? 1 : -1;
}

static __always_inline void renew_state(struct sock_state *state, __u32 policy, __u32 moves)
{
	if (state && (state->policy != policy || state->moves != moves)) {
		state->policy = policy;
		WRITE_ONCE(state->moves, moves);
	}
}

/* Returns -1 if out is not complete. */
__noinline int merge_sources(const struct rule_key *from, struct sock_state *state, struct sources *out)
{
	__u32 moves = count_moves();
	struct rule_key key;
	struct rule copy;

	if (!from || !out)
		return -1;
	key = *from;
	for (int i = 0; i < 2; i++) {
		int found = find_fqdn_rule(&key, state, i, moves, &copy);

		if (found < 0)
			return -1;
		add_source(bpf_map_lookup_elem(&rules, &key), &out->label, &out->rule);
		if (found) {
			add_source(&copy, &out->label, &out->rule);
			out->has_fqdn = true;
		}
		match_all_ports(&key);
	}
	renew_state(state, key.policy, moves);
	return 0;
}

__noinline int check_rules(const struct rule_key *to, struct sock_state *state, const struct label *l,
			   enum route route, struct verdict *v)
{
	__u32 moves = count_moves();
	struct rule_key key;
	struct rule copy;

	if (!to || !v)
		return 0;
	key = *to;
	for (int i = 0; i < 2; i++) {
		int found = find_fqdn_rule(&key, state, i, moves, &copy);

		if (found < 0) {
			v->denied = true;
			return 0;
		}
		check_rule(bpf_map_lookup_elem(&rules, &key), l, route, v);
		if (found)
			check_rule(&copy, l, route, v);
		match_all_ports(&key);
	}
	renew_state(state, key.policy, moves);
	/* The proxy checks each DNS name itself. */
	if (to->port == bpf_htons(DNS_PORT) && route != ROUTE_PROXY)
		check_rule(find_external_rule(&key), l, route, v);
	return 0;
}

/* Returns the bits REDIRECT_* and HAS_FQDN of all rules. */
__noinline int find_modes(const struct rule_key *to)
{
	struct rule_key key;
	struct rule copy;
	int modes = 0;

	if (!to)
		return REDIRECT_CLOSED;
	key = *to;
	for (int i = 0; i < 2; i++) {
		int found = read_fqdn_rule(&key, &copy);

		if (found < 0)
			return REDIRECT_CLOSED | HAS_FQDN;
		if (found)
			modes |= HAS_FQDN | redirect_mode(&copy, false);
		modes |= redirect_mode(bpf_map_lookup_elem(&rules, &key), false);
		match_all_ports(&key);
	}
	if (to->port == bpf_htons(DNS_PORT))
		modes |= redirect_mode(find_external_rule(&key), true);
	return modes;
}

/* Records the rules of a new flow in its socket. Returns -1 if they are not complete. */
__noinline int record_rules(const struct rule_key *to, struct sock_state *state, bool connect)
{
	__u32 moves = count_moves();
	struct rule copy = {};
	struct rule_key key;

	if (!to || !state)
		return -1;
	key = *to;
	for (int i = 0; i < 2; i++) {
		int found = read_fqdn_rule(&key, &copy);

		if (found < 0)
			return -1;
		if (!found)
			copy.index = 0;
		state->flow.rules[i] = rule_index(bpf_map_lookup_elem(&rules, &key));
		state->flow.rules[2 + i] = copy.index;
		if (connect)
			state->fqdn[i] = copy;
		match_all_ports(&key);
	}
	if (connect) {
		state->policy = to->policy;
		state->moves = moves;
	}
	return 0;
}

/* TCP and DNS are the only traffic that the proxy accepts. */
static __always_inline bool is_proxiable(const struct remote *to)
{
	return to->protocol == IPPROTO_TCP ||
	       (to->protocol == IPPROTO_UDP && to->port == bpf_htons(DNS_PORT));
}

/* The proxy of a peer refuses a direct connection, so nothing is relaxed for it. */
static __always_inline enum route select_route(const struct remote *to, const struct peer *peer, bool proxied)
{
	if (proxied)
		return ROUTE_PROXY;
	return !peer && is_proxiable(to) ? ROUTE_BYPASS : ROUTE_DIRECT;
}

static __always_inline void report_verdict(const struct subject *s, const struct label *l,
					   const struct remote *to, const struct verdict *v, __u32 pid)
{
	struct report r = {
		.cgroup_id = s->cgroup_id,
		.label = l,
		.remote = to,
		.rule = v->rule,
		.pid = pid,
		.kind = EVENT_VIOLATION,
		.blocked = v->denied,
	};

	if (v->denied || v->audited)
		emit(&r);
}

static __always_inline void report_full(const struct subject *s, const struct label *l, const struct remote *to)
{
	struct report r = {
		.cgroup_id = s->cgroup_id,
		.label = l,
		.remote = to,
		.kind = EVENT_MAP_FULL,
		.blocked = true,
	};

	emit(&r);
}

/* Joins input that has no lease. Returns -1 if the join is not complete. */
static __always_inline int join_pod(const struct subject *s, const struct label *src, const struct remote *from,
				    __u32 rule, __u32 pid)
{
	struct pod_label *l = slot_label(s->pod.slot);
	struct label now = bottom;
	struct report r = {
		.cgroup_id = s->cgroup_id,
		.label = &now,
		.remote = from,
		.rule = rule,
		.pid = pid,
		.kind = EVENT_LABEL_CHANGE,
	};
	int changed;

	if (!l || join(&l->direct, src) < 0)
		return -1;
	changed = join(&l->all, src);
	if (changed > 0) {
		merge(&now, &l->all);
		emit(&r);
	}
	return changed < 0 ? -1 : 0;
}
