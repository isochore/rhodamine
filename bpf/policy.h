/* SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause */
/* The rules of RFC section 4.2. */
#pragma once

#include "packet.h"
#include "subject.h"

#define DNS_PORT 53

/* A DNS query can carry data out of the cluster, so the external rule applies too. */
#define MATCH_EXTERNAL RULE_MATCHES
#define MATCHES (RULE_MATCHES + 1)

_Static_assert(sizeof(struct fqdn_key) == sizeof(struct rule_key) - offsetof(struct rule_key, policy),
	       "fqdn_key is the end of rule_key");

/* 1 if the Geneve programs carry the labels between nodes. */
volatile __u32 geneve_active;

struct matches {
	const struct rule *rule[MATCHES]; /* the first RULE_MATCHES have the order of flow.rules */
	__u32 moves;			  /* from before the lookup */
};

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

/* state has the FQDN rules that an open connection keeps after their TTL. */
static __always_inline void find_rules(__u32 policy, const struct remote *to, const struct sock_state *state,
				       struct matches *m)
{
	struct rule_key key = {
		.prefixlen = RULE_KEY_BITS + 128,
		.policy = policy,
		.port = to->port,
		.protocol = to->protocol,
		.addr = to->addr,
	};

	m->moves = count_moves();
	m->rule[0] = NULL;
	m->rule[2] = NULL;
	if (to->port) {
		m->rule[0] = bpf_map_lookup_elem(&rules, &key);
		m->rule[2] = bpf_map_lookup_elem(&fqdn_rules, &key.policy);
	}
	key.port = ANY_PORT;
	key.protocol = 0;
	m->rule[1] = bpf_map_lookup_elem(&rules, &key);
	m->rule[3] = bpf_map_lookup_elem(&fqdn_rules, &key.policy);
	if (state) {
		if (!m->rule[2] && state->fqdn[0].index)
			m->rule[2] = &state->fqdn[0];
		if (!m->rule[3] && state->fqdn[1].index)
			m->rule[3] = &state->fqdn[1];
	}
	m->rule[MATCH_EXTERNAL] = NULL;
	if (to->port == bpf_htons(DNS_PORT)) {
		set_mapped(&key.addr, 0);
		m->rule[MATCH_EXTERNAL] = bpf_map_lookup_elem(&rules, &key);
	}
}

/* Clang makes one OR of the two pointers without the barriers, and the verifier rejects it. */
static __always_inline bool has_fqdn_rule(const struct matches *m)
{
	const struct rule *exact = m->rule[2], *any = m->rule[3];

	barrier_var(exact);
	if (exact)
		return true;
	barrier_var(any);
	return any;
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

__noinline int copy_rule(struct rule *to, const struct rule *from)
{
	if (!to)
		return 0;
	if (from)
		*to = *from;
	else
		to->index = 0;
	return 0;
}

/* Joins the source labels of a peer. Returns the first rule that adds taint. */
static __always_inline __u32 merge_sources(const struct matches *m, struct label *l)
{
	__u32 first = 0;

#pragma clang loop unroll(full)
	for (int i = 0; i < RULE_MATCHES; i++)
		add_source(m->rule[i], l, &first);
	return first;
}

/* TCP and DNS are the only traffic that the proxy accepts. */
static __always_inline bool is_proxiable(const struct remote *to)
{
	return to->protocol == IPPROTO_TCP ||
	       (to->protocol == IPPROTO_UDP && to->port == bpf_htons(DNS_PORT));
}

static __always_inline void check_rules(const struct matches *m, const struct label *l, const struct remote *to,
					bool proxied, struct verdict *v)
{
	enum route route = proxied ? ROUTE_PROXY : is_proxiable(to) ? ROUTE_BYPASS : ROUTE_DIRECT;

#pragma clang loop unroll(full)
	for (int i = 0; i < RULE_MATCHES; i++)
		check_rule(m->rule[i], l, route, v);
	/* The proxy checks each DNS name itself. */
	if (!proxied)
		check_rule(m->rule[MATCH_EXTERNAL], l, route, v);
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
