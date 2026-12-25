/* SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause */
/* The lattice of docs/concepts/lattice.md, and the atomic join. */
#pragma once

#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <stdbool.h>
#include "abi.h"

#define READ_ONCE(x) (*(volatile typeof(x) *)&(x))
#define WRITE_ONCE(x, v) (*(volatile typeof(x) *)&(x) = (v))

#define JOIN_ATTEMPTS 8
#define FLAG_CLAMPED (1ULL << 2)

/* The first word of a label on a little-endian CPU. */
#define TIER_SECRECY 0xffULL
#define TIER_INTEGRITY 0xff00ULL
#define TIER_FLAG_CLAMPED (FLAG_CLAMPED << 16)
#define TIER_LINEAGE 0xffffffff00000000ULL

static const struct label bottom = {.integrity = 255};
static const struct label top = {.secrecy = 255, .compartments = ~0ULL};

/* On arm64, an atomic operation without a result, a compare-and-swap that fails, and a lookup give no order. */
static __always_inline void full_barrier(void)
{
	__u32 barrier = 0;

	__sync_lock_test_and_set(&barrier, 1);
}

static __always_inline __u64 *tiers(const struct label *l)
{
	return (__u64 *)l;
}

static __always_inline __u64 join_tiers(__u64 a, __u64 b)
{
	__u64 secrecy = a & TIER_SECRECY, integrity = a & TIER_INTEGRITY;

	if ((b & TIER_SECRECY) > secrecy)
		secrecy = b & TIER_SECRECY;
	if ((b & TIER_INTEGRITY) < integrity)
		integrity = b & TIER_INTEGRITY;
	return secrecy | integrity | ((a | b) & (TIER_FLAG_CLAMPED | TIER_LINEAGE));
}

/* Joins src into a label that no other CPU uses. */
static __always_inline void merge(struct label *dst, const struct label *src)
{
	*tiers(dst) = join_tiers(*tiers(dst), READ_ONCE(*tiers(src)));
	dst->compartments |= READ_ONCE(src->compartments);
}

/*
 * Joins src into a shared label. Returns 1 if the label changed, 0 if it did
 * not, and -1 if the join is not complete. The caller must fail closed on -1.
 */
static __noinline int join(struct label *dst, const struct label *src)
{
	__u64 add = src->compartments, from = *tiers(src);
	int changed = 0;

	if (add & ~READ_ONCE(dst->compartments))
		changed = (add & ~__sync_fetch_and_or(&dst->compartments, add)) != 0;
	for (int i = 0; i < JOIN_ATTEMPTS; i++) {
		__u64 old = READ_ONCE(*tiers(dst)), new = join_tiers(old, from);

		if (new == old)
			return changed;
		if (__sync_val_compare_and_swap(tiers(dst), old, new) == old)
			return 1;
	}
	return -1;
}

/* Lineage and flags have no function in enforcement. */
static __always_inline bool is_bottom(const struct label *l)
{
	return !l->secrecy && l->integrity == 255 && !l->compartments;
}

static __always_inline bool is_below(const struct label *l, const struct label *upper)
{
	return l->secrecy <= upper->secrecy && l->integrity >= upper->integrity &&
	       !(l->compartments & ~upper->compartments);
}

static __always_inline bool exceeds(const struct label *l, const struct limit *limit)
{
	return l->secrecy + READ_ONCE(limit->secrecy) > 255 || l->integrity < READ_ONCE(limit->integrity) ||
	       l->compartments & READ_ONCE(limit->denied);
}

static __always_inline bool satisfies(const struct label *l, const struct guard *g)
{
	return !g->closed && l->secrecy <= g->max_secrecy && l->integrity >= g->min_integrity &&
	       !(l->compartments & ~g->allowed);
}
