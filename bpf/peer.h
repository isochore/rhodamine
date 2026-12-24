/* SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause */
/* The labels of direct packets between governed pods. */
#pragma once

#include "label.h"
#include "maps.h"

#define SEEN_STEP_NS 10000000LL

/*
 * The programs of the Geneve device do not run after the CNI makes the device
 * again. A bandwidth limit can delay a packet between the device and the pod.
 */
#define MAX_LABEL_AGE_NS 1000000000LL

/* Returns -1 if the join is not complete. */
static __always_inline int join_peer(struct peer *peer, const struct label *l)
{
	__u64 now = bpf_ktime_get_boot_ns();

	if (join(&peer->label, l) < 0)
		return -1;
	/* All CPUs that get packets for the entry share its cache line. */
	if ((__s64)(now - READ_ONCE(peer->seen_ns)) > SEEN_STEP_NS)
		WRITE_ONCE(peer->seen_ns, now);
	return 0;
}

static __always_inline bool is_recent(const struct peer *peer)
{
	__u64 seen = READ_ONCE(peer->seen_ns);

	/* The time can be later than the clock here, if a different CPU wrote it. */
	return seen && (__s64)(bpf_ktime_get_boot_ns() - seen) <= MAX_LABEL_AGE_NS;
}
