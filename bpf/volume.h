/* SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause */
/*
 * The guards of volumes. A subject whose label is over the bounds of a volume cannot open a
 * file for write and cannot change a name or an attribute. While the pod has such a file, the
 * bounds are also a limit for the data that it gets.
 */
#pragma once

#include "policy.h"

#define FMODE_WRITE 2
#define MAP_SHARED 1
#define S_IFMT 0170000
#define S_IFIFO 0010000
#define OVERLAYFS_SUPER_MAGIC 0x794c7630

/* Returns the entry of a volume of the pod in the map volumes or volume_limits. */
static __always_inline void *find_volume(void *map, const struct subject *s, __u32 dev)
{
	struct volume_key key = {.cgroup_id = s->cgroup_id, .dev = dev};

	return bpf_map_lookup_elem(map, &key);
}

/* The caller has the lock of the writer. */
static __always_inline void tighten(struct limit *limit, const struct limit *add)
{
	if (add->secrecy > limit->secrecy)
		limit->secrecy = add->secrecy;
	if (add->integrity > limit->integrity)
		limit->integrity = add->integrity;
	if (add->rule)
		limit->rule = add->rule;
	limit->denied |= add->denied;
}

/* Returns true if the calling process must not change the volume. */
static __always_inline bool blocks_change(const struct subject *s, const struct volume_limits *v)
{
	struct remote none = {};
	struct label l;

	return process_label(&s->pod, &l) || is_refused(s->cgroup_id, &v->limits, &l, &none, current_tgid());
}

/*
 * Runs before a process gets a file that it can write to. The entry stays until the kernel
 * releases the file, also if this fails. The agent sets always if a volume of a running pod
 * gets its first guard, so the other files need no entry.
 */
static __always_inline bool start_writes(const struct subject *s, const struct file *file)
{
	/* A named pipe keeps pages of the writer, which can change them after the end of the file. */
	bool keep = (file->f_inode->i_mode & S_IFMT) == S_IFIFO;
	__u64 key = (__u64)file;
	struct remote none = {};
	struct volume_limits *v;
	limit_kinds *limits;
	struct writer *w;
	bool counted;

	v = find_volume(&volume_limits, s, file->f_inode->i_sb->s_dev);
	if (!v)
		return true;
	limits = slot_limits(s->pod.slot);
	w = bpf_map_lookup_elem(&writers, &s->cgroup_id);
	if (!w || !limits || blocks_change(s, v))
		return false;
	counted = !bpf_map_update_elem(&files, &key, &s->cgroup_id, BPF_NOEXIST);
	if (!counted) {
		/* While the agent replaces the programs, two of them run for one file. */
		__u64 *owner = bpf_map_lookup_elem(&files, &key);

		if (!owner && v->limits[LIMIT_ENFORCE].rule) {
			report_full(s, &bottom, &none);
			return false;
		}
		/* The end of this file does not change the entry of the pod. */
		keep |= !owner || *owner != s->cgroup_id;
	}
	bpf_spin_lock(&w->lock);
	w->files += counted;
	w->always |= keep;
	tighten(&(*limits)[LIMIT_ENFORCE], &v->limits[LIMIT_ENFORCE]);
	tighten(&(*limits)[LIMIT_AUDIT], &v->limits[LIMIT_AUDIT]);
	bpf_spin_unlock(&w->lock);
	full_barrier();
	return !blocks_change(s, v);
}

/*
 * Runs before a process gets a shared mapping of a file that is open for write. A call or a
 * buffer of io_uring can hold a page of the mapping, and the kernel can write to this page after
 * the end of the mapping and of the file. No program sees that, so the limits stay.
 */
static __always_inline void keep_limits(const struct file *file)
{
	const struct super_block *sb = file->f_inode->i_sb;
	__u64 key = (__u64)file, *id = bpf_map_lookup_elem(&files, &key);
	struct writer *w;
	struct subject s;

	/* An overlay that a pod mounted opens a second file, which can be in a volume. */
	if (!id && sb->s_magic == OVERLAYFS_SUPER_MAGIC && sb->s_user_ns->level && find_governed(&s))
		id = &s.cgroup_id;
	w = id ? bpf_map_lookup_elem(&writers, id) : NULL;
	if (!w)
		return;
	bpf_spin_lock(&w->lock);
	if (w->files)
		w->always = 1;
	bpf_spin_unlock(&w->lock);
}

static __always_inline void end_writes(const struct file *file)
{
	const struct limit no_limit = {};
	__u64 key = (__u64)file, *found = bpf_map_lookup_elem(&files, &key), id;
	limit_kinds *limits;
	struct writer *w;

	if (!found)
		return;
	id = *found;
	if (bpf_map_delete_elem(&files, &key))
		return;
	w = bpf_map_lookup_elem(&writers, &id);
	limits = w ? slot_limits(w->slot) : NULL;
	if (!limits)
		return;
	bpf_spin_lock(&w->lock);
	if (w->files && !--w->files && !w->always)
		(*limits)[LIMIT_ENFORCE] = (*limits)[LIMIT_AUDIT] = no_limit;
	bpf_spin_unlock(&w->lock);
}
