/* SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause */
/* The kernel types that the programs read. CO-RE finds the real offsets. */
#pragma once

#include <linux/in6.h>
#include <linux/types.h>

#pragma clang attribute push(__attribute__((preserve_access_index)), apply_to = record)

struct list_head {
	struct list_head *prev;
};

struct net {
	struct list_head dev_base_head;
	__u64 net_cookie;
};

typedef struct {
	struct net *net;
} possible_net_t;

struct net_device {
	unsigned int flags;
	struct list_head dev_list;
	possible_net_t nd_net;
};

typedef struct {
	__s64 counter;
} atomic64_t;

struct sock_common {
	__be32 skc_daddr;
	__be32 skc_rcv_saddr;
	__be16 skc_dport;
	__u16 skc_num;
	unsigned short skc_family;
	possible_net_t skc_net;
	struct in6_addr skc_v6_daddr;
	struct in6_addr skc_v6_rcv_saddr;
	atomic64_t skc_cookie;
};

struct kernfs_node {
	__u64 id;
};

struct cgroup {
	int level;
	struct kernfs_node *kn;
	struct cgroup *ancestors[];
};

/* Before Linux 6.1 */
struct cgroup___ids {
	int level;
	__u64 ancestor_ids[];
};

struct sock_cgroup_data {
	struct cgroup *cgroup;
};

struct sock {
	struct sock_common __sk_common;
	__u16 sk_protocol;
	struct sock_cgroup_data sk_cgrp_data;
};

struct tcp_sock {
	__u8 save_syn : 2;
	__u8 syn_smc : 1;
	__u8 bpf_sock_ops_cb_flags;
};

struct socket {
	short type;
	struct sock *sk;
};

struct msghdr {
	void *msg_name;
	void *msg_control;
	unsigned long msg_controllen;
	unsigned int msg_flags;
};

struct cmsghdr {
	unsigned long cmsg_len;
	int cmsg_level;
	int cmsg_type;
};

#define CHECKSUM_PARTIAL 3

struct sk_buff {
	struct net_device *dev;
	struct sock *sk;
	__u8 ip_summed : 2;
	__u16 csum_start;  /* offset from head */
	__u16 csum_offset; /* offset from csum_start */
	__u16 mac_header;  /* offset from head */
	__u32 priority;
	__u32 end; /* offset from head */
	unsigned char *head;
	unsigned char *data;
};

#define SKBFL_SHARED_FRAG (1 << 1)

struct skb_shared_info {
	__u8 flags;
};

struct bpf_sock_ops_kern {
	struct sk_buff *skb;
};

struct user_namespace {
	int level; /* 0 = the namespace of the node */
};

struct super_block {
	__u32 s_dev;
	unsigned long s_magic;
	struct user_namespace *s_user_ns;
};

struct inode {
	unsigned short i_mode;
	struct super_block *i_sb;
};

struct dentry {
	struct super_block *d_sb;
};

struct file {
	unsigned int f_mode;
	struct inode *f_inode;
	void *private_data;
};

struct nsproxy {
	struct net *net_ns;
};

typedef struct {
	int counter;
} atomic_t;

struct signal_struct {
	atomic_t live;
};

typedef struct {
	__u32 val;
} kgid_t;

struct key_type {
	const char *name;
};

struct key {
	unsigned long flags;
	kgid_t gid;
	struct key_type *type;
};

struct cred {
	struct key *session_keyring;
	struct user_namespace *user_ns;
};

struct task_struct;

struct mm_struct {
	struct task_struct *owner;
};

struct task_struct {
	unsigned int flags;
	struct mm_struct *mm;
	__u32 tgid;
	struct task_struct *real_parent;
	struct task_struct *group_leader;
	__u64 start_boottime;
	struct nsproxy *nsproxy;
	struct signal_struct *signal;
	const struct cred *real_cred;
	const struct cred *cred;
	char comm[16];
};

#pragma clang attribute pop
