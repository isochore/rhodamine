/* SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause */
/* The maps of RFC section 4.1. The loader sets the sizes that depend on the node. */
#pragma once

#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include "abi.h"

struct peer {
	struct label label; /* of a pod on a different node, from its Geneve options */
	__u32 slot;	    /* label slot of a pod on this node; 0 = a different node */
	__u32 known;	    /* 1 after the first valid Geneve option */
};

/* State of one socket, from the hook that had its original destination. */
struct sock_state {
	struct flow flow;	/* valid if redirected is set */
	struct rule fqdn[2];	/* exact port, all ports; index 0 = no rule */
	__u32 policy;		/* policy set of the rules in fqdn */
	__u32 moves;		/* the value of moves for the rules in fqdn */
	__u16 recorded_port;	/* source port of the UDP entry in flows */
	__u8 redirected;
	__u8 pad[5];
};

/* TaskScope state of one process. */
struct task {
	struct label label;
	__u64 cgroup_id; /* of the pod */
};

/* TaskScope state of one socket. The key is the socket cookie. */
struct task_sock {
	struct label sent;     /* join of the labels of the processes that sent data */
	struct label received; /* join of the labels of the data */
	__u32 reader;	       /* process that reads the socket */
	__u32 shared;	       /* more than one process reads the socket */
};

struct throttle_key {
	__u64 cgroup_id;
	struct addr addr;
	__u32 rule;
	__be16 port;
	__u8 kind;
	__u8 blocked;
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key, __u64);
	__type(value, struct pod);
} pods SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(map_flags, BPF_F_MMAPABLE);
	__uint(max_entries, 1024);
	__type(key, __u32);
	__type(value, struct pod_label);
} labels SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(max_entries, 1 << 18);
	__type(key, struct rule_key);
	__type(value, struct rule);
} rules SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(max_entries, 1 << 17);
	__type(key, struct fqdn_key);
	__type(value, struct fqdn_rule);
} fqdn_rules SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(max_entries, 1 << 18);
	__type(key, struct addr);
	__type(value, struct peer);
} peers SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_SK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct sock_state);
} socks SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(max_entries, 1 << 18);
	__type(key, struct flow_key);
	__type(value, struct flow);
} flows SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(max_entries, 1 << 18);
	__type(key, struct flow_key);
	__type(value, struct label);
} flow_labels SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(map_flags, BPF_F_MMAPABLE);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} heartbeat SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_SOCKHASH);
	__uint(max_entries, 1 << 12);
	__type(key, struct addr);
	__type(value, __u32);
} listeners SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(max_entries, 1 << 14);
	__type(key, struct volume_key);
	__type(value, struct label);
} volumes SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 20);
} events SEC(".maps");

/* The processes that received data. The key is the TGID. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(max_entries, 1 << 17);
	__type(key, __u32);
	__type(value, struct task);
} tasks SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(max_entries, 1 << 18);
	__type(key, __u64);
	__type(value, struct task_sock);
} task_socks SEC(".maps");

/*
 * The number of times that compartments moved to other bits. The rules in socks
 * keep the old bits, so they are valid only for one value.
 */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u32);
} moves SEC(".maps");

/* An eviction here only repeats an event. No label is in this map. */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 1 << 12);
	__type(key, struct throttle_key);
	__type(value, __u64);
} throttle SEC(".maps");
