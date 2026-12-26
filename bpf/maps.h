/* SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause */
/* The maps of docs/internals/datapath.md. The loader sets the sizes that depend on the node. */
#pragma once

#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include "abi.h"
#include "label.h"

enum peer_flag {
	PEER_GENEVE = 1 << 0,  /* the node of the pod, or of each endpoint, adds the option and reads it */
	PEER_SERVICE = 1 << 1, /* the address of a Service */
};

enum client {
	CLIENT_UNKNOWN,
	CLIENT_NODE, /* a process of the node that is not in a pod */
	CLIENT_OTHER,
};

struct peer {
	/*
	 * The label of a pod on a different node, from its Geneve options. For a
	 * pod on this node: the join of the labels of the packets to its address.
	 */
	struct label label;
	__u32 slot;	    /* label slot of a pod on this node; 0 = no pod on this node */
	__u32 flags;	    /* enum peer_flag */
	__u64 seen_ns;	    /* the time of the last join into label, within SEEN_STEP_NS; 0 = never */
};

/* State of one socket, from the hook that had its original destination. */
struct sock_state {
	struct flow flow;	/* valid if redirected is set */
	struct rule fqdn[2];	/* exact port, all ports; index 0 = no rule */
	__u32 policy;		/* policy set of the rules in fqdn */
	__u32 moves;		/* the value of moves for the rules in fqdn */
	struct flow_key key;	/* of the entry in flows; protocol 0 = no entry */
	__u8 redirected;
	__u8 pad[7];
};

/* The verifier does not permit an argument of a global function that contains a lock. */
struct locked_state {
	struct sock_state state;
	struct bpf_spin_lock lock; /* of state.key, for UDP; the kernel locks a TCP socket */
	__u32 pad;
};

/* TaskScope state of one process. */
struct task {
	struct label label;
	__u64 cgroup_id; /* of the pod */
	__u64 exposed;	 /* if not 0, each new label also joins the pod: a call sends data that no socket entry follows */
	__u64 parent;	 /* key of the process that makes this one now; 0 = the copy is complete */
};

enum task_sock_flag {
	TASK_SOCK_SHARED = 1 << 0,   /* more than one process reads the socket */
	TASK_SOCK_COMPLETE = 1 << 1, /* received has the label of the data from before the entry */
};

/* TaskScope state of one socket. The key is the socket cookie. */
struct task_sock {
	struct label sent;     /* join of the labels of the processes that sent data */
	struct label received; /* join of the labels of the data */
	__u64 reader;	       /* key in tasks of the process that reads the socket */
	__u64 initiator;       /* cookie of the socket that started the flow with wire; 0 = no flow */
	__u64 writer;	       /* key in tasks of the process that calls belong to */
	__u64 memory;	       /* key in tasks of the process whose memory the packets of the socket can refer to */
	__u32 flags;	       /* enum task_sock_flag */
	__u32 calls;	       /* calls of the writer that can still copy data */
	struct bpf_spin_lock lock; /* of writer and calls */
	__u32 pad;
};

/* The last call of a thread that sends data in TaskScope. */
struct send {
	__u64 cookie;  /* of the socket; 0 = the call ended */
	__u32 counted; /* 1: in calls of the socket, 0: in exposed of the process */
	__u32 batch;   /* 1: sendmmsg can send more messages without the hook */
};

/* The pods of a connection between the Unix sockets of two pods. */
struct unix_ends {
	__u64 owner; /* cgroup ID of the pod that uses the socket */
	__u64 peer;  /* of the pod at the other end */
};

enum key_state {
	KEY_OPEN,     /* only pods without a policy used the key, and only the pod that made it */
	KEY_SHARED,   /* a different pod used it, so no governed pod can */
	KEY_GOVERNED, /* only the pod that made it can use it */
};

/* The pod that made a key of the kernel. */
struct key_owner {
	__u64 cgroups[2]; /* one and two levels below kubepods: a pod that is not registered has no level */
	__u64 state;	  /* enum key_state */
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

/* The limits of the volumes that a pod can write to now. The key is its slot in labels. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(map_flags, BPF_F_MMAPABLE);
	__uint(max_entries, 1024);
	__type(key, __u32);
	__type(value, struct limit[LIMIT_KINDS]);
} limits SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(max_entries, 1 << 18);
	__type(key, struct rule_key);
	__type(value, struct rule);
} rules SEC(".maps");

/* The key is a full address. A program always finds an entry of a trie, also during its replacement. */
struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(max_entries, 1 << 17);
	__type(key, struct rule_key);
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
	__type(value, struct locked_state);
} socks SEC(".maps");

/*
 * The sockets of the wire proxy. The proxy makes an empty entry for each listener
 * that gets redirected flows, and an accepted socket inherits it. For a connection
 * to an application, the proxy writes the flow before it connects.
 */
struct {
	__uint(type, BPF_MAP_TYPE_SK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC | BPF_F_CLONE);
	__type(key, int);
	__type(value, struct flow);
} proxied SEC(".maps");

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
	__type(key, struct flow_label_key);
	__type(value, struct flow_label);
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

/* A volume without a guard has no entry. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(max_entries, 1 << 14);
	__type(key, struct volume_key);
	__type(value, struct volume_limits);
} volume_limits SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(max_entries, 1 << 16);
	__type(key, __u64); /* cgroup ID */
	__type(value, struct writer);
} writers SEC(".maps");

/*
 * The files of guarded volumes that a pod can write to, by the address of struct file. The value
 * is the key in writers. A file can stay open after the end of its pod, and no other pod gets the
 * ID of its cgroup. The kernel holds a file until the last call that writes to it ended, also for
 * an asynchronous write. A write to a page of a shared mapping, or to a page that a named pipe
 * keeps, can end later.
 */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(max_entries, 1 << 17);
	__type(key, __u64);
	__type(value, __u64);
} files SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 20);
} events SEC(".maps");

/* The number of events that found no space. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} lost_events SEC(".maps");

/* The processes that received data. task_key makes the key. See inherited_task for the other key. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(max_entries, 1 << 17);
	__type(key, __u64);
	__type(value, struct task);
} tasks SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(max_entries, 1 << 18);
	__type(key, __u64);
	__type(value, struct task_sock);
} task_socks SEC(".maps");

/* Only the threads that send data in TaskScope have an entry. */
struct {
	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct send);
} sends SEC(".maps");

/* The key is the socket cookie. A connection has one entry for each end. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(max_entries, 1 << 16);
	__type(key, __u64);
	__type(value, struct unix_ends);
} unix_socks SEC(".maps");

/* The address of the message that the thread sends to a Unix socket now. 0 = the call is connect. */
struct {
	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, __u64);
} datagrams SEC(".maps");

/* The key is the address of the key of the kernel. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(max_entries, 1 << 16);
	__type(key, __u64);
	__type(value, struct key_owner);
} keys SEC(".maps");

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

/*
 * The TCP connections that governed pods accepted, by socket cookie. The programs
 * for system calls cannot read socket storage. If an entry is gone, the guards
 * apply to the connection again.
 */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 1 << 14);
	__type(key, __u64);
	__type(value, __u64); /* enum client */
} clients SEC(".maps");

/* An eviction here only repeats an event. No label is in this map. */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 1 << 12);
	__type(key, struct throttle_key);
	__type(value, __u64);
} throttle SEC(".maps");

/*
 * Finds an entry of a hash map that can be replaced. The kernel adds the new element in
 * front of its bucket and then removes the old one, so a lookup that is between the two
 * finds none. A second lookup finds the new element on amd64. On arm64 it can also find
 * none: the kernel has no barrier between the two steps, and a different CPU can see the
 * removal first. The caller must be safe then. An entry that a program must always find
 * is in a trie, which changes with one pointer, or it changes in place.
 */
static __always_inline void *find_entry(void *map, const void *key)
{
	void *value = bpf_map_lookup_elem(map, key);

	if (value)
		return value;
	full_barrier();
	return bpf_map_lookup_elem(map, key);
}

#define READ_ATTEMPTS 3

/*
 * Copies the value of an entry that a different CPU can replace or delete. Returns 1,
 * 0 if there is no entry, or -1 if it changed in each attempt. The kernel gives a
 * released element to the next new entry immediately, also while a program reads it.
 * A wrong copy is possible only if the CPU stops at three positions in one attempt: the
 * element must get a different value, then its key again, and then the same different value.
 *
 * This is not necessary for an entry that lives longer than the program, for a trie,
 * and for the maps that only the agent writes. The kernel keeps the released nodes of
 * a trie, and the agent waits, until the programs end.
 */
static __always_inline int read_entry(void *map, const void *key, __u64 *copy, int words)
{
	for (int i = 0; i < READ_ATTEMPTS; i++) {
		__u64 *value = find_entry(map, key), *again, changed;

		if (!value)
			return 0;
#pragma clang loop unroll(full)
		for (int j = 0; j < words; j++)
			copy[j] = READ_ONCE(value[j]);
		full_barrier();
		again = bpf_map_lookup_elem(map, key);
		if (!again)
			continue;
		/* Not a comparison: clang could then read the value through the first pointer. */
		changed = (void *)again - (void *)value;
#pragma clang loop unroll(full)
		for (int j = 0; j < words; j++) {
			changed |= copy[j] ^ READ_ONCE(again[j]);
			barrier_var(changed); /* without it, clang keeps all words on the stack */
		}
		if (!changed)
			return 1;
	}
	return -1;
}
