/* SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause */
/*
 * Layouts shared by the eBPF programs, the agent (Go, through bpf2go), and the
 * wire proxy (Rust, crates/wire/src/maps.rs). Changes must keep all three equal.
 */
#pragma once

#define ANY_PORT 0
#define RULE_KEY_BITS 64 /* policy, port, protocol, and padding before the address */

#define WIRE_PORT 15480
#define WIRE_DNS_PORT 15481
#define HEARTBEAT_TIMEOUT_NS 3000000000ULL /* the value in heartbeat is CLOCK_BOOTTIME */

/*
 * Slot 0 of the map labels belongs to no subject. Its first word is LABELS_RETIRED
 * when the agent replaces the map. A process that maps the labels reads this word
 * after each access and a full fence. If the word is not zero, the access failed,
 * and the process must open the pins again.
 */
#define LABELS_RETIRED 1

enum guard_kind {
	GUARD_ENFORCE,
	GUARD_AUDIT,
	GUARD_OPAQUE_ENFORCE,
	GUARD_OPAQUE_AUDIT,
	GUARD_KINDS,
};

enum rule_flag {
	RULE_REDIRECT = 1 << 0,
	RULE_FAIL_OPEN = 1 << 1,
};

enum pod_flag {
	POD_TASK_SCOPE = 1 << 0,
	POD_LEASE_SCOPE = 1 << 1,
	/* The pod left TaskScope. Each label that a process or a socket gets also joins the pod. */
	POD_TASK_JOIN = 1 << 2,
	/*
	 * A container can be older than the entry, and the agent did not add its labels yet.
	 * The network treats the pod as unregistered, and its processes get labels.
	 */
	POD_PENDING = 1 << 3,
	/* A guard of the policy set accepts no label. The guards then also apply to the lowest label. */
	POD_CLOSED = 1 << 4,
	/* The containers of the pod have their own network stack, and the border applies the policy. */
	POD_SANDBOX = 1 << 5,
};

/*
 * The wire proxy connects to a guest from these addresses, because the guest has the
 * address of the pod. No interface has them.
 */
#define GUEST_CLIENT4 0xa9fe4d01 /* 169.254.77.1 */
#define GUEST_CLIENT6_FIRST 0xfd776972 /* fd77:6972::1 */
#define GUEST_CLIENT6_LAST 1

/* The mark of a packet from a guest to the proxy. It selects a route to the local host. */
#define GUEST_MARK 0x6c770001

/* A lookup reads (exact port, all ports) in rules and in fqdn_rules. */
#define RULE_MATCHES 4

struct addr {
	__be32 w[4]; /* IPv4 uses the mapped form ::ffff:a.b.c.d */
};

struct label {
	__u8 secrecy;
	__u8 integrity;
	__u16 flags;
	__u32 lineage;
	__u64 compartments;
};

/*
 * The labels that data in a volume must not have. This is the inverse of a guard: zero is
 * no limit, and each field of a stricter limit is larger.
 */
struct limit {
	__u8 secrecy;	/* 255 - max_secrecy */
	__u8 integrity; /* min_integrity */
	__u8 pad[2];
	__u32 rule;	/* index in the policy set, for the event */
	__u64 denied;	/* compartments */
};

enum limit_kind {
	LIMIT_ENFORCE,
	LIMIT_AUDIT,
	LIMIT_KINDS,
};

/* The value of the map labels. A join writes direct first, and then all. */
struct pod_label {
	struct label all;
	struct label direct; /* only the input that no lease has */
};

struct guard {
	__u8 max_secrecy;
	__u8 min_integrity;
	__u8 closed; /* accepts no label */
	__u8 pad[5];
	__u64 allowed;
};

struct rule {
	struct label source;
	struct guard guards[GUARD_KINDS];
	__u32 flags;
	__u32 index; /* 1-based index in the policy set */
};

struct rule_key {
	__u32 prefixlen;
	__u32 policy;
	__be16 port;
	__u8 protocol;
	__u8 pad;
	struct addr addr;
};

struct fqdn_rule {
	struct rule rule;
	__u64 expires_ns; /* CLOCK_BOOTTIME */
};

struct pod {
	__u32 slot;
	__u32 policy; /* 0 = ungoverned */
	__u32 flags;
	__u32 node_netns; /* 1 + the ID of the network namespace of the node in that of the pod; 0 = not known */
} __attribute__((aligned(8)));

/*
 * A connection or a DNS query that goes through the wire proxy. The entry in flows
 * exists while the socket of the initiator has its address and port. Only the
 * programs write it.
 */
struct flow_key {
	__u64 netns;	   /* network namespace cookie */
	struct addr saddr; /* source address of the initiator, as in the packet */
	__u16 sport;	   /* source port of the initiator, host byte order */
	__u16 dport;	   /* host byte order: a port of wire, or of the application if wire is the initiator */
	__u8 protocol;	   /* IPPROTO_TCP or IPPROTO_UDP */
	__u8 pad[3];
};

struct flow {
	struct addr daddr;
	__be16 dport;
	__u8 accepted; /* a program copied the flow to the accepted socket */
	__u8 pad;
	__u32 policy;
	__u64 cgroup_id;
	__u64 cookie;		   /* socket cookie of the initiator; 0 = no flow; see also FLOW_ENDED */
	__u32 rules[RULE_MATCHES]; /* rule indexes; 0 = no match */
};

enum flow_direction {
	FLOW_FROM_PROCESS, /* the programs join into the label, and wire reads and deletes it */
	FLOW_TO_PROCESS,   /* wire joins into the label, and the programs read and delete it */
};

/* A socket of the wire proxy that gets new connections or queries of a sandbox. */
struct guest_listener {
	struct addr guest;
	__u16 port; /* WIRE_PORT or WIRE_DNS_PORT */
	__u8 protocol;
	__u8 pad;
};

struct flow_label_key {
	__u64 cookie; /* of the initiator */
	__u32 direction;
	__u32 pad;
};

/* TaskScope: the label of the data in one direction of a flow. */
struct flow_label {
	struct label label;
	__u64 cgroup_id; /* of the pod */
};

/*
 * The ends of a packet. The wire proxy gives those of a TCP packet to a client to
 * the program node_client, after 14 bytes for the Ethernet header. The program returns 1 if
 * the client is a process of the node. It searches the network namespace of the
 * thread that calls BPF_PROG_TEST_RUN.
 */
struct tcp_ends {
	struct addr saddr;
	struct addr daddr;
	__be16 sport;
	__be16 dport;
};

struct volume_key {
	__u64 cgroup_id;
	__u32 dev; /* kernel encoding: major << 20 | minor */
	__u32 pad;
};

struct volume_limits {
	struct limit limits[LIMIT_KINDS];
	struct bpf_spin_lock lock; /* lets the agent change the entry in place */
	__u32 pad;
};

/* A pod that has a guarded volume. */
struct writer {
	__u32 files;		   /* the entries of the pod in the map files */
	__u32 always;		   /* the pod can write to a volume without a file in the map */
	struct bpf_spin_lock lock; /* of this entry and of the entry in limits */
	__u32 enforced;		   /* a guard of a volume can refuse data for the pod */
	__u32 slot;		   /* of the pod in the map limits */
	__u32 limits_id;	   /* of the map limits if the agent wrote all bounds; 0 = it did not */
};

enum event_kind {
	EVENT_VIOLATION,
	EVENT_LABEL_CHANGE,
	EVENT_UNREGISTERED,
	EVENT_FAIL_OPEN,
	EVENT_MAP_FULL, /* a map had no space, and the operation failed closed */
	EVENT_UNIX_STREAM, /* a connection of Unix sockets that no reliable program can follow */
	EVENT_KEY, /* the use of a key that does not belong to the pod */
};

struct event {
	__u64 time_ns; /* CLOCK_BOOTTIME */
	__u64 cgroup_id;
	struct label label;
	struct addr daddr;
	__be16 dport;
	__u8 protocol;
	__u8 kind;
	__u32 pid; /* 0 if the event has no process context */
	__u32 rule;
	__u32 blocked;
};
