/* SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause */
/*
 * Layouts shared by the eBPF programs, the agent (Go, through bpf2go), and the
 * wire proxy (Rust, crates/wire/src/maps.rs). Changes must keep all three equal.
 */
#pragma once

#define ANY_PORT 0
#define RULE_KEY_BITS 64 /* policy, port, protocol, and padding before the address */

#define WIRE_PORT 15443
#define WIRE_DNS_PORT 15053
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
};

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

/* The value of the map labels. A join writes direct first, and then all. */
struct pod_label {
	struct label all;
	struct label direct; /* only the input that no lease has */
};

struct guard {
	__u8 max_secrecy;
	__u8 min_integrity;
	__u8 pad[6];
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

struct fqdn_key {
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
	__u32 pad;
};

struct flow_key {
	__u64 netns;	/* network namespace cookie */
	__u16 port;	/* source port of the initiator, host byte order */
	__u16 family;	/* of the packet: AF_INET for an IPv4-mapped destination */
	__u8 protocol;	/* IPPROTO_TCP or IPPROTO_UDP */
	/*
	 * 1 if the wire proxy opened the connection to the application. The
	 * application and the proxy can use one source port at the same time.
	 */
	__u8 inbound;
	__u8 pad[2];
};

struct flow {
	struct addr daddr;
	__be16 dport;
	__u16 pad;
	__u32 policy;
	__u64 cgroup_id;
	__u32 rules[RULE_MATCHES]; /* rule indexes; 0 = no match */
	struct label sender;	   /* TaskScope: written only by eBPF. The map flow_labels has the other direction. */
};

struct volume_key {
	__u64 cgroup_id;
	__u32 dev; /* kernel encoding: major << 20 | minor */
	__u32 pad;
};

enum event_kind {
	EVENT_VIOLATION,
	EVENT_LABEL_CHANGE,
	EVENT_UNREGISTERED,
	EVENT_FAIL_OPEN,
	EVENT_MAP_FULL, /* a map had no space, and the operation failed closed */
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
