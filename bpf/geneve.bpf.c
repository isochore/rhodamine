/* SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause */
/* The Geneve option of docs/internals/wire-formats.md. */
#include <linux/bpf.h>
#include <linux/pkt_cls.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>
#include "packet.h"
#include "peer.h"
#include "siphash.h"

#define OPTION_CLASS 0xff4c
#define OPTION_TYPE 0x4c
#define OPTION_WORDS 7
#define MAX_OPTIONS 252 /* the header has 6 bits for the number of 4-byte words */
#define MAX_OPTION_COUNT 63

/* A sender changes to the next key before a receiver with a fast clock rejects this one. */
#define KEY_MARGIN_NS 30000000000ULL

/* struct ip_tunnel_key flags, as bpf_skb_get_tunnel_key returns them. */
#define TUNNEL_CSUM bpf_htons(0x01)
#define TUNNEL_DONT_FRAGMENT bpf_htons(0x0100)

char _license[] SEC("license") = "Dual BSD/GPL";

struct wire_label {
	__u8 secrecy;
	__u8 integrity;
	__be16 flags;
	__be32 lineage;
	__be64 compartments;
};

struct option {
	__be16 class;
	__u8 type;
	__u8 words;
	__be32 epoch;
	struct wire_label label;
	__be64 tag;
};

/* The input of the tag. */
struct tagged {
	__be32 epoch;
	__be32 vni;
	struct wire_label label;
	struct addr src;
	struct addr dst;
};

_Static_assert(sizeof(struct option) == 4 + OPTION_WORDS * 4, "the option has 32 bytes");
_Static_assert(sizeof(struct tagged) == 56, "the tag input has no padding");

struct geneve_key {
	__u64 key[2];
	__u64 not_after_ns; /* CLOCK_BOOTTIME */
	__u32 epoch;
	__u32 pad;
};

struct options {
	__u8 bytes[MAX_OPTIONS + sizeof(struct option)];
};

/* The index is the lowest bit of the epoch: the current key and the next key. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 2);
	__type(key, __u32);
	__type(value, struct geneve_key);
} geneve_keys SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct options);
} option_buffer SEC(".maps");

static __noinline struct geneve_key *find_key(__u32 index)
{
	return find_entry(&geneve_keys, &index);
}

/* Each node keeps the older key as long as possible, because other nodes can get the next key later. */
static __always_inline struct geneve_key *signing_key(__u64 now)
{
	struct geneve_key *a = find_key(0), *b = find_key(1), *older;

	if (!a || !b)
		return a ? a : b;
	older = (__s32)(a->epoch - b->epoch) < 0 ? a : b;
	if (now + KEY_MARGIN_NS < older->not_after_ns)
		return older;
	return older == a ? b : a;
}

static __always_inline __u64 option_tag(const struct geneve_key *key, const struct option *o, __u32 vni,
					const struct addr *src, const struct addr *dst)
{
	struct tagged t = {
		.epoch = o->epoch,
		.vni = bpf_htonl(vni),
		.label = o->label,
		.src = *src,
		.dst = *dst,
	};

	return siphash24(key->key, (const __u64 *)&t, sizeof(t) / 8);
}

/*
 * Reads the addresses of a packet that needs an option. Returns 0 for other
 * traffic, and -1 for a packet that is not complete. With TCP, only the proxy
 * carries a label, inside its tunnel.
 */
static __always_inline int read_inner(struct __sk_buff *skb, struct addr *src, struct addr *dst)
{
	if (skb->protocol == bpf_htons(ETH_P_IP)) {
		struct iphdr ip;

		if (bpf_skb_load_bytes(skb, ETH_HLEN, &ip, sizeof(ip)))
			return -1;
		set_mapped(src, ip.saddr);
		set_mapped(dst, ip.daddr);
		return ip.protocol != IPPROTO_TCP;
	}
	if (skb->protocol == bpf_htons(ETH_P_IPV6)) {
		struct ipv6hdr ip;

		if (bpf_skb_load_bytes(skb, ETH_HLEN, &ip, sizeof(ip)))
			return -1;
		__builtin_memcpy(src, &ip.saddr, sizeof(*src));
		__builtin_memcpy(dst, &ip.daddr, sizeof(*dst));
		return ip.nexthdr != IPPROTO_TCP;
	}
	return 0;
}

/* Returns the flags for the address family of the underlay, or -1. */
static __always_inline int read_tunnel(struct __sk_buff *skb, struct bpf_tunnel_key *key, __u64 flags)
{
	if (!bpf_skb_get_tunnel_key(skb, key, sizeof(*key), flags))
		return 0;
	if (!bpf_skb_get_tunnel_key(skb, key, sizeof(*key), flags | BPF_F_TUNINFO_IPV6))
		return BPF_F_TUNINFO_IPV6;
	return -1;
}

#define NO_OPTION -1
#define BAD_OPTION -2

/* Returns the offset of the label option, or one of the values above. */
static __always_inline long find_option(const struct options *buffer, long size, struct option *o)
{
	__u64 offset = 0; /* Linux 6.12 loses the range of a 32-bit value here. */

	for (int i = 0; i < MAX_OPTION_COUNT; i++) {
		if (offset > MAX_OPTIONS - sizeof(*o) || (long)(offset + sizeof(*o)) > size)
			return NO_OPTION;
		__builtin_memcpy(o, &buffer->bytes[offset], sizeof(*o));
		if (o->class == bpf_htons(OPTION_CLASS) && o->type == OPTION_TYPE)
			return (o->words & 0x1f) == OPTION_WORDS ? (long)offset : BAD_OPTION;
		offset += 4 + (o->words & 0x1f) * 4;
	}
	return NO_OPTION;
}

static __always_inline void read_label(const struct wire_label *from, struct label *to)
{
	to->secrecy = from->secrecy;
	to->integrity = from->integrity;
	to->flags = bpf_ntohs(from->flags);
	to->lineage = bpf_ntohl(from->lineage);
	to->compartments = bpf_be64_to_cpu(from->compartments);
}

SEC("tcx/egress")
int geneve_egress(struct __sk_buff *skb)
{
	struct bpf_tunnel_key tunnel = {};
	struct geneve_key *key;
	struct options *buffer;
	struct addr src = {};
	struct remote to = {};
	struct option o = {}, earlier;
	struct peer *peer;
	struct pod_label *l;
	struct label now = bottom, other;
	__u32 remote[4];
	__u64 flags;
	__u32 zero = 0;
	int family, ip;
	long offset, size;

	ip = read_inner(skb, &src, &to.addr);
	if (ip <= 0)
		return ip ? TCX_DROP : TCX_NEXT;
	peer = bpf_map_lookup_elem(&peers, &src);
	if (!peer || !peer->slot)
		return TCX_NEXT;

	l = bpf_map_lookup_elem(&labels, &peer->slot);
	key = signing_key(bpf_ktime_get_boot_ns());
	buffer = bpf_map_lookup_elem(&option_buffer, &zero);
	if (!l || !key || !buffer)
		return TCX_DROP;
	merge(&now, &l->all);
	family = read_tunnel(skb, &tunnel, BPF_F_TUNINFO_FLAGS);
	if (family < 0)
		return TCX_DROP;

	/* The CNI can have its own options. */
	size = bpf_skb_get_tunnel_opt(skb, buffer->bytes, MAX_OPTIONS);
	if (size < 0)
		size = 0;
	/* During an upgrade, two versions run, and the maps of one do not have all labels. */
	offset = find_option(buffer, size, &earlier);
	if (offset >= 0) {
		read_label(&earlier.label, &other);
		merge(&now, &other);
	} else {
		offset = size;
		size += sizeof(o);
	}
	/* The CNI can select an endpoint of a Service before the agent knows it. */
	peer = bpf_map_lookup_elem(&peers, &to.addr);
	if (peer && !peer->slot && !(READ_ONCE(peer->flags) & PEER_GENEVE) && !is_bottom(&now)) {
		struct report r = {.label = &now, .remote = &to, .kind = EVENT_VIOLATION, .blocked = true};

		emit(&r);
		return TCX_DROP;
	}
	if (offset < 0 || offset > MAX_OPTIONS - (long)sizeof(o) || size < (long)sizeof(o) || size > MAX_OPTIONS)
		return TCX_DROP;

	o.class = bpf_htons(OPTION_CLASS);
	o.type = OPTION_TYPE;
	o.words = OPTION_WORDS;
	o.epoch = bpf_htonl(key->epoch);
	o.label.secrecy = now.secrecy;
	o.label.integrity = now.integrity;
	o.label.flags = bpf_htons(now.flags);
	o.label.lineage = bpf_htonl(now.lineage);
	o.label.compartments = bpf_cpu_to_be64(now.compartments);
	o.tag = bpf_cpu_to_be64(option_tag(key, &o, tunnel.tunnel_id, &src, &to.addr));
	__builtin_memcpy(&buffer->bytes[offset], &o, sizeof(o));

	/* The kernel accepts options only for metadata that an eBPF program made. */
	flags = family;
	if (!(tunnel.tunnel_flags & TUNNEL_CSUM))
		flags |= BPF_F_ZERO_CSUM_TX;
	if (tunnel.tunnel_flags & TUNNEL_DONT_FRAGMENT)
		flags |= BPF_F_DONT_FRAGMENT;
	tunnel.tunnel_flags = 0;
	/* The read function returns the source as the remote address, also for a packet to send. */
	__builtin_memcpy(remote, tunnel.local_ipv6, sizeof(remote));
	__builtin_memcpy(tunnel.local_ipv6, tunnel.remote_ipv6, sizeof(remote));
	__builtin_memcpy(tunnel.remote_ipv6, remote, sizeof(remote));
	if (bpf_skb_set_tunnel_key(skb, &tunnel, sizeof(tunnel), flags) ||
	    bpf_skb_set_tunnel_opt(skb, buffer->bytes, size))
		return TCX_DROP;
	return TCX_NEXT;
}

/* Returns 0, or one of the values above. */
static __always_inline int read_option(struct __sk_buff *skb, const struct addr *src, const struct addr *dst,
					struct label *l)
{
	struct bpf_tunnel_key tunnel = {};
	struct options *buffer;
	struct geneve_key *key;
	struct option o;
	__u32 zero = 0;
	long offset, size;

	buffer = bpf_map_lookup_elem(&option_buffer, &zero);
	if (!buffer || read_tunnel(skb, &tunnel, 0) < 0)
		return BAD_OPTION;
	size = bpf_skb_get_tunnel_opt(skb, buffer->bytes, MAX_OPTIONS);
	offset = find_option(buffer, size, &o);
	if (offset < 0)
		return offset;
	key = find_key(bpf_ntohl(o.epoch) & 1);
	if (!key || key->epoch != bpf_ntohl(o.epoch) || bpf_ktime_get_boot_ns() > key->not_after_ns)
		return BAD_OPTION;
	if (o.tag != bpf_cpu_to_be64(option_tag(key, &o, tunnel.tunnel_id, src, dst)))
		return BAD_OPTION;
	read_label(&o.label, l);
	return 0;
}

SEC("tcx/ingress")
int geneve_ingress(struct __sk_buff *skb)
{
	struct label l = bottom;
	struct remote from = {};
	struct report r = {
		.label = &bottom,
		.remote = &from,
		.kind = EVENT_VIOLATION,
		.blocked = true,
	};
	struct addr dst = {};
	struct peer *peer, *to;
	int ip, option;

	ip = read_inner(skb, &from.addr, &dst);
	if (ip <= 0)
		return ip ? TCX_DROP : TCX_NEXT;
	/* This node can get the address of a new pod after the first packet. */
	peer = bpf_map_lookup_elem(&peers, &from.addr);
	option = read_option(skb, &from.addr, &dst, &l);
	/* A node that does not add the option permits only the bottom label. */
	if (option == NO_OPTION && (!peer || (!peer->slot && !(READ_ONCE(peer->flags) & PEER_GENEVE))))
		return TCX_NEXT;
	to = bpf_map_lookup_elem(&peers, &dst);
	/* The ingress hook of the pod reads the labels and the times before delivery. */
	if (option || (peer && join_peer(peer, &l)) || (to && to->slot && join_peer(to, &l))) {
		emit(&r);
		return TCX_DROP;
	}
	return TCX_NEXT;
}
