/* SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause */
#pragma once

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/tcp.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>
#include <stdbool.h>
#include "event.h"

#define AF_INET 2
#define AF_INET6 10
#define MPTCP 262 /* the UAPI header has an enum, which some versions do not have */

/* The UAPI header needs the headers of the C library. */
#define ICMP_ECHOREPLY 0
#define ICMP_ECHO 8
#define ICMPV6_ECHO_REQUEST 128
#define ICMPV6_ECHO_REPLY 129

#define MAX_EXTENSION_HEADERS 6
#define FRAGMENT_OFFSET4 0x1fff
#define MORE_FRAGMENTS4 0x2000
#define FRAGMENT_OFFSET6 0xfff8
#define MORE_FRAGMENTS6 1
#define MAPPED_PREFIX bpf_htonl(0xffff)
#define ROUTER_ALERT bpf_htonl(0x94040000) /* RFC 2113 */

/* A program must know its hook as a constant, because not all hooks have the same functions. */
enum hook {
	AT_INGRESS,
	AT_EGRESS,
	AT_TC, /* also egress */
	/* tc for a frame of a sandbox. A guest can give the kernel a wrong start of the IP header. */
	AT_FRAME_IN,
	AT_FRAME_OUT,
};

struct packet {
	struct remote remote;
	struct addr local;
	bool payload; /* also options of the IP header, which can have any content */
	bool unlabeled; /* the ingress hook of the receiver may not see the packet */
	bool syn;
	bool ack;
	bool fragment; /* the first one, which has the ports */
	__be16 local_port;
	__u16 transport; /* offset of the transport header from the IP header */
};

static __always_inline void set_mapped(struct addr *a, __be32 v4)
{
	a->w[0] = 0;
	a->w[1] = 0;
	a->w[2] = MAPPED_PREFIX;
	a->w[3] = v4;
}

static __always_inline bool is_mapped(const struct addr *a)
{
	return !a->w[0] && !a->w[1] && a->w[2] == MAPPED_PREFIX;
}

static __always_inline bool is_equal(const struct addr *a, const struct addr *b)
{
	return a->w[0] == b->w[0] && a->w[1] == b->w[1] && a->w[2] == b->w[2] && a->w[3] == b->w[3];
}

/* The kernel sends traffic for the unspecified address to the loopback device. */
static __always_inline bool is_loopback(const struct addr *a)
{
	if (is_mapped(a))
		return !a->w[3] || (a->w[3] & bpf_htonl(0xff000000)) == bpf_htonl(0x7f000000);
	return !a->w[0] && !a->w[1] && !a->w[2] && (!a->w[3] || a->w[3] == bpf_htonl(1));
}

/* The packets of an MPTCP socket are TCP. Go and other runtimes use MPTCP by default. */
static __always_inline __u8 wire_protocol(__u32 protocol)
{
	return protocol == MPTCP ? IPPROTO_TCP : protocol;
}

static __always_inline bool has_ports(__u8 protocol)
{
	switch (protocol) {
	case IPPROTO_TCP:
	case IPPROTO_UDP:
	case IPPROTO_UDPLITE:
	case IPPROTO_SCTP:
	case IPPROTO_DCCP:
		return true;
	}
	return false;
}

/*
 * The kernel puts the data of an ICMP error into the error queue of a socket, without a
 * hook. It also uses most of the other messages itself.
 */
static __always_inline bool is_echo(__u8 protocol, __u8 type)
{
	return protocol == IPPROTO_ICMP ? type == ICMP_ECHO || type == ICMP_ECHOREPLY
					: type == ICMPV6_ECHO_REQUEST || type == ICMPV6_ECHO_REPLY;
}

static __always_inline bool is_egress(enum hook at)
{
	return at != AT_INGRESS && at != AT_FRAME_IN;
}

static __always_inline bool is_frame(enum hook at)
{
	return at == AT_FRAME_IN || at == AT_FRAME_OUT;
}

/* In tc, the packet starts at the MAC header, and copy_pages made all its data linear. */
static __always_inline long load_bytes(struct __sk_buff *skb, int offset, void *to, __u32 size, enum hook at)
{
	return at == AT_TC ? bpf_skb_load_bytes_relative(skb, offset, to, size, BPF_HDR_START_NET)
			   : bpf_skb_load_bytes(skb, offset + (is_frame(at) ? ETH_HLEN : 0), to, size);
}

/* Returns the offset of the transport header, or -1. */
static __always_inline int skip_extensions(struct __sk_buff *skb, __u8 *next, enum hook at, bool *fragment)
{
	int offset = sizeof(struct ipv6hdr);

	for (int i = 0; i < MAX_EXTENSION_HEADERS; i++) {
		__u8 h[4];

		switch (*next) {
		case IPPROTO_HOPOPTS:
		case IPPROTO_DSTOPTS:
		case IPPROTO_ROUTING:
		case IPPROTO_FRAGMENT:
			break;
		default:
			return offset;
		}
		if (load_bytes(skb, offset, h, sizeof(h), at))
			return -1;
		if (*next == IPPROTO_FRAGMENT) {
			/* Only the first fragment has ports. */
			if (*(__be16 *)&h[2] & bpf_htons(FRAGMENT_OFFSET6))
				return -1;
			*fragment = h[3] & MORE_FRAGMENTS6;
			offset += 8;
		} else {
			/* The final destination of a source route is not in the IP header. */
			if (*next == IPPROTO_ROUTING && is_egress(at) && h[3])
				return -1;
			offset += (h[1] + 1) * 8;
		}
		*next = h[0];
	}
	return -1;
}

/*
 * Reads the endpoints of a packet. Returns -1 if they are not known. If only the ports are
 * not known, p has the IPv6 addresses. The kernel makes fragments after the egress hook and
 * joins them before the ingress hook, so a fragment without ports here is from a raw socket.
 */
static __always_inline int parse(struct __sk_buff *skb, enum hook at, struct packet *p)
{
	bool egress = is_egress(at), options;
	struct addr *src = egress ? &p->local : &p->remote.addr, *dst = egress ? &p->remote.addr : &p->local;
	__be16 ports[2] = {};
	__u8 protocol;
	int offset;

	if (skb->protocol == bpf_htons(ETH_P_IP)) {
		struct iphdr ip;
		__be32 option;

		if (load_bytes(skb, 0, &ip, sizeof(ip), at) || ip.version != 4 || ip.ihl < 5)
			return -1;
		if (ip.frag_off & bpf_htons(FRAGMENT_OFFSET4))
			return -1;
		p->fragment = ip.frag_off & bpf_htons(MORE_FRAGMENTS4);
		/* IP options can contain a source route. IGMP needs only the option Router Alert. */
		if (egress && ip.ihl != 5 &&
		    (ip.protocol != IPPROTO_IGMP || ip.ihl != 6 ||
		     load_bytes(skb, sizeof(ip), &option, sizeof(option), at) || option != ROUTER_ALERT))
			return -1;
		set_mapped(src, ip.saddr);
		set_mapped(dst, ip.daddr);
		protocol = ip.protocol;
		offset = ip.ihl * 4;
		options = ip.ihl != 5;
	} else if (skb->protocol == bpf_htons(ETH_P_IPV6)) {
		struct ipv6hdr ip;

		if (load_bytes(skb, 0, &ip, sizeof(ip), at) || ip.version != 6)
			return -1;
		__builtin_memcpy(src, &ip.saddr, sizeof(*src));
		__builtin_memcpy(dst, &ip.daddr, sizeof(*dst));
		protocol = ip.nexthdr;
		p->fragment = false;
		offset = skip_extensions(skb, &protocol, at, &p->fragment);
		if (offset < 0)
			return -1;
		options = protocol != ip.nexthdr;
	} else {
		return -1;
	}

	p->payload = true;
	p->unlabeled = false;
	p->syn = false;
	p->ack = false;
	p->transport = offset;
	if (protocol == IPPROTO_TCP) {
		struct tcphdr tcp;

		if (load_bytes(skb, offset, &tcp, sizeof(tcp), at))
			return -1;
		ports[0] = tcp.source;
		ports[1] = tcp.dest;
		p->syn = tcp.syn;
		p->ack = tcp.ack;
		p->payload = options || skb->len > (__u32)offset + tcp.doff * 4;
	} else if (has_ports(protocol)) {
		if (load_bytes(skb, offset, ports, sizeof(ports), at))
			return -1;
	} else if (protocol == IPPROTO_ICMP || protocol == IPPROTO_ICMPV6) {
		__u8 type;

		if (load_bytes(skb, offset, &type, sizeof(type), at))
			return -1;
		p->unlabeled = !is_echo(protocol, type);
	}
	p->remote.port = egress ? ports[1] : ports[0];
	p->remote.protocol = protocol;
	p->remote.pad = 0;
	p->local_port = egress ? ports[0] : ports[1];
	return 0;
}
