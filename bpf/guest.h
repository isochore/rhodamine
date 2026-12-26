/* SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause */
/*
 * The programs at the border of a sandbox (see border.h). They need tcx. A guest can send
 * each frame, and it can read each frame that it gets, so all headers are data here.
 */
#pragma once

#include "border.h"

#define PACKET_HOST 0
#define ARPOP_REQUEST 1
#define ARPOP_REPLY 2
#define TCP_CHECKSUM 16
#define UDP_CHECKSUM 6
#define ICMP_HEADER 8
#define ND_ROUTER_SOLICIT 133
#define ND_NEIGHBOR_SOLICIT 135
#define ND_NEIGHBOR_ADVERT 136
#define ND_REDIRECT 137
#define ND_ANSWERED bpf_htonl(0x60000000) /* solicited, override */
#define ND_OPTION_TARGET_MAC 2

/* The guest sees this address for each host, so that it cannot select the receiver of a frame. */
static const __u8 router_mac[ETH_ALEN] = {2, 'w', 'i', 'r', 'e', 1};

struct arp {
	__be16 hardware, protocol;
	__u8 hardware_size, protocol_size;
	__be16 operation;
	__u8 sender_mac[ETH_ALEN];
	__u8 sender[4];
	__u8 target_mac[ETH_ALEN];
	__u8 target[4];
};

/* A neighbor advertisement, with the start that its checksum contains. */
struct neighbor {
	struct in6_addr source, destination;
	__be32 size, protocol;
	struct {
		__u8 type, code;
		__sum16 checksum;
		__be32 flags;
		struct in6_addr target;
		__u8 option, option_size, mac[ETH_ALEN];
	} message;
};

static __always_inline __u64 dev_netns(struct __sk_buff *skb)
{
	struct sk_buff *b = bpf_cast_to_kern_ctx(skb);

	return b->dev->nd_net.net->net_cookie;
}

/* Returns false if the agent did not register the pod of the guest. */
static __always_inline bool find_owner(const struct border *b, struct subject *s)
{
	struct pod *pod;

	s->cgroup_id = b->cgroup_id;
	pod = s->cgroup_id ? bpf_map_lookup_elem(&pods, &s->cgroup_id) : NULL;
	if (!pod)
		return false;
	copy_pod(&s->pod, pod);
	s->registered = !(s->pod.flags & POD_PENDING);
	return s->registered;
}

/*
 * A frame of a guest comes from a packet socket, or it arrived at a tap device. A frame from
 * a different network namespace can keep its socket.
 */
static __always_inline bool is_from_host(struct __sk_buff *skb)
{
	struct bpf_sock *sk = skb->sk;

	if (!sk)
		return !skb->ingress_ifindex;
	return (sk->family == AF_INET || sk->family == AF_INET6) && skb_netns(skb) == dev_netns(skb);
}

static __always_inline bool is_guest_client(const struct addr *a)
{
	if (is_mapped(a))
		return a->w[3] == bpf_htonl(GUEST_CLIENT4);
	return a->w[0] == bpf_htonl(GUEST_CLIENT6_FIRST) && !a->w[1] && !a->w[2] && a->w[3] == bpf_htonl(GUEST_CLIENT6_LAST);
}

static __always_inline bool is_multicast(const struct addr *a)
{
	return is_mapped(a) ? (a->w[3] & bpf_htonl(0xf0000000)) == bpf_htonl(0xe0000000) || a->w[3] == ~0U
			    : (a->w[0] & bpf_htonl(0xff000000)) == bpf_htonl(0xff000000);
}

static __always_inline bool is_neighbor_discovery(struct __sk_buff *skb, const struct packet *p)
{
	__u8 type;

	return p->remote.protocol == IPPROTO_ICMPV6 && p->unlabeled &&
	       !bpf_skb_load_bytes(skb, ETH_HLEN + p->transport, &type, sizeof(type)) && type >= ND_ROUTER_SOLICIT &&
	       type <= ND_REDIRECT;
}

static __always_inline bool is_for_guest(const struct __sk_buff *skb, enum frame kind)
{
	return skb->mark == MARK_TO_GUEST && skb->tc_index == kind;
}

/*
 * If a tcx program of the CNI returns TC_ACT_OK, the kernel copies two bytes of skb->cb to
 * skb->tc_index. For an IPv4 socket of this node, they are a part of its source route. VLAN
 * tags can hide the packet.
 */
static __always_inline bool has_options(struct __sk_buff *skb)
{
	__u8 first;

	if (skb->protocol == bpf_htons(ETH_P_8021Q) || skb->protocol == bpf_htons(ETH_P_8021AD))
		return true;
	return skb->protocol == bpf_htons(ETH_P_IP) &&
	       (bpf_skb_load_bytes_relative(skb, 0, &first, sizeof(first), BPF_HDR_START_NET) || first != 0x45);
}

static __always_inline int send_to_guest(struct __sk_buff *skb, const struct border *b)
{
	skb->mark = MARK_TO_GUEST;
	skb->tc_index = b->tap ? FRAME_TO_TAP : FRAME_TO_SOCKET;
	return bpf_redirect(b->ifindex, BPF_F_INGRESS);
}

static __noinline int answer_arp(struct __sk_buff *skb, const struct border *b)
{
	struct arp a;
	__u8 macs[2 * ETH_ALEN], own[4];

	if (bpf_skb_load_bytes(skb, ETH_HLEN, &a, sizeof(a)) || a.operation != bpf_htons(ARPOP_REQUEST))
		return TC_ACT_SHOT;
	__builtin_memcpy(own, a.sender, sizeof(own));
	/* The guest looks for its own address, or announces it. */
	if (*(__u32 *)own == *(__u32 *)a.target || !*(__u32 *)own)
		return TC_ACT_SHOT;
	__builtin_memcpy(macs, a.sender_mac, ETH_ALEN);
	__builtin_memcpy(macs + ETH_ALEN, router_mac, ETH_ALEN);
	a.operation = bpf_htons(ARPOP_REPLY);
	__builtin_memcpy(a.sender, a.target, sizeof(own));
	__builtin_memcpy(a.target, own, sizeof(own));
	__builtin_memcpy(a.target_mac, a.sender_mac, ETH_ALEN);
	__builtin_memcpy(a.sender_mac, router_mac, ETH_ALEN);
	if (bpf_skb_store_bytes(skb, 0, macs, sizeof(macs), 0) || bpf_skb_store_bytes(skb, ETH_HLEN, &a, sizeof(a), 0))
		return TC_ACT_SHOT;
	return send_to_guest(skb, b);
}

static __noinline int answer_neighbor(struct __sk_buff *skb, const struct border *b, const struct packet *p)
{
	const int ip = ETH_HLEN, message = ETH_HLEN + sizeof(struct ipv6hdr);
	__be16 size = bpf_htons(sizeof(((struct neighbor *)0)->message));
	struct neighbor n = {};
	__u8 macs[2 * ETH_ALEN], type;
	__s64 sum;

	if (p->transport != sizeof(struct ipv6hdr) || bpf_skb_load_bytes(skb, message, &type, sizeof(type)) ||
	    type != ND_NEIGHBOR_SOLICIT || bpf_skb_load_bytes(skb, ETH_ALEN, macs, ETH_ALEN) ||
	    bpf_skb_load_bytes(skb, ip + offsetof(struct ipv6hdr, saddr), &n.destination, sizeof(n.destination)) ||
	    bpf_skb_load_bytes(skb, message + 8, &n.source, sizeof(n.source)))
		return TC_ACT_SHOT;
	/* The guest looks for a duplicate of its own address. */
	if (!n.destination.s6_addr32[0])
		return TC_ACT_SHOT;
	n.size = bpf_htonl(sizeof(n.message));
	n.protocol = bpf_htonl(IPPROTO_ICMPV6);
	n.message.type = ND_NEIGHBOR_ADVERT;
	n.message.flags = ND_ANSWERED;
	n.message.target = n.source;
	n.message.option = ND_OPTION_TARGET_MAC;
	n.message.option_size = 1;
	__builtin_memcpy(n.message.mac, router_mac, ETH_ALEN);
	__builtin_memcpy(macs + ETH_ALEN, router_mac, ETH_ALEN);
	sum = bpf_csum_diff(NULL, 0, (__be32 *)&n, sizeof(n), 0);
	sum = (sum & 0xffff) + (sum >> 16);
	sum = (sum & 0xffff) + (sum >> 16);
	n.message.checksum = ~sum;
	if (bpf_skb_change_tail(skb, message + sizeof(n.message), 0) ||
	    bpf_skb_store_bytes(skb, 0, macs, sizeof(macs), 0) ||
	    bpf_skb_store_bytes(skb, ip + offsetof(struct ipv6hdr, payload_len), &size, sizeof(size), 0) ||
	    bpf_skb_store_bytes(skb, ip + offsetof(struct ipv6hdr, saddr), &n.source, 2 * sizeof(n.source), 0) ||
	    bpf_skb_store_bytes(skb, message, &n.message, sizeof(n.message), 0))
		return TC_ACT_SHOT;
	return send_to_guest(skb, b);
}

/* The kernel stores the checksum later, at a position that the guest selects. */
static __always_inline bool has_bad_checksum(struct __sk_buff *skb, const struct packet *p)
{
	struct sk_buff *b = (struct sk_buff *)skb;
	__u8 protocol = p->remote.protocol;

	if (BPF_CORE_READ_BITFIELD_PROBED(b, ip_summed) != CHECKSUM_PARTIAL)
		return false;
	if (protocol != IPPROTO_TCP && protocol != IPPROTO_UDP)
		return true;
	return BPF_CORE_READ(b, csum_start) != BPF_CORE_READ(b, mac_header) + ETH_HLEN + p->transport ||
	       BPF_CORE_READ(b, csum_offset) != (protocol == IPPROTO_TCP ? TCP_CHECKSUM : UDP_CHECKSUM);
}

/* The state of the TCP socket of the host stack for a packet with these ends, or 0. */
static __noinline int tcp_state(struct __sk_buff *skb, const struct tcp_ends *ends)
{
	struct bpf_sock_tuple tuple;
	struct bpf_sock *sk;
	__u32 size;
	int state;

	if (!ends)
		return 0;
	size = make_tuple(ends, &tuple);
	sk = bpf_skc_lookup_tcp(skb, &tuple, size, BPF_F_CURRENT_NETNS, 0);
	if (!sk)
		return 0;
	state = sk->state;
	bpf_sk_release(sk);
	return state;
}

/* Returns true if the packet is an answer to a DNS query of the wire proxy. */
static __noinline int is_dns_answer(struct __sk_buff *skb, const struct tcp_ends *ends)
{
	struct bpf_sock_tuple tuple;
	struct bpf_sock *sk;
	__u32 size;
	int state;

	if (!ends || ends->sport != bpf_htons(DNS_PORT))
		return false;
	size = make_tuple(ends, &tuple);
	sk = bpf_sk_lookup_udp(skb, &tuple, size, BPF_F_CURRENT_NETNS, 0);
	if (!sk)
		return false;
	state = sk->state;
	bpf_sk_release(sk);
	return state == BPF_TCP_ESTABLISHED;
}

static __always_inline bool is_new(const struct packet *p)
{
	return p->remote.protocol == IPPROTO_TCP && p->syn && !p->ack;
}

/* Reads the ends of the packet in an ICMP error, in the direction of the error. */
static __always_inline int read_failed(struct __sk_buff *skb, const struct packet *p, struct tcp_ends *ends, __u8 *protocol)
{
	int offset = ETH_HLEN + p->transport + ICMP_HEADER;
	__be16 ports[2];

	if (skb->protocol == bpf_htons(ETH_P_IP)) {
		struct iphdr ip;

		if (bpf_skb_load_bytes(skb, offset, &ip, sizeof(ip)))
			return -1;
		set_mapped(&ends->saddr, ip.daddr);
		set_mapped(&ends->daddr, ip.saddr);
		*protocol = ip.protocol;
		offset += ip.ihl * 4;
	} else {
		struct ipv6hdr ip;

		if (bpf_skb_load_bytes(skb, offset, &ip, sizeof(ip)))
			return -1;
		__builtin_memcpy(&ends->saddr, &ip.daddr, sizeof(ends->saddr));
		__builtin_memcpy(&ends->daddr, &ip.saddr, sizeof(ends->daddr));
		*protocol = ip.nexthdr;
		offset += sizeof(ip);
	}
	if (bpf_skb_load_bytes(skb, offset, ports, sizeof(ports)))
		return -1;
	ends->sport = ports[1];
	ends->dport = ports[0];
	return 0;
}

/* Returns true if the packet from the network belongs to a socket of the wire proxy. */
static __noinline int is_for_proxy(struct __sk_buff *skb, const struct packet *p)
{
	struct tcp_ends ends;
	__u8 protocol;
	int state;

	if (!p)
		return false;
	ends = (struct tcp_ends){.saddr = p->remote.addr, .daddr = p->local, .sport = p->remote.port, .dport = p->local_port};
	protocol = p->remote.protocol;
	if (p->unlabeled && read_failed(skb, p, &ends, &protocol))
		return false;
	if (protocol == IPPROTO_UDP)
		return is_dns_answer(skb, &ends);
	if (protocol != IPPROTO_TCP)
		return false;
	state = tcp_state(skb, &ends);
	return state && state != BPF_TCP_LISTEN && !(state == BPF_TCP_TIME_WAIT && is_new(p));
}

/*
 * Returns the socket of the proxy for a new flow, or NULL. The caller must release it. A
 * socket for queries connects to itself when the proxy stops, and then gets no more of them.
 */
static __always_inline struct bpf_sock *find_listener(const struct guest_listener *key)
{
	struct bpf_sock *listener = find_entry(&guest_listeners, key);

	if (listener && listener->state == BPF_TCP_ESTABLISHED) {
		bpf_sk_release(listener);
		return NULL;
	}
	return listener;
}

/*
 * Returns true if the proxy has a socket for a new flow. A proxy that starts has none. The
 * guest must then send the packet again, and not get an error.
 */
static __noinline int has_listener(const struct packet *p)
{
	struct guest_listener key = {};
	struct bpf_sock *listener;

	if (!p)
		return false;
	key.guest = p->local;
	key.port = p->remote.port == bpf_htons(DNS_PORT) ? WIRE_DNS_PORT : WIRE_PORT;
	key.protocol = p->remote.protocol;
	listener = find_listener(&key);
	if (listener)
		bpf_sk_release(listener);
	return listener != NULL;
}

/* Returns the mark for a new flow that the proxy must get, -1 if no frame can pass now, or 0. */
static __always_inline int select_proxy(const struct subject *s, const struct packet *p)
{
	struct rule_key key = make_key(s->pod.policy, &p->remote);
	struct peer *peer = bpf_map_lookup_elem(&peers, &p->remote.addr);
	bool tcp = p->remote.protocol == IPPROTO_TCP, failed_open = false;
	struct sources src = {.label = bottom};
	int modes = find_modes(&key);

	/* The socket of the proxy keeps the rule of a name after the end of its entry. */
	if (tcp && modes & HAS_FQDN)
		modes |= REDIRECT_CLOSED;
	/* The answer to a SYN has the label of the source. The guest did not send its request yet. */
	if (tcp && !peer && !modes && wire_is_alive() && !merge_sources(&key, NULL, &src) && !is_bottom(&src.label))
		modes |= REDIRECT_CLOSED;
	if (needs_proxy(modes, peer, &failed_open))
		return has_listener(p) ? FRAME_TO_PROXY : -1;
	if (failed_open) {
		struct label l = bottom;
		struct report r = {
			.cgroup_id = s->cgroup_id,
			.label = &l,
			.remote = &p->remote,
			.kind = EVENT_FAIL_OPEN,
		};

		process_label(&s->pod, &l);
		emit(&r);
	}
	return 0;
}

/* Returns the mark for a packet of the guest that the proxy must get, -1 to drop it, or 0. */
static __always_inline int find_proxy(struct __sk_buff *skb, const struct subject *s, const struct packet *p)
{
	struct tcp_ends ends = {.saddr = p->local, .daddr = p->remote.addr, .sport = p->local_port, .dport = p->remote.port};
	int state;

	if (!is_proxiable(&p->remote))
		return 0;
	if (p->remote.protocol == IPPROTO_TCP) {
		state = tcp_state(skb, &ends);
		if (state && state != BPF_TCP_LISTEN && !(state == BPF_TCP_TIME_WAIT && is_new(p)))
			return is_guest_client(&p->remote.addr) ? FRAME_TO_CLIENT : FRAME_TO_PROXY;
		if (!is_new(p))
			return 0;
	}
	return select_proxy(s, p);
}

/*
 * Drops the first fragment of a packet. A guest can read a different fragment without this
 * one, which has the ports for the label, so none of them can pass.
 */
static __always_inline int drop_fragment(const struct subject *s, struct packet *p)
{
	struct verdict v = {.denied = true};
	struct label l;

	p->remote.protocol = IPPROTO_FRAGMENT;
	process_label(&s->pod, &l);
	report_verdict(s, &l, &p->remote, &v, 0);
	return TC_ACT_SHOT;
}

/*
 * Applies the policy to a frame that a guest sends. The kernel selects the next receiver of
 * a frame that passes, and the frame then goes through this program again.
 */
SEC("tc")
int from_guest(struct __sk_buff *skb)
{
	__u64 netns = dev_netns(skb);
	struct packet p = {};
	struct subject s = {};
	struct border *b, *source;
	__be16 type;
	int mark;

	if (is_from_host(skb))
		return copy_shared(skb);
	if (skb->tc_index == FRAME_CHECKED) {
		skb->tc_index = 0;
		return TC_ACT_UNSPEC;
	}
	b = find_interface(netns, skb->ifindex);
	if (!b || !find_owner(b, &s))
		return TC_ACT_SHOT;
	if (!s.pod.policy)
		return TC_ACT_UNSPEC;
	/* A packet socket can give the kernel a protocol that is not in the frame. */
	if (skb->vlan_present || bpf_skb_load_bytes(skb, offsetof(struct ethhdr, h_proto), &type, sizeof(type)) ||
	    type != skb->protocol)
		return TC_ACT_SHOT;
	if (type == bpf_htons(ETH_P_ARP))
		return answer_arp(skb, b);
	/* A virtual machine can change these pages later. */
	if (refers_to_pages(skb) && bpf_skb_pull_data(skb, skb->len))
		return TC_ACT_SHOT;
	if (parse(skb, AT_FRAME_OUT, &p))
		return TC_ACT_SHOT;
	if (p.fragment)
		return drop_fragment(&s, &p);
	if (is_neighbor_discovery(skb, &p))
		return answer_neighbor(skb, b, &p);
	source = find_border(netns, &p.local);
	if (!source || source->ifindex != skb->ifindex || is_loopback(&p.remote.addr) || is_multicast(&p.remote.addr) ||
	    has_bad_checksum(skb, &p))
		return TC_ACT_SHOT;
	mark = find_proxy(skb, &s, &p);
	if (mark < 0)
		return TC_ACT_SHOT;
	if (mark) {
		skb->tc_index = mark;
		return bpf_redirect(LOOPBACK_IFINDEX, BPF_F_INGRESS);
	}
	/* No interface has these addresses, and each connection from them has a socket. */
	if (is_guest_client(&p.remote.addr) || check_packet(skb, &s, &p, AT_FRAME_OUT) == DROP)
		return TC_ACT_SHOT;
	skb->tc_index = FRAME_CHECKED;
	return bpf_redirect_neigh(skb->ifindex, NULL, 0, 0);
}

/* Gives the frames of a guest for the proxy to the host stack. */
SEC("tc")
int to_proxy(struct __sk_buff *skb)
{
	int kind = skb->tc_index;

	if (kind != FRAME_TO_PROXY && kind != FRAME_TO_CLIENT)
		return TC_ACT_UNSPEC;
	skb->tc_index = 0;
	skb->mark = GUEST_MARK;
	bpf_skb_change_type(skb, PACKET_HOST);
	if (kind == FRAME_TO_PROXY)
		skb->priority = STAMP_TO_PROXY;
	return TC_ACT_UNSPEC;
}

/* Returns true if the proxy must get a new connection from the network. */
static __always_inline bool is_steered(const struct subject *s, const struct packet *p, const struct label *l)
{
	struct bpf_sock *listener;

	/* The guest did not send its answer yet, so the proxy keeps the label of the client away. */
	if (!(s->pod.flags & POD_LEASE_SCOPE) && !bpf_map_lookup_elem(&peers, &p->remote.addr) &&
	    (is_bottom(l) || !wire_is_alive()))
		return false;
	listener = find_entry(&listeners, &p->local);
	if (listener)
		bpf_sk_release(listener);
	return listener != NULL;
}

/*
 * Applies the policy to a frame that arrives for a guest. With TC_ACT_OK, only the host
 * stack gets the frame, because no later filter gives it to the tap device. The host stack must
 * not route it to the guest, as it does in the model l3forwarding of Kata Containers.
 */
SEC("tc")
int from_network(struct __sk_buff *skb)
{
	__u64 netns = dev_netns(skb), cookie, node = CLIENT_NODE;
	struct sources src = {.label = bottom};
	struct packet p = {};
	struct subject s = {};
	struct border *b;
	int unknown;

	if (is_for_guest(skb, FRAME_TO_SOCKET))
		return TC_ACT_SHOT; /* The packet socket has its copy. */
	if (is_for_guest(skb, FRAME_TO_TAP))
		return has_options(skb) ? TC_ACT_SHOT : TC_ACT_UNSPEC;
	b = find_interface(netns, skb->ifindex);
	if (!b || !find_owner(b, &s))
		return TC_ACT_SHOT;
	if (!s.pod.policy)
		return b->tap ? TC_ACT_UNSPEC : send_to_guest(skb, b);
	/* The kernel removes VLAN tags with the ID 0 later, and the host stack then gets the packet. */
	if (skb->protocol != bpf_htons(ETH_P_IP) && skb->protocol != bpf_htons(ETH_P_IPV6) &&
	    skb->protocol != bpf_htons(ETH_P_ARP))
		return TC_ACT_SHOT;
	unknown = parse(skb, AT_FRAME_IN, &p);
	/*
	 * The source is false, and the answer of the host stack goes to the guest without a label.
	 * With route_localnet, a different pod can also send to the sockets of the proxy.
	 */
	if (find_border(netns, &p.remote.addr) || (p.local.w[3] && is_loopback(&p.local)))
		return TC_ACT_SHOT;
	/* The host stack answers ARP and neighbor discovery. It also joins the fragments for the proxy. */
	if (unknown || !find_border(netns, &p.local) || is_neighbor_discovery(skb, &p) ||
	    is_for_proxy(skb, &p))
		return TC_ACT_OK;
	if (p.fragment)
		return drop_fragment(&s, &p);
	if (merge_peer(NULL, s.pod.policy, &p.remote, &p.local, &src)) {
		struct verdict v = {.denied = true};

		report_verdict(&s, &src.label, &p.remote, &v, 0);
		return TC_ACT_SHOT;
	}
	if (is_new(&p)) {
		if (is_steered(&s, &p, &src.label))
			return TC_ACT_OK;
		cookie = node_client_cookie(skb, &p, s.pod.node_netns, true);
		if (cookie)
			bpf_map_update_elem(&clients, &cookie, &node, BPF_ANY);
	}
	if ((!is_bottom(&src.label) || src.label.lineage) && join_pod(&s, &src.label, &p.remote, src.rule, 0))
		return TC_ACT_SHOT;
	return b->tap ? TC_ACT_UNSPEC : send_to_guest(skb, b);
}

/* Gives the packets of the proxy for a guest to the guest. */
SEC("tc")
int from_proxy(struct __sk_buff *skb)
{
	struct packet p = {};
	struct border *b;
	__u8 macs[2 * ETH_ALEN];

	/* A packet socket can also use this interface. */
	if (!is_from_host(skb))
		return TC_ACT_SHOT;
	b = parse(skb, AT_FRAME_OUT, &p) ? NULL : find_border(dev_netns(skb), &p.remote.addr);
	if (!b)
		return TC_ACT_UNSPEC;
	/* The proxy uses only these. An ICMP message of the host stack can have data of the network. */
	if (p.remote.protocol != IPPROTO_TCP && p.remote.protocol != IPPROTO_UDP)
		return TC_ACT_SHOT;
	__builtin_memcpy(macs, b->mac, ETH_ALEN);
	__builtin_memcpy(macs + ETH_ALEN, router_mac, ETH_ALEN);
	if (bpf_skb_store_bytes(skb, 0, macs, sizeof(macs), 0))
		return TC_ACT_SHOT;
	return send_to_guest(skb, b);
}

/*
 * Gives new flows to the proxy: those of the guest arrive at the loopback device. The kernel
 * also runs this program for a SYN with the ports of a connection in TIME_WAIT. It drops such
 * a SYN if a tc program assigns the listener.
 */
SEC("sk_lookup")
int steer_sandbox(struct bpf_sk_lookup *ctx)
{
	struct guest_listener key = {.protocol = ctx->protocol};
	struct addr local;

	read_addresses(ctx, &local, &key.guest);
	if (ctx->ingress_ifindex != LOOPBACK_IFINDEX)
		return ctx->protocol == IPPROTO_TCP ? select_listener(ctx, find_entry(&listeners, &local)) : SK_PASS;
	key.port = ctx->local_port == DNS_PORT ? WIRE_DNS_PORT : WIRE_PORT;
	return select_listener(ctx, find_listener(&key));
}

/* The filter of the packet socket of a guest. The guest cannot replace it. */
SEC("socket")
int is_approved(struct __sk_buff *skb)
{
	__u64 netns;

	if (is_for_guest(skb, FRAME_TO_SOCKET) && !has_options(skb))
		return -1;
	netns = dev_netns(skb);
	return bpf_map_lookup_elem(&open_borders, &netns) ? -1 : 0;
}

static __always_inline bool is_gvisor(void)
{
	char name[16];

	return !bpf_get_current_comm(name, sizeof(name)) && !bpf_strncmp(name, sizeof(name), "runsc");
}

static __always_inline bool is_from_shim(void)
{
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	char name[16] = {};

	BPF_CORE_READ_STR_INTO(&name, task, real_parent, group_leader, comm);
	return !bpf_strncmp(name, sizeof(name), "containerd-shim");
}

/*
 * gVisor removes the addresses before it opens its packet sockets. Other programs also do this,
 * and must not wait for an agent. containerd can start gVisor from a program with a different
 * name, or from one that is its parent. The runtime is not in the cgroup of the pod, but the
 * runtime of Kata Containers can be there.
 */
SEC("lsm/netlink_send")
int BPF_PROG(hold_address, struct sock *sk, struct sk_buff *skb)
{
	__u32 ifindex = address_owner(sk, skb);

	if (!ifindex || (!is_gvisor() && !is_from_shim()) || find_kubepods(NULL, current_ancestor))
		return 0;
	RETURN_HOLD(HOLD_ADDRESS, ifindex);
}

SEC("lsm/tun_dev_create")
int BPF_PROG(hold_tap)
{
	RETURN_HOLD(HOLD_TAP, 0);
}

/* The kernel gives no frame to a packet socket before bind. The agent attaches the filter first. */
SEC("lsm/socket_bind")
int BPF_PROG(hold_socket, struct socket *sock)
{
	struct sock *sk = sock->sk;
	__u64 netns;

	if (!sk || sk->__sk_common.skc_family != AF_PACKET)
		return 0;
	netns = sock_netns(sk);
	if (!has_border(netns))
		return 0;
	RETURN_ERRNO(netns != current_netns(), EPERM);
	RETURN_HOLD(HOLD_SOCKET, bpf_get_socket_cookie(sk));
}

/*
 * Refuses the first process of gVisor in the network namespace of a pod while no agent can
 * make the border. gVisor can clean up after this error. The other processes that it starts
 * have a network namespace of their own. The kernel can add tunnel devices to it, which are
 * down. The interface of a pod is up, and later in the list than these.
 */
SEC("lsm/bprm_check_security")
int BPF_PROG(refuse_gvisor)
{
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	struct net *net = BPF_CORE_READ(task, nsproxy, net_ns);
	struct net_device *last = (void *)BPF_CORE_READ(net, dev_base_head.prev) -
				  bpf_core_field_offset(struct net_device, dev_list);

	if (agent_lives() || !is_gvisor())
		return 0;
	RETURN_ERRNO(current_netns() != host_netns &&
			     (BPF_CORE_READ(last, flags) & (IFF_UP | IFF_LOOPBACK)) == IFF_UP,
		     EPERM);
	return 0;
}

/*
 * A guest can connect to each process of the node that listens on AF_VSOCK. The kernel makes
 * the socket at the end of the node in a worker of the virtual machine.
 */
SEC("lsm/sk_alloc_security")
int BPF_PROG(guest_connect, struct sock *sk, int family)
{
	RETURN_ERRNO(family == AF_VSOCK && is_guest_worker(), EPERM);
	return 0;
}

struct vsock_address {
	__u16 family;
	__u16 pad;
	__u32 port;
	__u32 cid;
};

/* A pod that is not a sandbox cannot connect to a guest. */
SEC("lsm/socket_connect")
int BPF_PROG(vsock_connect, struct socket *sock, struct sockaddr *address)
{
	struct vsock_address to = {};
	struct sock *sk = sock->sk;
	struct subject s;

	if (!sk || sk->__sk_common.skc_family != AF_VSOCK || !find_subject(NULL, current_ancestor, &s))
		return 0;
	if (s.registered ? s.pod.flags & POD_SANDBOX : current_netns() == host_netns)
		return 0;
	RETURN_ERRNO(bpf_probe_read_kernel(&to, sizeof(to), address) || to.cid > VSOCK_CID_HOST, EPERM);
	return 0;
}

/*
 * A packet socket must not send around the border, or send pages that its process can change.
 * Only the agent attaches and locks its filter, so a locked filter is the one of the agent.
 */
SEC("lsm/socket_setsockopt")
int BPF_PROG(packet_option, struct socket *sock, int level, int option)
{
	bool filters = level == SOL_SOCKET && (option == SO_ATTACH_FILTER || option == SO_ATTACH_BPF ||
					       option == SO_DETACH_FILTER || option == SO_LOCK_FILTER);
	struct sock *sk;

	if (!filters && (level != SOL_PACKET || (option != PACKET_QDISC_BYPASS && option != PACKET_TX_RING)))
		return 0;
	sk = BPF_CORE_READ(sock, sk);
	if (filters && (BPF_CORE_READ(sk, __sk_common.skc_family) != AF_PACKET || current_netns() == host_netns))
		return 0;
	RETURN_ERRNO(has_border(sock_netns(sk)), EPERM);
	return 0;
}
