/* SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause */
/* A minimal CNI with a Geneve device and a Service for UDP, for the tests of pkg/datapath. */
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/pkt_cls.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

#define VNI 5
#define LABEL_OFFSET (14 + 20 + 8 + 8 + 8 + 8) /* Ethernet, IPv4, UDP, Geneve, the CNI option, option header and epoch */

char _license[] SEC("license") = "Dual BSD/GPL";

const volatile __u32 remote_address; /* of the other node, host byte order */

volatile __u32 tunnel_index;
volatile __u32 service, endpoint; /* network byte order */
__u32 own_options;  /* packets that arrived with the option of this CNI */
__u32 options_size; /* of the last IPv4 packet that arrived. The kernel sends ICMPv6 packets at any time. */

/* See unused_remote in event.h. */
const struct bpf_sock *unused_sock __attribute__((unused));
const struct bpf_flow_keys *unused_flow_keys __attribute__((unused));

struct cni_option {
	__be16 class;
	__u8 type;
	__u8 words;
	__be32 data;
};

SEC("tcx/ingress")
int from_pod(struct __sk_buff *skb)
{
	struct bpf_tunnel_key key = {.remote_ipv4 = remote_address, .tunnel_id = VNI, .tunnel_ttl = 64};
	struct cni_option option = {.class = bpf_htons(0x014b), .type = 1, .words = 1, .data = bpf_htonl(42)};

	if (bpf_skb_set_tunnel_key(skb, &key, sizeof(key), BPF_F_ZERO_CSUM_TX) ||
	    bpf_skb_set_tunnel_opt(skb, &option, sizeof(option)))
		return TCX_DROP;
	return bpf_redirect(tunnel_index, 0);
}

SEC("tcx/ingress")
int from_tunnel(struct __sk_buff *skb)
{
	__u8 options[64] = {};
	struct cni_option *own = (struct cni_option *)options;
	int size = bpf_skb_get_tunnel_opt(skb, options, sizeof(options));

	if (skb->protocol == bpf_htons(ETH_P_IP))
		options_size = size;
	if (size >= (int)sizeof(*own) && own->data == bpf_htonl(42))
		__sync_fetch_and_add(&own_options, 1);
	return TCX_NEXT;
}

static __always_inline int replace(struct __sk_buff *skb, int offset, __be32 from, __be32 to)
{
	__be32 current;

	if (skb->protocol != bpf_htons(ETH_P_IP) || bpf_skb_load_bytes(skb, offset, &current, sizeof(current)) ||
	    current != from)
		return TCX_NEXT;
	if (bpf_l4_csum_replace(skb, ETH_HLEN + 20 + 6, from, to, sizeof(to) | BPF_F_PSEUDO_HDR | BPF_F_MARK_MANGLED_0) ||
	    bpf_l3_csum_replace(skb, ETH_HLEN + 10, from, to, sizeof(to)) ||
	    bpf_skb_store_bytes(skb, offset, &to, sizeof(to), 0))
		return TCX_DROP;
	return TCX_NEXT;
}

/* Selects the endpoint for a packet of the client. */
SEC("tcx/ingress")
int to_service(struct __sk_buff *skb)
{
	return replace(skb, ETH_HLEN + 16, service, endpoint);
}

SEC("tcx/egress")
int from_service(struct __sk_buff *skb)
{
	return replace(skb, ETH_HLEN + 12, endpoint, service);
}

/* Removes the secrecy from the label option. */
SEC("tcx/ingress")
int tamper(struct __sk_buff *skb)
{
	__u8 zero = 0;

	if (skb->len > LABEL_OFFSET + 24)
		bpf_skb_store_bytes(skb, LABEL_OFFSET, &zero, sizeof(zero), 0);
	return TCX_NEXT;
}
