/* SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause */
/*
 * The border of a sandbox: a pod whose containers have their own network stack, the
 * guest. No socket on the node belongs to the packets of a guest, so the programs of
 * guest.h apply the policy at the interfaces of its network namespace. The runtime of the
 * sandbox stops until the agent attached them.
 */
#pragma once

#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include "flow.h"
#include "sock.h"

#define AF_PACKET 17
#define AF_VSOCK 40
#define AF_XDP 44
#define SOL_PACKET 263
#define PACKET_TX_RING 13
#define PACKET_QDISC_BYPASS 20
#define SO_ATTACH_FILTER 26
#define SO_DETACH_FILTER 27
#define SO_LOCK_FILTER 44
#define SO_ATTACH_BPF 50
#define VSOCK_CID_HOST 2
#define IFF_UP 1
#define IFF_LOOPBACK 8
#define PF_KTHREAD 0x00200000
#define PF_USER_WORKER 0x00004000
#define SIGSTOP 19
#define EBUSY 16
#define ERESTARTNOINTR 513
#define SIGNAL_TRIES (1 << 20) /* more than a tick of the timer, which can be the interrupt */
#define CLOCK_TICK 10000000 /* the unit of times in /proc */

/*
 * The programs write one of these values into skb->tc_index. A socket can set it only in an
 * IPv4 packet with options (see has_options). A tc filter of a different pod can too.
 */
enum frame {
	FRAME_CHECKED = 0x6c01, /* the guards permit the frame of the guest */
	FRAME_TO_PROXY,		/* the proxy is the server */
	FRAME_TO_CLIENT,	/* the proxy opened the connection to the guest */
	FRAME_TO_SOCKET,	/* the guest can get the frame from its packet socket */
	FRAME_TO_TAP,		/* the same for its tap device */
};

/*
 * A frame for a guest needs this mark too. The kernel clears it when a frame leaves the network
 * namespace of a pod, but a pod in the network of the node can set it. Sockets with the
 * program is_approved live longer than an agent, so the mark and FRAME_TO_SOCKET must not
 * change.
 */
#define MARK_TO_GUEST 0x6c770002

/*
 * An address of the guest, or an interface. The loopback device has an entry too, which
 * shows that the network namespace has a border.
 */
struct border_key {
	__u64 netns;	  /* cookie, which the kernel never uses again */
	struct addr addr; /* zero for an interface */
	__u32 ifindex;	  /* zero for an address */
	__u32 pad;
};

struct border {
	__u64 cgroup_id; /* of the pod; 0 = the agent does not know it yet, and no frame passes */
	__u32 ifindex;
	__u8 mac[6];
	__u8 tap;  /* the guest uses a tap device, and not a packet socket */
	__u8 kept; /* the interface keeps its addresses when the runtime removes them */
};

enum hold_kind {
	HOLD_ADDRESS, /* removes an address: gVisor does this before it opens its sockets */
	HOLD_SOCKET,  /* binds a packet socket */
	HOLD_TAP,     /* makes a tap device */
};

/* A thread that waits in a call. The numbers are those in the PID namespace of the node. */
struct held_key {
	__u64 start; /* of the thread, as in /proc, because the kernel uses a number again */
	__u32 process;
	__u32 thread;
};

struct held {
	__u64 netns;  /* cookie */
	__u64 object; /* the interface of the address, or the cookie of the packet socket */
	__u32 kind;   /* enum hold_kind */
	__u32 passes; /* the agent permits the call */
};

const enum hold_kind *unused_hold_kind __attribute__((unused));

/* Only the agent writes the entries. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(max_entries, 1 << 13);
	__type(key, struct border_key);
	__type(value, struct border);
} borders SEC(".maps");

/* Only the wire proxy writes the entries. The kernel deletes the entry of a closed socket. */
struct {
	__uint(type, BPF_MAP_TYPE_SOCKHASH);
	__uint(max_entries, 1 << 13);
	__type(key, struct guest_listener);
	__type(value, __u32);
} guest_listeners SEC(".maps");

/*
 * The network namespaces whose border ended before their sandbox. The key is the cookie. A
 * socket keeps the program is_approved with this map for its full life, so the layout and
 * the size of the map must not change.
 */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(max_entries, 1 << 12);
	__type(key, __u64);
	__type(value, __u32);
} open_borders SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(max_entries, 1 << 12);
	__type(key, struct held_key);
	__type(value, struct held);
} held SEC(".maps");

/* Tells the agent to read the map held. A pod can fill events, and this one not. */
struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 16);
} holds SEC(".maps");

/* The PID namespace of the node. If the number is 0, no process stops. */
const volatile __u64 node_pidns_dev, node_pidns_ino;
__u64 agent_beat; /* CLOCK_BOOTTIME of the last sign of life of the agent */

static __always_inline struct border *find_border(__u64 netns, const struct addr *a)
{
	struct border_key key = {.netns = netns, .addr = *a};

	return bpf_map_lookup_elem(&borders, &key);
}

static __always_inline struct border *find_interface(__u64 netns, __u32 ifindex)
{
	struct border_key key = {.netns = netns, .ifindex = ifindex};

	return bpf_map_lookup_elem(&borders, &key);
}

static __always_inline bool has_border(__u64 netns)
{
	return find_interface(netns, LOOPBACK_IFINDEX) != NULL;
}

static __always_inline __u64 sock_netns(const struct sock *sk)
{
	return BPF_CORE_READ(sk, __sk_common.skc_net.net, net_cookie);
}

static __always_inline __u64 current_netns(void)
{
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();

	return BPF_CORE_READ(task, nsproxy, net_ns, net_cookie);
}

static __always_inline bool agent_lives(void)
{
	return bpf_ktime_get_boot_ns() < READ_ONCE(agent_beat) + HEARTBEAT_TIMEOUT_NS;
}

struct signal {
	__u32 number;
	int err;
};

static long try_signal(__u32 i, struct signal *s)
{
	s->err = bpf_send_signal_thread(s->number);
	return s->err != -EBUSY;
}

/*
 * Returns 0 when SIGSTOP is pending for the calling thread. If the kernel cannot be
 * preempted in rcu_read_lock, it sends the signal from an interrupt, which can come after the
 * end of the call. The thread then gets ERESTARTNOINTR. The kernel returns EBUSY until the
 * interrupt came, also for the signal 0, which has no effect.
 */
static __always_inline int stop_thread(void)
{
	struct signal stop = {.number = SIGSTOP}, none = {};

	bpf_loop(SIGNAL_TRIES, try_signal, &stop, 0);
	if (!stop.err)
		bpf_loop(SIGNAL_TRIES, try_signal, &none, 0);
	return stop.err;
}

/*
 * Stops the calling process, if it is a process of the node in the network namespace of a
 * pod. Returns 1 if it stops, 0 if it continues, and -1 if it must get an error. The stop is
 * only a wait: the kernel makes the call again when the process continues, and a pod with
 * hostPID can send SIGCONT too. A process of a container has its own PID namespace, so it
 * gets an error or continues. Without an agent, Kata Containers gets an error, and the
 * kubelet tries again. gVisor cannot clean up after such an error, so it waits for the next
 * agent.
 */
static __always_inline int hold(enum hold_kind kind, __u64 object)
{
	struct held h = {.netns = current_netns(), .kind = kind, .object = object}, *earlier;
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	struct held_key key = {};
	struct bpf_pidns_info id;
	struct border *b;
	bool waits;

	if (h.netns == host_netns)
		return 0;
	if (bpf_get_ns_current_pid_tgid(node_pidns_dev, node_pidns_ino, &id, sizeof(id)))
		return kind == HOLD_SOCKET ? -1 : 0;
	key.start = BPF_CORE_READ(task, start_boottime) / CLOCK_TICK;
	key.process = id.tgid;
	key.thread = id.pid;
	if (kind == HOLD_ADDRESS) {
		b = find_interface(h.netns, object);
		if (b && b->kept)
			return 0;
	}
	earlier = bpf_map_lookup_elem(&held, &key);
	waits = earlier && earlier->kind == kind && earlier->netns == h.netns && earlier->object == object;
	if (waits && earlier->passes) {
		if (kind != HOLD_ADDRESS) /* An interface can have more addresses. */
			bpf_map_delete_elem(&held, &key);
		return 0;
	}
	/* The agent can write to an entry that exists, so this must not replace it. */
	if ((kind == HOLD_TAP && !agent_lives()) || (!waits && bpf_map_update_elem(&held, &key, &h, BPF_ANY)))
		return -1;
	/* A signal for the process can go to a different thread, and this one then gets the errno. */
	if (stop_thread()) {
		bpf_map_delete_elem(&held, &key);
		return -1;
	}
	bpf_ringbuf_output(&holds, &key.process, sizeof(key.process), 0);
	return 1;
}

#define RETURN_HOLD(kind, object)                      \
	do {                                            \
		int stops = hold(kind, object);         \
		RETURN_ERRNO(stops > 0, ERESTARTNOINTR); \
		RETURN_ERRNO(stops, EPERM);             \
		return 0;                               \
	} while (0)

/* Returns the interface if the message of a netlink socket removes an address, or 0. */
static __always_inline __u32 address_owner(const struct sock *sk, const struct sk_buff *skb)
{
	struct {
		struct nlmsghdr header;
		struct ifaddrmsg address;
	} m;

	if (BPF_CORE_READ(sk, sk_protocol) != NETLINK_ROUTE ||
	    bpf_probe_read_kernel(&m, sizeof(m), BPF_CORE_READ(skb, data)) || m.header.nlmsg_type != RTM_DELADDR)
		return 0;
	return m.address.ifa_index;
}

/*
 * Returns true if the current task makes a socket for a virtual machine with a border. The
 * task is a worker of vhost: a thread of the process of the machine, or a thread of the
 * kernel that uses the memory of the process. The loopback transport has no such memory.
 */
static __always_inline bool is_guest_worker(void)
{
	struct task_struct *owner, *task = (struct task_struct *)bpf_get_current_task();
	struct mm_struct *mm;

	if (!(BPF_CORE_READ(task, flags) & (PF_KTHREAD | PF_USER_WORKER)))
		return false;
	mm = BPF_CORE_READ(task, mm);
	if (!mm)
		return false;
	owner = BPF_CORE_READ(mm, owner);
	return !owner || has_border(BPF_CORE_READ(owner, nsproxy, net_ns, net_cookie));
}

/*
 * Returns the cookie of the socket of a client if a process of the node that is not in a
 * pod opened it, or 0. connects: only if the client waits for the answer to its SYN. tc has
 * no bpf_sk_ancestor_cgroup_id.
 */
static __noinline __u64 node_client_cookie(struct __sk_buff *skb, const struct packet *p, __u32 netns, bool connects)
{
	struct tcp_ends ends;
	struct bpf_sock_tuple tuple;
	struct bpf_sock *sk;
	__u64 cookie = 0;
	__u32 size;

	if (!p || !netns || !kubepods_level)
		return 0;
	ends = (struct tcp_ends){.saddr = p->local, .daddr = p->remote.addr, .sport = p->local_port, .dport = p->remote.port};
	size = make_tuple(&ends, &tuple);
	sk = bpf_sk_lookup_tcp(skb, &tuple, size, netns - 1, 0);
	if (!sk)
		return 0;
	if (connects ? sk->state == BPF_TCP_SYN_SENT : sk->state != BPF_TCP_LISTEN) {
		struct sock *k = bpf_rdonly_cast(sk, bpf_core_type_id_kernel(struct sock));

		if (sock_ancestor(k, kubepods_level) != kubepods_id)
			cookie = BPF_CORE_READ(k, __sk_common.skc_cookie.counter);
	}
	bpf_sk_release(sk);
	return cookie;
}

/* replies_to_node for a guest: from_network made the entry when the client connected. */
static __always_inline bool guest_replies_to_node(struct __sk_buff *skb, const struct subject *s, const struct packet *p)
{
	__u64 cookie, kind;

	if (p->remote.protocol != IPPROTO_TCP)
		return false;
	cookie = node_client_cookie(skb, p, s->pod.node_netns, false);
	return cookie && read_entry(&clients, &cookie, &kind, 1) == 1 && kind == CLIENT_NODE;
}
