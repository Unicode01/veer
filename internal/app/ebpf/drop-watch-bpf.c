// SPDX-License-Identifier: GPL-2.0-only
#include <linux/bpf.h>
#include <linux/if_ether.h>

#include "include/bpf_endian.h"
#include "include/bpf_helpers.h"

/*
 * The drop watch (docs/KERNEL.md): counts the packets the kernel drops
 * by reason, function, interface and protocol, for the seconds the daemon
 * keeps this program on the kfree_skb tracepoint. Nothing of it is loaded
 * at any other time.
 *
 * It reads kernel structures at offsets the daemon takes from the running
 * kernel's BTF. Without BTF (drop_watch_fields 0) it counts by reason and
 * function only.
 */

/* The tracepoint has a third argument, the reason (Linux 5.17). A program
 * that reads an argument the tracepoint lacks cannot be attached, so the
 * daemon folds this one before loading. */
volatile const __u32 drop_watch_reason = 0;

/* The offsets below are set. */
volatile const __u32 drop_watch_fields = 0;
/* The network namespace of the daemon (net.ns.inum). */
volatile const __u32 drop_watch_netns = 0;
volatile const __u32 drop_watch_skb_dev = 0;
volatile const __u32 drop_watch_skb_sk = 0;
volatile const __u32 drop_watch_skb_iif = 0;
volatile const __u32 drop_watch_skb_len = 0;
volatile const __u32 drop_watch_skb_protocol = 0;
volatile const __u32 drop_watch_skb_head = 0;
volatile const __u32 drop_watch_skb_network_header = 0;
volatile const __u32 drop_watch_dev_ifindex = 0;
volatile const __u32 drop_watch_dev_net = 0;
volatile const __u32 drop_watch_sock_net = 0;
volatile const __u32 drop_watch_net_inum = 0;

#define DROP_WATCH_ENTRIES 1024

/* Indexes of drop_watch_totals. */
#define DROP_TOTAL_OTHER_NETNS 0 /* packets of other network namespaces */
#define DROP_TOTAL_NO_PACKET 1   /* buffers that are no network packets */
#define DROP_TOTAL_MISSED 2      /* packets drop_watch had no room for */
#define DROP_TOTALS 3

struct drop_key {
	__u64 location; /* the address the packet was freed from */
	__u32 reason;
	__u32 ifindex;
	__u16 protocol; /* EtherType, network byte order */
	__u8 transport; /* the IP protocol number */
	__u8 pad;
	__u32 pad2;
};

struct drop_value {
	__u64 packets;
	__u64 bytes;
	/* The first packet counted. */
	__u32 source[4];
	__u32 destination[4];
	__u16 source_port;
	__u16 destination_port;
	__u32 length;
};

struct bpf_map_def SEC("maps") drop_watch = {
	.type = BPF_MAP_TYPE_HASH,
	.key_size = sizeof(struct drop_key),
	.value_size = sizeof(struct drop_value),
	.max_entries = DROP_WATCH_ENTRIES,
};

struct bpf_map_def SEC("maps") drop_watch_totals = {
	.type = BPF_MAP_TYPE_ARRAY,
	.key_size = sizeof(__u32),
	.value_size = sizeof(__u64),
	.max_entries = DROP_TOTALS,
};

static long (*const bpf_probe_read_kernel)(void *dst, __u32 size, const void *src) = (void *)BPF_FUNC_probe_read_kernel;

/* A failed read leaves zeroes. */
static __always_inline __u64 read_u64(__u64 address)
{
	__u64 value = 0;

	bpf_probe_read_kernel(&value, sizeof(value), (const void *)address);
	return value;
}

static __always_inline __u32 read_u32(__u64 address)
{
	__u32 value = 0;

	bpf_probe_read_kernel(&value, sizeof(value), (const void *)address);
	return value;
}

static __always_inline __u16 read_u16(__u64 address)
{
	__u16 value = 0;

	bpf_probe_read_kernel(&value, sizeof(value), (const void *)address);
	return value;
}

/* The namespace number of the struct net that `holder` points to, 0 when
 * there is none. */
static __always_inline __u32 netns_of(__u64 object, __u32 offset)
{
	__u64 net;

	if (!object)
		return 0;
	net = read_u64(object + offset);
	return net ? read_u32(net + drop_watch_net_inum) : 0;
}

static __always_inline void count_total(__u32 index)
{
	__u64 *total = bpf_map_lookup_elem(&drop_watch_totals, &index);

	if (total)
		__sync_fetch_and_add(total, 1);
}

/* The addresses, transport protocol and ports of an IPv4 or IPv6 packet.
 * Extension headers are not walked. */
static __always_inline void read_addresses(__u64 network, struct drop_key *key, struct drop_value *value)
{
	__u16 ports[2] = {};
	__u32 header = 40;

	if (key->protocol == bpf_htons(ETH_P_IP)) {
		__u8 first[20] = {};
		__u16 fragment;

		if (bpf_probe_read_kernel(first, sizeof(first), (const void *)network) || first[0] >> 4 != 4)
			return;
		header = (first[0] & 0x0f) * 4;
		key->transport = first[9];
		__builtin_memcpy(&value->source[0], first + 12, 4);
		__builtin_memcpy(&value->destination[0], first + 16, 4);
		/* A later fragment has no transport header. */
		fragment = ((__u16)(first[6] & 0x1f) << 8) | first[7];
		if (fragment)
			return;
	} else if (key->protocol == bpf_htons(ETH_P_IPV6)) {
		__u8 first[8] = {};

		if (bpf_probe_read_kernel(first, sizeof(first), (const void *)network) || first[0] >> 4 != 6)
			return;
		key->transport = first[6];
		bpf_probe_read_kernel(value->source, sizeof(value->source), (const void *)(network + 8));
		bpf_probe_read_kernel(value->destination, sizeof(value->destination), (const void *)(network + 24));
	} else {
		return;
	}
	if (key->transport == 6 || key->transport == 17) {
		bpf_probe_read_kernel(ports, sizeof(ports), (const void *)(network + header));
		value->source_port = ports[0];
		value->destination_port = ports[1];
	}
}

SEC("raw_tracepoint/kfree_skb")
int veer_drop_watch(struct bpf_raw_tracepoint_args *ctx)
{
	__u64 skb = ctx->args[0];
	struct drop_key key = {};
	struct drop_value value = {};
	struct drop_value *known;

	key.location = ctx->args[1];
	if (drop_watch_reason)
		key.reason = (__u32)ctx->args[2];
	if (drop_watch_fields) {
		__u64 dev = read_u64(skb + drop_watch_skb_dev);
		__u32 dev_netns = netns_of(dev, drop_watch_dev_net);
		__u64 head;

		key.protocol = read_u16(skb + drop_watch_skb_protocol);
		if (dev_netns == drop_watch_netns) {
			key.ifindex = read_u32(dev + drop_watch_dev_ifindex);
		} else {
			/* Queues of sockets use the place of skb->dev for other
			 * things: the socket says whose packet it is. */
			__u32 sock_netns = netns_of(read_u64(skb + drop_watch_skb_sk), drop_watch_sock_net);

			if (sock_netns != drop_watch_netns && (sock_netns || dev_netns)) {
				count_total(DROP_TOTAL_OTHER_NETNS);
				return 0;
			}
			key.ifindex = read_u32(skb + drop_watch_skb_iif);
			/* Messages between local programs (AF_UNIX, netlink). */
			if (!key.protocol && !key.ifindex) {
				count_total(DROP_TOTAL_NO_PACKET);
				return 0;
			}
		}
		value.length = read_u32(skb + drop_watch_skb_len);
		value.bytes = value.length;
		head = read_u64(skb + drop_watch_skb_head);
		if (head)
			read_addresses(head + read_u16(skb + drop_watch_skb_network_header), &key, &value);
	}
	known = bpf_map_lookup_elem(&drop_watch, &key);
	if (!known) {
		/* Another CPU may add the entry at the same time: BPF_NOEXIST
		 * keeps its count, and this packet is added to it. */
		value.packets = 1;
		if (!bpf_map_update_elem(&drop_watch, &key, &value, BPF_NOEXIST))
			return 0;
		known = bpf_map_lookup_elem(&drop_watch, &key);
		if (!known) {
			count_total(DROP_TOTAL_MISSED);
			return 0;
		}
	}
	__sync_fetch_and_add(&known->packets, 1);
	__sync_fetch_and_add(&known->bytes, value.bytes);
	return 0;
}

char _license[] SEC("license") = "GPL";
