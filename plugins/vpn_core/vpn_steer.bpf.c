// SPDX-License-Identifier: GPL-2.0-only
#include "../include/veer_plugin_helpers.h"

/*
 * VPN steering (dataplane.policy.v1, flow_cache: "new_flows").
 *
 * tc_steer runs at pre_forward on the LAN interfaces the steering plan names:
 * it classifies new flows by source MAC, then source prefix, then ingress
 * interface, and writes the chosen VPN exit's egress target ID into the shared
 * policy record. Because the hook declares flow_cache = "new_flows" with
 * policy = ["egress"] (no per-packet accounting and no reply hook), Veer Core
 * keeps TC flow_cache enabled on steered LAN interfaces; established IPv4 flows
 * stay on the flow-cache fast path while per-exit counters continue updating
 * via egress_target_plans.
 *
 * IPv6 cannot change exits, so a steered client's public IPv6 is dropped here
 * on the first packet (creating no flow or cache entry) unless its rule allows
 * it. What it sends to the router itself is no traffic of an exit and stays,
 * such as the DNS queries to the router's own global address on the interface
 * it is steered at.
 *
 * A bridge with ports is steered at its ports, where Veer Core takes the
 * bridge's Egress NAT: steer_ports gives each such port the bridge's MAC, and
 * only frames addressed to the router are steered there, never those the
 * bridge switches between two LAN devices.
 *
 * The control plane writes every map but steer_proxy_v4 and steer_proxy_v6,
 * which dns_core fills (src/proxy.rs). Empty maps steer nothing. Every map is
 * kept over a reload of the object and a hot restart of the daemon, so steered
 * clients never leave by the default uplink in between.
 */

#ifndef BPF_MAP_TYPE_HASH
#define BPF_MAP_TYPE_HASH 1
#endif
#ifndef BPF_MAP_TYPE_LPM_TRIE
#define BPF_MAP_TYPE_LPM_TRIE 11
#endif
#ifndef BPF_F_NO_PREALLOC
#define BPF_F_NO_PREALLOC 1
#endif

#define STEER_F_DIRECT 0x1
#define STEER_F_BLOCK_V6 0x2
#define STEER_F_ROUTE_V6 0x4
#define STEER_EGRESS_BLACKHOLE 64999u
/* The value of a direct prefix that came from a rule set. */
#define STEER_BYPASS_SET 2u
/* A proxied address in use stays at least this long. */
#define STEER_PROXY_KEEP_NS (3600ULL * 1000000000ULL)

static __u64 (*steer_ktime_get_ns)(void) = (void *)5;

struct steer_choice {
	__u32 egress_id;
	__u32 reserved0;
	__u32 flags;
	__u32 reserved1;
};

struct steer_mac_key {
	__u8 mac[6];
	__u16 pad;
};

struct steer_v4_key {
	__u32 prefixlen;
	__u8 addr[4];
};

struct steer_v6_key {
	__u32 prefixlen;
	__u8 addr[16];
};

struct steer_port {
	__u8 router_mac[6];
	__u16 pad;
};

/* The interfaces of interface rules, and the ports of those that are bridges.
 * src/steer.rs knows the sizes of the maps it writes. */
struct bpf_map_def SEC("maps") steer_links = {
	.type = BPF_MAP_TYPE_HASH,
	.key_size = sizeof(__u32),
	.value_size = sizeof(struct steer_choice),
	.max_entries = 1024,
};

/* The first entries of steer_links once more, looked at for what that does not
 * have. Versions up to 0.24.0 know only this map: an update brings it filled,
 * next to an empty steer_links, and a step back finds it filled. */
struct bpf_map_def SEC("maps") steer_ifaces = {
	.type = BPF_MAP_TYPE_HASH,
	.key_size = sizeof(__u32),
	.value_size = sizeof(struct steer_choice),
	.max_entries = 64,
};

struct bpf_map_def SEC("maps") steer_macs = {
	.type = BPF_MAP_TYPE_HASH,
	.key_size = sizeof(struct steer_mac_key),
	.value_size = sizeof(struct steer_choice),
	.max_entries = 256,
};

struct bpf_map_def SEC("maps") steer_src_v4 = {
	.type = BPF_MAP_TYPE_LPM_TRIE,
	.key_size = sizeof(struct steer_v4_key),
	.value_size = sizeof(struct steer_choice),
	.max_entries = 256,
	.map_flags = BPF_F_NO_PREALLOC,
};

struct bpf_map_def SEC("maps") steer_src_v6 = {
	.type = BPF_MAP_TYPE_LPM_TRIE,
	.key_size = sizeof(struct steer_v6_key),
	.value_size = sizeof(struct steer_choice),
	.max_entries = 256,
	.map_flags = BPF_F_NO_PREALLOC,
};

/* Port ifindex of a bridge, steered as a whole or at this port -> the bridge's
 * MAC. */
struct bpf_map_def SEC("maps") steer_ports = {
	.type = BPF_MAP_TYPE_HASH,
	.key_size = sizeof(__u32),
	.value_size = sizeof(struct steer_port),
	.max_entries = 256,
};

/* The router's own global addresses on the steered interfaces. A route lookup
 * would not do: it answers the same for "no route", and does not see the route
 * a policy rule for the bridge or a mark gives the packet later. */
struct bpf_map_def SEC("maps") steer_own_v6 = {
	.type = BPF_MAP_TYPE_HASH,
	.key_size = 16,
	.value_size = sizeof(__u32),
	.max_entries = 256,
};

/* Destinations that skip the exits: the plan's own prefixes (value 1) and the
 * addresses of its direct rule sets (value 2), such as geoip cn. A trie takes
 * memory per entry, so an empty table costs nothing. src/direct.rs knows these
 * sizes. */
struct bpf_map_def SEC("maps") steer_bypass_v4 = {
	.type = BPF_MAP_TYPE_LPM_TRIE,
	.key_size = sizeof(struct steer_v4_key),
	.value_size = sizeof(__u32),
	.max_entries = 65536,
	.map_flags = BPF_F_NO_PREALLOC,
};

struct bpf_map_def SEC("maps") steer_bypass_v6 = {
	.type = BPF_MAP_TYPE_LPM_TRIE,
	.key_size = sizeof(struct steer_v6_key),
	.value_size = sizeof(__u32),
	.max_entries = 32768,
	.map_flags = BPF_F_NO_PREALLOC,
};

/* Addresses that belong behind the exit although a direct rule set holds them:
 * a domain outside the country on an address inside it. dns_core writes them
 * before it answers the client, with the CLOCK_MONOTONIC time they end. */
struct bpf_map_def SEC("maps") steer_proxy_v4 = {
	.type = BPF_MAP_TYPE_HASH,
	.key_size = 4,
	.value_size = sizeof(__u64),
	.max_entries = 32768,
	.map_flags = BPF_F_NO_PREALLOC,
};

struct bpf_map_def SEC("maps") steer_proxy_v6 = {
	.type = BPF_MAP_TYPE_HASH,
	.key_size = 16,
	.value_size = sizeof(__u64),
	.max_entries = 32768,
	.map_flags = BPF_F_NO_PREALLOC,
};

/* Entry 0: the generation the control plane last wrote. An object reloaded
 * without its maps reads 0, which tells the control plane to write them again.
 * Entry 1: a fingerprint of what the direct tables were built from. */
struct bpf_map_def SEC("maps") steer_config = {
	.type = BPF_MAP_TYPE_ARRAY,
	.key_size = sizeof(__u32),
	.value_size = sizeof(__u64),
	.max_entries = 2,
};

VEER_DECLARE_PROG_CHAIN_V4();
VEER_DECLARE_POLICY();

/* Whether the frame is the router's to forward: on a bridge port, only one
 * addressed to the bridge's MAC. */
static __always_inline int steer_to_router(struct __sk_buff *skb, const struct veer_l2_info *l2)
{
	__u32 ifindex = skb->ifindex;
	struct steer_port *port = veer_bpf_map_lookup_elem(&steer_ports, &ifindex);
	const __u8 *dest = l2->eth->h_dest;

	if (!port)
		return 1;
	return ((port->router_mac[0] ^ dest[0]) | (port->router_mac[1] ^ dest[1]) | (port->router_mac[2] ^ dest[2]) |
		(port->router_mac[3] ^ dest[3]) | (port->router_mac[4] ^ dest[4]) | (port->router_mac[5] ^ dest[5])) == 0;
}

static __always_inline struct steer_choice *steer_by_mac(const struct veer_l2_info *l2)
{
	struct steer_mac_key key = {};

	__builtin_memcpy(key.mac, l2->eth->h_source, 6);
	return veer_bpf_map_lookup_elem(&steer_macs, &key);
}

/* Whether a direct prefix keeps the destination off the exit: always when it
 * is one of the plan's own, and not for a proxied address when it came from a
 * rule set. */
static __always_inline int steer_bypassed(const __u32 *origin, void *proxied, const void *addr)
{
	__u64 *until, now;

	if (!origin)
		return 0;
	if (*origin != STEER_BYPASS_SET)
		return 1;
	until = veer_bpf_map_lookup_elem(proxied, addr);
	if (!until)
		return 1;
	now = steer_ktime_get_ns();
	if (*until <= now)
		return 1;
	if (*until - now < STEER_PROXY_KEEP_NS / 2)
		*until = now + STEER_PROXY_KEEP_NS;
	return 0;
}

static __always_inline void steer_v4(struct __sk_buff *skb, const struct veer_packet *pkt, const struct veer_l2_info *l2)
{
	struct steer_v4_key key = {};
	struct steer_choice *choice;
	struct veer_ipv4hdr *ip;
	__u32 ifindex = skb->ifindex;

	ip = veer_ipv4_from_l2(pkt, l2);
	if (!ip)
		return;
	choice = steer_by_mac(l2);
	if (!choice) {
		key.prefixlen = 32;
		__builtin_memcpy(key.addr, &ip->saddr, 4);
		choice = veer_bpf_map_lookup_elem(&steer_src_v4, &key);
	}
	if (!choice)
		choice = veer_bpf_map_lookup_elem(&steer_links, &ifindex);
	if (!choice)
		choice = veer_bpf_map_lookup_elem(&steer_ifaces, &ifindex);
	if (!choice || (choice->flags & STEER_F_DIRECT) || !choice->egress_id)
		return;
	key.prefixlen = 32;
	__builtin_memcpy(key.addr, &ip->daddr, 4);
	if (steer_bypassed(veer_bpf_map_lookup_elem(&steer_bypass_v4, &key), &steer_proxy_v4, key.addr))
		return;
	veer_policy_select_egress(choice->egress_id, 0);
}

/* Returns nonzero when the packet must be dropped. */
static __always_inline int steer_v6(struct __sk_buff *skb, const struct veer_packet *pkt, const struct veer_l2_info *l2)
{
	struct steer_v6_key key = {};
	struct steer_choice *choice;
	struct veer_ipv6hdr *ip;
	__u32 ifindex = skb->ifindex;

	ip = veer_ipv6_from_l2(pkt, l2);
	if (!ip)
		return 0;
	/* Only global unicast (2000::/3), and on a line with NAT64 what stands
	 * for the IPv4 Internet there (64:ff9b::/32), can leave by the default
	 * uplink. */
	if ((ip->daddr[0] & 0xe0) != 0x20 &&
	    (ip->daddr[0] != 0x00 || ip->daddr[1] != 0x64 || ip->daddr[2] != 0xff || ip->daddr[3] != 0x9b))
		return 0;
	choice = steer_by_mac(l2);
	if (!choice) {
		key.prefixlen = 128;
		__builtin_memcpy(key.addr, ip->saddr, 16);
		choice = veer_bpf_map_lookup_elem(&steer_src_v6, &key);
	}
	if (!choice)
		choice = veer_bpf_map_lookup_elem(&steer_links, &ifindex);
	if (!choice)
		choice = veer_bpf_map_lookup_elem(&steer_ifaces, &ifindex);
	if (!choice || (choice->flags & STEER_F_DIRECT))
		return 0;
	key.prefixlen = 128;
	__builtin_memcpy(key.addr, ip->daddr, 16);
	if (steer_bypassed(veer_bpf_map_lookup_elem(&steer_bypass_v6, &key), &steer_proxy_v6, key.addr))
		return 0;
	/* Fail-closed when the chosen exit is missing: Core ignores undeclared egress IDs on IPv6. */
	if ((choice->flags & STEER_F_BLOCK_V6) || ((choice->flags & STEER_F_ROUTE_V6) && choice->egress_id == STEER_EGRESS_BLACKHOLE))
		return !veer_bpf_map_lookup_elem(&steer_own_v6, key.addr);
	if ((choice->flags & STEER_F_ROUTE_V6) && choice->egress_id)
		veer_policy_select_egress(choice->egress_id, 0);
	return 0;
}

SEC("tc/veer/pre_forward")
int tc_steer(struct __sk_buff *skb)
{
	struct veer_packet pkt = {};
	struct veer_l2_info l2 = {};

	/* A VLAN's frames pass its parent first; rules are for its interface. */
	if (skb->vlan_present && (skb->vlan_tci & 0x0fff) != 0) {
		veer_continue_pre_forward(skb);
		return TC_ACT_UNSPEC;
	}
	if (veer_packet_from_skb(skb, &pkt) && veer_parse_l2(&pkt, &l2) && steer_to_router(skb, &l2)) {
		if (l2.protocol == VEER_ETH_P_IP)
			steer_v4(skb, &pkt, &l2);
		else if (l2.protocol == VEER_ETH_P_IPV6 && steer_v6(skb, &pkt, &l2))
			return TC_ACT_SHOT;
	}
	veer_continue_pre_forward(skb);
	return TC_ACT_UNSPEC;
}

char SEC("license") LICENSE[] = "GPL";
