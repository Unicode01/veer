// SPDX-License-Identifier: GPL-2.0-only
/*
 * Multi-WAN policy routing and weighted load-balancing classifier
 * (dataplane.policy.v1, flow_cache: "new_flows", IPv4 + IPv6 route/NPTv6).
 *
 * Attached at tc/veer/pre_forward on steered LAN interfaces (or expanded
 * bridge member ports) with flow_cache = "new_flows" and policy = ["egress"].
 * Because no reply hook or accounting policy is declared, Veer Core keeps the
 * TC flow_cache enabled for established IPv4 connections. For IPv6 global
 * unicast packets (2000::/3), Veer Core reads egress_id and applies kernel
 * policy routing (route, SDK v33) or stateless prefix translation (nptv6,
 * SDK v34); blackhole (63999) drops IPv6 directly via TC_ACT_SHOT since
 * undeclared egress IDs are ignored on IPv6 by Veer Core.
 *
 * Rule lookup precedence (IPv4 and IPv6):
 *   1. Destination CIDR      (mwan_dst_v4 / mwan_dst_v6, longest prefix match)
 *   2. Source client MAC     (mwan_macs)
 *   3. Source CIDR           (mwan_src_v4 / mwan_src_v6, longest prefix match)
 *   4. Ingress interface     (mwan_ifaces)
 *   5. Global default pool   (mwan_rings[default_pool_id * 256 + (hash & 255)])
 */

#include "../include/veer_plugin_helpers.h"

#ifndef BPF_MAP_TYPE_HASH
#define BPF_MAP_TYPE_HASH 1
#endif
#ifndef BPF_MAP_TYPE_LPM_TRIE
#define BPF_MAP_TYPE_LPM_TRIE 11
#endif
#ifndef BPF_F_NO_PREALLOC
#define BPF_F_NO_PREALLOC 1
#endif

#define MWAN_FLAG_ENABLED 0x1u

#define MWAN_STICKY_SRC_IP     0u
#define MWAN_STICKY_SRC_DST    1u
#define MWAN_STICKY_FIVE_TUPLE 2u

#define MWAN_CHOICE_DIRECT 0u
#define MWAN_CHOICE_EGRESS 1u
#define MWAN_CHOICE_POOL   2u

#define MWAN_EGRESS_BLACKHOLE 63999u

#define MWAN_POOL_COUNT 16u
#define MWAN_RING_SLOTS 256u
#define MWAN_RING_TOTAL (MWAN_POOL_COUNT * MWAN_RING_SLOTS)

/* Global runtime configuration and map-sync sentinel at key 0. */
struct mwan_config_v1 {
	__u64 generation;
	__u32 flags;
	__u32 sticky_mode;
	__u32 sticky_seed;
	__u32 default_pool_id;
};

/* Bridge member port filter: only steer frames addressed to the router MAC. */
/* PORT_CAPACITY in src/compile.rs: the ports a bridge can have at most. */
#define MWAN_PORT_CAPACITY 1024

struct mwan_port_v1 {
	__u8 router_mac[6];
	__u16 pad;
};

/* Padded MAC lookup key. */
struct mwan_mac_key_v1 {
	__u8 addr[6];
	__u16 pad;
};

/* IPv4 LPM trie key. */
struct mwan_lpm_v4_key {
	__u32 prefixlen;
	__u8 addr[4];
};

/* IPv6 LPM trie key. */
struct mwan_lpm_v6_key {
	__u32 prefixlen;
	__u8 addr[16];
};

/* Compiled policy routing choice stored in policy maps. */
struct mwan_choice_v1 {
	__u32 egress_id;
	__u16 mode;
	__u16 pool_id;
};

VEER_DECLARE_PROG_CHAIN_V4();
VEER_DECLARE_POLICY();

struct bpf_map_def SEC("maps") mwan_config = {
	.type = BPF_MAP_TYPE_ARRAY,
	.key_size = sizeof(__u32),
	.value_size = sizeof(struct mwan_config_v1),
	.max_entries = 1,
};

struct bpf_map_def SEC("maps") mwan_ports = {
	.type = BPF_MAP_TYPE_HASH,
	.key_size = sizeof(__u32),
	.value_size = sizeof(struct mwan_port_v1),
	.max_entries = MWAN_PORT_CAPACITY,
};

struct bpf_map_def SEC("maps") mwan_rings = {
	.type = BPF_MAP_TYPE_ARRAY,
	.key_size = sizeof(__u32),
	.value_size = sizeof(__u32),
	.max_entries = MWAN_RING_TOTAL,
};

struct bpf_map_def SEC("maps") mwan_dst_v4 = {
	.type = BPF_MAP_TYPE_LPM_TRIE,
	.key_size = sizeof(struct mwan_lpm_v4_key),
	.value_size = sizeof(struct mwan_choice_v1),
	.max_entries = 128,
	.map_flags = BPF_F_NO_PREALLOC,
};

struct bpf_map_def SEC("maps") mwan_dst_v6 = {
	.type = BPF_MAP_TYPE_LPM_TRIE,
	.key_size = sizeof(struct mwan_lpm_v6_key),
	.value_size = sizeof(struct mwan_choice_v1),
	.max_entries = 128,
	.map_flags = BPF_F_NO_PREALLOC,
};

struct bpf_map_def SEC("maps") mwan_macs = {
	.type = BPF_MAP_TYPE_HASH,
	.key_size = sizeof(struct mwan_mac_key_v1),
	.value_size = sizeof(struct mwan_choice_v1),
	.max_entries = 128,
};

struct bpf_map_def SEC("maps") mwan_src_v4 = {
	.type = BPF_MAP_TYPE_LPM_TRIE,
	.key_size = sizeof(struct mwan_lpm_v4_key),
	.value_size = sizeof(struct mwan_choice_v1),
	.max_entries = 128,
	.map_flags = BPF_F_NO_PREALLOC,
};

struct bpf_map_def SEC("maps") mwan_src_v6 = {
	.type = BPF_MAP_TYPE_LPM_TRIE,
	.key_size = sizeof(struct mwan_lpm_v6_key),
	.value_size = sizeof(struct mwan_choice_v1),
	.max_entries = 128,
	.map_flags = BPF_F_NO_PREALLOC,
};

struct bpf_map_def SEC("maps") mwan_ifaces = {
	.type = BPF_MAP_TYPE_HASH,
	.key_size = sizeof(__u32),
	.value_size = sizeof(struct mwan_choice_v1),
	.max_entries = MWAN_PORT_CAPACITY,
};

static __always_inline int mwan_mac_eq(const __u8 a[6], const __u8 b[6])
{
	return a[0] == b[0] && a[1] == b[1] && a[2] == b[2] &&
		a[3] == b[3] && a[4] == b[4] && a[5] == b[5];
}

static __always_inline __u32 mwan_mix32(__u32 h)
{
	h ^= h >> 16;
	h *= 0x85ebca6bu;
	h ^= h >> 13;
	h *= 0xc2b2ae35u;
	h ^= h >> 16;
	return h;
}

static __always_inline __u32 mwan_hash_addr6(const __u8 addr[16], __u32 seed)
{
	__u32 w0, w1, w2, w3;

	__builtin_memcpy(&w0, &addr[0], 4);
	__builtin_memcpy(&w1, &addr[4], 4);
	__builtin_memcpy(&w2, &addr[8], 4);
	__builtin_memcpy(&w3, &addr[12], 4);
	return mwan_mix32(mwan_mix32(mwan_mix32(mwan_mix32(w0 ^ seed) ^ w1) ^ w2) ^ w3);
}

static __always_inline __u32 mwan_flow_hash_v4(
	const struct veer_packet *pkt,
	const struct veer_ipv4hdr *ip,
	__u32 sticky_mode,
	__u32 seed)
{
	__u32 h = mwan_mix32(ip->saddr ^ seed);

	if (sticky_mode == MWAN_STICKY_SRC_IP)
		return h;

	h = mwan_mix32(h ^ ip->daddr);
	if (sticky_mode == MWAN_STICKY_SRC_DST)
		return h;

	h = mwan_mix32(h ^ (__u32)ip->protocol);
	if (ip->protocol == VEER_IPPROTO_TCP || ip->protocol == VEER_IPPROTO_UDP) {
		struct veer_l4_ports ports = {};

		if (veer_ipv4_l4_ports(pkt, ip, &ports)) {
			__u32 packed = ((__u32)ports.source << 16) | (__u32)ports.dest;
			h = mwan_mix32(h ^ packed);
		}
	}
	return h;
}

static __always_inline __u32 mwan_flow_hash_v6(
	const struct veer_packet *pkt,
	const struct veer_ipv6hdr *ip,
	__u32 sticky_mode,
	__u32 seed)
{
	__u32 h = mwan_hash_addr6(ip->saddr, seed);

	if (sticky_mode == MWAN_STICKY_SRC_IP)
		return h;

	h = mwan_mix32(h ^ mwan_hash_addr6(ip->daddr, 0x9e3779b9u));
	if (sticky_mode == MWAN_STICKY_SRC_DST)
		return h;

	h = mwan_mix32(h ^ (__u32)ip->nexthdr);
	{
		struct veer_l4_ports ports = {};

		if (veer_ipv6_l4_ports(pkt, ip, &ports)) {
			__u32 packed = ((__u32)ports.source << 16) | (__u32)ports.dest;
			h = mwan_mix32(h ^ packed);
		}
	}
	return h;
}

static __always_inline __u32 mwan_ring_lookup(__u16 pool_id, __u32 hash)
{
	__u32 idx;
	__u32 *egress;

	if (pool_id >= MWAN_POOL_COUNT)
		return 0;
	idx = ((__u32)pool_id << 8) | (hash & 0xffu);
	egress = veer_bpf_map_lookup_elem(&mwan_rings, &idx);
	return egress ? *egress : 0;
}

static __always_inline __u32 mwan_resolve_v4(
	const struct mwan_config_v1 *cfg,
	const struct veer_packet *pkt,
	const struct veer_l2_info *l2,
	const struct veer_ipv4hdr *ip,
	__u32 ifindex)
{
	struct mwan_lpm_v4_key lpm = {};
	struct mwan_mac_key_v1 mac_key = {};
	struct mwan_choice_v1 *choice;
	__u16 pool_id;

	/* 1. Destination IPv4 CIDR policy rule (longest prefix match). */
	lpm.prefixlen = 32;
	__builtin_memcpy(lpm.addr, &ip->daddr, 4);
	choice = veer_bpf_map_lookup_elem(&mwan_dst_v4, &lpm);

	/* 2. Source client MAC policy rule. */
	if (!choice) {
		__builtin_memcpy(mac_key.addr, l2->eth->h_source, 6);
		mac_key.pad = 0;
		choice = veer_bpf_map_lookup_elem(&mwan_macs, &mac_key);
	}

	/* 3. Source IPv4 CIDR policy rule (longest prefix match). */
	if (!choice) {
		lpm.prefixlen = 32;
		__builtin_memcpy(lpm.addr, &ip->saddr, 4);
		choice = veer_bpf_map_lookup_elem(&mwan_src_v4, &lpm);
	}

	/* 4. Ingress LAN interface policy rule. */
	if (!choice)
		choice = veer_bpf_map_lookup_elem(&mwan_ifaces, &ifindex);

	if (choice) {
		if (choice->mode == MWAN_CHOICE_DIRECT)
			return 0;
		if (choice->mode == MWAN_CHOICE_EGRESS)
			return choice->egress_id;
		if (choice->mode == MWAN_CHOICE_POOL) {
			__u32 h = mwan_flow_hash_v4(pkt, ip, cfg->sticky_mode, cfg->sticky_seed);
			return mwan_ring_lookup(choice->pool_id, h);
		}
		return 0;
	}

	/* 5. Global active-tier weighted load-balancing ring. */
	pool_id = (__u16)(cfg->default_pool_id & 0x0fu);
	return mwan_ring_lookup(pool_id, mwan_flow_hash_v4(pkt, ip, cfg->sticky_mode, cfg->sticky_seed));
}

static __always_inline __u32 mwan_resolve_v6(
	const struct mwan_config_v1 *cfg,
	const struct veer_packet *pkt,
	const struct veer_l2_info *l2,
	const struct veer_ipv6hdr *ip,
	__u32 ifindex)
{
	struct mwan_lpm_v6_key lpm = {};
	struct mwan_mac_key_v1 mac_key = {};
	struct mwan_choice_v1 *choice;
	__u16 pool_id;

	/* Only steer global unicast destinations (2000::/3); leave ND, link-local and ULA alone. */
	if ((ip->daddr[0] & 0xe0) != 0x20)
		return 0;

	/* 1. Destination IPv6 CIDR policy rule (longest prefix match). */
	lpm.prefixlen = 128;
	__builtin_memcpy(lpm.addr, ip->daddr, 16);
	choice = veer_bpf_map_lookup_elem(&mwan_dst_v6, &lpm);

	/* 2. Source client MAC policy rule. */
	if (!choice) {
		__builtin_memcpy(mac_key.addr, l2->eth->h_source, 6);
		mac_key.pad = 0;
		choice = veer_bpf_map_lookup_elem(&mwan_macs, &mac_key);
	}

	/* 3. Source IPv6 CIDR policy rule (longest prefix match). */
	if (!choice) {
		lpm.prefixlen = 128;
		__builtin_memcpy(lpm.addr, ip->saddr, 16);
		choice = veer_bpf_map_lookup_elem(&mwan_src_v6, &lpm);
	}

	/* 4. Ingress LAN interface policy rule. */
	if (!choice)
		choice = veer_bpf_map_lookup_elem(&mwan_ifaces, &ifindex);

	if (choice) {
		if (choice->mode == MWAN_CHOICE_DIRECT)
			return 0;
		if (choice->mode == MWAN_CHOICE_EGRESS)
			return choice->egress_id;
		if (choice->mode == MWAN_CHOICE_POOL) {
			__u32 h = mwan_flow_hash_v6(pkt, ip, cfg->sticky_mode, cfg->sticky_seed);
			return mwan_ring_lookup(choice->pool_id, h);
		}
		return 0;
	}

	/* 5. Global active-tier weighted load-balancing ring. */
	pool_id = (__u16)(cfg->default_pool_id & 0x0fu);
	return mwan_ring_lookup(pool_id, mwan_flow_hash_v6(pkt, ip, cfg->sticky_mode, cfg->sticky_seed));
}

SEC("tc/veer/pre_forward")
int tc_mwan_steer(struct __sk_buff *skb)
{
	__u32 cfg_key = 0;
	struct mwan_config_v1 *cfg;
	struct veer_packet pkt = {};
	struct veer_l2_info l2 = {};
	struct mwan_port_v1 *port;
	__u32 ifindex = skb->ifindex;
	__u32 egress_id = 0;

	cfg = veer_bpf_map_lookup_elem(&mwan_config, &cfg_key);
	if (!cfg || (cfg->flags & MWAN_FLAG_ENABLED) == 0)
		goto out;

	/* A VLAN's frames pass its parent first; rules are for its interface. */
	if (skb->vlan_present && (skb->vlan_tci & 0x0fff) != 0)
		goto out;
	if (!veer_packet_from_skb(skb, &pkt) || !veer_parse_l2(&pkt, &l2))
		goto out;

	/* On bridge member ports, ignore frames not addressed to the router MAC
	 * so intra-LAN L2 frames switched by the bridge are never steered. */
	port = veer_bpf_map_lookup_elem(&mwan_ports, &ifindex);
	if (port && !mwan_mac_eq(l2.eth->h_dest, port->router_mac))
		goto out;

	if (l2.protocol == VEER_ETH_P_IP) {
		struct veer_ipv4hdr *ip = veer_ipv4_from_l2(&pkt, &l2);
		if (!ip)
			goto out;
		egress_id = mwan_resolve_v4(cfg, &pkt, &l2, ip, ifindex);
	} else if (l2.protocol == VEER_ETH_P_IPV6) {
		struct veer_ipv6hdr *ip6 = veer_ipv6_from_l2(&pkt, &l2);
		if (!ip6)
			goto out;
		egress_id = mwan_resolve_v6(cfg, &pkt, &l2, ip6, ifindex);
		/* Undeclared egress IDs are ignored on IPv6 by Veer Core; drop blackhole here. */
		if (egress_id == MWAN_EGRESS_BLACKHOLE)
			return TC_ACT_SHOT;
	} else {
		goto out;
	}

	if (egress_id > 0 && egress_id <= VEER_POLICY_EGRESS_MAX)
		veer_policy_select_egress(egress_id, 0);

out:
	veer_continue_pre_forward(skb);
	return TC_ACT_UNSPEC;
}

char SEC("license") LICENSE[] = "GPL";
