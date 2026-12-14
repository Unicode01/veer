/*
 * Multi-WAN policy routing and weighted load-balancing classifier
 * (dataplane.policy.v1, flow_cache: "new_flows").
 *
 * Attached at tc/veer/pre_forward on steered LAN interfaces (or expanded
 * bridge member ports) with flow_cache = "new_flows" and policy = ["egress"].
 * Because no reply hook or accounting policy is declared, Veer Core keeps the
 * TC flow_cache enabled for established connections; this program runs on new
 * flows (and flows evicted after failover/policy change).
 *
 * Rule lookup precedence (IPv4):
 *   1. Destination IPv4 CIDR  (mwan_dst_v4, longest prefix match)
 *   2. Source client MAC      (mwan_macs)
 *   3. Source IPv4 CIDR       (mwan_src_v4, longest prefix match)
 *   4. Ingress interface      (mwan_ifaces)
 *   5. Global default pool    (mwan_rings[default_pool_id * 256 + (hash & 255)])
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
	.max_entries = 64,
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

struct bpf_map_def SEC("maps") mwan_ifaces = {
	.type = BPF_MAP_TYPE_HASH,
	.key_size = sizeof(__u32),
	.value_size = sizeof(struct mwan_choice_v1),
	.max_entries = 64,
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

static __always_inline __u32 mwan_flow_hash(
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

SEC("tc/veer/pre_forward")
int tc_mwan_steer(struct __sk_buff *skb)
{
	__u32 cfg_key = 0;
	struct mwan_config_v1 *cfg;
	struct veer_packet pkt = {};
	struct veer_l2_info l2 = {};
	struct veer_ipv4hdr *ip;
	struct mwan_port_v1 *port;
	struct mwan_choice_v1 *choice;
	struct mwan_lpm_v4_key lpm = {};
	struct mwan_mac_key_v1 mac_key = {};
	__u32 ifindex = skb->ifindex;
	__u32 egress_id = 0;
	__u16 pool_id;

	cfg = veer_bpf_map_lookup_elem(&mwan_config, &cfg_key);
	if (!cfg || (cfg->flags & MWAN_FLAG_ENABLED) == 0)
		goto out;

	if (!veer_packet_from_skb(skb, &pkt) || !veer_parse_l2(&pkt, &l2))
		goto out;

	/* On bridge member ports, ignore frames not addressed to the router MAC
	 * so intra-LAN L2 frames switched by the bridge are never steered. */
	port = veer_bpf_map_lookup_elem(&mwan_ports, &ifindex);
	if (port && !mwan_mac_eq(l2.eth->h_dest, port->router_mac))
		goto out;

	/* Veer egress_target_plans currently supports IPv4 egress routing. */
	ip = veer_ipv4_from_l2(&pkt, &l2);
	if (!ip)
		goto out;

	/* 1. Destination IPv4 CIDR policy rule (longest prefix match). */
	lpm.prefixlen = 32;
	__builtin_memcpy(lpm.addr, &ip->daddr, 4);
	choice = veer_bpf_map_lookup_elem(&mwan_dst_v4, &lpm);

	/* 2. Source client MAC policy rule. */
	if (!choice) {
		__builtin_memcpy(mac_key.addr, l2.eth->h_source, 6);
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
		if (choice->mode == MWAN_CHOICE_DIRECT) {
			goto out;
		} else if (choice->mode == MWAN_CHOICE_EGRESS) {
			egress_id = choice->egress_id;
		} else if (choice->mode == MWAN_CHOICE_POOL) {
			__u32 h = mwan_flow_hash(&pkt, ip, cfg->sticky_mode, cfg->sticky_seed);
			egress_id = mwan_ring_lookup(choice->pool_id, h);
		}
	} else {
		/* 5. Global active-tier weighted load-balancing ring. */
		__u32 h = mwan_flow_hash(&pkt, ip, cfg->sticky_mode, cfg->sticky_seed);
		pool_id = (__u16)(cfg->default_pool_id & 0x0fu);
		egress_id = mwan_ring_lookup(pool_id, h);
	}

	if (egress_id > 0 && egress_id <= VEER_POLICY_EGRESS_MAX)
		veer_policy_select_egress(egress_id, 0);

out:
	veer_continue_pre_forward(skb);
	return TC_ACT_UNSPEC;
}

char SEC("license") LICENSE[] = "GPL";
