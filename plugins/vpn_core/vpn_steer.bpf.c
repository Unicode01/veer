#include "../include/veer_plugin_helpers.h"

/*
 * VPN steering (dataplane.policy.v1). tc_steer runs at pre_forward on the LAN
 * interfaces the steering plan names: it classifies the packet by source MAC,
 * then source prefix, then ingress interface, and writes the chosen VPN exit's
 * egress target ID and the rule's accounting group into the shared policy
 * record. Veer Core applies the choice to IPv4 packets that match an Egress
 * NAT. IPv6 cannot change exits, so a steered client's public IPv6 is dropped
 * here unless its rule allows it. tc_steer_reply runs at post_reply on the
 * VPN boundaries and counts replies in the group the forward direction
 * learned for the LAN client.
 *
 * A bridge with ports is steered at its ports, where Veer Core takes the
 * bridge's Egress NAT: steer_ports gives each such port the bridge's MAC, and
 * only frames addressed to the router are steered there, never those the
 * bridge switches between two LAN devices.
 *
 * The control plane writes every map. Empty maps steer nothing.
 */

#ifndef BPF_MAP_TYPE_HASH
#define BPF_MAP_TYPE_HASH 1
#endif
#ifndef BPF_MAP_TYPE_LRU_HASH
#define BPF_MAP_TYPE_LRU_HASH 9
#endif
#ifndef BPF_MAP_TYPE_LPM_TRIE
#define BPF_MAP_TYPE_LPM_TRIE 11
#endif
#ifndef BPF_F_NO_PREALLOC
#define BPF_F_NO_PREALLOC 1
#endif
#ifndef BPF_FUNC_map_update_elem
#define BPF_FUNC_map_update_elem 2
#endif

static long (*const steer_map_update)(void *map, const void *key, const void *value, __u64 flags) = (void *)BPF_FUNC_map_update_elem;

#define STEER_F_DIRECT 0x1
#define STEER_F_BLOCK_V6 0x2

struct steer_choice {
	__u32 egress_id;
	__u32 group;
	__u32 flags;
	__u32 reserved;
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

/* Port ifindex of a steered bridge -> the bridge's MAC. */
struct bpf_map_def SEC("maps") steer_ports = {
	.type = BPF_MAP_TYPE_HASH,
	.key_size = sizeof(__u32),
	.value_size = sizeof(struct steer_port),
	.max_entries = 256,
};

struct bpf_map_def SEC("maps") steer_bypass_v4 = {
	.type = BPF_MAP_TYPE_LPM_TRIE,
	.key_size = sizeof(struct steer_v4_key),
	.value_size = sizeof(__u32),
	.max_entries = 64,
	.map_flags = BPF_F_NO_PREALLOC,
};

struct bpf_map_def SEC("maps") steer_bypass_v6 = {
	.type = BPF_MAP_TYPE_LPM_TRIE,
	.key_size = sizeof(struct steer_v6_key),
	.value_size = sizeof(__u32),
	.max_entries = 64,
	.map_flags = BPF_F_NO_PREALLOC,
};

/* LAN client IPv4 (host order, as tc_plugin_ctx_v4.client_addr) ->
 * accounting group, learned forward. */
struct bpf_map_def SEC("maps") steer_clients = {
	.type = BPF_MAP_TYPE_LRU_HASH,
	.key_size = sizeof(__u32),
	.value_size = sizeof(__u32),
	.max_entries = 4096,
};

/* Entry 0: the generation the control plane last wrote. A reloaded object
 * reads 0, which tells the control plane to write the maps again. */
struct bpf_map_def SEC("maps") steer_config = {
	.type = BPF_MAP_TYPE_ARRAY,
	.key_size = sizeof(__u32),
	.value_size = sizeof(__u64),
	.max_entries = 1,
};

VEER_DECLARE_PROG_CHAIN_V4();
/* The host wants both context maps from an object with a context hook. */
VEER_DECLARE_PLUGIN_CONTEXTS();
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

static __always_inline void steer_v4(struct __sk_buff *skb, const struct veer_packet *pkt, const struct veer_l2_info *l2)
{
	struct steer_v4_key key = {};
	struct steer_choice *choice;
	struct veer_ipv4hdr *ip;
	__u32 ifindex = skb->ifindex;
	__u32 client;
	__u32 *known;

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
		choice = veer_bpf_map_lookup_elem(&steer_ifaces, &ifindex);
	if (!choice || (choice->flags & STEER_F_DIRECT) || !choice->egress_id)
		return;
	key.prefixlen = 32;
	__builtin_memcpy(key.addr, &ip->daddr, 4);
	if (veer_bpf_map_lookup_elem(&steer_bypass_v4, &key))
		return;
	veer_policy_select_egress(choice->egress_id, 0);
	if (!choice->group)
		return;
	veer_policy_account(choice->group);
	client = __builtin_bswap32(ip->saddr);
	known = veer_bpf_map_lookup_elem(&steer_clients, &client);
	if (!known || *known != choice->group) {
		__u32 group = choice->group;

		steer_map_update(&steer_clients, &client, &group, 0);
	}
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
	/* Only global unicast (2000::/3) can leave by the default uplink. */
	if ((ip->daddr[0] & 0xe0) != 0x20)
		return 0;
	choice = steer_by_mac(l2);
	if (!choice) {
		key.prefixlen = 128;
		__builtin_memcpy(key.addr, ip->saddr, 16);
		choice = veer_bpf_map_lookup_elem(&steer_src_v6, &key);
	}
	if (!choice)
		choice = veer_bpf_map_lookup_elem(&steer_ifaces, &ifindex);
	if (!choice || (choice->flags & STEER_F_DIRECT) || !(choice->flags & STEER_F_BLOCK_V6))
		return 0;
	key.prefixlen = 128;
	__builtin_memcpy(key.addr, ip->daddr, 16);
	if (veer_bpf_map_lookup_elem(&steer_bypass_v6, &key))
		return 0;
	return 1;
}

SEC("tc/veer/pre_forward")
int tc_steer(struct __sk_buff *skb)
{
	struct veer_packet pkt = {};
	struct veer_l2_info l2 = {};

	if (veer_packet_from_skb(skb, &pkt) && veer_parse_l2(&pkt, &l2) && steer_to_router(skb, &l2)) {
		if (l2.protocol == VEER_ETH_P_IP)
			steer_v4(skb, &pkt, &l2);
		else if (l2.protocol == VEER_ETH_P_IPV6 && steer_v6(skb, &pkt, &l2))
			return TC_ACT_SHOT;
	}
	veer_continue_pre_forward(skb);
	return TC_ACT_UNSPEC;
}

SEC("tc/veer/post_reply")
int tc_steer_reply(struct __sk_buff *skb)
{
	struct tc_plugin_ctx_v4 *ctx = veer_lookup_plugin_ctx_v4_for_skb(skb);

	if (ctx && ctx->have_flow) {
		__u32 client = ctx->client_addr;
		__u32 *group = veer_bpf_map_lookup_elem(&steer_clients, &client);

		if (group && *group)
			veer_policy_account(*group);
	}
	veer_continue_post_reply(skb);
	return TC_ACT_UNSPEC;
}

char SEC("license") LICENSE[] = "GPL";
