#include "include/veer_plugin_helpers.h"

/* One counter per CPU for IPv4 (0), IPv6 (1) and everything else (2). */
struct bpf_map_def SEC("maps") packets = {
	.type = BPF_MAP_TYPE_PERCPU_ARRAY,
	.key_size = sizeof(__u32),
	.value_size = sizeof(__u64),
	.max_entries = 3,
};

VEER_DECLARE_XDP_PROG_CHAIN();

static __always_inline void count(__u32 index, __u64 number)
{
	__u64 *value = veer_bpf_map_lookup_elem(&packets, &index);

	if (value)
		*value += number;
}

SEC("xdp/veer/count")
int count_xdp(struct xdp_md *xdp)
{
	struct veer_packet pkt = {};
	struct veer_l2_info l2 = {};
	__u32 index = 2;

	if (veer_packet_from_xdp(xdp, &pkt) && veer_parse_l2(&pkt, &l2)) {
		if (l2.protocol == VEER_ETH_P_IP)
			index = 0;
		else if (l2.protocol == VEER_ETH_P_IPV6)
			index = 1;
	}
	count(index, 1);
	/* On to the next hook. Returns only when there is none. */
	veer_xdp_continue(xdp);
	return VEER_XDP_PASS;
}

/* The same for interfaces whose driver has no XDP. No tail call here:
 * TC_ACT_UNSPEC passes the packet on, TC_ACT_SHOT drops it. PPP, WireGuard
 * and tun have no Ethernet header, which veer_packet_family knows, and one
 * skb can stand for many packets. */
SEC("tc/veer/count")
int count_tc(struct __sk_buff *skb)
{
	int family = veer_packet_family(skb);
	__u32 index = 2;

	if (family == VEER_PACKET_FAMILY_IPV4)
		index = 0;
	else if (family == VEER_PACKET_FAMILY_IPV6)
		index = 1;
	count(index, skb->gso_segs ? skb->gso_segs : 1);
	return TC_ACT_UNSPEC;
}

char __license[] SEC("license") = "GPL";
