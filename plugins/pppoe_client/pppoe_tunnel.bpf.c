// SPDX-License-Identifier: GPL-2.0-only
#include "../include/veer_plugin_helpers.h"
#ifdef VEER_KFUNCS
#include "../include/veer_kfuncs.h"
#endif

#ifndef BPF_MAP_TYPE_ARRAY
#define BPF_MAP_TYPE_ARRAY 2
#endif

#ifndef BPF_FUNC_skb_change_tail
#define BPF_FUNC_skb_change_tail 38
#endif

#ifndef BPF_FUNC_skb_change_head
#define BPF_FUNC_skb_change_head 43
#endif

#ifndef BPF_FUNC_skb_vlan_push
#define BPF_FUNC_skb_vlan_push 18
#endif

#ifndef BPF_FUNC_skb_vlan_pop
#define BPF_FUNC_skb_vlan_pop 19
#endif

#ifndef BPF_FUNC_skb_load_bytes
#define BPF_FUNC_skb_load_bytes 26
#endif

#ifndef BPF_FUNC_ringbuf_output
#define BPF_FUNC_ringbuf_output 130
#endif

#ifndef BPF_MAP_TYPE_RINGBUF
#define BPF_MAP_TYPE_RINGBUF 27
#endif

#ifndef BPF_F_ADJ_ROOM_FIXED_GSO
#define BPF_F_ADJ_ROOM_FIXED_GSO (1ULL << 0)
#endif

#ifndef BPF_F_ADJ_ROOM_NO_CSUM_RESET
#define BPF_F_ADJ_ROOM_NO_CSUM_RESET (1ULL << 5)
#endif

#ifndef BPF_F_ADJ_ROOM_DECAP_L3_IPV4
#define BPF_F_ADJ_ROOM_DECAP_L3_IPV4 (1ULL << 7)
#endif

#ifndef BPF_F_ADJ_ROOM_DECAP_L3_IPV6
#define BPF_F_ADJ_ROOM_DECAP_L3_IPV6 (1ULL << 8)
#endif

#ifndef BPF_F_MARK_MANGLED_0
#define BPF_F_MARK_MANGLED_0 (1ULL << 5)
#endif

#ifndef BPF_F_INGRESS
#define BPF_F_INGRESS (1ULL << 0)
#endif

#ifndef PPPOE_DECAP_ADJ_MODE
#define PPPOE_DECAP_ADJ_MODE BPF_ADJ_ROOM_MAC
#endif

#ifndef PPPOE_DECAP_ADJ_BASE_FLAGS
#define PPPOE_DECAP_ADJ_BASE_FLAGS (BPF_F_ADJ_ROOM_FIXED_GSO | BPF_F_ADJ_ROOM_NO_CSUM_RESET)
#endif

#ifndef PPPOE_DECAP_ADJ_L3_FLAGS
#define PPPOE_DECAP_ADJ_L3_FLAGS 1
#endif

#ifndef PPPOE_TUNNEL_DIAG
#define PPPOE_TUNNEL_DIAG 0
#endif

#define ETH_P_IP 0x0800
#define ETH_P_IPV6 0x86dd
#define ETH_P_8021Q 0x8100
#define ETH_P_PPP_SES 0x8864
#define ETH_P_PPP_DISC 0x8863
#define PPPOE_CODE_PADT 0xa7
#define PPP_IP 0x0021
#define PPP_IPV6 0x0057
#define PPP_LCP 0xc021
#define IPPROTO_TCP 6
#define IPPROTO_UDP 17
#define PPPOE_TUNNEL_FLAG_MANUAL_DECAP 0x2
#define PPPOE_ACT_CONTINUE (-2)
#define LCP_TERMINATE_REQUEST 5
#define LCP_TERMINATE_ACK 6
#define LCP_ECHO_REQUEST 9
#define LCP_ECHO_REPLY 10
#define TCP_FLAG_SYN 0x02
#define TCPOPT_EOL 0
#define TCPOPT_NOP 1
#define TCPOPT_MSS 2
#define TCPOPT_MSS_LEN 4

struct ethhdr {
	__u8 h_dest[6];
	__u8 h_source[6];
	__u16 h_proto;
} __attribute__((packed));

struct pppoe_ppp_hdr {
	__u8 ver_type;
	__u8 code;
	__u16 session_id;
	__u16 length;
	__u16 protocol;
} __attribute__((packed));

struct pppoe_disc_hdr {
	__u8 ver_type;
	__u8 code;
	__u16 session_id;
	__u16 length;
} __attribute__((packed));

struct ppp_lcp_echo_hdr {
	__u8 code;
	__u8 identifier;
	__u16 length;
	__u8 magic[4];
} __attribute__((packed));

struct ipv4_min_hdr {
	__u8 ver_ihl;
	__u8 tos;
	__u16 tot_len;
	__u16 id;
	__u16 frag_off;
	__u8 ttl;
	__u8 protocol;
	__u16 check;
	__u32 saddr;
	__u32 daddr;
} __attribute__((packed));

struct ipv6_min_hdr {
	__u32 ver_tc_flow;
	__u16 payload_len;
	__u8 nexthdr;
	__u8 hop_limit;
	__u8 saddr[16];
	__u8 daddr[16];
} __attribute__((packed));

struct tcp_min_hdr {
	__u16 source;
	__u16 dest;
	__u32 seq;
	__u32 ack_seq;
	__u8 doff_res;
	__u8 flags;
	__u16 window;
	__u16 check;
	__u16 urg_ptr;
} __attribute__((packed));

struct udp_min_hdr {
	__u16 source;
	__u16 dest;
	__u16 len;
	__u16 check;
} __attribute__((packed));

struct pppoe_tunnel_config {
	__u32 enabled;
	__u32 local_ifindex;
	__u32 pipeline_ifindex;
	__u32 wan_ifindex;
	__u16 session_id;
	__u16 flags;
	__u16 mss_clamp_v4;
	__u16 mss_clamp_v6;
	__u8 local_src_mac[6];
	__u8 local_dst_mac[6];
	__u8 wan_src_mac[6];
	__u8 wan_dst_mac[6];
	__u8 lcp_magic[4];
};

/* What the AC of the installed session sent, for the control plane to
 * read: it cannot keep a socket open between its timers. Zeroed with each
 * tunnel install. A PADT or Terminate-Request also goes into
 * pppoe_session_end, which wakes the control plane. */
struct pppoe_session_events {
	__u64 control_rx;
	__u64 terminate;
	__u64 padt;
};

#define PPPOE_SESSION_END_PADT 1
#define PPPOE_SESSION_END_TERMINATE 2

/* One pppoe_session_end record: why the session ended. */
struct pppoe_session_end {
	__u32 kind;
	__u32 session_id;
};

struct pppoe_traffic_stats {
	__u64 rx_packets;
	__u64 rx_bytes;
	__u64 tx_packets;
	__u64 tx_bytes;
};

struct ipv4_l4_ctx {
	__u32 src_addr;
	__u32 dst_addr;
	__u16 src_port;
	__u16 dst_port;
	__u8 proto;
	__u8 has_l4_checksum;
	__u16 tot_len;
	int ip_src_off;
	int ip_dst_off;
	int ip_check_off;
	int l4_src_off;
	int l4_dst_off;
	int l4_check_off;
};

static void *(*const bpf_map_lookup_elem)(void *map, const void *key) = (void *)BPF_FUNC_map_lookup_elem;
static int (*const bpf_skb_load_bytes)(struct __sk_buff *skb, __u32 offset, void *to, __u32 len) = (void *)BPF_FUNC_skb_load_bytes;
static int (*const bpf_skb_store_bytes)(struct __sk_buff *skb, __u32 offset, const void *from, __u32 len, __u64 flags) = (void *)BPF_FUNC_skb_store_bytes;
static int (*const bpf_l3_csum_replace)(struct __sk_buff *skb, __u32 offset, __u64 from, __u64 to, __u64 size) = (void *)BPF_FUNC_l3_csum_replace;
static int (*const bpf_l4_csum_replace)(struct __sk_buff *skb, __u32 offset, __u64 from, __u64 to, __u64 flags) = (void *)BPF_FUNC_l4_csum_replace;
static int (*const bpf_redirect)(__u32 ifindex, __u64 flags) = (void *)BPF_FUNC_redirect;
static int (*const bpf_skb_change_tail)(struct __sk_buff *skb, __u32 len, __u64 flags) = (void *)BPF_FUNC_skb_change_tail;
static int (*const bpf_skb_pull_data)(struct __sk_buff *skb, __u32 len) = (void *)BPF_FUNC_skb_pull_data;
static int (*const bpf_skb_vlan_push)(struct __sk_buff *skb, __u16 vlan_proto, __u16 vlan_tci) = (void *)BPF_FUNC_skb_vlan_push;
static int (*const bpf_skb_vlan_pop)(struct __sk_buff *skb) = (void *)BPF_FUNC_skb_vlan_pop;
static int (*const bpf_skb_change_head)(struct __sk_buff *skb, __u32 len, __u64 flags) = (void *)BPF_FUNC_skb_change_head;
static int (*const bpf_skb_adjust_room)(struct __sk_buff *skb, __s32 len_diff, __u32 mode, __u64 flags) = (void *)BPF_FUNC_skb_adjust_room;
static long (*const pppoe_ringbuf_output)(void *ringbuf, void *data, __u64 size, __u64 flags) = (void *)BPF_FUNC_ringbuf_output;

VEER_DECLARE_PROG_CHAIN_V4();

struct bpf_map_def SEC("maps") pppoe_tunnel_config = {
	.type = BPF_MAP_TYPE_ARRAY,
	.key_size = sizeof(__u32),
	.value_size = sizeof(struct pppoe_tunnel_config),
	.max_entries = 1,
};

struct bpf_map_def SEC("maps") pppoe_traffic_stats = {
	.type = BPF_MAP_TYPE_PERCPU_ARRAY,
	.key_size = sizeof(__u32),
	.value_size = sizeof(struct pppoe_traffic_stats),
	.max_entries = 1,
};

struct bpf_map_def SEC("maps") pppoe_session_events = {
	.type = BPF_MAP_TYPE_ARRAY,
	.key_size = sizeof(__u32),
	.value_size = sizeof(struct pppoe_session_events),
	.max_entries = 1,
};

/* 64 KiB: the smallest ring that is a page multiple on 4, 16 and 64 KiB
 * pages; an AC ends a session a few times at most. */
struct bpf_map_def SEC("maps") pppoe_session_end = {
	.type = BPF_MAP_TYPE_RINGBUF,
	.max_entries = 64 * 1024,
};

/* Scratch for clamp_tcp_mss_options, per CPU. */
struct pppoe_mss_scan {
	__u32 l4_off;
	__u32 tcp_hdr_len;
};

struct bpf_map_def SEC("maps") pppoe_mss_scratch = {
	.type = BPF_MAP_TYPE_PERCPU_ARRAY,
	.key_size = sizeof(__u32),
	.value_size = sizeof(struct pppoe_mss_scan),
	.max_entries = 1,
};

struct bpf_map_def SEC("maps") pppoe_tunnel_stats = {
	.type = BPF_MAP_TYPE_ARRAY,
	.key_size = sizeof(__u32),
	.value_size = sizeof(__u64),
	.max_entries = 24,
};

static __always_inline void bump_tunnel_stat(__u32 index)
{
#if PPPOE_TUNNEL_DIAG
	__u64 *value = bpf_map_lookup_elem(&pppoe_tunnel_stats, &index);

	if (value)
		__sync_fetch_and_add(value, 1);
#else
	(void)index;
#endif
}

static __always_inline void set_tunnel_stat(__u32 index, __u64 stat)
{
#if PPPOE_TUNNEL_DIAG
	__u64 *value = bpf_map_lookup_elem(&pppoe_tunnel_stats, &index);

	if (value)
		*value = stat;
#else
	(void)index;
	(void)stat;
#endif
}

static __always_inline void bump_traffic_stats(int receive, __u16 bytes)
{
	__u32 key = 0;
	struct pppoe_traffic_stats *stats = bpf_map_lookup_elem(&pppoe_traffic_stats, &key);

	if (!stats)
		return;
	if (receive) {
		stats->rx_packets += 1;
		stats->rx_bytes += bytes;
	} else {
		stats->tx_packets += 1;
		stats->tx_bytes += bytes;
	}
}

static __always_inline __u16 bswap16(__u16 value)
{
	return (value << 8) | (value >> 8);
}

static __always_inline __u16 htons16(__u16 value)
{
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
	return bswap16(value);
#else
	return value;
#endif
}

static __always_inline __u16 ntohs16(__u16 value)
{
	return htons16(value);
}

static __always_inline __u32 bswap32(__u32 value)
{
	return ((value & 0x000000ffU) << 24) |
		((value & 0x0000ff00U) << 8) |
		((value & 0x00ff0000U) >> 8) |
		((value & 0xff000000U) >> 24);
}

static __always_inline __u32 htonl32(__u32 value)
{
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
	return bswap32(value);
#else
	return value;
#endif
}

static __always_inline int store_eth(struct __sk_buff *skb, const __u8 *dst, const __u8 *src, __u16 proto)
{
	void *data = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;
	struct ethhdr *eth = data;

	if ((void *)(eth + 1) > data_end)
		return -1;
	__builtin_memcpy(eth->h_dest, dst, 6);
	__builtin_memcpy(eth->h_source, src, 6);
	eth->h_proto = htons16(proto);
	return 0;
}

static __always_inline int mac_addr_eq(const __u8 *a, const __u8 *b)
{
	__u32 a32;
	__u32 b32;
	__u16 a16;
	__u16 b16;

	__builtin_memcpy(&a32, a, sizeof(a32));
	__builtin_memcpy(&b32, b, sizeof(b32));
	__builtin_memcpy(&a16, a + sizeof(a32), sizeof(a16));
	__builtin_memcpy(&b16, b + sizeof(b32), sizeof(b16));
	return a32 == b32 && a16 == b16;
}

static __always_inline int store_pppoe_hdr(struct __sk_buff *skb, const struct pppoe_ppp_hdr *hdr)
{
	void *data = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;
	struct pppoe_ppp_hdr *packet_hdr = data + 14;

	if ((void *)(packet_hdr + 1) > data_end)
		return -1;
	*packet_hdr = *hdr;
	return 0;
}

static __always_inline int parse_ipv4_l4(struct __sk_buff *skb, struct ipv4_l4_ctx *ctx)
{
	void *data = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;
	struct ethhdr *eth = data;
	struct ipv4_min_hdr *iph;
	void *l4;
	const int l3_off = 14;
	const int l4_off = 34;

	if (!ctx)
		return -1;
	if ((void *)(eth + 1) > data_end || eth->h_proto != htons16(ETH_P_IP))
		return -1;
	iph = data + l3_off;
	if ((void *)(iph + 1) > data_end || iph->ver_ihl != 0x45)
		return -1;
	if ((ntohs16(iph->frag_off) & 0x3fff) != 0)
		return -1;
	ctx->proto = iph->protocol;
	if (ctx->proto != IPPROTO_TCP && ctx->proto != IPPROTO_UDP)
		return -1;
	ctx->tot_len = iph->tot_len;
	ctx->src_addr = iph->saddr;
	ctx->dst_addr = iph->daddr;
	ctx->ip_src_off = l3_off + 12;
	ctx->ip_dst_off = l3_off + 16;
	ctx->ip_check_off = l3_off + 10;
	ctx->l4_src_off = l4_off;
	ctx->l4_dst_off = l4_off + 2;
	ctx->l4_check_off = l4_off + (ctx->proto == IPPROTO_TCP ? 16 : 6);
	ctx->has_l4_checksum = 1;

	l4 = data + l4_off;
	if (ctx->proto == IPPROTO_TCP) {
		struct tcp_min_hdr *tcph = l4;

		if ((void *)(tcph + 1) > data_end)
			return -1;
		ctx->src_port = ntohs16(tcph->source);
		ctx->dst_port = ntohs16(tcph->dest);
		return 0;
	}
	if (ctx->proto == IPPROTO_UDP) {
		struct udp_min_hdr *udph = l4;

		if ((void *)(udph + 1) > data_end)
			return -1;
		ctx->src_port = ntohs16(udph->source);
		ctx->dst_port = ntohs16(udph->dest);
		ctx->has_l4_checksum = udph->check != 0;
	}
	return 0;
}

static __always_inline int update_l4_addr_checksum(struct __sk_buff *skb, const struct ipv4_l4_ctx *ctx, __u32 old_addr, __u32 new_addr)
{
	__u64 flags;

	if (!ctx->has_l4_checksum)
		return 0;
	flags = BPF_F_PSEUDO_HDR | sizeof(__u32);
	if (ctx->proto == IPPROTO_UDP)
		flags |= BPF_F_MARK_MANGLED_0;
	return bpf_l4_csum_replace(skb, ctx->l4_check_off, old_addr, new_addr, flags);
}

static __always_inline int update_l4_port_checksum(struct __sk_buff *skb, const struct ipv4_l4_ctx *ctx, __u16 old_port, __u16 new_port)
{
	__u64 flags = sizeof(__u16);

	if (!ctx->has_l4_checksum)
		return 0;
	if (ctx->proto == IPPROTO_UDP)
		flags |= BPF_F_MARK_MANGLED_0;
	return bpf_l4_csum_replace(skb, ctx->l4_check_off, htons16(old_port), htons16(new_port), flags);
}

static __always_inline int rewrite_ipv4_src(struct __sk_buff *skb, const struct ipv4_l4_ctx *ctx, __u32 new_addr_host, __u16 new_port_host)
{
	__u32 new_addr = htonl32(new_addr_host);
	__u16 new_port = htons16(new_port_host);

	if (ctx->src_addr != new_addr) {
		if (bpf_l3_csum_replace(skb, ctx->ip_check_off, ctx->src_addr, new_addr, sizeof(new_addr)) < 0)
			return -1;
		if (update_l4_addr_checksum(skb, ctx, ctx->src_addr, new_addr) < 0)
			return -1;
		if (bpf_skb_store_bytes(skb, ctx->ip_src_off, &new_addr, sizeof(new_addr), 0) < 0)
			return -1;
	}
	if (ctx->src_port != new_port_host) {
		if (update_l4_port_checksum(skb, ctx, ctx->src_port, new_port_host) < 0)
			return -1;
		if (bpf_skb_store_bytes(skb, ctx->l4_src_off, &new_port, sizeof(new_port), 0) < 0)
			return -1;
	}
	return 0;
}

static __always_inline int rewrite_ipv4_dst(struct __sk_buff *skb, const struct ipv4_l4_ctx *ctx, __u32 new_addr_host, __u16 new_port_host)
{
	__u32 new_addr = htonl32(new_addr_host);
	__u16 new_port = htons16(new_port_host);

	if (ctx->dst_addr != new_addr) {
		if (bpf_l3_csum_replace(skb, ctx->ip_check_off, ctx->dst_addr, new_addr, sizeof(new_addr)) < 0)
			return -1;
		if (update_l4_addr_checksum(skb, ctx, ctx->dst_addr, new_addr) < 0)
			return -1;
		if (bpf_skb_store_bytes(skb, ctx->ip_dst_off, &new_addr, sizeof(new_addr), 0) < 0)
			return -1;
	}
	if (ctx->dst_port != new_port_host) {
		if (update_l4_port_checksum(skb, ctx, ctx->dst_port, new_port_host) < 0)
			return -1;
		if (bpf_skb_store_bytes(skb, ctx->l4_dst_off, &new_port, sizeof(new_port), 0) < 0)
			return -1;
	}
	return 0;
}

// Inlined: tc_tunnel continues the hook chain with a tail call, and a program
// that tail-calls may not make BPF-to-BPF calls on kernels whose JIT cannot
// mix the two (arm64 before 6.0): the verifier would refuse the whole object.
//
// It used to be a global function because the verifier checks one of those
// once, with arguments it knows nothing about. Inlined, it would see the
// option offsets as the constants of each caller, follow every NOP/option
// sequence separately and run past a million instructions. The offsets go
// through pppoe_mss_scratch first, which hides their values the same way; only
// SYN segments with options get here.
static __always_inline int clamp_tcp_mss_options(struct __sk_buff *skb, __u16 clamp, int l4_off, int tcp_hdr_len)
{
	__u32 key = 0;
	struct pppoe_mss_scan *scan = bpf_map_lookup_elem(&pppoe_mss_scratch, &key);
	int opt_off;

	if (!scan)
		return 0;
	scan->l4_off = (__u32)l4_off;
	scan->tcp_hdr_len = (__u32)tcp_hdr_len;
	l4_off = (int)*(volatile __u32 *)&scan->l4_off;
	tcp_hdr_len = (int)*(volatile __u32 *)&scan->tcp_hdr_len;
	if (l4_off < 14 || l4_off > 65535 || tcp_hdr_len <= (int)sizeof(struct tcp_min_hdr) || tcp_hdr_len > 60)
		return 0;
	opt_off = l4_off + (int)sizeof(struct tcp_min_hdr);
#pragma clang loop unroll(disable)
	for (int i = 0; i < 40; i++) {
		__u8 kind = 0, len = 0;
		__u16 old_mss_be = 0, new_mss_be;
		if (opt_off >= l4_off + tcp_hdr_len)
			break;
		if (bpf_skb_load_bytes(skb, opt_off, &kind, sizeof(kind)) < 0)
			return -1;
		if (kind == TCPOPT_EOL)
			break;
		if (kind == TCPOPT_NOP) {
			opt_off++;
			continue;
		}
		if (opt_off + 1 >= l4_off + tcp_hdr_len)
			break;
		if (bpf_skb_load_bytes(skb, opt_off + 1, &len, sizeof(len)) < 0)
			return -1;
		if (len < 2 || opt_off + len > l4_off + tcp_hdr_len)
			break;
		if (kind == TCPOPT_MSS && len == TCPOPT_MSS_LEN) {
			if (bpf_skb_load_bytes(skb, opt_off + 2, &old_mss_be, sizeof(old_mss_be)) < 0)
				return -1;
			if (ntohs16(old_mss_be) > clamp) {
				new_mss_be = htons16(clamp);
				if (bpf_l4_csum_replace(skb, l4_off + 16, old_mss_be, new_mss_be, sizeof(new_mss_be)) < 0)
					return -1;
				if (bpf_skb_store_bytes(skb, opt_off + 2, &new_mss_be, sizeof(new_mss_be), 0) < 0)
					return -1;
			}
			break;
		}
		opt_off += len;
	}
	return 0;
}

static __always_inline int clamp_tcp_mss_v4(struct __sk_buff *skb, __u16 clamp)
{
	void *data = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;
	struct ethhdr *eth = data;
	struct ipv4_min_hdr *linear_iph;
	struct tcp_min_hdr *linear_tcph;
	struct ipv4_min_hdr iph = {};
	struct tcp_min_hdr tcph = {};
	int l3_off = 14;
	int l4_off = 34;
	int tcp_hdr_len;

	if (!clamp)
		return 0;
	if ((void *)(eth + 1) <= data_end) {
		if (eth->h_proto != htons16(ETH_P_IP))
			return 0;
		linear_iph = data + l3_off;
		if ((void *)(linear_iph + 1) <= data_end) {
			if (linear_iph->ver_ihl != 0x45 || linear_iph->protocol != IPPROTO_TCP)
				return 0;
			if ((ntohs16(linear_iph->frag_off) & 0x3fff) != 0)
				return 0;
			linear_tcph = data + l4_off;
			if ((void *)(linear_tcph + 1) <= data_end) {
				if ((linear_tcph->flags & TCP_FLAG_SYN) == 0)
					return 0;
				tcp_hdr_len = ((int)(linear_tcph->doff_res >> 4)) << 2;
				goto scan_options;
			}
		}
	}
	if (bpf_skb_load_bytes(skb, l3_off, &iph, sizeof(iph)) < 0)
		return 0;
	if (iph.ver_ihl != 0x45 || iph.protocol != IPPROTO_TCP)
		return 0;
	if ((ntohs16(iph.frag_off) & 0x3fff) != 0)
		return 0;
	if (bpf_skb_load_bytes(skb, l4_off, &tcph, sizeof(tcph)) < 0)
		return 0;
	if ((tcph.flags & TCP_FLAG_SYN) == 0)
		return 0;
	tcp_hdr_len = ((int)(tcph.doff_res >> 4)) << 2;

scan_options:
	return clamp_tcp_mss_options(skb, clamp, l4_off, tcp_hdr_len);
}

static __always_inline int clamp_tcp_mss_v6(struct __sk_buff *skb, __u16 clamp)
{
	void *data = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;
	struct ipv6_min_hdr *linear_ip = data + 14;
	struct tcp_min_hdr *linear_tcp = (void *)(linear_ip + 1);
	struct ipv6_min_hdr ip = {};
	struct tcp_min_hdr tcp = {};
	int l4_off = 14 + sizeof(ip);
	__u32 packet_end;
	__u8 protocol;
	if (!clamp)
		return 0;
	// Established TCP traffic needs no helper calls or option parsing.
	if ((void *)(linear_ip + 1) <= data_end && linear_ip->nexthdr == IPPROTO_TCP &&
	    (void *)(linear_tcp + 1) <= data_end && !(linear_tcp->flags & TCP_FLAG_SYN))
		return 0;
	if (bpf_skb_load_bytes(skb, 14, &ip, sizeof(ip)) < 0)
		return 0;
	if ((htonl32(ip.ver_tc_flow) >> 28) != 6)
		return 0;
	packet_end = l4_off + (__u32)ntohs16(ip.payload_len);
	if (packet_end > skb->len)
		return 0;
	protocol = ip.nexthdr;
#pragma clang loop unroll(disable)
	for (int i = 0; i < VEER_MAX_IPV6_EXTENSION_HEADERS; i++) {
		__u8 ext[2];
		if (protocol == IPPROTO_TCP)
			break;
		// Fragmented and authenticated traffic must not be rewritten here.
		if (protocol != VEER_IPPROTO_HOPOPTS && protocol != VEER_IPPROTO_ROUTING && protocol != VEER_IPPROTO_DSTOPTS)
			return 0;
		if ((__u32)l4_off + 2 > packet_end || bpf_skb_load_bytes(skb, l4_off, ext, sizeof(ext)) < 0)
			return 0;
		l4_off += ((__u32)ext[1] + 1) * 8;
		if ((__u32)l4_off > packet_end)
			return 0;
		protocol = ext[0];
	}
	if (protocol != IPPROTO_TCP || (__u32)l4_off + sizeof(tcp) > packet_end)
		return 0;
	if (bpf_skb_load_bytes(skb, l4_off, &tcp, sizeof(tcp)) < 0 || !(tcp.flags & TCP_FLAG_SYN))
		return 0;
	int header_len = ((int)(tcp.doff_res >> 4)) << 2;
	if ((__u32)l4_off + header_len > packet_end)
		return 0;
	return clamp_tcp_mss_options(skb, clamp, l4_off, header_len);
}

static __always_inline int l3_packet_info(struct __sk_buff *skb, __u16 *length, __u16 *ppp_proto)
{
	void *data = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;
	struct ethhdr *eth = data;
	__u16 eth_proto;

	if (!length || !ppp_proto)
		return -1;
	if ((void *)(eth + 1) > data_end)
		return 0;
	eth_proto = ntohs16(eth->h_proto);
	if (eth_proto == ETH_P_IP) {
		struct ipv4_min_hdr *iph = data + 14;

		if ((void *)(iph + 1) > data_end)
			return -1;
		*length = ntohs16(iph->tot_len);
		*ppp_proto = PPP_IP;
		return 1;
	}
	if (eth_proto == ETH_P_IPV6) {
		struct ipv6_min_hdr *ip6h = data + 14;

		if ((void *)(ip6h + 1) > data_end)
			return -1;
		*length = ntohs16(ip6h->payload_len) + 40;
		*ppp_proto = PPP_IPV6;
		return 1;
	}
	return 0;
}

static __always_inline void copy_pppoe_payload_8(void *dst, const void *src)
{
	// skb packet data has NET_IP_ALIGN headroom. Offsets 14 and 22 plus
	// multiples of 8 are four-byte aligned; explicit word accesses avoid
	// clang lowering an unaligned memcpy into sixteen byte instructions.
	*(__u32 *)dst = *(const __u32 *)src;
	*(__u32 *)(dst + 4) = *(const __u32 *)(src + 4);
}

// Inlined for the same reason as clamp_tcp_mss_options.
static __always_inline int compact_pppoe_payload_to_l3(struct __sk_buff *skb, __u16 l3_len)
{
	void *data = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;
	__u32 copied = 0;
	__u32 new_len = 14 + (__u32)l3_len;

	if (l3_len > 1492)
		return -1;
	if (data + 22 + l3_len > data_end || data + 14 + l3_len > data_end) {
		if (bpf_skb_pull_data(skb, 22 + (__u32)l3_len) < 0) {
			bump_tunnel_stat(12);
			return -1;
		}
		data = (void *)(long)skb->data;
		data_end = (void *)(long)skb->data_end;
		if (data + 22 + l3_len > data_end || data + 14 + l3_len > data_end) {
			bump_tunnel_stat(13);
			return -1;
		}
	}
#pragma clang loop unroll(disable)
	for (int i = 0; i < 24; i++) {
		void *src = data + 22 + copied;
		void *dst = data + 14 + copied;

		if (copied + 64 > l3_len)
			break;
		if (src + 64 > data_end || dst + 64 > data_end) {
			bump_tunnel_stat(13);
			return -1;
		}
		copy_pppoe_payload_8(dst, src);
		copy_pppoe_payload_8(dst + 8, src + 8);
		copy_pppoe_payload_8(dst + 16, src + 16);
		copy_pppoe_payload_8(dst + 24, src + 24);
		copy_pppoe_payload_8(dst + 32, src + 32);
		copy_pppoe_payload_8(dst + 40, src + 40);
		copy_pppoe_payload_8(dst + 48, src + 48);
		copy_pppoe_payload_8(dst + 56, src + 56);
		copied += 64;
	}
#pragma clang loop unroll(disable)
	for (int i = 0; i < 7; i++) {
		void *src = data + 22 + copied;
		void *dst = data + 14 + copied;

		if (copied + 8 > l3_len)
			break;
		if (src + 8 > data_end || dst + 8 > data_end) {
			bump_tunnel_stat(13);
			return -1;
		}
		copy_pppoe_payload_8(dst, src);
		copied += 8;
	}
	if (copied < l3_len) {
#pragma clang loop unroll(full)
		for (int j = 0; j < 7; j++) {
			void *src = data + 22 + copied;
			void *dst = data + 14 + copied;

			if (copied >= l3_len)
				break;
			if (src + 1 > data_end || dst + 1 > data_end) {
				bump_tunnel_stat(13);
				return -1;
			}
			*(__u8 *)dst = *(__u8 *)src;
			copied++;
		}
	}
	if (copied != l3_len) {
		bump_tunnel_stat(14);
		return -1;
	}
	if (bpf_skb_change_tail(skb, new_len, 0) < 0) {
		bump_tunnel_stat(15);
		return -1;
	}
	return 0;
}

/*
 * Linux 7.2 and later merge the TCP frames of a PPPoE session on receive
 * (PPPoE GRO, where the kernel's own pppoe code is present), as every kernel
 * does for plain IP. Up to 64 KiB of payload then sit behind one header, in
 * page fragments, and the checksum and segment fields of the packet name
 * places in its buffer: the header has to go without moving what follows it.
 * The VLAN helpers do that, four bytes at a time. So the EtherType and the
 * PPPoE header become two VLAN tags and the EtherType of the payload, and
 * four pops remove them. The helper only pops a packet that the kernel
 * already knows as tagged, and this one is still PPPoE to it: the two pushes
 * before put one tag next to the packet and one into it.
 */
static __always_inline int strip_merged_pppoe_header(struct __sk_buff *skb, __u16 eth_proto)
{
	__u16 tags[5] = { htons16(ETH_P_8021Q), 0, htons16(ETH_P_8021Q), 0, htons16(eth_proto) };

	if (bpf_skb_store_bytes(skb, 12, tags, sizeof(tags), 0) < 0)
		return -1;
	if (bpf_skb_vlan_push(skb, htons16(ETH_P_8021Q), 0) < 0 ||
		bpf_skb_vlan_push(skb, htons16(ETH_P_8021Q), 0) < 0)
		return -1;
	if (bpf_skb_vlan_pop(skb) < 0 || bpf_skb_vlan_pop(skb) < 0 ||
		bpf_skb_vlan_pop(skb) < 0 || bpf_skb_vlan_pop(skb) < 0)
		return -1;
	return skb->protocol == htons16(eth_proto) ? 0 : -1;
}

static __always_inline int skb_matches_ifindex(struct __sk_buff *skb, __u32 ifindex)
{
	return skb->ifindex == ifindex;
}

static __always_inline int encap_known_l3_to_pppoe(struct __sk_buff *skb, struct pppoe_tunnel_config *cfg, __u16 l3_len, __u16 ppp_proto)
{
	struct pppoe_ppp_hdr hdr = {};
	int act;

#ifdef VEER_KFUNCS
	struct veer_handoff_v1 handoff = {
		.output = cfg->wan_ifindex, .mtu = 1492, .session = cfg->session_id,
		.operation = VEER_PPPOE_ENCAP,
	};
	__builtin_memcpy(handoff.source, cfg->wan_src_mac, 6);
	__builtin_memcpy(handoff.destination, cfg->wan_dst_mac, 6);
	if (!veer_skb_handoff_v1(skb, &handoff)) {
		bump_tunnel_stat(20);
		bump_traffic_stats(0, skb->len > 14 ? skb->len - 14 : 0);
		return veer_tc_consumed();
	} else bump_tunnel_stat(21);
	return TC_ACT_SHOT;
#else
	if (l3_len > 1492)
	{
		bump_tunnel_stat(22);
		return TC_ACT_UNSPEC;
	}

	/*
	 * The packet keeps its protocol (IPv4 or IPv6), and whoever handles the
	 * frame from here on reads that header where the network header points:
	 * the queue of the port (cake's classes, flows, hosts and ACK filter,
	 * the flow hash of fq_codel and fq) and some drivers. This helper leaves
	 * it on the IP packet and only makes the Ethernet header 8 bytes longer.
	 * bpf_skb_adjust_room would move it onto the PPPoE header.
	 */
	if (bpf_skb_change_head(skb, sizeof(hdr), 0) < 0) {
		bump_tunnel_stat(17);
		return TC_ACT_SHOT;
	}

	hdr.ver_type = 0x11;
	hdr.code = 0;
	hdr.session_id = htons16(cfg->session_id);
	hdr.length = htons16(l3_len + 2);
	hdr.protocol = htons16(ppp_proto);
	if (store_pppoe_hdr(skb, &hdr) < 0) {
		bump_tunnel_stat(18);
		return TC_ACT_SHOT;
	}
	if (store_eth(skb, cfg->wan_dst_mac, cfg->wan_src_mac, ETH_P_PPP_SES) < 0) {
		bump_tunnel_stat(19);
		return TC_ACT_SHOT;
	}

	act = bpf_redirect(cfg->wan_ifindex, 0);
	if (act == TC_ACT_REDIRECT) {
		bump_tunnel_stat(20);
		bump_traffic_stats(0, l3_len);
	} else {
		bump_tunnel_stat(21);
	}
	return act == TC_ACT_REDIRECT ? act : TC_ACT_SHOT;
#endif
}

static __always_inline int encap_l3_to_pppoe(struct __sk_buff *skb, struct pppoe_tunnel_config *cfg)
{
	__u16 l3_len = 0;
	__u16 ppp_proto = 0;
	int info;

	info = l3_packet_info(skb, &l3_len, &ppp_proto);
	if (info == 0)
		return TC_ACT_UNSPEC;
	if (info < 0) {
		bump_tunnel_stat(16);
		return TC_ACT_SHOT;
	}
	if (ppp_proto == PPP_IP && clamp_tcp_mss_v4(skb, cfg->mss_clamp_v4) < 0)
		return TC_ACT_SHOT;
	if (ppp_proto == PPP_IPV6 && clamp_tcp_mss_v6(skb, cfg->mss_clamp_v6) < 0)
		return TC_ACT_SHOT;
	return encap_known_l3_to_pppoe(skb, cfg, l3_len, ppp_proto);
}

static __always_inline int reply_lcp_echo_request(struct __sk_buff *skb, struct pppoe_tunnel_config *cfg,
	const struct pppoe_ppp_hdr *hdr)
{
	void *data = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;
	struct ppp_lcp_echo_hdr *lcp = data + 14 + sizeof(*hdr);
	__u8 reply_code = LCP_ECHO_REPLY;
	__u16 ppp_len = ntohs16(hdr->length);
	__u16 lcp_len;
	int act;

	if (hdr->protocol != htons16(PPP_LCP))
		return TC_ACT_UNSPEC;
	if ((void *)(lcp + 1) > data_end || ppp_len < 2 + sizeof(*lcp))
		return TC_ACT_UNSPEC;
	lcp_len = ntohs16(lcp->length);
	if (lcp->code != LCP_ECHO_REQUEST || lcp_len < sizeof(*lcp) || lcp_len > ppp_len - 2)
		return TC_ACT_UNSPEC;
	if (bpf_skb_store_bytes(skb, 14 + sizeof(*hdr), &reply_code, sizeof(reply_code), 0) < 0)
		return TC_ACT_SHOT;
	if (bpf_skb_store_bytes(skb, 14 + sizeof(*hdr) + 4, cfg->lcp_magic, sizeof(cfg->lcp_magic), 0) < 0)
		return TC_ACT_SHOT;
	if (store_eth(skb, cfg->wan_dst_mac, cfg->wan_src_mac, ETH_P_PPP_SES) < 0)
		return TC_ACT_SHOT;

	act = bpf_redirect(cfg->wan_ifindex, 0);
	return act == TC_ACT_REDIRECT ? act : TC_ACT_SHOT;
}

static __always_inline struct pppoe_session_events *session_events(void)
{
	__u32 key = 0;

	return bpf_map_lookup_elem(&pppoe_session_events, &key);
}

/* Wakes the control plane after the count went up. A full ring loses the
 * wake, not the count, which the control plane still reads. */
static __always_inline void note_session_end(__u32 kind, __u16 session_id)
{
	struct pppoe_session_end end = { .kind = kind, .session_id = session_id };

	pppoe_ringbuf_output(&pppoe_session_end, &end, sizeof(end), 0);
}

/* Counts a PADT that ends this session and comes from its AC; the frame
 * goes on to the stack. A PADT for another session or from another sender
 * is not counted. */
static __always_inline void note_pppoe_padt(struct __sk_buff *skb, struct pppoe_tunnel_config *cfg, const struct ethhdr *eth)
{
	struct pppoe_disc_hdr hdr = {};
	struct pppoe_session_events *events;

	if (!mac_addr_eq(eth->h_dest, cfg->wan_src_mac) || !mac_addr_eq(eth->h_source, cfg->wan_dst_mac))
		return;
	if (bpf_skb_load_bytes(skb, 14, &hdr, sizeof(hdr)) < 0)
		return;
	if (hdr.ver_type != 0x11 || hdr.code != PPPOE_CODE_PADT || ntohs16(hdr.session_id) != cfg->session_id)
		return;
	events = session_events();
	if (!events)
		return;
	__sync_fetch_and_add(&events->padt, 1);
	note_session_end(PPPOE_SESSION_END_PADT, cfg->session_id);
}

/* LCP of this session from its AC. Echo-Requests are answered here, as is
 * a Terminate-Request (RFC 1661: with a Terminate-Ack, the request turned
 * around), which the control plane picks up from the count to redial. */
static __always_inline int handle_lcp_from_ac(struct __sk_buff *skb, struct pppoe_tunnel_config *cfg,
	const struct pppoe_ppp_hdr *hdr)
{
	struct pppoe_session_events *events = session_events();
	__u8 code = 0;
	__u8 ack = LCP_TERMINATE_ACK;
	int act;

	if (events)
		__sync_fetch_and_add(&events->control_rx, 1);
	if (bpf_skb_load_bytes(skb, 14 + sizeof(*hdr), &code, sizeof(code)) < 0)
		return TC_ACT_UNSPEC;
	if (code == LCP_ECHO_REQUEST)
		return reply_lcp_echo_request(skb, cfg, hdr);
	if (code != LCP_TERMINATE_REQUEST)
		return TC_ACT_UNSPEC;
	if (events) {
		__sync_fetch_and_add(&events->terminate, 1);
		note_session_end(PPPOE_SESSION_END_TERMINATE, cfg->session_id);
	}
	if (bpf_skb_store_bytes(skb, 14 + sizeof(*hdr), &ack, sizeof(ack), 0) < 0)
		return TC_ACT_SHOT;
	if (store_eth(skb, cfg->wan_dst_mac, cfg->wan_src_mac, ETH_P_PPP_SES) < 0)
		return TC_ACT_SHOT;
	act = bpf_redirect(cfg->wan_ifindex, 0);
	return act == TC_ACT_REDIRECT ? act : TC_ACT_SHOT;
}

static __always_inline int pppoe_dhcpv6_to_client(struct __sk_buff *skb, __u16 l3_len)
{
	struct {
		struct ipv6_min_hdr ip;
		struct udp_min_hdr udp;
	} packet = {};
	__u16 payload_len, udp_len;

	if (l3_len < sizeof(packet) ||
		bpf_skb_load_bytes(skb, 22, &packet, sizeof(packet)) < 0)
		return 0;
	if (((__u8 *)&packet.ip)[0] >> 4 != 6 || packet.ip.nexthdr != IPPROTO_UDP)
		return 0;
	/* The PPP client uses a link-local source. Do not divert downstream
	 * global-address traffic merely because it happens to use these ports. */
	if (!((packet.ip.daddr[0] == 0xfe && (packet.ip.daddr[1] & 0xc0) == 0x80) ||
		(packet.ip.daddr[0] == 0xff && packet.ip.daddr[1] == 0x02)))
		return 0;
	payload_len = ntohs16(packet.ip.payload_len);
	udp_len = ntohs16(packet.udp.len);
	return payload_len >= sizeof(packet.udp) && payload_len <= l3_len - sizeof(packet.ip) &&
		udp_len >= sizeof(packet.udp) && udp_len <= payload_len &&
		packet.udp.source == htons16(547) && packet.udp.dest == htons16(546);
}

static __always_inline int decap_pppoe_to_l3(struct __sk_buff *skb, struct pppoe_tunnel_config *cfg)
{
	void *data = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;
	struct ethhdr *eth = data;
	struct pppoe_ppp_hdr *packet_hdr;
	__u16 ppp_len;
	__u32 l3_len;
	__u16 eth_proto = 0;
	int merged;
	__u64 adjust_flags = PPPOE_DECAP_ADJ_BASE_FLAGS;
	struct pppoe_ppp_hdr hdr = {};
	int act;
	int ret;

	if ((void *)(eth + 1) > data_end)
		return TC_ACT_UNSPEC;
	if (eth->h_proto == htons16(ETH_P_PPP_DISC)) {
		note_pppoe_padt(skb, cfg, eth);
		return TC_ACT_UNSPEC;
	}
	if (eth->h_proto != htons16(ETH_P_PPP_SES))
		return TC_ACT_UNSPEC;
	if (!mac_addr_eq(eth->h_dest, cfg->wan_src_mac) ||
		!mac_addr_eq(eth->h_source, cfg->wan_dst_mac))
		return TC_ACT_UNSPEC;
	bump_tunnel_stat(3);
	packet_hdr = data + 14;
	/* Virtio and zero-copy receive paths may keep the PPP header in frags. */
	if ((void *)(packet_hdr + 1) > data_end) {
		if (bpf_skb_load_bytes(skb, 14, &hdr, sizeof(hdr)) < 0)
			return TC_ACT_SHOT;
	} else {
		hdr = *packet_hdr;
	}
	if (hdr.ver_type != 0x11 || hdr.code != 0 || ntohs16(hdr.session_id) != cfg->session_id)
		return TC_ACT_UNSPEC;
	bump_tunnel_stat(4);
	if (hdr.protocol == htons16(PPP_LCP))
		return handle_lcp_from_ac(skb, cfg, &hdr);
	if (hdr.protocol == htons16(PPP_IP)) {
		eth_proto = ETH_P_IP;
#if PPPOE_DECAP_ADJ_L3_FLAGS
		adjust_flags |= BPF_F_ADJ_ROOM_DECAP_L3_IPV4;
#endif
	} else if (hdr.protocol == htons16(PPP_IPV6)) {
		eth_proto = ETH_P_IPV6;
#if PPPOE_DECAP_ADJ_L3_FLAGS
		adjust_flags |= BPF_F_ADJ_ROOM_DECAP_L3_IPV6;
#endif
	} else {
		/* IPCP, IPv6CP and other control from the AC: the link is alive. */
		struct pppoe_session_events *events = session_events();

		if (events)
			__sync_fetch_and_add(&events->control_rx, 1);
		return TC_ACT_UNSPEC;
	}
	ppp_len = ntohs16(hdr.length);
	merged = skb->gso_size != 0;
	if (merged) {
		/* The packet tells its size: the field stops at 65535. */
		if (skb->len <= 22)
			return TC_ACT_UNSPEC;
		l3_len = skb->len - 22;
	} else {
		if (ppp_len < 2 || ppp_len > 1494)
			return TC_ACT_UNSPEC;
		l3_len = ppp_len - 2;
	}
	/* Protocol-bound AF_PACKET sockets run after TC ingress. Keep DHCPv6
	 * replies framed on the WAN so lease renewal remains reachable after
	 * installing either tunnel path; tcpdump's ETH_P_ALL tap alone is not proof. */
	if (!merged && eth_proto == ETH_P_IPV6 && pppoe_dhcpv6_to_client(skb, l3_len))
		return TC_ACT_UNSPEC;

#ifdef VEER_KFUNCS
	struct veer_handoff_v1 handoff = {
		.output = cfg->local_ifindex, .mtu = 1492, .session = cfg->session_id,
		.operation = VEER_PPPOE_DECAP,
		.mss_v4 = cfg->mss_clamp_v4, .mss_v6 = cfg->mss_clamp_v6,
	};
	__builtin_memcpy(handoff.source, cfg->local_src_mac, 6);
	__builtin_memcpy(handoff.destination, cfg->local_dst_mac, 6);
	if (!veer_skb_handoff_v1(skb, &handoff)) {
		bump_tunnel_stat(7); bump_traffic_stats(1, l3_len);
		/* Not a drop: the drop counters and the drop watch leave it out. */
		return veer_tc_consumed();
	}
	bump_tunnel_stat(8);
	return TC_ACT_SHOT;
#else
	if (merged) {
		if (strip_merged_pppoe_header(skb, eth_proto) < 0) {
			bump_tunnel_stat(11);
			return TC_ACT_SHOT;
		}
		bump_tunnel_stat(10);
	/* The helper rejects PPP session skb protocols before removing MAC room. */
	} else if ((cfg->flags & PPPOE_TUNNEL_FLAG_MANUAL_DECAP) != 0 ||
		(skb->protocol != htons16(ETH_P_IP) && skb->protocol != htons16(ETH_P_IPV6))) {
		if (compact_pppoe_payload_to_l3(skb, l3_len) < 0) {
			bump_tunnel_stat(11);
			return TC_ACT_SHOT;
		}
		bump_tunnel_stat(10);
	} else {
		ret = bpf_skb_adjust_room(skb, -(__s32)sizeof(hdr), PPPOE_DECAP_ADJ_MODE, adjust_flags);
		if (ret < 0) {
			bump_tunnel_stat(5);
			set_tunnel_stat(9, (__u64)(-ret));
			if (compact_pppoe_payload_to_l3(skb, l3_len) < 0) {
				bump_tunnel_stat(11);
				return TC_ACT_SHOT;
			}
			bump_tunnel_stat(10);
		}
	}
	if (store_eth(skb, cfg->local_dst_mac, cfg->local_src_mac, eth_proto) < 0) {
		bump_tunnel_stat(6);
		return TC_ACT_SHOT;
	}
	if (eth_proto == ETH_P_IP && clamp_tcp_mss_v4(skb, cfg->mss_clamp_v4) < 0)
		return TC_ACT_SHOT;
	if (eth_proto == ETH_P_IPV6 && clamp_tcp_mss_v6(skb, cfg->mss_clamp_v6) < 0)
		return TC_ACT_SHOT;

	act = bpf_redirect(cfg->local_ifindex, BPF_F_INGRESS);
	if (act == TC_ACT_REDIRECT) {
		bump_tunnel_stat(7);
		bump_traffic_stats(1, l3_len);
	} else {
		bump_tunnel_stat(8);
	}
	return act == TC_ACT_REDIRECT ? act : TC_ACT_SHOT;
#endif
}

SEC("tc/veer/pre_forward")
int tc_tunnel(struct __sk_buff *skb)
{
	__u32 key = 0;
	struct pppoe_tunnel_config *cfg = bpf_map_lookup_elem(&pppoe_tunnel_config, &key);
	int act;

	if (!cfg || !cfg->enabled)
		goto next;
	if (skb_matches_ifindex(skb, cfg->pipeline_ifindex)) {
		bump_tunnel_stat(1);
		act = encap_l3_to_pppoe(skb, cfg);
		if (act != TC_ACT_UNSPEC)
			return act;
	} else if (skb_matches_ifindex(skb, cfg->wan_ifindex)) {
		bump_tunnel_stat(2);
		act = decap_pppoe_to_l3(skb, cfg);
		if (act == PPPOE_ACT_CONTINUE)
			goto next;
		if (act != TC_ACT_UNSPEC)
			return act;
	}

next:
	veer_continue_pre_forward(skb);
	return TC_ACT_UNSPEC;
}

char __license[] SEC("license") = "GPL";
