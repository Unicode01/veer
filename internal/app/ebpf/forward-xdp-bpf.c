// SPDX-License-Identifier: GPL-2.0-only
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/if_vlan.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/socket.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <stddef.h>

#include "include/bpf_endian.h"
#include "include/bpf_helpers.h"
#include "include/forward_addr_helpers.h"
#include "include/forward_flow_time.h"

#define ICMP_ECHOREPLY 0
#define ICMP_ECHO 8

struct icmp_echo_hdr {
	__be16 id;
	__be16 sequence;
};

struct icmphdr {
	__u8 type;
	__u8 code;
	__sum16 checksum;
	union {
		struct icmp_echo_hdr echo;
		__u32 word;
	} un;
};

#ifndef AF_INET
#define AF_INET 2
#endif

#ifndef AF_INET6
#define AF_INET6 10
#endif

struct ipv6hdr {
	__be32 ver_tc_flow;
	__be16 payload_len;
	__u8 nexthdr;
	__u8 hop_limit;
	__u8 saddr[16];
	__u8 daddr[16];
};

struct rule_key_v4 {
	__u32 ifindex;
	__u32 dst_addr;
	__u16 dst_port;
	__u8 proto;
	__u8 pad;
};

struct rule_value_v4 {
	__u32 rule_id;
	__u32 backend_addr;
	__u16 backend_port;
	__u16 flags;
	__u32 out_ifindex;
	__u32 nat_addr;
	__u8 src_mac[ETH_ALEN];
	__u8 dst_mac[ETH_ALEN];
	__u64 revision;
};

struct flow_key_v4 {
	__u32 ifindex;
	__u32 src_addr;
	__u32 dst_addr;
	__u16 src_port;
	__u16 dst_port;
	__u8 proto;
	__u8 pad[3];
};

struct flow_value_v4 {
	__u32 rule_id;
	__u32 front_addr;
	__u32 client_addr;
	__u32 nat_addr;
	__u32 in_ifindex;
	__u16 front_port;
	__u16 client_port;
	__u16 nat_port;
	__u16 flags;
	__u8 front_mac[ETH_ALEN];
	__u8 client_mac[ETH_ALEN];
	__u64 last_seen_ns;
	__u64 front_close_seen_ns;
	__u64 rule_revision;
	__u64 session_id;
};

struct nat_port_key_v4 {
	__u32 ifindex;
	__u32 nat_addr;
	__u16 nat_port;
	__u8 proto;
	__u8 pad;
};

struct nat_port_value_v4 {
	__u32 rule_id;
	/* FORWARD_NAT_PORT_*, as in forward-tc-bpf.c. */
	__u32 mode;
	__u64 session_id;
};

/* A mapping on a shared NAT port; see forward-tc-bpf.c. */
struct nat_peer_key_v4 {
	struct nat_port_key_v4 port;
	__u32 peer_addr;
	__u16 peer_port;
	__u8 pad[2];
};

struct nat_peer_value {
	__u32 rule_id;
	__u32 pad;
	__u64 session_id;
};

struct rule_key_v6 {
	__u32 ifindex;
	__u8 dst_addr[16];
	__u16 dst_port;
	__u8 proto;
	__u8 pad;
};

struct rule_value_v6 {
	__u32 rule_id;
	__u8 backend_addr[16];
	__u16 backend_port;
	__u16 flags;
	__u32 out_ifindex;
	__u8 nat_addr[16];
	__u8 src_mac[ETH_ALEN];
	__u8 dst_mac[ETH_ALEN];
	__u64 revision;
};

struct flow_key_v6 {
	__u32 ifindex;
	__u8 src_addr[16];
	__u8 dst_addr[16];
	__u16 src_port;
	__u16 dst_port;
	__u8 proto;
	__u8 pad[3];
};

struct flow_value_v6 {
	__u32 rule_id;
	__u8 front_addr[16];
	__u8 client_addr[16];
	__u8 nat_addr[16];
	__u32 in_ifindex;
	__u16 front_port;
	__u16 client_port;
	__u16 nat_port;
	__u16 flags;
	__u8 front_mac[ETH_ALEN];
	__u8 client_mac[ETH_ALEN];
	__u32 pad;
	__u64 last_seen_ns;
	__u64 front_close_seen_ns;
	__u64 rule_revision;
	__u64 session_id;
};

struct nat_port_key_v6 {
	__u32 ifindex;
	__u8 nat_addr[16];
	__u16 nat_port;
	__u8 proto;
	__u8 pad;
};

struct nat_port_value_v6 {
	__u32 rule_id;
	__u32 mode;
	__u64 session_id;
};

struct nat_peer_key_v6 {
	struct nat_port_key_v6 port;
	__u8 peer_addr[16];
	__u16 peer_port;
	__u8 pad[2];
};

union flow_nat_key_v4 {
	struct flow_key_v4 flow;
	struct nat_port_key_v4 nat;
	struct nat_peer_key_v4 peer;
};

union flow_nat_key_v6 {
	struct flow_key_v6 flow;
	struct nat_port_key_v6 nat;
	struct nat_peer_key_v6 peer;
};

struct rule_stats_value_v4 {
	__u64 total_conns;
	__u64 tcp_active_conns;
	__u64 udp_nat_entries;
	__u64 icmp_nat_entries;
	__u64 bytes_in;
	__u64 bytes_out;
};

struct kernel_diag_value_v4 {
	__u64 fib_non_success;
	__u64 redirect_neigh_used;
	__u64 redirect_drop;
	__u64 nat_reserve_fail;
	__u64 nat_self_heal_insert;
	__u64 flow_update_fail;
	__u64 nat_update_fail;
	__u64 rewrite_fail;
	__u64 nat_probe_round2_used;
	__u64 nat_probe_round3_used;
	__u64 reply_flow_recreated;
	__u64 tcp_close_delete;
	__u64 xdp_v4_transparent_enter;
	__u64 xdp_v4_fullnat_forward_enter;
	__u64 xdp_v4_fullnat_reply_enter;
	__u64 xdp_redirect_invoked;
	__u64 xdp_v4_transparent_reply_flow_hit;
	__u64 xdp_v4_transparent_forward_rule_hit;
	__u64 xdp_v4_transparent_no_match_pass;
	__u64 xdp_v4_transparent_reply_closing_handled;
	/* Too big for the uplink with DF: left to the stack's ICMP fragmentation needed. */
	__u64 pmtu_to_stack;
	/* Too big for the uplink and not DF: cannot be fragmented after the NAT. */
	__u64 oversize_drop;
	/* Later fragments translated like their datagram's first fragment. */
	__u64 fragment_forwarded;
	/* Packets sent from a flow entry's fast-path record (the flow cache). */
	__u64 flow_cache_hit;
	/* New flow records and NAT reservations that failed for lack of memory (count_map_alloc_fail). */
	__u64 map_alloc_fail;
};

struct kernel_occupancy_value_v4 {
	__s64 flow_entries;
	__s64 nat_entries;
	__u32 flow_capacity;
	__u32 nat_capacity;
	__u32 pad;
};

struct kernel_nat_config_value_v4 {
	__u32 port_min;
	__u32 port_max;
	__u32 pad0;
	__u32 pad1;
};

struct nat_probe_window_v4 {
	__u32 port_min;
	__u32 port_range;
	__u32 start;
	__u32 stride;
};

struct local_mac_value {
	__u8 mac[ETH_ALEN];
	__u8 pad[2];
};

struct redirect_target_v4 {
	__u32 ifindex;
	__u32 src_addr;
	__u32 dst_addr;
	__u16 src_port;
	__u16 dst_port;
};

struct redirect_target_v6 {
	__u32 ifindex;
	__u8 src_addr[16];
	__u8 dst_addr[16];
	__u16 src_port;
	__u16 dst_port;
};

#define FORWARD_VLAN_ID_MASK 0x0fff

struct forward_vlan_hdr {
	__be16 h_vlan_TCI;
	__be16 h_vlan_encapsulated_proto;
};

/*
 * Settings veer fixes when it loads the programs. They live in .rodata: veer
 * writes them before loading (CollectionSpec.Variables) and the loader then
 * freezes the map read-only, so the verifier reads each one as a constant. It
 * walks only the branches a setting selects and removes the others before the
 * program is JIT-compiled, so a feature that is off costs what leaving it out
 * of the build did, and one object serves every combination. The reads must
 * stay volatile, or clang folds in the default.
 */
volatile const __u32 forward_load_traffic_stats = 0;
#define FORWARD_TRAFFIC_STATS_ON (forward_load_traffic_stats != 0)

struct packet_ctx {
	__u32 src_addr;
	__u32 dst_addr;
	__u8 proto;
	__u8 has_l4_checksum;
	__u8 closing;
	__u8 tcp_flags;
	__u8 tos;
	__u8 rule_wildcard_addr;
	__u16 src_port;
	__u16 dst_port;
	__u16 tot_len;
	__u16 l3_off;
	__u16 l4_off;
	/* Set only while traffic stats are on. */
	__u16 payload_len;
	/* Of TCP. */
	__u8 l4_hdr_len;
};

struct packet_ctx_v6 {
	__u8 src_addr[16];
	__u8 dst_addr[16];
	__u8 proto;
	__u8 has_l4_checksum;
	__u8 closing;
	__u8 tcp_flags;
	__u8 rule_wildcard_addr;
	__u16 src_port;
	__u16 dst_port;
	__u16 tot_len;
	__u16 l3_off;
	__u16 l4_off;
	/* Set only while traffic stats are on. */
	__u16 payload_len;
};

struct xdp_dispatch_ctx_v4 {
	struct packet_ctx ctx;
	struct flow_key_v4 flow_key;
	struct flow_value_v4 flow_value;
	struct rule_value_v4 rule_value;
	__u32 in_ifindex;
	__u8 flow_bank;
	__u8 have_flow;
	__u8 have_rule;
	__u8 pad0;
};

struct xdp_dispatch_ctx_v6 {
	struct packet_ctx_v6 ctx;
	struct flow_key_v6 flow_key;
	struct flow_value_v6 flow_value;
	struct rule_value_v6 rule_value;
	__u32 in_ifindex;
	__u8 flow_bank;
	__u8 have_flow;
	__u8 have_rule;
	__u8 pad0;
};

#define FORWARD_IPV4_FRAG_MASK 0x3fff
#define FORWARD_FLOW_FLAG_FRONT_CLOSING 0x1
#define FORWARD_FLOW_FLAG_REPLY_SEEN 0x2
#define FORWARD_FLOW_FLAG_FULL_NAT 0x4
#define FORWARD_FLOW_FLAG_FRONT_ENTRY 0x8
#define FORWARD_FLOW_FLAG_EGRESS_NAT 0x10
#define FORWARD_FLOW_FLAG_COUNTED 0x20
#define FORWARD_FLOW_FLAG_TRAFFIC_STATS 0x40
#define FORWARD_FLOW_FLAG_FULL_CONE 0x80
#define FORWARD_FLOW_FLAG_REPLY_CLOSING 0x100
/* The flow holds its NAT port shared; see forward-tc-bpf.c. */
#define FORWARD_FLOW_FLAG_NAT_PEER 0x200
/* See forward-tc-bpf.c. */
#define FORWARD_FLOW_FLAG_HALF_OPEN 0x400
/* With HALF_OPEN: a reset of the server's has passed (tcp_flow_answered). */
#define FORWARD_FLOW_FLAG_REPLY_RESET 0x800
#define FORWARD_RULE_FLAG_FULL_NAT 0x1
#define FORWARD_RULE_FLAG_BRIDGE_L2 0x2
#define FORWARD_RULE_FLAG_BRIDGE_INGRESS_L2 0x4
#define FORWARD_RULE_FLAG_TRAFFIC_STATS 0x8
#define FORWARD_RULE_FLAG_PREPARED_L2 0x10
#define FORWARD_RULE_FLAG_EGRESS_NAT 0x20
#define FORWARD_RULE_FLAG_FULL_CONE 0x40
#define FORWARD_TCP_FLOW_REFRESH_NS (30ULL * 1000000000ULL)
#define FORWARD_UDP_FLOW_REFRESH_NS (1ULL * 1000000000ULL)
#define FORWARD_ICMP_FLOW_IDLE_NS (30ULL * 1000000000ULL)
#define FORWARD_UDP_FLOW_IDLE_NS (300ULL * 1000000000ULL)
#define FORWARD_DATAGRAM_FLOW_IDLE_NS(proto) ((proto) == IPPROTO_ICMP ? FORWARD_ICMP_FLOW_IDLE_NS : FORWARD_UDP_FLOW_IDLE_NS)
#define FORWARD_NAT_PORT_MIN 20000U
#define FORWARD_NAT_PORT_MAX 65535U
#define FORWARD_NAT_PORT_RANGE (FORWARD_NAT_PORT_MAX - FORWARD_NAT_PORT_MIN + 1U)
#define FORWARD_NAT_PORT_PROBE_ATTEMPTS 32
#if FORWARD_NAT_PORT_PROBE_ATTEMPTS != 32
#error FORWARD_NAT_PORT_PROBE_ATTEMPTS requires updating manual unroll sites
#endif
/* nat_port_value_v4.mode; see forward-tc-bpf.c. */
#define FORWARD_NAT_PORT_EXCLUSIVE 0
#define FORWARD_NAT_PORT_SHARED 1
#define FORWARD_NAT_PORT_DRAINING 2
/*
 * Window attempts of a shared reservation (reserve_nat_peer) and the ports
 * outside the window it tries next (forward_common.h,
 * reserve_nat_peer_outside): together the 32 attempts it had before the
 * ports outside, which the verifier on 5.15 pays for by the length of the
 * whole chain.
 */
#define FORWARD_NAT_PEER_PROBE_ATTEMPTS 24
#define FORWARD_NAT_PEER_OUTSIDE_PROBE 8
#if FORWARD_NAT_PEER_PROBE_ATTEMPTS != 24
#error FORWARD_NAT_PEER_PROBE_ATTEMPTS requires updating its unroll site
#endif
#define FORWARD_UNROLL_24(M) \
	M(0);  M(1);  M(2);  M(3);  M(4);  M(5);  M(6);  M(7); \
	M(8);  M(9);  M(10); M(11); M(12); M(13); M(14); M(15); \
	M(16); M(17); M(18); M(19); M(20); M(21); M(22); M(23)
#define FORWARD_UNROLL_32(M) \
	M(0);  M(1);  M(2);  M(3);  M(4);  M(5);  M(6);  M(7); \
	M(8);  M(9);  M(10); M(11); M(12); M(13); M(14); M(15); \
	M(16); M(17); M(18); M(19); M(20); M(21); M(22); M(23); \
	M(24); M(25); M(26); M(27); M(28); M(29); M(30); M(31)
#define FORWARD_CSUM_MANGLED_0 ((__sum16)0xffff)
#define FORWARD_FULLNAT_STATE_CREATED_FRONT 0x1
#define FORWARD_FULLNAT_STATE_CREATED_REPLY 0x2
#define FORWARD_FULLNAT_STATE_NEW_SESSION 0x4
#define FORWARD_FULLNAT_STATE_COUNT_UDP_NOW 0x8
#define FORWARD_FULLNAT_STATE_FLOW_BANK_OLD 0x10
#define FORWARD_TCP_FLAG_FIN 0x01
#define FORWARD_TCP_FLAG_SYN 0x02
#define FORWARD_TCP_FLAG_RST 0x04
#define FORWARD_TCP_FLAG_ACK 0x10

#define FORWARD_XDP_FLOW_BANK_ACTIVE 0
#define FORWARD_XDP_FLOW_BANK_OLD 1
#define FORWARD_XDP_FLOW_MIGRATION_V4_OLD 0x1
#define FORWARD_XDP_FLOW_MIGRATION_V6_OLD 0x2

/*
 * veer sets the rule flag only while traffic stats are on. Every test starts
 * with the load-time setting so that, when it is off, the verifier drops the
 * counting code behind it.
 */
#define FORWARD_RULE_TRAFFIC_ENABLED(rule) \
	(FORWARD_TRAFFIC_STATS_ON && ((rule)->flags & FORWARD_RULE_FLAG_TRAFFIC_STATS) != 0)
#define FORWARD_FLOW_TRAFFIC_ENABLED(flow) \
	(FORWARD_TRAFFIC_STATS_ON && ((flow)->flags & FORWARD_FLOW_FLAG_TRAFFIC_STATS) != 0)
#define FORWARD_SET_PAYLOAD_LEN(ctx, value) \
	do { \
		if (FORWARD_TRAFFIC_STATS_ON) \
			(ctx)->payload_len = (__u16)(value); \
	} while (0)
/* The payload after hdr bytes of a packet of total bytes, or 0. */
#define FORWARD_SET_PAYLOAD_AFTER(ctx, total, hdr) \
	do { \
		if (FORWARD_TRAFFIC_STATS_ON) \
			(ctx)->payload_len = (total) > (hdr) ? (__u16)((total) - (hdr)) : 0; \
	} while (0)
#define FORWARD_GET_PAYLOAD_LEN(ctx) ((__u64)(ctx)->payload_len)

struct bpf_map_def SEC("maps") rules_v4 = {
	.type = BPF_MAP_TYPE_HASH,
	.key_size = sizeof(struct rule_key_v4),
	.value_size = sizeof(struct rule_value_v4),
	.max_entries = 16384,
};

/*
 * XDP flow state is pruned explicitly from userspace during steady-state and
 * hot-restart draining. Plain HASH avoids LRU single-entry evictions that can
 * break full-NAT front/reply pairs and old-bank drain guarantees.
 */
struct bpf_map_def SEC("maps") flows_v4 = {
	.type = BPF_MAP_TYPE_HASH,
	.key_size = sizeof(struct flow_key_v4),
	.value_size = sizeof(struct flow_value_v4),
	.max_entries = 131072,
};

struct bpf_map_def SEC("maps") flows_old_v4 = {
	.type = BPF_MAP_TYPE_HASH,
	.key_size = sizeof(struct flow_key_v4),
	.value_size = sizeof(struct flow_value_v4),
	.max_entries = 131072,
};

struct bpf_map_def SEC("maps") nat_ports_v4 = {
	.type = BPF_MAP_TYPE_HASH,
	.key_size = sizeof(struct nat_port_key_v4),
	.value_size = sizeof(struct nat_port_value_v4),
	.max_entries = 131072,
};

struct bpf_map_def SEC("maps") nat_ports_old_v4 = {
	.type = BPF_MAP_TYPE_HASH,
	.key_size = sizeof(struct nat_port_key_v4),
	.value_size = sizeof(struct nat_port_value_v4),
	.max_entries = 131072,
};

/* The mappings on shared ports, banked like nat_ports_v4. */
struct bpf_map_def SEC("maps") nat_peers_v4 = {
	.type = BPF_MAP_TYPE_HASH,
	.key_size = sizeof(struct nat_peer_key_v4),
	.value_size = sizeof(struct nat_peer_value),
	.max_entries = 131072,
};

struct bpf_map_def SEC("maps") nat_peers_old_v4 = {
	.type = BPF_MAP_TYPE_HASH,
	.key_size = sizeof(struct nat_peer_key_v4),
	.value_size = sizeof(struct nat_peer_value),
	.max_entries = 131072,
};

/* Where shared reservations of both families start probing (forward_common.h). */
struct bpf_map_def SEC("maps") nat_port_cursor = {
	.type = BPF_MAP_TYPE_ARRAY,
	.key_size = sizeof(__u32),
	.value_size = sizeof(__u64),
	.max_entries = 1,
};

/* The ports shared reservations took lately, for SYNs sent again (forward_common.h). */
struct bpf_map_def SEC("maps") nat_port_retry = {
	.type = BPF_MAP_TYPE_LRU_HASH,
	.key_size = sizeof(__u32),
	.value_size = sizeof(__u32),
	.max_entries = 8192,
};

struct bpf_map_def SEC("maps") rules_v6 = {
	.type = BPF_MAP_TYPE_HASH,
	.key_size = sizeof(struct rule_key_v6),
	.value_size = sizeof(struct rule_value_v6),
	.max_entries = 16384,
};

struct bpf_map_def SEC("maps") flows_v6 = {
	.type = BPF_MAP_TYPE_HASH,
	.key_size = sizeof(struct flow_key_v6),
	.value_size = sizeof(struct flow_value_v6),
	.max_entries = 131072,
};

struct bpf_map_def SEC("maps") flows_old_v6 = {
	.type = BPF_MAP_TYPE_HASH,
	.key_size = sizeof(struct flow_key_v6),
	.value_size = sizeof(struct flow_value_v6),
	.max_entries = 131072,
};

struct bpf_map_def SEC("maps") nat_ports_v6 = {
	.type = BPF_MAP_TYPE_HASH,
	.key_size = sizeof(struct nat_port_key_v6),
	.value_size = sizeof(struct nat_port_value_v6),
	.max_entries = 131072,
};

struct bpf_map_def SEC("maps") nat_ports_old_v6 = {
	.type = BPF_MAP_TYPE_HASH,
	.key_size = sizeof(struct nat_port_key_v6),
	.value_size = sizeof(struct nat_port_value_v6),
	.max_entries = 131072,
};

struct bpf_map_def SEC("maps") nat_peers_v6 = {
	.type = BPF_MAP_TYPE_HASH,
	.key_size = sizeof(struct nat_peer_key_v6),
	.value_size = sizeof(struct nat_peer_value),
	.max_entries = 131072,
};

struct bpf_map_def SEC("maps") nat_peers_old_v6 = {
	.type = BPF_MAP_TYPE_HASH,
	.key_size = sizeof(struct nat_peer_key_v6),
	.value_size = sizeof(struct nat_peer_value),
	.max_entries = 131072,
};

struct bpf_map_def SEC("maps") local_ipv4s_v4 = {
	.type = BPF_MAP_TYPE_HASH,
	.key_size = sizeof(__u32),
	.value_size = sizeof(__u8),
	.max_entries = 4096,
};

/* addr in network byte order, as an LPM trie compares it. */
struct local_net_key_v4 {
	__u32 prefixlen;
	__u32 addr;
};

/* The host's directly connected IPv4 networks; see the TC program. */
struct bpf_map_def SEC("maps") local_nets_v4 = {
	.type = BPF_MAP_TYPE_LPM_TRIE,
	.key_size = sizeof(struct local_net_key_v4),
	.value_size = sizeof(__u8),
	.max_entries = 1024,
	.map_flags = BPF_F_NO_PREALLOC,
};

struct bpf_map_def SEC("maps") local_macs = {
	.type = BPF_MAP_TYPE_HASH,
	.key_size = sizeof(__u32),
	.value_size = sizeof(struct local_mac_value),
	.max_entries = 4096,
};

struct bpf_map_def SEC("maps") xdp_redirect_map = {
	.type = BPF_MAP_TYPE_DEVMAP_HASH,
	.key_size = sizeof(__u32),
	.value_size = sizeof(__u32),
	.max_entries = 1024,
};

struct bpf_map_def SEC("maps") xdp_prog_chain = {
	.type = BPF_MAP_TYPE_PROG_ARRAY,
	.key_size = sizeof(__u32),
	.value_size = sizeof(__u32),
	.max_entries = 7,
};

struct bpf_map_def SEC("maps") xdp_flow_migration_state = {
	.type = BPF_MAP_TYPE_ARRAY,
	.key_size = sizeof(__u32),
	.value_size = sizeof(__u32),
	.max_entries = 1,
};

struct bpf_map_def SEC("maps") xdp_fib_scratch = {
	.type = BPF_MAP_TYPE_PERCPU_ARRAY,
	.key_size = sizeof(__u32),
	.value_size = sizeof(struct bpf_fib_lookup),
	.max_entries = 1,
};

struct bpf_map_def SEC("maps") xdp_flow_scratch_v4 = {
	.type = BPF_MAP_TYPE_PERCPU_ARRAY,
	.key_size = sizeof(__u32),
	.value_size = sizeof(struct flow_value_v4),
	.max_entries = 1,
};

struct bpf_map_def SEC("maps") xdp_flow_aux_scratch_v4 = {
	.type = BPF_MAP_TYPE_PERCPU_ARRAY,
	.key_size = sizeof(__u32),
	.value_size = sizeof(struct flow_value_v4),
	.max_entries = 1,
};

struct bpf_map_def SEC("maps") xdp_flow_scratch_v6 = {
	.type = BPF_MAP_TYPE_PERCPU_ARRAY,
	.key_size = sizeof(__u32),
	.value_size = sizeof(struct flow_value_v6),
	.max_entries = 1,
};

struct bpf_map_def SEC("maps") xdp_flow_aux_scratch_v6 = {
	.type = BPF_MAP_TYPE_PERCPU_ARRAY,
	.key_size = sizeof(__u32),
	.value_size = sizeof(struct flow_value_v6),
	.max_entries = 1,
};

struct bpf_map_def SEC("maps") xdp_flow_key_scratch_v6 = {
	.type = BPF_MAP_TYPE_PERCPU_ARRAY,
	.key_size = sizeof(__u32),
	.value_size = sizeof(struct flow_key_v6),
	.max_entries = 1,
};

struct bpf_map_def SEC("maps") xdp_flow_aux_key_scratch_v6 = {
	.type = BPF_MAP_TYPE_PERCPU_ARRAY,
	.key_size = sizeof(__u32),
	.value_size = sizeof(struct flow_key_v6),
	.max_entries = 1,
};

struct bpf_map_def SEC("maps") xdp_packet_ctx_scratch_v6 = {
	.type = BPF_MAP_TYPE_PERCPU_ARRAY,
	.key_size = sizeof(__u32),
	.value_size = sizeof(struct packet_ctx_v6),
	.max_entries = 1,
};

struct bpf_map_def SEC("maps") xdp_rule_key_scratch_v6 = {
	.type = BPF_MAP_TYPE_PERCPU_ARRAY,
	.key_size = sizeof(__u32),
	.value_size = sizeof(struct rule_key_v6),
	.max_entries = 1,
};

struct bpf_map_def SEC("maps") xdp_dispatch_scratch_v4 = {
	.type = BPF_MAP_TYPE_PERCPU_ARRAY,
	.key_size = sizeof(__u32),
	.value_size = sizeof(struct xdp_dispatch_ctx_v4),
	.max_entries = 1,
};

struct bpf_map_def SEC("maps") xdp_dispatch_scratch_v6 = {
	.type = BPF_MAP_TYPE_PERCPU_ARRAY,
	.key_size = sizeof(__u32),
	.value_size = sizeof(struct xdp_dispatch_ctx_v6),
	.max_entries = 1,
};

struct bpf_map_def SEC("maps") stats_v4 = {
	.type = BPF_MAP_TYPE_PERCPU_HASH,
	.key_size = sizeof(__u32),
	.value_size = sizeof(struct rule_stats_value_v4),
	.max_entries = 16384,
};

struct bpf_map_def SEC("maps") diag_v4 = {
	.type = BPF_MAP_TYPE_PERCPU_ARRAY,
	.key_size = sizeof(__u32),
	.value_size = sizeof(struct kernel_diag_value_v4),
	.max_entries = 1,
};

struct bpf_map_def SEC("maps") occupancy_v4 = {
	.type = BPF_MAP_TYPE_ARRAY,
	.key_size = sizeof(__u32),
	.value_size = sizeof(struct kernel_occupancy_value_v4),
	.max_entries = 1,
};

struct bpf_map_def SEC("maps") nat_config_v4 = {
	.type = BPF_MAP_TYPE_ARRAY,
	.key_size = sizeof(__u32),
	.value_size = sizeof(struct kernel_nat_config_value_v4),
	.max_entries = 1,
};

enum {
	FORWARD_XDP_PROG_V4 = 0,
	FORWARD_XDP_PROG_V6 = 1,
	FORWARD_XDP_PROG_V4_TRANSPARENT = 2,
	FORWARD_XDP_PROG_V4_FULLNAT_FORWARD = 3,
	FORWARD_XDP_PROG_V4_FULLNAT_REPLY = 4,
	FORWARD_XDP_PROG_V6_FULLNAT_FORWARD = 5,
	FORWARD_XDP_PROG_V6_FULLNAT_REPLY = 6,
};

static __always_inline struct flow_value_v4 *lookup_flow_v4_in_bank(__u8 bank, const struct flow_key_v4 *key);
static __always_inline struct flow_value_v6 *lookup_flow_v6_in_bank(__u8 bank, const struct flow_key_v6 *key);
static __always_inline struct nat_port_value_v4 *lookup_nat_port_v4_in_bank(__u8 bank, const struct nat_port_key_v4 *key);
static __always_inline struct nat_port_value_v6 *lookup_nat_port_v6_in_bank(__u8 bank, const struct nat_port_key_v6 *key);
static __always_inline int delete_flow_v4_in_bank(__u8 bank, const struct flow_key_v4 *key);
static __always_inline int delete_flow_v6_in_bank(__u8 bank, const struct flow_key_v6 *key);
static __always_inline int delete_nat_port_v4_in_bank(__u8 bank, const struct nat_port_key_v4 *key);
static __always_inline int delete_nat_port_v6_in_bank(__u8 bank, const struct nat_port_key_v6 *key);
static __always_inline struct nat_peer_value *lookup_nat_peer_v4_in_bank(__u8 bank, const struct nat_peer_key_v4 *key);
static __always_inline struct nat_peer_value *lookup_nat_peer_v6_in_bank(__u8 bank, const struct nat_peer_key_v6 *key);
static __always_inline int delete_nat_peer_v4_in_bank(__u8 bank, const struct nat_peer_key_v4 *key);
static __always_inline int delete_nat_peer_v6_in_bank(__u8 bank, const struct nat_peer_key_v6 *key);
static __always_inline int update_nat_peer_v4_in_bank(__u8 bank, const struct nat_peer_key_v4 *key, const struct nat_peer_value *value, __u64 flags);
static __always_inline int update_nat_peer_v6_in_bank(__u8 bank, const struct nat_peer_key_v6 *key, const struct nat_peer_value *value, __u64 flags);
static __always_inline int update_nat_port_v4_in_bank(__u8 bank, const struct nat_port_key_v4 *key, const struct nat_port_value_v4 *value, __u64 flags);
static __always_inline int update_nat_port_v6_in_bank(__u8 bank, const struct nat_port_key_v6 *key, const struct nat_port_value_v6 *value, __u64 flags);

static __always_inline int xdp_flow_old_bank_enabled_v4(void);
static __always_inline int xdp_flow_old_bank_enabled_v6(void);
static __always_inline struct kernel_diag_value_v4 *lookup_xdp_diag_v4(void);
#define FORWARD_NAT_OLD_BANK_ENABLED_V4() xdp_flow_old_bank_enabled_v4()
#define FORWARD_NAT_OLD_BANK_ENABLED_V6() xdp_flow_old_bank_enabled_v6()
#define FORWARD_DIAG_V4() lookup_xdp_diag_v4()
#include "include/forward_common.h"

/* Isolate checksum spills from the IPv6 NAT callers on older Clang versions. */
static __attribute__((noinline)) __sum16 csum_replace_ipv6_addr_val(__sum16 check, const __u8 old_addr[16], const __u8 new_addr[16])
{
	int i;

#pragma clang loop unroll(full)
	for (i = 0; i < 16; i += 2) {
		/*
		 * Match the native-endian values produced by direct __be16 packet loads.
		 * The incremental checksum helpers operate on those raw values.
		 */
		__be16 old_word = (__be16)(((__u16)old_addr[i + 1] << 8) | (__u16)old_addr[i]);
		__be16 new_word = (__be16)(((__u16)new_addr[i + 1] << 8) | (__u16)new_addr[i]);

		check = csum_replace2_val(check, old_word, new_word);
	}
	return check;
}

static __always_inline struct bpf_fib_lookup *lookup_xdp_fib_scratch(void)
{
	__u32 key = 0;

	return bpf_map_lookup_elem(&xdp_fib_scratch, &key);
}

static __always_inline struct flow_value_v4 *lookup_xdp_flow_scratch_v4(void)
{
	__u32 key = 0;

	return bpf_map_lookup_elem(&xdp_flow_scratch_v4, &key);
}

static __always_inline struct flow_value_v4 *lookup_xdp_flow_aux_scratch_v4(void)
{
	__u32 key = 0;

	return bpf_map_lookup_elem(&xdp_flow_aux_scratch_v4, &key);
}

static __always_inline struct flow_value_v6 *lookup_xdp_flow_scratch_v6(void)
{
	__u32 key = 0;

	return bpf_map_lookup_elem(&xdp_flow_scratch_v6, &key);
}

static __always_inline struct flow_value_v6 *lookup_xdp_flow_aux_scratch_v6(void)
{
	__u32 key = 0;

	return bpf_map_lookup_elem(&xdp_flow_aux_scratch_v6, &key);
}

static __always_inline struct flow_key_v6 *lookup_xdp_flow_key_scratch_v6(void)
{
	__u32 key = 0;

	return bpf_map_lookup_elem(&xdp_flow_key_scratch_v6, &key);
}

static __always_inline struct flow_key_v6 *lookup_xdp_flow_aux_key_scratch_v6(void)
{
	__u32 key = 0;

	return bpf_map_lookup_elem(&xdp_flow_aux_key_scratch_v6, &key);
}

static __always_inline struct packet_ctx_v6 *lookup_xdp_packet_ctx_scratch_v6(void)
{
	__u32 key = 0;

	return bpf_map_lookup_elem(&xdp_packet_ctx_scratch_v6, &key);
}

static __always_inline struct rule_key_v6 *lookup_xdp_rule_key_scratch_v6(void)
{
	__u32 key = 0;

	return bpf_map_lookup_elem(&xdp_rule_key_scratch_v6, &key);
}

static __always_inline struct xdp_dispatch_ctx_v4 *lookup_xdp_dispatch_scratch_v4(void)
{
	__u32 key = 0;

	return bpf_map_lookup_elem(&xdp_dispatch_scratch_v4, &key);
}

static __always_inline struct xdp_dispatch_ctx_v6 *lookup_xdp_dispatch_scratch_v6(void)
{
	__u32 key = 0;

	return bpf_map_lookup_elem(&xdp_dispatch_scratch_v6, &key);
}

static __always_inline struct kernel_diag_value_v4 *lookup_xdp_diag_v4(void)
{
	__u32 key = 0;

	return bpf_map_lookup_elem(&diag_v4, &key);
}

static __always_inline void xdp_diag_fib_non_success(void)
{
	struct kernel_diag_value_v4 *diag = lookup_xdp_diag_v4();

	if (diag)
		diag->fib_non_success += 1;
}

static __always_inline void xdp_diag_redirect_drop(void)
{
	struct kernel_diag_value_v4 *diag = lookup_xdp_diag_v4();

	if (diag)
		diag->redirect_drop += 1;
}

static __always_inline void xdp_diag_nat_reserve_fail(void)
{
	struct kernel_diag_value_v4 *diag = lookup_xdp_diag_v4();

	if (diag)
		diag->nat_reserve_fail += 1;
}

static __always_inline void xdp_diag_flow_update_fail(void)
{
	struct kernel_diag_value_v4 *diag = lookup_xdp_diag_v4();

	if (diag)
		diag->flow_update_fail += 1;
}

static __always_inline void xdp_diag_rewrite_fail(void)
{
	struct kernel_diag_value_v4 *diag = lookup_xdp_diag_v4();

	if (diag)
		diag->rewrite_fail += 1;
}

static __always_inline void xdp_diag_reply_flow_recreated(void)
{
	struct kernel_diag_value_v4 *diag = lookup_xdp_diag_v4();

	if (diag)
		diag->reply_flow_recreated += 1;
}

static __always_inline void xdp_diag_v4_transparent_enter(void)
{
	struct kernel_diag_value_v4 *diag = lookup_xdp_diag_v4();

	if (diag)
		diag->xdp_v4_transparent_enter += 1;
}

static __always_inline void xdp_diag_v4_fullnat_forward_enter(void)
{
	struct kernel_diag_value_v4 *diag = lookup_xdp_diag_v4();

	if (diag)
		diag->xdp_v4_fullnat_forward_enter += 1;
}

static __always_inline void xdp_diag_v4_fullnat_reply_enter(void)
{
	struct kernel_diag_value_v4 *diag = lookup_xdp_diag_v4();

	if (diag)
		diag->xdp_v4_fullnat_reply_enter += 1;
}

static __always_inline void xdp_diag_redirect_invoked(void)
{
	struct kernel_diag_value_v4 *diag = lookup_xdp_diag_v4();

	if (diag)
		diag->xdp_redirect_invoked += 1;
}

static __always_inline void xdp_diag_v4_transparent_reply_flow_hit(void)
{
	struct kernel_diag_value_v4 *diag = lookup_xdp_diag_v4();

	if (diag)
		diag->xdp_v4_transparent_reply_flow_hit += 1;
}

static __always_inline void xdp_diag_v4_transparent_forward_rule_hit(void)
{
	struct kernel_diag_value_v4 *diag = lookup_xdp_diag_v4();

	if (diag)
		diag->xdp_v4_transparent_forward_rule_hit += 1;
}

static __always_inline void xdp_diag_v4_transparent_no_match_pass(void)
{
	struct kernel_diag_value_v4 *diag = lookup_xdp_diag_v4();

	if (diag)
		diag->xdp_v4_transparent_no_match_pass += 1;
}

static __always_inline void xdp_diag_v4_transparent_reply_closing_handled(void)
{
	struct kernel_diag_value_v4 *diag = lookup_xdp_diag_v4();

	if (diag)
		diag->xdp_v4_transparent_reply_closing_handled += 1;
}

static __always_inline __u32 xdp_flow_migration_flags(void)
{
	__u32 key = 0;
	__u32 *flags = bpf_map_lookup_elem(&xdp_flow_migration_state, &key);

	return flags ? *flags : 0;
}

static __always_inline int xdp_flow_old_bank_enabled_v4(void)
{
	return (xdp_flow_migration_flags() & FORWARD_XDP_FLOW_MIGRATION_V4_OLD) != 0;
}

static __always_inline int xdp_flow_old_bank_enabled_v6(void)
{
	return (xdp_flow_migration_flags() & FORWARD_XDP_FLOW_MIGRATION_V6_OLD) != 0;
}

static __always_inline struct flow_value_v4 *lookup_flow_v4_in_bank(__u8 bank, const struct flow_key_v4 *key)
{
	if (!key)
		return 0;
	if (bank == FORWARD_XDP_FLOW_BANK_OLD)
		return bpf_map_lookup_elem(&flows_old_v4, key);
	return bpf_map_lookup_elem(&flows_v4, key);
}

static __always_inline struct flow_value_v6 *lookup_flow_v6_in_bank(__u8 bank, const struct flow_key_v6 *key)
{
	if (!key)
		return 0;
	if (bank == FORWARD_XDP_FLOW_BANK_OLD)
		return bpf_map_lookup_elem(&flows_old_v6, key);
	return bpf_map_lookup_elem(&flows_v6, key);
}

static __always_inline struct flow_value_v4 *lookup_flow_v4_active_or_old(const struct flow_key_v4 *key, __u8 *bank)
{
	struct flow_value_v4 *flow;

	if (bank)
		*bank = FORWARD_XDP_FLOW_BANK_ACTIVE;
	flow = lookup_flow_v4_in_bank(FORWARD_XDP_FLOW_BANK_ACTIVE, key);
	if (flow)
		return flow;
	if (!xdp_flow_old_bank_enabled_v4())
		return 0;
	flow = lookup_flow_v4_in_bank(FORWARD_XDP_FLOW_BANK_OLD, key);
	if (flow && bank)
		*bank = FORWARD_XDP_FLOW_BANK_OLD;
	return flow;
}

static __always_inline struct nat_port_value_v4 *lookup_nat_port_v4_in_bank(__u8 bank, const struct nat_port_key_v4 *key)
{
	if (!key)
		return 0;
	if (bank == FORWARD_XDP_FLOW_BANK_OLD)
		return bpf_map_lookup_elem(&nat_ports_old_v4, key);
	return bpf_map_lookup_elem(&nat_ports_v4, key);
}

static __always_inline struct nat_port_value_v6 *lookup_nat_port_v6_in_bank(__u8 bank, const struct nat_port_key_v6 *key)
{
	if (!key)
		return 0;
	if (bank == FORWARD_XDP_FLOW_BANK_OLD)
		return bpf_map_lookup_elem(&nat_ports_old_v6, key);
	return bpf_map_lookup_elem(&nat_ports_v6, key);
}

static __always_inline struct flow_value_v6 *lookup_flow_v6_active_or_old(const struct flow_key_v6 *key, __u8 *bank)
{
	struct flow_value_v6 *flow;

	if (bank)
		*bank = FORWARD_XDP_FLOW_BANK_ACTIVE;
	flow = lookup_flow_v6_in_bank(FORWARD_XDP_FLOW_BANK_ACTIVE, key);
	if (flow)
		return flow;
	if (!xdp_flow_old_bank_enabled_v6())
		return 0;
	flow = lookup_flow_v6_in_bank(FORWARD_XDP_FLOW_BANK_OLD, key);
	if (flow && bank)
		*bank = FORWARD_XDP_FLOW_BANK_OLD;
	return flow;
}

static __always_inline int update_flow_v4_in_bank(__u8 bank, const struct flow_key_v4 *key, const struct flow_value_v4 *value, __u64 flags)
{
	if (bank == FORWARD_XDP_FLOW_BANK_OLD)
		return update_flow_entry(&flows_old_v4, key, value, flags);
	if (flags == BPF_NOEXIST && xdp_flow_old_bank_enabled_v4() && lookup_flow_v4_in_bank(FORWARD_XDP_FLOW_BANK_OLD, key))
		return -1;
	return update_flow_entry(&flows_v4, key, value, flags);
}

static __always_inline int update_flow_v6_in_bank(__u8 bank, const struct flow_key_v6 *key, const struct flow_value_v6 *value, __u64 flags)
{
	if (bank == FORWARD_XDP_FLOW_BANK_OLD)
		return update_flow_entry(&flows_old_v6, key, value, flags);
	if (flags == BPF_NOEXIST && xdp_flow_old_bank_enabled_v6() && lookup_flow_v6_in_bank(FORWARD_XDP_FLOW_BANK_OLD, key))
		return -1;
	return update_flow_entry(&flows_v6, key, value, flags);
}

static __always_inline int update_nat_port_v4_in_bank(__u8 bank, const struct nat_port_key_v4 *key, const struct nat_port_value_v4 *value, __u64 flags)
{
	if (bank == FORWARD_XDP_FLOW_BANK_OLD)
		return bpf_map_update_elem(&nat_ports_old_v4, key, value, flags);
	if (flags == BPF_NOEXIST && xdp_flow_old_bank_enabled_v4() && lookup_nat_port_v4_in_bank(FORWARD_XDP_FLOW_BANK_OLD, key))
		return -1;
	return bpf_map_update_elem(&nat_ports_v4, key, value, flags);
}

static __always_inline int update_nat_port_v6_in_bank(__u8 bank, const struct nat_port_key_v6 *key, const struct nat_port_value_v6 *value, __u64 flags)
{
	if (bank == FORWARD_XDP_FLOW_BANK_OLD)
		return bpf_map_update_elem(&nat_ports_old_v6, key, value, flags);
	if (flags == BPF_NOEXIST && xdp_flow_old_bank_enabled_v6() && lookup_nat_port_v6_in_bank(FORWARD_XDP_FLOW_BANK_OLD, key))
		return -1;
	return bpf_map_update_elem(&nat_ports_v6, key, value, flags);
}

static __always_inline int delete_flow_v4_in_bank(__u8 bank, const struct flow_key_v4 *key)
{
	if (!key)
		return -1;
	if (bank == FORWARD_XDP_FLOW_BANK_OLD) {
		return bpf_map_delete_elem(&flows_old_v4, key);
	}
	return bpf_map_delete_elem(&flows_v4, key);
}

static __always_inline int delete_flow_v6_in_bank(__u8 bank, const struct flow_key_v6 *key)
{
	if (!key)
		return -1;
	if (bank == FORWARD_XDP_FLOW_BANK_OLD) {
		return bpf_map_delete_elem(&flows_old_v6, key);
	}
	return bpf_map_delete_elem(&flows_v6, key);
}

static __always_inline int delete_nat_port_v4_in_bank(__u8 bank, const struct nat_port_key_v4 *key)
{
	if (!key)
		return -1;
	if (bank == FORWARD_XDP_FLOW_BANK_OLD)
		return bpf_map_delete_elem(&nat_ports_old_v4, key);
	return bpf_map_delete_elem(&nat_ports_v4, key);
}

static __always_inline int delete_nat_port_v6_in_bank(__u8 bank, const struct nat_port_key_v6 *key)
{
	if (!key)
		return -1;
	if (bank == FORWARD_XDP_FLOW_BANK_OLD)
		return bpf_map_delete_elem(&nat_ports_old_v6, key);
	return bpf_map_delete_elem(&nat_ports_v6, key);
}

/* A flow's peer entry lives in the bank of its flow entries; see forward-tc-bpf.c. */
static __always_inline struct nat_peer_value *lookup_nat_peer_v4_in_bank(__u8 bank, const struct nat_peer_key_v4 *key)
{
	if (bank == FORWARD_XDP_FLOW_BANK_OLD)
		return bpf_map_lookup_elem(&nat_peers_old_v4, key);
	return bpf_map_lookup_elem(&nat_peers_v4, key);
}

static __always_inline struct nat_peer_value *lookup_nat_peer_v6_in_bank(__u8 bank, const struct nat_peer_key_v6 *key)
{
	if (bank == FORWARD_XDP_FLOW_BANK_OLD)
		return bpf_map_lookup_elem(&nat_peers_old_v6, key);
	return bpf_map_lookup_elem(&nat_peers_v6, key);
}

static __always_inline int update_nat_peer_v4_in_bank(__u8 bank, const struct nat_peer_key_v4 *key, const struct nat_peer_value *value, __u64 flags)
{
	if (bank == FORWARD_XDP_FLOW_BANK_OLD)
		return bpf_map_update_elem(&nat_peers_old_v4, key, value, flags);
	return bpf_map_update_elem(&nat_peers_v4, key, value, flags);
}

static __always_inline int update_nat_peer_v6_in_bank(__u8 bank, const struct nat_peer_key_v6 *key, const struct nat_peer_value *value, __u64 flags)
{
	if (bank == FORWARD_XDP_FLOW_BANK_OLD)
		return bpf_map_update_elem(&nat_peers_old_v6, key, value, flags);
	return bpf_map_update_elem(&nat_peers_v6, key, value, flags);
}

static __always_inline int delete_nat_peer_v4_in_bank(__u8 bank, const struct nat_peer_key_v4 *key)
{
	if (bank == FORWARD_XDP_FLOW_BANK_OLD)
		return bpf_map_delete_elem(&nat_peers_old_v4, key);
	return bpf_map_delete_elem(&nat_peers_v4, key);
}

static __always_inline int delete_nat_peer_v6_in_bank(__u8 bank, const struct nat_peer_key_v6 *key)
{
	if (bank == FORWARD_XDP_FLOW_BANK_OLD)
		return bpf_map_delete_elem(&nat_peers_old_v6, key);
	return bpf_map_delete_elem(&nat_peers_v6, key);
}

static __always_inline int load_packet_macs(struct xdp_md *xdp, __u8 dst_mac[ETH_ALEN], __u8 src_mac[ETH_ALEN])
{
#ifdef BPF_FUNC_xdp_load_bytes
	__u8 macs[ETH_ALEN * 2];

	if (bpf_xdp_load_bytes(xdp, 0, macs, sizeof(macs)) < 0)
		return -1;
	__builtin_memcpy(dst_mac, macs, ETH_ALEN);
	__builtin_memcpy(src_mac, macs + ETH_ALEN, ETH_ALEN);
	return 0;
#else
	void *data = (void *)(long)xdp->data;
	void *data_end = (void *)(long)xdp->data_end;
	struct ethhdr *eth;

	if (data + sizeof(struct ethhdr) > data_end)
		return -1;
	eth = data;

	__builtin_memcpy(dst_mac, eth->h_dest, ETH_ALEN);
	__builtin_memcpy(src_mac, eth->h_source, ETH_ALEN);
	return 0;
#endif
}

static __always_inline void store_packet_macs_v4(struct xdp_md *xdp, struct flow_value_v4 *flow_value)
{
	if (!flow_value)
		return;
	if (load_packet_macs(xdp, flow_value->front_mac, flow_value->client_mac) < 0) {
		__builtin_memset(flow_value->front_mac, 0, sizeof(flow_value->front_mac));
		__builtin_memset(flow_value->client_mac, 0, sizeof(flow_value->client_mac));
	}
}

static __always_inline int parse_ipv4_l4(struct xdp_md *xdp, struct packet_ctx *ctx)
{
	void *data = (void *)(long)xdp->data;
	void *data_end = (void *)(long)xdp->data_end;
	struct ethhdr *eth;
	struct forward_vlan_hdr *vh;
	struct iphdr *iph;
	struct tcphdr *tcph;
	struct udphdr *udph;
	struct icmphdr *icmph;
	__u16 proto;
	__u16 l3_off;
	__u16 l4_off;

	eth = data;
	if ((void *)(eth + 1) > data_end)
		return -1;

	proto = eth->h_proto;
	if (proto == bpf_htons(ETH_P_8021Q) || proto == bpf_htons(ETH_P_8021AD)) {
		vh = (void *)(eth + 1);
		if ((void *)(vh + 1) > data_end)
			return -1;
		/* A VLAN's frames belong to its interface; VLAN 0 is a mere priority. */
		if ((vh->h_vlan_TCI & bpf_htons(FORWARD_VLAN_ID_MASK)) != 0)
			return -1;
		proto = vh->h_vlan_encapsulated_proto;
		iph = (void *)(vh + 1);
		l3_off = sizeof(*eth) + sizeof(*vh);
	} else {
		iph = (void *)(eth + 1);
		l3_off = sizeof(*eth);
	}

	if (proto != bpf_htons(ETH_P_IP))
		return -1;
	if ((void *)(iph + 1) > data_end)
		return -1;
	if (iph->version != 4 || iph->ihl != 5)
		return -1;
	if ((bpf_ntohs(iph->frag_off) & FORWARD_IPV4_FRAG_MASK) != 0)
		return -1;
	if (iph->protocol != IPPROTO_TCP && iph->protocol != IPPROTO_UDP && iph->protocol != IPPROTO_ICMP)
		return -1;

	l4_off = l3_off + sizeof(*iph);
	ctx->src_addr = bpf_ntohl(iph->saddr);
	ctx->dst_addr = bpf_ntohl(iph->daddr);
	ctx->proto = iph->protocol;
	ctx->tos = iph->tos;
	ctx->tot_len = bpf_ntohs(iph->tot_len);
	ctx->l3_off = l3_off;
	ctx->l4_off = l4_off;

	if (ctx->proto == IPPROTO_TCP) {
		tcph = (void *)iph + sizeof(*iph);
		if ((void *)(tcph + 1) > data_end)
			return -1;
		if (tcph->doff < 5)
			return -1;
		if ((void *)tcph + ((__u32)tcph->doff << 2) > data_end)
			return -1;
		ctx->src_port = bpf_ntohs(tcph->source);
		ctx->dst_port = bpf_ntohs(tcph->dest);
		ctx->has_l4_checksum = 1;
		ctx->tcp_flags =
			(tcph->fin ? FORWARD_TCP_FLAG_FIN : 0) |
			(tcph->syn ? FORWARD_TCP_FLAG_SYN : 0) |
			(tcph->rst ? FORWARD_TCP_FLAG_RST : 0) |
			(tcph->ack ? FORWARD_TCP_FLAG_ACK : 0);
		ctx->closing = tcph->fin || tcph->rst;
		ctx->l4_hdr_len = (__u8)(tcph->doff << 2);
		FORWARD_SET_PAYLOAD_AFTER(ctx, ctx->tot_len, (sizeof(*iph) + (((__u16)tcph->doff) << 2)));
		return 0;
	}

	if (ctx->proto == IPPROTO_UDP) {
		udph = (void *)iph + sizeof(*iph);
		if ((void *)(udph + 1) > data_end)
			return -1;
		if (bpf_ntohs(udph->len) < sizeof(*udph))
			return -1;
		ctx->src_port = bpf_ntohs(udph->source);
		ctx->dst_port = bpf_ntohs(udph->dest);
		ctx->has_l4_checksum = udph->check != 0;
		ctx->tcp_flags = 0;
		ctx->closing = 0;
		FORWARD_SET_PAYLOAD_LEN(ctx, bpf_ntohs(udph->len) - sizeof(*udph));
		return 0;
	}

	icmph = (void *)iph + sizeof(*iph);
	if ((void *)(icmph + 1) > data_end)
		return -1;
	if (icmph->type != ICMP_ECHO && icmph->type != ICMP_ECHOREPLY)
		return -1;
	if (icmph->type == ICMP_ECHO) {
		ctx->src_port = bpf_ntohs(icmph->un.echo.id);
		ctx->dst_port = 0;
	} else {
		ctx->src_port = 0;
		ctx->dst_port = bpf_ntohs(icmph->un.echo.id);
	}
	ctx->has_l4_checksum = 1;
	ctx->tcp_flags = 0;
	ctx->closing = 0;
	FORWARD_SET_PAYLOAD_AFTER(ctx, ctx->tot_len, (sizeof(*iph) + sizeof(*icmph)));
	return 0;
}

static __always_inline int parse_ipv6_l4(struct xdp_md *xdp, struct packet_ctx_v6 *ctx)
{
	void *data = (void *)(long)xdp->data;
	void *data_end = (void *)(long)xdp->data_end;
	struct ethhdr *eth;
	struct forward_vlan_hdr *vh;
	struct ipv6hdr *ip6h;
	struct tcphdr *tcph;
	struct udphdr *udph;
	__u16 proto;
	__u16 l3_off;
	__u16 l4_off;

	eth = data;
	if ((void *)(eth + 1) > data_end)
		return -1;

	proto = eth->h_proto;
	if (proto == bpf_htons(ETH_P_8021Q) || proto == bpf_htons(ETH_P_8021AD)) {
		vh = (void *)(eth + 1);
		if ((void *)(vh + 1) > data_end)
			return -1;
		/* A VLAN's frames belong to its interface; VLAN 0 is a mere priority. */
		if ((vh->h_vlan_TCI & bpf_htons(FORWARD_VLAN_ID_MASK)) != 0)
			return -1;
		proto = vh->h_vlan_encapsulated_proto;
		ip6h = (void *)(vh + 1);
		l3_off = sizeof(*eth) + sizeof(*vh);
	} else {
		ip6h = (void *)(eth + 1);
		l3_off = sizeof(*eth);
	}

	if (proto != bpf_htons(ETH_P_IPV6))
		return -1;
	if ((void *)(ip6h + 1) > data_end)
		return -1;
	if ((bpf_ntohl(ip6h->ver_tc_flow) >> 28) != 6)
		return -1;
	if (ip6h->nexthdr != IPPROTO_TCP && ip6h->nexthdr != IPPROTO_UDP)
		return -1;

	l4_off = l3_off + sizeof(*ip6h);
	copy_ipv6_addr(ctx->src_addr, ip6h->saddr);
	copy_ipv6_addr(ctx->dst_addr, ip6h->daddr);
	ctx->proto = ip6h->nexthdr;
	ctx->tot_len = sizeof(*ip6h) + bpf_ntohs(ip6h->payload_len);
	ctx->l3_off = l3_off;
	ctx->l4_off = l4_off;

	if (ctx->proto == IPPROTO_TCP) {
		tcph = (void *)ip6h + sizeof(*ip6h);
		if ((void *)(tcph + 1) > data_end)
			return -1;
		if (tcph->doff < 5)
			return -1;
		if ((void *)tcph + ((__u32)tcph->doff << 2) > data_end)
			return -1;
		ctx->src_port = bpf_ntohs(tcph->source);
		ctx->dst_port = bpf_ntohs(tcph->dest);
		ctx->has_l4_checksum = 1;
		ctx->tcp_flags =
			(tcph->fin ? FORWARD_TCP_FLAG_FIN : 0) |
			(tcph->syn ? FORWARD_TCP_FLAG_SYN : 0) |
			(tcph->rst ? FORWARD_TCP_FLAG_RST : 0) |
			(tcph->ack ? FORWARD_TCP_FLAG_ACK : 0);
		ctx->closing = tcph->fin || tcph->rst;
		FORWARD_SET_PAYLOAD_AFTER(ctx, ctx->tot_len, (sizeof(*ip6h) + (((__u16)tcph->doff) << 2)));
		return 0;
	}

	udph = (void *)ip6h + sizeof(*ip6h);
	if ((void *)(udph + 1) > data_end)
		return -1;
	if (bpf_ntohs(udph->len) < sizeof(*udph))
		return -1;
	ctx->src_port = bpf_ntohs(udph->source);
	ctx->dst_port = bpf_ntohs(udph->dest);
	ctx->has_l4_checksum = 1;
	ctx->tcp_flags = 0;
	ctx->closing = 0;
	FORWARD_SET_PAYLOAD_LEN(ctx, bpf_ntohs(udph->len) - sizeof(*udph));
	return 0;
}

static __always_inline __be16 forward_xdp_eth_proto(struct xdp_md *xdp)
{
	void *data = (void *)(long)xdp->data;
	void *data_end = (void *)(long)xdp->data_end;
	struct ethhdr *eth = data;
	struct forward_vlan_hdr *vh;
	__be16 proto;

	if ((void *)(eth + 1) > data_end)
		return 0;

	proto = eth->h_proto;
	if (proto == bpf_htons(ETH_P_8021Q) || proto == bpf_htons(ETH_P_8021AD)) {
		vh = (void *)(eth + 1);
		if ((void *)(vh + 1) > data_end)
			return 0;
		proto = vh->h_vlan_encapsulated_proto;
	}
	return proto;
}

static __always_inline struct rule_value_v4 *lookup_rule_v4_for_ifindex(__u32 in_ifindex, struct packet_ctx *ctx)
{
	struct rule_key_v4 key = {
		.ifindex = in_ifindex,
		.dst_addr = ctx->dst_addr,
		.dst_port = ctx->dst_port,
		.proto = ctx->proto,
	};
	struct rule_value_v4 *rule;

	ctx->rule_wildcard_addr = 0;
	rule = bpf_map_lookup_elem(&rules_v4, &key);
	if (rule)
		return rule;

	key.dst_addr = 0;
	rule = bpf_map_lookup_elem(&rules_v4, &key);
	if (rule) {
		ctx->rule_wildcard_addr = 1;
		return rule;
	}

	key.dst_addr = ctx->dst_addr;
	key.dst_port = 0;
	rule = bpf_map_lookup_elem(&rules_v4, &key);
	if (rule)
		return rule;

	key.dst_addr = 0;
	rule = bpf_map_lookup_elem(&rules_v4, &key);
	if (rule)
		ctx->rule_wildcard_addr = 1;
	return rule;
}

static __always_inline struct rule_value_v4 *lookup_rule_v4(struct xdp_md *xdp, struct packet_ctx *ctx)
{
	return lookup_rule_v4_for_ifindex(xdp->ingress_ifindex, ctx);
}

static __always_inline struct rule_value_v6 *lookup_rule_v6_for_ifindex(__u32 in_ifindex, struct packet_ctx_v6 *ctx)
{
	struct rule_key_v6 *key = lookup_xdp_rule_key_scratch_v6();
	struct rule_value_v6 *rule;

	if (!key)
		return 0;
	ctx->rule_wildcard_addr = 0;
	key->ifindex = in_ifindex;
	key->dst_port = ctx->dst_port;
	key->proto = ctx->proto;
	key->pad = 0;
	copy_ipv6_addr(key->dst_addr, ctx->dst_addr);
	rule = bpf_map_lookup_elem(&rules_v6, key);
	if (rule)
		return rule;

	__builtin_memset(key->dst_addr, 0, sizeof(key->dst_addr));
	rule = bpf_map_lookup_elem(&rules_v6, key);
	if (rule)
		ctx->rule_wildcard_addr = 1;
	return rule;
}

static __always_inline struct rule_value_v6 *lookup_rule_v6(struct xdp_md *xdp, struct packet_ctx_v6 *ctx)
{
	return lookup_rule_v6_for_ifindex(xdp->ingress_ifindex, ctx);
}

static __always_inline int egress_nat_dst_mac_mismatch(struct xdp_md *xdp, const struct rule_value_v4 *rule)
{
	__u8 dst[ETH_ALEN];
	__u8 src[ETH_ALEN];

	if (!rule || !is_egress_nat_rule(rule) || mac_is_zero(rule->src_mac))
		return 0;
	if (load_packet_macs(xdp, dst, src) < 0)
		return 0;
	return !mac_equal(dst, rule->src_mac);
}

static __always_inline int local_dst_mac_mismatch(struct xdp_md *xdp, __u32 in_ifindex, __u8 wildcard_addr_match)
{
	struct local_mac_value *local;
	__u8 dst[ETH_ALEN];
	__u8 src[ETH_ALEN];

	if (!wildcard_addr_match)
		return 0;
	local = bpf_map_lookup_elem(&local_macs, &in_ifindex);
	if (!local || mac_is_zero(local->mac))
		return 0;
	if (load_packet_macs(xdp, dst, src) < 0)
		return 0;
	return !mac_equal(dst, local->mac);
}

static __always_inline int is_local_ipv4(__u32 addr)
{
	__u32 key = addr;
	__u8 *present = bpf_map_lookup_elem(&local_ipv4s_v4, &key);

	return present && *present != 0;
}

/*
 * Whether egress NAT leaves a packet for addr (host byte order) to the
 * kernel: one for this host, or for a network directly connected to an
 * interface other than an egress NAT uplink.
 */
static __always_inline int egress_nat_dst_is_local_v4(__u32 addr)
{
	struct local_net_key_v4 key = {
		.prefixlen = 32,
		.addr = bpf_htonl(addr),
	};
	__u8 *routed;

	if (is_local_ipv4(addr))
		return 1;
	routed = bpf_map_lookup_elem(&local_nets_v4, &key);
	return routed && *routed != 0;
}

static __always_inline int is_fullnat_front_flow_v6(const struct flow_value_v6 *flow)
{
	int i;
	__u8 addr_nonzero = 0;

	if (!flow)
		return 0;
	if ((flow->flags & FORWARD_FLOW_FLAG_FULL_NAT) == 0)
		return 0;
	if ((flow->flags & FORWARD_FLOW_FLAG_FRONT_ENTRY) == 0)
		return 0;
	if (flow->nat_port == 0)
		return 0;

#pragma clang loop unroll(full)
	for (i = 0; i < 16; i++)
		addr_nonzero |= flow->nat_addr[i];
	return addr_nonzero != 0;
}

static __always_inline int is_fullnat_reply_flow_v6(const struct flow_value_v6 *flow)
{
	int i;
	__u8 addr_nonzero = 0;

	if (!flow)
		return 0;
	if ((flow->flags & FORWARD_FLOW_FLAG_FULL_NAT) == 0)
		return 0;
	if ((flow->flags & FORWARD_FLOW_FLAG_FRONT_ENTRY) != 0)
		return 0;
	if (flow->nat_port == 0)
		return 0;

#pragma clang loop unroll(full)
	for (i = 0; i < 16; i++)
		addr_nonzero |= flow->nat_addr[i];
	return addr_nonzero != 0;
}

static __always_inline void build_front_flow_key(__u32 in_ifindex, const struct packet_ctx *ctx, struct flow_key_v4 *key)
{
	key->ifindex = in_ifindex;
	key->src_addr = ctx->src_addr;
	key->dst_addr = ctx->dst_addr;
	key->src_port = ctx->src_port;
	key->dst_port = ctx->dst_port;
	key->proto = ctx->proto;
	key->pad[0] = 0;
	key->pad[1] = 0;
	key->pad[2] = 0;
}

static __always_inline void build_full_cone_front_flow_key(__u32 in_ifindex, const struct packet_ctx *ctx, struct flow_key_v4 *key)
{
	key->ifindex = in_ifindex;
	key->src_addr = ctx->src_addr;
	key->dst_addr = 0;
	key->src_port = ctx->src_port;
	key->dst_port = 0;
	key->proto = ctx->proto;
	key->pad[0] = 0;
	key->pad[1] = 0;
	key->pad[2] = 0;
}

static __always_inline void build_front_flow_key_v6(__u32 in_ifindex, const struct packet_ctx_v6 *ctx, struct flow_key_v6 *key)
{
	key->ifindex = in_ifindex;
	copy_ipv6_addr(key->src_addr, ctx->src_addr);
	copy_ipv6_addr(key->dst_addr, ctx->dst_addr);
	key->src_port = ctx->src_port;
	key->dst_port = ctx->dst_port;
	key->proto = ctx->proto;
	key->pad[0] = 0;
	key->pad[1] = 0;
	key->pad[2] = 0;
}

static __always_inline void build_reply_flow_key_from_front(const struct rule_value_v4 *rule, const struct flow_value_v4 *front_value, __u8 proto, struct flow_key_v4 *key)
{
	key->ifindex = rule->out_ifindex;
	if (is_egress_nat_rule(rule)) {
		key->src_addr = front_value->front_addr;
		key->src_port = front_value->front_port;
	} else {
		key->src_addr = rule->backend_addr;
		key->src_port = rule->backend_port;
	}
	key->dst_addr = front_value->nat_addr;
	key->dst_port = front_value->nat_port;
	key->proto = proto;
	key->pad[0] = 0;
	key->pad[1] = 0;
	key->pad[2] = 0;
}

static __always_inline struct flow_value_v4 *lookup_reply_flow_v4_in_bank(__u8 bank, struct flow_key_v4 *key)
{
	struct flow_key_v4 lookup_key = {};
	struct flow_value_v4 *flow;

	if (!key)
		return 0;
	lookup_key = *key;
	flow = lookup_flow_v4_in_bank(bank, &lookup_key);
	if (flow) {
		*key = lookup_key;
		return flow;
	}

	lookup_key.src_addr = 0;
	lookup_key.src_port = 0;
	flow = lookup_flow_v4_in_bank(bank, &lookup_key);
	if (flow)
		*key = lookup_key;
	return flow;
}

static __always_inline struct flow_value_v4 *lookup_reply_flow_v4(struct flow_key_v4 *key, __u8 *bank)
{
	struct flow_value_v4 *flow;

	if (bank)
		*bank = FORWARD_XDP_FLOW_BANK_ACTIVE;
	flow = lookup_reply_flow_v4_in_bank(FORWARD_XDP_FLOW_BANK_ACTIVE, key);
	if (flow)
		return flow;
	if (!xdp_flow_old_bank_enabled_v4())
		return 0;
	flow = lookup_reply_flow_v4_in_bank(FORWARD_XDP_FLOW_BANK_OLD, key);
	if (flow && bank)
		*bank = FORWARD_XDP_FLOW_BANK_OLD;
	return flow;
}

static __always_inline void build_front_flow_key_from_value(const struct flow_value_v4 *flow_value, __u8 proto, struct flow_key_v4 *key)
{
	key->ifindex = flow_value->in_ifindex;
	key->src_addr = flow_value->client_addr;
	key->dst_addr = flow_value->front_addr;
	key->src_port = flow_value->client_port;
	key->dst_port = flow_value->front_port;
	key->proto = proto;
	key->pad[0] = 0;
	key->pad[1] = 0;
	key->pad[2] = 0;
}

static __always_inline void init_fullnat_front_value(struct flow_value_v4 *front_value, const struct rule_value_v4 *rule, const struct packet_ctx *ctx, __u32 in_ifindex, __u16 nat_port, __u64 session_id)
{
	front_value->rule_id = rule->rule_id;
	front_value->front_addr = ctx->dst_addr;
	front_value->client_addr = ctx->src_addr;
	front_value->nat_addr = rule->nat_addr;
	front_value->in_ifindex = in_ifindex;
	front_value->front_port = ctx->dst_port;
	front_value->client_port = ctx->src_port;
	front_value->nat_port = nat_port;
	front_value->flags = FORWARD_FLOW_FLAG_FULL_NAT | FORWARD_FLOW_FLAG_FRONT_ENTRY;
	front_value->rule_revision = rule->revision;
	front_value->session_id = session_id;
}

static __always_inline void init_fullnat_front_value_v6(struct flow_value_v6 *front_value, const struct rule_value_v6 *rule, const struct packet_ctx_v6 *ctx, __u32 in_ifindex, __u16 nat_port, __u64 session_id)
{
	front_value->rule_id = rule->rule_id;
	copy_ipv6_addr(front_value->front_addr, ctx->dst_addr);
	copy_ipv6_addr(front_value->client_addr, ctx->src_addr);
	copy_ipv6_addr(front_value->nat_addr, rule->nat_addr);
	front_value->in_ifindex = in_ifindex;
	front_value->front_port = ctx->dst_port;
	front_value->client_port = ctx->src_port;
	front_value->nat_port = nat_port;
	front_value->flags = FORWARD_FLOW_FLAG_FULL_NAT | FORWARD_FLOW_FLAG_FRONT_ENTRY;
	front_value->pad = 0;
	front_value->last_seen_ns = 0;
	front_value->front_close_seen_ns = 0;
	front_value->rule_revision = rule->revision;
	front_value->session_id = session_id;
}

static __always_inline __u32 fullnat_seed(const struct rule_value_v4 *rule, const struct packet_ctx *ctx)
{
	__u32 x = rule->rule_id;

	x ^= ctx->src_addr * 2654435761U;
	x ^= ctx->dst_addr * 2246822519U;
	x ^= ((__u32)ctx->src_port << 16) | (__u32)ctx->dst_port;
	x ^= ((__u32)ctx->proto << 24);
	x ^= rule->backend_addr;
	x ^= ((__u32)rule->backend_port << 16) | (__u32)(rule->backend_port ^ ctx->src_port);
	x ^= x >> 16;
	x *= 2246822519U;
	x ^= x >> 13;
	x *= 3266489917U;
	x ^= x >> 16;
	return x;
}

static __always_inline __u32 fullcone_seed(const struct rule_value_v4 *rule, const struct packet_ctx *ctx)
{
	__u32 x = rule->rule_id;

	x ^= ctx->src_addr * 2654435761U;
	x ^= ((__u32)ctx->src_port << 16) | ((__u32)ctx->proto << 24);
	x ^= rule->nat_addr;
	x ^= rule->out_ifindex * 2246822519U;
	x ^= x >> 16;
	x *= 2246822519U;
	x ^= x >> 13;
	x *= 3266489917U;
	x ^= x >> 16;
	return x;
}

#include "include/forward_nat_probe.h"

static __always_inline void bump_kernel_nat_occupancy(void);
static __always_inline void drop_kernel_nat_occupancy(void);

/* Returns 0, or the error of the insert. */
static __always_inline int try_reserve_nat_port(__u32 candidate, struct nat_port_key_v4 *nat_key, const struct nat_port_value_v4 *nat_value, __u16 *nat_port)
{
	int err;

	nat_key->nat_port = (__u16)candidate;
	err = update_nat_port_v4_in_bank(FORWARD_XDP_FLOW_BANK_ACTIVE, nat_key, nat_value, BPF_NOEXIST);
	if (err == 0) {
		*nat_port = (__u16)candidate;
		bump_kernel_nat_occupancy();
	}
	return err;
}

static __always_inline int reserve_nat_port_fullcone(const struct rule_value_v4 *rule, const struct packet_ctx *ctx, struct nat_port_key_v4 *nat_key, __u16 *nat_port, __u64 session_id)
{
	struct nat_port_value_v4 nat_value = {
		.rule_id = rule->rule_id,
		.session_id = session_id,
	};
	__u32 seed;
	__u32 port_min = 0;
	__u32 port_range = 0;
	__u32 start;
	__u32 stride;
	int err = -1;

	nat_key->ifindex = rule->out_ifindex;
	nat_key->nat_addr = rule->nat_addr;
	nat_key->proto = ctx->proto;
	nat_key->pad = 0;

	load_nat_port_window(&port_min, &port_range);
	if (port_range == 0)
		return -1;

	if ((__u32)ctx->src_port >= port_min && (__u32)ctx->src_port < (port_min + port_range)) {
		err = try_reserve_nat_port((__u32)ctx->src_port, nat_key, &nat_value, nat_port);
		if (err == 0)
			return 0;
	}

	seed = mix_nat_probe_seed(fullcone_seed(rule, ctx) ^ ((__u32)ctx->src_port << 16) ^ ((__u32)rule->out_ifindex << 1));
	start = seed % port_range;
	stride = nat_probe_stride(seed ^ 0x9e3779b9U, port_range);

#define FORWARD_XDP_FULLCONE_NAT_ATTEMPT(idx) \
	do { \
		__u32 candidate = port_min + ((start + ((__u32)(idx) * stride)) % port_range); \
		err = try_reserve_nat_port(candidate, nat_key, &nat_value, nat_port); \
		if (err == 0) \
			return 0; \
	} while (0)
	FORWARD_UNROLL_32(FORWARD_XDP_FULLCONE_NAT_ATTEMPT);
#undef FORWARD_XDP_FULLCONE_NAT_ATTEMPT

	count_map_alloc_fail(err);
	return -1;
}

/*
 * Reserves a NAT port for a symmetric egress NAT flow or a full NAT port
 * forward, shared with the mappings of other peers (try_reserve_nat_peer):
 * peer_addr and peer_port name the flow's destination or backend. The
 * client's own source port is tried first when it lies in the window, then
 * the port this flow took before when its SYN comes again, then the ports
 * from the cursor on (forward_common.h), and last a port outside the
 * window, the client's own if it is free (reserve_nat_peer_outside). Fills
 * peer_key with the mapping.
 */
static __always_inline int reserve_nat_peer(struct xdp_md *xdp, const struct rule_value_v4 *rule, const struct packet_ctx *ctx, __u32 peer_addr, __u16 peer_port, struct nat_peer_key_v4 *peer_key, __u16 *nat_port, __u64 session_id)
{
	struct nat_peer_value peer_value = {
		.rule_id = rule->rule_id,
		.session_id = session_id,
	};
	/* A shared class belongs to no session, so no flow's release removes it. */
	struct nat_port_value_v4 shared = {
		.rule_id = rule->rule_id,
		.mode = FORWARD_NAT_PORT_SHARED,
	};
	__u32 port_min = 0;
	__u32 port_range = 0;
	__u32 start;
	__u64 *cursor;
	__u32 retry_key;
	__u16 retry_port;
	__u64 now;
	int old_bank = FORWARD_NAT_OLD_BANK_ENABLED_V4();
	int err = -1;

	peer_key->port.ifindex = rule->out_ifindex;
	peer_key->port.nat_addr = rule->nat_addr;
	peer_key->port.nat_port = 0;
	peer_key->port.proto = ctx->proto;
	peer_key->port.pad = 0;
	peer_key->peer_addr = peer_addr;
	peer_key->peer_port = peer_port;
	peer_key->pad[0] = 0;
	peer_key->pad[1] = 0;

	load_nat_port_window(&port_min, &port_range);
	if (port_range == 0)
		return -1;

	if ((__u32)ctx->src_port >= port_min && (__u32)ctx->src_port < (port_min + port_range) &&
	    try_reserve_nat_peer((__u32)ctx->src_port, peer_key, &peer_value, &shared, old_bank) == 0)
		goto reserved;

	cursor = lookup_nat_port_cursor();
	if (!cursor)
		return -1;
	now = bpf_ktime_get_ns();
	retry_key = fullnat_seed(rule, ctx) ^ ((__u32)rule->out_ifindex << 1);
	retry_port = lookup_nat_port_retry(retry_key, now);
	if (retry_port) {
		skip_nat_port_cursor(cursor, port_range);
		if ((__u32)retry_port - port_min < port_range &&
		    try_reserve_nat_peer((__u32)retry_port, peer_key, &peer_value, &shared, old_bank) == 0)
			goto reserved;
	}
	start = nat_port_cursor_start(cursor, port_range);

#define FORWARD_XDP_NAT_PEER_ATTEMPT(idx) \
	do { \
		__u32 candidate = port_min + ((start + (__u32)(idx)) % port_range); \
		err = try_reserve_nat_peer(candidate, peer_key, &peer_value, &shared, old_bank); \
		if (err == 0) \
			goto advance; \
	} while (0)
	FORWARD_UNROLL_24(FORWARD_XDP_NAT_PEER_ATTEMPT);
#undef FORWARD_XDP_NAT_PEER_ATTEMPT

	if (reserve_nat_peer_outside(xdp, (__u32)ctx->src_port, mix_nat_probe_seed(retry_key ^ ((__u32)ctx->src_port << 16)), port_min, port_range, peer_key, &peer_value, &shared, old_bank) == 0)
		goto reserved;
	count_map_alloc_fail(err);
	return -1;

advance:
	advance_nat_port_cursor(cursor, peer_key->port.nat_port, port_min, port_range, start);
	remember_nat_port_retry(retry_key, peer_key->port.nat_port, now);
reserved:
	*nat_port = peer_key->port.nat_port;
	bump_kernel_nat_occupancy();
	return 0;
}

/* reserve_nat_peer for an IPv6 port forward, whose peer is the rule's backend. */
static __always_inline int reserve_nat_peer_v6(const struct rule_value_v6 *rule, const struct packet_ctx_v6 *ctx, struct nat_peer_key_v6 *peer_key, __u16 *nat_port, __u64 session_id)
{
	struct nat_peer_value peer_value = {
		.rule_id = rule->rule_id,
		.session_id = session_id,
	};
	struct nat_port_value_v6 shared = {
		.rule_id = rule->rule_id,
		.mode = FORWARD_NAT_PORT_SHARED,
	};
	__u32 port_min = 0;
	__u32 port_range = 0;
	__u32 start;
	__u64 *cursor;
	__u32 retry_key;
	__u16 retry_port;
	__u64 now;
	int old_bank = FORWARD_NAT_OLD_BANK_ENABLED_V6();
	int err = -1;

	peer_key->port.ifindex = rule->out_ifindex;
	copy_ipv6_addr(peer_key->port.nat_addr, rule->nat_addr);
	peer_key->port.nat_port = 0;
	peer_key->port.proto = ctx->proto;
	peer_key->port.pad = 0;
	copy_ipv6_addr(peer_key->peer_addr, rule->backend_addr);
	peer_key->peer_port = rule->backend_port;
	peer_key->pad[0] = 0;
	peer_key->pad[1] = 0;

	load_nat_port_window(&port_min, &port_range);
	if (port_range == 0)
		return -1;

	if ((__u32)ctx->src_port >= port_min && (__u32)ctx->src_port < (port_min + port_range) &&
	    try_reserve_nat_peer_v6((__u32)ctx->src_port, peer_key, &peer_value, &shared, old_bank) == 0)
		goto reserved;

	cursor = lookup_nat_port_cursor();
	if (!cursor)
		return -1;
	now = bpf_ktime_get_ns();
	retry_key = fullnat_seed_v6(rule, ctx) ^ ((__u32)rule->out_ifindex << 1);
	retry_port = lookup_nat_port_retry(retry_key, now);
	if (retry_port) {
		skip_nat_port_cursor(cursor, port_range);
		if ((__u32)retry_port - port_min < port_range &&
		    try_reserve_nat_peer_v6((__u32)retry_port, peer_key, &peer_value, &shared, old_bank) == 0)
			goto reserved;
	}
	start = nat_port_cursor_start(cursor, port_range);

#define FORWARD_XDP_NAT_PEER_V6_ATTEMPT(idx) \
	do { \
		__u32 candidate = port_min + ((start + (__u32)(idx)) % port_range); \
		err = try_reserve_nat_peer_v6(candidate, peer_key, &peer_value, &shared, old_bank); \
		if (err == 0) \
			goto advance; \
	} while (0)
	FORWARD_UNROLL_32(FORWARD_XDP_NAT_PEER_V6_ATTEMPT);
#undef FORWARD_XDP_NAT_PEER_V6_ATTEMPT

	count_map_alloc_fail(err);
	return -1;

advance:
	advance_nat_port_cursor(cursor, peer_key->port.nat_port, port_min, port_range, start);
	remember_nat_port_retry(retry_key, peer_key->port.nat_port, now);
reserved:
	*nat_port = peer_key->port.nat_port;
	bump_kernel_nat_occupancy();
	return 0;
}

static __always_inline int rewrite_l4_dnat(struct xdp_md *xdp, const struct packet_ctx *ctx, __u32 new_addr_host, __u16 new_port_host)
{
	void *data = (void *)(long)xdp->data;
	void *data_end = (void *)(long)xdp->data_end;
	struct ethhdr *eth = data;
	struct forward_vlan_hdr *vh;
	struct iphdr *iph;
	__be32 old_addr = bpf_htonl(ctx->dst_addr);
	__be32 new_addr = bpf_htonl(new_addr_host);
	__be16 old_port = bpf_htons(ctx->dst_port);
	__be16 new_port = bpf_htons(new_port_host);

	if ((void *)(eth + 1) > data_end)
		return -1;
	if (eth->h_proto == bpf_htons(ETH_P_8021Q) || eth->h_proto == bpf_htons(ETH_P_8021AD)) {
		vh = (void *)(eth + 1);
		if ((void *)(vh + 1) > data_end)
			return -1;
		iph = (void *)(vh + 1);
	} else {
		iph = (void *)(eth + 1);
	}
	if ((void *)(iph + 1) > data_end)
		return -1;
	if (iph->version != 4 || iph->ihl != 5)
		return -1;

	if (old_addr != new_addr) {
		iph->check = csum_replace4_val(iph->check, old_addr, new_addr);
		iph->daddr = new_addr;
	}

	if (ctx->proto == IPPROTO_TCP) {
		struct tcphdr *tcph = (void *)(iph + 1);
		if ((void *)(tcph + 1) > data_end)
			return -1;
		if (tcph->doff < 5)
			return -1;
		if ((void *)tcph + ((__u32)tcph->doff << 2) > data_end)
			return -1;
		if (ctx->has_l4_checksum && old_addr != new_addr)
			tcph->check = csum_replace4_val(tcph->check, old_addr, new_addr);
		if (old_port != new_port) {
			if (ctx->has_l4_checksum)
				tcph->check = csum_replace2_val(tcph->check, old_port, new_port);
			tcph->dest = new_port;
		}
		return 0;
	}

	if (ctx->proto == IPPROTO_UDP) {
		struct udphdr *udph = (void *)(iph + 1);
		if ((void *)(udph + 1) > data_end)
			return -1;
		if (ctx->has_l4_checksum && old_addr != new_addr)
			udph->check = csum_replace4_val(udph->check, old_addr, new_addr);
		if (old_port != new_port) {
			if (ctx->has_l4_checksum)
				udph->check = csum_replace2_val(udph->check, old_port, new_port);
			udph->dest = new_port;
		}
		if (ctx->has_l4_checksum && udph->check == 0)
			udph->check = FORWARD_CSUM_MANGLED_0;
		return 0;
	}

	{
		struct icmphdr *icmph = (void *)(iph + 1);
		if ((void *)(icmph + 1) > data_end)
			return -1;
		if (old_port != new_port) {
			icmph->checksum = csum_replace2_val(icmph->checksum, old_port, new_port);
			icmph->un.echo.id = new_port;
		}
		return 0;
	}
}

static __always_inline int rewrite_l4_snat(struct xdp_md *xdp, const struct packet_ctx *ctx, __u32 new_addr_host, __u16 new_port_host)
{
	void *data = (void *)(long)xdp->data;
	void *data_end = (void *)(long)xdp->data_end;
	struct ethhdr *eth = data;
	struct forward_vlan_hdr *vh;
	struct iphdr *iph;
	__be32 old_addr = bpf_htonl(ctx->src_addr);
	__be32 new_addr = bpf_htonl(new_addr_host);
	__be16 old_port = bpf_htons(ctx->src_port);
	__be16 new_port = bpf_htons(new_port_host);

	if ((void *)(eth + 1) > data_end)
		return -1;
	if (eth->h_proto == bpf_htons(ETH_P_8021Q) || eth->h_proto == bpf_htons(ETH_P_8021AD)) {
		vh = (void *)(eth + 1);
		if ((void *)(vh + 1) > data_end)
			return -1;
		iph = (void *)(vh + 1);
	} else {
		iph = (void *)(eth + 1);
	}
	if ((void *)(iph + 1) > data_end)
		return -1;
	if (iph->version != 4 || iph->ihl != 5)
		return -1;

	if (old_addr != new_addr) {
		iph->check = csum_replace4_val(iph->check, old_addr, new_addr);
		iph->saddr = new_addr;
	}

	if (ctx->proto == IPPROTO_TCP) {
		struct tcphdr *tcph = (void *)(iph + 1);
		if ((void *)(tcph + 1) > data_end)
			return -1;
		if (tcph->doff < 5)
			return -1;
		if ((void *)tcph + ((__u32)tcph->doff << 2) > data_end)
			return -1;
		if (ctx->has_l4_checksum && old_addr != new_addr)
			tcph->check = csum_replace4_val(tcph->check, old_addr, new_addr);
		if (old_port != new_port) {
			if (ctx->has_l4_checksum)
				tcph->check = csum_replace2_val(tcph->check, old_port, new_port);
			tcph->source = new_port;
		}
		return 0;
	}

	if (ctx->proto == IPPROTO_UDP) {
		struct udphdr *udph = (void *)(iph + 1);
		if ((void *)(udph + 1) > data_end)
			return -1;
		if (ctx->has_l4_checksum && old_addr != new_addr)
			udph->check = csum_replace4_val(udph->check, old_addr, new_addr);
		if (old_port != new_port) {
			if (ctx->has_l4_checksum)
				udph->check = csum_replace2_val(udph->check, old_port, new_port);
			udph->source = new_port;
		}
		if (ctx->has_l4_checksum && udph->check == 0)
			udph->check = FORWARD_CSUM_MANGLED_0;
		return 0;
	}

	{
		struct icmphdr *icmph = (void *)(iph + 1);
		if ((void *)(icmph + 1) > data_end)
			return -1;
		if (old_port != new_port) {
			icmph->checksum = csum_replace2_val(icmph->checksum, old_port, new_port);
			icmph->un.echo.id = new_port;
		}
		return 0;
	}
}

static __always_inline int rewrite_l4_dnat_v6(struct xdp_md *xdp, const struct packet_ctx_v6 *ctx, const __u8 new_addr[16], __u16 new_port_host)
{
	void *data = (void *)(long)xdp->data;
	void *data_end = (void *)(long)xdp->data_end;
	struct ethhdr *eth = data;
	struct forward_vlan_hdr *vh;
	struct ipv6hdr *ip6h;
	struct tcphdr *tcph;
	struct udphdr *udph;
	__u16 proto;
	__be16 old_port = bpf_htons(ctx->dst_port);
	__be16 new_port = bpf_htons(new_port_host);

	if ((void *)(eth + 1) > data_end)
		return -1;
	proto = eth->h_proto;
	if (proto == bpf_htons(ETH_P_8021Q) || proto == bpf_htons(ETH_P_8021AD)) {
		vh = (void *)(eth + 1);
		if ((void *)(vh + 1) > data_end)
			return -1;
		proto = vh->h_vlan_encapsulated_proto;
		ip6h = (void *)(vh + 1);
	} else {
		ip6h = (void *)(eth + 1);
	}
	if (proto != bpf_htons(ETH_P_IPV6))
		return -1;
	if ((void *)(ip6h + 1) > data_end)
		return -1;
	if (!ipv6_addr_equal(ip6h->daddr, new_addr)) {
		if (ctx->proto == IPPROTO_TCP) {
			tcph = (void *)(ip6h + 1);
			if ((void *)(tcph + 1) > data_end)
				return -1;
			tcph->check = csum_replace_ipv6_addr_val(tcph->check, ip6h->daddr, new_addr);
		} else {
			udph = (void *)(ip6h + 1);
			if ((void *)(udph + 1) > data_end)
				return -1;
			udph->check = csum_replace_ipv6_addr_val(udph->check, ip6h->daddr, new_addr);
			if (udph->check == 0)
				udph->check = FORWARD_CSUM_MANGLED_0;
		}
		copy_ipv6_addr(ip6h->daddr, new_addr);
	}

	if (old_port != new_port) {
		if (ctx->proto == IPPROTO_TCP) {
			tcph = (void *)(ip6h + 1);
			if ((void *)(tcph + 1) > data_end)
				return -1;
			tcph->check = csum_replace2_val(tcph->check, old_port, new_port);
			tcph->dest = new_port;
		} else {
			udph = (void *)(ip6h + 1);
			if ((void *)(udph + 1) > data_end)
				return -1;
			udph->check = csum_replace2_val(udph->check, old_port, new_port);
			if (udph->check == 0)
				udph->check = FORWARD_CSUM_MANGLED_0;
			udph->dest = new_port;
		}
	}
	return 0;
}

static __always_inline int rewrite_l4_snat_v6(struct xdp_md *xdp, const struct packet_ctx_v6 *ctx, const __u8 new_addr[16], __u16 new_port_host)
{
	void *data = (void *)(long)xdp->data;
	void *data_end = (void *)(long)xdp->data_end;
	struct ethhdr *eth = data;
	struct forward_vlan_hdr *vh;
	struct ipv6hdr *ip6h;
	struct tcphdr *tcph;
	struct udphdr *udph;
	__u16 proto;
	__be16 old_port = bpf_htons(ctx->src_port);
	__be16 new_port = bpf_htons(new_port_host);

	if ((void *)(eth + 1) > data_end)
		return -1;
	proto = eth->h_proto;
	if (proto == bpf_htons(ETH_P_8021Q) || proto == bpf_htons(ETH_P_8021AD)) {
		vh = (void *)(eth + 1);
		if ((void *)(vh + 1) > data_end)
			return -1;
		proto = vh->h_vlan_encapsulated_proto;
		ip6h = (void *)(vh + 1);
	} else {
		ip6h = (void *)(eth + 1);
	}
	if (proto != bpf_htons(ETH_P_IPV6))
		return -1;
	if ((void *)(ip6h + 1) > data_end)
		return -1;
	if (!ipv6_addr_equal(ip6h->saddr, new_addr)) {
		if (ctx->proto == IPPROTO_TCP) {
			tcph = (void *)(ip6h + 1);
			if ((void *)(tcph + 1) > data_end)
				return -1;
			tcph->check = csum_replace_ipv6_addr_val(tcph->check, ip6h->saddr, new_addr);
		} else {
			udph = (void *)(ip6h + 1);
			if ((void *)(udph + 1) > data_end)
				return -1;
			udph->check = csum_replace_ipv6_addr_val(udph->check, ip6h->saddr, new_addr);
			if (udph->check == 0)
				udph->check = FORWARD_CSUM_MANGLED_0;
		}
		copy_ipv6_addr(ip6h->saddr, new_addr);
	}

	if (old_port != new_port) {
		if (ctx->proto == IPPROTO_TCP) {
			tcph = (void *)(ip6h + 1);
			if ((void *)(tcph + 1) > data_end)
				return -1;
			tcph->check = csum_replace2_val(tcph->check, old_port, new_port);
			tcph->source = new_port;
		} else {
			udph = (void *)(ip6h + 1);
			if ((void *)(udph + 1) > data_end)
				return -1;
			udph->check = csum_replace2_val(udph->check, old_port, new_port);
			if (udph->check == 0)
				udph->check = FORWARD_CSUM_MANGLED_0;
			udph->source = new_port;
		}
	}
	return 0;
}

static __always_inline int prepare_redirect_v4(struct xdp_md *xdp, const struct packet_ctx *ctx, const struct redirect_target_v4 *target)
{
	void *data = (void *)(long)xdp->data;
	void *data_end = (void *)(long)xdp->data_end;
	struct ethhdr *eth = data;
	struct bpf_fib_lookup *fib;
	long rc;

	if (!target || !target->ifindex)
		return -1;
	if ((void *)(eth + 1) > data_end)
		return -1;
	fib = lookup_xdp_fib_scratch();
	if (!fib)
		return -1;
	__builtin_memset(fib, 0, sizeof(*fib));

	fib->family = AF_INET;
	fib->tos = ctx->tos;
	fib->l4_protocol = ctx->proto;
	fib->sport = bpf_htons(target->src_port);
	fib->dport = bpf_htons(target->dst_port);
	fib->tot_len = ctx->tot_len;
	fib->ipv4_src = bpf_htonl(target->src_addr);
	fib->ipv4_dst = bpf_htonl(target->dst_addr);
	fib->ifindex = target->ifindex;

	rc = bpf_fib_lookup(xdp, fib, sizeof(*fib), BPF_FIB_LOOKUP_DIRECT | BPF_FIB_LOOKUP_OUTPUT);
	if (rc != BPF_FIB_LKUP_RET_SUCCESS) {
		xdp_diag_fib_non_success();
		return -1;
	}

	data = (void *)(long)xdp->data;
	data_end = (void *)(long)xdp->data_end;
	eth = data;
	if ((void *)(eth + 1) > data_end)
		return -1;

	__builtin_memcpy(eth->h_dest, fib->dmac, sizeof(eth->h_dest));
	__builtin_memcpy(eth->h_source, fib->smac, sizeof(eth->h_source));
	return (int)(fib->ifindex ? fib->ifindex : target->ifindex);
}

static __always_inline int prepare_redirect_v6(struct xdp_md *xdp, const struct packet_ctx_v6 *ctx, const struct redirect_target_v6 *target)
{
	void *data = (void *)(long)xdp->data;
	void *data_end = (void *)(long)xdp->data_end;
	struct ethhdr *eth = data;
	struct bpf_fib_lookup *fib;
	long rc;

	if (!target || !target->ifindex)
		return -1;
	if ((void *)(eth + 1) > data_end)
		return -1;
	fib = lookup_xdp_fib_scratch();
	if (!fib)
		return -1;
	__builtin_memset(fib, 0, sizeof(*fib));

	fib->family = AF_INET6;
	fib->l4_protocol = ctx->proto;
	fib->sport = bpf_htons(target->src_port);
	fib->dport = bpf_htons(target->dst_port);
	fib->tot_len = ctx->tot_len;
	__builtin_memcpy(fib->ipv6_src, target->src_addr, sizeof(fib->ipv6_src));
	__builtin_memcpy(fib->ipv6_dst, target->dst_addr, sizeof(fib->ipv6_dst));
	fib->ifindex = target->ifindex;

	rc = bpf_fib_lookup(xdp, fib, sizeof(*fib), BPF_FIB_LOOKUP_DIRECT | BPF_FIB_LOOKUP_OUTPUT);
	if (rc != BPF_FIB_LKUP_RET_SUCCESS) {
		xdp_diag_fib_non_success();
		return -1;
	}

	data = (void *)(long)xdp->data;
	data_end = (void *)(long)xdp->data_end;
	eth = data;
	if ((void *)(eth + 1) > data_end)
		return -1;

	__builtin_memcpy(eth->h_dest, fib->dmac, sizeof(eth->h_dest));
	__builtin_memcpy(eth->h_source, fib->smac, sizeof(eth->h_source));
	return (int)(fib->ifindex ? fib->ifindex : target->ifindex);
}

static __always_inline int prepare_bridge_redirect_v4(struct xdp_md *xdp, const struct rule_value_v4 *rule)
{
	void *data = (void *)(long)xdp->data;
	void *data_end = (void *)(long)xdp->data_end;
	struct ethhdr *eth = data;

	if (!rule || !rule->out_ifindex)
		return -1;
	if ((void *)(eth + 1) > data_end)
		return -1;

	__builtin_memcpy(eth->h_dest, rule->dst_mac, sizeof(eth->h_dest));
	__builtin_memcpy(eth->h_source, rule->src_mac, sizeof(eth->h_source));
	return (int)rule->out_ifindex;
}

static __always_inline int prepare_bridge_redirect_macs(struct xdp_md *xdp, __u32 ifindex, const __u8 src_mac[ETH_ALEN], const __u8 dst_mac[ETH_ALEN])
{
	if (!ifindex)
		return -1;
#ifdef BPF_FUNC_xdp_store_bytes
	__u8 macs[ETH_ALEN * 2];

	__builtin_memcpy(macs, dst_mac, ETH_ALEN);
	__builtin_memcpy(macs + ETH_ALEN, src_mac, ETH_ALEN);
	if (bpf_xdp_store_bytes(xdp, 0, macs, sizeof(macs)) < 0)
		return -1;
	return (int)ifindex;
#else
	void *data = (void *)(long)xdp->data;
	void *data_end = (void *)(long)xdp->data_end;
	struct ethhdr *eth;

	if (data + sizeof(struct ethhdr) > data_end)
		return -1;
	eth = data;

	__builtin_memcpy(eth->h_dest, dst_mac, ETH_ALEN);
	__builtin_memcpy(eth->h_source, src_mac, ETH_ALEN);
	return (int)ifindex;
#endif
}

static __always_inline int xdp_redirect_ifindex(__u32 ifindex)
{
	if (!ifindex)
		return XDP_DROP;
	return bpf_redirect_map(&xdp_redirect_map, ifindex, XDP_DROP);
}

static __always_inline int prepare_flow_reply_redirect_v4(struct xdp_md *xdp, const struct packet_ctx *ctx, const struct flow_value_v4 *flow_value)
{
	if (!mac_addr_is_zero(flow_value->front_mac) && !mac_addr_is_zero(flow_value->client_mac))
		return prepare_bridge_redirect_macs(xdp, flow_value->in_ifindex, flow_value->front_mac, flow_value->client_mac);
	{
		struct redirect_target_v4 target = {
			.ifindex = flow_value->in_ifindex,
		};

		if (is_full_cone_reply_flow(flow_value)) {
			target.src_addr = ctx->src_addr;
			target.src_port = ctx->src_port;
			target.dst_addr = flow_value->client_addr;
			target.dst_port = flow_value->client_port;
		} else if (is_fullnat_reply_flow(flow_value)) {
			target.src_addr = flow_value->front_addr;
			target.src_port = flow_value->front_port;
			target.dst_addr = flow_value->client_addr;
			target.dst_port = flow_value->client_port;
		} else {
			target.src_addr = flow_value->front_addr;
			target.src_port = flow_value->front_port;
			target.dst_addr = ctx->dst_addr;
			target.dst_port = ctx->dst_port;
		}

		return prepare_redirect_v4(xdp, ctx, &target);
	}
}

static __always_inline int prepare_flow_reply_redirect_v6(struct xdp_md *xdp, const struct packet_ctx_v6 *ctx, const struct flow_value_v6 *flow_value)
{
	(void)ctx;
	if (mac_addr_is_zero(flow_value->front_mac) || mac_addr_is_zero(flow_value->client_mac))
		return -1;
	return prepare_bridge_redirect_macs(xdp, flow_value->in_ifindex, flow_value->front_mac, flow_value->client_mac);
}

static __always_inline int prepare_rule_redirect_v4(struct xdp_md *xdp, const struct packet_ctx *ctx, const struct rule_value_v4 *rule)
{
	if ((rule->flags & (FORWARD_RULE_FLAG_BRIDGE_L2 | FORWARD_RULE_FLAG_PREPARED_L2)) != 0)
		return prepare_bridge_redirect_v4(xdp, rule);
	{
		struct redirect_target_v4 target = {
			.ifindex = rule->out_ifindex,
			.src_addr = ctx->src_addr,
			.dst_addr = rule->backend_addr,
			.src_port = ctx->src_port,
			.dst_port = rule->backend_port,
		};

		return prepare_redirect_v4(xdp, ctx, &target);
	}
}

static __always_inline int prepare_rule_fullnat_redirect_v6(struct xdp_md *xdp, const struct packet_ctx_v6 *ctx, const struct rule_value_v6 *rule, const struct flow_value_v6 *front_value)
{
	if ((rule->flags & (FORWARD_RULE_FLAG_BRIDGE_L2 | FORWARD_RULE_FLAG_PREPARED_L2)) != 0)
		return prepare_bridge_redirect_macs(xdp, rule->out_ifindex, rule->src_mac, rule->dst_mac);
	{
		void *data = (void *)(long)xdp->data;
		void *data_end = (void *)(long)xdp->data_end;
		struct ethhdr *eth = data;
		struct bpf_fib_lookup *fib;
		long rc;

		if (!rule->out_ifindex)
			return -1;
		if ((void *)(eth + 1) > data_end)
			return -1;
		fib = lookup_xdp_fib_scratch();
		if (!fib)
			return -1;
		__builtin_memset(fib, 0, sizeof(*fib));

		fib->family = AF_INET6;
		fib->l4_protocol = ctx->proto;
		fib->sport = bpf_htons(front_value->nat_port);
		fib->dport = bpf_htons(rule->backend_port);
		fib->tot_len = ctx->tot_len;
		copy_ipv6_addr((__u8 *)fib->ipv6_src, front_value->nat_addr);
		copy_ipv6_addr((__u8 *)fib->ipv6_dst, rule->backend_addr);
		fib->ifindex = rule->out_ifindex;

		rc = bpf_fib_lookup(xdp, fib, sizeof(*fib), BPF_FIB_LOOKUP_DIRECT | BPF_FIB_LOOKUP_OUTPUT);
		if (rc != BPF_FIB_LKUP_RET_SUCCESS)
			return -1;

		data = (void *)(long)xdp->data;
		data_end = (void *)(long)xdp->data_end;
		eth = data;
		if ((void *)(eth + 1) > data_end)
			return -1;

		__builtin_memcpy(eth->h_dest, fib->dmac, sizeof(eth->h_dest));
		__builtin_memcpy(eth->h_source, fib->smac, sizeof(eth->h_source));
		return (int)(fib->ifindex ? fib->ifindex : rule->out_ifindex);
	}
}

static __always_inline int prepare_rule_fullnat_redirect_v4(struct xdp_md *xdp, const struct packet_ctx *ctx, const struct rule_value_v4 *rule, const struct flow_value_v4 *front_value)
{
	if ((rule->flags & (FORWARD_RULE_FLAG_BRIDGE_L2 | FORWARD_RULE_FLAG_PREPARED_L2)) != 0)
		return prepare_bridge_redirect_v4(xdp, rule);
	{
		struct redirect_target_v4 target = {
			.ifindex = rule->out_ifindex,
			.src_addr = front_value->nat_addr,
			.src_port = front_value->nat_port,
		};
		if (is_egress_nat_rule(rule)) {
			target.dst_addr = front_value->front_addr;
			target.dst_port = front_value->front_port;
		} else {
			target.dst_addr = rule->backend_addr;
			target.dst_port = rule->backend_port;
		}

		return prepare_redirect_v4(xdp, ctx, &target);
	}
}

static __always_inline void delete_fullnat_state(const struct flow_key_v4 *reply_key, const struct flow_value_v4 *reply_value, __u8 proto, __u8 flow_bank)
{
	union flow_nat_key_v4 key = {};
	struct nat_port_key_v4 nat_key = {};
	int full_cone = is_full_cone_flow(reply_value);
	int reply_deleted;

	if (!reply_key || !reply_value)
		return;
	if (full_cone) {
		key.flow.ifindex = reply_value->in_ifindex;
		key.flow.src_addr = reply_value->client_addr;
		key.flow.dst_addr = 0;
		key.flow.src_port = reply_value->client_port;
		key.flow.dst_port = 0;
		key.flow.proto = proto;
	} else {
		build_front_flow_key_from_value(reply_value, proto, &key.flow);
	}
	if (delete_flow_v4_session_in_bank(flow_bank, &key.flow, reply_value->session_id) == 0)
		drop_kernel_flow_occupancy();
	reply_deleted = delete_flow_v4_session_in_bank(flow_bank, reply_key, reply_value->session_id) == 0;
	if (reply_deleted)
		drop_kernel_flow_occupancy();
	if (reply_deleted && (reply_value->flags & FORWARD_FLOW_FLAG_COUNTED) != 0) {
		if (proto == IPPROTO_TCP)
			drop_rule_tcp_active(reply_value->rule_id);
		else if (is_datagram_proto(proto))
			drop_rule_datagram_nat(reply_value->rule_id, proto);
	}
	/* A shared port's class stays until user space reclaims it. */
	if ((reply_value->flags & FORWARD_FLOW_FLAG_NAT_PEER) != 0) {
		release_nat_peer_v4(flow_bank, reply_key, reply_value->session_id, &key.peer);
		return;
	}
	nat_key.ifindex = reply_key->ifindex;
	nat_key.nat_addr = reply_value->nat_addr;
	nat_key.nat_port = reply_value->nat_port;
	nat_key.proto = proto;
	if (delete_nat_port_v4_session_in_bank(flow_bank, &nat_key, reply_value->session_id) == 0)
		drop_kernel_nat_occupancy();
}

static __always_inline void delete_fullnat_state_v6(const struct flow_key_v6 *reply_key, const struct flow_value_v6 *reply_value, __u8 proto, __u8 flow_bank)
{
	union flow_nat_key_v6 key = {};
	struct nat_port_key_v6 nat_key = {};
	int reply_deleted;

	if (!reply_key || !reply_value)
		return;
	build_front_flow_key_from_value_v6(reply_value, proto, &key.flow);
	if ((reply_value->flags & FORWARD_FLOW_FLAG_FULL_CONE) != 0) {
		__builtin_memset(key.flow.dst_addr, 0, sizeof(key.flow.dst_addr));
		key.flow.dst_port = 0;
	}
	if (delete_flow_v6_session_in_bank(flow_bank, &key.flow, reply_value->session_id) == 0)
		drop_kernel_flow_occupancy();
	reply_deleted = delete_flow_v6_session_in_bank(flow_bank, reply_key, reply_value->session_id) == 0;
	if (reply_deleted)
		drop_kernel_flow_occupancy();
	if (reply_deleted && (reply_value->flags & FORWARD_FLOW_FLAG_COUNTED) != 0) {
		if (proto == IPPROTO_TCP)
			drop_rule_tcp_active(reply_value->rule_id);
		else if (is_datagram_proto(proto))
			drop_rule_datagram_nat(reply_value->rule_id, proto);
	}
	if ((reply_value->flags & FORWARD_FLOW_FLAG_NAT_PEER) != 0) {
		release_nat_peer_v6(flow_bank, reply_key, reply_value->session_id, &key.peer);
		return;
	}
	nat_key.ifindex = reply_key->ifindex;
	copy_ipv6_addr(nat_key.nat_addr, reply_value->nat_addr);
	nat_key.nat_port = reply_value->nat_port;
	nat_key.proto = proto;
	if (delete_nat_port_v6_session_in_bank(flow_bank, &nat_key, reply_value->session_id) == 0)
		drop_kernel_nat_occupancy();
}

static __always_inline int handle_transparent_reply(struct xdp_md *xdp, const struct packet_ctx *ctx, const struct flow_key_v4 *flow_key, const struct flow_value_v4 *flow, __u8 flow_bank)
{
	struct flow_value_v4 *flow_value = lookup_xdp_flow_scratch_v4();
	__u64 now = 0;
	int update_flow = 0;
	int count_tcp_now = 0;
	int close_complete = 0;
	int redirect_ifindex = 0;

	if (!flow_value)
		return XDP_DROP;
	*flow_value = *flow;
	if (ctx->proto == IPPROTO_UDP) {
		now = bpf_ktime_get_ns();
		if (forward_flow_idle_expired(now, flow_value->last_seen_ns, FORWARD_UDP_FLOW_IDLE_NS)) {
			if (delete_flow_v4_session_in_bank(flow_bank, flow_key, flow_value->session_id) == 0) {
				if ((flow_value->flags & FORWARD_FLOW_FLAG_COUNTED) != 0)
					drop_rule_udp_nat(flow_value->rule_id);
				drop_kernel_flow_occupancy();
			}
			return XDP_PASS;
		}
		if ((now - flow_value->last_seen_ns) >= FORWARD_UDP_FLOW_REFRESH_NS) {
			flow_value->last_seen_ns = now;
			update_flow = 1;
		}
	} else {
		now = bpf_ktime_get_ns();
		if (tcp_packet_is_rst(ctx->proto, ctx->tcp_flags)) {
			if ((flow_value->flags & FORWARD_FLOW_FLAG_REPLY_SEEN) != 0)
				update_flow = mark_tcp_flow_reset_v4(flow_value, flow_value, FORWARD_FLOW_FLAG_REPLY_CLOSING, now);
			else
				close_complete = 1;
		} else if ((flow_value->flags & FORWARD_FLOW_FLAG_REPLY_SEEN) == 0) {
			flow_value->flags |= tcp_reply_seen_flags(ctx->tcp_flags);
			flow_value->flags |= FORWARD_FLOW_FLAG_COUNTED;
			flow_value->last_seen_ns = now;
			count_tcp_now = 1;
			update_flow = 1;
		} else if (!tcp_packet_has_fin(ctx->proto, ctx->tcp_flags) &&
			!tcp_flow_close_complete(flow_value->flags, ctx->proto, ctx->tcp_flags) &&
			(flow_value->last_seen_ns == 0 || now < flow_value->last_seen_ns || (now - flow_value->last_seen_ns) >= FORWARD_TCP_FLOW_REFRESH_NS ||
			 tcp_flow_answered(flow_value->flags, ctx->tcp_flags, FORWARD_FLOW_FLAG_REPLY_CLOSING))) {
			if (tcp_flow_answered(flow_value->flags, ctx->tcp_flags, FORWARD_FLOW_FLAG_REPLY_CLOSING))
				flow_value->flags &= ~FORWARD_FLOW_FLAGS_HALF_OPEN;
			flow_value->last_seen_ns = now;
			update_flow = 1;
		}
		if (!close_complete && tcp_packet_has_fin(ctx->proto, ctx->tcp_flags)) {
			mark_tcp_flow_closing_v4(flow_value, FORWARD_FLOW_FLAG_REPLY_CLOSING, now);
			update_flow = 1;
		} else if (!close_complete && tcp_flow_close_complete(flow_value->flags, ctx->proto, ctx->tcp_flags)) {
			close_complete = 1;
		}
	}

	if (update_flow) {
		if (store_flow_v4_in_bank(flow_bank, flow_key, flow_value) < 0)
			return XDP_DROP;
	}
	if (count_tcp_now)
		bump_rule_tcp_active(flow_value->rule_id);
	if (FORWARD_FLOW_TRAFFIC_ENABLED(flow_value))
		add_rule_traffic_bytes(flow_value->rule_id, 0, FORWARD_GET_PAYLOAD_LEN(ctx));

	redirect_ifindex = prepare_flow_reply_redirect_v4(xdp, ctx, flow_value);
	if (redirect_ifindex <= 0)
		return XDP_DROP;
	if (rewrite_l4_snat(xdp, ctx, flow_value->front_addr, flow_value->front_port) < 0)
		return XDP_ABORTED;
	xdp_diag_redirect_invoked();
	{
		int action = xdp_redirect_ifindex((__u32)redirect_ifindex);

		if (close_complete && action == XDP_REDIRECT &&
			delete_flow_v4_session_in_bank(flow_bank, flow_key, flow_value->session_id) == 0) {
			drop_kernel_flow_occupancy();
			if ((flow_value->flags & FORWARD_FLOW_FLAG_COUNTED) != 0)
				drop_rule_tcp_active(flow_value->rule_id);
		}
		return action;
	}
}

static __always_inline int handle_transparent_forward(struct xdp_md *xdp, __u32 in_ifindex, const struct packet_ctx *ctx, const struct rule_value_v4 *rule)
{
	struct flow_key_v4 flow_key = {};
	struct flow_value_v4 *flow_value = lookup_xdp_flow_scratch_v4();
	/* A checked copy of flow; see copy_flow_v4. */
	struct flow_value_v4 *existing = lookup_xdp_flow_aux_scratch_v4();
	struct flow_value_v4 *flow;
	__u8 flow_bank = FORWARD_XDP_FLOW_BANK_ACTIVE;
	__u64 now = 0;
	int update_flow = 0;
	int new_session = 0;
	int count_udp_now = 0;
	int replace_flow = 0;
	int other_connection = 0;
	int close_complete = 0;
	__u64 close_session_id = 0;
	__u32 close_rule_id = 0;
	__u16 close_flags = 0;
	int redirect_ifindex = 0;

	if (local_dst_mac_mismatch(xdp, in_ifindex, ctx->rule_wildcard_addr))
		return XDP_PASS;
	if (!flow_value || !existing)
		return XDP_DROP;
	__builtin_memset(flow_value, 0, sizeof(*flow_value));
	flow_key.ifindex = rule->out_ifindex;
	flow_key.src_addr = rule->backend_addr;
	flow_key.dst_addr = ctx->src_addr;
	flow_key.src_port = rule->backend_port;
	flow_key.dst_port = ctx->src_port;
	flow_key.proto = ctx->proto;

	flow = lookup_flow_v4_active_or_old(&flow_key, &flow_bank);
	if (copy_flow_v4(flow, &flow_key, existing) < 0)
		flow = 0;
	/* See handle_transparent_forward in forward-tc-bpf.c. */
	if (flow && (existing->rule_id != rule->rule_id || existing->front_addr != ctx->dst_addr || existing->front_port != ctx->dst_port)) {
		if (ctx->proto == IPPROTO_TCP) {
			if (!is_initial_tcp_syn(ctx))
				return XDP_DROP;
			replace_flow = tcp_flow_yields(existing->flags, existing->last_seen_ns, bpf_ktime_get_ns());
			other_connection = !replace_flow;
		} else {
			replace_flow = 1;
		}
	} else if (flow && !flow_matches_rule_v4(existing, rule)) {
		replace_flow = 1;
	}
	if (replace_flow) {
		__u64 stale_session_id = existing->session_id;
		__u32 stale_rule_id = existing->rule_id;
		__u16 stale_flags = existing->flags;

		if (delete_flow_v4_session_in_bank(flow_bank, &flow_key, stale_session_id) < 0)
			return XDP_DROP;
		drop_kernel_flow_occupancy();
		if ((stale_flags & FORWARD_FLOW_FLAG_COUNTED) != 0) {
			if (ctx->proto == IPPROTO_UDP)
				drop_rule_udp_nat(stale_rule_id);
			else
				drop_rule_tcp_active(stale_rule_id);
		}
		flow = 0;
		flow_bank = FORWARD_XDP_FLOW_BANK_ACTIVE;
	}
	if (!flow) {
		if (ctx->proto == IPPROTO_TCP && !is_initial_tcp_syn(ctx))
			return XDP_DROP;
		now = bpf_ktime_get_ns();
		flow_value->rule_id = rule->rule_id;
		flow_value->rule_revision = rule->revision;
		flow_value->session_id = new_flow_session_id();
		flow_value->front_addr = ctx->dst_addr;
		flow_value->front_port = ctx->dst_port;
		flow_value->client_addr = flow_key.dst_addr;
		flow_value->client_port = flow_key.dst_port;
		flow_value->in_ifindex = in_ifindex;
		store_packet_macs_v4(xdp, flow_value);
		if (ctx->proto == IPPROTO_UDP) {
			flow_value->flags |= FORWARD_FLOW_FLAG_COUNTED;
			count_udp_now = 1;
		}
		if (FORWARD_RULE_TRAFFIC_ENABLED(rule))
			flow_value->flags |= FORWARD_FLOW_FLAG_TRAFFIC_STATS;
		if (ctx->closing) {
			flow_value->flags |= FORWARD_FLOW_FLAG_FRONT_CLOSING;
			flow_value->front_close_seen_ns = now;
		}
		flow_value->last_seen_ns = now;
		update_flow = 1;
		new_session = 1;
		flow_bank = FORWARD_XDP_FLOW_BANK_ACTIVE;
	} else if (ctx->proto == IPPROTO_UDP) {
		now = bpf_ktime_get_ns();
		if (forward_flow_idle_expired(now, existing->last_seen_ns, FORWARD_UDP_FLOW_IDLE_NS)) {
			if (delete_flow_v4_session_in_bank(flow_bank, &flow_key, existing->session_id) < 0)
				return XDP_DROP;
			if ((existing->flags & FORWARD_FLOW_FLAG_COUNTED) != 0)
				drop_rule_udp_nat(existing->rule_id);
			drop_kernel_flow_occupancy();
			__builtin_memset(flow_value, 0, sizeof(*flow_value));
			now = bpf_ktime_get_ns();
			flow_value->rule_id = rule->rule_id;
			flow_value->rule_revision = rule->revision;
			flow_value->session_id = new_flow_session_id();
			flow_value->front_addr = ctx->dst_addr;
			flow_value->front_port = ctx->dst_port;
			flow_value->client_addr = flow_key.dst_addr;
			flow_value->client_port = flow_key.dst_port;
			flow_value->in_ifindex = in_ifindex;
			store_packet_macs_v4(xdp, flow_value);
			flow_value->flags |= FORWARD_FLOW_FLAG_COUNTED;
			count_udp_now = 1;
			if (FORWARD_RULE_TRAFFIC_ENABLED(rule))
				flow_value->flags |= FORWARD_FLOW_FLAG_TRAFFIC_STATS;
			flow_value->last_seen_ns = now;
			update_flow = 1;
			new_session = 1;
			flow_bank = FORWARD_XDP_FLOW_BANK_ACTIVE;
		} else if ((now - existing->last_seen_ns) >= FORWARD_UDP_FLOW_REFRESH_NS) {
			*flow_value = *existing;
			flow_value->last_seen_ns = now;
			update_flow = 1;
		}
	} else {
		now = bpf_ktime_get_ns();
		if ((other_connection || tcp_packet_is_rst(ctx->proto, ctx->tcp_flags)) && (existing->flags & FORWARD_FLOW_FLAG_REPLY_SEEN) != 0) {
			*flow_value = *existing;
			update_flow = mark_tcp_flow_reset_v4(flow_value, flow_value, FORWARD_FLOW_FLAG_FRONT_CLOSING, now);
		} else if (tcp_flow_reopened(existing->flags, ctx->tcp_flags)) {
			*flow_value = *existing;
			reopen_tcp_flow_v4(flow_value, now);
			update_flow = 1;
		} else if (tcp_packet_is_rst(ctx->proto, ctx->tcp_flags)) {
			close_session_id = existing->session_id;
			close_rule_id = existing->rule_id;
			close_flags = existing->flags;
			close_complete = 1;
		} else if (tcp_packet_has_fin(ctx->proto, ctx->tcp_flags)) {
			*flow_value = *existing;
			mark_tcp_flow_closing_v4(flow_value, FORWARD_FLOW_FLAG_FRONT_CLOSING, now);
			update_flow = 1;
		} else if (tcp_flow_close_complete(existing->flags, ctx->proto, ctx->tcp_flags)) {
			close_session_id = existing->session_id;
			close_rule_id = existing->rule_id;
			close_flags = existing->flags;
			close_complete = 1;
		} else if (existing->last_seen_ns == 0 || now < existing->last_seen_ns || (now - existing->last_seen_ns) >= FORWARD_TCP_FLOW_REFRESH_NS ||
			tcp_flow_answered(existing->flags, ctx->tcp_flags, FORWARD_FLOW_FLAG_FRONT_CLOSING)) {
			*flow_value = *existing;
			if (tcp_flow_answered(existing->flags, ctx->tcp_flags, FORWARD_FLOW_FLAG_FRONT_CLOSING))
				flow_value->flags &= ~FORWARD_FLOW_FLAGS_HALF_OPEN;
			flow_value->last_seen_ns = now;
			update_flow = 1;
		}
	}

	if (update_flow) {
		if (new_session ? update_flow_v4_in_bank(flow_bank, &flow_key, flow_value, BPF_ANY) < 0 :
			store_flow_v4_in_bank(flow_bank, &flow_key, flow_value) < 0)
			return XDP_DROP;
		if (new_session)
			bump_kernel_flow_occupancy();
	}
	if (new_session)
		bump_rule_total_conns(rule->rule_id);
	if (count_udp_now)
		bump_rule_udp_nat(rule->rule_id);
	if (FORWARD_RULE_TRAFFIC_ENABLED(rule))
		add_rule_traffic_bytes(rule->rule_id, FORWARD_GET_PAYLOAD_LEN(ctx), 0);

	redirect_ifindex = prepare_rule_redirect_v4(xdp, ctx, rule);
	if (redirect_ifindex <= 0)
		return XDP_DROP;
	if (rewrite_l4_dnat(xdp, ctx, rule->backend_addr, rule->backend_port) < 0)
		return XDP_ABORTED;
	xdp_diag_redirect_invoked();
	{
		int action = xdp_redirect_ifindex((__u32)redirect_ifindex);

		if (close_complete && action == XDP_REDIRECT &&
			delete_flow_v4_session_in_bank(flow_bank, &flow_key, close_session_id) == 0) {
			drop_kernel_flow_occupancy();
			if ((close_flags & FORWARD_FLOW_FLAG_COUNTED) != 0)
				drop_rule_tcp_active(close_rule_id);
		}
		return action;
	}
}

static __always_inline int handle_fullnat_reply(struct xdp_md *xdp, const struct packet_ctx *ctx, const struct flow_key_v4 *reply_key, const struct flow_value_v4 *flow, __u8 flow_bank)
{
	struct flow_key_v4 front_key = {};
	struct flow_value_v4 *reply_value = lookup_xdp_flow_scratch_v4();
	struct flow_value_v4 *front_value = lookup_xdp_flow_aux_scratch_v4();
	struct flow_value_v4 *front_flow;
	__u64 now = bpf_ktime_get_ns();
	int full_cone = is_full_cone_flow(flow);
	int recreated_front = 0;
	int update_front = 0;
	int update_reply = 0;
	int count_tcp_now = 0;
	int redirect_ifindex = 0;
	int close_complete = 0;

	if (!reply_value || !front_value)
		return XDP_DROP;
	xdp_diag_v4_fullnat_reply_enter();
	*reply_value = *flow;
	if (is_datagram_proto(ctx->proto)) {
		if (forward_flow_idle_expired(now, reply_value->last_seen_ns, FORWARD_DATAGRAM_FLOW_IDLE_NS(ctx->proto))) {
			delete_fullnat_state(reply_key, reply_value, ctx->proto, flow_bank);
			return XDP_PASS;
		}
	}

	if (full_cone) {
		front_key.ifindex = reply_value->in_ifindex;
		front_key.src_addr = reply_value->client_addr;
		front_key.dst_addr = 0;
		front_key.src_port = reply_value->client_port;
		front_key.dst_port = 0;
		front_key.proto = ctx->proto;
	} else {
		build_front_flow_key_from_value(reply_value, ctx->proto, &front_key);
	}
	front_flow = lookup_flow_v4_in_bank(flow_bank, &front_key);
	if ((full_cone ? is_full_cone_front_flow(front_flow) : is_fullnat_front_flow(front_flow)) &&
		copy_flow_v4_session(front_flow, reply_value->session_id, front_value) == 0) {
		/* front_value holds the flow's front entry. */
	} else {
		*front_value = *reply_value;
		front_value->flags |= FORWARD_FLOW_FLAG_FRONT_ENTRY;
		front_value->flags |= FORWARD_FLOW_FLAG_FULL_NAT;
		if (is_egress_nat_flow(reply_value)) {
			front_value->flags |= FORWARD_FLOW_FLAG_EGRESS_NAT;
			if (full_cone)
				front_value->flags |= FORWARD_FLOW_FLAG_FULL_CONE;
		}
		xdp_diag_reply_flow_recreated();
		recreated_front = 1;
		update_front = 1;
	}

	if (is_datagram_proto(ctx->proto)) {
		if (front_value->last_seen_ns == 0 || now < front_value->last_seen_ns || (now - front_value->last_seen_ns) >= FORWARD_UDP_FLOW_REFRESH_NS) {
			front_value->last_seen_ns = now;
			update_front = 1;
		}
		if (reply_value->last_seen_ns == 0 || now < reply_value->last_seen_ns || (now - reply_value->last_seen_ns) >= FORWARD_UDP_FLOW_REFRESH_NS) {
			reply_value->last_seen_ns = now;
			update_reply = 1;
		}
	} else if (tcp_packet_is_rst(ctx->proto, ctx->tcp_flags)) {
		/* From the Internet, and with full cone from anybody there; a backend may be there as well. */
		if ((reply_value->flags & FORWARD_FLOW_FLAG_REPLY_SEEN) != 0) {
			if (mark_tcp_flow_reset_v4(front_value, reply_value, FORWARD_FLOW_FLAG_REPLY_CLOSING, now)) {
				update_front = 1;
				update_reply = 1;
			}
		} else {
			close_complete = 1;
		}
	} else {
		int close_action;

		if ((reply_value->flags & FORWARD_FLOW_FLAG_REPLY_SEEN) == 0 && tcp_reply_answers(front_value->flags | reply_value->flags, ctx->tcp_flags)) {
			reply_value->flags |= tcp_reply_seen_flags(ctx->tcp_flags);
			reply_value->flags |= FORWARD_FLOW_FLAG_COUNTED;
			reply_value->last_seen_ns = now;
			update_reply = 1;
			count_tcp_now = 1;
		}
		if ((front_value->flags & FORWARD_FLOW_FLAG_REPLY_SEEN) == 0 && (reply_value->flags & FORWARD_FLOW_FLAG_REPLY_SEEN) != 0) {
			front_value->flags |= tcp_reply_seen_flags(ctx->tcp_flags);
			front_value->last_seen_ns = now;
			update_front = 1;
		}

		close_action = update_tcp_flow_pair_close_v4(front_value, reply_value, ctx->proto, ctx->tcp_flags, FORWARD_FLOW_FLAG_REPLY_CLOSING, now);
		if (close_action == FORWARD_TCP_CLOSE_UPDATE) {
			update_front = 1;
			update_reply = 1;
		} else if (close_action == FORWARD_TCP_CLOSE_DELETE && !full_cone) {
			close_complete = 1;
		} else {
			/* A full-cone mapping stays: see update_full_cone_close_v4. */
			if (reply_value->last_seen_ns == 0 || now < reply_value->last_seen_ns || (now - reply_value->last_seen_ns) >= FORWARD_TCP_FLOW_REFRESH_NS) {
				reply_value->last_seen_ns = now;
				update_reply = 1;
			}
			if (front_value->last_seen_ns == 0 || now < front_value->last_seen_ns || (now - front_value->last_seen_ns) >= FORWARD_TCP_FLOW_REFRESH_NS) {
				front_value->last_seen_ns = now;
				update_front = 1;
			}
		}
	}

	if (update_front) {
		if (recreated_front ? update_flow_v4_in_bank(flow_bank, &front_key, front_value, BPF_NOEXIST) < 0 :
			store_flow_v4_in_bank(flow_bank, &front_key, front_value) < 0) {
			xdp_diag_flow_update_fail();
			return XDP_DROP;
		}
		if (recreated_front)
			bump_kernel_flow_occupancy();
	}
	if (update_reply) {
		if (store_flow_v4_in_bank(flow_bank, reply_key, reply_value) < 0) {
			xdp_diag_flow_update_fail();
			return XDP_DROP;
		}
	}
	if (count_tcp_now)
		bump_rule_tcp_active(reply_value->rule_id);
	if (FORWARD_FLOW_TRAFFIC_ENABLED(reply_value))
		add_rule_traffic_bytes(reply_value->rule_id, 0, FORWARD_GET_PAYLOAD_LEN(ctx));

	redirect_ifindex = prepare_flow_reply_redirect_v4(xdp, ctx, reply_value);
	if (redirect_ifindex <= 0) {
		xdp_diag_redirect_drop();
		return XDP_DROP;
	}
	if (!full_cone) {
		if (rewrite_l4_snat(xdp, ctx, reply_value->front_addr, reply_value->front_port) < 0) {
			xdp_diag_rewrite_fail();
			return XDP_ABORTED;
		}
	}
	if (rewrite_l4_dnat(xdp, ctx, reply_value->client_addr, reply_value->client_port) < 0) {
		xdp_diag_rewrite_fail();
		return XDP_ABORTED;
	}
	xdp_diag_redirect_invoked();
	{
		int action = xdp_redirect_ifindex((__u32)redirect_ifindex);

		if (close_complete && action == XDP_REDIRECT)
			delete_fullnat_state(reply_key, reply_value, ctx->proto, flow_bank);
		return action;
	}
}

static __always_inline int handle_egress_nat_forward_full_cone(struct xdp_md *xdp, __u32 in_ifindex, const struct packet_ctx *ctx, const struct rule_value_v4 *rule)
{
	union flow_nat_key_v4 reply_or_nat = {};
	struct flow_key_v4 close_reply_key = {};
	struct flow_value_v4 *front_value = lookup_xdp_flow_scratch_v4();
	struct flow_value_v4 *reply_value = lookup_xdp_flow_aux_scratch_v4();
	struct flow_value_v4 *front_flow;
	struct flow_value_v4 *reply_flow = 0;
	struct nat_port_value_v4 nat_value = {};
	struct redirect_target_v4 target = {};
	__u64 now = bpf_ktime_get_ns();
	__u64 session_id = new_flow_session_id();
	__u16 nat_port = 0;
	int created_front = 0;
	int created_reply = 0;
	int update_front = 0;
	int update_reply = 0;
	int new_session = 0;
	int count_udp_now = 0;
	int redirect_ifindex = 0;
	int close_complete = 0;
	__u8 flow_bank = FORWARD_XDP_FLOW_BANK_ACTIVE;

	if (!front_value || !reply_value)
		return XDP_DROP;
	xdp_diag_v4_fullnat_forward_enter();
	__builtin_memset(front_value, 0, sizeof(*front_value));
	__builtin_memset(reply_value, 0, sizeof(*reply_value));

	build_full_cone_front_flow_key(in_ifindex, ctx, &reply_or_nat.flow);
	front_flow = lookup_flow_v4_active_or_old(&reply_or_nat.flow, &flow_bank);
	if (is_full_cone_front_flow(front_flow) && !flow_matches_rule_v4(front_flow, rule)) {
		if (delete_flow_v4_session_in_bank(flow_bank, &reply_or_nat.flow, front_flow->session_id) == 0)
			drop_kernel_flow_occupancy();
		return XDP_DROP;
	}
	if (front_flow && !is_egress_nat_flow(front_flow))
		return XDP_PASS;
	if (is_full_cone_front_flow(front_flow)) {
		/* See copy_flow_v4. */
		if (copy_flow_v4(front_flow, &reply_or_nat.flow, front_value) < 0)
			return XDP_DROP;
		if (front_value->nat_addr == 0)
			front_value->nat_addr = rule->nat_addr;
		front_value->flags |= FORWARD_FLOW_FLAG_EGRESS_NAT | FORWARD_FLOW_FLAG_FULL_CONE;

		build_reply_flow_key_from_front(rule, front_value, ctx->proto, &reply_or_nat.flow);
		reply_flow = lookup_flow_v4_in_bank(flow_bank, &reply_or_nat.flow);
		if (is_full_cone_reply_flow(reply_flow) && copy_flow_v4_session(reply_flow, front_value->session_id, reply_value) == 0) {
			/* reply_value holds the flow's reply entry. */
		} else {
			init_fullnat_reply_value(reply_value, front_value, now);
			reply_value->flags |= FORWARD_FLOW_FLAG_EGRESS_NAT | FORWARD_FLOW_FLAG_FULL_CONE;
			if (is_datagram_proto(ctx->proto)) {
				reply_value->flags |= FORWARD_FLOW_FLAG_COUNTED;
				count_udp_now = 1;
			}
			if (update_flow_v4_in_bank(flow_bank, &reply_or_nat.flow, reply_value, BPF_NOEXIST) < 0) {
				xdp_diag_flow_update_fail();
				return XDP_DROP;
			}
			xdp_diag_reply_flow_recreated();
			created_reply = 1;
		}
	} else {
		if (ctx->proto == IPPROTO_TCP && !is_initial_tcp_syn(ctx))
			return XDP_DROP;
		if (reserve_nat_port_fullcone(rule, ctx, &reply_or_nat.nat, &nat_port, session_id) < 0) {
			xdp_diag_nat_reserve_fail();
			return XDP_DROP;
		}

		init_fullnat_front_value(front_value, rule, ctx, in_ifindex, nat_port, session_id);
		front_value->front_addr = 0;
		front_value->front_port = 0;
		store_packet_macs_v4(xdp, front_value);
		front_value->flags |= FORWARD_FLOW_FLAG_EGRESS_NAT | FORWARD_FLOW_FLAG_FULL_CONE;
		if (FORWARD_RULE_TRAFFIC_ENABLED(rule))
			front_value->flags |= FORWARD_FLOW_FLAG_TRAFFIC_STATS;
		if (ctx->closing) {
			front_value->flags |= FORWARD_FLOW_FLAG_FRONT_CLOSING;
			front_value->front_close_seen_ns = now;
		}
		front_value->last_seen_ns = now;
		build_full_cone_front_flow_key(in_ifindex, ctx, &reply_or_nat.flow);
		if (update_flow_v4_in_bank(FORWARD_XDP_FLOW_BANK_ACTIVE, &reply_or_nat.flow, front_value, BPF_NOEXIST) < 0) {
			reply_or_nat.nat.ifindex = rule->out_ifindex;
			reply_or_nat.nat.nat_addr = front_value->nat_addr;
			reply_or_nat.nat.nat_port = front_value->nat_port;
			reply_or_nat.nat.proto = ctx->proto;
			reply_or_nat.nat.pad = 0;
			if (delete_nat_port_v4_session_in_bank(FORWARD_XDP_FLOW_BANK_ACTIVE, &reply_or_nat.nat, session_id) == 0)
				drop_kernel_nat_occupancy();

			build_full_cone_front_flow_key(in_ifindex, ctx, &reply_or_nat.flow);
			front_flow = lookup_flow_v4_active_or_old(&reply_or_nat.flow, &flow_bank);
			if (front_flow && !is_egress_nat_flow(front_flow))
				return XDP_PASS;
			if (!is_full_cone_front_flow(front_flow) || !flow_matches_rule_v4(front_flow, rule))
				return XDP_DROP;
			if (copy_flow_v4(front_flow, &reply_or_nat.flow, front_value) < 0)
				return XDP_DROP;
			if (front_value->nat_addr == 0)
				front_value->nat_addr = rule->nat_addr;
			front_value->flags |= FORWARD_FLOW_FLAG_EGRESS_NAT | FORWARD_FLOW_FLAG_FULL_CONE;
		} else {
			created_front = 1;
			new_session = 1;
			bump_kernel_flow_occupancy();
		}

		build_reply_flow_key_from_front(rule, front_value, ctx->proto, &reply_or_nat.flow);
		reply_flow = lookup_flow_v4_in_bank(flow_bank, &reply_or_nat.flow);
		if (is_full_cone_reply_flow(reply_flow) && copy_flow_v4_session(reply_flow, front_value->session_id, reply_value) == 0) {
			/* reply_value holds the flow's reply entry. */
		} else {
			init_fullnat_reply_value(reply_value, front_value, now);
			reply_value->flags |= FORWARD_FLOW_FLAG_EGRESS_NAT | FORWARD_FLOW_FLAG_FULL_CONE;
			if (is_datagram_proto(ctx->proto)) {
				reply_value->flags |= FORWARD_FLOW_FLAG_COUNTED;
				count_udp_now = 1;
			}
			if (update_flow_v4_in_bank(flow_bank, &reply_or_nat.flow, reply_value, BPF_NOEXIST) < 0) {
				if (created_front) {
					build_full_cone_front_flow_key(in_ifindex, ctx, &reply_or_nat.flow);
					if (delete_flow_v4_session_in_bank(FORWARD_XDP_FLOW_BANK_ACTIVE, &reply_or_nat.flow, session_id) == 0)
						drop_kernel_flow_occupancy();
					reply_or_nat.nat.ifindex = rule->out_ifindex;
					reply_or_nat.nat.nat_addr = front_value->nat_addr;
					reply_or_nat.nat.nat_port = front_value->nat_port;
					reply_or_nat.nat.proto = ctx->proto;
					reply_or_nat.nat.pad = 0;
					if (delete_nat_port_v4_session_in_bank(FORWARD_XDP_FLOW_BANK_ACTIVE, &reply_or_nat.nat, session_id) == 0)
						drop_kernel_nat_occupancy();
				}
				xdp_diag_flow_update_fail();
				return XDP_DROP;
			}
			created_reply = 1;
			bump_kernel_flow_occupancy();
		}
	}

	if (is_datagram_proto(ctx->proto)) {
		if (!created_front && (front_value->last_seen_ns == 0 || now < front_value->last_seen_ns || (now - front_value->last_seen_ns) >= FORWARD_UDP_FLOW_REFRESH_NS)) {
			front_value->last_seen_ns = now;
			update_front = 1;
		}
		if (!created_reply && (reply_value->last_seen_ns == 0 || now < reply_value->last_seen_ns || (now - reply_value->last_seen_ns) >= FORWARD_UDP_FLOW_REFRESH_NS)) {
			reply_value->last_seen_ns = now;
			update_reply = 1;
		}
	} else {
		int close_action = update_full_cone_close_v4(front_value, reply_value, ctx, now);

		if (close_action == FORWARD_TCP_CLOSE_UPDATE) {
			update_front = 1;
			update_reply = 1;
		} else if (close_action == FORWARD_TCP_CLOSE_DELETE) {
			close_complete = 1;
		} else {
			if (!created_front && (front_value->last_seen_ns == 0 || now < front_value->last_seen_ns || (now - front_value->last_seen_ns) >= FORWARD_TCP_FLOW_REFRESH_NS)) {
				front_value->last_seen_ns = now;
				update_front = 1;
			}
			if (!created_reply && (reply_value->last_seen_ns == 0 || now < reply_value->last_seen_ns || (now - reply_value->last_seen_ns) >= FORWARD_TCP_FLOW_REFRESH_NS)) {
				reply_value->last_seen_ns = now;
				update_reply = 1;
			}
		}
	}

	if (update_front) {
		build_full_cone_front_flow_key(in_ifindex, ctx, &reply_or_nat.flow);
		if (store_flow_v4_in_bank(flow_bank, &reply_or_nat.flow, front_value) < 0) {
			xdp_diag_flow_update_fail();
			return XDP_DROP;
		}
	}
	if (update_reply) {
		build_reply_flow_key_from_front(rule, front_value, ctx->proto, &reply_or_nat.flow);
		if (store_flow_v4_in_bank(flow_bank, &reply_or_nat.flow, reply_value) < 0) {
			xdp_diag_flow_update_fail();
			return XDP_DROP;
		}
	}
	if (!created_front && (created_reply || update_front || update_reply)) {
		reply_or_nat.nat.ifindex = rule->out_ifindex;
		reply_or_nat.nat.nat_addr = front_value->nat_addr;
		reply_or_nat.nat.nat_port = front_value->nat_port;
		reply_or_nat.nat.proto = ctx->proto;
		reply_or_nat.nat.pad = 0;
		nat_value.rule_id = rule->rule_id;
		nat_value.session_id = front_value->session_id;
		if (update_nat_port_v4_in_bank(flow_bank, &reply_or_nat.nat, &nat_value, BPF_NOEXIST) == 0)
			bump_kernel_nat_occupancy();
	}
	if (new_session)
		bump_rule_total_conns(rule->rule_id);
	if (count_udp_now)
		bump_rule_datagram_nat(rule->rule_id, ctx->proto);
	if (FORWARD_RULE_TRAFFIC_ENABLED(rule))
		add_rule_traffic_bytes(rule->rule_id, FORWARD_GET_PAYLOAD_LEN(ctx), 0);
	build_reply_flow_key_from_front(rule, front_value, ctx->proto, &close_reply_key);

	target.ifindex = rule->out_ifindex;
	target.src_addr = front_value->nat_addr;
	target.dst_addr = ctx->dst_addr;
	target.src_port = front_value->nat_port;
	target.dst_port = ctx->dst_port;
	redirect_ifindex = prepare_redirect_v4(xdp, ctx, &target);
	if (redirect_ifindex <= 0) {
		xdp_diag_redirect_drop();
		return XDP_DROP;
	}
	if (rewrite_l4_snat(xdp, ctx, front_value->nat_addr, front_value->nat_port) < 0) {
		xdp_diag_rewrite_fail();
		return XDP_ABORTED;
	}
	xdp_diag_redirect_invoked();
	{
		int action = xdp_redirect_ifindex((__u32)redirect_ifindex);

		if (close_complete && action == XDP_REDIRECT)
			delete_fullnat_state(&close_reply_key, reply_value, ctx->proto, flow_bank);
		return action;
	}
}

static __always_inline int handle_fullnat_forward(struct xdp_md *xdp, __u32 in_ifindex, const struct packet_ctx *ctx, const struct rule_value_v4 *rule, const struct flow_value_v4 *existing_front)
{
	struct xdp_dispatch_ctx_v4 *dispatch = lookup_xdp_dispatch_scratch_v4();
	struct flow_key_v4 front_key = {};
	struct flow_key_v4 reply_key = {};
	struct flow_value_v4 *front_value = lookup_xdp_flow_scratch_v4();
	struct flow_value_v4 *reply_value = lookup_xdp_flow_aux_scratch_v4();
	struct flow_value_v4 *front_flow = (struct flow_value_v4 *)existing_front;
	struct flow_value_v4 *reply_flow;
	struct nat_peer_key_v4 peer_key = {};
	__u64 now = bpf_ktime_get_ns();
	__u64 session_id = new_flow_session_id();
	__u32 peer_addr;
	__u16 peer_port;
	__u16 nat_port = 0;
	int created_front = 0;
	int created_reply = 0;
	int update_front = 0;
	int update_reply = 0;
	int new_session = 0;
	int count_udp_now = 0;
	int redirect_ifindex = 0;
	int close_complete = 0;
	__u8 flow_bank = FORWARD_XDP_FLOW_BANK_ACTIVE;

	if (is_full_cone_egress_nat_rule(rule))
		return handle_egress_nat_forward_full_cone(xdp, in_ifindex, ctx, rule);
	if (!front_value || !reply_value)
		return XDP_DROP;
	xdp_diag_v4_fullnat_forward_enter();
	__builtin_memset(front_value, 0, sizeof(*front_value));
	__builtin_memset(reply_value, 0, sizeof(*reply_value));
	build_front_flow_key(in_ifindex, ctx, &front_key);
	if (dispatch && dispatch->have_flow && is_fullnat_front_flow(front_flow))
		flow_bank = dispatch->flow_bank;
	if (!is_fullnat_front_flow(front_flow))
		flow_bank = FORWARD_XDP_FLOW_BANK_ACTIVE;
	if (is_fullnat_front_flow(front_flow) && !flow_matches_rule_v4(front_flow, rule)) {
		if (delete_flow_v4_session_in_bank(flow_bank, &front_key, front_flow->session_id) == 0)
			drop_kernel_flow_occupancy();
		return XDP_DROP;
	}
	if (is_egress_nat_rule(rule) && front_flow && !is_egress_nat_flow(front_flow))
		return XDP_PASS;
	if (is_fullnat_front_flow(front_flow)) {
		*front_value = *front_flow;
		if (front_value->nat_addr == 0)
			front_value->nat_addr = rule->nat_addr;
		if (is_egress_nat_rule(rule))
			front_value->flags |= FORWARD_FLOW_FLAG_EGRESS_NAT;

		build_reply_flow_key_from_front(rule, front_value, ctx->proto, &reply_key);
		reply_flow = lookup_flow_v4_in_bank(flow_bank, &reply_key);
		if (is_fullnat_reply_flow(reply_flow) && copy_flow_v4_session(reply_flow, front_value->session_id, reply_value) == 0) {
			/* reply_value holds the flow's reply entry. */
		} else {
			init_fullnat_reply_value(reply_value, front_value, now);
			if (is_egress_nat_rule(rule))
				reply_value->flags |= FORWARD_FLOW_FLAG_EGRESS_NAT;
			if (is_datagram_proto(ctx->proto))
				reply_value->flags |= FORWARD_FLOW_FLAG_COUNTED;
			if (update_flow_v4_in_bank(flow_bank, &reply_key, reply_value, BPF_NOEXIST) < 0) {
				xdp_diag_flow_update_fail();
				return XDP_DROP;
			}
			xdp_diag_reply_flow_recreated();
			created_reply = 1;
			if (is_datagram_proto(ctx->proto))
				count_udp_now = 1;
		}
		goto have_session;
	}
	if (ctx->proto == IPPROTO_TCP && !is_initial_tcp_syn(ctx))
		return XDP_DROP;

	if (is_egress_nat_rule(rule)) {
		peer_addr = ctx->dst_addr;
		peer_port = ctx->dst_port;
	} else {
		peer_addr = rule->backend_addr;
		peer_port = rule->backend_port;
	}
	if (reserve_nat_peer(xdp, rule, ctx, peer_addr, peer_port, &peer_key, &nat_port, session_id) < 0) {
		xdp_diag_nat_reserve_fail();
		return XDP_DROP;
	}
	init_fullnat_front_value(front_value, rule, ctx, in_ifindex, nat_port, session_id);
	store_packet_macs_v4(xdp, front_value);
	front_value->flags |= FORWARD_FLOW_FLAG_NAT_PEER;
	if (is_egress_nat_rule(rule))
		front_value->flags |= FORWARD_FLOW_FLAG_EGRESS_NAT;
	if (FORWARD_RULE_TRAFFIC_ENABLED(rule))
		front_value->flags |= FORWARD_FLOW_FLAG_TRAFFIC_STATS;
	if (ctx->closing) {
		front_value->flags |= FORWARD_FLOW_FLAG_FRONT_CLOSING;
		front_value->front_close_seen_ns = now;
	}
	front_value->last_seen_ns = now;
	init_fullnat_reply_value(reply_value, front_value, now);
	if (is_datagram_proto(ctx->proto))
		reply_value->flags |= FORWARD_FLOW_FLAG_COUNTED;

	/*
	 * The mapping reserves the reply key, which only a flow opened before ports
	 * were shared can still hold; another CPU may open this flow meanwhile.
	 */
	build_reply_flow_key_from_front(rule, front_value, ctx->proto, &reply_key);
	if (update_flow_v4_in_bank(FORWARD_XDP_FLOW_BANK_ACTIVE, &reply_key, reply_value, BPF_NOEXIST) == 0) {
		if (update_flow_v4_in_bank(FORWARD_XDP_FLOW_BANK_ACTIVE, &front_key, front_value, BPF_NOEXIST) == 0) {
			created_front = 1;
			created_reply = 1;
			new_session = 1;
			if (is_datagram_proto(ctx->proto))
				count_udp_now = 1;
			goto have_session;
		}
		delete_flow_v4_session_in_bank(FORWARD_XDP_FLOW_BANK_ACTIVE, &reply_key, session_id);
	}
	if (delete_nat_peer_v4_session_in_bank(FORWARD_XDP_FLOW_BANK_ACTIVE, &peer_key, session_id) == 0)
		drop_kernel_nat_occupancy();
	front_flow = lookup_flow_v4_active_or_old(&front_key, &flow_bank);
	if (!is_fullnat_front_flow(front_flow) || !flow_matches_rule_v4(front_flow, rule) ||
	    copy_flow_v4(front_flow, &front_key, front_value) < 0) {
		xdp_diag_nat_reserve_fail();
		return XDP_DROP;
	}
	if (front_value->nat_addr == 0)
		front_value->nat_addr = rule->nat_addr;
	if (is_egress_nat_rule(rule))
		front_value->flags |= FORWARD_FLOW_FLAG_EGRESS_NAT;
	build_reply_flow_key_from_front(rule, front_value, ctx->proto, &reply_key);
	reply_flow = lookup_flow_v4_in_bank(flow_bank, &reply_key);
	if (is_fullnat_reply_flow(reply_flow) && copy_flow_v4_session(reply_flow, front_value->session_id, reply_value) == 0)
		goto have_session;
	init_fullnat_reply_value(reply_value, front_value, now);
	if (is_egress_nat_rule(rule))
		reply_value->flags |= FORWARD_FLOW_FLAG_EGRESS_NAT;
	if (is_datagram_proto(ctx->proto))
		reply_value->flags |= FORWARD_FLOW_FLAG_COUNTED;
	if (update_flow_v4_in_bank(flow_bank, &reply_key, reply_value, BPF_NOEXIST) < 0) {
		xdp_diag_flow_update_fail();
		return XDP_DROP;
	}
	xdp_diag_reply_flow_recreated();
	created_reply = 1;
	if (is_datagram_proto(ctx->proto))
		count_udp_now = 1;

have_session:
	if (is_datagram_proto(ctx->proto)) {
		if (!created_front && (front_value->last_seen_ns == 0 || now < front_value->last_seen_ns || (now - front_value->last_seen_ns) >= FORWARD_UDP_FLOW_REFRESH_NS)) {
			front_value->last_seen_ns = now;
			update_front = 1;
		}
		if (!created_reply && (reply_value->last_seen_ns == 0 || now < reply_value->last_seen_ns || (now - reply_value->last_seen_ns) >= FORWARD_UDP_FLOW_REFRESH_NS)) {
			reply_value->last_seen_ns = now;
			update_reply = 1;
		}
	} else {
		int close_action;

		/* The client of an egress NAT is on the LAN, and its reset is its own. */
		if (is_egress_nat_rule(rule) && tcp_packet_is_rst(ctx->proto, ctx->tcp_flags))
			close_action = FORWARD_TCP_CLOSE_DELETE;
		else
			close_action = update_port_forward_close_v4(front_value, reply_value, ctx->proto, ctx->tcp_flags, now);

		if (close_action == FORWARD_TCP_CLOSE_UPDATE) {
			update_front = 1;
			update_reply = 1;
		} else if (close_action == FORWARD_TCP_CLOSE_DELETE) {
			close_complete = 1;
		} else {
			if (!created_front && (front_value->last_seen_ns == 0 || now < front_value->last_seen_ns || (now - front_value->last_seen_ns) >= FORWARD_TCP_FLOW_REFRESH_NS)) {
				front_value->last_seen_ns = now;
				update_front = 1;
			}
			if (!created_reply && (reply_value->last_seen_ns == 0 || now < reply_value->last_seen_ns || (now - reply_value->last_seen_ns) >= FORWARD_TCP_FLOW_REFRESH_NS)) {
				reply_value->last_seen_ns = now;
				update_reply = 1;
			}
		}
	}

	if (update_front) {
		if (store_flow_v4_in_bank(flow_bank, &front_key, front_value) < 0) {
			xdp_diag_flow_update_fail();
			return XDP_DROP;
		}
	}
	if (update_reply) {
		build_reply_flow_key_from_front(rule, front_value, ctx->proto, &reply_key);
		if (store_flow_v4_in_bank(flow_bank, &reply_key, reply_value) < 0) {
			xdp_diag_flow_update_fail();
			return XDP_DROP;
		}
	}
	/* Flows opened before ports were shared reserved nothing here. */
	if (!created_front && (created_reply || update_front || update_reply) &&
	    (front_value->flags & FORWARD_FLOW_FLAG_NAT_PEER) != 0) {
		build_nat_peer_key_from_reply(&reply_key, &peer_key);
		ensure_nat_peer_owner_v4(flow_bank, &peer_key, rule->rule_id, front_value->session_id);
	}
	if (created_front)
		bump_kernel_flow_occupancy();
	if (created_reply)
		bump_kernel_flow_occupancy();
	if (new_session)
		bump_rule_total_conns(rule->rule_id);
	if (count_udp_now)
		bump_rule_datagram_nat(rule->rule_id, ctx->proto);
	if (FORWARD_RULE_TRAFFIC_ENABLED(rule))
		add_rule_traffic_bytes(rule->rule_id, FORWARD_GET_PAYLOAD_LEN(ctx), 0);

	redirect_ifindex = prepare_rule_fullnat_redirect_v4(xdp, ctx, rule, front_value);
	if (redirect_ifindex <= 0) {
		xdp_diag_redirect_drop();
		return XDP_DROP;
	}
	if (rewrite_l4_snat(xdp, ctx, front_value->nat_addr, front_value->nat_port) < 0) {
		xdp_diag_rewrite_fail();
		return XDP_ABORTED;
	}
	if (!is_egress_nat_rule(rule)) {
		if (rewrite_l4_dnat(xdp, ctx, rule->backend_addr, rule->backend_port) < 0) {
			xdp_diag_rewrite_fail();
			return XDP_ABORTED;
		}
	}
	xdp_diag_redirect_invoked();
	{
		int action = xdp_redirect_ifindex((__u32)redirect_ifindex);

		if (close_complete && action == XDP_REDIRECT)
			delete_fullnat_state(&reply_key, reply_value, ctx->proto, flow_bank);
		return action;
	}
}

static __always_inline int handle_fullnat_reply_v6(struct xdp_md *xdp, const struct packet_ctx_v6 *ctx, const struct flow_key_v6 *reply_key, const struct flow_value_v6 *flow, __u8 flow_bank)
{
	struct flow_key_v6 *front_key = lookup_xdp_flow_aux_key_scratch_v6();
	struct flow_value_v6 *reply_value = lookup_xdp_flow_scratch_v6();
	struct flow_value_v6 *front_value = lookup_xdp_flow_aux_scratch_v6();
	struct flow_value_v6 *front_flow;
	__u64 now = bpf_ktime_get_ns();
	int created_front = 0;
	int update_front = 0;
	int update_reply = 0;
	int count_tcp_now = 0;
	int redirect_ifindex = 0;
	int close_complete = 0;

	if (!front_key || !reply_value || !front_value)
		return XDP_DROP;
	*reply_value = *flow;
	if (ctx->proto == IPPROTO_UDP) {
		if (forward_flow_idle_expired(now, reply_value->last_seen_ns, FORWARD_UDP_FLOW_IDLE_NS)) {
			delete_fullnat_state_v6(reply_key, reply_value, ctx->proto, flow_bank);
			return XDP_PASS;
		}
	}

	build_front_flow_key_from_value_v6(reply_value, ctx->proto, front_key);
	front_flow = lookup_flow_v6_in_bank(flow_bank, front_key);
	if (is_fullnat_front_flow_v6(front_flow) && copy_flow_v6_session(front_flow, reply_value->session_id, front_value) == 0) {
		/* front_value holds the flow's front entry. */
	} else {
		*front_value = *reply_value;
		front_value->flags |= FORWARD_FLOW_FLAG_FRONT_ENTRY;
		front_value->flags |= FORWARD_FLOW_FLAG_FULL_NAT;
		created_front = 1;
		update_front = 1;
	}

	if (ctx->proto == IPPROTO_UDP) {
		if (front_value->last_seen_ns == 0 || now < front_value->last_seen_ns || (now - front_value->last_seen_ns) >= FORWARD_UDP_FLOW_REFRESH_NS) {
			front_value->last_seen_ns = now;
			update_front = 1;
		}
		if (reply_value->last_seen_ns == 0 || now < reply_value->last_seen_ns || (now - reply_value->last_seen_ns) >= FORWARD_UDP_FLOW_REFRESH_NS) {
			reply_value->last_seen_ns = now;
			update_reply = 1;
		}
	} else if (tcp_packet_is_rst(ctx->proto, ctx->tcp_flags)) {
		if ((reply_value->flags & FORWARD_FLOW_FLAG_REPLY_SEEN) != 0) {
			if (mark_tcp_flow_reset_v6(front_value, reply_value, FORWARD_FLOW_FLAG_REPLY_CLOSING, now)) {
				update_front = 1;
				update_reply = 1;
			}
		} else {
			close_complete = 1;
		}
	} else {
		int close_action;

		if ((reply_value->flags & FORWARD_FLOW_FLAG_REPLY_SEEN) == 0 && tcp_reply_answers(front_value->flags | reply_value->flags, ctx->tcp_flags)) {
			reply_value->flags |= tcp_reply_seen_flags(ctx->tcp_flags);
			reply_value->flags |= FORWARD_FLOW_FLAG_COUNTED;
			reply_value->last_seen_ns = now;
			update_reply = 1;
			count_tcp_now = 1;
		}
		if ((front_value->flags & FORWARD_FLOW_FLAG_REPLY_SEEN) == 0 && (reply_value->flags & FORWARD_FLOW_FLAG_REPLY_SEEN) != 0) {
			front_value->flags |= tcp_reply_seen_flags(ctx->tcp_flags);
			front_value->last_seen_ns = now;
			update_front = 1;
		}

		close_action = update_tcp_flow_pair_close_v6(front_value, reply_value, ctx->proto, ctx->tcp_flags, FORWARD_FLOW_FLAG_REPLY_CLOSING, now);
		if (close_action == FORWARD_TCP_CLOSE_UPDATE) {
			update_front = 1;
			update_reply = 1;
		} else if (close_action == FORWARD_TCP_CLOSE_DELETE) {
			close_complete = 1;
		} else {
			if (reply_value->last_seen_ns == 0 || now < reply_value->last_seen_ns || (now - reply_value->last_seen_ns) >= FORWARD_TCP_FLOW_REFRESH_NS) {
				reply_value->last_seen_ns = now;
				update_reply = 1;
			}
			if (front_value->last_seen_ns == 0 || now < front_value->last_seen_ns || (now - front_value->last_seen_ns) >= FORWARD_TCP_FLOW_REFRESH_NS) {
				front_value->last_seen_ns = now;
				update_front = 1;
			}
		}
	}

	if (update_front) {
		if (created_front ? update_flow_v6_in_bank(flow_bank, front_key, front_value, BPF_NOEXIST) < 0 :
			store_flow_v6_in_bank(flow_bank, front_key, front_value) < 0)
			return XDP_DROP;
		if (created_front)
			bump_kernel_flow_occupancy();
	}
	if (update_reply) {
		if (store_flow_v6_in_bank(flow_bank, reply_key, reply_value) < 0)
			return XDP_DROP;
	}
	if (count_tcp_now)
		bump_rule_tcp_active(reply_value->rule_id);
	if (FORWARD_FLOW_TRAFFIC_ENABLED(reply_value))
		add_rule_traffic_bytes(reply_value->rule_id, 0, FORWARD_GET_PAYLOAD_LEN(ctx));

	redirect_ifindex = prepare_flow_reply_redirect_v6(xdp, ctx, reply_value);
	if (redirect_ifindex <= 0)
		return XDP_DROP;
	if (rewrite_l4_snat_v6(xdp, ctx, reply_value->front_addr, reply_value->front_port) < 0)
		return XDP_ABORTED;
	if (rewrite_l4_dnat_v6(xdp, ctx, reply_value->client_addr, reply_value->client_port) < 0)
		return XDP_ABORTED;
	{
		int action = xdp_redirect_ifindex((__u32)redirect_ifindex);

		if (close_complete && action == XDP_REDIRECT)
			delete_fullnat_state_v6(reply_key, reply_value, ctx->proto, flow_bank);
		return action;
	}
}

static __always_inline int ensure_fullnat_existing_session_v6(const struct packet_ctx_v6 *ctx, const struct rule_value_v6 *rule, const struct flow_key_v6 *front_key, const struct flow_value_v6 *front_flow, __u8 flow_bank, __u64 now)
{
	struct flow_key_v6 *reply_key = lookup_xdp_flow_aux_key_scratch_v6();
	struct flow_value_v6 *front_value = lookup_xdp_flow_scratch_v6();
	struct flow_value_v6 *reply_value = lookup_xdp_flow_aux_scratch_v6();
	struct flow_value_v6 *reply_flow;
	__u8 state = 0;

	if (!reply_key || !front_value || !reply_value)
		return -1;
	if (flow_bank == FORWARD_XDP_FLOW_BANK_OLD)
		state |= FORWARD_FULLNAT_STATE_FLOW_BANK_OLD;

	/* See copy_flow_v6. */
	if (copy_flow_v6(front_flow, front_key, front_value) < 0)
		return -1;
	if (ipv6_addr_is_zero(front_value->nat_addr))
		copy_ipv6_addr(front_value->nat_addr, rule->nat_addr);

	build_reply_flow_key_from_front_v6(rule, front_value, ctx->proto, reply_key);
	reply_flow = lookup_flow_v6_in_bank(flow_bank, reply_key);
	if (is_fullnat_reply_flow_v6(reply_flow) && copy_flow_v6_session(reply_flow, front_value->session_id, reply_value) == 0)
		return state;

	init_fullnat_reply_value_v6(reply_value, front_value, now);
	if (ctx->proto == IPPROTO_UDP)
		reply_value->flags |= FORWARD_FLOW_FLAG_COUNTED;
	if (update_flow_v6_in_bank(flow_bank, reply_key, reply_value, BPF_NOEXIST) < 0)
		return -1;

	state |= FORWARD_FULLNAT_STATE_CREATED_REPLY;
	if (ctx->proto == IPPROTO_UDP)
		state |= FORWARD_FULLNAT_STATE_COUNT_UDP_NOW;
	return state;
}

/*
 * Opens a flow on the NAT port reserve_nat_peer_v6 reserved for it, whose
 * mapping peer_key names, or carries on with the flow another CPU opened
 * meanwhile; the mapping is given back unless this flow uses it. Returns
 * the flow's FORWARD_FULLNAT_STATE_*, or -1 to drop the packet.
 */
static __always_inline int create_fullnat_session_v6(struct xdp_md *xdp, const struct packet_ctx_v6 *ctx, const struct rule_value_v6 *rule, __u64 now, __u16 nat_port, __u64 session_id, const struct nat_peer_key_v6 *peer_key)
{
	struct flow_key_v6 *front_key = lookup_xdp_flow_key_scratch_v6();
	struct flow_key_v6 *reply_key = lookup_xdp_flow_aux_key_scratch_v6();
	struct flow_value_v6 *front_value = lookup_xdp_flow_scratch_v6();
	struct flow_value_v6 *reply_value = lookup_xdp_flow_aux_scratch_v6();
	struct flow_value_v6 *front_flow;
	__u8 flow_bank = FORWARD_XDP_FLOW_BANK_ACTIVE;
	__u8 state = 0;

	if (!front_key || !reply_key || !front_value || !reply_value)
		goto release;

	build_front_flow_key_v6(xdp->ingress_ifindex, ctx, front_key);
	init_fullnat_front_value_v6(front_value, rule, ctx, xdp->ingress_ifindex, nat_port, session_id);
	front_value->flags |= FORWARD_FLOW_FLAG_NAT_PEER;
	if (load_packet_macs(xdp, front_value->front_mac, front_value->client_mac) < 0)
		goto release;
	if (FORWARD_RULE_TRAFFIC_ENABLED(rule))
		front_value->flags |= FORWARD_FLOW_FLAG_TRAFFIC_STATS;
	if (ctx->closing) {
		front_value->flags |= FORWARD_FLOW_FLAG_FRONT_CLOSING;
		front_value->front_close_seen_ns = now;
	}
	front_value->last_seen_ns = now;

	init_fullnat_reply_value_v6(reply_value, front_value, now);
	if (ctx->proto == IPPROTO_UDP)
		reply_value->flags |= FORWARD_FLOW_FLAG_COUNTED;

	/* The mapping reserves the reply key, which only a flow opened before ports were shared can still hold. */
	build_reply_flow_key_from_front_v6(rule, front_value, ctx->proto, reply_key);
	if (update_flow_v6_in_bank(FORWARD_XDP_FLOW_BANK_ACTIVE, reply_key, reply_value, BPF_NOEXIST) == 0) {
		if (update_flow_v6_in_bank(FORWARD_XDP_FLOW_BANK_ACTIVE, front_key, front_value, BPF_NOEXIST) == 0) {
			state |= FORWARD_FULLNAT_STATE_CREATED_FRONT;
			state |= FORWARD_FULLNAT_STATE_CREATED_REPLY;
			state |= FORWARD_FULLNAT_STATE_NEW_SESSION;
			if (ctx->proto == IPPROTO_UDP)
				state |= FORWARD_FULLNAT_STATE_COUNT_UDP_NOW;
			return state;
		}
		delete_flow_v6_session_in_bank(FORWARD_XDP_FLOW_BANK_ACTIVE, reply_key, session_id);
	}
	if (delete_nat_peer_v6_session_in_bank(FORWARD_XDP_FLOW_BANK_ACTIVE, peer_key, session_id) == 0)
		drop_kernel_nat_occupancy();
	front_flow = lookup_flow_v6_active_or_old(front_key, &flow_bank);
	if (!is_fullnat_front_flow_v6(front_flow) || !flow_matches_rule_v6(front_flow, rule))
		return -1;

	return ensure_fullnat_existing_session_v6(ctx, rule, front_key, front_flow, flow_bank, now);

release:
	if (delete_nat_peer_v6_session_in_bank(FORWARD_XDP_FLOW_BANK_ACTIVE, peer_key, session_id) == 0)
		drop_kernel_nat_occupancy();
	return -1;
}

static __always_inline int prepare_fullnat_forward_v6(struct xdp_md *xdp, const struct packet_ctx_v6 *ctx, const struct rule_value_v6 *rule, __u8 *flow_bank_out)
{
	struct flow_key_v6 *front_key = lookup_xdp_flow_key_scratch_v6();
	struct flow_value_v6 *front_flow;
	struct nat_peer_key_v6 peer_key = {};
	__u64 now = bpf_ktime_get_ns();
	__u64 session_id;
	__u16 nat_port = 0;
	__u8 flow_bank = FORWARD_XDP_FLOW_BANK_ACTIVE;
	int state;

	if (!front_key)
		return -1;

	build_front_flow_key_v6(xdp->ingress_ifindex, ctx, front_key);
	front_flow = lookup_flow_v6_active_or_old(front_key, &flow_bank);
	if (is_fullnat_front_flow_v6(front_flow) && !flow_matches_rule_v6(front_flow, rule)) {
		if (delete_flow_v6_session_in_bank(flow_bank, front_key, front_flow->session_id) == 0)
			drop_kernel_flow_occupancy();
		return -1;
	}
	if (is_fullnat_front_flow_v6(front_flow))
		state = ensure_fullnat_existing_session_v6(ctx, rule, front_key, front_flow, flow_bank, now);
	else {
		if (ctx->proto == IPPROTO_TCP && !is_initial_tcp_syn_v6(ctx))
			return -2;
		session_id = new_flow_session_id();
		if (reserve_nat_peer_v6(rule, ctx, &peer_key, &nat_port, session_id) < 0)
			return -1;
		state = create_fullnat_session_v6(xdp, ctx, rule, now, nat_port, session_id, &peer_key);
	}
	if (state >= 0 && flow_bank_out) {
		if ((state & FORWARD_FULLNAT_STATE_FLOW_BANK_OLD) != 0)
			*flow_bank_out = FORWARD_XDP_FLOW_BANK_OLD;
		else
			*flow_bank_out = FORWARD_XDP_FLOW_BANK_ACTIVE;
	}
	return state;
}

static __always_inline int finalize_fullnat_forward_v6(struct xdp_md *xdp, const struct packet_ctx_v6 *ctx, const struct rule_value_v6 *rule, __u8 state, __u8 flow_bank)
{
	struct flow_key_v6 *front_key = lookup_xdp_flow_key_scratch_v6();
	struct flow_key_v6 *reply_key = lookup_xdp_flow_aux_key_scratch_v6();
	struct flow_value_v6 *front_value = lookup_xdp_flow_scratch_v6();
	struct flow_value_v6 *reply_value = lookup_xdp_flow_aux_scratch_v6();
	__u64 now = bpf_ktime_get_ns();
	__u8 update_front = 0;
	__u8 update_reply = 0;
	int close_complete = 0;

	if (!front_key || !reply_key || !front_value || !reply_value)
		return XDP_DROP;

	if (ctx->proto == IPPROTO_UDP) {
		if ((state & FORWARD_FULLNAT_STATE_CREATED_FRONT) == 0 &&
			(front_value->last_seen_ns == 0 || now < front_value->last_seen_ns || (now - front_value->last_seen_ns) >= FORWARD_UDP_FLOW_REFRESH_NS)) {
			front_value->last_seen_ns = now;
			update_front = 1;
		}
		if ((state & FORWARD_FULLNAT_STATE_CREATED_REPLY) == 0 &&
			(reply_value->last_seen_ns == 0 || now < reply_value->last_seen_ns || (now - reply_value->last_seen_ns) >= FORWARD_UDP_FLOW_REFRESH_NS)) {
			reply_value->last_seen_ns = now;
			update_reply = 1;
		}
	} else {
		int close_action = update_port_forward_close_v6(front_value, reply_value, ctx->proto, ctx->tcp_flags, now);

		if (close_action == FORWARD_TCP_CLOSE_UPDATE) {
			update_front = 1;
			update_reply = 1;
		} else if (close_action == FORWARD_TCP_CLOSE_DELETE) {
			close_complete = 1;
		} else {
			if ((state & FORWARD_FULLNAT_STATE_CREATED_FRONT) == 0 &&
				(front_value->last_seen_ns == 0 || now < front_value->last_seen_ns || (now - front_value->last_seen_ns) >= FORWARD_TCP_FLOW_REFRESH_NS)) {
				front_value->last_seen_ns = now;
				update_front = 1;
			}
			if ((state & FORWARD_FULLNAT_STATE_CREATED_REPLY) == 0 &&
				(reply_value->last_seen_ns == 0 || now < reply_value->last_seen_ns || (now - reply_value->last_seen_ns) >= FORWARD_TCP_FLOW_REFRESH_NS)) {
				reply_value->last_seen_ns = now;
				update_reply = 1;
			}
		}
	}

	if (update_front) {
		if (store_flow_v6_in_bank(flow_bank, front_key, front_value) < 0)
			return XDP_DROP;
	}
	if (update_reply) {
		build_reply_flow_key_from_front_v6(rule, front_value, ctx->proto, reply_key);
		if (store_flow_v6_in_bank(flow_bank, reply_key, reply_value) < 0)
			return XDP_DROP;
	}
	/* Flows opened before ports were shared hold their exclusive port as they are. */
	if ((state & FORWARD_FULLNAT_STATE_CREATED_FRONT) == 0 &&
	    ((state & FORWARD_FULLNAT_STATE_CREATED_REPLY) != 0 || update_front || update_reply) &&
	    (front_value->flags & FORWARD_FLOW_FLAG_NAT_PEER) != 0) {
		struct nat_peer_key_v6 peer_key = {};

		build_reply_flow_key_from_front_v6(rule, front_value, ctx->proto, reply_key);
		build_nat_peer_key_from_reply_v6(reply_key, &peer_key);
		ensure_nat_peer_owner_v6(flow_bank, &peer_key, rule->rule_id, front_value->session_id);
	}
	if ((state & FORWARD_FULLNAT_STATE_CREATED_FRONT) != 0)
		bump_kernel_flow_occupancy();
	if ((state & FORWARD_FULLNAT_STATE_CREATED_REPLY) != 0)
		bump_kernel_flow_occupancy();
	if ((state & FORWARD_FULLNAT_STATE_NEW_SESSION) != 0)
		bump_rule_total_conns(rule->rule_id);
	if ((state & FORWARD_FULLNAT_STATE_COUNT_UDP_NOW) != 0)
		bump_rule_udp_nat(rule->rule_id);
	if (FORWARD_RULE_TRAFFIC_ENABLED(rule))
		add_rule_traffic_bytes(rule->rule_id, FORWARD_GET_PAYLOAD_LEN(ctx), 0);

	int redirect_ifindex = prepare_rule_fullnat_redirect_v6(xdp, ctx, rule, front_value);
	if (redirect_ifindex <= 0)
		return XDP_DROP;
	if (rewrite_l4_snat_v6(xdp, ctx, front_value->nat_addr, front_value->nat_port) < 0)
		return XDP_ABORTED;
	if (rewrite_l4_dnat_v6(xdp, ctx, rule->backend_addr, rule->backend_port) < 0)
		return XDP_ABORTED;
	build_reply_flow_key_from_front_v6(rule, front_value, ctx->proto, reply_key);
	{
		int action = xdp_redirect_ifindex((__u32)redirect_ifindex);

		if (close_complete && action == XDP_REDIRECT)
			delete_fullnat_state_v6(reply_key, reply_value, ctx->proto, flow_bank);
		return action;
	}
}

static __always_inline int handle_fullnat_forward_v6(struct xdp_md *xdp, const struct packet_ctx_v6 *ctx, const struct rule_value_v6 *rule, __u8 existing_flow_bank)
{
	__u8 flow_bank = existing_flow_bank;
	int state = prepare_fullnat_forward_v6(xdp, ctx, rule, &flow_bank);

	if (state == -2)
		return XDP_PASS;
	if (state < 0)
		return XDP_DROP;
	return finalize_fullnat_forward_v6(xdp, ctx, rule, (__u8)state, flow_bank);
}

static __always_inline int forward_xdp_v4_impl(struct xdp_md *xdp)
{
	struct xdp_dispatch_ctx_v4 *dispatch = lookup_xdp_dispatch_scratch_v4();
	struct flow_value_v4 *flow;
	struct rule_value_v4 *rule;
	__u32 in_ifindex;

	if (!dispatch)
		return XDP_PASS;
	dispatch->flow_bank = FORWARD_XDP_FLOW_BANK_ACTIVE;
	dispatch->have_flow = 0;
	dispatch->have_rule = 0;

	if (parse_ipv4_l4(xdp, &dispatch->ctx) < 0)
		return XDP_PASS;

	in_ifindex = xdp->ingress_ifindex;
	dispatch->in_ifindex = in_ifindex;
	build_front_flow_key(in_ifindex, &dispatch->ctx, &dispatch->flow_key);

	/* Handlers work on this checked copy; see copy_flow_v4. */
	flow = lookup_flow_v4_active_or_old(&dispatch->flow_key, &dispatch->flow_bank);
	if (flow && copy_flow_v4(flow, &dispatch->flow_key, &dispatch->flow_value) == 0) {
		flow = &dispatch->flow_value;
		dispatch->have_flow = 1;
		if (is_fullnat_front_flow(flow)) {
			rule = lookup_rule_v4_for_ifindex(in_ifindex, &dispatch->ctx);
			if (!is_fullnat_rule(rule))
				return XDP_PASS;
			dispatch->rule_value = *rule;
			dispatch->have_rule = 1;
			if (!is_egress_nat_rule(rule) && local_dst_mac_mismatch(xdp, in_ifindex, dispatch->ctx.rule_wildcard_addr))
				return XDP_PASS;
			bpf_tail_call(xdp, &xdp_prog_chain, FORWARD_XDP_PROG_V4_FULLNAT_FORWARD);
			return XDP_PASS;
		}
		if (is_fullnat_reply_flow(flow)) {
			bpf_tail_call(xdp, &xdp_prog_chain, FORWARD_XDP_PROG_V4_FULLNAT_REPLY);
			return XDP_PASS;
		}
		xdp_diag_v4_transparent_reply_flow_hit();
		bpf_tail_call(xdp, &xdp_prog_chain, FORWARD_XDP_PROG_V4_TRANSPARENT);
		return XDP_PASS;
	}
	flow = lookup_reply_flow_v4(&dispatch->flow_key, &dispatch->flow_bank);
	if (flow && copy_flow_v4(flow, &dispatch->flow_key, &dispatch->flow_value) == 0 &&
		is_fullnat_reply_flow(&dispatch->flow_value)) {
		dispatch->have_flow = 1;
		bpf_tail_call(xdp, &xdp_prog_chain, FORWARD_XDP_PROG_V4_FULLNAT_REPLY);
		return XDP_PASS;
	}

	rule = lookup_rule_v4_for_ifindex(in_ifindex, &dispatch->ctx);
	if (!rule) {
		xdp_diag_v4_transparent_no_match_pass();
		return XDP_PASS;
	}
	dispatch->rule_value = *rule;
	dispatch->have_rule = 1;
	if (is_fullnat_rule(rule)) {
		if (is_egress_nat_rule(rule) && egress_nat_dst_is_local_v4(dispatch->ctx.dst_addr))
			return XDP_PASS;
		if (egress_nat_dst_mac_mismatch(xdp, rule))
			return XDP_PASS;
		if (!is_egress_nat_rule(rule) && local_dst_mac_mismatch(xdp, in_ifindex, dispatch->ctx.rule_wildcard_addr))
			return XDP_PASS;
		bpf_tail_call(xdp, &xdp_prog_chain, FORWARD_XDP_PROG_V4_FULLNAT_FORWARD);
		return XDP_PASS;
	}
	xdp_diag_v4_transparent_forward_rule_hit();
	bpf_tail_call(xdp, &xdp_prog_chain, FORWARD_XDP_PROG_V4_TRANSPARENT);
	return XDP_PASS;
}

static __always_inline int forward_xdp_v4_transparent_impl(struct xdp_md *xdp)
{
	struct xdp_dispatch_ctx_v4 *dispatch = lookup_xdp_dispatch_scratch_v4();
	struct rule_value_v4 *rule;

	if (!dispatch)
		return XDP_PASS;
	xdp_diag_v4_transparent_enter();

	if (dispatch->have_flow) {
		if (is_fullnat_front_flow(&dispatch->flow_value) || is_fullnat_reply_flow(&dispatch->flow_value))
			return XDP_PASS;
		return handle_transparent_reply(xdp, &dispatch->ctx, &dispatch->flow_key, &dispatch->flow_value, dispatch->flow_bank);
	}

	if (!dispatch->have_rule) {
		rule = lookup_rule_v4_for_ifindex(dispatch->in_ifindex, &dispatch->ctx);
		if (!rule)
			return XDP_PASS;
		dispatch->rule_value = *rule;
		dispatch->have_rule = 1;
	}

	if (is_fullnat_rule(&dispatch->rule_value))
		return XDP_PASS;
	return handle_transparent_forward(xdp, dispatch->in_ifindex, &dispatch->ctx, &dispatch->rule_value);
}

static __always_inline int forward_xdp_v4_fullnat_forward_impl(struct xdp_md *xdp)
{
	struct xdp_dispatch_ctx_v4 *dispatch = lookup_xdp_dispatch_scratch_v4();
	struct flow_value_v4 *flow = NULL;
	struct rule_value_v4 *rule;

	if (!dispatch)
		return XDP_PASS;

	if (dispatch->have_flow && is_fullnat_front_flow(&dispatch->flow_value))
		flow = &dispatch->flow_value;

	if (!dispatch->have_rule) {
		rule = lookup_rule_v4_for_ifindex(dispatch->in_ifindex, &dispatch->ctx);
		if (!rule)
			return XDP_PASS;
		dispatch->rule_value = *rule;
		dispatch->have_rule = 1;
	}
	rule = &dispatch->rule_value;

	if (!is_fullnat_rule(rule))
		return XDP_PASS;
	if (is_egress_nat_rule(rule) && egress_nat_dst_is_local_v4(dispatch->ctx.dst_addr))
		return XDP_PASS;
	if (egress_nat_dst_mac_mismatch(xdp, rule))
		return XDP_PASS;
	if (!is_egress_nat_rule(rule) && local_dst_mac_mismatch(xdp, dispatch->in_ifindex, dispatch->ctx.rule_wildcard_addr))
		return XDP_PASS;
	return handle_fullnat_forward(xdp, dispatch->in_ifindex, &dispatch->ctx, rule, flow);
}

static __always_inline int forward_xdp_v4_fullnat_reply_impl(struct xdp_md *xdp)
{
	struct xdp_dispatch_ctx_v4 *dispatch = lookup_xdp_dispatch_scratch_v4();

	if (!dispatch)
		return XDP_PASS;

	if (!dispatch->have_flow || !is_fullnat_reply_flow(&dispatch->flow_value))
		return XDP_PASS;
	return handle_fullnat_reply(xdp, &dispatch->ctx, &dispatch->flow_key, &dispatch->flow_value, dispatch->flow_bank);
}

static __always_inline int forward_xdp_v6_impl(struct xdp_md *xdp)
{
	struct xdp_dispatch_ctx_v6 *dispatch = lookup_xdp_dispatch_scratch_v6();
	struct flow_value_v6 *flow_v6;
	struct rule_value_v6 *rule_v6;

	if (!dispatch)
		return XDP_PASS;
	dispatch->flow_bank = FORWARD_XDP_FLOW_BANK_ACTIVE;
	dispatch->have_flow = 0;
	dispatch->have_rule = 0;

	if (parse_ipv6_l4(xdp, &dispatch->ctx) < 0)
		return XDP_PASS;

	dispatch->in_ifindex = xdp->ingress_ifindex;
	build_front_flow_key_v6(dispatch->in_ifindex, &dispatch->ctx, &dispatch->flow_key);
	flow_v6 = lookup_flow_v6_active_or_old(&dispatch->flow_key, &dispatch->flow_bank);
	if (flow_v6 && copy_flow_v6(flow_v6, &dispatch->flow_key, &dispatch->flow_value) == 0) {
		flow_v6 = &dispatch->flow_value;
		dispatch->have_flow = 1;
		if (is_fullnat_front_flow_v6(flow_v6)) {
			rule_v6 = lookup_rule_v6_for_ifindex(dispatch->in_ifindex, &dispatch->ctx);
			if (!is_fullnat_rule_v6(rule_v6))
				return XDP_PASS;
			dispatch->rule_value = *rule_v6;
			dispatch->have_rule = 1;
			if (local_dst_mac_mismatch(xdp, dispatch->in_ifindex, dispatch->ctx.rule_wildcard_addr))
				return XDP_PASS;
			bpf_tail_call(xdp, &xdp_prog_chain, FORWARD_XDP_PROG_V6_FULLNAT_FORWARD);
			return XDP_PASS;
		}
		if (is_fullnat_reply_flow_v6(flow_v6)) {
			bpf_tail_call(xdp, &xdp_prog_chain, FORWARD_XDP_PROG_V6_FULLNAT_REPLY);
			return XDP_PASS;
		}
		return XDP_PASS;
	}

	rule_v6 = lookup_rule_v6_for_ifindex(dispatch->in_ifindex, &dispatch->ctx);
	if (!is_fullnat_rule_v6(rule_v6))
		return XDP_PASS;
	dispatch->rule_value = *rule_v6;
	dispatch->have_rule = 1;
	if (local_dst_mac_mismatch(xdp, dispatch->in_ifindex, dispatch->ctx.rule_wildcard_addr))
		return XDP_PASS;
	bpf_tail_call(xdp, &xdp_prog_chain, FORWARD_XDP_PROG_V6_FULLNAT_FORWARD);
	return XDP_PASS;
}

static __always_inline int forward_xdp_v6_fullnat_forward_impl(struct xdp_md *xdp)
{
	struct xdp_dispatch_ctx_v6 *dispatch = lookup_xdp_dispatch_scratch_v6();
	struct rule_value_v6 *rule_v6;

	if (!dispatch)
		return XDP_PASS;
	if (!dispatch->have_rule) {
		rule_v6 = lookup_rule_v6_for_ifindex(dispatch->in_ifindex, &dispatch->ctx);
		if (!rule_v6)
			return XDP_PASS;
		dispatch->rule_value = *rule_v6;
		dispatch->have_rule = 1;
	}

	rule_v6 = &dispatch->rule_value;
	if (!is_fullnat_rule_v6(rule_v6))
		return XDP_PASS;
	if (local_dst_mac_mismatch(xdp, dispatch->in_ifindex, dispatch->ctx.rule_wildcard_addr))
		return XDP_PASS;
	return handle_fullnat_forward_v6(xdp, &dispatch->ctx, rule_v6, dispatch->flow_bank);
}

static __always_inline int forward_xdp_v6_fullnat_reply_impl(struct xdp_md *xdp)
{
	struct xdp_dispatch_ctx_v6 *dispatch = lookup_xdp_dispatch_scratch_v6();

	if (!dispatch)
		return XDP_PASS;

	if (!dispatch->have_flow || !is_fullnat_reply_flow_v6(&dispatch->flow_value))
		return XDP_PASS;
	return handle_fullnat_reply_v6(xdp, &dispatch->ctx, &dispatch->flow_key, &dispatch->flow_value, dispatch->flow_bank);
}

SEC("xdp")
int forward_xdp(struct xdp_md *xdp)
{
	__be16 proto = forward_xdp_eth_proto(xdp);

	if (proto == bpf_htons(ETH_P_IP))
		bpf_tail_call(xdp, &xdp_prog_chain, FORWARD_XDP_PROG_V4);
	else if (proto == bpf_htons(ETH_P_IPV6))
		bpf_tail_call(xdp, &xdp_prog_chain, FORWARD_XDP_PROG_V6);
	return XDP_PASS;
}

SEC("xdp")
int forward_xdp_v4(struct xdp_md *xdp)
{
	return forward_xdp_v4_impl(xdp);
}

SEC("xdp")
int forward_xdp_v6(struct xdp_md *xdp)
{
	return forward_xdp_v6_impl(xdp);
}

SEC("xdp")
int forward_xdp_v4_transparent(struct xdp_md *xdp)
{
	return forward_xdp_v4_transparent_impl(xdp);
}

SEC("xdp")
int forward_xdp_v4_fullnat_forward(struct xdp_md *xdp)
{
	return forward_xdp_v4_fullnat_forward_impl(xdp);
}

SEC("xdp")
int forward_xdp_v4_fullnat_reply(struct xdp_md *xdp)
{
	return forward_xdp_v4_fullnat_reply_impl(xdp);
}

SEC("xdp")
int forward_xdp_v6_fullnat_forward(struct xdp_md *xdp)
{
	return forward_xdp_v6_fullnat_forward_impl(xdp);
}

SEC("xdp")
int forward_xdp_v6_fullnat_reply(struct xdp_md *xdp)
{
	return forward_xdp_v6_fullnat_reply_impl(xdp);
}

char _license[] SEC("license") = "GPL";
