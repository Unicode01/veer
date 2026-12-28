// SPDX-License-Identifier: GPL-2.0-only
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/if_vlan.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/pkt_cls.h>
#include <linux/socket.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <stddef.h>

#include "include/bpf_endian.h"
#include "include/bpf_helpers.h"
#include "include/forward_addr_helpers.h"
#include "include/forward_flow_time.h"

#define ICMP_ECHOREPLY 0
#define ICMP_DEST_UNREACH 3
#define ICMP_ECHO 8
#define ICMP_TIME_EXCEEDED 11
#define ICMP_PARAMETERPROB 12
#define ICMPV6_ECHO_REQUEST 128
#define ICMPV6_ECHO_REPLY 129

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
	__u8 egress_src_mac[ETH_ALEN];
	__u8 egress_dst_mac[ETH_ALEN];
	/* In hairpin_v4 entries only: the forward's inbound interface. */
	__u32 hairpin_in_ifindex;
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

/*
 * How the core last sent one direction of a NAT flow or the reply direction
 * of a transparent one, kept in that direction's flow entry so the
 * dispatcher can send the next packet straight from its flow lookup
 * (try_front_flow_fast_v4, try_reply_flow_fast_v4). stamp ties the record to
 * the fast-path window that began at the entry's last_seen_ns and to one
 * generation of tc_flow_cache_state_v4 (flow_fast_stamp_v4): the slow path
 * renewing last_seen_ns or user space bumping the generation retires it. The
 * record is written in place (remember_flow_fast_v4) and read under stamp
 * checks on both sides of the copy.
 */
struct flow_fast_v4 {
	__u32 stamp;
	__u32 out_ifindex;
	/* The port the recorded packet entered, which a reply's key may not name. */
	__u32 in_ifindex;
	/*
	 * Egress NAT: full-cone front entries serve every destination, and the
	 * record serves this one. Port forward front entries: the backend the
	 * packet is translated to, with dst_port.
	 */
	__u32 dst_addr;
	/* Largest non-GSO IPv4 length the FIB accepted for the next hop. */
	__u16 max_len;
	__u8 dmac[ETH_ALEN];
	__u8 smac[ETH_ALEN];
	/* The destination MAC the recorded packet arrived with. */
	__u8 in_dmac[ETH_ALEN];
	__u16 dst_port;
	/* The VLAN ID the packet is tagged with for out_ifindex, 0 for none. */
	__u16 vlan;
};

/*
 * A hot restart from an older daemon copies its flow entries into this
 * layout when their value is a prefix listed in kernelTCMapLayoutRules, and
 * zero-fills the rest. Grow this struct only by appending fields that read
 * zero as unset, and list the previous size there; any other change makes
 * that hot restart cold.
 */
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
	/*
	 * The LAN device an egress NAT flow belongs to: its index in terminals,
	 * 0 for none. Both entries of the flow carry it, so neither direction
	 * looks the device up by address again. It takes the four bytes that
	 * were padding, which every writer has always zeroed.
	 */
	__u32 terminal;
	__u64 last_seen_ns;
	__u64 front_close_seen_ns;
	__u64 rule_revision;
	__u64 session_id;
	struct flow_fast_v4 fast;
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
	/* FORWARD_NAT_PORT_*: whether the port serves one mapping or one per peer. */
	__u32 mode;
	__u64 session_id;
};

/*
 * One mapping on a shared NAT port: the port's class key and the peer the
 * mapping talks to (an egress NAT flow's destination, a port forward's
 * backend), so a port serves one flow per peer like Linux nf_nat.
 */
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

struct reply_l2_value_v4 {
	__u8 front_mac[ETH_ALEN];
	__u8 client_mac[ETH_ALEN];
};

/* Next hop resolved by a FIB lookup on a slow path, keyed like that lookup. */
struct tc_l2_key_v4 {
	__u32 ifindex;
	__u32 src_addr;
	__u32 dst_addr;
};

struct tc_l2_value_v4 {
	__u8 dmac[ETH_ALEN];
	__u8 smac[ETH_ALEN];
	__u32 out_ifindex;
	/* Largest non-GSO IPv4 length the FIB accepted for this next hop. */
	__u32 max_len;
	__u32 pad;
	/*
	 * When the FIB last named this next hop, in the entries of transparent
	 * forwards (TC_REDIRECT_CONFIRM); 0 in the others'.
	 */
	__u64 confirmed_ns;
};

struct tc_flow_cache_state_v4 {
	/* A fast-path record made under another generation is stale. */
	__u32 generation;
	/*
	 * Whether the core records fast-path records at all (kernel_tc_flow_cache):
	 * 0, or FORWARD_TC_FLOW_CACHE_ON with the settings the fast paths read here.
	 */
	__u32 enabled;
};

#define FORWARD_TC_FLOW_CACHE_ON 0x1U
/* FORWARD_NAT_CONFIG_FLAG_MARK_LAN_SENDER, for the fast paths. */
#define FORWARD_TC_FLOW_CACHE_MARK_LAN_SENDER 0x2U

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

/*
 * The IPv6 flow cache record; see struct flow_fast_v4. A port forward's
 * front record names the backend in dst_addr and dst_port.
 */
struct flow_fast_v6 {
	__u32 stamp;
	__u32 out_ifindex;
	__u32 in_ifindex;
	/* Largest non-GSO IPv6 length the FIB accepted for the next hop. */
	__u16 max_len;
	__u16 dst_port;
	__u8 dmac[ETH_ALEN];
	__u8 smac[ETH_ALEN];
	__u8 in_dmac[ETH_ALEN];
	/* The VLAN ID the packet is tagged with for out_ifindex, 0 for none. */
	__u16 vlan;
	__u8 dst_addr[16];
	__u32 pad2;
};

/*
 * Like flow_value_v4, a hot restart from an older daemon copies these
 * entries into this layout when their value is a prefix listed in
 * kernelTCMapLayoutRules, so grow it only by appending fields that read zero
 * as unset.
 */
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
	struct flow_fast_v6 fast;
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
	/* What a first fragment's record says of its terminal: FORWARD_TC_FRAGMENT_*. */
	__u32 fragment;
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
/* The terminal table: per-device counters, rate limits and blocking. */
volatile const __u32 forward_load_terminals = 0;
#define FORWARD_TERMINALS_ON (forward_load_terminals != 0)
/*
 * Pacing of the terminal table's rate limits (Linux 5.18, bpf_skb_set_tstamp;
 * only with the table on): see struct terminal_limit.
 */
volatile const __u32 forward_load_terminal_pacing = 0;
#define FORWARD_TERMINAL_PACING_ON (forward_load_terminal_pacing != 0)
/* The handshake times of egress NAT connections: see tcp_latency_v4. */
volatile const __u32 forward_load_tcp_latency = 0;
#define FORWARD_TCP_LATENCY_ON (forward_load_tcp_latency != 0)
/*
 * bpf_ktime_get_ns for what needs better than the tick of the coarse clock,
 * which the loader puts in place of that helper everywhere else: a number of
 * its own (KTIME_GET_NS_PRECISE, veer-ebpf/src/asm.rs) that the loader turns
 * into the helper's after that.
 */
static __u64 (*const forward_ktime_get_ns_precise)(void) = (void *)0x7eec105;
/*
 * The bridge path kfunc of the optional kernel module (tc_bridge_links). Off,
 * the loader also turns its call into the poison helper call, so the
 * programs hold no reference to the module.
 */
volatile const __u32 forward_load_bridge_kfunc = 0;
#define FORWARD_BRIDGE_KFUNC_ON (forward_load_bridge_kfunc != 0)

#ifndef FORWARD_TC_PREFER_REDIRECT_NEIGH
#define FORWARD_TC_PREFER_REDIRECT_NEIGH 0
#endif

struct packet_ctx {
	__be32 src_addr;
	__be32 dst_addr;
	__u8 proto;
	__u8 icmp_type;
	__u8 tcp_flags;
	__u8 has_l4_checksum;
	__u8 closing;
	__u8 tos;
	__u8 rule_wildcard_addr;
	/* FORWARD_IP_FLAG_*: DF, and whether this is a datagram's first fragment. */
	__u8 ip_flags;
	__u16 src_port;
	__u16 dst_port;
	__u16 tot_len;
	/* The L4 header's length, for the segment size of a GSO packet. */
	__u8 l4_hdr_len;
	int l3_off;
	int l4_off;
	int l4_check_off;
	int l4_src_off;
	int l4_dst_off;
	__u64 l4_addr_csum_flags;
	__u64 l4_port_csum_flags;
	/* Set only while traffic stats are on. */
	__u16 payload_len;
};

struct packet_ctx_v6 {
	__u8 src_addr[16];
	__u8 dst_addr[16];
	__u8 proto;
	__u8 tcp_flags;
	__u8 has_l4_checksum;
	__u8 closing;
	__u8 rule_wildcard_addr;
	__u16 src_port;
	__u16 dst_port;
	__u16 tot_len;
	int l3_off;
	int l4_off;
	int l4_check_off;
	int l4_src_off;
	int l4_dst_off;
	__u64 l4_addr_csum_flags;
	__u64 l4_port_csum_flags;
	/* Set only while traffic stats are on. */
	__u16 payload_len;
};

struct tc_dispatch_ctx_v4 {
	struct packet_ctx ctx;
	struct flow_key_v4 flow_key;
	struct flow_value_v4 flow_value;
	struct rule_value_v4 rule_value;
	__u32 plugin_chain_index;
	__u32 plugin_pre_count;
	__u32 plugin_post_count;
	__u32 plugin_pre_mask;
	__u32 plugin_post_mask;
	__u32 plugin_apply_count;
	__u32 plugin_apply_mask;
	__u32 plugin_chain_bank;
	__u32 plugin_core_enable;
	int plugin_final_action;
	__u32 plugin_pipeline_active;
	__u32 plugin_metadata_enable;
	__u8 have_flow;
	__u8 have_rule;
	__u8 flow_bank;
	/* FORWARD_TC_POLICY_ACTIVE_*: a policy hook runs on this packet's chain. */
	__u8 policy_active;
	/* The egress the pre_forward chain chose (forward direction only). */
	__u32 policy_egress;
	__u32 policy_flags;
};

struct tc_plugin_config_v4 {
	__u32 pre_forward_count;
	__u32 post_lookup_count;
	__u32 pre_reply_count;
	__u32 post_reply_count;
	__u32 forward_core_enable;
	__u32 reply_core_enable;
	__u32 active_bank;
	__u32 pre_forward_global_mask;
	__u32 post_lookup_global_mask;
	__u32 pre_reply_global_mask;
	__u32 post_reply_global_mask;
	__u32 egress_pre_forward_global_mask;
	__u32 egress_post_lookup_global_mask;
	__u32 egress_pre_reply_global_mask;
	__u32 egress_post_reply_global_mask;
	__u32 post_apply_count;
	__u32 post_reply_apply_count;
	__u32 post_apply_global_mask;
	__u32 post_reply_apply_global_mask;
	__u32 egress_post_apply_global_mask;
	__u32 egress_reply_apply_global_mask;
	__u32 pre_forward_metadata_mask;
	__u32 post_lookup_metadata_mask;
	__u32 post_apply_metadata_mask;
	__u32 pre_reply_metadata_mask;
	__u32 post_reply_metadata_mask;
	__u32 reply_apply_metadata_mask;
	/* The hooks that write the policy record (tc_policy_v1), per stage. */
	__u32 pre_forward_policy_mask;
	__u32 pre_forward_egress_mask;
	__u32 pre_reply_policy_mask;
	__u32 post_reply_policy_mask;
	/*
	 * The pre_forward hooks that only need the packets the flow cache does
	 * not serve (flow_cache: "new_flows"): they do not keep the cache off.
	 */
	__u32 pre_forward_new_flows_mask;
};

struct tc_plugin_if_key_v4 {
	__u32 ifindex;
	__u32 bank;
	__u32 attach;
};

struct tc_plugin_if_value_v4 {
	__u32 pre_forward_mask;
	__u32 post_lookup_mask;
	__u32 pre_reply_mask;
	__u32 post_reply_mask;
	__u32 post_apply_mask;
	__u32 reply_apply_mask;
};

struct tc_plugin_ctx_v4 {
	__u32 ifindex;
	__u32 src_addr;
	__u32 dst_addr;
	__u32 rule_id;
	__u32 backend_addr;
	__u32 out_ifindex;
	__u32 nat_addr;
	__u16 src_port;
	__u16 dst_port;
	__u16 backend_port;
	__u16 rule_flags;
	__u8 proto;
	__u8 rule_wildcard_addr;
	__u8 have_rule;
	__u8 have_flow;
	__u8 direction;
	__u8 pad[3];
	__u32 front_addr;
	__u32 client_addr;
	__u16 front_port;
	__u16 client_port;
	__u16 nat_port;
	__u16 pad1;
	int final_action;
};

struct tc_dispatch_ctx_v6 {
	struct packet_ctx_v6 ctx;
	struct flow_key_v6 flow_key;
	struct flow_value_v6 flow_value;
	struct rule_value_v6 rule_value;
	__u32 plugin_chain_index;
	__u32 plugin_pre_count;
	__u32 plugin_post_count;
	__u32 plugin_pre_mask;
	__u32 plugin_post_mask;
	__u32 plugin_apply_count;
	__u32 plugin_apply_mask;
	__u32 plugin_chain_bank;
	__u32 plugin_core_enable;
	int plugin_final_action;
	__u32 plugin_pipeline_active;
	__u32 plugin_metadata_enable;
	__u8 have_flow;
	__u8 have_rule;
	__u8 flow_bank;
	__u8 policy_active;
	__u32 policy_egress;
	__u32 policy_flags;
};

struct tc_plugin_ctx_v6 {
	__u32 ifindex;
	__u32 rule_id;
	__u32 out_ifindex;
	__u16 src_port;
	__u16 dst_port;
	__u16 backend_port;
	__u16 rule_flags;
	__u8 proto;
	__u8 rule_wildcard_addr;
	__u8 have_rule;
	__u8 have_flow;
	__u8 direction;
	__u8 pad[3];
	__u8 src_addr[16];
	__u8 dst_addr[16];
	__u8 backend_addr[16];
	__u8 nat_addr[16];
	__u8 front_addr[16];
	__u8 client_addr[16];
	__u16 front_port;
	__u16 client_port;
	__u16 nat_port;
	__u16 pad1;
	int final_action;
};

#define FORWARD_TC_PACKET_METADATA_MAX_NAMESPACES 32
#define FORWARD_TC_PACKET_METADATA_PAYLOAD_BYTES 64

struct tc_packet_metadata_value_v1 {
	__u64 generation;
	__u32 schema_version;
	__u16 payload_len;
	__u16 capacity;
	__u8 payload[FORWARD_TC_PACKET_METADATA_PAYLOAD_BYTES];
};

/*
 * The per-packet policy record of plugin ABI dataplane.policy.v1, shared with
 * the plugin objects (VEER_DECLARE_POLICY in veer_plugin_helpers.h). The core
 * clears it before a chain with a policy hook runs and reads it once after.
 */
struct tc_policy_v1 {
	__u32 egress_id;
	__u32 accounting_group;
	__u16 flags;
	__u16 reserved0;
	__u32 reserved1;
};

struct tc_policy_accounting_v1 {
	__u64 forward_packets;
	__u64 forward_bytes;
	__u64 reply_packets;
	__u64 reply_bytes;
};

struct tc_plugin_metric_value {
	__u64 packets_v4;
	__u64 bytes_v4;
	__u64 continued_v4;
	__u64 tail_call_misses_v4;
	__u64 packets_v6;
	__u64 bytes_v6;
	__u64 continued_v6;
	__u64 tail_call_misses_v6;
};

#ifndef AF_INET
#define AF_INET 2
#endif

#ifndef AF_INET6
#define AF_INET6 10
#endif

#define FORWARD_IPV4_FRAG_MASK 0x3fff
#define FORWARD_IPV4_FRAG_OFFSET_MASK 0x1fff
#define FORWARD_IPV4_DF 0x4000
#define FORWARD_IPV4_MF 0x2000
/* packet_ctx.ip_flags */
#define FORWARD_IP_FLAG_DF 0x1
#define FORWARD_IP_FLAG_FIRST_FRAGMENT 0x2
/* The first fragment was dropped for its length and that is on record. */
#define FORWARD_IP_FLAG_DROP_RECORDED 0x4
/*
 * Packets up to this size fit every IPv4 link in practice (every host must
 * accept 576-byte datagrams), so the path MTU check skips them.
 */
#define FORWARD_TC_MIN_PATH_MTU 576
/* egress_nat_check_mtu_v4: the packet fits; any other value is its action. */
#define FORWARD_TC_MTU_FITS (-100)
/* egress_nat_check_mtu_v4: no route by the uplink to check a length against. */
#define FORWARD_TC_PATH_UNCHECKED 0xffffU
/* How long the later fragments of a datagram follow its first one. */
#define FORWARD_TC_FRAGMENT_TTL_NS (5ULL * 1000000000ULL)
/*
 * tc_fragment_value_v4's action: whether the later fragments go or are
 * dropped, their direction, and in the bits above the terminal they count
 * into, 0 for none.
 */
#define FORWARD_TC_FRAGMENT_SEND 0x0U
#define FORWARD_TC_FRAGMENT_DROP 0x1U
#define FORWARD_TC_FRAGMENT_DOWN 0x2U
#define FORWARD_TC_FRAGMENT_TERMINAL_SHIFT 8
/* In place of an index: the terminal their source MAC names. */
#define FORWARD_TC_FRAGMENT_OF_SOURCE (0xffffffU << FORWARD_TC_FRAGMENT_TERMINAL_SHIFT)
#define FORWARD_FLOW_FLAG_FRONT_CLOSING 0x1
#define FORWARD_FLOW_FLAG_REPLY_SEEN 0x2
#define FORWARD_FLOW_FLAG_FULL_NAT 0x4
#define FORWARD_FLOW_FLAG_FRONT_ENTRY 0x8
#define FORWARD_FLOW_FLAG_EGRESS_NAT 0x10
#define FORWARD_FLOW_FLAG_COUNTED 0x20
#define FORWARD_FLOW_FLAG_FULL_CONE 0x80
#define FORWARD_FLOW_FLAG_REPLY_CLOSING 0x100
/*
 * The flow holds its NAT port shared, through an entry in nat_peers_v4/v6.
 * Flows without it hold an exclusive nat_ports entry, as every flow did
 * before ports were shared.
 */
#define FORWARD_FLOW_FLAG_NAT_PEER 0x200
/*
 * A SYN-ACK, a reset or the SYN of a new connection has passed, and the end
 * that has to go on after it has not done so yet (tcp_flow_answered).
 */
#define FORWARD_FLOW_FLAG_HALF_OPEN 0x400
/* With HALF_OPEN: a reset of the server's has passed (tcp_flow_answered). */
#define FORWARD_FLOW_FLAG_REPLY_RESET 0x800
#define FORWARD_RULE_FLAG_FULL_NAT 0x1
#define FORWARD_RULE_FLAG_BRIDGE_L2 0x2
#define FORWARD_RULE_FLAG_EGRESS_NAT 0x8
#define FORWARD_RULE_FLAG_PASSTHROUGH 0x10
#define FORWARD_RULE_FLAG_FULL_CONE 0x20
#define FORWARD_RULE_FLAG_PREPARED_L2 0x40
#define FORWARD_RULE_FLAG_DROP 0x80
/* An egress target whose TCP goes to a listener on this host (forward_local_listener_v4). */
#define FORWARD_RULE_FLAG_LOCAL_TCP 0x100
#define FORWARD_TCP_FLOW_REFRESH_NS (30ULL * 1000000000ULL)
/*
 * An established flow whose own direction was fully processed within this
 * window skips the per-packet pair bookkeeping (partner lookup, refresh,
 * close tracking). Slow paths touch last_seen at least this often.
 */
#define FORWARD_TC_FAST_PATH_WINDOW_NS (1ULL * 1000000000ULL)
#define FORWARD_UDP_FLOW_REFRESH_NS (1ULL * 1000000000ULL)
#define FORWARD_ICMP_FLOW_IDLE_NS (30ULL * 1000000000ULL)
#define FORWARD_UDP_FLOW_IDLE_NS (300ULL * 1000000000ULL)
#define FORWARD_DATAGRAM_FLOW_IDLE_NS(proto) ((proto) == IPPROTO_ICMP ? FORWARD_ICMP_FLOW_IDLE_NS : FORWARD_UDP_FLOW_IDLE_NS)
#define FORWARD_NAT_PORT_MIN 20000U
#define FORWARD_NAT_PORT_MAX 65535U
#define FORWARD_NAT_PORT_RANGE (FORWARD_NAT_PORT_MAX - FORWARD_NAT_PORT_MIN + 1U)
#define FORWARD_NAT_PORT_PROBE_WINDOW 64
#define FORWARD_NAT_PORT_PROBE_ROUNDS 3
/*
 * Probe rounds of a shared reservation (reserve_nat_peer). Only a mapping to
 * the same peer takes a shared port away, so the source port nearly always
 * succeeds; one round keeps the probe code, which every NAT program inlines,
 * within the verifier budget. A peer that a round finds no free port for,
 * such as the one backend of a port forward near a full pool, gets a port
 * outside the window instead (reserve_nat_peer_outside).
 */
#define FORWARD_NAT_PEER_PROBE_ROUNDS 1
/*
 * Window probes of a shared reservation, and the ports outside the window
 * it tries next (forward_common.h, reserve_nat_peer_outside): together the
 * 64 probes it had before the ports outside, which the verifier on 5.15
 * pays for by the length of the whole chain.
 */
#define FORWARD_NAT_PEER_PROBE_WINDOW 48
#define FORWARD_NAT_PEER_OUTSIDE_PROBE 16
/*
 * nat_port_value_v4.mode. An exclusive port serves one mapping (full cone,
 * and every entry made before ports were shared); a shared one serves one
 * mapping per peer, each in nat_peers_v4/v6. User space marks a shared port
 * without mappings draining, and deletes it if it is still unused a pass
 * later; new mappings skip a draining port.
 */
#define FORWARD_NAT_PORT_EXCLUSIVE 0
#define FORWARD_NAT_PORT_SHARED 1
#define FORWARD_NAT_PORT_DRAINING 2
#define FORWARD_TC_FLOW_BANK_ACTIVE 0
#define FORWARD_TC_FLOW_BANK_OLD 1
#define FORWARD_NAT_CONFIG_FLAG_TC_REDIRECT_NEIGH_FAST 0x1U
#define FORWARD_NAT_CONFIG_FLAG_TC_REPLY_L2_CACHE 0x2U
/* A shaper reads the marks of mark_lan_sender_v4. */
#define FORWARD_NAT_CONFIG_FLAG_MARK_LAN_SENDER 0x4U
/*
 * skb->mark of a packet whose source address is no longer its LAN sender's:
 * this, plus 1 to 1024 for the sender (mark_lan_sender_v4).
 */
#define FORWARD_LAN_SENDER_MARK 0x76660000U
/*
 * skb->mark of a packet for a TCP connection a listener on this host took
 * (forward_local_listener_v4): a policy rule routes it to the local stack,
 * whatever its destination address.
 */
#define FORWARD_LOCAL_LISTENER_MARK 0x76670000U
#define FORWARD_LOCAL_LISTENER_MARK_MASK 0xffff0000U
#define FORWARD_TC_FLOW_BANK_MASK 0x1
#define FORWARD_TC_FLOW_BANK_DISPATCH_SNAPSHOT 0x80
#define FORWARD_TC_FLOW_MIGRATION_V4_OLD 0x1
#define FORWARD_TC_FLOW_MIGRATION_V6_OLD 0x2
#define FORWARD_TCP_FLAG_FIN 0x01
#define FORWARD_TCP_FLAG_SYN 0x02
#define FORWARD_TCP_FLAG_RST 0x04
#define FORWARD_TCP_FLAG_ACK 0x10

static __always_inline int transparent_flow_matches_rule_v4(const struct flow_value_v4 *flow, const struct rule_value_v4 *rule, const struct packet_ctx *ctx, const struct __sk_buff *skb)
{
	return flow && rule && ctx && skb &&
		flow->rule_id == rule->rule_id &&
		flow->front_addr == bpf_ntohl(ctx->dst_addr) &&
		flow->front_port == ctx->dst_port &&
		flow->in_ifindex == skb->ifindex;
}
#if FORWARD_NAT_PORT_PROBE_ROUNDS > 3
#error FORWARD_NAT_PORT_PROBE_ROUNDS above 3 requires extending reserve_nat_port_fullcone()
#endif

/*
 * veer sets the rule flag only while traffic stats are on. Every test starts
 * with the load-time setting so that, when it is off, the verifier drops the
 * counting code behind it.
 */
#define FORWARD_FLOW_FLAG_TRAFFIC_STATS 0x40
#define FORWARD_RULE_FLAG_TRAFFIC_STATS 0x4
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

/* tc_dispatch_ctx_v4/v6.policy_active */
#define FORWARD_TC_POLICY_ACTIVE_RECORD 0x1
#define FORWARD_TC_POLICY_ACTIVE_EGRESS 0x2
/* tc_policy_v1.flags: the choice applies to established flows too. */
#define FORWARD_POLICY_F_REBIND 0x1
#define FORWARD_POLICY_ACCOUNTING_GROUPS 1024
#define FORWARD_EGRESS_TARGETS_MAX 1024
/* An egress target's rule ID: the base with the target's egress_id. */
#define FORWARD_EGRESS_TARGET_RULE_ID_BASE 0xffff0000U
#define FORWARD_EGRESS_TARGET_ID_MASK 0xffffU
/* The rule flags an egress target replaces in the Egress NAT it overrides. */
#define FORWARD_EGRESS_TARGET_EXIT_FLAGS (FORWARD_RULE_FLAG_PREPARED_L2 | FORWARD_RULE_FLAG_DROP | FORWARD_RULE_FLAG_TRAFFIC_STATS | FORWARD_RULE_FLAG_LOCAL_TCP)

struct bpf_map_def SEC("maps") rules_v4 = {
	.type = BPF_MAP_TYPE_HASH,
	.key_size = sizeof(struct rule_key_v4),
	.value_size = sizeof(struct rule_value_v4),
	.max_entries = 16384,
};

/*
 * TC flow state is pruned explicitly from userspace. Using plain HASH here
 * avoids LRU single-entry evictions that can break full-NAT front/reply pairs
 * during hot-restart migration.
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

/*
 * The mappings on shared ports (struct nat_peer_key_v4), banked like
 * nat_ports_v4: a flow's mapping lives in the bank of its flow entries.
 */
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

struct bpf_map_def SEC("maps") reply_l2_cache_v4 = {
	.type = BPF_MAP_TYPE_LRU_HASH,
	.key_size = sizeof(struct flow_key_v4),
	.value_size = sizeof(struct reply_l2_value_v4),
	.max_entries = 131072,
};
/*
 * Established NAT flows reuse the next hop their slow path last resolved
 * instead of a FIB lookup per packet. Each flow takes its slow path at least
 * once per FORWARD_TC_FAST_PATH_WINDOW_NS, which refreshes or removes the
 * entry, so a route or neighbour change is picked up within that window. An
 * entry without out_ifindex names no next hop: the egress NAT uplink check
 * found no route by the uplink (egress_nat_check_mtu_v4).
 */
struct bpf_map_def SEC("maps") tc_l2_cache_v4 = {
	.type = BPF_MAP_TYPE_LRU_HASH,
	.key_size = sizeof(struct tc_l2_key_v4),
	.value_size = sizeof(struct tc_l2_value_v4),
	.max_entries = 16384,
};

struct tc_l2_key_v6 {
	__u32 ifindex;
	__u8 src_addr[16];
	__u8 dst_addr[16];
};

/*
 * The IPv6 counterpart of tc_l2_cache_v4, filled by the full paths of IPv6
 * port forwards for the rest of their fast-path window. Its values are
 * struct tc_l2_value_v4, with max_len an IPv6 length.
 */
struct bpf_map_def SEC("maps") tc_l2_cache_v6 = {
	.type = BPF_MAP_TYPE_LRU_HASH,
	.key_size = sizeof(struct tc_l2_key_v6),
	.value_size = sizeof(struct tc_l2_value_v4),
	.max_entries = 16384,
};

/*
 * The flow cache (kernel_tc_flow_cache). The core's fast path records in a
 * flow entry how it sent a packet of an established egress NAT flow (struct
 * flow_fast_v4), and the dispatcher sends the flow's next packets the same
 * way straight from its flow lookup, before the rule lookup. A record lasts
 * until the fast-path window of its entry ends, so the core still sees every
 * flow at least once per window. This array holds whether recording is on
 * and the generation that user space bumps to retire every record.
 */
struct bpf_map_def SEC("maps") tc_flow_cache_state_v4 = {
	.type = BPF_MAP_TYPE_ARRAY,
	.key_size = sizeof(__u32),
	.value_size = sizeof(struct tc_flow_cache_state_v4),
	.max_entries = 1,
};

/*
 * Per-ifindex hints written by userspace after the rule and parent maps
 * change: which rule key forms exist on the interface and whether it has a
 * reply parent. They only let lookups be skipped, so an entry without
 * FORWARD_TC_IFINDEX_HINT_KNOWN (a fresh map, or an ifindex past the end)
 * falls back to trying every form. Userspace widens the hints before it adds
 * rules or parents and narrows them only afterwards.
 */
#define FORWARD_TC_IFINDEX_HINTS_MAX 65536
#define FORWARD_TC_IFINDEX_HINT_RULE_EXACT 0x1
#define FORWARD_TC_IFINDEX_HINT_RULE_ANY_ADDR 0x2
#define FORWARD_TC_IFINDEX_HINT_RULE_ANY_PORT 0x4
#define FORWARD_TC_IFINDEX_HINT_RULE_ANY 0x8
#define FORWARD_TC_IFINDEX_HINT_RULE_FORMS 0xf
#define FORWARD_TC_IFINDEX_HINT_RULE_V6_SHIFT 4
#define FORWARD_TC_IFINDEX_HINT_HAS_PARENT 0x100
/* A full-cone egress NAT rule receives packets here. */
#define FORWARD_TC_IFINDEX_HINT_FULL_CONE 0x200
/* An egress NAT rule receives packets here, which may be hairpin traffic. */
#define FORWARD_TC_IFINDEX_HINT_HAIRPIN 0x400
/* A transparent IPv4 port forward receives packets here. */
#define FORWARD_TC_IFINDEX_HINT_TRANSPARENT 0x800
/* An IPv4 rule whose flows have front entries (full NAT) receives packets here. */
#define FORWARD_TC_IFINDEX_HINT_FRONT 0x1000
#define FORWARD_TC_IFINDEX_HINT_KNOWN 0x80000000U

struct bpf_map_def SEC("maps") tc_ifindex_hints = {
	.type = BPF_MAP_TYPE_ARRAY,
	.key_size = sizeof(__u32),
	.value_size = sizeof(__u32),
	.max_entries = FORWARD_TC_IFINDEX_HINTS_MAX,
};

struct bpf_map_def SEC("maps") scratch_flow_v4 = {
	.type = BPF_MAP_TYPE_PERCPU_ARRAY,
	.key_size = sizeof(__u32),
	.value_size = sizeof(struct flow_value_v4),
	.max_entries = 1,
};

struct bpf_map_def SEC("maps") scratch_flow_aux_v4 = {
	.type = BPF_MAP_TYPE_PERCPU_ARRAY,
	.key_size = sizeof(__u32),
	.value_size = sizeof(struct flow_value_v4),
	.max_entries = 1,
};

struct bpf_map_def SEC("maps") scratch_ctx_v4 = {
	.type = BPF_MAP_TYPE_PERCPU_ARRAY,
	.key_size = sizeof(__u32),
	.value_size = sizeof(struct packet_ctx),
	.max_entries = 1,
};

struct bpf_map_def SEC("maps") scratch_fib_v4 = {
	.type = BPF_MAP_TYPE_PERCPU_ARRAY,
	.key_size = sizeof(__u32),
	.value_size = sizeof(struct bpf_fib_lookup),
	.max_entries = 1,
};

struct bpf_map_def SEC("maps") scratch_flow_key_v4 = {
	.type = BPF_MAP_TYPE_PERCPU_ARRAY,
	.key_size = sizeof(__u32),
	.value_size = sizeof(struct flow_key_v4),
	.max_entries = 1,
};

/*
 * Where a bridge sends a station's frames: (bridge, station MAC) -> the
 * member port its forwarding database learned the station on. User space
 * mirrors the forwarding databases here (kernel_tc_bridge_ports_linux.rs),
 * and only for bridges whose own egress does nothing a frame would miss by
 * leaving through the port instead. See flow_fast_out_ifindex. The programs
 * only read it, so its entries are allocated as user space adds them.
 */
struct tc_bridge_port_key {
	__u32 ifindex;
	__u8 mac[ETH_ALEN];
	__u16 pad;
};

struct bpf_map_def SEC("maps") tc_bridge_ports = {
	.type = BPF_MAP_TYPE_HASH,
	.key_size = sizeof(struct tc_bridge_port_key),
	.value_size = sizeof(__u32),
	.max_entries = 16384,
	.map_flags = BPF_F_NO_PREALLOC,
};

/*
 * With the optional kernel module (FORWARD_BRIDGE_KFUNC_ON), the bridges
 * tc_bridge_ports leaves out for their VLAN filtering or spanning tree, and
 * 802.1Q devices on bridges, have their next hops resolved by the kernel
 * instead: veer_bridge_path_v1 answers with the member port the bridge's own
 * transmit path would choose and the VLAN tag the frame carries there. User
 * space (kernel_tc_bridge_ports_linux.rs) lists here, by ifindex, the links
 * the kernel may resolve for (TC_BRIDGE_LINK_RESOLVE: their own egress does
 * nothing a frame would miss) and the member ports the programs may send on
 * (TC_BRIDGE_LINK_PORT: up, in the spanning tree's forwarding state, the
 * bridge's MTU). The port state is the bridge's private data, which the
 * kfunc cannot read. See tc_bridge_port_of.
 */
#define TC_BRIDGE_LINK_RESOLVE 0x1
#define TC_BRIDGE_LINK_PORT 0x2

struct bpf_map_def SEC("maps") tc_bridge_links = {
	.type = BPF_MAP_TYPE_HASH,
	.key_size = sizeof(__u32),
	.value_size = sizeof(__u32),
	.max_entries = 4096,
	.map_flags = BPF_F_NO_PREALLOC,
};

/* plugins/include/veer_kfuncs.h, kernel/veer_kfuncs/veer_kfuncs.c. */
struct veer_bridge_path_v1 {
	__u32 ifindex;
	__u32 port;
	__u8 dmac[ETH_ALEN];
	__u16 vlan;
};

extern int veer_bridge_path_v1(struct __sk_buff *skb, struct veer_bridge_path_v1 *path) __attribute__((section(".ksyms"))) __attribute__((weak));

/*
 * The terminal table (FORWARD_TERMINALS_ON): the devices behind the LAN
 * interfaces, by MAC address. User space gives each device an index in
 * terminal_ids; terminals holds what applies to it (blocked, a rate limit
 * for each direction) and terminal_stats what it sent and received. A flow
 * learns its device's index from the source MAC of the packet that opens it
 * (terminal_of_source) and keeps it in both of its entries, so a packet
 * costs two array lookups and no lookup by address. Index 0 stands for no
 * device, which leaves 4095; the loader gives all three maps one entry while
 * the setting is off.
 */
struct terminal_id_key {
	__u8 mac[ETH_ALEN];
	__u16 pad;
};

struct bpf_map_def SEC("maps") terminal_ids = {
	.type = BPF_MAP_TYPE_HASH,
	.key_size = sizeof(struct terminal_id_key),
	.value_size = sizeof(__u32),
	.max_entries = 4095,
	.map_flags = BPF_F_NO_PREALLOC,
};

#define FORWARD_TERMINAL_UP 0
#define FORWARD_TERMINAL_DOWN 1
#define FORWARD_TERMINAL_FLAG_BLOCKED 0x1U
/* FORWARD_TERMINAL_FLAG_PACE_UP << direction: the direction is paced. */
#define FORWARD_TERMINAL_FLAG_PACE_UP 0x2U
#define FORWARD_TERMINAL_FLAG_PACE_DOWN 0x4U

/*
 * bpf_skb_set_tstamp (Linux 5.18) by number, as UAPI headers older than the
 * kernel lack it, and its BPF_SKB_TSTAMP_DELIVERY_MONO (since 6.11 named
 * BPF_SKB_CLOCK_MONOTONIC): a delivery time on the monotonic clock, which a
 * redirect keeps.
 */
static long (*const forward_skb_set_tstamp)(struct __sk_buff *skb, __u64 tstamp, __u32 tstamp_type) = (void *)192;
#define FORWARD_SKB_TSTAMP_DELIVERY_MONO 1

/*
 * A rate limit without a lock: tat_ns is when the bytes let through so far
 * are paid for at the limit's rate, cost_q16 the nanoseconds one byte costs
 * (16 fractional bits, 0 for no limit). A packet passes while tat_ns is no
 * more than burst_ns ahead of the clock, and then moves it by its own cost.
 * Two CPUs that pass a packet at once both add theirs (an atomic add); the
 * store that restarts an idle limit may lose one packet's cost to a race.
 * In a paced direction (FORWARD_TERMINAL_PACING_ON and the direction's flag,
 * which user space sets when fq is the root qdisc of the interfaces the
 * direction leaves by) a packet that passes ahead of the clock gets tat_ns
 * as its delivery time: fq holds it until it is paid for (Earliest Departure
 * Time), and burst_ns is how long it may wait there.
 */
struct terminal_limit {
	__u64 cost_q16;
	__u64 burst_ns;
	__u64 tat_ns;
};

struct terminal_state {
	__u32 flags;
	__u32 pad;
	struct terminal_limit limit[2];
};

struct terminal_stats {
	__u64 bytes[2];
	__u64 packets[2];
	__u64 dropped[2];
};

struct bpf_map_def SEC("maps") terminals = {
	.type = BPF_MAP_TYPE_ARRAY,
	.key_size = sizeof(__u32),
	.value_size = sizeof(struct terminal_state),
	.max_entries = 4096,
};

struct bpf_map_def SEC("maps") terminal_stats = {
	.type = BPF_MAP_TYPE_PERCPU_ARRAY,
	.key_size = sizeof(__u32),
	.value_size = sizeof(struct terminal_stats),
	.max_entries = 4096,
};

/*
 * How long TCP handshakes take (FORWARD_TCP_LATENCY_ON): the time from the
 * SYN of an IPv4 egress NAT connection to the SYN-ACK that answers it, by
 * the interface it leaves on and the device it comes from (0 while the
 * terminal table is off or does not know it). The reply program counts it
 * once per connection, when the SYN-ACK passes; note_tcp_latency_v4.
 *
 * buckets are times: bucket 0 is below 256 us, and then two for each
 * doubling, [2^e, 1.5 * 2^e) and [1.5 * 2^e, 2^(e+1)) us, up to one second.
 * An answer later than that is counted in late instead, as the client has
 * sent its SYN again by then (RFC 6298 starts at one second), and which one
 * was answered is not known.
 *
 * Nothing has to clear the counters: time is cut into slots of 2^36 ns
 * (69 s), a window belongs to one slot, and the first handshake of a new
 * slot takes over the older window. User space adds up the windows of the
 * current slot and the one before it (kernel_tcp_latency_linux.rs).
 */
#define FORWARD_TCP_LATENCY_SLOT_SHIFT 36
#define FORWARD_TCP_LATENCY_BUCKETS 25
#define FORWARD_TCP_LATENCY_LATE_US 1000000

struct tcp_latency_key {
	__u32 ifindex;
	__u32 terminal;
};

struct tcp_latency_window {
	__u32 slot;
	__u32 late;
	__u32 buckets[FORWARD_TCP_LATENCY_BUCKETS];
	__u32 pad;
};

struct tcp_latency_value {
	struct tcp_latency_window windows[2];
};

struct bpf_map_def SEC("maps") tcp_latency_v4 = {
	.type = BPF_MAP_TYPE_LRU_PERCPU_HASH,
	.key_size = sizeof(struct tcp_latency_key),
	.value_size = sizeof(struct tcp_latency_value),
	.max_entries = 2048,
};

/*
 * Keys and values the NAT paths and the next-hop cache build for map calls.
 * They live here rather than on the stack: 5.15 verifiers do not count a
 * store narrower than 8 bytes as a write of its stack slot, so paths that
 * leave differently built keys behind cannot be pruned against each other,
 * and each walks all the code after them again. clang 14 objects went past
 * the 1M-instruction limit that way on Ubuntu's 5.15.0-203. The verifier
 * does not track map memory.
 *
 * Each field has one user at a time: l2_key and l2_value are the next-hop
 * cache's (lookup_tc_l2_v4, remember_tc_l2_v4, egress_nat_check_mtu_v4),
 * rule_hop port_forward_rule_hop's, rule_key and transparent_key
 * try_transparent_forward_fast_v4's, fast_reply_key
 * try_egress_nat_forward_fast's, front_key, reply_key and nat_key
 * handle_egress_nat_forward_existing's, which it holds across the fast path
 * and the redirect, reply_or_nat_v6 handle_fullnat_forward_v6's and
 * bridge_port_key, bridge_link_key and bridge_path tc_bridge_port_of's,
 * terminal_key terminal_of_source's, latency_key note_tcp_latency_v4's.
 * Nothing writes latency_zero: it is the value new entries start with.
 */
struct tc_scratch_keys {
	struct tc_l2_key_v4 l2_key;
	struct tc_l2_value_v4 l2_value;
	struct tc_l2_value_v4 rule_hop;
	struct rule_key_v4 rule_key;
	struct flow_key_v4 transparent_key;
	struct flow_key_v4 fast_reply_key;
	struct flow_key_v4 front_key;
	struct flow_key_v4 reply_key;
	struct nat_peer_key_v4 nat_key;
	union flow_nat_key_v6 reply_or_nat_v6;
	struct tc_bridge_port_key bridge_port_key;
	struct terminal_id_key terminal_key;
	__u32 bridge_link_key;
	struct veer_bridge_path_v1 bridge_path;
	struct tcp_latency_key latency_key;
	struct tcp_latency_value latency_zero;
};

struct bpf_map_def SEC("maps") scratch_keys = {
	.type = BPF_MAP_TYPE_PERCPU_ARRAY,
	.key_size = sizeof(__u32),
	.value_size = sizeof(struct tc_scratch_keys),
	.max_entries = 1,
};

/*
 * Plugins share tc_prog_chain_v4 and only tail-call its continue slots, so
 * its 111-entry layout stays part of plugin ABI v2. Plugin hooks themselves
 * live in tc_plugin_hooks_v4, which plugins never reference:
 *   slot = bank * BANK_SLOTS + stage * STAGE_CAPACITY + position
 * STAGE_CAPACITY bounds hooks per stage host-wide. Each packet only walks the
 * hooks of its own interface, which admission keeps at or below
 * STAGE_INTERFACE_MAX per stage, the bound that the tail-call budget sets.
 */
#define FORWARD_TC_PLUGIN_STAGE_CAPACITY 32
#define FORWARD_TC_PLUGIN_STAGE_INTERFACE_MAX 8
#define FORWARD_TC_PLUGIN_STAGE_COUNT 6
#define FORWARD_TC_PLUGIN_BANK_SLOTS (FORWARD_TC_PLUGIN_STAGE_CAPACITY * FORWARD_TC_PLUGIN_STAGE_COUNT)
#define FORWARD_TC_PLUGIN_HOOK_SLOTS (2 * FORWARD_TC_PLUGIN_BANK_SLOTS)
#define FORWARD_TC_PLUGIN_METRIC_ENTRIES FORWARD_TC_PLUGIN_BANK_SLOTS

struct bpf_map_def SEC("maps") tc_prog_chain_v4 = {
	.type = BPF_MAP_TYPE_PROG_ARRAY,
	.key_size = sizeof(__u32),
	.value_size = sizeof(__u32),
	.max_entries = 111,
};

/*
 * The ICMP error translators. Plugins share tc_prog_chain_v4 and keep its
 * layout, so they get a chain of their own.
 */
#define FORWARD_TC_ICMP_ERROR_FORWARD 0
#define FORWARD_TC_ICMP_ERROR_REPLY 1
struct bpf_map_def SEC("maps") tc_icmp_error_chain_v4 = {
	.type = BPF_MAP_TYPE_PROG_ARRAY,
	.key_size = sizeof(__u32),
	.value_size = sizeof(__u32),
	.max_entries = 2,
};

/*
 * Opening an egress NAT flow, in a program of its own (see
 * handle_forward_ingress_v4_egress_nat_new), which gets a chain of its own
 * for the same reason as the ICMP error translators. Its second place is for
 * TCP a listener on this host takes instead (forward_local_listener_v4):
 * user space loads that program, and puts it here, only while an egress
 * target has a listener; without it the tail call falls through. (A chain of
 * its own would be the 65th map of the largest program; the kernel takes 64.)
 */
#define FORWARD_TC_EGRESS_NAT_NEW_V4 0
#define FORWARD_TC_LOCAL_LISTENER_V4 1
struct bpf_map_def SEC("maps") tc_egress_nat_new_chain_v4 = {
	.type = BPF_MAP_TYPE_PROG_ARRAY,
	.key_size = sizeof(__u32),
	.value_size = sizeof(__u32),
	.max_entries = 2,
};

/*
 * Where the first fragment of a datagram went (remember_ipv4_fragment), for
 * the later fragments, which carry no ports (handle_ipv4_later_fragment).
 * Keyed as the fragments arrive: ingress interface, addresses, IP ID and
 * protocol, in network byte order. Addresses in the value are host order,
 * like a redirect_target_v4.
 */
struct tc_fragment_key_v4 {
	__u32 ifindex;
	__be32 src_addr;
	__be32 dst_addr;
	__be16 id;
	__u8 proto;
	__u8 pad;
};

struct tc_fragment_value_v4 {
	__u64 expires_ns;
	__u32 out_ifindex;
	__u32 src_addr;
	__u32 dst_addr;
	__u32 action;
};

struct bpf_map_def SEC("maps") tc_fragments_v4 = {
	.type = BPF_MAP_TYPE_LRU_HASH,
	.key_size = sizeof(struct tc_fragment_key_v4),
	.value_size = sizeof(struct tc_fragment_value_v4),
	.max_entries = 4096,
};

/* The later-fragment programs, in a chain of their own like the ICMP error ones. */
#define FORWARD_TC_FRAGMENT_FORWARD 0
#define FORWARD_TC_FRAGMENT_REPLY 1
struct bpf_map_def SEC("maps") tc_fragment_chain_v4 = {
	.type = BPF_MAP_TYPE_PROG_ARRAY,
	.key_size = sizeof(__u32),
	.value_size = sizeof(__u32),
	.max_entries = 2,
};

struct bpf_map_def SEC("maps") tc_plugin_hooks_v4 = {
	.type = BPF_MAP_TYPE_PROG_ARRAY,
	.key_size = sizeof(__u32),
	.value_size = sizeof(__u32),
	.max_entries = FORWARD_TC_PLUGIN_HOOK_SLOTS,
};

struct bpf_map_def SEC("maps") tc_dispatch_scratch_v4 = {
	.type = BPF_MAP_TYPE_PERCPU_ARRAY,
	.key_size = sizeof(__u32),
	.value_size = sizeof(struct tc_dispatch_ctx_v4),
	.max_entries = 1,
};

/*
 * Key 0 mirrors the active config and is read only for active_bank; keys 1
 * and 2 hold the full config of bank 0 and bank 1. Userspace writes the
 * inactive bank before flipping key 0, so a packet never mixes the counts and
 * masks of two banks while an update is copied into the map.
 */
#define FORWARD_TC_PLUGIN_CONFIG_HEADER_KEY 0
#define FORWARD_TC_PLUGIN_CONFIG_BANK_BASE 1
#define FORWARD_TC_PLUGIN_CONFIG_ENTRIES 3

struct bpf_map_def SEC("maps") tc_plugin_config_v4 = {
	.type = BPF_MAP_TYPE_ARRAY,
	.key_size = sizeof(__u32),
	.value_size = sizeof(struct tc_plugin_config_v4),
	.max_entries = FORWARD_TC_PLUGIN_CONFIG_ENTRIES,
};

struct bpf_map_def SEC("maps") tc_plugin_interfaces_v4 = {
	.type = BPF_MAP_TYPE_HASH,
	.key_size = sizeof(struct tc_plugin_if_key_v4),
	.value_size = sizeof(struct tc_plugin_if_value_v4),
	.max_entries = 4096,
};

struct bpf_map_def SEC("maps") tc_plugin_ctx_v4 = {
	.type = BPF_MAP_TYPE_PERCPU_ARRAY,
	.key_size = sizeof(__u32),
	.value_size = sizeof(struct tc_plugin_ctx_v4),
	.max_entries = 1,
};

struct bpf_map_def SEC("maps") tc_dispatch_scratch_v6 = {
	.type = BPF_MAP_TYPE_PERCPU_ARRAY,
	.key_size = sizeof(__u32),
	.value_size = sizeof(struct tc_dispatch_ctx_v6),
	.max_entries = 1,
};

struct bpf_map_def SEC("maps") tc_plugin_ctx_v6 = {
	.type = BPF_MAP_TYPE_PERCPU_ARRAY,
	.key_size = sizeof(__u32),
	.value_size = sizeof(struct tc_plugin_ctx_v6),
	.max_entries = 1,
};

struct bpf_map_def SEC("maps") tc_packet_meta_generation_v4 = {
	.type = BPF_MAP_TYPE_PERCPU_ARRAY,
	.key_size = sizeof(__u32),
	.value_size = sizeof(__u64),
	.max_entries = 1,
};

struct bpf_map_def SEC("maps") tc_packet_meta_generation_v6 = {
	.type = BPF_MAP_TYPE_PERCPU_ARRAY,
	.key_size = sizeof(__u32),
	.value_size = sizeof(__u64),
	.max_entries = 1,
};

struct bpf_map_def SEC("maps") tc_packet_meta_v4 = {
	.type = BPF_MAP_TYPE_PERCPU_ARRAY,
	.key_size = sizeof(__u32),
	.value_size = sizeof(struct tc_packet_metadata_value_v1),
	.max_entries = FORWARD_TC_PACKET_METADATA_MAX_NAMESPACES,
};

struct bpf_map_def SEC("maps") tc_packet_meta_v6 = {
	.type = BPF_MAP_TYPE_PERCPU_ARRAY,
	.key_size = sizeof(__u32),
	.value_size = sizeof(struct tc_packet_metadata_value_v1),
	.max_entries = FORWARD_TC_PACKET_METADATA_MAX_NAMESPACES,
};

struct bpf_map_def SEC("maps") tc_plugin_metrics = {
	.type = BPF_MAP_TYPE_PERCPU_ARRAY,
	.key_size = sizeof(__u32),
	.value_size = sizeof(struct tc_plugin_metric_value),
	.max_entries = FORWARD_TC_PLUGIN_METRIC_ENTRIES,
};

struct bpf_map_def SEC("maps") tc_policy_v1 = {
	.type = BPF_MAP_TYPE_PERCPU_ARRAY,
	.key_size = sizeof(__u32),
	.value_size = sizeof(struct tc_policy_v1),
	.max_entries = 1,
};

struct bpf_map_def SEC("maps") tc_policy_accounting_v1 = {
	.type = BPF_MAP_TYPE_PERCPU_ARRAY,
	.key_size = sizeof(__u32),
	.value_size = sizeof(struct tc_policy_accounting_v1),
	.max_entries = FORWARD_POLICY_ACCOUNTING_GROUPS,
};

/*
 * Egress targets by egress_id: the exit half of an Egress NAT rule (out
 * interface, NAT address, L2 next hop, rule ID and revision) that a policy
 * hook can put in place of the exit of the Egress NAT a packet matched.
 */
struct bpf_map_def SEC("maps") egress_targets_v4 = {
	.type = BPF_MAP_TYPE_HASH,
	.key_size = sizeof(__u32),
	.value_size = sizeof(struct rule_value_v4),
	.max_entries = FORWARD_EGRESS_TARGETS_MAX,
};

/*
 * The egress targets that route IPv6, by egress_id: the firewall mark that
 * sends a packet to the target's routing table (the policy rules and tables
 * are the daemon's; kernel_egress_route_v6_linux.rs). The kernel forwards
 * the marked packet: its next hop, MTU and Packet Too Big are the kernel's.
 */
struct bpf_map_def SEC("maps") egress_targets_v6 = {
	.type = BPF_MAP_TYPE_HASH,
	.key_size = sizeof(__u32),
	.value_size = sizeof(__u32),
	.max_entries = FORWARD_EGRESS_TARGETS_MAX,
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

struct bpf_map_def SEC("maps") scratch_flow_v6 = {
	.type = BPF_MAP_TYPE_PERCPU_ARRAY,
	.key_size = sizeof(__u32),
	.value_size = sizeof(struct flow_value_v6),
	.max_entries = 1,
};

struct bpf_map_def SEC("maps") scratch_flow_aux_v6 = {
	.type = BPF_MAP_TYPE_PERCPU_ARRAY,
	.key_size = sizeof(__u32),
	.value_size = sizeof(struct flow_value_v6),
	.max_entries = 1,
};

struct bpf_map_def SEC("maps") scratch_ctx_v6 = {
	.type = BPF_MAP_TYPE_PERCPU_ARRAY,
	.key_size = sizeof(__u32),
	.value_size = sizeof(struct packet_ctx_v6),
	.max_entries = 1,
};

struct bpf_map_def SEC("maps") scratch_fib_v6 = {
	.type = BPF_MAP_TYPE_PERCPU_ARRAY,
	.key_size = sizeof(__u32),
	.value_size = sizeof(struct bpf_fib_lookup),
	.max_entries = 1,
};

struct bpf_map_def SEC("maps") scratch_flow_key_v6 = {
	.type = BPF_MAP_TYPE_PERCPU_ARRAY,
	.key_size = sizeof(__u32),
	.value_size = sizeof(struct flow_key_v6),
	.max_entries = 1,
};

struct bpf_map_def SEC("maps") if_parent_v4 = {
	.type = BPF_MAP_TYPE_HASH,
	.key_size = sizeof(__u32),
	.value_size = sizeof(__u32),
	.max_entries = 4096,
};

struct bpf_map_def SEC("maps") local_ipv4s_v4 = {
	.type = BPF_MAP_TYPE_HASH,
	.key_size = sizeof(__u32),
	.value_size = sizeof(__u8),
	.max_entries = 4096,
};

/*
 * Hairpin (NAT loopback): a guest behind egress NAT connecting to a port this
 * host forwards on one of its own addresses. hairpin_v4 holds those forwards
 * by address, port and protocol, as full NAT rules: the source becomes an
 * address of the forward's outbound interface even when the forward itself
 * is transparent, so the backend answers through this host and not straight
 * back to a neighbour on its own network. hairpin_addrs_v4 lists the
 * addresses, so that other egress NAT traffic costs one array lookup; a count
 * above FORWARD_TC_HAIRPIN_ADDRS means there are more than it holds.
 */
#define FORWARD_TC_HAIRPIN_ADDRS 8

struct hairpin_key_v4 {
	__u32 dst_addr;
	__u16 dst_port;
	__u8 proto;
	__u8 pad;
};

struct hairpin_addrs_v4 {
	__u32 count;
	__u32 addrs[FORWARD_TC_HAIRPIN_ADDRS];
};

struct bpf_map_def SEC("maps") hairpin_v4 = {
	.type = BPF_MAP_TYPE_HASH,
	.key_size = sizeof(struct hairpin_key_v4),
	.value_size = sizeof(struct rule_value_v4),
	.max_entries = 65536,
	.map_flags = BPF_F_NO_PREALLOC,
};

struct bpf_map_def SEC("maps") hairpin_addrs_v4 = {
	.type = BPF_MAP_TYPE_ARRAY,
	.key_size = sizeof(__u32),
	.value_size = sizeof(struct hairpin_addrs_v4),
	.max_entries = 1,
};

/* addr in network byte order, as an LPM trie compares it. */
struct local_net_key_v4 {
	__u32 prefixlen;
	__u32 addr;
};

/*
 * The IPv4 networks directly connected to this host's interfaces, filled from
 * userspace. 1 marks a network egress NAT leaves to the kernel's routing (a
 * guest on another bridge, say); 0 marks a network of an egress NAT uplink,
 * so that one nested in a LAN network still gets translated.
 */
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

struct bpf_map_def SEC("maps") nat_config_v4 = {
	.type = BPF_MAP_TYPE_ARRAY,
	.key_size = sizeof(__u32),
	.value_size = sizeof(struct kernel_nat_config_value_v4),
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

struct bpf_map_def SEC("maps") tc_flow_migration_state = {
	.type = BPF_MAP_TYPE_ARRAY,
	.key_size = sizeof(__u32),
	.value_size = sizeof(__u32),
	.max_entries = 1,
};

enum {
	FORWARD_TC_PROG_V4_TRANSPARENT = 0,
	FORWARD_TC_PROG_V4_FULLNAT_FORWARD = 1,
	FORWARD_TC_PROG_V4_EGRESS_NAT_FORWARD = 2,
	FORWARD_TC_PROG_V4_REPLY_TRANSPARENT = 3,
	FORWARD_TC_PROG_V4_REPLY_FULLNAT = 4,
	FORWARD_TC_PROG_V4_FULLNAT_EXISTING = 5,
	FORWARD_TC_PROG_V4_FULLNAT_NEW = 6,
	FORWARD_TC_PROG_V4_FORWARD_CORE = 7,
	FORWARD_TC_PROG_V4_PLUGIN_PRE_FORWARD_CONTINUE = 8,
	FORWARD_TC_PROG_V4_PLUGIN_POST_LOOKUP_CONTINUE = 9,
	/* 10-25: hook slots of plugin ABI v2, now unused (see tc_plugin_hooks_v4). */
	FORWARD_TC_PROG_V4_REPLY_CORE = 26,
	FORWARD_TC_PROG_V4_PLUGIN_PRE_REPLY_CONTINUE = 27,
	FORWARD_TC_PROG_V4_PLUGIN_POST_REPLY_CONTINUE = 28,
	/* 29-76: hook slots of plugin ABI v2, now unused. */
	FORWARD_TC_PROG_V4_PLUGIN_POST_APPLY_CONTINUE = 77,
	FORWARD_TC_PROG_V4_PLUGIN_REPLY_APPLY_CONTINUE = 78,
	/* 79-110: hook slots of plugin ABI v2, now unused. */
};

enum {
	FORWARD_TC_PLUGIN_STAGE_PRE_FORWARD = 0,
	FORWARD_TC_PLUGIN_STAGE_POST_LOOKUP = 1,
	FORWARD_TC_PLUGIN_STAGE_POST_APPLY = 2,
	FORWARD_TC_PLUGIN_STAGE_PRE_REPLY = 3,
	FORWARD_TC_PLUGIN_STAGE_POST_REPLY = 4,
	FORWARD_TC_PLUGIN_STAGE_REPLY_APPLY = 5,
};

/* Metrics are indexed like bank 0 of tc_plugin_hooks_v4: stage * capacity + position. */
enum {
	FORWARD_TC_PLUGIN_METRIC_PRE_FORWARD_BASE = FORWARD_TC_PLUGIN_STAGE_PRE_FORWARD * FORWARD_TC_PLUGIN_STAGE_CAPACITY,
	FORWARD_TC_PLUGIN_METRIC_POST_LOOKUP_BASE = FORWARD_TC_PLUGIN_STAGE_POST_LOOKUP * FORWARD_TC_PLUGIN_STAGE_CAPACITY,
	FORWARD_TC_PLUGIN_METRIC_POST_APPLY_BASE = FORWARD_TC_PLUGIN_STAGE_POST_APPLY * FORWARD_TC_PLUGIN_STAGE_CAPACITY,
	FORWARD_TC_PLUGIN_METRIC_PRE_REPLY_BASE = FORWARD_TC_PLUGIN_STAGE_PRE_REPLY * FORWARD_TC_PLUGIN_STAGE_CAPACITY,
	FORWARD_TC_PLUGIN_METRIC_POST_REPLY_BASE = FORWARD_TC_PLUGIN_STAGE_POST_REPLY * FORWARD_TC_PLUGIN_STAGE_CAPACITY,
	FORWARD_TC_PLUGIN_METRIC_REPLY_APPLY_BASE = FORWARD_TC_PLUGIN_STAGE_REPLY_APPLY * FORWARD_TC_PLUGIN_STAGE_CAPACITY,
};

static __always_inline struct tc_plugin_config_v4 *lookup_tc_plugin_config_v4(void);
static __always_inline __u32 load_kernel_nat_config_flags(void);
static __always_inline __u32 nat_probe_stride(__u32 seed, __u32 port_range);
static __always_inline int try_reserve_nat_port(__u32 candidate, struct nat_port_key_v4 *nat_key, const struct nat_port_value_v4 *nat_value, __u16 *nat_port);
static __always_inline __u32 tc_flow_migration_flags(void);
static __always_inline int tc_flow_old_bank_enabled_v4(void);
static __always_inline int tc_flow_old_bank_enabled_v6(void);
static __always_inline struct flow_value_v4 *lookup_flow_v4_in_bank(__u8 bank, const struct flow_key_v4 *key);
static __always_inline struct flow_value_v6 *lookup_flow_v6_in_bank(__u8 bank, const struct flow_key_v6 *key);
static __always_inline struct nat_port_value_v4 *lookup_nat_port_v4_in_bank(__u8 bank, const struct nat_port_key_v4 *key);
static __always_inline struct nat_port_value_v6 *lookup_nat_port_v6_in_bank(__u8 bank, const struct nat_port_key_v6 *key);
static __always_inline struct flow_value_v4 *lookup_flow_v4_active_or_old(const struct flow_key_v4 *key, __u8 *bank);
static __always_inline struct flow_value_v6 *lookup_flow_v6_active_or_old(const struct flow_key_v6 *key, __u8 *bank);
static __always_inline int update_flow_v4_in_bank(__u8 bank, const struct flow_key_v4 *key, const struct flow_value_v4 *value, __u64 flags);
static __always_inline int update_flow_v6_in_bank(__u8 bank, const struct flow_key_v6 *key, const struct flow_value_v6 *value, __u64 flags);
static __always_inline int update_nat_port_v4_in_bank(__u8 bank, const struct nat_port_key_v4 *key, const struct nat_port_value_v4 *value, __u64 flags);
static __always_inline int update_nat_port_v6_in_bank(__u8 bank, const struct nat_port_key_v6 *key, const struct nat_port_value_v6 *value, __u64 flags);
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
static __always_inline struct flow_value_v4 *lookup_scratch_flow_v4(void);
static __always_inline struct flow_value_v4 *lookup_scratch_flow_aux_v4(void);
static __always_inline struct packet_ctx *lookup_scratch_ctx_v4(void);
static __always_inline struct bpf_fib_lookup *lookup_scratch_fib_v4(void);
static __always_inline struct flow_key_v4 *lookup_scratch_flow_key_v4(void);
static __always_inline struct tc_dispatch_ctx_v4 *lookup_tc_dispatch_scratch_v4(void);
static __always_inline struct tc_dispatch_ctx_v6 *lookup_tc_dispatch_scratch_v6(void);
static __always_inline struct tc_plugin_ctx_v4 *lookup_tc_plugin_ctx_v4(void);
static __always_inline struct tc_plugin_ctx_v6 *lookup_tc_plugin_ctx_v6(void);
static __always_inline struct tc_plugin_config_v4 *lookup_tc_plugin_config_v4(void);
static __always_inline struct flow_value_v6 *lookup_scratch_flow_v6(void);
static __always_inline struct flow_value_v6 *lookup_scratch_flow_aux_v6(void);
static __always_inline struct packet_ctx_v6 *lookup_scratch_ctx_v6(void);
static __always_inline struct bpf_fib_lookup *lookup_scratch_fib_v6(void);
static __always_inline struct flow_key_v6 *lookup_scratch_flow_key_v6(void);
static __always_inline struct kernel_diag_value_v4 *lookup_tc_diag_v4(void);
static __always_inline int handle_forward_ingress_v4_transparent(struct __sk_buff *skb);
static __always_inline int handle_forward_ingress_v4_fullnat(struct __sk_buff *skb);
static __always_inline int handle_forward_ingress_v4_egress_nat(struct __sk_buff *skb);
static __always_inline int handle_forward_ingress_v4_fullnat_existing(struct __sk_buff *skb);
static __always_inline int handle_forward_ingress_v4_fullnat_new(struct __sk_buff *skb);
static __always_inline int handle_egress_nat_forward_existing(struct __sk_buff *skb, const struct packet_ctx *ctx, const struct rule_value_v4 *rule, struct flow_value_v4 *front_flow, __u8 flow_bank, int try_fast);
static __always_inline int handle_reply_ingress_v4_transparent(struct __sk_buff *skb);
static __always_inline int handle_reply_ingress_v4_fullnat(struct __sk_buff *skb);

#define FORWARD_NAT_OLD_BANK_ENABLED_V4() tc_flow_old_bank_enabled_v4()
#define FORWARD_NAT_OLD_BANK_ENABLED_V6() tc_flow_old_bank_enabled_v6()
#define FORWARD_DIAG_V4() lookup_tc_diag_v4()
#include "include/forward_common.h"

static __always_inline struct flow_value_v4 *lookup_scratch_flow_v4(void)
{
	__u32 key = 0;

	return bpf_map_lookup_elem(&scratch_flow_v4, &key);
}

static __always_inline struct flow_value_v4 *lookup_scratch_flow_aux_v4(void)
{
	__u32 key = 0;

	return bpf_map_lookup_elem(&scratch_flow_aux_v4, &key);
}

static __always_inline struct packet_ctx *lookup_scratch_ctx_v4(void)
{
	__u32 key = 0;

	return bpf_map_lookup_elem(&scratch_ctx_v4, &key);
}

static __always_inline struct bpf_fib_lookup *lookup_scratch_fib_v4(void)
{
	__u32 key = 0;

	return bpf_map_lookup_elem(&scratch_fib_v4, &key);
}

static __always_inline struct flow_key_v4 *lookup_scratch_flow_key_v4(void)
{
	__u32 key = 0;

	return bpf_map_lookup_elem(&scratch_flow_key_v4, &key);
}

static __always_inline struct tc_scratch_keys *lookup_scratch_keys(void)
{
	__u32 key = 0;

	return bpf_map_lookup_elem(&scratch_keys, &key);
}

static __always_inline struct tc_dispatch_ctx_v4 *lookup_tc_dispatch_scratch_v4(void)
{
	__u32 key = 0;

	return bpf_map_lookup_elem(&tc_dispatch_scratch_v4, &key);
}

static __always_inline struct tc_plugin_ctx_v4 *lookup_tc_plugin_ctx_v4(void)
{
	__u32 key = 0;

	return bpf_map_lookup_elem(&tc_plugin_ctx_v4, &key);
}

static __always_inline struct tc_dispatch_ctx_v6 *lookup_tc_dispatch_scratch_v6(void)
{
	__u32 key = 0;

	return bpf_map_lookup_elem(&tc_dispatch_scratch_v6, &key);
}

static __always_inline struct tc_plugin_ctx_v6 *lookup_tc_plugin_ctx_v6(void)
{
	__u32 key = 0;

	return bpf_map_lookup_elem(&tc_plugin_ctx_v6, &key);
}

static __always_inline struct tc_plugin_config_v4 *lookup_tc_plugin_config_v4(void)
{
	struct tc_plugin_config_v4 *header;
	__u32 key = FORWARD_TC_PLUGIN_CONFIG_HEADER_KEY;

	header = bpf_map_lookup_elem(&tc_plugin_config_v4, &key);
	if (!header)
		return 0;
	key = FORWARD_TC_PLUGIN_CONFIG_BANK_BASE + (header->active_bank & 1);
	return bpf_map_lookup_elem(&tc_plugin_config_v4, &key);
}

static __always_inline __u32 tc_plugin_count_mask_v4(__u32 count)
{
	if (count == 0)
		return 0;
	if (count >= 32)
		return ~0U;
	return (1U << count) - 1;
}

static __always_inline void tc_plugin_metric_attempt(struct __sk_buff *skb, __u32 base, __u32 index, int ipv6)
{
	__u32 key = base + index;
	struct tc_plugin_metric_value *value;

	if (index >= FORWARD_TC_PLUGIN_STAGE_CAPACITY || key >= FORWARD_TC_PLUGIN_METRIC_ENTRIES)
		return;
	value = bpf_map_lookup_elem(&tc_plugin_metrics, &key);
	if (!value)
		return;
	if (ipv6) {
		value->packets_v6++;
		value->bytes_v6 += skb->len;
	} else {
		value->packets_v4++;
		value->bytes_v4 += skb->len;
	}
}

static __always_inline void tc_plugin_metric_continue(__u32 base, __u32 chain_index, int ipv6)
{
	__u32 index;
	__u32 key;
	struct tc_plugin_metric_value *value;

	if (chain_index == 0)
		return;
	index = chain_index - 1;
	key = base + index;
	if (index >= FORWARD_TC_PLUGIN_STAGE_CAPACITY || key >= FORWARD_TC_PLUGIN_METRIC_ENTRIES)
		return;
	value = bpf_map_lookup_elem(&tc_plugin_metrics, &key);
	if (!value)
		return;
	if (ipv6)
		value->continued_v6++;
	else
		value->continued_v4++;
}

static __always_inline void tc_plugin_metric_tail_call_miss(__u32 base, __u32 index, int ipv6)
{
	__u32 key = base + index;
	struct tc_plugin_metric_value *value;

	if (index >= FORWARD_TC_PLUGIN_STAGE_CAPACITY || key >= FORWARD_TC_PLUGIN_METRIC_ENTRIES)
		return;
	value = bpf_map_lookup_elem(&tc_plugin_metrics, &key);
	if (!value)
		return;
	if (ipv6)
		value->tail_call_misses_v6++;
	else
		value->tail_call_misses_v4++;
}

static __always_inline __u32 tc_plugin_hook_slot(__u32 bank, __u32 stage, __u32 position)
{
	return (bank & 1) * FORWARD_TC_PLUGIN_BANK_SLOTS + stage * FORWARD_TC_PLUGIN_STAGE_CAPACITY + position;
}

/*
 * Position of the lowest set bit of a non-zero value. It is branch-free on
 * purpose: a branch per bit would make the verifier fork on every hook.
 * The empty asm statements hide the value from the optimizer. Without them
 * LLVM 18 folds the sequence into cttz/ctpop, which its BPF backend cannot
 * lower ("unimplemented opcode").
 */
static __always_inline __u32 tc_plugin_lowest_set_bit(__u32 value)
{
	__u32 below = (value & (0U - value)) - 1;

	asm volatile("" : "+r"(below));
	below = below - ((below >> 1) & 0x55555555U);
	asm volatile("" : "+r"(below));
	below = (below & 0x33333333U) + ((below >> 2) & 0x33333333U);
	below = (below + (below >> 4)) & 0x0f0f0f0fU;
	return (below * 0x01010101U) >> 24;
}

/*
 * Tail-calls the next hook of one stage after *chain_index. Each iteration
 * consumes one set bit of mask, and admission keeps the bits set for one
 * interface at or below STAGE_INTERFACE_MAX, so the loop is bounded by that
 * per-interface limit instead of by the host-wide stage capacity. A hook
 * whose slot is empty is skipped, as before.
 */
static __always_inline void tc_plugin_run_stage(struct __sk_buff *skb, __u32 *chain_index, __u32 mask, __u32 bank, __u32 stage, int ipv6)
{
	__u32 metric_base = stage * FORWARD_TC_PLUGIN_STAGE_CAPACITY;
	int i;

#pragma unroll
	for (i = 0; i < FORWARD_TC_PLUGIN_STAGE_INTERFACE_MAX; i++) {
		__u32 next = *chain_index;
		__u32 pending;
		__u32 position;

		if (next >= FORWARD_TC_PLUGIN_STAGE_CAPACITY)
			break;
		pending = mask & ~((1U << next) - 1);
		if (pending == 0)
			break;
		position = tc_plugin_lowest_set_bit(pending);
		if (position >= FORWARD_TC_PLUGIN_STAGE_CAPACITY)
			break;
		*chain_index = position + 1;
		tc_plugin_metric_attempt(skb, metric_base, position, ipv6);
		bpf_tail_call(skb, &tc_plugin_hooks_v4, tc_plugin_hook_slot(bank, stage, position));
		tc_plugin_metric_tail_call_miss(metric_base, position, ipv6);
	}
}

#define FORWARD_TC_PLUGIN_ATTACH_INGRESS 0
#define FORWARD_TC_PLUGIN_ATTACH_EGRESS 1

/*
 * FORWARD_TC_POLICY_ACTIVE_* for a packet whose chain runs the hooks in the
 * masks: whether one of them writes the policy record (tc_policy_v1), and
 * whether one may choose an egress. When one does, the record is cleared
 * here, before the chain, so nothing an earlier packet left reaches the core.
 * A chain without such a hook pays no lookup. key is the caller's zero key,
 * written on every path (see activate_tc_packet_metadata_v4).
 */
static __always_inline __u8 activate_tc_policy(const struct tc_plugin_config_v4 *config, __u32 pre_mask, __u32 post_mask, int reply, __u32 *key)
{
	struct tc_policy_v1 *policy;
	__u8 active = 0;

	if (reply) {
		if (((pre_mask & config->pre_reply_policy_mask) | (post_mask & config->post_reply_policy_mask)) != 0)
			active = FORWARD_TC_POLICY_ACTIVE_RECORD;
	} else {
		if ((pre_mask & config->pre_forward_policy_mask) != 0)
			active = FORWARD_TC_POLICY_ACTIVE_RECORD;
		if ((pre_mask & config->pre_forward_egress_mask) != 0)
			active = FORWARD_TC_POLICY_ACTIVE_RECORD | FORWARD_TC_POLICY_ACTIVE_EGRESS;
	}
	if (!active)
		return 0;
	policy = bpf_map_lookup_elem(&tc_policy_v1, key);
	if (policy)
		__builtin_memset(policy, 0, sizeof(*policy));
	return active;
}

static __always_inline void activate_tc_packet_metadata_v4(struct tc_dispatch_ctx_v4 *dispatch, const struct tc_plugin_config_v4 *config, int reply)
{
	__u32 key = 0;
	__u64 *generation;
	__u32 selected;

	if (!dispatch || !config)
		return;
	/*
	 * One zero key for both lookups, written on every path: with a key
	 * only some paths write, 5.15 kept the paths apart in all the code
	 * after (clang 21: 597k -> 803k instructions in each pipeline entry
	 * program on 5.15.0-203).
	 */
	asm volatile("" : : "r"(&key) : "memory");
	dispatch->policy_active = activate_tc_policy(config, dispatch->plugin_pre_mask, dispatch->plugin_post_mask, reply, &key);
	if (reply)
		selected = (dispatch->plugin_pre_mask & config->pre_reply_metadata_mask) |
			(dispatch->plugin_post_mask & config->post_reply_metadata_mask) |
			(dispatch->plugin_apply_mask & config->reply_apply_metadata_mask);
	else
		selected = (dispatch->plugin_pre_mask & config->pre_forward_metadata_mask) |
			(dispatch->plugin_post_mask & config->post_lookup_metadata_mask) |
			(dispatch->plugin_apply_mask & config->post_apply_metadata_mask);
	if (selected == 0)
		return;
	dispatch->plugin_metadata_enable = 1;
	generation = bpf_map_lookup_elem(&tc_packet_meta_generation_v4, &key);
	if (!generation)
		return;
	(*generation)++;
	if (*generation == 0)
		*generation = 1;
}

static __always_inline void activate_tc_packet_metadata_v6(struct tc_dispatch_ctx_v6 *dispatch, const struct tc_plugin_config_v4 *config, int reply)
{
	__u32 key = 0;
	__u64 *generation;
	__u32 selected;

	if (!dispatch || !config)
		return;
	/* As in activate_tc_packet_metadata_v4. */
	asm volatile("" : : "r"(&key) : "memory");
	dispatch->policy_active = activate_tc_policy(config, dispatch->plugin_pre_mask, dispatch->plugin_post_mask, reply, &key);
	if (reply)
		selected = (dispatch->plugin_pre_mask & config->pre_reply_metadata_mask) |
			(dispatch->plugin_post_mask & config->post_reply_metadata_mask) |
			(dispatch->plugin_apply_mask & config->reply_apply_metadata_mask);
	else
		selected = (dispatch->plugin_pre_mask & config->pre_forward_metadata_mask) |
			(dispatch->plugin_post_mask & config->post_lookup_metadata_mask) |
			(dispatch->plugin_apply_mask & config->post_apply_metadata_mask);
	if (selected == 0)
		return;
	dispatch->plugin_metadata_enable = 1;
	generation = bpf_map_lookup_elem(&tc_packet_meta_generation_v6, &key);
	if (!generation)
		return;
	(*generation)++;
	if (*generation == 0)
		*generation = 1;
}

static __always_inline void capture_tc_plugin_dispatch_v4(struct __sk_buff *skb, struct tc_dispatch_ctx_v4 *dispatch, const struct tc_plugin_config_v4 *config, int reply, __u32 attach)
{
	struct tc_plugin_if_key_v4 key = {};
	struct tc_plugin_if_value_v4 *scoped = 0;
	__u32 pre_full;
	__u32 post_full;
	__u32 apply_full;

	if (!dispatch)
		return;
	dispatch->plugin_chain_index = 0;
	dispatch->plugin_pre_count = 0;
	dispatch->plugin_post_count = 0;
	dispatch->plugin_pre_mask = 0;
	dispatch->plugin_post_mask = 0;
	dispatch->plugin_apply_count = 0;
	dispatch->plugin_apply_mask = 0;
	dispatch->plugin_chain_bank = 0;
	dispatch->plugin_core_enable = 0;
	dispatch->plugin_final_action = TC_ACT_UNSPEC;
	dispatch->plugin_pipeline_active = 1;
	dispatch->plugin_metadata_enable = 0;
	dispatch->policy_active = 0;
	dispatch->policy_egress = 0;
	dispatch->policy_flags = 0;
	if (!config)
		return;

	dispatch->plugin_chain_bank = config->active_bank & 1;
	if (reply) {
		dispatch->plugin_pre_count = config->pre_reply_count;
		dispatch->plugin_post_count = config->post_reply_count;
		dispatch->plugin_apply_count = config->post_reply_apply_count;
		if (attach == FORWARD_TC_PLUGIN_ATTACH_EGRESS) {
			dispatch->plugin_pre_mask = config->egress_pre_reply_global_mask;
			dispatch->plugin_post_mask = config->egress_post_reply_global_mask;
			dispatch->plugin_apply_mask = config->egress_reply_apply_global_mask;
		} else {
			dispatch->plugin_pre_mask = config->pre_reply_global_mask;
			dispatch->plugin_post_mask = config->post_reply_global_mask;
			dispatch->plugin_apply_mask = config->post_reply_apply_global_mask;
		}
		dispatch->plugin_core_enable = attach == FORWARD_TC_PLUGIN_ATTACH_INGRESS ? config->reply_core_enable : 0;
	} else {
		dispatch->plugin_pre_count = config->pre_forward_count;
		dispatch->plugin_post_count = config->post_lookup_count;
		dispatch->plugin_apply_count = config->post_apply_count;
		if (attach == FORWARD_TC_PLUGIN_ATTACH_EGRESS) {
			dispatch->plugin_pre_mask = config->egress_pre_forward_global_mask;
			dispatch->plugin_post_mask = config->egress_post_lookup_global_mask;
			dispatch->plugin_apply_mask = config->egress_post_apply_global_mask;
		} else {
			dispatch->plugin_pre_mask = config->pre_forward_global_mask;
			dispatch->plugin_post_mask = config->post_lookup_global_mask;
			dispatch->plugin_apply_mask = config->post_apply_global_mask;
		}
		dispatch->plugin_core_enable = attach == FORWARD_TC_PLUGIN_ATTACH_INGRESS ? config->forward_core_enable : 0;
	}

	pre_full = tc_plugin_count_mask_v4(dispatch->plugin_pre_count);
	post_full = tc_plugin_count_mask_v4(dispatch->plugin_post_count);
	apply_full = tc_plugin_count_mask_v4(dispatch->plugin_apply_count);
	dispatch->plugin_pre_mask &= pre_full;
	dispatch->plugin_post_mask &= post_full;
	dispatch->plugin_apply_mask &= apply_full;
	/*
	 * Every path reaches the one activation at the end: 5.15 verified each
	 * inlined copy of it, with its policy branches, on its own (about 180k
	 * more instructions in each pipeline entry program with clang 14).
	 */
	if (dispatch->plugin_pre_mask != pre_full || dispatch->plugin_post_mask != post_full || dispatch->plugin_apply_mask != apply_full) {
		key.ifindex = skb->ifindex;
		key.bank = dispatch->plugin_chain_bank;
		key.attach = attach;
		scoped = bpf_map_lookup_elem(&tc_plugin_interfaces_v4, &key);
	}
	/* Chosen by a condition: hide it before its null test. */
	asm volatile("" : "+r"(scoped));
	if (scoped) {
		if (reply) {
			dispatch->plugin_pre_mask |= scoped->pre_reply_mask & pre_full;
			dispatch->plugin_post_mask |= scoped->post_reply_mask & post_full;
			dispatch->plugin_apply_mask |= scoped->reply_apply_mask & apply_full;
		} else {
			dispatch->plugin_pre_mask |= scoped->pre_forward_mask & pre_full;
			dispatch->plugin_post_mask |= scoped->post_lookup_mask & post_full;
			dispatch->plugin_apply_mask |= scoped->post_apply_mask & apply_full;
		}
	}
	activate_tc_packet_metadata_v4(dispatch, config, reply);
}

static __always_inline void capture_tc_plugin_dispatch_v6(struct __sk_buff *skb, struct tc_dispatch_ctx_v6 *dispatch, const struct tc_plugin_config_v4 *config, int reply, __u32 attach)
{
	struct tc_plugin_if_key_v4 key = {};
	struct tc_plugin_if_value_v4 *scoped = 0;
	__u32 pre_full;
	__u32 post_full;
	__u32 apply_full;

	if (!dispatch)
		return;
	dispatch->plugin_chain_index = 0;
	dispatch->plugin_pre_count = 0;
	dispatch->plugin_post_count = 0;
	dispatch->plugin_pre_mask = 0;
	dispatch->plugin_post_mask = 0;
	dispatch->plugin_apply_count = 0;
	dispatch->plugin_apply_mask = 0;
	dispatch->plugin_chain_bank = 0;
	dispatch->plugin_core_enable = 0;
	dispatch->plugin_final_action = TC_ACT_UNSPEC;
	dispatch->plugin_pipeline_active = 1;
	dispatch->plugin_metadata_enable = 0;
	dispatch->policy_active = 0;
	dispatch->policy_egress = 0;
	dispatch->policy_flags = 0;
	if (!config)
		return;

	dispatch->plugin_chain_bank = config->active_bank & 1;
	if (reply) {
		dispatch->plugin_pre_count = config->pre_reply_count;
		dispatch->plugin_post_count = config->post_reply_count;
		dispatch->plugin_apply_count = config->post_reply_apply_count;
		if (attach == FORWARD_TC_PLUGIN_ATTACH_EGRESS) {
			dispatch->plugin_pre_mask = config->egress_pre_reply_global_mask;
			dispatch->plugin_post_mask = config->egress_post_reply_global_mask;
			dispatch->plugin_apply_mask = config->egress_reply_apply_global_mask;
		} else {
			dispatch->plugin_pre_mask = config->pre_reply_global_mask;
			dispatch->plugin_post_mask = config->post_reply_global_mask;
			dispatch->plugin_apply_mask = config->post_reply_apply_global_mask;
		}
		dispatch->plugin_core_enable = attach == FORWARD_TC_PLUGIN_ATTACH_INGRESS ? config->reply_core_enable : 0;
	} else {
		dispatch->plugin_pre_count = config->pre_forward_count;
		dispatch->plugin_post_count = config->post_lookup_count;
		dispatch->plugin_apply_count = config->post_apply_count;
		if (attach == FORWARD_TC_PLUGIN_ATTACH_EGRESS) {
			dispatch->plugin_pre_mask = config->egress_pre_forward_global_mask;
			dispatch->plugin_post_mask = config->egress_post_lookup_global_mask;
			dispatch->plugin_apply_mask = config->egress_post_apply_global_mask;
		} else {
			dispatch->plugin_pre_mask = config->pre_forward_global_mask;
			dispatch->plugin_post_mask = config->post_lookup_global_mask;
			dispatch->plugin_apply_mask = config->post_apply_global_mask;
		}
		dispatch->plugin_core_enable = attach == FORWARD_TC_PLUGIN_ATTACH_INGRESS ? config->forward_core_enable : 0;
	}

	pre_full = tc_plugin_count_mask_v4(dispatch->plugin_pre_count);
	post_full = tc_plugin_count_mask_v4(dispatch->plugin_post_count);
	apply_full = tc_plugin_count_mask_v4(dispatch->plugin_apply_count);
	dispatch->plugin_pre_mask &= pre_full;
	dispatch->plugin_post_mask &= post_full;
	dispatch->plugin_apply_mask &= apply_full;
	/* One activation, as in capture_tc_plugin_dispatch_v4. */
	if (dispatch->plugin_pre_mask != pre_full || dispatch->plugin_post_mask != post_full || dispatch->plugin_apply_mask != apply_full) {
		key.ifindex = skb->ifindex;
		key.bank = dispatch->plugin_chain_bank;
		key.attach = attach;
		scoped = bpf_map_lookup_elem(&tc_plugin_interfaces_v4, &key);
	}
	/* Chosen by a condition: hide it before its null test. */
	asm volatile("" : "+r"(scoped));
	if (scoped) {
		if (reply) {
			dispatch->plugin_pre_mask |= scoped->pre_reply_mask & pre_full;
			dispatch->plugin_post_mask |= scoped->post_reply_mask & post_full;
			dispatch->plugin_apply_mask |= scoped->reply_apply_mask & apply_full;
		} else {
			dispatch->plugin_pre_mask |= scoped->pre_forward_mask & pre_full;
			dispatch->plugin_post_mask |= scoped->post_lookup_mask & post_full;
			dispatch->plugin_apply_mask |= scoped->post_apply_mask & apply_full;
		}
	}
	activate_tc_packet_metadata_v6(dispatch, config, reply);
}

static __always_inline struct flow_value_v6 *lookup_scratch_flow_v6(void)
{
	__u32 key = 0;

	return bpf_map_lookup_elem(&scratch_flow_v6, &key);
}

static __always_inline struct flow_value_v6 *lookup_scratch_flow_aux_v6(void)
{
	__u32 key = 0;

	return bpf_map_lookup_elem(&scratch_flow_aux_v6, &key);
}

static __always_inline struct packet_ctx_v6 *lookup_scratch_ctx_v6(void)
{
	__u32 key = 0;

	return bpf_map_lookup_elem(&scratch_ctx_v6, &key);
}

static __always_inline struct bpf_fib_lookup *lookup_scratch_fib_v6(void)
{
	__u32 key = 0;

	return bpf_map_lookup_elem(&scratch_fib_v6, &key);
}

static __always_inline struct flow_key_v6 *lookup_scratch_flow_key_v6(void)
{
	__u32 key = 0;

	return bpf_map_lookup_elem(&scratch_flow_key_v6, &key);
}

static __always_inline struct kernel_diag_value_v4 *lookup_tc_diag_v4(void)
{
	__u32 key = 0;

	return bpf_map_lookup_elem(&diag_v4, &key);
}

static __always_inline void tc_diag_fib_non_success(void)
{
	struct kernel_diag_value_v4 *diag = lookup_tc_diag_v4();

	if (diag)
		diag->fib_non_success += 1;
}

static __always_inline void tc_diag_redirect_neigh_used(void)
{
	struct kernel_diag_value_v4 *diag = lookup_tc_diag_v4();

	if (diag)
		diag->redirect_neigh_used += 1;
}

static __always_inline void tc_diag_redirect_drop(void)
{
	struct kernel_diag_value_v4 *diag = lookup_tc_diag_v4();

	if (diag)
		diag->redirect_drop += 1;
}

static __always_inline void tc_diag_pmtu_to_stack(void)
{
	struct kernel_diag_value_v4 *diag = lookup_tc_diag_v4();

	if (diag)
		diag->pmtu_to_stack += 1;
}

static __always_inline void tc_diag_oversize_drop(void)
{
	struct kernel_diag_value_v4 *diag = lookup_tc_diag_v4();

	if (diag)
		diag->oversize_drop += 1;
}

static __always_inline void tc_diag_fragment_forwarded(void)
{
	struct kernel_diag_value_v4 *diag = lookup_tc_diag_v4();

	if (diag)
		diag->fragment_forwarded += 1;
}

static __always_inline void tc_diag_flow_cache_hit(void)
{
	struct kernel_diag_value_v4 *diag = lookup_tc_diag_v4();

	if (diag)
		diag->flow_cache_hit += 1;
}

static __always_inline __u32 tc_flow_migration_flags(void)
{
	__u32 key = 0;
	__u32 *flags = bpf_map_lookup_elem(&tc_flow_migration_state, &key);

	return flags ? *flags : 0;
}

static __always_inline int tc_flow_old_bank_enabled_v4(void)
{
	return (tc_flow_migration_flags() & FORWARD_TC_FLOW_MIGRATION_V4_OLD) != 0;
}

static __always_inline int tc_flow_old_bank_enabled_v6(void)
{
	return (tc_flow_migration_flags() & FORWARD_TC_FLOW_MIGRATION_V6_OLD) != 0;
}

static __always_inline struct flow_value_v4 *lookup_flow_v4_in_bank(__u8 bank, const struct flow_key_v4 *key)
{
	if (!key)
		return 0;
	if (bank == FORWARD_TC_FLOW_BANK_OLD)
		return bpf_map_lookup_elem(&flows_old_v4, key);
	return bpf_map_lookup_elem(&flows_v4, key);
}

static __always_inline struct flow_value_v6 *lookup_flow_v6_in_bank(__u8 bank, const struct flow_key_v6 *key)
{
	if (!key)
		return 0;
	if (bank == FORWARD_TC_FLOW_BANK_OLD)
		return bpf_map_lookup_elem(&flows_old_v6, key);
	return bpf_map_lookup_elem(&flows_v6, key);
}

static __always_inline struct nat_port_value_v4 *lookup_nat_port_v4_in_bank(__u8 bank, const struct nat_port_key_v4 *key)
{
	if (!key)
		return 0;
	if (bank == FORWARD_TC_FLOW_BANK_OLD)
		return bpf_map_lookup_elem(&nat_ports_old_v4, key);
	return bpf_map_lookup_elem(&nat_ports_v4, key);
}

static __always_inline struct nat_port_value_v6 *lookup_nat_port_v6_in_bank(__u8 bank, const struct nat_port_key_v6 *key)
{
	if (!key)
		return 0;
	if (bank == FORWARD_TC_FLOW_BANK_OLD)
		return bpf_map_lookup_elem(&nat_ports_old_v6, key);
	return bpf_map_lookup_elem(&nat_ports_v6, key);
}

static __always_inline struct flow_value_v4 *lookup_flow_v4_active_or_old(const struct flow_key_v4 *key, __u8 *bank)
{
	struct flow_value_v4 *flow;

	if (bank)
		*bank = FORWARD_TC_FLOW_BANK_ACTIVE;
	flow = lookup_flow_v4_in_bank(FORWARD_TC_FLOW_BANK_ACTIVE, key);
	if (flow)
		return flow;
	if (!tc_flow_old_bank_enabled_v4())
		return 0;
	flow = lookup_flow_v4_in_bank(FORWARD_TC_FLOW_BANK_OLD, key);
	if (flow && bank)
		*bank = FORWARD_TC_FLOW_BANK_OLD;
	return flow;
}

static __always_inline struct flow_value_v6 *lookup_flow_v6_active_or_old(const struct flow_key_v6 *key, __u8 *bank)
{
	struct flow_value_v6 *flow;

	if (bank)
		*bank = FORWARD_TC_FLOW_BANK_ACTIVE;
	flow = lookup_flow_v6_in_bank(FORWARD_TC_FLOW_BANK_ACTIVE, key);
	if (flow)
		return flow;
	if (!tc_flow_old_bank_enabled_v6())
		return 0;
	flow = lookup_flow_v6_in_bank(FORWARD_TC_FLOW_BANK_OLD, key);
	if (flow && bank)
		*bank = FORWARD_TC_FLOW_BANK_OLD;
	return flow;
}

/* lookup_flow_v4_active_or_old into a checked copy; see copy_flow_v4. */
static __always_inline struct flow_value_v4 *lookup_flow_v4_copy_active_or_old(const struct flow_key_v4 *key, __u8 *bank, struct flow_value_v4 *copy)
{
	struct flow_value_v4 *live = lookup_flow_v4_active_or_old(key, bank);

	return copy_flow_v4(live, key, copy) == 0 ? live : 0;
}

static __always_inline struct flow_value_v6 *lookup_flow_v6_copy_active_or_old(const struct flow_key_v6 *key, __u8 *bank, struct flow_value_v6 *copy)
{
	struct flow_value_v6 *live = lookup_flow_v6_active_or_old(key, bank);

	return copy_flow_v6(live, key, copy) == 0 ? live : 0;
}

static __always_inline int update_flow_v4_in_bank(__u8 bank, const struct flow_key_v4 *key, const struct flow_value_v4 *value, __u64 flags)
{
	if (bank == FORWARD_TC_FLOW_BANK_OLD)
		return update_flow_entry(&flows_old_v4, key, value, flags);
	return update_flow_entry(&flows_v4, key, value, flags);
}

static __always_inline int update_flow_v6_in_bank(__u8 bank, const struct flow_key_v6 *key, const struct flow_value_v6 *value, __u64 flags)
{
	if (bank == FORWARD_TC_FLOW_BANK_OLD)
		return update_flow_entry(&flows_old_v6, key, value, flags);
	return update_flow_entry(&flows_v6, key, value, flags);
}

static __always_inline int update_nat_port_v4_in_bank(__u8 bank, const struct nat_port_key_v4 *key, const struct nat_port_value_v4 *value, __u64 flags)
{
	if (bank == FORWARD_TC_FLOW_BANK_OLD)
		return bpf_map_update_elem(&nat_ports_old_v4, key, value, flags);
	if (flags == BPF_NOEXIST && tc_flow_old_bank_enabled_v4() && lookup_nat_port_v4_in_bank(FORWARD_TC_FLOW_BANK_OLD, key))
		return -1;
	return bpf_map_update_elem(&nat_ports_v4, key, value, flags);
}

static __always_inline int update_nat_port_v6_in_bank(__u8 bank, const struct nat_port_key_v6 *key, const struct nat_port_value_v6 *value, __u64 flags)
{
	if (bank == FORWARD_TC_FLOW_BANK_OLD)
		return bpf_map_update_elem(&nat_ports_old_v6, key, value, flags);
	if (flags == BPF_NOEXIST && tc_flow_old_bank_enabled_v6() && lookup_nat_port_v6_in_bank(FORWARD_TC_FLOW_BANK_OLD, key))
		return -1;
	return bpf_map_update_elem(&nat_ports_v6, key, value, flags);
}

static __always_inline int delete_flow_v4_in_bank(__u8 bank, const struct flow_key_v4 *key)
{
	if (!key)
		return -1;
	if (bank == FORWARD_TC_FLOW_BANK_OLD) {
		return bpf_map_delete_elem(&flows_old_v4, key);
	}
	return bpf_map_delete_elem(&flows_v4, key);
}

static __always_inline int delete_flow_v6_in_bank(__u8 bank, const struct flow_key_v6 *key)
{
	if (!key)
		return -1;
	if (bank == FORWARD_TC_FLOW_BANK_OLD) {
		return bpf_map_delete_elem(&flows_old_v6, key);
	}
	return bpf_map_delete_elem(&flows_v6, key);
}

static __always_inline int delete_nat_port_v4_in_bank(__u8 bank, const struct nat_port_key_v4 *key)
{
	if (!key)
		return -1;
	if (bank == FORWARD_TC_FLOW_BANK_OLD) {
		return bpf_map_delete_elem(&nat_ports_old_v4, key);
	}
	return bpf_map_delete_elem(&nat_ports_v4, key);
}

static __always_inline int delete_nat_port_v6_in_bank(__u8 bank, const struct nat_port_key_v6 *key)
{
	if (!key)
		return -1;
	if (bank == FORWARD_TC_FLOW_BANK_OLD) {
		return bpf_map_delete_elem(&nat_ports_old_v6, key);
	}
	return bpf_map_delete_elem(&nat_ports_v6, key);
}

/*
 * A flow's peer entry lives in the bank of its flow entries. New mappings
 * check the old bank's entries themselves (try_reserve_nat_peer).
 */
static __always_inline struct nat_peer_value *lookup_nat_peer_v4_in_bank(__u8 bank, const struct nat_peer_key_v4 *key)
{
	if (bank == FORWARD_TC_FLOW_BANK_OLD)
		return bpf_map_lookup_elem(&nat_peers_old_v4, key);
	return bpf_map_lookup_elem(&nat_peers_v4, key);
}

static __always_inline struct nat_peer_value *lookup_nat_peer_v6_in_bank(__u8 bank, const struct nat_peer_key_v6 *key)
{
	if (bank == FORWARD_TC_FLOW_BANK_OLD)
		return bpf_map_lookup_elem(&nat_peers_old_v6, key);
	return bpf_map_lookup_elem(&nat_peers_v6, key);
}

static __always_inline int update_nat_peer_v4_in_bank(__u8 bank, const struct nat_peer_key_v4 *key, const struct nat_peer_value *value, __u64 flags)
{
	if (bank == FORWARD_TC_FLOW_BANK_OLD)
		return bpf_map_update_elem(&nat_peers_old_v4, key, value, flags);
	return bpf_map_update_elem(&nat_peers_v4, key, value, flags);
}

static __always_inline int update_nat_peer_v6_in_bank(__u8 bank, const struct nat_peer_key_v6 *key, const struct nat_peer_value *value, __u64 flags)
{
	if (bank == FORWARD_TC_FLOW_BANK_OLD)
		return bpf_map_update_elem(&nat_peers_old_v6, key, value, flags);
	return bpf_map_update_elem(&nat_peers_v6, key, value, flags);
}

static __always_inline int delete_nat_peer_v4_in_bank(__u8 bank, const struct nat_peer_key_v4 *key)
{
	if (bank == FORWARD_TC_FLOW_BANK_OLD)
		return bpf_map_delete_elem(&nat_peers_old_v4, key);
	return bpf_map_delete_elem(&nat_peers_v4, key);
}

static __always_inline int delete_nat_peer_v6_in_bank(__u8 bank, const struct nat_peer_key_v6 *key)
{
	if (bank == FORWARD_TC_FLOW_BANK_OLD)
		return bpf_map_delete_elem(&nat_peers_old_v6, key);
	return bpf_map_delete_elem(&nat_peers_v6, key);
}

/* Largest header offset the parsers produce (VLAN, IPv6, L4 ports), with room to spare. */
#define FORWARD_TC_MAX_HEADER_OFF 255

/*
 * Direct access to len bytes of the packet at off, or NULL. The parsers read
 * the same headers directly, so a parsed packet has them in the linear area.
 * Offsets kept in packet_ctx live in map memory and must be bounded for the
 * verifier. Writing through the pointer is cheaper than the store and L3
 * checksum helpers; only the L4 checksum, which the kernel may still be
 * completing (CHECKSUM_PARTIAL), has to go through bpf_l4_csum_replace.
 * Any helper that changes packet data invalidates the pointer.
 */
static __always_inline void *tc_packet_ptr(struct __sk_buff *skb, __u32 off, __u32 len)
{
	void *data;
	void *data_end;
	void *ptr;

	/*
	 * Without this clang may compute &skb->data_end once and reuse it across
	 * the inlined callers; the verifier rejects loads through a ctx pointer
	 * with an offset added.
	 */
	asm volatile("" : "+r"(skb));
	data = (void *)(long)skb->data;
	data_end = (void *)(long)skb->data_end;
	if (off > FORWARD_TC_MAX_HEADER_OFF)
		return 0;
	ptr = data + off;
	if (ptr + len > data_end)
		return 0;
	return ptr;
}

static __always_inline int is_icmp_error_type(__u8 type)
{
	return type == ICMP_DEST_UNREACH || type == ICMP_TIME_EXCEEDED || type == ICMP_PARAMETERPROB;
}

/*
 * Whether the packet the IPv4 parsers rejected may be an ICMP error about a
 * NAT flow, which icmp_error_forward_v4 and icmp_error_reply_v4 translate.
 * A cheap guess: those programs parse the error properly.
 */
static __always_inline int tc_packet_may_be_icmp_error_v4(struct __sk_buff *skb)
{
	const struct iphdr *iph;
	const __u8 *type;

	if (skb->protocol != bpf_htons(ETH_P_IP))
		return 0;
	iph = tc_packet_ptr(skb, sizeof(struct ethhdr), sizeof(*iph));
	if (!iph || iph->protocol != IPPROTO_ICMP)
		return 0;
	type = tc_packet_ptr(skb, sizeof(struct ethhdr) + sizeof(*iph), sizeof(*type));
	return type && is_icmp_error_type(*type);
}

/*
 * skb->ifindex for a read that is inlined in many places. Like tc_packet_ptr,
 * this keeps clang (14 at least) from holding &skb->ifindex in a register and
 * reusing it, which the verifier rejects as a modified ctx pointer.
 */
static __always_inline __u32 tc_skb_ifindex(struct __sk_buff *skb)
{
	asm volatile("" : "+r"(skb));
	return skb->ifindex;
}

/* skb->len, read the way tc_skb_ifindex reads skb->ifindex. */
static __always_inline __u32 tc_skb_len(struct __sk_buff *skb)
{
	asm volatile("" : "+r"(skb));
	return skb->len;
}

/* skb->gso_segs, read the same way. */
static __always_inline __u32 tc_skb_gso_segs(struct __sk_buff *skb)
{
	asm volatile("" : "+r"(skb));
	return skb->gso_segs;
}

/* skb->gso_size, read the same way. */
static __always_inline __u32 tc_skb_gso_size(struct __sk_buff *skb)
{
	asm volatile("" : "+r"(skb));
	return skb->gso_size;
}

/* An IPv4 fragment other than the first, which has no L4 header to parse. */
static __always_inline int tc_packet_is_later_fragment_v4(struct __sk_buff *skb)
{
	const struct iphdr *iph;

	if (skb->protocol != bpf_htons(ETH_P_IP))
		return 0;
	iph = tc_packet_ptr(skb, sizeof(struct ethhdr), sizeof(*iph));
	return iph && (bpf_ntohs(iph->frag_off) & FORWARD_IPV4_FRAG_OFFSET_MASK) != 0;
}

static __always_inline int rewrite_eth_addrs(struct __sk_buff *skb, const __u8 dst[ETH_ALEN], const __u8 src[ETH_ALEN])
{
	struct ethhdr *eth = tc_packet_ptr(skb, 0, sizeof(*eth));

	if (!eth)
		return -1;
	__builtin_memcpy(eth->h_dest, dst, ETH_ALEN);
	__builtin_memcpy(eth->h_source, src, ETH_ALEN);
	return 0;
}

static __always_inline int egress_nat_dst_mac_mismatch(struct __sk_buff *skb, const struct rule_value_v4 *rule)
{
	const struct ethhdr *eth;

	if (!rule || (rule->flags & FORWARD_RULE_FLAG_EGRESS_NAT) == 0 || mac_is_zero(rule->src_mac))
		return 0;
	eth = tc_packet_ptr(skb, 0, sizeof(*eth));
	if (!eth)
		return 0;
	return !mac_equal(eth->h_dest, rule->src_mac);
}

static __always_inline int local_dst_mac_mismatch(struct __sk_buff *skb, __u8 wildcard_addr_match)
{
	struct local_mac_value *local;
	const struct ethhdr *eth;
	__u32 ifindex = skb->ifindex;

	if (!wildcard_addr_match)
		return 0;
	local = bpf_map_lookup_elem(&local_macs, &ifindex);
	if (!local || mac_is_zero(local->mac))
		return 0;
	eth = tc_packet_ptr(skb, 0, sizeof(*eth));
	if (!eth)
		return 0;
	return !mac_equal(eth->h_dest, local->mac);
}

static __always_inline int prepend_eth_header(struct __sk_buff *skb, const __u8 dst[ETH_ALEN], const __u8 src[ETH_ALEN], __be16 proto)
{
	void *data;
	void *data_end;
	struct ethhdr *eth;

	if (!skb)
		return -1;
	if (bpf_skb_change_head(skb, sizeof(struct ethhdr), 0) < 0)
		return -1;

	data = (void *)(long)skb->data;
	data_end = (void *)(long)skb->data_end;
	eth = data;
	if ((void *)(eth + 1) > data_end)
		return -1;

	__builtin_memcpy(eth->h_dest, dst, ETH_ALEN);
	__builtin_memcpy(eth->h_source, src, ETH_ALEN);
	eth->h_proto = proto;
	return 0;
}

static __always_inline int load_packet_macs(struct __sk_buff *skb, struct reply_l2_value_v4 *value)
{
	const void *macs;

	if (!value)
		return -1;
	macs = tc_packet_ptr(skb, 0, sizeof(*value));
	if (!macs)
		return -1;
	__builtin_memcpy(value, macs, sizeof(*value));
	return 0;
}

static __always_inline int update_l4_addr_checksum(struct __sk_buff *skb, const struct packet_ctx *ctx, int check_off, __be32 old_addr, __be32 new_addr)
{
	if (!ctx->has_l4_checksum)
		return 0;
	if (ctx->proto == IPPROTO_ICMP)
		return 0;
	return bpf_l4_csum_replace(skb, check_off, old_addr, new_addr, ctx->l4_addr_csum_flags);
}

static __always_inline int update_l4_port_checksum(struct __sk_buff *skb, const struct packet_ctx *ctx, int check_off, __be16 old_port, __be16 new_port)
{
	if (!ctx->has_l4_checksum)
		return 0;
	return bpf_l4_csum_replace(skb, check_off, old_port, new_port, ctx->l4_port_csum_flags);
}

static __always_inline int update_l4_addr_checksum_v6(struct __sk_buff *skb, const struct packet_ctx_v6 *ctx, const __u8 old_addr[16], const __u8 new_addr[16])
{
	__s64 diff;

	if (!ctx->has_l4_checksum)
		return 0;

	diff = bpf_csum_diff((const __be32 *)old_addr, sizeof(__u8) * 16, (const __be32 *)new_addr, sizeof(__u8) * 16, 0);
	if (diff < 0)
		return -1;
	return bpf_l4_csum_replace(skb, ctx->l4_check_off, 0, (__u64)diff, ctx->l4_addr_csum_flags);
}

static __always_inline int update_l4_port_checksum_v6(struct __sk_buff *skb, const struct packet_ctx_v6 *ctx, __be16 old_port, __be16 new_port)
{
	if (!ctx->has_l4_checksum)
		return 0;
	return bpf_l4_csum_replace(skb, ctx->l4_check_off, old_port, new_port, ctx->l4_port_csum_flags);
}

/*
 * A frame of a VLAN. Ahead of these hooks the kernel moves the tag out of the
 * frame, which then looks like an untagged one of this interface, and hands it
 * to the VLAN's own interface only after them. VLAN 0 is a mere priority.
 * vlan_tci alone keeps the last tag on older kernels.
 */
static __always_inline int tc_frame_of_vlan(struct __sk_buff *skb)
{
	return skb->vlan_present && (skb->vlan_tci & FORWARD_VLAN_ID_MASK) != 0;
}

static __always_inline int parse_eth_proto(struct __sk_buff *skb, __u16 *proto, int *l3_off)
{
	void *data = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;
	struct ethhdr *eth;
	struct forward_vlan_hdr *vh;

	if (tc_frame_of_vlan(skb))
		return -1;
	eth = data;
	if ((void *)(eth + 1) > data_end)
		return -1;

	*proto = eth->h_proto;
	if (*proto == bpf_htons(ETH_P_8021Q) || *proto == bpf_htons(ETH_P_8021AD)) {
		vh = (void *)(eth + 1);
		if ((void *)(vh + 1) > data_end)
			return -1;
		if ((vh->h_vlan_TCI & bpf_htons(FORWARD_VLAN_ID_MASK)) != 0)
			return -1;
		*proto = vh->h_vlan_encapsulated_proto;
		*l3_off = (int)(sizeof(*eth) + sizeof(*vh));
		return 0;
	}

	*l3_off = (int)sizeof(*eth);
	return 0;
}

static __always_inline int parse_ipv4_l4(struct __sk_buff *skb, struct packet_ctx *ctx)
{
	void *data = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;
	struct iphdr *iph;
	struct tcphdr *tcph;
	struct udphdr *udph;
	struct icmphdr *icmph;
	__u16 proto;
	int l3_off;
	int l4_off;

	if (parse_eth_proto(skb, &proto, &l3_off) < 0)
		return -1;

	iph = data + l3_off;

	if (proto != bpf_htons(ETH_P_IP))
		return -1;
	if ((void *)(iph + 1) > data_end)
		return -1;
	if (iph->version != 4)
		return -1;
	if (iph->ihl != 5)
		return -1;
	/*
	 * A first fragment carries the L4 header and is translated like any
	 * packet; the later ones go to handle_ipv4_later_fragment.
	 */
	if ((bpf_ntohs(iph->frag_off) & FORWARD_IPV4_FRAG_OFFSET_MASK) != 0)
		return -1;
	if (iph->protocol != IPPROTO_TCP && iph->protocol != IPPROTO_UDP && iph->protocol != IPPROTO_ICMP)
		return -1;
	ctx->ip_flags = 0;
	if ((bpf_ntohs(iph->frag_off) & FORWARD_IPV4_DF) != 0)
		ctx->ip_flags |= FORWARD_IP_FLAG_DF;
	if ((bpf_ntohs(iph->frag_off) & FORWARD_IPV4_MF) != 0)
		ctx->ip_flags |= FORWARD_IP_FLAG_FIRST_FRAGMENT;

	l4_off = l3_off + (int)sizeof(*iph);
	ctx->src_addr = iph->saddr;
	ctx->dst_addr = iph->daddr;
	ctx->proto = iph->protocol;
	ctx->icmp_type = 0;
	ctx->tcp_flags = 0;
	ctx->tos = iph->tos;
	ctx->tot_len = bpf_ntohs(iph->tot_len);
	if (ctx->proto == IPPROTO_TCP) {
		tcph = (void *)(iph + 1);
		if ((void *)(tcph + 1) > data_end)
			return -1;
		if (tcph->doff < 5)
			return -1;
		if ((void *)tcph + ((__u32)tcph->doff << 2) > data_end)
			return -1;
		ctx->src_port = bpf_ntohs(tcph->source);
		ctx->dst_port = bpf_ntohs(tcph->dest);
		ctx->has_l4_checksum = 1;
		ctx->l4_hdr_len = (__u8)(tcph->doff << 2);
		ctx->tcp_flags =
			(tcph->fin ? FORWARD_TCP_FLAG_FIN : 0) |
			(tcph->syn ? FORWARD_TCP_FLAG_SYN : 0) |
			(tcph->rst ? FORWARD_TCP_FLAG_RST : 0) |
			(tcph->ack ? FORWARD_TCP_FLAG_ACK : 0);
		ctx->closing = tcph->fin || tcph->rst;
		FORWARD_SET_PAYLOAD_AFTER(ctx, ctx->tot_len, (sizeof(*iph) + (((__u16)tcph->doff) << 2)));
		ctx->l4_addr_csum_flags = BPF_F_PSEUDO_HDR | sizeof(__be32);
		ctx->l4_port_csum_flags = sizeof(__be16);
		ctx->l4_check_off = (int)(l4_off + offsetof(struct tcphdr, check));
		ctx->l4_src_off = (int)(l4_off + offsetof(struct tcphdr, source));
		ctx->l4_dst_off = (int)(l4_off + offsetof(struct tcphdr, dest));
	} else if (ctx->proto == IPPROTO_UDP) {
		udph = (void *)(iph + 1);
		if ((void *)(udph + 1) > data_end)
			return -1;
		if (bpf_ntohs(udph->len) < sizeof(*udph))
			return -1;
		ctx->src_port = bpf_ntohs(udph->source);
		ctx->dst_port = bpf_ntohs(udph->dest);
		ctx->has_l4_checksum = udph->check != 0;
		ctx->l4_hdr_len = sizeof(*udph);
		ctx->closing = 0;
		FORWARD_SET_PAYLOAD_LEN(ctx, bpf_ntohs(udph->len) - sizeof(*udph));
		ctx->l4_addr_csum_flags = BPF_F_PSEUDO_HDR | BPF_F_MARK_MANGLED_0 | sizeof(__be32);
		ctx->l4_port_csum_flags = BPF_F_MARK_MANGLED_0 | sizeof(__be16);
		ctx->l4_check_off = (int)(l4_off + offsetof(struct udphdr, check));
		ctx->l4_src_off = (int)(l4_off + offsetof(struct udphdr, source));
		ctx->l4_dst_off = (int)(l4_off + offsetof(struct udphdr, dest));
	} else {
		icmph = (void *)(iph + 1);
		if ((void *)(icmph + 1) > data_end)
			return -1;
		if (icmph->type != ICMP_ECHO && icmph->type != ICMP_ECHOREPLY)
			return -1;
		ctx->icmp_type = icmph->type;
		if (icmph->type == ICMP_ECHO) {
			ctx->src_port = bpf_ntohs(icmph->un.echo.id);
			ctx->dst_port = 0;
		} else {
			ctx->src_port = 0;
			ctx->dst_port = bpf_ntohs(icmph->un.echo.id);
		}
		ctx->has_l4_checksum = 1;
		ctx->l4_hdr_len = sizeof(*icmph);
		ctx->closing = 0;
		FORWARD_SET_PAYLOAD_AFTER(ctx, ctx->tot_len, (sizeof(*iph) + sizeof(*icmph)));
		ctx->l4_addr_csum_flags = 0;
		ctx->l4_port_csum_flags = sizeof(__be16);
		ctx->l4_check_off = (int)(l4_off + offsetof(struct icmphdr, checksum));
		ctx->l4_src_off = (int)(l4_off + offsetof(struct icmphdr, un.echo.id));
		ctx->l4_dst_off = (int)(l4_off + offsetof(struct icmphdr, un.echo.id));
	}

	ctx->l3_off = l3_off;
	ctx->l4_off = l4_off;
	return 0;
}

static __always_inline int parse_ipv4_l4_raw(struct __sk_buff *skb, struct packet_ctx *ctx)
{
	void *data = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;
	struct iphdr *iph;
	struct tcphdr *tcph;
	struct udphdr *udph;
	struct icmphdr *icmph;
	int l3_off = 0;
	int l4_off;

	if (skb->protocol != bpf_htons(ETH_P_IP))
		return -1;

	iph = data;
	if ((void *)(iph + 1) > data_end)
		return -1;
	if (iph->version != 4)
		return -1;
	if (iph->ihl != 5)
		return -1;
	/*
	 * A first fragment carries the L4 header and is translated like any
	 * packet; the later ones go to handle_ipv4_later_fragment.
	 */
	if ((bpf_ntohs(iph->frag_off) & FORWARD_IPV4_FRAG_OFFSET_MASK) != 0)
		return -1;
	if (iph->protocol != IPPROTO_TCP && iph->protocol != IPPROTO_UDP && iph->protocol != IPPROTO_ICMP)
		return -1;
	ctx->ip_flags = 0;
	if ((bpf_ntohs(iph->frag_off) & FORWARD_IPV4_DF) != 0)
		ctx->ip_flags |= FORWARD_IP_FLAG_DF;
	if ((bpf_ntohs(iph->frag_off) & FORWARD_IPV4_MF) != 0)
		ctx->ip_flags |= FORWARD_IP_FLAG_FIRST_FRAGMENT;

	l4_off = (int)sizeof(*iph);
	ctx->src_addr = iph->saddr;
	ctx->dst_addr = iph->daddr;
	ctx->proto = iph->protocol;
	ctx->icmp_type = 0;
	ctx->tcp_flags = 0;
	ctx->tos = iph->tos;
	ctx->tot_len = bpf_ntohs(iph->tot_len);
	if (ctx->proto == IPPROTO_TCP) {
		tcph = (void *)(iph + 1);
		if ((void *)(tcph + 1) > data_end)
			return -1;
		if (tcph->doff < 5)
			return -1;
		if ((void *)tcph + ((__u32)tcph->doff << 2) > data_end)
			return -1;
		ctx->src_port = bpf_ntohs(tcph->source);
		ctx->dst_port = bpf_ntohs(tcph->dest);
		ctx->has_l4_checksum = 1;
		ctx->l4_hdr_len = (__u8)(tcph->doff << 2);
		ctx->tcp_flags =
			(tcph->fin ? FORWARD_TCP_FLAG_FIN : 0) |
			(tcph->syn ? FORWARD_TCP_FLAG_SYN : 0) |
			(tcph->rst ? FORWARD_TCP_FLAG_RST : 0) |
			(tcph->ack ? FORWARD_TCP_FLAG_ACK : 0);
		ctx->closing = tcph->fin || tcph->rst;
		FORWARD_SET_PAYLOAD_AFTER(ctx, ctx->tot_len, (sizeof(*iph) + (((__u16)tcph->doff) << 2)));
		ctx->l4_addr_csum_flags = BPF_F_PSEUDO_HDR | sizeof(__be32);
		ctx->l4_port_csum_flags = sizeof(__be16);
		ctx->l4_check_off = (int)(l4_off + offsetof(struct tcphdr, check));
		ctx->l4_src_off = (int)(l4_off + offsetof(struct tcphdr, source));
		ctx->l4_dst_off = (int)(l4_off + offsetof(struct tcphdr, dest));
	} else if (ctx->proto == IPPROTO_UDP) {
		udph = (void *)(iph + 1);
		if ((void *)(udph + 1) > data_end)
			return -1;
		if (bpf_ntohs(udph->len) < sizeof(*udph))
			return -1;
		ctx->src_port = bpf_ntohs(udph->source);
		ctx->dst_port = bpf_ntohs(udph->dest);
		ctx->has_l4_checksum = udph->check != 0;
		ctx->l4_hdr_len = sizeof(*udph);
		ctx->closing = 0;
		FORWARD_SET_PAYLOAD_LEN(ctx, bpf_ntohs(udph->len) - sizeof(*udph));
		ctx->l4_addr_csum_flags = BPF_F_PSEUDO_HDR | BPF_F_MARK_MANGLED_0 | sizeof(__be32);
		ctx->l4_port_csum_flags = BPF_F_MARK_MANGLED_0 | sizeof(__be16);
		ctx->l4_check_off = (int)(l4_off + offsetof(struct udphdr, check));
		ctx->l4_src_off = (int)(l4_off + offsetof(struct udphdr, source));
		ctx->l4_dst_off = (int)(l4_off + offsetof(struct udphdr, dest));
	} else {
		icmph = (void *)(iph + 1);
		if ((void *)(icmph + 1) > data_end)
			return -1;
		if (icmph->type != ICMP_ECHO && icmph->type != ICMP_ECHOREPLY)
			return -1;
		ctx->icmp_type = icmph->type;
		if (icmph->type == ICMP_ECHO) {
			ctx->src_port = bpf_ntohs(icmph->un.echo.id);
			ctx->dst_port = 0;
		} else {
			ctx->src_port = 0;
			ctx->dst_port = bpf_ntohs(icmph->un.echo.id);
		}
		ctx->has_l4_checksum = 1;
		ctx->l4_hdr_len = sizeof(*icmph);
		ctx->closing = 0;
		FORWARD_SET_PAYLOAD_AFTER(ctx, ctx->tot_len, (sizeof(*iph) + sizeof(*icmph)));
		ctx->l4_addr_csum_flags = 0;
		ctx->l4_port_csum_flags = sizeof(__be16);
		ctx->l4_check_off = (int)(l4_off + offsetof(struct icmphdr, checksum));
		ctx->l4_src_off = (int)(l4_off + offsetof(struct icmphdr, un.echo.id));
		ctx->l4_dst_off = (int)(l4_off + offsetof(struct icmphdr, un.echo.id));
	}

	ctx->l3_off = l3_off;
	ctx->l4_off = l4_off;
	return 0;
}

static __always_inline int parse_ipv4_l4_any(struct __sk_buff *skb, struct packet_ctx *ctx)
{
	if (parse_ipv4_l4(skb, ctx) == 0)
		return 0;
	return parse_ipv4_l4_raw(skb, ctx);
}

static __always_inline int parse_ipv6_l4(struct __sk_buff *skb, struct packet_ctx_v6 *ctx)
{
	void *data = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;
	struct ipv6hdr *ip6h;
	struct tcphdr *tcph;
	struct udphdr *udph;
	__u16 proto;
	int l3_off;
	int l4_off;

	if (parse_eth_proto(skb, &proto, &l3_off) < 0)
		return -1;

	ip6h = data + l3_off;
	if (proto != bpf_htons(ETH_P_IPV6))
		return -1;
	if ((void *)(ip6h + 1) > data_end)
		return -1;
	if ((bpf_ntohl(ip6h->ver_tc_flow) >> 28) != 6)
		return -1;
	if (ip6h->nexthdr != IPPROTO_TCP && ip6h->nexthdr != IPPROTO_UDP)
		return -1;

	l4_off = l3_off + (int)sizeof(*ip6h);
	copy_ipv6_addr(ctx->src_addr, ip6h->saddr);
	copy_ipv6_addr(ctx->dst_addr, ip6h->daddr);
	ctx->proto = ip6h->nexthdr;
	ctx->tcp_flags = 0;
	ctx->tot_len = (int)sizeof(*ip6h) + bpf_ntohs(ip6h->payload_len);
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
		ctx->l4_addr_csum_flags = BPF_F_PSEUDO_HDR;
		ctx->l4_port_csum_flags = sizeof(__be16);
		ctx->l4_check_off = (int)(l4_off + offsetof(struct tcphdr, check));
		ctx->l4_src_off = (int)(l4_off + offsetof(struct tcphdr, source));
		ctx->l4_dst_off = (int)(l4_off + offsetof(struct tcphdr, dest));
	} else {
		udph = (void *)ip6h + sizeof(*ip6h);
		if ((void *)(udph + 1) > data_end)
			return -1;
		if (bpf_ntohs(udph->len) < sizeof(*udph))
			return -1;
		ctx->src_port = bpf_ntohs(udph->source);
		ctx->dst_port = bpf_ntohs(udph->dest);
		ctx->has_l4_checksum = 1;
		ctx->closing = 0;
		FORWARD_SET_PAYLOAD_LEN(ctx, bpf_ntohs(udph->len) - sizeof(*udph));
		ctx->l4_addr_csum_flags = BPF_F_PSEUDO_HDR | BPF_F_MARK_MANGLED_0;
		ctx->l4_port_csum_flags = BPF_F_MARK_MANGLED_0 | sizeof(__be16);
		ctx->l4_check_off = (int)(l4_off + offsetof(struct udphdr, check));
		ctx->l4_src_off = (int)(l4_off + offsetof(struct udphdr, source));
		ctx->l4_dst_off = (int)(l4_off + offsetof(struct udphdr, dest));
	}

	ctx->l3_off = l3_off;
	ctx->l4_off = l4_off;
	return 0;
}

static __always_inline __u32 lookup_tc_ifindex_hints(__u32 ifindex)
{
	__u32 key = ifindex;
	__u32 *hints;

	if (ifindex >= FORWARD_TC_IFINDEX_HINTS_MAX)
		return 0;
	hints = bpf_map_lookup_elem(&tc_ifindex_hints, &key);
	if (!hints)
		return 0;
	return *hints;
}

static __always_inline __u32 tc_ifindex_rule_forms(__u32 ifindex, __u32 shift)
{
	__u32 hints = lookup_tc_ifindex_hints(ifindex);

	if ((hints & FORWARD_TC_IFINDEX_HINT_KNOWN) == 0)
		return FORWARD_TC_IFINDEX_HINT_RULE_FORMS;
	return (hints >> shift) & FORWARD_TC_IFINDEX_HINT_RULE_FORMS;
}

/*
 * Whether a hairpin forward listens on the interface the guest's packet came
 * in by, or on that port's bridge: the packet reaches such a forward by the
 * usual path, transparent forwards included, and must not be taken here.
 */
static __always_inline int hairpin_forward_is_local_v4(const struct rule_value_v4 *hairpin, __u32 ifindex, __u32 hints)
{
	__u32 key = ifindex;
	__u32 *parent;

	if (!hairpin->hairpin_in_ifindex)
		return 0;
	if (hairpin->hairpin_in_ifindex == ifindex)
		return 1;
	if ((hints & FORWARD_TC_IFINDEX_HINT_HAS_PARENT) == 0)
		return 0;
	parent = bpf_map_lookup_elem(&if_parent_v4, &key);
	return parent && *parent == hairpin->hairpin_in_ifindex;
}

/*
 * The forward a guest's packet reaches by hairpin, or 0. egress is the egress
 * NAT rule the packet matched; only a packet the guest routes through this
 * host, addressed to its gateway, qualifies. hints are the ifindex hints of
 * the interface it came in by.
 */
static __always_inline struct rule_value_v4 *lookup_hairpin_rule_v4(struct __sk_buff *skb, const struct packet_ctx *ctx, const struct rule_value_v4 *egress, __u32 hints)
{
	struct hairpin_key_v4 key = {};
	struct hairpin_addrs_v4 *addrs;
	struct rule_value_v4 *hairpin;
	__u32 dst = bpf_ntohl(ctx->dst_addr);
	__u32 zero = 0;
	int found = 0;
	int i;

	addrs = bpf_map_lookup_elem(&hairpin_addrs_v4, &zero);
	if (!addrs || addrs->count == 0)
		return 0;
	if (addrs->count <= FORWARD_TC_HAIRPIN_ADDRS) {
#pragma clang loop unroll(full)
		for (i = 0; i < FORWARD_TC_HAIRPIN_ADDRS; i++) {
			if ((__u32)i < addrs->count && addrs->addrs[i] == dst)
				found = 1;
		}
		if (!found)
			return 0;
	}
	if (egress_nat_dst_mac_mismatch(skb, egress))
		return 0;
	key.dst_addr = dst;
	key.dst_port = ctx->dst_port;
	key.proto = ctx->proto;
	hairpin = bpf_map_lookup_elem(&hairpin_v4, &key);
	if (!hairpin)
		return 0;
	if (hairpin_forward_is_local_v4(hairpin, tc_skb_ifindex(skb), hints))
		return 0;
	return hairpin;
}

static __always_inline struct rule_value_v4 *lookup_rule_v4(struct __sk_buff *skb, struct packet_ctx *ctx)
{
	struct rule_key_v4 key = {
		.ifindex = skb->ifindex,
		.dst_addr = bpf_ntohl(ctx->dst_addr),
		.dst_port = ctx->dst_port,
		.proto = ctx->proto,
	};
	struct rule_value_v4 *rule = 0;
	struct rule_value_v4 *hairpin;
	__u32 hints = lookup_tc_ifindex_hints(skb->ifindex);
	__u32 forms = FORWARD_TC_IFINDEX_HINT_RULE_FORMS;

	if (hints & FORWARD_TC_IFINDEX_HINT_KNOWN)
		forms = hints & FORWARD_TC_IFINDEX_HINT_RULE_FORMS;
	ctx->rule_wildcard_addr = 0;
	if (forms & FORWARD_TC_IFINDEX_HINT_RULE_EXACT)
		rule = bpf_map_lookup_elem(&rules_v4, &key);

	if (!rule && (forms & FORWARD_TC_IFINDEX_HINT_RULE_ANY_ADDR)) {
		key.dst_addr = 0;
		rule = bpf_map_lookup_elem(&rules_v4, &key);
		if (rule)
			ctx->rule_wildcard_addr = 1;
	}

	if (!rule && (forms & FORWARD_TC_IFINDEX_HINT_RULE_ANY_PORT)) {
		key.dst_addr = bpf_ntohl(ctx->dst_addr);
		key.dst_port = 0;
		rule = bpf_map_lookup_elem(&rules_v4, &key);
	}

	if (!rule && (forms & FORWARD_TC_IFINDEX_HINT_RULE_ANY)) {
		key.dst_addr = 0;
		key.dst_port = 0;
		rule = bpf_map_lookup_elem(&rules_v4, &key);
		if (rule)
			ctx->rule_wildcard_addr = 1;
	}

	/* Every packet of a hairpin connection takes the forward, not only its
	 * first: later ones would otherwise meet the forward's flows on the
	 * egress NAT path. */
	if (rule && (hints & FORWARD_TC_IFINDEX_HINT_HAIRPIN) && is_egress_nat_rule(rule)) {
		hairpin = lookup_hairpin_rule_v4(skb, ctx, rule, hints);
		/* Chosen by a condition: hide it before its null test (see
		 * flow_fast_live_v4). */
		asm volatile("" : "+r"(hairpin));
		if (hairpin) {
			ctx->rule_wildcard_addr = 0;
			return hairpin;
		}
	}
	return rule;
}

static __always_inline struct rule_value_v6 *lookup_rule_v6(struct __sk_buff *skb, struct packet_ctx_v6 *ctx)
{
	struct rule_key_v6 key = {
		.ifindex = skb->ifindex,
		.dst_port = ctx->dst_port,
		.proto = ctx->proto,
	};
	struct rule_value_v6 *rule;
	__u32 forms = tc_ifindex_rule_forms(skb->ifindex, FORWARD_TC_IFINDEX_HINT_RULE_V6_SHIFT);

	ctx->rule_wildcard_addr = 0;
	if (forms & FORWARD_TC_IFINDEX_HINT_RULE_EXACT) {
		copy_ipv6_addr(key.dst_addr, ctx->dst_addr);
		rule = bpf_map_lookup_elem(&rules_v6, &key);
		if (rule)
			return rule;
	}

	if (forms & FORWARD_TC_IFINDEX_HINT_RULE_ANY_ADDR) {
		__builtin_memset(key.dst_addr, 0, sizeof(key.dst_addr));
		rule = bpf_map_lookup_elem(&rules_v6, &key);
		if (rule) {
			ctx->rule_wildcard_addr = 1;
			return rule;
		}
	}

	if (forms & FORWARD_TC_IFINDEX_HINT_RULE_ANY_PORT) {
		copy_ipv6_addr(key.dst_addr, ctx->dst_addr);
		key.dst_port = 0;
		rule = bpf_map_lookup_elem(&rules_v6, &key);
		if (rule)
			return rule;
	}

	if (forms & FORWARD_TC_IFINDEX_HINT_RULE_ANY) {
		__builtin_memset(key.dst_addr, 0, sizeof(key.dst_addr));
		key.dst_port = 0;
		rule = bpf_map_lookup_elem(&rules_v6, &key);
		if (rule) {
			ctx->rule_wildcard_addr = 1;
			return rule;
		}
	}

	return 0;
}

/*
 * Rewrites the IPv4 source or destination address and L4 port in place: the
 * header fields and the IPv4 checksum directly, the L4 checksum through the
 * helper (see tc_packet_ptr).
 */
static __always_inline int rewrite_l4_addr_port(struct __sk_buff *skb, const struct packet_ctx *ctx, int dst, __u32 new_addr_host, __u16 new_port_host)
{
	__be32 old_addr = dst ? ctx->dst_addr : ctx->src_addr;
	__be32 new_addr = bpf_htonl(new_addr_host);
	__be16 old_port = bpf_htons(dst ? ctx->dst_port : ctx->src_port);
	__be16 new_port = bpf_htons(new_port_host);
	int addr_changed = old_addr != new_addr;
	int port_changed = old_port != new_port;

	if (addr_changed) {
		struct iphdr *iph = tc_packet_ptr(skb, ctx->l3_off, sizeof(*iph));

		if (!iph)
			return -1;
		iph->check = csum_replace4_val(iph->check, old_addr, new_addr);
		if (dst)
			iph->daddr = new_addr;
		else
			iph->saddr = new_addr;
	}
	if (port_changed) {
		__be16 *port = tc_packet_ptr(skb, dst ? ctx->l4_dst_off : ctx->l4_src_off, sizeof(*port));

		if (!port)
			return -1;
		*port = new_port;
	}
	if (addr_changed && update_l4_addr_checksum(skb, ctx, ctx->l4_check_off, old_addr, new_addr) < 0)
		return -1;
	if (port_changed && update_l4_port_checksum(skb, ctx, ctx->l4_check_off, old_port, new_port) < 0)
		return -1;
	return 0;
}

static __always_inline int rewrite_l4_dnat(struct __sk_buff *skb, const struct packet_ctx *ctx, __u32 new_addr_host, __u16 new_port_host)
{
	return rewrite_l4_addr_port(skb, ctx, 1, new_addr_host, new_port_host);
}

static __always_inline int rewrite_l4_snat(struct __sk_buff *skb, const struct packet_ctx *ctx, __u32 new_addr_host, __u16 new_port_host)
{
	return rewrite_l4_addr_port(skb, ctx, 0, new_addr_host, new_port_host);
}

/*
 * IPv6 keeps the store helper: copying a 16-byte address directly takes
 * about 30 instructions per site, and the IPv6 pipeline programs are close
 * to the jump range the verifier can still patch on recent kernels.
 */
static __always_inline int rewrite_l4_dnat_v6(struct __sk_buff *skb, const struct packet_ctx_v6 *ctx, const __u8 new_addr[16], __u16 new_port_host)
{
	const int ip_dst_off = ctx->l3_off + offsetof(struct ipv6hdr, daddr);
	__be16 old_port = bpf_htons(ctx->dst_port);
	__be16 new_port = bpf_htons(new_port_host);

	if (!ipv6_addr_equal(ctx->dst_addr, new_addr)) {
		if (update_l4_addr_checksum_v6(skb, ctx, ctx->dst_addr, new_addr) < 0)
			return -1;
		if (bpf_skb_store_bytes(skb, ip_dst_off, new_addr, sizeof(__u8) * 16, 0) < 0)
			return -1;
	}

	if (old_port != new_port) {
		if (update_l4_port_checksum_v6(skb, ctx, old_port, new_port) < 0)
			return -1;
		if (bpf_skb_store_bytes(skb, ctx->l4_dst_off, &new_port, sizeof(new_port), 0) < 0)
			return -1;
	}

	return 0;
}

static __always_inline int rewrite_l4_snat_v6(struct __sk_buff *skb, const struct packet_ctx_v6 *ctx, const __u8 new_addr[16], __u16 new_port_host)
{
	const int ip_src_off = ctx->l3_off + offsetof(struct ipv6hdr, saddr);
	__be16 old_port = bpf_htons(ctx->src_port);
	__be16 new_port = bpf_htons(new_port_host);

	if (!ipv6_addr_equal(ctx->src_addr, new_addr)) {
		if (update_l4_addr_checksum_v6(skb, ctx, ctx->src_addr, new_addr) < 0)
			return -1;
		if (bpf_skb_store_bytes(skb, ip_src_off, new_addr, sizeof(__u8) * 16, 0) < 0)
			return -1;
	}

	if (old_port != new_port) {
		if (update_l4_port_checksum_v6(skb, ctx, old_port, new_port) < 0)
			return -1;
		if (bpf_skb_store_bytes(skb, ctx->l4_src_off, &new_port, sizeof(new_port), 0) < 0)
			return -1;
	}

	return 0;
}

static __always_inline int prefer_redirect_neigh_fast(__u32 nat_cfg_flags)
{
#if FORWARD_TC_PREFER_REDIRECT_NEIGH
	return 1;
#else
	return (nat_cfg_flags & FORWARD_NAT_CONFIG_FLAG_TC_REDIRECT_NEIGH_FAST) != 0;
#endif
}

static __always_inline int prefer_reply_l2_cache(__u32 nat_cfg_flags)
{
	return (nat_cfg_flags & FORWARD_NAT_CONFIG_FLAG_TC_REPLY_L2_CACHE) != 0;
}

/*
 * Names the LAN host a packet comes from, before its source address becomes
 * the router's: cake on the uplink shares the upload between hosts by this
 * mark (crates/veer-app/src/lan_sender_mark_linux.rs attaches the classifier
 * that reads it). The number is the address folded to 10 bits, so that the
 * hosts of one /22 never share one. Only while a shaper asks for it (on).
 */
static __always_inline void mark_lan_sender_v4(struct __sk_buff *skb, __u32 sender, __u32 on)
{
	if (!on)
		return;
	sender = bpf_ntohl(sender);
	skb->mark = FORWARD_LAN_SENDER_MARK + ((sender ^ (sender >> 10) ^ (sender >> 20)) & 0x3ff) + 1;
}

static __always_inline void update_reply_l2_cache_v4(struct __sk_buff *skb, const struct flow_key_v4 *reply_key, __u32 nat_cfg_flags)
{
	struct reply_l2_value_v4 value = {};
	struct reply_l2_value_v4 *current;

	if (!skb || !reply_key || !prefer_reply_l2_cache(nat_cfg_flags))
		return;
	if (load_packet_macs(skb, &value) < 0)
		return;
	if (mac_addr_is_zero(value.front_mac) || mac_addr_is_zero(value.client_mac))
		return;
	/* Every forward packet carries the same addresses; only rewrite changes. */
	current = bpf_map_lookup_elem(&reply_l2_cache_v4, reply_key);
	if (current && mac_equal(current->front_mac, value.front_mac) && mac_equal(current->client_mac, value.client_mac))
		return;
	bpf_map_update_elem(&reply_l2_cache_v4, reply_key, &value, BPF_ANY);
}

static __always_inline void build_tc_l2_key_v4(__u32 ifindex, __u32 src_addr, __u32 dst_addr, struct tc_l2_key_v4 *key)
{
	key->ifindex = ifindex;
	key->src_addr = src_addr;
	key->dst_addr = dst_addr;
}

/*
 * Records the next hop fib resolved for the path keys->l2_key names, and with
 * confirmed_ns when it did (see lookup_confirmed_tc_l2_v4).
 */
static __always_inline void remember_tc_l2_key_v4(struct tc_scratch_keys *keys, const struct bpf_fib_lookup *fib, __u32 out_ifindex, __u32 tot_len, __u64 confirmed_ns)
{
	struct tc_l2_value_v4 *current;

	current = bpf_map_lookup_elem(&tc_l2_cache_v4, &keys->l2_key);
	if (current && current->out_ifindex == out_ifindex && mac_equal(current->dmac, fib->dmac) && mac_equal(current->smac, fib->smac)) {
		if (tot_len > current->max_len)
			current->max_len = tot_len;
		if (confirmed_ns)
			current->confirmed_ns = confirmed_ns;
		return;
	}
	__builtin_memcpy(keys->l2_value.dmac, fib->dmac, ETH_ALEN);
	__builtin_memcpy(keys->l2_value.smac, fib->smac, ETH_ALEN);
	keys->l2_value.out_ifindex = out_ifindex;
	keys->l2_value.max_len = tot_len;
	keys->l2_value.confirmed_ns = confirmed_ns;
	bpf_map_update_elem(&tc_l2_cache_v4, &keys->l2_key, &keys->l2_value, BPF_ANY);
}

static __always_inline void remember_tc_l2_v4(const struct redirect_target_v4 *target, const struct bpf_fib_lookup *fib, __u32 out_ifindex, __u32 tot_len, __u64 confirmed_ns)
{
	struct tc_scratch_keys *keys = lookup_scratch_keys();

	if (!keys)
		return;
	build_tc_l2_key_v4(target->ifindex, target->src_addr, target->dst_addr, &keys->l2_key);
	remember_tc_l2_key_v4(keys, fib, out_ifindex, tot_len, confirmed_ns);
}

static __always_inline void forget_tc_l2_v4(const struct redirect_target_v4 *target)
{
	struct tc_l2_key_v4 key = {};

	build_tc_l2_key_v4(target->ifindex, target->src_addr, target->dst_addr, &key);
	bpf_map_delete_elem(&tc_l2_cache_v4, &key);
}

/*
 * The largest packet this one puts on the wire: a GSO packet goes out as
 * segments of gso_size behind copies of its headers.
 */
static __always_inline __u32 tc_wire_len_v4(struct __sk_buff *skb, const struct packet_ctx *ctx)
{
	__u32 gso_size = skb->gso_size;

	if (gso_size == 0)
		return ctx->tot_len;
	return (__u32)(ctx->l4_off - ctx->l3_off) + ctx->l4_hdr_len + gso_size;
}

/*
 * A first fragment carries the ports the NAT translates by; the later ones of
 * its datagram (same addresses, protocol and IP ID) carry none. Record where
 * the first one went, so handle_ipv4_later_fragment sends the rest the same
 * way, or drops them along with it. action is made of FORWARD_TC_FRAGMENT_*.
 */
static __always_inline void remember_ipv4_fragment(struct __sk_buff *skb, const struct packet_ctx *ctx, __u32 out_ifindex, __u32 src_addr, __u32 dst_addr, __u32 action)
{
	struct tc_fragment_key_v4 key = {};
	struct tc_fragment_value_v4 value = {};
	__be16 id;

	if ((ctx->ip_flags & FORWARD_IP_FLAG_FIRST_FRAGMENT) == 0)
		return;
	if (bpf_skb_load_bytes(skb, ctx->l3_off + offsetof(struct iphdr, id), &id, sizeof(id)) < 0)
		return;
	key.ifindex = tc_skb_ifindex(skb);
	key.src_addr = ctx->src_addr;
	key.dst_addr = ctx->dst_addr;
	key.id = id;
	key.proto = ctx->proto;
	value.expires_ns = bpf_ktime_get_ns() + FORWARD_TC_FRAGMENT_TTL_NS;
	value.out_ifindex = out_ifindex;
	value.src_addr = src_addr;
	value.dst_addr = dst_addr;
	value.action = action;
	bpf_map_update_elem(&tc_fragments_v4, &key, &value, BPF_ANY);
}

/*
 * For what egress NAT did with a packet from the LAN: when it dropped a first
 * fragment, for whatever reason, the later ones go with it. The kernel would
 * forward them as they are, with the LAN's address as their source.
 */
static __always_inline int drop_later_fragments_v4(struct __sk_buff *skb, const struct packet_ctx *ctx, int action)
{
	if (action == TC_ACT_SHOT && (ctx->ip_flags & (FORWARD_IP_FLAG_FIRST_FRAGMENT | FORWARD_IP_FLAG_DROP_RECORDED)) == FORWARD_IP_FLAG_FIRST_FRAGMENT)
		remember_ipv4_fragment(skb, ctx, 0, 0, 0, FORWARD_TC_FRAGMENT_DROP | FORWARD_TC_FRAGMENT_OF_SOURCE);
	return action;
}

/* The next hop a slow path resolved for this target, if this packet fits it. */
static __always_inline const struct tc_l2_value_v4 *lookup_tc_l2_v4(struct __sk_buff *skb, const struct packet_ctx *ctx, __u32 ifindex, __u32 src_addr, __u32 dst_addr)
{
	struct tc_scratch_keys *keys = lookup_scratch_keys();
	struct tc_l2_value_v4 *value;

	if (!ctx || ctx->l3_off == 0 || !keys)
		return 0;
	build_tc_l2_key_v4(ifindex, src_addr, dst_addr, &keys->l2_key);
	value = bpf_map_lookup_elem(&tc_l2_cache_v4, &keys->l2_key);
	if (!value || !value->out_ifindex)
		return 0;
	/* max_len is the largest wire length the FIB accepted for this path. */
	if (tc_wire_len_v4(skb, ctx) > value->max_len)
		return 0;
	return value;
}

/*
 * lookup_tc_l2_v4 for the two directions of a transparent forward, which
 * share one flow entry: its window, which either direction renews, does not
 * tell when this one last asked the FIB. The next hop must therefore have
 * been confirmed within a window itself.
 */
static __always_inline const struct tc_l2_value_v4 *lookup_confirmed_tc_l2_v4(struct __sk_buff *skb, const struct packet_ctx *ctx, __u32 ifindex, __u32 src_addr, __u32 dst_addr, __u64 now)
{
	const struct tc_l2_value_v4 *value = lookup_tc_l2_v4(skb, ctx, ifindex, src_addr, dst_addr);

	/* See fullnat_forward_fast_hop_v4. */
	asm volatile("" : "+r"(value));
	if (!value || now - value->confirmed_ns >= FORWARD_TC_FAST_PATH_WINDOW_NS)
		return 0;
	return value;
}

static __always_inline int redirect_tc_l2_v4(struct __sk_buff *skb, const struct tc_l2_value_v4 *value)
{
	long act;

	if (rewrite_eth_addrs(skb, value->dmac, value->smac) < 0) {
		tc_diag_redirect_drop();
		return TC_ACT_SHOT;
	}
	act = bpf_redirect(value->out_ifindex, 0);
	if (act == TC_ACT_REDIRECT)
		return (int)act;
	tc_diag_redirect_drop();
	return TC_ACT_SHOT;
}

static __always_inline int redirect_reply_l2_cache_v4(struct __sk_buff *skb, const struct packet_ctx *ctx, const struct flow_key_v4 *reply_key, __u32 ifindex, __u32 nat_cfg_flags)
{
	struct reply_l2_value_v4 *value;
	long act;

	if (!skb || !reply_key || !ifindex || !prefer_reply_l2_cache(nat_cfg_flags))
		return -1;
	/* First fragments go through redirect_ifindex_l2, which records them. */
	if (ctx && (ctx->ip_flags & FORWARD_IP_FLAG_FIRST_FRAGMENT) != 0)
		return -1;
	value = bpf_map_lookup_elem(&reply_l2_cache_v4, reply_key);
	if (!value)
		return -1;
	if (mac_addr_is_zero(value->front_mac) || mac_addr_is_zero(value->client_mac))
		return -1;
	if (ctx && ctx->l3_off == 0) {
		if (prepend_eth_header(skb, value->client_mac, value->front_mac, bpf_htons(ETH_P_IP)) < 0)
			return -1;
	} else {
		if (rewrite_eth_addrs(skb, value->client_mac, value->front_mac) < 0)
			return -1;
	}
	act = bpf_redirect(ifindex, 0);
	if (act == TC_ACT_REDIRECT)
		return (int)act;
	return -1;
}

/*
 * Whether tc_bridge_links lists ifindex with role. The key is in scratch
 * memory, as tc_bridge_port_of's are.
 */
static __always_inline int tc_bridge_link_is(struct tc_scratch_keys *keys, __u32 ifindex, __u32 role)
{
	const __u32 *roles;

	keys->bridge_link_key = ifindex;
	roles = bpf_map_lookup_elem(&tc_bridge_links, &keys->bridge_link_key);
	return roles && (*roles & role);
}

/*
 * The member port the bridge ifindex sends a station's frames on, where
 * tc_bridge_ports has it, or else where the kernel module resolves it for a
 * link tc_bridge_links lists (then *vlan is the VLAN ID the frame is tagged
 * with there, 0 for untagged); otherwise ifindex itself (see
 * flow_fast_out_ifindex). The keys are built in scratch memory for the
 * reason given at struct tc_scratch_keys.
 */
static __always_inline __u32 tc_bridge_port_of(struct __sk_buff *skb, __u32 ifindex, const __u8 *mac, __u16 *vlan)
{
	struct tc_scratch_keys *keys = lookup_scratch_keys();
	struct veer_bridge_path_v1 *path;
	const __u32 *port;

	*vlan = 0;
	if (!keys)
		return ifindex;
	keys->bridge_port_key.ifindex = ifindex;
	__builtin_memcpy(keys->bridge_port_key.mac, mac, ETH_ALEN);
	keys->bridge_port_key.pad = 0;
	port = bpf_map_lookup_elem(&tc_bridge_ports, &keys->bridge_port_key);
	if (port)
		return *port;
	if (!FORWARD_BRIDGE_KFUNC_ON || !tc_bridge_link_is(keys, ifindex, TC_BRIDGE_LINK_RESOLVE))
		return ifindex;
	path = &keys->bridge_path;
	path->ifindex = ifindex;
	path->port = 0;
	__builtin_memcpy(path->dmac, mac, ETH_ALEN);
	path->vlan = 0;
	if (veer_bridge_path_v1(skb, path) != 0 || !tc_bridge_link_is(keys, path->port, TC_BRIDGE_LINK_PORT))
		return ifindex;
	*vlan = path->vlan & 0x0fff;
	return path->port;
}

/*
 * Tags the packet for the member port a record or tc_bridge_port_of chose,
 * when that port carries the next hop's VLAN tagged. 0 on success.
 */
static __always_inline int tc_bridge_tag(struct __sk_buff *skb, __u16 vlan)
{
	if (!FORWARD_BRIDGE_KFUNC_ON || !vlan)
		return 0;
	return bpf_skb_vlan_push(skb, bpf_htons(ETH_P_8021Q), vlan) < 0 ? -1 : 0;
}

/* redirect_ifindex_l2's how. */
#define TC_REDIRECT_REMEMBER 0x1
#define TC_REDIRECT_BRIDGE_PORT 0x2
#define TC_REDIRECT_CONFIRM (TC_REDIRECT_REMEMBER | 0x4)

/*
 * how, TC_REDIRECT_REMEMBER: also record a successful FIB result in
 * tc_l2_cache_v4 for the fast paths, and drop a recorded next hop the FIB no
 * longer confirms. TC_REDIRECT_CONFIRM: and when it was confirmed (see
 * lookup_confirmed_tc_l2_v4). TC_REDIRECT_BRIDGE_PORT: a next hop behind a
 * bridge is sent straight to the member port tc_bridge_ports names for it, or
 * to the port and with the VLAN tag the kernel module resolves, for a path
 * without a fast-path record (a transparent forward's packets toward the
 * backend); tc_l2_cache_v4 keeps the bridge, which the fast paths map
 * themselves.
 */
static __always_inline int redirect_ifindex_l2(struct __sk_buff *skb, const struct packet_ctx *ctx, const struct redirect_target_v4 *target, __u32 nat_cfg_flags, int how)
{
	long act;

	if (!ctx || !target || !target->ifindex)
		return TC_ACT_SHOT;
	remember_ipv4_fragment(skb, ctx, target->ifindex, target->src_addr, target->dst_addr, FORWARD_TC_FRAGMENT_SEND | target->fragment);
	if (prefer_redirect_neigh_fast(nat_cfg_flags)) {
		tc_diag_redirect_neigh_used();
		act = bpf_redirect_neigh(target->ifindex, 0, 0, 0);
		if (act == TC_ACT_REDIRECT)
			return (int)act;
		tc_diag_redirect_drop();
		return TC_ACT_SHOT;
	}
	{
		struct bpf_fib_lookup *fib = lookup_scratch_fib_v4();
		__u32 wire = tc_wire_len_v4(skb, ctx);
		__u32 out_ifindex;
		__u16 vlan = 0;

		if (!fib)
			return TC_ACT_SHOT;
		__builtin_memset(fib, 0, sizeof(*fib));

		fib->family = AF_INET;
		fib->tos = ctx->tos;
		fib->l4_protocol = ctx->proto;
		fib->sport = bpf_htons(target->src_port);
		fib->dport = bpf_htons(target->dst_port);
		/*
		 * The wire length: for a GSO packet its segments', which the helper
		 * would not check itself (it lets any GSO packet pass).
		 */
		fib->tot_len = wire;
		fib->ipv4_src = bpf_htonl(target->src_addr);
		fib->ipv4_dst = bpf_htonl(target->dst_addr);
		fib->ifindex = target->ifindex;

		act = bpf_fib_lookup(skb, fib, sizeof(*fib), BPF_FIB_LOOKUP_DIRECT | BPF_FIB_LOOKUP_OUTPUT);
		if (act == BPF_FIB_LKUP_RET_SUCCESS) {
			out_ifindex = fib->ifindex ? fib->ifindex : target->ifindex;
			if ((how & TC_REDIRECT_REMEMBER) && ctx->l3_off != 0)
				remember_tc_l2_v4(target, fib, out_ifindex, wire, (how & TC_REDIRECT_CONFIRM) == TC_REDIRECT_CONFIRM ? bpf_ktime_get_ns() : 0);
			if (how & TC_REDIRECT_BRIDGE_PORT)
				out_ifindex = tc_bridge_port_of(skb, out_ifindex, fib->dmac, &vlan);
			if (rewrite_eth_addrs(skb, fib->dmac, fib->smac) < 0 || tc_bridge_tag(skb, vlan) < 0) {
				tc_diag_redirect_drop();
				return TC_ACT_SHOT;
			}
			act = bpf_redirect(out_ifindex, 0);
			if (act == TC_ACT_REDIRECT)
				return (int)act;
		} else {
			tc_diag_fib_non_success();
			if ((how & TC_REDIRECT_REMEMBER) && act != BPF_FIB_LKUP_RET_FRAG_NEEDED)
				forget_tc_l2_v4(target);
		}
	}

	tc_diag_redirect_neigh_used();
	act = bpf_redirect_neigh(target->ifindex, 0, 0, 0);
	if (act == TC_ACT_REDIRECT)
		return (int)act;
	tc_diag_redirect_drop();
	return TC_ACT_SHOT;
}

/*
 * An egress NAT packet too big for the uplink cannot go out translated: TC
 * cannot fragment it, and the uplink drops it without a word, so the
 * client's path MTU discovery never learns and its connection stalls. This
 * decides before the NAT touches the packet. One that may not be fragmented
 * (DF) goes back to the stack untouched, which answers the client with ICMP
 * fragmentation needed as any router does. One that may be is dropped: the
 * stack would fragment it, but send it on without the NAT. Packets the FIB
 * already accepted at this size skip the lookup. Returns FORWARD_TC_MTU_FITS
 * to go on, or the action for the packet (TC_ACT_OK hands it to the stack).
 *
 * fits, if given, receives the largest wire length known to fit when the
 * packet does: FORWARD_TC_PATH_UNCHECKED when the FIB has no route by the
 * uplink to judge by (a VPN boundary), which sends any length as the core
 * would. That finding is kept in tc_l2_cache_v4 as an entry without a next
 * hop, which fast paths trust; full paths (recheck) look the path up again,
 * as they refresh the next hops of their flows once per window.
 */
static __always_inline int egress_nat_check_mtu_v4(struct __sk_buff *skb, const struct packet_ctx *ctx, const struct rule_value_v4 *rule, __u32 nat_addr, __u16 nat_port, __u32 dst_addr, __u16 dst_port, __u32 *fits, int recheck)
{
	struct tc_scratch_keys *keys = lookup_scratch_keys();
	const struct tc_l2_value_v4 *known;
	struct bpf_fib_lookup *fib;
	__u32 wire = tc_wire_len_v4(skb, ctx);
	long act;

	if (fits)
		*fits = FORWARD_TC_MIN_PATH_MTU;
	if (wire <= FORWARD_TC_MIN_PATH_MTU || !rule->out_ifindex || !keys)
		return FORWARD_TC_MTU_FITS;
	build_tc_l2_key_v4(rule->out_ifindex, nat_addr, dst_addr, &keys->l2_key);
	known = bpf_map_lookup_elem(&tc_l2_cache_v4, &keys->l2_key);
	if (known && known->out_ifindex && wire <= known->max_len) {
		if (fits)
			*fits = known->max_len;
		return FORWARD_TC_MTU_FITS;
	}
	if (known && !known->out_ifindex && !recheck) {
		if (fits)
			*fits = FORWARD_TC_PATH_UNCHECKED;
		return FORWARD_TC_MTU_FITS;
	}
	if (fits)
		*fits = wire;
	fib = lookup_scratch_fib_v4();
	if (!fib)
		return FORWARD_TC_MTU_FITS;
	__builtin_memset(fib, 0, sizeof(*fib));
	fib->family = AF_INET;
	fib->tos = ctx->tos;
	fib->l4_protocol = ctx->proto;
	fib->sport = bpf_htons(nat_port);
	fib->dport = bpf_htons(dst_port);
	fib->tot_len = wire;
	fib->ipv4_src = bpf_htonl(nat_addr);
	fib->ipv4_dst = bpf_htonl(dst_addr);
	fib->ifindex = rule->out_ifindex;
	act = bpf_fib_lookup(skb, fib, sizeof(*fib), BPF_FIB_LOOKUP_DIRECT | BPF_FIB_LOOKUP_OUTPUT);
	if (act == BPF_FIB_LKUP_RET_SUCCESS) {
		remember_tc_l2_key_v4(keys, fib, fib->ifindex ? fib->ifindex : rule->out_ifindex, wire, 0);
		return FORWARD_TC_MTU_FITS;
	}
	if (act != BPF_FIB_LKUP_RET_FRAG_NEEDED) {
		if (fits)
			*fits = FORWARD_TC_PATH_UNCHECKED;
		/* No route by the uplink at all, rather than one still resolving. */
		if (act == BPF_FIB_LKUP_RET_NOT_FWDED && (!known || known->out_ifindex)) {
			__builtin_memset(&keys->l2_value, 0, sizeof(keys->l2_value));
			keys->l2_value.max_len = FORWARD_TC_PATH_UNCHECKED;
			bpf_map_update_elem(&tc_l2_cache_v4, &keys->l2_key, &keys->l2_value, BPF_ANY);
		}
		return FORWARD_TC_MTU_FITS;
	}
	if (known && !known->out_ifindex)
		bpf_map_delete_elem(&tc_l2_cache_v4, &keys->l2_key);
	/*
	 * The stack gets the later fragments too: where it puts datagrams
	 * together first, it answers for a whole one only.
	 */
	if ((ctx->ip_flags & FORWARD_IP_FLAG_DF) != 0) {
		tc_diag_pmtu_to_stack();
		return TC_ACT_OK;
	}
	remember_ipv4_fragment(skb, ctx, 0, 0, 0, FORWARD_TC_FRAGMENT_DROP);
	tc_diag_oversize_drop();
	((struct packet_ctx *)ctx)->ip_flags |= FORWARD_IP_FLAG_DROP_RECORDED;
	return TC_ACT_SHOT;
}

/* The length redirect_ifindex_v6 has the FIB check: 0, none, for a GSO packet. */
static __always_inline __u32 tc_wire_len_v6(struct __sk_buff *skb, const struct packet_ctx_v6 *ctx)
{
	return skb->gso_size != 0 ? 0 : ctx->tot_len;
}

static __always_inline void build_tc_l2_key_v6(const struct redirect_target_v6 *target, struct tc_l2_key_v6 *key)
{
	key->ifindex = target->ifindex;
	copy_ipv6_addr(key->src_addr, target->src_addr);
	copy_ipv6_addr(key->dst_addr, target->dst_addr);
}

/* The next hop a full path resolved for this target, if this packet fits it. */
static __always_inline const struct tc_l2_value_v4 *lookup_tc_l2_v6(struct __sk_buff *skb, const struct packet_ctx_v6 *ctx, __u32 ifindex, const __u8 src_addr[16], const __u8 dst_addr[16])
{
	struct tc_l2_key_v6 key = {};
	struct tc_l2_value_v4 *value;

	key.ifindex = ifindex;
	copy_ipv6_addr(key.src_addr, src_addr);
	copy_ipv6_addr(key.dst_addr, dst_addr);
	value = bpf_map_lookup_elem(&tc_l2_cache_v6, &key);
	if (!value || !value->out_ifindex || tc_wire_len_v6(skb, ctx) > value->max_len)
		return 0;
	return value;
}

static __always_inline void remember_tc_l2_v6(const struct redirect_target_v6 *target, const struct bpf_fib_lookup *fib, __u32 out_ifindex, __u32 wire)
{
	struct tc_l2_key_v6 key = {};
	struct tc_l2_value_v4 value = {};
	struct tc_l2_value_v4 *current;

	build_tc_l2_key_v6(target, &key);
	current = bpf_map_lookup_elem(&tc_l2_cache_v6, &key);
	if (current && current->out_ifindex == out_ifindex && mac_equal(current->dmac, fib->dmac) && mac_equal(current->smac, fib->smac)) {
		if (wire > current->max_len)
			current->max_len = wire;
		return;
	}
	__builtin_memcpy(value.dmac, fib->dmac, ETH_ALEN);
	__builtin_memcpy(value.smac, fib->smac, ETH_ALEN);
	value.out_ifindex = out_ifindex;
	value.max_len = wire;
	bpf_map_update_elem(&tc_l2_cache_v6, &key, &value, BPF_ANY);
}

static __always_inline void forget_tc_l2_v6(const struct redirect_target_v6 *target)
{
	struct tc_l2_key_v6 key = {};

	build_tc_l2_key_v6(target, &key);
	bpf_map_delete_elem(&tc_l2_cache_v6, &key);
}

/* remember: as for redirect_ifindex_l2, with tc_l2_cache_v6. */
static __always_inline int redirect_ifindex_v6(struct __sk_buff *skb, const struct packet_ctx_v6 *ctx, const struct redirect_target_v6 *target, int remember)
{
	struct bpf_fib_lookup *fib = lookup_scratch_fib_v6();
	__u32 wire;
	long act;

	if (!fib || !target)
		return TC_ACT_SHOT;
	__builtin_memset(fib, 0, sizeof(*fib));

	if (!target->ifindex)
		return TC_ACT_SHOT;

	fib->family = AF_INET6;
	fib->l4_protocol = ctx->proto;
	fib->sport = bpf_htons(target->src_port);
	fib->dport = bpf_htons(target->dst_port);
	/* See redirect_ifindex_l2: GSO lengths are checked by the helper itself. */
	wire = tc_wire_len_v6(skb, ctx);
	fib->tot_len = wire;
	__builtin_memcpy(fib->ipv6_src, target->src_addr, sizeof(fib->ipv6_src));
	__builtin_memcpy(fib->ipv6_dst, target->dst_addr, sizeof(fib->ipv6_dst));
	fib->ifindex = target->ifindex;

	act = bpf_fib_lookup(skb, fib, sizeof(*fib), BPF_FIB_LOOKUP_DIRECT | BPF_FIB_LOOKUP_OUTPUT);
	if (act == BPF_FIB_LKUP_RET_SUCCESS) {
		__u32 out_ifindex = fib->ifindex ? fib->ifindex : target->ifindex;

		if (remember)
			remember_tc_l2_v6(target, fib, out_ifindex, wire);
		if (rewrite_eth_addrs(skb, fib->dmac, fib->smac) < 0) {
			tc_diag_redirect_drop();
			return TC_ACT_SHOT;
		}
		act = bpf_redirect(out_ifindex, 0);
		if (act == TC_ACT_REDIRECT)
			return (int)act;
	} else {
		tc_diag_fib_non_success();
		if (remember && act != BPF_FIB_LKUP_RET_FRAG_NEEDED)
			forget_tc_l2_v6(target);
	}

	tc_diag_redirect_neigh_used();
	act = bpf_redirect_neigh(target->ifindex, 0, 0, 0);
	if (act == TC_ACT_REDIRECT)
		return (int)act;
	tc_diag_redirect_drop();
	return TC_ACT_SHOT;
}

static __always_inline int redirect_prepared_l2_ifindex(struct __sk_buff *skb, const struct rule_value_v4 *rule)
{
	long act;

	if (!rule || !rule->out_ifindex)
		return TC_ACT_SHOT;
	if (rewrite_eth_addrs(skb, rule->dst_mac, rule->src_mac) < 0) {
		tc_diag_redirect_drop();
		return TC_ACT_SHOT;
	}
	act = bpf_redirect(rule->out_ifindex, 0);
	if (act == TC_ACT_REDIRECT)
		return (int)act;
	tc_diag_redirect_drop();
	return TC_ACT_SHOT;
}

static __always_inline int redirect_prepared_l2_ifindex_v6(struct __sk_buff *skb, const struct rule_value_v6 *rule)
{
	long act;

	if (!rule || !rule->out_ifindex)
		return TC_ACT_SHOT;
	if (rewrite_eth_addrs(skb, rule->dst_mac, rule->src_mac) < 0) {
		tc_diag_redirect_drop();
		return TC_ACT_SHOT;
	}
	act = bpf_redirect(rule->out_ifindex, 0);
	if (act == TC_ACT_REDIRECT)
		return (int)act;
	tc_diag_redirect_drop();
	return TC_ACT_SHOT;
}

static __always_inline int is_passthrough_rule(const struct rule_value_v4 *rule)
{
	return rule && (rule->flags & FORWARD_RULE_FLAG_PASSTHROUGH) != 0;
}

static __always_inline int is_local_ipv4(__be32 addr)
{
	__u32 key = bpf_ntohl(addr);
	__u8 *present = bpf_map_lookup_elem(&local_ipv4s_v4, &key);

	return present && *present != 0;
}

/*
 * Whether egress NAT leaves a packet for addr to the kernel: one for this
 * host, or for a network directly connected to an interface other than an
 * egress NAT uplink, which the kernel routes there untranslated.
 */
static __always_inline int egress_nat_dst_is_local_v4(__be32 addr)
{
	struct local_net_key_v4 key = {
		.prefixlen = 32,
		.addr = addr,
	};
	__u8 *routed;

	if (is_local_ipv4(addr))
		return 1;
	routed = bpf_map_lookup_elem(&local_nets_v4, &key);
	return routed && *routed != 0;
}

/*
 * Whether a guest's packet answers a connection this host opened from an
 * address that is not its own. A transparent proxy (a shared site or a
 * transparent user space forward) dials the backend as the original client,
 * so the backend answers the client's address; the host's transparent socket
 * takes that answer through policy routing, and NAT would instead send it out
 * to the client, who never asked for it. Only a socket bound to exactly this
 * destination and connected to exactly this source counts, so a listener on a
 * wildcard address does not capture a guest's own traffic. A guest's new TCP
 * connection starts with a SYN, which never needs the lookup.
 */
static __always_inline int egress_nat_reply_to_host_socket_v4(struct __sk_buff *skb, const struct packet_ctx *ctx)
{
	struct bpf_sock_tuple tuple = {};
	struct bpf_sock *sk;
	int owned;

	if (ctx->proto == IPPROTO_TCP) {
		if (is_initial_tcp_syn(ctx))
			return 0;
	} else if (ctx->proto != IPPROTO_UDP) {
		return 0;
	}
	tuple.ipv4.saddr = ctx->src_addr;
	tuple.ipv4.daddr = ctx->dst_addr;
	tuple.ipv4.sport = bpf_htons(ctx->src_port);
	tuple.ipv4.dport = bpf_htons(ctx->dst_port);
	if (ctx->proto == IPPROTO_TCP)
		sk = bpf_sk_lookup_tcp(skb, &tuple, sizeof(tuple.ipv4), BPF_F_CURRENT_NETNS, 0);
	else
		sk = bpf_sk_lookup_udp(skb, &tuple, sizeof(tuple.ipv4), BPF_F_CURRENT_NETNS, 0);
	if (!sk)
		return 0;
	owned = sk->src_ip4 == ctx->dst_addr && sk->dst_ip4 == ctx->src_addr;
	bpf_sk_release(sk);
	return owned;
}

static __always_inline void build_front_flow_key(struct __sk_buff *skb, const struct packet_ctx *ctx, struct flow_key_v4 *key)
{
	key->ifindex = skb->ifindex;
	key->src_addr = bpf_ntohl(ctx->src_addr);
	key->dst_addr = bpf_ntohl(ctx->dst_addr);
	key->src_port = ctx->src_port;
	key->dst_port = ctx->dst_port;
	key->proto = ctx->proto;
}

static __always_inline void build_full_cone_front_flow_key(struct __sk_buff *skb, const struct packet_ctx *ctx, struct flow_key_v4 *key)
{
	key->ifindex = skb->ifindex;
	key->src_addr = bpf_ntohl(ctx->src_addr);
	key->dst_addr = 0;
	key->src_port = ctx->src_port;
	key->dst_port = 0;
	key->proto = ctx->proto;
}

static __always_inline __u32 resolve_parent_ifindex(__u32 ifindex)
{
	__u32 key = ifindex;
	__u32 hints = lookup_tc_ifindex_hints(ifindex);
	__u32 *parent;

	if ((hints & (FORWARD_TC_IFINDEX_HINT_KNOWN | FORWARD_TC_IFINDEX_HINT_HAS_PARENT)) == FORWARD_TC_IFINDEX_HINT_KNOWN)
		return ifindex;
	parent = bpf_map_lookup_elem(&if_parent_v4, &key);
	if (parent && *parent != 0)
		return *parent;
	return ifindex;
}

static __always_inline struct flow_value_v4 *lookup_reply_flow_v4_in_bank(__u8 bank, struct flow_key_v4 *key)
{
	struct flow_key_v4 lookup_key = {};
	struct flow_value_v4 *flow;
	__u32 parent_ifindex;

	if (!key)
		return 0;
	lookup_key = *key;
	parent_ifindex = resolve_parent_ifindex(lookup_key.ifindex);
	if (parent_ifindex != lookup_key.ifindex) {
		lookup_key.ifindex = parent_ifindex;
		flow = lookup_flow_v4_in_bank(bank, &lookup_key);
		if (flow) {
			*key = lookup_key;
			return flow;
		}
	}

	lookup_key = *key;
	flow = lookup_flow_v4_in_bank(bank, &lookup_key);
	if (flow) {
		*key = lookup_key;
		return flow;
	}

	lookup_key.ifindex = parent_ifindex;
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
		*bank = FORWARD_TC_FLOW_BANK_ACTIVE;
	flow = lookup_reply_flow_v4_in_bank(FORWARD_TC_FLOW_BANK_ACTIVE, key);
	if (flow)
		return flow;
	if (!tc_flow_old_bank_enabled_v4())
		return 0;
	flow = lookup_reply_flow_v4_in_bank(FORWARD_TC_FLOW_BANK_OLD, key);
	if (flow && bank)
		*bank = FORWARD_TC_FLOW_BANK_OLD;
	return flow;
}

static __always_inline struct flow_value_v6 *lookup_reply_flow_v6_in_bank(__u8 bank, struct flow_key_v6 *key)
{
	struct flow_key_v6 lookup_key = {};
	struct flow_value_v6 *flow;
	__u32 parent_ifindex;

	if (!key)
		return 0;
	lookup_key = *key;
	flow = lookup_flow_v6_in_bank(bank, &lookup_key);
	if (flow) {
		*key = lookup_key;
		return flow;
	}

	parent_ifindex = resolve_parent_ifindex(lookup_key.ifindex);
	if (parent_ifindex == lookup_key.ifindex)
		return 0;

	lookup_key.ifindex = parent_ifindex;
	flow = lookup_flow_v6_in_bank(bank, &lookup_key);
	if (flow)
		*key = lookup_key;
	return flow;
}

static __always_inline struct flow_value_v6 *lookup_reply_flow_v6(struct flow_key_v6 *key, __u8 *bank)
{
	struct flow_value_v6 *flow;

	if (bank)
		*bank = FORWARD_TC_FLOW_BANK_ACTIVE;
	flow = lookup_reply_flow_v6_in_bank(FORWARD_TC_FLOW_BANK_ACTIVE, key);
	if (flow)
		return flow;
	if (!tc_flow_old_bank_enabled_v6())
		return 0;
	flow = lookup_reply_flow_v6_in_bank(FORWARD_TC_FLOW_BANK_OLD, key);
	if (flow && bank)
		*bank = FORWARD_TC_FLOW_BANK_OLD;
	return flow;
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
}

static __always_inline void build_front_flow_key_from_value(const struct flow_value_v4 *flow_value, __u8 proto, struct flow_key_v4 *key)
{
	key->ifindex = flow_value->in_ifindex;
	key->src_addr = flow_value->client_addr;
	key->dst_addr = flow_value->front_addr;
	key->src_port = flow_value->client_port;
	key->dst_port = flow_value->front_port;
	key->proto = proto;
}

static __always_inline void build_nat_port_key(__u32 ifindex, __u32 nat_addr, __u16 nat_port, __u8 proto, struct nat_port_key_v4 *key)
{
	key->ifindex = ifindex;
	key->nat_addr = nat_addr;
	key->nat_port = nat_port;
	key->proto = proto;
	key->pad = 0;
}

static __always_inline void build_front_flow_key_v6(struct __sk_buff *skb, const struct packet_ctx_v6 *ctx, struct flow_key_v6 *key)
{
	key->ifindex = skb->ifindex;
	copy_ipv6_addr(key->src_addr, ctx->src_addr);
	copy_ipv6_addr(key->dst_addr, ctx->dst_addr);
	key->src_port = ctx->src_port;
	key->dst_port = ctx->dst_port;
	key->proto = ctx->proto;
	key->pad[0] = 0;
	key->pad[1] = 0;
	key->pad[2] = 0;
}

static __always_inline void build_nat_port_key_v6(__u32 ifindex, const __u8 nat_addr[16], __u16 nat_port, __u8 proto, struct nat_port_key_v6 *key)
{
	key->ifindex = ifindex;
	copy_ipv6_addr(key->nat_addr, nat_addr);
	key->nat_port = nat_port;
	key->proto = proto;
	key->pad = 0;
}

static __always_inline __u32 fullnat_seed(const struct rule_value_v4 *rule, const struct packet_ctx *ctx)
{
	__u32 x = rule->rule_id;

	x ^= bpf_ntohl(ctx->src_addr) * 2654435761U;
	x ^= bpf_ntohl(ctx->dst_addr) * 2246822519U;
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

	x ^= bpf_ntohl(ctx->src_addr) * 2654435761U;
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

static __always_inline __u32 load_kernel_nat_config_flags(void)
{
	struct kernel_nat_config_value_v4 *cfg = lookup_kernel_nat_config();

	if (!cfg)
		return 0;
	return cfg->pad0;
}

#include "include/forward_nat_probe.h"

/* Returns 0, or the error of the insert. */
static __always_inline int try_reserve_nat_port(__u32 candidate, struct nat_port_key_v4 *nat_key, const struct nat_port_value_v4 *nat_value, __u16 *nat_port)
{
	int err;

	nat_key->nat_port = (__u16)candidate;
	err = update_nat_port_v4_in_bank(FORWARD_TC_FLOW_BANK_ACTIVE, nat_key, nat_value, BPF_NOEXIST);
	if (err == 0) {
		*nat_port = (__u16)candidate;
		bump_kernel_nat_occupancy();
	}
	return err;
}

/* Returns 0, or the error of the last port probed. */
static __always_inline int reserve_nat_port_window(const struct nat_probe_window_v4 *window, struct nat_port_key_v4 *nat_key, const struct nat_port_value_v4 *nat_value, __u16 *nat_port)
{
	int err = -1;
	int i;

#pragma clang loop unroll(full)
	for (i = 0; i < FORWARD_NAT_PORT_PROBE_WINDOW; i++) {
		__u32 candidate = window->port_min + ((window->start + ((__u32)i * window->stride)) % window->port_range);

		err = try_reserve_nat_port(candidate, nat_key, nat_value, nat_port);
		if (err == 0)
			return 0;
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
	__u32 round_seed;
	__u32 port_min = 0;
	__u32 port_range = 0;
	struct nat_probe_window_v4 window = {};
	int err;

	nat_key->ifindex = rule->out_ifindex;
	nat_key->nat_addr = rule->nat_addr;
	nat_key->proto = ctx->proto;
	nat_key->pad = 0;

	load_nat_port_window(&port_min, &port_range);
	if (port_range == 0)
		return -1;

	if ((__u32)ctx->src_port >= port_min && (__u32)ctx->src_port < (port_min + port_range)) {
		if (try_reserve_nat_port((__u32)ctx->src_port, nat_key, &nat_value, nat_port) == 0)
			return 0;
	}

	seed = mix_nat_probe_seed(fullcone_seed(rule, ctx) ^ ((__u32)ctx->src_port << 16) ^ ((__u32)rule->out_ifindex << 1));
	round_seed = seed;
	window.port_min = port_min;
	window.port_range = port_range;
	window.start = round_seed % port_range;
	window.stride = nat_probe_stride(round_seed ^ 0x9e3779b9U, port_range);
	err = reserve_nat_port_window(&window, nat_key, &nat_value, nat_port);
	if (err == 0)
		return 0;
	round_seed = mix_nat_probe_seed(round_seed ^ 0x9e3779b9U);

	if (FORWARD_NAT_PORT_PROBE_ROUNDS <= 1)
		goto failed;
	window.start = (round_seed + ((__u32)ctx->src_port << 1)) % port_range;
	window.stride = nat_probe_stride(round_seed ^ 0x85ebca6bU, port_range);
	err = reserve_nat_port_window(&window, nat_key, &nat_value, nat_port);
	if (err == 0)
		return 0;
	round_seed = mix_nat_probe_seed(round_seed ^ 0x23c2a438U);

	if (FORWARD_NAT_PORT_PROBE_ROUNDS <= 2)
		goto failed;
	window.start = (round_seed + ((__u32)ctx->dst_port << 1)) % port_range;
	window.stride = nat_probe_stride(round_seed ^ 0xc2b2ae35U, port_range);
	err = reserve_nat_port_window(&window, nat_key, &nat_value, nat_port);
	if (err == 0)
		return 0;

failed:
	count_map_alloc_fail(err);
	return -1;
}

/*
 * Probes upwards from window->start: shared reservations take ports in
 * turn. Returns 0, or the error of the last port probed.
 */
static __always_inline int reserve_nat_peer_window(const struct nat_probe_window_v4 *window, struct nat_peer_key_v4 *peer_key, const struct nat_peer_value *peer_value, const struct nat_port_value_v4 *shared, int old_bank)
{
	int err = -1;

#pragma clang loop unroll(full)
	for (int i = 0; i < FORWARD_NAT_PEER_PROBE_WINDOW; i++) {
		__u32 candidate = window->port_min + ((window->start + (__u32)i) % window->port_range);

		err = try_reserve_nat_peer(candidate, peer_key, peer_value, shared, old_bank);
		if (err == 0)
			return 0;
	}

	return err;
}

/*
 * Reserves a NAT port for a symmetric egress NAT flow or a full NAT port
 * forward, shared with the mappings of other peers: peer_addr and peer_port
 * name the flow's destination or backend. The client's own source port is
 * tried first when it lies in the window, then the port this flow took
 * before when its SYN comes again, then the ports from the cursor on
 * (forward_common.h), and last a port outside the window, the client's own
 * if it is free (reserve_nat_peer_outside). Fills peer_key with the
 * mapping.
 */
static __always_inline int reserve_nat_peer(struct __sk_buff *skb, const struct rule_value_v4 *rule, const struct packet_ctx *ctx, __u32 peer_addr, __u16 peer_port, struct nat_peer_key_v4 *peer_key, __u16 *nat_port, __u64 session_id)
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
	struct nat_probe_window_v4 window = {};
	__u32 port_min = 0;
	__u32 port_range = 0;
	__u32 start;
	__u64 *cursor;
	__u32 retry_key;
	__u16 retry_port;
	__u64 now;
	int old_bank = FORWARD_NAT_OLD_BANK_ENABLED_V4();
	int err;

	build_nat_port_key(rule->out_ifindex, rule->nat_addr, 0, ctx->proto, &peer_key->port);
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
	window.port_min = port_min;
	window.port_range = port_range;
	start = nat_port_cursor_start(cursor, port_range);
	window.start = start;
	err = reserve_nat_peer_window(&window, peer_key, &peer_value, &shared, old_bank);
	if (err == 0)
		goto advance;
#if FORWARD_NAT_PEER_PROBE_ROUNDS > 1
	window.start = (window.start + FORWARD_NAT_PEER_PROBE_WINDOW) % port_range;
	err = reserve_nat_peer_window(&window, peer_key, &peer_value, &shared, old_bank);
	if (err == 0)
		goto advance;
#endif
#if FORWARD_NAT_PEER_PROBE_ROUNDS > 2
	window.start = (window.start + FORWARD_NAT_PEER_PROBE_WINDOW) % port_range;
	err = reserve_nat_peer_window(&window, peer_key, &peer_value, &shared, old_bank);
	if (err == 0)
		goto advance;
#endif
	if (reserve_nat_peer_outside(skb, (__u32)ctx->src_port, mix_nat_probe_seed(retry_key ^ ((__u32)ctx->src_port << 16)), port_min, port_range, peer_key, &peer_value, &shared, old_bank) == 0)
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

static __always_inline int reserve_nat_peer_window_v6(const struct nat_probe_window_v4 *window, struct nat_peer_key_v6 *peer_key, const struct nat_peer_value *peer_value, const struct nat_port_value_v6 *shared, int old_bank)
{
	int err = -1;

#pragma clang loop unroll(full)
	for (int i = 0; i < FORWARD_NAT_PORT_PROBE_WINDOW; i++) {
		__u32 candidate = window->port_min + ((window->start + (__u32)i) % window->port_range);

		err = try_reserve_nat_peer_v6(candidate, peer_key, peer_value, shared, old_bank);
		if (err == 0)
			return 0;
	}

	return err;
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
	struct nat_probe_window_v4 window = {};
	__u32 port_min = 0;
	__u32 port_range = 0;
	__u32 start;
	__u64 *cursor;
	__u32 retry_key;
	__u16 retry_port;
	__u64 now;
	int old_bank = FORWARD_NAT_OLD_BANK_ENABLED_V6();
	int err;

	build_nat_port_key_v6(rule->out_ifindex, rule->nat_addr, 0, ctx->proto, &peer_key->port);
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
	window.port_min = port_min;
	window.port_range = port_range;
	start = nat_port_cursor_start(cursor, port_range);
	window.start = start;
	err = reserve_nat_peer_window_v6(&window, peer_key, &peer_value, &shared, old_bank);
	if (err == 0)
		goto advance;
#if FORWARD_NAT_PEER_PROBE_ROUNDS > 1
	window.start = (window.start + FORWARD_NAT_PORT_PROBE_WINDOW) % port_range;
	err = reserve_nat_peer_window_v6(&window, peer_key, &peer_value, &shared, old_bank);
	if (err == 0)
		goto advance;
#endif
#if FORWARD_NAT_PEER_PROBE_ROUNDS > 2
	window.start = (window.start + FORWARD_NAT_PORT_PROBE_WINDOW) % port_range;
	err = reserve_nat_peer_window_v6(&window, peer_key, &peer_value, &shared, old_bank);
	if (err == 0)
		goto advance;
#endif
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

/*
 * The NAT port owner helpers are inlined so that the programs make no
 * BPF-to-BPF call. Before Linux 6.x the verifier's precision tracking gives up
 * at a call boundary and marks every scalar of the path precise, which defeats
 * state pruning: on Ubuntu 22.04's 5.15.0-25 kernel, each NAT port probe then
 * walks the rest of the program again, and forward_ingress_v4_egress_nat
 * exceeds the 1M-instruction limit. Do not add noinline subprograms to the
 * forwarding paths.
 */
static __always_inline void ensure_nat_port_owner_v4(__u8 bank, const struct nat_port_key_v4 *key, __u32 rule_id, __u64 session_id)
{
	struct nat_port_value_v4 value = {
		.rule_id = rule_id,
		.session_id = session_id,
	};

	if (update_nat_port_v4_in_bank(bank, key, &value, BPF_NOEXIST) == 0)
		bump_kernel_nat_occupancy();
}

/*
 * The core and plugin-continue programs serve IPv6 too. Clang before 17 once
 * kept this a call: inlined into IPv6 pipelines that carried two copies of
 * the IPv6 core, it pushed them past the 16-bit jump range of newer kernels.
 * Those pipelines now inline the core once (dispatch_forward_pipeline_v6).
 */
static __always_inline void ensure_nat_port_owner_v6(__u8 bank, const struct nat_port_key_v6 *key, __u32 rule_id, __u64 session_id)
{
	struct nat_port_value_v6 value = {
		.rule_id = rule_id,
		.session_id = session_id,
	};

	if (update_nat_port_v6_in_bank(bank, key, &value, BPF_NOEXIST) == 0)
		bump_kernel_nat_occupancy();
}

/*
 * Re-asserts the NAT reservation of an existing flow, which user space may
 * have pruned or a hot restart left behind: key names the flow's mapping
 * (build_nat_peer_key_from_reply). A flow on a shared port gets its peer
 * entry back, and the port's shared class if user space reclaimed it in the
 * meantime; a class that exists, exclusive or draining, stays as it is.
 */
static __always_inline void ensure_flow_nat_owner_v4(__u8 bank, const struct nat_peer_key_v4 *key, __u16 flow_flags, __u32 rule_id, __u64 session_id)
{
	if ((flow_flags & FORWARD_FLOW_FLAG_NAT_PEER) != 0)
		ensure_nat_peer_owner_v4(bank, key, rule_id, session_id);
	else
		ensure_nat_port_owner_v4(bank, &key->port, rule_id, session_id);
}

static __always_inline void ensure_flow_nat_owner_v6(__u8 bank, const struct nat_peer_key_v6 *key, __u16 flow_flags, __u32 rule_id, __u64 session_id)
{
	if ((flow_flags & FORWARD_FLOW_FLAG_NAT_PEER) != 0)
		ensure_nat_peer_owner_v6(bank, key, rule_id, session_id);
	else
		ensure_nat_port_owner_v6(bank, &key->port, rule_id, session_id);
}

/*
 * Whether an existing flow's NAT reservation is in place: the peer entry and
 * the port's class of a flow on a shared port, or its exclusive port. The
 * full NAT paths re-assert the reservation on every packet they take, not
 * only when an entry changes, so they ask this first: lookups take no lock
 * and the JIT inlines them, where the inserts would take each entry's bucket
 * lock only to fail.
 */
static __always_inline int flow_nat_owner_present_v4(__u8 bank, const struct nat_peer_key_v4 *key, __u16 flow_flags)
{
	if ((flow_flags & FORWARD_FLOW_FLAG_NAT_PEER) != 0 && !lookup_nat_peer_v4_in_bank(bank, key))
		return 0;
	return lookup_nat_port_v4_in_bank(bank, &key->port) != 0;
}

static __always_inline int flow_nat_owner_present_v6(__u8 bank, const struct nat_peer_key_v6 *key, __u16 flow_flags)
{
	if ((flow_flags & FORWARD_FLOW_FLAG_NAT_PEER) != 0 && !lookup_nat_peer_v6_in_bank(bank, key))
		return 0;
	return lookup_nat_port_v6_in_bank(bank, &key->port) != 0;
}

/*
 * Releases a flow's NAT reservation: the mapping of a flow on a shared port,
 * whose class stays until user space reclaims it, or the exclusive port.
 */
static __always_inline void release_flow_nat_v4(__u8 bank, const struct flow_key_v4 *reply_key, const struct flow_value_v4 *reply_value, union flow_nat_key_v4 *key)
{
	if ((reply_value->flags & FORWARD_FLOW_FLAG_NAT_PEER) != 0) {
		release_nat_peer_v4(bank, reply_key, reply_value->session_id, &key->peer);
		return;
	}
	build_nat_port_key(reply_key->ifindex, reply_value->nat_addr, reply_value->nat_port, reply_key->proto, &key->nat);
	if (delete_nat_port_v4_session_in_bank(bank, &key->nat, reply_value->session_id) == 0)
		drop_kernel_nat_occupancy();
}

static __always_inline void release_flow_nat_v6(__u8 bank, const struct flow_key_v6 *reply_key, const struct flow_value_v6 *reply_value, union flow_nat_key_v6 *key)
{
	if ((reply_value->flags & FORWARD_FLOW_FLAG_NAT_PEER) != 0) {
		release_nat_peer_v6(bank, reply_key, reply_value->session_id, &key->peer);
		return;
	}
	build_nat_port_key_v6(reply_key->ifindex, reply_value->nat_addr, reply_value->nat_port, reply_key->proto, &key->nat);
	if (delete_nat_port_v6_session_in_bank(bank, &key->nat, reply_value->session_id) == 0)
		drop_kernel_nat_occupancy();
}

static __always_inline void delete_fullnat_state(__u8 flow_bank, const struct flow_key_v4 *reply_key, const struct flow_value_v4 *reply_value, __u8 proto)
{
	union flow_nat_key_v4 key = {};
	int reply_deleted;

	if (!reply_key || !reply_value)
		return;
	if (is_full_cone_flow(reply_value)) {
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
		else
			drop_rule_datagram_nat(reply_value->rule_id, proto);
	}
	release_flow_nat_v4(flow_bank, reply_key, reply_value, &key);
}

static __always_inline void delete_fullnat_state_v6(__u8 flow_bank, const struct flow_key_v6 *reply_key, const struct flow_value_v6 *reply_value, __u8 proto)
{
	union flow_nat_key_v6 key = {};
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
		else
			drop_rule_datagram_nat(reply_value->rule_id, proto);
	}
	release_flow_nat_v6(flow_bank, reply_key, reply_value, &key);
}

static __always_inline void init_fullnat_front_value(struct flow_value_v4 *front_value, const struct rule_value_v4 *rule, const struct packet_ctx *ctx, __u32 in_ifindex, __u16 nat_port, __u64 session_id)
{
	front_value->rule_id = rule->rule_id;
	front_value->front_addr = bpf_ntohl(ctx->dst_addr);
	front_value->client_addr = bpf_ntohl(ctx->src_addr);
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
	front_value->rule_revision = rule->revision;
	front_value->session_id = session_id;
}

static __always_inline int is_fullnat_front_flow_v6(const struct flow_value_v6 *flow)
{
	if (!flow)
		return 0;
	if ((flow->flags & FORWARD_FLOW_FLAG_FULL_NAT) == 0)
		return 0;
	if ((flow->flags & FORWARD_FLOW_FLAG_FRONT_ENTRY) == 0)
		return 0;
	if (ipv6_addr_is_zero(flow->nat_addr) || flow->nat_port == 0)
		return 0;
	return 1;
}

static __always_inline int is_fullnat_reply_flow_v6(const struct flow_value_v6 *flow)
{
	if (!flow)
		return 0;
	if ((flow->flags & FORWARD_FLOW_FLAG_FULL_NAT) == 0)
		return 0;
	if ((flow->flags & FORWARD_FLOW_FLAG_FRONT_ENTRY) != 0)
		return 0;
	if (ipv6_addr_is_zero(flow->nat_addr) || flow->nat_port == 0)
		return 0;
	return 1;
}

static __always_inline int handle_transparent_forward(struct __sk_buff *skb, const struct packet_ctx *ctx, const struct rule_value_v4 *rule)
{
	struct flow_key_v4 *flow_key = lookup_scratch_flow_key_v4();
	struct flow_value_v4 *flow_value = lookup_scratch_flow_v4();
	/* A checked copy of existing_flow; see copy_flow_v4. */
	struct flow_value_v4 *existing = lookup_scratch_flow_aux_v4();
	struct flow_value_v4 *existing_flow;
	struct flow_key_v4 close_key = {};
	__u64 now = 0;
	__u8 update_flow = 0;
	__u8 new_session = 0;
	__u8 count_udp_now = 0;
	__u8 replace_flow = 0;
	__u8 other_connection = 0;
	int close_complete = 0;
	__u64 close_session_id = 0;
	__u32 close_rule_id = 0;
	__u16 close_flags = 0;
	__u8 flow_bank = FORWARD_TC_FLOW_BANK_ACTIVE;
	__u32 nat_cfg_flags = load_kernel_nat_config_flags();
	__u32 direct_out_ifindex;
	__u32 flow_out_ifindex;

	if (local_dst_mac_mismatch(skb, ctx->rule_wildcard_addr))
		return TC_ACT_OK;
	if (!flow_key || !flow_value || !existing)
		return TC_ACT_SHOT;
	__builtin_memset(flow_key, 0, sizeof(*flow_key));
	__builtin_memset(flow_value, 0, sizeof(*flow_value));

	direct_out_ifindex = rule->out_ifindex;
	flow_out_ifindex = resolve_parent_ifindex(direct_out_ifindex);
	flow_key->ifindex = flow_out_ifindex;
	flow_key->src_addr = rule->backend_addr;
	flow_key->dst_addr = bpf_ntohl(ctx->src_addr);
	flow_key->src_port = rule->backend_port;
	flow_key->dst_port = ctx->src_port;
	flow_key->proto = ctx->proto;

	existing_flow = lookup_flow_v4_copy_active_or_old(flow_key, &flow_bank, existing);
	if (!existing_flow && flow_out_ifindex != direct_out_ifindex) {
		flow_key->ifindex = direct_out_ifindex;
		existing_flow = lookup_flow_v4_copy_active_or_old(flow_key, &flow_bank, existing);
		if (!existing_flow)
			flow_key->ifindex = flow_out_ifindex;
	}
	/*
	 * Another connection of this client to the backend, by another address or
	 * port of the host. The backend takes both for the same one, so only one
	 * of them can have the flow: the old one while it is in use, then the new
	 * one. A SYN for a flow in use passes on, and the backend answers it.
	 */
	if (existing_flow && !transparent_flow_matches_rule_v4(existing, rule, ctx, skb)) {
		if (ctx->proto == IPPROTO_TCP) {
			if (!is_initial_tcp_syn(ctx))
				return TC_ACT_SHOT;
			replace_flow = (__u8)tcp_flow_yields(existing->flags, existing->last_seen_ns, bpf_ktime_get_ns());
			other_connection = !replace_flow;
		} else {
			replace_flow = 1;
		}
	}
	if (replace_flow) {
		__u64 stale_session_id = existing->session_id;
		__u32 stale_rule_id = existing->rule_id;
		__u16 stale_flags = existing->flags;

		if (delete_flow_v4_session_in_bank(flow_bank, flow_key, stale_session_id) < 0)
			return TC_ACT_SHOT;
		drop_kernel_flow_occupancy();
		if ((stale_flags & FORWARD_FLOW_FLAG_COUNTED) != 0) {
			if (is_datagram_proto(ctx->proto))
				drop_rule_datagram_nat(stale_rule_id, ctx->proto);
			else
				drop_rule_tcp_active(stale_rule_id);
		}
		existing_flow = 0;
		flow_bank = FORWARD_TC_FLOW_BANK_ACTIVE;
	}
	if (!existing_flow) {
		if (ctx->proto == IPPROTO_TCP && !is_initial_tcp_syn(ctx))
			return TC_ACT_SHOT;
		now = bpf_ktime_get_ns();
		flow_value->rule_id = rule->rule_id;
		flow_value->rule_revision = rule->revision;
		flow_value->session_id = new_flow_session_id();
		flow_value->front_addr = bpf_ntohl(ctx->dst_addr);
		flow_value->front_port = ctx->dst_port;
		flow_value->client_addr = flow_key->dst_addr;
		flow_value->client_port = flow_key->dst_port;
		flow_value->in_ifindex = skb->ifindex;
		if (FORWARD_RULE_TRAFFIC_ENABLED(rule))
			flow_value->flags |= FORWARD_FLOW_FLAG_TRAFFIC_STATS;
		if (is_datagram_proto(ctx->proto)) {
			flow_value->flags |= FORWARD_FLOW_FLAG_COUNTED;
			count_udp_now = 1;
		}
		if (ctx->closing) {
			flow_value->flags |= FORWARD_FLOW_FLAG_FRONT_CLOSING;
			flow_value->front_close_seen_ns = now;
		}
		flow_value->last_seen_ns = now;
		update_flow = 1;
		new_session = 1;
	} else if (is_datagram_proto(ctx->proto)) {
		now = bpf_ktime_get_ns();
		if (forward_flow_idle_expired(now, existing->last_seen_ns, FORWARD_DATAGRAM_FLOW_IDLE_NS(ctx->proto))) {
			flow_value->rule_id = rule->rule_id;
			flow_value->rule_revision = rule->revision;
			flow_value->session_id = new_flow_session_id();
			flow_value->front_addr = bpf_ntohl(ctx->dst_addr);
			flow_value->front_port = ctx->dst_port;
			flow_value->client_addr = flow_key->dst_addr;
			flow_value->client_port = flow_key->dst_port;
			flow_value->in_ifindex = skb->ifindex;
			if (FORWARD_FLOW_TRAFFIC_ENABLED(existing) || FORWARD_RULE_TRAFFIC_ENABLED(rule))
				flow_value->flags |= FORWARD_FLOW_FLAG_TRAFFIC_STATS;
			if ((existing->flags & FORWARD_FLOW_FLAG_COUNTED) != 0) {
				flow_value->flags |= FORWARD_FLOW_FLAG_COUNTED;
			} else {
				flow_value->flags |= FORWARD_FLOW_FLAG_COUNTED;
				count_udp_now = 1;
			}
			flow_value->last_seen_ns = now;
			update_flow = 1;
			new_session = 1;
		} else if ((now - existing->last_seen_ns) >= FORWARD_UDP_FLOW_REFRESH_NS) {
			*flow_value = *existing;
			flow_value->last_seen_ns = now;
			update_flow = 1;
		}
	} else {
		now = bpf_ktime_get_ns();
		if ((other_connection || tcp_packet_is_rst(ctx->proto, ctx->tcp_flags)) && (existing->flags & FORWARD_FLOW_FLAG_REPLY_SEEN) != 0) {
			*flow_value = *existing;
			update_flow = (__u8)mark_tcp_flow_reset_v4(flow_value, flow_value, FORWARD_FLOW_FLAG_FRONT_CLOSING, now);
		} else if (tcp_flow_reopened(existing->flags, ctx->tcp_flags)) {
			*flow_value = *existing;
			reopen_tcp_flow_v4(flow_value, now);
			update_flow = 1;
		} else if (tcp_packet_is_rst(ctx->proto, ctx->tcp_flags)) {
			close_key = *flow_key;
			close_session_id = existing->session_id;
			close_rule_id = existing->rule_id;
			close_flags = existing->flags;
			close_complete = 1;
		} else if (tcp_packet_has_fin(ctx->proto, ctx->tcp_flags)) {
			*flow_value = *existing;
			mark_tcp_flow_closing_v4(flow_value, FORWARD_FLOW_FLAG_FRONT_CLOSING, now);
			update_flow = 1;
		} else if (tcp_flow_close_complete(existing->flags, ctx->proto, ctx->tcp_flags)) {
			close_key = *flow_key;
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
		if (existing_flow) {
			/* An expired datagram flow is renewed under a new session. */
			if (flow_v4_session(existing_flow) == existing->session_id)
				*existing_flow = *flow_value;
		} else if (update_flow_v4_in_bank(FORWARD_TC_FLOW_BANK_ACTIVE, flow_key, flow_value, BPF_ANY) < 0) {
			return TC_ACT_SHOT;
		}
		if (new_session)
			bump_kernel_flow_occupancy();
	}
	if (new_session)
		bump_rule_total_conns(rule->rule_id);
	if (count_udp_now)
		bump_rule_datagram_nat(rule->rule_id, ctx->proto);
	if (FORWARD_RULE_TRAFFIC_ENABLED(rule))
		add_rule_traffic_bytes(rule->rule_id, FORWARD_GET_PAYLOAD_LEN(ctx), 0);
	if (!other_connection)
		update_reply_l2_cache_v4(skb, flow_key, nat_cfg_flags);

	if (rewrite_l4_dnat(skb, ctx, rule->backend_addr, rule->backend_port) < 0)
		return TC_ACT_SHOT;

	if ((rule->flags & (FORWARD_RULE_FLAG_BRIDGE_L2 | FORWARD_RULE_FLAG_PREPARED_L2)) != 0) {
		int action = redirect_prepared_l2_ifindex(skb, rule);

		if (close_complete && action == TC_ACT_REDIRECT &&
			delete_flow_v4_session_in_bank(flow_bank, &close_key, close_session_id) == 0) {
			drop_kernel_flow_occupancy();
			if ((close_flags & FORWARD_FLOW_FLAG_COUNTED) != 0)
				drop_rule_tcp_active(close_rule_id);
		}
		return action;
	}
	flow_key->ifindex = rule->out_ifindex;
	flow_key->src_addr = bpf_ntohl(ctx->src_addr);
	flow_key->dst_addr = rule->backend_addr;
	flow_key->src_port = ctx->src_port;
	flow_key->dst_port = rule->backend_port;
	/* Where a redirect_target_v4 names the terminal of a fragment: none. */
	flow_key->proto = 0;
	{
		/* These packets have no fast-path record: see TC_REDIRECT_BRIDGE_PORT. */
		int action = redirect_ifindex_l2(skb, ctx, (const struct redirect_target_v4 *)flow_key, nat_cfg_flags, TC_REDIRECT_BRIDGE_PORT | TC_REDIRECT_CONFIRM);

		if (close_complete && action == TC_ACT_REDIRECT &&
			delete_flow_v4_session_in_bank(flow_bank, &close_key, close_session_id) == 0) {
			drop_kernel_flow_occupancy();
			if ((close_flags & FORWARD_FLOW_FLAG_COUNTED) != 0)
				drop_rule_tcp_active(close_rule_id);
		}
		return action;
	}
}

static __always_inline void remember_flow_fast_v4(struct __sk_buff *skb, const struct packet_ctx *ctx, struct flow_value_v4 *live, __u64 session_id, const struct tc_l2_value_v4 *l2, __u32 dst_addr, __u16 dst_port);
static __always_inline int flow_fast_current_v4(const struct flow_value_v4 *flow);
static __always_inline int flow_within_fast_path_window(const struct flow_value_v4 *flow, __u64 now);
static __always_inline int tcp_packet_changes_state(const struct packet_ctx *ctx);

/*
 * l2, if set, is the next hop the FIB resolved for this flow within its
 * fast-path window (fullnat_forward_fast_hop_v4); otherwise the FIB is asked
 * and its answer kept in tc_l2_cache_v4 for the rest of the window.
 */
static __always_inline int redirect_fullnat_forward(struct __sk_buff *skb, const struct packet_ctx *ctx, const struct rule_value_v4 *rule, const struct flow_value_v4 *front_value, const struct tc_l2_value_v4 *l2)
{
	struct redirect_target_v4 redirect = {
		.ifindex = rule->out_ifindex,
		.src_addr = front_value->nat_addr,
		.dst_addr = rule->backend_addr,
		.src_port = front_value->nat_port,
		.dst_port = rule->backend_port,
	};

	if (rewrite_l4_snat(skb, ctx, front_value->nat_addr, front_value->nat_port) < 0) {
		return TC_ACT_SHOT;
	}
	if (rewrite_l4_dnat(skb, ctx, rule->backend_addr, rule->backend_port) < 0) {
		return TC_ACT_SHOT;
	}
	if (l2)
		return redirect_tc_l2_v4(skb, l2);
	if ((rule->flags & (FORWARD_RULE_FLAG_BRIDGE_L2 | FORWARD_RULE_FLAG_PREPARED_L2)) != 0)
		return redirect_prepared_l2_ifindex(skb, rule);
	return redirect_ifindex_l2(skb, ctx, &redirect, load_kernel_nat_config_flags(), 1);
}

/*
 * The next hop a port forward's rule names itself (BRIDGE_L2: the member port
 * its bridge learned for the backend; PREPARED_L2), for the flow cache's
 * record. The core sends such packets whatever their length
 * (redirect_prepared_l2_ifindex), so the record takes any length too.
 */
static __always_inline const struct tc_l2_value_v4 *port_forward_rule_hop(__u32 out_ifindex, const __u8 *dst_mac, const __u8 *src_mac)
{
	struct tc_scratch_keys *keys = lookup_scratch_keys();

	if (!keys || !out_ifindex)
		return 0;
	__builtin_memcpy(keys->rule_hop.dmac, dst_mac, ETH_ALEN);
	__builtin_memcpy(keys->rule_hop.smac, src_mac, ETH_ALEN);
	keys->rule_hop.out_ifindex = out_ifindex;
	keys->rule_hop.max_len = 0xffff;
	return &keys->rule_hop;
}

/*
 * A port forward's full-NAT packet inside its front entry's fast-path window
 * (the window's first packet looked the next hop up): the next hop the FIB
 * resolved, if the packet fits it, and the flow cache's record of it in the
 * front entry, with the backend the dispatcher translates to. A rule that
 * names its next hop is recorded with that one. Packets that change TCP state
 * and first fragments take the full path. front is a checked copy of the
 * entry under front_key.
 */
static __always_inline const struct tc_l2_value_v4 *fullnat_forward_fast_hop_v4(struct __sk_buff *skb, const struct packet_ctx *ctx, const struct rule_value_v4 *rule, const struct flow_value_v4 *front, __u8 bank, const struct flow_key_v4 *front_key)
{
	const struct tc_l2_value_v4 *l2;

	if (tcp_packet_changes_state(ctx) || (ctx->ip_flags & FORWARD_IP_FLAG_FIRST_FRAGMENT) != 0)
		return 0;
	if (prefer_redirect_neigh_fast(load_kernel_nat_config_flags()))
		return 0;
	if ((rule->flags & (FORWARD_RULE_FLAG_BRIDGE_L2 | FORWARD_RULE_FLAG_PREPARED_L2)) != 0)
		l2 = port_forward_rule_hop(rule->out_ifindex, rule->dst_mac, rule->src_mac);
	else
		l2 = lookup_tc_l2_v4(skb, ctx, rule->out_ifindex, front->nat_addr, rule->backend_addr);
	/*
	 * lookup_tc_l2_v4 returns 0 on several paths; clang 14 then tests one
	 * register and reads l2 from a spilled copy the old verifiers take for
	 * 0. The asm keeps the test and the reads on the same value.
	 */
	asm volatile("" : "+r"(l2));
	if (!l2)
		return 0;
	if (bank == FORWARD_TC_FLOW_BANK_ACTIVE && (!flow_fast_current_v4(front) || l2->max_len > front->fast.max_len))
		remember_flow_fast_v4(skb, ctx, lookup_flow_v4_in_bank(FORWARD_TC_FLOW_BANK_ACTIVE, front_key),
			front->session_id, l2, rule->backend_addr, rule->backend_port);
	return l2;
}

static __always_inline int handle_fullnat_forward_existing(struct __sk_buff *skb, const struct packet_ctx *ctx, const struct rule_value_v4 *rule, struct flow_value_v4 *existing_front, __u8 flow_bank)
{
	struct flow_key_v4 front_key = {};
	struct flow_key_v4 reply_key = {};
	struct nat_peer_key_v4 nat_key = {};
	struct flow_value_v4 *front_value = lookup_scratch_flow_v4();
	struct flow_value_v4 *reply_value = lookup_scratch_flow_aux_v4();
	struct flow_value_v4 *reply_flow = 0;
	const struct tc_l2_value_v4 *l2 = 0;
	__u64 now = bpf_ktime_get_ns();
	__u8 created_reply = 0;
	__u8 update_front = 0;
	__u8 update_reply = 0;
	__u8 touch_front = 0;
	__u8 count_udp_now = 0;
	__u8 bank = flow_bank & FORWARD_TC_FLOW_BANK_MASK;
	int front_live = (flow_bank & FORWARD_TC_FLOW_BANK_DISPATCH_SNAPSHOT) == 0;
	int close_complete = 0;

	if (!front_value || !reply_value || !existing_front)
		return TC_ACT_SHOT;
	build_front_flow_key(skb, ctx, &front_key);
	/* A dispatch snapshot was checked when it was taken. */
	if (!front_live)
		*front_value = *existing_front;
	else if (copy_flow_v4(existing_front, &front_key, front_value) < 0)
		return TC_ACT_SHOT;
	if (!flow_matches_rule_v4(front_value, rule)) {
		if (delete_flow_v4_session_in_bank(bank, &front_key, front_value->session_id) == 0)
			drop_kernel_flow_occupancy();
		return TC_ACT_SHOT;
	}
	__builtin_memset(reply_value, 0, sizeof(*reply_value));
	if (front_value->nat_addr == 0)
		front_value->nat_addr = rule->nat_addr;
	build_front_flow_key_from_value(front_value, ctx->proto, &front_key);

	build_reply_flow_key_from_front(rule, front_value, ctx->proto, &reply_key);
	reply_flow = lookup_flow_v4_in_bank(bank, &reply_key);
	if (copy_flow_v4_session(reply_flow, front_value->session_id, reply_value) == 0 && is_fullnat_reply_flow(reply_value)) {
		/* reply_value holds the flow's reply entry. */
	} else {
		init_fullnat_reply_value(reply_value, front_value, now);
		if (is_datagram_proto(ctx->proto)) {
			reply_value->flags |= FORWARD_FLOW_FLAG_COUNTED;
			count_udp_now = 1;
		}
		if (update_flow_v4_in_bank(bank, &reply_key, reply_value, BPF_NOEXIST) < 0)
			return TC_ACT_SHOT;
		created_reply = 1;
		bump_kernel_flow_occupancy();
	}

	build_nat_peer_key_from_reply(&reply_key, &nat_key);
	if (!flow_nat_owner_present_v4(bank, &nat_key, front_value->flags))
		ensure_flow_nat_owner_v4(bank, &nat_key, front_value->flags, rule->rule_id, front_value->session_id);

	if (is_datagram_proto(ctx->proto)) {
		if (front_value->last_seen_ns == 0 || now < front_value->last_seen_ns || (now - front_value->last_seen_ns) >= FORWARD_UDP_FLOW_REFRESH_NS) {
			front_value->last_seen_ns = now;
			update_front = 1;
		}
		if (!created_reply && (reply_value->last_seen_ns == 0 || now < reply_value->last_seen_ns || (now - reply_value->last_seen_ns) >= FORWARD_UDP_FLOW_REFRESH_NS)) {
			reply_value->last_seen_ns = now;
			update_reply = 1;
		}
	} else {
		int close_action = update_port_forward_close_v4(front_value, reply_value, ctx->proto, ctx->tcp_flags, now);

		if (close_action == FORWARD_TCP_CLOSE_UPDATE) {
			update_front = 1;
			update_reply = 1;
		} else if (close_action == FORWARD_TCP_CLOSE_DELETE) {
			close_complete = 1;
		} else {
			if (front_value->last_seen_ns == 0 || now < front_value->last_seen_ns || (now - front_value->last_seen_ns) >= FORWARD_TCP_FLOW_REFRESH_NS) {
				front_value->last_seen_ns = now;
				update_front = 1;
			} else if ((now - front_value->last_seen_ns) >= FORWARD_TC_FAST_PATH_WINDOW_NS) {
				/* Reopens the fast-path window now that the pair was checked. */
				touch_front = 1;
			}
			if (!created_reply && (reply_value->last_seen_ns == 0 || now < reply_value->last_seen_ns || (now - reply_value->last_seen_ns) >= FORWARD_TCP_FLOW_REFRESH_NS)) {
				reply_value->last_seen_ns = now;
				update_reply = 1;
			}
		}
	}

	if (update_front || created_reply) {
		if (front_live && !created_reply) {
			write_flow_v4(existing_front, front_value);
		} else if (store_flow_v4_in_bank(bank, &front_key, front_value) < 0) {
			if (created_reply) {
				if (delete_flow_v4_session_in_bank(bank, &reply_key, reply_value->session_id) == 0)
					drop_kernel_flow_occupancy();
			}
			return TC_ACT_SHOT;
		}
	} else if (touch_front) {
		touch_flow_v4(front_live ? existing_front : lookup_flow_v4_in_bank(bank, &front_key), front_value->session_id, now);
	} else if (!close_complete && flow_within_fast_path_window(front_value, now)) {
		l2 = fullnat_forward_fast_hop_v4(skb, ctx, rule, front_value, bank, &front_key);
	}
	if (update_reply) {
		if (!created_reply) {
			write_flow_v4(reply_flow, reply_value);
		} else if (store_flow_v4_in_bank(bank, &reply_key, reply_value) < 0) {
			return TC_ACT_SHOT;
		}
	}
	if (count_udp_now)
		bump_rule_datagram_nat(rule->rule_id, ctx->proto);
	if (FORWARD_RULE_TRAFFIC_ENABLED(rule))
		add_rule_traffic_bytes(rule->rule_id, FORWARD_GET_PAYLOAD_LEN(ctx), 0);
	update_reply_l2_cache_v4(skb, &reply_key, load_kernel_nat_config_flags());
	{
		int action = redirect_fullnat_forward(skb, ctx, rule, front_value, l2);

		if (close_complete && action == TC_ACT_REDIRECT)
			delete_fullnat_state(bank, &reply_key, reply_value, ctx->proto);
		return action;
	}
}

static __always_inline int handle_fullnat_forward_new(struct __sk_buff *skb, const struct packet_ctx *ctx, const struct rule_value_v4 *rule, const struct flow_key_v4 *front_key)
{
	struct flow_key_v4 front_key_local = {};
	struct flow_key_v4 reply_key = {};
	struct nat_peer_key_v4 nat_key = {};
	struct flow_value_v4 *front_value = lookup_scratch_flow_v4();
	struct flow_value_v4 *reply_value = lookup_scratch_flow_aux_v4();
	struct flow_value_v4 *front_flow;
	__u64 now = bpf_ktime_get_ns();
	__u64 session_id = new_flow_session_id();
	__u16 nat_port = 0;
	__u8 created_front = 0;
	__u8 count_udp_now = 0;
	__u8 flow_bank = FORWARD_TC_FLOW_BANK_ACTIVE;

	if (!front_value || !reply_value || !front_key)
		return TC_ACT_SHOT;
	if (ctx->proto == IPPROTO_TCP && !is_initial_tcp_syn(ctx))
		return TC_ACT_SHOT;
	front_key_local = *front_key;
	__builtin_memset(front_value, 0, sizeof(*front_value));
	__builtin_memset(reply_value, 0, sizeof(*reply_value));

	if (reserve_nat_peer(skb, rule, ctx, rule->backend_addr, rule->backend_port, &nat_key, &nat_port, session_id) < 0) {
		return TC_ACT_SHOT;
	}

	init_fullnat_front_value(front_value, rule, ctx, skb->ifindex, nat_port, session_id);
	front_value->flags |= FORWARD_FLOW_FLAG_NAT_PEER;
	if (FORWARD_RULE_TRAFFIC_ENABLED(rule))
		front_value->flags |= FORWARD_FLOW_FLAG_TRAFFIC_STATS;
	if (ctx->closing) {
		front_value->flags |= FORWARD_FLOW_FLAG_FRONT_CLOSING;
		front_value->front_close_seen_ns = now;
	}
	front_value->last_seen_ns = now;
	if (update_flow_v4_in_bank(FORWARD_TC_FLOW_BANK_ACTIVE, &front_key_local, front_value, BPF_NOEXIST) < 0) {
		if (delete_nat_peer_v4_session_in_bank(FORWARD_TC_FLOW_BANK_ACTIVE, &nat_key, session_id) == 0)
			drop_kernel_nat_occupancy();

		front_flow = lookup_flow_v4_copy_active_or_old(&front_key_local, &flow_bank, front_value);
		if (!front_flow || !is_fullnat_front_flow(front_value))
			return TC_ACT_SHOT;
		return handle_fullnat_forward_existing(skb, ctx, rule, front_flow, flow_bank);
	}
	created_front = 1;
	bump_kernel_flow_occupancy();

	build_reply_flow_key_from_front(rule, front_value, ctx->proto, &reply_key);
	init_fullnat_reply_value(reply_value, front_value, now);
	if (is_datagram_proto(ctx->proto)) {
		reply_value->flags |= FORWARD_FLOW_FLAG_COUNTED;
		count_udp_now = 1;
	}
	if (update_flow_v4_in_bank(FORWARD_TC_FLOW_BANK_ACTIVE, &reply_key, reply_value, BPF_NOEXIST) < 0) {
		if (created_front) {
			if (delete_flow_v4_session_in_bank(FORWARD_TC_FLOW_BANK_ACTIVE, &front_key_local, session_id) == 0)
				drop_kernel_flow_occupancy();
		}
		if (delete_nat_peer_v4_session_in_bank(FORWARD_TC_FLOW_BANK_ACTIVE, &nat_key, session_id) == 0)
			drop_kernel_nat_occupancy();
		return TC_ACT_SHOT;
	}
	bump_kernel_flow_occupancy();
	bump_rule_total_conns(rule->rule_id);
	if (count_udp_now)
		bump_rule_datagram_nat(rule->rule_id, ctx->proto);
	if (FORWARD_RULE_TRAFFIC_ENABLED(rule))
		add_rule_traffic_bytes(rule->rule_id, FORWARD_GET_PAYLOAD_LEN(ctx), 0);
	update_reply_l2_cache_v4(skb, &reply_key, load_kernel_nat_config_flags());
	return redirect_fullnat_forward(skb, ctx, rule, front_value, 0);
}

static __always_inline int handle_fullnat_forward(struct __sk_buff *skb, const struct packet_ctx *ctx, const struct rule_value_v4 *rule)
{
	struct flow_key_v4 front_key = {};
	struct flow_value_v4 *front_copy = lookup_scratch_flow_v4();
	struct flow_value_v4 *front_flow;
	__u8 flow_bank = FORWARD_TC_FLOW_BANK_ACTIVE;

	if (!ctx || !rule || !front_copy)
		return TC_ACT_SHOT;
	build_front_flow_key(skb, ctx, &front_key);
	front_flow = lookup_flow_v4_copy_active_or_old(&front_key, &flow_bank, front_copy);
	if (front_flow && is_fullnat_front_flow(front_copy))
		return handle_fullnat_forward_existing(skb, ctx, rule, front_flow, flow_bank);
	return handle_fullnat_forward_new(skb, ctx, rule, &front_key);
}

/* Sends an already translated egress NAT packet towards the rule's uplink. */
static __always_inline int send_egress_nat_forward(struct __sk_buff *skb, const struct packet_ctx *ctx, const struct rule_value_v4 *rule, __u32 nat_addr, __u16 nat_port, __u32 front_addr, __u16 front_port, __u32 nat_cfg_flags)
{
	long act;

	if ((rule->flags & FORWARD_RULE_FLAG_PREPARED_L2) != 0) {
		if (!rule->out_ifindex || mac_is_zero(rule->egress_src_mac) || mac_is_zero(rule->egress_dst_mac))
			return TC_ACT_SHOT;
		if (rewrite_eth_addrs(skb, rule->egress_dst_mac, rule->egress_src_mac) < 0) {
			tc_diag_redirect_drop();
			return TC_ACT_SHOT;
		}
		remember_ipv4_fragment(skb, ctx, rule->out_ifindex, nat_addr, front_addr, FORWARD_TC_FRAGMENT_SEND | FORWARD_TC_FRAGMENT_OF_SOURCE);
		act = bpf_redirect(rule->out_ifindex, 0);
		if (act == TC_ACT_REDIRECT)
			return (int)act;
		tc_diag_redirect_drop();
		return TC_ACT_SHOT;
	}

	struct redirect_target_v4 redirect = {};

	redirect.ifindex = rule->out_ifindex;
	redirect.src_addr = nat_addr;
	redirect.dst_addr = front_addr;
	redirect.src_port = nat_port;
	redirect.dst_port = front_port;
	redirect.fragment = FORWARD_TC_FRAGMENT_OF_SOURCE;
	return redirect_ifindex_l2(skb, ctx, &redirect, nat_cfg_flags, 1);
}

/*
 * The next hop a prepared_l2 rule names itself, as send_egress_nat_forward
 * uses it, for packets up to max_len (see egress_nat_check_mtu_v4).
 */
static __always_inline int egress_nat_prepared_hop_v4(const struct rule_value_v4 *rule, __u32 max_len, struct tc_l2_value_v4 *hop)
{
	if (!rule->out_ifindex || mac_is_zero(rule->egress_src_mac) || mac_is_zero(rule->egress_dst_mac))
		return -1;
	__builtin_memcpy(hop->dmac, rule->egress_dst_mac, ETH_ALEN);
	__builtin_memcpy(hop->smac, rule->egress_src_mac, ETH_ALEN);
	hop->out_ifindex = rule->out_ifindex;
	hop->max_len = max_len;
	return 0;
}

static __always_inline int redirect_egress_nat_forward(struct __sk_buff *skb, const struct packet_ctx *ctx, const struct rule_value_v4 *rule, const struct flow_value_v4 *front_value, __u32 nat_cfg_flags)
{
	int action = egress_nat_check_mtu_v4(skb, ctx, rule, front_value->nat_addr, front_value->nat_port,
		front_value->front_addr, front_value->front_port, 0, 1);

	if (action != FORWARD_TC_MTU_FITS)
		return action;
	mark_lan_sender_v4(skb, ctx->src_addr, nat_cfg_flags & FORWARD_NAT_CONFIG_FLAG_MARK_LAN_SENDER);
	if (rewrite_l4_snat(skb, ctx, front_value->nat_addr, front_value->nat_port) < 0)
		return TC_ACT_SHOT;
	return send_egress_nat_forward(skb, ctx, rule, front_value->nat_addr, front_value->nat_port,
		front_value->front_addr, front_value->front_port, nat_cfg_flags);
}

/*
 * Whether a plugin hook that has to see every packet runs for packets
 * entering this interface.
 */
static __always_inline int tc_flow_cache_plugin_hooked(__u32 ifindex)
{
	struct tc_plugin_config_v4 *header;
	struct tc_plugin_config_v4 *config;
	struct tc_plugin_if_key_v4 if_key = {};
	struct tc_plugin_if_value_v4 *scoped;
	__u32 key = FORWARD_TC_PLUGIN_CONFIG_HEADER_KEY;
	__u32 every;
	__u32 bank;

	header = bpf_map_lookup_elem(&tc_plugin_config_v4, &key);
	if (!header)
		return 1;
	bank = header->active_bank & 1;
	key = FORWARD_TC_PLUGIN_CONFIG_BANK_BASE + bank;
	config = bpf_map_lookup_elem(&tc_plugin_config_v4, &key);
	if (!config)
		return 1;
	if ((config->pre_forward_count | config->post_lookup_count | config->pre_reply_count |
		config->post_reply_count | config->post_apply_count | config->post_reply_apply_count) == 0)
		return 0;
	every = ~config->pre_forward_new_flows_mask;
	if (((config->pre_forward_global_mask & every) | config->post_lookup_global_mask | config->pre_reply_global_mask |
		config->post_reply_global_mask | config->post_apply_global_mask | config->post_reply_apply_global_mask) != 0)
		return 1;
	if_key.ifindex = ifindex;
	if_key.bank = bank;
	if_key.attach = FORWARD_TC_PLUGIN_ATTACH_INGRESS;
	scoped = bpf_map_lookup_elem(&tc_plugin_interfaces_v4, &if_key);
	if (!scoped)
		return 0;
	return ((scoped->pre_forward_mask & every) | scoped->post_lookup_mask | scoped->pre_reply_mask |
		scoped->post_reply_mask | scoped->post_apply_mask | scoped->reply_apply_mask) != 0;
}

/* The cache state if the core may record packets entering this interface. */
static __always_inline const struct tc_flow_cache_state_v4 *tc_flow_cache_writable(__u32 ifindex)
{
	const struct tc_flow_cache_state_v4 *state;
	__u32 key = 0;

	state = bpf_map_lookup_elem(&tc_flow_cache_state_v4, &key);
	if (!state || !state->enabled)
		return 0;
	if (tc_flow_cache_plugin_hooked(ifindex))
		return 0;
	return state;
}

/*
 * The stamp of a fast-path record made in the window that began at
 * last_seen_ns, under the given generation of tc_flow_cache_state_v4. A
 * record is current only while its stamp equals this for its entry; it is
 * never 0, which marks a record being written or retired.
 */
static __always_inline __u32 flow_fast_stamp_v4(__u64 last_seen_ns, __u32 generation)
{
	return ((__u32)last_seen_ns ^ (generation * 0x9e3779b9U)) | 1;
}

/*
 * A live entry as the record writers test it for null. Callers pass
 * bank == ACTIVE ? entry : 0, and clang 14 then tests a spilled copy of the
 * bank instead of the pointer. The 5.10 and 5.15 verifiers do not learn
 * from the select's branch that the bank is not 0, so they also follow the
 * path where the copy reads 0 with the pointer 0, and rejected the forward
 * dispatcher, pipelines and core ("R1 invalid mem access 'inv'"). The empty
 * asm hides where the pointer came from, so the test stays on the pointer.
 */
static __always_inline struct flow_value_v4 *flow_fast_live_v4(struct flow_value_v4 *live)
{
	asm volatile("" : "+r"(live));
	return live;
}

/*
 * The interface a fast-path record sends on. The FIB names the bridge for a
 * next hop behind one, and a packet sent there goes through the bridge's
 * transmit path only to be queued on the member port the forwarding database
 * names for the MAC. Where tc_bridge_ports has that port, the record names it
 * and the fast path's packets go straight to it. The slow path keeps sending
 * through the bridge (but for a transparent forward's packets toward the
 * backend, which have no record: TC_REDIRECT_BRIDGE_PORT), so a record is
 * at most one fast-path window behind a station that moved (user space also
 * retires the records, see settle_kernel_tc_flow_cache), and a next hop the
 * map does not have is sent through the bridge as before.
 */
static __always_inline __u32 flow_fast_out_ifindex(struct __sk_buff *skb, const struct tc_l2_value_v4 *l2, __u16 *vlan)
{
	return tc_bridge_port_of(skb, l2->out_ifindex, l2->dmac, vlan);
}

/*
 * Records in the live flow entry how the fast path sends this packet, so the
 * dispatcher can send the flow's next packets straight from its flow lookup.
 * Only untagged TCP and UDP, which that check parses, and only next hops the
 * FIB resolved, which carry both MAC addresses. It must run before the packet
 * is rewritten: the record keeps the destination MAC the packet arrived with.
 *
 * A current record is left alone even when it names another port or
 * destination, so a record is only ever written while it is not current:
 * stamp first goes to 0, then the fields, then the new stamp. A reader that
 * finds the same current stamp before and after copying the record therefore
 * copied one writer's fields (on CPUs that keep stores in order; elsewhere a
 * reader racing a rewrite after a route change may still mix two records for
 * one packet). live must be the entry of session_id; dst_addr is in host
 * order. See struct flow_fast_v4 for what dst_addr and dst_port hold.
 */
static __always_inline void remember_flow_fast_v4(struct __sk_buff *skb, const struct packet_ctx *ctx, struct flow_value_v4 *live, __u64 session_id, const struct tc_l2_value_v4 *l2, __u32 dst_addr, __u16 dst_port)
{
	const struct tc_flow_cache_state_v4 *state;
	const struct ethhdr *eth;
	__u32 out_ifindex;
	__u16 max_len;
	__u16 vlan;
	__u32 stamp;

	live = flow_fast_live_v4(live);
	/*
	 * Callers pass l2 only behind their own test of it, and clang 14 may
	 * then drop this one and carry a spilled 0 along a path the old
	 * verifiers walk into l2->max_len. The asm keeps the test on l2.
	 */
	asm volatile("" : "+r"(l2));
	if (!live || !l2 || ctx->l3_off != (int)sizeof(struct ethhdr) || ctx->proto == IPPROTO_ICMP)
		return;
	state = tc_flow_cache_writable(skb->ifindex);
	if (!state)
		return;
	eth = tc_packet_ptr(skb, 0, sizeof(*eth));
	if (!eth || flow_v4_session(live) != session_id)
		return;
	max_len = l2->max_len > 0xffff ? 0xffff : (__u16)l2->max_len;
	stamp = flow_fast_stamp_v4(live->last_seen_ns, state->generation);
	out_ifindex = flow_fast_out_ifindex(skb, l2, &vlan);
	if (live->fast.stamp == stamp) {
		/*
		 * The next hop's max_len grows with the longest packet the FIB
		 * has accepted, so a record made from a short packet sends the
		 * longer ones here. Raising it is one store, and a reader that
		 * still sees the old length only sends one more packet here.
		 */
		if (max_len > live->fast.max_len && live->fast.out_ifindex == out_ifindex &&
		    mac_equal(live->fast.dmac, l2->dmac))
			live->fast.max_len = max_len;
		return;
	}
	live->fast.stamp = 0;
	FORWARD_COMPILER_BARRIER();
	live->fast.out_ifindex = out_ifindex;
	live->fast.in_ifindex = skb->ifindex;
	live->fast.dst_addr = dst_addr;
	live->fast.dst_port = dst_port;
	live->fast.max_len = max_len;
	live->fast.vlan = vlan;
	__builtin_memcpy(live->fast.dmac, l2->dmac, ETH_ALEN);
	__builtin_memcpy(live->fast.smac, l2->smac, ETH_ALEN);
	__builtin_memcpy(live->fast.in_dmac, eth->h_dest, ETH_ALEN);
	FORWARD_COMPILER_BARRIER();
	live->fast.stamp = stamp;
}

/* Whether the record in this (copied) entry is current. */
static __always_inline int flow_fast_current_v4(const struct flow_value_v4 *flow)
{
	const struct tc_flow_cache_state_v4 *state;
	__u32 state_key = 0;

	state = bpf_map_lookup_elem(&tc_flow_cache_state_v4, &state_key);
	return state && flow->fast.stamp == flow_fast_stamp_v4(flow->last_seen_ns, state->generation);
}

static __always_inline void retire_flow_fast_v4(struct flow_value_v4 *live)
{
	live = flow_fast_live_v4(live);
	if (live)
		live->fast.stamp = 0;
}

/*
 * A SYN, FIN or RST takes the core's full path; so must the rest of the
 * connection in both directions while the core tracks the change. own is
 * the packet's own live entry, if known; peer names the other direction's
 * entry in the active bank.
 */
static __always_inline void forget_flow_fast_v4(struct flow_value_v4 *own, const struct flow_key_v4 *peer)
{
	const struct tc_flow_cache_state_v4 *state;
	__u32 state_key = 0;

	state = bpf_map_lookup_elem(&tc_flow_cache_state_v4, &state_key);
	if (!state || !state->enabled)
		return;
	retire_flow_fast_v4(own);
	retire_flow_fast_v4(bpf_map_lookup_elem(&flows_v4, peer));
}

static __always_inline struct flow_value_v6 *flow_fast_live_v6(struct flow_value_v6 *live)
{
	asm volatile("" : "+r"(live));
	return live;
}

/*
 * remember_flow_fast_v4 for IPv6. dst_addr, if set, and dst_port name the
 * backend of a port forward's front entry.
 */
static __always_inline void remember_flow_fast_v6(struct __sk_buff *skb, const struct packet_ctx_v6 *ctx, struct flow_value_v6 *live, __u64 session_id, const struct tc_l2_value_v4 *l2, const __u8 *dst_addr, __u16 dst_port)
{
	const struct tc_flow_cache_state_v4 *state;
	const struct ethhdr *eth;
	__u32 out_ifindex;
	__u16 max_len;
	__u16 vlan;
	__u32 stamp;

	live = flow_fast_live_v6(live);
	/* See remember_flow_fast_v4. */
	asm volatile("" : "+r"(l2));
	if (!live || !l2 || ctx->l3_off != (int)sizeof(struct ethhdr))
		return;
	state = tc_flow_cache_writable(skb->ifindex);
	if (!state)
		return;
	eth = tc_packet_ptr(skb, 0, sizeof(*eth));
	if (!eth || flow_v6_session(live) != session_id)
		return;
	max_len = l2->max_len > 0xffff ? 0xffff : (__u16)l2->max_len;
	stamp = flow_fast_stamp_v4(live->last_seen_ns, state->generation);
	out_ifindex = flow_fast_out_ifindex(skb, l2, &vlan);
	if (live->fast.stamp == stamp) {
		if (max_len > live->fast.max_len && live->fast.out_ifindex == out_ifindex &&
		    mac_equal(live->fast.dmac, l2->dmac))
			live->fast.max_len = max_len;
		return;
	}
	live->fast.stamp = 0;
	FORWARD_COMPILER_BARRIER();
	live->fast.out_ifindex = out_ifindex;
	live->fast.in_ifindex = skb->ifindex;
	live->fast.max_len = max_len;
	live->fast.vlan = vlan;
	live->fast.dst_port = dst_port;
	if (dst_addr)
		copy_ipv6_addr(live->fast.dst_addr, dst_addr);
	else
		__builtin_memset(live->fast.dst_addr, 0, sizeof(live->fast.dst_addr));
	__builtin_memcpy(live->fast.dmac, l2->dmac, ETH_ALEN);
	__builtin_memcpy(live->fast.smac, l2->smac, ETH_ALEN);
	__builtin_memcpy(live->fast.in_dmac, eth->h_dest, ETH_ALEN);
	FORWARD_COMPILER_BARRIER();
	live->fast.stamp = stamp;
}

static __always_inline int flow_fast_current_v6(const struct flow_value_v6 *flow)
{
	const struct tc_flow_cache_state_v4 *state;
	__u32 state_key = 0;

	state = bpf_map_lookup_elem(&tc_flow_cache_state_v4, &state_key);
	return state && flow->fast.stamp == flow_fast_stamp_v4(flow->last_seen_ns, state->generation);
}

/* A fast path declined the packet; run the full handler. */
#define FORWARD_TC_SLOW_PATH (-2)
/* No rule of the interface takes the packet: the core has nothing to do. */
#define FORWARD_TC_NO_RULE (-3)

/*
 * Whether a flow entry was fully processed recently enough to trust its
 * partner. Packets of a half-open or closing flow all take the full path.
 */
static __always_inline int flow_within_fast_path_window(const struct flow_value_v4 *flow, __u64 now)
{
	__u64 seen = flow->last_seen_ns;

	if ((flow->flags & (FORWARD_FLOW_FLAG_FRONT_CLOSING | FORWARD_FLOW_FLAG_REPLY_CLOSING | FORWARD_FLOW_FLAG_HALF_OPEN)) != 0)
		return 0;
	return seen != 0 && now >= seen && now - seen < FORWARD_TC_FAST_PATH_WINDOW_NS;
}

static __always_inline int tcp_packet_changes_state(const struct packet_ctx *ctx)
{
	return ctx->proto == IPPROTO_TCP &&
		(ctx->tcp_flags & (FORWARD_TCP_FLAG_FIN | FORWARD_TCP_FLAG_SYN | FORWARD_TCP_FLAG_RST)) != 0;
}

static __always_inline int tcp_packet_changes_state_v6(const struct packet_ctx_v6 *ctx)
{
	return ctx->proto == IPPROTO_TCP &&
		(ctx->tcp_flags & (FORWARD_TCP_FLAG_FIN | FORWARD_TCP_FLAG_SYN | FORWARD_TCP_FLAG_RST)) != 0;
}

static __always_inline int flow_within_fast_path_window_v6(const struct flow_value_v6 *flow, __u64 now)
{
	__u64 seen = flow->last_seen_ns;

	if ((flow->flags & (FORWARD_FLOW_FLAG_FRONT_CLOSING | FORWARD_FLOW_FLAG_REPLY_CLOSING | FORWARD_FLOW_FLAG_HALF_OPEN)) != 0)
		return 0;
	return seen != 0 && now >= seen && now - seen < FORWARD_TC_FAST_PATH_WINDOW_NS;
}

/*
 * fullnat_forward_fast_hop_v4 for IPv6, whose rules are all port forwards.
 * live, if set, is the active-bank entry front was copied from.
 */
static __always_inline const struct tc_l2_value_v4 *fullnat_forward_fast_hop_v6(struct __sk_buff *skb, const struct packet_ctx_v6 *ctx, const struct rule_value_v6 *rule, const struct flow_value_v6 *front, struct flow_value_v6 *live)
{
	const struct tc_l2_value_v4 *l2;

	if (tcp_packet_changes_state_v6(ctx))
		return 0;
	if ((rule->flags & (FORWARD_RULE_FLAG_BRIDGE_L2 | FORWARD_RULE_FLAG_PREPARED_L2)) != 0)
		l2 = port_forward_rule_hop(rule->out_ifindex, rule->dst_mac, rule->src_mac);
	else
		l2 = lookup_tc_l2_v6(skb, ctx, rule->out_ifindex, front->nat_addr, rule->backend_addr);
	/* See fullnat_forward_fast_hop_v4. */
	asm volatile("" : "+r"(l2));
	if (!l2)
		return 0;
	if (!flow_fast_current_v6(front) || l2->max_len > front->fast.max_len)
		remember_flow_fast_v6(skb, ctx, live, front->session_id, l2, rule->backend_addr, rule->backend_port);
	return l2;
}

/* The reply direction of fullnat_forward_fast_hop_v6; flow is a checked copy. */
static __always_inline const struct tc_l2_value_v4 *fullnat_reply_fast_hop_v6(struct __sk_buff *skb, const struct packet_ctx_v6 *ctx, const struct flow_value_v6 *flow, __u8 bank, const struct flow_key_v6 *reply_key)
{
	const struct tc_l2_value_v4 *l2;

	if (tcp_packet_changes_state_v6(ctx))
		return 0;
	if (ctx->proto == IPPROTO_TCP && (flow->flags & FORWARD_FLOW_FLAG_REPLY_SEEN) == 0)
		return 0;
	l2 = lookup_tc_l2_v6(skb, ctx, flow->in_ifindex, flow->front_addr, flow->client_addr);
	asm volatile("" : "+r"(l2));
	if (!l2)
		return 0;
	if (bank == FORWARD_TC_FLOW_BANK_ACTIVE && (!flow_fast_current_v6(flow) || l2->max_len > flow->fast.max_len))
		remember_flow_fast_v6(skb, ctx, lookup_flow_v6_in_bank(FORWARD_TC_FLOW_BANK_ACTIVE, reply_key),
			flow->session_id, l2, 0, 0);
	return l2;
}

/*
 * The packets a packet puts on the wire, at least one: a GSO packet goes
 * out as its segments. Where nobody has counted them yet (a packet from a
 * virtual machine's interface) they follow from the segment size. headers
 * is the length of the IPv4 and transport headers.
 */
static __always_inline __u32 terminal_packet_segs(struct __sk_buff *skb, const struct packet_ctx *ctx, __u32 headers)
{
	__u32 segs = tc_skb_gso_segs(skb);
	__u32 gso_size;

	if (segs != 0)
		return segs;
	gso_size = tc_skb_gso_size(skb);
	if (gso_size == 0 || ctx->tot_len <= headers)
		return 1;
	return (ctx->tot_len - headers + gso_size - 1) / gso_size;
}

/*
 * The terminal a packet from the LAN comes from, by its source MAC; 0 for a
 * device user space has not listed, or a packet without an Ethernet header.
 * The key is built in scratch memory for the reason given at struct
 * tc_scratch_keys.
 */
static __always_inline __u32 terminal_of_source(struct __sk_buff *skb, const struct packet_ctx *ctx, struct tc_scratch_keys *keys)
{
	const struct ethhdr *eth;
	const __u32 *index;

	if (!FORWARD_TERMINALS_ON || !keys || ctx->l3_off < (int)sizeof(*eth))
		return 0;
	eth = tc_packet_ptr(skb, 0, sizeof(*eth));
	if (!eth)
		return 0;
	__builtin_memcpy(keys->terminal_key.mac, eth->h_source, ETH_ALEN);
	keys->terminal_key.pad = 0;
	index = bpf_map_lookup_elem(&terminal_ids, &keys->terminal_key);
	return index ? *index : 0;
}

/*
 * Counts a packet of a flow into its terminal and says whether it may pass:
 * not when the terminal is blocked or over its limit for the direction (see
 * struct terminal_limit). terminal points at the flow entry's field or a
 * copy of it in map memory, which serves as the lookup key where it lies.
 * A limit reads the clock here rather than take the caller's reading: a
 * value the flow cache's fast paths had to keep for this call cost them
 * stack slots with the setting off too, where the call itself folds away.
 */
static __always_inline int terminal_admit(struct __sk_buff *skb, const struct packet_ctx *ctx, const __u32 *terminal, __u32 direction)
{
	struct terminal_state *state;
	struct terminal_stats *stats;
	struct terminal_limit *limit;
	__u32 headers;
	__u32 segs;
	__u64 bytes;
	__u64 cost;
	__u64 now;
	__u64 tat;

	if (!FORWARD_TERMINALS_ON || *terminal == 0)
		return 1;
	state = bpf_map_lookup_elem(&terminals, terminal);
	stats = bpf_map_lookup_elem(&terminal_stats, terminal);
	if (!state || !stats)
		return 1;
	headers = (__u32)(ctx->l4_off - ctx->l3_off) + ctx->l4_hdr_len;
	segs = terminal_packet_segs(skb, ctx, headers);
	if ((state->flags & FORWARD_TERMINAL_FLAG_BLOCKED) != 0)
		goto drop;
	/* The IP bytes on the wire: each segment carries the headers. */
	bytes = ctx->tot_len + (__u64)(segs - 1) * headers;
	limit = &state->limit[direction];
	cost = limit->cost_q16;
	if (cost != 0) {
		now = bpf_ktime_get_ns();
		cost = (cost * bytes) >> 16;
		tat = limit->tat_ns;
		if (tat <= now) {
			limit->tat_ns = now + cost;
		} else if (tat - now > limit->burst_ns) {
			goto drop;
		} else {
			__sync_fetch_and_add(&limit->tat_ns, cost);
			if (FORWARD_TERMINAL_PACING_ON && (state->flags & (FORWARD_TERMINAL_FLAG_PACE_UP << direction)) != 0)
				forward_skb_set_tstamp(skb, tat, FORWARD_SKB_TSTAMP_DELIVERY_MONO);
		}
	}
	stats->bytes[direction] += bytes;
	stats->packets[direction] += segs;
	return 1;
drop:
	stats->dropped[direction] += segs;
	return 0;
}

/*
 * Established egress NAT traffic whose front entry took the full path within
 * the fast-path window: translate and send it without the reply entry lookup,
 * refresh or close tracking, which only SYN/FIN/RST or a stale window need.
 * front_flow is a checked copy; live, if set, the active-bank entry it was
 * copied from, which keeps the fast-path record. A packet this path sends
 * counts into its terminal here (the dispatcher calls it before any handler
 * has), so a caller counts only the packets it returns to the slow path.
 */
static __always_inline int try_egress_nat_forward_fast(struct __sk_buff *skb, const struct packet_ctx *ctx, const struct rule_value_v4 *rule, const struct flow_value_v4 *front_flow, struct flow_value_v4 *live, __u64 now, __u32 nat_cfg_flags)
{
	const struct tc_l2_value_v4 *l2 = 0;
	struct tc_l2_value_v4 prepared;
	__u32 nat_addr;
	__u32 dst_addr;
	__u16 dst_port;
	int full_cone;

	if (!front_flow)
		return FORWARD_TC_SLOW_PATH;
	/* The slow path records a first fragment for the rest of its datagram. */
	if ((ctx->ip_flags & FORWARD_IP_FLAG_FIRST_FRAGMENT) != 0)
		return FORWARD_TC_SLOW_PATH;
	nat_addr = front_flow->nat_addr ? front_flow->nat_addr : rule->nat_addr;
	if (tcp_packet_changes_state(ctx)) {
		struct tc_scratch_keys *keys = lookup_scratch_keys();
		struct flow_key_v4 *reply_key;

		if (!keys)
			return FORWARD_TC_SLOW_PATH;
		reply_key = &keys->fast_reply_key;
		__builtin_memset(reply_key, 0, sizeof(*reply_key));
		/* The reply entry is keyed by the reply interface; a full-cone one serves any remote. */
		reply_key->ifindex = rule->out_ifindex;
		if (!is_full_cone_flow(front_flow)) {
			reply_key->src_addr = bpf_ntohl(ctx->dst_addr);
			reply_key->src_port = ctx->dst_port;
		}
		reply_key->dst_addr = nat_addr;
		reply_key->dst_port = front_flow->nat_port;
		reply_key->proto = ctx->proto;
		forget_flow_fast_v4(live, reply_key);
		return FORWARD_TC_SLOW_PATH;
	}
	if (!flow_within_fast_path_window(front_flow, now))
		return FORWARD_TC_SLOW_PATH;
	if (!flow_matches_rule_v4(front_flow, rule))
		return FORWARD_TC_SLOW_PATH;
	/* A full-cone front entry is shared by every destination of its source. */
	full_cone = is_full_cone_flow(front_flow);
	if (full_cone) {
		dst_addr = bpf_ntohl(ctx->dst_addr);
		dst_port = ctx->dst_port;
	} else {
		dst_addr = front_flow->front_addr;
		dst_port = front_flow->front_port;
	}
	/*
	 * Like the slow path: a prepared_l2 rule names its next hop itself, which
	 * also lets the flow cache record a boundary the FIB has no route by (a
	 * VPN exit); any other rule takes the next hop its slow path resolved.
	 */
	if ((rule->flags & FORWARD_RULE_FLAG_PREPARED_L2) != 0) {
		__u32 fits = 0;
		int action = egress_nat_check_mtu_v4(skb, ctx, rule, nat_addr, front_flow->nat_port, dst_addr, dst_port, &fits, 0);

		if (action != FORWARD_TC_MTU_FITS)
			return action;
		if (egress_nat_prepared_hop_v4(rule, fits, &prepared) < 0)
			return FORWARD_TC_SLOW_PATH;
		l2 = &prepared;
	} else if (!prefer_redirect_neigh_fast(nat_cfg_flags)) {
		/* Holds the packet to the wire length the FIB accepted, too. */
		l2 = lookup_tc_l2_v4(skb, ctx, rule->out_ifindex, nat_addr, dst_addr);
		if (!l2)
			return FORWARD_TC_SLOW_PATH;
	} else {
		int action = egress_nat_check_mtu_v4(skb, ctx, rule, nat_addr, front_flow->nat_port, dst_addr, dst_port, 0, 0);

		if (action != FORWARD_TC_MTU_FITS)
			return action;
	}
	if (!terminal_admit(skb, ctx, &front_flow->terminal, FORWARD_TERMINAL_UP))
		return TC_ACT_SHOT;
	if (prefer_reply_l2_cache(nat_cfg_flags)) {
		struct flow_key_v4 reply_key = {};

		reply_key.ifindex = rule->out_ifindex;
		reply_key.src_addr = front_flow->front_addr;
		reply_key.src_port = front_flow->front_port;
		reply_key.dst_addr = nat_addr;
		reply_key.dst_port = front_flow->nat_port;
		reply_key.proto = ctx->proto;
		update_reply_l2_cache_v4(skb, &reply_key, nat_cfg_flags);
	}
	if (FORWARD_RULE_TRAFFIC_ENABLED(rule))
		add_rule_traffic_bytes(rule->rule_id, FORWARD_GET_PAYLOAD_LEN(ctx), 0);
	if (!prefer_reply_l2_cache(nat_cfg_flags) && nat_addr == front_flow->nat_addr)
		remember_flow_fast_v4(skb, ctx, live, front_flow->session_id, l2, bpf_ntohl(ctx->dst_addr), 0);
	mark_lan_sender_v4(skb, ctx->src_addr, nat_cfg_flags & FORWARD_NAT_CONFIG_FLAG_MARK_LAN_SENDER);
	if (rewrite_l4_snat(skb, ctx, nat_addr, front_flow->nat_port) < 0)
		return TC_ACT_SHOT;
	if (l2)
		return redirect_tc_l2_v4(skb, l2);
	return send_egress_nat_forward(skb, ctx, rule, nat_addr, front_flow->nat_port,
		dst_addr, dst_port, nat_cfg_flags);
}

static __always_inline int handle_egress_nat_forward_existing(struct __sk_buff *skb, const struct packet_ctx *ctx, const struct rule_value_v4 *rule, struct flow_value_v4 *front_flow, __u8 flow_bank, int try_fast)
{
	struct tc_scratch_keys *keys = lookup_scratch_keys();
	struct flow_key_v4 *front_key;
	struct flow_key_v4 *reply_key;
	struct flow_value_v4 *front_value;
	struct flow_value_v4 *reply_value;
	struct flow_value_v4 *reply_flow = 0;
	__u64 now = bpf_ktime_get_ns();
	__u8 created_reply = 0;
	__u8 update_front = 0;
	__u8 update_reply = 0;
	__u8 touch_front = 0;
	__u8 count_udp_now = 0;
	__u32 nat_cfg_flags = load_kernel_nat_config_flags();
	int close_complete = 0;
	int fast;

	front_value = lookup_scratch_flow_v4();
	reply_value = lookup_scratch_flow_aux_v4();
	if (!front_value || !reply_value || !front_flow || !keys)
		return TC_ACT_SHOT;
	front_key = &keys->front_key;
	reply_key = &keys->reply_key;
	__builtin_memset(front_key, 0, sizeof(*front_key));
	__builtin_memset(reply_key, 0, sizeof(*reply_key));
	build_front_flow_key(skb, ctx, front_key);
	if (copy_flow_v4(front_flow, front_key, front_value) < 0)
		return TC_ACT_SHOT;
	if (try_fast) {
		fast = try_egress_nat_forward_fast(skb, ctx, rule, front_value,
			flow_bank == FORWARD_TC_FLOW_BANK_ACTIVE ? front_flow : 0, now, nat_cfg_flags);
		if (fast != FORWARD_TC_SLOW_PATH)
			return fast;
	}
	if (!terminal_admit(skb, ctx, &front_value->terminal, FORWARD_TERMINAL_UP))
		return TC_ACT_SHOT;
	if (!flow_matches_rule_v4(front_value, rule)) {
		if (delete_flow_v4_session_in_bank(flow_bank, front_key, front_value->session_id) == 0)
			drop_kernel_flow_occupancy();
		return TC_ACT_SHOT;
	}
	__builtin_memset(reply_value, 0, sizeof(*reply_value));

	if (front_value->nat_addr == 0)
		front_value->nat_addr = rule->nat_addr;
	/*
	 * The flow follows terminal_ids each time its pair is checked, once a
	 * fast-path window: a flow opened before user space listed its device
	 * learns the index here, and one that names an index user space has
	 * since given to another device lets go of it.
	 */
	if (FORWARD_TERMINALS_ON) {
		__u32 terminal = terminal_of_source(skb, ctx, keys);

		if (terminal != front_value->terminal) {
			front_value->terminal = terminal;
			front_flow->terminal = terminal;
		}
	}

	build_reply_flow_key_from_front(rule, front_value, ctx->proto, reply_key);
	reply_flow = lookup_flow_v4_in_bank(flow_bank, reply_key);
	if (copy_flow_v4_session(reply_flow, front_value->session_id, reply_value) == 0 && is_fullnat_reply_flow(reply_value)) {
		/* reply_value holds the flow's reply entry; it names the front entry's terminal. */
		if (FORWARD_TERMINALS_ON && reply_flow && reply_value->terminal != front_value->terminal) {
			reply_value->terminal = front_value->terminal;
			reply_flow->terminal = front_value->terminal;
		}
	} else {
		init_fullnat_reply_value(reply_value, front_value, now);
		if (is_datagram_proto(ctx->proto)) {
			reply_value->flags |= FORWARD_FLOW_FLAG_COUNTED;
			count_udp_now = 1;
		}
		if (update_flow_v4_in_bank(flow_bank, reply_key, reply_value, BPF_NOEXIST) < 0)
			return TC_ACT_SHOT;
		created_reply = 1;
		bump_kernel_flow_occupancy();
	}

	if (is_datagram_proto(ctx->proto)) {
		if (front_value->last_seen_ns == 0 || now < front_value->last_seen_ns || (now - front_value->last_seen_ns) >= FORWARD_UDP_FLOW_REFRESH_NS) {
			front_value->last_seen_ns = now;
			update_front = 1;
		}
		if (!created_reply && (reply_value->last_seen_ns == 0 || now < reply_value->last_seen_ns || (now - reply_value->last_seen_ns) >= FORWARD_UDP_FLOW_REFRESH_NS)) {
			reply_value->last_seen_ns = now;
			update_reply = 1;
		}
	} else {
		int close_action = update_tcp_flow_pair_close_v4(front_value, reply_value, ctx->proto, ctx->tcp_flags, FORWARD_FLOW_FLAG_FRONT_CLOSING, now);

		if (close_action == FORWARD_TCP_CLOSE_UPDATE) {
			update_front = 1;
			update_reply = 1;
		} else if (close_action == FORWARD_TCP_CLOSE_DELETE) {
			close_complete = 1;
		} else {
			if (front_value->last_seen_ns == 0 || now < front_value->last_seen_ns || (now - front_value->last_seen_ns) >= FORWARD_TCP_FLOW_REFRESH_NS) {
				front_value->last_seen_ns = now;
				update_front = 1;
			} else if ((now - front_value->last_seen_ns) >= FORWARD_TC_FAST_PATH_WINDOW_NS) {
				/* Reopens the fast-path window now that the pair was checked. */
				touch_front = 1;
			}
			if (!created_reply && (reply_value->last_seen_ns == 0 || now < reply_value->last_seen_ns || (now - reply_value->last_seen_ns) >= FORWARD_TCP_FLOW_REFRESH_NS)) {
				reply_value->last_seen_ns = now;
				update_reply = 1;
			}
		}
	}

	if (update_front) {
		if (!created_reply) {
			write_flow_v4(front_flow, front_value);
		} else {
			build_front_flow_key(skb, ctx, front_key);
			if (store_flow_v4_in_bank(flow_bank, front_key, front_value) < 0)
				return TC_ACT_SHOT;
		}
	} else if (touch_front) {
		touch_flow_v4(front_flow, front_value->session_id, now);
	}
	if (update_reply) {
		if (!created_reply) {
			write_flow_v4(reply_flow, reply_value);
		} else if (store_flow_v4_in_bank(flow_bank, reply_key, reply_value) < 0) {
			return TC_ACT_SHOT;
		}
	}
	if (created_reply || update_front || update_reply) {
		__builtin_memset(&keys->nat_key, 0, sizeof(keys->nat_key));
		build_nat_peer_key_from_reply(reply_key, &keys->nat_key);
		ensure_flow_nat_owner_v4(flow_bank, &keys->nat_key, front_value->flags, rule->rule_id, front_value->session_id);
	}
	if (count_udp_now)
		bump_rule_datagram_nat(rule->rule_id, ctx->proto);
	if (FORWARD_RULE_TRAFFIC_ENABLED(rule))
		add_rule_traffic_bytes(rule->rule_id, FORWARD_GET_PAYLOAD_LEN(ctx), 0);
	update_reply_l2_cache_v4(skb, reply_key, nat_cfg_flags);

	{
		int action = redirect_egress_nat_forward(skb, ctx, rule, front_value, nat_cfg_flags);

		if (close_complete && action == TC_ACT_REDIRECT)
			delete_fullnat_state(flow_bank, reply_key, reply_value, ctx->proto);
		return action;
	}
}

/* When an egress NAT connection opens, precise where its handshake is timed. */
static __always_inline __u64 flow_open_time(void)
{
	return FORWARD_TCP_LATENCY_ON ? forward_ktime_get_ns_precise() : bpf_ktime_get_ns();
}

static __always_inline int handle_egress_nat_forward_new(struct __sk_buff *skb, const struct packet_ctx *ctx, const struct rule_value_v4 *rule, const struct flow_key_v4 *front_key)
{
	struct flow_key_v4 reply_key = {};
	struct nat_peer_key_v4 nat_key = {};
	struct flow_value_v4 *front_value = lookup_scratch_flow_v4();
	struct flow_value_v4 *reply_value = lookup_scratch_flow_aux_v4();
	struct flow_value_v4 *front_flow;
	__u64 now = flow_open_time();
	__u64 session_id = new_flow_session_id();
	__u16 nat_port = 0;
	__u8 created_front = 0;
	__u8 count_udp_now = 0;
	__u8 flow_bank = FORWARD_TC_FLOW_BANK_ACTIVE;
	__u32 nat_cfg_flags = load_kernel_nat_config_flags();

	if (!front_value || !reply_value || !front_key)
		return TC_ACT_SHOT;
	if (ctx->proto == IPPROTO_TCP && !is_initial_tcp_syn(ctx))
		return TC_ACT_SHOT;
	__builtin_memset(front_value, 0, sizeof(*front_value));
	__builtin_memset(reply_value, 0, sizeof(*reply_value));
	/* Ahead of the port probe: code behind it is verified once per attempt. */
	if (FORWARD_TERMINALS_ON) {
		front_value->terminal = terminal_of_source(skb, ctx, lookup_scratch_keys());
		if (!terminal_admit(skb, ctx, &front_value->terminal, FORWARD_TERMINAL_UP))
			return TC_ACT_SHOT;
	}

	if (reserve_nat_peer(skb, rule, ctx, bpf_ntohl(ctx->dst_addr), ctx->dst_port, &nat_key, &nat_port, session_id) < 0)
		return TC_ACT_SHOT;

	init_fullnat_front_value(front_value, rule, ctx, (__u32)skb->ifindex, nat_port, session_id);
	front_value->flags |= FORWARD_FLOW_FLAG_EGRESS_NAT | FORWARD_FLOW_FLAG_NAT_PEER;
	if (FORWARD_RULE_TRAFFIC_ENABLED(rule))
		front_value->flags |= FORWARD_FLOW_FLAG_TRAFFIC_STATS;
	if (ctx->closing) {
		front_value->flags |= FORWARD_FLOW_FLAG_FRONT_CLOSING;
		front_value->front_close_seen_ns = now;
	}
	front_value->last_seen_ns = now;
	if (update_flow_v4_in_bank(FORWARD_TC_FLOW_BANK_ACTIVE, front_key, front_value, BPF_NOEXIST) < 0) {
		if (delete_nat_peer_v4_session_in_bank(FORWARD_TC_FLOW_BANK_ACTIVE, &nat_key, session_id) == 0)
			drop_kernel_nat_occupancy();

		/* Another CPU opened the flow meanwhile: carry on with it there. */
		front_flow = lookup_flow_v4_copy_active_or_old(front_key, &flow_bank, front_value);
		if (front_flow && !is_egress_nat_flow(front_value))
			return TC_ACT_OK;
		if (!front_flow || !is_fullnat_front_flow(front_value))
			return TC_ACT_SHOT;
		bpf_tail_call(skb, &tc_prog_chain_v4, FORWARD_TC_PROG_V4_EGRESS_NAT_FORWARD);
		return TC_ACT_SHOT;
	}
	created_front = 1;
	bump_kernel_flow_occupancy();

	build_reply_flow_key_from_front(rule, front_value, ctx->proto, &reply_key);
	init_fullnat_reply_value(reply_value, front_value, now);
	if (is_datagram_proto(ctx->proto)) {
		reply_value->flags |= FORWARD_FLOW_FLAG_COUNTED;
		count_udp_now = 1;
	}
	if (update_flow_v4_in_bank(FORWARD_TC_FLOW_BANK_ACTIVE, &reply_key, reply_value, BPF_NOEXIST) < 0) {
		if (created_front) {
			if (delete_flow_v4_session_in_bank(FORWARD_TC_FLOW_BANK_ACTIVE, front_key, session_id) == 0)
				drop_kernel_flow_occupancy();
		}
		if (delete_nat_peer_v4_session_in_bank(FORWARD_TC_FLOW_BANK_ACTIVE, &nat_key, session_id) == 0)
			drop_kernel_nat_occupancy();
		return TC_ACT_SHOT;
	}
	bump_kernel_flow_occupancy();
	bump_rule_total_conns(rule->rule_id);
	if (count_udp_now)
		bump_rule_datagram_nat(rule->rule_id, ctx->proto);
	if (FORWARD_RULE_TRAFFIC_ENABLED(rule))
		add_rule_traffic_bytes(rule->rule_id, FORWARD_GET_PAYLOAD_LEN(ctx), 0);
	update_reply_l2_cache_v4(skb, &reply_key, nat_cfg_flags);
	return redirect_egress_nat_forward(skb, ctx, rule, front_value, nat_cfg_flags);
}

/*
 * Opens a full-cone mapping: a front entry for the client's endpoint, shared
 * by every destination, and the reply entry of its NAT port, which takes
 * replies from any remote.
 */
static __always_inline int handle_egress_nat_forward_full_cone_new(struct __sk_buff *skb, const struct packet_ctx *ctx, const struct rule_value_v4 *rule, const struct flow_key_v4 *front_key)
{
	struct flow_key_v4 reply_key = {};
	struct nat_port_key_v4 nat_key = {};
	struct flow_value_v4 *front_value = lookup_scratch_flow_v4();
	struct flow_value_v4 *reply_value = lookup_scratch_flow_aux_v4();
	struct flow_value_v4 *front_flow;
	__u64 now = flow_open_time();
	__u64 session_id = new_flow_session_id();
	__u16 nat_port = 0;
	__u8 count_udp_now = 0;
	__u8 flow_bank = FORWARD_TC_FLOW_BANK_ACTIVE;
	__u32 nat_cfg_flags = load_kernel_nat_config_flags();

	if (!front_value || !reply_value || !front_key)
		return TC_ACT_SHOT;
	if (ctx->proto == IPPROTO_TCP && !is_initial_tcp_syn(ctx))
		return TC_ACT_SHOT;
	__builtin_memset(front_value, 0, sizeof(*front_value));
	__builtin_memset(reply_value, 0, sizeof(*reply_value));
	/* See handle_egress_nat_forward_new. */
	if (FORWARD_TERMINALS_ON) {
		front_value->terminal = terminal_of_source(skb, ctx, lookup_scratch_keys());
		if (!terminal_admit(skb, ctx, &front_value->terminal, FORWARD_TERMINAL_UP))
			return TC_ACT_SHOT;
	}

	if (reserve_nat_port_fullcone(rule, ctx, &nat_key, &nat_port, session_id) < 0)
		return TC_ACT_SHOT;

	init_fullnat_front_value(front_value, rule, ctx, (__u32)skb->ifindex, nat_port, session_id);
	front_value->front_addr = 0;
	front_value->front_port = 0;
	front_value->flags |= FORWARD_FLOW_FLAG_EGRESS_NAT | FORWARD_FLOW_FLAG_FULL_CONE;
	if (FORWARD_RULE_TRAFFIC_ENABLED(rule))
		front_value->flags |= FORWARD_FLOW_FLAG_TRAFFIC_STATS;
	if (ctx->closing) {
		front_value->flags |= FORWARD_FLOW_FLAG_FRONT_CLOSING;
		front_value->front_close_seen_ns = now;
	}
	front_value->last_seen_ns = now;
	if (update_flow_v4_in_bank(FORWARD_TC_FLOW_BANK_ACTIVE, front_key, front_value, BPF_NOEXIST) < 0) {
		if (delete_nat_port_v4_session_in_bank(FORWARD_TC_FLOW_BANK_ACTIVE, &nat_key, session_id) == 0)
			drop_kernel_nat_occupancy();

		/* Another CPU opened the mapping meanwhile: carry on with it there. */
		front_flow = lookup_flow_v4_copy_active_or_old(front_key, &flow_bank, front_value);
		if (front_flow && !is_egress_nat_flow(front_value))
			return TC_ACT_OK;
		if (!front_flow || !is_full_cone_front_flow(front_value) || !flow_matches_rule_v4(front_value, rule))
			return TC_ACT_SHOT;
		bpf_tail_call(skb, &tc_prog_chain_v4, FORWARD_TC_PROG_V4_EGRESS_NAT_FORWARD);
		return TC_ACT_SHOT;
	}
	bump_kernel_flow_occupancy();

	build_reply_flow_key_from_front(rule, front_value, ctx->proto, &reply_key);
	init_fullnat_reply_value(reply_value, front_value, now);
	if (is_datagram_proto(ctx->proto)) {
		reply_value->flags |= FORWARD_FLOW_FLAG_COUNTED;
		count_udp_now = 1;
	}
	if (update_flow_v4_in_bank(FORWARD_TC_FLOW_BANK_ACTIVE, &reply_key, reply_value, BPF_NOEXIST) < 0) {
		if (delete_flow_v4_session_in_bank(FORWARD_TC_FLOW_BANK_ACTIVE, front_key, session_id) == 0)
			drop_kernel_flow_occupancy();
		if (delete_nat_port_v4_session_in_bank(FORWARD_TC_FLOW_BANK_ACTIVE, &nat_key, session_id) == 0)
			drop_kernel_nat_occupancy();
		return TC_ACT_SHOT;
	}
	bump_kernel_flow_occupancy();
	bump_rule_total_conns(rule->rule_id);
	if (count_udp_now)
		bump_rule_datagram_nat(rule->rule_id, ctx->proto);
	if (FORWARD_RULE_TRAFFIC_ENABLED(rule))
		add_rule_traffic_bytes(rule->rule_id, FORWARD_GET_PAYLOAD_LEN(ctx), 0);
	update_reply_l2_cache_v4(skb, &reply_key, nat_cfg_flags);

	{
		int action = egress_nat_check_mtu_v4(skb, ctx, rule, front_value->nat_addr, front_value->nat_port,
			bpf_ntohl(ctx->dst_addr), ctx->dst_port, 0, 1);

		if (action != FORWARD_TC_MTU_FITS)
			return action;
	}
	mark_lan_sender_v4(skb, ctx->src_addr, nat_cfg_flags & FORWARD_NAT_CONFIG_FLAG_MARK_LAN_SENDER);
	if (rewrite_l4_snat(skb, ctx, front_value->nat_addr, front_value->nat_port) < 0)
		return TC_ACT_SHOT;
	/* The packet's own destination selects the next hop. */
	return send_egress_nat_forward(skb, ctx, rule, front_value->nat_addr, front_value->nat_port,
		bpf_ntohl(ctx->dst_addr), ctx->dst_port, nat_cfg_flags);
}

static __always_inline int handle_egress_nat_forward_non_full_cone(struct __sk_buff *skb, const struct packet_ctx *ctx, const struct rule_value_v4 *rule)
{
	struct flow_key_v4 front_key = {};
	struct flow_value_v4 *front_copy = lookup_scratch_flow_v4();
	struct flow_value_v4 *front_flow;
	__u8 flow_bank = FORWARD_TC_FLOW_BANK_ACTIVE;

	if (!ctx || !rule || !front_copy)
		return TC_ACT_SHOT;
	build_front_flow_key(skb, ctx, &front_key);
	front_flow = lookup_flow_v4_copy_active_or_old(&front_key, &flow_bank, front_copy);
	if (front_flow && !is_egress_nat_flow(front_copy))
		return TC_ACT_OK;
	if (front_flow && is_fullnat_front_flow(front_copy))
		return handle_egress_nat_forward_existing(skb, ctx, rule, front_flow, flow_bank, 1);
	bpf_tail_call(skb, &tc_egress_nat_new_chain_v4, FORWARD_TC_EGRESS_NAT_NEW_V4);
	return TC_ACT_SHOT;
}

static __always_inline int handle_egress_nat_forward_full_cone(struct __sk_buff *skb, const struct packet_ctx *ctx, const struct rule_value_v4 *rule)
{
	union flow_nat_key_v4 reply_or_nat = {};
	struct flow_key_v4 close_reply_key = {};
	struct flow_value_v4 *front_value = lookup_scratch_flow_v4();
	struct flow_value_v4 *reply_value = lookup_scratch_flow_aux_v4();
	struct flow_value_v4 *front_flow;
	struct flow_value_v4 *reply_flow = 0;
	__u64 now = bpf_ktime_get_ns();
	__u8 created_reply = 0;
	__u8 update_front = 0;
	__u8 update_reply = 0;
	__u8 touch_front = 0;
	__u8 count_udp_now = 0;
	__u8 flow_bank = FORWARD_TC_FLOW_BANK_ACTIVE;
	__u32 nat_cfg_flags = load_kernel_nat_config_flags();
	int close_complete = 0;

	if (!front_value || !reply_value)
		return TC_ACT_SHOT;
	__builtin_memset(front_value, 0, sizeof(*front_value));
	__builtin_memset(reply_value, 0, sizeof(*reply_value));

	build_full_cone_front_flow_key(skb, ctx, &reply_or_nat.flow);
	front_flow = lookup_flow_v4_copy_active_or_old(&reply_or_nat.flow, &flow_bank, front_value);
	if (front_flow && is_full_cone_front_flow(front_value) && !flow_matches_rule_v4(front_value, rule)) {
		if (delete_flow_v4_session_in_bank(flow_bank, &reply_or_nat.flow, front_value->session_id) == 0)
			drop_kernel_flow_occupancy();
		return TC_ACT_SHOT;
	}
	if (front_flow && !is_egress_nat_flow(front_value))
		return TC_ACT_OK;
	if (front_flow && is_full_cone_front_flow(front_value)) {
		if (!terminal_admit(skb, ctx, &front_value->terminal, FORWARD_TERMINAL_UP))
			return TC_ACT_SHOT;
		if (front_value->nat_addr == 0)
			front_value->nat_addr = rule->nat_addr;
		/* Follows terminal_ids as handle_egress_nat_forward_existing does. */
		if (FORWARD_TERMINALS_ON) {
			__u32 terminal = terminal_of_source(skb, ctx, lookup_scratch_keys());

			if (terminal != front_value->terminal) {
				front_value->terminal = terminal;
				front_flow->terminal = terminal;
			}
		}

		build_reply_flow_key_from_front(rule, front_value, ctx->proto, &reply_or_nat.flow);
		reply_flow = lookup_flow_v4_in_bank(flow_bank, &reply_or_nat.flow);
		if (copy_flow_v4_session(reply_flow, front_value->session_id, reply_value) == 0 && is_full_cone_reply_flow(reply_value)) {
			/* reply_value holds the flow's reply entry; it names the front entry's terminal. */
			if (FORWARD_TERMINALS_ON && reply_flow && reply_value->terminal != front_value->terminal) {
				reply_value->terminal = front_value->terminal;
				reply_flow->terminal = front_value->terminal;
			}
		} else {
			init_fullnat_reply_value(reply_value, front_value, now);
			if (is_datagram_proto(ctx->proto)) {
				reply_value->flags |= FORWARD_FLOW_FLAG_COUNTED;
				count_udp_now = 1;
			}
			if (update_flow_v4_in_bank(flow_bank, &reply_or_nat.flow, reply_value, BPF_NOEXIST) < 0)
				return TC_ACT_SHOT;
			created_reply = 1;
			bump_kernel_flow_occupancy();
		}
	} else {
		/* A new mapping, which the egress NAT new-flow program opens. */
		if (egress_nat_reply_to_host_socket_v4(skb, ctx))
			return TC_ACT_OK;
		if (ctx->proto == IPPROTO_TCP && !is_initial_tcp_syn(ctx))
			return TC_ACT_SHOT;
		bpf_tail_call(skb, &tc_egress_nat_new_chain_v4, FORWARD_TC_EGRESS_NAT_NEW_V4);
		return TC_ACT_SHOT;
	}

	if (is_datagram_proto(ctx->proto)) {
		if (front_value->last_seen_ns == 0 || now < front_value->last_seen_ns || (now - front_value->last_seen_ns) >= FORWARD_UDP_FLOW_REFRESH_NS) {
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
			if (front_value->last_seen_ns == 0 || now < front_value->last_seen_ns || (now - front_value->last_seen_ns) >= FORWARD_TCP_FLOW_REFRESH_NS) {
				front_value->last_seen_ns = now;
				update_front = 1;
			} else if ((now - front_value->last_seen_ns) >= FORWARD_TC_FAST_PATH_WINDOW_NS) {
				/* Reopens the fast-path window now that the pair was checked. */
				touch_front = 1;
			}
			if (!created_reply && (reply_value->last_seen_ns == 0 || now < reply_value->last_seen_ns || (now - reply_value->last_seen_ns) >= FORWARD_TCP_FLOW_REFRESH_NS)) {
				reply_value->last_seen_ns = now;
				update_reply = 1;
			}
		}
	}

	if (update_front) {
		if (!created_reply && front_flow) {
			write_flow_v4(front_flow, front_value);
		} else {
			build_full_cone_front_flow_key(skb, ctx, &reply_or_nat.flow);
			if (store_flow_v4_in_bank(flow_bank, &reply_or_nat.flow, front_value) < 0)
				return TC_ACT_SHOT;
		}
	} else if (touch_front && front_flow) {
		touch_flow_v4(front_flow, front_value->session_id, now);
	}
	if (update_reply) {
		if (!created_reply && reply_flow) {
			write_flow_v4(reply_flow, reply_value);
		} else {
			build_reply_flow_key_from_front(rule, front_value, ctx->proto, &reply_or_nat.flow);
			if (store_flow_v4_in_bank(flow_bank, &reply_or_nat.flow, reply_value) < 0)
				return TC_ACT_SHOT;
		}
	}
	if (created_reply || update_front || update_reply) {
		build_nat_port_key(rule->out_ifindex, front_value->nat_addr, front_value->nat_port, ctx->proto, &reply_or_nat.nat);
		ensure_nat_port_owner_v4(flow_bank, &reply_or_nat.nat, rule->rule_id, front_value->session_id);
	}
	if (count_udp_now)
		bump_rule_datagram_nat(rule->rule_id, ctx->proto);
	if (FORWARD_RULE_TRAFFIC_ENABLED(rule))
		add_rule_traffic_bytes(rule->rule_id, FORWARD_GET_PAYLOAD_LEN(ctx), 0);
	build_reply_flow_key_from_front(rule, front_value, ctx->proto, &reply_or_nat.flow);
	close_reply_key = reply_or_nat.flow;
	update_reply_l2_cache_v4(skb, &reply_or_nat.flow, nat_cfg_flags);

	{
		int action = egress_nat_check_mtu_v4(skb, ctx, rule, front_value->nat_addr, front_value->nat_port,
			bpf_ntohl(ctx->dst_addr), ctx->dst_port, 0, 1);

		if (action != FORWARD_TC_MTU_FITS)
			return action;
	}
	mark_lan_sender_v4(skb, ctx->src_addr, nat_cfg_flags & FORWARD_NAT_CONFIG_FLAG_MARK_LAN_SENDER);
	if (rewrite_l4_snat(skb, ctx, front_value->nat_addr, front_value->nat_port) < 0)
		return TC_ACT_SHOT;

	{
		int action = send_egress_nat_forward(skb, ctx, rule, front_value->nat_addr, front_value->nat_port,
			bpf_ntohl(ctx->dst_addr), ctx->dst_port, nat_cfg_flags);

		if (close_complete && action == TC_ACT_REDIRECT)
			delete_fullnat_state(flow_bank, &close_reply_key, reply_value, ctx->proto);
		return action;
	}
}

static __always_inline int handle_egress_nat_forward(struct __sk_buff *skb, const struct packet_ctx *ctx, const struct rule_value_v4 *rule)
{
	if (is_full_cone_egress_nat_rule(rule))
		return handle_egress_nat_forward_full_cone(skb, ctx, rule);
	return handle_egress_nat_forward_non_full_cone(skb, ctx, rule);
}

/*
 * Where a reply leaves: the interface the flow came in by, or its bridge when
 * that is a bridge port. A port has no route of its own, so the FIB finds
 * nothing through it and a neighbour lookup there never resolves; the bridge
 * forwards to the port. Egress NAT flows come in by ports, and so do hairpin
 * flows of a guest behind a port-scoped egress NAT rule.
 */
static __always_inline __u32 resolve_reply_redirect_ifindex(const struct flow_value_v4 *reply_value)
{
	if (!reply_value)
		return 0;
	return resolve_parent_ifindex(reply_value->in_ifindex);
}

/*
 * A transparent reply inside its entry's fast-path window (the window's first
 * packet looked the next hop up): the next hop the FIB resolved, if the
 * packet fits it, and the flow cache's record of it in the entry. Only this
 * direction is recorded: the entry is keyed by the reply, and a forward packet
 * finds it through its rule (try_transparent_forward_fast_v4). flow is a
 * checked copy of the entry under flow_key.
 */
static __always_inline const struct tc_l2_value_v4 *transparent_reply_fast_hop_v4(struct __sk_buff *skb, const struct packet_ctx *ctx, const struct flow_value_v4 *flow, __u8 bank, const struct flow_key_v4 *flow_key, __u32 nat_cfg_flags, __u64 now)
{
	const struct tc_l2_value_v4 *l2;

	if (tcp_packet_changes_state(ctx) || (ctx->ip_flags & FORWARD_IP_FLAG_FIRST_FRAGMENT) != 0)
		return 0;
	if (ctx->proto == IPPROTO_TCP && (flow->flags & FORWARD_FLOW_FLAG_REPLY_SEEN) == 0)
		return 0;
	if (prefer_reply_l2_cache(nat_cfg_flags) || prefer_redirect_neigh_fast(nat_cfg_flags))
		return 0;
	l2 = lookup_confirmed_tc_l2_v4(skb, ctx, resolve_reply_redirect_ifindex(flow), flow->front_addr, bpf_ntohl(ctx->dst_addr), now);
	/* See fullnat_forward_fast_hop_v4. */
	asm volatile("" : "+r"(l2));
	if (!l2)
		return 0;
	if (bank == FORWARD_TC_FLOW_BANK_ACTIVE && (!flow_fast_current_v4(flow) || l2->max_len > flow->fast.max_len))
		remember_flow_fast_v4(skb, ctx, lookup_flow_v4_in_bank(FORWARD_TC_FLOW_BANK_ACTIVE, flow_key),
			flow->session_id, l2, 0, 0);
	return l2;
}

static __always_inline int handle_transparent_reply(struct __sk_buff *skb, const struct packet_ctx *ctx, const struct flow_key_v4 *flow_key, struct flow_value_v4 *flow, __u8 flow_bank)
{
	struct flow_value_v4 *flow_value = lookup_scratch_flow_v4();
	struct redirect_target_v4 redirect = {};
	const struct tc_l2_value_v4 *l2 = 0;
	__u64 now = 0;
	int update_flow = 0;
	int touch_flow = 0;
	int count_tcp_now = 0;
	int close_complete = 0;
	__u8 bank = flow_bank & FORWARD_TC_FLOW_BANK_MASK;
	int flow_live = (flow_bank & FORWARD_TC_FLOW_BANK_DISPATCH_SNAPSHOT) == 0;
	__u32 nat_cfg_flags = load_kernel_nat_config_flags();

	if (!flow_value)
		return TC_ACT_SHOT;
	/* A dispatch snapshot was checked when it was taken. */
	if (!flow_live)
		*flow_value = *flow;
	else if (copy_flow_v4(flow, flow_key, flow_value) < 0)
		return TC_ACT_SHOT;

	if (is_datagram_proto(ctx->proto)) {
		now = bpf_ktime_get_ns();
		if (forward_flow_idle_expired(now, flow_value->last_seen_ns, FORWARD_DATAGRAM_FLOW_IDLE_NS(ctx->proto))) {
			if (delete_flow_v4_session_in_bank(bank, flow_key, flow_value->session_id) == 0) {
				if ((flow_value->flags & FORWARD_FLOW_FLAG_COUNTED) != 0)
					drop_rule_datagram_nat(flow_value->rule_id, ctx->proto);
				drop_kernel_flow_occupancy();
			}
			return TC_ACT_OK;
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
		} else if (!tcp_packet_changes_state(ctx) && (now - flow_value->last_seen_ns) >= FORWARD_TC_FAST_PATH_WINDOW_NS) {
			/* Reopens the fast-path window now that the entry was checked. */
			touch_flow = 1;
		}
		if (!close_complete && tcp_packet_has_fin(ctx->proto, ctx->tcp_flags)) {
			mark_tcp_flow_closing_v4(flow_value, FORWARD_FLOW_FLAG_REPLY_CLOSING, now);
			update_flow = 1;
		} else if (!close_complete && tcp_flow_close_complete(flow_value->flags, ctx->proto, ctx->tcp_flags)) {
			close_complete = 1;
		}
	}

	if (update_flow) {
		if (flow_live)
			write_flow_v4(flow, flow_value);
		else if (store_flow_v4_in_bank(bank, flow_key, flow_value) < 0)
			return TC_ACT_SHOT;
	} else if (touch_flow) {
		touch_flow_v4(flow_live ? flow : lookup_flow_v4_in_bank(bank, flow_key), flow_value->session_id, now);
	} else if (!close_complete && flow_within_fast_path_window(flow_value, now)) {
		l2 = transparent_reply_fast_hop_v4(skb, ctx, flow_value, bank, flow_key, nat_cfg_flags, now);
	}
	if (count_tcp_now)
		bump_rule_tcp_active(flow_value->rule_id);
	if (FORWARD_FLOW_TRAFFIC_ENABLED(flow_value))
		add_rule_traffic_bytes(flow_value->rule_id, 0, FORWARD_GET_PAYLOAD_LEN(ctx));

	mark_lan_sender_v4(skb, ctx->src_addr, nat_cfg_flags & FORWARD_NAT_CONFIG_FLAG_MARK_LAN_SENDER);
	if (rewrite_l4_snat(skb, ctx, flow_value->front_addr, flow_value->front_port) < 0)
		return TC_ACT_SHOT;
	if (l2)
		return redirect_tc_l2_v4(skb, l2);

	redirect.ifindex = resolve_reply_redirect_ifindex(flow_value);
	{
		int action = redirect_reply_l2_cache_v4(skb, ctx, flow_key, redirect.ifindex, nat_cfg_flags);

		if (action == TC_ACT_REDIRECT) {
			if (close_complete && delete_flow_v4_session_in_bank(bank, flow_key, flow_value->session_id) == 0) {
				drop_kernel_flow_occupancy();
				if ((flow_value->flags & FORWARD_FLOW_FLAG_COUNTED) != 0)
					drop_rule_tcp_active(flow_value->rule_id);
			}
			return action;
		}
		if (ctx->l3_off == 0)
			return TC_ACT_SHOT;
	}

	redirect.src_addr = flow_value->front_addr;
	redirect.dst_addr = bpf_ntohl(ctx->dst_addr);
	redirect.src_port = flow_value->front_port;
	redirect.dst_port = ctx->dst_port;
	{
		int action = redirect_ifindex_l2(skb, ctx, &redirect, nat_cfg_flags, TC_REDIRECT_CONFIRM);

		if (close_complete && action == TC_ACT_REDIRECT &&
			delete_flow_v4_session_in_bank(bank, flow_key, flow_value->session_id) == 0) {
			drop_kernel_flow_occupancy();
			if ((flow_value->flags & FORWARD_FLOW_FLAG_COUNTED) != 0)
				drop_rule_tcp_active(flow_value->rule_id);
		}
		return action;
	}
}

/*
 * Established NAT reply traffic whose reply entry took the full path within
 * the fast-path window: translate and send it without the front entry lookup,
 * refresh or close tracking. The first reply of a TCP flow, SYN/FIN/RST and a
 * stale window take the full path.
 */
static __always_inline int try_fullnat_reply_fast(struct __sk_buff *skb, const struct packet_ctx *ctx, const struct flow_key_v4 *reply_key, const struct flow_value_v4 *flow, __u8 bank, __u64 now, __u32 nat_cfg_flags)
{
	const struct tc_l2_value_v4 *l2 = 0;
	int full_cone = is_full_cone_flow(flow);
	__u32 ifindex;
	__u32 src_addr;
	int action;

	/* The slow path records a first fragment for the rest of its datagram. */
	if ((ctx->ip_flags & FORWARD_IP_FLAG_FIRST_FRAGMENT) != 0)
		return FORWARD_TC_SLOW_PATH;
	if (tcp_packet_changes_state(ctx)) {
		struct flow_key_v4 front_key = {};

		/* A full-cone front entry serves every destination of its source. */
		front_key.ifindex = flow->in_ifindex;
		front_key.src_addr = flow->client_addr;
		front_key.src_port = flow->client_port;
		if (!full_cone) {
			front_key.dst_addr = flow->front_addr;
			front_key.dst_port = flow->front_port;
		}
		front_key.proto = ctx->proto;
		forget_flow_fast_v4(reply_key ? lookup_flow_v4_in_bank(bank, reply_key) : 0, &front_key);
		return FORWARD_TC_SLOW_PATH;
	}
	if (!flow_within_fast_path_window(flow, now))
		return FORWARD_TC_SLOW_PATH;
	if (ctx->proto == IPPROTO_TCP && (flow->flags & FORWARD_FLOW_FLAG_REPLY_SEEN) == 0)
		return FORWARD_TC_SLOW_PATH;
	if (ctx->l3_off == 0)
		return FORWARD_TC_SLOW_PATH;
	ifindex = resolve_reply_redirect_ifindex(flow);
	if (!ifindex)
		return FORWARD_TC_SLOW_PATH;
	src_addr = full_cone ? bpf_ntohl(ctx->src_addr) : flow->front_addr;
	if (!prefer_reply_l2_cache(nat_cfg_flags) && !prefer_redirect_neigh_fast(nat_cfg_flags)) {
		l2 = lookup_tc_l2_v4(skb, ctx, ifindex, src_addr, flow->client_addr);
		if (!l2)
			return FORWARD_TC_SLOW_PATH;
	}
	if (FORWARD_FLOW_TRAFFIC_ENABLED(flow))
		add_rule_traffic_bytes(flow->rule_id, 0, FORWARD_GET_PAYLOAD_LEN(ctx));
	if (bank == FORWARD_TC_FLOW_BANK_ACTIVE && reply_key &&
		 (!flow_fast_current_v4(flow) || (l2 && l2->max_len > flow->fast.max_len)))
		remember_flow_fast_v4(skb, ctx, lookup_flow_v4_in_bank(FORWARD_TC_FLOW_BANK_ACTIVE, reply_key),
			flow->session_id, l2, 0, 0);
	if (!full_cone) {
		if (!is_egress_nat_flow(flow))
			mark_lan_sender_v4(skb, ctx->src_addr, nat_cfg_flags & FORWARD_NAT_CONFIG_FLAG_MARK_LAN_SENDER);
		if (rewrite_l4_snat(skb, ctx, flow->front_addr, flow->front_port) < 0)
			return TC_ACT_SHOT;
	}
	if (rewrite_l4_dnat(skb, ctx, flow->client_addr, flow->client_port) < 0)
		return TC_ACT_SHOT;
	if (l2)
		return redirect_tc_l2_v4(skb, l2);
	action = redirect_reply_l2_cache_v4(skb, ctx, reply_key, ifindex, nat_cfg_flags);
	if (action == TC_ACT_REDIRECT)
		return action;
	{
		struct redirect_target_v4 redirect = {};

		redirect.ifindex = ifindex;
		redirect.src_addr = src_addr;
		redirect.dst_addr = flow->client_addr;
		redirect.src_port = full_cone ? ctx->src_port : flow->front_port;
		redirect.dst_port = flow->client_port;
		return redirect_ifindex_l2(skb, ctx, &redirect, nat_cfg_flags, 1);
	}
}

/*
 * Counts the handshake that this SYN-ACK completes on the far side (see
 * tcp_latency_v4). reply is the flow's reply entry as the SYN left it, so its
 * last_seen_ns is when that passed: a SYN that is sent again does not renew
 * it.
 */
static __always_inline void note_tcp_latency_v4(const struct packet_ctx *ctx, const struct flow_key_v4 *reply_key, const struct flow_value_v4 *reply)
{
	const __u8 syn_ack = FORWARD_TCP_FLAG_SYN | FORWARD_TCP_FLAG_ACK;
	struct tc_scratch_keys *keys = lookup_scratch_keys();
	struct tcp_latency_value *value;
	struct tcp_latency_window *window;
	__u64 now = forward_ktime_get_ns_precise();
	__u64 us;
	__u32 bucket = 0;
	__u32 slot = now >> FORWARD_TCP_LATENCY_SLOT_SHIFT;

	if (!keys || (reply->flags & FORWARD_FLOW_FLAG_EGRESS_NAT) == 0 || (ctx->tcp_flags & syn_ack) != syn_ack)
		return;
	if (reply->last_seen_ns == 0 || now <= reply->last_seen_ns)
		return;
	us = (now - reply->last_seen_ns) / 1000;

	keys->latency_key.ifindex = reply_key->ifindex;
	keys->latency_key.terminal = reply->terminal;
	value = bpf_map_lookup_elem(&tcp_latency_v4, &keys->latency_key);
	if (!value) {
		bpf_map_update_elem(&tcp_latency_v4, &keys->latency_key, &keys->latency_zero, BPF_NOEXIST);
		value = bpf_map_lookup_elem(&tcp_latency_v4, &keys->latency_key);
		if (!value)
			return;
	}
	window = &value->windows[slot & 1];
	if (window->slot != slot) {
		__builtin_memset(window, 0, sizeof(*window));
		window->slot = slot;
	}
	if (us >= FORWARD_TCP_LATENCY_LATE_US) {
		window->late++;
		return;
	}
	if (us >= 256) {
		__u32 v = us >> 7;

		/* v becomes 2 or 3: the leading bit and the one that halves its range. */
		bucket = 1;
		if (v >= 2 << 8) {
			v >>= 8;
			bucket += 16;
		}
		if (v >= 2 << 4) {
			v >>= 4;
			bucket += 8;
		}
		if (v >= 2 << 2) {
			v >>= 2;
			bucket += 4;
		}
		if (v >= 2 << 1) {
			v >>= 1;
			bucket += 2;
		}
		bucket += v & 1;
	}
	/* The verifier does not follow the sum above. */
	asm volatile("" : "+r"(bucket));
	if (bucket < FORWARD_TCP_LATENCY_BUCKETS)
		window->buckets[bucket]++;
}

static __always_inline int handle_fullnat_reply(struct __sk_buff *skb, const struct packet_ctx *ctx, const struct flow_key_v4 *reply_key, struct flow_value_v4 *flow, __u8 flow_bank)
{
	struct flow_key_v4 front_key = {};
	struct flow_value_v4 *reply_value;
	struct flow_value_v4 *front_value;
	struct redirect_target_v4 redirect = {};
	struct flow_value_v4 *front_flow;
	__u64 now = bpf_ktime_get_ns();
	int full_cone = is_full_cone_flow(flow);
	int update_front = 0;
	int update_reply = 0;
	int touch_reply = 0;
	int count_tcp_now = 0;
	int recreated_front = 0;
	int close_complete = 0;
	__u8 bank = flow_bank & FORWARD_TC_FLOW_BANK_MASK;
	int flow_live = (flow_bank & FORWARD_TC_FLOW_BANK_DISPATCH_SNAPSHOT) == 0;
	__u32 nat_cfg_flags = load_kernel_nat_config_flags();
	int fast;

	reply_value = lookup_scratch_flow_v4();
	front_value = lookup_scratch_flow_aux_v4();
	if (!reply_value || !front_value)
		return TC_ACT_SHOT;
	/* A dispatch snapshot was checked when it was taken. */
	if (!flow_live)
		*reply_value = *flow;
	else if (copy_flow_v4(flow, reply_key, reply_value) < 0)
		return TC_ACT_SHOT;
	if (!terminal_admit(skb, ctx, &reply_value->terminal, FORWARD_TERMINAL_DOWN)) {
		remember_ipv4_fragment(skb, ctx, 0, 0, 0,
			FORWARD_TC_FRAGMENT_DROP | FORWARD_TC_FRAGMENT_DOWN | reply_value->terminal << FORWARD_TC_FRAGMENT_TERMINAL_SHIFT);
		return TC_ACT_SHOT;
	}
	fast = try_fullnat_reply_fast(skb, ctx, reply_key, reply_value, bank, now, nat_cfg_flags);
	if (fast != FORWARD_TC_SLOW_PATH)
		return fast;
	__builtin_memset(front_value, 0, sizeof(*front_value));

	if (is_datagram_proto(ctx->proto)) {
		if (forward_flow_idle_expired(now, reply_value->last_seen_ns, FORWARD_DATAGRAM_FLOW_IDLE_NS(ctx->proto))) {
			delete_fullnat_state(bank, reply_key, reply_value, ctx->proto);
			return TC_ACT_OK;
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
	front_flow = lookup_flow_v4_in_bank(bank, &front_key);
	if (copy_flow_v4_session(front_flow, reply_value->session_id, front_value) == 0 &&
		(full_cone ? is_full_cone_front_flow(front_value) : is_fullnat_front_flow(front_value))) {
		/* front_value holds the flow's front entry. */
	} else {
		*front_value = *reply_value;
		front_value->flags |= FORWARD_FLOW_FLAG_FRONT_ENTRY;
		front_value->flags |= FORWARD_FLOW_FLAG_FULL_NAT;
		if (full_cone)
			front_value->flags |= FORWARD_FLOW_FLAG_FULL_CONE;
		update_front = 1;
		recreated_front = 1;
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
			if (FORWARD_TCP_LATENCY_ON)
				note_tcp_latency_v4(ctx, reply_key, reply_value);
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
			} else if ((now - reply_value->last_seen_ns) >= FORWARD_TC_FAST_PATH_WINDOW_NS) {
				/* Reopens the fast-path window now that the pair was checked. */
				touch_reply = 1;
			}
			if (front_value->last_seen_ns == 0 || now < front_value->last_seen_ns || (now - front_value->last_seen_ns) >= FORWARD_TCP_FLOW_REFRESH_NS) {
				front_value->last_seen_ns = now;
				update_front = 1;
			}
		}
	}

	if (update_front) {
		if (recreated_front || !front_flow) {
			if (update_flow_v4_in_bank(bank, &front_key, front_value, BPF_NOEXIST) < 0)
				return TC_ACT_SHOT;
		} else {
			write_flow_v4(front_flow, front_value);
		}
		if (recreated_front)
			bump_kernel_flow_occupancy();
	}
	if (update_reply) {
		if (recreated_front || !flow_live) {
			if (store_flow_v4_in_bank(bank, reply_key, reply_value) < 0)
				return TC_ACT_SHOT;
		} else {
			write_flow_v4(flow, reply_value);
		}
	} else if (touch_reply && !recreated_front) {
		touch_flow_v4(flow_live ? flow : lookup_flow_v4_in_bank(bank, reply_key), reply_value->session_id, now);
	}
	if (count_tcp_now)
		bump_rule_tcp_active(reply_value->rule_id);
	if (FORWARD_FLOW_TRAFFIC_ENABLED(reply_value))
		add_rule_traffic_bytes(reply_value->rule_id, 0, FORWARD_GET_PAYLOAD_LEN(ctx));

	if (!full_cone) {
		if (!is_egress_nat_flow(reply_value))
			mark_lan_sender_v4(skb, ctx->src_addr, nat_cfg_flags & FORWARD_NAT_CONFIG_FLAG_MARK_LAN_SENDER);
		if (rewrite_l4_snat(skb, ctx, reply_value->front_addr, reply_value->front_port) < 0)
			return TC_ACT_SHOT;
	}
	if (rewrite_l4_dnat(skb, ctx, reply_value->client_addr, reply_value->client_port) < 0)
		return TC_ACT_SHOT;

	redirect.ifindex = resolve_reply_redirect_ifindex(reply_value);
	{
		int action = redirect_reply_l2_cache_v4(skb, ctx, reply_key, redirect.ifindex, nat_cfg_flags);

		if (action == TC_ACT_REDIRECT) {
			if (close_complete)
				delete_fullnat_state(bank, reply_key, reply_value, ctx->proto);
			return action;
		}
		if (ctx->l3_off == 0)
			return TC_ACT_SHOT;
	}
	redirect.dst_addr = reply_value->client_addr;
	redirect.dst_port = reply_value->client_port;
	redirect.fragment = FORWARD_TC_FRAGMENT_DOWN | reply_value->terminal << FORWARD_TC_FRAGMENT_TERMINAL_SHIFT;
	if (full_cone) {
		redirect.src_addr = bpf_ntohl(ctx->src_addr);
		redirect.src_port = ctx->src_port;
	} else {
		redirect.src_addr = reply_value->front_addr;
		redirect.src_port = reply_value->front_port;
	}
	{
		int action = redirect_ifindex_l2(skb, ctx, &redirect, nat_cfg_flags, 1);

		if (close_complete && action == TC_ACT_REDIRECT)
			delete_fullnat_state(bank, reply_key, reply_value, ctx->proto);
		return action;
	}
}

static __always_inline int handle_fullnat_forward_v6(struct __sk_buff *skb, const struct packet_ctx_v6 *ctx, const struct rule_value_v6 *rule)
{
	struct tc_scratch_keys *keys = lookup_scratch_keys();
	union flow_nat_key_v6 *reply_or_nat;
	struct flow_key_v6 *close_reply_key = lookup_scratch_flow_key_v6();
	struct flow_value_v6 *front_value = lookup_scratch_flow_v6();
	struct flow_value_v6 *reply_value = lookup_scratch_flow_aux_v6();
	struct flow_value_v6 *front_flow;
	struct flow_value_v6 *reply_flow = 0;
	__u64 now = bpf_ktime_get_ns();
	__u64 session_id = new_flow_session_id();
	__u16 nat_port = 0;
	__u8 created_front = 0;
	__u8 created_reply = 0;
	__u8 update_front = 0;
	__u8 update_reply = 0;
	__u8 touch_front = 0;
	__u8 new_session = 0;
	__u8 count_udp_now = 0;
	__u8 flow_bank = FORWARD_TC_FLOW_BANK_ACTIVE;
	const struct tc_l2_value_v4 *l2 = 0;
	int close_complete = 0;

	if (!keys || !close_reply_key || !front_value || !reply_value)
		return TC_ACT_SHOT;
	reply_or_nat = &keys->reply_or_nat_v6;
	__builtin_memset(reply_or_nat, 0, sizeof(*reply_or_nat));
	__builtin_memset(front_value, 0, sizeof(*front_value));
	__builtin_memset(reply_value, 0, sizeof(*reply_value));

	build_front_flow_key_v6(skb, ctx, &reply_or_nat->flow);
	front_flow = lookup_flow_v6_active_or_old(&reply_or_nat->flow, &flow_bank);
	if (is_fullnat_front_flow_v6(front_flow) && !flow_matches_rule_v6(front_flow, rule)) {
		if (delete_flow_v6_session_in_bank(flow_bank, &reply_or_nat->flow, front_flow->session_id) == 0)
			drop_kernel_flow_occupancy();
		return TC_ACT_SHOT;
	}
	if (is_fullnat_front_flow_v6(front_flow)) {
		/* See copy_flow_v6. */
		if (copy_flow_v6(front_flow, &reply_or_nat->flow, front_value) < 0)
			return TC_ACT_SHOT;
		if (ipv6_addr_is_zero(front_value->nat_addr))
			copy_ipv6_addr(front_value->nat_addr, rule->nat_addr);

		build_reply_flow_key_from_front_v6(rule, front_value, ctx->proto, &reply_or_nat->flow);
		reply_flow = lookup_flow_v6_in_bank(flow_bank, &reply_or_nat->flow);
		if (is_fullnat_reply_flow_v6(reply_flow) && copy_flow_v6_session(reply_flow, front_value->session_id, reply_value) == 0) {
			/* reply_value holds the flow's reply entry. */
		} else {
			init_fullnat_reply_value_v6(reply_value, front_value, now);
			if (is_datagram_proto(ctx->proto)) {
				reply_value->flags |= FORWARD_FLOW_FLAG_COUNTED;
				count_udp_now = 1;
			}
			if (update_flow_v6_in_bank(flow_bank, &reply_or_nat->flow, reply_value, BPF_NOEXIST) < 0)
				return TC_ACT_SHOT;
			created_reply = 1;
			bump_kernel_flow_occupancy();
		}

		build_reply_flow_key_from_front_v6(rule, front_value, ctx->proto, close_reply_key);
		build_nat_peer_key_from_reply_v6(close_reply_key, &reply_or_nat->peer);
		if (!flow_nat_owner_present_v6(flow_bank, &reply_or_nat->peer, front_value->flags))
			ensure_flow_nat_owner_v6(flow_bank, &reply_or_nat->peer, front_value->flags, rule->rule_id, front_value->session_id);
	} else {
		if (ctx->proto == IPPROTO_TCP && !is_initial_tcp_syn_v6(ctx))
			return TC_ACT_SHOT;
		if (reserve_nat_peer_v6(rule, ctx, &reply_or_nat->peer, &nat_port, session_id) < 0)
			return TC_ACT_SHOT;

		init_fullnat_front_value_v6(front_value, rule, ctx, (__u32)skb->ifindex, nat_port, session_id);
		front_value->flags |= FORWARD_FLOW_FLAG_NAT_PEER;
		if (FORWARD_RULE_TRAFFIC_ENABLED(rule))
			front_value->flags |= FORWARD_FLOW_FLAG_TRAFFIC_STATS;
		if (ctx->closing) {
			front_value->flags |= FORWARD_FLOW_FLAG_FRONT_CLOSING;
			front_value->front_close_seen_ns = now;
		}
		front_value->last_seen_ns = now;
		build_front_flow_key_v6(skb, ctx, &reply_or_nat->flow);
		if (update_flow_v6_in_bank(FORWARD_TC_FLOW_BANK_ACTIVE, &reply_or_nat->flow, front_value, BPF_NOEXIST) < 0) {
			build_reply_flow_key_from_front_v6(rule, front_value, ctx->proto, close_reply_key);
			build_nat_peer_key_from_reply_v6(close_reply_key, &reply_or_nat->peer);
			if (delete_nat_peer_v6_session_in_bank(FORWARD_TC_FLOW_BANK_ACTIVE, &reply_or_nat->peer, session_id) == 0)
				drop_kernel_nat_occupancy();

			build_front_flow_key_v6(skb, ctx, &reply_or_nat->flow);
			front_flow = lookup_flow_v6_active_or_old(&reply_or_nat->flow, &flow_bank);
			if (!is_fullnat_front_flow_v6(front_flow) || !flow_matches_rule_v6(front_flow, rule))
				return TC_ACT_SHOT;
			if (copy_flow_v6(front_flow, &reply_or_nat->flow, front_value) < 0)
				return TC_ACT_SHOT;
			if (ipv6_addr_is_zero(front_value->nat_addr))
				copy_ipv6_addr(front_value->nat_addr, rule->nat_addr);
		} else {
			created_front = 1;
			new_session = 1;
			bump_kernel_flow_occupancy();
		}

		build_reply_flow_key_from_front_v6(rule, front_value, ctx->proto, &reply_or_nat->flow);
		reply_flow = lookup_flow_v6_in_bank(flow_bank, &reply_or_nat->flow);
		if (is_fullnat_reply_flow_v6(reply_flow) && copy_flow_v6_session(reply_flow, front_value->session_id, reply_value) == 0) {
			/* reply_value holds the flow's reply entry. */
		} else {
			init_fullnat_reply_value_v6(reply_value, front_value, now);
			if (is_datagram_proto(ctx->proto)) {
				reply_value->flags |= FORWARD_FLOW_FLAG_COUNTED;
				count_udp_now = 1;
			}
			if (update_flow_v6_in_bank(flow_bank, &reply_or_nat->flow, reply_value, BPF_NOEXIST) < 0) {
				if (created_front) {
					build_front_flow_key_v6(skb, ctx, &reply_or_nat->flow);
					if (delete_flow_v6_session_in_bank(FORWARD_TC_FLOW_BANK_ACTIVE, &reply_or_nat->flow, session_id) == 0)
						drop_kernel_flow_occupancy();
					build_reply_flow_key_from_front_v6(rule, front_value, ctx->proto, close_reply_key);
					build_nat_peer_key_from_reply_v6(close_reply_key, &reply_or_nat->peer);
					if (delete_nat_peer_v6_session_in_bank(FORWARD_TC_FLOW_BANK_ACTIVE, &reply_or_nat->peer, session_id) == 0)
						drop_kernel_nat_occupancy();
				}
				return TC_ACT_SHOT;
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
		int close_action = update_port_forward_close_v6(front_value, reply_value, ctx->proto, ctx->tcp_flags, now);

		if (close_action == FORWARD_TCP_CLOSE_UPDATE) {
			update_front = 1;
			update_reply = 1;
		} else if (close_action == FORWARD_TCP_CLOSE_DELETE) {
			close_complete = 1;
		} else {
			if (!created_front && (front_value->last_seen_ns == 0 || now < front_value->last_seen_ns || (now - front_value->last_seen_ns) >= FORWARD_TCP_FLOW_REFRESH_NS)) {
				front_value->last_seen_ns = now;
				update_front = 1;
			} else if (!created_front && (now - front_value->last_seen_ns) >= FORWARD_TC_FAST_PATH_WINDOW_NS) {
				/* Reopens the fast-path window now that the pair was checked. */
				touch_front = 1;
			}
			if (!created_reply && (reply_value->last_seen_ns == 0 || now < reply_value->last_seen_ns || (now - reply_value->last_seen_ns) >= FORWARD_TCP_FLOW_REFRESH_NS)) {
				reply_value->last_seen_ns = now;
				update_reply = 1;
			}
		}
	}

	if (update_front) {
		if (!created_front && !created_reply && front_flow) {
			write_flow_v6(front_flow, front_value);
		} else {
			build_front_flow_key_v6(skb, ctx, &reply_or_nat->flow);
			if (store_flow_v6_in_bank(flow_bank, &reply_or_nat->flow, front_value) < 0)
				return TC_ACT_SHOT;
		}
	} else if (touch_front) {
		touch_flow_v6(front_flow, front_value->session_id, now);
	} else if (!created_front && !created_reply && !close_complete && flow_within_fast_path_window_v6(front_value, now)) {
		l2 = fullnat_forward_fast_hop_v6(skb, ctx, rule, front_value,
			flow_bank == FORWARD_TC_FLOW_BANK_ACTIVE ? front_flow : 0);
	}
	if (update_reply) {
		if (!created_front && !created_reply && reply_flow) {
			write_flow_v6(reply_flow, reply_value);
		} else {
			build_reply_flow_key_from_front_v6(rule, front_value, ctx->proto, &reply_or_nat->flow);
			if (store_flow_v6_in_bank(flow_bank, &reply_or_nat->flow, reply_value) < 0)
				return TC_ACT_SHOT;
		}
	}
	if (!created_front && (created_reply || update_front || update_reply)) {
		build_reply_flow_key_from_front_v6(rule, front_value, ctx->proto, close_reply_key);
		build_nat_peer_key_from_reply_v6(close_reply_key, &reply_or_nat->peer);
		ensure_flow_nat_owner_v6(flow_bank, &reply_or_nat->peer, front_value->flags, rule->rule_id, front_value->session_id);
	}
	if (new_session)
		bump_rule_total_conns(rule->rule_id);
	if (count_udp_now)
		bump_rule_datagram_nat(rule->rule_id, ctx->proto);
	if (FORWARD_RULE_TRAFFIC_ENABLED(rule))
		add_rule_traffic_bytes(rule->rule_id, FORWARD_GET_PAYLOAD_LEN(ctx), 0);

	if (rewrite_l4_snat_v6(skb, ctx, front_value->nat_addr, front_value->nat_port) < 0)
		return TC_ACT_SHOT;
	if (rewrite_l4_dnat_v6(skb, ctx, rule->backend_addr, rule->backend_port) < 0)
		return TC_ACT_SHOT;
	if (l2)
		return redirect_tc_l2_v4(skb, l2);

	build_reply_flow_key_from_front_v6(rule, front_value, ctx->proto, close_reply_key);
	if ((rule->flags & (FORWARD_RULE_FLAG_BRIDGE_L2 | FORWARD_RULE_FLAG_PREPARED_L2)) != 0) {
		int action = redirect_prepared_l2_ifindex_v6(skb, rule);

		if (close_complete && action == TC_ACT_REDIRECT)
			delete_fullnat_state_v6(flow_bank, close_reply_key, reply_value, ctx->proto);
		return action;
	}
	reply_or_nat->flow.ifindex = rule->out_ifindex;
	copy_ipv6_addr(reply_or_nat->flow.src_addr, front_value->nat_addr);
	copy_ipv6_addr(reply_or_nat->flow.dst_addr, rule->backend_addr);
	reply_or_nat->flow.src_port = front_value->nat_port;
	reply_or_nat->flow.dst_port = rule->backend_port;
	{
		int action = redirect_ifindex_v6(skb, ctx, (const struct redirect_target_v6 *)&reply_or_nat->flow, 1);

		if (close_complete && action == TC_ACT_REDIRECT)
			delete_fullnat_state_v6(flow_bank, close_reply_key, reply_value, ctx->proto);
		return action;
	}
}

static __always_inline int handle_fullnat_reply_v6(struct __sk_buff *skb, const struct packet_ctx_v6 *ctx, const struct flow_key_v6 *reply_key, struct flow_value_v6 *flow, __u8 flow_bank)
{
	struct flow_key_v6 front_key = {};
	struct flow_value_v6 *reply_value = lookup_scratch_flow_v6();
	struct flow_value_v6 *front_value = lookup_scratch_flow_aux_v6();
	struct flow_value_v6 *front_flow;
	const struct tc_l2_value_v4 *l2 = 0;
	__u64 now = bpf_ktime_get_ns();
	int update_front = 0;
	int update_reply = 0;
	int touch_reply = 0;
	int count_tcp_now = 0;
	int recreated_front = 0;
	int close_complete = 0;
	__u8 bank = flow_bank & FORWARD_TC_FLOW_BANK_MASK;
	int flow_live = (flow_bank & FORWARD_TC_FLOW_BANK_DISPATCH_SNAPSHOT) == 0;

	if (!reply_value || !front_value)
		return TC_ACT_SHOT;
	__builtin_memset(front_value, 0, sizeof(*front_value));
	/* A dispatch snapshot was checked when it was taken. */
	if (!flow_live)
		*reply_value = *flow;
	else if (copy_flow_v6(flow, reply_key, reply_value) < 0)
		return TC_ACT_SHOT;

	if (is_datagram_proto(ctx->proto)) {
		if (forward_flow_idle_expired(now, reply_value->last_seen_ns, FORWARD_DATAGRAM_FLOW_IDLE_NS(ctx->proto))) {
			delete_fullnat_state_v6(bank, reply_key, reply_value, ctx->proto);
			return TC_ACT_OK;
		}
	}

	build_front_flow_key_from_value_v6(reply_value, ctx->proto, &front_key);
	front_flow = lookup_flow_v6_in_bank(bank, &front_key);
	if (copy_flow_v6_session(front_flow, reply_value->session_id, front_value) == 0 && is_fullnat_front_flow_v6(front_value)) {
		/* front_value holds the flow's front entry. */
	} else {
		*front_value = *reply_value;
		front_value->flags |= FORWARD_FLOW_FLAG_FRONT_ENTRY;
		front_value->flags |= FORWARD_FLOW_FLAG_FULL_NAT;
		update_front = 1;
		recreated_front = 1;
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
			} else if ((now - reply_value->last_seen_ns) >= FORWARD_TC_FAST_PATH_WINDOW_NS) {
				/* Reopens the fast-path window now that the pair was checked. */
				touch_reply = 1;
			}
			if (front_value->last_seen_ns == 0 || now < front_value->last_seen_ns || (now - front_value->last_seen_ns) >= FORWARD_TCP_FLOW_REFRESH_NS) {
				front_value->last_seen_ns = now;
				update_front = 1;
			}
		}
	}

	if (update_front) {
		if (recreated_front || !front_flow) {
			if (update_flow_v6_in_bank(bank, &front_key, front_value, BPF_NOEXIST) < 0)
				return TC_ACT_SHOT;
		} else {
			write_flow_v6(front_flow, front_value);
		}
		if (recreated_front)
			bump_kernel_flow_occupancy();
	}
	if (update_reply) {
		if (recreated_front || !flow_live) {
			if (store_flow_v6_in_bank(bank, reply_key, reply_value) < 0)
				return TC_ACT_SHOT;
		} else {
			write_flow_v6(flow, reply_value);
		}
	} else if (touch_reply && !recreated_front) {
		touch_flow_v6(flow_live ? flow : lookup_flow_v6_in_bank(bank, reply_key), reply_value->session_id, now);
	} else if (!recreated_front && !close_complete && flow_within_fast_path_window_v6(reply_value, now)) {
		l2 = fullnat_reply_fast_hop_v6(skb, ctx, reply_value, bank, reply_key);
	}
	if (count_tcp_now)
		bump_rule_tcp_active(reply_value->rule_id);
	if (FORWARD_FLOW_TRAFFIC_ENABLED(reply_value))
		add_rule_traffic_bytes(reply_value->rule_id, 0, FORWARD_GET_PAYLOAD_LEN(ctx));

	if (rewrite_l4_snat_v6(skb, ctx, reply_value->front_addr, reply_value->front_port) < 0)
		return TC_ACT_SHOT;
	if (rewrite_l4_dnat_v6(skb, ctx, reply_value->client_addr, reply_value->client_port) < 0)
		return TC_ACT_SHOT;
	if (l2)
		return redirect_tc_l2_v4(skb, l2);

	front_key.ifindex = reply_value->in_ifindex;
	copy_ipv6_addr(front_key.src_addr, reply_value->front_addr);
	copy_ipv6_addr(front_key.dst_addr, reply_value->client_addr);
	front_key.src_port = reply_value->front_port;
	front_key.dst_port = reply_value->client_port;
	{
		int action = redirect_ifindex_v6(skb, ctx, (const struct redirect_target_v6 *)&front_key, 1);

		if (close_complete && action == TC_ACT_REDIRECT)
			delete_fullnat_state_v6(bank, reply_key, reply_value, ctx->proto);
		return action;
	}
}

static __always_inline int handle_forward_ingress_v4(struct __sk_buff *skb)
{
	struct packet_ctx *ctx = lookup_scratch_ctx_v4();
	struct tc_dispatch_ctx_v4 *dispatch = lookup_tc_dispatch_scratch_v4();
	struct rule_value_v4 *rule;

	if (dispatch) {
		dispatch->plugin_pipeline_active = 0;
		dispatch->policy_active = 0;
	}
	/* Non-matches must fall through so sibling family filters can run. */
	if (!ctx)
		return TC_ACT_UNSPEC;
	__builtin_memset(ctx, 0, sizeof(*ctx));

	if (parse_ipv4_l4(skb, ctx) < 0) {
		if (tc_packet_may_be_icmp_error_v4(skb))
			bpf_tail_call(skb, &tc_icmp_error_chain_v4, FORWARD_TC_ICMP_ERROR_FORWARD);
		if (tc_packet_is_later_fragment_v4(skb))
			bpf_tail_call(skb, &tc_fragment_chain_v4, FORWARD_TC_FRAGMENT_FORWARD);
		return TC_ACT_UNSPEC;
	}

	rule = lookup_rule_v4(skb, ctx);
	if (!rule) {
		return TC_ACT_UNSPEC;
	}

	if (is_passthrough_rule(rule))
		return TC_ACT_OK;
	if (is_egress_nat_rule(rule) && egress_nat_dst_is_local_v4(ctx->dst_addr))
		return TC_ACT_OK;
	if (egress_nat_dst_mac_mismatch(skb, rule))
		return TC_ACT_OK;
	if (rule->flags & FORWARD_RULE_FLAG_DROP)
		return TC_ACT_SHOT;
	if (is_egress_nat_rule(rule)) {
		bpf_tail_call(skb, &tc_prog_chain_v4, FORWARD_TC_PROG_V4_EGRESS_NAT_FORWARD);
		return TC_ACT_UNSPEC;
	}
	if (is_fullnat_rule(rule) && local_dst_mac_mismatch(skb, ctx->rule_wildcard_addr))
		return TC_ACT_OK;
	if (is_fullnat_rule(rule)) {
		bpf_tail_call(skb, &tc_prog_chain_v4, FORWARD_TC_PROG_V4_FULLNAT_FORWARD);
		return TC_ACT_UNSPEC;
	}
	return handle_transparent_forward(skb, ctx, rule);
}

static __always_inline int handle_reply_ingress_v4(struct __sk_buff *skb)
{
	struct packet_ctx *ctx = lookup_scratch_ctx_v4();
	struct tc_dispatch_ctx_v4 *dispatch = lookup_tc_dispatch_scratch_v4();
	struct flow_key_v4 *flow_key = lookup_scratch_flow_key_v4();
	struct flow_value_v4 *flow;
	__u8 flow_bank = FORWARD_TC_FLOW_BANK_ACTIVE;

	/* Non-matches must fall through so sibling family filters can run. */
	if (dispatch) {
		dispatch->plugin_pipeline_active = 0;
		dispatch->policy_active = 0;
	}
	if (!ctx || !flow_key)
		return TC_ACT_UNSPEC;
	__builtin_memset(ctx, 0, sizeof(*ctx));
	__builtin_memset(flow_key, 0, sizeof(*flow_key));

	if (parse_ipv4_l4_any(skb, ctx) < 0) {
		if (tc_packet_may_be_icmp_error_v4(skb))
			bpf_tail_call(skb, &tc_icmp_error_chain_v4, FORWARD_TC_ICMP_ERROR_REPLY);
		if (tc_packet_is_later_fragment_v4(skb))
			bpf_tail_call(skb, &tc_fragment_chain_v4, FORWARD_TC_FRAGMENT_REPLY);
		return TC_ACT_UNSPEC;
	}

	flow_key->ifindex = skb->ifindex;
	flow_key->src_addr = bpf_ntohl(ctx->src_addr);
	flow_key->dst_addr = bpf_ntohl(ctx->dst_addr);
	flow_key->src_port = ctx->src_port;
	flow_key->dst_port = ctx->dst_port;
	flow_key->proto = ctx->proto;

	flow = lookup_reply_flow_v4(flow_key, &flow_bank);
	if (!flow) {
		return TC_ACT_UNSPEC;
	}

	if (is_fullnat_reply_flow(flow)) {
		bpf_tail_call(skb, &tc_prog_chain_v4, FORWARD_TC_PROG_V4_REPLY_FULLNAT);
		return TC_ACT_UNSPEC;
	}
	if ((flow->flags & FORWARD_FLOW_FLAG_FULL_NAT) != 0)
		return TC_ACT_UNSPEC;
	return handle_transparent_reply(skb, ctx, flow_key, flow, flow_bank);
}

static __always_inline void clear_tc_plugin_ctx_v4(void)
{
	struct tc_plugin_ctx_v4 *plugin_ctx = lookup_tc_plugin_ctx_v4();

	if (plugin_ctx)
		__builtin_memset(plugin_ctx, 0, sizeof(*plugin_ctx));
}

static __always_inline void populate_tc_plugin_ctx_v4(struct __sk_buff *skb, const struct packet_ctx *ctx, const struct rule_value_v4 *rule, struct tc_plugin_ctx_v4 *plugin_ctx)
{
	if (!ctx || !rule || !plugin_ctx)
		return;

	plugin_ctx->ifindex = skb->ifindex;
	plugin_ctx->src_addr = bpf_ntohl(ctx->src_addr);
	plugin_ctx->dst_addr = bpf_ntohl(ctx->dst_addr);
	plugin_ctx->rule_id = rule->rule_id;
	plugin_ctx->backend_addr = rule->backend_addr;
	plugin_ctx->out_ifindex = rule->out_ifindex;
	plugin_ctx->nat_addr = rule->nat_addr;
	plugin_ctx->src_port = ctx->src_port;
	plugin_ctx->dst_port = ctx->dst_port;
	plugin_ctx->backend_port = rule->backend_port;
	plugin_ctx->rule_flags = rule->flags;
	plugin_ctx->proto = ctx->proto;
	plugin_ctx->rule_wildcard_addr = ctx->rule_wildcard_addr;
	plugin_ctx->have_rule = 1;
	plugin_ctx->have_flow = 0;
	plugin_ctx->direction = 1;
	plugin_ctx->front_addr = bpf_ntohl(ctx->dst_addr);
	plugin_ctx->client_addr = bpf_ntohl(ctx->src_addr);
	plugin_ctx->front_port = ctx->dst_port;
	plugin_ctx->client_port = ctx->src_port;
	plugin_ctx->nat_port = 0;
}

static __always_inline void populate_tc_plugin_reply_ctx_v4(struct __sk_buff *skb, const struct packet_ctx *ctx, const struct flow_value_v4 *flow, struct tc_plugin_ctx_v4 *plugin_ctx)
{
	if (!ctx || !flow || !plugin_ctx)
		return;

	plugin_ctx->ifindex = skb->ifindex;
	plugin_ctx->src_addr = bpf_ntohl(ctx->src_addr);
	plugin_ctx->dst_addr = bpf_ntohl(ctx->dst_addr);
	plugin_ctx->rule_id = flow->rule_id;
	plugin_ctx->backend_addr = flow->front_addr;
	plugin_ctx->out_ifindex = flow->in_ifindex;
	plugin_ctx->nat_addr = flow->nat_addr;
	plugin_ctx->src_port = ctx->src_port;
	plugin_ctx->dst_port = ctx->dst_port;
	plugin_ctx->backend_port = flow->front_port;
	plugin_ctx->rule_flags = flow->flags;
	plugin_ctx->proto = ctx->proto;
	plugin_ctx->rule_wildcard_addr = 0;
	plugin_ctx->have_rule = 0;
	plugin_ctx->have_flow = 1;
	plugin_ctx->direction = 2;
	plugin_ctx->front_addr = flow->front_addr;
	plugin_ctx->client_addr = flow->client_addr;
	plugin_ctx->front_port = flow->front_port;
	plugin_ctx->client_port = flow->client_port;
	plugin_ctx->nat_port = flow->nat_port;
}

static __always_inline int finish_forward_pipeline_v4(struct __sk_buff *skb, int action)
{
	struct tc_dispatch_ctx_v4 *dispatch = lookup_tc_dispatch_scratch_v4();
	struct tc_plugin_ctx_v4 *plugin_ctx;

	if (!dispatch || dispatch->plugin_pipeline_active == 0 || dispatch->plugin_apply_mask == 0)
		return action;
	dispatch->plugin_final_action = action;
	dispatch->plugin_chain_index = 0;
	plugin_ctx = lookup_tc_plugin_ctx_v4();
	if (plugin_ctx)
		plugin_ctx->final_action = action;
	bpf_tail_call(skb, &tc_prog_chain_v4, FORWARD_TC_PROG_V4_PLUGIN_POST_APPLY_CONTINUE);
	return action;
}

/*
 * finish_forward_pipeline_v4 for the programs of tc_egress_nat_new_chain_v4,
 * where one can hand a packet on to the other: a tail call more than the
 * depth of an interface's hooks leaves room for. They start the first hook
 * themselves instead of by the continuation, which saves one again.
 */
static __always_inline int finish_forward_new_v4(struct __sk_buff *skb, int action)
{
	struct tc_dispatch_ctx_v4 *dispatch = lookup_tc_dispatch_scratch_v4();
	struct tc_plugin_ctx_v4 *plugin_ctx;
	__u32 position;

	if (!dispatch || dispatch->plugin_pipeline_active == 0 || dispatch->plugin_apply_mask == 0)
		return action;
	dispatch->plugin_final_action = action;
	plugin_ctx = lookup_tc_plugin_ctx_v4();
	if (plugin_ctx)
		plugin_ctx->final_action = action;
	position = tc_plugin_lowest_set_bit(dispatch->plugin_apply_mask);
	if (position < FORWARD_TC_PLUGIN_STAGE_CAPACITY) {
		dispatch->plugin_chain_index = position + 1;
		tc_plugin_metric_attempt(skb, FORWARD_TC_PLUGIN_METRIC_POST_APPLY_BASE, position, 0);
		bpf_tail_call(skb, &tc_plugin_hooks_v4, tc_plugin_hook_slot(dispatch->plugin_chain_bank, FORWARD_TC_PLUGIN_STAGE_POST_APPLY, position));
	}
	/* Nothing in its slot: the continuation skips it. */
	dispatch->plugin_chain_index = 0;
	bpf_tail_call(skb, &tc_prog_chain_v4, FORWARD_TC_PROG_V4_PLUGIN_POST_APPLY_CONTINUE);
	return action;
}

static __always_inline int finish_reply_pipeline_v4(struct __sk_buff *skb, int action)
{
	struct tc_dispatch_ctx_v4 *dispatch = lookup_tc_dispatch_scratch_v4();
	struct tc_plugin_ctx_v4 *plugin_ctx;

	if (!dispatch || dispatch->plugin_pipeline_active == 0 || dispatch->plugin_apply_mask == 0)
		return action;
	dispatch->plugin_final_action = action;
	dispatch->plugin_chain_index = 0;
	plugin_ctx = lookup_tc_plugin_ctx_v4();
	if (plugin_ctx)
		plugin_ctx->final_action = action;
	bpf_tail_call(skb, &tc_prog_chain_v4, FORWARD_TC_PROG_V4_PLUGIN_REPLY_APPLY_CONTINUE);
	return action;
}

/*
 * Reads the policy record once, after the hooks that may write it have run,
 * clears it, and counts the packet in its accounting group (bytes as TC sees
 * skb->len). egress and flags take the forward direction's egress choice.
 */
static __always_inline void take_tc_policy(struct __sk_buff *skb, __u32 *egress, __u32 *flags, int reply)
{
	struct tc_policy_accounting_v1 *account;
	struct tc_policy_v1 *policy;
	__u32 key = 0;
	__u32 group;
	__u64 len;

	policy = bpf_map_lookup_elem(&tc_policy_v1, &key);
	if (!policy)
		return;
	group = policy->accounting_group;
	if (egress)
		*egress = policy->egress_id;
	if (flags)
		*flags = policy->flags;
	__builtin_memset(policy, 0, sizeof(*policy));
	if (group == 0 || group >= FORWARD_POLICY_ACCOUNTING_GROUPS)
		return;
	account = bpf_map_lookup_elem(&tc_policy_accounting_v1, &group);
	if (!account)
		return;
	len = tc_skb_len(skb);
	if (reply) {
		account->reply_packets++;
		account->reply_bytes += len;
	} else {
		account->forward_packets++;
		account->forward_bytes += len;
	}
}

/*
 * Puts an egress target in place of the exit of the Egress NAT the packet
 * matched (dataplane.policy.v1): for an established flow the target that
 * opened it, else the one the pre_forward chain chose. The NAT type and the
 * LAN-side checks stay the matched rule's. A target that is missing leaves
 * the rule marked to drop, and one that is down carries its own drop flag:
 * the packet never falls back to the matched rule's exit, and the core still
 * lets traffic for this host and its networks through, as for any exit that
 * is down. A flow of the matched rule keeps that rule, unless the choice
 * asks to rebind.
 */
static __always_inline void apply_tc_policy_egress_v4(struct __sk_buff *skb, struct tc_dispatch_ctx_v4 *dispatch, struct tc_plugin_ctx_v4 *plugin_ctx)
{
	struct rule_value_v4 *rule = &dispatch->rule_value;
	struct flow_key_v4 *key = &dispatch->flow_key;
	struct rule_value_v4 *target;
	struct flow_value_v4 *flow;
	__u32 egress_id = dispatch->policy_egress;
	__u32 rule_id;

	if ((dispatch->policy_flags & FORWARD_POLICY_F_REBIND) == 0) {
		/* The key goes where the core builds its own (it rebuilds it):
		 * on the stack it took slots the core's key, written a byte at a
		 * time, uses later, and 5.15 then verified much of the core again
		 * for each way through here (over 1M instructions on 5.15.0-203). */
		__builtin_memset(key, 0, sizeof(*key));
		if (is_full_cone_egress_nat_rule(rule))
			build_full_cone_front_flow_key(skb, &dispatch->ctx, key);
		else
			build_front_flow_key(skb, &dispatch->ctx, key);
		flow = lookup_flow_v4_in_bank(FORWARD_TC_FLOW_BANK_ACTIVE, key);
		if (!flow && tc_flow_old_bank_enabled_v4())
			flow = lookup_flow_v4_in_bank(FORWARD_TC_FLOW_BANK_OLD, key);
		/* Chosen by a condition: hide it before its null test (see
		 * flow_fast_live_v4). */
		asm volatile("" : "+r"(flow));
		if (flow) {
			rule_id = flow->rule_id;
			if ((rule_id & ~FORWARD_EGRESS_TARGET_ID_MASK) != FORWARD_EGRESS_TARGET_RULE_ID_BASE)
				return;
			egress_id = rule_id & FORWARD_EGRESS_TARGET_ID_MASK;
		}
	}
	if (egress_id == 0)
		return;
	target = 0;
	if (egress_id <= FORWARD_EGRESS_TARGET_ID_MASK)
		target = bpf_map_lookup_elem(&egress_targets_v4, &egress_id);
	if (!target) {
		rule->flags |= FORWARD_RULE_FLAG_DROP;
		return;
	}
	rule->rule_id = target->rule_id;
	rule->revision = target->revision;
	rule->out_ifindex = target->out_ifindex;
	rule->nat_addr = target->nat_addr;
	__builtin_memcpy(rule->egress_src_mac, target->egress_src_mac, ETH_ALEN);
	__builtin_memcpy(rule->egress_dst_mac, target->egress_dst_mac, ETH_ALEN);
	rule->flags = (rule->flags & ~FORWARD_EGRESS_TARGET_EXIT_FLAGS) | (target->flags & FORWARD_EGRESS_TARGET_EXIT_FLAGS);
	if (plugin_ctx) {
		plugin_ctx->rule_id = rule->rule_id;
		plugin_ctx->out_ifindex = rule->out_ifindex;
		plugin_ctx->nat_addr = rule->nat_addr;
		plugin_ctx->rule_flags = rule->flags;
	}
}

static __always_inline int prepare_dispatch_forward_ingress_v4(struct __sk_buff *skb, struct tc_dispatch_ctx_v4 *dispatch, struct tc_plugin_ctx_v4 *plugin_ctx)
{
	struct rule_value_v4 *rule;

	if (!dispatch)
		return TC_ACT_UNSPEC;
	dispatch->have_flow = 0;
	dispatch->have_rule = 0;
	dispatch->plugin_chain_index = 0;
	dispatch->flow_bank = FORWARD_TC_FLOW_BANK_ACTIVE;
	__builtin_memset(&dispatch->ctx, 0, sizeof(dispatch->ctx));
	if (plugin_ctx)
		__builtin_memset(plugin_ctx, 0, sizeof(*plugin_ctx));

	if (parse_ipv4_l4(skb, &dispatch->ctx) < 0) {
		/* Apply-stage plugin hooks still expect the packet back. */
		if (dispatch->plugin_pipeline_active == 0 || dispatch->plugin_apply_mask == 0) {
			if (tc_packet_may_be_icmp_error_v4(skb))
				bpf_tail_call(skb, &tc_icmp_error_chain_v4, FORWARD_TC_ICMP_ERROR_FORWARD);
			if (tc_packet_is_later_fragment_v4(skb))
				bpf_tail_call(skb, &tc_fragment_chain_v4, FORWARD_TC_FRAGMENT_FORWARD);
		}
		return TC_ACT_UNSPEC;
	}

	rule = lookup_rule_v4(skb, &dispatch->ctx);
	if (!rule) {
		return TC_ACT_UNSPEC;
	}

	dispatch->rule_value = *rule;
	dispatch->have_rule = 1;
	populate_tc_plugin_ctx_v4(skb, &dispatch->ctx, rule, plugin_ctx);
	return 0;
}

static __always_inline int dispatch_forward_ingress_v4_core_prepared(struct __sk_buff *skb)
{
	struct tc_dispatch_ctx_v4 *dispatch = lookup_tc_dispatch_scratch_v4();
	struct rule_value_v4 *rule;
	struct flow_value_v4 *front_flow;
	struct flow_value_v4 *active_flow;
	struct flow_value_v4 *old_flow = 0;

	if (!dispatch || !dispatch->have_rule)
		return finish_forward_pipeline_v4(skb, TC_ACT_UNSPEC);
	rule = &dispatch->rule_value;

	if (is_passthrough_rule(rule))
		return finish_forward_pipeline_v4(skb, TC_ACT_OK);
	if (is_egress_nat_rule(rule)) {
		int full_cone = is_full_cone_egress_nat_rule(rule);

		if (egress_nat_dst_mac_mismatch(skb, rule))
			return finish_forward_pipeline_v4(skb, TC_ACT_OK);
		/* An exit that is down holds back what would leave by it, not
		 * traffic for this host or its other networks. */
		if (rule->flags & FORWARD_RULE_FLAG_DROP)
			return finish_forward_pipeline_v4(skb,
				egress_nat_dst_is_local_v4(dispatch->ctx.dst_addr) ? TC_ACT_OK : drop_later_fragments_v4(skb, &dispatch->ctx, TC_ACT_SHOT));
		/* Keep established egress NAT sessions on the current program across
		 * hot-restart handoff so they don't depend on a successor-only tail call.
		 * No flow is created towards a local address or network, and one whose
		 * destination became local later leaves the fast path once its window
		 * lapses, so the local check can come after it.
		 *
		 * Each NAT type dereferences its flow only inside its own branch:
		 * verifiers before 6.10 lose a pointer's null state when the compiler
		 * ORs that check into the NAT-type test. The fast path reads the
		 * checked copy in flow_value (see copy_flow_v4). Both NAT types share
		 * one fast-path call: each inlined copy of it grows every program
		 * that holds this core.
		 */
		__builtin_memset(&dispatch->flow_key, 0, sizeof(dispatch->flow_key));
		dispatch->flow_bank = FORWARD_TC_FLOW_BANK_ACTIVE;
		if (full_cone)
			build_full_cone_front_flow_key(skb, &dispatch->ctx, &dispatch->flow_key);
		else
			build_front_flow_key(skb, &dispatch->ctx, &dispatch->flow_key);
		front_flow = lookup_flow_v4_copy_active_or_old(&dispatch->flow_key, &dispatch->flow_bank, &dispatch->flow_value);
		if (front_flow && !full_cone && !is_egress_nat_flow(&dispatch->flow_value))
			return finish_forward_pipeline_v4(skb, TC_ACT_OK);
		if (front_flow && is_egress_nat_flow(&dispatch->flow_value) &&
			(full_cone ? is_full_cone_front_flow(&dispatch->flow_value) : is_fullnat_front_flow(&dispatch->flow_value))) {
			int fast = try_egress_nat_forward_fast(skb, &dispatch->ctx, rule, &dispatch->flow_value,
				dispatch->flow_bank == FORWARD_TC_FLOW_BANK_ACTIVE ? front_flow : 0,
				bpf_ktime_get_ns(), load_kernel_nat_config_flags());

			if (fast != FORWARD_TC_SLOW_PATH)
				return finish_forward_pipeline_v4(skb, fast);
			if (!full_cone) {
				if (egress_nat_dst_is_local_v4(dispatch->ctx.dst_addr))
					return finish_forward_pipeline_v4(skb, TC_ACT_OK);
				return finish_forward_pipeline_v4(skb, drop_later_fragments_v4(skb, &dispatch->ctx,
					handle_egress_nat_forward_existing(skb, &dispatch->ctx, &dispatch->rule_value, front_flow, dispatch->flow_bank, 0)));
			}
		}
		if (egress_nat_dst_is_local_v4(dispatch->ctx.dst_addr))
			return finish_forward_pipeline_v4(skb, TC_ACT_OK);
		if (!front_flow) {
			if ((rule->flags & FORWARD_RULE_FLAG_LOCAL_TCP) != 0 && dispatch->ctx.proto == IPPROTO_TCP)
				bpf_tail_call(skb, &tc_egress_nat_new_chain_v4, FORWARD_TC_LOCAL_LISTENER_V4);
			bpf_tail_call(skb, &tc_egress_nat_new_chain_v4, FORWARD_TC_EGRESS_NAT_NEW_V4);
		}
		bpf_tail_call(skb, &tc_prog_chain_v4, FORWARD_TC_PROG_V4_EGRESS_NAT_FORWARD);
		return finish_forward_pipeline_v4(skb, TC_ACT_UNSPEC);
	}
	if (is_fullnat_rule(rule)) {
		if (local_dst_mac_mismatch(skb, dispatch->ctx.rule_wildcard_addr))
			return finish_forward_pipeline_v4(skb, TC_ACT_OK);
		/* Keep established full-NAT sessions on the dispatcher during the
		 * predecessor/successor gap; new sessions can still use the split path.
		 */
		__builtin_memset(&dispatch->flow_key, 0, sizeof(dispatch->flow_key));
		dispatch->flow_bank = FORWARD_TC_FLOW_BANK_ACTIVE;
		build_front_flow_key(skb, &dispatch->ctx, &dispatch->flow_key);
		active_flow = lookup_flow_v4_in_bank(FORWARD_TC_FLOW_BANK_ACTIVE, &dispatch->flow_key);
		if (tc_flow_old_bank_enabled_v4())
			old_flow = lookup_flow_v4_in_bank(FORWARD_TC_FLOW_BANK_OLD, &dispatch->flow_key);
		front_flow = active_flow;
		if (front_flow) {
			dispatch->flow_bank = FORWARD_TC_FLOW_BANK_ACTIVE;
		} else if (old_flow) {
			dispatch->flow_bank = FORWARD_TC_FLOW_BANK_OLD;
			front_flow = old_flow;
		}
		if (copy_flow_v4(front_flow, &dispatch->flow_key, &dispatch->flow_value) == 0 &&
			is_fullnat_front_flow(&dispatch->flow_value)) {
			dispatch->have_flow = 1;
			return finish_forward_pipeline_v4(skb, handle_forward_ingress_v4_fullnat_existing(skb));
		}
		bpf_tail_call(skb, &tc_prog_chain_v4, FORWARD_TC_PROG_V4_FULLNAT_NEW);
		return finish_forward_pipeline_v4(skb, TC_ACT_UNSPEC);
	}
	return finish_forward_pipeline_v4(skb, handle_forward_ingress_v4_transparent(skb));
}

/*
 * The flow cache's read side, ahead of the dispatcher's own work: a packet
 * of an established NAT flow, or a transparent flow's reply, whose
 * active-bank entry holds a current fast-path record (remember_flow_fast_v4)
 * is sent the way the record says, straight from the flow lookup and before
 * the rule lookup. Any packet the record does not describe exactly goes on to
 * the dispatcher, which looks the flow up again, now warm, and may record it.
 * A transparent flow's other direction has no record and is sent from its
 * rule and entry (try_transparent_forward_fast_v4). Packets that change TCP
 * state, ICMP, fragments and tagged frames never qualify.
 */
static __always_inline int flow_fast_packet_v4(struct __sk_buff *skb, struct packet_ctx *ctx)
{
	if (parse_ipv4_l4(skb, ctx) < 0)
		return 0;
	if (ctx->l3_off != (int)sizeof(struct ethhdr) || ctx->proto == IPPROTO_ICMP || tcp_packet_changes_state(ctx))
		return 0;
	return (ctx->ip_flags & FORWARD_IP_FLAG_FIRST_FRAGMENT) == 0;
}

/*
 * The entry is read in place, not copied: flow_fast_read_begin_v4 notes its
 * session and its record's stamp, and flow_fast_read_end_v4 finds both again
 * after everything the fast path uses has been read, so those reads came from
 * one current record of one flow (see remember_flow_fast_v4).
 */
struct flow_fast_read_v4 {
	__u64 session_id;
	__u32 stamp;
};

static __always_inline int flow_fast_read_begin_v4(const struct flow_value_v4 *live, const struct flow_key_v4 *key, const struct tc_flow_cache_state_v4 *state, struct flow_fast_read_v4 *read)
{
	read->session_id = flow_v4_session(live);
	read->stamp = *(const volatile __u32 *)&live->fast.stamp;
	FORWARD_COMPILER_BARRIER();
	return read->stamp == flow_fast_stamp_v4(live->last_seen_ns, state->generation) &&
		flow_v4_names_key(live, key);
}

static __always_inline int flow_fast_read_end_v4(const struct flow_value_v4 *live, const struct flow_fast_read_v4 *read)
{
	FORWARD_COMPILER_BARRIER();
	return flow_v4_session(live) == read->session_id &&
		*(const volatile __u32 *)&live->fast.stamp == read->stamp;
}

/* Whether the packet arrived the way the recorded one did and fits its next hop. */
static __always_inline int flow_fast_matches_v4(struct __sk_buff *skb, const struct packet_ctx *ctx, const struct flow_fast_v4 *fast)
{
	const struct ethhdr *eth;

	if (fast->in_ifindex != skb->ifindex)
		return 0;
	eth = tc_packet_ptr(skb, 0, sizeof(*eth));
	if (!eth || !mac_equal(eth->h_dest, fast->in_dmac))
		return 0;
	return tc_wire_len_v4(skb, ctx) <= fast->max_len;
}

/* The next hop of a record, read before flow_fast_read_end_v4 vouches for it. */
struct flow_fast_hop_v4 {
	__u32 out_ifindex;
	__u8 dmac[ETH_ALEN];
	__u8 smac[ETH_ALEN];
	__u16 vlan;
};

static __always_inline void read_flow_fast_hop_v4(const struct flow_fast_v4 *fast, struct flow_fast_hop_v4 *hop)
{
	hop->out_ifindex = fast->out_ifindex;
	__builtin_memcpy(hop->dmac, fast->dmac, ETH_ALEN);
	__builtin_memcpy(hop->smac, fast->smac, ETH_ALEN);
	hop->vlan = FORWARD_BRIDGE_KFUNC_ON ? fast->vlan : 0;
}

static __always_inline int send_flow_fast_v4(struct __sk_buff *skb, const struct flow_fast_hop_v4 *hop)
{
	if (rewrite_eth_addrs(skb, hop->dmac, hop->smac) < 0 || tc_bridge_tag(skb, hop->vlan) < 0)
		return TC_ACT_SHOT;
	tc_diag_flow_cache_hit();
	return bpf_redirect(hop->out_ifindex, 0);
}


static __always_inline const struct tc_flow_cache_state_v4 *flow_fast_enabled_v4(void)
{
	const struct tc_flow_cache_state_v4 *state;
	__u32 key = 0;

	state = bpf_map_lookup_elem(&tc_flow_cache_state_v4, &key);
	return state && state->enabled ? state : 0;
}

/*
 * A transparent port forward's packet toward the backend. The flow's only
 * entry is keyed by the replies, so the packet finds it through its rule, and
 * nothing is recorded for this direction: rule and entry are read live, and a
 * next hop the rule does not name is the one the FIB confirmed within a
 * fast-path window. Inside the entry's window the core
 * (handle_transparent_forward) would change nothing in it. hints are the
 * interface's.
 *
 * Returns FORWARD_TC_NO_RULE when no rule of the interface takes the packet.
 */
static __always_inline int try_transparent_forward_fast_v4(struct __sk_buff *skb, const struct packet_ctx *ctx, __u32 hints)
{
	struct tc_scratch_keys *keys = lookup_scratch_keys();
	const struct tc_l2_value_v4 *l2;
	const struct rule_value_v4 *rule = 0;
	const struct flow_value_v4 *flow;
	struct flow_fast_hop_v4 hop;
	__u32 backend_addr;
	__u32 rule_id;
	__u16 backend_port;
	__u16 rule_flags;
	__u64 session_id;
	__u64 now;
	int wildcard = 0;

	if (!keys)
		return FORWARD_TC_SLOW_PATH;
	keys->rule_key.ifindex = skb->ifindex;
	keys->rule_key.dst_addr = bpf_ntohl(ctx->dst_addr);
	keys->rule_key.dst_port = ctx->dst_port;
	keys->rule_key.proto = ctx->proto;
	keys->rule_key.pad = 0;
	/* The order of lookup_rule_v4, whose other forms are no port's. */
	if (hints & FORWARD_TC_IFINDEX_HINT_RULE_EXACT)
		rule = bpf_map_lookup_elem(&rules_v4, &keys->rule_key);
	if (!rule && (hints & FORWARD_TC_IFINDEX_HINT_RULE_ANY_ADDR)) {
		keys->rule_key.dst_addr = 0;
		rule = bpf_map_lookup_elem(&rules_v4, &keys->rule_key);
		wildcard = 1;
	}
	/* Chosen by a condition: hide it before its null test (see
	 * flow_fast_live_v4). */
	asm volatile("" : "+r"(rule));
	if (!rule)
		return (hints & (FORWARD_TC_IFINDEX_HINT_RULE_ANY_PORT | FORWARD_TC_IFINDEX_HINT_RULE_ANY)) != 0 ?
			FORWARD_TC_SLOW_PATH : FORWARD_TC_NO_RULE;
	/* All of the rule is read here, as the core copies it: its element may
	 * hold another rule once user space deletes this one. */
	rule_flags = rule->flags;
	rule_id = rule->rule_id;
	backend_addr = rule->backend_addr;
	backend_port = rule->backend_port;
	hop.out_ifindex = rule->out_ifindex;
	__builtin_memcpy(hop.dmac, rule->dst_mac, ETH_ALEN);
	__builtin_memcpy(hop.smac, rule->src_mac, ETH_ALEN);
	hop.vlan = 0;
	if ((rule_flags & (FORWARD_RULE_FLAG_FULL_NAT | FORWARD_RULE_FLAG_EGRESS_NAT | FORWARD_RULE_FLAG_PASSTHROUGH)) != 0 ||
	    !hop.out_ifindex || local_dst_mac_mismatch(skb, wildcard))
		return FORWARD_TC_SLOW_PATH;
	keys->transparent_key.ifindex = resolve_parent_ifindex(hop.out_ifindex);
	keys->transparent_key.src_addr = backend_addr;
	keys->transparent_key.dst_addr = bpf_ntohl(ctx->src_addr);
	keys->transparent_key.src_port = backend_port;
	keys->transparent_key.dst_port = ctx->src_port;
	keys->transparent_key.proto = ctx->proto;
	__builtin_memset(keys->transparent_key.pad, 0, sizeof(keys->transparent_key.pad));
	flow = bpf_map_lookup_elem(&flows_v4, &keys->transparent_key);
	if (!flow)
		return FORWARD_TC_SLOW_PATH;
	now = bpf_ktime_get_ns();
	session_id = flow_v4_session(flow);
	FORWARD_COMPILER_BARRIER();
	/* transparent_flow_matches_rule_v4, on what was read of the rule. */
	if ((flow->flags & FORWARD_FLOW_FLAG_FULL_NAT) != 0 || flow->rule_id != rule_id ||
	    flow->front_addr != bpf_ntohl(ctx->dst_addr) || flow->front_port != ctx->dst_port ||
	    flow->in_ifindex != skb->ifindex || !flow_v4_names_key(flow, &keys->transparent_key) ||
	    !flow_within_fast_path_window(flow, now))
		return FORWARD_TC_SLOW_PATH;
	FORWARD_COMPILER_BARRIER();
	if (flow_v4_session(flow) != session_id)
		return FORWARD_TC_SLOW_PATH;
	if ((rule_flags & (FORWARD_RULE_FLAG_BRIDGE_L2 | FORWARD_RULE_FLAG_PREPARED_L2)) == 0) {
		l2 = lookup_confirmed_tc_l2_v4(skb, ctx, hop.out_ifindex, bpf_ntohl(ctx->src_addr), backend_addr, now);
		/* See fullnat_forward_fast_hop_v4. */
		asm volatile("" : "+r"(l2));
		if (!l2)
			return FORWARD_TC_SLOW_PATH;
		__builtin_memcpy(hop.dmac, l2->dmac, ETH_ALEN);
		__builtin_memcpy(hop.smac, l2->smac, ETH_ALEN);
		hop.out_ifindex = tc_bridge_port_of(skb, l2->out_ifindex, l2->dmac, &hop.vlan);
	}
	if (FORWARD_TRAFFIC_STATS_ON && (rule_flags & FORWARD_RULE_FLAG_TRAFFIC_STATS) != 0)
		add_rule_traffic_bytes(rule_id, FORWARD_GET_PAYLOAD_LEN(ctx), 0);
	if (rewrite_l4_dnat(skb, ctx, backend_addr, backend_port) < 0)
		return TC_ACT_SHOT;
	return send_flow_fast_v4(skb, &hop);
}

/* try_transparent_forward_fast_v4 where no other kind of IPv4 rule exists. */
static __always_inline int try_transparent_only_fast_v4(struct __sk_buff *skb)
{
	struct packet_ctx ctx = {};
	__u32 hints;

	if (!flow_fast_enabled_v4())
		return FORWARD_TC_SLOW_PATH;
	hints = lookup_tc_ifindex_hints(skb->ifindex);
	if ((hints & FORWARD_TC_IFINDEX_HINT_TRANSPARENT) == 0 || !flow_fast_packet_v4(skb, &ctx))
		return FORWARD_TC_SLOW_PATH;
	return try_transparent_forward_fast_v4(skb, &ctx, hints);
}

/*
 * The forward direction: the front entry by its exact key or, where a
 * full-cone rule receives packets, by its full-cone key; where a transparent
 * port forward does, the flow its rule names.
 */
static __always_inline int try_front_flow_fast_v4(struct __sk_buff *skb)
{
	const struct tc_flow_cache_state_v4 *state = flow_fast_enabled_v4();
	struct flow_fast_read_v4 read;
	struct flow_fast_hop_v4 hop;
	struct packet_ctx ctx = {};
	struct flow_key_v4 key = {};
	const struct flow_value_v4 *flow = 0;
	__u32 nat_addr;
	__u16 nat_port;
	__u32 backend_addr;
	__u16 backend_port;
	__u32 rule_id;
	int counted;
	int port_forward;
	__u32 hints;
	int full_cone = 0;

	if (!state)
		return FORWARD_TC_SLOW_PATH;
	hints = lookup_tc_ifindex_hints(skb->ifindex);
	/* Only interfaces where rules receive packets have front entries. */
	if ((hints & FORWARD_TC_IFINDEX_HINT_KNOWN) != 0 && (hints & FORWARD_TC_IFINDEX_HINT_RULE_FORMS) == 0)
		return FORWARD_TC_SLOW_PATH;
	if (!flow_fast_packet_v4(skb, &ctx))
		return FORWARD_TC_SLOW_PATH;
	build_front_flow_key(skb, &ctx, &key);
	if ((hints & (FORWARD_TC_IFINDEX_HINT_TRANSPARENT | FORWARD_TC_IFINDEX_HINT_FRONT)) != FORWARD_TC_IFINDEX_HINT_TRANSPARENT)
		flow = bpf_map_lookup_elem(&flows_v4, &key);
	if (!flow && (hints & (FORWARD_TC_IFINDEX_HINT_KNOWN | FORWARD_TC_IFINDEX_HINT_FULL_CONE)) != FORWARD_TC_IFINDEX_HINT_KNOWN) {
		build_full_cone_front_flow_key(skb, &ctx, &key);
		flow = bpf_map_lookup_elem(&flows_v4, &key);
		full_cone = 1;
	}
	/* Chosen by a condition: hide it before its null test (see
	 * flow_fast_live_v4). */
	asm volatile("" : "+r"(flow));
	if (!flow)
		return (hints & FORWARD_TC_IFINDEX_HINT_TRANSPARENT) != 0 ?
			try_transparent_forward_fast_v4(skb, &ctx, hints) : FORWARD_TC_SLOW_PATH;
	if (!flow_fast_read_begin_v4(flow, &key, state, &read))
		return FORWARD_TC_SLOW_PATH;
	if (!is_fullnat_front_flow(flow) || is_full_cone_flow(flow) != full_cone)
		return FORWARD_TC_SLOW_PATH;
	if (!flow_within_fast_path_window(flow, bpf_ktime_get_ns()))
		return FORWARD_TC_SLOW_PATH;
	/* A full-cone record only knows the next hop of the destination it was made for. */
	if (full_cone && flow->fast.dst_addr != bpf_ntohl(ctx.dst_addr))
		return FORWARD_TC_SLOW_PATH;
	if (!flow_fast_matches_v4(skb, &ctx, &flow->fast))
		return FORWARD_TC_SLOW_PATH;
	nat_addr = flow->nat_addr;
	nat_port = flow->nat_port;
	/* A port forward's packet also goes to the backend its record names. */
	port_forward = !is_egress_nat_flow(flow);
	backend_addr = flow->fast.dst_addr;
	backend_port = flow->fast.dst_port;
	/* A packet sent from the record counts into its rule as the core's would. */
	counted = FORWARD_FLOW_TRAFFIC_ENABLED(flow);
	rule_id = flow->rule_id;
	read_flow_fast_hop_v4(&flow->fast, &hop);
	if (!flow_fast_read_end_v4(flow, &read))
		return FORWARD_TC_SLOW_PATH;
	if (!terminal_admit(skb, &ctx, &flow->terminal, FORWARD_TERMINAL_UP))
		return TC_ACT_SHOT;
	if (counted)
		add_rule_traffic_bytes(rule_id, FORWARD_GET_PAYLOAD_LEN(&ctx), 0);
	if (!port_forward)
		mark_lan_sender_v4(skb, ctx.src_addr, state->enabled & FORWARD_TC_FLOW_CACHE_MARK_LAN_SENDER);
	if (rewrite_l4_snat(skb, &ctx, nat_addr, nat_port) < 0)
		return TC_ACT_SHOT;
	if (port_forward && rewrite_l4_dnat(skb, &ctx, backend_addr, backend_port) < 0)
		return TC_ACT_SHOT;
	return send_flow_fast_v4(skb, &hop);
}

/*
 * The reply direction: the reply entry, found the way the dispatcher finds it.
 *
 * On a LAN port that serves port forwards this program also sees everything
 * the LAN sends out, ahead of the forward program. The lookup then finds the
 * flow's front entry, since both directions key their entries alike, or
 * nothing. The full path would look again and end with TC_ACT_UNSPEC, so
 * such a packet goes on to the forward program from here. While an old bank
 * drains, a flow missing here may be there: only the full path looks.
 */
static __always_inline int try_reply_flow_fast_v4(struct __sk_buff *skb)
{
	const struct tc_flow_cache_state_v4 *state = flow_fast_enabled_v4();
	struct flow_fast_read_v4 read;
	struct flow_fast_hop_v4 hop;
	struct packet_ctx ctx = {};
	struct flow_key_v4 key = {};
	const struct flow_value_v4 *flow;
	__u32 front_addr, client_addr;
	__u16 front_port, client_port;
	__u32 rule_id;
	int counted;
	int full_cone;
	int transparent;
	int port_forward;

	if (!state || !flow_fast_packet_v4(skb, &ctx))
		return FORWARD_TC_SLOW_PATH;
	key.ifindex = skb->ifindex;
	key.src_addr = bpf_ntohl(ctx.src_addr);
	key.dst_addr = bpf_ntohl(ctx.dst_addr);
	key.src_port = ctx.src_port;
	key.dst_port = ctx.dst_port;
	key.proto = ctx.proto;
	flow = lookup_reply_flow_v4_in_bank(FORWARD_TC_FLOW_BANK_ACTIVE, &key);
	if (!flow)
		return tc_flow_old_bank_enabled_v4() ? FORWARD_TC_SLOW_PATH : TC_ACT_UNSPEC;
	if ((flow->flags & FORWARD_FLOW_FLAG_FULL_NAT) != 0 && !is_fullnat_reply_flow(flow))
		return TC_ACT_UNSPEC;
	if (!flow_fast_read_begin_v4(flow, &key, state, &read))
		return FORWARD_TC_SLOW_PATH;
	/* A transparent flow's reply only gets its front address back. */
	transparent = (flow->flags & FORWARD_FLOW_FLAG_FULL_NAT) == 0;
	if (!transparent && !is_fullnat_reply_flow(flow))
		return FORWARD_TC_SLOW_PATH;
	if (!flow_within_fast_path_window(flow, bpf_ktime_get_ns()))
		return FORWARD_TC_SLOW_PATH;
	if (ctx.proto == IPPROTO_TCP && (flow->flags & FORWARD_FLOW_FLAG_REPLY_SEEN) == 0)
		return FORWARD_TC_SLOW_PATH;
	if (!flow_fast_matches_v4(skb, &ctx, &flow->fast))
		return FORWARD_TC_SLOW_PATH;
	full_cone = is_full_cone_flow(flow);
	/* The reply of a port forward is its LAN backend's upload. */
	port_forward = !is_egress_nat_flow(flow);
	front_addr = flow->front_addr;
	front_port = flow->front_port;
	client_addr = flow->client_addr;
	client_port = flow->client_port;
	/* A packet sent from the record counts into its rule as the core's would. */
	counted = FORWARD_FLOW_TRAFFIC_ENABLED(flow);
	rule_id = flow->rule_id;
	read_flow_fast_hop_v4(&flow->fast, &hop);
	if (!flow_fast_read_end_v4(flow, &read))
		return FORWARD_TC_SLOW_PATH;
	if (!terminal_admit(skb, &ctx, &flow->terminal, FORWARD_TERMINAL_DOWN))
		return TC_ACT_SHOT;
	if (counted)
		add_rule_traffic_bytes(rule_id, 0, FORWARD_GET_PAYLOAD_LEN(&ctx));
	if (port_forward)
		mark_lan_sender_v4(skb, ctx.src_addr, state->enabled & FORWARD_TC_FLOW_CACHE_MARK_LAN_SENDER);
	if (!full_cone && rewrite_l4_snat(skb, &ctx, front_addr, front_port) < 0)
		return TC_ACT_SHOT;
	if (!transparent && rewrite_l4_dnat(skb, &ctx, client_addr, client_port) < 0)
		return TC_ACT_SHOT;
	return send_flow_fast_v4(skb, &hop);
}

/* The IPv6 read side; see flow_fast_packet_v4. */
static __always_inline int flow_fast_packet_v6(struct __sk_buff *skb, struct packet_ctx_v6 *ctx)
{
	/* parse_ipv6_l4 takes only TCP and UDP without extension headers. */
	if (parse_ipv6_l4(skb, ctx) < 0)
		return 0;
	return ctx->l3_off == (int)sizeof(struct ethhdr) && !tcp_packet_changes_state_v6(ctx);
}

static __always_inline int flow_fast_read_begin_v6(const struct flow_value_v6 *live, const struct flow_key_v6 *key, const struct tc_flow_cache_state_v4 *state, struct flow_fast_read_v4 *read)
{
	read->session_id = flow_v6_session(live);
	read->stamp = *(const volatile __u32 *)&live->fast.stamp;
	FORWARD_COMPILER_BARRIER();
	return read->stamp == flow_fast_stamp_v4(live->last_seen_ns, state->generation) &&
		flow_v6_names_key(live, key);
}

static __always_inline int flow_fast_read_end_v6(const struct flow_value_v6 *live, const struct flow_fast_read_v4 *read)
{
	FORWARD_COMPILER_BARRIER();
	return flow_v6_session(live) == read->session_id &&
		*(const volatile __u32 *)&live->fast.stamp == read->stamp;
}

static __always_inline int flow_fast_matches_v6(struct __sk_buff *skb, const struct packet_ctx_v6 *ctx, const struct flow_fast_v6 *fast)
{
	const struct ethhdr *eth;

	if (fast->in_ifindex != skb->ifindex)
		return 0;
	eth = tc_packet_ptr(skb, 0, sizeof(*eth));
	if (!eth || !mac_equal(eth->h_dest, fast->in_dmac))
		return 0;
	return tc_wire_len_v6(skb, ctx) <= fast->max_len;
}

static __always_inline void read_flow_fast_hop_v6(const struct flow_fast_v6 *fast, struct flow_fast_hop_v4 *hop)
{
	hop->out_ifindex = fast->out_ifindex;
	__builtin_memcpy(hop->dmac, fast->dmac, ETH_ALEN);
	__builtin_memcpy(hop->smac, fast->smac, ETH_ALEN);
	hop->vlan = FORWARD_BRIDGE_KFUNC_ON ? fast->vlan : 0;
}

/*
 * An IPv6 port forward's packet, translated to the backend its record names.
 * The IPv6 programs run near the 512-byte stack limit, so the packet, the
 * key and then the addresses the packet is translated to live in the
 * per-CPU scratch maps the full path parses into after this returns.
 */
static __always_inline int try_front_flow_fast_v6(struct __sk_buff *skb)
{
	const struct tc_flow_cache_state_v4 *state = flow_fast_enabled_v4();
	struct packet_ctx_v6 *ctx = lookup_scratch_ctx_v6();
	struct flow_key_v6 *key = lookup_scratch_flow_key_v6();
	struct flow_fast_read_v4 read;
	struct flow_fast_hop_v4 hop;
	const struct flow_value_v6 *flow;
	__u32 rule_id;
	int counted;

	if (!state || !ctx || !key)
		return FORWARD_TC_SLOW_PATH;
	__builtin_memset(ctx, 0, sizeof(*ctx));
	__builtin_memset(key, 0, sizeof(*key));
	if (!flow_fast_packet_v6(skb, ctx))
		return FORWARD_TC_SLOW_PATH;
	build_front_flow_key_v6(skb, ctx, key);
	flow = bpf_map_lookup_elem(&flows_v6, key);
	if (!flow || !flow_fast_read_begin_v6(flow, key, state, &read))
		return FORWARD_TC_SLOW_PATH;
	if (!is_fullnat_front_flow_v6(flow) || (flow->flags & (FORWARD_FLOW_FLAG_EGRESS_NAT | FORWARD_FLOW_FLAG_FULL_CONE)) != 0)
		return FORWARD_TC_SLOW_PATH;
	if (!flow_within_fast_path_window_v6(flow, bpf_ktime_get_ns()))
		return FORWARD_TC_SLOW_PATH;
	if (!flow_fast_matches_v6(skb, ctx, &flow->fast))
		return FORWARD_TC_SLOW_PATH;
	/* The key has done its work: it now holds the new source and destination. */
	copy_ipv6_addr(key->src_addr, flow->nat_addr);
	key->src_port = flow->nat_port;
	copy_ipv6_addr(key->dst_addr, flow->fast.dst_addr);
	key->dst_port = flow->fast.dst_port;
	counted = FORWARD_FLOW_TRAFFIC_ENABLED(flow);
	rule_id = flow->rule_id;
	read_flow_fast_hop_v6(&flow->fast, &hop);
	if (!flow_fast_read_end_v6(flow, &read))
		return FORWARD_TC_SLOW_PATH;
	if (counted)
		add_rule_traffic_bytes(rule_id, FORWARD_GET_PAYLOAD_LEN(ctx), 0);
	if (rewrite_l4_snat_v6(skb, ctx, key->src_addr, key->src_port) < 0)
		return TC_ACT_SHOT;
	if (rewrite_l4_dnat_v6(skb, ctx, key->dst_addr, key->dst_port) < 0)
		return TC_ACT_SHOT;
	return send_flow_fast_v4(skb, &hop);
}

/* The IPv6 counterpart of try_reply_flow_fast_v4; every IPv6 flow is full NAT. */
static __always_inline int try_reply_flow_fast_v6(struct __sk_buff *skb)
{
	const struct tc_flow_cache_state_v4 *state = flow_fast_enabled_v4();
	struct packet_ctx_v6 *ctx = lookup_scratch_ctx_v6();
	struct flow_key_v6 *key = lookup_scratch_flow_key_v6();
	struct flow_fast_read_v4 read;
	struct flow_fast_hop_v4 hop;
	const struct flow_value_v6 *flow;
	__u32 rule_id;
	int counted;

	if (!state || !ctx || !key)
		return FORWARD_TC_SLOW_PATH;
	__builtin_memset(ctx, 0, sizeof(*ctx));
	__builtin_memset(key, 0, sizeof(*key));
	if (!flow_fast_packet_v6(skb, ctx))
		return FORWARD_TC_SLOW_PATH;
	key->ifindex = skb->ifindex;
	copy_ipv6_addr(key->src_addr, ctx->src_addr);
	copy_ipv6_addr(key->dst_addr, ctx->dst_addr);
	key->src_port = ctx->src_port;
	key->dst_port = ctx->dst_port;
	key->proto = ctx->proto;
	flow = lookup_reply_flow_v6_in_bank(FORWARD_TC_FLOW_BANK_ACTIVE, key);
	if (!flow)
		return tc_flow_old_bank_enabled_v6() ? FORWARD_TC_SLOW_PATH : TC_ACT_UNSPEC;
	if (!is_fullnat_reply_flow_v6(flow))
		return TC_ACT_UNSPEC;
	if (!flow_fast_read_begin_v6(flow, key, state, &read))
		return FORWARD_TC_SLOW_PATH;
	if (!is_fullnat_reply_flow_v6(flow) || (flow->flags & FORWARD_FLOW_FLAG_FULL_CONE) != 0)
		return FORWARD_TC_SLOW_PATH;
	if (!flow_within_fast_path_window_v6(flow, bpf_ktime_get_ns()))
		return FORWARD_TC_SLOW_PATH;
	if (ctx->proto == IPPROTO_TCP && (flow->flags & FORWARD_FLOW_FLAG_REPLY_SEEN) == 0)
		return FORWARD_TC_SLOW_PATH;
	if (!flow_fast_matches_v6(skb, ctx, &flow->fast))
		return FORWARD_TC_SLOW_PATH;
	copy_ipv6_addr(key->src_addr, flow->front_addr);
	key->src_port = flow->front_port;
	copy_ipv6_addr(key->dst_addr, flow->client_addr);
	key->dst_port = flow->client_port;
	counted = FORWARD_FLOW_TRAFFIC_ENABLED(flow);
	rule_id = flow->rule_id;
	read_flow_fast_hop_v6(&flow->fast, &hop);
	if (!flow_fast_read_end_v6(flow, &read))
		return FORWARD_TC_SLOW_PATH;
	if (counted)
		add_rule_traffic_bytes(rule_id, 0, FORWARD_GET_PAYLOAD_LEN(ctx));
	if (rewrite_l4_snat_v6(skb, ctx, key->src_addr, key->src_port) < 0)
		return TC_ACT_SHOT;
	if (rewrite_l4_dnat_v6(skb, ctx, key->dst_addr, key->dst_port) < 0)
		return TC_ACT_SHOT;
	return send_flow_fast_v4(skb, &hop);
}

/* A packet no fast-path record served, on an interface without hooks. */
static __always_inline int dispatch_forward_ingress_slow_v4(struct __sk_buff *skb)
{
	struct tc_dispatch_ctx_v4 *dispatch = lookup_tc_dispatch_scratch_v4();

	if (dispatch) {
		dispatch->plugin_pipeline_active = 0;
		dispatch->policy_active = 0;
	}
	if (prepare_dispatch_forward_ingress_v4(skb, dispatch, 0) != 0)
		return TC_ACT_UNSPEC;
	return dispatch_forward_ingress_v4_core_prepared(skb);
}

static __always_inline int dispatch_forward_ingress_v4(struct __sk_buff *skb)
{
	int fast = try_front_flow_fast_v4(skb);

	if (fast == FORWARD_TC_NO_RULE)
		return TC_ACT_UNSPEC;
	if (fast != FORWARD_TC_SLOW_PATH)
		return fast;
	return dispatch_forward_ingress_slow_v4(skb);
}

/*
 * Whether every hook this forward dispatch runs declared flow_cache
 * "new_flows": a recorded flow then leaves ahead of them, as it does on an
 * interface without hooks. Hooks after the core (post_lookup, post_apply)
 * need every packet, and without the core there are no flows.
 */
#define TC_PLUGIN_HOOKS_ONLY_NEW_FLOWS(dispatch, config) \
	((config) && (dispatch)->plugin_core_enable != 0 && \
	 ((((dispatch)->plugin_pre_mask & ~(config)->pre_forward_new_flows_mask) | \
	   (dispatch)->plugin_post_mask | (dispatch)->plugin_apply_mask) == 0))

/* Whether a captured dispatch runs any hook. */
#define TC_PLUGIN_DISPATCH_HOOKED(dispatch) \
	((dispatch) && ((dispatch)->plugin_pre_mask != 0 || (dispatch)->plugin_post_mask != 0 || \
			(dispatch)->plugin_apply_mask != 0))

/*
 * Whether the chain alone tells what the capture would find on any
 * interface: the core runs at this attach point and no hook of this
 * direction needs every packet (forward: each one declared flow_cache
 * "new_flows"; reply: there is none). The capture would then allow the fast
 * attempt whatever the interface, so the attempt goes first and a packet a
 * record serves pays for no capture. The masks a capture builds are subsets
 * of the count masks tested here.
 */
#define TC_PLUGIN_FORWARD_RECORDS_FIRST(config, attach) \
	((attach) == FORWARD_TC_PLUGIN_ATTACH_INGRESS && (config) && (config)->forward_core_enable != 0 && \
	 ((config)->post_lookup_count | (config)->post_apply_count) == 0 && \
	 (tc_plugin_count_mask_v4((config)->pre_forward_count) & ~(config)->pre_forward_new_flows_mask) == 0)
#define TC_PLUGIN_REPLY_RECORDS_FIRST(config, attach) \
	((attach) == FORWARD_TC_PLUGIN_ATTACH_INGRESS && (config) && (config)->reply_core_enable != 0 && \
	 ((config)->pre_reply_count | (config)->post_reply_count | (config)->post_reply_apply_count) == 0)

/*
 * with_policy is a constant: the pipeline entry programs reach this inline
 * only when no pre_forward hook ran (none is attached, or its tail call
 * missed), so nothing wrote the policy record their capture cleared, and
 * they leave the policy code out (about 40k fewer instructions to verify
 * in each on 5.15 with clang 14).
 */
static __always_inline int dispatch_forward_ingress_pipeline_core_v4(struct __sk_buff *skb, int with_policy)
{
	struct tc_dispatch_ctx_v4 *dispatch = lookup_tc_dispatch_scratch_v4();
	struct tc_plugin_ctx_v4 *plugin_ctx = 0;

	if (with_policy && dispatch && dispatch->policy_active)
		take_tc_policy(skb, &dispatch->policy_egress, &dispatch->policy_flags, 0);
	if (dispatch && (dispatch->plugin_post_mask != 0 || dispatch->plugin_apply_mask != 0))
		plugin_ctx = lookup_tc_plugin_ctx_v4();
	if (dispatch && dispatch->plugin_core_enable == 0) {
		if (dispatch) {
			dispatch->have_flow = 0;
			dispatch->have_rule = 0;
			dispatch->plugin_chain_index = 0;
		}
		if (plugin_ctx)
			__builtin_memset(plugin_ctx, 0, sizeof(*plugin_ctx));
		if (dispatch->plugin_post_mask != 0)
			bpf_tail_call(skb, &tc_prog_chain_v4, FORWARD_TC_PROG_V4_PLUGIN_POST_LOOKUP_CONTINUE);
		return finish_forward_pipeline_v4(skb, TC_ACT_UNSPEC);
	}
	if (prepare_dispatch_forward_ingress_v4(skb, dispatch, plugin_ctx) != 0)
		return finish_forward_pipeline_v4(skb, TC_ACT_UNSPEC);
	if (with_policy && (dispatch->policy_active & FORWARD_TC_POLICY_ACTIVE_EGRESS) != 0 && is_egress_nat_rule(&dispatch->rule_value))
		apply_tc_policy_egress_v4(skb, dispatch, plugin_ctx);
	if (dispatch->plugin_post_mask != 0) {
		dispatch->plugin_chain_index = 0;
		bpf_tail_call(skb, &tc_prog_chain_v4, FORWARD_TC_PROG_V4_PLUGIN_POST_LOOKUP_CONTINUE);
	}
	return dispatch_forward_ingress_v4_core_prepared(skb);
}

/* Skip the empty continuation hop; the plugin still returns through the normal continuation. */
static __always_inline int try_tail_call_single_pre_plugin_v4(struct __sk_buff *skb,
	struct tc_dispatch_ctx_v4 *dispatch, __u32 stage)
{
	__u32 metric_base = stage * FORWARD_TC_PLUGIN_STAGE_CAPACITY;

	if (!dispatch || dispatch->plugin_pre_count != 1 || dispatch->plugin_pre_mask != 1)
		return 0;
	dispatch->plugin_chain_index = 1;
	tc_plugin_metric_attempt(skb, metric_base, 0, 0);
	bpf_tail_call(skb, &tc_plugin_hooks_v4, tc_plugin_hook_slot(dispatch->plugin_chain_bank, stage, 0));
	tc_plugin_metric_tail_call_miss(metric_base, 0, 0);
	return 1;
}

static __always_inline int try_tail_call_single_pre_plugin_v6(struct __sk_buff *skb,
	struct tc_dispatch_ctx_v6 *dispatch, __u32 stage)
{
	__u32 metric_base = stage * FORWARD_TC_PLUGIN_STAGE_CAPACITY;

	if (!dispatch || dispatch->plugin_pre_count != 1 || dispatch->plugin_pre_mask != 1)
		return 0;
	dispatch->plugin_chain_index = 1;
	tc_plugin_metric_attempt(skb, metric_base, 0, 1);
	bpf_tail_call(skb, &tc_plugin_hooks_v4, tc_plugin_hook_slot(dispatch->plugin_chain_bank, stage, 0));
	tc_plugin_metric_tail_call_miss(metric_base, 0, 1);
	return 1;
}

static __always_inline int dispatch_forward_pipeline_v4(struct __sk_buff *skb, __u32 attach)
{
	struct tc_plugin_config_v4 *config = lookup_tc_plugin_config_v4();
	struct tc_dispatch_ctx_v4 *dispatch = 0;
	int first = TC_PLUGIN_FORWARD_RECORDS_FIRST(config, attach);
	int allowed = 1;
	int hooked = 0;
	int fast;

	if (!first) {
		dispatch = lookup_tc_dispatch_scratch_v4();
		if (dispatch)
			capture_tc_plugin_dispatch_v4(skb, dispatch, config, 0, attach);
		hooked = TC_PLUGIN_DISPATCH_HOOKED(dispatch);
		if (!hooked && dispatch && dispatch->plugin_core_enable == 0)
			return TC_ACT_UNSPEC;
		allowed = !hooked || TC_PLUGIN_HOOKS_ONLY_NEW_FLOWS(dispatch, config);
	}
	/*
	 * One fast attempt for every case: the chain allowed it ahead of the
	 * capture, or the capture found no hooks here, or only new_flows hooks.
	 */
	if (allowed) {
		fast = try_front_flow_fast_v4(skb);
		/* Hooks still see a packet no rule takes. */
		if (fast != FORWARD_TC_SLOW_PATH && fast != FORWARD_TC_NO_RULE)
			return fast;
	}
	if (first) {
		/* Not a recorded flow: the capture it skipped so far. */
		dispatch = lookup_tc_dispatch_scratch_v4();
		if (dispatch)
			capture_tc_plugin_dispatch_v4(skb, dispatch, config, 0, attach);
		hooked = TC_PLUGIN_DISPATCH_HOOKED(dispatch);
	}
	/* Set on either side of the attempt: hide it before its null test. */
	asm volatile("" : "+r"(dispatch));
	if (!dispatch || !hooked)
		return dispatch_forward_ingress_slow_v4(skb);
	if (dispatch->plugin_pre_mask != 0 || dispatch->plugin_core_enable == 0) {
		clear_tc_plugin_ctx_v4();
	}
	if (dispatch->plugin_pre_mask != 0 &&
	    !try_tail_call_single_pre_plugin_v4(skb, dispatch, FORWARD_TC_PLUGIN_STAGE_PRE_FORWARD)) {
		bpf_tail_call(skb, &tc_prog_chain_v4, FORWARD_TC_PROG_V4_PLUGIN_PRE_FORWARD_CONTINUE);
	}
	return dispatch_forward_ingress_pipeline_core_v4(skb, 0);
}

static __always_inline int dispatch_plugin_pre_forward_continue_v4(struct __sk_buff *skb)
{
	struct tc_dispatch_ctx_v4 *dispatch = lookup_tc_dispatch_scratch_v4();

	if (dispatch) {
		tc_plugin_metric_continue(FORWARD_TC_PLUGIN_METRIC_PRE_FORWARD_BASE, dispatch->plugin_chain_index, 0);
		tc_plugin_run_stage(skb, &dispatch->plugin_chain_index, dispatch->plugin_pre_mask,
			dispatch->plugin_chain_bank, FORWARD_TC_PLUGIN_STAGE_PRE_FORWARD, 0);
	}
	bpf_tail_call(skb, &tc_prog_chain_v4, FORWARD_TC_PROG_V4_FORWARD_CORE);
	return dispatch_forward_ingress_pipeline_core_v4(skb, 1);
}

static __always_inline int dispatch_plugin_post_lookup_continue_v4(struct __sk_buff *skb)
{
	struct tc_dispatch_ctx_v4 *dispatch = lookup_tc_dispatch_scratch_v4();

	if (dispatch) {
		tc_plugin_metric_continue(FORWARD_TC_PLUGIN_METRIC_POST_LOOKUP_BASE, dispatch->plugin_chain_index, 0);
		tc_plugin_run_stage(skb, &dispatch->plugin_chain_index, dispatch->plugin_post_mask,
			dispatch->plugin_chain_bank, FORWARD_TC_PLUGIN_STAGE_POST_LOOKUP, 0);
	}
	return dispatch_forward_ingress_v4_core_prepared(skb);
}

static __always_inline int dispatch_plugin_post_apply_continue_v4(struct __sk_buff *skb)
{
	struct tc_dispatch_ctx_v4 *dispatch = lookup_tc_dispatch_scratch_v4();

	if (!dispatch)
		return TC_ACT_UNSPEC;
	tc_plugin_metric_continue(FORWARD_TC_PLUGIN_METRIC_POST_APPLY_BASE, dispatch->plugin_chain_index, 0);
	tc_plugin_run_stage(skb, &dispatch->plugin_chain_index, dispatch->plugin_apply_mask,
		dispatch->plugin_chain_bank, FORWARD_TC_PLUGIN_STAGE_POST_APPLY, 0);
	return dispatch->plugin_final_action;
}

static __always_inline int prepare_dispatch_reply_ingress_v4(struct __sk_buff *skb, struct tc_dispatch_ctx_v4 *dispatch, struct tc_plugin_ctx_v4 *plugin_ctx)
{
	struct flow_value_v4 *flow;

	if (!dispatch)
		return TC_ACT_UNSPEC;
	dispatch->have_flow = 0;
	dispatch->have_rule = 0;
	__builtin_memset(&dispatch->ctx, 0, sizeof(dispatch->ctx));
	__builtin_memset(&dispatch->flow_key, 0, sizeof(dispatch->flow_key));

	if (parse_ipv4_l4_any(skb, &dispatch->ctx) < 0) {
		/* Apply-stage plugin hooks still expect the packet back. */
		if (dispatch->plugin_pipeline_active == 0 || dispatch->plugin_apply_mask == 0) {
			if (tc_packet_may_be_icmp_error_v4(skb))
				bpf_tail_call(skb, &tc_icmp_error_chain_v4, FORWARD_TC_ICMP_ERROR_REPLY);
			if (tc_packet_is_later_fragment_v4(skb))
				bpf_tail_call(skb, &tc_fragment_chain_v4, FORWARD_TC_FRAGMENT_REPLY);
		}
		return TC_ACT_UNSPEC;
	}

	dispatch->flow_key.ifindex = skb->ifindex;
	dispatch->flow_key.src_addr = bpf_ntohl(dispatch->ctx.src_addr);
	dispatch->flow_key.dst_addr = bpf_ntohl(dispatch->ctx.dst_addr);
	dispatch->flow_key.src_port = dispatch->ctx.src_port;
	dispatch->flow_key.dst_port = dispatch->ctx.dst_port;
	dispatch->flow_key.proto = dispatch->ctx.proto;

	dispatch->flow_bank = FORWARD_TC_FLOW_BANK_ACTIVE;
	flow = lookup_reply_flow_v4(&dispatch->flow_key, &dispatch->flow_bank);
	if (copy_flow_v4(flow, &dispatch->flow_key, &dispatch->flow_value) < 0)
		return TC_ACT_UNSPEC;

	dispatch->have_flow = 1;
	populate_tc_plugin_reply_ctx_v4(skb, &dispatch->ctx, &dispatch->flow_value, plugin_ctx);
	return 0;
}

/*
 * with_policy: as dispatch_forward_ingress_pipeline_core_v4. The pre_reply
 * hooks reach this through the reply core program, the post_reply hooks
 * through their continuation; the entry programs and the plain path leave
 * the policy code out.
 */
static __always_inline int dispatch_reply_ingress_v4_core_prepared(struct __sk_buff *skb, int with_policy)
{
	struct tc_dispatch_ctx_v4 *dispatch = lookup_tc_dispatch_scratch_v4();
	struct flow_value_v4 *flow;

	if (with_policy && dispatch && dispatch->policy_active)
		take_tc_policy(skb, 0, 0, 1);
	if (!dispatch || !dispatch->have_flow)
		return finish_reply_pipeline_v4(skb, TC_ACT_UNSPEC);
	flow = &dispatch->flow_value;

	/* Established reply traffic must keep working before the successor reattaches,
	 * so handle reply flows here instead of relying on a tail-call target.
	 */
	if (is_fullnat_reply_flow(flow))
		return finish_reply_pipeline_v4(skb, handle_fullnat_reply(skb, &dispatch->ctx, &dispatch->flow_key, flow,
			dispatch->flow_bank | FORWARD_TC_FLOW_BANK_DISPATCH_SNAPSHOT));
	if ((flow->flags & FORWARD_FLOW_FLAG_FULL_NAT) != 0)
		return finish_reply_pipeline_v4(skb, TC_ACT_UNSPEC);
	return finish_reply_pipeline_v4(skb, handle_transparent_reply(skb, &dispatch->ctx, &dispatch->flow_key, flow,
		dispatch->flow_bank | FORWARD_TC_FLOW_BANK_DISPATCH_SNAPSHOT));
}

/* A reply packet no fast-path record served, on an interface without hooks. */
static __always_inline int dispatch_reply_ingress_slow_v4(struct __sk_buff *skb)
{
	struct tc_dispatch_ctx_v4 *dispatch = lookup_tc_dispatch_scratch_v4();

	if (dispatch) {
		dispatch->plugin_pipeline_active = 0;
		dispatch->policy_active = 0;
	}
	if (prepare_dispatch_reply_ingress_v4(skb, dispatch, 0) != 0)
		return TC_ACT_UNSPEC;
	return dispatch_reply_ingress_v4_core_prepared(skb, 0);
}

static __always_inline int dispatch_reply_ingress_v4(struct __sk_buff *skb)
{
	int fast = try_reply_flow_fast_v4(skb);

	if (fast != FORWARD_TC_SLOW_PATH)
		return fast;
	return dispatch_reply_ingress_slow_v4(skb);
}

static __always_inline int dispatch_reply_ingress_pipeline_core_v4(struct __sk_buff *skb, int with_policy)
{
	struct tc_dispatch_ctx_v4 *dispatch = lookup_tc_dispatch_scratch_v4();
	struct tc_plugin_ctx_v4 *plugin_ctx = 0;

	if (dispatch && (dispatch->plugin_post_mask != 0 || dispatch->plugin_apply_mask != 0))
		plugin_ctx = lookup_tc_plugin_ctx_v4();
	if (dispatch && dispatch->plugin_core_enable == 0) {
		if (dispatch) {
			dispatch->have_flow = 0;
			dispatch->have_rule = 0;
			dispatch->plugin_chain_index = 0;
		}
		if (plugin_ctx)
			__builtin_memset(plugin_ctx, 0, sizeof(*plugin_ctx));
		if (dispatch->plugin_post_mask != 0)
			bpf_tail_call(skb, &tc_prog_chain_v4, FORWARD_TC_PROG_V4_PLUGIN_POST_REPLY_CONTINUE);
		return finish_reply_pipeline_v4(skb, TC_ACT_UNSPEC);
	}
	if (prepare_dispatch_reply_ingress_v4(skb, dispatch, plugin_ctx) != 0)
		return finish_reply_pipeline_v4(skb, TC_ACT_UNSPEC);
	if (dispatch->plugin_post_mask != 0) {
		dispatch->plugin_chain_index = 0;
		bpf_tail_call(skb, &tc_prog_chain_v4, FORWARD_TC_PROG_V4_PLUGIN_POST_REPLY_CONTINUE);
	}
	return dispatch_reply_ingress_v4_core_prepared(skb, with_policy);
}

static __always_inline int dispatch_reply_pipeline_v4(struct __sk_buff *skb, __u32 attach)
{
	struct tc_plugin_config_v4 *config = lookup_tc_plugin_config_v4();
	struct tc_dispatch_ctx_v4 *dispatch;
	int first = TC_PLUGIN_REPLY_RECORDS_FIRST(config, attach);
	int fast;

	if (!first) {
		dispatch = lookup_tc_dispatch_scratch_v4();
		if (dispatch)
			capture_tc_plugin_dispatch_v4(skb, dispatch, config, 1, attach);
		if (TC_PLUGIN_DISPATCH_HOOKED(dispatch)) {
			if (dispatch->plugin_pre_mask != 0 || dispatch->plugin_core_enable == 0) {
				clear_tc_plugin_ctx_v4();
			}
			if (dispatch->plugin_pre_mask != 0 &&
			    !try_tail_call_single_pre_plugin_v4(skb, dispatch, FORWARD_TC_PLUGIN_STAGE_PRE_REPLY)) {
				bpf_tail_call(skb, &tc_prog_chain_v4, FORWARD_TC_PROG_V4_PLUGIN_PRE_REPLY_CONTINUE);
			}
			return dispatch_reply_ingress_pipeline_core_v4(skb, 0);
		}
		if (dispatch && dispatch->plugin_core_enable == 0)
			return TC_ACT_UNSPEC;
	}
	/* One fast attempt: ahead of the capture where the chain allowed it. */
	fast = try_reply_flow_fast_v4(skb);
	if (fast != FORWARD_TC_SLOW_PATH)
		return fast;
	if (first) {
		/* Not a recorded flow: the capture it skipped, for the state it leaves. */
		dispatch = lookup_tc_dispatch_scratch_v4();
		if (dispatch)
			capture_tc_plugin_dispatch_v4(skb, dispatch, config, 1, attach);
	}
	return dispatch_reply_ingress_slow_v4(skb);
}

static __always_inline int dispatch_plugin_pre_reply_continue_v4(struct __sk_buff *skb)
{
	struct tc_dispatch_ctx_v4 *dispatch = lookup_tc_dispatch_scratch_v4();

	if (dispatch) {
		tc_plugin_metric_continue(FORWARD_TC_PLUGIN_METRIC_PRE_REPLY_BASE, dispatch->plugin_chain_index, 0);
		tc_plugin_run_stage(skb, &dispatch->plugin_chain_index, dispatch->plugin_pre_mask,
			dispatch->plugin_chain_bank, FORWARD_TC_PLUGIN_STAGE_PRE_REPLY, 0);
	}
	bpf_tail_call(skb, &tc_prog_chain_v4, FORWARD_TC_PROG_V4_REPLY_CORE);
	return dispatch_reply_ingress_pipeline_core_v4(skb, 1);
}

static __always_inline int dispatch_plugin_post_reply_continue_v4(struct __sk_buff *skb)
{
	struct tc_dispatch_ctx_v4 *dispatch = lookup_tc_dispatch_scratch_v4();

	if (dispatch) {
		tc_plugin_metric_continue(FORWARD_TC_PLUGIN_METRIC_POST_REPLY_BASE, dispatch->plugin_chain_index, 0);
		tc_plugin_run_stage(skb, &dispatch->plugin_chain_index, dispatch->plugin_post_mask,
			dispatch->plugin_chain_bank, FORWARD_TC_PLUGIN_STAGE_POST_REPLY, 0);
	}
	return dispatch_reply_ingress_v4_core_prepared(skb, 1);
}

static __always_inline int dispatch_plugin_reply_apply_continue_v4(struct __sk_buff *skb)
{
	struct tc_dispatch_ctx_v4 *dispatch = lookup_tc_dispatch_scratch_v4();

	if (!dispatch)
		return TC_ACT_UNSPEC;
	tc_plugin_metric_continue(FORWARD_TC_PLUGIN_METRIC_REPLY_APPLY_BASE, dispatch->plugin_chain_index, 0);
	tc_plugin_run_stage(skb, &dispatch->plugin_chain_index, dispatch->plugin_apply_mask,
		dispatch->plugin_chain_bank, FORWARD_TC_PLUGIN_STAGE_REPLY_APPLY, 0);
	return dispatch->plugin_final_action;
}

static __always_inline void clear_tc_plugin_ctx_v6(void)
{
	struct tc_plugin_ctx_v6 *plugin_ctx = lookup_tc_plugin_ctx_v6();

	if (plugin_ctx)
		__builtin_memset(plugin_ctx, 0, sizeof(*plugin_ctx));
}

static __always_inline void populate_tc_plugin_ctx_v6(struct __sk_buff *skb, const struct packet_ctx_v6 *ctx, const struct rule_value_v6 *rule, struct tc_plugin_ctx_v6 *plugin_ctx)
{
	if (!ctx || !rule || !plugin_ctx)
		return;

	plugin_ctx->ifindex = skb->ifindex;
	plugin_ctx->rule_id = rule->rule_id;
	plugin_ctx->out_ifindex = rule->out_ifindex;
	plugin_ctx->src_port = ctx->src_port;
	plugin_ctx->dst_port = ctx->dst_port;
	plugin_ctx->backend_port = rule->backend_port;
	plugin_ctx->rule_flags = rule->flags;
	plugin_ctx->proto = ctx->proto;
	plugin_ctx->rule_wildcard_addr = ctx->rule_wildcard_addr;
	plugin_ctx->have_rule = 1;
	plugin_ctx->have_flow = 0;
	plugin_ctx->direction = 1;
	copy_ipv6_addr(plugin_ctx->src_addr, ctx->src_addr);
	copy_ipv6_addr(plugin_ctx->dst_addr, ctx->dst_addr);
	copy_ipv6_addr(plugin_ctx->backend_addr, rule->backend_addr);
	copy_ipv6_addr(plugin_ctx->nat_addr, rule->nat_addr);
	copy_ipv6_addr(plugin_ctx->front_addr, ctx->dst_addr);
	copy_ipv6_addr(plugin_ctx->client_addr, ctx->src_addr);
	plugin_ctx->front_port = ctx->dst_port;
	plugin_ctx->client_port = ctx->src_port;
	plugin_ctx->nat_port = 0;
}

static __always_inline void populate_tc_plugin_reply_ctx_v6(struct __sk_buff *skb, const struct packet_ctx_v6 *ctx, const struct flow_value_v6 *flow, struct tc_plugin_ctx_v6 *plugin_ctx)
{
	if (!ctx || !flow || !plugin_ctx)
		return;

	plugin_ctx->ifindex = skb->ifindex;
	plugin_ctx->rule_id = flow->rule_id;
	plugin_ctx->out_ifindex = flow->in_ifindex;
	plugin_ctx->src_port = ctx->src_port;
	plugin_ctx->dst_port = ctx->dst_port;
	plugin_ctx->backend_port = flow->front_port;
	plugin_ctx->rule_flags = flow->flags;
	plugin_ctx->proto = ctx->proto;
	plugin_ctx->rule_wildcard_addr = 0;
	plugin_ctx->have_rule = 0;
	plugin_ctx->have_flow = 1;
	plugin_ctx->direction = 2;
	copy_ipv6_addr(plugin_ctx->src_addr, ctx->src_addr);
	copy_ipv6_addr(plugin_ctx->dst_addr, ctx->dst_addr);
	copy_ipv6_addr(plugin_ctx->backend_addr, flow->front_addr);
	copy_ipv6_addr(plugin_ctx->nat_addr, flow->nat_addr);
	copy_ipv6_addr(plugin_ctx->front_addr, flow->front_addr);
	copy_ipv6_addr(plugin_ctx->client_addr, flow->client_addr);
	plugin_ctx->front_port = flow->front_port;
	plugin_ctx->client_port = flow->client_port;
	plugin_ctx->nat_port = flow->nat_port;
}

static __always_inline int finish_forward_pipeline_v6(struct __sk_buff *skb, int action)
{
	struct tc_dispatch_ctx_v6 *dispatch = lookup_tc_dispatch_scratch_v6();
	struct tc_plugin_ctx_v6 *plugin_ctx;

	if (!dispatch || dispatch->plugin_pipeline_active == 0 || dispatch->plugin_apply_mask == 0)
		return action;
	dispatch->plugin_final_action = action;
	dispatch->plugin_chain_index = 0;
	plugin_ctx = lookup_tc_plugin_ctx_v6();
	if (plugin_ctx)
		plugin_ctx->final_action = action;
	bpf_tail_call(skb, &tc_prog_chain_v4, FORWARD_TC_PROG_V4_PLUGIN_POST_APPLY_CONTINUE);
	return action;
}

static __always_inline int finish_reply_pipeline_v6(struct __sk_buff *skb, int action)
{
	struct tc_dispatch_ctx_v6 *dispatch = lookup_tc_dispatch_scratch_v6();
	struct tc_plugin_ctx_v6 *plugin_ctx;

	if (!dispatch || dispatch->plugin_pipeline_active == 0 || dispatch->plugin_apply_mask == 0)
		return action;
	dispatch->plugin_final_action = action;
	dispatch->plugin_chain_index = 0;
	plugin_ctx = lookup_tc_plugin_ctx_v6();
	if (plugin_ctx)
		plugin_ctx->final_action = action;
	bpf_tail_call(skb, &tc_prog_chain_v4, FORWARD_TC_PROG_V4_PLUGIN_REPLY_APPLY_CONTINUE);
	return action;
}

static __always_inline int prepare_dispatch_forward_ingress_v6(struct __sk_buff *skb, struct tc_dispatch_ctx_v6 *dispatch, struct tc_plugin_ctx_v6 *plugin_ctx)
{
	struct rule_value_v6 *rule;

	if (!dispatch)
		return TC_ACT_UNSPEC;
	dispatch->have_flow = 0;
	dispatch->have_rule = 0;
	dispatch->plugin_chain_index = 0;
	dispatch->flow_bank = FORWARD_TC_FLOW_BANK_ACTIVE;
	__builtin_memset(&dispatch->ctx, 0, sizeof(dispatch->ctx));
	if (plugin_ctx)
		__builtin_memset(plugin_ctx, 0, sizeof(*plugin_ctx));

	if (parse_ipv6_l4(skb, &dispatch->ctx) < 0)
		return TC_ACT_UNSPEC;
	rule = lookup_rule_v6(skb, &dispatch->ctx);
	if (!rule)
		return TC_ACT_UNSPEC;

	dispatch->rule_value = *rule;
	dispatch->have_rule = 1;
	populate_tc_plugin_ctx_v6(skb, &dispatch->ctx, rule, plugin_ctx);
	return 0;
}

static __always_inline int dispatch_forward_ingress_v6_core_prepared(struct __sk_buff *skb)
{
	struct tc_dispatch_ctx_v6 *dispatch = lookup_tc_dispatch_scratch_v6();
	struct rule_value_v6 *rule;

	if (!dispatch || !dispatch->have_rule)
		return finish_forward_pipeline_v6(skb, TC_ACT_UNSPEC);
	rule = &dispatch->rule_value;
	if (!is_fullnat_rule_v6(rule))
		return finish_forward_pipeline_v6(skb, TC_ACT_UNSPEC);
	if (local_dst_mac_mismatch(skb, dispatch->ctx.rule_wildcard_addr))
		return finish_forward_pipeline_v6(skb, TC_ACT_OK);
	return finish_forward_pipeline_v6(skb, handle_fullnat_forward_v6(skb, &dispatch->ctx, rule));
}

/* What the IPv6 forward preparations return when the core is to run next. */
#define FORWARD_TC_RUN_CORE_V6 (-3)

static __always_inline int prepare_forward_ingress_v6(struct __sk_buff *skb)
{
	struct tc_dispatch_ctx_v6 *dispatch = lookup_tc_dispatch_scratch_v6();

	if (dispatch) {
		dispatch->plugin_pipeline_active = 0;
		dispatch->policy_active = 0;
	}
	if (prepare_dispatch_forward_ingress_v6(skb, dispatch, 0) != 0)
		return TC_ACT_UNSPEC;
	return FORWARD_TC_RUN_CORE_V6;
}

/*
 * The egress choice of an IPv6 packet: the mark of the chosen target when it
 * routes IPv6. A target that does not leaves the packet to the main routing,
 * as before targets knew IPv6. The key is the dispatch scratch's copy.
 */
static __always_inline void mark_tc_policy_egress_v6(struct __sk_buff *skb, struct tc_dispatch_ctx_v6 *dispatch)
{
	__u32 *mark;

	if (dispatch->policy_egress == 0)
		return;
	mark = bpf_map_lookup_elem(&egress_targets_v6, &dispatch->policy_egress);
	if (mark)
		skb->mark = *mark;
}

/* with_policy: as dispatch_forward_ingress_pipeline_core_v4. */
static __always_inline int prepare_forward_ingress_pipeline_core_v6(struct __sk_buff *skb, int with_policy)
{
	struct tc_dispatch_ctx_v6 *dispatch = lookup_tc_dispatch_scratch_v6();
	struct tc_plugin_ctx_v6 *plugin_ctx = 0;

	if (with_policy && dispatch && dispatch->policy_active) {
		take_tc_policy(skb, &dispatch->policy_egress, 0, 0);
		mark_tc_policy_egress_v6(skb, dispatch);
	}
	if (dispatch && (dispatch->plugin_post_mask != 0 || dispatch->plugin_apply_mask != 0))
		plugin_ctx = lookup_tc_plugin_ctx_v6();
	if (dispatch && dispatch->plugin_core_enable == 0) {
		dispatch->have_flow = 0;
		dispatch->have_rule = 0;
		dispatch->plugin_chain_index = 0;
		if (plugin_ctx)
			__builtin_memset(plugin_ctx, 0, sizeof(*plugin_ctx));
		if (dispatch->plugin_post_mask != 0)
			bpf_tail_call(skb, &tc_prog_chain_v4, FORWARD_TC_PROG_V4_PLUGIN_POST_LOOKUP_CONTINUE);
		return finish_forward_pipeline_v6(skb, TC_ACT_UNSPEC);
	}
	if (prepare_dispatch_forward_ingress_v6(skb, dispatch, plugin_ctx) != 0)
		return finish_forward_pipeline_v6(skb, TC_ACT_UNSPEC);
	if (dispatch->plugin_post_mask != 0) {
		dispatch->plugin_chain_index = 0;
		bpf_tail_call(skb, &tc_prog_chain_v4, FORWARD_TC_PROG_V4_PLUGIN_POST_LOOKUP_CONTINUE);
	}
	return FORWARD_TC_RUN_CORE_V6;
}

static __always_inline int dispatch_forward_ingress_pipeline_core_v6(struct __sk_buff *skb)
{
	int action = prepare_forward_ingress_pipeline_core_v6(skb, 1);

	if (action != FORWARD_TC_RUN_CORE_V6)
		return action;
	return dispatch_forward_ingress_v6_core_prepared(skb);
}

/*
 * The plugin and plain paths prepare differently but reach the core through
 * one call, so the core (handle_fullnat_forward_v6 with its NAT port probes)
 * is inlined once, not once per path. With two copies, clang 14 emitted about
 * 27.8k instructions here, which 6.12 could not patch within the 16-bit jump
 * range; one copy is about 14.9k.
 */
static __always_inline int dispatch_forward_pipeline_v6(struct __sk_buff *skb, __u32 attach)
{
	struct tc_plugin_config_v4 *config = lookup_tc_plugin_config_v4();
	struct tc_dispatch_ctx_v6 *dispatch = 0;
	int first = TC_PLUGIN_FORWARD_RECORDS_FIRST(config, attach);
	int allowed = 1;
	int hooked = 0;
	int action;

	if (!first) {
		dispatch = lookup_tc_dispatch_scratch_v6();
		if (dispatch)
			capture_tc_plugin_dispatch_v6(skb, dispatch, config, 0, attach);
		hooked = TC_PLUGIN_DISPATCH_HOOKED(dispatch);
		if (!hooked && dispatch && dispatch->plugin_core_enable == 0)
			return TC_ACT_UNSPEC;
		allowed = !hooked || TC_PLUGIN_HOOKS_ONLY_NEW_FLOWS(dispatch, config);
	}
	/* One fast attempt for every case, as in dispatch_forward_pipeline_v4. */
	if (allowed) {
		action = try_front_flow_fast_v6(skb);
		if (action != FORWARD_TC_SLOW_PATH)
			return action;
	}
	if (first) {
		/* Not a recorded flow: the capture it skipped so far. */
		dispatch = lookup_tc_dispatch_scratch_v6();
		if (dispatch)
			capture_tc_plugin_dispatch_v6(skb, dispatch, config, 0, attach);
		hooked = TC_PLUGIN_DISPATCH_HOOKED(dispatch);
	}
	/* Set on either side of the attempt: hide it before its null test. */
	asm volatile("" : "+r"(dispatch));
	if (dispatch && hooked) {
		if (dispatch->plugin_pre_mask != 0 || dispatch->plugin_core_enable == 0)
			clear_tc_plugin_ctx_v6();
		if (dispatch->plugin_pre_mask != 0 &&
		    !try_tail_call_single_pre_plugin_v6(skb, dispatch, FORWARD_TC_PLUGIN_STAGE_PRE_FORWARD))
			bpf_tail_call(skb, &tc_prog_chain_v4, FORWARD_TC_PROG_V4_PLUGIN_PRE_FORWARD_CONTINUE);
		action = prepare_forward_ingress_pipeline_core_v6(skb, 0);
	} else {
		action = prepare_forward_ingress_v6(skb);
	}
	if (action != FORWARD_TC_RUN_CORE_V6)
		return action;
	return dispatch_forward_ingress_v6_core_prepared(skb);
}

static __always_inline int dispatch_plugin_pre_forward_continue_v6(struct __sk_buff *skb)
{
	struct tc_dispatch_ctx_v6 *dispatch = lookup_tc_dispatch_scratch_v6();

	if (dispatch) {
		tc_plugin_metric_continue(FORWARD_TC_PLUGIN_METRIC_PRE_FORWARD_BASE, dispatch->plugin_chain_index, 1);
		tc_plugin_run_stage(skb, &dispatch->plugin_chain_index, dispatch->plugin_pre_mask,
			dispatch->plugin_chain_bank, FORWARD_TC_PLUGIN_STAGE_PRE_FORWARD, 1);
	}
	bpf_tail_call(skb, &tc_prog_chain_v4, FORWARD_TC_PROG_V4_FORWARD_CORE);
	return dispatch_forward_ingress_pipeline_core_v6(skb);
}

static __always_inline int dispatch_plugin_post_lookup_continue_v6(struct __sk_buff *skb)
{
	struct tc_dispatch_ctx_v6 *dispatch = lookup_tc_dispatch_scratch_v6();

	if (dispatch) {
		tc_plugin_metric_continue(FORWARD_TC_PLUGIN_METRIC_POST_LOOKUP_BASE, dispatch->plugin_chain_index, 1);
		tc_plugin_run_stage(skb, &dispatch->plugin_chain_index, dispatch->plugin_post_mask,
			dispatch->plugin_chain_bank, FORWARD_TC_PLUGIN_STAGE_POST_LOOKUP, 1);
	}
	return dispatch_forward_ingress_v6_core_prepared(skb);
}

static __always_inline int dispatch_plugin_post_apply_continue_v6(struct __sk_buff *skb)
{
	struct tc_dispatch_ctx_v6 *dispatch = lookup_tc_dispatch_scratch_v6();

	if (!dispatch)
		return TC_ACT_UNSPEC;
	tc_plugin_metric_continue(FORWARD_TC_PLUGIN_METRIC_POST_APPLY_BASE, dispatch->plugin_chain_index, 1);
	tc_plugin_run_stage(skb, &dispatch->plugin_chain_index, dispatch->plugin_apply_mask,
		dispatch->plugin_chain_bank, FORWARD_TC_PLUGIN_STAGE_POST_APPLY, 1);
	return dispatch->plugin_final_action;
}

static __always_inline int prepare_dispatch_reply_ingress_v6(struct __sk_buff *skb, struct tc_dispatch_ctx_v6 *dispatch, struct tc_plugin_ctx_v6 *plugin_ctx)
{
	struct flow_value_v6 *flow;

	if (!dispatch)
		return TC_ACT_UNSPEC;
	dispatch->have_flow = 0;
	dispatch->have_rule = 0;
	dispatch->plugin_chain_index = 0;
	__builtin_memset(&dispatch->ctx, 0, sizeof(dispatch->ctx));
	__builtin_memset(&dispatch->flow_key, 0, sizeof(dispatch->flow_key));
	if (parse_ipv6_l4(skb, &dispatch->ctx) < 0)
		return TC_ACT_UNSPEC;

	dispatch->flow_key.ifindex = skb->ifindex;
	copy_ipv6_addr(dispatch->flow_key.src_addr, dispatch->ctx.src_addr);
	copy_ipv6_addr(dispatch->flow_key.dst_addr, dispatch->ctx.dst_addr);
	dispatch->flow_key.src_port = dispatch->ctx.src_port;
	dispatch->flow_key.dst_port = dispatch->ctx.dst_port;
	dispatch->flow_key.proto = dispatch->ctx.proto;
	dispatch->flow_bank = FORWARD_TC_FLOW_BANK_ACTIVE;
	flow = lookup_reply_flow_v6(&dispatch->flow_key, &dispatch->flow_bank);
	if (copy_flow_v6(flow, &dispatch->flow_key, &dispatch->flow_value) < 0)
		return TC_ACT_UNSPEC;

	dispatch->have_flow = 1;
	populate_tc_plugin_reply_ctx_v6(skb, &dispatch->ctx, &dispatch->flow_value, plugin_ctx);
	return 0;
}

static __always_inline int dispatch_reply_ingress_v6_core_prepared(struct __sk_buff *skb, int with_policy)
{
	struct tc_dispatch_ctx_v6 *dispatch = lookup_tc_dispatch_scratch_v6();

	if (with_policy && dispatch && dispatch->policy_active)
		take_tc_policy(skb, 0, 0, 1);
	if (!dispatch || !dispatch->have_flow)
		return finish_reply_pipeline_v6(skb, TC_ACT_UNSPEC);
	if (!is_fullnat_reply_flow_v6(&dispatch->flow_value))
		return finish_reply_pipeline_v6(skb, TC_ACT_UNSPEC);
	return finish_reply_pipeline_v6(skb, handle_fullnat_reply_v6(
		skb,
		&dispatch->ctx,
		&dispatch->flow_key,
		&dispatch->flow_value,
		dispatch->flow_bank | FORWARD_TC_FLOW_BANK_DISPATCH_SNAPSHOT
	));
}

static __always_inline int dispatch_reply_ingress_v6(struct __sk_buff *skb)
{
	struct tc_dispatch_ctx_v6 *dispatch = lookup_tc_dispatch_scratch_v6();

	if (dispatch) {
		dispatch->plugin_pipeline_active = 0;
		dispatch->policy_active = 0;
	}
	if (prepare_dispatch_reply_ingress_v6(skb, dispatch, 0) != 0)
		return TC_ACT_UNSPEC;
	return dispatch_reply_ingress_v6_core_prepared(skb, 0);
}

static __always_inline int dispatch_reply_ingress_pipeline_core_v6(struct __sk_buff *skb, int with_policy)
{
	struct tc_dispatch_ctx_v6 *dispatch = lookup_tc_dispatch_scratch_v6();
	struct tc_plugin_ctx_v6 *plugin_ctx = 0;

	if (dispatch && (dispatch->plugin_post_mask != 0 || dispatch->plugin_apply_mask != 0))
		plugin_ctx = lookup_tc_plugin_ctx_v6();
	if (dispatch && dispatch->plugin_core_enable == 0) {
		dispatch->have_flow = 0;
		dispatch->have_rule = 0;
		dispatch->plugin_chain_index = 0;
		if (plugin_ctx)
			__builtin_memset(plugin_ctx, 0, sizeof(*plugin_ctx));
		if (dispatch->plugin_post_mask != 0)
			bpf_tail_call(skb, &tc_prog_chain_v4, FORWARD_TC_PROG_V4_PLUGIN_POST_REPLY_CONTINUE);
		return finish_reply_pipeline_v6(skb, TC_ACT_UNSPEC);
	}
	if (prepare_dispatch_reply_ingress_v6(skb, dispatch, plugin_ctx) != 0)
		return finish_reply_pipeline_v6(skb, TC_ACT_UNSPEC);
	if (dispatch->plugin_post_mask != 0) {
		dispatch->plugin_chain_index = 0;
		bpf_tail_call(skb, &tc_prog_chain_v4, FORWARD_TC_PROG_V4_PLUGIN_POST_REPLY_CONTINUE);
	}
	return dispatch_reply_ingress_v6_core_prepared(skb, with_policy);
}

static __always_inline int dispatch_reply_pipeline_v6(struct __sk_buff *skb, __u32 attach)
{
	struct tc_plugin_config_v4 *config = lookup_tc_plugin_config_v4();
	struct tc_dispatch_ctx_v6 *dispatch;
	int first = TC_PLUGIN_REPLY_RECORDS_FIRST(config, attach);
	int fast;

	if (!first) {
		dispatch = lookup_tc_dispatch_scratch_v6();
		if (dispatch)
			capture_tc_plugin_dispatch_v6(skb, dispatch, config, 1, attach);
		if (TC_PLUGIN_DISPATCH_HOOKED(dispatch)) {
			if (dispatch->plugin_pre_mask != 0 || dispatch->plugin_core_enable == 0)
				clear_tc_plugin_ctx_v6();
			if (dispatch->plugin_pre_mask != 0 &&
			    !try_tail_call_single_pre_plugin_v6(skb, dispatch, FORWARD_TC_PLUGIN_STAGE_PRE_REPLY))
				bpf_tail_call(skb, &tc_prog_chain_v4, FORWARD_TC_PROG_V4_PLUGIN_PRE_REPLY_CONTINUE);
			return dispatch_reply_ingress_pipeline_core_v6(skb, 0);
		}
		if (dispatch && dispatch->plugin_core_enable == 0)
			return TC_ACT_UNSPEC;
	}
	/* One fast attempt: ahead of the capture where the chain allowed it. */
	fast = try_reply_flow_fast_v6(skb);
	if (fast != FORWARD_TC_SLOW_PATH)
		return fast;
	if (first) {
		/* Not a recorded flow: the capture it skipped, for the state it leaves. */
		dispatch = lookup_tc_dispatch_scratch_v6();
		if (dispatch)
			capture_tc_plugin_dispatch_v6(skb, dispatch, config, 1, attach);
	}
	return dispatch_reply_ingress_v6(skb);
}

static __always_inline int dispatch_plugin_pre_reply_continue_v6(struct __sk_buff *skb)
{
	struct tc_dispatch_ctx_v6 *dispatch = lookup_tc_dispatch_scratch_v6();

	if (dispatch) {
		tc_plugin_metric_continue(FORWARD_TC_PLUGIN_METRIC_PRE_REPLY_BASE, dispatch->plugin_chain_index, 1);
		tc_plugin_run_stage(skb, &dispatch->plugin_chain_index, dispatch->plugin_pre_mask,
			dispatch->plugin_chain_bank, FORWARD_TC_PLUGIN_STAGE_PRE_REPLY, 1);
	}
	bpf_tail_call(skb, &tc_prog_chain_v4, FORWARD_TC_PROG_V4_REPLY_CORE);
	return dispatch_reply_ingress_pipeline_core_v6(skb, 1);
}

static __always_inline int dispatch_plugin_post_reply_continue_v6(struct __sk_buff *skb)
{
	struct tc_dispatch_ctx_v6 *dispatch = lookup_tc_dispatch_scratch_v6();

	if (dispatch) {
		tc_plugin_metric_continue(FORWARD_TC_PLUGIN_METRIC_POST_REPLY_BASE, dispatch->plugin_chain_index, 1);
		tc_plugin_run_stage(skb, &dispatch->plugin_chain_index, dispatch->plugin_post_mask,
			dispatch->plugin_chain_bank, FORWARD_TC_PLUGIN_STAGE_POST_REPLY, 1);
	}
	return dispatch_reply_ingress_v6_core_prepared(skb, 1);
}

static __always_inline int dispatch_plugin_reply_apply_continue_v6(struct __sk_buff *skb)
{
	struct tc_dispatch_ctx_v6 *dispatch = lookup_tc_dispatch_scratch_v6();

	if (!dispatch)
		return TC_ACT_UNSPEC;
	tc_plugin_metric_continue(FORWARD_TC_PLUGIN_METRIC_REPLY_APPLY_BASE, dispatch->plugin_chain_index, 1);
	tc_plugin_run_stage(skb, &dispatch->plugin_chain_index, dispatch->plugin_apply_mask,
		dispatch->plugin_chain_bank, FORWARD_TC_PLUGIN_STAGE_REPLY_APPLY, 1);
	return dispatch->plugin_final_action;
}

static __always_inline int tc_packet_is_ipv6(struct __sk_buff *skb)
{
	__u16 proto = 0;
	int l3_off = 0;

	if ((__be16)skb->protocol == bpf_htons(ETH_P_IPV6))
		return 1;
	return parse_eth_proto(skb, &proto, &l3_off) == 0 && proto == bpf_htons(ETH_P_IPV6);
}

static __always_inline int handle_forward_ingress_v4_transparent(struct __sk_buff *skb)
{
	struct tc_dispatch_ctx_v4 *dispatch = lookup_tc_dispatch_scratch_v4();

	if (!dispatch || !dispatch->have_rule)
		return TC_ACT_UNSPEC;
	if (is_passthrough_rule(&dispatch->rule_value) || is_fullnat_rule(&dispatch->rule_value))
		return TC_ACT_UNSPEC;
	return handle_transparent_forward(skb, &dispatch->ctx, &dispatch->rule_value);
}

static __always_inline int handle_forward_ingress_v4_fullnat(struct __sk_buff *skb)
{
	struct tc_dispatch_ctx_v4 *dispatch = lookup_tc_dispatch_scratch_v4();
	struct flow_value_v4 *front_flow;
	struct flow_value_v4 *active_flow;
	struct flow_value_v4 *old_flow = 0;

	if (!dispatch || !dispatch->have_rule)
		return TC_ACT_UNSPEC;
	if (!is_fullnat_rule(&dispatch->rule_value) || is_egress_nat_rule(&dispatch->rule_value))
		return TC_ACT_UNSPEC;
	if (local_dst_mac_mismatch(skb, dispatch->ctx.rule_wildcard_addr))
		return TC_ACT_OK;
	dispatch->have_flow = 0;
	dispatch->flow_bank = FORWARD_TC_FLOW_BANK_ACTIVE;
	__builtin_memset(&dispatch->flow_key, 0, sizeof(dispatch->flow_key));
	build_front_flow_key(skb, &dispatch->ctx, &dispatch->flow_key);
	active_flow = lookup_flow_v4_in_bank(FORWARD_TC_FLOW_BANK_ACTIVE, &dispatch->flow_key);
	if (tc_flow_old_bank_enabled_v4())
		old_flow = lookup_flow_v4_in_bank(FORWARD_TC_FLOW_BANK_OLD, &dispatch->flow_key);
	front_flow = active_flow;
	if (front_flow) {
		dispatch->flow_bank = FORWARD_TC_FLOW_BANK_ACTIVE;
	} else if (old_flow) {
		dispatch->flow_bank = FORWARD_TC_FLOW_BANK_OLD;
		front_flow = old_flow;
	}
	if (copy_flow_v4(front_flow, &dispatch->flow_key, &dispatch->flow_value) == 0 &&
		is_fullnat_front_flow(&dispatch->flow_value)) {
		dispatch->have_flow = 1;
		bpf_tail_call(skb, &tc_prog_chain_v4, FORWARD_TC_PROG_V4_FULLNAT_EXISTING);
		return TC_ACT_UNSPEC;
	}
	bpf_tail_call(skb, &tc_prog_chain_v4, FORWARD_TC_PROG_V4_FULLNAT_NEW);
	return TC_ACT_UNSPEC;
}

static __always_inline int handle_forward_ingress_v4_egress_nat(struct __sk_buff *skb)
{
	struct tc_dispatch_ctx_v4 *dispatch = lookup_tc_dispatch_scratch_v4();

	if (!dispatch || !dispatch->have_rule)
		return TC_ACT_UNSPEC;
	if (!is_egress_nat_rule(&dispatch->rule_value))
		return TC_ACT_UNSPEC;
	if (egress_nat_dst_is_local_v4(dispatch->ctx.dst_addr))
		return TC_ACT_OK;
	if (egress_nat_dst_mac_mismatch(skb, &dispatch->rule_value))
		return TC_ACT_OK;
	return drop_later_fragments_v4(skb, &dispatch->ctx, handle_egress_nat_forward(skb, &dispatch->ctx, &dispatch->rule_value));
}

/*
 * Opens egress NAT flows. Probing for a free NAT port is most of what the
 * verifier walks on this path, since it walks the code after the probe again
 * for each of the probe's outcomes; kept out of the egress NAT program, which
 * handles the flows already open, the probes no longer multiply that program.
 * The dispatcher comes here straight away when it finds no flow, so a new
 * flow's first packet takes as many tail calls as before and the plugin
 * hook budget holds.
 */
static __always_inline int handle_forward_ingress_v4_egress_nat_new(struct __sk_buff *skb)
{
	struct tc_dispatch_ctx_v4 *dispatch = lookup_tc_dispatch_scratch_v4();
	struct flow_key_v4 front_key = {};

	if (!dispatch || !dispatch->have_rule)
		return TC_ACT_UNSPEC;
	if (!is_egress_nat_rule(&dispatch->rule_value))
		return TC_ACT_UNSPEC;
	if (egress_nat_dst_is_local_v4(dispatch->ctx.dst_addr))
		return TC_ACT_OK;
	if (egress_nat_dst_mac_mismatch(skb, &dispatch->rule_value))
		return TC_ACT_OK;
	/* A listener on this host took it at the bridge port it came in by; this
	 * is the bridge. */
	if ((skb->mark & FORWARD_LOCAL_LISTENER_MARK_MASK) == FORWARD_LOCAL_LISTENER_MARK)
		return TC_ACT_OK;
	if (egress_nat_reply_to_host_socket_v4(skb, &dispatch->ctx)) {
		/* Perhaps a connection a listener on this host took before the
		 * client's choice of exit changed, which stays with it. */
		if (dispatch->ctx.proto == IPPROTO_TCP && (dispatch->ctx.ip_flags & FORWARD_IP_FLAG_FIRST_FRAGMENT) == 0)
			bpf_tail_call(skb, &tc_egress_nat_new_chain_v4, FORWARD_TC_LOCAL_LISTENER_V4);
		return TC_ACT_OK;
	}
	if (is_full_cone_egress_nat_rule(&dispatch->rule_value)) {
		build_full_cone_front_flow_key(skb, &dispatch->ctx, &front_key);
		return drop_later_fragments_v4(skb, &dispatch->ctx,
			handle_egress_nat_forward_full_cone_new(skb, &dispatch->ctx, &dispatch->rule_value, &front_key));
	}
	build_front_flow_key(skb, &dispatch->ctx, &front_key);
	return drop_later_fragments_v4(skb, &dispatch->ctx, handle_egress_nat_forward_new(skb, &dispatch->ctx, &dispatch->rule_value, &front_key));
}

static __always_inline int handle_forward_ingress_v4_fullnat_existing(struct __sk_buff *skb)
{
	struct tc_dispatch_ctx_v4 *dispatch = lookup_tc_dispatch_scratch_v4();

	if (!dispatch || !dispatch->have_rule || !dispatch->have_flow)
		return TC_ACT_UNSPEC;
	if (!is_fullnat_front_flow(&dispatch->flow_value))
		return TC_ACT_UNSPEC;
	return handle_fullnat_forward_existing(
		skb,
		&dispatch->ctx,
		&dispatch->rule_value,
		&dispatch->flow_value,
		dispatch->flow_bank | FORWARD_TC_FLOW_BANK_DISPATCH_SNAPSHOT
	);
}

static __always_inline int handle_forward_ingress_v4_fullnat_new(struct __sk_buff *skb)
{
	struct tc_dispatch_ctx_v4 *dispatch = lookup_tc_dispatch_scratch_v4();

	if (!dispatch || !dispatch->have_rule || dispatch->have_flow)
		return TC_ACT_UNSPEC;
	return handle_fullnat_forward_new(skb, &dispatch->ctx, &dispatch->rule_value, &dispatch->flow_key);
}

static __always_inline int handle_reply_ingress_v4_transparent(struct __sk_buff *skb)
{
	struct tc_dispatch_ctx_v4 *dispatch = lookup_tc_dispatch_scratch_v4();

	if (!dispatch || !dispatch->have_flow)
		return TC_ACT_UNSPEC;
	if ((dispatch->flow_value.flags & FORWARD_FLOW_FLAG_FULL_NAT) != 0)
		return TC_ACT_UNSPEC;
	if (is_fullnat_reply_flow(&dispatch->flow_value))
		return TC_ACT_UNSPEC;
	return handle_transparent_reply(skb, &dispatch->ctx, &dispatch->flow_key, &dispatch->flow_value, dispatch->flow_bank | FORWARD_TC_FLOW_BANK_DISPATCH_SNAPSHOT);
}

static __always_inline int handle_reply_ingress_v4_fullnat(struct __sk_buff *skb)
{
	struct tc_dispatch_ctx_v4 *dispatch = lookup_tc_dispatch_scratch_v4();

	if (!dispatch || !dispatch->have_flow)
		return TC_ACT_UNSPEC;
	if (!is_fullnat_reply_flow(&dispatch->flow_value))
		return TC_ACT_UNSPEC;
	return handle_fullnat_reply(skb, &dispatch->ctx, &dispatch->flow_key, &dispatch->flow_value, dispatch->flow_bank | FORWARD_TC_FLOW_BANK_DISPATCH_SNAPSHOT);
}

/*
 * Attached when every IPv4 rule is transparent: of the fast paths of
 * try_front_flow_fast_v4 only that one can serve a packet here.
 */
SEC("classifier/forward_ingress")
int forward_ingress(struct __sk_buff *skb)
{
	int fast = try_transparent_only_fast_v4(skb);

	if (fast == FORWARD_TC_NO_RULE)
		return TC_ACT_UNSPEC;
	if (fast != FORWARD_TC_SLOW_PATH)
		return fast;
	return handle_forward_ingress_v4(skb);
}

SEC("classifier/forward_ingress_dispatch")
int forward_ingress_dispatch(struct __sk_buff *skb)
{
	return dispatch_forward_ingress_v4(skb);
}

SEC("classifier/forward_ingress_pipeline")
int forward_ingress_pipeline(struct __sk_buff *skb)
{
	if (tc_packet_is_ipv6(skb))
		return TC_ACT_UNSPEC;
	return dispatch_forward_pipeline_v4(skb, FORWARD_TC_PLUGIN_ATTACH_INGRESS);
}

SEC("classifier/forward_egress_pipeline")
int forward_egress_pipeline(struct __sk_buff *skb)
{
	if (tc_packet_is_ipv6(skb))
		return TC_ACT_UNSPEC;
	return dispatch_forward_pipeline_v4(skb, FORWARD_TC_PLUGIN_ATTACH_EGRESS);
}

SEC("classifier/forward_ingress_v6_pipeline")
int forward_ingress_v6_pipeline(struct __sk_buff *skb)
{
	if (!tc_packet_is_ipv6(skb))
		return TC_ACT_UNSPEC;
	return dispatch_forward_pipeline_v6(skb, FORWARD_TC_PLUGIN_ATTACH_INGRESS);
}

SEC("classifier/forward_egress_v6_pipeline")
int forward_egress_v6_pipeline(struct __sk_buff *skb)
{
	if (!tc_packet_is_ipv6(skb))
		return TC_ACT_UNSPEC;
	return dispatch_forward_pipeline_v6(skb, FORWARD_TC_PLUGIN_ATTACH_EGRESS);
}

SEC("classifier/forward_ingress_v4_core")
int forward_ingress_v4_core(struct __sk_buff *skb)
{
	if (tc_packet_is_ipv6(skb))
		return dispatch_forward_ingress_pipeline_core_v6(skb);
	return dispatch_forward_ingress_pipeline_core_v4(skb, 1);
}

SEC("classifier/forward_ingress_v4_plugin_continue")
int forward_ingress_v4_plugin_continue(struct __sk_buff *skb)
{
	if (tc_packet_is_ipv6(skb))
		return dispatch_plugin_pre_forward_continue_v6(skb);
	return dispatch_plugin_pre_forward_continue_v4(skb);
}

SEC("classifier/forward_ingress_v4_plugin_post_lookup_continue")
int forward_ingress_v4_plugin_post_lookup_continue(struct __sk_buff *skb)
{
	if (tc_packet_is_ipv6(skb))
		return dispatch_plugin_post_lookup_continue_v6(skb);
	return dispatch_plugin_post_lookup_continue_v4(skb);
}

SEC("classifier/forward_ingress_v4_plugin_post_apply_continue")
int forward_ingress_v4_plugin_post_apply_continue(struct __sk_buff *skb)
{
	if (tc_packet_is_ipv6(skb))
		return dispatch_plugin_post_apply_continue_v6(skb);
	return dispatch_plugin_post_apply_continue_v4(skb);
}

SEC("classifier/reply_ingress_pipeline")
int reply_ingress_pipeline(struct __sk_buff *skb)
{
	if (tc_packet_is_ipv6(skb))
		return TC_ACT_UNSPEC;
	return dispatch_reply_pipeline_v4(skb, FORWARD_TC_PLUGIN_ATTACH_INGRESS);
}

SEC("classifier/reply_egress_pipeline")
int reply_egress_pipeline(struct __sk_buff *skb)
{
	if (tc_packet_is_ipv6(skb))
		return TC_ACT_UNSPEC;
	return dispatch_reply_pipeline_v4(skb, FORWARD_TC_PLUGIN_ATTACH_EGRESS);
}

SEC("classifier/reply_ingress_v6_pipeline")
int reply_ingress_v6_pipeline(struct __sk_buff *skb)
{
	if (!tc_packet_is_ipv6(skb))
		return TC_ACT_UNSPEC;
	return dispatch_reply_pipeline_v6(skb, FORWARD_TC_PLUGIN_ATTACH_INGRESS);
}

SEC("classifier/reply_egress_v6_pipeline")
int reply_egress_v6_pipeline(struct __sk_buff *skb)
{
	if (!tc_packet_is_ipv6(skb))
		return TC_ACT_UNSPEC;
	return dispatch_reply_pipeline_v6(skb, FORWARD_TC_PLUGIN_ATTACH_EGRESS);
}

SEC("classifier/reply_ingress_v4_core")
int reply_ingress_v4_core(struct __sk_buff *skb)
{
	if (tc_packet_is_ipv6(skb))
		return dispatch_reply_ingress_pipeline_core_v6(skb, 1);
	return dispatch_reply_ingress_pipeline_core_v4(skb, 1);
}

SEC("classifier/reply_ingress_v4_plugin_continue")
int reply_ingress_v4_plugin_continue(struct __sk_buff *skb)
{
	if (tc_packet_is_ipv6(skb))
		return dispatch_plugin_pre_reply_continue_v6(skb);
	return dispatch_plugin_pre_reply_continue_v4(skb);
}

SEC("classifier/reply_ingress_v4_plugin_post_reply_continue")
int reply_ingress_v4_plugin_post_reply_continue(struct __sk_buff *skb)
{
	if (tc_packet_is_ipv6(skb))
		return dispatch_plugin_post_reply_continue_v6(skb);
	return dispatch_plugin_post_reply_continue_v4(skb);
}

SEC("classifier/reply_ingress_v4_plugin_post_apply_continue")
int reply_ingress_v4_plugin_post_apply_continue(struct __sk_buff *skb)
{
	if (tc_packet_is_ipv6(skb))
		return dispatch_plugin_reply_apply_continue_v6(skb);
	return dispatch_plugin_reply_apply_continue_v4(skb);
}

SEC("classifier/forward_ingress_v4_transparent")
int forward_ingress_v4_transparent(struct __sk_buff *skb)
{
	return finish_forward_pipeline_v4(skb, handle_forward_ingress_v4_transparent(skb));
}

SEC("classifier/forward_ingress_v4_fullnat")
int forward_ingress_v4_fullnat(struct __sk_buff *skb)
{
	return finish_forward_pipeline_v4(skb, handle_forward_ingress_v4_fullnat(skb));
}

SEC("classifier/forward_ingress_v4_fullnat_existing")
int forward_ingress_v4_fullnat_existing(struct __sk_buff *skb)
{
	return finish_forward_pipeline_v4(skb, handle_forward_ingress_v4_fullnat_existing(skb));
}

SEC("classifier/forward_ingress_v4_fullnat_new")
int forward_ingress_v4_fullnat_new(struct __sk_buff *skb)
{
	return finish_forward_pipeline_v4(skb, handle_forward_ingress_v4_fullnat_new(skb));
}

SEC("classifier/forward_ingress_v4_egress_nat")
int forward_ingress_v4_egress_nat(struct __sk_buff *skb)
{
	return finish_forward_pipeline_v4(skb, handle_forward_ingress_v4_egress_nat(skb));
}

SEC("classifier/forward_ingress_v4_egress_nat_new")
int forward_ingress_v4_egress_nat_new(struct __sk_buff *skb)
{
	return finish_forward_new_v4(skb, handle_forward_ingress_v4_egress_nat_new(skb));
}

SEC("classifier/forward_ingress_v6")
int forward_ingress_v6(struct __sk_buff *skb)
{
	struct packet_ctx_v6 *ctx_v6;
	struct rule_value_v6 *rule_v6;
	int fast = try_front_flow_fast_v6(skb);

	if (fast != FORWARD_TC_SLOW_PATH)
		return fast;
	ctx_v6 = lookup_scratch_ctx_v6();
	if (!ctx_v6)
		return TC_ACT_UNSPEC;
	__builtin_memset(ctx_v6, 0, sizeof(*ctx_v6));
	if (parse_ipv6_l4(skb, ctx_v6) < 0)
		return TC_ACT_UNSPEC;
	rule_v6 = lookup_rule_v6(skb, ctx_v6);
	if (!rule_v6)
		return TC_ACT_UNSPEC;
	if (!is_fullnat_rule_v6(rule_v6))
		return TC_ACT_UNSPEC;
	if (local_dst_mac_mismatch(skb, ctx_v6->rule_wildcard_addr))
		return TC_ACT_OK;
	return handle_fullnat_forward_v6(skb, ctx_v6, rule_v6);
}

/*
 * Attached when every IPv4 rule is transparent, so its replies are the only
 * flows here the flow cache records.
 */
SEC("classifier/reply_ingress")
int reply_ingress(struct __sk_buff *skb)
{
	int fast = try_reply_flow_fast_v4(skb);

	if (fast != FORWARD_TC_SLOW_PATH)
		return fast;
	return handle_reply_ingress_v4(skb);
}

SEC("classifier/reply_ingress_dispatch")
int reply_ingress_dispatch(struct __sk_buff *skb)
{
	return dispatch_reply_ingress_v4(skb);
}

SEC("classifier/reply_ingress_v4_transparent")
int reply_ingress_v4_transparent(struct __sk_buff *skb)
{
	return finish_reply_pipeline_v4(skb, handle_reply_ingress_v4_transparent(skb));
}

SEC("classifier/reply_ingress_v4_fullnat")
int reply_ingress_v4_fullnat(struct __sk_buff *skb)
{
	return finish_reply_pipeline_v4(skb, handle_reply_ingress_v4_fullnat(skb));
}

SEC("classifier/reply_ingress_v6")
int reply_ingress_v6(struct __sk_buff *skb)
{
	struct packet_ctx_v6 *ctx_v6;
	struct flow_key_v6 *flow_key_v6;
	struct flow_value_v6 *flow_v6;
	__u8 flow_bank_v6 = FORWARD_TC_FLOW_BANK_ACTIVE;
	int fast = try_reply_flow_fast_v6(skb);

	if (fast != FORWARD_TC_SLOW_PATH)
		return fast;
	ctx_v6 = lookup_scratch_ctx_v6();
	flow_key_v6 = lookup_scratch_flow_key_v6();
	if (!ctx_v6 || !flow_key_v6)
		return TC_ACT_UNSPEC;
	__builtin_memset(ctx_v6, 0, sizeof(*ctx_v6));
	__builtin_memset(flow_key_v6, 0, sizeof(*flow_key_v6));
	if (parse_ipv6_l4(skb, ctx_v6) < 0)
		return TC_ACT_UNSPEC;

	flow_key_v6->ifindex = skb->ifindex;
	copy_ipv6_addr(flow_key_v6->src_addr, ctx_v6->src_addr);
	copy_ipv6_addr(flow_key_v6->dst_addr, ctx_v6->dst_addr);
	flow_key_v6->src_port = ctx_v6->src_port;
	flow_key_v6->dst_port = ctx_v6->dst_port;
	flow_key_v6->proto = ctx_v6->proto;

	flow_v6 = lookup_reply_flow_v6(flow_key_v6, &flow_bank_v6);
	if (!flow_v6)
		return TC_ACT_UNSPEC;
	if (!is_fullnat_reply_flow_v6(flow_v6))
		return TC_ACT_UNSPEC;
	return handle_fullnat_reply_v6(skb, ctx_v6, flow_key_v6, flow_v6, flow_bank_v6);
}

/*
 * ICMP errors about egress NAT flows. An error quotes the IPv4 header and the
 * first L4 bytes of the packet it reports, as that packet was where the error
 * was raised: after the NAT for one a LAN host sent (errors from the WAN),
 * before the NAT for one it received (errors from LAN hosts). The kernel
 * cannot match such an error to a flow it never saw, so the translators find
 * the flow from the quote and undo the NAT on the quoted packet and on the
 * error, and send it on like the flow's packets. Only untagged Ethernet frames
 * are translated; anything else continues as before.
 */
#define FORWARD_ICMP_ERROR_OUTER_OFF ((__u32)sizeof(struct ethhdr))
#define FORWARD_ICMP_ERROR_ICMP_OFF (FORWARD_ICMP_ERROR_OUTER_OFF + (__u32)sizeof(struct iphdr))
#define FORWARD_ICMP_ERROR_INNER_OFF (FORWARD_ICMP_ERROR_ICMP_OFF + (__u32)sizeof(struct icmphdr))
#define FORWARD_ICMP_ERROR_INNER_L4_OFF (FORWARD_ICMP_ERROR_INNER_OFF + (__u32)sizeof(struct iphdr))
/* Through the quoted ports, or echo identifier: the shortest error handled. */
#define FORWARD_ICMP_ERROR_MIN_LEN (FORWARD_ICMP_ERROR_INNER_L4_OFF + 8)
/* Outer IPv4 length of an error that quotes the inner TCP checksum. */
#define FORWARD_ICMP_ERROR_TCP_CHECK_LEN ((__u32)(2 * sizeof(struct iphdr) + sizeof(struct icmphdr) + 18))
/* Everything the translators read: through the quoted TCP checksum. */
#define FORWARD_ICMP_ERROR_PULL_LEN (FORWARD_ICMP_ERROR_INNER_L4_OFF + 18)

/*
 * The error's headers through the quoted ports, or NULL. Each header is a
 * constant offset from this one pointer: given a pointer per header, clang 18
 * merges their bounds checks into one and re-tests it after spilling the
 * pointers, and the verifier, unable to tie the two tests together, follows a
 * path where the check held but a pointer is NULL.
 */
static __always_inline void *icmp_error_headers_v4(struct __sk_buff *skb)
{
	return tc_packet_ptr(skb, 0, FORWARD_ICMP_ERROR_MIN_LEN);
}

struct icmp_error_v4 {
	__be32 outer_src;
	__be32 outer_dst;
	__be32 inner_src;
	__be32 inner_dst;
	/* Host order. A quoted echo carries its identifier as the source port. */
	__u16 inner_sport;
	__u16 inner_dport;
	__u16 outer_tot_len;
	__u8 inner_proto;
	__u8 inner_icmp_type;
	__u8 tos;
	__u8 pad[3];
};

static __always_inline int parse_icmp_error_v4(struct __sk_buff *skb, struct icmp_error_v4 *err)
{
	const void *hdrs;
	const struct ethhdr *eth;
	const struct iphdr *outer;
	const struct icmphdr *icmph;
	const struct iphdr *inner;
	const __be16 *l4;
	__u32 pull = FORWARD_ICMP_ERROR_PULL_LEN;

	if (skb->protocol != bpf_htons(ETH_P_IP) || tc_frame_of_vlan(skb))
		return -1;
	if (skb->len < pull)
		pull = skb->len;
	if (bpf_skb_pull_data(skb, pull) < 0)
		return -1;
	hdrs = icmp_error_headers_v4(skb);
	if (!hdrs)
		return -1;
	eth = hdrs;
	outer = hdrs + FORWARD_ICMP_ERROR_OUTER_OFF;
	icmph = hdrs + FORWARD_ICMP_ERROR_ICMP_OFF;
	inner = hdrs + FORWARD_ICMP_ERROR_INNER_OFF;
	l4 = hdrs + FORWARD_ICMP_ERROR_INNER_L4_OFF;
	if (eth->h_proto != bpf_htons(ETH_P_IP))
		return -1;
	if (outer->version != 4 || outer->ihl != 5 || outer->protocol != IPPROTO_ICMP)
		return -1;
	if ((bpf_ntohs(outer->frag_off) & FORWARD_IPV4_FRAG_MASK) != 0)
		return -1;
	/* The quote must hold the 8 L4 bytes, not Ethernet padding. */
	if (bpf_ntohs(outer->tot_len) < FORWARD_ICMP_ERROR_MIN_LEN - FORWARD_ICMP_ERROR_OUTER_OFF)
		return -1;
	if (!is_icmp_error_type(icmph->type))
		return -1;
	if (inner->version != 4 || inner->ihl != 5)
		return -1;
	/* Only a first fragment carries the ports. */
	if ((bpf_ntohs(inner->frag_off) & FORWARD_IPV4_FRAG_OFFSET_MASK) != 0)
		return -1;
	if (inner->protocol != IPPROTO_TCP && inner->protocol != IPPROTO_UDP && inner->protocol != IPPROTO_ICMP)
		return -1;

	err->outer_src = outer->saddr;
	err->outer_dst = outer->daddr;
	err->outer_tot_len = bpf_ntohs(outer->tot_len);
	err->tos = outer->tos;
	err->inner_src = inner->saddr;
	err->inner_dst = inner->daddr;
	err->inner_proto = inner->protocol;
	if (inner->protocol == IPPROTO_ICMP) {
		const struct icmphdr *quoted = (const void *)l4;

		err->inner_icmp_type = quoted->type;
		err->inner_sport = bpf_ntohs(quoted->un.echo.id);
		err->inner_dport = 0;
	} else {
		err->inner_sport = bpf_ntohs(l4[0]);
		err->inner_dport = bpf_ntohs(l4[1]);
	}
	return 0;
}

/*
 * Undoes the NAT of one quoted endpoint. With inner_src the quoted source and
 * the error's destination become addr (and the quoted source port port),
 * otherwise the quoted destination and the error's source. Every checksum
 * over a changed field follows: both IPv4 headers, the quoted L4 checksum when
 * it is quoted, and the ICMP checksum over the whole error.
 */
static __always_inline __sum16 icmp_error_quoted_l4_check(__sum16 check, __be32 old_addr, __be32 addr, __be16 old_port, __be16 port)
{
	check = csum_replace4_val(check, old_addr, addr);
	return csum_replace2_val(check, old_port, port);
}

static __always_inline int translate_icmp_error_v4(struct __sk_buff *skb, const struct icmp_error_v4 *err, int inner_src, __be32 addr, __be16 port)
{
	void *hdrs = icmp_error_headers_v4(skb);
	struct iphdr *outer;
	struct icmphdr *icmph;
	struct iphdr *inner;
	__be16 *l4;
	__sum16 icmp_check;
	__sum16 old_check;
	__sum16 check;
	__be32 old_addr;
	__be16 old_port;

	if (!hdrs)
		return -1;
	outer = hdrs + FORWARD_ICMP_ERROR_OUTER_OFF;
	icmph = hdrs + FORWARD_ICMP_ERROR_ICMP_OFF;
	inner = hdrs + FORWARD_ICMP_ERROR_INNER_OFF;
	l4 = hdrs + FORWARD_ICMP_ERROR_INNER_L4_OFF;
	icmp_check = icmph->checksum;
	if (inner_src) {
		outer->check = csum_replace4_val(outer->check, outer->daddr, addr);
		outer->daddr = addr;
		old_addr = inner->saddr;
		inner->saddr = addr;
	} else {
		outer->check = csum_replace4_val(outer->check, outer->saddr, addr);
		outer->saddr = addr;
		old_addr = inner->daddr;
		inner->daddr = addr;
	}
	old_check = inner->check;
	inner->check = csum_replace4_val(old_check, old_addr, addr);
	icmp_check = csum_replace4_val(icmp_check, old_addr, addr);
	icmp_check = csum_replace2_val(icmp_check, old_check, inner->check);

	if (err->inner_proto == IPPROTO_ICMP) {
		/* A quoted echo request: no pseudo-header, the identifier is the port. */
		old_port = l4[2];
		old_check = l4[1];
		l4[2] = port;
		l4[1] = csum_replace2_val(old_check, old_port, port);
		icmp_check = csum_replace2_val(icmp_check, old_port, port);
		icmp_check = csum_replace2_val(icmp_check, old_check, l4[1]);
		icmph->checksum = icmp_check;
		return 0;
	}
	if (inner_src) {
		old_port = l4[0];
		l4[0] = port;
	} else {
		old_port = l4[1];
		l4[1] = port;
	}
	icmp_check = csum_replace2_val(icmp_check, old_port, port);
	if (err->inner_proto == IPPROTO_UDP) {
		old_check = l4[3];
		/* Zero means the sender computed none. */
		if (old_check != 0) {
			check = icmp_error_quoted_l4_check(old_check, old_addr, addr, old_port, port);
			if (check == 0)
				check = 0xffff;
			l4[3] = check;
			icmp_check = csum_replace2_val(icmp_check, old_check, check);
		}
	} else if (err->outer_tot_len >= FORWARD_ICMP_ERROR_TCP_CHECK_LEN) {
		/* Past the shortest error: checked on its own. */
		__sum16 *tcp_check = tc_packet_ptr(skb, FORWARD_ICMP_ERROR_INNER_L4_OFF + 16, sizeof(*tcp_check));

		if (tcp_check) {
			old_check = *tcp_check;
			check = icmp_error_quoted_l4_check(old_check, old_addr, addr, old_port, port);
			*tcp_check = check;
			icmp_check = csum_replace2_val(icmp_check, old_check, check);
		}
	}
	icmph->checksum = icmp_check;
	return 0;
}

static __always_inline int send_icmp_error_v4(struct __sk_buff *skb, const struct icmp_error_v4 *err, const struct redirect_target_v4 *target)
{
	struct packet_ctx ctx = {};

	ctx.l3_off = sizeof(struct ethhdr);
	ctx.proto = IPPROTO_ICMP;
	ctx.tos = err->tos;
	ctx.tot_len = err->outer_tot_len;
	return redirect_ifindex_l2(skb, &ctx, target, load_kernel_nat_config_flags(), 0);
}

/* An error from the WAN about a packet a LAN host sent: back to that host. */
SEC("classifier/icmp_error_reply_v4")
int icmp_error_reply_v4(struct __sk_buff *skb)
{
	struct icmp_error_v4 err = {};
	struct flow_key_v4 key = {};
	struct redirect_target_v4 target = {};
	struct flow_value_v4 copy = {};
	const struct flow_value_v4 *flow = &copy;
	__u8 bank = FORWARD_TC_FLOW_BANK_ACTIVE;
	__u32 client_addr;
	__u16 client_port;

	if (parse_icmp_error_v4(skb, &err) < 0)
		return TC_ACT_UNSPEC;
	/* It reports a packet from the NAT address and returns to it. */
	if (err.outer_dst != err.inner_src)
		return TC_ACT_UNSPEC;
	key.ifindex = skb->ifindex;
	key.src_addr = bpf_ntohl(err.inner_dst);
	key.dst_addr = bpf_ntohl(err.inner_src);
	key.proto = err.inner_proto;
	if (err.inner_proto == IPPROTO_ICMP) {
		/* Of ICMP, only the hosts' echo requests have flows. */
		if (err.inner_icmp_type != ICMP_ECHO)
			return TC_ACT_UNSPEC;
		key.src_port = 0;
		key.dst_port = err.inner_sport;
	} else {
		key.src_port = err.inner_dport;
		key.dst_port = err.inner_sport;
	}
	if (copy_flow_v4(lookup_reply_flow_v4(&key, &bank), &key, &copy) < 0)
		return TC_ACT_UNSPEC;
	if (!is_egress_nat_flow(flow) || !is_fullnat_reply_flow(flow))
		return TC_ACT_UNSPEC;
	if (flow->nat_addr != bpf_ntohl(err.inner_src) || flow->nat_port != err.inner_sport)
		return TC_ACT_UNSPEC;
	client_addr = flow->client_addr;
	client_port = flow->client_port;
	target.ifindex = resolve_reply_redirect_ifindex(flow);
	if (!target.ifindex)
		return TC_ACT_UNSPEC;
	target.src_addr = bpf_ntohl(err.outer_src);
	target.dst_addr = client_addr;
	if (translate_icmp_error_v4(skb, &err, 1, bpf_htonl(client_addr), bpf_htons(client_port)) < 0)
		return TC_ACT_SHOT;
	return send_icmp_error_v4(skb, &err, &target);
}

/* An error from a LAN host about a packet it received: to the remote host. */
SEC("classifier/icmp_error_forward_v4")
int icmp_error_forward_v4(struct __sk_buff *skb)
{
	struct icmp_error_v4 err = {};
	struct flow_key_v4 key = {};
	struct packet_ctx flow_ctx = {};
	struct redirect_target_v4 target = {};
	struct flow_value_v4 copy = {};
	const struct flow_value_v4 *flow = &copy;
	const struct flow_value_v4 *live;
	const struct rule_value_v4 *rule;
	__u8 bank = FORWARD_TC_FLOW_BANK_ACTIVE;
	__u32 nat_addr;
	__u16 nat_port;
	__u32 rule_id;

	if (parse_icmp_error_v4(skb, &err) < 0)
		return TC_ACT_UNSPEC;
	/* A host that received an echo reply has nothing to report about it. */
	if (err.inner_proto == IPPROTO_ICMP)
		return TC_ACT_UNSPEC;
	/* The reporting host is the quoted destination. */
	if (err.outer_src != err.inner_dst)
		return TC_ACT_UNSPEC;
	key.ifindex = skb->ifindex;
	key.src_addr = bpf_ntohl(err.inner_dst);
	key.dst_addr = bpf_ntohl(err.inner_src);
	key.src_port = err.inner_dport;
	key.dst_port = err.inner_sport;
	key.proto = err.inner_proto;
	live = lookup_flow_v4_active_or_old(&key, &bank);
	if (!live) {
		/* A full-cone front entry is shared by every destination of its source. */
		key.dst_addr = 0;
		key.dst_port = 0;
		live = lookup_flow_v4_active_or_old(&key, &bank);
	}
	if (copy_flow_v4(live, &key, &copy) < 0)
		return TC_ACT_UNSPEC;
	if (!is_egress_nat_flow(flow) || !is_fullnat_front_flow(flow))
		return TC_ACT_UNSPEC;
	nat_addr = flow->nat_addr;
	nat_port = flow->nat_port;
	rule_id = flow->rule_id;
	/* Out through the uplink of the rule the flow's own packets match. */
	flow_ctx.dst_addr = err.inner_src;
	flow_ctx.dst_port = err.inner_sport;
	flow_ctx.proto = err.inner_proto;
	rule = lookup_rule_v4(skb, &flow_ctx);
	if (!is_egress_nat_rule(rule))
		return TC_ACT_UNSPEC;
	if (egress_nat_dst_mac_mismatch(skb, rule))
		return TC_ACT_UNSPEC;
	/* A flow an egress target opened leaves by that target's uplink, or
	 * not at all: while the target is gone or down, the flow's packets are
	 * dropped (apply_tc_policy_egress_v4), and so is an error about
	 * them. The stack would send it by its own routes. */
	if ((rule_id & ~FORWARD_EGRESS_TARGET_ID_MASK) == FORWARD_EGRESS_TARGET_RULE_ID_BASE) {
		__u32 egress_id = rule_id & FORWARD_EGRESS_TARGET_ID_MASK;

		rule = bpf_map_lookup_elem(&egress_targets_v4, &egress_id);
		if (!rule || (rule->flags & FORWARD_RULE_FLAG_DROP) || !rule->out_ifindex || rule->rule_id != rule_id)
			return TC_ACT_SHOT;
	}
	if (rule->rule_id != rule_id || !rule->out_ifindex)
		return TC_ACT_UNSPEC;
	target.ifindex = rule->out_ifindex;
	target.src_addr = nat_addr;
	target.dst_addr = bpf_ntohl(err.outer_dst);
	if (translate_icmp_error_v4(skb, &err, 0, bpf_htonl(nat_addr), bpf_htons(nat_port)) < 0)
		return TC_ACT_SHOT;
	return send_icmp_error_v4(skb, &err, &target);
}

/*
 * Runs before the core on its ingress hooks while the flow cache is enabled.
 * Anything it does not find, or may not handle, continues to the core.
 */
/*
 * Counts a later fragment into its datagram's terminal and says whether it
 * may pass, as terminal_admit does. One that goes with a dropped first
 * fragment counts as dropped where the terminal is blocked or limited; else
 * it was the NAT that dropped that one, which counts for no terminal.
 */
static __always_inline int terminal_admit_later_fragment(struct __sk_buff *skb, const struct packet_ctx *ctx, __u32 action)
{
	__u32 direction = (action & FORWARD_TC_FRAGMENT_DOWN) != 0 ? FORWARD_TERMINAL_DOWN : FORWARD_TERMINAL_UP;
	__u32 terminal = action >> FORWARD_TC_FRAGMENT_TERMINAL_SHIFT;
	struct terminal_state *state;
	struct terminal_stats *stats;

	if (terminal == FORWARD_TC_FRAGMENT_OF_SOURCE >> FORWARD_TC_FRAGMENT_TERMINAL_SHIFT)
		terminal = terminal_of_source(skb, ctx, lookup_scratch_keys());
	if ((action & FORWARD_TC_FRAGMENT_DROP) == 0)
		return terminal_admit(skb, ctx, &terminal, direction);
	if (terminal != 0) {
		state = bpf_map_lookup_elem(&terminals, &terminal);
		stats = bpf_map_lookup_elem(&terminal_stats, &terminal);
		if (state && stats && ((state->flags & FORWARD_TERMINAL_FLAG_BLOCKED) != 0 || state->limit[direction].cost_q16 != 0))
			stats->dropped[direction] += 1;
	}
	return 0;
}

/*
 * A later fragment of a datagram whose first fragment the NAT translated:
 * give it the addresses the first one got and send it the same way. The
 * fragments of other datagrams pass as before. Only Ethernet ingress, like
 * the ICMP error translators.
 */
static __always_inline int handle_ipv4_later_fragment(struct __sk_buff *skb)
{
	struct tc_fragment_key_v4 key = {};
	struct packet_ctx ctx = {};
	struct redirect_target_v4 target = {};
	const struct tc_fragment_value_v4 *frag;
	const struct iphdr *iph;
	int l3_off = sizeof(struct ethhdr);
	int check_off = l3_off + offsetof(struct iphdr, check);
	__u32 nat_cfg_flags = load_kernel_nat_config_flags();
	__be32 new_addr;

	if (skb->protocol != bpf_htons(ETH_P_IP) || tc_frame_of_vlan(skb))
		return TC_ACT_UNSPEC;
	iph = tc_packet_ptr(skb, l3_off, sizeof(*iph));
	if (!iph || iph->version != 4 || iph->ihl != 5)
		return TC_ACT_UNSPEC;
	if ((bpf_ntohs(iph->frag_off) & FORWARD_IPV4_FRAG_OFFSET_MASK) == 0)
		return TC_ACT_UNSPEC;
	key.ifindex = tc_skb_ifindex(skb);
	key.src_addr = iph->saddr;
	key.dst_addr = iph->daddr;
	key.id = iph->id;
	key.proto = iph->protocol;
	ctx.tos = iph->tos;
	ctx.proto = iph->protocol;
	ctx.tot_len = bpf_ntohs(iph->tot_len);
	ctx.l3_off = l3_off;
	ctx.l4_off = l3_off + (int)sizeof(*iph);

	frag = bpf_map_lookup_elem(&tc_fragments_v4, &key);
	if (!frag || bpf_ktime_get_ns() >= frag->expires_ns)
		return TC_ACT_UNSPEC;
	/* The path MTU check, which dropped the first one, names no terminal. */
	if (frag->action == FORWARD_TC_FRAGMENT_DROP) {
		tc_diag_oversize_drop();
		return TC_ACT_SHOT;
	}
	if (FORWARD_TERMINALS_ON && !terminal_admit_later_fragment(skb, &ctx, frag->action))
		return TC_ACT_SHOT;
	if ((frag->action & FORWARD_TC_FRAGMENT_DROP) != 0)
		return TC_ACT_SHOT;
	target.ifindex = frag->out_ifindex;
	target.src_addr = frag->src_addr;
	target.dst_addr = frag->dst_addr;

	new_addr = bpf_htonl(target.src_addr);
	if (new_addr != key.src_addr) {
		mark_lan_sender_v4(skb, key.src_addr, nat_cfg_flags & FORWARD_NAT_CONFIG_FLAG_MARK_LAN_SENDER);
		if (bpf_l3_csum_replace(skb, check_off, key.src_addr, new_addr, sizeof(new_addr)) < 0 ||
		    bpf_skb_store_bytes(skb, l3_off + offsetof(struct iphdr, saddr), &new_addr, sizeof(new_addr), 0) < 0)
			return TC_ACT_SHOT;
	}
	new_addr = bpf_htonl(target.dst_addr);
	if (new_addr != key.dst_addr) {
		if (bpf_l3_csum_replace(skb, check_off, key.dst_addr, new_addr, sizeof(new_addr)) < 0 ||
		    bpf_skb_store_bytes(skb, l3_off + offsetof(struct iphdr, daddr), &new_addr, sizeof(new_addr), 0) < 0)
			return TC_ACT_SHOT;
	}
	tc_diag_fragment_forwarded();
	return redirect_ifindex_l2(skb, &ctx, &target, nat_cfg_flags, 0);
}

SEC("classifier/fragment_forward_v4")
int fragment_forward_v4(struct __sk_buff *skb)
{
	return handle_ipv4_later_fragment(skb);
}

SEC("classifier/fragment_reply_v4")
int fragment_reply_v4(struct __sk_buff *skb)
{
	return handle_ipv4_later_fragment(skb);
}

/*
 * NPTv6 (RFC 6296) of the IPv6 egress targets in mode "nptv6"
 * (docs/EGRESS-IPV6.md): on the exit of such a target nptv6_egress
 * rewrites the source prefix of a packet from the LAN prefix to the
 * target's and nptv6_ingress the destination prefix back. The rewrite is
 * checksum neutral (one 16-bit word outside the prefix takes the
 * difference, as Linux's ip6t_NPT does it), so no L4 checksum changes and
 * fragments, ESP and every other protocol translate alike. An ICMPv6 error
 * carries the packet it answers, whose other address is rewritten the same
 * way, so Packet Too Big and unreachables reach their sender. The programs
 * attach only on the exits of such targets, ahead of every other program
 * there (the _l3 pair on an exit without a link-layer header), and keep no
 * state.
 */
#define NPTV6_DIR_EGRESS 0
#define NPTV6_DIR_INGRESS 1
#define NPTV6_IPPROTO_ICMPV6 58
#define NPTV6_IPV6_HDR_LEN 40
#define NPTV6_IPV6_SADDR_OFF 8
#define NPTV6_IPV6_DADDR_OFF 24
#define NPTV6_ICMPV6_HDR_LEN 8

/* An LPM key: prefixlen counts ifindex and dir (64 bits) and the prefix. */
struct nptv6_key_v1 {
	__u32 prefixlen;
	__u32 ifindex;
	__u32 dir;
	__u8 addr[16];
};

/*
 * The translation of the addresses the key matches: prefix (the bits mask
 * selects, both in packet byte order) replaces theirs, and adjustment is
 * added (one's complement) to word adj_word, 3 for a prefix of /48 or
 * shorter; 0 picks the first of words 4-7 that is not 0xffff.
 */
struct nptv6_rule_v1 {
	__u32 prefix[2];
	__u32 mask[2];
	__u16 adjustment;
	__u8 adj_word;
	__u8 reserved;
};

struct bpf_map_def SEC("maps") nptv6_v1 = {
	.type = BPF_MAP_TYPE_LPM_TRIE,
	.key_size = sizeof(struct nptv6_key_v1),
	.value_size = sizeof(struct nptv6_rule_v1),
	.max_entries = 512,
	.map_flags = BPF_F_NO_PREALLOC,
};

union nptv6_addr {
	__u8 bytes[16];
	__u16 words[8];
	__u32 dwords[4];
};

/* Adds adjustment to word (one's complement, 0xffff becomes 0). */
static __always_inline __u16 nptv6_adjust_word(__u16 word, __u16 adjustment)
{
	__u32 sum = (__u32)word + adjustment;

	sum = (sum & 0xffff) + (sum >> 16);
	if (sum == 0xffff)
		sum = 0;
	return (__u16)sum;
}

/* 0: translated; 1: no rule; -1: the address cannot be translated. */
static __always_inline int nptv6_map_addr(const struct nptv6_rule_v1 *rule, union nptv6_addr *addr)
{
	addr->dwords[0] = (addr->dwords[0] & ~rule->mask[0]) | rule->prefix[0];
	addr->dwords[1] = (addr->dwords[1] & ~rule->mask[1]) | rule->prefix[1];
	if (rule->adj_word == 3) {
		addr->words[3] = nptv6_adjust_word(addr->words[3], rule->adjustment);
	} else if (addr->words[4] != 0xffff) {
		addr->words[4] = nptv6_adjust_word(addr->words[4], rule->adjustment);
	} else if (addr->words[5] != 0xffff) {
		addr->words[5] = nptv6_adjust_word(addr->words[5], rule->adjustment);
	} else if (addr->words[6] != 0xffff) {
		addr->words[6] = nptv6_adjust_word(addr->words[6], rule->adjustment);
	} else if (addr->words[7] != 0xffff) {
		addr->words[7] = nptv6_adjust_word(addr->words[7], rule->adjustment);
	} else {
		return -1;
	}
	return 0;
}

/* Translates the address at off by the rule of (ifindex, dir) it matches. */
static __always_inline int nptv6_rewrite(struct __sk_buff *skb, __u32 dir, __u32 off)
{
	struct nptv6_key_v1 key = {};
	struct nptv6_rule_v1 *rule;
	union nptv6_addr addr;

	if (bpf_skb_load_bytes(skb, off, addr.bytes, sizeof(addr.bytes)) < 0)
		return 1;
	key.prefixlen = 64 + 128;
	key.ifindex = skb->ifindex;
	key.dir = dir;
	__builtin_memcpy(key.addr, addr.bytes, sizeof(key.addr));
	rule = bpf_map_lookup_elem(&nptv6_v1, &key);
	if (!rule)
		return 1;
	if (nptv6_map_addr(rule, &addr) < 0)
		return -1;
	if (bpf_skb_store_bytes(skb, off, addr.bytes, sizeof(addr.bytes), BPF_F_RECOMPUTE_CSUM) < 0)
		return -1;
	return 0;
}

static __always_inline int nptv6_translate(struct __sk_buff *skb, __u32 dir, int l2)
{
	__u32 l3_off = 0;
	__u8 nexthdr = 0;
	__u8 icmp_type = 0;
	int ret;

	if (l2) {
		__u16 proto = 0;
		int off = 0;

		if (parse_eth_proto(skb, &proto, &off) < 0 || proto != bpf_htons(ETH_P_IPV6))
			return TC_ACT_UNSPEC;
		l3_off = (__u32)off;
	} else if ((__be16)skb->protocol != bpf_htons(ETH_P_IPV6)) {
		return TC_ACT_UNSPEC;
	}
	if (bpf_skb_load_bytes(skb, l3_off + 6, &nexthdr, sizeof(nexthdr)) < 0)
		return TC_ACT_UNSPEC;
	ret = nptv6_rewrite(skb, dir, l3_off + (dir == NPTV6_DIR_EGRESS ? NPTV6_IPV6_SADDR_OFF : NPTV6_IPV6_DADDR_OFF));
	if (ret < 0)
		return TC_ACT_SHOT;
	if (nexthdr != NPTV6_IPPROTO_ICMPV6)
		return TC_ACT_UNSPEC;
	/* An error answers a packet that went the other way: its destination
	 * on egress, its source on ingress. Also when the error itself is not
	 * translated: the router's own Time Exceeded or Packet Too Big about a
	 * packet it translated on the way in. */
	if (bpf_skb_load_bytes(skb, l3_off + NPTV6_IPV6_HDR_LEN, &icmp_type, sizeof(icmp_type)) < 0 || icmp_type >= ICMPV6_ECHO_REQUEST)
		return TC_ACT_UNSPEC;
	ret = nptv6_rewrite(skb, dir,
			    l3_off + NPTV6_IPV6_HDR_LEN + NPTV6_ICMPV6_HDR_LEN +
				    (dir == NPTV6_DIR_EGRESS ? NPTV6_IPV6_DADDR_OFF : NPTV6_IPV6_SADDR_OFF));
	return ret < 0 ? TC_ACT_SHOT : TC_ACT_UNSPEC;
}

SEC("classifier/nptv6_egress")
int nptv6_egress(struct __sk_buff *skb)
{
	return nptv6_translate(skb, NPTV6_DIR_EGRESS, 1);
}

SEC("classifier/nptv6_ingress")
int nptv6_ingress(struct __sk_buff *skb)
{
	return nptv6_translate(skb, NPTV6_DIR_INGRESS, 1);
}

SEC("classifier/nptv6_egress_l3")
int nptv6_egress_l3(struct __sk_buff *skb)
{
	return nptv6_translate(skb, NPTV6_DIR_EGRESS, 0);
}

SEC("classifier/nptv6_ingress_l3")
int nptv6_ingress_l3(struct __sk_buff *skb)
{
	return nptv6_translate(skb, NPTV6_DIR_INGRESS, 0);
}

/*
 * TCP of an egress target for a listener on this host (tcp_listener_port of
 * egress_target_plans): a proxy core then takes the client's connections as
 * sockets of the kernel's own TCP, with the addresses the client used,
 * instead of packets from a tunnel interface that it runs a TCP stack for.
 * The core tail calls forward_local_listener_v4 for TCP that chose such a
 * target and has no flow, and the new-flow program for TCP whose connection
 * has a socket here. It gives a new connection to the listener
 * (bpf_sk_assign, so the destination needs no rewrite) and marks every
 * packet, and a policy rule of user space routes the mark to the local
 * stack, which finds the connection's socket by itself. A connection it
 * cannot give away (DNS, no listener, or the client reuses a port whose last
 * connection still waits in TIME_WAIT) leaves by the target's interface.
 *
 * These connections have no flow. local_conns_v4 holds what a flow would for
 * the counters, the terminal table and evictions; an entry that is gone (a
 * restart of the daemon, a full table) comes back with the next packet, by
 * the socket. The programs and the table are loaded only while a target has
 * a listener.
 */
struct local_conn_key_v4 {
	__u32 client_addr;
	__u32 dst_addr;
	__u16 client_port;
	__u16 dst_port;
};

struct local_conn_value_v4 {
	__u64 last_seen_ns;
	__u32 rule_id;
	__u32 in_ifindex;
	/* The index in terminals of the device behind the connection. */
	__u32 terminal;
	__u32 flags;
};

/* User space ended the connection: its client gets a reset. */
#define FORWARD_LOCAL_CONN_EVICTED 0x1U
#define FORWARD_LOCAL_CONN_CLIENT_CLOSING 0x2U
#define FORWARD_LOCAL_CONN_LISTENER_CLOSING 0x4U

struct bpf_map_def SEC("maps") local_conns_v4 = {
	.type = BPF_MAP_TYPE_LRU_HASH,
	.key_size = sizeof(struct local_conn_key_v4),
	.value_size = sizeof(struct local_conn_value_v4),
	.max_entries = 32768,
};

/* bpf_skc_lookup_tcp (Linux 5.2) and bpf_sk_assign (5.7) by number, as UAPI
 * headers older than the kernel lack them. */
static struct bpf_sock *(*const forward_skc_lookup_tcp)(void *ctx, struct bpf_sock_tuple *tuple, __u32 tuple_size, __u64 netns, __u64 flags) = (void *)99;
static long (*const forward_sk_assign)(struct __sk_buff *skb, void *sk, __u64 flags) = (void *)124;

#define FORWARD_TCP_STATE_TIME_WAIT 6
#define FORWARD_TCP_STATE_LISTEN 10

/*
 * Gives the packet to the target's listener: 1 when it took it. The listener
 * is on 127.0.0.1, which no other host reaches.
 */
static __always_inline int local_listener_take_v4(struct __sk_buff *skb, const struct packet_ctx *ctx, __u32 rule_id)
{
	struct bpf_sock_tuple tuple = {};
	struct rule_value_v4 *target;
	__u32 egress_id = rule_id & FORWARD_EGRESS_TARGET_ID_MASK;
	struct bpf_sock *sk;
	long err = -1;

	target = bpf_map_lookup_elem(&egress_targets_v4, &egress_id);
	if (!target || (target->flags & FORWARD_RULE_FLAG_LOCAL_TCP) == 0)
		return 0;
	tuple.ipv4.saddr = ctx->src_addr;
	tuple.ipv4.daddr = bpf_htonl(0x7f000001U);
	tuple.ipv4.sport = bpf_htons(ctx->src_port);
	tuple.ipv4.dport = bpf_htons(target->backend_port);
	sk = forward_skc_lookup_tcp(skb, &tuple, sizeof(tuple.ipv4), BPF_F_CURRENT_NETNS, 0);
	if (!sk)
		return 0;
	if (sk->state == FORWARD_TCP_STATE_LISTEN)
		err = forward_sk_assign(skb, sk, 0);
	bpf_sk_release(sk);
	return err == 0;
}

/*
 * The state of the socket of exactly this connection, 0 for none (a listener
 * on a wildcard address does not count).
 */
static __always_inline __u32 local_listener_socket_state_v4(struct __sk_buff *skb, const struct packet_ctx *ctx)
{
	struct bpf_sock_tuple tuple = {};
	struct bpf_sock *sk;
	__u32 state = 0;

	tuple.ipv4.saddr = ctx->src_addr;
	tuple.ipv4.daddr = ctx->dst_addr;
	tuple.ipv4.sport = bpf_htons(ctx->src_port);
	tuple.ipv4.dport = bpf_htons(ctx->dst_port);
	sk = forward_skc_lookup_tcp(skb, &tuple, sizeof(tuple.ipv4), BPF_F_CURRENT_NETNS, 0);
	if (!sk)
		return 0;
	if (sk->state != FORWARD_TCP_STATE_LISTEN && sk->src_ip4 == ctx->dst_addr && sk->dst_ip4 == ctx->src_addr)
		state = sk->state;
	bpf_sk_release(sk);
	return state;
}

static __always_inline int handle_local_listener_v4(struct __sk_buff *skb)
{
	struct tc_dispatch_ctx_v4 *dispatch = lookup_tc_dispatch_scratch_v4();
	struct local_conn_value_v4 *conn;
	struct local_conn_value_v4 value = {};
	struct local_conn_key_v4 key = {};
	const struct packet_ctx *ctx;
	__u32 state;
	__u64 now;
	int opening;

	if (!dispatch || !dispatch->have_rule)
		return TC_ACT_UNSPEC;
	ctx = &dispatch->ctx;
	/* Taken at the bridge port it came in by. */
	if ((skb->mark & FORWARD_LOCAL_LISTENER_MARK_MASK) == FORWARD_LOCAL_LISTENER_MARK)
		return TC_ACT_OK;
	if ((ctx->ip_flags & FORWARD_IP_FLAG_FIRST_FRAGMENT) != 0)
		goto leave;
	opening = is_initial_tcp_syn(ctx);
	now = bpf_ktime_get_ns();
	key.client_addr = bpf_ntohl(ctx->src_addr);
	key.dst_addr = bpf_ntohl(ctx->dst_addr);
	key.client_port = ctx->src_port;
	key.dst_port = ctx->dst_port;
	conn = bpf_map_lookup_elem(&local_conns_v4, &key);
	if (conn && !opening) {
		if ((conn->flags & FORWARD_LOCAL_CONN_EVICTED) != 0) {
			/* The listener answers a packet of no connection of its
			 * own with a reset. The client's own reset goes to the
			 * proxy's socket, which ends there too. */
			if ((ctx->tcp_flags & FORWARD_TCP_FLAG_RST) == 0 && !local_listener_take_v4(skb, ctx, conn->rule_id))
				return TC_ACT_SHOT;
			skb->mark = FORWARD_LOCAL_LISTENER_MARK;
			return TC_ACT_OK;
		}
		goto count;
	}

	state = local_listener_socket_state_v4(skb, ctx);
	if (state == FORWARD_TCP_STATE_TIME_WAIT) {
		if (opening)
			goto leave;
		skb->mark = FORWARD_LOCAL_LISTENER_MARK;
		return TC_ACT_OK;
	}
	if (state == 0) {
		/* DNS goes to the interface: proxy cores answer it there. */
		if (!opening || ctx->dst_port == 53 || !local_listener_take_v4(skb, ctx, dispatch->rule_value.rule_id))
			goto leave;
	} else if (!conn && (dispatch->rule_value.flags & FORWARD_RULE_FLAG_LOCAL_TCP) == 0) {
		/* A socket that did not come from here (a transparent site's
		 * connection to its backend). */
		skb->mark = FORWARD_LOCAL_LISTENER_MARK;
		return TC_ACT_OK;
	}
	if (!conn || state == 0) {
		value.last_seen_ns = now;
		value.rule_id = dispatch->rule_value.rule_id;
		value.in_ifindex = skb->ifindex;
		value.terminal = terminal_of_source(skb, ctx, lookup_scratch_keys());
		bpf_map_update_elem(&local_conns_v4, &key, &value, BPF_ANY);
		if (state == 0)
			bump_rule_total_conns(value.rule_id);
		conn = bpf_map_lookup_elem(&local_conns_v4, &key);
		if (!conn) {
			skb->mark = FORWARD_LOCAL_LISTENER_MARK;
			return TC_ACT_OK;
		}
	}
count:
	if (!terminal_admit(skb, ctx, &conn->terminal, FORWARD_TERMINAL_UP))
		return TC_ACT_SHOT;
	add_rule_traffic_bytes(conn->rule_id, FORWARD_GET_PAYLOAD_LEN(ctx), 0);
	conn->last_seen_ns = now;
	if (ctx->closing)
		conn->flags |= FORWARD_LOCAL_CONN_CLIENT_CLOSING;
	skb->mark = FORWARD_LOCAL_LISTENER_MARK;
	return TC_ACT_OK;
leave:
	/* As the core goes on without this program. */
	bpf_tail_call(skb, &tc_egress_nat_new_chain_v4, FORWARD_TC_EGRESS_NAT_NEW_V4);
	bpf_tail_call(skb, &tc_prog_chain_v4, FORWARD_TC_PROG_V4_EGRESS_NAT_FORWARD);
	return TC_ACT_UNSPEC;
}

SEC("classifier/forward_local_listener_v4")
int forward_local_listener_v4(struct __sk_buff *skb)
{
	return finish_forward_new_v4(skb, handle_local_listener_v4(skb));
}

/*
 * What a listener on this host sends to a LAN client, on the egress hook of
 * the LAN interface: the download side of the counters and the terminal
 * table. A packet without a socket is forwarded traffic.
 */
SEC("classifier/local_listener_reply_v4")
int local_listener_reply_v4(struct __sk_buff *skb)
{
	struct local_conn_value_v4 *conn;
	struct local_conn_key_v4 key = {};
	struct packet_ctx *ctx;

	if (!skb->sk || skb->protocol != bpf_htons(ETH_P_IP))
		return TC_ACT_UNSPEC;
	ctx = lookup_scratch_ctx_v4();
	if (!ctx)
		return TC_ACT_UNSPEC;
	__builtin_memset(ctx, 0, sizeof(*ctx));
	if (parse_ipv4_l4(skb, ctx) < 0 || ctx->proto != IPPROTO_TCP)
		return TC_ACT_UNSPEC;
	key.client_addr = bpf_ntohl(ctx->dst_addr);
	key.dst_addr = bpf_ntohl(ctx->src_addr);
	key.client_port = ctx->dst_port;
	key.dst_port = ctx->src_port;
	conn = bpf_map_lookup_elem(&local_conns_v4, &key);
	if (!conn)
		return TC_ACT_UNSPEC;
	if (!terminal_admit(skb, ctx, &conn->terminal, FORWARD_TERMINAL_DOWN))
		return TC_ACT_SHOT;
	add_rule_traffic_bytes(conn->rule_id, 0, FORWARD_GET_PAYLOAD_LEN(ctx));
	conn->last_seen_ns = bpf_ktime_get_ns();
	if (ctx->closing)
		conn->flags |= FORWARD_LOCAL_CONN_LISTENER_CLOSING;
	return TC_ACT_UNSPEC;
}

/*
 * IPv6 of the terminal table. The core forwards no IPv6 of the LAN, the
 * kernel does, so a device's IPv6 is counted, limited and blocked where it
 * passes the LAN interface (the bridge, not its ports), by the MAC address on
 * the LAN's side: device_ingress_v6 takes what the devices send,
 * device_egress_v6 what they get, with the maps and the limits of
 * their IPv4. An address of terminal_local_nets_v6 on the far side (this
 * host's, the LANs', link-local, multicast) leaves a packet alone: the table
 * covers what goes to the Internet and what comes from there.
 *
 * User space loads the programs and the map beside the core's collection
 * while the table is on (kernel_device_v6_linux.rs), so nothing else pays
 * for them.
 */
struct terminal_local_net_key_v6 {
	__u32 prefixlen;
	__u8 addr[16];
};

struct bpf_map_def SEC("maps") terminal_local_nets_v6 = {
	.type = BPF_MAP_TYPE_LPM_TRIE,
	.key_size = sizeof(struct terminal_local_net_key_v6),
	.value_size = sizeof(__u32),
	.max_entries = 1024,
	.map_flags = BPF_F_NO_PREALLOC,
};

static __always_inline int device_traffic_v6(struct __sk_buff *skb, __u32 direction)
{
	struct {
		struct ethhdr eth;
		struct ipv6hdr ip;
	} __attribute__((packed)) hdr;
	struct terminal_local_net_key_v6 far = {};
	struct terminal_id_key device = {};
	struct packet_ctx ctx = {};
	const __u32 *index;
	__u32 terminal;
	__u32 len;
	__u8 doff;

	if (bpf_skb_load_bytes(skb, 0, &hdr, sizeof(hdr)) < 0)
		return TC_ACT_UNSPEC;
	__builtin_memcpy(device.mac, direction == FORWARD_TERMINAL_UP ? hdr.eth.h_source : hdr.eth.h_dest, ETH_ALEN);
	index = bpf_map_lookup_elem(&terminal_ids, &device);
	if (!index || *index == 0)
		return TC_ACT_UNSPEC;
	terminal = *index;
	far.prefixlen = 128;
	__builtin_memcpy(far.addr, direction == FORWARD_TERMINAL_UP ? hdr.ip.daddr : hdr.ip.saddr, sizeof(far.addr));
	if (bpf_map_lookup_elem(&terminal_local_nets_v6, &far))
		return TC_ACT_UNSPEC;
	ctx.l3_off = sizeof(hdr.eth);
	ctx.l4_off = sizeof(hdr);
	len = skb->len - sizeof(hdr.eth);
	ctx.tot_len = len > 0xffff ? 0xffff : len;
	/* The headers each segment of a GSO packet repeats. */
	if (tc_skb_gso_size(skb) != 0) {
		if (hdr.ip.nexthdr == IPPROTO_UDP)
			ctx.l4_hdr_len = sizeof(struct udphdr);
		else if (hdr.ip.nexthdr == IPPROTO_TCP && bpf_skb_load_bytes(skb, sizeof(hdr) + 12, &doff, sizeof(doff)) == 0)
			ctx.l4_hdr_len = (doff >> 4) * 4;
	}
	return terminal_admit(skb, &ctx, &terminal, direction) ? TC_ACT_UNSPEC : TC_ACT_SHOT;
}

/*
 * Its filter takes every protocol: one for IPv6 passes over a frame with a
 * priority tag (VLAN 0), which the kernel takes for an untagged one later.
 * Those of a VLAN belong to its interface. The kernel also takes off any
 * number of priority tags one after another, but only behind this hook: a
 * second one, which nobody has a use for, would hide the packet here. A tag
 * that names a VLAN behind the first one makes it a frame of that VLAN.
 */
SEC("classifier/device_ingress_v6")
int device_ingress_v6(struct __sk_buff *skb)
{
	__be16 tci = 0;

	if (tc_frame_of_vlan(skb))
		return TC_ACT_UNSPEC;
	if (skb->protocol == bpf_htons(ETH_P_8021Q) || skb->protocol == bpf_htons(ETH_P_8021AD)) {
		if (bpf_skb_load_bytes(skb, sizeof(struct ethhdr), &tci, sizeof(tci)) < 0)
			return TC_ACT_SHOT;
		return (tci & bpf_htons(FORWARD_VLAN_ID_MASK)) != 0 ? TC_ACT_UNSPEC : TC_ACT_SHOT;
	}
	if (skb->protocol != bpf_htons(ETH_P_IPV6))
		return TC_ACT_UNSPEC;
	return device_traffic_v6(skb, FORWARD_TERMINAL_UP);
}

SEC("classifier/device_egress_v6")
int device_egress_v6(struct __sk_buff *skb)
{
	return device_traffic_v6(skb, FORWARD_TERMINAL_DOWN);
}

char _license[] SEC("license") = "GPL";
