/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Helpers shared by forward-tc-bpf.c and forward-xdp-bpf.c.
 *
 * Each dataplane includes this after its maps and prototypes. The structs,
 * maps and per-bank helpers used here come from the including file, so a
 * helper only belongs here when both dataplanes need the same source text.
 */
#ifndef FORWARD_COMMON_H
#define FORWARD_COMMON_H

#define FORWARD_TCP_CLOSE_NONE 0
#define FORWARD_TCP_CLOSE_UPDATE 1
#define FORWARD_TCP_CLOSE_DELETE 2

/*
 * Flow records and NAT reservations that failed because the kernel had no
 * memory for the element (-ENOMEM) count in diag_v4's map_alloc_fail. Only
 * maps without preallocated elements (BPF_F_NO_PREALLOC) allocate on an
 * update, an update of an existing entry included; a full map fails with
 * -E2BIG instead and is not counted. A NAT reservation counts once, when it
 * fails as a whole, by the error of the last port it probed: a branch on
 * every probe would have the verifier walk the code after it once more for
 * each. The counter lives in diag_v4 because the programs already use that
 * map: a program may use at most 64 maps, and the largest ones are at 63.
 * FORWARD_DIAG_V4() is the including file's diag lookup.
 */
#define FORWARD_ENOMEM 12

static __always_inline void count_map_alloc_fail(long err)
{
	if (err == -FORWARD_ENOMEM) {
		struct kernel_diag_value_v4 *diag = FORWARD_DIAG_V4();

		if (diag)
			diag->map_alloc_fail += 1;
	}
}

/* Updates a flow record, counting an update without memory. */
static __always_inline long update_flow_entry(void *map, const void *key, const void *value, __u64 flags)
{
	long ret = bpf_map_update_elem(map, key, value, flags);

	count_map_alloc_fail(ret);
	return ret;
}

static __always_inline __u64 new_flow_session_id(void)
{
	__u64 session_id = ((__u64)bpf_get_prandom_u32() << 32) | (__u64)bpf_get_prandom_u32();

	return session_id ? session_id : 1;
}

static __always_inline int flow_matches_rule_v4(const struct flow_value_v4 *flow, const struct rule_value_v4 *rule)
{
	return flow && rule && flow->rule_id == rule->rule_id && flow->rule_revision == rule->revision;
}

static __always_inline int flow_matches_rule_v6(const struct flow_value_v6 *flow, const struct rule_value_v6 *rule)
{
	return flow && rule && flow->rule_id == rule->rule_id && flow->rule_revision == rule->revision;
}

static __always_inline int delete_flow_v4_session_in_bank(__u8 bank, const struct flow_key_v4 *key, __u64 session_id)
{
	struct flow_value_v4 *current = lookup_flow_v4_in_bank(bank, key);

	if (!current || current->session_id != session_id)
		return -1;
	return delete_flow_v4_in_bank(bank, key);
}

static __always_inline int delete_flow_v6_session_in_bank(__u8 bank, const struct flow_key_v6 *key, __u64 session_id)
{
	struct flow_value_v6 *current = lookup_flow_v6_in_bank(bank, key);

	if (!current || current->session_id != session_id)
		return -1;
	return delete_flow_v6_in_bank(bank, key);
}

static __always_inline int delete_nat_port_v4_session_in_bank(__u8 bank, const struct nat_port_key_v4 *key, __u64 session_id)
{
	struct nat_port_value_v4 *current = lookup_nat_port_v4_in_bank(bank, key);

	if (!current || current->session_id != session_id)
		return -1;
	return delete_nat_port_v4_in_bank(bank, key);
}

static __always_inline int delete_nat_port_v6_session_in_bank(__u8 bank, const struct nat_port_key_v6 *key, __u64 session_id)
{
	struct nat_port_value_v6 *current = lookup_nat_port_v6_in_bank(bank, key);

	if (!current || current->session_id != session_id)
		return -1;
	return delete_nat_port_v6_in_bank(bank, key);
}

static __always_inline int delete_nat_peer_v4_session_in_bank(__u8 bank, const struct nat_peer_key_v4 *key, __u64 session_id)
{
	struct nat_peer_value *current = lookup_nat_peer_v4_in_bank(bank, key);

	if (!current || current->session_id != session_id)
		return -1;
	return delete_nat_peer_v4_in_bank(bank, key);
}

static __always_inline int delete_nat_peer_v6_session_in_bank(__u8 bank, const struct nat_peer_key_v6 *key, __u64 session_id)
{
	struct nat_peer_value *current = lookup_nat_peer_v6_in_bank(bank, key);

	if (!current || current->session_id != session_id)
		return -1;
	return delete_nat_peer_v6_in_bank(bank, key);
}

static __always_inline __u16 csum_fold_helper(__u32 csum)
{
	csum = (csum & 0xffff) + (csum >> 16);
	csum = (csum & 0xffff) + (csum >> 16);
	return ~csum;
}

static __always_inline __sum16 csum_replace2_val(__sum16 check, __be16 old, __be16 new)
{
	__u32 csum = (~(__u32)check) & 0xffff;
	csum += (~(__u32)old) & 0xffff;
	csum += (__u32)new;
	return csum_fold_helper(csum);
}

static __always_inline __sum16 csum_replace4_val(__sum16 check, __be32 old, __be32 new)
{
	check = csum_replace2_val(check, (__be16)(old >> 16), (__be16)(new >> 16));
	return csum_replace2_val(check, (__be16)old, (__be16)new);
}

static __always_inline int mac_is_zero(const __u8 mac[ETH_ALEN])
{
#pragma unroll
	for (int i = 0; i < ETH_ALEN; i++) {
		if (mac[i] != 0)
			return 0;
	}
	return 1;
}

static __always_inline int mac_equal(const __u8 left[ETH_ALEN], const __u8 right[ETH_ALEN])
{
#pragma unroll
	for (int i = 0; i < ETH_ALEN; i++) {
		if (left[i] != right[i])
			return 0;
	}
	return 1;
}

static __always_inline int is_fullnat_rule(const struct rule_value_v4 *rule)
{
	return rule && (rule->flags & FORWARD_RULE_FLAG_FULL_NAT) != 0;
}

static __always_inline int is_fullnat_rule_v6(const struct rule_value_v6 *rule)
{
	return rule && (rule->flags & FORWARD_RULE_FLAG_FULL_NAT) != 0;
}

static __always_inline int is_egress_nat_rule(const struct rule_value_v4 *rule)
{
	return rule && (rule->flags & FORWARD_RULE_FLAG_EGRESS_NAT) != 0;
}

static __always_inline int is_full_cone_egress_nat_rule(const struct rule_value_v4 *rule)
{
	return is_egress_nat_rule(rule) && (rule->flags & FORWARD_RULE_FLAG_FULL_CONE) != 0;
}

static __always_inline int is_fullnat_front_flow(const struct flow_value_v4 *flow)
{
	if (!flow)
		return 0;
	if ((flow->flags & FORWARD_FLOW_FLAG_FULL_NAT) == 0)
		return 0;
	if ((flow->flags & FORWARD_FLOW_FLAG_FRONT_ENTRY) == 0)
		return 0;
	if (flow->nat_addr == 0 || flow->nat_port == 0)
		return 0;
	return 1;
}

static __always_inline int is_fullnat_reply_flow(const struct flow_value_v4 *flow)
{
	if (!flow)
		return 0;
	if ((flow->flags & FORWARD_FLOW_FLAG_FULL_NAT) == 0)
		return 0;
	if ((flow->flags & FORWARD_FLOW_FLAG_FRONT_ENTRY) != 0)
		return 0;
	if (flow->nat_addr == 0 || flow->nat_port == 0)
		return 0;
	return 1;
}

static __always_inline int is_egress_nat_flow(const struct flow_value_v4 *flow)
{
	return flow && (flow->flags & FORWARD_FLOW_FLAG_EGRESS_NAT) != 0;
}

static __always_inline int is_full_cone_flow(const struct flow_value_v4 *flow)
{
	return flow && (flow->flags & FORWARD_FLOW_FLAG_FULL_CONE) != 0;
}

static __always_inline int is_full_cone_front_flow(const struct flow_value_v4 *flow)
{
	return is_fullnat_front_flow(flow) && is_full_cone_flow(flow);
}

static __always_inline int is_full_cone_reply_flow(const struct flow_value_v4 *flow)
{
	return is_fullnat_reply_flow(flow) && is_full_cone_flow(flow);
}

static __always_inline int is_datagram_proto(__u8 proto)
{
	return proto == IPPROTO_UDP || proto == IPPROTO_ICMP;
}

static __always_inline int is_initial_tcp_syn(const struct packet_ctx *ctx)
{
	if (!ctx || ctx->proto != IPPROTO_TCP)
		return 0;
	return ctx->tcp_flags == FORWARD_TCP_FLAG_SYN;
}

static __always_inline int is_initial_tcp_syn_v6(const struct packet_ctx_v6 *ctx)
{
	if (!ctx || ctx->proto != IPPROTO_TCP)
		return 0;
	return ctx->tcp_flags == FORWARD_TCP_FLAG_SYN;
}

static __always_inline int tcp_packet_is_rst(__u8 proto, __u8 tcp_flags)
{
	return proto == IPPROTO_TCP && (tcp_flags & FORWARD_TCP_FLAG_RST) != 0;
}

static __always_inline int tcp_packet_has_fin(__u8 proto, __u8 tcp_flags)
{
	return proto == IPPROTO_TCP && (tcp_flags & FORWARD_TCP_FLAG_FIN) != 0;
}

static __always_inline int tcp_flow_close_complete(__u16 flow_flags, __u8 proto, __u8 tcp_flags)
{
	return proto == IPPROTO_TCP &&
		tcp_flags == FORWARD_TCP_FLAG_ACK &&
		(flow_flags & (FORWARD_FLOW_FLAG_FRONT_CLOSING | FORWARD_FLOW_FLAG_REPLY_CLOSING)) ==
			(FORWARD_FLOW_FLAG_FRONT_CLOSING | FORWARD_FLOW_FLAG_REPLY_CLOSING);
}

/*
 * The flags the first answer to the client sets, see tcp_reply_answers. A SYN-ACK
 * leaves the flow half-open until the client's next packet: whoever sent
 * SYNs from addresses that are not its own never sends one, and user space
 * removes such a flow after a minute instead of keeping it as an established
 * connection for up to a day.
 */
static __always_inline __u16 tcp_reply_seen_flags(__u8 tcp_flags)
{
	return FORWARD_FLOW_FLAG_REPLY_SEEN | ((tcp_flags & FORWARD_TCP_FLAG_SYN) != 0 ? FORWARD_FLOW_FLAG_HALF_OPEN : 0);
}

/*
 * Whether a packet of the reply direction answers the client at all. The
 * backend of a port forward that still holds an old connection from the same
 * NAT port answers a SYN with an ACK for that one. The client resets it, and
 * the flow must then go at once: the next SYN gets a NAT port anew. In an
 * egress NAT every packet counts.
 */
static __always_inline int tcp_reply_answers(__u16 pair_flags, __u8 tcp_flags)
{
	return (pair_flags & (FORWARD_FLOW_FLAG_REPLY_SEEN | FORWARD_FLOW_FLAG_EGRESS_NAT)) != 0 || (tcp_flags & FORWARD_TCP_FLAG_SYN) != 0;
}

#define FORWARD_FLOW_FLAGS_HALF_OPEN (FORWARD_FLOW_FLAG_HALF_OPEN | FORWARD_FLOW_FLAG_REPLY_RESET)

/*
 * Whether a packet of this direction, not a reset, makes a half-open flow
 * whole. After a SYN-ACK and after a reset of the client's that is the
 * client's next one. After a reset of the server's only the server can tell
 * that it was forged: what the client sent before the reset reached it still
 * passes here, and says nothing about the server.
 */
static __always_inline int tcp_flow_answered(__u16 flow_flags, __u8 tcp_flags, __u16 direction)
{
	if (direction == FORWARD_FLOW_FLAG_REPLY_CLOSING)
		return (flow_flags & FORWARD_FLOW_FLAG_REPLY_RESET) != 0 &&
			(tcp_flags & (FORWARD_TCP_FLAG_SYN | FORWARD_TCP_FLAG_ACK)) == FORWARD_TCP_FLAG_ACK;
	return (flow_flags & FORWARD_FLOW_FLAGS_HALF_OPEN) == FORWARD_FLOW_FLAG_HALF_OPEN &&
		(tcp_flags & FORWARD_TCP_FLAG_ACK) != 0;
}

static __always_inline void mark_tcp_flow_closing_v4(struct flow_value_v4 *flow, __u16 direction, __u64 now)
{
	__u16 old_flags;

	if (!flow)
		return;
	old_flags = flow->flags;
	flow->flags |= direction;
	/* A FIN answers like any other packet. */
	if (tcp_flow_answered(old_flags, FORWARD_TCP_FLAG_ACK, direction))
		flow->flags &= ~FORWARD_FLOW_FLAGS_HALF_OPEN;
	if ((old_flags & direction) == 0 &&
		(flow->front_close_seen_ns == 0 ||
		 (flow->flags & (FORWARD_FLOW_FLAG_FRONT_CLOSING | FORWARD_FLOW_FLAG_REPLY_CLOSING)) ==
			(FORWARD_FLOW_FLAG_FRONT_CLOSING | FORWARD_FLOW_FLAG_REPLY_CLOSING)))
		flow->front_close_seen_ns = now;
	flow->last_seen_ns = now;
}

static __always_inline void mark_tcp_flow_closing_v6(struct flow_value_v6 *flow, __u16 direction, __u64 now)
{
	__u16 old_flags;

	if (!flow)
		return;
	old_flags = flow->flags;
	flow->flags |= direction;
	/* A FIN answers like any other packet. */
	if (tcp_flow_answered(old_flags, FORWARD_TCP_FLAG_ACK, direction))
		flow->flags &= ~FORWARD_FLOW_FLAGS_HALF_OPEN;
	if ((old_flags & direction) == 0 &&
		(flow->front_close_seen_ns == 0 ||
		 (flow->flags & (FORWARD_FLOW_FLAG_FRONT_CLOSING | FORWARD_FLOW_FLAG_REPLY_CLOSING)) ==
			(FORWARD_FLOW_FLAG_FRONT_CLOSING | FORWARD_FLOW_FLAG_REPLY_CLOSING)))
		flow->front_close_seen_ns = now;
	flow->last_seen_ns = now;
}

#define FORWARD_FLOW_FLAGS_CLOSING (FORWARD_FLOW_FLAG_FRONT_CLOSING | FORWARD_FLOW_FLAG_REPLY_CLOSING)

#define FORWARD_FLOW_FLAGS_ENDING (FORWARD_FLOW_FLAGS_CLOSING | FORWARD_FLOW_FLAG_REPLY_RESET)

/*
 * Whether the client opens a new connection where the end of the last one
 * still stands in the flow. Left there, it would close the new one early.
 */
static __always_inline int tcp_flow_reopened(__u16 flow_flags, __u8 tcp_flags)
{
	return tcp_flags == FORWARD_TCP_FLAG_SYN && (flow_flags & FORWARD_FLOW_FLAGS_ENDING) != 0;
}

/* Longer than an active connection is silent, shorter than TCP waits before it sends a SYN again. */
#define FORWARD_TCP_FLOW_YIELD_NS 500000000ULL

/*
 * Whether the SYN of another connection takes over a flow that can only serve
 * one. The first SYN on a flow in use only marks it like a reset of the
 * client's, with the same end if the client stays silent for a minute
 * (mark_tcp_flow_reset_v4): if the old connection is alive, its next packet
 * clears the mark. If not, the SYN that TCP sends again takes the flow, as a
 * SYN does with one that has been half-open that long for another reason. A
 * flow that nobody has answered, or that both ends have closed, goes at once.
 */
static __always_inline int tcp_flow_yields(__u16 flow_flags, __u64 last_seen_ns, __u64 now)
{
	if ((flow_flags & FORWARD_FLOW_FLAG_REPLY_SEEN) == 0 || (flow_flags & FORWARD_FLOW_FLAGS_CLOSING) == FORWARD_FLOW_FLAGS_CLOSING)
		return 1;
	return (flow_flags & FORWARD_FLOW_FLAG_HALF_OPEN) != 0 && now > last_seen_ns && now - last_seen_ns >= FORWARD_TCP_FLOW_YIELD_NS;
}

/* The server has to answer the SYN before the flow counts as open again. */
static __always_inline void reopen_tcp_flow_v4(struct flow_value_v4 *flow, __u64 now)
{
	flow->flags = (flow->flags & ~FORWARD_FLOW_FLAGS_ENDING) | FORWARD_FLOW_FLAG_HALF_OPEN;
	flow->front_close_seen_ns = 0;
	flow->last_seen_ns = now;
}

static __always_inline void reopen_tcp_flow_v6(struct flow_value_v6 *flow, __u64 now)
{
	flow->flags = (flow->flags & ~FORWARD_FLOW_FLAGS_ENDING) | FORWARD_FLOW_FLAG_HALF_OPEN;
	flow->front_close_seen_ns = 0;
	flow->last_seen_ns = now;
}

static __always_inline int update_tcp_flow_pair_close_v4(struct flow_value_v4 *front, struct flow_value_v4 *reply, __u8 proto, __u8 tcp_flags, __u16 direction, __u64 now)
{
	if (tcp_packet_is_rst(proto, tcp_flags))
		return FORWARD_TCP_CLOSE_DELETE;
	if (direction == FORWARD_FLOW_FLAG_FRONT_CLOSING && tcp_flow_reopened(front->flags | reply->flags, tcp_flags)) {
		reopen_tcp_flow_v4(front, now);
		reopen_tcp_flow_v4(reply, now);
		return FORWARD_TCP_CLOSE_UPDATE;
	}
	if (tcp_packet_has_fin(proto, tcp_flags)) {
		mark_tcp_flow_closing_v4(front, direction, now);
		mark_tcp_flow_closing_v4(reply, direction, now);
		return FORWARD_TCP_CLOSE_UPDATE;
	}
	if (tcp_flow_answered(front->flags | reply->flags, tcp_flags, direction)) {
		front->flags &= ~FORWARD_FLOW_FLAGS_HALF_OPEN;
		reply->flags &= ~FORWARD_FLOW_FLAGS_HALF_OPEN;
		front->last_seen_ns = now;
		reply->last_seen_ns = now;
		return FORWARD_TCP_CLOSE_UPDATE;
	}
	if (reply && tcp_flow_close_complete(reply->flags, proto, tcp_flags))
		return FORWARD_TCP_CLOSE_DELETE;
	return FORWARD_TCP_CLOSE_NONE;
}

/* The flags of a flow after a reset that passed in this direction. */
static __always_inline __u16 tcp_reset_flags(__u16 direction)
{
	return direction == FORWARD_FLOW_FLAG_REPLY_CLOSING ? FORWARD_FLOW_FLAGS_HALF_OPEN : FORWARD_FLOW_FLAG_HALF_OPEN;
}

/*
 * A reset ends nothing by itself where its sender is not known to be the peer:
 * nobody here checks sequence numbers, the end hosts do, and go on after a
 * forged one. The pair is half-open again: the next packet of the end the
 * reset claims to come from makes it whole (tcp_flow_answered), and without
 * one user space removes it after a minute. The resets that follow do not each
 * start that minute over. direction is the one the reset passes in. Returns
 * whether the pair changed. A transparent flow has one entry, which is both.
 */
static __always_inline int mark_tcp_flow_reset_v4(struct flow_value_v4 *front, struct flow_value_v4 *reply, __u16 direction, __u64 now)
{
	if ((reply->flags & tcp_reset_flags(direction)) == tcp_reset_flags(direction))
		return 0;
	front->flags |= tcp_reset_flags(direction);
	reply->flags |= tcp_reset_flags(direction);
	front->last_seen_ns = now;
	reply->last_seen_ns = now;
	return 1;
}

/*
 * update_tcp_flow_pair_close_v4 for a client's packet of a port forward, where
 * the client is anybody on the Internet: see mark_tcp_flow_reset_v4.
 */
static __always_inline int update_port_forward_close_v4(struct flow_value_v4 *front, struct flow_value_v4 *reply, __u8 proto, __u8 tcp_flags, __u64 now)
{
	if (tcp_packet_is_rst(proto, tcp_flags) && (reply->flags & FORWARD_FLOW_FLAG_REPLY_SEEN) != 0)
		return mark_tcp_flow_reset_v4(front, reply, FORWARD_FLOW_FLAG_FRONT_CLOSING, now) ? FORWARD_TCP_CLOSE_UPDATE : FORWARD_TCP_CLOSE_NONE;
	return update_tcp_flow_pair_close_v4(front, reply, proto, tcp_flags, FORWARD_FLOW_FLAG_FRONT_CLOSING, now);
}

/*
 * update_tcp_flow_pair_close_v4 for a client's packet of a full-cone mapping,
 * which all connections of the client's port share, to whatever server. The
 * end of one of them must not take it from the others, so no packet deletes
 * it: user space does, a minute after the last one. A new connection, or data
 * in one, shows that the mapping is in use again and clears the closing marks.
 */
static __always_inline int update_full_cone_close_v4(struct flow_value_v4 *front, struct flow_value_v4 *reply, const struct packet_ctx *ctx, __u64 now)
{
	const __u16 closing = FORWARD_FLOW_FLAGS_CLOSING;

	if (tcp_packet_is_rst(ctx->proto, ctx->tcp_flags)) {
		if ((reply->flags & FORWARD_FLOW_FLAG_REPLY_SEEN) == 0)
			return FORWARD_TCP_CLOSE_DELETE;
		return mark_tcp_flow_reset_v4(front, reply, FORWARD_FLOW_FLAG_FRONT_CLOSING, now) ? FORWARD_TCP_CLOSE_UPDATE : FORWARD_TCP_CLOSE_NONE;
	}
	/* Its SYN, or its SYN-ACK for a connection from outside. */
	if (((front->flags | reply->flags) & closing) != 0 && (ctx->tcp_flags & (FORWARD_TCP_FLAG_FIN | FORWARD_TCP_FLAG_SYN)) == FORWARD_TCP_FLAG_SYN) {
		reopen_tcp_flow_v4(front, now);
		reopen_tcp_flow_v4(reply, now);
		return FORWARD_TCP_CLOSE_UPDATE;
	}
	if (((front->flags | reply->flags) & closing) != 0 && (ctx->tcp_flags & FORWARD_TCP_FLAG_FIN) == 0 &&
		ctx->tot_len > sizeof(struct iphdr) + ctx->l4_hdr_len) {
		front->flags &= ~closing;
		reply->flags &= ~closing;
		front->front_close_seen_ns = 0;
		reply->front_close_seen_ns = 0;
		front->last_seen_ns = now;
		reply->last_seen_ns = now;
		return FORWARD_TCP_CLOSE_UPDATE;
	}
	if (update_tcp_flow_pair_close_v4(front, reply, ctx->proto, ctx->tcp_flags, FORWARD_FLOW_FLAG_FRONT_CLOSING, now) == FORWARD_TCP_CLOSE_UPDATE)
		return FORWARD_TCP_CLOSE_UPDATE;
	return FORWARD_TCP_CLOSE_NONE;
}

static __always_inline int update_tcp_flow_pair_close_v6(struct flow_value_v6 *front, struct flow_value_v6 *reply, __u8 proto, __u8 tcp_flags, __u16 direction, __u64 now)
{
	if (tcp_packet_is_rst(proto, tcp_flags))
		return FORWARD_TCP_CLOSE_DELETE;
	if (direction == FORWARD_FLOW_FLAG_FRONT_CLOSING && tcp_flow_reopened(front->flags | reply->flags, tcp_flags)) {
		reopen_tcp_flow_v6(front, now);
		reopen_tcp_flow_v6(reply, now);
		return FORWARD_TCP_CLOSE_UPDATE;
	}
	if (tcp_packet_has_fin(proto, tcp_flags)) {
		mark_tcp_flow_closing_v6(front, direction, now);
		mark_tcp_flow_closing_v6(reply, direction, now);
		return FORWARD_TCP_CLOSE_UPDATE;
	}
	if (tcp_flow_answered(front->flags | reply->flags, tcp_flags, direction)) {
		front->flags &= ~FORWARD_FLOW_FLAGS_HALF_OPEN;
		reply->flags &= ~FORWARD_FLOW_FLAGS_HALF_OPEN;
		front->last_seen_ns = now;
		reply->last_seen_ns = now;
		return FORWARD_TCP_CLOSE_UPDATE;
	}
	if (reply && tcp_flow_close_complete(reply->flags, proto, tcp_flags))
		return FORWARD_TCP_CLOSE_DELETE;
	return FORWARD_TCP_CLOSE_NONE;
}

/* See mark_tcp_flow_reset_v4. */
static __always_inline int mark_tcp_flow_reset_v6(struct flow_value_v6 *front, struct flow_value_v6 *reply, __u16 direction, __u64 now)
{
	if ((reply->flags & tcp_reset_flags(direction)) == tcp_reset_flags(direction))
		return 0;
	front->flags |= tcp_reset_flags(direction);
	reply->flags |= tcp_reset_flags(direction);
	front->last_seen_ns = now;
	reply->last_seen_ns = now;
	return 1;
}

/* See update_port_forward_close_v4; every IPv6 rule is a port forward. */
static __always_inline int update_port_forward_close_v6(struct flow_value_v6 *front, struct flow_value_v6 *reply, __u8 proto, __u8 tcp_flags, __u64 now)
{
	if (tcp_packet_is_rst(proto, tcp_flags) && (reply->flags & FORWARD_FLOW_FLAG_REPLY_SEEN) != 0)
		return mark_tcp_flow_reset_v6(front, reply, FORWARD_FLOW_FLAG_FRONT_CLOSING, now) ? FORWARD_TCP_CLOSE_UPDATE : FORWARD_TCP_CLOSE_NONE;
	return update_tcp_flow_pair_close_v6(front, reply, proto, tcp_flags, FORWARD_FLOW_FLAG_FRONT_CLOSING, now);
}

static __always_inline void build_reply_flow_key_from_front_v6(const struct rule_value_v6 *rule, const struct flow_value_v6 *front_value, __u8 proto, struct flow_key_v6 *key)
{
	key->ifindex = rule->out_ifindex;
	copy_ipv6_addr(key->src_addr, rule->backend_addr);
	copy_ipv6_addr(key->dst_addr, front_value->nat_addr);
	key->src_port = rule->backend_port;
	key->dst_port = front_value->nat_port;
	key->proto = proto;
	key->pad[0] = 0;
	key->pad[1] = 0;
	key->pad[2] = 0;
}

static __always_inline void build_front_flow_key_from_value_v6(const struct flow_value_v6 *flow_value, __u8 proto, struct flow_key_v6 *key)
{
	key->ifindex = flow_value->in_ifindex;
	copy_ipv6_addr(key->src_addr, flow_value->client_addr);
	copy_ipv6_addr(key->dst_addr, flow_value->front_addr);
	key->src_port = flow_value->client_port;
	key->dst_port = flow_value->front_port;
	key->proto = proto;
	key->pad[0] = 0;
	key->pad[1] = 0;
	key->pad[2] = 0;
}

static __always_inline __u32 fullnat_seed_v6(const struct rule_value_v6 *rule, const struct packet_ctx_v6 *ctx)
{
	__u32 x = rule->rule_id;

	x = mix_ipv6_addr_seed(x, ctx->src_addr);
	x = mix_ipv6_addr_seed(x ^ 0x9e3779b9U, ctx->dst_addr);
	x ^= ((__u32)ctx->src_port << 16) | (__u32)ctx->dst_port;
	x ^= ((__u32)ctx->proto << 24);
	x = mix_ipv6_addr_seed(x ^ 0x85ebca6bU, rule->backend_addr);
	x ^= ((__u32)rule->backend_port << 16) | (__u32)(rule->backend_port ^ ctx->src_port);
	x ^= x >> 16;
	x *= 2246822519U;
	x ^= x >> 13;
	x *= 3266489917U;
	x ^= x >> 16;
	return x;
}

/*
 * Shared reservations (reserve_nat_peer: symmetric egress NAT and full NAT
 * port forwards) take ports in turn. They probe upwards from a cursor that
 * moves past every port they take, so a port comes round again only after
 * the whole window has: in the default window (20000-32767 next to Linux's
 * default ephemeral range, 12768 ports) at 200 new mappings a second, about
 * once a minute.
 *
 * A peer that closed a connection first keeps its tuple in TIME_WAIT (60 s
 * on Linux, 120 s on Windows). A new mapping to that peer on the same port
 * meets it there: unless the SYN's timestamp or sequence number is above the
 * old connection's, the peer answers with an ACK, the client resets and sends
 * the SYN again, after 2 ms on Linux and after its retransmission timeout
 * (1 s or more) elsewhere. Ports picked by a hash of the mapping land on such
 * tuples in proportion to how many are in TIME_WAIT, from the lowest rates
 * on; ports taken in turn do not while the window lasts that long.
 *
 * The client's reset also ends the peer's TIME_WAIT (Linux, unless
 * tcp_rfc1337 is set), so its SYN gets through when it comes again on the
 * same tuple: the retry must get the same port, not the next one, which is as
 * likely to be in TIME_WAIT. nat_port_retry keeps the port each reservation
 * from the cursor took for FORWARD_NAT_RETRY_TTL, by a hash of the flow (a
 * collision of the hash costs one probe). One second covers Linux, which
 * sends the SYN again a round trip and 2 ms later; other systems wait 1 s or
 * more and take the next port. It must stay short: a client that opens a
 * new connection from the same port to the same peer (Linux did so 1.5 s
 * after the last one, at 100 and at 500 connections a second) gets the old
 * port too, as a hash would give it, and meets the old connection's
 * TIME_WAIT if the peer closed first.
 *
 * A retry also tells that the ports ahead of the cursor are likely in the
 * peer's TIME_WAIT, so the cursor skips an eighth of the window. Above the
 * rate the window covers that changes nothing, but a peer whose TIME_WAIT
 * table is full holds the oldest of those tuples, in one run of ports, which
 * a few skips leave behind. Skipping forward keeps to the ports used longest
 * ago; a random start lands on ports just used, and every collision there
 * moved it again.
 *
 * The cursor counts the ports passed: its value modulo the window is the
 * offset of the next port to try. Reservations add their steps atomically
 * (a 64-bit add, which 5.10's v1 instructions have), so it only moves on:
 * reservations racing on two CPUs start at the same port, one of them probes
 * on, and both add. The first reservation (0) starts anywhere.
 */
#define FORWARD_NAT_RETRY_TIME_SHIFT 26 /* units of 67 ms */
#define FORWARD_NAT_RETRY_TTL 15 /* 1 s */

static __always_inline __u64 *lookup_nat_port_cursor(void)
{
	__u32 key = 0;

	return bpf_map_lookup_elem(&nat_port_cursor, &key);
}

static __always_inline void skip_nat_port_cursor(__u64 *cursor, __u32 port_range)
{
	__sync_fetch_and_add(cursor, (__u64)(port_range / 8U) + 1U);
}

/* The offset into the window where probing starts. */
static __always_inline __u32 nat_port_cursor_start(__u64 *cursor, __u32 port_range)
{
	__u64 next = *cursor;

	if (next == 0) {
		next = bpf_get_prandom_u32();
		*cursor = next;
	}
	return (__u32)(next % port_range);
}

/* Moves the cursor past the port taken by probes from start. */
static __always_inline void advance_nat_port_cursor(__u64 *cursor, __u16 nat_port, __u32 port_min, __u32 port_range, __u32 start)
{
	__u64 step = (((__u32)nat_port - port_min) + port_range - start) % port_range + 1U;

	__sync_fetch_and_add(cursor, step);
}

/* The port a reservation of this flow took within FORWARD_NAT_RETRY_TTL, or 0. */
static __always_inline __u16 lookup_nat_port_retry(__u32 key, __u64 now)
{
	__u32 *value = bpf_map_lookup_elem(&nat_port_retry, &key);
	__u32 kept;

	if (!value)
		return 0;
	kept = *value;
	if ((((__u32)(now >> FORWARD_NAT_RETRY_TIME_SHIFT) - (kept >> 16)) & 0xffffU) > FORWARD_NAT_RETRY_TTL)
		return 0;
	return (__u16)kept;
}

static __always_inline void remember_nat_port_retry(__u32 key, __u16 nat_port, __u64 now)
{
	__u32 value = ((__u32)(now >> FORWARD_NAT_RETRY_TIME_SHIFT) << 16) | nat_port;

	bpf_map_update_elem(&nat_port_retry, &key, &value, BPF_ANY);
}

static __always_inline struct kernel_nat_config_value_v4 *lookup_kernel_nat_config(void)
{
	__u32 key = 0;

	return bpf_map_lookup_elem(&nat_config_v4, &key);
}

static __always_inline void load_nat_port_window(__u32 *port_min, __u32 *port_range)
{
	struct kernel_nat_config_value_v4 *cfg = lookup_kernel_nat_config();
	__u32 min_port = FORWARD_NAT_PORT_MIN;
	__u32 max_port = FORWARD_NAT_PORT_MAX;

	if (cfg) {
		if (cfg->port_min >= 1024U && cfg->port_min <= 65535U)
			min_port = cfg->port_min;
		if (cfg->port_max >= min_port && cfg->port_max <= 65535U)
			max_port = cfg->port_max;
	}

	*port_min = min_port;
	*port_range = max_port - min_port + 1U;
}

static __always_inline __u32 mix_nat_probe_seed(__u32 seed)
{
	seed ^= seed >> 16;
	seed *= 2246822519U;
	seed ^= seed >> 13;
	seed *= 3266489917U;
	seed ^= seed >> 16;
	return seed;
}

static __always_inline struct rule_stats_value_v4 *lookup_rule_stats(__u32 rule_id)
{
	struct rule_stats_value_v4 initial = {};
	struct rule_stats_value_v4 *stats;

	stats = bpf_map_lookup_elem(&stats_v4, &rule_id);
	if (stats)
		return stats;
	if (bpf_map_update_elem(&stats_v4, &rule_id, &initial, BPF_NOEXIST) == 0)
		return bpf_map_lookup_elem(&stats_v4, &rule_id);

	stats = bpf_map_lookup_elem(&stats_v4, &rule_id);
	return stats;
}

static __always_inline void bump_rule_total_conns(__u32 rule_id)
{
	struct rule_stats_value_v4 *stats = lookup_rule_stats(rule_id);

	if (stats)
		stats->total_conns += 1;
}

static __always_inline void bump_rule_tcp_active(__u32 rule_id)
{
	struct rule_stats_value_v4 *stats = lookup_rule_stats(rule_id);

	if (stats)
		stats->tcp_active_conns += 1;
}

static __always_inline void drop_rule_tcp_active(__u32 rule_id)
{
	struct rule_stats_value_v4 *stats = lookup_rule_stats(rule_id);

	if (stats)
		stats->tcp_active_conns -= 1;
}

static __always_inline void bump_rule_udp_nat(__u32 rule_id)
{
	struct rule_stats_value_v4 *stats = lookup_rule_stats(rule_id);

	if (stats)
		stats->udp_nat_entries += 1;
}

static __always_inline void bump_rule_icmp_nat(__u32 rule_id)
{
	struct rule_stats_value_v4 *stats = lookup_rule_stats(rule_id);

	if (stats)
		stats->icmp_nat_entries += 1;
}

static __always_inline void drop_rule_udp_nat(__u32 rule_id)
{
	struct rule_stats_value_v4 *stats = lookup_rule_stats(rule_id);

	if (stats)
		stats->udp_nat_entries -= 1;
}

static __always_inline void drop_rule_icmp_nat(__u32 rule_id)
{
	struct rule_stats_value_v4 *stats = lookup_rule_stats(rule_id);

	if (stats)
		stats->icmp_nat_entries -= 1;
}

static __always_inline void bump_rule_datagram_nat(__u32 rule_id, __u8 proto)
{
	if (proto == IPPROTO_ICMP)
		bump_rule_icmp_nat(rule_id);
	else
		bump_rule_udp_nat(rule_id);
}

static __always_inline void drop_rule_datagram_nat(__u32 rule_id, __u8 proto)
{
	if (proto == IPPROTO_ICMP)
		drop_rule_icmp_nat(rule_id);
	else
		drop_rule_udp_nat(rule_id);
}

static __always_inline void add_rule_traffic_bytes(__u32 rule_id, __u64 bytes_in, __u64 bytes_out)
{
	struct rule_stats_value_v4 *stats;

	/* A load-time setting (FORWARD_TRAFFIC_STATS_ON) defined by each program. */
	if (!FORWARD_TRAFFIC_STATS_ON)
		return;
	if (bytes_in == 0 && bytes_out == 0)
		return;

	stats = lookup_rule_stats(rule_id);
	if (!stats)
		return;
	if (bytes_in != 0)
		stats->bytes_in += bytes_in;
	if (bytes_out != 0)
		stats->bytes_out += bytes_out;
}

static __always_inline struct kernel_occupancy_value_v4 *lookup_kernel_occupancy(void)
{
	__u32 key = 0;

	return bpf_map_lookup_elem(&occupancy_v4, &key);
}

static __always_inline void bump_kernel_flow_occupancy(void)
{
	struct kernel_occupancy_value_v4 *occupancy = lookup_kernel_occupancy();

	if (!occupancy)
		return;
	if (occupancy->flow_capacity != 0 && occupancy->flow_entries >= (__s64)occupancy->flow_capacity)
		return;
	__sync_fetch_and_add(&occupancy->flow_entries, 1);
}

static __always_inline void drop_kernel_flow_occupancy(void)
{
	struct kernel_occupancy_value_v4 *occupancy = lookup_kernel_occupancy();

	if (!occupancy)
		return;
	if (occupancy->flow_entries <= 0)
		return;
	__sync_fetch_and_add(&occupancy->flow_entries, -1);
}

static __always_inline void bump_kernel_nat_occupancy(void)
{
	struct kernel_occupancy_value_v4 *occupancy = lookup_kernel_occupancy();

	if (!occupancy)
		return;
	if (occupancy->nat_capacity != 0 && occupancy->nat_entries >= (__s64)occupancy->nat_capacity)
		return;
	__sync_fetch_and_add(&occupancy->nat_entries, 1);
}

static __always_inline void drop_kernel_nat_occupancy(void)
{
	struct kernel_occupancy_value_v4 *occupancy = lookup_kernel_occupancy();

	if (!occupancy)
		return;
	if (occupancy->nat_entries <= 0)
		return;
	__sync_fetch_and_add(&occupancy->nat_entries, -1);
}

/*
 * Both dataplanes keep their active flow and NAT maps in bank 0 and the
 * banks a migration drains in bank 1. Each defines
 * FORWARD_NAT_OLD_BANK_ENABLED_V4/V6() to tell whether bank 1 is in use.
 */
#define FORWARD_NAT_BANK_ACTIVE 0
#define FORWARD_NAT_BANK_OLD 1

/* A NAT flow's reply key names its whole mapping: the peer, and the NAT port it reaches. */
static __always_inline void build_nat_peer_key_from_reply(const struct flow_key_v4 *reply_key, struct nat_peer_key_v4 *key)
{
	key->port.ifindex = reply_key->ifindex;
	key->port.nat_addr = reply_key->dst_addr;
	key->port.nat_port = reply_key->dst_port;
	key->port.proto = reply_key->proto;
	key->port.pad = 0;
	key->peer_addr = reply_key->src_addr;
	key->peer_port = reply_key->src_port;
	key->pad[0] = 0;
	key->pad[1] = 0;
}

static __always_inline void build_nat_peer_key_from_reply_v6(const struct flow_key_v6 *reply_key, struct nat_peer_key_v6 *key)
{
	key->port.ifindex = reply_key->ifindex;
	copy_ipv6_addr(key->port.nat_addr, reply_key->dst_addr);
	key->port.nat_port = reply_key->dst_port;
	key->port.proto = reply_key->proto;
	key->port.pad = 0;
	copy_ipv6_addr(key->peer_addr, reply_key->src_addr);
	key->peer_port = reply_key->src_port;
	key->pad[0] = 0;
	key->pad[1] = 0;
}

/*
 * One candidate port of a shared reservation, for a symmetric egress NAT
 * flow or a full NAT port forward; peer_key names the mapping. The port must
 * be free or shared: an exclusive port belongs to a full-cone mapping or a
 * flow opened before ports were shared, and a draining one is being
 * reclaimed. A port the old bank shares serves new mappings too, unless the
 * old bank's flows already hold this one; old_bank tells whether that bank
 * is in use. Inserting the mapping with BPF_NOEXIST then claims the peer.
 *
 * A full-cone mapping or user space's reclaim may change the class in
 * between; both go through the class's hash bucket lock, so reading the
 * class once more after the insert sees them, and the mapping is given back
 * unless the port is still shared. Only these BPF_NOEXIST inserts order
 * mappings against each other: the objects are built for BPF v1, which 5.10
 * requires, and has no compare-and-swap.
 *
 * Returns 0, or the error of the insert that failed (-1 when the port is
 * not to be shared).
 */
static __always_inline int try_reserve_nat_peer(__u32 candidate, struct nat_peer_key_v4 *peer_key, const struct nat_peer_value *peer_value, const struct nat_port_value_v4 *shared, int old_bank)
{
	struct nat_port_value_v4 *port_class;
	int err;

	peer_key->port.nat_port = (__u16)candidate;
	port_class = lookup_nat_port_v4_in_bank(FORWARD_NAT_BANK_ACTIVE, &peer_key->port);
	if (!port_class) {
		if (old_bank) {
			port_class = lookup_nat_port_v4_in_bank(FORWARD_NAT_BANK_OLD, &peer_key->port);
			if (port_class && port_class->mode != FORWARD_NAT_PORT_SHARED)
				return -1;
		}
		err = bpf_map_update_elem(&nat_ports_v4, &peer_key->port, shared, BPF_NOEXIST);
		if (err < 0) {
			/* Another mapping inserted the class first; it may be shared. */
			port_class = lookup_nat_port_v4_in_bank(FORWARD_NAT_BANK_ACTIVE, &peer_key->port);
			if (!port_class || port_class->mode != FORWARD_NAT_PORT_SHARED)
				return err;
		}
	} else if (port_class->mode != FORWARD_NAT_PORT_SHARED) {
		return -1;
	}
	if (old_bank && lookup_nat_peer_v4_in_bank(FORWARD_NAT_BANK_OLD, peer_key))
		return -1;
	err = bpf_map_update_elem(&nat_peers_v4, peer_key, peer_value, BPF_NOEXIST);
	if (err < 0)
		return err;
	port_class = lookup_nat_port_v4_in_bank(FORWARD_NAT_BANK_ACTIVE, &peer_key->port);
	if (!port_class || port_class->mode != FORWARD_NAT_PORT_SHARED) {
		/* The entry is this flow's: no other mapping could insert the same key. */
		bpf_map_delete_elem(&nat_peers_v4, peer_key);
		return -1;
	}
	return 0;
}

/*
 * True when a socket of the host would receive packets from the peer to
 * nat_addr:port: a TCP connection or listener, or a UDP socket bound to the
 * port. A mapping there would take those packets. The lookup sees the
 * namespace of the receiving device, not sockets bound to another device
 * (SO_BINDTODEVICE).
 */
static __always_inline int nat_port_taken_by_host_v4(void *lookup_ctx, const struct nat_peer_key_v4 *peer_key, __u32 port)
{
	/*
	 * The tuple's ipv4 part (saddr, daddr, sport, dport in network order)
	 * written as two whole stack words: 5.15 ends a stack slot's liveness
	 * only at an 8-byte store, so a tuple stored field by field kept
	 * whatever the program had in those slots before alive back up the
	 * program, and states there merged far less.
	 */
	__u64 tuple[2];
	__u64 saddr = bpf_htonl(peer_key->peer_addr);
	__u64 daddr = bpf_htonl(peer_key->port.nat_addr);
	__u64 sport = bpf_htons(peer_key->peer_port);
	__u64 dport = bpf_htons((__u16)port);
	struct bpf_sock *sk;

#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
	tuple[0] = saddr | (daddr << 32);
	tuple[1] = sport | (dport << 16);
#else
	tuple[0] = (saddr << 32) | daddr;
	tuple[1] = (sport << 48) | (dport << 32);
#endif
	if (peer_key->port.proto == IPPROTO_TCP)
		sk = bpf_sk_lookup_tcp(lookup_ctx, (struct bpf_sock_tuple *)tuple, sizeof(((struct bpf_sock_tuple *)0)->ipv4), BPF_F_CURRENT_NETNS, 0);
	else
		sk = bpf_sk_lookup_udp(lookup_ctx, (struct bpf_sock_tuple *)tuple, sizeof(((struct bpf_sock_tuple *)0)->ipv4), BPF_F_CURRENT_NETNS, 0);
	if (!sk)
		return 0;
	bpf_sk_release(sk);
	return 1;
}

/*
 * FORWARD_NAT_PEER_OUTSIDE_PROBE, which each program sets with its window
 * probe, is how many ports outside the window reserve_nat_peer_outside
 * tries for a peer whose window ports and the client's own port are taken.
 * They follow each other from a point the flow picks, so they are taken
 * only where other mappings to the peer keep their own ports or came here
 * before: with half of the ports outside the window taken, all 8 are about
 * one flow in 256, all 16 one in 65000. On 5.15 a chain of inlined
 * try_reserve_nat_peer calls costs the verifier more the longer it gets,
 * so the programs take these from their window probes, whose length the
 * chain had before.
 */
#ifndef FORWARD_NAT_PEER_OUTSIDE_PROBE
#error FORWARD_NAT_PEER_OUTSIDE_PROBE must be set by the program
#endif

/*
 * The window has no free port left for this peer: map the flow outside the
 * window then, as netfilter does, so that the mappings to one peer are not
 * bounded by the window (by default 12768 ports, since it leaves out the
 * host's ephemeral ports). The client's own source port comes first, then
 * FORWARD_NAT_PEER_OUTSIDE_PROBE ports in turn from the one seed picks, in
 * the larger of the two runs of ports from 1024 up that the window leaves
 * (above it, 32768-65535, by default). The window comes first because these
 * ports usually are the host's ephemeral ones: a host socket that takes the
 * same port toward the same peer while the mapping lives, or one bound to
 * the uplink, which the lookup does not see, loses its replies to the
 * mapping. A port the host's sockets hold already is not used: the client's
 * own is checked before it is tried, a probed one once reserved, and then
 * given back. Ports below 1024, where the host's services listen, are not
 * used. TCP and UDP only: an ICMP echo id would need the host's ping
 * sockets, which the lookup cannot see.
 */
static __always_inline int reserve_nat_peer_outside(void *lookup_ctx, __u32 client_port, __u32 seed, __u32 port_min, __u32 port_range, struct nat_peer_key_v4 *peer_key, const struct nat_peer_value *peer_value, const struct nat_port_value_v4 *shared, int old_bank)
{
	/* The window lies in 1024-65535 (normalize_kernel_nat_port_range). */
	__u64 window_end = (__u64)port_min + port_range;
	__u64 below = (__u64)port_min - 1024;
	__u64 above = 65536 - window_end;
	__u64 use_above;
	__u32 base;
	__u32 span;
	__u32 start;

	if (peer_key->port.proto != IPPROTO_TCP && peer_key->port.proto != IPPROTO_UDP)
		return -1;
	if (port_min < 1024 || window_end > 65536)
		return -1;
	if (client_port >= 1024 && client_port - port_min >= port_range &&
	    !nat_port_taken_by_host_v4(lookup_ctx, peer_key, client_port) &&
	    try_reserve_nat_peer(client_port, peer_key, peer_value, shared, old_bank) == 0)
		return 0;
	/*
	 * The run is picked without a branch, and each port in it like a window
	 * port: a branch per port would have the verifier walk every attempt
	 * twice.
	 */
	use_above = 1 - ((above - below) >> 63);
	/* Hidden from clang, which would turn the products below into a branch. */
	asm volatile("" : "+r"(use_above));
	base = (__u32)(1024 + use_above * (window_end - 1024));
	span = (__u32)(below + use_above * (above - below));
	if (span == 0)
		return -1;
	start = seed % span;
#pragma clang loop unroll(full)
	for (int i = 0; i < FORWARD_NAT_PEER_OUTSIDE_PROBE; i++) {
		if (try_reserve_nat_peer(base + ((start + (__u32)i) % span), peer_key, peer_value, shared, old_bank) == 0)
			goto check;
	}
	return -1;
check:
	if (!nat_port_taken_by_host_v4(lookup_ctx, peer_key, peer_key->port.nat_port))
		return 0;
	/* The mapping is this flow's: no other could insert the same key. */
	bpf_map_delete_elem(&nat_peers_v4, peer_key);
	return -1;
}

static __always_inline int try_reserve_nat_peer_v6(__u32 candidate, struct nat_peer_key_v6 *peer_key, const struct nat_peer_value *peer_value, const struct nat_port_value_v6 *shared, int old_bank)
{
	struct nat_port_value_v6 *port_class;
	int err;

	peer_key->port.nat_port = (__u16)candidate;
	port_class = lookup_nat_port_v6_in_bank(FORWARD_NAT_BANK_ACTIVE, &peer_key->port);
	if (!port_class) {
		if (old_bank) {
			port_class = lookup_nat_port_v6_in_bank(FORWARD_NAT_BANK_OLD, &peer_key->port);
			if (port_class && port_class->mode != FORWARD_NAT_PORT_SHARED)
				return -1;
		}
		err = bpf_map_update_elem(&nat_ports_v6, &peer_key->port, shared, BPF_NOEXIST);
		if (err < 0) {
			port_class = lookup_nat_port_v6_in_bank(FORWARD_NAT_BANK_ACTIVE, &peer_key->port);
			if (!port_class || port_class->mode != FORWARD_NAT_PORT_SHARED)
				return err;
		}
	} else if (port_class->mode != FORWARD_NAT_PORT_SHARED) {
		return -1;
	}
	if (old_bank && lookup_nat_peer_v6_in_bank(FORWARD_NAT_BANK_OLD, peer_key))
		return -1;
	err = bpf_map_update_elem(&nat_peers_v6, peer_key, peer_value, BPF_NOEXIST);
	if (err < 0)
		return err;
	port_class = lookup_nat_port_v6_in_bank(FORWARD_NAT_BANK_ACTIVE, &peer_key->port);
	if (!port_class || port_class->mode != FORWARD_NAT_PORT_SHARED) {
		bpf_map_delete_elem(&nat_peers_v6, peer_key);
		return -1;
	}
	return 0;
}

/*
 * Re-asserts the mapping of an existing flow on a shared port, which user
 * space may have pruned or a hot restart left behind: its peer entry, and
 * the port's shared class if user space reclaimed it in the meantime. A
 * class that exists, exclusive or draining, stays as it is.
 */
static __always_inline void ensure_nat_peer_owner_v4(__u8 bank, const struct nat_peer_key_v4 *key, __u32 rule_id, __u64 session_id)
{
	struct nat_peer_value peer_value = {
		.rule_id = rule_id,
		.session_id = session_id,
	};
	/* A shared class belongs to no session, so no flow's release removes it. */
	struct nat_port_value_v4 shared = {
		.rule_id = rule_id,
		.mode = FORWARD_NAT_PORT_SHARED,
	};

	if (update_nat_peer_v4_in_bank(bank, key, &peer_value, BPF_NOEXIST) == 0)
		bump_kernel_nat_occupancy();
	update_nat_port_v4_in_bank(bank, &key->port, &shared, BPF_NOEXIST);
}

static __always_inline void ensure_nat_peer_owner_v6(__u8 bank, const struct nat_peer_key_v6 *key, __u32 rule_id, __u64 session_id)
{
	struct nat_peer_value peer_value = {
		.rule_id = rule_id,
		.session_id = session_id,
	};
	struct nat_port_value_v6 shared = {
		.rule_id = rule_id,
		.mode = FORWARD_NAT_PORT_SHARED,
	};

	if (update_nat_peer_v6_in_bank(bank, key, &peer_value, BPF_NOEXIST) == 0)
		bump_kernel_nat_occupancy();
	update_nat_port_v6_in_bank(bank, &key->port, &shared, BPF_NOEXIST);
}

/*
 * Releases the mapping of a flow on a shared port, which reply_key names.
 * The port's class stays until user space reclaims it.
 */
static __always_inline void release_nat_peer_v4(__u8 bank, const struct flow_key_v4 *reply_key, __u64 session_id, struct nat_peer_key_v4 *key)
{
	build_nat_peer_key_from_reply(reply_key, key);
	if (delete_nat_peer_v4_session_in_bank(bank, key, session_id) == 0)
		drop_kernel_nat_occupancy();
}

static __always_inline void release_nat_peer_v6(__u8 bank, const struct flow_key_v6 *reply_key, __u64 session_id, struct nat_peer_key_v6 *key)
{
	build_nat_peer_key_from_reply_v6(reply_key, key);
	if (delete_nat_peer_v6_session_in_bank(bank, key, session_id) == 0)
		drop_kernel_nat_occupancy();
}

static __always_inline void init_fullnat_reply_value(struct flow_value_v4 *reply_value, const struct flow_value_v4 *front_value, __u64 now)
{
	*reply_value = *front_value;
	reply_value->flags &= ~FORWARD_FLOW_FLAG_FRONT_ENTRY;
	reply_value->flags |= FORWARD_FLOW_FLAG_FULL_NAT;
	reply_value->last_seen_ns = now;
}

static __always_inline void init_fullnat_reply_value_v6(struct flow_value_v6 *reply_value, const struct flow_value_v6 *front_value, __u64 now)
{
	*reply_value = *front_value;
	reply_value->flags &= ~FORWARD_FLOW_FLAG_FRONT_ENTRY;
	reply_value->flags |= FORWARD_FLOW_FLAG_FULL_NAT;
	reply_value->last_seen_ns = now;
}

/*
 * The flow maps are preallocated hash maps: the kernel hands a deleted
 * element to the next insert on the deleting CPU at once, without waiting
 * for programs that still hold a pointer to it. A packet handled on one CPU
 * can so find its flow while another CPU closes that flow and opens a
 * different one in the same memory. Translating with what the pointer then
 * shows sends the packet as part of a connection it does not belong to: a
 * closing client's last ACK, sent with the next connection's NAT port, has
 * the server reset that connection.
 *
 * Flows are therefore read through a copy checked to be the flow its key
 * names, and written back only while the entry still holds the copy's
 * session. Session ids are random 64-bit values, so recycled memory does not
 * carry the old one, and reading the session on both sides of the copy
 * catches memory rewritten while it was being copied.
 */
#define FORWARD_COMPILER_BARRIER() asm volatile("" ::: "memory")

static __always_inline __u64 flow_v4_session(const struct flow_value_v4 *flow)
{
	return *(const volatile __u64 *)&flow->session_id;
}

static __always_inline __u64 flow_v6_session(const struct flow_value_v6 *flow)
{
	return *(const volatile __u64 *)&flow->session_id;
}

/* Compares as four words: the IPv6 programs are close to their size limits. */
static __always_inline int flow_ipv6_addr_equal(const __u8 a[16], const __u8 b[16])
{
	const __u32 *x = (const __u32 *)a;
	const __u32 *y = (const __u32 *)b;

	return ((x[0] ^ y[0]) | (x[1] ^ y[1]) | (x[2] ^ y[2]) | (x[3] ^ y[3])) == 0;
}

static __always_inline int flow_ipv6_addr_is_zero(const __u8 a[16])
{
	const __u32 *x = (const __u32 *)a;

	return (x[0] | x[1] | x[2] | x[3]) == 0;
}

/* Whether a flow entry describes the flow its key names. */
static __always_inline int flow_v4_names_key(const struct flow_value_v4 *flow, const struct flow_key_v4 *key)
{
	if ((flow->flags & FORWARD_FLOW_FLAG_FULL_NAT) == 0) {
		/*
		 * Transparent entries are keyed by the backend and the client.
		 * Ones recorded before the client was kept carry none.
		 */
		if (flow->client_addr == 0 && flow->client_port == 0)
			return 1;
		return flow->client_addr == key->dst_addr && flow->client_port == key->dst_port;
	}
	if ((flow->flags & FORWARD_FLOW_FLAG_FRONT_ENTRY) != 0) {
		if (flow->client_addr != key->src_addr || flow->client_port != key->src_port)
			return 0;
		/* A full-cone front entry serves every destination of its source. */
		if ((flow->flags & FORWARD_FLOW_FLAG_FULL_CONE) != 0)
			return 1;
		return flow->front_addr == key->dst_addr && flow->front_port == key->dst_port;
	}
	/* A reply entry is keyed by the NAT address and port its flow holds. */
	return flow->nat_port == key->dst_port && (flow->nat_addr == 0 || flow->nat_addr == key->dst_addr);
}

static __always_inline int flow_v6_names_key(const struct flow_value_v6 *flow, const struct flow_key_v6 *key)
{
	if ((flow->flags & FORWARD_FLOW_FLAG_FULL_NAT) == 0)
		return 1;
	if ((flow->flags & FORWARD_FLOW_FLAG_FRONT_ENTRY) != 0) {
		if (flow->client_port != key->src_port || !flow_ipv6_addr_equal(flow->client_addr, key->src_addr))
			return 0;
		if ((flow->flags & FORWARD_FLOW_FLAG_FULL_CONE) != 0)
			return 1;
		return flow->front_port == key->dst_port && flow_ipv6_addr_equal(flow->front_addr, key->dst_addr);
	}
	return flow->nat_port == key->dst_port &&
		(flow_ipv6_addr_is_zero(flow->nat_addr) || flow_ipv6_addr_equal(flow->nat_addr, key->dst_addr));
}

/* Copies a looked-up flow entry; fails unless the copy is the key's flow. */
static __always_inline int copy_flow_v4(const struct flow_value_v4 *live, const struct flow_key_v4 *key, struct flow_value_v4 *copy)
{
	__u64 session_id;

	if (!live || !key || !copy)
		return -1;
	session_id = flow_v4_session(live);
	FORWARD_COMPILER_BARRIER();
	*copy = *live;
	FORWARD_COMPILER_BARRIER();
	if (flow_v4_session(live) != session_id || copy->session_id != session_id)
		return -1;
	return flow_v4_names_key(copy, key) ? 0 : -1;
}

static __always_inline int copy_flow_v6(const struct flow_value_v6 *live, const struct flow_key_v6 *key, struct flow_value_v6 *copy)
{
	__u64 session_id;

	if (!live || !key || !copy)
		return -1;
	session_id = flow_v6_session(live);
	FORWARD_COMPILER_BARRIER();
	*copy = *live;
	FORWARD_COMPILER_BARRIER();
	if (flow_v6_session(live) != session_id || copy->session_id != session_id)
		return -1;
	return flow_v6_names_key(copy, key) ? 0 : -1;
}

/* Copies the other entry of a flow; fails unless it still holds session_id. */
static __always_inline int copy_flow_v4_session(const struct flow_value_v4 *live, __u64 session_id, struct flow_value_v4 *copy)
{
	if (!live || !copy || flow_v4_session(live) != session_id)
		return -1;
	FORWARD_COMPILER_BARRIER();
	*copy = *live;
	FORWARD_COMPILER_BARRIER();
	if (flow_v4_session(live) != session_id || copy->session_id != session_id)
		return -1;
	return 0;
}

static __always_inline int copy_flow_v6_session(const struct flow_value_v6 *live, __u64 session_id, struct flow_value_v6 *copy)
{
	if (!live || !copy || flow_v6_session(live) != session_id)
		return -1;
	FORWARD_COMPILER_BARRIER();
	*copy = *live;
	FORWARD_COMPILER_BARRIER();
	if (flow_v6_session(live) != session_id || copy->session_id != session_id)
		return -1;
	return 0;
}

/* Looks a flow up into copy; the entry pointer is for write_flow_* only. */
static __always_inline struct flow_value_v4 *lookup_flow_v4_copy(__u8 bank, const struct flow_key_v4 *key, struct flow_value_v4 *copy)
{
	struct flow_value_v4 *live = lookup_flow_v4_in_bank(bank, key);

	return copy_flow_v4(live, key, copy) == 0 ? live : 0;
}

static __always_inline struct flow_value_v6 *lookup_flow_v6_copy(__u8 bank, const struct flow_key_v6 *key, struct flow_value_v6 *copy)
{
	struct flow_value_v6 *live = lookup_flow_v6_in_bank(bank, key);

	return copy_flow_v6(live, key, copy) == 0 ? live : 0;
}

/* Writes a copy back while the entry it came from still holds its flow. */
static __always_inline int write_flow_v4(struct flow_value_v4 *live, const struct flow_value_v4 *value)
{
	if (!live || flow_v4_session(live) != value->session_id)
		return -1;
	*live = *value;
	return 0;
}

static __always_inline int write_flow_v6(struct flow_value_v6 *live, const struct flow_value_v6 *value)
{
	if (!live || flow_v6_session(live) != value->session_id)
		return -1;
	*live = *value;
	return 0;
}

/* Only the timestamp, so flag updates made meanwhile on other CPUs stay. */
static __always_inline void touch_flow_v4(struct flow_value_v4 *live, __u64 session_id, __u64 now)
{
	if (live && flow_v4_session(live) == session_id)
		live->last_seen_ns = now;
}

static __always_inline void touch_flow_v6(struct flow_value_v6 *live, __u64 session_id, __u64 now)
{
	if (live && flow_v6_session(live) == session_id)
		live->last_seen_ns = now;
}

/*
 * Writes a copy back under its key. Unlike an update, it never brings back a
 * flow that was closed meanwhile, nor overwrites one opened under the key
 * since.
 */
static __always_inline int store_flow_v4_in_bank(__u8 bank, const struct flow_key_v4 *key, const struct flow_value_v4 *value)
{
	return write_flow_v4(lookup_flow_v4_in_bank(bank, key), value);
}

static __always_inline int store_flow_v6_in_bank(__u8 bank, const struct flow_key_v6 *key, const struct flow_value_v6 *value)
{
	return write_flow_v6(lookup_flow_v6_in_bank(bank, key), value);
}

#endif /* FORWARD_COMMON_H */
