// SPDX-License-Identifier: GPL-2.0-only
#include <linux/bpf.h>
#include <stddef.h>

#include "include/bpf_helpers.h"

/*
 * Plugins share xdp_prog_chain and only tail-call its continue slot, so its
 * 24-entry layout stays part of the plugin ABI. Hooks live in the
 * dispatcher's own xdp_plugin_hooks table, which plugins never reference:
 *   slot = bank * HOOK_CAPACITY + position
 * HOOK_CAPACITY bounds hooks host-wide. A packet only walks the hooks of its
 * ingress interface, which admission keeps at or below INTERFACE_MAX, the
 * bound that the tail-call budget sets (two tail calls per hook).
 */
#define VEER_XDP_PROG_CHAIN_MAX_ENTRIES 24
#define VEER_XDP_PLUGIN_CONTINUE_SLOT 7
#define VEER_XDP_PLUGIN_HOOK_CAPACITY 32
#define VEER_XDP_PLUGIN_INTERFACE_MAX 14
#define VEER_XDP_PLUGIN_HOOK_SLOTS (2 * VEER_XDP_PLUGIN_HOOK_CAPACITY)
/*
 * xdp_plugin_config holds a header at key 0 and one full config per bank at
 * keys 1 and 2. Userspace writes the inactive bank's entry first and then
 * flips active_bank in the header, so a packet never pairs one bank's count
 * with another bank's masks. Array updates copy the value without a lock, so
 * the header is the only entry a packet reads while it can change.
 */
#define VEER_XDP_PLUGIN_CONFIG_HEADER_KEY 0
#define VEER_XDP_PLUGIN_CONFIG_BANK_BASE 1
#define VEER_XDP_PLUGIN_CONFIG_ENTRIES 3

struct xdp_plugin_config {
	__u32 count;
	__u32 active_bank;
	__u32 global_mask;
	__u32 generation;
};

struct xdp_plugin_if_key {
	__u32 ifindex;
	__u32 bank;
};

struct xdp_plugin_if_value {
	__u32 mask;
};

struct xdp_plugin_dispatch {
	__u32 chain_index;
	__u32 count;
	__u32 mask;
	__u32 bank;
};

struct xdp_plugin_metric {
	__u64 packets;
	__u64 bytes;
	__u64 continued;
	__u64 tail_call_misses;
};

struct bpf_map_def SEC("maps") xdp_prog_chain = {
	.type = BPF_MAP_TYPE_PROG_ARRAY,
	.key_size = sizeof(__u32),
	.value_size = sizeof(__u32),
	.max_entries = VEER_XDP_PROG_CHAIN_MAX_ENTRIES,
};

struct bpf_map_def SEC("maps") xdp_plugin_hooks = {
	.type = BPF_MAP_TYPE_PROG_ARRAY,
	.key_size = sizeof(__u32),
	.value_size = sizeof(__u32),
	.max_entries = VEER_XDP_PLUGIN_HOOK_SLOTS,
};

struct bpf_map_def SEC("maps") xdp_plugin_config = {
	.type = BPF_MAP_TYPE_ARRAY,
	.key_size = sizeof(__u32),
	.value_size = sizeof(struct xdp_plugin_config),
	.max_entries = VEER_XDP_PLUGIN_CONFIG_ENTRIES,
};

struct bpf_map_def SEC("maps") xdp_plugin_interfaces = {
	.type = BPF_MAP_TYPE_HASH,
	.key_size = sizeof(struct xdp_plugin_if_key),
	.value_size = sizeof(struct xdp_plugin_if_value),
	.max_entries = 4096,
};

struct bpf_map_def SEC("maps") xdp_plugin_scratch = {
	.type = BPF_MAP_TYPE_PERCPU_ARRAY,
	.key_size = sizeof(__u32),
	.value_size = sizeof(struct xdp_plugin_dispatch),
	.max_entries = 1,
};

struct bpf_map_def SEC("maps") xdp_plugin_metrics = {
	.type = BPF_MAP_TYPE_PERCPU_ARRAY,
	.key_size = sizeof(__u32),
	.value_size = sizeof(struct xdp_plugin_metric),
	.max_entries = VEER_XDP_PLUGIN_HOOK_CAPACITY,
};

static __always_inline __u32 xdp_plugin_count_mask(__u32 count)
{
	if (count == 0)
		return 0;
	if (count >= 32)
		return ~0U;
	return (1U << count) - 1;
}

/*
 * Position of the lowest set bit of a non-zero value. It is branch-free on
 * purpose: a branch per bit would make the verifier fork on every hook.
 * The empty asm statements hide the value from the optimizer. Without them
 * LLVM 18 folds the sequence into cttz/ctpop, which its BPF backend cannot
 * lower ("unimplemented opcode").
 */
static __always_inline __u32 xdp_plugin_lowest_set_bit(__u32 value)
{
	__u32 below = (value & (0U - value)) - 1;

	asm volatile("" : "+r"(below));
	below = below - ((below >> 1) & 0x55555555U);
	asm volatile("" : "+r"(below));
	below = (below & 0x33333333U) + ((below >> 2) & 0x33333333U);
	below = (below + (below >> 4)) & 0x0f0f0f0fU;
	return (below * 0x01010101U) >> 24;
}

static __always_inline struct xdp_plugin_config *xdp_plugin_active_config(void)
{
	struct xdp_plugin_config *header;
	__u32 key = VEER_XDP_PLUGIN_CONFIG_HEADER_KEY;

	header = bpf_map_lookup_elem(&xdp_plugin_config, &key);
	if (!header)
		return 0;
	key = VEER_XDP_PLUGIN_CONFIG_BANK_BASE + (header->active_bank & 1);
	return bpf_map_lookup_elem(&xdp_plugin_config, &key);
}

static __always_inline struct xdp_plugin_dispatch *xdp_plugin_dispatch_state(void)
{
	__u32 key = 0;

	return bpf_map_lookup_elem(&xdp_plugin_scratch, &key);
}

static __always_inline void xdp_plugin_metric_attempt(struct xdp_md *xdp, __u32 index)
{
	struct xdp_plugin_metric *metric;

	if (index >= VEER_XDP_PLUGIN_HOOK_CAPACITY)
		return;
	metric = bpf_map_lookup_elem(&xdp_plugin_metrics, &index);
	if (!metric)
		return;
	metric->packets++;
	metric->bytes += (__u64)((void *)(long)xdp->data_end - (void *)(long)xdp->data);
}

static __always_inline void xdp_plugin_metric_continue(__u32 chain_index)
{
	struct xdp_plugin_metric *metric;
	__u32 index;

	if (chain_index == 0)
		return;
	index = chain_index - 1;
	if (index >= VEER_XDP_PLUGIN_HOOK_CAPACITY)
		return;
	metric = bpf_map_lookup_elem(&xdp_plugin_metrics, &index);
	if (metric)
		metric->continued++;
}

static __always_inline void xdp_plugin_metric_miss(__u32 index)
{
	struct xdp_plugin_metric *metric;

	if (index >= VEER_XDP_PLUGIN_HOOK_CAPACITY)
		return;
	metric = bpf_map_lookup_elem(&xdp_plugin_metrics, &index);
	if (metric)
		metric->tail_call_misses++;
}

/*
 * Each iteration consumes one set bit of the packet's mask, and admission
 * keeps the bits of one interface at or below INTERFACE_MAX, so the loop is
 * bounded by the per-interface limit, not by the host-wide capacity.
 */
SEC("xdp/veer_plugin_continue")
int veer_xdp_plugin_continue(struct xdp_md *xdp)
{
	struct xdp_plugin_dispatch *dispatch = xdp_plugin_dispatch_state();
	__u32 slot_base;
	int i;

	if (!dispatch)
		return XDP_PASS;
	xdp_plugin_metric_continue(dispatch->chain_index);
	slot_base = dispatch->bank ? VEER_XDP_PLUGIN_HOOK_CAPACITY : 0;
#pragma unroll
	for (i = 0; i < VEER_XDP_PLUGIN_INTERFACE_MAX; i++) {
		__u32 next = dispatch->chain_index;
		__u32 pending;
		__u32 position;

		if (next >= VEER_XDP_PLUGIN_HOOK_CAPACITY)
			break;
		pending = dispatch->mask & ~((1U << next) - 1);
		if (pending == 0)
			break;
		position = xdp_plugin_lowest_set_bit(pending);
		if (position >= VEER_XDP_PLUGIN_HOOK_CAPACITY)
			break;
		dispatch->chain_index = position + 1;
		xdp_plugin_metric_attempt(xdp, position);
		bpf_tail_call(xdp, &xdp_plugin_hooks, slot_base + position);
		xdp_plugin_metric_miss(position);
	}
	return XDP_PASS;
}

SEC("xdp/veer_plugin_dispatch")
int veer_xdp_plugin_dispatch(struct xdp_md *xdp)
{
	struct xdp_plugin_if_key interface_key = {};
	struct xdp_plugin_if_value *scoped;
	struct xdp_plugin_dispatch *dispatch;
	struct xdp_plugin_config *config;
	__u32 full_mask;

	dispatch = xdp_plugin_dispatch_state();
	if (!dispatch)
		return XDP_PASS;
	__builtin_memset(dispatch, 0, sizeof(*dispatch));
	config = xdp_plugin_active_config();
	if (!config || config->count == 0)
		return XDP_PASS;
	dispatch->count = config->count;
	dispatch->bank = config->active_bank & 1;
	full_mask = xdp_plugin_count_mask(dispatch->count);
	dispatch->mask = config->global_mask & full_mask;
	if (dispatch->mask != full_mask) {
		interface_key.ifindex = xdp->ingress_ifindex;
		interface_key.bank = dispatch->bank;
		scoped = bpf_map_lookup_elem(&xdp_plugin_interfaces, &interface_key);
		if (scoped)
			dispatch->mask |= scoped->mask & full_mask;
	}
	if (dispatch->mask == 0)
		return XDP_PASS;
	bpf_tail_call(xdp, &xdp_prog_chain, VEER_XDP_PLUGIN_CONTINUE_SLOT);
	return XDP_PASS;
}

char _license[] SEC("license") = "GPL";
