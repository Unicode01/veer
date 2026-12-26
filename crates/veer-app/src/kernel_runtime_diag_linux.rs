//! Port of internal/app/kernel_runtime_diag_linux.go: the diagnostic
//! counters of the TC/XDP objects (`diag_v4`, struct diag_value_v4) and how
//! the runtime view shows them.

use anyhow::{Context, Result};
use veer_ebpf::Map;

use crate::kernel_runtime_stats_linux::{kernel_map_has_per_cpu_value, kernel_possible_cpu_count};
use crate::model::KernelEngineRuntimeView;

veer_ebpf::pod! {
    /// Go `kernelDiagValueV4` (struct diag_value_v4, 200 bytes with
    /// `map_alloc_fail`, which Go has not).
    #[derive(Debug, PartialEq, Eq, Hash)]
    pub struct KernelDiagValueV4 {
        pub fib_non_success: u64,
        pub redirect_neigh_used: u64,
        pub redirect_drop: u64,
        pub nat_reserve_fail: u64,
        pub nat_self_heal_insert: u64,
        pub flow_update_fail: u64,
        pub nat_update_fail: u64,
        pub rewrite_fail: u64,
        pub nat_probe_round2_used: u64,
        pub nat_probe_round3_used: u64,
        pub reply_flow_recreated: u64,
        pub tcp_close_delete: u64,
        pub xdpv4_transparent_enter: u64,
        pub xdpv4_full_nat_forward_enter: u64,
        pub xdpv4_full_nat_reply_enter: u64,
        pub xdp_redirect_invoked: u64,
        pub xdpv4_transparent_reply_flow_hit: u64,
        pub xdpv4_transparent_forward_rule_hit: u64,
        pub xdpv4_transparent_no_match_pass: u64,
        pub xdpv4_transparent_reply_closing_handled: u64,
        pub pmtu_to_stack: u64,
        pub oversize_drop: u64,
        pub fragment_forwarded: u64,
        pub flow_cache_hit: u64,
        pub map_alloc_fail: u64,
    }
}

/// Go `kernelRuntimeDiagSnapshot`: the counters, or the error reading them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KernelRuntimeDiagSnapshot {
    pub counters: KernelDiagValueV4,
    pub last_error: String,
}

/// Go `snapshotKernelDiagFromMap`: the counters summed over the CPUs; zero
/// without a map or entry.
pub fn snapshot_kernel_diag_from_map(diag_map: Option<&Map>) -> Result<KernelDiagValueV4> {
    let Some(diag_map) = diag_map else { return Ok(KernelDiagValueV4::default()) };
    let key = 0u32;
    if kernel_map_has_per_cpu_value(diag_map.map_type()) {
        kernel_possible_cpu_count().context("resolve possible cpu count for kernel diag")?;
        return match diag_map.lookup_per_cpu::<u32, KernelDiagValueV4>(&key) {
            Ok(values) => Ok(aggregate_kernel_per_cpu_diag(&values)),
            Err(err) if err.is_key_not_exist() => Ok(KernelDiagValueV4::default()),
            Err(err) => Err(anyhow::Error::from(err).context("lookup kernel diag map")),
        };
    }
    match diag_map.lookup::<u32, KernelDiagValueV4>(&key) {
        Ok(value) => Ok(value),
        Err(err) if err.is_key_not_exist() => Ok(KernelDiagValueV4::default()),
        Err(err) => Err(anyhow::Error::from(err).context("lookup kernel diag map")),
    }
}

/// Go `snapshotKernelRuntimeDiagFromMap`.
pub fn snapshot_kernel_runtime_diag_from_map(diag_map: Option<&Map>) -> KernelRuntimeDiagSnapshot {
    match snapshot_kernel_diag_from_map(diag_map) {
        Ok(counters) => KernelRuntimeDiagSnapshot { counters, last_error: String::new() },
        Err(err) => KernelRuntimeDiagSnapshot { counters: KernelDiagValueV4::default(), last_error: format!("{err:#}") },
    }
}

/// Go `applyKernelRuntimeDiagView`.
pub fn apply_kernel_runtime_diag_view(view: &mut KernelEngineRuntimeView, snapshot: &KernelRuntimeDiagSnapshot) {
    let c = &snapshot.counters;
    view.diag_fib_non_success = c.fib_non_success;
    view.diag_redirect_neigh_used = c.redirect_neigh_used;
    view.diag_redirect_drop = c.redirect_drop;
    view.diag_nat_reserve_fail = c.nat_reserve_fail;
    view.diag_nat_self_heal_insert = c.nat_self_heal_insert;
    view.diag_flow_update_fail = c.flow_update_fail;
    view.diag_nat_update_fail = c.nat_update_fail;
    view.diag_rewrite_fail = c.rewrite_fail;
    view.diag_nat_probe_round2_used = c.nat_probe_round2_used;
    view.diag_nat_probe_round3_used = c.nat_probe_round3_used;
    view.diag_reply_flow_recreated = c.reply_flow_recreated;
    view.diag_tcp_close_delete = c.tcp_close_delete;
    view.diag_xdpv4_transparent_enter = c.xdpv4_transparent_enter;
    view.diag_xdpv4_full_nat_forward_enter = c.xdpv4_full_nat_forward_enter;
    view.diag_xdpv4_full_nat_reply_enter = c.xdpv4_full_nat_reply_enter;
    view.diag_xdp_redirect_invoked = c.xdp_redirect_invoked;
    view.diag_xdpv4_transparent_reply_flow_hit = c.xdpv4_transparent_reply_flow_hit;
    view.diag_xdpv4_transparent_forward_rule_hit = c.xdpv4_transparent_forward_rule_hit;
    view.diag_xdpv4_transparent_no_match_pass = c.xdpv4_transparent_no_match_pass;
    view.diag_xdpv4_transparent_reply_closing_handled = c.xdpv4_transparent_reply_closing_handled;
    view.diag_pmtu_to_stack = c.pmtu_to_stack;
    view.diag_oversize_drop = c.oversize_drop;
    view.diag_fragment_forwarded = c.fragment_forwarded;
    view.diag_flow_cache_hit = c.flow_cache_hit;
    view.diag_map_alloc_fail = c.map_alloc_fail;
    view.diag_snapshot_error = snapshot.last_error.clone();
}

/// Go `aggregateKernelPerCPUDiag` (Go's `+=` wraps).
pub fn aggregate_kernel_per_cpu_diag(values: &[KernelDiagValueV4]) -> KernelDiagValueV4 {
    let mut out = KernelDiagValueV4::default();
    for v in values {
        out.fib_non_success = out.fib_non_success.wrapping_add(v.fib_non_success);
        out.redirect_neigh_used = out.redirect_neigh_used.wrapping_add(v.redirect_neigh_used);
        out.redirect_drop = out.redirect_drop.wrapping_add(v.redirect_drop);
        out.nat_reserve_fail = out.nat_reserve_fail.wrapping_add(v.nat_reserve_fail);
        out.nat_self_heal_insert = out.nat_self_heal_insert.wrapping_add(v.nat_self_heal_insert);
        out.flow_update_fail = out.flow_update_fail.wrapping_add(v.flow_update_fail);
        out.nat_update_fail = out.nat_update_fail.wrapping_add(v.nat_update_fail);
        out.rewrite_fail = out.rewrite_fail.wrapping_add(v.rewrite_fail);
        out.nat_probe_round2_used = out.nat_probe_round2_used.wrapping_add(v.nat_probe_round2_used);
        out.nat_probe_round3_used = out.nat_probe_round3_used.wrapping_add(v.nat_probe_round3_used);
        out.reply_flow_recreated = out.reply_flow_recreated.wrapping_add(v.reply_flow_recreated);
        out.tcp_close_delete = out.tcp_close_delete.wrapping_add(v.tcp_close_delete);
        out.xdpv4_transparent_enter = out.xdpv4_transparent_enter.wrapping_add(v.xdpv4_transparent_enter);
        out.xdpv4_full_nat_forward_enter = out.xdpv4_full_nat_forward_enter.wrapping_add(v.xdpv4_full_nat_forward_enter);
        out.xdpv4_full_nat_reply_enter = out.xdpv4_full_nat_reply_enter.wrapping_add(v.xdpv4_full_nat_reply_enter);
        out.xdp_redirect_invoked = out.xdp_redirect_invoked.wrapping_add(v.xdp_redirect_invoked);
        out.xdpv4_transparent_reply_flow_hit = out.xdpv4_transparent_reply_flow_hit.wrapping_add(v.xdpv4_transparent_reply_flow_hit);
        out.xdpv4_transparent_forward_rule_hit = out.xdpv4_transparent_forward_rule_hit.wrapping_add(v.xdpv4_transparent_forward_rule_hit);
        out.xdpv4_transparent_no_match_pass = out.xdpv4_transparent_no_match_pass.wrapping_add(v.xdpv4_transparent_no_match_pass);
        out.xdpv4_transparent_reply_closing_handled =
            out.xdpv4_transparent_reply_closing_handled.wrapping_add(v.xdpv4_transparent_reply_closing_handled);
        out.pmtu_to_stack = out.pmtu_to_stack.wrapping_add(v.pmtu_to_stack);
        out.oversize_drop = out.oversize_drop.wrapping_add(v.oversize_drop);
        out.fragment_forwarded = out.fragment_forwarded.wrapping_add(v.fragment_forwarded);
        out.flow_cache_hit = out.flow_cache_hit.wrapping_add(v.flow_cache_hit);
        out.map_alloc_fail = out.map_alloc_fail.wrapping_add(v.map_alloc_fail);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diag_value_matches_the_c_layout() {
        assert_eq!(std::mem::size_of::<KernelDiagValueV4>(), 200);
    }

    #[test]
    fn per_cpu_diag_sums_every_counter() {
        let one = KernelDiagValueV4 { fib_non_success: 1, flow_cache_hit: 2, xdp_redirect_invoked: u64::MAX, map_alloc_fail: 3, ..Default::default() };
        let sum = aggregate_kernel_per_cpu_diag(&[one, one]);
        assert_eq!((sum.fib_non_success, sum.flow_cache_hit, sum.xdp_redirect_invoked, sum.map_alloc_fail), (2, 4, u64::MAX - 1, 6));
    }

    // TestApplyKernelRuntimeDiagView (kernel_runtime_view_linux_test.go).
    #[test]
    fn apply_kernel_runtime_diag_view_fills_every_counter() {
        let mut view = KernelEngineRuntimeView::default();
        let counters = KernelDiagValueV4 {
            fib_non_success: 4,
            redirect_neigh_used: 2,
            redirect_drop: 3,
            nat_reserve_fail: 5,
            nat_self_heal_insert: 6,
            flow_update_fail: 7,
            nat_update_fail: 8,
            rewrite_fail: 9,
            nat_probe_round2_used: 10,
            nat_probe_round3_used: 11,
            reply_flow_recreated: 12,
            tcp_close_delete: 13,
            xdpv4_transparent_enter: 14,
            xdpv4_full_nat_forward_enter: 15,
            xdpv4_full_nat_reply_enter: 16,
            xdp_redirect_invoked: 17,
            xdpv4_transparent_reply_flow_hit: 18,
            xdpv4_transparent_forward_rule_hit: 19,
            xdpv4_transparent_no_match_pass: 20,
            xdpv4_transparent_reply_closing_handled: 21,
            pmtu_to_stack: 22,
            oversize_drop: 23,
            fragment_forwarded: 24,
            flow_cache_hit: 25,
            map_alloc_fail: 26,
        };
        apply_kernel_runtime_diag_view(&mut view, &KernelRuntimeDiagSnapshot { counters, last_error: "diag lookup failed".into() });
        assert_eq!((view.diag_fib_non_success, view.diag_redirect_drop, view.diag_nat_reserve_fail, view.diag_reply_flow_recreated), (4, 3, 5, 12));
        assert_eq!((view.diag_redirect_neigh_used, view.diag_nat_self_heal_insert, view.diag_flow_update_fail, view.diag_nat_update_fail), (2, 6, 7, 8));
        assert_eq!((view.diag_rewrite_fail, view.diag_nat_probe_round2_used, view.diag_nat_probe_round3_used, view.diag_tcp_close_delete), (9, 10, 11, 13));
        assert_eq!(
            (view.diag_xdpv4_transparent_enter, view.diag_xdpv4_full_nat_forward_enter, view.diag_xdpv4_full_nat_reply_enter, view.diag_xdp_redirect_invoked),
            (14, 15, 16, 17)
        );
        assert_eq!(
            (
                view.diag_xdpv4_transparent_reply_flow_hit,
                view.diag_xdpv4_transparent_forward_rule_hit,
                view.diag_xdpv4_transparent_no_match_pass,
                view.diag_xdpv4_transparent_reply_closing_handled
            ),
            (18, 19, 20, 21)
        );
        assert_eq!((view.diag_pmtu_to_stack, view.diag_oversize_drop, view.diag_fragment_forwarded, view.diag_flow_cache_hit), (22, 23, 24, 25));
        assert_eq!(view.diag_map_alloc_fail, 26);
        assert_eq!(view.diag_snapshot_error, "diag lookup failed");
        assert_eq!(snapshot_kernel_runtime_diag_from_map(None), KernelRuntimeDiagSnapshot::default());
    }
}
