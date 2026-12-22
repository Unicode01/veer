//! Port of the platform-independent part of internal/app/
//! kernel_runtime_view_linux.go and of kernel_runtime_view_other.go:
//! `(*ProcessManager).snapshotKernelRuntimeWithForce` (the response of GET
//! /api/kernel/runtime), the plan fallback counts and the engine-view
//! dispatch. Go wrote the response twice, once per platform; the two
//! differ only in the availability and engine fields and the transient
//! fallback summary, which are switched on the target here.
//!
//! Go found the engine views with a type switch on the runtime
//! (`*orderedKernelRuleRuntime`, `*linuxKernelRuleRuntime`,
//! `*xdpKernelRuleRuntime`); here the runtimes expose them through
//! [`KernelRuleRuntime::as_engine_view`] and
//! [`KernelRuleRuntime::as_ordered_view`]. The Linux engine views
//! themselves are in [`crate::kernel_runtime_view_linux`].

use std::collections::BTreeMap;
use std::sync::Arc;

use veer_gocompat::json::GoSlice;
use veer_gocompat::time::GoTime;

use crate::config::{
    go_trim_space, kernel_tcp_established_idle_timeout_mode, EXPERIMENTAL_FEATURE_KERNEL_TC_DIAG, EXPERIMENTAL_FEATURE_KERNEL_TC_DIAG_VERBOSE,
    EXPERIMENTAL_FEATURE_KERNEL_TRAFFIC, KERNEL_TCP_ESTABLISHED_IDLE_TIMEOUT_MODE_AUTO,
};
use crate::dataplane::{RULE_ENGINE_AUTO, RULE_ENGINE_KERNEL};
use crate::kernel_capacity::{
    current_kernel_adaptive_map_profile, kernel_adaptive_map_profile_name, kernel_flows_map_capacity_mode, kernel_nat_map_capacity_mode,
    kernel_rules_map_capacity_mode, KERNEL_RULES_MAP_BASE_LIMIT,
};
use crate::kernel_runtime::{default_kernel_engine_order, normalize_kernel_engine_order, KernelRuleRuntime};
use crate::model::{KernelEngineRuntimeView, KernelRuntimeResponse};
use crate::procmgr::pending::{RangeDataplanePlan, RuleDataplanePlan};
use crate::procmgr::ProcessManager;

pub use pending::*;

/// An engine runtime that renders its own view (Go's
/// `snapshotRuntimeViewWithForce` of the TC and XDP runtimes).
pub trait KernelEngineRuntimeViewer {
    fn snapshot_runtime_view_with_force(&self, force: bool) -> KernelEngineRuntimeView;
}

/// The ordered runtime: the views of its engines in order (Go
/// `(*orderedKernelRuleRuntime).snapshotKernelRuntimeEnginesWithForce`;
/// its body is [`snapshot_ordered_kernel_runtime_engines_with_force`]).
pub trait KernelOrderedRuntimeViewer {
    fn snapshot_kernel_runtime_engines_with_force(&self, force: bool) -> Vec<KernelEngineRuntimeView>;
}

impl ProcessManager {
    /// Go `snapshotKernelRuntimeWithForce`: the kernel dataplane state the
    /// API serves. `force` samples the maps now instead of using the cached
    /// counts.
    pub fn snapshot_kernel_runtime_with_force(&self, force: bool) -> KernelRuntimeResponse {
        let mut resp = KernelRuntimeResponse {
            kernel_capabilities: veer_sys::kernelcap::detect_kernel_capabilities(),
            kernel_xdp_native: veer_sys::kernelcap::detect_xdp_native_devices(),
            kernel_helper_module: optional_kernel_module_runtime_status(),
            default_engine: RULE_ENGINE_AUTO.to_string(),
            configured_order: default_kernel_engine_order(),
            kernel_tcp_established_idle_timeout_mode: KERNEL_TCP_ESTABLISHED_IDLE_TIMEOUT_MODE_AUTO.to_string(),
            engines: GoSlice::new(),
            ..Default::default()
        };
        if !cfg!(target_os = "linux") {
            resp.available = false;
            resp.available_reason = "kernel dataplane requires Linux".to_string();
        }

        if let Some(cfg) = self.cfg.as_deref() {
            resp.default_engine = cfg.default_engine.clone();
            resp.configured_order = normalize_kernel_engine_order(&cfg.kernel_engine_order);
            resp.traffic_stats = cfg.experimental_feature_enabled(EXPERIMENTAL_FEATURE_KERNEL_TRAFFIC);
            resp.kernel_tc_flow_cache = cfg.kernel_tc_flow_cache_enabled();
            resp.device_table = cfg!(target_os = "linux") && cfg.device_table;
            resp.tcp_latency = cfg!(target_os = "linux") && cfg.tcp_latency;
            resp.kernel_receive_steering = cfg!(target_os = "linux") && cfg.kernel_receive_steering;
            resp.tc_diagnostics_verbose = cfg.experimental_feature_enabled(EXPERIMENTAL_FEATURE_KERNEL_TC_DIAG_VERBOSE);
            resp.tc_diagnostics = cfg.experimental_feature_enabled(EXPERIMENTAL_FEATURE_KERNEL_TC_DIAG) || resp.tc_diagnostics_verbose;
            resp.kernel_rules_map_configured_limit = cfg.kernel_rules_map_limit;
            resp.kernel_flows_map_configured_limit = cfg.kernel_flows_map_limit;
            resp.kernel_tcp_established_idle_timeout_seconds = cfg.kernel_tcp_established_idle_timeout_seconds;
            resp.kernel_tcp_established_idle_timeout_mode =
                kernel_tcp_established_idle_timeout_mode(cfg.kernel_tcp_established_idle_timeout_seconds).to_string();
            resp.kernel_nat_map_configured_limit = cfg.kernel_nat_map_limit;
            resp.kernel_rules_map_capacity_mode = kernel_rules_map_capacity_mode(cfg.kernel_rules_map_limit).to_string();
            resp.kernel_flows_map_capacity_mode = kernel_flows_map_capacity_mode(cfg.kernel_flows_map_limit).to_string();
            resp.kernel_nat_map_capacity_mode = kernel_nat_map_capacity_mode(cfg.kernel_nat_map_limit).to_string();
        }
        let profile = current_kernel_adaptive_map_profile();
        resp.kernel_map_profile = kernel_adaptive_map_profile_name(&profile).to_string();
        resp.kernel_map_total_memory_bytes = profile.total_memory_bytes;
        resp.kernel_rules_map_base_limit = if profile.rules_base_limit > 0 { profile.rules_base_limit } else { KERNEL_RULES_MAP_BASE_LIMIT };
        (resp.kernel_flows_map_base_limit, resp.kernel_nat_map_base_limit, resp.kernel_egress_nat_auto_floor) =
            veer_sys::kernelcap::capacity::adaptive_map_profile_starting_limits(&profile);
        resp.kernel_maps_on_demand = profile.on_demand;
        resp.kernel_receive_steering_ports = self.receive_steering_report();
        if resp.kernel_rules_map_capacity_mode.is_empty() {
            resp.kernel_rules_map_capacity_mode = kernel_rules_map_capacity_mode(0).to_string();
        }
        if resp.kernel_flows_map_capacity_mode.is_empty() {
            resp.kernel_flows_map_capacity_mode = kernel_flows_map_capacity_mode(0).to_string();
        }
        if resp.kernel_nat_map_capacity_mode.is_empty() {
            resp.kernel_nat_map_capacity_mode = kernel_nat_map_capacity_mode(0).to_string();
        }
        if cfg!(target_os = "linux") {
            if let Some(rt) = &self.kernel_runtime {
                (resp.available, resp.available_reason) = rt.available();
            }
        }

        let now = GoTime::now();
        {
            let st = self.state.lock();
            resp.active_rule_count = st.kernel.kernel_rules.len() as i64;
            resp.active_range_count = st.kernel.kernel_ranges.len() as i64;
            (resp.kernel_fallback_rule_count, resp.transient_fallback_rule_count) = count_rule_plan_fallbacks(&st.plans.rule_plans);
            (resp.kernel_fallback_range_count, resp.transient_fallback_range_count) = count_range_plan_fallbacks(&st.plans.range_plans);
            resp.transient_fallback_summary = if cfg!(target_os = "linux") {
                st.summarize_transient_kernel_fallbacks_locked()
            } else {
                summarize_transient_kernel_fallbacks(&st.plans.rule_plans, &st.plans.range_plans)
            };
            resp.retry_pending = !go_trim_space(&resp.transient_fallback_summary).is_empty();
            let retry = &st.kernel_retry;
            resp.kernel_retry_count = retry.kernel_retry_count;
            resp.last_kernel_retry_at = retry.last_kernel_retry_at.clone();
            resp.last_kernel_retry_reason = retry.last_kernel_retry_reason.clone();
            resp.kernel_incremental_retry_count = retry.kernel_incremental_retry_count;
            resp.kernel_incremental_retry_fallback_count = retry.kernel_incremental_retry_fallback_count;
            let cooldowns = &st.kernel_netlink.kernel_netlink_owner_retry_cooldown_until;
            (resp.cooldown_rule_owner_count, resp.cooldown_range_owner_count) = count_active_kernel_netlink_owner_retry_cooldowns(cooldowns, &now);
            resp.cooldown_summary = summarize_active_kernel_netlink_owner_retry_cooldowns(cooldowns, &now);
            (resp.cooldown_next_expiry_at, resp.cooldown_clear_at) = active_kernel_netlink_owner_retry_cooldown_window(cooldowns, &now);
            resp.last_kernel_incremental_retry_at = retry.last_kernel_incremental_retry_at.clone();
            resp.last_kernel_incremental_retry_result = retry.last_kernel_incremental_retry_result.clone();
            resp.last_kernel_incremental_retry_matched_rule_owners = retry.last_kernel_incremental_retry_matched_rule_owners;
            resp.last_kernel_incremental_retry_matched_range_owners = retry.last_kernel_incremental_retry_matched_range_owners;
            resp.last_kernel_incremental_retry_attempted_rule_owners = retry.last_kernel_incremental_retry_attempted_rule_owners;
            resp.last_kernel_incremental_retry_attempted_range_owners = retry.last_kernel_incremental_retry_attempted_range_owners;
            resp.last_kernel_incremental_retry_retained_rule_owners = retry.last_kernel_incremental_retry_retained_rule_owners;
            resp.last_kernel_incremental_retry_retained_range_owners = retry.last_kernel_incremental_retry_retained_range_owners;
            resp.last_kernel_incremental_retry_recovered_rule_owners = retry.last_kernel_incremental_retry_recovered_rule_owners;
            resp.last_kernel_incremental_retry_recovered_range_owners = retry.last_kernel_incremental_retry_recovered_range_owners;
            resp.last_kernel_incremental_retry_cooldown_rule_owners = retry.last_kernel_incremental_retry_cooldown_rule_owners;
            resp.last_kernel_incremental_retry_cooldown_range_owners = retry.last_kernel_incremental_retry_cooldown_range_owners;
            resp.last_kernel_incremental_retry_cooldown_summary = retry.last_kernel_incremental_retry_cooldown_summary.clone();
            resp.last_kernel_incremental_retry_cooldown_scope = retry.last_kernel_incremental_retry_cooldown_scope.clone();
            resp.last_kernel_incremental_retry_backoff_rule_owners = retry.last_kernel_incremental_retry_backoff_rule_owners;
            resp.last_kernel_incremental_retry_backoff_range_owners = retry.last_kernel_incremental_retry_backoff_range_owners;
            resp.last_kernel_incremental_retry_backoff_summary = retry.last_kernel_incremental_retry_backoff_summary.clone();
            resp.last_kernel_incremental_retry_backoff_scope = retry.last_kernel_incremental_retry_backoff_scope.clone();
            resp.last_kernel_incremental_retry_backoff_max_failures = retry.last_kernel_incremental_retry_backoff_max_failures;
            resp.last_kernel_incremental_retry_backoff_max_delay_ms = retry.last_kernel_incremental_retry_backoff_max_delay.milliseconds();
            let netlink = &st.kernel_netlink;
            resp.kernel_netlink_recover_pending = netlink.kernel_netlink_recover_pending;
            resp.kernel_netlink_recover_source = netlink.kernel_netlink_recover_source.clone();
            resp.kernel_netlink_recover_summary = netlink.kernel_netlink_recover_summary.clone();
            resp.kernel_netlink_recover_requested_at = netlink.kernel_netlink_recover_requested_at.clone();
            resp.kernel_netlink_recover_trigger_summary = summarize_kernel_netlink_recovery_trigger(&netlink.kernel_netlink_recover_trigger);
            let kernel = &st.kernel;
            resp.last_kernel_attachment_issue = kernel.last_kernel_attachment_issue.clone();
            resp.last_kernel_attachment_heal_at = kernel.kernel_attachment_heal_at.clone();
            resp.last_kernel_attachment_heal_summary = kernel.last_kernel_attachment_heal_summary.clone();
            resp.last_kernel_attachment_heal_error = kernel.last_kernel_attachment_heal_error.clone();
            resp.dismissed_note_keys = st.snapshot_kernel_runtime_dismissed_note_keys_locked();
            let stats = &st.kernel_stats;
            resp.last_stats_snapshot_at = stats.kernel_stats_snapshot_at.clone();
            resp.last_stats_snapshot_ms = stats.kernel_stats_last_duration.milliseconds();
            resp.last_stats_snapshot_error = stats.kernel_stats_last_error.clone();
        }

        if cfg!(target_os = "linux") {
            resp.engines = GoSlice::from_vec(snapshot_kernel_runtime_engines_with_force(self.kernel_runtime.as_deref(), force));
            resp.ipv6_maps = kernel_runtime_ipv6_maps_from_views(resp.engines.as_slice());
            if force {
                if let Some((available, reason)) = kernel_runtime_availability_from_views(&resp.configured_order, resp.engines.as_slice()) {
                    resp.available = available;
                    resp.available_reason = reason;
                }
            }
        }
        resp
    }
}

/// Whether a loaded engine runs with sized IPv6 rule, flow and NAT maps
/// (KernelRuntimeResponse.ipv6_maps).
pub fn kernel_runtime_ipv6_maps_from_views(engines: &[KernelEngineRuntimeView]) -> bool {
    engines.iter().any(|engine| engine.loaded && engine.ipv6_maps)
}

/// Go `countRulePlanFallbacks`: the kernel-eligible rules that did not get
/// the kernel engine, and how many of them only for a transient reason.
pub fn count_rule_plan_fallbacks(plans: &BTreeMap<i64, RuleDataplanePlan>) -> (i64, i64) {
    let mut total = 0;
    let mut transient = 0;
    for plan in plans.values() {
        let waits = waits_for_the_host(plan);
        if plan.effective_engine == RULE_ENGINE_KERNEL || !plan.kernel_eligible && !waits {
            continue;
        }
        total += 1;
        if waits || is_transient_kernel_fallback_reason(&plan.fallback_reason) {
            transient += 1;
        }
    }
    (total, transient)
}

/// Go `countRangePlanFallbacks`.
pub fn count_range_plan_fallbacks(plans: &BTreeMap<i64, RangeDataplanePlan>) -> (i64, i64) {
    count_rule_plan_fallbacks(plans)
}

/// Go `summarizeTransientKernelFallbacks` (kernel_runtime_view_other.go).
pub fn summarize_transient_kernel_fallbacks(rule_plans: &BTreeMap<i64, RuleDataplanePlan>, range_plans: &BTreeMap<i64, RangeDataplanePlan>) -> String {
    let (_, rule_count) = count_rule_plan_fallbacks(rule_plans);
    let (_, range_count) = count_range_plan_fallbacks(range_plans);
    if rule_count == 0 && range_count == 0 {
        return String::new();
    }
    "transient kernel fallbacks present".to_string()
}

/// Go `kernelRuntimeIdleDegradedRebuildReason` of kernel_runtime_view_other.go
/// (no kernel dataplane to rebuild).
#[cfg(not(target_os = "linux"))]
pub fn kernel_runtime_idle_degraded_rebuild_reason(_view: &KernelEngineRuntimeView) -> String {
    String::new()
}

/// Go `snapshotKernelRuntimeEngines`.
pub fn snapshot_kernel_runtime_engines(rt: Option<&dyn KernelRuleRuntime>) -> Vec<KernelEngineRuntimeView> {
    snapshot_kernel_runtime_engines_with_force(rt, false)
}

/// Go `snapshotKernelRuntimeEnginesWithForce`: the ordered runtime's
/// engines, or the one engine's view (none on other systems).
pub fn snapshot_kernel_runtime_engines_with_force(rt: Option<&dyn KernelRuleRuntime>, force: bool) -> Vec<KernelEngineRuntimeView> {
    let Some(rt) = rt else { return Vec::new() };
    if !cfg!(target_os = "linux") {
        return Vec::new();
    }
    if let Some(ordered) = rt.as_ordered_view() {
        return ordered.snapshot_kernel_runtime_engines_with_force(force);
    }
    if let Some(engine) = rt.as_engine_view() {
        return vec![engine.snapshot_runtime_view_with_force(force)];
    }
    Vec::new()
}

/// The body of Go `(*orderedKernelRuleRuntime).snapshotKernelRuntimeEnginesWithForce`
/// on the entries it copied under its lock (name and runtime).
pub fn snapshot_ordered_kernel_runtime_engines_with_force(
    entries: &[(String, Arc<dyn KernelRuleRuntime>)],
    force: bool,
) -> Vec<KernelEngineRuntimeView> {
    entries.iter().map(|(name, rt)| snapshot_kernel_engine_runtime_view_with_force(name, Some(rt.as_ref()), force)).collect()
}

/// Go `snapshotKernelEngineRuntimeViewWithForce`: an engine's view named
/// `name`, or only its availability when it renders none.
pub fn snapshot_kernel_engine_runtime_view_with_force(name: &str, rt: Option<&dyn KernelRuleRuntime>, force: bool) -> KernelEngineRuntimeView {
    if let Some(engine) = rt.and_then(|rt| rt.as_engine_view()) {
        let mut view = engine.snapshot_runtime_view_with_force(force);
        if view.name.is_empty() {
            view.name = name.to_string();
        }
        return view;
    }
    let (available, available_reason) = match rt {
        Some(rt) => rt.available(),
        None => (false, String::new()),
    };
    KernelEngineRuntimeView { name: name.to_string(), available, available_reason, ..Default::default() }
}

/// Go `kernelRuntimeAvailabilityFromViews`: the availability the views
/// give in the configured order (None for Go's `ok == false`).
pub fn kernel_runtime_availability_from_views(order: &[String], views: &[KernelEngineRuntimeView]) -> Option<(bool, String)> {
    if views.is_empty() {
        return None;
    }
    let mut by_name: BTreeMap<&str, &KernelEngineRuntimeView> = BTreeMap::new();
    for view in views {
        let name = go_trim_space(&view.name);
        if name.is_empty() {
            continue;
        }
        by_name.insert(name, view);
    }
    let mut ordered: Vec<String> = normalize_kernel_engine_order(order).as_slice().to_vec();
    if ordered.is_empty() {
        ordered = views.iter().filter(|view| !go_trim_space(&view.name).is_empty()).map(|view| view.name.clone()).collect();
    }
    if ordered.is_empty() {
        return None;
    }
    let mut failures: Vec<String> = Vec::with_capacity(ordered.len());
    for name in &ordered {
        let Some(view) = by_name.get(name.as_str()) else { continue };
        let mut reason = go_trim_space(&view.available_reason).to_string();
        if view.available {
            if reason.is_empty() {
                reason = "ready".to_string();
            }
            if !failures.is_empty() {
                return Some((true, format!("selected {name} kernel engine: {reason} (skipped: {})", failures.join("; "))));
            }
            return Some((true, format!("selected {name} kernel engine: {reason}")));
        }
        if reason.is_empty() {
            reason = "unavailable".to_string();
        }
        failures.push(format!("{name}={reason}"));
    }
    if failures.is_empty() {
        return None;
    }
    Some((false, format!("no kernel dataplane engines available: {}", failures.join("; "))))
}

/// Items of other groups' files this module uses.
#[allow(unused_variables)]
pub mod pending {
    pub use crate::kernel_module_status::optional_kernel_module_runtime_status;

    /// procmgr.go `isTransientKernelFallbackReason` (procmgr_kernel_plan.rs;
    /// `PmState::summarize_transient_kernel_fallbacks_locked` is there too).
    pub use crate::procmgr_kernel_plan::{is_transient_kernel_fallback_reason, waits_for_the_host};

    pub use crate::procmgr_kernel_netlink::summarize_kernel_netlink_recovery_trigger;
    pub use crate::procmgr_kernel_retry_partial::{
        active_kernel_netlink_owner_retry_cooldown_window, count_active_kernel_netlink_owner_retry_cooldowns,
        summarize_active_kernel_netlink_owner_retry_cooldowns,
    };
}

#[cfg(test)]
mod tests {
    //! The portable parts of kernel_runtime_view_linux_test.go.
    use super::*;

    fn view(name: &str, available: bool, reason: &str) -> KernelEngineRuntimeView {
        KernelEngineRuntimeView { name: name.into(), available, available_reason: reason.into(), ..Default::default() }
    }

    #[test]
    #[cfg_attr(not(feature = "xdp"), ignore = "the order names xdp")]
    fn kernel_runtime_availability_from_views_follows_the_order() {
        assert_eq!(kernel_runtime_availability_from_views(&[], &[]), None);
        let order = vec!["xdp".to_string(), "tc".to_string()];
        let views = vec![view("tc", true, ""), view("xdp", false, "no driver")];
        assert_eq!(
            kernel_runtime_availability_from_views(&order, &views),
            Some((true, "selected tc kernel engine: ready (skipped: xdp=no driver)".to_string()))
        );
        let views = vec![view("tc", false, ""), view("xdp", false, " gone ")];
        assert_eq!(
            kernel_runtime_availability_from_views(&order, &views),
            Some((false, "no kernel dataplane engines available: xdp=gone; tc=unavailable".to_string()))
        );
        // No configured order: the default ("tc").
        assert_eq!(
            kernel_runtime_availability_from_views(&[], &[view("tc", true, "embedded")]),
            Some((true, "selected tc kernel engine: embedded".to_string()))
        );
        // Views of engines outside the order say nothing.
        assert_eq!(kernel_runtime_availability_from_views(&["tc".to_string()], &[view("xdp", true, "")]), None);
    }

    struct Engine(bool);
    impl KernelRuleRuntime for Engine {
        fn available(&self) -> (bool, String) {
            (self.0, "plain".into())
        }
        fn reconcile(&self, _: &[crate::model::Rule]) -> anyhow::Result<crate::kernel_runtime::KernelRuleApplyResults> {
            unreachable!()
        }
        fn snapshot_stats(&self) -> anyhow::Result<crate::kernel_runtime::KernelRuleStatsSnapshot> {
            unreachable!()
        }
        fn maintain(&self) -> anyhow::Result<()> {
            unreachable!()
        }
        fn snapshot_assignments(&self) -> BTreeMap<i64, String> {
            BTreeMap::new()
        }
        fn close(&self) -> anyhow::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn engines_without_a_view_report_their_availability() {
        let entries: Vec<(String, Arc<dyn KernelRuleRuntime>)> = vec![("xdp".into(), Arc::new(Engine(false))), ("tc".into(), Arc::new(Engine(true)))];
        let views = snapshot_ordered_kernel_runtime_engines_with_force(&entries, false);
        assert_eq!(views.len(), 2);
        assert_eq!((views[0].name.as_str(), views[0].available, views[0].available_reason.as_str()), ("xdp", false, "plain"));
        assert_eq!((views[1].name.as_str(), views[1].available), ("tc", true));
        assert!(snapshot_kernel_runtime_engines(None).is_empty());
        assert!(snapshot_kernel_runtime_engines(Some(&Engine(true))).is_empty(), "a runtime without views has no engines");
        let none = snapshot_kernel_engine_runtime_view_with_force("tc", None, false);
        assert_eq!((none.name.as_str(), none.available, none.available_reason.as_str()), ("tc", false, ""));
    }

    #[test]
    fn the_runtime_view_says_ipv6_maps_only_when_sized() {
        use veer_gocompat::json;
        let engine = |name: &str, loaded: bool, ipv6_maps: bool| KernelEngineRuntimeView { name: name.into(), loaded, ipv6_maps, ..Default::default() };
        assert!(!kernel_runtime_ipv6_maps_from_views(&[]));
        assert!(!kernel_runtime_ipv6_maps_from_views(&[engine("tc", true, false), engine("xdp", true, false)]));
        assert!(kernel_runtime_ipv6_maps_from_views(&[engine("tc", true, true), engine("xdp", true, false)]));
        assert!(!kernel_runtime_ipv6_maps_from_views(&[engine("tc", false, true)]), "an unloaded engine has no maps");
        // Omitted while false, in the engine view and the response.
        let placeholders = String::from_utf8(json::marshal(&engine("tc", true, false)).unwrap()).unwrap();
        assert!(!placeholders.contains("ipv6_maps"), "{placeholders}");
        let sized = String::from_utf8(json::marshal(&engine("tc", true, true)).unwrap()).unwrap();
        assert!(sized.contains(r#""ipv6_maps":true"#), "{sized}");
        let resp = KernelRuntimeResponse::default();
        assert!(!String::from_utf8(json::marshal(&resp).unwrap()).unwrap().contains("ipv6_maps"));
        let resp = KernelRuntimeResponse { ipv6_maps: true, ..Default::default() };
        assert!(String::from_utf8(json::marshal(&resp).unwrap()).unwrap().contains(r#""ipv6_maps":true"#));
    }

    #[test]
    fn the_kernel_ipv6_maps_setting_round_trips_and_defaults_off() {
        use veer_gocompat::json;
        let mut cfg = crate::model::Config::default();
        assert!(!cfg.kernel_ipv6_maps);
        assert!(!String::from_utf8(json::marshal(&cfg).unwrap()).unwrap().contains("kernel_ipv6_maps"), "omitted while off");
        json::unmarshal(br#"{"kernel_ipv6_maps":true}"#, &mut cfg).unwrap();
        assert!(cfg.kernel_ipv6_maps);
        assert!(String::from_utf8(json::marshal(&cfg).unwrap()).unwrap().contains(r#""kernel_ipv6_maps":true"#));
    }

    #[test]
    fn summarize_transient_kernel_fallbacks_is_empty_without_plans() {
        assert_eq!(summarize_transient_kernel_fallbacks(&BTreeMap::new(), &BTreeMap::new()), "");
        assert_eq!(count_rule_plan_fallbacks(&BTreeMap::new()), (0, 0));
    }
}
