//! Port of internal/app/procmgr_managed_network_reload.go: the managed
//! network runtime reload. Link and address events, the drift check and
//! manual requests queue a debounced reload of the managed networks, IPv6
//! assignments and the managed egress NATs, without a full redistribute;
//! the interfaces a reload touched are suppressed for a while so its own
//! netlink echoes do not queue another one. A reload that leaves issues is
//! retried with backoff; one that cannot be applied in place falls back to
//! a full redistribute.
//!
//! The state is Go's `pm.mu` fields, in [`crate::procmgr::ManagedRuntimeState`]
//! (`PmState::managed`). The loop is a tokio task; each reload runs on a
//! blocking thread (store, netlink, kernel maps).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use anyhow::{anyhow, Result};
use sha2::{Digest, Sha256};
use veer_gocompat::json::GoSlice;
use veer_gocompat::log;
use veer_gocompat::time::{GoDuration, GoTime};

use crate::config::go_trim_space;
use crate::dataplane::{new_rule_dataplane_planner, RangeDataplanePlan, RuleDataplanePlan, RULE_ENGINE_KERNEL};
use crate::db::{db_get_ipv6_assignments, db_get_ranges, db_get_rules, db_get_sites, SqlRuleStore};
use crate::effective_network_plan::{load_effective_network_plan, EffectiveNetworkPlanLoadOptions};
use crate::egress_nat::{
    build_egress_nat_kernel_candidates_with_snapshot, collect_dynamic_egress_nat_parents_with_snapshot, normalize_egress_nat_protocol,
    normalize_egress_nat_redirect_mode, normalize_egress_nat_type, EgressNATInterfaceSnapshot, WORKER_KIND_EGRESS_NAT,
};
use crate::gosync::RwLock;
use crate::host_network::{build_interface_info_map, InterfaceInfo};
use crate::ip_family::canonical_ip_literal;
use crate::ipv6_assignment::IPV6_ASSIGNMENT_INTENT_SINGLE_ADDRESS;
use crate::ipv6_assignment_runtime::{
    build_ipv6_assignment_runtime_plan, collect_ipv6_assignment_interface_names, is_managed_network_dynamic_guest_link, Ipv6AssignmentProxySpec,
    Ipv6AssignmentRouteSpec,
};
use crate::kernel_rule_id::{snapshot_kernel_candidate_rules, stabilize_kernel_candidate_rule_ids};
use crate::kernel_runtime::{KernelHandoffRetentionRuntime, KernelRuleStatsSnapshot};
use crate::managed_network_runtime::{build_managed_network_ipv4_plan, normalize_managed_network, ManagedNetworkRuntimeCompilation};
use crate::managed_network_support::{managed_network_repair_result_interface_names, summarize_managed_network_repair_result};
use crate::model::{
    EgressNAT, EgressNATStatsReport, IPv6Assignment, ManagedNetwork, ManagedNetworkReservation, ManagedNetworkRuntimeReloadFingerprint,
    ManagedNetworkRuntimeReloadFingerprintDynamicSourceTarget, ManagedNetworkRuntimeReloadFingerprintEgressNAT, ManagedNetworkRuntimeReloadFingerprintIPv6Assign,
    ManagedNetworkRuntimeReloadFingerprintNetwork, ManagedNetworkRuntimeReloadFingerprintReservation, ManagedNetworkRuntimeReloadStatus, PluginCatalog, PortRange,
    RangeStatsReport, Rule, RuleStatsReport,
};
use crate::procmgr::{
    KernelCandidateOwner, ManagedRuntimeState, ProcessManager, MANAGED_NETWORK_DRIFT_CHECK_EVERY, MANAGED_NETWORK_DRIFT_SAFETY_EVERY,
    MANAGED_NETWORK_LINK_CHANGE_SUPPRESS_FOR, MANAGED_NETWORK_RELOAD_DEBOUNCE, MANAGED_NETWORK_RELOAD_RETRY_MAX, MANAGED_NETWORK_RELOAD_RETRY_MIN,
    MANAGED_NETWORK_SELF_EVENT_SUPPRESS_FOR, WORKER_KIND_RANGE, WORKER_KIND_RULE,
};
use crate::procmgr_kernel_retry_partial::{
    apply_kernel_owner_fallback_with_metadata, build_retained_kernel_assignments, build_transient_egress_nat_retentions, collect_kernel_owner_failures,
    collect_kernel_owner_fallback_metadata, filter_egress_nat_items_excluding_owners, filter_kernel_candidates_by_owners, group_kernel_candidates_by_owner,
    load_plugin_forward_rules_with_catalog, max_rule_id, merge_kernel_engine_name, plugin_catalog_config_for_process, reconcile_incremental_kernel_retry,
    restore_retained_egress_nat_plans, retain_kernel_egress_nat_stats_reports, retain_kernel_range_stats_reports, retain_kernel_rule_stats_reports,
    retain_kernel_stats_snapshot, sync_kernel_netlink_owner_retry_cooldowns, sync_kernel_netlink_owner_retry_failures, total_retained_kernel_assignments,
    KernelCandidateRule,
};

pub use pending::*;

type Owner = KernelCandidateOwner;
type Plans = BTreeMap<i64, RuleDataplanePlan>;

/// Go `managedRuntimeLinkInstance`: one incarnation of an interface name
/// (a guest restart recreates its tap under the same name with a new
/// ifindex).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ManagedRuntimeLinkInstance {
    pub ifindex: i64,
    pub master_index: i64,
}

/// Go `loadIPv6AssignmentsForManagedNetworkReload` (a variable tests set).
pub type ManagedNetworkReloadIPv6Loader = Arc<dyn Fn(&dyn SqlRuleStore) -> Result<Vec<IPv6Assignment>> + Send + Sync>;
/// Go `managedNetworkAddrReloadSkipCheck` (a variable tests set).
pub type ManagedNetworkAddrReloadSkipCheck = Arc<dyn Fn(&[ManagedNetwork], &[ManagedNetworkReservation]) -> bool + Send + Sync>;

static LOAD_IPV6_ASSIGNMENTS_FOR_MANAGED_NETWORK_RELOAD: RwLock<Option<ManagedNetworkReloadIPv6Loader>> = RwLock::new(None);
static MANAGED_NETWORK_ADDR_RELOAD_SKIP_CHECK: RwLock<Option<ManagedNetworkAddrReloadSkipCheck>> = RwLock::new(None);

/// Replaces (`None`: restores) `loadIPv6AssignmentsForManagedNetworkReload`.
pub fn set_load_ipv6_assignments_for_managed_network_reload(loader: Option<ManagedNetworkReloadIPv6Loader>) {
    *LOAD_IPV6_ASSIGNMENTS_FOR_MANAGED_NETWORK_RELOAD.write() = loader;
}

/// Replaces (`None`: restores) `managedNetworkAddrReloadSkipCheck`.
pub fn set_managed_network_addr_reload_skip_check(check: Option<ManagedNetworkAddrReloadSkipCheck>) {
    *MANAGED_NETWORK_ADDR_RELOAD_SKIP_CHECK.write() = check;
}

fn load_ipv6_assignments_for_managed_network_reload(db: &dyn SqlRuleStore) -> Result<Vec<IPv6Assignment>> {
    let hook = LOAD_IPV6_ASSIGNMENTS_FOR_MANAGED_NETWORK_RELOAD.read().clone();
    match hook {
        Some(load) => load(db),
        None => db_get_ipv6_assignments(db),
    }
}

fn managed_network_addr_reload_skip_check(networks: &[ManagedNetwork], reservations: &[ManagedNetworkReservation]) -> bool {
    let hook = MANAGED_NETWORK_ADDR_RELOAD_SKIP_CHECK.read().clone();
    match hook {
        Some(check) => check(networks, reservations),
        None => crate::runtime_support::can_skip_managed_network_addr_reload(networks, reservations),
    }
}

/// Go `buildManagedNetworkRuntimeReloadFingerprint`: sha256 (hex) of the
/// JSON of the effective state the reload applies; "" when it cannot be
/// encoded.
pub fn build_managed_network_runtime_reload_fingerprint(
    managed_networks: &[ManagedNetwork],
    reservations: &[ManagedNetworkReservation],
    effective_ipv6_assignments: &[IPv6Assignment],
    effective_egress_nats: &[EgressNAT],
    iface_infos: &[InterfaceInfo],
) -> String {
    let payload = ManagedNetworkRuntimeReloadFingerprint {
        managed_networks: GoSlice::appended(managed_network_runtime_reload_fingerprint_networks(managed_networks)),
        reservations: GoSlice::appended(managed_network_runtime_reload_fingerprint_reservations(reservations)),
        i_pv6_assignments: GoSlice::appended(managed_network_runtime_reload_fingerprint_ipv6_assignments(effective_ipv6_assignments)),
        egress_nats: GoSlice::appended(managed_network_runtime_reload_fingerprint_egress_nats(effective_egress_nats)),
        dynamic_source_interfaces: GoSlice::appended(managed_network_runtime_reload_fingerprint_dynamic_source_interfaces(effective_egress_nats, iface_infos)),
    };
    let Ok(data) = veer_gocompat::json::marshal(&payload) else { return String::new() };
    Sha256::digest(&data).iter().map(|b| format!("{b:02x}")).collect()
}

/// Go `managedNetworkRuntimeReloadFingerprintNetworks`.
pub fn managed_network_runtime_reload_fingerprint_networks(items: &[ManagedNetwork]) -> Vec<ManagedNetworkRuntimeReloadFingerprintNetwork> {
    let mut out: Vec<ManagedNetworkRuntimeReloadFingerprintNetwork> = items
        .iter()
        .map(|item| {
            let item = normalize_managed_network(item.clone());
            ManagedNetworkRuntimeReloadFingerprintNetwork {
                id: item.id,
                bridge_mode: item.bridge_mode,
                bridge: item.bridge,
                bridge_mtu: item.bridge_mtu,
                bridge_vlan_aware: item.bridge_vlan_aware,
                uplink_interface: item.uplink_interface,
                i_pv4_enabled: item.i_pv4_enabled,
                i_pv4_cidr: item.i_pv4_cidr,
                i_pv4_gateway: item.i_pv4_gateway,
                i_pv4_pool_start: item.i_pv4_pool_start,
                i_pv4_pool_end: item.i_pv4_pool_end,
                i_pv4_dns_servers: item.i_pv4_dns_servers,
                i_pv6_enabled: item.i_pv6_enabled,
                i_pv6_parent_interface: item.i_pv6_parent_interface,
                i_pv6_parent_prefix: item.i_pv6_parent_prefix,
                i_pv6_assignment_mode: item.i_pv6_assignment_mode,
                auto_egress_nat: item.auto_egress_nat,
                enabled: item.enabled,
                skip_i_pv4_address_management: item.skip_i_pv4_address_management,
            }
        })
        .collect();
    // Go's sort.Slice is not stable (entries equal in the keys may come in
    // any order); this sort keeps the input order for them.
    out.sort_by(|a, b| a.id.cmp(&b.id).then_with(|| a.bridge.cmp(&b.bridge)).then_with(|| a.uplink_interface.cmp(&b.uplink_interface)));
    out
}

/// Go `managedNetworkRuntimeReloadFingerprintReservations`.
pub fn managed_network_runtime_reload_fingerprint_reservations(items: &[ManagedNetworkReservation]) -> Vec<ManagedNetworkRuntimeReloadFingerprintReservation> {
    let mut out: Vec<ManagedNetworkRuntimeReloadFingerprintReservation> = items
        .iter()
        .map(|item| ManagedNetworkRuntimeReloadFingerprintReservation {
            managed_network_id: item.managed_network_id,
            mac_address: go_trim_space(&item.mac_address).to_string(),
            i_pv4_address: go_trim_space(&item.i_pv4_address).to_string(),
        })
        .collect();
    out.sort_by(|a, b| a.managed_network_id.cmp(&b.managed_network_id).then_with(|| a.mac_address.cmp(&b.mac_address)).then_with(|| a.i_pv4_address.cmp(&b.i_pv4_address)));
    out
}

/// Go `unixMilliOrZero` (plugin_ipv6_assignment_plan.go, faithful here).
fn unix_milli_or_zero(t: &GoTime) -> i64 {
    if t.is_zero() {
        0
    } else {
        t.unix_milli()
    }
}

/// Go `managedNetworkRuntimeReloadFingerprintIPv6Assignments`.
pub fn managed_network_runtime_reload_fingerprint_ipv6_assignments(items: &[IPv6Assignment]) -> Vec<ManagedNetworkRuntimeReloadFingerprintIPv6Assign> {
    let mut out: Vec<ManagedNetworkRuntimeReloadFingerprintIPv6Assign> = items
        .iter()
        .map(|item| ManagedNetworkRuntimeReloadFingerprintIPv6Assign {
            parent_interface: go_trim_space(&item.parent_interface).to_string(),
            target_interface: go_trim_space(&item.target_interface).to_string(),
            parent_prefix: go_trim_space(&item.parent_prefix).to_string(),
            assigned_prefix: go_trim_space(&item.assigned_prefix).to_string(),
            address: go_trim_space(&item.address).to_string(),
            prefix_len: item.prefix_len,
            enabled: item.enabled,
            upstream_routed: item.upstream_routed,
            gateway_cidr: go_trim_space(&item.gateway_cidr).to_string(),
            reject_prefix: go_trim_space(&item.reject_prefix).to_string(),
            dns_servers: GoSlice::appended(item.dns_servers.as_slice().to_vec()),
            prefix_preferred_until_ms: unix_milli_or_zero(&item.prefix_preferred_until),
            prefix_valid_until_ms: unix_milli_or_zero(&item.prefix_valid_until),
        })
        .collect();
    out.sort_by(|a, b| {
        a.parent_interface
            .cmp(&b.parent_interface)
            .then_with(|| a.target_interface.cmp(&b.target_interface))
            .then_with(|| a.assigned_prefix.cmp(&b.assigned_prefix))
            .then_with(|| a.address.cmp(&b.address))
            .then_with(|| a.parent_prefix.cmp(&b.parent_prefix))
    });
    out
}

/// Go `managedNetworkRuntimeReloadFingerprintEgressNATs`.
pub fn managed_network_runtime_reload_fingerprint_egress_nats(items: &[EgressNAT]) -> Vec<ManagedNetworkRuntimeReloadFingerprintEgressNAT> {
    let mut out: Vec<ManagedNetworkRuntimeReloadFingerprintEgressNAT> = items
        .iter()
        .map(|item| ManagedNetworkRuntimeReloadFingerprintEgressNAT {
            parent_interface: go_trim_space(&item.parent_interface).to_string(),
            child_interface: go_trim_space(&item.child_interface).to_string(),
            out_interface: go_trim_space(&item.out_interface).to_string(),
            out_source_ip: go_trim_space(&item.out_source_ip).to_string(),
            protocol: normalize_egress_nat_protocol(&item.protocol),
            nat_type: normalize_egress_nat_type(&item.nat_type),
            redirect_mode: normalize_egress_nat_redirect_mode(&item.redirect_mode),
            enabled: item.enabled,
        })
        .collect();
    out.sort_by(|a, b| {
        a.parent_interface
            .cmp(&b.parent_interface)
            .then_with(|| a.child_interface.cmp(&b.child_interface))
            .then_with(|| a.out_interface.cmp(&b.out_interface))
            .then_with(|| a.out_source_ip.cmp(&b.out_source_ip))
            .then_with(|| a.protocol.cmp(&b.protocol))
            .then_with(|| a.nat_type.cmp(&b.nat_type))
    });
    out
}

/// Go `managedNetworkRuntimeReloadFingerprintDynamicSourceInterfaces`: the
/// IPv4 addresses of the exits of enabled NATs without a fixed source.
pub fn managed_network_runtime_reload_fingerprint_dynamic_source_interfaces(
    items: &[EgressNAT],
    infos: &[InterfaceInfo],
) -> Vec<ManagedNetworkRuntimeReloadFingerprintDynamicSourceTarget> {
    let targets: BTreeSet<String> = items
        .iter()
        .filter(|item| item.enabled && go_trim_space(&item.out_source_ip).is_empty())
        .map(|item| go_trim_space(&item.out_interface).to_string())
        .filter(|name| !name.is_empty())
        .collect();
    if targets.is_empty() {
        return Vec::new();
    }
    let iface_by_name = build_interface_info_map(infos);
    targets
        .into_iter()
        .map(|name| {
            let mut target = ManagedNetworkRuntimeReloadFingerprintDynamicSourceTarget { interface: name.clone(), ..Default::default() };
            if let Some(info) = iface_by_name.get(&name) {
                let mut addrs: Vec<String> = info
                    .addrs
                    .iter()
                    .filter_map(|addr| veer_sys::goip::parse_ip(go_trim_space(addr)))
                    .filter(|ip| veer_sys::goip::to4(ip).is_some())
                    .map(|ip| canonical_ip_literal(Some(&ip)))
                    .collect();
                if !addrs.is_empty() {
                    addrs.sort();
                    target.i_pv4_addrs = GoSlice::from_vec(addrs);
                }
            }
            target
        })
        .collect()
}

impl ManagedRuntimeState {
    /// Go `filterSuppressedManagedNetworkRuntimeInterfaceSetLocked`: drops
    /// expired suppressions, then the names still suppressed at now.
    pub fn filter_suppressed_managed_network_runtime_interface_set_locked(&mut self, items: &BTreeSet<String>, now: &GoTime) -> BTreeSet<String> {
        if items.is_empty() {
            return BTreeSet::new();
        }
        self.managed_runtime_reload_suppress_until.retain(|_, expiry| expiry.after(now));
        items
            .iter()
            .filter(|name| !self.managed_runtime_reload_suppress_until.get(*name).is_some_and(|until| until.after(now)))
            .cloned()
            .collect()
    }
}

impl ProcessManager {
    /// Go `requestManagedNetworkRuntimeReload`.
    pub fn request_managed_network_runtime_reload(&self, delay: GoDuration, names: &[String]) {
        self.request_managed_network_runtime_reload_with_source(delay, "", names);
    }

    /// Go `requestManagedNetworkRuntimeReloadWithSource`: queues a reload
    /// after delay (an immediate request moves a pending one earlier, a
    /// delayed one later) for names and wakes the loop. A pending retry
    /// gives way to the request (not in Go, where a guest that started
    /// during the backoff waited it out): its backoff is for a state that
    /// stays the same.
    pub fn request_managed_network_runtime_reload_with_source(&self, delay: GoDuration, source: &str, names: &[String]) {
        let delay = if delay.0 < 0 { GoDuration(0) } else { delay };
        let due_at = GoTime::now().add(delay);
        {
            let mut st = self.state.lock();
            if st.shutting_down {
                return;
            }
            let m = &mut st.managed;
            let (is_retry, retry_waiting) = (source == RELOAD_SOURCE_RETRY, m.managed_runtime_reload_retry_waiting);
            if is_retry && m.managed_runtime_reload_pending && !retry_waiting {
                // What was asked for meanwhile runs sooner.
                return;
            }
            m.managed_runtime_reload_retry_waiting = is_retry;
            if !m.managed_runtime_reload_pending || retry_waiting {
                m.managed_runtime_reload_due_at = due_at;
            } else if delay.0 <= 0 {
                if m.managed_runtime_reload_due_at.is_zero() || due_at.before(&m.managed_runtime_reload_due_at) {
                    m.managed_runtime_reload_due_at = due_at;
                }
            } else if m.managed_runtime_reload_due_at.is_zero() || due_at.after(&m.managed_runtime_reload_due_at) {
                m.managed_runtime_reload_due_at = due_at;
            }
            for name in names {
                let name = go_trim_space(name);
                if !name.is_empty() {
                    m.managed_runtime_reload_interfaces.insert(name.to_string());
                }
            }
            m.managed_runtime_reload_pending = true;
            m.managed_runtime_reload_last_requested_at = GoTime::now();
            m.managed_runtime_reload_last_request_source = normalize_managed_network_runtime_reload_source(source);
            m.managed_runtime_reload_last_request_summary = summarize_managed_runtime_reload_interfaces(&m.managed_runtime_reload_interfaces);
        }
        self.managed_runtime_reload_wake.notify_one();
    }

    /// Go `markManagedNetworkRuntimeReloadStarted`.
    pub fn mark_managed_network_runtime_reload_started(&self) {
        let mut st = self.state.lock();
        let m = &mut st.managed;
        m.managed_runtime_reload_last_started_at = GoTime::now();
        m.managed_runtime_reload_last_completed_at = GoTime::default();
        m.managed_runtime_reload_last_result = String::new();
        m.managed_runtime_reload_last_applied_summary = String::new();
        m.managed_runtime_reload_last_error = String::new();
    }

    /// Go `markManagedNetworkRuntimeReloadCompleted`.
    pub fn mark_managed_network_runtime_reload_completed(&self, result: &str, applied_summary: &str, err: Option<&anyhow::Error>) {
        let mut st = self.state.lock();
        let m = &mut st.managed;
        m.managed_runtime_reload_last_completed_at = GoTime::now();
        m.managed_runtime_reload_last_result = go_trim_space(result).to_string();
        m.managed_runtime_reload_last_applied_summary = go_trim_space(applied_summary).to_string();
        m.managed_runtime_reload_last_error = err.map(|err| format!("{err:#}")).unwrap_or_default();
    }

    /// Go `scheduleManagedNetworkRuntimeRetry`: queues another reload after
    /// one that left issues, backing off (5 s doubling to 60 s) while they
    /// persist. A step can fail on state that settles by itself (an
    /// interface being recreated), and while the effective state stays the
    /// same nothing else asks for a reload. A reload already queued runs
    /// anyway and is not delayed.
    pub fn schedule_managed_network_runtime_retry(&self, err: Option<&anyhow::Error>) {
        let delay = {
            let mut st = self.state.lock();
            if err.is_none() || st.shutting_down {
                st.managed.managed_runtime_reload_retry_delay = GoDuration(0);
                return;
            }
            let m = &mut st.managed;
            let mut delay = GoDuration(m.managed_runtime_reload_retry_delay.0.saturating_mul(2));
            if delay.0 < MANAGED_NETWORK_RELOAD_RETRY_MIN.0 {
                delay = MANAGED_NETWORK_RELOAD_RETRY_MIN;
            }
            if delay.0 > MANAGED_NETWORK_RELOAD_RETRY_MAX.0 {
                delay = MANAGED_NETWORK_RELOAD_RETRY_MAX;
            }
            m.managed_runtime_reload_retry_delay = delay;
            if m.managed_runtime_reload_pending {
                return;
            }
            delay
        };
        log::printf!("managed network runtime: reload left issues, retrying in {}", delay.go_string());
        self.request_managed_network_runtime_reload_with_source(delay, RELOAD_SOURCE_RETRY, &[]);
    }

    /// Go `clearManagedNetworkRuntimeReloadSuppression`: lets events on
    /// names through the suppression that follows a reload.
    pub fn clear_managed_network_runtime_reload_suppression(&self, names: &[String]) {
        let mut st = self.state.lock();
        for name in names {
            st.managed.managed_runtime_reload_suppress_until.remove(go_trim_space(name));
        }
    }

    /// Go `noteManagedRuntimeLinkLifecycle`: records the instance of
    /// interface name; true when this event created, removed or re-parented
    /// it (reloads only change existing interfaces, so such an event is
    /// never an echo of one).
    pub fn note_managed_runtime_link_lifecycle(&self, name: &str, ifindex: i64, master_index: i64, deleted: bool) -> bool {
        let name = go_trim_space(name);
        if name.is_empty() {
            return false;
        }
        let mut st = self.state.lock();
        let instances = &mut st.managed.managed_runtime_link_instances;
        if deleted {
            instances.remove(name);
            return true;
        }
        let current = ManagedRuntimeLinkInstance { ifindex, master_index };
        instances.insert(name.to_string(), current) != Some(current)
    }

    /// Go `shouldSkipManagedNetworkAddrReload`: the fingerprint equals the
    /// one applied last.
    pub fn should_skip_managed_network_addr_reload(&self, fingerprint: &str) -> bool {
        if go_trim_space(fingerprint).is_empty() {
            return false;
        }
        let st = self.state.lock();
        let applied = &st.managed.managed_runtime_reload_applied_fingerprint;
        !applied.is_empty() && applied == fingerprint
    }

    /// Go `noteManagedRuntimeInputsChanged`: marks the managed network
    /// fingerprint for a check (an interface or address changed, a plugin
    /// wrote a resource or ran an action, the plugin set was reconciled).
    pub fn note_managed_runtime_inputs_changed(&self) {
        self.managed_runtime_drift_dirty.store(true, std::sync::atomic::Ordering::SeqCst);
        self.wake_monitor();
    }

    /// Go `detectManagedNetworkRuntimeDrift` (blocks: store, netlink):
    /// queues a targeted reload when dormant IPv6 targets are back or the
    /// effective state no longer matches the applied fingerprint.
    pub fn detect_managed_network_runtime_drift(&self) {
        if self.db.is_none() {
            return;
        }
        let (has_managed_runtime, pending, applied_fingerprint, shutting_down) = {
            let st = self.state.lock();
            let m = &st.managed;
            (
                !m.managed_network_interfaces.is_empty() || m.ipv6_assignments_configured,
                m.managed_runtime_reload_pending,
                go_trim_space(&m.managed_runtime_reload_applied_fingerprint).to_string(),
                st.shutting_down,
            )
        };
        if shutting_down || pending || !has_managed_runtime {
            return;
        }
        // A guest restart recreates its tap under the same name: the
        // effective state never changes, so only the runtime knows its
        // dormant assignments can come back.
        if let Some(reporter) = self.ipv6_runtime.as_deref().and_then(|rt| rt.as_dormant_target_reporter()) {
            let returned = reporter.returned_dormant_targets();
            if !returned.is_empty() {
                log::printf!("managed network runtime: ipv6 assignment target(s) {} exist again, queueing targeted reload", returned.join(","));
                self.request_managed_network_runtime_reload_with_source(GoDuration(0), "drift_check", &returned);
                return;
            }
        }
        if applied_fingerprint.is_empty() {
            return;
        }
        let (current_fingerprint, touched_interfaces) = match self.current_managed_network_runtime_fingerprint() {
            Ok(current) => current,
            Err(err) => {
                log::printf!("managed network runtime: drift check skipped: {err:#}");
                return;
            }
        };
        let current_fingerprint = go_trim_space(&current_fingerprint);
        if current_fingerprint.is_empty() || current_fingerprint == applied_fingerprint {
            return;
        }
        let summary = summarize_managed_runtime_reload_interfaces(&slice_to_managed_network_interface_set(&touched_interfaces));
        if !summary.is_empty() {
            log::printf!("managed network runtime: detected effective state drift on {summary}, queueing targeted reload");
        } else {
            log::printf!("managed network runtime: detected effective state drift, queueing targeted reload");
        }
        self.request_managed_network_runtime_reload_with_source(GoDuration(0), "drift_check", &touched_interfaces);
    }

    /// Go `currentManagedNetworkRuntimeFingerprint`: the fingerprint of the
    /// effective state now and the interfaces it touches; any load issue is
    /// an error (no fingerprint from a partial view).
    pub fn current_managed_network_runtime_fingerprint(&self) -> Result<(String, Vec<String>)> {
        let Some(db) = &self.db else { return Ok((String::new(), Vec::new())) };
        let plugin_cfg = plugin_catalog_config_for_process(Some(self), self.cfg.as_deref());
        let plugin_catalog =
            if plugin_cfg.as_ref().is_some_and(|cfg| cfg.plugins_enabled()) { Some(self.plugin_catalog_with_control_surface(self.cfg.as_deref())) } else { None };
        let stabilize = |snapshot: EgressNATInterfaceSnapshot| self.stabilize_network_interface_snapshot(snapshot);
        let plan = load_effective_network_plan(
            Some(db),
            plugin_cfg.as_ref(),
            EffectiveNetworkPlanLoadOptions {
                load_ipv6_assignments: Some(&load_ipv6_assignments_for_managed_network_reload),
                force_interface_snapshot: true,
                plugin_catalog: plugin_catalog.as_ref(),
                stabilize_interface_snapshot: Some(&stabilize),
            },
        )?;
        if let Some(err) = &plan.ipv6_load_err {
            return Err(anyhow!("load ipv6 assignments: {err:#}"));
        }
        if let Some(err) = &plan.interface_snapshot.err {
            return Err(anyhow!("load interface inventory: {err:#}"));
        }
        if let Some(err) = &plan.ipv6_resolution_err {
            return Err(anyhow!("{err:#}"));
        }
        let strict: Vec<String> =
            plan.warnings.dhc_pv4.iter().chain(plan.warnings.i_pv6_assignment.iter()).chain(plan.warnings.i_pv6_resolution.iter()).cloned().collect();
        if !strict.is_empty() {
            return Err(anyhow!("{}", strict.join("; ")));
        }
        let fingerprint = build_managed_network_runtime_reload_fingerprint(
            &plan.runtime_managed_networks,
            &plan.reservations,
            &plan.ipv6_assignments,
            &plan.egress_nats,
            &plan.stable_interface_snapshot.infos,
        );
        let touched = collect_managed_network_runtime_touched_interfaces(&plan.runtime_managed_networks, &plan.ipv6_assignments, &plan.managed_compilation);
        Ok((fingerprint, touched))
    }

    /// Go `noteManagedNetworkRuntimeReloadIssue`: adds an issue to the last
    /// reload's error and marks it partial.
    pub fn note_managed_network_runtime_reload_issue(&self, scope: &str, err: Option<&anyhow::Error>) {
        let Some(err) = err else { return };
        let mut st = self.state.lock();
        let m = &mut st.managed;
        let merged = merge_managed_network_runtime_reload_error(&m.managed_runtime_reload_last_error, scope, Some(err));
        m.managed_runtime_reload_last_error = merged.map(|err| go_trim_space(&format!("{err:#}")).to_string()).unwrap_or_default();
        if matches!(go_trim_space(&m.managed_runtime_reload_last_result), "" | "success") {
            m.managed_runtime_reload_last_result = "partial".into();
        }
    }

    /// Go `managedRuntimeReloadLoop` (a tokio task): waits for a queued
    /// reload to come due and runs it on a blocking thread; closes
    /// `managed_runtime_reload_done` when it ends.
    pub async fn managed_runtime_reload_loop(self: Arc<Self>) {
        struct CloseDone(Arc<ProcessManager>);
        impl Drop for CloseDone {
            fn drop(&mut self) {
                self.0.managed_runtime_reload_done.close();
            }
        }
        let _done = CloseDone(self.clone());
        loop {
            let (pending, due_at, shutting_down) = {
                let st = self.state.lock();
                (st.managed.managed_runtime_reload_pending, st.managed.managed_runtime_reload_due_at.clone(), st.shutting_down)
            };
            if shutting_down {
                return;
            }
            if !pending {
                tokio::select! {
                    _ = self.shutdown.wait() => return,
                    _ = self.managed_runtime_reload_wake.notified() => {}
                }
                continue;
            }
            let wait = GoTime::until(&due_at);
            if wait.0 > 0 {
                tokio::select! {
                    _ = self.shutdown.wait() => return,
                    _ = self.managed_runtime_reload_wake.notified() => continue,
                    _ = tokio::time::sleep(wait.to_std()) => {}
                }
            }
            let Some((reload_source, reload_interfaces)) = self.take_due_managed_network_runtime_reload() else { continue };
            let pm = self.clone();
            let _ = tokio::task::spawn_blocking(move || pm.run_managed_network_runtime_reload(&reload_source, &reload_interfaces)).await;
        }
    }

    /// The locked part of the loop after the timer: takes the queued reload
    /// when it is due, dropping one whose interfaces are all still
    /// suppressed. `None` when there is nothing to run now. A dropped
    /// reload may have taken the place of a retry, which is then queued
    /// again.
    fn take_due_managed_network_runtime_reload(&self) -> Option<(String, BTreeSet<String>)> {
        let mut st = self.state.lock();
        if st.shutting_down || !st.managed.managed_runtime_reload_pending {
            return None;
        }
        let now = GoTime::now();
        let m = &mut st.managed;
        if !m.managed_runtime_reload_due_at.is_zero() && now.before(&m.managed_runtime_reload_due_at) {
            return None;
        }
        let reload_source = m.managed_runtime_reload_last_request_source.clone();
        let mut reload_interfaces = clone_managed_network_interface_set(&m.managed_runtime_reload_interfaces);
        if !reload_interfaces.is_empty() && managed_network_runtime_reload_source_honors_suppression(&reload_source) {
            reload_interfaces = m.filter_suppressed_managed_network_runtime_interface_set_locked(&reload_interfaces, &now);
            if reload_interfaces.is_empty() {
                let skipped = summarize_managed_runtime_reload_interfaces(&m.managed_runtime_reload_interfaces);
                m.managed_runtime_reload_pending = false;
                m.managed_runtime_reload_retry_waiting = false;
                m.managed_runtime_reload_due_at = GoTime::default();
                m.managed_runtime_reload_interfaces.clear();
                let retry_delay = m.managed_runtime_reload_retry_delay;
                drop(st);
                if retry_delay.0 > 0 {
                    self.request_managed_network_runtime_reload_with_source(retry_delay, RELOAD_SOURCE_RETRY, &[]);
                }
                if !skipped.is_empty() {
                    log::printf!(
                        "managed network runtime: skipped queued {} reload on {skipped} (interfaces still suppressed after recent apply)",
                        managed_network_runtime_reload_source_label(&reload_source)
                    );
                }
                return None;
            }
            m.managed_runtime_reload_last_request_summary = summarize_managed_runtime_reload_interfaces(&reload_interfaces);
        }
        m.managed_runtime_reload_pending = false;
        m.managed_runtime_reload_retry_waiting = false;
        m.managed_runtime_reload_due_at = GoTime::default();
        m.managed_runtime_reload_interfaces.clear();
        Some((reload_source, reload_interfaces))
    }

    /// One reload of the loop (blocks): suppresses the interfaces' echoes,
    /// auto-repairs before a link-change reload, reloads in place or falls
    /// back to a full redistribute.
    pub fn run_managed_network_runtime_reload(&self, reload_source: &str, reload_interfaces: &BTreeSet<String>) {
        let reload_interface_names = managed_network_runtime_interface_names_from_set(reload_interfaces);
        self.suppress_managed_network_runtime_reload_for_interfaces(MANAGED_NETWORK_SELF_EVENT_SUPPRESS_FOR, &reload_interface_names);
        let summary = summarize_managed_runtime_reload_interfaces(reload_interfaces);
        if !summary.is_empty() {
            log::printf!("managed network runtime: auto reload triggered by {} on {summary}", managed_network_runtime_reload_source_label(reload_source));
        }
        self.mark_managed_network_runtime_reload_started();
        let mut reload_repair_err = None;
        let mut repair_interface_names = Vec::new();
        if self.should_auto_repair_managed_network_runtime_reload(reload_source) {
            let (repair_result, repair_err) = repair_managed_network_host_state_for_process_manager(self);
            repair_interface_names = managed_network_repair_result_interface_names(&repair_result);
            self.suppress_managed_network_runtime_reload_for_interfaces(MANAGED_NETWORK_SELF_EVENT_SUPPRESS_FOR, &repair_interface_names);
            let repair_summary = summarize_managed_network_repair_result(&repair_result);
            if !repair_summary.is_empty() {
                log::printf!("managed network runtime: auto repair applied {repair_summary}");
            }
            if let Err(err) = repair_err {
                log::printf!("managed network runtime: auto repair before reload failed: {err:#}");
                reload_repair_err = Some(err);
            }
        }
        if let Err(err) = self.reload_managed_network_runtime_only() {
            self.mark_managed_network_runtime_reload_completed("fallback", "", Some(&err));
            log::printf!("managed network runtime reload: targeted reload failed, falling back to full redistribute: {err:#}");
            self.request_redistribute_workers(GoDuration(0));
            return;
        }
        self.note_managed_network_runtime_reload_issue("managed network auto repair", reload_repair_err.as_ref());
        let names: Vec<String> = reload_interface_names.into_iter().chain(repair_interface_names).collect();
        self.suppress_managed_network_runtime_reload_for_interfaces(managed_network_runtime_reload_post_apply_suppress_for(reload_source), &names);
    }

    /// Go `reloadManagedNetworkRuntimeOnly` (blocks): applies the effective
    /// managed network state (managed networks, IPv6 assignments, the
    /// managed and plugin egress NATs) without a full redistribute. An
    /// address-triggered reload of unchanged state is skipped. The error
    /// means "fall back to a full redistribute"; issues of single steps
    /// only mark the reload partial and schedule a retry.
    pub fn reload_managed_network_runtime_only(&self) -> Result<()> {
        let Some(db) = &self.db else {
            return Err(anyhow!("managed network runtime reload requires database access"));
        };
        let _redistribute = self.redistribute_mu.lock();
        let plugin_cfg = plugin_catalog_config_for_process(Some(self), self.cfg.as_deref());
        let plugin_catalog = if plugin_cfg.as_ref().is_some_and(|cfg| cfg.plugins_enabled()) || self.kernel_runtime.is_some() {
            Some(self.plugin_catalog_with_control_surface(self.cfg.as_deref()))
        } else {
            None
        };
        let stabilize = |snapshot: EgressNATInterfaceSnapshot| self.stabilize_network_interface_snapshot(snapshot);
        let plan = load_effective_network_plan(
            Some(db),
            plugin_cfg.as_ref(),
            EffectiveNetworkPlanLoadOptions {
                load_ipv6_assignments: Some(&load_ipv6_assignments_for_managed_network_reload),
                force_interface_snapshot: false,
                plugin_catalog: plugin_catalog.as_ref(),
                stabilize_interface_snapshot: Some(&stabilize),
            },
        )?;

        let mut reload_issues: Vec<String> = Vec::with_capacity(2);
        for warning in &plan.warnings.dhc_pv4 {
            log::printf!("plugin dhcpv4: {warning}");
            reload_issues.push(warning.clone());
        }
        for warning in &plan.warnings.managed_network {
            log::printf!("managed network runtime: {warning}");
        }
        for warning in &plan.warnings.egress_nat {
            log::printf!("plugin egress nat: {warning}");
        }
        for warning in &plan.warnings.i_pv6_assignment {
            log::printf!("plugin ipv6 assignment: {warning}");
        }
        let ipv6_assignment_load_err = plan.ipv6_load_err.clone();
        if let Some(err) = &ipv6_assignment_load_err {
            log::printf!("load ipv6 assignments: {err:#}");
            append_managed_network_runtime_reload_issue(&mut reload_issues, "load ipv6 assignments", Some(err));
        }
        let egress_nat_snapshot = plan.interface_snapshot.clone();
        let stable_egress_nat_snapshot = plan.stable_interface_snapshot.clone();
        if plan.requires_interface_data {
            if let Some(err) = &egress_nat_snapshot.err {
                log::printf!("managed network runtime: interface inventory unavailable: {err:#}");
                append_managed_network_runtime_reload_issue(&mut reload_issues, "managed network interface inventory", Some(err));
            }
        }
        let mut ipv6_resolution_warnings = plan.warnings.i_pv6_resolution.clone();
        if let Some(err) = &plan.ipv6_resolution_err {
            ipv6_resolution_warnings.push(format!("{err:#}"));
            append_managed_network_runtime_reload_issue(&mut reload_issues, "resolve ipv6 assignments", Some(err));
        }
        for warning in &ipv6_resolution_warnings {
            log::printf!("managed network runtime: {warning}");
        }

        let runtime_managed_networks = &plan.runtime_managed_networks;
        let reservations = &plan.reservations;
        let effective_egress_nats = &plan.egress_nats;
        let effective_ipv6_assignments = &plan.ipv6_assignments;
        let compiled = &plan.managed_compilation;
        let dynamic_egress_nat_parents = collect_dynamic_egress_nat_parents_with_snapshot(effective_egress_nats, &egress_nat_snapshot);
        let touched = collect_managed_network_runtime_touched_interfaces(runtime_managed_networks, effective_ipv6_assignments, compiled);
        let managed_network_interfaces = slice_to_managed_network_interface_set(&touched);
        let reload_summary = summarize_managed_network_runtime_reload(runtime_managed_networks, reservations, effective_ipv6_assignments, &plan.synthetic_egress_nats);
        let reload_fingerprint = build_managed_network_runtime_reload_fingerprint(
            runtime_managed_networks,
            reservations,
            effective_ipv6_assignments,
            effective_egress_nats,
            &stable_egress_nat_snapshot.infos,
        );
        self.suppress_managed_network_runtime_reload_for_interfaces(MANAGED_NETWORK_SELF_EVENT_SUPPRESS_FOR, &touched);

        let (mut ipv6_interfaces, ipv6_configured_count) = collect_ipv6_assignment_interface_names(effective_ipv6_assignments);
        ipv6_interfaces.extend(compiled.redistribute_ifaces.iter().cloned());
        let ipv6_configured = ipv6_configured_count > 0 || !compiled.redistribute_ifaces.is_empty();

        let reload_source = self.snapshot_managed_network_runtime_reload_status().last_request_source;
        if reload_source == "addr_change"
            && ipv6_assignment_load_err.is_none()
            && egress_nat_snapshot.err.is_none()
            && ipv6_resolution_warnings.is_empty()
            && managed_network_addr_reload_skip_check(runtime_managed_networks, reservations)
            && self.should_skip_managed_network_addr_reload(&reload_fingerprint)
        {
            {
                let mut st = self.state.lock();
                st.managed.managed_network_interfaces = managed_network_interfaces.clone();
                st.plans.dynamic_egress_nat_parents = dynamic_egress_nat_parents;
                st.managed.ipv6_assignments_configured = ipv6_configured;
                st.managed.ipv6_assignment_interfaces = ipv6_interfaces;
            }
            let summary = summarize_managed_runtime_reload_interfaces(&managed_network_interfaces);
            if !summary.is_empty() {
                log::printf!("managed network runtime: address-triggered reload skipped on {summary} (effective state unchanged)");
            } else {
                log::printf!("managed network runtime: address-triggered reload skipped (effective state unchanged)");
            }
            self.mark_managed_network_runtime_reload_completed("success", &reload_summary, None);
            return Ok(());
        }

        if let Some(rt) = &self.managed_network_runtime {
            if let Err(err) = rt.reconcile(runtime_managed_networks, reservations) {
                log::printf!("managed network runtime reconcile: {err:#}");
                append_managed_network_runtime_reload_issue(&mut reload_issues, "managed network runtime reconcile", Some(&err));
            }
        }

        let ipv6_runtime_plan_ready = ipv6_assignment_load_err.is_none() && plan.ipv6_resolution_err.is_none();
        if ipv6_runtime_plan_ready {
            if let Some(rt) = &self.ipv6_runtime {
                if let Err(err) = rt.reconcile(effective_ipv6_assignments) {
                    log::printf!("ipv6 assignment runtime reconcile: {err:#}");
                    append_managed_network_runtime_reload_issue(&mut reload_issues, "ipv6 assignment runtime reconcile", Some(&err));
                }
                if let Some(sweeper) = rt.as_stale_route_sweeper() {
                    if let Err(err) = sweeper.sweep_stale_routes(runtime_managed_networks, effective_ipv6_assignments) {
                        log::printf!("ipv6 assignment runtime: sweep stale routes: {err:#}");
                        append_managed_network_runtime_reload_issue(&mut reload_issues, "ipv6 assignment stale route sweep", Some(&err));
                    }
                }
            }
            let mut st = self.state.lock();
            st.managed.managed_network_interfaces = managed_network_interfaces.clone();
            st.managed.ipv6_assignments_configured = ipv6_configured;
            st.managed.ipv6_assignment_interfaces = ipv6_interfaces;
        } else {
            self.state.lock().managed.managed_network_interfaces = managed_network_interfaces.clone();
        }
        let (reload_result, reload_err) = managed_network_runtime_reload_completion(&reload_issues);

        if self.kernel_runtime.is_none() || self.cfg.is_none() {
            {
                let mut st = self.state.lock();
                st.managed.managed_network_interfaces = managed_network_interfaces;
                st.plans.dynamic_egress_nat_parents = dynamic_egress_nat_parents;
                if reload_err.is_none() {
                    st.managed.managed_runtime_reload_applied_fingerprint = reload_fingerprint;
                }
            }
            if !reload_summary.is_empty() {
                log::printf!("managed network runtime: targeted reload applied {reload_summary}");
            }
            self.mark_managed_network_runtime_reload_completed(&reload_result, &reload_summary, reload_err.as_ref());
            self.schedule_managed_network_runtime_retry(reload_err.as_ref());
            return Ok(());
        }

        self.reconcile_managed_network_auto_egress_nats(
            &plan.explicit_egress_nats,
            &plan.synthetic_egress_nats,
            dynamic_egress_nat_parents,
            &egress_nat_snapshot,
            &stable_egress_nat_snapshot,
            plugin_catalog,
        )?;
        if reload_err.is_none() {
            self.state.lock().managed.managed_runtime_reload_applied_fingerprint = reload_fingerprint;
        }
        if !reload_summary.is_empty() {
            log::printf!("managed network runtime: targeted reload applied {reload_summary}");
        }
        self.mark_managed_network_runtime_reload_completed(&reload_result, &reload_summary, reload_err.as_ref());
        self.schedule_managed_network_runtime_retry(reload_err.as_ref());
        Ok(())
    }

    /// Go `reconcileManagedNetworkAutoEgressNATs` (blocks): re-plans the
    /// managed and plugin egress NATs while every other kernel owner stays
    /// in place, then reconciles the kernel with the retained assignments.
    pub fn reconcile_managed_network_auto_egress_nats(
        &self,
        explicit_egress_nats: &[EgressNAT],
        auto_egress_nats: &[EgressNAT],
        dynamic_egress_nat_parents: BTreeSet<String>,
        snapshot: &EgressNATInterfaceSnapshot,
        stable_snapshot: &EgressNATInterfaceSnapshot,
        plugin_catalog: Option<PluginCatalog>,
    ) -> Result<()> {
        let (Some(runtime), Some(cfg), Some(db)) = (&self.kernel_runtime, &self.cfg, &self.db) else { return Ok(()) };
        let plugin_cfg = plugin_catalog_config_for_process(Some(self), Some(cfg));
        let mut rules = db_get_rules(db).map_err(|err| anyhow!("load rules: {err:#}"))?;
        let ranges = db_get_ranges(db).map_err(|err| anyhow!("load ranges: {err:#}"))?;
        let sites = db_get_sites(db).map_err(|err| anyhow!("load sites: {err:#}"))?;
        let mut next_synthetic_rule_id = max_rule_id(&rules) + 1;
        let catalog_for_rules = match &plugin_catalog {
            Some(catalog) => catalog.clone(),
            None => PluginCatalog::default(),
        };
        let (plugin_forward_rules, _) =
            load_plugin_forward_rules_with_catalog(db, plugin_cfg.as_ref(), &catalog_for_rules, &rules, &sites, &ranges, &mut next_synthetic_rule_id)
                .map_err(|err| anyhow!("load plugin forward rule plans: {err:#}"))?;
        rules.extend(plugin_forward_rules);

        let current = self.snapshot_managed_network_kernel_reload_state();
        let Some(retainer) = runtime.as_handoff_retention() else {
            return Err(anyhow!("managed network runtime reload requires kernel assignment retention support"));
        };

        let current_explicit_kernel_egress_nats = filter_positive_kernel_owner_ids(&current.kernel_egress_nats);
        let (mut retained_desired_by_owner, max_rule_id, mut retained_entries) = build_managed_network_retained_kernel_desired_by_owner(
            &rules,
            &ranges,
            explicit_egress_nats,
            &current.kernel_rules,
            &current.kernel_ranges,
            &current_explicit_kernel_egress_nats,
            &current.rule_plans,
            &current.range_plans,
            &current.egress_nat_plans,
            retainer,
        )?;

        let current_kernel_assignments = runtime.snapshot_assignments();
        let (transient_retained_groups, transient_retained_owners) = build_transient_egress_nat_retentions(
            auto_egress_nats,
            snapshot,
            stable_snapshot,
            &filter_non_positive_kernel_owner_ids(&current.kernel_egress_nats),
            &current.egress_nat_plans,
            None,
            Some(runtime.as_ref()),
            &current_kernel_assignments,
        );
        let mut current_retained_kernel_egress_nats = current_explicit_kernel_egress_nats;
        if !transient_retained_owners.is_empty() {
            for (owner, candidates) in transient_retained_groups {
                current_retained_kernel_egress_nats.insert(owner.id, true);
                retained_entries += candidates.len() as i64;
                retained_desired_by_owner.insert(owner, candidates);
            }
        }

        let planner = new_rule_dataplane_planner(Some(runtime.clone()), &cfg.default_engine);
        let mut next_synthetic_id = max_rule_id + 1;
        let planned_auto_egress_nats = filter_egress_nat_items_excluding_owners(auto_egress_nats, &transient_retained_owners);
        let (mut auto_candidates, auto_plans) = build_egress_nat_kernel_candidates_with_snapshot(
            &planned_auto_egress_nats,
            &planner,
            cfg.kernel_rules_map_limit,
            retained_entries,
            &mut next_synthetic_id,
            snapshot,
        );
        let mut previous_kernel_candidates = snapshot_kernel_candidate_rules(Some(runtime.as_ref()));
        for retained in retained_desired_by_owner.values() {
            previous_kernel_candidates.extend(retained.iter().map(|candidate| candidate.rule.clone()));
        }
        stabilize_kernel_candidate_rule_ids(&mut auto_candidates, &previous_kernel_candidates)
            .map_err(|err| anyhow!("stabilize managed network egress nat kernel rule ids: {err:#}"))?;
        let auto_candidate_owners = owner_set_from_kernel_candidates(&auto_candidates);
        let mut egress_nat_plans = merge_managed_network_reload_egress_nat_plans(&current.egress_nat_plans, &auto_plans);
        restore_retained_egress_nat_plans(&mut egress_nat_plans, &current.egress_nat_plans, &transient_retained_owners);
        let desired_by_owner = merge_kernel_candidate_groups(&retained_desired_by_owner, &group_kernel_candidates_by_owner(&auto_candidates));

        let all_egress_nats: Vec<EgressNAT> = explicit_egress_nats.iter().chain(auto_egress_nats.iter()).cloned().collect();
        let (retained_by_engine, retained_candidates, retained_summary) = build_retained_kernel_assignments(
            &rules,
            &ranges,
            &all_egress_nats,
            &current.kernel_rules,
            &current.kernel_ranges,
            &current_retained_kernel_egress_nats,
            &current.rule_plans,
            &current.range_plans,
            &egress_nat_plans,
            &desired_by_owner,
            retainer,
            &current_kernel_assignments,
        )?;

        let empty = Plans::new();
        let retry_candidates = filter_kernel_candidates_by_owners(&auto_candidates, &auto_candidate_owners, &empty, &empty, &egress_nat_plans);
        let needs_kernel_refresh = !retry_candidates.is_empty() || current.kernel_egress_nats.len() != current_retained_kernel_egress_nats.len();
        if total_retained_kernel_assignments(&retained_by_engine) == 0 && retry_candidates.is_empty() && !needs_kernel_refresh {
            let mut st = self.state.lock();
            st.plans.dynamic_egress_nat_parents = dynamic_egress_nat_parents;
            let now = GoTime::now();
            let cooldowns =
                sync_kernel_netlink_owner_retry_cooldowns(&st.kernel_netlink.kernel_netlink_owner_retry_cooldown_until, &now, &current.rule_plans, &current.range_plans, &egress_nat_plans);
            st.kernel_netlink.kernel_netlink_owner_retry_cooldown_until = cooldowns;
            let failures =
                sync_kernel_netlink_owner_retry_failures(&st.kernel_netlink.kernel_netlink_owner_retry_failures, &current.rule_plans, &current.range_plans, &egress_nat_plans);
            st.kernel_netlink.kernel_netlink_owner_retry_failures = failures;
            st.plans.egress_nat_plans = egress_nat_plans;
            return Ok(());
        }

        let mut active_retry_candidates = retry_candidates;
        let plugin_catalog = match plugin_catalog {
            Some(catalog) => catalog,
            None => self.plugin_catalog_with_control_surface(Some(cfg)),
        };
        loop {
            let reconciled = reconcile_incremental_kernel_retry(runtime.as_ref(), &retained_by_engine, &active_retry_candidates, Some(&plugin_catalog));
            let (results, err) = match reconciled {
                Ok(results) => (results, None),
                // Go returns the runtime's error itself (errors.Is holds).
                Err(err) if active_retry_candidates.is_empty() || total_retained_kernel_assignments(&retained_by_engine) > 0 => return Err(err),
                Err(err) => (Default::default(), Some(err)),
            };
            if active_retry_candidates.is_empty() {
                break;
            }
            let owner_failures = collect_kernel_owner_failures(&active_retry_candidates, &results, err.as_ref());
            if owner_failures.is_empty() {
                break;
            }
            let owner_metadata = collect_kernel_owner_fallback_metadata(&active_retry_candidates, &owner_failures);
            let (mut no_rules, mut no_ranges) = (Plans::new(), Plans::new());
            for (owner, reason) in &owner_failures {
                apply_kernel_owner_fallback_with_metadata(owner, reason, owner_metadata.get(owner).cloned().unwrap_or_default(), &mut no_rules, &mut no_ranges, &mut egress_nat_plans);
            }
            active_retry_candidates = filter_kernel_candidates_by_owners(&auto_candidates, &auto_candidate_owners, &empty, &empty, &egress_nat_plans);
        }

        let final_active_candidates: Vec<KernelCandidateRule> = retained_candidates.into_iter().chain(active_retry_candidates.iter().cloned()).collect();
        let kernel_assignments = runtime.snapshot_assignments();
        let applied = build_applied_kernel_owner_state(&final_active_candidates, &kernel_assignments);
        let preserved_kernel_snapshot = retain_kernel_stats_snapshot(&current.kernel_stats_snapshot, &current.kernel_flow_owners, &applied.flow_owners);
        {
            let mut st = self.state.lock();
            let now = GoTime::now();
            let cooldowns =
                sync_kernel_netlink_owner_retry_cooldowns(&st.kernel_netlink.kernel_netlink_owner_retry_cooldown_until, &now, &current.rule_plans, &current.range_plans, &egress_nat_plans);
            st.kernel_netlink.kernel_netlink_owner_retry_cooldown_until = cooldowns;
            let failures =
                sync_kernel_netlink_owner_retry_failures(&st.kernel_netlink.kernel_netlink_owner_retry_failures, &current.rule_plans, &current.range_plans, &egress_nat_plans);
            st.kernel_netlink.kernel_netlink_owner_retry_failures = failures;
            st.plans.rule_plans = current.rule_plans;
            st.plans.range_plans = current.range_plans;
            st.plans.egress_nat_plans = egress_nat_plans;
            st.plans.dynamic_egress_nat_parents = dynamic_egress_nat_parents;
            st.kernel_stats.kernel_rule_stats = retain_kernel_rule_stats_reports(&current.rule_stats, &applied.rules);
            st.kernel_stats.kernel_range_stats = retain_kernel_range_stats_reports(&current.range_stats, &applied.ranges);
            st.kernel_stats.kernel_egress_nat_stats = retain_kernel_egress_nat_stats_reports(&current.egress_nat_stats, &applied.egress_nats);
            st.kernel.kernel_rules = applied.rules;
            st.kernel.kernel_ranges = applied.ranges;
            st.kernel.kernel_egress_nats = applied.egress_nats;
            st.kernel.kernel_rule_engines = applied.rule_engines;
            st.kernel.kernel_range_engines = applied.range_engines;
            st.kernel.kernel_egress_nat_engines = applied.egress_nat_engines;
            st.kernel.kernel_flow_owners = applied.flow_owners;
            st.kernel_stats.kernel_stats_snapshot = preserved_kernel_snapshot;
            st.kernel_stats.kernel_stats_at = if retained_summary.rule_owners > 0 || retained_summary.range_owners > 0 || retained_summary.egress_nat_owners > 0 {
                current.kernel_stats_at
            } else {
                GoTime::default()
            };
            st.kernel_stats.kernel_stats_snapshot_at = if active_retry_candidates.is_empty() { current.kernel_stats_snapshot_at } else { GoTime::default() };
        }
        if !active_retry_candidates.is_empty() {
            self.refresh_kernel_stats_cache();
        }
        Ok(())
    }

    /// Go `snapshotManagedNetworkKernelReloadState`.
    pub fn snapshot_managed_network_kernel_reload_state(&self) -> ManagedNetworkKernelReloadState {
        let st = self.state.lock();
        ManagedNetworkKernelReloadState {
            rule_plans: st.plans.rule_plans.clone(),
            range_plans: st.plans.range_plans.clone(),
            egress_nat_plans: st.plans.egress_nat_plans.clone(),
            kernel_rules: st.kernel.kernel_rules.clone(),
            kernel_ranges: st.kernel.kernel_ranges.clone(),
            kernel_egress_nats: st.kernel.kernel_egress_nats.clone(),
            rule_stats: st.kernel_stats.kernel_rule_stats.clone(),
            range_stats: st.kernel_stats.kernel_range_stats.clone(),
            egress_nat_stats: st.kernel_stats.kernel_egress_nat_stats.clone(),
            kernel_flow_owners: st.kernel.kernel_flow_owners.clone(),
            kernel_stats_snapshot: st.kernel_stats.kernel_stats_snapshot.clone(),
            kernel_stats_at: st.kernel_stats.kernel_stats_at.clone(),
            kernel_stats_snapshot_at: st.kernel_stats.kernel_stats_snapshot_at.clone(),
        }
    }

    /// Go `shouldReloadManagedNetworkRuntimeForInterface`: whether an event
    /// on name concerns the managed runtime (a managed bridge, uplink or
    /// IPv6 parent, an IPv6 target, any dynamic guest link, or an unknown
    /// name).
    pub fn should_reload_managed_network_runtime_for_interface(&self, name: &str) -> bool {
        let st = self.state.lock();
        let m = &st.managed;
        if m.managed_network_interfaces.is_empty() && !m.ipv6_assignments_configured {
            return false;
        }
        let name = go_trim_space(name);
        if is_managed_network_dynamic_guest_link(name) || name.is_empty() {
            return true;
        }
        m.managed_network_interfaces.contains(name) || m.ipv6_assignment_interfaces.contains(name)
    }

    /// Go `shouldAutoRepairManagedNetworkRuntimeReload`: link-change
    /// reloads, unless `managed_network_auto_repair` is false.
    pub fn should_auto_repair_managed_network_runtime_reload(&self, source: &str) -> bool {
        if normalize_managed_network_runtime_reload_source(source) != "link_change" {
            return false;
        }
        if let Some(live) = self.live_config.get() {
            return live.managed_network_auto_repair();
        }
        match &self.cfg {
            None => true,
            Some(cfg) => cfg.managed_network_auto_repair_enabled(),
        }
    }

    /// Go `snapshotManagedNetworkRuntimeReloadStatus`.
    pub fn snapshot_managed_network_runtime_reload_status(&self) -> ManagedNetworkRuntimeReloadStatus {
        let st = self.state.lock();
        let m = &st.managed;
        ManagedNetworkRuntimeReloadStatus {
            pending: m.managed_runtime_reload_pending,
            due_at: m.managed_runtime_reload_due_at.clone(),
            last_requested_at: m.managed_runtime_reload_last_requested_at.clone(),
            last_request_source: m.managed_runtime_reload_last_request_source.clone(),
            last_request_summary: m.managed_runtime_reload_last_request_summary.clone(),
            last_started_at: m.managed_runtime_reload_last_started_at.clone(),
            last_completed_at: m.managed_runtime_reload_last_completed_at.clone(),
            last_result: m.managed_runtime_reload_last_result.clone(),
            last_applied_summary: m.managed_runtime_reload_last_applied_summary.clone(),
            last_error: m.managed_runtime_reload_last_error.clone(),
        }
    }

    /// Go `suppressManagedNetworkRuntimeReloadForInterfaces`: link/address
    /// events on names are ignored for duration.
    pub fn suppress_managed_network_runtime_reload_for_interfaces(&self, duration: GoDuration, names: &[String]) {
        if duration.0 <= 0 {
            return;
        }
        let names = unique_managed_network_runtime_interface_names(names);
        if names.is_empty() {
            return;
        }
        let now = GoTime::now();
        let until = now.add(duration);
        let mut st = self.state.lock();
        let suppress = &mut st.managed.managed_runtime_reload_suppress_until;
        suppress.retain(|_, expiry| expiry.after(&now));
        for name in names {
            let current = suppress.entry(name).or_default();
            if current.before(&until) {
                *current = until.clone();
            }
        }
    }

    /// Go `filterSuppressedManagedNetworkRuntimeInterfaces`.
    pub fn filter_suppressed_managed_network_runtime_interfaces(&self, names: &[String]) -> Vec<String> {
        let names = unique_managed_network_runtime_interface_names(names);
        if names.is_empty() {
            return Vec::new();
        }
        let now = GoTime::now();
        let mut st = self.state.lock();
        let suppress = &mut st.managed.managed_runtime_reload_suppress_until;
        suppress.retain(|_, expiry| expiry.after(&now));
        names.into_iter().filter(|name| !suppress.get(name).is_some_and(|until| until.after(&now))).collect()
    }

    /// Go `requestManagedNetworkRuntimeReloadForRelevantInterfaces`: queues
    /// a debounced reload when an unsuppressed name concerns the managed
    /// runtime (or, with no names, when the runtime is configured).
    pub fn request_managed_network_runtime_reload_for_relevant_interfaces(&self, source: &str, names: &[String]) -> bool {
        let raw_names = unique_managed_network_runtime_interface_names(names);
        let unique_names = self.filter_suppressed_managed_network_runtime_interfaces(&raw_names);
        if unique_names.iter().any(|candidate| self.should_reload_managed_network_runtime_for_interface(candidate)) {
            self.request_managed_network_runtime_reload_with_source(MANAGED_NETWORK_RELOAD_DEBOUNCE, source, &unique_names);
            return true;
        }
        if !raw_names.is_empty() {
            return false;
        }
        if self.should_reload_managed_network_runtime_for_interface("") {
            self.request_managed_network_runtime_reload_with_source(MANAGED_NETWORK_RELOAD_DEBOUNCE, source, &[]);
            return true;
        }
        false
    }
}

/// Go `managedRuntimeDriftCheckDue`: whether the drift check runs now.
/// Without netlink events it runs every MANAGED_NETWORK_DRIFT_CHECK_EVERY;
/// with them, at that pace only after a change that can move the
/// fingerprint, and otherwise every MANAGED_NETWORK_DRIFT_SAFETY_EVERY.
pub fn managed_runtime_drift_check_due(last_checked_at: &GoTime, now: &GoTime, netlink_watched: bool, dirty: bool) -> bool {
    if last_checked_at.is_zero() {
        return true;
    }
    let since = now.sub(last_checked_at);
    if since.0 < MANAGED_NETWORK_DRIFT_CHECK_EVERY.0 {
        return false;
    }
    !netlink_watched || dirty || since.0 >= MANAGED_NETWORK_DRIFT_SAFETY_EVERY.0
}

/// Go `appendManagedNetworkRuntimeReloadIssue`.
pub fn append_managed_network_runtime_reload_issue(issues: &mut Vec<String>, scope: &str, err: Option<&anyhow::Error>) {
    let Some(err) = err else { return };
    let scope = go_trim_space(scope);
    if scope.is_empty() {
        issues.push(format!("{err:#}"));
    } else {
        issues.push(format!("{scope}: {err:#}"));
    }
}

/// Go `managedNetworkRuntimeReloadCompletion`: "success", or "partial" with
/// the distinct issues joined by "; ".
pub fn managed_network_runtime_reload_completion(issues: &[String]) -> (String, Option<anyhow::Error>) {
    let mut cleaned: Vec<&str> = Vec::with_capacity(issues.len());
    let mut seen = BTreeSet::new();
    for issue in issues {
        let issue = go_trim_space(issue);
        if issue.is_empty() || !seen.insert(issue) {
            continue;
        }
        cleaned.push(issue);
    }
    if cleaned.is_empty() {
        return ("success".into(), None);
    }
    ("partial".into(), Some(anyhow!("{}", cleaned.join("; "))))
}

/// Go `mergeManagedNetworkRuntimeReloadError`.
pub fn merge_managed_network_runtime_reload_error(existing: &str, scope: &str, err: Option<&anyhow::Error>) -> Option<anyhow::Error> {
    let mut issues: Vec<String> = go_trim_space(existing).split(';').map(go_trim_space).filter(|issue| !issue.is_empty()).map(str::to_string).collect();
    append_managed_network_runtime_reload_issue(&mut issues, scope, err);
    managed_network_runtime_reload_completion(&issues).1
}

/// Go `summarizeManagedNetworkRuntimeReload`: the reload's applied summary
/// (`networks=N bridges=... dhcpv4=... ipv6_routes=N proxy_ndp=N ra=...
/// dhcpv6=... auto_egress_nat=N(...)`).
pub fn summarize_managed_network_runtime_reload(
    managed_networks: &[ManagedNetwork],
    reservations: &[ManagedNetworkReservation],
    effective_ipv6_assignments: &[IPv6Assignment],
    auto_egress_nats: &[EgressNAT],
) -> String {
    let mut parts: Vec<String> = Vec::with_capacity(8);
    let mut enabled_networks = 0;
    let mut bridges = BTreeSet::new();
    let mut reservations_by_network: BTreeMap<i64, Vec<ManagedNetworkReservation>> = BTreeMap::new();
    for item in reservations.iter().filter(|item| item.managed_network_id != 0) {
        reservations_by_network.entry(item.managed_network_id).or_default().push(item.clone());
    }
    let mut dhcpv4_bridges = BTreeSet::new();
    for network in managed_networks {
        let network = normalize_managed_network(network.clone());
        if !network.enabled {
            continue;
        }
        enabled_networks += 1;
        let bridge = go_trim_space(&network.bridge);
        if !bridge.is_empty() {
            bridges.insert(bridge.to_string());
        }
        if !network.i_pv4_enabled {
            continue;
        }
        let Ok(plan) = build_managed_network_ipv4_plan(&network, reservations_by_network.get(&network.id).map(Vec::as_slice).unwrap_or_default()) else {
            continue;
        };
        let bridge = go_trim_space(&plan.bridge);
        if !bridge.is_empty() {
            dhcpv4_bridges.insert(bridge.to_string());
        }
    }
    if enabled_networks > 0 {
        parts.push(format!("networks={enabled_networks}"));
    }
    let summary = summarize_managed_runtime_reload_interfaces(&bridges);
    if !summary.is_empty() {
        parts.push(format!("bridges={summary}"));
    }
    let summary = summarize_managed_runtime_reload_interfaces(&dhcpv4_bridges);
    if !summary.is_empty() {
        parts.push(format!("dhcpv4={summary}"));
    }

    let mut routes: BTreeSet<Ipv6AssignmentRouteSpec> = BTreeSet::new();
    let mut proxies: BTreeSet<Ipv6AssignmentProxySpec> = BTreeSet::new();
    let mut ra_targets = BTreeSet::new();
    let mut dhcpv6_targets = BTreeSet::new();
    for item in effective_ipv6_assignments.iter().filter(|item| item.enabled) {
        let Ok(plan) = build_ipv6_assignment_runtime_plan(item) else { continue };
        routes.insert(Ipv6AssignmentRouteSpec { prefix: plan.assigned_prefix.clone(), target_interface: plan.target_interface.clone() });
        if plan.needs_proxy_ndp {
            proxies.insert(Ipv6AssignmentProxySpec { parent_interface: plan.parent_interface.clone(), address: plan.proxy_address.clone() });
        }
        let single = plan.intent.kind == IPV6_ASSIGNMENT_INTENT_SINGLE_ADDRESS;
        if plan.needs_ra_dvertise || single {
            ra_targets.insert(plan.target_interface.clone());
        }
        if single {
            dhcpv6_targets.insert(plan.target_interface.clone());
        }
    }
    if !routes.is_empty() {
        parts.push(format!("ipv6_routes={}", routes.len()));
    }
    if !proxies.is_empty() {
        parts.push(format!("proxy_ndp={}", proxies.len()));
    }
    let summary = summarize_managed_runtime_reload_interfaces(&ra_targets);
    if !summary.is_empty() {
        parts.push(format!("ra={summary}"));
    }
    let summary = summarize_managed_runtime_reload_interfaces(&dhcpv6_targets);
    if !summary.is_empty() {
        parts.push(format!("dhcpv6={summary}"));
    }

    let mut auto_count = 0;
    let mut auto_parents = BTreeSet::new();
    for item in auto_egress_nats.iter().filter(|item| item.enabled) {
        auto_count += 1;
        let parent = go_trim_space(&item.parent_interface);
        if !parent.is_empty() {
            auto_parents.insert(parent.to_string());
        }
    }
    if auto_count > 0 {
        let mut part = format!("auto_egress_nat={auto_count}");
        let summary = summarize_managed_runtime_reload_interfaces(&auto_parents);
        if !summary.is_empty() {
            part.push_str(&format!("({summary})"));
        }
        parts.push(part);
    }
    parts.join(" ")
}

/// Go `collectManagedNetworkRuntimeTouchedInterfaces`: the bridges,
/// uplinks, IPv6 parents and children of the enabled networks and the
/// parents and targets of the enabled assignments, in that order.
pub fn collect_managed_network_runtime_touched_interfaces(
    managed_networks: &[ManagedNetwork],
    effective_ipv6_assignments: &[IPv6Assignment],
    compiled: &ManagedNetworkRuntimeCompilation,
) -> Vec<String> {
    let mut names = Vec::with_capacity(managed_networks.len() * 4 + effective_ipv6_assignments.len() * 2);
    for network in managed_networks {
        let network = normalize_managed_network(network.clone());
        if !network.enabled {
            continue;
        }
        names.extend([network.bridge.clone(), network.uplink_interface.clone(), network.i_pv6_parent_interface.clone()]);
        if let Some(preview) = compiled.previews.get(&network.id) {
            names.extend(preview.child_interfaces.iter().cloned());
        }
    }
    for item in effective_ipv6_assignments.iter().filter(|item| item.enabled) {
        names.extend([item.parent_interface.clone(), item.target_interface.clone()]);
    }
    unique_managed_network_runtime_interface_names(&names)
}

/// Go `cloneManagedNetworkInterfaceSet`.
pub fn clone_managed_network_interface_set(src: &BTreeSet<String>) -> BTreeSet<String> {
    src.iter().filter(|name| !name.is_empty()).cloned().collect()
}

/// Go `sliceToManagedNetworkInterfaceSet`.
pub fn slice_to_managed_network_interface_set(items: &[String]) -> BTreeSet<String> {
    items.iter().map(|item| go_trim_space(item)).filter(|item| !item.is_empty()).map(str::to_string).collect()
}

/// Go `summarizeManagedRuntimeReloadInterfaces`: the first three names
/// sorted, then `+N`.
pub fn summarize_managed_runtime_reload_interfaces(src: &BTreeSet<String>) -> String {
    let mut items: Vec<String> = src.iter().map(|name| go_trim_space(name)).filter(|name| !name.is_empty()).map(str::to_string).collect();
    if items.is_empty() {
        return String::new();
    }
    items.sort();
    if items.len() > 3 {
        let extra = items.len() - 3;
        items.truncate(3);
        items.push(format!("+{extra}"));
    }
    items.join(",")
}

/// Go `filterPositiveKernelOwnerIDs`: the active explicit owners.
pub fn filter_positive_kernel_owner_ids(src: &BTreeMap<i64, bool>) -> BTreeMap<i64, bool> {
    src.iter().filter(|(id, active)| **active && **id > 0).map(|(id, _)| (*id, true)).collect()
}

/// Go `filterNonPositiveKernelOwnerIDs`: the active synthetic owners.
pub fn filter_non_positive_kernel_owner_ids(src: &BTreeMap<i64, bool>) -> BTreeMap<i64, bool> {
    src.iter().filter(|(id, active)| **active && **id <= 0).map(|(id, _)| (*id, true)).collect()
}

/// Go `buildManagedNetworkRetainedKernelDesiredByOwner`: every active rule,
/// range and explicit egress NAT owner retained in place (the managed
/// reload re-plans only the synthetic egress NATs), with the highest kernel
/// rule ID and the number of retained entries. An owner that cannot be
/// retained needs a full redistribute.
#[allow(clippy::too_many_arguments)]
pub fn build_managed_network_retained_kernel_desired_by_owner(
    rules: &[Rule],
    ranges: &[PortRange],
    explicit_egress_nats: &[EgressNAT],
    current_kernel_rules: &BTreeMap<i64, bool>,
    current_kernel_ranges: &BTreeMap<i64, bool>,
    current_explicit_kernel_egress_nats: &BTreeMap<i64, bool>,
    rule_plans: &Plans,
    range_plans: &BTreeMap<i64, RangeDataplanePlan>,
    egress_nat_plans: &Plans,
    retainer: &dyn KernelHandoffRetentionRuntime,
) -> Result<(BTreeMap<Owner, Vec<KernelCandidateRule>>, i64, i64)> {
    let mut desired_by_owner: BTreeMap<Owner, Vec<KernelCandidateRule>> = BTreeMap::new();
    let mut max_rule_id = rules.iter().map(|rule| rule.id).fold(0, i64::max);
    let rules_by_id: BTreeMap<i64, &Rule> = rules.iter().map(|rule| (rule.id, rule)).collect();
    let ranges_by_id: BTreeMap<i64, &PortRange> = ranges.iter().map(|pr| (pr.id, pr)).collect();
    let egress_nat_by_id: BTreeMap<i64, &EgressNAT> = explicit_egress_nats.iter().map(|item| (item.id, item)).collect();
    let mut retained_entries = 0i64;
    let mut append_retained_owner = |owner: Owner, items: Vec<Rule>| {
        if items.is_empty() {
            return;
        }
        for item in &items {
            max_rule_id = max_rule_id.max(item.id);
        }
        retained_entries += items.len() as i64;
        desired_by_owner.insert(owner.clone(), items.into_iter().map(|rule| KernelCandidateRule { owner: owner.clone(), rule }).collect());
    };
    let full = |what: String| anyhow!("managed network runtime reload requires full redistribute: {what}");

    for (&id, &active) in current_kernel_rules {
        if !active {
            continue;
        }
        let Some(rule) = rules_by_id.get(&id) else { return Err(full(format!("active rule owner {id} is no longer present"))) };
        if rule_plans.get(&id).map(|plan| plan.effective_engine.as_str()).unwrap_or_default() != RULE_ENGINE_KERNEL {
            return Err(full(format!("active rule owner {id} changed target engine")));
        }
        let (retained, ok) = retainer.retained_kernel_rule_candidates(rule);
        if !ok || retained.is_empty() {
            return Err(full(format!("active rule owner {id} cannot be retained in place")));
        }
        append_retained_owner(Owner { kind: WORKER_KIND_RULE.into(), id }, retained);
    }
    for (&id, &active) in current_kernel_ranges {
        if !active {
            continue;
        }
        let Some(pr) = ranges_by_id.get(&id) else { return Err(full(format!("active range owner {id} is no longer present"))) };
        if range_plans.get(&id).map(|plan| plan.effective_engine.as_str()).unwrap_or_default() != RULE_ENGINE_KERNEL {
            return Err(full(format!("active range owner {id} changed target engine")));
        }
        let (retained, ok) = retainer.retained_kernel_range_candidates(pr);
        if !ok || retained.is_empty() {
            return Err(full(format!("active range owner {id} cannot be retained in place")));
        }
        append_retained_owner(Owner { kind: WORKER_KIND_RANGE.into(), id }, retained);
    }
    for (&id, &active) in current_explicit_kernel_egress_nats {
        if !active {
            continue;
        }
        let Some(item) = egress_nat_by_id.get(&id) else { return Err(full(format!("active egress nat owner {id} is no longer present"))) };
        if egress_nat_plans.get(&id).map(|plan| plan.effective_engine.as_str()).unwrap_or_default() != RULE_ENGINE_KERNEL {
            return Err(full(format!("active egress nat owner {id} changed target engine")));
        }
        let (retained, ok) = retainer.retained_kernel_egress_nat_candidates(item);
        if !ok || retained.is_empty() {
            return Err(full(format!("active egress nat owner {id} cannot be retained in place")));
        }
        append_retained_owner(Owner { kind: WORKER_KIND_EGRESS_NAT.into(), id }, retained);
    }
    Ok((desired_by_owner, max_rule_id, retained_entries))
}

/// Go `mergeManagedNetworkReloadEgressNATPlans`: the explicit NATs' plans
/// (non-negative IDs) with the new synthetic plans.
pub fn merge_managed_network_reload_egress_nat_plans(current: &Plans, auto_plans: &Plans) -> Plans {
    let mut merged: Plans = current.iter().filter(|(id, _)| **id >= 0).map(|(id, plan)| (*id, plan.clone())).collect();
    merged.extend(auto_plans.iter().map(|(id, plan)| (*id, plan.clone())));
    merged
}

/// Go `mergeKernelCandidateGroups`.
pub fn merge_kernel_candidate_groups(
    base: &BTreeMap<Owner, Vec<KernelCandidateRule>>,
    extra: &BTreeMap<Owner, Vec<KernelCandidateRule>>,
) -> BTreeMap<Owner, Vec<KernelCandidateRule>> {
    let mut merged = base.clone();
    merged.extend(extra.iter().map(|(owner, candidates)| (owner.clone(), candidates.clone())));
    merged
}

/// Go `ownerSetFromKernelCandidates`.
pub fn owner_set_from_kernel_candidates(candidates: &[KernelCandidateRule]) -> BTreeSet<Owner> {
    candidates.iter().map(|candidate| candidate.owner.clone()).collect()
}

/// The previous kernel state [`ProcessManager::reconcile_managed_network_auto_egress_nats`]
/// starts from (Go's 13 results of `snapshotManagedNetworkKernelReloadState`).
#[derive(Debug, Clone, Default)]
pub struct ManagedNetworkKernelReloadState {
    pub rule_plans: Plans,
    pub range_plans: BTreeMap<i64, RangeDataplanePlan>,
    pub egress_nat_plans: Plans,
    pub kernel_rules: BTreeMap<i64, bool>,
    pub kernel_ranges: BTreeMap<i64, bool>,
    pub kernel_egress_nats: BTreeMap<i64, bool>,
    pub rule_stats: BTreeMap<i64, RuleStatsReport>,
    pub range_stats: BTreeMap<i64, RangeStatsReport>,
    pub egress_nat_stats: BTreeMap<i64, EgressNATStatsReport>,
    pub kernel_flow_owners: BTreeMap<u32, Owner>,
    pub kernel_stats_snapshot: KernelRuleStatsSnapshot,
    pub kernel_stats_at: GoTime,
    pub kernel_stats_snapshot_at: GoTime,
}

/// What [`build_applied_kernel_owner_state`] derives (Go's 7 results).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AppliedKernelOwnerState {
    pub rule_engines: BTreeMap<i64, String>,
    pub range_engines: BTreeMap<i64, String>,
    pub egress_nat_engines: BTreeMap<i64, String>,
    pub rules: BTreeMap<i64, bool>,
    pub ranges: BTreeMap<i64, bool>,
    pub egress_nats: BTreeMap<i64, bool>,
    pub flow_owners: BTreeMap<u32, Owner>,
}

/// Go `buildAppliedKernelOwnerState`: the owners (and their engines) whose
/// candidates the kernel took, and the owner of each kernel rule ID.
pub fn build_applied_kernel_owner_state(final_active_candidates: &[KernelCandidateRule], kernel_assignments: &BTreeMap<i64, String>) -> AppliedKernelOwnerState {
    let mut out = AppliedKernelOwnerState::default();
    for candidate in final_active_candidates {
        if candidate.rule.id <= 0 || candidate.rule.id > u32::MAX as i64 {
            continue;
        }
        let Some(engine) = kernel_assignments.get(&candidate.rule.id).filter(|engine| !engine.is_empty()) else { continue };
        out.flow_owners.insert(candidate.rule.id as u32, candidate.owner.clone());
        let owner_id = candidate.owner.id;
        let (applied, engines) = match candidate.owner.kind.as_str() {
            WORKER_KIND_RULE => (&mut out.rules, &mut out.rule_engines),
            WORKER_KIND_RANGE => (&mut out.ranges, &mut out.range_engines),
            WORKER_KIND_EGRESS_NAT => (&mut out.egress_nats, &mut out.egress_nat_engines),
            _ => continue,
        };
        applied.insert(owner_id, true);
        let merged = merge_kernel_engine_name(engines.get(&owner_id).map(String::as_str).unwrap_or_default(), engine);
        engines.insert(owner_id, merged);
    }
    out
}

/// The source of the reload that tries again after one that left issues.
const RELOAD_SOURCE_RETRY: &str = "retry";

/// Go `normalizeManagedNetworkRuntimeReloadSource`: "" is "manual".
pub fn normalize_managed_network_runtime_reload_source(source: &str) -> String {
    let source = go_trim_space(source);
    if source.is_empty() {
        "manual".into()
    } else {
        source.to_string()
    }
}

/// Go `managedNetworkRuntimeReloadSourceLabel`.
pub fn managed_network_runtime_reload_source_label(source: &str) -> String {
    let source = normalize_managed_network_runtime_reload_source(source);
    match source.as_str() {
        "link_change" => "link change".into(),
        "addr_change" => "address change".into(),
        "drift_check" => "state drift".into(),
        "manual" => "manual request".into(),
        _ => source.replace('_', " "),
    }
}

/// Go `managedNetworkRuntimeReloadPostApplySuppressFor`: link-change
/// reloads keep their interfaces suppressed for a while after the apply.
pub fn managed_network_runtime_reload_post_apply_suppress_for(source: &str) -> GoDuration {
    if normalize_managed_network_runtime_reload_source(source) == "link_change" {
        MANAGED_NETWORK_LINK_CHANGE_SUPPRESS_FOR
    } else {
        GoDuration(0)
    }
}

/// Go `managedNetworkRuntimeReloadSourceHonorsSuppression`.
pub fn managed_network_runtime_reload_source_honors_suppression(source: &str) -> bool {
    matches!(normalize_managed_network_runtime_reload_source(source).as_str(), "link_change" | "addr_change")
}

/// Go `uniqueManagedNetworkRuntimeInterfaceNames`: trimmed, non-empty,
/// first occurrence kept.
pub fn unique_managed_network_runtime_interface_names(names: &[String]) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(names.len());
    for name in names {
        let name = go_trim_space(name);
        if !name.is_empty() && seen.insert(name.to_string()) {
            out.push(name.to_string());
        }
    }
    out
}

/// Go `managedNetworkRuntimeInterfaceNamesFromSet`.
pub fn managed_network_runtime_interface_names_from_set(items: &BTreeSet<String>) -> Vec<String> {
    unique_managed_network_runtime_interface_names(&items.iter().cloned().collect::<Vec<_>>())
}

/// Items of other groups' files this module uses.
pub mod pending {
    /// api_managed_networks.go `repairManagedNetworkHostStateForProcessManager`.
    pub use crate::api::managed_networks::repair_managed_network_host_state_for_process_manager;
}

#[cfg(test)]
mod tests;
