//! Port of egress_nat_test.go and egress_nat_subset_test.go: the parts that
//! test egress_nat.go, with procmgr.go's status and readiness checks
//! (egressNATRuntimeStatus, isReady; TestBuildEgressNATStatusReportsKernelOnlyError
//! is in procmgr_status/tests.rs). Their checks of api_validation.go
//! (normalizeAndValidateEgressNAT, validateProjectedEgressNATs: 3d-2)
//! and plugin_egress_nat_plan.go (3c-10, with
//! TestEgressNATSubsetsEffectivePlanRefreshesPluginDefaultAfterChildDeletion)
//! move with those files.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use anyhow::Result;
use veer_gocompat::json::GoSlice;

use super::*;
use crate::dataplane::{new_rule_dataplane_planner_with_addrs, HostInterfaceAddrs};
use crate::db::test_support::open_test_db;
use crate::db::{db_add_egress_nat, db_get_egress_nat, db_update_egress_nat};
use crate::kernel_rule_id::stabilize_kernel_candidate_rule_ids;
use crate::kernel_runtime::{empty_kernel_rule_stats_snapshot, KernelRuleApplyResults, KernelRuleRuntime, KernelRuleStatsSnapshot, KernelRuleSupportRuntime};
use crate::managed_network_runtime::compile_managed_network_runtime;
use crate::model::ManagedNetwork;
use crate::procmgr_kernel_retry_partial::build_egress_nat_desired_candidate_shapes;

/// Go `stubKernelSupportRuntime` (dataplane_runtime_support_test.go), with
/// the failing exit of `egressNATSubsetFailedExitRuntime` as an option.
struct StubKernelSupportRuntime {
    available: bool,
    supported: bool,
    support_text: String,
    failed_exit: Option<&'static str>,
}

impl KernelRuleRuntime for StubKernelSupportRuntime {
    fn available(&self) -> (bool, String) {
        (self.available, String::new())
    }
    fn reconcile(&self, _rules: &[Rule]) -> Result<KernelRuleApplyResults> {
        Ok(BTreeMap::new())
    }
    fn snapshot_stats(&self) -> Result<KernelRuleStatsSnapshot> {
        Ok(empty_kernel_rule_stats_snapshot())
    }
    fn maintain(&self) -> Result<()> {
        Ok(())
    }
    fn snapshot_assignments(&self) -> BTreeMap<i64, String> {
        BTreeMap::new()
    }
    fn close(&self) -> Result<()> {
        Ok(())
    }
    fn as_rule_support(&self) -> Option<&dyn KernelRuleSupportRuntime> {
        Some(self)
    }
}

impl KernelRuleSupportRuntime for StubKernelSupportRuntime {
    fn supports_rule(&self, rule: &Rule) -> (bool, String) {
        if let Some(exit) = self.failed_exit {
            if rule.out_interface == exit {
                return (false, "selected exit is unavailable".into());
            }
            return (true, String::new());
        }
        (self.supported, self.support_text.clone())
    }
}

fn planner_with(available: bool, supported: bool, support_text: &str, failed_exit: Option<&'static str>) -> RuleDataplanePlanner {
    let rt: Arc<dyn KernelRuleRuntime> = Arc::new(StubKernelSupportRuntime { available, supported, support_text: support_text.into(), failed_exit });
    new_rule_dataplane_planner_with_addrs(Some(rt), RULE_ENGINE_KERNEL, HostInterfaceAddrs::new(), String::new())
}

fn planner() -> RuleDataplanePlanner {
    planner_with(true, true, "", None)
}

fn iface(name: &str, parent: &str, kind: &str) -> InterfaceInfo {
    InterfaceInfo { name: name.into(), parent: parent.into(), kind: kind.into(), ..Default::default() }
}

fn with_addrs(mut info: InterfaceInfo, addrs: &[&str]) -> InterfaceInfo {
    info.addrs = GoSlice::from_vec(addrs.iter().map(|s| s.to_string()).collect());
    info
}

fn with_networks(mut info: InterfaceInfo, nets: &[&str]) -> InterfaceInfo {
    info.i_pv4_networks = GoSlice::from_vec(nets.iter().map(|s| s.to_string()).collect());
    info
}

/// Sets the inventory hook for the guard's lifetime (Go's
/// `loadInterfaceInfosForEgressNATTests` with its deferred reset).
struct InventoryHook(#[allow(dead_code)] MutexGuard<'static, ()>);

impl InventoryHook {
    fn set(infos: Vec<InterfaceInfo>) -> InventoryHook {
        let guard = egress_nat_test_hook_guard();
        set_load_interface_infos_for_egress_nat_tests(Some(Arc::new(move || Ok(infos.clone()))));
        InventoryHook(guard)
    }
}

impl Drop for InventoryHook {
    fn drop(&mut self) {
        set_load_interface_infos_for_egress_nat_tests(None);
    }
}

fn snapshot(infos: Vec<InterfaceInfo>) -> EgressNATInterfaceSnapshot {
    new_egress_nat_interface_snapshot(infos, None)
}

fn names(targets: &[InterfaceInfo]) -> Vec<&str> {
    targets.iter().map(|t| t.name.as_str()).collect()
}

// TestNormalizeEgressNATProtocolCanonicalizesCombinations.
#[test]
fn normalize_egress_nat_protocol_canonicalizes_combinations() {
    for (input, want) in [("", "tcp+udp"), ("icmp", "icmp"), (" udp + tcp ", "tcp+udp"), ("icmp,tcp", "tcp+icmp"), ("udp/tcp/icmp", "tcp+udp+icmp"), ("tcp|udp|tcp", "tcp+udp")] {
        assert_eq!(normalize_egress_nat_protocol(input), want, "normalizeEgressNATProtocol({input:?})");
    }
    assert_eq!(normalize_egress_nat_protocol(" GRE "), "gre");
    assert_eq!(protocol_mask_from_string("tcp+gre"), 0);
    assert!(!is_valid_egress_nat_protocol("+"));
    assert_eq!(normalize_egress_nat_type(" Full_Cone "), EGRESS_NAT_TYPE_FULL_CONE);
    assert!(!is_valid_egress_nat_type("port_restricted"));
    assert_eq!(normalize_egress_nat_redirect_mode(" VTAP "), EGRESS_NAT_REDIRECT_MODE_PREPARED_L2);
    assert_eq!(normalize_egress_nat_redirect_mode("auto"), "");
    assert!(!is_valid_egress_nat_redirect_mode("other"));
}

// TestResolveEgressNATTargetInterfacesParentScopeIncludesPhysicalLANAndFiltersUplink.
#[test]
fn resolve_targets_parent_scope_includes_physical_lan_and_filters_uplink() {
    let item = EgressNAT { parent_interface: "vmbr0".into(), out_interface: "eno1".into(), ..Default::default() };
    let targets = resolve_egress_nat_target_interfaces(
        &item,
        &[
            iface("vmbr0", "", "bridge"),
            iface("eno1", "vmbr0", "device"),
            iface("eth0", "vmbr0", "device"),
            iface("tap100i0", "vmbr0", "tuntap"),
            iface("fwln100i0", "vmbr0", "veth"),
        ],
    )
    .unwrap();
    assert_eq!(names(&targets), ["eth0", "fwln100i0", "tap100i0"]);
}

// TestResolveEgressNATTargetInterfacesSingleTargetParentReturnsSelf.
#[test]
fn resolve_targets_single_target_parent_returns_self() {
    let item = EgressNAT { parent_interface: "tap100i0".into(), out_interface: "vmbr0".into(), ..Default::default() };
    let targets = resolve_egress_nat_target_interfaces(&item, &[iface("vmbr0", "", "bridge"), iface("tap100i0", "vmbr0", "tuntap")]).unwrap();
    assert_eq!(names(&targets), ["tap100i0"]);
}

// TestResolveEgressNATTargetInterfacesStandalonePhysicalReturnsSelf.
#[test]
fn resolve_targets_standalone_physical_returns_self() {
    let item = EgressNAT { parent_interface: "enp1s0".into(), out_interface: "eno1".into(), ..Default::default() };
    let targets = resolve_egress_nat_target_interfaces(&item, &[iface("enp1s0", "", "device"), iface("eno1", "", "device")]).unwrap();
    assert_eq!(names(&targets), ["enp1s0"]);
}

#[test]
fn resolve_targets_reports_go_errors() {
    let infos = [iface("vmbr0", "", "bridge"), iface("vmbr1", "", "bridge"), iface("tap100i0", "vmbr0", "tuntap")];
    let check = |item: EgressNAT, want: &str| {
        let err = resolve_egress_nat_target_interfaces(&item, &infos).unwrap_err();
        assert_eq!(format!("{err:#}"), want);
    };
    check(EgressNAT::default(), "parent_interface is required");
    check(EgressNAT { parent_interface: "vmbr9".into(), ..Default::default() }, "parent_interface does not exist on this host");
    check(EgressNAT { parent_interface: "vmbr0".into(), child_interface: "tap9".into(), ..Default::default() }, "child_interface does not exist on this host");
    check(
        EgressNAT { parent_interface: "vmbr1".into(), child_interface: "tap100i0".into(), ..Default::default() },
        "child_interface is not attached to the selected parent_interface",
    );
    let err = resolve_egress_nat_target_interfaces(&EgressNAT { parent_interface: "vmbr1".into(), ..Default::default() }, &infos).unwrap_err();
    assert!(err.downcast_ref::<EgressNATNoChildInterfaces>().is_some());
    assert_eq!(format!("{err:#}"), "parent_interface has no eligible child interfaces for egress nat takeover");
}

// TestCollectDynamicEgressNATParents (with an empty inventory: Go read
// the test host's).
#[test]
fn collect_dynamic_egress_nat_parents_skips_disabled() {
    let _hook = InventoryHook::set(Vec::new());
    let got = collect_dynamic_egress_nat_parents(&[
        EgressNAT { id: 1, parent_interface: " vmbr0 ".into(), enabled: true, ..Default::default() },
        EgressNAT { id: 2, parent_interface: "vmbr0".into(), child_interface: "tap100i0".into(), enabled: true, ..Default::default() },
        EgressNAT { id: 3, parent_interface: "vmbr1".into(), enabled: false, ..Default::default() },
        EgressNAT { id: 4, parent_interface: "vmbr2".into(), enabled: true, ..Default::default() },
    ]);
    assert_eq!(got, BTreeSet::from(["vmbr0".to_string(), "vmbr2".to_string()]));
}

// TestCollectDynamicEgressNATParentsIncludesNormalizedSingleTargetParent.
#[test]
fn collect_dynamic_egress_nat_parents_includes_normalized_single_target_parent() {
    let _hook = InventoryHook::set(vec![iface("vmbr0", "", "bridge"), iface("vmbr1", "", "bridge"), iface("tap100i0", "vmbr1", "tuntap")]);
    let got = collect_dynamic_egress_nat_parents(&[
        EgressNAT { id: 1, parent_interface: "vmbr0".into(), enabled: true, ..Default::default() },
        EgressNAT { id: 2, parent_interface: "tap100i0".into(), enabled: true, ..Default::default() },
    ]);
    assert_eq!(got, BTreeSet::from(["vmbr0".to_string(), "vmbr1".to_string()]));
}

// TestUnavailableEgressNATRetainsDropSelectors.
#[test]
fn unavailable_egress_nat_retains_drop_selectors() {
    for mode in ["", EGRESS_NAT_REDIRECT_MODE_PREPARED_L2] {
        let failing = planner_with(true, false, "outbound source IP is not assigned to the selected outbound interface", None);
        let snapshot = snapshot(vec![iface("br-lan", "", "bridge"), iface("port0", "br-lan", "veth")]);
        let mut item = EgressNAT {
            id: 7,
            parent_interface: "br-lan".into(),
            child_interface: "port0".into(),
            out_interface: "veervpn1".into(),
            out_source_ip: "10.78.1.1".into(),
            protocol: "tcp+udp+icmp".into(),
            redirect_mode: mode.into(),
            enabled: true,
            ..Default::default()
        };
        let _db;
        if mode.is_empty() {
            // Ordinary API-created NATs are reloaded from storage without any
            // plugin-only redirect metadata. They must be protected as well.
            _db = open_test_db();
            let id = db_add_egress_nat(&*_db, &item).unwrap();
            item = db_get_egress_nat(&*_db, id).unwrap();
        }
        let mut next_id = 1;
        let (candidates, plans) = build_egress_nat_kernel_candidates_with_snapshot(&[item.clone()], &failing, 0, 0, &mut next_id, &snapshot);
        let plan = &plans[&item.id];
        assert!(candidates.len() == 3 && !plan.kernel_eligible && !plan.fallback_reason.is_empty(), "mode={mode:?} candidates={candidates:?} plan={plan:?}");
        for candidate in &candidates {
            assert!(candidate.rule.kernel_unavailable && candidate.rule.in_interface == "port0", "missing scoped drop selector: {candidate:?}");
        }
        let (restored, restored_plans) = build_egress_nat_kernel_candidates_with_snapshot(&[item.clone()], &planner(), 0, 0, &mut next_id, &snapshot);
        assert!(restored.len() == 3 && restored_plans[&item.id].kernel_eligible, "restored exit {restored:?}");
        let pm = crate::procmgr::ProcessManager::bare();
        {
            let mut st = pm.state.lock();
            st.kernel.kernel_egress_nats.insert(item.id, true);
            st.plans.egress_nat_plans = plans.clone();
        }
        assert_eq!(pm.egress_nat_runtime_status(item.id, true), "error", "guarded WAN status");
        assert!(restored.iter().all(|c| !c.rule.kernel_unavailable), "restored exit retained a drop selector");
        item.enabled = false;
        let (candidates, _) = build_egress_nat_kernel_candidates_with_snapshot(&[item.clone()], &planner(), 0, 0, &mut next_id, &snapshot);
        assert!(candidates.is_empty(), "disabled NAT retained a drop selector");
    }
}

// TestBuildEgressNATKernelCandidates.
#[test]
fn build_egress_nat_kernel_candidates_expand_protocols() {
    let _hook = InventoryHook::set(vec![
        iface("vmbr0", "", "bridge"),
        iface("tap100i0", "vmbr0", "tuntap"),
        with_addrs(iface("eno1", "vmbr0", "device"), &["198.51.100.10"]),
        with_addrs(iface("lo", "", "device"), &["127.0.0.1"]),
        with_addrs(iface("vmbr1", "", "bridge"), &["10.0.0.1"]),
    ]);
    let mut next_id = 2;
    let item = EgressNAT {
        id: 7,
        parent_interface: "vmbr0".into(),
        out_interface: "eno1".into(),
        out_source_ip: "198.51.100.10".into(),
        protocol: "tcp+udp+icmp".into(),
        redirect_mode: "vtap".into(),
        enabled: true,
        ..Default::default()
    };
    let (candidates, plans) = build_egress_nat_kernel_candidates(&[item], &planner(), 0, 0, &mut next_id);
    assert_eq!(plans[&7].effective_engine, RULE_ENGINE_KERNEL);
    assert!(plans[&7].kernel_eligible);
    assert_eq!(candidates.len(), 3);
    let mut protocols = BTreeSet::new();
    for candidate in &candidates {
        assert_eq!(candidate.owner.kind, WORKER_KIND_EGRESS_NAT);
        assert!(is_kernel_egress_nat_rule(&candidate.rule), "unexpected candidate mode for {:?}", candidate.rule);
        assert_eq!(candidate.rule.kernel_nat_type, EGRESS_NAT_TYPE_SYMMETRIC);
        assert_eq!(candidate.rule.kernel_redirect_mode, EGRESS_NAT_REDIRECT_MODE_PREPARED_L2);
        assert_eq!((candidate.rule.kernel_log_kind.as_str(), candidate.rule.kernel_log_owner_id), (WORKER_KIND_EGRESS_NAT, 7));
        protocols.insert(candidate.rule.protocol.clone());
    }
    assert_eq!(protocols.len(), 3);
    assert_eq!(next_id, 5);
}

// TestBuildEgressNATKernelCandidatesSingleProtocol.
#[test]
fn build_egress_nat_kernel_candidates_single_protocol() {
    let _hook = InventoryHook::set(vec![
        iface("vmbr0", "", "bridge"),
        iface("tap100i0", "vmbr0", "tuntap"),
        with_addrs(iface("eno1", "vmbr0", "device"), &["198.51.100.10"]),
        with_addrs(iface("vmbr1", "", "bridge"), &["10.0.0.1"]),
    ]);
    let mut next_id = 2;
    let item = EgressNAT {
        id: 7,
        parent_interface: "vmbr0".into(),
        out_interface: "eno1".into(),
        out_source_ip: "198.51.100.10".into(),
        protocol: "icmp".into(),
        enabled: true,
        ..Default::default()
    };
    let (candidates, plans) = build_egress_nat_kernel_candidates(&[item], &planner(), 0, 0, &mut next_id);
    assert_eq!(plans[&7].effective_engine, RULE_ENGINE_KERNEL);
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].rule.protocol, "icmp");
}

#[test]
fn candidates_fall_back_when_the_rules_map_is_full() {
    let snapshot = snapshot(vec![iface("vmbr0", "", "bridge"), iface("tap100i0", "vmbr0", "tuntap"), iface("tap101i0", "vmbr0", "tuntap")]);
    let item = EgressNAT { id: 3, parent_interface: "vmbr0".into(), out_interface: "eno1".into(), protocol: "tcp+udp".into(), enabled: true, ..Default::default() };
    let mut next_id = 1;
    let (candidates, plans) = build_egress_nat_kernel_candidates_with_snapshot(&[item], &planner(), 3, 0, &mut next_id, &snapshot);
    assert!(candidates.is_empty());
    assert_eq!(plans[&3].effective_engine, RULE_ENGINE_USERSPACE);
    assert_eq!(plans[&3].fallback_reason, kernel_rules_capacity_reason(3, 4));
    let mut exhausted = u32::MAX as i64 + 1;
    let (_, plans) = build_egress_nat_kernel_candidates_with_snapshot(
        &[EgressNAT { id: 3, parent_interface: "tap100i0".into(), protocol: "tcp".into(), enabled: true, ..Default::default() }],
        &planner(),
        0,
        0,
        &mut exhausted,
        &snapshot,
    );
    assert_eq!(plans[&3].fallback_reason, "kernel dataplane synthetic rule ids exhausted uint32 range");
}

// TestBuildKernelEgressNATLocalIPv4Set.
#[test]
fn build_kernel_egress_nat_local_ipv4_set() {
    let _hook = InventoryHook::set(vec![
        with_addrs(iface("lo", "", "device"), &["127.0.0.1", "::1"]),
        with_addrs(iface("vmbr0", "", "bridge"), &["10.0.0.254"]),
        with_addrs(iface("vmbr1", "", "bridge"), &["10.0.0.254", "198.51.100.10"]),
    ]);
    let inv = build_kernel_egress_nat_local_inventory(&[Rule { id: 1, protocol: "tcp".into(), kernel_mode: KERNEL_MODE_EGRESS_NAT.into(), ..Default::default() }]).unwrap();
    assert_eq!(inv.addrs.len(), 2);
    assert!(inv.addrs.contains_key(&parse_egress_nat_ipv4_uint32("10.0.0.254").unwrap()));
    assert!(inv.addrs.contains_key(&parse_egress_nat_ipv4_uint32("198.51.100.10").unwrap()));
}

// TestBuildKernelEgressNATLocalInventoryNetworks.
#[test]
fn build_kernel_egress_nat_local_inventory_networks() {
    let infos = vec![
        with_networks(iface("lo", "", ""), &["127.0.0.0/8"]),
        // The uplink is a bridge port; the bridge holds the address.
        iface("eno1", "vmbr0", ""),
        with_networks(iface("vmbr0", "", "bridge"), &["203.0.113.0/24", "10.20.0.0/24"]),
        with_networks(iface("vmbr1", "", "bridge"), &["192.168.100.0/24"]),
        with_networks(iface("vmbr2", "", "bridge"), &["192.168.101.0/24", "10.0.0.0/8"]),
        with_networks(iface("veervpn1", "", "dummy"), &["10.78.1.1/32"]),
        with_networks(iface("wg0", "", ""), &["10.77.0.0/24"]),
        // The same network on a LAN and on an uplink stays translated.
        with_networks(iface("vmbr3", "", "bridge"), &["10.77.0.0/24", "not-a-prefix"]),
    ];
    let rule = |id: i64, protocol: &str, out: &str, mode: &str| Rule { id, protocol: protocol.into(), out_interface: out.into(), kernel_mode: mode.into(), ..Default::default() };
    let rules = vec![
        rule(1, "tcp", "eno1", KERNEL_MODE_EGRESS_NAT),
        rule(2, "udp", "veervpn1", KERNEL_MODE_EGRESS_NAT),
        rule(3, "tcp", "wg0", KERNEL_MODE_EGRESS_NAT),
        // Ordinary forwarding rules do not make an uplink.
        rule(4, "tcp", "vmbr1", ""),
    ];
    let inv = build_kernel_egress_nat_local_inventory_with_snapshot(&rules, &snapshot(infos.clone())).unwrap();
    let want: BTreeMap<String, bool> = [
        ("203.0.113.0/24", false),
        ("10.20.0.0/24", false),
        ("192.168.100.0/24", true),
        ("192.168.101.0/24", true),
        ("10.0.0.0/8", true),
        ("10.77.0.0/24", false),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v))
    .collect();
    let got: BTreeMap<String, bool> = inv.networks.iter().map(|(p, routed)| (p.to_string(), *routed)).collect();
    assert_eq!(got, want);
    let none = build_kernel_egress_nat_local_inventory_with_snapshot(&rules[3..], &snapshot(infos)).unwrap();
    assert!(none.empty(), "without egress NAT = {none:?}; want empty");
    let failed = new_egress_nat_interface_snapshot(Vec::new(), Some(Arc::new(anyhow::anyhow!("dump interrupted"))));
    assert_eq!(format!("{:#}", build_kernel_egress_nat_local_inventory_with_snapshot(&rules, &failed).unwrap_err()), "dump interrupted");
}

// TestParseEgressNATIPv4Uint32UsesBPFScalarOrder.
#[test]
fn parse_egress_nat_ipv4_uint32_uses_bpf_scalar_order() {
    let want = ipv4_bytes_to_uint32(veer_sys::goip::parse_ip("198.51.100.10").as_ref());
    assert_eq!(parse_egress_nat_ipv4_uint32("198.51.100.10").unwrap(), want);
    assert_eq!(format!("{:#}", parse_egress_nat_ipv4_uint32("2001:db8::1").unwrap_err()), "invalid IPv4 address");
}

// TestEgressNATProtocolPersistsInDB.
#[test]
fn egress_nat_protocol_persists_in_db() {
    let db = open_test_db();
    let item = EgressNAT {
        parent_interface: "vmbr0".into(),
        child_interface: "tap100i0".into(),
        out_interface: "eno1".into(),
        out_source_ip: "198.51.100.10".into(),
        protocol: "udp+icmp".into(),
        enabled: true,
        ..Default::default()
    };
    let id = db_add_egress_nat(&*db, &item).unwrap();
    let mut got = db_get_egress_nat(&*db, id).unwrap();
    assert_eq!(got.protocol, "udp+icmp");
    got.protocol = "tcp+udp+icmp".into();
    db_update_egress_nat(&*db, &got).unwrap();
    assert_eq!(db_get_egress_nat(&*db, id).unwrap().protocol, "tcp+udp+icmp");
}

// TestEgressNATNATTypePersistsInDB.
#[test]
fn egress_nat_nat_type_persists_in_db() {
    let db = open_test_db();
    let item = EgressNAT {
        parent_interface: "vmbr0".into(),
        child_interface: "tap100i0".into(),
        out_interface: "eno1".into(),
        out_source_ip: "198.51.100.10".into(),
        protocol: "tcp+udp".into(),
        nat_type: EGRESS_NAT_TYPE_FULL_CONE.into(),
        enabled: true,
        ..Default::default()
    };
    let id = db_add_egress_nat(&*db, &item).unwrap();
    let mut got = db_get_egress_nat(&*db, id).unwrap();
    assert_eq!(got.nat_type, EGRESS_NAT_TYPE_FULL_CONE);
    got.nat_type = EGRESS_NAT_TYPE_SYMMETRIC.into();
    db_update_egress_nat(&*db, &got).unwrap();
    assert_eq!(db_get_egress_nat(&*db, id).unwrap().nat_type, EGRESS_NAT_TYPE_SYMMETRIC);
}

// TestEnabledEgressNATIDsExcludesDisabledItems.
#[test]
fn enabled_egress_nat_ids_excludes_disabled_items() {
    let ids = enabled_egress_nat_ids(&[
        EgressNAT { id: 1, enabled: true, ..Default::default() },
        EgressNAT { id: 2, enabled: false, ..Default::default() },
        EgressNAT { id: 3, enabled: true, ..Default::default() },
    ]);
    assert_eq!(ids, BTreeMap::from([(1, true), (3, true)]));
}

// TestEgressNATWithoutChildInterfacesIsIdleAndReady.
#[test]
fn egress_nat_without_child_interfaces_is_idle() {
    let item = EgressNAT { id: 9, parent_interface: "vmbr1".into(), out_interface: "vmbr0".into(), protocol: "tcp+udp+icmp".into(), enabled: true, ..Default::default() };
    let mut next_id = 1;
    let (candidates, plans) =
        build_egress_nat_kernel_candidates_with_snapshot(&[item.clone()], &planner(), 0, 0, &mut next_id, &snapshot(vec![iface("vmbr1", "", "bridge"), iface("vmbr0", "", "bridge")]));
    let plan = &plans[&item.id];
    assert!(candidates.is_empty());
    assert_eq!(
        (plan.effective_engine.as_str(), plan.kernel_eligible, plan.kernel_reason.as_str(), plan.fallback_reason.as_str()),
        (RULE_ENGINE_KERNEL, true, EGRESS_NAT_WAITING_FOR_CHILDREN_REASON, "")
    );
    assert!(crate::procmgr_status::egress_nat_plan_is_waiting_for_children(plan));
    let pm = crate::procmgr::ProcessManager::bare();
    {
        let mut st = pm.state.lock();
        st.reconcile.ready = true;
        st.plans.enabled_egress_nats.insert(item.id, true);
        st.plans.egress_nat_plans.insert(item.id, plan.clone());
    }
    assert!(pm.readiness_reconcile_snapshot().0, "an egress NAT waiting for child interfaces keeps the daemon unready");
    assert_eq!(pm.egress_nat_runtime_status(item.id, true), "idle");
    // Once a guest's tap joins the bridge the NAT has work.
    let (candidates, plans) = build_egress_nat_kernel_candidates_with_snapshot(
        &[item.clone()],
        &planner(),
        0,
        0,
        &mut next_id,
        &snapshot(vec![iface("vmbr1", "", "bridge"), iface("vmbr0", "", "bridge"), iface("tap101i0", "vmbr1", "tun")]),
    );
    assert_eq!(candidates.len(), 3);
    assert_eq!(plans[&item.id].kernel_reason, "");
    assert!(!crate::procmgr_status::egress_nat_plan_has_nothing_to_apply(&plans[&item.id]));
    // Readiness waits for its kernel entries again.
    pm.state.lock().plans.egress_nat_plans.insert(item.id, plans[&item.id].clone());
    assert!(!pm.readiness_reconcile_snapshot().0, "ready before the NAT's kernel entries are applied");
}

// ---- egress_nat_subset_test.go ----

/// Go `egressNATSubsetFixture`.
fn subset_fixture() -> (Vec<EgressNAT>, EgressNATInterfaceSnapshot) {
    let nat = |id: i64, child: &str, out: &str, protocol: &str| EgressNAT {
        id,
        parent_interface: "vmbr0".into(),
        child_interface: child.into(),
        out_interface: out.into(),
        protocol: protocol.into(),
        nat_type: EGRESS_NAT_TYPE_SYMMETRIC.into(),
        enabled: true,
        ..Default::default()
    };
    (
        vec![nat(1, "", "wan0", "tcp+udp+icmp"), nat(2, "tap100", "wg0", "tcp")],
        snapshot(vec![
            iface("vmbr0", "", "bridge"),
            iface("tap100", "vmbr0", "tuntap"),
            iface("tap101", "vmbr0", "tuntap"),
            iface("wan0", "", "device"),
            iface("wg0", "", "wireguard"),
        ]),
    )
}

/// Go `buildEgressNATSubsetTestCandidates`.
fn subset_candidates(items: &[EgressNAT], snapshot: &EgressNATInterfaceSnapshot) -> (Vec<KernelCandidateRule>, BTreeMap<i64, RuleDataplanePlan>) {
    let mut next_id = 1;
    build_egress_nat_kernel_candidates_with_snapshot(items, &planner(), 0, 0, &mut next_id, snapshot)
}

/// Go `egressNATSubsetCandidateOwners`.
fn subset_owners(candidates: &[KernelCandidateRule]) -> BTreeMap<String, i64> {
    let mut out = BTreeMap::new();
    for candidate in candidates {
        let key = format!("{}/{}", candidate.rule.in_interface, candidate.rule.protocol);
        if let Some(previous) = out.insert(key.clone(), candidate.owner.id) {
            panic!("duplicate effective target {key}: owners {previous} and {}", candidate.owner.id);
        }
    }
    out
}

fn owners(pairs: &[(&str, i64)]) -> BTreeMap<String, i64> {
    pairs.iter().map(|(k, v)| (k.to_string(), *v)).collect()
}

// TestEgressNATSubsetsSelectOneExitPerInterfaceAndProtocol.
#[test]
fn subsets_select_one_exit_per_interface_and_protocol() {
    let (mut items, snapshot) = subset_fixture();
    let want = owners(&[("tap100/tcp", 2), ("tap100/udp", 1), ("tap100/icmp", 1), ("tap101/tcp", 1), ("tap101/udp", 1), ("tap101/icmp", 1)]);
    for reversed in [false, true] {
        if reversed {
            items.swap(0, 1);
        }
        let (candidates, plans) = subset_candidates(&items, &snapshot);
        assert_eq!(subset_owners(&candidates), want, "reversed={reversed}");
        for candidate in &candidates {
            let want_exit = if candidate.owner.id == 2 { "wg0" } else { "wan0" };
            assert_eq!(candidate.rule.out_interface, want_exit, "{:?}", candidate.rule);
        }
        for id in [1, 2] {
            assert!(plans[&id].effective_engine == RULE_ENGINE_KERNEL && plans[&id].fallback_reason.is_empty(), "owner {id} plan = {:?}", plans[&id]);
        }
    }
}

// TestEgressNATSubsetsRestoreInheritanceAndIncludeNewChildren.
#[test]
fn subsets_restore_inheritance_and_include_new_children() {
    for remove in [false, true] {
        let (mut items, snapshot) = subset_fixture();
        if remove {
            items.truncate(1);
        } else {
            items[1].enabled = false;
        }
        let mut infos = snapshot.infos.clone();
        infos.push(iface("tap102", "vmbr0", "tuntap"));
        let (candidates, _) = subset_candidates(&items, &new_egress_nat_interface_snapshot(infos, None));
        let owners = subset_owners(&candidates);
        assert_eq!(owners.len(), 9, "remove={remove} owners = {owners:?}");
        assert!(owners.values().all(|id| *id == 1), "remove={remove} owners = {owners:?}");
    }
}

// TestEgressNATSubsetsReserveMissingChildAndNeverTakeOverAnotherBridge.
#[test]
fn subsets_reserve_missing_child_and_never_take_over_another_bridge() {
    let (mut items, snapshot) = subset_fixture();
    items[1].protocol = "tcp+udp+icmp".into();
    // A configured child on a different bridge is unavailable. It must not
    // suppress that bridge's default just because it has the same name.
    items[1].parent_interface = "vmbr1".into();
    let (candidates, plans) = subset_candidates(&items, &snapshot);
    assert!(candidates.len() == 6 && !plans[&2].fallback_reason.is_empty(), "reparented child: {candidates:?} {plans:?}");
    items[1].parent_interface = "vmbr0".into();
    let reduced = new_egress_nat_interface_snapshot(vec![snapshot.infos[0].clone(), snapshot.infos[2].clone(), snapshot.infos[3].clone()], None);
    let (candidates, plans) = subset_candidates(&items, &reduced);
    assert!(candidates.len() == 3 && !plans[&2].fallback_reason.is_empty(), "missing child: {candidates:?} {plans:?}");
    for candidate in &candidates {
        assert!(candidate.rule.in_interface == "tap101" && candidate.owner.id == 1, "unrelated child lost default: {candidate:?}");
    }
}

// TestEgressNATSubsetsDoNotFallBackWhenSelectedExitFails.
#[test]
fn subsets_do_not_fall_back_when_selected_exit_fails() {
    let (items, snapshot) = subset_fixture();
    let planner = planner_with(true, false, "", Some("wg0"));
    let mut next_id = 1;
    let (candidates, plans) = build_egress_nat_kernel_candidates_with_snapshot(&items, &planner, 0, 0, &mut next_id, &snapshot);
    let owners = subset_owners(&candidates);
    assert!(owners["tap100/tcp"] == 2 && owners.len() == 6 && !plans[&2].fallback_reason.is_empty(), "failed exit fell back: {owners:?} {plans:?}");
    for candidate in &candidates {
        assert_eq!(candidate.rule.kernel_unavailable, candidate.owner.id == 2, "only the failed exit must be guarded: {candidate:?}");
    }
}

// TestEgressNATSubsetsSurviveOwnerFilteringAndRejectStaleRetention.
#[test]
fn subsets_survive_owner_filtering_and_reject_stale_retention() {
    let (items, snapshot) = subset_fixture();
    let projected = compile_egress_nat_subsets(items.clone(), &snapshot);
    // The child owner is retained separately. Rebuilding only the parent
    // must still exclude the child's TCP rule.
    let (candidates, _) = subset_candidates(&projected[..1], &snapshot);
    let owners = subset_owners(&candidates);
    assert!(!owners.contains_key("tap100/tcp") && owners.len() == 5, "filtered parent reclaimed selected exit: {owners:?}");
    let mut rules: Vec<Rule> = candidates.iter().map(|c| c.rule.clone()).collect();
    assert!(active_owner_rules_match_egress_nat(&rules, &projected[0]), "unchanged partial protocol subsets cannot be retained");
    let desired = build_egress_nat_desired_candidate_shapes(&projected[0], &snapshot);
    assert_eq!(subset_owners(&desired), owners, "retention desired shape reclaimed overridden protocols");
    rules.push(build_egress_nat_synthetic_rule(&items[0], "tap100", 100, "tcp"));
    assert!(!active_owner_rules_match_egress_nat(&rules, &projected[0]), "stale parent rule retained the child's selected TCP exit");
}

// TestEgressNATSubsetsKeepUnrelatedRuleIdentities.
#[test]
fn subsets_keep_unrelated_rule_identities() {
    let (items, snapshot) = subset_fixture();
    let (before, _) = subset_candidates(&items[..1], &snapshot);
    let previous: Vec<Rule> = before.iter().map(|c| c.rule.clone()).collect();
    let (mut after, _) = subset_candidates(&items, &snapshot);
    stabilize_kernel_candidate_rule_ids(&mut after, &previous).unwrap();
    for candidate in after.iter().filter(|c| c.owner.id == 1) {
        let old = previous
            .iter()
            .find(|old| old.in_interface == candidate.rule.in_interface && old.protocol == candidate.rule.protocol)
            .unwrap_or_else(|| panic!("unexpected default rule: {:?}", candidate.rule));
        assert_eq!(old.id, candidate.rule.id, "unrelated rule {}/{} changed ID", old.in_interface, old.protocol);
    }
}

// TestEgressNATSubsetsFullyCoveredDefaultHasExplicitStatus.
#[test]
fn subsets_fully_covered_default_is_idle() {
    let (mut items, snapshot) = subset_fixture();
    items[1].protocol = "tcp+udp+icmp".into();
    let mut second = items[1].clone();
    second.id = 3;
    second.child_interface = "tap101".into();
    items.push(second);
    let (candidates, plans) = subset_candidates(&items, &snapshot);
    assert!(candidates.len() == 6 && plans[&1].fallback_reason.is_empty() && plans[&1].kernel_eligible, "fully covered default: {plans:?}");
    assert_eq!(plans[&1].kernel_reason, EGRESS_NAT_FULLY_OVERRIDDEN_REASON);
    let pm = crate::procmgr::ProcessManager::bare();
    {
        let mut st = pm.state.lock();
        st.reconcile.ready = true;
        st.plans.egress_nat_plans = plans.clone();
        st.plans.enabled_egress_nats = BTreeMap::from([(1, true), (2, true), (3, true)]);
        st.kernel.kernel_egress_nats = BTreeMap::from([(2, true), (3, true)]);
        st.kernel.kernel_egress_nat_engines = BTreeMap::from([(2, crate::kernel_runtime::KERNEL_ENGINE_TC.to_string()), (3, crate::kernel_runtime::KERNEL_ENGINE_TC.to_string())]);
    }
    assert_eq!(pm.egress_nat_runtime_status(1, true), "overridden");
    assert_eq!(pm.egress_nat_runtime_status(1, false), "stopped");
    assert!(!crate::procmgr_status::egress_nat_plan_is_unavailable(&plans[&1]), "fully covered default reported an unavailable plan");
    assert!(pm.is_ready(), "fully covered default made healthy child exits unready");
    pm.state.lock().kernel.kernel_egress_nats.remove(&2);
    assert!(!pm.is_ready(), "fully covered default hid an unavailable child exit");
}

// TestPluginAndManagedEgressNATDefaultsAllowExplicitChildSubsets (the
// managed network half; the plugin half is plugin_egress_nat_plan.go's,
// 3c-10).
#[test]
fn managed_egress_nat_default_allows_explicit_child_subsets() {
    let (items, snapshot) = subset_fixture();
    let child = items[1].clone();
    let compiled = compile_managed_network_runtime(
        &[ManagedNetwork { id: 1, name: "lab".into(), bridge: "vmbr0".into(), uplink_interface: "wan0".into(), auto_egress_nat: true, enabled: true, ..Default::default() }],
        &[],
        &[child.clone()],
        &snapshot.infos,
    );
    assert!(compiled.egress_nats.len() == 1 && compiled.warnings.is_empty(), "managed default suppressed by a child: {compiled:?}");
    let mut all = compiled.egress_nats.clone();
    all.push(child.clone());
    let (candidates, _) = subset_candidates(&all, &snapshot);
    let owners = subset_owners(&candidates);
    assert!(owners.len() == 6 && owners["tap100/tcp"] == child.id && owners["tap101/tcp"] != child.id, "managed subset owners = {owners:?}");
}
