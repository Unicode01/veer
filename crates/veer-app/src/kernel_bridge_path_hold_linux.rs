//! Port of internal/app/kernel_bridge_path_hold_linux.go.
//!
//! A full-NAT rule toward a bridge reaches its backend either through the
//! bridge itself or straight through the member port that the bridge
//! learned for the backend. The two paths are different flow contracts:
//! switching paths ends every session on the old one. That happens when a
//! recreated member port has not been learned yet and when the bridge
//! forgets an idle backend.
//!
//! [`KernelBridgePathHold`] keeps such a rule on the path its live sessions
//! use. The bridge path always works; a member path is kept only while the
//! member is still in the bridge and the neighbour table does not name
//! another MAC for the backend. Once those sessions end, maintenance asks
//! for a reconcile and the rule moves to the path it would have taken.
//!
//! State: the runtime's `path_holds` and `path_hold_released` (Go
//! `rt.pathHolds`, `rt.pathHoldReleased`, under `rt.mu`). Go's `live`
//! closure over the collection's map refs is a boxed closure owning an
//! `Arc` of the collection; it scans the flow maps at most once.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::Arc;

use anyhow::Result;
use veer_ebpf::{Collection, Map};
use veer_gocompat::log;
use veer_sys::{goip, netlink};

use crate::ip_family::IP_FAMILY_IPV4;
use crate::kernel_dualstack_maps_linux::{
    assign_prepared_kernel_rule_revision, kernel_prepared_rule_family, prepared_kernel_rule_flow_revision, TcFlowValueV6,
    KERNEL_FLOWS_MAP_NAME_V6,
};
use crate::kernel_runtime::KernelPathHoldReleaser;
use crate::kernel_runtime_linux::{
    is_kernel_egress_nat_passthrough_rule, is_kernel_egress_nat_rule, is_xdp_bridge_link, kernel_rule_match_key_for, prepare_kernel_rule,
    KernelPrepareContext, KernelRuleMatchKey, LinuxKernelRuleRuntime, PreparedKernelPath, PreparedKernelRule, TcFlowKeyV4, TcFlowValueV4,
    TcRuntimeState, KERNEL_FLOWS_MAP_NAME, KERNEL_RULE_FLAG_BRIDGE_L2, KERNEL_RULE_FLAG_FULL_NAT, KERNEL_TC_FLOWS_OLD_MAP_NAME_V4,
    KERNEL_TC_FLOWS_OLD_MAP_NAME_V6,
};
use crate::kernel_runtime_tc_bridge_linux::{hardware_addr_to_array, lookup_bridge_neighbor_target};
use crate::model::Rule;

pub use pending::*;

/// Go `kernelFlowRevisionKey`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KernelFlowRevisionKey {
    pub rule_id: u32,
    pub revision: u64,
}

/// Go `kernelFlowRevisionSet` (Go's nil set is the empty set).
pub type KernelFlowRevisionSet = BTreeSet<KernelFlowRevisionKey>;

/// Go's `live func(ruleID uint32) map[uint64]struct{}`: the revisions that
/// still own flows of a rule.
pub type KernelLiveRevisions = Box<dyn FnMut(u32) -> BTreeSet<u64> + Send>;

/// Go `kernelBridgePathHold`. The default holds nothing (Go's nil hold).
#[derive(Default)]
pub struct KernelBridgePathHold {
    pub live: Option<KernelLiveRevisions>,
    pub held: KernelFlowRevisionSet,
    pub lines: Vec<String>,
}

/// Go `newKernelBridgePathHold`.
pub fn new_kernel_bridge_path_hold(live: KernelLiveRevisions) -> KernelBridgePathHold {
    KernelBridgePathHold { live: Some(live), ..Default::default() }
}

impl KernelBridgePathHold {
    /// Go `heldRevisions`.
    pub fn held_revisions(&self) -> KernelFlowRevisionSet {
        self.held.clone()
    }

    /// Go `apply`: the rule's items re-prepared on the path its live
    /// sessions use, or `None` when the prepared items can stay as they are.
    pub fn apply(
        &mut self,
        ctx: &mut KernelPrepareContext,
        rule: &Rule,
        items: &[PreparedKernelRule],
        previous_by_key: &BTreeMap<KernelRuleMatchKey, Vec<PreparedKernelRule>>,
    ) -> Option<Vec<PreparedKernelRule>> {
        let live = self.live.as_mut()?;
        if items.is_empty()
            || rule.transparent
            || is_kernel_egress_nat_rule(rule)
            || is_kernel_egress_nat_passthrough_rule(rule)
            || rule.id <= 0
            || rule.id > u32::MAX as i64
        {
            return None;
        }
        let next = &items[0];
        if kernel_prepared_rule_family(next) != IP_FAMILY_IPV4 || next.value.flags & KERNEL_RULE_FLAG_FULL_NAT == 0 {
            return None;
        }
        let rule_id = rule.id as u32;
        let foreign = live(rule_id);
        if foreign.is_empty() {
            return None;
        }
        let foreign = without_prepared_kernel_rule_revisions(&foreign, items);
        if foreign.is_empty() {
            return None;
        }

        let out_link = ctx.link_by_name(&rule.out_interface).ok()?;
        if !is_xdp_bridge_link(&out_link) {
            return None;
        }
        let bridge_index = out_link.attrs().index as i64;
        let previous: Vec<PreparedKernelRule> = previous_by_key
            .get(&kernel_rule_match_key_for(rule))
            .into_iter()
            .flatten()
            .filter(|item| item.rule.id == rule.id)
            .cloned()
            .collect();
        let path = held_kernel_bridge_path(next, &previous, bridge_index, &rule.out_ip)?;

        ctx.held_paths.insert(rule.id, path);
        let held = prepare_kernel_rule(ctx, rule);
        ctx.held_paths.remove(&rule.id);
        let mut held = held.ok().filter(|held| !held.is_empty())?;
        let mut revisions = Vec::with_capacity(held.len());
        for item in &mut held {
            assign_prepared_kernel_rule_revision(item).ok()?;
            revisions.push(item.value.revision);
        }
        // Holding only helps when the held path is the contract the
        // sessions use; a rule whose backend or NAT address changed has
        // nothing to hold.
        if !revisions.iter().all(|revision| foreign.contains(revision)) {
            return None;
        }
        self.held.extend(revisions.iter().map(|&revision| KernelFlowRevisionKey { rule_id, revision }));
        self.lines.push(format!(
            "kernel dataplane: rule {} keeps its {} path while sessions use it",
            rule.id,
            describe_kernel_bridge_path(&path, bridge_index)
        ));
        Some(held)
    }
}

/// Go `logKernelPathHolds`: logs holds that were not in effect at the
/// previous reconcile, so a lasting hold is reported once.
pub fn log_kernel_path_holds(previous: &BTreeSet<String>, hold: &KernelBridgePathHold) -> BTreeSet<String> {
    let mut current = BTreeSet::new();
    for line in &hold.lines {
        current.insert(line.clone());
        if !previous.contains(line) {
            log::print!("{line}");
        }
    }
    current
}

/// Go `withoutPreparedKernelRuleRevisions`.
pub fn without_prepared_kernel_rule_revisions(revisions: &BTreeSet<u64>, items: &[PreparedKernelRule]) -> BTreeSet<u64> {
    let mut out = revisions.clone();
    for item in items {
        if let Ok(revision) = prepared_kernel_rule_flow_revision(item) {
            out.remove(&revision);
        }
    }
    out
}

/// Go `heldKernelBridgePath`: the path to hold instead of next's.
pub fn held_kernel_bridge_path(next: &PreparedKernelRule, previous: &[PreparedKernelRule], bridge_index: i64, backend_ip: &str) -> Option<PreparedKernelPath> {
    if next.value.flags & KERNEL_RULE_FLAG_BRIDGE_L2 != 0 {
        // The bridge path never depends on what the bridge learned.
        return Some(PreparedKernelPath { out_if_index: bridge_index, ..Default::default() });
    }
    if next.out_if_index != bridge_index {
        return None;
    }
    let item = previous.iter().find(|item| item.value.flags & KERNEL_RULE_FLAG_BRIDGE_L2 != 0 && item.out_if_index > 0)?;
    let member = netlink::link_by_index(item.out_if_index as i32).ok()?;
    if member.attrs().master_index as i64 != bridge_index || backend_moved_from_mac(bridge_index, backend_ip, &item.value.dst_mac) {
        return None;
    }
    Some(PreparedKernelPath {
        out_if_index: item.out_if_index,
        flags: KERNEL_RULE_FLAG_BRIDGE_L2,
        src_mac: item.value.src_mac,
        dst_mac: item.value.dst_mac,
    })
}

/// Go `backendMovedFromMAC`: the bridge's neighbour table now names a
/// different MAC for the backend. A missing entry is not a move: idle
/// backends age out of the tables while their sessions are still open.
pub fn backend_moved_from_mac(bridge_index: i64, backend_ip: &str, mac: &[u8; 6]) -> bool {
    let Some(ip) = goip::parse_ip(backend_ip).and_then(|ip| goip::to4(&ip)) else { return true };
    match lookup_bridge_neighbor_target(bridge_index, &IpAddr::V4(ip)) {
        Ok(target) if !target.mac.is_empty() => hardware_addr_to_array(&target.mac) != *mac,
        _ => false,
    }
}

/// Go `describeKernelBridgePath`.
pub fn describe_kernel_bridge_path(path: &PreparedKernelPath, bridge_index: i64) -> String {
    if path.out_if_index == bridge_index {
        return format!("bridge ({})", kernel_runtime_interface_label(bridge_index));
    }
    format!("member port ({})", kernel_runtime_interface_label(path.out_if_index))
}

/// The flow maps of a TC collection (the flows fields of Go's
/// `kernelRuntimeMapRefsFromCollection`).
pub struct KernelFlowMaps<'a> {
    pub flows_v4: Option<&'a Map>,
    pub flows_old_v4: Option<&'a Map>,
    pub flows_v6: Option<&'a Map>,
    pub flows_old_v6: Option<&'a Map>,
}

impl<'a> KernelFlowMaps<'a> {
    pub fn of(coll: &'a Collection) -> KernelFlowMaps<'a> {
        KernelFlowMaps {
            flows_v4: coll.maps.get(KERNEL_FLOWS_MAP_NAME),
            flows_old_v4: coll.maps.get(KERNEL_TC_FLOWS_OLD_MAP_NAME_V4),
            flows_v6: coll.maps.get(KERNEL_FLOWS_MAP_NAME_V6),
            flows_old_v6: coll.maps.get(KERNEL_TC_FLOWS_OLD_MAP_NAME_V6),
        }
    }
}

/// Go `scanKernelFlowRevisions`: the rule revisions that still own flows.
pub fn scan_kernel_flow_revisions(maps: &KernelFlowMaps<'_>) -> Result<BTreeMap<u32, BTreeSet<u64>>> {
    let mut out: BTreeMap<u32, BTreeSet<u64>> = BTreeMap::new();
    let mut add = |rule_id: u32, revision: u64| {
        if rule_id != 0 && revision != 0 {
            out.entry(rule_id).or_default().insert(revision);
        }
    };
    for flows in [maps.flows_v4, maps.flows_old_v4].into_iter().flatten() {
        let mut iter = flows.iterate();
        while let Some((_, value)) = iter.next::<TcFlowKeyV4, TcFlowValueV4>() {
            add(value.rule_id, value.rule_revision);
        }
        if let Some(err) = iter.into_err() {
            return Err(anyhow::Error::from(err).context("iterate IPv4 flows for live revisions"));
        }
    }
    for flows in [maps.flows_v6, maps.flows_old_v6].into_iter().flatten() {
        let mut iter = flows.iterate();
        let mut key = vec![0u8; flows.key_size() as usize];
        let mut value = vec![0u8; flows.full_value_size()];
        while iter.next_raw(&mut key, &mut value) {
            match TcFlowValueV6::unmarshal_binary(&value) {
                Ok(value) => add(value.rule_id, value.rule_revision),
                Err(err) => return Err(err.context("iterate IPv6 flows for live revisions")),
            }
        }
        if let Some(err) = iter.into_err() {
            return Err(anyhow::Error::from(err).context("iterate IPv6 flows for live revisions"));
        }
    }
    Ok(out)
}

impl TcRuntimeState {
    /// Go `newBridgePathHoldLocked`: scans the flow maps at most once per
    /// reconcile, and only when a rule could switch bridge paths.
    pub fn new_bridge_path_hold_locked(&self) -> KernelBridgePathHold {
        let Some(coll) = self.coll.clone() else { return KernelBridgePathHold::default() };
        let mut live: Option<BTreeMap<u32, BTreeSet<u64>>> = None;
        new_kernel_bridge_path_hold(Box::new(move |rule_id: u32| {
            let live = live.get_or_insert_with(|| live_flow_revisions(&coll));
            live.get(&rule_id).cloned().unwrap_or_default()
        }))
    }

    /// Go `checkBridgePathHoldsLocked`: asks for a reconcile once a held
    /// path has no sessions left, so the rule can move to the path it would
    /// have taken.
    pub fn check_bridge_path_holds_locked(&mut self) {
        if self.path_holds.is_empty() {
            return;
        }
        let Some(coll) = self.coll.clone() else { return };
        let live = match scan_kernel_flow_revisions(&KernelFlowMaps::of(&coll)) {
            Ok(live) => live,
            Err(err) => {
                log::printf!("kernel dataplane maintenance: read live flow revisions for bridge path hold: {err:#}");
                return;
            }
        };
        for key in &self.path_holds {
            if live.get(&key.rule_id).is_some_and(|revisions| revisions.contains(&key.revision)) {
                continue;
            }
            log::printf!(
                "kernel dataplane maintenance: sessions holding rule {} on its bridge path ended, re-evaluating its path",
                key.rule_id
            );
            self.path_holds.clear();
            self.path_hold_released = true;
            return;
        }
    }
}

fn live_flow_revisions(coll: &Arc<Collection>) -> BTreeMap<u32, BTreeSet<u64>> {
    match scan_kernel_flow_revisions(&KernelFlowMaps::of(coll)) {
        Ok(live) => live,
        Err(err) => {
            log::printf!("kernel dataplane reconcile: read live flow revisions for bridge path hold: {err:#}");
            BTreeMap::new()
        }
    }
}

impl KernelPathHoldReleaser for LinuxKernelRuleRuntime {
    /// Go `takeKernelPathHoldRelease` (the ordered runtime's is group
    /// 3b-5's).
    fn take_kernel_path_hold_release(&self) -> bool {
        let mut st = self.state.lock();
        std::mem::take(&mut st.path_hold_released)
    }
}

/// Items of other groups' files this module uses.
#[allow(unused_variables)]
pub mod pending {
    /// RIIR-NEEDS(3b-3): kernel_runtime_view_linux.go `kernelRuntimeInterfaceLabel`.
    pub fn kernel_runtime_interface_label(ifindex: i64) -> String {
        todo!("RIIR-NEEDS(3b-3): kernel_runtime_interface_label")
    }
}

#[cfg(test)]
mod tests {
    //! TestBridgePathHoldKeepsTheBridgePathOnlyForItsOwnSessions
    //! (kernel_flow_purge_retry_linux_test.go).
    use super::*;
    use crate::kernel_runtime_linux::{new_kernel_prepare_context, TcRuleKeyV4, TcRuleValueV4};

    fn member() -> PreparedKernelRule {
        PreparedKernelRule {
            rule: Rule { id: 61, out_interface: "vmbr1".into(), out_ip: "198.18.0.2".into(), protocol: "tcp".into(), ..Default::default() },
            out_if_index: 12,
            key: TcRuleKeyV4 { if_index: 2, dst_addr: 1, dst_port: 2222, proto: 6, pad: 0 },
            value: TcRuleValueV4 {
                rule_id: 61,
                backend_addr: 7,
                backend_port: 22,
                flags: KERNEL_RULE_FLAG_FULL_NAT | KERNEL_RULE_FLAG_BRIDGE_L2,
                out_if_index: 12,
                nat_addr: 9,
                ..Default::default()
            },
            ..Default::default()
        }
    }

    #[test]
    fn held_kernel_bridge_path_prefers_the_bridge() {
        let member = member();
        let path = held_kernel_bridge_path(&member, &[], 11, &member.rule.out_ip).unwrap();
        assert_eq!((path.out_if_index, path.flags), (11, 0));
        let mut on_bridge = member.clone();
        on_bridge.out_if_index = 11;
        on_bridge.value.flags = KERNEL_RULE_FLAG_FULL_NAT;
        on_bridge.value.out_if_index = 11;
        assert!(held_kernel_bridge_path(&on_bridge, &[], 11, &member.rule.out_ip).is_none(), "a bridge-path rule without a previous member path was held");
        let revision = prepared_kernel_rule_flow_revision(&member).unwrap();
        assert_eq!(without_prepared_kernel_rule_revisions(&BTreeSet::from([revision, 5]), &[member]), BTreeSet::from([5]));
        let mut none = KernelBridgePathHold::default();
        let rule = Rule { id: 61, ..Default::default() };
        assert!(none.apply(&mut new_kernel_prepare_context(false, false, false), &rule, &[], &BTreeMap::new()).is_none());
        assert!(none.held_revisions().is_empty());
        assert!(log_kernel_path_holds(&BTreeSet::new(), &none).is_empty());
    }

    #[test]
    #[ignore = "RIIR-NEEDS(3b-7): is_kernel_egress_nat_rule is a stub"]
    fn bridge_path_hold_keeps_the_bridge_path_only_for_its_own_sessions() {
        let member = member();
        let member_revision = prepared_kernel_rule_flow_revision(&member).unwrap();
        // Sessions on the member path itself need no hold.
        let mut hold = new_kernel_bridge_path_hold(Box::new(move |_| BTreeSet::from([member_revision])));
        let held = hold.apply(&mut new_kernel_prepare_context(false, false, false), &member.rule, &[member.clone()], &BTreeMap::new());
        assert!(held.is_none() && hold.held_revisions().is_empty(), "rule was held although its sessions already use the prepared path");
    }

    #[test]
    fn path_hold_logs_new_lines_once() {
        let hold = KernelBridgePathHold { lines: vec!["a".into(), "b".into()], ..Default::default() };
        let current = log_kernel_path_holds(&BTreeSet::from(["a".to_string()]), &hold);
        assert_eq!(current, BTreeSet::from(["a".to_string(), "b".to_string()]));
    }
}
