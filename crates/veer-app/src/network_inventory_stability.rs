//! Port of internal/app/network_inventory_stability.go: the interface
//! inventory the dataplane plans with keeps an interface that disappeared,
//! or lost its parent, until the change has been seen in two complete reads
//! and a grace period has passed, so a guest restart or a netlink hiccup
//! does not tear down and rebuild its rules.

use std::collections::BTreeMap;

use veer_gocompat::time::{GoDuration, GoTime};

use crate::config::go_trim_space;
use crate::host_network::InterfaceInfo;
use crate::procmgr::{PmState, ProcessManager};
pub use pending::{new_egress_nat_interface_snapshot, EgressNATInterfaceSnapshot};

pub const NETWORK_INTERFACE_MISSING_GRACE: GoDuration = GoDuration::from_secs(10);
pub const NETWORK_INVENTORY_RETRY_DELAY: GoDuration = GoDuration::from_secs(1);

/// Go `networkInterfaceMissingState`.
#[derive(Debug, Clone, Default)]
pub struct NetworkInterfaceMissingState {
    pub info: InterfaceInfo,
    pub first_missing_at: GoTime,
    pub full_confirmations: i64,
}

/// Go `cloneInterfaceInfo`: a deep copy (Rust's `clone` already is one).
pub fn clone_interface_info(info: &InterfaceInfo) -> InterfaceInfo {
    info.clone()
}

pub fn clone_interface_info_map(src: &BTreeMap<String, InterfaceInfo>) -> BTreeMap<String, InterfaceInfo> {
    src.clone()
}

/// Go `interfaceInfoMapToSortedSlice`: the infos sorted by name (the map's
/// order); empty for an empty map (Go returns nil).
pub fn interface_info_map_to_sorted_slice(src: &BTreeMap<String, InterfaceInfo>) -> Vec<InterfaceInfo> {
    src.values().cloned().collect()
}

/// Go `networkInterfaceTopologyTemporarilyMissing`: the interface lost its
/// parent (a bridge port detached), which may be a moment of a restart.
pub fn network_interface_topology_temporarily_missing(previous: &InterfaceInfo, current: &InterfaceInfo) -> bool {
    !go_trim_space(&previous.parent).is_empty() && go_trim_space(&current.parent).is_empty()
}

impl ProcessManager {
    pub fn stabilize_network_interface_snapshot(&self, snapshot: EgressNATInterfaceSnapshot) -> EgressNATInterfaceSnapshot {
        self.stabilize_network_interface_snapshot_at(snapshot, GoTime::now())
    }

    /// Go `stabilizeNetworkInterfaceSnapshotAt`: merges a fresh read into
    /// the stable inventory and returns the stable inventory. A failed read
    /// changes nothing (it schedules a recheck); a missing or detached
    /// interface keeps its last info until confirmed.
    pub fn stabilize_network_interface_snapshot_at(&self, snapshot: EgressNATInterfaceSnapshot, now: GoTime) -> EgressNATInterfaceSnapshot {
        let now = if now.is_zero() { GoTime::now() } else { now };
        let mut st = self.state.lock();

        if snapshot.err.is_some() {
            if !st.shutting_down {
                let due_at = now.add(NETWORK_INVENTORY_RETRY_DELAY);
                let inv = &mut st.inventory;
                if inv.network_inventory_stable_recheck_at.is_zero() || due_at.before(&inv.network_inventory_stable_recheck_at) {
                    inv.network_inventory_stable_recheck_at = due_at;
                }
            }
            return new_egress_nat_interface_snapshot(interface_info_map_to_sorted_slice(&st.inventory.stable_interface_infos), None);
        }

        let mut current: BTreeMap<String, InterfaceInfo> = BTreeMap::new();
        for raw in &snapshot.infos {
            let mut info = raw.clone();
            let name = go_trim_space(&info.name).to_string();
            if name.is_empty() {
                continue;
            }
            info.name = name.clone();
            current.insert(name, info);
        }

        for (name, info) in &current {
            let previous = st.inventory.stable_interface_infos.get(name).cloned();
            if let Some(previous) = previous {
                if network_interface_topology_temporarily_missing(&previous, info) {
                    st.note_network_interface_missing_locked(name, &previous, &now);
                    continue;
                }
            }
            st.inventory.stable_interface_infos.insert(name.clone(), info.clone());
            st.inventory.missing_interface_states.remove(name);
        }

        let gone: Vec<(String, InterfaceInfo)> = st
            .inventory
            .stable_interface_infos
            .iter()
            .filter(|(name, _)| !current.contains_key(*name))
            .map(|(name, info)| (name.clone(), info.clone()))
            .collect();
        for (name, previous) in gone {
            st.note_network_interface_missing_locked(&name, &previous, &now);
        }

        let inv = &mut st.inventory;
        let confirmed: Vec<String> = inv
            .missing_interface_states
            .iter()
            .filter(|(_, state)| now.sub(&state.first_missing_at) >= NETWORK_INTERFACE_MISSING_GRACE && state.full_confirmations >= 2)
            .map(|(name, _)| name.clone())
            .collect();
        for name in confirmed {
            inv.missing_interface_states.remove(&name);
            match current.get(&name) {
                Some(current_info) => {
                    inv.stable_interface_infos.insert(name, current_info.clone());
                }
                None => {
                    inv.stable_interface_infos.remove(&name);
                }
            }
        }

        st.schedule_network_inventory_stable_recheck_locked(&now);
        new_egress_nat_interface_snapshot(interface_info_map_to_sorted_slice(&st.inventory.stable_interface_infos), None)
    }

    /// Go `takeNetworkInventoryStableRecheck`: whether a scheduled recheck is
    /// due at `now`; taking it clears it.
    pub fn take_network_inventory_stable_recheck(&self, now: GoTime) -> bool {
        let now = if now.is_zero() { GoTime::now() } else { now };
        let mut st = self.state.lock();
        let due_at = &st.inventory.network_inventory_stable_recheck_at;
        if st.shutting_down || due_at.is_zero() || now.before(due_at) {
            return false;
        }
        st.inventory.network_inventory_stable_recheck_at = GoTime::default();
        true
    }
}

impl PmState {
    /// Go `noteNetworkInterfaceMissingLocked`: counts one more complete read
    /// without the interface (or with it detached) and keeps its last info.
    pub fn note_network_interface_missing_locked(&mut self, name: &str, info: &InterfaceInfo, now: &GoTime) {
        let inv = &mut self.inventory;
        let state = match inv.missing_interface_states.get(name) {
            Some(state) => {
                let mut state = state.clone();
                state.full_confirmations += 1;
                state
            }
            None => NetworkInterfaceMissingState { info: info.clone(), first_missing_at: now.clone(), full_confirmations: 1 },
        };
        inv.stable_interface_infos.insert(name.to_string(), state.info.clone());
        inv.missing_interface_states.insert(name.to_string(), state);
    }

    /// Go `scheduleNetworkInventoryStableRecheckLocked`: the next read is due
    /// when the earliest grace period ends (or a retry delay from now once
    /// it has).
    pub fn schedule_network_inventory_stable_recheck_locked(&mut self, now: &GoTime) {
        let shutting_down = self.shutting_down;
        let inv = &mut self.inventory;
        if shutting_down || inv.missing_interface_states.is_empty() {
            inv.network_inventory_stable_recheck_at = GoTime::default();
            return;
        }
        let mut due_at = GoTime::default();
        for state in inv.missing_interface_states.values() {
            let mut candidate = state.first_missing_at.add(NETWORK_INTERFACE_MISSING_GRACE);
            if !candidate.after(now) {
                candidate = now.add(NETWORK_INVENTORY_RETRY_DELAY);
            }
            if due_at.is_zero() || candidate.before(&due_at) {
                due_at = candidate;
            }
        }
        inv.network_inventory_stable_recheck_at = due_at;
    }
}

/// Types and functions of later groups this module uses; the coordinator
/// replaces them with the real ports at merge.
pub mod pending {
    use std::collections::BTreeMap;
    use std::sync::Arc;

    use crate::host_network::{build_interface_info_map, InterfaceInfo};

    /// RIIR-NEEDS(3b-7): egress_nat.go `egressNATInterfaceSnapshot`
    /// (faithful). The error is shared so the snapshot stays cloneable.
    #[derive(Debug, Clone, Default)]
    pub struct EgressNATInterfaceSnapshot {
        pub infos: Vec<InterfaceInfo>,
        pub iface_by_name: BTreeMap<String, InterfaceInfo>,
        pub err: Option<Arc<anyhow::Error>>,
    }

    /// RIIR-NEEDS(3b-7): egress_nat.go `newEgressNATInterfaceSnapshot`
    /// (faithful): with an error, the snapshot carries only the error.
    pub fn new_egress_nat_interface_snapshot(infos: Vec<InterfaceInfo>, err: Option<Arc<anyhow::Error>>) -> EgressNATInterfaceSnapshot {
        if err.is_some() {
            return EgressNATInterfaceSnapshot { err, ..Default::default() };
        }
        let iface_by_name = build_interface_info_map(&infos);
        EgressNATInterfaceSnapshot { infos, iface_by_name, err: None }
    }
}

#[cfg(test)]
mod tests {
    //! Port of network_inventory_stability_test.go. The last two Go tests
    //! (the Proxmox guest association and the managed network IPv6
    //! assignments) check the managed network compiler against the stable
    //! inventory and move with managed_network_runtime.go (group 3b-7).

    use std::sync::Arc;

    use veer_gocompat::json::GoSlice;

    use super::*;

    fn iface(name: &str, parent: &str, kind: &str) -> InterfaceInfo {
        InterfaceInfo { name: name.into(), parent: parent.into(), kind: kind.into(), ..Default::default() }
    }

    fn snapshot(infos: Vec<InterfaceInfo>) -> EgressNATInterfaceSnapshot {
        new_egress_nat_interface_snapshot(infos, None)
    }

    fn failed(text: &str) -> EgressNATInterfaceSnapshot {
        new_egress_nat_interface_snapshot(Vec::new(), Some(Arc::new(anyhow::anyhow!("{text}"))))
    }

    fn names(snapshot: &EgressNATInterfaceSnapshot) -> BTreeMap<String, InterfaceInfo> {
        snapshot.infos.iter().map(|info| (info.name.clone(), info.clone())).collect()
    }

    fn secs(n: i64) -> GoDuration {
        GoDuration::from_secs(n)
    }

    fn full() -> EgressNATInterfaceSnapshot {
        snapshot(vec![iface("vmbr1", "", "bridge"), iface("tap100i0", "vmbr1", "tuntap")])
    }

    #[test]
    fn stable_inventory_retains_missing_interface_until_grace_then_removes_it() {
        let pm = ProcessManager::bare();
        let started_at = GoTime::unix(1000, 0);
        pm.stabilize_network_interface_snapshot_at(full(), started_at.clone());

        let missing = || snapshot(vec![iface("vmbr1", "", "bridge")]);
        let stable = pm.stabilize_network_interface_snapshot_at(missing(), started_at.add(secs(1)));
        assert!(names(&stable).contains_key("tap100i0"), "removed tap100i0 on the first complete missing snapshot");
        {
            let st = pm.state.lock();
            assert_eq!(st.inventory.missing_interface_states["tap100i0"].full_confirmations, 1);
            let want = started_at.add(secs(1) + NETWORK_INTERFACE_MISSING_GRACE);
            assert!(st.inventory.network_inventory_stable_recheck_at.equal(&want), "stable recheck");
        }

        let stable = pm.stabilize_network_interface_snapshot_at(missing(), started_at.add(secs(9)));
        assert!(names(&stable).contains_key("tap100i0"), "removed tap100i0 inside the grace period");

        let stable = pm.stabilize_network_interface_snapshot_at(missing(), started_at.add(secs(12)));
        assert!(!names(&stable).contains_key("tap100i0"), "retained tap100i0 after grace and repeated confirmation");
        assert!(!pm.state.lock().inventory.missing_interface_states.contains_key("tap100i0"));
    }

    #[test]
    fn stable_inventory_read_failure_does_not_confirm_removal() {
        let pm = ProcessManager::bare();
        let started_at = GoTime::unix(2000, 0);
        pm.stabilize_network_interface_snapshot_at(full(), started_at.clone());
        let missing = || snapshot(vec![iface("vmbr1", "", "bridge")]);
        pm.stabilize_network_interface_snapshot_at(missing(), started_at.add(secs(1)));

        let stable = pm.stabilize_network_interface_snapshot_at(failed("netlink dump interrupted"), started_at.add(secs(12)));
        assert!(names(&stable).contains_key("tap100i0"), "failed inventory read removed tap100i0");
        assert_eq!(pm.state.lock().inventory.missing_interface_states["tap100i0"].full_confirmations, 1);

        let stable = pm.stabilize_network_interface_snapshot_at(missing(), started_at.add(secs(13)));
        assert!(!names(&stable).contains_key("tap100i0"), "second successful missing inventory did not remove expired tap100i0");
    }

    #[test]
    fn stable_inventory_read_failure_schedules_retry_without_missing_state() {
        let pm = ProcessManager::bare();
        let started_at = GoTime::unix(2500, 0);
        pm.stabilize_network_interface_snapshot_at(full(), started_at.clone());

        let stable = pm.stabilize_network_interface_snapshot_at(failed("netlink dump interrupted"), started_at.add(secs(1)));
        assert!(names(&stable).contains_key("tap100i0"), "failed inventory read discarded the stable cache");
        let st = pm.state.lock();
        assert!(st.inventory.missing_interface_states.is_empty());
        let want = started_at.add(secs(1) + NETWORK_INVENTORY_RETRY_DELAY);
        assert!(st.inventory.network_inventory_stable_recheck_at.equal(&want));
    }

    #[test]
    fn stable_inventory_recovery_clears_missing_state_immediately() {
        let pm = ProcessManager::bare();
        let started_at = GoTime::unix(3000, 0);
        pm.stabilize_network_interface_snapshot_at(full(), started_at.clone());
        pm.stabilize_network_interface_snapshot_at(snapshot(vec![iface("vmbr1", "", "bridge")]), started_at.add(secs(1)));

        let mut tap = iface("tap100i0", "vmbr1", "tuntap");
        tap.addrs = GoSlice::from_vec(vec!["192.0.2.10".to_string()]);
        let stable = pm.stabilize_network_interface_snapshot_at(snapshot(vec![iface("vmbr1", "", "bridge"), tap]), started_at.add(secs(5)));
        let st = pm.state.lock();
        assert!(!st.inventory.missing_interface_states.contains_key("tap100i0"));
        assert!(st.inventory.network_inventory_stable_recheck_at.is_zero());
        let addrs: Vec<String> = names(&stable)["tap100i0"].addrs.iter().cloned().collect();
        assert_eq!(addrs, vec!["192.0.2.10".to_string()]);
    }

    #[test]
    fn stable_inventory_accepts_confirmed_detached_topology_after_grace() {
        let pm = ProcessManager::bare();
        let started_at = GoTime::unix(4500, 0);
        pm.stabilize_network_interface_snapshot_at(full(), started_at.clone());
        let detached = || snapshot(vec![iface("vmbr1", "", "bridge"), iface("tap100i0", "", "tuntap")]);

        let stable = pm.stabilize_network_interface_snapshot_at(detached(), started_at.add(secs(1)));
        assert_eq!(names(&stable)["tap100i0"].parent, "vmbr1", "parent during grace");
        let stable = pm.stabilize_network_interface_snapshot_at(detached(), started_at.add(secs(12)));
        let info = names(&stable).remove("tap100i0").expect("confirmed detached interface was removed");
        assert_eq!(info.parent, "", "parent after grace");
        assert!(!pm.state.lock().inventory.missing_interface_states.contains_key("tap100i0"));
    }

    #[test]
    fn detached_topology_enters_the_confirmation_window() {
        // The inventory half of TestStableNetworkInventoryPreservesProxmoxGuestAssociationAcrossTopologyJitter.
        let pm = ProcessManager::bare();
        let started_at = GoTime::unix(4000, 0);
        pm.stabilize_network_interface_snapshot_at(
            snapshot(vec![
                iface("vmbr1", "", "bridge"),
                iface("fwbr100i0", "", "bridge"),
                iface("fwpr100p0", "vmbr1", "veth"),
                iface("fwln100i0", "fwbr100i0", "veth"),
                iface("tap100i0", "fwbr100i0", "tuntap"),
            ]),
            started_at.clone(),
        );
        let stable = pm.stabilize_network_interface_snapshot_at(
            snapshot(vec![
                iface("vmbr1", "", "bridge"),
                iface("fwbr100i0", "", "bridge"),
                iface("fwpr100p0", "", "veth"),
                iface("fwln100i0", "fwbr100i0", "veth"),
            ]),
            started_at.add(secs(1)),
        );
        let by_name = names(&stable);
        assert_eq!(by_name["fwpr100p0"].parent, "vmbr1");
        assert_eq!(by_name["tap100i0"].parent, "fwbr100i0");
        let st = pm.state.lock();
        assert_eq!(st.inventory.missing_interface_states["fwpr100p0"].full_confirmations, 1);
        assert_eq!(st.inventory.missing_interface_states["tap100i0"].full_confirmations, 1);
    }

    #[test]
    fn stable_recheck_is_taken_once_when_due() {
        let pm = ProcessManager::bare();
        let started_at = GoTime::unix(6000, 0);
        pm.stabilize_network_interface_snapshot_at(full(), started_at.clone());
        pm.stabilize_network_interface_snapshot_at(snapshot(vec![iface("vmbr1", "", "bridge")]), started_at.add(secs(1)));
        assert!(!pm.take_network_inventory_stable_recheck(started_at.add(secs(5))));
        assert!(pm.take_network_inventory_stable_recheck(started_at.add(secs(11))));
        assert!(!pm.take_network_inventory_stable_recheck(started_at.add(secs(12))), "taken already");
        pm.state.lock().shutting_down = true;
        pm.stabilize_network_interface_snapshot_at(failed("x"), started_at.add(secs(13)));
        assert!(pm.state.lock().inventory.network_inventory_stable_recheck_at.is_zero(), "no recheck while shutting down");
    }

    #[test]
    fn names_are_trimmed_and_blank_names_dropped() {
        let pm = ProcessManager::bare();
        let stable = pm.stabilize_network_interface_snapshot_at(snapshot(vec![iface(" eth0 ", "", "device"), iface("  ", "", "")]), GoTime::unix(7000, 0));
        let got: Vec<&str> = stable.infos.iter().map(|info| info.name.as_str()).collect();
        assert_eq!(got, vec!["eth0"]);
        assert!(stable.iface_by_name.contains_key("eth0"));
    }
}
