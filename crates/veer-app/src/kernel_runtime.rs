//! Port of internal/app/kernel_runtime.go and kernel_runtime_other.go.
//!
//! Go's `kernelRuleRuntime` interface is the [`KernelRuleRuntime`] trait.
//! The optional interfaces Go checks with type assertions
//! (`rt.(kernelReconcileProgressRuntime)` and friends) are `as_*` accessors on
//! that trait that return `None` unless the runtime implements them; a group
//! porting another such interface adds its accessor here, with a default of
//! `None`. Go's `map[int64]kernelRuleApplyResult` and `map[uint32]kernelRuleStats`
//! are `BTreeMap`s.
//!
//! The TC engine runtime itself (kernel_runtime_linux.go) is
//! [`crate::kernel_runtime_linux`]; on other systems
//! [`new_kernel_rule_runtime`] returns [`UnavailableKernelRuleRuntime`].

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::Arc;

use anyhow::Result;
use veer_gocompat::json::GoSlice;

use crate::model::{Config, EgressNAT, PluginCatalog, PortRange, Rule};

pub const KERNEL_ENGINE_XDP: &str = "xdp";
pub const KERNEL_ENGINE_TC: &str = "tc";

pub fn default_kernel_engine_order() -> GoSlice<String> {
    GoSlice::from_vec(vec![KERNEL_ENGINE_TC.to_string()])
}

/// The configured engines in order, known ones once each; xdp only in a
/// build with the `xdp` feature (config_check warns about the rest).
pub fn normalize_kernel_engine_order(values: &[String]) -> GoSlice<String> {
    if values.is_empty() {
        return default_kernel_engine_order();
    }
    let mut out: Vec<String> = Vec::with_capacity(values.len());
    for raw in values {
        let name = crate::config::go_trim_space(raw).to_lowercase();
        if (name == KERNEL_ENGINE_TC || (name == KERNEL_ENGINE_XDP && crate::edition::XDP)) && !out.contains(&name) {
            out.push(name);
        }
    }
    if out.is_empty() {
        return default_kernel_engine_order();
    }
    GoSlice::from_vec(out)
}

/// Go `kernelReconcileGate`: marks the reconciles of a runtime that holds
/// its lock for a whole reconcile, which loads and verifies programs and can
/// take seconds on a small machine. Views that only show state answer from
/// their last result while one runs instead of waiting behind it.
#[derive(Debug, Default)]
pub struct KernelReconcileGate {
    running: AtomicI32,
}

/// Ends the reconcile [`KernelReconcileGate::begin`] marked when dropped
/// (Go's returned func).
#[must_use = "the reconcile ends when the guard is dropped"]
pub struct KernelReconcileGateGuard<'a> {
    gate: &'a KernelReconcileGate,
}

impl Drop for KernelReconcileGateGuard<'_> {
    fn drop(&mut self) {
        self.gate.running.fetch_sub(1, Ordering::SeqCst);
    }
}

impl KernelReconcileGate {
    /// Go `begin`: marks a reconcile until the guard is dropped.
    pub fn begin(&self) -> KernelReconcileGateGuard<'_> {
        self.running.fetch_add(1, Ordering::SeqCst);
        KernelReconcileGateGuard { gate: self }
    }

    pub fn active(&self) -> bool {
        self.running.load(Ordering::SeqCst) > 0
    }
}

/// Go `kernelReconcileProgressRuntime`: a runtime that reports a running
/// reconcile.
pub trait KernelReconcileProgressRuntime {
    fn reconcile_in_progress(&self) -> bool;
}

/// Go `kernelRuntimeReconcileInProgress`.
pub fn kernel_runtime_reconcile_in_progress(rt: Option<&dyn KernelRuleRuntime>) -> bool {
    rt.and_then(|rt| rt.as_reconcile_progress()).map(|progress| progress.reconcile_in_progress()).unwrap_or(false)
}

/// Go `kernelRuleApplyResult`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KernelRuleApplyResult {
    pub running: bool,
    pub engine: String,
    pub error: String,
}

impl KernelRuleApplyResult {
    /// `kernelRuleApplyResult{Error: msg}`.
    pub fn error(msg: impl Into<String>) -> KernelRuleApplyResult {
        KernelRuleApplyResult { error: msg.into(), ..Default::default() }
    }

    /// `kernelRuleApplyResult{Running: true, Engine: engine}`.
    pub fn running(engine: &str) -> KernelRuleApplyResult {
        KernelRuleApplyResult { running: true, engine: engine.to_string(), ..Default::default() }
    }
}

/// Go `map[int64]kernelRuleApplyResult`: results by rule ID.
pub type KernelRuleApplyResults = BTreeMap<i64, KernelRuleApplyResult>;

/// See [`KernelRuleRuntime::set_device_table_hook`].
#[cfg(target_os = "linux")]
pub type DeviceTableHook = Arc<dyn Fn(&Arc<veer_ebpf::Collection>) + Send + Sync>;

/// Go `kernelRuleStats`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct KernelRuleStats {
    pub tcp_active_conns: i64,
    pub udp_nat_entries: i64,
    pub icmp_nat_entries: i64,
    pub total_conns: i64,
    pub bytes_in: i64,
    pub bytes_out: i64,
}

/// Go `kernelRuleStatsSnapshot`. `Default` is Go's
/// `emptyKernelRuleStatsSnapshot()` (an empty map).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KernelRuleStatsSnapshot {
    pub by_rule_id: BTreeMap<u32, KernelRuleStats>,
}

/// Go `emptyKernelRuleStatsSnapshot`.
pub fn empty_kernel_rule_stats_snapshot() -> KernelRuleStatsSnapshot {
    KernelRuleStatsSnapshot::default()
}

/// One bridge forwarding database entry, from a dump or an event (not in
/// Go; see kernel_tc_bridge_ports_linux.rs).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BridgeFdbEntry {
    /// The bridge the kernel named (NDA_MASTER); 0 when it named none.
    pub bridge_index: i32,
    pub port_index: i32,
    pub mac: [u8; 6],
    /// The entry's VLAN (NDA_VLAN), 0 for none.
    pub vlan: u16,
    /// A station's entry: not one of the bridge's own addresses (permanent).
    pub station: bool,
    /// Whether the bridge forwards the station's frames to the port: not
    /// for its own addresses (permanent entries) nor for an entry of one
    /// VLAN.
    pub forwards: bool,
}

/// Where the plugin hooks that name their interfaces run (not in Go).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PluginHookLinks {
    /// Every interface the running plugins' hooks name.
    pub names: BTreeSet<String>,
    /// Those that exist without the hook, by name with their ifindex: the
    /// interface was made again, or came after the hook was attached.
    pub unhooked: BTreeMap<String, i64>,
}

impl PluginHookLinks {
    /// Takes in one hook: the interfaces it names and whether it runs on an
    /// ifindex. `resolve` is the ifindex of a name, None without the link.
    pub fn add(&mut self, names: &[String], runs_on: impl Fn(i64) -> bool, resolve: impl Fn(&str) -> Option<i64>) {
        for name in names {
            self.names.insert(name.clone());
            if let Some(index) = resolve(name).filter(|index| !runs_on(*index)) {
                self.unhooked.insert(name.clone(), index);
            }
        }
    }

    pub fn merge(&mut self, other: PluginHookLinks) {
        self.names.extend(other.names);
        self.unhooked.extend(other.unhooked);
    }
}

/// Go `kernelRuleRuntime`, with the optional interfaces Go finds by type
/// assertion as `as_*` accessors.
pub trait KernelRuleRuntime: Send + Sync {
    fn available(&self) -> (bool, String);
    fn reconcile(&self, rules: &[Rule]) -> Result<KernelRuleApplyResults>;
    fn snapshot_stats(&self) -> Result<KernelRuleStatsSnapshot>;
    fn maintain(&self) -> Result<()>;
    fn snapshot_assignments(&self) -> BTreeMap<i64, String>;
    fn close(&self) -> Result<()>;

    /// Not in Go: a bridge learned, moved or forgot a station. The netlink
    /// monitor calls it for every forwarding database event; it must not
    /// wait for a reconcile.
    fn note_bridge_fdb(&self, _deleted: bool, _entry: &BridgeFdbEntry) {}
    /// Not in Go: a link changed or went away (`deleted`); the event says
    /// whether it is a bridge or a VLAN device and names its master. The
    /// netlink monitor calls it for every link event, like
    /// `note_bridge_fdb`.
    fn note_bridge_link(&self, _link_index: i32, _deleted: bool, _master_index: i32, _bridge_or_vlan: bool) {}
    /// Not in Go: a qdisc was added to, changed on or deleted from a link;
    /// `parent` is its parent handle (`TC_H_ROOT` for the link's root). The
    /// netlink monitor calls it for every qdisc event, like `note_bridge_fdb`.
    fn note_bridge_qdisc(&self, _link_index: i32, _parent: u32) {}
    /// Not in Go: the interfaces the forwarding programs are attached to.
    fn forwarding_link_indexes(&self) -> Vec<i64> {
        Vec::new()
    }
    /// Not in Go: where the plugin hooks run, looked up now (netlink). It
    /// may wait for a reconcile.
    fn plugin_hook_links(&self) -> PluginHookLinks {
        PluginHookLinks::default()
    }
    /// Not in Go: no plugin of the catalog has a hook that would run here,
    /// so there is no interface to wait for either.
    fn forget_waiting_plugin_hooks(&self) {}
    /// Not in Go: a link's root qdisc, or a filter on one, was added,
    /// changed or deleted, so a shaper may have started or stopped telling
    /// LAN hosts apart (crate::lan_sender_mark_linux).
    fn note_shaper_classifiers(&self) {}
    /// Not in Go: the live flows by terminal-table index (flows that count
    /// toward the rules' live connections and carry a terminal), read from
    /// the flow maps on demand (docs/DEVICES.md 7.4). None when the engine
    /// keeps no terminal in its flows.
    fn count_flows_by_terminal(&self) -> Result<Option<BTreeMap<u32, u64>>> {
        Ok(None)
    }

    /// `rt.(kernelReconcileProgressRuntime)`.
    fn as_reconcile_progress(&self) -> Option<&dyn KernelReconcileProgressRuntime> {
        None
    }
    /// `rt.(kernelPathHoldReleaser)`.
    fn as_path_hold_releaser(&self) -> Option<&dyn KernelPathHoldReleaser> {
        None
    }
    /// `rt.(kernelRuleRuntimeWithPluginCatalog)`.
    fn as_with_plugin_catalog(&self) -> Option<&dyn KernelRuleRuntimeWithPluginCatalog> {
        None
    }
    /// The egress targets, flow eviction and policy accounting of the
    /// engine (crate::dataplane_policy).
    fn as_policy(&self) -> Option<&dyn crate::dataplane_policy::KernelPolicyRuntime> {
        None
    }
    /// `rt.(kernelRuleSupportRuntime)`.
    fn as_rule_support(&self) -> Option<&dyn KernelRuleSupportRuntime> {
        None
    }
    /// `rt.(pluginRuntimeDataApplier)` (plugin_runtime_update.go): a kernel
    /// runtime that applies plugin resource data and actions. None of the
    /// daemon's does (none did in Go); tests give one.
    fn as_plugin_runtime_data_applier(&self) -> Option<&dyn crate::plugin_control_runtime::PluginRuntimeDataApplier> {
        None
    }
    /// `rt.(kernelHandoffRetentionRuntime)`.
    fn as_handoff_retention(&self) -> Option<&dyn KernelHandoffRetentionRuntime> {
        None
    }
    /// `rt.(kernelRuleIDSnapshotRuntime)`.
    fn as_rule_id_snapshot(&self) -> Option<&dyn KernelRuleIdSnapshotRuntime> {
        None
    }
    /// `rt.(kernelRetainedAssignmentRuntime)`.
    fn as_retained_assignment(&self) -> Option<&dyn KernelRetainedAssignmentRuntime> {
        None
    }
    /// `rt.(kernelRetainedAssignmentRuntimeWithPluginCatalog)`.
    fn as_retained_assignment_with_plugin_catalog(&self) -> Option<&dyn KernelRetainedAssignmentRuntimeWithPluginCatalog> {
        None
    }
    /// The `*linuxKernelRuleRuntime` and `*xdpKernelRuleRuntime` cases of
    /// Go's type switch in kernel_runtime_view_linux.go: an engine that
    /// renders its own view.
    fn as_engine_view(&self) -> Option<&dyn crate::kernel_runtime_view::KernelEngineRuntimeViewer> {
        None
    }
    /// The `*orderedKernelRuleRuntime` case of that switch.
    fn as_ordered_view(&self) -> Option<&dyn crate::kernel_runtime_view::KernelOrderedRuntimeViewer> {
        None
    }
    /// `rt.(kernelPressureAwareRuntime)`.
    fn as_pressure_aware(&self) -> Option<&dyn crate::kernel_runtime_pressure::KernelPressureAwareRuntime> {
        None
    }
    /// `rt.(kernelAttachmentHealthRuntime)`.
    fn as_attachment_health(&self) -> Option<&dyn crate::kernel_runtime_recovery::KernelAttachmentHealthRuntime> {
        None
    }
    /// `rt.(kernelAttachmentHealRuntime)`.
    fn as_attachment_heal(&self) -> Option<&dyn crate::kernel_runtime_recovery::KernelAttachmentHealRuntime> {
        None
    }
    /// `rt.(kernelXDPPluginYielder)` (kernel_runtime_chain_linux.go).
    fn as_xdp_plugin_yielder(&self) -> Option<&dyn KernelXDPPluginYielder> {
        None
    }
    /// `rt.(pluginPipelineRuntime)` (plugin_dataplane.go): the TC engine
    /// (kernel_plugin_pipeline_linux.go) and the ordered runtime.
    fn as_plugin_pipeline(&self) -> Option<&dyn crate::plugin_dataplane::PluginPipelineRuntime> {
        None
    }
    /// The plugin eBPF map controllers it implements (plugin_ebpf_maps.go).
    fn plugin_map_controllers(&self) -> crate::plugin_ebpf_maps::PluginEBPFMapControllers<'_> {
        Default::default()
    }
    /// `rt.(pluginObjectRefSource)` (plugin_map_handoff_linux.go): the
    /// plugin objects the engine holds, for the hot-restart map handoff.
    #[cfg(target_os = "linux")]
    fn plugin_object_refs_for_handoff(&self) -> Vec<crate::plugin_dataplane_linux::LoadedPluginObjectRef> {
        Vec::new()
    }
    /// The TC engine's collection while it runs with the terminal table
    /// (crate::device_table): the device table manager programs its maps.
    /// It waits for a reconcile in progress.
    #[cfg(target_os = "linux")]
    fn device_table_collection(&self) -> Option<Arc<veer_ebpf::Collection>> {
        None
    }
    /// The collections the engines have loaded, with the engine's name, for
    /// the owner labels of the kernel memory view (crate::kernel_memory).
    /// Does not wait for a reconcile: an engine in the middle of one is
    /// left out.
    #[cfg(target_os = "linux")]
    fn loaded_engine_collections(&self) -> Vec<(String, Arc<veer_ebpf::Collection>)> {
        Vec::new()
    }
    /// Has the TC engine call `hook` with each collection it builds while
    /// it runs with the terminal table, before the collection's programs
    /// attach: the devices' limits and blocks are in the maps before the
    /// first packet meets them.
    #[cfg(target_os = "linux")]
    fn set_device_table_hook(&self, _hook: DeviceTableHook) {}
    /// The IPv6 addresses or routes of this host changed: what the terminal
    /// table takes for local traffic may be another
    /// (crate::kernel_device_v6_linux). It reads the routes and blocks, for
    /// the time of a reconcile too.
    #[cfg(target_os = "linux")]
    fn refresh_device_nets_v6(&self) {}
    /// Puts back the devices' IPv6 programs that lost their place, which the
    /// engine's own attachment health does not cover: without them only
    /// what the terminal table does for IPv6 stands still.
    #[cfg(target_os = "linux")]
    fn repair_device_v6(&self) {}
    /// `rt.(pluginEBPFStateMigrationRuntime)` (plugin_state_map_migration_linux.go):
    /// the TC engine.
    fn as_plugin_ebpf_state_migration_runtime(&self) -> Option<&dyn crate::plugin_state_map_migration::PluginEBPFStateMigrationRuntime> {
        None
    }
    /// `rt.(kernelCoreEnginePinReporter)` (plugin_control_attachments.go):
    /// the ordered runtime.
    fn as_core_engine_pin_reporter(&self) -> Option<&dyn KernelCoreEnginePinReporter> {
        None
    }
}

/// Go `kernelCoreEnginePinReporter` (plugin_control_attachments.go): the
/// ordered kernel runtime reports whether active plugin hooks restricted
/// the core forwarding rules to the TC engine.
pub trait KernelCoreEnginePinReporter {
    fn core_engine_pinned_to_tc(&self) -> bool;
}

/// Go `kernelXDPPluginYielder` (kernel_runtime_chain_linux.go): an engine
/// that can let go of its interfaces for XDP plugin hooks.
pub trait KernelXDPPluginYielder {
    fn yield_to_xdp_plugin_hooks(&self);
}

/// Go `kernelPathHoldReleaser`: reports that a rule kept on an out path by
/// its live sessions may now move; the caller should reconcile again.
pub trait KernelPathHoldReleaser {
    fn take_kernel_path_hold_release(&self) -> bool;
}

/// Go `kernelRuleRuntimeWithPluginCatalog`.
pub trait KernelRuleRuntimeWithPluginCatalog {
    fn reconcile_with_plugin_catalog(&self, rules: &[Rule], catalog: &PluginCatalog) -> Result<KernelRuleApplyResults>;
}

/// Go `kernelRuleSupportRuntime`.
pub trait KernelRuleSupportRuntime {
    fn supports_rule(&self, rule: &Rule) -> (bool, String);
}

/// Go `kernelHandoffRetentionRuntime`.
pub trait KernelHandoffRetentionRuntime {
    fn retained_kernel_rule_candidates(&self, rule: &Rule) -> (Vec<Rule>, bool);
    fn retained_kernel_range_candidates(&self, pr: &PortRange) -> (Vec<Rule>, bool);
    fn retained_kernel_egress_nat_candidates(&self, item: &EgressNAT) -> (Vec<Rule>, bool);
}

/// Go `kernelRuleIDSnapshotRuntime`.
pub trait KernelRuleIdSnapshotRuntime {
    fn snapshot_kernel_candidate_rules(&self) -> Vec<Rule>;
}

/// Go `kernelRetainedAssignmentRuntime`.
pub trait KernelRetainedAssignmentRuntime {
    fn reconcile_retaining_assignments(
        &self,
        retained_by_engine: &BTreeMap<String, Vec<Rule>>,
        new_rules: &[Rule],
    ) -> Result<KernelRuleApplyResults>;
}

/// Go `kernelRetainedAssignmentRuntimeWithPluginCatalog`.
pub trait KernelRetainedAssignmentRuntimeWithPluginCatalog {
    fn reconcile_retaining_assignments_with_plugin_catalog(
        &self,
        retained_by_engine: &BTreeMap<String, Vec<Rule>>,
        new_rules: &[Rule],
        catalog: &PluginCatalog,
    ) -> Result<KernelRuleApplyResults>;
}

/// Go `newKernelRuleRuntime`. Go returns an interface that is never nil
/// here; the `Option` matches what the ProcessManager stores.
#[cfg(target_os = "linux")]
pub fn new_kernel_rule_runtime(cfg: &Config) -> Option<Arc<dyn KernelRuleRuntime>> {
    Some(crate::kernel_runtime_linux::new_kernel_rule_runtime(Some(cfg)))
}

/// Go `newKernelRuleRuntime` (kernel_runtime_other.go).
#[cfg(not(target_os = "linux"))]
pub fn new_kernel_rule_runtime(_cfg: &Config) -> Option<Arc<dyn KernelRuleRuntime>> {
    Some(Arc::new(UnavailableKernelRuleRuntime { reason: "kernel dataplane requires Linux".to_string() }))
}

/// Go `resolveKernelTransientFallbackBackendMAC` (the Linux one is in
/// kernel_runtime_linux).
#[cfg(target_os = "linux")]
pub use crate::kernel_runtime_linux::resolve_kernel_transient_fallback_backend_mac;

#[cfg(not(target_os = "linux"))]
pub use other::*;

/// The rest of kernel_runtime_other.go, with its `newManagedNetworkRuntime`,
/// `newIPv6AssignmentRuntime` and `userspaceWorkerPreserveOnClose` (procmgr.rs
/// re-exports them; on Linux they are managed_network_runtime_linux.rs and
/// ipv6_assignment_runtime_linux.rs). The
/// ProcessManager's `startKernelNetlinkMonitor`/`stopKernelNetlinkMonitor`
/// are the no-ops below (Linux: procmgr_kernel_netlink_linux.rs).
#[cfg(not(target_os = "linux"))]
mod other {
    use std::collections::BTreeMap;
    use std::sync::Arc;

    use anyhow::Result;

    use super::*;
    use crate::ipv6_assignment_runtime::Ipv6AssignmentRuntime;
    use crate::managed_network_runtime::ManagedNetworkRuntime;
    use crate::procmgr::pending::KernelNetlinkRecoveryTrigger;

    /// Go `unavailableKernelRuleRuntime`.
    #[derive(Debug, Clone, Default)]
    pub struct UnavailableKernelRuleRuntime {
        pub reason: String,
    }

    impl KernelRuleRuntime for UnavailableKernelRuleRuntime {
        fn available(&self) -> (bool, String) {
            (false, self.reason.clone())
        }

        fn reconcile(&self, rules: &[Rule]) -> Result<KernelRuleApplyResults> {
            Ok(rules.iter().map(|rule| (rule.id, KernelRuleApplyResult::error(self.reason.clone()))).collect())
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

    impl KernelRuleSupportRuntime for UnavailableKernelRuleRuntime {
        fn supports_rule(&self, _rule: &Rule) -> (bool, String) {
            (false, self.reason.clone())
        }
    }

    /// Go `resolveKernelTransientFallbackBackendMAC`.
    pub fn resolve_kernel_transient_fallback_backend_mac(_rule: &Rule, _reason_class: &str) -> String {
        String::new()
    }

    /// Go `newManagedNetworkRuntime`: none.
    pub fn new_managed_network_runtime() -> Option<Arc<dyn ManagedNetworkRuntime>> {
        None
    }

    /// Go `managedNetworkPreserveStateOnClose`.
    pub fn managed_network_preserve_state_on_close() -> bool {
        false
    }

    /// Go `newIPv6AssignmentRuntime`: none.
    pub fn new_ipv6_assignment_runtime() -> Option<Arc<dyn Ipv6AssignmentRuntime>> {
        None
    }

    /// Go `userspaceWorkerPreserveOnClose`.
    pub fn userspace_worker_preserve_on_close() -> bool {
        false
    }

    /// Go `normalizeKernelNetlinkRecoveryTrigger`: unchanged.
    pub fn normalize_kernel_netlink_recovery_trigger(trigger: KernelNetlinkRecoveryTrigger) -> KernelNetlinkRecoveryTrigger {
        trigger
    }

    impl crate::procmgr::ProcessManager {
        /// Go `startKernelNetlinkMonitor` (kernel_runtime_other.go): no
        /// netlink off Linux.
        pub fn start_kernel_netlink_monitor(self: &Arc<Self>) {}

        /// Go `stopKernelNetlinkMonitor` (kernel_runtime_other.go).
        pub fn stop_kernel_netlink_monitor(&self) {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // kernel_reconcile_gate_test.go TestKernelReconcileGateCountsNestedReconciles.
    #[test]
    fn kernel_reconcile_gate_counts_nested_reconciles() {
        let gate = KernelReconcileGate::default();
        assert!(!gate.active(), "a fresh gate is active");
        let end_outer = gate.begin();
        let end_inner = gate.begin();
        drop(end_inner);
        assert!(gate.active(), "the gate went inactive while the outer reconcile still runs");
        drop(end_outer);
        assert!(!gate.active(), "the gate stayed active after every reconcile ended");
    }

    struct Progress(bool);

    impl KernelReconcileProgressRuntime for Progress {
        fn reconcile_in_progress(&self) -> bool {
            self.0
        }
    }

    impl KernelRuleRuntime for Progress {
        fn available(&self) -> (bool, String) {
            (true, String::new())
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
        fn as_reconcile_progress(&self) -> Option<&dyn KernelReconcileProgressRuntime> {
            Some(self)
        }
    }

    #[test]
    fn reconcile_in_progress_follows_the_optional_interface() {
        assert!(!kernel_runtime_reconcile_in_progress(None));
        assert!(kernel_runtime_reconcile_in_progress(Some(&Progress(true))));
        assert!(!kernel_runtime_reconcile_in_progress(Some(&Progress(false))));
    }

    #[test]
    fn empty_stats_snapshot_is_the_default() {
        assert!(empty_kernel_rule_stats_snapshot().by_rule_id.is_empty());
        assert_eq!(empty_kernel_rule_stats_snapshot(), KernelRuleStatsSnapshot::default());
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn unavailable_runtime_reports_linux_requirement() {
        let rt = new_kernel_rule_runtime(&Config::default()).unwrap();
        let (ok, reason) = rt.available();
        assert!(!ok);
        assert_eq!(reason, "kernel dataplane requires Linux");
        let rules = vec![Rule { id: 7, ..Default::default() }, Rule { id: 9, ..Default::default() }];
        let results = rt.reconcile(&rules).unwrap();
        assert_eq!(results.len(), 2);
        assert_eq!(results[&7], KernelRuleApplyResult::error("kernel dataplane requires Linux"));
        assert!(rt.snapshot_stats().unwrap().by_rule_id.is_empty());
        assert!(rt.snapshot_assignments().is_empty());
        assert!(rt.maintain().is_ok() && rt.close().is_ok());
        let (supported, why) = rt.as_rule_support().unwrap().supports_rule(&rules[0]);
        assert!(!supported && why == "kernel dataplane requires Linux");
        assert!(!kernel_runtime_reconcile_in_progress(Some(rt.as_ref())));
    }

    #[test]
    fn engine_order_normalizes_like_go() {
        let order = |values: &[&str]| -> Vec<String> {
            normalize_kernel_engine_order(&values.iter().map(|s| s.to_string()).collect::<Vec<_>>()).iter().cloned().collect()
        };
        assert_eq!(order(&[]), vec!["tc"]);
        let xdp_tc: &[&str] = if crate::edition::XDP { &["xdp", "tc"] } else { &["tc"] };
        assert_eq!(order(&[" XDP ", "tc", "xdp", "bogus"]), xdp_tc);
        assert_eq!(order(&["bogus"]), vec!["tc"]);
        assert_eq!(order(&["xdp"]), if crate::edition::XDP { vec!["xdp"] } else { vec!["tc"] });
    }
}
