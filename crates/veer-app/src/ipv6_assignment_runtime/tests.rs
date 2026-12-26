//! Port of ipv6_assignment_runtime_test.go and
//! ipv6_assignment_route_sweep_test.go, with
//! TestRedistributeWorkersReconcilesIPv6Assignments (procmgr.go's
//! redistributeWorkers) at the end; TestStopAllClosesIPv6AssignmentRuntime
//! is in procmgr_shutdown/tests.rs.

use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;

use veer_gocompat::json::GoSlice;
use veer_netservice::IPv6AssignmentPlan;

use super::*;
use crate::gosync::{Mutex, MutexGuard};
use crate::host_network::HostInterfaceAddress;
use crate::ip_family::IP_FAMILY_IPV6;
use crate::ipv6_assignment::{ipv6_assignment_test_hook_guard, set_load_host_network_interfaces_for_ipv6_assignment_tests, IPV6_ASSIGNMENT_INTENT_DELEGATED_PREFIX};
use crate::managed_network_runtime::MANAGED_NETWORK_IPV6_ASSIGNMENT_MODE_SINGLE128;

/// Go `fakeIPv6AssignmentNetOps` (the recorded calls behind a lock: Go
/// shared the pointer).
#[derive(Default)]
pub(crate) struct FakeOpsState {
    pub forwarding_calls: usize,
    pub forwarding_interfaces: Vec<String>,
    pub accept_ra_interfaces: Vec<String>,
    pub accept_ra_errors: BTreeMap<String, String>,
    pub proxy_ndp_enable: Vec<String>,
    pub ensure_routes: Vec<Ipv6AssignmentRouteSpec>,
    pub delete_routes: Vec<Ipv6AssignmentRouteSpec>,
    pub ensure_addresses: Vec<Ipv6AssignmentAddressSpec>,
    pub delete_addresses: Vec<Ipv6AssignmentAddressSpec>,
    pub ensure_reject_routes: Vec<Ipv6AssignmentRejectRouteSpec>,
    pub delete_reject_routes: Vec<Ipv6AssignmentRejectRouteSpec>,
    pub ensure_proxies: Vec<Ipv6AssignmentProxySpec>,
    pub delete_proxies: Vec<Ipv6AssignmentProxySpec>,
    pub ensure_ras: Vec<Ipv6AssignmentRaConfig>,
    pub ensure_ra_errors: BTreeMap<String, String>,
    pub delete_ras: Vec<String>,
    pub ensure_dhcpv6: Vec<Ipv6AssignmentDhcpv6Config>,
    pub delete_dhcpv6: Vec<String>,
    pub preserve_on_close: bool,
    pub counters: HashMap<String, Ipv6AssignmentRuntimeCounter>,
    pub sweep_scopes: Vec<Vec<Ipv6AssignmentRouteSweepScope>>,
    pub sweep_keeps: Vec<BTreeSet<String>>,
}

#[derive(Default)]
pub(crate) struct FakeOps {
    pub state: Mutex<FakeOpsState>,
    /// Go `fakeIPv6AssignmentRouteSweeperOps` when set.
    pub sweeps: bool,
}

impl FakeOps {
    pub fn st(&self) -> MutexGuard<'_, FakeOpsState> {
        self.state.lock()
    }
}

fn failure(errors: &BTreeMap<String, String>, name: &str) -> Result<()> {
    match errors.get(name) {
        Some(text) => Err(anyhow!("{text}")),
        None => Ok(()),
    }
}

impl Ipv6AssignmentNetOps for FakeOps {
    fn ensure_ipv6_forwarding_enabled(&self) -> Result<()> {
        self.st().forwarding_calls += 1;
        Ok(())
    }
    fn ensure_ipv6_forwarding_enabled_on_interface(&self, name: &str) -> Result<()> {
        self.st().forwarding_interfaces.push(name.into());
        Ok(())
    }
    fn ensure_ipv6_accept_ra_enabled(&self, name: &str) -> Result<()> {
        let mut st = self.st();
        st.accept_ra_interfaces.push(name.into());
        failure(&st.accept_ra_errors, name)
    }
    fn ensure_ipv6_proxy_ndp_enabled(&self, parent: &str) -> Result<()> {
        self.st().proxy_ndp_enable.push(parent.into());
        Ok(())
    }
    fn ensure_ipv6_route(&self, spec: &Ipv6AssignmentRouteSpec) -> Result<()> {
        self.st().ensure_routes.push(spec.clone());
        Ok(())
    }
    fn delete_ipv6_route(&self, spec: &Ipv6AssignmentRouteSpec) -> Result<()> {
        self.st().delete_routes.push(spec.clone());
        Ok(())
    }
    fn ensure_ipv6_address(&self, spec: &Ipv6AssignmentAddressSpec) -> Result<()> {
        self.st().ensure_addresses.push(spec.clone());
        Ok(())
    }
    fn delete_ipv6_address(&self, spec: &Ipv6AssignmentAddressSpec) -> Result<()> {
        self.st().delete_addresses.push(spec.clone());
        Ok(())
    }
    fn ensure_ipv6_reject_route(&self, spec: &Ipv6AssignmentRejectRouteSpec) -> Result<()> {
        self.st().ensure_reject_routes.push(spec.clone());
        Ok(())
    }
    fn delete_ipv6_reject_route(&self, spec: &Ipv6AssignmentRejectRouteSpec) -> Result<()> {
        self.st().delete_reject_routes.push(spec.clone());
        Ok(())
    }
    fn ensure_ipv6_proxy(&self, spec: &Ipv6AssignmentProxySpec) -> Result<()> {
        self.st().ensure_proxies.push(spec.clone());
        Ok(())
    }
    fn delete_ipv6_proxy(&self, spec: &Ipv6AssignmentProxySpec) -> Result<()> {
        self.st().delete_proxies.push(spec.clone());
        Ok(())
    }
    fn ensure_ipv6_ra(&self, config: &Ipv6AssignmentRaConfig) -> Result<()> {
        let mut st = self.st();
        st.ensure_ras.push(config.clone());
        failure(&st.ensure_ra_errors, &config.target_interface)
    }
    fn delete_ipv6_ra(&self, target: &str) -> Result<()> {
        self.st().delete_ras.push(target.into());
        Ok(())
    }
    fn ensure_ipv6_dhcpv6(&self, config: &Ipv6AssignmentDhcpv6Config) -> Result<()> {
        self.st().ensure_dhcpv6.push(config.clone());
        Ok(())
    }
    fn delete_ipv6_dhcpv6(&self, target: &str) -> Result<()> {
        self.st().delete_dhcpv6.push(target.into());
        Ok(())
    }
    fn snapshot_ipv6_assignment_counters(&self) -> HashMap<String, Ipv6AssignmentRuntimeCounter> {
        self.st().counters.clone()
    }
}

impl Ipv6AssignmentClosePreserver for FakeOps {
    fn preserve_ipv6_assignment_state_on_close(&self) -> bool {
        self.st().preserve_on_close
    }
}

impl Ipv6AssignmentRouteSweeper for FakeOps {
    fn sweep_ipv6_assignment_routes(&self, scopes: &[Ipv6AssignmentRouteSweepScope], keep: &BTreeSet<String>) -> Result<()> {
        let mut st = self.st();
        st.sweep_scopes.push(scopes.to_vec());
        st.sweep_keeps.push(keep.clone());
        Ok(())
    }
}

impl Ipv6AssignmentNetOpsExt for FakeOps {
    fn as_close_preserver(&self) -> Option<&dyn Ipv6AssignmentClosePreserver> {
        Some(self)
    }
    fn as_route_sweeper(&self) -> Option<&dyn Ipv6AssignmentRouteSweeper> {
        if self.sweeps {
            Some(self)
        } else {
            None
        }
    }
}

fn runtime(ops: FakeOps) -> (Arc<FakeOps>, ManagedIpv6AssignmentRuntime) {
    let ops = Arc::new(ops);
    let rt = new_managed_ipv6_assignment_runtime(ops.clone());
    (ops, rt)
}

/// Sets the host inventory hook for the guard's lifetime.
struct HostHook(#[allow(dead_code)] MutexGuard<'static, ()>);

impl HostHook {
    fn set(result: std::result::Result<Vec<HostNetworkInterface>, &'static str>) -> HostHook {
        let guard = ipv6_assignment_test_hook_guard();
        set_load_host_network_interfaces_for_ipv6_assignment_tests(Some(Arc::new(move || result.clone().map_err(|text| anyhow!("{text}")))));
        HostHook(guard)
    }
}

impl Drop for HostHook {
    fn drop(&mut self) {
        set_load_host_network_interfaces_for_ipv6_assignment_tests(None);
    }
}

fn host(name: &str, addrs: &[(&str, &str)]) -> HostNetworkInterface {
    HostNetworkInterface {
        name: name.into(),
        addresses: GoSlice::from_vec(
            addrs.iter().map(|(ip, cidr)| HostInterfaceAddress { family: IP_FAMILY_IPV6.into(), ip: ip.to_string(), cidr: cidr.to_string(), prefix_len: 64 }).collect(),
        ),
        ..Default::default()
    }
}

fn assignment(id: i64, parent: &str, target: &str, parent_prefix: &str, assigned: &str) -> IPv6Assignment {
    IPv6Assignment {
        id,
        parent_interface: parent.into(),
        target_interface: target.into(),
        parent_prefix: parent_prefix.into(),
        assigned_prefix: assigned.into(),
        enabled: true,
        ..Default::default()
    }
}

/// Go `reconcileIPv6RuntimeStateForTest`.
fn seed_runtime_state(rt: &ManagedIpv6AssignmentRuntime) {
    rt.inner
        .reconcile(
            &[IPv6AssignmentPlan {
                id: 1,
                parent_interface: "vmbr0".into(),
                target_interface: "tap100i0".into(),
                parent_prefix: "2402:db8::/64".into(),
                assigned_prefix: "2402:db8::10/128".into(),
                assigned_address: "2402:db8::10".into(),
                proxy_address: "2402:db8::10".into(),
                needs_forwarding: true,
                needs_proxy_ndp: true,
                needs_ra: true,
                is_single_address: true,
                ..Default::default()
            }],
            &[],
        )
        .expect("seed runtime state");
}

// TestBuildIPv6AssignmentRuntimePlanSingleAddressUsesProxyNDP.
#[test]
fn build_plan_single_address_uses_proxy_ndp() {
    let plan = build_ipv6_assignment_runtime_plan(&assignment(1, "vmbr0", "tap100i0", "2402:db8::/64", "2402:db8::10/128")).unwrap();
    assert!(plan.needs_forwarding && plan.needs_proxy_ndp && !plan.needs_ra_dvertise);
    assert_eq!(plan.proxy_address, "2402:db8::10");
    assert_eq!(plan.intent.kind, IPV6_ASSIGNMENT_INTENT_SINGLE_ADDRESS);
}

// TestManagedIPv6AssignmentRuntimeReconcilesPluginRoutedPDState.
#[test]
fn reconciles_plugin_routed_pd_state() {
    let (ops, rt) = runtime(FakeOps::default());
    let item = IPv6Assignment {
        upstream_routed: true,
        gateway_cidr: "240e:390:6aad:d555::1/60".into(),
        reject_prefix: "240e:390:6aad:d550::/60".into(),
        dns_servers: GoSlice::from_vec(vec!["2400:3200::1".into()]),
        ..assignment(81, "veerlocal0", "br-lan", "240e:390:6aad:d550::/60", "240e:390:6aad:d555::/64")
    };
    rt.reconcile(&[item]).expect("Reconcile(routed PD)");
    {
        let st = ops.st();
        assert_eq!(st.ensure_addresses, vec![Ipv6AssignmentAddressSpec { target_interface: "br-lan".into(), cidr: "240e:390:6aad:d555::1/60".into() }]);
        assert_eq!(st.ensure_reject_routes.len(), 1);
        assert_eq!(st.ensure_reject_routes[0].prefix, "240e:390:6aad:d550::/60");
        assert_eq!(st.ensure_routes, vec![Ipv6AssignmentRouteSpec { prefix: "240e:390:6aad:d555::/64".into(), target_interface: "br-lan".into() }]);
        assert_eq!(st.ensure_ras.len(), 1);
        assert_eq!(st.ensure_ras[0].prefixes, vec!["240e:390:6aad:d555::/64".to_string()]);
        assert_eq!(st.ensure_ras[0].dns_servers, vec!["2400:3200::1".to_string()]);
        assert!(st.ensure_proxies.is_empty(), "ensureProxies = {:?}, want none for routed PD", st.ensure_proxies);
    }
    rt.reconcile(&[]).expect("Reconcile(nil)");
    let st = ops.st();
    assert_eq!((st.delete_addresses.len(), st.delete_reject_routes.len(), st.delete_routes.len(), st.delete_ras.len()), (1, 1, 1, 1));
}

// TestBuildIPv6AssignmentRuntimePlanDelegatedPrefixUsesRouteOnly.
#[test]
fn build_plan_delegated_prefix_uses_route_only() {
    let plan = build_ipv6_assignment_runtime_plan(&assignment(2, "vmbr0", "tap101i0", "2402:db8:100::/48", "2402:db8:100:1::/64")).unwrap();
    assert!(plan.needs_forwarding && !plan.needs_proxy_ndp && plan.needs_ra_dvertise);
    assert_eq!(plan.intent.kind, IPV6_ASSIGNMENT_INTENT_DELEGATED_PREFIX);
    assert_eq!(plan.intent.addressing, IPV6_ASSIGNMENT_ADDRESSING_SLAAC_RECOMMENDED);
}

#[test]
fn build_plan_errors_match_go() {
    let check = |item: IPv6Assignment, want: &str| assert_eq!(format!("{:#}", build_ipv6_assignment_runtime_plan(&item).unwrap_err()), want);
    check(assignment(3, "", "tap1", "2402:db8::/64", "2402:db8::1/128"), "assignment #3 missing parent interface");
    check(assignment(3, "vmbr0", " ", "2402:db8::/64", "2402:db8::1/128"), "assignment #3 missing target interface");
    check(assignment(3, "vmbr0", "tap1", "bad", "2402:db8::1/128"), "assignment #3 invalid parent_prefix: must be a valid IPv6 CIDR prefix");
    check(assignment(3, "vmbr0", "tap1", "2402:db8::/64", ""), "assignment #3 invalid assigned prefix: is required");
    check(assignment(3, "vmbr0", "tap1", "2402:db8::/64", "2402:db9::1/128"), "assignment #3 assigned prefix 2402:db9::1/128 is outside parent prefix 2402:db8::/64");
}

// TestManagedIPv6AssignmentRuntimeReconcileCleansUpRemovedState.
#[test]
fn reconcile_cleans_up_removed_state() {
    let _hook = HostHook::set(Ok(Vec::new()));
    let (ops, rt) = runtime(FakeOps::default());
    let mut first = assignment(1, "vmbr0", "tap100i0", "2402:db8::/64", "2402:db8::10/128");
    first.dns_servers = GoSlice::from_vec(vec!["2001:4860:4860::8888".into()]);
    rt.reconcile(&[first]).expect("first Reconcile()");
    {
        let mut st = ops.st();
        assert_eq!(st.forwarding_calls, 1);
        assert!(st.ensure_routes.len() == 1 && st.ensure_routes[0].prefix == "2402:db8::10/128", "{:?}", st.ensure_routes);
        assert!(st.ensure_proxies.len() == 1 && st.ensure_proxies[0].address == "2402:db8::10");
        assert!(st.ensure_ras.len() == 1 && st.ensure_ras[0].managed && st.ensure_ras[0].target_interface == "tap100i0");
        assert_eq!(st.forwarding_interfaces.len(), 2, "forwarding interfaces = {:?}", st.forwarding_interfaces);
        assert_eq!(st.accept_ra_interfaces, vec!["vmbr0".to_string()]);
        assert_eq!(st.ensure_ras[0].routes, vec!["2402:db8::/64".to_string()]);
        assert!(st.ensure_dhcpv6.len() == 1 && st.ensure_dhcpv6[0].target_interface == "tap100i0" && st.ensure_dhcpv6[0].addresses == vec!["2402:db8::10".to_string()]);
        assert!(st.ensure_dhcpv6[0].dns_servers == vec!["2001:4860:4860::8888".to_string()] && st.ensure_ras[0].dns_servers.len() == 1);
        st.ensure_routes.clear();
        st.ensure_proxies.clear();
        st.ensure_ras.clear();
        st.ensure_dhcpv6.clear();
    }
    rt.reconcile(&[assignment(2, "vmbr0", "tap101i0", "2402:db8:100::/48", "2402:db8:100:1::/64")]).expect("second Reconcile()");
    let st = ops.st();
    assert!(st.ensure_routes.len() == 1 && st.ensure_routes[0].prefix == "2402:db8:100:1::/64");
    assert!(st.ensure_ras.len() == 1 && st.ensure_ras[0].target_interface == "tap101i0" && st.ensure_ras[0].prefixes == vec!["2402:db8:100:1::/64".to_string()]);
    assert!(st.ensure_dhcpv6.is_empty() && st.ensure_proxies.is_empty());
    assert!(st.delete_routes.len() == 1 && st.delete_routes[0].prefix == "2402:db8::10/128");
    assert!(st.delete_proxies.len() == 1 && st.delete_proxies[0].address == "2402:db8::10");
    assert_eq!(st.delete_ras, vec!["tap100i0".to_string()]);
    assert_eq!(st.delete_dhcpv6, vec!["tap100i0".to_string()]);
}

// TestManagedIPv6AssignmentRuntimePreservesStateWhenHostInventoryFails.
#[test]
fn preserves_state_when_host_inventory_fails() {
    let _hook = HostHook::set(Err("inventory unavailable"));
    let (ops, rt) = runtime(FakeOps::default());
    seed_runtime_state(&rt);
    let err = rt.reconcile(&[assignment(1, "vmbr0", "tap100i0", "2402:db8::/64", "2402:db8::10/128")]).unwrap_err();
    assert!(format!("{err:#}").contains("load host interfaces for ipv6 resolution: inventory unavailable"), "{err:#}");
    {
        let st = ops.st();
        assert!(st.delete_routes.is_empty() && st.delete_proxies.is_empty() && st.delete_ras.is_empty() && st.delete_dhcpv6.is_empty());
    }
    assert_eq!(rt.snapshot_stats().len(), 1);
}

// TestManagedIPv6AssignmentRuntimeReconcileFollowsCurrentParentPrefix.
#[test]
fn reconcile_follows_current_parent_prefix() {
    let _hook = HostHook::set(Ok(vec![host("vmbr0", &[("2402:db8:200::1", "2402:db8:200::/64")])]));
    let (ops, rt) = runtime(FakeOps::default());
    rt.reconcile(&[assignment(1, "vmbr0", "tap100i0", "2402:db8:100::/64", "2402:db8:100::1234/128")]).unwrap();
    let st = ops.st();
    assert!(st.ensure_routes.len() == 1 && st.ensure_routes[0].prefix == "2402:db8:200::1234/128", "{:?}", st.ensure_routes);
    assert!(st.ensure_proxies.len() == 1 && st.ensure_proxies[0].address == "2402:db8:200::1234");
    assert!(st.ensure_ras.len() == 1 && st.ensure_ras[0].routes == vec!["2402:db8:200::/64".to_string()]);
    assert!(st.ensure_dhcpv6.len() == 1 && st.ensure_dhcpv6[0].addresses == vec!["2402:db8:200::1234".to_string()]);
}

// TestManagedIPv6AssignmentRuntimeReconcilePrefersSameParentPrefixClass.
#[test]
fn reconcile_prefers_same_parent_prefix_class() {
    let _hook = HostHook::set(Ok(vec![host("eno1", &[("240e:390:6cee:f541::1", "240e:390:6cee:f541::/64"), ("fd7b:90b5:394d:1::1", "fd7b:90b5:394d:1::/64")])]));
    let (ops, rt) = runtime(FakeOps::default());
    rt.reconcile(&[assignment(1, "eno1", "tap100i0", "240e:390:6cee:f540::/64", "240e:390:6cee:f540::48f/128")]).unwrap();
    let st = ops.st();
    assert!(st.ensure_routes.len() == 1 && st.ensure_routes[0].prefix == "240e:390:6cee:f541::48f/128");
    assert!(st.ensure_proxies.len() == 1 && st.ensure_proxies[0].address == "240e:390:6cee:f541::48f");
}

// TestManagedIPv6AssignmentRuntimeReconcileRejectsAmbiguousCurrentParentPrefix.
#[test]
fn reconcile_rejects_ambiguous_current_parent_prefix() {
    let _hook = HostHook::set(Ok(vec![host("vmbr0", &[("2402:db8:200::1", "2402:db8:200::/64"), ("2402:db8:300::1", "2402:db8:300::/64")])]));
    let (ops, rt) = runtime(FakeOps::default());
    let err = rt.reconcile(&[assignment(1, "vmbr0", "tap100i0", "2402:db8:100::/64", "2402:db8:100::1234/128")]).unwrap_err();
    assert!(format!("{err:#}").contains("multiple current matching IPv6 /64 prefixes exist"), "{err:#}");
    let st = ops.st();
    assert!(st.ensure_routes.is_empty() && st.ensure_proxies.is_empty() && st.ensure_ras.is_empty() && st.ensure_dhcpv6.is_empty());
}

fn running_counters(both: bool) -> HashMap<String, Ipv6AssignmentRuntimeCounter> {
    let running = |dhcp: bool| Ipv6AssignmentRuntimeCounter { ra_status: "running".into(), dhcpv6_status: if dhcp { "running".into() } else { String::new() }, ..Default::default() };
    HashMap::from([("tap100i0".to_string(), running(true)), ("tap200i0".to_string(), running(both))])
}

// TestManagedIPv6AssignmentRuntimeReconcileScopesTargetRuntimeErrors.
#[test]
fn reconcile_scopes_target_runtime_errors() {
    let _hook = HostHook::set(Ok(Vec::new()));
    let ops = FakeOps::default();
    {
        let mut st = ops.st();
        st.ensure_ra_errors.insert("tap100i0".into(), "ra failed".into());
        st.counters = running_counters(false);
    }
    let (_ops, rt) = runtime(ops);
    let err = rt
        .reconcile(&[assignment(1, "vmbr0", "tap100i0", "2402:db8::/64", "2402:db8::10/128"), assignment(2, "vmbr1", "tap200i0", "2402:db8:1::/48", "2402:db8:1:1::/64")])
        .unwrap_err();
    assert!(format!("{err:#}").contains("advertise ipv6 on tap100i0"), "{err:#}");
    let stats = rt.snapshot_stats();
    assert_eq!(stats[&1].runtime_status, "error");
    assert!(stats[&1].runtime_detail.contains("advertise ipv6 on tap100i0"), "{:?}", stats[&1]);
    assert_eq!(stats[&2].runtime_status, "running", "{:?}", stats[&2]);
    assert!(!stats[&2].runtime_detail.contains("tap100i0"));
}

// TestManagedIPv6AssignmentRuntimeReconcileScopesParentInterfaceErrors.
#[test]
fn reconcile_scopes_parent_interface_errors() {
    let _hook = HostHook::set(Ok(Vec::new()));
    let ops = FakeOps::default();
    {
        let mut st = ops.st();
        st.accept_ra_errors.insert("vmbr0".into(), "accept_ra failed".into());
        st.counters = running_counters(true);
    }
    let (_ops, rt) = runtime(ops);
    let err = rt
        .reconcile(&[assignment(1, "vmbr0", "tap100i0", "2402:db8::/64", "2402:db8::10/128"), assignment(2, "vmbr1", "tap200i0", "2402:db8:1::/64", "2402:db8:1::20/128")])
        .unwrap_err();
    assert!(format!("{err:#}").contains("enable ipv6 accept_ra on vmbr0"), "{err:#}");
    let stats = rt.snapshot_stats();
    assert_eq!(stats[&1].runtime_status, "error");
    assert!(stats[&1].runtime_detail.contains("enable ipv6 accept_ra on vmbr0"));
    assert_eq!(stats[&2].runtime_status, "running", "{:?}", stats[&2]);
    assert!(!stats[&2].runtime_detail.contains("vmbr0"));
}

// TestManagedIPv6AssignmentRuntimeCloseRemovesAppliedState.
#[test]
fn close_removes_applied_state() {
    let (ops, rt) = runtime(FakeOps::default());
    seed_runtime_state(&rt);
    rt.close().unwrap();
    let st = ops.st();
    assert!(st.delete_routes.len() == 1 && st.delete_routes[0].prefix == "2402:db8::10/128");
    assert!(st.delete_proxies.len() == 1 && st.delete_proxies[0].address == "2402:db8::10");
    assert_eq!(st.delete_ras, vec!["tap100i0".to_string()]);
    assert_eq!(st.delete_dhcpv6, vec!["tap100i0".to_string()]);
}

// TestManagedIPv6AssignmentRuntimeClosePreservesAppliedStateOnHotRestart.
#[test]
fn close_preserves_applied_state_on_hot_restart() {
    let ops = FakeOps::default();
    ops.st().preserve_on_close = true;
    let (ops, rt) = runtime(ops);
    seed_runtime_state(&rt);
    rt.close().unwrap();
    {
        let st = ops.st();
        assert!(st.delete_routes.is_empty() && st.delete_proxies.is_empty() && st.delete_ras.is_empty() && st.delete_dhcpv6.is_empty());
    }
    assert!(rt.snapshot_stats().is_empty(), "runtime state not cleared after preserve close");
}

// TestManagedIPv6AssignmentRuntimeSnapshotStatsMapsInterfaceCountersToAssignments.
#[test]
fn snapshot_stats_maps_interface_counters_to_assignments() {
    let ops = FakeOps::default();
    ops.st().counters = HashMap::from([
        ("tap100i0".to_string(), Ipv6AssignmentRuntimeCounter { ra_advertisement_count: 9, dhcpv6_reply_count: 4, ..Default::default() }),
        ("tap200i0".to_string(), Ipv6AssignmentRuntimeCounter { ra_advertisement_count: 3, ..Default::default() }),
    ]);
    let (_ops, rt) = runtime(ops);
    let plan = |id: i64, parent: &str, target: &str, parent_prefix: &str, assigned: &str| IPv6AssignmentPlan {
        id,
        parent_interface: parent.into(),
        target_interface: target.into(),
        parent_prefix: parent_prefix.into(),
        assigned_prefix: assigned.into(),
        needs_forwarding: true,
        ..Default::default()
    };
    let mut single = plan(1, "vmbr0", "tap100i0", "2402:db8::/64", "2402:db8::10/128");
    single.assigned_address = "2402:db8::10".into();
    single.proxy_address = "2402:db8::10".into();
    single.needs_proxy_ndp = true;
    single.needs_ra = true;
    single.is_single_address = true;
    let mut delegated = plan(2, "vmbr0", "tap100i0", "2402:db8::/48", "2402:db8:0:1::/64");
    delegated.needs_ra = true;
    rt.inner.reconcile(&[single, delegated, plan(3, "vmbr1", "tap200i0", "2402:db8:1::/48", "2402:db8:1:1::/64")], &[]).expect("seed runtime state");
    let stats = rt.snapshot_stats();
    assert_eq!((stats[&1].ra_advertisement_count, stats[&1].dhcpv6_reply_count), (9, 4));
    assert_eq!((stats[&2].ra_advertisement_count, stats[&2].dhcpv6_reply_count), (9, 0));
    assert_eq!((stats[&3].ra_advertisement_count, stats[&3].dhcpv6_reply_count), (0, 0));
}

// TestCollectIPv6AssignmentInterfaceNamesIgnoresDisabledAssignments.
#[test]
fn collect_interface_names_ignores_disabled_assignments() {
    let (names, count) = collect_ipv6_assignment_interface_names(&[
        IPv6Assignment { parent_interface: "vmbr0".into(), target_interface: "tap100i0".into(), enabled: true, ..Default::default() },
        IPv6Assignment { parent_interface: "vmbr1".into(), target_interface: "tap101i0".into(), enabled: false, ..Default::default() },
    ]);
    assert_eq!(count, 1);
    assert_eq!(names, BTreeSet::from(["tap100i0".to_string(), "vmbr0".to_string()]));
}

// TestProcessManagerShouldRedistributeIPv6AssignmentsForInterface.
#[test]
fn should_redistribute_ipv6_assignments_for_interface() {
    let pm = ProcessManager::bare();
    {
        let mut st = pm.state.lock();
        st.managed.ipv6_assignments_configured = true;
        st.managed.ipv6_assignment_interfaces = BTreeSet::from(["vmbr0".to_string(), "tap100i0".to_string()]);
    }
    assert!(pm.should_redistribute_ipv6_assignments_for_interface("vmbr0"));
    assert!(!pm.should_redistribute_ipv6_assignments_for_interface("eno1"));
    for dynamic in ["fwpr100p0", "fwln100i0", "tap200i0", "veth300i1", ""] {
        assert!(pm.should_redistribute_ipv6_assignments_for_interface(dynamic), "{dynamic:?}");
    }
    pm.state.lock().managed.ipv6_assignments_configured = false;
    assert!(!pm.should_redistribute_ipv6_assignments_for_interface("vmbr0"));
}

// ---- ipv6_assignment_route_sweep_test.go ----

// TestManagedNetworkIPv6RouteSweepScopes.
#[test]
fn managed_network_ipv6_route_sweep_scopes_matches_go() {
    let network = |name: &str, mode: &str, prefix: &str, mutate: fn(&mut ManagedNetwork)| {
        let mut item = ManagedNetwork {
            id: 1,
            name: name.into(),
            enabled: true,
            bridge: name.into(),
            i_pv6_enabled: true,
            i_pv6_parent_interface: "vmbr0".into(),
            i_pv6_parent_prefix: prefix.into(),
            i_pv6_assignment_mode: mode.into(),
            ..Default::default()
        };
        mutate(&mut item);
        item
    };
    let scopes = managed_network_ipv6_route_sweep_scopes(&[
        network("vmbr1", MANAGED_NETWORK_IPV6_ASSIGNMENT_MODE_SINGLE128, "2607:5300:203:7ad3::/64", |_| {}),
        network("vmbr2", MANAGED_NETWORK_IPV6_ASSIGNMENT_MODE_PREFIX64, "2001:db8:100::/56", |_| {}),
        network("off", MANAGED_NETWORK_IPV6_ASSIGNMENT_MODE_SINGLE128, "2001:db8:1::/64", |n| n.enabled = false),
        network("v4only", MANAGED_NETWORK_IPV6_ASSIGNMENT_MODE_SINGLE128, "2001:db8:2::/64", |n| n.i_pv6_enabled = false),
        network("noprefix", MANAGED_NETWORK_IPV6_ASSIGNMENT_MODE_SINGLE128, "", |_| {}),
        // A /64 parent cannot hand out /64 prefixes below itself.
        network("flat", MANAGED_NETWORK_IPV6_ASSIGNMENT_MODE_PREFIX64, "2001:db8:3::/64", |_| {}),
    ]);
    let got: BTreeMap<String, String> =
        scopes.iter().map(|s| (s.bridge.clone(), format!("{}/{} len {}", veer_sys::goip::ip_string(&s.parent_prefix.ip), s.parent_prefix.size().0, s.prefix_len))).collect();
    let want: BTreeMap<String, String> =
        [("vmbr1", "2607:5300:203:7ad3::/64 len 128"), ("vmbr2", "2001:db8:100::/56 len 64")].into_iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
    assert_eq!(got, want);
}

// TestIPv6AssignmentRoutePrefixesInUse.
#[test]
fn ipv6_assignment_route_prefixes_in_use_matches_go() {
    let keep = ipv6_assignment_route_prefixes_in_use(&[
        IPv6Assignment { id: 1, enabled: true, assigned_prefix: "2607:5300:203:7ad3::a/128".into(), ..Default::default() },
        IPv6Assignment { id: 2, enabled: true, address: "2607:5300:203:7ad3:0:0:0:b".into(), prefix_len: 128, ..Default::default() },
        IPv6Assignment { id: 3, enabled: false, assigned_prefix: "2607:5300:203:7ad3::c/128".into(), ..Default::default() },
        IPv6Assignment { id: 4, enabled: true, assigned_prefix: "2001:db8:100:1::/64".into(), ..Default::default() },
    ]);
    assert_eq!(keep, BTreeSet::from(["2607:5300:203:7ad3::a/128".to_string(), "2607:5300:203:7ad3::b/128".to_string(), "2001:db8:100:1::/64".to_string()]));
    let (_, prefix) = veer_sys::goip::parse_cidr("2607:5300:203:7ad3::a/128").unwrap();
    assert!(keep.contains(&ipv6_assignment_route_key(Some(&prefix))), "route keys of a netlink-style prefix and an assignment differ");
}

// TestManagedIPv6AssignmentRuntimeSweepsStaleRoutesOfManagedBridges.
#[test]
fn sweeps_stale_routes_of_managed_bridges() {
    let (ops, rt) = runtime(FakeOps { sweeps: true, ..Default::default() });
    let sweeper = rt.as_stale_route_sweeper().expect("the managed IPv6 assignment runtime cannot sweep stale routes");
    let networks = [ManagedNetwork {
        id: 1,
        name: "guests".into(),
        enabled: true,
        bridge: "vmbr1".into(),
        i_pv6_enabled: true,
        i_pv6_parent_interface: "vmbr0".into(),
        i_pv6_parent_prefix: "2607:5300:203:7ad3::/64".into(),
        i_pv6_assignment_mode: MANAGED_NETWORK_IPV6_ASSIGNMENT_MODE_SINGLE128.into(),
        ..Default::default()
    }];
    let items = [assignment(7, "vmbr0", "tap101i0", "2607:5300:203:7ad3::/64", "2607:5300:203:7ad3::7/128")];
    sweeper.sweep_stale_routes(&networks, &items).unwrap();
    {
        let st = ops.st();
        assert!(st.sweep_scopes.len() == 1 && st.sweep_scopes[0].len() == 1 && st.sweep_scopes[0][0].bridge == "vmbr1" && st.sweep_scopes[0][0].prefix_len == 128);
        assert_eq!(st.sweep_keeps[0], BTreeSet::from(["2607:5300:203:7ad3::7/128".to_string()]));
    }
    // No managed network with IPv6: nothing to sweep, the ops are not called.
    sweeper.sweep_stale_routes(&[], &items).unwrap();
    assert_eq!(ops.st().sweep_scopes.len(), 1);
    // Ops that cannot sweep make it a no-op.
    let (plain_ops, plain) = runtime(FakeOps::default());
    plain.as_stale_route_sweeper().unwrap().sweep_stale_routes(&networks, &items).unwrap();
    assert!(plain_ops.st().sweep_scopes.is_empty());
}

#[test]
fn time_conversion_and_helpers() {
    assert_eq!(go_time_to_system_time(&GoTime::default()), None);
    assert_eq!(go_time_to_system_time(&GoTime::unix(1700000000, 5)), Some(UNIX_EPOCH + Duration::new(1700000000, 5)));
    assert_eq!(sort_and_dedupe_strings(&[" b".into(), "a".into(), "b".into(), " ".into()]), vec!["a".to_string(), "b".to_string()]);
    assert!(is_managed_network_dynamic_guest_link("fwpr100p0") && is_managed_network_dynamic_guest_link("TAPx") && !is_managed_network_dynamic_guest_link("eno1"));
    assert_eq!(ipv6_assignment_route_key(None), "");
}

/// Go `fakeIPv6AssignmentRuntime` (the calls the reconcile makes).
#[derive(Default)]
struct FakeIpv6AssignmentRuntime {
    reconcile_calls: Mutex<Vec<Vec<crate::model::IPv6Assignment>>>,
    close_calls: Mutex<usize>,
}

impl Ipv6AssignmentRuntime for FakeIpv6AssignmentRuntime {
    fn reconcile(&self, items: &[crate::model::IPv6Assignment]) -> anyhow::Result<()> {
        self.reconcile_calls.lock().push(items.to_vec());
        Ok(())
    }
    fn snapshot_stats(&self) -> std::collections::BTreeMap<i64, Ipv6AssignmentRuntimeStats> {
        Default::default()
    }
    fn close(&self) -> anyhow::Result<()> {
        *self.close_calls.lock() += 1;
        Ok(())
    }
}

// TestRedistributeWorkersReconcilesIPv6Assignments (procmgr.go's
// redistributeWorkers).
#[test]
#[cfg_attr(not(feature = "managed-net"), ignore = "needs managed networks")]
fn redistribute_workers_reconciles_ipv6_assignments() {
    let db = crate::db::test_support::open_test_db();
    let add = |parent: &str, target: &str, prefix: &str, assigned: &str, enabled: bool| {
        crate::db::db_add_ipv6_assignment(
            &*db,
            &crate::model::IPv6Assignment {
                parent_interface: parent.into(),
                target_interface: target.into(),
                parent_prefix: prefix.into(),
                assigned_prefix: assigned.into(),
                enabled,
                ..Default::default()
            },
        )
        .unwrap()
    };
    add("vmbr0", "tap100i0", "2402:db8::/64", "2402:db8::10/128", true);
    add("vmbr1", "tap101i0", "2402:db8:1::/64", "2402:db8:1::20/128", false);
    let fake = Arc::new(FakeIpv6AssignmentRuntime::default());
    let pm = crate::procmgr::ProcessManager {
        db: Some(db.db.clone()),
        cfg: Some(Arc::new(crate::model::Config { default_engine: "auto".into(), ..Default::default() })),
        ipv6_runtime: Some(fake.clone()),
        ..crate::procmgr::ProcessManager::bare()
    };
    pm.redistribute_workers();
    let calls = fake.reconcile_calls.lock();
    assert_eq!(calls.len(), 1, "reconcile calls");
    assert_eq!(calls[0].len(), 2, "both assignments reach the runtime");
    let st = pm.state.lock();
    assert!(st.managed.ipv6_assignments_configured);
    assert!(st.managed.ipv6_assignment_interfaces.contains("vmbr0") && st.managed.ipv6_assignment_interfaces.contains("tap100i0"));
    assert!(!st.managed.ipv6_assignment_interfaces.contains("vmbr1"), "a disabled assignment's interface");
}
