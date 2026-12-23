//! Ports of the Go tests of the managed network, reservation and IPv6
//! assignment routes (group 3d-3): api_ipv6_test.go,
//! api_managed_networks_test.go, api_managed_network_reservations_test.go,
//! api_validation_response_test.go's
//! TestHandleAddIPv6AssignmentRejectsTrailingJSONPayload and
//! db_constraints_test.go's
//! TestManagedNetworkReservationConstraintIssuesFromDBErrorMapsUniqueIndexConflict.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use anyhow::{anyhow, Result};
use veer_gocompat::json::{self, Marshal, Unmarshal};
use veer_gocompat::time::{GoDuration, GoTime};
use veer_store::Db;

use super::ipv6::*;
use super::managed_networks::*;
use super::reservations::*;
use super::support::Pm;
use crate::api_validation::summarize_rule_issues;
use crate::db::test_support::open_test_db;
use crate::db::{
    db_add_ipv6_assignment, db_add_managed_network, db_add_managed_network_reservation, db_delete_managed_network, db_get_ipv6_assignment, db_get_managed_network,
    db_get_managed_network_reservation,
};
use crate::gohttp::{Request, ResponseWriter};
use crate::gosync::{Mutex, MutexGuard};
use crate::host_network::{HostInterfaceAddress, HostNetworkInterface, InterfaceInfo};
use crate::ip_family::IP_FAMILY_IPV6;
use crate::ipv6_assignment_runtime::{Ipv6AssignmentRuntime, Ipv6AssignmentRuntimeStats};
use crate::managed_network_runtime::{managed_network_synthetic_id, ManagedNetworkRuntime, ManagedNetworkRuntimeStatus};
use crate::managed_network_support::{ManagedNetworkPersistBridgeResult, ManagedNetworkRepairResult, ManagedNetworkTestHooks};
use crate::model::{
    Config, IPv6Assignment, ManagedNetwork, ManagedNetworkRepairResponse, ManagedNetworkReservation, ManagedNetworkReservationStatus, ManagedNetworkRuntimeReloadResponse,
    ManagedNetworkRuntimeReloadStatus, ManagedNetworkStatus, ValidationErrorResponse,
};
use crate::procmgr::ProcessManager;

type Handler = fn(&mut ResponseWriter, &mut Request, Option<&Db>, Pm<'_>);

/// Go `newJSONRequest`: no body for `None`.
fn json_request<T: Marshal + ?Sized>(method: &str, target: &str, body: Option<&T>) -> Request {
    match body {
        None => Request::new(method, target, Vec::new()),
        Some(body) => {
            let mut r = Request::new(method, target, json::marshal(body).unwrap());
            r.header.set("Content-Type", "application/json");
            r
        }
    }
}

fn call(f: Handler, mut r: Request, db: &Db, pm: Option<&Arc<ProcessManager>>) -> ResponseWriter {
    let mut w = ResponseWriter::for_request(&r);
    f(&mut w, &mut r, Some(db), pm);
    w
}

fn decode<T: Unmarshal + Default>(w: &ResponseWriter) -> T {
    json::from_slice(w.body()).unwrap_or_else(|e| panic!("decode {:?}: {e:#}", w.body_string()))
}

/// Go `assertValidationIssue` on the status and the decoded body.
fn assert_validation_issue(w: &ResponseWriter, status: u16, scope: &str, field: &str, message: &str) {
    assert_eq!(w.code(), status, "body={}", w.body_string());
    let resp: ValidationErrorResponse = decode(w);
    let issue = resp.issues.first().unwrap_or_else(|| panic!("no issues: {}", w.body_string()));
    assert_eq!((issue.scope.as_str(), issue.field.as_str(), issue.message.as_str()), (scope, field, message), "{}", w.body_string());
    assert_eq!(resp.error, summarize_rule_issues(&resp.issues));
}

fn bare_pm() -> Arc<ProcessManager> {
    Arc::new(ProcessManager::bare())
}

fn redistribute_pending(pm: &ProcessManager) -> bool {
    pm.state.lock().redistribute.redistribute_pending
}

fn reload_pending(pm: &ProcessManager) -> bool {
    pm.state.lock().managed.managed_runtime_reload_pending
}

fn v6(ip: &str, cidr: &str, prefix_len: i64) -> HostInterfaceAddress {
    HostInterfaceAddress { family: IP_FAMILY_IPV6.into(), ip: ip.into(), cidr: cidr.into(), prefix_len }
}

fn host_iface(name: &str, kind: &str, addresses: Vec<HostInterfaceAddress>) -> HostNetworkInterface {
    HostNetworkInterface { name: name.into(), kind: kind.into(), addresses: addresses.into(), ..Default::default() }
}

fn info(name: &str, parent: &str, kind: &str) -> InterfaceInfo {
    InterfaceInfo { name: name.into(), parent: parent.into(), kind: kind.into(), ..Default::default() }
}

/// The IPv6 assignment host inventory hook while the guard lives.
struct Ipv6Hosts {
    _guard: MutexGuard<'static, ()>,
}

impl Ipv6Hosts {
    fn set(items: Vec<HostNetworkInterface>) -> Ipv6Hosts {
        let guard = crate::ipv6_assignment::ipv6_assignment_test_hook_guard();
        crate::ipv6_assignment::set_load_host_network_interfaces_for_ipv6_assignment_tests(Some(Arc::new(move || Ok(items.clone()))));
        Ipv6Hosts { _guard: guard }
    }
}

impl Drop for Ipv6Hosts {
    fn drop(&mut self) {
        crate::ipv6_assignment::set_load_host_network_interfaces_for_ipv6_assignment_tests(None);
    }
}

/// The hooks of api_managed_networks.go (Go `setManagedNetworkHostInterfacesForTest`
/// and `loadInterfaceInfosForManagedNetworkPreviewTests`) while the guard
/// lives; `None` leaves a hook unset.
struct ManagedHooks {
    _guard: MutexGuard<'static, ()>,
}

impl ManagedHooks {
    fn set(hosts: Option<Vec<HostNetworkInterface>>, infos: Option<Vec<InterfaceInfo>>) -> ManagedHooks {
        let guard = managed_network_api_test_hook_guard();
        *LOAD_HOST_NETWORK_INTERFACES_FOR_MANAGED_NETWORK_TESTS.write() = hosts.map(|items| Arc::new(move || Ok(items.clone())) as ManagedNetworkHostInterfacesLoader);
        *LOAD_INTERFACE_INFOS_FOR_MANAGED_NETWORK_PREVIEW_TESTS.write() = infos.map(|items| Arc::new(move || Ok(items.clone())) as ManagedNetworkPreviewInterfaceInfosLoader);
        ManagedHooks { _guard: guard }
    }
}

impl Drop for ManagedHooks {
    fn drop(&mut self) {
        *LOAD_HOST_NETWORK_INTERFACES_FOR_MANAGED_NETWORK_TESTS.write() = None;
        *LOAD_INTERFACE_INFOS_FOR_MANAGED_NETWORK_PREVIEW_TESTS.write() = None;
    }
}

/// The hooks of managed_network_support.go while the guard lives.
struct SupportHooks {
    _guard: MutexGuard<'static, ()>,
}

impl SupportHooks {
    fn set(hooks: ManagedNetworkTestHooks) -> SupportHooks {
        let guard = crate::managed_network_support::managed_network_test_hook_guard();
        crate::managed_network_support::set_managed_network_test_hooks(Some(hooks));
        SupportHooks { _guard: guard }
    }
}

impl Drop for SupportHooks {
    fn drop(&mut self) {
        crate::managed_network_support::set_managed_network_test_hooks(None);
    }
}

/// The egress NAT inventory hook while the guard lives.
struct EgressInfos {
    _guard: MutexGuard<'static, ()>,
}

impl EgressInfos {
    fn set(items: Vec<InterfaceInfo>) -> EgressInfos {
        let guard = crate::egress_nat::egress_nat_test_hook_guard();
        crate::egress_nat::set_load_interface_infos_for_egress_nat_tests(Some(Arc::new(move || Ok(items.clone()))));
        EgressInfos { _guard: guard }
    }
}

impl Drop for EgressInfos {
    fn drop(&mut self) {
        crate::egress_nat::set_load_interface_infos_for_egress_nat_tests(None);
    }
}

/// Go `fakeManagedNetworkRuntime`.
#[derive(Default)]
struct FakeManagedNetworkRuntime {
    reconcile_calls: AtomicUsize,
    last_items: Mutex<Vec<ManagedNetwork>>,
    statuses: BTreeMap<i64, ManagedNetworkRuntimeStatus>,
}

impl ManagedNetworkRuntime for FakeManagedNetworkRuntime {
    fn reconcile(&self, items: &[ManagedNetwork], _reservations: &[ManagedNetworkReservation]) -> Result<()> {
        self.reconcile_calls.fetch_add(1, Ordering::SeqCst);
        *self.last_items.lock() = items.to_vec();
        Ok(())
    }
    fn snapshot_status(&self) -> BTreeMap<i64, ManagedNetworkRuntimeStatus> {
        self.statuses.clone()
    }
    fn close(&self) -> Result<()> {
        Ok(())
    }
}

/// Go `fakeIPv6AssignmentRuntime`.
#[derive(Default)]
struct FakeIpv6AssignmentRuntime {
    reconcile_calls: AtomicUsize,
    reconcile_err: Option<String>,
    stats: BTreeMap<i64, Ipv6AssignmentRuntimeStats>,
}

impl Ipv6AssignmentRuntime for FakeIpv6AssignmentRuntime {
    fn reconcile(&self, _items: &[IPv6Assignment]) -> Result<()> {
        self.reconcile_calls.fetch_add(1, Ordering::SeqCst);
        match &self.reconcile_err {
            Some(text) => Err(anyhow!("{text}")),
            None => Ok(()),
        }
    }
    fn snapshot_stats(&self) -> BTreeMap<i64, Ipv6AssignmentRuntimeStats> {
        self.stats.clone()
    }
    fn close(&self) -> Result<()> {
        Ok(())
    }
}

fn assignment(parent: &str, target: &str, parent_prefix: &str, assigned: &str, enabled: bool) -> IPv6Assignment {
    IPv6Assignment {
        parent_interface: parent.into(),
        target_interface: target.into(),
        parent_prefix: parent_prefix.into(),
        assigned_prefix: assigned.into(),
        enabled,
        ..Default::default()
    }
}

fn network(name: &str, bridge: &str, enabled: bool) -> ManagedNetwork {
    ManagedNetwork { name: name.into(), bridge: bridge.into(), enabled, ..Default::default() }
}

fn lab_ipv4_network() -> ManagedNetwork {
    ManagedNetwork {
        name: "lab".into(),
        bridge_mode: MANAGED_NETWORK_BRIDGE_MODE_CREATE.into(),
        bridge: "vmbr1".into(),
        uplink_interface: "eno1".into(),
        i_pv4_enabled: true,
        i_pv4_cidr: "192.0.2.1/24".into(),
        enabled: true,
        ..Default::default()
    }
}

fn auto_config() -> Arc<Config> {
    Arc::new(Config { default_engine: crate::dataplane::RULE_ENGINE_AUTO.into(), ..Default::default() })
}

// ---- api_ipv6_test.go ----

#[test]
fn handle_add_ipv6_assignment_validation_error_includes_issues() {
    let db = open_test_db();
    let _hosts = Ipv6Hosts::set(Vec::new());
    let w = call(handle_add_ipv6_assignment, json_request("POST", "/api/ipv6-assignments", Some(&IPv6Assignment::default())), &db, Some(&bare_pm()));
    assert_validation_issue(&w, 400, "create", "parent_interface", "is required");
}

#[test]
fn handle_list_ipv6_assignments_includes_runtime_stats() {
    let db = open_test_db();
    let _hosts = Ipv6Hosts::set(Vec::new());
    let first = db_add_ipv6_assignment(&*db, &assignment("vmbr0", "tap100i0", "2001:db8::/64", "2001:db8::10/128", true)).unwrap();
    let second = db_add_ipv6_assignment(&*db, &assignment("vmbr0", "tap100i1", "2001:db8::/64", "2001:db8:1::/64", true)).unwrap();
    let stats = BTreeMap::from([
        (first, Ipv6AssignmentRuntimeStats { ra_advertisement_count: 7, dhcpv6_reply_count: 3, runtime_status: "running".into(), runtime_detail: "dhcpv6 listener active".into() }),
        (second, Ipv6AssignmentRuntimeStats { ra_advertisement_count: 11, runtime_status: "error".into(), runtime_detail: "router advertiser failed".into(), ..Default::default() }),
    ]);
    let pm = Arc::new(ProcessManager { ipv6_runtime: Some(Arc::new(FakeIpv6AssignmentRuntime { stats, ..Default::default() })), ..ProcessManager::bare() });
    let w = call(handle_list_ipv6_assignments, Request::new("GET", "/api/ipv6-assignments", Vec::new()), &db, Some(&pm));
    assert_eq!(w.code(), 200, "{}", w.body_string());
    let items: Vec<IPv6Assignment> = decode(&w);
    assert_eq!(items.len(), 2);
    let a = &items[0];
    assert!(a.id == first && a.ra_advertisement_count == 7 && a.dhc_pv6_reply_count == 3 && a.runtime_status == "running" && a.runtime_detail == "dhcpv6 listener active", "{a:?}");
    let b = &items[1];
    assert!(b.id == second && b.ra_advertisement_count == 11 && b.dhc_pv6_reply_count == 0 && b.runtime_status == "error" && b.runtime_detail == "router advertiser failed", "{b:?}");
}

#[test]
fn queue_ipv6_assignment_redistribute_queues_targeted_runtime_reload() {
    let db = open_test_db();
    let pm = ProcessManager { db: Some(db.db.clone()), cfg: Some(auto_config()), ..ProcessManager::bare() };
    pm.managed_runtime_reload_loop.store(true, Ordering::SeqCst);
    queue_ipv6_assignment_redistribute(Some(&pm));
    assert!(reload_pending(&pm), "want queued targeted reload");
    assert!(!redistribute_pending(&pm), "want no immediate full redistribute");
    assert_eq!(pm.snapshot_managed_network_runtime_reload_status().last_request_source, "manual");
}

#[test]
fn handle_list_ipv6_assignments_rebases_current_host_prefixes() {
    let db = open_test_db();
    let id = db_add_ipv6_assignment(&*db, &assignment("vmbr0", "tap100i0", "2001:db8:100::/64", "2001:db8:100::1234/128", true)).unwrap();
    let _hosts = Ipv6Hosts::set(vec![host_iface("vmbr0", "", vec![v6("2001:db8:200::1", "2001:db8:200::/64", 64)]), host_iface("tap100i0", "", vec![])]);
    let w = call(handle_list_ipv6_assignments, Request::new("GET", "/api/ipv6-assignments", Vec::new()), &db, Some(&bare_pm()));
    assert_eq!(w.code(), 200, "{}", w.body_string());
    let items: Vec<IPv6Assignment> = decode(&w);
    assert_eq!(items.len(), 1);
    let item = &items[0];
    assert_eq!(item.id, id);
    assert_eq!(
        (item.parent_prefix.as_str(), item.assigned_prefix.as_str(), item.address.as_str(), item.prefix_len),
        ("2001:db8:200::/64", "2001:db8:200::1234/128", "2001:db8:200::1234", 128)
    );
}

#[test]
fn handle_add_ipv6_assignment_persists_canonical_item() {
    let db = open_test_db();
    let _hosts = Ipv6Hosts::set(vec![host_iface("vmbr0", "", vec![v6("2001:db8:100::10", "2001:db8:100::/48", 48)]), host_iface("tap100i0", "", vec![])]);
    let body = IPv6Assignment { remark: "vm100".into(), ..assignment("vmbr0", "tap100i0", "2001:db8:100:abcd::1/48", "2001:db8:100:1::1234/64", true) };
    let pm = bare_pm();
    let w = call(handle_add_ipv6_assignment, json_request("POST", "/api/ipv6-assignments", Some(&body)), &db, Some(&pm));
    assert_eq!(w.code(), 200, "{}", w.body_string());
    assert!(redistribute_pending(&pm), "redistributePending after a successful create");
    let item: IPv6Assignment = decode(&w);
    assert!(item.id > 0);
    assert_eq!(
        (item.parent_prefix.as_str(), item.assigned_prefix.as_str(), item.address.as_str(), item.prefix_len),
        ("2001:db8:100::/48", "2001:db8:100:1::/64", "2001:db8:100:1::", 64)
    );
    let stored = db_get_ipv6_assignment(&*db, item.id).unwrap();
    assert!(stored.assigned_prefix == "2001:db8:100:1::/64" && stored.target_interface == "tap100i0", "{stored:?}");
}

#[test]
fn handle_add_ipv6_assignment_accepts_legacy_single_address_input() {
    let db = open_test_db();
    let _hosts = Ipv6Hosts::set(vec![host_iface("vmbr0", "", vec![v6("2001:db8::10", "2001:db8::/64", 64)]), host_iface("tap100i0", "", vec![])]);
    let body = IPv6Assignment {
        parent_interface: "vmbr0".into(),
        target_interface: "tap100i0".into(),
        parent_prefix: "2001:db8::beef/64".into(),
        address: "2001:db8::1234".into(),
        prefix_len: 128,
        remark: "vm100".into(),
        enabled: true,
        ..Default::default()
    };
    let w = call(handle_add_ipv6_assignment, json_request("POST", "/api/ipv6-assignments", Some(&body)), &db, Some(&bare_pm()));
    assert_eq!(w.code(), 200, "{}", w.body_string());
    let item: IPv6Assignment = decode(&w);
    assert_eq!((item.assigned_prefix.as_str(), item.address.as_str(), item.prefix_len), ("2001:db8::1234/128", "2001:db8::1234", 128));
}

fn ipv6_parent_48() -> Vec<HostNetworkInterface> {
    vec![host_iface("vmbr0", "", vec![v6("2001:db8:100::10", "2001:db8:100::/48", 48)]), host_iface("tap100i0", "", vec![]), host_iface("tap101i0", "", vec![])]
}

#[test]
fn handle_add_ipv6_assignment_rejects_prefix_outside_parent() {
    let db = open_test_db();
    let _hosts = Ipv6Hosts::set(ipv6_parent_48());
    let body = assignment("vmbr0", "tap100i0", "2001:db8:100::/48", "2001:db8:200:1::/64", true);
    let w = call(handle_add_ipv6_assignment, json_request("POST", "/api/ipv6-assignments", Some(&body)), &db, Some(&bare_pm()));
    assert_validation_issue(&w, 400, "create", "assigned_prefix", "must be contained within parent_prefix");
}

#[test]
fn handle_add_ipv6_assignment_rejects_overlapping_prefix() {
    let db = open_test_db();
    let _hosts = Ipv6Hosts::set(ipv6_parent_48());
    db_add_ipv6_assignment(&*db, &assignment("vmbr0", "tap100i0", "2001:db8:100::/48", "2001:db8:100:1::/64", true)).unwrap();
    let body = assignment("vmbr0", "tap101i0", "2001:db8:100::/48", "2001:db8:100:1::1/128", true);
    let w = call(handle_add_ipv6_assignment, json_request("POST", "/api/ipv6-assignments", Some(&body)), &db, Some(&bare_pm()));
    assert_validation_issue(&w, 400, "create", "assigned_prefix", "overlaps with ipv6 assignment #1");
}

#[test]
fn handle_add_ipv6_assignment_ignores_disabled_overlap() {
    let db = open_test_db();
    let _hosts = Ipv6Hosts::set(ipv6_parent_48());
    db_add_ipv6_assignment(&*db, &assignment("vmbr0", "tap100i0", "2001:db8:100::/48", "2001:db8:100:1::/64", false)).unwrap();
    let body = assignment("vmbr0", "tap101i0", "2001:db8:100::/48", "2001:db8:100:1::1/128", true);
    let w = call(handle_add_ipv6_assignment, json_request("POST", "/api/ipv6-assignments", Some(&body)), &db, Some(&bare_pm()));
    assert_eq!(w.code(), 200, "{}", w.body_string());
}

#[test]
fn db_get_ipv6_assignment_synthesizes_assigned_prefix_from_legacy_columns() {
    let db = open_test_db();
    let args: [&dyn veer_store::ToSql; 7] = [&"vmbr0", &"tap100i0", &"2001:db8::/64", &"2001:db8::1234", &128i64, &"legacy", &1i64];
    veer_store::RuleStore::exec(
        &db.db,
        "INSERT INTO ipv6_assignments (parent_interface, target_interface, parent_prefix, address, prefix_len, remark, enabled) VALUES (?, ?, ?, ?, ?, ?, ?)",
        &args,
    )
    .unwrap();
    let item = db_get_ipv6_assignment(&*db, 1).unwrap();
    assert_eq!((item.assigned_prefix.as_str(), item.address.as_str(), item.prefix_len), ("2001:db8::1234/128", "2001:db8::1234", 128));
}

#[test]
fn handle_update_ipv6_assignment_not_found_includes_issues() {
    let db = open_test_db();
    let body = IPv6Assignment { id: 404, ..assignment("vmbr0", "tap100i0", "2001:db8::/64", "2001:db8::1/128", true) };
    let w = call(handle_update_ipv6_assignment, json_request("PUT", "/api/ipv6-assignments", Some(&body)), &db, Some(&bare_pm()));
    assert_validation_issue(&w, 404, "update", "id", "ipv6 assignment not found");
}

#[test]
fn handle_update_ipv6_assignment_enable_ignores_disabled_overlap() {
    let db = open_test_db();
    let _hosts = Ipv6Hosts::set(ipv6_parent_48());
    let id = db_add_ipv6_assignment(&*db, &assignment("vmbr0", "tap100i0", "2001:db8:100::/48", "2001:db8:100:1::/64", false)).unwrap();
    db_add_ipv6_assignment(&*db, &assignment("vmbr0", "tap101i0", "2001:db8:100::/48", "2001:db8:100:1::1/128", false)).unwrap();
    let body = IPv6Assignment { id, ..assignment("vmbr0", "tap100i0", "2001:db8:100::/48", "2001:db8:100:1::/64", true) };
    let w = call(handle_update_ipv6_assignment, json_request("PUT", "/api/ipv6-assignments", Some(&body)), &db, Some(&bare_pm()));
    assert_eq!(w.code(), 200, "{}", w.body_string());
}

#[test]
fn handle_update_ipv6_assignment_queues_redistribute() {
    let db = open_test_db();
    let _hosts = Ipv6Hosts::set(vec![host_iface("vmbr0", "", vec![v6("2001:db8::10", "2001:db8::/64", 64)]), host_iface("tap100i0", "", vec![])]);
    let id = db_add_ipv6_assignment(&*db, &IPv6Assignment { remark: "before".into(), ..assignment("vmbr0", "tap100i0", "2001:db8::/64", "2001:db8::100/128", true) }).unwrap();
    let body = IPv6Assignment { id, remark: "after".into(), ..assignment("vmbr0", "tap100i0", "2001:db8::/64", "2001:db8::100/128", true) };
    let pm = bare_pm();
    let w = call(handle_update_ipv6_assignment, json_request("PUT", "/api/ipv6-assignments", Some(&body)), &db, Some(&pm));
    assert_eq!(w.code(), 200, "{}", w.body_string());
    assert!(redistribute_pending(&pm), "redistributePending after a successful update");
}

#[test]
fn handle_update_ipv6_assignment_rebases_stale_parent_prefix_to_current_host() {
    let db = open_test_db();
    let id =
        db_add_ipv6_assignment(&*db, &IPv6Assignment { remark: "before rotate".into(), ..assignment("vmbr0", "tap100i0", "2001:db8:100::/64", "2001:db8:100::1234/128", true) })
            .unwrap();
    let _hosts = Ipv6Hosts::set(vec![host_iface("vmbr0", "", vec![v6("2001:db8:200::1", "2001:db8:200::/64", 64)]), host_iface("tap100i0", "", vec![])]);
    let body = IPv6Assignment { id, remark: "after rotate".into(), ..assignment("vmbr0", "tap100i0", "2001:db8:100::/64", "2001:db8:100::1234/128", false) };
    let pm = bare_pm();
    let w = call(handle_update_ipv6_assignment, json_request("PUT", "/api/ipv6-assignments", Some(&body)), &db, Some(&pm));
    assert_eq!(w.code(), 200, "{}", w.body_string());
    assert!(redistribute_pending(&pm));
    let item: IPv6Assignment = decode(&w);
    assert_eq!(
        (item.parent_prefix.as_str(), item.assigned_prefix.as_str(), item.address.as_str(), item.remark.as_str(), item.enabled),
        ("2001:db8:200::/64", "2001:db8:200::1234/128", "2001:db8:200::1234", "after rotate", false)
    );
    let stored = db_get_ipv6_assignment(&*db, id).unwrap();
    assert_eq!(
        (stored.parent_prefix.as_str(), stored.assigned_prefix.as_str(), stored.address.as_str()),
        ("2001:db8:200::/64", "2001:db8:200::1234/128", "2001:db8:200::1234")
    );
}

#[test]
fn handle_delete_ipv6_assignment_not_found_includes_issues() {
    let db = open_test_db();
    let w = call(handle_delete_ipv6_assignment, json_request::<IPv6Assignment>("DELETE", "/api/ipv6-assignments?id=404", None), &db, Some(&bare_pm()));
    assert_validation_issue(&w, 404, "delete", "id", "ipv6 assignment not found");
}

#[test]
fn handle_delete_ipv6_assignment_queues_redistribute() {
    let db = open_test_db();
    let id = db_add_ipv6_assignment(&*db, &assignment("vmbr0", "tap100i0", "2001:db8::/64", "2001:db8::100/128", true)).unwrap();
    let pm = bare_pm();
    let w = call(handle_delete_ipv6_assignment, json_request::<IPv6Assignment>("DELETE", &format!("/api/ipv6-assignments?id={id}"), None), &db, Some(&pm));
    assert_eq!(w.code(), 200, "{}", w.body_string());
    assert!(redistribute_pending(&pm), "redistributePending after a successful delete");
}

// TestHandleAddIPv6AssignmentRejectsTrailingJSONPayload (api_validation_response_test.go).
#[test]
fn handle_add_ipv6_assignment_rejects_trailing_json_payload() {
    let db = open_test_db();
    let mut r = Request::new("POST", "/api/ipv6-assignments", br#"{"parent_interface":"vmbr0"}{"target_interface":"tap100i0"}"#.to_vec());
    r.header.set("Content-Type", "application/json");
    let w = call(handle_add_ipv6_assignment, r, &db, Some(&bare_pm()));
    assert_eq!(w.code(), 400, "{}", w.body_string());
    let resp: BTreeMap<String, String> = decode(&w);
    assert_eq!(resp["error"], "invalid request body");
}

// ---- api_managed_networks_test.go ----

#[test]
fn managed_network_persists_in_db() {
    let db = open_test_db();
    let input = ManagedNetwork {
        name: "vmbr0 managed".into(),
        bridge_mode: MANAGED_NETWORK_BRIDGE_MODE_CREATE.into(),
        bridge: "vmbr0".into(),
        bridge_mtu: 9000,
        bridge_vlan_aware: true,
        uplink_interface: "eno1".into(),
        i_pv4_enabled: true,
        i_pv4_cidr: "192.0.2.1/24".into(),
        i_pv4_gateway: "192.0.2.1".into(),
        i_pv4_pool_start: "192.0.2.100".into(),
        i_pv4_pool_end: "192.0.2.200".into(),
        i_pv4_dns_servers: "1.1.1.1,8.8.8.8".into(),
        i_pv6_enabled: true,
        i_pv6_parent_interface: "vmbr0".into(),
        i_pv6_parent_prefix: "2001:db8::/64".into(),
        i_pv6_assignment_mode: "prefix_64".into(),
        auto_egress_nat: true,
        remark: "lab".into(),
        enabled: true,
        ..Default::default()
    };
    let id = db_add_managed_network(&*db, &input).unwrap();
    let item = db_get_managed_network(&*db, id).unwrap();
    assert!(item.name == input.name && item.bridge_mode == input.bridge_mode && item.bridge == input.bridge, "{item:?}");
    assert_eq!(item.i_pv6_assignment_mode, MANAGED_NETWORK_IPV6_ASSIGNMENT_MODE_PREFIX64);
    assert!(item.bridge_mtu == 9000 && item.bridge_vlan_aware, "{item:?}");
    assert!(item.i_pv4_enabled && item.i_pv6_enabled && item.auto_egress_nat && item.enabled, "{item:?}");
}

#[test]
fn managed_network_existing_bridge_ignores_create_only_bridge_config() {
    let db = open_test_db();
    let input = ManagedNetwork {
        name: "vmbr1 existing".into(),
        bridge_mode: MANAGED_NETWORK_BRIDGE_MODE_EXISTING.into(),
        bridge: "vmbr1".into(),
        bridge_mtu: 9000,
        bridge_vlan_aware: true,
        enabled: true,
        ..Default::default()
    };
    let id = db_add_managed_network(&*db, &input).unwrap();
    let item = db_get_managed_network(&*db, id).unwrap();
    assert_eq!(item.bridge_mode, MANAGED_NETWORK_BRIDGE_MODE_EXISTING);
    assert!(item.bridge_mtu == 0 && !item.bridge_vlan_aware, "{item:?}");
}

fn list_managed_networks(db: &Db, pm: Option<&Arc<ProcessManager>>) -> Vec<ManagedNetworkStatus> {
    let w = call(handle_list_managed_networks, Request::new("GET", "/api/managed-networks", Vec::new()), db, pm);
    assert_eq!(w.code(), 200, "{}", w.body_string());
    decode(&w)
}

#[test]
fn handle_list_managed_networks_returns_sorted_items() {
    let db = open_test_db();
    let second = db_add_managed_network(&*db, &network("second", "vmbr1", true)).unwrap();
    let first = db_add_managed_network(&*db, &network("first", "vmbr0", true)).unwrap();
    assert!(first > 0 && second > 0);
    let items = list_managed_networks(&db, None);
    assert_eq!(items.len(), 2);
    assert_eq!((items[0].managed_network_id, items[1].managed_network_id), (second, first));
}

#[test]
fn handle_list_managed_networks_includes_derived_preview() {
    let db = open_test_db();
    let _hooks = ManagedHooks::set(
        Some(vec![host_iface("vmbr0", "bridge", vec![v6("2001:db8:100::1", "2001:db8:100::/64", 64)])]),
        Some(vec![info("eno1", "", "device"), info("vmbr0", "", "bridge"), info("tap100i0", "vmbr0", "tap"), info("tap101i0", "vmbr0", "tap")]),
    );
    db_add_managed_network(
        &*db,
        &ManagedNetwork {
            uplink_interface: "eno1".into(),
            i_pv6_enabled: true,
            i_pv6_parent_interface: "vmbr0".into(),
            i_pv6_parent_prefix: "2001:db8:100::/64".into(),
            i_pv6_assignment_mode: MANAGED_NETWORK_IPV6_ASSIGNMENT_MODE_SINGLE128.into(),
            auto_egress_nat: true,
            ..network("lab", "vmbr0", true)
        },
    )
    .unwrap();
    let items = list_managed_networks(&db, None);
    assert_eq!(items.len(), 1);
    let item = &items[0];
    assert_eq!(item.child_interface_count, 2);
    assert_eq!(item.child_interfaces.as_slice(), ["tap100i0".to_string(), "tap101i0".to_string()]);
    assert_eq!(item.generated_i_pv6_assignment_count, 2);
    assert!(item.generated_egress_nat);
    assert!(item.preview_warnings.is_empty(), "{:?}", item.preview_warnings);
}

#[test]
fn handle_list_managed_networks_resolves_current_ipv6_parent_prefix() {
    let db = open_test_db();
    let _hooks = ManagedHooks::set(
        Some(vec![host_iface("eno1", "device", vec![v6("240e:390:7685:3770:8647:9ff:fe4c:53f1", "240e:390:7685:3770::/64", 64)])]),
        Some(vec![info("eno1", "", "device"), info("enp1s0", "", "device")]),
    );
    db_add_managed_network(
        &*db,
        &ManagedNetwork {
            bridge_mode: MANAGED_NETWORK_BRIDGE_MODE_EXISTING.into(),
            uplink_interface: "eno1".into(),
            i_pv4_enabled: true,
            i_pv4_cidr: "192.168.3.1/24".into(),
            i_pv4_pool_start: "192.168.3.2".into(),
            i_pv4_pool_end: "192.168.3.254".into(),
            i_pv4_dns_servers: "8.8.8.8".into(),
            i_pv6_enabled: true,
            i_pv6_parent_interface: "eno1".into(),
            i_pv6_parent_prefix: "240e:390:7681:a470::/64".into(),
            i_pv6_assignment_mode: MANAGED_NETWORK_IPV6_ASSIGNMENT_MODE_SINGLE128.into(),
            auto_egress_nat: true,
            ..network("device", "enp1s0", true)
        },
    )
    .unwrap();
    let items = list_managed_networks(&db, None);
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].managed_network_i_pv6_parent_prefix, "240e:390:7685:3770::/64");
    assert_eq!(items[0].generated_i_pv6_assignment_count, 0);
}

#[test]
fn handle_list_managed_networks_does_not_queue_runtime_reload_when_effective_ipv6_drifts() {
    let db = open_test_db();
    let _hooks = ManagedHooks::set(
        Some(vec![host_iface("eno1", "device", vec![v6("240e:390:7685:3770::1", "240e:390:7685:3770::/64", 64)])]),
        Some(vec![info("eno1", "", "device"), info("vmbr0", "", "bridge"), info("tap100i0", "vmbr0", "tap")]),
    );
    db_add_managed_network(
        &*db,
        &ManagedNetwork {
            bridge_mode: MANAGED_NETWORK_BRIDGE_MODE_EXISTING.into(),
            uplink_interface: "eno1".into(),
            i_pv6_enabled: true,
            i_pv6_parent_interface: "eno1".into(),
            i_pv6_parent_prefix: "240e:390:7681:a470::/64".into(),
            i_pv6_assignment_mode: MANAGED_NETWORK_IPV6_ASSIGNMENT_MODE_SINGLE128.into(),
            ..network("lab", "vmbr0", true)
        },
    )
    .unwrap();
    let pm = Arc::new(ProcessManager { db: Some(db.db.clone()), ..ProcessManager::bare() });
    pm.managed_runtime_reload_loop.store(true, Ordering::SeqCst);
    pm.state.lock().managed.managed_runtime_reload_applied_fingerprint = "stale-fingerprint".into();
    list_managed_networks(&db, Some(&pm));
    assert!(!reload_pending(&pm), "GET /api/managed-networks must stay side-effect free");
    assert_eq!(pm.snapshot_managed_network_runtime_reload_status().last_request_source, "");
}

#[test]
fn handle_list_managed_networks_marks_repair_recommended() {
    let db = open_test_db();
    let _hooks = ManagedHooks::set(None, Some(vec![info("eno1", "", "device")]));
    db_add_managed_network(&*db, &network("lab", "vmbr1", true)).unwrap();
    let items = list_managed_networks(&db, None);
    assert_eq!(items.len(), 1);
    assert!(items[0].repair_recommended);
    assert!(items[0].repair_issues.iter().any(|issue| issue == "bridge vmbr1 is missing from current host interfaces"), "{:?}", items[0].repair_issues);
}

#[test]
fn handle_list_managed_networks_includes_runtime_status() {
    let db = open_test_db();
    let _hooks = ManagedHooks::set(
        Some(vec![host_iface("vmbr0", "bridge", vec![v6("2001:db8:100::1", "2001:db8:100::/64", 64)])]),
        Some(vec![info("eno1", "", "device"), info("vmbr0", "", "bridge"), info("tap100i0", "vmbr0", "tap")]),
    );
    let id = db_add_managed_network(
        &*db,
        &ManagedNetwork {
            uplink_interface: "eno1".into(),
            i_pv4_enabled: true,
            i_pv4_cidr: "192.0.2.1/24".into(),
            i_pv6_enabled: true,
            i_pv6_parent_interface: "vmbr0".into(),
            i_pv6_parent_prefix: "2001:db8:100::/64".into(),
            i_pv6_assignment_mode: MANAGED_NETWORK_IPV6_ASSIGNMENT_MODE_SINGLE128.into(),
            ..network("lab", "vmbr0", true)
        },
    )
    .unwrap();
    db_add_managed_network_reservation(
        &*db,
        &ManagedNetworkReservation { managed_network_id: id, mac_address: "02:00:00:00:00:01".into(), i_pv4_address: "192.0.2.10".into(), remark: "reserved".into(), ..Default::default() },
    )
    .unwrap();
    let ipv6_id = managed_network_synthetic_id("ipv6", id, "tap100i0");
    let managed = FakeManagedNetworkRuntime {
        statuses: BTreeMap::from([(id, ManagedNetworkRuntimeStatus { runtime_status: "running".into(), runtime_detail: "dhcpv4 listener active".into(), dhcpv4_reply_count: 4 })]),
        ..Default::default()
    };
    let ipv6 = FakeIpv6AssignmentRuntime {
        stats: BTreeMap::from([(
            ipv6_id,
            Ipv6AssignmentRuntimeStats {
                runtime_status: "draining".into(),
                runtime_detail: "waiting for router advertisement refresh".into(),
                ra_advertisement_count: 9,
                dhcpv6_reply_count: 2,
            },
        )]),
        ..Default::default()
    };
    let pm = Arc::new(ProcessManager { managed_network_runtime: Some(Arc::new(managed)), ipv6_runtime: Some(Arc::new(ipv6)), ..ProcessManager::bare() });
    let items = list_managed_networks(&db, Some(&pm));
    assert_eq!(items.len(), 1);
    let item = &items[0];
    assert_eq!(item.reservation_count, 1);
    assert_eq!((item.i_pv4_runtime_status.as_str(), item.i_pv4_runtime_detail.as_str(), item.i_pv4_dhc_pv4_reply_count), ("running", "dhcpv4 listener active", 4));
    assert_eq!(item.i_pv6_runtime_status, "draining");
    assert_eq!(item.i_pv6_runtime_detail, format!("assignment #{ipv6_id}: waiting for router advertisement refresh"));
    assert_eq!((item.i_pv6_ra_advertisement_count, item.i_pv6_dhc_pv6_reply_count), (9, 2));
}

#[test]
fn aggregate_managed_network_ipv6_runtime_status_preserves_assignment_order() {
    let stats = BTreeMap::from([
        (10, Ipv6AssignmentRuntimeStats { runtime_status: "running".into(), runtime_detail: "router advertisement active".into(), ra_advertisement_count: 3, ..Default::default() }),
        (2, Ipv6AssignmentRuntimeStats { runtime_status: "draining".into(), runtime_detail: "waiting for parent route".into(), dhcpv6_reply_count: 7, ..Default::default() }),
    ]);
    let (status, detail, ra, dhcp) = aggregate_managed_network_ipv6_runtime_status(&[10, 2, 30], &stats);
    assert_eq!(status, "draining");
    assert_eq!(detail, "assignment #10: router advertisement active; assignment #2: waiting for parent route; assignment #30: waiting for runtime apply");
    assert_eq!((ra, dhcp), (3, 7));
}

#[test]
fn handle_add_managed_network_validation_error_includes_issues() {
    let db = open_test_db();
    let w = call(handle_add_managed_network, json_request("POST", "/api/managed-networks", Some(&ManagedNetwork::default())), &db, None);
    assert_validation_issue(&w, 400, "create", "name", "is required");
}

#[test]
fn handle_add_managed_network_rejects_missing_existing_bridge() {
    let db = open_test_db();
    let _hooks = ManagedHooks::set(Some(vec![host_iface("vmbr0", "bridge", vec![])]), None);
    let body = ManagedNetwork { bridge_mode: MANAGED_NETWORK_BRIDGE_MODE_EXISTING.into(), ..network("lab", "vmbr9", false) };
    let w = call(handle_add_managed_network, json_request("POST", "/api/managed-networks", Some(&body)), &db, None);
    assert_validation_issue(&w, 400, "create", "bridge", "bridge interface does not exist on this host");
}

#[test]
fn handle_add_managed_network_rejects_invalid_bridge_mtu() {
    let db = open_test_db();
    let body = ManagedNetwork { bridge_mode: MANAGED_NETWORK_BRIDGE_MODE_CREATE.into(), bridge_mtu: 70000, ..network("lab", "vmbr9", false) };
    let w = call(handle_add_managed_network, json_request("POST", "/api/managed-networks", Some(&body)), &db, None);
    assert_validation_issue(&w, 400, "create", "bridge_mtu", "bridge_mtu must be between 0 and 65535");
}

#[test]
fn a_managed_network_creates_no_bridge_the_kernel_refuses() {
    let db = open_test_db();
    let _hooks = ManagedHooks::set(Some(Vec::new()), None);
    let add = |bridge: &str| {
        let body = ManagedNetwork { bridge_mode: MANAGED_NETWORK_BRIDGE_MODE_CREATE.into(), ..network("lab", bridge, false) };
        call(handle_add_managed_network, json_request("POST", "/api/managed-networks", Some(&body)), &db, None)
    };
    let message = "must be an interface name of at most 15 characters without spaces, slashes or colons";
    for bridge in ["vmbr1 [bridge] (10.0.0.1)", "vmbr 1", "sixteen-bytes-br", "br/lan", "br:lan", ".."] {
        assert_validation_issue(&add(bridge), 400, "create", "bridge", message);
    }
    let w = add("fifteen-byte-br");
    assert_eq!(w.code(), 200, "{}", w.body_string());
}

#[test]
fn handle_add_managed_network_queues_targeted_runtime_reload() {
    let db = open_test_db();
    let _hooks = ManagedHooks::set(Some(Vec::new()), None);
    let pm = Arc::new(ProcessManager { db: Some(db.db.clone()), cfg: Some(auto_config()), ..ProcessManager::bare() });
    pm.managed_runtime_reload_loop.store(true, Ordering::SeqCst);
    let body = ManagedNetwork { bridge_mode: MANAGED_NETWORK_BRIDGE_MODE_CREATE.into(), ..network("lab", "vmbr9", false) };
    let w = call(handle_add_managed_network, json_request("POST", "/api/managed-networks", Some(&body)), &db, Some(&pm));
    assert_eq!(w.code(), 200, "{}", w.body_string());
    assert!(reload_pending(&pm), "want queued targeted reload");
    assert!(!redistribute_pending(&pm), "want no immediate full redistribute");
    assert_eq!(pm.snapshot_managed_network_runtime_reload_status().last_request_source, "manual");
}

#[test]
fn handle_update_managed_network_not_found_includes_issues() {
    let db = open_test_db();
    let body = ManagedNetwork { id: 404, i_pv6_assignment_mode: MANAGED_NETWORK_IPV6_ASSIGNMENT_MODE_SINGLE128.into(), ..network("managed", "vmbr0", false) };
    let w = call(handle_update_managed_network, json_request("PUT", "/api/managed-networks", Some(&body)), &db, None);
    assert_validation_issue(&w, 404, "update", "id", "managed network not found");
}

#[test]
fn handle_delete_managed_network_not_found_includes_issues() {
    let db = open_test_db();
    let w = call(handle_delete_managed_network, json_request::<ManagedNetwork>("DELETE", "/api/managed-networks?id=404", None), &db, None);
    assert_validation_issue(&w, 404, "delete", "id", "managed network not found");
}

#[test]
fn handle_toggle_managed_network_not_found_includes_issues() {
    let db = open_test_db();
    let w = call(handle_toggle_managed_network, json_request::<ManagedNetwork>("POST", "/api/managed-networks/toggle?id=404", None), &db, None);
    assert_validation_issue(&w, 404, "toggle", "id", "managed network not found");
}

#[test]
fn handle_toggle_managed_network_flips_enabled_state() {
    let db = open_test_db();
    let id = db_add_managed_network(&*db, &network("managed", "vmbr0", true)).unwrap();
    let w = call(handle_toggle_managed_network, json_request::<ManagedNetwork>("POST", &format!("/api/managed-networks/toggle?id={id}"), None), &db, None);
    assert_eq!(w.code(), 200, "{}", w.body_string());
    assert!(!db_get_managed_network(&*db, id).unwrap().enabled);
}

#[test]
fn handle_persist_managed_network_bridge_converts_network_to_existing_mode() {
    let db = open_test_db();
    let id = db_add_managed_network(
        &*db,
        &ManagedNetwork { bridge_mode: MANAGED_NETWORK_BRIDGE_MODE_CREATE.into(), bridge_mtu: 9000, bridge_vlan_aware: true, ..network("managed", "vmbr7", true) },
    )
    .unwrap();
    let seen = Arc::new(Mutex::new(Vec::<ManagedNetwork>::new()));
    let sink = Arc::clone(&seen);
    let _hooks = SupportHooks::set(ManagedNetworkTestHooks {
        persist_managed_network_bridge: Some(Arc::new(move |item: &ManagedNetwork| {
            sink.lock().push(item.clone());
            Ok(ManagedNetworkPersistBridgeResult {
                status: "persisted".into(),
                bridge: "vmbr7".into(),
                interfaces_path: crate::managed_network_support::MANAGED_NETWORK_HOST_INTERFACES_CONFIG_PATH.into(),
                backup_path: format!("{}.forward.bak.test", crate::managed_network_support::MANAGED_NETWORK_HOST_INTERFACES_CONFIG_PATH),
                ..Default::default()
            })
        })),
        ..Default::default()
    });
    let w = call(handle_persist_managed_network_bridge, json_request::<ManagedNetwork>("POST", &format!("/api/managed-networks/persist-bridge?id={id}"), None), &db, None);
    assert_eq!(w.code(), 200, "{}", w.body_string());
    let seen = seen.lock().clone();
    assert!(seen.len() == 1 && seen[0].id == id && seen[0].bridge == "vmbr7" && seen[0].bridge_mode == MANAGED_NETWORK_BRIDGE_MODE_CREATE, "{seen:?}");
    let resp: BTreeMap<String, String> = decode(&w);
    assert_eq!((resp["status"].as_str(), resp["bridge"].as_str()), ("persisted", "vmbr7"));
    let item = db_get_managed_network(&*db, id).unwrap();
    assert_eq!(item.bridge_mode, MANAGED_NETWORK_BRIDGE_MODE_EXISTING);
    assert!(item.bridge_mtu == 0 && !item.bridge_vlan_aware, "{item:?}");
}

#[test]
fn handle_persist_managed_network_bridge_rejects_existing_mode() {
    let db = open_test_db();
    let id = db_add_managed_network(&*db, &ManagedNetwork { bridge_mode: MANAGED_NETWORK_BRIDGE_MODE_EXISTING.into(), ..network("managed", "vmbr7", true) }).unwrap();
    let w = call(handle_persist_managed_network_bridge, json_request::<ManagedNetwork>("POST", &format!("/api/managed-networks/persist-bridge?id={id}"), None), &db, None);
    assert_validation_issue(&w, 400, "persist", "bridge_mode", "managed network bridge persistence requires create mode");
}

#[test]
fn handle_persist_managed_network_bridge_not_found_includes_issues() {
    let db = open_test_db();
    let w = call(handle_persist_managed_network_bridge, json_request::<ManagedNetwork>("POST", "/api/managed-networks/persist-bridge?id=404", None), &db, None);
    assert_validation_issue(&w, 404, "persist", "id", "managed network not found");
}

fn reload_runtime(pm: &Arc<ProcessManager>) -> ManagedNetworkRuntimeReloadResponse {
    let mut r = Request::new("POST", "/api/managed-networks/reload-runtime", Vec::new());
    let mut w = ResponseWriter::for_request(&r);
    handle_reload_managed_network_runtime(&mut w, &mut r, Some(pm));
    assert_eq!(w.code(), 200, "{}", w.body_string());
    decode(&w)
}

#[test]
fn handle_reload_managed_network_runtime_queues_redistribute() {
    let pm = bare_pm();
    let resp = reload_runtime(&pm);
    assert!(redistribute_pending(&pm), "redistributePending after a reload request");
    assert_eq!(resp.status, "fallback");
    assert_eq!(resp.error, "managed network runtime reload requires database/config context");
    let status = pm.snapshot_managed_network_runtime_reload_status();
    assert_eq!((status.last_request_source.as_str(), status.last_result.as_str()), ("manual", "fallback"));
    assert_eq!(status.last_error, "managed network runtime reload requires database/config context");
    assert!(!status.last_started_at.is_zero() && !status.last_completed_at.is_zero(), "{status:?}");
}

fn reload_harness(ipv6_err: Option<&str>) -> (crate::db::test_support::TestDb, Arc<FakeManagedNetworkRuntime>, Arc<FakeIpv6AssignmentRuntime>, Arc<ProcessManager>) {
    let db = open_test_db();
    db_add_managed_network(&*db, &lab_ipv4_network()).unwrap();
    let managed = Arc::new(FakeManagedNetworkRuntime::default());
    let ipv6 = Arc::new(FakeIpv6AssignmentRuntime { reconcile_err: ipv6_err.map(str::to_string), ..Default::default() });
    let pm = Arc::new(ProcessManager {
        db: Some(db.db.clone()),
        cfg: Some(auto_config()),
        managed_network_runtime: Some(managed.clone()),
        ipv6_runtime: Some(ipv6.clone()),
        ..ProcessManager::bare()
    });
    (db, managed, ipv6, pm)
}

/// The hooks the targeted reload reads, taken in the order of
/// procmgr_managed_network_reload's tests (managed network support, IPv6
/// assignment inventory, egress NAT inventory).
fn reload_guards(support: ManagedNetworkTestHooks, egress: Vec<InterfaceInfo>) -> (SupportHooks, MutexGuard<'static, ()>, EgressInfos) {
    let support = SupportHooks::set(support);
    let ipv6 = crate::ipv6_assignment::ipv6_assignment_test_hook_guard();
    let egress = EgressInfos::set(egress);
    (support, ipv6, egress)
}

fn lab_egress_infos() -> Vec<InterfaceInfo> {
    vec![info("eno1", "", "device"), info("vmbr1", "", "bridge")]
}

#[test]
#[cfg_attr(not(feature = "managed-net"), ignore = "needs managed networks")]
fn handle_reload_managed_network_runtime_runs_targeted_reload_when_context_available() {
    let _hooks = reload_guards(ManagedNetworkTestHooks::default(), lab_egress_infos());
    let (_db, managed, ipv6, pm) = reload_harness(None);
    let resp = reload_runtime(&pm);
    assert!(!redistribute_pending(&pm), "targeted reload without a full redistribute");
    assert_eq!((resp.status.as_str(), resp.error.as_str()), ("success", ""));
    assert_eq!(managed.reconcile_calls.load(Ordering::SeqCst), 1);
    assert_eq!(managed.last_items.lock().len(), 1);
    assert_eq!(ipv6.reconcile_calls.load(Ordering::SeqCst), 1);
    let status = pm.snapshot_managed_network_runtime_reload_status();
    assert_eq!((status.last_request_source.as_str(), status.last_result.as_str()), ("manual", "success"));
    assert!(!status.last_completed_at.is_zero());
}

#[test]
#[cfg_attr(not(feature = "managed-net"), ignore = "needs managed networks")]
fn handle_reload_managed_network_runtime_records_partial_result_on_runtime_error() {
    let _hooks = reload_guards(ManagedNetworkTestHooks::default(), lab_egress_infos());
    let (_db, _managed, _ipv6, pm) = reload_harness(Some("apply failed"));
    let resp = reload_runtime(&pm);
    assert!(!redistribute_pending(&pm));
    assert_eq!((resp.status.as_str(), resp.error.as_str()), ("partial", "ipv6 assignment runtime reconcile: apply failed"));
    let status = pm.snapshot_managed_network_runtime_reload_status();
    assert_eq!((status.last_result.as_str(), status.last_error.as_str()), ("partial", "ipv6 assignment runtime reconcile: apply failed"));
    assert!(!status.last_applied_summary.is_empty());
}

#[test]
#[cfg_attr(not(feature = "managed-net"), ignore = "needs managed networks")]
fn handle_reload_managed_network_runtime_records_partial_result_on_ipv6_assignment_load_error() {
    let _hooks = reload_guards(ManagedNetworkTestHooks::default(), lab_egress_infos());
    crate::procmgr_managed_network_reload::set_load_ipv6_assignments_for_managed_network_reload(Some(Arc::new(|_| Err(anyhow!("load failed")))));
    struct Restore;
    impl Drop for Restore {
        fn drop(&mut self) {
            crate::procmgr_managed_network_reload::set_load_ipv6_assignments_for_managed_network_reload(None);
        }
    }
    let _restore = Restore;
    let (_db, _managed, ipv6, pm) = reload_harness(None);
    let resp = reload_runtime(&pm);
    assert!(!redistribute_pending(&pm));
    assert_eq!((resp.status.as_str(), resp.error.as_str()), ("partial", "load ipv6 assignments: load failed"));
    let status = pm.snapshot_managed_network_runtime_reload_status();
    assert_eq!((status.last_result.as_str(), status.last_error.as_str()), ("partial", "load ipv6 assignments: load failed"));
    assert_eq!(ipv6.reconcile_calls.load(Ordering::SeqCst), 0, "no IPv6 reconcile when assignments fail to load");
}

fn repair(pm: &Arc<ProcessManager>) -> ManagedNetworkRepairResponse {
    let mut r = Request::new("POST", "/api/managed-networks/repair", Vec::new());
    let mut w = ResponseWriter::for_request(&r);
    handle_repair_managed_network_runtime(&mut w, &mut r, Some(pm));
    assert_eq!(w.code(), 200, "{}", w.body_string());
    decode(&w)
}

fn repair_hooks(result: ManagedNetworkRepairResult, err: Option<&'static str>, seen: Arc<Mutex<Vec<ManagedNetwork>>>) -> ManagedNetworkTestHooks {
    ManagedNetworkTestHooks {
        repair_managed_network_host_state: Some(Arc::new(move |items: &[ManagedNetwork]| {
            *seen.lock() = items.to_vec();
            (result.clone(), err.map_or(Ok(()), |text| Err(anyhow!("{text}"))))
        })),
        ..Default::default()
    }
}

#[test]
fn handle_repair_managed_network_runtime_repairs_host_state_before_targeted_reload() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let result = ManagedNetworkRepairResult { bridges: vec!["vmbr1".into()], guest_links: vec!["fwpr100p0->vmbr1".into()] };
    let _hooks = reload_guards(repair_hooks(result, None, Arc::clone(&seen)), Vec::new());
    let (_db, managed, ipv6, pm) = reload_harness(None);
    let resp = repair(&pm);
    assert_eq!(resp.status, "queued");
    assert_eq!(resp.bridges.as_slice(), ["vmbr1".to_string()]);
    assert_eq!(resp.guest_links.as_slice(), ["fwpr100p0->vmbr1".to_string()]);
    let repaired = seen.lock().clone();
    assert!(repaired.len() == 1 && repaired[0].bridge == "vmbr1", "{repaired:?}");
    assert_eq!(managed.reconcile_calls.load(Ordering::SeqCst), 1);
    assert_eq!(ipv6.reconcile_calls.load(Ordering::SeqCst), 1);
}

#[test]
fn handle_repair_managed_network_runtime_returns_partial_when_repair_partially_succeeds() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let result = ManagedNetworkRepairResult { bridges: vec!["vmbr1".into()], guest_links: vec!["fwpr100p0->vmbr1".into()] };
    let _hooks = reload_guards(repair_hooks(result, Some("repair guest links: permission denied"), seen), Vec::new());
    let (_db, managed, ipv6, pm) = reload_harness(None);
    let resp = repair(&pm);
    assert_eq!(resp.status, "partial");
    assert_eq!(resp.bridges.as_slice(), ["vmbr1".to_string()]);
    assert_eq!(resp.guest_links.as_slice(), ["fwpr100p0->vmbr1".to_string()]);
    assert_eq!(resp.error, "repair guest links: permission denied");
    assert_eq!(managed.reconcile_calls.load(Ordering::SeqCst), 1);
    assert_eq!(ipv6.reconcile_calls.load(Ordering::SeqCst), 1);
}

#[test]
fn handle_managed_network_runtime_reload_status_returns_snapshot() {
    let now = GoTime::unix(GoTime::now().unix_sec(), 0);
    let pm = bare_pm();
    {
        let mut st = pm.state.lock();
        let m = &mut st.managed;
        m.managed_runtime_reload_pending = true;
        m.managed_runtime_reload_due_at = now.add(GoDuration::SECOND * 2);
        m.managed_runtime_reload_last_requested_at = now.clone();
        m.managed_runtime_reload_last_request_source = "link_change".into();
        m.managed_runtime_reload_last_request_summary = "tap100i0,vmbr1".into();
        m.managed_runtime_reload_last_started_at = now.add(GoDuration::SECOND * 3);
        m.managed_runtime_reload_last_completed_at = now.add(GoDuration::SECOND * 4);
        m.managed_runtime_reload_last_result = "success".into();
        m.managed_runtime_reload_last_applied_summary = "networks=1 bridges=vmbr1".into();
    }
    let mut r = Request::new("GET", "/api/managed-networks/runtime-status", Vec::new());
    let mut w = ResponseWriter::for_request(&r);
    handle_managed_network_runtime_reload_status(&mut w, &mut r, Some(&pm));
    assert_eq!(w.code(), 200, "{}", w.body_string());
    let status: ManagedNetworkRuntimeReloadStatus = decode(&w);
    assert!(status.pending);
    assert_eq!(
        (status.last_request_source.as_str(), status.last_request_summary.as_str(), status.last_applied_summary.as_str()),
        ("link_change", "tap100i0,vmbr1", "networks=1 bridges=vmbr1")
    );
}

#[test]
fn handle_delete_managed_network_removes_row() {
    let db = open_test_db();
    let id = db_add_managed_network(&*db, &network("managed", "vmbr0", true)).unwrap();
    let w = call(handle_delete_managed_network, json_request::<ManagedNetwork>("DELETE", &format!("/api/managed-networks?id={id}"), None), &db, None);
    assert_eq!(w.code(), 200, "{}", w.body_string());
    assert!(db_get_managed_network(&*db, id).is_err(), "the network is gone");
}

// ---- api_managed_network_reservations_test.go ----

fn lab_reservation_network(db: &Db) -> i64 {
    db_add_managed_network(db, &ManagedNetwork { i_pv4_enabled: true, i_pv4_cidr: "192.0.2.1/24".into(), ..network("lab", "vmbr0", true) }).unwrap()
}

#[test]
fn managed_network_reservation_persists_in_db_and_deletes_with_managed_network() {
    let db = open_test_db();
    let network_id = lab_reservation_network(&db);
    let input = ManagedNetworkReservation {
        managed_network_id: network_id,
        mac_address: "aa:bb:cc:dd:ee:ff".into(),
        i_pv4_address: "192.0.2.10".into(),
        remark: "vm100".into(),
        ..Default::default()
    };
    let id = db_add_managed_network_reservation(&*db, &input).unwrap();
    let item = db_get_managed_network_reservation(&*db, id).unwrap();
    assert!(item.managed_network_id == network_id && item.mac_address == input.mac_address && item.i_pv4_address == input.i_pv4_address, "{item:?}");
    db_delete_managed_network(&*db, network_id).unwrap();
    assert!(db_get_managed_network_reservation(&*db, id).is_err(), "the reservation goes with its network");
}

#[test]
fn handle_list_managed_network_reservations_includes_managed_network_details() {
    let db = open_test_db();
    let network_id = lab_reservation_network(&db);
    db_add_managed_network_reservation(
        &*db,
        &ManagedNetworkReservation { managed_network_id: network_id, mac_address: "aa:bb:cc:dd:ee:ff".into(), i_pv4_address: "192.0.2.10".into(), remark: "vm100".into(), ..Default::default() },
    )
    .unwrap();
    let mut r = Request::new("GET", "/api/managed-network-reservations", Vec::new());
    let mut w = ResponseWriter::for_request(&r);
    handle_list_managed_network_reservations(&mut w, &mut r, Some(&db.db));
    assert_eq!(w.code(), 200, "{}", w.body_string());
    let items: Vec<ManagedNetworkReservationStatus> = decode(&w);
    assert_eq!(items.len(), 1);
    assert_eq!((items[0].managed_network_name.as_str(), items[0].managed_network_bridge.as_str()), ("lab", "vmbr0"));
}

#[test]
fn handle_add_managed_network_reservation_validation_error_includes_issues() {
    let db = open_test_db();
    let w = call(
        handle_add_managed_network_reservation,
        json_request("POST", "/api/managed-network-reservations", Some(&ManagedNetworkReservation::default())),
        &db,
        None,
    );
    assert_validation_issue(&w, 400, "create", "managed_network_id", "is required");
}

#[test]
fn handle_update_managed_network_reservation_not_found_includes_issues() {
    let db = open_test_db();
    let body = ManagedNetworkReservation { id: 404, managed_network_id: 1, mac_address: "aa:bb:cc:dd:ee:ff".into(), i_pv4_address: "192.0.2.10".into(), ..Default::default() };
    let w = call(handle_update_managed_network_reservation, json_request("PUT", "/api/managed-network-reservations", Some(&body)), &db, None);
    assert_validation_issue(&w, 404, "update", "id", "managed network reservation not found");
}

#[test]
fn handle_delete_managed_network_reservation_not_found_includes_issues() {
    let db = open_test_db();
    let w = call(
        handle_delete_managed_network_reservation,
        json_request::<ManagedNetworkReservation>("DELETE", "/api/managed-network-reservations?id=404", None),
        &db,
        None,
    );
    assert_validation_issue(&w, 404, "delete", "id", "managed network reservation not found");
}

#[test]
fn load_managed_network_reservation_candidates_uses_enabled_network_scope() {
    let db = open_test_db();
    let enabled = lab_reservation_network(&db);
    let disabled =
        db_add_managed_network(&*db, &ManagedNetwork { i_pv4_enabled: true, i_pv4_cidr: "192.0.3.1/24".into(), ..network("disabled", "vmbr1", false) }).unwrap();
    for (network_id, mac, ip) in [(enabled, "aa:bb:cc:dd:ee:01", "192.0.2.10"), (disabled, "aa:bb:cc:dd:ee:02", "192.0.3.10")] {
        db_add_managed_network_reservation(&*db, &ManagedNetworkReservation { managed_network_id: network_id, mac_address: mac.into(), i_pv4_address: ip.into(), ..Default::default() })
            .unwrap();
    }
    let got = Arc::new(Mutex::new((Vec::<ManagedNetwork>::new(), Vec::<ManagedNetworkReservation>::new())));
    let sink = Arc::clone(&got);
    let _hooks = SupportHooks::set(ManagedNetworkTestHooks {
        load_managed_network_reservation_candidates: Some(Arc::new(move |networks: &[ManagedNetwork], reservations: &[ManagedNetworkReservation]| {
            *sink.lock() = (networks.to_vec(), reservations.to_vec());
            Ok(Vec::new())
        })),
        ..Default::default()
    });
    let items = crate::managed_network_support::load_managed_network_reservation_candidates(&*db).unwrap();
    assert!(items.is_empty());
    let (networks, reservations) = got.lock().clone();
    assert!(networks.len() == 1 && networks[0].id == enabled, "{networks:?}");
    assert!(reservations.len() == 1 && reservations[0].managed_network_id == enabled, "{reservations:?}");
}

// TestManagedNetworkReservationConstraintIssuesFromDBErrorMapsUniqueIndexConflict (db_constraints_test.go).
#[test]
fn managed_network_reservation_constraint_issues_from_db_error_maps_unique_index_conflict() {
    let db = open_test_db();
    let network_id = lab_reservation_network(&db);
    db_add_managed_network_reservation(
        &*db,
        &ManagedNetworkReservation { managed_network_id: network_id, mac_address: "aa:bb:cc:dd:ee:ff".into(), i_pv4_address: "192.0.2.10".into(), ..Default::default() },
    )
    .unwrap();
    let tx = db.db.begin().unwrap();
    let item = ManagedNetworkReservation { managed_network_id: network_id, mac_address: "AA:BB:CC:DD:EE:FF".into(), i_pv4_address: "192.0.2.11".into(), ..Default::default() };
    let err = db_add_managed_network_reservation(&tx, &item).expect_err("want a unique constraint failure");
    let issues = managed_network_reservation_constraint_issues_from_db_error(&tx, &item, &err, "create");
    assert_eq!(issues.len(), 1, "{issues:?}");
    assert_eq!((issues[0].field.as_str(), issues[0].message.as_str()), ("mac_address", "mac_address conflicts with reservation #1"));
}

// The reservation validators' remaining branches (no Go test names them;
// the corpus covers them against Go too).
#[test]
fn managed_network_reservation_validation_branches() {
    let db = open_test_db();
    let network_id = lab_reservation_network(&db);
    let off = db_add_managed_network(&*db, &network("off", "vmbr2", true)).unwrap();
    let bad = db_add_managed_network(&*db, &ManagedNetwork { i_pv4_enabled: true, i_pv4_cidr: "nonsense".into(), ..network("bad", "vmbr3", true) }).unwrap();
    let add = |id: i64, mac: &str, ip: &str| {
        let body = ManagedNetworkReservation { managed_network_id: id, mac_address: mac.into(), i_pv4_address: ip.into(), ..Default::default() };
        call(handle_add_managed_network_reservation, json_request("POST", "/api/managed-network-reservations", Some(&body)), &db, None)
    };
    assert_validation_issue(&add(999, "aa:bb:cc:dd:ee:ff", "192.0.2.10"), 404, "create", "managed_network_id", "managed network not found");
    assert_validation_issue(&add(off, "aa:bb:cc:dd:ee:ff", "192.0.2.10"), 400, "create", "managed_network_id", "managed network ipv4 is disabled");
    assert_validation_issue(&add(bad, "aa:bb:cc:dd:ee:ff", "192.0.2.10"), 400, "create", "managed_network_id", "managed network ipv4 configuration is invalid");
    assert_validation_issue(&add(network_id, "aa:bb:cc:dd:ee", "192.0.2.10"), 400, "create", "mac_address", "must be a valid Ethernet MAC address");
    assert_validation_issue(&add(network_id, "aa:bb:cc:dd:ee:ff", "198.51.100.10"), 400, "create", "ipv4_address", "must stay inside managed network ipv4_cidr");
    assert_validation_issue(&add(network_id, "aa:bb:cc:dd:ee:ff", "192.0.2.1"), 400, "create", "ipv4_address", "must not use the managed network gateway address");
    assert_validation_issue(&add(network_id, "aa:bb:cc:dd:ee:ff", "192.0.2.255"), 400, "create", "ipv4_address", "must use a usable host address");
    let w = add(network_id, "AA-BB-CC-DD-EE-FF", "192.0.2.10");
    assert_eq!(w.code(), 200, "{}", w.body_string());
    let created: ManagedNetworkReservation = decode(&w);
    assert_eq!(created.mac_address, "aa:bb:cc:dd:ee:ff");
    assert_validation_issue(&add(network_id, "aa:bb:cc:dd:ee:ff", "192.0.2.11"), 400, "create", "mac_address", &format!("conflicts with reservation #{}", created.id));
    assert_validation_issue(&add(network_id, "aa:bb:cc:dd:ee:01", "192.0.2.10"), 400, "create", "ipv4_address", &format!("conflicts with reservation #{}", created.id));
    let w = call(
        handle_delete_managed_network_reservation,
        json_request::<ManagedNetworkReservation>("DELETE", &format!("/api/managed-network-reservations?id={}", created.id), None),
        &db,
        None,
    );
    assert_eq!((w.code(), w.body_string()), (200, format!("{{\"id\":{}}}\n", created.id)));
}

// ---- the validators as pure functions, against Go ----

const AREA_CASES: &str = include_str!("../../tests/fixtures/api/area_validators.json");
const AREA_RESULTS: &str = include_str!("../../tests/fixtures/api/area_validators.jsonl");

veer_gocompat::go_json_struct! {
    /// The netservice stats under Go's field names (the Go type has no tags).
    #[derive(Debug, Clone, Default)]
    struct AreaStats ["netservice.IPv6AssignmentRuntimeStats"] {
        ra_advertisement_count: u64 => "RAAdvertisementCount" as "uint64",
        dhcpv6_reply_count: u64 => "DHCPv6ReplyCount" as "uint64",
        runtime_status: String => "RuntimeStatus",
        runtime_detail: String => "RuntimeDetail",
    }
}

veer_gocompat::go_json_struct! {
    #[derive(Debug, Clone, Default)]
    struct AreaPlugin ["struct"] {
        id: String => "id",
        name: String => "name",
        version: String => "version",
        stability: String => "stability",
        status: String => "status",
        builtin: bool => "builtin",
        runtime: crate::model::PluginRuntimeState => "runtime",
        resource_usage: Option<Box<crate::model::PluginResourceUsage>> => "resource_usage",
    }
}

veer_gocompat::go_json_struct! {
    #[derive(Debug, Clone, Default)]
    struct AreaCatalog ["struct"] {
        plugins: json::GoSlice<AreaPlugin> => "plugins",
    }
}

veer_gocompat::go_json_struct! {
    #[derive(Debug, Clone, Default)]
    struct AreaCase ["app.riirAPIAreaCase"] {
        name: String => "name",
        kind: String => "kind",
        item: json::RawJson => "item" [omitempty],
        scope: String => "scope" [omitempty],
        require_id: bool => "require_id" [omitempty],
        existing: json::GoSlice<IPv6Assignment> => "existing" [omitempty],
        value: String => "value" [omitempty],
        max_record_bytes: i64 => "max_record_bytes" [omitempty] as "int",
        ids: json::GoSlice<i64> => "ids" [omitempty],
        stats: BTreeMap<i64, AreaStats> => "stats" [omitempty],
        catalog: json::RawJson => "catalog" [omitempty],
    }
}

veer_gocompat::go_json_struct! {
    #[derive(Debug, Clone, Default)]
    struct AreaFile ["app.riirAPIAreaFile"] {
        host_interfaces: json::GoSlice<HostNetworkInterface> => "host_interfaces",
        cases: json::GoSlice<AreaCase> => "cases",
    }
}

veer_gocompat::go_json_struct! {
    struct AreaResult ["app.riirAPIAreaResult"] {
        name: String => "name",
        out: json::GoValue => "out",
        error: String => "error",
    }
}

veer_gocompat::go_json_struct! {
    struct AreaManagedOut ["app.riirAPIAreaManagedOut"] {
        normalized: ManagedNetwork => "normalized",
        config: json::GoSlice<crate::model::RuleValidationIssue> => "config",
        host: json::GoSlice<crate::model::RuleValidationIssue> => "host",
        create: ManagedNetwork => "create",
        create_issues: json::GoSlice<crate::model::RuleValidationIssue> => "create_issues",
    }
}

veer_gocompat::go_json_struct! {
    struct AreaIpv6Out ["app.riirAPIAreaIPv6Out"] {
        item: IPv6Assignment => "item",
        issues: json::GoSlice<crate::model::RuleValidationIssue> => "issues",
    }
}

veer_gocompat::go_json_struct! {
    struct AreaRecordOut ["app.riirAPIAreaRecordOut"] {
        canonical: String => "canonical",
        canonical_error: String => "canonical_error",
        data: String => "data",
        data_error: String => "data_error",
    }
}

veer_gocompat::go_json_struct! {
    struct AreaAggregateOut ["app.riirAPIAreaAggregateOut"] {
        status: String => "status",
        detail: String => "detail",
        ra: u64 => "ra" as "uint64",
        dhcp: u64 => "dhcp" as "uint64",
    }
}

fn err_text<T>(result: &Result<T>) -> String {
    result.as_ref().err().map(|e| e.to_string()).unwrap_or_default()
}

/// One case of tests/fixtures/api/area_validators.json, as Go's
/// TestRIIRAPIAreaValidators runs it (the slices of issues are nil when
/// empty: the Go validators append to nil ones).
fn run_area_case(c: &AreaCase, hosts: &[HostNetworkInterface]) -> AreaResult {
    use crate::api::plugin_data::{canonical_plugin_record_json, plugin_path_token, plugin_record_data_json, plugin_record_list_page_from_query};
    use crate::model::{LoadedPlugin, PluginCatalog, PluginResource};
    let issues = |v: Vec<crate::model::RuleValidationIssue>| json::GoSlice::appended(v);
    let (out, error) = match c.kind.as_str() {
        "managed_network" => {
            let mut item = ManagedNetwork::default();
            json::unmarshal(c.item.as_bytes(), &mut item).unwrap();
            let host = validate_managed_network_bridge_host_state(&item);
            let created = prepare_managed_network_create(item.clone());
            let error = err_text(&host) + &err_text(&created);
            let (create, create_issues) = created.unwrap_or_default();
            let out = AreaManagedOut {
                normalized: normalize_managed_network(item.clone()),
                config: issues(validate_managed_network_bridge_config(&item, &c.scope)),
                host: issues(host.unwrap_or_default()),
                create,
                create_issues: issues(create_issues),
            };
            (json::GoValue::dynamic(out), error)
        }
        "reservation_mac" => {
            let mac = normalize_managed_network_reservation_mac_address(&c.value);
            let error = err_text(&mac);
            (json::GoValue::String(mac.unwrap_or_default()), error)
        }
        "ipv6" => {
            let mut item = IPv6Assignment::default();
            json::unmarshal(c.item.as_bytes(), &mut item).unwrap();
            let by_name = crate::host_network::build_host_network_interface_map(hosts);
            let (item, found) = crate::ipv6_assignment::normalize_and_validate_ipv6_assignment(item, &c.scope, c.require_id, &by_name, hosts, c.existing.as_slice());
            (json::GoValue::dynamic(AreaIpv6Out { item, issues: issues(found) }), String::new())
        }
        "plugin_token" => {
            let token = plugin_path_token(&c.value);
            let error = err_text(&token);
            (json::GoValue::String(token.unwrap_or_default()), error)
        }
        "record_json" => {
            let canonical = canonical_plugin_record_json(c.value.as_bytes());
            let resource = PluginResource { id: "res".into(), max_record_bytes: c.max_record_bytes, ..Default::default() };
            let data = plugin_record_data_json(c.value.as_bytes(), &resource);
            let out = AreaRecordOut {
                canonical_error: err_text(&canonical),
                canonical: canonical.unwrap_or_default(),
                data_error: err_text(&data),
                data: data.unwrap_or_default(),
            };
            (json::GoValue::dynamic(out), String::new())
        }
        "record_page" => {
            let (values, _) = crate::gohttp::url::parse_query(&c.value);
            let page = plugin_record_list_page_from_query(&values);
            let error = err_text(&page);
            let page = page.unwrap_or(crate::api::plugin_data::PluginRecordListPage { limit: 0, offset: 0 });
            let out = BTreeMap::from([("limit".to_string(), json::GoValue::Int(page.limit)), ("offset".to_string(), json::GoValue::Int(page.offset))]);
            (json::GoValue::Object(out), error)
        }
        "aggregate" => {
            let stats: BTreeMap<i64, Ipv6AssignmentRuntimeStats> = c
                .stats
                .iter()
                .map(|(id, s)| {
                    let stat = Ipv6AssignmentRuntimeStats {
                        ra_advertisement_count: s.ra_advertisement_count,
                        dhcpv6_reply_count: s.dhcpv6_reply_count,
                        runtime_status: s.runtime_status.clone(),
                        runtime_detail: s.runtime_detail.clone(),
                    };
                    (*id, stat)
                })
                .collect();
            let (status, detail, ra, dhcp) = aggregate_managed_network_ipv6_runtime_status(c.ids.as_slice(), &stats);
            (json::GoValue::dynamic(AreaAggregateOut { status, detail, ra, dhcp }), String::new())
        }
        "prometheus" => {
            let mut input = AreaCatalog::default();
            json::unmarshal(c.catalog.as_bytes(), &mut input).unwrap();
            let mut catalog = PluginCatalog::default();
            for p in input.plugins.into_vec() {
                catalog.plugins.push(LoadedPlugin {
                    plugin_manifest_id: p.id,
                    plugin_manifest__name: p.name,
                    plugin_manifest__version: p.version,
                    plugin_manifest__stability: p.stability,
                    status: p.status,
                    builtin: p.builtin,
                    runtime: p.runtime,
                    resource_usage: p.resource_usage,
                    ..Default::default()
                });
            }
            let text = String::from_utf8(crate::api::plugin_metrics::render_plugin_prometheus_metrics(&catalog)).unwrap();
            (json::GoValue::String(text), String::new())
        }
        other => panic!("unknown kind {other:?}"),
    };
    AreaResult { name: c.name.clone(), out, error }
}

/// The managed network, reservation, IPv6 assignment and plugin record
/// validators and helpers on the cases of
/// tests/fixtures/api/area_validators.json (fixed host data), compared
/// line by line with Go's TestRIIRAPIAreaValidators output
/// (area_validators.jsonl, see tests/gocompat/api_server_fixture_test.go.txt).
#[test]
fn area_validators_match_go() {
    let mut file = AreaFile::default();
    json::unmarshal(AREA_CASES.as_bytes(), &mut file).unwrap();
    let hosts = file.host_interfaces.as_slice().to_vec();
    let _hooks = ManagedHooks::set(Some(hosts.clone()), None);
    let want: Vec<&str> = AREA_RESULTS.lines().collect();
    assert_eq!(want.len(), file.cases.as_slice().len());
    let mut failures = Vec::new();
    for (c, want) in file.cases.as_slice().iter().zip(want) {
        let got = String::from_utf8(json::marshal(&run_area_case(c, &hosts)).unwrap()).unwrap();
        if got != want {
            failures.push(format!("{}\n  go:   {want}\n  rust: {got}", c.name));
        }
    }
    assert!(failures.is_empty(), "{} of {} cases differ:\n{}", failures.len(), file.cases.as_slice().len(), failures.join("\n"));
}

// controlplane_bench_test.go BenchmarkBuildManagedNetworkStatuses (a phase 3
// leftover, ported in 4g-1) as a timing test: 32 managed networks on
// existing bridges, each with 8 guest taps, 4 reservations, an egress NAT
// and IPv4 and IPv6 runtime statuses, built `VEER_BENCH_REPEAT` times
// (default 200; Go's adaptive b.N). Prints the mean per build.
#[test]
#[ignore = "timing test: --ignored --nocapture --exact api::area_tests::benchmark_build_managed_network_statuses"]
fn benchmark_build_managed_network_statuses() {
    use crate::egress_nat::EGRESS_NAT_TYPE_SYMMETRIC;
    use crate::model::EgressNAT;
    let (network_count, children_per_network, reservations_per_network) = (32i64, 8i64, 4i64);
    let db = open_test_db();
    let mut infos = vec![InterfaceInfo { name: "eno1".into(), kind: "device".into(), addrs: vec!["198.51.100.1".to_string()].into(), ..Default::default() }];
    for i in 0..network_count {
        let bridge = format!("vmbr{i}");
        infos.push(info(&bridge, "", "bridge"));
        for child in 0..children_per_network {
            infos.push(info(&format!("tap{}i0", 1000 + i * children_per_network + child), &bridge, "tap"));
        }
    }
    for i in 0..network_count {
        let octet = i + 1;
        let bridge = format!("vmbr{i}");
        let id = db_add_managed_network(
            &*db,
            &ManagedNetwork {
                name: format!("network-{i}"),
                bridge_mode: MANAGED_NETWORK_BRIDGE_MODE_EXISTING.into(),
                bridge: bridge.clone(),
                uplink_interface: "eno1".into(),
                i_pv4_enabled: true,
                i_pv4_cidr: format!("192.168.{octet}.1/24"),
                i_pv4_gateway: format!("192.168.{octet}.1"),
                i_pv4_pool_start: format!("192.168.{octet}.10"),
                i_pv4_pool_end: format!("192.168.{octet}.200"),
                i_pv4_dns_servers: "1.1.1.1,8.8.8.8".into(),
                i_pv6_enabled: true,
                i_pv6_parent_interface: "eno1".into(),
                i_pv6_parent_prefix: format!("2001:db8:{octet:x}::/64"),
                i_pv6_assignment_mode: MANAGED_NETWORK_IPV6_ASSIGNMENT_MODE_SINGLE128.into(),
                enabled: true,
                ..Default::default()
            },
        )
        .unwrap();
        for child in 0..reservations_per_network {
            // Go `benchmarkMACAddress`.
            let mac = format!("02:00:{:02x}:{:02x}:{:02x}:{:02x}", (i >> 8) & 0xff, i & 0xff, child & 0xff, (i + child) & 0xff);
            let reservation = ManagedNetworkReservation {
                managed_network_id: id,
                mac_address: mac,
                i_pv4_address: format!("192.168.{octet}.{}", 10 + child),
                remark: format!("reservation-{i}-{child}"),
                ..Default::default()
            };
            db_add_managed_network_reservation(&*db, &reservation).unwrap();
        }
        let egress = EgressNAT { parent_interface: bridge, out_interface: "eno1".into(), protocol: "tcp+udp".into(), nat_type: EGRESS_NAT_TYPE_SYMMETRIC.into(), enabled: true, ..Default::default() };
        crate::db::db_add_egress_nat(&*db, &egress).unwrap();
    }
    let items = crate::db::db_get_managed_networks(&*db).unwrap();
    let explicit_ipv6 = crate::db::db_get_ipv6_assignments(&*db).unwrap();
    let explicit_egress_nat = crate::db::db_get_egress_nats(&*db).unwrap();
    let compiled = crate::managed_network_runtime::compile_managed_network_runtime(&items, &explicit_ipv6, &explicit_egress_nat, &infos);
    let mut managed_statuses = BTreeMap::new();
    let mut ipv6_stats = BTreeMap::new();
    for item in &items {
        managed_statuses.insert(item.id, ManagedNetworkRuntimeStatus { runtime_status: "running".into(), runtime_detail: "listening for dhcpv4".into(), dhcpv4_reply_count: 1024 });
        for assignment_id in compiled.previews.get(&item.id).map(|preview| preview.generated_ipv6_assignment_ids.clone()).unwrap_or_default() {
            ipv6_stats.insert(
                assignment_id,
                Ipv6AssignmentRuntimeStats {
                    runtime_status: "running".into(),
                    runtime_detail: "router advertisement: active".into(),
                    ra_advertisement_count: 256,
                    dhcpv6_reply_count: 128,
                },
            );
        }
    }
    let pm = ProcessManager {
        managed_network_runtime: Some(Arc::new(FakeManagedNetworkRuntime { statuses: managed_statuses, ..Default::default() })),
        ipv6_runtime: Some(Arc::new(FakeIpv6AssignmentRuntime { stats: ipv6_stats, ..Default::default() })),
        ..ProcessManager::bare()
    };
    let _hooks = ManagedHooks::set(None, Some(infos));
    let repeat: u32 = std::env::var("VEER_BENCH_REPEAT").ok().and_then(|value| value.parse().ok()).filter(|value| *value > 0).unwrap_or(200);
    let statuses = build_managed_network_statuses(&*db, &items, Some(&pm)).unwrap();
    assert_eq!(statuses.len(), network_count as usize);
    assert!(statuses.iter().all(|status| status.child_interface_count == children_per_network && status.reservation_count == reservations_per_network), "fixture statuses: {:?}", statuses.first());
    let started = std::time::Instant::now();
    for _ in 0..repeat {
        std::hint::black_box(build_managed_network_statuses(&*db, &items, Some(&pm)).unwrap());
    }
    let per_op = started.elapsed().as_nanos() as f64 / f64::from(repeat);
    eprintln!("BenchmarkBuildManagedNetworkStatuses\t{repeat}\t{per_op:.0} ns/op");
}
