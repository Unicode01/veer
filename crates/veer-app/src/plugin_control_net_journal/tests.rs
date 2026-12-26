//! Ports of plugin_control_net_journal_test.go, plugin_control_net_recovery_test.go
//! and the pure case of plugin_control_net_noop_test.go: journals written
//! the way a transaction writes them, then recovered with the recording
//! admin (plugin_control_netns/test_support.rs carries Go's failing
//! admins; the lease tests' runtime and admins are
//! plugin_resource_ownership/test_support.rs).

use std::sync::Arc;
use std::time::Duration;

use super::*;
use crate::model::{PluginControlNetNeighState, PluginControlNetRouteNexthop, PluginControlNetRouteNexthopState, PluginControlNetRuleState, PluginOwnedRouteMutation};
use crate::plugin_control_net::pending::plugin_control_neigh_request_matches_state;
use crate::plugin_control_net::test_support::{contains_plugin_net_admin_call, PluginControlNetAdminTest};
use crate::plugin_control_net::PluginControlNetLinkInfo;
use crate::plugin_control_netns::test_support::PluginControlNetworkProviderTest;
use crate::plugin_control_runtime::test_support::open_test_db;

fn admin_of(fake: PluginControlNetworkProviderTest) -> (Arc<PluginControlNetworkProviderTest>, Arc<dyn PluginControlNetAdmin>) {
    let fake = Arc::new(fake);
    let admin: Arc<dyn PluginControlNetAdmin> = fake.clone();
    (fake, admin)
}

/// A fake with only the recording admin (Go `&pluginControlNetAdminTest{...}`).
fn plain_admin(inner: PluginControlNetAdminTest) -> (Arc<PluginControlNetworkProviderTest>, Arc<dyn PluginControlNetAdmin>) {
    admin_of(PluginControlNetworkProviderTest::with_admin(inner, false))
}

fn links(items: &[(&str, i64)]) -> PluginControlNetAdminTest {
    PluginControlNetAdminTest::with_links(&items.iter().map(|(name, if_index)| PluginControlNetLinkInfo { name: name.to_string(), if_index: *if_index, ..Default::default() }).collect::<Vec<_>>())
}

fn lease(db: &Db, plugin_id: &str, resource_type: &str, resource_key: &str, metadata: &str) {
    veer_store::add_plugin_owned_resource(
        db,
        &PluginOwnedResource {
            plugin_id: plugin_id.into(),
            resource_type: resource_type.into(),
            resource_key: resource_key.into(),
            metadata_json: metadata.into(),
            ..Default::default()
        },
    )
    .unwrap();
}

fn lease_row(db: &Db, resource_type: &str, resource_key: &str) -> Option<PluginOwnedResource> {
    veer_store::plugin_owned_resource_or_nil(db, resource_type, resource_key).unwrap()
}

/// Go `mustPluginNetTransactionStateJSONForTest`.
fn state_json(entries: Vec<PluginNetTransactionEntry>) -> String {
    marshal_text(&PluginNetTransactionState { version: PLUGIN_NET_TRANSACTION_JOURNAL_VERSION, boot_id: String::new(), entries: GoSlice::from_vec(entries) }).unwrap()
}

/// Go `addPendingPluginNetTransactionForTest`.
fn add_pending(db: &Db, plugin_id: &str, kind: &str, started: i64, entries: Vec<PluginNetTransactionEntry>) -> PluginNetTransaction {
    let record = PluginNetTransaction {
        transaction_id: format!("{plugin_id}-{kind}-{started}"),
        plugin_id: plugin_id.into(),
        kind: kind.into(),
        state_json: state_json(entries),
        started_count: started,
        ..Default::default()
    };
    veer_store::add_plugin_net_transaction(db, &record).unwrap();
    record
}

fn pending_row(db: &Db, id: &str) -> Option<PluginNetTransaction> {
    veer_store::plugin_net_transaction_or_nil(db, id).unwrap()
}

/// Go `assertNoPluginNetTransactions`.
fn assert_no_plugin_net_transactions(db: &Db) {
    let rows = veer_store::get_plugin_net_transactions(db).unwrap();
    assert!(rows.is_empty(), "pending plugin network transactions = {rows:?}, want none");
}

fn route(dst: &str, dev: &str, table: i64) -> PluginControlNetRouteRequest {
    PluginControlNetRouteRequest { dst: dst.into(), dev: dev.into(), table, ..Default::default() }
}

/// Go `auditJournalEntry`.
fn audit_journal_entry(kind: &str) -> PluginNetTransactionEntry {
    match kind {
        "route" => {
            let req = route("198.51.100.0/24", "host0", 100);
            PluginNetTransactionEntry {
                present: true,
                resource_type: PLUGIN_OWNED_RESOURCE_TYPE_ROUTE.into(),
                resource_key: plugin_control_net_route_lease_key(&req),
                route_request: Some(Box::new(req)),
                ..Default::default()
            }
        }
        "rule" => {
            let req = PluginControlNetRuleRequest { family: "ipv4".into(), priority: 1000, table: 100, iif: "host0".into(), ..Default::default() };
            PluginNetTransactionEntry {
                present: true,
                resource_type: PLUGIN_OWNED_RESOURCE_TYPE_RULE.into(),
                resource_key: plugin_control_net_rule_lease_key(&req),
                rule_request: Some(Box::new(req)),
                ..Default::default()
            }
        }
        _ => {
            let req = PluginControlNetNeighRequest { interface: "host0".into(), ip: "192.0.2.1".into(), mac: "02:00:00:00:00:02".into(), state: "permanent".into(), ..Default::default() };
            PluginNetTransactionEntry {
                present: true,
                resource_type: PLUGIN_OWNED_RESOURCE_TYPE_NEIGHBOR.into(),
                resource_key: plugin_control_net_neigh_lease_key(&req),
                neigh_request: Some(Box::new(req)),
                ..Default::default()
            }
        }
    }
}

fn recover(db: &Db, admin: Option<&Arc<dyn PluginControlNetAdmin>>) -> Result<()> {
    recover_pending_plugin_net_transactions(Some(db), admin)
}

// ---- plugin_control_net_journal_test.go ----

/// Go TestRecoverPendingPluginNetTransactionsRestoresKernelAndLease.
#[test]
fn recover_restores_kernel_and_lease() {
    let route_req = PluginControlNetRouteRequest { gateway: "192.0.2.2".into(), ..route("198.51.100.0/24", "host0", 100) };
    let rule_req = PluginControlNetRuleRequest { family: "ipv4".into(), priority: 1000, table: 100, src: "192.0.2.0/24".into(), iif: "host0".into(), ..Default::default() };
    let neigh_req = PluginControlNetNeighRequest { interface: "host0".into(), ip: "192.0.2.1".into(), mac: "02:00:00:00:00:02".into(), state: "permanent".into(), ..Default::default() };
    let cases = vec![
        (
            PLUGIN_NET_TRANSACTION_KIND_ROUTE,
            PluginNetTransactionEntry {
                present: true,
                resource_type: PLUGIN_OWNED_RESOURCE_TYPE_ROUTE.into(),
                resource_key: plugin_control_net_route_lease_key(&route_req),
                route_request: Some(Box::new(route_req.clone())),
                route_original: GoSlice::from_vec(vec![PluginControlNetRouteState {
                    dst: "198.51.100.0/24".into(),
                    gateway: "192.0.2.1".into(),
                    dev: "host0".into(),
                    table: 100,
                    ..Default::default()
                }]),
                ..Default::default()
            },
            "routeDelete:198.51.100.0/24:host0:192.0.2.2:100:0",
            "routeRestore:1",
        ),
        (
            PLUGIN_NET_TRANSACTION_KIND_RULE,
            PluginNetTransactionEntry {
                present: true,
                resource_type: PLUGIN_OWNED_RESOURCE_TYPE_RULE.into(),
                resource_key: plugin_control_net_rule_lease_key(&rule_req),
                rule_request: Some(Box::new(rule_req.clone())),
                rule_original: GoSlice::from_vec(vec![PluginControlNetRuleState { request: rule_req.clone(), ..Default::default() }]),
                ..Default::default()
            },
            "ruleDelete:ipv4|1000|100|192.0.2.0/24||0|0|false|host0||false",
            "ruleRestore:1",
        ),
        (
            PLUGIN_NET_TRANSACTION_KIND_NEIGHBOR,
            PluginNetTransactionEntry {
                present: true,
                resource_type: PLUGIN_OWNED_RESOURCE_TYPE_NEIGHBOR.into(),
                resource_key: plugin_control_net_neigh_lease_key(&neigh_req),
                neigh_request: Some(Box::new(neigh_req.clone())),
                neigh_original: GoSlice::from_vec(vec![PluginControlNetNeighState {
                    request: PluginControlNetNeighRequest { mac: "02:00:00:00:00:01".into(), ..neigh_req.clone() },
                    ..Default::default()
                }]),
                ..Default::default()
            },
            "neighDelete:host0|192.0.2.1|0",
            "neighRestore:1",
        ),
    ];
    for (kind, mut entry, want_delete, want_restore) in cases {
        let db = open_test_db();
        const PLUGIN_ID: &str = "crash_recovery";
        const OLD_METADATA: &str = r#"{"version":1,"state":"old"}"#;
        entry.lease_before = PluginNetLeaseSnapshot { exists: true, plugin_id: PLUGIN_ID.into(), metadata_json: OLD_METADATA.into() };
        lease(&db.db, PLUGIN_ID, &entry.resource_type, &entry.resource_key, r#"{"version":1,"state":"new"}"#);
        let record = add_pending(&db.db, PLUGIN_ID, kind, 1, vec![entry.clone()]);
        let (fake, admin) = plain_admin(PluginControlNetAdminTest::default());
        recover(&db.db, Some(&admin)).unwrap_or_else(|err| panic!("{kind}: {err:#}"));
        for want in [want_delete, want_restore] {
            assert!(contains_plugin_net_admin_call(&fake.admin_calls(), want), "{kind}: recovery calls = {:?}, missing {want}", fake.admin_calls());
        }
        let restored = lease_row(&db.db, &entry.resource_type, &entry.resource_key);
        assert_eq!(restored.map(|row| row.metadata_json).as_deref(), Some(OLD_METADATA), "{kind}: restored lease");
        assert!(pending_row(&db.db, &record.transaction_id).is_none(), "{kind}: the journal remained");
    }
}

/// Go TestRecoverPendingPluginMultipathRouteTransaction.
#[test]
fn recover_multipath_route_transaction() {
    let db = open_test_db();
    const PLUGIN_ID: &str = "multipath_crash_recovery";
    let req = PluginControlNetRouteRequest {
        dst: "198.51.100.0/24".into(),
        table: 100,
        metric: 10,
        nexthops: GoSlice::from_vec(vec![
            PluginControlNetRouteNexthop { dev: "host0".into(), gateway: "192.0.2.2".into(), weight: 1, ..Default::default() },
            PluginControlNetRouteNexthop { dev: "host1".into(), gateway: "192.0.3.2".into(), weight: 2, ..Default::default() },
        ]),
        ..Default::default()
    };
    let original = PluginControlNetRouteState {
        dst: req.dst.clone(),
        table: req.table,
        metric: req.metric,
        nexthops: GoSlice::from_vec(vec![
            PluginControlNetRouteNexthopState { dev: "host0".into(), dev_if_index: 50, gateway: "192.0.2.1".into(), weight: 1, ..Default::default() },
            PluginControlNetRouteNexthopState { dev: "host1".into(), dev_if_index: 51, gateway: "192.0.3.1".into(), weight: 1, ..Default::default() },
        ]),
        ..Default::default()
    };
    let key = plugin_control_net_route_lease_key(&req);
    const PREVIOUS: &str = r#"{"version":1,"state":"previous"}"#;
    lease(&db.db, PLUGIN_ID, PLUGIN_OWNED_RESOURCE_TYPE_ROUTE, &key, r#"{"version":1,"state":"current"}"#);
    let entry = PluginNetTransactionEntry {
        present: true,
        resource_type: PLUGIN_OWNED_RESOURCE_TYPE_ROUTE.into(),
        resource_key: key.clone(),
        lease_before: PluginNetLeaseSnapshot { exists: true, plugin_id: PLUGIN_ID.into(), metadata_json: PREVIOUS.into() },
        route_request: Some(Box::new(req)),
        route_original: GoSlice::from_vec(vec![original]),
        ..Default::default()
    };
    let record = add_pending(&db.db, PLUGIN_ID, PLUGIN_NET_TRANSACTION_KIND_ROUTE, 1, vec![entry]);
    let (fake, admin) = plain_admin(links(&[("host0", 50), ("host1", 51)]));
    recover(&db.db, Some(&admin)).unwrap();
    let calls = fake.admin_calls();
    assert!(contains_plugin_net_admin_call(&calls, "routeDelete:198.51.100.0/24:::100:10") && contains_plugin_net_admin_call(&calls, "routeRestore:1"), "calls = {calls:?}");
    assert_eq!(lease_row(&db.db, PLUGIN_OWNED_RESOURCE_TYPE_ROUTE, &key).map(|row| row.metadata_json).as_deref(), Some(PREVIOUS));
    assert!(pending_row(&db.db, &record.transaction_id).is_none());
}

/// Go TestRecoverPendingPluginNetTransactionRemovesLeaseThatDidNotExist.
#[test]
fn recover_removes_lease_that_did_not_exist() {
    let db = open_test_db();
    let req = route("203.0.113.0/24", "host0", 100);
    let entry = PluginNetTransactionEntry {
        present: true,
        resource_type: PLUGIN_OWNED_RESOURCE_TYPE_ROUTE.into(),
        resource_key: plugin_control_net_route_lease_key(&req),
        route_request: Some(Box::new(req)),
        ..Default::default()
    };
    lease(&db.db, "crash_absent_lease", &entry.resource_type, &entry.resource_key, r#"{"version":1}"#);
    add_pending(&db.db, "crash_absent_lease", PLUGIN_NET_TRANSACTION_KIND_ROUTE, 1, vec![entry.clone()]);
    let (_, admin) = plain_admin(PluginControlNetAdminTest::default());
    recover(&db.db, Some(&admin)).unwrap();
    assert!(lease_row(&db.db, &entry.resource_type, &entry.resource_key).is_none(), "the lease remained");
}

/// Go TestRecoverPendingPluginNetTransactionFailureRetainsJournal.
#[test]
fn recover_failure_retains_journal() {
    let db = open_test_db();
    let req = route("198.51.100.0/24", "host0", 100);
    let entry = PluginNetTransactionEntry {
        present: true,
        resource_type: PLUGIN_OWNED_RESOURCE_TYPE_ROUTE.into(),
        resource_key: plugin_control_net_route_lease_key(&req),
        route_original: GoSlice::from_vec(vec![PluginControlNetRouteState { dst: req.dst.clone(), dev: req.dev.clone(), table: req.table, ..Default::default() }]),
        route_request: Some(Box::new(req)),
        ..Default::default()
    };
    let record = add_pending(&db.db, "recovery_failure", PLUGIN_NET_TRANSACTION_KIND_ROUTE, 1, vec![entry]);
    let mut fake = PluginControlNetworkProviderTest::with_admin(PluginControlNetAdminTest::default(), false);
    fake.route_restore_err = Some("injected restore failure".into());
    let (_, admin) = admin_of(fake);
    let err = recover(&db.db, Some(&admin)).unwrap_err();
    assert!(format!("{err:#}").contains("injected restore failure"), "{err:#}");
    assert!(pending_row(&db.db, &record.transaction_id).is_some(), "the journal was dropped");
}

/// Go TestRecoverPendingPluginNetTransactionRejectsMalformedJournalWithoutMutation.
#[test]
fn recover_rejects_malformed_journal_without_mutation() {
    let wrong_key = state_json(vec![PluginNetTransactionEntry {
        present: true,
        resource_type: PLUGIN_OWNED_RESOURCE_TYPE_ROUTE.into(),
        resource_key: "wrong".into(),
        route_request: Some(Box::new(route("198.51.100.0/24", "host0", 100))),
        ..Default::default()
    }]);
    for (name, state, want) in [("trailing_json", r#"{"version":1,"entries":[]} {}"#.to_string(), "trailing"), ("wrong_resource_key", wrong_key, "does not match")] {
        let db = open_test_db();
        let record = PluginNetTransaction {
            transaction_id: format!("malformed-{name}"),
            plugin_id: "malformed".into(),
            kind: PLUGIN_NET_TRANSACTION_KIND_ROUTE.into(),
            state_json: state,
            started_count: 1,
            ..Default::default()
        };
        veer_store::add_plugin_net_transaction(&db.db, &record).unwrap();
        let (fake, admin) = plain_admin(PluginControlNetAdminTest::default());
        let err = recover(&db.db, Some(&admin)).unwrap_err();
        assert!(format!("{err:#}").contains(want), "{name}: {err:#}, want {want}");
        assert!(fake.admin_calls().is_empty(), "{name}: malformed recovery mutated the network: {:?}", fake.admin_calls());
        assert!(pending_row(&db.db, &record.transaction_id).is_some(), "{name}: the journal was dropped");
    }
}

/// Go TestRecoverPendingPluginNetTransactionDeletesUnstartedJournalWithoutAdmin.
#[test]
fn recover_deletes_unstarted_journal_without_admin() {
    let db = open_test_db();
    let record = PluginNetTransaction {
        transaction_id: "unstarted".into(),
        plugin_id: "unstarted".into(),
        kind: "invalid".into(),
        state_json: "not-json".into(),
        started_count: 0,
        ..Default::default()
    };
    veer_store::add_plugin_net_transaction(&db.db, &record).unwrap();
    recover(&db.db, None).unwrap();
    assert!(pending_row(&db.db, &record.transaction_id).is_none());
}

// ---- plugin_control_net_recovery_test.go ----

/// Go TestPluginNetFailedRollbackPreservesRecoveryState.
#[test]
fn failed_rollback_preserves_recovery_state() {
    use crate::plugin_control_runtime::test_support::TempDir;
    use crate::plugin_resource_ownership::test_support::{write_network_lease_plugin, LeaseTestRuntime};
    for (kind, body) in [
        ("route", r#"net.route.transaction([{op:"replace",request:{dst:"198.51.100.0/24",dev:"host0",table:100}}])"#),
        ("rule", r#"net.rule.transaction([{op:"replace",request:{family:"ipv4",priority:1000,table:100,iif:"host0"}}])"#),
        ("neighbor", r#"net.neigh.transaction([{op:"replace",request:{interface:"host0",ip:"192.0.2.1",mac:"02:00:00:00:00:02"}}])"#),
    ] {
        let dir = TempDir::new();
        let id = format!("audit_{kind}");
        write_network_lease_plugin(&dir.0, &id, &format!("exports.onAction=function(){{return {body};}};"));
        let host0 = PluginControlNetLinkInfo { name: "host0".into(), if_index: 50, kind: "device".into(), mtu: 1500, up: true, arp: true, ..Default::default() };
        let mut fake = PluginControlNetworkProviderTest::with_admin(PluginControlNetAdminTest::with_links(&[host0]), false);
        fake.fail_mutations = true;
        let (_, admin) = admin_of(fake);
        let run = LeaseTestRuntime::new(dir, admin, &id);
        let err = run.query(&id, "{}").unwrap_err();
        assert!(format!("{err:#}").contains("injected rollback failure"), "{kind}: wrong injection result: {err:#}");
        let journals = veer_store::get_plugin_net_transactions(&run.db.db).unwrap();
        let owned = run.owned(&id);
        assert!(!journals.is_empty(), "{kind}: recovery journal was deleted despite failed rollback");
        assert!(!owned.is_empty(), "{kind}: ownership was released despite failed kernel cleanup");
    }
}

/// Go TestPluginNetRecoveryPersistsIndependentProgress.
#[test]
fn recovery_persists_independent_progress() {
    let db = open_test_db();
    let bad = audit_journal_entry("route");
    let mut good = audit_journal_entry("route");
    let good_req = PluginControlNetRouteRequest { dst: "203.0.113.0/24".into(), ..good.route_request.as_deref().unwrap().clone() };
    good.resource_key = plugin_control_net_route_lease_key(&good_req);
    good.route_request = Some(Box::new(good_req.clone()));
    let record = add_pending(&db.db, "partial", "route", 2, vec![bad.clone(), good.clone()]);
    for entry in [&bad, &good] {
        lease(&db.db, "partial", &entry.resource_type, &entry.resource_key, r#"{"version":1}"#);
    }
    let fake = PluginControlNetworkProviderTest::with_admin(PluginControlNetAdminTest::default(), false);
    *fake.failed_route_dst.lock().unwrap() = bad.route_request.as_ref().unwrap().dst.clone();
    let (fake, admin) = admin_of(fake);
    assert!(recover(&db.db, Some(&admin)).is_err(), "missing injected error");
    let pending = pending_row(&db.db, &record.transaction_id).expect("the journal remains");
    let state = decode_plugin_net_transaction_state(&pending).unwrap();
    assert!(!state.entries[0].resolved && state.entries[1].resolved, "incorrect durable progress: {:?}", state.entries);
    assert!(lease_row(&db.db, &bad.resource_type, &bad.resource_key).is_some(), "the failed slot lost its lease");
    check_pending_plugin_net_resources(Some(&db.db), "partial", &[PluginOwnedResourceRef::new(&good.resource_type, &good.resource_key)]).expect("the healthy slot is blocked");
    assert!(check_pending_plugin_net_resources(Some(&db.db), "partial", &[PluginOwnedResourceRef::new(&bad.resource_type, &bad.resource_key)]).is_err(), "the failed slot is not fenced");
    lease(&db.db, "healthy_new_owner", &good.resource_type, &good.resource_key, r#"{"version":1}"#);
    fake.inner.calls.lock().unwrap().clear();
    fake.failed_route_dst.lock().unwrap().clear();
    recover(&db.db, Some(&admin)).unwrap();
    let calls = fake.admin_calls();
    assert!(!calls.iter().any(|call| call.contains(&good_req.dst)), "replayed the resolved healthy slot: {calls:?}");
    assert_eq!(lease_row(&db.db, &good.resource_type, &good.resource_key).map(|row| row.plugin_id).as_deref(), Some("healthy_new_owner"));
    assert_no_plugin_net_transactions(&db.db);
}

/// Go TestPluginNetRecoveryInterfaceGeneration.
#[test]
fn recovery_interface_generation() {
    let original = PluginControlNetLinkInfo { name: "host0".into(), if_index: 50, kind: "dummy".into(), mac: "02:00:00:00:00:01".into(), mtu: 1500, up: true, ..Default::default() };
    for kind in ["route", "rule", "neighbor"] {
        for scenario in ["down", "mtu_address_change", "removed", "recreated", "kind_reused_index", "mac_reused_index"] {
            let db = open_test_db();
            let mut entry = audit_journal_entry(kind);
            entry.link_identities = GoSlice::from_vec(vec![PluginNetTransactionLinkIdentity {
                name: original.name.clone(),
                if_index: original.if_index,
                kind: original.kind.clone(),
                mac: original.mac.clone(),
            }]);
            add_pending(&db.db, "generation", kind, 1, vec![entry]);
            let mut current = original.clone();
            let mut want_mutation = false;
            match scenario {
                "down" => {
                    current.up = false;
                    want_mutation = true;
                }
                "mtu_address_change" => {
                    current.mtu = 1300;
                    current.addresses = vec!["198.51.100.1/24".into()];
                    want_mutation = true;
                }
                "recreated" => current.if_index += 1,
                "kind_reused_index" => current.kind = "veth".into(),
                "mac_reused_index" => current.mac = "02:00:00:00:00:02".into(),
                _ => {}
            }
            let inner = PluginControlNetAdminTest::with_links(&[current]);
            if scenario == "removed" {
                inner.links.lock().unwrap().clear();
            }
            let (fake, admin) = plain_admin(inner);
            recover(&db.db, Some(&admin)).unwrap_or_else(|err| panic!("{kind}/{scenario}: {err:#}"));
            let calls = fake.admin_calls();
            assert_eq!(!calls.is_empty(), want_mutation, "{kind}/{scenario}: unsafe or missing recovery calls: {calls:?}");
            assert_no_plugin_net_transactions(&db.db);
        }
    }
}

/// Go TestPluginNetRecoveryDoesNotReleaseNewGenerationLease.
#[test]
fn recovery_does_not_release_new_generation_lease() {
    let db = open_test_db();
    let mut entry = audit_journal_entry("route");
    entry.link_identities = GoSlice::from_vec(vec![PluginNetTransactionLinkIdentity { name: "host0".into(), if_index: 50, ..Default::default() }]);
    add_pending(&db.db, "same_plugin", "route", 1, vec![entry.clone()]);
    let metadata = format!(r#"{{"version":1,"boot_id":{},"dev_ifindex":51}}"#, veer_gocompat::fmt::quote(&plugin_ownership_boot_id()));
    lease(&db.db, "same_plugin", &entry.resource_type, &entry.resource_key, &metadata);
    let (fake, admin) = plain_admin(links(&[("host0", 51)]));
    recover(&db.db, Some(&admin)).unwrap();
    assert_eq!(lease_row(&db.db, &entry.resource_type, &entry.resource_key).map(|row| row.metadata_json), Some(metadata));
    assert!(fake.admin_calls().is_empty(), "new generation affected: {:?}", fake.admin_calls());
}

/// Go TestPluginNetResourceLocksIsolateSlotsAndReleaseEntries (the entry
/// bookkeeping is checked by plugin_control_net_locks' own test).
#[test]
fn resource_locks_isolate_slots() {
    let db = open_test_db();
    let a = vec![PluginOwnedResourceRef::new(PLUGIN_OWNED_RESOURCE_TYPE_ROUTE, "a"), PluginOwnedResourceRef::new(PLUGIN_OWNED_RESOURCE_TYPE_ROUTE, "a")];
    let b = vec![PluginOwnedResourceRef::new(PLUGIN_OWNED_RESOURCE_TYPE_ROUTE, "b")];
    let release_a = lock_plugin_net_resources(Some(&db.db), &a);
    let (acquired_tx, acquired_rx) = std::sync::mpsc::channel::<()>();
    let (done_b_tx, done_b_rx) = std::sync::mpsc::channel::<()>();
    let db_a = db.db.clone();
    let a_clone = a.clone();
    let thread_a = std::thread::spawn(move || {
        let release = lock_plugin_net_resources(Some(&db_a), &a_clone);
        acquired_tx.send(()).unwrap();
        drop(release);
    });
    let db_b = db.db.clone();
    std::thread::spawn(move || {
        drop(lock_plugin_net_resources(Some(&db_b), &b));
        done_b_tx.send(()).unwrap();
    });
    done_b_rx.recv_timeout(Duration::from_secs(1)).expect("independent slot blocked");
    assert!(acquired_rx.try_recv().is_err(), "overlapping slot was not serialized");
    drop(release_a);
    acquired_rx.recv_timeout(Duration::from_secs(1)).expect("slot lock did not release");
    thread_a.join().unwrap();
}

/// Go TestPluginNetRecoveryPreservesNewOwner.
#[test]
fn recovery_preserves_new_owner() {
    for kind in ["route", "rule", "neighbor"] {
        let db = open_test_db();
        let entry = audit_journal_entry(kind);
        add_pending(&db.db, "old_plugin", kind, 1, vec![entry.clone()]);
        lease(&db.db, "new_plugin", &entry.resource_type, &entry.resource_key, r#"{"version":1}"#);
        let (fake, admin) = plain_admin(PluginControlNetAdminTest::default());
        recover(&db.db, Some(&admin)).unwrap_or_else(|err| panic!("{kind}: discard superseded recovery: {err:#}"));
        assert_eq!(lease_row(&db.db, &entry.resource_type, &entry.resource_key).map(|row| row.plugin_id).as_deref(), Some("new_plugin"), "{kind}");
        assert!(fake.admin_calls().is_empty(), "{kind}: mutated the new owner's kernel state: {:?}", fake.admin_calls());
    }
}

/// Go TestPluginNetRecoveryUnwindsOverlappingJournals.
#[test]
fn recovery_unwinds_overlapping_journals() {
    let db = open_test_db();
    let mut entry = audit_journal_entry("route");
    const ID: &str = "audit_overlap";
    add_pending(&db.db, ID, "route", 1, vec![entry.clone()]);
    entry.lease_before = PluginNetLeaseSnapshot { exists: true, plugin_id: ID.into(), metadata_json: r#"{"version":1,"marker":"intermediate"}"#.into() };
    veer_store::add_plugin_net_transaction(
        &db.db,
        &PluginNetTransaction {
            transaction_id: "second-journal".into(),
            plugin_id: ID.into(),
            kind: "route".into(),
            state_json: state_json(vec![entry.clone()]),
            started_count: 1,
            ..Default::default()
        },
    )
    .unwrap();
    lease(&db.db, ID, &entry.resource_type, &entry.resource_key, r#"{"version":1,"marker":"latest"}"#);
    let (_, admin) = plain_admin(PluginControlNetAdminTest::default());
    recover(&db.db, Some(&admin)).unwrap();
    let row = lease_row(&db.db, &entry.resource_type, &entry.resource_key);
    assert!(row.is_none(), "recovery resurrected the intermediate lease instead of the absence before the transaction: {row:?}");
}

/// Go TestPluginNetPurgeRequiresRecovery.
#[test]
fn purge_requires_recovery() {
    let db = open_test_db();
    const ID: &str = "audit_purge";
    add_pending(&db.db, ID, "route", 1, vec![audit_journal_entry("route")]);
    assert!(veer_store::delete_plugin_data(Some(&db.db), ID).is_err(), "purge discarded unresolved recovery");
    assert_eq!(veer_store::get_plugin_net_transactions(&db.db).unwrap().len(), 1);
    let (_, admin) = plain_admin(PluginControlNetAdminTest::default());
    recover(&db.db, Some(&admin)).unwrap();
    veer_store::delete_plugin_data(Some(&db.db), ID).unwrap();
    assert_no_plugin_net_transactions(&db.db);
}

/// Go TestPluginNetRecoveryWaitsForUnstartedOperation.
#[test]
fn recovery_waits_for_unstarted_operation() {
    let db = open_test_db();
    let entry = audit_journal_entry("route");
    let record = add_pending(&db.db, "active", "route", 0, vec![entry.clone()]);
    let unlock = lock_plugin_net_resources(Some(&db.db), &[PluginOwnedResourceRef::new(&entry.resource_type, &entry.resource_key)]);
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    let recovery_db = db.db.clone();
    std::thread::spawn(move || done_tx.send(recover_pending_plugin_net_transactions(Some(&recovery_db), None).map_err(|err| format!("{err:#}"))).unwrap());
    if let Ok(result) = done_rx.recv_timeout(Duration::from_millis(30)) {
        drop(unlock);
        panic!("recovery bypassed the active operation: {result:?}");
    }
    let current = pending_row(&db.db, &record.transaction_id);
    drop(unlock);
    assert!(current.is_some(), "the active journal was removed");
    done_rx.recv_timeout(Duration::from_secs(3)).expect("recovery did not resume").unwrap();
    assert_no_plugin_net_transactions(&db.db);
}

/// Go TestPluginNetRecoveryMalformedNewerJournalIsolatesPluginKind.
#[test]
fn recovery_malformed_newer_journal_isolates_plugin_kind() {
    let db = open_test_db();
    let older = add_pending(&db.db, "bad", "route", 1, vec![audit_journal_entry("route")]);
    let newer = PluginNetTransaction { transaction_id: "corrupt".into(), plugin_id: "bad".into(), kind: "route".into(), started_count: 1, state_json: "invalid".into(), ..Default::default() };
    veer_store::add_plugin_net_transaction(&db.db, &newer).unwrap();
    let other = add_pending(&db.db, "good", "neighbor", 1, vec![audit_journal_entry("neighbor")]);
    let (fake, admin) = plain_admin(PluginControlNetAdminTest::default());
    assert!(recover(&db.db, Some(&admin)).is_err(), "corruption hidden");
    for id in [&older.transaction_id, &newer.transaction_id] {
        assert!(pending_row(&db.db, id).is_some(), "unsafe older recovery: {id}");
    }
    assert!(pending_row(&db.db, &other.transaction_id).is_none(), "unrelated recovery blocked");
    let calls = fake.admin_calls();
    assert!(!calls.iter().any(|call| call.starts_with("route")), "the corrupt journal did not fence the older route: {calls:?}");
}

/// Go TestPluginNetFailedNewerRecoveryFencesOlderSnapshot.
#[test]
fn failed_newer_recovery_fences_older_snapshot() {
    let db = open_test_db();
    let (bad, good) = (audit_journal_entry("route"), audit_journal_entry("neighbor"));
    let old = add_pending(&db.db, "same", "route", 1, vec![bad.clone()]);
    add_pending(&db.db, "newer", "route", 1, vec![bad.clone()]);
    add_pending(&db.db, "other", "neighbor", 1, vec![good.clone()]);
    let fake = PluginControlNetworkProviderTest::with_admin(PluginControlNetAdminTest::default(), false);
    *fake.failed_route_dst.lock().unwrap() = bad.route_request.as_ref().unwrap().dst.clone();
    let (fake, admin) = admin_of(fake);
    assert!(recover(&db.db, Some(&admin)).is_err(), "injected error hidden");
    assert!(pending_row(&db.db, &old.transaction_id).is_some(), "the older snapshot bypassed the newer failure");
    let calls = fake.admin_calls();
    assert!(!calls.iter().any(|call| call.starts_with("routeRestore")), "restore after a failed delete: {calls:?}");
    check_pending_plugin_net_resources(Some(&db.db), "other", &[PluginOwnedResourceRef::new(&good.resource_type, &good.resource_key)]).expect("unrelated slot fenced");
    fake.failed_route_dst.lock().unwrap().clear();
    recover(&db.db, Some(&admin)).unwrap();
    assert_no_plugin_net_transactions(&db.db);
}

/// Go TestPluginNetCleanupFailureRetainsDependentInterface.
#[test]
fn cleanup_failure_retains_dependent_interface() {
    let db = open_test_db();
    let host0 = PluginControlNetLinkInfo { name: "host0".into(), if_index: 50, kind: "dummy".into(), ..Default::default() };
    let fake = PluginControlNetworkProviderTest::with_admin(PluginControlNetAdminTest::with_links(&[host0]), false);
    *fake.failed_route_dst.lock().unwrap() = "198.51.100.0/24".into();
    let (fake, admin) = admin_of(fake);
    let mut req = audit_journal_entry("route").route_request.as_deref().unwrap().clone();
    req.dev = "host0".into();
    let route_json = marshal_text(&PluginOwnedRouteMutation { version: 1, current: req.clone(), current_present: true, dev_if_index: 50, ..Default::default() }).unwrap();
    lease(&db.db, "cleanup", PLUGIN_OWNED_RESOURCE_TYPE_ROUTE, &plugin_control_net_route_lease_key(&req), &route_json);
    lease(&db.db, "cleanup", PLUGIN_OWNED_RESOURCE_TYPE_LINK, "host0", r#"{"name":"host0","ifindex":50,"kind":"dummy"}"#);
    lease(&db.db, "cleanup", PLUGIN_OWNED_RESOURCE_TYPE_LINK, "already_missing", r#"{"name":"already_missing","ifindex":51,"kind":"dummy"}"#);
    crate::plugin_resource_ownership::cleanup_plugin_owned_resources(Some(&db.db), Some(&admin), "cleanup").expect_err("injected error hidden");
    assert!(fake.inner.links.lock().unwrap().contains_key("host0"), "failed route's interface was removed");
    assert!(lease_row(&db.db, PLUGIN_OWNED_RESOURCE_TYPE_LINK, "already_missing").is_none(), "unrelated cleanup blocked");
    fake.failed_route_dst.lock().unwrap().clear();
    crate::plugin_resource_ownership::cleanup_plugin_owned_resources(Some(&db.db), Some(&admin), "cleanup").unwrap();
    let items = veer_store::get_plugin_owned_resources(&db.db, "cleanup").unwrap();
    assert!(items.is_empty(), "leaked ownership: {items:?}");
}

/// Go TestPluginNetLegacyRecoveryRequiresRecordedInterfaceIdentity.
#[test]
fn legacy_recovery_requires_recorded_interface_identity() {
    for scenario in ["unchanged", "recreated", "unrecorded"] {
        let db = open_test_db();
        let entry = audit_journal_entry("route");
        let state = marshal_text(&PluginNetTransactionState { version: 1, boot_id: String::new(), entries: GoSlice::from_vec(vec![entry.clone()]) }).unwrap();
        veer_store::add_plugin_net_transaction(
            &db.db,
            &PluginNetTransaction { transaction_id: "legacy".into(), plugin_id: "legacy".into(), kind: "route".into(), state_json: state, started_count: 1, ..Default::default() },
        )
        .unwrap();
        if scenario != "unrecorded" {
            let metadata = format!(r#"{{"version":1,"boot_id":{},"dev_ifindex":50}}"#, veer_gocompat::fmt::quote(&plugin_ownership_boot_id()));
            lease(&db.db, "legacy", &entry.resource_type, &entry.resource_key, &metadata);
        }
        let index = if scenario == "recreated" { 51 } else { 50 };
        let (fake, admin) = plain_admin(links(&[("host0", index)]));
        let result = recover(&db.db, Some(&admin));
        let calls = fake.admin_calls();
        if scenario == "unrecorded" {
            assert!(result.is_err() && calls.is_empty(), "{scenario}: unrecorded legacy recovery guessed today's interface: {result:?} {calls:?}");
            assert_eq!(veer_store::get_plugin_net_transactions(&db.db).unwrap().len(), 1, "{scenario}: unsafe journal discarded");
        } else {
            result.unwrap_or_else(|err| panic!("{scenario}: {err:#}"));
            assert_eq!(!calls.is_empty(), scenario == "unchanged", "{scenario}: unexpected legacy mutations: {calls:?}");
            assert_no_plugin_net_transactions(&db.db);
        }
    }
}

/// Go TestPluginNetRecoveryPreservesSamePluginNewerLease.
#[test]
fn recovery_preserves_same_plugin_newer_lease() {
    let db = open_test_db();
    let entry = audit_journal_entry("route");
    add_pending(&db.db, "same", "route", 1, vec![entry.clone()]);
    let newer = PluginControlNetRouteRequest { dev: "host1".into(), ..entry.route_request.as_deref().unwrap().clone() };
    let raw = marshal_text(&PluginOwnedRouteMutation { version: 1, current: newer, current_present: true, ..Default::default() }).unwrap();
    lease(&db.db, "same", &entry.resource_type, &entry.resource_key, &raw);
    let (fake, admin) = plain_admin(PluginControlNetAdminTest::default());
    recover(&db.db, Some(&admin)).unwrap();
    assert_eq!(lease_row(&db.db, &entry.resource_type, &entry.resource_key).map(|row| row.metadata_json), Some(raw));
    assert!(fake.admin_calls().is_empty(), "newer same-plugin lease changed: {:?}", fake.admin_calls());
    assert_no_plugin_net_transactions(&db.db);
}

// ---- plugin_control_net_noop_test.go ----

/// Go TestPluginNetReplaceThatChangesNothingWritesNothing: a repair pass
/// re-asserts routes, rules and neighbours every tick. Once they hold, the
/// pass must not touch the kernel or the store: no journal row, no lease
/// write. A slot that drifted still goes through the journal.
#[cfg(feature = "store-sqlite")] // counts the writes with triggers
#[test]
fn replace_that_changes_nothing_writes_nothing() {
    use crate::plugin_control_runtime::test_support::TempDir;
    use crate::plugin_resource_ownership::test_support::{count_plugin_net_store_writes, plugin_net_mutation_calls, write_network_lease_plugin, LeaseTestRuntime, WrappedNetAdmin};
    let dir = TempDir::new();
    write_network_lease_plugin(
        &dir.0,
        "net_noop",
        r#"
exports.onAction = function () {
  net.route.replace({dst:"0.0.0.0/0", gateway:"192.0.2.1", dev:"host0", table:100});
  net.rule.replace({family:"ipv4", priority:1000, table:100, src:"192.0.2.0/24", iif:"host0"});
  net.neigh.replace({interface:"host0", ip:"192.0.2.1", mac:"02:00:00:00:00:02", state:"permanent"});
  net.route.transaction([
    {op:"replace", request:{dst:"198.51.100.0/24", gateway:"192.0.2.1", dev:"host0", table:100}},
    {op:"replace", request:{dst:"203.0.113.0/24", gateway:"192.0.2.1", dev:"host0", table:100}}
  ]);
  return {};
};"#,
    );
    let host0 = PluginControlNetLinkInfo { name: "host0".into(), if_index: 50, kind: "device".into(), mtu: 1500, up: true, arp: true, ..Default::default() };
    let controller = Arc::new(WrappedNetAdmin::bundled_repair(PluginControlNetAdminTest::with_links(&[host0])));
    let run = LeaseTestRuntime::new(dir, controller.clone(), "net_noop");
    let writes = count_plugin_net_store_writes(&run.db.db);
    let pass = || -> Vec<String> {
        let before = controller.calls().len();
        run.query("net_noop", "{}").unwrap();
        plugin_net_mutation_calls(&controller.calls()[before..])
    };
    let mutations = pass();
    assert_eq!(mutations.len(), 5, "first pass mutations = {mutations:?}, want the 5 entries created");
    let (journal, leases) = writes();
    assert!(journal != 0 && leases != 0, "first pass wrote journal={journal} leases={leases}; want both");
    let leases = run.owned("net_noop");
    assert_eq!(leases.len(), 5, "leases = {leases:?}");
    for round in 0..2 {
        let mutations = pass();
        assert!(mutations.is_empty(), "pass {round} mutated the kernel: {mutations:?}");
        let (journal, lease_writes) = writes();
        assert!(journal == 0 && lease_writes == 0, "pass {round} wrote journal={journal} leases={lease_writes}; want nothing");
    }
    assert_eq!(run.owned("net_noop"), leases, "leases changed on a pass that changed nothing");

    // The default route drifted: that slot goes through the journal again.
    let key = plugin_control_net_route_lease_key(&PluginControlNetRouteRequest {
        dst: "0.0.0.0/0".into(),
        gateway: "192.0.2.1".into(),
        dev: "host0".into(),
        table: 100,
        ..Default::default()
    });
    {
        let mut snapshots = controller.route_snapshots.lock().unwrap();
        let states = snapshots.get_mut(&key).unwrap_or_else(|| panic!("route snapshot for {key} missing"));
        assert_eq!(states.len(), 1);
        states[0].gateway = "192.0.2.9".into();
    }
    let mutations = pass();
    assert!(
        mutations.len() == 1 && mutations[0].starts_with("routeReplace:0.0.0.0/0:host0:192.0.2.1"),
        "drifted pass mutations = {mutations:?}, want the default route replaced"
    );
    let (journal, _) = writes();
    assert!(journal != 0, "a drifted route was replaced without a recovery journal");
    assert_no_plugin_net_transactions(&run.db.db);
}

/// Go TestPluginNeighMatchIgnoresTheTransactionGuard.
#[test]
fn neigh_match_ignores_the_transaction_guard() {
    let state = PluginControlNetNeighState {
        request: PluginControlNetNeighRequest { interface: "host0".into(), ip: "192.0.2.1".into(), mac: "02:00:00:00:00:02".into(), state: "permanent".into(), ..Default::default() },
        link_if_index: 50,
        ..Default::default()
    };
    let mut req = PluginControlNetNeighRequest { expected_if_index: 50, interface: "host0".into(), ip: "192.0.2.1".into(), mac: "02:00:00:00:00:02".into(), state: "permanent".into(), ..Default::default() };
    assert!(plugin_control_neigh_request_matches_state(&req, &state), "the guarded request does not match its snapshot");
    req.mac = "02:00:00:00:00:03".into();
    assert!(!plugin_control_neigh_request_matches_state(&req, &state), "a neighbour with another MAC matched");
}

/// Go TestPluginNetReplaceOfAnEntryThatAlreadyExistedWritesNothing: a slot
/// that already held what the plugin asks before the plugin ever claimed it
/// gets a lease that the release drops at once; re-asserting it writes
/// nothing either.
#[cfg(feature = "store-sqlite")] // counts the writes with triggers
#[test]
fn replace_of_an_entry_that_already_existed_writes_nothing() {
    use crate::plugin_control_runtime::test_support::TempDir;
    use crate::plugin_resource_ownership::test_support::{count_plugin_net_store_writes, plugin_net_mutation_calls, write_network_lease_plugin, LeaseTestRuntime, WrappedNetAdmin};
    let dir = TempDir::new();
    write_network_lease_plugin(
        &dir.0,
        "net_noop_existing",
        r#"
exports.onAction = function () {
  net.route.replace({dst:"0.0.0.0/0", gateway:"192.0.2.1", dev:"host0", table:100});
  return {};
};"#,
    );
    let request = PluginControlNetRouteRequest { dst: "0.0.0.0/0".into(), gateway: "192.0.2.1".into(), dev: "host0".into(), table: 100, ..Default::default() };
    let host0 = PluginControlNetLinkInfo { name: "host0".into(), if_index: 50, kind: "device".into(), mtu: 1500, up: true, arp: true, ..Default::default() };
    let mut inner = PluginControlNetAdminTest::with_links(&[host0]);
    inner.route_snapshots.insert(
        plugin_control_net_route_lease_key(&request),
        vec![PluginControlNetRouteState { dst: "0.0.0.0/0".into(), gateway: "192.0.2.1".into(), dev: "host0".into(), dev_if_index: 50, table: 100, ..Default::default() }],
    );
    let controller = Arc::new(WrappedNetAdmin::bundled_repair(inner));
    let run = LeaseTestRuntime::new(dir, controller.clone(), "net_noop_existing");
    let writes = count_plugin_net_store_writes(&run.db.db);
    for round in 0..2 {
        let before = controller.calls().len();
        run.query("net_noop_existing", "{}").unwrap();
        let mutations = plugin_net_mutation_calls(&controller.calls()[before..]);
        assert!(mutations.is_empty(), "pass {round} mutated the kernel: {mutations:?}");
        let (journal, leases) = writes();
        assert!(journal == 0 && leases == 0, "pass {round} wrote journal={journal} leases={leases}; want nothing");
    }
    let leases = run.owned("net_noop_existing");
    assert!(leases.is_empty(), "leases = {leases:?}; want none for a route the plugin did not change");
}

// ---- encoding ----

/// The journal a transaction writes is Go's JSON of the state.
#[test]
fn begin_writes_the_journal_go_writes() {
    let db = open_test_db();
    let item = crate::plugin_control_net_batch::PluginControlNetRouteBatchItem {
        request: route("198.51.100.0/24", "host0", 100),
        present: true,
        links: vec![PluginNetTransactionLinkIdentity { name: "host0".into(), if_index: 50, kind: "device".into(), mac: "02:00:00:00:00:50".into() }],
        ..Default::default()
    };
    let mut record = begin_plugin_route_net_transaction(Some(&db.db), "journal_plugin", &[item]).unwrap();
    assert_eq!(record.transaction_id.len(), 32);
    assert_eq!(record.started_count, 0);
    let boot = plugin_ownership_boot_id();
    let boot_field = if boot.is_empty() { String::new() } else { format!(r#""boot_id":{},"#, veer_gocompat::fmt::quote(&boot)) };
    assert_eq!(
        record.state_json,
        format!(
            r#"{{"version":2,{boot_field}"entries":[{{"link_identities":[{{"name":"host0","ifindex":50,"kind":"device","mac":"02:00:00:00:00:50"}}],"present":true,"resource_type":"net.route","resource_key":"198.51.100.0/24|100|0","lease_before":{{}},"namespace_identity":{{}},"route_request":{{"dst":"198.51.100.0/24","dev":"host0","table":100}}}}]}}"#
        )
    );
    mark_plugin_net_transaction_started(Some(&db.db), &mut record, 1).unwrap();
    assert_eq!(pending_row(&db.db, &record.transaction_id).unwrap().started_count, 1);
    assert!(format!("{:#}", mark_plugin_net_transaction_started(Some(&db.db), &mut record, 0).unwrap_err()).contains("journal is invalid"));
    complete_plugin_net_transaction(Some(&db.db), &record).unwrap();
    assert_no_plugin_net_transactions(&db.db);
    assert_eq!(format!("{:#}", begin_plugin_net_transaction(None, "x", "route", GoSlice::new()).unwrap_err()), "plugin network transaction journal is unavailable");
}
