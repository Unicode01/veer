//! Port of plugin_resource_ownership_test.go (JS test plugins through the
//! test engine, the recording admin of plugin_control_net's test_support).

use std::collections::BTreeMap;
use std::sync::Arc;

use veer_gocompat::json::{self, RawJson};

use super::test_support::*;
use super::*;
use crate::model::{PluginCatalog, PluginControlNetNeighState, PluginControlNetRuleState};
use crate::plugin_control_net::test_support::{contains_plugin_net_admin_call, PluginControlNetAdminTest};
use crate::plugin_control_runtime::test_support::{open_test_db, TempDir};

type Runtime = LeaseTestRuntime;

/// Go TestPluginCreatedLinkOwnershipIsCleanedWhenPluginDisappears.
#[test]
fn created_link_ownership_is_cleaned_when_plugin_disappears() {
    let dir = TempDir::new();
    write_owned_link_plugin(
        &dir.0,
        r#"
exports.onAction = function () {
  var result = net.link.ensureDummy({name:"veerowned0", mtu:1500, up:true});
  return {created:result.created, owned:net.link.owned()};
};
"#,
    );
    let admin = Arc::new(PluginControlNetAdminTest::default());
    let run = Runtime::new(dir, admin.clone(), "owned_link_plugin");
    run.query("owned_link_plugin", "{}").unwrap_or_else(|err| panic!("create owned link: {err:#}"));
    let owned = run.owned("owned_link_plugin");
    assert!(owned.len() == 1 && owned[0].resource_key == "veerowned0", "owned resources = {owned:?}");
    run.rt.reconcile_catalog(&PluginCatalog::default());
    assert!(run.owned("owned_link_plugin").is_empty(), "owned resources after removal");
    assert!(contains_plugin_net_admin_call(&admin.calls(), "delete:veerowned0"), "net admin calls = {:?}, want owned link deletion", admin.calls());
}

/// Go TestPluginExistingLinkIsNotClaimedOrDeleted.
#[test]
fn existing_link_is_not_claimed_or_deleted() {
    let dir = TempDir::new();
    write_owned_link_plugin(&dir.0, r#"exports.onAction = function () { return net.link.ensureDummy({name:"veerexisting0", mtu:1500, up:true}); };"#);
    let admin = Arc::new(PluginControlNetAdminTest::with_links(&[link("veerexisting0", 42, "dummy", 1500, "", true, false)]));
    let run = Runtime::new(dir, admin.clone(), "owned_link_plugin");
    run.query("owned_link_plugin", "{}").unwrap();
    assert!(run.owned("owned_link_plugin").is_empty(), "pre-existing link ownership = {:?}", run.owned("owned_link_plugin"));
    run.rt.reconcile_catalog(&PluginCatalog::default());
    assert!(!contains_plugin_net_admin_call(&admin.calls(), "delete:veerexisting0"), "pre-existing link was deleted: {:?}", admin.calls());
}

/// Go TestPluginVethDeletionReleasesOnlyRemovedPeerOwnership.
#[test]
fn veth_deletion_releases_only_removed_peer_ownership() {
    for mode in ["deleted_pair", "external_peer", "external_owner", "delete_failure"] {
        let dir = TempDir::new();
        write_owned_link_plugin(
            &dir.0,
            r#"
exports.onAction = function (ctx) {
  if (ctx.payload.remove) { net.link.delete("veerlocal"); return; }
  net.link.ensureVeth({host:"veerlocal", peer:"veerpeer", mtu:1500, up:true});
};"#,
        );
        let admin = Arc::new(WrappedNetAdmin::owned_veth_delete(PluginControlNetAdminTest::default()));
        let run = Runtime::new(dir, admin.clone(), "owned_link_plugin");
        run.query("owned_link_plugin", "{}").unwrap_or_else(|err| panic!("{mode}: {err:#}"));
        if mode == "external_peer" || mode == "external_owner" {
            let mut links = admin.inner.links.lock().unwrap();
            links.remove("veerlocal");
            links.insert("veerpeer".into(), PluginControlNetLinkInfo { name: "veerpeer".into(), kind: "dummy".into(), if_index: 999, ..Default::default() });
        }
        if mode == "external_owner" {
            veer_store::RuleStore::exec(&run.db.db, "UPDATE plugin_owned_resources SET plugin_id = 'another_plugin' WHERE resource_key = 'veerpeer'", &[]).unwrap();
        }
        if mode == "delete_failure" {
            admin.delete_errors.lock().unwrap().insert("veerlocal".into(), "delete fault".into());
        }
        let result = run.query("owned_link_plugin", r#"{"remove":true}"#);
        assert_eq!(result.is_err(), mode == "delete_failure", "{mode}: delete result: {result:?}");
        let owned = run.owned("owned_link_plugin");
        let want = match mode {
            "deleted_pair" => 0,
            "external_peer" => 1,
            "external_owner" => 0,
            _ => 2,
        };
        assert_eq!(owned.len(), want, "ownership after {mode}: {owned:?}");
        if mode == "external_peer" || mode == "external_owner" {
            let peer = admin.inner.links.lock().unwrap().get("veerpeer").map(|info| info.if_index);
            assert!(peer == Some(999) && !contains_plugin_net_admin_call(&admin.inner.calls(), "delete:veerpeer"), "{mode}: external peer replacement was modified");
        }
        if mode == "external_owner" {
            let peer = veer_store::plugin_owned_resource_or_nil(&run.db.db, PLUGIN_OWNED_RESOURCE_TYPE_LINK, "veerpeer").unwrap();
            assert!(peer.as_ref().is_some_and(|peer| peer.plugin_id == "another_plugin"), "external ownership changed: {peer:?}");
        }
    }
}

/// Go TestPluginCanReleaseCreatedLinkOwnership.
#[test]
fn can_release_created_link_ownership() {
    let dir = TempDir::new();
    write_owned_link_plugin(
        &dir.0,
        r#"
exports.onAction = function () {
  net.link.ensureDummy({name:"veerreleased0", mtu:1500, up:true});
  net.link.release("veerreleased0");
  return {owned:net.link.owned()};
};
"#,
    );
    let admin = Arc::new(PluginControlNetAdminTest::default());
    let run = Runtime::new(dir, admin.clone(), "owned_link_plugin");
    run.query("owned_link_plugin", "{}").unwrap();
    run.rt.reconcile_catalog(&PluginCatalog::default());
    assert!(!contains_plugin_net_admin_call(&admin.calls(), "delete:veerreleased0"), "released link was deleted: {:?}", admin.calls());
}

/// Go TestPluginCannotTakeOverAnotherPluginsOwnedLink.
#[test]
fn cannot_take_over_another_plugins_owned_link() {
    let dir = TempDir::new();
    write_owned_link_plugin(&dir.0, r#"exports.onAction = function () { net.link.ensureDummy({name:"veershared0", mtu:1500, up:true}); };"#);
    let run = Runtime::new(dir, Arc::new(PluginControlNetAdminTest::default()), "owned_link_plugin");
    veer_store::add_plugin_owned_resource(
        &run.db.db,
        &PluginOwnedResource {
            plugin_id: "other_plugin".into(),
            resource_type: PLUGIN_OWNED_RESOURCE_TYPE_LINK.into(),
            resource_key: "veershared0".into(),
            metadata_json: r#"{"name":"veershared0","kind":"dummy"}"#.into(),
            ..Default::default()
        },
    )
    .unwrap();
    let err = run.query("owned_link_plugin", "{}").unwrap_err();
    assert!(format!("{err:#}").contains("owned by plugin other_plugin"), "ownership takeover error = {err:#}");
}

/// Go TestPluginOwnedLinkCleanupFailureRetainsLedgerForRetry.
#[test]
fn owned_link_cleanup_failure_retains_ledger_for_retry() {
    let db = open_test_db();
    veer_store::add_plugin_owned_resource(
        &db.db,
        &PluginOwnedResource {
            plugin_id: "retry_plugin".into(),
            resource_type: PLUGIN_OWNED_RESOURCE_TYPE_LINK.into(),
            resource_key: "veerretry0".into(),
            metadata_json: r#"{"name":"veerretry0","kind":"dummy"}"#.into(),
            ..Default::default()
        },
    )
    .unwrap();
    let controller = Arc::new(WrappedNetAdmin::owned_veth_delete(PluginControlNetAdminTest::with_links(&[link("veerretry0", 88, "dummy", 1500, "", true, false)])));
    controller.delete_errors.lock().unwrap().insert("veerretry0".into(), "injected delete failure".into());
    let admin: Arc<dyn PluginControlNetAdmin> = controller.clone();
    let err = cleanup_plugin_owned_links(Some(&db.db), Some(&admin), "retry_plugin").unwrap_err();
    assert!(format!("{err:#}").contains("injected delete failure"), "first cleanup error = {err:#}");
    assert_eq!(veer_store::get_plugin_owned_resources(&db.db, "retry_plugin").unwrap().len(), 1, "ledger after failed cleanup");
    controller.delete_errors.lock().unwrap().remove("veerretry0");
    cleanup_plugin_owned_links(Some(&db.db), Some(&admin), "retry_plugin").unwrap_or_else(|err| panic!("retry cleanup error = {err:#}"));
    assert!(veer_store::get_plugin_owned_resources(&db.db, "retry_plugin").unwrap().is_empty(), "ledger after cleanup retry");
}

/// Go TestPluginHostNetworkMutationsAreLeasedAndRestored.
#[test]
fn host_network_mutations_are_leased_and_restored() {
    let dir = TempDir::new();
    write_network_lease_plugin(
        &dir.0,
        "lease_plugin",
        r#"
exports.onAction = function () {
  net.link.setMaster({link:"host0", master:"br0", up:true});
  net.link.setMTU("host0", 1400);
  net.link.setARP("host0", false);
  net.link.setPromiscuous("host0", true);
  net.link.setOffloads("host0", {gro:false});
  net.link.setGSO("host0", {max_size:1400, max_segs:1});
  net.addr.replace({interface:"host0", cidr:"192.0.2.10/24"});
  net.route.replace({dst:"0.0.0.0/0", gateway:"192.0.2.1", dev:"host0", table:100});
  net.rule.delete({family:"ipv4", priority:1000, table:100, src:"192.0.2.0/24", iif:"host0"});
  net.neigh.delete({interface:"host0", ip:"192.0.2.1"});
};"#,
    );
    let original_route = PluginControlNetRouteState { dst: "0.0.0.0/0".into(), gateway: "192.0.2.254".into(), dev: "host0".into(), dev_if_index: 50, table: 100, ..Default::default() };
    let rule_request = PluginControlNetRuleRequest { family: "ipv4".into(), priority: 1000, table: 100, src: "192.0.2.0/24".into(), iif: "host0".into(), ..Default::default() };
    let neighbor_request = PluginControlNetNeighRequest { interface: "host0".into(), ip: "192.0.2.1".into(), state: "permanent".into(), ..Default::default() };
    let mut host0 = link("host0", 50, "device", 1500, "02:00:00:00:50:01", false, true);
    host0.gso_max_size = 65536;
    host0.gso_max_segs = 64;
    let mut admin = PluginControlNetAdminTest::with_links(&[host0, link("br0", 51, "bridge", 1500, "02:00:00:00:51:01", true, true)]);
    *admin.offloads.lock().unwrap() = BTreeMap::from([("host0".to_string(), BTreeMap::from([("gro".to_string(), true)]))]);
    admin.route_snapshots.insert(
        plugin_control_net_route_lease_key(&PluginControlNetRouteRequest { dst: "0.0.0.0/0".into(), dev: "host0".into(), table: 100, ..Default::default() }),
        vec![original_route],
    );
    admin.rule_snapshots.insert(plugin_control_net_rule_lease_key(&rule_request), vec![PluginControlNetRuleState { request: rule_request.clone(), ..Default::default() }]);
    admin.neigh_snapshots.insert(
        plugin_control_net_neigh_lease_key(&neighbor_request),
        vec![PluginControlNetNeighState {
            request: PluginControlNetNeighRequest {
                interface: "host0".into(),
                ip: "192.0.2.1".into(),
                mac: "02:00:00:00:50:02".into(),
                state: "permanent".into(),
                ..Default::default()
            },
            link_if_index: 50,
            ..Default::default()
        }],
    );
    let admin = Arc::new(admin);
    let run = Runtime::new(dir, admin.clone(), "lease_plugin");
    run.query("lease_plugin", "{}").unwrap_or_else(|err| panic!("apply leased network mutation: {err:#}"));
    let owned = run.owned("lease_plugin");
    assert_eq!(owned.len(), 11, "leased resources = {owned:?}");
    run.rt.reconcile_catalog(&PluginCatalog::default());
    assert!(run.owned("lease_plugin").is_empty(), "leased resources after cleanup = {:?}", run.owned("lease_plugin"));
    for want in [
        "routeDelete:0.0.0.0/0:host0:192.0.2.1:100:0",
        "routeRestore:1",
        "ruleRestore:1",
        "neighRestore:1",
        "addrDelete:host0:192.0.2.10/24",
        "clearMaster:host0",
        "setUp:host0:false",
        "setMTU:host0:1500",
        "setARP:host0:true",
        "setPromiscuous:host0:false",
        "setOffloads:host0:gro=true",
        "setGSO:host0:65536:64",
    ] {
        assert!(contains_plugin_net_admin_call(&admin.calls(), want), "net admin calls = {:?}, missing restore {want}", admin.calls());
    }
}

/// Go TestPluginNetworkLeaseRejectsCrossPluginTakeover.
#[test]
fn network_lease_rejects_cross_plugin_takeover() {
    let dir = TempDir::new();
    write_network_lease_plugin(&dir.0, "lease_owner", r#"exports.onAction = function () { net.link.setMTU("host0", 1400); };"#);
    write_network_lease_plugin(&dir.0, "lease_contender", r#"exports.onAction = function () { net.link.setMTU("host0", 1300); };"#);
    let admin = Arc::new(PluginControlNetAdminTest::with_links(&[link("host0", 50, "device", 1500, "02:00:00:00:50:01", true, true)]));
    let run = Runtime::new(dir, admin, "lease_owner");
    run.query("lease_owner", "{}").unwrap();
    let err = run.query("lease_contender", "{}").unwrap_err();
    assert!(format!("{err:#}").contains("owned by plugin lease_owner"), "cross-plugin lease error = {err:#}");
}

/// Go TestPluginNetworkLeaseReleasesWhenStateReturnsToOriginal.
#[test]
fn network_lease_releases_when_state_returns_to_original() {
    let dir = TempDir::new();
    write_network_lease_plugin(
        &dir.0,
        "release_plugin",
        r#"
exports.onAction = function () {
  net.link.setMTU("host0", 1400);
  net.link.setMTU("host0", 1500);
  net.addr.replace({interface:"host0", cidr:"192.0.2.10/24"});
  net.addr.delete({interface:"host0", cidr:"192.0.2.10/24"});
  net.route.replace({dst:"0.0.0.0/0", gateway:"192.0.2.1", dev:"host0", table:100});
  net.route.delete({dst:"0.0.0.0/0", gateway:"192.0.2.1", dev:"host0", table:100});
};"#,
    );
    let admin = Arc::new(PluginControlNetAdminTest::with_links(&[link("host0", 50, "device", 1500, "02:00:00:00:50:01", true, true)]));
    let run = Runtime::new(dir, admin, "release_plugin");
    run.query("release_plugin", "{}").unwrap();
    assert!(run.owned("release_plugin").is_empty(), "restored leases = {:?}, want none", run.owned("release_plugin"));
}

/// Go TestPluginNetworkLeaseFromPreviousBootIsDiscarded.
#[test]
fn network_lease_from_previous_boot_is_discarded() {
    set_plugin_ownership_boot_id_for_test(Some("current-boot"));
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            set_plugin_ownership_boot_id_for_test(None);
        }
    }
    let _reset = Reset;
    let db = open_test_db();
    let metadata = PluginOwnedLinkMutation {
        version: 1,
        boot_id: "previous-boot".into(),
        interface: "host0".into(),
        property: "mtu".into(),
        original: RawJson::new("1500"),
        original_if_index: 50,
        original_kind: "device".into(),
        original_mac: "02:00:00:00:50:01".into(),
        ..Default::default()
    };
    veer_store::add_plugin_owned_resource(
        &db.db,
        &PluginOwnedResource {
            plugin_id: "boot_plugin".into(),
            resource_type: PLUGIN_OWNED_RESOURCE_TYPE_LINK_STATE.into(),
            resource_key: "host0/mtu".into(),
            metadata_json: String::from_utf8(json::marshal(&metadata).unwrap()).unwrap(),
            ..Default::default()
        },
    )
    .unwrap();
    let controller = Arc::new(PluginControlNetAdminTest::with_links(&[link("host0", 50, "device", 9000, "02:00:00:00:50:01", true, false)]));
    let admin: Arc<dyn PluginControlNetAdmin> = controller.clone();
    cleanup_plugin_owned_resources(Some(&db.db), Some(&admin), "boot_plugin").unwrap();
    assert!(!contains_plugin_net_admin_call(&controller.calls(), "setMTU:host0:1500"), "previous-boot state was restored: {:?}", controller.calls());
    assert!(veer_store::get_plugin_owned_resources(&db.db, "boot_plugin").unwrap().is_empty(), "previous-boot lease");
}

/// Go TestPluginNetworkLeaseAPIListsAndRestoresOwnedMutation.
#[test]
fn network_lease_api_lists_and_restores_owned_mutation() {
    let dir = TempDir::new();
    write_network_lease_plugin(
        &dir.0,
        "lease_api",
        r#"
exports.onAction = function () {
  net.link.setMTU("host0", 1400);
  var before = net.lease.list();
  var result = net.lease.restore(before[0].type, before[0].key);
  return {before:before.length, restored:result.restored, after:net.lease.list().length};
};"#,
    );
    let admin = Arc::new(PluginControlNetAdminTest::with_links(&[link("host0", 50, "device", 1500, "02:00:00:00:50:01", true, false)]));
    let run = Runtime::new(dir, admin.clone(), "lease_api");
    let result = run.query("lease_api", "{}").unwrap();
    let raw = String::from_utf8(json::marshal(&result).unwrap()).unwrap();
    assert!(raw.contains(r#""before":1"#) && raw.contains(r#""restored":true"#) && raw.contains(r#""after":0"#), "lease API result = {raw}");
    assert!(contains_plugin_net_admin_call(&admin.calls(), "setMTU:host0:1500"), "net admin calls = {:?}, missing lease restoration", admin.calls());
}

/// Go TestPluginOwnedResourceIdentityChangeDoesNotTouchReplacementLink.
#[test]
fn owned_resource_identity_change_does_not_touch_replacement_link() {
    let db = open_test_db();
    let metadata = PluginOwnedLinkMutation {
        version: 1,
        interface: "host0".into(),
        property: "mtu".into(),
        original: RawJson::new("1500"),
        original_if_index: 50,
        original_kind: "device".into(),
        original_mac: "02:00:00:00:50:01".into(),
        ..Default::default()
    };
    veer_store::add_plugin_owned_resource(
        &db.db,
        &PluginOwnedResource {
            plugin_id: "identity_plugin".into(),
            resource_type: PLUGIN_OWNED_RESOURCE_TYPE_LINK_STATE.into(),
            resource_key: "host0/mtu".into(),
            metadata_json: String::from_utf8(json::marshal(&metadata).unwrap()).unwrap(),
            ..Default::default()
        },
    )
    .unwrap();
    let controller = Arc::new(PluginControlNetAdminTest::with_links(&[link("host0", 99, "device", 9000, "02:00:00:00:99:01", true, false)]));
    let admin: Arc<dyn PluginControlNetAdmin> = controller.clone();
    cleanup_plugin_owned_resources(Some(&db.db), Some(&admin), "identity_plugin").unwrap();
    assert!(!contains_plugin_net_admin_call(&controller.calls(), "setMTU:host0:1500"), "replacement interface was modified: {:?}", controller.calls());
    assert!(veer_store::get_plugin_owned_resources(&db.db, "identity_plugin").unwrap().is_empty(), "stale identity lease");
}

/// Go TestPluginCannotDeleteUnownedHostLink.
#[test]
fn cannot_delete_unowned_host_link() {
    let dir = TempDir::new();
    write_network_lease_plugin(&dir.0, "delete_plugin", r#"exports.onAction = function () { net.link.delete("host0"); };"#);
    let admin = Arc::new(PluginControlNetAdminTest::with_links(&[link("host0", 50, "device", 1500, "", true, false)]));
    let run = Runtime::new(dir, admin.clone(), "delete_plugin");
    let err = run.query("delete_plugin", "{}").unwrap_err();
    assert!(format!("{err:#}").contains("only links created and owned"), "delete unowned link error = {err:#}");
    assert!(!contains_plugin_net_admin_call(&admin.calls(), "delete:host0"), "unowned link was deleted: {:?}", admin.calls());
}

/// Go TestPluginVethPeerInternalFollowsLatestEnsure.
#[test]
fn veth_peer_internal_follows_latest_ensure() {
    let dir = TempDir::new();
    write_owned_link_plugin(
        &dir.0,
        r#"
exports.onAction = function (ctx) {
  net.link.ensureVeth({host:"veerlocal", peer:"veerpeer", peer_internal: ctx.payload.internal === true});
};"#,
    );
    let run = Runtime::new(dir, Arc::new(PluginControlNetAdminTest::default()), "owned_link_plugin");
    let internal = |name: &str| -> bool {
        let owned = veer_store::plugin_owned_resource_or_nil(&run.db.db, PLUGIN_OWNED_RESOURCE_TYPE_LINK, name).unwrap();
        let owned = owned.unwrap_or_else(|| panic!("{name} ownership missing"));
        let mut claim = PluginOwnedLinkClaim::default();
        json::unmarshal(owned.metadata_json.as_bytes(), &mut claim).unwrap();
        claim.internal
    };
    // Creation records the flag; later ensures of the existing pair update
    // it, so links created before the flag existed are marked on the next
    // repair.
    for want in [true, false, true] {
        run.query("owned_link_plugin", &format!(r#"{{"internal":{want}}}"#)).unwrap();
        assert!(internal("veerpeer") == want && !internal("veerlocal"), "after ensure with internal={want}: peer={} host={}", internal("veerpeer"), internal("veerlocal"));
    }
}

// ---- the persisted forms ----

/// The lease keys and generation rules the store rows depend on.
#[test]
fn lease_keys_and_generation_changes() {
    let route = PluginControlNetRouteRequest { dst: "default".into(), gateway: "2001:db8::1".into(), dev: "eth0".into(), ..Default::default() };
    assert_eq!(plugin_control_net_route_lease_key(&route), "::/0|254|0");
    let route = PluginControlNetRouteRequest { namespace: "ns1".into(), dst: "192.0.2.9".into(), table: 100, metric: 5, ..Default::default() };
    assert_eq!(plugin_control_net_route_lease_key(&route), "ns1/192.0.2.9/32|100|5");
    let rule = PluginControlNetRuleRequest { family: "inet".into(), priority: 10, table: 100, mark: 1, mask: u32::MAX, has_mask: true, ..Default::default() };
    assert_eq!(plugin_control_net_rule_lease_key(&rule), "ipv4|10|100|||1|0|false|||false");
    let all = PluginControlNetRuleRequest { src: "::/0".into(), dst: "2001:db8::/32".into(), priority: 10, table: 100, ..Default::default() };
    assert_eq!(plugin_control_net_rule_lease_key(&all), "ipv6|10|100||2001:db8::/32|0|0|false|||false", "a prefix of length 0 still names the family");
    let neigh = PluginControlNetNeighRequest { interface: " eth0 ".into(), ip: "192.0.2.1".into(), vlan: 7, ..Default::default() };
    assert_eq!(plugin_control_net_neigh_lease_key(&neigh), "eth0|192.0.2.1|7");

    assert!(!plugin_owned_resource_generation_changed(r#"{"ifindex":5}"#, br#"{"original_ifindex":5}"#));
    assert!(plugin_owned_resource_generation_changed(r#"{"ifindex":5}"#, br#"{"dev_ifindex":6}"#));
    assert!(plugin_owned_resource_generation_changed(r#"{"boot_id":"a"}"#, br#"{"boot_id":"b"}"#));
    assert!(!plugin_owned_resource_generation_changed(r#"{"boot_id":""}"#, br#"{"boot_id":"b"}"#));
    assert!(!plugin_owned_resource_generation_changed(r#"{"mac":"02:AA:00:00:00:01"}"#, br#"{"original_mac":"02:aa:00:00:00:01"}"#));
    assert!(plugin_owned_resource_generation_changed(r#"{"namespace":"host"}"#, br#"{"namespace":"ns1"}"#));
    assert!(!plugin_owned_resource_generation_changed(r#"{"namespace":""}"#, br#"{"namespace":"host"}"#));
    assert!(plugin_owned_resource_generation_changed(r#"{}"#, br#"{"link_identities":[{"dev":"a","ifindex":1}]}"#));
    assert!(!plugin_owned_resource_generation_changed("not json", b"{}"));
}

/// The cleanup order Go sorts by (stable within a priority).
#[test]
fn cleanup_priorities_follow_go() {
    let item = |resource_type: &str, metadata: &str| PluginOwnedResource { resource_type: resource_type.into(), metadata_json: metadata.into(), ..Default::default() };
    let cases = [
        (item(PLUGIN_OWNED_RESOURCE_TYPE_TUN_TAP, "{}"), -1),
        (item(PLUGIN_OWNED_RESOURCE_TYPE_RULE, "{}"), 0),
        (item(PLUGIN_OWNED_RESOURCE_TYPE_NEIGHBOR, "{}"), 0),
        (item(PLUGIN_OWNED_RESOURCE_TYPE_ROUTE, "{}"), 1),
        (item(PLUGIN_OWNED_RESOURCE_TYPE_ADDRESS, "{}"), 2),
        (item(PLUGIN_OWNED_RESOURCE_TYPE_LINK_STATE, r#"{"property":"master"}"#), 3),
        (item(PLUGIN_OWNED_RESOURCE_TYPE_LINK_STATE, r#"{"property":"mtu"}"#), 4),
        (item(PLUGIN_OWNED_RESOURCE_TYPE_LINK_OFFLOAD, "{}"), 4),
        (item(PLUGIN_OWNED_RESOURCE_TYPE_LINK, r#"{"kind":"veth"}"#), 10),
        (item(PLUGIN_OWNED_RESOURCE_TYPE_LINK, r#"{"kind":"dummy"}"#), 11),
        (item(PLUGIN_OWNED_RESOURCE_TYPE_LINK, r#"{"kind":"bridge"}"#), 12),
        (item(PLUGIN_OWNED_RESOURCE_TYPE_NAMESPACE, "{}"), 30),
        (item("other", "{}"), 5),
    ];
    for (item, want) in cases {
        assert_eq!(plugin_owned_resource_cleanup_priority(&item), want, "{item:?}");
    }
    let (refs, namespace) = plugin_owned_resource_dependencies(&item(
        PLUGIN_OWNED_RESOURCE_TYPE_ROUTE,
        r#"{"current":{"namespace":"ns1","dev":"eth0","nexthops":[{"dev":"eth1"}]},"property":"master","original":"br0"}"#,
    ));
    assert_eq!(namespace, "ns1");
    let refs: Vec<String> = refs.iter().map(|r| format!("{}={}", r.resource_type, r.resource_key)).collect();
    assert_eq!(refs, vec!["net.namespace=ns1", "net.link=ns1/eth0", "net.link=ns1/eth1", "net.link=ns1/br0"]);
}

/// The kernel keeps an IPv6 route asked for with metric 0 at metric 1024 and
/// every IPv6 route at universe scope: the route a request installed must
/// match its own state, or every repair rewrites it (and its event triggers
/// the next repair).
#[test]
fn an_ipv6_route_matches_the_state_the_kernel_keeps() {
    let state = |dst: &str, metric: i64, scope: i64| crate::model::PluginControlNetRouteState {
        dst: dst.into(),
        dev: "veerlocal0".into(),
        gateway: if dst == "::/0" { "fe80::1".into() } else { String::new() },
        table: 12000,
        metric,
        scope,
        ..Default::default()
    };
    let default_route = PluginControlNetRouteRequest { dst: "::/0".into(), dev: "veerlocal0".into(), gateway: "fe80::1".into(), table: 12000, ..Default::default() };
    assert!(plugin_control_route_request_matches_state(&default_route, &state("::/0", 1024, 0)), "metric 0 is kept at 1024");
    assert!(!plugin_control_route_request_matches_state(&default_route, &state("::/0", 100, 0)), "another metric is another route");
    let metric = PluginControlNetRouteRequest { metric: 100, ..default_route.clone() };
    assert!(plugin_control_route_request_matches_state(&metric, &state("::/0", 100, 0)));
    assert!(!plugin_control_route_request_matches_state(&metric, &state("::/0", 1024, 0)));

    let link_route = PluginControlNetRouteRequest { dst: "2001:db8:5::/64".into(), dev: "veerlocal0".into(), table: 12000, scope: 253, ..Default::default() };
    assert!(plugin_control_route_request_matches_state(&link_route, &state("2001:db8:5::/64", 1024, 0)), "an IPv6 route has universe scope");

    // IPv4 keeps the metric and scope it was asked for.
    let v4 = |metric: i64, scope: i64| crate::model::PluginControlNetRouteState {
        dst: "198.51.100.0/24".into(),
        dev: "veerlocal0".into(),
        table: 12000,
        metric,
        scope,
        ..Default::default()
    };
    let v4_route = PluginControlNetRouteRequest { dst: "198.51.100.0/24".into(), dev: "veerlocal0".into(), table: 12000, scope: 253, ..Default::default() };
    assert!(plugin_control_route_request_matches_state(&v4_route, &v4(0, 253)));
    assert!(!plugin_control_route_request_matches_state(&v4_route, &v4(0, 0)));
    assert!(!plugin_control_route_request_matches_state(&v4_route, &v4(1024, 253)));
}
