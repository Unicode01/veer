//! Ports of the control-runtime tests of plugin_integration_linux_test.go:
//! a script plugin's net transactions against the kernel
//! (TestPluginNetPolicyTransactionsLinuxIntegration, through the test JS
//! engine) and the bundled native plugins wan_core, vtolocal and lan_core
//! applying their resources and actions to real links
//! (TestPluginWANCoreLinuxIntegration, TestPluginVToLocalLinuxIntegration,
//! TestPluginLANCoreLinuxIntegration,
//! TestPluginActionApplyPersistsAndRepairsLinuxIntegration,
//! TestPluginLANCoreResolvesWANCoreStatusLinuxIntegration).
//!
//! All need root and are `#[ignore]`d `root_*` tests. Each re-runs the test
//! binary for itself in a network namespace of its own
//! ([`itest::run_in_isolated_netns`]; Go did that for two of them and ran
//! the rest in the host's): the runtime's threads and the plugin worker
//! processes must share the test's namespace. The native plugins need the
//! plugin worker (`VEER_PLUGIN_WORKER` or the embedded one) and the
//! plugins' libraries (`VEER_TEST_PLUGINS_DIR`, see
//! plugin_integration_test_support.rs).

use std::time::Duration;

use veer_gocompat::fmt::quote;
use veer_gocompat::json;
use veer_sys::netlink::{self, Route, RouteGetOptions};

use crate::model::{PluginControlNetNeighRequest, PluginControlNetRouteRequest, PluginControlNetRuleRequest, PluginOwnedLinkClaim};
use crate::plugin_control_net::{PluginControlNetAdmin, PluginControlNetDummyRequest};
use crate::plugin_control_runtime::test_support::{plugin_action_by_id_for_test, test_config, TempDir};
use crate::plugin_integration_test_support::{self as itest, resource_record, LinkCleanup};

/// Go `assertPluginNetPolicyTransactionState`.
fn assert_policy_state(
    admin: &dyn PluginControlNetAdmin,
    route: &PluginControlNetRouteRequest,
    rule: &PluginControlNetRuleRequest,
    neighbor: &PluginControlNetNeighRequest,
    present: bool,
) {
    let want = usize::from(present);
    let routes = admin.route_snapshot(route);
    assert!(routes.as_ref().is_ok_and(|v| v.len() == want), "route state = {routes:?}, want {want}");
    let rules = admin.rule_snapshot(rule);
    assert!(rules.as_ref().is_ok_and(|v| v.len() == want), "rule state = {rules:?}, want {want}");
    let neighbors = admin.neigh_snapshot(neighbor);
    assert!(neighbors.as_ref().is_ok_and(|v| v.len() == want), "neighbor state = {neighbors:?}, want {want}");
}

/// Go TestPluginNetPolicyTransactionsLinuxIntegration: a script plugin's
/// route, rule and neighbour transactions reach the kernel and hold four
/// leases; unloading the plugin removes the state and the leases.
#[test]
#[ignore = "root: links, routes, rules and neighbours in a network namespace of its own"]
fn root_plugin_net_policy_transactions_linux_integration() {
    if itest::run_in_isolated_netns(module_path!(), "root_plugin_net_policy_transactions_linux_integration") {
        return;
    }
    let interface_name = itest::integration_link_name("host");
    let mut cleanup = LinkCleanup::default();
    cleanup.add(&interface_name);
    itest::add_dummy(&interface_name, 1500);
    let admin = crate::plugin_control_net_linux::LinuxPluginControlNetAdmin::default();
    admin.link_set_up(&interface_name, true).unwrap();

    let table = 13000 + (std::process::id() % 1000) as i64;
    let priority = table;
    let route_a = PluginControlNetRouteRequest { dst: "198.51.100.0/24".into(), dev: interface_name.clone(), table, ..Default::default() };
    let route_b = PluginControlNetRouteRequest { dst: "203.0.113.0/24".into(), dev: interface_name.clone(), table, ..Default::default() };
    let rule = PluginControlNetRuleRequest { family: "ipv4".into(), priority, table, iif: interface_name.clone(), ..Default::default() };
    let neighbor = PluginControlNetNeighRequest {
        interface: interface_name.clone(),
        ip: "192.0.2.1".into(),
        mac: "02:00:00:00:71:01".into(),
        state: "permanent".into(),
        ..Default::default()
    };

    let dir = TempDir::new();
    let q = quote(&interface_name);
    crate::plugin_resource_ownership::test_support::write_network_lease_plugin(
        &dir.0,
        "net_policy_transaction",
        &format!(
            r#"
exports.onAction = function () {{
  net.route.transaction([
    {{op:"replace", request:{{dst:"198.51.100.0/24", dev:{q}, table:{table}}}}},
    {{op:"replace", request:{{dst:"203.0.113.0/24", dev:{q}, table:{table}}}}}
  ]);
  net.rule.transaction([
    {{op:"replace", request:{{family:"ipv4", priority:{priority}, table:{table}, iif:{q}}}}}
  ]);
  return net.neigh.transaction([
    {{op:"replace", request:{{interface:{q}, ip:"192.0.2.1", mac:"02:00:00:00:71:01", state:"permanent"}}}}
  ]);
}};"#
        ),
    );
    let cfg = test_config(&dir.0);
    let db = crate::plugin_control_runtime::test_support::open_test_db();
    let runtime = crate::plugin_control_runtime::test_support::new_test_runtime(&db, &cfg);
    struct Close(std::sync::Arc<crate::plugin_control_runtime::PluginControlManager>);
    impl Drop for Close {
        fn drop(&mut self) {
            let _ = self.0.close_runtime();
        }
    }
    let _close = Close(runtime.clone());
    let catalog = crate::plugin_runtime::load_plugin_catalog_with_state(Some(&cfg), Some(&db.db as &dyn veer_store::RuleStore));
    crate::plugin_resource_migration::test_support::assert_plugin_reconcile_success(&runtime, &catalog, "net_policy_transaction");
    let plugin = crate::plugin_resource_migration::test_support::transaction_plugin_with_runtime_surface_for_test(&runtime, &catalog, "net_policy_transaction");
    runtime.query_action(&plugin, &plugin.actions[0], b"{}").unwrap_or_else(|err| panic!("apply policy transactions: {err:#}"));

    assert_policy_state(&admin, &route_a, &rule, &neighbor, true);
    let routes = admin.route_snapshot(&route_b);
    assert!(routes.as_ref().is_ok_and(|v| v.len() == 1), "second route snapshot = {routes:?}");
    let owned = veer_store::get_plugin_owned_resources(&db.db, plugin.id());
    assert!(owned.as_ref().is_ok_and(|v| v.len() == 4), "transaction ownership = {owned:?}, want 4");

    runtime.reconcile_catalog(&crate::model::PluginCatalog::default());
    assert_policy_state(&admin, &route_a, &rule, &neighbor, false);
    let routes = admin.route_snapshot(&route_b);
    assert!(routes.as_ref().is_ok_and(|v| v.is_empty()), "second route after unload = {routes:?}");
    let owned = veer_store::get_plugin_owned_resources(&db.db, plugin.id());
    assert!(owned.as_ref().is_ok_and(|v| v.is_empty()), "transaction ownership after unload = {owned:?}");
    let _ = admin.route_delete(&route_a);
    let _ = admin.route_delete(&route_b);
    let _ = admin.rule_delete(&rule);
    let _ = admin.neigh_delete(&neighbor);
}

fn wan_session(wan_id: &str, local: &str, ipv4: &str) -> String {
    format!(
        r#"{{
		"wan_id":"{wan_id}",
		"state":"up",
		"usable":true,
		"driver":"integration",
		"driver_plugin":"test",
		"real_interface":"eth-test",
		"local_interface":{},
		"ipv4":"{ipv4}",
		"mtu":1400
	}}"#,
        quote(local)
    )
}

/// Go TestPluginWANCoreLinuxIntegration: a wan_core session record makes
/// its local dummy with the session's address; the repair timer recreates
/// a deleted link; an updated session moves the address; a disabled one
/// keeps the link without it, with the link's recorded identity; teardown
/// removes the link, disables the session and stops the timers. Then the
/// shared IPv4 peer case (Go's subtest).
#[test]
#[ignore = "root: wan_core links, routes and rules in a network namespace of its own (needs the plugin worker and wan_core's library)"]
fn root_plugin_wan_core_linux_integration() {
    if itest::run_in_isolated_netns(module_path!(), "root_plugin_wan_core_linux_integration") {
        return;
    }
    let h = itest::load_plugin_integration_control_runtime_for_test("wan_core");
    let (plugin, db, rt) = (&h.plugin, &h.db.db, &h.rt);
    let local = itest::integration_link_name("veerl");
    let mut cleanup = LinkCleanup::default();
    cleanup.add(&local);

    let session = wan_session("itest", &local, "169.254.240.1");
    itest::add_plugin_integration_record(db, plugin.id(), "sessions", "itest", &session, true);
    let resource = itest::plugin_resource_by_id_for_test(plugin, "sessions");
    rt.apply_resource_data(plugin, &resource, &[resource_record("itest", &session, true)])
        .unwrap_or_else(|err| panic!("ApplyPluginResourceData(wan_core sessions) error = {err:#}"));
    itest::assert_dummy(&local, 1400);
    itest::assert_link_has_cidr(&local, "169.254.240.1/32");
    itest::wait_for_plugin_record_containing_for_test(db, "wan_core", "status", "itest", Duration::from_secs(2), &[r#""phase":"applied""#, r#""veer_parent_interface":"#]);

    itest::delete_plugin_integration_link(&local).unwrap_or_else(|err| panic!("delete wan local dummy {local}: {err:#}"));
    itest::fire_plugin_timer_for_test(rt, "wan_core", "wan_repair");
    itest::assert_dummy(&local, 1400);

    let updated_session = wan_session("itest", &local, "169.254.240.2");
    rt.apply_resource_data(plugin, &resource, &[resource_record("itest", &updated_session, true)])
        .unwrap_or_else(|err| panic!("ApplyPluginResourceData(wan_core updated session) error = {err:#}"));
    itest::assert_link_has_cidr(&local, "169.254.240.2/32");
    itest::assert_link_lacks_cidr(&local, "169.254.240.1/32");

    rt.apply_resource_data(plugin, &resource, &[resource_record("itest", &updated_session, false)])
        .unwrap_or_else(|err| panic!("ApplyPluginResourceData(wan_core disabled session) error = {err:#}"));
    itest::assert_dummy(&local, 1400);
    itest::assert_link_lacks_cidr(&local, "169.254.240.2/32");
    let owned_link = veer_store::plugin_owned_resource_or_nil(db, crate::plugin_resource_ownership::PLUGIN_OWNED_RESOURCE_TYPE_LINK, &local);
    let owned_link = match owned_link {
        Ok(Some(owned)) => owned,
        other => panic!("repaired WAN link ownership = {other:?}"),
    };
    let claim: PluginOwnedLinkClaim = json::from_slice(owned_link.metadata_json.as_bytes()).unwrap();
    let net_admin = rt.ext.net_admin.lock().clone().expect("the runtime has a net admin");
    let current = net_admin.link_get(&local);
    assert!(
        current.as_ref().is_ok_and(|current| crate::plugin_resource_ownership::plugin_owned_link_identity_matches(current, claim.if_index, &claim.kind, &claim.mac)),
        "repaired WAN identity = {current:?}, recorded = {claim:?}"
    );

    let teardown = plugin_action_by_id_for_test(plugin, "teardown");
    rt.apply_action(plugin, &teardown, format!(r#"{{"wan_id":"itest","local_interface":{}}}"#, quote(&local)).as_bytes())
        .unwrap_or_else(|err| panic!("ApplyPluginAction(wan_core teardown) error = {err:#}"));
    itest::assert_link_absent(&local);
    let record = veer_store::get_plugin_record(db, "wan_core", "sessions", "itest").unwrap_or_else(|err| panic!("GetPluginRecord(wan_core sessions/itest) error = {err:#}"));
    assert!(!record.enabled, "wan_core sessions/itest enabled = true, want false after teardown");
    let timers = itest::plugin_timers(rt, "wan_core");
    assert!(timers.is_empty(), "wan_core timers after teardown = {timers:?}, want none");

    wan_core_shared_ipv4_peer(&h);
}

/// Go TestPluginWANCoreLinuxIntegration/shared_ipv4_peer: two segmented
/// WANs with the same IPv4 peer each route it from their own source
/// through their own local link, never touching an unrelated main-table
/// route to that peer; the host hides each pipeline peer link; the repair
/// timer restores a deleted WAN without disturbing the other; nothing of
/// the per-WAN routes and selectors outlives the teardowns.
fn wan_core_shared_ipv4_peer(h: &itest::BundledRuntime) {
    let (plugin, db, rt) = (&h.plugin, &h.db.db, &h.rt);
    let admin = crate::plugin_control_net_linux::LinuxPluginControlNetAdmin::default();
    let ambient = itest::integration_link_name("veera");
    let mut cleanup = LinkCleanup::default();
    cleanup.add(&ambient);
    admin.link_ensure_dummy(&PluginControlNetDummyRequest { name: ambient.clone(), up: true, ..Default::default() }).unwrap();
    admin.addr_replace(&crate::model::PluginControlNetAddrRequest { interface: ambient.clone(), cidr: "169.254.241.1/32".into(), ..Default::default() }).unwrap();
    let peer = "169.254.240.254";
    admin
        .route_replace(&PluginControlNetRouteRequest { dst: format!("{peer}/32"), dev: ambient.clone(), src: "169.254.241.1".into(), scope: 253, ..Default::default() })
        .unwrap();
    let peer_net = netlink::parse_ipnet(&format!("{peer}/32")).unwrap();
    let main_routes = || {
        netlink::route_list_filtered(
            netlink::FAMILY_V4,
            Some(&Route { dst: Some(peer_net), table: 254, ..Default::default() }),
            netlink::route::RT_FILTER_DST | netlink::route::RT_FILTER_TABLE,
        )
        .unwrap()
    };
    let before = main_routes();
    assert_eq!(before.len(), 1, "ambient peer route = {before:?}");
    let assert_ambient = || {
        let after = main_routes();
        assert_eq!(before, after, "unrelated WAN peer route changed");
    };
    let locals = [itest::integration_link_name("veerl"), itest::integration_link_name("veerl")];
    let sources = ["169.254.240.11", "169.254.240.12"];
    let apply = plugin_action_by_id_for_test(plugin, "apply_session");
    let teardown = plugin_action_by_id_for_test(plugin, "teardown");
    let peer_ip: std::net::IpAddr = peer.parse().unwrap();
    let assert_peer = |i: usize| {
        let link = itest::must_link(&locals[i]);
        let routes = netlink::route_get_with_options(&peer_ip, Some(&RouteGetOptions { src_addr: Some(sources[i].parse().unwrap()), ..Default::default() }));
        assert!(
            routes.as_ref().is_ok_and(|routes| routes.len() == 1 && routes[0].link_index == link.attrs.index),
            "WAN {i} peer lookup = {routes:?}, want dev {}",
            locals[i]
        );
    };
    for (i, local) in locals.iter().enumerate() {
        cleanup.add(local);
        let payload = format!(
            r#"{{"wan_id":"peer{i}","state":"up","usable":true,"driver":"integration","driver_plugin":"test","local_interface":{},"handoff_mode":"segmented_veth","ipv4":{},"ipv4_peer":{}}}"#,
            quote(local),
            quote(sources[i]),
            quote(peer)
        );
        rt.apply_action(plugin, &apply, payload.as_bytes()).unwrap_or_else(|err| panic!("apply_session peer{i}: {err:#}"));
        assert_ambient();
        for j in 0..=i {
            assert_peer(j);
        }
    }
    // The host hides each live pipeline peer because wan_core marks it
    // internal in its link ownership, not by reading wan_core's records.
    for (i, local) in locals.iter().enumerate() {
        let record = veer_store::get_plugin_record(db, "wan_core", "status", &format!("peer{i}")).unwrap();
        let status: serde_json::Value = serde_json::from_str(&record.data_json).unwrap_or_default();
        let pipeline = status.get("pipeline_interface").and_then(|value| value.as_str()).unwrap_or_default().to_string();
        assert!(!pipeline.is_empty(), "WAN {i} status has no pipeline: {}", record.data_json);
        let infos = [
            crate::host_network::InterfaceInfo { name: local.clone(), ..Default::default() },
            crate::host_network::InterfaceInfo { name: pipeline.clone(), ..Default::default() },
        ];
        let lookup = crate::plugin_control_net::new_plugin_control_net_admin();
        let visible = crate::interface_visibility::user_interface_infos(db, &infos, &|name: &str| lookup.link_get(name));
        assert!(visible.len() == 1 && visible[0].name == *local, "WAN {i} visible interfaces = {visible:?}, want only {local}");
    }
    itest::delete_plugin_integration_link(&locals[0]).unwrap();
    assert_peer(1);
    assert_ambient();
    itest::fire_plugin_timer_for_test(rt, "wan_core", "wan_repair");
    assert_peer(0);
    assert_peer(1);
    assert_ambient();
    for i in 0..locals.len() {
        rt.apply_action(plugin, &teardown, format!(r#"{{"wan_id":"peer{i}"}}"#).as_bytes()).unwrap_or_else(|err| panic!("teardown peer{i}: {err:#}"));
        assert_ambient();
        if i == 0 {
            assert_peer(1);
        }
    }
    // No per-WAN peer route or selector may remain after both teardowns.
    let routes = netlink::route_list_filtered(netlink::FAMILY_V4, Some(&Route::default()), netlink::route::RT_FILTER_TABLE).unwrap();
    for route in &routes {
        if route.dst.as_ref().is_some_and(|dst| dst.to_string() == format!("{peer}/32")) && route.table != 254 {
            panic!("leaked WAN peer route: {route:?}");
        }
    }
    let rules = netlink::rule_list(netlink::FAMILY_V4).unwrap();
    for rule in &rules {
        if rule.dst.as_ref().is_some_and(|dst| dst.to_string() == format!("{peer}/32")) {
            panic!("leaked WAN peer rule: {rule:?}");
        }
    }
}

/// Go TestPluginVToLocalLinuxIntegration: a vtolocal link record makes the
/// dummy with its address, the repair timer recreates it, teardown removes
/// it, disables the record and stops the timers.
#[test]
#[ignore = "root: vtolocal links in a network namespace of its own (needs the plugin worker and vtolocal's library)"]
fn root_plugin_vtolocal_linux_integration() {
    if itest::run_in_isolated_netns(module_path!(), "root_plugin_vtolocal_linux_integration") {
        return;
    }
    let h = itest::load_plugin_integration_control_runtime_for_test("vtolocal");
    let (plugin, db, rt) = (&h.plugin, &h.db.db, &h.rt);
    let local = itest::integration_link_name("veerl");
    let mut cleanup = LinkCleanup::default();
    cleanup.add(&local);

    let link = format!(
        r#"{{
		"profile_key":"itest",
		"local_interface":{},
		"addresses":["169.254.241.1/32"],
		"mtu":1400
	}}"#,
        quote(&local)
    );
    itest::add_plugin_integration_record(db, plugin.id(), "links", "itest", &link, true);
    let resource = itest::plugin_resource_by_id_for_test(plugin, "links");
    rt.apply_resource_data(plugin, &resource, &[resource_record("itest", &link, true)])
        .unwrap_or_else(|err| panic!("ApplyPluginResourceData(vtolocal links) error = {err:#}"));
    itest::assert_dummy(&local, 1400);
    itest::assert_link_has_cidr(&local, "169.254.241.1/32");

    itest::delete_plugin_integration_link(&local).unwrap_or_else(|err| panic!("delete vtolocal dummy {local}: {err:#}"));
    itest::fire_plugin_timer_for_test(rt, "vtolocal", "vtolocal_repair");
    itest::assert_dummy(&local, 1400);

    let teardown = plugin_action_by_id_for_test(plugin, "teardown");
    rt.apply_action(plugin, &teardown, format!(r#"{{"profile_key":"itest","local_interface":{}}}"#, quote(&local)).as_bytes())
        .unwrap_or_else(|err| panic!("ApplyPluginAction(vtolocal teardown) error = {err:#}"));
    itest::assert_link_absent(&local);
    let record = veer_store::get_plugin_record(db, "vtolocal", "links", "itest").unwrap_or_else(|err| panic!("GetPluginRecord(vtolocal links/itest) error = {err:#}"));
    assert!(!record.enabled, "vtolocal links/itest enabled = true, want false after teardown");
    let timers = itest::plugin_timers(rt, "vtolocal");
    assert!(timers.is_empty(), "vtolocal timers after teardown = {timers:?}, want none");
}

/// The bridge, port and WAN links of the lan_core tests (Go's names), both
/// veth pairs created and up.
struct LanLinks {
    bridge: String,
    port: String,
    wan: String,
    _cleanup: LinkCleanup,
}

fn lan_links(bridge_prefix: &str) -> LanLinks {
    let bridge = itest::integration_link_name(bridge_prefix);
    let port = itest::integration_link_name("fwp");
    let port_peer = itest::integration_link_name("fwq");
    let wan = itest::integration_link_name("fww");
    let wan_peer = itest::integration_link_name("fwx");
    let mut cleanup = LinkCleanup::default();
    for name in [&wan_peer, &wan, &port_peer, &port, &bridge] {
        cleanup.add(name);
    }
    itest::create_veth(&port, &port_peer);
    itest::create_veth(&wan, &wan_peer);
    LanLinks { bridge, port, wan, _cleanup: cleanup }
}

/// Go TestPluginLANCoreLinuxIntegration: a lan_core profile record makes
/// the bridge with its port and address and an enabled egress NAT plan to
/// the WAN; the repair timer recreates a deleted bridge; teardown removes
/// it, disables the profile and the plan and stops the timers.
#[test]
#[ignore = "root: lan_core bridges and veth pairs in a network namespace of its own (needs the plugin worker and lan_core's library)"]
fn root_plugin_lan_core_linux_integration() {
    if itest::run_in_isolated_netns(module_path!(), "root_plugin_lan_core_linux_integration") {
        return;
    }
    let h = itest::load_plugin_integration_control_runtime_for_test("lan_core");
    let (plugin, db, rt) = (&h.plugin, &h.db.db, &h.rt);
    let links = lan_links("brl");
    let (bridge, port, wan) = (&links.bridge, &links.port, &links.wan);

    let profile = format!(
        r#"{{
		"lan_id":"itest",
		"bridge":{},
		"ports":[{}],
		"addresses":["192.0.2.1/24"],
		"wan_egress_interface":{},
		"wan_egress_source_ip":"192.0.2.254",
		"auto_egress_nat":true,
		"protocol":"tcp+udp",
		"nat_type":"symmetric",
		"mtu":1500
	}}"#,
        quote(bridge),
        quote(port),
        quote(wan)
    );
    itest::add_plugin_integration_record(db, plugin.id(), "profiles", "itest", &profile, true);
    let resource = itest::plugin_resource_by_id_for_test(plugin, "profiles");
    rt.apply_resource_data(plugin, &resource, &[resource_record("itest", &profile, true)])
        .unwrap_or_else(|err| panic!("ApplyPluginResourceData(lan_core profiles) error = {err:#}"));
    itest::assert_bridge(bridge, 1500);
    itest::assert_link_master(port, bridge);
    itest::assert_link_has_cidr(bridge, "192.0.2.1/24");
    let bridge_want = format!(r#""bridge":{}"#, quote(bridge));
    itest::wait_for_plugin_record_containing_for_test(db, "lan_core", "status", "itest", Duration::from_secs(2), &[r#""phase":"applied""#, &bridge_want]);
    let out_want = format!(r#""out_interface":{}"#, quote(wan));
    let plan = itest::wait_for_plugin_record_containing_for_test(
        db,
        "lan_core",
        "egress_nat_plans",
        "itest",
        Duration::from_secs(2),
        &[r#""enabled":true"#, r#""redirect_mode":"""#, &out_want],
    );
    assert!(plan.enabled, "lan_core egress_nat_plans/itest record enabled = false, want true");

    itest::delete_plugin_integration_link(bridge).unwrap_or_else(|err| panic!("delete lan bridge {bridge}: {err:#}"));
    itest::fire_plugin_timer_for_test(rt, "lan_core", "lan_repair");
    itest::assert_bridge(bridge, 1500);
    itest::assert_link_master(port, bridge);

    let teardown = plugin_action_by_id_for_test(plugin, "teardown");
    let payload = format!(r#"{{"lan_id":"itest","bridge":{},"ports":[{}],"wan_egress_interface":{}}}"#, quote(bridge), quote(port), quote(wan));
    rt.apply_action(plugin, &teardown, payload.as_bytes()).unwrap_or_else(|err| panic!("ApplyPluginAction(lan_core teardown) error = {err:#}"));
    itest::assert_link_absent(bridge);
    let profile_record = veer_store::get_plugin_record(db, "lan_core", "profiles", "itest").unwrap_or_else(|err| panic!("GetPluginRecord(lan_core profiles/itest) error = {err:#}"));
    assert!(!profile_record.enabled, "lan_core profiles/itest enabled = true, want false after teardown");
    let plan_record =
        veer_store::get_plugin_record(db, "lan_core", "egress_nat_plans", "itest").unwrap_or_else(|err| panic!("GetPluginRecord(lan_core egress_nat_plans/itest) error = {err:#}"));
    assert!(!plan_record.enabled, "lan_core egress_nat_plans/itest enabled = true, want false after teardown");
    let timers = itest::plugin_timers(rt, "lan_core");
    assert!(timers.is_empty(), "lan_core timers after teardown = {timers:?}, want none");
}

/// Go TestPluginActionApplyPersistsAndRepairsLinuxIntegration/wan_core: the
/// apply_session action persists the session and profile records, arms the
/// repair timer (which recreates a deleted link), and teardown removes it.
#[test]
#[ignore = "root: wan_core links in a network namespace of its own (needs the plugin worker and wan_core's library)"]
fn root_plugin_action_apply_persists_and_repairs_wan_core() {
    if itest::run_in_isolated_netns(module_path!(), "root_plugin_action_apply_persists_and_repairs_wan_core") {
        return;
    }
    let h = itest::load_plugin_integration_control_runtime_for_test("wan_core");
    let (plugin, db, rt) = (&h.plugin, &h.db.db, &h.rt);
    let local = itest::integration_link_name("veerl");
    let mut cleanup = LinkCleanup::default();
    cleanup.add(&local);

    let action = plugin_action_by_id_for_test(plugin, "apply_session");
    let payload = format!(
        r#"{{
			"wan_id":"action",
			"state":"up",
			"usable":true,
			"driver":"integration",
			"driver_plugin":"test",
			"real_interface":"eth-test",
			"local_interface":{},
			"addresses":["169.254.242.1/32"],
			"mtu":1400
		}}"#,
        quote(&local)
    );
    rt.apply_action(plugin, &action, payload.as_bytes()).unwrap_or_else(|err| panic!("ApplyPluginAction(wan_core apply_session) error = {err:#}"));
    itest::assert_dummy(&local, 1400);
    itest::assert_enabled_record(db, "wan_core", "sessions", "action");
    itest::assert_enabled_record(db, "wan_core", "profiles", "action");
    itest::assert_timer(rt, "wan_core", "wan_repair");

    itest::delete_plugin_integration_link(&local).unwrap_or_else(|err| panic!("delete action wan local dummy {local}: {err:#}"));
    itest::fire_plugin_timer_for_test(rt, "wan_core", "wan_repair");
    itest::assert_dummy(&local, 1400);

    let teardown = plugin_action_by_id_for_test(plugin, "teardown");
    rt.apply_action(plugin, &teardown, format!(r#"{{"wan_id":"action","local_interface":{}}}"#, quote(&local)).as_bytes())
        .unwrap_or_else(|err| panic!("ApplyPluginAction(wan_core teardown) error = {err:#}"));
    itest::assert_link_absent(&local);
}

/// Go TestPluginActionApplyPersistsAndRepairsLinuxIntegration/vtolocal.
#[test]
#[ignore = "root: vtolocal links in a network namespace of its own (needs the plugin worker and vtolocal's library)"]
fn root_plugin_action_apply_persists_and_repairs_vtolocal() {
    if itest::run_in_isolated_netns(module_path!(), "root_plugin_action_apply_persists_and_repairs_vtolocal") {
        return;
    }
    let h = itest::load_plugin_integration_control_runtime_for_test("vtolocal");
    let (plugin, db, rt) = (&h.plugin, &h.db.db, &h.rt);
    let local = itest::integration_link_name("veerl");
    let mut cleanup = LinkCleanup::default();
    cleanup.add(&local);

    let action = plugin_action_by_id_for_test(plugin, "apply");
    let payload = format!(
        r#"{{
			"profile_key":"action",
			"local_interface":{},
			"addresses":["169.254.243.1/32"],
			"mtu":1400
		}}"#,
        quote(&local)
    );
    rt.apply_action(plugin, &action, payload.as_bytes()).unwrap_or_else(|err| panic!("ApplyPluginAction(vtolocal apply) error = {err:#}"));
    itest::assert_dummy(&local, 1400);
    itest::assert_enabled_record(db, "vtolocal", "links", "action");
    itest::assert_timer(rt, "vtolocal", "vtolocal_repair");

    itest::delete_plugin_integration_link(&local).unwrap_or_else(|err| panic!("delete action vtolocal dummy {local}: {err:#}"));
    itest::fire_plugin_timer_for_test(rt, "vtolocal", "vtolocal_repair");
    itest::assert_dummy(&local, 1400);

    let teardown = plugin_action_by_id_for_test(plugin, "teardown");
    rt.apply_action(plugin, &teardown, format!(r#"{{"profile_key":"action","local_interface":{}}}"#, quote(&local)).as_bytes())
        .unwrap_or_else(|err| panic!("ApplyPluginAction(vtolocal teardown) error = {err:#}"));
    itest::assert_link_absent(&local);
}

/// Go TestPluginActionApplyPersistsAndRepairsLinuxIntegration/lan_core.
#[test]
#[ignore = "root: lan_core bridges and veth pairs in a network namespace of its own (needs the plugin worker and lan_core's library)"]
fn root_plugin_action_apply_persists_and_repairs_lan_core() {
    if itest::run_in_isolated_netns(module_path!(), "root_plugin_action_apply_persists_and_repairs_lan_core") {
        return;
    }
    let h = itest::load_plugin_integration_control_runtime_for_test("lan_core");
    let (plugin, db, rt) = (&h.plugin, &h.db.db, &h.rt);
    let links = lan_links("bra");
    let (bridge, port, wan) = (&links.bridge, &links.port, &links.wan);

    let action = plugin_action_by_id_for_test(plugin, "apply_network");
    let payload = format!(
        r#"{{
			"lan_id":"action",
			"bridge":{},
			"ports":[{}],
			"addresses":["192.0.3.1/24"],
			"wan_egress_interface":{},
			"wan_egress_source_ip":"192.0.3.254",
			"auto_egress_nat":true,
			"protocol":"tcp+udp",
			"mtu":1500
		}}"#,
        quote(bridge),
        quote(port),
        quote(wan)
    );
    rt.apply_action(plugin, &action, payload.as_bytes()).unwrap_or_else(|err| panic!("ApplyPluginAction(lan_core apply_network) error = {err:#}"));
    itest::assert_bridge(bridge, 1500);
    itest::assert_link_master(port, bridge);
    itest::assert_enabled_record(db, "lan_core", "profiles", "action");
    itest::assert_enabled_record(db, "lan_core", "egress_nat_plans", "action");
    itest::assert_timer(rt, "lan_core", "lan_repair");

    itest::delete_plugin_integration_link(bridge).unwrap_or_else(|err| panic!("delete action lan bridge {bridge}: {err:#}"));
    itest::fire_plugin_timer_for_test(rt, "lan_core", "lan_repair");
    itest::assert_bridge(bridge, 1500);
    itest::assert_link_master(port, bridge);

    let teardown = plugin_action_by_id_for_test(plugin, "teardown");
    let payload = format!(r#"{{"lan_id":"action","bridge":{},"ports":[{}],"wan_egress_interface":{}}}"#, quote(bridge), quote(port), quote(wan));
    rt.apply_action(plugin, &teardown, payload.as_bytes()).unwrap_or_else(|err| panic!("ApplyPluginAction(lan_core teardown) error = {err:#}"));
    itest::assert_link_absent(bridge);
}

/// Go TestPluginLANCoreResolvesWANCoreStatusLinuxIntegration: a LAN whose
/// `wan_ref` names a wan_core WAN resolves its egress interface and source
/// address from wan_core's status, and its egress NAT plan follows.
#[test]
#[ignore = "root: wan_core and lan_core links in a network namespace of its own (needs the plugin worker and both libraries)"]
fn root_plugin_lan_core_resolves_wan_core_status_linux_integration() {
    if itest::run_in_isolated_netns(module_path!(), "root_plugin_lan_core_resolves_wan_core_status_linux_integration") {
        return;
    }
    let plugins_root = TempDir::new();
    for id in ["wan_core", "lan_core"] {
        itest::copy_bundled_plugin(&plugins_root.0, id);
    }
    let cfg = test_config(&plugins_root.0);
    let load = |id: &str| {
        crate::plugin_runtime::load_plugin_from_dir(&plugins_root.0.join(id).to_string_lossy(), id).unwrap_or_else(|err| panic!("load {id} bundled plugin: {err:#}"))
    };
    let wan_plugin = load("wan_core");
    let lan_plugin = load("lan_core");
    let db = crate::plugin_control_runtime::test_support::open_test_db();
    let rt = crate::plugin_control_runtime::test_support::new_test_runtime(&db, &cfg);
    struct Close(std::sync::Arc<crate::plugin_control_runtime::PluginControlManager>);
    impl Drop for Close {
        fn drop(&mut self) {
            let _ = self.0.close_runtime();
        }
    }
    let _close = Close(rt.clone());

    let wan_local = itest::integration_link_name("veerl");
    let bridge = itest::integration_link_name("brl");
    let port = itest::integration_link_name("fwp");
    let port_peer = itest::integration_link_name("fwq");
    let mut cleanup = LinkCleanup::default();
    for name in [&port_peer, &port, &bridge, &wan_local] {
        cleanup.add(name);
    }

    let wan_action = plugin_action_by_id_for_test(&wan_plugin, "apply_session");
    let wan_payload = format!(
        r#"{{
		"wan_id":"wan-a",
		"state":"up",
		"usable":true,
		"driver":"integration",
		"driver_plugin":"test",
		"real_interface":"eth-test",
		"local_interface":{},
		"addresses":["169.254.244.1/32"],
		"ipv4":"192.0.2.254",
		"mtu":1400
	}}"#,
        quote(&wan_local)
    );
    rt.apply_action(&wan_plugin, &wan_action, wan_payload.as_bytes()).unwrap_or_else(|err| panic!("ApplyPluginAction(wan_core apply_session) error = {err:#}"));
    itest::assert_dummy(&wan_local, 1400);
    let parent_want = format!(r#""egress_nat_parent_interface":{}"#, quote(&wan_local));
    itest::wait_for_plugin_record_containing_for_test(
        &db.db,
        "wan_core",
        "status",
        "wan-a",
        Duration::from_secs(2),
        &[r#""phase":"applied""#, &parent_want, r#""egress_nat_redirect_mode":"""#],
    );

    itest::create_veth(&port, &port_peer);
    let lan_action = plugin_action_by_id_for_test(&lan_plugin, "apply_network");
    let lan_payload = format!(
        r#"{{
		"lan_id":"lan-a",
		"bridge":{},
		"ports":[{}],
		"addresses":["192.0.4.1/24"],
		"wan_ref":"wan-a",
		"auto_egress_nat":true,
		"protocol":"tcp+udp",
		"nat_type":"symmetric",
		"mtu":1500
	}}"#,
        quote(&bridge),
        quote(&port)
    );
    rt.apply_action(&lan_plugin, &lan_action, lan_payload.as_bytes()).unwrap_or_else(|err| panic!("ApplyPluginAction(lan_core apply_network) error = {err:#}"));
    itest::assert_bridge(&bridge, 1500);
    itest::assert_link_master(&port, &bridge);
    let interface_want = format!(r#""interface":{}"#, quote(&wan_local));
    itest::wait_for_plugin_record_containing_for_test(
        &db.db,
        "lan_core",
        "status",
        "lan-a",
        Duration::from_secs(2),
        &[r#""phase":"applied""#, r#""resolved":true"#, &interface_want],
    );
    let out_want = format!(r#""out_interface":{}"#, quote(&wan_local));
    let plan = itest::wait_for_plugin_record_containing_for_test(
        &db.db,
        "lan_core",
        "egress_nat_plans",
        "lan-a",
        Duration::from_secs(2),
        &[r#""enabled":true"#, &out_want, r#""out_source_ip":"192.0.2.254""#, r#""redirect_mode":"""#],
    );
    assert!(plan.enabled, "lan_core egress_nat_plans/lan-a enabled = false, want true after resolving wan_core status");
}
