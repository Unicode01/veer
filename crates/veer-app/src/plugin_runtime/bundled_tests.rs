//! The cases of plugin_runtime_test.go that need the bundled lan_core tree
//! (left by 3d-2 for phase 4): TestPluginEgressNATPlanAppearsInEffectiveEgressNATItems
//! and TestPluginEgressNATPlanRequiresActivePluginAndNoOverlap read
//! lan_core's manifest only and run anywhere;
//! TestBundledLANCoreApplyNetworkCreatesBridgeAndEgressPlan runs the
//! native plugin against a recording net admin (Linux, with the plugin
//! worker and lan_core's library: `VEER_TEST_PLUGINS_DIR`, see
//! plugin_integration_test_support.rs).

use std::sync::Arc;

use crate::api::egress_nats::{load_effective_egress_nat_meta_by_ids, load_effective_egress_nat_protocol_by_ids, load_effective_enabled_egress_nat_items};
use crate::db::db_add_egress_nat;
use crate::egress_nat::{EGRESS_NAT_REDIRECT_MODE_PREPARED_L2, EGRESS_NAT_TYPE_FULL_CONE, EGRESS_NAT_TYPE_SYMMETRIC};
use crate::model::{Config, EgressNAT};
use crate::plugin_control_runtime::test_support::{open_test_db, plugins_enabled_test_config, TempDir};
use crate::plugin_egress_nat_plan::PLUGIN_EGRESS_NAT_PLANS_RESOURCE_ID;
use crate::plugin_integration_test_support::copy_bundled_plugin;
use crate::procmgr::ProcessManager;

/// Go `insertPluginEgressNATPlanForTest`.
fn insert_plugin_egress_nat_plan_for_test(db: &veer_store::Db, plugin_id: &str, key: &str, data_json: &str, enabled: bool) {
    let item = veer_store::PluginRecord {
        plugin_id: plugin_id.into(),
        resource_id: PLUGIN_EGRESS_NAT_PLANS_RESOURCE_ID.into(),
        record_key: key.into(),
        data_json: data_json.into(),
        enabled,
        ..Default::default()
    };
    veer_store::add_plugin_record(db, &item).unwrap_or_else(|err| panic!("AddPluginRecord({plugin_id}/{key}) error = {err:#}"));
}

fn lan_core_config(dir: &TempDir, plugins_enabled: Option<bool>) -> Config {
    plugins_enabled_test_config(Config {
        plugins_dir: dir.0.to_string_lossy().into_owned(),
        plugins_enabled_setting: plugins_enabled.map(Box::new),
        ..Default::default()
    })
}

fn manager(db: &veer_store::Db, cfg: &Config) -> Arc<ProcessManager> {
    Arc::new(ProcessManager { db: Some(db.clone()), cfg: Some(Arc::new(cfg.clone())), ..ProcessManager::bare() })
}

/// Go TestPluginEgressNATPlanAppearsInEffectiveEgressNATItems: lan_core's
/// enabled plan is an effective egress NAT with a synthetic negative ID,
/// normalised (raw_l2 is prepared_l2), next to an explicit one in the
/// metadata and protocol lookups.
#[test]
fn plugin_egress_nat_plan_appears_in_effective_egress_nat_items() {
    let plugins_dir = TempDir::new();
    copy_bundled_plugin(&plugins_dir.0, "lan_core");
    let cfg = lan_core_config(&plugins_dir, None);
    let db = open_test_db();
    insert_plugin_egress_nat_plan_for_test(
        &db.db,
        "lan_core",
        "default",
        r#"{
	  "enabled":true,
	  "parent_interface":"brlan0",
	  "out_interface":"veerwan0",
	  "out_source_ip":"198.51.100.2",
	  "protocol":"tcp+udp",
	  "nat_type":"full_cone",
	  "redirect_mode":"raw_l2"
	}"#,
        true,
    );

    let items = load_effective_enabled_egress_nat_items(&db.db, Some(&manager(&db.db, &cfg))).unwrap_or_else(|err| panic!("loadEffectiveEnabledEgressNATItems() error = {err:#}"));
    assert_eq!(items.len(), 1, "effective egress nats = {items:?}, want one plugin plan");
    let item = items[0].clone();
    assert!(item.id < 0, "plugin egress nat id = {}, want synthetic negative id", item.id);
    assert!(
        item.parent_interface == "brlan0"
            && item.out_interface == "veerwan0"
            && item.out_source_ip == "198.51.100.2"
            && item.protocol == "tcp+udp"
            && item.nat_type == EGRESS_NAT_TYPE_FULL_CONE
            && item.redirect_mode == EGRESS_NAT_REDIRECT_MODE_PREPARED_L2
            && item.enabled,
        "plugin egress nat = {item:?}, want normalized lan_core plan"
    );

    let explicit_id = db_add_egress_nat(
        &db.db,
        &EgressNAT {
            parent_interface: "brlan1".into(),
            out_interface: "veerwan0".into(),
            protocol: "udp".into(),
            nat_type: EGRESS_NAT_TYPE_SYMMETRIC.into(),
            enabled: true,
            ..Default::default()
        },
    )
    .unwrap_or_else(|err| panic!("dbAddEgressNAT() error = {err:#}"));

    let meta = load_effective_egress_nat_meta_by_ids(&db.db, &[explicit_id, item.id], Some(&manager(&db.db, &cfg))).unwrap_or_else(|err| panic!("loadEffectiveEgressNATMetaByIDs() error = {err:#}"));
    let got = meta.get(&explicit_id).cloned().unwrap_or_default();
    assert!(got.parent_interface == "brlan1" && got.out_interface == "veerwan0", "effective meta[{explicit_id}] = {got:?}, want explicit egress nat metadata");
    let got = meta.get(&item.id).cloned().unwrap_or_default();
    assert!(got.parent_interface == "brlan0" && got.out_interface == "veerwan0", "effective meta[{}] = {got:?}, want plugin egress nat metadata", item.id);
    let protocols =
        load_effective_egress_nat_protocol_by_ids(&db.db, &[explicit_id, item.id], Some(&manager(&db.db, &cfg))).unwrap_or_else(|err| panic!("loadEffectiveEgressNATProtocolByIDs() error = {err:#}"));
    assert_eq!(protocols.get(&explicit_id).map(String::as_str), Some("udp"), "effective protocol[{explicit_id}]");
    assert_eq!(protocols.get(&item.id).map(String::as_str), Some("tcp+udp"), "effective protocol[{}]", item.id);
}

/// Go TestPluginEgressNATPlanRequiresActivePluginAndNoOverlap: no plan
/// while plugins are off or lan_core is disabled, and an explicit egress
/// NAT on the same parent wins over the plan.
#[test]
fn plugin_egress_nat_plan_requires_active_plugin_and_no_overlap() {
    let plugins_dir = TempDir::new();
    copy_bundled_plugin(&plugins_dir.0, "lan_core");
    let cfg = lan_core_config(&plugins_dir, None);
    let db = open_test_db();
    insert_plugin_egress_nat_plan_for_test(
        &db.db,
        "lan_core",
        "default",
        r#"{
	  "enabled":true,
	  "parent_interface":"brlan0",
	  "out_interface":"veerwan0",
	  "protocol":"tcp+udp"
	}"#,
        true,
    );

    let items = load_effective_enabled_egress_nat_items(&db.db, Some(&manager(&db.db, &lan_core_config(&plugins_dir, Some(false)))))
        .unwrap_or_else(|err| panic!("loadEffectiveEnabledEgressNATItems(disabled plugins) error = {err:#}"));
    assert!(items.is_empty(), "effective egress nats with plugins disabled = {items:?}, want none");

    veer_store::set_plugin_enabled(&db.db, "lan_core", false).unwrap_or_else(|err| panic!("SetPluginEnabled(lan_core false) error = {err:#}"));
    let items = load_effective_enabled_egress_nat_items(&db.db, Some(&manager(&db.db, &lan_core_config(&plugins_dir, Some(true)))))
        .unwrap_or_else(|err| panic!("loadEffectiveEnabledEgressNATItems(disabled plugin state) error = {err:#}"));
    assert!(items.is_empty(), "effective egress nats with plugin state disabled = {items:?}, want none");
    veer_store::set_plugin_enabled(&db.db, "lan_core", true).unwrap_or_else(|err| panic!("SetPluginEnabled(lan_core true) error = {err:#}"));

    let explicit = EgressNAT {
        parent_interface: "brlan0".into(),
        out_interface: "veerwan0".into(),
        protocol: "tcp".into(),
        nat_type: EGRESS_NAT_TYPE_SYMMETRIC.into(),
        enabled: true,
        ..Default::default()
    };
    let id = db_add_egress_nat(&db.db, &explicit).unwrap_or_else(|err| panic!("dbAddEgressNAT() error = {err:#}"));
    let items = load_effective_enabled_egress_nat_items(&db.db, Some(&manager(&db.db, &cfg))).unwrap_or_else(|err| panic!("loadEffectiveEnabledEgressNATItems(overlap) error = {err:#}"));
    assert!(items.len() == 1 && items[0].id == id, "effective egress nats with overlap = {items:?}, want explicit nat {id} only");
}

/// Go TestBundledLANCoreApplyNetworkCreatesBridgeAndEgressPlan: lan_core's
/// apply_network against a recording net admin creates the bridge, its
/// addresses and members, writes the status, the egress NAT plan (which
/// becomes the effective egress NAT) and the DHCPv4 plan (IPv4 DNS
/// servers only), arms the repair timer; a second apply finds the bridge;
/// disabling DNS empties the plan's servers.
#[cfg(target_os = "linux")]
#[test]
fn bundled_lan_core_apply_network_creates_bridge_and_egress_plan() {
    use std::sync::Arc;

    use crate::plugin_control_net::test_support::PluginControlNetAdminTest;
    use crate::plugin_control_runtime::test_support::{new_test_runtime, plugin_with_runtime_surface_for_test, test_config};
    use crate::plugin_integration_test_support::{plugin_timers, require_native_plugin_runtime_for_test};

    if !require_native_plugin_runtime_for_test(&["lan_core", "wan_core"]) {
        return;
    }
    let dir = TempDir::new();
    let root_dir = copy_bundled_plugin(&dir.0, "lan_core");
    let plugin = crate::plugin_runtime::load_plugin_from_dir(&root_dir.to_string_lossy(), "lan_core").unwrap_or_else(|err| panic!("load lan_core bundled plugin: {err:#}"));
    let plugin = plugin_with_runtime_surface_for_test(&plugin);
    let action = plugin.actions.iter().find(|candidate| candidate.id == "apply_network").cloned();
    let action = action.unwrap_or_else(|| panic!("apply_network action not found in {:?}", plugin.actions));

    let db = open_test_db();
    let cfg = test_config(&dir.0);
    let rt = new_test_runtime(&db, &cfg);
    let controller = Arc::new(PluginControlNetAdminTest {
        list_names: Some(vec!["brlan0".to_string(), "lanp0".to_string(), "lanp1".to_string()]),
        get_errors: std::sync::Mutex::new([("brlan0".to_string(), "link not found".to_string())].into_iter().collect()),
        ..Default::default()
    });
    *rt.ext.net_admin.lock() = Some(controller.clone());
    struct Close(Arc<crate::plugin_control_runtime::PluginControlManager>);
    impl Drop for Close {
        fn drop(&mut self) {
            let _ = self.0.close_runtime();
        }
    }
    let _close = Close(rt.clone());

    let payload = r#"{
	  "lan_id":"default",
	  "bridge":"brlan0",
	  "ports":["lanp0","lanp1"],
	  "addresses":["192.168.100.1/24","fd00:100::1/64"],
	  "mtu":1500,
	  "wan_ref":"default",
	  "wan_egress_interface":"veerwan0",
	  "wan_egress_source_ip":"198.51.100.2",
	  "protocol":"tcp+udp+icmp",
	  "auto_egress_nat":true,
	  "dhcpv4_enabled":true,
	  "dns_mode":"manual",
	  "dns_servers":["223.5.5.5","2001:4860:4860::8888"]
	}"#;
    rt.apply_action(&plugin, &action, payload.as_bytes()).unwrap_or_else(|err| panic!("ApplyPluginAction(lan_core apply_network) error = {err:#}"));
    let profile_record = veer_store::get_plugin_record(&db.db, "lan_core", "profiles", "default").unwrap_or_else(|err| panic!("GetPluginRecord(lan_core profiles/default) error = {err:#}"));
    assert!(profile_record.enabled, "lan_core profiles/default Enabled = false, want true after action apply");
    let calls = controller.calls.lock().unwrap().clone();
    for want in ["ensureBridge:brlan0:1500:true", "addrReplace:brlan0:192.168.100.1/24", "addrReplace:brlan0:fd00:100::1/64", "setMaster:lanp0:brlan0:true", "setMaster:lanp1:brlan0:true"] {
        assert!(calls.iter().any(|call| call == want), "net admin calls = {calls:?}, missing {want}");
    }
    let status_record = veer_store::get_plugin_record(&db.db, "lan_core", "status", "default").unwrap_or_else(|err| panic!("GetPluginRecord(lan_core status/default) error = {err:#}"));
    for want in [
        r#""phase":"applied""#,
        r#""bridge":"brlan0""#,
        r#""bridge_created":true"#,
        r#""bridge_existing":false"#,
        r#""configured_ports":["lanp0","lanp1"]"#,
        r#""bridge_members":["#,
        r#""wan_ref":"default""#,
        r#""parent_interface":"brlan0""#,
        r#""out_interface":"veerwan0""#,
    ] {
        assert!(status_record.data_json.contains(want), "lan_core status/default = {}, missing {want}", status_record.data_json);
    }
    let plan_record =
        veer_store::get_plugin_record(&db.db, "lan_core", "egress_nat_plans", "default").unwrap_or_else(|err| panic!("GetPluginRecord(lan_core egress_nat_plans/default) error = {err:#}"));
    assert!(plan_record.enabled, "lan_core egress_nat_plans/default Enabled = false, want true");
    for want in [r#""owner_plugin":"lan_core""#, r#""source":"lan_core""#, r#""parent_interface":"brlan0""#, r#""out_interface":"veerwan0""#, r#""protocol":"tcp+udp+icmp""#, r#""enabled":true"#] {
        assert!(plan_record.data_json.contains(want), "lan_core egress_nat_plans/default = {}, missing {want}", plan_record.data_json);
    }
    let effective = load_effective_enabled_egress_nat_items(&db.db, Some(&manager(&db.db, &cfg))).unwrap_or_else(|err| panic!("loadEffectiveEnabledEgressNATItems() error = {err:#}"));
    assert!(
        effective.len() == 1 && effective[0].id < 0 && effective[0].parent_interface == "brlan0" && effective[0].out_interface == "veerwan0",
        "effective egress nats after lan_core apply = {effective:?}, want one synthetic brlan0 -> veerwan0 item"
    );
    assert_eq!(effective[0].protocol, "tcp+udp+icmp", "effective egress nat protocol");
    let dhcpv4_plan = veer_store::get_plugin_record(&db.db, "lan_core", crate::plugin_dhcpv4_plan::PLUGIN_DHCPV4_PLANS_RESOURCE_ID, "default")
        .unwrap_or_else(|err| panic!("GetPluginRecord(lan_core dhcpv4_plans/default) error = {err:#}"));
    assert!(
        dhcpv4_plan.enabled && dhcpv4_plan.data_json.contains(r#""dns_mode":"manual""#) && dhcpv4_plan.data_json.contains(r#""dns_servers":["223.5.5.5"]"#),
        "lan_core dhcpv4 plan = enabled:{} data:{}, want IPv4-only manual DNS",
        dhcpv4_plan.enabled,
        dhcpv4_plan.data_json
    );
    let timers = plugin_timers(&rt, "lan_core");
    assert!(timers.len() == 1 && timers[0].0 == "lan_repair", "lan_core timers after action apply = {timers:?}, want lan_repair interval");

    controller.get_errors.lock().unwrap().remove("brlan0");
    controller.calls.lock().unwrap().clear();
    rt.apply_action(&plugin, &action, payload.as_bytes()).unwrap_or_else(|err| panic!("repair ApplyPluginAction(lan_core apply_network) error = {err:#}"));
    let status_record =
        veer_store::get_plugin_record(&db.db, "lan_core", "status", "default").unwrap_or_else(|err| panic!("GetPluginRecord(lan_core status/default) after repair error = {err:#}"));
    for want in [r#""phase":"applied""#, r#""bridge":"brlan0""#, r#""bridge_created":true"#, r#""bridge_existing":true"#] {
        assert!(status_record.data_json.contains(want), "lan_core status/default after repair = {}, missing {want}", status_record.data_json);
    }

    let disabled_dns_payload = payload.replacen(r#""dns_mode":"manual""#, r#""dns_mode":"disabled""#, 1);
    rt.apply_action(&plugin, &action, disabled_dns_payload.as_bytes()).unwrap_or_else(|err| panic!("ApplyPluginAction(lan_core disabled DNS) error = {err:#}"));
    let dhcpv4_plan = veer_store::get_plugin_record(&db.db, "lan_core", crate::plugin_dhcpv4_plan::PLUGIN_DHCPV4_PLANS_RESOURCE_ID, "default")
        .unwrap_or_else(|err| panic!("GetPluginRecord(lan_core disabled DNS plan) error = {err:#}"));
    assert!(
        dhcpv4_plan.enabled && dhcpv4_plan.data_json.contains(r#""dns_mode":"disabled""#) && dhcpv4_plan.data_json.contains(r#""dns_servers":[]"#),
        "lan_core disabled DNS plan = enabled:{} data:{}, want DHCP enabled without DNS",
        dhcpv4_plan.enabled,
        dhcpv4_plan.data_json
    );
}
