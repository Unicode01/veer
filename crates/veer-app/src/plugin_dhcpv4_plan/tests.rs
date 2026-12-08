//! plugin_dhcpv4_plan_test.go: the record loader with a given catalog. The
//! compiler cases are in the Go differential fixture
//! (tests/plugin_plans_fixtures.rs).

use super::*;
use crate::db::test_support::{open_test_db, TempDir};
use crate::model::PluginManifest;
use crate::plugin_control_runtime::test_support::plugins_enabled_test_config;
use crate::plugin_runtime::PLUGIN_STABILITY_STABLE;

// TestActivePluginCoreResourceRecordsUseProvidedCatalogSnapshot.
#[test]
fn active_plugin_core_resource_records_use_provided_catalog_snapshot() {
    let db = open_test_db();
    let dir = TempDir::new();
    let cfg = plugins_enabled_test_config(Config { plugins_dir: dir.0.to_string_lossy().into_owned(), ..Default::default() });
    let plugin_id = "router_orchestrator";
    let resources = [
        PLUGIN_DHCPV4_PLANS_RESOURCE_ID,
        crate::plugin_egress_nat_plan::PLUGIN_EGRESS_NAT_PLANS_RESOURCE_ID,
        crate::plugin_ipv6_assignment_plan::PLUGIN_IPV6_ASSIGNMENT_PLANS_RESOURCE_ID,
        crate::plugin_forward_rule_plan::PLUGIN_FORWARD_RULE_PLANS_RESOURCE_ID,
    ];
    for resource_id in resources {
        let record = PluginRecord {
            plugin_id: plugin_id.into(),
            resource_id: resource_id.into(),
            record_key: "default".into(),
            data_json: "{}".into(),
            enabled: true,
            ..Default::default()
        };
        veer_store::add_plugin_record(&db.db, &record).expect("add record");
    }
    let mut plugin = LoadedPlugin {
        resources: resources.iter().map(|id| PluginResource { id: id.to_string(), ..Default::default() }).collect::<Vec<_>>().into(),
        status: PLUGIN_STATUS_ACTIVE.into(),
        ..Default::default()
    };
    plugin.set_manifest(PluginManifest { id: plugin_id.into(), stability: PLUGIN_STABILITY_STABLE.into(), ..Default::default() });
    let catalog = PluginCatalog { plugins: vec![plugin].into(), ..Default::default() };

    type Loader = fn(&dyn RuleStore, Option<&Config>, Option<&PluginCatalog>) -> Result<Vec<PluginRecord>>;
    let loaders: [(&str, Loader); 4] = [
        ("dhcpv4", load_active_plugin_dhcpv4_plan_records_with_catalog),
        ("egress_nat", crate::plugin_egress_nat_plan::load_active_plugin_egress_nat_plan_records_with_catalog),
        ("ipv6_assignment", crate::plugin_ipv6_assignment_plan::load_active_plugin_ipv6_assignment_plan_records_with_catalog),
        ("forward_rule", crate::plugin_forward_rule_plan::load_active_plugin_forward_rule_plan_records_with_catalog),
    ];
    for (name, load) in loaders {
        let records = load(&db.db, Some(&cfg), Some(&catalog)).unwrap_or_else(|err| panic!("{name} loader error = {err:#}"));
        assert!(records.len() == 1 && records[0].plugin_id == plugin_id, "{name} records = {records:?}, want snapshot-backed record");
    }

    // Without a catalog the plugin directory (empty) decides: no active plugin.
    let records = load_active_plugin_dhcpv4_plan_records_with_catalog(&db.db, Some(&cfg), None).expect("dhcpv4 without catalog");
    assert!(records.is_empty(), "dhcpv4 records without catalog = {records:?}, want none");

    let empty = PluginCatalog::default();
    let records = load_active_plugin_dhcpv4_plan_records_with_catalog(&db.db, Some(&cfg), Some(&empty)).expect("dhcpv4 with empty catalog");
    assert!(records.is_empty(), "empty catalog records = {records:?}, want none");
}
