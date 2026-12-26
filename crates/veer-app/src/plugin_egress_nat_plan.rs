//! Port of internal/app/plugin_egress_nat_plan.go: the `egress_nat_plans`
//! plugin resource, compiled into egress NAT entries with synthetic IDs.

use std::collections::HashSet;

use anyhow::Result;
use veer_gocompat::fmt::quote;
use veer_gocompat::json;
use veer_store::{PluginRecord, RuleStore};

use crate::config::go_trim_space;
use crate::egress_nat::{
    is_valid_egress_nat_protocol, is_valid_egress_nat_redirect_mode, is_valid_egress_nat_type, normalize_egress_nat_protocol,
    normalize_egress_nat_redirect_mode, normalize_egress_nat_scope, normalize_egress_nat_type, EgressNATInterfaceSnapshot,
};
use crate::managed_network_runtime::pending::{egress_nat_scopes_conflict, rule_protocols_overlap};
use crate::model::{Config, EgressNAT, LoadedPlugin, PluginCatalog, PluginResource};
use crate::plugin_runtime::{PLUGIN_STABILITY_LAB, PLUGIN_STABILITY_PREVIEW, PLUGIN_STABILITY_STABLE, PLUGIN_STATUS_ACTIVE};

/// Go `pluginEgressNATPlansResourceID`.
pub const PLUGIN_EGRESS_NAT_PLANS_RESOURCE_ID: &str = "egress_nat_plans";

veer_gocompat::go_json_struct! {
    /// Go `pluginEgressNATPlan`.
    #[derive(Debug, Clone, Default)]
    pub struct PluginEgressNATPlan ["app.pluginEgressNATPlan"] {
        pub parent_interface: String => "parent_interface",
        pub child_interface: String => "child_interface",
        pub out_interface: String => "out_interface",
        pub out_source_ip: String => "out_source_ip",
        pub protocol: String => "protocol",
        pub nat_type: String => "nat_type",
        pub redirect_mode: String => "redirect_mode",
        pub enabled: bool => "enabled",
    }
}

/// Go `loadPluginEgressNATPlans`.
pub fn load_plugin_egress_nat_plans(
    db: &dyn RuleStore,
    cfg: Option<&Config>,
    catalog: Option<&PluginCatalog>,
    existing: &[EgressNAT],
    snapshot: &EgressNATInterfaceSnapshot,
) -> Result<(Vec<EgressNAT>, Vec<String>)> {
    let records = load_active_plugin_egress_nat_plan_records_with_catalog(db, cfg, catalog)?;
    if records.is_empty() {
        return Ok((Vec::new(), Vec::new()));
    }
    Ok(compile_plugin_egress_nat_plans_with_warnings(&records, existing, snapshot))
}

/// Go `loadActivePluginEgressNATPlanRecordsWithCatalog`.
pub fn load_active_plugin_egress_nat_plan_records_with_catalog(db: &dyn RuleStore, cfg: Option<&Config>, catalog: Option<&PluginCatalog>) -> Result<Vec<PluginRecord>> {
    if !plugin_egress_nat_plans_enabled(cfg) {
        return Ok(Vec::new());
    }
    crate::plugin_dataplane::load_active_plugin_core_resource_records(db, cfg, catalog, PLUGIN_EGRESS_NAT_PLANS_RESOURCE_ID, plugin_egress_nat_plans_resource_active)
}

/// Go `compilePluginEgressNATPlansWithWarnings`: the plans in record order;
/// a plan that overlaps an enabled entry (or an earlier plan) is skipped.
pub fn compile_plugin_egress_nat_plans_with_warnings(
    records: &[PluginRecord],
    existing: &[EgressNAT],
    snapshot: &EgressNATInterfaceSnapshot,
) -> (Vec<EgressNAT>, Vec<String>) {
    if records.is_empty() {
        return (Vec::new(), Vec::new());
    }
    let mut active = Vec::with_capacity(existing.len() + records.len());
    let mut used_ids = HashSet::new();
    for item in existing {
        used_ids.insert(item.id);
        if item.enabled {
            active.push(normalize_egress_nat_scope(item.clone(), &snapshot.iface_by_name));
        }
    }
    let (mut out, mut warnings) = (Vec::new(), Vec::new());
    for record in records {
        let (item, warning) = plugin_egress_nat_plan_record_to_item(record, &active, &used_ids, snapshot);
        if !warning.is_empty() {
            warnings.push(warning);
        }
        if item.id == 0 {
            continue;
        }
        used_ids.insert(item.id);
        active.push(normalize_egress_nat_scope(item.clone(), &snapshot.iface_by_name));
        out.push(item);
    }
    (out, warnings)
}

/// Go `pluginEgressNATPlanRecordToItem`.
pub fn plugin_egress_nat_plan_record_to_item(
    record: &PluginRecord,
    existing: &[EgressNAT],
    used_ids: &HashSet<i64>,
    snapshot: &EgressNATInterfaceSnapshot,
) -> (EgressNAT, String) {
    let plugin_id = go_trim_space(&record.plugin_id);
    let key = go_trim_space(&record.record_key);
    let scope = format!("plugin {plugin_id}/{key}");
    let skip = |message: String| (EgressNAT::default(), format!("{scope}: skip egress nat plan: {message}"));
    if !record.enabled {
        return (EgressNAT::default(), String::new());
    }
    let mut plan = PluginEgressNATPlan::default();
    if let Err(err) = json::unmarshal(record.data_json.as_bytes(), &mut plan) {
        return skip(format!("{err:#}"));
    }
    if !plan.enabled {
        return (EgressNAT::default(), String::new());
    }
    let mut item = EgressNAT {
        id: plugin_egress_nat_synthetic_id(plugin_id, key),
        parent_interface: go_trim_space(&plan.parent_interface).to_string(),
        child_interface: go_trim_space(&plan.child_interface).to_string(),
        out_interface: go_trim_space(&plan.out_interface).to_string(),
        out_source_ip: go_trim_space(&plan.out_source_ip).to_string(),
        protocol: normalize_egress_nat_protocol(&plan.protocol),
        nat_type: normalize_egress_nat_type(&plan.nat_type),
        redirect_mode: normalize_egress_nat_redirect_mode(&plan.redirect_mode),
        enabled: true,
        ..Default::default()
    };
    if item.parent_interface.is_empty() {
        return skip("parent_interface is required".to_string());
    }
    if item.out_interface.is_empty() {
        return skip("out_interface is required".to_string());
    }
    if !is_valid_egress_nat_protocol(&item.protocol) {
        return skip(format!("invalid protocol {}", quote(&plan.protocol)));
    }
    if !is_valid_egress_nat_type(&item.nat_type) {
        return skip(format!("invalid nat_type {}", quote(&plan.nat_type)));
    }
    if !is_valid_egress_nat_redirect_mode(&item.redirect_mode) {
        return skip(format!("invalid redirect_mode {}", quote(&plan.redirect_mode)));
    }
    if used_ids.contains(&item.id) {
        return skip("synthetic id collision".to_string());
    }
    item = normalize_egress_nat_scope(item, &snapshot.iface_by_name);
    for current in existing {
        if !current.enabled || !rule_protocols_overlap(&item.protocol, &normalize_egress_nat_protocol(&current.protocol)) {
            continue;
        }
        if !egress_nat_scopes_conflict(&item, current, &snapshot.iface_by_name) {
            continue;
        }
        return (EgressNAT::default(), format!("{scope}: skip egress nat plan because it overlaps egress nat #{}", current.id));
    }
    (item, String::new())
}

/// Go `pluginEgressNATPlansEnabled`.
pub fn plugin_egress_nat_plans_enabled(cfg: Option<&Config>) -> bool {
    cfg.is_some_and(Config::plugins_enabled)
}

/// Go `pluginEgressNATPlansResourceActive`.
pub fn plugin_egress_nat_plans_resource_active(plugin: &LoadedPlugin, cfg: Option<&Config>) -> bool {
    plugin.status == PLUGIN_STATUS_ACTIVE && plugin_has_egress_nat_plans_resource(plugin) && plugin_core_resource_stability_allowed(plugin, cfg)
}

/// Go `pluginHasEgressNATPlansResource`.
pub fn plugin_has_egress_nat_plans_resource(plugin: &LoadedPlugin) -> bool {
    plugin.resources.iter().any(|resource| resource.id == PLUGIN_EGRESS_NAT_PLANS_RESOURCE_ID)
}

/// Go `pluginResourceAffectsCoreEgressNAT`.
pub fn plugin_resource_affects_core_egress_nat(resource: &PluginResource) -> bool {
    resource.id == PLUGIN_EGRESS_NAT_PLANS_RESOURCE_ID
}

/// Go `pluginCoreResourceStabilityAllowed`: stable, preview and lab
/// plugins (an empty stability is lab) may contribute core plans.
pub fn plugin_core_resource_stability_allowed(plugin: &LoadedPlugin, _cfg: Option<&Config>) -> bool {
    let mut stability = go_trim_space(&veer_gocompat::strings::to_lower(&plugin.plugin_manifest__stability)).to_string();
    if stability.is_empty() {
        stability = PLUGIN_STABILITY_LAB.to_string();
    }
    matches!(stability.as_str(), PLUGIN_STABILITY_STABLE | PLUGIN_STABILITY_PREVIEW | PLUGIN_STABILITY_LAB)
}

/// Go `pluginEgressNATSyntheticID`.
pub fn plugin_egress_nat_synthetic_id(plugin_id: &str, key: &str) -> i64 {
    crate::plugin_dhcpv4_plan::plugin_synthetic_id("plugin_egress_nat", plugin_id, key)
}
