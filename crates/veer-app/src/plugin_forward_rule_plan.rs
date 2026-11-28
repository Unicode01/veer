//! Port of internal/app/plugin_forward_rule_plan.go: the
//! `forward_rule_plans` plugin resource, compiled into synthetic forward
//! rules that go through the API's validation and conflict checks.

use std::collections::{BTreeSet, HashSet};

use anyhow::{anyhow, Result};
use veer_gocompat::json;
use veer_store::{PluginRecord, RuleStore};

use crate::config::go_trim_space;
use crate::dataplane::HostInterfaceAddrs;
use crate::model::{Config, LoadedPlugin, PluginCatalog, PluginResource, PortRange, Rule, Site};
use crate::plugin_runtime::PLUGIN_STATUS_ACTIVE;

use pending::{
    detect_projected_conflicts, load_host_validation_data, normalize_and_validate_rule, project_existing_range_states, project_existing_rule_states,
    project_existing_site_states, summarize_rule_issues, ProjectedRuleState,
};

/// Go `pluginForwardRulePlansResourceID`.
pub const PLUGIN_FORWARD_RULE_PLANS_RESOURCE_ID: &str = "forward_rule_plans";

veer_gocompat::go_json_struct! {
    /// Go `pluginForwardRulePlan`.
    #[derive(Debug, Clone, Default)]
    pub struct PluginForwardRulePlan ["app.pluginForwardRulePlan"] {
        pub in_interface: String => "in_interface",
        pub in_ip: String => "in_ip",
        pub in_port: i64 => "in_port" as "int",
        pub out_interface: String => "out_interface",
        pub out_ip: String => "out_ip",
        pub out_source_ip: String => "out_source_ip",
        pub out_port: i64 => "out_port" as "int",
        pub protocol: String => "protocol",
        pub remark: String => "remark",
        pub tag: String => "tag",
        pub enabled: bool => "enabled",
        pub transparent: bool => "transparent",
        pub engine_preference: String => "engine_preference",
    }
}

/// Go `loadActivePluginForwardRulePlanRecordsWithCatalog`.
pub fn load_active_plugin_forward_rule_plan_records_with_catalog(db: &dyn RuleStore, cfg: Option<&Config>, catalog: Option<&PluginCatalog>) -> Result<Vec<PluginRecord>> {
    if !plugin_forward_rule_plans_enabled(cfg) {
        return Ok(Vec::new());
    }
    crate::plugin_dataplane::load_active_plugin_core_resource_records(db, cfg, catalog, PLUGIN_FORWARD_RULE_PLANS_RESOURCE_ID, plugin_forward_rule_plans_resource_active)
}

/// Go `loadPluginForwardRulesWithCatalog`: the plans' rules and warnings;
/// `next_id` advances past the synthetic IDs it hands out.
pub fn load_plugin_forward_rules_with_catalog(
    db: &dyn RuleStore,
    cfg: Option<&Config>,
    catalog: Option<&PluginCatalog>,
    existing_rules: &[Rule],
    existing_sites: &[Site],
    existing_ranges: &[PortRange],
    next_id: &mut i64,
) -> Result<(Vec<Rule>, Vec<String>)> {
    let records = load_active_plugin_forward_rule_plan_records_with_catalog(db, cfg, catalog)?;
    if records.is_empty() {
        return Ok((Vec::new(), Vec::new()));
    }
    let (known_ifaces, host_addrs) = load_host_validation_data()?;
    Ok(compile_plugin_forward_rule_plans_with_warnings(&records, existing_rules, existing_sites, existing_ranges, &known_ifaces, &host_addrs, Some(next_id)))
}

/// Go `compilePluginForwardRulePlansWithWarnings`: each plan validated as
/// an API rule and checked against the enabled rules, sites and ranges
/// (and the plans before it).
pub fn compile_plugin_forward_rule_plans_with_warnings(
    records: &[PluginRecord],
    existing_rules: &[Rule],
    existing_sites: &[Site],
    existing_ranges: &[PortRange],
    known_ifaces: &BTreeSet<String>,
    host_addrs: &HostInterfaceAddrs,
    next_id: Option<&mut i64>,
) -> (Vec<Rule>, Vec<String>) {
    if records.is_empty() {
        return (Vec::new(), Vec::new());
    }
    let mut fallback = max_rule_id(existing_rules) + 1;
    let next_id = next_id.unwrap_or(&mut fallback);
    if *next_id <= 0 {
        *next_id = max_rule_id(existing_rules) + 1;
    }
    let mut active_rules: Vec<Rule> = existing_rules.iter().filter(|rule| rule.enabled).cloned().collect();
    let mut used_ids: HashSet<i64> = existing_rules.iter().map(|rule| rule.id).collect();
    let (mut out, mut warnings) = (Vec::new(), Vec::new());
    for record in records {
        let (rule, warning) =
            plugin_forward_rule_plan_record_to_rule(record, &active_rules, existing_sites, existing_ranges, &used_ids, known_ifaces, host_addrs, next_id);
        if !warning.is_empty() {
            warnings.push(warning);
        }
        if rule.id == 0 {
            continue;
        }
        used_ids.insert(rule.id);
        active_rules.push(rule.clone());
        out.push(rule);
    }
    (out, warnings)
}

/// Go `pluginForwardRulePlanRecordToRule`.
#[allow(clippy::too_many_arguments)]
pub fn plugin_forward_rule_plan_record_to_rule(
    record: &PluginRecord,
    existing_rules: &[Rule],
    existing_sites: &[Site],
    existing_ranges: &[PortRange],
    used_ids: &HashSet<i64>,
    known_ifaces: &BTreeSet<String>,
    host_addrs: &HostInterfaceAddrs,
    next_id: &mut i64,
) -> (Rule, String) {
    let plugin_id = go_trim_space(&record.plugin_id);
    let key = go_trim_space(&record.record_key);
    let scope = format!("plugin {plugin_id}/{key}");
    let skip = |message: String| (Rule::default(), format!("{scope}: skip forward rule plan: {message}"));
    if !record.enabled {
        return (Rule::default(), String::new());
    }
    let mut plan = PluginForwardRulePlan::default();
    if let Err(err) = json::unmarshal(record.data_json.as_bytes(), &mut plan) {
        return skip(format!("{err:#}"));
    }
    if !plan.enabled {
        return (Rule::default(), String::new());
    }
    let rule = Rule {
        in_interface: go_trim_space(&plan.in_interface).to_string(),
        in_ip: go_trim_space(&plan.in_ip).to_string(),
        in_port: plan.in_port,
        out_interface: go_trim_space(&plan.out_interface).to_string(),
        out_ip: go_trim_space(&plan.out_ip).to_string(),
        out_source_ip: go_trim_space(&plan.out_source_ip).to_string(),
        out_port: plan.out_port,
        protocol: go_trim_space(&plan.protocol).to_string(),
        remark: go_trim_space(&plan.remark).to_string(),
        tag: go_trim_space(&plan.tag).to_string(),
        enabled: true,
        transparent: plan.transparent,
        engine_preference: go_trim_space(&plan.engine_preference).to_string(),
        ..Default::default()
    };
    let (mut normalized, issues) = normalize_and_validate_rule(rule, "plugin", 1, false, known_ifaces, host_addrs);
    if !issues.is_empty() {
        return skip(summarize_rule_issues(&issues));
    }
    let id = match allocate_plugin_forward_synthetic_rule_id(Some(next_id), used_ids) {
        Ok(id) => id,
        Err(err) => return skip(format!("{err:#}")),
    };
    normalized.id = id;
    normalized.enabled = true;
    normalized.kernel_owner_key = plugin_forward_rule_owner_key(plugin_id, key);
    let mut rule_states = project_existing_rule_states(existing_rules);
    rule_states.push(ProjectedRuleState {
        rule: normalized.clone(),
        content_scope: "create".into(),
        content_index: 1,
        enable_scope: "create".into(),
        enable_index: 1,
    });
    let issues = detect_projected_conflicts(&rule_states, &project_existing_site_states(existing_sites), &project_existing_range_states(existing_ranges));
    if !issues.is_empty() {
        return skip(summarize_rule_issues(&issues));
    }
    (normalized, String::new())
}

/// Go `pluginForwardRuleOwnerKey`.
pub fn plugin_forward_rule_owner_key(plugin_id: &str, key: &str) -> String {
    format!("plugin_forward_rule:{}\x00{}", go_trim_space(plugin_id), go_trim_space(key))
}

/// Go `allocatePluginForwardSyntheticRuleID`: the next unused positive ID.
pub fn allocate_plugin_forward_synthetic_rule_id(next_id: Option<&mut i64>, used_ids: &HashSet<i64>) -> Result<i64> {
    let Some(next_id) = next_id else { return Err(anyhow!("synthetic rule id allocator is unavailable")) };
    if *next_id <= 0 {
        *next_id = 1;
    }
    loop {
        if *next_id == i64::MAX {
            return Err(anyhow!("synthetic rule id space exhausted"));
        }
        let id = *next_id;
        *next_id += 1;
        if id <= 0 || used_ids.contains(&id) {
            continue;
        }
        return Ok(id);
    }
}

/// Go `pluginForwardRulePlansEnabled`.
pub fn plugin_forward_rule_plans_enabled(cfg: Option<&Config>) -> bool {
    cfg.is_some_and(Config::plugins_enabled)
}

/// Go `pluginForwardRulePlansResourceActive`.
pub fn plugin_forward_rule_plans_resource_active(plugin: &LoadedPlugin, cfg: Option<&Config>) -> bool {
    plugin.status == PLUGIN_STATUS_ACTIVE
        && plugin_has_forward_rule_plans_resource(plugin)
        && crate::plugin_egress_nat_plan::plugin_core_resource_stability_allowed(plugin, cfg)
}

/// Go `pluginHasForwardRulePlansResource`.
pub fn plugin_has_forward_rule_plans_resource(plugin: &LoadedPlugin) -> bool {
    plugin.resources.iter().any(|resource| resource.id == PLUGIN_FORWARD_RULE_PLANS_RESOURCE_ID)
}

/// Go `pluginResourceAffectsCoreForwardRules`.
pub fn plugin_resource_affects_core_forward_rules(resource: &PluginResource) -> bool {
    resource.id == PLUGIN_FORWARD_RULE_PLANS_RESOURCE_ID
}

/// Go `maxRuleID`.
pub fn max_rule_id(rules: &[Rule]) -> i64 {
    rules.iter().map(|rule| rule.id).fold(0, i64::max)
}

/// Items of other groups' files this module uses: the API's rule
/// validation (api.go, api_validation.go), group 3d-2's.
pub mod pending {
    use std::collections::BTreeSet;

    use anyhow::Result;

    use crate::dataplane::HostInterfaceAddrs;
    use crate::model::{PortRange, Rule, Site};

    /// Go `ruleValidationIssue` (RIIR-NEEDS(3d-2)).
    #[derive(Debug, Clone, Default)]
    pub struct RuleValidationIssue {
        pub scope: String,
        pub index: i64,
        pub field: String,
        pub message: String,
    }

    /// Go `projectedRuleState` (RIIR-NEEDS(3d-2)).
    #[derive(Debug, Clone, Default)]
    pub struct ProjectedRuleState {
        pub rule: Rule,
        pub content_scope: String,
        pub content_index: i64,
        pub enable_scope: String,
        pub enable_index: i64,
    }

    /// Go `projectedSiteState` (RIIR-NEEDS(3d-2)).
    #[derive(Debug, Clone, Default)]
    pub struct ProjectedSiteState {}

    /// Go `projectedRangeState` (RIIR-NEEDS(3d-2)).
    #[derive(Debug, Clone, Default)]
    pub struct ProjectedRangeState {}

    /// RIIR-NEEDS(3d-2): api.go `loadHostValidationData`.
    pub fn load_host_validation_data() -> Result<(BTreeSet<String>, HostInterfaceAddrs)> {
        todo!("RIIR-NEEDS(3d-2): load_host_validation_data")
    }

    /// RIIR-NEEDS(3d-2): api.go `normalizeAndValidateRule`.
    pub fn normalize_and_validate_rule(
        _rule: Rule,
        _scope: &str,
        _index: i64,
        _require_id: bool,
        _known_ifaces: &BTreeSet<String>,
        _host_addrs: &HostInterfaceAddrs,
    ) -> (Rule, Vec<RuleValidationIssue>) {
        todo!("RIIR-NEEDS(3d-2): normalize_and_validate_rule")
    }

    /// RIIR-NEEDS(3d-2): api.go `summarizeRuleIssues`.
    pub fn summarize_rule_issues(_issues: &[RuleValidationIssue]) -> String {
        todo!("RIIR-NEEDS(3d-2): summarize_rule_issues")
    }

    /// RIIR-NEEDS(3d-2): api_validation.go `projectExistingRuleStates`.
    pub fn project_existing_rule_states(_rules: &[Rule]) -> Vec<ProjectedRuleState> {
        todo!("RIIR-NEEDS(3d-2): project_existing_rule_states")
    }

    /// RIIR-NEEDS(3d-2): api_validation.go `projectExistingSiteStates`.
    pub fn project_existing_site_states(_sites: &[Site]) -> Vec<ProjectedSiteState> {
        todo!("RIIR-NEEDS(3d-2): project_existing_site_states")
    }

    /// RIIR-NEEDS(3d-2): api_validation.go `projectExistingRangeStates`.
    pub fn project_existing_range_states(_ranges: &[PortRange]) -> Vec<ProjectedRangeState> {
        todo!("RIIR-NEEDS(3d-2): project_existing_range_states")
    }

    /// RIIR-NEEDS(3d-2): api_validation.go `detectProjectedConflicts`.
    pub fn detect_projected_conflicts(
        _rules: &[ProjectedRuleState],
        _sites: &[ProjectedSiteState],
        _ranges: &[ProjectedRangeState],
    ) -> Vec<RuleValidationIssue> {
        todo!("RIIR-NEEDS(3d-2): detect_projected_conflicts")
    }
}
