//! Port of internal/app/plugin_runtime_update.go: what happens after a
//! plugin resource or action changes (`runtime_update`: nothing, a plugin
//! reconcile pass, or a runtime apply through the data appliers), the
//! runtime status rows that record it, and the "target is not loaded"
//! sentinel the appliers use to pass a request on.

use std::sync::Arc;

use anyhow::{anyhow, Result};
use veer_gocompat::json::{GoValue, RawJson};
use veer_store::RuleStore;

use crate::config::go_trim_space;
use crate::model::{Config, LoadedPlugin, PluginAction, PluginCatalog, PluginResource, PluginResourceRecord};
use crate::plugin_control::plugin_control_stability_allowed;
use crate::plugin_control_runtime::{PluginRuntimeSnapshot, GoSentinel, GoWrapError};
use crate::plugin_runtime::PLUGIN_STATUS_ACTIVE;
use crate::procmgr::ProcessManager;

pub use crate::plugin_control_runtime::PluginRuntimeDataApplier;

#[cfg(test)]
mod tests;
#[cfg(test)]
pub(crate) mod test_support;

/// Go `errPluginRuntimeTargetNotLoaded`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PluginRuntimeTargetNotLoaded;

impl std::fmt::Display for PluginRuntimeTargetNotLoaded {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("plugin runtime target is not loaded")
    }
}

impl std::error::Error for PluginRuntimeTargetNotLoaded {}

/// `errPluginRuntimeTargetNotLoaded` as an error.
pub fn err_plugin_runtime_target_not_loaded() -> anyhow::Error {
    anyhow::Error::new(PluginRuntimeTargetNotLoaded)
}

/// `errors.Is(err, errPluginRuntimeTargetNotLoaded)`, through wrapping.
pub fn is_plugin_runtime_target_not_loaded(err: &anyhow::Error) -> bool {
    err.chain().any(|e| {
        e.downcast_ref::<PluginRuntimeTargetNotLoaded>().is_some()
            || e.downcast_ref::<GoWrapError>().is_some_and(|w| w.sentinel == GoSentinel::TargetNotLoaded)
    })
}

/// Go `pluginResourceMutationStatus`: the status a write leaves until the
/// runtime update ran.
pub fn plugin_resource_mutation_status(resource: &PluginResource) -> &'static str {
    match resource.runtime_update.as_str() {
        "manual" | "plugin_reconcile" | "runtime_apply" => "pending",
        _ => "stored",
    }
}

/// Go `markPluginResourceMutation`.
pub fn mark_plugin_resource_mutation(db: &dyn RuleStore, plugin: &LoadedPlugin, resource: &PluginResource) -> Result<()> {
    veer_store::upsert_plugin_runtime_status(
        db,
        veer_store::PluginRuntimeStatus {
            plugin_id: plugin.id().to_string(),
            target_type: "resource".to_string(),
            target_id: resource.id.clone(),
            status: plugin_resource_mutation_status(resource).to_string(),
            last_error: String::new(),
            ..Default::default()
        },
    )
}

/// The reconcile a `plugin_reconcile` update runs: the state of every plugin
/// after it, or why it did not run at all.
fn reconcile_plugins_for_update(pm: &ProcessManager) -> Result<PluginRuntimeSnapshot> {
    match pm.reconcile_plugins_for_runtime_with_error() {
        (PluginRuntimeSnapshot { plugins: None, .. }, Err(err)) => Err(err),
        (snapshot, _) => Ok(snapshot),
    }
}

/// Go `applyPluginResourceRuntimeUpdate`.
pub fn apply_plugin_resource_runtime_update(db: &dyn RuleStore, pm: Option<&ProcessManager>, plugin: &LoadedPlugin, resource: &PluginResource) -> Result<()> {
    let cfg = process_config_for_plugin_runtime_update(pm);
    let refresh_core_plans = plugin_resource_affects_active_core_plans(plugin, resource, cfg.as_deref());
    let fail = |err: anyhow::Error| -> Result<()> {
        let _ = mark_plugin_runtime_error(db, plugin.id(), "resource", &resource.id, &err);
        Err(err)
    };
    match resource.runtime_update.as_str() {
        "none" | "manual" | "" => {
            redistribute_plugin_core_plans(pm, refresh_core_plans);
            Ok(())
        }
        "plugin_reconcile" => {
            let (ok, reason) = plugin_control_stability_allowed(plugin, cfg.as_deref());
            if !ok {
                return fail(anyhow!("{reason}"));
            }
            let Some(pm) = pm else {
                return fail(anyhow!("plugin_reconcile runtime update requires process manager"));
            };
            if let Err(err) = reconcile_plugins_for_update(pm) {
                return fail(err);
            }
            if let Err(err) = plugin_reconcile_resource_error(Some(db), plugin.id(), &resource.id) {
                redistribute_plugin_core_plans(Some(pm), refresh_core_plans);
                return Err(err);
            }
            mark_plugin_runtime_applied_to_current_revision(db, plugin.id(), "resource", &resource.id)?;
            redistribute_plugin_core_plans(Some(pm), refresh_core_plans);
            Ok(())
        }
        "runtime_apply" => {
            let (ok, reason) = plugin_control_stability_allowed(plugin, cfg.as_deref());
            if !ok {
                return fail(anyhow!("{reason}"));
            }
            let appliers = plugin_runtime_data_appliers_for_process(pm);
            if appliers.is_empty() {
                return fail(anyhow!("plugin runtime data applier is unavailable"));
            }
            let secrets = match crate::plugin_secrets::plugin_secret_store_for_request(db, pm) {
                Ok(secrets) => secrets,
                Err(err) => return fail(err),
            };
            let records = match load_plugin_resource_records_with_secret_store(db, Some(&secrets), plugin, resource) {
                Ok(records) => records,
                Err(err) => return fail(err),
            };
            if let Err(err) = apply_plugin_resource_data_with_appliers(&appliers, plugin, resource, &records) {
                return fail(err);
            }
            mark_plugin_runtime_applied_to_current_revision(db, plugin.id(), "resource", &resource.id)?;
            redistribute_plugin_core_plans(pm, refresh_core_plans);
            Ok(())
        }
        other => Err(anyhow!("unsupported resource runtime_update {}", veer_gocompat::fmt::quote(other))),
    }
}

/// Go `applyPluginActionRuntimeUpdate`.
pub fn apply_plugin_action_runtime_update(db: &dyn RuleStore, pm: Option<&ProcessManager>, plugin: &LoadedPlugin, action: &PluginAction, payload: &[u8]) -> Result<()> {
    crate::plugin_control_runtime::pending::validate_plugin_action_request(action, payload)?;
    let cfg = process_config_for_plugin_runtime_update(pm);
    let refresh_core_plans = plugin_may_affect_active_core_plans(plugin, cfg.as_deref());
    let fail = |err: anyhow::Error| -> Result<()> {
        let _ = mark_plugin_runtime_error(db, plugin.id(), "action", &action.id, &err);
        Err(err)
    };
    match action.runtime_update.as_str() {
        "none" | "" => {
            redistribute_plugin_core_plans(pm, refresh_core_plans);
            Ok(())
        }
        "plugin_reconcile" => {
            let (ok, reason) = plugin_control_stability_allowed(plugin, cfg.as_deref());
            if !ok {
                return fail(anyhow!("{reason}"));
            }
            let Some(pm) = pm else {
                return fail(anyhow!("plugin_reconcile runtime update requires process manager"));
            };
            let snapshot = match reconcile_plugins_for_update(pm) {
                Ok(snapshot) => snapshot,
                Err(err) => return fail(err),
            };
            if let Err(err) = plugin_reconcile_action_error(&snapshot, plugin.id()) {
                redistribute_plugin_core_plans(Some(pm), refresh_core_plans);
                return Err(err);
            }
            mark_plugin_runtime_applied_to_current_revision(db, plugin.id(), "action", &action.id)?;
            redistribute_plugin_core_plans(Some(pm), refresh_core_plans);
            Ok(())
        }
        "runtime_apply" => {
            let (ok, reason) = plugin_control_stability_allowed(plugin, cfg.as_deref());
            if !ok {
                return fail(anyhow!("{reason}"));
            }
            let appliers = plugin_runtime_data_appliers_for_process(pm);
            if appliers.is_empty() {
                return fail(anyhow!("plugin runtime data applier is unavailable"));
            }
            if let Err(err) = apply_plugin_action_with_appliers(&appliers, plugin, action, payload) {
                return fail(err);
            }
            mark_plugin_runtime_applied_to_current_revision(db, plugin.id(), "action", &action.id)?;
            redistribute_plugin_core_plans(pm, refresh_core_plans);
            Ok(())
        }
        other => Err(anyhow!("unsupported action runtime_update {}", veer_gocompat::fmt::quote(other))),
    }
}

/// Go `queryPluginActionRuntime`.
pub fn query_plugin_action_runtime(pm: Option<&ProcessManager>, plugin: &LoadedPlugin, action: &PluginAction, payload: &[u8]) -> Result<GoValue> {
    if action.runtime_update != "runtime_query" {
        return Err(anyhow!("action {} is not a runtime query", action.id));
    }
    let (ok, reason) = plugin_control_stability_allowed(plugin, process_config_for_plugin_runtime_update(pm).as_deref());
    if !ok {
        return Err(anyhow!("{reason}"));
    }
    let Some(runtime) = pm.and_then(|pm| pm.plugin_control_runtime()) else {
        return Err(anyhow!("plugin runtime query requires process manager"));
    };
    runtime.query_plugin_action(plugin, action, payload)
}

/// Go `pluginResourceAffectsActiveCorePlans`.
pub fn plugin_resource_affects_active_core_plans(plugin: &LoadedPlugin, resource: &PluginResource, cfg: Option<&Config>) -> bool {
    (pending::plugin_resource_affects_core_egress_nat(resource)
        || pending::plugin_resource_affects_core_forward_rules(resource)
        || pending::plugin_resource_affects_core_ipv6_assignments(resource)
        || pending::plugin_resource_affects_core_dhcpv4(resource)
        || crate::dataplane_policy::plugin_resource_affects_egress_targets(resource))
        && pending::plugin_core_resource_stability_allowed(plugin, cfg)
}

/// Go `pluginMayAffectActiveCorePlans`.
pub fn plugin_may_affect_active_core_plans(plugin: &LoadedPlugin, cfg: Option<&Config>) -> bool {
    (pending::plugin_has_egress_nat_plans_resource(plugin)
        || pending::plugin_has_forward_rule_plans_resource(plugin)
        || pending::plugin_has_ipv6_assignment_plans_resource(plugin)
        || pending::plugin_has_dhcpv4_plans_resource(plugin)
        || crate::dataplane_policy::plugin_has_egress_target_plans_resource(plugin))
        && pending::plugin_core_resource_stability_allowed(plugin, cfg)
}

/// Go `pluginCatalogMayAffectActiveCorePlans`.
pub fn plugin_catalog_may_affect_active_core_plans(catalog: &PluginCatalog, cfg: Option<&Config>) -> bool {
    catalog.plugins.iter().any(|plugin| plugin.status == PLUGIN_STATUS_ACTIVE && plugin_may_affect_active_core_plans(plugin, cfg))
}

/// Go `processConfigForPluginRuntimeUpdate`.
pub fn process_config_for_plugin_runtime_update(pm: Option<&ProcessManager>) -> Option<Arc<Config>> {
    pm?.cfg.clone()
}

/// Go `redistributePluginCorePlans`.
pub fn redistribute_plugin_core_plans(pm: Option<&ProcessManager>, enabled: bool) {
    if let (true, Some(pm)) = (enabled, pm) {
        pm.redistribute_workers();
    }
}

/// Go `applyPluginResourceDataWithAppliers`: the first applier that has
/// the target loaded applies it.
pub fn apply_plugin_resource_data_with_appliers(
    appliers: &[Arc<dyn PluginRuntimeDataApplier>],
    plugin: &LoadedPlugin,
    resource: &PluginResource,
    records: &[PluginResourceRecord],
) -> Result<()> {
    let mut not_loaded: Option<anyhow::Error> = None;
    for applier in appliers {
        match applier.apply_plugin_resource_data(plugin, resource, records) {
            Ok(()) => return Ok(()),
            Err(err) if is_plugin_runtime_target_not_loaded(&err) => not_loaded = Some(err),
            Err(err) => return Err(err),
        }
    }
    Err(not_loaded.unwrap_or_else(|| anyhow!("plugin runtime data applier is unavailable")))
}

/// Go `applyPluginActionWithAppliers`.
pub fn apply_plugin_action_with_appliers(appliers: &[Arc<dyn PluginRuntimeDataApplier>], plugin: &LoadedPlugin, action: &PluginAction, payload: &[u8]) -> Result<()> {
    let mut not_loaded: Option<anyhow::Error> = None;
    for applier in appliers {
        match applier.apply_plugin_action(plugin, action, payload) {
            Ok(()) => return Ok(()),
            Err(err) if is_plugin_runtime_target_not_loaded(&err) => not_loaded = Some(err),
            Err(err) => return Err(err),
        }
    }
    Err(not_loaded.unwrap_or_else(|| anyhow!("plugin runtime data applier is unavailable")))
}

/// Go `pluginRuntimeDataAppliersForProcess`: the control runtime, then the
/// kernel runtime and the plugin dataplane runtime where they apply data.
pub fn plugin_runtime_data_appliers_for_process(pm: Option<&ProcessManager>) -> Vec<Arc<dyn PluginRuntimeDataApplier>> {
    let Some(pm) = pm else { return Vec::new() };
    let mut out: Vec<Arc<dyn PluginRuntimeDataApplier>> = Vec::with_capacity(2);
    if let Some(runtime) = pm.plugin_control_runtime() {
        out.push(pending::control_runtime_as_applier(runtime.clone()));
    }
    out.extend(pending::kernel_and_dataplane_appliers(pm));
    out
}

impl ProcessManager {
    /// Go `PluginRuntimeDataAppliers`.
    pub fn plugin_runtime_data_appliers(&self) -> Vec<Arc<dyn PluginRuntimeDataApplier>> {
        plugin_runtime_data_appliers_for_process(Some(self))
    }

    /// Go `ApplyPluginResourceRuntimeUpdate`.
    pub fn apply_plugin_resource_runtime_update(&self, plugin: &LoadedPlugin, resource: &PluginResource) -> Result<()> {
        let Some(db) = self.db.as_ref() else { return Err(anyhow!("plugin process manager is unavailable")) };
        let result = apply_plugin_resource_runtime_update(db, Some(self), plugin, resource);
        self.note_managed_runtime_inputs_changed();
        result
    }

    /// Go `ApplyPluginActionRuntimeUpdate`.
    pub fn apply_plugin_action_runtime_update(&self, plugin: &LoadedPlugin, action: &PluginAction, payload: &[u8]) -> Result<()> {
        let Some(db) = self.db.as_ref() else { return Err(anyhow!("plugin process manager is unavailable")) };
        let result = apply_plugin_action_runtime_update(db, Some(self), plugin, action, payload);
        self.note_managed_runtime_inputs_changed();
        result
    }
}

/// Go `loadPluginResourceRecordsWithSecretStore`: the stored records of a
/// resource as handlers receive them, secret fields decrypted.
pub fn load_plugin_resource_records_with_secret_store(
    db: &dyn RuleStore,
    secrets: Option<&crate::plugin_secrets::PluginSecretStore>,
    plugin: &LoadedPlugin,
    resource: &PluginResource,
) -> Result<Vec<PluginResourceRecord>> {
    let mut items = veer_store::get_plugin_records(db, plugin.id(), &resource.id)?;
    if !resource.secret_fields.is_empty() {
        let Some(secrets) = secrets else { return Err(anyhow!("plugin secret store is unavailable")) };
        items = secrets.decrypt_records(items, resource)?;
    }
    Ok(items
        .into_iter()
        .map(|item| PluginResourceRecord {
            key: item.record_key,
            data: RawJson::new(item.data_json.into_bytes()),
            enabled: item.enabled,
            revision: item.revision,
            updated_at: item.updated_at,
        })
        .collect())
}

/// Go `markPluginRuntimeAppliedToCurrentRevision`.
pub fn mark_plugin_runtime_applied_to_current_revision(db: &dyn RuleStore, plugin_id: &str, target_type: &str, target_id: &str) -> Result<()> {
    match veer_store::plugin_runtime_status_or_nil(db, plugin_id, target_type, target_id)? {
        None => veer_store::upsert_plugin_runtime_status(
            db,
            veer_store::PluginRuntimeStatus {
                plugin_id: plugin_id.to_string(),
                target_type: target_type.to_string(),
                target_id: target_id.to_string(),
                status: "applied".to_string(),
                applied_revision: 0,
                ..Default::default()
            },
        ),
        Some(status) => veer_store::mark_plugin_runtime_applied(db, plugin_id, target_type, target_id, status.revision),
    }
}

/// Go `markPluginRuntimeError`.
pub fn mark_plugin_runtime_error(db: &dyn RuleStore, plugin_id: &str, target_type: &str, target_id: &str, err: &anyhow::Error) -> Result<()> {
    veer_store::mark_plugin_runtime_error(db, plugin_id, target_type, target_id, &format!("{err:#}"))
}

/// Go `pluginReconcileResourceError`: the error a reconcile pass left on a
/// resource's status row.
pub fn plugin_reconcile_resource_error(db: Option<&dyn RuleStore>, plugin_id: &str, resource_id: &str) -> Result<()> {
    let Some(db) = db else { return Ok(()) };
    let Some(status) = veer_store::plugin_runtime_status_or_nil(db, plugin_id, "resource", resource_id)? else { return Ok(()) };
    if status.status != "error" {
        return Ok(());
    }
    let message = go_trim_space(&status.last_error);
    let message = if message.is_empty() { "plugin reconcile failed" } else { message };
    Err(anyhow!("{message}"))
}

/// Go `pluginReconcileActionError`: the error a reconcile pass left in a
/// plugin's runtime state.
pub fn plugin_reconcile_action_error(snapshot: &PluginRuntimeSnapshot, plugin_id: &str) -> Result<()> {
    let Some(state) = snapshot.state_for(plugin_id) else { return Ok(()) };
    let message = go_trim_space(&state.error);
    if message.is_empty() {
        return Ok(());
    }
    Err(anyhow!("{message}"))
}

/// Items of other groups' Go files the runtime updates call.
pub mod pending {
    use super::*;
    use crate::plugin_control_runtime::PluginControlRuntime;

    pub use crate::plugin_dhcpv4_plan::{plugin_has_dhcpv4_plans_resource, plugin_resource_affects_core_dhcpv4};
    pub use crate::plugin_egress_nat_plan::{plugin_core_resource_stability_allowed, plugin_has_egress_nat_plans_resource, plugin_resource_affects_core_egress_nat};
    pub use crate::plugin_forward_rule_plan::{plugin_has_forward_rule_plans_resource, plugin_resource_affects_core_forward_rules};
    pub use crate::plugin_ipv6_assignment_plan::{plugin_has_ipv6_assignment_plans_resource, plugin_resource_affects_core_ipv6_assignments};

    /// The control runtime as a data applier (Go's interface conversion).
    pub fn control_runtime_as_applier(runtime: Arc<dyn PluginControlRuntime>) -> Arc<dyn PluginRuntimeDataApplier> {
        struct Applier(Arc<dyn PluginControlRuntime>);
        impl PluginRuntimeDataApplier for Applier {
            fn apply_plugin_resource_data(&self, plugin: &LoadedPlugin, resource: &PluginResource, records: &[PluginResourceRecord]) -> Result<()> {
                self.0.apply_plugin_resource_data(plugin, resource, records)
            }
            fn apply_plugin_action(&self, plugin: &LoadedPlugin, action: &PluginAction, payload: &[u8]) -> Result<()> {
                self.0.apply_plugin_action(plugin, action, payload)
            }
            fn is_plugin_control_manager(&self) -> bool {
                self.0.is_plugin_control_manager()
            }
        }
        Arc::new(Applier(runtime))
    }

    /// Go's `pm.kernelRuntime.(pluginRuntimeDataApplier)` and
    /// `pm.pluginRuntime.(pluginRuntimeDataApplier)`, in that order: the
    /// runtimes that say they apply plugin data. None of the daemon's
    /// kernel and plugin dataplane runtimes does (none implements the
    /// interface in Go either); the tests' fakes do.
    pub fn kernel_and_dataplane_appliers(pm: &ProcessManager) -> Vec<Arc<dyn PluginRuntimeDataApplier>> {
        struct Kernel(Arc<dyn crate::kernel_runtime::KernelRuleRuntime>);
        impl Kernel {
            fn applier(&self) -> &dyn PluginRuntimeDataApplier {
                self.0.as_plugin_runtime_data_applier().expect("checked when the applier was made")
            }
        }
        impl PluginRuntimeDataApplier for Kernel {
            fn apply_plugin_resource_data(&self, plugin: &LoadedPlugin, resource: &PluginResource, records: &[PluginResourceRecord]) -> Result<()> {
                self.applier().apply_plugin_resource_data(plugin, resource, records)
            }
            fn apply_plugin_action(&self, plugin: &LoadedPlugin, action: &PluginAction, payload: &[u8]) -> Result<()> {
                self.applier().apply_plugin_action(plugin, action, payload)
            }
        }
        struct Dataplane(Arc<dyn crate::plugin_dataplane::PluginDataplaneRuntime>);
        impl Dataplane {
            fn applier(&self) -> &dyn PluginRuntimeDataApplier {
                self.0.as_plugin_runtime_data_applier().expect("checked when the applier was made")
            }
        }
        impl PluginRuntimeDataApplier for Dataplane {
            fn apply_plugin_resource_data(&self, plugin: &LoadedPlugin, resource: &PluginResource, records: &[PluginResourceRecord]) -> Result<()> {
                self.applier().apply_plugin_resource_data(plugin, resource, records)
            }
            fn apply_plugin_action(&self, plugin: &LoadedPlugin, action: &PluginAction, payload: &[u8]) -> Result<()> {
                self.applier().apply_plugin_action(plugin, action, payload)
            }
        }
        let mut out: Vec<Arc<dyn PluginRuntimeDataApplier>> = Vec::new();
        if let Some(kernel) = pm.kernel_runtime.as_ref().filter(|rt| rt.as_plugin_runtime_data_applier().is_some()) {
            out.push(Arc::new(Kernel(kernel.clone())));
        }
        if let Some(dataplane) = pm.plugin_runtime.get().filter(|rt| rt.as_plugin_runtime_data_applier().is_some()) {
            out.push(Arc::new(Dataplane(dataplane.clone())));
        }
        out
    }

    // procmgr.go's `redistributeWorkers` is in procmgr_redistribute.rs.
}
