//! Port of internal/app/plugin_resource_transaction.go: the host methods
//! `resources.transaction(ops, {apply}?)` and
//! `plugins.resources.transaction(ops, {apply}?)`. Up to 128 set/delete
//! operations (1 MiB of JSON) are checked and written in one store
//! transaction; with `apply`, the runtime update of every mutated resource
//! runs in order and a failure writes the previous records back and
//! re-applies what was applied.

use std::collections::{BTreeMap, HashSet};

use anyhow::{anyhow, Result};
use veer_gocompat::hostvalue::{self as hv, FunctionCall, Value};
use veer_gocompat::json::{self, GoValue, RawJson};
use veer_store::PluginRecord;

use crate::config::go_trim_space;
use crate::model::{LoadedPlugin, PluginResource, PluginResourceTransactionOperation, PluginResourceTransactionOptions};
use crate::plugin_control_runtime::pending::{
    self, plugin_path_token, plugin_record_data_json, plugin_record_data_json_for_update, plugin_resource_allows, plugin_resource_control_allows,
    plugin_resource_max_records,
};
use crate::plugin_control_runtime::{throwf, upsert_plugin_control_record, HostResult, PluginControlHost};
use crate::plugin_resource_limits::plugin_resource_limits_from_config;
use crate::plugin_storage_limits::plugin_resource_limits_for_rollback;

pub const PLUGIN_RESOURCE_TRANSACTION_MAX_OPERATIONS: usize = 128;
pub const PLUGIN_RESOURCE_TRANSACTION_MAX_JSON_BYTES: usize = 1 << 20;

/// Go `preparedPluginResourceTransactionOperation`.
#[derive(Debug, Clone)]
struct PreparedPluginResourceTransactionOperation {
    operation: String,
    plugin: LoadedPlugin,
    resource: PluginResource,
    key: String,
    data: RawJson,
    enabled: Option<bool>,
    before: Option<PluginRecord>,
    mutated: bool,
}

/// Go `pluginResourceTransactionTarget`.
#[derive(Debug, Clone)]
struct PluginResourceTransactionTarget {
    plugin: LoadedPlugin,
    resource: PluginResource,
}

fn target_key(plugin: &LoadedPlugin, resource: &PluginResource) -> String {
    format!("{}\x00{}", plugin.id(), resource.id)
}

impl PluginControlHost {
    /// Go `resourceTransaction`: `resources.transaction`.
    pub fn resource_transaction(&self, call: &FunctionCall) -> HostResult<Value> {
        self.require_permission("resource")?;
        self.execute_plugin_resource_transaction(call, false)
    }

    /// Go `pluginResourceTransaction`: `plugins.resources.transaction`.
    pub fn plugin_resource_transaction(&self, call: &FunctionCall) -> HostResult<Value> {
        self.require_permission("plugin.resource")?;
        self.execute_plugin_resource_transaction(call, true)
    }

    /// Go `executePluginResourceTransaction`.
    fn execute_plugin_resource_transaction(&self, call: &FunctionCall, cross_plugin: bool) -> HostResult<Value> {
        let (operations, options) = self.parse_plugin_resource_transaction(call, cross_plugin)?;
        let own = self.plugin();
        let mut prepared: Vec<PreparedPluginResourceTransactionOperation> = Vec::with_capacity(operations.len());
        let mut seen: HashSet<String> = HashSet::with_capacity(operations.len());
        for (i, operation) in operations.iter().enumerate() {
            let op = go_trim_space(&veer_gocompat::strings::to_lower(&operation.operation)).to_string();
            if op != "set" && op != "delete" {
                throwf!("resources.transaction operation {i}: op must be set or delete");
            }
            let resource_id = match plugin_path_token(&operation.resource_id) {
                Ok(id) => id,
                Err(err) => throwf!("resources.transaction operation {i} resource: {err:#}"),
            };
            let key = match plugin_path_token(&operation.key) {
                Ok(key) => key,
                Err(err) => throwf!("resources.transaction operation {i} key: {err:#}"),
            };
            let (plugin, resource) = if cross_plugin {
                if go_trim_space(&operation.plugin_id).is_empty() {
                    throwf!("plugins.resources.transaction operation {i}: plugin is required");
                }
                self.required_target_plugin_resource(&operation.plugin_id, &resource_id)?
            } else {
                if !go_trim_space(&operation.plugin_id).is_empty() && go_trim_space(&veer_gocompat::strings::to_lower(&operation.plugin_id)) != own.id() {
                    throwf!("resources.transaction operation {i} cannot target another plugin");
                }
                let surface = self.surface();
                let Some(resource) = surface.resources.iter().chain(own.resources.iter()).find(|candidate| candidate.id == resource_id).cloned() else {
                    throwf!("resources.transaction operation {i}: resource {resource_id} is not declared");
                };
                ((*own).clone(), resource)
            };
            if !seen.insert(format!("{}\x00{}\x00{key}", plugin.id(), resource.id)) {
                throwf!("resources.transaction operation {i} duplicates {}/{}/{key}", plugin.id(), resource.id);
            }
            prepared.push(PreparedPluginResourceTransactionOperation {
                operation: op,
                plugin,
                resource,
                key,
                data: operation.data.clone(),
                enabled: operation.enabled.as_deref().copied(),
                before: None,
                mutated: false,
            });
        }
        let mut prepared_targets: HashSet<String> = HashSet::new();
        for item in &prepared {
            if !prepared_targets.insert(target_key(&item.plugin, &item.resource)) {
                continue;
            }
            if let Err(err) = self.prepare_plugin_resource_mutation(&item.plugin, &item.resource) {
                throwf!("resources.transaction: {err:#}");
            }
        }

        let Some(db) = self.db() else { throwf!("{}", crate::plugin_control_runtime::GO_NIL_DEREFERENCE) };
        let tx = match db.begin() {
            Ok(tx) => tx,
            Err(err) => throwf!("resources.transaction: {err:#}"),
        };
        let transaction = self.resource_mutation_transaction();
        let limits = plugin_resource_limits_from_config(self.cfg().as_deref());
        let mut mutated_targets: BTreeMap<String, PluginResourceTransactionTarget> = BTreeMap::new();
        let mut target_order: Vec<String> = Vec::new();
        for item in prepared.iter_mut() {
            if let Err(err) = self.ensure_plugin_resource_mutation_allowed(&tx, &item.plugin, &item.resource) {
                throwf!("resources.transaction: {err:#}");
            }
            match veer_store::get_plugin_record(&tx, item.plugin.id(), &item.resource.id, &item.key) {
                Ok(existing) => item.before = Some(pending::decrypt_plugin_record(self, existing, &item.resource, "resources.transaction")?),
                Err(err) if veer_store::is_no_rows(&err) => {}
                Err(err) => throwf!("resources.transaction: {err:#}"),
            }
            if item.operation == "delete" {
                self.require_plugin_resource_transaction_method(cross_plugin, &item.plugin, &item.resource, "delete")?;
                if item.before.is_none() {
                    continue;
                }
                if let Err(err) = veer_store::delete_plugin_record(&tx, item.plugin.id(), &item.resource.id, &item.key) {
                    throwf!("resources.transaction: {err:#}");
                }
                item.mutated = true;
            } else {
                let method = if item.before.is_none() { "create" } else { "update" };
                self.require_plugin_resource_transaction_method(cross_plugin, &item.plugin, &item.resource, method)?;
                if item.data.is_empty() {
                    throwf!("resources.transaction set {}/{}/{}: data is required", item.plugin.id(), item.resource.id, item.key);
                }
                let data_json = match &item.before {
                    None => plugin_record_data_json(item.data.as_bytes(), &item.resource),
                    Some(before) => plugin_record_data_json_for_update(item.data.as_bytes(), &item.resource, &before.data_json),
                };
                let data_json = match data_json {
                    Ok(data_json) => data_json,
                    Err(err) => throwf!("resources.transaction set {}/{}/{}: {err:#}", item.plugin.id(), item.resource.id, item.key),
                };
                let mut enabled = item.before.as_ref().map(|before| before.enabled).unwrap_or(true);
                if let Some(value) = item.enabled {
                    enabled = value;
                }
                if item.before.as_ref().is_some_and(|before| before.data_json == data_json && before.enabled == enabled) {
                    continue;
                }
                let stored = pending::encrypt_plugin_record_data(self, item.plugin.id(), &item.resource, &item.key, &data_json, "resources.transaction")?;
                if let Err(err) = upsert_plugin_control_record(
                    &tx,
                    item.plugin.id(),
                    &item.resource.id,
                    &item.key,
                    &stored,
                    enabled,
                    plugin_resource_max_records(&item.resource),
                    &transaction,
                    &limits,
                ) {
                    throwf!("resources.transaction: {err:#}");
                }
                item.mutated = true;
            }
            if item.mutated {
                let key = target_key(&item.plugin, &item.resource);
                if !mutated_targets.contains_key(&key) {
                    mutated_targets.insert(key.clone(), PluginResourceTransactionTarget { plugin: item.plugin.clone(), resource: item.resource.clone() });
                    target_order.push(key);
                }
            }
        }
        for key in &target_order {
            let target = &mutated_targets[key];
            if let Err(err) = pending::mark_plugin_resource_mutation(&tx, &target.plugin, &target.resource) {
                throwf!("resources.transaction: {err:#}");
            }
        }
        if let Err(err) = tx.commit() {
            throwf!("resources.transaction: {err:#}");
        }
        let runtime = self.runtime();
        for item in prepared.iter().filter(|item| item.mutated) {
            pending::publish_plugin_resource_changed(runtime.as_deref(), own.id(), &item.plugin, &item.resource, &item.operation, &item.key);
        }

        if options.apply {
            let mut applied: Vec<PluginResourceTransactionTarget> = Vec::with_capacity(target_order.len());
            for key in &target_order {
                let target = mutated_targets[key].clone();
                applied.push(target.clone());
                if let Err(err) = self.apply_plugin_resource_transaction_target(&target)? {
                    if let Err(rollback_err) = self.rollback_plugin_resource_transaction(&prepared, &applied)? {
                        throwf!("resources.transaction apply {}/{}: {err:#}; rollback: {rollback_err:#}", target.plugin.id(), target.resource.id);
                    }
                    throwf!("resources.transaction apply {}/{}: {err:#}; changes rolled back", target.plugin.id(), target.resource.id);
                }
            }
        }
        Ok(hv::to_value(GoValue::Object(BTreeMap::from([
            ("status".to_string(), GoValue::String("completed".to_string())),
            ("operations".to_string(), GoValue::Int(prepared.len() as i64)),
            ("mutated_resources".to_string(), GoValue::Int(target_order.len() as i64)),
            ("applied".to_string(), GoValue::Bool(options.apply)),
        ]))))
    }

    /// Go `parsePluginResourceTransaction`.
    fn parse_plugin_resource_transaction(
        &self,
        call: &FunctionCall,
        cross_plugin: bool,
    ) -> HostResult<(Vec<PluginResourceTransactionOperation>, PluginResourceTransactionOptions)> {
        let api = if cross_plugin { "plugins.resources.transaction" } else { "resources.transaction" };
        let first = call.argument(0);
        if call.arguments.is_empty() || first.is_undefined() || first.is_null() {
            throwf!("{api}: operations are required");
        }
        let raw = match json::marshal(&first.export()) {
            Ok(raw) if raw.len() <= PLUGIN_RESOURCE_TRANSACTION_MAX_JSON_BYTES => raw,
            _ => throwf!("{api}: operations exceed the JSON limit or are not serializable"),
        };
        let mut decoder = json::Decoder::new(raw.as_slice());
        decoder.disallow_unknown_fields();
        let mut operations: json::GoSlice<PluginResourceTransactionOperation> = json::GoSlice::nil();
        if let Err(err) = decoder.decode(&mut operations) {
            throwf!("{api}: {err}");
        }
        let operations = operations.into_vec();
        if operations.is_empty() || operations.len() > PLUGIN_RESOURCE_TRANSACTION_MAX_OPERATIONS {
            throwf!("{api}: operation count must be between 1 and {PLUGIN_RESOURCE_TRANSACTION_MAX_OPERATIONS}");
        }
        let mut options = PluginResourceTransactionOptions::default();
        let second = call.argument(1);
        if call.arguments.len() > 1 && !second.is_undefined() && !second.is_null() {
            let Ok(raw) = json::marshal(&second.export()) else { throwf!("{api}: options are not serializable") };
            let mut decoder = json::Decoder::new(raw.as_slice());
            decoder.disallow_unknown_fields();
            if let Err(err) = decoder.decode(&mut options) {
                throwf!("{api} options: {err}");
            }
        }
        Ok((operations, options))
    }

    /// Go `requirePluginResourceTransactionMethod`.
    fn require_plugin_resource_transaction_method(&self, cross_plugin: bool, plugin: &LoadedPlugin, resource: &PluginResource, method: &str) -> HostResult<()> {
        if cross_plugin {
            self.require_plugin_resource_access(plugin.id(), &resource.id, method, "plugins.resources.transaction")?;
            if !plugin_resource_allows(resource, method) {
                throwf!("plugins.resources.transaction: resource {}/{} does not allow {method}", plugin.id(), resource.id);
            }
            return Ok(());
        }
        if !plugin_resource_control_allows(resource, method) {
            throwf!("resources.transaction: resource {} does not allow {method}", resource.id);
        }
        Ok(())
    }

    /// Go `applyPluginResourceTransactionTarget`: the target's runtime
    /// update (another plugin's under a synchronous call, whose refusal is
    /// thrown as in Go).
    fn apply_plugin_resource_transaction_target(&self, target: &PluginResourceTransactionTarget) -> HostResult<Result<()>> {
        if target.plugin.id() == self.plugin().id() {
            return Ok(self.apply_target_plugin_resource_runtime_update(&target.plugin, &target.resource));
        }
        let _release = pending::begin_synchronous_plugin_call(self, target.plugin.id(), &format!("resource transaction {}", target.resource.id))?;
        Ok(self.apply_target_plugin_resource_runtime_update(&target.plugin, &target.resource))
    }

    /// Go `rollbackPluginResourceTransaction`: the mutated records written
    /// back newest first, then the applied targets applied again in reverse.
    fn rollback_plugin_resource_transaction(
        &self,
        operations: &[PreparedPluginResourceTransactionOperation],
        applied: &[PluginResourceTransactionTarget],
    ) -> HostResult<Result<()>> {
        let Some(db) = self.db() else { return Ok(Err(anyhow!("{}", crate::plugin_control_runtime::GO_NIL_DEREFERENCE))) };
        let tx = match db.begin() {
            Ok(tx) => tx,
            Err(err) => return Ok(Err(err)),
        };
        let transaction = self.resource_mutation_transaction();
        let mut mutated_targets: BTreeMap<String, PluginResourceTransactionTarget> = BTreeMap::new();
        for item in operations.iter().rev().filter(|item| item.mutated) {
            if let Err(err) = self.ensure_plugin_resource_mutation_allowed(&tx, &item.plugin, &item.resource) {
                return Ok(Err(err));
            }
            match &item.before {
                None => {
                    if let Err(err) = veer_store::delete_plugin_record(&tx, item.plugin.id(), &item.resource.id, &item.key) {
                        if !veer_store::is_no_rows(&err) {
                            return Ok(Err(err));
                        }
                    }
                }
                Some(before) => {
                    let stored =
                        pending::encrypt_plugin_record_data(self, item.plugin.id(), &item.resource, &item.key, &before.data_json, "resources.transaction rollback")?;
                    if let Err(err) = upsert_plugin_control_record(
                        &tx,
                        item.plugin.id(),
                        &item.resource.id,
                        &item.key,
                        &stored,
                        before.enabled,
                        plugin_resource_max_records(&item.resource),
                        &transaction,
                        &plugin_resource_limits_for_rollback(),
                    ) {
                        return Ok(Err(err));
                    }
                }
            }
            mutated_targets.insert(target_key(&item.plugin, &item.resource), PluginResourceTransactionTarget { plugin: item.plugin.clone(), resource: item.resource.clone() });
        }
        for target in mutated_targets.values() {
            if let Err(err) = pending::mark_plugin_resource_mutation(&tx, &target.plugin, &target.resource) {
                return Ok(Err(err));
            }
        }
        if let Err(err) = tx.commit() {
            return Ok(Err(err));
        }
        let runtime = self.runtime();
        let own = self.plugin();
        for item in operations.iter().filter(|item| item.mutated) {
            pending::publish_plugin_resource_changed(runtime.as_deref(), own.id(), &item.plugin, &item.resource, "rollback", &item.key);
        }
        let mut rollback_errors: Vec<String> = Vec::new();
        for target in applied.iter().rev() {
            if let Err(err) = self.apply_plugin_resource_transaction_target(target)? {
                rollback_errors.push(format!("{}/{}: {err:#}", target.plugin.id(), target.resource.id));
            }
        }
        if !rollback_errors.is_empty() {
            return Ok(Err(anyhow!("runtime rollback failed: {}", rollback_errors.join("; "))));
        }
        Ok(Ok(()))
    }
}

#[cfg(test)]
mod tests;
