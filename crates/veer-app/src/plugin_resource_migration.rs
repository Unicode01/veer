//! Port of internal/app/plugin_resource_migration.go: resource schema
//! migrations (`onResourceMigrate`) and the migration transaction that
//! journals every record set it rewrites (`plugin_resource_migrations`) so
//! a failed pass or package install restores the records, runtime status
//! and schema state it found.
//!
//! The journal rows are a contract with the Go daemon (a journal Go wrote
//! must roll back under Rust and the other way round): `records_json` is Go
//! `json.Marshal` of `[]store.PluginRecord` (Go field names, no tags; `null`
//! for none) and `runtime_status_json` of `*store.PluginRuntimeStatus`
//! (`null` for none).
//!
//! Every function here blocks on the store.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use anyhow::{anyhow, Result};
use veer_gocompat::go_json_struct;
use veer_gocompat::hostvalue::Value;
use veer_gocompat::json::{self, GoSlice, GoValue, RawJson};
use veer_gocompat::time::GoTime;
use veer_store::{Db, PluginRecord, PluginResourceMigration, PluginResourceSchemaState, PluginRuntimeStatus, RuleStore};

use crate::config::go_trim_space;
use crate::model::{LoadedPlugin, PluginResource, PluginResourceLimits, PluginResourceMigrationJSONResult, PluginResourceRecord};
use crate::plugin_control_runtime::pending::{plugin_path_token, plugin_record_data_json, plugin_resource_max_records};
use crate::plugin_control_runtime::{PluginControlEvent, PluginControlHost, PluginControlManager, PluginControlResourceMigrationEvent};
use crate::plugin_resource_limits::plugin_resource_limits_from_config;
use crate::plugin_resource_schema::validate_plugin_resource_data;

/// Go `pluginResourceMigrationMaxJSONBytes`.
pub const PLUGIN_RESOURCE_MIGRATION_MAX_JSON_BYTES: usize = 16 << 20;

/// Go `pluginResourceMigrationTransactionRuntime`: what package installs and
/// the reconcile pass call on the control runtime.
pub trait PluginResourceMigrationTransactionRuntime {
    fn begin_plugin_resource_migration_transaction(&self) -> Result<()>;
    fn begin_plugin_resource_migration_transaction_with_id(&self, id: &str) -> Result<()>;
    fn plugin_resource_migration_transaction_id(&self) -> String;
    fn commit_plugin_resource_migration_transaction(&self) -> Result<()>;
    fn rollback_plugin_resource_migration_transaction(&self) -> Result<()>;
}

/// Go `pluginResourceMigrationResult`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PluginResourceMigrationResult {
    pub records: Vec<PluginResourceMigrationOutputRecord>,
}

/// Go `pluginResourceMigrationOutputRecord`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PluginResourceMigrationOutputRecord {
    pub key: String,
    pub data_json: String,
    pub enabled: bool,
}

/// The key under which [`plugin_resource_migration_result_value`] carries
/// the records through a handler result (Go keeps the typed result in an
/// `any`).
const MIGRATION_RESULT_RECORDS: &str = "\u{0}resource_migration_records";

/// The handler result value of a resource migration (decoded again by
/// [`plugin_resource_migration_result_from_value`]).
pub fn plugin_resource_migration_result_value(result: &PluginResourceMigrationResult) -> GoValue {
    let records = result
        .records
        .iter()
        .map(|record| {
            GoValue::Array(vec![GoValue::String(record.key.clone()), GoValue::String(record.data_json.clone()), GoValue::Bool(record.enabled)])
        })
        .collect();
    GoValue::Object(BTreeMap::from([(MIGRATION_RESULT_RECORDS.to_string(), GoValue::Array(records))]))
}

/// Go's `result.value.(pluginResourceMigrationResult)`.
pub fn plugin_resource_migration_result_from_value(value: &GoValue) -> Option<PluginResourceMigrationResult> {
    let GoValue::Array(records) = value.get(MIGRATION_RESULT_RECORDS)? else { return None };
    let mut out = PluginResourceMigrationResult { records: Vec::with_capacity(records.len()) };
    for record in records {
        let GoValue::Array(fields) = record else { return None };
        match fields.as_slice() {
            [GoValue::String(key), GoValue::String(data_json), GoValue::Bool(enabled)] => {
                out.records.push(PluginResourceMigrationOutputRecord { key: key.clone(), data_json: data_json.clone(), enabled: *enabled })
            }
            _ => return None,
        }
    }
    Some(out)
}

/// Go `exportResourceMigrationResult`: the `{records:[{key,data,enabled?}]}`
/// an `onResourceMigrate` handler returns, strictly decoded and checked
/// against the resource.
pub fn export_resource_migration_result(value: &Value, resource: Option<&PluginResource>) -> Result<PluginResourceMigrationResult> {
    let Some(resource) = resource else { return Err(anyhow!("resource migration is missing its resource contract")) };
    if value.is_undefined() || value.is_null() {
        return Err(anyhow!("onResourceMigrate must return an object containing records"));
    }
    let raw = json::marshal(&value.export()).map_err(|err| anyhow!("resource migration result is not JSON serializable: {err}"))?;
    if raw.len() > PLUGIN_RESOURCE_MIGRATION_MAX_JSON_BYTES {
        return Err(anyhow!("resource migration result exceeds {PLUGIN_RESOURCE_MIGRATION_MAX_JSON_BYTES} bytes"));
    }
    let mut decoder = json::Decoder::new(raw.as_slice());
    decoder.disallow_unknown_fields();
    let mut result = PluginResourceMigrationJSONResult::default();
    decoder.decode(&mut result).map_err(|err| anyhow!("decode resource migration result: {err}"))?;
    if result.records.is_nil() {
        return Err(anyhow!("resource migration result must contain a records array"));
    }
    let max_records = plugin_resource_max_records(resource);
    if result.records.len() as i64 > max_records {
        return Err(anyhow!("resource migration returned more than {max_records} records"));
    }
    let mut out = PluginResourceMigrationResult { records: Vec::with_capacity(result.records.len()) };
    let mut seen: HashSet<String> = HashSet::with_capacity(result.records.len());
    for (i, item) in result.records.iter().enumerate() {
        let key = plugin_path_token(&item.key).map_err(|err| anyhow!("resource migration record {i} key: {err:#}"))?;
        if !seen.insert(key.clone()) {
            return Err(anyhow!("resource migration returned duplicate key {}", veer_gocompat::fmt::quote(&key)));
        }
        let data_json = plugin_record_data_json(item.data.as_bytes(), resource).map_err(|err| anyhow!("resource migration record {key}: {err:#}"))?;
        let enabled = item.enabled.as_deref().copied().unwrap_or(true);
        out.records.push(PluginResourceMigrationOutputRecord { key, data_json, enabled });
    }
    Ok(out)
}

// ======== the journal's JSON ========

go_json_struct! {
    /// Go `store.PluginRecord` as `encoding/json` writes it (no tags: the
    /// field names), the element of a journal's `records_json`.
    #[derive(Debug, Clone, Default, PartialEq, Eq)]
    pub struct PluginRecordJSON ["store.PluginRecord"] {
        pub id: i64 => "ID" as "int64",
        pub plugin_id: String => "PluginID",
        pub resource_id: String => "ResourceID",
        pub record_key: String => "RecordKey",
        pub data_json: String => "DataJSON",
        pub enabled: bool => "Enabled",
        pub revision: i64 => "Revision" as "int64",
        pub created_at: String => "CreatedAt",
        pub updated_at: String => "UpdatedAt",
    }
}

impl From<&PluginRecord> for PluginRecordJSON {
    fn from(record: &PluginRecord) -> Self {
        PluginRecordJSON {
            id: record.id,
            plugin_id: record.plugin_id.clone(),
            resource_id: record.resource_id.clone(),
            record_key: record.record_key.clone(),
            data_json: record.data_json.clone(),
            enabled: record.enabled,
            revision: record.revision,
            created_at: record.created_at.clone(),
            updated_at: record.updated_at.clone(),
        }
    }
}

impl From<PluginRecordJSON> for PluginRecord {
    fn from(record: PluginRecordJSON) -> Self {
        PluginRecord {
            id: record.id,
            plugin_id: record.plugin_id,
            resource_id: record.resource_id,
            record_key: record.record_key,
            data_json: record.data_json,
            enabled: record.enabled,
            revision: record.revision,
            created_at: record.created_at,
            updated_at: record.updated_at,
        }
    }
}

go_json_struct! {
    /// Go `store.PluginRuntimeStatus` as `encoding/json` writes it, a
    /// journal's `runtime_status_json`.
    #[derive(Debug, Clone, Default, PartialEq, Eq)]
    pub struct PluginRuntimeStatusJSON ["store.PluginRuntimeStatus"] {
        pub id: i64 => "ID" as "int64",
        pub plugin_id: String => "PluginID",
        pub target_type: String => "TargetType",
        pub target_id: String => "TargetID",
        pub status: String => "Status",
        pub revision: i64 => "Revision" as "int64",
        pub applied_revision: i64 => "AppliedRevision" as "int64",
        pub last_error: String => "LastError",
        pub updated_at: String => "UpdatedAt",
    }
}

impl From<&PluginRuntimeStatus> for PluginRuntimeStatusJSON {
    fn from(status: &PluginRuntimeStatus) -> Self {
        PluginRuntimeStatusJSON {
            id: status.id,
            plugin_id: status.plugin_id.clone(),
            target_type: status.target_type.clone(),
            target_id: status.target_id.clone(),
            status: status.status.clone(),
            revision: status.revision,
            applied_revision: status.applied_revision,
            last_error: status.last_error.clone(),
            updated_at: status.updated_at.clone(),
        }
    }
}

impl From<PluginRuntimeStatusJSON> for PluginRuntimeStatus {
    fn from(status: PluginRuntimeStatusJSON) -> Self {
        PluginRuntimeStatus {
            id: status.id,
            plugin_id: status.plugin_id,
            target_type: status.target_type,
            target_id: status.target_id,
            status: status.status,
            revision: status.revision,
            applied_revision: status.applied_revision,
            last_error: status.last_error,
            updated_at: status.updated_at,
        }
    }
}

/// Go `json.Marshal(records)` of a `[]store.PluginRecord` the store
/// returned (nil, `null`, when there are none).
pub fn marshal_plugin_records_json(records: &[PluginRecord]) -> Result<String> {
    let records: GoSlice<PluginRecordJSON> = GoSlice::appended(records.iter().map(PluginRecordJSON::from).collect());
    let data = json::marshal(&records).map_err(|err| anyhow!("{err}"))?;
    Ok(String::from_utf8(data).expect("encoding/json output is UTF-8"))
}

/// Go `json.Unmarshal(data, &[]store.PluginRecord)`.
pub fn unmarshal_plugin_records_json(data: &str) -> Result<Vec<PluginRecord>> {
    let mut records: GoSlice<PluginRecordJSON> = GoSlice::nil();
    json::unmarshal(data.as_bytes(), &mut records).map_err(|err| anyhow!("{err}"))?;
    Ok(records.into_vec().into_iter().map(PluginRecord::from).collect())
}

/// Go `json.Marshal(status)` of a `*store.PluginRuntimeStatus`.
pub fn marshal_plugin_runtime_status_json(status: Option<&PluginRuntimeStatus>) -> Result<String> {
    let status: Option<Box<PluginRuntimeStatusJSON>> = status.map(|status| Box::new(PluginRuntimeStatusJSON::from(status)));
    let data = json::marshal(&status).map_err(|err| anyhow!("{err}"))?;
    Ok(String::from_utf8(data).expect("encoding/json output is UTF-8"))
}

/// Go `json.Unmarshal(data, &*store.PluginRuntimeStatus)`.
pub fn unmarshal_plugin_runtime_status_json(data: &str) -> Result<Option<PluginRuntimeStatus>> {
    let mut status: Option<Box<PluginRuntimeStatusJSON>> = None;
    json::unmarshal(data.as_bytes(), &mut status).map_err(|err| anyhow!("{err}"))?;
    Ok(status.map(|status| PluginRuntimeStatus::from(*status)))
}

// ======== the manager's transaction ========

impl PluginControlManager {
    /// Go `BeginPluginResourceMigrationTransaction`: a fresh deferred
    /// transaction (package installs).
    pub fn begin_plugin_resource_migration_transaction(&self) -> Result<()> {
        if self.db.is_none() {
            return Ok(());
        }
        let id = crate::plugin_control_runtime::pending::new_plugin_package_id()?;
        self.begin_plugin_resource_migration_transaction_with_id(&id)
    }

    /// Go `BeginPluginResourceMigrationTransactionWithID`.
    pub fn begin_plugin_resource_migration_transaction_with_id(&self, id: &str) -> Result<()> {
        if self.db.is_none() {
            return Ok(());
        }
        let id = go_trim_space(&veer_gocompat::strings::to_lower(id)).to_string();
        crate::plugin_control_events::pending::validate_plugin_package_id(&id)
            .map_err(|err| anyhow!("invalid plugin resource migration transaction id: {err:#}"))?;
        let mut st = self.migration_mu.lock();
        if !st.transaction.is_empty() {
            return Err(anyhow!("plugin resource migration transaction {} is already active", st.transaction));
        }
        st.transaction = id;
        st.deferred = true;
        Ok(())
    }

    /// Go `PluginResourceMigrationTransactionID`.
    pub fn plugin_resource_migration_transaction_id(&self) -> String {
        self.current_plugin_resource_migration_transaction()
    }

    /// Go `beginImplicitPluginResourceMigrationTransaction`: the id, and
    /// whether this call started it (a reconcile pass outside a package
    /// install).
    pub fn begin_implicit_plugin_resource_migration_transaction(&self) -> Result<(String, bool)> {
        if self.db.is_none() {
            return Ok((String::new(), false));
        }
        let mut st = self.migration_mu.lock();
        if !st.transaction.is_empty() {
            return Ok((st.transaction.clone(), false));
        }
        let id = crate::plugin_control_runtime::pending::new_plugin_package_id()?;
        st.transaction = id.clone();
        st.deferred = false;
        Ok((id, true))
    }

    /// Go `currentPluginResourceMigrationTransaction`.
    pub fn current_plugin_resource_migration_transaction(&self) -> String {
        self.migration_mu.lock().transaction.clone()
    }

    /// Go `pluginControlManager.preparePluginResourceMutation`: a write by a
    /// handler inside the migration transaction journals the resource's
    /// current records first (once per transaction).
    pub fn prepare_plugin_resource_mutation(&self, transaction_id: &str, plugin: &LoadedPlugin, resource: &PluginResource) -> Result<()> {
        let Some(db) = self.db.as_ref() else { return Err(anyhow!("plugin resource store is unavailable")) };
        if transaction_id.is_empty() {
            return veer_store::ensure_plugin_resource_mutation_allowed(db, plugin.id(), &resource.id);
        }
        if self.current_plugin_resource_migration_transaction() != transaction_id {
            return Err(anyhow!("plugin resource migration transaction is no longer active"));
        }
        let state = veer_store::plugin_resource_schema_state_or_nil(db, plugin.id(), &resource.id)?;
        if let Some(state) = &state {
            if state.status != "active" || !state.transaction_id.is_empty() {
                return veer_store::ensure_plugin_resource_mutation_allowed_for_transaction(db, plugin.id(), &resource.id, transaction_id);
            }
        }
        let records = veer_store::get_plugin_records(db, plugin.id(), &resource.id)?;
        let mut journal_resource = resource.clone();
        if let Some(state) = &state {
            journal_resource.schema_version = state.schema_version;
            journal_resource.schema_digest = state.schema_digest.clone();
        }
        let output = PluginResourceMigrationResult { records: plugin_resource_migration_output_from_stored(&records) };
        stage_plugin_resource_migration(
            db,
            transaction_id,
            plugin,
            &journal_resource,
            state.as_ref(),
            &records,
            &output,
            Some(&plugin_resource_limits_from_config(self.cfg.as_deref())),
        )
    }

    /// Go `CommitPluginResourceMigrationTransaction`.
    pub fn commit_plugin_resource_migration_transaction(&self) -> Result<()> {
        let Some(db) = self.db.as_ref() else { return Ok(()) };
        let id = self.current_plugin_resource_migration_transaction();
        if id.is_empty() {
            return Ok(());
        }
        commit_plugin_resource_migration_transaction(db, &id)?;
        self.clear_plugin_resource_migration_transaction(&id);
        Ok(())
    }

    /// Go `RollbackPluginResourceMigrationTransaction`.
    pub fn rollback_plugin_resource_migration_transaction(&self) -> Result<()> {
        let Some(db) = self.db.as_ref() else { return Ok(()) };
        let id = self.current_plugin_resource_migration_transaction();
        if id.is_empty() {
            return Ok(());
        }
        rollback_plugin_resource_migration_transaction(db, &id)?;
        self.clear_plugin_resource_migration_transaction(&id);
        Ok(())
    }

    /// Go `clearPluginResourceMigrationTransaction`.
    fn clear_plugin_resource_migration_transaction(&self, id: &str) {
        let mut st = self.migration_mu.lock();
        if st.transaction == id {
            st.transaction.clear();
            st.deferred = false;
        }
    }

    /// Go `ensurePluginResourceSchemas`: every resource's schema migrated
    /// inside the current transaction.
    pub fn ensure_plugin_resource_schemas(&self, plugin: &LoadedPlugin) -> Result<()> {
        if self.db.is_none() {
            return Ok(());
        }
        let transaction_id = self.current_plugin_resource_migration_transaction();
        if transaction_id.is_empty() {
            return Err(anyhow!("plugin resource schema reconciliation has no transaction"));
        }
        for resource in plugin.resources.iter() {
            self.ensure_plugin_resource_schema(plugin, resource, &transaction_id)
                .map_err(|err| anyhow!("resource {} schema migration: {err:#}", resource.id))?;
        }
        Ok(())
    }

    /// Go `ensurePluginResourceSchema`: nothing when the stored schema state
    /// matches; otherwise the records go through `onResourceMigrate` (or are
    /// kept when they validate and the handler is missing) and are staged
    /// with the new schema state as pending in the transaction.
    pub fn ensure_plugin_resource_schema(&self, plugin: &LoadedPlugin, resource: &PluginResource, transaction_id: &str) -> Result<()> {
        let Some(db) = self.db.as_ref() else { return Ok(()) };
        let state = veer_store::plugin_resource_schema_state_or_nil(db, plugin.id(), &resource.id)?;
        if let Some(state) = &state {
            if state.status != "active" || !state.transaction_id.is_empty() {
                if state.status == "pending"
                    && state.transaction_id == transaction_id
                    && state.schema_version == resource.schema_version
                    && state.schema_digest == resource.schema_digest
                {
                    return Ok(());
                }
                return Err(anyhow!("another migration {} is pending", state.transaction_id));
            }
            if state.schema_version == resource.schema_version {
                if state.schema_digest != resource.schema_digest {
                    return Err(anyhow!("schema changed without increasing schema_version {}", resource.schema_version));
                }
                return Ok(());
            }
        }

        let stored_records = veer_store::get_plugin_records(db, plugin.id(), &resource.id)?;
        let records = if resource.secret_fields.is_empty() {
            stored_records.clone()
        } else {
            let secrets = self.require_plugin_secret_store()?;
            pending::decrypt_records(&secrets, &stored_records, resource)?
        };
        let max_records = plugin_resource_max_records(resource);
        if records.len() as i64 > max_records {
            return Err(anyhow!("stored record count {} exceeds resource limit {max_records}", records.len()));
        }
        let (from_version, from_digest) = match &state {
            Some(state) => (state.schema_version, state.schema_digest.clone()),
            None => (0, String::new()),
        };
        let mut input: Vec<PluginResourceRecord> = Vec::with_capacity(records.len());
        let mut validation_err: Option<anyhow::Error> = None;
        for record in &records {
            input.push(PluginResourceRecord {
                key: record.record_key.clone(),
                data: RawJson::new(record.data_json.clone()),
                enabled: record.enabled,
                revision: record.revision,
                updated_at: record.updated_at.clone(),
            });
            if validation_err.is_none() {
                validation_err = validate_plugin_resource_data(resource, record.data_json.as_bytes()).err();
            }
        }
        let result = self.run_plugin_control_result(
            plugin,
            PluginControlEvent {
                resource: Some(resource.clone()),
                records: input,
                migration: Some(PluginControlResourceMigrationEvent {
                    from_version,
                    to_version: resource.schema_version,
                    from_digest,
                    to_digest: resource.schema_digest.clone(),
                }),
                ..PluginControlEvent::kind("resource_migrate")
            },
            true,
        )?;
        let output = if result.handled {
            plugin_resource_migration_result_from_value(&result.value).ok_or_else(|| anyhow!("onResourceMigrate returned an invalid result"))?
        } else if let Some(err) = validation_err {
            return Err(anyhow!("stored records do not match the new schema and onResourceMigrate is not exported: {err:#}"));
        } else {
            PluginResourceMigrationResult { records: plugin_resource_migration_output_from_stored(&records) }
        };
        let storage_output = self.plugin_resource_migration_storage_output(plugin, resource, &stored_records, &records, output)?;
        stage_plugin_resource_migration(
            db,
            transaction_id,
            plugin,
            resource,
            state.as_ref(),
            &stored_records,
            &storage_output,
            Some(&plugin_resource_limits_from_config(self.cfg.as_deref())),
        )
    }

    /// Go `pluginResourceMigrationStorageOutput`: the migration's output as
    /// it is stored, with secret fields encrypted (an unchanged record keeps
    /// its stored envelope).
    pub fn plugin_resource_migration_storage_output(
        &self,
        plugin: &LoadedPlugin,
        resource: &PluginResource,
        stored_records: &[PluginRecord],
        plaintext_records: &[PluginRecord],
        result: PluginResourceMigrationResult,
    ) -> Result<PluginResourceMigrationResult> {
        if resource.secret_fields.is_empty() {
            return Ok(result);
        }
        let secrets = self.require_plugin_secret_store()?;
        let stored_by_key: HashMap<&str, &PluginRecord> = stored_records.iter().map(|record| (record.record_key.as_str(), record)).collect();
        let plaintext_by_key: HashMap<&str, &PluginRecord> = plaintext_records.iter().map(|record| (record.record_key.as_str(), record)).collect();
        let mut out = PluginResourceMigrationResult { records: Vec::with_capacity(result.records.len()) };
        for mut item in result.records {
            if let (Some(stored), Some(plaintext)) = (stored_by_key.get(item.key.as_str()), plaintext_by_key.get(item.key.as_str())) {
                if plaintext.data_json == item.data_json && plaintext.enabled == item.enabled {
                    let (_, encrypted) = pending::decrypt_record_data(&secrets, plugin.id(), resource, &item.key, &stored.data_json)?;
                    if encrypted {
                        item.data_json = stored.data_json.clone();
                        out.records.push(item);
                        continue;
                    }
                }
            }
            item.data_json = pending::encrypt_record_data(&secrets, plugin.id(), resource, &item.key, &item.data_json)?;
            out.records.push(item);
        }
        Ok(out)
    }
}

impl PluginResourceMigrationTransactionRuntime for PluginControlManager {
    fn begin_plugin_resource_migration_transaction(&self) -> Result<()> {
        PluginControlManager::begin_plugin_resource_migration_transaction(self)
    }
    fn begin_plugin_resource_migration_transaction_with_id(&self, id: &str) -> Result<()> {
        PluginControlManager::begin_plugin_resource_migration_transaction_with_id(self, id)
    }
    fn plugin_resource_migration_transaction_id(&self) -> String {
        PluginControlManager::plugin_resource_migration_transaction_id(self)
    }
    fn commit_plugin_resource_migration_transaction(&self) -> Result<()> {
        PluginControlManager::commit_plugin_resource_migration_transaction(self)
    }
    fn rollback_plugin_resource_migration_transaction(&self) -> Result<()> {
        PluginControlManager::rollback_plugin_resource_migration_transaction(self)
    }
}

impl PluginControlHost {
    /// Go `pluginControlHost.preparePluginResourceMutation`.
    pub fn prepare_plugin_resource_mutation(&self, plugin: &LoadedPlugin, resource: &PluginResource) -> Result<()> {
        let Some(db) = self.db() else { return Err(anyhow!("plugin resource store is unavailable")) };
        let transaction = self.resource_mutation_transaction();
        if transaction.is_empty() {
            return veer_store::ensure_plugin_resource_mutation_allowed(&db, plugin.id(), &resource.id);
        }
        let Some(rt) = self.runtime() else { return Err(anyhow!("plugin control runtime is unavailable")) };
        rt.prepare_plugin_resource_mutation(&transaction, plugin, resource)
    }

    /// Go `ensurePluginResourceMutationAllowed`.
    pub fn ensure_plugin_resource_mutation_allowed(&self, db: &dyn RuleStore, plugin: &LoadedPlugin, resource: &PluginResource) -> Result<()> {
        veer_store::ensure_plugin_resource_mutation_allowed_for_transaction(db, plugin.id(), &resource.id, &self.resource_mutation_transaction())
    }
}

/// Go `pluginResourceMigrationOutputFromStored`.
pub fn plugin_resource_migration_output_from_stored(records: &[PluginRecord]) -> Vec<PluginResourceMigrationOutputRecord> {
    records
        .iter()
        .map(|record| PluginResourceMigrationOutputRecord { key: record.record_key.clone(), data_json: record.data_json.clone(), enabled: record.enabled })
        .collect()
}

/// Go `stagePluginResourceMigration`: journals the resource's previous
/// records, runtime status and schema state under the transaction, writes
/// the migrated records (when they differ) and marks the new schema state
/// pending, all in one store transaction; a concurrent change of the state
/// or records fails it.
#[allow(clippy::too_many_arguments)]
pub fn stage_plugin_resource_migration(
    db: &Db,
    transaction_id: &str,
    plugin: &LoadedPlugin,
    resource: &PluginResource,
    previous_state: Option<&PluginResourceSchemaState>,
    previous_records: &[PluginRecord],
    result: &PluginResourceMigrationResult,
    limits: Option<&PluginResourceLimits>,
) -> Result<()> {
    let limits = limits.cloned().unwrap_or_else(|| plugin_resource_limits_from_config(None));
    let backup_json = marshal_plugin_records_json(previous_records)?;
    if backup_json.len() > PLUGIN_RESOURCE_MIGRATION_MAX_JSON_BYTES {
        return Err(anyhow!("resource migration backup exceeds {PLUGIN_RESOURCE_MIGRATION_MAX_JSON_BYTES} bytes"));
    }
    let tx = db.begin()?;
    let current_state = veer_store::plugin_resource_schema_state_or_nil(&tx, plugin.id(), &resource.id)?;
    if !equal_plugin_resource_schema_state(previous_state, current_state.as_ref()) {
        return Err(anyhow!("resource schema state changed while migration was prepared"));
    }
    let current_records = veer_store::get_plugin_records(&tx, plugin.id(), &resource.id)?;
    if !equal_stored_plugin_records(previous_records, &current_records) {
        return Err(anyhow!("resource records changed while migration was prepared"));
    }
    let previous_runtime_status = veer_store::plugin_runtime_status_or_nil(&tx, plugin.id(), "resource", &resource.id)?;
    let runtime_status_json = marshal_plugin_runtime_status_json(previous_runtime_status.as_ref())?;
    let mut migration = PluginResourceMigration {
        transaction_id: transaction_id.to_string(),
        plugin_id: plugin.id().to_string(),
        resource_id: resource.id.clone(),
        records_json: backup_json,
        runtime_status_json,
        ..Default::default()
    };
    if let Some(previous_state) = previous_state {
        migration.previous_schema_exists = true;
        migration.previous_schema_version = previous_state.schema_version;
        migration.previous_schema_digest = previous_state.schema_digest.clone();
    }
    veer_store::add_plugin_resource_migration(&tx, &migration)?;
    if !plugin_resource_migration_matches_stored(&result.records, previous_records) {
        replace_plugin_resource_records_for_migration(&tx, plugin.id(), &resource.id, previous_records, &result.records, &limits)?;
    }
    veer_store::upsert_plugin_resource_schema_state(
        &tx,
        PluginResourceSchemaState {
            plugin_id: plugin.id().to_string(),
            resource_id: resource.id.clone(),
            schema_version: resource.schema_version,
            schema_digest: resource.schema_digest.clone(),
            status: "pending".to_string(),
            transaction_id: transaction_id.to_string(),
            ..Default::default()
        },
    )?;
    tx.commit()
}

/// Go `replacePluginResourceRecordsForMigration`: the records rewritten,
/// keeping the id, revision and timestamps of unchanged ones (a changed
/// one gets the next revision and the time now).
pub fn replace_plugin_resource_records_for_migration(
    tx: &dyn RuleStore,
    plugin_id: &str,
    resource_id: &str,
    previous: &[PluginRecord],
    output: &[PluginResourceMigrationOutputRecord],
    limits: &PluginResourceLimits,
) -> Result<()> {
    veer_store::delete_plugin_records_for_resource(tx, plugin_id, resource_id)?;
    let previous_by_key: HashMap<&str, &PluginRecord> = previous.iter().map(|record| (record.record_key.as_str(), record)).collect();
    let now = GoTime::now().utc().format_rfc3339_nano();
    for item in output {
        let mut record = PluginRecord {
            plugin_id: plugin_id.to_string(),
            resource_id: resource_id.to_string(),
            record_key: item.key.clone(),
            data_json: item.data_json.clone(),
            enabled: item.enabled,
            ..Default::default()
        };
        if let Some(old) = previous_by_key.get(item.key.as_str()) {
            record.id = old.id;
            record.revision = old.revision;
            record.created_at = old.created_at.clone();
            record.updated_at = old.updated_at.clone();
            if old.data_json != item.data_json || old.enabled != item.enabled {
                record.revision += 1;
                record.updated_at = now.clone();
            }
        }
        crate::plugin_storage_limits::ensure_plugin_record_storage_quota(Some(tx), plugin_id, None, &record, limits)?;
        veer_store::add_plugin_record_exact(tx, &record)?;
    }
    Ok(())
}

/// Go `commitPluginResourceMigrationTransaction`: the transaction's pending
/// schema states become active and its journal is dropped.
pub fn commit_plugin_resource_migration_transaction(db: &Db, transaction_id: &str) -> Result<()> {
    if transaction_id.is_empty() {
        return Ok(());
    }
    let tx = db.begin()?;
    let migrations = veer_store::get_plugin_resource_migrations(&tx, transaction_id)?;
    for migration in &migrations {
        let state = veer_store::plugin_resource_schema_state_or_nil(&tx, &migration.plugin_id, &migration.resource_id)?;
        let Some(mut state) = state.filter(|state| state.status == "pending" && state.transaction_id == transaction_id) else {
            return Err(anyhow!("pending schema state is missing for {}/{}", migration.plugin_id, migration.resource_id));
        };
        state.status = "active".to_string();
        state.transaction_id.clear();
        veer_store::upsert_plugin_resource_schema_state(&tx, state)?;
    }
    veer_store::delete_plugin_resource_migrations(&tx, transaction_id)?;
    tx.commit()
}

/// Go `rollbackPluginResourceMigrationTransaction`: newest journal entry
/// first, the records, runtime status and schema state each entry saved are
/// put back, then the journal is dropped.
pub fn rollback_plugin_resource_migration_transaction(db: &Db, transaction_id: &str) -> Result<()> {
    if transaction_id.is_empty() {
        return Ok(());
    }
    let tx = db.begin()?;
    let mut migrations = veer_store::get_plugin_resource_migrations(&tx, transaction_id)?;
    migrations.sort_by(|a, b| b.id.cmp(&a.id));
    for migration in &migrations {
        let scope = format!("{}/{}", migration.plugin_id, migration.resource_id);
        let state = veer_store::plugin_resource_schema_state_or_nil(&tx, &migration.plugin_id, &migration.resource_id)?;
        if !state.is_some_and(|state| state.status == "pending" && state.transaction_id == transaction_id) {
            return Err(anyhow!("pending schema state is missing for {scope}"));
        }
        let records = unmarshal_plugin_records_json(&migration.records_json).map_err(|err| anyhow!("decode migration backup for {scope}: {err:#}"))?;
        veer_store::delete_plugin_records_for_resource(&tx, &migration.plugin_id, &migration.resource_id)?;
        for record in &records {
            if record.plugin_id != migration.plugin_id || record.resource_id != migration.resource_id {
                return Err(anyhow!("migration backup identity mismatch for {scope}"));
            }
            veer_store::add_plugin_record_exact(&tx, record)?;
        }
        if !migration.runtime_status_json.is_empty() {
            let runtime_status =
                unmarshal_plugin_runtime_status_json(&migration.runtime_status_json).map_err(|err| anyhow!("decode runtime status backup for {scope}: {err:#}"))?;
            match runtime_status {
                None => veer_store::delete_plugin_runtime_status_if_exists(&tx, &migration.plugin_id, "resource", &migration.resource_id)?,
                Some(runtime_status) => {
                    if runtime_status.plugin_id != migration.plugin_id || runtime_status.target_type != "resource" || runtime_status.target_id != migration.resource_id {
                        return Err(anyhow!("runtime status backup identity mismatch for {scope}"));
                    }
                    veer_store::restore_plugin_runtime_status(&tx, Some(&runtime_status))?;
                }
            }
        }
        if migration.previous_schema_exists {
            veer_store::upsert_plugin_resource_schema_state(
                &tx,
                PluginResourceSchemaState {
                    plugin_id: migration.plugin_id.clone(),
                    resource_id: migration.resource_id.clone(),
                    schema_version: migration.previous_schema_version,
                    schema_digest: migration.previous_schema_digest.clone(),
                    status: "active".to_string(),
                    ..Default::default()
                },
            )?;
        } else {
            veer_store::delete_plugin_resource_schema_state(&tx, &migration.plugin_id, &migration.resource_id)?;
        }
    }
    veer_store::delete_plugin_resource_migrations(&tx, transaction_id)?;
    tx.commit()
}

/// Go `recoverPendingPluginResourceMigrations`: at start every journaled
/// transaction (a pass or install the previous daemon did not finish) is
/// rolled back, by id.
pub fn recover_pending_plugin_resource_migrations(db: &Db) -> Result<()> {
    let migrations = veer_store::get_plugin_resource_migrations(db, "")?;
    let mut transactions: BTreeSet<String> = BTreeSet::new();
    for migration in &migrations {
        if go_trim_space(&migration.transaction_id).is_empty() {
            return Err(anyhow!("plugin resource migration has an empty transaction id"));
        }
        transactions.insert(migration.transaction_id.clone());
    }
    for id in transactions {
        rollback_plugin_resource_migration_transaction(db, &id).map_err(|err| anyhow!("recover plugin resource migration {id}: {err:#}"))?;
    }
    Ok(())
}

/// Go `equalPluginResourceSchemaState`.
pub fn equal_plugin_resource_schema_state(left: Option<&PluginResourceSchemaState>, right: Option<&PluginResourceSchemaState>) -> bool {
    match (left, right) {
        (None, None) => true,
        (Some(left), Some(right)) => {
            left.plugin_id == right.plugin_id
                && left.resource_id == right.resource_id
                && left.schema_version == right.schema_version
                && left.schema_digest == right.schema_digest
                && left.status == right.status
                && left.transaction_id == right.transaction_id
        }
        _ => false,
    }
}

/// Go `equalStoredPluginRecords`.
pub fn equal_stored_plugin_records(left: &[PluginRecord], right: &[PluginRecord]) -> bool {
    left == right
}

/// Go `pluginResourceMigrationMatchesStored`.
pub fn plugin_resource_migration_matches_stored(output: &[PluginResourceMigrationOutputRecord], stored: &[PluginRecord]) -> bool {
    output.len() == stored.len()
        && output
            .iter()
            .zip(stored)
            .all(|(output, stored)| output.key == stored.record_key && output.data_json == stored.data_json && output.enabled == stored.enabled)
}

/// Go `pluginResourceMigrationErrorIsPending`.
pub fn plugin_resource_migration_error_is_pending(err: &anyhow::Error) -> bool {
    veer_store::is_plugin_resource_migration_pending(err)
}

/// Items of plugin_secrets.go (3c-11) a migration of a resource with secret
/// fields needs.
pub mod pending {
    use anyhow::Result;
    use veer_store::PluginRecord;

    use crate::model::PluginResource;
    use crate::plugin_control_operations::pending::PluginSecretStore;

    /// Go `pluginSecretStore.decryptRecords` (RIIR-NEEDS(3c-11)).
    pub fn decrypt_records(secrets: &PluginSecretStore, records: &[PluginRecord], resource: &PluginResource) -> Result<Vec<PluginRecord>> {
        let _ = (secrets, records);
        todo!("RIIR-NEEDS(3c-11): decrypt_records of resource {}", resource.id)
    }

    /// Go `pluginSecretStore.decryptRecordData` (RIIR-NEEDS(3c-11)).
    pub fn decrypt_record_data(secrets: &PluginSecretStore, plugin_id: &str, resource: &PluginResource, key: &str, data_json: &str) -> Result<(String, bool)> {
        let _ = (secrets, data_json);
        todo!("RIIR-NEEDS(3c-11): decrypt_record_data of {plugin_id}/{}/{key}", resource.id)
    }

    /// Go `pluginSecretStore.encryptRecordData` (RIIR-NEEDS(3c-11)).
    pub fn encrypt_record_data(secrets: &PluginSecretStore, plugin_id: &str, resource: &PluginResource, key: &str, data_json: &str) -> Result<String> {
        let _ = (secrets, data_json);
        todo!("RIIR-NEEDS(3c-11): encrypt_record_data of {plugin_id}/{}/{key}", resource.id)
    }
}

#[cfg(test)]
pub(crate) mod test_support;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod runtime_tests;
