//! Port of internal/app/plugin_control_operations.go: resumable plugin
//! operations (`operations.*`, main VM only). Each operation is a row of
//! `plugin_operations` with compare-and-swap revisions; its input, state,
//! result and error are stored as encrypted secret envelopes (resource
//! `$operations`), so rows written by Go decrypt here and the other way
//! round. Limits: 1024 operations and 64 MiB per plugin, 256 KiB per field.
//!
//! The secret store is plugin_secrets' (the keyring next to the database
//! and the JSON envelopes).

use std::collections::BTreeMap;
use std::sync::Arc;

use anyhow::{anyhow, Result};
use veer_gocompat::hostvalue::{self as hv, FunctionCall, Value};
use veer_gocompat::json::{self, Decoder, EmptyStruct, GoValue, RawJson};
use veer_gocompat::time::GoTime;
use veer_store::{self as store, Db, PluginOperation, RuleStore};

use crate::config::go_trim_space;
use crate::model::{
    PluginOperationBeginRequest, PluginOperationCheckpointRequest, PluginOperationFailRequest, PluginOperationListRequest, PluginOperationRetryRequest,
    PluginOperationRuntimeState,
};
use crate::plugin_control_runtime::{plugin_control_decode_json, throwf, HostResult, PluginControlHost};
use crate::plugin_host_protocol::validate_plugin_host_json_value;
use crate::plugin_manifest::pending::{plugin_token_matches, PLUGIN_TOKEN_PATTERN};
use crate::plugin_resource_limits::plugin_resource_limits_from_config;
use crate::plugin_storage_limits::ensure_plugin_database_storage_quota;

pub use crate::plugin_secrets::PluginSecretStore;

pub const PLUGIN_OPERATION_MAX_RECORDS_PER_PLUGIN: i64 = 1024;
pub const PLUGIN_OPERATION_MAX_FIELD_BYTES: i64 = 256 << 10;
pub const PLUGIN_OPERATION_MAX_ENVELOPE_BYTES: i64 = ((PLUGIN_OPERATION_MAX_FIELD_BYTES + 16 + 2) / 3 * 4) + 1024;
pub const PLUGIN_OPERATION_MAX_PLUGIN_BYTES: i64 = 64 << 20;
pub const PLUGIN_OPERATION_DEFAULT_LIST_LIMIT: i64 = 100;
pub const PLUGIN_OPERATION_MAX_LIST_LIMIT: i64 = 500;
pub const PLUGIN_OPERATION_MAX_RETRY_DELAY_MS: i64 = 7 * 24 * 60 * 60 * 1000;
pub const PLUGIN_OPERATION_SECRET_RESOURCE_ID: &str = "$operations";

/// Go `pluginOperationTerminal`.
pub fn plugin_operation_terminal(status: &str) -> bool {
    matches!(status, "completed" | "failed" | "cancelled")
}

/// Go `pluginOperationStatus`.
pub fn plugin_operation_status(status: &str) -> bool {
    matches!(status, "pending" | "running" | "retry_wait" | "completed" | "failed" | "cancelled")
}

/// Go `pluginOperationResumable`.
pub fn plugin_operation_resumable(item: &PluginOperation, now_unix_ms: i64) -> bool {
    match item.status.as_str() {
        "pending" | "running" => true,
        "retry_wait" => item.next_attempt_unix_ms <= now_unix_ms,
        _ => false,
    }
}

fn now_unix_ms() -> i64 {
    GoTime::now().unix_milli()
}

fn present(call: &FunctionCall, index: usize) -> Option<Value> {
    let value = call.arguments.get(index)?;
    if value.is_undefined() || value.is_null() {
        None
    } else {
        Some(value.clone())
    }
}

/// The checks of every operation method, the store and its read lock
/// (Go `requireOperationAPI` then `lockPluginOperationStore`).
struct OperationContext {
    db: Db,
    secrets: Arc<PluginSecretStore>,
    plugin_id: String,
}

impl PluginControlHost {
    /// Go `requireOperationAPI`, then the secret store whose operation
    /// lock the caller holds shared.
    fn operation_context(&self, api: &str) -> HostResult<OperationContext> {
        self.require_permission("operation")?;
        if self.worker_vm {
            throwf!("{api} is only available in the plugin main VM");
        }
        let Some(db) = self.db() else { throwf!("{api}: plugin operation store is unavailable") };
        let secrets = self.plugin_secret_store(api)?;
        Ok(OperationContext { db, secrets, plugin_id: self.plugin().id().to_string() })
    }

    /// Go `operationBegin`.
    pub fn operation_begin(&self, call: &FunctionCall) -> HostResult<Value> {
        const API: &str = "operations.begin";
        let ctx = self.operation_context(API)?;
        let _lock = ctx.secrets.operation_mu.read();
        let mut request = PluginOperationBeginRequest::default();
        self.required_operation_request(call, 0, &mut request, API)?;
        request.key = normalize_operation_token(&request.key, "key", API)?;
        request.kind = normalize_operation_token(&request.kind, "kind", API)?;
        let input = normalize_operation_json(request.input.as_bytes(), &format!("{API} input"))?;
        let state = normalize_operation_json(request.state.as_bytes(), &format!("{API} state"))?;

        let existing = match store::plugin_operation_by_key(&ctx.db, &ctx.plugin_id, &request.key) {
            Ok(existing) => existing,
            Err(err) => throwf!("{API}: {err:#}"),
        };
        if let Some(existing) = existing {
            let plain = decrypt_plugin_operation(&ctx, existing.clone(), API)?;
            if !request.restart || !plugin_operation_terminal(&plain.status) {
                if plain.kind != request.kind || plain.input_json.as_bytes() != input.as_slice() {
                    throwf!("{API}: operation key {} already belongs to a different request", request.key);
                }
                return Ok(hv::to_value(plugin_operation_for_script(&plain)));
            }
            let mut restarted = existing.clone();
            restarted.kind = request.kind.clone();
            restarted.input_json = encrypt_plugin_operation_json(&ctx, &restarted.operation_id, "input", &input, API)?;
            restarted.state_json = encrypt_plugin_operation_json(&ctx, &restarted.operation_id, "state", &state, API)?;
            restarted.result_json = encrypt_plugin_operation_json(&ctx, &restarted.operation_id, "result", b"null", API)?;
            restarted.error_json = encrypt_plugin_operation_json(&ctx, &restarted.operation_id, "error", b"null", API)?;
            self.require_plugin_operation_replacement(&ctx, &existing, &restarted, API)?;
            if let Err(err) = store::restart_plugin_operation(&ctx.db, &restarted, existing.revision) {
                throwf!("{API}: restart: {err:#}");
            }
            return Ok(hv::to_value(required_plugin_operation(&ctx, &restarted.operation_id, API)?));
        }

        let count = match store::count_plugin_operations(&ctx.db, &ctx.plugin_id) {
            Ok(count) => count,
            Err(err) => throwf!("{API}: count operations: {err:#}"),
        };
        if count >= PLUGIN_OPERATION_MAX_RECORDS_PER_PLUGIN {
            throwf!("{API}: operation count exceeds {PLUGIN_OPERATION_MAX_RECORDS_PER_PLUGIN}");
        }
        let operation_id = match crate::plugin_control_runtime::pending::new_plugin_package_id() {
            Ok(id) => id,
            Err(err) => throwf!("{API}: generate id: {err:#}"),
        };
        let item = PluginOperation {
            operation_id: operation_id.clone(),
            plugin_id: ctx.plugin_id.clone(),
            operation_key: request.key.clone(),
            kind: request.kind.clone(),
            status: "pending".to_string(),
            input_json: encrypt_plugin_operation_json(&ctx, &operation_id, "input", &input, API)?,
            state_json: encrypt_plugin_operation_json(&ctx, &operation_id, "state", &state, API)?,
            result_json: encrypt_plugin_operation_json(&ctx, &operation_id, "result", b"null", API)?,
            error_json: encrypt_plugin_operation_json(&ctx, &operation_id, "error", b"null", API)?,
            ..Default::default()
        };
        self.require_plugin_operation_storage(&ctx, &item, API)?;
        if let Err(err) = store::add_plugin_operation(&ctx.db, &item) {
            throwf!("{API}: {err:#}");
        }
        Ok(hv::to_value(required_plugin_operation(&ctx, &operation_id, API)?))
    }

    /// Go `operationGet`.
    pub fn operation_get(&self, call: &FunctionCall) -> HostResult<Value> {
        const API: &str = "operations.get";
        let ctx = self.operation_context(API)?;
        let _lock = ctx.secrets.operation_mu.read();
        let operation_id = required_operation_id(call, 0, API)?;
        match store::plugin_operation_by_id(&ctx.db, &ctx.plugin_id, &operation_id) {
            Err(err) => throwf!("{API}: {err:#}"),
            Ok(None) => Ok(Value::Null),
            Ok(Some(item)) => Ok(hv::to_value(plugin_operation_for_script(&decrypt_plugin_operation(&ctx, item, API)?))),
        }
    }

    /// Go `operationGetByKey`.
    pub fn operation_get_by_key(&self, call: &FunctionCall) -> HostResult<Value> {
        const API: &str = "operations.getByKey";
        let ctx = self.operation_context(API)?;
        let _lock = ctx.secrets.operation_mu.read();
        let key = normalize_operation_token(&required_operation_string(call, 0, "operation key", API)?, "key", API)?;
        match store::plugin_operation_by_key(&ctx.db, &ctx.plugin_id, &key) {
            Err(err) => throwf!("{API}: {err:#}"),
            Ok(None) => Ok(Value::Null),
            Ok(Some(item)) => Ok(hv::to_value(plugin_operation_for_script(&decrypt_plugin_operation(&ctx, item, API)?))),
        }
    }

    /// Go `operationList`.
    pub fn operation_list(&self, call: &FunctionCall) -> HostResult<Value> {
        const API: &str = "operations.list";
        let ctx = self.operation_context(API)?;
        let _lock = ctx.secrets.operation_mu.read();
        let mut request = PluginOperationListRequest::default();
        if let Some(value) = present(call, 0) {
            self.export_json_value(&value, &mut request, API)?;
        }
        if !go_trim_space(&request.kind).is_empty() {
            request.kind = normalize_operation_token(&request.kind, "kind", API)?;
        }
        request.status = go_trim_space(&veer_gocompat::strings::to_lower(&request.status)).to_string();
        if !request.status.is_empty() && !plugin_operation_status(&request.status) {
            throwf!("{API}: invalid status {}", veer_gocompat::fmt::quote(&request.status));
        }
        if request.resumable && !request.status.is_empty() {
            throwf!("{API}: status and resumable cannot be combined");
        }
        if request.limit == 0 {
            request.limit = PLUGIN_OPERATION_DEFAULT_LIST_LIMIT;
        }
        if request.limit < 1 || request.limit > PLUGIN_OPERATION_MAX_LIST_LIMIT {
            throwf!("{API}: limit must be between 1 and {PLUGIN_OPERATION_MAX_LIST_LIMIT}");
        }
        let query_limit = if request.resumable { PLUGIN_OPERATION_MAX_RECORDS_PER_PLUGIN } else { request.limit };
        let items = match store::get_plugin_operations(&ctx.db, &ctx.plugin_id, &request.kind, &request.status, query_limit) {
            Ok(items) => items,
            Err(err) => throwf!("{API}: {err:#}"),
        };
        let now = now_unix_ms();
        let mut out: Vec<GoValue> = Vec::with_capacity(items.len());
        for item in items {
            let plain = decrypt_plugin_operation(&ctx, item, API)?;
            if request.resumable && !plugin_operation_resumable(&plain, now) {
                continue;
            }
            out.push(plugin_operation_for_script(&plain));
            if out.len() as i64 >= request.limit {
                break;
            }
        }
        Ok(hv::to_value(GoValue::Array(out)))
    }

    /// Go `operationClaim`.
    pub fn operation_claim(&self, call: &FunctionCall) -> HostResult<Value> {
        const API: &str = "operations.claim";
        let ctx = self.operation_context(API)?;
        let _lock = ctx.secrets.operation_mu.read();
        let operation_id = required_operation_id(call, 0, API)?;
        let expected_revision = required_operation_revision(call, 1, API)?;
        let error_json = encrypt_plugin_operation_json(&ctx, &operation_id, "error", b"null", API)?;
        if let Err(err) = store::claim_plugin_operation(&ctx.db, &ctx.plugin_id, &operation_id, &error_json, expected_revision, now_unix_ms()) {
            throwf!("{API}: operation is stale, terminal, or not due: {err:#}");
        }
        Ok(hv::to_value(required_plugin_operation(&ctx, &operation_id, API)?))
    }

    /// Go `operationCheckpoint`.
    pub fn operation_checkpoint(&self, call: &FunctionCall) -> HostResult<Value> {
        const API: &str = "operations.checkpoint";
        let ctx = self.operation_context(API)?;
        let _lock = ctx.secrets.operation_mu.read();
        let operation_id = required_operation_id(call, 0, API)?;
        let expected_revision = required_operation_revision(call, 1, API)?;
        let mut request = PluginOperationCheckpointRequest::default();
        self.required_operation_request(call, 2, &mut request, API)?;
        let state = normalize_operation_json(request.state.as_bytes(), &format!("{API} state"))?;
        let item = PluginOperation {
            plugin_id: ctx.plugin_id.clone(),
            operation_id: operation_id.clone(),
            phase: normalize_operation_phase(&request.phase, API)?,
            state_json: encrypt_plugin_operation_json(&ctx, &operation_id, "state", &state, API)?,
            ..Default::default()
        };
        let current = required_plugin_operation_record(&ctx, &operation_id, API)?;
        let mut candidate = current.clone();
        candidate.phase = item.phase.clone();
        candidate.state_json = item.state_json.clone();
        self.require_plugin_operation_replacement(&ctx, &current, &candidate, API)?;
        if let Err(err) = store::checkpoint_plugin_operation(&ctx.db, &item, expected_revision) {
            throwf!("{API}: operation is stale or not running: {err:#}");
        }
        Ok(hv::to_value(required_plugin_operation(&ctx, &operation_id, API)?))
    }

    /// Go `operationComplete`.
    pub fn operation_complete(&self, call: &FunctionCall) -> HostResult<Value> {
        const API: &str = "operations.complete";
        let ctx = self.operation_context(API)?;
        let _lock = ctx.secrets.operation_mu.read();
        let operation_id = required_operation_id(call, 0, API)?;
        let expected_revision = required_operation_revision(call, 1, API)?;
        let mut result = b"null".to_vec();
        if call.arguments.len() > 2 && !call.arguments[2].is_undefined() {
            result = normalize_operation_value(&call.arguments[2], &format!("{API} result"))?;
        }
        let current = required_plugin_operation_record(&ctx, &operation_id, API)?;
        let item = PluginOperation {
            plugin_id: ctx.plugin_id.clone(),
            operation_id: operation_id.clone(),
            status: "completed".to_string(),
            phase: current.phase.clone(),
            state_json: current.state_json.clone(),
            result_json: encrypt_plugin_operation_json(&ctx, &operation_id, "result", &result, API)?,
            error_json: encrypt_plugin_operation_json(&ctx, &operation_id, "error", b"null", API)?,
            ..Default::default()
        };
        let mut candidate = current.clone();
        candidate.result_json = item.result_json.clone();
        candidate.error_json = item.error_json.clone();
        self.require_plugin_operation_replacement(&ctx, &current, &candidate, API)?;
        if let Err(err) = store::transition_plugin_operation(&ctx.db, &item, expected_revision) {
            throwf!("{API}: operation is stale or not running: {err:#}");
        }
        Ok(hv::to_value(required_plugin_operation(&ctx, &operation_id, API)?))
    }

    /// Go `operationRetry`.
    pub fn operation_retry(&self, call: &FunctionCall) -> HostResult<Value> {
        const API: &str = "operations.retry";
        let ctx = self.operation_context(API)?;
        let _lock = ctx.secrets.operation_mu.read();
        let operation_id = required_operation_id(call, 0, API)?;
        let expected_revision = required_operation_revision(call, 1, API)?;
        let mut request = PluginOperationRetryRequest::default();
        self.required_operation_request(call, 2, &mut request, API)?;
        if request.delay_ms < 0 || request.delay_ms > PLUGIN_OPERATION_MAX_RETRY_DELAY_MS {
            throwf!("{API}: delay_ms must be between 0 and {PLUGIN_OPERATION_MAX_RETRY_DELAY_MS}");
        }
        self.transition_plugin_operation(&ctx, &operation_id, expected_revision, "retry_wait", &request.phase, &request.state, &request.error, request.delay_ms, API)?;
        Ok(hv::to_value(required_plugin_operation(&ctx, &operation_id, API)?))
    }

    /// Go `operationFail`.
    pub fn operation_fail(&self, call: &FunctionCall) -> HostResult<Value> {
        const API: &str = "operations.fail";
        let ctx = self.operation_context(API)?;
        let _lock = ctx.secrets.operation_mu.read();
        let operation_id = required_operation_id(call, 0, API)?;
        let expected_revision = required_operation_revision(call, 1, API)?;
        let mut request = PluginOperationFailRequest::default();
        self.required_operation_request(call, 2, &mut request, API)?;
        self.transition_plugin_operation(&ctx, &operation_id, expected_revision, "failed", &request.phase, &request.state, &request.error, 0, API)?;
        Ok(hv::to_value(required_plugin_operation(&ctx, &operation_id, API)?))
    }

    /// Go `operationCancel`.
    pub fn operation_cancel(&self, call: &FunctionCall) -> HostResult<Value> {
        const API: &str = "operations.cancel";
        let ctx = self.operation_context(API)?;
        let _lock = ctx.secrets.operation_mu.read();
        let operation_id = required_operation_id(call, 0, API)?;
        let expected_revision = required_operation_revision(call, 1, API)?;
        let mut request = PluginOperationFailRequest::default();
        if let Some(value) = present(call, 2) {
            self.export_json_value(&value, &mut request, API)?;
        }
        self.transition_plugin_operation(&ctx, &operation_id, expected_revision, "cancelled", &request.phase, &request.state, &request.error, 0, API)?;
        Ok(hv::to_value(required_plugin_operation(&ctx, &operation_id, API)?))
    }

    /// Go `operationRemove`.
    pub fn operation_remove(&self, call: &FunctionCall) -> HostResult<Value> {
        const API: &str = "operations.remove";
        let ctx = self.operation_context(API)?;
        let _lock = ctx.secrets.operation_mu.read();
        let operation_id = required_operation_id(call, 0, API)?;
        if let Err(err) = store::delete_plugin_operation(&ctx.db, &ctx.plugin_id, &operation_id) {
            throwf!("{API}: operation is missing or nonterminal: {err:#}");
        }
        Ok(Value::Undefined)
    }

    /// Go `operationStats`.
    pub fn operation_stats(&self, _call: &FunctionCall) -> HostResult<Value> {
        const API: &str = "operations.stats";
        let ctx = self.operation_context(API)?;
        let _lock = ctx.secrets.operation_mu.read();
        let items = match store::get_plugin_operations(&ctx.db, &ctx.plugin_id, "", "", PLUGIN_OPERATION_MAX_RECORDS_PER_PLUGIN) {
            Ok(items) => items,
            Err(err) => throwf!("{API}: {err:#}"),
        };
        let mut counts: BTreeMap<String, GoValue> = BTreeMap::new();
        for item in &items {
            let count = counts.entry(item.status.clone()).or_insert(GoValue::Int(0));
            if let GoValue::Int(n) = count {
                *n += 1;
            }
        }
        let bytes_used = match store::plugin_operation_storage_bytes(&ctx.db, &ctx.plugin_id) {
            Ok(bytes) => bytes,
            Err(err) => throwf!("{API}: {err:#}"),
        };
        Ok(hv::to_value(GoValue::Object(BTreeMap::from([
            ("total".to_string(), GoValue::Int(items.len() as i64)),
            ("by_status".to_string(), GoValue::Object(counts)),
            ("bytes".to_string(), GoValue::Int(bytes_used)),
            ("record_limit".to_string(), GoValue::Int(PLUGIN_OPERATION_MAX_RECORDS_PER_PLUGIN)),
            ("byte_limit".to_string(), GoValue::Int(PLUGIN_OPERATION_MAX_PLUGIN_BYTES)),
        ]))))
    }

    /// Go `transitionPluginOperation`.
    #[allow(clippy::too_many_arguments)]
    fn transition_plugin_operation(
        &self,
        ctx: &OperationContext,
        operation_id: &str,
        expected_revision: i64,
        status: &str,
        phase: &str,
        state: &RawJson,
        message: &str,
        delay_ms: i64,
        api: &str,
    ) -> HostResult<()> {
        let current = required_plugin_operation_record(ctx, operation_id, api)?;
        let mut state_json = current.state_json.clone();
        if !state.is_empty() {
            let normalized = normalize_operation_json(state.as_bytes(), &format!("{api} state"))?;
            state_json = encrypt_plugin_operation_json(ctx, operation_id, "state", &normalized, api)?;
        }
        let error_json = normalize_operation_json_value(&GoValue::String(message.to_string()), &format!("{api} error"))?;
        let mut item = PluginOperation {
            plugin_id: ctx.plugin_id.clone(),
            operation_id: operation_id.to_string(),
            status: status.to_string(),
            phase: normalize_operation_phase(phase, api)?,
            state_json,
            result_json: current.result_json.clone(),
            error_json: encrypt_plugin_operation_json(ctx, operation_id, "error", &error_json, api)?,
            ..Default::default()
        };
        if item.phase.is_empty() {
            item.phase = current.phase.clone();
        }
        if status == "retry_wait" {
            item.next_attempt_unix_ms = now_unix_ms() + delay_ms;
        }
        let mut candidate = current.clone();
        candidate.status = item.status.clone();
        candidate.phase = item.phase.clone();
        candidate.state_json = item.state_json.clone();
        candidate.result_json = item.result_json.clone();
        candidate.error_json = item.error_json.clone();
        self.require_plugin_operation_replacement(ctx, &current, &candidate, api)?;
        if let Err(err) = store::transition_plugin_operation(&ctx.db, &item, expected_revision) {
            throwf!("{api}: operation is stale or not running: {err:#}");
        }
        Ok(())
    }

    /// Go `requiredOperationRequest`.
    fn required_operation_request<T: json::Unmarshal>(&self, call: &FunctionCall, index: usize, target: &mut T, api: &str) -> HostResult<()> {
        let Some(value) = present(call, index) else { throwf!("{api}: request is required") };
        self.export_json_value(&value, target, api)
    }

    /// Go `requirePluginOperationStorage`.
    fn require_plugin_operation_storage(&self, ctx: &OperationContext, item: &PluginOperation, api: &str) -> HostResult<()> {
        let used = match store::plugin_operation_storage_bytes(&ctx.db, &ctx.plugin_id) {
            Ok(used) => used,
            Err(err) => throwf!("{api}: inspect operation storage: {err:#}"),
        };
        let delta = store::plugin_operation_stored_bytes(item);
        if delta > PLUGIN_OPERATION_MAX_PLUGIN_BYTES - used {
            throwf!("{api}: operation storage exceeds {PLUGIN_OPERATION_MAX_PLUGIN_BYTES} bytes");
        }
        let limits = plugin_resource_limits_from_config(self.cfg().as_deref());
        if let Err(err) = ensure_plugin_database_storage_quota(Some(&ctx.db as &dyn RuleStore), &ctx.plugin_id, delta, &limits) {
            throwf!("{api}: {err:#}");
        }
        Ok(())
    }

    /// Go `requirePluginOperationReplacement`.
    fn require_plugin_operation_replacement(&self, ctx: &OperationContext, current: &PluginOperation, candidate: &PluginOperation, api: &str) -> HostResult<()> {
        let used = match store::plugin_operation_storage_bytes(&ctx.db, &ctx.plugin_id) {
            Ok(used) => used,
            Err(err) => throwf!("{api}: inspect operation storage: {err:#}"),
        };
        let delta = store::plugin_operation_stored_bytes(candidate) - store::plugin_operation_stored_bytes(current);
        if delta <= 0 {
            return Ok(());
        }
        if delta > PLUGIN_OPERATION_MAX_PLUGIN_BYTES - used {
            throwf!("{api}: operation storage exceeds {PLUGIN_OPERATION_MAX_PLUGIN_BYTES} bytes");
        }
        let limits = plugin_resource_limits_from_config(self.cfg().as_deref());
        if let Err(err) = ensure_plugin_database_storage_quota(Some(&ctx.db as &dyn RuleStore), &ctx.plugin_id, delta, &limits) {
            throwf!("{api}: {err:#}");
        }
        Ok(())
    }
}

/// Go `requiredOperationID`: 32 lower-case hex digits.
fn required_operation_id(call: &FunctionCall, index: usize, api: &str) -> HostResult<String> {
    let value = go_trim_space(&veer_gocompat::strings::to_lower(&required_operation_string(call, index, "operation id", api)?)).to_string();
    if value.len() != 32 || !is_lower_hex(&value) {
        throwf!("{api}: operation id is invalid");
    }
    Ok(value)
}

/// Go `requiredOperationRevision`: a positive safe integer.
fn required_operation_revision(call: &FunctionCall, index: usize, api: &str) -> HostResult<i64> {
    let Some(value) = present(call, index) else { throwf!("{api}: expected revision is required") };
    let number = value.to_float();
    if !number.is_finite() || number < 1.0 || number > ((1u64 << 53) - 1) as f64 || number.trunc() != number {
        throwf!("{api}: expected revision must be a positive safe integer");
    }
    Ok(number as i64)
}

/// Go `requiredOperationString`.
fn required_operation_string(call: &FunctionCall, index: usize, label: &str, api: &str) -> HostResult<String> {
    let Some(value) = present(call, index) else { throwf!("{api}: {label} is required") };
    let value = go_trim_space(&value.string()).to_string();
    if value.is_empty() {
        throwf!("{api}: {label} is required");
    }
    Ok(value)
}

/// Go `normalizeOperationToken`.
fn normalize_operation_token(value: &str, label: &str, api: &str) -> HostResult<String> {
    let value = go_trim_space(&veer_gocompat::strings::to_lower(value)).to_string();
    if !plugin_token_matches(&value) {
        throwf!("{api}: {label} must match {PLUGIN_TOKEN_PATTERN}");
    }
    Ok(value)
}

/// Go `normalizeOperationPhase`: empty or a token.
fn normalize_operation_phase(value: &str, api: &str) -> HostResult<String> {
    let value = go_trim_space(&veer_gocompat::strings::to_lower(value)).to_string();
    if value.is_empty() {
        return Ok(String::new());
    }
    normalize_operation_token(&value, "phase", api)
}

/// Go `normalizeOperationValue`: a host value as normalized JSON.
fn normalize_operation_value(value: &Value, label: &str) -> HostResult<Vec<u8>> {
    let raw = match json::marshal(&value.export()) {
        Ok(raw) => raw,
        Err(err) => throwf!("{label} is not JSON serializable: {err}"),
    };
    normalize_operation_json(&raw, label)
}

/// Go `normalizeOperationJSONValue`.
fn normalize_operation_json_value(value: &GoValue, label: &str) -> HostResult<Vec<u8>> {
    let raw = match json::marshal(value) {
        Ok(raw) => raw,
        Err(err) => throwf!("{label} is not JSON serializable: {err}"),
    };
    normalize_operation_json(&raw, label)
}

/// Go `normalizeOperationJSON`.
fn normalize_operation_json(raw: &[u8], label: &str) -> HostResult<Vec<u8>> {
    match normalize_plugin_operation_json(raw, label) {
        Ok(normalized) => Ok(normalized),
        Err(err) => throwf!("{err:#}"),
    }
}

/// Go `normalizePluginOperationJSON`: one JSON value within the host's
/// nesting and key limits, re-encoded (numbers kept as written), at most
/// 256 KiB.
pub fn normalize_plugin_operation_json(raw: &[u8], label: &str) -> Result<Vec<u8>> {
    let raw: &[u8] = if raw.is_empty() { b"null" } else { raw };
    if raw.len() as i64 > PLUGIN_OPERATION_MAX_FIELD_BYTES {
        return Err(anyhow!("{label} exceeds {PLUGIN_OPERATION_MAX_FIELD_BYTES} bytes"));
    }
    let mut decoder = Decoder::new(raw);
    decoder.use_number();
    let mut value = GoValue::Nil;
    decoder.decode(&mut value).map_err(|err| anyhow!("{label} is invalid JSON: {err}"))?;
    let mut trailing = EmptyStruct;
    match decoder.decode(&mut trailing) {
        Err(err) if err.is_eof() => {}
        Ok(()) => return Err(anyhow!("{label} contains trailing JSON values")),
        Err(err) => return Err(anyhow!("{label} contains invalid trailing JSON: {err}")),
    }
    validate_plugin_host_json_value(&value, 0).map_err(|err| anyhow!("{label}: {err:#}"))?;
    match json::marshal(&value) {
        Ok(normalized) if normalized.len() as i64 <= PLUGIN_OPERATION_MAX_FIELD_BYTES => Ok(normalized),
        _ => Err(anyhow!("{label} exceeds {PLUGIN_OPERATION_MAX_FIELD_BYTES} bytes")),
    }
}

/// Go `encryptPluginOperationJSON`.
fn encrypt_plugin_operation_json(ctx: &OperationContext, operation_id: &str, field: &str, value: &[u8], api: &str) -> HostResult<String> {
    match ctx.secrets.encrypt_json(&ctx.plugin_id, PLUGIN_OPERATION_SECRET_RESOURCE_ID, operation_id, field, value) {
        Ok(encrypted) => Ok(String::from_utf8_lossy(&encrypted).into_owned()),
        Err(err) => throwf!("{api}: encrypt operation {field}: {err:#}"),
    }
}

/// Go `decryptPluginOperation`: the four payloads in clear (Go walked a
/// map of them; the first failing field in input, state, result, error
/// order is reported here).
fn decrypt_plugin_operation(ctx: &OperationContext, mut item: PluginOperation, api: &str) -> HostResult<PluginOperation> {
    for field in ["input", "state", "result", "error"] {
        let value = match field {
            "input" => &item.input_json,
            "state" => &item.state_json,
            "result" => &item.result_json,
            _ => &item.error_json,
        };
        let plain = match decrypt_plugin_operation_payload(&ctx.secrets, &item, field, value) {
            Ok(plain) => String::from_utf8_lossy(&plain).into_owned(),
            Err(err) => throwf!("{api}: decrypt operation {field}: {err:#}"),
        };
        match field {
            "input" => item.input_json = plain,
            "state" => item.state_json = plain,
            "result" => item.result_json = plain,
            _ => item.error_json = plain,
        }
    }
    Ok(item)
}

/// Go `decryptPluginOperationPayload`: the value must be an envelope.
pub fn decrypt_plugin_operation_payload(secrets: &PluginSecretStore, item: &PluginOperation, field: &str, value: &str) -> Result<Vec<u8>> {
    if value.len() as i64 > PLUGIN_OPERATION_MAX_ENVELOPE_BYTES {
        return Err(anyhow!("encrypted value exceeds {PLUGIN_OPERATION_MAX_ENVELOPE_BYTES} bytes"));
    }
    let (plain, encrypted) = secrets.decrypt_json(&item.plugin_id, PLUGIN_OPERATION_SECRET_RESOURCE_ID, &item.operation_id, field, value.as_bytes())?;
    if !encrypted {
        return Err(anyhow!("value is not encrypted"));
    }
    normalize_plugin_operation_json(&plain, &format!("decrypted operation {field}"))
}

/// Go `requiredPluginOperationRecord`.
fn required_plugin_operation_record(ctx: &OperationContext, operation_id: &str, api: &str) -> HostResult<PluginOperation> {
    match store::plugin_operation_by_id(&ctx.db, &ctx.plugin_id, operation_id) {
        Err(err) => throwf!("{api}: {err:#}"),
        Ok(None) => throwf!("{api}: operation {operation_id} was not found"),
        Ok(Some(item)) => Ok(item),
    }
}

/// Go `requiredPluginOperation`.
fn required_plugin_operation(ctx: &OperationContext, operation_id: &str, api: &str) -> HostResult<GoValue> {
    let item = required_plugin_operation_record(ctx, operation_id, api)?;
    Ok(plugin_operation_for_script(&decrypt_plugin_operation(ctx, item, api)?))
}

/// Go `pluginOperationForScript`: an operation (payloads in clear) as
/// plugins see it.
pub fn plugin_operation_for_script(item: &PluginOperation) -> GoValue {
    plugin_operation_for_script_at(item, now_unix_ms())
}

/// [`plugin_operation_for_script`] at a given time (fixtures).
pub fn plugin_operation_for_script_at(item: &PluginOperation, now_unix_ms: i64) -> GoValue {
    let entries: Vec<(&str, GoValue)> = vec![
        ("id", GoValue::String(item.operation_id.clone())),
        ("key", GoValue::String(item.operation_key.clone())),
        ("kind", GoValue::String(item.kind.clone())),
        ("status", GoValue::String(item.status.clone())),
        ("phase", GoValue::String(item.phase.clone())),
        ("input", plugin_control_decode_json(item.input_json.as_bytes())),
        ("state", plugin_control_decode_json(item.state_json.as_bytes())),
        ("result", plugin_control_decode_json(item.result_json.as_bytes())),
        ("error", plugin_control_decode_json(item.error_json.as_bytes())),
        ("attempts", GoValue::Int(item.attempts)),
        ("revision", GoValue::Int(item.revision)),
        ("next_attempt_unix_ms", GoValue::Int(item.next_attempt_unix_ms)),
        ("resumable", GoValue::Bool(plugin_operation_resumable(item, now_unix_ms))),
        ("created_at", GoValue::String(item.created_at.clone())),
        ("updated_at", GoValue::String(item.updated_at.clone())),
    ];
    GoValue::Object(entries.into_iter().map(|(key, value)| (key.to_string(), value)).collect())
}

/// Go `pluginOperationRuntimeSnapshots`: the operation summary of each
/// plugin for the runtime snapshot.
pub fn plugin_operation_runtime_snapshots(db: &dyn RuleStore, plugin_ids: &[String]) -> Result<BTreeMap<String, PluginOperationRuntimeState>> {
    let summaries = store::plugin_operation_summaries(db, plugin_ids, now_unix_ms())?;
    Ok(summaries
        .into_iter()
        .map(|(plugin_id, summary)| {
            (
                plugin_id,
                PluginOperationRuntimeState { total: summary.total, resumable: summary.resumable, bytes: summary.bytes, by_status: summary.by_status.into() },
            )
        })
        .collect())
}

/// Go `isLowerHex`.
pub fn is_lower_hex(value: &str) -> bool {
    value.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[cfg(test)]
mod tests;
