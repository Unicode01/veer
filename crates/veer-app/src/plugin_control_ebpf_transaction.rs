//! Port of internal/app/plugin_control_ebpf_transaction.go: the
//! `ebpf.mapTransaction` host method. It validates the whole request
//! (1..256 put/delete operations on plain plugin maps, at most 1 MiB of
//! keys and values, no slot twice, an optional final `commit` put) before
//! the map controller (3c-10's `TransactionPluginMaps`) applies it.

use std::collections::{BTreeMap, HashSet};

use anyhow::Result;
use veer_gocompat::hostvalue::{self as hv, FunctionCall, Value};
use veer_gocompat::json::GoValue;

use crate::config::go_trim_space;
use crate::plugin_control_runtime::{decode_plugin_control_hex_bytes, throwf, HostResult, PluginControlHost};
use crate::plugin_manifest::pending::{plugin_bpf_map_matches, plugin_id_matches, PLUGIN_BPF_MAP_PATTERN, PLUGIN_ID_PATTERN};

pub use pending::{
    PluginEBPFMapMutation, PluginEBPFMapTransactionRequest, PLUGIN_CONTROL_MAP_TRANSACTION_MAX_BYTES, PLUGIN_CONTROL_MAP_TRANSACTION_MAX_OPS,
    PLUGIN_EBPF_MAP_MUTATION_DELETE, PLUGIN_EBPF_MAP_MUTATION_PUT,
};

/// Go `objectField`: undefined for a missing property.
fn object_field(obj: &hv::Object, field: &str) -> Value {
    obj.get(field).unwrap_or(Value::Undefined)
}

/// Go `firstStringObjectField` (plugin_control_net.go): the first of
/// `fields` that is set, trimmed.
fn first_string_object_field(obj: &hv::Object, fields: &[&str]) -> String {
    for field in fields {
        let value = object_field(obj, field);
        if value.is_undefined() || value.is_null() {
            continue;
        }
        let value = go_trim_space(&value.string()).to_string();
        if !value.is_empty() {
            return value;
        }
    }
    String::new()
}

impl PluginControlHost {
    /// Go `ebpfMapTransaction`.
    pub fn ebpf_map_transaction(&self, call: &FunctionCall) -> HostResult<Value> {
        self.require_permission("ebpf.map_write")?;
        let Some(controller) = self.state.lock().controllers.transaction.clone() else {
            throwf!("ebpf.mapTransaction: eBPF map transaction controller is unavailable")
        };
        let request = self.ebpf_map_transaction_request(call)?;
        if let Err(err) = controller.transaction_plugin_maps(self.plugin().id(), &request) {
            throwf!("ebpf.mapTransaction: {err:#}");
        }
        let result = BTreeMap::from([
            ("status".to_string(), GoValue::String("completed".to_string())),
            ("operations".to_string(), GoValue::Int(request.operations.len() as i64)),
            ("committed".to_string(), GoValue::Bool(request.commit.is_some())),
        ]);
        Ok(hv::to_value(GoValue::Object(result)))
    }

    /// Go `ebpfMapTransactionRequest`.
    pub fn ebpf_map_transaction_request(&self, call: &FunctionCall) -> HostResult<PluginEBPFMapTransactionRequest> {
        let request_object = self.required_object_arg(call, 0, "request")?;
        let operations_value = object_field(&request_object, "operations");
        if operations_value.is_undefined() || operations_value.is_null() {
            throwf!("ebpf.mapTransaction: operations are required");
        }
        let operations_object = match operations_value.to_object() {
            Ok(object) if object.class_name() == "Array" => object,
            _ => throwf!("ebpf.mapTransaction: operations must be an array"),
        };
        let length = object_field(&operations_object, "length").to_integer();
        if length < 1 || length > PLUGIN_CONTROL_MAP_TRANSACTION_MAX_OPS as i64 {
            throwf!("ebpf.mapTransaction: operation count must be between 1 and {PLUGIN_CONTROL_MAP_TRANSACTION_MAX_OPS}");
        }
        let length = length as usize;
        let mut request = PluginEBPFMapTransactionRequest { operations: Vec::with_capacity(length), commit: None };
        let mut seen: HashSet<Vec<u8>> = HashSet::with_capacity(length + 1);
        let mut total_bytes = 0usize;
        for index in 0..length {
            let value = operations_object.get(&index.to_string()).unwrap_or(Value::Undefined);
            if value.is_undefined() || value.is_null() {
                throwf!("ebpf.mapTransaction: operation {index} is missing");
            }
            let mutation = self.ebpf_map_mutation_from_value(&value, false, &format!("operation {index}"))?;
            total_bytes += mutation.key.len() + mutation.value.len();
            if total_bytes > PLUGIN_CONTROL_MAP_TRANSACTION_MAX_BYTES {
                throwf!("ebpf.mapTransaction: key/value bytes {total_bytes} exceed limit {PLUGIN_CONTROL_MAP_TRANSACTION_MAX_BYTES}");
            }
            require_unique_ebpf_map_mutation(&mut seen, &mutation, "ebpf.mapTransaction")?;
            request.operations.push(mutation);
        }
        let commit_value = object_field(&request_object, "commit");
        if !commit_value.is_undefined() && !commit_value.is_null() {
            let commit = self.ebpf_map_mutation_from_value(&commit_value, true, "commit")?;
            total_bytes += commit.key.len() + commit.value.len();
            if total_bytes > PLUGIN_CONTROL_MAP_TRANSACTION_MAX_BYTES {
                throwf!("ebpf.mapTransaction: key/value bytes {total_bytes} exceed limit {PLUGIN_CONTROL_MAP_TRANSACTION_MAX_BYTES}");
            }
            require_unique_ebpf_map_mutation(&mut seen, &commit, "ebpf.mapTransaction")?;
            request.commit = Some(commit);
        }
        Ok(request)
    }

    /// Go `ebpfMapMutationFromValue`.
    fn ebpf_map_mutation_from_value(&self, value: &Value, commit: bool, label: &str) -> HostResult<PluginEBPFMapMutation> {
        let obj = match value.to_object() {
            Ok(obj) if obj.class_name() != "Array" => obj,
            _ => throwf!("ebpf.mapTransaction: {label} must be an object"),
        };
        let mut operation = veer_gocompat::strings::to_lower(&first_string_object_field(&obj, &["op", "operation"]));
        if commit && operation.is_empty() {
            operation = PLUGIN_EBPF_MAP_MUTATION_PUT.to_string();
        }
        if operation != PLUGIN_EBPF_MAP_MUTATION_PUT && operation != PLUGIN_EBPF_MAP_MUTATION_DELETE {
            throwf!("ebpf.mapTransaction: {label} op must be put or delete");
        }
        if commit && operation != PLUGIN_EBPF_MAP_MUTATION_PUT {
            throwf!("ebpf.mapTransaction: commit op must be put");
        }
        let object_id = veer_gocompat::strings::to_lower(&first_string_object_field(&obj, &["object", "object_id"]));
        if !object_id.is_empty() && !plugin_id_matches(&object_id) {
            throwf!("ebpf.mapTransaction: {label} object must match {PLUGIN_ID_PATTERN}");
        }
        let map_name = first_string_object_field(&obj, &["map", "map_name"]);
        if !plugin_bpf_map_matches(&map_name) {
            throwf!("ebpf.mapTransaction: {label} map must match {PLUGIN_BPF_MAP_PATTERN}");
        }
        self.require_plugin_object_id(&object_id, "ebpf.mapTransaction")?;
        self.require_writable_plugin_map(&map_name, "ebpf.mapTransaction")?;
        let key = match decode_plugin_control_map_transaction_hex(&first_string_object_field(&obj, &["key", "key_hex"])) {
            Ok(key) => key,
            Err(err) => throwf!("ebpf.mapTransaction: {label} key: {err:#}"),
        };
        let mut mutation = PluginEBPFMapMutation { operation, object_id, map_name, key, value: Vec::new() };
        if mutation.operation == PLUGIN_EBPF_MAP_MUTATION_PUT {
            mutation.value = match decode_plugin_control_map_transaction_hex(&first_string_object_field(&obj, &["value", "value_hex"])) {
                Ok(value) => value,
                Err(err) => throwf!("ebpf.mapTransaction: {label} value: {err:#}"),
            };
        }
        Ok(mutation)
    }
}

/// Go `decodePluginControlMapTransactionHex`.
pub fn decode_plugin_control_map_transaction_hex(value: &str) -> Result<Vec<u8>> {
    if value.len() > PLUGIN_CONTROL_MAP_TRANSACTION_MAX_BYTES * 2 + 1024 {
        anyhow::bail!("hex value exceeds transaction byte limit");
    }
    decode_plugin_control_hex_bytes(value)
}

/// Go `requireUniqueEBPFMapMutation`: one mutation per map slot.
fn require_unique_ebpf_map_mutation(seen: &mut HashSet<Vec<u8>>, mutation: &PluginEBPFMapMutation, api: &str) -> HostResult<()> {
    let mut key = Vec::with_capacity(mutation.object_id.len() + mutation.map_name.len() + mutation.key.len() + 2);
    key.extend_from_slice(mutation.object_id.as_bytes());
    key.push(0);
    key.extend_from_slice(mutation.map_name.as_bytes());
    key.push(0);
    key.extend_from_slice(&mutation.key);
    if !seen.insert(key) {
        let key_hex: String = mutation.key.iter().map(|b| format!("{b:02x}")).collect();
        throwf!("{api}: duplicate map slot object={} map={} key={key_hex}", mutation.object_id, mutation.map_name);
    }
    Ok(())
}

/// Items of plugin_ebpf_maps.go (3c-10) the transaction method needs.
pub mod pending {
    /// Go `pluginControlMapTransactionMaxOps` (RIIR-NEEDS(3c-10), faithful).
    pub const PLUGIN_CONTROL_MAP_TRANSACTION_MAX_OPS: usize = 256;
    /// Go `pluginControlMapTransactionMaxBytes` (RIIR-NEEDS(3c-10), faithful).
    pub const PLUGIN_CONTROL_MAP_TRANSACTION_MAX_BYTES: usize = 1 << 20;
    /// Go `pluginEBPFMapMutationPut` (RIIR-NEEDS(3c-10), faithful).
    pub const PLUGIN_EBPF_MAP_MUTATION_PUT: &str = "put";
    /// Go `pluginEBPFMapMutationDelete` (RIIR-NEEDS(3c-10), faithful).
    pub const PLUGIN_EBPF_MAP_MUTATION_DELETE: &str = "delete";

    /// Go `pluginEBPFMapMutation` (RIIR-NEEDS(3c-10), faithful).
    #[derive(Debug, Clone, Default, PartialEq, Eq)]
    pub struct PluginEBPFMapMutation {
        pub operation: String,
        pub object_id: String,
        pub map_name: String,
        pub key: Vec<u8>,
        pub value: Vec<u8>,
    }

    /// Go `pluginEBPFMapTransactionRequest` (RIIR-NEEDS(3c-10), faithful).
    #[derive(Debug, Clone, Default, PartialEq, Eq)]
    pub struct PluginEBPFMapTransactionRequest {
        pub operations: Vec<PluginEBPFMapMutation>,
        pub commit: Option<PluginEBPFMapMutation>,
    }
}

#[cfg(test)]
mod tests;
