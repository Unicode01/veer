//! Port of internal/app/plugin_host_protocol.go: the limits of the host side
//! of a plugin handler (frame sizes, host calls per handler, JSON nesting),
//! the handler request/response (generated as `PluginHostEventRequest` and
//! `PluginHostEventResponse` in model.rs), the method set the bindings
//! install (checked against the declared capability table), and the JSON
//! decode/validation of values crossing the host boundary.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

use anyhow::{anyhow, Result};
use veer_gocompat::hostvalue as hv;
use veer_gocompat::json::{Decoder, GoValue};

use crate::plugin_control_runtime::PluginControlHost;
use crate::plugin_host_capabilities::plugin_host_declared_control_methods;

pub use crate::model::{PluginHostEventRequest, PluginHostEventResponse};

pub const PLUGIN_HOST_PROTOCOL_VERSION: i64 = 1;
pub const PLUGIN_HOST_MAX_PARENT_FRAME_BYTES: i64 = 72 << 20;
pub const PLUGIN_HOST_MAX_CHILD_FRAME_BYTES: i64 = 20 << 20;
pub const PLUGIN_HOST_MAX_ERROR_BYTES: usize = 16 << 10;
pub const PLUGIN_HOST_MAX_CALLS_PER_EVENT: i64 = 4096;
pub const PLUGIN_HOST_MAX_JSON_DEPTH: i64 = crate::plugin_json::PLUGIN_JSON_MAX_DEPTH;

/// The API roots Go's discovery walks, in its order.
const PLUGIN_HOST_API_ROOTS: &[&str] = &[
    "plugin", "pipeline", "kv", "resources", "plugins", "ebpf", "hooks", "ui", "net", "timer", "worker", "events", "operations", "metrics",
    "crypto", "secret", "blob", "files", "log", "process", "dataplane", "devices",
];

struct MethodSet {
    methods: Vec<String>,
    set: BTreeSet<String>,
}

fn method_set() -> &'static MethodSet {
    static SET: OnceLock<MethodSet> = OnceLock::new();
    SET.get_or_init(|| {
        let methods = must_discover_plugin_host_control_methods();
        let set = methods.iter().cloned().collect();
        MethodSet { methods, set }
    })
}

/// Go `pluginHostControlMethods`: the sorted method names the bindings
/// install (equal to the declared table, or the process panics at first
/// use, as Go's init did).
pub fn plugin_host_control_methods() -> &'static [String] {
    &method_set().methods
}

/// Go `pluginHostMethodAllowed`.
pub fn plugin_host_method_allowed(method: &str) -> bool {
    method_set().set.contains(method)
}

/// Go `mustDiscoverPluginHostControlMethods`: lists the functions the
/// bindings install and checks them against the declared capability table.
pub fn must_discover_plugin_host_control_methods() -> Vec<String> {
    let host = PluginControlHost::new_unbound(Default::default());
    if let Err(err) = host.install() {
        panic!("discover plugin host control methods: {err:#}");
    }
    let declared_count = plugin_host_declared_control_methods().len();
    let mut methods: Vec<String> = Vec::with_capacity(declared_count);
    let mut seen: Vec<hv::Object> = Vec::new();
    let vm = host.vm();
    for root in PLUGIN_HOST_API_ROOTS {
        let value = match vm.get(root) {
            Some(value) if !value.is_undefined() && !value.is_null() => value,
            _ => panic!("plugin host API root {root} is unavailable"),
        };
        let object = value.to_object().unwrap_or_else(|err| panic!("plugin host API root {root}: {err}"));
        discover_plugin_host_object_methods(&object, root, &mut seen, &mut methods);
    }
    methods.sort();
    let mut declared = plugin_host_declared_control_methods();
    declared.sort();
    if methods.len() != declared.len() {
        panic!("plugin host method registry drift: discovered={} declared={}", methods.len(), declared.len());
    }
    for (discovered, declared) in methods.iter().zip(declared.iter()) {
        if discovered != declared {
            panic!("plugin host method registry drift: discovered={discovered} declared={declared}");
        }
    }
    methods
}

/// Go `discoverPluginHostObjectMethods`.
fn discover_plugin_host_object_methods(object: &hv::Object, prefix: &str, seen: &mut Vec<hv::Object>, methods: &mut Vec<String>) {
    if seen.iter().any(|known| known.same(object)) {
        return;
    }
    seen.push(object.clone());
    for key in object.keys() {
        let value = object.get(&key);
        let path = format!("{prefix}.{key}");
        let Some(value) = value else { continue };
        if value.as_function().is_some() {
            methods.push(path);
            continue;
        }
        if value.is_undefined() || value.is_null() {
            continue;
        }
        if let Ok(child) = value.to_object() {
            discover_plugin_host_object_methods(&child, &path, seen, methods);
        }
    }
}

/// Go `decodePluginHostJSONValue`: one JSON value (numbers as float64), no
/// trailing content, within the nesting and key limits. Empty input is
/// nil.
pub fn decode_plugin_host_json_value(raw: &[u8]) -> Result<GoValue> {
    if raw.is_empty() {
        return Ok(GoValue::Nil);
    }
    let mut decoder = Decoder::new(raw);
    let mut value = GoValue::Nil;
    decoder.decode(&mut value).map_err(|err| anyhow!("{err}"))?;
    let mut trailing = GoValue::Nil;
    match decoder.decode(&mut trailing) {
        Err(err) if err.is_eof() => {}
        Ok(()) => return Err(anyhow!("JSON value has trailing content")),
        Err(err) => return Err(anyhow!("{err}")),
    }
    validate_plugin_host_json_value(&value, 0)?;
    Ok(value)
}

/// Go `validatePluginHostJSONValue`.
pub fn validate_plugin_host_json_value(value: &GoValue, depth: i64) -> Result<()> {
    if depth > PLUGIN_HOST_MAX_JSON_DEPTH {
        return Err(anyhow!("plugin host JSON nesting exceeds {PLUGIN_HOST_MAX_JSON_DEPTH}"));
    }
    match value {
        GoValue::Object(map) => validate_object(map, depth),
        GoValue::Array(items) => {
            for item in items {
                validate_plugin_host_json_value(item, depth + 1)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

fn validate_object(map: &BTreeMap<String, GoValue>, depth: i64) -> Result<()> {
    for (key, item) in map {
        if key.len() > 1024 {
            return Err(anyhow!("plugin host JSON object key exceeds 1024 bytes"));
        }
        validate_plugin_host_json_value(item, depth + 1)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Go TestPluginHostJSONValueRejectsTrailingJSON.
    #[test]
    fn json_value_rejects_trailing_json() {
        let err = decode_plugin_host_json_value(br#"{"ok":true}[]"#).unwrap_err();
        assert!(format!("{err:#}").contains("trailing"), "trailing value error = {err:#}");
    }

    /// Go TestPluginHostJSONDepthLimit.
    #[test]
    fn json_depth_limit() {
        let mut value = GoValue::Object([("leaf".to_string(), GoValue::Bool(true))].into_iter().collect());
        for _ in 0..=PLUGIN_HOST_MAX_JSON_DEPTH {
            value = GoValue::Object([("next".to_string(), value)].into_iter().collect());
        }
        let err = validate_plugin_host_json_value(&value, 0).unwrap_err();
        assert!(format!("{err:#}").contains("nesting exceeds"), "depth error = {err:#}");
    }

    #[test]
    fn json_key_limit_and_numbers() {
        let long = format!(r#"{{"{}":1}}"#, "k".repeat(1025));
        let err = decode_plugin_host_json_value(long.as_bytes()).unwrap_err();
        assert_eq!(format!("{err:#}"), "plugin host JSON object key exceeds 1024 bytes");
        assert_eq!(decode_plugin_host_json_value(b"3").unwrap(), GoValue::Float(3.0));
        assert_eq!(decode_plugin_host_json_value(b"").unwrap(), GoValue::Nil);
    }

    /// The installed bindings are exactly the declared table (Go's init).
    #[test]
    fn method_set_matches_capability_table() {
        assert_eq!(plugin_host_control_methods().len(), 197);
        assert!(plugin_host_method_allowed("files.read"));
        assert!(plugin_host_method_allowed("kv.get"));
        assert!(plugin_host_method_allowed("dataplane.flows.evict"));
        assert!(plugin_host_method_allowed("dataplane.accounting.read"));
        assert!(plugin_host_method_allowed("dataplane.latency.read"));
        assert!(plugin_host_method_allowed("dataplane.egressTargets.list"));
        assert!(plugin_host_method_allowed("devices.list"));
        assert!(plugin_host_method_allowed("net.bridge.fdb.list"));
        assert!(!plugin_host_method_allowed("kv"));
        assert!(!plugin_host_method_allowed("kv.get.x"));
    }
}
