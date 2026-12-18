//! Port of internal/app/plugin_native_manifest.go: the native control
//! section of a manifest (`control.library`, `worker`, `register`), the
//! library build this host loads, and the registration calls the host makes
//! from `control.register`.

use std::collections::BTreeMap;
use std::sync::OnceLock;

use anyhow::{anyhow, Result};
use sha2::{Digest, Sha256};
use veer_gocompat::fmt::quote;
use veer_gocompat::json::{self, Decoder, GoMap, GoValue, RawJson};

use crate::config::go_trim_space;
use crate::edition;
use crate::model::{LoadedPlugin, PluginControl, PluginHostFeatureStatus, PluginNativeLibrary, PluginNativeRegisterCondition, PluginNativeRegistration};
use crate::plugin_json::reject_plugin_duplicate_json_keys;
use crate::plugin_manifest::pending::*;
use crate::plugin_manifest::trim_lower;
use crate::plugin_object::eval_symlinks;
use crate::plugin_paths::{error_is_not_exist, normalize_plugin_relative_path, path_clean, plugin_path_escapes_root, read_plugin_rooted_regular_file};

pub const PLUGIN_NATIVE_ABI_MAJOR: i64 = 1;
pub const PLUGIN_NATIVE_WORKER_SHARED: &str = "shared";
pub const PLUGIN_NATIVE_WORKER_DEDICATED: &str = "dedicated";
pub const PLUGIN_NATIVE_MAX_LIBRARY_BYTES: i64 = 64 << 20;
pub const PLUGIN_NATIVE_MAX_REGISTER_ENTRIES: usize = 256;

/// The runtime feature of native plugins.
pub const PLUGIN_NATIVE_CONTROL_FEATURE: &str = "control.native.v1";

/// The library builds a native plugin may ship.
pub const PLUGIN_NATIVE_TARGETS: &[&str] = &["x86_64-linux-gnu", "x86_64-linux-musl", "aarch64-linux-gnu", "aarch64-linux-musl"];

/// Go `pluginNativeRegisterCall`: a registration method and its arguments
/// as host call arguments (`int64`/`float64` numbers).
#[derive(Debug, Clone)]
pub struct PluginNativeRegisterCall {
    pub method: String,
    pub args: Vec<GoValue>,
}

/// Go `pluginUsesNativeControl`: the control side is a shared library, or
/// only a declared surface with no code at all.
pub fn plugin_uses_native_control(plugin: &LoadedPlugin) -> bool {
    plugin.control().is_some_and(|control| control.main.is_empty() && (!control.library.is_empty() || control.register.is_some()))
}

/// Go `pluginNativeDeclarativeOnly`: native without a library.
pub fn plugin_native_declarative_only(plugin: &LoadedPlugin) -> bool {
    plugin_uses_native_control(plugin) && plugin.control().is_some_and(|control| control.library.is_empty())
}

/// Go `pluginHandlesAsyncEvents`.
pub fn plugin_handles_async_events(plugin: &LoadedPlugin) -> bool {
    plugin_uses_native_control(plugin) || plugin_control_has_permission(plugin, "worker")
}

/// Go `pluginNativeHostTriple`: the library build this host loads, such as
/// x86_64-linux-gnu; empty where native plugins cannot run.
pub fn plugin_native_host_triple() -> &'static str {
    static TRIPLE: OnceLock<String> = OnceLock::new();
    TRIPLE.get_or_init(detect_plugin_native_host_triple)
}

/// Go `detectPluginNativeHostTriple`.
pub fn detect_plugin_native_host_triple() -> String {
    if !cfg!(target_os = "linux") {
        return String::new();
    }
    let arch = match crate::host_summary::GOARCH {
        "amd64" => "x86_64",
        "arm64" => "aarch64",
        _ => return String::new(),
    };
    let musl = veer_gocompat::filepath::glob("/lib/ld-musl-*.so.1").is_ok_and(|matches| !matches.is_empty());
    format!("{arch}-linux-{}", if musl { "musl" } else { "gnu" })
}

/// Go `normalizePluginNativeControl`.
pub fn normalize_plugin_native_control(control: &mut PluginControl) -> Result<()> {
    if !control.main.is_empty() {
        return Err(anyhow!("main and library are mutually exclusive"));
    }
    if !control.sha256.is_empty() {
        return Err(anyhow!("sha256 belongs to each library entry"));
    }
    // Go walks the map in random order; one error is reported either way.
    let mut normalized: GoMap<String, PluginNativeLibrary> = GoMap::new();
    for (triple, library) in control.library.iter() {
        let triple = trim_lower(triple);
        if !PLUGIN_NATIVE_TARGETS.contains(&triple.as_str()) {
            return Err(anyhow!(
                "library target {} must be one of x86_64-linux-gnu, x86_64-linux-musl, aarch64-linux-gnu, aarch64-linux-musl",
                quote(&triple)
            ));
        }
        let path = normalize_plugin_relative_path(&library.path).map_err(|err| anyhow!("library {triple} path: {err:#}"))?;
        if path.is_empty() {
            return Err(anyhow!("library {triple} path is required"));
        }
        let sha256 = trim_lower(&library.sha256);
        if !sha256.is_empty() && !plugin_hash_matches(&sha256) {
            return Err(anyhow!("library {triple} sha256 must be a lowercase 64-character hex digest"));
        }
        normalized.insert(triple, PluginNativeLibrary { path, sha256 });
    }
    control.library = normalized;
    control.worker = trim_lower(&control.worker);
    if control.worker.is_empty() {
        control.worker = PLUGIN_NATIVE_WORKER_SHARED.to_string();
    }
    if control.worker != PLUGIN_NATIVE_WORKER_SHARED && control.worker != PLUGIN_NATIVE_WORKER_DEDICATED && !plugin_id_matches(&control.worker) {
        return Err(anyhow!("worker must be shared, dedicated or a group name matching {PLUGIN_ID_PATTERN}"));
    }
    if let Some(register) = control.register.as_deref() {
        validate_plugin_native_registration(register).map_err(|err| anyhow!("register: {err:#}"))?;
    }
    Ok(())
}

/// The entry sections of a registration, in registration order, without
/// the UI (Go's literal slices of sections).
fn register_sections(register: &PluginNativeRegistration) -> [(&'static str, &[RawJson]); 11] {
    [
        ("plugin.virtualInterface", &register.virtual_interfaces),
        ("pipeline.node", &register.pipeline_nodes),
        ("pipeline.handoff", &register.handoffs),
        ("ebpf.loadObject", &register.objects),
        ("ebpf.ringSubscribe", &register.ring_subscriptions),
        ("pipeline.attach", &register.pipeline_attach),
        ("hooks.attach", &register.hooks),
        ("plugin.resource", &register.resources),
        ("plugin.action", &register.actions),
        ("plugin.service", &register.services),
        ("events.subscribe", &register.subscriptions),
    ]
}

/// Go `validatePluginNativeRegistration`.
pub fn validate_plugin_native_registration(register: &PluginNativeRegistration) -> Result<()> {
    let mut total = register.capabilities.len();
    for (_, entries) in register_sections(register) {
        total += entries.len();
        for entry in entries {
            decode_plugin_native_register_entry(entry)?;
        }
    }
    if !register.ui.is_empty() {
        total += 1;
        decode_plugin_native_register_entry(&register.ui).map_err(|err| anyhow!("ui: {err:#}"))?;
    }
    if total > PLUGIN_NATIVE_MAX_REGISTER_ENTRIES {
        return Err(anyhow!("at most {PLUGIN_NATIVE_MAX_REGISTER_ENTRIES} entries are allowed"));
    }
    Ok(())
}

/// Go `decodePluginNativeRegisterEntry`: the entry as host call arguments
/// and its `when` condition (removed from the entry).
pub fn decode_plugin_native_register_entry(raw: &RawJson) -> Result<(BTreeMap<String, GoValue>, Option<PluginNativeRegisterCondition>)> {
    reject_plugin_duplicate_json_keys(raw.as_bytes())?;
    let mut decoder = Decoder::new(raw.as_bytes());
    decoder.use_number();
    let mut entry: GoMap<String, GoValue> = GoMap::nil();
    decoder.decode(&mut entry).map_err(|err| anyhow!("entry must be a JSON object: {err}"))?;
    if entry.is_nil() {
        return Err(anyhow!("entry must be a JSON object"));
    }
    let mut entry = entry.into_map();
    let mut condition = None;
    if let Some(when) = entry.remove("when") {
        let data = json::marshal(&when)?;
        let mut parsed = PluginNativeRegisterCondition::default();
        let mut strict = Decoder::new(data.as_slice());
        strict.disallow_unknown_fields();
        strict.decode(&mut parsed).map_err(|err| anyhow!("when: {err}"))?;
        parsed.feature = go_trim_space(&parsed.feature).to_string();
        parsed.not_feature = go_trim_space(&parsed.not_feature).to_string();
        // Both together must both hold.
        if parsed.feature.is_empty() && parsed.not_feature.is_empty() {
            return Err(anyhow!("when needs feature, not_feature or both"));
        }
        condition = Some(parsed);
    }
    for value in entry.values_mut() {
        plugin_native_normalize_numbers(value);
    }
    Ok((entry, condition))
}

/// Go `pluginNativeNormalizeNumbers`: `json.Number` becomes the int64 or
/// float64 a registration method expects.
pub fn plugin_native_normalize_numbers(value: &mut GoValue) {
    match value {
        GoValue::Number(number) => {
            *value = match number.int64() {
                Ok(integer) => GoValue::Int(integer),
                // Go ignores ParseFloat's error: out of range is ±Inf.
                Err(_) => GoValue::Float(veer_gocompat::strconv::parse_float(number.as_str(), 64).unwrap_or_else(|err| {
                    match (err.kind, number.as_str().starts_with('-')) {
                        (veer_gocompat::strconv::NumErrorKind::Range, true) => f64::NEG_INFINITY,
                        (veer_gocompat::strconv::NumErrorKind::Range, false) => f64::INFINITY,
                        _ => 0.0,
                    }
                })),
            };
        }
        GoValue::Object(map) => map.values_mut().for_each(plugin_native_normalize_numbers),
        GoValue::Array(items) => items.iter_mut().for_each(plugin_native_normalize_numbers),
        _ => {}
    }
}

/// Go `pluginNativeRegisterCalls`: the registration calls for the features
/// this host has, in registration order. An eBPF object or a page entry
/// declared without a sha256 gets the digest of the file the plugin ships.
pub fn plugin_native_register_calls(plugin: &LoadedPlugin, available: &[String]) -> Result<Vec<PluginNativeRegisterCall>> {
    let Some(register) = plugin.control().and_then(|control| control.register.as_deref()) else {
        return Ok(Vec::new());
    };
    let has: std::collections::HashSet<&str> = available.iter().map(String::as_str).collect();
    let mut calls = Vec::with_capacity(16);
    if !register.capabilities.is_empty() {
        let args = register.capabilities.iter().map(|c| GoValue::String(c.clone())).collect();
        calls.push(PluginNativeRegisterCall { method: "plugin.capabilities".to_string(), args: vec![GoValue::Array(args)] });
    }
    let ui = std::slice::from_ref(&register.ui);
    let mut sections: Vec<(&str, &[RawJson])> = register_sections(register).to_vec();
    if edition::PLUGIN_PAGES && !register.ui.is_empty() {
        sections.push(("ui.register", ui));
    }
    for (method, entries) in sections {
        for raw in entries {
            let (mut entry, condition) = decode_plugin_native_register_entry(raw).map_err(|err| anyhow!("{method}: {err:#}"))?;
            if let Some(condition) = condition {
                if !condition.feature.is_empty() && !has.contains(condition.feature.as_str()) {
                    continue;
                }
                if !condition.not_feature.is_empty() && has.contains(condition.not_feature.as_str()) {
                    continue;
                }
            }
            fill_plugin_native_register_digest(plugin, method, &mut entry).map_err(|err| anyhow!("{method}: {err:#}"))?;
            calls.push(PluginNativeRegisterCall { method: method.to_string(), args: vec![GoValue::Object(entry)] });
        }
    }
    Ok(calls)
}

fn sha256_hex(data: &[u8]) -> String {
    Sha256::digest(data).iter().map(|b| format!("{b:02x}")).collect()
}

/// Go `resolvePluginNativeControl`: verifies the library builds that are
/// present and picks the one this host loads.
pub fn resolve_plugin_native_control(plugin: &mut LoadedPlugin) -> Result<()> {
    resolve_plugin_native_control_for(plugin, plugin_native_host_triple())
}

/// [`resolve_plugin_native_control`] for a given host triple. A build that
/// is missing is skipped (its handlers fail until one exists); a declared
/// sha256 must match.
pub fn resolve_plugin_native_control_for(plugin: &mut LoadedPlugin, host_triple: &str) -> Result<()> {
    let root_dir = plugin.root_dir.clone();
    let id = plugin.id().to_string();
    let Some(control) = plugin.plugin_manifest__control.as_deref_mut() else {
        return Err(anyhow!("control is missing"));
    };
    let mut digests = Vec::with_capacity(control.library.len());
    for (triple, library) in control.library.iter() {
        let data = match read_plugin_rooted_regular_file(&root_dir, &library.path, PLUGIN_NATIVE_MAX_LIBRARY_BYTES) {
            Ok((data, _)) => data,
            Err(err) if plugin_path_escapes_root(&err) => return Err(anyhow!("library {triple} escapes plugin root")),
            Err(err) if error_is_not_exist(&err) => {
                digests.push(format!("{triple}=missing"));
                continue;
            }
            Err(err) => return Err(anyhow!("library {triple}: {err:#}")),
        };
        let got = sha256_hex(&data);
        if !library.sha256.is_empty() && library.sha256 != got {
            return Err(anyhow!("library {triple} sha256 mismatch"));
        }
        digests.push(format!("{triple}={got}"));
        if triple == host_triple {
            let real_path = eval_symlinks(&join_native(&root_dir, &library.path)).map_err(|err| anyhow!("library {triple}: {err}"))?;
            plugin.native_library_path = real_path;
            plugin.native_library_sha256 = got;
        }
    }
    if !edition::PLUGIN_HOST {
        // Nothing here loads a library from a file.
        plugin.native_library_path = String::new();
        plugin.native_library_sha256 = String::new();
    }
    if plugin.native_library_path.is_empty() && !control.library.is_empty() {
        if let Some((library, digest)) = crate::plugin_builtin::linked_library(&id, &root_dir) {
            digests.push(format!("{library}={digest}"));
            plugin.native_library_path = library;
            plugin.native_library_sha256 = digest;
        }
    }
    let mut manifest_path = join_native(&root_dir, PLUGIN_MANIFEST_FILE);
    if std::fs::metadata(&manifest_path).is_err() {
        manifest_path = root_dir.clone();
    }
    // "Has control" checks across the runtime look at controlMainPath.
    plugin.control_main_path = manifest_path;
    control.resolved_sha256 = sha256_hex(digests.join(";").as_bytes());
    plugin.native_follows_host_features = plugin_native_registration_follows_changing_features(control.register.as_deref());
    Ok(())
}

/// Go `filepath.Join(root, filepath.FromSlash(rel))` on the host.
pub(crate) fn join_native(root: &str, rel: &str) -> String {
    if cfg!(unix) {
        veer_gocompat::filepath::join(&[root, rel])
    } else {
        std::path::Path::new(root).join(rel.replace('/', "\\")).to_string_lossy().into_owned()
    }
}

/// Go `pluginChangingHostFeatures`: features that can become available
/// while the daemon runs (the optional kernel module may load later).
pub const PLUGIN_CHANGING_HOST_FEATURES: &[&str] = &["dataplane.kfuncs.handoff.v1", "dataplane.kfuncs.handoff_ingress.v1", "dataplane.kfuncs.wan.v1"];

/// Go `pluginNativeRegistrationFollowsChangingFeatures`.
pub fn plugin_native_registration_follows_changing_features(register: Option<&PluginNativeRegistration>) -> bool {
    let Some(register) = register else {
        return false;
    };
    register_sections(register).iter().any(|(_, entries)| {
        entries.iter().any(|raw| match decode_plugin_native_register_entry(raw) {
            Ok((_, Some(condition))) => {
                PLUGIN_CHANGING_HOST_FEATURES.contains(&condition.feature.as_str()) || PLUGIN_CHANGING_HOST_FEATURES.contains(&condition.not_feature.as_str())
            }
            _ => false,
        })
    })
}

/// Go `pluginChangingHostFeaturesKey`.
pub fn plugin_changing_host_features_key() -> String {
    #[cfg(all(target_os = "linux", feature = "veer_kfuncs"))]
    use crate::kernel_module_linux as module;
    #[cfg(not(all(target_os = "linux", feature = "veer_kfuncs")))]
    use crate::kernel_module_disabled as module;
    let state = |status: PluginHostFeatureStatus| if status.available { "1" } else { "0" };
    format!(
        "kfuncs={}{}{}",
        state(module::optional_kernel_module_feature_status()),
        state(module::optional_kernel_module_ingress_feature_status()),
        state(module::optional_kernel_module_wan_feature_status())
    )
}

/// Go `fillPluginNativeRegisterDigest`.
pub fn fill_plugin_native_register_digest(plugin: &LoadedPlugin, method: &str, entry: &mut BTreeMap<String, GoValue>) -> Result<()> {
    if entry.contains_key("sha256") || plugin.root_dir.is_empty() {
        return Ok(());
    }
    let as_str = |key: &str| entry.get(key).and_then(GoValue::as_str).unwrap_or_default().to_string();
    let relative = match method {
        "ebpf.loadObject" => {
            if entry.contains_key("variants") {
                return Ok(());
            }
            as_str("path")
        }
        "ui.register" => {
            let (static_dir, page) = (as_str("static_dir"), as_str("entry"));
            if static_dir.is_empty() || page.is_empty() {
                return Ok(());
            }
            path_clean(&format!("{static_dir}/{page}"))
        }
        _ => return Ok(()),
    };
    if relative.is_empty() {
        return Ok(());
    }
    let (data, _) = read_plugin_rooted_regular_file(&plugin.root_dir, &relative, PLUGIN_OBJECT_MAX_SIZE).map_err(|err| anyhow!("hash {relative}: {err:#}"))?;
    entry.insert("sha256".to_string(), GoValue::String(sha256_hex(&data)));
    Ok(())
}

#[cfg(test)]
mod tests;
