//! Port of internal/app/plugin_manifest.go: decoding `plugin.json`
//! (`PluginManifest.UnmarshalJSON`) and the normalization of every static
//! manifest field and of the registration entries the control runtime
//! decodes (resources, actions, objects, hooks, UI).
//!
//! The manifest is an external contract twice over (plugin authors write
//! it; the WebUI, API and `veer plugin lint` show its errors), so every
//! rejection text and the normalized form (trimmed, lower-cased,
//! de-duplicated, sorted lists) are Go's byte for byte
//! (tests/plugin_manifest_fixtures.rs). One deliberate difference: when a
//! manifest has several runtime-owned or unknown top-level fields, Go
//! reports one picked by its random map order; this port reports the first
//! in byte order.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::net::IpAddr;

use anyhow::{anyhow, Result};
use veer_gocompat::fmt::quote;
use veer_gocompat::go_json_struct;
use veer_gocompat::json::{self, DecodeState, Decoder, EncodeState, GoMap, GoSlice, Marshal, RawJson, Unmarshal};
use veer_gocompat::strings::to_lower;

use crate::config::go_trim_space;
use crate::kernel_runtime::{KERNEL_ENGINE_TC, KERNEL_ENGINE_XDP};
use crate::model::{
    LoadedPlugin, PluginAction, PluginActionAccess, PluginCompatibility, PluginConflict, PluginControl, PluginDependency,
    PluginEventAccess, PluginHook, PluginManifest, PluginNetAccess, PluginObject, PluginObjectProgram, PluginObjectStateMap,
    PluginPacketMetadataBinding, PluginResource, PluginResourceAccess, PluginUI, PluginUIResourceAccess, PluginVirtualInterface,
};
use crate::plugin_compatibility::{
    normalize_plugin_compatibility, normalize_plugin_conflicts, normalize_plugin_dependencies, normalize_plugin_semantic_version,
    validate_plugin_relationship_overlap,
};
use crate::plugin_hook_order::{normalize_plugin_hook_order_references, validate_plugin_hook_order_reference_sets};
use crate::plugin_json::reject_plugin_duplicate_json_keys;
use crate::plugin_native_manifest::normalize_plugin_native_control;
use crate::plugin_object::parse_plugin_program_ref;
use crate::plugin_paths::normalize_plugin_relative_path;

pub mod pending;

use pending::*;

pub const PLUGIN_NET_ACCESS_MAX_ENTRIES: usize = 128;
pub const PLUGIN_NET_SCOPE_MAX_ENTRIES: usize = 256;

/// Go `pluginManifestRuntimeFields`: top-level names a manifest may not
/// declare (they come from `control.register`).
pub const PLUGIN_MANIFEST_RUNTIME_FIELDS: &[&str] =
    &["actions", "builtin", "capabilities", "hooks", "metadata", "objects", "resources", "services", "ui", "virtual_interfaces"];

/// Go `pluginManifestStaticFields`.
pub const PLUGIN_MANIFEST_STATIC_FIELDS: &[&str] =
    &["api_version", "compatibility", "conflicts", "control", "dependencies", "description", "id", "kind", "name", "stability", "version"];

/// `strings.TrimSpace(strings.ToLower(value))`.
pub(crate) fn trim_lower(value: &str) -> String {
    go_trim_space(&to_lower(value)).to_string()
}

fn wrap(prefix: impl std::fmt::Display, err: anyhow::Error) -> anyhow::Error {
    anyhow!("{prefix}: {err:#}")
}

// ---- JSON ----

go_json_struct! {
    /// Go `rawPluginManifest` (the method-less copy UnmarshalJSON decodes
    /// into); also the encoding of PluginManifest, which has no MarshalJSON.
    #[derive(Debug, Clone, Default)]
    struct RawPluginManifest ["app.rawPluginManifest"] {
        api_version: String => "api_version",
        id: String => "id",
        name: String => "name",
        version: String => "version",
        description: String => "description" [omitempty],
        kind: String => "kind",
        stability: String => "stability" [omitempty],
        compatibility: Option<Box<PluginCompatibility>> => "compatibility" [omitempty],
        dependencies: GoSlice<PluginDependency> => "dependencies" [omitempty],
        conflicts: GoSlice<PluginConflict> => "conflicts" [omitempty],
        control: Option<Box<PluginControl>> => "control" [omitempty],
    }
}

impl From<RawPluginManifest> for PluginManifest {
    fn from(raw: RawPluginManifest) -> PluginManifest {
        PluginManifest {
            api_version: raw.api_version,
            id: raw.id,
            name: raw.name,
            version: raw.version,
            description: raw.description,
            kind: raw.kind,
            stability: raw.stability,
            compatibility: raw.compatibility,
            dependencies: raw.dependencies,
            conflicts: raw.conflicts,
            control: raw.control,
        }
    }
}

impl From<&PluginManifest> for RawPluginManifest {
    fn from(m: &PluginManifest) -> RawPluginManifest {
        RawPluginManifest {
            api_version: m.api_version.clone(),
            id: m.id.clone(),
            name: m.name.clone(),
            version: m.version.clone(),
            description: m.description.clone(),
            kind: m.kind.clone(),
            stability: m.stability.clone(),
            compatibility: m.compatibility.clone(),
            dependencies: m.dependencies.clone(),
            conflicts: m.conflicts.clone(),
            control: m.control.clone(),
        }
    }
}

impl Marshal for PluginManifest {
    fn marshal_json(&self, e: &mut EncodeState) -> json::Result<()> {
        RawPluginManifest::from(self).marshal_json(e)
    }

    fn is_zero_value(&self) -> bool {
        RawPluginManifest::from(self).is_zero_value()
    }
}

impl Unmarshal for PluginManifest {
    /// Go `(*PluginManifest).UnmarshalJSON`: duplicate keys, runtime-owned
    /// and unknown top-level fields are rejected, nested objects decode
    /// with DisallowUnknownFields.
    fn unmarshal_json(&mut self, d: &mut DecodeState<'_>) -> json::Result<()> {
        let data = d.raw_value();
        *self = decode_plugin_manifest(data).map_err(|err| match err.downcast::<json::Error>() {
            Ok(err) => err,
            Err(err) => json::Error::msg(format!("{err:#}")),
        })?;
        Ok(())
    }

    fn go_type_name() -> std::borrow::Cow<'static, str> {
        std::borrow::Cow::Borrowed("app.PluginManifest")
    }
}

/// The body of Go's `PluginManifest.UnmarshalJSON` on one JSON value.
fn decode_plugin_manifest(data: &[u8]) -> Result<PluginManifest> {
    reject_plugin_duplicate_json_keys(data)?;
    let mut fields: GoMap<String, RawJson> = GoMap::nil();
    json::unmarshal(data, &mut fields)?;
    for field in fields.keys() {
        if PLUGIN_MANIFEST_RUNTIME_FIELDS.contains(&field.as_str()) {
            return Err(anyhow!("manifest field {} is runtime-owned; declare it under control.register instead", quote(field)));
        }
        if !PLUGIN_MANIFEST_STATIC_FIELDS.contains(&field.as_str()) {
            return Err(anyhow!("unknown manifest field {}", quote(field)));
        }
    }
    let mut raw = RawPluginManifest::default();
    let mut decoder = Decoder::new(data);
    decoder.disallow_unknown_fields();
    decoder.decode(&mut raw)?;
    Ok(raw.into())
}

/// Go `json.Unmarshal(data, &manifest)` for a PluginManifest.
pub fn unmarshal_plugin_manifest(data: &[u8]) -> Result<PluginManifest> {
    let mut manifest = PluginManifest::default();
    json::unmarshal(data, &mut manifest)?;
    Ok(manifest)
}

impl LoadedPlugin {
    /// Go `LoadedPlugin{PluginManifest: manifest}`.
    pub fn from_manifest(manifest: PluginManifest) -> LoadedPlugin {
        let mut plugin = LoadedPlugin::default();
        plugin.set_manifest(manifest);
        plugin
    }

    /// Go `plugin.PluginManifest` (a copy).
    pub fn manifest(&self) -> PluginManifest {
        PluginManifest {
            api_version: self.plugin_manifest_api_version.clone(),
            id: self.plugin_manifest_id.clone(),
            name: self.plugin_manifest__name.clone(),
            version: self.plugin_manifest__version.clone(),
            description: self.plugin_manifest__description.clone(),
            kind: self.plugin_manifest__kind.clone(),
            stability: self.plugin_manifest__stability.clone(),
            compatibility: self.plugin_manifest__compatibility.clone(),
            dependencies: self.plugin_manifest__dependencies.clone(),
            conflicts: self.plugin_manifest__conflicts.clone(),
            control: self.plugin_manifest__control.clone(),
        }
    }

    /// Go `plugin.PluginManifest = manifest`.
    pub fn set_manifest(&mut self, m: PluginManifest) {
        self.plugin_manifest_api_version = m.api_version;
        self.plugin_manifest_id = m.id;
        self.plugin_manifest__name = m.name;
        self.plugin_manifest__version = m.version;
        self.plugin_manifest__description = m.description;
        self.plugin_manifest__kind = m.kind;
        self.plugin_manifest__stability = m.stability;
        self.plugin_manifest__compatibility = m.compatibility;
        self.plugin_manifest__dependencies = m.dependencies;
        self.plugin_manifest__conflicts = m.conflicts;
        self.plugin_manifest__control = m.control;
    }

    /// Go `plugin.ID`.
    pub fn id(&self) -> &str {
        &self.plugin_manifest_id
    }

    /// Go `plugin.Version`.
    pub fn version(&self) -> &str {
        &self.plugin_manifest__version
    }

    /// Go `plugin.Control`.
    pub fn control(&self) -> Option<&PluginControl> {
        self.plugin_manifest__control.as_deref()
    }
}

// ---- manifest ----

/// Go `normalizePluginManifest`.
pub fn normalize_plugin_manifest(manifest: &mut PluginManifest) -> Result<()> {
    manifest.api_version = trim_lower(&manifest.api_version);
    if manifest.api_version.is_empty() {
        manifest.api_version = PLUGIN_API_VERSION_V1.to_string();
    }
    if manifest.api_version != PLUGIN_API_VERSION_V1 {
        return Err(anyhow!("unsupported api_version {}", quote(&manifest.api_version)));
    }

    manifest.id = trim_lower(&manifest.id);
    if !plugin_id_matches(&manifest.id) {
        return Err(anyhow!("id must match {PLUGIN_ID_PATTERN}"));
    }
    if reserved_builtin_plugin_id(&manifest.id) {
        return Err(anyhow!("id {} is reserved for the built-in Veer pipeline", quote(&manifest.id)));
    }

    manifest.name = go_trim_space(&manifest.name).to_string();
    if manifest.name.is_empty() {
        return Err(anyhow!("name is required"));
    }
    manifest.version = go_trim_space(&manifest.version).to_string();
    if manifest.version.is_empty() {
        return Err(anyhow!("version is required"));
    }
    manifest.version = normalize_plugin_semantic_version(&manifest.version).map_err(|err| wrap("version", err))?;
    manifest.description = go_trim_space(&manifest.description).to_string();
    manifest.kind = trim_lower(&manifest.kind);
    if manifest.kind.is_empty() {
        manifest.kind = "pipeline".to_string();
    }
    if !valid_plugin_kind(&manifest.kind) {
        return Err(anyhow!("kind must be one of pipeline, control, ui"));
    }
    manifest.stability = trim_lower(&manifest.stability);
    if manifest.stability.is_empty() {
        manifest.stability = PLUGIN_STABILITY_LAB.to_string();
    }
    if !valid_plugin_stability(&manifest.stability) {
        return Err(anyhow!("stability must be one of lab, preview, stable, deprecated"));
    }
    normalize_plugin_compatibility(manifest.compatibility.as_deref_mut()).map_err(|err| wrap("compatibility", err))?;
    normalize_plugin_dependencies(&manifest.id, &mut manifest.dependencies).map_err(|err| wrap("dependencies", err))?;
    normalize_plugin_conflicts(&manifest.id, &mut manifest.conflicts).map_err(|err| wrap("conflicts", err))?;
    validate_plugin_relationship_overlap(&manifest.dependencies, &manifest.conflicts)?;

    if let Some(control) = manifest.control.as_deref_mut() {
        normalize_plugin_control(control).map_err(|err| wrap("control", err))?;
        if control.main.is_empty() && control.library.is_empty() && control.register.is_none() && control.permissions.is_empty() {
            manifest.control = None;
        }
    }
    Ok(())
}

/// Go `normalizePluginControl`.
pub fn normalize_plugin_control(control: &mut PluginControl) -> Result<()> {
    control.main = normalize_plugin_relative_path(&control.main).map_err(|err| wrap("main", err))?;
    control.sha256 = trim_lower(&control.sha256);
    if !control.library.is_empty() || (control.main.is_empty() && control.register.is_some()) {
        normalize_plugin_native_control(control)?;
    } else {
        if control.main.is_empty() {
            return Err(anyhow!("main or library is required"));
        }
        if !control.sha256.is_empty() && !plugin_hash_matches(&control.sha256) {
            return Err(anyhow!("sha256 must be a lowercase 64-character hex digest"));
        }
        if !control.worker.is_empty() || control.upgrade_state || control.register.is_some() {
            return Err(anyhow!("worker, upgrade_state and register require a native library"));
        }
    }
    control.resolved_sha256 = String::new();
    let permissions = normalize_plugin_tokens(&control.permissions, "permission")?;
    for permission in permissions.iter() {
        if !valid_plugin_control_permission(permission) {
            return Err(anyhow!(
                "permission {} must be one of blob, crypto, ebpf.load, ebpf.map_read, ebpf.map_write, event, exec, files, hook.attach, kv, metrics, net.admin, net.dns, net.http, net.l2, net.namespace, net.tcp, net.tuntap, net.udp, operation, plugin.action, plugin.event, plugin.register, plugin.resource, resource, secret, timer, ui, worker",
                quote(permission)
            ));
        }
    }
    control.permissions = permissions;
    let has = |name: &str| control.permissions.iter().any(|p| p == name);
    normalize_plugin_resource_access(&mut control.resource_access).map_err(|err| wrap("resource_access", err))?;
    if !control.resource_access.is_empty() && !has("plugin.resource") {
        return Err(anyhow!("resource_access requires plugin.resource permission"));
    }
    normalize_plugin_action_access(&mut control.action_access).map_err(|err| wrap("action_access", err))?;
    if !control.action_access.is_empty() && !has("plugin.action") {
        return Err(anyhow!("action_access requires plugin.action permission"));
    }
    normalize_plugin_event_access(&mut control.event_access).map_err(|err| wrap("event_access", err))?;
    if !control.event_access.is_empty() {
        if !has("plugin.event") {
            return Err(anyhow!("event_access requires plugin.event permission"));
        }
        if !has("event") || !has("worker") {
            return Err(anyhow!("event_access requires event and worker permissions"));
        }
    }
    crate::plugin_file_store::normalize_plugin_file_areas(&mut control.files).map_err(|err| wrap("files", err))?;
    if !control.files.is_empty() && !has("files") {
        return Err(anyhow!("files requires files permission"));
    }
    normalize_plugin_net_access(&mut control.net_access).map_err(|err| wrap("net_access", err))?;
    control.namespace_access = normalize_plugin_namespace_patterns(&control.namespace_access).map_err(|err| wrap("namespace_access", err))?;
    let has_net_admin = has("net.admin");
    let has_net_dns = has("net.dns");
    let has_net_http = has("net.http");
    let has_net_icmp = has("net.icmp");
    let has_net_l2 = has("net.l2");
    let has_net_tcp = has("net.tcp");
    let has_net_udp = has("net.udp");
    let has_net_namespace = has("net.namespace");
    let has_net_tuntap = has("net.tuntap");
    if (has_net_admin || has_net_dns || has_net_http || has_net_icmp || has_net_l2 || has_net_tcp || has_net_udp || has_net_tuntap) && control.net_access.is_empty() {
        return Err(anyhow!("net_access is required when a network data or administration permission is declared"));
    }
    if (has_net_namespace || has_net_tuntap) && control.namespace_access.is_empty() {
        return Err(anyhow!("namespace_access is required when net.namespace or net.tuntap permission is declared"));
    }
    if !control.namespace_access.is_empty() && !has_net_namespace && !has_net_tuntap {
        return Err(anyhow!("namespace_access requires net.namespace or net.tuntap permission"));
    }
    for access in control.net_access.iter() {
        for operation in access.operations.iter() {
            let needed = match operation.as_str() {
                "dns" => Some((has_net_dns, "net.dns")),
                "http" => Some((has_net_http, "net.http")),
                "icmp" => Some((has_net_icmp, "net.icmp")),
                "l2" => Some((has_net_l2, "net.l2")),
                "udp" => Some((has_net_udp, "net.udp")),
                "tcp" => Some((has_net_tcp, "net.tcp")),
                "tuntap" => Some((has_net_tuntap, "net.tuntap")),
                _ => None,
            };
            match needed {
                Some((true, _)) => {}
                Some((false, permission)) => {
                    return Err(anyhow!("net_access operation {} requires {permission} permission", quote(operation)));
                }
                None if !has_net_admin => {
                    return Err(anyhow!("net_access operation {} requires net.admin permission", quote(operation)));
                }
                None => {}
            }
        }
    }
    Ok(())
}

fn contains_any(value: &str, chars: &str) -> bool {
    value.chars().any(|c| chars.contains(c))
}

/// Go `normalizePluginNamespacePatterns`.
pub fn normalize_plugin_namespace_patterns(values: &[String]) -> Result<GoSlice<String>> {
    if values.is_empty() {
        return Ok(GoSlice::nil());
    }
    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(values.len());
    for value in values {
        let value = trim_lower(value);
        if value.is_empty() {
            continue;
        }
        if value.len() > 63 || value.contains('\0') || contains_any(&value, "/\\ \t\r\n") {
            return Err(anyhow!("namespace pattern {} contains invalid characters or exceeds 63 bytes", quote(&value)));
        }
        for part in value.split('*') {
            if !part.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-' || c == '.') {
                return Err(anyhow!("namespace pattern {} contains invalid characters", quote(&value)));
            }
        }
        if value == "." || value == ".." {
            return Err(anyhow!("namespace pattern {} is reserved", quote(&value)));
        }
        if seen.insert(value.clone()) {
            out.push(value);
        }
    }
    if out.is_empty() {
        return Err(anyhow!("namespace patterns cannot be empty"));
    }
    out.sort();
    Ok(GoSlice::from_vec(out))
}

/// Go `normalizePluginResourceAccess`.
pub fn normalize_plugin_resource_access(access: &mut GoSlice<PluginResourceAccess>) -> Result<()> {
    if access.is_empty() {
        return Ok(());
    }
    let mut seen = HashSet::new();
    for (i, item) in access.iter_mut().enumerate() {
        item.plugin = trim_lower(&item.plugin);
        if !plugin_id_matches(&item.plugin) {
            return Err(anyhow!("[{i}].plugin must match {PLUGIN_ID_PATTERN}"));
        }
        if reserved_builtin_plugin_id(&item.plugin) {
            return Err(anyhow!("[{i}].plugin {} is reserved for the built-in Veer pipeline", quote(&item.plugin)));
        }
        item.resource = trim_lower(&item.resource);
        if plugin_control_reserved_resource_id(&item.resource) {
            return Err(anyhow!("[{i}].resource {} is reserved for plugin control internals", quote(&item.resource)));
        }
        if !plugin_token_matches(&item.resource) {
            return Err(anyhow!("[{i}].resource must match {PLUGIN_TOKEN_PATTERN}"));
        }
        item.methods = normalize_plugin_resource_access_methods(&item.methods).map_err(|err| wrap(format!("[{i}].methods"), err))?;
        let key = format!("{}/{}", item.plugin, item.resource);
        if !seen.insert(key.clone()) {
            return Err(anyhow!("[{i}]: duplicate resource access {key}"));
        }
    }
    access.sort_by(|a, b| (&a.plugin, &a.resource).cmp(&(&b.plugin, &b.resource)));
    Ok(())
}

/// Go `normalizePluginResourceAccessMethods`.
pub fn normalize_plugin_resource_access_methods(values: &[String]) -> Result<GoSlice<String>> {
    if values.is_empty() {
        return Err(anyhow!("methods cannot be empty"));
    }
    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(values.len());
    for value in values {
        let value = trim_lower(value);
        if value.is_empty() {
            continue;
        }
        if !valid_plugin_resource_method(&value) {
            return Err(anyhow!("method {} must be one of list, get, create, update, delete", quote(&value)));
        }
        if seen.insert(value.clone()) {
            out.push(value);
        }
    }
    if out.is_empty() {
        return Err(anyhow!("methods cannot be empty"));
    }
    out.sort();
    Ok(GoSlice::from_vec(out))
}

/// Go `normalizePluginActionAccess`.
pub fn normalize_plugin_action_access(access: &mut GoSlice<PluginActionAccess>) -> Result<()> {
    if access.is_empty() {
        return Ok(());
    }
    let mut seen = HashSet::new();
    for (i, item) in access.iter_mut().enumerate() {
        item.plugin = trim_lower(&item.plugin);
        if !plugin_id_matches(&item.plugin) {
            return Err(anyhow!("[{i}].plugin must match {PLUGIN_ID_PATTERN}"));
        }
        if reserved_builtin_plugin_id(&item.plugin) {
            return Err(anyhow!("[{i}].plugin {} is reserved for the built-in Veer pipeline", quote(&item.plugin)));
        }
        item.actions = normalize_plugin_action_access_actions(&item.actions).map_err(|err| wrap(format!("[{i}].actions"), err))?;
        for action in item.actions.iter() {
            let key = format!("{}/{action}", item.plugin);
            if !seen.insert(key.clone()) {
                return Err(anyhow!("[{i}]: duplicate action access {key}"));
            }
        }
    }
    access.sort_by(|a, b| (&a.plugin, a.actions.join(",")).cmp(&(&b.plugin, b.actions.join(","))));
    Ok(())
}

/// Go `normalizePluginActionAccessActions`.
pub fn normalize_plugin_action_access_actions(values: &[String]) -> Result<GoSlice<String>> {
    if values.is_empty() {
        return Err(anyhow!("actions cannot be empty"));
    }
    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(values.len());
    for value in values {
        let value = trim_lower(value);
        if value.is_empty() {
            continue;
        }
        if !plugin_token_matches(&value) {
            return Err(anyhow!("action must match {PLUGIN_TOKEN_PATTERN}"));
        }
        if seen.insert(value.clone()) {
            out.push(value);
        }
    }
    if out.is_empty() {
        return Err(anyhow!("actions cannot be empty"));
    }
    out.sort();
    Ok(GoSlice::from_vec(out))
}

/// Go `normalizePluginEventAccess`.
pub fn normalize_plugin_event_access(access: &mut GoSlice<PluginEventAccess>) -> Result<()> {
    if access.is_empty() {
        return Ok(());
    }
    if access.len() > PLUGIN_EVENT_MAX_ACCESS_ENTRIES {
        return Err(anyhow!("cannot contain more than {PLUGIN_EVENT_MAX_ACCESS_ENTRIES} entries"));
    }
    let mut seen = HashSet::new();
    let mut topic_count = 0usize;
    for (i, item) in access.iter_mut().enumerate() {
        item.plugin = trim_lower(&item.plugin);
        if !plugin_id_matches(&item.plugin) {
            return Err(anyhow!("[{i}].plugin must match {PLUGIN_ID_PATTERN}"));
        }
        if reserved_builtin_plugin_id(&item.plugin) {
            return Err(anyhow!("[{i}].plugin {} is reserved for the built-in Veer pipeline", quote(&item.plugin)));
        }
        if item.topic_prefixes.is_empty() {
            return Err(anyhow!("[{i}].topic_prefixes cannot be empty"));
        }
        // Go: topicCount > max-len (int arithmetic; may go negative).
        if topic_count as i64 > PLUGIN_EVENT_MAX_ACCESS_TOPICS as i64 - item.topic_prefixes.len() as i64 {
            return Err(anyhow!("topic_prefixes cannot contain more than {PLUGIN_EVENT_MAX_ACCESS_TOPICS} entries in total"));
        }
        topic_count += item.topic_prefixes.len();
        let mut prefixes = Vec::with_capacity(item.topic_prefixes.len());
        for (j, value) in item.topic_prefixes.iter().enumerate() {
            let prefix = normalize_plugin_event_topic(value);
            if prefix == PLUGIN_EVENT_TOPIC_PLUGIN_LIFECYCLE {
                return Err(anyhow!("[{i}].topic_prefixes[{j}] {} is reserved for the Veer lifecycle event", quote(&prefix)));
            }
            match plugin_custom_event_source(&prefix) {
                Some(source) if source == item.plugin => {}
                _ => return Err(anyhow!("[{i}].topic_prefixes[{j}] must be plugin.{} or one of its child topics", item.plugin)),
            }
            let key = format!("{}\0{prefix}", item.plugin);
            if !seen.insert(key) {
                return Err(anyhow!("[{i}].topic_prefixes[{j}]: duplicate event access {prefix}"));
            }
            prefixes.push(prefix);
        }
        prefixes.sort();
        item.topic_prefixes = GoSlice::from_vec(prefixes);
    }
    access.sort_by(|a, b| (&a.plugin, a.topic_prefixes.join(",")).cmp(&(&b.plugin, b.topic_prefixes.join(","))));
    Ok(())
}

/// Go `normalizePluginNetAccess`.
pub fn normalize_plugin_net_access(access: &mut GoSlice<PluginNetAccess>) -> Result<()> {
    if access.is_empty() {
        return Ok(());
    }
    if access.len() > PLUGIN_NET_ACCESS_MAX_ENTRIES {
        return Err(anyhow!("cannot contain more than {PLUGIN_NET_ACCESS_MAX_ENTRIES} entries"));
    }
    let mut seen = HashSet::new();
    for (i, item) in access.iter_mut().enumerate() {
        let interfaces = normalize_plugin_interface_patterns(&item.interfaces).map_err(|err| wrap(format!("[{i}].interfaces"), err))?;
        let operations = normalize_plugin_net_operations(&item.operations).map_err(|err| wrap(format!("[{i}].operations"), err))?;
        item.interfaces = interfaces;
        item.operations = operations;
        item.remote_hosts = normalize_plugin_remote_hosts(&item.remote_hosts).map_err(|err| wrap(format!("[{i}].remote_hosts"), err))?;
        item.remote_cidrs = normalize_plugin_remote_cidrs(&item.remote_cidrs).map_err(|err| wrap(format!("[{i}].remote_cidrs"), err))?;
        item.remote_ports = normalize_plugin_remote_ports(&item.remote_ports).map_err(|err| wrap(format!("[{i}].remote_ports"), err))?;
        if !item.remote_hosts.is_empty() {
            if let Some(operation) = item.operations.iter().find(|op| *op == "tcp" || *op == "udp" || *op == "icmp") {
                return Err(anyhow!("[{i}].remote_hosts cannot scope {operation} because the raw socket API requires IP addresses"));
            }
        }
        // ICMP has no ports: an entry with ports would never allow a probe.
        if !item.remote_ports.is_empty() && item.operations.iter().any(|op| op == "icmp") {
            return Err(anyhow!("[{i}].remote_ports cannot scope icmp, which has no ports; put icmp in an entry of its own"));
        }
        if (!item.remote_hosts.is_empty() || !item.remote_cidrs.is_empty() || !item.remote_ports.is_empty())
            && !plugin_net_operations_contain_remote_endpoint(&item.operations)
        {
            return Err(anyhow!("[{i}]: remote endpoint scope requires dns, http, icmp, tcp, or udp operation"));
        }
        let key = json::marshal_string(&*item).unwrap_or_default();
        if !seen.insert(key) {
            return Err(anyhow!("[{i}]: duplicate net access entry"));
        }
    }
    access.sort_by_cached_key(|item| json::marshal_string(item).unwrap_or_default());
    Ok(())
}

/// Go `normalizePluginRemoteHosts`.
pub fn normalize_plugin_remote_hosts(values: &[String]) -> Result<GoSlice<String>> {
    if values.len() > PLUGIN_NET_SCOPE_MAX_ENTRIES {
        return Err(anyhow!("cannot contain more than {PLUGIN_NET_SCOPE_MAX_ENTRIES} entries"));
    }
    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(values.len());
    for value in values {
        let value = to_lower(go_trim_space(value.strip_suffix('.').unwrap_or(value)));
        if value.is_empty() {
            continue;
        }
        if value == "*" {
            if seen.insert(value.clone()) {
                out.push(value);
            }
            continue;
        }
        if let Some(rest) = value.strip_prefix("*.") {
            if rest.contains('*') {
                return Err(anyhow!("host pattern {} may contain only one leading wildcard", quote(&value)));
            }
            if normalize_plugin_control_dns_name(rest, false).is_err() {
                return Err(anyhow!("host pattern {} is invalid", quote(&value)));
            }
        } else {
            if value.contains('*') {
                return Err(anyhow!("host pattern {} may use a wildcard only as the complete leftmost label", quote(&value)));
            }
            if normalize_plugin_control_dns_name(&value, false).is_err() {
                return Err(anyhow!("host {} is invalid", quote(&value)));
            }
        }
        if seen.insert(value.clone()) {
            out.push(value);
        }
    }
    out.sort();
    Ok(GoSlice::from_vec(out))
}

/// Go `netip.ParsePrefix(value)` (or `netip.PrefixFrom(netip.ParseAddr(value),
/// bitLen)` without a slash), rejecting IPv4-mapped IPv6 addresses, as
/// `prefix.Masked().String()`.
fn parse_plugin_remote_cidr(value: &str) -> Option<String> {
    let (addr, bits) = match value.rfind('/') {
        Some(i) => {
            let (addr, zone) = veer_sys::goip::parse_addr(&value[..i]).ok()?;
            if !zone.is_empty() {
                return None;
            }
            let bits = &value[i + 1..];
            // netip.ParsePrefix: no sign and no leading zero in the length.
            if bits.is_empty() || !bits.bytes().all(|b| b.is_ascii_digit()) || (bits.len() > 1 && bits.starts_with('0')) || bits.len() > 3 {
                return None;
            }
            (addr, bits.parse::<u32>().ok()?)
        }
        None => {
            let (addr, _zone) = veer_sys::goip::parse_addr(value).ok()?;
            let bits = if addr.is_ipv4() { 32 } else { 128 };
            (addr, bits)
        }
    };
    match addr {
        IpAddr::V4(v4) => {
            if bits > 32 {
                return None;
            }
            let mask = if bits == 0 { 0 } else { u32::MAX << (32 - bits) };
            Some(format!("{}/{bits}", std::net::Ipv4Addr::from(u32::from(v4) & mask)))
        }
        IpAddr::V6(v6) => {
            if bits > 128 || v6.to_ipv4_mapped().is_some() {
                return None;
            }
            let mask = if bits == 0 { 0 } else { u128::MAX << (128 - bits) };
            let masked = std::net::Ipv6Addr::from(u128::from(v6) & mask);
            Some(format!("{}/{bits}", veer_sys::goip::ipv6_string(&masked)))
        }
    }
}

/// Go `normalizePluginRemoteCIDRs`.
pub fn normalize_plugin_remote_cidrs(values: &[String]) -> Result<GoSlice<String>> {
    if values.len() > PLUGIN_NET_SCOPE_MAX_ENTRIES {
        return Err(anyhow!("cannot contain more than {PLUGIN_NET_SCOPE_MAX_ENTRIES} entries"));
    }
    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(values.len());
    for value in values {
        let value = go_trim_space(value);
        if value.is_empty() {
            continue;
        }
        let Some(normalized) = parse_plugin_remote_cidr(value) else {
            return Err(anyhow!("CIDR {} is invalid or non-canonical", quote(value)));
        };
        if seen.insert(normalized.clone()) {
            out.push(normalized);
        }
    }
    out.sort();
    Ok(GoSlice::from_vec(out))
}

/// Go `normalizePluginRemotePorts`.
pub fn normalize_plugin_remote_ports(values: &[i64]) -> Result<GoSlice<i64>> {
    if values.len() > PLUGIN_NET_SCOPE_MAX_ENTRIES {
        return Err(anyhow!("cannot contain more than {PLUGIN_NET_SCOPE_MAX_ENTRIES} entries"));
    }
    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(values.len());
    for &value in values {
        if !(1..=65535).contains(&value) {
            return Err(anyhow!("port {value} is outside 1..65535"));
        }
        if seen.insert(value) {
            out.push(value);
        }
    }
    out.sort();
    Ok(GoSlice::from_vec(out))
}

/// Go `pluginNetOperationsContainRemoteEndpoint`.
pub fn plugin_net_operations_contain_remote_endpoint(operations: &[String]) -> bool {
    operations.iter().any(|op| matches!(op.as_str(), "dns" | "http" | "icmp" | "tcp" | "udp"))
}

/// Go `normalizePluginInterfacePatterns`.
pub fn normalize_plugin_interface_patterns(values: &[String]) -> Result<GoSlice<String>> {
    if values.is_empty() {
        return Err(anyhow!("interfaces cannot be empty"));
    }
    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(values.len());
    for value in values {
        let value = go_trim_space(value);
        if value.is_empty() {
            continue;
        }
        if value.contains('\0') || contains_any(value, "/\\ \t\r\n") || value.len() > 64 {
            return Err(anyhow!("interface pattern {} contains invalid characters", quote(value)));
        }
        if !value.contains('*') && value.len() > LINUX_INTERFACE_NAME_MAX_BYTES {
            return Err(anyhow!("interface pattern {} exceeds {LINUX_INTERFACE_NAME_MAX_BYTES} bytes", quote(value)));
        }
        if seen.insert(value.to_string()) {
            out.push(value.to_string());
        }
    }
    if out.is_empty() {
        return Err(anyhow!("interfaces cannot be empty"));
    }
    out.sort();
    Ok(GoSlice::from_vec(out))
}

/// Go `normalizePluginNetOperations`.
pub fn normalize_plugin_net_operations(values: &[String]) -> Result<GoSlice<String>> {
    if values.is_empty() {
        return Err(anyhow!("operations cannot be empty"));
    }
    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(values.len());
    for value in values {
        let value = trim_lower(value);
        if value.is_empty() {
            continue;
        }
        if !valid_plugin_net_operation(&value) {
            return Err(anyhow!(
                "operation {} must be one of addr.write, bridge.fdb.read, dns, http, icmp, l2, link.create, link.delete, link.master, link.offload, link.read, link.state, neigh.read, neigh.write, qdisc.read, qdisc.write, route.write, rule.write, tcp, tuntap, udp",
                quote(&value)
            ));
        }
        if seen.insert(value.clone()) {
            out.push(value);
        }
    }
    if out.is_empty() {
        return Err(anyhow!("operations cannot be empty"));
    }
    out.sort();
    Ok(GoSlice::from_vec(out))
}

// ---- registration entries ----

/// Go `normalizePluginResource`.
pub fn normalize_plugin_resource(resource: &mut PluginResource) -> Result<()> {
    resource.id = trim_lower(&resource.id);
    if plugin_control_reserved_resource_id(&resource.id) {
        return Err(anyhow!("id {} is reserved for plugin control internals", quote(&resource.id)));
    }
    if !plugin_token_matches(&resource.id) {
        return Err(anyhow!("id must match {PLUGIN_TOKEN_PATTERN}"));
    }
    resource.description = go_trim_space(&resource.description).to_string();
    resource.methods = normalize_plugin_resource_methods(&resource.methods)?;
    if !resource.control_methods.is_nil() {
        resource.control_methods = normalize_plugin_resource_methods_explicit(&resource.control_methods, "control_methods")?;
    }
    resource.runtime_update = trim_lower(&resource.runtime_update);
    if resource.runtime_update.is_empty() {
        resource.runtime_update = "none".to_string();
    }
    if !valid_plugin_resource_runtime_update(&resource.runtime_update) {
        return Err(anyhow!("runtime_update must be one of none, manual, plugin_reconcile, runtime_apply"));
    }
    if resource.max_records <= 0 {
        resource.max_records = PLUGIN_RESOURCE_DEFAULT_MAX_RECORDS;
    }
    if resource.max_records > PLUGIN_RESOURCE_HARD_MAX_RECORDS {
        return Err(anyhow!("max_records exceeds {PLUGIN_RESOURCE_HARD_MAX_RECORDS}"));
    }
    if resource.max_record_bytes <= 0 {
        resource.max_record_bytes = PLUGIN_RESOURCE_DEFAULT_MAX_RECORD_BYTES;
    }
    if resource.max_record_bytes > PLUGIN_RESOURCE_HARD_MAX_RECORD_BYTES {
        return Err(anyhow!("max_record_bytes exceeds {PLUGIN_RESOURCE_HARD_MAX_RECORD_BYTES}"));
    }
    resource.secret_fields = normalize_plugin_tokens(&resource.secret_fields, "secret field")?;
    normalize_plugin_resource_schema(resource)
}

/// Go `normalizePluginResourceMethods`.
pub fn normalize_plugin_resource_methods(values: &[String]) -> Result<GoSlice<String>> {
    if values.is_empty() {
        return normalize_plugin_resource_methods_explicit(&["list".to_string()], "methods");
    }
    normalize_plugin_resource_methods_explicit(values, "methods")
}

/// Go `normalizePluginResourceMethodsExplicit`.
pub fn normalize_plugin_resource_methods_explicit(values: &[String], label: &str) -> Result<GoSlice<String>> {
    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(values.len());
    for value in values {
        let value = trim_lower(value);
        if value.is_empty() {
            continue;
        }
        if !valid_plugin_resource_method(&value) {
            return Err(anyhow!("method {} must be one of list, get, create, update, delete", quote(&value)));
        }
        if seen.insert(value.clone()) {
            out.push(value);
        }
    }
    if out.is_empty() {
        return Err(anyhow!("{label} cannot be empty"));
    }
    out.sort();
    Ok(GoSlice::from_vec(out))
}

/// An action's `read_only`: the plugin runs it in read-only mode with the
/// flag set (not in Go).
pub const PLUGIN_ACTION_READ_ONLY_PLUGIN: &str = "plugin";

/// Go `normalizePluginAction`.
pub fn normalize_plugin_action(action: &mut PluginAction) -> Result<()> {
    action.id = trim_lower(&action.id);
    if !plugin_token_matches(&action.id) {
        return Err(anyhow!("id must match {PLUGIN_TOKEN_PATTERN}"));
    }
    action.description = go_trim_space(&action.description).to_string();
    action.runtime_update = trim_lower(&action.runtime_update);
    if action.runtime_update.is_empty() {
        action.runtime_update = "none".to_string();
    }
    if !valid_plugin_action_runtime_update(&action.runtime_update) {
        return Err(anyhow!("runtime_update must be one of none, plugin_reconcile, runtime_apply, runtime_query"));
    }
    action.read_only = trim_lower(&action.read_only);
    match action.read_only.as_str() {
        "" => {}
        PLUGIN_ACTION_READ_ONLY_PLUGIN if action.runtime_update == "runtime_apply" => {}
        PLUGIN_ACTION_READ_ONLY_PLUGIN => return Err(anyhow!("read_only \"plugin\" requires runtime_update runtime_apply (a runtime query always runs)")),
        _ => return Err(anyhow!("read_only must be empty or \"plugin\"")),
    }
    if action.max_payload_bytes <= 0 {
        action.max_payload_bytes = PLUGIN_ACTION_DEFAULT_MAX_PAYLOAD_BYTES;
    }
    if action.max_payload_bytes > PLUGIN_ACTION_HARD_MAX_PAYLOAD_BYTES {
        return Err(anyhow!("max_payload_bytes exceeds {PLUGIN_ACTION_HARD_MAX_PAYLOAD_BYTES}"));
    }
    crate::plugin_action_schema::normalize_plugin_action_schemas(action)
}

/// Go `normalizePluginObject`.
pub fn normalize_plugin_object(object: &mut PluginObject) -> Result<()> {
    object.id = trim_lower(&object.id);
    if !plugin_id_matches(&object.id) {
        return Err(anyhow!("id must match {PLUGIN_ID_PATTERN}"));
    }
    object.path = go_trim_space(&object.path).to_string();
    object.selected_arch = String::new();
    if !object.path.is_empty() && !object.path.starts_with("builtin:") {
        let clean = normalize_plugin_relative_path(&object.path).map_err(|err| wrap("path", err))?;
        if clean.is_empty() {
            return Err(anyhow!("path is required"));
        }
        object.path = clean;
    }
    object.sha256 = trim_lower(&object.sha256);
    if object.path.is_empty() && !object.sha256.is_empty() {
        return Err(anyhow!("sha256 requires path when no fallback object is declared"));
    }
    if !object.sha256.is_empty() && !plugin_hash_matches(&object.sha256) {
        return Err(anyhow!("sha256 must be a lowercase 64-character hex digest"));
    }
    if object.variants.len() > 16 {
        return Err(anyhow!("variants exceed the limit of 16"));
    }
    let mut seen_architectures = HashSet::new();
    for (i, variant) in object.variants.iter_mut().enumerate() {
        variant.architecture = normalize_plugin_object_architecture(&variant.architecture);
        if !plugin_token_matches(&variant.architecture) {
            return Err(anyhow!("variants[{i}].architecture must match {PLUGIN_TOKEN_PATTERN}"));
        }
        if !seen_architectures.insert(variant.architecture.clone()) {
            return Err(anyhow!("variants[{i}]: duplicate architecture {}", quote(&variant.architecture)));
        }
        let clean = normalize_plugin_relative_path(go_trim_space(&variant.path)).map_err(|err| wrap(format!("variants[{i}].path"), err))?;
        if clean.is_empty() {
            return Err(anyhow!("variants[{i}].path is required"));
        }
        variant.path = clean;
        variant.sha256 = trim_lower(&variant.sha256);
        if !variant.sha256.is_empty() && !plugin_hash_matches(&variant.sha256) {
            return Err(anyhow!("variants[{i}].sha256 must be a lowercase 64-character hex digest"));
        }
    }
    if object.path.is_empty() && object.variants.is_empty() {
        return Err(anyhow!("path or variants is required"));
    }
    object.description = go_trim_space(&object.description).to_string();

    let mut seen_programs = HashSet::new();
    let mut dataplane_engine = String::new();
    for (i, program) in object.programs.iter_mut().enumerate() {
        normalize_plugin_object_program(program).map_err(|err| wrap(format!("programs[{i}]"), err))?;
        if !seen_programs.insert(program.id.clone()) {
            return Err(anyhow!("programs[{i}]: duplicate id {}", quote(&program.id)));
        }
        let engine = program.r#type.as_str();
        if engine == "control" {
            continue;
        }
        if dataplane_engine.is_empty() {
            dataplane_engine = engine.to_string();
            continue;
        }
        if engine != dataplane_engine {
            // An xdp hook's tc_fallback lives in the object of its xdp
            // program, so the two share every map.
            if (dataplane_engine == KERNEL_ENGINE_XDP && engine == KERNEL_ENGINE_TC) || (dataplane_engine == KERNEL_ENGINE_TC && engine == KERNEL_ENGINE_XDP) {
                continue;
            }
            return Err(anyhow!(
                "programs[{i}]: one object cannot mix {dataplane_engine} and {engine} dataplane programs; split them into separate objects"
            ));
        }
    }
    if object.state_maps.len() > PLUGIN_OBJECT_STATE_MAP_LIMIT {
        return Err(anyhow!("state_maps exceed the limit of {PLUGIN_OBJECT_STATE_MAP_LIMIT}"));
    }
    let mut seen_state_maps = HashSet::new();
    for (i, state_map) in object.state_maps.iter_mut().enumerate() {
        state_map.name = go_trim_space(&state_map.name).to_string();
        if !plugin_bpf_map_matches(&state_map.name) {
            return Err(anyhow!("state_maps[{i}].name must match {PLUGIN_BPF_MAP_PATTERN}"));
        }
        if plugin_control_reserved_map_name(&state_map.name) {
            return Err(anyhow!("state_maps[{i}].name {} is reserved by Veer", quote(&state_map.name)));
        }
        if !seen_state_maps.insert(state_map.name.clone()) {
            return Err(anyhow!("state_maps[{i}]: duplicate map {}", quote(&state_map.name)));
        }
        state_map.policy = trim_lower(&state_map.policy);
        state_map.migrate_from = go_trim_space(&state_map.migrate_from).to_string();
        match state_map.policy.as_str() {
            PLUGIN_OBJECT_MAP_PRESERVE => {
                if state_map.schema_version < 1 || state_map.schema_version > PLUGIN_OBJECT_MAP_SCHEMA_VERSION_MAX {
                    return Err(anyhow!(
                        "state_maps[{i}].schema_version must be between 1 and {PLUGIN_OBJECT_MAP_SCHEMA_VERSION_MAX} for preserve policy"
                    ));
                }
                if !state_map.migrate_from.is_empty() {
                    return Err(anyhow!("state_maps[{i}].migrate_from is only valid for migrate policy"));
                }
            }
            PLUGIN_OBJECT_MAP_RESET => {
                if state_map.schema_version != 0 {
                    return Err(anyhow!("state_maps[{i}].schema_version must be omitted for reset policy"));
                }
                if !state_map.migrate_from.is_empty() {
                    return Err(anyhow!("state_maps[{i}].migrate_from is only valid for migrate policy"));
                }
            }
            PLUGIN_OBJECT_MAP_MIGRATE => {
                if state_map.schema_version < 1 || state_map.schema_version > PLUGIN_OBJECT_MAP_SCHEMA_VERSION_MAX {
                    return Err(anyhow!(
                        "state_maps[{i}].schema_version must be between 1 and {PLUGIN_OBJECT_MAP_SCHEMA_VERSION_MAX} for migrate policy"
                    ));
                }
                if !plugin_bpf_map_matches(&state_map.migrate_from) || state_map.migrate_from == state_map.name {
                    return Err(anyhow!("state_maps[{i}].migrate_from must name a different declared state map"));
                }
                if plugin_control_reserved_map_name(&state_map.migrate_from) {
                    return Err(anyhow!("state_maps[{i}].migrate_from {} is reserved by Veer", quote(&state_map.migrate_from)));
                }
            }
            _ => return Err(anyhow!("state_maps[{i}].policy must be preserve, migrate, or reset")),
        }
    }
    let contracts: BTreeMap<String, PluginObjectStateMap> = object.state_maps.iter().map(|m| (m.name.clone(), m.clone())).collect();
    for (i, state_map) in object.state_maps.iter().enumerate() {
        if state_map.policy != PLUGIN_OBJECT_MAP_MIGRATE {
            continue;
        }
        let source = contracts.get(&state_map.migrate_from);
        let Some(source) = source.filter(|source| source.policy == PLUGIN_OBJECT_MAP_PRESERVE) else {
            return Err(anyhow!("state_maps[{i}].migrate_from {} must be declared with preserve policy", quote(&state_map.migrate_from)));
        };
        if source.schema_version >= state_map.schema_version {
            return Err(anyhow!(
                "state_maps[{i}] migration schema_version {} must be greater than source {} version {}",
                state_map.schema_version,
                source.name,
                source.schema_version
            ));
        }
    }
    object.state_maps.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(())
}

/// Go `pluginObjectStateMapsEqual`.
pub fn plugin_object_state_maps_equal(left: &[PluginObjectStateMap], right: &[PluginObjectStateMap]) -> bool {
    left.len() == right.len()
        && left.iter().zip(right).all(|(a, b)| {
            a.name == b.name && a.policy == b.policy && a.schema_version == b.schema_version && a.migrate_from == b.migrate_from
        })
}

/// Go `normalizePluginObjectArchitecture`.
pub fn normalize_plugin_object_architecture(value: &str) -> String {
    let value = trim_lower(value);
    match value.as_str() {
        "x86_64" | "x64" => "amd64".to_string(),
        "aarch64" => "arm64".to_string(),
        "armv6" | "armv6l" | "armv7" | "armv7l" | "armhf" => "arm".to_string(),
        _ => value,
    }
}

/// Go `normalizePluginObjectProgram`.
pub fn normalize_plugin_object_program(program: &mut PluginObjectProgram) -> Result<()> {
    program.id = trim_lower(&program.id);
    if !plugin_id_matches(&program.id) {
        return Err(anyhow!("id must match {PLUGIN_ID_PATTERN}"));
    }
    program.section = go_trim_space(&program.section).to_string();
    if program.section.is_empty() {
        return Err(anyhow!("section is required"));
    }
    if program.section.contains('\0') || program.section.len() > 128 {
        return Err(anyhow!("section contains invalid characters"));
    }
    program.r#type = trim_lower(&program.r#type);
    if program.r#type.is_empty() {
        program.r#type = KERNEL_ENGINE_TC.to_string();
    }
    if !valid_plugin_object_program_type(&program.r#type) {
        return Err(anyhow!("type must be one of tc, xdp, netfilter, control"));
    }
    Ok(())
}

/// Go `normalizePluginVirtualInterface`.
pub fn normalize_plugin_virtual_interface(vif: &mut PluginVirtualInterface) -> Result<()> {
    vif.id = trim_lower(&vif.id);
    if !plugin_id_matches(&vif.id) {
        return Err(anyhow!("id must match {PLUGIN_ID_PATTERN}"));
    }
    vif.r#type = trim_lower(&vif.r#type);
    if vif.r#type.is_empty() {
        vif.r#type = "logical".to_string();
    }
    if !plugin_token_matches(&vif.r#type) {
        return Err(anyhow!("type must match {PLUGIN_TOKEN_PATTERN}"));
    }
    vif.description = go_trim_space(&vif.description).to_string();
    Ok(())
}

fn check_program_ref(value: &str, label: &str) -> Result<()> {
    if value.contains('\0') || value.len() > 160 {
        return Err(anyhow!("{label} contains invalid characters"));
    }
    if parse_plugin_program_ref(value).is_none() {
        return Err(anyhow!("{label} must use object:program"));
    }
    Ok(())
}

/// Go `normalizePluginHook`.
pub fn normalize_plugin_hook(hook: &mut PluginHook) -> Result<()> {
    hook.id = trim_lower(&hook.id);
    if !plugin_id_matches(&hook.id) {
        return Err(anyhow!("id must match {PLUGIN_ID_PATTERN}"));
    }
    hook.engine = trim_lower(&hook.engine);
    if !valid_plugin_hook_engine(&hook.engine) {
        return Err(anyhow!("engine must be one of tc, xdp, netfilter, control"));
    }
    hook.attach = trim_lower(&hook.attach);
    if hook.attach.is_empty() {
        hook.attach = if hook.engine == "control" || hook.engine == PLUGIN_ENGINE_NETFILTER { "none" } else { "ingress" }.to_string();
    }
    if !valid_plugin_hook_attach(&hook.attach) {
        return Err(anyhow!("attach must be one of ingress, egress, both, none"));
    }
    hook.stage = trim_lower(&hook.stage);
    if hook.engine == PLUGIN_ENGINE_NETFILTER {
        if hook.attach != "none" {
            return Err(anyhow!("netfilter hooks do not use attach targets; omit attach or use none"));
        }
        if !hook.stage.is_empty() {
            return Err(anyhow!("netfilter hooks use hook and phase instead of stage"));
        }
        normalize_plugin_netfilter_placement(hook)?;
    } else {
        if !plugin_token_matches(&hook.stage) {
            return Err(anyhow!("stage must match {PLUGIN_TOKEN_PATTERN}"));
        }
        if hook.engine != "control" && !valid_plugin_dataplane_hook_stage(&hook.stage) {
            return Err(anyhow!(
                "stage must be one of forward, reply, pre_forward, post_lookup, post_apply, pre_reply, post_reply, post_reply_apply"
            ));
        }
        if !hook.family.is_empty() || !hook.netfilter_hook.is_empty() || !hook.phase.is_empty() || !hook.namespace.is_empty() {
            return Err(anyhow!("family, hook, phase, and namespace are only available to netfilter hooks"));
        }
    }
    if hook.priority < -100000 || hook.priority > 100000 {
        return Err(anyhow!("priority out of range"));
    }
    let before = normalize_plugin_hook_order_references(&hook.before, "before")?;
    let after = normalize_plugin_hook_order_references(&hook.after, "after")?;
    validate_plugin_hook_order_reference_sets(&before, &after)?;
    hook.before = before;
    hook.after = after;
    hook.program = go_trim_space(&hook.program).to_string();
    if hook.engine != "control" && hook.program.is_empty() {
        return Err(anyhow!("program is required for tc/xdp/netfilter hooks"));
    }
    if hook.program.contains('\0') || hook.program.len() > 160 {
        return Err(anyhow!("program contains invalid characters"));
    }
    hook.tc_fallback = go_trim_space(&hook.tc_fallback).to_string();
    if !hook.tc_fallback.is_empty() {
        if hook.engine != KERNEL_ENGINE_XDP {
            return Err(anyhow!("tc_fallback is only available to xdp hooks"));
        }
        check_program_ref(&hook.tc_fallback, "tc_fallback")?;
    }
    hook.tc_egress = go_trim_space(&hook.tc_egress).to_string();
    if !hook.tc_egress.is_empty() {
        if hook.engine != KERNEL_ENGINE_XDP {
            return Err(anyhow!("tc_egress is only available to xdp hooks"));
        }
        check_program_ref(&hook.tc_egress, "tc_egress")?;
    }
    hook.mode = trim_lower(&hook.mode);
    if hook.mode.is_empty() {
        hook.mode = if hook.engine == "control" { "control" } else { "observe" }.to_string();
    }
    if !valid_plugin_hook_mode(&hook.mode) {
        return Err(anyhow!("mode must be one of observe, rewrite, redirect, drop, control"));
    }
    let context = normalize_plugin_tokens(&hook.context, "context")?;
    for item in context.iter() {
        if !valid_plugin_hook_context(item) {
            return Err(anyhow!(
                "context {} must be one of {PLUGIN_HOOK_CONTEXT_TC_PLUGIN_CTX_V4}, {PLUGIN_HOOK_CONTEXT_TC_PLUGIN_CTX_V6}",
                quote(item)
            ));
        }
    }
    hook.context = context;
    if !hook.context.is_empty() && hook.engine != KERNEL_ENGINE_TC {
        return Err(anyhow!("context is only available to tc hooks"));
    }
    let packet_metadata = normalize_plugin_packet_metadata_bindings(&hook.packet_metadata)?;
    if !packet_metadata.is_empty() && hook.engine != KERNEL_ENGINE_TC {
        return Err(anyhow!("packet_metadata is only available to tc hooks"));
    }
    hook.packet_metadata = packet_metadata;
    let policy = normalize_plugin_tokens(&hook.policy, "policy")?;
    for item in policy.iter() {
        if item != PLUGIN_HOOK_POLICY_EGRESS && item != PLUGIN_HOOK_POLICY_ACCOUNTING {
            return Err(anyhow!("policy {} must be one of {PLUGIN_HOOK_POLICY_ACCOUNTING}, {PLUGIN_HOOK_POLICY_EGRESS}", quote(item)));
        }
    }
    if !policy.is_empty() && hook.engine != KERNEL_ENGINE_TC {
        return Err(anyhow!("policy is only available to tc hooks"));
    }
    hook.policy = policy;
    hook.flow_cache = trim_lower(&hook.flow_cache);
    if !hook.flow_cache.is_empty() {
        if hook.flow_cache != PLUGIN_HOOK_FLOW_CACHE_NEW_FLOWS {
            return Err(anyhow!("flow_cache {} must be {PLUGIN_HOOK_FLOW_CACHE_NEW_FLOWS}", quote(&hook.flow_cache)));
        }
        if hook.engine != KERNEL_ENGINE_TC {
            return Err(anyhow!("flow_cache is only available to tc hooks"));
        }
        if hook.policy.iter().any(|item| item == PLUGIN_HOOK_POLICY_ACCOUNTING) {
            return Err(anyhow!("flow_cache {PLUGIN_HOOK_FLOW_CACHE_NEW_FLOWS}: a new_flows hook does not see every packet, it cannot account"));
        }
        if !hook.packet_metadata.is_empty() {
            return Err(anyhow!(
                "flow_cache {PLUGIN_HOOK_FLOW_CACHE_NEW_FLOWS}: a new_flows hook cannot bind packet_metadata, the packets the flow cache serves never get it"
            ));
        }
    }
    hook.interfaces = normalize_plugin_interface_names(&hook.interfaces)?;
    if hook.binding_required && hook.engine != KERNEL_ENGINE_TC && hook.engine != KERNEL_ENGINE_XDP {
        return Err(anyhow!("binding_required is only available to tc/xdp hooks"));
    }
    if hook.engine == PLUGIN_ENGINE_NETFILTER && !hook.interfaces.is_empty() {
        return Err(anyhow!("netfilter hooks are namespace-scoped; match input/output interfaces inside the plugin program"));
    }
    Ok(())
}

/// Go `normalizePluginNetfilterPlacement`.
pub fn normalize_plugin_netfilter_placement(hook: &mut PluginHook) -> Result<()> {
    hook.family = trim_lower(&hook.family);
    if hook.family.is_empty() {
        hook.family = "inet".to_string();
    }
    if !matches!(hook.family.as_str(), "inet" | "ipv4" | "ipv6") {
        return Err(anyhow!("family must be one of inet, ipv4, ipv6"));
    }

    hook.netfilter_hook = trim_lower(&hook.netfilter_hook).replace(['-', ' '], "_");
    hook.netfilter_hook = match hook.netfilter_hook.as_str() {
        "prerouting" | "pre_routing" => "prerouting",
        "input" | "local_in" => "input",
        "forward" => "forward",
        "output" | "local_out" => "output",
        "postrouting" | "post_routing" => "postrouting",
        _ => return Err(anyhow!("hook must be one of prerouting, input, forward, output, postrouting")),
    }
    .to_string();

    hook.phase = trim_lower(&hook.phase);
    if hook.phase.is_empty() {
        hook.phase = "filter".to_string();
    }
    if !matches!(hook.phase.as_str(), "early" | "raw" | "mangle" | "dstnat" | "filter" | "security" | "srcnat" | "late") {
        return Err(anyhow!("phase must be one of early, raw, mangle, dstnat, filter, security, srcnat, late"));
    }

    hook.namespace = validate_plugin_control_namespace_name(&hook.namespace, true).map_err(|err| wrap("namespace", err))?;
    Ok(())
}

/// A TC hook's policy declaration (dataplane.policy.v1): it chooses the
/// packet's egress target.
pub const PLUGIN_HOOK_POLICY_EGRESS: &str = "egress";
/// A TC hook's policy declaration: it counts the packet in an accounting group.
pub const PLUGIN_HOOK_POLICY_ACCOUNTING: &str = "accounting";
/// A TC hook's flow cache declaration: the hook needs only the packets the
/// flow cache does not serve (new flows, TCP SYN/FIN/RST, about one packet
/// per second of an established flow), so it does not keep the cache off.
pub const PLUGIN_HOOK_FLOW_CACHE_NEW_FLOWS: &str = "new_flows";

/// Go `normalizePluginPacketMetadataBindings`.
pub fn normalize_plugin_packet_metadata_bindings(values: &[PluginPacketMetadataBinding]) -> Result<GoSlice<PluginPacketMetadataBinding>> {
    if values.is_empty() {
        return Ok(GoSlice::nil());
    }
    if values.len() as i64 > PLUGIN_PACKET_METADATA_BINDING_LIMIT {
        return Err(anyhow!("packet_metadata exceeds the limit of {PLUGIN_PACKET_METADATA_BINDING_LIMIT}"));
    }
    let mut seen_slots = BTreeSet::new();
    let mut out = Vec::with_capacity(values.len());
    for (index, raw) in values.iter().enumerate() {
        let mut binding = raw.clone();
        if binding.slot < 0 || binding.slot >= PLUGIN_PACKET_METADATA_BINDING_LIMIT {
            return Err(anyhow!("packet_metadata[{index}].slot must be between 0 and {}", PLUGIN_PACKET_METADATA_BINDING_LIMIT - 1));
        }
        if !seen_slots.insert(binding.slot) {
            return Err(anyhow!("packet_metadata contains duplicate local slot {}", binding.slot));
        }
        let namespace = trim_lower(&binding.namespace);
        let parts: Vec<&str> = namespace.split('/').map(go_trim_space).collect();
        if parts.len() != 2 || !plugin_id_matches(parts[0]) || !plugin_token_matches(parts[1]) {
            return Err(anyhow!("packet_metadata[{index}].namespace must use plugin_id/name"));
        }
        binding.namespace = format!("{}/{}", parts[0], parts[1]);
        if binding.schema_version == 0 {
            binding.schema_version = 1;
        }
        if binding.schema_version < 1 || binding.schema_version > PLUGIN_OBJECT_MAP_SCHEMA_VERSION_MAX {
            return Err(anyhow!("packet_metadata[{index}].schema_version must be between 1 and {PLUGIN_OBJECT_MAP_SCHEMA_VERSION_MAX}"));
        }
        if binding.max_bytes == 0 {
            binding.max_bytes = PLUGIN_PACKET_METADATA_PAYLOAD_MAX_BYTES;
        }
        if binding.max_bytes < 1 || binding.max_bytes > PLUGIN_PACKET_METADATA_PAYLOAD_MAX_BYTES {
            return Err(anyhow!("packet_metadata[{index}].max_bytes must be between 1 and {PLUGIN_PACKET_METADATA_PAYLOAD_MAX_BYTES}"));
        }
        binding.access = trim_lower(&binding.access);
        if binding.access.is_empty() {
            binding.access = PLUGIN_PACKET_METADATA_ACCESS_READ.to_string();
        }
        if binding.access != PLUGIN_PACKET_METADATA_ACCESS_READ && binding.access != PLUGIN_PACKET_METADATA_ACCESS_READ_WRITE {
            return Err(anyhow!(
                "packet_metadata[{index}].access must be one of {PLUGIN_PACKET_METADATA_ACCESS_READ}, {PLUGIN_PACKET_METADATA_ACCESS_READ_WRITE}"
            ));
        }
        out.push(binding);
    }
    out.sort_by_key(|binding| binding.slot);
    Ok(GoSlice::from_vec(out))
}

/// Go `normalizePluginUI`.
pub fn normalize_plugin_ui(ui: &mut PluginUI) -> Result<()> {
    ui.static_dir = normalize_plugin_relative_path(&ui.static_dir).map_err(|err| wrap("static_dir", err))?;
    ui.entry = normalize_plugin_relative_path(&ui.entry).map_err(|err| wrap("entry", err))?;
    ui.page = trim_lower(&ui.page);
    if !ui.page.is_empty() {
        if !plugin_id_matches(&ui.page) {
            return Err(anyhow!("page must match {PLUGIN_ID_PATTERN}"));
        }
        if ui.page == "plugins" || ui.page == "diagnostics" {
            return Err(anyhow!("page {} is reserved", quote(&ui.page)));
        }
    }
    ui.page_title = go_trim_space(&ui.page_title).to_string();
    if ui.page_title.contains('\0') || ui.page_title.len() > 64 {
        return Err(anyhow!("page_title contains invalid characters"));
    }
    ui.sha256 = trim_lower(&ui.sha256);
    if !ui.sha256.is_empty() && !plugin_hash_matches(&ui.sha256) {
        return Err(anyhow!("sha256 must be a lowercase 64-character hex digest"));
    }
    normalize_plugin_ui_resource_access(&mut ui.resources).map_err(|err| wrap("resources", err))?;
    if !ui.actions.is_empty() {
        ui.actions = normalize_plugin_action_access_actions(&ui.actions).map_err(|err| wrap("actions", err))?;
    }
    normalize_plugin_resource_access(&mut ui.resource_access).map_err(|err| wrap("resource_access", err))?;
    for (i, access) in ui.resource_access.iter().enumerate() {
        if access.methods.iter().any(|method| method != "list" && method != "get") {
            return Err(anyhow!("resource_access[{i}].methods: cross-plugin UI access supports only list and get"));
        }
    }
    ui.navigate = normalize_plugin_ui_navigate(&ui.navigate).map_err(|err| wrap("navigate", err))?;
    normalize_plugin_ui_dashboard_widgets(ui).map_err(|err| wrap("dashboard_widgets", err))?;
    ui.resolved_sha256 = String::new();
    Ok(())
}

/// The core pages a plugin page may link to (ui.navigate.v1).
pub const PLUGIN_UI_NAVIGATE_CORE_PAGES: &[&str] =
    &["rules", "sites", "ranges", "managed-networks", "egress-nats", "ipv6-assignments", "plugins", "diagnostics"];
pub const PLUGIN_UI_NAVIGATE_MAX_TARGETS: usize = 32;
pub const PLUGIN_UI_DASHBOARD_WIDGETS_MAX: usize = 4;

/// `ui.navigate`: `core:<page>` or `plugin:<id>` targets, de-duplicated
/// and sorted.
pub fn normalize_plugin_ui_navigate(values: &[String]) -> Result<GoSlice<String>> {
    if values.is_empty() {
        return Ok(GoSlice::nil());
    }
    if values.len() > PLUGIN_UI_NAVIGATE_MAX_TARGETS {
        return Err(anyhow!("at most {PLUGIN_UI_NAVIGATE_MAX_TARGETS} targets are allowed"));
    }
    let mut out = BTreeSet::new();
    for (i, value) in values.iter().enumerate() {
        let value = trim_lower(value);
        let valid = match value.split_once(':') {
            Some(("core", page)) => PLUGIN_UI_NAVIGATE_CORE_PAGES.contains(&page),
            Some(("plugin", id)) => plugin_id_matches(id),
            _ => false,
        };
        if !valid {
            return Err(anyhow!("[{i}] {} must be core:<page> or plugin:<id>", quote(&value)));
        }
        out.insert(value);
    }
    Ok(GoSlice::appended(out.into_iter().collect()))
}

/// `ui.dashboard_widgets`: at most four, each reading a record the UI may
/// get or an action the UI may call.
pub fn normalize_plugin_ui_dashboard_widgets(ui: &mut PluginUI) -> Result<()> {
    if ui.dashboard_widgets.is_empty() {
        return Ok(());
    }
    if ui.dashboard_widgets.len() > PLUGIN_UI_DASHBOARD_WIDGETS_MAX {
        return Err(anyhow!("at most {PLUGIN_UI_DASHBOARD_WIDGETS_MAX} widgets are allowed"));
    }
    if ui.page.is_empty() || ui.entry.is_empty() {
        return Err(anyhow!("widgets need a plugin page (page and entry)"));
    }
    let readable: HashSet<String> =
        ui.resources.iter().filter(|access| access.methods.iter().any(|method| method == "get")).map(|access| access.resource.clone()).collect();
    let callable: HashSet<String> = ui.actions.iter().cloned().collect();
    let mut seen = HashSet::new();
    let mut widgets = ui.dashboard_widgets.to_vec();
    for (i, widget) in widgets.iter_mut().enumerate() {
        widget.id = trim_lower(&widget.id);
        if !plugin_token_matches(&widget.id) {
            return Err(anyhow!("[{i}].id must match {PLUGIN_TOKEN_PATTERN}"));
        }
        if !seen.insert(widget.id.clone()) {
            return Err(anyhow!("[{i}]: duplicate widget {}", widget.id));
        }
        widget.title = go_trim_space(&widget.title).to_string();
        if widget.title.contains('\0') || widget.title.chars().count() > 64 {
            return Err(anyhow!("[{i}].title must be at most 64 characters"));
        }
        let source = &mut widget.source;
        source.resource = trim_lower(&source.resource);
        source.key = go_trim_space(&source.key).to_string();
        source.action = trim_lower(&source.action);
        match (source.resource.is_empty(), source.action.is_empty()) {
            (false, true) => {
                if !readable.contains(&source.resource) {
                    return Err(anyhow!("[{i}].source.resource {} needs get in ui.resources", quote(&source.resource)));
                }
                if source.key.is_empty() || source.key.len() > 256 || source.key.contains('\0') {
                    return Err(anyhow!("[{i}].source.key is required"));
                }
            }
            (true, false) => {
                if !callable.contains(&source.action) {
                    return Err(anyhow!("[{i}].source.action {} must be listed in ui.actions", quote(&source.action)));
                }
                if !source.key.is_empty() {
                    return Err(anyhow!("[{i}].source.key is only for resource sources"));
                }
            }
            _ => return Err(anyhow!("[{i}].source needs either resource and key, or action")),
        }
        if widget.refresh_seconds == 0 {
            widget.refresh_seconds = 30;
        }
        if !(10..=300).contains(&widget.refresh_seconds) {
            return Err(anyhow!("[{i}].refresh_seconds must be between 10 and 300"));
        }
    }
    ui.dashboard_widgets = GoSlice::appended(widgets);
    Ok(())
}

/// Go `normalizePluginUIResourceAccess`.
pub fn normalize_plugin_ui_resource_access(access: &mut GoSlice<PluginUIResourceAccess>) -> Result<()> {
    let mut seen = HashSet::new();
    for (i, item) in access.iter_mut().enumerate() {
        item.resource = trim_lower(&item.resource);
        if plugin_control_reserved_resource_id(&item.resource) {
            return Err(anyhow!("[{i}].resource {} is reserved for plugin control internals", quote(&item.resource)));
        }
        if !plugin_token_matches(&item.resource) {
            return Err(anyhow!("[{i}].resource must match {PLUGIN_TOKEN_PATTERN}"));
        }
        item.methods = normalize_plugin_resource_access_methods(&item.methods).map_err(|err| wrap(format!("[{i}].methods"), err))?;
        if !seen.insert(item.resource.clone()) {
            return Err(anyhow!("[{i}]: duplicate resource access {}", item.resource));
        }
    }
    access.sort_by(|a, b| a.resource.cmp(&b.resource));
    Ok(())
}

/// Go `normalizePluginTokens`: trimmed, lower-cased, de-duplicated and
/// sorted tokens; nil for no input.
pub fn normalize_plugin_tokens(values: &[String], label: &str) -> Result<GoSlice<String>> {
    if values.is_empty() {
        return Ok(GoSlice::nil());
    }
    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(values.len());
    for value in values {
        let value = trim_lower(value);
        if value.is_empty() {
            continue;
        }
        if !plugin_token_matches(&value) {
            return Err(anyhow!("{label} {} must match {PLUGIN_TOKEN_PATTERN}", quote(&value)));
        }
        if seen.insert(value.clone()) {
            out.push(value);
        }
    }
    out.sort();
    Ok(GoSlice::from_vec(out))
}

/// Go `normalizePluginInterfaceNames`.
pub fn normalize_plugin_interface_names(values: &[String]) -> Result<GoSlice<String>> {
    if values.is_empty() {
        return Ok(GoSlice::nil());
    }
    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(values.len());
    for value in values {
        let value = go_trim_space(value);
        if value.is_empty() {
            continue;
        }
        if value.contains('\0') || contains_any(value, "/\\ \t\r\n") || value.len() > LINUX_INTERFACE_NAME_MAX_BYTES {
            return Err(anyhow!("interface {} contains invalid characters", quote(value)));
        }
        if seen.insert(value.to_string()) {
            out.push(value.to_string());
        }
    }
    out.sort();
    Ok(GoSlice::from_vec(out))
}

// ---- value sets ----

pub fn valid_plugin_kind(value: &str) -> bool {
    matches!(value, "pipeline" | "control" | "ui")
}

pub fn valid_plugin_stability(value: &str) -> bool {
    matches!(value, PLUGIN_STABILITY_LAB | PLUGIN_STABILITY_PREVIEW | PLUGIN_STABILITY_STABLE | PLUGIN_STABILITY_DEPRECATED)
}

pub fn valid_plugin_hook_engine(value: &str) -> bool {
    value == KERNEL_ENGINE_TC || value == KERNEL_ENGINE_XDP || value == PLUGIN_ENGINE_NETFILTER || value == "control"
}

pub fn valid_plugin_object_program_type(value: &str) -> bool {
    valid_plugin_hook_engine(value)
}

pub fn valid_plugin_hook_attach(value: &str) -> bool {
    matches!(value, "ingress" | "egress" | "both" | "none")
}

pub fn valid_plugin_hook_mode(value: &str) -> bool {
    matches!(value, "observe" | "rewrite" | "redirect" | "drop" | "control")
}

pub fn valid_plugin_hook_context(value: &str) -> bool {
    value == PLUGIN_HOOK_CONTEXT_TC_PLUGIN_CTX_V4 || value == PLUGIN_HOOK_CONTEXT_TC_PLUGIN_CTX_V6
}

pub fn valid_plugin_resource_method(value: &str) -> bool {
    matches!(value, "list" | "get" | "create" | "update" | "delete")
}

pub fn valid_plugin_resource_runtime_update(value: &str) -> bool {
    matches!(value, "none" | "manual" | "plugin_reconcile" | "runtime_apply")
}

pub fn valid_plugin_action_runtime_update(value: &str) -> bool {
    matches!(value, "none" | "plugin_reconcile" | "runtime_apply" | "runtime_query")
}

pub fn valid_plugin_control_permission(value: &str) -> bool {
    matches!(
        value,
        "blob"
            | "crypto"
            | "dataplane.accounting_read"
            | "dataplane.flow_evict"
            | "devices.read"
            | "ebpf.load"
            | "ebpf.map_read"
            | "ebpf.map_write"
            | "event"
            | "exec"
            | "files"
            | "hook.attach"
            | "kv"
            | "metrics"
            | "net.admin"
            | "net.dns"
            | "net.http"
            | "net.icmp"
            | "net.l2"
            | "net.namespace"
            | "net.tcp"
            | "net.tuntap"
            | "net.udp"
            | "operation"
            | "plugin.action"
            | "plugin.event"
            | "plugin.register"
            | "plugin.resource"
            | "resource"
            | "secret"
            | "timer"
            | "ui"
            | "worker"
    )
}

pub fn valid_plugin_dataplane_hook_stage(value: &str) -> bool {
    matches!(
        value,
        PLUGIN_PIPELINE_DIRECTION_FORWARD
            | PLUGIN_PIPELINE_DIRECTION_REPLY
            | PLUGIN_PIPELINE_STAGE_PRE_FORWARD
            | PLUGIN_PIPELINE_STAGE_POST_LOOKUP
            | PLUGIN_PIPELINE_STAGE_POST_APPLY
            | PLUGIN_PIPELINE_STAGE_PRE_REPLY
            | PLUGIN_PIPELINE_STAGE_POST_REPLY
            | PLUGIN_PIPELINE_STAGE_REPLY_APPLY
    )
}

pub fn valid_plugin_net_operation(value: &str) -> bool {
    matches!(
        value,
        "addr.write"
            | "bridge.fdb.read"
            | "dns"
            | "http"
            | "icmp"
            | "l2"
            | "link.create"
            | "link.delete"
            | "link.master"
            | "link.offload"
            | "link.read"
            | "link.state"
            | "neigh.read"
            | "neigh.write"
            | "qdisc.read"
            | "qdisc.write"
            | "route.write"
            | "rule.write"
            | "tcp"
            | "tuntap"
            | "udp"
    )
}

#[cfg(test)]
mod tests;
