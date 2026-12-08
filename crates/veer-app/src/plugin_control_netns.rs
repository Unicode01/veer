//! Port of internal/app/plugin_control_netns.go: the namespace and TUN/TAP
//! provider interface (`pluginControlNetworkProvider`, served by the net
//! admin), its request and result types, the host methods
//! `net.namespace.*` and `net.tuntap.*`, and the ownership rows they write
//! (`net.namespace` and `net.tuntap` leases; the other lease types are
//! plugin_resource_ownership.go's, 3c-8).
//!
//! The Linux provider is in plugin_control_netns_linux.rs; elsewhere the
//! admin has none and every method fails with Go's "network provider is
//! unavailable on this platform".

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, Result};
use veer_gocompat::hostvalue::{self as hv, FunctionCall, Value};
use veer_gocompat::json::{self, GoMap, GoSlice, GoValue, Marshal};
use veer_store::{Db, PluginOwnedResource, RuleStore};

use crate::config::go_trim_space;
use crate::model::{
    PluginControlNetNamespaceIdentity, PluginControlNetNamespaceInfo, PluginControlNetTunTapInfo, PluginOwnedNamespaceClaim, PluginOwnedTunTapClaim,
};
use crate::plugin_control::{normalize_plugin_control_namespace, plugin_control_has_namespace_access};
use crate::plugin_control_net::pending::{
    plugin_ownership_boot_id, PluginOwnedResourceRef, PLUGIN_OWNED_RESOURCE_TYPE_NAMESPACE, PLUGIN_OWNED_RESOURCE_TYPE_TUN_TAP,
};
use crate::plugin_control_net::{first_string_object_field, require_net_access, validate_plugin_control_interface_name, PluginControlNetAdmin};
use crate::plugin_control_runtime::{throwf, HostResult, PluginControlHost, GO_NIL_DEREFERENCE};

/// Go `pluginControlTunTapMaxPacketBytes`.
pub const PLUGIN_CONTROL_TUNTAP_MAX_PACKET_BYTES: i64 = 65535;
/// Go `pluginControlTunTapMaxTimeout`.
pub const PLUGIN_CONTROL_TUNTAP_MAX_TIMEOUT: Duration = Duration::from_secs(15);

/// Go `pluginControlNetworkProvider`: named network namespaces and the
/// managed TUN/TAP devices of plugins (each open device is a file
/// descriptor the host keeps; plugins read and write packets through it).
pub trait PluginControlNetworkProvider: Send + Sync {
    fn namespace_lookup(&self, name: &str) -> Result<(PluginControlNetNamespaceInfo, bool)>;
    fn namespace_list(&self) -> Result<Vec<PluginControlNetNamespaceInfo>>;
    fn namespace_ensure(&self, req: &PluginControlNetNamespaceRequest) -> Result<PluginControlNetNamespaceResult>;
    fn namespace_delete(&self, name: &str, identity: &PluginControlNetNamespaceIdentity) -> Result<()>;
    fn tuntap_ensure(&self, owner: &str, req: &PluginControlNetTunTapRequest) -> Result<PluginControlNetTunTapResult>;
    fn tuntap_close(&self, owner: &str, req: &PluginControlNetTunTapCloseRequest) -> Result<()>;
    fn tuntap_read(&self, owner: &str, req: &PluginControlNetTunTapReadRequest) -> Result<PluginControlNetTunTapPacket>;
    fn tuntap_write(&self, owner: &str, req: &PluginControlNetTunTapWriteRequest) -> Result<i64>;
    fn tuntap_list(&self, owner: &str) -> Vec<PluginControlNetTunTapInfo>;
    fn tuntap_close_all(&self, owner: &str);
}

/// Go `pluginControlNetNamespaceRequest`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PluginControlNetNamespaceRequest {
    pub name: String,
    pub loopback_up: bool,
}

/// Go `pluginControlNetNamespaceResult`.
#[derive(Debug, Clone, Default)]
pub struct PluginControlNetNamespaceResult {
    pub info: PluginControlNetNamespaceInfo,
    pub created: bool,
}

/// Go `pluginControlNetTunTapRequest`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PluginControlNetTunTapRequest {
    pub name: String,
    pub namespace: String,
    pub mode: String,
    pub mtu: i64,
    pub up: bool,
}

/// Go `pluginControlNetTunTapCloseRequest`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PluginControlNetTunTapCloseRequest {
    pub name: String,
    pub namespace: String,
    pub if_index: i64,
}

/// Go `pluginControlNetTunTapReadRequest`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PluginControlNetTunTapReadRequest {
    pub name: String,
    pub namespace: String,
    pub max_bytes: i64,
    pub timeout: Duration,
}

/// Go `pluginControlNetTunTapWriteRequest`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PluginControlNetTunTapWriteRequest {
    pub name: String,
    pub namespace: String,
    pub packet: Vec<u8>,
}

/// Go `pluginControlNetTunTapPacket`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PluginControlNetTunTapPacket {
    pub packet: Vec<u8>,
    pub timed_out: bool,
}

/// Go `pluginControlNetTunTapResult`.
#[derive(Debug, Clone, Default)]
pub struct PluginControlNetTunTapResult {
    pub info: PluginControlNetTunTapInfo,
    pub created: bool,
}

/// Go `networkProviderOrThrow`: the admin, which serves the provider
/// through [`PluginControlNetAdmin::network_provider`].
pub fn network_provider_or_throw(host: &PluginControlHost, permission: &str, operation: &str) -> HostResult<Arc<dyn PluginControlNetAdmin>> {
    host.require_permission(permission)?;
    match host.net_admin().filter(|admin| admin.network_provider().is_some()) {
        Some(admin) => Ok(admin),
        None => throwf!("{operation}: network provider is unavailable on this platform"),
    }
}

/// The provider of an admin [`network_provider_or_throw`] returned.
fn provider(admin: &Arc<dyn PluginControlNetAdmin>) -> &dyn PluginControlNetworkProvider {
    admin.network_provider().expect("network_provider_or_throw checked the provider")
}

/// Go `requireNamespaceAccess`.
pub fn require_namespace_access(host: &PluginControlHost, namespace: &str, api: &str) -> HostResult<String> {
    let namespace = normalize_plugin_control_namespace(namespace);
    if !plugin_control_has_namespace_access(&host.plugin(), &namespace) {
        throwf!("{api}: namespace_access for {namespace} is not declared");
    }
    Ok(namespace)
}

/// Go `validatePluginControlNamespaceName`.
pub fn validate_plugin_control_namespace_name(value: &str, allow_host: bool) -> Result<String> {
    let value = normalize_plugin_control_namespace(value);
    if value == "host" {
        if allow_host {
            return Ok(value);
        }
        return Err(anyhow!("host is reserved for the initial network namespace"));
    }
    const INVALID: &str = "namespace must be 1 to 63 lowercase letters, digits, dots, underscores or hyphens";
    if value.is_empty() || value.len() > 63 || value == "." || value == ".." || value.contains(['/', '\\', ' ', '\t', '\r', '\n', '*']) {
        return Err(anyhow!(INVALID));
    }
    if !value.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '.' || c == '_' || c == '-') {
        return Err(anyhow!(INVALID));
    }
    Ok(value)
}

/// Go `pluginControlNamespaceIdentityEqual`: both set and the same.
pub fn plugin_control_namespace_identity_equal(left: &PluginControlNetNamespaceIdentity, right: &PluginControlNetNamespaceIdentity) -> bool {
    left.device == right.device && left.inode == right.inode && left.device != 0 && left.inode != 0
}

/// Go `pluginControlNamespaceInfoMap`.
pub fn plugin_control_namespace_info_map(info: &PluginControlNetNamespaceInfo) -> BTreeMap<String, GoValue> {
    let mut out = BTreeMap::new();
    out.insert("name".to_string(), GoValue::String(info.name.clone()));
    out.insert("identity".to_string(), GoValue::String(format!("{}:{}", info.identity.device, info.identity.inode)));
    out
}

/// Go `pluginControlTunTapResourceKey`: `<namespace>/<name>`.
pub fn plugin_control_tuntap_resource_key(namespace: &str, name: &str) -> String {
    format!("{}/{}", normalize_plugin_control_namespace(namespace), go_trim_space(name))
}

/// Go `objectField`: undefined for a missing property.
fn object_field(obj: &hv::Object, field: &str) -> Value {
    obj.get(field).unwrap_or(Value::Undefined)
}

fn present(value: &Value) -> bool {
    !value.is_undefined() && !value.is_null()
}

fn value_of(map: BTreeMap<String, GoValue>) -> Value {
    hv::to_value(GoValue::Object(map))
}

fn hex_encode(data: &[u8]) -> String {
    data.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Go `json.Marshal(metadata)` of an ownership claim.
fn marshal_metadata<T: Marshal + ?Sized>(metadata: &T) -> Result<String> {
    let raw = json::marshal(metadata).map_err(|err| anyhow!("{err}"))?;
    Ok(String::from_utf8(raw).expect("encoding/json output is UTF-8"))
}

fn decode_claim<T: json::Unmarshal + Default>(metadata: &str) -> Result<T> {
    let mut out = T::default();
    json::unmarshal(metadata.as_bytes(), &mut out).map_err(|err| anyhow!("{err}"))?;
    Ok(out)
}

/// Go `addPluginOwnedNetworkResource`.
pub fn add_plugin_owned_network_resource<T: Marshal + ?Sized>(db: &dyn RuleStore, plugin_id: &str, resource_type: &str, resource_key: &str, metadata: &T) -> Result<()> {
    let metadata_json = marshal_metadata(metadata)?;
    veer_store::add_plugin_owned_resource(
        db,
        &PluginOwnedResource {
            plugin_id: plugin_id.to_string(),
            resource_type: resource_type.to_string(),
            resource_key: resource_key.to_string(),
            metadata_json,
            ..Default::default()
        },
    )
}

/// Go `updatePluginOwnedNetworkResource`.
pub fn update_plugin_owned_network_resource<T: Marshal + ?Sized>(db: &dyn RuleStore, plugin_id: &str, resource_type: &str, resource_key: &str, metadata: &T) -> Result<()> {
    let metadata_json = marshal_metadata(metadata)?;
    veer_store::update_plugin_owned_resource(db, plugin_id, resource_type, resource_key, &metadata_json)
}

/// Go `pluginOwnedTunTapCountInNamespace`.
pub fn plugin_owned_tuntap_count_in_namespace(db: &dyn RuleStore, plugin_id: &str, namespace: &str) -> Result<i64> {
    let items = veer_store::get_plugin_owned_resources(db, plugin_id)?;
    let mut count = 0;
    for item in items.iter().filter(|item| item.resource_type == PLUGIN_OWNED_RESOURCE_TYPE_TUN_TAP) {
        let claim: PluginOwnedTunTapClaim = decode_claim(&item.metadata_json)?;
        if claim.namespace == namespace {
            count += 1;
        }
    }
    Ok(count)
}

impl PluginControlHost {
    /// The database a host method uses (Go `h.db`; a nil one panicked in
    /// the store, which the host recovered as this text).
    fn netns_db(&self) -> HostResult<Db> {
        match self.db() {
            Some(db) => Ok(db),
            None => throwf!("{GO_NIL_DEREFERENCE}"),
        }
    }

    /// Go `requiredNamespaceStringArg`.
    pub fn required_namespace_string_arg(&self, call: &FunctionCall, index: usize, label: &str) -> HostResult<String> {
        let value = call.argument(index);
        if !present(&value) {
            throwf!("{label} is required");
        }
        let value = go_trim_space(&value.string()).to_string();
        if value.is_empty() || value.contains('\0') {
            throwf!("{label} is required");
        }
        Ok(value)
    }

    fn namespace_name_arg(&self, call: &FunctionCall, api: &str) -> HostResult<String> {
        let raw = self.required_namespace_string_arg(call, 0, "name")?;
        match validate_plugin_control_namespace_name(&raw, false) {
            Ok(name) => Ok(name),
            Err(err) => throwf!("{api}: {err:#}"),
        }
    }

    /// Go `netNamespaceGet`: `net.namespace.get(name)` -> `{name, identity}`
    /// or null.
    pub fn net_namespace_get(&self, call: &FunctionCall) -> HostResult<Value> {
        const API: &str = "net.namespace.get";
        let admin = network_provider_or_throw(self, "net.namespace", API)?;
        let name = self.namespace_name_arg(call, API)?;
        require_namespace_access(self, &name, API)?;
        match provider(&admin).namespace_lookup(&name) {
            Err(err) => throwf!("{API}: {err:#}"),
            Ok((_, false)) => Ok(Value::Null),
            Ok((info, true)) => Ok(value_of(plugin_control_namespace_info_map(&info))),
        }
    }

    /// Go `netNamespaceList`: the namespaces the plugin may name.
    pub fn net_namespace_list(&self, _call: &FunctionCall) -> HostResult<Value> {
        const API: &str = "net.namespace.list";
        let admin = network_provider_or_throw(self, "net.namespace", API)?;
        let items = match provider(&admin).namespace_list() {
            Ok(items) => items,
            Err(err) => throwf!("{API}: {err:#}"),
        };
        let plugin = self.plugin();
        let out: Vec<GoValue> = items
            .iter()
            .filter(|item| plugin_control_has_namespace_access(&plugin, &item.name))
            .map(|item| GoValue::Object(plugin_control_namespace_info_map(item)))
            .collect();
        Ok(hv::to_value(GoValue::Array(out)))
    }

    /// Go `netNamespaceEnsure`: `net.namespace.ensure({name, loopback_up})`
    /// creates (and owns) the namespace, or reports an existing one.
    pub fn net_namespace_ensure(&self, call: &FunctionCall) -> HostResult<Value> {
        const API: &str = "net.namespace.ensure";
        let admin = network_provider_or_throw(self, "net.namespace", API)?;
        let provider = provider(&admin);
        let obj = self.required_object_arg(call, 0, "request")?;
        let name = match validate_plugin_control_namespace_name(&first_string_object_field(&obj, &["name", "namespace"]), false) {
            Ok(name) => name,
            Err(err) => throwf!("{API}: {err:#}"),
        };
        require_namespace_access(self, &name, API)?;
        let _unlock = self.lock_plugin_net_mutation(&[PluginOwnedResourceRef::new(PLUGIN_OWNED_RESOURCE_TYPE_NAMESPACE, &name)], API, &[])?;
        let mut loopback_up = true;
        let raw = object_field(&obj, "loopback_up");
        if !present(&raw) {
            let raw = object_field(&obj, "loopbackUp");
            if present(&raw) {
                loopback_up = raw.to_boolean();
            }
        } else {
            loopback_up = raw.to_boolean();
        }

        let db = self.netns_db()?;
        let plugin_id = self.plugin().id().to_string();
        let owned = match veer_store::plugin_owned_resource_or_nil(&db, PLUGIN_OWNED_RESOURCE_TYPE_NAMESPACE, &name) {
            Ok(owned) => owned,
            Err(err) => throwf!("{API}: inspect ownership: {err:#}"),
        };
        if let Some(owned) = owned.as_ref().filter(|owned| owned.plugin_id != plugin_id) {
            throwf!("{API}: namespace {name} is owned by plugin {}", owned.plugin_id);
        }
        match provider.namespace_lookup(&name) {
            Err(err) => throwf!("{API}: inspect namespace: {err:#}"),
            Ok((existing, true)) => {
                let Some(owned) = owned else {
                    let mut result = plugin_control_namespace_info_map(&existing);
                    result.insert("created".into(), GoValue::Bool(false));
                    result.insert("owned".into(), GoValue::Bool(false));
                    return Ok(value_of(result));
                };
                let claim: PluginOwnedNamespaceClaim = match decode_claim(&owned.metadata_json) {
                    Ok(claim) => claim,
                    Err(err) => throwf!("{API}: decode ownership: {err:#}"),
                };
                if !claim.pending && !plugin_control_namespace_identity_equal(&claim.identity, &existing.identity) {
                    throwf!("{API}: namespace {name} changed identity");
                }
                let claim = PluginOwnedNamespaceClaim { name: name.clone(), identity: existing.identity.clone(), boot_id: plugin_ownership_boot_id(), ..Default::default() };
                if let Err(err) = update_plugin_owned_network_resource(&db, &plugin_id, PLUGIN_OWNED_RESOURCE_TYPE_NAMESPACE, &name, &claim) {
                    throwf!("{API}: finalize ownership: {err:#}");
                }
                let mut result = plugin_control_namespace_info_map(&existing);
                result.insert("created".into(), GoValue::Bool(false));
                result.insert("owned".into(), GoValue::Bool(true));
                return Ok(value_of(result));
            }
            Ok((_, false)) => {}
        }

        let mut reserved = false;
        if owned.is_none() {
            let claim = PluginOwnedNamespaceClaim { name: name.clone(), pending: true, boot_id: plugin_ownership_boot_id(), ..Default::default() };
            if let Err(err) = add_plugin_owned_network_resource(&db, &plugin_id, PLUGIN_OWNED_RESOURCE_TYPE_NAMESPACE, &name, &claim) {
                throwf!("{API}: reserve ownership: {err:#}");
            }
            reserved = true;
        }
        let result = match provider.namespace_ensure(&PluginControlNetNamespaceRequest { name: name.clone(), loopback_up }) {
            Ok(result) => result,
            Err(err) => {
                if reserved {
                    let _ = veer_store::delete_plugin_owned_resource(&db, &plugin_id, PLUGIN_OWNED_RESOURCE_TYPE_NAMESPACE, &name);
                }
                throwf!("{API}: {err:#}");
            }
        };
        let claim = PluginOwnedNamespaceClaim { name: name.clone(), identity: result.info.identity.clone(), boot_id: plugin_ownership_boot_id(), ..Default::default() };
        if let Err(err) = update_plugin_owned_network_resource(&db, &plugin_id, PLUGIN_OWNED_RESOURCE_TYPE_NAMESPACE, &name, &claim) {
            let _ = provider.namespace_delete(&name, &result.info.identity);
            throwf!("{API}: finalize ownership: {err:#}");
        }
        let mut value = plugin_control_namespace_info_map(&result.info);
        value.insert("created".into(), GoValue::Bool(result.created));
        value.insert("owned".into(), GoValue::Bool(true));
        Ok(value_of(value))
    }

    /// Go `netNamespaceDelete`: deletes a namespace this plugin created.
    pub fn net_namespace_delete(&self, call: &FunctionCall) -> HostResult<Value> {
        const API: &str = "net.namespace.delete";
        let admin = network_provider_or_throw(self, "net.namespace", API)?;
        let name = self.namespace_name_arg(call, API)?;
        require_namespace_access(self, &name, API)?;
        let _unlock = self.lock_plugin_net_mutation(&[PluginOwnedResourceRef::new(PLUGIN_OWNED_RESOURCE_TYPE_NAMESPACE, &name)], API, &[])?;
        let db = self.netns_db()?;
        let plugin_id = self.plugin().id().to_string();
        let owned = match veer_store::plugin_owned_resource_or_nil(&db, PLUGIN_OWNED_RESOURCE_TYPE_NAMESPACE, &name) {
            Ok(owned) => owned,
            Err(err) => throwf!("{API}: inspect ownership: {err:#}"),
        };
        let Some(owned) = owned.filter(|owned| owned.plugin_id == plugin_id) else {
            throwf!("{API}: only namespaces created and owned by this plugin may be deleted");
        };
        match plugin_owned_tuntap_count_in_namespace(&db, &plugin_id, &name) {
            Err(err) => throwf!("{API}: inspect dependent devices: {err:#}"),
            Ok(dependent) if dependent > 0 => throwf!("{API}: close {dependent} owned TUN/TAP device(s) in namespace {name} first"),
            Ok(_) => {}
        }
        let claim: PluginOwnedNamespaceClaim = match decode_claim(&owned.metadata_json) {
            Ok(claim) => claim,
            Err(err) => throwf!("{API}: decode ownership: {err:#}"),
        };
        if let Err(err) = provider(&admin).namespace_delete(&name, &claim.identity) {
            throwf!("{API}: {err:#}");
        }
        if let Err(err) = veer_store::delete_plugin_owned_resource(&db, &plugin_id, PLUGIN_OWNED_RESOURCE_TYPE_NAMESPACE, &name) {
            if !veer_store::is_no_rows(&err) {
                throwf!("{API}: clear ownership: {err:#}");
            }
        }
        Ok(Value::Undefined)
    }

    /// Go `netNamespaceRelease`: drops the ownership row, keeping the
    /// namespace.
    pub fn net_namespace_release(&self, call: &FunctionCall) -> HostResult<Value> {
        const API: &str = "net.namespace.release";
        network_provider_or_throw(self, "net.namespace", API)?;
        let name = self.namespace_name_arg(call, API)?;
        require_namespace_access(self, &name, API)?;
        let _unlock = self.lock_plugin_net_mutation(&[PluginOwnedResourceRef::new(PLUGIN_OWNED_RESOURCE_TYPE_NAMESPACE, &name)], API, &[])?;
        let db = self.netns_db()?;
        let plugin_id = self.plugin().id().to_string();
        let owned = match veer_store::plugin_owned_resource_or_nil(&db, PLUGIN_OWNED_RESOURCE_TYPE_NAMESPACE, &name) {
            Ok(owned) => owned,
            Err(err) => throwf!("{API}: inspect ownership: {err:#}"),
        };
        if !owned.is_some_and(|owned| owned.plugin_id == plugin_id) {
            throwf!("{API}: namespace is not owned by this plugin");
        }
        match plugin_owned_tuntap_count_in_namespace(&db, &plugin_id, &name) {
            Err(err) => throwf!("{API}: inspect dependent devices: {err:#}"),
            Ok(dependent) if dependent > 0 => throwf!("{API}: close {dependent} owned TUN/TAP device(s) in namespace {name} first"),
            Ok(_) => {}
        }
        if let Err(err) = veer_store::delete_plugin_owned_resource(&db, &plugin_id, PLUGIN_OWNED_RESOURCE_TYPE_NAMESPACE, &name) {
            throwf!("{API}: {err:#}");
        }
        Ok(Value::Undefined)
    }

    /// Go `netNamespaceOwned`.
    pub fn net_namespace_owned(&self, _call: &FunctionCall) -> HostResult<Value> {
        const API: &str = "net.namespace.owned";
        network_provider_or_throw(self, "net.namespace", API)?;
        self.plugin_owned_network_resource_views(PLUGIN_OWNED_RESOURCE_TYPE_NAMESPACE, API)
    }

    /// Go `netTunTapEnsure`: `net.tuntap.ensure({name, namespace, mode,
    /// mtu, up})` opens (and owns) a TUN or TAP device.
    pub fn net_tuntap_ensure(&self, call: &FunctionCall) -> HostResult<Value> {
        const API: &str = "net.tuntap.ensure";
        let admin = network_provider_or_throw(self, "net.tuntap", API)?;
        let provider = provider(&admin);
        let obj = self.required_object_arg(call, 0, "request")?;
        let mut req = PluginControlNetTunTapRequest {
            name: go_trim_space(&first_string_object_field(&obj, &["name", "interface", "link"])).to_string(),
            namespace: normalize_plugin_control_namespace(&first_string_object_field(&obj, &["namespace", "netns"])),
            mode: veer_gocompat::strings::to_lower(go_trim_space(&first_string_object_field(&obj, &["mode", "type"]))),
            mtu: self.optional_int_object_field(&obj, 0, &["mtu"]),
            up: true,
        };
        if req.mode.is_empty() {
            req.mode = "tun".into();
        }
        let raw = object_field(&obj, "up");
        if present(&raw) {
            req.up = raw.to_boolean();
        }
        if let Err(err) = validate_plugin_control_interface_name(&req.name, "name") {
            throwf!("{API}: {err:#}");
        }
        req.namespace = match validate_plugin_control_namespace_name(&req.namespace, true) {
            Ok(namespace) => namespace,
            Err(err) => throwf!("{API}: {err:#}"),
        };
        if req.mode != "tun" && req.mode != "tap" {
            throwf!("{API}: mode must be tun or tap");
        }
        if req.mtu != 0 && (req.mtu < 576 || req.mtu > 65535) {
            throwf!("{API}: mtu must be between 576 and 65535");
        }
        require_namespace_access(self, &req.namespace, API)?;
        require_net_access(self, "tuntap", &req.name, API)?;
        let _unlock = self.lock_plugin_net_links(&req.namespace, API, &[&req.name])?;
        let key = plugin_control_tuntap_resource_key(&req.namespace, &req.name);
        let db = self.netns_db()?;
        let plugin_id = self.plugin().id().to_string();
        let owned = match veer_store::plugin_owned_resource_or_nil(&db, PLUGIN_OWNED_RESOURCE_TYPE_TUN_TAP, &key) {
            Ok(owned) => owned,
            Err(err) => throwf!("{API}: inspect ownership: {err:#}"),
        };
        if let Some(owned) = owned.as_ref().filter(|owned| owned.plugin_id != plugin_id) {
            throwf!("{API}: device {key} is owned by plugin {}", owned.plugin_id);
        }
        let mut reserved = false;
        if owned.is_none() {
            let claim = PluginOwnedTunTapClaim {
                name: req.name.clone(),
                namespace: req.namespace.clone(),
                mode: req.mode.clone(),
                pending: true,
                boot_id: plugin_ownership_boot_id(),
                ..Default::default()
            };
            if let Err(err) = add_plugin_owned_network_resource(&db, &plugin_id, PLUGIN_OWNED_RESOURCE_TYPE_TUN_TAP, &key, &claim) {
                throwf!("{API}: reserve ownership: {err:#}");
            }
            reserved = true;
        }
        let result = match provider.tuntap_ensure(&plugin_id, &req) {
            Ok(result) => result,
            Err(err) => {
                if reserved {
                    let _ = veer_store::delete_plugin_owned_resource(&db, &plugin_id, PLUGIN_OWNED_RESOURCE_TYPE_TUN_TAP, &key);
                }
                throwf!("{API}: {err:#}");
            }
        };
        let close_request = PluginControlNetTunTapCloseRequest { name: req.name.clone(), namespace: req.namespace.clone(), if_index: result.info.if_index };
        let mut namespace_identity = PluginControlNetNamespaceIdentity::default();
        if req.namespace != "host" {
            match provider.namespace_lookup(&req.namespace) {
                Ok((namespace, true)) => namespace_identity = namespace.identity,
                Ok((_, false)) => {
                    let _ = provider.tuntap_close(&plugin_id, &close_request);
                    throwf!("{API}: namespace {} disappeared", req.namespace);
                }
                Err(err) => {
                    let _ = provider.tuntap_close(&plugin_id, &close_request);
                    throwf!("{API}: resolve namespace identity: {err:#}");
                }
            }
        }
        let claim = PluginOwnedTunTapClaim {
            name: req.name.clone(),
            namespace: req.namespace.clone(),
            mode: req.mode.clone(),
            if_index: result.info.if_index,
            namespace_identity,
            boot_id: plugin_ownership_boot_id(),
            ..Default::default()
        };
        if let Err(err) = update_plugin_owned_network_resource(&db, &plugin_id, PLUGIN_OWNED_RESOURCE_TYPE_TUN_TAP, &key, &claim) {
            let _ = provider.tuntap_close(&plugin_id, &close_request);
            throwf!("{API}: finalize ownership: {err:#}");
        }
        let mut out = BTreeMap::new();
        out.insert("device".to_string(), GoValue::dynamic(result.info));
        out.insert("created".to_string(), GoValue::Bool(result.created));
        Ok(value_of(out))
    }

    /// Go `netTunTapClose`.
    pub fn net_tuntap_close(&self, call: &FunctionCall) -> HostResult<Value> {
        const API: &str = "net.tuntap.close";
        let admin = network_provider_or_throw(self, "net.tuntap", API)?;
        let (req, _) = self.required_owned_tuntap(call, API)?;
        let _unlock = self.lock_plugin_net_links(&req.namespace, API, &[&req.name])?;
        let (req, owned) = self.required_owned_tuntap(call, API)?;
        let plugin_id = self.plugin().id().to_string();
        let close = PluginControlNetTunTapCloseRequest { name: req.name.clone(), namespace: req.namespace.clone(), if_index: req.if_index };
        if let Err(err) = provider(&admin).tuntap_close(&plugin_id, &close) {
            throwf!("{API}: {err:#}");
        }
        let db = self.netns_db()?;
        if let Err(err) = veer_store::delete_plugin_owned_resource(&db, &plugin_id, PLUGIN_OWNED_RESOURCE_TYPE_TUN_TAP, &owned.resource_key) {
            if !veer_store::is_no_rows(&err) {
                throwf!("{API}: clear ownership: {err:#}");
            }
        }
        Ok(Value::Undefined)
    }

    /// Go `netTunTapRead`: one packet as hex, or `timed_out`.
    pub fn net_tuntap_read(&self, call: &FunctionCall) -> HostResult<Value> {
        const API: &str = "net.tuntap.read";
        let admin = network_provider_or_throw(self, "net.tuntap", API)?;
        let (claim, _) = self.required_owned_tuntap(call, API)?;
        let obj = self.required_object_arg(call, 0, "request")?;
        let max_bytes = self.optional_int_object_field(&obj, PLUGIN_CONTROL_TUNTAP_MAX_PACKET_BYTES, &["max_bytes", "maxBytes"]);
        let timeout_ms = self.optional_int_object_field(&obj, 0, &["timeout_ms", "timeoutMs"]);
        if !(1..=PLUGIN_CONTROL_TUNTAP_MAX_PACKET_BYTES).contains(&max_bytes) {
            throwf!("{API}: max_bytes must be between 1 and {PLUGIN_CONTROL_TUNTAP_MAX_PACKET_BYTES}");
        }
        let max_timeout_ms = PLUGIN_CONTROL_TUNTAP_MAX_TIMEOUT.as_millis() as i64;
        // Go's time.Duration(timeoutMS)*time.Millisecond, wrapping as Go's
        // int64 does; a negative duration waits for nothing.
        let nanos = timeout_ms.wrapping_mul(1_000_000);
        if timeout_ms < 0 || nanos > max_timeout_ms * 1_000_000 {
            throwf!("{API}: timeout_ms must be between 0 and {max_timeout_ms}");
        }
        let packet = match provider(&admin).tuntap_read(
            self.plugin().id(),
            &PluginControlNetTunTapReadRequest {
                name: claim.name.clone(),
                namespace: claim.namespace.clone(),
                max_bytes,
                timeout: Duration::from_nanos(nanos.max(0) as u64),
            },
        ) {
            Ok(packet) => packet,
            Err(err) => throwf!("{API}: {err:#}"),
        };
        let mut out = BTreeMap::new();
        out.insert("data".to_string(), GoValue::String(hex_encode(&packet.packet)));
        out.insert("bytes".to_string(), GoValue::Int(packet.packet.len() as i64));
        out.insert("timed_out".to_string(), GoValue::Bool(packet.timed_out));
        Ok(value_of(out))
    }

    /// Go `netTunTapWrite`: `data` is the packet in hex.
    pub fn net_tuntap_write(&self, call: &FunctionCall) -> HostResult<Value> {
        const API: &str = "net.tuntap.write";
        let admin = network_provider_or_throw(self, "net.tuntap", API)?;
        let (claim, _) = self.required_owned_tuntap(call, API)?;
        let obj = self.required_object_arg(call, 0, "request")?;
        let data = go_trim_space(&first_string_object_field(&obj, &["data", "packet"])).to_string();
        if data.is_empty() || data.len() % 2 != 0 || data.len() as i64 > PLUGIN_CONTROL_TUNTAP_MAX_PACKET_BYTES * 2 {
            throwf!("{API}: data must be non-empty even-length hex up to {PLUGIN_CONTROL_TUNTAP_MAX_PACKET_BYTES} bytes");
        }
        let Some(packet) = decode_hex(&data) else { throwf!("{API}: data must be hexadecimal") };
        let written = match provider(&admin).tuntap_write(
            self.plugin().id(),
            &PluginControlNetTunTapWriteRequest { name: claim.name.clone(), namespace: claim.namespace.clone(), packet },
        ) {
            Ok(written) => written,
            Err(err) => throwf!("{API}: {err:#}"),
        };
        let mut out = BTreeMap::new();
        out.insert("bytes".to_string(), GoValue::Int(written));
        Ok(value_of(out))
    }

    /// Go `netTunTapList`: the plugin's open devices.
    pub fn net_tuntap_list(&self, _call: &FunctionCall) -> HostResult<Value> {
        const API: &str = "net.tuntap.list";
        let admin = network_provider_or_throw(self, "net.tuntap", API)?;
        let items = provider(&admin).tuntap_list(self.plugin().id());
        Ok(hv::to_value(GoValue::dynamic(GoSlice::from_vec(items))))
    }

    /// Go `netTunTapOwned`.
    pub fn net_tuntap_owned(&self, _call: &FunctionCall) -> HostResult<Value> {
        const API: &str = "net.tuntap.owned";
        network_provider_or_throw(self, "net.tuntap", API)?;
        self.plugin_owned_network_resource_views(PLUGIN_OWNED_RESOURCE_TYPE_TUN_TAP, API)
    }

    /// Go `requiredOwnedTunTap`: the device the request names, owned by
    /// this plugin and no longer pending.
    pub fn required_owned_tuntap(&self, call: &FunctionCall, api: &str) -> HostResult<(PluginOwnedTunTapClaim, PluginOwnedResource)> {
        let obj = self.required_object_arg(call, 0, "request")?;
        let name = go_trim_space(&first_string_object_field(&obj, &["name", "interface", "link"])).to_string();
        if let Err(err) = validate_plugin_control_interface_name(&name, "name") {
            throwf!("{api}: {err:#}");
        }
        let namespace = match validate_plugin_control_namespace_name(&first_string_object_field(&obj, &["namespace", "netns"]), true) {
            Ok(namespace) => namespace,
            Err(err) => throwf!("{api}: {err:#}"),
        };
        require_namespace_access(self, &namespace, api)?;
        require_net_access(self, "tuntap", &name, api)?;
        let key = plugin_control_tuntap_resource_key(&namespace, &name);
        let db = self.netns_db()?;
        let owned = match veer_store::plugin_owned_resource_or_nil(&db, PLUGIN_OWNED_RESOURCE_TYPE_TUN_TAP, &key) {
            Ok(owned) => owned,
            Err(err) => throwf!("{api}: inspect ownership: {err:#}"),
        };
        let Some(owned) = owned.filter(|owned| owned.plugin_id == self.plugin().id()) else {
            throwf!("{api}: device {key} is not owned by this plugin");
        };
        let claim: PluginOwnedTunTapClaim = match decode_claim(&owned.metadata_json) {
            Ok(claim) => claim,
            Err(err) => throwf!("{api}: decode ownership: {err:#}"),
        };
        if claim.pending {
            throwf!("{api}: device ownership is pending reconciliation");
        }
        Ok((claim, owned))
    }

    /// Go `pluginOwnedNetworkResourceViews`: `[{key, metadata, created_at,
    /// updated_at}]` of the plugin's leases of one type.
    pub fn plugin_owned_network_resource_views(&self, resource_type: &str, api: &str) -> HostResult<Value> {
        let db = self.netns_db()?;
        let items = match veer_store::get_plugin_owned_resources(&db, self.plugin().id()) {
            Ok(items) => items,
            Err(err) => throwf!("{api}: {err:#}"),
        };
        let mut out = Vec::new();
        for item in items.iter().filter(|item| item.resource_type == resource_type) {
            let metadata: GoMap<String, GoValue> = match decode_claim(&item.metadata_json) {
                Ok(metadata) => metadata,
                Err(err) => throwf!("{api}: decode ownership: {err:#}"),
            };
            let mut view = BTreeMap::new();
            view.insert("key".to_string(), GoValue::String(item.resource_key.clone()));
            view.insert("metadata".to_string(), if metadata.is_nil() { GoValue::Nil } else { GoValue::Object(metadata.into_map()) });
            view.insert("created_at".to_string(), GoValue::String(item.created_at.clone()));
            view.insert("updated_at".to_string(), GoValue::String(item.updated_at.clone()));
            out.push(GoValue::Object(view));
        }
        Ok(hv::to_value(GoValue::Array(out)))
    }
}

/// Go `hex.DecodeString` (None on any error).
fn decode_hex(data: &str) -> Option<Vec<u8>> {
    let digit = |b: u8| match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    };
    let bytes = data.as_bytes();
    if bytes.len() % 2 != 0 {
        return None;
    }
    bytes.chunks(2).map(|pair| Some(digit(pair[0])? << 4 | digit(pair[1])?)).collect()
}

#[cfg(test)]
pub(crate) mod test_support;
#[cfg(test)]
mod tests;
