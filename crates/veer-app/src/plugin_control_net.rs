//! Port of internal/app/plugin_control_net.go: the plugin host methods
//! `net.link.*`, `net.addr.*`, `net.route|rule|neigh.replace|delete`,
//! `net.neigh.list`, `net.bridge.fdb.list`, `net.prefix.subnet` and
//! `net.lease.*`; the net admin interface the platform files implement
//! (`pluginControlNetAdmin`, plugin_control_net_linux.rs and
//! plugin_control_net_other.rs), its request and result types, and the
//! argument, `net_access` and namespace checks the methods share.
//!
//! Go asserted optional interfaces on the admin (`pluginControlNetReadAdmin`,
//! `pluginControlNetNamespaceRunner`, `pluginControlNetworkProvider`,
//! `workerCanReplace`); the Rust trait has an accessor for each instead.
//!
//! The leases these methods write (plugin_resource_ownership.go) are 3c-8's
//! and the transaction journal (plugin_control_net_journal.go) 3c-7's: the
//! methods call them by their Go names from [`pending`].

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::Arc;

use anyhow::{anyhow, Result};
use veer_gocompat::hostvalue::{self as hv, Exception, FunctionCall, Value};
use veer_gocompat::json::GoValue;

use crate::config::go_trim_space;
use crate::model::{
    PluginControlNetAddrRequest, PluginControlNetNeighRequest, PluginControlNetNeighState, PluginControlNetRouteNexthop,
    PluginControlNetRouteRequest, PluginControlNetRouteState, PluginControlNetRuleRequest, PluginControlNetRuleState, PluginOwnedLinkClaim,
};
use crate::plugin_control::{
    normalize_plugin_control_namespace, plugin_control_has_any_net_access, plugin_control_has_net_access, plugin_control_net_endpoint_policy_for,
    PluginControlNetEndpointPolicy,
};
use crate::plugin_control_net_batch::{PluginControlNetNeighBatchItem, PluginControlNetRouteBatchItem, PluginControlNetRuleBatchItem};
use crate::plugin_control_net_scope::{normalize_plugin_control_request_namespace, plugin_control_net_admin_in_namespace, PluginControlNetNamespaceRunner};
use crate::plugin_control_runtime::{throwf, HostResult, PluginControlHost, GO_NIL_DEREFERENCE};

pub mod pending;
#[cfg(test)]
mod fixture_tests;
#[cfg(test)]
pub(crate) mod test_support;
#[cfg(test)]
pub(crate) mod tests;

use pending::*;

/// Go `newPluginControlNetAdmin`: the host's admin on Linux, one that
/// refuses everything elsewhere.
#[cfg(target_os = "linux")]
pub use crate::plugin_control_net_linux::new_plugin_control_net_admin;
#[cfg(not(target_os = "linux"))]
pub use crate::plugin_control_net_other::new_plugin_control_net_admin;

pub const LINUX_INTERFACE_NAME_MAX_BYTES: usize = 15;
pub const PLUGIN_CONTROL_NET_MAX_ROUTE_NEXTHOPS: usize = 64;
pub const PLUGIN_CONTROL_NET_READ_DEFAULT_LIMIT: i64 = 1024;
pub const PLUGIN_CONTROL_NET_READ_MAX_LIMIT: i64 = 4096;

// ======== the admin interface ========

/// Go `pluginControlNetAdmin`: the link, address, route, rule and
/// neighbour operations the host methods run, in the calling thread's
/// network namespace (a scoped admin runs them in another one).
///
/// The accessors at the end stand for Go's type assertions on the admin.
pub trait PluginControlNetAdmin: Send + Sync {
    fn link_get(&self, name: &str) -> Result<PluginControlNetLinkInfo>;
    fn link_lookup(&self, name: &str) -> Result<(PluginControlNetLinkInfo, bool)>;
    fn link_list(&self) -> Result<Vec<PluginControlNetLinkInfo>>;
    fn link_ensure_bridge(&self, req: &PluginControlNetBridgeRequest) -> Result<PluginControlNetLinkInfo>;
    fn link_ensure_veth(&self, req: &PluginControlNetVethRequest) -> Result<PluginControlNetVethResult>;
    fn link_ensure_dummy(&self, req: &PluginControlNetDummyRequest) -> Result<PluginControlNetDummyResult>;
    fn link_ensure_helper_wan(&self, req: &PluginControlNetDummyRequest) -> Result<PluginControlNetDummyResult>;
    fn link_ensure_macvlan(&self, req: &PluginControlNetMacvlanRequest) -> Result<PluginControlNetMacvlanResult>;
    fn link_ensure_vlan(&self, req: &PluginControlNetVLANRequest) -> Result<PluginControlNetVLANResult>;
    fn link_ensure_vrf(&self, req: &PluginControlNetVRFRequest) -> Result<PluginControlNetVRFResult>;
    fn link_delete(&self, name: &str) -> Result<()>;
    fn link_set_master(&self, req: &PluginControlNetMasterRequest) -> Result<PluginControlNetLinkInfo>;
    fn link_clear_master(&self, name: &str) -> Result<PluginControlNetLinkInfo>;
    fn link_set_up(&self, name: &str, up: bool) -> Result<()>;
    fn link_set_mtu(&self, name: &str, mtu: i64) -> Result<()>;
    fn link_set_arp(&self, name: &str, enabled: bool) -> Result<PluginControlNetLinkInfo>;
    fn link_set_promiscuous(&self, name: &str, enabled: bool) -> Result<PluginControlNetLinkInfo>;
    fn link_get_offloads(&self, name: &str) -> Result<BTreeMap<String, bool>>;
    fn link_set_offloads(&self, req: &PluginControlNetOffloadRequest) -> Result<()>;
    fn link_set_gso(&self, req: &PluginControlNetGSORequest) -> Result<PluginControlNetLinkInfo>;
    fn addr_replace(&self, req: &PluginControlNetAddrRequest) -> Result<()>;
    fn addr_delete(&self, req: &PluginControlNetAddrRequest) -> Result<()>;
    fn route_snapshot(&self, req: &PluginControlNetRouteRequest) -> Result<Vec<PluginControlNetRouteState>>;
    fn route_restore(&self, states: &[PluginControlNetRouteState]) -> Result<()>;
    fn route_replace(&self, req: &PluginControlNetRouteRequest) -> Result<()>;
    fn route_delete(&self, req: &PluginControlNetRouteRequest) -> Result<()>;
    fn rule_snapshot(&self, req: &PluginControlNetRuleRequest) -> Result<Vec<PluginControlNetRuleState>>;
    fn rule_restore(&self, states: &[PluginControlNetRuleState]) -> Result<()>;
    fn rule_replace(&self, req: &PluginControlNetRuleRequest) -> Result<()>;
    fn rule_delete(&self, req: &PluginControlNetRuleRequest) -> Result<()>;
    fn neigh_snapshot(&self, req: &PluginControlNetNeighRequest) -> Result<Vec<PluginControlNetNeighState>>;
    fn neigh_restore(&self, states: &[PluginControlNetNeighState]) -> Result<()>;
    fn neigh_replace(&self, req: &PluginControlNetNeighRequest) -> Result<()>;
    fn neigh_delete(&self, req: &PluginControlNetNeighRequest) -> Result<()>;

    /// Go `admin.(pluginControlNetReadAdmin)`.
    fn read_admin(&self) -> Option<&dyn PluginControlNetReadAdmin> {
        None
    }

    /// The root qdisc operations (`net.qdisc.*`, not in Go).
    fn qdisc_admin(&self) -> Option<&dyn crate::plugin_control_net_qdisc::PluginControlNetQdiscAdmin> {
        None
    }

    /// Go `admin.(pluginControlNetNamespaceRunner)`.
    fn namespace_runner(&self) -> Option<&dyn PluginControlNetNamespaceRunner> {
        None
    }

    /// Go `admin.(pluginControlNetworkProvider)` (plugin_control_netns.go).
    fn network_provider(&self) -> Option<&dyn PluginControlNetworkProvider> {
        None
    }

    /// Go `pluginWorkerCanReplace(admin)`: its link reads are the plain
    /// system ones the plugin worker makes itself.
    fn worker_can_replace(&self) -> bool {
        false
    }
}

/// Go `pluginControlNetReadAdmin`: the bounded neighbour and FDB
/// inventories.
pub trait PluginControlNetReadAdmin: Send + Sync {
    fn neigh_list(&self, req: &PluginControlNetReadRequest) -> Result<Vec<PluginControlNetNeighborInfo>>;
    fn bridge_fdb_list(&self, req: &PluginControlNetReadRequest) -> Result<Vec<PluginControlNetFDBInfo>>;
}

// ======== types ========

/// Go `pluginControlNetLinkInfo`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PluginControlNetLinkInfo {
    pub namespace: String,
    pub name: String,
    pub alias: String,
    pub created: bool,
    pub if_index: i64,
    pub kind: String,
    pub tun_mode: String,
    pub tun_vnet_header: bool,
    pub parent: String,
    pub mtu: i64,
    pub mac: String,
    pub up: bool,
    pub arp: bool,
    pub oper_state: String,
    pub addresses: Vec<String>,
    pub peer_name: String,
    pub peer_if_index: i64,
    pub master_name: String,
    pub master_if_index: i64,
    pub promiscuous: bool,
    pub gso_max_size: i64,
    pub gso_max_segs: i64,
    pub vlan_id: i64,
    pub vlan_protocol: String,
    pub vrf_table: u32,
    pub statistics: Option<PluginControlNetLinkStatistics>,
}

/// Go `pluginControlNetLinkStatistics`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PluginControlNetLinkStatistics {
    pub rx_packets: u64,
    pub tx_packets: u64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_errors: u64,
    pub tx_errors: u64,
    pub rx_dropped: u64,
    pub tx_dropped: u64,
}

/// Go `pluginControlNetVethRequest`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PluginControlNetVethRequest {
    pub namespace: String,
    pub host: String,
    pub peer: String,
    pub mtu: i64,
    pub up: bool,
}

/// Go `pluginControlNetVethResult`.
#[derive(Debug, Clone, Default)]
pub struct PluginControlNetVethResult {
    pub host: PluginControlNetLinkInfo,
    pub peer: PluginControlNetLinkInfo,
    pub created: bool,
}

/// Go `pluginControlNetDummyRequest` (also the helper WAN request).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PluginControlNetDummyRequest {
    pub namespace: String,
    pub name: String,
    pub mtu: i64,
    pub up: bool,
}

/// Go `pluginControlNetDummyResult`.
#[derive(Debug, Clone, Default)]
pub struct PluginControlNetDummyResult {
    pub link: PluginControlNetLinkInfo,
    pub created: bool,
}

/// Go `pluginControlNetMacvlanRequest`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PluginControlNetMacvlanRequest {
    pub namespace: String,
    pub name: String,
    pub parent: String,
    pub mode: String,
    pub mac: String,
    pub mtu: i64,
    pub up: bool,
}

/// Go `pluginControlNetMacvlanResult`.
pub type PluginControlNetMacvlanResult = PluginControlNetDummyResult;

/// Go `pluginControlNetVLANRequest`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PluginControlNetVLANRequest {
    pub namespace: String,
    pub name: String,
    pub parent: String,
    pub vlan_id: i64,
    pub protocol: String,
    pub mtu: i64,
    pub up: bool,
}

/// Go `pluginControlNetVLANResult`.
pub type PluginControlNetVLANResult = PluginControlNetDummyResult;

/// Go `pluginControlNetVRFRequest`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PluginControlNetVRFRequest {
    pub namespace: String,
    pub name: String,
    pub table: u32,
    pub up: bool,
}

/// Go `pluginControlNetVRFResult`.
pub type PluginControlNetVRFResult = PluginControlNetDummyResult;

/// Go `pluginControlNetBridgeRequest`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PluginControlNetBridgeRequest {
    pub namespace: String,
    pub name: String,
    pub mtu: i64,
    pub up: bool,
}

/// Go `pluginControlNetMasterRequest`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PluginControlNetMasterRequest {
    pub namespace: String,
    pub link: String,
    pub master: String,
    pub up: bool,
}

/// Go `pluginControlNetReadRequest`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PluginControlNetReadRequest {
    pub namespace: String,
    pub interface: String,
    pub family: String,
}

/// Go `pluginControlNetNeighborInfo`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PluginControlNetNeighborInfo {
    pub namespace: String,
    pub interface: String,
    pub ip: String,
    pub mac: String,
    pub family: String,
    pub state: String,
    pub vlan: i64,
    pub flags: i64,
    pub flags_ext: i64,
    pub r#type: i64,
}

/// Go `pluginControlNetFDBInfo`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PluginControlNetFDBInfo {
    pub namespace: String,
    pub interface: String,
    pub bridge: String,
    pub mac: String,
    pub state: String,
    pub vlan: i64,
    pub flags: i64,
    pub flags_ext: i64,
    pub r#type: i64,
}

/// Go `pluginControlNetOffloadRequest`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PluginControlNetOffloadRequest {
    pub namespace: String,
    pub interface: String,
    pub features: BTreeMap<String, bool>,
}

veer_gocompat::go_json_struct! {
    /// Go `pluginControlNetGSORequest`. It has no JSON tags; the host stores
    /// it as the `gso` original of a link-state lease, so it marshals with
    /// Go's field names.
    #[derive(Debug, Clone, Default, PartialEq, Eq)]
    pub struct PluginControlNetGSORequest ["app.pluginControlNetGSORequest"] {
        pub namespace: String => "Namespace",
        pub interface: String => "Interface",
        pub max_size: i64 => "MaxSize" as "int",
        pub max_segs: i64 => "MaxSegs" as "int",
    }
}

// ======== result maps ========

/// Go `pluginControlNetLinkInfoMap`.
pub fn plugin_control_net_link_info_map(info: &PluginControlNetLinkInfo) -> GoValue {
    let mut out: BTreeMap<String, GoValue> = BTreeMap::new();
    let s = |value: &str| GoValue::String(value.to_string());
    out.insert("namespace".into(), GoValue::String(normalize_plugin_control_namespace(&info.namespace)));
    out.insert("name".into(), s(&info.name));
    out.insert("alias".into(), s(&info.alias));
    out.insert("created".into(), GoValue::Bool(info.created));
    out.insert("ifindex".into(), GoValue::Int(info.if_index));
    out.insert("kind".into(), s(&info.kind));
    out.insert("tun_mode".into(), s(&info.tun_mode));
    out.insert("tun_vnet_hdr".into(), GoValue::Bool(info.tun_vnet_header));
    out.insert("parent".into(), s(&info.parent));
    out.insert("mtu".into(), GoValue::Int(info.mtu));
    out.insert("mac".into(), s(&info.mac));
    out.insert("up".into(), GoValue::Bool(info.up));
    out.insert("arp".into(), GoValue::Bool(info.arp));
    out.insert("oper_state".into(), s(&info.oper_state));
    // append([]string(nil), ...) of no addresses is a nil slice: null.
    out.insert(
        "addresses".into(),
        if info.addresses.is_empty() { GoValue::Nil } else { GoValue::Array(info.addresses.iter().map(|address| s(address)).collect()) },
    );
    out.insert("peer_name".into(), s(&info.peer_name));
    out.insert("peer_ifindex".into(), GoValue::Int(info.peer_if_index));
    out.insert("master_name".into(), s(&info.master_name));
    out.insert("master_ifindex".into(), GoValue::Int(info.master_if_index));
    out.insert("promiscuous".into(), GoValue::Bool(info.promiscuous));
    out.insert("gso_max_size".into(), GoValue::Int(info.gso_max_size));
    out.insert("gso_max_segs".into(), GoValue::Int(info.gso_max_segs));
    out.insert("vlan_id".into(), GoValue::Int(info.vlan_id));
    out.insert("vlan_protocol".into(), s(&info.vlan_protocol));
    out.insert("vrf_table".into(), GoValue::Uint(info.vrf_table as u64));
    if let Some(stats) = &info.statistics {
        let mut statistics: BTreeMap<String, GoValue> = BTreeMap::new();
        for (name, value) in [
            ("rx_packets", stats.rx_packets),
            ("tx_packets", stats.tx_packets),
            ("rx_bytes", stats.rx_bytes),
            ("tx_bytes", stats.tx_bytes),
            ("rx_errors", stats.rx_errors),
            ("tx_errors", stats.tx_errors),
            ("rx_dropped", stats.rx_dropped),
            ("tx_dropped", stats.tx_dropped),
        ] {
            statistics.insert(name.into(), GoValue::Uint(value));
        }
        out.insert("statistics".into(), GoValue::Object(statistics));
    }
    GoValue::Object(out)
}

/// Go `pluginControlNetNeighborInfoMap`.
pub fn plugin_control_net_neighbor_info_map(info: &PluginControlNetNeighborInfo) -> GoValue {
    let mut out: BTreeMap<String, GoValue> = BTreeMap::new();
    out.insert("namespace".into(), GoValue::String(info.namespace.clone()));
    out.insert("interface".into(), GoValue::String(info.interface.clone()));
    out.insert("ip".into(), GoValue::String(info.ip.clone()));
    out.insert("mac".into(), GoValue::String(info.mac.clone()));
    out.insert("family".into(), GoValue::String(info.family.clone()));
    out.insert("state".into(), GoValue::String(info.state.clone()));
    out.insert("vlan".into(), GoValue::Int(info.vlan));
    out.insert("flags".into(), GoValue::Int(info.flags));
    out.insert("flags_ext".into(), GoValue::Int(info.flags_ext));
    out.insert("type".into(), GoValue::Int(info.r#type));
    GoValue::Object(out)
}

/// Go `pluginControlNetFDBInfoMap`.
pub fn plugin_control_net_fdb_info_map(info: &PluginControlNetFDBInfo) -> GoValue {
    let mut out: BTreeMap<String, GoValue> = BTreeMap::new();
    out.insert("namespace".into(), GoValue::String(info.namespace.clone()));
    out.insert("interface".into(), GoValue::String(info.interface.clone()));
    out.insert("bridge".into(), GoValue::String(info.bridge.clone()));
    out.insert("mac".into(), GoValue::String(info.mac.clone()));
    out.insert("state".into(), GoValue::String(info.state.clone()));
    out.insert("vlan".into(), GoValue::Int(info.vlan));
    out.insert("flags".into(), GoValue::Int(info.flags));
    out.insert("flags_ext".into(), GoValue::Int(info.flags_ext));
    out.insert("type".into(), GoValue::Int(info.r#type));
    GoValue::Object(out)
}

fn link_value(info: &PluginControlNetLinkInfo) -> Value {
    hv::to_value(plugin_control_net_link_info_map(info))
}

fn link_result_value(info: &PluginControlNetLinkInfo, created: bool) -> Value {
    let mut out: BTreeMap<String, GoValue> = BTreeMap::new();
    out.insert("link".into(), plugin_control_net_link_info_map(info));
    out.insert("created".into(), GoValue::Bool(created));
    hv::to_value(GoValue::Object(out))
}

// ======== pure helpers ========

/// Go `validatePluginControlInterfaceName`.
pub fn validate_plugin_control_interface_name(value: &str, field: &str) -> Result<()> {
    let value = go_trim_space(value);
    if value.is_empty() {
        return Err(anyhow!("{field} is required"));
    }
    if value.contains('\0') || value.contains(['/', '\\', ' ', '\t', '\r', '\n']) || value.len() > LINUX_INTERFACE_NAME_MAX_BYTES {
        return Err(anyhow!("{field} contains invalid characters or exceeds {LINUX_INTERFACE_NAME_MAX_BYTES} bytes"));
    }
    Ok(())
}

/// Go `normalizePluginControlUnicastMAC`.
pub fn normalize_plugin_control_unicast_mac(value: &str) -> Result<String> {
    let hardware_addr = match veer_sys::goip::parse_mac(go_trim_space(value)) {
        Some(addr) if addr.len() == 6 => addr,
        _ => return Err(anyhow!("mac must be a 6-byte address")),
    };
    if hardware_addr[0] & 1 != 0 {
        return Err(anyhow!("mac must be a unicast address"));
    }
    if hardware_addr.iter().all(|part| *part == 0) {
        return Err(anyhow!("mac must not be all zero"));
    }
    Ok(veer_gocompat::strings::to_lower(&veer_sys::goip::hardware_addr_string(&hardware_addr)))
}

/// Go `isAllowedPluginControlOffloadFeature`.
pub fn is_allowed_plugin_control_offload_feature(name: &str) -> bool {
    matches!(name, "rx" | "tx" | "sg" | "tso" | "ufo" | "gso" | "gro" | "lro")
}

/// Go `pluginControlNetLinkHasAddress`.
pub fn plugin_control_net_link_has_address(info: &PluginControlNetLinkInfo, cidr: &str) -> bool {
    info.addresses.iter().any(|address| {
        let req = PluginControlNetAddrRequest { interface: info.name.clone(), cidr: address.clone(), ..Default::default() };
        matches!(normalize_plugin_control_address_request(&req), Ok(normalized) if normalized.cidr == cidr)
    })
}

/// Go `firstStringObjectField`.
pub fn first_string_object_field(obj: &hv::Object, fields: &[&str]) -> String {
    for field in fields {
        let value = optional_string_object_field(obj, field);
        if !value.is_empty() {
            return value;
        }
    }
    String::new()
}

fn present(value: &Value) -> bool {
    !value.is_undefined() && !value.is_null()
}

/// Go `objectField`: undefined for a missing property.
fn object_field(obj: &hv::Object, field: &str) -> Value {
    obj.get(field).unwrap_or(Value::Undefined)
}

/// Go `optionalStringObjectField`.
fn optional_string_object_field(obj: &hv::Object, field: &str) -> String {
    let value = object_field(obj, field);
    if !present(&value) {
        return String::new();
    }
    go_trim_space(&value.string()).to_string()
}

/// Go `h.throwf("%s: %v", api, err)` as an exception.
fn api_error(api: &str, err: &anyhow::Error) -> Exception {
    Exception::new(format!("{api}: {err:#}"))
}

/// Go `throwPluginNetMutationError`.
pub fn plugin_net_mutation_error(api: &str, operation_err: &anyhow::Error, rollback_err: Option<&anyhow::Error>) -> Exception {
    match rollback_err {
        Some(rollback_err) => Exception::new(format!("{api}: {operation_err:#}; rollback failed: {rollback_err:#}")),
        None => api_error(api, operation_err),
    }
}

// ======== the access and namespace checks ========

/// Go `requireNetAccess`.
pub fn require_net_access(host: &PluginControlHost, operation: &str, interface_name: &str, api: &str) -> HostResult<()> {
    if !plugin_control_has_net_access(&host.plugin(), operation, interface_name) {
        throwf!("{api}: net_access operation {operation} on interface {interface_name} is not declared");
    }
    Ok(())
}

/// Go `requireNetEndpointAccess`: the policy the endpoint falls under.
pub fn require_net_endpoint_access(
    host: &PluginControlHost,
    operation: &str,
    interface_name: &str,
    host_name: &str,
    ip: Option<IpAddr>,
    port: i64,
    api: &str,
) -> HostResult<PluginControlNetEndpointPolicy> {
    let (policy, result) = plugin_control_net_endpoint_policy_for(&host.plugin(), operation, interface_name, host_name, ip, port);
    if let Err(err) = result {
        throwf!("{api}: {err:#}");
    }
    Ok(policy)
}

/// Go `requireAnyNetAccess`.
pub fn require_any_net_access(host: &PluginControlHost, operation: &str, api: &str) -> HostResult<()> {
    if !plugin_control_has_any_net_access(&host.plugin(), operation) {
        throwf!("{api}: net_access operation {operation} is not declared");
    }
    Ok(())
}

/// Go `requirePluginNetworkNamespace`.
pub fn require_plugin_network_namespace(host: &PluginControlHost, namespace: &str, operation: &str) -> HostResult<String> {
    let namespace = match normalize_plugin_control_request_namespace(namespace) {
        Ok(namespace) => namespace,
        Err(err) => throwf!("{operation}: {err:#}"),
    };
    if namespace == "host" {
        return Ok(namespace);
    }
    require_namespace_access(host, &namespace, operation)?;
    let provider = network_provider_or_throw(host, "net.namespace", operation)?;
    let found = provider.network_provider().map(|provider| provider.namespace_lookup(&namespace));
    match found {
        Some(Err(err)) => throwf!("{operation}: inspect namespace {namespace}: {err:#}"),
        Some(Ok((_, false))) | None => throwf!("{operation}: namespace {namespace} does not exist"),
        Some(Ok((_, true))) => Ok(namespace),
    }
}

/// Go `netNamespaceObjectField`.
pub fn net_namespace_object_field(_host: &PluginControlHost, obj: &hv::Object, operation: &str) -> HostResult<String> {
    let namespace = first_string_object_field(obj, &["namespace", "netns"]);
    match normalize_plugin_control_request_namespace(&namespace) {
        Ok(namespace) => Ok(namespace),
        Err(err) => throwf!("{operation}: {err:#}"),
    }
}

impl PluginControlHost {
    /// Go `h.netAdmin`.
    pub fn net_admin(&self) -> Option<Arc<dyn PluginControlNetAdmin>> {
        self.state.lock().net_admin.clone()
    }

    /// Go `netAdminOrThrow`.
    pub fn net_admin_or_throw(&self, operation: &str) -> HostResult<Arc<dyn PluginControlNetAdmin>> {
        self.require_permission("net.admin")?;
        match self.net_admin() {
            Some(admin) => Ok(admin),
            None => throwf!("{operation}: net.admin controller is unavailable"),
        }
    }

    /// Go `netAdminInNamespaceOrThrow`.
    pub fn net_admin_in_namespace_or_throw(&self, namespace: &str, operation: &str) -> HostResult<Arc<dyn PluginControlNetAdmin>> {
        let admin = self.net_admin_or_throw(operation)?;
        let namespace = require_plugin_network_namespace(self, namespace, operation)?;
        plugin_control_net_admin_in_namespace(admin, &namespace).map_err(|err| api_error(operation, &err))
    }

    /// Go `netReadAdminInNamespaceOrThrow`: the scoped admin, which serves
    /// the read inventory through [`PluginControlNetAdmin::read_admin`].
    pub fn net_read_admin_in_namespace_or_throw(&self, namespace: &str, operation: &str) -> HostResult<Arc<dyn PluginControlNetAdmin>> {
        let admin = self.net_admin_in_namespace_or_throw(namespace, operation)?;
        if admin.read_admin().is_none() {
            throwf!("{operation}: read-only network inventory is unavailable");
        }
        Ok(admin)
    }

    /// Go `netNamespaceArgument`.
    pub fn net_namespace_argument(&self, call: &FunctionCall, index: usize, operation: &str) -> HostResult<String> {
        let value = call.argument(index);
        if !present(&value) {
            return Ok("host".to_string());
        }
        let namespace = match value.to_object() {
            Ok(object) if object.class_name() == "Object" => first_string_object_field(&object, &["namespace", "netns"]),
            _ => go_trim_space(&value.string()).to_string(),
        };
        match normalize_plugin_control_request_namespace(&namespace) {
            Ok(namespace) => Ok(namespace),
            Err(err) => throwf!("{operation}: {err:#}"),
        }
    }

    /// Go `requiredNetStringArg`.
    pub fn required_net_string_arg(&self, call: &FunctionCall, index: usize, name: &str) -> HostResult<String> {
        let value = call.argument(index);
        if !present(&value) {
            throwf!("{name} is required");
        }
        let value = go_trim_space(&value.string()).to_string();
        if let Err(err) = validate_plugin_control_interface_name(&value, name) {
            throwf!("{err:#}");
        }
        Ok(value)
    }

    /// Go `optionalIntObjectField`.
    pub fn optional_int_object_field(&self, obj: &hv::Object, fallback: i64, fields: &[&str]) -> i64 {
        for name in fields {
            let raw = object_field(obj, name);
            if !present(&raw) {
                continue;
            }
            return raw.to_integer();
        }
        fallback
    }

    /// Go `optionalUint32ObjectField`.
    pub fn optional_uint32_object_field(&self, obj: &hv::Object, operation: &str, names: &[&str]) -> HostResult<(u32, bool)> {
        for name in names {
            let value = object_field(obj, name);
            if !present(&value) {
                continue;
            }
            let integer = value.to_integer();
            if integer < 0 || integer > u32::MAX as i64 {
                throwf!("{operation}: {name} must be between 0 and 4294967295");
            }
            return Ok((integer as u32, true));
        }
        Ok((0, false))
    }

    fn optional_bool_field(&self, obj: &hv::Object, field: &str, fallback: bool) -> bool {
        let raw = object_field(obj, field);
        if present(&raw) {
            raw.to_boolean()
        } else {
            fallback
        }
    }

    // ======== net.link ========

    /// Go `netLinkGet`: `net.link.get(name, namespace?)`.
    pub fn net_link_get(&self, call: &FunctionCall) -> HostResult<Value> {
        let name = self.required_net_string_arg(call, 0, "name")?;
        let namespace = self.net_namespace_argument(call, 1, "net.link.get")?;
        let admin = self.net_admin_in_namespace_or_throw(&namespace, "net.link.get")?;
        require_net_access(self, "link.read", &name, "net.link.get")?;
        match admin.link_get(&name) {
            Ok(info) => Ok(link_value(&info)),
            Err(err) => Err(api_error("net.link.get", &err)),
        }
    }

    /// Go `netLeaseList`: `net.lease.list()`.
    pub fn net_lease_list(&self, _call: &FunctionCall) -> HostResult<Value> {
        self.net_admin_or_throw("net.lease.list")?;
        match plugin_owned_resource_views(self.db().as_ref(), self.plugin().id()) {
            Ok(items) => Ok(hv::to_value(items)),
            Err(err) => Err(api_error("net.lease.list", &err)),
        }
    }

    /// Go `netLeaseRestore`: `net.lease.restore(type, key)`.
    pub fn net_lease_restore(&self, call: &FunctionCall) -> HostResult<Value> {
        let admin = self.net_admin_or_throw("net.lease.restore")?;
        let resource_type = veer_gocompat::strings::to_lower(&self.required_plugin_lease_string_arg(call, 0, "type", 64)?);
        let resource_key = self.required_plugin_lease_string_arg(call, 1, "key", 512)?;
        if !valid_plugin_owned_resource_type(&resource_type) {
            throwf!("net.lease.restore: unsupported resource type {}", veer_gocompat::fmt::quote(&resource_type));
        }
        if resource_key.len() > 512 || resource_key.contains('\0') {
            throwf!("net.lease.restore: invalid resource key");
        }
        let Some(db) = self.db() else { throwf!("{GO_NIL_DEREFERENCE}") };
        let plugin_id = self.plugin().id().to_string();
        let (item, _unlock) = loop {
            let previous = match veer_store::plugin_owned_resource_or_nil(&db, &resource_type, &resource_key) {
                Ok(previous) => previous,
                Err(err) => throwf!("net.lease.restore: {err:#}"),
            };
            let dependencies = previous.as_ref().map(|previous| plugin_owned_resource_dependencies(previous).0).unwrap_or_default();
            let unlock = self.lock_plugin_net_mutation(
                &[PluginOwnedResourceRef::new(&resource_type, &resource_key)],
                "net.lease.restore",
                &dependencies,
            )?;
            let item = match veer_store::plugin_owned_resource_or_nil(&db, &resource_type, &resource_key) {
                Ok(item) => item,
                Err(err) => {
                    drop(unlock);
                    throwf!("net.lease.restore: {err:#}");
                }
            };
            if let Some(current) = &item {
                if previous.as_ref().is_none_or(|previous| current.metadata_json != previous.metadata_json) {
                    drop(unlock);
                    continue;
                }
            }
            break (item, unlock);
        };
        let restored = |restored: bool| {
            let mut out: BTreeMap<String, GoValue> = BTreeMap::new();
            out.insert("restored".into(), GoValue::Bool(restored));
            out.insert("type".into(), GoValue::String(resource_type.clone()));
            out.insert("key".into(), GoValue::String(resource_key.clone()));
            hv::to_value(GoValue::Object(out))
        };
        let Some(item) = item else { return Ok(restored(false)) };
        if item.plugin_id != plugin_id {
            throwf!("net.lease.restore: resource is owned by plugin {}", item.plugin_id);
        }
        if let Err(err) = restore_plugin_owned_resource(&admin, &item) {
            return Err(api_error("net.lease.restore", &err));
        }
        if let Err(err) = veer_store::delete_plugin_owned_resource(&db, &plugin_id, &resource_type, &resource_key) {
            if !veer_store::is_no_rows(&err) {
                throwf!("net.lease.restore: clear lease: {err:#}");
            }
        }
        Ok(restored(true))
    }

    /// Go `requiredPluginLeaseStringArg`.
    fn required_plugin_lease_string_arg(&self, call: &FunctionCall, index: usize, label: &str, max_bytes: usize) -> HostResult<String> {
        let value = call.argument(index);
        if !present(&value) {
            throwf!("net.lease.restore: {label} is required");
        }
        let value = go_trim_space(&value.string()).to_string();
        if value.is_empty() || value.len() > max_bytes || value.contains('\0') {
            throwf!("net.lease.restore: invalid {label}");
        }
        Ok(value)
    }

    /// Go `netLinkList`: `net.link.list(namespace?)`, filtered by
    /// `link.read`.
    pub fn net_link_list(&self, call: &FunctionCall) -> HostResult<Value> {
        let namespace = self.net_namespace_argument(call, 0, "net.link.list")?;
        let admin = self.net_admin_in_namespace_or_throw(&namespace, "net.link.list")?;
        require_any_net_access(self, "link.read", "net.link.list")?;
        let infos = match admin.link_list() {
            Ok(infos) => infos,
            Err(err) => return Err(api_error("net.link.list", &err)),
        };
        let plugin = self.plugin();
        let out: Vec<GoValue> = infos
            .iter()
            .filter(|info| plugin_control_has_net_access(&plugin, "link.read", &info.name))
            .map(plugin_control_net_link_info_map)
            .collect();
        Ok(hv::to_value(GoValue::Array(out)))
    }

    /// Go `netLinkEnsureVeth`: `net.link.ensureVeth({host, peer, mtu, up, peer_internal, namespace})`.
    pub fn net_link_ensure_veth(&self, call: &FunctionCall) -> HostResult<Value> {
        const API: &str = "net.link.ensureVeth";
        let obj = self.required_object_arg(call, 0, "request")?;
        let mut req = PluginControlNetVethRequest {
            namespace: net_namespace_object_field(self, &obj, API)?,
            host: first_string_object_field(&obj, &["host", "host_name", "name"]),
            peer: first_string_object_field(&obj, &["peer", "peer_name"]),
            mtu: self.optional_int_object_field(&obj, 0, &["mtu"]),
            up: true,
        };
        let admin = self.net_admin_in_namespace_or_throw(&req.namespace, API)?;
        req.up = self.optional_bool_field(&obj, "up", req.up);
        let peer_internal = self.optional_bool_field(&obj, "peer_internal", false);
        if let Err(err) = validate_plugin_control_interface_name(&req.host, "host") {
            return Err(api_error(API, &err));
        }
        if let Err(err) = validate_plugin_control_interface_name(&req.peer, "peer") {
            return Err(api_error(API, &err));
        }
        if req.host == req.peer {
            throwf!("{API}: host and peer must be different");
        }
        if req.mtu != 0 && (req.mtu < 576 || req.mtu > 65535) {
            throwf!("{API}: mtu must be between 576 and 65535");
        }
        require_net_access(self, "link.create", &req.host, API)?;
        require_net_access(self, "link.create", &req.peer, API)?;
        let _unlock = self.lock_plugin_net_links(&req.namespace, API, &[&req.host, &req.peer])?;
        self.require_plugin_link_ownership_available(&req.namespace, &req.host, API)?;
        self.require_plugin_link_ownership_available(&req.namespace, &req.peer, API)?;
        let (host_snapshot, mut refs) = match self.prepare_plugin_ensure_link_mutation(admin.as_ref(), &req.host, req.mtu, req.up, API) {
            Ok(prepared) => prepared,
            Err(err) => throwf!("{API}: inspect host state: {err:#}"),
        };
        let peer = self.prepare_plugin_ensure_link_mutation(admin.as_ref(), &req.peer, req.mtu, req.up, API);
        let (peer_snapshot, peer_refs, peer_err) = match peer {
            Ok((snapshot, peer_refs)) => (snapshot, peer_refs, None),
            Err(err) => (PluginLinkMutationSnapshot::default(), Vec::new(), Some(err)),
        };
        refs.extend(peer_refs);
        if let Some(err) = peer_err {
            let rollback = self.rollback_plugin_link_snapshots(admin.as_ref(), std::slice::from_ref(&host_snapshot), &refs).err();
            return Err(plugin_net_mutation_error(API, &err, rollback.as_ref()));
        }
        let snapshots = [host_snapshot, peer_snapshot];
        let result = match admin.link_ensure_veth(&req) {
            Ok(result) => result,
            Err(err) => {
                let rollback = self.rollback_plugin_link_snapshots(admin.as_ref(), &snapshots, &refs).err();
                return Err(plugin_net_mutation_error(API, &err, rollback.as_ref()));
            }
        };
        if result.created {
            if let Err(err) = release_plugin_owned_resource_refs(as_store(&self.db()), self.plugin().id(), &refs) {
                let _ = admin.link_delete(&req.host);
                throwf!("{API}: release provisional leases: {err:#}");
            }
            let claims = vec![
                PluginOwnedLinkClaim {
                    namespace: req.namespace.clone(),
                    name: req.host.clone(),
                    kind: "veth".into(),
                    peer: req.peer.clone(),
                    if_index: result.host.if_index,
                    mac: result.host.mac.clone(),
                    ..Default::default()
                },
                PluginOwnedLinkClaim {
                    namespace: req.namespace.clone(),
                    name: req.peer.clone(),
                    kind: "veth".into(),
                    peer: req.host.clone(),
                    if_index: result.peer.if_index,
                    mac: result.peer.mac.clone(),
                    internal: peer_internal,
                    ..Default::default()
                },
            ];
            if let Err(err) = self.claim_plugin_owned_links(claims) {
                let _ = admin.link_delete(&req.host);
                throwf!("{API}: record ownership: {err:#}");
            }
        } else if let Err(err) = self.set_plugin_owned_link_internal(&req.namespace, &req.peer, peer_internal) {
            throwf!("{API}: record ownership: {err:#}");
        }
        let mut out: BTreeMap<String, GoValue> = BTreeMap::new();
        out.insert("host".into(), plugin_control_net_link_info_map(&result.host));
        out.insert("peer".into(), plugin_control_net_link_info_map(&result.peer));
        out.insert("created".into(), GoValue::Bool(result.created));
        Ok(hv::to_value(GoValue::Object(out)))
    }

    /// Go `netLinkEnsureDummy`: `net.link.ensureDummy({name, mtu, up, namespace})`.
    pub fn net_link_ensure_dummy(&self, call: &FunctionCall) -> HostResult<Value> {
        self.net_link_ensure_single(call, "net.link.ensureDummy", "dummy")
    }

    /// Go `netLinkEnsureHelperWAN`: `net.link.ensureHelperWAN({name, mtu, up, namespace})`.
    pub fn net_link_ensure_helper_wan(&self, call: &FunctionCall) -> HostResult<Value> {
        self.net_link_ensure_single(call, "net.link.ensureHelperWAN", "veerwan")
    }

    /// Go `netLinkEnsureSingle`.
    fn net_link_ensure_single(&self, call: &FunctionCall, api: &str, kind: &str) -> HostResult<Value> {
        let obj = self.required_object_arg(call, 0, "request")?;
        let mut req = PluginControlNetDummyRequest {
            namespace: net_namespace_object_field(self, &obj, api)?,
            name: first_string_object_field(&obj, &["name", "interface", "link"]),
            mtu: self.optional_int_object_field(&obj, 0, &["mtu"]),
            up: true,
        };
        let admin = self.net_admin_in_namespace_or_throw(&req.namespace, api)?;
        req.up = self.optional_bool_field(&obj, "up", req.up);
        if let Err(err) = validate_plugin_control_interface_name(&req.name, "name") {
            return Err(api_error(api, &err));
        }
        if req.mtu != 0 && (req.mtu < 576 || req.mtu > 65535) {
            throwf!("{api}: mtu must be between 576 and 65535");
        }
        require_net_access(self, "link.create", &req.name, api)?;
        let _unlock = self.lock_plugin_net_links(&req.namespace, api, &[&req.name])?;
        self.require_plugin_link_ownership_available(&req.namespace, &req.name, api)?;
        let (snapshot, refs) = match self.prepare_plugin_ensure_link_mutation(admin.as_ref(), &req.name, req.mtu, req.up, api) {
            Ok(prepared) => prepared,
            Err(err) => throwf!("{api}: inspect current state: {err:#}"),
        };
        let result = if kind == "veerwan" { admin.link_ensure_helper_wan(&req) } else { admin.link_ensure_dummy(&req) };
        let result = match result {
            Ok(result) => result,
            Err(err) => {
                let rollback = self.rollback_plugin_link_snapshots(admin.as_ref(), std::slice::from_ref(&snapshot), &refs).err();
                return Err(plugin_net_mutation_error(api, &err, rollback.as_ref()));
            }
        };
        if result.created {
            self.record_created_link(admin.as_ref(), api, &refs, &req.name, PluginOwnedLinkClaim {
                namespace: req.namespace.clone(),
                name: req.name.clone(),
                kind: kind.into(),
                if_index: result.link.if_index,
                mac: result.link.mac.clone(),
                ..Default::default()
            })?;
        }
        Ok(link_result_value(&result.link, result.created))
    }

    /// The tail every single-link ensure shares: drop the provisional
    /// leases and record the new link as owned, deleting it again when
    /// either fails.
    fn record_created_link(&self, admin: &dyn PluginControlNetAdmin, api: &str, refs: &[PluginOwnedResourceRef], name: &str, claim: PluginOwnedLinkClaim) -> HostResult<()> {
        if let Err(err) = release_plugin_owned_resource_refs(as_store(&self.db()), self.plugin().id(), refs) {
            let _ = admin.link_delete(name);
            throwf!("{api}: release provisional leases: {err:#}");
        }
        if let Err(err) = self.claim_plugin_owned_links(vec![claim]) {
            let _ = admin.link_delete(name);
            throwf!("{api}: record ownership: {err:#}");
        }
        Ok(())
    }

    /// Go `netLinkEnsureMacvlan`: `net.link.ensureMacvlan({name, parent, mode, mac, mtu, up, namespace})`.
    pub fn net_link_ensure_macvlan(&self, call: &FunctionCall) -> HostResult<Value> {
        const API: &str = "net.link.ensureMacvlan";
        let obj = self.required_object_arg(call, 0, "request")?;
        let mut req = PluginControlNetMacvlanRequest {
            namespace: net_namespace_object_field(self, &obj, API)?,
            name: first_string_object_field(&obj, &["name", "interface", "link"]),
            parent: first_string_object_field(&obj, &["parent", "parent_interface", "physical_interface"]),
            mode: veer_gocompat::strings::to_lower(&first_string_object_field(&obj, &["mode"])),
            mac: first_string_object_field(&obj, &["mac", "mac_address", "address"]),
            mtu: self.optional_int_object_field(&obj, 0, &["mtu"]),
            up: true,
        };
        let admin = self.net_admin_in_namespace_or_throw(&req.namespace, API)?;
        if req.mode.is_empty() {
            req.mode = "bridge".into();
        }
        req.up = self.optional_bool_field(&obj, "up", req.up);
        if let Err(err) = validate_plugin_control_interface_name(&req.name, "name") {
            return Err(api_error(API, &err));
        }
        if let Err(err) = validate_plugin_control_interface_name(&req.parent, "parent") {
            return Err(api_error(API, &err));
        }
        if req.name == req.parent {
            throwf!("{API}: name and parent must be different");
        }
        if !matches!(req.mode.as_str(), "bridge" | "private" | "vepa" | "passthru") {
            throwf!("{API}: mode must be bridge, private, vepa or passthru");
        }
        if req.mtu != 0 && (req.mtu < 576 || req.mtu > 65535) {
            throwf!("{API}: mtu must be between 576 and 65535");
        }
        if !req.mac.is_empty() {
            match normalize_plugin_control_unicast_mac(&req.mac) {
                Ok(normalized) => req.mac = normalized,
                Err(err) => return Err(api_error(API, &err)),
            }
        }
        require_net_access(self, "link.read", &req.parent, API)?;
        require_net_access(self, "link.create", &req.name, API)?;
        let _unlock = self.lock_plugin_net_links(&req.namespace, API, &[&req.name, &req.parent])?;
        self.require_plugin_link_ownership_available(&req.namespace, &req.name, API)?;
        let (snapshot, refs) = match self.prepare_plugin_ensure_link_mutation(admin.as_ref(), &req.name, req.mtu, req.up, API) {
            Ok(prepared) => prepared,
            Err(err) => throwf!("{API}: inspect current state: {err:#}"),
        };
        let result = match admin.link_ensure_macvlan(&req) {
            Ok(result) => result,
            Err(err) => {
                let rollback = self.rollback_plugin_link_snapshots(admin.as_ref(), std::slice::from_ref(&snapshot), &refs).err();
                return Err(plugin_net_mutation_error(API, &err, rollback.as_ref()));
            }
        };
        if result.created {
            self.record_created_link(admin.as_ref(), API, &refs, &req.name, PluginOwnedLinkClaim {
                namespace: req.namespace.clone(),
                name: req.name.clone(),
                kind: "macvlan".into(),
                parent: req.parent.clone(),
                if_index: result.link.if_index,
                mac: result.link.mac.clone(),
                ..Default::default()
            })?;
        }
        Ok(link_result_value(&result.link, result.created))
    }

    /// Go `netLinkEnsureVLAN`: `net.link.ensureVLAN({name, parent, vlan_id, protocol, mtu, up, namespace})`.
    pub fn net_link_ensure_vlan(&self, call: &FunctionCall) -> HostResult<Value> {
        const API: &str = "net.link.ensureVLAN";
        let obj = self.required_object_arg(call, 0, "request")?;
        let mut req = PluginControlNetVLANRequest {
            namespace: net_namespace_object_field(self, &obj, API)?,
            name: first_string_object_field(&obj, &["name", "interface", "link"]),
            parent: first_string_object_field(&obj, &["parent", "parent_interface", "physical_interface"]),
            vlan_id: self.optional_int_object_field(&obj, 0, &["vlan_id", "vid", "id"]),
            protocol: veer_gocompat::strings::to_lower(&first_string_object_field(&obj, &["protocol"])),
            mtu: self.optional_int_object_field(&obj, 0, &["mtu"]),
            up: true,
        };
        let admin = self.net_admin_in_namespace_or_throw(&req.namespace, API)?;
        if req.protocol.is_empty() {
            req.protocol = "802.1q".into();
        }
        req.up = self.optional_bool_field(&obj, "up", req.up);
        if let Err(err) = validate_plugin_control_interface_name(&req.name, "name") {
            return Err(api_error(API, &err));
        }
        if let Err(err) = validate_plugin_control_interface_name(&req.parent, "parent") {
            return Err(api_error(API, &err));
        }
        if req.name == req.parent {
            throwf!("{API}: name and parent must be different");
        }
        if req.vlan_id < 1 || req.vlan_id > 4094 {
            throwf!("{API}: vlan_id must be between 1 and 4094");
        }
        if req.protocol != "802.1q" && req.protocol != "802.1ad" {
            throwf!("{API}: protocol must be 802.1q or 802.1ad");
        }
        if req.mtu != 0 && (req.mtu < 576 || req.mtu > 65535) {
            throwf!("{API}: mtu must be between 576 and 65535");
        }
        require_net_access(self, "link.read", &req.parent, API)?;
        require_net_access(self, "link.create", &req.name, API)?;
        let _unlock = self.lock_plugin_net_links(&req.namespace, API, &[&req.name, &req.parent])?;
        self.require_plugin_link_ownership_available(&req.namespace, &req.name, API)?;
        let (snapshot, refs) = match self.prepare_plugin_ensure_link_mutation(admin.as_ref(), &req.name, req.mtu, req.up, API) {
            Ok(prepared) => prepared,
            Err(err) => throwf!("{API}: inspect current state: {err:#}"),
        };
        let result = match admin.link_ensure_vlan(&req) {
            Ok(result) => result,
            Err(err) => {
                let rollback = self.rollback_plugin_link_snapshots(admin.as_ref(), std::slice::from_ref(&snapshot), &refs).err();
                return Err(plugin_net_mutation_error(API, &err, rollback.as_ref()));
            }
        };
        if result.created {
            self.record_created_link(admin.as_ref(), API, &refs, &req.name, PluginOwnedLinkClaim {
                namespace: req.namespace.clone(),
                name: req.name.clone(),
                kind: "vlan".into(),
                parent: req.parent.clone(),
                if_index: result.link.if_index,
                mac: result.link.mac.clone(),
                ..Default::default()
            })?;
        }
        Ok(link_result_value(&result.link, result.created))
    }

    /// Go `netLinkEnsureVRF`: `net.link.ensureVRF({name, table, up, namespace})`.
    pub fn net_link_ensure_vrf(&self, call: &FunctionCall) -> HostResult<Value> {
        const API: &str = "net.link.ensureVRF";
        let obj = self.required_object_arg(call, 0, "request")?;
        let table = self.optional_int_object_field(&obj, 0, &["table", "table_id"]);
        let mut req = PluginControlNetVRFRequest {
            namespace: net_namespace_object_field(self, &obj, API)?,
            name: first_string_object_field(&obj, &["name", "interface", "link"]),
            table: 0,
            up: true,
        };
        let admin = self.net_admin_in_namespace_or_throw(&req.namespace, API)?;
        if table > 0 {
            // Go uint32(table): the low 32 bits; the range check follows.
            req.table = table as u32;
        }
        req.up = self.optional_bool_field(&obj, "up", req.up);
        if let Err(err) = validate_plugin_control_interface_name(&req.name, "name") {
            return Err(api_error(API, &err));
        }
        if table < 1 || table as u64 > u32::MAX as u64 {
            throwf!("{API}: table must be between 1 and 4294967295");
        }
        require_net_access(self, "link.create", &req.name, API)?;
        let _unlock = self.lock_plugin_net_links(&req.namespace, API, &[&req.name])?;
        self.require_plugin_link_ownership_available(&req.namespace, &req.name, API)?;
        let (snapshot, refs) = match self.prepare_plugin_ensure_link_mutation(admin.as_ref(), &req.name, 0, req.up, API) {
            Ok(prepared) => prepared,
            Err(err) => throwf!("{API}: inspect current state: {err:#}"),
        };
        let result = match admin.link_ensure_vrf(&req) {
            Ok(result) => result,
            Err(err) => {
                let rollback = self.rollback_plugin_link_snapshots(admin.as_ref(), std::slice::from_ref(&snapshot), &refs).err();
                return Err(plugin_net_mutation_error(API, &err, rollback.as_ref()));
            }
        };
        if result.created {
            self.record_created_link(admin.as_ref(), API, &refs, &req.name, PluginOwnedLinkClaim {
                namespace: req.namespace.clone(),
                name: req.name.clone(),
                kind: "vrf".into(),
                if_index: result.link.if_index,
                mac: result.link.mac.clone(),
                ..Default::default()
            })?;
        }
        Ok(link_result_value(&result.link, result.created))
    }

    /// Go `netLinkEnsureBridge`: `net.link.ensureBridge({name, mtu, up, namespace})`.
    pub fn net_link_ensure_bridge(&self, call: &FunctionCall) -> HostResult<Value> {
        const API: &str = "net.link.ensureBridge";
        let obj = self.required_object_arg(call, 0, "request")?;
        let mut req = PluginControlNetBridgeRequest {
            namespace: net_namespace_object_field(self, &obj, API)?,
            name: first_string_object_field(&obj, &["name", "bridge", "interface"]),
            mtu: self.optional_int_object_field(&obj, 0, &["mtu"]),
            up: true,
        };
        let admin = self.net_admin_in_namespace_or_throw(&req.namespace, API)?;
        req.up = self.optional_bool_field(&obj, "up", req.up);
        if let Err(err) = validate_plugin_control_interface_name(&req.name, "name") {
            return Err(api_error(API, &err));
        }
        if req.mtu != 0 && (req.mtu < 576 || req.mtu > 65535) {
            throwf!("{API}: mtu must be between 576 and 65535");
        }
        require_net_access(self, "link.create", &req.name, API)?;
        let _unlock = self.lock_plugin_net_links(&req.namespace, API, &[&req.name])?;
        self.require_plugin_link_ownership_available(&req.namespace, &req.name, API)?;
        let (snapshot, refs) = match self.prepare_plugin_ensure_link_mutation(admin.as_ref(), &req.name, req.mtu, req.up, API) {
            Ok(prepared) => prepared,
            Err(err) => throwf!("{API}: inspect current state: {err:#}"),
        };
        let info = match admin.link_ensure_bridge(&req) {
            Ok(info) => info,
            Err(err) => {
                let rollback = self.rollback_plugin_link_snapshots(admin.as_ref(), std::slice::from_ref(&snapshot), &refs).err();
                return Err(plugin_net_mutation_error(API, &err, rollback.as_ref()));
            }
        };
        if info.created {
            self.record_created_link(admin.as_ref(), API, &refs, &req.name, PluginOwnedLinkClaim {
                namespace: req.namespace.clone(),
                name: req.name.clone(),
                kind: "bridge".into(),
                if_index: info.if_index,
                mac: info.mac.clone(),
                ..Default::default()
            })?;
        }
        Ok(link_value(&info))
    }

    /// Go `netLinkDelete`: `net.link.delete(name, namespace?)`, only links
    /// this plugin created and owns.
    pub fn net_link_delete(&self, call: &FunctionCall) -> HostResult<Value> {
        const API: &str = "net.link.delete";
        let name = self.required_net_string_arg(call, 0, "name")?;
        let namespace = self.net_namespace_argument(call, 1, API)?;
        let admin = self.net_admin_in_namespace_or_throw(&namespace, API)?;
        require_net_access(self, "link.delete", &name, API)?;
        let Some(db) = self.db() else { throwf!("{API}: plugin ownership store is unavailable") };
        let plugin_id = self.plugin().id().to_string();
        let key = plugin_control_net_scoped_resource_key(&namespace, &name);
        let recorded = match veer_store::plugin_owned_resource_or_nil(&db, PLUGIN_OWNED_RESOURCE_TYPE_LINK, &key) {
            Ok(recorded) => recorded,
            Err(err) => throwf!("{API}: inspect recorded identity: {err:#}"),
        };
        let mut identity = PluginOwnedLinkClaim::default();
        if let Some(recorded) = recorded.as_ref().filter(|recorded| recorded.plugin_id == plugin_id) {
            if let Err(err) = veer_gocompat::json::unmarshal(recorded.metadata_json.as_bytes(), &mut identity) {
                throwf!("{API}: decode recorded identity: {err:#}");
            }
        }
        let peer = if identity.kind == "veth" { identity.peer.clone() } else { String::new() };
        let _unlock = self.lock_plugin_net_links(&namespace, API, &[&name, &peer])?;
        let owned = self.require_plugin_link_delete_ownership(&namespace, &name, API)?;
        if !owned {
            throwf!("{API}: only links created and owned by this plugin may be deleted");
        }
        let current = match veer_store::plugin_owned_resource_or_nil(&db, PLUGIN_OWNED_RESOURCE_TYPE_LINK, &key) {
            Ok(current) => current,
            Err(err) => throwf!("{API}: inspect recorded identity: {err:#}"),
        };
        let recorded = match (recorded, current) {
            (Some(recorded), Some(current)) if current.metadata_json == recorded.metadata_json => recorded,
            _ => throwf!("{API}: recorded identity changed; retry deletion"),
        };
        // Go restores with h.netAdmin, the unscoped admin: the lease records
        // its namespace.
        let base = self.net_admin();
        if let Err(err) = restore_plugin_owned_resource(base.as_ref().unwrap_or(&admin), &recorded) {
            return Err(api_error(API, &err));
        }
        let mut refs = vec![PluginOwnedResourceRef::new(PLUGIN_OWNED_RESOURCE_TYPE_LINK, &key)];
        if !peer.is_empty() {
            let peer_key = plugin_control_net_scoped_resource_key(&namespace, &peer);
            let paired = match veer_store::plugin_owned_resource_or_nil(&db, PLUGIN_OWNED_RESOURCE_TYPE_LINK, &peer_key) {
                Ok(paired) => paired,
                Err(err) => throwf!("{API}: inspect peer ownership: {err:#}"),
            };
            if let Some(paired) = paired.filter(|paired| paired.plugin_id == plugin_id) {
                let mut paired_identity = PluginOwnedLinkClaim::default();
                if veer_gocompat::json::unmarshal(paired.metadata_json.as_bytes(), &mut paired_identity).is_ok()
                    && paired_identity.kind == "veth"
                    && paired_identity.peer == name
                    && normalize_plugin_control_namespace(&paired_identity.namespace) == normalize_plugin_control_namespace(&namespace)
                {
                    // Deleting a veth also removes its peer. Only forget the
                    // reciprocal lease after confirming it is absent from the
                    // recorded namespace. A live replacement is left for
                    // explicit ownership-aware cleanup.
                    match plugin_owned_link_for_restore(admin.as_ref(), &peer) {
                        Err(err) => throwf!("{API}: inspect deleted peer: {err:#}"),
                        Ok((_, false)) => refs.push(PluginOwnedResourceRef::new(PLUGIN_OWNED_RESOURCE_TYPE_LINK, &peer_key)),
                        Ok((_, true)) => {}
                    }
                }
            }
        }
        let tx = match db.begin() {
            Ok(tx) => tx,
            Err(err) => throwf!("{API}: begin ownership cleanup: {err:#}"),
        };
        if let Err(err) = release_plugin_owned_resource_refs(Some(&tx as &dyn veer_store::RuleStore), &plugin_id, &refs) {
            throwf!("{API}: clear ownership: {err:#}");
        }
        if let Err(err) = tx.commit() {
            throwf!("{API}: commit ownership cleanup: {err:#}");
        }
        Ok(Value::Undefined)
    }

    /// Go `netLinkRelease`: `net.link.release(name, namespace?)`.
    pub fn net_link_release(&self, call: &FunctionCall) -> HostResult<Value> {
        const API: &str = "net.link.release";
        let name = self.required_net_string_arg(call, 0, "name")?;
        let namespace = self.net_namespace_argument(call, 1, API)?;
        self.net_admin_in_namespace_or_throw(&namespace, API)?;
        require_net_access(self, "link.create", &name, API)?;
        let _unlock = self.lock_plugin_net_links(&namespace, API, &[&name])?;
        if let Err(err) = self.release_plugin_owned_link(&namespace, &name) {
            return Err(api_error(API, &err));
        }
        Ok(Value::Undefined)
    }

    /// Go `netLinkOwned`: `net.link.owned()`.
    pub fn net_link_owned(&self, _call: &FunctionCall) -> HostResult<Value> {
        self.net_admin_or_throw("net.link.owned")?;
        match plugin_owned_links(self.db().as_ref(), self.plugin().id()) {
            Ok(links) => Ok(hv::to_value(links)),
            Err(err) => Err(api_error("net.link.owned", &err)),
        }
    }

    /// Go `netLinkSetMaster`: `net.link.setMaster({link, master, up, namespace})`.
    pub fn net_link_set_master(&self, call: &FunctionCall) -> HostResult<Value> {
        const API: &str = "net.link.setMaster";
        let obj = self.required_object_arg(call, 0, "request")?;
        let mut req = PluginControlNetMasterRequest {
            namespace: net_namespace_object_field(self, &obj, API)?,
            link: first_string_object_field(&obj, &["link", "interface", "dev", "name"]),
            master: first_string_object_field(&obj, &["master", "bridge"]),
            up: true,
        };
        let admin = self.net_admin_in_namespace_or_throw(&req.namespace, API)?;
        req.up = self.optional_bool_field(&obj, "up", req.up);
        if let Err(err) = validate_plugin_control_interface_name(&req.link, "link") {
            return Err(api_error(API, &err));
        }
        if let Err(err) = validate_plugin_control_interface_name(&req.master, "master") {
            return Err(api_error(API, &err));
        }
        if req.link == req.master {
            throwf!("{API}: link and master must be different");
        }
        require_net_access(self, "link.master", &req.link, API)?;
        require_net_access(self, "link.master", &req.master, API)?;
        let _unlock = self.lock_plugin_net_links(&req.namespace, API, &[&req.link, &req.master])?;
        let previous = match admin.link_get(&req.link) {
            Ok(previous) => previous,
            Err(err) => throwf!("{API}: inspect current state: {err:#}"),
        };
        let mut originals: BTreeMap<String, GoValue> = BTreeMap::new();
        if previous.master_name != req.master {
            originals.insert("master".into(), GoValue::String(previous.master_name.clone()));
        }
        if req.up && !previous.up {
            originals.insert("up".into(), GoValue::Bool(previous.up));
        }
        let refs = match self.claim_plugin_link_mutations(&previous, &originals, API) {
            Ok(refs) => refs,
            Err(err) => return Err(api_error(API, &err)),
        };
        let info = match admin.link_set_master(&req) {
            Ok(info) => info,
            Err(err) => {
                let rollback = self.rollback_new_plugin_resource_claims(admin.as_ref(), &previous, &originals, &refs).err();
                return Err(plugin_net_mutation_error(API, &err, rollback.as_ref()));
            }
        };
        if let Err(err) = self.release_restored_plugin_link_lease(&req.namespace, &req.link, "master", &GoValue::String(req.master.clone())) {
            throwf!("{API}: release restored master lease: {err:#}");
        }
        if req.up {
            if let Err(err) = self.release_restored_plugin_link_lease(&req.namespace, &req.link, "up", &GoValue::Bool(true)) {
                throwf!("{API}: release restored state lease: {err:#}");
            }
        }
        Ok(link_value(&info))
    }

    /// Go `netLinkClearMaster`: `net.link.clearMaster(name, namespace?)`.
    pub fn net_link_clear_master(&self, call: &FunctionCall) -> HostResult<Value> {
        const API: &str = "net.link.clearMaster";
        let name = self.required_net_string_arg(call, 0, "name")?;
        let namespace = self.net_namespace_argument(call, 1, API)?;
        let admin = self.net_admin_in_namespace_or_throw(&namespace, API)?;
        require_net_access(self, "link.master", &name, API)?;
        let _unlock = self.lock_plugin_net_links(&namespace, API, &[&name])?;
        let previous = match admin.link_get(&name) {
            Ok(previous) => previous,
            Err(err) => throwf!("{API}: inspect current state: {err:#}"),
        };
        let mut originals: BTreeMap<String, GoValue> = BTreeMap::new();
        if !previous.master_name.is_empty() {
            originals.insert("master".into(), GoValue::String(previous.master_name.clone()));
        }
        let refs = match self.claim_plugin_link_mutations(&previous, &originals, API) {
            Ok(refs) => refs,
            Err(err) => return Err(api_error(API, &err)),
        };
        let info = match admin.link_clear_master(&name) {
            Ok(info) => info,
            Err(err) => {
                let rollback = self.rollback_new_plugin_resource_claims(admin.as_ref(), &previous, &originals, &refs).err();
                return Err(plugin_net_mutation_error(API, &err, rollback.as_ref()));
            }
        };
        if let Err(err) = self.release_restored_plugin_link_lease(&namespace, &name, "master", &GoValue::String(String::new())) {
            throwf!("{API}: release restored lease: {err:#}");
        }
        Ok(link_value(&info))
    }

    /// The shape setUp, setMTU, setARP and setPromiscuous share: read the
    /// link, claim the property that changes, apply, release a lease the
    /// value now restores.
    fn net_link_set_property(
        &self,
        api: &str,
        name: &str,
        namespace: &str,
        property: &str,
        changed: impl Fn(&PluginControlNetLinkInfo) -> Option<GoValue>,
        desired: GoValue,
        apply: impl Fn(&dyn PluginControlNetAdmin) -> Result<Option<PluginControlNetLinkInfo>>,
    ) -> HostResult<Option<PluginControlNetLinkInfo>> {
        let admin = self.net_admin_in_namespace_or_throw(namespace, api)?;
        require_net_access(self, "link.state", name, api)?;
        let _unlock = self.lock_plugin_net_links(namespace, api, &[name])?;
        let previous = match admin.link_get(name) {
            Ok(previous) => previous,
            Err(err) => throwf!("{api}: inspect current state: {err:#}"),
        };
        let mut originals: BTreeMap<String, GoValue> = BTreeMap::new();
        if let Some(original) = changed(&previous) {
            originals.insert(property.into(), original);
        }
        let refs = match self.claim_plugin_link_mutations(&previous, &originals, api) {
            Ok(refs) => refs,
            Err(err) => return Err(api_error(api, &err)),
        };
        let info = match apply(admin.as_ref()) {
            Ok(info) => info,
            Err(err) => {
                let rollback = self.rollback_new_plugin_resource_claims(admin.as_ref(), &previous, &originals, &refs).err();
                return Err(plugin_net_mutation_error(api, &err, rollback.as_ref()));
            }
        };
        if let Err(err) = self.release_restored_plugin_link_lease(namespace, name, property, &desired) {
            throwf!("{api}: release restored lease: {err:#}");
        }
        Ok(info)
    }

    /// Go `netLinkSetUp`: `net.link.setUp(name, up = true, namespace?)`.
    pub fn net_link_set_up(&self, call: &FunctionCall) -> HostResult<Value> {
        const API: &str = "net.link.setUp";
        let name = self.required_net_string_arg(call, 0, "name")?;
        let raw = call.argument(1);
        let up = if call.arguments.len() > 1 && present(&raw) { raw.to_boolean() } else { true };
        let namespace = self.net_namespace_argument(call, 2, API)?;
        self.net_link_set_property(
            API,
            &name,
            &namespace,
            "up",
            |previous| (previous.up != up).then(|| GoValue::Bool(previous.up)),
            GoValue::Bool(up),
            |admin| admin.link_set_up(&name, up).map(|_| None),
        )?;
        Ok(Value::Undefined)
    }

    /// Go `netLinkSetMTU`: `net.link.setMTU(name, mtu, namespace?)`.
    pub fn net_link_set_mtu(&self, call: &FunctionCall) -> HostResult<Value> {
        const API: &str = "net.link.setMTU";
        let name = self.required_net_string_arg(call, 0, "name")?;
        if call.arguments.len() <= 1 || !present(&call.argument(1)) {
            throwf!("{API}: mtu is required");
        }
        let mtu = call.argument(1).to_integer();
        if !(576..=65535).contains(&mtu) {
            throwf!("{API}: mtu must be between 576 and 65535");
        }
        let namespace = self.net_namespace_argument(call, 2, API)?;
        self.net_link_set_property(
            API,
            &name,
            &namespace,
            "mtu",
            |previous| (previous.mtu != mtu).then_some(GoValue::Int(previous.mtu)),
            GoValue::Int(mtu),
            |admin| admin.link_set_mtu(&name, mtu).map(|_| None),
        )?;
        Ok(Value::Undefined)
    }

    /// Go `netLinkSetARP`: `net.link.setARP(name, enabled, namespace?)`.
    pub fn net_link_set_arp(&self, call: &FunctionCall) -> HostResult<Value> {
        const API: &str = "net.link.setARP";
        let name = self.required_net_string_arg(call, 0, "name")?;
        if call.arguments.len() <= 1 || !present(&call.argument(1)) {
            throwf!("{API}: enabled is required");
        }
        let enabled = call.argument(1).to_boolean();
        let namespace = self.net_namespace_argument(call, 2, API)?;
        let info = self.net_link_set_property(
            API,
            &name,
            &namespace,
            "arp",
            |previous| (previous.arp != enabled).then_some(GoValue::Bool(previous.arp)),
            GoValue::Bool(enabled),
            |admin| admin.link_set_arp(&name, enabled).map(Some),
        )?;
        Ok(link_value(&info.unwrap_or_default()))
    }

    /// Go `netLinkSetPromiscuous`: `net.link.setPromiscuous(name, enabled, namespace?)`.
    pub fn net_link_set_promiscuous(&self, call: &FunctionCall) -> HostResult<Value> {
        const API: &str = "net.link.setPromiscuous";
        let name = self.required_net_string_arg(call, 0, "name")?;
        if call.arguments.len() <= 1 || !present(&call.argument(1)) {
            throwf!("{API}: enabled is required");
        }
        let enabled = call.argument(1).to_boolean();
        let namespace = self.net_namespace_argument(call, 2, API)?;
        let info = self.net_link_set_property(
            API,
            &name,
            &namespace,
            "promiscuous",
            |previous| (previous.promiscuous != enabled).then_some(GoValue::Bool(previous.promiscuous)),
            GoValue::Bool(enabled),
            |admin| admin.link_set_promiscuous(&name, enabled).map(Some),
        )?;
        Ok(link_value(&info.unwrap_or_default()))
    }

    /// Go `netLinkSetOffloads`: `net.link.setOffloads(name, {rx,tx,sg,tso,ufo,gso,gro,lro}, namespace?)`.
    pub fn net_link_set_offloads(&self, call: &FunctionCall) -> HostResult<Value> {
        const API: &str = "net.link.setOffloads";
        let name = self.required_net_string_arg(call, 0, "name")?;
        if call.arguments.len() <= 1 || !present(&call.argument(1)) {
            throwf!("{API}: features are required");
        }
        let obj = call.argument(1).to_object()?;
        let mut features: BTreeMap<String, bool> = BTreeMap::new();
        for key in obj.keys() {
            let feature = go_trim_space(&veer_gocompat::strings::to_lower(&key)).to_string();
            if !is_allowed_plugin_control_offload_feature(&feature) {
                throwf!("{API}: unsupported feature {}", veer_gocompat::fmt::quote(&key));
            }
            features.insert(feature, obj.get(&key).unwrap_or_default().to_boolean());
        }
        if features.is_empty() {
            throwf!("{API}: at least one feature is required");
        }
        let namespace = self.net_namespace_argument(call, 2, API)?;
        let admin = self.net_admin_in_namespace_or_throw(&namespace, API)?;
        require_net_access(self, "link.offload", &name, API)?;
        let _unlock = self.lock_plugin_net_links(&namespace, API, &[&name])?;
        let previous = match admin.link_get(&name) {
            Ok(previous) => previous,
            Err(err) => throwf!("{API}: inspect current link: {err:#}"),
        };
        let current = match admin.link_get_offloads(&name) {
            Ok(current) => current,
            Err(err) => throwf!("{API}: inspect current features: {err:#}"),
        };
        let owned = match self.plugin_owned_link_state(&namespace, &name, API) {
            Ok(owned) => owned,
            Err(err) => return Err(api_error(API, &err)),
        };
        let mut originals: BTreeMap<String, GoValue> = BTreeMap::new();
        let mut changes: BTreeMap<String, bool> = BTreeMap::new();
        for (feature, desired) in &features {
            let value = current.get(feature).copied();
            if value.is_none() && !owned {
                throwf!("{API}: current {feature} state is unavailable; refusing an untracked host-interface mutation");
            }
            if let Some(value) = value.filter(|value| value != desired) {
                originals.insert(format!("offload.{feature}"), GoValue::Bool(value));
            }
            if value != Some(*desired) {
                changes.insert(feature.clone(), *desired);
            }
        }
        let refs = match self.claim_plugin_link_mutations(&previous, &originals, API) {
            Ok(refs) => refs,
            Err(err) => return Err(api_error(API, &err)),
        };
        if !changes.is_empty() {
            let req = PluginControlNetOffloadRequest { namespace: namespace.clone(), interface: name.clone(), features: changes };
            if let Err(err) = admin.link_set_offloads(&req) {
                let rollback = self.rollback_new_plugin_resource_claims(admin.as_ref(), &previous, &originals, &refs).err();
                return Err(plugin_net_mutation_error(API, &err, rollback.as_ref()));
            }
        }
        for (feature, desired) in &features {
            if let Err(err) = self.release_restored_plugin_link_lease(&namespace, &name, &format!("offload.{feature}"), &GoValue::Bool(*desired)) {
                throwf!("{API}: release restored {feature} lease: {err:#}");
            }
        }
        Ok(Value::Undefined)
    }

    /// Go `netLinkGetOffloads`: `net.link.getOffloads(name, namespace?)`.
    pub fn net_link_get_offloads(&self, call: &FunctionCall) -> HostResult<Value> {
        const API: &str = "net.link.getOffloads";
        let name = self.required_net_string_arg(call, 0, "name")?;
        let namespace = self.net_namespace_argument(call, 1, API)?;
        let admin = self.net_admin_in_namespace_or_throw(&namespace, API)?;
        require_net_access(self, "link.read", &name, API)?;
        match admin.link_get_offloads(&name) {
            Ok(features) => Ok(hv::to_value(GoValue::Object(features.into_iter().map(|(name, value)| (name, GoValue::Bool(value))).collect()))),
            Err(err) => Err(api_error(API, &err)),
        }
    }

    /// Go `netLinkSetGSO`: `net.link.setGSO(name, {max_size, max_segs}, namespace?)`.
    pub fn net_link_set_gso(&self, call: &FunctionCall) -> HostResult<Value> {
        const API: &str = "net.link.setGSO";
        let name = self.required_net_string_arg(call, 0, "name")?;
        if call.arguments.len() <= 1 || !present(&call.argument(1)) {
            throwf!("{API}: limits are required");
        }
        let obj = call.argument(1).to_object()?;
        for key in obj.keys() {
            if key != "max_size" && key != "max_segs" {
                throwf!("{API}: unsupported limit {}", veer_gocompat::fmt::quote(&key));
            }
        }
        // A limit left out reads as zero and fails the range check below.
        let max_size = object_field(&obj, "max_size").to_integer();
        let max_segs = object_field(&obj, "max_segs").to_integer();
        if !(576..=65536).contains(&max_size) {
            throwf!("{API}: max_size must be between 576 and 65536");
        }
        if !(1..=65535).contains(&max_segs) {
            throwf!("{API}: max_segs must be between 1 and 65535");
        }
        let namespace = self.net_namespace_argument(call, 2, API)?;
        let admin = self.net_admin_in_namespace_or_throw(&namespace, API)?;
        require_net_access(self, "link.offload", &name, API)?;
        let _unlock = self.lock_plugin_net_links(&namespace, API, &[&name])?;
        let previous = match admin.link_get(&name) {
            Ok(previous) => previous,
            Err(err) => throwf!("{API}: inspect current state: {err:#}"),
        };
        let mut originals: BTreeMap<String, GoValue> = BTreeMap::new();
        if previous.gso_max_size != max_size || previous.gso_max_segs != max_segs {
            let owned = match self.plugin_owned_link_state(&namespace, &name, API) {
                Ok(owned) => owned,
                Err(err) => return Err(api_error(API, &err)),
            };
            if !owned && (previous.gso_max_size < 576 || previous.gso_max_segs < 1) {
                throwf!("{API}: current GSO limits are unavailable; refusing an untracked host-interface mutation");
            }
            originals.insert(
                "gso".into(),
                GoValue::dynamic(PluginControlNetGSORequest {
                    interface: name.clone(),
                    max_size: previous.gso_max_size,
                    max_segs: previous.gso_max_segs,
                    ..Default::default()
                }),
            );
        }
        let refs = match self.claim_plugin_link_mutations(&previous, &originals, API) {
            Ok(refs) => refs,
            Err(err) => return Err(api_error(API, &err)),
        };
        let mut info = previous.clone();
        if !originals.is_empty() {
            let req = PluginControlNetGSORequest { namespace: namespace.clone(), interface: name.clone(), max_size, max_segs };
            info = match admin.link_set_gso(&req) {
                Ok(info) => info,
                Err(err) => {
                    let rollback = self.rollback_new_plugin_resource_claims(admin.as_ref(), &previous, &originals, &refs).err();
                    return Err(plugin_net_mutation_error(API, &err, rollback.as_ref()));
                }
            };
        }
        let desired = GoValue::dynamic(PluginControlNetGSORequest { namespace: namespace.clone(), interface: name.clone(), max_size, max_segs });
        if let Err(err) = self.release_restored_plugin_link_lease(&namespace, &name, "gso", &desired) {
            throwf!("{API}: release restored lease: {err:#}");
        }
        Ok(link_value(&info))
    }

    // ======== net.addr ========

    /// Go `netAddrReplace`: `net.addr.replace({interface, cidr, namespace})`.
    pub fn net_addr_replace(&self, call: &FunctionCall) -> HostResult<Value> {
        self.net_addr_mutation(call, "net.addr.replace", true)
    }

    /// Go `netAddrDelete`: `net.addr.delete({interface, cidr, namespace})`.
    pub fn net_addr_delete(&self, call: &FunctionCall) -> HostResult<Value> {
        self.net_addr_mutation(call, "net.addr.delete", false)
    }

    /// Go `netAddrReplace` (`present`) and `netAddrDelete`.
    fn net_addr_mutation(&self, call: &FunctionCall, api: &str, desired_present: bool) -> HostResult<Value> {
        let req = self.net_addr_request(call, api)?;
        let admin = self.net_admin_in_namespace_or_throw(&req.namespace, api)?;
        require_net_access(self, "addr.write", &req.interface, api)?;
        let _unlock = self.lock_plugin_net_links(&req.namespace, api, &[&req.interface])?;
        let previous = match admin.link_get(&req.interface) {
            Ok(previous) => previous,
            Err(err) => throwf!("{api}: inspect current state: {err:#}"),
        };
        if let Err(err) = self.plugin_owned_link_state(&req.namespace, &req.interface, api) {
            return Err(api_error(api, &err));
        }
        let mut normalized = match normalize_plugin_control_address_request(&req) {
            Ok(normalized) => normalized,
            Err(err) => return Err(api_error(api, &err)),
        };
        let original_present = plugin_control_net_link_has_address(&previous, &normalized.cidr);
        normalized.expected_if_index = previous.if_index;
        let mut refs = Vec::new();
        // Replace claims an absent address; delete claims a present one.
        if original_present != desired_present {
            match self.claim_plugin_address_mutation(&previous, &normalized, original_present, api) {
                Ok((claimed, request)) => {
                    refs = claimed;
                    normalized = request;
                }
                Err(err) => return Err(api_error(api, &err)),
            }
        }
        // Replace leaves an address that is already there alone; delete
        // always asks the kernel (a missing address is not an error).
        if !desired_present || !original_present {
            let result = if desired_present { admin.addr_replace(&normalized) } else { admin.addr_delete(&normalized) };
            if let Err(err) = result {
                let rollback = self.rollback_plugin_address_operation(admin.as_ref(), &normalized, original_present, &refs).err();
                return Err(plugin_net_mutation_error(api, &err, rollback.as_ref()));
            }
        }
        if let Err(err) = self.release_restored_plugin_address_lease(&normalized, desired_present) {
            throwf!("{api}: release restored lease: {err:#}");
        }
        Ok(Value::Undefined)
    }

    /// Go `netAddrRequest`.
    fn net_addr_request(&self, call: &FunctionCall, operation: &str) -> HostResult<PluginControlNetAddrRequest> {
        let obj = self.required_object_arg(call, 0, "request")?;
        let req = PluginControlNetAddrRequest {
            namespace: net_namespace_object_field(self, &obj, operation)?,
            interface: first_string_object_field(&obj, &["interface", "dev", "link"]),
            cidr: first_string_object_field(&obj, &["cidr", "address", "addr"]),
            ..Default::default()
        };
        if let Err(err) = validate_plugin_control_interface_name(&req.interface, "interface") {
            return Err(api_error(operation, &err));
        }
        if req.cidr.is_empty() || req.cidr.contains('\0') || req.cidr.len() > 128 {
            throwf!("{operation}: cidr is required");
        }
        Ok(req)
    }

    // ======== net.prefix ========

    /// Go `netPrefixSubnet`: `net.prefix.subnet({prefix, new_length, index})`.
    pub fn net_prefix_subnet(&self, call: &FunctionCall) -> HostResult<Value> {
        if self.state.lock().upgrade_phase {
            throwf!("net.prefix.subnet is unavailable during plugin upgrade snapshot/restore");
        }
        let obj = self.required_object_arg(call, 0, "request")?;
        let prefix_text = first_string_object_field(&obj, &["prefix", "cidr", "parent_prefix"]);
        if prefix_text.is_empty() {
            throwf!("net.prefix.subnet: prefix is required");
        }
        let new_length = self.optional_int_object_field(&obj, -1, &["new_length", "prefix_length", "length"]);
        if !(0..=128).contains(&new_length) {
            throwf!("net.prefix.subnet: new_length must be between 0 and 128");
        }
        let raw_index = self.optional_int_object_field(&obj, 0, &["index", "subnet_index"]);
        if raw_index < 0 {
            throwf!("net.prefix.subnet: index must not be negative");
        }
        let parent = match crate::ipv6_assignment::normalize_ipv6_prefix(&prefix_text) {
            Ok((_, parent)) => parent,
            Err(err) => throwf!("net.prefix.subnet: {err:#}"),
        };
        match plugin_ipv6_subnet_by_index(&parent, new_length, raw_index as u64) {
            Ok(subnet) => Ok(Value::String(subnet)),
            Err(err) => throwf!("net.prefix.subnet: {err:#}"),
        }
    }

    // ======== net.route, net.rule, net.neigh ========

    /// Go `netRouteReplace`: `net.route.replace({dst, gateway, dev, src, table, metric, scope, nexthops, namespace})`.
    pub fn net_route_replace(&self, call: &FunctionCall) -> HostResult<Value> {
        let req = self.net_route_request(call, "net.route.replace")?;
        self.require_route_net_access(&req, "net.route.replace")?;
        self.net_route_transaction_items(vec![PluginControlNetRouteBatchItem::new(req, true)])?;
        Ok(Value::Undefined)
    }

    /// Go `netRouteDelete`: `net.route.delete({...})`.
    pub fn net_route_delete(&self, call: &FunctionCall) -> HostResult<Value> {
        let req = self.net_route_request(call, "net.route.delete")?;
        self.require_route_net_access(&req, "net.route.delete")?;
        self.net_route_transaction_items(vec![PluginControlNetRouteBatchItem::new(req, false)])?;
        Ok(Value::Undefined)
    }

    /// Go `pluginRouteLinkIdentities`.
    pub fn plugin_route_link_identities(
        &self,
        admin: &dyn PluginControlNetAdmin,
        req: &PluginControlNetRouteRequest,
        operation: &str,
    ) -> Result<Vec<crate::model::PluginOwnedRouteLinkIdentity>> {
        let interfaces = plugin_control_net_route_interfaces(req);
        let mut identities = Vec::with_capacity(interfaces.len());
        for interface_name in interfaces {
            let link = admin.link_get(&interface_name).map_err(|err| anyhow!("inspect route interface {interface_name}: {err:#}"))?;
            self.plugin_owned_link_state(&req.namespace, &interface_name, operation)?;
            identities.push(crate::model::PluginOwnedRouteLinkIdentity { dev: interface_name, if_index: link.if_index, kind: link.kind, mac: link.mac });
        }
        Ok(identities)
    }

    /// Go `netRuleReplace`: `net.rule.replace({family, priority, table, src, dst, mark, mask, iif, oif, invert, namespace})`.
    pub fn net_rule_replace(&self, call: &FunctionCall) -> HostResult<Value> {
        let req = self.net_rule_request(call, "net.rule.replace")?;
        self.require_rule_net_access(&req, "net.rule.replace")?;
        self.net_rule_transaction_items(vec![PluginControlNetRuleBatchItem::new(req, true)])?;
        Ok(Value::Undefined)
    }

    /// Go `netRuleDelete`: `net.rule.delete({...})`.
    pub fn net_rule_delete(&self, call: &FunctionCall) -> HostResult<Value> {
        let req = self.net_rule_request(call, "net.rule.delete")?;
        self.require_rule_net_access(&req, "net.rule.delete")?;
        self.net_rule_transaction_items(vec![PluginControlNetRuleBatchItem::new(req, false)])?;
        Ok(Value::Undefined)
    }

    /// Go `netNeighReplace`: `net.neigh.replace({interface, ip, mac, state, vlan, namespace})`.
    pub fn net_neigh_replace(&self, call: &FunctionCall) -> HostResult<Value> {
        let req = self.net_neigh_request(call, "net.neigh.replace", true)?;
        require_net_access(self, "neigh.write", &req.interface, "net.neigh.replace")?;
        self.net_neigh_transaction_items(vec![PluginControlNetNeighBatchItem::new(req, true)])?;
        Ok(Value::Undefined)
    }

    /// Go `netNeighDelete`: `net.neigh.delete({interface, ip, vlan, namespace})`.
    pub fn net_neigh_delete(&self, call: &FunctionCall) -> HostResult<Value> {
        let req = self.net_neigh_request(call, "net.neigh.delete", false)?;
        require_net_access(self, "neigh.write", &req.interface, "net.neigh.delete")?;
        self.net_neigh_transaction_items(vec![PluginControlNetNeighBatchItem::new(req, false)])?;
        Ok(Value::Undefined)
    }

    /// Go `netNeighList`: `net.neigh.list({interface, family, limit, namespace})` -> `{items, truncated}`.
    pub fn net_neigh_list(&self, call: &FunctionCall) -> HostResult<Value> {
        const API: &str = "net.neigh.list";
        let (req, limit) = self.net_read_request(call, API, true)?;
        require_net_access(self, "neigh.read", &req.interface, API)?;
        let admin = self.net_read_admin_in_namespace_or_throw(&req.namespace, API)?;
        let reader = admin.read_admin().expect("checked by net_read_admin_in_namespace_or_throw");
        let mut items = match reader.neigh_list(&req) {
            Ok(items) => items,
            Err(err) => return Err(api_error(API, &err)),
        };
        let truncated = items.len() as i64 > limit;
        if truncated {
            items.truncate(limit as usize);
        }
        let namespace = normalize_plugin_control_namespace(&req.namespace);
        let out: Vec<GoValue> = items
            .into_iter()
            .map(|mut item| {
                item.namespace = namespace.clone();
                plugin_control_net_neighbor_info_map(&item)
            })
            .collect();
        Ok(read_result(out, truncated))
    }

    /// Go `netBridgeFDBList`: `net.bridge.fdb.list({interface, limit, namespace})` -> `{items, truncated}`.
    pub fn net_bridge_fdb_list(&self, call: &FunctionCall) -> HostResult<Value> {
        const API: &str = "net.bridge.fdb.list";
        let (req, limit) = self.net_read_request(call, API, false)?;
        require_net_access(self, "bridge.fdb.read", &req.interface, API)?;
        let admin = self.net_read_admin_in_namespace_or_throw(&req.namespace, API)?;
        let reader = admin.read_admin().expect("checked by net_read_admin_in_namespace_or_throw");
        let mut items = match reader.bridge_fdb_list(&req) {
            Ok(items) => items,
            Err(err) => return Err(api_error(API, &err)),
        };
        let truncated = items.len() as i64 > limit;
        if truncated {
            items.truncate(limit as usize);
        }
        let namespace = normalize_plugin_control_namespace(&req.namespace);
        let out: Vec<GoValue> = items
            .into_iter()
            .map(|mut item| {
                item.namespace = namespace.clone();
                plugin_control_net_fdb_info_map(&item)
            })
            .collect();
        Ok(read_result(out, truncated))
    }

    /// Go `netReadRequest`.
    fn net_read_request(&self, call: &FunctionCall, operation: &str, allow_family: bool) -> HostResult<(PluginControlNetReadRequest, i64)> {
        let obj = self.required_object_arg(call, 0, "request")?;
        let mut req = PluginControlNetReadRequest {
            namespace: net_namespace_object_field(self, &obj, operation)?,
            interface: first_string_object_field(&obj, &["interface", "dev", "link"]),
            family: String::new(),
        };
        if let Err(err) = validate_plugin_control_interface_name(&req.interface, "interface") {
            return Err(api_error(operation, &err));
        }
        if allow_family {
            req.family = match veer_gocompat::strings::to_lower(&optional_string_object_field(&obj, "family")).as_str() {
                "" | "all" => "all".into(),
                "ipv4" | "inet" | "4" => "ipv4".into(),
                "ipv6" | "inet6" | "6" => "ipv6".into(),
                _ => throwf!("{operation}: family must be all, ipv4, or ipv6"),
            };
        }
        let limit = self.optional_int_object_field(&obj, PLUGIN_CONTROL_NET_READ_DEFAULT_LIMIT, &["limit"]);
        if !(1..=PLUGIN_CONTROL_NET_READ_MAX_LIMIT).contains(&limit) {
            throwf!("{operation}: limit must be between 1 and {PLUGIN_CONTROL_NET_READ_MAX_LIMIT}");
        }
        Ok((req, limit))
    }

    /// Go `requireRouteNetAccess`: `route.write` on every interface of the
    /// route.
    pub fn require_route_net_access(&self, req: &PluginControlNetRouteRequest, operation: &str) -> HostResult<()> {
        let interfaces = plugin_control_net_route_interfaces(req);
        if interfaces.is_empty() {
            throwf!("{operation}: dev or nexthops is required for route.write net_access");
        }
        for interface_name in &interfaces {
            require_net_access(self, "route.write", interface_name, operation)?;
        }
        Ok(())
    }

    /// Go `requireRuleNetAccess`: `rule.write` on iif and oif, or on any
    /// interface for a rule without either.
    pub fn require_rule_net_access(&self, req: &PluginControlNetRuleRequest, operation: &str) -> HostResult<()> {
        let mut interfaces: Vec<&str> = Vec::new();
        if !req.iif.is_empty() {
            interfaces.push(&req.iif);
        }
        if !req.oif.is_empty() && req.oif != req.iif {
            interfaces.push(&req.oif);
        }
        if interfaces.is_empty() {
            return require_any_net_access(self, "rule.write", operation);
        }
        for name in interfaces {
            require_net_access(self, "rule.write", name, operation)?;
        }
        Ok(())
    }

    /// Go `netRouteRequest`.
    pub fn net_route_request(&self, call: &FunctionCall, operation: &str) -> HostResult<PluginControlNetRouteRequest> {
        let obj = self.required_object_arg(call, 0, "request")?;
        let req = PluginControlNetRouteRequest {
            namespace: net_namespace_object_field(self, &obj, operation)?,
            dst: first_string_object_field(&obj, &["dst", "destination", "cidr"]),
            gateway: first_string_object_field(&obj, &["gateway", "gw"]),
            dev: first_string_object_field(&obj, &["dev", "interface", "link"]),
            src: first_string_object_field(&obj, &["src", "source"]),
            table: self.optional_int_object_field(&obj, 0, &["table"]),
            metric: self.optional_int_object_field(&obj, 0, &["metric"]),
            scope: self.optional_int_object_field(&obj, 0, &["scope"]),
            nexthops: self.net_route_nexthops(&obj, operation)?.into(),
            ..Default::default()
        };
        if req.nexthops.is_empty() && go_trim_space(&req.dev).is_empty() {
            throwf!("{operation}: dev is required for route.write net_access");
        }
        match validate_plugin_control_route_request(&req) {
            Ok(normalized) => Ok(normalized),
            Err(err) => Err(api_error(operation, &err)),
        }
    }

    /// Go `netRouteNexthops`.
    fn net_route_nexthops(&self, obj: &hv::Object, operation: &str) -> HostResult<Vec<PluginControlNetRouteNexthop>> {
        let mut value = object_field(obj, "nexthops");
        if !present(&value) {
            value = object_field(obj, "next_hops");
        }
        if !present(&value) {
            return Ok(Vec::new());
        }
        let array = value.to_object()?;
        if array.class_name() != "Array" {
            throwf!("{operation}: nexthops must be an array");
        }
        let length = array.get("length").unwrap_or_default().to_integer();
        if length < 1 || length > PLUGIN_CONTROL_NET_MAX_ROUTE_NEXTHOPS as i64 {
            throwf!("{operation}: nexthops count must be between 1 and {PLUGIN_CONTROL_NET_MAX_ROUTE_NEXTHOPS}");
        }
        let mut out = Vec::with_capacity(length as usize);
        for index in 0..length {
            let item_value = match array.get(&index.to_string()) {
                Some(item) if present(&item) => item,
                _ => throwf!("{operation}: nexthop {index} is missing"),
            };
            let item = item_value.to_object()?;
            if item.class_name() != "Object" {
                throwf!("{operation}: nexthop {index} must be an object");
            }
            out.push(PluginControlNetRouteNexthop {
                gateway: first_string_object_field(&item, &["gateway", "gw"]),
                dev: first_string_object_field(&item, &["dev", "interface", "link"]),
                weight: self.optional_int_object_field(&item, 1, &["weight"]),
                onlink: self.optional_bool_field(&item, "onlink", false),
            });
        }
        Ok(out)
    }

    /// Go `netRuleRequest`.
    pub fn net_rule_request(&self, call: &FunctionCall, operation: &str) -> HostResult<PluginControlNetRuleRequest> {
        let obj = self.required_object_arg(call, 0, "request")?;
        let (mark, has_mark) = self.optional_uint32_object_field(&obj, operation, &["mark", "fwmark"])?;
        let (mask, has_mask) = self.optional_uint32_object_field(&obj, operation, &["mask", "fwmask"])?;
        if has_mask && !has_mark {
            throwf!("{operation}: mask requires mark");
        }
        let mut req = PluginControlNetRuleRequest {
            namespace: net_namespace_object_field(self, &obj, operation)?,
            family: first_string_object_field(&obj, &["family"]),
            priority: self.optional_int_object_field(&obj, 0, &["priority", "pref"]),
            table: self.optional_int_object_field(&obj, 0, &["table", "table_id"]),
            src: first_string_object_field(&obj, &["src", "source", "from"]),
            dst: first_string_object_field(&obj, &["dst", "destination", "to"]),
            mark,
            mask,
            has_mask,
            iif: first_string_object_field(&obj, &["iif", "in_interface"]),
            oif: first_string_object_field(&obj, &["oif", "out_interface"]),
            invert: false,
        };
        req.invert = self.optional_bool_field(&obj, "invert", false);
        if req.priority < 1 || req.priority > 32765 {
            throwf!("{operation}: priority must be between 1 and 32765");
        }
        if req.table < 1 {
            throwf!("{operation}: table must be positive");
        }
        if !req.iif.is_empty() {
            if let Err(err) = validate_plugin_control_interface_name(&req.iif, "iif") {
                return Err(api_error(operation, &err));
            }
        }
        if !req.oif.is_empty() {
            if let Err(err) = validate_plugin_control_interface_name(&req.oif, "oif") {
                return Err(api_error(operation, &err));
            }
        }
        match normalize_plugin_control_rule_request(&req) {
            Ok(normalized) => Ok(normalized),
            Err(err) => Err(api_error(operation, &err)),
        }
    }

    /// Go `netNeighRequest`.
    pub fn net_neigh_request(&self, call: &FunctionCall, operation: &str, require_mac: bool) -> HostResult<PluginControlNetNeighRequest> {
        let obj = self.required_object_arg(call, 0, "request")?;
        let req = PluginControlNetNeighRequest {
            namespace: net_namespace_object_field(self, &obj, operation)?,
            interface: first_string_object_field(&obj, &["interface", "dev", "link"]),
            ip: first_string_object_field(&obj, &["ip", "address"]),
            mac: first_string_object_field(&obj, &["mac", "lladdr"]),
            state: first_string_object_field(&obj, &["state"]),
            vlan: self.optional_int_object_field(&obj, 0, &["vlan", "vlan_id"]),
            ..Default::default()
        };
        if let Err(err) = validate_plugin_control_interface_name(&req.interface, "interface") {
            return Err(api_error(operation, &err));
        }
        match normalize_plugin_control_neigh_request(&req, require_mac) {
            Ok(normalized) => Ok(normalized),
            Err(err) => Err(api_error(operation, &err)),
        }
    }
}

fn read_result(items: Vec<GoValue>, truncated: bool) -> Value {
    let mut out: BTreeMap<String, GoValue> = BTreeMap::new();
    out.insert("items".into(), GoValue::Array(items));
    out.insert("truncated".into(), GoValue::Bool(truncated));
    hv::to_value(GoValue::Object(out))
}
