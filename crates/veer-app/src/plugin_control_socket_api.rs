//! Port of internal/app/plugin_control_socket_api.go: the host methods
//! `net.socket.{open,listen,accept,read,write,close,status,list,watch,
//! unwatch,watchList}` over the runtime's socket registry, their gates
//! (permission `net.tcp` or `net.udp` by network, `net_access` and the
//! endpoint policy of every remote endpoint, the namespace) and result
//! objects.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use veer_gocompat::hostvalue::{self as hv, FunctionCall, Value};
use veer_gocompat::json::GoValue;

use crate::config::go_trim_space;
use crate::plugin_control::{normalize_plugin_control_namespace, plugin_control_has_namespace_access, plugin_control_has_net_access, plugin_control_net_endpoint_policy_for};
use crate::plugin_control_net::{net_namespace_object_field, require_net_access, require_net_endpoint_access, require_plugin_network_namespace};
use crate::plugin_control_runtime::{decode_plugin_control_hex_bytes, valid_plugin_control_handler_name};
use crate::plugin_control_runtime::pending::plugin_path_token;
use crate::plugin_control_runtime::{throwf, HostResult, PluginControlHost};
use crate::plugin_control_socket::{
    is_plugin_control_socket_not_found, normalize_plugin_control_socket_network, plugin_control_socket_is_tcp, plugin_control_socket_is_udp,
    plugin_control_socket_permission, plugin_control_socket_remote_endpoint, plugin_control_socket_resolve_network, PluginControlSocketAddr,
    PluginControlSocketEventHandler, PluginControlSocketInfo, PluginControlSocketListenRequest, PluginControlSocketOpenRequest, PluginControlSocketRegistry,
    PluginControlSocketWatchInfo, PluginControlSocketWatchSpec, PluginControlSocketWriteRequest, PLUGIN_CONTROL_SOCKET_DEFAULT_TIMEOUT,
    PLUGIN_CONTROL_SOCKET_MAX_PAYLOAD, PLUGIN_CONTROL_SOCKET_MAX_TIMEOUT,
};
use crate::plugin_control_socket_events::PLUGIN_CONTROL_SOCKET_WATCH_DEFAULT_BYTES;
use crate::plugin_manifest::pending::plugin_control_has_permission;

fn object_field(obj: &hv::Object, field: &str) -> Value {
    obj.get(field).unwrap_or(Value::Undefined)
}

fn present(value: &Value) -> bool {
    !value.is_undefined() && !value.is_null()
}

fn value_of(map: BTreeMap<String, GoValue>) -> Value {
    hv::to_value(GoValue::Object(map))
}

fn hex(data: &[u8]) -> String {
    data.iter().map(|byte| format!("{byte:02x}")).collect()
}

impl PluginControlHost {
    /// Go `socketOpen`: `net.socket.open({network, interface, remote_ip,
    /// remote_port, local_ip?, local_port?, timeout_ms?, keepalive_ms?,
    /// no_delay?, namespace?})`.
    pub fn socket_open(&self, call: &FunctionCall) -> HostResult<Value> {
        const API: &str = "net.socket.open";
        let registry = self.socket_registry_or_throw(API)?;
        let obj = self.required_object_arg(call, 0, "request")?;
        let network = self.socket_network_object_field(&obj, "network")?;
        let interface_name = self.required_udp_interface_object_field(&obj, "interface")?;
        let local_ip = self.optional_ip_object_field(&obj, &["local_ip", "bind_ip", "source_ip"])?;
        let remote_ip = self.required_ip_object_field(&obj, &["remote_ip", "peer_ip", "dst_ip"])?;
        let remote_port = self.required_port_object_field(&obj, &["remote_port", "peer_port", "dst_port", "port"])?;
        let resolved_network = match plugin_control_socket_resolve_network(&network, local_ip, Some(remote_ip)) {
            Ok(network) => network,
            Err(err) => throwf!("{API}: {err:#}"),
        };
        self.require_socket_network_access(&resolved_network, &interface_name, API)?;
        let (_, operation) = plugin_control_socket_permission(&resolved_network);
        require_net_endpoint_access(self, operation, &interface_name, "", Some(remote_ip), remote_port, API)?;
        let namespace_field = net_namespace_object_field(self, &obj, API)?;
        let namespace = require_plugin_network_namespace(self, &namespace_field, API)?;
        let req = PluginControlSocketOpenRequest {
            network: resolved_network,
            namespace,
            interface: interface_name,
            local_ip,
            local_port: self.optional_port_object_field(&obj, 0, &["local_port", "bind_port", "source_port"])?,
            remote_ip: Some(remote_ip),
            remote_port,
            timeout: self.socket_timeout_object_field(&obj, API)?,
            keep_alive: self.socket_keep_alive_object_field(&obj, API)?,
            no_delay: self.socket_no_delay_object_field(&obj),
        };
        match registry.open(self.plugin().id(), &self.control_generation, &req) {
            Ok(info) => Ok(hv::to_value(plugin_control_socket_info_object(&info))),
            Err(err) => throwf!("{API}: {err:#}"),
        }
    }

    /// Go `socketListen`: a TCP listener or UDP socket.
    pub fn socket_listen(&self, call: &FunctionCall) -> HostResult<Value> {
        const API: &str = "net.socket.listen";
        let registry = self.socket_registry_or_throw(API)?;
        let obj = self.required_object_arg(call, 0, "request")?;
        let network = self.socket_network_object_field(&obj, "network")?;
        let interface_name = self.required_udp_interface_object_field(&obj, "interface")?;
        let local_ip = self.optional_ip_object_field(&obj, &["local_ip", "bind_ip"])?;
        let resolved_network = match plugin_control_socket_resolve_network(&network, local_ip, None) {
            Ok(network) => network,
            Err(err) => throwf!("{API}: {err:#}"),
        };
        self.require_socket_network_access(&resolved_network, &interface_name, API)?;
        let namespace_field = net_namespace_object_field(self, &obj, API)?;
        let namespace = require_plugin_network_namespace(self, &namespace_field, API)?;
        let req = PluginControlSocketListenRequest {
            network: resolved_network,
            namespace,
            interface: interface_name,
            local_ip,
            local_port: self.required_port_object_field(&obj, &["local_port", "bind_port", "port"])?,
            keep_alive: self.socket_keep_alive_object_field(&obj, API)?,
            no_delay: self.socket_no_delay_object_field(&obj),
        };
        match registry.listen(self.plugin().id(), &self.control_generation, &req) {
            Ok(info) => Ok(hv::to_value(plugin_control_socket_info_object(&info))),
            Err(err) => throwf!("{API}: {err:#}"),
        }
    }

    /// Go `socketAccept`: the accepted connection, or `{timeout: true}`.
    pub fn socket_accept(&self, call: &FunctionCall) -> HostResult<Value> {
        const API: &str = "net.socket.accept";
        let registry = self.socket_registry_or_throw(API)?;
        let obj = self.required_object_arg(call, 0, "request")?;
        let handle = self.required_string_object_field(&obj, "handle")?;
        let info = self.socket_info_for_access(&registry, &handle, API)?;
        if !plugin_control_socket_is_tcp(&info.network) || info.kind != "listener" {
            throwf!("{API}: socket {handle} is not a TCP listener");
        }
        let timeout = self.socket_timeout_object_field(&obj, API)?;
        let plugin_id = self.plugin().id().to_string();
        let (accepted, timed_out) = match registry.accept(&plugin_id, &self.control_generation, &handle, timeout) {
            Ok(result) => result,
            Err(err) => throwf!("{API}: {err:#}"),
        };
        if timed_out {
            let mut out = BTreeMap::new();
            out.insert("timeout".to_string(), GoValue::Bool(true));
            return Ok(value_of(out));
        }
        let Some((remote_ip, remote_port)) = plugin_control_socket_remote_endpoint(&accepted.remote_addr) else {
            let _ = registry.close(&plugin_id, &self.control_generation, &accepted.handle);
            throwf!("{API}: accepted socket returned an invalid remote endpoint");
        };
        let (_, operation) = plugin_control_socket_permission(&accepted.network);
        if let (_, Err(err)) = plugin_control_net_endpoint_policy_for(&self.plugin(), operation, &accepted.interface, "", Some(remote_ip), remote_port) {
            let _ = registry.close(&plugin_id, &self.control_generation, &accepted.handle);
            throwf!("{API}: {err:#}");
        }
        Ok(hv::to_value(plugin_control_socket_info_object(&accepted)))
    }

    /// Go `socketRead`: `{payload_hex, bytes, timeout, eof, remote_*?}`.
    pub fn socket_read(&self, call: &FunctionCall) -> HostResult<Value> {
        const API: &str = "net.socket.read";
        let registry = self.socket_registry_or_throw(API)?;
        let obj = self.required_object_arg(call, 0, "request")?;
        let handle = self.required_string_object_field(&obj, "handle")?;
        let info = self.socket_info_for_access(&registry, &handle, API)?;
        let mut max_bytes: i64 = 64 << 10;
        let raw = object_field(&obj, "max_bytes");
        if present(&raw) {
            let value = raw.to_integer();
            if value <= 0 || value > PLUGIN_CONTROL_SOCKET_MAX_PAYLOAD {
                throwf!("{API}: max_bytes must be between 1 and {PLUGIN_CONTROL_SOCKET_MAX_PAYLOAD}");
            }
            max_bytes = value;
        }
        let timeout = self.socket_timeout_object_field(&obj, API)?;
        let plugin_id = self.plugin().id().to_string();
        let result = match registry.read(&plugin_id, &self.control_generation, &handle, max_bytes, timeout) {
            Ok(result) => result,
            Err(err) => throwf!("{API}: {err:#}"),
        };
        if let Some(remote) = &result.remote_addr {
            let Some((remote_ip, remote_port)) = plugin_control_socket_remote_endpoint(&remote.go_string()) else {
                let _ = registry.close(&plugin_id, &self.control_generation, &handle);
                throwf!("{API}: datagram socket returned an invalid remote endpoint");
            };
            let (_, operation) = plugin_control_socket_permission(&info.network);
            if let (_, Err(err)) = plugin_control_net_endpoint_policy_for(&self.plugin(), operation, &info.interface, "", Some(remote_ip), remote_port) {
                let _ = registry.close(&plugin_id, &self.control_generation, &handle);
                throwf!("{API}: {err:#}");
            }
        }
        let mut out = BTreeMap::new();
        out.insert("payload_hex".to_string(), GoValue::String(hex(&result.payload)));
        out.insert("bytes".to_string(), GoValue::Int(result.payload.len() as i64));
        out.insert("timeout".to_string(), GoValue::Bool(result.timeout));
        out.insert("eof".to_string(), GoValue::Bool(result.eof));
        if let Some(remote) = &result.remote_addr {
            plugin_control_socket_addr_string_object(&mut out, "remote", &remote.go_string());
        }
        Ok(value_of(out))
    }

    /// Go `socketWrite`: `{bytes}`; a UDP listener takes `remote_ip` and
    /// `remote_port`.
    pub fn socket_write(&self, call: &FunctionCall) -> HostResult<Value> {
        const API: &str = "net.socket.write";
        let registry = self.socket_registry_or_throw(API)?;
        let obj = self.required_object_arg(call, 0, "request")?;
        let handle = self.required_string_object_field(&obj, "handle")?;
        let info = self.socket_info_for_access(&registry, &handle, API)?;
        let payload = self.socket_payload_object_field(&obj, API)?;
        let mut remote_addr = None;
        let remote_ip = self.optional_ip_object_field(&obj, &["remote_ip", "peer_ip", "dst_ip"])?;
        let remote_port = self.optional_port_object_field(&obj, 0, &["remote_port", "peer_port", "dst_port", "port"])?;
        if remote_ip.is_some() || remote_port > 0 {
            if !plugin_control_socket_is_udp(&info.network) {
                throwf!("{API}: remote address is supported only for UDP datagram listeners");
            }
            let Some(ip) = remote_ip.filter(|_| remote_port > 0) else { throwf!("{API}: remote_ip and remote_port must be provided together") };
            if let Err(err) = plugin_control_socket_resolve_network(&info.network, None, Some(ip)) {
                throwf!("{API}: {err:#}");
            }
            remote_addr = Some(PluginControlSocketAddr::Udp(std::net::SocketAddr::new(ip, remote_port as u16)));
            let (_, operation) = plugin_control_socket_permission(&info.network);
            require_net_endpoint_access(self, operation, &info.interface, "", Some(ip), remote_port, API)?;
        }
        let timeout = self.socket_timeout_object_field(&obj, API)?;
        let result = match registry.write(self.plugin().id(), &self.control_generation, &handle, &PluginControlSocketWriteRequest { payload, remote_addr, timeout }) {
            Ok(result) => result,
            Err(err) => throwf!("{API}: {err:#}"),
        };
        let mut out = BTreeMap::new();
        out.insert("bytes".to_string(), GoValue::Int(result.bytes));
        Ok(value_of(out))
    }

    /// Go `socketClose`: `{closed}`.
    pub fn socket_close(&self, call: &FunctionCall) -> HostResult<Value> {
        const API: &str = "net.socket.close";
        let registry = self.socket_registry_or_throw(API)?;
        self.require_any_socket_permission(API)?;
        let obj = self.required_object_arg(call, 0, "request")?;
        let handle = self.required_string_object_field(&obj, "handle")?;
        match registry.info(self.plugin().id(), &self.control_generation, &handle) {
            Ok(info) => self.require_socket_info_access(&info, API)?,
            Err(err) if is_plugin_control_socket_not_found(&err) => {}
            Err(err) => throwf!("{API}: {err:#}"),
        }
        let closed = match registry.close(self.plugin().id(), &self.control_generation, &handle) {
            Ok(closed) => closed,
            Err(err) => throwf!("{API}: {err:#}"),
        };
        let mut out = BTreeMap::new();
        out.insert("closed".to_string(), GoValue::Bool(closed));
        Ok(value_of(out))
    }

    /// Go `socketStatus`.
    pub fn socket_status(&self, call: &FunctionCall) -> HostResult<Value> {
        const API: &str = "net.socket.status";
        let registry = self.socket_registry_or_throw(API)?;
        let obj = self.required_object_arg(call, 0, "request")?;
        let handle = self.required_string_object_field(&obj, "handle")?;
        let info = self.socket_info_for_access(&registry, &handle, API)?;
        Ok(hv::to_value(plugin_control_socket_info_object(&info)))
    }

    /// Go `socketList`: the generation's sockets the plugin may still use.
    pub fn socket_list(&self, _call: &FunctionCall) -> HostResult<Value> {
        const API: &str = "net.socket.list";
        let registry = self.socket_registry_or_throw(API)?;
        self.require_any_socket_permission(API)?;
        let plugin = self.plugin();
        let mut out = Vec::new();
        for info in registry.list(plugin.id(), &self.control_generation) {
            let (permission, operation) = plugin_control_socket_permission(&info.network);
            if !plugin_control_has_permission(&plugin, permission) || !plugin_control_has_net_access(&plugin, operation, &info.interface) {
                continue;
            }
            if info.namespace != "host" && (!plugin_control_has_permission(&plugin, "net.namespace") || !plugin_control_has_namespace_access(&plugin, &info.namespace)) {
                continue;
            }
            out.push(plugin_control_socket_info_object(&info));
        }
        Ok(hv::to_value(GoValue::Array(out)))
    }

    /// Go `socketWatch`: `net.socket.watch({handle, worker, handler,
    /// max_bytes?})`.
    pub fn socket_watch(&self, call: &FunctionCall) -> HostResult<Value> {
        const API: &str = "net.socket.watch";
        self.require_permission("worker")?;
        let registry = self.socket_registry_or_throw(API)?;
        let obj = self.required_object_arg(call, 0, "request")?;
        let handle = self.required_string_object_field(&obj, "handle")?;
        self.socket_info_for_access(&registry, &handle, API)?;
        let worker = match plugin_path_token(&self.required_string_object_field(&obj, "worker")?) {
            Ok(worker) => worker,
            Err(err) => throwf!("{API}: worker: {err:#}"),
        };
        let handler = go_trim_space(&self.required_string_object_field(&obj, "handler")?).to_string();
        if !valid_plugin_control_handler_name(&handler) {
            throwf!("{API}: handler contains invalid handler name");
        }
        let mut max_bytes = PLUGIN_CONTROL_SOCKET_WATCH_DEFAULT_BYTES;
        let raw = object_field(&obj, "max_bytes");
        if present(&raw) {
            let value = raw.to_integer();
            if value < 1 || value > PLUGIN_CONTROL_SOCKET_MAX_PAYLOAD {
                throwf!("{API}: max_bytes must be between 1 and {PLUGIN_CONTROL_SOCKET_MAX_PAYLOAD}");
            }
            max_bytes = value;
        }
        // Go passed the runtime's method value (a nil runtime still made a
        // handler that refused every event).
        let runtime = self.runtime.clone();
        let handler_fn: PluginControlSocketEventHandler = Arc::new(move |owner, spec, event| match runtime.as_ref().and_then(|rt| rt.upgrade()) {
            Some(rt) => rt.deliver_plugin_control_socket_event(owner, spec, event),
            None => Err(crate::plugin_control_runtime::err_plugin_runtime_target_not_loaded()),
        });
        let spec = PluginControlSocketWatchSpec { worker, handler, max_bytes };
        match registry.watch(self.plugin().id(), &self.control_generation, &handle, spec, Some(handler_fn)) {
            Ok(info) => Ok(hv::to_value(plugin_control_socket_watch_info_object(&info))),
            Err(err) => throwf!("{API}: {err:#}"),
        }
    }

    /// Go `socketUnwatch`: `{stopped}`.
    pub fn socket_unwatch(&self, call: &FunctionCall) -> HostResult<Value> {
        const API: &str = "net.socket.unwatch";
        self.require_permission("worker")?;
        let registry = self.socket_registry_or_throw(API)?;
        let obj = self.required_object_arg(call, 0, "request")?;
        let handle = self.required_string_object_field(&obj, "handle")?;
        match registry.info(self.plugin().id(), &self.control_generation, &handle) {
            Ok(info) => self.require_socket_info_access(&info, API)?,
            Err(err) if is_plugin_control_socket_not_found(&err) => {}
            Err(err) => throwf!("{API}: {err:#}"),
        }
        let stopped = match registry.unwatch(self.plugin().id(), &self.control_generation, &handle) {
            Ok(stopped) => stopped,
            Err(err) => throwf!("{API}: {err:#}"),
        };
        let mut out = BTreeMap::new();
        out.insert("stopped".to_string(), GoValue::Bool(stopped));
        Ok(value_of(out))
    }

    /// Go `socketWatchList`: `[{handle, watch}]`.
    pub fn socket_watch_list(&self, _call: &FunctionCall) -> HostResult<Value> {
        const API: &str = "net.socket.watchList";
        self.require_permission("worker")?;
        let registry = self.socket_registry_or_throw(API)?;
        self.require_any_socket_permission(API)?;
        let plugin = self.plugin();
        let mut out = Vec::new();
        for info in registry.list(plugin.id(), &self.control_generation) {
            let Some(watch) = &info.watch else { continue };
            let (permission, operation) = plugin_control_socket_permission(&info.network);
            if !plugin_control_has_permission(&plugin, permission) || !plugin_control_has_net_access(&plugin, operation, &info.interface) {
                continue;
            }
            let mut item = BTreeMap::new();
            item.insert("handle".to_string(), GoValue::String(info.handle.clone()));
            item.insert("watch".to_string(), plugin_control_socket_watch_info_object(watch));
            out.push(GoValue::Object(item));
        }
        Ok(hv::to_value(GoValue::Array(out)))
    }

    /// Go `socketRegistryOrThrow`.
    pub fn socket_registry_or_throw(&self, api: &str) -> HostResult<Arc<PluginControlSocketRegistry>> {
        match self.runtime().and_then(|rt| rt.ext.socket_registry.lock().clone()) {
            Some(registry) => Ok(registry),
            None => throwf!("{api}: persistent socket registry is unavailable"),
        }
    }

    /// Go `socketInfoForAccess`.
    fn socket_info_for_access(&self, registry: &PluginControlSocketRegistry, handle: &str, api: &str) -> HostResult<PluginControlSocketInfo> {
        let info = match registry.info(self.plugin().id(), &self.control_generation, handle) {
            Ok(info) => info,
            Err(err) => throwf!("{api}: {err:#}"),
        };
        self.require_socket_info_access(&info, api)?;
        Ok(info)
    }

    /// Go `requireSocketInfoAccess`.
    fn require_socket_info_access(&self, info: &PluginControlSocketInfo, api: &str) -> HostResult<()> {
        self.require_socket_network_access(&info.network, &info.interface, api)?;
        require_plugin_network_namespace(self, &info.namespace, api)?;
        Ok(())
    }

    /// Go `requireSocketNetworkAccess`.
    fn require_socket_network_access(&self, network: &str, interface_name: &str, api: &str) -> HostResult<()> {
        let (permission, operation) = plugin_control_socket_permission(network);
        self.require_permission(permission)?;
        require_net_access(self, operation, interface_name, api)
    }

    /// Go `requireAnySocketPermission`.
    fn require_any_socket_permission(&self, api: &str) -> HostResult<()> {
        let plugin = self.plugin();
        if plugin_control_has_permission(&plugin, "net.tcp") {
            return self.require_permission("net.tcp");
        }
        if plugin_control_has_permission(&plugin, "net.udp") {
            return self.require_permission("net.udp");
        }
        throwf!("{api}: permission net.tcp or net.udp is required");
    }

    /// Go `socketNetworkObjectField`.
    fn socket_network_object_field(&self, obj: &hv::Object, field: &str) -> HostResult<String> {
        match normalize_plugin_control_socket_network(&self.required_string_object_field(obj, field)?) {
            Ok(network) => Ok(network),
            Err(err) => throwf!("{field}: {err:#}"),
        }
    }

    /// Go `socketTimeoutObjectField`: 1 s by default, 1..15000 ms, bounded
    /// by the handler deadline.
    pub fn socket_timeout_object_field(&self, obj: &hv::Object, api: &str) -> HostResult<Duration> {
        let mut timeout = PLUGIN_CONTROL_SOCKET_DEFAULT_TIMEOUT;
        let raw = object_field(obj, "timeout_ms");
        if present(&raw) {
            let milliseconds = raw.to_integer();
            let max = PLUGIN_CONTROL_SOCKET_MAX_TIMEOUT.as_millis() as i64;
            if milliseconds <= 0 || milliseconds > max {
                throwf!("{api}: timeout_ms must be between 1 and {max}");
            }
            timeout = Duration::from_millis(milliseconds as u64);
        }
        self.bounded_transport_timeout(timeout, api)
    }

    /// Go `socketKeepAliveObjectField`.
    fn socket_keep_alive_object_field(&self, obj: &hv::Object, api: &str) -> HostResult<Duration> {
        let raw = object_field(obj, "keepalive_ms");
        if !present(&raw) {
            return Ok(Duration::ZERO);
        }
        let milliseconds = raw.to_integer();
        const DAY_MS: i64 = 24 * 60 * 60 * 1000;
        if !(0..=DAY_MS).contains(&milliseconds) {
            throwf!("{api}: keepalive_ms must be between 0 and {DAY_MS}");
        }
        Ok(Duration::from_millis(milliseconds as u64))
    }

    /// Go `socketNoDelayObjectField`: true unless set.
    fn socket_no_delay_object_field(&self, obj: &hv::Object) -> bool {
        let raw = object_field(obj, "no_delay");
        if !present(&raw) {
            return true;
        }
        raw.to_boolean()
    }

    /// Go `socketPayloadObjectField`: `payload_hex` (or `payload`), at most
    /// 1 MiB.
    fn socket_payload_object_field(&self, obj: &hv::Object, api: &str) -> HostResult<Vec<u8>> {
        let mut raw = object_field(obj, "payload_hex");
        if !present(&raw) {
            raw = object_field(obj, "payload");
        }
        if !present(&raw) {
            throwf!("{api}: payload_hex is required");
        }
        let encoded = go_trim_space(&raw.string()).to_string();
        if encoded.len() as i64 > PLUGIN_CONTROL_SOCKET_MAX_PAYLOAD * 3 + 2 {
            throwf!("{api}: encoded payload exceeds the {PLUGIN_CONTROL_SOCKET_MAX_PAYLOAD}-byte limit");
        }
        let payload = match decode_plugin_control_hex_bytes(&encoded) {
            Ok(payload) => payload,
            Err(err) => throwf!("{api}: payload_hex: {err:#}"),
        };
        if payload.len() as i64 > PLUGIN_CONTROL_SOCKET_MAX_PAYLOAD {
            throwf!("{api}: payload exceeds {PLUGIN_CONTROL_SOCKET_MAX_PAYLOAD} bytes");
        }
        Ok(payload)
    }
}

/// Go `pluginControlSocketInfoObject`.
pub fn plugin_control_socket_info_object(info: &PluginControlSocketInfo) -> GoValue {
    let mut out: BTreeMap<String, GoValue> = BTreeMap::new();
    out.insert("handle".into(), GoValue::String(info.handle.clone()));
    out.insert("network".into(), GoValue::String(info.network.clone()));
    out.insert("kind".into(), GoValue::String(info.kind.clone()));
    out.insert("namespace".into(), GoValue::String(normalize_plugin_control_namespace(&info.namespace)));
    out.insert("interface".into(), GoValue::String(info.interface.clone()));
    out.insert("state".into(), GoValue::String(info.state.clone()));
    out.insert("bytes_read".into(), GoValue::Uint(info.bytes_read));
    out.insert("bytes_written".into(), GoValue::Uint(info.bytes_written));
    out.insert("created_at".into(), GoValue::String(info.created_at.utc().format_rfc3339_nano()));
    if !info.parent_handle.is_empty() {
        out.insert("parent_handle".into(), GoValue::String(info.parent_handle.clone()));
    }
    if !info.last_error.is_empty() {
        out.insert("last_error".into(), GoValue::String(info.last_error.clone()));
    }
    if let Some(watch) = &info.watch {
        out.insert("watch".into(), plugin_control_socket_watch_info_object(watch));
    }
    if !info.last_read_at.is_zero() {
        out.insert("last_read_at".into(), GoValue::String(info.last_read_at.utc().format_rfc3339_nano()));
    }
    if !info.last_write_at.is_zero() {
        out.insert("last_write_at".into(), GoValue::String(info.last_write_at.utc().format_rfc3339_nano()));
    }
    plugin_control_socket_addr_string_object(&mut out, "local", &info.local_addr);
    plugin_control_socket_addr_string_object(&mut out, "remote", &info.remote_addr);
    GoValue::Object(out)
}

/// Go `pluginControlSocketWatchInfoObject`.
pub fn plugin_control_socket_watch_info_object(info: &PluginControlSocketWatchInfo) -> GoValue {
    let mut out: BTreeMap<String, GoValue> = BTreeMap::new();
    out.insert("worker".into(), GoValue::String(info.worker.clone()));
    out.insert("handler".into(), GoValue::String(info.handler.clone()));
    out.insert("max_bytes".into(), GoValue::Int(info.max_bytes));
    out.insert("events".into(), GoValue::Uint(info.events));
    out.insert("rejected".into(), GoValue::Uint(info.rejected));
    if !info.last_event_at.is_zero() {
        out.insert("last_event_at".into(), GoValue::String(info.last_event_at.utc().format_rfc3339_nano()));
    }
    if !info.last_error.is_empty() {
        out.insert("last_error".into(), GoValue::String(info.last_error.clone()));
    }
    GoValue::Object(out)
}

/// Go `pluginControlSocketAddrStringObject`: `<prefix>_addr`, and the
/// `_ip` and `_port` it splits into.
pub fn plugin_control_socket_addr_string_object(out: &mut BTreeMap<String, GoValue>, prefix: &str, address: &str) {
    if go_trim_space(address).is_empty() {
        return;
    }
    out.insert(format!("{prefix}_addr"), GoValue::String(address.to_string()));
    let Ok((host, port_text)) = veer_sys::netutil::split_host_port(address) else { return };
    out.insert(format!("{prefix}_ip"), GoValue::String(host));
    if let Ok(port) = veer_gocompat::strconv::atoi(&port_text) {
        out.insert(format!("{prefix}_port"), GoValue::Int(port));
    }
}
