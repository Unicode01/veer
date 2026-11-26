//! Port of internal/app/plugin_control_client_api.go: the host methods
//! `net.http.request` and `net.dns.lookup`. Their gates (permission,
//! registration phase, `net_access` and endpoint policy, namespace) run in
//! the host before the broker opens anything.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use veer_gocompat::hostvalue::{self as hv, FunctionCall, Value};
use veer_gocompat::json::{GoMap, GoValue};

use crate::config::go_trim_space;
use crate::plugin_control::PluginControlNetEndpointPolicy;
use crate::plugin_control_client::pending::{PLUGIN_CONTROL_SOCKET_DEFAULT_TIMEOUT, PLUGIN_CONTROL_SOCKET_MAX_TIMEOUT};
use crate::plugin_control_client::{
    plugin_control_http_remote_port, plugin_control_http_response_object, sorted_plugin_control_dns_records, validate_plugin_control_dns_request,
    validate_plugin_control_http_request, PluginControlDNSRequest, PluginControlHTTPRequest, PluginControlNetworkBroker, PLUGIN_CONTROL_HTTP_MAX_REQUEST_BYTES,
    PLUGIN_CONTROL_HTTP_MAX_RESPONSE_BYTES,
};
use crate::plugin_control_runtime::pending::{net_namespace_object_field, require_net_access, require_plugin_network_namespace};
use crate::plugin_control_runtime::{throwf, HostResult, PluginControlHost};

/// Go `validatePluginControlClientCallCount`.
pub fn validate_plugin_control_client_call_count(call: &FunctionCall, api: &str) -> anyhow::Result<()> {
    if call.arguments.len() != 1 {
        return Err(anyhow::anyhow!("{api} requires exactly one request object"));
    }
    Ok(())
}

fn field(obj: &hv::Object, name: &str) -> Value {
    obj.get(name).unwrap_or_default()
}

impl PluginControlHost {
    /// Go `optionalIntObjectField` (plugin_control_net.go, RIIR-NEEDS(3c-6),
    /// faithful).
    pub fn optional_int_object_field(&self, obj: &hv::Object, fallback: i64, fields: &[&str]) -> i64 {
        for name in fields {
            let raw = field(obj, name);
            if raw.is_undefined() || raw.is_null() {
                continue;
            }
            return raw.to_integer();
        }
        fallback
    }

    /// Go `socketTimeoutObjectField` (plugin_control_socket_api.go,
    /// RIIR-NEEDS(3c-7), faithful).
    pub fn socket_timeout_object_field(&self, obj: &hv::Object, api: &str) -> HostResult<Duration> {
        let mut timeout = PLUGIN_CONTROL_SOCKET_DEFAULT_TIMEOUT;
        let raw = field(obj, "timeout_ms");
        if !raw.is_undefined() && !raw.is_null() {
            let milliseconds = raw.to_integer();
            let max = PLUGIN_CONTROL_SOCKET_MAX_TIMEOUT.as_millis() as i64;
            if milliseconds <= 0 || milliseconds > max {
                throwf!("{api}: timeout_ms must be between 1 and {max}");
            }
            timeout = Duration::from_millis(milliseconds as u64);
        }
        self.bounded_transport_timeout(timeout, api)
    }

    /// Go `requireNetEndpointAccess` (plugin_control_net.go,
    /// RIIR-NEEDS(3c-6), faithful): the policy the endpoint falls under.
    pub fn require_net_endpoint_policy(
        &self,
        operation: &str,
        interface_name: &str,
        host: &str,
        ip: Option<std::net::IpAddr>,
        port: i64,
        api: &str,
    ) -> HostResult<PluginControlNetEndpointPolicy> {
        let (policy, result) = crate::plugin_control::plugin_control_net_endpoint_policy_for(&self.plugin(), operation, interface_name, host, ip, port);
        if let Err(err) = result {
            throwf!("{api}: {err:#}");
        }
        Ok(policy)
    }

    /// Go `networkBrokerOrThrow`.
    fn network_broker_or_throw(&self, api: &str) -> HostResult<Arc<dyn PluginControlNetworkBroker>> {
        let broker = self.runtime().and_then(|rt| rt.ext.network_broker.lock().clone());
        match broker {
            Some(broker) => Ok(broker),
            None => throwf!("{api}: plugin network broker is unavailable"),
        }
    }

    /// Go `httpRequest`: `net.http.request(request)`.
    pub fn http_request(&self, call: &FunctionCall) -> HostResult<Value> {
        const API: &str = "net.http.request";
        if let Err(err) = validate_plugin_control_client_call_count(call, API) {
            throwf!("{err:#}");
        }
        self.require_permission("net.http")?;
        if self.registration_phase() {
            throwf!("{API} is unavailable during plugin registration");
        }
        let obj = self.required_object_arg(call, 0, "request")?;
        let interface_name = self.required_udp_interface_object_field(&obj, "interface")?;
        require_net_access(self, "http", &interface_name, API)?;
        let namespace = net_namespace_object_field(self, &obj, API)?;
        let namespace = require_plugin_network_namespace(self, &namespace, API)?;
        let mut req = PluginControlHTTPRequest {
            method: optional_string(&obj, "method"),
            url: self.required_string_object_field(&obj, "url")?,
            interface: interface_name.clone(),
            namespace,
            source_ip: self.optional_ip_object_field(&obj, &["source_ip", "local_ip", "bind_ip"])?,
            resolver_ip: self.optional_ip_object_field(&obj, &["resolver_ip", "dns_server"])?,
            resolver_port: self.optional_port_object_field(&obj, 53, &["resolver_port", "dns_port"])?,
            dns_transport: optional_string(&obj, "dns_transport"),
            timeout: self.socket_timeout_object_field(&obj, API)?,
            max_response_bytes: self.optional_int_object_field(&obj, PLUGIN_CONTROL_HTTP_MAX_RESPONSE_BYTES, &["max_response_bytes"]),
            server_name: optional_string(&obj, "server_name"),
            ..Default::default()
        };
        let raw = field(&obj, "follow_redirects");
        if !raw.is_undefined() && !raw.is_null() {
            req.follow_redirects = raw.to_boolean();
        }
        req.max_redirects = self.optional_int_object_field(&obj, 3, &["max_redirects"]);
        let raw = field(&obj, "headers");
        if !raw.is_undefined() && !raw.is_null() {
            let mut headers: GoMap<String, String> = GoMap::new();
            self.export_json_value(&raw, &mut headers, &format!("{API} headers"))?;
            req.headers = headers.iter().map(|(name, value)| (name.clone(), value.clone())).collect::<BTreeMap<_, _>>();
        }
        let body_text = optional_string(&obj, "body_text");
        let body_hex = optional_string(&obj, "body_hex");
        if !body_text.is_empty() && !body_hex.is_empty() {
            throwf!("{API}: body_text and body_hex are mutually exclusive");
        }
        if !body_hex.is_empty() {
            if body_hex.len() > PLUGIN_CONTROL_HTTP_MAX_REQUEST_BYTES * 2 {
                throwf!("{API}: body_hex exceeds {PLUGIN_CONTROL_HTTP_MAX_REQUEST_BYTES} bytes");
            }
            match decode_hex(go_trim_space(&body_hex)) {
                Some(decoded) => req.body = decoded,
                None => throwf!("{API}: body_hex is invalid"),
            }
        } else {
            req.body = body_text.into_bytes();
        }
        req.ca_pem = optional_string(&obj, "ca_pem").into_bytes();
        req.client_cert_pem = optional_string(&obj, "client_cert_pem").into_bytes();
        req.client_key_pem = optional_string(&obj, "client_key_pem").into_bytes();
        let parsed = match validate_plugin_control_http_request(&mut req) {
            Ok(parsed) => parsed,
            Err(err) => throwf!("{API}: {err:#}"),
        };
        let remote_host = parsed.hostname();
        let remote_ip = veer_sys::goip::parse_ip(&remote_host);
        let policy_host = if remote_ip.is_some() { String::new() } else { remote_host.clone() };
        req.endpoint_policy = self.require_net_endpoint_policy("http", &interface_name, &policy_host, remote_ip, plugin_control_http_remote_port(&parsed), API)?;
        if req.resolver_ip.is_some() {
            self.require_permission("net.dns")?;
            require_net_access(self, "dns", &interface_name, API)?;
            req.resolver_policy = self.require_net_endpoint_policy("dns", &interface_name, &remote_host, req.resolver_ip, req.resolver_port, API)?;
        }
        let broker = self.network_broker_or_throw(API)?;
        match broker.http_request(req) {
            Ok(response) => Ok(hv::to_value(plugin_control_http_response_object(&response))),
            Err(err) => throwf!("{API}: {err:#}"),
        }
    }

    /// Go `dnsLookup`: `net.dns.lookup(request)`.
    pub fn dns_lookup(&self, call: &FunctionCall) -> HostResult<Value> {
        const API: &str = "net.dns.lookup";
        if let Err(err) = validate_plugin_control_client_call_count(call, API) {
            throwf!("{err:#}");
        }
        self.require_permission("net.dns")?;
        if self.registration_phase() {
            throwf!("{API} is unavailable during plugin registration");
        }
        let obj = self.required_object_arg(call, 0, "request")?;
        let interface_name = self.required_udp_interface_object_field(&obj, "interface")?;
        require_net_access(self, "dns", &interface_name, API)?;
        let namespace = net_namespace_object_field(self, &obj, API)?;
        let namespace = require_plugin_network_namespace(self, &namespace, API)?;
        let mut req = PluginControlDNSRequest {
            name: self.required_string_object_field(&obj, "name")?,
            record_type: optional_string(&obj, "type"),
            service: optional_string(&obj, "service"),
            protocol: optional_string(&obj, "protocol"),
            interface: interface_name.clone(),
            namespace,
            source_ip: self.optional_ip_object_field(&obj, &["source_ip", "local_ip", "bind_ip"])?,
            resolver_ip: self.optional_ip_object_field(&obj, &["resolver_ip", "server_ip", "dns_server"])?,
            resolver_port: self.optional_port_object_field(&obj, 53, &["resolver_port", "server_port", "dns_port"])?,
            transport: optional_string(&obj, "transport"),
            timeout: self.socket_timeout_object_field(&obj, API)?,
            ..Default::default()
        };
        if let Err(err) = validate_plugin_control_dns_request(&mut req) {
            throwf!("{API}: {err:#}");
        }
        req.endpoint_policy = self.require_net_endpoint_policy("dns", &interface_name, &req.name.clone(), req.resolver_ip, req.resolver_port, API)?;
        let broker = self.network_broker_or_throw(API)?;
        let response = match broker.dns_lookup(req) {
            Ok(response) => sorted_plugin_control_dns_records(response),
            Err(err) => throwf!("{API}: {err:#}"),
        };
        let out: BTreeMap<String, GoValue> = [
            ("name".to_string(), GoValue::String(response.name)),
            ("type".to_string(), GoValue::String(response.record_type)),
            ("records".to_string(), GoValue::Array(response.records)),
        ]
        .into_iter()
        .collect();
        Ok(hv::to_value(GoValue::Object(out)))
    }
}

/// Go `hex.DecodeString`.
fn decode_hex(value: &str) -> Option<Vec<u8>> {
    if value.len() % 2 != 0 {
        return None;
    }
    (0..value.len()).step_by(2).map(|i| u8::from_str_radix(value.get(i..i + 2)?, 16).ok()).collect()
}

/// Go `optionalStringObjectField`.
fn optional_string(obj: &hv::Object, name: &str) -> String {
    let value = field(obj, name);
    if value.is_undefined() || value.is_null() {
        return String::new();
    }
    go_trim_space(&value.string()).to_string()
}
