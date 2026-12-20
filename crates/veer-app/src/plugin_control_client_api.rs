//! Port of internal/app/plugin_control_client_api.go: the host methods
//! `net.http.request` and `net.dns.lookup`. Their gates (permission,
//! registration phase, `net_access` and endpoint policy, namespace) run in
//! the host before the broker opens anything.

use std::collections::BTreeMap;
use std::sync::Arc;


use veer_gocompat::hostvalue::{self as hv, FunctionCall, Value};
use veer_gocompat::json::{GoMap, GoValue};

use crate::config::go_trim_space;
use crate::plugin_control::PluginControlNetEndpointPolicy;
use crate::plugin_control_client::proxy::PluginControlHTTPProxy;
use crate::plugin_control_client::{
    parse_plugin_control_resolver, plugin_control_http_remote_port, plugin_control_http_response_object_for, sorted_plugin_control_dns_records,
    validate_plugin_control_dns_request, validate_plugin_control_http_request, PluginControlDNSRequest, PluginControlHTTPRequest, PluginControlNetworkBroker,
    PLUGIN_CONTROL_DNS_MAX_NAME_BYTES, PLUGIN_CONTROL_HTTP_DEFAULT_RESPONSE_BYTES, PLUGIN_CONTROL_HTTP_MAX_REQUEST_BYTES, PLUGIN_CONTROL_HTTP_MAX_URL_BYTES,
    PLUGIN_CONTROL_MAX_RESOLVERS,
};
use crate::plugin_control_net::require_net_endpoint_access;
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

/// The `resolvers` field: an array of `ip`, `ip:port` or `[ipv6]:port`
/// strings (`control.dns_resolvers.v1`); empty when left out.
fn resolvers_field(obj: &hv::Object, api: &str) -> HostResult<Vec<(std::net::IpAddr, i64)>> {
    let items = match field(obj, "resolvers").export() {
        GoValue::Nil => return Ok(Vec::new()),
        GoValue::Array(items) => items,
        _ => throwf!("{api}: resolvers must be an array of DNS server addresses"),
    };
    if items.is_empty() || items.len() > PLUGIN_CONTROL_MAX_RESOLVERS {
        throwf!("{api}: resolvers must list 1 to {PLUGIN_CONTROL_MAX_RESOLVERS} DNS servers");
    }
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let GoValue::String(text) = item else { throwf!("{api}: resolvers must be an array of DNS server addresses") };
        match parse_plugin_control_resolver(&text) {
            Ok(server) => out.push(server),
            Err(err) => throwf!("{api}: {err:#}"),
        }
    }
    Ok(out)
}

impl PluginControlHost {
    /// The `dns` endpoint policy of every listed server, merged: each must
    /// be declared on the interface; the resolver dials only these.
    fn resolvers_policy(&self, interface_name: &str, host_name: &str, resolvers: &[(std::net::IpAddr, i64)], api: &str) -> HostResult<PluginControlNetEndpointPolicy> {
        let mut merged = PluginControlNetEndpointPolicy::default();
        for (ip, port) in resolvers {
            let policy = require_net_endpoint_access(self, "dns", interface_name, host_name, Some(*ip), *port, api)?;
            merged.authorized = true;
            merged.any_ip |= policy.any_ip;
            merged.prefixes.extend(policy.prefixes);
        }
        if merged.any_ip {
            merged.prefixes.clear();
        }
        Ok(merged)
    }
}

impl PluginControlHost {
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
            // A URL is checked against its own limit, not the identifier
            // limit: percent-encoded node names and subscription links run
            // past 64 bytes.
            url: self.required_string_object_field_within(&obj, "url", PLUGIN_CONTROL_HTTP_MAX_URL_BYTES)?,
            interface: interface_name.clone(),
            namespace,
            source_ip: self.optional_ip_object_field(&obj, &["source_ip", "local_ip", "bind_ip"])?,
            resolver_ip: self.optional_ip_object_field(&obj, &["resolver_ip", "dns_server"])?,
            resolver_port: self.optional_port_object_field(&obj, 53, &["resolver_port", "dns_port"])?,
            resolvers: resolvers_field(&obj, API)?,
            dns_transport: optional_string(&obj, "dns_transport"),
            timeout: self.socket_timeout_object_field(&obj, API)?,
            max_response_bytes: self.optional_int_object_field(&obj, PLUGIN_CONTROL_HTTP_DEFAULT_RESPONSE_BYTES, &["max_response_bytes"]),
            response_body: optional_string(&obj, "response_body"),
            server_name: optional_string(&obj, "server_name"),
            reuse_connection: field(&obj, "reuse_connection").to_boolean(),
            plugin: self.plugin().id().to_string(),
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
        let proxy = optional_string(&obj, "proxy");
        let (proxy_username, proxy_password) = (optional_string(&obj, "proxy_username"), optional_string(&obj, "proxy_password"));
        if !proxy.is_empty() {
            match PluginControlHTTPProxy::parse(&proxy, &proxy_username, &proxy_password) {
                Ok(proxy) => req.proxy = Some(proxy),
                Err(err) => throwf!("{API}: {err:#}"),
            }
        } else if !proxy_username.is_empty() || !proxy_password.is_empty() {
            throwf!("{API}: proxy_username and proxy_password need a proxy");
        }
        let parsed = match validate_plugin_control_http_request(&mut req) {
            Ok(parsed) => parsed,
            Err(err) => throwf!("{API}: {err:#}"),
        };
        let remote_host = parsed.hostname();
        let remote_ip = veer_sys::goip::parse_ip(&remote_host);
        let policy_host = if remote_ip.is_some() { String::new() } else { remote_host.clone() };
        req.endpoint_policy = require_net_endpoint_access(self, "http", &interface_name, &policy_host, remote_ip, plugin_control_http_remote_port(&parsed), API)?;
        // The name the host itself resolves: the target's, or the proxy's.
        let mut resolved_host = remote_host.clone();
        if let Some(proxy) = &req.proxy {
            // The proxy resolves the target: its address is never seen here
            // and cannot be held against remote_cidrs.
            if remote_ip.is_none() && !req.endpoint_policy.allows_any_ip() {
                throwf!("{API}: {remote_host} is resolved by the proxy and cannot be checked against remote_cidrs");
            }
            let proxy_ip = veer_sys::goip::parse_ip(&proxy.host);
            let policy_host = if proxy_ip.is_some() { String::new() } else { proxy.host.clone() };
            req.proxy_policy = require_net_endpoint_access(self, "http", &interface_name, &policy_host, proxy_ip, proxy.port, API)?;
            resolved_host = proxy.host.clone();
        }
        if req.resolver_ip.is_some() {
            self.require_permission("net.dns")?;
            require_net_access(self, "dns", &interface_name, API)?;
            req.resolver_policy = require_net_endpoint_access(self, "dns", &interface_name, &resolved_host, req.resolver_ip, req.resolver_port, API)?;
        } else if !req.resolvers.is_empty() {
            self.require_permission("net.dns")?;
            require_net_access(self, "dns", &interface_name, API)?;
            req.resolver_policy = self.resolvers_policy(&interface_name, &resolved_host, &req.resolvers, API)?;
        }
        let broker = self.network_broker_or_throw(API)?;
        let response_body = req.response_body.clone();
        match broker.http_request(req).and_then(|response| plugin_control_http_response_object_for(&response, &response_body)) {
            Ok(value) => Ok(hv::to_value(value)),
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
            // Up to 253 bytes and a trailing dot; the labels are checked in
            // validate_plugin_control_dns_request.
            name: self.required_string_object_field_within(&obj, "name", PLUGIN_CONTROL_DNS_MAX_NAME_BYTES + 1)?,
            record_type: optional_string(&obj, "type"),
            service: optional_string(&obj, "service"),
            protocol: optional_string(&obj, "protocol"),
            interface: interface_name.clone(),
            namespace,
            source_ip: self.optional_ip_object_field(&obj, &["source_ip", "local_ip", "bind_ip"])?,
            resolver_ip: self.optional_ip_object_field(&obj, &["resolver_ip", "server_ip", "dns_server"])?,
            resolver_port: self.optional_port_object_field(&obj, 53, &["resolver_port", "server_port", "dns_port"])?,
            resolvers: resolvers_field(&obj, API)?,
            transport: optional_string(&obj, "transport"),
            timeout: self.socket_timeout_object_field(&obj, API)?,
            ..Default::default()
        };
        if let Err(err) = validate_plugin_control_dns_request(&mut req) {
            throwf!("{API}: {err:#}");
        }
        req.endpoint_policy = if req.resolvers.is_empty() {
            require_net_endpoint_access(self, "dns", &interface_name, &req.name.clone(), req.resolver_ip, req.resolver_port, API)?
        } else {
            self.resolvers_policy(&interface_name, &req.name.clone(), &req.resolvers, API)?
        };
        let broker = self.network_broker_or_throw(API)?;
        let response = match broker.dns_lookup(req) {
            Ok(response) => sorted_plugin_control_dns_records(response),
            Err(err) => throwf!("{API}: {err:#}"),
        };
        let mut out: BTreeMap<String, GoValue> = [
            ("name".to_string(), GoValue::String(response.name)),
            ("type".to_string(), GoValue::String(response.record_type)),
            ("records".to_string(), GoValue::Array(response.records)),
        ]
        .into_iter()
        .collect();
        if !response.resolver_failures.is_empty() {
            out.insert("resolver_failures".to_string(), GoValue::Array(response.resolver_failures.into_iter().map(GoValue::String).collect()));
        }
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
