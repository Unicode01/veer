//! Port of internal/app/plugin_control_client.go: the plugin network broker
//! behind `net.http.request` and `net.dns.lookup`. The host opens every
//! socket (through the plugin socket transport, bound to the plugin's
//! interface and namespace), checks each destination against the
//! plugin's `net_access` endpoint policy, and bounds requests, responses,
//! redirects and records as Go did.
//!
//! The HTTP client is hyper (HTTP/1.1, one connection per request, as Go's
//! transport with keep-alives off and HTTP/2 not forced) over the
//! transport's TCP socket, with rustls for TLS 1.2+ (system roots from
//! Go's certificate locations, plus `ca_pem`). The resolver is Go's
//! pure-Go resolver ([`dns`]).
//!
//! Go deviations: responses are not asked for gzip (Go's transport asked
//! and decompressed transparently; bodies are the same, a server may send
//! a Content-Length header Go would have dropped); TLS errors and some
//! client error texts are worded by rustls/hyper rather than crypto/tls and
//! net/http (the `<Method> "<url>": ` prefix of Go's url.Error is kept).

pub mod dns;
pub mod url;

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{anyhow, Result};
use veer_gocompat::json::GoValue;

use crate::config::go_trim_space;
use crate::plugin_control::PluginControlNetEndpointPolicy;
use url::{parse_go_url, GoUrl};

pub const PLUGIN_CONTROL_HTTP_MAX_REQUEST_BYTES: usize = 1 << 20;
pub const PLUGIN_CONTROL_HTTP_MAX_RESPONSE_BYTES: i64 = 4 << 20;
pub const PLUGIN_CONTROL_HTTP_MAX_HEADERS: usize = 64;
pub const PLUGIN_CONTROL_HTTP_MAX_HEADER_BYTES: usize = 64 << 10;
pub const PLUGIN_CONTROL_HTTP_MAX_URL_BYTES: usize = 4096;
pub const PLUGIN_CONTROL_HTTP_MAX_REDIRECTS: i64 = 5;
pub const PLUGIN_CONTROL_DNS_MAX_RECORDS: usize = 128;
pub const PLUGIN_CONTROL_DNS_MAX_RECORD_BYTES: usize = 64 << 10;

/// Go `pluginControlNetworkBroker`. Each call is bounded by the request's
/// timeout (Go's context).
pub trait PluginControlNetworkBroker: Send + Sync {
    fn http_request(&self, req: PluginControlHTTPRequest) -> Result<PluginControlHTTPResponse>;
    fn dns_lookup(&self, req: PluginControlDNSRequest) -> Result<PluginControlDNSResponse>;
}

/// Go `pluginControlHTTPRequest`.
#[derive(Debug, Clone, Default)]
pub struct PluginControlHTTPRequest {
    pub method: String,
    pub url: String,
    /// Go `map[string]string`.
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
    pub interface: String,
    pub namespace: String,
    pub source_ip: Option<IpAddr>,
    pub resolver_ip: Option<IpAddr>,
    pub resolver_port: i64,
    pub dns_transport: String,
    pub timeout: Duration,
    pub max_response_bytes: i64,
    pub follow_redirects: bool,
    pub max_redirects: i64,
    pub server_name: String,
    pub ca_pem: Vec<u8>,
    pub client_cert_pem: Vec<u8>,
    pub client_key_pem: Vec<u8>,
    pub endpoint_policy: PluginControlNetEndpointPolicy,
    pub resolver_policy: PluginControlNetEndpointPolicy,
}

/// Go `pluginControlHTTPResponse`.
#[derive(Debug, Clone, Default)]
pub struct PluginControlHTTPResponse {
    pub status_code: i64,
    pub status: String,
    /// Go `map[string][]string` (canonical header keys; nil is `null`).
    pub headers: veer_gocompat::json::GoMap<String, Vec<String>>,
    pub body: Vec<u8>,
    pub final_url: String,
}

/// Go `pluginControlDNSRequest`.
#[derive(Debug, Clone, Default)]
pub struct PluginControlDNSRequest {
    pub name: String,
    pub record_type: String,
    pub service: String,
    pub protocol: String,
    pub interface: String,
    pub namespace: String,
    pub source_ip: Option<IpAddr>,
    pub resolver_ip: Option<IpAddr>,
    pub resolver_port: i64,
    pub transport: String,
    pub timeout: Duration,
    pub endpoint_policy: PluginControlNetEndpointPolicy,
}

/// Go `pluginControlDNSResponse`: records are strings, or MX/SRV objects
/// (`{host, preference}`, `{target, port, priority, weight}`).
#[derive(Debug, Clone, Default)]
pub struct PluginControlDNSResponse {
    pub name: String,
    pub record_type: String,
    pub records: Vec<GoValue>,
}

/// Go `defaultPluginControlNetworkBroker`.
pub struct DefaultPluginControlNetworkBroker {
    pub transport: Option<Arc<dyn pending::PluginControlSocketTransport>>,
}

/// Go `newPluginControlNetworkBroker`.
pub fn new_plugin_control_network_broker(transport: Option<Arc<dyn pending::PluginControlSocketTransport>>) -> Arc<dyn PluginControlNetworkBroker> {
    Arc::new(DefaultPluginControlNetworkBroker { transport })
}

/// Go `pluginControlDNSDialConfig`.
#[derive(Debug, Clone, Default)]
pub struct PluginControlDNSDialConfig {
    pub interface: String,
    pub namespace: String,
    pub source_ip: Option<IpAddr>,
    pub resolver_ip: Option<IpAddr>,
    pub resolver_port: i64,
    pub transport: String,
    pub timeout: Duration,
    pub endpoint_policy: PluginControlNetEndpointPolicy,
}

fn join_host_port(ip: &IpAddr, port: i64) -> String {
    let host = veer_sys::goip::ip_string(ip);
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// Go `net.SplitHostPort` (the forms the resolver passes).
fn split_host_port(address: &str) -> Option<(String, String)> {
    if let Some(rest) = address.strip_prefix('[') {
        let end = rest.find(']')?;
        let port = rest[end + 1..].strip_prefix(':')?;
        return Some((rest[..end].to_string(), port.to_string()));
    }
    let colon = address.rfind(':')?;
    if address[..colon].contains(':') {
        return None;
    }
    Some((address[..colon].to_string(), address[colon + 1..].to_string()))
}

impl DefaultPluginControlNetworkBroker {
    fn transport(&self) -> Result<&Arc<dyn pending::PluginControlSocketTransport>> {
        self.transport.as_ref().ok_or_else(|| anyhow!("plugin HTTP transport is unavailable"))
    }

    /// Go `pluginControlResolver`'s Dial: the configured resolver (or the
    /// one the resolver asks for), inside the endpoint policy, over the
    /// configured transport.
    fn resolver_dial(&self, cfg: &PluginControlDNSDialConfig, address: &str, deadline: Instant) -> Result<pending::PluginControlSocketConn> {
        let transport = self.transport()?;
        let (resolver_ip, resolver_port) = match cfg.resolver_ip {
            Some(ip) => (Some(ip), cfg.resolver_port),
            None => {
                let (host, port) = split_host_port(address).ok_or_else(|| anyhow!("address {address}: missing port in address"))?;
                (veer_sys::goip::parse_ip(host.trim_matches(|c| c == '[' || c == ']')), port.parse::<i64>().unwrap_or(0))
            }
        };
        let Some(resolver_ip) = resolver_ip.filter(|_| (1..=65535).contains(&resolver_port)) else {
            return Err(anyhow!("DNS resolver address is invalid"));
        };
        if cfg.endpoint_policy.authorized && !cfg.endpoint_policy.allows_ip(Some(resolver_ip)) {
            return Err(anyhow!("DNS resolver {} is outside declared remote_cidrs", join_host_port(&resolver_ip, resolver_port)));
        }
        let transport_name = if cfg.transport.is_empty() { "udp" } else { cfg.transport.as_str() };
        let network = pending::plugin_control_socket_resolve_network(transport_name, cfg.source_ip, Some(resolver_ip))?;
        transport.dial(&pending::PluginControlSocketOpenRequest {
            network,
            namespace: cfg.namespace.clone(),
            interface: cfg.interface.clone(),
            local_ip: cfg.source_ip,
            remote_ip: Some(resolver_ip),
            remote_port: resolver_port,
            timeout: cfg.timeout.min(deadline.saturating_duration_since(Instant::now())),
            no_delay: true,
            ..Default::default()
        })
    }

    /// Go `lookupPluginControlIPs`.
    fn lookup_plugin_control_ips(&self, host: &str, cfg: &PluginControlDNSDialConfig, deadline: Instant) -> Result<Vec<IpAddr>> {
        if let Some(ip) = veer_sys::goip::parse_ip(host.trim_matches(|c| c == '[' || c == ']')) {
            return Ok(vec![ip]);
        }
        if let Err(err) = normalize_plugin_control_dns_name(host, false) {
            return Err(anyhow!("HTTP destination hostname: {err:#}"));
        }
        let dial = |_network: &str, address: &str| self.resolver_dial(cfg, address, deadline);
        let values = dns::GoResolver::system(&dial, deadline).lookup_ip("ip", host)?;
        if values.is_empty() {
            return Err(anyhow!("HTTP destination hostname resolved to no addresses"));
        }
        Ok(values)
    }

    /// Go `pluginHTTPDialContext`: a TCP connection to `host:port`, trying
    /// each address inside the endpoint policy.
    fn http_dial(&self, req: &PluginControlHTTPRequest, host: &str, port: i64, deadline: Instant) -> Result<std::net::TcpStream> {
        let transport = self.transport()?;
        if !(1..=65535).contains(&port) {
            return Err(anyhow!("HTTP destination port is invalid"));
        }
        let ips = self.lookup_plugin_control_ips(
            host,
            &PluginControlDNSDialConfig {
                interface: req.interface.clone(),
                namespace: req.namespace.clone(),
                source_ip: req.source_ip,
                resolver_ip: req.resolver_ip,
                resolver_port: req.resolver_port,
                transport: req.dns_transport.clone(),
                timeout: req.timeout,
                endpoint_policy: req.resolver_policy.clone(),
            },
            deadline,
        )?;
        let mut failures = Vec::new();
        for ip in ips {
            if !req.endpoint_policy.allows_ip(Some(ip)) {
                failures.push(format!("{}: destination is outside declared remote_cidrs", veer_sys::goip::ip_string(&ip)));
                continue;
            }
            let network = match pending::plugin_control_socket_resolve_network("tcp", req.source_ip, Some(ip)) {
                Ok(network) => network,
                Err(err) => {
                    failures.push(format!("{err:#}"));
                    continue;
                }
            };
            match transport.dial(&pending::PluginControlSocketOpenRequest {
                network,
                namespace: req.namespace.clone(),
                interface: req.interface.clone(),
                local_ip: req.source_ip,
                remote_ip: Some(ip),
                remote_port: port,
                timeout: req.timeout.min(deadline.saturating_duration_since(Instant::now())),
                keep_alive: Duration::from_secs(30),
                no_delay: true,
                ..Default::default()
            }) {
                Ok(pending::PluginControlSocketConn::Tcp(stream)) => return Ok(stream),
                Ok(pending::PluginControlSocketConn::Udp(_)) => failures.push(format!("{}: transport returned a datagram socket", veer_sys::goip::ip_string(&ip))),
                Err(err) => failures.push(format!("{}: {err:#}", veer_sys::goip::ip_string(&ip))),
            }
        }
        Err(anyhow!("HTTP destination dial failed: {}", failures.join("; ")))
    }
}

impl PluginControlNetworkBroker for DefaultPluginControlNetworkBroker {
    /// Go `HTTPRequest`.
    fn http_request(&self, mut req: PluginControlHTTPRequest) -> Result<PluginControlHTTPResponse> {
        self.transport()?;
        let parsed = validate_plugin_control_http_request(&mut req)?;
        if !req.endpoint_policy.authorized {
            return Err(anyhow!("HTTP endpoint policy is required"));
        }
        if req.resolver_ip.is_some() && !req.resolver_policy.authorized {
            return Err(anyhow!("HTTP custom resolver endpoint policy is required"));
        }
        let tls = http::plugin_control_http_client_tls_config(&req, &parsed)?;
        http::run_http_request(self, &req, parsed, tls)
    }

    /// Go `DNSLookup`.
    fn dns_lookup(&self, mut req: PluginControlDNSRequest) -> Result<PluginControlDNSResponse> {
        if self.transport.is_none() {
            return Err(anyhow!("plugin DNS transport is unavailable"));
        }
        validate_plugin_control_dns_request(&mut req)?;
        if !req.endpoint_policy.authorized {
            return Err(anyhow!("DNS endpoint policy is required"));
        }
        let deadline = Instant::now() + req.timeout;
        let cfg = PluginControlDNSDialConfig {
            interface: req.interface.clone(),
            namespace: req.namespace.clone(),
            source_ip: req.source_ip,
            resolver_ip: req.resolver_ip,
            resolver_port: req.resolver_port,
            transport: req.transport.clone(),
            timeout: req.timeout,
            endpoint_policy: req.endpoint_policy.clone(),
        };
        let dial = |_network: &str, address: &str| self.resolver_dial(&cfg, address, deadline);
        let resolver = dns::GoResolver::system(&dial, deadline);
        let mut response = PluginControlDNSResponse { name: req.name.clone(), record_type: req.record_type.clone(), records: Vec::new() };
        match req.record_type.as_str() {
            "ip" | "a" | "aaaa" => {
                let network = match req.record_type.as_str() {
                    "a" => "ip4",
                    "aaaa" => "ip6",
                    _ => "ip",
                };
                for ip in resolver.lookup_ip(network, &req.name)? {
                    response.records.push(GoValue::String(veer_sys::goip::ip_string(&ip)));
                }
            }
            "txt" => response.records.extend(resolver.lookup_txt(&req.name)?.into_iter().map(GoValue::String)),
            "mx" => {
                for (host, preference) in resolver.lookup_mx(&req.name)? {
                    response.records.push(GoValue::Object(
                        [("host".to_string(), GoValue::String(host)), ("preference".to_string(), GoValue::Uint(preference as u64))].into_iter().collect(),
                    ));
                }
            }
            "srv" => {
                for (target, port, priority, weight) in resolver.lookup_srv(&req.service, &req.protocol, &req.name)? {
                    response.records.push(GoValue::Object(
                        [
                            ("target".to_string(), GoValue::String(target)),
                            ("port".to_string(), GoValue::Uint(port as u64)),
                            ("priority".to_string(), GoValue::Uint(priority as u64)),
                            ("weight".to_string(), GoValue::Uint(weight as u64)),
                        ]
                        .into_iter()
                        .collect(),
                    ));
                }
            }
            "cname" => response.records.push(GoValue::String(resolver.lookup_cname(&req.name)?)),
            "ptr" => response.records.extend(resolver.lookup_addr(&req.name)?.into_iter().map(GoValue::String)),
            _ => {}
        }
        validate_plugin_control_dns_response(&response)?;
        Ok(response)
    }
}

/// Go `http.CanonicalHeaderKey`.
pub fn canonical_header_key(name: &str) -> String {
    let valid = name.bytes().all(|c| c.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&c));
    if !valid || name.is_empty() {
        return name.to_string();
    }
    let mut upper = true;
    name.bytes()
        .map(|c| {
            let out = if upper { c.to_ascii_uppercase() } else { c.to_ascii_lowercase() };
            upper = c == b'-';
            out as char
        })
        .collect()
}

/// Go `httpguts.ValidHeaderFieldName`.
fn valid_header_field_name(name: &str) -> bool {
    !name.is_empty() && name.bytes().all(|c| c.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&c))
}

/// Go `httpguts.ValidHeaderFieldValue`.
fn valid_header_field_value(value: &str) -> bool {
    value.bytes().all(|c| !((c < b' ' && c != b'\t') || c == 0x7f))
}

/// Go `validatePluginControlHTTPRequest`: normalizes the request and
/// returns its parsed URL.
pub fn validate_plugin_control_http_request(req: &mut PluginControlHTTPRequest) -> Result<GoUrl> {
    req.method = go_trim_space(&req.method).to_uppercase();
    if req.method.is_empty() {
        req.method = "GET".to_string();
    }
    if !matches!(req.method.as_str(), "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE" | "OPTIONS") {
        return Err(anyhow!("HTTP method {} is not allowed", veer_gocompat::fmt::quote(&req.method)));
    }
    if req.url.is_empty() || req.url.len() > PLUGIN_CONTROL_HTTP_MAX_URL_BYTES {
        return Err(anyhow!("HTTP URL must contain 1 to {PLUGIN_CONTROL_HTTP_MAX_URL_BYTES} bytes"));
    }
    let mut parsed = match parse_go_url(&req.url) {
        Ok(parsed) if !parsed.scheme.is_empty() && !parsed.host.is_empty() => parsed,
        _ => return Err(anyhow!("HTTP URL is invalid")),
    };
    parsed.scheme = veer_gocompat::strings::to_lower(&parsed.scheme);
    if parsed.scheme != "http" && parsed.scheme != "https" {
        return Err(anyhow!("HTTP URL scheme must be http or https"));
    }
    if parsed.user.is_some() {
        return Err(anyhow!("HTTP URL userinfo is not allowed"));
    }
    if !parsed.fragment.is_empty() {
        return Err(anyhow!("HTTP URL fragments are not allowed"));
    }
    let port = parsed.port();
    if !port.is_empty() && !matches!(port.parse::<i64>(), Ok(1..=65535)) {
        return Err(anyhow!("HTTP URL port is invalid"));
    }
    if req.body.len() > PLUGIN_CONTROL_HTTP_MAX_REQUEST_BYTES {
        return Err(anyhow!("HTTP request body exceeds {PLUGIN_CONTROL_HTTP_MAX_REQUEST_BYTES} bytes"));
    }
    if req.headers.len() > PLUGIN_CONTROL_HTTP_MAX_HEADERS {
        return Err(anyhow!("HTTP request headers exceed {PLUGIN_CONTROL_HTTP_MAX_HEADERS} entries"));
    }
    let mut header_bytes = 0;
    let mut normalized = BTreeMap::new();
    for (name, value) in &req.headers {
        let name = canonical_header_key(go_trim_space(name));
        if name.is_empty() || !valid_header_field_name(&name) || !valid_header_field_value(value) || name.eq_ignore_ascii_case("Host") {
            return Err(anyhow!("HTTP request header {} is invalid or reserved", veer_gocompat::fmt::quote(&name)));
        }
        header_bytes += name.len() + value.len();
        if header_bytes > PLUGIN_CONTROL_HTTP_MAX_HEADER_BYTES {
            return Err(anyhow!("HTTP request headers exceed {PLUGIN_CONTROL_HTTP_MAX_HEADER_BYTES} bytes"));
        }
        normalized.insert(name, value.clone());
    }
    req.headers = normalized;
    let max_timeout = pending::PLUGIN_CONTROL_SOCKET_MAX_TIMEOUT;
    if req.timeout.is_zero() || req.timeout > max_timeout {
        return Err(anyhow!("HTTP timeout must be between 1ms and {}", veer_gocompat::time::GoDuration::from_std(max_timeout).go_string()));
    }
    if req.max_response_bytes == 0 {
        req.max_response_bytes = PLUGIN_CONTROL_HTTP_MAX_RESPONSE_BYTES;
    }
    if req.max_response_bytes < 1 || req.max_response_bytes > PLUGIN_CONTROL_HTTP_MAX_RESPONSE_BYTES {
        return Err(anyhow!("HTTP max_response_bytes must be between 1 and {PLUGIN_CONTROL_HTTP_MAX_RESPONSE_BYTES}"));
    }
    if req.max_redirects == 0 {
        req.max_redirects = 3;
    }
    if req.max_redirects < 1 || req.max_redirects > PLUGIN_CONTROL_HTTP_MAX_REDIRECTS {
        return Err(anyhow!("HTTP max_redirects must be between 1 and {PLUGIN_CONTROL_HTTP_MAX_REDIRECTS}"));
    }
    if req.resolver_port == 0 {
        req.resolver_port = 53;
    }
    if req.resolver_ip.is_some() && !(1..=65535).contains(&req.resolver_port) {
        return Err(anyhow!("HTTP resolver_port is invalid"));
    }
    req.dns_transport = veer_gocompat::strings::to_lower(go_trim_space(&req.dns_transport));
    if req.dns_transport.is_empty() {
        req.dns_transport = "udp".to_string();
    }
    if req.dns_transport != "udp" && req.dns_transport != "tcp" {
        return Err(anyhow!("HTTP dns_transport must be udp or tcp"));
    }
    let limit = PLUGIN_CONTROL_HTTP_MAX_RESPONSE_BYTES as usize;
    if req.ca_pem.len() > limit || req.client_cert_pem.len() > limit || req.client_key_pem.len() > limit {
        return Err(anyhow!("HTTP TLS material exceeds the bounded input limit"));
    }
    if req.client_cert_pem.is_empty() != req.client_key_pem.is_empty() {
        return Err(anyhow!("HTTP client certificate and key must be provided together"));
    }
    Ok(parsed)
}

/// Go `boundedPluginControlHTTPHeaders`.
pub fn bounded_plugin_control_http_headers(headers: &[(String, Vec<String>)]) -> Result<BTreeMap<String, Vec<String>>> {
    if headers.len() > PLUGIN_CONTROL_HTTP_MAX_HEADERS {
        return Err(anyhow!("HTTP response headers exceed {PLUGIN_CONTROL_HTTP_MAX_HEADERS} entries"));
    }
    let mut out = BTreeMap::new();
    let mut bytes = 0;
    for (name, values) in headers {
        for value in values {
            bytes += name.len() + value.len();
            if bytes > PLUGIN_CONTROL_HTTP_MAX_HEADER_BYTES {
                return Err(anyhow!("HTTP response headers exceed {PLUGIN_CONTROL_HTTP_MAX_HEADER_BYTES} bytes"));
            }
        }
        out.insert(name.clone(), values.clone());
    }
    Ok(out)
}

/// Go `pluginControlHTTPOrigin`.
pub fn plugin_control_http_origin(value: &GoUrl) -> String {
    let mut port = value.port();
    if port.is_empty() {
        port = if value.scheme.eq_ignore_ascii_case("https") { "443".into() } else { "80".into() };
    }
    format!("{}://{}:{port}", veer_gocompat::strings::to_lower(&value.scheme), veer_gocompat::strings::to_lower(&value.hostname()))
}

/// Go `pluginControlHTTPRemotePort`.
pub fn plugin_control_http_remote_port(value: &GoUrl) -> i64 {
    let port = value.port();
    if !port.is_empty() {
        return port.parse().unwrap_or(0);
    }
    if value.scheme.eq_ignore_ascii_case("https") {
        443
    } else {
        80
    }
}

/// Go `validatePluginControlDNSRequest`.
pub fn validate_plugin_control_dns_request(req: &mut PluginControlDNSRequest) -> Result<()> {
    req.record_type = veer_gocompat::strings::to_lower(go_trim_space(&req.record_type));
    if req.record_type.is_empty() {
        req.record_type = "ip".to_string();
    }
    if !matches!(req.record_type.as_str(), "ip" | "a" | "aaaa" | "txt" | "mx" | "srv" | "cname" | "ptr") {
        return Err(anyhow!("DNS type must be one of ip, a, aaaa, txt, mx, srv, cname, ptr"));
    }
    req.name = normalize_plugin_control_dns_name(&req.name, req.record_type == "ptr")?;
    if req.record_type == "srv" {
        let trim = |value: &str| veer_gocompat::strings::to_lower(go_trim_space(value)).strip_prefix('_').map(str::to_string).unwrap_or_else(|| veer_gocompat::strings::to_lower(go_trim_space(value)));
        req.service = trim(&req.service);
        req.protocol = trim(&req.protocol);
        if !valid_plugin_control_dns_label(&req.service) || !valid_plugin_control_dns_label(&req.protocol) {
            return Err(anyhow!("DNS SRV service and protocol are required"));
        }
    }
    let max_timeout = pending::PLUGIN_CONTROL_SOCKET_MAX_TIMEOUT;
    if req.timeout.is_zero() || req.timeout > max_timeout {
        return Err(anyhow!("DNS timeout must be between 1ms and {}", veer_gocompat::time::GoDuration::from_std(max_timeout).go_string()));
    }
    if req.resolver_port == 0 {
        req.resolver_port = 53;
    }
    if req.resolver_ip.is_some() && !(1..=65535).contains(&req.resolver_port) {
        return Err(anyhow!("DNS resolver_port is invalid"));
    }
    req.transport = veer_gocompat::strings::to_lower(go_trim_space(&req.transport));
    if req.transport.is_empty() {
        req.transport = "udp".to_string();
    }
    if req.transport != "udp" && req.transport != "tcp" {
        return Err(anyhow!("DNS transport must be udp or tcp"));
    }
    Ok(())
}

/// Go `validPluginControlDNSLabel`.
pub fn valid_plugin_control_dns_label(value: &str) -> bool {
    let b = value.as_bytes();
    if b.is_empty() || b.len() > 63 || b[0] == b'-' || b[b.len() - 1] == b'-' {
        return false;
    }
    value.chars().all(|r| r.is_ascii_lowercase() || r.is_ascii_digit() || r == '-' || r == '_')
}

/// Go `normalizePluginControlDNSName`.
pub fn normalize_plugin_control_dns_name(value: &str, address: bool) -> Result<String> {
    let value = go_trim_space(value);
    if address {
        if veer_sys::goip::parse_ip(value).is_none() {
            return Err(anyhow!("DNS PTR name must be an IP address"));
        }
        return Ok(value.to_string());
    }
    let lower = veer_gocompat::strings::to_lower(value);
    let value = lower.strip_suffix('.').unwrap_or(&lower);
    if value.is_empty() || value.len() > 253 || value.contains("..") {
        return Err(anyhow!("DNS name is invalid"));
    }
    for label in value.split('.') {
        if !valid_plugin_control_dns_label(label) {
            return Err(anyhow!("DNS name is invalid"));
        }
    }
    Ok(value.to_string())
}

/// Go `fmt.Sprint` of a DNS record.
fn sprint_record(record: &GoValue) -> String {
    match record {
        GoValue::Object(map) => {
            let fields: Vec<String> = map.iter().map(|(key, value)| format!("{key}:{}", sprint_record(value))).collect();
            format!("map[{}]", fields.join(" "))
        }
        other => other.sprint(),
    }
}

/// Go `validatePluginControlDNSResponse`.
pub fn validate_plugin_control_dns_response(response: &PluginControlDNSResponse) -> Result<()> {
    if response.records.len() > PLUGIN_CONTROL_DNS_MAX_RECORDS {
        return Err(anyhow!("DNS response records exceed {PLUGIN_CONTROL_DNS_MAX_RECORDS}"));
    }
    let mut total = 0;
    for record in &response.records {
        total += sprint_record(record).len();
        if total > PLUGIN_CONTROL_DNS_MAX_RECORD_BYTES {
            return Err(anyhow!("DNS response records exceed {PLUGIN_CONTROL_DNS_MAX_RECORD_BYTES} bytes"));
        }
    }
    Ok(())
}

/// Go `pluginControlHTTPResponseObject`.
pub fn plugin_control_http_response_object(response: &PluginControlHTTPResponse) -> GoValue {
    let headers = if response.headers.is_nil() {
        GoValue::Nil
    } else {
        GoValue::Object(response.headers.iter().map(|(name, values)| (name.clone(), GoValue::Array(values.iter().cloned().map(GoValue::String).collect()))).collect())
    };
    let mut out: BTreeMap<String, GoValue> = [
        ("status_code".to_string(), GoValue::Int(response.status_code)),
        ("status".to_string(), GoValue::String(response.status.clone())),
        ("headers".to_string(), headers),
        ("body_hex".to_string(), GoValue::String(response.body.iter().map(|b| format!("{b:02x}")).collect())),
        ("bytes".to_string(), GoValue::Int(response.body.len() as i64)),
        ("final_url".to_string(), GoValue::String(response.final_url.clone())),
    ]
    .into_iter()
    .collect();
    if let Ok(text) = std::str::from_utf8(&response.body) {
        out.insert("body_text".to_string(), GoValue::String(text.to_string()));
    }
    GoValue::Object(out)
}

/// Go `sortedPluginControlDNSRecords`: string records sorted by their text.
pub fn sorted_plugin_control_dns_records(mut response: PluginControlDNSResponse) -> PluginControlDNSResponse {
    if matches!(response.record_type.as_str(), "ip" | "a" | "aaaa" | "txt" | "cname" | "ptr") {
        response.records.sort_by_key(sprint_record);
    }
    response
}

mod http;

/// Items of later groups the broker uses.
pub mod pending {
    use std::net::IpAddr;
    use std::time::Duration;

    use anyhow::{anyhow, Result};

    /// Go `pluginControlSocketMaxTimeout` (plugin_control_socket.go,
    /// RIIR-NEEDS(3c-7), faithful).
    pub const PLUGIN_CONTROL_SOCKET_MAX_TIMEOUT: Duration = Duration::from_secs(15);
    /// Go `pluginControlSocketDefaultTimeout` (RIIR-NEEDS(3c-7), faithful).
    pub const PLUGIN_CONTROL_SOCKET_DEFAULT_TIMEOUT: Duration = Duration::from_secs(1);

    /// Go `pluginControlSocketOpenRequest` (RIIR-NEEDS(3c-7), faithful).
    #[derive(Debug, Clone, Default)]
    pub struct PluginControlSocketOpenRequest {
        pub network: String,
        pub namespace: String,
        pub interface: String,
        pub local_ip: Option<IpAddr>,
        pub local_port: i64,
        pub remote_ip: Option<IpAddr>,
        pub remote_port: i64,
        pub timeout: Duration,
        pub keep_alive: Duration,
        pub no_delay: bool,
    }

    /// The `net.Conn` a dial returns: a TCP stream or a connected UDP
    /// socket (Go told them apart with a `PacketConn` assertion).
    #[derive(Debug)]
    pub enum PluginControlSocketConn {
        Tcp(std::net::TcpStream),
        Udp(std::net::UdpSocket),
    }

    impl PluginControlSocketConn {
        /// The network name and the local and remote addresses, as Go's
        /// `OpError` prints them.
        pub fn addresses(&self) -> (&'static str, String, String) {
            let show = |addr: std::io::Result<std::net::SocketAddr>| addr.map(|addr| addr.to_string()).unwrap_or_default();
            match self {
                PluginControlSocketConn::Tcp(stream) => ("tcp", show(stream.local_addr()), show(stream.peer_addr())),
                PluginControlSocketConn::Udp(socket) => ("udp", show(socket.local_addr()), show(socket.peer_addr())),
            }
        }
    }

    /// Go `pluginControlSocketTransport` (RIIR-NEEDS(3c-7)): the `Dial` part
    /// the broker uses.
    pub trait PluginControlSocketTransport: Send + Sync {
        fn dial(&self, req: &PluginControlSocketOpenRequest) -> Result<PluginControlSocketConn>;
    }

    /// Go `pluginControlSocketResolveNetwork` (plugin_control_socket.go,
    /// RIIR-NEEDS(3c-7), faithful).
    pub fn plugin_control_socket_resolve_network(network: &str, local_ip: Option<IpAddr>, remote_ip: Option<IpAddr>) -> Result<String> {
        let normalized = normalize_plugin_control_socket_network(network)?;
        let is_v6 = |ip: Option<IpAddr>| ip.is_some_and(|ip| veer_sys::goip::to4(&ip).is_none());
        let want_v6 = is_v6(remote_ip) || is_v6(local_ip);
        if normalized.ends_with('4') && want_v6 {
            return Err(anyhow!("network {normalized} does not accept IPv6 addresses"));
        }
        if normalized.ends_with('6') {
            for ip in [local_ip, remote_ip].into_iter().flatten() {
                if veer_sys::goip::to4(&ip).is_some() {
                    return Err(anyhow!("network {normalized} does not accept IPv4 addresses"));
                }
            }
        }
        Ok(match normalized.as_str() {
            "tcp" => if want_v6 { "tcp6" } else { "tcp4" }.to_string(),
            "udp" => if want_v6 { "udp6" } else { "udp4" }.to_string(),
            _ => normalized,
        })
    }

    /// Go `normalizePluginControlSocketNetwork` (RIIR-NEEDS(3c-7), faithful).
    pub fn normalize_plugin_control_socket_network(network: &str) -> Result<String> {
        let network = veer_gocompat::strings::to_lower(crate::config::go_trim_space(network));
        match network.as_str() {
            "tcp" | "tcp4" | "tcp6" | "udp" | "udp4" | "udp6" => Ok(network),
            _ => Err(anyhow!("network must be one of tcp, tcp4, tcp6, udp, udp4, udp6")),
        }
    }

    /// Go's Linux `pluginControlSocketTransport.Dial`
    /// (plugin_control_socket_linux.go, RIIR-NEEDS(3c-7)): faithful in the
    /// host namespace (bound to the interface, from the local address,
    /// within the timeout); other namespaces need 3c-7's namespace runner.
    pub struct HostPluginControlSocketTransport;

    impl PluginControlSocketTransport for HostPluginControlSocketTransport {
        fn dial(&self, req: &PluginControlSocketOpenRequest) -> Result<PluginControlSocketConn> {
            let namespace = crate::plugin_control::normalize_plugin_control_namespace(&req.namespace);
            if namespace != "host" {
                return Err(anyhow!("RIIR-NEEDS(3c-7): dial in network namespace {namespace}"));
            }
            let Some(remote) = req.remote_ip else { return Err(anyhow!("remote_ip is required")) };
            let tcp = req.network.starts_with("tcp");
            let domain = if req.network.ends_with('6') || veer_sys::goip::to4(&remote).is_none() { socket2::Domain::IPV6 } else { socket2::Domain::IPV4 };
            let (kind, protocol) = if tcp { (socket2::Type::STREAM, socket2::Protocol::TCP) } else { (socket2::Type::DGRAM, socket2::Protocol::UDP) };
            let socket = socket2::Socket::new(domain, kind, Some(protocol))?;
            #[cfg(target_os = "linux")]
            if !req.interface.is_empty() {
                socket.bind_device(Some(req.interface.as_bytes()))?;
            }
            if req.local_ip.is_some() || req.local_port > 0 {
                let local = req.local_ip.unwrap_or(if domain == socket2::Domain::IPV6 { IpAddr::from([0u16; 8]) } else { IpAddr::from([0u8; 4]) });
                socket.bind(&std::net::SocketAddr::new(local, req.local_port as u16).into())?;
            }
            let address: socket2::SockAddr = std::net::SocketAddr::new(remote, req.remote_port as u16).into();
            if tcp {
                if req.timeout.is_zero() {
                    socket.connect(&address)?;
                } else {
                    socket.connect_timeout(&address, req.timeout)?;
                }
                socket.set_tcp_nodelay(req.no_delay)?;
                if !req.keep_alive.is_zero() {
                    socket.set_tcp_keepalive(&socket2::TcpKeepalive::new().with_time(req.keep_alive))?;
                }
                return Ok(PluginControlSocketConn::Tcp(socket.into()));
            }
            socket.connect(&address)?;
            Ok(PluginControlSocketConn::Udp(socket.into()))
        }
    }
}

#[cfg(test)]
mod tests;
