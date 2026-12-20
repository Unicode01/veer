//! Port of internal/app/plugin_control_client.go: the plugin network broker
//! behind `net.http.request` and `net.dns.lookup`. The host opens every
//! socket (through the plugin socket transport, bound to the plugin's
//! interface and namespace), checks each destination against the
//! plugin's `net_access` endpoint policy, and bounds requests, responses,
//! redirects and records as Go did.
//!
//! The HTTP client is hyper (HTTP/1.1, one connection per request, as Go's
//! transport with keep-alives off and HTTP/2 not forced; [`pool`] for
//! requests that ask for their connection to be kept) over the transport's
//! TCP socket, with rustls for TLS 1.2+ (system roots from
//! Go's certificate locations, plus `ca_pem`). The resolver is Go's
//! pure-Go resolver ([`dns`]).
//!
//! Go deviations: responses are not asked for gzip (Go's transport asked
//! and decompressed transparently; bodies are the same, a server may send
//! a Content-Length header Go would have dropped); TLS errors and some
//! client error texts are worded by rustls/hyper rather than crypto/tls and
//! net/http (the `<Method> "<url>": ` prefix of Go's url.Error is kept).

pub mod dns;
mod pool;
pub mod proxy;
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
/// The largest `max_response_bytes` a request may ask for.
pub const PLUGIN_CONTROL_HTTP_MAX_RESPONSE_BYTES: i64 = 8 << 20;
/// `max_response_bytes` when a request leaves it out, and the most a request
/// that takes the body in both encodings (`response_body` `both`) may ask
/// for: past it the result must carry one copy of the body, so it stays no
/// larger than a default-sized body in both.
pub const PLUGIN_CONTROL_HTTP_DEFAULT_RESPONSE_BYTES: i64 = 4 << 20;
pub const PLUGIN_CONTROL_HTTP_MAX_HEADERS: usize = 64;
pub const PLUGIN_CONTROL_HTTP_MAX_HEADER_BYTES: usize = 64 << 10;
pub const PLUGIN_CONTROL_HTTP_MAX_URL_BYTES: usize = 4096;
/// A DNS name's limit without the root dot (RFC 1035 2.3.4 less the length
/// octets); `net.dns.lookup` takes one byte more for a trailing dot.
pub const PLUGIN_CONTROL_DNS_MAX_NAME_BYTES: usize = 253;
pub const PLUGIN_CONTROL_HTTP_MAX_REDIRECTS: i64 = 5;
pub const PLUGIN_CONTROL_DNS_MAX_RECORDS: usize = 128;
pub const PLUGIN_CONTROL_DNS_MAX_RECORD_BYTES: usize = 64 << 10;

/// Go `pluginControlNetworkBroker`. Each call is bounded by the request's
/// timeout (Go's context).
pub trait PluginControlNetworkBroker: Send + Sync {
    fn http_request(&self, req: PluginControlHTTPRequest) -> Result<PluginControlHTTPResponse>;
    fn dns_lookup(&self, req: PluginControlDNSRequest) -> Result<PluginControlDNSResponse>;
    /// Drops what is kept for a plugin that is no longer active.
    fn close_plugin(&self, _plugin: &str) {}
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
    /// DNS servers to ask in this order instead of resolv.conf's
    /// (`control.dns_resolvers.v1`); not with `resolver_ip`.
    pub resolvers: Vec<(IpAddr, i64)>,
    pub dns_transport: String,
    pub timeout: Duration,
    pub max_response_bytes: i64,
    /// What the result carries of the body: `both` (`body_hex`, and
    /// `body_text` when the body is UTF-8; the default), `text` or `hex`.
    pub response_body: String,
    pub follow_redirects: bool,
    pub max_redirects: i64,
    pub server_name: String,
    pub ca_pem: Vec<u8>,
    pub client_cert_pem: Vec<u8>,
    pub client_key_pem: Vec<u8>,
    /// The proxy the request goes through (`control.http_proxy.v1`). The
    /// host then connects to the proxy only, and the proxy resolves the
    /// target's name.
    pub proxy: Option<proxy::PluginControlHTTPProxy>,
    pub endpoint_policy: PluginControlNetEndpointPolicy,
    pub resolver_policy: PluginControlNetEndpointPolicy,
    /// The endpoint policy of `proxy`.
    pub proxy_policy: PluginControlNetEndpointPolicy,
    /// Use a connection an earlier request left, and leave this one's for
    /// the next (`control.http_keep_alive.v1`; GET and HEAD only).
    pub reuse_connection: bool,
    /// The plugin that asks: kept connections are its own.
    pub plugin: String,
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
    /// `server: reason` of the DNS servers that failed before one answered
    /// (or that all failed for an address the request did not need).
    pub resolver_failures: Vec<String>,
    /// With `reuse_connection`: whether an earlier request's connection
    /// was used.
    pub connection_reused: Option<bool>,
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
    /// DNS servers to ask in this order (`control.dns_resolvers.v1`).
    pub resolvers: Vec<(IpAddr, i64)>,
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
    /// `server: reason` of the servers that failed before one answered.
    pub resolver_failures: Vec<String>,
}

/// Go `defaultPluginControlNetworkBroker`.
pub struct DefaultPluginControlNetworkBroker {
    pub transport: Option<Arc<dyn pending::PluginControlSocketTransport>>,
    pool: Arc<pool::HttpPool>,
}

/// Go `newPluginControlNetworkBroker`.
pub fn new_plugin_control_network_broker(transport: Option<Arc<dyn pending::PluginControlSocketTransport>>) -> Arc<dyn PluginControlNetworkBroker> {
    Arc::new(DefaultPluginControlNetworkBroker { transport, pool: pool::HttpPool::new() })
}

/// Go `pluginControlDNSDialConfig`.
#[derive(Debug, Clone, Default)]
pub struct PluginControlDNSDialConfig {
    pub interface: String,
    pub namespace: String,
    pub source_ip: Option<IpAddr>,
    pub resolver_ip: Option<IpAddr>,
    pub resolver_port: i64,
    pub resolvers: Vec<(IpAddr, i64)>,
    pub transport: String,
    pub timeout: Duration,
    pub endpoint_policy: PluginControlNetEndpointPolicy,
}

/// The most DNS servers one request may list.
pub const PLUGIN_CONTROL_MAX_RESOLVERS: usize = 4;

/// One `resolvers` entry: `ip`, `ip:port` or `[ipv6]:port` (port 53 when
/// left out). Zones are not accepted.
pub fn parse_plugin_control_resolver(value: &str) -> Result<(IpAddr, i64)> {
    let value = go_trim_space(value);
    let invalid = || anyhow!("DNS resolver {} must be an IP address with an optional port", veer_gocompat::fmt::quote(value));
    if value.is_empty() || value.len() > 64 || value.contains('%') {
        return Err(invalid());
    }
    if let Ok(ip) = value.parse::<IpAddr>() {
        return Ok((ip, 53));
    }
    let (host, port) = split_host_port(value).ok_or_else(invalid)?;
    let ip = host.parse::<IpAddr>().map_err(|_| invalid())?;
    let port = port.parse::<i64>().ok().filter(|port| (1..=65535).contains(port)).ok_or_else(invalid)?;
    Ok((ip, port))
}

/// The list the resolver asks, as `host:port` strings.
fn resolver_servers(resolvers: &[(IpAddr, i64)]) -> Vec<String> {
    resolvers.iter().map(|(ip, port)| join_host_port(ip, *port)).collect()
}

/// Checks a `resolvers` list: 1 to 4 distinct servers, not together with
/// `resolver_ip`.
fn validate_plugin_control_resolvers(resolvers: &[(IpAddr, i64)], resolver_ip: Option<IpAddr>, what: &str) -> Result<()> {
    if resolvers.is_empty() {
        return Ok(());
    }
    if resolver_ip.is_some() {
        return Err(anyhow!("{what} resolvers and resolver_ip cannot be used together"));
    }
    if resolvers.len() > PLUGIN_CONTROL_MAX_RESOLVERS {
        return Err(anyhow!("{what} resolvers may list at most {PLUGIN_CONTROL_MAX_RESOLVERS} servers"));
    }
    for (i, (ip, port)) in resolvers.iter().enumerate() {
        if !(1..=65535).contains(port) || ip.is_unspecified() {
            return Err(anyhow!("{what} resolver {} is invalid", join_host_port(ip, *port)));
        }
        if resolvers[..i].contains(&(*ip, *port)) {
            return Err(anyhow!("{what} resolver {} is listed twice", join_host_port(ip, *port)));
        }
    }
    Ok(())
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
        // With a server list the resolver asks only those servers.
        if !cfg.resolvers.is_empty() && !cfg.resolvers.contains(&(resolver_ip, resolver_port)) {
            return Err(anyhow!("DNS resolver {} is not in resolvers", join_host_port(&resolver_ip, resolver_port)));
        }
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

    /// The resolver of one lookup: the request's server list, else
    /// resolv.conf's servers.
    fn resolver<'a>(cfg: &PluginControlDNSDialConfig, dial: dns::DnsDial<'a>, deadline: Instant) -> dns::GoResolver<'a> {
        if cfg.resolvers.is_empty() {
            dns::GoResolver::system(dial, deadline)
        } else {
            dns::GoResolver::with_servers(dial, deadline, resolver_servers(&cfg.resolvers))
        }
    }

    /// Go `lookupPluginControlIPs`, and the servers that failed on the way.
    fn lookup_plugin_control_ips(&self, host: &str, cfg: &PluginControlDNSDialConfig, deadline: Instant) -> Result<(Vec<IpAddr>, Vec<String>)> {
        if let Some(ip) = veer_sys::goip::parse_ip(host.trim_matches(|c| c == '[' || c == ']')) {
            return Ok((vec![ip], Vec::new()));
        }
        if let Err(err) = normalize_plugin_control_dns_name(host, false) {
            return Err(anyhow!("HTTP destination hostname: {err:#}"));
        }
        let dial = |_network: &str, address: &str| self.resolver_dial(cfg, address, deadline);
        let resolver = Self::resolver(cfg, &dial, deadline);
        let values = resolver.lookup_ip("ip", host)?;
        if values.is_empty() {
            return Err(anyhow!("HTTP destination hostname resolved to no addresses"));
        }
        Ok((values, resolver.failures.take()))
    }

    /// Go `pluginHTTPDialContext`: a TCP connection to `host:port` (or to
    /// the request's proxy), trying each address inside the endpoint
    /// policy, and the DNS servers that failed before one answered.
    fn http_dial(&self, req: &PluginControlHTTPRequest, host: &str, port: i64, deadline: Instant) -> Result<(std::net::TcpStream, Vec<String>)> {
        let transport = self.transport()?;
        let (what, host, port, policy) = match &req.proxy {
            Some(proxy) => ("proxy", proxy.host.as_str(), proxy.port, &req.proxy_policy),
            None => ("destination", host, port, &req.endpoint_policy),
        };
        if !(1..=65535).contains(&port) {
            return Err(anyhow!("HTTP {what} port is invalid"));
        }
        let (ips, dns_failures) = self.lookup_plugin_control_ips(
            host,
            &PluginControlDNSDialConfig {
                interface: req.interface.clone(),
                namespace: req.namespace.clone(),
                source_ip: req.source_ip,
                resolver_ip: req.resolver_ip,
                resolver_port: req.resolver_port,
                resolvers: req.resolvers.clone(),
                transport: req.dns_transport.clone(),
                timeout: req.timeout,
                endpoint_policy: req.resolver_policy.clone(),
            },
            deadline,
        )?;
        let mut failures = Vec::new();
        for ip in ips {
            if !policy.allows_ip(Some(ip)) {
                failures.push(format!("{}: {what} is outside declared remote_cidrs", veer_sys::goip::ip_string(&ip)));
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
                Ok(pending::PluginControlSocketConn::Tcp(stream)) => return Ok((stream, dns_failures)),
                Ok(pending::PluginControlSocketConn::Udp(_)) => failures.push(format!("{}: transport returned a datagram socket", veer_sys::goip::ip_string(&ip))),
                Err(err) => failures.push(format!("{}: {err:#}", veer_sys::goip::ip_string(&ip))),
            }
        }
        Err(anyhow!("HTTP {what} dial failed: {}", failures.join("; ")))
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
        if (req.resolver_ip.is_some() || !req.resolvers.is_empty()) && !req.resolver_policy.authorized {
            return Err(anyhow!("HTTP custom resolver endpoint policy is required"));
        }
        if req.proxy.is_some() && !req.proxy_policy.authorized {
            return Err(anyhow!("HTTP proxy endpoint policy is required"));
        }
        http::run_http_request(self, &req, parsed)
    }

    fn close_plugin(&self, plugin: &str) {
        self.pool.close_plugin(plugin);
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
            resolvers: req.resolvers.clone(),
            transport: req.transport.clone(),
            timeout: req.timeout,
            endpoint_policy: req.endpoint_policy.clone(),
        };
        let dial = |_network: &str, address: &str| self.resolver_dial(&cfg, address, deadline);
        let resolver = Self::resolver(&cfg, &dial, deadline);
        let mut response = PluginControlDNSResponse { name: req.name.clone(), record_type: req.record_type.clone(), ..Default::default() };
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
        response.resolver_failures = resolver.failures.take();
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
        req.max_response_bytes = PLUGIN_CONTROL_HTTP_DEFAULT_RESPONSE_BYTES;
    }
    if req.max_response_bytes < 1 || req.max_response_bytes > PLUGIN_CONTROL_HTTP_MAX_RESPONSE_BYTES {
        return Err(anyhow!("HTTP max_response_bytes must be between 1 and {PLUGIN_CONTROL_HTTP_MAX_RESPONSE_BYTES}"));
    }
    req.response_body = veer_gocompat::strings::to_lower(go_trim_space(&req.response_body));
    if req.response_body.is_empty() {
        req.response_body = "both".to_string();
    }
    if !matches!(req.response_body.as_str(), "both" | "text" | "hex") {
        return Err(anyhow!("HTTP response_body must be both, text or hex"));
    }
    if req.response_body == "both" && req.max_response_bytes > PLUGIN_CONTROL_HTTP_DEFAULT_RESPONSE_BYTES {
        return Err(anyhow!("HTTP max_response_bytes above {PLUGIN_CONTROL_HTTP_DEFAULT_RESPONSE_BYTES} needs response_body text or hex"));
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
    validate_plugin_control_resolvers(&req.resolvers, req.resolver_ip, "HTTP")?;
    req.dns_transport = veer_gocompat::strings::to_lower(go_trim_space(&req.dns_transport));
    if req.dns_transport.is_empty() {
        req.dns_transport = "udp".to_string();
    }
    if req.dns_transport != "udp" && req.dns_transport != "tcp" {
        return Err(anyhow!("HTTP dns_transport must be udp or tcp"));
    }
    let limit = PLUGIN_CONTROL_HTTP_DEFAULT_RESPONSE_BYTES as usize;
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
    validate_plugin_control_resolvers(&req.resolvers, req.resolver_ip, "DNS")?;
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
    if value.is_empty() || value.len() > PLUGIN_CONTROL_DNS_MAX_NAME_BYTES || value.contains("..") {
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
    http_response_object(response, true, std::str::from_utf8(&response.body).ok())
}

/// The result of `net.http.request` with the body as `response_body` asks:
/// `both` as [`plugin_control_http_response_object`], `text` only
/// `body_text` (an error when the body is not UTF-8), `hex` only `body_hex`.
pub fn plugin_control_http_response_object_for(response: &PluginControlHTTPResponse, response_body: &str) -> Result<GoValue> {
    match response_body {
        "text" => match std::str::from_utf8(&response.body) {
            Ok(text) => Ok(http_response_object(response, false, Some(text))),
            Err(_) => Err(anyhow!("HTTP response body is not UTF-8 text; ask for response_body hex")),
        },
        "hex" => Ok(http_response_object(response, true, None)),
        _ => Ok(plugin_control_http_response_object(response)),
    }
}

/// Lower-case hex without a `String` per byte (a body is up to 8 MiB).
fn hex_string(data: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(data.len() * 2);
    for &b in data {
        out.push(DIGITS[(b >> 4) as usize] as char);
        out.push(DIGITS[(b & 15) as usize] as char);
    }
    out
}

fn http_response_object(response: &PluginControlHTTPResponse, hex: bool, text: Option<&str>) -> GoValue {
    let headers = if response.headers.is_nil() {
        GoValue::Nil
    } else {
        GoValue::Object(response.headers.iter().map(|(name, values)| (name.clone(), GoValue::Array(values.iter().cloned().map(GoValue::String).collect()))).collect())
    };
    let mut out: BTreeMap<String, GoValue> = [
        ("status_code".to_string(), GoValue::Int(response.status_code)),
        ("status".to_string(), GoValue::String(response.status.clone())),
        ("headers".to_string(), headers),
        ("bytes".to_string(), GoValue::Int(response.body.len() as i64)),
        ("final_url".to_string(), GoValue::String(response.final_url.clone())),
    ]
    .into_iter()
    .collect();
    if hex {
        out.insert("body_hex".to_string(), GoValue::String(hex_string(&response.body)));
    }
    if let Some(text) = text {
        out.insert("body_text".to_string(), GoValue::String(text.to_string()));
    }
    if let Some(reused) = response.connection_reused {
        out.insert("connection_reused".to_string(), GoValue::Bool(reused));
    }
    if !response.resolver_failures.is_empty() {
        out.insert("resolver_failures".to_string(), GoValue::Array(response.resolver_failures.iter().cloned().map(GoValue::String).collect()));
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

pub(crate) mod http;

/// Items of plugin_control_socket.go (3c-7) the broker uses.
pub mod pending {
    pub use crate::plugin_control_socket::{
        new_plugin_control_socket_transport, normalize_plugin_control_socket_network, plugin_control_socket_resolve_network, PluginControlSocketConn,
        PluginControlSocketOpenRequest, PluginControlSocketTransport, PLUGIN_CONTROL_SOCKET_DEFAULT_TIMEOUT, PLUGIN_CONTROL_SOCKET_MAX_TIMEOUT,
    };
}

#[cfg(test)]
mod tests;
