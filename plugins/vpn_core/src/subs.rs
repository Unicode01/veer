//! Subscription and node library management (DESIGN-V2.md §4.1, WEBUI-DESIGN.md).
//!
//! Subscription URLs (which often embed account tokens) and parsed node
//! credentials are stored exclusively in the host encrypted Secret store
//! (`sub_url_<key>` and `sub_nodes_<key>`). The public `subscriptions`
//! resource keeps only non-secret metadata, parsed `subscription-userinfo`
//! traffic statistics, and redacted node summaries with stable content IDs.

use std::collections::{BTreeMap, BTreeSet};

use veer_plugin::js::{self, get as g, truthy};
use veer_plugin::{bail, json, Map, Result, Value};

use crate::webproxy::Proxy;
use crate::{bounds, chain_order, coreconf, drivers, exit_by_boundary, fail, flag, iface, is_vpn_boundary_name, now, redact_keys, share, text, token, Ctx, Error, Leases};

pub(crate) const SUB_TIMER: &str = "vpn_sub";

/// What a subscription refresh did to the profiles bound to it.
#[derive(Default)]
struct LinkedSync {
    /// Saved configurations rewritten.
    updated: Vec<String>,
    /// Re-applied because the core configuration changed.
    restarted: Vec<String>,
    /// Core configuration unchanged: not re-applied.
    unchanged: Vec<String>,
    /// Re-applying failed (the warning log says why) and is tried again
    /// later, or the exit cannot take these nodes.
    failed: Vec<String>,
    /// Still starting, or behind an exit that is: re-applied later.
    waiting: Vec<String>,
}

/// The KV key of an exit whose refreshed nodes are saved while its core still
/// runs the earlier ones: the subscription, the tries so far and when the
/// next one is due.
fn due_key(key: &str) -> String {
    format!("{DUE}{key}")
}

const DUE: &str = "sub_due_";
const DUE_RETRY_MAX_MS: f64 = 600_000.0;

/// What came of applying an exit with its refreshed nodes.
enum Reapply {
    Done,
    Failed,
    Waits,
}

const MAX_SUBSCRIPTIONS: usize = 32;
const MAX_SUB_NODES: usize = 128;
/// Links of one answer that are looked at: eight MiB hold a million bad
/// ones, and a handler has 20 seconds.
const MAX_CANDIDATES: usize = 4096;
/// Nodes `sub_list` returns for the subscription the page previews.
const SUB_PREVIEW_NODES: usize = 50;
/// What a stored subscription may take: a little less than the 32 KiB of
/// `max_record_bytes` in plugin.json.
const SUB_RECORD_BYTES: usize = 32_000;
/// Host `net.http.request` response body limit: 8 MiB with SDK contract 29
/// (`control.http_large_response.v1`, requires `response_body: "text"`), or
/// 4 MiB on earlier hosts.
const MAX_FETCH_BYTES_LARGE: i64 = 8 * 1024 * 1024;
const MAX_FETCH_BYTES_LEGACY: i64 = 4 * 1024 * 1024;
const FETCH_TIMEOUT_MS: i64 = 15_000;
const RETRY_BASE_MS: f64 = 60_000.0;
const RETRY_MAX_MS: f64 = 3_600_000.0;
/// Between two pieces of overdue work; also what a refresh that could not
/// even store its failure waits before the server is asked again.
const TIMER_MIN_MS: u64 = 1_000;
const TIMER_MAX_MS: u64 = 86_400_000;

pub fn url_secret(key: &str) -> String {
    format!("sub_url_{key}")
}

pub fn nodes_secret(key: &str) -> String {
    format!("sub_nodes_{key}")
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedEntry {
    pub uri: String,
    pub name: String,
    pub protocol: String,
    pub server: String,
    pub port: u32,
    pub id: String,
    pub compatible_drivers: Vec<&'static str>,
}

/// Parses an HTTP `subscription-userinfo` header such as
/// `upload=123; download=456; total=10000; expire=1800000000`.
pub fn parse_userinfo(headers: &Value) -> Option<Value> {
    let Value::Object(map) = headers else {
        return None;
    };
    let raw = map.iter().find(|(k, _)| k.eq_ignore_ascii_case("subscription-userinfo")).map(|(_, v)| match v {
        Value::Array(items) => items.first().map(js::string).unwrap_or_default(),
        other => js::string(other),
    })?;
    let mut upload: Option<u64> = None;
    let mut download: Option<u64> = None;
    let mut total: Option<u64> = None;
    let mut expire: Option<u64> = None;
    for part in raw.split(';') {
        let Some((k, v)) = part.split_once('=') else {
            continue;
        };
        let Ok(num) = v.trim().parse::<u64>() else {
            continue;
        };
        match k.trim().to_ascii_lowercase().as_str() {
            "upload" => upload = Some(num),
            "download" => download = Some(num),
            "total" => total = Some(num),
            "expire" => expire = Some(num),
            _ => {}
        }
    }
    if upload.is_none() && download.is_none() && total.is_none() && expire.is_none() {
        return None;
    }
    Some(json!({
        "upload": upload.unwrap_or(0),
        "download": download.unwrap_or(0),
        "total": total.unwrap_or(0),
        "expire": expire.unwrap_or(0),
    }))
}

/// What is kept encrypted of a subscription: `{url, user_agent,
/// proxy_password}`, once the URL alone.
fn sub_secret(raw: &str) -> Value {
    serde_json::from_str::<Value>(raw).ok().filter(Value::is_object).unwrap_or_else(|| json!({"url": raw}))
}

fn validate_url(raw: &str) -> Result<String> {
    let url = raw.trim();
    if url.is_empty() || url.len() > 2048 || url.chars().any(|c| c.is_control() || c.is_whitespace() || c == '\\') {
        return Err(fail("sub_url_invalid", "Subscription URL must be a valid http/https URL"));
    }
    if !(url.starts_with("https://") || url.starts_with("http://")) {
        return Err(fail("sub_url_invalid", "Subscription URL must use https:// or http://"));
    }
    let rest = url.strip_prefix("https://").or_else(|| url.strip_prefix("http://")).unwrap_or("");
    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    if host.is_empty() {
        return Err(fail("sub_url_invalid", "Subscription URL is missing host"));
    }
    Ok(url.to_string())
}

fn normalize_filter(raw: &Value) -> Result<Value> {
    if raw.is_null() {
        return Ok(json!({"include": [], "exclude": [], "types": []}));
    }
    if !raw.is_object() {
        return Err(fail("sub_invalid", "Filter must be an object"));
    }
    let list_str = |field: &str| -> Result<Vec<String>> {
        let arr = js::array(g(raw, field));
        if arr.len() > 32 {
            return Err(fail("sub_invalid", "Filter list exceeds 32 entries"));
        }
        let mut out = Vec::new();
        for item in arr {
            let s = js::text(&item);
            if s.len() > 128 || s.chars().any(char::is_control) {
                return Err(fail("sub_invalid", "Filter entry is invalid"));
            }
            if !s.is_empty() {
                out.push(s);
            }
        }
        Ok(out)
    };
    let include = list_str("include")?;
    let exclude = list_str("exclude")?;
    let types: Vec<String> = list_str("types")?
        .into_iter()
        .map(|t| match t.to_ascii_lowercase().as_str() {
            "shadowsocks" | "ss" => "ss".to_string(),
            "hy2" | "hysteria2" => "hysteria2".to_string(),
            other => other.to_string(),
        })
        .collect();
    for t in &types {
        if !matches!(t.as_str(), "ss" | "vmess" | "vless" | "trojan" | "hysteria2" | "anytls") {
            return Err(fail("sub_invalid", "Unsupported protocol in filter.types"));
        }
    }
    Ok(json!({"include": include, "exclude": exclude, "types": types}))
}

fn stable_node_id(sub_key: &str, proto: &str, server: &str, port: u32, extra: &str) -> String {
    let seed = format!("{sub_key}|{proto}|{server}|{port}|{extra}");
    format!("{sub_key}-{:08x}", js::fnv1a(&seed))
}

fn uri_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 { TABLE[((n >> 6) & 63) as usize] as char } else { '=' });
        out.push(if chunk.len() > 2 { TABLE[(n & 63) as usize] as char } else { '=' });
    }
    out
}

fn host_bracket(host: &str) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_string()
    }
}

/// Converts a structured proxy map (from Clash YAML or sing-box JSON) into a
/// canonical share URI that `share::parse` accepts across drivers.
fn structured_proxy_to_uri(obj: &Value) -> Option<String> {
    let ty = js::lower(g(obj, "type"));
    let name = js::text(js::first(&[g(obj, "name"), g(obj, "tag")]));
    let server = js::text(g(obj, "server"));
    let port = g(obj, "port").as_u64().or_else(|| g(obj, "server_port").as_u64()).filter(|&p| (1..=65535).contains(&p))?;
    // It goes into the link as it is: only a name or an address may.
    let bare = server.strip_prefix('[').and_then(|s| s.strip_suffix(']')).unwrap_or(&server);
    if share::hostname(bare).is_err() {
        return None;
    }
    let frag = if name.is_empty() { String::new() } else { format!("#{}", uri_encode(&name)) };
    let host = host_bracket(&server);

    match ty.as_str() {
        "ss" | "shadowsocks" => {
            let cipher = js::text(js::first(&[g(obj, "cipher"), g(obj, "method")]));
            let password = js::text(g(obj, "password"));
            if cipher.is_empty() || password.is_empty() {
                return None;
            }
            let userinfo = base64_encode(format!("{cipher}:{password}").as_bytes());
            Some(format!("ss://{userinfo}@{host}:{port}{frag}"))
        }
        "trojan" => {
            let password = js::text(g(obj, "password"));
            if password.is_empty() {
                return None;
            }
            let mut params = Vec::new();
            let sni = js::text(js::first(&[g(obj, "sni"), g(g(obj, "tls"), "server_name")]));
            if !sni.is_empty() {
                params.push(format!("sni={}", uri_encode(&sni)));
            }
            if js::is_true(g(obj, "skip-cert-verify")) || js::is_true(g(g(obj, "tls"), "insecure")) {
                params.push("allowInsecure=1".to_string());
            }
            append_transport_params(obj, &mut params);
            let q = if params.is_empty() { String::new() } else { format!("?{}", params.join("&")) };
            Some(format!("trojan://{}@{host}:{port}{q}{frag}", uri_encode(&password)))
        }
        "vless" => {
            let uuid = js::text(g(obj, "uuid"));
            if uuid.is_empty() {
                return None;
            }
            let mut params = Vec::new();
            let tls_on = js::is_true(g(obj, "tls")) || js::is_true(g(g(obj, "tls"), "enabled"));
            let reality_pub = js::text(js::first(&[g(g(obj, "reality-opts"), "public-key"), g(g(g(obj, "tls"), "reality"), "public_key")]));
            if !reality_pub.is_empty() {
                params.push("security=reality".to_string());
                params.push(format!("pbk={}", uri_encode(&reality_pub)));
                let sid = js::text(js::first(&[g(g(obj, "reality-opts"), "short-id"), g(g(g(obj, "tls"), "reality"), "short_id")]));
                if !sid.is_empty() {
                    params.push(format!("sid={}", uri_encode(&sid)));
                }
            } else if tls_on {
                params.push("security=tls".to_string());
            } else {
                params.push("security=none".to_string());
            }
            let sni = js::text(js::first(&[g(obj, "servername"), g(obj, "sni"), g(g(obj, "tls"), "server_name")]));
            if !sni.is_empty() {
                params.push(format!("sni={}", uri_encode(&sni)));
            }
            let flow = js::text(g(obj, "flow"));
            if !flow.is_empty() {
                params.push(format!("flow={}", uri_encode(&flow)));
            }
            let fp = js::text(js::first(&[g(obj, "client-fingerprint"), g(g(g(obj, "tls"), "utls"), "fingerprint")]));
            if !fp.is_empty() {
                params.push(format!("fp={}", uri_encode(&fp)));
            }
            if js::is_true(g(obj, "skip-cert-verify")) || js::is_true(g(g(obj, "tls"), "insecure")) {
                params.push("allowInsecure=1".to_string());
            }
            append_transport_params(obj, &mut params);
            Some(format!("vless://{}@{host}:{port}?{}{frag}", uri_encode(&uuid), params.join("&")))
        }
        "vmess" => {
            let uuid = js::text(g(obj, "uuid"));
            if uuid.is_empty() {
                return None;
            }
            let net = js::lower(js::first(&[g(obj, "network"), g(g(obj, "transport"), "type"), &json!("tcp")]));
            let tls_on = js::is_true(g(obj, "tls")) || js::is_true(g(g(obj, "tls"), "enabled"));
            let sni = js::text(js::first(&[g(obj, "servername"), g(obj, "sni"), g(g(obj, "tls"), "server_name")]));
            let path = js::text(js::first(&[
                g(g(obj, "ws-opts"), "path"),
                g(g(obj, "grpc-opts"), "grpc-service-name"),
                g(g(obj, "transport"), "path"),
                g(g(obj, "transport"), "service_name"),
            ]));
            let ws_host = js::text(js::first(&[
                g(g(g(obj, "ws-opts"), "headers"), "Host"),
                g(g(g(obj, "transport"), "headers"), "Host"),
            ]));
            let cipher = {
                let c = js::text(js::first(&[g(obj, "cipher"), g(obj, "security")]));
                if c.is_empty() { "auto".to_string() } else { c }
            };
            let vmess_obj = json!({
                "v": "2",
                "ps": name,
                "add": bare,
                "port": port,
                "id": uuid,
                "aid": 0,
                "scy": cipher,
                "net": net,
                "type": "none",
                "host": ws_host,
                "path": path,
                "tls": if tls_on { "tls" } else { "" },
                "sni": sni,
            });
            Some(format!("vmess://{}", base64_encode(vmess_obj.to_string().as_bytes())))
        }
        "hysteria2" | "hy2" => {
            let password = js::text(g(obj, "password"));
            if password.is_empty() {
                return None;
            }
            let mut params = Vec::new();
            let sni = js::text(js::first(&[g(obj, "sni"), g(g(obj, "tls"), "server_name")]));
            if !sni.is_empty() {
                params.push(format!("sni={}", uri_encode(&sni)));
            }
            if js::is_true(g(obj, "skip-cert-verify")) || js::is_true(g(g(obj, "tls"), "insecure")) {
                params.push("insecure=1".to_string());
            }
            let obfs = js::text(js::first(&[g(obj, "obfs"), g(g(obj, "obfs"), "type")]));
            let obfs_pw = js::text(js::first(&[g(obj, "obfs-password"), g(g(obj, "obfs"), "password")]));
            if !obfs.is_empty() && !obfs_pw.is_empty() {
                params.push(format!("obfs={}", uri_encode(&obfs)));
                params.push(format!("obfs-password={}", uri_encode(&obfs_pw)));
            }
            let q = if params.is_empty() { String::new() } else { format!("?{}", params.join("&")) };
            Some(format!("hysteria2://{}@{host}:{port}{q}{frag}", uri_encode(&password)))
        }
        "anytls" => {
            let password = js::text(g(obj, "password"));
            if password.is_empty() {
                return None;
            }
            let mut params = Vec::new();
            let sni = js::text(js::first(&[g(obj, "sni"), g(g(obj, "tls"), "server_name")]));
            if !sni.is_empty() {
                params.push(format!("sni={}", uri_encode(&sni)));
            }
            if js::is_true(g(obj, "skip-cert-verify")) || js::is_true(g(g(obj, "tls"), "insecure")) {
                params.push("insecure=1".to_string());
            }
            let q = if params.is_empty() { String::new() } else { format!("?{}", params.join("&")) };
            Some(format!("anytls://{}@{host}:{port}{q}{frag}", uri_encode(&password)))
        }
        _ => None,
    }
}

fn append_transport_params(obj: &Value, params: &mut Vec<String>) {
    let net = js::lower(js::first(&[g(obj, "network"), g(g(obj, "transport"), "type")]));
    match net.as_str() {
        "ws" => {
            params.push("type=ws".to_string());
            let path = js::text(js::first(&[g(g(obj, "ws-opts"), "path"), g(g(obj, "transport"), "path")]));
            if !path.is_empty() {
                params.push(format!("path={}", uri_encode(&path)));
            }
            let host = js::text(js::first(&[
                g(g(g(obj, "ws-opts"), "headers"), "Host"),
                g(g(g(obj, "transport"), "headers"), "Host"),
            ]));
            if !host.is_empty() {
                params.push(format!("host={}", uri_encode(&host)));
            }
        }
        "grpc" => {
            params.push("type=grpc".to_string());
            let svc = js::text(js::first(&[g(g(obj, "grpc-opts"), "grpc-service-name"), g(g(obj, "transport"), "service_name")]));
            if !svc.is_empty() {
                params.push(format!("serviceName={}", uri_encode(&svc)));
            }
        }
        _ => {}
    }
}

/// Maps inside maps of one YAML node that are read; text below them stays
/// text. A node has two or three levels.
const YAML_LEVELS: usize = 8;
/// Values of one YAML node that are read, those of its maps included. A node
/// has some dozen.
const YAML_VALUES: usize = 256;

fn is_proxies_line(line: &str) -> bool {
    let trimmed = line.trim();
    !line.starts_with([' ', '\t']) && (trimmed == "proxies:" || trimmed.starts_with("proxies: "))
}

/// Parses a Clash/Mihomo YAML `proxies:` section (both flow `- {k: v}` and
/// block `- name: ...` entries) into JSON objects without shell or external YAML crate.
pub fn parse_clash_yaml_proxies(text: &str) -> Vec<Value> {
    let mut lines = text.lines();
    if !lines.any(is_proxies_line) {
        return Vec::new();
    }

    let mut out = Vec::new();
    let mut current: Option<Map<String, Value>> = None;
    let mut item_indent = 0usize;
    let mut nested_key: Option<String> = None;
    let mut left = 0usize;

    for raw_line in lines {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = raw_line.len() - raw_line.trim_start_matches(' ').len();
        if indent == 0 && !trimmed.starts_with('-') {
            break;
        }
        if let Some(after_dash) = trimmed.strip_prefix("- ") {
            if let Some(prev) = current.take() {
                out.push(Value::Object(prev));
                if out.len() >= MAX_SUB_NODES * 2 {
                    break;
                }
            }
            item_indent = indent;
            nested_key = None;
            left = YAML_VALUES;
            let rest = after_dash.trim();
            if rest.starts_with('{') && rest.ends_with('}') {
                if let Some(obj) = parse_yaml_flow_object(rest, YAML_LEVELS, &mut left) {
                    out.push(Value::Object(obj));
                    if out.len() >= MAX_SUB_NODES * 2 {
                        break;
                    }
                }
            } else if let Some((k, v)) = parse_yaml_kv(rest, YAML_LEVELS, &mut left) {
                let mut map = Map::new();
                map.insert(k, v);
                current = Some(map);
            }
        } else if let Some(map) = current.as_mut() {
            if let Some((k, v)) = parse_yaml_kv(trimmed, YAML_LEVELS, &mut left) {
                if indent >= item_indent + 4 {
                    if let Some(parent) = &nested_key {
                        let entry = map.entry(parent.clone()).or_insert_with(|| json!({}));
                        if let Some(sub) = entry.as_object_mut() {
                            sub.insert(k, v);
                        }
                    }
                } else if v.is_null() {
                    nested_key = Some(k.clone());
                    map.entry(k).or_insert_with(|| json!({}));
                } else {
                    nested_key = None;
                    map.insert(k, v);
                }
            }
        }
    }
    if let Some(prev) = current.take() {
        out.push(Value::Object(prev));
    }
    out
}

/// `levels` more maps may stand inside each other from here on, and `left`
/// more values belong to the node.
fn parse_yaml_flow_object(text: &str, levels: usize, left: &mut usize) -> Option<Map<String, Value>> {
    let inner = text.trim().strip_prefix('{')?.strip_suffix('}')?;
    let mut map = Map::new();
    let mut depth = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut start = 0usize;
    let bytes = inner.as_bytes();
    for i in 0..=bytes.len() {
        let ch = if i < bytes.len() { bytes[i] as char } else { ',' };
        if ch == '\'' && !in_double {
            in_single = !in_single;
        } else if ch == '"' && !in_single {
            in_double = !in_double;
        } else if !in_single && !in_double {
            match ch {
                '{' | '[' => depth += 1,
                '}' | ']' => depth = depth.saturating_sub(1),
                ',' if depth == 0 => {
                    let pair = inner[start..i].trim();
                    if let Some((k, v)) = parse_yaml_kv(pair, levels, left) {
                        map.insert(k, v);
                    }
                    start = i + 1;
                }
                _ => {}
            }
        }
    }
    if map.is_empty() { None } else { Some(map) }
}

fn parse_yaml_kv(pair: &str, levels: usize, left: &mut usize) -> Option<(String, Value)> {
    let (raw_k, raw_v) = pair.split_once(':')?;
    let key = raw_k.trim().trim_matches(['"', '\'']).to_string();
    if key.is_empty() {
        return None;
    }
    *left = left.checked_sub(1)?;
    let val_str = raw_v.trim();
    if val_str.is_empty() {
        return Some((key, Value::Null));
    }
    if levels > 1 && val_str.starts_with('{') && val_str.ends_with('}') {
        if let Some(obj) = parse_yaml_flow_object(val_str, levels - 1, left) {
            return Some((key, Value::Object(obj)));
        }
    }
    let cleaned = if (val_str.starts_with('"') && val_str.ends_with('"') && val_str.len() >= 2)
        || (val_str.starts_with('\'') && val_str.ends_with('\'') && val_str.len() >= 2)
    {
        return Some((key, Value::String(val_str[1..val_str.len() - 1].to_string())));
    } else {
        val_str.split(" #").next().unwrap_or(val_str).trim()
    };
    if cleaned.eq_ignore_ascii_case("true") {
        return Some((key, Value::Bool(true)));
    }
    if cleaned.eq_ignore_ascii_case("false") {
        return Some((key, Value::Bool(false)));
    }
    if let Ok(n) = cleaned.parse::<i64>() {
        return Some((key, json!(n)));
    }
    Some((key, Value::String(cleaned.to_string())))
}

/// Parses a subscription response body (Base64 / raw URI list / Clash YAML / sing-box JSON)
/// into normalized entries with stable content-based IDs.
pub fn parse_subscription_body(sub_key: &str, body: &str) -> Result<(&'static str, Vec<ParsedEntry>, usize)> {
    let trimmed = body.trim();
    if trimmed.is_empty() {
        return Err(fail("sub_parse_failed", "Subscription response is empty"));
    }

    // The links are made one at a time, out of these.
    let (parsed, proxies, decoded);
    let (format, candidates): (&'static str, Box<dyn Iterator<Item = String> + '_>) = if trimmed.starts_with('{') {
        parsed = bounds::json(trimmed).ok_or_else(|| fail("sub_parse_failed", "Invalid or too large JSON subscription"))?;
        let Some(outbounds) = g(&parsed, "outbounds").as_array().filter(|list| !list.is_empty()) else {
            return Err(fail("sub_parse_failed", "JSON subscription has no outbounds"));
        };
        ("sing_box", Box::new(outbounds.iter().filter_map(structured_proxy_to_uri)))
    } else if trimmed.lines().any(is_proxies_line) {
        proxies = parse_clash_yaml_proxies(trimmed);
        ("clash_yaml", Box::new(proxies.iter().filter_map(structured_proxy_to_uri)))
    } else {
        let text = if trimmed.contains("://") {
            trimmed
        } else {
            decoded = share::base64(trimmed).map_err(|_| fail("sub_parse_failed", "Subscription content is not valid Base64, YAML, JSON or link list"))?;
            decoded.as_str()
        };
        let links = text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#') && l.contains("://")).map(str::to_string);
        ("links", Box::new(links))
    };

    let mut entries = Vec::new();
    let mut skipped = 0usize;
    let mut seen_ids = BTreeSet::new();
    let mut length = 0usize;

    for mut uri in candidates.take(MAX_CANDIDATES) {
        if entries.len() >= MAX_SUB_NODES {
            break;
        }
        // It is stored as one line of a text, which an exit takes up to
        // share::LIMIT.
        uri.retain(|c| !c.is_control());
        let uri = uri.trim();
        // Validate against Mihomo first (broadest protocol set), then probe sing-box & xray compatibility.
        let parsed = share::parse(&json!(uri), "mihomo").unwrap_or_default();
        let [node] = parsed.as_slice() else {
            skipped += 1;
            continue;
        };
        if length + uri.len() + 1 > share::LIMIT {
            skipped += 1;
            continue;
        }
        length += uri.len() + 1;
        let proto = node.get("type").map(js::string).unwrap_or_default();
        let name = node.get("name").map(js::string).unwrap_or_default();
        let server = node.get("server").map(js::string).unwrap_or_default();
        let port = node.get("port").and_then(Value::as_u64).unwrap_or(0) as u32;
        let extra = node
            .get("uuid")
            .or_else(|| node.get("cipher"))
            .or_else(|| node.get("sni"))
            .map(js::string)
            .unwrap_or_default();
        let mut id = stable_node_id(sub_key, &proto, &server, port, &extra);
        let mut suffix = 2usize;
        while !seen_ids.insert(id.clone()) {
            id = format!("{}-{suffix}", stable_node_id(sub_key, &proto, &server, port, &extra));
            suffix += 1;
        }
        let mut compat = vec!["mihomo"];
        if share::parse(&json!(uri), "sing_box").is_ok() {
            compat.push("sing_box");
        }
        if share::parse(&json!(uri), "xray").is_ok() {
            compat.push("xray");
        }
        entries.push(ParsedEntry { uri: uri.to_string(), name, protocol: proto, server, port, id, compatible_drivers: compat });
    }

    if entries.is_empty() {
        return Err(fail("sub_parse_failed", "No supported proxy nodes were found in the subscription"));
    }
    Ok((format, entries, skipped))
}

pub fn apply_filter(entries: &[ParsedEntry], filter: &Value) -> Vec<ParsedEntry> {
    let include: Vec<String> = js::array(g(filter, "include")).into_iter().map(|v| js::lower(&v)).filter(|s| !s.is_empty()).collect();
    let exclude: Vec<String> = js::array(g(filter, "exclude")).into_iter().map(|v| js::lower(&v)).filter(|s| !s.is_empty()).collect();
    let types: Vec<String> = js::array(g(filter, "types")).into_iter().map(|v| js::lower(&v)).filter(|s| !s.is_empty()).collect();

    entries
        .iter()
        .filter(|e| {
            let name_l = e.name.to_ascii_lowercase();
            let proto_l = e.protocol.to_ascii_lowercase();
            if !types.is_empty() && !types.iter().any(|t| t == &proto_l) {
                return false;
            }
            if !include.is_empty() && !include.iter().any(|pat| name_l.contains(pat)) {
                return false;
            }
            if exclude.iter().any(|pat| name_l.contains(pat)) {
                return false;
            }
            true
        })
        .cloned()
        .collect()
}

fn entry_summary(e: &ParsedEntry) -> Value {
    json!({
        "id": e.id,
        "name": e.name,
        "protocol": e.protocol,
        "server": e.server,
        "port": e.port,
        "compatible_drivers": e.compatible_drivers,
    })
}

impl Ctx<'_> {
    /// The subscriptions without their node lists: 32 of them with 128 nodes
    /// each would pass the 64 KiB runtime_query result bound and the whole list
    /// would fail. The one the page previews (`nodes`: its key) carries its
    /// first [`SUB_PREVIEW_NODES`]; `node_count` has the total.
    pub(crate) fn sub_list(&self, payload: &Value) -> Result<Value> {
        let preview = js::text(g(payload, "nodes")).trim().to_string();
        let records = self.host.resources_list("subscriptions")?;
        let items: Vec<Value> = records
            .into_iter()
            .filter(|r| !r.is_null())
            .map(|r| {
                let key = g(&r, "key").clone();
                let mut data = g(&r, "data").clone();
                if let Some(obj) = data.as_object_mut() {
                    let nodes = obj.remove("nodes");
                    if !preview.is_empty() && key.as_str() == Some(preview.as_str()) {
                        let first: Vec<Value> = match nodes {
                            Some(Value::Array(list)) => list.into_iter().take(SUB_PREVIEW_NODES).collect(),
                            _ => Vec::new(),
                        };
                        obj.insert("nodes".into(), Value::Array(first));
                    }
                    obj.insert("key".into(), key);
                }
                data
            })
            .collect();
        Ok(json!({"items": items}))
    }

    pub(crate) fn sub_save(&mut self, payload: &Value, read_only: bool) -> Result<Value> {
        if read_only {
            return Err(fail("read_only", "Read-only mode is on; turn it off with `veer readonly off`"));
        }
        let key = token(g(payload, "key"))?;
        let existing = self.host.resources_get("subscriptions", &key)?;
        if existing.is_none() && self.host.resources_list("subscriptions")?.len() >= MAX_SUBSCRIPTIONS {
            return Err(fail("sub_invalid", "Maximum number of subscriptions reached"));
        }

        let name = {
            let raw = js::text(g(payload, "name"));
            if raw.is_empty() { key.clone() } else { raw }
        };
        if name.len() > 64 || name.chars().any(char::is_control) {
            return Err(fail("sub_invalid", "Subscription name must be 1..64 printable characters"));
        }

        let user_agent = {
            let raw = js::text(g(payload, "user_agent"));
            if raw.is_empty() { "clash.meta/1.18".to_string() } else { raw }
        };
        if user_agent.len() > 128 || user_agent.chars().any(char::is_control) {
            return Err(fail("sub_invalid", "Invalid User-Agent"));
        }

        let interval_hours = if g(payload, "interval_hours").is_null() {
            24i64
        } else {
            let Some(n) = g(payload, "interval_hours").as_i64() else {
                return Err(fail("sub_invalid", "interval_hours must be an integer"));
            };
            if !(0..=168).contains(&n) {
                return Err(fail("sub_invalid", "interval_hours must be between 0 and 168"));
            }
            n
        };

        let via_exit = if truthy(g(payload, "via_exit")) { token(g(payload, "via_exit"))? } else { String::new() };
        let interface = if truthy(g(payload, "interface")) { iface(g(payload, "interface"))? } else { String::new() };
        let filter = normalize_filter(g(payload, "filter"))?;

        let raw_url = js::text(g(payload, "url"));
        let mut secret = match self.secret_get(&url_secret(&key))? {
            Some(raw) => sub_secret(&raw),
            None if raw_url.is_empty() => return Err(fail("sub_url_invalid", "Subscription URL is required")),
            None => json!({}),
        };
        if !raw_url.is_empty() {
            secret["url"] = json!(validate_url(&raw_url)?);
        }
        let proxy = Proxy::from(payload, &js::text(g(&secret, "proxy_password")))?;
        self.check_proxy(&proxy)?;
        secret["user_agent"] = json!(user_agent);
        secret["proxy_password"] = json!(proxy.password);
        self.secret_set(&url_secret(&key), &secret.to_string())?;

        let prev_data = existing.as_ref().map(|r| g(r, "data").clone()).unwrap_or_else(|| json!({}));
        let last_updated = g(&prev_data, "last_updated_at").as_u64().unwrap_or(0);
        let next_update = if interval_hours > 0 {
            let base = if last_updated > 0 { last_updated } else { now() as u64 };
            base.saturating_add((interval_hours as u64) * 3_600_000)
        } else {
            0
        };

        let record = json!({
            "name": name,
            "user_agent": user_agent,
            "interval_hours": interval_hours,
            "interface": interface,
            "via_exit": via_exit,
            "proxy": proxy.url,
            "proxy_username": proxy.username,
            "has_proxy_password": !proxy.password.is_empty(),
            "filter": filter,
            "state": if js::text(g(&prev_data, "state")).is_empty() { "never".to_string() } else { js::text(g(&prev_data, "state")) },
            "format": js::text(g(&prev_data, "format")),
            "node_count": g(&prev_data, "node_count").as_u64().unwrap_or(0),
            "total_parsed": g(&prev_data, "total_parsed").as_u64().unwrap_or(0),
            "skipped": g(&prev_data, "skipped").as_u64().unwrap_or(0),
            "userinfo": g(&prev_data, "userinfo"),
            "last_updated_at": last_updated,
            "next_update_at": next_update,
            "consecutive_failures": g(&prev_data, "consecutive_failures").as_u64().unwrap_or(0),
            "last_error": js::text(g(&prev_data, "last_error")),
            "has_url": true,
            "nodes": js::array(g(&prev_data, "nodes")),
            "last_sync": g(&prev_data, "last_sync"),
        });
        self.store_sub(&key, record)?;
        self.arm_subscriptions()?;
        Ok(json!({"key": key, "stored": true}))
    }

    /// Stores a subscription in a size the host takes: as many of its first
    /// nodes as the page shows and as fit, and the beginning of a long error.
    /// `node_count` has the total and the secret all the links.
    fn store_sub(&self, key: &str, mut data: Value) -> Result<()> {
        data["last_error"] = json!(bounds::short_error(&js::text(g(&data, "last_error"))));
        let nodes = js::array(&data["nodes"].take());
        let mut room = SUB_RECORD_BYTES.saturating_sub(bounds::stored_size(&data));
        let fitting = nodes.into_iter().take(SUB_PREVIEW_NODES).map_while(|node| {
            room = room.checked_sub(bounds::stored_size(&node) + 1)?;
            Some(node)
        });
        data["nodes"] = fitting.collect();
        self.host.resources_set("subscriptions", key, &data, true)
    }

    pub(crate) fn sub_delete(&mut self, payload: &Value, read_only: bool) -> Result<Value> {
        if read_only {
            return Err(fail("read_only", "Read-only mode is on; turn it off with `veer readonly off`"));
        }
        let key = token(g(payload, "key"))?;
        self.host.resources_delete("subscriptions", &key)?;
        self.secret_delete(&url_secret(&key))?;
        self.secret_delete(&nodes_secret(&key))?;
        self.arm_subscriptions()?;
        Ok(json!({"key": key, "deleted": true}))
    }

    /// The boundary interface and source address of an applied exit: a
    /// download through it leaves by the exit's tunnel.
    pub(crate) fn exit_route(&self, via_exit: &str, code: &str) -> Result<(String, Option<String>)> {
        let leases = self.all_leases()?;
        let Some(lease) = leases.get(via_exit).filter(|l| flag(l, "active")) else {
            return Err(fail(code, "Selected via_exit is not applied"));
        };
        let plan = g(lease, "plan");
        let local = js::text(g(plan, "local"));
        if local.is_empty() || crate::service::is_service(plan) {
            return Err(fail(code, "Selected via_exit has no boundary interface"));
        }
        let source_ip = self.wan_payload(plan, true).ok().map(|w| js::text(g(&w, "ipv4"))).filter(|s| !s.is_empty());
        Ok((local, source_ip))
    }

    /// A download through an exit asks the exit's DNS servers in order
    /// (its health-check list: 1.1.1.1, 8.8.8.8, 9.9.9.9 unless set), on
    /// hosts that take a server list; older hosts use the system's.
    pub(crate) fn exit_dns(&self, req: &mut Value, via_exit: &str) -> Result<()> {
        if self.dns_resolvers && !via_exit.is_empty() {
            req["resolvers"] = self.health_config(via_exit)?["resolvers"].clone();
        }
        Ok(())
    }

    /// Servers that failed before another answered go to the plugin log
    /// (`server: reason`, no URL), so a flaky resolver is visible.
    pub(crate) fn note_dns_fallback(&self, what: &str, response: &Value) {
        let failures: Vec<String> = js::array(g(response, "resolver_failures")).iter().map(js::text).filter(|s| !s.is_empty()).collect();
        if !failures.is_empty() {
            self.host.warn(&format!("{what}: DNS servers failed before another answered: {}", failures.join("; ")));
        }
    }

    /// Where the connection of a download leaves, to its server or to
    /// `proxy`: through the exit, over the named interface, or the host's
    /// way there.
    fn resolve_sub_interface(&self, data: &Value, proxy: &mut Proxy) -> Result<(String, Option<String>)> {
        let via_exit = js::text(g(data, "via_exit"));
        if !via_exit.is_empty() {
            return self.exit_route(&via_exit, "sub_fetch_failed");
        }
        let configured = js::text(g(data, "interface"));
        if let Some(name) = self.proxy_interface(proxy, &configured, "sub_fetch_failed")? {
            return Ok((name, None));
        }
        if !configured.is_empty() {
            return Ok((configured, None));
        }
        match self.direct_uplink()? {
            Some(name) => Ok((name, None)),
            None => Err(fail("sub_fetch_failed", "No uplink interface available to fetch subscription")),
        }
    }

    pub(crate) fn sub_refresh(&mut self, payload: &Value, read_only: bool) -> Result<Value> {
        if read_only {
            return Err(fail("read_only", "Read-only mode is on; turn it off with `veer readonly off`"));
        }
        let key = token(g(payload, "key"))?;
        let Some(rec) = self.host.resources_get("subscriptions", &key)? else {
            return Err(fail("sub_not_found", "Subscription not found"));
        };
        let mut data = g(&rec, "data").clone();
        let user_agent = {
            let ua = js::text(g(&data, "user_agent"));
            if ua.is_empty() { "clash.meta/1.18".to_string() } else { ua }
        };

        // Noted before it begins, so that one that ends the worker is not
        // tried again at once by the next.
        let failures = g(&data, "consecutive_failures").as_u64().unwrap_or(0).saturating_add(1);
        let failed = |mut data: Value, at: u64, error: String| {
            let shift = failures.saturating_sub(1).min(6) as u32;
            let backoff = (RETRY_BASE_MS * (1u64 << shift) as f64).min(RETRY_MAX_MS) as u64;
            data["state"] = json!("error");
            data["consecutive_failures"] = json!(failures);
            data["last_error"] = json!(error);
            data["next_update_at"] = json!(at.saturating_add(backoff));
            data
        };
        let mut attempt = failed(data.clone(), now() as u64, fail("sub_fetch_failed", "The refresh did not finish").to_string());
        if failures == 1 {
            // The page may read the record while the refresh runs: a first
            // try has not failed yet.
            for field in ["state", "last_error"] {
                attempt[field] = data[field].clone();
            }
        }
        self.store_sub(&key, attempt)?;

        let fetch_res = (|| -> Result<(String, Value, Vec<ParsedEntry>, usize, usize)> {
            let Some(secret_raw) = self.secret_get(&url_secret(&key))? else {
                return Err(fail("sub_url_invalid", "Subscription URL secret is missing"));
            };
            let secret_obj = sub_secret(&secret_raw);
            let url = validate_url(&js::text(g(&secret_obj, "url")))?;
            let mut proxy = Proxy::from(&data, &js::text(g(&secret_obj, "proxy_password")))?;
            self.check_proxy(&proxy)?;
            let (egress, source_ip) = self.resolve_sub_interface(&data, &mut proxy)?;
            let max_bytes = if self.large_http { MAX_FETCH_BYTES_LARGE } else { MAX_FETCH_BYTES_LEGACY };
            let mut req = json!({
                "interface": egress,
                "url": url,
                "method": "GET",
                "headers": {"User-Agent": user_agent},
                "timeout_ms": FETCH_TIMEOUT_MS,
                "max_response_bytes": max_bytes,
                "response_body": "text",
                "follow_redirects": true,
                "max_redirects": 3,
            });
            if let Some(src) = source_ip {
                req["source_ip"] = json!(src);
            }
            self.exit_dns(&mut req, &js::text(g(&data, "via_exit")))?;
            proxy.put(&mut req);
            let resp = self.host.call("net.http.request", json!([req])).map_err(|err| {
                // Never echo subscription URL (may embed token).
                let safe = redact_keys(&err.to_string()).replace(&url, "[redacted]");
                fail("sub_fetch_failed", &format!("Fetch failed: {safe}"))
            })?;
            self.note_dns_fallback(&format!("Subscription {key}"), &resp);
            let status_code = g(&resp, "status_code").as_i64().unwrap_or(0);
            if !(200..300).contains(&status_code) {
                return Err(fail("sub_fetch_failed", &format!("Subscription server returned HTTP {status_code}")));
            }
            let body = js::string(js::or(g(&resp, "body_text"), &json!("")));
            let userinfo = parse_userinfo(g(&resp, "headers")).unwrap_or(Value::Null);
            let (format, all_entries, skipped) = parse_subscription_body(&key, &body)?;
            let total_parsed = all_entries.len();
            let filtered = apply_filter(&all_entries, g(&data, "filter"));
            if filtered.is_empty() {
                return Err(fail("sub_parse_failed", "No nodes matched the subscription filter"));
            }
            Ok((format.to_string(), userinfo, filtered, total_parsed, skipped))
        })();

        let ts = now() as u64;
        let interval_hours = g(&data, "interval_hours").as_u64().unwrap_or(24);
        let taken = fetch_res.and_then(|fetched| {
            let links = fetched.2.iter().map(|e| e.uri.as_str()).collect::<Vec<_>>().join("\n");
            // The same node list is not written again.
            let stored_links = self.secret_get(&nodes_secret(&key))?.and_then(|raw| serde_json::from_str::<Value>(&raw).ok()).map(|v| js::text(g(&v, "links")));
            let nodes_changed = stored_links.as_deref() != Some(links.as_str());
            if nodes_changed {
                self.secret_set(&nodes_secret(&key), &json!({"links": links, "updated_at": ts}).to_string())?;
            }
            let sync = self.sync_linked_profiles(&key, &links, !js::is_false(g(payload, "reapply")))?;
            Ok((fetched, nodes_changed, sync))
        });
        let done = taken.and_then(|((format, userinfo, filtered, total_parsed, skipped), nodes_changed, sync)| {
            let node_summaries: Vec<Value> = filtered.iter().map(entry_summary).collect();
            data["state"] = json!("ready");
            data["format"] = json!(format);
            data["node_count"] = json!(filtered.len());
            data["total_parsed"] = json!(total_parsed);
            data["skipped"] = json!(skipped);
            if !userinfo.is_null() {
                data["userinfo"] = userinfo;
            }
            data["last_updated_at"] = json!(ts);
            data["next_update_at"] = json!(if interval_hours > 0 { ts.saturating_add(interval_hours * 3_600_000) } else { 0 });
            data["consecutive_failures"] = json!(0);
            data["last_error"] = json!("");
            data["nodes"] = Value::Array(node_summaries);
            // What this refresh did, for the page: rebuilt (restarted)
            // exits, rewritten configs of exits that are not running,
            // exits whose core configuration did not change, and those
            // that get their new nodes later.
            data["last_sync"] = json!({"at": ts, "nodes_changed": nodes_changed, "restarted": sync.restarted,
                "updated": sync.updated, "unchanged": sync.unchanged, "failed": sync.failed, "waiting": sync.waiting});
            self.store_sub(&key, data)?;
            Ok(json!({
                "key": key,
                "state": "ready",
                "node_count": filtered.len(),
                "format": format,
                "nodes_changed": nodes_changed,
                "updated_profiles": sync.updated,
                "restarted_profiles": sync.restarted,
                "unchanged_profiles": sync.unchanged,
                "failed_profiles": sync.failed,
                "waiting_profiles": sync.waiting,
            }))
        });
        if let Err(err) = &done {
            // Failure keeps the previous node library intact and backs off
            // the retry. An exit that was served meanwhile is noted in the
            // record.
            if let Some(rec) = self.host.resources_get("subscriptions", &key)? {
                self.store_sub(&key, failed(g(&rec, "data").clone(), ts, err.to_string()))?;
            }
        }
        self.arm_subscriptions()?;
        done
    }

    /// Regenerates saved managed configurations for any profiles bound to
    /// `sub_key`, and re-applies active ones when `reapply` is true. A
    /// profile whose saved configuration comes out the same is not written;
    /// one whose generated core configuration is the same is not
    /// re-applied, so a refresh without changes restarts no core. A running
    /// exit is noted as due before its new nodes are saved and until its core
    /// gets them (store_active): the next refresh finds nothing changed.
    ///
    /// Fails when the exits or what is stored for them cannot be read or
    /// written, after all the others got theirs: the refresh is then tried
    /// again, with the exits it has already done unchanged.
    fn sync_linked_profiles(&mut self, sub_key: &str, all_links: &str, reapply: bool) -> Result<LinkedSync> {
        let mut sync = LinkedSync::default();
        let mut records = self.host.resources_list("profiles")?;
        let leases = self.all_leases()?;
        // An exit in front of another first.
        let order = chain_order(&leases);
        records.sort_by_key(|rec| order.iter().position(|key| *key == js::text(g(rec, "key"))).unwrap_or(order.len()));
        let due = self.due_exits()?;
        let mut failures = Vec::new();
        for rec in records {
            let pkey = js::text(g(&rec, "key"));
            if pkey.is_empty() {
                continue;
            }
            let running = leases.get(&pkey).map(|l| flag(l, "active")).unwrap_or(false) && !js::is_false(g(&rec, "enabled"));
            if let Err(err) = self.sync_linked_profile(&rec, sub_key, all_links, reapply && running, due.contains_key(&pkey), &mut sync) {
                self.host.warn(&format!("Subscription {sub_key} could not update profile {pkey}: {err}"));
                failures.push(format!("{pkey}: {err}"));
            }
        }
        if !failures.is_empty() {
            bail!("{}", failures.join("; "));
        }
        Ok(sync)
    }

    fn sync_linked_profile(&mut self, rec: &Value, sub_key: &str, all_links: &str, reapply: bool, due: bool, sync: &mut LinkedSync) -> Result<()> {
        let pkey = js::text(g(rec, "key"));
        let pdata = g(rec, "data");
        let driver = js::text(g(pdata, "driver"));
        if !matches!(driver.as_str(), "mihomo" | "sing_box" | "xray") {
            return Ok(());
        }
        let secret_name = {
            let s = js::text(g(pdata, "config_secret"));
            if s.is_empty() { format!("core_{pkey}") } else { s }
        };
        // A name no apply takes, as a draft from the API may have, holds
        // nothing of this subscription.
        if token(&json!(secret_name)).is_err() {
            return Ok(());
        }
        let Some(raw_secret) = self.secret_get(&secret_name)? else {
            return Ok(());
        };
        let Ok(previous) = serde_json::from_str::<Value>(&raw_secret) else {
            return Ok(());
        };
        if !coreconf::is_managed(&previous) || js::text(g(&previous, "subscription")) != sub_key {
            return Ok(());
        }
        let compatible: Vec<&str> = all_links
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && share::parse(&json!(l), &driver).is_ok())
            .collect();
        if compatible.is_empty() {
            return Ok(());
        }
        let links_text = compatible.join("\n");
        let prev_sel = g(&previous, "selected").as_u64().unwrap_or(0) as usize;
        let selected = if prev_sel < compatible.len() { json!(prev_sel) } else { json!(0) };
        let via: Vec<Value> = js::array(g(&previous, "via"))
            .into_iter()
            .filter(|v| v.as_u64().map(|i| (i as usize) < compatible.len() && (i as usize) != selected.as_u64().unwrap_or(0) as usize).unwrap_or(false))
            .collect();
        let made = share::create(&driver, &json!(links_text), &selected, g(&previous, "options"), &Value::Array(via)).and_then(|mut next| {
            next["subscription"] = json!(sub_key);
            for field in ["inbounds", "overlay", "groups", "rule_sets"] {
                if !g(&previous, field).is_null() {
                    next[field] = g(&previous, field).clone();
                }
            }
            let generated = coreconf::generate(&next)?;
            Ok((next, generated))
        });
        let (next, generated) = match made {
            Ok(made) => made,
            Err(err) => {
                // It keeps the nodes it has, and the page names it.
                self.host.warn(&format!("Subscription {sub_key} has nodes that profile {pkey} cannot take: {err}"));
                sync.failed.push(pkey);
                return Ok(());
            }
        };
        // Only the saved form may have changed, not what the core reads: no restart.
        let behind = due || (next != previous && coreconf::generate(&previous).ok().as_ref() != Some(&generated));
        let apply = reapply && behind;
        if apply {
            self.set_due(&pkey, sub_key, 0, now())?;
        }
        if next != previous {
            if let Err(err) = self.secret_set(&secret_name, &next.to_string()) {
                if apply && !due {
                    // Nothing new was saved that the core could be behind.
                    self.host.kv_delete(&due_key(&pkey))?;
                }
                return Err(err);
            }
            sync.updated.push(pkey.clone());
        }
        if !behind {
            sync.unchanged.push(pkey);
        } else if apply {
            match self.reapply(&pkey, rec, sub_key, 0) {
                Reapply::Done => sync.restarted.push(pkey),
                Reapply::Failed => sync.failed.push(pkey),
                Reapply::Waits => sync.waiting.push(pkey),
            }
        }
        Ok(())
    }

    // ---------------------------------------- exits behind their nodes

    fn due_exits(&self) -> Result<BTreeMap<String, Value>> {
        Ok(self.kv_records(DUE)?.into_iter().collect())
    }

    fn set_due(&self, key: &str, sub: &str, tries: u64, next: f64) -> Result<()> {
        self.host.kv_set(&due_key(key), &json!({"sub": sub, "tries": tries, "next": js::num(next)}))
    }

    /// The exit is not behind its nodes any more: `running` has them now, or
    /// it was taken down. The page's line about the refresh follows.
    pub(crate) fn clear_due(&self, key: &str, running: bool) -> Result<()> {
        let Some(mark) = self.host.kv_get(&due_key(key))? else {
            return Ok(());
        };
        self.host.kv_delete(&due_key(key))?;
        self.note_sync(&js::text(g(g(&mark, "data"), "sub")), key, running.then_some("restarted"));
        Ok(())
    }

    /// Moves `key` to `list` in what the page says about the last refresh of
    /// `sub`. Only the page reads it, so a failure ends nothing.
    fn note_sync(&self, sub: &str, key: &str, list: Option<&str>) {
        let Ok(Some(record)) = self.host.resources_get("subscriptions", sub) else {
            return;
        };
        let mut data = g(&record, "data").clone();
        // An apply counts as done once the core has its nodes, and may still
        // fail after that.
        let from: &[&str] = if list == Some("failed") { &["waiting", "failed", "restarted"] } else { &["waiting", "failed"] };
        if !from.iter().any(|name| js::array(g(g(&data, "last_sync"), name)).contains(&json!(key))) {
            return;
        }
        for name in ["restarted", "failed", "waiting"] {
            let mut keys = js::array(g(&data["last_sync"], name));
            keys.retain(|k| *k != json!(key));
            if list == Some(name) {
                keys.push(json!(key));
            }
            data["last_sync"][name] = Value::Array(keys);
        }
        if data == *g(&record, "data") {
            return;
        }
        if let Err(err) = self.host.resources_set("subscriptions", sub, &data, !js::is_false(g(&record, "enabled"))) {
            self.host.warn(&format!("Subscription {sub} keeps its last refresh result: {err}"));
        }
    }

    /// Applies an exit noted as due with the nodes a refresh saved for it.
    /// An exit that is still starting, or behind one that is not up, waits:
    /// its core would be stopped for nothing.
    fn reapply(&mut self, key: &str, record: &Value, sub: &str, tries: u64) -> Reapply {
        // Before the apply, which may be cut off: store_active drops the note.
        let next = now() + (RETRY_BASE_MS * (1u64 << tries.min(6)) as f64).min(DUE_RETRY_MAX_MS);
        if let Err(err) = self.set_due(key, sub, tries + 1, next) {
            return self.not_reapplied(key, &err);
        }
        let data = g(record, "data").clone();
        match self.all_leases().and_then(|leases| self.can_reapply(key, &data, &leases)) {
            Ok(false) => Reapply::Waits,
            Ok(true) => match self.apply(key, &data, true, g(record, "revision")) {
                Ok(_) => Reapply::Done,
                Err(err) => self.not_reapplied(key, &err),
            },
            Err(err) => self.not_reapplied(key, &err),
        }
    }

    fn not_reapplied(&self, key: &str, err: &Error) -> Reapply {
        self.host.warn(&format!("Subscription refresh failed to re-apply profile {key}: {err}"));
        Reapply::Failed
    }

    fn can_reapply(&self, key: &str, data: &Value, leases: &Leases) -> Result<bool> {
        let starting = |key: &str| -> Result<bool> { Ok(self.status_record(key)?.map(|s| text(g(&s, "data"), "phase") == "starting").unwrap_or(false)) };
        if leases.get(key).map(|lease| flag(lease, "pending")).unwrap_or(false) && starting(key)? {
            return Ok(false);
        }
        let upstream = js::text(g(data, "upstream_interface"));
        match exit_by_boundary(&upstream, leases) {
            Some((front, lease)) => Ok(!flag(&lease, "pending") && self.applied(&front)?),
            None => Ok(!is_vpn_boundary_name(&upstream)),
        }
    }

    /// Whether the saved configuration of a profile is still built from the
    /// nodes of `sub`.
    fn bound_to(&self, key: &str, data: &Value, sub: &str) -> Result<bool> {
        let name = {
            let s = js::text(g(data, "config_secret"));
            if s.is_empty() { format!("core_{key}") } else { s }
        };
        let saved = self.secret_get(&name)?.and_then(|raw| serde_json::from_str::<Value>(&raw).ok()).unwrap_or(Value::Null);
        Ok(coreconf::is_managed(&saved) && js::text(g(&saved, "subscription")) == sub)
    }

    /// Tries the first exit whose turn it is again; false when there is none.
    fn reapply_due(&mut self) -> Result<bool> {
        let due = self.due_exits()?;
        if due.is_empty() {
            return Ok(false);
        }
        let leases = self.all_leases()?;
        let order = chain_order(&leases);
        for key in due.keys().filter(|key| !order.contains(key)) {
            self.clear_due(key, false)?;
        }
        for key in order {
            let Some(mark) = due.get(&key) else {
                continue;
            };
            let sub = js::text(g(mark, "sub"));
            let record = self.host.resources_get("profiles", &key)?.filter(|r| !js::is_false(g(r, "enabled")));
            let Some(record) = record.filter(|_| flag(&leases[&key], "active")).filter(|r| self.bound_to(&key, g(r, "data"), &sub).unwrap_or(true)) else {
                // Not this subscription's exit any more: what is saved now is
                // the user's to apply.
                self.clear_due(&key, false)?;
                continue;
            };
            if js::number(g(mark, "next")) > now() {
                continue;
            }
            if matches!(self.reapply(&key, &record, &sub, g(mark, "tries").as_u64().unwrap_or(0)), Reapply::Failed) {
                self.note_sync(&sub, &key, Some("failed"));
            }
            return Ok(true);
        }
        Ok(false)
    }

    /// Binds a subscription's nodes (with optional strategy groups) into a
    /// profile's encrypted managed configuration Secret `core_<profile_key>`.
    pub(crate) fn sub_apply_to_profile(&mut self, payload: &Value, read_only: bool) -> Result<Value> {
        if read_only {
            return Err(fail("read_only", "Read-only mode is on; turn it off with `veer readonly off`"));
        }
        let sub_key = token(g(payload, "subscription"))?;
        let profile_key = token(g(payload, "profile"))?;
        let Some(profile_rec) = self.host.resources_get("profiles", &profile_key)? else {
            return Err(fail("profile_not_saved", "Save the profile first"));
        };
        let driver = drivers::driver(g(g(&profile_rec, "data"), "driver"))?;
        let Some(raw_nodes) = self.secret_get(&nodes_secret(&sub_key))? else {
            return Err(fail("sub_not_found", "Refresh the subscription first to populate its nodes"));
        };
        let nodes_obj: Value = serde_json::from_str(&raw_nodes).map_err(|_| fail("sub_parse_failed", "Stored subscription nodes are corrupted"))?;
        let all_links = js::string(g(&nodes_obj, "links"));
        // Filter lines to those compatible with the target driver.
        let compatible_links: Vec<&str> = all_links
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && share::parse(&json!(l), &driver).is_ok())
            .collect();
        if compatible_links.is_empty() {
            return Err(fail("sub_parse_failed", "No subscription nodes are compatible with the target profile driver"));
        }
        let links_text = compatible_links.join("\n");

        let secret_name = {
            let s = js::text(g(g(&profile_rec, "data"), "config_secret"));
            if s.is_empty() { format!("core_{profile_key}") } else { s }
        };
        let previous = self
            .secret_get(&secret_name)?
            .and_then(|s| serde_json::from_str::<Value>(&s).ok())
            .unwrap_or(Value::Null);
        let same = coreconf::is_managed(&previous) && js::text(g(&previous, "driver")) == driver;
        let opts = if !g(payload, "options").is_null() {
            g(payload, "options").clone()
        } else if same {
            g(&previous, "options").clone()
        } else {
            Value::Null
        };
        let selected = g(payload, "selected");
        let mut imported = share::create(&driver, &json!(links_text), selected, &opts, &json!([]))?;
        imported["subscription"] = json!(sub_key);

        if same {
            if !g(&previous, "inbounds").is_null() {
                imported["inbounds"] = g(&previous, "inbounds").clone();
            }
            if !g(&previous, "overlay").is_null() {
                imported["overlay"] = g(&previous, "overlay").clone();
            }
            if !g(&previous, "rule_sets").is_null() {
                imported["rule_sets"] = g(&previous, "rule_sets").clone();
            }
        }

        // Strategy group preset or explicit groups array.
        let preset = js::lower(g(payload, "group_preset"));
        let groups_val = if !g(payload, "groups").is_null() {
            g(payload, "groups").clone()
        } else if preset == "select_auto" {
            json!([
                {"name": "Proxy", "type": "select", "nodes": ["Auto", "*"]},
                {"name": "Auto", "type": "url-test", "nodes": ["*"], "url": "https://www.gstatic.com/generate_204", "interval": 300, "tolerance": 50}
            ])
        } else if preset == "select_fallback" {
            json!([
                {"name": "Proxy", "type": "select", "nodes": ["Fallback", "*"]},
                {"name": "Fallback", "type": "fallback", "nodes": ["*"], "url": "https://www.gstatic.com/generate_204", "interval": 300}
            ])
        } else if preset == "select_balance" {
            json!([
                {"name": "Proxy", "type": "select", "nodes": ["Balance", "*"]},
                {"name": "Balance", "type": "load-balance", "nodes": ["*"], "url": "https://www.gstatic.com/generate_204", "interval": 300, "strategy": "consistent-hashing"}
            ])
        } else if preset == "select" {
            json!([{"name": "Proxy", "type": "select", "nodes": ["*"]}])
        } else {
            Value::Null
        };

        if !groups_val.is_null() {
            imported["groups"] = coreconf::normalize_groups(&groups_val, &driver)?;
        }

        // Validate full generated configuration before persisting.
        coreconf::generate(&imported)?;
        self.secret_set(&secret_name, &imported.to_string())?;
        Ok(json!({
            "stored": true,
            "profile": profile_key,
            "subscription": sub_key,
            "node_count": compatible_links.len(),
            "groups": g(&imported, "groups"),
        }))
    }

    pub(crate) fn arm_subscriptions(&self) -> Result<()> {
        let now_u = now() as u64;
        let mut earliest: Option<u64> = None;
        for rec in self.host.resources_list("subscriptions")? {
            let data = g(&rec, "data");
            let next = g(data, "next_update_at").as_u64().unwrap_or(0);
            if next > 0 {
                earliest = Some(earliest.map_or(next, |cur| cur.min(next)));
            }
        }
        for mark in self.due_exits()?.values() {
            let next = js::number(g(mark, "next")).max(0.0) as u64;
            earliest = Some(earliest.map_or(next, |cur| cur.min(next)));
        }
        match earliest {
            Some(due) => {
                let delay = due.saturating_sub(now_u).clamp(TIMER_MIN_MS, TIMER_MAX_MS);
                self.host.timer_set_timeout(SUB_TIMER, delay, &json!({}))
            }
            None => self.host.timer_clear(SUB_TIMER),
        }
    }

    /// One overdue exit or one overdue subscription at a time: a slow server
    /// takes up to 15 s, a restarted core some more, and the host ends a
    /// handler after 20 s.
    pub(crate) fn sub_tick(&mut self) -> Result<()> {
        let outcome = self.sub_tick_once();
        self.arm_subscriptions()?;
        outcome
    }

    fn sub_tick_once(&mut self) -> Result<()> {
        if self.reapply_due()? {
            return Ok(());
        }
        let now_u = now() as u64;
        let mut overdue: Option<(u64, String)> = None;
        for rec in self.host.resources_list("subscriptions")? {
            let next = g(g(&rec, "data"), "next_update_at").as_u64().unwrap_or(0);
            if next > 0 && next <= now_u && overdue.as_ref().is_none_or(|(at, _)| next < *at) {
                overdue = Some((next, js::text(g(&rec, "key"))));
            }
        }
        if let Some((_, key)) = overdue {
            // The record says why it failed.
            let _ = self.sub_refresh(&json!({"key": key}), false);
        }
        Ok(())
    }
}
