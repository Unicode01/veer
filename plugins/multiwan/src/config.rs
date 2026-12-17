//! Configuration validation, normalization and defaults for `plugins/multiwan`.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use veer_plugin::js::{self, get as g, truthy};
use veer_plugin::{json, Error, Result, Value};

pub const EGRESS_BASE: u64 = 63000;
pub const EGRESS_BLACKHOLE: u64 = 63999;
pub const MAX_WANS: usize = 16;
pub const MAX_RULES: usize = 64;
pub const MAX_LAN_INTERFACES: usize = 8;
pub const MAX_PROBE_TARGETS: usize = 4;
pub const MAX_CUSTOM_POOLS: usize = 15; // Pool 0 is default active-tier ring; 1..=15 are custom rule pools
pub const RING_SLOTS: usize = 256;

pub const DEFAULT_PROBE_INTERVAL_SECONDS: u64 = 15;
pub const MIN_PROBE_INTERVAL_SECONDS: u64 = 5;
pub const MAX_PROBE_INTERVAL_SECONDS: u64 = 3600;

pub const DEFAULT_PROBE_TIMEOUT_MS: u64 = 3000;
pub const MIN_PROBE_TIMEOUT_MS: u64 = 200;
pub const MAX_PROBE_TIMEOUT_MS: u64 = 15000;

pub const DEFAULT_PROBE_RISE: u64 = 2;
pub const DEFAULT_PROBE_FALL: u64 = 3;
pub const MIN_PROBE_THRESHOLD: u64 = 1;
pub const MAX_PROBE_THRESHOLD: u64 = 20;

pub const DEFAULT_WEIGHT: u64 = 10;
pub const MIN_WEIGHT: u64 = 1;
pub const MAX_WEIGHT: u64 = 100;

pub const DEFAULT_TIER: u64 = 1;
pub const MIN_TIER: u64 = 1;
pub const MAX_TIER: u64 = 8;

pub const DEFAULT_RULE_PRIORITY: u64 = 100;
pub const MIN_RULE_PRIORITY: u64 = 1;
pub const MAX_RULE_PRIORITY: u64 = 1000;

pub fn fail(code: &str, message: &str) -> Error {
    Error::msg(format!("{code}: {message}"))
}

pub fn invalid(message: &str) -> Error {
    fail("multiwan_invalid", message)
}

pub fn text<'a>(value: &'a Value, field: &str) -> &'a str {
    value.get(field).and_then(Value::as_str).unwrap_or("")
}

pub fn flag(value: &Value, field: &str) -> bool {
    value.get(field).and_then(Value::as_bool).unwrap_or(false)
}

pub fn valid_key(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 32
        && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        && bytes.iter().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_' || *b == b'-')
}

pub fn normalize_key(value: &Value, label: &str) -> Result<String> {
    let key = js::string(js::or(value, &json!(""))).trim().to_lowercase();
    if !valid_key(&key) {
        return Err(invalid(&format!("{label} must be 1..32 lowercase letters, digits, '-' or '_'")));
    }
    Ok(key)
}

pub fn valid_iface(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 15
        && !name.starts_with('.')
        && !name.contains('/')
        && !name.chars().any(|c| c.is_whitespace() || c.is_control())
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
}

pub fn normalize_iface(value: &Value, allow_empty: bool) -> Result<String> {
    let name = js::string(js::or(value, &json!(""))).trim().to_string();
    if name.is_empty() {
        return if allow_empty {
            Ok(String::new())
        } else {
            Err(invalid("Interface name is required"))
        };
    }
    if name == "lo" || !valid_iface(&name) {
        return Err(invalid(&format!("Invalid interface name: {name}")));
    }
    Ok(name)
}

pub fn normalize_short_text(value: &Value, max_chars: usize, label: &str) -> Result<String> {
    let s = js::string(js::or(value, &json!(""))).trim().to_string();
    if s.chars().count() > max_chars || s.chars().any(|c| c.is_control()) {
        return Err(invalid(&format!("{label} is too long or contains control characters")));
    }
    Ok(s)
}

pub fn parse_int_range(value: &Value, min: u64, max: u64, fallback: u64, label: &str) -> Result<u64> {
    if value.is_null() {
        return Ok(fallback);
    }
    let n = match value {
        Value::Number(num) => num.as_f64().unwrap_or(f64::NAN),
        Value::String(s) if !s.trim().is_empty() => s.trim().parse::<f64>().unwrap_or(f64::NAN),
        Value::String(_) => return Ok(fallback),
        _ => f64::NAN,
    };
    if !n.is_finite() || n.floor() != n || n < min as f64 || n > max as f64 {
        return Err(invalid(&format!("{label} must be an integer between {min} and {max}")));
    }
    Ok(n as u64)
}

pub fn normalize_ipv4(value: &Value, allow_empty: bool, label: &str) -> Result<String> {
    let raw = js::string(js::or(value, &json!(""))).trim().to_string();
    if raw.is_empty() {
        return if allow_empty {
            Ok(String::new())
        } else {
            Err(invalid(&format!("{label} must be an IPv4 address")))
        };
    }
    let ip: Ipv4Addr = raw.parse().map_err(|_| invalid(&format!("{label} must be a valid IPv4 address")))?;
    if ip.is_unspecified() || ip.is_multicast() || ip.is_broadcast() {
        return Err(invalid(&format!("{label} cannot be unspecified, broadcast or multicast")));
    }
    Ok(ip.to_string())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ipv4Prefix {
    pub addr: [u8; 4],
    pub prefix_len: u8,
    pub text: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ipv6Prefix {
    pub addr: [u8; 16],
    pub prefix_len: u8,
    pub text: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IpPrefix {
    V4(Ipv4Prefix),
    V6(Ipv6Prefix),
}

impl IpPrefix {
    pub fn text(&self) -> &str {
        match self {
            IpPrefix::V4(p) => &p.text,
            IpPrefix::V6(p) => &p.text,
        }
    }
}

pub fn parse_ipv4_cidr(raw: &str) -> Result<Ipv4Prefix> {
    let trimmed = raw.trim();
    let (ip_str, len) = match trimmed.split_once('/') {
        Some((ip_part, prefix_part)) => {
            let p: u8 = prefix_part
                .parse()
                .map_err(|_| invalid(&format!("Invalid IPv4 CIDR prefix length: {trimmed}")))?;
            if p > 32 {
                return Err(invalid(&format!("Invalid IPv4 CIDR prefix length: {trimmed}")));
            }
            (ip_part, p)
        }
        None => (trimmed, 32),
    };
    let ip: Ipv4Addr = ip_str
        .parse()
        .map_err(|_| invalid(&format!("Invalid IPv4 address or CIDR: {trimmed}")))?;
    let mask = if len == 0 { 0u32 } else { !0u32 << (32 - len) };
    let masked = u32::from(ip) & mask;
    let net = Ipv4Addr::from(masked);
    Ok(Ipv4Prefix {
        addr: net.octets(),
        prefix_len: len,
        text: format!("{net}/{len}"),
    })
}

pub fn parse_ipv6_cidr(raw: &str) -> Result<Ipv6Prefix> {
    let trimmed = raw.trim();
    let (ip_str, len) = match trimmed.split_once('/') {
        Some((ip_part, prefix_part)) => {
            let p: u8 = prefix_part
                .parse()
                .map_err(|_| invalid(&format!("Invalid IPv6 CIDR prefix length: {trimmed}")))?;
            if p > 128 {
                return Err(invalid(&format!("Invalid IPv6 CIDR prefix length: {trimmed}")));
            }
            (ip_part, p)
        }
        None => (trimmed, 128),
    };
    let ip: Ipv6Addr = ip_str
        .parse()
        .map_err(|_| invalid(&format!("Invalid IPv6 address or CIDR: {trimmed}")))?;
    let mask = if len == 0 { 0u128 } else { !0u128 << (128 - len) };
    let masked = u128::from(ip) & mask;
    let net = Ipv6Addr::from(masked);
    Ok(Ipv6Prefix {
        addr: net.octets(),
        prefix_len: len,
        text: format!("{net}/{len}"),
    })
}

pub fn parse_ip_cidr(raw: &str) -> Result<IpPrefix> {
    let trimmed = raw.trim();
    if trimmed.contains(':') {
        Ok(IpPrefix::V6(parse_ipv6_cidr(trimmed)?))
    } else {
        Ok(IpPrefix::V4(parse_ipv4_cidr(trimmed)?))
    }
}

/// Validates an IPv6 prefix for NPTv6 (`lan_prefix` or line `prefix`):
/// requires explicit `/1..=/64` and zeroes host bits. Rejects `"auto"` since
/// Veer SDK v34 requires explicit prefixes supplied by the plugin.
pub fn normalize_nptv6_prefix(raw: &str, allow_empty: bool, label: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return if allow_empty {
            Ok(String::new())
        } else {
            Err(invalid(&format!("{label} is required")))
        };
    }
    if trimmed.eq_ignore_ascii_case("auto") {
        return Err(invalid(&format!(
            "{label} cannot be 'auto' (host SDK v34 requires an explicit IPv6 prefix; leave empty to track wan_core pd_prefix)"
        )));
    }
    if !trimmed.contains('/') {
        return Err(invalid(&format!("{label} must include prefix length (/1../64): {trimmed}")));
    }
    let parsed = parse_ipv6_cidr(trimmed)?;
    if parsed.prefix_len == 0 || parsed.prefix_len > 64 {
        return Err(invalid(&format!("{label} prefix length must be between /1 and /64")));
    }
    Ok(parsed.text)
}

/// Validates an NPTv6 `(lan_prefix, line_prefix)` pair matching Veer SDK v34 rules:
/// - Both must be valid IPv6 `/1..=/64` prefixes with zero host bits.
/// - `line_prefix.prefix_len <= lan_prefix.prefix_len` (line prefix cannot be longer than LAN prefix).
/// - `line_prefix` must NOT contain `lan_prefix` (they must be disjoint).
pub fn validate_nptv6_pair(lan_prefix: &str, line_prefix: &str) -> Result<(String, String)> {
    let lan_norm = normalize_nptv6_prefix(lan_prefix, false, "ipv6_lan_prefix")?;
    let line_norm = normalize_nptv6_prefix(line_prefix, false, "ipv6_prefix")?;
    let lan = parse_ipv6_cidr(&lan_norm)?;
    let line = parse_ipv6_cidr(&line_norm)?;
    if line.prefix_len > lan.prefix_len {
        return Err(invalid(&format!(
            "NPTv6 line prefix ({line_norm}) cannot be longer than LAN prefix ({lan_norm})"
        )));
    }
    let mask = !0u128 << (128 - line.prefix_len);
    let lan_bits = u128::from_be_bytes(lan.addr) & mask;
    let line_bits = u128::from_be_bytes(line.addr) & mask;
    if lan_bits == line_bits {
        return Err(invalid(&format!(
            "NPTv6 line prefix ({line_norm}) must not overlap or contain LAN prefix ({lan_norm})"
        )));
    }
    Ok((lan_norm, line_norm))
}

pub fn normalize_mac(value: &Value) -> Result<String> {
    let raw = js::string(js::or(value, &json!(""))).trim().to_lowercase().replace('-', ":");
    let parts: Vec<&str> = raw.split(':').collect();
    if parts.len() != 6 || !parts.iter().all(|p| p.len() == 2 && p.bytes().all(|b| b.is_ascii_hexdigit())) {
        return Err(invalid("Invalid MAC address"));
    }
    let first = u8::from_str_radix(parts[0], 16).unwrap_or(1);
    if first & 1 == 1 || parts.iter().all(|p| *p == "00") {
        return Err(invalid("MAC address cannot be multicast or all-zero"));
    }
    Ok(parts.join(":"))
}

pub fn parse_mac_bytes(mac: &str) -> Option<[u8; 6]> {
    let parts: Vec<&str> = mac.split(':').collect();
    if parts.len() != 6 {
        return None;
    }
    let mut out = [0u8; 6];
    for (i, part) in parts.iter().enumerate() {
        out[i] = u8::from_str_radix(part, 16).ok()?;
    }
    Some(out)
}

fn valid_hostname(host: &str) -> bool {
    let trimmed = host.strip_suffix('.').unwrap_or(host);
    !trimmed.is_empty()
        && trimmed.len() <= 253
        && trimmed.split('.').all(|label| {
            let b = label.as_bytes();
            !b.is_empty()
                && b.len() <= 63
                && b[0].is_ascii_alphanumeric()
                && b[b.len() - 1].is_ascii_alphanumeric()
                && b.iter().all(|ch| ch.is_ascii_alphanumeric() || *ch == b'-')
        })
}

pub fn validate_http_url(url: &str) -> Result<String> {
    let trimmed = url.trim();
    let rest = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .ok_or_else(|| invalid("HTTP probe target must start with http:// or https://"))?;
    if trimmed.len() > 512 || trimmed.chars().any(|c| (c as u32) <= 0x20 || c as u32 == 0x7f || c == '\\' || c == '#') {
        return Err(invalid("HTTP probe URL contains invalid characters or is too long"));
    }
    let authority_end = rest.find(['/', '?']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.is_empty() || authority.contains('@') {
        return Err(invalid("HTTP probe URL must not contain credentials and must specify a host"));
    }
    let (host, port_opt) = if let Some(inner) = authority.strip_prefix('[') {
        let close = inner.find(']').ok_or_else(|| invalid("Invalid IPv6 host in HTTP probe URL"))?;
        let ip_str = &inner[..close];
        ip_str
            .parse::<Ipv6Addr>()
            .map_err(|_| invalid("Invalid IPv6 host in HTTP probe URL"))?;
        let after = &inner[close + 1..];
        if let Some(p) = after.strip_prefix(':') {
            (ip_str, Some(p))
        } else if after.is_empty() {
            (ip_str, None)
        } else {
            return Err(invalid("Invalid host:port in HTTP probe URL"));
        }
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        (h, Some(p))
    } else {
        (authority, None)
    };
    if host.parse::<IpAddr>().is_err() && !valid_hostname(host) {
        return Err(invalid(&format!("Invalid HTTP probe host: {host}")));
    }
    if let Some(p) = port_opt {
        let port: u16 = p.parse().map_err(|_| invalid("Invalid port in HTTP probe URL"))?;
        if port == 0 {
            return Err(invalid("HTTP probe port must be 1..65535"));
        }
    }
    Ok(trimmed.to_string())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TcpTarget {
    pub host: String,
    pub port: u16,
    pub canonical: String,
}

pub fn parse_tcp_target(raw: &str, default_port: u16) -> Result<TcpTarget> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 260 || trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(invalid("Invalid TCP probe target"));
    }
    let (host, port) = if let Some(inner) = trimmed.strip_prefix('[') {
        let close = inner.find(']').ok_or_else(|| invalid("Invalid bracketed IPv6 TCP target"))?;
        let ip_str = &inner[..close];
        ip_str
            .parse::<Ipv6Addr>()
            .map_err(|_| invalid("Invalid IPv6 TCP probe address"))?;
        let after = &inner[close + 1..];
        let port = if after.is_empty() {
            default_port
        } else if let Some(p) = after.strip_prefix(':') {
            let parsed: u16 = p.parse().map_err(|_| invalid("Invalid TCP probe port"))?;
            if parsed == 0 {
                return Err(invalid("TCP probe port must be 1..65535"));
            }
            parsed
        } else {
            return Err(invalid("Invalid bracketed IPv6 TCP target"));
        };
        (ip_str.to_string(), port)
    } else if trimmed.parse::<Ipv6Addr>().is_ok() {
        (trimmed.to_string(), default_port)
    } else if let Some((h, p)) = trimmed.rsplit_once(':') {
        let parsed: u16 = p.parse().map_err(|_| invalid("Invalid TCP probe port"))?;
        if parsed == 0 {
            return Err(invalid("TCP probe port must be 1..65535"));
        }
        (h.to_string(), parsed)
    } else {
        (trimmed.to_string(), default_port)
    };
    if host.parse::<IpAddr>().is_err() && !valid_hostname(&host) {
        return Err(invalid(&format!("Invalid TCP probe host: {host}")));
    }
    let canonical = if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    Ok(TcpTarget { host, port, canonical })
}

pub fn validate_ping_target(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    let ip: IpAddr = trimmed
        .parse()
        .map_err(|_| invalid(&format!("Ping probe target must be an IPv4 or IPv6 literal: {trimmed}")))?;
    match ip {
        IpAddr::V4(v4) if v4.is_unspecified() || v4.is_multicast() || v4.is_broadcast() => {
            return Err(invalid("Ping probe target cannot be unspecified, broadcast or multicast"));
        }
        IpAddr::V6(v6) if v6.is_unspecified() || v6.is_multicast() => {
            return Err(invalid("Ping probe target cannot be unspecified or multicast"));
        }
        _ => {}
    }
    Ok(ip.to_string())
}

pub fn default_settings() -> Value {
    json!({
        "enabled": false,
        "lan_interfaces": [],
        "ipv6_lan_prefix": "",
        "sticky_mode": "src_ip",
        "sticky_seed": 0,
        "fail_policy": "fallback",
        "evict_on_failover": true,
        "evict_on_recovery": false,
        "probe_interval_seconds": DEFAULT_PROBE_INTERVAL_SECONDS,
        "probe_timeout_ms": DEFAULT_PROBE_TIMEOUT_MS,
        "probe_rise": DEFAULT_PROBE_RISE,
        "probe_fall": DEFAULT_PROBE_FALL,
    })
}

pub fn normalize_settings(raw: &Value) -> Result<Value> {
    let obj = if truthy(raw) { raw } else { return Ok(default_settings()); };
    let Value::Object(map) = obj else {
        return Err(invalid("Settings must be an object"));
    };
    const ALLOWED: &[&str] = &[
        "enabled",
        "lan_interfaces",
        "ipv6_lan_prefix",
        "sticky_mode",
        "sticky_seed",
        "fail_policy",
        "evict_on_failover",
        "evict_on_recovery",
        "probe_interval_seconds",
        "probe_timeout_ms",
        "probe_rise",
        "probe_fall",
    ];
    for k in map.keys() {
        if !ALLOWED.contains(&k.as_str()) {
            return Err(invalid(&format!("Unknown settings field: {k}")));
        }
    }

    let enabled = flag(obj, "enabled");
    let mut lan_interfaces = Vec::new();
    match g(obj, "lan_interfaces") {
        Value::Null => {}
        Value::Array(items) => {
            if items.len() > MAX_LAN_INTERFACES {
                return Err(fail("multiwan_limit", &format!("At most {MAX_LAN_INTERFACES} LAN interfaces")));
            }
            for item in items {
                let name = normalize_iface(item, false)?;
                if !lan_interfaces.contains(&name) {
                    lan_interfaces.push(name);
                }
            }
        }
        _ => return Err(invalid("lan_interfaces must be a list")),
    }
    if enabled && lan_interfaces.is_empty() {
        return Err(invalid("At least one LAN interface must be selected when Multi-WAN is enabled"));
    }

    let ipv6_lan_prefix = normalize_nptv6_prefix(
        &js::string(js::or(g(obj, "ipv6_lan_prefix"), &json!(""))),
        true,
        "ipv6_lan_prefix",
    )?;

    let sticky_mode = {
        let s = js::string(js::or(g(obj, "sticky_mode"), &json!("src_ip"))).trim().to_lowercase();
        match s.as_str() {
            "src_ip" | "src_dst" | "five_tuple" => s,
            _ => return Err(invalid("sticky_mode must be src_ip, src_dst, or five_tuple")),
        }
    };
    let sticky_seed = parse_int_range(g(obj, "sticky_seed"), 0, u32::MAX as u64, 0, "sticky_seed")?;

    let fail_policy = {
        let s = js::string(js::or(g(obj, "fail_policy"), &json!("fallback"))).trim().to_lowercase();
        match s.as_str() {
            "fallback" | "blackhole" => s,
            _ => return Err(invalid("fail_policy must be fallback or blackhole")),
        }
    };

    let evict_on_failover = !js::is_false(g(obj, "evict_on_failover"));
    let evict_on_recovery = flag(obj, "evict_on_recovery");

    let probe_interval_seconds = parse_int_range(
        g(obj, "probe_interval_seconds"),
        MIN_PROBE_INTERVAL_SECONDS,
        MAX_PROBE_INTERVAL_SECONDS,
        DEFAULT_PROBE_INTERVAL_SECONDS,
        "probe_interval_seconds",
    )?;
    let probe_timeout_ms = parse_int_range(
        g(obj, "probe_timeout_ms"),
        MIN_PROBE_TIMEOUT_MS,
        MAX_PROBE_TIMEOUT_MS,
        DEFAULT_PROBE_TIMEOUT_MS,
        "probe_timeout_ms",
    )?;
    let probe_rise = parse_int_range(
        g(obj, "probe_rise"),
        MIN_PROBE_THRESHOLD,
        MAX_PROBE_THRESHOLD,
        DEFAULT_PROBE_RISE,
        "probe_rise",
    )?;
    let probe_fall = parse_int_range(
        g(obj, "probe_fall"),
        MIN_PROBE_THRESHOLD,
        MAX_PROBE_THRESHOLD,
        DEFAULT_PROBE_FALL,
        "probe_fall",
    )?;

    Ok(json!({
        "enabled": enabled,
        "lan_interfaces": lan_interfaces,
        "ipv6_lan_prefix": ipv6_lan_prefix,
        "sticky_mode": sticky_mode,
        "sticky_seed": sticky_seed,
        "fail_policy": fail_policy,
        "evict_on_failover": evict_on_failover,
        "evict_on_recovery": evict_on_recovery,
        "probe_interval_seconds": probe_interval_seconds,
        "probe_timeout_ms": probe_timeout_ms,
        "probe_rise": probe_rise,
        "probe_fall": probe_fall,
    }))
}

pub fn normalize_wan(key: &str, raw: &Value, used_slots: &BTreeSet<u64>, fallback_slot: Option<u64>) -> Result<Value> {
    if !valid_key(key) {
        return Err(invalid("WAN key must be 1..32 lowercase letters, digits, '-' or '_'"));
    }
    let Value::Object(map) = raw else {
        return Err(invalid("WAN member must be an object"));
    };
    const ALLOWED: &[&str] = &[
        "name",
        "enabled",
        "interface",
        "wan_id",
        "source_ip",
        "slot",
        "weight",
        "tier",
        "ipv6_mode",
        "ipv6_lan_prefix",
        "ipv6_prefix",
        "probe_mode",
        "probe_targets",
        "probe_port",
        "expected_status",
        "resolver_ip",
        "interval_seconds",
        "timeout_ms",
        "rise",
        "fall",
        "remark",
    ];
    for k in map.keys() {
        if !ALLOWED.contains(&k.as_str()) {
            return Err(invalid(&format!("Unknown WAN field: {k}")));
        }
    }

    let name = {
        let s = normalize_short_text(g(raw, "name"), 64, "WAN name")?;
        if s.is_empty() { key.to_string() } else { s }
    };
    let enabled = !js::is_false(g(raw, "enabled"));
    let interface = normalize_iface(g(raw, "interface"), true)?;
    let wan_id = normalize_short_text(g(raw, "wan_id"), 64, "wan_id")?;
    if interface.is_empty() && wan_id.is_empty() {
        return Err(invalid("WAN member must specify either interface or wan_id"));
    }
    let source_ip = normalize_ipv4(g(raw, "source_ip"), true, "source_ip")?;

    let slot = if g(raw, "slot").is_null() {
        if let Some(existing) = fallback_slot {
            existing
        } else {
            (1..=MAX_WANS as u64)
                .find(|s| !used_slots.contains(s))
                .ok_or_else(|| fail("multiwan_limit", "All 16 WAN egress slots are in use"))?
        }
    } else {
        let s = parse_int_range(g(raw, "slot"), 1, MAX_WANS as u64, 1, "slot")?;
        if used_slots.contains(&s) && fallback_slot != Some(s) {
            return Err(fail("multiwan_slot_conflict", &format!("WAN slot {s} is already assigned to another member")));
        }
        s
    };

    let weight = parse_int_range(g(raw, "weight"), MIN_WEIGHT, MAX_WEIGHT, DEFAULT_WEIGHT, "weight")?;
    let tier = parse_int_range(g(raw, "tier"), MIN_TIER, MAX_TIER, DEFAULT_TIER, "tier")?;

    let ipv6_mode = {
        let s = js::string(js::or(g(raw, "ipv6_mode"), &json!("off"))).trim().to_lowercase();
        match s.as_str() {
            "off" | "route" | "nptv6" => s,
            _ => return Err(invalid("ipv6_mode must be off, route, or nptv6")),
        }
    };
    let ipv6_lan_prefix = normalize_nptv6_prefix(
        &js::string(js::or(g(raw, "ipv6_lan_prefix"), &json!(""))),
        true,
        "ipv6_lan_prefix",
    )?;
    let ipv6_prefix = normalize_nptv6_prefix(
        &js::string(js::or(g(raw, "ipv6_prefix"), &json!(""))),
        true,
        "ipv6_prefix",
    )?;
    if ipv6_mode == "nptv6" {
        if ipv6_prefix.is_empty() && wan_id.is_empty() {
            return Err(invalid("NPTv6 requires either an explicit ipv6_prefix or a wan_id to track wan_core pd_prefix"));
        }
        if !ipv6_lan_prefix.is_empty() && !ipv6_prefix.is_empty() {
            let _ = validate_nptv6_pair(&ipv6_lan_prefix, &ipv6_prefix)?;
        }
    }

    let probe_mode = {
        let s = js::string(js::or(g(raw, "probe_mode"), &json!("ping"))).trim().to_lowercase();
        match s.as_str() {
            "ping" | "tcp" | "http" | "link" => s,
            _ => return Err(invalid("probe_mode must be ping, tcp, http, or link")),
        }
    };
    let probe_port = parse_int_range(g(raw, "probe_port"), 1, 65535, 443, "probe_port")? as u16;
    let expected_status = parse_int_range(g(raw, "expected_status"), 0, 599, 0, "expected_status")?;
    if expected_status > 0 && expected_status < 100 {
        return Err(invalid("expected_status must be 0 (any 2xx/3xx) or 100..599"));
    }
    let resolver_ip = normalize_ipv4(g(raw, "resolver_ip"), true, "resolver_ip")?;

    let mut probe_targets = Vec::new();
    match g(raw, "probe_targets") {
        Value::Null => {}
        Value::Array(items) => {
            if items.len() > MAX_PROBE_TARGETS {
                return Err(fail("multiwan_limit", &format!("At most {MAX_PROBE_TARGETS} probe_targets per WAN")));
            }
            for item in items {
                let raw_t = js::string(item).trim().to_string();
                if raw_t.is_empty() {
                    continue;
                }
                let normalized = match probe_mode.as_str() {
                    "ping" => validate_ping_target(&raw_t)?,
                    "tcp" => parse_tcp_target(&raw_t, probe_port)?.canonical,
                    "http" => validate_http_url(&raw_t)?,
                    "link" => raw_t,
                    _ => unreachable!(),
                };
                if !probe_targets.contains(&normalized) {
                    probe_targets.push(normalized);
                }
            }
        }
        _ => return Err(invalid("probe_targets must be a list")),
    }
    if probe_mode != "link" && probe_targets.is_empty() {
        return Err(invalid(&format!("probe_targets must contain at least one target for {probe_mode} mode")));
    }

    let interval_seconds = {
        let v = parse_int_range(g(raw, "interval_seconds"), 0, MAX_PROBE_INTERVAL_SECONDS, 0, "interval_seconds")?;
        if v > 0 && v < MIN_PROBE_INTERVAL_SECONDS {
            return Err(invalid(&format!(
                "interval_seconds must be 0 (inherit) or {MIN_PROBE_INTERVAL_SECONDS}..{MAX_PROBE_INTERVAL_SECONDS}"
            )));
        }
        v
    };
    let timeout_ms = {
        let v = parse_int_range(g(raw, "timeout_ms"), 0, MAX_PROBE_TIMEOUT_MS, 0, "timeout_ms")?;
        if v > 0 && v < MIN_PROBE_TIMEOUT_MS {
            return Err(invalid(&format!(
                "timeout_ms must be 0 (inherit) or {MIN_PROBE_TIMEOUT_MS}..{MAX_PROBE_TIMEOUT_MS}"
            )));
        }
        v
    };
    let rise = parse_int_range(g(raw, "rise"), 0, MAX_PROBE_THRESHOLD, 0, "rise")?;
    let fall = parse_int_range(g(raw, "fall"), 0, MAX_PROBE_THRESHOLD, 0, "fall")?;
    let remark = normalize_short_text(g(raw, "remark"), 128, "remark")?;

    Ok(json!({
        "name": name,
        "enabled": enabled,
        "interface": interface,
        "wan_id": wan_id,
        "source_ip": source_ip,
        "slot": slot,
        "weight": weight,
        "tier": tier,
        "ipv6_mode": ipv6_mode,
        "ipv6_lan_prefix": ipv6_lan_prefix,
        "ipv6_prefix": ipv6_prefix,
        "probe_mode": probe_mode,
        "probe_targets": probe_targets,
        "probe_port": probe_port,
        "expected_status": expected_status,
        "resolver_ip": resolver_ip,
        "interval_seconds": interval_seconds,
        "timeout_ms": timeout_ms,
        "rise": rise,
        "fall": fall,
        "remark": remark,
    }))
}

pub fn normalize_rule(key: &str, raw: &Value, known_wans: &BTreeSet<String>) -> Result<Value> {
    if !valid_key(key) {
        return Err(invalid("Rule key must be 1..32 lowercase letters, digits, '-' or '_'"));
    }
    let Value::Object(map) = raw else {
        return Err(invalid("Policy routing rule must be an object"));
    };
    const ALLOWED: &[&str] = &[
        "name",
        "enabled",
        "priority",
        "match_type",
        "match_value",
        "action",
        "target_wan",
        "fallback",
        "pool_wans",
        "remark",
    ];
    for k in map.keys() {
        if !ALLOWED.contains(&k.as_str()) {
            return Err(invalid(&format!("Unknown rule field: {k}")));
        }
    }

    let name = {
        let s = normalize_short_text(g(raw, "name"), 64, "Rule name")?;
        if s.is_empty() { key.to_string() } else { s }
    };
    let enabled = !js::is_false(g(raw, "enabled"));
    let priority = parse_int_range(
        g(raw, "priority"),
        MIN_RULE_PRIORITY,
        MAX_RULE_PRIORITY,
        DEFAULT_RULE_PRIORITY,
        "priority",
    )?;

    let match_type = js::string(js::or(g(raw, "match_type"), &json!(""))).trim().to_lowercase();
    let match_value = match match_type.as_str() {
        "dest_cidr" | "source_cidr" => parse_ip_cidr(&js::string(js::or(g(raw, "match_value"), &json!(""))))?.text().to_string(),
        "mac" => normalize_mac(g(raw, "match_value"))?,
        "interface" => normalize_iface(g(raw, "match_value"), false)?,
        _ => return Err(invalid("match_type must be dest_cidr, mac, source_cidr, or interface")),
    };

    let action = js::string(js::or(g(raw, "action"), &json!("wan"))).trim().to_lowercase();
    let mut target_wan = String::new();
    let mut fallback = "pool".to_string();
    let mut pool_wans: Vec<String> = Vec::new();

    match action.as_str() {
        "wan" => {
            target_wan = normalize_key(g(raw, "target_wan"), "target_wan")?;
            if !known_wans.contains(&target_wan) {
                return Err(fail(
                    "multiwan_unknown_wan",
                    &format!("Rule references unknown WAN member: {target_wan}"),
                ));
            }
            let fb = js::string(js::or(g(raw, "fallback"), &json!("pool"))).trim().to_lowercase();
            fallback = match fb.as_str() {
                "pool" | "direct" | "blackhole" => fb,
                _ => return Err(invalid("fallback must be pool, direct, or blackhole")),
            };
        }
        "pool" => {
            if let Value::Array(items) = g(raw, "pool_wans") {
                if items.len() > MAX_WANS {
                    return Err(fail("multiwan_limit", &format!("At most {MAX_WANS} pool_wans")));
                }
                for item in items {
                    let w = normalize_key(item, "pool_wans entry")?;
                    if !known_wans.contains(&w) {
                        return Err(fail(
                            "multiwan_unknown_wan",
                            &format!("Pool rule references unknown WAN member: {w}"),
                        ));
                    }
                    if !pool_wans.contains(&w) {
                        pool_wans.push(w);
                    }
                }
            } else if !g(raw, "pool_wans").is_null() {
                return Err(invalid("pool_wans must be a list"));
            }
            let fb = js::string(js::or(g(raw, "fallback"), &json!("direct"))).trim().to_lowercase();
            fallback = match fb.as_str() {
                "pool" | "direct" | "blackhole" => fb,
                _ => return Err(invalid("fallback must be pool, direct, or blackhole")),
            };
        }
        "direct" | "blackhole" => {}
        _ => return Err(invalid("action must be wan, pool, direct, or blackhole")),
    }

    let remark = normalize_short_text(g(raw, "remark"), 128, "remark")?;
    Ok(json!({
        "name": name,
        "enabled": enabled,
        "priority": priority,
        "match_type": match_type,
        "match_value": match_value,
        "action": action,
        "target_wan": target_wan,
        "fallback": fallback,
        "pool_wans": pool_wans,
        "remark": remark,
    }))
}

pub fn egress_id_for_slot(slot: u64) -> u64 {
    EGRESS_BASE + slot
}

pub fn effective_interval(wan: &Value, settings: &Value) -> u64 {
    let w = js::number(g(wan, "interval_seconds")) as u64;
    if w >= MIN_PROBE_INTERVAL_SECONDS {
        w
    } else {
        (js::number(g(settings, "probe_interval_seconds")) as u64).max(MIN_PROBE_INTERVAL_SECONDS)
    }
}

pub fn effective_timeout_ms(wan: &Value, settings: &Value) -> u64 {
    let w = js::number(g(wan, "timeout_ms")) as u64;
    if w >= MIN_PROBE_TIMEOUT_MS {
        w
    } else {
        (js::number(g(settings, "probe_timeout_ms")) as u64).max(MIN_PROBE_TIMEOUT_MS)
    }
}

pub fn effective_rise(wan: &Value, settings: &Value) -> u64 {
    let w = js::number(g(wan, "rise")) as u64;
    if w >= MIN_PROBE_THRESHOLD {
        w
    } else {
        (js::number(g(settings, "probe_rise")) as u64).max(MIN_PROBE_THRESHOLD)
    }
}

pub fn effective_fall(wan: &Value, settings: &Value) -> u64 {
    let w = js::number(g(wan, "fall")) as u64;
    if w >= MIN_PROBE_THRESHOLD {
        w
    } else {
        (js::number(g(settings, "probe_fall")) as u64).max(MIN_PROBE_THRESHOLD)
    }
}
