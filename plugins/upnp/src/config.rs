//! Configuration, IPv4 CIDR / port range whitelists, and lease mapping model
//! for the UPnP IGD plugin.

use std::fmt;
use std::net::Ipv4Addr;

use veer_plugin::js::{self, get as g};
use veer_plugin::netconf::iface_name;
use veer_plugin::{bail, json, Result, Value};

pub const DEFAULT_HTTP_PORT: u16 = 49152;
pub const DEFAULT_MAX_MAPPINGS: usize = 64;
pub const MAX_MAPPINGS_LIMIT: usize = 256;
pub const DEFAULT_LEASE_SECONDS: u32 = 3600;
pub const DEFAULT_MAX_LEASE_SECONDS: u32 = 86_400;
pub const MIN_LEASE_SECONDS: u32 = 60;
pub const MAX_LEASE_LIMIT: u32 = 604_800;
pub const DEFAULT_NOTIFY_INTERVAL: u32 = 900;
pub const MAX_DESCRIPTION_LEN: usize = 128;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Protocol {
    Tcp,
    Udp,
}

impl Protocol {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_uppercase().as_str() {
            "TCP" => Some(Protocol::Tcp),
            "UDP" => Some(Protocol::Udp),
            _ => None,
        }
    }

    pub fn upper(self) -> &'static str {
        match self {
            Protocol::Tcp => "TCP",
            Protocol::Udp => "UDP",
        }
    }

    pub fn lower(self) -> &'static str {
        match self {
            Protocol::Tcp => "tcp",
            Protocol::Udp => "udp",
        }
    }
}

impl fmt::Display for Protocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.upper())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PortRange {
    pub start: u16,
    pub end: u16,
}

impl PortRange {
    pub fn parse(raw: &str) -> Result<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            bail!("port range cannot be empty");
        }
        let (start, end) = if let Some((a, b)) = trimmed.split_once('-') {
            let s: u16 = a.trim().parse().map_err(|_| veer_plugin::Error::msg(format!("invalid port '{a}'")))?;
            let e: u16 = b.trim().parse().map_err(|_| veer_plugin::Error::msg(format!("invalid port '{b}'")))?;
            (s, e)
        } else {
            let p: u16 = trimmed.parse().map_err(|_| veer_plugin::Error::msg(format!("invalid port '{trimmed}'")))?;
            (p, p)
        };
        if start == 0 || end == 0 || start > end {
            bail!("port range '{trimmed}' must be within 1..=65535 with start <= end");
        }
        Ok(PortRange { start, end })
    }

    pub fn contains(self, port: u16) -> bool {
        port >= self.start && port <= self.end
    }
}

impl fmt::Display for PortRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.start == self.end {
            write!(f, "{}", self.start)
        } else {
            write!(f, "{}-{}", self.start, self.end)
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ipv4Cidr {
    pub network: u32,
    pub mask: u32,
    pub prefix: u8,
}

impl Ipv4Cidr {
    pub fn parse(raw: &str) -> Result<Self> {
        let trimmed = raw.trim();
        let (ip_str, prefix_str) = match trimmed.split_once('/') {
            Some((a, b)) => (a.trim(), Some(b.trim())),
            None => (trimmed, None),
        };
        let ip: Ipv4Addr = ip_str
            .parse()
            .map_err(|_| veer_plugin::Error::msg(format!("invalid IPv4 address or CIDR '{trimmed}'")))?;
        let prefix: u8 = match prefix_str {
            Some(p) => p.parse().map_err(|_| veer_plugin::Error::msg(format!("invalid CIDR prefix '/{p}'")))?,
            None => 32,
        };
        if prefix > 32 {
            bail!("IPv4 CIDR prefix /{prefix} exceeds 32");
        }
        let mask = if prefix == 0 { 0u32 } else { !0u32 << (32 - prefix) };
        let network = u32::from(ip) & mask;
        Ok(Ipv4Cidr { network, mask, prefix })
    }

    pub fn from_ip_prefix(ip: Ipv4Addr, prefix: u8) -> Self {
        let p = prefix.min(32);
        let mask = if p == 0 { 0u32 } else { !0u32 << (32 - p) };
        Ipv4Cidr { network: u32::from(ip) & mask, mask, prefix: p }
    }

    pub fn contains(self, ip: Ipv4Addr) -> bool {
        (u32::from(ip) & self.mask) == self.network
    }
}

impl fmt::Display for Ipv4Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", Ipv4Addr::from(self.network), self.prefix)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Settings {
    pub enabled: bool,
    pub wan_id: String,
    pub wan_interface: String,
    pub lan_interfaces: Vec<String>,
    pub http_port: u16,
    pub friendly_name: String,
    pub secure_mode: bool,
    pub soap_read_only: bool,
    pub allowed_client_cidrs: Vec<Ipv4Cidr>,
    pub allowed_external_ports: Vec<PortRange>,
    pub allowed_internal_ports: Vec<PortRange>,
    pub max_mappings: usize,
    pub default_lease_seconds: u32,
    pub max_lease_seconds: u32,
    pub allow_permanent_lease: bool,
    pub notify_interval_seconds: u32,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            enabled: false,
            wan_id: "default".to_string(),
            wan_interface: String::new(),
            lan_interfaces: Vec::new(),
            http_port: DEFAULT_HTTP_PORT,
            friendly_name: "Veer Router".to_string(),
            secure_mode: true,
            soap_read_only: false,
            allowed_client_cidrs: Vec::new(),
            allowed_external_ports: vec![PortRange { start: 1024, end: 65535 }],
            allowed_internal_ports: vec![PortRange { start: 1024, end: 65535 }],
            max_mappings: DEFAULT_MAX_MAPPINGS,
            default_lease_seconds: DEFAULT_LEASE_SECONDS,
            max_lease_seconds: DEFAULT_MAX_LEASE_SECONDS,
            allow_permanent_lease: false,
            notify_interval_seconds: DEFAULT_NOTIFY_INTERVAL,
        }
    }
}

impl Settings {
    pub fn from_record(data: &Value) -> Result<Self> {
        if data.is_null() || (data.is_object() && data.as_object().unwrap().is_empty()) {
            return Ok(Settings::default());
        }
        if !data.is_object() {
            bail!("settings record must be an object");
        }
        let mut s = Settings { enabled: js::bool_value(g(data, "enabled"), false), ..Settings::default() };

        let wan_id = js::text(g(data, "wan_id"));
        if !wan_id.is_empty() {
            s.wan_id = js::token_str(&wan_id);
        }
        let wan_iface = js::text(g(data, "wan_interface"));
        if !wan_iface.is_empty() {
            s.wan_interface = iface_name(&wan_iface, "wan_interface")?;
        }

        let raw_lans = js::array(g(data, "lan_interfaces"));
        if raw_lans.len() > 16 {
            bail!("lan_interfaces exceeds maximum of 16 entries");
        }
        for item in raw_lans {
            let name = iface_name(&js::text(&item), "lan_interfaces")?;
            if !s.lan_interfaces.contains(&name) {
                s.lan_interfaces.push(name);
            }
        }

        if !g(data, "http_port").is_null() {
            let Some(p) = g(data, "http_port").as_i64() else {
                bail!("http_port must be an integer");
            };
            if !(1024..=65535).contains(&p) {
                bail!("http_port must be between 1024 and 65535");
            }
            s.http_port = p as u16;
        }

        let friendly = js::text(g(data, "friendly_name"));
        if !friendly.is_empty() {
            if friendly.len() > 64 || friendly.chars().any(char::is_control) {
                bail!("friendly_name must be 1..64 printable characters");
            }
            s.friendly_name = friendly;
        }

        s.secure_mode = js::bool_value(g(data, "secure_mode"), true);
        s.soap_read_only = js::bool_value(g(data, "soap_read_only"), false);

        let raw_cidrs = js::array(g(data, "allowed_client_cidrs"));
        if raw_cidrs.len() > 32 {
            bail!("allowed_client_cidrs exceeds 32 entries");
        }
        for item in raw_cidrs {
            let txt = js::text(&item);
            if !txt.is_empty() {
                s.allowed_client_cidrs.push(Ipv4Cidr::parse(&txt)?);
            }
        }

        if !g(data, "allowed_external_ports").is_null() {
            let parsed = parse_port_ranges(g(data, "allowed_external_ports"), "allowed_external_ports")?;
            if parsed.is_empty() {
                bail!("allowed_external_ports must contain at least one port range");
            }
            s.allowed_external_ports = parsed;
        }
        if !g(data, "allowed_internal_ports").is_null() {
            let parsed = parse_port_ranges(g(data, "allowed_internal_ports"), "allowed_internal_ports")?;
            if parsed.is_empty() {
                bail!("allowed_internal_ports must contain at least one port range");
            }
            s.allowed_internal_ports = parsed;
        }

        if !g(data, "max_mappings").is_null() {
            let Some(m) = g(data, "max_mappings").as_i64() else {
                bail!("max_mappings must be an integer");
            };
            if !(1..=MAX_MAPPINGS_LIMIT as i64).contains(&m) {
                bail!("max_mappings must be between 1 and {MAX_MAPPINGS_LIMIT}");
            }
            s.max_mappings = m as usize;
        }

        if !g(data, "default_lease_seconds").is_null() {
            let Some(d) = g(data, "default_lease_seconds").as_i64() else {
                bail!("default_lease_seconds must be an integer");
            };
            if !(MIN_LEASE_SECONDS as i64..=MAX_LEASE_LIMIT as i64).contains(&d) {
                bail!("default_lease_seconds must be between {MIN_LEASE_SECONDS} and {MAX_LEASE_LIMIT}");
            }
            s.default_lease_seconds = d as u32;
        }

        if !g(data, "max_lease_seconds").is_null() {
            let Some(m) = g(data, "max_lease_seconds").as_i64() else {
                bail!("max_lease_seconds must be an integer");
            };
            if !(MIN_LEASE_SECONDS as i64..=MAX_LEASE_LIMIT as i64).contains(&m) {
                bail!("max_lease_seconds must be between {MIN_LEASE_SECONDS} and {MAX_LEASE_LIMIT}");
            }
            s.max_lease_seconds = m as u32;
        }
        if s.default_lease_seconds > s.max_lease_seconds {
            bail!("default_lease_seconds ({}) cannot exceed max_lease_seconds ({})", s.default_lease_seconds, s.max_lease_seconds);
        }

        s.allow_permanent_lease = js::bool_value(g(data, "allow_permanent_lease"), false);

        if !g(data, "notify_interval_seconds").is_null() {
            let Some(n) = g(data, "notify_interval_seconds").as_i64() else {
                bail!("notify_interval_seconds must be an integer");
            };
            if !(60..=3600).contains(&n) {
                bail!("notify_interval_seconds must be between 60 and 3600");
            }
            s.notify_interval_seconds = n as u32;
        }

        Ok(s)
    }

    pub fn allows_external_port(&self, port: u16) -> bool {
        self.allowed_external_ports.iter().any(|r| r.contains(port))
    }

    pub fn allows_internal_port(&self, port: u16) -> bool {
        self.allowed_internal_ports.iter().any(|r| r.contains(port))
    }

    /// Checks whether `client` is permitted by `allowed_client_cidrs`, or when
    /// none are configured, falls back to the bound LAN interface subnets.
    /// Loopback addresses pass only inside a LAN subnet, which only a test
    /// LAN on loopback has.
    pub fn allows_client(&self, client: Ipv4Addr, lan_subnets: &[Ipv4Cidr]) -> bool {
        if client.is_unspecified() || client.is_broadcast() || client.is_multicast() {
            return false;
        }
        if client.is_loopback() && !lan_subnets.iter().any(|c| c.contains(client)) {
            return false;
        }
        if !self.allowed_client_cidrs.is_empty() {
            self.allowed_client_cidrs.iter().any(|c| c.contains(client))
        } else {
            lan_subnets.iter().any(|c| c.contains(client))
        }
    }

    pub fn effective_lease_seconds(&self, requested: u32) -> Option<u32> {
        if requested == 0 {
            if self.allow_permanent_lease {
                None
            } else {
                Some(self.default_lease_seconds)
            }
        } else {
            Some(requested.clamp(MIN_LEASE_SECONDS, self.max_lease_seconds))
        }
    }
}

fn parse_port_ranges(raw: &Value, field: &str) -> Result<Vec<PortRange>> {
    let items = js::array(raw);
    if items.len() > 32 {
        bail!("{field} exceeds 32 ranges");
    }
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let txt = js::text(&item);
        if !txt.is_empty() {
            out.push(PortRange::parse(&txt)?);
        }
    }
    Ok(out)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mapping {
    pub protocol: Protocol,
    pub external_port: u16,
    pub internal_ip: Ipv4Addr,
    pub internal_port: u16,
    pub description: String,
    pub lease_duration: u32,
    pub created_at_ms: u64,
    /// `None` means permanent lease (`lease_duration == 0` when allowed).
    pub expires_at_ms: Option<u64>,
    pub lan_interface: String,
    pub requester_ip: Ipv4Addr,
}

impl Mapping {
    pub fn key(&self) -> String {
        mapping_key(self.protocol, self.external_port)
    }

    pub fn is_expired(&self, now_ms: u64) -> bool {
        self.expires_at_ms.is_some_and(|exp| now_ms >= exp)
    }

    pub fn remaining_seconds(&self, now_ms: u64) -> u32 {
        match self.expires_at_ms {
            None => 0,
            Some(exp) => exp.saturating_sub(now_ms).div_ceil(1000).min(u32::MAX as u64) as u32,
        }
    }

    /// What the page is shown.
    pub fn to_json(&self, now_ms: u64) -> Value {
        let mut shown = self.to_record();
        shown["remaining_seconds"] = json!(self.remaining_seconds(now_ms));
        shown
    }

    /// What is stored: nothing in it changes until the mapping does.
    pub fn to_record(&self) -> Value {
        json!({
            "key": self.key(),
            "protocol": self.protocol.upper(),
            "external_port": self.external_port,
            "internal_ip": self.internal_ip.to_string(),
            "internal_port": self.internal_port,
            "description": self.description,
            "lease_duration": self.lease_duration,
            "created_at_ms": self.created_at_ms,
            "expires_at_ms": self.expires_at_ms.unwrap_or(0),
            "permanent": self.expires_at_ms.is_none(),
            "lan_interface": self.lan_interface,
            "requester_ip": self.requester_ip.to_string(),
        })
    }

    pub fn from_record(record: &Value) -> Option<Self> {
        let data = g(record, "data");
        if !data.is_object() {
            return None;
        }
        let protocol = Protocol::parse(&js::text(g(data, "protocol")))?;
        let external_port = u16::try_from(g(data, "external_port").as_u64()?).ok()?;
        let internal_port = u16::try_from(g(data, "internal_port").as_u64()?).ok()?;
        if external_port == 0 || internal_port == 0 {
            return None;
        }
        let internal_ip: Ipv4Addr = js::text(g(data, "internal_ip")).parse().ok()?;
        let requester_ip: Ipv4Addr = js::text(g(data, "requester_ip")).parse().unwrap_or(internal_ip);
        let lease_duration = g(data, "lease_duration").as_u64().unwrap_or(0).min(u32::MAX as u64) as u32;
        let created_at_ms = g(data, "created_at_ms").as_u64().unwrap_or(0);
        let permanent = js::is_true(g(data, "permanent"));
        let expires_raw = g(data, "expires_at_ms").as_u64().unwrap_or(0);
        let expires_at_ms = if permanent || expires_raw == 0 { None } else { Some(expires_raw) };
        let description = sanitize_description(&js::text(g(data, "description")));
        let lan_interface = js::text(g(data, "lan_interface"));
        Some(Mapping {
            protocol,
            external_port,
            internal_ip,
            internal_port,
            description,
            lease_duration,
            created_at_ms,
            expires_at_ms,
            lan_interface,
            requester_ip,
        })
    }
}

pub fn mapping_key(protocol: Protocol, external_port: u16) -> String {
    format!("upnp_{}_{}", protocol.lower(), external_port)
}

pub fn sanitize_description(raw: &str) -> String {
    let cleaned: String = raw
        .trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_DESCRIPTION_LEN)
        .collect();
    if cleaned.is_empty() { "UPnP Mapping".to_string() } else { cleaned }
}
