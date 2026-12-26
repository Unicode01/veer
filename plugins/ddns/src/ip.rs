//! IPv4 / IPv6 address discovery from WAN Core status records, Linux network
//! interfaces (`net.link.get` / `net.link.list`) and optional HTTP echo URLs.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use veer_plugin::js::{self, get as g};
use veer_plugin::{json, Host, Value};

use crate::config::{Profile, SourceMode};
use crate::{message, request_timeout};

pub const DEFAULT_IP_CHECK_V4: &str = "https://api.ipify.org";
pub const DEFAULT_IP_CHECK_V6: &str = "https://api6.ipify.org";
const IP_CHECK_TIMEOUT_MS: u64 = 5000;
const IP_CHECK_MAX_BYTES: u64 = 4096;

/// What the check services said, by interface and URL. The profiles usually
/// share both.
pub type Answers = BTreeMap<(String, String), Result<IpAddr, String>>;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DetectedAddresses {
    pub ipv4: Option<Ipv4Addr>,
    pub ipv6: Option<Ipv6Addr>,
    /// Egress interface to pass to `net.http.request`.
    pub egress_interface: String,
    /// Interfaces whose net.addr/net.link events should trigger a refresh.
    pub watched_interfaces: Vec<String>,
    pub warnings: Vec<String>,
    /// A check service was not asked, or had to answer in less than its usual
    /// time, because the handler's time was nearly over.
    pub out_of_time: bool,
}

impl DetectedAddresses {
    /// The IPv4 and the IPv6 address, empty where there is none.
    pub fn texts(&self) -> (String, String) {
        (self.ipv4.map(|ip| ip.to_string()).unwrap_or_default(), self.ipv6.map(|ip| ip.to_string()).unwrap_or_default())
    }

    pub fn is_empty(&self) -> bool {
        self.ipv4.is_none() && self.ipv6.is_none()
    }

    /// Why there is no address, or else `fallback`.
    pub fn problem(&self, fallback: &str) -> String {
        if self.warnings.is_empty() { fallback.to_string() } else { message::cut(&self.warnings.join("; "), message::MAX_BYTES) }
    }

    /// What a job needs of them.
    pub fn to_json(&self) -> Value {
        let (ipv4, ipv6) = self.texts();
        json!({"ipv4": ipv4, "ipv6": ipv6, "egress_interface": self.egress_interface})
    }

    pub fn from_json(value: &Value) -> Self {
        DetectedAddresses {
            ipv4: js::text(g(value, "ipv4")).parse().ok(),
            ipv6: js::text(g(value, "ipv6")).parse().ok(),
            egress_interface: js::text(g(value, "egress_interface")),
            ..DetectedAddresses::default()
        }
    }
}

/// Returns true if an IPv4 address is globally routable (excludes loopback,
/// RFC 1918 private, CGNAT 100.64/10, link-local 169.254/16, multicast, etc.).
pub fn is_global_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    if ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_multicast()
        || ip.is_documentation()
    {
        return false;
    }
    // CGNAT 100.64.0.0/10, benchmarking 198.18.0.0/15, reserved 240.0.0.0/4
    if (a == 100 && (64..=127).contains(&b)) || (a == 198 && (18..=19).contains(&b)) || a >= 240 || a == 0 {
        return false;
    }
    // 192.0.0.0/24: this end of a DS-Lite tunnel or of 464XLAT
    (a, b, c) != (192, 0, 0)
}

/// Returns true if an IPv6 address is a usable global unicast address (2000::/3),
/// excluding documentation (2001:db8::/32).
pub fn is_global_v6(ip: Ipv6Addr) -> bool {
    let segs = ip.segments();
    if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() {
        return false;
    }
    // Unique local fc00::/7, link-local fe80::/10
    if (segs[0] & 0xfe00) == 0xfc00 || (segs[0] & 0xffc0) == 0xfe80 {
        return false;
    }
    // Documentation 2001:db8::/32
    if segs[0] == 0x2001 && segs[1] == 0x0db8 {
        return false;
    }
    // Global unicast 2000::/3
    (segs[0] & 0xe000) == 0x2000
}

pub fn is_usable_v4(ip: Ipv4Addr, allow_private: bool) -> bool {
    if ip.is_unspecified() || ip.is_loopback() || ip.is_link_local() || ip.is_broadcast() || ip.is_multicast() {
        return false;
    }
    allow_private || is_global_v4(ip)
}

pub fn is_usable_v6(ip: Ipv6Addr, allow_private: bool) -> bool {
    if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() {
        return false;
    }
    let segs = ip.segments();
    // Always skip link-local fe80::/10
    if (segs[0] & 0xffc0) == 0xfe80 {
        return false;
    }
    if allow_private {
        // Allow ULA (fc00::/7) and global unicast (2000::/3)
        (segs[0] & 0xfe00) == 0xfc00 || (segs[0] & 0xe000) == 0x2000
    } else {
        is_global_v6(ip)
    }
}

pub fn parse_ip_candidate(raw: &str) -> Option<IpAddr> {
    let cleaned = raw.trim().split('/').next().unwrap_or("").trim();
    cleaned.parse::<IpAddr>().ok()
}

pub fn extract_addrs_from_link(link: &Value, allow_private: bool) -> (Option<Ipv4Addr>, Option<Ipv6Addr>) {
    let mut v4: Option<Ipv4Addr> = None;
    let mut v6: Option<Ipv6Addr> = None;
    for entry in js::array(g(link, "addresses")) {
        let Some(ip) = parse_ip_candidate(&js::text(&entry)) else {
            continue;
        };
        match ip {
            IpAddr::V4(addr) if v4.is_none() && is_usable_v4(addr, allow_private) => v4 = Some(addr),
            IpAddr::V6(addr) if v6.is_none() && is_usable_v6(addr, allow_private) => v6 = Some(addr),
            _ => {}
        }
    }
    (v4, v6)
}

/// Discovers IPv4/IPv6 addresses and the HTTP egress interface for `profile`.
pub fn detect_addresses(host: &Host, profile: &Profile, answers: &mut Answers) -> DetectedAddresses {
    let mut out = DetectedAddresses::default();
    match profile.source_mode {
        SourceMode::Wan => detect_from_wan(host, profile, &mut out),
        SourceMode::Interface => detect_from_interface(host, profile, &mut out),
        SourceMode::Http => return check_over_http(host, profile, http_egress(host, profile), answers),
    }
    if !profile.ip_version.wants_v4() {
        out.ipv4 = None;
    }
    if !profile.ip_version.wants_v6() {
        out.ipv6 = None;
    }
    if out.egress_interface.is_empty() && !profile.interface.is_empty() {
        out.egress_interface = profile.interface.clone();
    }
    if out.egress_interface.is_empty() {
        if let Some(fallback) = pick_default_egress_interface(host) {
            out.egress_interface = fallback;
        }
    }
    out
}

fn detect_from_wan(host: &Host, profile: &Profile, out: &mut DetectedAddresses) {
    let record = host
        .call("plugins.resources.get", json!(["wan_core", "status", &profile.wan_id]))
        .ok()
        .filter(js::is_object);

    if let Some(rec) = record {
        let data = g(&rec, "data");
        let local_iface = js::text(g(data, "local_interface"));
        let wan_iface = js::text(g(data, "wan_interface"));
        if !local_iface.is_empty() {
            out.watched_interfaces.push(local_iface.clone());
        }
        if !wan_iface.is_empty() && wan_iface != local_iface {
            out.watched_interfaces.push(wan_iface.clone());
        }
        if !profile.interface.is_empty() {
            out.egress_interface = profile.interface.clone();
        } else if !local_iface.is_empty() {
            out.egress_interface = local_iface.clone();
        } else if !wan_iface.is_empty() {
            out.egress_interface = wan_iface.clone();
        }

        if js::is_false(g(data, "usable")) {
            out.warnings.push(format!("wan_core status '{}' is currently not usable", profile.wan_id));
        }

        if let Some(IpAddr::V4(v4)) = parse_ip_candidate(&js::text(g(data, "ipv4"))) {
            if is_usable_v4(v4, profile.allow_private) {
                out.ipv4 = Some(v4);
            }
        }
        if let Some(IpAddr::V6(v6)) = parse_ip_candidate(&js::text(g(data, "ipv6"))) {
            if is_usable_v6(v6, profile.allow_private) {
                out.ipv6 = Some(v6);
            }
        }
        if out.ipv6.is_none() {
            for candidate in js::array(g(data, "ipv6_addresses")) {
                if let Some(IpAddr::V6(v6)) = parse_ip_candidate(&js::text(&candidate)) {
                    if is_usable_v6(v6, profile.allow_private) {
                        out.ipv6 = Some(v6);
                        break;
                    }
                }
            }
        }

        // Fall back to reading addresses from the WAN link directly if status omitted one family.
        for iface in [&local_iface, &wan_iface] {
            if iface.is_empty() {
                continue;
            }
            if (!profile.ip_version.wants_v4() || out.ipv4.is_some()) && (!profile.ip_version.wants_v6() || out.ipv6.is_some()) {
                break;
            }
            if let Ok(link) = host.call("net.link.get", json!([iface])) {
                if js::is_object(&link) {
                    let (v4, v6) = extract_addrs_from_link(&link, profile.allow_private);
                    if out.ipv4.is_none() {
                        out.ipv4 = v4;
                    }
                    if out.ipv6.is_none() {
                        out.ipv6 = v6;
                    }
                }
            }
        }
    } else if !profile.interface.is_empty() {
        out.warnings.push(format!("wan_core status '{}' not found, falling back to interface '{}'", profile.wan_id, profile.interface));
        detect_from_interface(host, profile, out);
    } else {
        out.warnings.push(format!("wan_core status '{}' not found", profile.wan_id));
    }
}

fn detect_from_interface(host: &Host, profile: &Profile, out: &mut DetectedAddresses) {
    if profile.interface.is_empty() {
        out.warnings.push("no interface configured".to_string());
        return;
    }
    out.egress_interface = profile.interface.clone();
    if !out.watched_interfaces.contains(&profile.interface) {
        out.watched_interfaces.push(profile.interface.clone());
    }
    match host.call("net.link.get", json!([&profile.interface])) {
        Ok(link) if js::is_object(&link) => {
            let (v4, v6) = extract_addrs_from_link(&link, profile.allow_private);
            out.ipv4 = v4;
            out.ipv6 = v6;
        }
        Ok(_) => out.warnings.push(format!("interface '{}' was not found", profile.interface)),
        Err(err) => out.warnings.push(format!("read interface '{}': {err}", profile.interface)),
    }
}

/// The interface an HTTP check goes out of, empty when there is none.
pub fn http_egress(host: &Host, profile: &Profile) -> String {
    if !profile.interface.is_empty() {
        return profile.interface.clone();
    }
    resolve_wan_interface(host, &profile.wan_id).or_else(|| pick_default_egress_interface(host)).unwrap_or_default()
}

/// Asks the check service of each wanted address family over `iface`.
pub fn check_over_http(host: &Host, profile: &Profile, iface: String, answers: &mut Answers) -> DetectedAddresses {
    let mut out = DetectedAddresses { egress_interface: iface, ..DetectedAddresses::default() };
    if out.egress_interface.is_empty() {
        out.warnings.push("no egress interface available for HTTP IP check".to_string());
        return out;
    }
    out.watched_interfaces.push(out.egress_interface.clone());

    if profile.ip_version.wants_v4() {
        let url = if profile.ip_check_url_v4.is_empty() { DEFAULT_IP_CHECK_V4 } else { &profile.ip_check_url_v4 };
        match ask_check_service(host, url, answers, &mut out) {
            Ok(IpAddr::V4(v4)) if is_usable_v4(v4, profile.allow_private) => out.ipv4 = Some(v4),
            Ok(other) => out.warnings.push(format!("IPv4 check returned non-usable address '{other}'")),
            Err(err) => out.warnings.push(format!("IPv4 check failed: {err}")),
        }
    }
    if profile.ip_version.wants_v6() {
        let url = if profile.ip_check_url_v6.is_empty() { DEFAULT_IP_CHECK_V6 } else { &profile.ip_check_url_v6 };
        match ask_check_service(host, url, answers, &mut out) {
            Ok(IpAddr::V6(v6)) if is_usable_v6(v6, profile.allow_private) => out.ipv6 = Some(v6),
            Ok(other) => out.warnings.push(format!("IPv6 check returned non-usable address '{other}'")),
            Err(err) => out.warnings.push(format!("IPv6 check failed: {err}")),
        }
    }
    out
}

fn ask_check_service(host: &Host, url: &str, answers: &mut Answers, out: &mut DetectedAddresses) -> Result<IpAddr, String> {
    let asked = (out.egress_interface.clone(), url.to_string());
    if let Some(answer) = answers.get(&asked) {
        return answer.clone();
    }
    let timeout = request_timeout(host, IP_CHECK_TIMEOUT_MS).map_err(|err| {
        out.out_of_time = true;
        err.to_string()
    })?;
    let answer = fetch_ip_from_url(host, &out.egress_interface, url, timeout);
    if answer.is_err() && timeout < IP_CHECK_TIMEOUT_MS {
        out.out_of_time = true;
    } else {
        answers.insert(asked, answer.clone());
    }
    answer
}

fn fetch_ip_from_url(host: &Host, iface: &str, url: &str, timeout: u64) -> Result<IpAddr, String> {
    let resp = host
        .call(
            "net.http.request",
            json!([{
                "interface": iface,
                "url": url,
                "method": "GET",
                "timeout_ms": timeout,
                "max_response_bytes": IP_CHECK_MAX_BYTES,
                "follow_redirects": true,
                "max_redirects": 2
            }]),
        )
        .map_err(|err| message::shorten_urls(&err.to_string()))?;
    let status = g(&resp, "status_code").as_i64().unwrap_or(0);
    if !(200..300).contains(&status) {
        return Err(format!("HTTP {status}"));
    }
    let body = js::text(g(&resp, "body_text"));
    extract_ip_from_text(&body).ok_or_else(|| "response did not contain a valid IP address".to_string())
}

/// Extracts an IPv4 or IPv6 literal from plain-text or simple JSON responses
/// such as `203.0.113.10\n` or `{"ip":"203.0.113.10"}`.
pub fn extract_ip_from_text(body: &str) -> Option<IpAddr> {
    let trimmed = body.trim();
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Some(ip);
    }
    if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
        for field in ["ip", "address", "origin", "ipv4", "ipv6"] {
            if let Some(ip) = parse_ip_candidate(&js::text(g(&val, field))) {
                return Some(ip);
            }
        }
    }
    for token in trimmed.split(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ',' | '{' | '}' | '=')) {
        if let Ok(ip) = token.parse::<IpAddr>() {
            return Some(ip);
        }
    }
    None
}

pub fn resolve_wan_interface(host: &Host, wan_id: &str) -> Option<String> {
    let rec = host.call("plugins.resources.get", json!(["wan_core", "status", wan_id])).ok()?;
    let data = g(&rec, "data");
    let local = js::text(g(data, "local_interface"));
    if !local.is_empty() {
        return Some(local);
    }
    let wan = js::text(g(data, "wan_interface"));
    if !wan.is_empty() {
        return Some(wan);
    }
    None
}

pub fn pick_default_egress_interface(host: &Host) -> Option<String> {
    if let Ok(list) = host.call("plugins.resources.list", json!(["wan_core", "status", {"limit": 16}])) {
        for rec in js::array(&list) {
            let data = g(&rec, "data");
            if js::is_true(g(data, "usable")) {
                let local = js::text(g(data, "local_interface"));
                if !local.is_empty() {
                    return Some(local);
                }
                let wan = js::text(g(data, "wan_interface"));
                if !wan.is_empty() {
                    return Some(wan);
                }
            }
        }
    }
    let links = js::array(&host.call("net.link.list", json!([])).ok()?);
    let links: Vec<&Value> = links.iter().filter(|link| !matches!(js::text(g(link, "name")).as_str(), "" | "lo")).collect();
    let has_address = |link: &Value, allow_private: bool| {
        let (v4, v6) = extract_addrs_from_link(link, allow_private);
        v4.is_some() || v6.is_some()
    };
    // A line whose cable is out keeps its address, and may not be all there is.
    let public = || links.iter().filter(|link| has_address(link, false));
    let private = || links.iter().filter(|link| js::is_true(g(link, "up")) && has_address(link, true));
    let link = public().find(|link| link_usable(link)).or_else(|| public().next());
    let link = link.or_else(|| private().find(|link| link_usable(link))).or_else(|| private().next())?;
    Some(js::text(g(link, "name")))
}

/// Whether an interface can carry traffic: switched on and with a carrier. A
/// pulled cable leaves `up` as it is and shows in `oper_state` only.
fn link_usable(link: &Value) -> bool {
    js::is_true(g(link, "up")) && !matches!(js::text(g(link, "oper_state")).as_str(), "down" | "lower-layer-down" | "not-present")
}
