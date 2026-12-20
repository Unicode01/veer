//! The plugin's records turned into what the service runs on.

use std::net::{IpAddr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::sync::Arc;
use std::time::Duration;

use veer_plugin::js::{self, get as g};
use veer_plugin::netconf::iface_name;
use veer_plugin::{bail, Result, Value};

use crate::cache::TtlLimits;
use crate::formats::parse_category;
use crate::hosts::Hosts;
use crate::rules::{domain_entry, Action, Rules};
use crate::wire::BlockResponse;

pub const DEFAULT_PORT: u16 = 53;
pub const MAX_INTERFACES: usize = 16;
pub const MAX_SERVERS: usize = 4;
pub const MAX_GROUPS: usize = 16;
pub const MAX_RULE_SETS: usize = 32;
pub const MAX_DOMAINS: usize = 2000;
pub const MAX_URL: usize = 4096;
/// The key of the upstream group that answers what no rule set forwards.
pub const DEFAULT_GROUP: &str = "default";

/// The `settings` record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Settings {
    pub enabled: bool,
    pub listen_interfaces: Vec<String>,
    pub port: u16,
    pub cache_entries: usize,
    pub ttl: TtlLimits,
    pub local_ttl: u32,
    pub block_response: BlockResponse,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            enabled: false,
            listen_interfaces: Vec::new(),
            port: DEFAULT_PORT,
            cache_entries: 10_000,
            ttl: TtlLimits::default(),
            local_ttl: 60,
            block_response: BlockResponse::Zero,
        }
    }
}

/// An unsigned integer field: its default when absent, an error when it is
/// not a whole number inside `min..=max`.
fn uint(data: &Value, key: &str, fallback: u64, min: u64, max: u64) -> Result<u64> {
    let value = g(data, key);
    if value.is_null() {
        return Ok(fallback);
    }
    match value.as_u64() {
        Some(number) if (min..=max).contains(&number) => Ok(number),
        _ => bail!("{key} must be a whole number from {min} to {max}"),
    }
}

impl Settings {
    pub fn from_record(data: &Value) -> Result<Settings> {
        let defaults = Settings::default();
        let mut listen_interfaces = Vec::new();
        let interfaces = g(data, "listen_interfaces");
        if !interfaces.is_null() && !interfaces.is_array() {
            bail!("listen_interfaces must be a list of interface names");
        }
        for value in js::array(interfaces) {
            let Some(raw) = value.as_str() else {
                bail!("listen_interfaces must contain only interface names");
            };
            let name = iface_name(raw, "listen interface")?;
            if !listen_interfaces.contains(&name) {
                listen_interfaces.push(name);
            }
        }
        if listen_interfaces.len() > MAX_INTERFACES {
            bail!("at most {MAX_INTERFACES} listen interfaces");
        }
        let ttl = TtlLimits {
            min_ttl: uint(data, "min_ttl", defaults.ttl.min_ttl as u64, 0, 3600)? as u32,
            max_ttl: uint(data, "max_ttl", defaults.ttl.max_ttl as u64, 1, 604_800)? as u32,
            negative_max_ttl: uint(data, "negative_max_ttl", defaults.ttl.negative_max_ttl as u64, 0, 86_400)? as u32,
        };
        if ttl.min_ttl > ttl.max_ttl {
            bail!("min_ttl must not be larger than max_ttl");
        }
        let block_response = match js::lower(g(data, "block_response")).as_str() {
            "" | "zero" => BlockResponse::Zero,
            "nxdomain" => BlockResponse::Nxdomain,
            other => bail!("block_response must be zero or nxdomain, not {other:?}"),
        };
        Ok(Settings {
            enabled: js::is_true(g(data, "enabled")),
            listen_interfaces,
            port: uint(data, "port", DEFAULT_PORT as u64, 1, 65_535)? as u16,
            cache_entries: uint(data, "cache_entries", defaults.cache_entries as u64, 0, 200_000)? as usize,
            ttl,
            local_ttl: uint(data, "local_ttl", defaults.local_ttl as u64, 0, 86_400)? as u32,
            block_response,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Strategy {
    /// Ask every server at once; the first answer wins.
    Race,
    /// Ask in order; the next server after a failure or a timeout.
    Order,
}

impl Strategy {
    pub fn as_str(self) -> &'static str {
        match self {
            Strategy::Race => "race",
            Strategy::Order => "order",
        }
    }
}

/// An `upstreams` record: one group of servers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Upstream {
    pub servers: Vec<SocketAddr>,
    pub strategy: Strategy,
    /// How long one server gets before the next is asked (`order`).
    pub timeout: Duration,
    /// The interface every socket to these servers is bound to; empty
    /// leaves the choice to the routing table.
    pub interface: String,
    /// The names of this group belong behind a VPN exit: their addresses go
    /// into vpn_core's steering maps (exits.rs).
    pub through_exit: bool,
}

impl Default for Upstream {
    fn default() -> Self {
        Upstream { servers: Vec::new(), strategy: Strategy::Race, timeout: Duration::from_millis(2000), interface: String::new(), through_exit: false }
    }
}

pub fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v6)),
        IpAddr::V4(v4) => IpAddr::V4(v4),
    }
}

/// A server as people write it: `223.5.5.5`, `223.5.5.5:5353`,
/// `2400:3200::1`, `[2400:3200::1]:53`.
pub fn parse_server(text: &str) -> Result<SocketAddr> {
    let text = text.trim();
    let address = match text.parse::<SocketAddr>() {
        Ok(address) => address,
        Err(_) => match text.parse::<IpAddr>() {
            Ok(ip) => SocketAddr::new(ip, DEFAULT_PORT),
            Err(_) => bail!("{text:?} is not an IP address or address:port"),
        },
    };
    let ip = canonical_ip(address.ip());
    let link_local = matches!(ip, IpAddr::V6(v6) if is_link_local(&v6));
    let broadcast = matches!(ip, IpAddr::V4(v4) if v4.is_broadcast());
    if address.port() == 0 || ip.is_unspecified() || ip.is_multicast() || link_local || broadcast {
        bail!("{text} cannot be used as a DNS server");
    }
    Ok(address)
}

fn is_link_local(address: &Ipv6Addr) -> bool {
    address.segments()[0] & 0xffc0 == 0xfe80
}

impl Upstream {
    pub fn from_record(data: &Value) -> Result<Upstream> {
        let listed = g(data, "servers");
        if !listed.is_null() && !listed.is_array() {
            bail!("servers must be a list");
        }
        let mut servers = Vec::new();
        for value in js::array(listed) {
            let server = parse_server(&js::text(&value))?;
            if !servers.contains(&server) {
                servers.push(server);
            }
        }
        if servers.len() > MAX_SERVERS {
            bail!("at most {MAX_SERVERS} servers in one group");
        }
        let strategy = match js::lower(g(data, "strategy")).as_str() {
            "" | "race" => Strategy::Race,
            "order" => Strategy::Order,
            other => bail!("strategy must be race or order, not {other:?}"),
        };
        let interface = match js::text(g(data, "interface")).trim() {
            "" => String::new(),
            name => iface_name(name, "upstream interface")?,
        };
        let through_exit = match g(data, "through_exit") {
            Value::Null => false,
            Value::Bool(value) => *value,
            other => bail!("through_exit must be true or false, not {other}"),
        };
        Ok(Upstream { servers, strategy, timeout: Duration::from_millis(uint(data, "timeout_ms", 2000, 200, 5000)?), interface, through_exit })
    }
}

/// An upstream group under its record key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Group {
    pub key: String,
    pub upstream: Upstream,
}

/// The groups from the `upstreams` records: `default` first (empty when it
/// has no record), then the others in key order. A disabled record other
/// than `default` is left out.
pub fn groups_from_records(records: &[Value]) -> Result<Vec<Group>> {
    let mut groups = vec![Group { key: DEFAULT_GROUP.to_string(), upstream: Upstream::default() }];
    let mut others: Vec<(String, &Value)> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for record in records.iter().filter(|record| !record.is_null()) {
        let key = js::text(g(record, "key"));
        if key.is_empty() {
            bail!("upstream group key must not be empty");
        }
        if !seen.insert(key.clone()) {
            bail!("duplicate upstream group {key}");
        }
        let data = g(record, "data");
        if key == DEFAULT_GROUP {
            groups[0].upstream = Upstream::from_record(data)?;
        } else if !js::is_false(g(record, "enabled")) && !js::is_false(g(data, "enabled")) {
            others.push((key, data));
        }
    }
    others.sort_by(|a, b| a.0.cmp(&b.0));
    for (key, data) in others {
        let upstream = Upstream::from_record(data).map_err(|err| veer_plugin::Error::msg(format!("upstream group {key}: {err}")))?;
        groups.push(Group { key, upstream });
    }
    if groups.len() > MAX_GROUPS {
        bail!("at most {MAX_GROUPS} upstream groups");
    }
    Ok(groups)
}

/// A `rules` record: one rule set.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleRecord {
    pub key: String,
    pub name: String,
    pub enabled: bool,
    pub action: Action,
    /// The group key of a `forward` rule set.
    pub upstream: String,
    /// The entries of its `domains`, unsorted.
    pub domains: Vec<u64>,
    /// The subscription address; empty without one.
    pub url: String,
    /// An uploaded file (in the area [`lists::AREA`]) read instead of a
    /// subscription; empty without one.
    pub file: String,
    /// The categories to read when either is a geosite.dat.
    pub category: String,
    pub interval_hours: u64,
    /// The interface the list is fetched over; empty picks one.
    pub interface: String,
    /// The proxy it is fetched through.
    pub proxy: Option<Proxy>,
}

/// The proxy of a subscription, in the form `net.http.request` takes it.
#[derive(Clone, PartialEq, Eq)]
pub struct Proxy {
    /// `http://host:port` or `socks5://host:port`.
    pub url: String,
    pub username: String,
    pub password: String,
}

/// The password stays out of logs and panics.
impl std::fmt::Debug for Proxy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.url)
    }
}

impl Proxy {
    fn from_record(data: &Value) -> std::result::Result<Option<Proxy>, String> {
        let url = js::text(g(data, "proxy")).trim().to_string();
        if url.is_empty() {
            return Ok(None);
        }
        let lower = url.to_ascii_lowercase();
        let rest = ["http://", "socks5://", "socks5h://"].iter().find_map(|scheme| lower.strip_prefix(scheme)).map(|rest| rest.strip_suffix('/').unwrap_or(rest));
        let host = rest.filter(|rest| url.len() <= 300 && !rest.contains(['/', '?', '#', '@']) && !rest.chars().any(|c| c.is_whitespace() || c.is_control())).and_then(split_authority);
        if !matches!(host, Some((_, Some(_)))) {
            return Err(format!("the proxy {url:?} is not http://host:port or socks5://host:port"));
        }
        let (username, password) = (js::text(g(data, "proxy_username")), js::text(g(data, "proxy_password")));
        if [&username, &password].iter().any(|value| value.len() > 255 || value.chars().any(char::is_control)) {
            return Err("the proxy's user name and password may have 255 bytes each and no control characters".to_string());
        }
        if username.is_empty() && !password.is_empty() {
            return Err("a proxy password needs a user name".to_string());
        }
        Ok(Some(Proxy { url, username, password }))
    }

    /// The address it is at, when that is not a name that has to be looked
    /// up first.
    pub fn address(&self) -> Option<SocketAddr> {
        let lower = self.url.to_ascii_lowercase();
        let (_, rest) = lower.split_once("://")?;
        let (host, port) = split_authority(rest.trim_end_matches('/'))?;
        let host = if host == "localhost" { "127.0.0.1" } else { host };
        Some(SocketAddr::new(host.parse().ok()?, port?))
    }

    /// The URL with `localhost` as an address: there is nobody to ask for it.
    pub fn dial_url(&self) -> String {
        let scheme = self.url.split("://").next().unwrap_or("http").to_ascii_lowercase();
        self.address().map_or_else(|| self.url.clone(), |address| format!("{scheme}://{address}"))
    }
}

/// A name the host's file areas take.
pub fn valid_file_name(name: &str) -> bool {
    let allowed = |b: &u8| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-');
    name.len() <= 128 && name.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric) && name.as_bytes().iter().all(allowed)
}

/// An `http` or `https` address with a valid host (and optional port), without spaces or fragments.
pub fn valid_url(url: &str) -> bool {
    if url.len() > MAX_URL || url.contains('#') || url.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return false;
    }
    let lower = url.to_ascii_lowercase();
    let Some(rest) = lower.strip_prefix("http://").or_else(|| lower.strip_prefix("https://")) else {
        return false;
    };
    let authority = rest.split(['/', '?']).next().unwrap_or("");
    !authority.contains('@') && split_authority(authority).is_some()
}

/// `host`, `host:port`, `[v6]` or `[v6]:port` taken apart; None when the
/// host is empty or the port is none.
fn split_authority(authority: &str) -> Option<(&str, Option<u16>)> {
    let (host, port) = if let Some(after_open) = authority.strip_prefix('[') {
        let (v6, tail) = after_open.split_once(']')?;
        v6.parse::<Ipv6Addr>().ok()?;
        (v6, if tail.is_empty() { None } else { Some(tail.strip_prefix(':')?) })
    } else {
        match authority.rsplit_once(':') {
            Some((host, port)) if !host.contains(':') => (host, Some(port)),
            Some(_) => return None,
            None => (authority, None),
        }
    };
    let port = match port {
        Some(port) => Some(port.parse::<u16>().ok().filter(|port| *port != 0)?),
        None => None,
    };
    (!host.is_empty()).then_some((host, port))
}

impl RuleRecord {
    /// Names beyond the record's own come from somewhere.
    pub fn has_list(&self) -> bool {
        !self.url.is_empty() || !self.file.is_empty()
    }

    /// What a table stored for this rule set has to come from.
    pub fn url_hash(&self) -> String {
        match self.file.as_str() {
            "" => crate::lists::url_hash(&self.url, &self.category),
            file => crate::lists::url_hash(&format!("file:{file}"), &self.category),
        }
    }

    pub fn from_record(key: &str, enabled: bool, data: &Value) -> Result<RuleRecord> {
        let fail = |message: String| -> Result<RuleRecord> { bail!("rule set {key}: {message}") };
        let action = match js::lower(g(data, "action")).as_str() {
            "block" => Action::Block,
            "allow" => Action::Allow,
            "forward" => Action::Forward,
            other => return fail(format!("action must be block, allow or forward, not {other:?}")),
        };
        let upstream = js::text(g(data, "upstream")).trim().to_string();
        if action == Action::Forward && upstream.is_empty() {
            return fail("a forward rule set needs an upstream group".to_string());
        }
        let listed = g(data, "domains");
        if !listed.is_null() && !listed.is_array() {
            return fail("domains must be a list".to_string());
        }
        let mut domains = Vec::new();
        for value in js::array(listed) {
            let text = js::text(&value);
            if text.trim().is_empty() {
                continue;
            }
            match domain_entry(&text) {
                Some(entry) => domains.push(entry),
                None => return fail(format!("{:?} is not a domain", text.trim())),
            }
        }
        if domains.len() > MAX_DOMAINS {
            return fail(format!("at most {MAX_DOMAINS} domains"));
        }
        let url = js::text(g(data, "url")).trim().to_string();
        if !url.is_empty() && !valid_url(&url) {
            return fail(format!("{url:?} is not an http or https address"));
        }
        let file = js::text(g(data, "file")).trim().to_string();
        if !file.is_empty() && !valid_file_name(&file) {
            return fail(format!("{file:?} is not a file name"));
        }
        if !url.is_empty() && !file.is_empty() {
            return fail("its list is either fetched from a URL or read from a file, not both".to_string());
        }
        let category = match parse_category(&js::text(g(data, "category"))) {
            Ok(category) => category,
            Err(err) => return fail(err),
        };
        let interval_hours = match uint(data, "interval_hours", 24, 1, 720) {
            Ok(hours) => hours,
            Err(err) => return fail(err.to_string()),
        };
        let interface = match js::text(g(data, "interface")).trim() {
            "" => String::new(),
            name => match iface_name(name, "download interface") {
                Ok(name) => name,
                Err(err) => return fail(err.to_string()),
            },
        };
        let proxy = match Proxy::from_record(data) {
            Ok(proxy) => proxy,
            Err(err) => return fail(err),
        };
        Ok(RuleRecord {
            key: key.to_string(),
            name: js::text(g(data, "name")).trim().to_string(),
            enabled: enabled && !js::is_false(g(data, "enabled")),
            action,
            upstream,
            domains,
            url,
            file,
            category,
            interval_hours,
            interface,
            proxy,
        })
    }
}

/// Every `rules` record, in key order; disabled ones too, so their
/// subscriptions are kept.
pub fn rules_from_records(records: &[Value]) -> Result<Vec<RuleRecord>> {
    let mut rules = Vec::new();
    for record in records.iter().filter(|record| !record.is_null()) {
        let key = js::text(g(record, "key"));
        rules.push(RuleRecord::from_record(&key, !js::is_false(g(record, "enabled")), g(record, "data"))?);
    }
    if rules.len() > MAX_RULE_SETS {
        bail!("at most {MAX_RULE_SETS} rule sets");
    }
    rules.sort_by(|a: &RuleRecord, b: &RuleRecord| a.key.cmp(&b.key));
    Ok(rules)
}

/// The table from the `hosts` records, and one line for every record that
/// was left out.
pub fn hosts_from_records(records: &[Value]) -> (Hosts, Vec<String>) {
    let mut hosts = Hosts::default();
    let mut problems = Vec::new();
    let mut valid: Vec<(String, String, Vec<IpAddr>)> = Vec::new();
    for record in records.iter().filter(|record| !record.is_null() && !js::is_false(g(record, "enabled"))) {
        let data = g(record, "data");
        if js::is_false(g(data, "enabled")) {
            continue;
        }
        let key = js::text(g(record, "key"));
        let name = js::text(g(data, "name"));
        let raw_addrs = g(data, "addresses");
        if !raw_addrs.is_null() && !raw_addrs.is_array() {
            problems.push(format!("{name}: addresses must be a list"));
            continue;
        }
        let mut addresses = Vec::new();
        let mut bad = None;
        for value in js::array(raw_addrs) {
            match js::text(&value).parse::<IpAddr>() {
                Ok(address) if !canonical_ip(address).is_unspecified() => addresses.push(address),
                _ => bad = Some(js::text(&value)),
            }
        }
        if let Some(text) = bad {
            problems.push(format!("{name}: {text:?} is not an IP address"));
        } else {
            let mut probe = Hosts::default();
            if let Err(problem) = probe.add(&name, &addresses) {
                problems.push(problem);
            } else {
                valid.push((key, name, addresses));
            }
        }
    }
    valid.sort_by(|a, b| a.0.cmp(&b.0));
    for (_, name, addresses) in valid {
        if let Err(problem) = hosts.add(&name, &addresses) {
            problems.push(problem);
        }
    }
    (hosts, problems)
}

/// One address the service listens on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Listen {
    /// The interface the sockets are bound to; empty binds to the address
    /// alone.
    pub interface: String,
    pub address: SocketAddr,
}

/// The addresses of `interface` to listen on, from its `net.link.get`
/// record. Link-local IPv6 addresses carry the interface as their scope.
pub fn listen_addresses(interface: &str, link: &Value, port: u16) -> Vec<Listen> {
    let ifindex = g(link, "ifindex").as_u64().unwrap_or(0) as u32;
    let mut listen = Vec::new();
    for value in js::array(g(link, "addresses")) {
        let text = js::text(&value);
        let Ok(ip) = text.split('/').next().unwrap_or("").parse::<IpAddr>() else {
            continue;
        };
        if ip.is_unspecified() || ip.is_multicast() {
            continue;
        }
        let address = match ip {
            IpAddr::V6(v6) if is_link_local(&v6) => {
                if ifindex == 0 {
                    continue;
                }
                SocketAddr::V6(SocketAddrV6::new(v6, port, 0, ifindex))
            }
            ip => SocketAddr::new(ip, port),
        };
        let entry = Listen { interface: interface.to_string(), address };
        if !listen.contains(&entry) {
            listen.push(entry);
        }
    }
    listen
}

/// Everything the service runs on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    pub listen: Vec<Listen>,
    pub cache_entries: usize,
    pub ttl: TtlLimits,
    pub local_ttl: u32,
    /// The upstream groups; the first is `default`.
    pub groups: Vec<Group>,
    pub hosts: Hosts,
    pub rules: Arc<Rules>,
    pub block_response: BlockResponse,
    /// How long a forwarded query may take before its askers get SERVFAIL.
    pub query_deadline: Duration,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            listen: Vec::new(),
            cache_entries: 0,
            ttl: TtlLimits::default(),
            local_ttl: 0,
            groups: vec![Group { key: DEFAULT_GROUP.to_string(), upstream: Upstream::default() }],
            hosts: Hosts::default(),
            rules: Arc::new(Rules::default()),
            block_response: BlockResponse::Zero,
            query_deadline: crate::server::QUERY_DEADLINE,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use veer_plugin::json;

    #[test]
    fn settings_have_defaults_and_limits() {
        assert_eq!(Settings::from_record(&json!({})).unwrap(), Settings::default());
        assert_eq!(Settings::from_record(&Value::Null).unwrap(), Settings::default());
        let settings = Settings::from_record(&json!({
            "enabled": true, "listen_interfaces": ["br-lan", "br-lan", "br-guest"], "port": 5353,
            "cache_entries": 500, "min_ttl": 30, "max_ttl": 600, "negative_max_ttl": 60, "local_ttl": 5
        }))
        .unwrap();
        assert_eq!(
            settings,
            Settings {
                enabled: true,
                listen_interfaces: vec!["br-lan".into(), "br-guest".into()],
                port: 5353,
                cache_entries: 500,
                ttl: TtlLimits { min_ttl: 30, max_ttl: 600, negative_max_ttl: 60 },
                local_ttl: 5,
                block_response: BlockResponse::Zero,
            }
        );
        for (bad, message) in [
            (json!({"port": 0}), "port must be a whole number from 1 to 65535"),
            (json!({"port": "53"}), "port must be a whole number from 1 to 65535"),
            (json!({"cache_entries": 1.5}), "cache_entries must be a whole number from 0 to 200000"),
            (json!({"cache_entries": 200001}), "cache_entries must be a whole number from 0 to 200000"),
            (json!({"min_ttl": 700, "max_ttl": 600}), "min_ttl must not be larger than max_ttl"),
            (json!({"max_ttl": 0}), "max_ttl must be a whole number from 1 to 604800"),
            (json!({"listen_interfaces": "br-lan"}), "listen_interfaces must be a list of interface names"),
            (json!({"block_response": "refused"}), "block_response must be zero or nxdomain, not \"refused\""),
        ] {
            assert_eq!(Settings::from_record(&bad).unwrap_err().to_string(), message, "{bad}");
        }
        assert!(Settings::from_record(&json!({"listen_interfaces": ["br lan"]})).is_err());
        assert!(Settings::from_record(&json!({"listen_interfaces": [""]})).is_err());
    }

    #[test]
    fn servers_are_read_the_way_people_write_them() {
        assert_eq!(parse_server("223.5.5.5").unwrap(), "223.5.5.5:53".parse().unwrap());
        assert_eq!(parse_server(" 119.29.29.29:5353 ").unwrap(), "119.29.29.29:5353".parse().unwrap());
        assert_eq!(parse_server("2400:3200::1").unwrap(), "[2400:3200::1]:53".parse().unwrap());
        assert_eq!(parse_server("[2400:3200::1]:853").unwrap(), "[2400:3200::1]:853".parse().unwrap());
        assert_eq!(parse_server("127.0.0.1:5353").unwrap(), "127.0.0.1:5353".parse().unwrap());
        for bad in ["", "dns.example", "0.0.0.0", "::", "224.0.0.251", "255.255.255.255", "fe80::1", "1.1.1.1:0", "1.1.1.1:99999"] {
            assert!(parse_server(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn an_upstream_group_has_a_strategy_and_a_timeout() {
        let group = Upstream::from_record(&json!({"servers": ["223.5.5.5", "223.5.5.5:53", "119.29.29.29"], "strategy": "Order", "timeout_ms": 800})).unwrap();
        assert_eq!(group.servers, vec!["223.5.5.5:53".parse().unwrap(), "119.29.29.29:53".parse().unwrap()]);
        assert_eq!((group.strategy, group.timeout), (Strategy::Order, Duration::from_millis(800)));
        assert_eq!(Upstream::from_record(&json!({})).unwrap(), Upstream::default());
        assert!(Upstream::from_record(&json!({"servers": ["1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9"]})).is_err());
        assert!(Upstream::from_record(&json!({"servers": ["1.1.1.1"], "strategy": "random"})).is_err());
        assert!(Upstream::from_record(&json!({"servers": ["1.1.1.1"], "timeout_ms": 50})).is_err());
        assert!(Upstream::from_record(&json!({"servers": "1.1.1.1"})).is_err());
        assert_eq!(Upstream::from_record(&json!({"interface": " wg0 "})).unwrap().interface, "wg0");
        assert!(Upstream::from_record(&json!({"interface": "wg 0"})).is_err());
        assert_eq!(Settings::from_record(&json!({"block_response": "NXDOMAIN"})).unwrap().block_response, BlockResponse::Nxdomain);
    }

    #[test]
    fn upstream_groups_put_default_first_and_skip_disabled_ones() {
        let records = [
            json!({"key": "vpn", "enabled": true, "data": {"servers": ["10.8.0.1"], "interface": "wg0"}}),
            json!({"key": "default", "enabled": true, "data": {"servers": ["223.5.5.5"]}}),
            json!({"key": "corp", "enabled": true, "data": {"servers": ["10.0.0.53"], "strategy": "order"}}),
            json!({"key": "off", "enabled": false, "data": {"servers": ["10.0.0.54"]}}),
        ];
        let groups = groups_from_records(&records).unwrap();
        let keys: Vec<&str> = groups.iter().map(|group| group.key.as_str()).collect();
        assert_eq!(keys, ["default", "corp", "vpn"]);
        assert_eq!(groups[2].upstream.interface, "wg0");
        assert_eq!(groups[1].upstream.strategy, Strategy::Order);
        let none = groups_from_records(&[]).unwrap();
        assert_eq!((none.len(), none[0].upstream.servers.len()), (1, 0), "default exists without a record");
        let bad = groups_from_records(&[json!({"key": "vpn", "data": {"servers": ["nope"]}})]).unwrap_err();
        assert_eq!(bad.to_string(), "upstream group vpn: \"nope\" is not an IP address or address:port");
    }

    #[test]
    fn rule_records_are_checked() {
        let rule = RuleRecord::from_record(
            "ads",
            true,
            &json!({"name": "Ads", "action": "Block", "domains": ["ads.example", "=one.example", " ", "*.two.example"], "url": "https://lists.example/hosts.txt", "interval_hours": 12, "interface": "eth0"}),
        )
        .unwrap();
        assert_eq!((rule.action, rule.domains.len(), rule.interval_hours, rule.interface.as_str()), (Action::Block, 3, 12, "eth0"));
        assert_eq!(rule.domains[1], domain_entry("=one.example").unwrap());
        assert!(rule.enabled);
        let plain = RuleRecord::from_record("cn", true, &json!({"action": "forward", "upstream": "cn", "enabled": false})).unwrap();
        assert_eq!((plain.interval_hours, plain.url.as_str(), plain.enabled), (24, "", false));
        for (data, message) in [
            (json!({"action": "drop"}), "rule set k: action must be block, allow or forward, not \"drop\""),
            (json!({"action": "forward"}), "rule set k: a forward rule set needs an upstream group"),
            (json!({"action": "block", "domains": "a.example"}), "rule set k: domains must be a list"),
            (json!({"action": "block", "domains": ["a b.example"]}), "rule set k: \"a b.example\" is not a domain"),
            (json!({"action": "block", "url": "ftp://x.example/list"}), "rule set k: \"ftp://x.example/list\" is not an http or https address"),
            (json!({"action": "block", "category": "cn, a/b"}), "rule set k: \"a/b\" is not a category of a geosite.dat"),
            (json!({"action": "block", "interval_hours": 0}), "rule set k: interval_hours must be a whole number from 1 to 720"),
            (json!({"action": "block", "domains": vec!["a.example"; MAX_DOMAINS + 1]}), "rule set k: at most 2000 domains"),
        ] {
            assert_eq!(RuleRecord::from_record("k", true, &data).unwrap_err().to_string(), message, "{data}");
        }
        assert!(RuleRecord::from_record("k", true, &json!({"action": "block", "interface": "a b"})).is_err());
        let geosite = RuleRecord::from_record("k", true, &json!({"action": "block", "category": " geosite:CN, Geolocation-!cn google@ads,cn "})).unwrap();
        assert_eq!(geosite.category, "cn,geolocation-!cn,google@ads");
        for good in ["http://a.example", "https://a.example:8443/x/y.txt?x=1", "HTTP://10.0.0.1/list"] {
            assert!(valid_url(good), "{good}");
        }
        for bad in ["", "a.example/list", "http://", "http:///x", "http://u@a.example/", "http://a.example/a b", "http://a.example/#x"] {
            assert!(!valid_url(bad), "{bad}");
        }
        let records: Vec<Value> = (0..=MAX_RULE_SETS).map(|i| json!({"key": format!("r{i}"), "data": {"action": "block"}})).collect();
        assert_eq!(rules_from_records(&records).unwrap_err().to_string(), "at most 32 rule sets");
        let sorted = rules_from_records(&records[..3].iter().rev().cloned().collect::<Vec<_>>()).unwrap();
        assert_eq!(sorted.iter().map(|rule| rule.key.as_str()).collect::<Vec<_>>(), ["r0", "r1", "r2"]);
    }

    #[test]
    fn host_records_build_the_table_and_bad_ones_are_named() {
        let records = [
            json!({"key": "nas", "enabled": true, "data": {"name": "nas.lan", "addresses": ["192.168.1.10", "fd00::10"]}}),
            json!({"key": "off", "enabled": false, "data": {"name": "off.lan", "addresses": ["192.168.1.11"]}}),
            json!({"key": "off2", "enabled": true, "data": {"name": "off2.lan", "addresses": ["192.168.1.12"], "enabled": false}}),
            json!({"key": "bad", "enabled": true, "data": {"name": "bad.lan", "addresses": ["192.168.1.300"]}}),
            json!({"key": "none", "enabled": true, "data": {"name": "none.lan", "addresses": []}}),
            json!({"key": "name", "enabled": true, "data": {"name": "no good", "addresses": ["192.168.1.13"]}}),
            Value::Null,
        ];
        let (hosts, problems) = hosts_from_records(&records);
        assert_eq!(hosts.len(), 1);
        assert_eq!(problems, ["bad.lan: \"192.168.1.300\" is not an IP address", "none.lan: no address", "no good: not a valid host name"]);
    }

    #[test]
    fn listen_addresses_come_from_the_interface() {
        let link = json!({"ifindex": 7, "addresses": ["192.168.1.1/24", "fd00::1/64", "fe80::1/64", "192.168.1.1/24", "garbage"]});
        let listen = listen_addresses("br-lan", &link, 53);
        let addresses: Vec<String> = listen.iter().map(|entry| entry.address.to_string()).collect();
        assert_eq!(addresses, ["192.168.1.1:53", "[fd00::1]:53", "[fe80::1%7]:53"]);
        assert!(listen.iter().all(|entry| entry.interface == "br-lan"));
        assert!(listen_addresses("br-lan", &json!({"ifindex": 7, "addresses": null}), 53).is_empty());
        assert_eq!(listen_addresses("br-lan", &json!({"addresses": ["fe80::1/64", "10.0.0.1/8"]}), 53).len(), 1, "a link-local address needs the interface index");
    }
}
