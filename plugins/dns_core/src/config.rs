//! The plugin's records turned into what the service runs on.

use std::net::{IpAddr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::sync::Arc;
use std::time::Duration;

use veer_plugin::js::{self, get as g};
use veer_plugin::netconf::iface_name;
use veer_plugin::{bail, Result, Value};

use crate::cache::TtlLimits;
use crate::clients::{ClientSet, Follow};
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
pub const MAX_CLIENTS: usize = 64;
pub const MAX_URL: usize = 4096;
/// Asked for the address of a server given by name when no plain server is
/// configured.
pub const PUBLIC_SERVERS: [SocketAddr; 3] = [
    SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::new(1, 1, 1, 1)), DEFAULT_PORT),
    SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::new(8, 8, 8, 8)), DEFAULT_PORT),
    SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::new(223, 5, 5, 5)), DEFAULT_PORT),
];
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
    /// How long past its TTL an answer may still be given while it is asked
    /// for anew, in seconds; 0 does not.
    pub stale_seconds: u32,
    /// Ask anew for answers in use shortly before they run out.
    pub prefetch: bool,
    /// Keep the last queries in memory for the page.
    pub query_log: bool,
    /// Ask the DNS servers of a client's VPN exit for its names.
    pub follow_exits: bool,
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
            stale_seconds: 0,
            prefetch: false,
            query_log: false,
            follow_exits: false,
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
            stale_seconds: uint(data, "stale_seconds", defaults.stale_seconds as u64, 0, 604_800)? as u32,
            prefetch: js::is_true(g(data, "prefetch")),
            query_log: js::is_true(g(data, "query_log")),
            follow_exits: js::is_true(g(data, "follow_exits")),
        })
    }
}

/// A server reached over TLS.
#[derive(Debug, PartialEq, Eq)]
pub struct SecureServer {
    /// The way it is written, in full: `tls://dns.example:853`.
    pub text: String,
    /// Its name, or its address without brackets.
    pub host: String,
    pub port: u16,
    /// The path of DNS over HTTPS; None is DNS over TLS.
    pub path: Option<String>,
}

/// One upstream server.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Server {
    /// Asked over UDP, and over TCP when an answer does not fit.
    Plain(SocketAddr),
    Secure(Arc<SecureServer>),
}

impl Server {
    /// Its address, unless that has to be looked up first.
    pub fn address(&self) -> Option<SocketAddr> {
        match self {
            Server::Plain(address) => Some(*address),
            Server::Secure(server) => server.host.parse().ok().map(|ip| SocketAddr::new(ip, server.port)),
        }
    }

    fn plain(&self) -> Option<SocketAddr> {
        match self {
            Server::Plain(address) => Some(*address),
            Server::Secure(_) => None,
        }
    }
}

impl From<SocketAddr> for Server {
    fn from(address: SocketAddr) -> Server {
        Server::Plain(address)
    }
}

impl std::fmt::Display for Server {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Server::Plain(address) => address.fmt(f),
            Server::Secure(server) => f.write_str(&server.text),
        }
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
    pub servers: Vec<Server>,
    pub strategy: Strategy,
    /// How long one server gets before the next is asked (`order`).
    pub timeout: Duration,
    /// The interface every socket to these servers is bound to; empty
    /// leaves the choice to the routing table.
    pub interface: String,
    /// The names of this group belong behind a VPN exit: their addresses go
    /// into vpn_core's steering maps (exits.rs).
    pub through_exit: bool,
    /// Plain servers asked for the addresses of servers given by name.
    /// [`groups_from_records`] fills them in for a group that names none.
    pub bootstrap: Vec<SocketAddr>,
    /// The proxy the connections to servers over TLS go through.
    pub proxy: Option<Proxy>,
}

impl Default for Upstream {
    fn default() -> Self {
        Upstream {
            servers: Vec::new(),
            strategy: Strategy::Race,
            timeout: Duration::from_millis(2000),
            interface: String::new(),
            through_exit: false,
            bootstrap: Vec::new(),
            proxy: None,
        }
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

/// A server over TLS as people write it: `tls://dns.example`,
/// `tls://1.1.1.1:853`, `https://dns.example/dns-query`. None for any other
/// kind of text.
fn parse_secure(text: &str) -> Option<Result<SecureServer>> {
    let text = text.trim();
    let (scheme, rest) = text.split_once("://")?;
    Some((|| {
        let bad = || veer_plugin::Error::msg(format!("{text:?} is not a server: write tls://name[:port] or https://name[:port]/path"));
        let https = match scheme.to_ascii_lowercase().as_str() {
            "tls" => false,
            "https" => true,
            _ => return Err(bad()),
        };
        // The `{?dns}` of a template (RFC 8484) says where the question
        // goes, which is known.
        let rest = rest.strip_suffix("{?dns}").unwrap_or(rest);
        let at = rest.find(['/', '?']).unwrap_or(rest.len());
        let (authority, path) = rest.split_at(at);
        let plain = |text: &str| text.bytes().all(|byte| byte.is_ascii_graphic()) && !text.contains(['#', '@', '"', '\\', '<', '>', '{', '}']);
        if text.len() > 512 || !plain(authority) || !plain(path) || (!https && !matches!(path, "" | "/")) {
            return Err(bad());
        }
        let (host, port) = split_authority(authority).ok_or_else(bad)?;
        let port = port.unwrap_or(if https { 443 } else { 853 });
        let (host, shown) = match host.parse::<IpAddr>() {
            Ok(ip) => {
                parse_server(&SocketAddr::new(ip, port).to_string())?;
                (ip.to_string(), if ip.is_ipv6() { format!("[{ip}]") } else { ip.to_string() })
            }
            Err(_) => {
                let name = host.trim_end_matches('.').to_ascii_lowercase();
                let numeric = name.rsplit('.').next().is_some_and(|label| label.bytes().all(|byte| byte.is_ascii_digit()));
                if numeric || crate::rules::name_entry(name.as_bytes(), false).is_none() {
                    return Err(bad());
                }
                (name.clone(), name)
            }
        };
        let path = https.then(|| match path {
            "" => "/dns-query".to_string(),
            path if path.starts_with('?') => format!("/{path}"),
            path => path.to_string(),
        });
        let text = match &path {
            Some(path) if port == 443 => format!("https://{shown}{path}"),
            Some(path) => format!("https://{shown}:{port}{path}"),
            None if port == 853 => format!("tls://{shown}"),
            None => format!("tls://{shown}:{port}"),
        };
        Ok(SecureServer { text, host, port, path })
    })())
}

/// The list of plain servers in `data[name]`.
fn addresses_from(data: &Value, name: &str) -> Result<Vec<SocketAddr>> {
    let listed = g(data, name);
    if !listed.is_null() && !listed.is_array() {
        bail!("{name} must be a list");
    }
    let mut servers = Vec::new();
    for value in js::array(listed) {
        let server = parse_server(&js::text(&value)).map_err(|err| veer_plugin::Error::msg(format!("{name}: {err}")))?;
        if !servers.contains(&server) {
            servers.push(server);
        }
    }
    if servers.len() > MAX_SERVERS {
        bail!("{name}: at most {MAX_SERVERS} servers");
    }
    Ok(servers)
}

impl Upstream {
    pub fn from_record(data: &Value) -> Result<Upstream> {
        let listed = g(data, "servers");
        if !listed.is_null() && !listed.is_array() {
            bail!("servers must be a list");
        }
        let mut servers: Vec<Server> = Vec::new();
        for value in js::array(listed) {
            let text = js::text(&value);
            let server = match parse_secure(&text) {
                Some(server) => Server::Secure(Arc::new(server?)),
                None => Server::Plain(parse_server(&text)?),
            };
            if !servers.contains(&server) {
                servers.push(server);
            }
        }
        if servers.len() > MAX_SERVERS {
            bail!("at most {MAX_SERVERS} servers in one group");
        }
        let proxy = Proxy::from_record(data).map_err(veer_plugin::Error::msg)?;
        if let Some(server) = servers.iter().find(|server| proxy.is_some() && server.plain().is_some()) {
            bail!("a proxy carries only tls:// and https:// servers, and {server} is neither");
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
        Ok(Upstream {
            servers,
            strategy,
            timeout: Duration::from_millis(uint(data, "timeout_ms", 2000, 200, 5000)?),
            interface,
            through_exit,
            bootstrap: addresses_from(data, "bootstrap")?,
            proxy,
        })
    }

    pub fn plain_servers(&self) -> Vec<SocketAddr> {
        self.servers.iter().filter_map(Server::plain).collect()
    }

    /// Some server or its proxy has to be looked up before it is asked.
    fn needs_names(&self) -> bool {
        self.servers.iter().any(|server| matches!(server, Server::Secure(_))) && match &self.proxy {
            Some(proxy) => proxy.address().is_none(),
            None => self.servers.iter().any(|server| server.address().is_none()),
        }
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
    // Who is asked for the servers given by name: the group's own plain
    // servers, the default group's, public ones.
    let default = [groups[0].upstream.bootstrap.clone(), groups[0].upstream.plain_servers()];
    for group in &mut groups {
        let upstream = &mut group.upstream;
        if !upstream.needs_names() {
            upstream.bootstrap.clear();
        } else if upstream.bootstrap.is_empty() {
            let choices = [upstream.plain_servers(), default[0].clone(), default[1].clone(), PUBLIC_SERVERS.to_vec()];
            upstream.bootstrap = choices.into_iter().find(|servers| !servers.is_empty()).unwrap_or_default();
        }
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
    /// The clients it is for; None is for everyone.
    pub clients: Option<ClientSet>,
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

/// The proxy of a subscription, in the form `net.http.request` takes it, or
/// of an upstream group.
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

    /// Its name or address, and its port.
    pub fn host(&self) -> Option<(String, u16)> {
        let lower = self.url.to_ascii_lowercase();
        let (_, rest) = lower.split_once("://")?;
        let (host, port) = split_authority(rest.trim_end_matches('/'))?;
        let host = if host == "localhost" { "127.0.0.1" } else { host };
        Some((host.to_string(), port?))
    }

    /// The address it is at, when that is not a name that has to be looked
    /// up first.
    pub fn address(&self) -> Option<SocketAddr> {
        let (host, port) = self.host()?;
        Some(SocketAddr::new(host.parse().ok()?, port))
    }

    pub fn socks(&self) -> bool {
        self.url.to_ascii_lowercase().starts_with("socks5")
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
        let listed = g(data, "clients");
        if !listed.is_null() && !listed.is_array() {
            return fail("clients must be a list".to_string());
        }
        let mut clients = ClientSet::default();
        for value in js::array(listed) {
            let text = js::text(&value);
            if !text.trim().is_empty() && !clients.add(text.trim()) {
                return fail(format!("{:?} is not an IP address, a network or a MAC address", text.trim()));
            }
        }
        if clients.len() > MAX_CLIENTS {
            return fail(format!("at most {MAX_CLIENTS} clients"));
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
            clients: (!clients.is_empty()).then_some(clients),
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
    /// Its index, by which the kernel's neighbour table names it. A
    /// recreated interface has another, and the sockets have to be, too.
    pub ifindex: u32,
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
        let entry = Listen { interface: interface.to_string(), ifindex, address };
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
    /// The groups of the clients vpn_core steers.
    pub follow: Follow,
    pub block_response: BlockResponse,
    /// As in [`Settings`].
    pub stale_seconds: u32,
    pub prefetch: bool,
    pub query_log: bool,
    /// How long a forwarded query may take before its askers get SERVFAIL.
    pub query_deadline: Duration,
    /// A certificate trusted besides the system's.
    #[cfg(test)]
    pub test_root: Vec<u8>,
    /// Stands in for the kernel's neighbour table.
    #[cfg(test)]
    pub test_neighbours: Vec<crate::clients::Neighbour>,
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
            follow: Follow::default(),
            block_response: BlockResponse::Zero,
            stale_seconds: 0,
            prefetch: false,
            query_log: false,
            query_deadline: crate::server::QUERY_DEADLINE,
            #[cfg(test)]
            test_root: Vec::new(),
            #[cfg(test)]
            test_neighbours: Vec::new(),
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
            "cache_entries": 500, "min_ttl": 30, "max_ttl": 600, "negative_max_ttl": 60, "local_ttl": 5,
            "stale_seconds": 3600, "prefetch": true, "query_log": true, "follow_exits": true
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
                stale_seconds: 3600,
                prefetch: true,
                query_log: true,
                follow_exits: true,
            }
        );
        for (bad, message) in [
            (json!({"port": 0}), "port must be a whole number from 1 to 65535"),
            (json!({"port": "53"}), "port must be a whole number from 1 to 65535"),
            (json!({"cache_entries": 1.5}), "cache_entries must be a whole number from 0 to 200000"),
            (json!({"cache_entries": 200001}), "cache_entries must be a whole number from 0 to 200000"),
            (json!({"min_ttl": 700, "max_ttl": 600}), "min_ttl must not be larger than max_ttl"),
            (json!({"stale_seconds": 604801}), "stale_seconds must be a whole number from 0 to 604800"),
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
        assert_eq!(group.servers.iter().map(Server::to_string).collect::<Vec<_>>(), ["223.5.5.5:53", "119.29.29.29:53"]);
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
    fn servers_over_tls_are_read_the_way_people_write_them() {
        let read = |text: &str| parse_secure(text).map(|server| server.map(|server| (server.text.clone(), server.host.clone(), server.port, server.path.clone())).map_err(|err| err.to_string()));
        for (text, shown, host, port, path) in [
            ("tls://DNS.Example", "tls://dns.example", "dns.example", 853, None),
            (" TLS://1.1.1.1 ", "tls://1.1.1.1", "1.1.1.1", 853, None),
            ("tls://dns.example:8853/", "tls://dns.example:8853", "dns.example", 8853, None),
            ("tls://[2606:4700:4700::1111]", "tls://[2606:4700:4700::1111]", "2606:4700:4700::1111", 853, None),
            ("https://dns.example/dns-query", "https://dns.example/dns-query", "dns.example", 443, Some("/dns-query")),
            ("https://dns.example/dns-query{?dns}", "https://dns.example/dns-query", "dns.example", 443, Some("/dns-query")),
            ("https://1.1.1.1", "https://1.1.1.1/dns-query", "1.1.1.1", 443, Some("/dns-query")),
            ("https://dns.example:8443/a/B?c=D", "https://dns.example:8443/a/B?c=D", "dns.example", 8443, Some("/a/B?c=D")),
            ("https://dns.example/", "https://dns.example/", "dns.example", 443, Some("/")),
        ] {
            assert_eq!(read(text), Some(Ok((shown.to_string(), host.to_string(), port, path.map(str::to_string)))), "{text}");
        }
        assert_eq!(read("1.1.1.1"), None);
        for bad in [
            "quic://dns.example",
            "http://dns.example/dns-query",
            "tls://",
            "tls://a b",
            "tls://dns.example/x",
            "tls://dns.example:0",
            "tls://1.2.3",
            "tls://0.0.0.0",
            "https://user@dns.example/",
            "https://dns.example/#x",
            "https://dns.example/a b",
            "https://dns..example/",
            "https://dns.example/\r\nX: y",
        ] {
            assert!(matches!(read(bad), Some(Err(_))), "{bad:?}: {:?}", read(bad));
        }
        assert_eq!(
            Upstream::from_record(&json!({"servers": ["h3://dns.example"]})).unwrap_err().to_string(),
            "\"h3://dns.example\" is not a server: write tls://name[:port] or https://name[:port]/path"
        );
    }

    #[test]
    fn servers_given_by_name_are_looked_up_somewhere() {
        let bootstrap = |groups: &[Value]| -> Vec<Vec<String>> {
            let records: Vec<Value> = groups.iter().enumerate().map(|(n, data)| json!({"key": if n == 0 { "default".to_string() } else { format!("g{n}") }, "data": data})).collect();
            groups_from_records(&records).unwrap().iter().map(|group| group.upstream.bootstrap.iter().map(SocketAddr::to_string).collect()).collect()
        };
        let none: Vec<String> = Vec::new();
        let public = vec!["1.1.1.1:53".to_string(), "8.8.8.8:53".to_string(), "223.5.5.5:53".to_string()];
        // Its own, else its plain servers, else the default group's, else
        // public ones; none where nothing has to be looked up.
        assert_eq!(
            bootstrap(&[
                json!({"servers": ["9.9.9.9"]}),
                json!({"servers": ["tls://dns.example"], "bootstrap": ["10.0.0.1", "10.0.0.1:53"]}),
                json!({"servers": ["tls://dns.example", "10.0.0.2"]}),
                json!({"servers": ["https://dns.example"]}),
                json!({"servers": ["https://1.1.1.1"], "bootstrap": ["10.0.0.1"]}),
                json!({"servers": ["https://dns.example"], "proxy": "socks5://127.0.0.1:1080"}),
                json!({"servers": ["https://1.1.1.1"], "proxy": "http://proxy.example:3128"}),
            ]),
            [none.clone(), vec!["10.0.0.1:53".to_string()], vec!["10.0.0.2:53".to_string()], vec!["9.9.9.9:53".to_string()], none.clone(), none.clone(), vec!["9.9.9.9:53".to_string()]]
        );
        assert_eq!(bootstrap(&[json!({"servers": ["tls://dns.example"]}), json!({"servers": ["tls://dns.example"]})]), [public.clone(), public]);
        assert_eq!(bootstrap(&[json!({"servers": ["tls://dns.example"], "bootstrap": ["10.0.0.1"]}), json!({"servers": ["tls://dns.example"]})])[1], ["10.0.0.1:53"]);
        for (data, message) in [
            (json!({"bootstrap": "1.1.1.1"}), "bootstrap must be a list"),
            (json!({"bootstrap": ["dns.example"]}), "bootstrap: \"dns.example\" is not an IP address or address:port"),
            (json!({"servers": ["1.1.1.1"], "proxy": "socks5://127.0.0.1:1080"}), "a proxy carries only tls:// and https:// servers, and 1.1.1.1:53 is neither"),
            (json!({"servers": ["tls://1.1.1.1"], "proxy": "ftp://127.0.0.1:1080"}), "the proxy \"ftp://127.0.0.1:1080\" is not http://host:port or socks5://host:port"),
        ] {
            assert_eq!(Upstream::from_record(&data).unwrap_err().to_string(), message, "{data}");
        }
        let proxied = Upstream::from_record(&json!({"servers": ["tls://1.1.1.1"], "proxy": "socks5://Proxy.Example:1080", "proxy_username": "u", "proxy_password": "p"})).unwrap();
        let proxy = proxied.proxy.unwrap();
        assert_eq!((proxy.host(), proxy.socks(), format!("{proxy:?}")), (Some(("proxy.example".to_string(), 1080)), true, "socks5://Proxy.Example:1080".to_string()));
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
            (json!({"action": "block", "clients": "192.168.1.9"}), "rule set k: clients must be a list"),
            (json!({"action": "block", "clients": ["192.168.1.9", "the tv"]}), "rule set k: \"the tv\" is not an IP address, a network or a MAC address"),
            (json!({"action": "block", "clients": vec!["192.168.1.9"; MAX_CLIENTS + 1]}), "rule set k: at most 64 clients"),
            (json!({"action": "block", "url": "ftp://x.example/list"}), "rule set k: \"ftp://x.example/list\" is not an http or https address"),
            (json!({"action": "block", "category": "cn, a/b"}), "rule set k: \"a/b\" is not a category of a geosite.dat"),
            (json!({"action": "block", "interval_hours": 0}), "rule set k: interval_hours must be a whole number from 1 to 720"),
            (json!({"action": "block", "domains": vec!["a.example"; MAX_DOMAINS + 1]}), "rule set k: at most 2000 domains"),
        ] {
            assert_eq!(RuleRecord::from_record("k", true, &data).unwrap_err().to_string(), message, "{data}");
        }
        assert!(RuleRecord::from_record("k", true, &json!({"action": "block", "interface": "a b"})).is_err());
        let clients = |list: Value| RuleRecord::from_record("k", true, &json!({"action": "block", "clients": list})).unwrap().clients.map(|clients| clients.len());
        assert_eq!(clients(json!(["192.168.1.9", " 192.168.2.0/24", "", "fd00::/64", "02-00-00-00-00-01"])), Some(4));
        assert_eq!((clients(json!([" "])), clients(Value::Null)), (None, None), "an empty list is for everyone");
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
        assert!(listen.iter().all(|entry| entry.interface == "br-lan" && entry.ifindex == 7));
        assert!(listen_addresses("br-lan", &json!({"ifindex": 7, "addresses": null}), 53).is_empty());
        assert_eq!(listen_addresses("br-lan", &json!({"addresses": ["fe80::1/64", "10.0.0.1/8"]}), 53).len(), 1, "a link-local address needs the interface index");
    }
}
