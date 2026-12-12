//! The plugin's records turned into what the service runs on.

use std::net::{IpAddr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::time::Duration;

use veer_plugin::js::{self, get as g};
use veer_plugin::netconf::iface_name;
use veer_plugin::{bail, Result, Value};

use crate::cache::TtlLimits;
use crate::hosts::Hosts;

pub const DEFAULT_PORT: u16 = 53;
pub const MAX_INTERFACES: usize = 16;
pub const MAX_SERVERS: usize = 4;

/// The `settings` record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Settings {
    pub enabled: bool,
    pub listen_interfaces: Vec<String>,
    pub port: u16,
    pub cache_entries: usize,
    pub ttl: TtlLimits,
    pub local_ttl: u32,
}

impl Default for Settings {
    fn default() -> Self {
        Settings { enabled: false, listen_interfaces: Vec::new(), port: DEFAULT_PORT, cache_entries: 10_000, ttl: TtlLimits::default(), local_ttl: 60 }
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
            let name = iface_name(&js::text(&value), "listen interface")?;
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
        Ok(Settings {
            enabled: js::is_true(g(data, "enabled")),
            listen_interfaces,
            port: uint(data, "port", DEFAULT_PORT as u64, 1, 65_535)? as u16,
            cache_entries: uint(data, "cache_entries", defaults.cache_entries as u64, 0, 200_000)? as usize,
            ttl,
            local_ttl: uint(data, "local_ttl", defaults.local_ttl as u64, 0, 86_400)? as u32,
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
}

impl Default for Upstream {
    fn default() -> Self {
        Upstream { servers: Vec::new(), strategy: Strategy::Race, timeout: Duration::from_millis(2000) }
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
    let ip = address.ip();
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
        Ok(Upstream { servers, strategy, timeout: Duration::from_millis(uint(data, "timeout_ms", 2000, 200, 5000)?) })
    }
}

/// The table from the `hosts` records, and one line for every record that
/// was left out.
pub fn hosts_from_records(records: &[Value]) -> (Hosts, Vec<String>) {
    let mut hosts = Hosts::default();
    let mut problems = Vec::new();
    for record in records.iter().filter(|record| !record.is_null() && !js::is_false(g(record, "enabled"))) {
        let data = g(record, "data");
        if js::is_false(g(data, "enabled")) {
            continue;
        }
        let name = js::text(g(data, "name"));
        let mut addresses = Vec::new();
        let mut bad = None;
        for value in js::array(g(data, "addresses")) {
            match js::text(&value).parse::<IpAddr>() {
                Ok(address) if !address.is_unspecified() => addresses.push(address),
                _ => bad = Some(js::text(&value)),
            }
        }
        let added = match bad {
            Some(text) => Err(format!("{name}: {text:?} is not an IP address")),
            None => hosts.add(&name, &addresses),
        };
        if let Err(problem) = added {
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
    pub upstream: Upstream,
    pub hosts: Hosts,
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
            upstream: Upstream::default(),
            hosts: Hosts::default(),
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
                local_ttl: 5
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
