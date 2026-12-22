//! Following vpn_core: the names of a client it steers into a VPN exit are
//! asked of that exit's DNS servers, over the exit.
//!
//! vpn_core steers what the router forwards. A query to the router itself is
//! not forwarded, so without this it is answered by the default uplink's
//! servers, and the client gets addresses for the wrong country. vpn_core
//! says in its `steering_assignments` record which clients use which exit;
//! every exit named there becomes an upstream group of its own, and its
//! clients' names go there unless a rule set says otherwise. An exit that is
//! not applied has no servers: its clients' names fail, as their traffic
//! does, and do not leave by the default uplink.
//!
//! For the same reason what vpn_core said last stays in force while it
//! cannot be read, and while the plugin's own settings cannot be used. When
//! there is nothing it said last, every name that would leave by the default
//! uplink fails until it can be read.

use std::net::SocketAddr;
use std::time::Duration;

use veer_plugin::js::{self, get as g};
use veer_plugin::{json, Host, Result, Value};

use crate::clients::{parse_mac, Follow, Prefix};
use crate::config::{self, Group, Listen, Strategy, Upstream};

pub const OWNER: &str = "vpn_core";
pub const RESOURCE: &str = "steering_assignments";
/// The key of an exit's group: a record's key has no colon.
pub const GROUP_PREFIX: &str = "vpn:";
/// When the next server of an exit is asked.
const TIMEOUT: Duration = Duration::from_millis(1500);

/// What came of it, for the status.
#[derive(Clone, Debug, PartialEq)]
pub struct Followed {
    /// `off`. `waiting`: vpn_core does not run, or is one that does not say.
    /// `unread`: what it says could not be read, not even once. `idle`: it
    /// steers nobody. `active`.
    pub state: &'static str,
    pub follow: Follow,
    /// The group of every exit, for after the configured ones.
    pub groups: Vec<Group>,
    /// Clients, by the place of their exit in `groups`.
    clients: Vec<usize>,
    /// Interfaces vpn_core steers at that the server does not listen on: as
    /// ports of a bridge it listens on, they matter from when they join it.
    pub elsewhere: Vec<String>,
    pub problems: Vec<String>,
}

/// The server that follows.
pub struct Server<'a> {
    pub interfaces: &'a [String],
    pub listen: &'a [Listen],
    /// Its own upstream groups; those of the exits come after them.
    pub groups: usize,
    /// Whether what its default group resolves belongs behind an exit. The
    /// groups of the exits stand in for that one.
    pub through_exit: bool,
}

impl Server<'_> {
    pub fn is_at(&self, address: &SocketAddr) -> bool {
        listens_at(self.listen, address)
    }
}

/// Whether `address` is one of those listened on.
pub fn listens_at(listen: &[Listen], address: &SocketAddr) -> bool {
    listen.iter().any(|entry| config::canonical_ip(entry.address.ip()) == config::canonical_ip(address.ip()) && entry.address.port() == address.port())
}

impl Followed {
    pub fn nothing(state: &'static str) -> Followed {
        Followed { state, follow: Follow::default(), groups: Vec::new(), clients: Vec::new(), elsewhere: Vec::new(), problems: Vec::new() }
    }

    /// Anyone may be steered: no name is asked of the default group.
    pub fn unread(server: &Server) -> Followed {
        Followed { follow: Follow { interfaces: server.interfaces.to_vec(), unread: true, ..Follow::default() }, ..Followed::nothing("unread") }
    }

    pub fn to_json(&self) -> Value {
        let exits: Vec<Value> = self
            .groups
            .iter()
            .zip(&self.clients)
            .map(|(group, clients)| {
                json!({
                    "key": group.key.trim_start_matches(GROUP_PREFIX),
                    "interface": group.upstream.interface,
                    "servers": group.upstream.servers.iter().map(|server| server.to_string()).collect::<Vec<_>>(),
                    "clients": clients,
                })
            })
            .collect();
        json!({"state": self.state, "exits": exits})
    }
}

/// What vpn_core says now: None when it does not run or is one that does not
/// say, null when it steers nobody.
pub fn said(host: &Host) -> Result<Option<Value>> {
    match host.call("plugins.resources.list", json!([OWNER, RESOURCE])) {
        Ok(records) => {
            let record = js::array(&records).into_iter().find(|record| !js::is_false(g(record, "enabled")));
            Ok(Some(record.map_or(Value::Null, |record| g(&record, "data").clone())))
        }
        Err(err) if ["is not active", "is not declared"].iter().any(|gone| err.to_string().contains(gone)) => Ok(None),
        Err(err) => Err(err),
    }
}

/// What that means for this server.
pub fn read(host: &Host, said: Option<&Value>, server: &Server) -> Followed {
    let data = match said {
        None => return Followed::nothing("waiting"),
        Some(Value::Null) => return Followed::nothing("idle"),
        Some(data) => data,
    };
    let listen = server.interfaces;
    let mut followed = Followed::nothing("active");
    let mut unused = Vec::new();
    for exit in &js::array(g(data, "exits")) {
        let (key, interface) = (js::text(g(exit, "key")), js::text(g(exit, "interface")));
        let mut servers = Vec::new();
        for text in js::array(g(exit, "dns")).iter().map(js::text) {
            match config::parse_server(&text) {
                // Nobody would answer there but this server, over and over.
                Ok(address) if !server.is_at(&address) => servers.push(config::Server::Plain(address)),
                _ => followed.problems.push(format!("VPN exit {key}: the DNS server {text:?} cannot be used")),
            }
        }
        if interface.is_empty() {
            servers.clear();
            unused.push(key.clone());
        } else if servers.is_empty() {
            followed.problems.push(format!("VPN exit {key}: it has no DNS server, so its clients' names are not resolved"));
        }
        let upstream = Upstream { servers, strategy: Strategy::Order, timeout: TIMEOUT, interface, through_exit: server.through_exit, ..Upstream::default() };
        followed.groups.push(Group { key: format!("{GROUP_PREFIX}{key}"), upstream });
    }
    let clients = js::array(g(data, "clients"));
    for key in clients.iter().map(|client| js::text(g(client, "exit"))).filter(|key| !key.is_empty()) {
        // The default group is only for those that have none.
        if !followed.groups.iter().any(|group| group.key.strip_prefix(GROUP_PREFIX) == Some(key.as_str())) {
            followed.groups.push(Group { key: format!("{GROUP_PREFIX}{key}"), upstream: Upstream::default() });
            unused.push(key);
        }
    }
    followed.clients = vec![0; followed.groups.len()];

    let follow = &mut followed.follow;
    for name in js::array(g(data, "interfaces")).iter().map(js::text) {
        if listen.contains(&name) {
            follow.interfaces.push(name);
            continue;
        }
        // Queries arrive on the bridge, and which port they came in by does
        // not show. A device is known by its MAC or address there.
        follow.interfaces.extend(bridge_of(host, &name).filter(|bridge| listen.contains(bridge)));
        followed.elsewhere.push(name);
    }
    follow.interfaces.sort();
    follow.interfaces.dedup();
    for client in &clients {
        let (value, exit) = (js::text(g(client, "value")), js::text(g(client, "exit")));
        let place = followed.groups.iter().position(|group| group.key.strip_prefix(GROUP_PREFIX) == Some(exit.as_str()));
        let group = place.map_or(0, |place| (server.groups + place) as u16);
        match js::text(g(client, "match")).as_str() {
            "mac" => follow.macs.extend(parse_mac(&value).map(|mac| (mac, group))),
            "source" => follow.prefixes.extend(Prefix::parse(&value).map(|prefix| (prefix, group))),
            "interface" => {
                if !listen.contains(&value) {
                    if let Some(bridge) = bridge_of(host, &value).filter(|bridge| listen.contains(bridge)) {
                        followed.problems.push(format!("{value} is a port of {bridge}: which clients are on it does not show in their queries, so their names do not follow the VPN rule for it"));
                    }
                    continue;
                }
                follow.places.insert(value, group);
            }
            _ => continue,
        }
        if let Some(place) = place {
            followed.clients[place] += 1;
        }
    }
    if follow.is_empty() || follow.interfaces.is_empty() {
        return Followed { problems: followed.problems, elsewhere: followed.elsewhere, ..Followed::nothing("idle") };
    }
    for key in unused {
        followed.problems.push(format!("VPN exit {key} is not applied, so its clients' names are not resolved"));
    }
    followed
}

fn bridge_of(host: &Host, interface: &str) -> Option<String> {
    let link = host.call("net.link.get", json!([interface])).ok()?;
    Some(js::text(g(&link, "master_name"))).filter(|master| !master.is_empty())
}
