//! `dns_mode: "local"`: the LAN's DNS server is this router, answered by DNS
//! Core. Every apply decides again, in three tiers:
//!
//! 1. DNS Core does not serve the bridge (not installed or not running, its
//!    settings off, the bridge not among its listen interfaces, a port other
//!    than 53): the LAN gets the WAN's servers, as in `auto`.
//! 2. It serves the bridge and listens on the gateway address: the LAN gets
//!    the router's own addresses.
//! 3. It serves the bridge but is not listening there yet: the router's own
//!    addresses for at most GRACE_MS, then the WAN's. A client that renews
//!    in the moment between the bridge coming up and DNS Core binding to it
//!    would otherwise keep the WAN's servers until its next renewal.
//!
//! Design: docs/plugins/dns_core/DESIGN.md section 11.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use veer_plugin::js::{self, get as g};
use veer_plugin::{bail, json, Host, Map, Result, Value};

use super::{dns_server_list, dns_servers_by_family, iface_name, ip_address, normalize_dns_mode, now_ms, wan_dns_source, WAN_DNS_MISSING};

/// Re-runs the apply when a profile's wait for DNS Core runs out.
pub(crate) const GRACE_TIMER: &str = "lan_dns_grace";
pub(crate) const GRACE_MS: u64 = 30_000;
/// The timer fires this much after the deadline, so the apply it runs is
/// past it.
const GRACE_SLACK_MS: u64 = 50;
pub(crate) const PROVIDER: &str = "dns_core";
const SERVICE: &str = "dns.resolver";
const DNS_PORT: u64 = 53;
const MAX_BRIDGES: usize = 32;

/// What DNS Core says about itself.
pub(crate) struct DnsCore {
    /// It provides the service: installed, enabled and running. The host
    /// lists no other provider, so a status record a stopped plugin left
    /// behind is never read.
    provider: bool,
    /// Its status record's data, null without one.
    status: Value,
}

pub(crate) fn read_dns_core(host: &Host) -> DnsCore {
    let provider = host
        .call("plugins.services.resolve", json!([{"service": SERVICE, "version": "^1.0.0", "provider": PROVIDER}]))
        .map(|provider| js::array(g(g(&provider, "service"), "resources")).iter().any(|resource| resource.as_str() == Some("status")))
        .unwrap_or(false);
    if !provider {
        return DnsCore { provider, status: Value::Null };
    }
    let status = host.call("plugins.resources.get", json!([PROVIDER, "status", "default"])).map(|record| g(&record, "data").clone()).unwrap_or(Value::Null);
    DnsCore { provider, status: if status.is_object() { status } else { Value::Null } }
}

/// A DNS Core listener on port 53 of one bridge.
struct Listener {
    address: IpAddr,
    listening: bool,
    error: String,
}

/// What DNS Core does for one bridge.
struct BridgeView {
    /// Tier 2 or 3: the bridge is among the listen interfaces of a running
    /// DNS Core on port 53.
    managed: bool,
    /// Why not, when not managed.
    code: &'static str,
    reason: String,
    listeners: Vec<Listener>,
}

fn view_bridge(dns: &DnsCore, bridge: &str) -> BridgeView {
    let unmanaged = |code: &'static str, reason: String| BridgeView { managed: false, code, reason, listeners: Vec::new() };
    if !dns.provider {
        return unmanaged("not_installed", "DNS Core is not installed or not enabled.".to_string());
    }
    let status = &dns.status;
    if status.is_null() {
        return unmanaged("not_installed", "DNS Core has not reported its status yet.".to_string());
    }
    if js::text(g(status, "state")) == "disabled" {
        return unmanaged("disabled", "DNS Core is turned off in its settings.".to_string());
    }
    if !js::array(g(status, "interfaces")).iter().any(|name| name.as_str() == Some(bridge)) {
        return unmanaged("not_listed", format!("{bridge} is not one of DNS Core's listen interfaces."));
    }
    let port = g(status, "port").as_u64().unwrap_or(0);
    if port != DNS_PORT {
        return unmanaged("port", format!("DNS Core answers on port {port}, not 53."));
    }
    let listeners = js::array(g(status, "listeners"))
        .iter()
        .filter(|listener| js::text(g(listener, "interface")) == bridge && g(listener, "port").as_u64() == Some(DNS_PORT))
        .filter_map(|listener| {
            let text = js::text(g(listener, "address"));
            let address = text.split('%').next().unwrap_or("").parse::<IpAddr>().ok()?;
            Some(Listener { address, listening: js::is_true(g(listener, "listening")), error: js::text(g(listener, "error")) })
        })
        .collect();
    BridgeView { managed: true, code: "", reason: String::new(), listeners }
}

fn is_link_local(address: &Ipv6Addr) -> bool {
    address.segments()[0] & 0xffc0 == 0xfe80
}

/// Whether `address` lies in the /64 `prefix` names.
fn in_prefix_64(address: &Ipv6Addr, prefix: &str) -> bool {
    let Some(network) = prefix.split('/').next().and_then(|text| text.parse::<Ipv6Addr>().ok()) else {
        return false;
    };
    address.segments()[..4] == network.segments()[..4]
}

/// The IPv6 address to hand out: one DNS Core is listening on, never
/// link-local (the host refuses those as handed-out DNS servers), inside the
/// LAN's /64 when it can be (the gateway address the host configures there).
fn pick_ipv6(listeners: &[Listener], assigned_prefix: &str) -> Option<Ipv6Addr> {
    let candidates: Vec<Ipv6Addr> = listeners
        .iter()
        .filter(|listener| listener.listening)
        .filter_map(|listener| match listener.address {
            IpAddr::V6(address)
                if !is_link_local(&address)
                    && !address.is_loopback()
                    && !address.is_unspecified()
                    && !address.is_multicast()
                    && address.to_ipv4_mapped().is_none() =>
            {
                Some(address)
            }
            _ => None,
        })
        .collect();
    candidates.iter().find(|address| in_prefix_64(address, assigned_prefix)).or(candidates.first()).copied()
}

/// The address DHCPv4 hands out as the LAN's gateway, when DHCPv4 runs.
fn dhcpv4_gateway(profile: &Value) -> Option<Ipv4Addr> {
    if !js::is_true(&profile["dhcpv4_enabled"]) || js::text(&profile["dhcpv4_cidr"]).is_empty() {
        return None;
    }
    let gateway = js::text(&profile["dhcpv4_gateway"]);
    let gateway = if gateway.is_empty() { ip_address(&profile["dhcpv4_cidr"]) } else { gateway };
    gateway.trim().parse().ok()
}

/// What a `local` profile hands out.
pub(crate) struct Decision {
    /// `active`, `pending` or `fallback`.
    state: &'static str,
    code: String,
    reason: String,
    ipv4: Option<String>,
    ipv6: Option<String>,
    backup: bool,
    /// When the wait for DNS Core began; kept through the fallback after it
    /// so the wait does not start over.
    pending_since_ms: Option<u64>,
}

/// Decides for one `local` profile. `previous` is the `dns.local` of the
/// profile's last status, where a wait that began earlier is remembered.
pub(crate) fn decide(host: &Host, profile: &Value, assigned_prefix: &str, previous: &Value) -> Decision {
    let dns = read_dns_core(host);
    let bridge = js::text(&profile["bridge"]);
    let view = view_bridge(&dns, &bridge);
    let backup = js::is_true(&profile["dns_local_backup"]);
    let fallback = |code: &str, reason: String, since: Option<u64>| Decision {
        state: "fallback",
        code: code.to_string(),
        reason,
        ipv4: None,
        ipv6: None,
        backup,
        pending_since_ms: since,
    };
    if !view.managed {
        return fallback(view.code, view.reason, None);
    }
    let ipv6 = pick_ipv6(&view.listeners, assigned_prefix).map(|address| address.to_string());
    // With a DHCPv4 gateway it is that address DNS Core must listen on;
    // without one any listener on the bridge will do.
    let (ipv4, waited_for, bound) = match dhcpv4_gateway(profile) {
        Some(gateway) => {
            let listener = view.listeners.iter().find(|listener| listener.address == IpAddr::V4(gateway));
            (Some(gateway.to_string()), listener, listener.is_some_and(|listener| listener.listening))
        }
        None => {
            let ipv4: Vec<&Listener> = view
                .listeners
                .iter()
                .filter(|listener| matches!(listener.address, IpAddr::V4(v4) if !v4.is_unspecified() && !v4.is_loopback() && !v4.is_multicast()))
                .collect();
            let first = ipv4.iter().find(|listener| listener.listening).or(ipv4.first()).copied();
            let waited_for = view.listeners.iter().find(|listener| !listener.listening);
            let has_bound = first.is_some_and(|listener| listener.listening) || ipv6.is_some();
            (first.map(|listener| listener.address.to_string()), waited_for, has_bound)
        }
    };
    if bound {
        return Decision { state: "active", code: String::new(), reason: String::new(), ipv4, ipv6, backup, pending_since_ms: None };
    }
    let now = now_ms();
    let previous_state = js::text(g(previous, "state"));
    let waiting = previous_state == "pending" || (previous_state == "fallback" && js::text(g(previous, "code")) == "not_bound");
    let since = g(previous, "pending_since_ms").as_u64().filter(|since| waiting && *since > 0 && *since <= now).unwrap_or(now);
    let place = match (&ipv4, waited_for) {
        (Some(address), _) => format!("{address} port 53 on {bridge}"),
        (None, Some(listener)) => format!("{} port 53 on {bridge}", listener.address),
        (None, None) => format!("{bridge} port 53"),
    };
    if now - since < GRACE_MS {
        let reason = format!("Waiting for DNS Core to listen on {place}; the WAN's DNS servers take over after {} s.", GRACE_MS / 1000);
        return Decision { state: "pending", code: "not_bound".to_string(), reason, ipv4, ipv6, backup, pending_since_ms: Some(since) };
    }
    let error = match waited_for {
        Some(listener) if !listener.error.is_empty() => listener.error.clone(),
        Some(_) => "the address is not bound".to_string(),
        None => "it has no listener there".to_string(),
    };
    fallback("not_bound", format!("DNS Core is not listening on {place} after {} s: {error}.", GRACE_MS / 1000), Some(since))
}

/// The `dns` status section and plan servers of a `local` profile.
pub(crate) fn dns_state(decision: &Decision, wan_egress: &Value) -> Value {
    let wan = dns_server_list(js::or(g(wan_egress, "dns_servers"), &json!([])));
    let (ipv4, ipv6, local_handed) = if decision.state == "fallback" {
        (dns_servers_by_family(&wan, 4), dns_servers_by_family(&wan, 6), false)
    } else {
        // The router first. Without backup the WAN's servers stay out of
        // both families: IPv4 to the router and IPv6 to the upstream would
        // let clients go around it.
        let mut ipv4: Vec<String> = decision.ipv4.iter().cloned().collect();
        let mut ipv6: Vec<String> = decision.ipv6.iter().cloned().collect();
        if decision.backup {
            ipv4.extend(dns_servers_by_family(&wan, 4));
            ipv6.extend(dns_servers_by_family(&wan, 6));
        }
        (ipv4, ipv6, decision.ipv4.is_some() || decision.ipv6.is_some())
    };
    let mut combined = Vec::new();
    for item in ipv4.into_iter().take(4).chain(ipv6.into_iter().take(4)) {
        if !item.is_empty() && !combined.contains(&item) {
            combined.push(item);
        }
    }
    let servers = dns_server_list(&json!(combined));
    let fallback = decision.state == "fallback";
    json!({
        "mode": "local",
        "source": if local_handed { "dns_core".to_string() } else { wan_dns_source(wan_egress) },
        "servers": servers,
        "ipv4_servers": dns_servers_by_family(&servers, 4),
        "ipv6_servers": dns_servers_by_family(&servers, 6),
        "resolved": !servers.is_empty(),
        "note": if fallback && servers.is_empty() { WAN_DNS_MISSING } else { "" },
        "local": {
            "state": decision.state,
            "code": decision.code,
            "reason": decision.reason,
            "ipv4": decision.ipv4.iter().collect::<Vec<_>>(),
            "ipv6": decision.ipv6.iter().collect::<Vec<_>>(),
            "backup": decision.backup,
            "pending_since_ms": decision.pending_since_ms,
        },
    })
}

/// Whether a profile record is enabled and in local mode.
pub(crate) fn is_local_profile(record: &Value) -> bool {
    if record.is_null() || js::is_false(g(record, "enabled")) {
        return false;
    }
    let data = g(record, "data");
    normalize_dns_mode(js::first(&[g(data, "dns_mode"), g(data, "dns"), &json!("auto")])).is_ok_and(|mode| mode == "local")
}

/// Arms the grace timer for the earliest wait among the `local` profiles,
/// or clears it when none waits. Profiles in the other modes cost no call.
pub(crate) fn sync_grace_timer(host: &Host, records: &[Value], armed: &mut bool) -> Result<()> {
    let keys: Vec<String> = records.iter().filter(|record| is_local_profile(record)).map(|record| js::token(g(record, "key"))).collect();
    if keys.is_empty() {
        if *armed {
            host.timer_clear(GRACE_TIMER)?;
            *armed = false;
        }
        return Ok(());
    }
    let mut due: Option<u64> = None;
    for key in keys {
        let status = host.resources_data("status", &key)?;
        let local = g(g(&status, "dns"), "local");
        if js::text(g(local, "state")) != "pending" {
            continue;
        }
        if let Some(since) = g(local, "pending_since_ms").as_u64() {
            let deadline = since.saturating_add(GRACE_MS);
            due = Some(due.map_or(deadline, |due| due.min(deadline)));
        }
    }
    match due {
        Some(deadline) => {
            let delay = deadline.saturating_sub(now_ms()) + GRACE_SLACK_MS;
            host.timer_set_timeout(GRACE_TIMER, delay.clamp(GRACE_SLACK_MS, GRACE_MS + GRACE_SLACK_MS), &json!({}))?;
            *armed = true;
        }
        None => {
            host.timer_clear(GRACE_TIMER)?;
            *armed = false;
        }
    }
    Ok(())
}

/// The bridges a `dns_local_status` payload names.
fn payload_bridges(payload: &Value) -> Result<Vec<String>> {
    let listed = g(payload, "bridges");
    let raw: Vec<Value> = if !listed.is_null() {
        let Value::Array(items) = listed else {
            bail!("bridges must be a list of interface names");
        };
        items.clone()
    } else {
        vec![g(payload, "bridge").clone()]
    };
    if raw.len() > MAX_BRIDGES {
        bail!("at most {MAX_BRIDGES} bridges");
    }
    let mut names = Vec::new();
    for item in raw {
        let name = iface_name(&js::text(&item), "bridge")?;
        if !names.contains(&name) {
            names.push(name);
        }
    }
    if names.is_empty() {
        bail!("bridge is required");
    }
    Ok(names)
}

/// `dns_local_status`: whether DNS Core serves each bridge now, so the page
/// can offer `local` only where it works. `bound` means a listener on the
/// bridge answers; a profile's own apply asks for its gateway address.
pub(crate) fn status_action(host: &Host, payload: &Value) -> Result<Value> {
    let names = payload_bridges(payload)?;
    let dns = read_dns_core(host);
    let mut bridges = Map::new();
    for name in names {
        let view = view_bridge(&dns, &name);
        let listening = |v6: bool| -> Vec<String> {
            view.listeners
                .iter()
                .filter(|listener| listener.listening)
                .filter(|listener| match listener.address {
                    IpAddr::V4(v4) => !v6 && !v4.is_unspecified() && !v4.is_loopback() && !v4.is_multicast(),
                    IpAddr::V6(address) => {
                        v6 && !is_link_local(&address)
                            && !address.is_loopback()
                            && !address.is_unspecified()
                            && !address.is_multicast()
                            && address.to_ipv4_mapped().is_none()
                    }
                })
                .map(|listener| listener.address.to_string())
                .collect()
        };
        let ipv4_list = listening(false);
        let ipv6_list = listening(true);
        let bound = !ipv4_list.is_empty() || !ipv6_list.is_empty();
        let (code, reason) = if !view.managed {
            (view.code.to_string(), view.reason.clone())
        } else if !bound {
            let error = view.listeners.iter().map(|listener| listener.error.as_str()).find(|error| !error.is_empty()).unwrap_or("");
            let reason = match (view.listeners.is_empty(), error.is_empty()) {
                (true, _) => format!("DNS Core is not listening on {name} yet: the bridge has no address."),
                (false, true) => format!("DNS Core is not listening on {name} yet."),
                (false, false) => format!("DNS Core is not listening on {name}: {error}."),
            };
            ("not_bound".to_string(), reason)
        } else {
            (String::new(), String::new())
        };
        bridges.insert(
            name.clone(),
            json!({
                "available": view.managed && bound, "managed": view.managed, "bound": bound, "code": code, "reason": reason,
                "ipv4": ipv4_list, "ipv6": ipv6_list,
            }),
        );
    }
    let state = if !dns.provider { "not_installed".to_string() } else { js::text(g(&dns.status, "state")) };
    Ok(json!({"provider": dns.provider, "state": state, "bridges": bridges}))
}
