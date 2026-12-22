//! Native steering (DESIGN-V2.md §2.1). Every applied VPN exit is declared as
//! an egress target (64000 + slot); the vpn_steer hook runs at pre_forward
//! with `flow_cache: "new_flows"` (preserving TC flow_cache on steered LAN
//! interfaces) and pulls new flows into an exit by ingress interface, source
//! MAC or source prefix. Traffic statistics are read per exit from
//! `dataplane.egressTargets.list()`.
//!
//! The plan is one record of the `steering` resource. It compiles into the
//! vpn_steer maps; a sync writes the difference to the maps, turns the steer
//! hook on or off and evicts the flows of the clients whose choice changed.
//! steer_config[0] holds the generation last written: an object reloaded
//! with empty maps reads 0 and the map check writes everything again. The
//! destinations that skip the exits are a table of their own (direct.rs).
//!
//! A bridge with ports is steered at its ports: Veer Core takes a bridge's
//! Egress NAT at the ports, so IPv4 bound for the uplink never reaches the
//! bridge itself. steer_ports gives each such port the bridge's MAC; the hook
//! steers there only frames addressed to the router, never those the bridge
//! switches between two LAN devices.
//!
//! steer_own_v6 holds the router's own global IPv6 addresses there: what a
//! client sends to them, such as its DNS queries, is not dropped where its
//! IPv6 is blocked.
//!
//! Which clients use which exit is published as the `steering_assignments`
//! resource, for the resolver of the router: a query to the router itself is
//! no forwarded traffic, so the hook cannot send it anywhere (dns_core asks
//! the DNS servers of the client's exit instead).

use std::collections::{BTreeMap, BTreeSet};

use veer_plugin::js::{self, get as g, truthy};
use veer_plugin::{json, Result, Value};

use crate::direct;
use crate::{fail, flag, iface, is_legacy, own_link_name, prefix, profile_key, text, u32hex, Ctx, Leases};

pub(crate) const OBJECT: &str = "vpn_steer";
pub(crate) const HOOK: &str = "steer";
/// Legacy hook removed when vpn_steer migrated to flow_cache = "new_flows".
/// Kept only so upgrades remove any leftover hook_bindings entry.
const LEGACY_HOOK_REPLY: &str = "steer-reply";
pub(crate) const FLOW_CACHE_MODE: &str = "new_flows";
pub(crate) const RESOURCE: &str = "steering";
pub(crate) const PLAN: &str = "plan";
pub(crate) const TARGETS: &str = "egress_target_plans";
/// Which clients use which exit, for other plugins to read: one record.
pub(crate) const ASSIGNMENTS: &str = "steering_assignments";
pub(crate) const ASSIGNED: &str = "current";
/// vpn_core's egress target IDs: 64000 + slot. 64999 is never declared, so a
/// rule whose exit is missing selects a target that does not exist and Veer
/// Core drops its packets.
pub(crate) const EGRESS_BASE: u64 = 64000;
pub(crate) const BLACKHOLE: u64 = 64999;
pub(crate) const MAX_RULES: usize = 256;
pub(crate) const MAX_BYPASS: usize = 64;
pub(crate) const MAX_INTERFACES: usize = 8;
const F_DIRECT: u64 = 1;
const F_BLOCK_V6: u64 = 2;
const F_ROUTE_V6: u64 = 4;
const MAPS: [&str; 6] = ["steer_ifaces", "steer_macs", "steer_src_v4", "steer_src_v6", "steer_ports", OWN_V6];
const OWN_V6: &str = "steer_own_v6";
/// What steer_own_v6 holds at most.
const MAX_OWN_V6: usize = 256;
pub(crate) const CONFIG_MAP: &str = "steer_config";
const STATE_KEY: &str = "steer_state";
pub(crate) const TX_LIMIT: usize = 256;
/// More changed clients than this are evicted per steered interface: one
/// flow-table walk each instead of one per client.
const EVICT_EACH_MAX: usize = 32;
/// The place of the MAC and source rules, next to "if:<name>" of each
/// interface rule.
const SCOPE: &str = "scope";
const REMARK_MAX: usize = 64;

fn invalid(message: &str) -> veer_plugin::Error {
    fail("steer_invalid", message)
}

fn u64hex(n: u64) -> String {
    (0..8).map(|i| format!("{:02x}", (n >> (i * 8)) & 255)).collect()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub(crate) fn fnv64(text: &str) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in text.bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

fn fnv(text: &str) -> String {
    format!("{:016x}", fnv64(text))
}

/// aa:bb:cc:dd:ee:ff, lowercase; accepts '-' separators. A source MAC is
/// never multicast or zero.
pub(crate) fn mac(value: &Value) -> Result<String> {
    let raw = js::string(js::or(value, &json!(""))).trim().to_lowercase().replace('-', ":");
    let parts: Vec<&str> = raw.split(':').collect();
    if parts.len() != 6 || !parts.iter().all(|p| p.len() == 2 && p.bytes().all(|b| b.is_ascii_hexdigit())) {
        return Err(invalid("Invalid MAC address"));
    }
    let first = u8::from_str_radix(parts[0], 16).unwrap_or(1);
    if first & 1 == 1 || parts.iter().all(|p| *p == "00") {
        return Err(invalid("A device MAC address cannot be multicast or zero"));
    }
    Ok(parts.join(":"))
}

fn lan_interface(value: &Value) -> Result<String> {
    let name = iface(value).map_err(|_| invalid("Invalid interface name"))?;
    if name == "lo" || own_link_name(&name) {
        return Err(invalid("Steering cannot use loopback or a VPN interface"));
    }
    Ok(name)
}

fn short_text(value: &Value, max: usize) -> Result<String> {
    let text = js::string(js::or(value, &json!(""))).trim().to_string();
    if text.chars().count() > max || text.chars().any(|c| c.is_control()) {
        return Err(invalid("Remark is too long or contains control characters"));
    }
    Ok(text)
}

/// The exits a rule may name: saved profiles that are exits.
pub(crate) fn exit_keys(profiles: &[Value]) -> BTreeSet<String> {
    profiles
        .iter()
        .filter(|r| {
            let role = text(g(r, "data"), "role");
            role.is_empty() || role == "exit"
        })
        .map(|r| text(r, "key").to_string())
        .collect()
}

/// Validates a whole steering plan. Legacy `group` / `next_group` fields from
/// pre-`new_flows` plans are accepted on input and omitted on save.
pub(crate) fn normalize(raw: &Value, _previous: &Value, exits: &BTreeSet<String>) -> Result<Value> {
    if !raw.is_object() {
        return Err(invalid("Steering plan must be an object"));
    }
    let list = |field: &str, max: usize| -> Result<Vec<Value>> {
        match g(raw, field) {
            Value::Null => Ok(Vec::new()),
            Value::Array(items) if items.len() <= max => Ok(items.clone()),
            Value::Array(_) => Err(fail("steer_limit", &format!("At most {max} {field}"))),
            _ => Err(invalid(&format!("{field} must be a list"))),
        }
    };
    let mut interfaces: Vec<String> = Vec::new();
    for v in list("interfaces", MAX_INTERFACES)? {
        let name = lan_interface(&v)?;
        if !interfaces.contains(&name) {
            interfaces.push(name);
        }
    }
    let mut bypass: Vec<String> = Vec::new();
    for v in list("bypass", MAX_BYPASS)? {
        let p = prefix(&v, false).map_err(|_| invalid("Invalid bypass prefix"))?;
        if !bypass.contains(&p.text) {
            bypass.push(p.text);
        }
    }
    let rules_in = list("rules", MAX_RULES)?;
    let mut ids: BTreeSet<String> = BTreeSet::new();
    for r in &rules_in {
        if truthy(g(r, "id")) {
            ids.insert(js::string(g(r, "id")));
        }
    }
    let mut next_id = 1;
    let mut seen = BTreeSet::new();
    let mut rules = Vec::new();
    for r in &rules_in {
        if !r.is_object() {
            return Err(invalid("Each rule must be an object"));
        }
        let id = if truthy(g(r, "id")) {
            crate::token(g(r, "id")).map_err(|_| invalid("Rule id must be a lowercase identifier"))?
        } else {
            while ids.contains(&format!("r{next_id}")) {
                next_id += 1;
            }
            let id = format!("r{next_id}");
            ids.insert(id.clone());
            id
        };
        let kind = js::string(g(r, "match"));
        let value = match kind.as_str() {
            "interface" => lan_interface(g(r, "value"))?,
            "mac" => mac(g(r, "value"))?,
            "source" => prefix(g(r, "value"), false).map_err(|_| invalid("Invalid source address or prefix"))?.text,
            _ => return Err(invalid("match must be interface, mac or source")),
        };
        if !seen.insert((kind.clone(), value.clone())) {
            return Err(fail("steer_duplicate", &format!("Duplicate rule for {kind} {value}")));
        }
        let action = js::string(js::or(g(r, "action"), &json!("exit")));
        let mut rule = json!({"id": id, "match": kind, "value": value, "action": action, "enabled": !js::is_false(g(r, "enabled"))});
        match action.as_str() {
            "exit" => {
                let exit = profile_key(g(r, "exit")).map_err(|_| invalid("Select an exit for the rule"))?;
                if !exits.contains(&exit) {
                    return Err(fail("steer_exit_unknown", &format!("Exit {exit} is not a saved VPN exit")));
                }
                let ipv6 = js::string(js::or(g(r, "ipv6"), &json!("block")));
                if !matches!(ipv6.as_str(), "block" | "allow" | "route") {
                    return Err(invalid("ipv6 must be block, route or allow"));
                }
                rule["exit"] = json!(exit);
                rule["ipv6"] = json!(ipv6);
            }
            "direct" => {}
            _ => return Err(invalid("action must be exit or direct")),
        }
        let remark = short_text(g(r, "remark"), REMARK_MAX)?;
        if !remark.is_empty() {
            rule["remark"] = json!(remark);
        }
        rules.push(rule);
    }
    let scoped = rules.iter().any(|r| flag(r, "enabled") && text(r, "match") != "interface");
    if scoped && interfaces.is_empty() {
        return Err(fail("steer_interfaces_required", "Select the LAN interfaces that MAC and source rules apply on"));
    }
    let mut plan = json!({"interfaces": interfaces, "bypass": bypass, "rules": rules});
    let sets = direct::normalize(g(raw, "bypass_sets"))?;
    if !sets.is_empty() {
        plan["bypass_sets"] = json!(sets);
    }
    Ok(plan)
}

/// An applied exit: its egress target and WAN boundary.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Exit {
    pub egress_id: u64,
    pub local: String,
    /// Its target declares IPv6 route mode (`routes_ipv6`).
    pub route_v6: bool,
}

pub(crate) fn exits(leases: &Leases, ipv6_route: bool) -> BTreeMap<String, Exit> {
    leases
        .iter()
        .filter(|(_, lease)| flag(lease, "active") && !is_legacy(lease))
        .filter_map(|(key, lease)| {
            let plan = g(lease, "plan");
            let slot = js::number(g(plan, "slot"));
            let local = text(plan, "local");
            ((1.0..=8.0).contains(&slot) && !local.is_empty())
                .then(|| (key.clone(), Exit { egress_id: EGRESS_BASE + slot as u64, local: local.to_string(), route_v6: routes_ipv6(plan, ipv6_route) }))
        })
        .collect()
}

/// Whether an exit's egress target declares IPv6 route mode: the host has it
/// (SDK v33) and the exit carries IPv6 (a TUN or proxy core, or an IPv6
/// address of its own). The host ignores a target without it for IPv6.
fn routes_ipv6(plan: &Value, ipv6_route: bool) -> bool {
    let has_v6 = js::array(g(plan, "addresses")).iter().any(|a| prefix(a, false).ok().map(|p| p.family == '6').unwrap_or(false));
    ipv6_route && (matches!(text(plan, "driver"), "mihomo" | "sing_box" | "xray" | "tun") || has_v6)
}

/// The egress target record of an applied exit. When the host supports SDK v33
/// IPv6 route mode (`dataplane.egress_targets.ipv6_route.v1`), TUN/proxy exits
/// (and dual-stack WireGuard exits) declare `"ipv6": {"mode": "route"}` so
/// rules with `ipv6: "route"` can steer native IPv6 through the VPN exit.
pub(crate) fn target_record(key: &str, lease: &Value, ipv6_route: bool, tcp_listener: bool) -> Value {
    let plan = g(lease, "plan");
    let addrs = js::array(g(plan, "addresses"));
    let source = addrs
        .iter()
        .filter_map(|a| prefix(a, false).ok().filter(|p| p.family == '4').map(|_| js::string(a).split('/').next().unwrap_or("").to_string()))
        .next()
        .unwrap_or_default();
    let mut rec = json!({
        "egress_id": EGRESS_BASE + js::number(g(plan, "slot")) as u64,
        "out_interface": plan["local"],
        "out_source_ip": source,
        "redirect_mode": "prepared_l2",
        "remark": format!("VPN {key}")
    });
    if routes_ipv6(plan, ipv6_route) {
        rec["ipv6"] = json!({"mode": "route"});
    }
    // Without an answer there, TCP leaves by the TUN like the rest.
    if let Some(port) = g(plan, "tcp_port").as_u64().filter(|_| tcp_listener) {
        rec["tcp_listener_port"] = json!(port);
    }
    rec
}

/// The interfaces flows enter by, name -> ifindex.
pub(crate) type Place = BTreeMap<String, u64>;

/// A LAN interface as steering binds it.
#[derive(Clone, Default, Debug)]
pub(crate) struct Lan {
    pub ifindex: u64,
    /// A bridge's MAC, as 12 hex digits, when it has ports.
    pub mac: String,
    /// A bridge's ports (name, ifindex), by name.
    pub ports: Vec<(String, u64)>,
    /// Who has the router's addresses there, the interface or the bridge it
    /// is a port of, and the global IPv6 ones among them, as map keys.
    pub holders: Vec<String>,
    pub own_v6: Vec<String>,
}

impl Lan {
    /// Where the hook runs for this interface: its ports, or itself.
    fn bound(&self, name: &str) -> Vec<String> {
        if self.ports.is_empty() {
            vec![name.to_string()]
        } else {
            self.ports.iter().map(|p| p.0.clone()).collect()
        }
    }

    /// The interface and its ports: a flow records the port it entered by.
    fn place(&self, name: &str) -> Place {
        std::iter::once((name.to_string(), self.ifindex)).chain(self.ports.iter().cloned()).collect()
    }
}

/// The maps, hook interfaces and per-client signatures a plan compiles to.
#[derive(Default, Debug)]
pub(crate) struct Compiled {
    pub entries: BTreeMap<(String, String), String>,
    pub steer: Vec<String>,
    /// Evict selector ("mac:…", "ip:…", "if:…") -> signature of the choice.
    pub selectors: BTreeMap<String, String>,
    /// Where the clients of the selectors enter: each "if:…" and SCOPE.
    pub places: BTreeMap<String, Place>,
    /// The signatures as versions up to 0.22.2 made them, with the names of
    /// the interfaces in them.
    pub legacy: BTreeMap<String, String>,
    /// Interfaces of rules that exist but are not present now.
    pub missing: Vec<String>,
    /// Exits of enabled rules that are not applied: their devices are dropped.
    pub missing_exits: Vec<String>,
    /// The interfaces whose addresses are in steer_own_v6.
    pub holders: BTreeSet<String>,
}

/// The steer_own_v6 key of an address the hook would drop packets to: a
/// global unicast one (2000::/3).
pub(crate) fn own_v6_key(address: &str) -> Option<String> {
    let bytes = address.split('/').next()?.parse::<std::net::Ipv6Addr>().ok()?.octets();
    (bytes[0] & 0xe0 == 0x20).then(|| hex(&bytes))
}

fn lpm_key(p: &crate::Prefix) -> String {
    format!("{}{}", u32hex(p.bits as u64), hex(&p.bytes))
}

pub(crate) fn compile(plan: &Value, exits: &BTreeMap<String, Exit>, lan: &dyn Fn(&str) -> Option<Lan>) -> Compiled {
    let mut out = Compiled::default();
    // One lookup per name; a bridge's ports get its MAC in steer_ports.
    let mut seen: BTreeMap<String, Option<Lan>> = BTreeMap::new();
    let mut resolve = |out: &mut Compiled, name: &str| -> Option<Lan> {
        let found = seen.entry(name.to_string()).or_insert_with(|| lan(name)).clone();
        if let Some(l) = &found {
            for (_, index) in &l.ports {
                out.entries.insert(("steer_ports".to_string(), u32hex(*index)), format!("{}0000", l.mac));
            }
            if out.holders.insert(name.to_string()) {
                out.holders.extend(l.holders.iter().cloned());
                let room = MAX_OWN_V6.saturating_sub(out.entries.keys().filter(|(map, _)| map == OWN_V6).count());
                out.entries.extend(l.own_v6.iter().take(room).map(|key| ((OWN_V6.to_string(), key.clone()), u32hex(1))));
            }
        }
        found
    };
    let rules: Vec<Value> = js::array(g(plan, "rules")).into_iter().filter(|r| flag(r, "enabled")).collect();
    if !rules.iter().any(|r| text(r, "action") == "exit") {
        // Direct rules only exclude devices from exit rules.
        return out;
    }
    let interfaces: Vec<String> = js::array(g(plan, "interfaces")).iter().map(js::string).collect();
    let mut steer: BTreeSet<String> = BTreeSet::new();
    let mut scope_bound: BTreeSet<String> = BTreeSet::new();
    if rules.iter().any(|r| text(r, "match") != "interface") {
        for name in &interfaces {
            if let Some(l) = resolve(&mut out, name) {
                scope_bound.extend(l.bound(name));
                out.places.entry(SCOPE.to_string()).or_default().extend(l.place(name));
            } else if !out.missing.contains(name) {
                out.missing.push(name.clone());
            }
        }
    }
    let scope = scope_bound.iter().cloned().collect::<Vec<_>>().join(",");
    let bypass_sig = direct::of(plan).signature();
    for r in &rules {
        let (egress, flags) = if text(r, "action") == "direct" {
            (0, F_DIRECT)
        } else {
            let exit = exits.get(text(r, "exit"));
            if exit.is_none() && !out.missing_exits.iter().any(|k| k == text(r, "exit")) {
                out.missing_exits.push(text(r, "exit").to_string());
            }
            // The host ignores IPv6 on a target without route mode, so a
            // route rule whose exit cannot carry IPv6 blocks it rather than
            // letting it leave by the default WAN.
            let v6_flag = match text(r, "ipv6") {
                "allow" => 0,
                "route" if exit.is_some_and(|e| e.route_v6) => F_ROUTE_V6,
                _ => F_BLOCK_V6,
            };
            (exit.map(|e| e.egress_id).unwrap_or(BLACKHOLE), v6_flag)
        };
        let choice = format!("{}{}{}{}", u32hex(egress), u32hex(0), u32hex(flags), u32hex(0));
        let value = text(r, "value");
        let (map, key, selector, rule_scope) = match text(r, "match") {
            "interface" => {
                let Some(l) = resolve(&mut out, value) else {
                    if !out.missing.iter().any(|m| m == value) {
                        out.missing.push(value.to_string());
                    }
                    continue;
                };
                steer.extend(l.bound(value));
                for (_, index) in &l.ports {
                    out.entries.insert(("steer_ifaces".to_string(), u32hex(*index)), choice.clone());
                }
                out.places.insert(format!("if:{value}"), l.place(value));
                ("steer_ifaces", u32hex(l.ifindex), format!("if:{value}"), l.bound(value).join(","))
            }
            "mac" => ("steer_macs", format!("{}0000", value.replace(':', "")), format!("mac:{value}"), scope.clone()),
            _ => {
                let Ok(p) = prefix(&json!(value), false) else {
                    continue;
                };
                let map = if p.family == '4' { "steer_src_v4" } else { "steer_src_v6" };
                (map, lpm_key(&p), format!("ip:{value}"), scope.clone())
            }
        };
        out.entries.insert((map.to_string(), key), choice.clone());
        // The choice alone: the interfaces it is taken at are the rule's
        // place, so a port that comes or goes moves only its own flows.
        let bypass = if flags & F_DIRECT != 0 { String::new() } else { format!("|{bypass_sig}") };
        out.legacy.insert(selector.clone(), fnv(&format!("{choice}|{rule_scope}{bypass}")));
        out.selectors.insert(selector, fnv(&format!("{choice}{bypass}")));
    }
    if rules.iter().any(|r| text(r, "match") != "interface") {
        steer.extend(scope_bound);
    }
    out.steer = steer.into_iter().collect();
    out
}

/// The `steering_assignments` record of a plan: what vpn_steer does with a
/// client, in words. A client is one that enters by one of `interfaces`; of
/// `clients` its MAC decides first, then the longest prefix its address is
/// in, then the interface it enters by. An empty `exit` is the default
/// uplink. An exit that is not applied has no `interface`: its clients reach
/// nothing until it is. `dns` are the servers to ask over the interface.
pub(crate) fn assignments(plan: &Value, exits: &BTreeMap<String, Exit>, dns: &dyn Fn(&str) -> Vec<String>) -> Value {
    let rules: Vec<Value> = js::array(g(plan, "rules")).into_iter().filter(|r| flag(r, "enabled")).collect();
    let exit_of = |rule: &Value| if text(rule, "action") == "direct" { String::new() } else { text(rule, "exit").to_string() };
    let named: BTreeSet<String> = rules.iter().map(exit_of).filter(|key| !key.is_empty()).collect();
    if named.is_empty() {
        return json!({"interfaces": [], "clients": [], "exits": []});
    }
    // The hook runs, and looks at MACs and addresses, on the interfaces of
    // interface rules, too.
    let mut interfaces: BTreeSet<String> = rules.iter().filter(|r| text(r, "match") == "interface").map(|r| text(r, "value").to_string()).collect();
    if rules.iter().any(|r| text(r, "match") != "interface") {
        interfaces.extend(js::array(g(plan, "interfaces")).iter().map(js::string));
    }
    let clients: Vec<Value> = rules.iter().map(|r| json!({"match": r["match"], "value": r["value"], "exit": exit_of(r)})).collect();
    let exits: Vec<Value> = named
        .iter()
        .map(|key| match exits.get(key) {
            Some(exit) => json!({"key": key, "interface": exit.local, "dns": dns(key)}),
            None => json!({"key": key, "interface": "", "dns": []}),
        })
        .collect();
    json!({"interfaces": interfaces, "clients": clients, "exits": exits})
}

/// Whether a record of assignments has clients.
fn steers(record: &Value) -> bool {
    !js::array(g(record, "clients")).is_empty()
}

/// What a sync left in KV: the generation in steer_config, and the
/// signatures and places it evicted against.
#[derive(Default)]
struct Saved {
    generation: u64,
    selectors: BTreeMap<String, String>,
    /// None in a state of a version up to 0.22.2.
    places: Option<BTreeMap<String, Place>>,
}

impl Saved {
    fn load(ctx: &Ctx) -> Result<Saved> {
        let state = ctx.host.kv_get(STATE_KEY)?.map(|r| g(&r, "data").clone()).unwrap_or(Value::Null);
        let generation = js::number(g(&state, "generation"));
        let fields = |value: &Value| value.as_object().cloned().unwrap_or_default();
        let place = |value: &Value| fields(value).iter().filter_map(|(name, index)| Some((name.clone(), index.as_u64()?))).collect();
        Ok(Saved {
            generation: if generation.is_finite() && generation > 0.0 { generation as u64 } else { 0 },
            selectors: fields(g(&state, "selectors")).iter().map(|(k, v)| (k.clone(), js::string(v))).collect(),
            places: g(&state, "places").as_object().map(|places| places.iter().map(|(k, v)| (k.clone(), place(v))).collect()),
        })
    }

    /// Reads a state without places as one that has them: a signature that
    /// still describes the plan is the current one, so that an upgrade moves
    /// no flows.
    fn upgraded(mut self, c: &Compiled) -> Saved {
        if self.places.is_none() {
            for (selector, sig) in &mut self.selectors {
                if c.legacy.get(selector) == Some(sig) {
                    *sig = c.selectors[selector].clone();
                }
            }
            self.places = Some(c.places.clone());
        }
        self
    }
}

pub(crate) fn not_loaded(err: &veer_plugin::Error) -> bool {
    err.to_string().contains("plugin runtime target is not loaded")
}

impl<'a> Ctx<'a> {
    pub(crate) fn steer_plan(&self) -> Result<Value> {
        Ok(self.host.resources_get(RESOURCE, PLAN)?.map(|r| g(&r, "data").clone()).filter(Value::is_object).unwrap_or(json!({})))
    }

    /// A LAN interface and, for a bridge, its ports. The link list is read
    /// only for a bridge, at most once per `links`, which keeps its error.
    fn lan_link(&self, name: &str, links: &std::cell::OnceCell<Result<Vec<Value>>>) -> Option<Lan> {
        let info = self.host.call("net.link.get", json!([name])).ok()?;
        let index = js::number(g(&info, "ifindex"));
        if !(index.is_finite() && index > 0.0) {
            return None;
        }
        let mut lan = Lan { ifindex: index as u64, holders: vec![name.to_string()], ..Lan::default() };
        let own = |link: &Value| -> Vec<String> { js::array(g(link, "addresses")).iter().filter_map(|address| own_v6_key(&js::string(address))).collect() };
        lan.own_v6 = own(&info);
        let master = text(&info, "master_name");
        if !master.is_empty() {
            lan.own_v6.extend(self.host.call("net.link.get", json!([master])).map(|link| own(&link)).unwrap_or_default());
            lan.holders.push(master.to_string());
        }
        let mac = js::string(js::or(g(&info, "mac"), &json!(""))).to_lowercase().replace(':', "");
        if text(&info, "kind") != "bridge" || mac.len() != 12 || !mac.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Some(lan);
        }
        let Ok(list) = links.get_or_init(|| Ok(js::array(&self.host.call("net.link.list", json!([]))?))) else {
            return Some(lan);
        };
        let mut ports: Vec<(String, u64)> = list
            .iter()
            .filter(|l| text(l, "master_name") == name && !text(l, "name").is_empty())
            .map(|l| (text(l, "name").to_string(), js::number(g(l, "ifindex"))))
            .filter(|(_, i)| i.is_finite() && *i > 0.0)
            .map(|(n, i)| (n, i as u64))
            .collect();
        ports.sort();
        if !ports.is_empty() {
            lan.mac = mac;
            lan.ports = ports;
        }
        Some(lan)
    }

    pub(crate) fn compile_plan(&self, plan: &Value, exits: &BTreeMap<String, Exit>) -> Result<Compiled> {
        let links = std::cell::OnceCell::new();
        let compiled = compile(plan, exits, &|name| self.lan_link(name, &links));
        // Without the list every bridge looks as if it had lost its ports.
        match links.into_inner() {
            Some(Err(err)) => Err(err),
            _ => Ok(compiled),
        }
    }

    /// Declares one egress target per applied exit and removes the rest, in
    /// one transaction that applies the dataplane once.
    fn sync_targets(&self, leases: &Leases) -> Result<()> {
        let mut want = BTreeMap::new();
        for (key, lease) in leases {
            if flag(lease, "active") && !is_legacy(lease) && js::number(g(g(lease, "plan"), "slot")) >= 1.0 {
                want.insert(key.clone(), target_record(key, lease, self.ipv6_route, self.tcp_listener));
            }
        }
        let mut ops = Vec::new();
        for record in self.host.resources_list(TARGETS)? {
            let key = text(&record, "key").to_string();
            match want.get(&key) {
                None => ops.push(json!({"op": "delete", "resource": TARGETS, "key": key})),
                Some(data) => {
                    if !js::is_false(g(&record, "enabled")) && js::stable_json(g(&record, "data")) == js::stable_json(data) {
                        want.remove(&key);
                    }
                }
            }
        }
        for (key, data) in want {
            ops.push(json!({"op": "set", "resource": TARGETS, "key": key, "data": data, "enabled": true}));
        }
        if !ops.is_empty() {
            self.host.call("resources.transaction", json!([ops, {"apply": true}]))?;
        }
        Ok(())
    }

    fn steer_bindings(&self, c: &Compiled) -> Result<()> {
        if self.host.resources_get("hook_bindings", LEGACY_HOOK_REPLY)?.is_some() {
            self.host.resources_delete("hook_bindings", LEGACY_HOOK_REPLY)?;
        }
        let data = json!({"hook_id": HOOK, "interfaces": &c.steer});
        let enabled = !c.steer.is_empty();
        if let Some(current) = self.host.resources_get("hook_bindings", HOOK)? {
            if !js::is_false(g(&current, "enabled")) == enabled && (!enabled || js::stable_json(g(&current, "data")) == js::stable_json(&data)) {
                return Ok(());
            }
        } else if !enabled {
            return Ok(());
        }
        self.host.call("resources.set", json!(["hook_bindings", HOOK, data, enabled, true]))?;
        Ok(())
    }

    fn scan(&self, map: &str) -> Result<BTreeMap<String, String>> {
        let mut out = BTreeMap::new();
        let mut cursor = String::new();
        for _ in 0..64 {
            let page = self.host.call("ebpf.mapScan", json!([OBJECT, map, {"cursor": cursor, "limit": 256}]))?;
            for entry in js::array(g(&page, "entries")) {
                out.insert(js::string(g(&entry, "key")).to_lowercase(), js::string(g(&entry, "value")).to_lowercase());
            }
            cursor = js::string(js::or(g(&page, "cursor"), &json!("")));
            if js::is_true(g(&page, "done")) || cursor.is_empty() {
                break;
            }
        }
        Ok(out)
    }

    fn sentinel(&self) -> Result<u64> {
        let value = self.host.call("ebpf.mapGet", json!([OBJECT, CONFIG_MAP, u32hex(0)]))?;
        let text = js::string(js::or(&value, &json!("")));
        let mut n = 0u64;
        for i in (0..text.len().min(16)).step_by(2).rev() {
            n = (n << 8) | u64::from_str_radix(&text[i..i + 2], 16).unwrap_or(0);
        }
        Ok(n)
    }

    /// Writes the difference between the maps and the plan: puts first, then
    /// deletes, then the generation, at most 256 operations per transaction.
    fn write_steer_maps(&mut self, c: &Compiled, generation: u64) -> Result<u64> {
        // Nothing was ever written and nothing is wanted: a plugin that does
        // not steer never touches the object.
        if c.entries.is_empty() && generation == 0 {
            self.st.steer_written = Some(BTreeMap::new());
            self.st.steer_generation = 0;
            return Ok(0);
        }
        if generation > 0 && self.st.steer_written.as_ref() == Some(&c.entries) && self.sentinel().ok() == Some(generation) {
            return Ok(generation);
        }
        let mut puts = Vec::new();
        let mut deletes = Vec::new();
        for map in MAPS {
            let current = self.scan(map)?;
            for ((m, key), value) in c.entries.range((map.to_string(), String::new())..) {
                if m != map {
                    break;
                }
                if current.get(key) != Some(value) {
                    puts.push(json!({"op": "put", "object": OBJECT, "map": map, "key": key, "value": value}));
                }
            }
            for key in current.keys() {
                if !c.entries.contains_key(&(map.to_string(), key.clone())) {
                    deletes.push(json!({"op": "delete", "object": OBJECT, "map": map, "key": key}));
                }
            }
        }
        let current = self.sentinel().unwrap_or(0);
        if puts.is_empty() && deletes.is_empty() && current == generation {
            // A new worker instance found the maps as they were left.
            self.st.steer_written = Some(c.entries.clone());
            self.st.steer_generation = generation;
            return Ok(generation);
        }
        // An empty plan goes back to generation 0: nothing left to check.
        let next = if c.entries.is_empty() { 0 } else { generation.max(current) + 1 };
        let mut ops = puts;
        ops.extend(deletes);
        ops.push(json!({"op": "put", "object": OBJECT, "map": CONFIG_MAP, "key": u32hex(0), "value": u64hex(next)}));
        for chunk in ops.chunks(TX_LIMIT) {
            self.host.call("ebpf.mapTransaction", json!([{"operations": chunk}]))?;
        }
        self.st.steer_written = Some(c.entries.clone());
        self.st.steer_generation = next;
        Ok(next)
    }

    /// Brings targets, maps, hooks and flows in line with the plan and the
    /// applied exits. Cheap when nothing changed. A failure is made up for by
    /// the map check.
    pub(crate) fn steer_sync(&mut self) -> Result<()> {
        let outcome = self.steer_sync_once();
        self.st.steer_failed = outcome.as_ref().err().map(|err| err.to_string());
        if outcome.is_err() {
            self.st.steer_written = None;
        }
        outcome
    }

    fn steer_sync_once(&mut self) -> Result<()> {
        let leases = self.all_leases()?;
        self.sync_targets(&leases)?;
        let plan = self.steer_plan()?;
        let applied = exits(&leases, self.ipv6_route);
        let compiled = self.compile_plan(&plan, &applied)?;
        let saved = Saved::load(self)?;
        let generation = saved.generation;
        let active = !compiled.steer.is_empty();
        // Maps before hooks, so a hook never runs on maps of an older plan;
        // an object that is not loaded yet gets its maps after the hooks.
        let written = match self.write_steer_maps(&compiled, generation) {
            Ok(n) => Some(n),
            Err(err) if not_loaded(&err) => None,
            Err(err) => return Err(err),
        };
        self.st.steer_holders = compiled.holders.clone();
        // The hook that runs has the new maps now, whatever fails below.
        if written.is_some() {
            self.publish_assignments(&plan, &applied);
        }
        // Without its direct table the hook still runs: every destination
        // then goes through the exit until the table is in place.
        let destinations = direct::of(&plan);
        let mut direct = self.direct_sync(&destinations);
        self.steer_bindings(&compiled)?;
        let next = match written {
            Some(n) => n,
            None if active => self.write_steer_maps(&compiled, generation)?,
            None => {
                // No hook and no object: the next sync that turns a hook on
                // writes the maps.
                self.st.steer_written = Some(compiled.entries.clone());
                generation
            }
        };
        if direct.as_ref().is_err_and(not_loaded) {
            direct = if active { self.direct_sync(&destinations) } else { Ok(false) };
        }
        self.st.steer_active = active;
        self.proxy_share(active, &destinations);
        self.publish_assignments(&plan, &applied);
        let egress: Vec<u64> = applied.values().map(|e| e.egress_id).collect();
        let current = next == generation && saved.selectors == compiled.selectors && saved.places.as_ref() == Some(&compiled.places);
        self.steer_evict(&saved.upgraded(&compiled), &compiled, &egress);
        if !current {
            self.host.kv_set(STATE_KEY, &json!({"generation": next, "selectors": compiled.selectors, "places": compiled.places}))?;
        }
        direct.map(|_| ())
    }

    /// Writes the assignments when they changed. Steering works without, so a
    /// failure is no error; the map check tries again.
    fn publish_assignments(&mut self, plan: &Value, exits: &BTreeMap<String, Exit>) {
        let dns = |key: &str| self.health_config(key).map(|c| js::array(g(&c, "resolvers")).iter().map(js::string).collect()).unwrap_or_default();
        let record = assignments(plan, exits, &dns);
        if self.st.steer_published.as_ref() != Some(&record) {
            self.write_assignments(record);
        }
    }

    fn write_assignments(&mut self, record: Value) {
        let outcome = (|| -> Result<bool> {
            // Whoever never steered a client gets no record.
            if !steers(&record) && self.host.resources_get(ASSIGNMENTS, ASSIGNED)?.is_none() {
                return Ok(false);
            }
            // The host leaves an equal record alone, and tells nobody.
            self.host.resources_set(ASSIGNMENTS, ASSIGNED, &record, true)?;
            Ok(true)
        })();
        match outcome {
            Ok(written) => {
                self.st.steer_published = Some(record);
                self.st.steer_unverified |= written;
            }
            Err(err) => {
                self.st.steer_published = None;
                self.st.steer_unverified = true;
                self.host.warn(&format!("The steering assignments could not be published: {err}"));
            }
        }
    }

    /// Writes the assignments again when they are not what was written last:
    /// that is what the maps have, also while syncs fail. When a reconcile
    /// pass fails, be it by another plugin, the host takes back what was
    /// written in it, and tells nobody; the maps stay.
    fn check_assignments(&mut self) -> Result<()> {
        let stored = self.host.resources_get(ASSIGNMENTS, ASSIGNED)?.filter(|r| !js::is_false(g(r, "enabled"))).map(|r| g(&r, "data").clone());
        let Some(published) = &self.st.steer_published else {
            return self.republish_assignments();
        };
        let intact = match &stored {
            Some(stored) => stored == published,
            None => !steers(published),
        };
        if intact {
            self.st.steer_unverified = false;
        } else {
            self.write_assignments(published.clone());
        }
        Ok(())
    }

    /// The DNS servers of an exit changed: they are part of the assignments.
    pub(crate) fn republish_assignments(&mut self) -> Result<()> {
        let exits = exits(&self.all_leases()?, self.ipv6_route);
        let plan = self.steer_plan()?;
        self.publish_assignments(&plan, &exits);
        Ok(())
    }

    /// The hook goes with this instance: nobody is steered any more.
    pub(crate) fn withdraw_assignments(&mut self) {
        self.publish_assignments(&json!({}), &BTreeMap::new());
    }

    /// Whether the maps still hold what was last written; called by the map
    /// check timer. A reloaded object reads generation 0.
    pub(crate) fn steer_check(&mut self) -> Result<()> {
        if let Some(before) = self.st.steer_failed.take() {
            if let Err(err) = self.steer_sync() {
                if err.to_string() != before {
                    self.host.error(&format!("Steering sync failed: {err}"));
                }
                if self.st.steer_published.is_some() {
                    return self.check_assignments();
                }
            }
            return Ok(());
        }
        if self.st.steer_active || self.st.steer_unverified {
            self.check_assignments()?;
        }
        let known = self.st.steer_written.is_some();
        if known && (!self.st.steer_active || self.st.steer_generation == 0) {
            return Ok(());
        }
        if !known && Saved::load(self)?.generation == 0 {
            return Ok(());
        }
        let intact = known && self.sentinel().ok() == Some(self.st.steer_generation);
        if !intact {
            self.st.steer_written = None;
            if let Err(err) = self.steer_sync() {
                self.host.error(&format!("Steering map repair failed: {err}"));
            }
        }
        Ok(())
    }

    /// Whether an address event changes what steer_own_v6 has to hold. Most
    /// only renew the lifetime of an address.
    pub(crate) fn own_v6_changes(&self, event: &Value) -> bool {
        let payload = g(event, "payload");
        let operation = text(payload, "operation");
        if operation == "resync" {
            return self.st.steer_active;
        }
        if !self.st.steer_holders.contains(text(payload, "interface")) {
            return false;
        }
        let Some(key) = own_v6_key(text(payload, "address")) else {
            return false;
        };
        let held = self.st.steer_written.as_ref().is_some_and(|written| written.contains_key(&(OWN_V6.to_string(), key)));
        held == (operation == "delete")
    }

    /// Moves the flows of every client whose choice changed: they are
    /// sticky to the exit they started on. Where only the interfaces a rule
    /// is taken at changed, such as the ports of a bridge, it moves what
    /// entered by those that came or went and leaves the others alone. A
    /// large change evicts per interface and per VPN egress target instead.
    fn steer_evict(&self, old: &Saved, c: &Compiled, egress: &[u64]) {
        let nowhere = BTreeMap::new();
        let before = old.places.as_ref().unwrap_or(&nowhere);
        let entered = |places: &BTreeMap<String, Place>, group: &str| -> BTreeSet<u64> { places.get(group).into_iter().flat_map(|place| place.values().copied()).collect() };
        let (changed, kept): (BTreeSet<&String>, BTreeSet<&String>) =
            old.selectors.keys().chain(c.selectors.keys()).partition(|selector| old.selectors.get(*selector) != c.selectors.get(*selector));
        let many = changed.len() > EVICT_EACH_MAX;
        // Interfaces all of whose flows move, and clients by themselves.
        let mut interfaces: BTreeSet<u64> = BTreeSet::new();
        let mut filters: Vec<Value> = Vec::new();
        let client = |selector: &str| match selector.split_once(':') {
            Some(("mac", mac)) => Some(json!({"client_mac": mac})),
            Some(("ip", prefix)) => Some(json!({"client_ip": prefix})),
            _ => None,
        };
        for selector in &changed {
            match client(selector) {
                Some(filter) if !many => filters.push(filter),
                Some(_) => {}
                None => interfaces.extend(entered(before, selector).union(&entered(&c.places, selector))),
            }
        }
        if many {
            interfaces.extend(before.values().chain(c.places.values()).flat_map(|place| place.values()));
            // Flows of clients no rule steers any more, wherever they entered.
            filters.extend(egress.iter().map(|id| json!({"egress_id": id})));
        }
        for selector in kept.iter().filter(|selector| client(selector).is_none()) {
            interfaces.extend(entered(before, selector).symmetric_difference(&entered(&c.places, selector)));
        }
        let clients: Vec<Value> = kept.iter().filter_map(|selector| client(selector)).collect();
        let moved: Vec<u64> = entered(before, SCOPE).symmetric_difference(&entered(&c.places, SCOPE)).filter(|index| !interfaces.contains(index)).copied().collect();
        if clients.len() * moved.len() > EVICT_EACH_MAX {
            interfaces.extend(moved);
        } else {
            for index in &moved {
                filters.extend(clients.iter().cloned().map(|mut filter| {
                    filter["in_ifindex"] = json!(index);
                    filter
                }));
            }
        }
        // By index: an interface may be gone by now, and its name with it.
        filters.extend(interfaces.iter().map(|index| json!({"in_ifindex": index})));
        for filter in filters {
            if let Err(err) = self.host.call("dataplane.flows.evict", json!([filter])) {
                self.host.warn(&format!("Steering flow eviction failed: {err}"));
            }
        }
    }

    // ------------------------------------------------------------ actions

    pub(crate) fn steering_get(&self) -> Result<Value> {
        let plan = self.steer_plan()?;
        let leases = self.all_leases()?;
        let exits = exits(&leases, self.ipv6_route);
        let compiled = self.compile_plan(&plan, &exits)?;
        let targets = self.own_targets();
        let candidates: Vec<Value> = js::array(&self.host.call("net.link.list", json!([]))?)
            .into_iter()
            .filter(|l| {
                let name = text(l, "name");
                !name.is_empty() && name != "lo" && !own_link_name(name) && text(l, "kind") != "tuntap"
            })
            .map(|l| json!({"name": l["name"], "kind": js::or(g(&l, "kind"), &json!("")), "up": js::is_true(g(&l, "up"))}))
            .collect();
        let exit_list: Vec<Value> =
            exits.iter().map(|(key, e)| json!({"key": key, "egress_id": e.egress_id, "interface": e.local, "ipv6_route": e.route_v6})).collect();
        Ok(json!({"plan": plan, "exits": exit_list, "targets": targets, "interfaces": candidates, "missing": compiled.missing,
            "missing_exits": compiled.missing_exits, "active": !compiled.steer.is_empty(), "steer_interfaces": compiled.steer,
            "flow_cache": FLOW_CACHE_MODE, "ipv6_route_supported": self.ipv6_route, "direct": self.direct_view(&plan)?}))
    }

    fn own_targets(&self) -> Value {
        let list = self.host.call("dataplane.egressTargets.list", json!([])).unwrap_or(Value::Null);
        Value::Array(js::array(&list).into_iter().filter(|t| text(t, "plugin_id") == "vpn_core" || text(t, "plugin_id").is_empty()).collect())
    }

    pub(crate) fn steering_apply(&mut self, payload: &Value) -> Result<Value> {
        let previous = self.steer_plan()?;
        let profiles = self.host.resources_list("profiles")?;
        let plan = normalize(js::or(g(payload, "plan"), payload), &previous, &exit_keys(&profiles))?;
        self.direct_check_plan(&plan, &previous)?;
        if js::stable_json(&plan) != js::stable_json(&previous) {
            self.host.resources_set(RESOURCE, PLAN, &plan, true)?;
        }
        let synced = self.steer_sync();
        self.arm_steer_check()?;
        synced?;
        self.steering_get()
    }

    pub(crate) fn steering_stats(&self) -> Result<Value> {
        Ok(json!({
            "flow_cache": FLOW_CACHE_MODE,
            "rules": [],
            "targets": self.own_targets(),
            "at": crate::now()
        }))
    }
}
