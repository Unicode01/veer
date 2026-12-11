//! Native steering (DESIGN-V2.md §2.1). Every applied VPN exit is declared as
//! an egress target (64000 + slot); the vpn_steer hook pulls LAN devices into
//! an exit by ingress interface, source MAC or source prefix and counts their
//! traffic in a per-rule accounting group.
//!
//! The plan is one record of the `steering` resource. It compiles into the
//! vpn_steer maps; a sync writes the difference to the maps, turns the two
//! hooks on or off and evicts the flows of the clients whose choice changed.
//! steer_config[0] holds the generation last written: an object reloaded
//! with empty maps reads 0 and the map check writes everything again.
//!
//! A bridge with ports is steered at its ports: Veer Core takes a bridge's
//! Egress NAT at the ports, so IPv4 bound for the uplink never reaches the
//! bridge itself. steer_ports gives each such port the bridge's MAC; the hook
//! steers there only frames addressed to the router, never those the bridge
//! switches between two LAN devices.

use std::collections::{BTreeMap, BTreeSet};

use veer_plugin::js::{self, get as g, truthy};
use veer_plugin::{json, Result, Value};

use crate::{fail, flag, iface, is_legacy, object, own_link_name, prefix, profile_key, text, u32hex, Ctx, Leases};

pub(crate) const OBJECT: &str = "vpn_steer";
pub(crate) const HOOK: &str = "steer";
pub(crate) const HOOK_REPLY: &str = "steer-reply";
pub(crate) const RESOURCE: &str = "steering";
pub(crate) const PLAN: &str = "plan";
pub(crate) const TARGETS: &str = "egress_target_plans";
/// vpn_core's egress target IDs: 64000 + slot. 64999 is never declared, so a
/// rule whose exit is missing selects a target that does not exist and Veer
/// Core drops its packets.
pub(crate) const EGRESS_BASE: u64 = 64000;
pub(crate) const BLACKHOLE: u64 = 64999;
/// vpn_core's accounting groups.
pub(crate) const GROUP_MIN: u64 = 768;
pub(crate) const GROUP_MAX: u64 = 1023;
pub(crate) const MAX_RULES: usize = 256;
pub(crate) const MAX_BYPASS: usize = 64;
pub(crate) const MAX_INTERFACES: usize = 8;
const F_DIRECT: u64 = 1;
const F_BLOCK_V6: u64 = 2;
const MAPS: [&str; 7] = ["steer_ifaces", "steer_macs", "steer_src_v4", "steer_src_v6", "steer_bypass_v4", "steer_bypass_v6", "steer_ports"];
const CONFIG_MAP: &str = "steer_config";
const STATE_KEY: &str = "steer_state";
const TX_LIMIT: usize = 256;
/// More changed clients than this are evicted per steered interface: one
/// flow-table walk each instead of one per client.
const EVICT_EACH_MAX: usize = 32;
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

fn fnv(text: &str) -> String {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in text.bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    format!("{h:016x}")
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

/// Validates a whole plan. Rules keep their accounting group by id; new
/// rules take the next free group after the previous plan's cursor, so a
/// group is reused only after the range wraps.
pub(crate) fn normalize(raw: &Value, previous: &Value, exits: &BTreeSet<String>) -> Result<Value> {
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
    let old_groups: BTreeMap<String, u64> = js::array(g(previous, "rules"))
        .iter()
        .filter_map(|r| {
            let group = js::number(g(r, "group"));
            (group >= GROUP_MIN as f64 && group <= GROUP_MAX as f64).then(|| (text(r, "id").to_string(), group as u64))
        })
        .collect();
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
    let mut used_groups = BTreeSet::new();
    let mut pending_groups = Vec::new();
    for (index, r) in rules_in.iter().enumerate() {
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
                if ipv6 != "block" && ipv6 != "allow" {
                    return Err(invalid("ipv6 must be block or allow"));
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
        match old_groups.get(rule["id"].as_str().unwrap_or("")) {
            Some(group) if used_groups.insert(*group) => rule["group"] = json!(group),
            _ => pending_groups.push(index),
        }
        rules.push(rule);
    }
    let mut cursor = js::number(g(previous, "next_group"));
    if !(cursor >= GROUP_MIN as f64 && cursor <= GROUP_MAX as f64) {
        cursor = GROUP_MIN as f64;
    }
    let mut cursor = cursor as u64;
    let span = GROUP_MAX - GROUP_MIN + 1;
    for index in pending_groups {
        let mut found = None;
        for step in 0..span {
            let candidate = GROUP_MIN + (cursor - GROUP_MIN + step) % span;
            if !used_groups.contains(&candidate) {
                found = Some(candidate);
                break;
            }
        }
        let group = found.ok_or_else(|| fail("steer_limit", "No free accounting group"))?;
        used_groups.insert(group);
        rules[index]["group"] = json!(group);
        cursor = GROUP_MIN + (group - GROUP_MIN + 1) % span;
    }
    let scoped = rules.iter().any(|r| flag(r, "enabled") && text(r, "match") != "interface");
    if scoped && interfaces.is_empty() {
        return Err(fail("steer_interfaces_required", "Select the LAN interfaces that MAC and source rules apply on"));
    }
    Ok(json!({"interfaces": interfaces, "bypass": bypass, "rules": rules, "next_group": cursor}))
}

/// An applied exit: its egress target and WAN boundary.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Exit {
    pub egress_id: u64,
    pub local: String,
}

pub(crate) fn exits(leases: &Leases) -> BTreeMap<String, Exit> {
    leases
        .iter()
        .filter(|(_, lease)| flag(lease, "active") && !is_legacy(lease))
        .filter_map(|(key, lease)| {
            let plan = g(lease, "plan");
            let slot = js::number(g(plan, "slot"));
            let local = text(plan, "local");
            ((1.0..=8.0).contains(&slot) && !local.is_empty()).then(|| (key.clone(), Exit { egress_id: EGRESS_BASE + slot as u64, local: local.to_string() }))
        })
        .collect()
}

/// The egress target record of an applied exit.
pub(crate) fn target_record(key: &str, lease: &Value) -> Value {
    let plan = g(lease, "plan");
    let source = js::array(g(plan, "addresses"))
        .iter()
        .filter_map(|a| prefix(a, false).ok().filter(|p| p.family == '4').map(|_| js::string(a).split('/').next().unwrap_or("").to_string()))
        .next()
        .unwrap_or_default();
    json!({"egress_id": EGRESS_BASE + js::number(g(plan, "slot")) as u64, "out_interface": plan["local"], "out_source_ip": source,
        "redirect_mode": "prepared_l2", "remark": format!("VPN {key}")})
}

/// A LAN interface as steering binds it.
#[derive(Clone, Default, Debug)]
pub(crate) struct Lan {
    pub ifindex: u64,
    /// A bridge's MAC, as 12 hex digits, when it has ports.
    pub mac: String,
    /// A bridge's ports (name, ifindex), by name.
    pub ports: Vec<(String, u64)>,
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
}

/// The maps, hook interfaces and per-client signatures a plan compiles to.
#[derive(Default, Debug)]
pub(crate) struct Compiled {
    pub entries: BTreeMap<(String, String), String>,
    pub steer: Vec<String>,
    pub reply: Vec<String>,
    /// Evict selector ("mac:…", "ip:…", "if:…") -> signature of the choice.
    pub selectors: BTreeMap<String, String>,
    /// Interfaces of rules that exist but are not present now.
    pub missing: Vec<String>,
    /// Exits of enabled rules that are not applied: their devices are dropped.
    pub missing_exits: Vec<String>,
    /// A LAN interface -> the interfaces its flows entered by.
    pub expand: BTreeMap<String, Vec<String>>,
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
            out.expand.insert(name.to_string(), l.bound(name));
        }
        found
    };
    let rules: Vec<Value> = js::array(g(plan, "rules")).into_iter().filter(|r| flag(r, "enabled")).collect();
    if !rules.iter().any(|r| text(r, "action") == "exit") {
        // Direct rules only exclude devices from exit rules.
        return out;
    }
    let interfaces: Vec<String> = js::array(g(plan, "interfaces")).iter().map(js::string).collect();
    let bypass: Vec<String> = js::array(g(plan, "bypass")).iter().map(js::string).collect();
    for b in &bypass {
        if let Ok(p) = prefix(&json!(b), false) {
            let map = if p.family == '4' { "steer_bypass_v4" } else { "steer_bypass_v6" };
            out.entries.insert((map.to_string(), lpm_key(&p)), u32hex(1));
        }
    }
    let mut steer: BTreeSet<String> = BTreeSet::new();
    let mut reply: BTreeSet<String> = BTreeSet::new();
    let mut scope_bound: BTreeSet<String> = BTreeSet::new();
    if rules.iter().any(|r| text(r, "match") != "interface") {
        for name in &interfaces {
            if let Some(l) = resolve(&mut out, name) {
                scope_bound.extend(l.bound(name));
            } else if !out.missing.contains(name) {
                out.missing.push(name.clone());
            }
        }
    }
    // A rule's clients move when the interfaces it is taken at change.
    let scope = scope_bound.iter().cloned().collect::<Vec<_>>().join(",");
    let bypass_sig = bypass.join(",");
    for r in &rules {
        let group = js::number(g(r, "group")) as u64;
        let (egress, flags) = if text(r, "action") == "direct" {
            (0, F_DIRECT)
        } else {
            let exit = exits.get(text(r, "exit"));
            if let Some(exit) = exit {
                reply.insert(exit.local.clone());
            } else if !out.missing_exits.iter().any(|k| k == text(r, "exit")) {
                out.missing_exits.push(text(r, "exit").to_string());
            }
            (exit.map(|e| e.egress_id).unwrap_or(BLACKHOLE), if text(r, "ipv6") == "allow" { 0 } else { F_BLOCK_V6 })
        };
        let choice = format!("{}{}{}{}", u32hex(egress), u32hex(group), u32hex(flags), u32hex(0));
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
        let sig = if flags & F_DIRECT != 0 { format!("{choice}|{rule_scope}") } else { format!("{choice}|{rule_scope}|{bypass_sig}") };
        out.selectors.insert(selector, fnv(&sig));
    }
    if rules.iter().any(|r| text(r, "match") != "interface") {
        steer.extend(scope_bound);
    }
    out.steer = steer.into_iter().collect();
    out.reply = reply.into_iter().collect();
    out
}

/// What a sync left in KV: the generation in steer_config and the
/// signatures it evicted against.
fn saved_state(ctx: &Ctx) -> Result<(u64, BTreeMap<String, String>)> {
    let state = ctx.host.kv_get(STATE_KEY)?.map(|r| r.get("data").cloned().unwrap_or(Value::Null)).unwrap_or(Value::Null);
    let generation = js::number(g(&state, "generation"));
    let selectors = match g(&state, "selectors") {
        Value::Object(map) => map.iter().map(|(k, v)| (k.clone(), js::string(v))).collect(),
        _ => BTreeMap::new(),
    };
    Ok((if generation.is_finite() && generation > 0.0 { generation as u64 } else { 0 }, selectors))
}

fn not_loaded(err: &veer_plugin::Error) -> bool {
    err.to_string().contains("plugin runtime target is not loaded")
}

impl<'a> Ctx<'a> {
    pub(crate) fn steer_plan(&self) -> Result<Value> {
        Ok(self.host.resources_get(RESOURCE, PLAN)?.map(|r| g(&r, "data").clone()).filter(Value::is_object).unwrap_or(json!({})))
    }

    /// A LAN interface and, for a bridge, its ports. The link list is read
    /// only for a bridge, at most once per call of `links`.
    fn lan_link(&self, name: &str, links: &std::cell::OnceCell<Vec<Value>>) -> Option<Lan> {
        let info = self.host.call("net.link.get", json!([name])).ok()?;
        let index = js::number(g(&info, "ifindex"));
        if !(index.is_finite() && index > 0.0) {
            return None;
        }
        let mut lan = Lan { ifindex: index as u64, ..Lan::default() };
        let mac = js::string(js::or(g(&info, "mac"), &json!(""))).to_lowercase().replace(':', "");
        if text(&info, "kind") != "bridge" || mac.len() != 12 || !mac.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Some(lan);
        }
        let list = links.get_or_init(|| js::array(&self.host.call("net.link.list", json!([])).unwrap_or(Value::Null)));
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

    pub(crate) fn compile_plan(&self, plan: &Value, exits: &BTreeMap<String, Exit>) -> Compiled {
        let links = std::cell::OnceCell::new();
        compile(plan, exits, &|name| self.lan_link(name, &links))
    }

    /// Declares one egress target per applied exit and removes the rest, in
    /// one transaction that applies the dataplane once.
    fn sync_targets(&self, leases: &Leases) -> Result<()> {
        let mut want = BTreeMap::new();
        for (key, lease) in leases {
            if flag(lease, "active") && !is_legacy(lease) && js::number(g(g(lease, "plan"), "slot")) >= 1.0 {
                want.insert(key.clone(), target_record(key, lease));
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
        for (hook, names) in [(HOOK, &c.steer), (HOOK_REPLY, &c.reply)] {
            let data = json!({"hook_id": hook, "interfaces": names});
            let enabled = !names.is_empty();
            if let Some(current) = self.host.resources_get("hook_bindings", hook)? {
                if !js::is_false(g(&current, "enabled")) == enabled && (!enabled || js::stable_json(g(&current, "data")) == js::stable_json(&data)) {
                    continue;
                }
            } else if !enabled {
                continue;
            }
            self.host.call("resources.set", json!(["hook_bindings", hook, data, enabled, true]))?;
        }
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
    /// applied exits. Cheap when nothing changed.
    pub(crate) fn steer_sync(&mut self) -> Result<()> {
        let leases = self.all_leases()?;
        self.sync_targets(&leases)?;
        let plan = self.steer_plan()?;
        let compiled = self.compile_plan(&plan, &exits(&leases));
        let (generation, old) = saved_state(self)?;
        let active = !compiled.steer.is_empty();
        // Maps before hooks, so a hook never runs on maps of an older plan;
        // an object that is not loaded yet gets its maps after the hooks.
        let written = match self.write_steer_maps(&compiled, generation) {
            Ok(n) => Some(n),
            Err(err) if not_loaded(&err) => None,
            Err(err) => return Err(err),
        };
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
        self.st.steer_active = active;
        let egress: Vec<u64> = exits(&leases).values().map(|e| e.egress_id).collect();
        self.steer_evict(&old, &compiled, &egress)?;
        if next != generation || old != compiled.selectors {
            self.host.kv_set(STATE_KEY, &json!({"generation": next, "selectors": compiled.selectors}))?;
        }
        Ok(())
    }

    /// Whether the maps still hold what was last written; called by the map
    /// check timer. A reloaded object reads generation 0.
    pub(crate) fn steer_check(&mut self) -> Result<()> {
        let known = self.st.steer_written.is_some();
        if known && (!self.st.steer_active || self.st.steer_generation == 0) {
            return Ok(());
        }
        if !known && saved_state(self)?.0 == 0 {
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

    /// Moves the flows of every client whose choice changed: they are
    /// sticky to the exit they started on. A large change evicts per
    /// steered interface and per VPN egress target instead.
    fn steer_evict(&self, old: &BTreeMap<String, String>, c: &Compiled, egress: &[u64]) -> Result<()> {
        let mut changed: Vec<&String> = Vec::new();
        for (selector, sig) in &c.selectors {
            if old.get(selector) != Some(sig) {
                changed.push(selector);
            }
        }
        for selector in old.keys() {
            if !c.selectors.contains_key(selector) {
                changed.push(selector);
            }
        }
        if changed.is_empty() {
            return Ok(());
        }
        let mut filters: Vec<Value> = Vec::new();
        // Flows record the interface they entered by: a bridge's ports.
        let entered = |name: &str| -> Vec<String> {
            let mut names = vec![name.to_string()];
            match c.expand.get(name) {
                Some(bound) => names.extend(bound.iter().cloned()),
                None => {
                    if let Some(l) = self.lan_link(name, &std::cell::OnceCell::new()) {
                        names.extend(l.bound(name));
                    }
                }
            }
            names.sort();
            names.dedup();
            names
        };
        if changed.len() > EVICT_EACH_MAX {
            let mut names: BTreeSet<String> = c.steer.iter().cloned().collect();
            for selector in &changed {
                if let Some(name) = selector.strip_prefix("if:") {
                    names.extend(entered(name));
                }
            }
            filters.extend(names.into_iter().map(|name| json!({"in_interface": name})));
            // Flows of clients no rule steers any more, wherever they entered.
            filters.extend(egress.iter().map(|id| json!({"egress_id": id})));
        } else {
            for selector in changed {
                let (kind, value) = selector.split_once(':').unwrap_or(("", ""));
                match kind {
                    "mac" => filters.push(json!({"client_mac": value})),
                    "ip" => filters.push(json!({"client_ip": value})),
                    _ => filters.extend(entered(value).into_iter().map(|name| json!({"in_interface": name}))),
                }
            }
        }
        for filter in filters {
            if let Err(err) = self.host.call("dataplane.flows.evict", json!([filter])) {
                // An interface that is gone has no flows to move.
                self.host.warn(&format!("Steering flow eviction failed: {err}"));
            }
        }
        Ok(())
    }

    // ------------------------------------------------------------ actions

    pub(crate) fn steering_get(&self) -> Result<Value> {
        let plan = self.steer_plan()?;
        let leases = self.all_leases()?;
        let exits = exits(&leases);
        let compiled = self.compile_plan(&plan, &exits);
        let targets = self.own_targets();
        let candidates: Vec<Value> = js::array(&self.host.call("net.link.list", json!([]))?)
            .into_iter()
            .filter(|l| {
                let name = text(l, "name");
                !name.is_empty() && name != "lo" && !own_link_name(name) && text(l, "kind") != "tuntap"
            })
            .map(|l| json!({"name": l["name"], "kind": js::or(g(&l, "kind"), &json!("")), "up": js::is_true(g(&l, "up"))}))
            .collect();
        let exit_list: Vec<Value> = exits.iter().map(|(key, e)| json!({"key": key, "egress_id": e.egress_id, "interface": e.local})).collect();
        Ok(json!({"plan": plan, "exits": exit_list, "targets": targets, "interfaces": candidates, "missing": compiled.missing,
            "missing_exits": compiled.missing_exits, "active": !compiled.steer.is_empty(), "steer_interfaces": compiled.steer}))
    }

    fn own_targets(&self) -> Value {
        let list = self.host.call("dataplane.egressTargets.list", json!([])).unwrap_or(Value::Null);
        Value::Array(js::array(&list).into_iter().filter(|t| text(t, "plugin_id") == "vpn_core" || text(t, "plugin_id").is_empty()).collect())
    }

    pub(crate) fn steering_apply(&mut self, payload: &Value) -> Result<Value> {
        let previous = self.steer_plan()?;
        let profiles = self.host.resources_list("profiles")?;
        let plan = normalize(js::or(g(payload, "plan"), payload), &previous, &exit_keys(&profiles))?;
        if js::stable_json(&plan) != js::stable_json(&previous) {
            self.host.resources_set(RESOURCE, PLAN, &plan, true)?;
        }
        self.steer_sync()?;
        self.arm_steer_check()?;
        self.steering_get()
    }

    pub(crate) fn steering_stats(&self) -> Result<Value> {
        let plan = self.steer_plan()?;
        let groups: Vec<u64> = js::array(g(&plan, "rules")).iter().map(|r| js::number(g(r, "group")) as u64).filter(|n| *n >= GROUP_MIN && *n <= GROUP_MAX).collect();
        let counters = if groups.is_empty() { Value::Array(Vec::new()) } else { self.host.call("dataplane.accounting.read", json!([{"groups": groups}]))? };
        let by_group: BTreeMap<u64, Value> = js::array(&counters).into_iter().map(|c| (js::number(g(&c, "group")) as u64, c)).collect();
        let rules: Vec<Value> = js::array(g(&plan, "rules"))
            .iter()
            .map(|r| {
                let group = js::number(g(r, "group")) as u64;
                let c = by_group.get(&group).cloned().unwrap_or(Value::Null);
                let n = |field: &str| json!(js::number(js::or(g(&c, field), &json!(0))) as u64);
                object(vec![
                    ("id", r["id"].clone()),
                    ("group", json!(group)),
                    ("forward_packets", n("forward_packets")),
                    ("forward_bytes", n("forward_bytes")),
                    ("reply_packets", n("reply_packets")),
                    ("reply_bytes", n("reply_bytes")),
                ])
            })
            .collect();
        Ok(json!({"rules": rules, "targets": self.own_targets(), "at": crate::now()}))
    }
}
