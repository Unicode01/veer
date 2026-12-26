//! Native Veer Multi-WAN plugin (`plugins/multiwan`).
//!
//! Provides weighted load balancing with source-hash / 5-tuple stickiness,
//! `net.icmp.ping`/TCP/HTTP/link health probing with automatic tier failover
//! and recovery, and IPv4 + IPv6 (`route` v33 / `nptv6` v34) policy routing
//! on Veer's `flow_cache: "new_flows"` TC `pre_forward` hook and
//! `egress_target_plans`.

mod compile;
mod config;
mod probe;

#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet};

use veer_plugin::js::{self, get as g};
use veer_plugin::netconf::{arm_once, events, set_record_if_changed};
use veer_plugin::{export_plugin, json, Host, Message, Outcome, Plugin, Result, Value};

use crate::compile::{
    compile, encode_config_v1, u32_le_hex, Compiled, LanLink, ResolvedWan, CONFIG_MAP, HOOK, OBJECT, POLICY_MAPS,
    RING_MAP,
};
use crate::config::{
    default_settings, effective_fall, effective_interval, effective_rise, effective_timeout_ms, egress_id_for_slot,
    fail, flag, invalid, normalize_key, normalize_nptv6_prefix, normalize_rule, normalize_settings, normalize_wan,
    parse_mac_bytes, text, MAX_RULES, RING_SLOTS,
};
use crate::probe::{cut, cut_error, execute_probe_job, json_len, link_usable, probe_budget_ms, ProbeOutcome, WanHealth};

const SETTINGS_RES: &str = "settings";
const SETTINGS_KEY: &str = "default";
const WANS_RES: &str = "wans";
const RULES_RES: &str = "rules";
const STATUS_RES: &str = "status";
const STATUS_KEY: &str = "summary";
const TARGETS_RES: &str = "egress_target_plans";
const HOOKS_RES: &str = "hook_bindings";

const KV_MAP_STATE: &str = "mwan_map_state";
const KV_HEALTH: &str = "mwan_health";
const KV_EVENTS: &str = "mwan_events";

const TIMER_RECONCILE: &str = "mwan_reconcile";
/// Runs a sync that failed again. Its own timer: an event in between has the
/// other one to itself.
const TIMER_RETRY: &str = "mwan_retry";
const TIMER_PROBE_TICK: &str = "mwan_probe_tick";
/// Brings the result of a check from its worker. One for each slot: a timer
/// that is set again before it ran has only the later payload.
const TIMER_PROBE_DONE: &str = "mwan_probe_done_";
const TIMER_MAP_CHECK: &str = "mwan_map_check";

const DEBOUNCE_MS: u64 = 250;
const MAP_CHECK_MS: u64 = 60_000;
const RETRY_MS: u64 = 15_000;
/// The longest time between two checks of a line whose carrier is back and
/// that waits for one to pass: its own may be an hour.
const RETURNING_INTERVAL_MS: u64 = 15_000;
const PROBE_GRACE_MS: u64 = 3_000;
const MAX_EVENTS: usize = 50;
/// The room for the events in an answer, which the host takes up to 64 KiB of.
const EVENTS_ROOM: usize = 16 * 1024;
const TX_LIMIT: usize = 256;

#[cfg(test)]
thread_local! {
    static CLOCK_SHIFT_MS: std::cell::Cell<i64> = const { std::cell::Cell::new(0) };
    static MONOTONIC_SHIFT_MS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

pub(crate) fn now_ms() -> u64 {
    #[cfg(test)]
    return js::now_ms().saturating_add_signed(CLOCK_SHIFT_MS.with(|shift| shift.get()));
    #[cfg(not(test))]
    js::now_ms()
}

/// Milliseconds that only go forward, whatever is done to the wall clock.
pub(crate) fn monotonic_ms() -> u64 {
    static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    let now = START.get_or_init(std::time::Instant::now).elapsed().as_millis() as u64;
    #[cfg(test)]
    return now.saturating_add(MONOTONIC_SHIFT_MS.with(|shift| shift.get()));
    #[cfg(not(test))]
    now
}

fn not_loaded(err: &veer_plugin::Error) -> bool {
    let lower = err.to_string().to_lowercase();
    lower.contains("not loaded") || lower.contains("unknown object") || lower.contains("no such object")
}

fn read_only_error() -> veer_plugin::Error {
    fail("read_only", "Router is in read-only mode; write operations are disabled")
}

#[derive(Clone, Debug)]
struct InFlightProbe {
    id: u64,
    /// By `monotonic_ms`, like the deadline after which it counts as lost.
    started_at: u64,
    deadline: u64,
}

type WrittenMaps = (
    BTreeMap<(String, String), String>,
    BTreeMap<u16, [u32; RING_SLOTS]>,
    u32,
    u32,
    u32,
);

/// A line that was seen without a carrier. The carrier is back long before a
/// modem that restarts has its uplink: unless the carrier is all the line is
/// checked for, it carries traffic again only once a check has passed.
#[derive(Default)]
struct LinkLoss {
    /// Whether the list of events tells of it.
    told: bool,
    /// Whether the carrier is back.
    back: bool,
    /// Whether a check was begun since then, and whether one passed.
    asked: bool,
    proven: bool,
}

#[derive(Default)]
pub struct MultiWanPlugin {
    map_written: Option<WrittenMaps>,
    generation: u64,
    active: bool,
    prev_rings: BTreeMap<u16, [u32; RING_SLOTS]>,
    prev_healthy: BTreeMap<String, bool>,
    prev_active_tier: Option<u64>,
    /// What the checks found. Stored only when a line goes down or up, or is
    /// set to by hand: the numbers in it change with every check.
    health: Option<BTreeMap<String, WanHealth>>,
    /// Whether the state of a line could not be stored; the next check tries
    /// again.
    health_unsaved: bool,
    /// Whether the timer that looks after the maps runs.
    watching_maps: bool,
    in_flight: BTreeMap<String, InFlightProbe>,
    /// By WAN, from the loss of the carrier until traffic goes there again.
    link_losses: BTreeMap<String, LinkLoss>,
    /// WANs whose probe could not be started, and when to try again, by
    /// `monotonic_ms`.
    probe_retry_at: BTreeMap<String, u64>,
    next_probe_id: u64,
    /// Whether `prev_healthy` and `prev_active_tier` say what the last sync
    /// found, which may have been another instance's.
    recalled: bool,
}

/// Records in the order of their keys, and what is wrong with the others.
type Sorted = (Vec<(String, Value)>, Vec<(String, veer_plugin::Error)>);

fn read_wans(mut records: Vec<Value>) -> Sorted {
    records.sort_by(|a, b| text(a, "key").cmp(text(b, "key")));
    let mut used_slots = BTreeSet::new();
    let (mut wans, mut faults) = (Vec::new(), Vec::new());
    for rec in records {
        let key = text(&rec, "key").to_string();
        match normalize_wan(&key, g(&rec, "data"), &used_slots, None) {
            Ok(wan) => {
                used_slots.insert(js::number(g(&wan, "slot")) as u64);
                wans.push((key, wan));
            }
            Err(err) => faults.push((key, err)),
        }
    }
    (wans, faults)
}

fn read_rules(mut records: Vec<Value>, wan_keys: &BTreeSet<String>) -> Sorted {
    records.sort_by(|a, b| text(a, "key").cmp(text(b, "key")));
    let mut seen = BTreeSet::new();
    let (mut rules, mut faults) = (Vec::new(), Vec::new());
    for rec in records {
        let key = text(&rec, "key").to_string();
        match normalize_rule(&key, g(&rec, "data"), wan_keys) {
            Ok(rule) => {
                let (kind, value) = (text(&rule, "match_type"), text(&rule, "match_value"));
                if seen.insert((kind.to_string(), value.to_string())) {
                    rules.push((key, rule));
                } else {
                    let err = fail("multiwan_duplicate_rule", &format!("Duplicate policy rule for {kind} {value} ({key})"));
                    faults.push((key, err));
                }
            }
            Err(err) => faults.push((key, err)),
        }
    }
    (rules, faults)
}

impl MultiWanPlugin {
    fn kv_get_data(host: &Host, key: &str) -> Value {
        host.kv_get(key)
            .ok()
            .flatten()
            .and_then(|rec| rec.get("data").cloned())
            .unwrap_or(Value::Null)
    }

    fn load_settings(&self, host: &Host) -> Result<Value> {
        let rec = host.resources_get(SETTINGS_RES, SETTINGS_KEY)?;
        match rec {
            Some(r) => normalize_settings(g(&r, "data")),
            None => Ok(default_settings()),
        }
    }

    fn load_wans(&self, host: &Host, strict: bool) -> Result<Vec<(String, Value)>> {
        let (wans, faults) = read_wans(host.resources_list(WANS_RES)?);
        for (key, err) in faults {
            if strict {
                return Err(err);
            }
            host.warn(&format!("Ignoring invalid WAN record {key}: {err}"));
        }
        Ok(wans)
    }

    fn load_rules(&self, host: &Host, wan_keys: &BTreeSet<String>, strict: bool) -> Result<Vec<(String, Value)>> {
        let records = host.resources_list(RULES_RES)?;
        if strict && records.len() > MAX_RULES {
            return Err(fail("multiwan_limit", &format!("At most {MAX_RULES} policy routing rules")));
        }
        let (rules, faults) = read_rules(records, wan_keys);
        for (key, err) in faults {
            if strict {
                return Err(err);
            }
            host.warn(&format!("Ignoring invalid Multi-WAN rule {key}: {err}"));
        }
        Ok(rules)
    }

    /// Refuses a change of a record that `apply` would refuse: the host stores
    /// a record before the plugin hears of it, so the page asks first. `data`
    /// is the record's new content, or null for its removal. A record that is
    /// wrong already does not count: the change may be the first of several
    /// that put things right.
    fn check_record(host: &Host, payload: &Value) -> Result<Value> {
        let (resource, key, data) = (text(payload, "resource"), text(payload, "key"), g(payload, "data"));
        let mut stored = [host.resources_list(WANS_RES)?, host.resources_list(RULES_RES)?];
        let place = match resource {
            SETTINGS_RES => {
                normalize_settings(data)?;
                return Ok(json!({"ok": true}));
            }
            WANS_RES => 0,
            RULES_RES => 1,
            _ => return Err(fail("invalid_request", "resource must be settings, wans or rules")),
        };
        let faults = |[wans, rules]: [Vec<Value>; 2]| {
            let (wans, wan_faults) = read_wans(wans);
            let rule_faults = read_rules(rules, &wans.into_iter().map(|(key, _)| key).collect()).1;
            let wan_faults = wan_faults.into_iter().map(|(key, err)| ((0, key), err));
            wan_faults.chain(rule_faults.into_iter().map(|(key, err)| ((1, key), err))).collect::<Vec<_>>()
        };
        let known: BTreeSet<_> = faults(stored.clone()).into_iter().map(|(of, _)| of).collect();
        stored[place].retain(|rec| text(rec, "key") != key);
        if !data.is_null() {
            stored[place].push(json!({"key": key, "data": data}));
        }
        match faults(stored).into_iter().find(|(of, _)| (of.0, of.1.as_str()) == (place, key) || !known.contains(of)) {
            Some((_, err)) => Err(err),
            None => Ok(json!({"ok": true})),
        }
    }

    fn health_from_json(stored: &Value) -> BTreeMap<String, WanHealth> {
        stored.as_object().into_iter().flatten().map(|(key, health)| (key.clone(), WanHealth::from_json(health))).collect()
    }

    fn health_to_json(health: &BTreeMap<String, WanHealth>) -> Value {
        Value::Object(health.iter().map(|(key, health)| (key.clone(), health.to_json())).collect())
    }

    fn load_health(&mut self, host: &Host) -> Result<BTreeMap<String, WanHealth>> {
        if self.health.is_none() {
            let stored = host.kv_get(KV_HEALTH)?.unwrap_or(Value::Null);
            let mut health = Self::health_from_json(g(&stored, "data"));
            // Counts of the day another line went down: what came after them
            // was not stored.
            for line in health.values_mut() {
                (line.consecutive_ok, line.consecutive_fail) = (0, 0);
            }
            self.health = Some(health);
        }
        Ok(self.health.clone().unwrap_or_default())
    }

    fn save_health(&mut self, host: &Host, health: BTreeMap<String, WanHealth>) -> Result<()> {
        host.kv_set(KV_HEALTH, &Self::health_to_json(&health))?;
        self.health = Some(health);
        self.health_unsaved = false;
        Ok(())
    }

    fn load_events(&self, host: &Host) -> Vec<Value> {
        Self::newest_that_fit(js::array(&Self::kv_get_data(host, KV_EVENTS)))
    }

    fn newest_that_fit(events: Vec<Value>) -> Vec<Value> {
        let mut used = 0;
        let fits = |event: &Value| {
            used += json_len(&event.to_string());
            used <= EVENTS_ROOM
        };
        events.into_iter().take(MAX_EVENTS).take_while(fits).collect()
    }

    fn push_event(&self, host: &Host, kind: &str, wan: &str, detail: &str) {
        let mut events = self.load_events(host);
        events.insert(
            0,
            json!({
                "at": now_ms(),
                "kind": kind,
                "wan": wan,
                "detail": detail,
            }),
        );
        if let Err(err) = host.kv_set(KV_EVENTS, &Value::Array(Self::newest_that_fit(events))) {
            host.warn(&format!("Multi-WAN could not store an event: {err}"));
        }
    }

    /// Reads `wan_core` statuses via the `wan.adapter` typed service contract
    /// (falling back to direct `plugins.resources.list` when typed service
    /// discovery is not configured in a minimal host/test fixture): those of
    /// the lines that are up, and those of lines between two sessions, which
    /// keep the interface they leave by.
    fn load_wan_adapter_status(&self, host: &Host) -> [BTreeMap<String, Value>; 2] {
        let mut provider_plugin = "wan_core".to_string();
        if let Ok(resolved) = host.call(
            "plugins.services.resolve",
            json!([{"service": "wan.adapter", "version": "^1.0.0", "provider": "wan_core"}]),
        ) {
            let exposes_status = js::array(g(g(&resolved, "service"), "resources"))
                .iter()
                .any(|r| r.as_str() == Some("status"));
            if !exposes_status {
                return Default::default();
            }
            let pid = text(&resolved, "provider");
            if !pid.is_empty() {
                provider_plugin = pid.to_string();
            }
        }
        let [mut out, mut idle] = [BTreeMap::new(), BTreeMap::new()];
        if let Ok(list) = host.call("plugins.resources.list", json!([provider_plugin, "status"])) {
            for rec in js::array(&list) {
                let (key, data) = (text(&rec, "key").to_string(), g(&rec, "data").clone());
                if key.is_empty() {
                    continue;
                }
                if !js::is_false(g(&rec, "enabled")) {
                    out.insert(key, data);
                } else if text(&data, "phase") != "deleted" {
                    idle.insert(key, data);
                }
            }
        }
        [out, idle]
    }

    /// Discovers a fallback LAN IPv6 prefix from `lan_core/status` when
    /// `settings.ipv6_lan_prefix` and per-WAN `ipv6_lan_prefix` are left empty.
    fn discover_lan_ipv6_prefix(&self, host: &Host, settings: &Value) -> String {
        let explicit = text(settings, "ipv6_lan_prefix");
        if !explicit.is_empty() {
            return explicit.to_string();
        }
        let wanted_lans: BTreeSet<String> = js::array(g(settings, "lan_interfaces"))
            .into_iter()
            .map(|v| js::string(&v))
            .filter(|s| !s.is_empty())
            .collect();
        let Ok(list) = host.call("plugins.resources.list", json!(["lan_core", "status"])) else {
            return String::new();
        };
        let mut fallback = String::new();
        for rec in js::array(&list) {
            let data = g(&rec, "data");
            let plan = g(data, "ipv6_assignment_plan");
            let cand = {
                let assigned = text(plan, "assigned_prefix");
                if !assigned.is_empty() {
                    assigned
                } else {
                    text(plan, "parent_prefix")
                }
            };
            if cand.is_empty() {
                continue;
            }
            let Ok(norm) = normalize_nptv6_prefix(cand, false, "lan_prefix") else {
                continue;
            };
            let bridge = text(data, "bridge");
            if !bridge.is_empty() && wanted_lans.contains(bridge) {
                return norm;
            }
            if fallback.is_empty() {
                fallback = norm;
            }
        }
        fallback
    }

    fn extract_pd_prefix(wc: &Value) -> String {
        let direct = text(wc, "pd_prefix");
        if !direct.is_empty() {
            if let Ok(norm) = normalize_nptv6_prefix(direct, false, "pd_prefix") {
                return norm;
            }
        }
        for item in js::array(g(wc, "pd_prefixes")) {
            let p = match &item {
                Value::String(s) => s.as_str(),
                Value::Object(_) => text(&item, "prefix"),
                _ => "",
            };
            if !p.is_empty() {
                if let Ok(norm) = normalize_nptv6_prefix(p, false, "pd_prefix") {
                    return norm;
                }
            }
        }
        String::new()
    }

    /// An error is no empty list: that would say every line is down.
    fn list_links(host: &Host) -> Result<Vec<Value>> {
        host.call("net.link.list", json!([])).map(|links| js::array(&links))
    }

    fn resolve_lan_link(name: &str, links: &[Value]) -> Option<LanLink> {
        let link = links.iter().find(|l| text(l, "name") == name)?;
        let ifindex = js::number(g(link, "ifindex")) as u32;
        if ifindex == 0 {
            return None;
        }
        let mut out = LanLink {
            ifindex,
            mac: None,
            ports: Vec::new(),
        };
        if text(link, "kind") != "bridge" {
            return Some(out);
        }
        let router_mac = parse_mac_bytes(text(link, "mac"));
        let mut ports: Vec<(String, u32)> = links
            .iter()
            .filter_map(|p| {
                let master = js::number(g(p, "master_ifindex")) as u32;
                let idx = js::number(g(p, "ifindex")) as u32;
                let pname = text(p, "name");
                (master == ifindex && idx > 0 && !pname.is_empty()).then(|| (pname.to_string(), idx))
            })
            .collect();
        ports.sort();
        if !ports.is_empty() {
            out.mac = router_mac;
            out.ports = ports;
        }
        Some(out)
    }

    fn resolve_wans(
        &self,
        host: &Host,
        settings: &Value,
        wans: &[(String, Value)],
        health: &BTreeMap<String, WanHealth>,
        links: &[Value],
    ) -> Vec<(ResolvedWan, bool)> {
        let [wan_core, idle] = self.load_wan_adapter_status(host);
        let default_lan_v6 = self.discover_lan_ipv6_prefix(host, settings);
        let link_by_name: BTreeMap<&str, &Value> = links.iter().map(|l| (text(l, "name"), l)).collect();
        let usable = |name: &str| link_by_name.get(name).is_some_and(|link| link_usable(link));

        wans.iter()
            .map(|(key, cfg)| {
                let mut iface = text(cfg, "interface").to_string();
                let mut source_ip = text(cfg, "source_ip").to_string();
                let mut pd_prefix = String::new();
                let wan_id = text(cfg, "wan_id");
                let mut record = None;
                if !wan_id.is_empty() {
                    record = wan_core.get(wan_id);
                    if let Some(wc) = record {
                        if iface.is_empty() {
                            let veer_core = g(wc, "veer_core");
                            for cand in [
                                text(wc, "egress_nat_parent_interface"),
                                text(veer_core, "egress_nat_interface"),
                                text(wc, "local_interface"),
                                text(wc, "boundary_interface"),
                                text(wc, "veer_parent_interface"),
                                text(wc, "host_interface"),
                                text(wc, "interface"),
                                text(wc, "device"),
                            ] {
                                if !cand.is_empty() {
                                    iface = cand.to_string();
                                    break;
                                }
                            }
                        }
                        if source_ip.is_empty() {
                            let ip = text(wc, "ipv4");
                            if !ip.is_empty() {
                                source_ip = ip.to_string();
                            }
                        }
                        pd_prefix = Self::extract_pd_prefix(wc);
                    }
                }
                // PPPoE and the like leave by a virtual interface that never
                // loses its carrier, and stays between two sessions: the port
                // below it does.
                let leaves_by = |wc: &&Value| ["egress_nat_parent_interface", "local_interface"].iter().any(|name| text(wc, name) == iface);
                let record = record.or_else(|| wan_core.values().chain(idle.values()).find(leaves_by));
                let port = record.map_or("", |wc| text(wc, "real_interface"));
                let link_up = !iface.is_empty() && usable(&iface) && (port.is_empty() || usable(port));
                let ipv6_mode = {
                    let m = text(cfg, "ipv6_mode");
                    if m.is_empty() { "off".to_string() } else { m.to_string() }
                };
                let ipv6_lan_prefix = {
                    let own = text(cfg, "ipv6_lan_prefix");
                    if !own.is_empty() {
                        own.to_string()
                    } else {
                        default_lan_v6.clone()
                    }
                };
                // Explicit per-WAN ipv6_prefix wins; otherwise track wan_core pd_prefix dynamically.
                let ipv6_prefix = {
                    let own = text(cfg, "ipv6_prefix");
                    if !own.is_empty() {
                        own.to_string()
                    } else {
                        pd_prefix.clone()
                    }
                };
                let h = health.get(key).cloned().unwrap_or_default();
                let unproven = h.override_mode != "up" && text(cfg, "probe_mode") != "link" && self.link_losses.get(key).is_some_and(|loss| !loss.proven);
                let healthy = h.effective_healthy(link_up) && !unproven;
                let slot = js::number(g(cfg, "slot")) as u64;
                let resolved = ResolvedWan {
                    key: key.clone(),
                    name: text(cfg, "name").to_string(),
                    enabled: flag(cfg, "enabled"),
                    interface: iface,
                    source_ip,
                    slot,
                    egress_id: egress_id_for_slot(slot),
                    weight: (js::number(g(cfg, "weight")) as u64).max(1),
                    tier: (js::number(g(cfg, "tier")) as u64).max(1),
                    healthy,
                    ipv6_mode,
                    ipv6_lan_prefix,
                    ipv6_prefix,
                    pd_prefix,
                    remark: text(cfg, "remark").to_string(),
                };
                (resolved, link_up)
            })
            .collect()
    }

    fn sync_egress_targets(&self, host: &Host, desired: &BTreeMap<String, Value>, interfaces: &[String]) -> Result<()> {
        let mut want = desired.clone();
        let mut ops = Vec::new();
        for rec in host.resources_list(TARGETS_RES)? {
            let key = text(&rec, "key").to_string();
            match want.get(&key) {
                None => ops.push(json!({"op": "delete", "resource": TARGETS_RES, "key": key})),
                Some(data) => {
                    if !js::is_false(g(&rec, "enabled")) && js::stable_json(g(&rec, "data")) == js::stable_json(data) {
                        want.remove(&key);
                    }
                }
            }
        }
        for (key, data) in want {
            ops.push(json!({
                "op": "set",
                "resource": TARGETS_RES,
                "key": key,
                "data": data,
                "enabled": true,
            }));
        }
        if !ops.is_empty() {
            self.drop_gone_hook_bindings(host, interfaces)?;
            host.call("resources.transaction", json!([ops, {"apply": true}]))?;
        }
        Ok(())
    }

    /// Takes the interfaces the hook is no longer wanted on out of the
    /// binding. The host refuses every other change of the plugin while the
    /// binding names only interfaces that are gone. New ones wait until the
    /// maps are written.
    fn drop_gone_hook_bindings(&self, host: &Host, interfaces: &[String]) -> Result<()> {
        let Some(current) = host.resources_get(HOOKS_RES, HOOK)? else {
            return Ok(());
        };
        let bound: Vec<String> = js::array(g(g(&current, "data"), "interfaces")).iter().map(js::string).collect();
        let kept: Vec<String> = bound.iter().filter(|name| interfaces.contains(name)).cloned().collect();
        if js::is_false(g(&current, "enabled")) || kept.len() == bound.len() {
            return Ok(());
        }
        self.sync_hook_bindings(host, &kept)
    }

    fn sync_hook_bindings(&self, host: &Host, interfaces: &[String]) -> Result<()> {
        let data = json!({"hook_id": HOOK, "interfaces": interfaces});
        let enabled = !interfaces.is_empty();
        if let Some(current) = host.resources_get(HOOKS_RES, HOOK)? {
            if !js::is_false(g(&current, "enabled")) == enabled
                && (!enabled || js::stable_json(g(&current, "data")) == js::stable_json(&data))
            {
                return Ok(());
            }
        } else if !enabled {
            return Ok(());
        }
        host.call("resources.set", json!([HOOKS_RES, HOOK, data, enabled, true]))?;
        Ok(())
    }

    fn scan_map(host: &Host, map: &str) -> Result<BTreeMap<String, String>> {
        let mut out = BTreeMap::new();
        let mut cursor = String::new();
        for _ in 0..64 {
            let page = host.call("ebpf.mapScan", json!([OBJECT, map, {"cursor": cursor, "limit": 256}]))?;
            for entry in js::array(g(&page, "entries")) {
                out.insert(
                    js::string(g(&entry, "key")).to_lowercase(),
                    js::string(g(&entry, "value")).to_lowercase(),
                );
            }
            cursor = js::string(js::or(g(&page, "cursor"), &json!("")));
            if js::is_true(g(&page, "done")) || cursor.is_empty() {
                break;
            }
        }
        Ok(out)
    }

    fn read_sentinel(host: &Host) -> Result<u64> {
        let val = host.call("ebpf.mapGet", json!([OBJECT, CONFIG_MAP, u32_le_hex(0)]))?;
        let text_hex = js::string(js::or(&val, &json!("")));
        if text_hex.len() < 16 {
            return Ok(0);
        }
        let mut bytes = [0u8; 8];
        for (i, slot) in bytes.iter_mut().enumerate() {
            *slot = u8::from_str_radix(&text_hex[i * 2..i * 2 + 2], 16).unwrap_or(0);
        }
        Ok(u64::from_le_bytes(bytes))
    }

    fn saved_generation(host: &Host) -> u64 {
        js::number(g(&Self::kv_get_data(host, KV_MAP_STATE), "generation")) as u64
    }

    fn write_maps(&mut self, host: &Host, compiled: &Compiled, saved_gen: u64) -> Result<u64> {
        if !compiled.active && saved_gen == 0 {
            self.map_written = Some((
                compiled.policy_entries.clone(),
                compiled.rings.clone(),
                compiled.config_flags,
                compiled.sticky_mode,
                compiled.sticky_seed,
            ));
            self.generation = 0;
            return Ok(0);
        }

        let desired_tuple = (
            compiled.policy_entries.clone(),
            compiled.rings.clone(),
            compiled.config_flags,
            compiled.sticky_mode,
            compiled.sticky_seed,
        );
        if saved_gen > 0
            && self.map_written.as_ref() == Some(&desired_tuple)
            && Self::read_sentinel(host).ok() == Some(saved_gen)
        {
            return Ok(saved_gen);
        }

        let mut puts = Vec::new();
        let mut deletes = Vec::new();

        for map in POLICY_MAPS {
            let current = Self::scan_map(host, map)?;
            for ((m, key), value) in compiled.policy_entries.range((map.to_string(), String::new())..) {
                if m != map {
                    break;
                }
                if current.get(key) != Some(value) {
                    puts.push(json!({"op": "put", "object": OBJECT, "map": map, "key": key, "value": value}));
                }
            }
            for key in current.keys() {
                if !compiled.policy_entries.contains_key(&(map.to_string(), key.clone())) {
                    deletes.push(json!({"op": "delete", "object": OBJECT, "map": map, "key": key}));
                }
            }
        }

        let current_ring = Self::scan_map(host, RING_MAP).unwrap_or_default();
        let zero_hex = u32_le_hex(0);
        for (&pool_id, slots) in &compiled.rings {
            for (slot_idx, &egress_id) in slots.iter().enumerate() {
                let idx = ((pool_id as u32) << 8) | (slot_idx as u32);
                let key = u32_le_hex(idx);
                let val = u32_le_hex(egress_id);
                if current_ring.get(&key) != Some(&val) {
                    puts.push(json!({"op": "put", "object": OBJECT, "map": RING_MAP, "key": key, "value": val}));
                }
            }
        }
        for &prev_pid in self.prev_rings.keys() {
            if !compiled.rings.contains_key(&prev_pid) {
                for slot_idx in 0..RING_SLOTS {
                    let idx = ((prev_pid as u32) << 8) | (slot_idx as u32);
                    let key = u32_le_hex(idx);
                    if current_ring.get(&key) != Some(&zero_hex) {
                        puts.push(json!({"op": "put", "object": OBJECT, "map": RING_MAP, "key": key, "value": zero_hex}));
                    }
                }
            }
        }

        let current_gen = Self::read_sentinel(host).unwrap_or(0);
        let next_gen = if !compiled.active {
            0
        } else {
            saved_gen.max(current_gen).saturating_add(1)
        };
        let cfg_val = encode_config_v1(
            next_gen,
            compiled.config_flags,
            compiled.sticky_mode,
            compiled.sticky_seed,
            compiled.default_pool_id,
        );

        let mut ops = puts;
        ops.extend(deletes);
        ops.push(json!({
            "op": "put",
            "object": OBJECT,
            "map": CONFIG_MAP,
            "key": u32_le_hex(0),
            "value": cfg_val,
        }));

        for chunk in ops.chunks(TX_LIMIT) {
            host.call("ebpf.mapTransaction", json!([{"operations": chunk}]))?;
        }

        self.map_written = Some(desired_tuple);
        self.generation = next_gen;
        Ok(next_gen)
    }

    fn evict_egress_flows(host: &Host, egress_ids: &[u64]) -> usize {
        let mut evicted = 0;
        for &id in egress_ids {
            if let Err(err) = host.call("dataplane.flows.evict", json!([{"egress_id": id}])) {
                host.warn(&format!("Multi-WAN flow eviction for egress {id} failed: {err}"));
            } else {
                evicted += 1;
            }
        }
        evicted
    }

    fn own_egress_targets(host: &Host) -> Vec<Value> {
        let list = host
            .call("dataplane.egressTargets.list", json!([]))
            .unwrap_or(Value::Null);
        js::array(&list)
            .into_iter()
            .filter(|t| {
                let pid = text(t, "plugin_id");
                pid == "multiwan"
                    || (pid.is_empty() && {
                        let id = js::number(g(t, "egress_id")) as u64;
                        (63001..=63999).contains(&id)
                    })
            })
            .collect()
    }

    /// Adds to each WAN how long the TCP connections of the clients took to
    /// open over it lately (`{samples, late, median_us, p90_us}`), when the
    /// host times them. An older host has no such method.
    fn attach_tcp_latency(host: &Host, snapshot: &mut Value) {
        let Ok(view) = host.call("dataplane.latency.read", json!([])) else { return };
        let exits = js::array(g(&view, "interfaces"));
        for wan in snapshot["wans"].as_array_mut().into_iter().flatten() {
            if let Some(latency) = exits.iter().find(|exit| text(exit, "interface") == text(wan, "interface")) {
                wan["tcp_latency"] = latency.clone();
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn build_status_snapshot(
        &self,
        host: &Host,
        settings: &Value,
        wans_cfg: &[(String, Value)],
        resolved: &[(ResolvedWan, bool)],
        rules: &[(String, Value)],
        health: &BTreeMap<String, WanHealth>,
        compiled: &Compiled,
        read_only: bool,
    ) -> Value {
        let targets = Self::own_egress_targets(host);
        let target_by_id: BTreeMap<u64, Value> = targets
            .iter()
            .map(|t| (js::number(g(t, "egress_id")) as u64, t.clone()))
            .collect();

        let wan_rows: Vec<Value> = wans_cfg
            .iter()
            .zip(resolved.iter())
            .map(|((key, cfg), (res, link_up))| {
                let h = health.get(key).cloned().unwrap_or_default();
                let slots = compiled.pool0_shares.get(key).copied().unwrap_or(0);
                let share_pct = ((slots as f64) * 1000.0 / (RING_SLOTS as f64)).round() / 10.0;
                let target = target_by_id.get(&res.egress_id).cloned().unwrap_or(Value::Null);
                let role = if !res.enabled {
                    "disabled"
                } else if !res.healthy {
                    "down"
                } else if compiled.active_wans.contains(key) {
                    "active"
                } else {
                    "standby"
                };
                json!({
                    "key": key,
                    "name": res.name,
                    "enabled": res.enabled,
                    "interface": res.interface,
                    "wan_id": text(cfg, "wan_id"),
                    "source_ip": res.source_ip,
                    "slot": res.slot,
                    "egress_id": res.egress_id,
                    "weight": res.weight,
                    "tier": res.tier,
                    "ipv6_mode": res.ipv6_mode,
                    "ipv6_lan_prefix": res.ipv6_lan_prefix,
                    "ipv6_prefix": res.ipv6_prefix,
                    "pd_prefix": res.pd_prefix,
                    "ipv6_note": compiled.ipv6_notes.get(key).cloned().unwrap_or_default(),
                    "probe_mode": text(cfg, "probe_mode"),
                    "probe_targets": g(cfg, "probe_targets"),
                    "link_up": link_up,
                    "healthy": res.healthy,
                    "role": role,
                    "ring_slots": slots,
                    "share_percent": share_pct,
                    "health": h.to_json(),
                    "egress_target": target,
                    "in_flight": self.in_flight.contains_key(key),
                })
            })
            .collect();

        let healthy_count = resolved.iter().filter(|(r, _)| r.enabled && r.healthy).count();
        let enabled_wans = resolved.iter().filter(|(r, _)| r.enabled).count();
        let active_rules = rules.iter().filter(|(_, r)| flag(r, "enabled")).count();

        json!({
            "enabled": flag(settings, "enabled"),
            "active": compiled.active,
            "flow_cache": "new_flows",
            "read_only": read_only,
            "sticky_mode": text(settings, "sticky_mode"),
            "fail_policy": text(settings, "fail_policy"),
            "ipv6_lan_prefix": text(settings, "ipv6_lan_prefix"),
            "active_tier": compiled.active_tier,
            "active_wans": compiled.active_wans,
            "healthy_wans": healthy_count,
            "enabled_wans": enabled_wans,
            "total_wans": wans_cfg.len(),
            "active_rules": active_rules,
            "total_rules": rules.len(),
            "steer_interfaces": compiled.steer_interfaces,
            "missing_interfaces": compiled.missing_interfaces,
            "warnings": compiled.warnings,
            "wans": wan_rows,
            "targets": targets,
            "updated_at": now_ms(),
        })
    }

    /// The record says which lines carry traffic and why. What moves all the
    /// time, the traffic and the numbers of the checks, only the action tells.
    fn write_status_resource(&self, host: &Host, summary: &Value) {
        let mut stored = summary.clone();
        if let Some(stored) = stored.as_object_mut() {
            stored.remove("targets");
        }
        for wan in stored["wans"].as_array_mut().into_iter().flatten() {
            let health = json!({
                "state": g(g(wan, "health"), "state"),
                "override_mode": g(g(wan, "health"), "override_mode"),
                "last_transition_at": g(g(wan, "health"), "last_transition_at"),
            });
            if let Some(wan) = wan.as_object_mut() {
                wan.remove("egress_target");
                wan.remove("in_flight");
                wan.insert("health".to_string(), health);
            }
        }
        let _ = set_record_if_changed(host, STATUS_RES, STATUS_KEY, &stored, true);
    }

    /// How long ago a WAN was checked. None before the first check, and when
    /// the clock was set back to before the last one.
    fn since_check(health: &BTreeMap<String, WanHealth>, key: &str, now: u64) -> Option<u64> {
        let last = health.get(key).map_or(0, |health| health.last_checked_at);
        (last > 0).then(|| now.checked_sub(last)).flatten()
    }

    /// Whether a line has its carrier back and no check since.
    fn carrier_is_back(&self, key: &str) -> bool {
        self.link_losses.get(key).is_some_and(|loss| loss.back && !loss.asked)
    }

    fn check_interval_ms(&self, key: &str, cfg: &Value, settings: &Value) -> u64 {
        let interval_ms = effective_interval(cfg, settings) * 1000;
        if self.link_losses.get(key).is_some_and(|loss| loss.back) {
            interval_ms.min(RETURNING_INTERVAL_MS)
        } else {
            interval_ms
        }
    }

    fn arm_timers(
        &mut self,
        host: &Host,
        settings: &Value,
        wans_cfg: &[(String, Value)],
        health: &BTreeMap<String, WanHealth>,
    ) {
        if !flag(settings, "enabled") || wans_cfg.is_empty() {
            let _ = host.timer_clear(TIMER_PROBE_TICK);
            let _ = host.timer_clear(TIMER_MAP_CHECK);
            self.watching_maps = false;
            return;
        }
        let (now, monotonic) = (now_ms(), monotonic_ms());
        let mut earliest: Option<u64> = None;
        for (key, cfg) in wans_cfg {
            if !flag(cfg, "enabled") {
                continue;
            }
            let later = self.in_flight.get(key).map(|flight| flight.deadline).or_else(|| self.probe_retry_at.get(key).copied());
            let delay = if let Some(at) = later {
                at.saturating_sub(monotonic)
            } else if self.carrier_is_back(key) {
                0
            } else {
                let interval_ms = self.check_interval_ms(key, cfg, settings);
                match Self::since_check(health, key, now) {
                    Some(since) => interval_ms.saturating_sub(since),
                    None => DEBOUNCE_MS,
                }
            };
            earliest = Some(earliest.map_or(delay, |e| e.min(delay)));
        }
        if let Some(delay) = earliest {
            let delay = delay.clamp(100, 86_400_000);
            let _ = host.timer_set_timeout(TIMER_PROBE_TICK, delay, &json!({}));
        } else {
            let _ = host.timer_clear(TIMER_PROBE_TICK);
        }
        // Set again it would start anew, and with a check of a line every
        // few seconds never run.
        if self.active != self.watching_maps {
            self.watching_maps = if self.active {
                host.timer_set_interval(TIMER_MAP_CHECK, MAP_CHECK_MS, &json!({})).is_ok()
            } else {
                host.timer_clear(TIMER_MAP_CHECK).is_err()
            };
        }
    }

    /// A sync nobody waits for: what fails now is tried again.
    fn sync_or_retry(&mut self, host: &Host) {
        if let Err(err) = self.sync_all(host, false, false) {
            host.error(&format!("Multi-WAN could not apply its state, trying again: {err}"));
            let _ = host.timer_set_timeout(TIMER_RETRY, RETRY_MS, &json!({}));
        }
    }

    /// What the instance before this one last told about the lines: one that
    /// failed since then still has the connections it had, and one that was
    /// out for its carrier still has to pass a check.
    fn recall(&mut self, host: &Host) -> Result<()> {
        if self.recalled {
            return Ok(());
        }
        let told = host.resources_data(STATUS_RES, STATUS_KEY)?;
        for wan in js::array(g(&told, "wans")) {
            let (key, healthy, health) = (text(&wan, "key").to_string(), flag(&wan, "healthy"), g(&wan, "health"));
            // Out, and neither the checks nor anybody by hand took it out.
            let without_carrier = !healthy && text(health, "state") != "down" && text(health, "override_mode") != "down";
            if without_carrier && flag(&told, "enabled") && flag(&wan, "enabled") {
                self.link_losses.entry(key.clone()).or_insert(LinkLoss { told: text(health, "state") == "up", ..LinkLoss::default() });
            }
            self.prev_healthy.insert(key, healthy);
        }
        self.prev_active_tier = g(&told, "active_tier").as_u64();
        self.recalled = true;
        Ok(())
    }

    /// Forgets the health and the override of WANs that were removed: one
    /// that gets the same key later is another line.
    fn forget_removed_wans(&mut self, host: &Host, health: &mut BTreeMap<String, WanHealth>, wan_keys: &BTreeSet<String>) -> Result<()> {
        let known: BTreeSet<String> =
            health.keys().chain(self.in_flight.keys()).chain(self.probe_retry_at.keys()).chain(self.link_losses.keys()).cloned().collect();
        if known.is_subset(wan_keys) {
            return Ok(());
        }
        // A record that is not valid at the moment is still a WAN.
        let stored: BTreeSet<String> = host.resources_list(WANS_RES)?.iter().map(|record| text(record, "key").to_string()).collect();
        let removed: Vec<&String> = known.difference(&stored).collect();
        for key in &removed {
            health.remove(*key);
            self.in_flight.remove(*key);
            self.probe_retry_at.remove(*key);
            self.link_losses.remove(*key);
        }
        if !removed.is_empty() {
            self.save_health(host, health.clone())?;
        }
        Ok(())
    }

    /// Keeps what became of the carriers, against `prev_healthy`: the state
    /// of the checks changes only with their results, and tells nothing of a
    /// line that is out for less.
    fn note_links(&mut self, host: &Host, enabled: bool, health: &BTreeMap<String, WanHealth>, resolved: &[(ResolvedWan, bool)]) {
        for (wan, link_up) in resolved {
            if *link_up {
                if !wan.healthy {
                    if let Some(loss) = self.link_losses.get_mut(&wan.key) {
                        loss.back = true;
                    }
                } else if self.link_losses.remove(&wan.key).is_some_and(|loss| loss.told) {
                    self.push_event(host, "recovery", &wan.key, &format!("down -> up (interface {} is back)", wan.interface));
                }
                continue;
            }
            // A check may have seen it first, and told of it.
            let told_by_check = health.get(&wan.key).is_some_and(|health| health.state == "down" && health.override_mode != "up");
            let carried = enabled && wan.enabled && !told_by_check && self.prev_healthy.get(&wan.key) == Some(&true);
            let loss = self.link_losses.entry(wan.key.clone()).or_default();
            *loss = LinkLoss { told: loss.told || carried, ..LinkLoss::default() };
            if carried {
                let what = match wan.interface.as_str() {
                    "" => "WAN interface is not resolved".to_string(),
                    name => format!("interface {name} or the port below it is down"),
                };
                self.push_event(host, "failover", &wan.key, &format!("up -> down (reason: link_down, err: {what})"));
            }
        }
    }

    fn sync_all(&mut self, host: &Host, read_only: bool, strict: bool) -> Result<Value> {
        let settings = self.load_settings(host)?;
        let wans_cfg = self.load_wans(host, strict)?;
        let wan_keys: BTreeSet<String> = wans_cfg.iter().map(|(k, _)| k.clone()).collect();
        let rules = self.load_rules(host, &wan_keys, strict)?;
        let mut health = self.load_health(host)?;
        if !read_only {
            self.recall(host)?;
            self.forget_removed_wans(host, &mut health, &wan_keys)?;
        }
        health.retain(|k, _| wan_keys.contains(k));

        let links = Self::list_links(host)?;
        let resolved_pairs = self.resolve_wans(host, &settings, &wans_cfg, &health, &links);
        let resolved_wans: Vec<ResolvedWan> = resolved_pairs.iter().map(|(r, _)| r.clone()).collect();

        let compiled = compile(&settings, &resolved_wans, &rules, &self.prev_rings, &|name| Self::resolve_lan_link(name, &links));

        let mut failed_egress = Vec::new();
        let mut recovery_evict_egress = Vec::new();
        let evict_fail = flag(&settings, "evict_on_failover");
        let evict_rec = flag(&settings, "evict_on_recovery");
        for w in &resolved_wans {
            let was = self.prev_healthy.get(&w.key).copied();
            if was == Some(true) && !w.healthy && evict_fail {
                failed_egress.push(w.egress_id);
            }
        }
        if evict_rec {
            if let (Some(prev_t), Some(curr_t)) = (self.prev_active_tier, compiled.active_tier) {
                if curr_t < prev_t {
                    for w in &resolved_wans {
                        if w.tier == prev_t {
                            recovery_evict_egress.push(w.egress_id);
                        }
                    }
                }
            }
        }

        if !read_only {
            self.sync_egress_targets(host, &compiled.egress_targets, &compiled.steer_interfaces)?;
            let saved_gen = Self::saved_generation(host);
            let written = match self.write_maps(host, &compiled, saved_gen) {
                Ok(n) => Some(n),
                Err(err) if not_loaded(&err) => None,
                Err(err) => return Err(err),
            };
            self.sync_hook_bindings(host, &compiled.steer_interfaces)?;
            let next_gen = match written {
                Some(n) => n,
                None if compiled.active => self.write_maps(host, &compiled, saved_gen)?,
                None => saved_gen,
            };
            if next_gen != saved_gen {
                host.kv_set(KV_MAP_STATE, &json!({"generation": next_gen}))?;
            }
            if !failed_egress.is_empty() {
                Self::evict_egress_flows(host, &failed_egress);
            }
            if !recovery_evict_egress.is_empty() {
                Self::evict_egress_flows(host, &recovery_evict_egress);
            }
            self.note_links(host, flag(&settings, "enabled"), &health, &resolved_pairs);
            self.prev_active_tier = compiled.active_tier;
            self.prev_healthy = resolved_wans.iter().map(|w| (w.key.clone(), w.healthy)).collect();
        }

        self.active = compiled.active;
        self.prev_rings = compiled.rings.clone();

        let summary = self.build_status_snapshot(
            host,
            &settings,
            &wans_cfg,
            &resolved_pairs,
            &rules,
            &health,
            &compiled,
            read_only,
        );
        if !read_only {
            self.write_status_resource(host, &summary);
            self.arm_timers(host, &settings, &wans_cfg, &health);
        }
        Ok(summary)
    }

    fn dispatch_due_probes(&mut self, host: &Host, force_wan: Option<&str>) -> Result<usize> {
        let settings = self.load_settings(host)?;
        if !flag(&settings, "enabled") && force_wan.is_none() {
            return Ok(0);
        }
        let wans_cfg = self.load_wans(host, false)?;
        let health = self.load_health(host)?;
        let links = Self::list_links(host)?;
        let resolved_pairs = self.resolve_wans(host, &settings, &wans_cfg, &health, &links);
        let (now, monotonic) = (now_ms(), monotonic_ms());
        let mut dispatched = 0usize;

        for ((key, cfg), (res, _)) in wans_cfg.iter().zip(resolved_pairs.iter()) {
            if let Some(target_key) = force_wan {
                if key != target_key {
                    continue;
                }
            } else if !res.enabled {
                continue;
            }
            if self.in_flight.get(key).is_some_and(|flight| monotonic < flight.deadline) {
                continue;
            }
            self.in_flight.remove(key);

            let interval_ms = self.check_interval_ms(key, cfg, &settings);
            if force_wan.is_none() {
                let waiting = self.probe_retry_at.get(key).is_some_and(|at| monotonic < *at);
                // Its time is over also when the interval says no yet.
                if !waiting {
                    self.probe_retry_at.remove(key);
                }
                if waiting || (!self.carrier_is_back(key) && Self::since_check(&health, key, now).is_some_and(|since| since < interval_ms)) {
                    continue;
                }
            }

            let timeout_ms = effective_timeout_ms(cfg, &settings);
            // No instance before this one gave the same number.
            self.next_probe_id = self.next_probe_id.saturating_add(1).max(now);
            let probe_id = self.next_probe_id;
            let job = json!({
                "probe_id": probe_id,
                "wan": key,
                "slot": res.slot,
                "interface": res.interface,
                "source_ip": res.source_ip,
                "probe_mode": text(cfg, "probe_mode"),
                "probe_targets": g(cfg, "probe_targets"),
                "probe_port": g(cfg, "probe_port"),
                "expected_status": g(cfg, "expected_status"),
                "resolver_ip": text(cfg, "resolver_ip"),
                "timeout_ms": timeout_ms,
            });
            // By the slot: the host keeps every name it was given, sixteen
            // at most.
            let worker_name = format!("probe_{}", res.slot);
            match host.call("worker.dispatch", json!([worker_name, "onProbeRun", job])) {
                Ok(_) => {
                    self.in_flight.insert(
                        key.clone(),
                        InFlightProbe {
                            id: probe_id,
                            started_at: monotonic,
                            deadline: monotonic + probe_budget_ms(timeout_ms, js::array(g(cfg, "probe_targets")).len()) + PROBE_GRACE_MS,
                        },
                    );
                    self.probe_retry_at.remove(key);
                    if let Some(loss) = self.link_losses.get_mut(key) {
                        loss.asked = loss.back;
                    }
                    dispatched += 1;
                }
                Err(err) => {
                    host.warn(&format!("Failed to dispatch Multi-WAN probe for {key}: {err}"));
                    self.probe_retry_at.insert(key.clone(), monotonic + interval_ms);
                }
            }
        }
        self.arm_timers(host, &settings, &wans_cfg, &health);
        Ok(dispatched)
    }

    /// Counts the `report` of a check that runs, and as a failure each one
    /// that is overdue: its handler was stopped before it could tell. Another
    /// report was counted already, or is that of a line which was removed.
    fn collect_probe_results(&mut self, host: &Host, report: &Value) -> Result<()> {
        let settings = self.load_settings(host)?;
        let wans_cfg = self.load_wans(host, false)?;
        let mut health = self.load_health(host)?;
        let mut changed_health = false;
        let mut state_transition = false;
        let mut proven = false;

        for (key, cfg) in &wans_cfg {
            let probe_id = js::number(g(report, "probe_id")) as u64;
            let outcome = if text(report, "wan") == key && self.in_flight.get(key).is_some_and(|flight| flight.id == probe_id) {
                self.in_flight.remove(key);
                ProbeOutcome {
                    ok: flag(report, "ok"),
                    rtt_ms: g(report, "rtt_ms").as_u64(),
                    target: text(report, "target").to_string(),
                    reason: text(report, "reason").to_string(),
                    error: text(report, "error").to_string(),
                    checked_at: js::number(g(report, "checked_at")) as u64,
                }
            } else if let Some(flight) = self.in_flight.get(key).filter(|flight| monotonic_ms() >= flight.deadline) {
                let started = now_ms().saturating_sub(monotonic_ms() - flight.started_at);
                self.in_flight.remove(key);
                ProbeOutcome {
                    ok: false,
                    rtt_ms: None,
                    target: String::new(),
                    reason: "timeout".to_string(),
                    error: "the check did not come to an end in time".to_string(),
                    checked_at: started,
                }
            } else {
                continue;
            };
            let rise = effective_rise(cfg, &settings);
            let fall = effective_fall(cfg, &settings);
            let entry = health.entry(key.clone()).or_default();
            let transition = entry.apply_outcome(&outcome, rise, fall);
            let mut told = false;
            if let Some(loss) = self.link_losses.get_mut(key) {
                told = loss.told;
                if outcome.ok && loss.asked && !loss.proven {
                    loss.proven = true;
                    proven = true;
                }
            }
            state_transition |= transition.is_some();
            // One outage is one entry: that of a carrier stands there, and
            // its end follows when the line carries traffic again.
            if let Some((old_st, new_st)) = transition.filter(|_| !told) {
                let detail = if new_st == "down" {
                    format!(
                        "{old_st} -> down (reason: {}, target: {}, err: {})",
                        outcome.reason,
                        cut(&outcome.target, 120),
                        cut_error(&outcome.error)
                    )
                } else {
                    format!(
                        "{old_st} -> up (target: {}, rtt: {}ms)",
                        cut(&outcome.target, 120),
                        outcome.rtt_ms.unwrap_or(0)
                    )
                };
                self.push_event(
                    host,
                    if new_st == "down" { "failover" } else { "recovery" },
                    key,
                    &detail,
                );
            }
            changed_health = true;
        }

        if state_transition || (changed_health && self.health_unsaved) {
            // The line is down whether or not that can be stored.
            self.health = Some(health.clone());
            self.health_unsaved = true;
            if let Err(err) = self.save_health(host, health.clone()) {
                host.error(&format!("Multi-WAN could not store the state of its lines: {err}"));
            }
        }
        // An instance the host started for this check alone has yet to look
        // after the maps.
        if state_transition || proven || (changed_health && !self.recalled) {
            self.health = Some(health);
            self.sync_or_retry(host);
        } else if changed_health {
            self.arm_timers(host, &settings, &wans_cfg, &health);
            self.health = Some(health);
        }
        Ok(())
    }

    fn handle_probe_worker(&self, host: &Host, payload: &Value) -> Result<Outcome> {
        let wan_key = text(payload, "wan");
        let probe_id = js::number(g(payload, "probe_id")) as u64;
        if wan_key.is_empty() {
            return Ok(Outcome::Done);
        }
        let outcome = execute_probe_job(host, payload, now_ms());
        let report = json!({
            "wan": wan_key,
            "probe_id": probe_id,
            "ok": outcome.ok,
            "rtt_ms": outcome.rtt_ms,
            "target": outcome.target,
            "reason": outcome.reason,
            "error": cut_error(&outcome.error),
            "checked_at": outcome.checked_at,
        });
        host.timer_set_timeout(&format!("{TIMER_PROBE_DONE}{}", js::number(g(payload, "slot")) as u64), 10, &report)?;
        Ok(Outcome::Done)
    }

    fn handle_map_check(&mut self, host: &Host) -> Result<()> {
        if !self.recalled {
            self.sync_or_retry(host);
            return Ok(());
        }
        if !self.active || self.generation == 0 {
            return Ok(());
        }
        let intact = self.map_written.is_some() && Self::read_sentinel(host).ok() == Some(self.generation);
        if !intact {
            self.map_written = None;
            self.sync_or_retry(host);
        }
        Ok(())
    }

    fn list_candidate_interfaces(host: &Host) -> Result<Value> {
        let links = Self::list_links(host)?;
        let wan_core: Vec<Value> = host
            .call("plugins.resources.list", json!(["wan_core", "status"]))
            .map(|v| js::array(&v))
            .unwrap_or_default();
        let lan_core: Vec<Value> = host
            .call("plugins.resources.list", json!(["lan_core", "status"]))
            .map(|v| js::array(&v))
            .unwrap_or_default();
        let ifaces: Vec<Value> = links
            .into_iter()
            .filter(|l| {
                let name = text(l, "name");
                !name.is_empty() && name != "lo"
            })
            .map(|l| {
                json!({
                    "name": g(&l, "name"),
                    "kind": js::or(g(&l, "kind"), &json!("")),
                    "up": link_usable(&l),
                    "index": js::number(g(&l, "ifindex")) as u32,
                    "master_index": js::number(g(&l, "master_ifindex")) as u32,
                })
            })
            .collect();
        Ok(json!({
            "interfaces": ifaces,
            "wan_core": wan_core,
            "lan_core": lan_core,
        }))
    }

    fn handle_action(&mut self, host: &Host, msg: &Message) -> Result<Outcome> {
        let ctx = &msg.ctx;
        let action = js::text(g(g(ctx, "action"), "id"));
        let payload = js::or(g(ctx, "payload"), &json!({})).clone();
        let read_only = msg.request_read_only();

        match action.as_str() {
            "status" => {
                let settings = self.load_settings(host)?;
                let wans_cfg = self.load_wans(host, false)?;
                let wan_keys: BTreeSet<String> = wans_cfg.iter().map(|(k, _)| k.clone()).collect();
                let rules = self.load_rules(host, &wan_keys, false)?;
                let health = self.load_health(host)?;
                let links = Self::list_links(host)?;
                let resolved_pairs = self.resolve_wans(host, &settings, &wans_cfg, &health, &links);
                let resolved_wans: Vec<ResolvedWan> = resolved_pairs.iter().map(|(r, _)| r.clone()).collect();
                let compiled = compile(&settings, &resolved_wans, &rules, &self.prev_rings, &|name| Self::resolve_lan_link(name, &links));
                let mut snap = self.build_status_snapshot(
                    host,
                    &settings,
                    &wans_cfg,
                    &resolved_pairs,
                    &rules,
                    &health,
                    &compiled,
                    read_only,
                );
                snap["events"] = Value::Array(self.load_events(host));
                Self::attach_tcp_latency(host, &mut snap);
                Ok(Outcome::Value(snap))
            }
            "interfaces" => Ok(Outcome::Value(Self::list_candidate_interfaces(host)?)),
            "events" => Ok(Outcome::Value(json!({
                "events": self.load_events(host),
                "read_only": read_only,
            }))),
            "check_record" => Ok(Outcome::Value(Self::check_record(host, &payload)?)),
            "apply" => {
                if read_only {
                    return Err(read_only_error());
                }
                let summary = self.sync_all(host, false, true)?;
                Ok(Outcome::Value(summary))
            }
            "probe_now" => {
                if read_only {
                    return Err(read_only_error());
                }
                let wan_key = text(&payload, "wan").trim().to_string();
                let filter = if wan_key.is_empty() {
                    None
                } else {
                    Some(normalize_key(&json!(wan_key), "wan")?)
                };
                if let Some(ref k) = filter {
                    if host.resources_get(WANS_RES, k)?.is_none() {
                        return Err(fail("multiwan_unknown_wan", &format!("Unknown WAN member: {k}")));
                    }
                }
                let count = self.dispatch_due_probes(host, filter.as_deref())?;
                Ok(Outcome::Value(json!({"dispatched": count, "wan": filter})))
            }
            "force_state" => {
                if read_only {
                    return Err(read_only_error());
                }
                let wan_key = normalize_key(g(&payload, "wan"), "wan")?;
                if host.resources_get(WANS_RES, &wan_key)?.is_none() {
                    return Err(fail("multiwan_unknown_wan", &format!("Unknown WAN member: {wan_key}")));
                }
                let mode = js::string(js::or(g(&payload, "mode"), &json!(""))).trim().to_lowercase();
                if !matches!(mode.as_str(), "auto" | "up" | "down") {
                    return Err(invalid("mode must be auto, up, or down"));
                }
                let mut health = self.load_health(host)?;
                let entry = health.entry(wan_key.clone()).or_default();
                entry.override_mode = mode.clone();
                entry.last_transition_at = now_ms();
                self.save_health(host, health)?;
                self.push_event(host, "override", &wan_key, &format!("manual override set to {mode}"));
                let summary = self.sync_all(host, false, false)?;
                Ok(Outcome::Value(summary))
            }
            "evict_flows" => {
                if read_only {
                    return Err(read_only_error());
                }
                let wan_key = text(&payload, "wan").trim().to_string();
                let wans_cfg = self.load_wans(host, false)?;
                let mut egress_ids = Vec::new();
                if !wan_key.is_empty() {
                    let norm = normalize_key(&json!(wan_key), "wan")?;
                    let found = wans_cfg
                        .iter()
                        .find(|(k, _)| k == &norm)
                        .ok_or_else(|| fail("multiwan_unknown_wan", &format!("Unknown WAN member: {norm}")))?;
                    egress_ids.push(egress_id_for_slot(js::number(g(&found.1, "slot")) as u64));
                } else {
                    for (_, cfg) in &wans_cfg {
                        egress_ids.push(egress_id_for_slot(js::number(g(cfg, "slot")) as u64));
                    }
                }
                let evicted = Self::evict_egress_flows(host, &egress_ids);
                self.push_event(
                    host,
                    "evict",
                    if wan_key.is_empty() { "*" } else { &wan_key },
                    &format!("manual flow eviction across {evicted} egress target(s)"),
                );
                Ok(Outcome::Value(json!({"evicted_targets": evicted, "egress_ids": egress_ids})))
            }
            "reset_health" => {
                if read_only {
                    return Err(read_only_error());
                }
                self.in_flight.clear();
                self.probe_retry_at.clear();
                self.save_health(host, BTreeMap::new())?;
                self.push_event(host, "reset", "*", "health counters and manual overrides cleared");
                let summary = self.sync_all(host, false, false)?;
                Ok(Outcome::Value(summary))
            }
            _ => Err(fail("unknown_action", &format!("Unknown Multi-WAN action: {action}"))),
        }
    }

    fn handle_resource_apply(&mut self, host: &Host, msg: &Message) -> Result<Outcome> {
        if msg.request_read_only() {
            return Err(read_only_error());
        }
        let resource = js::text(g(g(&msg.ctx, "resource"), "id"));
        if !matches!(resource.as_str(), SETTINGS_RES | WANS_RES | RULES_RES) {
            return Ok(Outcome::Done);
        }
        let _ = self.sync_all(host, false, true)?;
        Ok(Outcome::Done)
    }

    fn handle_deactivate(&mut self, host: &Host) -> Result<Outcome> {
        for timer in [TIMER_RECONCILE, TIMER_RETRY, TIMER_PROBE_TICK, TIMER_MAP_CHECK] {
            let _ = host.timer_clear(timer);
        }
        self.in_flight.clear();
        self.probe_retry_at.clear();
        self.link_losses.clear();
        self.active = false;
        self.watching_maps = false;
        let _ = self.sync_hook_bindings(host, &[]);
        let _ = self.sync_egress_targets(host, &BTreeMap::new(), &[]);
        let empty = compile(&default_settings(), &[], &[], &BTreeMap::new(), &|_| None);
        let _ = self.write_maps(host, &empty, self.generation);
        let _ = host.kv_set(KV_MAP_STATE, &json!({"generation": 0}));
        Ok(Outcome::Done)
    }
}

impl Plugin for MultiWanPlugin {
    fn create(_host: &Host, _config: &Value) -> Result<Self> {
        Ok(Self::default())
    }

    fn handle(&mut self, host: &Host, msg: &Message) -> Result<Outcome> {
        let ctx = &msg.ctx;
        match msg.handler.as_str() {
            "onReconcile" => {
                let ro = msg.request_read_only();
                let _ = self.sync_all(host, ro, false)?;
                Ok(Outcome::Done)
            }
            "onDeactivate" => self.handle_deactivate(host),
            "onResourceApply" => self.handle_resource_apply(host, msg),
            "onAction" => self.handle_action(host, msg),
            "onProbeRun" => {
                let payload = js::or(g(ctx, "payload"), &json!({})).clone();
                self.handle_probe_worker(host, &payload)
            }
            "onTimer" => {
                if msg.request_read_only() {
                    return Ok(Outcome::Done);
                }
                let name = js::text(g(g(ctx, "timer"), "name"));
                match name.as_str() {
                    TIMER_RECONCILE | TIMER_RETRY => self.sync_or_retry(host),
                    // Whatever fails, the next check has to come.
                    TIMER_PROBE_TICK => {
                        if let Err(err) = self.collect_probe_results(host, &Value::Null) {
                            host.error(&format!("Multi-WAN could not take in the results of its checks: {err}"));
                        }
                        if let Err(err) = self.dispatch_due_probes(host, None) {
                            host.error(&format!("Multi-WAN could not start its checks, trying again: {err}"));
                            host.timer_set_timeout(TIMER_PROBE_TICK, RETRY_MS, &json!({}))?;
                        }
                    }
                    done if done.starts_with(TIMER_PROBE_DONE) => {
                        self.collect_probe_results(host, g(g(ctx, "timer"), "payload"))?;
                    }
                    TIMER_MAP_CHECK => {
                        self.handle_map_check(host)?;
                    }
                    _ => {}
                }
                Ok(Outcome::Done)
            }
            "onNetEvent" => {
                if !msg.request_read_only() {
                    let _ = arm_once(host, TIMER_RECONCILE, DEBOUNCE_MS);
                }
                Ok(Outcome::Done)
            }
            "onRecordEvent" => {
                if !msg.request_read_only() {
                    let relevant = events(ctx).iter().any(|ev| {
                        let pid = js::text(js::or(g(ev, "plugin_id"), g(g(ev, "payload"), "plugin_id")));
                        let res = js::text(js::or(g(ev, "resource"), g(g(ev, "payload"), "resource_id")));
                        matches!(pid.as_str(), "wan_core" | "lan_core") && res == "status"
                    });
                    if relevant {
                        let _ = arm_once(host, TIMER_RECONCILE, DEBOUNCE_MS);
                    }
                }
                Ok(Outcome::Done)
            }
            "onUpgradeSnapshot" => Ok(Outcome::Value(json!({
                "generation": self.generation,
                "active": self.active,
                "health": self.health.as_ref().map(Self::health_to_json),
            }))),
            "onUpgradeRestore" => {
                let st = g(g(ctx, "upgrade"), "state");
                if st.is_object() {
                    self.generation = js::number(g(st, "generation")) as u64;
                    self.active = flag(st, "active");
                    self.health = g(st, "health").as_object().map(|_| Self::health_from_json(g(st, "health")));
                }
                Ok(Outcome::Done)
            }
            _ => Ok(Outcome::Unhandled),
        }
    }
}

export_plugin!(MultiWanPlugin, "multiwan");
