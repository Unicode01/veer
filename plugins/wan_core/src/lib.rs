//! WAN Core: a protocol-neutral WAN adapter. Drivers (pppoe_client,
//! vpn_core) publish normalized sessions; this plugin owns the Linux L3
//! boundary they hand off through (a dummy, a helper WAN device or a
//! segmented veth pair) with its addresses, routes, rules and neighbors.
//!
//! Repairs run when something changes, not on a polling tick. The host
//! delivers link, address, route, neighbor, rule and offload events for the
//! veer* interfaces this plugin may touch, a resync when events may have been
//! lost, and changes to its own records; each turns into a one-shot timer,
//! armed at most once, so a stream of events cannot keep postponing it:
//! - FULL_EVENT_TIMER, for any network event but a dynamic neighbor changing
//!   state, runs a full apply of every session: interfaces, addresses,
//!   routes, rules, neighbors and offloads. A link going down and up flushes
//!   its routes with no route event of its own, so a link event replays them.
//! - LIGHT_EVENT_TIMER, for a profile edit, reads every session's boundary
//!   links and compares them with its applied status and the record
//!   revisions it last applied; a session that differs gets a full apply.
//!
//! A full apply of a session that is in place writes nothing, so its own
//! changes echo back at most once. A session that did not reach its target
//! phase is retried with its own backoff from RETRY_MIN_MS to RETRY_MAX_MS,
//! and REPAIR_TIMER runs a full apply every SAFETY_REPAIR_MS in case an event
//! was lost without a resync.

#![recursion_limit = "512"]

use std::collections::{BTreeMap, HashMap};

use veer_plugin::js::{self, get as g, truthy};
use veer_plugin::netconf::*;
use veer_plugin::{bail, export_plugin, json, Error, Host, Map, Message, Outcome, Plugin, Result, Value};

const MAIN_ROUTE_TABLE: i64 = 254;
const AUTO_ROUTE_TABLE_BASE: i64 = 12000;
const AUTO_ROUTE_SLOT_COUNT: i64 = 8000;
const AUTO_RULE_PRIORITY_BASE: i64 = 10000;
const REPAIR_TIMER: &str = "wan_repair";
const LIGHT_EVENT_TIMER: &str = "wan_event";
const FULL_EVENT_TIMER: &str = "wan_event_full";
const RETRY_TIMER: &str = "wan_retry";
const SAFETY_REPAIR_MS: u64 = 300_000;
const EVENT_REPAIR_DELAY_MS: u64 = 250;
const RETRY_MIN_MS: u64 = 2000;
const RETRY_MAX_MS: u64 = 60_000;
/// Of a delegated network. A provider itself gets a /20 at most, as a rule.
const SHORTEST_PREFIX: u8 = 20;
// NUD_NOARP | NUD_PERMANENT: entries this plugin installs. Dynamic entries
// cycle through reachable and stale on their own and are not drift.
const NUD_STATIC: i64 = 0x40 | 0x80;

pub struct WanCore {
    /// Retry delay per session key that is not in its target phase yet.
    retry_delays: BTreeMap<String, u64>,
    repaired_revisions: HashMap<String, String>,
}

impl Plugin for WanCore {
    fn create(_host: &Host, _config: &Value) -> Result<Self> {
        Ok(WanCore { retry_delays: BTreeMap::new(), repaired_revisions: HashMap::new() })
    }

    fn handle(&mut self, host: &Host, msg: &Message) -> Result<Outcome> {
        let ctx = &msg.ctx;
        match msg.handler.as_str() {
            "onReconcile" => {
                apply_records(host, &host.resources_list("sessions")?, false)?;
                self.remember_repair_revisions(host, None)?;
                arm_repair_timer(host, None)?;
                // A session that failed here is retried by the check, with backoff.
                host.timer_set_timeout(LIGHT_EVENT_TIMER, RETRY_MIN_MS, &json!({}))?;
                Ok(Outcome::Done)
            }
            "onDeactivate" => {
                self.on_deactivate(host)?;
                Ok(Outcome::Done)
            }
            "onResourceApply" => {
                self.on_resource_apply(host, ctx)?;
                Ok(Outcome::Done)
            }
            "onTimer" => {
                let name = js::text(g(g(ctx, "timer"), "name"));
                if name != REPAIR_TIMER && name != LIGHT_EVENT_TIMER && name != FULL_EVENT_TIMER && name != RETRY_TIMER {
                    return Ok(Outcome::Done);
                }
                let sessions = host.resources_list("sessions")?;
                let incomplete = self.repair_sessions(host, &sessions, name == REPAIR_TIMER || name == FULL_EVENT_TIMER)?;
                arm_repair_timer(host, Some(&sessions))?;
                self.arm_retry_timer(host, &incomplete)?;
                Ok(Outcome::Done)
            }
            // Map events to the repair they need. Events arrive in batches.
            "onNetEvent" => {
                if events(ctx).iter().any(|event| net_event_needs_repair(&js::text(g(event, "topic")), g(event, "payload"))) {
                    arm_once_event(host, FULL_EVENT_TIMER)?;
                }
                Ok(Outcome::Done)
            }
            // Session records arrive through onResourceApply and status
            // records are this plugin's own; a profile edit is applied by
            // comparing revisions.
            "onRecordEvent" => {
                let profile_changed = events(ctx).iter().any(|event| {
                    let plugin_id = js::text(js::or(g(event, "plugin_id"), g(g(event, "payload"), "plugin_id")));
                    let resource = js::text(js::or(g(event, "resource"), g(g(event, "payload"), "resource_id")));
                    (plugin_id.is_empty() || plugin_id == "wan_core") && resource == "profiles"
                });
                if profile_changed {
                    arm_once_event(host, LIGHT_EVENT_TIMER)?;
                }
                Ok(Outcome::Done)
            }
            "onAction" => self.on_action(host, ctx, msg.request_read_only()),
            _ => Ok(Outcome::Unhandled),
        }
    }
}

export_plugin!(WanCore, "wan_core");


fn net_event_needs_repair(topic: &str, payload: &Value) -> bool {
    if topic == "net.neigh" {
        return js::text(g(payload, "operation")) == "delete" || (js::number(g(payload, "state")) as i64 & NUD_STATIC) != 0;
    }
    topic.starts_with("net.")
}

fn arm_once_event(host: &Host, name: &str) -> Result<()> {
    arm_once(host, name, EVENT_REPAIR_DELAY_MS)
}

impl WanCore {
    fn on_deactivate(&mut self, host: &Host) -> Result<()> {
        for name in [REPAIR_TIMER, LIGHT_EVENT_TIMER, FULL_EVENT_TIMER, RETRY_TIMER] {
            host.timer_clear(name)?;
        }
        let records = host.resources_list("sessions")?;
        let mut failures = Vec::new();
        for record in records.iter().filter(|record| !record.is_null()) {
            let payload = json!({"key": g(record, "key"), "session": js::or(g(record, "data"), &json!({}))});
            let result = load_plan(host, &payload).and_then(|plan| teardown_session(host, &plan));
            if let Err(err) = result {
                failures.push(format!("{}: {}", js::token(js::or(g(record, "key"), &json!("default"))), err));
            }
        }
        if !failures.is_empty() {
            bail!("WAN deactivate cleanup failed: {}", failures.join("; "));
        }
        Ok(())
    }

    fn on_resource_apply(&mut self, host: &Host, ctx: &Value) -> Result<()> {
        if js::text(g(g(ctx, "resource"), "id")) != "sessions" {
            return Ok(());
        }
        let records = current_records(host, "sessions", &js::array(g(ctx, "records")))?;
        let applied = apply_records(host, &records, true);
        self.remember_repair_revisions(host, Some(&stored_record_keys(&records)))?;
        let merged = merged_records(host, "sessions", &records)?;
        arm_repair_timer(host, Some(&merged))?;
        if applied.is_err() {
            let keys: Vec<String> = records_by_key(&records).into_keys().collect();
            self.arm_retry_timer(host, &keys)?;
        }
        applied
    }

    /// Applies the sessions that need it (all of them when full) and returns
    /// the keys of those that did not reach their target phase.
    fn repair_sessions(&mut self, host: &Host, sessions: &[Value], full: bool) -> Result<Vec<String>> {
        let profiles = records_by_key(&host.resources_list("profiles")?);
        let statuses = records_by_key(&host.resources_list("status")?);
        let mut next = HashMap::new();
        let mut incomplete = Vec::new();
        for record in sessions.iter().filter(|record| !record.is_null()) {
            let key = js::token(js::or(g(record, "key"), &json!("default")));
            let revisions = record_revisions(Some(record), profiles.get(&key), statuses.get(&key));
            if !full && self.repaired_revisions.get(&key) == Some(&revisions) && session_repair_healthy(host, &key, record, statuses.get(&key))? {
                next.insert(key, revisions);
                continue;
            }
            apply_records(host, std::slice::from_ref(record), false)?;
            let status = host.resources_get("status", &key)?;
            next.insert(key.clone(), record_revisions(Some(record), profiles.get(&key), status.as_ref()));
            if !session_in_target_phase(&key, record, status.as_ref())? {
                incomplete.push(key);
            }
        }
        self.repaired_revisions = next;
        Ok(incomplete)
    }

    /// A full apply outside the timer (reconcile, resource apply) lets the
    /// next ticks start with light checks. Only stored records count: a
    /// record the caller supplied as is may differ from the stored one, which
    /// the next tick then applies in full.
    fn remember_repair_revisions(&mut self, host: &Host, keys: Option<&BTreeMap<String, bool>>) -> Result<()> {
        let sessions = host.resources_list("sessions")?;
        let profiles = records_by_key(&host.resources_list("profiles")?);
        let statuses = records_by_key(&host.resources_list("status")?);
        for session in sessions.iter().filter(|record| !record.is_null()) {
            let key = js::token(js::or(g(session, "key"), &json!("default")));
            if let Some(keys) = keys {
                if !keys.contains_key(&key) {
                    continue;
                }
            }
            let revisions = record_revisions(Some(session), profiles.get(&key), statuses.get(&key));
            self.repaired_revisions.insert(key, revisions);
        }
        Ok(())
    }

    /// A session that is not in place yet (a failed apply, a boundary that
    /// is still coming up) is tried again with backoff: no event may follow.
    /// Each session backs off on its own, so one that keeps failing does not
    /// delay the first retry of another.
    fn arm_retry_timer(&mut self, host: &Host, incomplete: &[String]) -> Result<()> {
        let mut next = BTreeMap::new();
        let mut delay = 0u64;
        for key in incomplete {
            let value = match self.retry_delays.get(key) {
                Some(previous) if *previous > 0 => (previous * 2).min(RETRY_MAX_MS),
                _ => RETRY_MIN_MS,
            };
            next.insert(key.clone(), value);
            delay = if delay == 0 { value } else { delay.min(value) };
        }
        let waiting = !self.retry_delays.is_empty();
        self.retry_delays = next;
        if delay > 0 {
            host.timer_set_timeout(RETRY_TIMER, delay, &json!({}))?;
        } else if waiting {
            host.timer_clear(RETRY_TIMER)?;
        }
        Ok(())
    }

    fn on_action(&mut self, host: &Host, ctx: &Value, read_only: bool) -> Result<Outcome> {
        let action = js::text(g(g(ctx, "action"), "id"));
        let payload = js::or(g(ctx, "payload"), &json!({})).clone();
        if read_only && matches!(action.as_str(), "apply_session" | "prepare_handoff" | "teardown") {
            bail!("read-only mode: {action} is disabled");
        }
        match action.as_str() {
            "apply_session" => {
                let plan = load_plan(host, &payload)?;
                set_record_if_changed(host, "profiles", &plan.key, &stored_profile(host, &plan, &payload)?, true)?;
                set_record_if_changed(host, "sessions", &plan.key, &plan.session, true)?;
                apply_session(host, &plan)?;
                arm_repair_timer(host, None)?;
                Ok(Outcome::Done)
            }
            "prepare_handoff" => {
                let plan = load_plan(host, &payload)?;
                set_record_if_changed(host, "profiles", &plan.key, &stored_profile(host, &plan, &payload)?, true)?;
                Ok(Outcome::Value(prepare_handoff(host, &plan)?))
            }
            "teardown" => {
                let plan = load_plan(host, &payload)?;
                teardown_session(host, &plan)?;
                arm_repair_timer(host, None)?;
                if js::is_true(g(&payload, "forget")) {
                    let deleted = previous_status(host, &plan.key)?;
                    if js::text(g(&deleted, "phase")) != "deleted" {
                        bail!("WAN cleanup incomplete; records retained for retry");
                    }
                    let operations: Vec<Value> = ["profiles", "sessions", "status"]
                        .iter()
                        .map(|id| json!({"op": "delete", "resource": id, "key": plan.key}))
                        .collect();
                    host.call("resources.transaction", json!([operations]))?;
                }
                Ok(Outcome::Done)
            }
            other => bail!("unsupported action {other}"),
        }
    }
}

// After an apply: did it leave the session in its target phase? The
// boundary was just written, so its status is enough.
fn session_in_target_phase(key: &str, record: &Value, status_record: Option<&Value>) -> Result<bool> {
    let status = status_record.map(|record| g(record, "data")).unwrap_or(&Value::Null);
    if !truthy(status) || !js::array(g(status, "cleanup_errors")).is_empty() {
        return Ok(false);
    }
    let phase = js::text(g(status, "phase"));
    let enabled = !js::is_false(g(record, "enabled"));
    // What is pending waits for the session as the rest does.
    if enabled && !session_usable(&normalize_session(key, js::or(g(record, "data"), &json!({})))) {
        return Ok(phase == "skipped");
    }
    if truthy(g(status, "pending")) {
        return Ok(false);
    }
    if !enabled {
        return Ok(phase == "disabled" || phase == "deleted");
    }
    Ok(phase == "applied")
}

fn session_repair_healthy(host: &Host, key: &str, record: &Value, status_record: Option<&Value>) -> Result<bool> {
    let status = status_record.map(|record| g(record, "data")).unwrap_or(&Value::Null);
    if !truthy(status) || !js::array(g(status, "cleanup_errors")).is_empty() {
        return Ok(false);
    }
    let phase = js::text(g(status, "phase"));
    let enabled = !js::is_false(g(record, "enabled"));
    // What is pending waits for the session as the rest does.
    if enabled && !session_usable(&normalize_session(key, js::or(g(record, "data"), &json!({})))) {
        return Ok(phase == "skipped");
    }
    if truthy(g(status, "pending")) {
        return Ok(false);
    }
    if !enabled {
        return Ok(phase == "disabled" || phase == "deleted");
    }
    Ok(phase == "applied" && boundary_healthy(host, status)?)
}

// Cheap link reads only: nothing here creates, changes or claims anything.
fn boundary_healthy(host: &Host, status: &Value) -> Result<bool> {
    let mode = previous_handoff_mode(status);
    let Some(local) = read_link(host, g(status, "local_interface")) else {
        return Ok(false);
    };
    if !js::strict_eq(g(&local, "ifindex"), g(status, "local_ifindex"))
        || !js::is_true(g(&local, "up"))
        || !js::strict_eq(g(&local, "mtu"), g(status, "mtu"))
    {
        return Ok(false);
    }
    let wanted_kind = match mode.as_str() {
        "segmented_veth" => "veth",
        "direct_gro" => "veerwan",
        _ => "dummy",
    };
    if js::text(g(&local, "kind")) != wanted_kind || !g(&local, "kind").is_string() {
        return Ok(false);
    }
    if js::is_true(g(status, "noarp_ready")) && !js::is_false(g(&local, "arp")) {
        return Ok(false);
    }
    let gso = g(g(status, "interface_preparation"), "local_gso");
    if truthy(gso)
        && (!js::strict_eq(g(&local, "gso_max_size"), g(gso, "max_size")) || !js::strict_eq(g(&local, "gso_max_segs"), g(gso, "max_segs")))
    {
        return Ok(false);
    }
    if !addresses_present(g(&local, "addresses"), g(status, "addresses")) {
        return Ok(false);
    }
    if mode != "segmented_veth" {
        return Ok(true);
    }
    let Some(peer) = read_link(host, g(status, "pipeline_interface")) else {
        return Ok(false);
    };
    if !js::strict_eq(g(&peer, "ifindex"), g(status, "pipeline_ifindex"))
        || !js::is_true(g(&peer, "up"))
        || !js::strict_eq(g(&peer, "mtu"), g(status, "mtu"))
    {
        return Ok(false);
    }
    Ok(!truthy(g(&local, "peer_ifindex")) || js::strict_eq(g(&local, "peer_ifindex"), g(&peer, "ifindex")))
}

fn read_link(host: &Host, name: &Value) -> Option<Value> {
    let name = safe_iface_name(name);
    if name.is_empty() {
        return None;
    }
    match host.call("net.link.get", json!([name])) {
        Ok(Value::Null) | Err(_) => None,
        Ok(link) => Some(link),
    }
}

fn addresses_present(actual: &Value, wanted: &Value) -> bool {
    let have: std::collections::HashSet<String> = js::array(actual).iter().map(|value| canonical_cidr(&js::lower(value))).collect();
    cidr_list(wanted).iter().all(|cidr| have.contains(&canonical_cidr(&cidr.to_lowercase())))
}

/// Matches Go's net.IPNet.String() for IPv4 and plain IPv6 addresses. A form
/// it does not recognize stays as written, so the check fails and a full
/// apply runs: slower, never wrong.
fn canonical_cidr(value: &str) -> String {
    let value = value.trim().to_lowercase();
    let Some(slash) = value.find('/') else {
        return value;
    };
    let (ip, bits) = (&value[..slash], &value[slash + 1..]);
    if bits.is_empty() || bits.len() > 3 || !bits.bytes().all(|b| b.is_ascii_digit()) {
        return value;
    }
    let bits = bits.parse::<u32>().unwrap_or(0).to_string();
    if !ipv4_host_cidr(ip).is_empty() {
        let parts: Vec<String> = ip.split('.').map(|part| part.parse::<u32>().unwrap_or(0).to_string()).collect();
        return format!("{}/{bits}", parts.join("."));
    }
    let Some(groups) = expand_ipv6(ip) else {
        return value;
    };
    let (mut best_start, mut best_length) = (-1i32, 0usize);
    let mut i = 0usize;
    while i < 8 {
        if groups[i] != 0 {
            i += 1;
            continue;
        }
        let mut end = i;
        while end < 8 && groups[end] == 0 {
            end += 1;
        }
        if end - i > best_length {
            best_start = i as i32;
            best_length = end - i;
        }
        i = end + 1;
    }
    let hex: Vec<String> = groups.iter().map(|group| format!("{group:x}")).collect();
    if best_length < 2 {
        return format!("{}/{bits}", hex.join(":"));
    }
    let start = best_start as usize;
    format!("{}::{}/{bits}", hex[..start].join(":"), hex[start + best_length..].join(":"))
}

fn expand_ipv6(ip: &str) -> Option<Vec<u32>> {
    if !ip.contains(':') || ip.contains('.') || ip.contains('%') {
        return None;
    }
    let halves: Vec<&str> = ip.split("::").collect();
    if halves.len() > 2 {
        return None;
    }
    let head: Vec<&str> = if halves[0].is_empty() { Vec::new() } else { halves[0].split(':').collect() };
    let tail: Vec<&str> = if halves.len() == 2 && !halves[1].is_empty() { halves[1].split(':').collect() } else { Vec::new() };
    let missing = 8i32 - head.len() as i32 - tail.len() as i32;
    if (halves.len() == 1 && missing != 0) || (halves.len() == 2 && missing < 1) {
        return None;
    }
    let mut parts: Vec<&str> = head;
    if halves.len() == 2 {
        parts.extend(std::iter::repeat_n("0", missing as usize));
    }
    parts.extend(tail);
    let mut out = Vec::with_capacity(8);
    for part in parts {
        if part.is_empty() || part.len() > 4 || !part.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        out.push(u32::from_str_radix(part, 16).ok()?);
    }
    if out.len() == 8 {
        Some(out)
    } else {
        None
    }
}

fn stored_record_keys(records: &[Value]) -> BTreeMap<String, bool> {
    let mut out = BTreeMap::new();
    for record in records.iter().filter(|record| !record.is_null()) {
        if js::number(g(record, "revision")) > 0.0 {
            out.insert(js::token(js::or(g(record, "key"), &json!("default"))), true);
        }
    }
    out
}


fn record_revisions(session: Option<&Value>, profile: Option<&Value>, status: Option<&Value>) -> String {
    [session, profile, status]
        .iter()
        .map(|record| match record {
            Some(record) if truthy(record) => format!(
                "{}/{}/{}",
                if g(record, "revision").is_null() { String::new() } else { js::string(g(record, "revision")) },
                !js::is_false(g(record, "enabled")),
                js::text(g(record, "updated_at"))
            ),
            _ => "-".to_string(),
        })
        .collect::<Vec<_>>()
        .join("|")
}

fn arm_repair_timer(host: &Host, records: Option<&[Value]>) -> Result<()> {
    let owned;
    let sessions = match records {
        Some(records) => records,
        None => {
            owned = host.resources_list("sessions")?;
            &owned
        }
    };
    if sessions.iter().any(|session| !session.is_null() && !js::is_false(g(session, "enabled"))) {
        return host.timer_set_interval(REPAIR_TIMER, SAFETY_REPAIR_MS, &json!({}));
    }
    host.timer_clear(REPAIR_TIMER)
}



fn apply_records(host: &Host, records: &[Value], report_errors: bool) -> Result<()> {
    let mut failures = Vec::new();
    for record in records.iter().filter(|record| !record.is_null()) {
        if js::is_false(g(record, "enabled")) {
            if let Err(err) = disable_session_runtime(host, record) {
                mark_apply_error(host, g(record, "key"), &err)?;
                failures.push(format!("{}: {}", js::token(js::or(g(record, "key"), &json!("default"))), err));
            }
            continue;
        }
        let payload = json!({"key": g(record, "key"), "session": js::or(g(record, "data"), &json!({}))});
        if let Err(err) = load_plan(host, &payload).and_then(|plan| apply_session(host, &plan)) {
            mark_apply_error(host, g(record, "key"), &err)?;
            failures.push(format!("{}: {}", js::token(js::or(g(record, "key"), &json!("default"))), err));
        }
    }
    if report_errors && !failures.is_empty() {
        bail!("failed to apply {} WAN session record(s): {}", failures.len(), failures.join("; "));
    }
    Ok(())
}

fn disable_session_runtime(host: &Host, record: &Value) -> Result<()> {
    let key = js::token(js::or(g(record, "key"), &json!("default")));
    // Teardown is a completed cleanup journal, not a suspended live session.
    // Reconciliation of its disabled record must preserve that proof across
    // restart so protocol drivers can safely recreate their WAN boundary.
    let previous = previous_status(host, &key)?;
    if js::text(g(&previous, "phase")) == "deleted" {
        return Ok(());
    }
    let raw = js::merge(js::or(g(record, "data"), &json!({})), &json!({"state": "down", "usable": false}));
    let plan = load_plan(host, &json!({"key": key, "session": raw}))?;
    let local_interface = safe_iface_name(js::first(&[g(&plan.profile, "local_interface"), g(&raw, "local_interface"), &json!("")]));
    let managed = boundary_managed(host, &previous)?;
    let previous_managed = managed && previous_matches_interface(&previous, &local_interface);
    let previous_segmentation_ready = js::is_true(g(&previous, "noarp_ready")) && !managed_link_changed(&previous, &plan.profile);
    // The boundary stays for the next session, with what the profile gives
    // it. One the profile no longer names goes.
    let mut wanted = Installed::listed(&local_interface, &plan.profile);
    if previous_managed {
        wanted.add_link(boundary(&previous));
    }
    let mut stale = held(&previous, managed).without(&wanted);
    stale.remove_links(host, &Value::Null)?;
    stale.remove(host);
    let pipeline_interface = if previous_managed {
        json!(js::text(js::or(g(&previous, "pipeline_interface"), &json!(""))))
    } else {
        g(&plan.profile, "pipeline_interface").clone()
    };
    let handoff_mode = if previous_managed { json!(previous_handoff_mode(&previous)) } else { g(&plan.profile, "handoff_mode").clone() };
    let mut status = json!({
        "phase": "disabled",
        "wan_id": key,
        "profile_key": js::token(js::or(g(&raw, "profile_key"), &json!(key))),
        "state": first_text(&[g(&raw, "state"), g(&raw, "phase")]),
        "usable": false,
        "driver": first_text(&[g(&raw, "driver")]),
        "driver_plugin": first_text(&[g(&raw, "driver_plugin")]),
        "real_interface": first_text(&[g(&raw, "real_interface"), g(&raw, "interface")]),
        "wan_interface": first_text(&[g(&raw, "wan_interface"), g(&raw, "real_interface"), g(&raw, "interface")]),
        "local_interface": local_interface,
        "local_ifindex": js::or(g(&previous, "local_ifindex"), &json!(0)),
        "local_mac": js::or(g(&previous, "local_mac"), &json!("")),
        "pipeline_interface": pipeline_interface,
        "pipeline_ifindex": js::or(g(&previous, "pipeline_ifindex"), &json!(0)),
        "pipeline_mac": js::or(g(&previous, "pipeline_mac"), &json!("")),
        "handoff_mode": handoff_mode,
        "addresses": g(&plan.profile, "addresses"),
        "routes": g(&plan.profile, "routes"),
        "rules": g(&plan.profile, "rules"),
        "neighbors": g(&plan.profile, "neighbors"),
        "ipv6_route_table": g(&plan.profile, "ipv6_route_table"),
        "ipv6_rule_priority": g(&plan.profile, "ipv6_rule_priority"),
        "cleanup_errors": stale.errors(),
        "managed_link": previous_managed,
        "original_arp": g(&previous, "original_arp"),
        "arp_disabled_by_plugin": js::is_true(g(&previous, "arp_disabled_by_plugin")) && previous_matches_interface(&previous, &local_interface),
        "noarp_ready": previous_segmentation_ready,
    });
    if !local_interface.is_empty() {
        let handoff_profile = json!({
            "local_interface": local_interface,
            "pipeline_interface": status["pipeline_interface"],
            "handoff_mode": status["handoff_mode"],
            "egress_nat_redirect_mode": "",
        });
        status["veer_core"] = veer_core_handoff(&handoff_profile, previous_segmentation_ready);
    }
    stale.set_pending(&mut status);
    set_record_if_changed(host, "status", &key, &status, false)
}

fn mark_apply_error(host: &Host, key: &Value, error: &Error) -> Result<()> {
    let key = js::token(js::or(key, &json!("default")));
    let mut previous = previous_status(host, &key)?;
    if !previous.is_object() {
        previous = json!({});
    }
    previous["phase"] = json!("error");
    previous["wan_id"] = json!(key);
    previous["last_error"] = json!(error.to_string());
    set_record_if_changed(host, "status", &key, &previous, false)
}

/// A normalized session with its profile.
struct Plan {
    key: String,
    session: Value,
    profile: Value,
}

fn load_plan(host: &Host, payload: &Value) -> Result<Plan> {
    let inline_session = js::or(g(payload, "session"), g(payload, "link"));
    let inline_identity = if truthy(inline_session) { js::or(g(inline_session, "wan_id"), g(inline_session, "profile_key")) } else { &Value::Null };
    let key = js::token(js::first(&[
        g(payload, "wan_id"),
        g(payload, "profile_key"),
        g(payload, "profile"),
        g(payload, "key"),
        inline_identity,
        &json!("default"),
    ]));
    let session_base = host.resources_data("sessions", &key)?;
    let inline = if truthy(inline_session) { inline_session } else if truthy(payload) { payload } else { &Value::Null };
    let raw_session = js::merge(&session_base, inline);
    let session = normalize_session(&key, &raw_session);
    // A driver that writes the session itself (PPPoE Client) leaves it as it
    // came, so this comes back with every repair.
    let given = first_text(&[g(&raw_session, "pd_prefix")]);
    if !given.is_empty() && !assignable_prefix(&given) {
        host.warn(&format!("WAN {key}: the uplink delegated {given}, which is no network of one line: not used"));
    }
    let profile_raw = js::merge(&js::merge(&raw_session, &load_profile(host, &key)?), payload);
    let profile = normalize_profile(host, &key, &session, &profile_raw)?;
    Ok(Plan { key, session, profile })
}

fn load_profile(host: &Host, key: &str) -> Result<Value> {
    host.resources_data("profiles", key)
}

fn stored_profile(host: &Host, plan: &Plan, payload: &Value) -> Result<Value> {
    let inline = js::or(js::or(g(payload, "session"), g(payload, "link")), &json!({})).clone();
    let previous = load_profile(host, &plan.key)?;
    let raw = js::merge(&js::merge(&previous, &inline), payload);
    let profile = &plan.profile;
    let mut out = json!({
        "profile_key": plan.key,
        "local_interface": profile["local_interface"],
        "pipeline_interface": profile["pipeline_interface"],
        "handoff_mode": profile["handoff_mode"],
        "mtu": profile["mtu"],
        "interface_preparation": profile["interface_preparation"],
        "addresses": cidr_list(js::first(&[g(&raw, "addresses"), g(&raw, "local_addresses"), &json!([])])),
        "routes": js::array(g(&raw, "routes")),
        "rules": js::array(g(&raw, "rules")),
        "neighbors": js::array(g(&raw, "neighbors")),
        "ipv6_route_table": profile["ipv6_route_table"],
        "ipv6_rule_priority": profile["ipv6_rule_priority"],
        "route_metric": profile["route_metric"],
        "route_metric_v6": profile["route_metric_v6"],
        "egress_nat_redirect_mode": profile["egress_nat_redirect_mode"],
    });
    for field in ["install_default_route", "install_default_route_v6"] {
        if js::has_own(&previous, field) || js::has_own(&inline, field) || js::has_own(payload, field) {
            out[field] = profile[field].clone();
        }
    }
    Ok(out)
}

fn apply_session(host: &Host, plan: &Plan) -> Result<()> {
    let previous = previous_status(host, &plan.key)?;
    let session = &plan.session;
    let profile = &plan.profile;
    if !session_usable(session) {
        let previous_segmentation_ready = js::is_true(g(&previous, "noarp_ready")) && !managed_link_changed(&previous, profile);
        let mut status = json!({
            "phase": "skipped",
            "reason": "wan session is not usable",
            "wan_id": plan.key,
            "state": session["state"],
            "usable": session["usable"],
            "driver": session["driver"],
            "driver_plugin": session["driver_plugin"],
            "real_interface": session["real_interface"],
            "wan_interface": session["wan_interface"],
            "local_interface": js::or(g(&previous, "local_interface"), &profile["local_interface"]),
            "local_ifindex": js::or(g(&previous, "local_ifindex"), &json!(0)),
            "local_mac": js::or(g(&previous, "local_mac"), &json!("")),
            "pipeline_interface": js::or(g(&previous, "pipeline_interface"), &profile["pipeline_interface"]),
            "pipeline_ifindex": js::or(g(&previous, "pipeline_ifindex"), &json!(0)),
            "pipeline_mac": js::or(g(&previous, "pipeline_mac"), &json!("")),
            "handoff_mode": if truthy(g(&previous, "local_interface")) { json!(previous_handoff_mode(&previous)) } else { profile["handoff_mode"].clone() },
            "managed_link": managed_link_proven(&previous),
            "original_arp": g(&previous, "original_arp"),
            "arp_disabled_by_plugin": js::is_true(g(&previous, "arp_disabled_by_plugin")),
            "segmentation_ready": previous_segmentation_ready,
            "noarp_ready": previous_segmentation_ready,
            "veer_core": veer_core_handoff(profile, previous_segmentation_ready),
            // Nothing is removed while the session is down. Keep the record
            // of what the last apply installed, so the next apply or a
            // teardown can remove what is no longer wanted.
            "addresses": g(&previous, "addresses"),
            "routes": g(&previous, "routes"),
            "rules": g(&previous, "rules"),
            "neighbors": g(&previous, "neighbors"),
            "ipv6_route_table": g(&previous, "ipv6_route_table"),
            "ipv6_rule_priority": g(&previous, "ipv6_rule_priority"),
        });
        Installed::pending(&previous).set_pending(&mut status);
        return set_record_if_changed(host, "status", &plan.key, &status, false);
    }

    let local_interface = js::text(&profile["local_interface"]);
    let mut wanted = Installed::listed(&local_interface, profile);
    wanted.add_link(boundary(profile));
    let previous = claim(host, plan, previous, &wanted)?;
    let LinkReplacement { mut held, mut cleanup_errors, link, managed } = replace_handoff_link(host, &previous, profile)?;
    if !managed {
        held.forget_link(&local_interface);
    }
    let mut stale = held.without(&wanted);
    stale.remove(host);
    cleanup_errors.extend(stale.errors());
    replace_addrs(host, &local_interface, &js::array(&profile["addresses"]))?;
    replace_neighbors(host, &local_interface, &js::array(&profile["neighbors"]))?;
    replace_routes(host, &local_interface, &js::array(&profile["routes"]))?;
    replace_rules(host, &js::array(&profile["rules"]))?;
    let handoff = veer_core_handoff(profile, link.noarp_ready);
    let pipeline = link.pipeline.as_ref();
    let mut status = json!({
        "phase": "applied",
        "wan_id": plan.key,
        "profile_key": session["profile_key"],
        "driver": session["driver"],
        "driver_plugin": session["driver_plugin"],
        "state": session["state"],
        "usable": session["usable"],
        "real_interface": session["real_interface"],
        "wan_interface": session["wan_interface"],
        "local_interface": link.local["name"],
        "local_ifindex": link.local["ifindex"],
        "local_mac": link.local["mac"],
        "pipeline_interface": pipeline.map(|p| p["name"].clone()).unwrap_or(json!("")),
        "pipeline_ifindex": pipeline.map(|p| p["ifindex"].clone()).unwrap_or(json!(0)),
        "pipeline_mac": pipeline.map(|p| p["mac"].clone()).unwrap_or(json!("")),
        "handoff_mode": link.mode,
        "segmentation_ready": link.mode == "segmented_veth" && pipeline.is_some() && link.noarp_ready,
        "noarp_ready": link.noarp_ready,
        "original_arp": link.original_arp,
        "arp_disabled_by_plugin": link.arp_disabled_by_plugin,
        "mtu": profile["mtu"],
        "interface_preparation_request": profile["interface_preparation"],
        "interface_preparation": link.interface_preparation,
        "ipv4": session["ipv4"],
        "ipv4_peer": session["ipv4_peer"],
        "ipv6": session["ipv6"],
        "ipv6_addresses": session["ipv6_addresses"],
        "ipv6_link_local": session["ipv6_link_local"],
        "ipv6_peer_link_local": session["ipv6_peer_link_local"],
        "ipv6_gateway": session["ipv6_gateway"],
        "ipv6_prefix": session["ipv6_prefix"],
        "pd_prefix": session["pd_prefix"],
        "pd_prefixes": session["pd_prefixes"],
        "dns_servers": session["dns_servers"],
        "route_count": js::array(&profile["routes"]).len(),
        "rule_count": js::array(&profile["rules"]).len(),
        "neighbor_count": js::array(&profile["neighbors"]).len(),
        "addresses": profile["addresses"],
        "routes": profile["routes"],
        "rules": profile["rules"],
        "neighbors": profile["neighbors"],
        "ipv6_route_table": profile["ipv6_route_table"],
        "ipv6_rule_priority": profile["ipv6_rule_priority"],
        "cleanup_errors": cleanup_errors,
        "managed_link": managed,
        "veer_core": handoff,
        "veer_parent_interface": handoff["parent_interface"],
        "egress_nat_parent_interface": handoff["egress_nat_interface"],
        "egress_nat_redirect_mode": handoff["egress_nat_redirect_mode"],
        "egress_nat_virtual_source_ip": false,
    });
    stale.set_pending(&mut status);
    set_record_if_changed(host, "status", &plan.key, &status, true)
}

fn previous_status(host: &Host, key: &str) -> Result<Value> {
    host.resources_data("status", key)
}

/// The link a profile or a status names as the WAN boundary. Another kind of
/// link under the same name is another link.
fn boundary(data: &Value) -> Value {
    let mode = previous_handoff_mode(data);
    let pipeline = if mode == "segmented_veth" { safe_iface_name(g(data, "pipeline_interface")) } else { String::new() };
    json!({"name": safe_iface_name(g(data, "local_interface")), "handoff_mode": mode, "pipeline_interface": pipeline})
}

/// Whether WAN Core created the boundary the status names. The host's books
/// say so also when the apply that created it was cut off before its status.
fn boundary_managed(host: &Host, status: &Value) -> Result<bool> {
    let local = safe_iface_name(g(status, "local_interface"));
    if local.is_empty() || js::text(g(status, "phase")) == "deleted" {
        return Ok(false);
    }
    Ok(managed_link_proven(status) || owns_link(host, &local)?)
}

/// What may be in the kernel for the WAN of `status`: what it lists, and what
/// an unfinished run was about to add or could not remove. Of a boundary that
/// is not WAN Core's own only the rules count.
fn held(status: &Value, managed: bool) -> Installed {
    let local = safe_iface_name(g(status, "local_interface"));
    let mut held = Installed::listed(&local, status);
    held.add_link(boundary(status));
    if !managed {
        held.forget_link(&local);
    }
    held.extend(Installed::pending(status));
    held
}

/// Stores what is about to be added, before it is added: the handler may be
/// cut off at any host call from here on, and the next one starts from this.
/// Returns the status as it is stored then; with nothing new it writes
/// nothing.
fn claim(host: &Host, plan: &Plan, previous: Value, wanted: &Installed) -> Result<Value> {
    let fresh = safe_iface_name(g(&previous, "local_interface")).is_empty() || js::text(g(&previous, "phase")) == "deleted";
    let mut claimed = if fresh {
        json!({
            "phase": "applying",
            "wan_id": plan.key,
            "profile_key": plan.session["profile_key"],
            "driver": plan.session["driver"],
            "driver_plugin": plan.session["driver_plugin"],
            "state": plan.session["state"],
            "usable": false,
            "local_interface": plan.profile["local_interface"],
            "pipeline_interface": plan.profile["pipeline_interface"],
            "handoff_mode": plan.profile["handoff_mode"],
            "managed_link": false,
        })
    } else {
        previous.clone()
    };
    let mut pending = Installed::pending(&previous);
    let new = wanted.clone().without(&pending).without(&held(&claimed, true));
    if !fresh && new.is_empty() {
        return Ok(previous);
    }
    pending.extend(new);
    pending.set_pending(&mut claimed);
    let enabled = !fresh && host.resources_get("status", &plan.key)?.is_some_and(|record| !js::is_false(g(&record, "enabled")));
    set_record_if_changed(host, "status", &plan.key, &claimed, enabled)?;
    Ok(claimed)
}

struct LinkReplacement {
    /// What is left in the kernel of what `previous` knows about, with the
    /// links that could not be deleted and why.
    held: Installed,
    cleanup_errors: Vec<String>,
    link: HandoffLink,
    managed: bool,
}

/// Takes away the links `previous` knows about, except the boundary of the
/// profile, and makes sure of that one.
fn replace_handoff_link(host: &Host, previous: &Value, profile: &Value) -> Result<LinkReplacement> {
    let managed = boundary_managed(host, previous)?;
    let changed = managed_link_changed(previous, profile);
    let mut held = held(previous, managed);
    let mut cleanup_errors = Vec::new();
    held.remove_links(host, &boundary(profile))?;
    if changed && !managed {
        restore_previous_arp(host, previous, &mut cleanup_errors);
    }
    let deleted = changed && managed && !held.links().contains(&boundary(previous));
    match ensure_handoff_link(host, profile, previous) {
        Ok(link) => {
            let managed = managed && !changed || link.created || owns_link(host, &js::text(&profile["local_interface"]))?;
            Ok(LinkReplacement { held, cleanup_errors, link, managed })
        }
        Err(err) => {
            if !deleted {
                return Err(err);
            }
            let rollback_error = rollback_previous_handoff(host, previous, profile);
            if !rollback_error.is_empty() {
                bail!("{err}; previous WAN handoff rollback failed: {rollback_error}");
            }
            bail!("{err}; previous WAN handoff restored")
        }
    }
}

fn rollback_previous_handoff(host: &Host, previous: &Value, next_profile: &Value) -> String {
    let local = safe_iface_name(g(previous, "local_interface"));
    if local.is_empty() {
        return "previous local interface is unavailable".to_string();
    }
    let mode = previous_handoff_mode(previous);
    let pipeline = if mode == "segmented_veth" { safe_iface_name(g(previous, "pipeline_interface")) } else { String::new() };
    if mode == "segmented_veth" && pipeline.is_empty() {
        return "previous pipeline interface is unavailable".to_string();
    }
    let fallback_mtu = js::int_value(g(next_profile, "mtu"), 576, 65535, 1492);
    let profile = json!({
        "local_interface": local,
        "pipeline_interface": pipeline,
        "handoff_mode": mode,
        "mtu": js::int_value(g(previous, "mtu"), 576, 65535, fallback_mtu),
        "addresses": cidr_list(js::or(g(previous, "addresses"), &json!([]))),
        "routes": js::array(g(previous, "routes")),
        "rules": js::array(g(previous, "rules")),
        "neighbors": js::array(g(previous, "neighbors")),
        "interface_preparation": normalize_interface_preparation(g(previous, "interface_preparation_request"), g(previous, "mtu")),
    });
    let result: Result<()> = (|| {
        let restored = ensure_handoff_link(host, &profile, previous)?;
        replace_addrs(host, &local, &js::array(&profile["addresses"]))?;
        replace_neighbors(host, &local, &js::array(&profile["neighbors"]))?;
        replace_routes(host, &local, &js::array(&profile["routes"]))?;
        replace_rules(host, &js::array(&profile["rules"]))?;
        let mut updated = if previous.is_object() { previous.clone() } else { json!({}) };
        updated["local_ifindex"] = restored.local["ifindex"].clone();
        updated["local_mac"] = restored.local["mac"].clone();
        updated["pipeline_ifindex"] = restored.pipeline.as_ref().map(|p| p["ifindex"].clone()).unwrap_or(json!(0));
        updated["pipeline_mac"] = restored.pipeline.as_ref().map(|p| p["mac"].clone()).unwrap_or(json!(""));
        let key = js::token(js::or(g(previous, "wan_id"), g(previous, "profile_key")));
        set_record_if_changed(host, "status", &key, &updated, js::is_true(g(previous, "usable")))
    })();
    match result {
        Ok(()) => String::new(),
        Err(err) => err.to_string(),
    }
}

fn managed_link_changed(previous: &Value, profile: &Value) -> bool {
    !safe_iface_name(g(previous, "local_interface")).is_empty() && boundary(previous) != boundary(profile)
}

fn previous_handoff_mode(previous: &Value) -> String {
    let veer_core = g(previous, "veer_core");
    let mode = js::lower(js::first(&[g(previous, "handoff_mode"), g(veer_core, "mode"), &json!("")]));
    if mode == "direct_gro" {
        return mode;
    }
    if mode == "segmented_veth" || mode == "vtap" {
        "segmented_veth".to_string()
    } else {
        "direct".to_string()
    }
}

fn managed_link_proven(previous: &Value) -> bool {
    if js::text(g(previous, "phase")) == "deleted" {
        return false;
    }
    js::is_true(g(previous, "managed_link"))
}

fn previous_matches_interface(previous: &Value, local_interface: &str) -> bool {
    let local_interface = safe_iface_name(&json!(local_interface));
    if local_interface.is_empty() {
        return false;
    }
    safe_iface_name(g(previous, "local_interface")) == local_interface
}

fn link_delete_skip_reason(previous: &Value) -> &'static str {
    if js::text(g(previous, "phase")) == "deleted" {
        return "previous wan_core status already deleted this plugin-managed handoff";
    }
    "no previous wan_core status proves this handoff was plugin-managed"
}

fn teardown_session(host: &Host, plan: &Plan) -> Result<()> {
    let previous = previous_status(host, &plan.key)?;
    host.resources_set("sessions", &plan.key, &plan.session, false)?;
    let managed = boundary_managed(host, &previous)?;
    let mut held = held(&previous, managed);
    held.remove(host);
    let mut arp_errors = Vec::new();
    let mut delete_error = String::new();
    let mut arp_restored = false;
    let old = boundary(&previous);
    let delete_target = if managed { js::text(&old["name"]) } else { String::new() };
    if managed && held.has_rule_naming(&delete_target) {
        delete_error = format!("a rule that names {delete_target} is still there");
    } else if managed {
        match delete_link(host, &delete_target) {
            Ok(()) => held.forget_link(&delete_target),
            Err(err) => delete_error = err.to_string(),
        }
    } else {
        arp_restored = restore_previous_arp(host, &previous, &mut arp_errors);
    }
    held.remove_links(host, &old)?;
    let mut cleanup_errors = held.errors();
    cleanup_errors.extend(arp_errors);
    let link_deleted = managed && delete_error.is_empty();
    let arp_disabled_before = js::is_true(g(&previous, "arp_disabled_by_plugin"));
    let arp_still_managed = if link_deleted {
        false
    } else if !delete_error.is_empty() {
        arp_disabled_before
    } else {
        !arp_restored && arp_disabled_before
    };
    // The driver stays named while the cleanup is unfinished: it checks the
    // status before it retries the teardown, and nothing may rewrite it first.
    let named = if managed { &old } else { &plan.profile };
    let mut status = json!({
        "phase": "deleted",
        "wan_id": plan.key,
        "profile_key": plan.session["profile_key"],
        "driver": plan.session["driver"],
        "driver_plugin": plan.session["driver_plugin"],
        "local_interface": if managed { json!(delete_target) } else { plan.profile["local_interface"].clone() },
        "pipeline_interface": named["pipeline_interface"],
        "handoff_mode": named["handoff_mode"],
        "cleanup_errors": cleanup_errors,
        // Until it is deleted: a repeat has nothing to look for then.
        "managed_link": managed && !link_deleted,
        "original_arp": g(&previous, "original_arp"),
        "arp_disabled_by_plugin": arp_still_managed,
        "noarp_ready": arp_still_managed && js::is_true(g(&previous, "noarp_ready")),
        "arp_restored": arp_restored && arp_disabled_before,
        "link_delete_skipped": !managed,
        "veer_core": veer_core_handoff(&plan.profile, false),
    });
    if !managed {
        status["link_delete_skip_reason"] = json!(link_delete_skip_reason(&previous));
    }
    held.set_pending(&mut status);
    if !delete_error.is_empty() {
        status["phase"] = json!("delete_failed");
        status["last_error"] = json!(delete_error);
    } else if !cleanup_errors_of(&status).is_empty() {
        status["phase"] = json!("delete_partial");
        status["last_error"] = json!(cleanup_errors_of(&status).join("; "));
    }
    set_record_if_changed(host, "status", &plan.key, &status, false)
}

fn cleanup_errors_of(status: &Value) -> Vec<String> {
    js::array(g(status, "cleanup_errors")).iter().map(js::text).collect()
}





fn session_usable(session: &Value) -> bool {
    if js::is_false(g(session, "usable")) {
        return false;
    }
    let state = js::lower(g(session, "state"));
    state.is_empty() || state == "up" || state == "ready" || state == "active"
}

fn prepare_handoff(host: &Host, plan: &Plan) -> Result<Value> {
    let previous = previous_status(host, &plan.key)?;
    let profile = &plan.profile;
    let mut wanted = Installed::default();
    wanted.add_link(boundary(profile));
    let previous = claim(host, plan, previous, &wanted)?;
    let changed = managed_link_changed(&previous, profile);
    let LinkReplacement { held, mut cleanup_errors, link, managed } = replace_handoff_link(host, &previous, profile)?;
    // The boundary keeps what the last session installed on it until the next
    // one is applied. Of another boundary only the rules are left.
    let mut stale = held.without(&wanted);
    if changed {
        stale.remove(host);
    } else {
        stale = stale.without(&Installed::listed(&js::text(&profile["local_interface"]), &previous));
    }
    cleanup_errors.extend(stale.errors());
    let handoff = veer_core_handoff(profile, link.noarp_ready);
    let pipeline = link.pipeline.as_ref();
    let mut status = json!({
        "phase": if cleanup_errors.is_empty() { "prepared" } else { "prepared_partial" },
        "wan_id": plan.key,
        "profile_key": plan.session["profile_key"],
        "driver": plan.session["driver"],
        "driver_plugin": plan.session["driver_plugin"],
        "state": js::or(&plan.session["state"], &json!("prepared")),
        "usable": false,
        "real_interface": plan.session["real_interface"],
        "wan_interface": plan.session["wan_interface"],
        "local_interface": link.local["name"],
        "local_ifindex": link.local["ifindex"],
        "local_mac": link.local["mac"],
        "pipeline_interface": pipeline.map(|p| p["name"].clone()).unwrap_or(json!("")),
        "pipeline_ifindex": pipeline.map(|p| p["ifindex"].clone()).unwrap_or(json!(0)),
        "pipeline_mac": pipeline.map(|p| p["mac"].clone()).unwrap_or(json!("")),
        "handoff_mode": link.mode,
        "segmentation_ready": link.mode == "segmented_veth" && pipeline.is_some() && link.noarp_ready,
        "noarp_ready": link.noarp_ready,
        "original_arp": link.original_arp,
        "arp_disabled_by_plugin": link.arp_disabled_by_plugin,
        "mtu": profile["mtu"],
        "interface_preparation_request": profile["interface_preparation"],
        "interface_preparation": link.interface_preparation,
        "addresses": profile["addresses"],
        "cleanup_errors": cleanup_errors,
        "managed_link": managed,
        "veer_core": handoff,
        "note": "The local boundary is prepared; WAN egress remains disabled until a usable session is applied.",
    });
    if !changed && g(&previous, "addresses").is_array() {
        for field in ["addresses", "routes", "rules", "neighbors", "ipv6_route_table", "ipv6_rule_priority"] {
            status[field] = g(&previous, field).clone();
        }
    }
    stale.set_pending(&mut status);
    if !cleanup_errors.is_empty() {
        status["last_error"] = json!(cleanup_errors.join("; "));
    }
    set_record_if_changed(host, "status", &plan.key, &status, false)?;
    Ok(status)
}

struct HandoffLink {
    mode: String,
    local: Value,
    pipeline: Option<Value>,
    created: bool,
    noarp_ready: bool,
    original_arp: Value,
    arp_disabled_by_plugin: bool,
    interface_preparation: Value,
}

fn ensure_handoff_link(host: &Host, profile: &Value, previous: &Value) -> Result<HandoffLink> {
    let local_interface = js::text(g(profile, "local_interface"));
    if js::text(g(profile, "handoff_mode")) == "segmented_veth" {
        // The pipeline end is internal plumbing: hosts that understand the
        // flag keep it out of user interface lists.
        let pair = host.call(
            "net.link.ensureVeth",
            json!([{
                "host": profile["local_interface"],
                "peer": profile["pipeline_interface"],
                "mtu": profile["mtu"],
                "up": true,
                "peer_internal": true,
            }]),
        )?;
        let prepared = ensure_segmented_local_arp(host, &pair, previous, profile)
            .and_then(|arp| prepare_managed_handoff_interfaces(host, profile, Some(&arp.local), Some(g(&pair, "peer"))).map(|prep| (arp, prep)));
        let (arp, preparation) = match prepared {
            Ok(prepared) => prepared,
            Err(err) => {
                if js::is_true(g(&pair, "created")) {
                    if let Err(cleanup) = host.call("net.link.delete", json!([local_interface])) {
                        bail!("{err}; cleanup created veth: {cleanup}");
                    }
                }
                return Err(err);
            }
        };
        return Ok(HandoffLink {
            mode: "segmented_veth".to_string(),
            local: arp.local,
            pipeline: Some(g(&pair, "peer").clone()),
            created: js::is_true(g(&pair, "created")),
            noarp_ready: arp.noarp_ready,
            original_arp: json!(arp.original_arp),
            arp_disabled_by_plugin: arp.arp_disabled_by_plugin,
            interface_preparation: preparation,
        });
    }
    let method = if js::text(g(profile, "handoff_mode")) == "direct_gro" { "net.link.ensureHelperWAN" } else { "net.link.ensureDummy" };
    let dummy = host.call(method, json!([{"name": profile["local_interface"], "mtu": profile["mtu"], "up": true}]))?;
    let link = g(&dummy, "link").clone();
    match prepare_managed_handoff_interfaces(host, profile, Some(&link), None) {
        Ok(preparation) => Ok(HandoffLink {
            mode: js::text(g(profile, "handoff_mode")),
            original_arp: g(&link, "arp").clone(),
            local: link,
            pipeline: None,
            created: js::is_true(g(&dummy, "created")),
            noarp_ready: false,
            arp_disabled_by_plugin: false,
            interface_preparation: preparation,
        }),
        Err(err) => {
            if js::is_true(g(&dummy, "created")) {
                let _ = host.call("net.link.delete", json!([local_interface]));
            }
            Err(err)
        }
    }
}

fn prepare_managed_handoff_interfaces(host: &Host, profile: &Value, local: Option<&Value>, pipeline: Option<&Value>) -> Result<Value> {
    let request = g(profile, "interface_preparation");
    let mut result = json!({"applied": false, "local_gso": null, "local_offloads": null, "pipeline_offloads": null, "warnings": []});
    if !truthy(request) {
        return Ok(result);
    }
    let local_name = local.map(|link| g(link, "name")).filter(|name| truthy(name));
    if truthy(g(request, "local_gso")) {
        if let Some(name) = local_name {
            let gso = host.call("net.link.setGSO", json!([name, request["local_gso"]]))?;
            result["local_gso"] = json!({
                "interface": name,
                "max_size": js::or(g(&gso, "gso_max_size"), &request["local_gso"]["max_size"]),
                "max_segs": js::or(g(&gso, "gso_max_segs"), &request["local_gso"]["max_segs"]),
            });
        }
    }
    let mut warnings = Vec::new();
    result["local_offloads"] = prepare_managed_handoff_offloads(host, request, local, g(request, "local_offloads"), "local", &mut warnings)?;
    result["pipeline_offloads"] = prepare_managed_handoff_offloads(host, request, pipeline, g(request, "pipeline_offloads"), "pipeline", &mut warnings)?;
    result["warnings"] = Value::Array(warnings);
    result["applied"] = json!(true);
    Ok(result)
}

fn prepare_managed_handoff_offloads(host: &Host, request: &Value, link: Option<&Value>, features: &Value, role: &str, warnings: &mut Vec<Value>) -> Result<Value> {
    let Some(link) = link else {
        return Ok(Value::Null);
    };
    let name = g(link, "name");
    if !truthy(features) || !truthy(name) {
        return Ok(Value::Null);
    }
    match host.call("net.link.setOffloads", json!([name, features])) {
        Ok(_) => Ok(json!({"interface": name, "features": features})),
        Err(err) => {
            if !truthy(g(request, "allow_unsafe_offloads")) {
                bail!("prepare WAN handoff {role} offloads on {}: {err}", js::string(name));
            }
            warnings.push(json!({"interface": name, "role": role, "warning": err.to_string()}));
            Ok(Value::Null)
        }
    }
}

struct ArpState {
    local: Value,
    noarp_ready: bool,
    original_arp: bool,
    arp_disabled_by_plugin: bool,
}

fn ensure_segmented_local_arp(host: &Host, pair: &Value, previous: &Value, profile: &Value) -> Result<ArpState> {
    let mut local = js::or(g(pair, "host"), &json!({})).clone();
    let continued = !managed_link_changed(previous, profile)
        && safe_iface_name(g(previous, "local_interface")) == safe_iface_name(g(profile, "local_interface"))
        && previous_handoff_mode(previous) == "segmented_veth";
    let mut original_arp = !js::is_false(g(&local, "arp"));
    let mut disabled_by_plugin = false;
    if continued && js::is_true(g(previous, "arp_disabled_by_plugin")) {
        original_arp = !js::is_false(g(previous, "original_arp"));
        disabled_by_plugin = true;
    }
    if !js::is_false(g(&local, "arp")) {
        local = host.call("net.link.setARP", json!([profile["local_interface"], false]))?;
        disabled_by_plugin = original_arp;
    }
    if !truthy(&local) || !js::is_false(g(&local, "arp")) {
        bail!("segmented WAN local interface did not enter NOARP state");
    }
    Ok(ArpState { local, noarp_ready: true, original_arp, arp_disabled_by_plugin: disabled_by_plugin })
}

fn restore_previous_arp(host: &Host, previous: &Value, errors: &mut Vec<String>) -> bool {
    if !js::is_true(g(previous, "arp_disabled_by_plugin")) || !js::is_true(g(previous, "original_arp")) {
        return true;
    }
    let local = safe_iface_name(g(previous, "local_interface"));
    if local.is_empty() {
        return true;
    }
    match host.call("net.link.setARP", json!([local, true])) {
        Ok(_) => true,
        Err(err) => {
            errors.push(format!("restore ARP {local}: {err}"));
            false
        }
    }
}

fn veer_core_handoff(profile: &Value, segmentation_ready: bool) -> Value {
    let segmented = js::text(g(profile, "handoff_mode")) == "segmented_veth";
    json!({
        "mode": if segmented { "segmented_veth" } else { "single_local_boundary" },
        "parent_interface": g(profile, "local_interface"),
        "ingress_interface": g(profile, "local_interface"),
        "route_interface": g(profile, "local_interface"),
        "tunnel_interface": if segmented { g(profile, "pipeline_interface").clone() } else { json!("") },
        "egress_nat_interface": g(profile, "local_interface"),
        "egress_nat_redirect_mode": g(profile, "egress_nat_redirect_mode"),
        "segmentation_ready": segmented && segmentation_ready,
        "note": if segmented {
            "Veer/Egress NAT targets the local veth; the kernel segments GSO before the protocol plugin runs on the pipeline peer."
        } else {
            "Veer/Egress NAT redirects L3 traffic to the local boundary; the protocol plugin handles its TC hooks."
        },
    })
}


fn normalize_session(key: &str, raw: &Value) -> Value {
    let ipv6_addresses = js::array(g(raw, "ipv6_addresses"));
    // The plugins of the LAN take the first of these if there is no pd_prefix.
    let pd_prefixes: Vec<Value> = js::array(g(raw, "pd_prefixes")).into_iter().filter(|item| assignable_prefix(&delegated(item))).collect();
    let dns_servers = js::array(g(raw, "dns_servers"));
    let first_ipv6 = ipv6_addresses.first().map(|item| g(item, "address").clone()).unwrap_or(Value::Null);
    let assignable = |prefix: String| if assignable_prefix(&prefix) { prefix } else { String::new() };
    let pd_prefix = assignable(first_text(&[g(raw, "pd_prefix")]));
    let pd_prefix = if pd_prefix.is_empty() { pd_prefixes.first().map(delegated).unwrap_or_default() } else { pd_prefix };
    json!({
        "wan_id": js::token(js::or(g(raw, "wan_id"), &json!(key))),
        "profile_key": js::token(js::or(g(raw, "profile_key"), &json!(key))),
        "driver": first_text(&[g(raw, "driver")]),
        "driver_plugin": first_text(&[g(raw, "driver_plugin")]),
        "state": first_text(&[g(raw, "state"), g(raw, "phase")]),
        "usable": js::bool_value(g(raw, "usable"), true),
        "real_interface": first_text(&[g(raw, "real_interface"), g(raw, "interface")]),
        "wan_interface": first_text(&[g(raw, "wan_interface"), g(raw, "real_interface"), g(raw, "interface")]),
        "peer_mac": first_text(&[g(raw, "peer_mac"), g(raw, "ac_mac"), g(raw, "wan_dst_mac")]),
        "ipv4": first_text(&[g(raw, "ipv4"), g(raw, "ipv4_address")]),
        "ipv4_peer": first_text(&[g(raw, "ipv4_peer"), g(raw, "peer_ipv4"), g(raw, "gateway")]),
        "ipv6": first_text(&[g(raw, "ipv6"), g(raw, "ipv6_address"), &first_ipv6]),
        "ipv6_addresses": ipv6_addresses,
        "ipv6_link_local": first_text(&[g(raw, "ipv6_link_local")]),
        "ipv6_peer_link_local": first_text(&[g(raw, "ipv6_peer_link_local"), g(raw, "peer_ipv6_link_local")]),
        "ipv6_gateway": first_text(&[g(raw, "ipv6_gateway"), g(raw, "ipv6_router")]),
        "ipv6_prefix": assignable(first_text(&[g(raw, "ipv6_prefix")])),
        "pd_prefix": pd_prefix,
        "pd_prefixes": pd_prefixes,
        "dns_servers": dns_servers,
        "install_default_route_v6": js::bool_value(g(raw, "install_default_route_v6"), false),
        "mtu": js::int_value(js::or(g(raw, "mtu"), g(raw, "mru")), 576, 65535, 1492),
        "session_id": js::int_value(g(raw, "session_id"), 0, 65535, 0),
        "updated_at": first_text(&[g(raw, "updated_at")]),
    })
}

/// The network of an entry of `pd_prefixes`.
fn delegated(item: &Value) -> String {
    if item.is_object() { first_text(&[g(item, "prefix"), g(item, "cidr")]) } else { first_text(&[item]) }
}

/// Whether an uplink can have been given this network. Its routes and rules
/// here take everything in it: with half of the IPv6 Internet for a prefix the
/// LAN, and every other uplink, would lose the hosts there.
fn assignable_prefix(value: &str) -> bool {
    let Some((ip, bits)) = value.split_once('/').filter(|_| valid_ipv6_cidr(value)) else {
        return false;
    };
    let first = ip.parse::<std::net::Ipv6Addr>().map_or(0, |ip| ip.segments()[0]);
    bits.parse::<u8>().is_ok_and(|bits| bits >= SHORTEST_PREFIX) && (first & 0xe000 == 0x2000 || first & 0xfe00 == 0xfc00)
}

fn normalize_profile(host: &Host, key: &str, session: &Value, raw: &Value) -> Result<Value> {
    let local_interface = validate_wan_iface(&js::text(js::or(g(raw, "local_interface"), &json!("veerlocal0"))), "local_interface")?;
    let default_mode = {
        let driver = js::lower(js::first(&[g(session, "driver"), g(raw, "driver"), g(raw, "driver_plugin")]));
        if driver == "pppoe" || js::lower(g(raw, "driver_plugin")) == "pppoe_client" {
            "segmented_veth"
        } else {
            "direct"
        }
    };
    let handoff_mode = normalize_handoff_mode(js::first(&[g(raw, "handoff_mode"), g(raw, "pipeline_mode"), &json!(default_mode)]));
    let derived = if handoff_mode == "segmented_veth" { json!(derived_pipeline_interface(&local_interface, key)) } else { json!("") };
    let pipeline_interface = if handoff_mode == "segmented_veth" {
        validate_wan_iface(&js::text(js::first(&[g(raw, "pipeline_interface"), g(raw, "tunnel_interface"), g(raw, "vtap_interface"), &derived])), "pipeline_interface")?
    } else {
        String::new()
    };
    if handoff_mode == "segmented_veth" && local_interface == pipeline_interface {
        bail!("local_interface and pipeline_interface must be different");
    }
    let mut addresses = cidr_list(js::first(&[g(raw, "addresses"), g(raw, "local_addresses"), &json!([])]));
    for cidr in &addresses {
        if !valid_cidr(cidr) {
            bail!("invalid address CIDR: {cidr}");
        }
    }
    let mut routes = js::array(g(raw, "routes"));
    for route in &routes {
        let dst = js::text(g(route, "dst"));
        if dst.is_empty() || (dst != "default" && !valid_cidr(&dst)) {
            bail!("invalid static route destination: {dst}");
        }
    }
    let mut rules = js::array(g(raw, "rules"));
    let mut neighbors = js::array(g(raw, "neighbors"));
    let route_metric = parse_strict_int_or_default(g(raw, "route_metric"), "route_metric", 0, 2147483647, 0)?;
    let route_metric_v6 = parse_strict_int_or_default(g(raw, "route_metric_v6"), "route_metric_v6", 0, 2147483647, 0)?;
    let install_default_route_v6 = js::bool_value(g(raw, "install_default_route_v6"), js::is_true(g(session, "install_default_route_v6")));
    let identity = allocate_ipv6_routing_identity(host, key, raw)?;
    if session_usable(session) {
        let ipv4 = js::text(g(session, "ipv4"));
        let ipv4_cidr = strict_ipv4_host_cidr(&ipv4);
        let ipv6 = js::text(g(session, "ipv6"));
        let ipv6_cidr = strict_ipv6_host_cidr(&ipv6);
        addresses = append_cidr_unique(addresses, &ipv4_cidr);
        addresses = append_cidr_unique(addresses, &ipv6_cidr);
        addresses = append_cidr_unique(addresses, &ipv6_link_local_cidr(&js::text(g(session, "ipv6_link_local"))));
        let ipv4_peer_cidr = strict_ipv4_host_cidr(&js::text(g(session, "ipv4_peer")));
        let segmented = handoff_mode == "segmented_veth" || handoff_mode == "direct_gro";
        if segmented && !ipv4_cidr.is_empty() && !ipv4_peer_cidr.is_empty() {
            // Different PPP sessions often share the same AC address. A route
            // in main would replace another WAN's route even with a
            // different dev/src.
            routes = append_route_unique(routes, json!({"dst": ipv4_peer_cidr, "dev": local_interface, "src": ipv4, "table": identity.table}));
            rules = append_rule_unique(
                rules,
                json!({"family": "ipv4", "priority": identity.priority, "table": identity.table, "src": ipv4_cidr, "dst": ipv4_peer_cidr}),
            );
        }
        if js::bool_value(g(raw, "install_default_route"), false) && !ipv4_cidr.is_empty() {
            routes = append_route_unique(
                routes,
                json!({"dst": "0.0.0.0/0", "dev": local_interface, "src": ipv4, "metric": route_metric}),
            );
        }
        // The route is asked for before the session is there. One that got no
        // IPv6 network has nothing to route.
        let source_prefix = ipv6_route_source_prefix(session);
        if install_default_route_v6 && (!segmented || !source_prefix.is_empty()) {
            if segmented {
                let gateway = first_text(&[g(session, "ipv6_gateway"), g(session, "ipv6_peer_link_local")]);
                if gateway.is_empty() || !truthy(g(session, "peer_mac")) {
                    bail!("segmented IPv6 default route requires IPv6 peer gateway and peer MAC");
                }
                routes = append_route_unique(
                    routes,
                    json!({"dst": "::/0", "dev": local_interface, "gateway": gateway, "table": identity.table,
                        "metric": route_metric_v6}),
                );
                rules = append_rule_unique(rules, json!({"family": "ipv6", "priority": identity.priority, "table": MAIN_ROUTE_TABLE, "dst": source_prefix}));
                rules = append_rule_unique(rules, json!({"family": "ipv6", "priority": identity.priority + 1, "table": identity.table, "src": source_prefix}));
                neighbors = append_neighbor_unique(neighbors, json!({"interface": local_interface, "ip": gateway, "mac": session["peer_mac"], "state": "permanent"}));
            } else if !ipv6_cidr.is_empty() {
                routes = append_route_unique(
                    routes,
                    json!({"dst": "::/0", "dev": local_interface, "src": ipv6, "metric": route_metric_v6}),
                );
            }
        }
    }
    let session_mtu = js::int_value(g(session, "mtu"), 576, 65535, 1492);
    let mtu = parse_mtu_or_default(g(raw, "mtu"), session_mtu)?;
    Ok(json!({
        "profile_key": key,
        "local_interface": local_interface,
        "pipeline_interface": pipeline_interface,
        "handoff_mode": handoff_mode,
        "mtu": mtu,
        "interface_preparation": normalize_interface_preparation(g(raw, "interface_preparation"), &json!(mtu)),
        "addresses": addresses,
        "routes": routes,
        "rules": rules,
        "neighbors": neighbors,
        "ipv6_route_table": identity.table,
        "ipv6_rule_priority": identity.priority,
        "install_default_route": js::bool_value(g(raw, "install_default_route"), false),
        "install_default_route_v6": install_default_route_v6,
        "route_metric": route_metric,
        "route_metric_v6": route_metric_v6,
        "egress_nat_redirect_mode": normalize_redirect_mode(js::first(&[g(raw, "egress_nat_redirect_mode"), g(raw, "redirect_mode"), &json!("")])),
    }))
}

struct RoutingIdentity {
    table: i64,
    priority: i64,
}

fn allocate_ipv6_routing_identity(host: &Host, key: &str, raw: &Value) -> Result<RoutingIdentity> {
    let explicit_table = parse_optional_routing_id(raw, "ipv6_route_table", "route_table_v6", 1, 2147483647)?;
    if matches!(explicit_table, 253..=255) {
        bail!("ipv6_route_table cannot use reserved Linux routing table {explicit_table}");
    }
    let explicit_priority = parse_optional_routing_id(raw, "ipv6_rule_priority", "rule_priority_v6", 1, 32764)?;
    let mut used_tables = std::collections::HashSet::new();
    let mut used_priorities = std::collections::HashSet::new();
    let mut records = host.resources_list("profiles")?;
    records.extend(host.resources_list("status")?);
    let own = js::token(&json!(key));
    for record in records.iter().filter(|record| !record.is_null()) {
        if js::token(js::or(g(record, "key"), &json!("default"))) == own {
            continue;
        }
        let data = g(record, "data");
        let table = parse_optional_routing_id(data, "ipv6_route_table", "route_table_v6", 1, 2147483647).unwrap_or(0);
        let priority = parse_optional_routing_id(data, "ipv6_rule_priority", "rule_priority_v6", 1, 32764).unwrap_or(0);
        if table != 0 {
            used_tables.insert(table);
        }
        if priority != 0 {
            used_priorities.insert(priority);
            used_priorities.insert(priority + 1);
        }
    }
    if explicit_table != 0 && used_tables.contains(&explicit_table) {
        bail!("ipv6_route_table is already assigned to another WAN profile");
    }
    if explicit_priority != 0 && (used_priorities.contains(&explicit_priority) || used_priorities.contains(&(explicit_priority + 1))) {
        bail!("ipv6_rule_priority overlaps another WAN profile");
    }
    if explicit_table != 0 && explicit_priority != 0 {
        return Ok(RoutingIdentity { table: explicit_table, priority: explicit_priority });
    }
    let start = stable_token_hash(key) as i64 % AUTO_ROUTE_SLOT_COUNT;
    for offset in 0..AUTO_ROUTE_SLOT_COUNT {
        let slot = (start + offset) % AUTO_ROUTE_SLOT_COUNT;
        let table = if explicit_table != 0 { explicit_table } else { AUTO_ROUTE_TABLE_BASE + slot };
        let priority = if explicit_priority != 0 { explicit_priority } else { AUTO_RULE_PRIORITY_BASE + slot * 2 };
        if used_tables.contains(&table) || used_priorities.contains(&priority) || used_priorities.contains(&(priority + 1)) {
            continue;
        }
        return Ok(RoutingIdentity { table, priority });
    }
    bail!("no free IPv6 WAN routing identity is available")
}

fn stable_token_hash(value: &str) -> u32 {
    js::fnv1a(&js::token(&json!(value)))
}

fn ipv6_route_source_prefix(session: &Value) -> String {
    first_text(&[g(session, "pd_prefix"), g(session, "ipv6_prefix"), &json!(strict_ipv6_host_cidr(&js::text(g(session, "ipv6"))))])
}

fn normalize_interface_preparation(value: &Value, mtu: &Value) -> Value {
    if !value.is_object() {
        return Value::Null;
    }
    let local_gso = if g(value, "local_gso").is_object() {
        let gso = g(value, "local_gso");
        json!({
            "max_size": js::int_value(g(gso, "max_size"), 576, 65536, js::int_value(mtu, 576, 65536, 1492)),
            "max_segs": js::int_value(g(gso, "max_segs"), 1, 65535, 1),
        })
    } else {
        Value::Null
    };
    let local_offloads = normalize_offload_settings(g(value, "local_offloads"));
    let pipeline_offloads = normalize_offload_settings(g(value, "pipeline_offloads"));
    if local_gso.is_null() && local_offloads.is_null() && pipeline_offloads.is_null() {
        return Value::Null;
    }
    json!({
        "local_gso": local_gso,
        "local_offloads": local_offloads,
        "pipeline_offloads": pipeline_offloads,
        "allow_unsafe_offloads": js::bool_value(g(value, "allow_unsafe_offloads"), false),
    })
}

fn normalize_offload_settings(value: &Value) -> Value {
    let Some(map) = value.as_object() else {
        return Value::Null;
    };
    let mut out = Map::new();
    for name in ["rx", "tx", "sg", "tso", "ufo", "gso", "gro", "lro"] {
        if let Some(setting) = map.get(name) {
            out.insert(name.to_string(), json!(js::is_true(setting)));
        }
    }
    if out.is_empty() {
        Value::Null
    } else {
        Value::Object(out)
    }
}

fn normalize_handoff_mode(value: &Value) -> String {
    let value = js::lower(value);
    match value.as_str() {
        "direct_gro" => value,
        "segmented" | "segmented_veth" | "veth" | "vtap" => "segmented_veth".to_string(),
        _ => "direct".to_string(),
    }
}

fn derived_pipeline_interface(local_interface: &str, key: &str) -> String {
    let seed = format!("{}|{}", local_interface.trim(), js::token(&json!(key)));
    format!("veerp{:08x}", js::fnv1a(&seed))
}




















fn append_cidr_unique(values: Vec<String>, cidr: &str) -> Vec<String> {
    let cidr = cidr.trim();
    if cidr.is_empty() || values.iter().any(|value| value == cidr) {
        return values;
    }
    let mut out = values;
    out.push(cidr.to_string());
    out
}



fn validate_wan_iface(value: &str, field: &str) -> Result<String> {
    let name = iface_name(value, field)?;
    if name == "." || name == ".." || name.chars().any(|ch| ch.is_control() || ch.is_whitespace() || ch == '/' || ch == ':') {
        bail!("{field} contains invalid interface name characters");
    }
    Ok(name)
}

fn parse_strict_i64(value: &Value) -> Option<i64> {
    match value {
        Value::Number(num) => num.as_i64().or_else(|| {
            let f = num.as_f64()?;
            if f.is_finite() && f.fract() == 0.0 && f >= i64::MIN as f64 && f <= i64::MAX as f64 {
                Some(f as i64)
            } else {
                None
            }
        }),
        Value::String(text) => text.trim().parse::<i64>().ok(),
        _ => None,
    }
}

fn is_empty_value(value: &Value) -> bool {
    value.is_null() || matches!(value, Value::String(text) if text.trim().is_empty())
}

fn parse_strict_int_or_default(value: &Value, field: &str, min: i64, max: i64, default: i64) -> Result<i64> {
    if is_empty_value(value) {
        return Ok(default);
    }
    let Some(parsed) = parse_strict_i64(value) else {
        bail!("{field} must be an integer");
    };
    if parsed < min || parsed > max {
        bail!("{field} must be between {min} and {max}");
    }
    Ok(parsed)
}

fn parse_mtu_or_default(value: &Value, default: i64) -> Result<i64> {
    if is_empty_value(value) {
        return Ok(default);
    }
    let Some(parsed) = parse_strict_i64(value) else {
        bail!("mtu must be an integer");
    };
    if parsed == 0 {
        return Ok(default);
    }
    if !(576..=65535).contains(&parsed) {
        bail!("mtu must be between 576 and 65535");
    }
    Ok(parsed)
}

fn parse_optional_routing_id(raw: &Value, primary: &str, alias: &str, min: i64, max: i64) -> Result<i64> {
    let value = if !is_empty_value(g(raw, primary)) { g(raw, primary) } else { g(raw, alias) };
    if is_empty_value(value) {
        return Ok(0);
    }
    let Some(parsed) = parse_strict_i64(value) else {
        bail!("{primary} must be an integer");
    };
    if parsed == 0 {
        return Ok(0);
    }
    if parsed < min || parsed > max {
        bail!("{primary} must be between {min} and {max}");
    }
    Ok(parsed)
}

fn valid_cidr(value: &str) -> bool {
    let Some((ip, prefix)) = value.trim().split_once('/') else {
        return false;
    };
    if prefix.is_empty() || !prefix.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let Ok(bits) = prefix.parse::<u8>() else {
        return false;
    };
    match ip.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(_)) => bits <= 32,
        Ok(std::net::IpAddr::V6(_)) => bits <= 128,
        Err(_) => false,
    }
}

fn valid_ipv6_cidr(value: &str) -> bool {
    let Some((ip, prefix)) = value.trim().split_once('/') else {
        return false;
    };
    if prefix.is_empty() || !prefix.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let Ok(bits) = prefix.parse::<u8>() else {
        return false;
    };
    ip.parse::<std::net::Ipv6Addr>().is_ok() && bits <= 128
}

fn strict_ipv4_host_cidr(value: &str) -> String {
    match value.trim().parse::<std::net::Ipv4Addr>() {
        Ok(addr) => format!("{addr}/32"),
        Err(_) => String::new(),
    }
}

fn strict_ipv6_host_cidr(value: &str) -> String {
    match value.trim().parse::<std::net::Ipv6Addr>() {
        Ok(addr) => format!("{addr}/128"),
        Err(_) => String::new(),
    }
}

fn ipv6_link_local_cidr(value: &str) -> String {
    let Ok(addr) = value.trim().parse::<std::net::Ipv6Addr>() else {
        return String::new();
    };
    if (addr.segments()[0] & 0xffc0) != 0xfe80 {
        return String::new();
    }
    format!("{addr}/64")
}

fn append_route_unique(routes: Vec<Value>, route: Value) -> Vec<Value> {
    let dev = js::text(js::or(g(&route, "dev"), &json!("")));
    let wanted = route_request(&dev, &route).map(|request| route_key(&request));
    let mut out = routes;
    if let Some(wanted) = &wanted {
        if out.iter().any(|existing| route_request(&dev, existing).map(|request| &route_key(&request) == wanted).unwrap_or(false)) {
            return out;
        }
    }
    out.push(route);
    out
}

fn append_rule_unique(rules: Vec<Value>, rule: Value) -> Vec<Value> {
    let Some(wanted) = rule_request(&rule) else {
        return rules;
    };
    let wanted = rule_key(&wanted);
    let mut out = rules;
    if out.iter().any(|existing| rule_request(existing).map(|request| rule_key(&request) == wanted).unwrap_or(false)) {
        return out;
    }
    out.push(rule);
    out
}

fn append_neighbor_unique(neighbors: Vec<Value>, neighbor: Value) -> Vec<Value> {
    let dev = js::text(js::first(&[g(&neighbor, "interface"), g(&neighbor, "dev"), &json!("")]));
    let Some(wanted) = neighbor_request(&dev, &neighbor) else {
        return neighbors;
    };
    let wanted = neighbor_key(&wanted);
    let mut out = neighbors;
    if out.iter().any(|existing| neighbor_request(&dev, existing).map(|request| neighbor_key(&request) == wanted).unwrap_or(false)) {
        return out;
    }
    out.push(neighbor);
    out
}

fn normalize_redirect_mode(value: &Value) -> &'static str {
    match js::lower(value).as_str() {
        "prepared_l2" | "raw_l2" | "vtap" => "prepared_l2",
        _ => "",
    }
}



#[cfg(test)]
mod tests;
