//! QoS: SQM with cake (docs/plugins/qos/DESIGN.md section 3).
//!
//! An upload shaper on each WAN line's physical interface and a download
//! shaper on each LAN bridge, both root qdiscs set through the host's
//! `net.qdisc`. The plugin keeps no list of what it attached: the root
//! qdiscs `net.qdisc.list` reports as `owned` are that list, and the
//! host's lease takes them away when the plugin is disabled or removed.
//!
//! Nothing polls while everything is as wanted. A reconcile runs when the
//! settings are written, 250 ms after a burst of WAN Core or LAN Core
//! status changes or of link events on an interface the plan names, and on
//! the host's reconcile. Only while the host refuses a shaper (a root
//! someone else set, no sch_cake, an error of the kernel) does a 30 s
//! retry run: removing a qdisc or loading a module sends no event.

mod config;
mod plan;

use std::collections::{BTreeMap, BTreeSet};

use veer_plugin::js::{self, get as g};
use veer_plugin::netconf::{arm_once, events, set_record_if_changed};
use veer_plugin::{bail, export_plugin, json, Host, Message, Outcome, Plugin, Result, Value};

use config::Settings;
use plan::{Lan, LineView, Plan};

const PLUGIN_ID: &str = "qos";
const RECORD_KEY: &str = "default";
/// Merges record and link events into one reconcile.
const EVENT_TIMER: &str = "qos_event";
const EVENT_DELAY_MS: u64 = 250;
/// Tries again while a shaper could not be set.
const RETRY_TIMER: &str = "qos_retry";
const RETRY_DELAY_MS: u64 = 30_000;
/// The most LAN Core status records read.
const MAX_LANS: u64 = 64;

pub struct Qos {
    /// The settings in force enable shaping.
    active: bool,
    /// The interfaces the plan in force names.
    watched: BTreeSet<String>,
}

impl Plugin for Qos {
    fn create(_host: &Host, _config: &Value) -> Result<Self> {
        Ok(Qos { active: false, watched: BTreeSet::new() })
    }

    fn handle(&mut self, host: &Host, msg: &Message) -> Result<Outcome> {
        let ctx = &msg.ctx;
        match msg.handler.as_str() {
            "onReconcile" => {
                self.reconcile(host)?;
                Ok(Outcome::Done)
            }
            "onResourceApply" => {
                if js::text(g(g(ctx, "resource"), "id")) == "settings" {
                    self.reconcile(host)?;
                }
                Ok(Outcome::Done)
            }
            "onTimer" => {
                let name = js::text(g(g(ctx, "timer"), "name"));
                if name == EVENT_TIMER || name == RETRY_TIMER {
                    self.reconcile(host)?;
                }
                Ok(Outcome::Done)
            }
            // A WAN Core or LAN Core status record changed: a line came up
            // or went down, a bridge appeared. This plugin's own records
            // are not news.
            "onRecordEvent" => {
                let news = events(ctx).iter().any(|event| {
                    let payload = g(event, "payload");
                    js::text(js::or(g(event, "resource"), g(payload, "resource_id"))) == "status"
                        && js::text(js::or(g(payload, "plugin_id"), g(event, "target_plugin"))) != PLUGIN_ID
                });
                if news && self.active {
                    arm_once(host, EVENT_TIMER, EVENT_DELAY_MS)?;
                }
                Ok(Outcome::Done)
            }
            "onNetEvent" => {
                if self.active && events(ctx).iter().any(|event| self.concerns(event)) {
                    arm_once(host, EVENT_TIMER, EVENT_DELAY_MS)?;
                }
                Ok(Outcome::Done)
            }
            "onDeactivate" => {
                let _ = host.timer_clear(EVENT_TIMER);
                let _ = host.timer_clear(RETRY_TIMER);
                self.active = false;
                self.watched.clear();
                // The host's lease cleanup removes them too; doing it here
                // leaves nothing to it on an orderly stop.
                let warnings = remove_owned(host, &BTreeSet::new());
                for warning in &warnings {
                    host.warn(&warning.message);
                }
                let warn_json: Vec<Value> = warnings.iter().map(plan::Warning::to_json).collect();
                set_record_if_changed(host, "status", RECORD_KEY, &json!({"enabled": false, "interfaces": [], "warnings": warn_json}), true)?;
                Ok(Outcome::Done)
            }
            "onAction" => match js::text(g(g(ctx, "action"), "id")).as_str() {
                "stats" => Ok(Outcome::Value(stats(host)?)),
                other => bail!("unsupported action {other}"),
            },
            _ => Ok(Outcome::Unhandled),
        }
    }
}

export_plugin!(Qos, "qos");

/// The root qdiscs of every interface the plugin may read, by name.
fn list_qdiscs(host: &Host, with_stats: bool) -> Result<BTreeMap<String, Value>> {
    let listed = host.call("net.qdisc.list", json!([{"stats": with_stats}]))?;
    Ok(js::array(g(&listed, "items"))
        .into_iter()
        .filter_map(|item| {
            let iface = js::text(g(&item, "interface"));
            (!iface.is_empty()).then_some((iface, item))
        })
        .collect())
}

/// Removes the plugin's root qdiscs on interfaces not in `keep`; what could
/// not be removed comes back as warnings.
fn remove_owned(host: &Host, keep: &BTreeSet<String>) -> Vec<plan::Warning> {
    let current = match list_qdiscs(host, false) {
        Ok(current) => current,
        Err(err) => return vec![plan::Warning { code: "remove_failed", message: format!("the shapers could not be listed: {err}") }],
    };
    remove_owned_from(host, &current, keep)
}

fn remove_owned_from(host: &Host, current: &BTreeMap<String, Value>, keep: &BTreeSet<String>) -> Vec<plan::Warning> {
    let mut warnings = Vec::new();
    for (interface, item) in current {
        if !js::is_true(g(item, "owned")) || keep.contains(interface) {
            continue;
        }
        if let Err(err) = host.call("net.qdisc.delete", json!([{"interface": interface}])) {
            warnings.push(plan::Warning { code: "remove_failed", message: format!("the shaper on {interface} could not be removed: {err}") });
        }
    }
    warnings
}

/// The provider of a typed service, or why there is none.
fn provider(host: &Host, service: &str) -> std::result::Result<String, String> {
    let found = host.call("plugins.services.resolve", json!([{"service": service, "version": "^1.0.0"}])).map_err(|err| err.to_string())?;
    let exposes_status = js::array(g(g(&found, "service"), "resources")).iter().any(|resource| resource.as_str() == Some("status"));
    let id = js::text(g(&found, "plugin_id"));
    if id.is_empty() || !exposes_status {
        return Err(format!("the {service} service does not expose status"));
    }
    Ok(id)
}

/// What WAN Core says about each line (`wan`), or the interface itself
/// (`interface`).
fn line_views(host: &Host, settings: &Settings, present: &BTreeSet<String>) -> Vec<LineView> {
    let mut wan: Option<std::result::Result<String, String>> = None;
    settings
        .lines
        .iter()
        .map(|line| {
            if !line.interface.is_empty() {
                let exists = present.contains(&line.interface);
                return LineView {
                    usable: exists,
                    interface: line.interface.clone(),
                    driver: String::new(),
                    reason: if exists { String::new() } else { format!("interface {} does not exist", line.interface) },
                };
            }
            let provider = wan.get_or_insert_with(|| provider(host, "wan.adapter"));
            let plugin = match provider {
                Ok(plugin) => plugin.clone(),
                Err(err) => return LineView { reason: format!("WAN Core is not available: {err}"), ..Default::default() },
            };
            let record = host.call("plugins.resources.get", json!([plugin, "status", line.wan])).unwrap_or(Value::Null);
            let data = g(&record, "data");
            if !data.is_object() {
                return LineView { reason: format!("WAN {} has no status yet", line.wan), ..Default::default() };
            }
            let interface = js::text(g(data, "real_interface"));
            let driver = js::text(g(data, "driver"));
            let usable = js::is_true(g(data, "usable")) && !js::is_false(g(&record, "enabled"));
            let reason = if !usable {
                let state = js::text(g(data, "state"));
                format!("WAN {} is not usable{}", line.wan, if state.is_empty() { String::new() } else { format!(" (state {state})") })
            } else if interface.is_empty() {
                format!("WAN {} names no physical interface yet", line.wan)
            } else {
                String::new()
            };
            LineView { usable: usable && !interface.is_empty(), interface, driver, reason }
        })
        .collect()
}

/// The LANs of LAN Core that have a bridge, in key order. Without LAN Core
/// there are none.
fn read_lans(host: &Host) -> Vec<Lan> {
    let Ok(plugin) = provider(host, "lan.adapter") else { return Vec::new() };
    let records = host.call("plugins.resources.list", json!([plugin, "status", {"limit": MAX_LANS}])).unwrap_or(Value::Null);
    let mut lans: Vec<Lan> = js::array(&records)
        .iter()
        .filter(|record| !js::is_false(g(record, "enabled")))
        .filter_map(|record| {
            let data = g(record, "data");
            let phase = js::text(g(data, "phase"));
            let bridge = js::text(g(data, "bridge"));
            (matches!(phase.as_str(), "applied" | "partial") && !bridge.is_empty()).then(|| Lan { id: js::text(g(record, "key")), bridge })
        })
        .collect();
    lans.sort_by(|a, b| a.id.cmp(&b.id));
    lans
}

/// Whether the configured core engine order has the XDP engine.
fn xdp_engine(host: &Host) -> bool {
    host.call("plugin.host", json!([]))
        .map(|info| js::array(g(&info, "kernel_engine_order")).iter().any(|engine| engine.as_str() == Some("xdp")))
        .unwrap_or(false)
}

/// What a refused replace means for the status.
fn failure_state(message: &str) -> &'static str {
    if message.contains("has no cake qdisc") {
        "unsupported"
    } else if message.contains("refusing to replace") || message.contains("is owned by plugin") {
        "conflict"
    } else {
        "error"
    }
}

impl Qos {
    /// A link event on an interface the plan names, or events were lost.
    fn concerns(&self, event: &Value) -> bool {
        let payload = g(event, "payload");
        if js::text(g(payload, "operation")) == "resync" {
            return true;
        }
        let name = js::text(js::or(g(payload, "name"), g(payload, "interface")));
        self.watched.contains(&name)
    }

    /// One reconcile (DESIGN.md 3.3). Settings that cannot be used are an
    /// error, and what is in force stays.
    fn reconcile(&mut self, host: &Host) -> Result<()> {
        let record = host.resources_get("settings", RECORD_KEY)?;
        let disabled_record = record.as_ref().is_some_and(|record| js::is_false(g(record, "enabled")));
        let settings = if disabled_record {
            Settings::default()
        } else {
            Settings::from_record(record.as_ref().map(|record| g(record, "data")).unwrap_or(&Value::Null))?
        };
        if !settings.enabled {
            self.active = false;
            self.watched.clear();
            host.timer_clear(EVENT_TIMER)?;
            let remove_warnings = remove_owned(host, &BTreeSet::new());
            if remove_warnings.is_empty() {
                host.timer_clear(RETRY_TIMER)?;
            } else {
                arm_once(host, RETRY_TIMER, RETRY_DELAY_MS)?;
            }
            let warnings: Vec<Value> = remove_warnings.iter().map(plan::Warning::to_json).collect();
            return set_record_if_changed(host, "status", RECORD_KEY, &json!({"enabled": false, "interfaces": [], "warnings": warnings}), true);
        }
        self.active = true;
        let current = list_qdiscs(host, false)?;
        let present: BTreeSet<String> = current.keys().cloned().collect();
        let views = line_views(host, &settings, &present);
        let lans = if settings.lines.iter().any(|line| line.download_kbps > 0) { read_lans(host) } else { Vec::new() };
        let Plan { shapers, mut entries, mut warnings, watched } = plan::build(&settings, &views, &lans, &present, xdp_engine(host));
        let mut refused = false;
        for shaper in &shapers {
            let item = current.get(&shaper.interface);
            let in_force = item.is_some_and(|item| {
                js::is_true(g(item, "owned")) && js::text(g(item, "kind")) == "cake" && plan::options_match(g(item, "options"), &shaper.options)
            });
            if in_force {
                continue;
            }
            let request = json!([{"interface": shaper.interface, "kind": "cake", "options": shaper.options}]);
            if let Err(err) = host.call("net.qdisc.replace", request) {
                refused = true;
                let message = err.to_string();
                let entry = &mut entries[shaper.entry];
                entry.state = failure_state(&message);
                entry.message = message;
            }
        }
        let keep: BTreeSet<String> = shapers.iter().map(|shaper| shaper.interface.clone()).collect();
        let removed_warnings = remove_owned_from(host, &current, &keep);
        if !removed_warnings.is_empty() {
            refused = true;
        }
        warnings.extend(removed_warnings);
        self.watched = watched;
        // A shaper the host refused gets no event when what blocked it goes
        // away (a hand-made qdisc removed, sch_cake loaded): try again in a
        // while, until none is left. Settings that cannot work (an error
        // of the plan) wait for other settings instead.
        if refused {
            arm_once(host, RETRY_TIMER, RETRY_DELAY_MS)?;
        } else {
            host.timer_clear(RETRY_TIMER)?;
        }
        let status = json!({
            "enabled": true,
            "interfaces": entries.iter().map(plan::Entry::to_json).collect::<Vec<_>>(),
            "warnings": warnings.iter().map(plan::Warning::to_json).collect::<Vec<_>>(),
        });
        set_record_if_changed(host, "status", RECORD_KEY, &status, true)
    }
}

/// The `stats` action: the counters of every shaper the plugin has, as the
/// host reports them (bytes, packets, drops, backlog and cake's tins), with
/// the status record and when they were read. The page turns two readings
/// into rates.
fn stats(host: &Host) -> Result<Value> {
    let items: Vec<Value> = list_qdiscs(host, true)?
        .into_values()
        .filter(|item| js::is_true(g(item, "owned")))
        .map(|item| json!({"interface": item["interface"], "kind": item["kind"], "handle": item["handle"], "options": item["options"], "stats": item["stats"]}))
        .collect();
    Ok(json!({"status": host.resources_data("status", RECORD_KEY)?, "interfaces": items, "sampled_at_ms": js::now_ms()}))
}

#[cfg(test)]
mod tests;
