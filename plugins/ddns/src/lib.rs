//! DDNS: Dynamic DNS control plugin for Veer.
//!
//! Supports Cloudflare, Aliyun DNS, Tencent Cloud DNSPod (TC3 API 3.0 and
//! classic token), Huawei Cloud DNS and generic webhooks, driven by `net.addr`,
//! `net.link` and `wan_core` status changes for both IPv4 (`A`) and IPv6
//! (`AAAA`).
//!
//! Design highlights:
//! - Credentials are stored exclusively in the host encrypted `secret` store
//!   and redacted from all statuses, history entries and error messages.
//! - Network/WAN events are debounced (500 ms) via `arm_once`.
//! - Background updates run via `worker.dispatch` when available so slow
//!   remote APIs do not block the main plugin instance, falling back inline
//!   when triggered manually or when worker dispatch is unavailable.
//! - Respects host read-only mode (`test_profile`, `status`, `interfaces`
//!   remain queryable; write actions are rejected).

mod config;
mod crypto;
mod huaweicloud;
mod ip;
mod providers;

use std::collections::{BTreeMap, BTreeSet};

use veer_plugin::js::{self, get as g};
use veer_plugin::netconf::{arm_once, events, set_record_if_changed};
use veer_plugin::{bail, export_plugin, json, Host, Message, Outcome, Plugin, Result, Value};

use config::{secret_key, Credentials, Profile, MAX_PROFILES};
use ip::{detect_addresses, extract_addrs_from_link, DetectedAddresses};
use providers::{RecordFamily, SyncRequest, UpdateOutcome};

const PLUGIN_ID: &str = "ddns";
const EVENT_TIMER: &str = "ddns_event";
const PERIODIC_TIMER: &str = "ddns_periodic";
const WORK_DONE_TIMER: &str = "ddns_work_done";
const WATCHDOG_TIMER: &str = "ddns_watchdog";
const SYNC_WORKER_NAME: &str = "ddns_sync";
const SYNC_WORK_HANDLER: &str = "onSyncWork";
const HISTORY_KV_KEY: &str = "ddns_history";
const STATE_KV_PREFIX: &str = "ddns_state_";

const EVENT_DELAY_MS: u64 = 500;
const WORK_DONE_DELAY_MS: u64 = 10;
const WATCHDOG_TIMEOUT_MS: u64 = 30_000;
/// What the requests of one handler may take together. The host stops the
/// process of a plugin whose handler takes 20 s, or 22 s with the wait for the
/// handlers before it, and with it the other plugins in that process.
const HANDLER_BUDGET_MS: u64 = 16_000;
const WAIT_AND_HANDLER_BUDGET_MS: u64 = 20_000;
/// A handler that starts later than this after the last one did not wait for it.
const IDLE_MS: u64 = 500;
const RETRY_BASE_MS: u64 = 15_000;
const RETRY_MAX_MS: u64 = 900_000;
const TIMER_MIN_MS: u64 = 10;
const TIMER_MAX_MS: u64 = 86_400_000;
const MAX_PROFILE_HISTORY: usize = 20;
const MAX_GLOBAL_HISTORY: usize = 50;

thread_local! {
    /// The end of the running handler's budget, on the monotonic clock.
    static DEADLINE_MS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// The timeout of a request that may take up to `most_ms`, within what the
/// running handler has left.
fn request_timeout(host: &Host, most_ms: u64) -> Result<u64> {
    let left = DEADLINE_MS.get().saturating_sub(host.monotonic_ms());
    if left < 500 {
        bail!("no time left for this request, the ones before it took too long");
    }
    Ok(most_ms.min(left))
}

#[cfg(test)]
thread_local! {
    static CLOCK_SHIFT_MS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

fn now_ms() -> u64 {
    #[cfg(test)]
    return js::now_ms().saturating_add(CLOCK_SHIFT_MS.with(|shift| shift.get()));
    #[cfg(not(test))]
    js::now_ms()
}

#[derive(Clone, Debug)]
struct InflightJob {
    id: String,
    key: String,
    trigger: String,
    started_at: u64,
    /// The addresses (IPv4, IPv6) a reconcile found while the job ran.
    seen: Option<(String, String)>,
}

pub struct Ddns {
    /// Whether this instance knows what to watch. The host makes a new one,
    /// for whatever comes next, when the plugin's process was lost.
    reconciled: bool,
    /// Interfaces currently watched by enabled profiles.
    watched_interfaces: BTreeSet<String>,
    /// Whether any enabled profile watches `wan_core` status.
    watches_wan: bool,
    /// Profiles waiting to be synced asynchronously on the worker instance.
    queue: Vec<(String, String, bool)>,
    /// Currently dispatched worker job.
    inflight: Option<InflightJob>,
    job_seq: u64,
    /// The end of the last handler, and how long it and those right before it
    /// took: the next one may have waited that long.
    last_end: u64,
    busy_ms: u64,
}

impl Plugin for Ddns {
    fn create(_host: &Host, _config: &Value) -> Result<Self> {
        Ok(Ddns {
            reconciled: false,
            watched_interfaces: BTreeSet::new(),
            watches_wan: false,
            queue: Vec::new(),
            inflight: None,
            job_seq: 0,
            last_end: 0,
            busy_ms: 0,
        })
    }

    fn handle(&mut self, host: &Host, msg: &Message) -> Result<Outcome> {
        let start = host.monotonic_ms();
        // A job has an instance of its own and is sent when the last is done.
        if start.saturating_sub(self.last_end) > IDLE_MS || msg.handler == SYNC_WORK_HANDLER {
            self.busy_ms = 0;
        }
        DEADLINE_MS.set(start + HANDLER_BUDGET_MS.min(WAIT_AND_HANDLER_BUDGET_MS.saturating_sub(self.busy_ms)));
        let outcome = self.run_handler(host, msg);
        self.last_end = host.monotonic_ms();
        self.busy_ms += self.last_end.saturating_sub(start);
        outcome
    }
}

export_plugin!(Ddns, "ddns");

impl Ddns {
    fn run_handler(&mut self, host: &Host, msg: &Message) -> Result<Outcome> {
        let ctx = &msg.ctx;
        match msg.handler.as_str() {
            SYNC_WORK_HANDLER => {
                let payload = js::or(g(ctx, "payload"), &json!({})).clone();
                self.run_worker_job(host, &payload)?;
                Ok(Outcome::Done)
            }
            "onReconcile" => {
                self.reconcile(host, "reconcile", false)?;
                Ok(Outcome::Done)
            }
            "onDeactivate" => {
                for timer in [EVENT_TIMER, PERIODIC_TIMER, WORK_DONE_TIMER, WATCHDOG_TIMER] {
                    host.timer_clear(timer)?;
                }
                self.watched_interfaces.clear();
                self.watches_wan = false;
                self.queue.clear();
                self.inflight = None;
                Ok(Outcome::Done)
            }
            "onResourceApply" => {
                if js::text(g(g(ctx, "resource"), "id")) == "profiles" {
                    self.reconcile(host, "profile_change", false)?;
                }
                Ok(Outcome::Done)
            }
            "onNetEvent" => {
                if self.concerns_net(ctx) {
                    arm_once(host, EVENT_TIMER, EVENT_DELAY_MS)?;
                }
                Ok(Outcome::Done)
            }
            "onRecordEvent" => {
                if (self.watches_wan || !self.reconciled) && concerns_wan_status(ctx) {
                    arm_once(host, EVENT_TIMER, EVENT_DELAY_MS)?;
                }
                Ok(Outcome::Done)
            }
            "onTimer" => {
                let timer = g(ctx, "timer");
                match js::text(g(timer, "name")).as_str() {
                    EVENT_TIMER => self.reconcile(host, "address_event", false)?,
                    PERIODIC_TIMER => self.reconcile(host, "schedule", false)?,
                    WORK_DONE_TIMER => self.complete_worker_job(host, g(timer, "payload"))?,
                    WATCHDOG_TIMER => self.handle_watchdog(host)?,
                    _ => {}
                }
                Ok(Outcome::Done)
            }
            "onAction" => {
                let payload = js::or(g(ctx, "payload"), &json!({})).clone();
                let action_id = js::text(g(g(ctx, "action"), "id"));
                match action_id.as_str() {
                    "status" => Ok(Outcome::Value(self.action_status(host)?)),
                    "interfaces" => Ok(Outcome::Value(action_interfaces(host)?)),
                    "test_profile" => Ok(Outcome::Value(self.action_test_profile(host, &payload)?)),
                    "set_credentials" => {
                        if msg.request_read_only() {
                            bail!("cannot modify credentials in read-only mode");
                        }
                        self.action_set_credentials(host, &payload)?;
                        Ok(Outcome::Done)
                    }
                    "delete_profile" => {
                        if msg.request_read_only() {
                            bail!("cannot delete profile in read-only mode");
                        }
                        self.action_delete_profile(host, &payload)?;
                        Ok(Outcome::Done)
                    }
                    "trigger_update" => {
                        if msg.request_read_only() {
                            bail!("cannot trigger DDNS update in read-only mode");
                        }
                        self.action_trigger_update(host, &payload)?;
                        Ok(Outcome::Done)
                    }
                    other => bail!("unsupported action {other}"),
                }
            }
            _ => Ok(Outcome::Unhandled),
        }
    }
}

fn concerns_wan_status(ctx: &Value) -> bool {
    events(ctx).iter().any(|event| {
        let payload = g(event, "payload");
        let resource = js::text(js::or(g(event, "resource"), g(payload, "resource_id")));
        let plugin = js::text(js::or(g(payload, "plugin_id"), g(event, "target_plugin")));
        resource == "status" && plugin != PLUGIN_ID
    })
}

fn load_profiles(host: &Host) -> Result<Vec<(String, Result<Profile>)>> {
    let mut records = host.resources_list("profiles")?;
    records.truncate(MAX_PROFILES);
    let mut out = Vec::with_capacity(records.len());
    for record in &records {
        if record.is_null() {
            continue;
        }
        let key = js::token(g(record, "key"));
        out.push((key, Profile::from_record(record)));
    }
    Ok(out)
}

fn read_secret(host: &Host, key: &str) -> Credentials {
    match host.call("secret.get", json!([secret_key(key)])) {
        Ok(val) if !val.is_null() => Credentials::from_secret(Some(&val)),
        _ => Credentials::default(),
    }
}

fn state_kv_key(key: &str) -> String {
    format!("{STATE_KV_PREFIX}{}", js::token_str(key))
}

fn read_profile_state(host: &Host, key: &str) -> Value {
    host.kv_get(&state_kv_key(key))
        .ok()
        .flatten()
        .and_then(|rec| rec.get("data").cloned())
        .filter(|v| v.is_object())
        .unwrap_or_else(|| json!({}))
}

fn write_profile_state(host: &Host, key: &str, state: &Value) -> Result<()> {
    host.kv_set(&state_kv_key(key), state)
}

fn read_global_history(host: &Host) -> Vec<Value> {
    host.kv_get(HISTORY_KV_KEY)
        .ok()
        .flatten()
        .and_then(|rec| rec.get("data").cloned())
        .map(|v| js::array(&v))
        .unwrap_or_default()
}

fn append_global_history(host: &Host, entries: &[Value]) -> Result<()> {
    if entries.is_empty() {
        return Ok(());
    }
    let mut history = read_global_history(host);
    for entry in entries.iter().rev() {
        history.insert(0, entry.clone());
    }
    history.truncate(MAX_GLOBAL_HISTORY);
    host.kv_set(HISTORY_KV_KEY, &Value::Array(history))
}

fn backoff_ms(consecutive_failures: u64) -> u64 {
    let shift = consecutive_failures.saturating_sub(1).min(8) as u32;
    RETRY_BASE_MS.saturating_mul(1u64 << shift).min(RETRY_MAX_MS)
}

/// When a failed update is tried again. A time further away than any back-off
/// was noted before the clock was set back; that retry is due.
fn next_retry_at(state: &Value, now: u64) -> u64 {
    let at = g(state, "next_retry_at").as_u64().unwrap_or(0);
    if at > now.saturating_add(RETRY_MAX_MS) { now } else { at }
}

fn needs_sync(profile: &Profile, creds: &Credentials, detected: &DetectedAddresses, state: &Value, now: u64, force: bool) -> bool {
    if force || js::text(g(state, "target")) != profile.target(creds) {
        return true;
    }
    let last_v4 = js::text(g(state, "last_ipv4"));
    let last_v6 = js::text(g(state, "last_ipv6"));
    let (cur_v4, cur_v6) = detected.texts();

    let v4_changed = profile.ip_version.wants_v4() && !cur_v4.is_empty() && cur_v4 != last_v4;
    let v6_changed = profile.ip_version.wants_v6() && !cur_v6.is_empty() && cur_v6 != last_v6;
    let changed = v4_changed || v6_changed;
    if g(state, "consecutive_failures").as_u64().unwrap_or(0) > 0 {
        let tried = js::text(g(state, "tried_ipv4")) == cur_v4 && js::text(g(state, "tried_ipv6")) == cur_v6;
        return (changed && !tried) || now >= next_retry_at(state, now);
    }
    if changed {
        return true;
    }

    if profile.interval_seconds > 0 {
        let last_check = g(state, "last_check_at").as_u64().unwrap_or(0);
        if last_check == 0 || now.saturating_sub(last_check) >= profile.interval_seconds * 1000 {
            return true;
        }
    }
    false
}

impl Ddns {
    fn concerns_net(&self, ctx: &Value) -> bool {
        if !self.reconciled {
            return true;
        }
        if self.watched_interfaces.is_empty() && !self.watches_wan {
            return false;
        }
        events(ctx).iter().any(|event| {
            let topic = js::text(g(event, "topic"));
            if topic != "net.addr" && topic != "net.link" {
                return false;
            }
            let payload = g(event, "payload");
            if js::text(g(payload, "operation")) == "resync" {
                return true;
            }
            let iface = js::text(js::or(g(payload, "interface"), g(payload, "name")));
            self.watched_interfaces.contains(&iface) || (self.watches_wan && iface.starts_with("veer"))
        })
    }

    fn reconcile(&mut self, host: &Host, trigger: &str, force: bool) -> Result<()> {
        let now = now_ms();
        let profiles = load_profiles(host)?;
        let mut live_keys = BTreeSet::new();
        self.reconciled = true;
        self.watched_interfaces.clear();
        self.watches_wan = false;

        let mut next_due_at: Option<u64> = None;
        let mut checked = Vec::new();

        for (key, parsed) in profiles {
            live_keys.insert(key.clone());
            let profile = match parsed {
                Ok(p) => p,
                Err(err) => {
                    let prev = read_profile_state(host, &key);
                    let status = json!({
                        "key": key,
                        "name": key,
                        "provider": "",
                        "domain": "",
                        "fqdn": "",
                        "enabled": false,
                        "state": "error",
                        "credential_configured": false,
                        "resolved_interface": "",
                        "current_ipv4": "",
                        "current_ipv6": "",
                        "last_ipv4": js::text(g(&prev, "last_ipv4")),
                        "last_ipv6": js::text(g(&prev, "last_ipv6")),
                        "last_check_at": now,
                        "last_update_at": g(&prev, "last_update_at").as_u64().unwrap_or(0),
                        "last_success_at": g(&prev, "last_success_at").as_u64().unwrap_or(0),
                        "last_error": err.to_string(),
                        "consecutive_failures": g(&prev, "consecutive_failures").as_u64().unwrap_or(0),
                        "next_retry_at": 0,
                        "history": js::array(g(&prev, "history")),
                    });
                    set_record_if_changed(host, "status", &key, &status, true)?;
                    continue;
                }
            };

            let creds = read_secret(host, &key);
            let cred_ok = creds.is_configured_for(profile.provider, &profile.webhook_url);
            let state = read_profile_state(host, &key);

            if !profile.enabled {
                let status = build_status_record(&profile, cred_ok, &DetectedAddresses::default(), &state, "disabled", "");
                set_record_if_changed(host, "status", &key, &status, true)?;
                continue;
            }

            if profile.source_mode == config::SourceMode::Wan {
                self.watches_wan = true;
            }
            if !profile.interface.is_empty() {
                self.watched_interfaces.insert(profile.interface.clone());
            }

            let detected = detect_addresses(host, &profile);
            for iface in &detected.watched_interfaces {
                self.watched_interfaces.insert(iface.clone());
            }

            if !cred_ok {
                let status = build_status_record(&profile, false, &detected, &state, "waiting_credentials", "credentials not configured");
                set_record_if_changed(host, "status", &key, &status, true)?;
                continue;
            }

            let has_any_ip = detected.ipv4.is_some() || detected.ipv6.is_some();
            if !has_any_ip {
                let msg = if detected.warnings.is_empty() {
                    "no usable IPv4/IPv6 address detected yet".to_string()
                } else {
                    detected.warnings.join("; ")
                };
                let status = build_status_record(&profile, true, &detected, &state, "waiting_ip", &msg);
                set_record_if_changed(host, "status", &key, &status, true)?;
                if profile.interval_seconds > 0 {
                    let due = now.saturating_add(profile.interval_seconds * 1000);
                    next_due_at = Some(next_due_at.map_or(due, |cur| cur.min(due)));
                }
                continue;
            }

            if let Some(job) = self.inflight.as_mut().filter(|job| job.key == key) {
                job.seen = Some(detected.texts());
            }
            if needs_sync(&profile, &creds, &detected, &state, now, force) {
                self.enqueue_sync(key.clone(), trigger.to_string(), force);
                let status = build_status_record(&profile, true, &detected, &state, "running", "");
                set_record_if_changed(host, "status", &key, &status, true)?;
            } else {
                let cur_state = {
                    let prev_state = js::text(g(&state, "state"));
                    if prev_state.is_empty() || prev_state == "running" { "synced".to_string() } else { prev_state }
                };
                let err_text = js::text(g(&state, "last_error"));
                let status = build_status_record(&profile, true, &detected, &state, &cur_state, &err_text);
                set_record_if_changed(host, "status", &key, &status, true)?;
            }

            checked.push((key, profile.interval_seconds));
        }

        // Clean up orphan status records whose profiles were deleted directly via resource API.
        for status_rec in host.resources_list("status")? {
            let skey = js::token(g(&status_rec, "key"));
            if !live_keys.contains(&skey) {
                host.resources_delete("status", &skey)?;
                let _ = host.kv_delete(&state_kv_key(&skey));
                let _ = host.call("secret.delete", json!([secret_key(&skey)]));
            }
        }

        self.pump_queue(host)?;
        let due = checked.iter().filter_map(|(key, interval)| self.next_due(host, key, *interval, now)).chain(next_due_at).min();
        self.arm_periodic_timer(host, now, due)
    }

    /// When a profile is checked next: its retry or its interval. The state of
    /// one whose job waits or runs still holds the time that brought the job.
    fn next_due(&self, host: &Host, key: &str, interval_seconds: u64, now: u64) -> Option<u64> {
        if self.inflight.as_ref().is_some_and(|job| job.key == key) || self.queue.iter().any(|(queued, _, _)| queued == key) {
            return Some(now.saturating_add(WATCHDOG_TIMEOUT_MS));
        }
        let state = read_profile_state(host, key);
        if g(&state, "consecutive_failures").as_u64().unwrap_or(0) > 0 {
            return Some(next_retry_at(&state, now));
        }
        let last_check = g(&state, "last_check_at").as_u64().unwrap_or(now);
        (interval_seconds > 0).then(|| last_check.saturating_add(interval_seconds * 1000))
    }

    fn enqueue_sync(&mut self, key: String, trigger: String, force: bool) {
        if let Some(existing) = self.queue.iter_mut().find(|(k, _, _)| *k == key) {
            existing.1 = trigger;
            existing.2 |= force;
            return;
        }
        if let Some(job) = &self.inflight {
            if job.key == key && !force {
                return;
            }
        }
        self.queue.push((key, trigger, force));
    }

    fn pump_queue(&mut self, host: &Host) -> Result<()> {
        if self.inflight.is_some() || self.queue.is_empty() {
            return Ok(());
        }
        let (key, trigger, force) = self.queue.remove(0);
        self.job_seq += 1;
        let job_id = format!("job-{}-{}", self.job_seq, now_ms());
        let payload = json!({
            "job_id": job_id,
            "key": key,
            "trigger": trigger,
            "force": force,
        });

        match host.call("worker.dispatch", json!([SYNC_WORKER_NAME, SYNC_WORK_HANDLER, payload])) {
            Ok(_) => {
                self.inflight = Some(InflightJob { id: job_id, key, trigger, started_at: now_ms(), seen: None });
                host.timer_set_timeout(WATCHDOG_TIMER, WATCHDOG_TIMEOUT_MS, &json!({}))?;
                Ok(())
            }
            Err(_) => {
                // Worker dispatch unavailable (or rejected): run inline so updates still complete.
                let report = execute_profile_sync(host, &key, &trigger, force)?;
                self.apply_sync_report(host, &report)?;
                self.pump_queue(host)
            }
        }
    }

    fn run_worker_job(&self, host: &Host, payload: &Value) -> Result<()> {
        let job_id = js::text(g(payload, "job_id"));
        let key = js::text(g(payload, "key"));
        let trigger = js::text(g(payload, "trigger"));
        let force = js::is_true(g(payload, "force"));
        let mut report = match execute_profile_sync(host, &key, &trigger, force) {
            Ok(rep) => rep,
            Err(err) => json!({
                "key": key,
                "trigger": trigger,
                "error": err.to_string(),
                "checked_at": now_ms(),
                "outcomes": [],
            }),
        };
        report["job_id"] = json!(job_id);
        host.timer_set_timeout(WORK_DONE_TIMER, WORK_DONE_DELAY_MS, &report)?;
        Ok(())
    }

    fn complete_worker_job(&mut self, host: &Host, report: &Value) -> Result<()> {
        let job_id = js::text(g(report, "job_id"));
        if let Some(job) = self.inflight.take_if(|job| job.id == job_id) {
            host.timer_clear(WATCHDOG_TIMER)?;
            if job.seen.is_some_and(|(v4, v6)| v4 != js::text(g(report, "current_ipv4")) || v6 != js::text(g(report, "current_ipv6"))) {
                // An address changed while the job ran.
                arm_once(host, EVENT_TIMER, EVENT_DELAY_MS)?;
            }
        }
        self.apply_sync_report(host, report)?;
        self.pump_queue(host)?;
        self.reschedule_after_sync(host)?;
        Ok(())
    }

    fn handle_watchdog(&mut self, host: &Host) -> Result<()> {
        let Some(job) = self.inflight.take() else {
            // The instance that started the job is gone, and with it the
            // interfaces it watched.
            return self.reconcile(host, "reconcile", false);
        };
        let elapsed = now_ms().saturating_sub(job.started_at);
        let report = json!({
            "key": job.key,
            "trigger": job.trigger,
            "error": format!("sync worker timed out after {elapsed} ms"),
            "checked_at": now_ms(),
            "outcomes": [],
        });
        self.apply_sync_report(host, &report)?;
        self.pump_queue(host)?;
        self.reschedule_after_sync(host)?;
        Ok(())
    }

    fn apply_sync_report(&self, host: &Host, report: &Value) -> Result<()> {
        let key = js::text(g(report, "key"));
        if key.is_empty() {
            return Ok(());
        }
        let Some(record) = host.resources_get("profiles", &key)? else {
            return Ok(());
        };
        let profile = match Profile::from_record(&record) {
            Ok(p) => p,
            Err(_) => return Ok(()),
        };
        let creds = read_secret(host, &key);
        let cred_ok = creds.is_configured_for(profile.provider, &profile.webhook_url);
        let prev = read_profile_state(host, &key);
        let checked_at = g(report, "checked_at").as_u64().unwrap_or_else(now_ms);
        let trigger = js::text(g(report, "trigger"));
        let top_error = js::text(g(report, "error"));
        let outcomes = js::array(g(report, "outcomes"));

        // A failed job may not have come to its target; the retry asks the
        // provider either way.
        let target = Some(js::text(g(report, "target"))).filter(|target| !target.is_empty()).unwrap_or_else(|| profile.target(&creds));
        let retargeted = js::text(g(&prev, "target")) != target;
        let last_ip = |field: &str| if retargeted { String::new() } else { js::text(g(&prev, field)) };
        let mut last_ipv4 = last_ip("last_ipv4");
        let mut last_ipv6 = last_ip("last_ipv6");
        let mut last_update_at = g(&prev, "last_update_at").as_u64().unwrap_or(0);
        let mut last_success_at = g(&prev, "last_success_at").as_u64().unwrap_or(0);
        let mut profile_history = js::array(g(&prev, "history"));
        let mut new_global_entries = Vec::new();
        let mut errors = Vec::new();
        let mut any_updated = false;
        let mut any_ok = false;

        if !top_error.is_empty() {
            errors.push(top_error.clone());
        }

        for item in &outcomes {
            let result = js::text(g(item, "result"));
            let family = js::text(g(item, "family"));
            let ip_val = js::text(g(item, "ip"));
            let message = js::text(g(item, "message"));
            let status_code = g(item, "status_code").as_i64().unwrap_or(0);
            let duration_ms = g(item, "duration_ms").as_u64().unwrap_or(0);

            if result == "error" {
                errors.push(format!("{family}: {message}"));
            } else {
                any_ok = true;
                if matches!(result.as_str(), "updated" | "created") {
                    any_updated = true;
                    last_update_at = checked_at;
                }
                if family == "ipv4" && !ip_val.is_empty() {
                    last_ipv4 = ip_val.clone();
                } else if family == "ipv6" && !ip_val.is_empty() {
                    last_ipv6 = ip_val.clone();
                }
            }

            let entry = json!({
                "at": checked_at,
                "at_iso": js::iso_time(checked_at),
                "profile": key,
                "name": profile.name,
                "provider": profile.provider.as_str(),
                "fqdn": profile.fqdn(),
                "trigger": trigger,
                "family": family,
                "ip": ip_val,
                "result": result,
                "status_code": status_code,
                "duration_ms": duration_ms,
                "message": message,
            });
            // Keep history signal clean: always record updates/creates/errors/manual triggers;
            // skip pure unchanged background schedule ticks if the previous entry is identical.
            let record_it = result != "unchanged" || trigger == "manual" || profile_history.is_empty();
            if record_it {
                profile_history.insert(0, entry.clone());
                new_global_entries.push(entry);
            }
        }

        if outcomes.is_empty() && !top_error.is_empty() {
            let entry = json!({
                "at": checked_at,
                "at_iso": js::iso_time(checked_at),
                "profile": key,
                "name": profile.name,
                "provider": profile.provider.as_str(),
                "fqdn": profile.fqdn(),
                "trigger": trigger,
                "family": profile.ip_version.as_str(),
                "ip": "",
                "result": "error",
                "status_code": 0,
                "duration_ms": 0,
                "message": top_error,
            });
            profile_history.insert(0, entry.clone());
            new_global_entries.push(entry);
        }

        profile_history.truncate(MAX_PROFILE_HISTORY);

        let (state_label, consecutive_failures, next_retry_at, last_error) = if !errors.is_empty() {
            let failures = g(&prev, "consecutive_failures").as_u64().unwrap_or(0).saturating_add(1);
            // From now: a job may have waited longer for an answer than this.
            let retry_at = now_ms().saturating_add(backoff_ms(failures));
            ("error", failures, retry_at, errors.join("; "))
        } else {
            if any_ok {
                last_success_at = checked_at;
            }
            (if any_updated { "synced" } else { "unchanged" }, 0, 0, String::new())
        };

        let cur_v4 = js::text(g(report, "current_ipv4"));
        let cur_v6 = js::text(g(report, "current_ipv6"));
        let resolved_iface = js::text(g(report, "resolved_interface"));

        let next_state = json!({
            "state": state_label,
            "target": target,
            "last_ipv4": last_ipv4,
            "last_ipv6": last_ipv6,
            "tried_ipv4": cur_v4,
            "tried_ipv6": cur_v6,
            "last_check_at": checked_at,
            "last_update_at": last_update_at,
            "last_success_at": last_success_at,
            "last_error": last_error,
            "consecutive_failures": consecutive_failures,
            "next_retry_at": next_retry_at,
            "history": profile_history,
        });
        write_profile_state(host, &key, &next_state)?;
        append_global_history(host, &new_global_entries)?;

        let detected = DetectedAddresses {
            ipv4: cur_v4.parse().ok(),
            ipv6: cur_v6.parse().ok(),
            egress_interface: resolved_iface,
            watched_interfaces: Vec::new(),
            warnings: Vec::new(),
        };
        let status = build_status_record(&profile, cred_ok, &detected, &next_state, state_label, &last_error);
        set_record_if_changed(host, "status", &key, &status, true)?;
        if target != profile.target(&creds) {
            // The profile or its credentials were changed while the job ran.
            arm_once(host, EVENT_TIMER, EVENT_DELAY_MS)?;
        }
        Ok(())
    }

    fn reschedule_after_sync(&self, host: &Host) -> Result<()> {
        let now = now_ms();
        let profiles = load_profiles(host)?;
        let enabled = profiles.iter().filter_map(|(key, parsed)| parsed.as_ref().ok().filter(|profile| profile.enabled).map(|profile| (key, profile)));
        let due = enabled.filter_map(|(key, profile)| self.next_due(host, key, profile.interval_seconds, now)).min();
        self.arm_periodic_timer(host, now, due)
    }

    fn arm_periodic_timer(&self, host: &Host, now: u64, next_due_at: Option<u64>) -> Result<()> {
        match next_due_at {
            Some(due) => {
                let delay = due.saturating_sub(now).clamp(TIMER_MIN_MS, TIMER_MAX_MS);
                host.timer_set_timeout(PERIODIC_TIMER, delay, &json!({}))
            }
            None => host.timer_clear(PERIODIC_TIMER),
        }
    }

    fn action_set_credentials(&mut self, host: &Host, payload: &Value) -> Result<()> {
        let key = js::token(g(payload, "key"));
        if js::text(g(payload, "key")).is_empty() {
            bail!("key is required");
        }
        if js::is_true(g(payload, "clear")) {
            host.call("secret.delete", json!([secret_key(&key)]))?;
            if host.resources_get("profiles", &key)?.is_some() {
                self.reconcile(host, "credentials_cleared", false)?;
            }
            return Ok(());
        }

        let provider = if let Some(record) = host.resources_get("profiles", &key)? {
            Profile::from_record(&record)?.provider
        } else {
            config::Provider::parse(&js::text(g(payload, "provider")))?
        };

        let creds = Credentials::from_secret(Some(payload));
        creds.validate_for_save(provider)?;

        let mut stored = serde_json::Map::new();
        for (k, v) in [
            ("api_token", &creds.api_token),
            ("api_email", &creds.api_email),
            ("api_key", &creds.api_key),
            ("access_key_id", &creds.access_key_id),
            ("access_key_secret", &creds.access_key_secret),
            ("secret_id", &creds.secret_id),
            ("secret_key", &creds.secret_key),
            ("login_token", &creds.login_token),
            ("huawei_access_key", &creds.huawei_access_key),
            ("huawei_secret_key", &creds.huawei_secret_key),
            ("webhook_url", &creds.webhook_url),
            ("auth_header_name", &creds.auth_header_name),
            ("auth_header_value", &creds.auth_header_value),
            ("basic_user", &creds.basic_user),
            ("basic_password", &creds.basic_password),
            ("secret_token", &creds.secret_token),
        ] {
            if !v.is_empty() {
                stored.insert(k.to_string(), json!(v));
            }
        }
        // They may belong to another account, which was sent nothing yet.
        let saved_at = now_ms().max(read_secret(host, &key).saved_at + 1);
        stored.insert("saved_at".to_string(), json!(saved_at));
        host.call("secret.set", json!([secret_key(&key), Value::Object(stored)]))?;
        if host.resources_get("profiles", &key)?.is_some() {
            self.reconcile(host, "credentials_updated", false)?;
        }
        Ok(())
    }

    fn action_delete_profile(&mut self, host: &Host, payload: &Value) -> Result<()> {
        let raw_key = js::text(g(payload, "key"));
        if raw_key.is_empty() {
            bail!("key is required");
        }
        let key = js::token_str(&raw_key);
        host.resources_delete("profiles", &key)?;
        host.resources_delete("status", &key)?;
        let _ = host.kv_delete(&state_kv_key(&key));
        let _ = host.call("secret.delete", json!([secret_key(&key)]));
        self.queue.retain(|(k, _, _)| k != &key);
        self.reconcile(host, "profile_deleted", false)?;
        Ok(())
    }

    fn action_trigger_update(&mut self, host: &Host, payload: &Value) -> Result<()> {
        let raw_key = js::text(g(payload, "key"));
        let force = js::bool_value(g(payload, "force"), true);
        if raw_key.is_empty() {
            return self.reconcile(host, "manual", force);
        }
        let key = js::token_str(&raw_key);
        let Some(record) = host.resources_get("profiles", &key)? else {
            bail!("profile '{key}' not found");
        };
        let _ = Profile::from_record(&record)?;
        // Two updates at once would both find the record missing and create it.
        if self.inflight.as_ref().is_some_and(|job| job.key == key) {
            self.enqueue_sync(key, "manual".to_string(), force);
            return Ok(());
        }
        // Run single-profile manual trigger inline so the caller immediately sees updated status.
        let report = execute_profile_sync(host, &key, "manual", force)?;
        self.apply_sync_report(host, &report)?;
        self.reschedule_after_sync(host)?;
        Ok(())
    }

    fn action_test_profile(&self, host: &Host, payload: &Value) -> Result<Value> {
        let raw_key = js::text(g(payload, "key"));
        if raw_key.is_empty() {
            bail!("key is required");
        }
        let key = js::token_str(&raw_key);
        let Some(record) = host.resources_get("profiles", &key)? else {
            bail!("profile '{key}' not found");
        };
        let profile = Profile::from_record(&record)?;
        let creds = read_secret(host, &key);
        let cred_ok = creds.is_configured_for(profile.provider, &profile.webhook_url);
        let detected = detect_addresses(host, &profile);

        let mut records = Vec::new();
        let mut warnings = detected.warnings.clone();
        let (ipv4_str, ipv6_str) = detected.texts();
        let now = now_ms();

        if !cred_ok {
            warnings.push("credentials are not configured".to_string());
        } else if detected.ipv4.is_none() && detected.ipv6.is_none() {
            warnings.push("no usable IPv4/IPv6 address detected".to_string());
        } else {
            if let Some(v4) = detected.ipv4 {
                let req = SyncRequest {
                    profile: &profile,
                    creds: &creds,
                    egress_interface: &detected.egress_interface,
                    family: RecordFamily::A,
                    ip: v4.into(),
                    ipv4_str: &ipv4_str,
                    ipv6_str: &ipv6_str,
                    dry_run: true,
                    now_ms: now,
                };
                records.push(providers::execute(host, &req));
            }
            if let Some(v6) = detected.ipv6 {
                let req = SyncRequest {
                    profile: &profile,
                    creds: &creds,
                    egress_interface: &detected.egress_interface,
                    family: RecordFamily::Aaaa,
                    ip: v6.into(),
                    ipv4_str: &ipv4_str,
                    ipv6_str: &ipv6_str,
                    dry_run: true,
                    now_ms: now,
                };
                records.push(providers::execute(host, &req));
            }
        }

        let ok = cred_ok && !records.is_empty() && records.iter().all(UpdateOutcome::is_ok);
        Ok(json!({
            "ok": ok,
            "dry_run": true,
            "key": key,
            "provider": profile.provider.as_str(),
            "fqdn": profile.fqdn(),
            "credential_configured": cred_ok,
            "credential_summary": creds.summary(),
            "resolved_interface": detected.egress_interface,
            "detected_ipv4": ipv4_str,
            "detected_ipv6": ipv6_str,
            "warnings": warnings,
            "records": records.iter().map(UpdateOutcome::to_json).collect::<Vec<_>>(),
            "tested_at": now,
        }))
    }

    fn action_status(&self, host: &Host) -> Result<Value> {
        let mut profiles_out = Vec::new();
        let mut counts = BTreeMap::from([
            ("total", 0usize),
            ("enabled", 0usize),
            ("synced", 0usize),
            ("error", 0usize),
            ("waiting", 0usize),
        ]);
        for (key, parsed) in load_profiles(host)? {
            *counts.get_mut("total").unwrap() += 1;
            let status_rec = host.resources_get("status", &key)?.and_then(|r| r.get("data").cloned());
            let state_kv = read_profile_state(host, &key);
            let creds = read_secret(host, &key);
            match parsed {
                Ok(profile) => {
                    if profile.enabled {
                        *counts.get_mut("enabled").unwrap() += 1;
                    }
                    let cred_ok = creds.is_configured_for(profile.provider, &profile.webhook_url);
                    let mut entry = status_rec.unwrap_or_else(|| {
                        let detected = detect_addresses(host, &profile);
                        let st = if !profile.enabled {
                            "disabled"
                        } else if !cred_ok {
                            "waiting_credentials"
                        } else {
                            "idle"
                        };
                        build_status_record(&profile, cred_ok, &detected, &state_kv, st, "")
                    });
                    entry["credential_summary"] = creds.summary();
                    let st = js::text(g(&entry, "state"));
                    match st.as_str() {
                        "synced" | "unchanged" => *counts.get_mut("synced").unwrap() += 1,
                        "error" => *counts.get_mut("error").unwrap() += 1,
                        "waiting_credentials" | "waiting_ip" | "running" | "idle" if profile.enabled => {
                            *counts.get_mut("waiting").unwrap() += 1
                        }
                        _ => {}
                    }
                    profiles_out.push(entry);
                }
                Err(err) => {
                    *counts.get_mut("error").unwrap() += 1;
                    profiles_out.push(json!({
                        "key": key,
                        "name": key,
                        "state": "error",
                        "last_error": err.to_string(),
                        "history": js::array(g(&state_kv, "history")),
                    }));
                }
            }
        }
        Ok(json!({
            "summary": {
                "total": counts["total"],
                "enabled": counts["enabled"],
                "synced": counts["synced"],
                "error": counts["error"],
                "waiting": counts["waiting"],
                "inflight": self.inflight.as_ref().map(|j| j.key.clone()).unwrap_or_default(),
                "queued": self.queue.len(),
            },
            "profiles": profiles_out,
            "history": read_global_history(host),
            "read_at": now_ms(),
        }))
    }
}

fn execute_profile_sync(host: &Host, key: &str, trigger: &str, force: bool) -> Result<Value> {
    let checked_at = now_ms();
    let Some(record) = host.resources_get("profiles", key)? else {
        bail!("profile '{key}' not found");
    };
    let profile = Profile::from_record(&record)?;
    let creds = read_secret(host, key);
    if !creds.is_configured_for(profile.provider, &profile.webhook_url) {
        bail!("credentials are not configured");
    }
    let detected = detect_addresses(host, &profile);
    let (ipv4_str, ipv6_str) = detected.texts();
    if detected.ipv4.is_none() && detected.ipv6.is_none() {
        let reason = if detected.warnings.is_empty() {
            "no usable IPv4/IPv6 address detected".to_string()
        } else {
            detected.warnings.join("; ")
        };
        return Ok(json!({
            "key": key,
            "trigger": trigger,
            "checked_at": checked_at,
            "resolved_interface": detected.egress_interface,
            "current_ipv4": ipv4_str,
            "current_ipv6": ipv6_str,
            "error": reason,
            "outcomes": [],
        }));
    }

    let prev = read_profile_state(host, key);
    let last_v4 = js::text(g(&prev, "last_ipv4"));
    let last_v6 = js::text(g(&prev, "last_ipv6"));
    let target = profile.target(&creds);
    // Whether the provider has to be asked even for an address it was sent.
    let ask = force || g(&prev, "consecutive_failures").as_u64().unwrap_or(0) > 0 || js::text(g(&prev, "target")) != target;
    let mut outcomes = Vec::new();

    if let Some(v4) = detected.ipv4 {
        if !ask && ipv4_str == last_v4 {
            outcomes.push(
                UpdateOutcome {
                    family: RecordFamily::A,
                    ip: ipv4_str.clone(),
                    remote_ip: last_v4.clone(),
                    result: "unchanged",
                    status_code: 0,
                    message: format!("IPv4 unchanged ({ipv4_str})"),
                    duration_ms: 0,
                }
                .to_json(),
            );
        } else {
            let req = SyncRequest {
                profile: &profile,
                creds: &creds,
                egress_interface: &detected.egress_interface,
                family: RecordFamily::A,
                ip: v4.into(),
                ipv4_str: &ipv4_str,
                ipv6_str: &ipv6_str,
                dry_run: false,
                now_ms: checked_at,
            };
            outcomes.push(providers::execute(host, &req).to_json());
        }
    }

    if let Some(v6) = detected.ipv6 {
        if !ask && ipv6_str == last_v6 {
            outcomes.push(
                UpdateOutcome {
                    family: RecordFamily::Aaaa,
                    ip: ipv6_str.clone(),
                    remote_ip: last_v6.clone(),
                    result: "unchanged",
                    status_code: 0,
                    message: format!("IPv6 unchanged ({ipv6_str})"),
                    duration_ms: 0,
                }
                .to_json(),
            );
        } else {
            let req = SyncRequest {
                profile: &profile,
                creds: &creds,
                egress_interface: &detected.egress_interface,
                family: RecordFamily::Aaaa,
                ip: v6.into(),
                ipv4_str: &ipv4_str,
                ipv6_str: &ipv6_str,
                dry_run: false,
                now_ms: checked_at,
            };
            outcomes.push(providers::execute(host, &req).to_json());
        }
    }

    Ok(json!({
        "key": key,
        "trigger": trigger,
        "checked_at": checked_at,
        "target": target,
        "resolved_interface": detected.egress_interface,
        "current_ipv4": ipv4_str,
        "current_ipv6": ipv6_str,
        "error": "",
        "outcomes": outcomes,
    }))
}

fn build_status_record(
    profile: &Profile,
    credential_configured: bool,
    detected: &DetectedAddresses,
    state: &Value,
    status_label: &str,
    error_msg: &str,
) -> Value {
    json!({
        "key": profile.key,
        "name": profile.name,
        "provider": profile.provider.as_str(),
        "domain": profile.domain,
        "record": profile.record,
        "fqdn": profile.fqdn(),
        "source_mode": profile.source_mode.as_str(),
        "wan_id": profile.wan_id,
        "ip_version": profile.ip_version.as_str(),
        "enabled": profile.enabled,
        "state": status_label,
        "credential_configured": credential_configured,
        "resolved_interface": detected.egress_interface,
        "current_ipv4": detected.ipv4.map(|ip| ip.to_string()).unwrap_or_default(),
        "current_ipv6": detected.ipv6.map(|ip| ip.to_string()).unwrap_or_default(),
        "last_ipv4": js::text(g(state, "last_ipv4")),
        "last_ipv6": js::text(g(state, "last_ipv6")),
        "last_check_at": g(state, "last_check_at").as_u64().unwrap_or(0),
        "last_update_at": g(state, "last_update_at").as_u64().unwrap_or(0),
        "last_success_at": g(state, "last_success_at").as_u64().unwrap_or(0),
        "last_error": error_msg,
        "consecutive_failures": g(state, "consecutive_failures").as_u64().unwrap_or(0),
        "next_retry_at": g(state, "next_retry_at").as_u64().unwrap_or(0),
        "history": js::array(g(state, "history")),
    })
}

fn action_interfaces(host: &Host) -> Result<Value> {
    let mut wans = Vec::new();
    if let Ok(list) = host.call("plugins.resources.list", json!(["wan_core", "status", {"limit": 32}])) {
        for rec in js::array(&list) {
            let key = js::text(g(&rec, "key"));
            let data = g(&rec, "data");
            if key.is_empty() {
                continue;
            }
            wans.push(json!({
                "key": key,
                "usable": js::is_true(g(data, "usable")),
                "driver": js::text(g(data, "driver")),
                "local_interface": js::text(g(data, "local_interface")),
                "wan_interface": js::text(g(data, "wan_interface")),
                "ipv4": js::text(g(data, "ipv4")),
                "ipv6": js::text(g(data, "ipv6")),
            }));
        }
    }

    let mut interfaces = Vec::new();
    if let Ok(links) = host.call("net.link.list", json!([])) {
        for link in js::array(&links) {
            let name = js::text(g(&link, "name"));
            if name.is_empty() || name == "lo" {
                continue;
            }
            let (pub_v4, pub_v6) = extract_addrs_from_link(&link, false);
            let (any_v4, any_v6) = extract_addrs_from_link(&link, true);
            interfaces.push(json!({
                "name": name,
                "up": js::is_true(g(&link, "up")),
                "kind": js::text(g(&link, "kind")),
                "ipv4": pub_v4.or(any_v4).map(|ip| ip.to_string()).unwrap_or_default(),
                "ipv6": pub_v6.or(any_v6).map(|ip| ip.to_string()).unwrap_or_default(),
                "public_ipv4": pub_v4.map(|ip| ip.to_string()).unwrap_or_default(),
                "public_ipv6": pub_v6.map(|ip| ip.to_string()).unwrap_or_default(),
            }));
        }
    }

    Ok(json!({
        "wans": wans,
        "interfaces": interfaces,
    }))
}

#[cfg(test)]
mod huaweicloud_tests;
#[cfg(test)]
mod tests;
