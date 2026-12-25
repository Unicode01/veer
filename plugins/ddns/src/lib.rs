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
//! - What a profile waits for is kept in memory (`plan`): a check that finds
//!   the same address starts no job and writes nothing.
//! - Respects host read-only mode (`test_profile`, `status`, `interfaces`
//!   remain queryable; write actions are rejected).

mod config;
mod crypto;
mod huaweicloud;
mod ip;
mod message;
mod plan;
mod providers;

use std::collections::{BTreeMap, BTreeSet};

use veer_plugin::js::{self, get as g};
use veer_plugin::netconf::{arm_once, events, set_record_if_changed};
use veer_plugin::{bail, export_plugin, json, Host, Message, Outcome, Plugin, Result, Value};

use config::{secret_key, state_key, Credentials, Profile, SourceMode, MAX_PROFILES};
use ip::{detect_addresses, extract_addrs_from_link, Answers, DetectedAddresses};
use plan::{backoff_ms, stored_retry_ms, Pass, Plan, RETRY_BASE_MS};
use providers::{RecordFamily, SyncRequest, UpdateOutcome};

const EVENT_TIMER: &str = "ddns_event";
const PERIODIC_TIMER: &str = "ddns_periodic";
const WORK_DONE_TIMER: &str = "ddns_work_done";
const WATCHDOG_TIMER: &str = "ddns_watchdog";
const SYNC_WORKER_NAME: &str = "ddns_sync";
const SYNC_WORK_HANDLER: &str = "onSyncWork";
const HISTORY_KV_KEY: &str = "ddns_history";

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
/// Of the timer for the next pass. The host repeats it after the same time
/// when a pass is lost with the plugin's process.
const TIMER_MIN_MS: u64 = 1_000;
const TIMER_MAX_MS: u64 = 86_400_000;
const MAX_GLOBAL_HISTORY: usize = 50;
/// The host takes 64 KiB for a KV value and as the answer of a query.
const MAX_JSON_BYTES: usize = 60_000;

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
    /// What each enabled profile waits for.
    plans: BTreeMap<String, Plan>,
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
            plans: BTreeMap::new(),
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
                self.plans.clear();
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
                if self.concerns_wan(ctx) {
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
                    WATCHDOG_TIMER => self.handle_watchdog(host, g(timer, "payload"))?,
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

/// Whether the last update of a family ("ipv4", "ipv6") failed. States of
/// earlier versions do not say which one it was: both, then.
fn family_failed(state: &Value, family: &str) -> bool {
    g(state, "consecutive_failures").as_u64().unwrap_or(0) > 0
        && g(state, "failed_families").as_array().is_none_or(|failed| failed.iter().any(|name| name.as_str() == Some(family)))
}

/// What a write or a step failed with, if none before it did.
fn first_error(result: &mut Result<()>, next: Result<()>) {
    if result.is_ok() {
        *result = next;
    }
}

fn load_profiles(host: &Host) -> Result<Vec<(String, Result<Profile>)>> {
    let mut records = host.resources_list("profiles")?;
    records.truncate(MAX_PROFILES);
    let mut out = Vec::with_capacity(records.len());
    for record in &records {
        if record.is_null() {
            continue;
        }
        out.push((js::text(g(record, "key")), Profile::from_record(record)));
    }
    Ok(out)
}

/// The profile an action is for, in the form the host stores keys in.
fn required_key(payload: &Value) -> Result<String> {
    let key = js::lower(g(payload, "key"));
    if key.is_empty() {
        bail!("key is required");
    }
    Ok(key)
}

fn read_secret(host: &Host, key: &str) -> Result<Credentials> {
    match host.call("secret.get", json!([secret_key(key)])) {
        Ok(stored) => Ok(Credentials::from_secret(Some(&stored))),
        Err(err) => bail!("credentials could not be read: {err}"),
    }
}

fn read_profile_state(host: &Host, key: &str) -> Result<Value> {
    let mut state = host.kv_get(&state_key(key))?.and_then(|rec| rec.get("data").cloned()).filter(|v| v.is_object()).unwrap_or_else(|| json!({}));
    tidy_message(&mut state, "last_error");
    Ok(state)
}

fn write_profile_state(host: &Host, key: &str, state: &Value) -> Result<()> {
    host.kv_set(&state_key(key), state)
}

/// Older records can hold longer messages with whole URLs in them.
fn tidy_message(entry: &mut Value, field: &str) {
    if let Some(text) = entry.get(field).and_then(Value::as_str).filter(|text| !text.is_empty()) {
        entry[field] = json!(message::cut(&message::shorten_urls(text), message::MAX_BYTES));
    }
}

fn read_global_history(host: &Host) -> Vec<Value> {
    let mut history = host.kv_get(HISTORY_KV_KEY).ok().flatten().and_then(|rec| rec.get("data").cloned()).map(|v| js::array(&v)).unwrap_or_default();
    for entry in &mut history {
        tidy_message(entry, "message");
    }
    history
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
    host.kv_set(HISTORY_KV_KEY, &Value::Array(message::that_fit(history, MAX_JSON_BYTES)))
}

fn store_status(host: &Host, key: &str, status: &Value) -> Result<()> {
    set_record_if_changed(host, "status", key, status, true)
}

/// Whether the provider has to be asked: for another target, for an address it
/// was not sent yet, and for a retry that is due.
fn needs_sync(profile: &Profile, creds: &Credentials, detected: &DetectedAddresses, state: &Value, retry: bool) -> bool {
    if js::text(g(state, "target")) != profile.target(creds) {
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
        return (changed && !tried) || retry;
    }
    changed
}

impl Ddns {
    fn concerns_net(&mut self, ctx: &Value) -> bool {
        if !self.reconciled {
            return true;
        }
        if self.watched_interfaces.is_empty() && !self.watches_wan {
            return false;
        }
        let mut concerns = false;
        for event in events(ctx) {
            let topic = js::text(g(&event, "topic"));
            if topic != "net.addr" && topic != "net.link" {
                continue;
            }
            let payload = g(&event, "payload");
            let iface = js::text(js::or(g(payload, "interface"), g(payload, "name")));
            let resync = js::text(g(payload, "operation")) == "resync";
            concerns |= resync || self.watched_interfaces.contains(&iface) || (self.watches_wan && iface.starts_with("veer"));
            for plan in self.plans.values_mut() {
                plan.interface_changed((!resync).then_some(iface.as_str()));
            }
        }
        concerns
    }

    fn concerns_wan(&mut self, ctx: &Value) -> bool {
        let mut concerns = false;
        for event in events(ctx) {
            let payload = g(&event, "payload");
            let resource = js::text(js::or(g(&event, "resource"), g(payload, "resource_id")));
            let plugin = js::text(js::or(g(payload, "plugin_id"), g(&event, "target_plugin")));
            if resource == "status" && plugin == "wan_core" {
                concerns = true;
                for plan in self.plans.values_mut() {
                    plan.wan_changed(&js::text(g(payload, "key")));
                }
            }
        }
        concerns && (self.watches_wan || !self.reconciled)
    }

    fn reconcile(&mut self, host: &Host, trigger: &str, force: bool) -> Result<()> {
        let mut pass = Pass::begin(host, trigger, force);
        let profiles = load_profiles(host).inspect_err(|_| {
            // Nothing else would bring the next pass.
            let _ = host.timer_set_interval(PERIODIC_TIMER, RETRY_BASE_MS, &json!({}));
        })?;
        self.reconciled = true;
        self.watched_interfaces.clear();
        self.watches_wan = false;
        let live: BTreeSet<&str> = profiles.iter().map(|(key, _)| key.as_str()).collect();
        self.plans.retain(|key, _| live.contains(key.as_str()));
        self.queue.retain(|(key, _, _)| live.contains(key.as_str()));

        // What fails for one profile must not stop the others, nor the timers.
        let mut result = delete_orphans(host, &live);
        for (key, parsed) in &profiles {
            let checked = match parsed {
                Ok(profile) if profile.enabled => {
                    let checked = self.check_profile(host, &mut pass, profile);
                    if checked.is_err() {
                        self.plans.entry(key.clone()).or_default().back_off(host, profile.interval_seconds);
                    }
                    checked
                }
                Ok(profile) => {
                    self.forget(key);
                    store_disabled(host, profile)
                }
                Err(err) => {
                    self.forget(key);
                    store_invalid(host, key, &err.to_string())
                }
            };
            first_error(&mut result, checked);
        }
        first_error(&mut result, self.pump_queue(host));
        self.arm_periodic_timer(host)?;
        result
    }

    /// Looks for the addresses of an enabled profile, starts a job if the
    /// provider has to hear of them and plans the next look.
    fn check_profile(&mut self, host: &Host, pass: &mut Pass<'_>, profile: &Profile) -> Result<()> {
        let key = profile.key.as_str();
        let over_http = profile.source_mode == SourceMode::Http;
        self.watches_wan |= profile.source_mode == SourceMode::Wan || (over_http && profile.interface.is_empty());
        if !profile.interface.is_empty() {
            self.watched_interfaces.insert(profile.interface.clone());
        }
        // Noted again below unless a job takes the retry up.
        let retry_due = self.plan(key).retry_due.take();
        let state = read_profile_state(host, key)?;
        let creds = match read_secret(host, key) {
            Ok(creds) => creds,
            Err(err) => {
                self.unqueue(key);
                let problem = message::cut(&err.to_string(), message::MAX_BYTES);
                store_status(host, key, &build_status_record(profile, false, &DetectedAddresses::default(), &state, "error", &problem))?;
                self.plan(key).back_off(host, profile.interval_seconds);
                return Ok(());
            }
        };
        if !creds.is_configured_for(profile.provider, &profile.webhook_url) {
            // No need to ask a check service for an address nobody is sent.
            let found = if over_http { DetectedAddresses::default() } else { self.plan(key).look(host, pass, profile, creds.saved_at).0 };
            self.watched_interfaces.extend(found.watched_interfaces.iter().cloned());
            self.forget(key);
            return store_status(host, key, &build_status_record(profile, false, &found, &state, "waiting_credentials", "credentials not configured"));
        }

        let (found, look) = self.plan(key).look(host, pass, profile, creds.saved_at);
        self.watched_interfaces.extend(found.watched_interfaces.iter().cloned());
        if let Some(job) = self.inflight.as_mut().filter(|job| job.key == key) {
            job.seen = Some(found.texts());
        }
        if found.is_empty() {
            self.unqueue(key);
            let mut problem = found.problem("no usable IPv4/IPv6 address detected yet");
            if over_http {
                // An error of the network has another port or address in it each
                // time, which is not worth a write. The status action has it.
                let shown = host.resources_data("status", key)?;
                if js::text(g(&shown, "state")) == "waiting_ip" {
                    problem = js::text(g(&shown, "last_error"));
                }
            }
            store_status(host, key, &build_status_record(profile, true, &found, &state, "waiting_ip", &problem))?;
        } else {
            let failed = g(&state, "consecutive_failures").as_u64().unwrap_or(0) > 0;
            let retry_due = failed.then(|| retry_due.unwrap_or_else(|| pass.start + stored_retry_ms(&state, pass.now)));
            let (label, error) = if pass.force || needs_sync(profile, &creds, &found, &state, retry_due.is_some_and(|due| pass.start >= due)) {
                self.enqueue_sync(key.to_string(), pass.trigger.to_string(), pass.force);
                ("running".to_string(), String::new())
            } else {
                self.plan(key).retry_due = retry_due;
                let label = js::text(g(&state, "state"));
                (if label.is_empty() || label == "running" { "synced".to_string() } else { label }, js::text(g(&state, "last_error")))
            };
            store_status(host, key, &build_status_record(profile, true, &found, &state, &label, &error))?;
        }
        self.plan(key).looked(host, pass, look, profile.interval_seconds);
        Ok(())
    }

    fn plan(&mut self, key: &str) -> &mut Plan {
        self.plans.entry(key.to_string()).or_default()
    }

    fn unqueue(&mut self, key: &str) {
        self.queue.retain(|(queued, _, _)| queued != key);
    }

    /// Drops what is planned for a profile that waits for a change of its own.
    fn forget(&mut self, key: &str) {
        self.unqueue(key);
        self.plans.remove(key);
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
        let mut result = Ok(());
        while self.inflight.is_none() && !self.queue.is_empty() {
            let (key, trigger, force) = self.queue.remove(0);
            self.job_seq += 1;
            let job_id = format!("job-{}-{}", self.job_seq, now_ms());
            let answer = self.plans.get(&key).and_then(Plan::answer);
            let payload = json!({
                "job_id": job_id,
                "key": key,
                "trigger": trigger,
                "force": force,
                "addresses": answer.map(DetectedAddresses::to_json),
            });

            if host.call("worker.dispatch", json!([SYNC_WORKER_NAME, SYNC_WORK_HANDLER, payload])).is_ok() {
                first_error(&mut result, host.timer_set_timeout(WATCHDOG_TIMER, WATCHDOG_TIMEOUT_MS, &json!({"job_id": job_id})));
                self.inflight = Some(InflightJob { id: job_id, key, trigger, started_at: now_ms(), seen: None });
            } else {
                // Worker dispatch unavailable (or rejected): run inline so updates still complete.
                let report = run_job(host, &payload);
                first_error(&mut result, self.apply_sync_report(host, &report));
            }
        }
        result
    }

    fn run_worker_job(&self, host: &Host, payload: &Value) -> Result<()> {
        let mut report = run_job(host, payload);
        report["job_id"] = g(payload, "job_id").clone();
        host.timer_set_timeout(WORK_DONE_TIMER, WORK_DONE_DELAY_MS, &report)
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
        self.finish_job(host, report)
    }

    /// Notes what a job did and goes on with the next one.
    fn finish_job(&mut self, host: &Host, report: &Value) -> Result<()> {
        let mut result = self.apply_sync_report(host, report);
        first_error(&mut result, self.pump_queue(host));
        self.arm_periodic_timer(host)?;
        result
    }

    fn handle_watchdog(&mut self, host: &Host, payload: &Value) -> Result<()> {
        let job_id = js::text(g(payload, "job_id"));
        if self.inflight.as_ref().is_some_and(|job| job.id != job_id) {
            // The job it was set for ended while this event waited its turn.
            return Ok(());
        }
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
        self.finish_job(host, &report)
    }

    fn apply_sync_report(&mut self, host: &Host, report: &Value) -> Result<()> {
        let key = js::text(g(report, "key"));
        if key.is_empty() {
            return Ok(());
        }
        let record = host.resources_get("profiles", &key).inspect_err(|_| {
            if let Some(plan) = self.plans.get_mut(&key) {
                plan.retry_due = Some(host.monotonic_ms() + RETRY_BASE_MS);
            }
        })?;
        let Some(Ok(profile)) = record.as_ref().map(Profile::from_record) else {
            return Ok(());
        };
        // Unreadable ones look changed below, and the pass after this one tells.
        let creds = read_secret(host, &key).unwrap_or_default();
        let cred_ok = creds.is_configured_for(profile.provider, &profile.webhook_url);
        let prev = read_profile_state(host, &key).unwrap_or_default();
        let checked_at = g(report, "checked_at").as_u64().unwrap_or_else(now_ms);
        let trigger = js::text(g(report, "trigger"));
        let top_error = message::cut(&js::text(g(report, "error")), message::MAX_BYTES);
        let outcomes = js::array(g(report, "outcomes"));
        let cur_v4 = js::text(g(report, "current_ipv4"));
        let cur_v6 = js::text(g(report, "current_ipv6"));
        let detected = DetectedAddresses {
            ipv4: cur_v4.parse().ok(),
            ipv6: cur_v6.parse().ok(),
            egress_interface: js::text(g(report, "resolved_interface")),
            ..DetectedAddresses::default()
        };

        // A failed job may not have come to its target; the retry asks the
        // provider either way.
        let target = Some(js::text(g(report, "target"))).filter(|target| !target.is_empty()).unwrap_or_else(|| profile.target(&creds));
        let retargeted = js::text(g(&prev, "target")) != target;
        let last_ip = |field: &str| if retargeted { String::new() } else { js::text(g(&prev, field)) };
        let mut last_ipv4 = last_ip("last_ipv4");
        let mut last_ipv6 = last_ip("last_ipv6");
        let mut last_update_at = g(&prev, "last_update_at").as_u64().unwrap_or(0);
        let mut last_success_at = g(&prev, "last_success_at").as_u64().unwrap_or(0);
        let first_check = g(&prev, "last_check_at").as_u64().unwrap_or(0) == 0;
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
            // Keep the history free of checks that changed nothing, except the
            // first one and those the user asked for.
            if result != "unchanged" || trigger == "manual" || first_check {
                new_global_entries.push(entry);
            }
        }

        let no_address = js::is_true(g(report, "no_address"));
        if outcomes.is_empty() && !top_error.is_empty() && (!no_address || trigger == "manual") {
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
            new_global_entries.push(entry);
        }
        if no_address {
            // The provider was sent nothing: what is known of it stays.
            let mut result = append_global_history(host, &new_global_entries);
            let label = if profile.enabled { "waiting_ip" } else { "disabled" };
            first_error(&mut result, store_status(host, &key, &build_status_record(&profile, cred_ok, &detected, &prev, label, &top_error)));
            return result;
        }

        let (state_label, consecutive_failures, next_retry_at, last_error) = if !errors.is_empty() {
            let failures = g(&prev, "consecutive_failures").as_u64().unwrap_or(0).saturating_add(1);
            // From now: a job may have waited longer for an answer than this.
            let retry_at = now_ms().saturating_add(backoff_ms(failures));
            let room = message::MAX_BYTES / errors.len();
            let texts: Vec<String> = errors.iter().map(|error| message::cut(error, room)).collect();
            ("error", failures, retry_at, message::cut(&texts.join("; "), message::MAX_BYTES))
        } else {
            if any_ok {
                last_success_at = checked_at;
            }
            (if any_updated { "synced" } else { "unchanged" }, 0, 0, String::new())
        };

        // One that was not tried this time stays as it was.
        let mut failed_families = vec!["ipv4", "ipv6"];
        failed_families.retain(|family| match outcomes.iter().find(|item| js::text(g(item, "family")) == *family) {
            Some(item) => js::text(g(item, "result")) == "error",
            None => consecutive_failures > 0 && (outcomes.is_empty() || family_failed(&prev, family)),
        });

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
            "failed_families": failed_families,
            "next_retry_at": next_retry_at,
        });
        if let Some(plan) = self.plans.get_mut(&key) {
            plan.retry_due = (consecutive_failures > 0).then(|| host.monotonic_ms() + backoff_ms(consecutive_failures));
        }
        let mut result = write_profile_state(host, &key, &next_state);
        first_error(&mut result, append_global_history(host, &new_global_entries));

        // It may have been switched off while the job ran.
        let label = if profile.enabled { state_label } else { "disabled" };
        let status = build_status_record(&profile, cred_ok, &detected, &next_state, label, &last_error);
        first_error(&mut result, store_status(host, &key, &status));
        if let Some(plan) = self.plans.get_mut(&key).filter(|_| result.is_err()) {
            // The pass after this wait stores what is missing.
            plan.back_off(host, profile.interval_seconds);
        }
        if target != profile.target(&creds) {
            // The profile or its credentials were changed while the job ran.
            arm_once(host, EVENT_TIMER, EVENT_DELAY_MS)?;
        }
        result
    }

    /// Sets the timer for the profile whose turn comes first.
    fn arm_periodic_timer(&self, host: &Host) -> Result<()> {
        if !self.reconciled {
            // This instance is new and has planned nothing yet.
            return arm_once(host, EVENT_TIMER, EVENT_DELAY_MS);
        }
        let waits = |key: &String| self.inflight.as_ref().is_some_and(|job| job.key == *key) || self.queue.iter().any(|(queued, _, _)| queued == key);
        match self.plans.iter().filter_map(|(key, plan)| plan.next(waits(key))).min() {
            Some(due) => {
                let delay = due.saturating_sub(host.monotonic_ms()).clamp(TIMER_MIN_MS, TIMER_MAX_MS);
                host.timer_set_interval(PERIODIC_TIMER, delay, &json!({}))
            }
            None => host.timer_clear(PERIODIC_TIMER),
        }
    }

    fn action_set_credentials(&mut self, host: &Host, payload: &Value) -> Result<()> {
        let key = required_key(payload)?;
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
        let saved_at = now_ms().max(read_secret(host, &key).unwrap_or_default().saved_at + 1);
        stored.insert("saved_at".to_string(), json!(saved_at));
        host.call("secret.set", json!([secret_key(&key), Value::Object(stored)]))?;
        if host.resources_get("profiles", &key)?.is_some() {
            self.reconcile(host, "credentials_updated", false)?;
        }
        Ok(())
    }

    fn action_delete_profile(&mut self, host: &Host, payload: &Value) -> Result<()> {
        let key = required_key(payload)?;
        host.resources_delete("profiles", &key)?;
        host.resources_delete("status", &key)?;
        let _ = host.kv_delete(&state_key(&key));
        let _ = host.call("secret.delete", json!([secret_key(&key)]));
        self.forget(&key);
        self.reconcile(host, "profile_deleted", false)
    }

    fn action_trigger_update(&mut self, host: &Host, payload: &Value) -> Result<()> {
        let force = js::bool_value(g(payload, "force"), true);
        if js::text(g(payload, "key")).is_empty() {
            return self.reconcile(host, "manual", force);
        }
        let key = required_key(payload)?;
        let Some(record) = host.resources_get("profiles", &key)? else {
            bail!("profile '{key}' not found");
        };
        let profile = Profile::from_record(&record)?;
        let creds = read_secret(host, &key)?;
        let mut answer = None;
        if profile.source_mode == SourceMode::Http && creds.is_configured_for(profile.provider, &profile.webhook_url) {
            let mut pass = Pass::begin(host, "manual", force);
            let plan = self.plan(&key);
            let (found, look) = plan.look(host, &mut pass, &profile, creds.saved_at);
            plan.looked(host, &pass, look, profile.interval_seconds);
            answer = Some(found);
            if !profile.enabled {
                self.plans.remove(&key);
            }
        }
        // Two updates at once would both find the record missing and create it.
        if self.inflight.as_ref().is_some_and(|job| job.key == key) {
            self.enqueue_sync(key, "manual".to_string(), force);
            return self.arm_periodic_timer(host);
        }
        // Run single-profile manual trigger inline so the caller immediately sees updated status.
        let report = execute_profile_sync(host, &key, "manual", force, answer)?;
        let result = self.apply_sync_report(host, &report);
        self.arm_periodic_timer(host)?;
        result
    }

    fn action_test_profile(&self, host: &Host, payload: &Value) -> Result<Value> {
        let key = required_key(payload)?;
        let Some(record) = host.resources_get("profiles", &key)? else {
            bail!("profile '{key}' not found");
        };
        let profile = Profile::from_record(&record)?;
        let creds = read_secret(host, &key)?;
        let cred_ok = creds.is_configured_for(profile.provider, &profile.webhook_url);
        let detected = detect_addresses(host, &profile, &mut Answers::new());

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
            let state_kv = read_profile_state(host, &key).unwrap_or_default();
            let creds = read_secret(host, &key).unwrap_or_default();
            match parsed {
                Ok(profile) => {
                    if profile.enabled {
                        *counts.get_mut("enabled").unwrap() += 1;
                    }
                    let cred_ok = creds.is_configured_for(profile.provider, &profile.webhook_url);
                    let plan = self.plans.get(&key);
                    let mut entry = status_rec.unwrap_or_else(|| {
                        let detected = plan.map(|plan| plan.found.clone()).unwrap_or_default();
                        let st = if !profile.enabled {
                            "disabled"
                        } else if !cred_ok {
                            "waiting_credentials"
                        } else {
                            "idle"
                        };
                        build_status_record(&profile, cred_ok, &detected, &state_kv, st, "")
                    });
                    if let Some(fields) = entry.as_object_mut() {
                        fields.remove("history");
                    }
                    tidy_message(&mut entry, "last_error");
                    if let Some(plan) = plan {
                        // Checks that change nothing are not written down.
                        entry["last_check_at"] = json!(plan.looked_at.max(g(&entry, "last_check_at").as_u64().unwrap_or(0)));
                        if js::text(g(&entry, "state")) == "waiting_ip" {
                            entry["last_error"] = json!(plan.found.problem(&js::text(g(&entry, "last_error"))));
                        }
                    }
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
                        "last_error": message::cut(&err.to_string(), message::MAX_BYTES),
                    }));
                }
            }
        }
        let mut answer = json!({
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
            "history": [],
            "read_at": now_ms(),
        });
        shorten_entries(&mut answer);
        let room = MAX_JSON_BYTES.saturating_sub(message::json_len(&answer));
        answer["history"] = Value::Array(message::that_fit(read_global_history(host), room));
        Ok(answer)
    }
}

/// Makes the status entries of many profiles with long names and errors fit
/// into the answer. The dropped fields only repeat the profile.
fn shorten_entries(answer: &mut Value) {
    let mut room = message::MAX_BYTES;
    while room > 0 && message::json_len(answer) > MAX_JSON_BYTES {
        room /= 2;
        for entry in answer["profiles"].as_array_mut().into_iter().flatten().filter_map(Value::as_object_mut) {
            for field in ["name", "domain", "record", "source_mode", "wan_id", "ip_version"] {
                entry.remove(field);
            }
            if let Some(error) = entry.get_mut("last_error") {
                *error = json!(message::cut(&js::text(error), room));
            }
        }
    }
}

/// Removes the status, the state and the credentials of deleted profiles.
fn delete_orphans(host: &Host, live: &BTreeSet<&str>) -> Result<()> {
    let mut result = Ok(());
    for status in host.resources_list("status")? {
        let key = js::text(g(&status, "key"));
        if !live.contains(key.as_str()) {
            first_error(&mut result, host.resources_delete("status", &key).map(|_| ()));
            let _ = host.kv_delete(&state_key(&key));
            let _ = host.call("secret.delete", json!([secret_key(&key)]));
        }
    }
    result
}

fn store_disabled(host: &Host, profile: &Profile) -> Result<()> {
    let state = read_profile_state(host, &profile.key)?;
    let cred_ok = read_secret(host, &profile.key).unwrap_or_default().is_configured_for(profile.provider, &profile.webhook_url);
    store_status(host, &profile.key, &build_status_record(profile, cred_ok, &DetectedAddresses::default(), &state, "disabled", ""))
}

/// The status of a profile that `problem` keeps from being read.
fn store_invalid(host: &Host, key: &str, problem: &str) -> Result<()> {
    let state = read_profile_state(host, key)?;
    let time = |field: &str| g(&state, field).as_u64().unwrap_or(0);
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
        "last_ipv4": js::text(g(&state, "last_ipv4")),
        "last_ipv6": js::text(g(&state, "last_ipv6")),
        "last_check_at": time("last_check_at"),
        "last_update_at": time("last_update_at"),
        "last_success_at": time("last_success_at"),
        "last_error": message::cut(problem, message::MAX_BYTES),
        "consecutive_failures": time("consecutive_failures"),
        "next_retry_at": 0,
    });
    store_status(host, key, &status)
}

/// Does the update a job stands for. An error becomes the report.
fn run_job(host: &Host, payload: &Value) -> Value {
    let key = js::text(g(payload, "key"));
    let trigger = js::text(g(payload, "trigger"));
    let answer = Some(g(payload, "addresses")).filter(|addresses| addresses.is_object()).map(DetectedAddresses::from_json);
    execute_profile_sync(host, &key, &trigger, js::is_true(g(payload, "force")), answer).unwrap_or_else(|err| {
        json!({
            "key": key,
            "trigger": trigger,
            "error": err.to_string(),
            "checked_at": now_ms(),
            "outcomes": [],
        })
    })
}

/// Sends the addresses of a profile to its provider. The ones of a check
/// service come with the job as `answer`, the others are read here.
fn execute_profile_sync(host: &Host, key: &str, trigger: &str, force: bool, answer: Option<DetectedAddresses>) -> Result<Value> {
    let checked_at = now_ms();
    let Some(record) = host.resources_get("profiles", key)? else {
        bail!("profile '{key}' not found");
    };
    let profile = Profile::from_record(&record)?;
    let creds = read_secret(host, key)?;
    if !creds.is_configured_for(profile.provider, &profile.webhook_url) {
        bail!("credentials are not configured");
    }
    let detected = answer.unwrap_or_else(|| detect_addresses(host, &profile, &mut Answers::new()));
    let (ipv4_str, ipv6_str) = detected.texts();
    if detected.is_empty() {
        return Ok(json!({
            "key": key,
            "trigger": trigger,
            "checked_at": checked_at,
            "resolved_interface": detected.egress_interface,
            "current_ipv4": ipv4_str,
            "current_ipv6": ipv6_str,
            "no_address": true,
            "error": detected.problem("no usable IPv4/IPv6 address detected"),
            "outcomes": [],
        }));
    }

    let prev = read_profile_state(host, key)?;
    let last_v4 = js::text(g(&prev, "last_ipv4"));
    let last_v6 = js::text(g(&prev, "last_ipv6"));
    let target = profile.target(&creds);
    // Whether the provider has to be asked even for an address it was sent.
    let ask = force || js::text(g(&prev, "target")) != target;
    let mut outcomes = Vec::new();

    if let Some(v4) = detected.ipv4 {
        if !ask && !family_failed(&prev, "ipv4") && ipv4_str == last_v4 {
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
        if !ask && !family_failed(&prev, "ipv6") && ipv6_str == last_v6 {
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
mod plan_tests;
#[cfg(test)]
mod provider_tests;
#[cfg(test)]
mod store_tests;
#[cfg(test)]
mod tests;
