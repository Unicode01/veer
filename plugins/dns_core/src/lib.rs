//! DNS Core: a caching DNS forwarder for the LAN.
//!
//! The server runs on a thread of this plugin's own worker process
//! (`server`), with its own sockets, so a query never waits for a handler
//! or for the host. The handlers here only turn the plugin's records into
//! the server's configuration, keep its listening addresses in step with
//! the interfaces, fetch subscribed domain lists, and report what it is
//! doing.
//!
//! Nothing polls. The listeners follow address and link events; a timer
//! runs only while an address could not be bound, backing off to a minute,
//! and one more waits for the next list check when lists are subscribed.
//! Design: docs/plugins/dns_core/DESIGN.md.

#![recursion_limit = "256"]

mod cache;
mod config;
mod exits;
mod formats;
mod hosts;
mod lists;
mod rules;
mod server;
mod wire;

use std::collections::{BTreeMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::Arc;
use std::time::Duration;

use veer_plugin::js::{self, get as g};
use veer_plugin::netconf::{arm_once, events, set_record_if_changed};
use veer_plugin::service::ServiceThread;
use veer_plugin::{bail, export_plugin, json, Host, Message, MsgKind, Outcome, Plugin, Result, Value};

use config::{groups_from_records, hosts_from_records, listen_addresses, rules_from_records, Config, Group, RuleRecord, Settings};
use exits::Exits;
use lists::Finished;
use rules::{Action, ListTable, RuleSet, Rules, Table};
use server::{Control, ListenStatus};

const RECORD_KEY: &str = "default";
/// Addresses changed on a listen interface: bring the listeners in step.
const ADDRESS_TIMER: &str = "dns_core_addresses";
/// An address could not be bound: try again.
const RETRY_TIMER: &str = "dns_core_retry";
/// The service thread ended on its own: start it again.
const RESTART_TIMER: &str = "dns_core_restart";
/// The next list check is due; while a download runs, its watchdog.
const LISTS_TIMER: &str = "dns_core_lists";
const ADDRESS_DELAY_MS: u64 = 250;
const RETRY_FIRST_MS: u64 = 2_000;
const RETRY_LAST_MS: u64 = 60_000;
const RESTART_DELAY_MS: u64 = 1_000;
const RESTART_SLOW_MS: u64 = 30_000;
/// A download whose step has not reported back in this long is given up.
const LIST_WATCHDOG_MS: u64 = 60_000;
/// The host's longest timer.
const TIMER_MAX_MS: u64 = 86_400_000;
/// vpn_core's maps for the addresses of groups marked `through_exit`
/// (exits.rs), and what it publishes when they are there, gone or others.
const EXITS_FEATURE: &str = "ebpf.map_share.v1";
const EXITS_OWNER: &str = "vpn_core";
const EXITS_OBJECT: &str = "vpn_steer";
const EXITS_MAPS: [&str; 2] = ["steer_proxy_v4", "steer_proxy_v6"];
const CONTROL_TIMEOUT: Duration = Duration::from_secs(3);
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(7);

/// A subscription's table in the service.
struct LoadedList {
    url_hash: String,
    revision: u64,
    table: Arc<ListTable>,
}

/// The download under way on the `lists` instance.
struct Job {
    id: String,
    key: String,
    url_hash: String,
    /// When its last step reported back.
    progress_ms: u64,
}

/// The exit addresses as the page shows them.
struct ExitState {
    /// `off`: no group wants them. `unsupported`: the host cannot share
    /// maps. `waiting`: vpn_core shares none, as it does not run or has no
    /// direct rule set, so there is nothing to take back. `active`. `failed`.
    state: &'static str,
    error: String,
    /// The kernel IDs of the maps the service has.
    maps: Option<(u64, u64)>,
}

pub struct DnsCore {
    service: Option<ServiceThread<Control>>,
    /// Whether a group is marked `through_exit`.
    through_exit: bool,
    exits: ExitState,
    /// The interfaces of the settings in force, for sorting out events.
    interfaces: Vec<String>,
    retry_ms: u64,
    restarts: u64,
    /// The stored lists the service runs on, by rule set key.
    lists: BTreeMap<String, LoadedList>,
    job: Option<Job>,
    jobs_started: u64,
    /// Rule sets whose lists `refresh_lists` asked for.
    forced: Vec<String>,
    /// Lists checked since this instance started: one that never succeeded
    /// is checked once at start, then on its retry schedule.
    tried: HashSet<String>,
    /// On the `lists` instance: the download it runs.
    fetcher: lists::Fetcher,
}

#[cfg(test)]
thread_local! {
    /// Moves the plugin's wall clock in tests.
    static CLOCK_SHIFT: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// Milliseconds since the Unix epoch.
fn now_ms() -> u64 {
    #[cfg(test)]
    return js::now_ms() + CLOCK_SHIFT.with(|shift| shift.get());
    #[cfg(not(test))]
    js::now_ms()
}

impl Plugin for DnsCore {
    fn create(_host: &Host, _config: &Value) -> Result<Self> {
        Ok(DnsCore {
            service: None,
            through_exit: false,
            exits: ExitState { state: "off", error: String::new(), maps: None },
            interfaces: Vec::new(),
            retry_ms: RETRY_FIRST_MS,
            restarts: 0,
            lists: BTreeMap::new(),
            job: None,
            jobs_started: 0,
            forced: Vec::new(),
            tried: HashSet::new(),
            fetcher: lists::Fetcher::default(),
        })
    }

    fn handle(&mut self, host: &Host, msg: &Message) -> Result<Outcome> {
        let ctx = &msg.ctx;
        if msg.kind == MsgKind::Wake {
            return self.service_ended(host, g(ctx, "payload"));
        }
        match msg.handler.as_str() {
            // On the `lists` instance: one step of a download, reported to
            // the main instance through the step timer.
            lists::STEP_HANDLER => {
                let report = self.fetcher.step(host, js::or(g(ctx, "payload"), &json!({})));
                if js::is_true(g(&report, "done")) {
                    // The download and its entries are gone by now.
                    lists::release_freed_memory();
                }
                host.timer_set_timeout(lists::STEP_TIMER, lists::TIMER_MIN_MS, &report)?;
                Ok(Outcome::Done)
            }
            "onReconcile" => {
                self.retry_ms = RETRY_FIRST_MS;
                self.apply(host)?;
                Ok(Outcome::Done)
            }
            "onDeactivate" => {
                for timer in [ADDRESS_TIMER, RETRY_TIMER, RESTART_TIMER, LISTS_TIMER, lists::STEP_TIMER] {
                    host.timer_clear(timer)?;
                }
                self.service = None;
                self.interfaces.clear();
                self.lists.clear();
                self.job = None;
                self.forced.clear();
                // A LAN that hands out this server's addresses learns at once
                // that nobody answers there any more. Settings that cannot be
                // read still leave a disabled status behind.
                let settings = Settings::from_record(&host.resources_data("settings", RECORD_KEY)?).unwrap_or_default();
                set_record_if_changed(host, "status", RECORD_KEY, &self.disabled_status(&settings), true)?;
                Ok(Outcome::Done)
            }
            "onResourceApply" => {
                if matches!(js::text(g(g(ctx, "resource"), "id")).as_str(), "settings" | "upstreams" | "hosts" | "rules") {
                    self.retry_ms = RETRY_FIRST_MS;
                    self.apply(host)?;
                }
                Ok(Outcome::Done)
            }
            "onTimer" => {
                let timer = g(ctx, "timer");
                match js::text(g(timer, "name")).as_str() {
                    ADDRESS_TIMER => self.retry_ms = RETRY_FIRST_MS,
                    RETRY_TIMER | RESTART_TIMER => {}
                    LISTS_TIMER => {
                        self.lists_due(host)?;
                        return Ok(Outcome::Done);
                    }
                    lists::STEP_TIMER => {
                        self.list_step(host, g(timer, "payload"))?;
                        return Ok(Outcome::Done);
                    }
                    _ => return Ok(Outcome::Done),
                }
                self.apply(host)?;
                Ok(Outcome::Done)
            }
            "onNetEvent" => {
                if events(ctx).iter().any(|event| self.concerns(event)) {
                    arm_once(host, ADDRESS_TIMER, ADDRESS_DELAY_MS)?;
                }
                Ok(Outcome::Done)
            }
            "onExitMaps" => {
                self.sync_exits(host);
                Ok(Outcome::Done)
            }
            "onAction" => {
                let payload = js::or(g(ctx, "payload"), &json!({})).clone();
                let id = js::text(g(g(ctx, "action"), "id"));
                if msg.request_read_only() && matches!(id.as_str(), "flush_cache" | "refresh_lists") {
                    bail!("read-only mode is on; run `veer readonly off` on the host before calling {id}");
                }
                match id.as_str() {
                    "status" => self.status(host),
                    "lookup" => self.lookup(&payload),
                    "flush_cache" => {
                        if let Some(service) = &self.service {
                            service.request(CONTROL_TIMEOUT, Control::Flush)?;
                        }
                        Ok(Outcome::Done)
                    }
                    "refresh_lists" => {
                        self.refresh_lists(host, &payload)?;
                        Ok(Outcome::Done)
                    }
                    other => bail!("unsupported action {other}"),
                }
            }
            _ => Ok(Outcome::Unhandled),
        }
    }
}

export_plugin!(DnsCore, "dns_core");

fn listener_json(listener: &ListenStatus) -> Value {
    json!({
        "interface": listener.interface,
        "address": listener.address.ip().to_string(),
        "port": listener.address.port(),
        "listening": listener.listening(),
        "error": listener.error,
    })
}

fn group_json(group: &Group) -> Value {
    json!({
        "key": group.key,
        "servers": group.upstream.servers.iter().map(|server| server.to_string()).collect::<Vec<_>>(),
        "strategy": group.upstream.strategy.as_str(),
        "interface": group.upstream.interface,
        "through_exit": group.upstream.through_exit,
    })
}

/// A subscribed list of an enabled rule set, with its `list_state`.
struct Subscription {
    key: String,
    url: String,
    category: String,
    url_hash: String,
    interval_hours: u64,
    interface: String,
    state: Value,
}

fn number(value: &Value, name: &str) -> u64 {
    g(value, name).as_u64().unwrap_or(0)
}

fn list_states(host: &Host) -> Result<BTreeMap<String, Value>> {
    Ok(host.resources_list("list_state")?.iter().filter(|record| !record.is_null()).map(|record| (js::text(g(record, "key")), g(record, "data").clone())).collect())
}

fn subscriptions(records: &[RuleRecord], states: &BTreeMap<String, Value>) -> Vec<Subscription> {
    records
        .iter()
        .filter(|record| record.enabled && !record.url.is_empty())
        .map(|record| Subscription {
            key: record.key.clone(),
            url: record.url.clone(),
            category: record.category.clone(),
            url_hash: record.url_hash(),
            interval_hours: record.interval_hours,
            interface: record.interface.clone(),
            state: states.get(&record.key).cloned().unwrap_or(Value::Null),
        })
        .collect()
}

/// A list that has never been fetched: its state record as first written.
fn fresh_state(url_hash: &str) -> Value {
    json!({
        "state": "never", "format": "", "entries": 0, "exceptions": 0, "skipped": 0, "bytes": 0, "fetched_at": 0, "checked_at": 0, "next_at": 0,
        "error": "", "failures": 0, "etag": "", "last_modified": "", "url_hash": url_hash, "revision": 0, "reader": 0,
    })
}

/// The rule sets the service runs on, and a line for each that cannot.
fn compile_rules(records: &[RuleRecord], groups: &[Group], lists: &BTreeMap<String, LoadedList>, problems: &mut Vec<String>) -> Rules {
    let mut sets = Vec::new();
    for record in records.iter().filter(|record| record.enabled) {
        let mut group = 0;
        if record.action == Action::Forward {
            match groups.iter().position(|candidate| candidate.key == record.upstream) {
                None => {
                    problems.push(format!("rule set {}: upstream group {} does not exist, so it is not used", record.key, record.upstream));
                    continue;
                }
                Some(index) if groups[index].upstream.servers.is_empty() => {
                    problems.push(format!("rule set {}: upstream group {} has no servers, so it is not used", record.key, record.upstream));
                    continue;
                }
                Some(index) => group = index,
            }
        }
        let list = (!record.url.is_empty())
            .then(|| lists.get(&record.key).filter(|loaded| loaded.url_hash == record.url_hash()).map(|loaded| loaded.table.clone()))
            .flatten();
        sets.push(RuleSet { key: record.key.clone(), action: record.action, group, inline: Table::from_unsorted(record.domains.clone()), list });
    }
    Rules::new(sets)
}

/// The interface a list is fetched over when its rule set names none: the
/// default group's, or the one holding the local address the kernel picks
/// for the default group's first server (1.1.1.1 without one). The probe
/// is a UDP connect, which sends nothing.
fn pick_interface(host: &Host, groups: &[Group]) -> std::result::Result<String, String> {
    let default = &groups[0].upstream;
    if !default.interface.is_empty() {
        return Ok(default.interface.clone());
    }
    let target = default.servers.first().copied().unwrap_or_else(|| SocketAddr::from(([1, 1, 1, 1], 53)));
    let unspecified: IpAddr = if target.is_ipv4() { Ipv4Addr::UNSPECIFIED.into() } else { Ipv6Addr::UNSPECIFIED.into() };
    let local = UdpSocket::bind((unspecified, 0))
        .and_then(|socket| {
            socket.connect(target)?;
            socket.local_addr()
        })
        .map_err(|err| format!("no route to {target} to pick a download interface: {err}"))?
        .ip();
    let links = host.call("net.link.list", json!([])).map_err(|err| err.to_string())?;
    for link in js::array(&links) {
        let holds = js::array(g(&link, "addresses")).iter().any(|address| js::text(address).split('/').next().and_then(|ip| ip.parse::<IpAddr>().ok()) == Some(local));
        if holds {
            return Ok(js::text(g(&link, "name")));
        }
    }
    Err(format!("no interface holds {local}, the address used to reach {target}"))
}

impl DnsCore {
    /// An address or link event on an interface the server listens on.
    fn concerns(&self, event: &Value) -> bool {
        let topic = js::text(g(event, "topic"));
        if topic != "net.addr" && topic != "net.link" {
            return false;
        }
        let payload = g(event, "payload");
        // Events were lost (a netlink overrun): any listen interface may
        // have changed.
        if js::text(g(payload, "operation")) == "resync" {
            return !self.interfaces.is_empty();
        }
        let interface = js::text(js::or(g(payload, "interface"), g(payload, "name")));
        self.interfaces.contains(&interface)
    }

    /// The status while the server does not run. `interfaces` and `port`
    /// are the configured ones: lan_core reads them to tell which LANs this
    /// plugin is meant to serve.
    fn disabled_status(&self, settings: &Settings) -> Value {
        json!({
            "state": "disabled", "listeners": [], "upstreams": [], "strategy": "", "groups": [], "rules": 0, "hosts": 0, "problems": [],
            "restarts": self.restarts, "interfaces": settings.listen_interfaces, "port": settings.port,
        })
    }

    /// Brings the service in line with the records: started and configured
    /// when enabled, stopped when not. A configuration that cannot be used
    /// is an error, and the service keeps running on the one it has.
    fn apply(&mut self, host: &Host) -> Result<()> {
        let settings = Settings::from_record(&host.resources_data("settings", RECORD_KEY)?)?;
        if !settings.enabled {
            self.service = None;
            self.interfaces.clear();
            self.lists.clear();
            self.forced.clear();
            self.tried.clear();
            self.job = None;
            for timer in [ADDRESS_TIMER, RETRY_TIMER, RESTART_TIMER, LISTS_TIMER, lists::STEP_TIMER] {
                host.timer_clear(timer)?;
            }
            return set_record_if_changed(host, "status", RECORD_KEY, &self.disabled_status(&settings), true);
        }
        let groups = groups_from_records(&host.resources_list("upstreams")?)?;
        let records = rules_from_records(&host.resources_list("rules")?)?;
        let (hosts, mut problems) = hosts_from_records(&host.resources_list("hosts")?);
        let mut listen = Vec::new();
        for interface in &settings.listen_interfaces {
            match host.call("net.link.get", json!([interface])) {
                Ok(link) if js::is_object(&link) => {
                    let addresses = listen_addresses(interface, &link, settings.port);
                    if addresses.is_empty() {
                        problems.push(format!("{interface}: the interface has no address yet"));
                    }
                    listen.extend(addresses);
                }
                _ => problems.push(format!("{interface}: no such interface")),
            }
        }
        let servers = groups.iter().flat_map(|group| group.upstream.servers.iter());
        if let Some(own) = servers
            .clone()
            .find(|server| listen.iter().any(|entry| config::canonical_ip(entry.address.ip()) == config::canonical_ip(server.ip()) && entry.address.port() == server.port()))
        {
            bail!("upstream server {own} is this server's own address");
        }
        if settings.listen_interfaces.is_empty() {
            problems.push("no listen interface is set".to_string());
        }
        if groups[0].upstream.servers.is_empty() {
            problems.push("no upstream server is set: only local names are answered".to_string());
        }
        for group in groups.iter().filter(|group| !group.upstream.interface.is_empty()) {
            let interface = &group.upstream.interface;
            if !host.call("net.link.get", json!([interface])).is_ok_and(|link| js::is_object(&link)) {
                problems.push(format!("upstream group {}: no such interface {interface}, so its queries fail", group.key));
            }
        }
        self.sync_lists(host, &records, &mut problems)?;
        let rules = compile_rules(&records, &groups, &self.lists, &mut problems);
        let hosts_count = hosts.len();
        let rule_sets = rules.sets.len();
        let config = Config {
            listen,
            cache_entries: settings.cache_entries,
            ttl: settings.ttl,
            local_ttl: settings.local_ttl,
            groups: groups.clone(),
            hosts,
            rules: Arc::new(rules),
            block_response: settings.block_response,
            ..Config::default()
        };
        if self.service.as_ref().is_some_and(|service| !service.is_running()) {
            self.service = None;
        }
        if self.service.is_none() {
            self.exits.maps = None;
        }
        let service = match &self.service {
            Some(service) => service,
            None => self.service.insert(server::start(host)?),
        };
        let listeners = service.request(CONTROL_TIMEOUT, |reply| Control::Configure(Box::new(config), reply))?;
        self.interfaces = settings.listen_interfaces.clone();
        self.through_exit = groups.iter().any(|group| group.upstream.through_exit);
        self.sync_exits(host);

        let unbound = listeners.iter().any(|listener| !listener.listening());
        if unbound {
            // An address still being checked for duplicates cannot be
            // bound, and nothing says when it can.
            host.timer_set_timeout(RETRY_TIMER, self.retry_ms, &json!({}))?;
            self.retry_ms = (self.retry_ms * 2).min(RETRY_LAST_MS);
        } else {
            host.timer_clear(RETRY_TIMER)?;
            self.retry_ms = RETRY_FIRST_MS;
        }
        let state = if unbound || !problems.is_empty() { "degraded" } else { "running" };
        let default = &groups[0].upstream;
        let status = json!({
            "state": state,
            "listeners": listeners.iter().map(listener_json).collect::<Vec<_>>(),
            "upstreams": default.servers.iter().map(|server| server.to_string()).collect::<Vec<_>>(),
            "strategy": default.strategy.as_str(),
            "groups": groups.iter().map(group_json).collect::<Vec<_>>(),
            "rules": rule_sets,
            "block_response": settings.block_response.as_str(),
            "hosts": hosts_count,
            "problems": problems,
            "restarts": self.restarts,
            "interfaces": settings.listen_interfaces,
            "port": settings.port,
        });
        set_record_if_changed(host, "status", RECORD_KEY, &status, true)?;
        if self.job.is_none() {
            let states = list_states(host)?;
            self.arm_lists_timer(host, &subscriptions(&records, &states))?;
        }
        Ok(())
    }

    /// Gives the service vpn_core's maps while a group wants them. Names are
    /// resolved all the same without.
    fn sync_exits(&mut self, host: &Host) {
        let Some(service) = self.service.as_ref().filter(|service| service.is_running()) else {
            return;
        };
        let open = |map: &str| host.ebpf_map_open_shared(EXITS_OWNER, EXITS_OBJECT, map);
        let (mut state, mut error, mut tables) = ("off", String::new(), None);
        if self.through_exit {
            let info = host.call("plugin.host", json!([])).unwrap_or(Value::Null);
            if !js::array(g(&info, "available_features")).iter().any(|feature| feature.as_str() == Some(EXITS_FEATURE)) {
                state = "unsupported";
            } else {
                match open(EXITS_MAPS[0]).and_then(|v4| Ok((v4, open(EXITS_MAPS[1])?))) {
                    Ok(maps) => (state, tables) = ("active", Some(maps)),
                    Err(err) => (state, error) = ("waiting", err.to_string()),
                }
            }
        }
        let mut maps = tables.as_ref().map(|(v4, v6)| (v4.id, v6.id));
        if maps != self.exits.maps {
            let opened = tables.map(|(v4, v6)| Exits::open(v4, v6, host.monotonic_ns())).transpose();
            let sent = match opened {
                Ok(exits) => service.request(CONTROL_TIMEOUT, |reply| Control::Exits(exits.map(Box::new), reply)).map_err(|err| err.to_string()),
                Err(err) => Err(err.to_string()),
            };
            if let Err(err) = sent {
                host.warn(&format!("the exit addresses cannot be kept: {err}"));
                (state, error, maps) = ("failed", err, None);
            }
        }
        self.exits = ExitState { state, error, maps };
    }

    /// Brings the stored lists in line with the rule sets: the state and
    /// blob of a rule set that no longer subscribes go, a changed address
    /// starts over, and a table stored since it was last read is read.
    fn sync_lists(&mut self, host: &Host, records: &[RuleRecord], problems: &mut Vec<String>) -> Result<()> {
        let states = list_states(host)?;
        for key in states.keys() {
            if !records.iter().any(|record| record.key == *key && !record.url.is_empty()) {
                host.resources_delete("list_state", key)?;
                host.call("blob.delete", json!([{"key": lists::blob_key(key)}]))?;
            }
        }
        self.lists.retain(|key, loaded| records.iter().any(|record| record.key == *key && record.enabled && record.url_hash() == loaded.url_hash));
        for record in records.iter().filter(|record| !record.url.is_empty()) {
            let hash = record.url_hash();
            let state = states.get(&record.key);
            if state.is_none_or(|state| js::text(g(state, "url_hash")) != hash) {
                if state.is_some() {
                    host.call("blob.delete", json!([{"key": lists::blob_key(&record.key)}]))?;
                }
                set_record_if_changed(host, "list_state", &record.key, &fresh_state(&hash), true)?;
                self.lists.remove(&record.key);
                continue;
            }
            let revision = state.map(|state| number(state, "revision")).unwrap_or(0);
            let current = self.lists.get(&record.key).is_some_and(|loaded| loaded.revision == revision);
            if revision == 0 || !record.enabled || current {
                continue;
            }
            match lists::read_blob(host, &lists::blob_key(&record.key)) {
                Ok(table) => {
                    self.lists.insert(record.key.clone(), LoadedList { url_hash: hash, revision, table: Arc::new(table) });
                }
                Err(err) => {
                    self.lists.remove(&record.key);
                    problems.push(format!("rule set {}: the stored list could not be read ({err}); it is fetched again", record.key));
                    if !self.forced.contains(&record.key) {
                        self.forced.push(record.key.clone());
                    }
                }
            }
        }
        Ok(())
    }

    /// When a list is next checked. One that never succeeded is checked at
    /// once the first time after start; after a failure its retry time
    /// holds; otherwise its interval after the last check.
    fn due_ms(&self, subscription: &Subscription, now: u64) -> u64 {
        let state = &subscription.state;
        if self.forced.contains(&subscription.key) {
            return now;
        }
        if number(state, "revision") == 0 && !self.tried.contains(&subscription.key) {
            return now;
        }
        if number(state, "failures") > 0 {
            return number(state, "next_at");
        }
        match number(state, "checked_at") {
            0 => now,
            checked => checked.saturating_add(subscription.interval_hours.saturating_mul(3_600_000)),
        }
    }

    /// Arms the timer for the next list check, or clears it without one.
    fn arm_lists_timer(&mut self, host: &Host, subscriptions: &[Subscription]) -> Result<()> {
        let now = now_ms();
        match subscriptions.iter().map(|subscription| self.due_ms(subscription, now)).min() {
            Some(due) => host.timer_set_timeout(LISTS_TIMER, due.saturating_sub(now).clamp(lists::TIMER_MIN_MS, TIMER_MAX_MS), &json!({})),
            None => host.timer_clear(LISTS_TIMER),
        }
    }

    /// The list timer: a download that stopped reporting is given up;
    /// otherwise the list due first is fetched.
    fn lists_due(&mut self, host: &Host) -> Result<()> {
        let now = now_ms();
        if let Some(job) = &self.job {
            let quiet = now.saturating_sub(job.progress_ms);
            if quiet < LIST_WATCHDOG_MS {
                return host.timer_set_timeout(LISTS_TIMER, (LIST_WATCHDOG_MS - quiet).max(lists::TIMER_MIN_MS), &json!({}));
            }
            let (key, url_hash) = (job.key.clone(), job.url_hash.clone());
            self.job = None;
            return self.list_finished(host, &key, &url_hash, Finished::Failed("the download stopped answering".to_string()));
        }
        let settings = Settings::from_record(&host.resources_data("settings", RECORD_KEY)?)?;
        if !settings.enabled {
            return Ok(());
        }
        let records = rules_from_records(&host.resources_list("rules")?)?;
        let states = list_states(host)?;
        let subscriptions = subscriptions(&records, &states);
        self.forced.retain(|key| subscriptions.iter().any(|subscription| subscription.key == *key));
        let next = match self.forced.first() {
            Some(key) => subscriptions.iter().find(|subscription| subscription.key == *key),
            None => subscriptions
                .iter()
                .map(|subscription| (self.due_ms(subscription, now), subscription))
                .filter(|(due, _)| *due <= now)
                .min_by_key(|(due, _)| *due)
                .map(|(_, subscription)| subscription),
        };
        match next {
            Some(subscription) => self.start_list(host, subscription),
            None => self.arm_lists_timer(host, &subscriptions),
        }
    }

    /// Hands the download of one list to the `lists` instance.
    fn start_list(&mut self, host: &Host, subscription: &Subscription) -> Result<()> {
        let groups = groups_from_records(&host.resources_list("upstreams")?)?;
        let interface = match subscription.interface.as_str() {
            "" => pick_interface(host, &groups),
            name => Ok(name.to_string()),
        };
        let interface = match interface {
            Ok(interface) => interface,
            Err(err) => return self.list_finished(host, &subscription.key, &subscription.url_hash, Finished::Failed(err)),
        };
        // Ask "has it changed?" only when the table it would keep is here.
        let revision = number(&subscription.state, "revision");
        let have = revision > 0 && number(&subscription.state, "reader") == lists::READER && self.lists.get(&subscription.key).is_some_and(|loaded| loaded.revision == revision);
        let known = |name: &str| if have { js::text(g(&subscription.state, name)) } else { String::new() };
        self.jobs_started += 1;
        let id = format!("{}-{}", now_ms(), self.jobs_started);
        let payload = json!({
            "job": id, "start": true, "key": subscription.key, "url": subscription.url, "category": subscription.category, "interface": interface,
            "resolver": groups[0].upstream.servers.first().map(|server| server.to_string()).unwrap_or_default(),
            "etag": known("etag"), "last_modified": known("last_modified"),
        });
        if let Err(err) = host.call("worker.dispatch", json!([lists::WORKER, lists::STEP_HANDLER, payload])) {
            return self.list_finished(host, &subscription.key, &subscription.url_hash, Finished::Failed(format!("the download could not be started: {err}")));
        }
        self.job = Some(Job { id, key: subscription.key.clone(), url_hash: subscription.url_hash.clone(), progress_ms: now_ms() });
        host.timer_set_timeout(LISTS_TIMER, LIST_WATCHDOG_MS, &json!({}))
    }

    /// A step of the download reported back: the next one is dispatched,
    /// or the result is taken in.
    fn list_step(&mut self, host: &Host, report: &Value) -> Result<()> {
        let Some(job) = self.job.as_mut().filter(|job| job.id == js::text(g(report, "job"))) else {
            return Ok(());
        };
        let (id, key, url_hash) = (job.id.clone(), job.key.clone(), job.url_hash.clone());
        if !js::is_true(g(report, "done")) {
            job.progress_ms = now_ms();
            if let Err(err) = host.call("worker.dispatch", json!([lists::WORKER, lists::STEP_HANDLER, {"job": id}])) {
                self.job = None;
                return self.list_finished(host, &key, &url_hash, Finished::Failed(format!("the download could not go on: {err}")));
            }
            return host.timer_set_timeout(LISTS_TIMER, LIST_WATCHDOG_MS, &json!({}));
        }
        self.job = None;
        self.list_finished(host, &key, &url_hash, Finished::from_json(g(report, "result")))
    }

    /// Records how a check ended in `list_state`, then applies: a new table
    /// is read into the service and the next check is timed.
    fn list_finished(&mut self, host: &Host, key: &str, url_hash: &str, finished: Finished) -> Result<()> {
        self.tried.insert(key.to_string());
        self.forced.retain(|forced| forced != key);
        let mut state = host.resources_data("list_state", key)?;
        // The address changed while the list was fetched: that one is
        // fetched anew.
        if js::text(g(&state, "url_hash")) == url_hash {
            let now = now_ms();
            let interval_hours = rules_from_records(&host.resources_list("rules")?)
                .ok()
                .and_then(|records| records.into_iter().find(|record| record.key == key))
                .map_or(24, |record| record.interval_hours);
            let next_ok = now.saturating_add(interval_hours.saturating_mul(3_600_000));
            state["checked_at"] = json!(now);
            match finished {
                Finished::Unchanged => {
                    state["state"] = json!("ok");
                    state["failures"] = json!(0);
                    state["error"] = json!("");
                    state["next_at"] = json!(next_ok);
                }
                Finished::Fetched { format, entries, exceptions, skipped, bytes, etag, last_modified } => {
                    state["state"] = json!("ok");
                    state["format"] = json!(format);
                    state["reader"] = json!(lists::READER);
                    state["entries"] = json!(entries);
                    state["exceptions"] = json!(exceptions);
                    state["skipped"] = json!(skipped);
                    state["bytes"] = json!(bytes);
                    state["fetched_at"] = json!(now);
                    state["etag"] = json!(etag);
                    state["last_modified"] = json!(last_modified);
                    state["revision"] = json!(number(&state, "revision") + 1);
                    state["failures"] = json!(0);
                    state["error"] = json!("");
                    state["next_at"] = json!(next_ok);
                }
                Finished::Failed(error) => {
                    let failures = number(&state, "failures") + 1;
                    state["state"] = json!("error");
                    state["failures"] = json!(failures);
                    state["error"] = json!(error);
                    state["next_at"] = json!(now.saturating_add(lists::retry_delay_ms(failures)));
                }
            }
            set_record_if_changed(host, "list_state", key, &state, true)?;
        } else if matches!(finished, Finished::Fetched { .. }) && js::text(g(&state, "url_hash")).is_empty() {
            // The rule set was deleted or its subscription removed while the worker wrote the blob.
            let _ = host.call("blob.delete", json!([{"key": lists::blob_key(key)}]));
        }
        self.apply(host)?;
        // The table this one replaced has been dropped by the service.
        lists::release_freed_memory();
        Ok(())
    }

    fn refresh_lists(&mut self, host: &Host, payload: &Value) -> Result<()> {
        let settings = Settings::from_record(&host.resources_data("settings", RECORD_KEY)?)?;
        if !settings.enabled {
            bail!("the DNS service is not enabled");
        }
        let records = rules_from_records(&host.resources_list("rules")?)?;
        let wanted = js::text(g(payload, "key"));
        let keys: Vec<String> =
            records.iter().filter(|record| record.enabled && !record.url.is_empty() && (wanted.is_empty() || record.key == wanted)).map(|record| record.key.clone()).collect();
        if !wanted.is_empty() && keys.is_empty() {
            if records.iter().any(|record| record.key == wanted && !record.enabled && !record.url.is_empty()) {
                bail!("rule set {wanted} is disabled");
            }
            bail!("rule set {wanted} has no subscription");
        }
        for key in keys {
            if !self.forced.contains(&key) && self.job.as_ref().is_none_or(|job| job.key != key) {
                self.forced.push(key);
            }
        }
        if self.job.is_none() {
            host.timer_set_timeout(LISTS_TIMER, lists::TIMER_MIN_MS, &json!({}))?;
        }
        Ok(())
    }

    /// The service thread panicked or returned: start it again shortly,
    /// and slowly once that keeps happening.
    fn service_ended(&mut self, host: &Host, payload: &Value) -> Result<Outcome> {
        if js::text(g(payload, "service")) != "dns" || self.service.as_ref().is_none_or(|service| service.is_running()) {
            return Ok(Outcome::Done);
        }
        self.service = None;
        self.restarts += 1;
        host.warn(&format!("dns service {}: {}; restart {}", js::text(g(payload, "event")), js::text(g(payload, "message")), self.restarts));
        let delay = if self.restarts <= 3 { RESTART_DELAY_MS } else { RESTART_SLOW_MS };
        host.timer_set_timeout(RESTART_TIMER, delay, &json!({}))?;
        Ok(Outcome::Done)
    }

    fn status(&self, host: &Host) -> Result<Outcome> {
        let stats = match &self.service {
            Some(service) if service.is_running() => service.request(CONTROL_TIMEOUT, Control::Stats)?,
            _ => Value::Null,
        };
        // The subscriptions' states ride along, so the page needs no
        // access to `list_state` of its own.
        let lists: veer_plugin::Map<String, Value> = list_states(host)?.into_iter().collect();
        let exits = json!({"state": self.exits.state, "error": self.exits.error});
        Ok(Outcome::Value(json!({"status": host.resources_data("status", RECORD_KEY)?, "stats": stats, "lists": lists, "exits": exits})))
    }

    fn lookup(&self, payload: &Value) -> Result<Outcome> {
        let name = js::text(g(payload, "name"));
        let Some(wire_name) = wire::name_from_text(&name).filter(|wire_name| wire_name.len() > 1) else {
            bail!("{name:?} is not a host name");
        };
        let raw_type = js::text(g(payload, "type"));
        let type_text = if raw_type.trim().is_empty() { "A" } else { raw_type.trim() };
        let Some(qtype) = wire::type_from_text(type_text) else {
            bail!("{type_text:?} is not a record type");
        };
        let Some(service) = self.service.as_ref().filter(|service| service.is_running()) else {
            bail!("the DNS service is not running");
        };
        let mut question = wire_name;
        question.extend_from_slice(&qtype.to_be_bytes());
        question.extend_from_slice(&wire::CLASS_IN.to_be_bytes());
        let found = service.request(LOOKUP_TIMEOUT, |reply| Control::Lookup(question, reply))?;
        let rcode = wire::parse_response(&found.message).map(|response| wire::rcode_text(response.rcode())).unwrap_or_default();
        let answers: Vec<Value> = wire::answer_records(&found.message)
            .iter()
            .map(|record| json!({"type": wire::type_text(record.rtype), "ttl": record.ttl, "data": record.data}))
            .collect();
        Ok(Outcome::Value(json!({
            "name": name,
            "type": wire::type_text(qtype),
            "source": found.source.as_str(),
            "server": found.server.map(|server| server.to_string()),
            "rule": found.rule,
            "upstream": found.group,
            "rcode": rcode,
            "answers": answers,
            "elapsed_ms": found.elapsed.as_micros() as f64 / 1000.0,
        })))
    }
}

#[cfg(test)]
mod tests;
