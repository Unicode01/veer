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
mod clients;
mod config;
mod doh;
mod exits;
mod follow;
mod formats;
mod hosts;
mod lists;
mod querylog;
mod rules;
mod secure;
mod server;
mod tunnel;
mod wire;

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::Arc;
use std::time::Duration;

use veer_plugin::js::{self, get as g};
use veer_plugin::netconf::{arm_once, events, set_record_if_changed};
use veer_plugin::service::ServiceThread;
use veer_plugin::{bail, export_plugin, json, Error, Host, Message, MsgKind, Outcome, Plugin, Result, Value};

use config::{groups_from_records, hosts_from_records, listen_addresses, rules_from_records, Config, Group, Listen, Proxy, RuleRecord, Settings, Upstream, PUBLIC_SERVERS};
use exits::Exits;
use follow::Followed;
use formats::Reader;
use lists::{hex_decode, Finished};
use querylog::Wanted;
use rules::{Action, ListTable, RuleSet, Rules, Table};
use server::{Control, ListenStatus, LookupExit, Source};

const RECORD_KEY: &str = "default";
/// Addresses changed on a listen interface: bring the listeners in step.
const ADDRESS_TIMER: &str = "dns_core_addresses";
/// An address could not be bound: try again.
const RETRY_TIMER: &str = "dns_core_retry";
/// The service thread ended on its own: start it again.
const RESTART_TIMER: &str = "dns_core_restart";
/// The next list check is due; while a download runs, its watchdog.
const LISTS_TIMER: &str = "dns_core_lists";
/// A file some rule set reads is being replaced: see whether it has been.
const FILES_TIMER: &str = "dns_core_files";
const ALL_TIMERS: [&str; 6] = [ADDRESS_TIMER, RETRY_TIMER, RESTART_TIMER, LISTS_TIMER, FILES_TIMER, lists::STEP_TIMER];
const ADDRESS_DELAY_MS: u64 = 250;
const RETRY_FIRST_MS: u64 = 2_000;
const RETRY_LAST_MS: u64 = 60_000;
const RESTART_DELAY_MS: u64 = 1_000;
const RESTART_SLOW_MS: u64 = 30_000;
/// A download whose step has not reported back in this long is given up.
const LIST_WATCHDOG_MS: u64 = 60_000;
/// An accepted upload is in place moments later; it is looked for this often.
const FILE_DELAY_MS: u64 = 300;
const FILE_LOOKS: u32 = 100;
/// The start of an uploaded file that `file_verify` looks at.
const FILE_HEAD: u64 = 512;
/// The host's longest timer.
const TIMER_MAX_MS: u64 = 86_400_000;
/// vpn_core's maps for the addresses of groups marked `through_exit`
/// (exits.rs), and what it publishes when they are there, gone or others.
const EXITS_FEATURE: &str = "ebpf.map_share.v1";
const EXITS_OWNER: &str = "vpn_core";
const EXITS_OBJECT: &str = "vpn_steer";
const EXITS_MAPS: [&str; 2] = ["steer_proxy_v4", "steer_proxy_v6"];
/// The records of vpn_core's applied exits: key, interface and remark.
const EXIT_PLANS: &str = "egress_target_plans";
/// Asked for the names of lists fetched through a VPN exit: the servers of
/// the LAN may not be reachable there, or answer for the country they are in.
const EXIT_RESOLVERS: [&str; 2] = ["1.1.1.1:53", "8.8.8.8:53"];
/// The host takes a proxy in `net.http.request`.
const PROXY_FEATURE: &str = "control.http_proxy.v1";
/// The most servers one request may name.
const MAX_RESOLVERS: usize = 4;
/// The most interfaces the page is offered.
const MAX_CHOICES: usize = 128;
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
    /// Whether it asks if the stored list has changed.
    conditional: bool,
    /// When its last step reported back.
    progress_ms: u64,
    /// What was read by then, and of how much (0: not known).
    bytes: u64,
    total: u64,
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
    /// Whether the settings in force ask to follow the VPN exits of clients.
    follow: bool,
    /// What vpn_core said last of them, as [`follow::said`] gives it.
    said: Option<Value>,
    /// The interfaces of the settings in force, for sorting out events, and
    /// those vpn_core steers at besides.
    interfaces: Vec<String>,
    elsewhere: Vec<String>,
    /// The listen interfaces of the settings as saved. They count for events
    /// also while the settings cannot be used: an address may be the reason.
    watched: Vec<String>,
    /// The interfaces of upstream groups, and whether each was there: the
    /// queries follow on their own, the status does not.
    group_interfaces: BTreeMap<String, bool>,
    /// Of the settings in force, for following on when newer ones cannot be
    /// used: the addresses listened on, the number of upstream groups, and
    /// whether the default one is marked `through_exit`.
    listen: Vec<Listen>,
    groups: usize,
    default_through_exit: bool,
    /// Whether the last failure to apply the records was their own fault.
    unusable: bool,
    retry_ms: u64,
    restarts: u64,
    /// The stored lists the service runs on, by rule set key.
    lists: BTreeMap<String, LoadedList>,
    job: Option<Job>,
    jobs_started: u64,
    /// Rule sets whose lists `refresh_lists` asked for.
    forced: Vec<String>,
    /// Lists checked since this instance started, with the
    /// [`Subscription::attempt`]: one that never succeeded is checked once
    /// at start, then on its retry schedule.
    tried: HashMap<String, u64>,
    /// Whether this instance has looked at the stored states of the lists.
    looked: bool,
    /// Lists that are due and wait for the one under way.
    waiting: Vec<String>,
    /// Uploads accepted for files in use: name, and SHA-256 to wait for.
    uploads: BTreeMap<String, String>,
    upload_looks: u32,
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
            follow: false,
            said: None,
            interfaces: Vec::new(),
            watched: Vec::new(),
            group_interfaces: BTreeMap::new(),
            elsewhere: Vec::new(),
            listen: Vec::new(),
            groups: 0,
            default_through_exit: false,
            unusable: false,
            retry_ms: RETRY_FIRST_MS,
            restarts: 0,
            lists: BTreeMap::new(),
            job: None,
            jobs_started: 0,
            forced: Vec::new(),
            tried: HashMap::new(),
            looked: false,
            waiting: Vec::new(),
            uploads: BTreeMap::new(),
            upload_looks: 0,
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
                for timer in ALL_TIMERS {
                    host.timer_clear(timer)?;
                }
                self.service = None;
                self.forget_settings();
                self.lists.clear();
                self.job = None;
                self.forced.clear();
                self.waiting.clear();
                self.uploads.clear();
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
                    FILES_TIMER => {
                        self.look_for_uploads(host)?;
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
            "onAssignments" => {
                // This plugin's own records are told of here, too.
                let theirs = |event: &Value| {
                    let payload = g(event, "payload");
                    js::text(g(payload, "plugin_id")) == follow::OWNER && js::text(g(payload, "resource_id")) == follow::RESOURCE
                };
                if self.follow && events(ctx).iter().any(theirs) {
                    self.apply(host)?;
                }
                Ok(Outcome::Done)
            }
            "onAction" => {
                let payload = js::or(g(ctx, "payload"), &json!({})).clone();
                let id = js::text(g(g(ctx, "action"), "id"));
                if msg.request_read_only() && matches!(id.as_str(), "flush_cache" | "refresh_lists" | "clear_query_log") {
                    bail!("read-only mode is on; run `veer readonly off` on the host before calling {id}");
                }
                match id.as_str() {
                    "status" => self.status(host),
                    "lookup" => self.lookup(host, &payload),
                    "interfaces" => interfaces(host),
                    "file_verify" => self.file_verify(host, &payload),
                    "flush_cache" => {
                        if let Some(service) = &self.service {
                            service.request(CONTROL_TIMEOUT, Control::Flush)?;
                        }
                        Ok(Outcome::Done)
                    }
                    "query_log" => self.query_log(&payload),
                    "clear_query_log" => {
                        if let Some(service) = &self.service {
                            service.request(CONTROL_TIMEOUT, Control::ClearLog)?;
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
        "bootstrap": group.upstream.bootstrap.iter().map(SocketAddr::to_string).collect::<Vec<_>>(),
        "proxy": group.upstream.proxy.as_ref().map(|proxy| proxy.url.clone()),
    })
}

/// The list of an enabled rule set, with its `list_state`.
struct Subscription {
    key: String,
    url: String,
    category: String,
    url_hash: String,
    interval_hours: u64,
    interface: String,
    proxy: Option<Proxy>,
    state: Value,
    /// The uploaded file it is read from instead of `url`, and its SHA-256
    /// now (empty: there is no such file).
    file: Option<(String, String)>,
}

impl Subscription {
    /// What a check depends on besides the address: after a failure, one
    /// that would go differently does not wait for the retry.
    fn attempt(&self) -> u64 {
        let how = match &self.file {
            Some((_, sha256)) => format!("{}\n{sha256}", self.url_hash),
            None => {
                let proxy = self.proxy.as_ref().map(|proxy| (&proxy.url, &proxy.username, &proxy.password));
                format!("{}\n{proxy:?}", self.interface)
            }
        };
        lists::fnv64(how.as_bytes())
    }

    /// The stored table is what reading the file now would give.
    fn file_is_stored(&self, sha256: &str) -> bool {
        number(&self.state, "revision") > 0 && js::text(g(&self.state, "etag")) == sha256 && number(&self.state, "reader") == lists::READER
    }
}

/// The SHA-256 of every uploaded list, by name; not asked for while no rule
/// set reads one.
fn uploaded_files(host: &Host, records: &[RuleRecord]) -> BTreeMap<String, String> {
    if !records.iter().any(|record| record.enabled && !record.file.is_empty()) {
        return BTreeMap::new();
    }
    match host.call("files.list", json!([{"area": lists::AREA}])) {
        Ok(files) => js::array(&files).iter().map(|file| (js::text(g(file, "name")), js::text(g(file, "sha256")))).collect(),
        Err(err) => {
            host.warn(&format!("the uploaded lists could not be listed: {err}"));
            BTreeMap::new()
        }
    }
}

fn number(value: &Value, name: &str) -> u64 {
    g(value, name).as_u64().unwrap_or(0)
}

fn list_states(host: &Host) -> Result<BTreeMap<String, Value>> {
    Ok(host.resources_list("list_state")?.iter().filter(|record| !record.is_null()).map(|record| (js::text(g(record, "key")), g(record, "data").clone())).collect())
}

fn subscriptions(records: &[RuleRecord], states: &BTreeMap<String, Value>, files: &BTreeMap<String, String>) -> Vec<Subscription> {
    records
        .iter()
        .filter(|record| record.enabled && record.has_list())
        .map(|record| Subscription {
            key: record.key.clone(),
            url: record.url.clone(),
            category: record.category.clone(),
            url_hash: record.url_hash(),
            interval_hours: record.interval_hours,
            interface: record.interface.clone(),
            proxy: record.proxy.clone(),
            state: states.get(&record.key).cloned().unwrap_or(Value::Null),
            file: (!record.file.is_empty()).then(|| (record.file.clone(), files.get(&record.file).cloned().unwrap_or_default())),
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

/// Marks in a list's state, each with the [`Subscription::attempt`]: the list
/// is being read just now; the last time it was read ended the worker.
const READING: &str = "reading";
const STOPPED: &str = "stopped";

/// Takes such a mark off a list's state.
fn take_mark(state: &mut Value, mark: &str) -> Option<Value> {
    state.as_object_mut()?.remove(mark)
}

/// Puts a failed check into a list's state. An uploaded file is not checked
/// again on its own.
fn note_failure(state: &mut Value, error: &str, file: bool) {
    let (now, failures) = (now_ms(), number(state, "failures") + 1);
    state["state"] = json!("error");
    state["checked_at"] = json!(now);
    state["failures"] = json!(failures);
    state["error"] = json!(lists::cut_error(error));
    state["next_at"] = json!(if file { 0 } else { now.saturating_add(lists::retry_delay_ms(failures)) });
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
        let list = record
            .has_list()
            .then(|| lists.get(&record.key).filter(|loaded| loaded.url_hash == record.url_hash()).map(|loaded| loaded.table.clone()))
            .flatten();
        sets.push(RuleSet {
            key: record.key.clone(),
            action: record.action,
            group,
            inline: Table::from_unsorted(record.domains.clone()),
            list,
            clients: record.clients.clone(),
            any: record.clients.is_some() && record.domains.is_empty() && !record.has_list(),
        });
    }
    Rules::new(sets)
}

/// The interface that leads to `target`: the one holding the local address
/// the kernel picks for it, or `lo` when `target` is this host itself. The
/// probe is a UDP connect, which sends nothing.
fn interface_to(host: &Host, target: SocketAddr) -> std::result::Result<String, String> {
    let unspecified: IpAddr = if target.is_ipv4() { Ipv4Addr::UNSPECIFIED.into() } else { Ipv6Addr::UNSPECIFIED.into() };
    let local = UdpSocket::bind((unspecified, 0))
        .and_then(|socket| {
            socket.connect(target)?;
            socket.local_addr()
        })
        .map_err(|err| format!("no route to {target} to pick a download interface: {err}"))?
        .ip();
    if local == target.ip() || target.ip().is_loopback() {
        return Ok("lo".to_string());
    }
    let links = host.call("net.link.list", json!([])).map_err(|err| err.to_string())?;
    for link in js::array(&links) {
        let holds = js::array(g(&link, "addresses")).iter().any(|address| js::text(address).split('/').next().and_then(|ip| ip.parse::<IpAddr>().ok()) == Some(local));
        if holds {
            return Ok(js::text(g(&link, "name")));
        }
    }
    Err(format!("no interface holds {local}, the address used to reach {target}"))
}

/// The interface a list is fetched over: what its rule set names, else the
/// default group's, else the one that leads to the default group's first
/// server (1.1.1.1 without one). A proxy with an address is reached over the
/// interface that leads to it, and one on this host always over `lo`.
fn pick_interface(host: &Host, subscription: &Subscription, groups: &[Group]) -> std::result::Result<String, String> {
    let named = &subscription.interface;
    if let Some(proxy) = subscription.proxy.as_ref().and_then(Proxy::address) {
        let found = interface_to(host, proxy);
        return if named.is_empty() || found.as_deref() == Ok("lo") { found } else { Ok(named.clone()) };
    }
    let default = &groups[0].upstream;
    if !named.is_empty() {
        return Ok(named.clone());
    }
    if !default.interface.is_empty() {
        return Ok(default.interface.clone());
    }
    let server = default.servers.iter().find_map(config::Server::address);
    interface_to(host, server.unwrap_or(PUBLIC_SERVERS[0]))
}

/// The DNS servers asked over `interface`: those of the groups bound to it,
/// then public ones when it is a VPN exit, then the default group's. They
/// are asked by the host, which speaks plain DNS only: for a group with
/// servers over TLS alone, its bootstrap servers.
fn list_resolvers(groups: &[Group], interface: &str, exit: bool) -> Vec<String> {
    let plain = |upstream: &Upstream| match upstream.plain_servers() {
        none if none.is_empty() => upstream.bootstrap.clone(),
        servers => servers,
    };
    let bound = groups.iter().filter(|group| group.upstream.interface == interface).flat_map(|group| plain(&group.upstream)).map(|server| server.to_string());
    let public = EXIT_RESOLVERS.iter().filter(|_| exit).map(|server| server.to_string());
    let default = match plain(&groups[0].upstream) {
        none if none.is_empty() && !groups[0].upstream.servers.is_empty() => PUBLIC_SERVERS.to_vec(),
        servers => servers,
    };
    let default = default.iter().map(SocketAddr::to_string);
    let mut servers: Vec<String> = Vec::new();
    for server in bound.chain(public).chain(default) {
        if servers.len() < MAX_RESOLVERS && !servers.contains(&server) {
            servers.push(server);
        }
    }
    servers
}

/// vpn_core's applied exits: the interface of each, and its name. None
/// without vpn_core.
fn vpn_exits(host: &Host) -> BTreeMap<String, String> {
    let plans = host.call("plugins.resources.list", json!([EXITS_OWNER, EXIT_PLANS])).unwrap_or(Value::Null);
    js::array(&plans)
        .iter()
        .filter(|plan| !js::is_false(g(plan, "enabled")))
        .map(|plan| (js::text(g(g(plan, "data"), "out_interface")), js::text(g(plan, "key"))))
        .filter(|(interface, _)| !interface.is_empty())
        .collect()
}

/// The interfaces the page offers for upstream groups and downloads: those
/// with an address, VPN exits last. Any other name may still be typed.
fn interfaces(host: &Host) -> Result<Outcome> {
    let exits = vpn_exits(host);
    let mut choices: Vec<Value> = Vec::new();
    for link in js::array(&host.call("net.link.list", json!([]))?) {
        let name = js::text(g(&link, "name"));
        let mut addresses: Vec<String> = js::array(g(&link, "addresses")).iter().map(|address| js::text(address).split('/').next().unwrap_or("").to_string()).collect();
        addresses.retain(|address| !address.is_empty() && !address.to_ascii_lowercase().starts_with("fe80:"));
        if name != "lo" && !addresses.is_empty() {
            choices.push(json!({"name": name, "up": js::is_true(g(&link, "up")), "addresses": addresses, "exit": exits.get(&name)}));
        }
    }
    choices.sort_by_key(|choice| (!g(choice, "exit").is_null(), !js::is_true(g(choice, "up")), js::text(g(choice, "name"))));
    choices.truncate(MAX_CHOICES);
    Ok(Outcome::Value(json!({"interfaces": choices})))
}

fn host_has(host: &Host, wanted: &str) -> bool {
    let info = host.call("plugin.host", json!([])).unwrap_or(Value::Null);
    js::array(g(&info, "available_features")).iter().any(|feature| feature.as_str() == Some(wanted))
}

impl DnsCore {
    /// An address or link event on an interface the server listens on, or one
    /// that takes away or brings back the interface of an upstream group.
    fn concerns(&self, event: &Value) -> bool {
        let topic = js::text(g(event, "topic"));
        if topic != "net.addr" && topic != "net.link" {
            return false;
        }
        let payload = g(event, "payload");
        // Events were lost (a netlink overrun): any listen interface may
        // have changed.
        let operation = js::text(g(payload, "operation"));
        if operation == "resync" {
            return !self.interfaces.is_empty() || !self.watched.is_empty() || !self.group_interfaces.is_empty();
        }
        let interface = js::text(js::or(g(payload, "interface"), g(payload, "name")));
        if self.interfaces.contains(&interface) || self.watched.contains(&interface) {
            return true;
        }
        // A port vpn_core steers at may have joined a bridge listened on.
        topic == "net.link" && (self.elsewhere.contains(&interface) || self.group_interfaces.get(&interface).is_some_and(|there| *there == (operation == "delete")))
    }

    fn forget_settings(&mut self) {
        self.follow = false;
        self.said = None;
        self.interfaces.clear();
        self.elsewhere.clear();
        self.watched.clear();
        self.group_interfaces.clear();
        self.listen.clear();
    }

    /// Whom vpn_core steers, for a server. False when that could not be
    /// read: what it said before stays in force, and is read again soon.
    fn followed(&mut self, host: &Host, server: &follow::Server) -> (Followed, bool) {
        let failure = match follow::said(host) {
            Ok(said) => {
                self.said = said;
                None
            }
            Err(err) => Some(err),
        };
        let Some(err) = failure else {
            return (follow::read(host, self.said.as_ref(), server), true);
        };
        host.warn(&format!("the clients of the VPN exits cannot be read: {err}"));
        let (mut followed, so) = match &self.said {
            Some(said) => (follow::read(host, Some(said), server), "those known before are followed"),
            None => (Followed::unread(server), "only local names and those of the rule sets are answered"),
        };
        followed.problems.push(format!("which clients use a VPN exit cannot be read, so {so}: {err}"));
        (followed, false)
    }

    /// Settings that cannot be used, or be applied just now, leave the
    /// service on the last ones that could. Whom vpn_core steers is not to
    /// wait for them: a client steered since would go on asking over the
    /// default uplink. False when that could not be read or applied.
    fn follow_on(&mut self, host: &Host, refused: &Error) -> Result<bool> {
        if !self.follow || self.service.as_ref().is_none_or(|service| !service.is_running()) {
            return Ok(true);
        }
        let (interfaces, listen) = (self.interfaces.clone(), self.listen.clone());
        let server = follow::Server { interfaces: &interfaces, listen: &listen, groups: self.groups, through_exit: self.default_through_exit };
        let (followed, read) = self.followed(host, &server);
        let (configured, groups, follow) = (self.groups, followed.groups.clone(), followed.follow.clone());
        let applied = match &self.service {
            Some(service) => service.request(CONTROL_TIMEOUT, |reply| Control::Follow { configured, groups, follow, reply })?,
            None => false,
        };
        let mut status = host.resources_data("status", RECORD_KEY)?;
        status["state"] = json!("degraded");
        let problems = if applied {
            status["follow"] = followed.to_json();
            followed.problems
        } else {
            vec!["which clients use a VPN exit could not be brought up to date, which is tried again soon".to_string()]
        };
        let refused = match self.unusable {
            true => format!("the saved settings cannot be used, so the last ones that could stay in force: {refused}"),
            false => format!("the settings could not be applied, which is tried again soon: {refused}"),
        };
        status["problems"] = std::iter::once(refused).chain(problems).collect();
        self.elsewhere = followed.elsewhere;
        set_record_if_changed(host, "status", RECORD_KEY, &status, true)?;
        Ok(read && applied)
    }

    /// Applies the records again shortly, and slowly once that keeps
    /// happening.
    fn try_again(&mut self, host: &Host) -> Result<()> {
        host.timer_set_timeout(RETRY_TIMER, self.retry_ms, &json!({}))?;
        self.retry_ms = (self.retry_ms * 2).min(RETRY_LAST_MS);
        Ok(())
    }

    /// The status while the server does not run. `interfaces` and `port`
    /// are the configured ones: lan_core reads them to tell which LANs this
    /// plugin is meant to serve.
    fn disabled_status(&self, settings: &Settings) -> Value {
        json!({
            "state": "disabled", "listeners": [], "upstreams": [], "strategy": "", "groups": [], "rules": 0, "hosts": 0, "problems": [],
            "follow": Followed::nothing("off").to_json(),
            "restarts": self.restarts, "interfaces": settings.listen_interfaces, "port": settings.port,
        })
    }

    /// Brings the service in line with the records: started and configured
    /// when enabled, stopped when not. A configuration that cannot be used
    /// is an error, and the service keeps running on the one it has.
    fn apply(&mut self, host: &Host) -> Result<()> {
        self.unusable = false;
        let applied = self.apply_records(host);
        let settled = match &applied {
            Ok(settled) => *settled,
            Err(refused) => {
                let followed = self.follow_on(host, refused).unwrap_or_else(|err| {
                    host.warn(&format!("the clients of the VPN exits are not followed: {err}"));
                    false
                });
                // What the records say stays wrong until they change, and that
                // is an event; what the host or the service could not do
                // passes.
                self.unusable && followed
            }
        };
        if settled {
            host.timer_clear(RETRY_TIMER)?;
            self.retry_ms = RETRY_FIRST_MS;
        } else {
            self.try_again(host)?;
        }
        applied.map(|_| ())
    }

    /// What was made of the saved records.
    fn usable<T>(&mut self, made: Result<T>) -> Result<T> {
        self.unusable = made.is_err();
        made
    }

    /// False when a part of it is to be tried again soon.
    fn apply_records(&mut self, host: &Host) -> Result<bool> {
        let settings = host.resources_data("settings", RECORD_KEY)?;
        let settings = self.usable(Settings::from_record(&settings))?;
        if !settings.enabled {
            self.service = None;
            self.forget_settings();
            self.lists.clear();
            self.forced.clear();
            self.tried.clear();
            self.waiting.clear();
            self.uploads.clear();
            self.job = None;
            for timer in ALL_TIMERS {
                host.timer_clear(timer)?;
            }
            set_record_if_changed(host, "status", RECORD_KEY, &self.disabled_status(&settings), true)?;
            return Ok(true);
        }
        let groups = host.resources_list("upstreams")?;
        let groups = self.usable(groups_from_records(&groups))?;
        let records = host.resources_list("rules")?;
        let records = self.usable(rules_from_records(&records))?;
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
        self.watched = settings.listen_interfaces.clone();
        let own = |server: &SocketAddr| follow::listens_at(&listen, server);
        for upstream in groups.iter().map(|group| &group.upstream) {
            if let Some(server) = upstream.servers.iter().find(|server| server.address().as_ref().is_some_and(own)) {
                self.unusable = true;
                bail!("upstream server {server} is this server's own address");
            }
            if let Some(server) = upstream.bootstrap.iter().find(|server| own(server)) {
                self.unusable = true;
                bail!("bootstrap server {server} is this server's own address");
            }
        }
        if settings.listen_interfaces.is_empty() {
            problems.push("no listen interface is set".to_string());
        }
        if groups[0].upstream.servers.is_empty() {
            problems.push("no upstream server is set: only local names are answered".to_string());
        }
        self.group_interfaces.clear();
        for group in groups.iter().filter(|group| !group.upstream.interface.is_empty()) {
            let interface = &group.upstream.interface;
            let there = host.call("net.link.get", json!([interface])).is_ok_and(|link| js::is_object(&link));
            self.group_interfaces.insert(interface.clone(), there);
            if !there {
                problems.push(format!("upstream group {}: no such interface {interface}, so its queries fail", group.key));
            }
        }
        self.sync_lists(host, &records, &mut problems)?;
        let rules = compile_rules(&records, &groups, &self.lists, &mut problems);
        let hosts_count = hosts.len();
        let rule_sets = rules.sets.len();
        let through_exit = groups[0].upstream.through_exit;
        let (mut followed, read) = if settings.follow_exits {
            self.followed(host, &follow::Server { interfaces: &settings.listen_interfaces, listen: &listen, groups: groups.len(), through_exit })
        } else {
            (Followed::nothing("off"), true)
        };
        problems.append(&mut followed.problems);
        let config = Config {
            listen: listen.clone(),
            cache_entries: settings.cache_entries,
            ttl: settings.ttl,
            local_ttl: settings.local_ttl,
            groups: groups.iter().chain(&followed.groups).cloned().collect(),
            hosts,
            rules: Arc::new(rules),
            follow: followed.follow.clone(),
            block_response: settings.block_response,
            stale_seconds: settings.stale_seconds,
            prefetch: settings.prefetch,
            query_log: settings.query_log,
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
        // In force from here on: the service takes it before whatever it is
        // sent next, also when its answer does not come in time.
        self.follow = settings.follow_exits;
        if !self.follow {
            // Nobody tells of changes from now on.
            self.said = None;
        }
        self.interfaces = settings.listen_interfaces.clone();
        self.elsewhere = std::mem::take(&mut followed.elsewhere);
        (self.listen, self.groups, self.default_through_exit) = (listen, groups.len(), through_exit);
        self.through_exit = groups.iter().any(|group| group.upstream.through_exit);
        let listeners = service.request(CONTROL_TIMEOUT, |reply| Control::Configure(Box::new(config), reply))?;
        self.sync_exits(host);

        let unbound = listeners.iter().any(|listener| !listener.listening());
        let state = if unbound || !problems.is_empty() { "degraded" } else { "running" };
        let default = &groups[0].upstream;
        let status = json!({
            "state": state,
            "listeners": listeners.iter().map(listener_json).collect::<Vec<_>>(),
            "upstreams": default.servers.iter().map(|server| server.to_string()).collect::<Vec<_>>(),
            "strategy": default.strategy.as_str(),
            "groups": groups.iter().map(group_json).collect::<Vec<_>>(),
            "follow": followed.to_json(),
            "rules": rule_sets,
            "block_response": settings.block_response.as_str(),
            "hosts": hosts_count,
            "problems": problems,
            "restarts": self.restarts,
            "interfaces": settings.listen_interfaces,
            "port": settings.port,
        });
        set_record_if_changed(host, "status", RECORD_KEY, &status, true)?;
        let subscriptions = subscriptions(&records, &list_states(host)?, &uploaded_files(host, &records));
        self.note_waiting(&subscriptions);
        if self.job.is_none() {
            self.arm_lists_timer(host, &subscriptions)?;
        }
        // An address still being checked for duplicates cannot be bound, and
        // nothing says when it can.
        Ok(!unbound && read)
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
            if !host_has(host, EXITS_FEATURE) {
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
            if !records.iter().any(|record| record.key == *key && record.has_list()) {
                host.resources_delete("list_state", key)?;
                host.call("blob.delete", json!([{"key": lists::blob_key(key)}]))?;
            }
        }
        self.lists.retain(|key, loaded| records.iter().any(|record| record.key == *key && record.enabled && record.url_hash() == loaded.url_hash));
        let looked = std::mem::replace(&mut self.looked, true);
        for record in records.iter().filter(|record| record.has_list()) {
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
            if let Some(mut state) = state.filter(|_| !looked).cloned() {
                // The worker did not live to tell how reading this list
                // ended. The list may be the reason, so it waits like one
                // that failed, however often the plugin starts until then.
                if let Some(attempt) = take_mark(&mut state, READING) {
                    state[STOPPED] = attempt;
                    note_failure(&mut state, "the plugin was stopped while it read the list", !record.file.is_empty());
                    set_record_if_changed(host, "list_state", &record.key, &state, true)?;
                }
                if let Ok(attempt) = u64::from_str_radix(&js::text(g(&state, STOPPED)), 16) {
                    self.tried.insert(record.key.clone(), attempt);
                }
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
    /// once the first time after start, unless reading it ended the worker;
    /// after a failure its retry time holds, unless it is fetched another
    /// way now; otherwise its interval after the last check. An uploaded
    /// file is read once, and again when it was replaced.
    fn due_ms(&self, subscription: &Subscription, now: u64) -> u64 {
        let state = &subscription.state;
        if self.forced.contains(&subscription.key) {
            return now;
        }
        let tried = self.tried.get(&subscription.key).copied();
        if let Some((_, sha256)) = &subscription.file {
            let done = subscription.file_is_stored(sha256) || tried == Some(subscription.attempt());
            return if done { u64::MAX } else { now };
        }
        if number(state, "revision") == 0 && tried.is_none() {
            return now;
        }
        if number(state, "failures") > 0 {
            let another_way = tried.is_some_and(|tried| tried != subscription.attempt());
            return if another_way { now } else { number(state, "next_at") };
        }
        match number(state, "checked_at") {
            0 => now,
            checked => checked.saturating_add(subscription.interval_hours.saturating_mul(3_600_000)),
        }
    }

    /// Keeps which lists wait for their turn, for the page.
    fn note_waiting(&mut self, subscriptions: &[Subscription]) {
        let now = now_ms();
        let running = self.job.as_ref().map_or("", |job| job.key.as_str());
        let due = subscriptions.iter().filter(|subscription| subscription.key != running && self.due_ms(subscription, now) <= now);
        self.waiting = due.map(|subscription| subscription.key.clone()).collect();
    }

    /// Arms the timer for the next list check, or clears it without one.
    fn arm_lists_timer(&mut self, host: &Host, subscriptions: &[Subscription]) -> Result<()> {
        let now = now_ms();
        match subscriptions.iter().map(|subscription| self.due_ms(subscription, now)).min().filter(|due| *due != u64::MAX) {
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
        let subscriptions = subscriptions(&records, &list_states(host)?, &uploaded_files(host, &records));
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
            Some(subscription) => {
                self.start_list(host, subscription)?;
                if self.job.is_some() {
                    self.note_waiting(&subscriptions);
                }
                Ok(())
            }
            None => self.arm_lists_timer(host, &subscriptions),
        }
    }

    /// Hands the download of one list to the `lists` instance.
    fn start_list(&mut self, host: &Host, subscription: &Subscription) -> Result<()> {
        self.tried.insert(subscription.key.clone(), subscription.attempt());
        self.jobs_started += 1;
        let id = format!("{}-{}", now_ms(), self.jobs_started);
        let mut payload = json!({"job": id, "start": true, "key": subscription.key, "category": subscription.category});
        if let Some((file, _)) = &subscription.file {
            payload["file"] = json!(file);
        } else if let Err(err) = self.route(host, subscription, &mut payload) {
            return self.list_finished(host, &subscription.key, &subscription.url_hash, Finished::Failed(err));
        }
        if let Err(err) = host.call("worker.dispatch", json!([lists::WORKER, lists::STEP_HANDLER, payload])) {
            return self.list_finished(host, &subscription.key, &subscription.url_hash, Finished::Failed(format!("the download could not be started: {err}")));
        }
        let conditional = ["etag", "last_modified"].iter().any(|name| js::truthy(g(&payload, name)));
        self.job = Some(Job { id, key: subscription.key.clone(), url_hash: subscription.url_hash.clone(), conditional, progress_ms: now_ms(), bytes: 0, total: 0 });
        host.timer_set_timeout(LISTS_TIMER, LIST_WATCHDOG_MS, &json!({}))
    }

    /// Where a subscription is fetched from, and which way.
    fn route(&self, host: &Host, subscription: &Subscription, payload: &mut Value) -> std::result::Result<(), String> {
        let groups = host.resources_list("upstreams").and_then(|records| groups_from_records(&records)).map_err(|err| err.to_string())?;
        if let Some(proxy) = &subscription.proxy {
            // An older host would take no notice of the field and fetch the
            // list without the proxy.
            if !host_has(host, PROXY_FEATURE) {
                return Err("this version of Veer cannot fetch lists through a proxy".to_string());
            }
            payload["proxy"] = json!({"url": proxy.dial_url(), "username": proxy.username, "password": proxy.password});
        }
        let interface = pick_interface(host, subscription, &groups)?;
        payload["resolvers"] = json!(list_resolvers(&groups, &interface, vpn_exits(host).contains_key(&interface)));
        payload["interface"] = json!(interface);
        payload["url"] = json!(subscription.url);
        // Ask "has it changed?" only when the table it would keep is here.
        let revision = number(&subscription.state, "revision");
        if revision > 0 && number(&subscription.state, "reader") == lists::READER && self.lists.get(&subscription.key).is_some_and(|loaded| loaded.revision == revision) {
            for name in ["etag", "last_modified"] {
                payload[name] = g(&subscription.state, name).clone();
            }
        }
        Ok(())
    }

    /// The next step reads the whole list. Should that end the worker, its
    /// state says so to the next one ([`DnsCore::sync_lists`]).
    fn note_reading(&mut self, host: &Host, key: &str, url_hash: &str) -> Result<()> {
        let mut state = host.resources_data("list_state", key)?;
        let Some(attempt) = self.tried.get(key).filter(|_| js::text(g(&state, "url_hash")) == url_hash) else {
            return Ok(());
        };
        state[READING] = json!(format!("{attempt:016x}"));
        set_record_if_changed(host, "list_state", key, &state, true)?;
        Ok(())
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
            (job.bytes, job.total) = (number(report, "bytes"), number(report, "total"));
            if js::is_true(g(report, "received")) {
                self.note_reading(host, &key, &url_hash)?;
            }
            if let Err(err) = host.call("worker.dispatch", json!([lists::WORKER, lists::STEP_HANDLER, {"job": id}])) {
                self.job = None;
                return self.list_finished(host, &key, &url_hash, Finished::Failed(format!("the download could not go on: {err}")));
            }
            return host.timer_set_timeout(LISTS_TIMER, LIST_WATCHDOG_MS, &json!({}));
        }
        let conditional = job.conditional;
        self.job = None;
        let mut finished = Finished::from_json(g(report, "result"));
        if finished == Finished::Unchanged && number(&host.resources_data("list_state", &key)?, "revision") == 0 {
            if conditional {
                // The list it asked about went meanwhile: its address was
                // changed and changed back. It is due again, in full.
                self.tried.remove(&key);
                return self.apply(host);
            }
            finished = Finished::Failed("the server says the list has not changed, but none is stored".to_string());
        }
        self.list_finished(host, &key, &url_hash, finished)
    }

    /// Records how a check ended in `list_state`, then applies: a new table
    /// is read into the service and the next check is timed.
    fn list_finished(&mut self, host: &Host, key: &str, url_hash: &str, finished: Finished) -> Result<()> {
        self.forced.retain(|forced| forced != key);
        let mut state = host.resources_data("list_state", key)?;
        // The address changed while the list was fetched: that one is
        // fetched anew.
        if js::text(g(&state, "url_hash")) == url_hash {
            take_mark(&mut state, READING);
            take_mark(&mut state, STOPPED);
            let now = now_ms();
            let record = rules_from_records(&host.resources_list("rules")?).ok().and_then(|records| records.into_iter().find(|record| record.key == key));
            let file = record.as_ref().is_some_and(|record| !record.file.is_empty());
            let interval = record.map_or(24, |record| record.interval_hours).saturating_mul(3_600_000);
            let next_ok = if file { 0 } else { now.saturating_add(interval) };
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
                Finished::Failed(error) => note_failure(&mut state, &error, file),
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
        // Without a key, the subscriptions: an uploaded file has no news.
        let asked = |record: &RuleRecord| if wanted.is_empty() { !record.url.is_empty() } else { record.key == wanted && record.has_list() };
        let keys: Vec<String> = records.iter().filter(|record| record.enabled && asked(record)).map(|record| record.key.clone()).collect();
        if !wanted.is_empty() && keys.is_empty() {
            if records.iter().any(|record| !record.enabled && asked(record)) {
                bail!("rule set {wanted} is disabled");
            }
            bail!("rule set {wanted} has no list to update");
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

    /// The host asks before an upload takes the place of a file, and before
    /// a file is deleted. Only the start of an upload is looked at here: the
    /// import reads the rest and reports in the rule set's list state.
    fn file_verify(&mut self, host: &Host, payload: &Value) -> Result<Outcome> {
        let refuse = |error: String| Ok(Outcome::Value(json!({"accept": false, "error": error})));
        let name = js::text(g(payload, "name"));
        let readers: Vec<String> = host
            .resources_list("rules")?
            .iter()
            .filter(|record| js::text(g(g(record, "data"), "file")) == name)
            .map(|record| js::text(js::or(g(g(record, "data"), "name"), g(record, "key"))))
            .collect();
        if js::text(g(payload, "op")) == "delete" {
            if !readers.is_empty() {
                return refuse(format!("in use by rule set {}", readers.join(", ")));
            }
            return Ok(Outcome::Value(json!({"accept": true})));
        }
        let head = host.call("files.read", json!([{"upload": g(payload, "upload"), "offset": 0, "max_bytes": FILE_HEAD}]))?;
        let Some(head) = hex_decode(g(&head, "payload_hex").as_str().unwrap_or("")) else {
            bail!("the upload could not be read");
        };
        if let Err(error) = Reader::check_start(&head, number(payload, "bytes")) {
            return refuse(error);
        }
        if !readers.is_empty() {
            // The file is replaced after this answer, and nothing says when.
            self.uploads.insert(name, js::text(g(payload, "sha256")));
            self.upload_looks = 0;
            host.timer_set_timeout(FILES_TIMER, FILE_DELAY_MS, &json!({}))?;
        }
        Ok(Outcome::Value(json!({"accept": true})))
    }

    /// Reads a replaced file anew once it is in place.
    fn look_for_uploads(&mut self, host: &Host) -> Result<()> {
        let before = self.uploads.len();
        for file in js::array(&host.call("files.list", json!([{"area": lists::AREA}]))?) {
            let name = js::text(g(&file, "name"));
            if self.uploads.get(&name).is_some_and(|sha256| *sha256 == js::text(g(&file, "sha256"))) {
                self.uploads.remove(&name);
            }
        }
        let arrived = self.uploads.len() < before;
        self.upload_looks += 1;
        if self.upload_looks >= FILE_LOOKS {
            self.uploads.clear();
        }
        if !self.uploads.is_empty() {
            host.timer_set_timeout(FILES_TIMER, FILE_DELAY_MS, &json!({}))?;
        }
        if arrived {
            self.apply(host)?;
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
        // The list being read now and those that wait, by rule set.
        let mut updating: veer_plugin::Map<String, Value> = self.waiting.iter().chain(&self.forced).map(|key| (key.clone(), json!({"state": "waiting"}))).collect();
        if let Some(job) = &self.job {
            updating.insert(job.key.clone(), json!({"state": "running", "bytes": job.bytes, "total": job.total}));
        }
        let mut status = host.resources_data("status", RECORD_KEY)?;
        let unread = js::text(g(&stats, "neighbours_error"));
        if !unread.is_empty() {
            // Not in the record: it comes and goes with the queries.
            status["state"] = json!("degraded");
            let mut problems = js::array(g(&status, "problems"));
            problems.push(json!(format!("the neighbour table cannot be read, so clients are not known by their MAC address: {unread}")));
            status["problems"] = Value::Array(problems);
        }
        Ok(Outcome::Value(json!({"status": status, "stats": stats, "lists": lists, "updating": updating, "exits": exits})))
    }

    /// What became of the addresses of a name that belongs behind a VPN
    /// exit: all `kept` in vpn_core's table, some of them (`partly`), or the
    /// state of the table that explains why none is.
    fn exit_json(&self, exit: &LookupExit) -> Value {
        let state = match (exit.addresses, exit.held) {
            (0, _) => "no_address",
            (all, held) if held == all => "kept",
            (_, 0) if self.exits.state != "active" => self.exits.state,
            (_, 0) => "failed",
            _ => "partly",
        };
        let error = match state {
            "kept" | "no_address" | "waiting" => "",
            _ if exit.error.is_empty() => &self.exits.error,
            _ => &exit.error,
        };
        json!({"state": state, "addresses": exit.addresses, "kept": exit.held, "error": error})
    }

    /// A part of the query log, newest first: `search` is looked for in
    /// names, clients and the keys of rule sets, `rules` are keys that
    /// match it by their name, `result` picks how the queries were answered,
    /// and `before` continues where the last part ended.
    fn query_log(&self, payload: &Value) -> Result<Outcome> {
        let sources = match js::text(g(payload, "result")).as_str() {
            "" | "all" => Vec::new(),
            "blocked" => vec![Source::Blocked],
            "upstream" => vec![Source::Upstream],
            "cache" => vec![Source::Cache, Source::Stale],
            "hosts" => vec![Source::Hosts],
            "failed" => vec![Source::Failed],
            other => bail!("result must be all, blocked, upstream, cache, hosts or failed, not {other:?}"),
        };
        let wanted = Wanted {
            search: js::text(g(payload, "search")).trim().to_ascii_lowercase(),
            rules: js::array(g(payload, "rules")).iter().take(config::MAX_RULE_SETS).map(js::text).collect(),
            sources,
            before: g(payload, "before").as_u64(),
            limit: g(payload, "limit").as_u64().map_or(querylog::MAX_PAGE, |limit| limit.min(querylog::MAX_PAGE as u64) as usize),
        };
        let log = match self.service.as_ref().filter(|service| service.is_running()) {
            Some(service) => service.request(CONTROL_TIMEOUT, |reply| Control::Log(wanted, reply))?,
            None => json!({"enabled": false, "capacity": querylog::CAPACITY, "total": 0, "entries": [], "next": null}),
        };
        Ok(Outcome::Value(log))
    }

    /// The interface a client asks on, by its index: the one that leads
    /// to its address.
    fn client(&self, host: &Host, text: &str) -> Result<(u32, IpAddr)> {
        let Ok(address) = text.parse::<IpAddr>().map(config::canonical_ip) else {
            bail!("{text:?} is not an IP address");
        };
        let interface = match interface_to(host, SocketAddr::new(address, config::DEFAULT_PORT)) {
            Ok(interface) if self.interfaces.contains(&interface) => interface,
            _ => bail!("{address} is not reached over an interface this server listens on"),
        };
        let link = host.call("net.link.get", json!([interface]))?;
        Ok((number(&link, "ifindex") as u32, address))
    }

    /// Resolves a name for the page, on request the way the client with an
    /// address would get it.
    fn lookup(&self, host: &Host, payload: &Value) -> Result<Outcome> {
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
        let client = match js::text(g(payload, "client")).trim() {
            "" => None,
            text => Some(self.client(host, text)?),
        };
        let mut question = wire_name;
        question.extend_from_slice(&qtype.to_be_bytes());
        question.extend_from_slice(&wire::CLASS_IN.to_be_bytes());
        let found = service.request(LOOKUP_TIMEOUT, |reply| Control::Lookup(question, client, reply))?;
        let rcode = wire::parse_response(&found.message).map(|response| wire::rcode_text(response.rcode())).unwrap_or_default();
        let answers: Vec<Value> = wire::answer_records(&found.message)
            .iter()
            .map(|record| json!({"type": wire::type_text(record.rtype), "ttl": record.ttl, "data": record.data}))
            .collect();
        Ok(Outcome::Value(json!({
            "name": name,
            "type": wire::type_text(qtype),
            "source": found.source.as_str(),
            "server": found.server.as_deref(),
            "rule": found.rule,
            "upstream": found.group,
            "through_exit": found.exit.map(|exit| self.exit_json(&exit)),
            "rcode": rcode,
            "answers": answers,
            "elapsed_ms": found.elapsed.as_micros() as f64 / 1000.0,
        })))
    }
}

#[cfg(test)]
mod fuzz_tests;
#[cfg(test)]
mod tests;
