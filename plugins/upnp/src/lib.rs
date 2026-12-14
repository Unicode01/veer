//! UPnP IGD control plugin for Veer.
//!
//! Runs SSDP discovery (`239.255.255.250:1900`) and UPnP IGD SOAP on a
//! dedicated `veer_plugin::service::ServiceThread`, syncing active temporary
//! port mappings into Veer's `forward_rule_plans` convention resource with
//! automatic lease expiration cleanup, client CIDR & port whitelists,
//! read-only mode protection, and optional firewall conflict detection.

mod config;
mod protocol;
mod server;

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;
use std::time::Duration;

use veer_plugin::js::{self, get as g};
use veer_plugin::netconf::{arm_once, events, set_record_if_changed};
use veer_plugin::service::ServiceThread;
use veer_plugin::{bail, export_plugin, json, Host, Message, MsgKind, Outcome, Plugin, Result, Value};

use config::{mapping_key, Ipv4Cidr, Mapping, Protocol, Settings};
use protocol::SSDP_PORT;
use server::{Control, LanEndpoint, ServerConfig, ServerSnapshot, ServerStats, ServerStatus};

const PLUGIN_ID: &str = "upnp";
const RECORD_KEY: &str = "default";
const EVENT_TIMER: &str = "upnp_event";
const EXPIRY_TIMER: &str = "upnp_expiry";
const RESTART_TIMER: &str = "upnp_restart";
const EVENT_DELAY_MS: u64 = 250;
const RESTART_DELAY_MS: u64 = 1_000;
const RESTART_SLOW_MS: u64 = 30_000;
const TIMER_MIN_MS: u64 = 10;
const TIMER_MAX_MS: u64 = 86_400_000;
const CONTROL_TIMEOUT: Duration = Duration::from_secs(3);

#[cfg(test)]
thread_local! {
    static CLOCK_SHIFT_MS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    static TEST_BIND_OVERRIDES: std::cell::RefCell<Option<(Option<u16>, Option<u16>)>> = const { std::cell::RefCell::new(None) };
}

fn now_ms() -> u64 {
    #[cfg(test)]
    return js::now_ms().saturating_add(CLOCK_SHIFT_MS.with(std::cell::Cell::get));
    #[cfg(not(test))]
    js::now_ms()
}

pub struct Upnp {
    service: Option<ServiceThread<Control>>,
    watched_interfaces: BTreeSet<String>,
    watches_wan: bool,
    udn: String,
    restarts: u64,
    active_wan_iface: String,
    active_wan_ip: Option<Ipv4Addr>,
    host_read_only: bool,
    read_only_paused_until: u64,
    host_ro_probed: bool,
    last_stats: ServerStats,
    last_status: ServerStatus,
}

impl Plugin for Upnp {
    fn create(_host: &Host, _config: &Value) -> Result<Self> {
        Ok(Upnp {
            service: None,
            watched_interfaces: BTreeSet::new(),
            watches_wan: false,
            udn: String::new(),
            restarts: 0,
            active_wan_iface: String::new(),
            active_wan_ip: None,
            host_read_only: false,
            read_only_paused_until: 0,
            host_ro_probed: false,
            last_stats: ServerStats::default(),
            last_status: ServerStatus { ssdp_bound: None, ssdp_error: String::new(), listeners: Vec::new() },
        })
    }

    fn handle(&mut self, host: &Host, msg: &Message) -> Result<Outcome> {
        let ctx = &msg.ctx;
        if msg.kind == MsgKind::Wake {
            return self.handle_wake(host, g(ctx, "payload"));
        }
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
            "onNetEvent" => {
                if self.concerns_net(ctx) {
                    arm_once(host, EVENT_TIMER, EVENT_DELAY_MS)?;
                }
                Ok(Outcome::Done)
            }
            "onRecordEvent" => {
                if self.watches_wan && concerns_external_status(ctx) {
                    arm_once(host, EVENT_TIMER, EVENT_DELAY_MS)?;
                }
                Ok(Outcome::Done)
            }
            "onReadOnlyChange" => {
                self.on_read_only_change(host, ctx)?;
                Ok(Outcome::Done)
            }
            "onTimer" => {
                let name = js::text(g(g(ctx, "timer"), "name"));
                match name.as_str() {
                    EVENT_TIMER | RESTART_TIMER => self.reconcile(host)?,
                    EXPIRY_TIMER => self.expire_and_sync(host)?,
                    _ => {}
                }
                Ok(Outcome::Done)
            }
            "onDeactivate" => {
                for timer in [EVENT_TIMER, EXPIRY_TIMER, RESTART_TIMER] {
                    host.timer_clear(timer)?;
                }
                self.service = None;
                self.watched_interfaces.clear();
                self.watches_wan = false;
                self.host_ro_probed = false;
                self.clear_all_forward_plans(host)?;
                let settings = Settings::from_record(&host.resources_data("settings", RECORD_KEY)?).unwrap_or_default();
                set_record_if_changed(host, "status", RECORD_KEY, &self.disabled_status(&settings), true)?;
                Ok(Outcome::Done)
            }
            "onAction" => {
                let payload = js::or(g(ctx, "payload"), &json!({})).clone();
                match js::text(g(g(ctx, "action"), "id")).as_str() {
                    "status" => Ok(Outcome::Value(self.action_status(host)?)),
                    "interfaces" => Ok(Outcome::Value(action_interfaces(host)?)),
                    "revoke_mapping" => {
                        if msg.request_read_only() {
                            bail!("cannot revoke UPnP mapping in read-only mode");
                        }
                        self.action_revoke_mapping(host, &payload)?;
                        Ok(Outcome::Done)
                    }
                    "clear_mappings" => {
                        if msg.request_read_only() {
                            bail!("cannot clear UPnP mappings in read-only mode");
                        }
                        self.action_clear_mappings(host)?;
                        Ok(Outcome::Done)
                    }
                    other => bail!("unsupported action {other}"),
                }
            }
            _ => Ok(Outcome::Unhandled),
        }
    }
}

export_plugin!(Upnp, "upnp");

fn concerns_external_status(ctx: &Value) -> bool {
    events(ctx).iter().any(|event| {
        let payload = g(event, "payload");
        let resource = js::text(js::or(g(event, "resource"), g(payload, "resource_id")));
        let plugin = js::text(js::or(g(payload, "plugin_id"), g(event, "target_plugin")));
        (resource == "status" || resource == "snapshots") && plugin != PLUGIN_ID
    })
}

fn parse_read_only_event(ctx: &Value) -> Option<(bool, u64)> {
    let mut latest = None;
    for event in events(ctx) {
        let topic = js::text(g(&event, "topic"));
        if !topic.is_empty() && topic != "readonly.changed" {
            continue;
        }
        let payload = g(&event, "payload");
        if let Some(ro) = g(payload, "read_only").as_bool() {
            let paused = g(payload, "paused_until").as_u64().unwrap_or(0);
            latest = Some((ro, paused));
        }
    }
    if latest.is_some() {
        return latest;
    }
    let payload = g(ctx, "payload");
    g(payload, "read_only").as_bool().map(|ro| {
        let paused = g(payload, "paused_until").as_u64().unwrap_or(0);
        (ro, paused)
    })
}

fn ensure_udn(host: &Host, current: &mut String) -> String {
    if !current.is_empty() {
        return current.clone();
    }
    if let Ok(Some(rec)) = host.kv_get("upnp_udn") {
        let stored = js::text(g(&rec, "data"));
        if !stored.is_empty() {
            *current = stored.clone();
            return stored;
        }
    }
    let hex = host
        .call("crypto.randomBytes", json!([16]))
        .ok()
        .map(|v| js::text(js::or(g(&v, "hex"), &v)))
        .filter(|h| h.len() >= 32)
        .unwrap_or_else(|| "5665657255506e504947443030303031".to_string());
    let udn = format!("{}-{}-{}-{}-{}", &hex[0..8], &hex[8..12], &hex[12..16], &hex[16..20], &hex[20..32]);
    let _ = host.kv_set("upnp_udn", &json!(udn));
    *current = udn.clone();
    udn
}

fn resolve_wan(host: &Host, settings: &Settings) -> (String, Option<Ipv4Addr>, bool, Vec<String>) {
    let mut warnings = Vec::new();
    if settings.wan_interface.is_empty() {
        if let Ok(rec) = host.call("plugins.resources.get", json!(["wan_core", "status", &settings.wan_id])) {
            if js::is_object(&rec) {
                let data = g(&rec, "data");
                let usable = js::is_true(g(data, "usable"));
                let local = js::text(g(data, "local_interface"));
                let wan = js::text(g(data, "wan_interface"));
                let iface = if !local.is_empty() { local } else { wan };
                let mut ip = js::text(g(data, "ipv4"))
                    .split('/')
                    .next()
                    .and_then(|s| s.parse::<Ipv4Addr>().ok());
                if ip.is_none() && !iface.is_empty() {
                    ip = first_ipv4_on_link(host, &iface).map(|(addr, _)| addr);
                }
                if !usable {
                    warnings.push(format!("WAN '{}' is currently not usable", settings.wan_id));
                }
                return (iface, ip, usable && ip.is_some(), warnings);
            }
        }
        warnings.push(format!("WAN Core status '{}' not found", settings.wan_id));
        return (String::new(), None, false, warnings);
    }

    match first_ipv4_on_link(host, &settings.wan_interface) {
        Some((ip, _)) => (settings.wan_interface.clone(), Some(ip), true, warnings),
        None => {
            warnings.push(format!("WAN interface '{}' has no usable IPv4 address", settings.wan_interface));
            (settings.wan_interface.clone(), None, false, warnings)
        }
    }
}

fn first_ipv4_on_link(host: &Host, iface: &str) -> Option<(Ipv4Addr, u8)> {
    let link = host.call("net.link.get", json!([iface])).ok()?;
    if !js::is_object(&link) {
        return None;
    }
    for entry in js::array(g(&link, "addresses")) {
        let text = js::text(&entry);
        let (ip_str, prefix_str) = match text.split_once('/') {
            Some((a, b)) => (a.trim(), Some(b.trim())),
            None => (text.trim(), None),
        };
        let Ok(ip) = ip_str.parse::<Ipv4Addr>() else {
            continue;
        };
        #[cfg(not(test))]
        if ip.is_unspecified() || ip.is_loopback() || ip.is_link_local() || ip.is_multicast() {
            continue;
        }
        #[cfg(test)]
        if ip.is_unspecified() || ip.is_link_local() || ip.is_multicast() {
            continue;
        }
        let prefix = prefix_str.and_then(|p| p.parse::<u8>().ok()).unwrap_or(24).min(32);
        return Some((ip, prefix));
    }
    None
}

fn resolve_lan_endpoints(host: &Host, settings: &Settings, warnings: &mut Vec<String>) -> Vec<LanEndpoint> {
    let mut endpoints = Vec::new();
    for iface in &settings.lan_interfaces {
        match first_ipv4_on_link(host, iface) {
            Some((ip, prefix)) => {
                endpoints.push(LanEndpoint {
                    interface: iface.clone(),
                    ip,
                    subnet: Ipv4Cidr::from_ip_prefix(ip, prefix),
                });
            }
            None => warnings.push(format!("LAN interface '{iface}' has no IPv4 address yet")),
        }
    }
    if settings.lan_interfaces.is_empty() {
        warnings.push("no LAN interface configured for UPnP".to_string());
    }
    endpoints
}

/// Checks optional `firewall` applied snapshot to warn if a default-drop policy
/// is active on the WAN interface (since firewall policies do not auto-punch UPnP ports).
fn check_firewall_warnings(host: &Host, wan_iface: &str, warnings: &mut Vec<String>) {
    if wan_iface.is_empty() {
        return;
    }
    let Ok(snap) = host.call("plugins.resources.get", json!(["firewall", "snapshots", "applied"])) else {
        return;
    };
    if !js::is_object(&snap) {
        return;
    }
    let data = g(&snap, "data");
    let ifaces = js::array(g(g(data, "settings"), "interfaces"));
    let covers_wan = ifaces.iter().any(|v| js::text(v) == wan_iface);
    if !covers_wan {
        return;
    }
    let has_default_drop = js::array(g(data, "policies")).iter().any(|pol| {
        let p = js::or(g(pol, "data"), pol);
        js::lower(g(p, "default_action")) == "drop"
            && matches!(js::lower(g(p, "protocol")).as_str(), "any" | "tcp" | "udp" | "tcp+udp")
    });
    if has_default_drop {
        warnings.push(format!(
            "firewall plugin has a default-drop policy on '{wan_iface}'; ensure UPnP external port ranges are allowed in firewall"
        ));
    }
}

fn load_persisted_mappings(host: &Host, now: u64) -> Result<Vec<Mapping>> {
    let mut out = Vec::new();
    for rec in host.resources_list("mappings")? {
        if let Some(m) = Mapping::from_record(&rec) {
            if !m.is_expired(now) {
                out.push(m);
            }
        }
    }
    Ok(out)
}

fn set_record_if_changed_apply(host: &Host, resource: &str, key: &str, data: &Value, enabled: bool, apply: bool) -> Result<()> {
    if let Some(current) = host.resources_get(resource, key)? {
        let current_data = js::or(g(&current, "data"), &Value::Null);
        let current_enabled = !js::is_false(g(&current, "enabled"));
        if current_enabled == enabled && js::stable_json(current_data) == js::stable_json(data) {
            return Ok(());
        }
    }
    host.call("resources.set", json!([resource, key, data, enabled, apply]))?;
    Ok(())
}

impl Upnp {
    fn concerns_net(&self, ctx: &Value) -> bool {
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

    fn ensure_host_read_only(&mut self, host: &Host) {
        if self.host_ro_probed {
            return;
        }
        self.refresh_host_read_only(host);
    }

    fn refresh_host_read_only(&mut self, host: &Host) {
        if let Ok(info) = host.call("plugin.host", json!([])) {
            if js::is_object(&info) {
                self.host_read_only = js::is_true(g(&info, "read_only"));
                self.read_only_paused_until = g(&info, "read_only_paused_until").as_u64().unwrap_or(0);
                self.host_ro_probed = true;
            }
        }
    }

    fn on_read_only_change(&mut self, host: &Host, ctx: &Value) -> Result<()> {
        if let Some((ro, paused_until)) = parse_read_only_event(ctx) {
            self.host_read_only = ro;
            self.read_only_paused_until = paused_until;
            self.host_ro_probed = true;
        } else {
            self.refresh_host_read_only(host);
        }

        if let Some(srv) = &self.service {
            if srv.is_running() {
                srv.request(CONTROL_TIMEOUT, |reply| Control::SetHostReadOnly(self.host_read_only, reply))?;
            }
        }

        let settings = Settings::from_record(&host.resources_data("settings", RECORD_KEY)?).unwrap_or_default();
        if !settings.enabled {
            return set_record_if_changed(host, "status", RECORD_KEY, &self.disabled_status(&settings), true);
        }

        let now = now_ms();
        let mapping_count = if let Some(srv) = &self.service {
            if srv.is_running() {
                if let Ok(snap) = srv.request(CONTROL_TIMEOUT, Control::Snapshot) {
                    self.last_stats = snap.stats;
                    self.last_status = snap.status;
                    snap.mappings.into_iter().filter(|m| !m.is_expired(now)).count()
                } else {
                    load_persisted_mappings(host, now)?.len()
                }
            } else {
                load_persisted_mappings(host, now)?.len()
            }
        } else {
            load_persisted_mappings(host, now)?.len()
        };
        let mut warnings = Vec::new();
        check_firewall_warnings(host, &self.active_wan_iface, &mut warnings);
        let status = self.build_running_status(&settings, mapping_count, &warnings);
        set_record_if_changed(host, "status", RECORD_KEY, &status, true)
    }

    fn disabled_status(&self, settings: &Settings) -> Value {
        json!({
            "state": "disabled",
            "enabled": false,
            "wan_interface": self.active_wan_iface,
            "wan_ip": "",
            "lan_interfaces": settings.lan_interfaces,
            "http_port": settings.http_port,
            "ssdp_listening": false,
            "ssdp_error": "",
            "listeners": [],
            "mapping_count": 0,
            "max_mappings": settings.max_mappings,
            "soap_read_only": settings.soap_read_only,
            "host_read_only": self.host_read_only,
            "read_only_paused_until": self.read_only_paused_until,
            "effective_read_only": self.host_read_only || settings.soap_read_only,
            "restarts": self.restarts,
            "stats": self.last_stats.to_json(),
            "warnings": [],
        })
    }

    fn build_running_status(&self, settings: &Settings, mapping_count: usize, warnings: &[String]) -> Value {
        let any_listener_ok = self.last_status.listeners.iter().any(|l| l.listening);
        let any_listener_err = self.last_status.listeners.iter().any(|l| !l.listening);
        let state = if !any_listener_ok || self.active_wan_ip.is_none() || any_listener_err || !self.last_status.ssdp_error.is_empty() {
            "degraded"
        } else {
            "running"
        };

        json!({
            "state": state,
            "enabled": true,
            "wan_interface": self.active_wan_iface,
            "wan_ip": self.active_wan_ip.map(|ip| ip.to_string()).unwrap_or_default(),
            "lan_interfaces": settings.lan_interfaces,
            "http_port": settings.http_port,
            "ssdp_listening": self.last_status.ssdp_bound.is_some(),
            "ssdp_address": self.last_status.ssdp_bound.map(|a| a.to_string()).unwrap_or_default(),
            "ssdp_error": self.last_status.ssdp_error,
            "listeners": self.last_status.listeners.iter().map(|l| json!({
                "interface": l.interface,
                "address": l.address.map(|a| a.to_string()).unwrap_or_default(),
                "listening": l.listening,
                "error": l.error,
            })).collect::<Vec<_>>(),
            "mapping_count": mapping_count,
            "max_mappings": settings.max_mappings,
            "soap_read_only": settings.soap_read_only,
            "host_read_only": self.host_read_only,
            "read_only_paused_until": self.read_only_paused_until,
            "effective_read_only": self.host_read_only || settings.soap_read_only,
            "restarts": self.restarts,
            "stats": self.last_stats.to_json(),
            "warnings": warnings,
        })
    }

    fn reconcile(&mut self, host: &Host) -> Result<()> {
        self.ensure_host_read_only(host);
        let settings = Settings::from_record(&host.resources_data("settings", RECORD_KEY)?)?;
        let now = now_ms();
        if !settings.enabled {
            self.service = None;
            self.watched_interfaces.clear();
            self.watches_wan = false;
            self.active_wan_iface.clear();
            self.active_wan_ip = None;
            host.timer_clear(EXPIRY_TIMER)?;
            host.timer_clear(RESTART_TIMER)?;
            self.clear_all_forward_plans(host)?;
            self.clear_all_mapping_records(host)?;
            return set_record_if_changed(host, "status", RECORD_KEY, &self.disabled_status(&settings), true);
        }

        let udn = ensure_udn(host, &mut self.udn);
        let (wan_iface, wan_ip, wan_connected, mut warnings) = resolve_wan(host, &settings);
        let lan_endpoints = resolve_lan_endpoints(host, &settings, &mut warnings);
        check_firewall_warnings(host, &wan_iface, &mut warnings);

        self.watched_interfaces.clear();
        self.watches_wan = settings.wan_interface.is_empty();
        if !wan_iface.is_empty() {
            self.watched_interfaces.insert(wan_iface.clone());
        }
        for lan in &settings.lan_interfaces {
            self.watched_interfaces.insert(lan.clone());
        }
        self.active_wan_iface = wan_iface.clone();
        self.active_wan_ip = wan_ip;

        let starting_fresh = self.service.as_ref().is_none_or(|s| !s.is_running());
        if starting_fresh {
            self.service = Some(server::start(host)?);
        }

        #[cfg(test)]
        let (ssdp_port, bind_http_port) = TEST_BIND_OVERRIDES.with(|cell| {
            let ov = *cell.borrow();
            match ov {
                Some((sp, hp)) => (sp, hp.unwrap_or(settings.http_port)),
                None => (Some(SSDP_PORT), settings.http_port),
            }
        });
        #[cfg(not(test))]
        let (ssdp_port, bind_http_port) = (Some(SSDP_PORT), settings.http_port);

        let srv_cfg = ServerConfig {
            settings: settings.clone(),
            host_read_only: self.host_read_only,
            udn,
            wan_ip,
            wan_connected,
            lan_endpoints,
            ssdp_port,
            bind_http_port,
        };

        let srv = self.service.as_ref().expect("service started");
        self.last_status = srv.request(CONTROL_TIMEOUT, |reply| Control::Configure(Box::new(srv_cfg), reply))?;

        let mappings = if starting_fresh {
            let restored = load_persisted_mappings(host, now)?;
            srv.request(CONTROL_TIMEOUT, |reply| Control::SyncMappings(restored.clone(), reply))?;
            restored
        } else {
            let snap = srv.request(CONTROL_TIMEOUT, Control::Snapshot)?;
            self.last_stats = snap.stats;
            self.last_status = snap.status;
            snap.mappings
        };

        self.sync_mappings_to_host(host, &settings, &mappings, &warnings, now)?;
        Ok(())
    }

    fn handle_wake(&mut self, host: &Host, payload: &Value) -> Result<Outcome> {
        let event = js::text(g(payload, "event"));
        match event.as_str() {
            "mappings_changed" => {
                self.pull_and_sync_from_service(host)?;
                Ok(Outcome::Done)
            }
            "panicked" | "exited" => {
                self.service = None;
                self.restarts += 1;
                let msg = js::text(g(payload, "message"));
                host.warn(&format!("upnp service {event} (restart #{}): {msg}", self.restarts));
                let delay = if self.restarts > 3 { RESTART_SLOW_MS } else { RESTART_DELAY_MS };
                host.timer_set_timeout(RESTART_TIMER, delay, &json!({}))?;
                Ok(Outcome::Done)
            }
            _ => Ok(Outcome::Done),
        }
    }

    fn pull_and_sync_from_service(&mut self, host: &Host) -> Result<()> {
        let settings = Settings::from_record(&host.resources_data("settings", RECORD_KEY)?)?;
        if !settings.enabled {
            return Ok(());
        }
        let Some(srv) = &self.service else {
            return Ok(());
        };
        let now = now_ms();
        if self.host_read_only || settings.soap_read_only {
            let persisted = load_persisted_mappings(host, now)?;
            srv.request(CONTROL_TIMEOUT, |reply| Control::SyncMappings(persisted.clone(), reply))?;
            if let Ok(snap) = srv.request(CONTROL_TIMEOUT, Control::Snapshot) {
                self.last_stats = snap.stats;
                self.last_status = snap.status;
            }
            let mut warnings = Vec::new();
            check_firewall_warnings(host, &self.active_wan_iface, &mut warnings);
            let status = self.build_running_status(&settings, persisted.len(), &warnings);
            return set_record_if_changed(host, "status", RECORD_KEY, &status, true);
        }
        let snap: ServerSnapshot = srv.request(CONTROL_TIMEOUT, Control::Snapshot)?;
        self.last_stats = snap.stats;
        self.last_status = snap.status;
        let active: Vec<Mapping> = snap.mappings.into_iter().filter(|m| !m.is_expired(now)).collect();
        let mut warnings = Vec::new();
        check_firewall_warnings(host, &self.active_wan_iface, &mut warnings);
        self.sync_mappings_to_host(host, &settings, &active, &warnings, now)
    }

    fn expire_and_sync(&mut self, host: &Host) -> Result<()> {
        let settings = Settings::from_record(&host.resources_data("settings", RECORD_KEY)?)?;
        if !settings.enabled {
            return Ok(());
        }
        let now = now_ms();
        let active = if let Some(srv) = &self.service {
            let snap = srv.request(CONTROL_TIMEOUT, Control::Snapshot)?;
            self.last_stats = snap.stats;
            self.last_status = snap.status;
            let filtered: Vec<Mapping> = snap.mappings.into_iter().filter(|m| !m.is_expired(now)).collect();
            srv.request(CONTROL_TIMEOUT, |reply| Control::SyncMappings(filtered.clone(), reply))?;
            filtered
        } else {
            load_persisted_mappings(host, now)?
        };
        let mut warnings = Vec::new();
        check_firewall_warnings(host, &self.active_wan_iface, &mut warnings);
        self.sync_mappings_to_host(host, &settings, &active, &warnings, now)
    }

    fn sync_mappings_to_host(
        &self,
        host: &Host,
        settings: &Settings,
        mappings: &[Mapping],
        warnings: &[String],
        now: u64,
    ) -> Result<()> {
        let mut live_keys = BTreeSet::new();
        let mut earliest_expiry: Option<u64> = None;

        for m in mappings {
            let key = m.key();
            live_keys.insert(key.clone());
            if let Some(exp) = m.expires_at_ms {
                earliest_expiry = Some(earliest_expiry.map_or(exp, |cur| cur.min(exp)));
            }
            // Persist mapping metadata for UI & restart recovery.
            set_record_if_changed(host, "mappings", &key, &m.to_json(now), true)?;

            // Publish Veer core forward_rule_plan when WAN IPv4 is ready.
            if let Some(wan_ip) = self.active_wan_ip {
                let plan = json!({
                    "in_interface": self.active_wan_iface,
                    "in_ip": wan_ip.to_string(),
                    "in_port": m.external_port,
                    "out_interface": m.lan_interface,
                    "out_ip": m.internal_ip.to_string(),
                    "out_source_ip": "",
                    "out_port": m.internal_port,
                    "protocol": m.protocol.lower(),
                    "remark": format!("upnp: {}", m.description),
                    "tag": "upnp",
                    "enabled": true,
                    "transparent": false,
                    "engine_preference": "auto",
                });
                set_record_if_changed_apply(host, "forward_rule_plans", &key, &plan, true, true)?;
            }
        }

        // Remove stale mapping records & stale forward_rule_plans.
        for rec in host.resources_list("mappings")? {
            let key = js::token(g(&rec, "key"));
            if !live_keys.contains(&key) {
                host.resources_delete("mappings", &key)?;
            }
        }
        for rec in host.resources_list("forward_rule_plans")? {
            let key = js::token(g(&rec, "key"));
            if !live_keys.contains(&key) || self.active_wan_ip.is_none() {
                host.call("resources.delete", json!(["forward_rule_plans", key, true]))?;
            }
        }

        // Arm one-shot expiry timer only when at least one temporary lease exists.
        match earliest_expiry {
            Some(exp) => {
                let delay = exp.saturating_sub(now).clamp(TIMER_MIN_MS, TIMER_MAX_MS);
                host.timer_set_timeout(EXPIRY_TIMER, delay, &json!({}))?;
            }
            None => host.timer_clear(EXPIRY_TIMER)?,
        }

        let status = self.build_running_status(settings, mappings.len(), warnings);
        set_record_if_changed(host, "status", RECORD_KEY, &status, true)?;
        Ok(())
    }

    fn clear_all_forward_plans(&self, host: &Host) -> Result<()> {
        for rec in host.resources_list("forward_rule_plans")? {
            let key = js::token(g(&rec, "key"));
            host.call("resources.delete", json!(["forward_rule_plans", key, true]))?;
        }
        Ok(())
    }

    fn clear_all_mapping_records(&self, host: &Host) -> Result<()> {
        for rec in host.resources_list("mappings")? {
            let key = js::token(g(&rec, "key"));
            host.resources_delete("mappings", &key)?;
        }
        Ok(())
    }

    fn action_status(&mut self, host: &Host) -> Result<Value> {
        self.ensure_host_read_only(host);
        let now = now_ms();
        let settings = Settings::from_record(&host.resources_data("settings", RECORD_KEY)?)?;
        let mappings = if let Some(srv) = &self.service {
            if srv.is_running() {
                if let Ok(snap) = srv.request(CONTROL_TIMEOUT, Control::Snapshot) {
                    self.last_stats = snap.stats;
                    self.last_status = snap.status;
                    snap.mappings.into_iter().filter(|m| !m.is_expired(now)).collect()
                } else {
                    load_persisted_mappings(host, now)?
                }
            } else {
                load_persisted_mappings(host, now)?
            }
        } else {
            load_persisted_mappings(host, now)?
        };

        let status = host.resources_data("status", RECORD_KEY)?;
        let status_obj = if status.is_object() && !status.as_object().unwrap().is_empty() {
            status
        } else {
            self.disabled_status(&settings)
        };
        Ok(json!({
            "status": status_obj,
            "mappings": mappings.iter().map(|m| m.to_json(now)).collect::<Vec<_>>(),
            "stats": self.last_stats.to_json(),
            "read_at": now,
        }))
    }

    fn action_revoke_mapping(&mut self, host: &Host, payload: &Value) -> Result<()> {
        let target_key = {
            let raw_key = js::text(g(payload, "key"));
            if !raw_key.is_empty() {
                js::token_str(&raw_key)
            } else {
                let Some(proto) = Protocol::parse(&js::text(g(payload, "protocol"))) else {
                    bail!("protocol (TCP or UDP) or key is required");
                };
                let Some(port) = g(payload, "external_port").as_u64().and_then(|p| u16::try_from(p).ok()).filter(|&p| p > 0) else {
                    bail!("external_port (1..65535) is required");
                };
                mapping_key(proto, port)
            }
        };

        let now = now_ms();
        let settings = Settings::from_record(&host.resources_data("settings", RECORD_KEY)?)?;
        let current = if let Some(srv) = &self.service {
            let snap = srv.request(CONTROL_TIMEOUT, Control::Snapshot)?;
            self.last_stats = snap.stats;
            self.last_status = snap.status;
            snap.mappings
        } else {
            load_persisted_mappings(host, now)?
        };
        let before = current.len();
        let remaining: Vec<Mapping> = current.into_iter().filter(|m| m.key() != target_key && !m.is_expired(now)).collect();
        if remaining.len() == before && host.resources_get("mappings", &target_key)?.is_none() {
            bail!("mapping '{target_key}' not found");
        }
        if let Some(srv) = &self.service {
            srv.request(CONTROL_TIMEOUT, |reply| Control::SyncMappings(remaining.clone(), reply))?;
        }
        let mut warnings = Vec::new();
        check_firewall_warnings(host, &self.active_wan_iface, &mut warnings);
        self.sync_mappings_to_host(host, &settings, &remaining, &warnings, now)
    }

    fn action_clear_mappings(&mut self, host: &Host) -> Result<()> {
        let now = now_ms();
        let settings = Settings::from_record(&host.resources_data("settings", RECORD_KEY)?)?;
        if let Some(srv) = &self.service {
            srv.request(CONTROL_TIMEOUT, |reply| Control::SyncMappings(Vec::new(), reply))?;
        }
        let mut warnings = Vec::new();
        check_firewall_warnings(host, &self.active_wan_iface, &mut warnings);
        self.sync_mappings_to_host(host, &settings, &[], &warnings, now)
    }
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
                "local_interface": js::text(g(data, "local_interface")),
                "wan_interface": js::text(g(data, "wan_interface")),
                "ipv4": js::text(g(data, "ipv4")),
            }));
        }
    }

    let mut lans = Vec::new();
    if let Ok(list) = host.call("plugins.resources.list", json!(["lan_core", "status", {"limit": 32}])) {
        for rec in js::array(&list) {
            let key = js::text(g(&rec, "key"));
            let data = g(&rec, "data");
            let bridge = js::text(g(data, "bridge"));
            if !bridge.is_empty() {
                lans.push(json!({"key": key, "bridge": bridge}));
            }
        }
    }

    let mut interfaces = Vec::new();
    if let Ok(links) = host.call("net.link.list", json!([])) {
        let mut seen: BTreeMap<String, Value> = BTreeMap::new();
        for link in js::array(&links) {
            let name = js::text(g(&link, "name"));
            if name.is_empty() || name == "lo" {
                continue;
            }
            let ipv4 = js::array(g(&link, "addresses"))
                .into_iter()
                .map(|a| js::text(&a))
                .find(|s| s.split('/').next().and_then(|ip| ip.parse::<Ipv4Addr>().ok()).is_some())
                .unwrap_or_default();
            seen.insert(
                name.clone(),
                json!({
                    "name": name,
                    "up": js::is_true(g(&link, "up")),
                    "kind": js::text(g(&link, "kind")),
                    "ipv4": ipv4,
                }),
            );
        }
        interfaces.extend(seen.into_values());
    }

    Ok(json!({
        "wans": wans,
        "lans": lans,
        "interfaces": interfaces,
    }))
}

#[cfg(test)]
mod tests;
