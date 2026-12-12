//! DNS Core: a caching DNS forwarder for the LAN.
//!
//! The server runs on a thread of this plugin's own worker process
//! (`server`), with its own sockets, so a query never waits for a handler
//! or for the host. The handlers here only turn the plugin's records into
//! the server's configuration, keep its listening addresses in step with
//! the interfaces, and report what it is doing.
//!
//! Nothing polls. The listeners follow address and link events; a timer
//! runs only while an address could not be bound, backing off to a minute.
//! Design: docs/plugins/dns_core/DESIGN.md.

#![recursion_limit = "256"]

mod cache;
mod config;
mod hosts;
mod server;
mod wire;

use std::time::Duration;

use veer_plugin::js::{self, get as g};
use veer_plugin::netconf::{arm_once, events, set_record_if_changed};
use veer_plugin::service::ServiceThread;
use veer_plugin::{bail, export_plugin, json, Host, Message, MsgKind, Outcome, Plugin, Result, Value};

use config::{hosts_from_records, listen_addresses, Config, Settings, Upstream};
use server::{Control, ListenStatus};

const RECORD_KEY: &str = "default";
/// Addresses changed on a listen interface: bring the listeners in step.
const ADDRESS_TIMER: &str = "dns_core_addresses";
/// An address could not be bound: try again.
const RETRY_TIMER: &str = "dns_core_retry";
/// The service thread ended on its own: start it again.
const RESTART_TIMER: &str = "dns_core_restart";
const ADDRESS_DELAY_MS: u64 = 250;
const RETRY_FIRST_MS: u64 = 2_000;
const RETRY_LAST_MS: u64 = 60_000;
const RESTART_DELAY_MS: u64 = 1_000;
const RESTART_SLOW_MS: u64 = 30_000;
const CONTROL_TIMEOUT: Duration = Duration::from_secs(3);
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(7);

pub struct DnsCore {
    service: Option<ServiceThread<Control>>,
    /// The interfaces of the settings in force, for sorting out events.
    interfaces: Vec<String>,
    retry_ms: u64,
    restarts: u64,
}

impl Plugin for DnsCore {
    fn create(_host: &Host, _config: &Value) -> Result<Self> {
        Ok(DnsCore { service: None, interfaces: Vec::new(), retry_ms: RETRY_FIRST_MS, restarts: 0 })
    }

    fn handle(&mut self, host: &Host, msg: &Message) -> Result<Outcome> {
        let ctx = &msg.ctx;
        if msg.kind == MsgKind::Wake {
            return self.service_ended(host, g(ctx, "payload"));
        }
        match msg.handler.as_str() {
            "onReconcile" => {
                self.retry_ms = RETRY_FIRST_MS;
                self.apply(host)?;
                Ok(Outcome::Done)
            }
            "onDeactivate" => {
                for timer in [ADDRESS_TIMER, RETRY_TIMER, RESTART_TIMER] {
                    host.timer_clear(timer)?;
                }
                self.service = None;
                self.interfaces.clear();
                Ok(Outcome::Done)
            }
            "onResourceApply" => {
                if matches!(js::text(g(g(ctx, "resource"), "id")).as_str(), "settings" | "upstreams" | "hosts") {
                    self.retry_ms = RETRY_FIRST_MS;
                    self.apply(host)?;
                }
                Ok(Outcome::Done)
            }
            "onTimer" => {
                match js::text(g(g(ctx, "timer"), "name")).as_str() {
                    ADDRESS_TIMER => self.retry_ms = RETRY_FIRST_MS,
                    RETRY_TIMER | RESTART_TIMER => {}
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
            "onAction" => {
                let payload = js::or(g(ctx, "payload"), &json!({})).clone();
                match js::text(g(g(ctx, "action"), "id")).as_str() {
                    "status" => self.status(host),
                    "lookup" => self.lookup(&payload),
                    "flush_cache" => {
                        if let Some(service) = &self.service {
                            service.request(CONTROL_TIMEOUT, Control::Flush)?;
                        }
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

    /// Brings the service in line with the records: started and configured
    /// when enabled, stopped when not. A configuration that cannot be used
    /// is an error, and the service keeps running on the one it has.
    fn apply(&mut self, host: &Host) -> Result<()> {
        let settings = Settings::from_record(&host.resources_data("settings", RECORD_KEY)?)?;
        if !settings.enabled {
            self.service = None;
            self.interfaces.clear();
            host.timer_clear(RETRY_TIMER)?;
            host.timer_clear(RESTART_TIMER)?;
            let status = json!({"state": "disabled", "listeners": [], "upstreams": [], "strategy": "", "hosts": 0, "problems": [], "restarts": self.restarts});
            return set_record_if_changed(host, "status", RECORD_KEY, &status, true);
        }
        let upstream = Upstream::from_record(&host.resources_data("upstreams", RECORD_KEY)?)?;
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
        if let Some(own) = upstream.servers.iter().find(|server| listen.iter().any(|entry| entry.address.ip() == server.ip() && entry.address.port() == server.port())) {
            bail!("upstream server {own} is this server's own address");
        }
        if settings.listen_interfaces.is_empty() {
            problems.push("no listen interface is set".to_string());
        }
        if upstream.servers.is_empty() {
            problems.push("no upstream server is set: only local names are answered".to_string());
        }
        let hosts_count = hosts.len();
        let config = Config {
            listen,
            cache_entries: settings.cache_entries,
            ttl: settings.ttl,
            local_ttl: settings.local_ttl,
            upstream: upstream.clone(),
            hosts,
            ..Config::default()
        };
        if self.service.as_ref().is_some_and(|service| !service.is_running()) {
            self.service = None;
        }
        let service = match &self.service {
            Some(service) => service,
            None => self.service.insert(server::start(host)?),
        };
        let listeners = service.request(CONTROL_TIMEOUT, |reply| Control::Configure(Box::new(config), reply))?;
        self.interfaces = settings.listen_interfaces.clone();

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
        let status = json!({
            "state": state,
            "listeners": listeners.iter().map(listener_json).collect::<Vec<_>>(),
            "upstreams": upstream.servers.iter().map(|server| server.to_string()).collect::<Vec<_>>(),
            "strategy": upstream.strategy.as_str(),
            "hosts": hosts_count,
            "problems": problems,
            "restarts": self.restarts,
        });
        set_record_if_changed(host, "status", RECORD_KEY, &status, true)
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
        Ok(Outcome::Value(json!({"status": host.resources_data("status", RECORD_KEY)?, "stats": stats})))
    }

    fn lookup(&self, payload: &Value) -> Result<Outcome> {
        let name = js::text(g(payload, "name"));
        let Some(wire_name) = wire::name_from_text(&name).filter(|wire_name| wire_name.len() > 1) else {
            bail!("{name:?} is not a host name");
        };
        let type_text = js::text(js::or(g(payload, "type"), &json!("A")));
        let Some(qtype) = wire::type_from_text(&type_text) else {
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
            "rcode": rcode,
            "answers": answers,
            "elapsed_ms": found.elapsed.as_micros() as f64 / 1000.0,
        })))
    }
}

#[cfg(test)]
mod tests;
