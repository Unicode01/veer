//! Handler tests against the fake host. The service runs for real on the
//! loopback address: the listen interface is `lo`, the name Linux binds the
//! sockets to, and its address is 127.0.0.1.

use std::collections::BTreeMap;
use std::net::{SocketAddr, TcpListener, UdpSocket};
use std::sync::{Arc, Mutex};

use veer_plugin::testing::{FakeHost, Harness, MemoryMap};

use super::*;
use crate::wire::testing::query;
use crate::wire::{answer_records, parse_response, RCODE_NOERROR, TYPE_A};

/// An upstream that is never asked: every test name is a local one.
const UNUSED_UPSTREAM: &str = "192.0.2.53";

type Links = Arc<Mutex<BTreeMap<String, Value>>>;

struct Fixture {
    h: Harness<DnsCore>,
    links: Links,
    port: u16,
}

/// A port free for UDP and TCP on 127.0.0.1 a moment ago.
fn free_port() -> u16 {
    loop {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = socket.local_addr().unwrap().port();
        if TcpListener::bind(("127.0.0.1", port)).is_ok() {
            return port;
        }
    }
}

/// The plugin with `lo` (127.0.0.1/8) as the only interface, one local
/// name and an upstream; settings are up to each test.
fn fixture() -> Fixture {
    let fake = FakeHost::new();
    let links: Links = Arc::new(Mutex::new(BTreeMap::new()));
    links.lock().unwrap().insert("lo".into(), json!({"ifindex": 1, "addresses": ["127.0.0.1/8"]}));
    let known = links.clone();
    fake.adapter("net.link.get", move |args| {
        let name = args.first().and_then(Value::as_str).unwrap_or("");
        known.lock().unwrap().get(name).cloned().ok_or_else(|| format!("link {name} not found"))
    });
    fake.put_record("hosts", "nas.lan", json!({"name": "nas.lan", "addresses": ["192.168.1.10"], "enabled": true}), true);
    fake.put_record("upstreams", "default", json!({"servers": [UNUSED_UPSTREAM], "strategy": "race", "timeout_ms": 2000}), true);
    let h = Harness::load(concat!(env!("CARGO_MANIFEST_DIR"), "/plugin.json"), fake);
    Fixture { h, links, port: free_port() }
}

impl Fixture {
    fn settings(&self, interfaces: &[&str]) -> Value {
        json!({"enabled": true, "listen_interfaces": interfaces, "port": self.port})
    }

    /// Writes a record and delivers the apply the host would run for it.
    fn write(&mut self, resource: &str, data: Value) -> Result<Outcome> {
        self.h.fake.put_record(resource, RECORD_KEY, data, true);
        self.apply(resource)
    }

    fn apply(&mut self, resource: &str) -> Result<Outcome> {
        let records = Value::Array(self.h.fake.records(resource));
        let ctx = json!({"kind": "resource_apply", "resource": {"id": resource, "runtime_update": "runtime_apply"}, "records": records});
        self.h.run(MsgKind::ResourceApply, "onResourceApply", ctx)
    }

    /// Settings listening on `lo`, applied.
    fn running(&mut self) {
        let settings = self.settings(&["lo"]);
        self.write("settings", settings).unwrap();
        assert_eq!(self.status()["state"], "running", "{}", self.status());
    }

    fn status(&self) -> Value {
        self.h.fake.data("status", RECORD_KEY)
    }

    fn address(&self) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], self.port))
    }

    /// Asks the server for `name` over UDP and returns the addresses in
    /// the answer.
    fn ask(&self, id: u16, name: &str) -> Vec<String> {
        let client = UdpSocket::bind("127.0.0.1:0").unwrap();
        client.set_read_timeout(Some(std::time::Duration::from_secs(5))).unwrap();
        client.send_to(&query(id, name, TYPE_A, None), self.address()).unwrap();
        let mut buffer = [0u8; 1500];
        let (size, from) = client.recv_from(&mut buffer).expect("the server answers");
        assert_eq!(from, self.address());
        let response = parse_response(&buffer[..size]).expect("a response");
        assert_eq!((response.id, response.rcode()), (id, RCODE_NOERROR));
        answer_records(&buffer[..size]).into_iter().map(|record| record.data).collect()
    }

    fn port_is_free(&self) -> bool {
        UdpSocket::bind(self.address()).is_ok()
    }
}

#[test]
fn without_a_settings_record_the_status_says_disabled_and_nothing_runs() {
    let mut f = fixture();
    f.h.reconcile().unwrap();
    assert_eq!(
        f.status(),
        json!({"state": "disabled", "listeners": [], "upstreams": [], "strategy": "", "groups": [], "rules": 0, "hosts": 0, "problems": [], "restarts": 0, "interfaces": [], "port": 53})
    );
    assert!(f.h.plugin.service.is_none());
    assert!(f.h.fake.calls_to("net.link.get").is_empty());
    assert!(f.h.fake.timers().is_empty());
}

#[test]
fn an_enabled_server_answers_local_names_and_reports_them() {
    let mut f = fixture();
    f.running();
    let status = f.status();
    assert_eq!(status["listeners"], json!([{"interface": "lo", "address": "127.0.0.1", "port": f.port, "listening": true, "error": ""}]));
    assert_eq!((status["upstreams"].clone(), status["strategy"].clone(), status["hosts"].clone()), (json!(["192.0.2.53:53"]), json!("race"), json!(1)));
    assert_eq!(status["problems"], json!([]));

    assert_eq!(f.ask(0x1234, "nas.lan"), ["192.168.1.10"]);
    assert_eq!(f.ask(0x1235, "NAS.lan."), ["192.168.1.10"], "names are matched without case");

    let reply = f.h.query("status", json!({}));
    assert_eq!(reply["status"], status);
    let stats = &reply["stats"];
    assert_eq!((stats["queries"].clone(), stats["udp"].clone(), stats["local"].clone(), stats["forwarded"].clone()), (json!(2), json!(2), json!(2), json!(0)));
    assert_eq!(stats["upstreams"][0]["server"], "192.0.2.53:53");
    assert_eq!(stats["upstreams"][0]["sent"], 0, "nothing was forwarded");

    let found = f.h.query("lookup", json!({"name": "nas.lan", "type": "A"}));
    assert_eq!((found["source"].clone(), found["rcode"].clone(), found["server"].clone()), (json!("hosts"), json!("NOERROR"), Value::Null));
    assert_eq!(found["answers"], json!([{"type": "A", "ttl": 60, "data": "192.168.1.10"}]));
    assert!(found["elapsed_ms"].as_f64().is_some());
    assert_eq!(f.h.query("status", json!({}))["stats"]["queries"], 3, "a lookup counts as a query");

    assert!(matches!(f.h.action("flush_cache", json!({})).unwrap(), Outcome::Done));
}

#[test]
fn lookups_name_bad_input_and_a_stopped_service() {
    let mut f = fixture();
    f.h.reconcile().unwrap();
    let err = f.h.action("lookup", json!({"name": "nas.lan"})).unwrap_err();
    assert_eq!(err.to_string(), "the DNS service is not running");
    assert_eq!(f.h.query("status", json!({}))["stats"], Value::Null);
    f.running();
    assert_eq!(f.h.action("lookup", json!({"name": ""})).unwrap_err().to_string(), "\"\" is not a host name");
    assert_eq!(f.h.action("lookup", json!({"name": "nas.lan", "type": "BOGUS"})).unwrap_err().to_string(), "\"BOGUS\" is not a record type");
}

#[test]
fn invalid_settings_are_refused_and_the_server_keeps_its_configuration() {
    let mut f = fixture();
    f.running();
    let before = f.status();
    f.h.fake.edit_record("settings", RECORD_KEY, |data| data["port"] = json!(0));
    let err = f.apply("settings").unwrap_err();
    assert_eq!(err.to_string(), "port must be a whole number from 1 to 65535");
    assert_eq!(f.status(), before);
    assert_eq!(f.ask(7, "nas.lan"), ["192.168.1.10"]);
}

#[test]
fn a_missing_listen_interface_or_none_at_all_is_named_as_a_problem() {
    let mut f = fixture();
    let settings = f.settings(&["lo", "nosuch0"]);
    f.write("settings", settings).unwrap();
    let status = f.status();
    assert_eq!(status["state"], "degraded");
    assert_eq!(status["problems"], json!(["nosuch0: no such interface"]));
    assert_eq!(status["listeners"].as_array().unwrap().len(), 1, "lo still listens");
    assert_eq!(f.ask(1, "nas.lan"), ["192.168.1.10"]);

    let settings = f.settings(&[]);
    f.write("settings", settings).unwrap();
    let status = f.status();
    assert_eq!(status["state"], "degraded");
    assert_eq!(status["problems"], json!(["no listen interface is set"]));
    assert_eq!(status["listeners"], json!([]));
    assert!(f.port_is_free(), "the listener on lo is closed");
}

#[test]
fn an_interface_without_an_address_and_a_server_without_upstreams_are_named() {
    let mut f = fixture();
    f.links.lock().unwrap().insert("br-lan".into(), json!({"ifindex": 5, "addresses": []}));
    f.h.fake.put_record("upstreams", RECORD_KEY, json!({"servers": []}), true);
    let settings = f.settings(&["lo", "br-lan"]);
    f.write("settings", settings).unwrap();
    let status = f.status();
    assert_eq!(status["state"], "degraded");
    assert_eq!(status["problems"], json!(["br-lan: the interface has no address yet", "no upstream server is set: only local names are answered"]));
}

#[test]
fn an_upstream_on_the_servers_own_address_is_refused() {
    let mut f = fixture();
    f.running();
    let own = format!("127.0.0.1:{}", f.port);
    let err = f.write("upstreams", json!({"servers": [own]})).unwrap_err();
    assert_eq!(err.to_string(), format!("upstream server {own} is this server's own address"));
    assert_eq!(f.status()["upstreams"], json!(["192.0.2.53:53"]), "the status keeps the configuration in force");
}

#[test]
fn encrypted_upstreams_are_checked_and_shown_without_secrets() {
    let mut f = fixture();
    f.running();
    // The server itself does not do for looking names up.
    let own = format!("127.0.0.1:{}", f.port);
    let err = f.write("upstreams", json!({"servers": ["tls://dns.example"], "bootstrap": [own]})).unwrap_err();
    assert_eq!(err.to_string(), format!("bootstrap server {own} is this server's own address"));
    let group = json!({
        "servers": ["tls://dns.example", "https://DOH.example/q?key=secret"], "timeout_ms": 300,
        "proxy": "http://127.0.0.1:9", "proxy_username": "someone", "proxy_password": "hidden"
    });
    f.write("upstreams", group).unwrap();
    let status = f.status();
    assert_eq!(status["state"], "running", "{status}");
    assert_eq!(status["groups"][0]["proxy"], "http://127.0.0.1:9");
    assert_eq!(status["groups"][0]["bootstrap"], json!([]));
    let text = status.to_string() + &f.h.query("status", json!({})).to_string();
    assert!(!text.contains("hidden") && !text.contains("someone"), "{text}");
    // Nobody is at the proxy's address: the query fails, and the page can
    // say why.
    let found = f.h.query("lookup", json!({"name": "www.example"}));
    assert_eq!((found["source"].as_str(), found["rcode"].as_str()), (Some("failed"), Some("SERVFAIL")));
    let servers = f.h.query("status", json!({}))["stats"]["groups"][0]["upstreams"].clone();
    for (server, name) in servers.as_array().unwrap().iter().zip(["tls://dns.example", "https://doh.example/q?key=secret"]) {
        assert_eq!(server["server"], name);
        assert_ne!(server["error"], "", "{server}");
    }
}

#[test]
fn the_query_log_is_read_in_parts_and_cleared() {
    let mut f = fixture();
    f.h.reconcile().unwrap();
    let off = f.h.query("query_log", json!({}));
    assert_eq!((off["enabled"].as_bool(), off["entries"].as_array().unwrap().len()), (Some(false), 0));
    let mut settings = f.settings(&["lo"]);
    settings["query_log"] = json!(true);
    f.h.fake.put_record("rules", "ads", json!({"name": "Ads", "action": "block", "domains": ["ads.example"]}), true);
    f.write("settings", settings).unwrap();
    for id in 0..3 {
        assert_eq!(f.ask(id, "nas.lan"), ["192.168.1.10"]);
    }
    assert_eq!(f.ask(9, "x.ads.example"), ["0.0.0.0"]);
    let log = |f: &mut Fixture, payload: Value| f.h.query("query_log", payload);
    let names = |page: &Value| -> Vec<String> { page["entries"].as_array().unwrap().iter().map(|entry| js::text(g(entry, "name"))).collect() };
    let page = log(&mut f, json!({"limit": 2}));
    assert_eq!((names(&page), page["total"].as_u64()), (vec!["x.ads.example".to_string(), "nas.lan".to_string()], Some(4)));
    assert_eq!((page["entries"][0]["rule"].as_str(), page["entries"][0]["source"].as_str()), (Some("ads"), Some("blocked")));
    let rest = log(&mut f, json!({"limit": 2, "before": page["next"]}));
    assert_eq!((names(&rest).len(), rest["next"].is_null()), (2, true));
    assert_eq!(names(&log(&mut f, json!({"result": "blocked"}))), ["x.ads.example"]);
    assert_eq!(names(&log(&mut f, json!({"search": " ADS "}))), ["x.ads.example"]);
    // By the name of a rule set, which the page knows.
    assert_eq!(names(&log(&mut f, json!({"search": "werbung", "rules": ["ads"]}))), ["x.ads.example"]);
    assert_eq!(names(&log(&mut f, json!({"search": "werbung"}))), Vec::<String>::new());
    assert!(f.h.action("query_log", json!({"result": "bogus"})).unwrap_err().to_string().contains("result must be"));
    let ctx = json!({"kind": "action", "action": {"id": "clear_query_log"}, "payload": {}, "request": {"source": "api", "read_only": true}});
    assert!(f.h.run(veer_plugin::MsgKind::Action, "onAction", ctx).unwrap_err().to_string().contains("read-only"));
    f.h.run(veer_plugin::MsgKind::Action, "onAction", json!({"kind": "action", "action": {"id": "clear_query_log"}, "payload": {}})).unwrap();
    assert_eq!(log(&mut f, json!({}))["total"], 0);
}

#[test]
fn address_events_on_a_listen_interface_bring_the_listeners_in_step() {
    let mut f = fixture();
    f.running();
    f.h.fake.clear_calls();
    assert_eq!(f.h.emit("net.addr", json!({"operation": "update", "interface": "eth9", "address": "10.0.0.1/24"})).unwrap(), 1);
    assert_eq!(f.h.emit("net.link", json!({"operation": "update", "name": "eth9"})).unwrap(), 1);
    assert_eq!(f.h.emit("net.neigh", json!({"operation": "update", "interface": "lo", "address": "127.0.0.9"})).unwrap(), 0, "no subscription");
    // Delivered anyway, a neighbour event on the listen interface is not news.
    let neigh = json!({"topic": "net.neigh", "payload": {"operation": "update", "interface": "lo", "address": "127.0.0.9"}});
    f.h.run(MsgKind::Event, "onNetEvent", json!({"kind": "event", "event": neigh, "events": [neigh]})).unwrap();
    assert!(f.h.fake.timer(ADDRESS_TIMER).is_none());
    assert!(f.h.fake.calls_to("net.link.get").is_empty(), "events only arm the timer");

    assert_eq!(f.h.emit("net.addr", json!({"operation": "update", "interface": "lo", "address": "127.0.0.2/8"})).unwrap(), 1);
    assert_eq!(f.h.fake.timer(ADDRESS_TIMER).unwrap()["delay_ms"], 250);
    f.h.fake.edit_timer(ADDRESS_TIMER, |timer| timer["payload"] = json!({"first": true}));
    f.h.emit("net.link", json!({"operation": "update", "name": "lo"})).unwrap();
    assert_eq!(f.h.fake.timer(ADDRESS_TIMER).unwrap()["payload"], json!({"first": true}), "a burst arms the timer once");

    f.links.lock().unwrap().insert("lo".into(), json!({"ifindex": 1, "addresses": ["127.0.0.1/8", "127.0.0.2/8"]}));
    f.h.fire_timer(ADDRESS_TIMER).unwrap();
    let listeners: Vec<(Value, Value)> = f.status()["listeners"].as_array().unwrap().iter().map(|l| (l["address"].clone(), l["listening"].clone())).collect();
    assert_eq!(listeners, [(json!("127.0.0.1"), json!(true)), (json!("127.0.0.2"), json!(true))]);
    assert_eq!(f.status()["state"], "running");
}

#[test]
fn a_resync_after_lost_events_brings_the_listeners_in_step_only_while_listening() {
    let mut f = fixture();
    f.h.reconcile().unwrap();
    f.h.emit("net.link", json!({"operation": "resync", "reason": "overrun"})).unwrap();
    assert!(f.h.fake.timer(ADDRESS_TIMER).is_none(), "nothing listens while disabled");
    f.running();
    f.h.emit("net.link", json!({"operation": "resync", "reason": "overrun"})).unwrap();
    assert!(f.h.fake.timer(ADDRESS_TIMER).is_some());
}

#[test]
fn an_address_that_cannot_be_bound_is_retried_with_a_growing_delay() {
    let mut f = fixture();
    let holder = UdpSocket::bind(f.address()).unwrap();
    let settings = f.settings(&["lo"]);
    f.write("settings", settings).unwrap();
    let status = f.status();
    assert_eq!(status["state"], "degraded");
    assert_eq!(status["listeners"][0]["listening"], false);
    assert_ne!(status["listeners"][0]["error"], "", "the bind error is reported");
    assert_eq!(f.h.fake.timer(RETRY_TIMER).unwrap()["delay_ms"], 2000);

    f.h.fire_timer(RETRY_TIMER).unwrap();
    assert_eq!(f.h.fake.timer(RETRY_TIMER).unwrap()["delay_ms"], 4000);

    drop(holder);
    f.h.fire_timer(RETRY_TIMER).unwrap();
    assert!(f.h.fake.timer(RETRY_TIMER).is_none());
    assert_eq!(f.status()["state"], "running");
    assert_eq!(f.status()["listeners"][0]["listening"], true);
    assert_eq!(f.ask(2, "nas.lan"), ["192.168.1.10"]);
}

#[test]
fn disabling_stops_the_server_and_deactivation_clears_everything() {
    let mut f = fixture();
    f.running();
    assert!(!f.port_is_free());
    let settings = json!({"enabled": false, "listen_interfaces": ["lo"], "port": f.port});
    f.write("settings", settings).unwrap();
    assert_eq!(f.status()["state"], "disabled");
    assert_eq!(f.status()["listeners"], json!([]));
    assert!(f.h.plugin.service.is_none());
    assert!(f.port_is_free());

    f.running();
    f.h.emit("net.addr", json!({"operation": "update", "interface": "lo"})).unwrap();
    f.h.host.timer_set_timeout(RETRY_TIMER, 2000, &json!({})).unwrap();
    f.h.host.timer_set_timeout(RESTART_TIMER, 1000, &json!({})).unwrap();
    assert_eq!(f.h.fake.timers().len(), 3);
    f.h.deactivate().unwrap();
    assert!(f.h.fake.timers().is_empty());
    assert!(f.h.plugin.service.is_none());
    assert!(f.port_is_free());
}

/// lan_core tells from `interfaces` and `port` whether a LAN is meant to be
/// served here, also while nothing is bound yet or the server is off.
#[test]
fn the_status_names_the_configured_interfaces_and_port_running_or_not() {
    let mut f = fixture();
    let settings = json!({"enabled": true, "listen_interfaces": ["lo", "br-missing"], "port": f.port});
    f.write("settings", settings).unwrap();
    let status = f.status();
    assert_eq!(status["state"], "degraded", "{status}");
    assert_eq!(status["interfaces"], json!(["lo", "br-missing"]));
    assert_eq!(status["port"], f.port);

    let settings = json!({"enabled": false, "listen_interfaces": ["lo"], "port": 5353});
    f.write("settings", settings).unwrap();
    let status = f.status();
    assert_eq!(status["state"], "disabled");
    assert_eq!(status["interfaces"], json!(["lo"]));
    assert_eq!(status["port"], 5353);
}

#[test]
fn deactivation_writes_the_disabled_status_once() {
    let mut f = fixture();
    f.running();
    f.h.deactivate().unwrap();
    let status = f.status();
    assert_eq!(status["state"], "disabled", "{status}");
    assert_eq!(status["listeners"], json!([]));
    assert_eq!(status["interfaces"], json!(["lo"]));
    assert_eq!(status["port"], f.port);
    let record = f.h.fake.record("status", RECORD_KEY).unwrap();
    assert_eq!(record["enabled"], true);

    // Unchanged, it is not written again.
    f.h.fake.clear_calls();
    f.h.deactivate().unwrap();
    assert!(f.h.fake.calls_to("resources.set").is_empty());

    // Settings that cannot be read still end in a disabled status.
    let mut f = fixture();
    f.running();
    f.h.fake.put_record("settings", RECORD_KEY, json!({"enabled": true, "listen_interfaces": "lo"}), true);
    f.h.deactivate().unwrap();
    assert_eq!(f.status()["state"], "disabled");
    assert_eq!(f.status()["interfaces"], json!([]));
}

/// Other plugins find the server with `plugins.services.resolve`; the host
/// lists only enabled, running providers.
#[test]
fn the_manifest_offers_the_status_as_the_dns_resolver_service() {
    let manifest: Value = include_str!("../plugin.json").parse().unwrap();
    let services = js::array(&manifest["control"]["register"]["services"]);
    assert_eq!(services.len(), 1);
    assert_eq!(services[0]["id"], "dns.resolver");
    assert_eq!(services[0]["version"], "1.0.0");
    assert_eq!(services[0]["resources"], json!(["status"]));
    let features = js::array(&manifest["compatibility"]["features"]);
    assert!(features.contains(&json!("control.typed_services.v1")), "a plugin with services needs the feature");
    assert!(js::array(&manifest["control"]["permissions"]).contains(&json!("plugin.register")));
}

#[test]
fn the_status_record_is_written_only_when_it_changes() {
    let mut f = fixture();
    f.running();
    f.h.fake.clear_calls();
    f.h.reconcile().unwrap();
    assert!(f.h.fake.calls_to("resources.set").is_empty(), "{:?}", f.h.fake.calls());
    assert_eq!(f.ask(3, "nas.lan"), ["192.168.1.10"], "the server kept running through the reconcile");

    f.h.fake.put_record("hosts", "nas2.lan", json!({"name": "nas2.lan", "addresses": ["192.168.1.11"]}), true);
    f.apply("hosts").unwrap();
    assert_eq!(f.h.fake.calls_to("resources.set").len(), 1);
    assert_eq!(f.status()["hosts"], 2);
    assert_eq!(f.ask(4, "nas2.lan"), ["192.168.1.11"]);
}

impl Fixture {
    /// Ends the service thread with a panic and returns the wake payload it
    /// posted, the one the host hands back as an `onWake` message.
    fn crash(&mut self) -> Value {
        let service = self.h.plugin.service.as_ref().expect("a running service");
        let posted = self.h.fake.posts().len();
        service.send(Control::Panic).unwrap();
        let until = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while self.h.fake.posts().len() == posted || service.is_running() {
            assert!(std::time::Instant::now() < until, "the service did not end");
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        self.h.fake.posts()[posted].clone()
    }

    fn wake(&mut self, payload: Value) {
        self.h.run(MsgKind::Wake, "onWake", json!({"kind": "wake", "payload": payload})).unwrap();
    }
}

#[test]
fn a_service_that_ends_is_started_again_after_a_delay_that_grows() {
    let mut f = fixture();
    f.running();
    for restart in 1..=4u64 {
        let payload = f.crash();
        assert_eq!((&payload["service"], &payload["event"], &payload["message"]), (&json!("dns"), &json!("panicked"), &json!("told to panic")));
        assert!(f.port_is_free(), "the ended service let go of its sockets");
        f.wake(payload);
        assert!(f.h.plugin.service.is_none());
        let delay = if restart <= 3 { 1000 } else { 30000 };
        assert_eq!(f.h.fake.timer(RESTART_TIMER).unwrap()["delay_ms"], delay, "restart {restart}");

        f.h.fire_timer(RESTART_TIMER).unwrap();
        assert!(f.h.plugin.service.as_ref().is_some_and(|service| service.is_running()));
        assert_eq!(f.status()["state"], "running", "{}", f.status());
        assert_eq!(f.status()["restarts"], restart);
        assert_eq!(f.ask(restart as u16, "nas.lan"), ["192.168.1.10"]);
    }

    // A wake about another service, or one that comes while the service
    // runs, changes nothing.
    f.h.fake.remove_timer(RESTART_TIMER);
    f.wake(json!({"service": "other", "event": "exited", "message": ""}));
    f.wake(json!({"service": "dns", "event": "exited", "message": ""}));
    assert!(f.h.fake.timer(RESTART_TIMER).is_none());
    assert_eq!(f.status()["restarts"], 4);
    assert_eq!(f.ask(9, "nas.lan"), ["192.168.1.10"]);
}

#[test]
fn hardening_validation_utf8_blob_key_overflow_and_read_only() {
    // 1. Multi-byte UTF-8 key never panics in blob_key and respects 64-byte bound.
    let long_utf8 = "广告规则".repeat(12);
    let bkey = lists::blob_key(&long_utf8);
    assert!(bkey.len() <= 64 && bkey.starts_with("list-"));

    // 2. content_range rejects invalid total < last + 1 and u64::MAX ranges safely.
    assert!(lists::content_range("bytes 0-100/50").is_none());
    assert!(lists::content_range("bytes 0-18446744073709551615/10").is_none());
    assert_eq!(lists::content_range("bytes 0-9/10"), Some((0, 9, Some(10))));
    assert_eq!(lists::resolve_url("https://a.example/dir/list.txt?v=1", "?v=2#frag").as_deref(), Some("https://a.example/dir/list.txt?v=2"));

    // 3. valid_url rejects malformed authorities & bad ports.
    for bad in ["http://:80/list", "http://[]/list", "http://[fe80::1/list", "http://a.example:99999/list", "http://2001:db8::1/list", "https://a.example/x#y"] {
        assert!(!config::valid_url(bad), "{bad}");
    }
    for good in ["https://lists.example/ads.txt", "http://[2001:db8::1]:8080/list", "http://192.0.2.1/list?k=1"] {
        assert!(config::valid_url(good), "{good}");
    }

    // 4. IPv4-mapped IPv6 addresses are unwrapped in parse_server and hosts.
    for bad in ["::ffff:0.0.0.0", "::ffff:224.0.0.1", "::ffff:255.255.255.255"] {
        assert!(config::parse_server(bad).is_err(), "{bad}");
    }
    assert!(config::Settings::from_record(&json!({"listen_interfaces": [123]})).is_err());
    let (hosts, problems) = config::hosts_from_records(&[
        json!({"key": "b", "enabled": true, "data": {"name": "b.lan", "addresses": ["192.168.1.50"]}}),
        json!({"key": "a", "enabled": true, "data": {"name": "a.lan", "addresses": ["192.168.1.50"]}}),
        json!({"key": "c", "enabled": true, "data": {"name": "c.lan", "addresses": "192.168.1.51"}}),
        json!({"key": "d", "enabled": true, "data": {"name": "d.lan", "addresses": ["::ffff:0.0.0.0"]}}),
    ]);
    assert_eq!(problems.len(), 2);
    let ptr_name = wire::name_from_text("50.1.168.192.in-addr.arpa").unwrap();
    let Some(wire::LocalData::Ptr(ptr_wire)) = hosts.answer(&ptr_name, wire::TYPE_PTR) else {
        panic!("expected deterministic PTR answer");
    };
    assert_eq!(ptr_wire, wire::name_from_text("a.lan").unwrap().as_slice());

    // 5. read_blob rejects oversized header counts without OOM.
    let fake = FakeHost::new();
    let mut bad_header = Vec::new();
    bad_header.extend_from_slice(rules::BLOB_MAGIC);
    bad_header.extend_from_slice(&(crate::formats::MAX_ENTRIES as u32 + 1).to_le_bytes());
    bad_header.extend_from_slice(&0u32.to_le_bytes());
    bad_header.extend_from_slice(&0u32.to_le_bytes());
    let hex_hdr = lists::hex_encode(&bad_header);
    fake.adapter("blob.read", move |_| Ok(json!({"payload_hex": hex_hdr, "eof": true, "blob": {"bytes": 16}})));
    assert!(lists::read_blob(&fake.host(), "list-bad").unwrap_err().contains("limit"));

    // 6. Read-only mode blocks flush_cache and refresh_lists while allowing status and lookup (with blank type defaulting to A).
    let mut f = fixture();
    f.running();
    let run_ro = |f: &mut Fixture, id: &str, payload: Value| {
        let ctx = json!({"kind": "action", "action": {"id": id}, "payload": payload, "request": {"source": "api", "read_only": true}});
        f.h.run(veer_plugin::MsgKind::Action, "onAction", ctx)
    };
    assert!(run_ro(&mut f, "flush_cache", json!({})).unwrap_err().to_string().contains("read-only"));
    assert!(run_ro(&mut f, "refresh_lists", json!({})).unwrap_err().to_string().contains("read-only"));
    assert!(run_ro(&mut f, "status", json!({})).is_ok());
    let Outcome::Value(found) = run_ro(&mut f, "lookup", json!({"name": "nas.lan", "type": "   "})).unwrap() else {
        panic!("expected lookup value");
    };
    assert_eq!(found["type"], "A");
    assert_eq!(found["answers"][0]["data"], "192.168.1.10");
}

#[path = "list_tests.rs"]
mod list_tests;

/// The service gets vpn_core's maps while a group is marked, and the new
/// ones when vpn_core says they changed.
#[test]
fn a_marked_group_follows_the_maps_vpn_core_shares() {
    let mut f = fixture();
    let shared: Arc<Mutex<Option<[MemoryMap; 2]>>> = Arc::new(Mutex::new(None));
    let maps = shared.clone();
    f.h.fake.adapter("ebpf.mapOpen", move |args| {
        assert_eq!((&args[0], &args[2]), (&json!("vpn_steer"), &json!({"plugin": "vpn_core"})));
        let maps = maps.lock().unwrap();
        let maps = maps.as_ref().ok_or("ebpf.mapOpen: vpn_core does not share it".to_string())?;
        Ok(maps[(args[1] == "steer_proxy_v6") as usize].reply())
    });
    let state = |f: &mut Fixture| {
        let reply = f.h.query("status", json!({}));
        (reply["exits"]["state"].as_str().unwrap().to_string(), reply["stats"]["exits"]["held"].clone())
    };
    f.running();
    assert_eq!(state(&mut f), ("off".into(), Value::Null));
    assert!(f.h.fake.calls_to("ebpf.mapOpen").is_empty(), "nobody asks for the maps without a marked group");

    f.h.fake.put_record("upstreams", "abroad", json!({"servers": [UNUSED_UPSTREAM], "through_exit": true}), true);
    f.apply("upstreams").unwrap();
    assert_eq!(state(&mut f), ("unsupported".into(), Value::Null));
    assert_eq!(f.status()["groups"][1]["through_exit"], true);
    assert_eq!(f.status()["state"], "running", "names resolve all the same");

    f.h.fake.set_available_features(&["ebpf.map_share.v1"]);
    f.apply("upstreams").unwrap();
    assert_eq!(state(&mut f), ("waiting".into(), Value::Null));

    let pair = || [MemoryMap::new(4, 8, 16), MemoryMap::new(16, 8, 16)];
    let changed = |f: &mut Fixture, maps: Option<[MemoryMap; 2]>| {
        *shared.lock().unwrap() = maps;
        assert_eq!(f.h.emit("plugin.vpn_core.proxy_addresses", json!({"shared": true})).unwrap(), 1);
    };
    let first = pair();
    first[0].open().put(&[192, 0, 2, 1], &u64::MAX.to_ne_bytes()).unwrap();
    changed(&mut f, Some(first));
    assert_eq!(state(&mut f), ("active".into(), json!(1)));
    changed(&mut f, Some(pair()));
    assert_eq!(state(&mut f), ("active".into(), json!(0)), "other maps");
    changed(&mut f, None);
    assert_eq!(state(&mut f), ("waiting".into(), Value::Null));

    f.h.fake.edit_record("upstreams", "abroad", |data| data["through_exit"] = json!("yes"));
    assert_eq!(f.apply("upstreams").unwrap_err().to_string(), "upstream group abroad: through_exit must be true or false, not \"yes\"");
}

/// The lookup says what became of the addresses of a name that belongs
/// behind an exit, whether the answer is new or from the cache.
#[test]
fn a_lookup_tells_whether_the_addresses_are_kept_behind_the_exit() {
    let upstream = UdpSocket::bind("127.0.0.1:0").unwrap();
    let address = upstream.local_addr().unwrap().to_string();
    std::thread::spawn(move || {
        let mut buffer = [0u8; 1500];
        while let Ok((size, from)) = upstream.recv_from(&mut buffer) {
            let query = &buffer[..size];
            let addresses: &[[u8; 4]] = if crate::wire::parse_query(query).unwrap().qtype == TYPE_A { &[[192, 0, 2, 1], [192, 0, 2, 2]] } else { &[] };
            let _ = upstream.send_to(&crate::wire::testing::a_response(query, 300, addresses), from);
        }
    });
    let mut f = fixture();
    let shared: Arc<Mutex<Option<[MemoryMap; 2]>>> = Arc::new(Mutex::new(None));
    let maps = shared.clone();
    f.h.fake.adapter("ebpf.mapOpen", move |args| {
        let maps = maps.lock().unwrap();
        Ok(maps.as_ref().ok_or("vpn_core does not share it".to_string())?[(args[1] == "steer_proxy_v6") as usize].reply())
    });
    f.h.fake.put_record("upstreams", "default", json!({"servers": [address]}), true);
    f.h.fake.put_record("upstreams", "abroad", json!({"servers": [address], "through_exit": true}), true);
    f.h.fake.put_record("rules", "abroad", json!({"action": "forward", "upstream": "abroad", "domains": ["abroad.example"]}), true);
    f.running();
    let lookup = |f: &mut Fixture, name: &str, qtype: &str| {
        let found = f.h.query("lookup", json!({"name": name, "type": qtype}));
        (found["source"].as_str().unwrap().to_string(), found["through_exit"].clone())
    };

    // Nothing to say about the other names.
    assert_eq!(lookup(&mut f, "www.example", "A"), ("upstream".into(), Value::Null));
    assert_eq!(lookup(&mut f, "www.example", "A"), ("cache".into(), Value::Null));
    assert_eq!(lookup(&mut f, "nas.lan", "A"), ("hosts".into(), Value::Null));

    let says = |state: &str, addresses: u32, kept: u32| json!({"state": state, "addresses": addresses, "kept": kept, "error": ""});
    assert_eq!(lookup(&mut f, "a.abroad.example", "A"), ("upstream".into(), says("unsupported", 2, 0)));
    f.h.fake.set_available_features(&["ebpf.map_share.v1"]);
    f.apply("upstreams").unwrap();
    assert_eq!(lookup(&mut f, "a.abroad.example", "A"), ("cache".into(), says("waiting", 2, 0)));

    // With the maps there, also for the answer given before them.
    *shared.lock().unwrap() = Some([MemoryMap::new(4, 8, 16), MemoryMap::new(16, 8, 16)]);
    f.h.emit("plugin.vpn_core.proxy_addresses", json!({"shared": true})).unwrap();
    assert_eq!(lookup(&mut f, "a.abroad.example", "A"), ("cache".into(), says("kept", 2, 2)));
    assert_eq!(lookup(&mut f, "b.abroad.example", "A"), ("upstream".into(), says("kept", 2, 2)));
    assert_eq!(lookup(&mut f, "b.abroad.example", "TXT"), ("upstream".into(), says("no_address", 0, 0)));

    // A full map lets go of the address that ends first: no failure.
    *shared.lock().unwrap() = Some([MemoryMap::new(4, 8, 1), MemoryMap::new(16, 8, 1)]);
    f.h.emit("plugin.vpn_core.proxy_addresses", json!({"shared": true})).unwrap();
    assert_eq!(lookup(&mut f, "a.abroad.example", "A"), ("cache".into(), says("partly", 2, 1)));
}
