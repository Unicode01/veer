//! When a profile is looked at, and what the provider hears of it.

use std::sync::{Arc, Mutex};

use veer_plugin::testing::Harness;
use veer_plugin::{json, MsgKind, Value};

use crate::store_tests::Store;
use crate::tests::{webhook, TestEnv};
use crate::{Ddns, CLOCK_SHIFT_MS, EVENT_TIMER, PERIODIC_TIMER, SYNC_WORK_HANDLER, WORK_DONE_TIMER};

/// A profile whose address a check service tells.
fn over_http(interface: &str, ip_version: &str, interval_seconds: u64) -> Value {
    let mut data = webhook(interface, ip_version, interval_seconds);
    data["source_mode"] = json!("http");
    data["wan_id"] = json!("wan1");
    data
}

/// The network of a test: a check service that says `addresses` (IPv4, IPv6)
/// and a provider. What each was asked is in `asked` and `sent`.
struct Net {
    env: TestEnv,
    addresses: Arc<Mutex<[Result<String, String>; 2]>>,
    asked: Arc<Mutex<Vec<String>>>,
    sent: Arc<Mutex<Vec<String>>>,
}

impl Net {
    fn new(enable_worker: bool) -> Self {
        let net = Net {
            env: TestEnv::new(enable_worker),
            addresses: Arc::new(Mutex::new([Ok("9.9.9.9".into()), Ok("2606:4700::9".into())])),
            asked: Arc::default(),
            sent: Arc::default(),
        };
        let (addresses, asked, sent) = (net.addresses.clone(), net.asked.clone(), net.sent.clone());
        net.env.set_http(move |req| {
            let url = req["url"].as_str().unwrap();
            let Some(host) = url.strip_prefix("https://api").and_then(|rest| rest.strip_suffix(".ipify.org")) else {
                sent.lock().unwrap().push(url.rsplit('=').next().unwrap().replace("%3A", ":"));
                return Ok(json!({"status_code": 200, "body_text": "ok"}));
            };
            asked.lock().unwrap().push(format!("{} v{}", req["interface"].as_str().unwrap(), if host == "6" { 6 } else { 4 }));
            let answer = addresses.lock().unwrap()[usize::from(host == "6")].clone();
            answer.map(|ip| json!({"status_code": 200, "body_text": ip}))
        });
        net
    }

    fn says(&self, v4: Result<&str, &str>) {
        self.addresses.lock().unwrap()[0] = v4.map(str::to_string).map_err(str::to_string);
    }

    fn asked(&self) -> usize {
        std::mem::take(&mut *self.asked.lock().unwrap()).len()
    }

    fn sent(&self) -> Vec<String> {
        std::mem::take(&mut *self.sent.lock().unwrap())
    }

    /// The wait for the next pass in seconds: the test's own time counts too.
    fn wait(&self) -> u64 {
        self.env.fake.timer(PERIODIC_TIMER).map(|timer| timer["delay_ms"].as_u64().unwrap().div_ceil(1000)).unwrap_or(0)
    }

    fn pass_after(&self, h: &mut Harness<Ddns>, seconds: u64) {
        self.env.fake.advance_ms(seconds * 1000);
        h.fire_timer(PERIODIC_TIMER).unwrap();
    }

    fn jobs(&self) -> Vec<Value> {
        std::mem::take(&mut *self.env.dispatched.lock().unwrap()).into_iter().map(|(_, _, payload)| payload).collect()
    }

    fn put(&self, key: &str, data: Value) {
        self.env.fake.put_record("profiles", key, data, true);
    }
}

fn run_job(h: &mut Harness<Ddns>, job: &Value) {
    h.run(MsgKind::Event, SYNC_WORK_HANDLER, json!({"payload": job})).unwrap();
    h.fire_timer(WORK_DONE_TIMER).unwrap();
}

#[test]
fn an_interval_that_ends_with_the_same_address_writes_nothing() {
    for data in [webhook("eth0", "ipv4", 300), over_http("eth0", "ipv4", 300)] {
        let net = Net::new(true);
        let store = Store::of(&net.env);
        net.env.set_link("eth0", &["9.9.9.9/24"], true);
        net.put("wh", data);
        let mut h = net.env.harness();
        h.reconcile().unwrap();
        run_job(&mut h, &net.jobs()[0]);
        assert_eq!(net.sent(), ["9.9.9.9"]);
        assert!(net.asked() <= 1, "the job has the address with it");
        store.writes();

        let looked_at = |h: &mut Harness<Ddns>| h.query("status", json!({}))["profiles"][0]["last_check_at"].as_u64().unwrap();
        let before = looked_at(&mut h);
        CLOCK_SHIFT_MS.with(|c| c.set(300_000));
        net.pass_after(&mut h, 300);
        assert!(net.jobs().is_empty());
        assert_eq!(store.writes(), Vec::<String>::new());
        assert_eq!(net.wait(), 300);
        assert!(looked_at(&mut h) >= before + 300_000, "the page has the time of the last check");
        CLOCK_SHIFT_MS.with(|c| c.set(0));

        net.env.set_link("eth0", &["9.9.9.8/24"], true);
        net.says(Ok("9.9.9.8"));
        net.pass_after(&mut h, 300);
        run_job(&mut h, &net.jobs()[0]);
        assert_eq!(net.sent(), ["9.9.9.8"]);
    }
}

#[test]
fn a_clock_that_is_set_back_stops_nothing() {
    let net = Net::new(false);
    net.put("wh", over_http("eth0", "ipv4", 300));
    CLOCK_SHIFT_MS.with(|c| c.set(8 * 3_600_000));
    let mut h = net.env.harness();
    h.reconcile().unwrap();
    assert_eq!(net.sent(), ["9.9.9.9"]);
    CLOCK_SHIFT_MS.with(|c| c.set(0));
    h.reconcile().unwrap();
    assert!((1..=300).contains(&net.wait()), "{}", net.wait());
    net.says(Ok("9.9.9.8"));
    net.pass_after(&mut h, 300);
    assert_eq!(net.sent(), ["9.9.9.8"]);

    // The same for an instance that has only what was stored.
    CLOCK_SHIFT_MS.with(|c| c.set(8 * 3_600_000));
    net.says(Ok("9.9.9.7"));
    net.pass_after(&mut h, 300);
    CLOCK_SHIFT_MS.with(|c| c.set(0));
    let mut fresh = net.env.harness();
    fresh.reconcile().unwrap();
    assert!((1..=300).contains(&net.wait()), "{}", net.wait());
}

#[test]
fn a_failed_address_check_backs_off_and_writes_nothing() {
    let net = Net::new(false);
    let store = Store::of(&net.env);
    net.says(Err("read udp 10.0.0.1:1: i/o timeout"));
    net.put("wh", over_http("eth0", "ipv4", 0));
    let mut h = net.env.harness();
    h.reconcile().unwrap();
    assert_eq!(net.env.fake.data("status", "wh")["state"], "waiting_ip");
    assert_eq!(store.writes(), ["status/wh"]);
    for (port, wait) in [15, 30, 60, 120, 240, 480, 900, 900].into_iter().enumerate() {
        assert_eq!((net.asked(), net.wait()), (1, wait));
        // Other passes do not ask it again, nor put it off.
        h.reconcile().unwrap();
        assert_eq!((net.asked(), net.wait()), (0, wait));
        net.says(Err(&format!("read udp 10.0.0.1:{port}: i/o timeout")));
        net.pass_after(&mut h, wait);
        let shown = h.query("status", json!({}))["profiles"][0]["last_error"].to_string();
        assert!(shown.contains(&format!("10.0.0.1:{port}:")), "{shown}");
        assert_eq!(store.writes(), Vec::<String>::new());
    }
    assert!(store.kv.lock().unwrap().is_empty(), "the provider did not fail");

    net.says(Ok("9.9.9.9"));
    net.pass_after(&mut h, 900);
    assert_eq!(net.sent(), ["9.9.9.9"]);
    assert_eq!(net.env.fake.data("status", "wh")["state"], "synced");
    assert_eq!(net.wait(), 0, "only events from here on");

    // An event starts at the beginning again.
    net.says(Err("no route"));
    for wait in [15, 15] {
        h.emit("net.addr", json!({"operation": "add", "interface": "eth0"})).unwrap();
        h.fire_timer(EVENT_TIMER).unwrap();
        assert_eq!(net.wait(), wait);
    }
}

#[test]
fn a_check_that_failed_for_one_address_family_is_repeated() {
    for (interval, waits) in [(60, [15, 30, 60, 60]), (0, [15, 30, 60, 120])] {
        let net = Net::new(false);
        net.addresses.lock().unwrap()[1] = Err("i/o timeout".into());
        net.put("wh", over_http("eth0", "both", interval));
        let mut h = net.env.harness();
        h.reconcile().unwrap();
        assert_eq!(net.sent(), ["9.9.9.9"], "the other one does not wait for it");
        for wait in waits {
            assert_eq!(net.wait(), wait);
            net.pass_after(&mut h, wait);
        }
        net.addresses.lock().unwrap()[1] = Ok("2606:4700::9".into());
        net.pass_after(&mut h, 240);
        assert_eq!(net.sent(), ["2606:4700::9"]);
        assert_eq!(net.wait(), interval);
    }
}

/// A webhook does not say what its record has: it is sent an address again
/// only after a failure, and a service may take a repeated one for abuse.
#[test]
fn a_failed_update_of_one_address_family_does_not_repeat_the_other() {
    let net = Net::new(false);
    let store = Store::of(&net.env);
    let refuse = Arc::new(Mutex::new(true));
    let (sent, refused) = (net.sent.clone(), refuse.clone());
    net.env.set_http(move |req| {
        let ip = req["url"].as_str().unwrap().rsplit('=').next().unwrap().replace("%3A", ":");
        let status = if ip.contains(':') && *refused.lock().unwrap() { 500 } else { 200 };
        sent.lock().unwrap().push(ip);
        Ok(json!({"status_code": status, "body_text": ""}))
    });
    net.env.set_link("eth0", &["9.9.9.9/24", "2606:4700::9/64"], true);
    net.put("wh", webhook("eth0", "both", 300));
    let mut h = net.env.harness();
    h.reconcile().unwrap();
    assert_eq!(net.sent(), ["9.9.9.9", "2606:4700::9"]);
    net.pass_after(&mut h, net.wait());
    assert_eq!(net.sent(), ["2606:4700::9"]);

    // The state of an earlier version does not say which family failed.
    store.kv.lock().unwrap().get_mut("ddns_state_wh").unwrap().as_object_mut().unwrap().remove("failed_families");
    net.pass_after(&mut h, net.wait());
    assert_eq!(net.sent(), ["9.9.9.9", "2606:4700::9"]);

    *refuse.lock().unwrap() = false;
    net.pass_after(&mut h, net.wait());
    assert_eq!(net.sent(), ["2606:4700::9"]);
    assert_eq!(net.env.fake.data("status", "wh")["state"], "synced");
    net.pass_after(&mut h, 300);
    assert!(net.sent().is_empty());
}

/// Behind another router nothing here tells that its line is back.
#[test]
fn the_end_of_an_outage_is_found_within_the_interval() {
    let net = Net::new(false);
    net.says(Err("i/o timeout"));
    net.put("wh", over_http("eth0", "ipv4", 60));
    let mut h = net.env.harness();
    h.reconcile().unwrap();
    for wait in [15, 30, 60, 60, 60] {
        assert_eq!((net.asked(), net.wait()), (1, wait));
        net.pass_after(&mut h, wait);
    }
    net.says(Ok("9.9.9.8"));
    net.pass_after(&mut h, 60);
    assert_eq!(net.sent(), ["9.9.9.8"]);
}

/// The host drops what a handler asked for when the plugin's process ends in
/// it, and repeats only an interval by itself.
#[test]
fn the_timer_of_the_next_pass_outlives_a_lost_one() {
    let net = Net::new(false);
    net.put("wh", over_http("eth0", "ipv4", 300));
    let kind = || net.env.fake.timer(PERIODIC_TIMER).map(|timer| timer["kind"].as_str().unwrap().to_string());
    let mut h = net.env.harness();
    h.reconcile().unwrap();
    assert_eq!((kind().as_deref(), net.wait()), (Some("interval"), 300));
    net.pass_after(&mut h, 300);
    assert_eq!((kind().as_deref(), net.wait()), (Some("interval"), 300));

    net.put("wh", over_http("eth0", "ipv4", 0));
    net.pass_after(&mut h, 300);
    assert_eq!(kind(), None, "only events from here on");

    // What was due during a pass is not repeated in a hurry.
    let clock = net.env.fake.clone();
    net.env.set_http(move |_req| {
        clock.advance_ms(70_000);
        Err("i/o timeout".into())
    });
    net.put("wh", webhook("eth0", "ipv4", 60));
    net.env.set_link("eth0", &["9.9.9.8/24"], true);
    h.reconcile().unwrap();
    assert_eq!(net.env.fake.timer(PERIODIC_TIMER).unwrap()["delay_ms"], 1000);
}

#[test]
fn an_address_check_without_an_interface_waits_for_the_wan() {
    let net = Net::new(false);
    net.put("wh", over_http("", "ipv4", 0));
    let mut h = net.env.harness();
    h.reconcile().unwrap();
    assert_eq!(net.env.fake.data("status", "wh")["state"], "waiting_ip");
    assert_eq!(net.wait(), 15);
    net.env.set_wan("wan1", json!({"usable": true, "local_interface": "ppp0"}));
    h.emit("resource.changed", json!({"plugin_id": "wan_core", "resource_id": "status", "key": "wan1"})).unwrap();
    h.fire_timer(EVENT_TIMER).unwrap();
    assert_eq!(*net.asked.lock().unwrap(), ["ppp0 v4"]);
    assert_eq!(net.sent(), ["9.9.9.9"]);
}

#[test]
fn a_check_service_is_asked_only_when_it_may_have_something_new() {
    let net = Net::new(false);
    net.env.set_link("eth0", &["9.9.9.9/24"], true);
    net.put("often", webhook("eth0", "ipv4", 60));
    net.put("rare", over_http("eth1", "both", 3600));
    let mut wan = over_http("", "ipv4", 0);
    net.put("wan", wan.clone());
    net.put("no-credentials", json!({"provider": "aliyun", "domain": "example.com", "source_mode": "http", "interface": "eth1"}));
    net.env.set_wan("wan1", json!({"usable": true, "local_interface": "ppp0"}));
    let mut h = net.env.harness();
    h.reconcile().unwrap();
    assert_eq!(net.asked(), 3);
    for _ in 0..59 {
        net.pass_after(&mut h, 60);
        assert_eq!(net.asked(), 0);
    }
    net.pass_after(&mut h, 60);
    assert_eq!(net.asked(), 2, "its own interval");

    let mut after = |topic: &str, payload: Value| {
        h.emit(topic, payload).unwrap();
        if net.env.fake.timer(EVENT_TIMER).is_some() {
            h.fire_timer(EVENT_TIMER).unwrap();
        }
        net.asked()
    };
    assert_eq!(after("net.addr", json!({"operation": "add", "interface": "eth0"})), 0);
    assert_eq!(after("net.addr", json!({"operation": "add", "interface": "veer-other"})), 0);
    assert_eq!(after("net.addr", json!({"operation": "add", "interface": "eth1"})), 2);
    assert_eq!(after("net.link", json!({"operation": "update", "name": "ppp0"})), 1);
    assert_eq!(after("net.addr", json!({"operation": "resync"})), 3);
    let status_of = |plugin: &str, key: &str| json!({"plugin_id": plugin, "resource_id": "status", "key": key});
    assert_eq!(after("resource.changed", status_of("wan_core", "wan2")), 0);
    assert_eq!(after("resource.changed", status_of("vpn_core", "wan1")), 0);
    assert_eq!(after("resource.changed", status_of("wan_core", "wan1")), 1);

    // What the user does.
    wan["ip_check_url_v4"] = json!("https://api4.ipify.org");
    net.put("wan", wan);
    h.reconcile().unwrap();
    assert_eq!(net.asked(), 1, "another profile");
    h.action("set_credentials", json!({"key": "wan", "secret_token": "tok-1234"})).unwrap();
    assert_eq!(net.asked(), 1, "other credentials");
    h.action("trigger_update", json!({"key": "wan"})).unwrap();
    assert_eq!(net.asked(), 1);
    h.action("trigger_update", json!({"force": false})).unwrap();
    assert_eq!(net.asked(), 3);
}

/// The profiles usually have the interface and the service in common.
#[test]
fn profiles_share_the_answers_of_a_pass() {
    let net = Net::new(false);
    for n in 0..4 {
        net.put(&format!("p{n}"), over_http("eth0", "both", 300));
    }
    net.addresses.lock().unwrap()[1] = Err("i/o timeout".into());
    let mut h = net.env.harness();
    h.reconcile().unwrap();
    assert_eq!(*net.asked.lock().unwrap(), ["eth0 v4", "eth0 v6"]);
    assert_eq!(net.sent().len(), 4);
    net.asked();
    net.put("p4", over_http("eth1", "both", 300));
    h.reconcile().unwrap();
    assert_eq!(*net.asked.lock().unwrap(), ["eth1 v4", "eth1 v6"]);
}

#[test]
fn a_waiting_profile_causes_no_pass_after_the_job_of_another() {
    let net = Net::new(true);
    net.env.set_link("eth0", &["9.9.9.9/24"], true);
    net.env.set_link("eth1", &["9.9.9.8/24"], true);
    net.put("a", webhook("eth0", "ipv4", 300));
    net.put("b", webhook("eth1", "ipv4", 60));
    let mut h = net.env.harness();
    h.reconcile().unwrap();
    run_job(&mut h, &net.jobs()[0]);
    run_job(&mut h, &net.jobs()[0]);

    net.env.set_link("eth1", &[], true);
    net.env.set_link("eth0", &["9.9.9.7/24"], true);
    CLOCK_SHIFT_MS.with(|c| c.set(120_000));
    net.pass_after(&mut h, 120);
    assert_eq!(net.env.fake.data("status", "b")["state"], "waiting_ip");
    run_job(&mut h, &net.jobs()[0]);
    CLOCK_SHIFT_MS.with(|c| c.set(0));
    assert_eq!(net.wait(), 60);
}

#[test]
fn a_profile_that_is_switched_off_in_the_queue_is_not_updated() {
    // Switched off, without credentials or without an address.
    for change in 0..3 {
        let net = Net::new(true);
        net.env.set_link("eth0", &["9.9.9.9/24"], true);
        net.env.set_link("eth1", &["9.9.9.8/24"], true);
        net.put("a", webhook("eth0", "ipv4", 300));
        net.put("b", webhook("eth1", "ipv4", 300));
        let mut h = net.env.harness();
        h.reconcile().unwrap();
        let job = net.jobs();
        assert_eq!(job.len(), 1);
        match change {
            0 => net.env.fake.put_record("profiles", "b", webhook("eth1", "ipv4", 300), false),
            1 => net.put("b", json!({"provider": "aliyun", "domain": "example.com", "source_mode": "interface", "interface": "eth1"})),
            _ => net.env.set_link("eth1", &[], true),
        }
        h.reconcile().unwrap();
        run_job(&mut h, &job[0]);
        assert!(net.jobs().is_empty(), "{change}");
        assert_eq!(net.env.fake.data("status", "b")["state"], ["disabled", "waiting_credentials", "waiting_ip"][change]);
    }
}

#[test]
fn a_profile_that_is_switched_off_while_its_job_runs_stays_off() {
    let net = Net::new(true);
    net.env.set_link("eth0", &["9.9.9.9/24"], true);
    net.put("a", webhook("eth0", "ipv4", 300));
    let mut h = net.env.harness();
    h.reconcile().unwrap();
    net.env.fake.put_record("profiles", "a", webhook("eth0", "ipv4", 300), false);
    h.reconcile().unwrap();
    run_job(&mut h, &net.jobs()[0]);
    assert_eq!(net.env.fake.data("status", "a")["state"], "disabled");
    assert_eq!(net.wait(), 0);

    h.action("trigger_update", json!({"key": "a"})).unwrap();
    assert_eq!(net.sent().len(), 2, "the user can still ask for an update");
    assert_eq!(net.env.fake.data("status", "a")["state"], "disabled");
    assert_eq!(net.wait(), 0);
}

/// The job tells what it sent, which is not what there is by then.
#[test]
fn an_address_that_goes_away_while_its_job_runs_is_not_shown_as_synced() {
    let net = Net::new(true);
    net.env.set_link("eth0", &["9.9.9.9/24"], true);
    net.put("a", webhook("eth0", "ipv4", 300));
    let mut h = net.env.harness();
    h.reconcile().unwrap();
    h.run(MsgKind::Event, SYNC_WORK_HANDLER, json!({"payload": net.jobs()[0]})).unwrap();
    net.env.set_link("eth0", &[], true);
    h.reconcile().unwrap();
    assert_eq!(net.env.fake.data("status", "a")["state"], "waiting_ip");
    h.fire_timer(WORK_DONE_TIMER).unwrap();
    h.fire_timer(EVENT_TIMER).unwrap();
    let status = net.env.fake.data("status", "a");
    assert_eq!((status["state"].as_str(), status["last_ipv4"].as_str()), (Some("waiting_ip"), Some("9.9.9.9")));
}

/// The address went away between the pass and the job.
#[test]
fn a_job_without_an_address_is_no_failure_of_the_provider() {
    let net = Net::new(true);
    let store = Store::of(&net.env);
    net.env.set_link("eth0", &["9.9.9.9/24"], true);
    net.put("a", webhook("eth0", "ipv4", 300));
    let mut h = net.env.harness();
    h.reconcile().unwrap();
    net.env.set_link("eth0", &[], true);
    run_job(&mut h, &net.jobs()[0]);
    let status = net.env.fake.data("status", "a");
    assert_eq!((status["state"].as_str(), status["consecutive_failures"].as_u64()), (Some("waiting_ip"), Some(0)));
    assert!(store.kv.lock().unwrap().is_empty());
}
