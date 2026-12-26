//! What the plugin stores, on a host that refuses what the real one refuses.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use veer_plugin::{json, MsgKind, Value};

use crate::message::json_len;
use crate::tests::{webhook, TestEnv};
use crate::{CLOCK_SHIFT_MS, EVENT_TIMER, PERIODIC_TIMER, SYNC_WORK_HANDLER, WORK_DONE_TIMER};

/// Stores under the very keys it is given, with the host's limits.
pub(crate) struct Store {
    pub(crate) kv: Arc<Mutex<BTreeMap<String, Value>>>,
    secrets: Arc<Mutex<BTreeMap<String, Value>>>,
    /// The names of the records, KV entries and secrets that were written.
    writes: Arc<Mutex<Vec<String>>>,
    /// Calls whose method and first arguments contain this text fail.
    pub(crate) fails: Arc<Mutex<Option<String>>>,
}

fn text(args: &[Value], index: usize) -> String {
    args.get(index).and_then(Value::as_str).unwrap_or("").to_string()
}

fn check_key(key: &str) -> Result<(), String> {
    let plain = key.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'.' | b'-'));
    if key.is_empty() || key.len() > 64 || !plain { Err(format!("invalid key '{key}'")) } else { Ok(()) }
}

impl Store {
    pub(crate) fn of(env: &TestEnv) -> Self {
        let store = Store { kv: Arc::default(), secrets: Arc::default(), writes: Arc::default(), fails: Arc::default() };
        for method in ["resources.get", "resources.list", "resources.set", "resources.delete"] {
            let (fake, fails, writes) = (env.fake.clone(), store.fails.clone(), store.writes.clone());
            env.fake.adapter(method, move |args| {
                let (resource, key) = (text(args, 0), text(args, 1));
                let name = format!("{method} {resource}/{key}");
                if fails.lock().unwrap().as_ref().is_some_and(|part| name.contains(part)) {
                    return Err("database is locked".into());
                }
                if method == "resources.list" {
                    return Ok(Value::Array(fake.records(&resource)));
                }
                check_key(&key)?;
                match method {
                    "resources.get" => return Ok(fake.record(&resource, &key).unwrap_or(Value::Null)),
                    "resources.delete" => fake.delete_record(&resource, &key),
                    _ => {
                        let len = json_len(&args[2]);
                        if len > 16384 {
                            return Err(format!("record of {len} bytes exceeds 16384"));
                        }
                        fake.put_record(&resource, &key, args[2].clone(), true);
                    }
                }
                writes.lock().unwrap().push(format!("{resource}/{key}"));
                Ok(Value::Null)
            });
        }
        for (space, entries, record) in [("kv", store.kv.clone(), true), ("secret", store.secrets.clone(), false)] {
            for method in ["get", "set", "delete"] {
                let (entries, fails, writes) = (entries.clone(), store.fails.clone(), store.writes.clone());
                env.fake.adapter(&format!("{space}.{method}"), move |args| {
                    let key = text(args, 0);
                    if fails.lock().unwrap().as_ref().is_some_and(|part| format!("{space}.{method} {key}").contains(part)) {
                        return Err("database is locked".into());
                    }
                    check_key(&key)?;
                    let mut entries = entries.lock().unwrap();
                    match method {
                        "get" => return Ok(entries.get(&key).map(|data| if record { json!({"data": data}) } else { data.clone() }).unwrap_or(Value::Null)),
                        "delete" => {
                            entries.remove(&key);
                        }
                        _ => {
                            let len = json_len(&args[1]);
                            if len > 65536 {
                                return Err(format!("value of {len} bytes exceeds 65536"));
                            }
                            entries.insert(key.clone(), args[1].clone());
                        }
                    }
                    writes.lock().unwrap().push(format!("{space}/{key}"));
                    Ok(Value::Null)
                });
            }
        }
        store
    }

    pub(crate) fn writes(&self) -> Vec<String> {
        std::mem::take(&mut *self.writes.lock().unwrap())
    }

    pub(crate) fn fail(&self, part: &str) {
        *self.fails.lock().unwrap() = Some(part.to_string()).filter(|part| !part.is_empty());
    }
}

/// An error as long as a signed request makes it, with characters the host
/// writes as six.
fn long_error() -> String {
    format!("dial tcp: {}", "&<>".repeat(5000))
}

fn old_history(entries: usize) -> Value {
    let message = format!("Get \"https://alidns.aliyuncs.com/?{}\": timeout", "Signature=0123456789&".repeat(20));
    Value::Array(vec![json!({"at": 1, "profile": "a", "family": "ipv4", "result": "error", "message": message}); entries])
}

#[test]
fn many_long_failures_do_not_outgrow_a_record() {
    let env = TestEnv::new(false);
    env.set_link("eth0", &["9.9.9.9/24", "2606:4700::9/64"], true);
    env.set_http(|_req| Err(long_error()));
    let store = Store::of(&env);
    store.kv.lock().unwrap().insert("ddns_state_a".into(), json!({"state": "error", "consecutive_failures": 9, "history": old_history(20)}));
    store.kv.lock().unwrap().insert("ddns_history".into(), old_history(50));
    for key in ["a", "b"] {
        env.fake.put_record("profiles", key, webhook("eth0", "both", 300), true);
    }
    let mut h = env.harness();
    for _ in 0..40 {
        h.action("trigger_update", json!({})).unwrap();
    }
    for key in ["a", "b"] {
        assert_eq!(env.fake.data("status", key)["state"], "error");
        assert!(json_len(&env.fake.data("status", key)) < 4096);
        assert!(json_len(&store.kv.lock().unwrap()[&format!("ddns_state_{key}")]) < 4096);
    }
    let history = store.kv.lock().unwrap()["ddns_history"].clone();
    assert!(!history.as_array().unwrap().is_empty() && json_len(&history) < 65536);
    assert!(json_len(&h.query("status", json!({}))) < 60_100);

    // An older version stored the whole error.
    let error = format!("ipv4: Get \"https://hook.example.test/?key=SECRET99\": {}", long_error());
    store.kv.lock().unwrap().get_mut("ddns_state_a").unwrap()["last_error"] = json!(error);
    h.reconcile().unwrap();
    let status = env.fake.data("status", "a");
    assert!(json_len(&status) < 4096);
    assert!(status["last_error"].as_str().unwrap().starts_with("ipv4: Get \"https://hook.example.test\": dial tcp"), "{status}");
}

#[test]
fn the_status_answer_fits_in_the_worst_case() {
    let env = TestEnv::new(false);
    env.set_link("a-long-interfac", &["203.0.113.255/24", "2606:4700:1234:5678:9abc:def0:1234:5678/64"], true);
    env.set_http(|_req| Err(long_error()));
    let store = Store::of(&env);
    store.kv.lock().unwrap().insert("ddns_history".into(), old_history(50));
    for n in 0..32 {
        let mut data = webhook("a-long-interfac", "both", 300);
        data["name"] = json!("&".repeat(64));
        data["domain"] = json!(format!("{}example.com", "a-long-label-of-20ch.".repeat(11)));
        env.fake.put_record("profiles", &format!("{n:02}{}", "k".repeat(62)), data, true);
        // As an older version left it.
        env.fake.put_record("status", &format!("{n:02}{}", "k".repeat(62)), json!({"state": "error", "last_error": long_error(), "history": old_history(20)}), true);
    }
    let mut h = env.harness();
    for pass in ["before the first pass", "after it"] {
        let answer = h.query("status", json!({}));
        assert!(json_len(&answer) < 60_100, "{} {pass}", json_len(&answer));
        let profiles = answer["profiles"].as_array().unwrap();
        assert_eq!(profiles.len(), 32);
        assert!(profiles.iter().all(|entry| entry.get("history").is_none() && !entry["last_error"].as_str().unwrap().is_empty()));
        assert_eq!(answer["summary"]["error"], 32);
        h.reconcile().unwrap();
    }
}

#[test]
fn a_few_profiles_leave_room_for_the_newest_history() {
    let env = TestEnv::new(false);
    env.set_link("eth0", &["9.9.9.9/24"], true);
    env.set_http(|_req| Ok(json!({"status_code": 200, "body_text": "ok"})));
    let store = Store::of(&env);
    store.kv.lock().unwrap().insert("ddns_history".into(), old_history(50));
    env.fake.put_record("profiles", "wh", webhook("eth0", "ipv4", 300), true);
    let mut h = env.harness();
    h.reconcile().unwrap();
    let history = h.query("status", json!({}))["history"].clone();
    assert_eq!(history.as_array().unwrap().len(), 50);
    assert_eq!(history[0]["profile"], "wh");
    assert!(history[1]["message"].as_str().unwrap().starts_with("Get \"https://alidns.aliyuncs.com\""), "{}", history[1]);
}

#[test]
fn a_failed_write_of_one_profile_does_not_stop_the_others() {
    let env = TestEnv::new(true);
    env.set_link("eth0", &["9.9.9.9/24"], true);
    env.set_http(|_req| Ok(json!({"status_code": 200, "body_text": "ok"})));
    let store = Store::of(&env);
    let jobs = || std::mem::take(&mut *env.dispatched.lock().unwrap());
    for key in ["bad", "good", "last"] {
        env.fake.put_record("profiles", key, webhook("eth0", "ipv4", 0), true);
    }
    env.fake.put_record("status", "gone", json!({"key": "gone"}), true);
    let mut h = env.harness();
    store.fail("resources.set status/bad");
    assert!(h.reconcile().is_err());
    assert!(env.fake.record("status", "gone").is_none());
    for key in ["bad", "good", "last"] {
        let job = jobs();
        assert_eq!(job.len(), 1, "{key}");
        assert_eq!(job[0].2["key"], key);
        h.run(MsgKind::Event, SYNC_WORK_HANDLER, json!({"payload": job[0].2})).unwrap();
        assert_eq!(h.fire_timer(WORK_DONE_TIMER).is_err(), key == "bad");
    }

    // The next pass makes up for it, and has no job to start.
    store.fail("");
    env.fake.advance_ms(30_000);
    h.fire_timer(PERIODIC_TIMER).unwrap();
    assert!(jobs().is_empty());
    assert_eq!(env.fake.data("status", "bad")["state"], "synced");
    assert!(env.fake.timer(PERIODIC_TIMER).is_none());

    // The same when only the report of the job is not stored.
    env.set_link("eth0", &["9.9.9.8/24"], true);
    h.reconcile().unwrap();
    store.fail("kv.set ddns_state_bad");
    h.run(MsgKind::Event, SYNC_WORK_HANDLER, json!({"payload": jobs()[0].2})).unwrap();
    assert!(h.fire_timer(WORK_DONE_TIMER).is_err());
    assert_eq!(jobs().len(), 1, "the next profile's");
    assert!(env.fake.timer(PERIODIC_TIMER).is_some());
}

/// None of them is an answer about the profile.
#[test]
fn a_failed_read_is_tried_again() {
    let env = TestEnv::new(false);
    env.set_link("eth0", &["9.9.9.9/24"], true);
    env.set_http(|_req| Ok(json!({"status_code": 200, "body_text": "ok"})));
    let store = Store::of(&env);
    env.fake.put_record("profiles", "wh", webhook("eth0", "ipv4", 0), true);
    for part in ["resources.list profiles", "kv.get ddns_state_wh", "secret.get"] {
        let mut h = env.harness();
        store.kv.lock().unwrap().clear();
        env.http_requests.lock().unwrap().clear();
        env.fake.clear_timers();
        store.fail(part);
        let _ = h.reconcile();
        let timer = env.fake.timer(PERIODIC_TIMER).unwrap();
        assert_eq!((timer["kind"].as_str(), timer["delay_ms"].as_u64().unwrap().div_ceil(100)), (Some("interval"), 150), "{part}");
        if part == "secret.get" {
            let status = env.fake.data("status", "wh");
            assert_eq!(status["state"], "error");
            assert!(status["last_error"].as_str().unwrap().contains("credentials could not be read"), "{status}");
        }
        store.fail("");
        env.fake.advance_ms(15_000);
        h.fire_timer(PERIODIC_TIMER).unwrap();
        assert_eq!(env.http_requests.lock().unwrap().len(), 1, "{part}");
        assert_eq!(env.fake.data("status", "wh")["state"], "synced");
    }
}

#[test]
fn every_key_the_host_takes_works() {
    let env = TestEnv::new(true);
    env.set_link("eth0", &["9.9.9.9/24"], true);
    env.set_http(|_req| Ok(json!({"status_code": 200, "body_text": "ok"})));
    let store = Store::of(&env);
    let long = "k".repeat(64);
    for key in ["home", "branch-office-", "a..b", &long, &format!("{}x", &long[..63])] {
        let mut h = env.harness();
        env.fake.put_record("profiles", key, webhook("eth0", "ipv4", 300), true);
        h.action("set_credentials", json!({"key": key, "webhook_url": "https://hook.example.test/{ip}"})).unwrap();
        let jobs = std::mem::take(&mut *env.dispatched.lock().unwrap());
        assert_eq!(jobs.len(), 1, "{key}");
        h.run(MsgKind::Event, SYNC_WORK_HANDLER, json!({"payload": jobs[0].2})).unwrap();
        h.fire_timer(WORK_DONE_TIMER).unwrap();
        assert_eq!(env.fake.data("status", key)["state"], "synced", "{key}");
        assert_eq!(store.kv.lock().unwrap().contains_key(&format!("ddns_state_{key}")), key.len() < 54);

        env.fake.advance_ms(300_000);
        h.fire_timer(PERIODIC_TIMER).unwrap();
        assert!(env.dispatched.lock().unwrap().is_empty(), "{key}");
        h.action("trigger_update", json!({"key": key})).unwrap();
        assert_eq!(h.query("test_profile", json!({"key": key}))["ok"], true);
        h.action("delete_profile", json!({"key": key})).unwrap();
        assert!(env.fake.records("profiles").is_empty() && env.fake.records("status").is_empty());
        assert!(store.secrets.lock().unwrap().is_empty(), "{key}");
        store.kv.lock().unwrap().remove("ddns_history");
        assert!(store.kv.lock().unwrap().is_empty(), "{key}");
    }
}

/// A pass comes with every start and with every change of another profile.
#[test]
fn a_pass_that_finds_nothing_new_writes_nothing() {
    let env = TestEnv::new(false);
    env.set_link("eth0", &["9.9.9.9/24"], true);
    env.set_link("eth1", &["9.9.9.8/24"], true);
    env.set_http(|req| if req["interface"] == "eth1" { Err("refused".into()) } else { Ok(json!({"status_code": 200, "body_text": "ok"})) });
    let store = Store::of(&env);
    env.fake.put_record("profiles", "ok", webhook("eth0", "both", 300), true);
    env.fake.put_record("profiles", "failed", webhook("eth1", "both", 300), true);
    env.fake.put_record("profiles", "off", webhook("eth0", "both", 300), false);
    env.fake.put_record("profiles", "no-address", webhook("eth9", "both", 300), true);
    env.fake.put_record("profiles", "no-credentials", json!({"provider": "aliyun", "domain": "example.com", "source_mode": "interface", "interface": "eth0"}), true);
    env.fake.put_record("profiles", "unreadable", json!({"provider": "gone", "webhook_url": "x".repeat(500)}), true);
    let mut h = env.harness();
    h.reconcile().unwrap();
    assert!(!store.writes().is_empty());
    let states = |key: &str| env.fake.data("status", key)["state"].as_str().unwrap().to_string();
    let expected = ["synced", "error", "disabled", "waiting_ip", "waiting_credentials", "error"];
    assert_eq!(["ok", "failed", "off", "no-address", "no-credentials", "unreadable"].map(states), expected);

    CLOCK_SHIFT_MS.with(|c| c.set(5_000));
    for mut h in [h, env.harness()] {
        h.reconcile().unwrap();
        assert_eq!(store.writes(), Vec::<String>::new());
    }
    CLOCK_SHIFT_MS.with(|c| c.set(0));
    assert!(env.fake.timer(EVENT_TIMER).is_none());
}
