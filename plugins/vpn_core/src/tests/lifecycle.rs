//! Exits over failed checks, cut-off applies, updates of the plugin and
//! subscription refreshes at a bad moment.

use std::sync::atomic::{AtomicBool, Ordering};

use veer_plugin::testing::interrupt_everywhere;

use super::*;

const HELD_BACK: &str = "plugin resource migration is pending: vpn_core/status";

/// Makes the TUN of `key`, as a core that took its time does.
fn add_tun(h: &Env, key: &str) {
    let index = h.st().next;
    h.st().next += 1;
    h.st().links.push(tun_link(&format!("vtun{key}"), index));
}

/// Fires a one-shot timer that is set, as the host does: it is gone first.
fn fire(h: &mut Env, name: &str) {
    assert!(h.timers().contains_key(name), "{name} is not set: {:?}", h.timers());
    h.fake().remove_timer(name);
    h.timer(name);
}

fn assert_published(h: &Env, at: &str) {
    let status = h.status("default");
    assert_eq!(status["phase"], "applied", "{at}: {status}");
    assert!(status["error"].is_null() && status["error_code"].is_null(), "{at}: {status}");
    let wan = js::string(&h.lease()["plan"]["wan_id"]);
    let session = h.session(&wan);
    assert_eq!((session["enabled"].clone(), session["data"]["usable"].clone()), (json!(true), json!(true)), "{at}: {session}");
    assert_eq!(h.map_size(), 2, "{at}");
    assert_ne!(h.lease()["pending"], true, "{at}");
}

/// Refuses the writes the host holds back from timers and events while it
/// brings all plugins up to date.
fn hold_records(h: &Env, on: Arc<AtomicBool>) {
    for method in ["resources.set", "resources.transaction", "kv.set"] {
        let (fake, on) = (h.h.fake.clone(), on.clone());
        h.fake().adapter(method, move |args| if on.load(Ordering::SeqCst) { Err(HELD_BACK.into()) } else { fake.call_builtin(method, args) });
    }
}

#[test]
fn a_retry_that_fires_while_the_host_holds_the_records_back_comes_again() {
    let mut h = vpn_with("mihomo", json!({}), Opts { delayed: true, ..Opts::default() });
    assert_eq!(h.apply()["phase"], "starting");
    let held = Arc::new(AtomicBool::new(true));
    hold_records(&h, held.clone());
    add_tun(&h, "default");
    fire(&mut h, "tunnel_retry");
    assert_eq!(h.status("default")["phase"], "starting");
    held.store(false, Ordering::SeqCst);
    fire(&mut h, "tunnel_retry");
    assert_published(&h, "after the pass");
}

#[test]
fn one_exit_whose_status_cannot_be_written_does_not_keep_the_others_from_their_check() {
    let mut h = chain_fixture();
    h.act("set_key", json!({"value": private()}));
    for key in ["default", "bmid", "aback"] {
        h.act("apply", json!({"key": key}));
    }
    // The front fails its check, and so does the write that says so.
    let fake = h.h.fake.clone();
    h.fake().adapter("resources.set", move |args| {
        if args[0] == "status" && args[1] == "default" { Err("database is locked".into()) } else { fake.call_builtin("resources.set", args) }
    });
    h.drop_link("vwgdefault");
    h.fail(|r| js::string(&r["command"]).ends_with("/wg"));
    h.proc_mut("aback", |p| p["state"] = json!("exited"));
    h.repair();
    assert_eq!(h.status("aback")["phase"], "failed", "the last one of the chain was looked at");
    assert!(h.timers().contains_key("tunnel_retry"));
}

#[test]
fn an_exit_withdrawn_by_one_failed_check_is_published_again() {
    for (kind, reconcile) in [("mihomo", false), ("mihomo", true), ("tun", false), ("wireguard", false), ("wireguard", true)] {
        let mut h = match kind {
            "wireguard" => fixture(profile(json!({}))),
            "tun" => {
                let h = vpn_with("tun", json!({"tun_interface": "tun0", "tun_alias": "external-owner"}), Opts::default());
                h.st().links.push(json!({"ifname": "tun0", "ifindex": 30, "ifalias": "external-owner", "flags": ["UP"], "mtu": 1420, "linkinfo": {"info_kind": "tun"}}));
                h
            }
            _ => vpn(kind),
        };
        h.apply();
        assert_published(&h, kind);
        let started_at = h.proc("default")["started_at"].clone();
        // The engine is being rebuilt for the interface change that raised the
        // event: its maps are away for one check.
        h.st().map.clear();
        let gone = Arc::new(AtomicBool::new(true));
        let (away, fake) = (gone.clone(), h.w.clone());
        h.fake().adapter("ebpf.mapTransaction", move |args| {
            if away.load(Ordering::SeqCst) {
                return Err("ebpf.mapTransaction: plugin runtime target is not loaded".into());
            }
            let mut st = fake.lock().unwrap();
            for op in js::array(&args[0]["operations"]).iter().filter(|op| op["object"] != "vpn_steer") {
                if op["op"] == "put" {
                    st.map.insert(js::string(&op["key"]), js::string(&op["value"]));
                } else {
                    st.map.remove(&js::string(&op["key"]));
                }
            }
            Ok(json!({}))
        });
        h.repair();
        assert_eq!(h.status("default")["phase"], "error", "{kind}");
        gone.store(false, Ordering::SeqCst);
        if reconcile {
            h.reconcile();
        } else {
            fire(&mut h, "tunnel_retry");
        }
        assert_published(&h, kind);
        assert_eq!(h.proc("default")["started_at"], started_at, "{kind}: the core kept running");
        // And only once: a healthy exit is not published again.
        let services = h.services().len();
        h.repair();
        h.reconcile();
        assert_eq!(h.services().len(), services, "{kind}");
    }
}

#[test]
fn an_exit_behind_a_front_that_failed_one_check_can_start_again() {
    let mut h = chain_fixture();
    h.act("set_key", json!({"value": private()}));
    h.act("apply", json!({"key": "default"}));
    h.act("apply", json!({"key": "bmid"}));
    // One failed look at the WireGuard front.
    let (w, broken) = (h.w.clone(), Arc::new(AtomicBool::new(true)));
    let once = broken.clone();
    h.fake().adapter("plugins.resources.get", move |args| {
        if args[2] == "wg_default" && once.swap(false, Ordering::SeqCst) {
            return Err("database is locked".into());
        }
        let st = w.lock().unwrap();
        let table = if args[1] == "sessions" { &st.sessions } else { &st.status };
        Ok(table.get(&js::string(&args[2])).cloned().unwrap_or(Value::Null))
    });
    h.repair();
    assert_eq!(h.status("default")["phase"], "error");
    // The core behind it dies before the front is looked at again.
    h.st().procs.clear();
    h.drop_link("vtunbmid");
    for _ in 0..3 {
        if h.timers().contains_key("tunnel_retry") {
            fire(&mut h, "tunnel_retry");
        }
    }
    for key in ["default", "bmid"] {
        assert_eq!(h.status(key)["phase"], "applied", "{key}: {}", h.status(key));
    }
}

/// The host after an update of the plugin: the cores of the old instance are
/// in `state`, and the new one reconciles.
fn update(h: &mut Env, state: &str) {
    h.st().instance += 1;
    h.proc_mut("default", |p| p["state"] = json!(state));
    h.h.restart().unwrap_or_else(|err| panic!("{state}: {err}"));
}

#[test]
fn an_update_restores_exits_whose_core_is_stopping_or_has_ended() {
    for service in [false, true] {
        for state in ["stopping", "stopped", "exited", "failed"] {
            let mut h = if service {
                vpn_with("mihomo", json!({"role": "service", "slot": null, "addresses": null, "upstream_interface": null}), Opts::default())
            } else {
                vpn("mihomo")
            };
            h.apply();
            let config = h.specs()[0]["config"].clone();
            update(&mut h, state);
            assert_eq!(h.status("default")["phase"], "applied", "{state}: {}", h.status("default"));
            assert_eq!(h.proc("default")["state"], "running", "{state}");
            assert_eq!(h.specs().last().unwrap()["config"], config, "{state}");
        }
    }
    // Within one instance an exhausted restart budget stays exhausted.
    let mut h = vpn("mihomo");
    h.apply();
    h.proc_mut("default", |p| p["state"] = json!("failed"));
    h.reconcile();
    assert_eq!(h.status("default")["phase"], "failed");
}

/// What the host commits to its disk, or starts.
fn changes(h: &Env) -> Vec<String> {
    const READS: [&str; 5] = ["kv.get", "kv.list", "secret.get", "resources.get", "resources.list"];
    let changing = |name: &String| ["kv.", "secret.", "resources.", "plugins.resources.set", "process.start", "process.stop"].iter().any(|kind| name.starts_with(kind));
    h.fake().call_names().into_iter().filter(|name| changing(name) && !READS.contains(&name.as_str())).collect()
}

/// The host gives an ended core back as it is, whatever is asked: checking
/// it once a second changed nothing and never ended.
#[test]
fn a_core_that_ended_for_good_is_left_alone_until_an_apply() {
    for service in [false, true] {
        let mut h = if service {
            vpn_with("mihomo", json!({"role": "service", "slot": null, "addresses": null, "upstream_interface": null}), Opts::default())
        } else {
            vpn("mihomo")
        };
        h.apply();
        h.proc_mut("default", |p| *p = merge(p.clone(), json!({"state": "exited", "exit_code": 2, "starts": 4})));
        fire_event(&mut h);
        assert_eq!((h.status("default")["phase"].clone(), h.status("default")["error_code"].clone()), (json!("failed"), json!("core_exited")));
        assert!(!h.timers().contains_key("tunnel_retry"), "service {service}: {:?}", h.timers());
        let told = h.status("default");
        for check in ["tunnel_event", "tunnel_repair"] {
            h.fake().clear_calls();
            h.timer(check);
            assert_eq!(changes(&h), [""; 0], "service {service}, {check}");
            assert!(!h.timers().contains_key("tunnel_retry"), "service {service}, {check}");
        }
        assert_eq!(h.status("default"), told);
        h.apply();
        assert_eq!((h.status("default")["phase"].clone(), h.proc("default")["state"].clone()), (json!("applied"), json!("running")), "service {service}");
        // The next one that ends is told as well.
        h.proc_mut("default", |p| p["state"] = json!("failed"));
        fire_event(&mut h);
        assert_eq!(h.status("default")["phase"], "failed", "service {service}");
    }
}

/// The host tells that a core changed its state.
fn fire_event(h: &mut Env) {
    h.h.emit("process.state", json!({"id": "vpn_default", "state": "exited"})).unwrap();
    fire(h, "tunnel_event");
}

/// An apply starts from the beginning: the new core gets its time to make a
/// TUN, and is checked while it does.
#[test]
fn an_exit_applied_again_after_its_core_ended_is_watched_as_a_new_one() {
    let mut h = vpn("mihomo");
    h.apply();
    h.proc_mut("default", |p| p["state"] = json!("exited"));
    fire_event(&mut h);
    assert!(!h.timers().contains_key("tunnel_retry"));
    h.st().delayed = true;
    h.drop_link("vtundefault");
    assert_eq!(h.apply()["phase"], "starting");
    let started = crate::now() - 31_000.0;
    h.proc_mut("default", |p| p["started_at"] = js::num(started));
    fire(&mut h, "tunnel_retry");
    assert_eq!(h.proc("default")["starts"], 2, "the start took too long");
}

/// The host takes back what a failed pass over all plugins wrote, and a
/// pass at a bad moment writes another error over the reason.
#[test]
fn an_ended_core_is_told_again_when_the_records_say_something_else() {
    let mut h = vpn("mihomo");
    h.apply();
    let applied = (h.status_record("default"), h.session("vpn_default"));
    h.proc_mut("default", |p| p["state"] = json!("exited"));
    fire_event(&mut h);
    let told = h.status("default");
    assert_eq!(told["error_code"], "core_exited");
    for status in [applied.0["data"].clone(), json!({"phase": "error", "error_code": "upstream_exit_down", "error": "VPN exit A is not ready"})] {
        h.fake().put_record("status", "default", status, true);
        h.st().sessions.insert("vpn_default".to_string(), applied.1.clone());
        h.repair();
        assert_eq!((h.status("default")["phase"].clone(), h.status("default")["error_code"].clone()), (json!("failed"), json!("core_exited")));
        assert_eq!(h.session("vpn_default")["enabled"], false);
        assert_eq!(h.proc("default")["starts"], 1);
    }
}

/// A front made anew is a new network: a core that gave up behind the old
/// one is started again.
#[test]
fn a_core_that_ended_behind_a_front_starts_again_when_the_front_is_made_anew() {
    let mut h = chain_fixture();
    h.act("set_key", json!({"value": private()}));
    for key in ["default", "bmid", "aback"] {
        h.act("apply", json!({"key": key}));
    }
    h.proc_mut("aback", |p| p["state"] = json!("exited"));
    fire_event(&mut h);
    h.repair();
    assert_eq!((h.status("aback")["error_code"].clone(), h.proc("aback")["state"].clone()), (json!("core_exited"), json!("exited")));
    let old = h.st().links.iter().find(|l| l["ifname"] == "veervpn2").unwrap().clone();
    h.st().links.retain(|l| l["ifname"] != "veervpn2" && l["ifindex"] != old["link_index"]);
    h.repair();
    assert_eq!((h.status("aback")["phase"].clone(), h.proc("aback")["state"].clone()), (json!("applied"), json!("running")));
}

/// While the host holds the records back nothing is wrong with an exit: it
/// is tried every second, and comes up right after.
#[test]
fn an_exit_the_host_holds_back_is_not_backed_off() {
    let mut h = vpn_with("mihomo", json!({}), Opts { delayed: true, ..Opts::default() });
    h.apply();
    let held = Arc::new(AtomicBool::new(true));
    hold_records(&h, held.clone());
    add_tun(&h, "default");
    for _ in 0..4 {
        assert_eq!(h.timers()["tunnel_retry"]["delay_ms"], 1_000);
        fire(&mut h, "tunnel_retry");
    }
    held.store(false, Ordering::SeqCst);
    fire(&mut h, "tunnel_retry");
    assert_published(&h, "after the pass");
}

/// The host still holds the records back when the new instance comes to a
/// core that ended before: that one has yet to be started.
#[test]
fn an_update_starts_an_ended_core_also_when_it_has_to_wait_for_the_records() {
    let mut h = vpn("mihomo");
    h.apply();
    h.proc_mut("default", |p| p["state"] = json!("exited"));
    fire_event(&mut h);
    assert_eq!(h.status("default")["error_code"], "core_exited");
    let held = Arc::new(AtomicBool::new(true));
    hold_records(&h, held.clone());
    h.st().instance += 1;
    let _ = h.h.restart();
    held.store(false, Ordering::SeqCst);
    fire(&mut h, "tunnel_retry");
    assert_eq!(h.proc("default")["state"], "running");
    assert_published(&h, "after the pass");
}

/// A core that runs without its TUN and may not be restarted any more: each
/// try waits longer, up to a minute.
#[test]
fn an_exit_that_cannot_come_back_is_tried_less_and_less() {
    let mut h = vpn("mihomo");
    h.apply();
    h.proc_mut("default", |p| p["starts"] = json!(4));
    h.drop_link("vtundefault");
    h.repair();
    assert!(js::string(&h.status("default")["error"]).contains("budget exhausted"));
    let mut waits = Vec::new();
    for _ in 0..7 {
        waits.push(h.timers()["tunnel_retry"]["delay_ms"].as_u64().unwrap());
        fire(&mut h, "tunnel_retry");
    }
    assert_eq!(waits, [2_000, 4_000, 8_000, 16_000, 32_000, 60_000, 60_000]);
}

#[test]
fn a_core_still_running_for_another_configuration_is_not_stopped() {
    let mut h = vpn("mihomo");
    h.apply();
    h.st().secrets.insert("active_default".into(), core_config("mihomo"));
    h.link_mut("vtundefault", |l| l["mtu"] = json!(1300));
    let stops = h.fake().calls_to("process.stop").len();
    h.repair();
    assert_eq!(h.fake().calls_to("process.stop").len(), stops);
    assert!(js::string(&h.status("default")["error"]).contains("already owned"));
}

#[test]
fn a_first_apply_that_ends_anywhere_recovers_with_one_configuration() {
    for role in ["exit", "service", "wireguard", "server"] {
        interrupt_everywhere(
            || {
                let env = match role {
                    "exit" => vpn("mihomo"),
                    "service" => vpn_with("mihomo", json!({"role": "service", "slot": null, "addresses": null, "upstream_interface": null}), Opts::default()),
                    "wireguard" => fixture(profile(json!({}))),
                    _ => fixture_with(
                        json!({"driver": "wireguard", "role": "server", "listen_port": 51820, "addresses": ["10.66.0.1/24"], "endpoint_host": "vpn.example.com", "masquerade": true}),
                        Opts { missing_key: true, ..Opts::default() },
                    ),
                };
                (env.w, env.h)
            },
            |h| {
                let _ = h.action("apply", json!({"key": "default"}));
            },
            |w, h, at| {
                for _ in 0..4 {
                    if h.fake.timer("tunnel_retry").is_some() {
                        h.fire_timer("tunnel_retry").unwrap_or_else(|err| panic!("{role} {at}: {err}"));
                    }
                }
                let lease = h.fake.kv("lease_default").map(|r| r["data"].clone()).unwrap_or(Value::Null);
                let status = h.fake.data("status", "default");
                if lease.is_null() {
                    // It ended before it changed anything.
                    assert!(w.lock().unwrap().links.is_empty() && w.lock().unwrap().specs.is_empty(), "{role} {at}");
                    return;
                }
                assert_eq!(status["phase"], "applied", "{role} {at}: {status}");
                assert!(!lease["pending"].as_bool().unwrap_or(false), "{role} {at}");
                let st = w.lock().unwrap();
                if role != "exit" && role != "service" {
                    return;
                }
                // The control API answers to the secret the core runs with.
                let running = js::string(&st.owners["vpn_default"].0["config"]);
                assert_eq!(st.secrets["active_default"], running, "{role} {at}");
                assert!(running.contains(&st.secrets["ctl_default"]), "{role} {at}");
            },
        );
    }
}

#[test]
fn an_exit_that_cannot_be_restored_does_not_fail_the_pass() {
    let mut h = vpn_with("sing_box", json!({"upstream_ip": "192.0.2.9"}), Opts {
        inventory: vec![json!({"name": "eth0", "ifindex": 2, "addresses": ["192.0.2.9/24"]})],
        ..Opts::default()
    });
    h.set_profile("other", json!({"driver": "sing_box", "slot": 2, "mtu": 1420, "addresses": ["10.78.0.2/32"], "upstream_interface": "eth0", "config_secret": "core_default"}), true);
    h.apply();
    h.act("apply", json!({"key": "other"}));
    // A redial gave the uplink another address: the core cannot bind its own.
    h.st().inventory[0]["addresses"] = json!(["192.0.2.77/24"]);
    h.st().map.clear();
    h.reconcile();
    assert_eq!((h.status("default")["phase"].clone(), h.status("default")["error_code"].clone()), (json!("error"), json!("upstream_ip_not_owned")));
    assert_eq!(h.status("other")["phase"], "applied");
    assert_eq!(h.map_size(), 2, "the other one is whole again");
    fire(&mut h, "tunnel_retry");
    assert_eq!(h.status("default")["error_code"], "upstream_ip_not_owned");
    // The address comes back.
    h.st().inventory[0]["addresses"] = json!(["192.0.2.9/24"]);
    fire(&mut h, "tunnel_retry");
    assert_eq!(h.status("default")["phase"], "applied");
    assert_eq!(h.map_size(), 4);
}

#[test]
fn chained_exits_whose_tuns_come_late_are_restored_without_failing_the_pass() {
    let mut h = chain_fixture();
    h.act("set_key", json!({"value": private()}));
    for key in ["default", "bmid", "aback"] {
        h.act("apply", json!({"key": key}));
    }
    // A cold start of the daemon; a core needs a moment for its TUN.
    h.st().links.clear();
    h.st().procs.clear();
    h.st().delayed = true;
    h.reconcile();
    assert_eq!(h.status("default")["phase"], "applied");
    assert_eq!(h.status("bmid")["phase"], "starting");
    assert_eq!(h.status("aback")["error_code"], "upstream_exit_down");
    assert!(h.proc("aback").is_null());
    add_tun(&h, "bmid");
    fire(&mut h, "tunnel_retry");
    assert_eq!((h.status("bmid")["phase"].clone(), h.status("aback")["phase"].clone()), (json!("applied"), json!("starting")));
    add_tun(&h, "aback");
    fire(&mut h, "tunnel_retry");
    assert_eq!(h.status("aback")["phase"], "applied");
}

#[test]
fn a_profile_that_cannot_be_taken_down_fails_the_pass_after_the_others() {
    let mut h = vpn("mihomo");
    h.set_profile("other", json!({"driver": "mihomo", "slot": 2, "mtu": 1420, "addresses": ["10.78.0.2/32"], "upstream_interface": "eth0", "config_secret": "core_default"}), true);
    h.apply();
    h.act("apply", json!({"key": "other"}));
    let data = h.fake().data("profiles", "default");
    h.set_profile("default", data, false);
    h.st().map.clear();
    let (w, broken) = (h.w.clone(), Arc::new(AtomicBool::new(true)));
    let fails = broken.clone();
    h.fake().adapter("process.stop", move |args| {
        if fails.load(Ordering::SeqCst) {
            return Err("process did not stop".into());
        }
        w.lock().unwrap().procs.remove(&js::string(&args[0]));
        Ok(json!({}))
    });
    assert!(h.try_reconcile().unwrap_err().contains("default: process did not stop"));
    assert_eq!(h.map_size(), 2, "the other exit was restored all the same");
    // Only the pass takes a disabled profile down, so it has to come again.
    broken.store(false, Ordering::SeqCst);
    h.reconcile();
    assert!(h.lease().is_null());
}

/// A core behind a front that was rebuilt still has sockets on the old one.
#[test]
fn a_core_behind_a_rebuilt_front_is_restarted_wherever_its_repair_ends() {
    let applied = || {
        let mut h = chain_fixture();
        h.act("set_key", json!({"value": private()}));
        for key in ["default", "bmid"] {
            h.act("apply", json!({"key": key}));
        }
        h
    };
    let starts = |w: &Arc<Mutex<World>>| w.lock().unwrap().started.iter().filter(|id| *id == "vpn_bmid").count();
    let link_of = |w: &Arc<Mutex<World>>, name: &str| w.lock().unwrap().links.iter().find(|l| l["ifname"] == name).unwrap().clone();
    let rebuild = |h: &mut Env| {
        let old = link_of(&h.w, "veerwg1");
        h.st().links.retain(|l| l["ifname"] != "veerwg1" && l["ifindex"] != old["link_index"]);
    };
    interrupt_everywhere(
        || {
            let mut h = applied();
            // The front is whole again, with another ifindex.
            rebuild(&mut h);
            h.act("apply", json!({"key": "default"}));
            assert_eq!(starts(&h.w), 1);
            (h.w, h.h)
        },
        |h| {
            let _ = h.fire_timer("tunnel_repair");
        },
        |w, h, at| {
            h.fire_timer("tunnel_repair").unwrap_or_else(|err| panic!("{at}: {err}"));
            assert_eq!(h.fake.data("status", "bmid")["phase"], "applied", "{at}: {} {}", h.fake.data("status", "bmid"), h.fake.data("status", "default"));
            assert_eq!(starts(w), 2, "{at}: the core runs behind the new front, and was not stopped twice for it");
            assert_eq!(h.fake.kv("lease_bmid").unwrap()["data"]["upstream_ifindex"], link_of(w, "veerwg1")["ifindex"], "{at}");
        },
    );

    // One whose TUN takes its time is stopped for that only once.
    let mut h = applied();
    h.st().delayed = true;
    h.st().starts_now = true;
    rebuild(&mut h);
    h.repair();
    assert_eq!((h.status("bmid")["phase"].clone(), starts(&h.w)), (json!("starting"), 2));
    let stops = h.fake().calls_to("process.stop").len();
    add_tun(&h, "bmid");
    fire(&mut h, "tunnel_retry");
    assert_eq!(h.status("bmid")["phase"], "applied");
    assert_eq!(h.fake().calls_to("process.stop").len(), stops);
}

// ---------------------------------------------------------- subscriptions

fn nodes(host: &str) -> String {
    format!("ss://{}@{host}:8388#node", b64url(b"aes-128-gcm:sub-secret"))
}

/// `keys` (of the chain fixture, or `default` alone) on one subscription
/// that serves what the returned list says.
fn subscribed(mut h: Env, keys: &[&str]) -> (Env, Arc<Mutex<String>>) {
    let served = Arc::new(Mutex::new(nodes("192.0.2.10")));
    let list = served.clone();
    h.fake().adapter("net.http.request", move |_| Ok(json!({"status_code": 200, "body_text": *list.lock().unwrap(), "headers": {}})));
    h.act("sub_save", json!({"key": "corp", "url": "https://sub.example.com/list?token=s3cret", "interface": "eth0", "interval_hours": 24}));
    h.act("sub_refresh", json!({"key": "corp"}));
    for key in keys {
        h.act("sub_apply_to_profile", json!({"subscription": "corp", "profile": key}));
        h.act("apply", json!({"key": key}));
    }
    (h, served)
}

fn one_exit() -> Env {
    vpn_with("mihomo", json!({}), Opts { inventory: vec![json!({"name": "eth0", "ifindex": 2, "kind": "ethernet", "up": true, "addresses": ["192.0.2.1/24"]})], ..Opts::default() })
}

fn sync_of(h: &Env, list: &str) -> Value {
    h.fake().data("subscriptions", "corp")["last_sync"][list].clone()
}

fn runs_on(h: &Env, key: &str) -> String {
    js::string(&h.st().owners[&format!("vpn_{key}")].0["config"])
}

/// Moves the clock past the next retry and fires the timer.
fn next_retry(h: &mut Env, key: &str) {
    let next = js::number(&h.kv(&format!("sub_due_{key}"))["next"]);
    assert!(next > crate::now(), "{key} is due at {next}");
    shift_clock(next - crate::now() + 1.0);
    fire(h, "vpn_sub");
}

#[test]
fn an_exit_that_missed_its_refreshed_nodes_gets_them_later() {
    let (mut h, served) = subscribed(one_exit(), &["default"]);
    assert!(h.kv("sub_due_default").is_null());
    *served.lock().unwrap() = nodes("192.0.2.20");
    // The apply fails before it touches the core.
    let broken = Arc::new(AtomicBool::new(true));
    let fails = broken.clone();
    h.fake().adapter("plugins.services.resolve", move |_| {
        if fails.load(Ordering::SeqCst) { Err("wan_core is being replaced".into()) } else { Ok(json!({"provider": "wan_core"})) }
    });
    h.act("sub_refresh", json!({"key": "corp"}));
    assert_eq!((sync_of(&h, "failed"), sync_of(&h, "restarted")), (json!(["default"]), json!([])));
    assert!(runs_on(&h, "default").contains("192.0.2.10"));
    // The next try waits longer, and asks the server nothing.
    let requests = h.fake().calls_to("net.http.request").len();
    next_retry(&mut h, "default");
    assert_eq!(h.kv("sub_due_default")["tries"], 2);
    assert_eq!(sync_of(&h, "failed"), json!(["default"]));
    broken.store(false, Ordering::SeqCst);
    next_retry(&mut h, "default");
    assert!(runs_on(&h, "default").contains("192.0.2.20"));
    assert_eq!((sync_of(&h, "failed"), sync_of(&h, "restarted")), (json!([]), json!(["default"])));
    assert!(h.kv("sub_due_default").is_null());
    assert_eq!(h.fake().calls_to("net.http.request").len(), requests);
    // Nothing is left to do before the next refresh.
    let left = js::number(&h.fake().data("subscriptions", "corp")["next_update_at"]) - crate::now();
    assert!((js::number(&h.timers()["vpn_sub"]["delay_ms"]) - left).abs() < 5_000.0, "{:?}", h.timers()["vpn_sub"]);
}

#[test]
fn the_next_refresh_does_not_call_an_exit_with_old_nodes_unchanged() {
    let (mut h, served) = subscribed(one_exit(), &["default"]);
    *served.lock().unwrap() = nodes("192.0.2.20");
    let (w, broken) = (h.w.clone(), Arc::new(AtomicBool::new(true)));
    let once = broken.clone();
    h.fake().adapter("process.stop", move |args| {
        if once.swap(false, Ordering::SeqCst) {
            return Err("process did not stop".into());
        }
        let mut st = w.lock().unwrap();
        let id = js::string(&args[0]);
        st.procs.remove(&id);
        st.links.retain(|l| l["ifname"] != json!(format!("vtun{}", &id[4..])));
        Ok(json!({}))
    });
    h.act("sub_refresh", json!({"key": "corp"}));
    assert_eq!(sync_of(&h, "failed"), json!(["default"]));
    assert!(h.secret("active_default").unwrap().contains("192.0.2.10"));
    h.act("sub_refresh", json!({"key": "corp"}));
    assert_eq!((sync_of(&h, "restarted"), sync_of(&h, "unchanged")), (json!(["default"]), json!([])));
    assert!(runs_on(&h, "default").contains("192.0.2.20"));
    // And with everything in place, nothing restarts.
    let starts = h.specs().len();
    h.act("sub_refresh", json!({"key": "corp"}));
    assert_eq!(sync_of(&h, "unchanged"), json!(["default"]));
    assert_eq!(h.specs().len(), starts);
}

/// Refuses to read or write the secret `name` holds, as the host does with
/// one it cannot decrypt or whose name it does not take.
fn refuse_secret(h: &Env, method: &str, name: &Arc<Mutex<String>>) {
    let (w, name, reads) = (h.w.clone(), name.clone(), method == "secret.get");
    h.fake().adapter(method, move |args| {
        let wanted = js::string(&args[0]);
        if *name.lock().unwrap() == wanted {
            return Err(format!("secret {wanted} is refused"));
        }
        let mut st = w.lock().unwrap();
        if reads {
            return Ok(st.secrets.get(&wanted).map(|value| json!(value)).unwrap_or(Value::Null));
        }
        st.secrets.insert(wanted, js::string(&args[1]));
        Ok(Value::Null)
    });
}

#[test]
fn an_exit_whose_configuration_cannot_be_read_keeps_no_other_one_from_its_nodes() {
    let mut chain = chain_fixture();
    chain.act("set_key", json!({"value": private()}));
    chain.act("apply", json!({"key": "default"}));
    let (mut h, served) = subscribed(chain, &["bmid", "aback"]);
    *served.lock().unwrap() = nodes("192.0.2.20");
    // A name the host never takes belongs to a draft that no apply takes.
    h.h.fake.edit_record("profiles", "zfar", |p| p["config_secret"] = json!("Not a name"));
    let refused = Arc::new(Mutex::new("Not a name".to_string()));
    refuse_secret(&h, "secret.get", &refused);
    h.act("sub_refresh", json!({"key": "corp"}));
    assert_eq!(sync_of(&h, "restarted"), json!(["bmid", "aback"]));

    // One that cannot be read is another matter: the refresh comes again.
    *served.lock().unwrap() = nodes("192.0.2.30");
    let bmid = js::string(&h.fake().data("profiles", "bmid")["config_secret"]);
    *refused.lock().unwrap() = bmid;
    let err = h.act_err("sub_refresh", json!({"key": "corp"}));
    assert!(err.contains("bmid") && !err.contains("aback"), "{err}");
    assert!(runs_on(&h, "bmid").contains("192.0.2.20") && runs_on(&h, "aback").contains("192.0.2.30"));
    assert_eq!(h.fake().data("subscriptions", "corp")["state"], "error");
    refused.lock().unwrap().clear();
    shift_clock(js::number(&h.fake().data("subscriptions", "corp")["next_update_at"]) - crate::now() + 1.0);
    fire(&mut h, "vpn_sub");
    assert!(runs_on(&h, "bmid").contains("192.0.2.30"));
    assert_eq!((h.fake().data("subscriptions", "corp")["state"].clone(), sync_of(&h, "restarted")), (json!("ready"), json!(["bmid"])));
}

#[test]
fn an_exit_whose_nodes_could_not_be_saved_is_not_restarted_for_them() {
    let (mut h, served) = subscribed(one_exit(), &["default"]);
    *served.lock().unwrap() = nodes("192.0.2.20");
    let refused = Arc::new(Mutex::new("core_default".to_string()));
    refuse_secret(&h, "secret.set", &refused);
    let starts = h.specs().len();
    assert!(h.act_err("sub_refresh", json!({"key": "corp"})).contains("core_default is refused"));
    assert!(h.kv("sub_due_default").is_null());
    shift_clock(2_000.0);
    h.timer("vpn_sub");
    assert_eq!(h.specs().len(), starts);
    refused.lock().unwrap().clear();
    h.act("sub_refresh", json!({"key": "corp"}));
    assert_eq!(sync_of(&h, "restarted"), json!(["default"]));
    assert!(runs_on(&h, "default").contains("192.0.2.20"));
}

#[test]
fn a_late_apply_that_fails_after_the_core_got_its_nodes_is_told_as_failed() {
    let (mut h, served) = subscribed(one_exit(), &["default"]);
    *served.lock().unwrap() = nodes("192.0.2.20");
    let broken = Arc::new(AtomicBool::new(true));
    let fails = broken.clone();
    h.fake().adapter("plugins.services.resolve", move |_| {
        if fails.load(Ordering::SeqCst) { Err("wan_core is being replaced".into()) } else { Ok(json!({"provider": "wan_core"})) }
    });
    h.act("sub_refresh", json!({"key": "corp"}));
    assert_eq!(sync_of(&h, "failed"), json!(["default"]));
    broken.store(false, Ordering::SeqCst);
    // Now everything goes well until the core is to start.
    h.fake().adapter("process.start", |_| Err("no such command".into()));
    next_retry(&mut h, "default");
    assert!(h.secret("active_default").unwrap().contains("192.0.2.20"));
    assert_eq!((sync_of(&h, "failed"), sync_of(&h, "restarted")), (json!(["default"]), json!([])));
}

#[test]
fn a_refresh_leaves_an_exit_that_is_starting_alone_until_it_is_up() {
    let mut fixture = one_exit();
    fixture.st().delayed = true;
    let (mut h, served) = {
        fixture.act("set_core_config", json!({"value": core_config("mihomo")}));
        subscribed(fixture, &["default"])
    };
    assert_eq!(h.status("default")["phase"], "starting");
    *served.lock().unwrap() = nodes("192.0.2.20");
    let stops = h.fake().calls_to("process.stop").len();
    h.act("sub_refresh", json!({"key": "corp"}));
    assert_eq!((sync_of(&h, "waiting"), sync_of(&h, "updated")), (json!(["default"]), json!(["default"])));
    assert_eq!(h.fake().calls_to("process.stop").len(), stops);
    add_tun(&h, "default");
    fire(&mut h, "tunnel_retry");
    assert_eq!(h.status("default")["phase"], "applied");
    assert!(runs_on(&h, "default").contains("192.0.2.10"));
    h.st().delayed = false;
    next_retry(&mut h, "default");
    assert!(runs_on(&h, "default").contains("192.0.2.20"));
    assert_eq!((sync_of(&h, "waiting"), sync_of(&h, "restarted")), (json!([]), json!(["default"])));
}

#[test]
fn an_exit_behind_a_refreshed_front_waits_for_it() {
    let mut chain = chain_fixture();
    chain.act("set_key", json!({"value": private()}));
    chain.act("apply", json!({"key": "default"}));
    let (mut h, served) = subscribed(chain, &["bmid", "aback"]);
    *served.lock().unwrap() = nodes("192.0.2.20");
    h.st().delayed = true;
    h.act("sub_refresh", json!({"key": "corp"}));
    // "aback" sorts first, but "bmid" is in front of it.
    assert_eq!((sync_of(&h, "restarted"), sync_of(&h, "waiting")), (json!(["bmid"]), json!(["aback"])));
    assert!(runs_on(&h, "bmid").contains("192.0.2.20") && runs_on(&h, "aback").contains("192.0.2.10"));
    assert_eq!(h.proc("aback")["state"], "running", "it keeps running meanwhile");
    // Not up yet: it goes on waiting.
    next_retry(&mut h, "aback");
    assert!(runs_on(&h, "aback").contains("192.0.2.10"));
    add_tun(&h, "bmid");
    fire(&mut h, "tunnel_retry");
    h.st().delayed = false;
    next_retry(&mut h, "aback");
    assert!(runs_on(&h, "aback").contains("192.0.2.20"));
    assert_eq!((h.status("bmid")["phase"].clone(), h.status("aback")["phase"].clone()), (json!("applied"), json!("applied")));
    assert_eq!(sync_of(&h, "waiting"), json!([]));
}

#[test]
fn a_late_retry_leaves_what_the_user_did_meanwhile_alone() {
    // Applied by hand, taken down, or given a configuration of its own.
    for way in ["apply", "teardown", "own nodes", "disabled"] {
        let (mut h, served) = subscribed(one_exit(), &["default"]);
        *served.lock().unwrap() = nodes("192.0.2.20");
        h.link_mut("vtundefault", |l| l["flags"] = json!([]));
        h.kv_set("lease_default", merge(h.lease(), json!({"pending": true})));
        h.h.fake.edit_record("status", "default", |s| s["phase"] = json!("starting"));
        h.act("sub_refresh", json!({"key": "corp"}));
        assert_eq!(sync_of(&h, "waiting"), json!(["default"]), "{way}");
        match way {
            "apply" => drop(h.apply()),
            "teardown" => drop(h.act("teardown", json!({}))),
            "own nodes" => {
                h.repair();
                h.act("set_core_config", json!({"format": "links", "driver": "mihomo", "value": nodes("192.0.2.99"), "selected": 0}));
                let mut saved: Value = serde_json::from_str(&h.secret("core_default").unwrap()).unwrap();
                saved.as_object_mut().unwrap().remove("subscription");
                h.st().secrets.insert("core_default".into(), saved.to_string());
            }
            _ => {
                let data = h.fake().data("profiles", "default");
                h.set_profile("default", data, false);
            }
        }
        let starts = h.specs().len();
        shift_clock(120_000.0);
        h.timer("vpn_sub");
        assert_eq!(h.specs().len(), starts, "{way}");
        assert!(h.kv("sub_due_default").is_null(), "{way}");
        assert_eq!(sync_of(&h, "waiting"), json!([]), "{way}");
        assert_eq!(sync_of(&h, "restarted"), if way == "apply" { json!(["default"]) } else { json!([]) }, "{way}");
    }
}

#[test]
fn a_refresh_that_ends_anywhere_still_brings_the_nodes_to_the_core() {
    interrupt_everywhere(
        || {
            let (h, served) = subscribed(one_exit(), &["default"]);
            *served.lock().unwrap() = nodes("192.0.2.20");
            h.fake().clear_calls();
            (h.w, h.h)
        },
        |h| {
            let _ = h.action("sub_refresh", json!({"key": "corp"}));
        },
        |w, h, at| {
            // The page's own refresh is over; the timers do the rest.
            for _ in 0..8 {
                for timer in ["tunnel_retry", "vpn_sub"] {
                    if h.fake.timer(timer).is_some() {
                        h.fire_timer(timer).unwrap_or_else(|err| panic!("{at}: {timer}: {err}"));
                    }
                }
                shift_clock(120_000.0);
            }
            // Its regular refresh, for one that ended before it saved anything.
            shift_clock(25.0 * 3_600_000.0);
            if h.fake.timer("vpn_sub").is_some() {
                h.fire_timer("vpn_sub").unwrap();
            }
            for _ in 0..3 {
                if h.fake.timer("tunnel_retry").is_some() {
                    h.fire_timer("tunnel_retry").unwrap();
                }
            }
            let st = w.lock().unwrap();
            assert!(js::string(&st.owners["vpn_default"].0["config"]).contains("192.0.2.20"), "{at}");
            assert_eq!(st.procs["vpn_default"]["state"], "running", "{at}");
            drop(st);
            assert_eq!(h.fake.data("status", "default")["phase"], "applied", "{at}: {}", h.fake.data("status", "default"));
            assert!(h.fake.kv("sub_due_default").is_none(), "{at}");
        },
    );
}

#[test]
fn overdue_subscriptions_are_fetched_one_at_a_time() {
    let mut h = one_exit();
    let fetched = Arc::new(Mutex::new(Vec::new()));
    let urls = fetched.clone();
    h.fake().adapter("net.http.request", move |args| {
        urls.lock().unwrap().push(js::string(&args[0]["url"]));
        Ok(json!({"status_code": 200, "body_text": nodes("192.0.2.10"), "headers": {}}))
    });
    for key in ["a", "b", "c"] {
        h.act("sub_save", json!({"key": key, "url": format!("https://{key}.example.com/list"), "interface": "eth0", "interval_hours": 1}));
    }
    // One whose address is lost fails like any other and waits its turn.
    h.st().secrets.remove("sub_url_b");
    shift_clock(2.0 * 3_600_000.0);
    for count in 1..=3 {
        fire(&mut h, "vpn_sub");
        let states = ["a", "b", "c"].iter().filter(|key| js::string(&h.fake().data("subscriptions", key)["state"]) != "never").count();
        assert_eq!(states, count);
    }
    assert_eq!(fetched.lock().unwrap().len(), 2);
    assert!(js::string(&h.fake().data("subscriptions", "b")["last_error"]).contains("sub_url_invalid"));
    assert!(js::number(&h.timers()["vpn_sub"]["delay_ms"]) > 50_000.0, "{:?}", h.timers()["vpn_sub"]);
}

#[test]
fn an_exit_that_cannot_take_the_refreshed_nodes_is_named() {
    let (mut h, served) = subscribed(one_exit(), &["default"]);
    let (core, running) = (h.secret("core_default"), runs_on(&h, "default"));
    // More names than a form of the page holds.
    let name = uri_encode(&"香".repeat(128));
    *served.lock().unwrap() = (0..128).map(|n| format!("ss://{}@192.0.2.20:{}#{name}\n", b64url(b"aes-128-gcm:pw"), 1000 + n)).collect();
    let answer = h.act("sub_refresh", json!({"key": "corp"}));
    assert_eq!((answer["node_count"].clone(), answer["failed_profiles"].clone()), (json!(128), json!(["default"])));
    assert_eq!((sync_of(&h, "failed"), sync_of(&h, "updated")), (json!(["default"]), json!([])));
    assert_eq!((h.secret("core_default"), runs_on(&h, "default")), (core, running));
}

// -------------------------------------------------------------- rule sets

#[test]
fn a_rule_set_that_a_core_would_read_at_its_next_start_stays() {
    let delete = |h: &mut Env, name: &str| h.act("file_verify", json!({"op": "delete", "area": "rulesets", "name": name}));
    let save = |h: &mut Env, rules: Value, options: Value| {
        h.act("set_core_config", json!({"format": "links", "driver": "mihomo", "value": import_links(), "selected": 0, "rule_sets": rules, "options": options}));
    };
    let mut h = vpn_files("mihomo", &["cn.mrs"]);
    save(&mut h, json!([{"file": "cn.mrs", "behavior": "domain", "target": "DIRECT"}]), json!({}));
    h.apply();
    // Removed from the draft only: the running configuration names it still.
    save(&mut h, json!([]), json!({}));
    let answer = delete(&mut h, "cn.mrs");
    assert_eq!(answer["accept"], false);
    let error = js::string(&answer["error"]);
    assert!(error.starts_with("[ruleset_in_use]") && error.contains("running configuration of default") && error.contains("apply"), "{error}");
    h.apply();
    assert_eq!(delete(&mut h, "cn.mrs"), json!({"accept": true}));
    // A transparent proxy option names it without a rule-set rule.
    save(&mut h, json!([]), json!({"dns_hijack": true, "dns_direct": ["rule-set:cn.mrs"]}));
    assert!(js::string(&delete(&mut h, "cn.mrs")["error"]).contains("used by default"));
    assert_eq!(delete(&mut h, "other.mrs"), json!({"accept": true}));
    // A configuration of the user's own, in JSON and in YAML.
    for native in [
        json!({"proxies": [], "rule-providers": {"cn": {"type": "file", "behavior": "domain", "format": "mrs", "path": "./veer-rulesets/cn.mrs"}}}).to_string(),
        "proxies: []\nrule-providers:\n  cn:\n    type: file\n    behavior: domain\n    format: mrs\n    path: ./veer-rulesets/cn.mrs\n".to_string(),
    ] {
        h.act("set_core_config", json!({"value": native}));
        assert!(js::string(&delete(&mut h, "cn.mrs")["error"]).contains("used by default"), "{native}");
        assert_eq!(delete(&mut h, "n.mrs"), json!({"accept": true}));
    }
}

#[test]
fn a_rule_set_download_is_noted_before_it_can_end_the_worker() {
    let mut h = vpn_files("mihomo", &[]);
    h.fake().adapter("net.link.list", |_| Ok(json!([{"name": "eth0", "kind": "device", "up": true, "addresses": ["192.0.2.1/24"]}])));
    h.act("ruleset_source_save", json!({"name": "cn.list", "url": "https://rules.example/cn.list", "interval_hours": 1}));
    let fake = h.h.fake.clone();
    h.fake().adapter("net.http.request", move |_| {
        fake.cut_after(0);
        Err("cut off".into())
    });
    for failures in 1..=3u32 {
        let due = js::number(&h.fake().data("ruleset_sources", "cn.list")["next_update_at"]);
        shift_clock(due - crate::now() + 1.0);
        let _ = h.h.fire_timer("vpn_rulesets");
        h.h.restart().unwrap();
        let record = h.fake().data("ruleset_sources", "cn.list");
        // The first may just be running; after two the page says it.
        assert_eq!((record["state"].clone(), record["consecutive_failures"].clone()), (json!(if failures == 1 { "never" } else { "error" }), json!(failures)));
        assert_eq!(js::string(&record["last_error"]).contains("did not finish"), failures > 1);
        assert!(js::number(&h.timers()["vpn_rulesets"]["delay_ms"]) >= 50_000.0 * f64::from(1 << (failures - 1)));
    }
}

#[test]
fn a_rule_set_whose_outcome_cannot_be_stored_waits() {
    let mut h = vpn_files("mihomo", &["cn.mrs"]);
    let (served, _, _) = serve_rule_downloads(&h);
    let url = "https://rules.example/cn.mrs";
    h.act("set_core_config", json!({"format": "links", "driver": "mihomo", "value": import_links(), "selected": 0, "rule_sets": [{"file": "cn.mrs", "behavior": "domain", "target": "DIRECT"}]}));
    h.apply();
    h.act("ruleset_source_save", json!({"name": "cn.mrs", "url": url, "interval_hours": 6}));
    let due = |h: &Env| js::number(&h.fake().data("ruleset_sources", "cn.mrs")["next_update_at"]) - crate::now();
    // The host quotes where a server wanted to send the download.
    served.lock().unwrap().insert(url.into(), Err(format!("Get \"https://other.example/{}\": cross-origin HTTP redirects are not allowed", "a?b=1&c/".repeat(8000))));
    h.act_err("ruleset_update", json!({"name": "cn.mrs"}));
    assert!(js::string(&h.fake().data("ruleset_sources", "cn.mrs")["last_error"]).len() < 1000);
    assert!(due(&h) >= 50_000.0);
    // The core that should start again with the new file cannot be stopped.
    served.lock().unwrap().insert(url.into(), Ok(json!({"status_code": 200, "body_hex": "28b52ffd0102"})));
    let (w, busy) = (h.w.clone(), Arc::new(AtomicBool::new(true)));
    let fails = busy.clone();
    h.fake().adapter("process.stop", move |args| {
        if fails.load(Ordering::SeqCst) {
            return Err("the host is busy".into());
        }
        let mut st = w.lock().unwrap();
        let id = js::string(&args[0]);
        st.procs.remove(&id);
        st.links.retain(|l| l["ifname"] != json!(format!("vtun{}", &id[4..])));
        Ok(json!({}))
    });
    let err = h.act_err("ruleset_update", json!({"name": "cn.mrs"}));
    let record = h.fake().data("ruleset_sources", "cn.mrs");
    assert_eq!((record["state"].clone(), record["last_error"].clone(), record["consecutive_failures"].clone()), (json!("error"), json!(err), json!(2)));
    assert!(due(&h) >= 110_000.0);
    // The file is in place, but the core has not read it: the next attempt
    // sees to that, and the one after it has nothing to do.
    busy.store(false, Ordering::SeqCst);
    let done = h.act("ruleset_update", json!({"name": "cn.mrs"}));
    assert_eq!((&done["changed"], js::array(&done["restarted"]).len()), (&json!(true), 1), "{done}");
    let done = h.act("ruleset_update", json!({"name": "cn.mrs"}));
    assert_eq!((&done["changed"], js::array(&done["restarted"]).len()), (&json!(false), 0), "{done}");
}
