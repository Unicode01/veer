use std::sync::{Arc, Mutex};

use veer_plugin::testing::{FakeHost, Harness};
use veer_plugin::{json, Value};

use super::*;

/// The payload the router page builds from its form (ui/index.html payload()).
fn form_payload(cfg: &Value, password: &str) -> Value {
    let pppoe = &cfg["wan"]["pppoe"];
    json!({
        "wan": {
            "mode": cfg["wan"]["mode"], "source_ip": cfg["wan"]["source_ip"], "egress_interface": "",
            "pppoe": {
                "interface": pppoe["interface"], "mac_mode": pppoe["mac_mode"], "mac_address": pppoe["mac_address"],
                "username": pppoe["username"], "password": password, "service": pppoe["service"], "auth": pppoe["auth"],
                "negotiate_ipv6": pppoe["negotiate_ipv6"], "request_pd": pppoe["request_pd"],
                "install_tunnel": pppoe["install_tunnel"], "auto_redial": pppoe["auto_redial"],
            },
        },
        "lan": {
            "bridge": cfg["lan"]["bridge"], "ports": cfg["lan"]["ports"], "addresses": cfg["lan"]["addresses"], "mtu": cfg["lan"]["mtu"],
            "auto_egress_nat": cfg["lan"]["auto_egress_nat"], "dhcpv4_enabled": cfg["lan"]["dhcpv4_enabled"],
            "dns_mode": cfg["lan"]["dns_mode"], "dns_servers": cfg["lan"]["dns_servers"], "protocol": "tcp+udp+icmp",
            "nat_type": cfg["lan"]["nat_type"], "redirect_mode": "",
        },
    })
}

#[test]
fn canonical_and_legacy_pppoe_settings_round_trip() {
    let input = json!({"wan": {"mode": "pppoe", "pppoe_interface": "eth0", "username": "alice", "password": "saved",
        "mac_mode": "manual", "mac_address": "02:00:00:00:00:01", "negotiate_ipv6": true, "request_pd": true,
        "install_tunnel": false, "auto_redial": false}});
    for config in [input.clone(), normalize_config(&input).unwrap()] {
        let normalized = normalize_config(&config).unwrap();
        let actual = &normalize_config(&form_payload(&normalized, "saved")).unwrap()["wan"]["pppoe"];
        assert_eq!(actual["interface"], "eth0");
        assert_eq!(actual["username"], "alice");
        assert_eq!(actual["password"], "saved");
        assert_eq!(actual["mac_mode"], "manual");
        assert_eq!(actual["mac_address"], "02:00:00:00:00:01");
        assert_eq!(actual["negotiate_ipv6"], true);
        assert_eq!(actual["request_pd"], true);
        assert_eq!(actual["install_tunnel"], false);
        assert_eq!(actual["auto_redial"], false);
    }
}

#[test]
fn invalid_settings_are_rejected() {
    assert!(normalize_config(&json!({"wan": {"mode": "dhcp"}})).unwrap_err().to_string().contains("existing or pppoe"));
    assert!(normalize_config(&json!({"lan": {"protocol": "sctp"}})).is_err());
    assert!(normalize_config(&json!({"lan": {"dns_mode": "weird"}})).is_err());
    assert!(normalize_config(&json!({"wan": {"pppoe": {"auth": "eap"}}})).is_err());
    let protected = normalize_config(&json!({"lan": {"bridge": "vmbr0"}})).unwrap();
    assert_eq!(protected["lan"]["preserve_bridge"], true);
    assert_eq!(normalize_config(&json!({"lan": {"protocol": "udp,tcp"}})).unwrap()["lan"]["protocol"], "tcp+udp");
}

fn wizard() -> Harness<RouterWizard> {
    Harness::<RouterWizard>::load(concat!(env!("CARGO_MANIFEST_DIR"), "/plugin.json"), FakeHost::new())
}

#[test]
fn a_saved_password_stays_out_of_the_form_and_survives_apply() {
    let h = wizard();
    let config = normalize_config(&json!({"wan": {"mode": "pppoe", "pppoe_interface": "eth0", "username": "alice", "password": "saved"}})).unwrap();
    h.fake.put_record(CONFIG_RESOURCE, CONFIG_KEY, config.clone(), true);
    let payload = form_payload(&config, "__redacted__");
    assert_eq!(load_config_from_payload(&h.host, &payload).unwrap()["wan"]["pppoe"]["password"], "saved");
    let replaced = form_payload(&config, "replacement");
    assert_eq!(load_config_from_payload(&h.host, &replaced).unwrap()["wan"]["pppoe"]["password"], "replacement");
    h.fake.delete_record(CONFIG_RESOURCE, CONFIG_KEY);
    let err = load_config_from_payload(&h.host, &payload).unwrap_err();
    assert!(err.to_string().contains("No saved PPPoE password"), "{err}");
}

/// Models the durable operations journal and the downstream plugin services.
#[derive(Default)]
struct Downstream {
    operations: Vec<Value>,
    calls: Vec<(String, String, Value)>,
    fail_action: Option<(String, String)>,
    /// The action fails this time only.
    fail_once: bool,
    /// The provider answers no dial.
    outage: bool,
    /// The provider is back at this call: PPPoE Client's redial succeeds.
    back_at: Option<(String, String)>,
    /// And gone once more right after that.
    out_again: bool,
    /// The host stops the handler during this call: the other plugin gets it
    /// done, and nothing the handler asks for is heard until a restart.
    cut_at: Option<(String, String)>,
    cut: bool,
    /// What a teardown of a plugin leaves in its status, by (plugin, key).
    leftovers: Vec<(&'static str, &'static str, Value)>,
    /// Records by (plugin, resource, key).
    records: std::collections::BTreeMap<(String, String, String), Value>,
}

impl Downstream {
    fn put(&mut self, plugin: &str, resource: &str, key: &str, data: Value) {
        self.records.insert((plugin.into(), resource.into(), key.into()), data);
    }

    /// The calls since the last time this was asked.
    fn take_calls(&mut self) -> Vec<String> {
        self.calls.drain(..).map(|(plugin, action, _)| format!("{plugin}.{action}")).collect()
    }
}

fn orchestrated() -> (Arc<Mutex<Downstream>>, Harness<RouterWizard>) {
    let fake = FakeHost::new();
    let d = Arc::new(Mutex::new(Downstream::default()));
    // The journal as the host keeps it, except that one begun again under its
    // key is another one here: the tests look at those before it.
    for method in ["resources.set", "resources.delete"] {
        let m = d.clone();
        let builtin = Arc::downgrade(&fake);
        fake.adapter(method, move |args| {
            if m.lock().unwrap().cut {
                return Err("cut off".into());
            }
            builtin.upgrade().unwrap().call_builtin(method, args)
        });
    }
    let m = d.clone();
    fake.adapter("operations.begin", move |args| {
        let mut d = m.lock().unwrap();
        if let Some(open) = d.operations.iter().find(|op| op["key"] == args[0]["key"] && op["resumable"] == true) {
            if open["kind"] != args[0]["kind"] || open["input"] != args[0]["input"] {
                return Err(format!("operations.begin: operation key {} already belongs to a different request", args[0]["key"]));
            }
            return Ok(open.clone());
        }
        let id = format!("op{}", d.operations.len() + 1);
        let mut op = args[0].clone();
        op["id"] = json!(id);
        op["revision"] = json!(1);
        op["attempts"] = json!(0);
        op["phase"] = json!("");
        op["status"] = json!("pending");
        op["resumable"] = json!(true);
        d.operations.push(op.clone());
        Ok(op)
    });
    let update = |d: &mut Downstream, args: &[Value], from: &[&str], edit: &dyn Fn(&mut Value)| -> Result<Value, String> {
        if d.cut {
            return Err("cut off".into());
        }
        let op = d.operations.iter_mut().find(|op| op["id"] == args[0]).ok_or("no such operation")?;
        if op["revision"] != args[1] || !from.iter().any(|status| op["status"] == *status) {
            return Err(format!("operation is stale or not running: {op}"));
        }
        edit(op);
        op["revision"] = json!(op["revision"].as_i64().unwrap() + 1);
        Ok(op.clone())
    };
    let m = d.clone();
    fake.adapter("operations.claim", move |args| {
        update(&mut m.lock().unwrap(), args, &["pending", "running"], &|op| {
            op["status"] = json!("running");
            op["attempts"] = json!(op["attempts"].as_i64().unwrap() + 1);
        })
    });
    let m = d.clone();
    fake.adapter("operations.checkpoint", move |args| {
        update(&mut m.lock().unwrap(), args, &["running"], &|op| {
            op["phase"] = args[2]["phase"].clone();
            op["state"] = args[2]["state"].clone();
        })
    });
    let m = d.clone();
    fake.adapter("operations.complete", move |args| {
        update(&mut m.lock().unwrap(), args, &["running"], &|op| {
            op["status"] = json!("completed");
            op["resumable"] = json!(false);
            op["result"] = args[2].clone();
        })
    });
    for (method, status) in [("operations.fail", "failed"), ("operations.cancel", "cancelled")] {
        let m = d.clone();
        fake.adapter(method, move |args| {
            update(&mut m.lock().unwrap(), args, &["running"], &|op| {
                op["status"] = json!(status);
                op["resumable"] = json!(false);
                op["error"] = args[2]["error"].clone();
            })
        });
    }
    let m = d.clone();
    fake.adapter("operations.get", move |args| {
        let d = m.lock().unwrap();
        if d.cut {
            return Err("cut off".into());
        }
        Ok(d.operations.iter().find(|op| op["id"] == args[0]).cloned().unwrap_or(Value::Null))
    });
    let m = d.clone();
    fake.adapter("operations.list", move |args| {
        let resumable_only = args[0]["resumable"] == true;
        Ok(Value::Array(m.lock().unwrap().operations.iter().filter(|op| !resumable_only || op["resumable"] == true).cloned().collect()))
    });
    let m = d.clone();
    fake.adapter("operations.getByKey", move |args| Ok(m.lock().unwrap().operations.iter().rev().find(|op| op["key"] == args[0]).cloned().unwrap_or(Value::Null)));
    fake.adapter("plugins.services.resolve", |args| {
        let service = args[0]["service"].as_str().unwrap();
        let actions = match service {
            "wan.adapter" => json!(["apply_session", "prepare_handoff", "teardown"]),
            "lan.adapter" => json!(["apply_network", "teardown"]),
            "pppoe.client" => json!(["dial", "disconnect", "clear_state"]),
            _ => json!([]),
        };
        Ok(json!({"service": {"id": service, "actions": actions, "resources": ["status", "egress_nat_plans", "wan_links", "sessions"]}}))
    });
    let m = d.clone();
    fake.adapter("plugins.services.call", move |args| {
        let mut d = m.lock().unwrap();
        let provider = args[0]["provider"].as_str().unwrap().to_string();
        let action = args[0]["action"].as_str().unwrap().to_string();
        if d.cut {
            return Err("cut off".into());
        }
        d.calls.push((provider.clone(), action.clone(), args[0]["payload"].clone()));
        d.cut = d.cut_at.as_ref() == Some(&(provider.clone(), action.clone()));
        if d.back_at.as_ref() == Some(&(provider.clone(), action.clone())) {
            (d.back_at, d.outage) = (None, d.out_again);
            let last = d.records[&("pppoe_client".into(), "sessions".into(), "last".into())].clone();
            d.put("pppoe_client", "sessions", "last", js::merge(&last, &session(true)));
        }
        if d.fail_action.as_ref() == Some(&(provider.clone(), action.clone())) {
            if d.fail_once {
                (d.fail_action, d.fail_once) = (None, false);
            }
            return Err(format!("{provider}.{action} failed"));
        }
        // Records as the plugins write them: WAN Core has the driver of the
        // session PPPoE Client publishes, which is "pppoe".
        let payload = &args[0]["payload"];
        let handoff = |phase: &str, driver: &str| json!({"phase": phase, "driver": driver, "driver_plugin": "pppoe_client", "local_interface": "veerlocal0"});
        if provider == "wan_core" && action != "teardown" {
            for (field, value) in payload.as_object().unwrap().iter().filter(|(field, _)| field.starts_with("install_default_route")) {
                d.put("wan_core", "profiles", field, value.clone());
            }
        }
        match (provider.as_str(), action.as_str()) {
            ("pppoe_client", "dial") => {
                let dialed = json!({"profile_key": payload["profile_key"], "interface": payload["interface"], "username": payload["username"],
                    "dialed_password": payload["password"]});
                let last = d.records.get(&("pppoe_client".into(), "sessions".into(), "last".into())).cloned().unwrap_or_default();
                if session_is_up(&last) && payload["replace"] != true {
                    return Ok(json!({"phase": "applied"}));
                }
                if d.outage {
                    // One that waits, or was up a moment ago, goes on as it was.
                    let asked = payload["redial_on_failure"] == true && payload["auto_redial"] != false;
                    if session_is_up(&last) {
                        d.put("pppoe_client", "sessions", "last", js::merge(&last, &waiting()));
                        return Err("PADO timeout".into());
                    }
                    if asked || last["phase"] != "redial_wait" {
                        let last = if asked { waiting() } else { js::merge(&session(false), &json!({"phase": "timeout", "desired_state": ""})) };
                        d.put("pppoe_client", "sessions", "last", js::merge(&last, &dialed));
                    }
                    return if asked { Ok(json!({"phase": "applied"})) } else { Err("PADO timeout".into()) };
                }
                d.put("pppoe_client", "sessions", "last", js::merge(&session(true), &dialed));
                let published = js::merge(&handoff("applied", "pppoe"), &json!({"ipv4": "100.64.0.2", "dns_servers": ["192.0.2.53"]}));
                d.put("wan_core", "status", &js::text(&payload["wan_id"]), published);
            }
            ("wan_core", "prepare_handoff") => d.put("wan_core", "status", &js::text(&payload["key"]), handoff("prepared", "pppoe_client")),
            ("wan_core", "teardown") => {
                if payload["usable"] != false && payload["install_default_route_v6"] == true {
                    return Err("segmented IPv6 default route requires delegated/source prefix, IPv6 peer gateway and peer MAC".into());
                }
                d.put("wan_core", "status", &js::text(&payload["key"]), handoff("deleted", "pppoe_client"));
            }
            ("pppoe_client", "disconnect") => {
                let last = d.records.get(&("pppoe_client".into(), "sessions".into(), "last".into())).cloned().unwrap_or_default();
                if last["desired_state"] == "up" && payload.get("interface").is_some_and(|interface| *interface != last["interface"]) {
                    return Err(format!("stored L2 identity belongs to {}, want {}", last["interface"], payload["interface"]));
                }
                d.put("pppoe_client", "sessions", "last", session(false));
                if d.records.keys().any(|(plugin, _, key)| plugin == "wan_core" && *key == js::text(&payload["wan_id"])) {
                    d.put("wan_core", "status", &js::text(&payload["wan_id"]), handoff("disabled", "pppoe"));
                }
            }
            ("lan_core", "apply_network") => {
                let status = json!({"phase": "applied", "bridge": args[0]["payload"]["bridge"], "bridge_addresses": args[0]["payload"]["addresses"]});
                let key = ("lan_core".to_string(), "status".to_string(), "default".to_string());
                if d.records.get(&key).is_none_or(|status| status["phase"] == "deleted" || status.get("bridge_addresses").is_some()) {
                    d.records.insert(key, status);
                }
            }
            ("lan_core", "teardown") => d.put("lan_core", "status", "default", json!({"phase": "deleted"})),
            _ => {}
        }
        for (plugin, key, over) in d.leftovers.clone() {
            if (provider.as_str(), action.as_str()) == (plugin, "teardown") {
                d.put(plugin, "status", key, over);
            }
        }
        if d.cut {
            return Err("cut off".into());
        }
        Ok(json!({"phase": "applied"}))
    });
    let m = d.clone();
    fake.adapter("plugins.resources.list", move |args| {
        let d = m.lock().unwrap();
        let (plugin, resource) = (args[0].as_str().unwrap(), args[1].as_str().unwrap());
        Ok(Value::Array(d.records.iter().filter(|((p, r, _), _)| p == plugin && r == resource).map(|((_, _, key), data)| json!({"key": key, "enabled": true, "data": data})).collect()))
    });
    fake.adapter("net.link.list", |_| Ok(json!([{"name": "lo"}, {"name": "eth0"}, {"name": "eth1"}, {"name": "eth2"}])));
    let h = Harness::<RouterWizard>::load(concat!(env!("CARGO_MANIFEST_DIR"), "/plugin.json"), fake);
    (d, h)
}

fn session(up: bool) -> Value {
    json!({"profile_key": "default", "phase": if up { "installed" } else { "disconnected" }, "desired_state": if up { "up" } else { "down" },
        "lcp_ready": up, "padt_sent": !up, "session_id": 7, "ac_mac": "02:00:00:00:00:fe", "interface": "eth0"})
}

/// One that was up and waits to be dialed again.
fn waiting() -> Value {
    js::merge(&session(true), &json!({"phase": "redial_wait", "lcp_ready": false}))
}

fn pppoe_router(password: &str, mtu: u64) -> Value {
    json!({"wan": {"mode": "pppoe", "pppoe": {"interface": "eth0", "username": "alice", "password": password}}, "lan": {"bridge": "br-lan", "ports": ["eth1"], "mtu": mtu}})
}

const FULL_DIAL: [&str; 3] = ["wan_core.prepare_handoff", "pppoe_client.dial", "lan_core.apply_network"];
const REDIAL: [&str; 4] = ["pppoe_client.disconnect", "wan_core.prepare_handoff", "pppoe_client.dial", "lan_core.apply_network"];

#[test]
fn an_online_pppoe_session_is_redialed_for_new_settings_and_left_alone_otherwise() {
    let (d, mut h) = orchestrated();
    h.query("apply_router", pppoe_router("old", 1500));
    assert_eq!(d.lock().unwrap().take_calls(), FULL_DIAL);

    // A LAN change leaves the session and WAN Core's record of it alone.
    let status = h.query("apply_router", pppoe_router("__redacted__", 1400));
    assert_eq!(d.lock().unwrap().take_calls(), ["lan_core.apply_network"]);
    assert_eq!((status["phase"].clone(), status["steps"][0]["name"].clone(), status["steps"][0]["detail"].clone()), (json!("applied"), json!("pppoe_client.dial"), json!("unchanged")));

    // A new password reaches the session: the old one ends first, on the
    // interface PPPoE Client knows.
    h.query("apply_router", pppoe_router("new", 1400));
    {
        let mut d = d.lock().unwrap();
        assert_eq!(d.calls[2].2["password"], "new");
        assert_eq!(d.take_calls(), REDIAL);
    }
    let mut moved = pppoe_router("new", 1400);
    moved["wan"]["pppoe"]["interface"] = json!("eth2");
    h.query("apply_router", moved);
    {
        let mut d = d.lock().unwrap();
        assert_eq!((d.calls[0].2["interface"].clone(), d.calls[2].2["interface"].clone()), (json!("eth0"), json!("eth2")));
        assert!(d.calls[0].2.get("local_interface").is_none(), "{}", d.calls[0].2);
        assert_eq!(d.take_calls(), REDIAL);
    }

    // A session that is down is dialed without a disconnect.
    d.lock().unwrap().put("pppoe_client", "sessions", "last", session(false));
    h.query("apply_router", pppoe_router("new", 1400));
    assert_eq!(d.lock().unwrap().take_calls(), FULL_DIAL);
}

/// The page sends the fields it shows; the others are not reset by it.
#[test]
fn settings_the_page_does_not_show_outlive_an_apply_from_it() {
    let (d, mut h) = orchestrated();
    let mut first = pppoe_router("old", 1500);
    first["wan"]["mtu"] = json!(1480);
    first["wan"]["pppoe"]["keepalive_interval_ms"] = json!(5000);
    first["lan"]["bridge"] = json!("vmbr1");
    h.query("apply_router", first);
    d.lock().unwrap().take_calls();
    let stored = h.fake.data(CONFIG_RESOURCE, CONFIG_KEY);
    assert_eq!(stored["lan"]["preserve_bridge"], true);
    let mut form = form_payload(&stored, "__redacted__");
    form["lan"]["mtu"] = json!(1400);
    form["lan"]["bridge"] = json!("br-lan");
    assert_eq!(h.query("check_router", form.clone())["redial"], false);
    h.query("apply_router", form);
    assert_eq!(d.lock().unwrap().take_calls(), ["lan_core.apply_network"]);
    let now = h.fake.data(CONFIG_RESOURCE, CONFIG_KEY);
    assert_eq!((now["wan"]["mtu"].clone(), now["wan"]["pppoe"]["keepalive_interval_ms"].clone(), now["lan"]["mtu"].clone()), (json!(1480), json!(5000), json!(1400)));
    // Whether a bridge is protected goes by its name.
    assert_eq!(now["lan"]["preserve_bridge"], false);
}

/// The fields may come flat; a stored configuration does not cover them up.
#[test]
fn flat_fields_change_a_stored_configuration() {
    let (d, mut h) = orchestrated();
    h.query("apply_router", pppoe_router("old", 1500));
    d.lock().unwrap().take_calls();
    h.query("apply_router", json!({"wan": {"mode": "pppoe", "pppoe_interface": "eth2", "username": "bob", "password": "new"}}));
    {
        let mut d = d.lock().unwrap();
        let dial = d.calls[2].2.clone();
        assert_eq!((dial["interface"].clone(), dial["username"].clone(), dial["password"].clone()), (json!("eth2"), json!("bob"), json!("new")));
        assert_eq!(d.take_calls(), REDIAL);
    }
    h.query("apply_router", json!({"pppoe_username": "carol", "lan_mtu": 1400, "dns_mode": "disabled"}));
    let stored = h.fake.data(CONFIG_RESOURCE, CONFIG_KEY);
    assert_eq!((stored["wan"]["pppoe"]["username"].clone(), stored["wan"]["pppoe"]["password"].clone(), stored["wan"]["mtu"].clone()), (json!("carol"), json!("new"), json!(1492)));
    assert_eq!((stored["lan"]["mtu"].clone(), stored["lan"]["dns_mode"].clone(), stored["lan"]["ports"].clone()), (json!(1400), json!("disabled"), json!(["eth1"])));
    // An empty value or null takes one back; a field that is not there does not.
    h.query("apply_router", json!({"lan": {"ports": [], "dns_mode": null}, "wan": {"pppoe": {"service": "isp"}}}));
    let stored = h.fake.data(CONFIG_RESOURCE, CONFIG_KEY);
    assert_eq!((stored["lan"]["ports"].clone(), stored["lan"]["mtu"].clone()), (json!([]), json!(1400)));
    assert_eq!((stored["lan"]["dns_mode"].clone(), stored["wan"]["pppoe"]["service"].clone()), (json!("auto"), json!("isp")));
    h.query("apply_router", json!({"lan": {"mtu": null, "addresses": null, "auto_egress_nat": null}, "wan": {"mtu": null, "pppoe": {"service": null, "password": null}}}));
    let stored = h.fake.data(CONFIG_RESOURCE, CONFIG_KEY);
    assert_eq!((stored["lan"]["mtu"].clone(), stored["lan"]["addresses"].clone(), stored["lan"]["auto_egress_nat"].clone()), (json!(1500), json!(["192.168.100.1/24"]), json!(true)));
    let pppoe = &stored["wan"]["pppoe"];
    assert_eq!((pppoe["service"].clone(), pppoe["password"].clone(), pppoe["username"].clone()), (json!(""), json!("new"), json!("carol")), "a password is not shown and cannot be taken back");
}

fn existing_router(source_ip: &str) -> Value {
    json!({"wan": {"mode": "existing", "egress_interface": "eth0", "source_ip": source_ip}, "lan": {"bridge": "br-lan", "ports": ["eth1"], "dns_mode": "disabled"}})
}

/// The interface and address of an existing WAN are no part of a PPPoE one.
#[test]
fn a_pppoe_wan_does_not_get_what_the_existing_one_had() {
    let (d, mut h) = orchestrated();
    h.query("apply_router", existing_router("203.0.113.5"));
    assert_eq!(d.lock().unwrap().calls[0].2["wan_egress_source_ip"], "203.0.113.5");
    d.lock().unwrap().take_calls();
    let status = h.query("apply_router", json!({"wan": {"mode": "pppoe", "pppoe": {"interface": "eth2", "username": "alice", "password": "pw"}}}));
    let d = d.lock().unwrap();
    assert_eq!(d.calls[0].2["real_interface"], "eth2");
    assert_eq!((d.calls[2].2["wan_egress_interface"].clone(), d.calls[2].2["wan_egress_source_ip"].clone()), (json!(""), json!("")));
    assert_ne!(status["wan_egress_interface"], "eth0");
    assert_eq!(h.fake.data(CONFIG_RESOURCE, CONFIG_KEY)["wan"]["source_ip"], "203.0.113.5", "kept for the way back");
}

#[test]
fn a_change_to_an_existing_wan_ends_the_pppoe_session() {
    const HANGUP: [&str; 3] = ["pppoe_client.disconnect", "wan_core.teardown", "lan_core.apply_network"];
    let (d, mut h) = orchestrated();
    h.query("apply_router", pppoe_router("pw", 1500));
    d.lock().unwrap().take_calls();
    // The servers the session was given leave with it.
    let mut inherits = existing_router("");
    inherits["lan"] = json!({"dhcpv4_enabled": true, "dns_mode": "auto"});
    let err = h.action("check_router", inherits).unwrap_err();
    assert!(err.to_string().contains("no DNS servers to inherit"), "{err}");

    // It fails: the session comes back.
    d.lock().unwrap().fail_action = Some(("lan_core".into(), "apply_network".into()));
    let check = h.query("check_router", existing_router(""));
    assert_eq!((check["hangup"].clone(), check["redial"].clone()), (json!(true), json!(false)));
    h.action("apply_router", existing_router("")).unwrap_err();
    {
        let mut d = d.lock().unwrap();
        assert_eq!(d.calls[0].2["interface"], "eth0");
        let calls = d.take_calls();
        assert_eq!(calls[..3], HANGUP);
        assert_eq!(calls[3..7], ["lan_core.teardown", "wan_core.prepare_handoff", "pppoe_client.dial", "lan_core.apply_network"]);
        d.fail_action = None;
    }
    h.query("apply_router", pppoe_router("__redacted__", 1500));
    d.lock().unwrap().take_calls();

    // One that waits to be dialed again ends as well.
    d.lock().unwrap().put("pppoe_client", "sessions", "last", json!({"profile_key": "default", "phase": "redial_wait", "desired_state": "up", "lcp_ready": false}));
    h.query("apply_router", existing_router(""));
    assert_eq!(d.lock().unwrap().take_calls(), HANGUP);
    assert!(h.fake.record(RUNS_RESOURCE, RUN_DIALED).is_none());
    // One dialed on PPPoE Client's page since is not the wizard's.
    d.lock().unwrap().put("pppoe_client", "sessions", "last", session(true));
    assert_eq!(h.query("check_router", existing_router(""))["hangup"], false);
    h.query("apply_router", existing_router(""));
    h.query("teardown_router", json!({}));
    assert_eq!(d.lock().unwrap().take_calls(), ["lan_core.apply_network", "lan_core.teardown"]);
}

/// PPPoE Client's page may have dialed the same profile with another account.
#[test]
fn a_session_of_another_account_is_not_taken_for_the_wizards() {
    let (d, mut h) = orchestrated();
    h.query("apply_router", pppoe_router("pw", 1500));
    d.lock().unwrap().take_calls();
    d.lock().unwrap().put("pppoe_client", "sessions", "last", js::merge(&session(true), &json!({"username": "bob"})));
    assert_eq!(h.query("check_router", pppoe_router("__redacted__", 1500))["redial"], true);
    h.query("apply_router", pppoe_router("__redacted__", 1500));
    assert_eq!(d.lock().unwrap().take_calls(), REDIAL);
}

/// A version that kept no configuration in force has it in the stored one.
#[test]
fn after_an_update_the_stored_configuration_is_the_one_in_force() {
    let (d, mut h) = orchestrated();
    let lan = |mtu: u64| json!({"dhcpv4_enabled": true, "dns_mode": "auto", "mtu": mtu});
    let router = |mtu: u64| json!({"wan": {"mode": "existing", "egress_interface": "ppp0"}, "lan": lan(mtu)});
    let applied = |h: &Harness<RouterWizard>, phase: &str, cfg: &Value| {
        h.fake.put_record(CONFIG_RESOURCE, CONFIG_KEY, normalize_config(cfg).unwrap(), true);
        h.fake.put_record("status", CONFIG_KEY, json!({"phase": phase}), true);
    };
    applied(&h, "applied", &router(1500));
    // ppp0 and its DNS servers are there only while the link is up.
    h.query("apply_router", router(1400));
    assert_eq!(d.lock().unwrap().take_calls(), ["lan_core.apply_network"]);

    // v0.7.0 wrote "refreshed" over it, or an apply failed since: then it goes
    // by the LAN. One that was only stored, through the API, is not in force.
    let (d, mut h) = orchestrated();
    d.lock().unwrap().put("pppoe_client", "sessions", "last", session(true));
    for (phase, lan, in_force) in [("applied", "", true), ("partial", "", true), ("rolled_back", "", false), ("rolled_back", "applied", true), ("refreshed", "", false), ("refreshed", "partial", true), ("stored", "applied", false), ("", "applied", false), ("deleted", "", false)] {
        applied(&h, phase, &pppoe_router("pw", 1500));
        d.lock().unwrap().put("lan_core", "status", "default", json!({"phase": lan}));
        assert_eq!(h.query("check_router", existing_router(""))["hangup"], in_force, "{phase} {lan}");
    }
}

#[test]
fn a_teardown_is_for_what_is_in_force_until_it_is_done() {
    let (d, mut h) = orchestrated();
    h.query("apply_router", pppoe_router("pw", 1500));
    d.lock().unwrap().take_calls();
    h.fake.edit_record(CONFIG_RESOURCE, CONFIG_KEY, |stored| {
        stored["wan"]["mode"] = json!("existing");
        stored["lan"]["id"] = json!("guest");
    });
    let all = ["lan_core.teardown", "pppoe_client.disconnect", "wan_core.teardown"];
    d.lock().unwrap().fail_action = Some(("pppoe_client".into(), "disconnect".into()));
    h.action("teardown_router", json!({})).unwrap_err();
    d.lock().unwrap().fail_action = None;
    assert_eq!(h.fake.data("status", CONFIG_KEY)["phase"], "teardown_partial");
    // What is half torn down is no session to keep and nothing to go back to,
    // and no LAN to leave behind for another one.
    let mut again = pppoe_router("pw", 1500);
    let err = h.action("check_router", again.clone()).unwrap_err();
    assert!(err.to_string().contains("the LAN id cannot change"), "{err}");
    again["lan"]["id"] = json!("default");
    let check = h.query("check_router", again);
    assert_eq!((check["redial"].clone(), check["in_force"].clone()), (json!(true), json!(false)));
    h.query("teardown_router", json!({}));
    {
        let mut d = d.lock().unwrap();
        assert!(d.calls.iter().all(|(plugin, _, payload)| plugin != "lan_core" || payload["lan_id"] == "default"));
        assert_eq!(d.take_calls(), [all, all].concat());
    }
    for run in [RUN_APPLIED, RUN_DIALED] {
        assert!(h.fake.record(RUNS_RESOURCE, run).is_none(), "{run}");
    }
    let stored = h.fake.record(CONFIG_RESOURCE, CONFIG_KEY).unwrap();
    assert_eq!((stored["enabled"].clone(), stored["data"]["lan"]["id"].clone(), stored["data"]["wan"]["pppoe"]["password"].clone()), (json!(false), json!("guest"), json!("pw")));
    // Nothing of the wizard's is left for the plugin to take along when it
    // stops, and the LAN may be another one now.
    h.deactivate().unwrap();
    assert!(d.lock().unwrap().take_calls().is_empty());
    h.query("check_router", pppoe_router("pw", 1500));
}

/// LAN Core and WAN Core answer a teardown they did not get done with as well.
#[test]
fn a_teardown_that_leaves_something_behind_can_be_repeated() {
    let (d, mut h) = orchestrated();
    for (plugin, status, want) in [
        ("lan_core", json!({"phase": "delete_partial", "last_error": "failed to detach 1 LAN port(s)"}), "lan_core.teardown: failed to detach 1 LAN port(s)"),
        ("wan_core", json!({"phase": "delete_failed", "driver_plugin": "pppoe_client", "last_error": "link is busy"}), "wan_core.teardown: link is busy"),
        ("wan_core", json!({"phase": "delete_partial"}), "wan_core.teardown: not everything could be removed"),
    ] {
        h.query("apply_router", pppoe_router("pw", 1500));
        d.lock().unwrap().leftovers = vec![(plugin, "default", status)];
        let err = h.action("teardown_router", json!({})).unwrap_err();
        assert!(err.to_string().contains(want), "{err}");
        assert_eq!(h.fake.data("status", CONFIG_KEY)["phase"], "teardown_partial");
        assert!(h.fake.record(RUNS_RESOURCE, RUN_APPLIED).is_some() && h.fake.record(RUNS_RESOURCE, RUN_DIALED).is_some());
        d.lock().unwrap().leftovers.clear();
        assert_eq!(h.query("teardown_router", json!({}))["phase"], "deleted");
        assert!(h.fake.record(RUNS_RESOURCE, RUN_APPLIED).is_none());
    }
}

/// PPPoE Client's page may have dialed the profile on another interface since,
/// and the stored configuration may hold a mistake written through the API.
#[test]
fn a_teardown_ends_the_session_where_it_is_whatever_is_stored() {
    let (d, mut h) = orchestrated();
    h.query("apply_router", pppoe_router("pw", 1500));
    d.lock().unwrap().put("pppoe_client", "sessions", "last", js::merge(&session(true), &json!({"interface": "eth2"})));
    h.fake.edit_record(CONFIG_RESOURCE, CONFIG_KEY, |stored| stored["lan"]["addresses"] = json!(["192.168.1.1"]));
    d.lock().unwrap().take_calls();
    h.query("teardown_router", json!({}));
    {
        let mut d = d.lock().unwrap();
        assert_eq!(d.calls[1].2["interface"], "eth2");
        assert_eq!(d.take_calls(), ["lan_core.teardown", "pppoe_client.disconnect", "wan_core.teardown"]);
    }
    let stored = h.fake.record(CONFIG_RESOURCE, CONFIG_KEY).unwrap();
    assert_eq!((stored["enabled"].clone(), stored["data"]["lan"]["addresses"].clone()), (json!(false), json!(["192.168.1.1"])));
}

/// LAN Core would go on with the LAN of the other id.
#[test]
fn the_lan_id_stays_while_the_router_is_set_up() {
    let (d, mut h) = orchestrated();
    h.query("apply_router", existing_router(""));
    d.lock().unwrap().take_calls();
    for action in ["check_router", "apply_router"] {
        let err = h.action(action, json!({"lan_id": "guest", "lan_bridge": "br-guest"})).unwrap_err();
        assert!(err.to_string().contains("the LAN id cannot change while the router is set up"), "{err}");
    }
    assert!(d.lock().unwrap().take_calls().is_empty());
}

/// The DHCPv4 range is set on LAN Core's page, and LAN Core gives it up with
/// the address.
#[test]
fn a_failed_change_of_the_lan_address_brings_the_dhcpv4_range_back() {
    let (d, mut h) = orchestrated();
    h.query("apply_router", existing_router(""));
    let plan = |cidr: &str| json!({"phase": "applied", "bridge_addresses": [cidr], "dhcpv4_plan": {"enabled": true, "ipv4_cidr": cidr, "gateway": "", "pool_start": "192.168.100.100", "pool_end": "192.168.100.200"}});
    let mut moved = existing_router("");
    moved["lan"]["addresses"] = json!(["10.0.0.1/24"]);
    d.lock().unwrap().fail_action = Some(("lan_core".into(), "apply_network".into()));
    for (cidr, back) in [("192.168.100.1/24", json!("192.168.100.100")), ("192.168.7.1/24", Value::Null)] {
        d.lock().unwrap().take_calls();
        d.lock().unwrap().put("lan_core", "status", "default", plan(cidr));
        h.action("apply_router", moved.clone()).unwrap_err();
        let applies: Vec<Value> = d.lock().unwrap().calls.iter().filter(|(_, action, _)| action == "apply_network").map(|(_, _, payload)| payload.clone()).collect();
        assert_eq!((applies[0]["addresses"].clone(), applies[0].get("dhcpv4_pool_start")), (json!(["10.0.0.1/24"]), None));
        assert_eq!((applies[1]["addresses"].clone(), applies[1]["dhcpv4_pool_start"].clone()), (json!(["192.168.100.1/24"]), back), "{cidr}");
    }
}

#[test]
fn check_router_says_what_an_apply_comes_to() {
    let (d, mut h) = orchestrated();
    // A session dialed on the PPPoE Client page: applying would replace it.
    d.lock().unwrap().put("pppoe_client", "sessions", "last", session(true));
    let mut config = pppoe_router("old", 1500);
    config["lan"]["addresses"] = json!(["192.168.100.1/24", "fe80::1/64"]);
    assert_eq!(h.query("check_router", config.clone()), json!({"redial": true, "hangup": false, "leaving_addresses": [], "in_force": false}));
    assert!(d.lock().unwrap().take_calls().is_empty() && h.fake.record(CONFIG_RESOURCE, CONFIG_KEY).is_none() && h.fake.record("status", CONFIG_KEY).is_none());

    h.query("apply_router", config.clone());
    assert_eq!(h.query("check_router", config.clone()), json!({"redial": false, "hangup": false, "leaving_addresses": [], "in_force": true}));
    assert_eq!(h.query("check_router", pppoe_router("new", 1500))["redial"], true);
    config["lan"]["addresses"] = json!(["10.0.0.1/24"]);
    assert_eq!(h.query("check_router", config.clone()), json!({"redial": false, "hangup": false, "leaving_addresses": ["192.168.100.1"], "in_force": false}));
    // LAN Core's own page may have moved the LAN since.
    d.lock().unwrap().put("lan_core", "status", "default", json!({"phase": "applied", "bridge_addresses": ["10.9.0.1/24"]}));
    assert_eq!(h.query("check_router", config.clone())["leaving_addresses"], json!(["10.9.0.1"]));
    config["wan"]["pppoe"]["interface"] = json!("eth9");
    let err = h.action("check_router", config).unwrap_err();
    assert!(err.to_string().contains("network interface eth9 does not exist"), "{err}");
}

#[test]
fn pppoe_does_not_dial_on_a_lan_port() {
    let (d, mut h) = orchestrated();
    let mut config = pppoe_router("old", 1500);
    let interface = js::text(&config["wan"]["pppoe"]["interface"]);
    config["lan"]["ports"] = json!(["eth7", interface]);
    for action in ["check_router", "apply_router"] {
        let err = h.action(action, config.clone()).unwrap_err();
        assert!(err.to_string().contains(&format!("PPPoE cannot dial on {interface}: it is a LAN port")), "{action}: {err}");
    }
    assert!(d.lock().unwrap().take_calls().is_empty());
    // A VLAN of a port is an interface of its own.
    config["lan"]["ports"] = json!(["eth7", format!("{interface}.100")]);
    h.query("check_router", config);
}

/// An operation the daemon did not see the end of.
fn interrupted(d: &Arc<Mutex<Downstream>>, h: &Harness<RouterWizard>, payload: Value, pending: bool) {
    let cfg = normalize_config(&payload).unwrap();
    if pending {
        h.fake.put_record(RUNS_RESOURCE, RUN_PENDING, cfg.clone(), true);
    }
    let mut d = d.lock().unwrap();
    let id = format!("cut-{}", d.operations.len());
    d.operations.push(json!({"id": id, "revision": 1, "key": ROUTER_OPERATION_KEY, "kind": ROUTER_APPLY_OPERATION, "status": "running", "resumable": true,
        "attempts": 1, "phase": "", "state": {}, "input": {"config": strip_config_password(&cfg)}}));
}

/// The plugin starts again, and its timer takes the operation up.
fn resumed(h: &mut Harness<RouterWizard>) {
    h.reconcile().unwrap();
    h.fire_timer(ROUTER_RECOVERY_TIMER).unwrap();
}

#[test]
fn an_interrupted_apply_goes_on_with_its_new_password() {
    let (d, mut h) = orchestrated();
    h.query("apply_router", pppoe_router("old", 1500));
    assert!(h.fake.record(RUNS_RESOURCE, RUN_PENDING).is_none());
    d.lock().unwrap().take_calls();
    interrupted(&d, &h, pppoe_router("new", 1500), true);
    resumed(&mut h);
    {
        let mut d = d.lock().unwrap();
        assert_eq!(d.calls[2].2["password"], "new");
        assert_eq!(d.take_calls(), REDIAL);
        assert_eq!(d.operations.last().unwrap()["status"], "completed");
    }
    assert_eq!(h.fake.data(CONFIG_RESOURCE, CONFIG_KEY)["wan"]["pppoe"]["password"], "new");
    assert!(h.fake.record(RUNS_RESOURCE, RUN_PENDING).is_none());

    // Cut off after the dial: the session it made stays.
    let cfg = pppoe_router("newer", 1500);
    h.fake.put_record(RUNS_RESOURCE, RUN_DIALED, normalize_config(&cfg).unwrap(), true);
    interrupted(&d, &h, cfg, true);
    resumed(&mut h);
    assert_eq!(d.lock().unwrap().take_calls(), ["lan_core.apply_network"]);
    assert_eq!(h.fake.data(CONFIG_RESOURCE, CONFIG_KEY)["wan"]["pppoe"]["password"], "newer");

    // Without the password it goes back to what was in force.
    interrupted(&d, &h, pppoe_router("newest", 1400), false);
    resumed(&mut h);
    let mut d = d.lock().unwrap();
    assert_eq!(d.calls[0].2["mtu"], 1500);
    assert_eq!((d.take_calls(), d.operations.last().unwrap()["status"].clone()), (vec!["lan_core.apply_network".to_string()], json!("failed")));
    let status = h.fake.data("status", CONFIG_KEY);
    assert_eq!((status["phase"].clone(), status["last_error"].clone()), (json!("rolled_back"), json!("the apply was interrupted before it began: apply again")));
    assert_eq!(h.fake.data(CONFIG_RESOURCE, CONFIG_KEY)["wan"]["pppoe"]["password"], "newer");
}

/// Runs an action that the host stops during this call.
fn cut_off(d: &Arc<Mutex<Downstream>>, h: &mut Harness<RouterWizard>, during: (&str, &str), action: &str, payload: Value) {
    d.lock().unwrap().cut_at = Some((during.0.into(), during.1.into()));
    h.action(action, payload).unwrap_err();
    assert!(d.lock().unwrap().cut, "it did not come to {}.{}", during.0, during.1);
}

/// The plugin starts again after that, as often as the operation goes on.
/// Returns how often it was taken up.
fn restart_until_settled(d: &Arc<Mutex<Downstream>>, h: &mut Harness<RouterWizard>) -> usize {
    for round in 0.. {
        d.lock().unwrap().cut = false;
        h.reconcile().unwrap();
        if h.fake.timer(ROUTER_RECOVERY_TIMER).is_none() {
            return round;
        }
        assert!(round < 10, "it never ends");
        // A stopped timer handler has no result either.
        let _ = h.fire_timer(ROUTER_RECOVERY_TIMER);
    }
    unreachable!()
}

fn outcome(d: &Arc<Mutex<Downstream>>, h: &Harness<RouterWizard>) -> (String, String, String) {
    let status = h.fake.data("status", CONFIG_KEY);
    let journal = js::text(&d.lock().unwrap().operations.last().unwrap()["status"]);
    (journal, js::text(&status["phase"]), js::text(g(&status, "last_error")))
}

const TOO_LONG: &str = "the apply took too long and was cut off";

#[test]
fn an_apply_that_was_cut_off_once_goes_on_with_the_session_it_dialed() {
    let (d, mut h) = orchestrated();
    // During the dial: PPPoE Client got it done.
    cut_off(&d, &mut h, ("pppoe_client", "dial"), "apply_router", pppoe_router("pw", 1500));
    d.lock().unwrap().cut_at = None;
    assert_eq!(d.lock().unwrap().take_calls(), ["wan_core.prepare_handoff", "pppoe_client.dial"]);
    assert_eq!(restart_until_settled(&d, &mut h), 1);
    assert_eq!(d.lock().unwrap().take_calls(), ["lan_core.apply_network"]);
    assert_eq!(outcome(&d, &h), ("completed".into(), "applied".into(), String::new()));
    assert_eq!(h.fake.data(CONFIG_RESOURCE, CONFIG_KEY)["wan"]["pppoe"]["password"], "pw");
    assert!(h.fake.record(RUNS_RESOURCE, RUN_PENDING).is_none());
}

#[test]
fn the_start_of_the_plugin_does_not_wait_for_a_cut_off_operation() {
    let (d, mut h) = orchestrated();
    cut_off(&d, &mut h, ("lan_core", "apply_network"), "apply_router", existing_router(""));
    d.lock().unwrap().take_calls();
    d.lock().unwrap().cut = false;
    h.reconcile().unwrap();
    assert!(d.lock().unwrap().take_calls().is_empty());
    assert!(h.fake.timer(ROUTER_RECOVERY_TIMER).is_some());
    assert_eq!(h.query("refresh_status", json!({}))["running"], "apply", "it is not over yet");
    d.lock().unwrap().cut_at = None;
    assert_eq!(restart_until_settled(&d, &mut h), 1);
    assert_eq!(h.query("refresh_status", json!({})).get("running"), None);
}

#[test]
fn an_apply_that_always_takes_too_long_ends_with_the_previous_router() {
    let (d, mut h) = orchestrated();
    h.query("apply_router", pppoe_router("old", 1500));
    d.lock().unwrap().put("lan_core", "status", "default", json!({"phase": "applied", "bridge": "br-lan", "bridge_addresses": ["192.168.1.1/24"],
        "dhcpv4_plan": {"ipv4_cidr": "192.168.1.1/24", "gateway": "192.168.1.1", "pool_start": "192.168.1.50", "pool_end": "192.168.1.99"}}));
    h.fake.edit_record(RUNS_RESOURCE, RUN_APPLIED, |cfg| cfg["lan"]["addresses"] = json!(["192.168.1.1/24"]));
    d.lock().unwrap().take_calls();

    cut_off(&d, &mut h, ("lan_core", "apply_network"), "apply_router", pppoe_router("new", 1400));
    // What LAN Core has of the new one, without the range of the old one.
    d.lock().unwrap().put("lan_core", "status", "default", json!({"phase": "applied", "bridge": "br-lan", "bridge_addresses": []}));
    d.lock().unwrap().cut = false;
    h.reconcile().unwrap();
    let _ = h.fire_timer(ROUTER_RECOVERY_TIMER);
    assert_eq!(d.lock().unwrap().take_calls(), [&REDIAL[..], &["lan_core.apply_network"]].concat(), "it starts over once");
    d.lock().unwrap().cut_at = None;
    assert_eq!(restart_until_settled(&d, &mut h), 1);
    {
        let mut d = d.lock().unwrap();
        let dial = d.calls.iter().find(|(_, action, _)| action == "dial").unwrap().2.clone();
        assert_eq!((dial["password"].clone(), dial["redial_on_failure"].clone()), (json!("old"), json!(true)));
        let lan = d.calls.last().unwrap().2.clone();
        assert_eq!((lan["dhcpv4_pool_start"].clone(), lan["dhcpv4_pool_end"].clone()), (json!("192.168.1.50"), json!("192.168.1.99")), "the range it had when the apply began");
        assert_eq!(d.take_calls(), REDIAL, "straight back, with what it has of the new one replaced");
    }
    assert_eq!(outcome(&d, &h), ("failed".into(), "rolled_back".into(), TOO_LONG.into()));
    assert_eq!(h.fake.data(RUNS_RESOURCE, RUN_DIALED)["wan"]["pppoe"]["password"], "old");
    assert!(h.fake.record(RUNS_RESOURCE, RUN_PENDING).is_none());
}

#[test]
fn an_apply_whose_way_back_takes_too_long_as_well_is_given_up() {
    let (d, mut h) = orchestrated();
    h.query("apply_router", pppoe_router("old", 1500));
    d.lock().unwrap().take_calls();
    cut_off(&d, &mut h, ("lan_core", "apply_network"), "apply_router", pppoe_router("new", 1400));
    // Twice on the way there, three times on the way back, and the last time
    // it only says so.
    assert_eq!(restart_until_settled(&d, &mut h), 5);
    assert_eq!(outcome(&d, &h), ("failed".into(), "rollback_partial".into(), TOO_LONG.into()));
    let dials: Vec<Value> = d.lock().unwrap().calls.iter().filter(|(_, action, _)| action == "dial").map(|(_, _, payload)| payload["password"].clone()).collect();
    assert_eq!(dials, ["new", "old"], "a session that is there is not dialed again");

    // Nothing is in the way of the next one.
    {
        let mut d = d.lock().unwrap();
        d.cut_at = None;
        d.cut = false;
        d.take_calls();
    }
    h.query("apply_router", pppoe_router("new", 1400));
    assert_eq!(d.lock().unwrap().take_calls(), REDIAL);
}

#[test]
fn a_failure_whose_way_back_was_cut_off_keeps_its_reason() {
    let (d, mut h) = orchestrated();
    h.query("apply_router", pppoe_router("old", 1500));
    d.lock().unwrap().take_calls();
    d.lock().unwrap().fail_action = Some(("lan_core".into(), "apply_network".into()));
    cut_off(&d, &mut h, ("lan_core", "teardown"), "apply_router", pppoe_router("new", 1400));
    {
        let mut d = d.lock().unwrap();
        (d.fail_action, d.cut_at) = (None, None);
        assert_eq!(d.take_calls(), [&REDIAL[..], &["lan_core.teardown"]].concat());
    }
    assert_eq!(restart_until_settled(&d, &mut h), 1);
    {
        let mut d = d.lock().unwrap();
        assert_eq!(d.calls.iter().find(|(_, action, _)| action == "dial").unwrap().2["password"], "old", "it does not try the new one again");
        assert_eq!(d.take_calls(), REDIAL);
    }
    assert_eq!(outcome(&d, &h), ("failed".into(), "rolled_back".into(), "lan_core.apply_network failed".into()));
}

#[test]
fn a_first_apply_that_takes_too_long_takes_down_its_own_things_only() {
    // It never came to the LAN, which may be one the user set up on LAN
    // Core's page and is connected through.
    let (d, mut h) = orchestrated();
    cut_off(&d, &mut h, ("wan_core", "prepare_handoff"), "apply_router", pppoe_router("pw", 1500));
    assert_eq!(restart_until_settled(&d, &mut h), 2);
    assert_eq!(d.lock().unwrap().take_calls(), ["wan_core.prepare_handoff", "wan_core.prepare_handoff", "pppoe_client.disconnect", "wan_core.teardown"]);
    assert_eq!(outcome(&d, &h), ("failed".into(), "rolled_back".into(), TOO_LONG.into()));

    let (d, mut h) = orchestrated();
    cut_off(&d, &mut h, ("lan_core", "apply_network"), "apply_router", pppoe_router("pw", 1500));
    assert_eq!(restart_until_settled(&d, &mut h), 2);
    let undone = ["lan_core.teardown", "pppoe_client.disconnect", "wan_core.teardown"];
    assert_eq!(d.lock().unwrap().take_calls(), [&FULL_DIAL[..], &["lan_core.apply_network"], &undone].concat());
    assert!(h.fake.record(RUNS_RESOURCE, RUN_DIALED).is_none());

    // The second round fails before it comes to the LAN again.
    let (d, mut h) = orchestrated();
    cut_off(&d, &mut h, ("lan_core", "apply_network"), "apply_router", pppoe_router("pw", 1500));
    {
        let mut d = d.lock().unwrap();
        d.cut_at = None;
        d.put("pppoe_client", "sessions", "last", session(false));
        d.outage = true;
        d.take_calls();
    }
    assert_eq!(restart_until_settled(&d, &mut h), 1);
    assert_eq!(d.lock().unwrap().take_calls(), [&FULL_DIAL[..2], &undone].concat());
    assert_eq!(outcome(&d, &h), ("failed".into(), "rolled_back".into(), "PADO timeout".into()));
}

#[test]
fn what_a_replaced_first_apply_set_up_goes_with_the_one_that_replaces_it() {
    let (d, mut h) = orchestrated();
    cut_off(&d, &mut h, ("lan_core", "apply_network"), "apply_router", pppoe_router("pw", 1500));
    {
        let mut d = d.lock().unwrap();
        (d.cut, d.cut_at, d.outage) = (false, None, true);
        d.take_calls();
    }
    h.reconcile().unwrap();
    h.action("apply_router", pppoe_router("new", 1500)).unwrap_err();
    let calls = d.lock().unwrap().take_calls();
    assert_eq!(calls[calls.len() - 3..], ["lan_core.teardown", "pppoe_client.disconnect", "wan_core.teardown"]);
    assert_eq!(h.fake.data("status", CONFIG_KEY)["phase"], "rolled_back");
}

/// v0.7.0 noted neither its configuration nor how far it came.
#[test]
fn a_first_apply_of_an_older_version_is_not_taken_down_by_halves() {
    let (d, mut h) = orchestrated();
    d.lock().unwrap().put("pppoe_client", "sessions", "last", session(true));
    interrupted(&d, &h, pppoe_router("pw", 1500), false);
    resumed(&mut h);
    assert!(d.lock().unwrap().take_calls().is_empty());
    assert_eq!(outcome(&d, &h), ("failed".into(), "rolled_back".into(), "the apply was interrupted before it began: apply again".into()));
}

/// PPPoE Client has the interface set up for a dial, with or without a session.
#[test]
fn the_way_back_from_pppoe_lets_the_interface_go() {
    let (d, mut h) = orchestrated();
    h.query("apply_router", existing_router(""));
    d.lock().unwrap().outage = true;
    d.lock().unwrap().take_calls();
    cut_off(&d, &mut h, ("pppoe_client", "dial"), "apply_router", pppoe_router("pw", 1500));
    assert_eq!(restart_until_settled(&d, &mut h), 2);
    let calls = d.lock().unwrap().take_calls();
    assert_eq!(calls[4..], ["pppoe_client.disconnect", "wan_core.teardown", "lan_core.apply_network"]);
    assert_eq!(outcome(&d, &h), ("failed".into(), "rolled_back".into(), TOO_LONG.into()));

    // It is no reason to stay, though.
    h.fake.put_record(RUNS_RESOURCE, RUN_DIALED, normalize_config(&pppoe_router("pw", 1500)).unwrap(), true);
    d.lock().unwrap().fail_action = Some(("pppoe_client".into(), "disconnect".into()));
    h.query("apply_router", existing_router(""));
    assert!(h.fake.record(RUNS_RESOURCE, RUN_DIALED).is_none());
}

#[test]
fn a_new_request_takes_the_place_of_one_that_was_cut_off() {
    let (d, mut h) = orchestrated();
    cut_off(&d, &mut h, ("lan_core", "apply_network"), "apply_router", pppoe_router("pw", 1500));
    let restart = |d: &Arc<Mutex<Downstream>>, h: &mut Harness<RouterWizard>| {
        {
            let mut d = d.lock().unwrap();
            (d.cut, d.cut_at) = (false, None);
            d.take_calls();
        }
        h.reconcile().unwrap();
    };
    restart(&d, &mut h);
    // Its LAN is there, and LAN Core would not take one of another id for it.
    let mut other = pppoe_router("pw", 1500);
    other["lan"]["id"] = json!("guest");
    let err = h.action("check_router", other).unwrap_err();
    assert!(err.to_string().contains("tear it down first"), "{err}");
    assert_eq!(h.query("apply_router", pppoe_router("pw", 1400))["phase"], "applied");
    assert_eq!(d.lock().unwrap().take_calls(), ["lan_core.apply_network"], "the session is the one that is asked for");
    let ended: Vec<Value> = d.lock().unwrap().operations.iter().map(|op| op["status"].clone()).collect();
    assert_eq!(ended, ["cancelled", "completed"]);
    assert_eq!(h.fake.data(CONFIG_RESOURCE, CONFIG_KEY)["lan"]["mtu"], 1400);
    assert_eq!(restart_until_settled(&d, &mut h), 0);

    // The same one again is a new one as well: it starts to count anew.
    for _ in 0..4 {
        cut_off(&d, &mut h, ("lan_core", "apply_network"), "apply_router", pppoe_router("pw", 1300));
        restart(&d, &mut h);
        assert_eq!(d.lock().unwrap().operations.last().unwrap()["attempts"], 1);
    }
    h.query("teardown_router", json!({}));
    assert_eq!(h.fake.data("status", CONFIG_KEY)["phase"], "deleted");
    assert_eq!(restart_until_settled(&d, &mut h), 0);

    // A teardown of a first one: what is stored is another configuration.
    h.fake.edit_record(CONFIG_RESOURCE, CONFIG_KEY, |stored| stored["wan"]["ref"] = json!("other"));
    let mut backup = pppoe_router("pw", 1500);
    backup["wan"]["ref"] = json!("backup");
    cut_off(&d, &mut h, ("wan_core", "prepare_handoff"), "apply_router", backup);
    restart(&d, &mut h);
    h.query("teardown_router", json!({}));
    let d = d.lock().unwrap();
    assert_eq!(d.calls.iter().find(|(_, action, _)| action == "disconnect").unwrap().2["profile_key"], "backup");
}

#[test]
fn a_teardown_that_always_takes_too_long_is_given_up_and_can_be_repeated() {
    let (d, mut h) = orchestrated();
    h.query("apply_router", pppoe_router("pw", 1500));
    d.lock().unwrap().take_calls();
    cut_off(&d, &mut h, ("wan_core", "teardown"), "teardown_router", json!({}));
    assert_eq!(restart_until_settled(&d, &mut h), 3);
    assert_eq!(outcome(&d, &h), ("failed".into(), "teardown_partial".into(), "the teardown took too long and was cut off".into()));
    assert!(h.fake.record(RUNS_RESOURCE, RUN_APPLIED).is_some(), "it is still what a teardown is for");
    d.lock().unwrap().cut_at = None;
    assert_eq!(h.query("teardown_router", json!({}))["phase"], "deleted");
}

#[test]
fn a_plugin_that_is_turned_off_takes_an_unfinished_first_apply_along() {
    let (d, mut h) = orchestrated();
    cut_off(&d, &mut h, ("pppoe_client", "dial"), "apply_router", pppoe_router("pw", 1500));
    d.lock().unwrap().cut = false;
    d.lock().unwrap().take_calls();
    h.deactivate().unwrap();
    assert_eq!(d.lock().unwrap().take_calls(), ["pppoe_client.disconnect", "wan_core.teardown"]);
    assert_eq!(d.lock().unwrap().operations.last().unwrap()["status"], "cancelled");
}

/// A session that is up when the provider goes away, and PPPoE Client's wait
/// for it to come back.
fn in_an_outage() -> (Arc<Mutex<Downstream>>, Harness<RouterWizard>) {
    let (d, mut h) = orchestrated();
    h.query("apply_router", pppoe_router("old", 1500));
    {
        let mut d = d.lock().unwrap();
        d.outage = true;
        d.put("pppoe_client", "sessions", "last", js::merge(&waiting(), &json!({"username": "alice"})));
        d.take_calls();
    }
    (d, h)
}

/// What WAN Core was told of the default routes, of IPv4 and of IPv6.
fn default_routes(d: &Arc<Mutex<Downstream>>) -> Vec<bool> {
    d.lock().unwrap().records.iter().filter(|((plugin, resource, _), _)| plugin == "wan_core" && resource == "profiles").map(|(_, on)| js::is_true(on)).collect()
}

fn last_session(d: &Arc<Mutex<Downstream>>) -> Value {
    d.lock().unwrap().records[&("pppoe_client".into(), "sessions".into(), "last".into())].clone()
}

#[test]
fn a_lan_change_goes_through_while_pppoe_waits_to_be_dialed_again() {
    let (d, mut h) = in_an_outage();
    assert_eq!(h.query("check_router", pppoe_router("__redacted__", 1400))["redial"], false);
    let status = h.query("apply_router", pppoe_router("__redacted__", 1400));
    assert_eq!(d.lock().unwrap().take_calls(), ["lan_core.apply_network"]);
    assert_eq!((status["phase"].clone(), status["steps"][0]["detail"].clone()), (json!("applied"), json!("redial_wait")));
    assert_eq!(last_session(&d)["phase"], "redial_wait");

    // One that fails leaves the wait alone as well.
    d.lock().unwrap().fail_action = Some(("lan_core".into(), "apply_network".into()));
    h.action("apply_router", pppoe_router("__redacted__", 1300)).unwrap_err();
    assert_eq!(d.lock().unwrap().take_calls(), ["lan_core.apply_network", "lan_core.teardown", "lan_core.apply_network", "lan_core.teardown"]);
    assert_eq!(last_session(&d)["phase"], "redial_wait");
}

/// The settings are in force, so nothing about the provider is new: what a
/// dial of them comes to is told, and does not stop the LAN.
#[test]
fn a_lan_change_does_not_wait_for_a_provider_that_is_out() {
    // Hung up on PPPoE Client's page.
    let (d, mut h) = in_an_outage();
    d.lock().unwrap().put("pppoe_client", "sessions", "last", js::merge(&session(false), &json!({"desired_state": "down"})));
    let status = h.query("apply_router", pppoe_router("__redacted__", 1400));
    assert_eq!(d.lock().unwrap().take_calls(), FULL_DIAL);
    assert_eq!((status["phase"].clone(), status["steps"][1]["detail"].clone()), (json!("applied"), json!("redial_wait")));

    // Without automatic redial nobody waits for the provider.
    let (d, mut h) = orchestrated();
    let router = |mtu: u64| {
        let mut router = pppoe_router("pw", mtu);
        router["wan"]["pppoe"]["auto_redial"] = json!(false);
        router
    };
    h.query("apply_router", router(1500));
    {
        let mut d = d.lock().unwrap();
        d.outage = true;
        d.put("pppoe_client", "sessions", "last", js::merge(&session(false), &json!({"phase": "peer_terminated", "desired_state": "up", "username": "alice"})));
        d.take_calls();
    }
    let warned = |status: &Value| (status["phase"].clone(), status["warnings"].clone());
    let offline = (json!("partial"), json!([{"code": "wan_offline", "items": ["eth0"]}]));
    assert_eq!(warned(&h.query("refresh_status", json!({}))), offline);
    let status = h.query("apply_router", router(1400));
    assert_eq!(d.lock().unwrap().take_calls(), FULL_DIAL);
    assert_eq!(warned(&status), offline);
    assert_eq!((status["steps"][1]["ok"].clone(), status["steps"][1]["error"].clone()), (json!(false), json!("PADO timeout")));
    assert_eq!(h.fake.data(CONFIG_RESOURCE, CONFIG_KEY)["lan"]["mtu"], 1400);
    // New PPPoE settings are another matter.
    let mut other = router(1400);
    other["wan"]["pppoe"]["password"] = json!("new");
    h.action("apply_router", other).unwrap_err();

    // Dialed since, it is all right again.
    d.lock().unwrap().put("pppoe_client", "sessions", "last", js::merge(&session(true), &json!({"username": "alice"})));
    h.query("apply_router", router(1400));
    assert_eq!(warned(&h.query("refresh_status", json!({}))), (json!("applied"), json!([])));
}

/// Up to v0.7.0 nothing says what the session was dialed with.
#[test]
fn after_an_update_a_lan_change_goes_through_in_an_outage() {
    let (d, mut h) = in_an_outage();
    for run in [RUN_APPLIED, RUN_DIALED] {
        h.fake.delete_record(RUNS_RESOURCE, run);
    }
    h.query("apply_router", pppoe_router("__redacted__", 1400));
    {
        let mut d = d.lock().unwrap();
        assert_eq!(d.calls[1].2["redial_on_failure"], true);
        assert_eq!(d.take_calls(), FULL_DIAL);
    }
    h.query("apply_router", pppoe_router("__redacted__", 1300));
    assert_eq!(d.lock().unwrap().take_calls(), ["lan_core.apply_network"]);
}

/// And what was in force goes by the state of the LAN, which is gone by the
/// time of the way back.
#[test]
fn after_an_update_a_failed_lan_change_brings_the_router_back_in_an_outage() {
    for cut in [false, true] {
        let (d, mut h) = in_an_outage();
        for run in [RUN_APPLIED, RUN_DIALED] {
            h.fake.delete_record(RUNS_RESOURCE, run);
        }
        h.fake.put_record("status", CONFIG_KEY, json!({"phase": "refreshed"}), true);
        {
            let mut d = d.lock().unwrap();
            d.fail_action = Some(("lan_core".into(), "apply_network".into()));
            d.fail_once = true;
        }
        if cut {
            cut_off(&d, &mut h, ("lan_core", "teardown"), "apply_router", pppoe_router("__redacted__", 1400));
            d.lock().unwrap().cut_at = None;
            restart_until_settled(&d, &mut h);
        } else {
            h.action("apply_router", pppoe_router("__redacted__", 1400)).unwrap_err();
        }
        let d = d.lock().unwrap();
        let (_, action, payload) = d.calls.last().unwrap();
        assert_eq!((action.as_str(), &payload["mtu"]), ("apply_network", &json!(1500)), "cut off: {cut}");
        let dial = d.calls.iter().rev().find(|(_, action, _)| action == "dial").unwrap();
        assert_eq!(dial.2["redial_on_failure"], true, "cut off: {cut}");
        assert_eq!(d.records[&("pppoe_client".into(), "sessions".into(), "last".into())]["phase"], "redial_wait", "cut off: {cut}");
        assert_eq!(h.fake.data("status", CONFIG_KEY)["phase"], "rolled_back", "cut off: {cut}");
    }
}

/// The redial of the settings in force succeeds while the new ones are on
/// their way: those are what the provider has to take.
#[test]
fn new_settings_are_dialed_although_the_redial_was_faster() {
    let (d, mut h) = in_an_outage();
    d.lock().unwrap().back_at = Some(("wan_core".into(), "prepare_handoff".into()));
    h.query("apply_router", pppoe_router("new", 1500));
    let last = last_session(&d);
    assert_eq!((&last["lcp_ready"], &last["dialed_password"]), (&json!(true), &json!("new")));
}

#[test]
fn a_lan_change_goes_through_while_the_pppoe_interface_is_gone() {
    let (d, mut h) = in_an_outage();
    h.fake.adapter("net.link.list", |_| Ok(json!([{"name": "eth1"}])));
    h.query("apply_router", pppoe_router("__redacted__", 1400));
    assert_eq!(d.lock().unwrap().take_calls(), ["lan_core.apply_network"]);
    let err = h.action("apply_router", pppoe_router("new", 1400)).unwrap_err();
    assert!(err.to_string().contains("network interface eth0 does not exist"), "{err}");
}

#[test]
fn settings_whose_dial_was_cut_off_in_an_outage_are_not_taken_for_accepted() {
    let (d, mut h) = in_an_outage();
    // PPPoE Client goes on with them, as its session waited before.
    cut_off(&d, &mut h, ("pppoe_client", "dial"), "apply_router", pppoe_router("new", 1500));
    assert_eq!(last_session(&d)["phase"], "redial_wait");
    d.lock().unwrap().cut_at = None;
    assert_eq!(restart_until_settled(&d, &mut h), 1);
    assert_eq!(outcome(&d, &h), ("failed".into(), "rolled_back".into(), "PADO timeout".into()));
    let dials: Vec<Value> = d.lock().unwrap().calls.iter().filter(|(_, action, _)| action == "dial").map(|(_, _, payload)| payload["password"].clone()).collect();
    assert_eq!(dials, ["new", "new", "old"]);
    assert_eq!(h.fake.data(RUNS_RESOURCE, RUN_DIALED)["wan"]["pppoe"]["password"], "old");
    assert_eq!(h.fake.data(CONFIG_RESOURCE, CONFIG_KEY)["wan"]["pppoe"]["password"], "old");
}

/// Dialed on PPPoE Client's page, and waiting for the provider when the wizard
/// is used for the first time.
#[test]
fn a_first_apply_that_fails_in_an_outage_leaves_the_users_redial_alone() {
    let waits = |d: &Arc<Mutex<Downstream>>, username: &str| {
        let mut d = d.lock().unwrap();
        d.outage = true;
        d.put("pppoe_client", "sessions", "last", js::merge(&waiting(), &json!({"username": username, "interface": "eth0"})));
    };
    let (d, mut h) = orchestrated();
    waits(&d, "alice");
    let err = h.action("apply_router", pppoe_router("pw", 1500)).unwrap_err();
    assert_eq!(err.to_string(), "PADO timeout");
    assert_eq!(d.lock().unwrap().take_calls(), FULL_DIAL[..2]);
    assert_eq!(last_session(&d)["phase"], "redial_wait");
    assert!(h.fake.record(RUNS_RESOURCE, RUN_DIALED).is_none(), "it is not the wizard's");

    // The same when it is cut off, and when it had come to the LAN.
    cut_off(&d, &mut h, ("pppoe_client", "dial"), "apply_router", pppoe_router("pw", 1500));
    assert_eq!(restart_until_settled(&d, &mut h), 2);
    assert_eq!(d.lock().unwrap().take_calls(), [&FULL_DIAL[..2], &FULL_DIAL[..2]].concat());
    assert_eq!(last_session(&d)["phase"], "redial_wait");
    d.lock().unwrap().outage = false;
    cut_off(&d, &mut h, ("lan_core", "apply_network"), "apply_router", pppoe_router("pw", 1500));
    d.lock().unwrap().cut = false;
    d.lock().unwrap().take_calls();
    h.deactivate().unwrap();
    assert_eq!(d.lock().unwrap().take_calls(), ["lan_core.teardown"]);
    assert_eq!(last_session(&d)["lcp_ready"], true);
    assert!(default_routes(&d).is_empty(), "WAN Core gives that session what it did before");

    // Up again just before the wizard's dial, which then fails.
    let (d, mut h) = orchestrated();
    waits(&d, "alice");
    d.lock().unwrap().back_at = Some(("wan_core".into(), "prepare_handoff".into()));
    d.lock().unwrap().out_again = true;
    h.action("apply_router", pppoe_router("pw", 1500)).unwrap_err();
    assert_eq!(d.lock().unwrap().take_calls(), FULL_DIAL[..2]);
    assert_eq!(last_session(&d)["phase"], "redial_wait");

    // Neither does it matter to that session that the wizard has a system
    // interface in force, which may be this very session's.
    let (d, mut h) = orchestrated();
    h.query("apply_router", existing_router(""));
    waits(&d, "alice");
    d.lock().unwrap().take_calls();
    h.action("apply_router", pppoe_router("pw", 1500)).unwrap_err();
    assert_eq!(d.lock().unwrap().take_calls(), [&FULL_DIAL[..2], &["lan_core.apply_network"]].concat());
    assert_eq!(last_session(&d)["phase"], "redial_wait");
    assert!(h.fake.record(RUNS_RESOURCE, RUN_DIALED).is_none());
    assert_eq!(h.fake.data("status", CONFIG_KEY)["phase"], "rolled_back");
    assert!(default_routes(&d).is_empty(), "they stay on the system interface");
    // Turned off, or torn down, in the middle of one that dials it.
    for teardown in [false, true] {
        waits(&d, "alice");
        d.lock().unwrap().outage = false;
        cut_off(&d, &mut h, ("lan_core", "apply_network"), "apply_router", pppoe_router("pw", 1500));
        {
            let mut d = d.lock().unwrap();
            (d.cut, d.cut_at) = (false, None);
            d.take_calls();
        }
        if teardown {
            h.action("teardown_router", json!({})).unwrap();
        } else {
            h.deactivate().unwrap();
        }
        assert_eq!(d.lock().unwrap().take_calls(), ["lan_core.teardown"], "{teardown}");
        assert_eq!(last_session(&d)["lcp_ready"], true, "{teardown}");
        h.query("apply_router", existing_router(""));
    }
    // One that succeeds has them, last.
    waits(&d, "alice");
    d.lock().unwrap().outage = false;
    d.lock().unwrap().take_calls();
    h.query("apply_router", pppoe_router("pw", 1500));
    assert_eq!(d.lock().unwrap().take_calls(), [&FULL_DIAL[..], &["wan_core.apply_session"]].concat());
    assert_eq!(default_routes(&d), [true, false]);

    // With another account it is a dial of the wizard's like any other.
    let (d, mut h) = orchestrated();
    waits(&d, "bob");
    h.action("apply_router", pppoe_router("pw", 1500)).unwrap_err();
    assert_eq!(d.lock().unwrap().take_calls(), [&FULL_DIAL[..2], &["pppoe_client.disconnect", "wan_core.teardown"]].concat());
}

#[test]
fn new_pppoe_settings_that_fail_in_an_outage_leave_the_old_ones_waiting() {
    let (d, mut h) = in_an_outage();
    let err = h.action("apply_router", pppoe_router("new", 1500)).unwrap_err();
    assert_eq!(err.to_string(), "PADO timeout");
    {
        let d = d.lock().unwrap();
        let dials: Vec<(Value, bool)> = d.calls.iter().filter(|(_, action, _)| action == "dial").map(|(_, _, payload)| (payload["password"].clone(), payload["redial_on_failure"] == true)).collect();
        assert_eq!(dials, [(json!("new"), false), (json!("old"), true)]);
        assert_eq!(d.calls.last().unwrap().1, "apply_network", "the LAN is there without the provider");
    }
    let status = h.fake.data("status", CONFIG_KEY);
    assert_eq!(status["phase"], "rolled_back");
    let dial = status["restore_steps"].as_array().unwrap().iter().find(|step| step["name"] == "pppoe_client.dial").unwrap().clone();
    assert_eq!(dial["detail"], "redial_wait");
    let last = last_session(&d);
    assert_eq!((last["phase"].clone(), last["desired_state"].clone()), (json!("redial_wait"), json!("up")));
    assert_eq!(h.fake.data(RUNS_RESOURCE, RUN_DIALED)["wan"]["pppoe"]["password"], "old");

    // With the provider back the session is the old one, and is kept.
    {
        let mut d = d.lock().unwrap();
        d.outage = false;
        d.put("pppoe_client", "sessions", "last", js::merge(&session(true), &json!({"username": "alice"})));
        d.take_calls();
    }
    h.query("apply_router", pppoe_router("old", 1400));
    assert_eq!(d.lock().unwrap().take_calls(), ["lan_core.apply_network"]);
}

#[test]
fn a_configuration_written_without_an_apply_is_not_taken_for_the_one_in_force() {
    let (d, mut h) = orchestrated();
    h.query("apply_router", pppoe_router("old", 1500));
    d.lock().unwrap().take_calls();
    // Read, changed and written back through the API.
    h.fake.edit_record(CONFIG_RESOURCE, CONFIG_KEY, |stored| stored["wan"]["pppoe"]["password"] = json!("new"));
    let check = h.query("check_router", json!({}));
    assert_eq!((check["redial"].clone(), check["in_force"].clone()), (json!(true), json!(false)));
    // It does not dial: back to the one that did.
    d.lock().unwrap().fail_action = Some(("lan_core".into(), "apply_network".into()));
    h.action("apply_router", json!({})).unwrap_err();
    {
        let mut d = d.lock().unwrap();
        let passwords: Vec<Value> = d.calls.iter().filter(|(_, action, _)| action == "dial").map(|(_, _, payload)| payload["password"].clone()).collect();
        assert_eq!(passwords, ["new", "old"]);
        d.take_calls();
        d.fail_action = None;
    }
    // The way back failed on the LAN as well: no session is up.
    h.query("apply_router", pppoe_router("__redacted__", 1500));
    let mut d = d.lock().unwrap();
    assert_eq!(d.calls[1].2["password"], "new");
    assert_eq!(d.take_calls(), FULL_DIAL);
}

#[test]
fn a_failed_apply_goes_back_to_the_session_it_found() {
    let (d, mut h) = orchestrated();
    h.query("apply_router", pppoe_router("old", 1500));
    d.lock().unwrap().take_calls();
    // Only the LAN changed: the session is neither taken down nor dialed.
    d.lock().unwrap().fail_action = Some(("lan_core".into(), "apply_network".into()));
    h.action("apply_router", pppoe_router("__redacted__", 1400)).unwrap_err();
    assert_eq!(d.lock().unwrap().take_calls(), ["lan_core.apply_network", "lan_core.teardown", "lan_core.apply_network", "lan_core.teardown"]);

    // New settings that do not dial: the old ones are dialed again.
    d.lock().unwrap().fail_action = Some(("pppoe_client".into(), "dial".into()));
    h.action("apply_router", pppoe_router("wrong", 1500)).unwrap_err();
    let mut d = d.lock().unwrap();
    let passwords: Vec<Value> = d.calls.iter().filter(|(_, action, _)| action == "dial").map(|(_, _, payload)| payload["password"].clone()).collect();
    assert_eq!(passwords, ["wrong", "old"]);
    assert_eq!(d.take_calls()[..3], ["pppoe_client.disconnect", "wan_core.prepare_handoff", "pppoe_client.dial"]);
    assert_eq!(h.fake.data(CONFIG_RESOURCE, CONFIG_KEY)["wan"]["pppoe"]["password"], "old");
}

#[test]
fn an_apply_that_cannot_work_touches_nothing() {
    let (d, mut h) = orchestrated();
    let existing = |egress: &str, lan: Value| json!({"wan": {"mode": "existing", "egress_interface": egress}, "lan": lan});
    for (payload, want) in [
        (existing("", json!({})), "WAN egress interface is required"),
        (existing("eth9", json!({})), "network interface eth9 does not exist on this host"),
        (json!({"wan": {"mode": "pppoe", "pppoe": {"interface": "eth9", "username": "alice", "password": "pw"}}}), "network interface eth9 does not exist on this host"),
        (json!({"wan": {"mode": "pppoe", "pppoe": {"interface": "eth0"}}}), "PPPoE username is required"),
        (existing("eth0", json!({"dhcpv4_enabled": true})), "the existing WAN has no DNS servers to inherit"),
        (existing("eth0", json!({"dhcpv4_enabled": true, "dns_mode": "manual"})), "manual DNS needs at least one DNS server"),
        (existing("eth0", json!({"dhcpv4_enabled": false, "dns_mode": "manual"})), "manual DNS needs at least one DNS server"),
    ] {
        let err = h.action("apply_router", payload.clone()).unwrap_err();
        assert!(err.to_string().contains(want), "{payload}: {err}");
    }
    assert!(d.lock().unwrap().calls.is_empty() && d.lock().unwrap().operations.is_empty());
    assert!(h.fake.record("status", CONFIG_KEY).is_none() && h.fake.record(CONFIG_RESOURCE, CONFIG_KEY).is_none());

    // Without DHCP nobody asks for DNS; servers WAN Core knows are inherited.
    h.query("apply_router", existing("eth0", json!({"dhcpv4_enabled": false})));
    h.query("apply_router", existing("eth0", json!({"dhcpv4_enabled": true, "dns_mode": "disabled"})));
    h.query("apply_router", existing("eth0", json!({"dhcpv4_enabled": true, "dns_mode": "manual", "dns_servers": ["9.9.9.9"]})));
    d.lock().unwrap().put("wan_core", "status", "default", json!({"phase": "applied", "dns_servers": ["192.0.2.53"]}));
    h.query("apply_router", existing("eth0", json!({"dhcpv4_enabled": true, "dns_mode": "auto"})));

    // While the link of this WAN is down its interface and DNS servers are
    // gone. The LAN can still be changed; another WAN is asked about.
    d.lock().unwrap().put("wan_core", "status", "default", json!({"phase": "disabled"}));
    h.fake.adapter("net.link.list", |_| Ok(json!([{"name": "eth1"}])));
    h.query("apply_router", existing("eth0", json!({"dhcpv4_enabled": true, "dns_mode": "auto", "mtu": 1400})));
    let err = h.action("apply_router", existing("eth2", json!({}))).unwrap_err();
    assert!(err.to_string().contains("network interface eth2 does not exist"), "{err}");
    let err = h.action("apply_router", existing("eth1", json!({}))).unwrap_err();
    assert!(err.to_string().contains("no DNS servers to inherit"), "{err}");
}

#[test]
fn a_refresh_keeps_how_the_last_operation_ended() {
    let (d, mut h) = orchestrated();
    let payload = json!({"wan": {"mode": "existing", "egress_interface": "eth0"}, "lan": {"ports": ["eth1"]}});
    h.query("apply_router", payload.clone());
    let status = h.query("refresh_status", json!({}));
    assert_eq!((status["phase"].clone(), status["steps"].as_array().unwrap().len()), (json!("applied"), 2));

    d.lock().unwrap().fail_action = Some(("lan_core".into(), "apply_network".into()));
    h.action("apply_router", payload).unwrap_err();
    let failed = h.fake.data("status", CONFIG_KEY);
    assert!(failed["last_error"].as_str().unwrap().contains("lan_core.apply_network failed"));
    let status = h.query("refresh_status", json!({}));
    for field in ["phase", "last_error", "steps", "rollback_steps", "restore_steps"] {
        assert_eq!(status[field], failed[field], "{field}");
    }

    d.lock().unwrap().fail_action = None;
    h.query("teardown_router", json!({}));
    let status = h.query("refresh_status", json!({}));
    assert_eq!((status["phase"].clone(), status.get("last_error")), (json!("deleted"), None));
}

#[test]
fn what_the_lan_is_left_without_is_a_partial_apply() {
    let (d, mut h) = orchestrated();
    let lan = |over: Value| {
        js::merge(
            &json!({"phase": "applied", "bridge": "br-lan", "missing_ports": [], "failed_ports": [], "member_gro": {"errors": []},
                "dhcpv4_plan": {"enabled": true, "dns_mode": "manual", "dns_servers": ["9.9.9.9"]}, "egress_nat_plan": {"enabled": true}}),
            &over,
        )
    };
    let payload = json!({"wan": {"mode": "existing", "egress_interface": "eth0"}, "lan": {"ports": ["eth1", "eth9"], "dhcpv4_enabled": true, "dns_mode": "manual", "dns_servers": ["9.9.9.9"]}});
    d.lock().unwrap().put("lan_core", "status", "default", lan(json!({"phase": "partial", "missing_ports": ["eth9"], "failed_ports": [{"name": "eth1", "error": "busy"}]})));
    let status = h.query("apply_router", payload.clone());
    assert_eq!(status["phase"], "partial");
    assert_eq!(status["warnings"], json!([{"code": "lan_ports_missing", "items": ["eth9"]}, {"code": "lan_ports_failed", "items": ["eth1: busy"]}]));
    assert_eq!(h.fake.record("status", CONFIG_KEY).unwrap()["enabled"], true);
    assert_eq!(h.fake.record(CONFIG_RESOURCE, CONFIG_KEY).unwrap()["enabled"], true, "it is the configuration in force");

    // The port appears and LAN Core takes it in: the next look says so.
    d.lock().unwrap().put("lan_core", "status", "default", lan(json!({})));
    h.reconcile().unwrap();
    let status = h.fake.data("status", CONFIG_KEY);
    assert_eq!((status["phase"].clone(), status["warnings"].clone()), (json!("applied"), json!([])));

    let bare = json!({"dhcpv4_plan": {"enabled": true, "dns_mode": "auto", "dns_servers": []}, "egress_nat_plan": {"enabled": false}});
    d.lock().unwrap().put("lan_core", "status", "default", lan(bare));
    h.reconcile().unwrap();
    let status = h.fake.data("status", CONFIG_KEY);
    assert_eq!((status["phase"].clone(), status["warnings"].clone()), (json!("partial"), json!([{"code": "lan_dns_missing", "items": ["br-lan"]}, {"code": "lan_nat_off", "items": ["br-lan"]}])));

    // Only IPv6 servers were entered: the WAN has nothing to do with it.
    let codes = |h: &Harness<RouterWizard>| -> (Value, Vec<Value>) {
        let status = h.fake.data("status", CONFIG_KEY);
        (status["phase"].clone(), status["warnings"].as_array().unwrap().iter().map(|warning| warning["code"].clone()).collect())
    };
    d.lock().unwrap().put("lan_core", "status", "default", lan(json!({"dhcpv4_plan": {"enabled": true, "dns_mode": "manual", "dns_servers": []}})));
    h.reconcile().unwrap();
    assert_eq!(codes(&h), (json!("partial"), vec![json!("lan_dns_no_ipv4")]));

    // Torn down, turned off or failed on LAN Core's side: not applied.
    for phase in ["deleted", "disabled", "error"] {
        d.lock().unwrap().put("lan_core", "status", "default", json!({"phase": phase}));
        h.reconcile().unwrap();
        assert_eq!(codes(&h), (json!("partial"), vec![json!("lan_down")]), "{phase}");
    }
    h.query("teardown_router", json!({}));
    h.reconcile().unwrap();
    assert_eq!(codes(&h), (json!("deleted"), vec![]));
}

#[test]
fn apply_router_calls_lan_and_saves_the_config() {
    let (d, mut h) = orchestrated();
    let status = h.query("apply_router", json!({"wan": {"mode": "existing", "egress_interface": "eth0"}, "lan": {"bridge": "br-lan", "ports": ["eth1"]}}));
    assert_eq!(status["phase"], "applied");
    let steps: Vec<String> = status["steps"].as_array().unwrap().iter().map(|step| step["name"].as_str().unwrap().to_string()).collect();
    assert_eq!(steps, vec!["wan.existing", "lan_core.apply_network"]);
    assert_eq!(h.fake.data(CONFIG_RESOURCE, CONFIG_KEY)["lan"]["ports"], json!(["eth1"]));
    let d = d.lock().unwrap();
    assert_eq!(d.calls.len(), 1);
    assert_eq!(d.calls[0].2["wan_egress_interface"], "eth0");
    assert_eq!(d.operations[0]["status"], "completed");
    assert!(h.fake.timer(ROUTER_RECOVERY_TIMER).is_none(), "the recovery timer stops once nothing is active");
}

#[test]
fn a_failed_pppoe_dial_rolls_back_in_reverse_order() {
    let (d, mut h) = orchestrated();
    d.lock().unwrap().fail_action = Some(("pppoe_client".to_string(), "dial".to_string()));
    let err = h
        .action("apply_router", json!({"wan": {"mode": "pppoe", "pppoe": {"interface": "eth0", "username": "alice", "password": "pw", "negotiate_ipv6": true}}}))
        .unwrap_err();
    assert_eq!(err.to_string(), "pppoe_client.dial failed", "the way back is no part of it");
    let calls: Vec<String> = d.lock().unwrap().calls.iter().map(|(p, a, _)| format!("{p}.{a}")).collect();
    assert_eq!(calls, vec!["wan_core.prepare_handoff", "pppoe_client.dial", "pppoe_client.disconnect", "wan_core.teardown"]);
    let status = h.fake.data("status", CONFIG_KEY);
    assert_eq!(status["phase"], "rolled_back");
    assert_eq!(h.fake.record("status", CONFIG_KEY).unwrap()["enabled"], false);
    assert_eq!(d.lock().unwrap().operations[0]["status"], "failed");
}

#[test]
fn teardown_runs_every_step_and_reports_the_first_failure() {
    let (d, mut h) = orchestrated();
    h.query("apply_router", json!({"wan": {"mode": "existing", "egress_interface": "eth0"}}));
    d.lock().unwrap().fail_action = Some(("lan_core".to_string(), "teardown".to_string()));
    let err = h.action("teardown_router", json!({})).unwrap_err();
    assert!(err.to_string().starts_with("lan_core.teardown: "), "{err}");
    assert_eq!(h.fake.data("status", CONFIG_KEY)["phase"], "teardown_partial");
    assert_eq!(h.fake.record(CONFIG_RESOURCE, CONFIG_KEY).unwrap()["enabled"], false);
}

#[test]
fn reconcile_without_a_config_reports_not_configured() {
    let (_, mut h) = orchestrated();
    h.reconcile().unwrap();
    assert_eq!(h.fake.data("status", CONFIG_KEY)["phase"], "not_configured");
}

#[test]
fn read_only_mode_blocks_mutations_and_allows_refresh_status_without_writing() {
    let (_, mut h) = orchestrated();
    let run_ro = |h: &mut Harness<RouterWizard>, id: &str, payload: Value| {
        let ctx = json!({"kind": "action", "action": {"id": id}, "payload": payload, "request": {"source": "api", "read_only": true}});
        h.run(veer_plugin::MsgKind::Action, "onAction", ctx)
    };
    for action in ["apply_router", "teardown_router"] {
        let err = run_ro(&mut h, action, json!({})).unwrap_err();
        assert!(err.to_string().contains("read-only"), "{action}: {err}");
    }
    let out = run_ro(&mut h, "refresh_status", json!({})).unwrap();
    match out {
        Outcome::Value(val) => assert_eq!(val["phase"], "refreshed"),
        other => panic!("expected refreshed status value, got {other:?}"),
    }
    assert!(h.fake.data("status", CONFIG_KEY).is_null(), "read-only refresh_status must not write status record");
}

/// Only a query hands its answer to the page, and in read-only mode the record
/// stays as it was.
#[test]
fn a_page_that_may_write_nothing_reads_the_status_as_it_is_now() {
    let (d, mut h) = orchestrated();
    h.query("apply_router", existing_router(""));
    let stored = h.fake.data("status", CONFIG_KEY);
    d.lock().unwrap().put("lan_core", "status", "default", json!({"phase": "disabled"}));
    let ctx = json!({"kind": "action", "action": {"id": "read_status"}, "payload": {}, "request": {"source": "api", "read_only": true}});
    let Outcome::Value(status) = h.run(veer_plugin::MsgKind::Action, "onAction", ctx).unwrap() else { panic!("no answer") };
    assert_eq!((status["phase"].clone(), status["warnings"][0]["code"].clone()), (json!("partial"), json!("lan_down")));
    assert_eq!(status["downstream"]["lan_core"]["phase"], "disabled");
    assert_eq!(h.fake.data("status", CONFIG_KEY), stored);

    // A plan has no phase of its own: it is in force or switched off.
    for (enabled, phase) in [(true, "applied"), (false, "disabled")] {
        d.lock().unwrap().put("lan_core", "egress_nat_plans", "default", json!({"parent_interface": "br-lan", "enabled": enabled, "note": "why"}));
        let ctx = json!({"kind": "action", "action": {"id": "read_status"}, "payload": {}, "request": {"source": "api", "read_only": true}});
        let Outcome::Value(status) = h.run(veer_plugin::MsgKind::Action, "onAction", ctx).unwrap() else { panic!("no answer") };
        assert_eq!(status["downstream"]["egress_nat"]["phase"], phase);
    }

    let manifest: Value = include_str!("../plugin.json").parse().unwrap();
    let action = manifest["control"]["register"]["actions"].as_array().unwrap().iter().find(|action| action["id"] == "read_status").expect("read_status is not declared");
    assert_eq!(action["runtime_update"], "runtime_query");
}

#[test]
fn a_password_that_is_a_word_of_the_error_leaves_the_error_readable() {
    let refused = "PPPoE authentication failed: the provider refused the user name or password";
    for secret in ["password", "provider", "name"] {
        let text = format!("control handler onAction failed: {refused} (\"wrong {secret}\"); rollback: {refused}");
        assert_eq!(redact_secret(&text, secret), text.replace(&format!("wrong {secret}"), "wrong [redacted]"));
    }
    assert_eq!(redact_secret("PADO timeout: timeout", "timeout"), "PADO timeout: [redacted]");
    assert_eq!(redact_secret("password", "password"), "[redacted]");
}

#[test]
fn pppoe_password_is_redacted_from_operations_journal_disconnect_and_failure_errors() {
    let (d, mut h) = orchestrated();
    d.lock().unwrap().fail_action = Some(("pppoe_client".to_string(), "dial".to_string()));
    let secret = "super-secret-pppoe-pw";
    // Make the downstream error echo the password to verify redaction.
    let m = d.clone();
    h.fake.adapter("plugins.services.call", move |args| {
        let mut d = m.lock().unwrap();
        let provider = args[0]["provider"].as_str().unwrap().to_string();
        let action = args[0]["action"].as_str().unwrap().to_string();
        d.calls.push((provider.clone(), action.clone(), args[0]["payload"].clone()));
        if d.fail_action.as_ref() == Some(&(provider.clone(), action.clone())) {
            return Err(format!("dial failed with password {secret}"));
        }
        Ok(json!({"phase": "applied"}))
    });
    let err = h
        .action("apply_router", json!({"wan": {"mode": "pppoe", "pppoe": {"interface": "eth0", "username": "alice", "password": secret}}}))
        .unwrap_err();
    assert!(!err.to_string().contains(secret), "error must redact password: {err}");
    assert!(err.to_string().contains("[redacted]"), "{err}");

    let d = d.lock().unwrap();
    // Operations journal must never store plaintext password.
    assert_eq!(d.operations[0]["input"]["config"]["wan"]["pppoe"]["password"], "__redacted__");
    // Disconnect compensation must not carry password.
    let disconnect_call = d.calls.iter().find(|(p, a, _)| p == "pppoe_client" && a == "disconnect").expect("disconnect call");
    assert!(disconnect_call.2.get("password").is_none());
    let status = h.fake.data("status", CONFIG_KEY);
    assert!(!status.to_string().contains(secret), "status record must never leak plaintext password");
}

#[test]
fn validation_rejects_bad_cidrs_dns_nat_type_mtu_mac_and_interface_overlap() {
    for bad in [
        json!({"lan": {"nat_type": "cone"}}),
        json!({"lan": {"addresses": ["192.168.100.1"]}}),
        json!({"lan": {"dns_mode": "manual", "dns_servers": ["not-an-ip"]}}),
        json!({"lan": {"mtu": 100}}),
        json!({"wan": {"mtu": 70000}}),
        json!({"wan": {"source_ip": "not-an-ip"}}),
        json!({"lan": {"bridge": "br:bad"}}),
        json!({"lan": {"bridge": "br-lan", "ports": ["br-lan"]}}),
        json!({"wan": {"mode": "existing", "egress_interface": "eth0"}, "lan": {"bridge": "br-lan", "ports": ["eth0"]}}),
        json!({"wan": {"mode": "pppoe", "pppoe": {"mac_mode": "manual", "mac_address": "ff:ff:ff:ff:ff:ff"}}}),
    ] {
        assert!(normalize_config(&bad).is_err(), "{bad}");
    }
}
