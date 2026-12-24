//! VToLocal: one Linux dummy interface as the L3 boundary for host egress and
//! Veer reply injection, with its addresses and routes.
//!
//! Repairs follow events: a link, address or route event on an interface
//! this plugin may touch (or a resync) arms one full repair, and
//! REPAIR_TIMER replays everything every SAFETY_REPAIR_MS in case an event
//! was lost without a resync. Nothing polls.

#![recursion_limit = "256"]

use veer_plugin::js::{self, get as g};
use veer_plugin::netconf::*;
use veer_plugin::{bail, export_plugin, json, Host, Message, Outcome, Plugin, Result, Value};

const REPAIR_TIMER: &str = "vtolocal_repair";
const EVENT_TIMER: &str = "vtolocal_event";
const SAFETY_REPAIR_MS: u64 = 300_000;
const EVENT_REPAIR_DELAY_MS: u64 = 250;

pub struct VToLocal;

impl Plugin for VToLocal {
    fn create(_host: &Host, _config: &Value) -> Result<Self> {
        Ok(VToLocal)
    }

    fn handle(&mut self, host: &Host, msg: &Message) -> Result<Outcome> {
        let ctx = &msg.ctx;
        match msg.handler.as_str() {
            "onReconcile" => {
                apply_stored_links(host)?;
                arm_repair_timer(host, None)?;
                Ok(Outcome::Done)
            }
            "onDeactivate" => {
                host.timer_clear(REPAIR_TIMER)?;
                host.timer_clear(EVENT_TIMER)?;
                let mut failures = Vec::new();
                for record in host.resources_list("links")?.iter().filter(|record| !record.is_null()) {
                    let result = load_profile(host, &json!({"profile_key": g(record, "key")})).and_then(|profile| teardown_link(host, &profile));
                    if let Err(err) = result {
                        failures.push(format!("{}: {err}", record_token(record)));
                    }
                }
                if !failures.is_empty() {
                    bail!("VToLocal deactivate cleanup failed: {}", failures.join("; "));
                }
                Ok(Outcome::Done)
            }
            "onResourceApply" => {
                if js::text(g(g(ctx, "resource"), "id")) != "links" {
                    return Ok(Outcome::Done);
                }
                let records = current_records(host, "links", &js::array(g(ctx, "records")))?;
                let applied = apply_records(host, &records, true);
                arm_repair_timer(host, Some(&merged_records(host, "links", &records)?))?;
                applied?;
                Ok(Outcome::Done)
            }
            "onTimer" => {
                let name = js::text(g(g(ctx, "timer"), "name"));
                if name != REPAIR_TIMER && name != EVENT_TIMER {
                    return Ok(Outcome::Done);
                }
                apply_stored_links(host)?;
                arm_repair_timer(host, None)?;
                Ok(Outcome::Done)
            }
            "onNetEvent" => {
                if events(ctx).iter().any(|event| js::text(g(event, "topic")).starts_with("net.")) && has_enabled_links(host)? {
                    arm_once(host, EVENT_TIMER, EVENT_REPAIR_DELAY_MS)?;
                }
                Ok(Outcome::Done)
            }
            "onAction" => {
                let action = js::text(g(g(ctx, "action"), "id"));
                if msg.request_read_only() && matches!(action.as_str(), "apply" | "teardown") {
                    bail!("read-only mode: {action} is disabled");
                }
                let payload = js::or(g(ctx, "payload"), &json!({})).clone();
                match action.as_str() {
                    "apply" => {
                        let profile = load_profile(host, &payload)?;
                        set_record_if_changed(host, "links", &js::text(&profile["profile_key"]), &profile, true)?;
                        apply_profile(host, &profile)?;
                        arm_repair_timer(host, None)?;
                        Ok(Outcome::Done)
                    }
                    "teardown" => {
                        teardown_link(host, &load_profile(host, &payload)?)?;
                        arm_repair_timer(host, None)?;
                        Ok(Outcome::Done)
                    }
                    other => bail!("unsupported action {other}"),
                }
            }
            _ => Ok(Outcome::Unhandled),
        }
    }
}

export_plugin!(VToLocal, "vtolocal");

fn has_enabled_links(host: &Host) -> Result<bool> {
    Ok(host.resources_list("links")?.iter().any(|link| !link.is_null() && !js::is_false(g(link, "enabled"))))
}

fn teardown_link(host: &Host, teardown: &Value) -> Result<()> {
    let key = js::text(&teardown["profile_key"]);
    let previous = previous_status(host, &key)?;
    host.resources_set("links", &key, teardown, false)?;
    let link = boundary(&previous);
    let local = js::text(&link["name"]);
    let managed = link_managed(host, &previous)?;
    let mut held = held(&previous);
    held.remove(host);
    let mut delete_error = String::new();
    if managed {
        match delete_link(host, &local) {
            Ok(()) => held.forget_link(&local),
            Err(err) => delete_error = err.to_string(),
        }
    }
    held.remove_links(host, &link)?;
    let cleanup_errors = held.errors();
    let mut status = json!({
        "phase": "deleted",
        "profile_key": key,
        "local_interface": if managed { json!(local) } else { teardown["local_interface"].clone() },
        "cleanup_errors": cleanup_errors,
        // Until it is deleted: a repeat has nothing to look for then.
        "managed_link": managed && !delete_error.is_empty(),
        "link_delete_skipped": !managed,
    });
    if !managed {
        status["link_delete_skip_reason"] = json!(link_delete_skip_reason(&previous));
    }
    let mut own = Installed::default();
    own.add_link(link);
    held.without(&own).set_pending(&mut status);
    if !delete_error.is_empty() {
        status["phase"] = json!("delete_failed");
        status["last_error"] = json!(delete_error);
    } else if !cleanup_errors.is_empty() {
        status["phase"] = json!("delete_partial");
        status["last_error"] = json!(cleanup_errors.join("; "));
    }
    set_record_if_changed(host, "status", &key, &status, false)
}

fn apply_stored_links(host: &Host) -> Result<()> {
    apply_records(host, &host.resources_list("links")?, false)
}

fn arm_repair_timer(host: &Host, records: Option<&[Value]>) -> Result<()> {
    let owned;
    let links = match records {
        Some(records) => records,
        None => {
            owned = host.resources_list("links")?;
            &owned
        }
    };
    if links.iter().any(|link| !link.is_null() && !js::is_false(g(link, "enabled"))) {
        return host.timer_set_interval(REPAIR_TIMER, SAFETY_REPAIR_MS, &json!({}));
    }
    host.timer_clear(REPAIR_TIMER)?;
    host.timer_clear(EVENT_TIMER)
}

fn apply_records(host: &Host, records: &[Value], report_errors: bool) -> Result<()> {
    let mut failures = Vec::new();
    for record in records.iter().filter(|record| !record.is_null()) {
        let key = record_token(record);
        if js::is_false(g(record, "enabled")) {
            let result = normalize_profile(&key, js::or(g(record, "data"), &json!({}))).and_then(|profile| teardown_link(host, &profile));
            if let Err(err) = result {
                mark_apply_error(host, &json!(key), &err.to_string())?;
                failures.push(format!("{key}: {err}"));
            }
            continue;
        }
        let result = normalize_profile(&key, js::or(g(record, "data"), &json!({}))).and_then(|profile| apply_profile(host, &profile));
        if let Err(err) = result {
            mark_apply_error(host, &json!(key), &err.to_string())?;
            failures.push(format!("{key}: {err}"));
        }
    }
    if report_errors && !failures.is_empty() {
        bail!("failed to apply {} VToLocal link record(s): {}", failures.len(), failures.join("; "));
    }
    Ok(())
}

fn mark_apply_error(host: &Host, key: &Value, error: &str) -> Result<()> {
    let key = js::token(js::or(key, &json!("default")));
    let mut previous = previous_status(host, &key)?;
    if !previous.is_object() {
        previous = json!({});
    }
    previous["phase"] = json!("error");
    previous["profile_key"] = json!(key);
    previous["last_error"] = json!(error);
    set_record_if_changed(host, "status", &key, &previous, false)
}

fn load_profile(host: &Host, payload: &Value) -> Result<Value> {
    let key = js::token(js::first(&[g(payload, "profile_key"), g(payload, "profile"), g(payload, "key"), &json!("default")]));
    let data = host.resources_data("links", &key)?;
    normalize_profile(&key, &js::merge(&data, payload))
}

fn apply_profile(host: &Host, profile: &Value) -> Result<()> {
    let key = js::text(&profile["profile_key"]);
    let local_interface = js::text(&profile["local_interface"]);
    let mut wanted = Installed::listed(&local_interface, profile);
    wanted.add_link(boundary(profile));
    let previous = claim(host, profile, previous_status(host, &key)?, &wanted)?;
    let changed = boundary(&previous) != boundary(profile);
    let same_managed_link = !changed && managed_link_proven(&previous);
    let result = host.call("net.link.ensureDummy", json!([{"name": local_interface, "mtu": profile["mtu"], "up": true}]))?;
    let created = js::is_true(g(&result, "created"));
    let managed = created || same_managed_link || owns_link(host, &local_interface)?;
    let mut stale = held(&previous).without(&wanted);
    if !changed {
        stale.remove(host);
    }
    let configured = replace_addrs(host, &local_interface, &js::array(&profile["addresses"]))
        .and_then(|()| replace_routes(host, &local_interface, &js::array(&profile["routes"])));
    if let Err(err) = configured {
        if created {
            let _ = host.call("net.link.delete", json!([local_interface]));
        }
        return Err(err);
    }
    // The old link carries the traffic until the new one is there.
    stale.remove_links(host, &Value::Null)?;
    if changed {
        stale.remove(host);
    }
    let mut status = json!({
        "phase": "applied",
        "profile_key": key,
        "local_interface": result["link"]["name"],
        "local_ifindex": result["link"]["ifindex"],
        "mtu": profile["mtu"],
        "addresses": profile["addresses"],
        "routes": profile["routes"],
        "cleanup_errors": stale.errors(),
        "managed_link": managed,
        "route_count": js::array(&profile["routes"]).len(),
        "pipeline_ingress_interface": local_interface,
        "pipeline_egress_interface": local_interface,
    });
    stale.set_pending(&mut status);
    set_record_if_changed(host, "status", &key, &status, true)
}

fn previous_status(host: &Host, key: &str) -> Result<Value> {
    host.resources_data("status", key)
}

/// The dummy a profile or a status names.
fn boundary(data: &Value) -> Value {
    json!({"name": safe_iface_name(g(data, "local_interface"))})
}

/// Whether VToLocal created the dummy the status names. The host's books say
/// so also when the apply that created it was cut off before its status.
fn link_managed(host: &Host, status: &Value) -> Result<bool> {
    let local = safe_iface_name(g(status, "local_interface"));
    if local.is_empty() || js::text(g(status, "phase")) == "deleted" {
        return Ok(false);
    }
    Ok(managed_link_proven(status) || owns_link(host, &local)?)
}

/// What may be in the kernel for the link of `status`: what it lists, and
/// what an unfinished run was about to add or could not remove.
fn held(status: &Value) -> Installed {
    let mut held = Installed::pending(status);
    if js::text(g(status, "phase")) != "deleted" {
        held.extend(Installed::listed(&safe_iface_name(g(status, "local_interface")), status));
        held.add_link(boundary(status));
    }
    held
}

/// Stores what is about to be added, before it is added: the handler may be
/// cut off at any host call from here on, and the next one starts from this.
/// Returns the status as it is stored then; with nothing new it writes
/// nothing.
fn claim(host: &Host, profile: &Value, previous: Value, wanted: &Installed) -> Result<Value> {
    let key = js::text(&profile["profile_key"]);
    let fresh = safe_iface_name(g(&previous, "local_interface")).is_empty() || js::text(g(&previous, "phase")) == "deleted";
    let mut claimed = if fresh {
        json!({"phase": "applying", "profile_key": key, "local_interface": profile["local_interface"], "managed_link": false})
    } else {
        previous.clone()
    };
    let new = wanted.clone().without(&held(&claimed)).without(&held(&previous));
    if !fresh && new.is_empty() {
        return Ok(previous);
    }
    let mut pending = Installed::pending(&previous);
    pending.extend(new);
    pending.set_pending(&mut claimed);
    let enabled = !fresh && host.resources_get("status", &key)?.is_some_and(|record| !js::is_false(g(&record, "enabled")));
    set_record_if_changed(host, "status", &key, &claimed, enabled)?;
    Ok(claimed)
}

fn managed_link_proven(previous: &Value) -> bool {
    js::text(g(previous, "phase")) != "deleted" && js::is_true(g(previous, "managed_link"))
}

fn link_delete_skip_reason(previous: &Value) -> &'static str {
    if js::text(g(previous, "phase")) == "deleted" {
        return "previous vtolocal status already deleted this plugin-managed dummy";
    }
    "no previous vtolocal status proves this dummy was plugin-managed"
}

fn validate_local_iface(value: &str) -> Result<String> {
    let name = iface_name(value, "local_interface")?;
    if name == "." || name == ".." || name.chars().any(|ch| ch.is_control() || ch.is_whitespace() || ch == '/' || ch == '\\' || ch == ':') {
        bail!("local_interface contains invalid characters");
    }
    Ok(name)
}

fn parse_mtu(value: &Value) -> Result<i64> {
    if value.is_null() || matches!(value, Value::String(text) if text.trim().is_empty()) {
        return Ok(1492);
    }
    let parsed = match value {
        Value::Number(num) => num.as_i64().or_else(|| {
            let f = num.as_f64()?;
            if f.is_finite() && f.fract() == 0.0 && f >= i64::MIN as f64 && f <= i64::MAX as f64 {
                Some(f as i64)
            } else {
                None
            }
        }),
        Value::String(text) => text.trim().parse::<i64>().ok(),
        _ => None,
    };
    let Some(mtu) = parsed else {
        bail!("mtu must be an integer");
    };
    if mtu == 0 {
        return Ok(1492);
    }
    if !(576..=65535).contains(&mtu) {
        bail!("mtu must be between 576 and 65535");
    }
    Ok(mtu)
}

fn valid_cidr(value: &str) -> bool {
    let Some((ip, prefix)) = value.trim().split_once('/') else {
        return false;
    };
    if prefix.is_empty() || !prefix.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let Ok(bits) = prefix.parse::<u8>() else {
        return false;
    };
    match ip.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(_)) => bits <= 32,
        Ok(std::net::IpAddr::V6(_)) => bits <= 128,
        Err(_) => false,
    }
}

fn normalize_profile(key: &str, raw: &Value) -> Result<Value> {
    let local_interface = validate_local_iface(&js::text(js::or(g(raw, "local_interface"), &json!("veerlocal0"))))?;
    let mtu = parse_mtu(g(raw, "mtu"))?;
    let addresses = cidr_list(js::first(&[g(raw, "addresses"), g(raw, "local_addresses"), &json!([])]));
    for cidr in &addresses {
        if !valid_cidr(cidr) {
            bail!("invalid address CIDR: {cidr}");
        }
    }
    let routes = js::array(g(raw, "routes"));
    for route in &routes {
        let dst = js::text(g(route, "dst"));
        if dst.is_empty() || (dst != "default" && !valid_cidr(&dst)) {
            bail!("invalid route destination: {dst}");
        }
    }
    Ok(json!({
        "profile_key": key,
        "local_interface": local_interface,
        "mtu": mtu,
        "addresses": addresses,
        "routes": routes,
    }))
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::sync::{Arc, Mutex};

    use veer_plugin::testing::{interrupt_everywhere, FakeHost, Harness};

    use super::*;

    #[derive(Default)]
    struct Kernel {
        links: BTreeMap<String, (u64, i64, Vec<String>)>,
        /// The host's books: the links this plugin created.
        owned: BTreeSet<String>,
        routes: BTreeMap<String, Value>,
        next: u64,
    }

    fn fixture() -> (Arc<Mutex<Kernel>>, Harness<VToLocal>) {
        let fake = FakeHost::new();
        let k = Arc::new(Mutex::new(Kernel { next: 20, ..Kernel::default() }));
        let m = k.clone();
        fake.adapter("net.link.ensureDummy", move |args| {
            let mut k = m.lock().unwrap();
            let name = args[0]["name"].as_str().unwrap().to_string();
            let mtu = args[0]["mtu"].as_i64().unwrap();
            let created = !k.links.contains_key(&name);
            if created {
                let index = k.next;
                k.next += 1;
                k.links.insert(name.clone(), (index, mtu, Vec::new()));
                k.owned.insert(name.clone());
            }
            let link = k.links.get_mut(&name).unwrap();
            link.1 = mtu;
            Ok(json!({"link": {"name": name, "ifindex": link.0, "mtu": mtu}, "created": created}))
        });
        let m = k.clone();
        fake.adapter("net.link.delete", move |args| {
            let mut k = m.lock().unwrap();
            if !k.owned.remove(args[0].as_str().unwrap()) {
                return Err("net.link.delete: only links created and owned by this plugin may be deleted".to_string());
            }
            k.routes.retain(|_, route| route["dev"] != args[0]);
            k.links.remove(args[0].as_str().unwrap());
            Ok(Value::Null)
        });
        let m = k.clone();
        fake.adapter("net.link.get", move |args| {
            let k = m.lock().unwrap();
            let link = k.links.get(args[0].as_str().unwrap()).ok_or("link not found")?;
            Ok(json!({"name": args[0], "ifindex": link.0, "mtu": link.1}))
        });
        let m = k.clone();
        fake.adapter("net.link.owned", move |_| {
            Ok(json!(m.lock().unwrap().owned.iter().map(|name| json!({"name": name, "namespace": "host"})).collect::<Vec<_>>()))
        });
        let m = k.clone();
        fake.adapter("net.addr.replace", move |args| {
            let mut k = m.lock().unwrap();
            let link = k.links.get_mut(args[0]["interface"].as_str().unwrap()).ok_or("link not found")?;
            let cidr = args[0]["cidr"].as_str().unwrap().to_string();
            if !link.2.contains(&cidr) {
                link.2.push(cidr);
            }
            Ok(Value::Null)
        });
        let m = k.clone();
        fake.adapter("net.addr.delete", move |args| {
            let mut k = m.lock().unwrap();
            if let Some(link) = k.links.get_mut(args[0]["interface"].as_str().unwrap()) {
                link.2.retain(|cidr| cidr != args[0]["cidr"].as_str().unwrap());
            }
            Ok(Value::Null)
        });
        let m = k.clone();
        fake.adapter("net.route.replace", move |args| {
            m.lock().unwrap().routes.insert(js::text(&args[0]["dst"]), args[0].clone());
            Ok(Value::Null)
        });
        let m = k.clone();
        fake.adapter("net.route.delete", move |args| {
            m.lock().unwrap().routes.remove(&js::text(&args[0]["dst"]));
            Ok(Value::Null)
        });
        let h = Harness::<VToLocal>::load(concat!(env!("CARGO_MANIFEST_DIR"), "/plugin.json"), fake);
        (k, h)
    }

    #[test]
    fn apply_creates_the_dummy_with_addresses_and_routes() {
        let (k, mut h) = fixture();
        h.action("apply", json!({"profile_key": "lab", "local_interface": "veerl0", "addresses": ["169.254.1.1/32"], "routes": [{"dst": "10.9.0.0/24"}], "mtu": 1400})).unwrap();
        let link = k.lock().unwrap().links.get("veerl0").cloned().expect("dummy");
        assert_eq!(link.1, 1400);
        assert_eq!(link.2, vec!["169.254.1.1/32"]);
        assert!(k.lock().unwrap().routes.contains_key("10.9.0.0/24"));
        let status = h.fake.data("status", "lab");
        assert_eq!(status["phase"], "applied");
        assert_eq!(status["managed_link"], true);
        assert_eq!(h.fake.timer(REPAIR_TIMER).unwrap()["kind"], "interval");
        assert_eq!(h.fake.timer(REPAIR_TIMER).unwrap()["delay_ms"], json!(SAFETY_REPAIR_MS));
    }

    #[test]
    fn a_net_event_repairs_a_deleted_dummy() {
        let (k, mut h) = fixture();
        h.action("apply", json!({"profile_key": "lab", "local_interface": "veerl0", "addresses": ["169.254.1.1/32"]})).unwrap();
        k.lock().unwrap().links.remove("veerl0");
        h.emit("net.link", json!({"interface": "veerl0", "operation": "delete"})).unwrap();
        assert!(h.fake.timer(EVENT_TIMER).is_some(), "the event arms a repair");
        h.fire_timer(EVENT_TIMER).unwrap();
        assert!(k.lock().unwrap().links.contains_key("veerl0"));
        assert_eq!(k.lock().unwrap().links["veerl0"].2, vec!["169.254.1.1/32"]);
    }

    #[test]
    fn events_without_links_arm_nothing() {
        let (_, mut h) = fixture();
        h.emit("net.link", json!({"interface": "veerl0"})).unwrap();
        assert!(h.fake.timer(EVENT_TIMER).is_none());
    }

    #[test]
    fn teardown_deletes_only_a_managed_dummy_and_clears_timers() {
        let (k, mut h) = fixture();
        h.action("apply", json!({"profile_key": "lab", "local_interface": "veerl0", "routes": [{"dst": "10.9.0.0/24"}]})).unwrap();
        h.action("teardown", json!({"profile_key": "lab"})).unwrap();
        assert!(!k.lock().unwrap().links.contains_key("veerl0"));
        assert_eq!(h.fake.data("status", "lab")["phase"], "deleted");
        assert_eq!(h.fake.record("links", "lab").unwrap()["enabled"], false);
        assert!(h.fake.timers().is_empty());
        // A second teardown has no managed link left to delete.
        h.action("teardown", json!({"profile_key": "lab"})).unwrap();
        assert_eq!(h.fake.data("status", "lab")["link_delete_skipped"], true);
    }

    #[test]
    fn changing_the_interface_deletes_the_old_managed_dummy() {
        let (k, mut h) = fixture();
        h.action("apply", json!({"profile_key": "lab", "local_interface": "veerl0"})).unwrap();
        h.action("apply", json!({"profile_key": "lab", "local_interface": "veerl1"})).unwrap();
        let k = k.lock().unwrap();
        assert!(!k.links.contains_key("veerl0"));
        assert!(k.links.contains_key("veerl1"));
    }

    #[test]
    fn invalid_interface_names_are_reported() {
        let (_, mut h) = fixture();
        let err = h.action("apply", json!({"profile_key": "lab", "local_interface": "this-name-is-too-long"})).unwrap_err();
        assert!(err.to_string().contains("exceeds 15 bytes"), "{err}");
    }

    #[test]
    fn read_only_mode_blocks_apply_and_teardown() {
        let (_, mut h) = fixture();
        h.action("apply", json!({"profile_key": "lab", "local_interface": "veerl0"})).unwrap();
        for action in ["apply", "teardown"] {
            let ctx = json!({"kind": "action", "action": {"id": action}, "payload": {"profile_key": "lab"}, "request": {"source": "api", "read_only": true}});
            let err = h.run(veer_plugin::MsgKind::Action, "onAction", ctx).unwrap_err();
            assert!(err.to_string().contains("read-only"), "{action}: {err}");
        }
    }

    #[test]
    fn validation_rejects_bad_interfaces_mtu_cidrs_and_routes() {
        let (_, mut h) = fixture();
        for bad in [
            json!({"profile_key": "bad1", "local_interface": "veerl:0"}),
            json!({"profile_key": "bad2", "local_interface": ".."}),
            json!({"profile_key": "bad3", "local_interface": "veerl0", "mtu": 500}),
            json!({"profile_key": "bad4", "local_interface": "veerl0", "mtu": 70000}),
            json!({"profile_key": "bad5", "local_interface": "veerl0", "addresses": ["192.0.2.1"]}),
            json!({"profile_key": "bad6", "local_interface": "veerl0", "addresses": ["192.0.2.1/33"]}),
            json!({"profile_key": "bad7", "local_interface": "veerl0", "routes": [{"dst": "not-a-cidr"}]}),
        ] {
            assert!(h.action("apply", bad.clone()).is_err(), "{bad}");
        }
    }

    #[test]
    fn failed_address_install_rolls_back_newly_created_dummy_and_keeps_old_link() {
        let (k, mut h) = fixture();
        h.action("apply", json!({"profile_key": "lab", "local_interface": "veerl0", "addresses": ["169.254.1.1/32"]})).unwrap();
        h.fake.adapter("net.addr.replace", |_| Err("EPERM".to_string()));
        let err = h.action("apply", json!({"profile_key": "lab", "local_interface": "veerl1", "addresses": ["169.254.2.1/32"]})).unwrap_err();
        assert!(err.to_string().contains("EPERM"), "{err}");
        let k = k.lock().unwrap();
        assert!(!k.links.contains_key("veerl1"), "failed new dummy must be rolled back");
        assert!(k.links.contains_key("veerl0"), "previous working dummy must remain intact");
    }

    #[test]
    fn teardown_marks_delete_partial_on_unmanaged_cleanup_error_and_disabled_errors_are_isolated() {
        let (k, mut h) = fixture();
        h.action("apply", json!({"profile_key": "lab", "local_interface": "veerl0", "addresses": ["169.254.1.1/32"]})).unwrap();
        h.fake.edit_record("status", "lab", |data| data["managed_link"] = json!(false));
        k.lock().unwrap().owned.clear();
        h.fake.adapter("net.addr.delete", |_| Err("EPERM".to_string()));
        h.action("teardown", json!({"profile_key": "lab"})).unwrap();
        let status = h.fake.data("status", "lab");
        assert_eq!(status["phase"], "delete_partial", "{status}");
        assert_eq!(status["link_delete_skipped"], true);
        assert!(status["link_delete_skip_reason"].as_str().is_some_and(|s| !s.is_empty()));
        assert!(status["last_error"].as_str().is_some_and(|s| s.contains("EPERM")));

        // Corrupted disabled record must not abort reconciliation for healthy enabled links.
        h.fake.host().resources_set("links", "bad_disabled", &json!({"local_interface": "bad:iface"}), false).unwrap();
        h.fake.host().resources_set("links", "good", &json!({"local_interface": "veerl2", "mtu": 1450}), true).unwrap();
        h.reconcile().unwrap();
        assert_eq!(h.fake.data("status", "bad_disabled")["phase"], "error");
        assert_eq!(h.fake.data("status", "good")["phase"], "applied");
    }

    /// The host refuses to delete a link that is not in its books, also one
    /// that is gone because an earlier teardown deleted it.
    #[test]
    fn a_teardown_of_a_dummy_that_is_gone_is_done() {
        let (k, mut h) = fixture();
        h.action("apply", json!({"profile_key": "lab", "local_interface": "veerl0", "addresses": ["169.254.1.1/32"]})).unwrap();
        let mut gone = k.lock().unwrap();
        gone.links.clear();
        gone.owned.clear();
        drop(gone);
        h.action("teardown", json!({"profile_key": "lab"})).unwrap();
        let status = h.fake.data("status", "lab");
        assert_eq!((status["phase"].clone(), status["managed_link"].clone()), (json!("deleted"), json!(false)), "{status}");
    }

    #[test]
    fn an_apply_of_something_in_place_writes_no_record() {
        let (_, mut h) = fixture();
        h.action("apply", json!({"profile_key": "lab", "local_interface": "veerl0", "addresses": ["169.254.1.1/32"], "routes": [{"dst": "10.9.0.0/24"}]})).unwrap();
        h.fake.clear_calls();
        h.fire_timer(REPAIR_TIMER).unwrap();
        assert!(h.fake.calls_to("resources.set").is_empty(), "{:?}", h.fake.call_names());
    }

    /// What is about to be added is stored beside what is there.
    #[test]
    fn a_link_with_as_many_routes_as_its_record_takes_fits_the_status() {
        let (k, mut h) = fixture();
        for net in [100, 110] {
            let routes: Vec<Value> = (0..640).map(|index| json!({"dst": format!("{net}.{}.{}.0/24", index / 256, index % 256)})).collect();
            h.action("apply", json!({"profile_key": "lab", "local_interface": "veerl0", "addresses": ["169.254.1.1/32"], "routes": routes})).unwrap();
            assert_eq!((h.fake.data("status", "lab")["phase"].clone(), k.lock().unwrap().routes.len()), (json!("applied"), 640));
        }
        assert!(h.fake.data("links", "lab").to_string().len() > 14_000);
    }

    /// Every way of changing a link, interrupted at every host call: with
    /// the same change or another one after it the kernel holds that one,
    /// and after a teardown nothing.
    #[test]
    fn a_change_interrupted_anywhere_is_caught_up_with() {
        let apply = |payload: Value| move |h: &mut Harness<VToLocal>| h.action("apply", js::merge(&json!({"profile_key": "lab"}), &payload)).map(|_| ());
        let first = apply(json!({"local_interface": "veerl0", "addresses": ["169.254.1.1/32"], "routes": [{"dst": "10.9.0.0/24"}]}));
        let other = apply(json!({"addresses": ["169.254.1.2/32", "169.254.1.3/32"], "routes": [{"dst": "10.8.0.0/24"}]}));
        let moved = apply(json!({"local_interface": "veerl1", "addresses": ["169.254.1.2/32"]}));
        let last = apply(json!({"local_interface": "veerl0", "addresses": ["169.254.1.9/32"], "routes": [{"dst": "10.7.0.0/24"}]}));
        let teardown = |h: &mut Harness<VToLocal>| h.action("teardown", json!({"profile_key": "lab"})).map(|_| ());
        type Step<'a> = &'a dyn Fn(&mut Harness<VToLocal>) -> Result<()>;
        let holds = |k: &Arc<Mutex<Kernel>>| {
            let k = k.lock().unwrap();
            let links: Vec<Value> = k.links.iter().map(|(name, (_, mtu, addresses))| json!([name, mtu, addresses])).collect();
            json!([links, k.routes.keys().collect::<Vec<_>>()])
        };
        let cases: [(&[Step], Step); 4] = [(&[], &first), (&[&first], &other), (&[&first], &moved), (&[&first], &teardown)];
        for (before, step) in cases {
            let start = || {
                let (k, mut h) = fixture();
                for step in before {
                    step(&mut h).unwrap();
                }
                (k, h)
            };
            for next in [Some(step), Some(&last as Step), None] {
                let expected = next.map(|next| {
                    let (k, mut h) = start();
                    step(&mut h).unwrap();
                    next(&mut h).unwrap();
                    holds(&k)
                });
                interrupt_everywhere(start, |h| drop(step(h)), |k, h, at| {
                    if let Some(next) = next {
                        next(h).unwrap_or_else(|err| panic!("{at}: next: {err}"));
                        // The safety repair, when there is one.
                        if h.fake.timer(REPAIR_TIMER).is_some() {
                            h.fire_timer(REPAIR_TIMER).unwrap();
                        }
                        assert_eq!(Some(holds(k)), expected, "{at}: {}", h.fake.data("status", "lab"));
                    }
                    for _ in 0..2 {
                        teardown(h).unwrap_or_else(|err| panic!("{at}: teardown: {err}"));
                    }
                    assert_eq!(holds(k), json!([[], []]), "{at}: {}", h.fake.data("status", "lab"));
                });
            }
        }
    }
}
