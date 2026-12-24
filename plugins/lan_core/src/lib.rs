//! LAN Core: a Linux bridge with member ports and gateway addresses, and the
//! plans the host turns into outbound NAT, DHCPv4 and routed IPv6 for it.
//!
//! Repairs follow events: a link, address or offload event on the bridge or
//! its ports (or a resync), or a change to the WAN Core status the plans
//! derive from, arms one full apply. Route and neighbour events are not news:
//! this plugin owns neither, and the LAN's clients change their neighbour
//! entries on the bridge all the time; REPAIR_TIMER replays everything every SAFETY_REPAIR_MS in
//! case an event was lost. Nothing polls.
//!
//! A profile in `dns_mode: "local"` hands out this router's own address as
//! the LAN's DNS server when DNS Core serves the bridge (`dns_local`); its
//! status changes arrive as `resource.changed` like WAN Core's.
//!
//! Which address a device always gets (`reservations`) is kept beside the
//! profile and joins the DHCPv4 plan; changing one touches that plan alone.

#![recursion_limit = "512"]

mod dns_local;
mod reservations;

use std::collections::{BTreeMap, BTreeSet};

use veer_plugin::js::{self, get as g, truthy};
use veer_plugin::netconf::{arm_once, cidr_list, current_records, events, leaving_addresses, merged_records, owns_link, record_token, replace_addrs, Installed};
use veer_plugin::{bail, export_plugin, json, Error, Host, LogLevel, Message, Outcome, Plugin, Result, Value};

const REPAIR_TIMER: &str = "lan_repair";
const EVENT_TIMER: &str = "lan_event";
const SAFETY_REPAIR_MS: u64 = 300_000;
const EVENT_REPAIR_DELAY_MS: u64 = 250;
const HELD_BACK_DELAY_MS: u64 = 2_000;

pub struct LanCore {
    /// Whether this instance armed the DNS grace timer. Profiles in the
    /// other DNS modes never touch it; a timer left from an earlier instance
    /// fires once and only reconciles.
    grace_armed: bool,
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

impl Plugin for LanCore {
    fn create(_host: &Host, _config: &Value) -> Result<Self> {
        Ok(LanCore { grace_armed: false })
    }

    fn handle(&mut self, host: &Host, msg: &Message) -> Result<Outcome> {
        let ctx = &msg.ctx;
        match msg.handler.as_str() {
            "onReconcile" => {
                let records = apply_stored_profiles(host)?;
                arm_repair_timer(host, None)?;
                dns_local::sync_grace_timer(host, &records, &mut self.grace_armed)?;
                Ok(Outcome::Done)
            }
            "onDeactivate" => {
                host.timer_clear(REPAIR_TIMER)?;
                host.timer_clear(EVENT_TIMER)?;
                host.timer_clear(dns_local::GRACE_TIMER)?;
                self.grace_armed = false;
                let mut failures = Vec::new();
                for record in host.resources_list("profiles")?.iter().filter(|record| !record.is_null()) {
                    let payload = json!({"key": g(record, "key"), "profile": js::or(g(record, "data"), &json!({}))});
                    if let Err(err) = load_plan(host, &payload).and_then(|plan| teardown_network(host, &plan)) {
                        failures.push(format!("{}: {err}", record_token(record)));
                    }
                }
                if let Err(err) = teardown_without_profile(host) {
                    failures.push(err.to_string());
                }
                if !failures.is_empty() {
                    bail!("LAN deactivate cleanup failed: {}", failures.join("; "));
                }
                Ok(Outcome::Done)
            }
            "onTimer" => {
                let name = js::text(g(g(ctx, "timer"), "name"));
                if name == REPAIR_TIMER || name == EVENT_TIMER || name == dns_local::GRACE_TIMER {
                    if name == dns_local::GRACE_TIMER {
                        self.grace_armed = false;
                    }
                    let records = apply_stored_profiles(host)?;
                    arm_repair_timer(host, None)?;
                    dns_local::sync_grace_timer(host, &records, &mut self.grace_armed)?;
                }
                Ok(Outcome::Done)
            }
            "onResourceApply" => {
                if js::text(g(g(ctx, "resource"), "id")) != "profiles" {
                    return Ok(Outcome::Done);
                }
                let records = current_records(host, "profiles", &js::array(g(ctx, "records")))?;
                let applied = apply_records(host, &records, true);
                let merged = merged_records(host, "profiles", &records)?;
                arm_repair_timer(host, Some(&merged))?;
                dns_local::sync_grace_timer(host, &merged, &mut self.grace_armed)?;
                applied?;
                Ok(Outcome::Done)
            }
            "onNetEvent" => {
                if events(ctx).iter().any(net_event_needs_repair) && has_enabled_profiles(host)? {
                    arm_once(host, EVENT_TIMER, EVENT_REPAIR_DELAY_MS)?;
                }
                Ok(Outcome::Done)
            }
            // A WAN Core status change moves the egress, DNS and delegated
            // prefix the plans derive from. A DNS Core one says whether a
            // LAN can use this router as its DNS server, which only a
            // profile in local mode asks. Of this plugin's own records only
            // a deleted profile is news: its LAN is still there.
            "onRecordEvent" => {
                let (mut wan_changed, mut dns_changed, mut profile_gone) = (false, false, false);
                for event in events(ctx) {
                    let payload = g(&event, "payload");
                    let plugin = js::text(js::or(g(payload, "plugin_id"), g(&event, "target_plugin")));
                    match (plugin.as_str(), js::text(js::or(g(&event, "resource"), g(payload, "resource_id"))).as_str()) {
                        ("lan_core", "profiles") => profile_gone |= js::text(g(payload, "operation")) == "delete",
                        (dns_local::PROVIDER, "status") => dns_changed = true,
                        ("wan_core", "status") => wan_changed = true,
                        _ => {}
                    }
                }
                let profiles = if wan_changed || dns_changed { host.resources_list("profiles")? } else { Vec::new() };
                let enabled = |profile: &Value| !profile.is_null() && !js::is_false(g(profile, "enabled"));
                if profile_gone || (wan_changed && profiles.iter().any(enabled)) || (dns_changed && profiles.iter().any(dns_local::is_local_profile)) {
                    arm_once(host, EVENT_TIMER, EVENT_REPAIR_DELAY_MS)?;
                }
                Ok(Outcome::Done)
            }
            "onAction" => {
                let payload = js::or(g(ctx, "payload"), &json!({})).clone();
                let id = js::text(g(g(ctx, "action"), "id"));
                if msg.request_read_only() && matches!(id.as_str(), "apply_network" | "teardown" | "set_reservation" | "delete_reservation") {
                    bail!("read-only mode is on; run `veer readonly off` on the host before calling {id}");
                }
                match id.as_str() {
                    "traffic_stats" => Ok(Outcome::Value(read_traffic_stats(host, &payload)?)),
                    "check_network" => Ok(Outcome::Value(check_network(host, &payload)?)),
                    "dns_local_status" => Ok(Outcome::Value(dns_local::status_action(host, &payload)?)),
                    "apply_network" => {
                        let plan = load_plan(host, &payload)?;
                        set_record_if_changed_apply(host, "profiles", &plan.key, &plan.profile, true, false)?;
                        apply_network(host, &plan)?;
                        arm_repair_timer(host, None)?;
                        if js::text(&plan.profile["dns_mode"]) == "local" || self.grace_armed {
                            dns_local::sync_grace_timer(host, &host.resources_list("profiles")?, &mut self.grace_armed)?;
                        }
                        Ok(Outcome::Done)
                    }
                    "teardown" => {
                        teardown_network(host, &load_plan(host, &payload)?)?;
                        arm_repair_timer(host, None)?;
                        if self.grace_armed {
                            dns_local::sync_grace_timer(host, &host.resources_list("profiles")?, &mut self.grace_armed)?;
                        }
                        Ok(Outcome::Done)
                    }
                    "set_reservation" => reservations::set_action(host, &payload).map(|()| Outcome::Done),
                    "delete_reservation" => reservations::delete_action(host, &payload).map(|()| Outcome::Done),
                    other => bail!("unsupported action {other}"),
                }
            }
            _ => Ok(Outcome::Unhandled),
        }
    }
}

export_plugin!(LanCore, "lan_core");

fn has_enabled_profiles(host: &Host) -> Result<bool> {
    Ok(host.resources_list("profiles")?.iter().any(|profile| !profile.is_null() && !js::is_false(g(profile, "enabled"))))
}

fn first_text(values: &[&Value]) -> String {
    veer_plugin::netconf::first_text(values)
}

fn read_traffic_stats(host: &Host, payload: &Value) -> Result<Value> {
    let key = js::token(js::first(&[g(payload, "profile_key"), g(payload, "lan_id"), g(payload, "key"), &json!("default")]));
    let profile_record = host.resources_get("profiles", &key)?;
    let status_record = host.resources_get("status", &key)?;
    let profile = profile_record.as_ref().map(|record| js::or(g(record, "data"), &json!({})).clone()).unwrap_or(json!({}));
    let status = status_record.as_ref().map(|record| js::or(g(record, "data"), &json!({})).clone()).unwrap_or(json!({}));
    let bridge = safe_iface_name(js::first(&[g(payload, "bridge"), g(&status, "bridge"), g(&profile, "bridge"), g(&profile, "bridge_interface"), &json!("")]));
    let port_source = if status_record.is_some() && g(&status, "bridge_members").is_array() {
        status["bridge_members"].clone()
    } else if status_record.is_some() && g(&status, "ports").is_array() {
        status["ports"].clone()
    } else {
        js::or(g(&profile, "ports"), &json!([])).clone()
    };
    let ports = traffic_iface_list(&port_source).unwrap_or_default();
    let mut out = json!({
        "available": false, "profile_key": key, "sampled_at_ms": js::now_ms(), "counter_scope": "linux_link", "bridge": null, "ports": [],
    });
    if bridge.is_empty() {
        out["reason"] = json!("LAN bridge is not configured");
        return Ok(out);
    }
    out["bridge"] = read_link_traffic_stats(host, &bridge);
    out["ports"] = Value::Array(ports.iter().map(|port| read_link_traffic_stats(host, port)).collect());
    out["total"] = traffic_total(&out["bridge"], &js::array(&out["ports"]));
    let bridge_stats = out["bridge"].clone();
    let available = truthy(&bridge_stats) && !truthy(g(&bridge_stats, "error")) && truthy(g(&bridge_stats, "statistics"));
    out["available"] = json!(available);
    if !available {
        out["reason"] = if truthy(g(&bridge_stats, "error")) { bridge_stats["error"].clone() } else { json!("link statistics are unavailable") };
    }
    Ok(out)
}

const TRAFFIC_COUNTERS: [&str; 8] = ["rx_packets", "tx_packets", "rx_bytes", "tx_bytes", "rx_errors", "tx_errors", "rx_dropped", "tx_dropped"];

/// What the LAN moved as a whole: the member ports' counters added up. The
/// bridge's own counters hold only what passed through the host's stack, and
/// the kernel dataplane takes packets from the ports and sends them to the
/// ports without going through the bridge device. Received is what the LAN
/// sent and transmitted what it was sent, as on the bridge; a frame the bridge
/// switched from one port to another is in both. With no readable port the
/// bridge's counters stand in.
fn traffic_total(bridge: &Value, ports: &[Value]) -> Value {
    let counted: Vec<&Value> = ports.iter().filter(|port| truthy(g(port, "statistics"))).collect();
    if counted.is_empty() {
        return json!({"scope": "bridge", "ports": [], "statistics": g(bridge, "statistics")});
    }
    let mut statistics = json!({});
    for field in TRAFFIC_COUNTERS {
        let sum = counted.iter().fold(0u64, |sum, port| sum.saturating_add(traffic_counter(g(g(port, "statistics"), field))));
        statistics[field] = json!(sum);
    }
    json!({"scope": "member_ports", "ports": counted.iter().map(|port| g(port, "name")).collect::<Vec<_>>(), "statistics": statistics})
}

fn read_link_traffic_stats(host: &Host, name: &str) -> Value {
    match host.call("net.link.get", json!([name])) {
        Ok(link) => {
            let stats = g(&link, "statistics");
            let statistics = if truthy(stats) {
                let mut out = json!({});
                for field in TRAFFIC_COUNTERS {
                    out[field] = json!(traffic_counter(g(stats, field)));
                }
                out
            } else {
                Value::Null
            };
            json!({
                "name": name,
                "ifindex": js::int_value(g(&link, "ifindex"), 0, 2147483647, 0),
                "up": truthy(g(&link, "up")),
                "oper_state": first_text(&[g(&link, "oper_state")]),
                "statistics": statistics,
            })
        }
        Err(err) => json!({"name": name, "error": err.to_string(), "statistics": null}),
    }
}

fn traffic_counter(value: &Value) -> u64 {
    let number = js::number(value);
    if !number.is_finite() || number < 0.0 {
        0
    } else {
        number.floor() as u64
    }
}

fn traffic_iface_list(value: &Value) -> Result<Vec<String>> {
    let Value::Array(items) = value else {
        return iface_list(value);
    };
    let mut names = Vec::new();
    for item in items {
        let item = if item.is_object() { js::first(&[g(item, "name"), g(item, "interface"), g(item, "link"), &json!("")]).clone() } else { item.clone() };
        if !js::text(&item).is_empty() {
            names.push(item);
        }
    }
    iface_list(&Value::Array(names))
}

/// Applies the stored profiles and returns them.
fn apply_stored_profiles(host: &Host) -> Result<Vec<Value>> {
    let records = host.resources_list("profiles")?;
    if let Err(err) = teardown_without_profile(host) {
        host.log(LogLevel::Warn, &err.to_string());
    }
    apply_records(host, &records, false)?;
    Ok(records)
}

/// The keys of the LANs that are still there although their profile was
/// deleted: the API takes the record away and tells nobody.
fn without_profile(host: &Host) -> Result<Vec<String>> {
    let profiles: BTreeSet<String> = host.resources_list("profiles")?.iter().filter(|record| !record.is_null()).map(record_token).collect();
    let status = host.resources_list("status")?;
    let left = status.iter().filter(|record| !record.is_null() && is_there(g(record, "data")));
    Ok(left.map(record_token).filter(|key| !profiles.contains(key)).collect())
}

/// Whether a status is that of a LAN which was brought up and not taken down.
fn is_there(status: &Value) -> bool {
    !matches!(js::text(g(status, "phase")).as_str(), "" | "deleted")
}

/// Another LAN with a profile, as far as it shares a bridge with this one.
struct OtherLan {
    key: String,
    bridge: String,
    /// What it has on that bridge. One that is yet to be brought up there
    /// adds its own when it is.
    ports: BTreeSet<String>,
    addresses: Installed,
}

/// The LANs besides `key` that use the bridge their profile names, or are
/// about to. One that was taken down uses none, nor does a disabled one that
/// was never brought up: its status names a bridge, but no ports. One that
/// was disabled while it was up uses the bridge its status names, whatever
/// its profile says by now.
fn other_lans(host: &Host, key: &str) -> Result<Vec<OtherLan>> {
    let status: BTreeMap<String, Value> = host.resources_list("status")?.iter().filter(|record| !record.is_null()).map(|record| (record_token(record), g(record, "data").clone())).collect();
    let mut out = Vec::new();
    for record in host.resources_list("profiles")?.iter().filter(|record| !record.is_null() && record_token(record) != key) {
        let (key, data) = (record_token(record), g(record, "data"));
        let disabled = js::is_false(g(record, "enabled"));
        let status = status.get(&key).filter(|status| is_there(status) && !(disabled && status.get("managed_ports").is_none()));
        if status.is_none() && disabled {
            continue;
        }
        let bridge = match status {
            Some(status) if disabled => safe_iface_name(g(status, "bridge")),
            _ => profile_bridge(data),
        };
        let mut lan = OtherLan { key, ports: BTreeSet::new(), addresses: Installed::default(), bridge };
        if let Some(status) = status.filter(|status| safe_iface_name(g(status, "bridge")) == lan.bridge) {
            lan.ports = iface_set(g(status, "configured_ports"));
            lan.addresses = installed_addresses(status);
        }
        out.push(lan);
    }
    Ok(out)
}

/// What of `items` no other LAN has as well.
fn not_shared(items: Installed, others: &[OtherLan]) -> Installed {
    others.iter().fold(items, |items, lan| items.without(&lan.addresses))
}

/// Tears those down by what their status says.
fn teardown_without_profile(host: &Host) -> Result<()> {
    let mut failures = Vec::new();
    for key in without_profile(host)? {
        let result = previous_status(host, &key).and_then(|status| {
            let known = json!({"bridge": status["bridge"], "ports": status["configured_ports"], "preserve_bridge": status["preserve_bridge"], "wan_ref": status["wan_ref"], "mtu": status["bridge_mtu"]});
            release_network(host, &Plan { profile: normalize_profile(&key, &known)?, key: key.clone() })
        });
        if let Err(err) = result {
            failures.push(format!("LAN {key} without a profile: {err}"));
        }
    }
    if !failures.is_empty() {
        bail!("{}", failures.join("; "));
    }
    Ok(())
}

fn arm_repair_timer(host: &Host, records: Option<&[Value]>) -> Result<()> {
    let owned;
    let profiles = match records {
        Some(records) => records,
        None => {
            owned = host.resources_list("profiles")?;
            &owned
        }
    };
    if profiles.iter().any(|profile| !profile.is_null() && !js::is_false(g(profile, "enabled"))) || !without_profile(host)?.is_empty() {
        return host.timer_set_interval(REPAIR_TIMER, SAFETY_REPAIR_MS, &json!({}));
    }
    host.timer_clear(REPAIR_TIMER)?;
    host.timer_clear(EVENT_TIMER)
}

fn apply_records(host: &Host, records: &[Value], report_errors: bool) -> Result<()> {
    let mut failures = Vec::new();
    for record in records.iter().filter(|record| !record.is_null()) {
        if js::is_false(g(record, "enabled")) {
            if let Err(err) = disable_profile_runtime(host, record) {
                let _ = mark_apply_error(host, g(record, "key"), &err);
                failures.push(format!("{}: {err}", record_token(record)));
            }
            continue;
        }
        let payload = json!({"key": g(record, "key"), "profile": js::or(g(record, "data"), &json!({}))});
        if let Err(err) = load_plan(host, &payload).and_then(|plan| apply_network(host, &plan)) {
            // The host holds the records back while it brings all plugins up
            // to date. The LAN itself is as it should be, and its plans stay.
            if records_held_back(&err) {
                arm_once(host, EVENT_TIMER, HELD_BACK_DELAY_MS)?;
                continue;
            }
            mark_apply_error(host, g(record, "key"), &err)?;
            failures.push(format!("{}: {err}", record_token(record)));
        }
    }
    if report_errors && !failures.is_empty() {
        bail!("failed to apply {} LAN profile record(s): {}", failures.len(), failures.join("; "));
    }
    Ok(())
}

fn disable_profile_runtime(host: &Host, record: &Value) -> Result<()> {
    let key = record_token(record);
    let raw = js::or(g(record, "data"), &json!({})).clone();
    let mut previous = previous_status(host, &key)?;
    let gro_restore = restore_previous_member_gro(host, &previous);
    let parent = safe_iface_name(js::first(&[g(&raw, "bridge"), g(&raw, "bridge_interface"), &json!("")]));
    let plan = json!({
        "lan_id": key, "source": "lan_core", "owner_plugin": "lan_core", "owner_key": key,
        "parent_interface": parent, "child_interface": "",
        "out_interface": safe_iface_name(js::first(&[g(&raw, "wan_egress_interface"), g(&raw, "out_interface"), g(&raw, "wan_interface"), &json!("")])),
        "out_source_ip": first_text(&[g(&raw, "wan_egress_source_ip"), g(&raw, "out_source_ip"), g(&raw, "source_ip")]),
        "protocol": normalize_protocol(js::or(g(&raw, "protocol"), &json!("tcp+udp+icmp"))).unwrap_or_else(|_| "tcp+udp+icmp".to_string()),
        "nat_type": js::text(js::or(g(&raw, "nat_type"), &json!("symmetric"))),
        "redirect_mode": normalize_redirect_mode(js::first(&[g(&raw, "redirect_mode"), g(&raw, "egress_nat_redirect_mode"), &json!("")])),
        "enabled": false,
        "note": "disabled because lan_core profile is disabled",
    });
    set_record_if_changed_apply(host, "egress_nat_plans", &key, &plan, false, true)?;
    let note = "disabled because lan_core profile is disabled";
    set_record_if_changed_apply(host, "dhcpv4_plans", &key, &disabled_dhcpv4_plan(&key, &parent, note), false, true)?;
    set_record_if_changed_apply(host, "ipv6_assignment_plans", &key, &disabled_ipv6_assignment_plan(&key, &parent, note), false, true)?;
    if js::text(g(&previous, "phase")) == "deleted" && safe_iface_name(g(&previous, "bridge")) == parent {
        let bridge_mtu = js::or(g(&raw, "mtu"), g(&previous, "bridge_mtu")).clone();
        let mut cleanup_errors = js::array(g(&previous, "cleanup_errors"));
        cleanup_errors.extend(gro_restore.errors.iter().map(|err| json!(err)));
        previous["member_gro"] = disabled_member_gro_state(&bridge_mtu, &gro_restore);
        previous["cleanup_errors"] = Value::Array(cleanup_errors);
        return set_record_if_changed_apply(host, "status", &key, &previous, false, false);
    }
    let mut status = json!({
        "phase": "disabled",
        "lan_id": key,
        "bridge": parent,
        "wan_ref": js::token(js::or(g(&raw, "wan_ref"), g(&raw, "wan"))),
        "cleanup_errors": gro_restore.errors,
        "member_gro": disabled_member_gro_state(g(&raw, "mtu"), &gro_restore),
        "egress_nat_plan": plan,
    });
    // Disabling leaves the bridge in place; what the plugin owns of it stays
    // on record for a later teardown, also when the profile names another
    // bridge by now.
    keep_ownership(&mut status, &previous);
    set_record_if_changed_apply(host, "status", &key, &status, false, false)
}

fn records_held_back(err: &Error) -> bool {
    err.to_string().contains("plugin resource migration is pending")
}

fn mark_apply_error(host: &Host, key: &Value, error: &Error) -> Result<()> {
    let key = js::token(js::or(key, &json!("default")));
    let mut message = error.to_string();
    let previous = previous_status(host, &key)?;
    let gro_restore = restore_previous_member_gro(host, &previous);
    if !gro_restore.errors.is_empty() {
        message = format!("{message}; {}", gro_restore.errors.join("; "));
    }
    let failed = "disabled because lan_core failed to apply this profile";
    set_record_if_changed_apply(
        host,
        "egress_nat_plans",
        &key,
        &json!({"lan_id": key, "source": "lan_core", "owner_plugin": "lan_core", "owner_key": key, "enabled": false, "note": failed, "last_error": message}),
        false,
        true,
    )?;
    set_record_if_changed_apply(host, "dhcpv4_plans", &key, &disabled_dhcpv4_plan(&key, "", failed), false, true)?;
    set_record_if_changed_apply(host, "ipv6_assignment_plans", &key, &disabled_ipv6_assignment_plan(&key, "", failed), false, true)?;
    let mut status = json!({
        "phase": "error",
        "lan_id": key,
        "cleanup_errors": gro_restore.errors,
        "member_gro": disabled_member_gro_state(g(&previous, "bridge_mtu"), &gro_restore),
        "last_error": message,
    });
    keep_ownership(&mut status, &previous);
    set_record_if_changed_apply(host, "status", &key, &status, false, false)
}

/// Whether a network event can have changed what this plugin applies:
/// bridges, their ports, addresses and offloads. A resync may hide any of
/// them.
fn net_event_needs_repair(event: &Value) -> bool {
    if js::text(g(g(event, "payload"), "operation")) == "resync" {
        return true;
    }
    matches!(js::text(g(event, "topic")).as_str(), "net.link" | "net.addr" | "net.offload")
}

/// The status fields a teardown reads to tell what this plugin owns: the
/// bridge it created, the ports it attached, the addresses it added, and
/// those of a bridge the profile no longer names.
const OWNERSHIP_FIELDS: [&str; 11] = [
    "bridge",
    "bridge_ifindex",
    "bridge_created",
    "bridge_existing",
    "bridge_addresses",
    "preserve_bridge",
    "configured_ports",
    "managed_ports",
    "retired_bridges",
    "left_bridges",
    "pending",
];

/// Carries the ownership of a status that is being replaced (an error, a
/// disabled profile) into the new one. Without it a later teardown found no
/// proof of ownership and left the bridge, its ports and its addresses
/// behind, and the next apply took the bridge for one it had not created.
fn keep_ownership(status: &mut Value, previous: &Value) {
    if js::text(g(previous, "phase")) == "deleted" {
        return;
    }
    for field in OWNERSHIP_FIELDS {
        if let Some(value) = previous.get(field) {
            status[field] = value.clone();
        }
    }
}

struct Plan {
    key: String,
    profile: Value,
}

fn load_plan(host: &Host, payload: &Value) -> Result<Plan> {
    let inline = g(payload, "profile");
    let inline_identity = if truthy(inline) {
        js::first(&[g(inline, "lan_id"), g(inline, "network_id"), g(inline, "profile_key"), g(inline, "key")])
    } else {
        &Value::Null
    };
    let key = js::token(js::first(&[
        g(payload, "lan_id"),
        g(payload, "network_id"),
        g(payload, "profile_key"),
        g(payload, "key"),
        inline_identity,
        &json!("default"),
    ]));
    let stored = host.resources_data("profiles", &key)?;
    let source = if truthy(inline) { inline } else { payload };
    let mut raw = js::merge(&stored, source);
    // DHCPv4 goes with the address it was derived from. Router Wizard sends
    // the addresses alone: with others, devices would go on getting ones of a
    // network that is gone. An earlier version may have left it on one.
    let addresses = |profile: &Value| parse_validated_cidrs(g(profile, "addresses")).unwrap_or_default();
    let (derived, now) = (js::text(g(&stored, "dhcpv4_cidr")), first_ipv4_cidr(&addresses(&raw)));
    let followed = first_ipv4_cidr(&addresses(&stored)) == derived && now != derived;
    let gone = || !now.is_empty() && !addresses(&raw).iter().any(|cidr| host_part(cidr) == host_part(&derived)) && !on_bridge_by_others(host, &key, &raw, &derived);
    if g(source, "dhcpv4_cidr").is_null() && !derived.is_empty() && (followed || gone()) {
        raw["dhcpv4_cidr"] = Value::Null;
    }
    // What goes with an address before leaves as well: the host takes no
    // gateway but the address, which is what none means, and no range the
    // address lies in.
    let served = first_text(&[g(&raw, "dhcpv4_cidr"), &json!(now)]);
    if !served.is_empty() {
        let mut left = Vec::new();
        if js::text(g(&raw, "dhcpv4_gateway")) != host_part(&served) {
            left.push("dhcpv4_gateway");
        }
        if !dhcpv4_pool_fits(&served, &raw) {
            left.extend(["dhcpv4_pool_start", "dhcpv4_pool_end"]);
        }
        for field in left {
            if g(source, field).is_null() {
                raw[field] = Value::Null;
            }
        }
    }
    Ok(Plan { profile: normalize_profile(&key, &raw)?, key })
}

fn dhcpv4_pool_fits(cidr: &str, profile: &Value) -> bool {
    reservations::pool_fits(cidr, &js::text(g(profile, "dhcpv4_pool_start")), &js::text(g(profile, "dhcpv4_pool_end")))
}

fn host_part(cidr: &str) -> &str {
    cidr.split('/').next().unwrap_or_default()
}

/// Whether the LAN's bridge has this address from something else than LAN
/// Core: DHCPv4 may be meant to serve that network.
fn on_bridge_by_others(host: &Host, key: &str, profile: &Value, cidr: &str) -> bool {
    let holds = |addresses: &Value| js::array(addresses).iter().any(|address| host_part(&js::text(address)) == host_part(cidr));
    let bridge = profile_bridge(profile);
    let own = previous_status(host, key).is_ok_and(|status| js::text(g(&status, "phase")) != "deleted" && holds(g(&status, "bridge_addresses")));
    !own && !bridge.is_empty() && host.call("net.link.get", json!([bridge])).is_ok_and(|link| holds(g(&link, "addresses")))
}

/// The bridge a stored profile names, which may be from the API.
fn profile_bridge(profile: &Value) -> String {
    safe_iface_name(js::first(&[g(profile, "bridge"), g(profile, "bridge_interface"), &json!("br-lan")]))
}

/// What applying a profile comes to, for the page to ask before it does:
/// refused like the apply itself, or the key the profile gets, the addresses
/// that LAN loses and whether the profile is stored like this already.
/// A DHCPv4 range the host will not serve is refused here alone: a stored
/// profile with one has to go on being repaired and torn down.
fn check_network(host: &Host, payload: &Value) -> Result<Value> {
    let plan = load_plan(host, payload)?;
    let cidr = js::text(g(&plan.profile, "dhcpv4_cidr"));
    if js::is_true(g(&plan.profile, "dhcpv4_enabled")) && !cidr.is_empty() && !dhcpv4_pool_fits(&cidr, &plan.profile) {
        bail!("the DHCPv4 range has to lie in the network of {cidr} and leave out that address");
    }
    let status = previous_status(host, &plan.key)?;
    let held = if js::text(g(&status, "phase")) == "deleted" { &Value::Null } else { g(&status, "bridge_addresses") };
    let stored = host.resources_get("profiles", &plan.key)?.is_some_and(|record| !js::is_false(g(&record, "enabled")) && record["data"] == plan.profile);
    Ok(json!({"lan_id": plan.key, "leaving_addresses": leaving_addresses(held, &plan.profile["addresses"]), "stored": stored}))
}

fn apply_network(host: &Host, plan: &Plan) -> Result<()> {
    let profile = &plan.profile;
    let bridge_name = js::text(&profile["bridge"]);
    let previous = known_status(host, &plan.key)?;
    let bridge_existed = link_exists(host, &bridge_name);
    // One that cannot be read counts as missing.
    let ports: Vec<(String, Option<Value>)> =
        js::array(&profile["ports"]).iter().map(js::text).map(|port| (port.clone(), host.call("net.link.get", json!([port])).ok())).collect();
    // From here on this attempt may own the bridge, ports it attaches,
    // addresses it adds and member GRO it turns off. That is stored before
    // it does any of it, as the handler may be cut off at any host call: the
    // next apply or a teardown starts from there.
    let mut owned = ownership(profile, &previous, bridge_existed, &ports);
    store_claim(host, &plan.key, &previous, &owned)?;
    let result = apply_bridge_network(host, plan, &previous, bridge_existed, &ports, &mut owned);
    if let Err(err) = &result {
        if records_held_back(err) {
            return result;
        }
        owned["phase"] = json!("error");
        owned["last_error"] = json!(err.to_string());
        if let Err(record) = set_record_if_changed_apply(host, "status", &plan.key, &owned, false, false) {
            bail!("{err}; record what the failed apply owns: {record}");
        }
    }
    result
}

fn same_bridge(previous: &Value, profile: &Value) -> bool {
    js::text(g(previous, "phase")) != "deleted" && safe_iface_name(g(previous, "bridge")) == safe_iface_name(&profile["bridge"])
}

/// What the plugin owns if applying `profile` ends anywhere: what it did
/// before and what it is about to add.
fn ownership(profile: &Value, previous: &Value, bridge_existed: bool, ports: &[(String, Option<Value>)]) -> Value {
    let same = same_bridge(previous, profile);
    let mut addresses = if same { cidr_list(g(previous, "bridge_addresses")) } else { Vec::new() };
    for cidr in cidr_list(&profile["addresses"]) {
        if !addresses.contains(&cidr) {
            addresses.push(cidr);
        }
    }
    let mut managed: BTreeSet<String> = managed_ports_from_previous(previous).into_iter().collect();
    managed.extend(ports.iter().filter(|(_, link)| link.as_ref().is_some_and(in_no_bridge)).map(|(port, _)| port.clone()));
    let mut owned = json!({
        "bridge": profile["bridge"],
        "bridge_ifindex": if same { js::or(g(previous, "bridge_ifindex"), &json!(0)).clone() } else { json!(0) },
        "bridge_created": bridge_created_by_plugin(previous, profile, bridge_existed),
        "bridge_existing": bridge_existed,
        "bridge_addresses": addresses,
        "preserve_bridge": profile["preserve_bridge"],
        "configured_ports": profile["ports"],
        "managed_ports": managed,
        "member_gro": if js::text(g(previous, "phase")) == "deleted" { &Value::Null } else { g(previous, "member_gro") },
        "retired_bridges": retired_bridges(previous, profile),
        "left_bridges": left_bridges(previous, profile),
    });
    let mut pending = Installed::pending(previous);
    if !same {
        pending.extend(installed_addresses(previous));
    }
    pending.set_pending(&mut owned);
    owned
}

fn in_no_bridge(link: &Value) -> bool {
    js::text(g(link, "master_name")).is_empty() && js::int_value(g(link, "master_ifindex"), 0, 2147483647, 0) == 0
}

/// The addresses the plugin added to the bridge of a status.
fn installed_addresses(status: &Value) -> Installed {
    if js::text(g(status, "phase")) == "deleted" {
        return Installed::default();
    }
    Installed::listed(&safe_iface_name(g(status, "bridge")), &json!({"addresses": g(status, "bridge_addresses")}))
}

/// The bridges the profile named before, as long as ports the plugin
/// attached may still be in them.
fn left_bridges(previous: &Value, profile: &Value) -> Vec<String> {
    if js::text(g(previous, "phase")) == "deleted" {
        return Vec::new();
    }
    let mut out = iface_list(g(previous, "left_bridges")).unwrap_or_default();
    let old = safe_iface_name(g(previous, "bridge"));
    if !old.is_empty() && !out.contains(&old) && !managed_ports_from_previous(previous).is_empty() {
        out.push(old);
    }
    let next = safe_iface_name(&profile["bridge"]);
    out.retain(|name| *name != next);
    out
}

/// Stores what an apply comes to own, when it is more than `previous` says.
fn store_claim(host: &Host, key: &str, previous: &Value, owned: &Value) -> Result<()> {
    let same = same_bridge(previous, owned);
    let lists = ["bridge_addresses", "managed_ports", "retired_bridges", "left_bridges"];
    let restores = |status: &Value| -> Vec<Value> { js::array(g(g(status, "member_gro"), "members")).into_iter().filter(|entry| js::is_true(g(entry, "restore_gro"))).collect() };
    if same
        && js::is_true(g(previous, "bridge_created")) == js::is_true(&owned["bridge_created"])
        && lists.iter().all(|field| js::array(g(previous, field)) == js::array(&owned[*field]))
        && g(previous, "pending") == g(owned, "pending")
        && restores(previous) == restores(owned)
    {
        return Ok(());
    }
    let status = if same { js::merge(previous, owned) } else { js::merge(&json!({"phase": "applying", "lan_id": key}), owned) };
    let enabled = same && host.resources_get("status", key)?.is_some_and(|record| !js::is_false(g(&record, "enabled")));
    set_record_if_changed_apply(host, "status", key, &status, enabled, false)
}

fn apply_bridge_network(host: &Host, plan: &Plan, previous: &Value, bridge_existed: bool, ports: &[(String, Option<Value>)], owned: &mut Value) -> Result<()> {
    let profile = &plan.profile;
    let bridge_name = js::text(&profile["bridge"]);
    let bridge = host.call("net.link.ensureBridge", json!([{"name": bridge_name, "mtu": profile["mtu"], "up": true}]))?;
    owned["bridge"] = js::or(g(&bridge, "name"), &profile["bridge"]).clone();
    owned["bridge_ifindex"] = js::or(g(&bridge, "ifindex"), &json!(0)).clone();
    // Also one that was created by an apply which was cut off before this, or
    // for a profile that did not say so yet.
    if js::is_true(&profile["preserve_bridge"]) && (js::is_true(g(&bridge, "created")) || owns_link(host, &bridge_name)?) {
        host.call("net.link.release", json!([bridge_name]))?;
    }
    let mut stale = Installed::pending(previous);
    stale.extend(installed_addresses(previous));
    let stale = stale.without(&Installed::listed(&bridge_name, profile));
    let retired = retired_bridges(previous, profile);
    let next_ports = iface_set(&profile["ports"]);
    let nothing_goes = stale.is_empty() && retired.is_empty() && managed_ports_from_previous(previous).iter().all(|port| next_ports.contains(port));
    let others = if nothing_goes { Vec::new() } else { other_lans(host, &plan.key)? };
    let mut stale = not_shared(stale, &others);
    stale.remove(host);
    let mut cleanup_errors = stale.errors();
    let mut managed_port_set = cleanup_managed_ports(host, previous, &next_ports, &others, &mut cleanup_errors);
    let retired = delete_retired_bridges(host, &others, retired, &mut cleanup_errors);
    owned["retired_bridges"] = json!(retired);
    replace_addrs(host, &bridge_name, &js::array(&profile["addresses"]))?;

    let mut members = Vec::new();
    let mut reached = BTreeSet::new();
    let mut missing_ports = Vec::new();
    let mut failed_ports = Vec::new();
    let left: BTreeSet<String> = left_bridges(previous, profile).into_iter().collect();
    let bridge_ifindex = owned["bridge_ifindex"].clone();
    for (port, current) in ports {
        let Some(current) = current else {
            missing_ports.push(port.clone());
            continue;
        };
        let master = js::text(g(current, "master_name"));
        let was_member = master == bridge_name;
        let info = if !was_member || !js::is_true(g(current, "up")) {
            // The host takes no port out of another bridge by itself.
            let moved = if managed_port_set.contains(port) { detach_port(host, port, &left, &[]) } else { Ok(()) };
            match moved.and_then(|()| host.call("net.link.setMaster", json!([{"link": port, "master": bridge_name, "up": true}]))) {
                Ok(info) => info,
                Err(err) => {
                    failed_ports.push(json!({"name": port, "error": err.to_string()}));
                    // Claimed before, and still: the next try is no news then.
                    if in_no_bridge(current) {
                        managed_port_set.insert(port.clone());
                    }
                    continue;
                }
            }
        } else {
            current.clone()
        };
        if !was_member {
            managed_port_set.insert(port.clone());
        }
        reached.insert(port.clone());
        members.push(json!({
            "name": js::or(g(&info, "name"), &json!(port)),
            "ifindex": js::or(g(&info, "ifindex"), &json!(0)),
            "kind": js::or(g(&info, "kind"), &json!("")),
            "mac": js::or(g(&info, "mac"), &json!("")),
            "master_name": js::or(g(&info, "master_name"), &json!(bridge_name)),
            "master_ifindex": js::first(&[g(&info, "master_ifindex"), &bridge_ifindex, &json!(0)]),
            "managed": managed_port_set.contains(port),
        }));
    }
    let managed_ports: Vec<String> = managed_port_set.iter().cloned().collect();
    let mut bridge_state = read_bridge_members(host, &bridge_name, &bridge_ifindex, &iface_set(&profile["ports"]), &managed_port_set, &members);
    let wan_egress = resolve_wan_egress(host, profile);
    let member_gro = reconcile_member_gro(host, previous, profile, &mut bridge_state.members, &wan_egress, |member_gro| {
        owned["member_gro"] = member_gro.clone();
        store_claim(host, &plan.key, previous, owned)
    })?;
    owned["member_gro"] = member_gro.clone();
    let egress_plan = build_egress_nat_plan(&plan.key, profile, &wan_egress);
    // The local DNS address for IPv6 is picked inside the /64 the plan
    // assigns, so the plan comes first and takes its servers afterwards.
    let mut ipv6_plan = build_ipv6_assignment_plan(host, &plan.key, profile, &wan_egress);
    let local_dns = if js::text(&profile["dns_mode"]) == "local" {
        Some(dns_local::decide(host, profile, &js::text(&ipv6_plan["assigned_prefix"]), g(g(previous, "dns"), "local")))
    } else {
        None
    };
    let dns_state = resolve_dns_state(profile, &wan_egress, local_dns.as_ref());
    ipv6_plan["dns_mode"] = dns_state["mode"].clone();
    ipv6_plan["dns_servers"] = dns_state["ipv6_servers"].clone();
    let dhcpv4_plan = build_dhcpv4_plan(&plan.key, profile, &dns_state);
    // The status shows the plan without the reservations: they have their own
    // record, and change without an apply.
    let mut served_plan = dhcpv4_plan.clone();
    if js::is_true(&dhcpv4_plan["enabled"]) {
        reservations::set_in_plan(&mut served_plan, reservations::for_plan(profile, &reservations::stored(host, &plan.key)?));
    }
    set_record_if_changed_apply(host, "egress_nat_plans", &plan.key, &egress_plan, js::is_true(&egress_plan["enabled"]), true)?;
    set_record_if_changed_apply(host, "dhcpv4_plans", &plan.key, &served_plan, js::is_true(&served_plan["enabled"]), true)?;
    set_record_if_changed_apply(host, "ipv6_assignment_plans", &plan.key, &ipv6_plan, js::is_true(&ipv6_plan["enabled"]), true)?;
    let gro_errors = js::array(&member_gro["errors"]);
    let phase = if !missing_ports.is_empty() || !failed_ports.is_empty() || !gro_errors.is_empty() { "partial" } else { "applied" };
    let mut status = json!({
        "phase": phase,
        "lan_id": plan.key,
        "bridge": owned["bridge"],
        "bridge_ifindex": bridge_ifindex,
        "bridge_mac": js::or(g(&bridge, "mac"), &json!("")),
        "bridge_mtu": js::or(g(&bridge, "mtu"), &profile["mtu"]),
        "bridge_created": owned["bridge_created"],
        "bridge_existing": bridge_existed,
        "bridge_addresses": profile["addresses"],
        "cleanup_errors": cleanup_errors,
        "preserve_bridge": profile["preserve_bridge"],
        "configured_ports": profile["ports"],
        "ports": members,
        "bridge_members": bridge_state.members,
        "bridge_members_error": bridge_state.error,
        "member_gro": member_gro,
        "managed_ports": managed_ports,
        "missing_ports": missing_ports,
        "failed_ports": failed_ports,
        "retired_bridges": owned["retired_bridges"],
        "wan_ref": profile["wan_ref"],
        "wan_plugin": profile["wan_plugin"],
        "wan_egress": wan_egress,
        "dns": dns_state,
        "egress_nat_plan": egress_plan,
        "dhcpv4_plan": dhcpv4_plan,
        "ipv6_assignment_plan": ipv6_plan,
        "repair_timer": REPAIR_TIMER,
    });
    stale.set_pending(&mut status);
    // A port that was not reached, or not let go of, may still be in one of
    // them.
    if !left.is_empty() && !managed_port_set.is_subset(&reached) {
        status["left_bridges"] = json!(left);
    }
    set_record_if_changed_apply(host, "status", &plan.key, &status, true, false)
}

fn previous_status(host: &Host, key: &str) -> Result<Value> {
    let data = host.resources_data("status", key)?;
    Ok(if data.is_object() { data } else { json!({}) })
}

/// The status of a LAN, with a bridge that the host's books name as LAN
/// Core's counted as its own: another LAN may have created it, and be gone.
fn known_status(host: &Host, key: &str) -> Result<Value> {
    let mut status = previous_status(host, key)?;
    let bridge = safe_iface_name(g(&status, "bridge"));
    let settled = js::is_true(g(&status, "bridge_created")) || js::is_true(g(&status, "preserve_bridge"));
    if is_there(&status) && !settled && !bridge.is_empty() && owns_link(host, &bridge)? {
        status["bridge_created"] = json!(true);
    }
    Ok(status)
}

fn bridge_created_by_plugin(previous: &Value, profile: &Value, bridge_existed: bool) -> bool {
    if !bridge_existed {
        return true;
    }
    let bridge = safe_iface_name(&profile["bridge"]);
    // A profile renamed back to a bridge it created and has not deleted yet
    // still owns it.
    if previous_retired_bridges(previous).contains(&bridge) {
        return true;
    }
    if !truthy(g(previous, "bridge_created")) {
        return false;
    }
    safe_iface_name(g(previous, "bridge")) == bridge
}

fn previous_retired_bridges(previous: &Value) -> Vec<String> {
    if js::text(g(previous, "phase")) == "deleted" {
        return Vec::new();
    }
    iface_list(g(previous, "retired_bridges")).unwrap_or_default()
}

/// The bridges this profile created and no longer uses, still to delete:
/// the previous bridge when the profile now names another one, and any whose
/// delete failed earlier.
fn retired_bridges(previous: &Value, profile: &Value) -> Vec<String> {
    let mut out = previous_retired_bridges(previous);
    let old = safe_iface_name(g(previous, "bridge"));
    if !old.is_empty()
        && js::text(g(previous, "phase")) != "deleted"
        && js::is_true(g(previous, "bridge_created"))
        && !js::is_true(g(previous, "preserve_bridge"))
        && !out.contains(&old)
    {
        out.push(old);
    }
    let next = safe_iface_name(&profile["bridge"]);
    out.retain(|name| *name != next);
    out
}

/// Deletes the retired bridges and returns those that are still to delete
/// because the delete failed. A bridge that another LAN uses now belongs to
/// that one and is left alone.
fn delete_retired_bridges(host: &Host, others: &[OtherLan], bridges: Vec<String>, errors: &mut Vec<String>) -> Vec<String> {
    let mut left = Vec::new();
    for bridge in bridges {
        if others.iter().any(|lan| lan.bridge == bridge) {
            continue;
        }
        if let Err(err) = delete_bridge(host, &bridge) {
            errors.push(format!("retired bridge {bridge}: {err}"));
            left.push(bridge);
        }
    }
    left
}

/// Deletes a bridge LAN Core created. With one that is gone, or that it gave
/// up (a preserved one is released), nothing is left to do. One that the
/// host's books give to another plugin stays an error: called done it would
/// be left behind for good.
fn delete_bridge(host: &Host, bridge: &str) -> Result<()> {
    let Err(err) = host.call("net.link.delete", json!([bridge])) else {
        return Ok(());
    };
    if err.to_string().contains("only links created and owned by this plugin") {
        return Ok(());
    }
    match host.call("net.link.get", json!([bridge])) {
        Err(missing) if missing.to_string().to_lowercase().contains("link not found") => Ok(()),
        _ => Err(err),
    }
}

/// Takes the ports the profile no longer has out of the bridge, and returns
/// those the plugin still answers for: the others, and any that could not be
/// taken out.
fn cleanup_managed_ports(host: &Host, previous: &Value, next_ports: &BTreeSet<String>, others: &[OtherLan], errors: &mut Vec<String>) -> BTreeSet<String> {
    let bridges = bridges_of(previous);
    let mut managed = BTreeSet::new();
    for port in managed_ports_from_previous(previous) {
        if !next_ports.contains(&port) {
            let Err(err) = detach_port(host, &port, &bridges, others) else {
                continue;
            };
            errors.push(format!("port {port}: {err}"));
        }
        managed.insert(port);
    }
    managed
}

/// The bridges of a LAN that ports it attached may be in.
fn bridges_of(status: &Value) -> BTreeSet<String> {
    let mut out: BTreeSet<String> = previous_retired_bridges(status).into_iter().chain(iface_list(g(status, "left_bridges")).unwrap_or_default()).collect();
    out.insert(safe_iface_name(g(status, "bridge")));
    out.remove("");
    out
}

/// Takes a port out of the bridge it is in, when that is one of `bridges`.
/// With one that is gone, or that somebody put elsewhere, nothing is left to
/// do. One that another LAN on that bridge has too stays there as that LAN's.
fn detach_port(host: &Host, port: &str, bridges: &BTreeSet<String>, others: &[OtherLan]) -> Result<()> {
    let link = match host.call("net.link.get", json!([port])) {
        Ok(link) => link,
        Err(err) if err.to_string().to_lowercase().contains("link not found") => return Ok(()),
        Err(err) => return Err(err),
    };
    let master = js::text(g(&link, "master_name"));
    if !bridges.contains(&master) {
        return Ok(());
    }
    if let Some(lan) = others.iter().find(|lan| lan.bridge == master && lan.ports.contains(port)) {
        return hand_over_port(host, &lan.key, port);
    }
    host.call("net.link.clearMaster", json!([port])).map(|_| ())
}

/// Notes a port of this LAN as one that LAN `key` answers for from now on.
fn hand_over_port(host: &Host, key: &str, port: &str) -> Result<()> {
    let Some(record) = host.resources_get("status", key)? else { return Ok(()) };
    let mut status = g(&record, "data").clone();
    let mut managed: BTreeSet<String> = managed_ports_from_previous(&status).into_iter().collect();
    managed.insert(port.to_string());
    status["managed_ports"] = json!(managed);
    set_record_if_changed_apply(host, "status", key, &status, !js::is_false(g(&record, "enabled")), false)
}

fn managed_ports_from_previous(previous: &Value) -> Vec<String> {
    if js::text(g(previous, "phase")) == "deleted" {
        return Vec::new();
    }
    match g(previous, "managed_ports") {
        Value::Array(_) => iface_list(g(previous, "managed_ports")).unwrap_or_default(),
        _ => Vec::new(),
    }
}

fn teardown_network(host: &Host, plan: &Plan) -> Result<()> {
    host.resources_set("profiles", &plan.key, &plan.profile, false)?;
    release_network(host, plan)
}

/// Takes the LAN of a profile down, which need not be stored any more.
fn release_network(host: &Host, plan: &Plan) -> Result<()> {
    let profile = &plan.profile;
    let bridge_name = js::text(&profile["bridge"]);
    let wan_egress = resolve_wan_egress(host, profile);
    let mut egress_plan = build_egress_nat_plan(&plan.key, profile, &wan_egress);
    egress_plan["enabled"] = json!(false);
    egress_plan["note"] = json!("disabled by lan_core teardown");
    set_record_if_changed_apply(host, "egress_nat_plans", &plan.key, &egress_plan, false, true)?;
    let note = "disabled by lan_core teardown";
    set_record_if_changed_apply(host, "dhcpv4_plans", &plan.key, &disabled_dhcpv4_plan(&plan.key, &bridge_name, note), false, true)?;
    set_record_if_changed_apply(host, "ipv6_assignment_plans", &plan.key, &disabled_ipv6_assignment_plan(&plan.key, &bridge_name, note), false, true)?;

    let previous = known_status(host, &plan.key)?;
    let others = other_lans(host, &plan.key)?;
    let in_use = others.iter().any(|lan| lan.bridge == bridge_name);
    let mut held = Installed::pending(&previous);
    held.extend(installed_addresses(&previous));
    let mut held = not_shared(held, &others);
    held.remove(host);
    let managed_ports = managed_ports_from_previous(&previous);
    let bridges = bridges_of(&previous);
    let bridge_delete_allowed = !in_use && should_delete_bridge(&previous, profile);
    let bridge_was_plugin_created = js::is_true(g(&previous, "bridge_created"));
    let mut failed_ports = Vec::new();
    for port in &managed_ports {
        if let Err(err) = detach_port(host, port, &bridges, &others) {
            failed_ports.push(json!({"name": port, "error": err.to_string()}));
        }
    }
    let gro_restore = restore_previous_member_gro(host, &previous);
    let mut bridge_error = String::new();
    let preserve = js::is_true(&profile["preserve_bridge"]);
    let bridge_delete_skipped = !preserve && !bridge_delete_allowed;
    if bridge_delete_allowed {
        match delete_bridge(host, &bridge_name) {
            Ok(()) => held.forget_link(&bridge_name),
            Err(err) => bridge_error = err.to_string(),
        }
    } else if preserve && !in_use {
        // The host would delete it when the plugin goes, as one that was
        // created before the profile said to keep it.
        if let Err(err) = owns_link(host, &bridge_name).and_then(|owned| if owned { host.call("net.link.release", json!([bridge_name])).map(|_| ()) } else { Ok(()) }) {
            bridge_error = err.to_string();
        }
    }
    let mut cleanup_errors = held.errors();
    cleanup_errors.extend(gro_restore.errors.iter().cloned());
    let retired = delete_retired_bridges(host, &others, retired_bridges(&previous, profile), &mut cleanup_errors);
    let phase = if !failed_ports.is_empty() || !bridge_error.is_empty() || !retired.is_empty() || !cleanup_errors.is_empty() { "delete_partial" } else { "deleted" };
    let bridge_ifindex = json!(js::int_value(g(&previous, "bridge_ifindex"), 0, 2147483647, 0));
    let bridge_state = read_bridge_members(host, &bridge_name, &bridge_ifindex, &iface_set(&profile["ports"]), &BTreeSet::new(), &[]);
    let mut status = json!({
        "phase": phase,
        "lan_id": plan.key,
        "bridge": profile["bridge"],
        // Until it is deleted: a repeat has nothing to look for then. One
        // that another LAN uses is that LAN's.
        "bridge_created": bridge_was_plugin_created && !in_use && (!bridge_delete_allowed || !bridge_error.is_empty()),
        "bridge_preserved": profile["preserve_bridge"],
        "preserve_bridge": profile["preserve_bridge"],
        "bridge_delete_skipped": bridge_delete_skipped,
        "cleanup_errors": cleanup_errors,
        "configured_ports": profile["ports"],
        "ports": profile["ports"],
        "bridge_members": bridge_state.members,
        "bridge_members_error": bridge_state.error,
        "member_gro": disabled_member_gro_state(&profile["mtu"], &gro_restore),
        "managed_ports": managed_ports,
        "failed_ports": failed_ports,
        "retired_bridges": retired,
        "wan_ref": profile["wan_ref"],
    });
    held.set_pending(&mut status);
    if !js::array(&status["failed_ports"]).is_empty() {
        status["left_bridges"] = json!(bridges.iter().filter(|bridge| **bridge != bridge_name).collect::<Vec<_>>());
    }
    if !bridge_error.is_empty() {
        status["bridge_error"] = json!(bridge_error);
        status["last_error"] = json!(bridge_error);
    } else if bridge_delete_skipped {
        status["bridge_delete_skip_reason"] = json!(if in_use { "another LAN uses this bridge" } else { bridge_delete_skip_reason(&previous) });
    } else if !failed_ports.is_empty() {
        status["last_error"] = json!(format!("failed to detach {} LAN port(s)", failed_ports.len()));
    } else if !cleanup_errors.is_empty() {
        status["last_error"] = json!(cleanup_errors.join("; "));
    }
    set_record_if_changed_apply(host, "status", &plan.key, &status, false, false)
}

fn should_delete_bridge(previous: &Value, profile: &Value) -> bool {
    if js::text(g(previous, "phase")) == "deleted" || js::is_true(&profile["preserve_bridge"]) {
        return false;
    }
    if safe_iface_name(g(previous, "bridge")) != safe_iface_name(&profile["bridge"]) {
        return false;
    }
    js::is_true(g(previous, "bridge_created"))
}

fn bridge_delete_skip_reason(previous: &Value) -> &'static str {
    if js::text(g(previous, "phase")) == "deleted" {
        return "previous lan_core status already deleted this plugin-created bridge";
    }
    "no previous lan_core status proves this bridge was plugin-created"
}

fn iface_set(values: &Value) -> BTreeSet<String> {
    iface_list(values).unwrap_or_default().into_iter().collect()
}

struct BridgeState {
    members: Vec<Value>,
    error: String,
}

fn read_bridge_members(host: &Host, bridge_name: &str, bridge_ifindex: &Value, configured: &BTreeSet<String>, managed: &BTreeSet<String>, fallback: &[Value]) -> BridgeState {
    let bridge_name = safe_iface_name(&json!(bridge_name));
    let bridge_ifindex = js::int_value(bridge_ifindex, 0, 2147483647, 0);
    let mut members = Vec::new();
    match host.call("net.link.list", json!([])) {
        Ok(links) => {
            for info in js::array(&links) {
                let name = safe_iface_name(g(&info, "name"));
                if name.is_empty() {
                    continue;
                }
                let master_name = safe_iface_name(g(&info, "master_name"));
                let master_ifindex = js::int_value(g(&info, "master_ifindex"), 0, 2147483647, 0);
                if master_name != bridge_name && (bridge_ifindex == 0 || master_ifindex != bridge_ifindex) {
                    continue;
                }
                members.push(bridge_member_view(&info, &name, &bridge_name, bridge_ifindex, configured, managed));
            }
            sort_bridge_members(&mut members);
            BridgeState { members, error: String::new() }
        }
        Err(err) => {
            for info in fallback {
                let name = safe_iface_name(js::first(&[g(info, "name"), g(info, "interface"), info]));
                if name.is_empty() {
                    continue;
                }
                members.push(bridge_member_view(info, &name, &bridge_name, bridge_ifindex, configured, managed));
            }
            sort_bridge_members(&mut members);
            BridgeState { members, error: err.to_string() }
        }
    }
}

fn bridge_member_view(info: &Value, name: &str, bridge_name: &str, bridge_ifindex: i64, configured: &BTreeSet<String>, managed: &BTreeSet<String>) -> Value {
    let master_name = safe_iface_name(g(info, "master_name"));
    json!({
        "name": name,
        "ifindex": js::int_value(g(info, "ifindex"), 0, 2147483647, 0),
        "kind": first_text(&[g(info, "kind")]),
        "mac": first_text(&[g(info, "mac")]),
        "up": js::is_true(g(info, "up")),
        "oper_state": first_text(&[g(info, "oper_state")]),
        "master_name": if master_name.is_empty() { bridge_name.to_string() } else { master_name },
        "master_ifindex": js::int_value(g(info, "master_ifindex"), 0, 2147483647, bridge_ifindex),
        "configured": configured.contains(name),
        "managed": managed.contains(name),
    })
}

fn sort_bridge_members(members: &mut [Value]) {
    members.sort_by(|a, b| {
        let ai = js::int_value(g(a, "ifindex"), 0, 2147483647, 0);
        let bi = js::int_value(g(b, "ifindex"), 0, 2147483647, 0);
        match (ai, bi) {
            (0, 0) => js::text(g(a, "name")).cmp(&js::text(g(b, "name"))),
            (0, _) => std::cmp::Ordering::Greater,
            (_, 0) => std::cmp::Ordering::Less,
            _ if ai != bi => ai.cmp(&bi),
            _ => js::text(g(a, "name")).cmp(&js::text(g(b, "name"))),
        }
    });
}

/// `claim` stores the state before GRO is turned off for a port the previous
/// status does not know about.
fn reconcile_member_gro(host: &Host, previous: &Value, profile: &Value, members: &mut [Value], wan_egress: &Value, claim: impl FnOnce(&Value) -> Result<()>) -> Result<Value> {
    let bridge_mtu = js::int_value(&profile["mtu"], 576, 65535, 1500);
    let wan_mtu = js::int_value(g(wan_egress, "mtu"), 0, 65535, 0);
    let required = js::is_true(&profile["auto_egress_nat"])
        && js::text(&profile["protocol"]).contains("tcp")
        && truthy(g(wan_egress, "interface"))
        && wan_mtu > 0
        && bridge_mtu > wan_mtu
        && !js::is_true(g(wan_egress, "segmentation_ready"));
    let previous_entries = js::array(g(g(previous, "member_gro"), "members"));
    let mut previous_by_name: BTreeMap<String, Value> = BTreeMap::new();
    for entry in &previous_entries {
        let name = safe_iface_name(g(entry, "name"));
        if !name.is_empty() {
            previous_by_name.insert(name, entry.clone());
        }
    }
    let current_names: BTreeSet<String> = members.iter().map(|member| safe_iface_name(g(member, "name"))).filter(|name| !name.is_empty()).collect();
    let mut active = Vec::new();
    let mut pending_restore = Vec::new();
    let mut errors = Vec::new();
    for stale in &previous_entries {
        let name = safe_iface_name(g(stale, "name"));
        if name.is_empty() || (required && current_names.contains(&name)) {
            continue;
        }
        if !restore_member_gro(host, stale, &mut errors) {
            pending_restore.push(stale.clone());
        }
    }
    let state = |applied: bool, members: Vec<Value>, errors: &[String]| {
        let note = if required {
            "Compatibility fallback disables GRO because the lower-MTU WAN does not publish a segmentation boundary."
        } else if js::is_true(g(wan_egress, "segmentation_ready")) {
            "The WAN pipeline provides a kernel segmentation boundary; LAN GRO remains enabled."
        } else {
            "No lower-MTU WAN GRO adaptation is required."
        };
        json!({
            "required": required, "applied": applied, "bridge_mtu": bridge_mtu, "wan_mtu": wan_mtu,
            "members": members, "errors": errors, "note": note,
        })
    };
    if required {
        let mut turn_off = Vec::new();
        for (index, member) in members.iter_mut().enumerate() {
            let name = safe_iface_name(g(member, "name"));
            if name.is_empty() {
                continue;
            }
            let old = previous_by_name.get(&name).cloned().unwrap_or(json!({}));
            let mut entry = json!({
                "name": name,
                // Unknown until it could be read.
                "original_gro": old["original_gro"],
                "restore_gro": js::is_true(&old["restore_gro"]),
                "applied": false,
            });
            let gro = host.call("net.link.getOffloads", json!([name])).and_then(|features| match g(&features, "gro") {
                Value::Bool(gro) => Ok(*gro),
                _ => bail!("GRO state is unavailable"),
            });
            match gro {
                Ok(gro) => {
                    // Seen off at first it may have been another LAN's doing,
                    // which has turned it on again since.
                    if gro || !old["original_gro"].is_boolean() {
                        entry["original_gro"] = json!(gro);
                    }
                    if gro {
                        turn_off.push((index, active.len(), name));
                    } else {
                        entry["applied"] = json!(true);
                        member["gro"] = json!(false);
                    }
                }
                Err(err) => errors.push(format!("GRO {name}: {err}")),
            }
            active.push(entry);
        }
        if !turn_off.is_empty() {
            let mut claimed = active.clone();
            for (_, entry, _) in &turn_off {
                claimed[*entry]["restore_gro"] = json!(js::is_true(&claimed[*entry]["original_gro"]));
            }
            claim(&state(false, pending_restore.iter().cloned().chain(claimed).collect(), &errors))?;
        }
        for (member, entry, name) in turn_off {
            if let Err(err) = host.call("net.link.setOffloads", json!([name, {"gro": false}])) {
                errors.push(format!("GRO {name}: {err}"));
                continue;
            }
            active[entry]["restore_gro"] = json!(js::is_true(&active[entry]["original_gro"]));
            active[entry]["applied"] = json!(true);
            members[member]["gro"] = json!(false);
        }
    }
    let applied = required && errors.is_empty() && active.len() == members.len();
    pending_restore.extend(active);
    Ok(state(applied, pending_restore, &errors))
}

fn restore_member_gro(host: &Host, entry: &Value, errors: &mut Vec<String>) -> bool {
    if !js::is_true(g(entry, "restore_gro")) {
        return true;
    }
    let name = safe_iface_name(g(entry, "name"));
    if name.is_empty() {
        return true;
    }
    let result: Result<()> = (|| {
        let features = host.call("net.link.getOffloads", json!([name]))?;
        if js::is_false(g(&features, "gro")) {
            host.call("net.link.setOffloads", json!([name, {"gro": true}]))?;
        }
        Ok(())
    })();
    match result {
        Ok(()) => true,
        Err(_) if !link_exists(host, &name) => true,
        Err(err) => {
            errors.push(format!("restore GRO {name}: {err}"));
            false
        }
    }
}

struct GroRestore {
    errors: Vec<String>,
    members: Vec<Value>,
}

fn restore_previous_member_gro(host: &Host, previous: &Value) -> GroRestore {
    let mut errors = Vec::new();
    let mut members = Vec::new();
    for entry in js::array(g(g(previous, "member_gro"), "members")) {
        if !restore_member_gro(host, &entry, &mut errors) {
            members.push(entry);
        }
    }
    GroRestore { errors, members }
}

fn disabled_member_gro_state(bridge_mtu: &Value, restore: &GroRestore) -> Value {
    json!({
        "required": false, "applied": false, "bridge_mtu": js::int_value(bridge_mtu, 0, 65535, 0), "wan_mtu": 0,
        "members": restore.members, "errors": restore.errors,
        "note": "LAN GRO adaptation is disabled and plugin-owned changes were restored.",
    })
}

pub(crate) fn normalize_profile(key: &str, raw: &Value) -> Result<Value> {
    let bridge = iface_name(&js::text(js::first(&[g(raw, "bridge"), g(raw, "bridge_interface"), &json!("br-lan")])), "bridge")?;
    let ports = iface_list(js::first(&[g(raw, "ports"), g(raw, "member_ports"), g(raw, "interfaces"), &json!([])]))?;
    if ports.len() > 32 {
        bail!("at most 32 LAN member ports are allowed");
    }
    if ports.contains(&bridge) {
        bail!("LAN port must be different from bridge");
    }
    let wan_egress_interface = optional_iface_name(js::first(&[g(raw, "wan_egress_interface"), g(raw, "out_interface"), g(raw, "wan_interface"), &json!("")]))?;
    if !wan_egress_interface.is_empty() && (wan_egress_interface == bridge || ports.contains(&wan_egress_interface)) {
        bail!("wan_egress_interface must be different from bridge and member ports");
    }
    let wan_egress_source_ip = first_text(&[g(raw, "wan_egress_source_ip"), g(raw, "out_source_ip"), g(raw, "source_ip")]);
    if !wan_egress_source_ip.is_empty() && wan_egress_source_ip.parse::<std::net::Ipv4Addr>().is_err() {
        bail!("wan_egress_source_ip must be a valid IPv4 address");
    }
    let nat_type = js::lower(js::or(g(raw, "nat_type"), &json!("symmetric")));
    if !matches!(nat_type.as_str(), "symmetric" | "full_cone") {
        bail!("nat_type must be symmetric or full_cone");
    }
    let default_cidr = json!("192.168.100.1/24");
    let addresses_raw = js::first(&[g(raw, "addresses"), g(raw, "bridge_addresses"), g(raw, "ipv4_cidr"), &default_cidr]);
    let addresses = parse_validated_cidrs(addresses_raw)?;
    let dns_mode = normalize_dns_mode(js::first(&[g(raw, "dns_mode"), g(raw, "dns"), &json!("auto")]))?;
    // Only a profile that uses it or has stored it carries the field, so the
    // records of profiles in the other modes stay as they were.
    let dns_local_backup = (dns_mode == "local" || !g(raw, "dns_local_backup").is_null()).then(|| js::bool_value(g(raw, "dns_local_backup"), false));
    let manual_dns_servers = validated_dns_servers(js::first(&[g(raw, "dns_servers"), g(raw, "manual_dns_servers"), &json!([])]))?;
    if dns_mode == "manual" && manual_dns_servers.is_empty() {
        bail!("manual DNS mode requires at least one DNS server");
    }
    let first_v4 = first_ipv4_cidr(&addresses);
    let raw_subnet_id = if !g(raw, "ipv6_subnet_id").is_null() { g(raw, "ipv6_subnet_id") } else { g(raw, "pd_subnet_id") };
    let mut profile = json!({
        "profile_key": key,
        "bridge": bridge,
        "ports": ports,
        "mtu": js::int_value(js::or(g(raw, "mtu"), g(raw, "bridge_mtu")), 576, 65535, 1500),
        "addresses": addresses,
        "dhcpv4_enabled": js::bool_value(g(raw, "dhcpv4_enabled"), false),
        "dhcpv4_cidr": first_text(&[g(raw, "dhcpv4_cidr"), &json!(first_v4)]),
        "dhcpv4_gateway": first_text(&[g(raw, "dhcpv4_gateway")]),
        "dhcpv4_pool_start": first_text(&[g(raw, "dhcpv4_pool_start")]),
        "dhcpv4_pool_end": first_text(&[g(raw, "dhcpv4_pool_end")]),
        "dns_mode": dns_mode,
        "dns_servers": manual_dns_servers,
        "wan_ref": js::token(js::or(g(raw, "wan_ref"), g(raw, "wan"))),
        "wan_plugin": js::token(js::or(g(raw, "wan_plugin"), &json!("wan_core"))),
        "wan_egress_interface": wan_egress_interface,
        "wan_egress_source_ip": wan_egress_source_ip,
        "auto_egress_nat": js::bool_value(g(raw, "auto_egress_nat"), true),
        "auto_ipv6_pd": js::bool_value(g(raw, "auto_ipv6_pd"), true),
        "ipv6_subnet_id": js::int_value(raw_subnet_id, 0, 65535, 0),
        "nat_type": nat_type,
        "protocol": normalize_protocol(js::or(g(raw, "protocol"), &json!("tcp+udp+icmp")))?,
        "redirect_mode": normalize_redirect_mode(js::first(&[g(raw, "redirect_mode"), g(raw, "egress_nat_redirect_mode"), &json!("")])),
        "preserve_bridge": js::bool_value(g(raw, "preserve_bridge"), is_protected_bridge_name(&bridge)),
    });
    if let Some(backup) = dns_local_backup {
        profile["dns_local_backup"] = json!(backup);
    }
    Ok(profile)
}

fn parse_validated_cidrs(value: &Value) -> Result<Vec<String>> {
    let raw_list = match value {
        Value::String(text) => text.split(',').map(|s| json!(s.trim())).collect::<Vec<_>>(),
        other => js::array(other),
    };
    let cidrs = cidr_list(&Value::Array(raw_list));
    for item in &cidrs {
        let Some((ip_str, prefix_str)) = item.split_once('/') else {
            bail!("invalid CIDR address: {item}");
        };
        let ip: std::net::IpAddr = ip_str.parse().map_err(|_| veer_plugin::Error::msg(format!("invalid CIDR address: {item}")))?;
        let prefix: u8 = prefix_str.parse().map_err(|_| veer_plugin::Error::msg(format!("invalid CIDR prefix: {item}")))?;
        let max_prefix = if ip.is_ipv4() { 32 } else { 128 };
        if prefix == 0 || prefix > max_prefix {
            bail!("invalid CIDR prefix length: {item}");
        }
    }
    Ok(cidrs)
}

fn validated_dns_servers(value: &Value) -> Result<Vec<String>> {
    let items = dns_server_list(value);
    for item in &items {
        let ip: std::net::IpAddr = item.parse().map_err(|_| veer_plugin::Error::msg(format!("invalid DNS server IP: {item}")))?;
        if ip.is_unspecified() || ip.is_multicast() {
            bail!("DNS server IP cannot be unspecified or multicast: {item}");
        }
    }
    Ok(items)
}

fn resolve_wan_egress(host: &Host, profile: &Value) -> Value {
    let explicit = truthy(&profile["wan_egress_interface"]);
    let mut result = json!({
        "plugin": profile["wan_plugin"],
        "ref": profile["wan_ref"],
        "interface": profile["wan_egress_interface"],
        "source_ip": profile["wan_egress_source_ip"],
        "mtu": interface_mtu(host, &profile["wan_egress_interface"]),
        "segmentation_ready": false,
        "redirect_mode": "",
        "pd_prefix": "",
        "pd_prefixes": [],
        "source": if explicit { "profile" } else { "wan_core" },
        "resolved": explicit,
        "available": explicit,
    });
    let wan_plugin = js::text(&profile["wan_plugin"]);
    let attempt: Result<Option<Value>> = (|| {
        let provider = host.call("plugins.services.resolve", json!([{"service": "wan.adapter", "version": "^1.0.0", "provider": wan_plugin}]))?;
        let exposes_status = js::array(g(g(&provider, "service"), "resources")).iter().any(|resource| resource.as_str() == Some("status"));
        if !exposes_status {
            bail!("WAN adapter service does not expose status");
        }
        host.call("plugins.resources.get", json!([wan_plugin, "status", profile["wan_ref"]])).map(Some)
    })();
    match attempt {
        Err(err) => {
            if !explicit {
                result["source"] = json!("error");
                result["last_error"] = json!(err.to_string());
            }
            result
        }
        Ok(record) => {
            let record = record.unwrap_or(Value::Null);
            let data = g(&record, "data");
            if truthy(data) {
                let veer_core = g(data, "veer_core");
                result["segmentation_ready"] = json!(js::is_true(g(data, "segmentation_ready")) || js::is_true(g(veer_core, "segmentation_ready")));
                result["handoff_mode"] = json!(first_text(&[g(data, "handoff_mode"), g(veer_core, "mode")]));
                result["redirect_mode"] = json!(normalize_redirect_mode(js::first(&[g(data, "egress_nat_redirect_mode"), g(veer_core, "egress_nat_redirect_mode"), &json!("")])));
                let current_mtu = js::int_value(&result["mtu"], 0, 65535, 0);
                result["mtu"] = json!(js::int_value(js::or(g(data, "mtu"), g(veer_core, "mtu")), 0, 65535, current_mtu));
                if !truthy(&result["interface"]) {
                    result["phase"] = json!(first_text(&[g(data, "phase")]));
                    let empty = json!("");
                    let candidate = js::first(&[
                        g(data, "egress_nat_parent_interface"),
                        g(veer_core, "egress_nat_interface"),
                        g(data, "veer_parent_interface"),
                        g(veer_core, "parent_interface"),
                        g(data, "host_interface"),
                        &empty,
                    ]);
                    result["interface"] = json!(optional_iface_name(candidate).unwrap_or_default());
                    result["source"] = json!("wan_core");
                }
                if !truthy(&result["mtu"]) {
                    result["mtu"] = json!(interface_mtu(host, &result["interface"]));
                }
                result["resolved"] = json!(truthy(&result["interface"]));
                if js::is_false(g(&record, "enabled")) {
                    result["available"] = json!(explicit);
                    if !explicit {
                        result["last_error"] = json!("WAN handoff is prepared but the WAN status is disabled");
                    }
                    return result;
                }
                result["available"] = json!(true);
                let pd_prefixes = js::array(g(data, "pd_prefixes"));
                result["pd_prefix"] = json!(first_text(&[g(data, "pd_prefix"), &json!(first_prefix_value(&pd_prefixes))]));
                result["pd_prefixes"] = Value::Array(pd_prefixes);
                result["dns_servers"] = json!(dns_server_list(js::first(&[g(data, "dns_servers"), g(veer_core, "dns_servers"), &json!([])])));
                if !truthy(&result["source_ip"]) {
                    let first_host = js::array(g(data, "host_addresses")).first().cloned().unwrap_or(json!(""));
                    result["source_ip"] = json!(ip_address(js::first(&[g(data, "ipv4"), &first_host, &json!("")])));
                }
                if !truthy(&result["resolved"]) {
                    result["last_error"] = json!("WAN status does not publish an egress interface");
                }
                return result;
            }
            if explicit {
                return result;
            }
            result["last_error"] = json!("WAN status record is unavailable or disabled");
            result
        }
    }
}

fn interface_mtu(host: &Host, name: &Value) -> i64 {
    let name = safe_iface_name(name);
    if name.is_empty() {
        return 0;
    }
    match host.call("net.link.get", json!([name])) {
        Ok(link) => js::int_value(g(&link, "mtu"), 0, 65535, 0),
        Err(_) => 0,
    }
}

fn resolve_dns_state(profile: &Value, wan_egress: &Value, local: Option<&dns_local::Decision>) -> Value {
    let source = js::text(&profile["dns_mode"]);
    if let (Some(local), "local") = (local, source.as_str()) {
        return dns_local::dns_state(local, wan_egress);
    }
    let servers = match source.as_str() {
        "manual" => dns_server_list(&profile["dns_servers"]),
        "auto" => dns_server_list(js::or(g(wan_egress, "dns_servers"), &json!([]))),
        _ => Vec::new(),
    };
    let source_label = if source == "auto" { wan_dns_source(wan_egress) } else { source.clone() };
    json!({
        "mode": source,
        "source": source_label,
        "servers": servers,
        "ipv4_servers": dns_servers_by_family(&servers, 4),
        "ipv6_servers": dns_servers_by_family(&servers, 6),
        "resolved": source == "disabled" || !servers.is_empty(),
        "note": if source == "auto" && servers.is_empty() { WAN_DNS_MISSING } else { "" },
    })
}

const WAN_DNS_MISSING: &str = "WAN Core has not published usable DNS servers yet.";

/// Where `auto` says the servers come from.
fn wan_dns_source(wan_egress: &Value) -> String {
    js::text(js::or(g(wan_egress, "source"), &json!("wan_core")))
}

fn build_dhcpv4_plan(key: &str, profile: &Value, dns_state: &Value) -> Value {
    let mut plan = json!({
        "lan_id": key, "source": "lan_core", "owner_plugin": "lan_core", "owner_key": key, "bridge": profile["bridge"],
        "ipv4_cidr": profile["dhcpv4_cidr"], "gateway": profile["dhcpv4_gateway"], "pool_start": profile["dhcpv4_pool_start"],
        "pool_end": profile["dhcpv4_pool_end"], "dns_mode": dns_state["mode"], "dns_servers": dns_state["ipv4_servers"],
        "enabled": false, "note": "",
    });
    if !js::is_true(&profile["dhcpv4_enabled"]) {
        plan["note"] = json!("DHCPv4 is disabled for this LAN profile.");
        return plan;
    }
    if !truthy(&plan["ipv4_cidr"]) {
        plan["note"] = json!("DHCPv4 requires an IPv4 gateway CIDR on the LAN bridge.");
        return plan;
    }
    plan["enabled"] = json!(true);
    plan["note"] = if truthy(&dns_state["note"]) {
        dns_state["note"].clone()
    } else {
        json!("Serve DHCPv4 on the existing LAN bridge and distribute the effective IPv4 DNS servers.")
    };
    plan
}

fn build_egress_nat_plan(key: &str, profile: &Value, wan_egress: &Value) -> Value {
    let available = !js::is_false(g(wan_egress, "available"));
    let interface = truthy(g(wan_egress, "interface"));
    let mut note = if interface && available {
        "Apply generated outbound NAT to core: parent_interface=LAN bridge, out_interface=WAN egress.".to_string()
    } else if interface {
        "WAN handoff exists but is not available; keep generated outbound NAT disabled until wan_core publishes an active status.".to_string()
    } else {
        "WAN egress interface is not set yet; keep generated outbound NAT disabled until wan_core publishes one.".to_string()
    };
    if truthy(g(wan_egress, "last_error")) {
        note = format!("{note} {}", js::string(g(wan_egress, "last_error")));
    }
    let redirect_mode = if truthy(&profile["redirect_mode"]) {
        profile["redirect_mode"].clone()
    } else {
        json!(normalize_redirect_mode(js::or(g(wan_egress, "redirect_mode"), &json!(""))))
    };
    json!({
        "lan_id": key, "source": "lan_core", "owner_plugin": "lan_core", "owner_key": key,
        "parent_interface": profile["bridge"], "child_interface": "",
        "out_interface": g(wan_egress, "interface"), "out_source_ip": g(wan_egress, "source_ip"),
        "protocol": profile["protocol"], "nat_type": profile["nat_type"], "redirect_mode": redirect_mode,
        "enabled": js::is_true(&profile["auto_egress_nat"]) && available && interface,
        "note": note,
    })
}

/// The plan without its DNS fields, which the caller fills in.
fn build_ipv6_assignment_plan(host: &Host, key: &str, profile: &Value, wan_egress: &Value) -> Value {
    let mut plan = json!({
        "lan_id": key, "source": "lan_core", "owner_plugin": "lan_core", "owner_key": key,
        "parent_interface": g(wan_egress, "interface"), "target_interface": profile["bridge"],
        "parent_prefix": g(wan_egress, "pd_prefix"), "assigned_prefix": "", "subnet_index": profile["ipv6_subnet_id"],
        "upstream_routed": true, "configure_gateway": true, "reject_unassigned": true,
        "dns_mode": "", "dns_servers": [], "enabled": false, "note": "",
    });
    if !js::is_true(&profile["auto_ipv6_pd"]) {
        plan["note"] = json!("Automatic IPv6 PD assignment is disabled for this LAN profile.");
        return plan;
    }
    if !truthy(&plan["parent_interface"]) || !truthy(&plan["parent_prefix"]) {
        let mut note = "WAN Core has not published both an egress interface and delegated IPv6 prefix yet.".to_string();
        if truthy(g(wan_egress, "last_error")) {
            note = format!("{note} {}", js::string(g(wan_egress, "last_error")));
        }
        plan["note"] = json!(note);
        return plan;
    }
    // The LAN's router advertisements must not outlive the delegation.
    let parent = js::text(&plan["parent_prefix"]);
    if let Some(delegation) = js::array(g(wan_egress, "pd_prefixes")).iter().find(|item| js::text(g(item, "prefix")) == parent) {
        for field in ["preferred_until_ms", "valid_until_ms"] {
            let ms = js::number(g(delegation, field));
            if ms.is_finite() && ms > 0.0 {
                plan[format!("parent_{field}")] = json!(ms.floor() as i64);
            }
        }
    }
    match host.call("net.prefix.subnet", json!([{"prefix": plan["parent_prefix"], "new_length": 64, "index": plan["subnet_index"]}])) {
        Ok(assigned) => {
            plan["assigned_prefix"] = assigned;
            plan["enabled"] = json!(true);
            plan["note"] = json!("Route and advertise the selected /64 on the LAN bridge; the upstream already routes the delegated parent prefix.");
        }
        Err(err) => {
            plan["last_error"] = json!(err.to_string());
            plan["note"] = json!("Delegated prefix cannot provide the selected /64.");
        }
    }
    plan
}

fn disabled_dhcpv4_plan(key: &str, bridge: &str, note: &str) -> Value {
    let key = js::token(&json!(key));
    json!({
        "lan_id": key, "source": "lan_core", "owner_plugin": "lan_core", "owner_key": key, "bridge": safe_iface_name(&json!(bridge)),
        "ipv4_cidr": "", "gateway": "", "pool_start": "", "pool_end": "", "dns_mode": "disabled", "dns_servers": [],
        "enabled": false, "note": if note.trim().is_empty() { "disabled" } else { note.trim() },
    })
}

fn disabled_ipv6_assignment_plan(key: &str, bridge: &str, note: &str) -> Value {
    let key = js::token(&json!(key));
    json!({
        "lan_id": key, "source": "lan_core", "owner_plugin": "lan_core", "owner_key": key, "parent_interface": "",
        "target_interface": safe_iface_name(&json!(bridge)), "parent_prefix": "", "assigned_prefix": "",
        "upstream_routed": true, "configure_gateway": true, "reject_unassigned": true,
        "enabled": false, "note": if note.trim().is_empty() { "disabled" } else { note.trim() },
    })
}

fn normalize_redirect_mode(value: &Value) -> &'static str {
    match js::lower(value).as_str() {
        "prepared_l2" | "raw_l2" | "vtap" => "prepared_l2",
        _ => "",
    }
}

/// Writes a record unless it is unchanged; plans are written with apply so
/// the host compiles them right away.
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

fn normalize_dns_mode(value: &Value) -> Result<String> {
    let value = js::lower(js::or(value, &json!("auto")));
    match value.as_str() {
        "auto" | "manual" | "disabled" | "local" => Ok(value),
        _ => bail!("dns_mode must be auto, manual, local or disabled"),
    }
}

fn dns_server_list(value: &Value) -> Vec<String> {
    let raw: Vec<String> = match value {
        Value::Array(items) => items.iter().map(js::text).collect(),
        other => js::text(other).split(|ch: char| ch.is_whitespace() || ch == ',' || ch == ';').map(str::to_string).collect(),
    };
    let mut out: Vec<String> = Vec::new();
    for item in raw {
        let item = item.trim().to_string();
        if item.is_empty() || out.contains(&item) {
            continue;
        }
        out.push(item);
        if out.len() >= 8 {
            break;
        }
    }
    out
}

fn dns_servers_by_family(values: &[String], family: u8) -> Vec<String> {
    values.iter().filter(|value| value.contains(':') == (family == 6)).cloned().collect()
}

fn first_ipv4_cidr(values: &[String]) -> String {
    values.iter().find(|value| !value.contains(':')).cloned().unwrap_or_default()
}

fn first_prefix_value(values: &[Value]) -> String {
    match values.first() {
        None => String::new(),
        Some(first) if first.is_object() => first_text(&[g(first, "prefix"), g(first, "cidr")]),
        Some(first) => first_text(&[first]),
    }
}

fn ip_address(value: &Value) -> String {
    let text = js::text(value);
    match text.find('/') {
        Some(slash) => text[..slash].to_string(),
        None => text,
    }
}

fn optional_iface_name(value: &Value) -> Result<String> {
    let text = js::text(value);
    if text.is_empty() {
        return Ok(String::new());
    }
    iface_name(&text, "interface")
}

fn link_exists(host: &Host, name: &str) -> bool {
    let name = safe_iface_name(&json!(name));
    if name.is_empty() {
        return false;
    }
    host.call("net.link.get", json!([name])).map(|info| truthy(g(&info, "name"))).unwrap_or(false)
}

fn safe_iface_name(value: &Value) -> String {
    optional_iface_name(value).unwrap_or_default()
}

fn iface_name(value: &str, label: &str) -> Result<String> {
    let checked = veer_plugin::netconf::iface_name(value, label)?;
    if checked == "." || checked == ".." || checked.contains(':') || checked.chars().any(char::is_control) {
        bail!("invalid {label} interface name: {checked}");
    }
    Ok(checked)
}

/// Interface names from an array or a comma list; every entry must be valid.
/// Blank entries, such as the one after a trailing comma, are skipped.
fn iface_list(value: &Value) -> Result<Vec<String>> {
    let raw: Vec<Value> = match value {
        Value::Array(items) => items.clone(),
        other => js::text(other).split(',').map(|item| json!(item)).collect(),
    };
    let mut out: Vec<String> = Vec::new();
    for item in raw {
        let text = js::text(&item);
        if text.trim().is_empty() {
            continue;
        }
        let name = iface_name(&text, "port")?;
        if !out.contains(&name) {
            out.push(name);
        }
    }
    Ok(out)
}

fn normalize_protocol(value: &Value) -> Result<String> {
    let value = js::lower(js::or(value, &json!("tcp+udp+icmp")));
    if value.is_empty() {
        return Ok("tcp+udp+icmp".to_string());
    }
    let mut seen = BTreeSet::new();
    for part in value.split(|ch: char| !ch.is_ascii_lowercase() && !ch.is_ascii_digit()) {
        if part.is_empty() {
            continue;
        }
        if part != "tcp" && part != "udp" && part != "icmp" {
            bail!("protocol must include one or more of tcp, udp, icmp");
        }
        seen.insert(part.to_string());
    }
    let out: Vec<&str> = ["tcp", "udp", "icmp"].into_iter().filter(|name| seen.contains(*name)).collect();
    if out.is_empty() {
        bail!("protocol must include one or more of tcp, udp, icmp");
    }
    Ok(out.join("+"))
}

fn is_protected_bridge_name(value: &str) -> bool {
    value.trim().to_lowercase().starts_with("vmbr")
}

#[cfg(test)]
mod tests;
