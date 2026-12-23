//! Router Wizard: one WAN/LAN router configuration. It owns no dataplane;
//! applying the configuration calls the WAN, PPPoE and LAN plugins through
//! their typed services, as a journaled operation that resumes after a
//! restart and rolls back on failure.

#![recursion_limit = "256"]

use veer_plugin::js::{self, get as g, truthy};
use veer_plugin::netconf::{iface_name, leaving_addresses, set_record_if_changed};
use veer_plugin::{bail, export_plugin, json, Error, Host, Message, Outcome, Plugin, Result, Value};

const CONFIG_RESOURCE: &str = "config";
const CONFIG_KEY: &str = "default";
const ROUTER_OPERATION_KEY: &str = "router_default";
const ROUTER_APPLY_OPERATION: &str = "router.apply";
const ROUTER_TEARDOWN_OPERATION: &str = "router.teardown";
const ROUTER_RECOVERY_TIMER: &str = "router_operation_recovery";
/// Configurations only the wizard writes; the API shows them without the
/// password.
const RUNS_RESOURCE: &str = "runs";
/// The one of the apply under way. The operations journal has it without the
/// password, which an apply that is resumed needs.
const RUN_PENDING: &str = "pending";
/// The one in force: what a failed apply goes back to. A teardown turns this
/// one and the next off, and deletes them once all of it is down.
const RUN_APPLIED: &str = "applied";
/// The one the PPPoE session was dialed with.
const RUN_DIALED: &str = "dialed";

/// The fields of the WAN and the LAN part, with the names they also go by at
/// the top level of a configuration.
const WAN_FIELDS: &[(&str, &[&str])] = &[
    ("mode", &["wan_mode"]),
    ("ref", &["wan_ref"]),
    ("egress_interface", &["wan_egress_interface", "out_interface"]),
    ("source_ip", &["wan_egress_source_ip", "out_source_ip"]),
    ("local_interface", &["wan_local_interface"]),
    ("mtu", &["wan_mtu", "mru"]),
];
const LAN_FIELDS: &[(&str, &[&str])] = &[
    ("id", &["lan_id"]),
    ("bridge", &["lan_bridge", "bridge"]),
    ("ports", &["lan_ports", "ports"]),
    ("addresses", &["lan_addresses", "addresses"]),
    ("mtu", &["lan_mtu", "mtu"]),
    ("preserve_bridge", &["preserve_bridge"]),
    ("dhcpv4_enabled", &["dhcpv4_enabled"]),
    ("dns_mode", &["dns_mode"]),
    ("dns_servers", &["dns_servers"]),
    ("auto_egress_nat", &["auto_egress_nat"]),
    ("protocol", &["egress_nat_protocol", "protocol"]),
    ("nat_type", &["egress_nat_type", "nat_type"]),
    ("redirect_mode", &["redirect_mode", "egress_nat_redirect_mode"]),
];
/// PPPoE's fields may also stand in the WAN part itself, and at the top level
/// with "pppoe_" in front.
const PPPOE_FIELDS: &[&str] = &[
    "interface",
    "mac_mode",
    "mac_address",
    "username",
    "password",
    "service",
    "auth",
    "negotiate_ipv6",
    "request_ipv6_address",
    "request_ipv6_router",
    "request_pd",
    "dhcpv6_timeout_ms",
    "dhcpv6_settle_ms",
    "ipv6_ra_timeout_ms",
    "install_tunnel",
    "auto_redial",
    "keepalive_interval_ms",
    "keepalive_failure_threshold",
    "keepalive_failure_grace_ms",
    "keepalive_confirm_timeout_ms",
];
/// Those of them that go without it as well.
const PPPOE_PLAIN_FIELDS: &[&str] = &["interface", "username", "password", "service", "auth"];

fn service_for(plugin_id: &str) -> Option<&'static str> {
    match plugin_id {
        "wan_core" => Some("wan.adapter"),
        "lan_core" => Some("lan.adapter"),
        "pppoe_client" => Some("pppoe.client"),
        "vtolocal" => Some("local.handoff"),
        _ => None,
    }
}

pub struct RouterWizard;

impl Plugin for RouterWizard {
    fn create(_host: &Host, _config: &Value) -> Result<Self> {
        Ok(RouterWizard)
    }

    fn handle(&mut self, host: &Host, msg: &Message) -> Result<Outcome> {
        let ctx = &msg.ctx;
        match msg.handler.as_str() {
            "onReconcile" => {
                resume_router_operations(host)?;
                match stored_config(host)? {
                    None => {
                        let status = refresh_status(host, &default_config()?, "not_configured", &[])?;
                        set_record_if_changed(host, "status", CONFIG_KEY, &status, false)?;
                    }
                    Some(cfg) => {
                        let status = current_status(host, &cfg, "stored")?;
                        set_record_if_changed(host, "status", CONFIG_KEY, &status, true)?;
                    }
                }
                Ok(Outcome::Done)
            }
            "onDeactivate" => {
                cancel_active_router_operation(host, "router wizard deactivated")?;
                if let Some(cfg) = config_to_tear_down(host) {
                    teardown_router_attempt(host, &cfg)?;
                }
                Ok(Outcome::Done)
            }
            "onTimer" => {
                if js::text(g(g(ctx, "timer"), "name")) == ROUTER_RECOVERY_TIMER {
                    resume_router_operations(host)?;
                }
                Ok(Outcome::Done)
            }
            "onAction" => {
                let action = js::text(g(g(ctx, "action"), "id"));
                let read_only = msg.request_read_only();
                if read_only && matches!(action.as_str(), "apply_router" | "teardown_router") {
                    bail!("read-only mode: {action} is disabled");
                }
                let payload = js::or(g(ctx, "payload"), &json!({})).clone();
                match action.as_str() {
                    "apply_router" => Ok(Outcome::Value(apply_router(host, &payload)?)),
                    "teardown_router" => Ok(Outcome::Value(teardown_router(host, &payload)?)),
                    "check_router" => Ok(Outcome::Value(check_router(host, &payload)?)),
                    "refresh_status" => {
                        let cfg = load_config_from_payload(host, &payload)?;
                        let status = current_status(host, &cfg, "refreshed")?;
                        if !read_only {
                            set_record_if_changed(host, "status", CONFIG_KEY, &status, true)?;
                        }
                        Ok(Outcome::Value(status))
                    }
                    other => bail!("unsupported action {other}"),
                }
            }
            _ => Ok(Outcome::Unhandled),
        }
    }
}

export_plugin!(RouterWizard, "router_wizard");

fn operations(host: &Host, method: &str, args: Value) -> Result<Value> {
    host.call(&format!("operations.{method}"), args)
}

fn apply_router(host: &Host, payload: &Value) -> Result<Value> {
    let cfg = load_config_from_payload(host, payload)?;
    check_config(host, &cfg)?;
    let operation = operations(
        host,
        "begin",
        json!([{"key": ROUTER_OPERATION_KEY, "kind": ROUTER_APPLY_OPERATION, "input": {"config": strip_config_password(&cfg)},
            "state": {"phase": "pending"}, "restart": true}]),
    )?;
    set_record_if_changed(host, RUNS_RESOURCE, RUN_PENDING, &cfg, true)?;
    arm_router_operation_recovery(host)?;
    run_router_operation(host, &operation)
}

/// What applying a configuration comes to, for the page to ask before it does:
/// refused like the apply itself, or whether PPPoE dials again or hangs up and
/// which addresses the LAN loses.
fn check_router(host: &Host, payload: &Value) -> Result<Value> {
    let cfg = load_config_from_payload(host, payload)?;
    check_config(host, &cfg)?;
    let pppoe = js::text(&cfg["wan"]["mode"]) == "pppoe";
    let lan = read_plugin_record(host, "lan_core", "status", &js::text(&cfg["lan"]["id"]));
    let lan = g(&lan, "data");
    let held = if js::text(g(lan, "phase")) == "deleted" { &Value::Null } else { g(lan, "bridge_addresses") };
    let phase = js::text(g(&previous_status(host), "phase"));
    Ok(json!({
        "redial": pppoe && pppoe_session(host, &js::text(&cfg["wan"]["ref"])).is_some_and(|session| !dialed_with(host, &cfg, &session)),
        "hangup": abandoned_wan(host, &cfg).is_some_and(|old| held_session(host, &js::text(&old["wan"]["ref"])).is_some()),
        "leaving_addresses": leaving_addresses(held, &cfg["lan"]["addresses"]),
        "in_force": matches!(phase.as_str(), "applied" | "partial") && run_config(host, RUN_APPLIED).as_ref() == Some(&cfg),
    }))
}

/// What an apply needs, asked before it touches anything: found on the way,
/// a mistake takes the running router down and sets it up again. An existing
/// WAN in force is not asked about again: its interface and DNS servers may be
/// there only while its link is up, and that must not stop a change of the LAN.
fn check_config(host: &Host, cfg: &Value) -> Result<()> {
    let (wan, lan) = (&cfg["wan"], &cfg["lan"]);
    let applied = config_in_force(host).unwrap_or_default();
    // LAN Core would go on with the LAN of the other id, and no teardown here
    // would be for it.
    if config_to_tear_down(host).is_some_and(|old| old["lan"]["id"] != lan["id"]) {
        bail!("the LAN id cannot change while the router is set up: tear it down first");
    }
    let same_wan = js::text(&wan["mode"]) == "existing" && ["mode", "ref", "egress_interface"].iter().all(|field| applied["wan"][field] == wan[field]);
    let pppoe = js::text(&wan["mode"]) == "pppoe";
    if pppoe {
        pppoe_payload(cfg)?;
    }
    lan_payload(cfg)?;
    let interface = js::text(if pppoe { &wan["pppoe"]["interface"] } else { &wan["egress_interface"] });
    let links = js::array(&host.call("net.link.list", json!([]))?);
    if !same_wan && !links.iter().any(|link| js::text(g(link, "name")) == interface) {
        bail!("network interface {interface} does not exist on this host");
    }
    let dns_mode = js::text(&lan["dns_mode"]);
    if dns_mode == "manual" && js::array(&lan["dns_servers"]).is_empty() {
        bail!("manual DNS needs at least one DNS server");
    }
    let inherits = |lan: &Value| js::is_true(g(lan, "dhcpv4_enabled")) && js::text(g(lan, "dns_mode")) == "auto";
    // What a PPPoE session on its way out was given is of no use.
    let published = || abandoned_wan(host, cfg).is_none_or(|old| old["wan"]["ref"] != wan["ref"]) && wan_publishes_dns(host, &js::text(&wan["ref"]));
    if inherits(lan) && !pppoe && !(same_wan && inherits(&applied["lan"])) && !published() {
        bail!("the existing WAN has no DNS servers to inherit: choose manual DNS and enter the servers, or do not hand out DNS");
    }
    Ok(())
}

/// WAN Core knows DNS servers of a session it manages; of a system interface
/// it does not.
fn wan_publishes_dns(host: &Host, wan_ref: &str) -> bool {
    let record = read_plugin_record(host, "wan_core", "status", wan_ref);
    let data = g(&record, "data");
    !js::is_false(g(&record, "enabled")) && [g(data, "dns_servers"), g(g(data, "veer_core"), "dns_servers")].iter().any(|servers| !js::array(servers).is_empty())
}

/// Without a payload the teardown is for what is in force: the stored
/// configuration may have been changed since.
fn teardown_router(host: &Host, payload: &Value) -> Result<Value> {
    let in_force = if payload.as_object().is_none_or(|fields| fields.is_empty()) { config_to_tear_down(host) } else { None };
    let cfg = match in_force {
        Some(cfg) => cfg,
        None => load_config_from_payload(host, payload)?,
    };
    let journal_cfg = strip_config_password(&cfg);
    let operation = operations(
        host,
        "begin",
        json!([{"key": ROUTER_OPERATION_KEY, "kind": ROUTER_TEARDOWN_OPERATION, "input": {"config": journal_cfg},
            "state": {"phase": "pending"}, "restart": true}]),
    )?;
    arm_router_operation_recovery(host)?;
    run_router_operation(host, &operation)
}

struct Compensation {
    name: &'static str,
    plugin: &'static str,
    action: &'static str,
    /// The payload, or the error building it raised (the step's failure).
    payload: std::result::Result<Value, String>,
}

/// `pending` is the configuration with its password. Without it the apply was
/// cut off before it began, or was begun by an older version, and only the way
/// back is left.
fn apply_router_attempt(host: &Host, journaled: &Value, pending: Option<&Value>) -> Result<Value> {
    let cfg = pending.unwrap_or(journaled);
    let secret = js::text(&cfg["wan"]["pppoe"]["password"]);
    let mut steps = Vec::new();
    let mut compensations = Vec::new();
    let previous_config = config_in_force(host);
    let previous_dhcpv4 = previous_config.as_ref().map(|cfg| lan_dhcpv4(host, cfg)).unwrap_or_default();
    let attempt = match pending {
        Some(cfg) => apply_router_config(host, cfg, &Value::Null, &mut steps, &mut compensations),
        None => Err(Error::msg("the apply was interrupted before it began: apply again")),
    };
    match attempt {
        Ok(()) => {
            let status = refresh_status(host, cfg, "applied", &steps)?;
            set_record_if_changed(host, "status", CONFIG_KEY, &status, true)?;
            set_record_if_changed(host, CONFIG_RESOURCE, CONFIG_KEY, cfg, true)?;
            set_record_if_changed(host, RUNS_RESOURCE, RUN_APPLIED, cfg, true)?;
            Ok(status)
        }
        Err(apply_error) => {
            let rollback_steps = run_compensations(host, &compensations);
            let mut restore_steps = Vec::new();
            let mut restore_rollback_steps = Vec::new();
            if let Some(previous_config) = &previous_config {
                let mut restore_compensations = Vec::new();
                if let Err(restore_error) = apply_router_config(host, previous_config, &previous_dhcpv4, &mut restore_steps, &mut restore_compensations) {
                    restore_rollback_steps = run_compensations(host, &restore_compensations);
                    restore_steps.push(failed_step("restore.previous", &restore_error));
                }
            }
            let rollback_failed = has_failed_step(&rollback_steps) || has_failed_step(&restore_steps) || has_failed_step(&restore_rollback_steps);
            let redacted_err = redact_secret(&apply_error.to_string(), &secret);
            let redacted_steps = redact_steps(&steps, &secret);
            let redacted_rollback = redact_steps(&rollback_steps, &secret);
            let redacted_restore = redact_steps(&restore_steps, &secret);
            let redacted_restore_rollback = redact_steps(&restore_rollback_steps, &secret);
            let mut failure_status = refresh_status(host, cfg, if rollback_failed { "rollback_partial" } else { "rolled_back" }, &redacted_steps)?;
            failure_status["last_error"] = json!(redacted_err);
            failure_status["rollback_steps"] = json!(redacted_rollback);
            failure_status["restore_steps"] = json!(redacted_restore);
            failure_status["restore_rollback_steps"] = json!(redacted_restore_rollback);
            set_record_if_changed(host, "status", CONFIG_KEY, &failure_status, false)?;
            bail!(
                "{}",
                redact_secret(
                    &router_apply_failure_message(&apply_error, &[&rollback_steps, &restore_steps, &restore_rollback_steps]),
                    &secret
                )
            )
        }
    }
}

/// PPPoE Client answers a dial of a session that is up without looking at the
/// settings, so changed ones need a disconnect first; with the same ones the
/// session, and what WAN Core publishes about it, stay as they are. A session
/// of another WAN ends first: it would keep its default route and dial again.
/// On the way back it is the configuration in force that dials it.
/// `lan_dhcpv4` is what LAN Core gets besides the wizard's own settings.
fn apply_router_config(host: &Host, cfg: &Value, lan_dhcpv4: &Value, steps: &mut Vec<Value>, compensations: &mut Vec<Compensation>) -> Result<()> {
    if let Some(old) = abandoned_wan(host, cfg) {
        let wan_ref = js::text(&old["wan"]["ref"]);
        if let Some(session) = held_session(host, &wan_ref) {
            run_required_step(steps, "pppoe_client.disconnect", || call_action(host, "pppoe_client", "disconnect", &pppoe_hangup_payload(&old, &session)))?;
        }
        let handoff = read_plugin_record(host, "wan_core", "status", &wan_ref);
        let handoff = g(&handoff, "data");
        if js::text(g(handoff, "driver_plugin")) == "pppoe_client" && js::text(g(handoff, "phase")) != "deleted" {
            run_required_step(steps, "wan_core.teardown", || call_action(host, "wan_core", "teardown", &wan_core_payload(&old, "down")))?;
        }
        host.resources_delete(RUNS_RESOURCE, RUN_DIALED)?;
    }
    if js::text(&cfg["wan"]["mode"]) == "pppoe" {
        let online = pppoe_session(host, &js::text(&cfg["wan"]["ref"]));
        if online.as_ref().is_some_and(|session| dialed_with(host, cfg, session)) {
            run_required_step(steps, "pppoe_client.dial", || Ok(json!({"phase": "unchanged"})))?;
        } else {
            let pppoe = pppoe_payload(cfg);
            let hangup = || Compensation {
                name: "pppoe_client.disconnect",
                plugin: "pppoe_client",
                action: "disconnect",
                payload: Ok(pppoe_disconnect_payload(cfg)),
            };
            host.resources_delete(RUNS_RESOURCE, RUN_DIALED)?;
            compensations.push(Compensation { name: "wan_core.teardown", plugin: "wan_core", action: "teardown", payload: Ok(wan_core_payload(cfg, "down")) });
            if let Some(session) = &online {
                compensations.push(hangup());
                run_required_step(steps, "pppoe_client.disconnect", || call_action(host, "pppoe_client", "disconnect", &pppoe_hangup_payload(cfg, session)))?;
            }
            run_required_step(steps, "wan_core.prepare_handoff", || call_action(host, "wan_core", "prepare_handoff", &wan_core_payload(cfg, "prepared")))?;
            if online.is_none() {
                compensations.push(hangup());
            }
            run_required_step(steps, "pppoe_client.dial", || call_action(host, "pppoe_client", "dial", &pppoe?))?;
            set_record_if_changed(host, RUNS_RESOURCE, RUN_DIALED, cfg, true)?;
        }
    } else {
        run_required_step(steps, "wan.existing", || {
            if !truthy(&cfg["wan"]["egress_interface"]) {
                bail!("WAN egress interface is required");
            }
            Ok(json!({"phase": "ok"}))
        })?;
    }
    let lan = lan_payload(cfg).map(|lan| js::merge(&lan, lan_dhcpv4));
    compensations.push(Compensation {
        name: "lan_core.teardown",
        plugin: "lan_core",
        action: "teardown",
        payload: lan.as_ref().map(Value::clone).map_err(|err| err.to_string()),
    });
    run_required_step(steps, "lan_core.apply_network", || call_action(host, "lan_core", "apply_network", &lan?))?;
    Ok(())
}

/// LAN Core and WAN Core answer without an error when a teardown leaves
/// something behind; their status says so.
fn teardown_step(host: &Host, plugin: &str, payload: &Value) -> Result<Value> {
    let result = call_action(host, plugin, "teardown", payload)?;
    let record = read_plugin_record(host, plugin, "status", &js::text(&payload["key"]));
    let status = g(&record, "data");
    if matches!(js::text(g(status, "phase")).as_str(), "delete_partial" | "delete_failed") {
        bail!("{}", first_text(&[g(status, "last_error"), &json!("not everything could be removed")]));
    }
    Ok(result)
}

fn teardown_router_attempt(host: &Host, cfg: &Value) -> Result<Value> {
    let mut steps = Vec::new();
    // As it is: what is in force does not go by the stored one, and a mistake
    // in that one must not stop this.
    let record = stored_config_record(host);
    let stored = g(&record, "data");
    set_record_if_changed(host, CONFIG_RESOURCE, CONFIG_KEY, if truthy(stored) { stored } else { cfg }, false)?;
    let dialed = run_config(host, RUN_DIALED);
    for (key, run) in [(RUN_APPLIED, run_config(host, RUN_APPLIED)), (RUN_DIALED, dialed.clone())] {
        if let Some(run) = run {
            set_record_if_changed(host, RUNS_RESOURCE, key, &run, false)?;
        }
    }
    run_step(&mut steps, "lan_core.teardown", || teardown_step(host, "lan_core", &lan_payload(cfg)?));
    if let Some(wan) = dialed.or_else(|| (js::text(&cfg["wan"]["mode"]) == "pppoe").then(|| cfg.clone())) {
        let disconnect = match held_session(host, &js::text(&wan["wan"]["ref"])) {
            Some(session) => pppoe_hangup_payload(&wan, &session),
            None => pppoe_disconnect_payload(&wan),
        };
        run_step(&mut steps, "pppoe_client.disconnect", || call_action(host, "pppoe_client", "disconnect", &disconnect));
        run_step(&mut steps, "wan_core.teardown", || teardown_step(host, "wan_core", &wan_core_payload(&wan, "down")));
    }
    let failed = has_failed_step(&steps);
    if !failed {
        host.resources_delete(RUNS_RESOURCE, RUN_APPLIED)?;
        host.resources_delete(RUNS_RESOURCE, RUN_DIALED)?;
    }
    let status = refresh_status(host, cfg, if failed { "teardown_partial" } else { "deleted" }, &steps)?;
    set_record_if_changed(host, "status", CONFIG_KEY, &status, false)?;
    if failed {
        bail!("{}", first_failed_step_message(&steps));
    }
    Ok(status)
}

fn run_router_operation(host: &Host, operation: &Value) -> Result<Value> {
    if !truthy(g(operation, "id")) {
        bail!("router operation is unavailable");
    }
    if !truthy(g(operation, "resumable")) {
        if truthy(g(operation, "result")) {
            return Ok(operation["result"].clone());
        }
        let phase = js::text(js::or(g(operation, "status"), &json!("idle")));
        return refresh_status(host, &default_config()?, &phase, &[]);
    }
    let claimed = operations(host, "claim", json!([operation["id"], operation["revision"]]))?;
    let attempt = (|| -> Result<Value> {
        let input = js::or(g(&claimed, "input"), &json!({})).clone();
        let kind = js::text(g(&claimed, "kind"));
        let result = if kind == ROUTER_APPLY_OPERATION {
            let journaled = normalize_config(js::or(g(&input, "config"), &json!({})))?;
            apply_router_attempt(host, &journaled, run_config(host, RUN_PENDING).as_ref())?
        } else if kind == ROUTER_TEARDOWN_OPERATION {
            teardown_router_attempt(host, &normalize_config(js::or(g(&input, "config"), &json!({})))?)?
        } else {
            bail!("unsupported router operation kind {kind}");
        };
        let completed = operations(host, "complete", json!([claimed["id"], claimed["revision"], js::or(&result, &json!({}))]))?;
        host.resources_delete(RUNS_RESOURCE, RUN_PENDING)?;
        settle_router_operation_recovery(host)?;
        Ok(if truthy(g(&completed, "result")) { completed["result"].clone() } else { result })
    })();
    match attempt {
        Ok(result) => Ok(result),
        Err(error) => {
            let current = operations(host, "get", json!([claimed["id"]]))?;
            if js::text(g(&current, "status")) == "running" {
                let failure = json!({"phase": "failed", "state": {"failed_at": js::iso_now(), "error": error.to_string()}, "error": error.to_string()});
                if let Err(journal_error) = operations(host, "fail", json!([current["id"], current["revision"], failure])) {
                    bail!("{error}; persist router operation failure: {journal_error}");
                }
                host.resources_delete(RUNS_RESOURCE, RUN_PENDING)?;
            }
            settle_router_operation_recovery(host)?;
            Err(error)
        }
    }
}

fn resume_router_operations(host: &Host) -> Result<()> {
    let pending = js::array(&operations(host, "list", json!([{"resumable": true, "limit": 8}]))?);
    if pending.is_empty() {
        return settle_router_operation_recovery(host);
    }
    arm_router_operation_recovery(host)?;
    for operation in &pending {
        if js::text(g(operation, "key")) != ROUTER_OPERATION_KEY {
            continue;
        }
        if let Err(error) = run_router_operation(host, operation) {
            host.call("log.warn", json!([format!("router operation recovery failed: {error}")]))?;
        }
    }
    settle_router_operation_recovery(host)
}

fn arm_router_operation_recovery(host: &Host) -> Result<()> {
    host.timer_set_interval(ROUTER_RECOVERY_TIMER, 2000, &json!({}))
}

fn settle_router_operation_recovery(host: &Host) -> Result<()> {
    let active = js::array(&operations(host, "list", json!([{"limit": 8}]))?).iter().any(|operation| {
        js::text(g(operation, "key")) == ROUTER_OPERATION_KEY
            && matches!(js::text(g(operation, "status")).as_str(), "pending" | "running" | "retry_wait")
    });
    if !active {
        host.timer_clear(ROUTER_RECOVERY_TIMER)?;
    }
    Ok(())
}

fn cancel_active_router_operation(host: &Host, reason: &str) -> Result<()> {
    let operation = operations(host, "getByKey", json!([ROUTER_OPERATION_KEY]))?;
    let status = js::text(g(&operation, "status"));
    if !truthy(&operation) || (status != "pending" && status != "running") {
        return Ok(());
    }
    let cancelled = operations(host, "claim", json!([operation["id"], operation["revision"]])).and_then(|claimed| {
        operations(
            host,
            "cancel",
            json!([claimed["id"], claimed["revision"], {"phase": "cancelled", "state": {"cancelled_at": js::iso_now()}, "error": reason}]),
        )
    });
    match cancelled {
        Ok(_) => host.resources_delete(RUNS_RESOURCE, RUN_PENDING)?,
        Err(error) => {
            host.call("log.warn", json!([format!("cancel router operation failed: {error}")]))?;
        }
    }
    settle_router_operation_recovery(host)
}

fn success_step(name: &str, result: &Value) -> Value {
    let detail = if truthy(g(result, "phase")) { result["phase"].clone() } else { json!("ok") };
    json!({"name": name, "ok": true, "detail": detail, "updated_at": js::iso_now()})
}

fn failed_step(name: &str, error: &Error) -> Value {
    json!({"name": name, "ok": false, "error": error.to_string(), "updated_at": js::iso_now()})
}

fn run_step(steps: &mut Vec<Value>, name: &str, step: impl FnOnce() -> Result<Value>) {
    match step() {
        Ok(result) => steps.push(success_step(name, &result)),
        Err(error) => steps.push(failed_step(name, &error)),
    }
}

fn run_required_step(steps: &mut Vec<Value>, name: &str, step: impl FnOnce() -> Result<Value>) -> Result<Value> {
    match step() {
        Ok(result) => {
            steps.push(success_step(name, &result));
            Ok(result)
        }
        Err(error) => {
            steps.push(failed_step(name, &error));
            Err(error)
        }
    }
}

fn run_compensations(host: &Host, compensations: &[Compensation]) -> Vec<Value> {
    compensations
        .iter()
        .rev()
        .map(|item| {
            let result = match &item.payload {
                Ok(payload) => call_action(host, item.plugin, item.action, payload),
                Err(message) => Err(Error::msg(message.clone())),
            };
            match result {
                Ok(result) => {
                    if item.action == "disconnect" {
                        let _ = host.resources_delete(RUNS_RESOURCE, RUN_DIALED);
                    }
                    success_step(item.name, &result)
                }
                Err(error) => failed_step(item.name, &error),
            }
        })
        .collect()
}

fn has_failed_step(steps: &[Value]) -> bool {
    steps.iter().any(|step| js::is_false(g(step, "ok")))
}

fn router_apply_failure_message(error: &Error, groups: &[&[Value]]) -> String {
    let failures: Vec<String> = groups
        .iter()
        .flat_map(|steps| steps.iter())
        .filter(|step| js::is_false(g(step, "ok")))
        .map(|step| format!("{}: {}", js::string(g(step, "name")), js::string(g(step, "error"))))
        .collect();
    let mut message = error.to_string();
    if !failures.is_empty() {
        message.push_str("; rollback: ");
        message.push_str(&failures.join("; "));
    }
    message
}

fn first_failed_step_message(steps: &[Value]) -> String {
    for step in steps {
        if js::is_false(g(step, "ok")) {
            return format!("{}: {}", js::string(g(step, "name")), js::string(g(step, "error")));
        }
    }
    "router wizard failed".to_string()
}

/// The session PPPoE Client holds for this WAN, up or waiting to be dialed
/// again.
fn held_session(host: &Host, wan_ref: &str) -> Option<Value> {
    let record = read_plugin_record(host, "pppoe_client", "sessions", "last");
    let session = g(&record, "data");
    let held = match js::text(g(session, "desired_state")).as_str() {
        "up" => true,
        "" => truthy(g(session, "session_id")) && !js::is_true(g(session, "padt_sent")),
        _ => false,
    };
    let of_wan = js::token(js::first(&[g(session, "profile_key"), g(session, "wan_id"), &json!("default")])) == wan_ref;
    (held && of_wan).then(|| session.clone())
}

/// The same when it is up: one PPPoE Client answers a dial for without dialing.
fn pppoe_session(host: &Host, wan_ref: &str) -> Option<Value> {
    held_session(host, wan_ref).filter(|session| {
        js::is_true(g(session, "lcp_ready")) && !js::is_true(g(session, "padt_sent")) && truthy(g(session, "session_id")) && truthy(g(session, "ac_mac"))
    })
}

/// Whether the session was dialed with the settings of this configuration. One
/// dialed since on PPPoE Client's page may have another account or interface;
/// an older PPPoE Client does not name the account.
fn dialed_with(host: &Host, cfg: &Value, session: &Value) -> bool {
    let names = |field: &str| {
        let of_session = js::text(g(session, field));
        of_session.is_empty() || of_session == js::text(&cfg["wan"]["pppoe"][field])
    };
    let dialed = host.resources_get(RUNS_RESOURCE, RUN_DIALED).ok().flatten().and_then(|record| enabled_config_from_record(&record));
    names("username") && names("interface") && dialed.is_some_and(|dialed| dial_settings(&dialed) == dial_settings(cfg))
}

/// The configuration a PPPoE session was dialed for that `cfg` has no use for.
fn abandoned_wan(host: &Host, cfg: &Value) -> Option<Value> {
    let old = run_config(host, RUN_DIALED).or_else(|| config_in_force(host))?;
    let kept = ["mode", "ref"].iter().all(|field| old["wan"][field] == cfg["wan"][field]);
    (js::text(&old["wan"]["mode"]) == "pppoe" && !kept).then_some(old)
}

/// LAN Core's DHCPv4 settings for the LAN of this configuration. The wizard
/// does not have them, and LAN Core gives them up with the address they belong
/// to: a failed apply that goes back to the address takes them along.
fn lan_dhcpv4(host: &Host, cfg: &Value) -> Value {
    let status = read_plugin_record(host, "lan_core", "status", &js::text(&cfg["lan"]["id"]));
    let plan = g(g(&status, "data"), "dhcpv4_plan");
    let cidr = g(plan, "ipv4_cidr");
    if !js::array(&cfg["lan"]["addresses"]).contains(cidr) {
        return Value::Null;
    }
    json!({"dhcpv4_cidr": cidr, "dhcpv4_gateway": g(plan, "gateway"), "dhcpv4_pool_start": g(plan, "pool_start"), "dhcpv4_pool_end": g(plan, "pool_end")})
}

/// The settings a PPPoE session is dialed with. The NAT source address in the
/// WAN part is the LAN's.
fn dial_settings(cfg: &Value) -> [&Value; 5] {
    let wan = &cfg["wan"];
    [&wan["mode"], &wan["ref"], &wan["local_interface"], &wan["mtu"], &wan["pppoe"]]
}

/// What the LAN is left without although LAN Core applied it, or that it does
/// not run although it is `expected` to.
fn lan_warnings(cfg: &Value, lan_status: &Value, expected: bool) -> Vec<Value> {
    let data = g(lan_status, "data");
    let mut warnings = Vec::new();
    let mut add = |code: &str, items: Vec<Value>| {
        if !items.is_empty() {
            warnings.push(json!({"code": code, "items": items}));
        }
    };
    if !matches!(js::text(g(data, "phase")).as_str(), "applied" | "partial") {
        if expected {
            add("lan_down", vec![cfg["lan"]["bridge"].clone()]);
        }
        return warnings;
    }
    add("lan_ports_missing", js::array(g(data, "missing_ports")));
    let failed = js::array(g(data, "failed_ports"));
    add("lan_ports_failed", failed.iter().map(|port| json!(format!("{}: {}", js::text(g(port, "name")), js::text(g(port, "error"))))).collect());
    add("lan_ports_offload", js::array(g(g(data, "member_gro"), "errors")));
    let dhcp = g(data, "dhcpv4_plan");
    if js::is_true(g(dhcp, "enabled")) && js::array(g(dhcp, "dns_servers")).is_empty() {
        match js::text(g(dhcp, "dns_mode")).as_str() {
            "disabled" => {}
            // DHCPv4 hands out IPv4 servers only.
            "manual" => add("lan_dns_no_ipv4", vec![g(data, "bridge").clone()]),
            _ => add("lan_dns_missing", vec![g(data, "bridge").clone()]),
        }
    }
    let nat = g(data, "egress_nat_plan");
    if js::is_true(&cfg["lan"]["auto_egress_nat"]) && js::is_false(g(nat, "enabled")) {
        add("lan_nat_off", vec![g(data, "bridge").clone()]);
    }
    warnings
}

/// How the last operation ended, with a fresh look at what runs now; `phase`
/// when there was none.
fn current_status(host: &Host, cfg: &Value, phase: &str) -> Result<Value> {
    let previous = previous_status(host);
    let phase = js::text(js::or(g(&previous, "phase"), &json!(phase)));
    let mut status = refresh_status(host, cfg, &phase, &js::array(g(&previous, "steps")))?;
    for field in ["last_error", "rollback_steps", "restore_steps", "restore_rollback_steps"] {
        if truthy(g(&previous, field)) {
            status[field] = previous[field].clone();
        }
    }
    Ok(status)
}

fn refresh_status(host: &Host, cfg: &Value, phase: &str, steps: &[Value]) -> Result<Value> {
    let wan_ref = js::text(&cfg["wan"]["ref"]);
    let lan_id = js::text(&cfg["lan"]["id"]);
    let pppoe = js::text(&cfg["wan"]["mode"]) == "pppoe";
    let wan_status = read_plugin_record(host, "wan_core", "status", &wan_ref);
    let lan_status = read_plugin_record(host, "lan_core", "status", &lan_id);
    let egress_plan = read_plugin_record(host, "lan_core", "egress_nat_plans", &lan_id);
    let pppoe_link = if pppoe { read_plugin_record(host, "pppoe_client", "wan_links", &wan_ref) } else { not_used_record("pppoe disabled") };
    let pppoe_last = if pppoe { read_plugin_record(host, "pppoe_client", "sessions", "last") } else { not_used_record("pppoe disabled") };
    let warnings = lan_warnings(cfg, &lan_status, matches!(phase, "applied" | "partial"));
    let phase = match phase {
        "partial" if warnings.is_empty() => "applied",
        "applied" if !warnings.is_empty() => "partial",
        other => other,
    };
    Ok(json!({
        "phase": phase,
        "warnings": warnings,
        "wan_mode": cfg["wan"]["mode"],
        "wan_ref": cfg["wan"]["ref"],
        "lan_id": cfg["lan"]["id"],
        "lan_bridge": cfg["lan"]["bridge"],
        "lan_ports": cfg["lan"]["ports"],
        "wan_egress_interface": effective_wan_interface(cfg, &wan_status, &pppoe_link),
        "auto_egress_nat": cfg["lan"]["auto_egress_nat"],
        "steps": steps,
        "downstream": {
            "wan_core": compact_record(&wan_status),
            "lan_core": compact_record(&lan_status),
            "egress_nat": compact_record(&egress_plan),
            "pppoe_link": compact_record(&pppoe_link),
            "pppoe_last": compact_record(&pppoe_last),
        },
        "updated_at": js::iso_now(),
    }))
}

fn read_plugin_record(host: &Host, plugin_id: &str, resource_id: &str, key: &str) -> Value {
    if key.is_empty() {
        return not_configured_record("empty record key");
    }
    let listed = require_service_endpoint(host, plugin_id, "resources", resource_id)
        .and_then(|_| host.call("plugins.resources.list", json!([plugin_id, resource_id, {"limit": 128, "offset": 0}])));
    match listed {
        Ok(records) => {
            let records = js::array(&records);
            if let Some(record) = records.iter().find(|record| js::text(g(record, "key")) == key && g(record, "key").is_string()) {
                return record.clone();
            }
            json!({"enabled": false, "data": {
                "phase": "not_configured", "configured": false, "record_key": key, "record_count_hint": records.len(),
                "note": "downstream plugin/resource is reachable, but this record does not exist yet",
            }})
        }
        Err(error) => unavailable_record(&error.to_string()),
    }
}

fn unavailable_record(message: &str) -> Value {
    json!({"enabled": false, "data": {"phase": "unavailable", "available": false, "last_error": message}})
}

fn not_configured_record(note: &str) -> Value {
    json!({"enabled": false, "data": {"phase": "not_configured", "configured": false, "note": note}})
}

fn not_used_record(note: &str) -> Value {
    json!({"enabled": false, "data": {"phase": "not_used", "configured": false, "note": note}})
}

fn first_text(values: &[&Value]) -> String {
    veer_plugin::netconf::first_text(values)
}

fn compact_record(record: &Value) -> Value {
    if !truthy(record) {
        return json!({"available": false, "configured": false, "phase": "unavailable"});
    }
    let mut data = js::or(g(record, "data"), &json!({})).clone();
    strip_passwords_recursive(&mut data);
    let phase = first_text(&[g(&data, "phase"), g(&data, "state")]);
    let plan_out = g(g(&data, "egress_nat_plan"), "out_interface");
    json!({
        "available": !js::is_false(g(&data, "available")),
        "configured": phase != "not_configured" && phase != "not_used" && phase != "unavailable",
        "enabled": !js::is_false(g(record, "enabled")),
        "phase": if phase.is_empty() { "available".to_string() } else { phase.clone() },
        "interface": first_text(&[g(&data, "interface"), g(&data, "local_interface"), g(&data, "wan_interface"), g(&data, "bridge"), g(&data, "out_interface")]),
        "parent_interface": first_text(&[g(&data, "veer_parent_interface"), g(&data, "egress_nat_parent_interface"), g(&data, "parent_interface")]),
        "out_interface": first_text(&[g(&data, "out_interface"), plan_out]),
        "source_ip": first_text(&[g(&data, "out_source_ip"), g(&data, "ipv4"), g(&data, "wan_egress_source_ip")]),
        "last_error": first_text(&[g(&data, "last_error"), g(&data, "error")]),
        "note": first_text(&[g(&data, "note")]),
        "updated_at": first_text(&[g(&data, "updated_at")]),
        "data": data,
    })
}

fn call_action(host: &Host, plugin_id: &str, action_id: &str, payload: &Value) -> Result<Value> {
    let service = require_service_endpoint(host, plugin_id, "actions", action_id)?;
    host.call(
        "plugins.services.call",
        json!([{"service": service["id"], "version": "^1.0.0", "provider": plugin_id, "action": action_id, "payload": js::or(payload, &json!({}))}]),
    )
}

fn require_service_endpoint(host: &Host, plugin_id: &str, endpoint_kind: &str, endpoint_id: &str) -> Result<Value> {
    let Some(service_id) = service_for(plugin_id) else {
        bail!("no typed service is declared for plugin {plugin_id}");
    };
    let provider = host.call("plugins.services.resolve", json!([{"service": service_id, "version": "^1.0.0", "provider": plugin_id}]))?;
    let service = g(&provider, "service");
    let exposed = match g(service, endpoint_kind) {
        Value::Array(endpoints) => endpoints.iter().any(|endpoint| endpoint.as_str() == Some(endpoint_id)),
        _ => false,
    };
    if !exposed {
        bail!("service {service_id} from {plugin_id} does not expose {endpoint_kind} endpoint {endpoint_id}");
    }
    Ok(service.clone())
}

fn load_config_from_payload(host: &Host, payload: &Value) -> Result<Value> {
    let previous = stored_config(host)?;
    let given = in_parts(payload);
    let mut cfg = normalize_config(&merge_config(previous.as_ref().unwrap_or(&Value::Null), &given))?;
    let password = g(&given["wan"]["pppoe"], "password");
    let redacted = password.as_str() == Some("__redacted__");
    match &previous {
        Some(previous) if !truthy(password) || redacted => {
            cfg["wan"]["pppoe"]["password"] = previous["wan"]["pppoe"]["password"].clone();
        }
        None if redacted => bail!("No saved PPPoE password is available"),
        _ => {}
    }
    Ok(cfg)
}

/// The fields a payload gives over the stored configuration: the page sends
/// those it shows, and the others keep their values.
fn merge_config(stored: &Value, given: &Value) -> Value {
    let mut wan = js::merge(g(stored, "wan"), &given["wan"]);
    wan["pppoe"] = js::merge(g(g(stored, "wan"), "pppoe"), &given["wan"]["pppoe"]);
    let mut lan = js::merge(g(stored, "lan"), &given["lan"]);
    // Whether a bridge is protected goes by its name, unless it was said.
    if g(&given["lan"], "preserve_bridge").is_null() && g(&lan, "bridge") != g(g(stored, "lan"), "bridge") {
        if let Some(lan) = lan.as_object_mut() {
            lan.remove("preserve_bridge");
        }
    }
    json!({"wan": wan, "lan": lan})
}

/// A configuration as its parts, by whatever names it has the fields, and with
/// no others than it has.
fn in_parts(raw: &Value) -> Value {
    // An empty value, or null, counts when there is no other: it takes a
    // stored one back.
    let put = |part: &mut Value, name: &str, values: &[Option<&Value>]| {
        let given: Vec<&Value> = values.iter().flatten().copied().collect();
        if !given.is_empty() {
            let defined = first_defined(&given);
            part[name] = if defined.is_null() { json!("") } else { defined };
        }
    };
    let (own_wan, own_lan) = (object_or(g(raw, "wan"), raw), object_or(g(raw, "lan"), raw));
    let part = |own: &Value, fields: &[(&str, &[&str])]| {
        let mut part = json!({});
        for (name, others) in fields {
            let values: Vec<Option<&Value>> = std::iter::once(own.get(name)).chain(others.iter().map(|other| raw.get(other))).collect();
            put(&mut part, name, &values);
        }
        part
    };
    let mut wan = part(own_wan, WAN_FIELDS);
    wan["pppoe"] = json!({});
    for name in PPPOE_FIELDS {
        let prefixed = format!("pppoe_{name}");
        let mut values = vec![g(own_wan, "pppoe").get(name), own_wan.get(if *name == "interface" { prefixed.as_str() } else { name }), raw.get(&prefixed)];
        if PPPOE_PLAIN_FIELDS.contains(name) {
            values.push(raw.get(name));
        }
        put(&mut wan["pppoe"], name, &values);
    }
    json!({"wan": wan, "lan": part(own_lan, LAN_FIELDS)})
}

fn run_config(host: &Host, key: &str) -> Option<Value> {
    let record = host.resources_get(RUNS_RESOURCE, key).ok().flatten()?;
    normalize_config(&record["data"]).ok()
}

/// The configuration in force. Before the wizard kept it, the stored one was
/// it, if there was an apply at all: one can be stored through the API alone.
fn config_in_force(host: &Host) -> Option<Value> {
    if let Some(applied) = host.resources_get(RUNS_RESOURCE, RUN_APPLIED).ok().flatten() {
        return enabled_config_from_record(&applied);
    }
    let stored = enabled_config_from_record(&stored_config_record(host))?;
    let applied = match js::text(g(&previous_status(host), "phase")).as_str() {
        "" | "stored" | "not_configured" | "deleted" => false,
        "applied" | "partial" => true,
        // Written over the outcome of the apply by v0.7.0 ("refreshed"), or
        // what became of an apply that failed: there was one before it only
        // if the LAN stands.
        _ => {
            let lan = read_plugin_record(host, "lan_core", "status", &js::text(&stored["lan"]["id"]));
            matches!(js::text(g(g(&lan, "data"), "phase")).as_str(), "applied" | "partial")
        }
    };
    applied.then_some(stored)
}

/// The same, or the one a teardown did not get done with.
fn config_to_tear_down(host: &Host) -> Option<Value> {
    run_config(host, RUN_APPLIED).or_else(|| config_in_force(host))
}

fn stored_config(host: &Host) -> Result<Option<Value>> {
    let record = stored_config_record(host);
    if truthy(g(&record, "data")) {
        Ok(Some(normalize_config(&record["data"])?))
    } else {
        Ok(None)
    }
}

fn stored_config_record(host: &Host) -> Value {
    host.resources_get(CONFIG_RESOURCE, CONFIG_KEY).ok().flatten().unwrap_or(Value::Null)
}

fn enabled_config_from_record(record: &Value) -> Option<Value> {
    if !truthy(record) || js::is_false(g(record, "enabled")) || !truthy(g(record, "data")) {
        return None;
    }
    normalize_config(&record["data"]).ok()
}

fn previous_status(host: &Host) -> Value {
    match host.resources_get("status", CONFIG_KEY) {
        Ok(Some(record)) if truthy(g(&record, "data")) => record["data"].clone(),
        _ => json!({}),
    }
}

fn default_config() -> Result<Value> {
    normalize_config(&json!({"lan": {"dhcpv4_enabled": true, "dns_mode": "auto"}}))
}

/// `firstDefined(...)`: the first value that is not undefined, null or "".
fn first_defined(values: &[&Value]) -> Value {
    for value in values {
        match value {
            Value::Null => {}
            Value::String(text) if text.is_empty() => {}
            other => return (*other).clone(),
        }
    }
    Value::Null
}

/// `value && typeof value === 'object' ? value : fallback`.
fn object_or<'a>(value: &'a Value, fallback: &'a Value) -> &'a Value {
    if value.is_object() || value.is_array() {
        value
    } else {
        fallback
    }
}

pub(crate) fn normalize_config(raw: &Value) -> Result<Value> {
    let parts = in_parts(raw);
    let (wan, lan) = (&parts["wan"], &parts["lan"]);
    let pppoe = &wan["pppoe"];
    let mode = js::lower(js::or(g(wan, "mode"), &json!("existing")));
    if mode != "existing" && mode != "pppoe" {
        bail!("WAN mode must be existing or pppoe");
    }
    let bridge = validate_iface(&js::text(js::or(g(lan, "bridge"), &json!("br-lan"))), "LAN bridge")?;
    let wan_egress = optional_iface_name(g(wan, "egress_interface"))?;
    let wan_source_ip = first_text(&[g(wan, "source_ip")]);
    if !wan_source_ip.is_empty() && wan_source_ip.parse::<std::net::IpAddr>().is_err() {
        bail!("WAN source_ip must be a valid IP address");
    }
    let wan_local_iface = validate_iface(&js::text(js::or(g(wan, "local_interface"), &json!("veerlocal0"))), "WAN local interface")?;
    let wan_mtu = parse_mtu_or_default(js::or(g(wan, "mtu"), &Value::Null), "WAN mtu", 1492)?;
    let lan_mtu = parse_mtu_or_default(js::or(g(lan, "mtu"), &Value::Null), "LAN mtu", 1500)?;
    let lan_ports = iface_list(js::or(g(lan, "ports"), &json!([])))?;
    if lan_ports.iter().any(|p| p == &bridge) {
        bail!("LAN ports cannot include the LAN bridge interface");
    }
    if mode == "existing" && !wan_egress.is_empty() && (wan_egress == bridge || lan_ports.iter().any(|p| p == &wan_egress)) {
        bail!("WAN egress interface cannot overlap the LAN bridge or LAN ports");
    }
    let lan_addresses = split_cidr_list(js::or(g(lan, "addresses"), &json!("192.168.100.1/24")));
    for cidr in &lan_addresses {
        if !valid_cidr(cidr) {
            bail!("invalid LAN address CIDR: {cidr}");
        }
    }
    let dns_mode = normalize_dns_mode(&first_defined(&[g(lan, "dns_mode"), &json!("auto")]))?;
    let dns_servers = dns_server_list(&first_defined(&[g(lan, "dns_servers"), &json!([])]));
    for server in &dns_servers {
        if server.parse::<std::net::IpAddr>().is_err() {
            bail!("invalid DNS server IP address: {server}");
        }
    }
    let nat_type = normalize_nat_type(js::or(g(lan, "nat_type"), &json!("symmetric")))?;
    let mac_address = js::text(g(pppoe, "mac_address"));
    let mac_mode = normalize_mac_mode(&first_defined(&[g(pppoe, "mac_mode"), &json!(if mac_address.is_empty() { "random" } else { "manual" })]))?;
    if (mode == "pppoe" && mac_mode == "manual") || !mac_address.is_empty() {
        validate_unicast_mac(&mac_address)?;
    }
    let flag = |part: &Value, name: &str, default: bool| js::bool_value(g(part, name), default);
    let number = |name: &str, min: i64, max: i64, default: i64| js::int_value(g(pppoe, name), min, max, default);
    Ok(json!({
        "wan": {
            "mode": mode,
            "ref": js::token(js::or(g(wan, "ref"), &json!("default"))),
            "egress_interface": wan_egress,
            "source_ip": wan_source_ip,
            "local_interface": wan_local_iface,
            "mtu": wan_mtu,
            "pppoe": {
                "interface": optional_iface_name(g(pppoe, "interface"))?,
                "mac_mode": mac_mode,
                "mac_address": mac_address,
                "username": js::text(g(pppoe, "username")),
                "password": js::text(g(pppoe, "password")),
                "service": js::text(g(pppoe, "service")),
                "auth": normalize_auth(&first_defined(&[g(pppoe, "auth"), &json!("pap")]))?,
                "negotiate_ipv6": flag(pppoe, "negotiate_ipv6", false),
                "request_ipv6_address": flag(pppoe, "request_ipv6_address", true),
                "request_ipv6_router": flag(pppoe, "request_ipv6_router", true),
                "request_pd": flag(pppoe, "request_pd", false),
                "dhcpv6_timeout_ms": number("dhcpv6_timeout_ms", 500, 30000, 5000),
                "dhcpv6_settle_ms": number("dhcpv6_settle_ms", 0, 10000, 2000),
                "ipv6_ra_timeout_ms": number("ipv6_ra_timeout_ms", 500, 30000, 5000),
                "install_tunnel": flag(pppoe, "install_tunnel", true),
                "auto_redial": flag(pppoe, "auto_redial", true),
                "keepalive_interval_ms": number("keepalive_interval_ms", 0, 86400000, 15000),
                "keepalive_failure_threshold": number("keepalive_failure_threshold", 1, 10, 5),
                "keepalive_failure_grace_ms": number("keepalive_failure_grace_ms", 0, 3600000, 60000),
                "keepalive_confirm_timeout_ms": number("keepalive_confirm_timeout_ms", 100, 30000, 5000),
            },
        },
        "lan": {
            "id": js::token(js::or(g(lan, "id"), &json!("default"))),
            "bridge": bridge,
            "ports": lan_ports,
            "addresses": lan_addresses,
            "mtu": lan_mtu,
            "preserve_bridge": flag(lan, "preserve_bridge", is_protected_bridge_name(&bridge)),
            "dhcpv4_enabled": flag(lan, "dhcpv4_enabled", false),
            "dns_mode": dns_mode,
            "dns_servers": dns_servers,
            "auto_egress_nat": flag(lan, "auto_egress_nat", true),
            "protocol": normalize_protocol(js::or(g(lan, "protocol"), &json!("tcp+udp+icmp")))?,
            "nat_type": nat_type,
            "redirect_mode": normalize_redirect_mode(js::or(g(lan, "redirect_mode"), &json!(""))),
        },
    }))
}

fn pppoe_payload(cfg: &Value) -> Result<Value> {
    let pppoe = &cfg["wan"]["pppoe"];
    if !truthy(&pppoe["interface"]) {
        bail!("PPPoE interface is required");
    }
    if !truthy(&pppoe["username"]) {
        bail!("PPPoE username is required");
    }
    let ipv6 = js::is_true(&pppoe["negotiate_ipv6"]);
    Ok(json!({
        "profile_key": cfg["wan"]["ref"], "wan_id": cfg["wan"]["ref"], "interface": pppoe["interface"],
        "mac_mode": pppoe["mac_mode"], "mac_address": pppoe["mac_address"], "username": pppoe["username"], "password": pppoe["password"],
        "service": pppoe["service"], "auth": pppoe["auth"], "negotiate_ipv4": true, "negotiate_ipv6": pppoe["negotiate_ipv6"],
        "request_ipv6_address": ipv6 && js::is_true(&pppoe["request_ipv6_address"]),
        "request_ipv6_router": ipv6 && js::is_true(&pppoe["request_ipv6_router"]),
        "request_pd": pppoe["request_pd"], "dhcpv6_timeout_ms": pppoe["dhcpv6_timeout_ms"], "dhcpv6_settle_ms": pppoe["dhcpv6_settle_ms"],
        "ipv6_ra_timeout_ms": pppoe["ipv6_ra_timeout_ms"], "auto_redial": pppoe["auto_redial"],
        "keepalive_interval_ms": pppoe["keepalive_interval_ms"], "keepalive_failure_threshold": pppoe["keepalive_failure_threshold"],
        "keepalive_failure_grace_ms": pppoe["keepalive_failure_grace_ms"], "keepalive_confirm_timeout_ms": pppoe["keepalive_confirm_timeout_ms"],
        "install_tunnel": pppoe["install_tunnel"], "local_interface": cfg["wan"]["local_interface"],
        "wan_core_sync": true, "wan_core_apply": true, "wan_core_plugin": "wan_core", "send_padt": false,
    }))
}

/// Never a usable session: that one PPPoE Client publishes. WAN Core checks a
/// teardown like an apply, and would ask for addresses and routes the session
/// may not have had.
fn wan_core_payload(cfg: &Value, state: &str) -> Value {
    let pppoe = js::text(&cfg["wan"]["mode"]) == "pppoe";
    json!({
        "key": cfg["wan"]["ref"], "wan_id": cfg["wan"]["ref"], "profile_key": cfg["wan"]["ref"],
        "driver": if pppoe { "pppoe_client" } else { "existing" },
        "driver_plugin": if pppoe { "pppoe_client" } else { "router_wizard" },
        "state": state, "usable": false,
        "real_interface": if pppoe { &cfg["wan"]["pppoe"]["interface"] } else { &cfg["wan"]["egress_interface"] },
        "wan_interface": cfg["wan"]["local_interface"], "mtu": cfg["wan"]["mtu"], "local_interface": cfg["wan"]["local_interface"],
        "handoff_mode": if pppoe { "segmented_veth" } else { "direct" },
        "install_default_route": true, "install_default_route_v6": cfg["wan"]["pppoe"]["negotiate_ipv6"],
        "egress_nat_redirect_mode": "",
    })
}

fn lan_payload(cfg: &Value) -> Result<Value> {
    let existing = js::text(&cfg["wan"]["mode"]) == "existing";
    if existing && !truthy(&cfg["wan"]["egress_interface"]) {
        bail!("WAN egress interface is required");
    }
    let lan = &cfg["lan"];
    // The interface and address of an existing WAN are kept for the way back
    // to it; a PPPoE session has its own.
    let of_existing = |field: &str| if existing { cfg["wan"][field].clone() } else { json!("") };
    Ok(json!({
        "key": lan["id"], "lan_id": lan["id"], "bridge": lan["bridge"], "ports": lan["ports"], "addresses": lan["addresses"],
        "mtu": lan["mtu"], "preserve_bridge": lan["preserve_bridge"], "dhcpv4_enabled": lan["dhcpv4_enabled"],
        "dns_mode": lan["dns_mode"], "dns_servers": lan["dns_servers"], "wan_ref": cfg["wan"]["ref"], "wan_plugin": "wan_core",
        "wan_egress_interface": of_existing("egress_interface"),
        "wan_egress_source_ip": of_existing("source_ip"), "auto_egress_nat": lan["auto_egress_nat"], "protocol": lan["protocol"],
        "nat_type": lan["nat_type"],
        "redirect_mode": if existing { lan["redirect_mode"].clone() } else { json!("") },
    }))
}

fn effective_wan_interface(cfg: &Value, wan_status: &Value, pppoe_link: &Value) -> String {
    if js::text(&cfg["wan"]["mode"]) == "existing" && truthy(&cfg["wan"]["egress_interface"]) {
        return js::text(&cfg["wan"]["egress_interface"]);
    }
    let wan_data = g(wan_status, "data");
    let link_data = g(pppoe_link, "data");
    let veer_core = g(wan_data, "veer_core");
    first_text(&[
        g(wan_data, "egress_nat_parent_interface"),
        g(veer_core, "egress_nat_interface"),
        g(wan_data, "veer_parent_interface"),
        g(veer_core, "parent_interface"),
        g(wan_data, "local_interface"),
        g(link_data, "local_interface"),
        g(link_data, "wan_interface"),
    ])
}

fn pppoe_disconnect_payload(cfg: &Value) -> Value {
    let pppoe = &cfg["wan"]["pppoe"];
    json!({
        "profile_key": cfg["wan"]["ref"],
        "wan_id": cfg["wan"]["ref"],
        "interface": pppoe["interface"],
        "local_interface": cfg["wan"]["local_interface"],
        "wan_core_sync": true,
        "wan_core_apply": true,
        "wan_core_plugin": "wan_core",
        "send_padt": true,
    })
}

/// Ends the session that is up, on the interface it runs on: the configuration
/// at hand and the profile stored in PPPoE Client may name another one.
fn pppoe_hangup_payload(cfg: &Value, session: &Value) -> Value {
    let mut payload = pppoe_disconnect_payload(cfg);
    if let Some(fields) = payload.as_object_mut() {
        fields.remove("local_interface");
        match js::text(g(session, "interface")).as_str() {
            "" => fields.remove("interface"),
            interface => fields.insert("interface".to_string(), json!(interface)),
        };
    }
    payload
}

fn strip_config_password(cfg: &Value) -> Value {
    let mut copy = cfg.clone();
    if let Some(pppoe) = copy.pointer_mut("/wan/pppoe").and_then(Value::as_object_mut) {
        if pppoe.get("password").and_then(Value::as_str).is_some_and(|pw| !pw.is_empty()) {
            pppoe.insert("password".to_string(), json!("__redacted__"));
        }
    }
    copy
}

fn strip_passwords_recursive(value: &mut Value) {
    match value {
        Value::Object(map) => {
            for (key, val) in map.iter_mut() {
                if matches!(key.as_str(), "password" | "pppoe_password") {
                    if val.as_str().is_some_and(|s| !s.is_empty()) {
                        *val = json!("__redacted__");
                    }
                } else {
                    strip_passwords_recursive(val);
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                strip_passwords_recursive(item);
            }
        }
        _ => {}
    }
}

fn redact_secret(text: &str, secret: &str) -> String {
    if secret.len() >= 4 && secret != "__redacted__" {
        text.replace(secret, "[redacted]")
    } else {
        text.to_string()
    }
}

fn redact_steps(steps: &[Value], secret: &str) -> Vec<Value> {
    if secret.len() < 4 || secret == "__redacted__" {
        return steps.to_vec();
    }
    steps
        .iter()
        .map(|step| {
            let mut copy = step.clone();
            for field in ["error", "detail"] {
                if let Some(text) = copy.get(field).and_then(Value::as_str) {
                    copy[field] = json!(redact_secret(text, secret));
                }
            }
            copy
        })
        .collect()
}

fn validate_iface(value: &str, label: &str) -> Result<String> {
    let name = iface_name(value, label)?;
    if name == "." || name == ".." || name.chars().any(|ch| ch.is_control() || ch.is_whitespace() || ch == '/' || ch == '\\' || ch == ':') {
        bail!("{label} contains invalid characters");
    }
    Ok(name)
}

fn parse_mtu_or_default(value: &Value, label: &str, default: i64) -> Result<i64> {
    if value.is_null() || matches!(value, Value::String(text) if text.trim().is_empty()) {
        return Ok(default);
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
        bail!("{label} must be an integer");
    };
    if mtu == 0 {
        return Ok(default);
    }
    if !(576..=65535).contains(&mtu) {
        bail!("{label} must be between 576 and 65535");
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

fn validate_unicast_mac(value: &str) -> Result<()> {
    let trimmed = value.trim().to_lowercase();
    let valid_fmt = trimmed.split(':').count() == 6 && trimmed.split(':').all(|p| p.len() == 2 && p.bytes().all(|b| b.is_ascii_hexdigit()))
        || trimmed.split('-').count() == 6 && trimmed.split('-').all(|p| p.len() == 2 && p.bytes().all(|b| b.is_ascii_hexdigit()));
    if !valid_fmt {
        bail!("PPPoE MAC address must be a valid unicast MAC");
    }
    let hex: String = trimmed.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    let first = u8::from_str_radix(&hex[..2], 16).unwrap_or(1);
    if (first & 1) != 0 || hex == "000000000000" {
        bail!("PPPoE MAC address must be non-zero unicast");
    }
    Ok(())
}

fn normalize_nat_type(value: &Value) -> Result<&'static str> {
    match js::lower(js::or(value, &json!("symmetric"))).as_str() {
        "symmetric" => Ok("symmetric"),
        "full_cone" => Ok("full_cone"),
        _ => bail!("NAT type must be symmetric or full_cone"),
    }
}

fn optional_iface_name(value: &Value) -> Result<String> {
    let text = js::text(value);
    if text.is_empty() {
        return Ok(String::new());
    }
    validate_iface(&text, "interface")
}

fn iface_list(value: &Value) -> Result<Vec<String>> {
    let raw: Vec<Value> = match value {
        Value::Array(items) => items.clone(),
        other => js::text(other).split(',').map(|item| json!(item)).collect(),
    };
    let mut out: Vec<String> = Vec::new();
    for item in raw {
        let name = optional_iface_name(&item)?;
        if !name.is_empty() && !out.contains(&name) {
            out.push(name);
        }
    }
    Ok(out)
}

fn split_cidr_list(value: &Value) -> Vec<String> {
    match value {
        Value::Null => Vec::new(),
        Value::String(text) if text.is_empty() => Vec::new(),
        Value::Array(items) => items.iter().map(js::text).filter(|item| !item.is_empty()).collect(),
        other => js::string(other).split(',').map(|item| item.trim().to_string()).filter(|item| !item.is_empty()).collect(),
    }
}

fn normalize_protocol(value: &Value) -> Result<String> {
    let value = js::lower(js::or(value, &json!("tcp+udp")));
    let mut seen = std::collections::HashSet::new();
    for part in value.split(|ch: char| !ch.is_ascii_lowercase() && !ch.is_ascii_digit()) {
        if part.is_empty() {
            continue;
        }
        if part != "tcp" && part != "udp" && part != "icmp" {
            bail!("protocol must include tcp, udp or icmp");
        }
        seen.insert(part.to_string());
    }
    let out: Vec<&str> = ["tcp", "udp", "icmp"].into_iter().filter(|name| seen.contains(*name)).collect();
    if out.is_empty() {
        bail!("protocol must include tcp, udp or icmp");
    }
    Ok(out.join("+"))
}

fn normalize_redirect_mode(value: &Value) -> &'static str {
    match js::lower(value).as_str() {
        "prepared_l2" | "raw_l2" | "vtap" => "prepared_l2",
        _ => "",
    }
}

fn normalize_dns_mode(value: &Value) -> Result<String> {
    let value = js::lower(js::or(value, &json!("auto")));
    match value.as_str() {
        "auto" | "manual" | "disabled" => Ok(value),
        _ => bail!("DNS mode must be auto, manual or disabled"),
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
        if !item.is_empty() && !out.contains(&item) {
            out.push(item);
        }
    }
    out
}

fn normalize_auth(value: &Value) -> Result<String> {
    let value = js::lower(js::or(value, &json!("pap")));
    match value.as_str() {
        "pap" | "chap" => Ok(value),
        _ => bail!("PPPoE auth must be pap or chap"),
    }
}

fn normalize_mac_mode(value: &Value) -> Result<String> {
    let value = js::lower(js::or(value, &json!("random")));
    match value.as_str() {
        "random" | "manual" => Ok(value),
        _ => bail!("PPPoE MAC mode must be random or manual"),
    }
}

fn is_protected_bridge_name(value: &str) -> bool {
    value.trim().to_lowercase().starts_with("vmbr")
}

#[cfg(test)]
mod tests;
