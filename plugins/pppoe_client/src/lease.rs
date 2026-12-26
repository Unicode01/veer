//! Session timers: LCP keepalive and its confirmation, redial with backoff,
//! the post-dial control window and DHCPv6 lease renewal. Every timer
//! payload carries the session generation it belongs to, so a timer queued
//! before a disconnect or a redial cannot act on a newer session.

use veer_plugin::js::{self, get as g, truthy};
use veer_plugin::{bail, json, Result, Value};

use crate::codec::*;
use crate::{error_message, flag, iso_at, iso_now, now, num, s, Ctx, DHCPV6_LEASE_TIMER, DHCPV6_RETRY_MAX_MS, DHCPV6_RETRY_MIN_MS, MAX_TIMER_DELAY_MS, REDIAL_RETRY_TIMER};

pub fn timer_generation(value: &Value) -> String {
    let generation = lower(if truthy(value) { value } else { &Value::Null });
    if generation.len() == 16 && generation.chars().all(|c| c.is_ascii_hexdigit()) {
        generation
    } else {
        String::new()
    }
}

fn redial_resume_phase(phase: &Value) -> bool {
    matches!(lower(phase).as_str(), "redial_wait" | "redial_retry" | "redialing" | "handoff_error")
}

/// Whether the redial timer has this session, or had it before a restart.
pub fn waits_for_redial(session: &Value) -> bool {
    s(session, "desired_state") != "down" && matches!(lower(g(session, "phase")).as_str(), "redial_wait" | "redial_retry" | "redialing")
}

/// A session that waits to be dialed again, with what it is dialed with.
pub struct WaitingRedial {
    pub session: Value,
    pub keepalive: Option<Value>,
    pub profile: Value,
    pub identity: Option<Value>,
}

/// Why a dial brought no session up. The pages of PPPoE Client and Router
/// Wizard know these texts and say them in the language of the panel.
pub fn session_failure(session: &Value) -> String {
    if !truthy(session) {
        return "PPPoE dial returned no session".to_string();
    }
    if truthy(g(session, "message")) {
        return text(&session["message"]);
    }
    if !truthy(g(session, "session_id")) {
        return "PPPoE dial did not allocate a session".to_string();
    }
    if flag(session, "auth_failed") {
        let reason = s(session, "auth_message");
        let reason = if reason.is_empty() { reason } else { format!(" (\"{reason}\")") };
        return format!("PPPoE authentication failed: the provider refused the user name or password{reason}");
    }
    let how = if flag(session, "peer_terminated") { "the provider ended the session" } else { "no answer from the provider, or it ended the session" };
    if truthy(g(session, "auth_sent")) && !flag(session, "auth_ok") {
        return format!("PPPoE authentication failed: {how}");
    }
    if !flag(session, "lcp_ready") {
        return format!("PPPoE link negotiation failed: {how}");
    }
    "PPPoE dial failed".to_string()
}

fn append_error(current: &str, next: &str) -> String {
    if next.is_empty() {
        return current.to_string();
    }
    if current.is_empty() {
        next.to_string()
    } else {
        format!("{current}; {next}")
    }
}

fn dhcpv6_lease_requested(profile: &Value) -> bool {
    flag(profile, "dhcpv6_request") && (flag(profile, "request_ipv6_address") || flag(profile, "request_pd"))
}

fn dhcpv6_next_timer_deadline(lease: &Value, now_ms: f64) -> f64 {
    let at = |key: &str| normalize_timestamp_ms(g(lease, key), 0.0);
    let retry = at("next_retry_at_ms");
    if retry > now_ms {
        return retry;
    }
    let (renew, rebind, expires) = (at("renew_at_ms"), at("rebind_at_ms"), at("expires_at_ms"));
    if renew > now_ms {
        return renew;
    }
    // Overdue, as after a restart: also one that has no other deadline.
    if (dhcpv6_lease_has_binding(lease) && renew.max(rebind).max(expires) > 0.0) || (expires > 0.0 && expires <= now_ms) {
        return now_ms + 10.0;
    }
    0.0
}

/// Whether the outcome of an exchange takes the place of the `current`
/// lease. An address or a prefix may be missing if it was before, as in a
/// dial. One the line had is asked for again until it is back: stored without
/// it, the lease would be renewed without it. Only an address does not hold
/// up the prefix, once the server refuses it or the lease is over anyway.
fn dhcpv6_result_replaces(current: &Value, result: &Value, renewing: bool) -> bool {
    if truthy(g(result, "lease_timer_error")) || !dhcpv6_lease_has_binding(result) {
        return false;
    }
    js::array(g(result, "partial_ias")).iter().map(js::string).all(|ia| {
        let refused = dhcpv6_ia_status_error(result, &ia).is_some() || dhcpv6_ia_withdrawn(result, &ia);
        !dhcpv6_lease_had(current, &ia) || (ia == "ia_na" && (!renewing || refused))
    })
}

/// Whether the server knows of no binding for that type of IA.
fn dhcpv6_no_binding(lease: &Value, ia: &str) -> bool {
    dhcpv6_ia_status_error(lease, ia).is_some_and(|status| js::number(g(&status, "code")) == 3.0)
}

/// Whether the lease holds an IA of that type, or did before it expired.
fn dhcpv6_lease_had(lease: &Value, ia: &str) -> bool {
    let missing = g(lease, "partial_ias");
    let bound = js::array(g(lease, if ia == "ia_na" { "addresses" } else { "prefixes" }));
    !bound.is_empty() || (missing.is_array() && !js::array(missing).iter().any(|missing| js::string(missing) == ia))
}

fn expired_dhcpv6_lease(lease: &Value, message: &str) -> Value {
    merge(
        lease,
        &json!({"phase": "reacquire_retry", "address": "", "addresses": [], "prefix": "", "prefixes": [], "advertise_addresses": [],
            "advertise_prefixes": [], "dns_servers": [], "ia_na_hex": "", "ia_pd_hex": "", "ia_states": [], "renew_seconds": 0, "rebind_seconds": 0,
            "valid_seconds": 0, "renew_at_ms": 0, "rebind_at_ms": 0, "expires_at_ms": 0, "renew_at": "", "rebind_at": "", "expires_at": "",
            "expired_at": iso_now(), "last_renew_error": message}),
    )
}

fn dhcpv6_retry_delay_ms(attempt: &Value) -> f64 {
    let attempt = clamp_int(attempt, 0.0, 30.0, 0.0);
    let exponent = attempt.clamp(0.0, 8.0);
    DHCPV6_RETRY_MAX_MS.min(DHCPV6_RETRY_MIN_MS * 2f64.powf(exponent))
}

fn keepalive_failure_started_ms(payload: &Value, now_ms: f64) -> f64 {
    let started = normalize_timestamp_ms(g(payload, "keepalive_failure_started_ms"), 0.0);
    if started == 0.0 || started > now_ms {
        return now_ms;
    }
    started
}

/// Sets (or, when empty, drops) the peer mark of a keepalive timer payload.
fn set_rx_mark(payload: &mut Value, mark: &str) {
    if let Some(map) = payload.as_object_mut() {
        if mark.is_empty() {
            map.remove("keepalive_rx_mark");
        } else {
            map.insert("keepalive_rx_mark".into(), json!(mark));
        }
    }
}

pub fn keepalive_timer_payload(profile: &Value, session: &Value, failures: f64, failure_started_ms: f64) -> Value {
    let mut out = serde_json::Map::new();
    for key in [
        "profile_key", "interface", "mac_mode", "mac_address", "username", "service", "ac_name", "auth", "timeout_ms", "control_ack_timeout_ms",
        "control_idle_timeout_ms", "max_frames", "mru", "negotiate_ipv4", "negotiate_ipv6", "request_ipv6_address", "request_ipv6_router", "request_pd",
        "dhcpv6_request", "dhcpv6_timeout_ms", "ipv6_ra_timeout_ms", "ipv6_iid", "dhcpv6_iaid", "keepalive_interval_ms", "keepalive_failure_threshold",
        "keepalive_failure_grace_ms", "keepalive_confirm_timeout_ms", "keepalive_adaptive",
    ] {
        if let Some(value) = profile.get(key) {
            out.insert(key.into(), value.clone());
        }
    }
    out.insert("keepalive_failures".into(), js::num(clamp_int(&js::num(failures), 0.0, 1000000.0, 0.0)));
    out.insert("keepalive_failure_started_ms".into(), js::num(normalize_timestamp_ms(&js::num(failure_started_ms), 0.0)));
    for key in [
        "auto_redial", "redial_clear_tunnel", "redial_send_padt", "redial_retry_initial_ms", "redial_retry_max_ms", "install_tunnel", "tunnel_mtu", "local_mtu", "prepare_interfaces",
        "prepare_local_mtu", "prepare_wan_mtu", "mss_clamp_v4", "mss_clamp_v6", "prepare_offloads", "prepare_gso", "prepare_wan_offloads",
        "allow_unsafe_offloads", "sync_hook_bindings", "apply_hook_bindings", "post_session_control_ms", "decap_mode",
    ] {
        if let Some(value) = profile.get(key) {
            out.insert(key.into(), value.clone());
        }
    }
    out.insert("send_padt".into(), json!(false));
    for key in [
        "local_interface", "pipeline_interface", "wan_interface", "local_ifindex", "pipeline_ifindex", "wan_ifindex", "local_src_mac", "local_dst_mac",
        "wan_src_mac", "wan_core_sync", "wan_core_required", "wan_core_apply", "wan_core_plugin",
    ] {
        if let Some(value) = profile.get(key) {
            out.insert(key.into(), value.clone());
        }
    }
    if let Some(value) = session.get("session_id") {
        out.insert("session_id".into(), value.clone());
    }
    if let Some(value) = session.get("ac_mac") {
        out.insert("ac_mac".into(), value.clone());
    }
    // Our echo requests carry the magic number this session negotiated.
    if let Some(value) = session.get("lcp_magic") {
        out.insert("lcp_magic".into(), value.clone());
    }
    out.insert("session_generation".into(), json!(timer_generation(g(session, "session_generation"))));
    for key in [KEEPALIVE_RECORDED, KEEPALIVE_RECORDED_MS] {
        if let Some(value) = session.get(key) {
            out.insert(key.into(), value.clone());
        }
    }
    Value::Object(out)
}

/// A healthy session's keepalive record is written again only this often:
/// each write is a database commit (and a resource.changed event to WAN
/// and LAN Core), and a write every echo was one every 10 s for as long as
/// the session lived. Any other outcome is written at once.
pub const KEEPALIVE_RECORD_REFRESH_MS: f64 = 60000.0;
/// The lcp_echo timer payload's note of the last healthy record written:
/// its signature and when.
const KEEPALIVE_RECORDED: &str = "keepalive_recorded";
const KEEPALIVE_RECORDED_MS: &str = "keepalive_recorded_ms";

/// Whether the keepalive `result` of a tick needs writing, and the timer
/// payload (`payload` with the record note) to arm the next tick with.
/// Only a plain success can be skipped, while the last record written
/// says the same and is younger than [`KEEPALIVE_RECORD_REFRESH_MS`];
/// anything else is written and drops the note, so the first success
/// after it is written too.
pub fn keepalive_record_plan(payload: &Value, result: &Value, now_ms: f64) -> (bool, Value) {
    let mut session = payload.clone();
    let steady = s(result, "phase") == "keepalive_ok"
        && js::number(g(result, "keepalive_failures")) == 0.0
        && result.get("keepalive_confirmation").is_none_or(|v| v.is_null());
    if let Some(map) = session.as_object_mut() {
        if !steady {
            map.remove(KEEPALIVE_RECORDED);
            map.remove(KEEPALIVE_RECORDED_MS);
            return (true, session);
        }
        // How the link was seen alive (an echo reply or the peer's own
        // traffic) is shown, so a switch between the two is written.
        let signature = format!("ok:{}:{}:{}", js::text(g(result, "session_id")), s(result, "ac_mac"), s(result, "liveness"));
        let recorded_ms = js::number(g(payload, KEEPALIVE_RECORDED_MS));
        let fresh = s(payload, KEEPALIVE_RECORDED) == signature && recorded_ms > 0.0 && now_ms >= recorded_ms && now_ms - recorded_ms < KEEPALIVE_RECORD_REFRESH_MS;
        if fresh {
            return (false, session);
        }
        map.insert(KEEPALIVE_RECORDED.into(), json!(signature));
        map.insert(KEEPALIVE_RECORDED_MS.into(), js::num(now_ms));
    }
    (true, session)
}

/// A session that lasted less than this before the AC ended it again
/// counts as a kick in a row: each one doubles the wait before the redial.
const PEER_KICK_WINDOW_MS: f64 = 120000.0;

/// A wake that reached the instance sooner than this did not wait behind
/// another handler: the worker timer it sets keeps the full interval.
const WAKE_LAG_FLOOR_MS: f64 = 20.0;

fn u64le_at(hex: &str, index: usize) -> f64 {
    hex.get(index * 16..index * 16 + 16).map(u64le_number).unwrap_or(0.0)
}

fn session_control_timer_payload(profile: &Value, session: &Value, remaining_ms: f64) -> Value {
    let timeout = num(profile, "timeout_ms");
    json!({"profile_key": profile.get("profile_key"), "interface": profile.get("interface"), "mac_mode": profile.get("mac_mode"),
        "mac_address": profile.get("mac_address"), "timeout_ms": js::num(timeout.min(500.0)), "control_ack_timeout_ms": profile.get("control_ack_timeout_ms"),
        "control_idle_timeout_ms": profile.get("control_idle_timeout_ms"), "max_frames": profile.get("max_frames"), "session_id": session.get("session_id"),
        "ac_mac": session.get("ac_mac"), "session_generation": timer_generation(g(session, "session_generation")), "remaining_ms": js::num(remaining_ms),
        "slice_ms": js::num(500f64.min(timeout.max(50.0)))})
}

impl<'a> Ctx<'a> {
    pub fn new_timer_generation(&self) -> Result<String> {
        self.random_hex(8)
    }

    pub fn persist_runtime_profile(&self, profile: &Value) -> Result<()> {
        let mut data = keepalive_timer_payload(profile, &json!({}), 0.0, 0.0);
        for key in ["wan_id", "disconnect_drain_ms", "dhcpv6_timeout_ms", "dhcpv6_settle_ms", "ipv6_ra_timeout_ms"] {
            data[key] = profile.get(key).cloned().unwrap_or(Value::Null);
        }
        if let Some(map) = data.as_object_mut() {
            for key in ["session_id", "ac_mac", "session_generation", "keepalive_failures"] {
                map.remove(key);
            }
        }
        // The password itself is in the secret store; the page says that there is one.
        data["password_stored"] = json!(!s(profile, "password").is_empty());
        self.res_set_enabled("profiles", &s(profile, "profile_key"), &data, true)
    }

    pub fn resume_session_timers(&self) -> Result<()> {
        for name in ["lcp_echo", "session_control", REDIAL_RETRY_TIMER, DHCPV6_LEASE_TIMER] {
            self.timer_clear(name)?;
        }
        let Some(mut last) = self.res_data("sessions", "last")? else {
            return Ok(());
        };
        let key = token(js::first(&[g(&last, "profile_key"), g(&last, "wan_id"), &json!("default")]));
        let record = self.res_get("profiles", &key)?;
        if record.as_ref().map(|r| js::is_false(g(r, "enabled")) || !truthy(g(r, "data"))).unwrap_or(true) {
            return Ok(());
        }
        let active = flag(&last, "lcp_ready") && !flag(&last, "padt_sent") && truthy(g(&last, "session_id")) && truthy(g(&last, "ac_mac"));
        let resume_redial = redial_resume_phase(g(&last, "phase"));
        if !active && !resume_redial {
            return Ok(());
        }
        if active && timer_generation(g(&last, "session_generation")).is_empty() {
            last = merge(&last, &json!({"session_generation": self.new_timer_generation()?, "desired_state": "up", "updated_at": iso_now()}));
            self.res_set("sessions", "last", &last)?;
        }
        let prepared = (|| -> Result<Option<Value>> {
            let mut profile = self.load_profile(&json!({"profile_key": key}))?;
            if !active && !flag(&profile, "auto_redial") {
                return Ok(None);
            }
            if let Err(err) = self.prepare_l2_identity(&mut profile) {
                // A redial prepares it again, and waits for an interface that
                // is not there (yet).
                if active {
                    return Err(err);
                }
            }
            Ok(Some(profile))
        })();
        let profile = match prepared {
            Ok(Some(profile)) => profile,
            Ok(None) => return Ok(()),
            Err(err) => {
                self.info(&format!("pppoe session timer resume deferred for {key}: {}", error_message(&err)));
                return Ok(());
            }
        };
        if active {
            self.arm_dhcpv6_lease(&profile, &last)?;
            let interval = num(&profile, "keepalive_interval_ms");
            if interval > 0.0 {
                self.timer_timeout("lcp_echo", interval.min(250.0), &keepalive_timer_payload(&profile, &last, 0.0, 0.0))?;
            }
            return Ok(());
        }
        let waiting = self.schedule_redial_retry(
            &profile,
            &json!({"phase": "redial_wait", "profile_key": key, "interface": profile["interface"], "redial_attempted": true,
                "redial_trigger": "runtime_reconcile", "redial_started_at": iso_now(), "redial_generation": timer_generation(g(&last, "redial_generation")),
                "updated_at": iso_now()}),
            clamp_int(g(&last, "redial_next_attempt"), 1.0, 1000000.0, 1.0).max(1.0),
        )?;
        self.record_redial_status(&waiting, &Value::Null)
    }

    /// What waits to be dialed again.
    pub fn waiting_redial(&self) -> Result<Option<WaitingRedial>> {
        let Some(session) = self.stored_last_session()?.filter(waits_for_redial) else {
            return Ok(None);
        };
        let key = token(js::first(&[g(&session, "profile_key"), g(&session, "wan_id"), &json!("default")]));
        let keepalive = self.res_data("sessions", "keepalive")?;
        let identity = self.res_data(crate::L2_IDENTITY_RESOURCE, &key)?;
        Ok(match self.load_profile(&json!({"profile_key": key})) {
            Ok(profile) if flag(&profile, "auto_redial") => Some(WaitingRedial { session, keepalive, profile, identity }),
            // Nothing dials this one again.
            _ => None,
        })
    }

    /// Puts it back after a dial that failed.
    pub fn go_on_waiting(&self, waiting: &WaitingRedial) -> Result<()> {
        for name in ["lcp_echo", "session_control", DHCPV6_LEASE_TIMER] {
            self.timer_clear(name)?;
        }
        self.clear_tunnel_config()?;
        let mut profile = waiting.profile.clone();
        self.store_profile_password(&profile);
        self.persist_runtime_profile(&profile)?;
        if let Some(identity) = &waiting.identity {
            // A random MAC address is picked once. The dial that failed may
            // have gone out with another one.
            let key = s(&profile, "profile_key");
            let now = self.res_data(crate::L2_IDENTITY_RESOURCE, &key)?;
            if now.is_none_or(|now| ["interface", "mac_address"].iter().any(|field| g(&now, field) != g(identity, field))) {
                let _ = self.cleanup_l2_identity(&key, true);
                self.res_set(crate::L2_IDENTITY_RESOURCE, &key, &merge(identity, &json!({"promisc_enabled_by_plugin": false})))?;
            }
        }
        // The interface may be the reason that it waits.
        let _ = self.prepare_l2_identity(&mut profile);
        self.res_set("sessions", "last", &waiting.session)?;
        match &waiting.keepalive {
            Some(keepalive) => self.res_set("sessions", "keepalive", keepalive)?,
            None => self.res_delete("sessions", "keepalive")?,
        }
        self.mark_wan_link_down(&profile, &waiting.session, "redial_wait")?;
        let how = waiting.keepalive.as_ref().filter(|keepalive| waits_for_redial(keepalive)).unwrap_or(&waiting.session);
        let next = self.schedule_redial_retry(&profile, how, num(&waiting.session, "redial_next_attempt").max(1.0))?;
        self.record_redial_status(&next, &Value::Null)
    }

    fn stored_last_session(&self) -> Result<Option<Value>> {
        self.res_data("sessions", "last")
    }

    pub fn active_stored_session(&self, profile_key: &str) -> Result<Option<Value>> {
        let Some(session) = self.stored_last_session()? else {
            return Ok(None);
        };
        if s(&session, "desired_state") == "down"
            || !flag(&session, "lcp_ready")
            || flag(&session, "padt_sent")
            || !truthy(g(&session, "session_id"))
            || !truthy(g(&session, "ac_mac"))
        {
            return Ok(None);
        }
        let expected = token_str(if profile_key.is_empty() { "default" } else { profile_key });
        let current = token(js::first(&[g(&session, "profile_key"), g(&session, "wan_id"), &json!("default")]));
        Ok(if current == expected { Some(session) } else { None })
    }

    pub fn session_timer_is_current(&self, payload: &Value) -> Result<bool> {
        let key = js::string(js::first(&[g(payload, "profile_key"), g(payload, "profile"), &json!("default")]));
        let Some(current) = self.active_stored_session(&key)? else {
            return Ok(false);
        };
        if clamp_int(g(&current, "session_id"), 1.0, 65535.0, 0.0) != clamp_int(g(payload, "session_id"), 1.0, 65535.0, 0.0) {
            return Ok(false);
        }
        let mac = |v: &Value| mac_text(js::first(&[g(v, "ac_mac"), g(v, "peer_mac"), &json!("")]));
        if mac(&current)? != mac(payload)? {
            return Ok(false);
        }
        Ok(timer_generation(g(&current, "session_generation")) == timer_generation(g(payload, "session_generation")))
    }

    fn redial_timer_is_current(&self, payload: &Value) -> Result<bool> {
        let Some(current) = self.stored_last_session()? else {
            return Ok(false);
        };
        if s(&current, "desired_state") == "down" || !redial_resume_phase(g(&current, "phase")) {
            return Ok(false);
        }
        let expected = token(js::first(&[g(payload, "profile_key"), g(payload, "profile"), &json!("default")]));
        let key = token(js::first(&[g(&current, "profile_key"), g(&current, "wan_id"), &json!("default")]));
        let generation = timer_generation(g(payload, "redial_generation"));
        Ok(key == expected && !generation.is_empty() && generation == timer_generation(g(&current, "redial_generation")))
    }

    pub fn arm_keepalive(&self, profile: &Value, session: &Value, failures: f64, failure_started_ms: f64) -> Result<()> {
        self.arm_keepalive_marked(profile, session, failures, failure_started_ms, "")
    }

    /// `mark` is what the peer had sent when this tick ended; the next tick
    /// skips its echo if that changed (keepalive_adaptive).
    fn arm_keepalive_marked(&self, profile: &Value, session: &Value, failures: f64, failure_started_ms: f64, mark: &str) -> Result<()> {
        if num(profile, "keepalive_interval_ms") <= 0.0 || !truthy(session) || !truthy(g(session, "session_id")) || !truthy(g(session, "ac_mac")) {
            return self.timer_clear("lcp_echo");
        }
        self.timer_clear(REDIAL_RETRY_TIMER)?;
        if self.worker_timers {
            // The worker sends with the payload as it is, where the host
            // path resolves the L2 identity before each echo: give it the
            // session's effective one (a random or manual MAC).
            let mut effective = profile.clone();
            if self.resolve_l2_identity(&mut effective).is_err() {
                effective = profile.clone();
            }
            let mut payload = keepalive_timer_payload(&effective, session, failures, failure_started_ms);
            set_rx_mark(&mut payload, mark);
            return self.arm_worker_keepalive(&payload);
        }
        let mut payload = keepalive_timer_payload(profile, session, failures, failure_started_ms);
        if !mark.is_empty() {
            payload["keepalive_rx_mark"] = json!(mark);
        }
        self.timer_interval("lcp_echo", num(profile, "keepalive_interval_ms"), &payload)
    }

    /// The keepalive timer in the plugin worker, with `payload` (a keepalive
    /// timer payload): the worker reads the tunnel counters through
    /// handles opened here. Without them it echoes every interval.
    fn arm_worker_keepalive(&self, payload: &Value) -> Result<()> {
        if !self.worker.maps_open.get() {
            let opened = self
                .host
                .ebpf_map_open("pppoe_tunnel", "pppoe_traffic_stats")
                .and_then(|_| self.host.ebpf_map_open("pppoe_tunnel", crate::SESSION_EVENTS_MAP));
            if opened.is_ok() {
                self.worker.maps_open.set(true);
            }
        }
        // An older version kept the keepalive in a host timer, which an
        // upgrade hands to this instance.
        if !self.worker.host_timer_cleared.get() {
            self.host.timer_clear("lcp_echo")?;
            self.worker.host_timer_cleared.set(true);
        }
        let interval = crate::timer_delay(num(payload, "keepalive_interval_ms"));
        // A tick handed over through onWake that waited behind another
        // handler (a post-session control slice, up to 500 ms) would push
        // every later tick back by that wait; a host tick sets its next one
        // when its own echo ends. The worker's next steady tick sets the
        // full interval again.
        let lag = self.worker.wake_lag_ms.replace(0.0);
        let delay = if lag > 0.0 { (interval - lag).max(interval / 2.0).max(10.0) } else { interval };
        self.host.timer_local_set_interval("lcp_echo", delay as u64, payload)
    }

    /// The worker's keepalive timer lives as long as the instance: a
    /// session without one (the worker restarted) gets a host tick, which
    /// sets it again. Runs with the fallback repair check.
    pub fn ensure_worker_keepalive(&self) -> Result<()> {
        if !self.worker_timers {
            return Ok(());
        }
        if self.host.timer_local_list()?.iter().any(|timer| s(timer, "name") == "lcp_echo") {
            return Ok(());
        }
        if self.host.timer_pending("lcp_echo")? || self.host.timer_pending(REDIAL_RETRY_TIMER)? {
            return Ok(());
        }
        let Some(last) = self.stored_last_session()? else {
            return Ok(());
        };
        let key = token(js::first(&[g(&last, "profile_key"), g(&last, "wan_id"), &json!("default")]));
        if self.active_stored_session(&key)?.is_none() {
            return Ok(());
        }
        let profile = self.load_profile(&json!({"profile_key": key}))?;
        let interval = num(&profile, "keepalive_interval_ms");
        if interval <= 0.0 {
            return Ok(());
        }
        self.timer_timeout("lcp_echo", interval.min(250.0), &keepalive_timer_payload(&profile, &last, 0.0, 0.0))
    }

    /// A worker tick of the keepalive (onLocalTimer `lcp_echo`), with only
    /// what the worker serves itself. A healthy tick with nothing to record
    /// ends here; anything else goes to the host path through onWake.
    pub fn on_local_timer(&self, c: &Value) -> Result<()> {
        let timer = g(c, "timer");
        if s(timer, "name") != "lcp_echo" {
            return Ok(());
        }
        let payload = js::or(g(timer, "payload"), &json!({})).clone();
        let outcome = match self.worker_keepalive_tick(&payload) {
            Ok(None) => return Ok(()),
            Ok(Some(outcome)) => outcome,
            Err(err) => json!({"local_error": error_message(&err)}),
        };
        let mut post = json!({"kind": "lcp_echo", "payload": payload, "posted_ms": crate::now()});
        if let (Some(target), Value::Object(fields)) = (post.as_object_mut(), outcome) {
            target.extend(fields);
        }
        self.host.post(&post)
    }

    /// The tick itself: None when it ended in the worker, else what the
    /// host path needs (the echo's result and the peer mark).
    fn worker_keepalive_tick(&self, payload: &Value) -> Result<Option<Value>> {
        let session_id = clamp_int(g(payload, "session_id"), 1.0, 65535.0, 0.0) as u64;
        let peer = mac_text(js::first(&[g(payload, "ac_mac"), g(payload, "peer_mac"), &json!("")]))?;
        if session_id == 0 || peer.is_empty() {
            bail!("lcp_echo timer requires session_id and ac_mac");
        }
        self.check_worker_l2_identity(payload)?;
        let adaptive = flag(payload, "keepalive_adaptive");
        let mut liveness = None;
        if adaptive {
            let previous = s(payload, "keepalive_rx_mark");
            if let Some(mark) = self.peer_activity_mark() {
                if !previous.is_empty() && previous != mark {
                    let result = crate::base_result(payload, "keepalive_ok", json!({"session_id": session_id, "ac_mac": peer, "liveness": "peer_traffic"}));
                    liveness = Some((result, mark));
                }
            }
        }
        let (mut result, mark) = match liveness {
            Some(found) => found,
            None => {
                let result = match self.send_lcp_echo(payload, &peer, session_id) {
                    Ok(result) => result,
                    Err(err) => crate::base_result(payload, "keepalive_error", json!({"session_id": session_id, "ac_mac": peer, "message": error_message(&err)})),
                };
                // After the exchange, as on the host path.
                let mark = if adaptive { self.peer_activity_mark().unwrap_or_default() } else { String::new() };
                (result, mark)
            }
        };
        if s(&result, "phase") == "keepalive_ok" && clamp_int(g(payload, "keepalive_failures"), 0.0, 1000000.0, 0.0) == 0.0 {
            result["keepalive_failures"] = json!(0);
            result["keepalive_failure_threshold"] = payload["keepalive_failure_threshold"].clone();
            result["keepalive_failure_grace_ms"] = payload["keepalive_failure_grace_ms"].clone();
            let (write, mut next) = keepalive_record_plan(payload, &result, now());
            if !write {
                set_rx_mark(&mut next, &mark);
                let interval = crate::timer_delay(num(payload, "keepalive_interval_ms"));
                self.host.timer_local_set_interval("lcp_echo", interval as u64, &next)?;
                return Ok(None);
            }
        }
        Ok(Some(json!({"result": result, "mark": mark})))
    }

    /// The identity the host checked when it set the timer still holds:
    /// the interface keeps its MAC, and a custom MAC keeps it promiscuous.
    /// Anything else is for the host path (prepare_l2_identity).
    fn check_worker_l2_identity(&self, payload: &Value) -> Result<()> {
        let iface = iface_name(g(payload, "interface"), "interface")?;
        let link = self.link_get(&iface)?;
        let interface_mac = crate::unicast_mac_text(js::or(g(&link, "mac"), &json!("")))?.to_lowercase();
        let mac = mac_text(js::or(g(payload, "mac_address"), &json!("")))?.to_lowercase();
        let custom = !mac.is_empty() && mac != interface_mac;
        let mode = s(payload, "mac_mode");
        if custom && mode != "random" && mode != "manual" {
            bail!("interface {iface} changed its MAC address");
        }
        if custom && !flag(&link, "promiscuous") {
            bail!("interface {iface} is no longer promiscuous");
        }
        Ok(())
    }

    /// onWake: what the worker's keepalive tick handed the host.
    pub fn on_wake(&self, c: &Value) -> Result<()> {
        let post = g(c, "payload");
        if s(post, "kind") != "lcp_echo" {
            return Ok(());
        }
        let payload = js::or(g(post, "payload"), &json!({})).clone();
        if s(g(post, "result"), "phase") != "keepalive_ok" && self.keepalive_tick_is_counted(&payload)? {
            return Ok(());
        }
        let posted = num(post, "posted_ms");
        let lag = if posted > 0.0 { crate::now() - posted } else { 0.0 };
        self.worker.wake_lag_ms.set(if lag >= WAKE_LAG_FLOOR_MS { lag } else { 0.0 });
        let local_error = s(post, "local_error");
        if !local_error.is_empty() {
            self.info(&format!("pppoe keepalive worker tick handed to the host: {local_error}"));
        }
        let outcome = self.service_lcp_echo(&payload, Some(post));
        self.worker.wake_lag_ms.set(0.0);
        outcome
    }

    /// The payload of the worker's keepalive timer, when that is one of the
    /// session `payload` names.
    fn worker_keepalive_of(&self, payload: &Value) -> Result<Option<Value>> {
        let armed = self.host.timer_local_list()?.into_iter().find(|timer| s(timer, "name") == "lcp_echo");
        Ok(armed.map(|timer| g(&timer, "payload").clone()).filter(|current| {
            let same = |key: &str| js::string(g(current, key)) == js::string(g(payload, key));
            same("session_id") && same("ac_mac") && timer_generation(g(current, "session_generation")) == timer_generation(g(payload, "session_generation"))
        }))
    }

    /// Whether the host has taken the count further than the worker tick
    /// with `payload` knew. A tick can run again before the host took the
    /// result of the one before, with the same count: a second miss is the
    /// same one. An answer always counts, it is the newer of the two.
    fn keepalive_tick_is_counted(&self, payload: &Value) -> Result<bool> {
        let failures = |payload: &Value| clamp_int(g(payload, "keepalive_failures"), 0.0, 1000000.0, 0.0);
        Ok(self.worker_keepalive_of(payload)?.is_some_and(|current| failures(&current) != failures(payload)))
    }

    /// A worker tick of a session that is no longer current: stop its
    /// timer, unless a newer session already set its own.
    fn drop_stale_worker_keepalive(&self, payload: &Value) -> Result<()> {
        if self.worker_keepalive_of(payload)?.is_some() {
            self.host.timer_local_clear("lcp_echo")?;
        }
        Ok(())
    }

    /// The tunnel's session event counters: (control frames, Terminate-Requests, PADTs).
    pub fn read_session_events(&self) -> Result<(f64, f64, f64)> {
        let value = self.map_get(crate::SESSION_EVENTS_MAP, &u32lehex(0))?;
        let hex: String = lower(js::or(&value, &json!(""))).chars().filter(|c| c.is_ascii_hexdigit()).collect();
        Ok((u64le_at(&hex, 0), u64le_at(&hex, 1), u64le_at(&hex, 2)))
    }

    /// What the peer has sent through the tunnel so far: inner packets and
    /// control frames. None when the tunnel maps cannot be read.
    fn peer_activity_mark(&self) -> Option<String> {
        let values = self.host.call("ebpf.mapGetPerCPU", json!(["pppoe_tunnel", "pppoe_traffic_stats", u32lehex(0)])).ok()?;
        let mut rx_packets = 0.0;
        for value in js::array(&values) {
            let hex: String = lower(js::or(&value, &json!(""))).chars().filter(|c| c.is_ascii_hexdigit()).collect();
            rx_packets += u64le_at(&hex, 0);
        }
        let (control_rx, _, _) = self.read_session_events().ok()?;
        Some(format!("{rx_packets}:{control_rx}"))
    }

    /// The tunnel counted a PADT or an LCP Terminate-Request from the AC of
    /// the installed session (it answered the latter with a Terminate-Ack):
    /// the session is over, so redial now rather than wait for keepalive.
    pub fn check_peer_termination(&self) -> Result<()> {
        let Some(session) = self.stored_last_session()? else {
            return Ok(());
        };
        if s(&session, "desired_state") == "down"
            || !flag(&session, "lcp_ready")
            || flag(&session, "padt_sent")
            || !flag(&session, "tunnel_installed")
            || !truthy(g(&session, "session_id"))
        {
            return Ok(());
        }
        let (_, terminate, padt) = self.read_session_events()?;
        if terminate == 0.0 && padt == 0.0 {
            return Ok(());
        }
        // The tunnel only counts frames of its own session from its own AC;
        // make sure that is still the session on record.
        let config = self.res_data(crate::TUNNEL_CONFIG_RESOURCE, crate::TUNNEL_CONFIG_KEY)?.unwrap_or(json!({}));
        if clamp_int(g(&config, "session_id"), 0.0, 65535.0, 0.0) != clamp_int(g(&session, "session_id"), 0.0, 65535.0, 0.0)
            || mac_text(g(&config, "wan_dst_mac")).unwrap_or_default() != mac_text(g(&session, "ac_mac")).unwrap_or_default()
        {
            return Ok(());
        }
        self.map_put(crate::SESSION_EVENTS_MAP, &u32lehex(0), &"00".repeat(24))?;
        let trigger = if padt > 0.0 { "ac_padt" } else { "ac_terminate" };
        self.redial_after_peer_termination(&session, trigger, terminate, padt)
    }

    fn redial_after_peer_termination(&self, session: &Value, trigger: &str, terminate: f64, padt: f64) -> Result<()> {
        let key = token(js::first(&[g(session, "profile_key"), g(session, "wan_id"), &json!("default")]));
        let profile = self.load_profile(&json!({"profile_key": key}))?;
        for name in ["lcp_echo", "session_control", REDIAL_RETRY_TIMER, DHCPV6_LEASE_TIMER] {
            self.timer_clear(name)?;
        }
        let now_ms = now();
        let established = normalize_timestamp_ms(g(session, "established_at_ms"), 0.0);
        let uptime = if established > 0.0 && established <= now_ms { now_ms - established } else { f64::INFINITY };
        let previous = self.res_data("sessions", "peer_termination")?.unwrap_or(json!({}));
        let recent = now_ms - normalize_timestamp_ms(g(&previous, "at_ms"), 0.0) < 3600000.0;
        let kicks = if uptime < PEER_KICK_WINDOW_MS && recent { clamp_int(g(&previous, "kicks"), 0.0, 1000.0, 0.0) + 1.0 } else { 1.0 };
        let termination = json!({"trigger": trigger, "session_id": session.get("session_id"), "ac_mac": session.get("ac_mac"),
            "uptime_ms": if uptime.is_finite() { js::num(uptime) } else { Value::Null }, "kicks": js::num(kicks),
            "terminate_requests": js::num(terminate), "padts": js::num(padt), "at_ms": js::num(now_ms), "at": iso_at(now_ms)});
        self.res_set("sessions", "peer_termination", &termination)?;
        // The AC ended the session: no PADT of ours, and its tunnel goes.
        self.clear_tunnel_config()?;
        if !flag(&profile, "auto_redial") {
            let down = merge(session, &json!({"phase": "peer_terminated", "lcp_ready": false, "tunnel_installed": false,
                "peer_termination": termination, "updated_at": iso_now()}));
            self.res_set("sessions", "last", &down)?;
            return self.mark_wan_link_down(&profile, session, "peer_terminated");
        }
        self.mark_wan_link_down(&profile, session, "redial_wait")?;
        let base = json!({"phase": "peer_terminated", "profile_key": key, "interface": profile["interface"], "session_id": session.get("session_id"),
            "ac_mac": session.get("ac_mac"), "redial_attempted": true, "redial_trigger": trigger, "redial_started_at": iso_now(),
            "peer_termination": termination, "updated_at": iso_now()});
        // A first kick redials after redial_retry_initial_ms; each further
        // kick in a row doubles that, up to redial_retry_max_ms.
        let waiting = self.schedule_redial_retry(&profile, &base, kicks)?;
        self.record_redial_status(&waiting, &Value::Null)?;
        self.record_redial_diagnostic(&waiting)?;
        self.res_set("sessions", "keepalive", &waiting)
    }

    pub fn arm_session_control(&self, profile: &Value, session: &Value) -> Result<()> {
        self.timer_clear("session_control")?;
        let control = num(profile, "post_session_control_ms");
        if flag(profile, "send_padt") || control <= 0.0 || !truthy(session) || !truthy(g(session, "session_id")) || !truthy(g(session, "ac_mac")) {
            return Ok(());
        }
        let mut payload = session_control_timer_payload(profile, session, control);
        payload["deadline_ms"] = js::num(now() + control);
        payload["started_at"] = json!(iso_now());
        self.timer_timeout("session_control", 10.0, &payload)
    }

    pub fn arm_dhcpv6_lease(&self, profile: &Value, session: &Value) -> Result<()> {
        self.timer_clear(DHCPV6_LEASE_TIMER)?;
        if !dhcpv6_lease_requested(profile)
            || !truthy(session)
            || flag(session, "padt_sent")
            || !flag(session, "lcp_ready")
            || !truthy(g(session, "session_id"))
            || !truthy(g(session, "ac_mac"))
        {
            return Ok(());
        }
        let lease = js::or(g(session, "dhcpv6_pd"), &json!({})).clone();
        if truthy(g(&lease, "lease_timer_error")) {
            return Ok(());
        }
        let now_ms = now();
        let mut deadline = dhcpv6_next_timer_deadline(&lease, now_ms);
        if deadline == 0.0 {
            // One that has no end needs no timer. Any other without a deadline
            // is a lease that nothing would ever renew.
            if dhcpv6_lease_has_binding(&lease) && dhcpv6_lease_never_ends(&lease) {
                return Ok(());
            }
            deadline = now_ms + dhcpv6_retry_delay_ms(js::or(g(&lease, "reacquire_attempts"), &json!(0)));
        }
        let delay = 10f64.max(MAX_TIMER_DELAY_MS.min(deadline - now_ms));
        let mut payload = keepalive_timer_payload(profile, session, 0.0, 0.0);
        payload["local_mac"] = js::first(&[g(session, "local_mac"), g(profile, "mac_address"), &json!("")]).clone();
        self.timer_timeout(DHCPV6_LEASE_TIMER, delay, &payload)
    }

    pub fn service_dhcpv6_lease_timer(&self, payload: &Value) -> Result<()> {
        if !self.session_timer_is_current(payload)? {
            return Ok(());
        }
        let Some(mut session) = self.stored_last_session()? else {
            return Ok(());
        };
        let prepared = (|| -> Result<Value> {
            let mut profile = self.load_profile(payload)?;
            self.prepare_l2_identity(&mut profile)?;
            Ok(profile)
        })();
        let profile = match prepared {
            Ok(profile) => profile,
            Err(err) => return self.record_dhcpv6_lease_failure(None, &session, "prepare", &error_message(&err)),
        };
        if !dhcpv6_lease_requested(&profile) {
            return Ok(());
        }
        let lease = js::or(g(&session, "dhcpv6_pd"), &json!({})).clone();
        let now_ms = now();
        let at = |key: &str| normalize_timestamp_ms(g(&lease, key), 0.0);
        if at("next_retry_at_ms") > now_ms {
            return self.arm_dhcpv6_lease(&profile, &session);
        }
        let (expires, rebind, renew) = (at("expires_at_ms"), at("rebind_at_ms"), at("renew_at_ms"));
        let mut mode = "reacquire";
        if dhcpv6_lease_has_binding(&lease) && (expires == 0.0 || now_ms < expires) {
            if rebind > 0.0 && now_ms >= rebind {
                mode = "rebind";
            } else if renew == 0.0 || now_ms >= renew {
                mode = if truthy(g(&lease, "server_id")) { "renew" } else { "rebind" };
            } else {
                return self.arm_dhcpv6_lease(&profile, &session);
            }
        }
        let outcome = if mode == "reacquire" {
            let local = js::string(js::first(&[g(&session, "local_mac"), g(&profile, "mac_address"), g(payload, "local_mac"), &json!("")]));
            self.request_dhcpv6_pd(&profile, &s(&session, "ac_mac"), num(&session, "session_id") as u64, &local)
        } else {
            self.renew_dhcpv6_lease(&profile, &session, mode)
        };
        let mut result = match outcome {
            Ok(result) => result,
            Err(err) => return self.record_dhcpv6_lease_failure(Some(&profile), &session, mode, &error_message(&err)),
        };
        if !self.session_timer_is_current(payload)? {
            return Ok(());
        }
        // With the prefix taken back and the address kept, the line goes on
        // with that and asks for another prefix until it has one. So it does
        // when the server knows of no binding for one, see the renewal.
        let only_address = dhcpv6_ia_withdrawn(&result, "ia_pd") && dhcpv6_lease_has_binding(&result) && !truthy(g(&result, "lease_timer_error"));
        if !only_address && !dhcpv6_result_replaces(&lease, &result, mode != "reacquire") {
            if ["ia_na", "ia_pd"].iter().any(|ia| dhcpv6_ia_withdrawn(&result, ia)) {
                // The provider takes back what the line has. Nothing may use
                // it any longer, and a new lease is asked for at once.
                session["dhcpv6_pd"]["expires_at_ms"] = js::num(now());
                return self.record_dhcpv6_lease_failure(Some(&profile), &session, "reacquire", "the provider withdrew the lease");
            }
            let message = js::string(js::first(&[g(&result, "status_message"), g(&result, "message"), g(&result, "phase"),
                &json!("DHCPv6 exchange returned no usable binding")]));
            return self.record_dhcpv6_lease_failure(Some(&profile), &session, mode, &message);
        }
        let asked = clamp_int(g(&lease, "prefix_attempts"), 0.0, 1000000.0, 0.0);
        let unbound = only_address || dhcpv6_no_binding(&result, "ia_pd");
        if flag(&profile, "request_pd") && js::array(g(&result, "prefixes")).is_empty() && (unbound || asked > 0.0) {
            let soon = now() + dhcpv6_retry_delay_ms(&js::num(asked + 1.0));
            let renew = normalize_timestamp_ms(g(&result, "renew_at_ms"), 0.0);
            if renew == 0.0 || renew > soon {
                result["renew_at_ms"] = js::num(soon);
                result["renew_at"] = json!(iso_at(soon));
            }
            result["prefix_attempts"] = js::num(asked + 1.0);
        }
        result["phase"] = json!(match mode {
            "renew" => "renew_reply",
            "rebind" => "rebind_reply",
            _ => "reply",
        });
        for (key, value) in [("next_retry_at_ms", json!(0)), ("next_retry_at", json!("")), ("last_renew_error", json!("")), ("renew_attempts", json!(0)),
            ("rebind_attempts", json!(0)), ("reacquire_attempts", json!(0))]
        {
            result[key] = value;
        }
        let mut updated = merge(&session, &json!({"dhcpv6_pd": result, "updated_at": iso_now()}));
        self.res_set("sessions", "last", &updated)?;
        let link = self.publish_wan_link(&profile, &updated)?;
        let sync = g(&link, "wan_core_sync");
        let synced = truthy(sync) && s(sync, "status") == "synced" && flag(sync, "applied");
        if flag(&profile, "wan_core_required") && !synced {
            updated["dhcpv6_pd"]["wan_core_sync_error"] = if truthy(sync) {
                js::first(&[g(sync, "error"), g(sync, "reason"), g(sync, "status"), &json!("WAN core sync failed")]).clone()
            } else {
                json!("WAN core sync failed")
            };
            self.res_set("sessions", "last", &updated)?;
        }
        self.arm_dhcpv6_lease(&profile, &updated)
    }

    fn renew_dhcpv6_lease(&self, profile: &Value, session: &Value, mode: &str) -> Result<Value> {
        let previous = js::or(g(session, "dhcpv6_pd"), &json!({})).clone();
        let client_id = if truthy(g(&previous, "client_id")) {
            js::string(&previous["client_id"])
        } else {
            dhcpv6_client_id_value(&js::string(js::first(&[g(session, "local_mac"), g(profile, "mac_address"), &json!("02:00:00:00:00:01")])))?
        };
        let server_id = js::string(js::or(g(&previous, "server_id"), &json!("")));
        let mut mode = mode.to_string();
        if mode == "renew" && server_id.is_empty() {
            mode = "rebind".to_string();
        }
        if !truthy(g(&previous, "ia_na_hex")) && !truthy(g(&previous, "ia_pd_hex")) {
            bail!("DHCPv6 lease has no IA binding to renew");
        }
        let xid = self.random_hex(3)?;
        let ia_na = js::string(js::or(g(&previous, "ia_na_hex"), &json!("")));
        let mut ia_pd = js::string(js::or(g(&previous, "ia_pd_hex"), &json!("")));
        if ia_pd.is_empty() && flag(profile, "request_pd") {
            // The provider had no prefix so far. One that has some again says
            // so only when asked (RFC 8415, 18.2.4).
            ia_pd = format!("{}{}{}", u32hex(num(profile, "dhcpv6_iaid") as u64), u32hex(0), u32hex(0));
        }
        let request = if mode == "renew" {
            // A server that makes no new binding in a renewal has said so the
            // last time, and makes one when requested (RFC 8415, 18.2.10.1).
            let unbound = !ia_pd.is_empty() && !truthy(g(&previous, "ia_pd_hex")) && dhcpv6_no_binding(&previous, "ia_pd");
            let message = if unbound { DHCPV6_REQUEST } else { DHCPV6_RENEW };
            dhcpv6_stateful_request(message, &xid, &client_id, &server_id, &ia_na, &ia_pd)
        } else {
            dhcpv6_stateful_request(DHCPV6_REBIND, &xid, &client_id, "", &ia_na, &ia_pd)
        };
        let src = if truthy(g(&previous, "source_address")) {
            js::string(&previous["source_address"])
        } else {
            let iid = if s(profile, "ipv6_iid").is_empty() { self.random_hex(8)? } else { s(profile, "ipv6_iid") };
            link_local_from_iid(&iid)?
        };
        let Some(frame) = self.exchange_dhcpv6(profile, &s(session, "ac_mac"), num(session, "session_id") as u64, &src, "ff02::1:2", &request, &xid)? else {
            return Ok(json!({"phase": format!("{mode}_timeout"), "transaction_id": xid}));
        };
        let reply = match crate::session::parse_dhcpv6_reply_frame(&frame, &xid)? {
            Err(error) => return Ok(error),
            Ok(reply) => reply,
        };
        if reply.message_type != DHCPV6_REPLY {
            return Ok(json!({"phase": format!("{mode}_unexpected_message"), "message_type": reply.message_type, "transaction_id": xid}));
        }
        if let Some((code, message)) = dhcpv6_top_level_status(&reply.options) {
            if code != 0 {
                return Ok(json!({"phase": format!("{mode}_status_error"), "status_code": code, "status_message": message, "transaction_id": xid}));
            }
        }
        let leased = dhcpv6_lease_data(&reply.options);
        let has_addresses = !js::array(&leased["addresses"]).is_empty();
        let has_prefixes = !js::array(&leased["prefixes"]).is_empty();
        let reply_server = first_dhcpv6_option_hex(&reply.options, DHCPV6_OPT_SERVERID);
        let dns = if js::array(&leased["dns_servers"]).is_empty() { js::or(g(&previous, "dns_servers"), &json!([])).clone() } else { leased["dns_servers"].clone() };
        let result = json!({"phase": format!("{mode}_reply"), "transaction_id": xid, "server_id": if reply_server.is_empty() { server_id } else { reply_server },
            "client_id": client_id, "iaid": profile.get("dhcpv6_iaid"), "source_address": src, "address": js::or(g(&leased, "address"), &json!("")),
            "addresses": leased["addresses"], "prefix": js::or(g(&leased, "prefix"), &json!("")), "prefixes": leased["prefixes"], "dns_servers": dns,
            "ia_na_hex": if has_addresses { leased["ia_na_hex"].clone() } else { json!("") }, "ia_pd_hex": if has_prefixes { leased["ia_pd_hex"].clone() } else { json!("") },
            "ia_states": leased["ia_states"], "ia_statuses": merge_by_type(&leased["ia_statuses"], g(&previous, "ia_statuses")), "renewed_at": iso_now()});
        let mut result = stamp_dhcpv6_lease(result, now());
        crate::session::annotate_dhcpv6_partial_binding(profile, &mut result);
        if !crate::session::dhcpv6_iaids_match(profile, &result["ia_states"]) {
            return Ok(json!({"phase": format!("{mode}_iaid_mismatch"), "transaction_id": xid}));
        }
        Ok(result)
    }

    fn record_dhcpv6_lease_failure(&self, profile: Option<&Value>, session: &Value, mode: &str, message: &str) -> Result<()> {
        if !truthy(session) {
            return Ok(());
        }
        let loaded;
        let profile = match profile {
            Some(profile) => profile,
            None => match self.load_profile(&json!({"profile_key": js::first(&[g(session, "profile_key"), g(session, "wan_id"), &json!("default")])})) {
                Ok(profile) => {
                    loaded = profile;
                    &loaded
                }
                Err(_) => {
                    self.info(&format!("DHCPv6 lease retry deferred: {message}"));
                    return Ok(());
                }
            },
        };
        let now_ms = now();
        let mut lease = merge(js::or(g(session, "dhcpv6_pd"), &json!({})), &json!({"phase": format!("{mode}_retry"), "last_renew_error": message, "last_renew_error_at": iso_at(now_ms)}));
        let counter = match mode {
            "renew" => "renew_attempts",
            "rebind" => "rebind_attempts",
            _ => "reacquire_attempts",
        };
        lease[counter] = js::num(clamp_int(g(&lease, counter), 0.0, 1000000.0, 0.0) + 1.0);
        let expires = normalize_timestamp_ms(g(&lease, "expires_at_ms"), 0.0);
        // One without a deadline was never confirmed: versions before 1.13.12
        // stored what was only offered. Refused now, it is no lease.
        let unconfirmed = expires == 0.0 && matches!(mode, "renew" | "rebind") && dhcpv6_lease_has_binding(&lease) && !dhcpv6_lease_never_ends(&lease);
        if unconfirmed || (expires > 0.0 && now_ms >= expires) {
            lease = expired_dhcpv6_lease(&lease, message);
        }
        let mut retry_at = now_ms + dhcpv6_retry_delay_ms(g(&lease, counter));
        let boundary = if mode == "renew" { normalize_timestamp_ms(g(&lease, "rebind_at_ms"), 0.0) } else { normalize_timestamp_ms(g(&lease, "expires_at_ms"), 0.0) };
        if boundary > now_ms && retry_at > boundary {
            retry_at = boundary;
        }
        lease["next_retry_at_ms"] = js::num(retry_at);
        lease["next_retry_at"] = json!(iso_at(retry_at));
        let updated = merge(session, &json!({"dhcpv6_pd": lease, "updated_at": iso_now()}));
        self.res_set("sessions", "last", &updated)?;
        if !dhcpv6_lease_has_binding(&updated["dhcpv6_pd"]) {
            self.publish_wan_link(profile, &updated)?;
        }
        self.arm_dhcpv6_lease(profile, &updated)
    }

    // -------------------------------------------------------- keepalive

    pub fn service_lcp_echo_timer(&self, payload: &Value) -> Result<()> {
        self.service_lcp_echo(payload, None)
    }

    /// One keepalive tick on the host. `local` is what a worker tick handed
    /// over (onWake): its echo result, if it got one, stands for this
    /// tick's echo.
    fn service_lcp_echo(&self, payload: &Value, local: Option<&Value>) -> Result<()> {
        if !self.session_timer_is_current(payload)? {
            if local.is_some() {
                self.drop_stale_worker_keepalive(payload)?;
            }
            return Ok(());
        }
        let local_result = local.map(|outcome| g(outcome, "result")).filter(|result| truthy(result)).cloned();
        let local_mark = local.map(|outcome| s(outcome, "mark")).unwrap_or_default();
        if let Some(result) = &local_result {
            // A healthy worker tick whose record is due: write it and set
            // the worker timer again, from the payload it ran with.
            if s(result, "phase") == "keepalive_ok" && clamp_int(g(payload, "keepalive_failures"), 0.0, 1000000.0, 0.0) == 0.0 {
                let (write, mut next) = keepalive_record_plan(payload, result, now());
                set_rx_mark(&mut next, &local_mark);
                self.arm_worker_keepalive(&next)?;
                return if write { self.res_set("sessions", "keepalive", result) } else { Ok(()) };
            }
        }
        let mut profile = self.load_profile(payload)?;
        let session_id = clamp_int(g(payload, "session_id"), 1.0, 65535.0, 0.0) as u64;
        let peer = mac_text(js::first(&[g(payload, "ac_mac"), g(payload, "peer_mac"), &json!("")]))?;
        if session_id == 0 || peer.is_empty() {
            bail!("lcp_echo timer requires session_id and ac_mac");
        }
        let adaptive = flag(&profile, "keepalive_adaptive");
        if adaptive && local_result.is_none() {
            // Anything the peer sent since the last tick shows the link is up:
            // no echo, which a full uplink would delay into a false failure.
            let previous = s(payload, "keepalive_rx_mark");
            if let Some(mark) = self.peer_activity_mark() {
                if !previous.is_empty() && previous != mark {
                    let result = crate::base_result(&profile, "keepalive_ok", json!({"session_id": session_id, "ac_mac": peer,
                        "liveness": "peer_traffic", "keepalive_failures": 0, "keepalive_failure_threshold": profile["keepalive_failure_threshold"],
                        "keepalive_failure_grace_ms": profile["keepalive_failure_grace_ms"]}));
                    let (write, session) = keepalive_record_plan(payload, &result, now());
                    self.arm_keepalive_marked(&profile, &session, 0.0, 0.0, &mark)?;
                    return if write { self.res_set("sessions", "keepalive", &result) } else { Ok(()) };
                }
            }
        }
        let (mut result, mark) = match local_result {
            Some(result) => (result, local_mark),
            None => {
                let result = match self.prepare_l2_identity(&mut profile).and_then(|_| self.send_lcp_echo(&profile, &peer, session_id)) {
                    Ok(result) => result,
                    Err(err) => crate::base_result(&profile, "keepalive_error", json!({"session_id": session_id, "ac_mac": peer, "message": error_message(&err)})),
                };
                if !self.session_timer_is_current(payload)? {
                    return Ok(());
                }
                // Taken after the exchange, so our own echo's reply does not
                // count as traffic at the next tick.
                let mark = if adaptive { self.peer_activity_mark().unwrap_or_default() } else { String::new() };
                (result, mark)
            }
        };
        let mut failures = clamp_int(g(payload, "keepalive_failures"), 0.0, 1000000.0, 0.0);
        let threshold = num(&profile, "keepalive_failure_threshold");
        let grace = num(&profile, "keepalive_failure_grace_ms");
        // The failure paths write every outcome and drop the record note.
        let (_, unnoted) = keepalive_record_plan(payload, &Value::Null, 0.0);
        if s(&result, "phase") == "keepalive_ok" {
            result["keepalive_failures"] = json!(0);
            result["keepalive_failure_threshold"] = profile["keepalive_failure_threshold"].clone();
            result["keepalive_failure_grace_ms"] = profile["keepalive_failure_grace_ms"].clone();
            let (write, session) = keepalive_record_plan(payload, &result, now());
            self.arm_keepalive_marked(&profile, &session, 0.0, 0.0, &mark)?;
            if !write {
                return Ok(());
            }
        } else {
            let payload = &unnoted;
            let now_ms = now();
            let started = keepalive_failure_started_ms(payload, now_ms);
            failures += 1.0;
            let elapsed = (now_ms - started).max(0.0);
            result["keepalive_failures"] = js::num(failures);
            result["keepalive_failure_threshold"] = profile["keepalive_failure_threshold"].clone();
            result["keepalive_failure_started_at"] = json!(iso_at(started));
            result["keepalive_failure_elapsed_ms"] = js::num(elapsed);
            result["keepalive_failure_grace_ms"] = profile["keepalive_failure_grace_ms"].clone();
            result["keepalive_grace_remaining_ms"] = js::num((grace - elapsed).max(0.0));
            if failures >= threshold && elapsed >= grace {
                let confirmation = self.confirm_lcp_echo(&profile, &peer, session_id);
                if s(&confirmation, "phase") == "keepalive_ok" {
                    result = merge(&confirmation, &json!({"keepalive_failures": 0, "keepalive_failure_threshold": profile["keepalive_failure_threshold"],
                        "keepalive_failure_grace_ms": profile["keepalive_failure_grace_ms"], "keepalive_confirmation": "recovered",
                        "keepalive_recovered_after_failures": js::num(failures)}));
                    self.arm_keepalive_marked(&profile, payload, 0.0, 0.0, &mark)?;
                } else {
                    result = merge(&result, &json!({"phase": confirmation["phase"], "keepalive_confirmation": confirmation,
                        "keepalive_confirm_timeout_ms": profile["keepalive_confirm_timeout_ms"]}));
                    if flag(&profile, "auto_redial") {
                        result = self.redial_after_keepalive_failure(&mut profile, &result, payload)?;
                    } else if flag(&profile, "redial_clear_tunnel") {
                        self.timer_clear("lcp_echo")?;
                        self.timer_clear(DHCPV6_LEASE_TIMER)?;
                        self.clear_tunnel_config()?;
                        // Nothing dials this session again on its own, and
                        // nobody takes it for one that is up.
                        if let Some(last) = self.res_data("sessions", "last")? {
                            let down = merge(&last, &json!({"phase": result["phase"], "lcp_ready": false, "tunnel_installed": false, "updated_at": iso_now()}));
                            self.res_set("sessions", "last", &down)?;
                        }
                        self.mark_wan_link_down(&profile, payload, &s(&result, "phase"))?;
                    } else {
                        self.arm_keepalive_marked(&profile, payload, failures, started, &mark)?;
                    }
                }
            } else {
                self.arm_keepalive_marked(&profile, payload, failures, started, &mark)?;
            }
        }
        self.res_set("sessions", "keepalive", &result)
    }

    // -------------------------------------------------------- redial

    fn redial_after_keepalive_failure(&self, profile: &mut Value, keepalive: &Value, previous: &Value) -> Result<Value> {
        for name in ["lcp_echo", "session_control", REDIAL_RETRY_TIMER, DHCPV6_LEASE_TIMER] {
            self.timer_clear(name)?;
        }
        let mut base = merge(keepalive, &json!({"redial_attempted": true, "redial_started_at": iso_now(),
            "redial_trigger": js::or(g(keepalive, "phase"), &json!("keepalive_timeout"))}));
        if flag(profile, "redial_send_padt") {
            let peer = mac_text(js::or(g(previous, "ac_mac"), &json!("")));
            let id = clamp_int(g(previous, "session_id"), 1.0, 65535.0, 0.0) as u64;
            let outcome = peer.and_then(|peer| {
                if !peer.is_empty() && id != 0 {
                    self.send_padt(profile, &peer, id, 0.0)?;
                    return Ok(true);
                }
                Ok(false)
            });
            match outcome {
                Ok(true) => base["previous_session_padt_sent"] = json!(true),
                Ok(false) => {}
                Err(err) => base["previous_session_close_error"] = json!(error_message(&err)),
            }
        }
        if flag(profile, "redial_clear_tunnel") {
            self.clear_tunnel_config()?;
        }
        self.mark_wan_link_down(profile, if truthy(previous) { previous } else { &Value::Null }, "redial_wait")?;
        let waiting = self.schedule_redial_retry(profile, &base, 1.0)?;
        self.record_redial_status(&waiting, &Value::Null)?;
        self.record_redial_diagnostic(&waiting)?;
        Ok(waiting)
    }

    pub fn service_redial_retry_timer(&self, payload: &Value) -> Result<()> {
        if !self.redial_timer_is_current(payload)? {
            return Ok(());
        }
        let mut profile = self.load_profile(payload)?;
        let attempt = clamp_int(g(payload, "redial_attempt"), 1.0, 1000000.0, 1.0);
        let base = json!({"phase": "redialing", "profile_key": profile["profile_key"], "interface": profile["interface"], "mac_mode": profile["mac_mode"],
            "mac_address": js::or(g(&profile, "mac_address"), &json!("")), "service": profile["service"], "auth": profile["auth"], "redial_attempted": true,
            "redial_attempt": js::num(attempt), "redial_generation": timer_generation(g(payload, "redial_generation")),
            "redial_trigger": text(js::or(g(payload, "redial_trigger"), &json!("retry"))),
            "redial_started_at": text(&if truthy(g(payload, "redial_started_at")) { payload["redial_started_at"].clone() } else { json!(iso_now()) }),
            "updated_at": iso_now()});
        let result = self.attempt_redial(&mut profile, &base, attempt)?;
        self.res_set("sessions", "keepalive", &result)?;
        self.record_redial_diagnostic(&result)
    }

    fn attempt_redial(&self, profile: &mut Value, base: &Value, attempt: f64) -> Result<Value> {
        let mut session = Value::Null;
        let outcome = (|| -> Result<Value> {
            self.prepare_l2_identity(profile)?;
            profile["send_padt"] = json!(false);
            session = self.probe_session(profile)?;
            if !truthy(&session) || !truthy(g(&session, "session_id")) || !flag(&session, "lcp_ready") {
                bail!("{}", session_failure(&session));
            }
            let recorded = self.record_session(profile, session.clone())?.1;
            session = recorded.clone();
            self.arm_session_control(profile, &recorded)?;
            self.arm_keepalive(profile, &recorded, 0.0, 0.0)?;
            self.arm_dhcpv6_lease(profile, &recorded)?;
            self.timer_clear(REDIAL_RETRY_TIMER)?;
            Ok(merge(base, &json!({"phase": "redial_ok", "redial_phase": js::or(g(&recorded, "phase"), &json!("unknown")),
                "redial_session_id": js::or(g(&recorded, "session_id"), &json!(0)), "redial_tunnel_installed": flag(&recorded, "tunnel_installed"),
                "redial_updated_at": iso_now()})))
        })();
        match outcome {
            Ok(result) => Ok(result),
            Err(err) => {
                let mut cleanup = self.cleanup_failed_redial_session(profile, &session);
                if let Err(clear) = self.clear_tunnel_config() {
                    cleanup = append_error(&cleanup, &format!("clear tunnel: {}", error_message(&clear)));
                }
                self.mark_wan_link_down(profile, if truthy(&session) { &session } else { &Value::Null }, "redial_retry")?;
                let failed = merge(base, &json!({"phase": "redial_retry", "redial_attempt": js::num(attempt),
                    "redial_phase": if truthy(&session) && truthy(g(&session, "phase")) { session["phase"].clone() } else { json!("error") },
                    "redial_error": error_message(&err), "redial_cleanup_error": cleanup, "redial_updated_at": iso_now()}));
                let waiting = self.schedule_redial_retry(profile, &failed, attempt + 1.0)?;
                self.record_redial_status(&waiting, &session)?;
                Ok(waiting)
            }
        }
    }

    /// The dial of a session that is wanted failed: the redial timer goes on
    /// with it, from this `attempt`.
    pub(crate) fn redial_later(&self, profile: &Value, error: &str, attempt: f64) -> Result<()> {
        for name in ["lcp_echo", "session_control", DHCPV6_LEASE_TIMER] {
            self.timer_clear(name)?;
        }
        self.clear_tunnel_config()?;
        self.persist_runtime_profile(profile)?;
        // The record may still be of the session before this dial, or of
        // another profile's.
        let mut base = crate::base_result(profile, "redial_wait", json!({"redial_attempted": true, "redial_trigger": "dial_failed",
            "redial_started_at": iso_now(), "redial_error": error}));
        self.take_left_open_along(&mut base)?;
        let waiting = self.schedule_redial_retry(profile, &base, attempt.max(1.0))?;
        self.res_set("sessions", "last", &base)?;
        self.record_redial_status(&waiting, &Value::Null)?;
        self.record_redial_diagnostic(&waiting)?;
        self.res_set("sessions", "keepalive", &waiting)?;
        self.mark_wan_link_down(profile, &Value::Null, "redial_wait")
    }

    pub(crate) fn cleanup_failed_redial_session(&self, profile: &Value, session: &Value) -> String {
        if !truthy(session) || !truthy(g(session, "session_id")) || !truthy(g(session, "ac_mac")) || flag(session, "padt_sent") {
            return String::new();
        }
        match self.send_padt(profile, &s(session, "ac_mac"), num(session, "session_id") as u64, 0.0) {
            Ok(_) => String::new(),
            Err(err) => format!("close failed session: {}", error_message(&err)),
        }
    }

    fn schedule_redial_retry(&self, profile: &Value, result: &Value, attempt: f64) -> Result<Value> {
        let generation = timer_generation(g(result, "redial_generation"));
        let result = merge(if truthy(result) { result } else { &Value::Null }, &json!({"desired_state": "up",
            "redial_generation": if generation.is_empty() { self.new_timer_generation()? } else { generation }}));
        let exponent = (attempt - 1.0).clamp(0.0, 16.0);
        let delay = num(profile, "redial_retry_max_ms").min(num(profile, "redial_retry_initial_ms") * 2f64.powf(exponent));
        let mut payload = keepalive_timer_payload(profile, &json!({}), 0.0, 0.0);
        payload["redial_attempt"] = js::num(attempt);
        payload["redial_generation"] = json!(timer_generation(g(&result, "redial_generation")));
        payload["redial_trigger"] = json!(text(js::or(g(&result, "redial_trigger"), &json!("retry"))));
        payload["redial_started_at"] = json!(text(&if truthy(g(&result, "redial_started_at")) { result["redial_started_at"].clone() } else { json!(iso_now()) }));
        self.timer_timeout(REDIAL_RETRY_TIMER, delay, &payload)?;
        Ok(merge(&result, &json!({"phase": "redial_wait", "redial_attempt": js::num((attempt - 1.0).max(0.0)), "redial_next_attempt": js::num(attempt),
            "redial_retry_in_ms": js::num(delay), "updated_at": iso_now()})))
    }

    fn record_redial_status(&self, result: &Value, session: &Value) -> Result<()> {
        let previous = self.res_data("sessions", "last")?.unwrap_or(json!({}));
        let mut status = merge(&previous, &json!({"phase": result.get("phase"), "lcp_ready": false, "tunnel_installed": false, "redial_attempted": true,
            "desired_state": "up", "redial_generation": timer_generation(g(result, "redial_generation")),
            "redial_attempt": js::or(g(result, "redial_attempt"), &json!(0)), "redial_next_attempt": js::or(g(result, "redial_next_attempt"), &json!(0)),
            "redial_retry_in_ms": js::or(g(result, "redial_retry_in_ms"), &json!(0)), "redial_error": js::or(g(result, "redial_error"), &json!("")),
            "redial_phase": js::or(g(result, "redial_phase"), &json!("")), "updated_at": iso_now()}));
        if truthy(session) && truthy(g(session, "message")) {
            status["message"] = session["message"].clone();
        }
        self.res_set("sessions", "last", &status)
    }

    fn record_redial_diagnostic(&self, result: &Value) -> Result<()> {
        let previous = self.res_data("sessions", "redial_last")?.unwrap_or(json!({}));
        let c = |v: &Value, key: &str, max: f64| clamp_int(g(v, key), 0.0, max, 0.0);
        // A peer termination starts a sequence even when kicks in a row
        // start it at a later attempt.
        let starting = (c(result, "redial_attempt", 1000000.0) == 0.0 && c(result, "redial_next_attempt", 1000000.0) == 1.0)
            || truthy(g(result, "peer_termination"));
        let pick = |values: &[&Value]| text(js::first(values));
        self.res_set("sessions", "redial_last", &json!({
            "count": js::num(c(&previous, "count", 1000000.0) + if starting { 1.0 } else { 0.0 }),
            "phase": text(js::or(g(result, "phase"), &json!("unknown"))),
            "trigger": pick(&[g(result, "redial_trigger"), g(&previous, "trigger"), &json!("")]),
            "attempt": js::num(c(result, "redial_attempt", 1000000.0)), "next_attempt": js::num(c(result, "redial_next_attempt", 1000000.0)),
            "retry_in_ms": js::num(c(result, "redial_retry_in_ms", 3600000.0)),
            "session_id": js::num(clamp_int(js::or(g(result, "redial_session_id"), g(result, "session_id")), 0.0, 65535.0, 0.0)),
            "error": text(js::or(g(result, "redial_error"), &json!(""))),
            "started_at": pick(&[g(result, "redial_started_at"), g(&previous, "started_at"), &json!("")]),
            "updated_at": text(&if truthy(js::or(g(result, "redial_updated_at"), g(result, "updated_at"))) {
                js::or(g(result, "redial_updated_at"), g(result, "updated_at")).clone()
            } else {
                json!(iso_now())
            }),
        }))
    }
}
