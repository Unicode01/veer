//! Health probing (`net.icmp.ping` / TCP / HTTP / link) and hysteresis state
//! machine for `plugins/multiwan`.
//!
//! Network probes execute inside dispatched worker invocations (`onProbeRun`)
//! so blocking network I/O never stalls the main control handler loop. ICMP
//! Echo uses the host-governed `net.icmp.ping` API (SDK contract 28,
//! `control.net_icmp.v1`), executed locally by the Linux worker under host
//! `net_access` enforcement.

use std::net::IpAddr;
use std::time::Instant;

use crate::monotonic_ms;

use veer_plugin::js::{self, get as g};
use veer_plugin::{json, Host, Value};

use crate::config::{parse_tcp_target, text};

/// The longest a probe job may take over all its targets. The host stops a
/// handler after 20 s, and a job that is stopped reports nothing.
pub const PROBE_BUDGET_MS: u64 = 15_000;
/// The host takes no shorter wait for a ping.
const MIN_TIMEOUT_MS: u64 = 200;

/// How long the job of a WAN with that many targets may take.
pub fn probe_budget_ms(timeout_ms: u64, targets: usize) -> u64 {
    timeout_ms.saturating_mul(targets.max(1) as u64).clamp(MIN_TIMEOUT_MS, PROBE_BUDGET_MS)
}

/// Outcome of a single WAN health probe run (across 1..=4 targets, ANY-pass).
#[derive(Clone, Debug, PartialEq)]
pub struct ProbeOutcome {
    pub ok: bool,
    pub rtt_ms: Option<u64>,
    pub target: String,
    pub reason: String,
    pub error: String,
    pub checked_at: u64,
}

pub fn classify_error(err: &str) -> &'static str {
    let lower = err.to_lowercase();
    if lower.contains("timeout") || lower.contains("timed out") || lower.contains("deadline") {
        "timeout"
    } else if lower.contains("dns") || lower.contains("lookup") || lower.contains("no such host") {
        "dns"
    } else if lower.contains("tls") || lower.contains("certificate") || lower.contains("x509") {
        "tls"
    } else if lower.contains("status") {
        "http_status"
    } else if lower.contains("link") || lower.contains("down") {
        "link_down"
    } else if lower.contains("icmp") || lower.contains("unreachable") {
        "icmp"
    } else {
        "connect"
    }
}

fn probe_icmp_target(
    host: &Host,
    interface: &str,
    source_ip: &str,
    target: &str,
    timeout_ms: u64,
) -> std::result::Result<u64, String> {
    let target_ip: IpAddr = target
        .parse()
        .map_err(|_| format!("invalid ping target: {target}"))?;
    let mut req = json!({
        "interface": interface,
        "remote_ip": target_ip.to_string(),
        "count": 1,
        "timeout_ms": timeout_ms.clamp(200, 15000),
    });
    // Per docs/PLUGIN.md, local_ip must match the address family of remote_ip.
    if !source_ip.is_empty() {
        if let Ok(local_ip) = source_ip.parse::<IpAddr>() {
            if local_ip.is_ipv4() == target_ip.is_ipv4() {
                req["local_ip"] = json!(local_ip.to_string());
            }
        }
    }
    let started = Instant::now();
    let resp = host
        .call("net.icmp.ping", json!([req]))
        .map_err(|e| e.to_string())?;
    let received = js::number(g(&resp, "received")) as u64;
    if received >= 1 {
        let rtt_us = js::number(js::or(g(&resp, "rtt_avg_us"), g(&resp, "rtt_min_us"))) as u64;
        let rtt_ms = if rtt_us > 0 {
            ((rtt_us + 500) / 1000).max(1)
        } else {
            started.elapsed().as_millis().max(1) as u64
        };
        return Ok(rtt_ms);
    }
    let top_err = text(&resp, "error");
    if !top_err.is_empty() {
        return Err(top_err.to_string());
    }
    for probe in js::array(g(&resp, "probes")) {
        let perr = text(&probe, "error");
        if !perr.is_empty() {
            return Err(perr.to_string());
        }
    }
    Err("icmp echo timeout".to_string())
}

fn probe_http_target(
    host: &Host,
    interface: &str,
    source_ip: &str,
    resolver_ip: &str,
    url: &str,
    expected_status: u64,
    timeout_ms: u64,
) -> std::result::Result<u64, String> {
    let mut req = json!({
        "method": "GET",
        "url": url,
        "interface": interface,
        "timeout_ms": timeout_ms,
        "max_response_bytes": 65536,
        "response_body": "hex",
        "follow_redirects": false,
    });
    if !source_ip.is_empty() {
        req["source_ip"] = json!(source_ip);
    }
    if !resolver_ip.is_empty() {
        req["resolver_ip"] = json!(resolver_ip);
    }
    let started = Instant::now();
    let resp = host
        .call("net.http.request", json!([req]))
        .map_err(|e| e.to_string())?;
    let status = js::number(g(&resp, "status_code")) as u64;
    let ok = if expected_status == 0 {
        (200..=399).contains(&status)
    } else {
        status == expected_status
    };
    if !ok {
        return Err(format!("unexpected HTTP status {status}"));
    }
    Ok(started.elapsed().as_millis().max(1) as u64)
}

fn resolve_tcp_ip(
    host: &Host,
    interface: &str,
    resolver_ip: &str,
    target_host: &str,
    timeout_ms: u64,
) -> std::result::Result<IpAddr, String> {
    if let Ok(ip) = target_host.parse::<IpAddr>() {
        return Ok(ip);
    }
    let mut opts = json!({
        "name": target_host,
        "type": "A",
        "interface": interface,
        "timeout_ms": timeout_ms,
    });
    if !resolver_ip.is_empty() {
        opts["resolver_ip"] = json!(resolver_ip);
    }
    let resp = host
        .call("net.dns.lookup", json!([opts]))
        .map_err(|e| format!("dns lookup failed: {e}"))?;
    let records = js::array(g(&resp, "records"));
    let mut addresses = records.iter().filter_map(|record| js::text(record).parse::<IpAddr>().ok());
    addresses.next().ok_or_else(|| format!("dns lookup returned no IP for {target_host}"))
}

fn probe_tcp_target(
    host: &Host,
    interface: &str,
    source_ip: &str,
    resolver_ip: &str,
    raw_target: &str,
    default_port: u16,
    timeout_ms: u64,
) -> std::result::Result<u64, String> {
    let parsed = parse_tcp_target(raw_target, default_port).map_err(|e| e.to_string())?;
    let begun = monotonic_ms();
    let ip = resolve_tcp_ip(host, interface, resolver_ip, &parsed.host, timeout_ms)?;
    // The name and the connection share the time of the target.
    let timeout_ms = timeout_ms.saturating_sub(monotonic_ms().saturating_sub(begun)).max(MIN_TIMEOUT_MS);
    let network = if ip.is_ipv6() { "tcp6" } else { "tcp4" };
    let mut req = json!({
        "network": network,
        "interface": interface,
        "remote_ip": ip.to_string(),
        "remote_port": parsed.port,
        "timeout_ms": timeout_ms,
        "no_delay": true,
    });
    if !source_ip.is_empty() && ip.is_ipv4() {
        req["local_ip"] = json!(source_ip);
    }
    let started = Instant::now();
    let open = host
        .call("net.socket.open", json!([req]))
        .map_err(|e| e.to_string())?;
    let rtt = started.elapsed().as_millis().max(1) as u64;
    let handle = g(&open, "handle").clone();
    if !handle.is_null() {
        let _ = host.call("net.socket.close", json!([{"handle": handle}]));
    }
    Ok(rtt)
}

/// Whether an interface can carry traffic: switched on and with a carrier. A
/// pulled cable leaves `up` as it is and shows in `oper_state` only; links
/// without a carrier of their own (TUN, PPP, dummy) say "unknown" there.
pub fn link_usable(link: &Value) -> bool {
    js::is_true(g(link, "up")) && !matches!(text(link, "oper_state"), "down" | "lower-layer-down" | "not-present")
}

fn probe_link(host: &Host, interface: &str) -> std::result::Result<u64, String> {
    let link = host
        .call("net.link.get", json!([interface]))
        .map_err(|e| format!("link check failed: {e}"))?;
    if link_usable(&link) {
        Ok(1)
    } else {
        Err(format!("link {interface} is down"))
    }
}

/// Runs a probe job payload in the dispatched worker context.
/// Stops at the first reachable target (ANY-pass semantics).
pub fn execute_probe_job(host: &Host, job: &Value, checked_at: u64) -> ProbeOutcome {
    let mode = text(job, "probe_mode");
    let interface = text(job, "interface");
    let source_ip = text(job, "source_ip");
    let resolver_ip = text(job, "resolver_ip");
    let timeout_ms = (js::number(g(job, "timeout_ms")) as u64).max(200);
    let probe_port = (js::number(g(job, "probe_port")) as u16).max(1);
    let expected_status = js::number(g(job, "expected_status")) as u64;

    if interface.is_empty() {
        return ProbeOutcome {
            ok: false,
            rtt_ms: None,
            target: String::new(),
            reason: "link_down".to_string(),
            error: "WAN interface is not resolved".to_string(),
            checked_at,
        };
    }

    if mode == "link" {
        return match probe_link(host, interface) {
            Ok(rtt) => ProbeOutcome {
                ok: true,
                rtt_ms: Some(rtt),
                target: interface.to_string(),
                reason: "ok".to_string(),
                error: String::new(),
                checked_at,
            },
            Err(err) => ProbeOutcome {
                ok: false,
                rtt_ms: None,
                target: interface.to_string(),
                reason: "link_down".to_string(),
                error: err,
                checked_at,
            },
        };
    }

    // Check link presence first so we fail fast when carrier is absent.
    if let Ok(link) = host.call("net.link.get", json!([interface])) {
        if !link.is_null() && !link_usable(&link) {
            return ProbeOutcome {
                ok: false,
                rtt_ms: None,
                target: interface.to_string(),
                reason: "link_down".to_string(),
                error: format!("interface {interface} is down"),
                checked_at,
            };
        }
    }

    let targets: Vec<String> = js::array(g(job, "probe_targets"))
        .into_iter()
        .map(|v| js::string(&v))
        .filter(|s| !s.is_empty())
        .collect();

    if targets.is_empty() {
        return ProbeOutcome {
            ok: false,
            rtt_ms: None,
            target: String::new(),
            reason: "config".to_string(),
            error: "no probe targets configured".to_string(),
            checked_at,
        };
    }

    let begun = monotonic_ms();
    let mut last_err = String::new();
    let mut last_target = String::new();
    for (index, target) in targets.iter().enumerate() {
        // Every target gets its turn, however long the others took.
        let left = PROBE_BUDGET_MS.saturating_sub(monotonic_ms().saturating_sub(begun));
        let timeout_ms = timeout_ms.min(left / (targets.len() - index) as u64).max(MIN_TIMEOUT_MS);
        last_target = target.clone();
        let res = match mode {
            "ping" => probe_icmp_target(host, interface, source_ip, target, timeout_ms),
            "tcp" => probe_tcp_target(host, interface, source_ip, resolver_ip, target, probe_port, timeout_ms),
            "http" => probe_http_target(host, interface, source_ip, resolver_ip, target, expected_status, timeout_ms),
            other => Err(format!("unsupported probe mode: {other}")),
        };
        match res {
            Ok(rtt_ms) => {
                return ProbeOutcome {
                    ok: true,
                    rtt_ms: Some(rtt_ms),
                    target: target.clone(),
                    reason: "ok".to_string(),
                    error: String::new(),
                    checked_at,
                };
            }
            Err(err) => {
                last_err = err;
            }
        }
    }

    let reason = classify_error(&last_err).to_string();
    ProbeOutcome {
        ok: false,
        rtt_ms: None,
        target: last_target,
        reason,
        error: last_err,
        checked_at,
    }
}

/// Per-WAN live health tracking state (persisted in KV under `health_state`).
#[derive(Clone, Debug, PartialEq)]
pub struct WanHealth {
    /// Probed status: `"unknown"`, `"up"`, or `"down"`.
    pub state: String,
    /// Operator override: `"auto"`, `"up"`, or `"down"` (drain).
    pub override_mode: String,
    pub consecutive_ok: u64,
    pub consecutive_fail: u64,
    pub ewma_rtt_ms: Option<f64>,
    pub last_rtt_ms: Option<u64>,
    pub last_target: String,
    pub last_reason: String,
    pub last_error: String,
    pub last_checked_at: u64,
    pub last_transition_at: u64,
    pub total_probes: u64,
    pub total_failures: u64,
}

/// The room for the error of a check in the host's JSON: the other end writes
/// it, and an answer holds one for each line and event.
const ERROR_ROOM: usize = 200;

/// The bytes the host's JSON has for `text`.
pub fn json_len(text: &str) -> usize {
    text.chars().map(json_cost).sum()
}

fn json_cost(c: char) -> usize {
    match c {
        '&' | '<' | '>' => 6,
        '"' | '\\' => 2,
        c if c.is_control() => 6,
        c => c.len_utf8(),
    }
}

/// `text` on one line, as far as it fits into `room` bytes of JSON.
pub fn cut(text: &str, room: usize) -> String {
    let line = || text.chars().map(|c| if c.is_control() { ' ' } else { c });
    let mut used = 0;
    let fits = line().take_while(|c| {
        used += json_cost(*c);
        used <= room
    });
    let mut out: String = fits.collect();
    if out.chars().count() < line().count() {
        out.push('…');
    }
    out
}

pub fn cut_error(error: &str) -> String {
    cut(error, ERROR_ROOM)
}

impl Default for WanHealth {
    fn default() -> Self {
        Self {
            state: "unknown".to_string(),
            override_mode: "auto".to_string(),
            consecutive_ok: 0,
            consecutive_fail: 0,
            ewma_rtt_ms: None,
            last_rtt_ms: None,
            last_target: String::new(),
            last_reason: String::new(),
            last_error: String::new(),
            last_checked_at: 0,
            last_transition_at: 0,
            total_probes: 0,
            total_failures: 0,
        }
    }
}

impl WanHealth {
    pub fn from_json(v: &Value) -> Self {
        let mut h = Self::default();
        if !v.is_object() {
            return h;
        }
        let s = text(v, "state");
        if matches!(s, "unknown" | "up" | "down") {
            h.state = s.to_string();
        }
        let ov = text(v, "override_mode");
        if matches!(ov, "auto" | "up" | "down") {
            h.override_mode = ov.to_string();
        }
        h.consecutive_ok = js::number(g(v, "consecutive_ok")) as u64;
        h.consecutive_fail = js::number(g(v, "consecutive_fail")) as u64;
        if let Some(n) = g(v, "ewma_rtt_ms").as_f64() {
            if n.is_finite() && n >= 0.0 {
                h.ewma_rtt_ms = Some(n);
            }
        }
        if let Some(n) = g(v, "last_rtt_ms").as_u64() {
            h.last_rtt_ms = Some(n);
        }
        h.last_target = text(v, "last_target").to_string();
        h.last_reason = text(v, "last_reason").to_string();
        h.last_error = cut_error(text(v, "last_error"));
        h.last_checked_at = js::number(g(v, "last_checked_at")) as u64;
        h.last_transition_at = js::number(g(v, "last_transition_at")) as u64;
        h.total_probes = js::number(g(v, "total_probes")) as u64;
        h.total_failures = js::number(g(v, "total_failures")) as u64;
        h
    }

    pub fn to_json(&self) -> Value {
        json!({
            "state": self.state,
            "override_mode": self.override_mode,
            "consecutive_ok": self.consecutive_ok,
            "consecutive_fail": self.consecutive_fail,
            "ewma_rtt_ms": self.ewma_rtt_ms.map(|v| (v * 10.0).round() / 10.0),
            "last_rtt_ms": self.last_rtt_ms,
            "last_target": self.last_target,
            "last_reason": self.last_reason,
            "last_error": self.last_error,
            "last_checked_at": self.last_checked_at,
            "last_transition_at": self.last_transition_at,
            "total_probes": self.total_probes,
            "total_failures": self.total_failures,
        })
    }

    /// Effective routing eligibility considering override mode and interface carrier.
    pub fn effective_healthy(&self, link_up: bool) -> bool {
        match self.override_mode.as_str() {
            "up" => link_up,
            "down" => false,
            _ => link_up && self.state != "down",
        }
    }

    /// Applies one probe outcome with `rise` / `fall` hysteresis.
    /// Returns `Some((old_state, new_state))` when the probed state transitions.
    pub fn apply_outcome(&mut self, outcome: &ProbeOutcome, rise: u64, fall: u64) -> Option<(String, String)> {
        let prev_state = self.state.clone();
        self.total_probes = self.total_probes.saturating_add(1);
        self.last_checked_at = outcome.checked_at;
        self.last_target = outcome.target.clone();
        self.last_reason = outcome.reason.clone();
        self.last_error = cut_error(&outcome.error);

        if outcome.ok {
            self.consecutive_ok = self.consecutive_ok.saturating_add(1);
            self.consecutive_fail = 0;
            if let Some(rtt) = outcome.rtt_ms {
                self.last_rtt_ms = Some(rtt);
                self.ewma_rtt_ms = Some(match self.ewma_rtt_ms {
                    Some(prev) => prev * 0.7 + (rtt as f64) * 0.3,
                    None => rtt as f64,
                });
            }
            let needed = if self.state == "down" { rise.max(1) } else { 1 };
            if self.state != "up" && self.consecutive_ok >= needed {
                self.state = "up".to_string();
                self.last_transition_at = outcome.checked_at;
            }
        } else {
            self.total_failures = self.total_failures.saturating_add(1);
            self.consecutive_fail = self.consecutive_fail.saturating_add(1);
            self.consecutive_ok = 0;
            self.last_rtt_ms = None;
            let needed = fall.max(1);
            if self.state != "down" && self.consecutive_fail >= needed {
                self.state = "down".to_string();
                self.last_transition_at = outcome.checked_at;
            }
        }

        if self.state != prev_state {
            Some((prev_state, self.state.clone()))
        } else {
            None
        }
    }
}
