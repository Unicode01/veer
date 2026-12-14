//! Health probing (ping / TCP / HTTP / link) and hysteresis state machine
//! for `plugins/multiwan`.
//!
//! Network probes execute inside dispatched worker invocations (`onProbeRun`)
//! so blocking network I/O never stalls the main control handler loop.

use std::net::IpAddr;
use std::time::Instant;

use veer_plugin::js::{self, get as g};
use veer_plugin::{json, Host, Value};

use crate::config::{parse_tcp_target, text};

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

#[cfg(any(target_os = "linux", test))]
/// RFC 1071 16-bit one's complement Internet checksum.
pub fn icmp_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let (chunks, rem) = data.as_chunks::<2>();
    for chunk in chunks {
        sum += u16::from_be_bytes(*chunk) as u32;
    }
    if let Some(&byte) = rem.first() {
        sum += (byte as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[cfg(any(target_os = "linux", test))]
/// Builds an RFC 792 (IPv4 type=8) or RFC 4443 (IPv6 type=128) ICMP Echo Request.
pub fn build_icmp_echo_request(ipv6: bool, id: u16, seq: u16, payload: &[u8]) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(8 + payload.len());
    pkt.push(if ipv6 { 128 } else { 8 });
    pkt.push(0); // code
    pkt.extend_from_slice(&[0, 0]); // checksum placeholder
    pkt.extend_from_slice(&id.to_be_bytes());
    pkt.extend_from_slice(&seq.to_be_bytes());
    pkt.extend_from_slice(payload);
    if !ipv6 {
        let csum = icmp_checksum(&pkt);
        pkt[2..4].copy_from_slice(&csum.to_be_bytes());
    }
    pkt
}

#[cfg(any(target_os = "linux", test))]
/// Parses an ICMP Echo Reply packet and verifies type, code, sequence, and
/// (for raw sockets) identifier.
pub fn parse_icmp_echo_reply(
    buf: &[u8],
    ipv6: bool,
    is_raw_ipv4: bool,
    expect_id: Option<u16>,
    expect_seq: u16,
) -> bool {
    let icmp = if is_raw_ipv4 && !ipv6 {
        if buf.len() < 20 {
            return false;
        }
        let ihl = ((buf[0] & 0x0f) as usize) * 4;
        if ihl < 20 || buf.len() < ihl + 8 {
            return false;
        }
        &buf[ihl..]
    } else {
        if buf.len() < 8 {
            return false;
        }
        buf
    };
    let expected_type = if ipv6 { 129u8 } else { 0u8 };
    if icmp[0] != expected_type || icmp[1] != 0 {
        return false;
    }
    let id = u16::from_be_bytes([icmp[4], icmp[5]]);
    let seq = u16::from_be_bytes([icmp[6], icmp[7]]);
    if seq != expect_seq {
        return false;
    }
    if let Some(wanted) = expect_id {
        if id != wanted {
            return false;
        }
    }
    true
}

#[cfg(test)]
pub(crate) mod test_hooks {
    use std::cell::RefCell;

    pub type PingMockFn = Box<dyn Fn(&str, &str, &str, u64) -> std::result::Result<u64, String>>;

    thread_local! {
        static PING_MOCK: RefCell<Option<PingMockFn>> = RefCell::new(None);
    }

    pub fn set_ping_mock(mock: Option<PingMockFn>) {
        PING_MOCK.with(|cell| {
            *cell.borrow_mut() = mock;
        });
    }

    pub fn run_ping_mock(interface: &str, source_ip: &str, target: &str, timeout_ms: u64) -> std::result::Result<u64, String> {
        PING_MOCK.with(|cell| match cell.borrow().as_ref() {
            Some(f) => f(interface, source_ip, target, timeout_ms),
            None => Ok(12),
        })
    }
}

#[cfg(all(target_os = "linux", not(test)))]
fn execute_icmp_ping(interface: &str, source_ip: &str, target: &str, timeout_ms: u64) -> std::result::Result<u64, String> {
    use std::mem;
    use std::net::Ipv4Addr;
    use std::os::unix::io::RawFd;
    use std::time::Duration;

    struct FdGuard(RawFd);
    impl Drop for FdGuard {
        fn drop(&mut self) {
            if self.0 >= 0 {
                unsafe {
                    libc::close(self.0);
                }
            }
        }
    }

    let ip: IpAddr = target.parse().map_err(|_| format!("invalid ping target: {target}"))?;
    let ipv6 = ip.is_ipv6();
    let domain = if ipv6 { libc::AF_INET6 } else { libc::AF_INET };
    let proto = if ipv6 { libc::IPPROTO_ICMPV6 } else { libc::IPPROTO_ICMP };

    // Prefer unprivileged SOCK_DGRAM ICMP; fall back to SOCK_RAW when ping_group_range blocks DGRAM.
    let (fd_raw, is_raw) = unsafe {
        let dgram = libc::socket(domain, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, proto);
        if dgram >= 0 {
            (dgram, false)
        } else {
            let raw = libc::socket(domain, libc::SOCK_RAW | libc::SOCK_CLOEXEC, proto);
            if raw < 0 {
                return Err(format!("icmp socket failed: {}", std::io::Error::last_os_error()));
            }
            (raw, true)
        }
    };
    let fd = FdGuard(fd_raw);

    if !interface.is_empty() {
        let mut if_bytes = Vec::with_capacity(interface.len() + 1);
        if_bytes.extend_from_slice(interface.as_bytes());
        if_bytes.push(0);
        let rc = unsafe {
            libc::setsockopt(
                fd.0,
                libc::SOL_SOCKET,
                libc::SO_BINDTODEVICE,
                if_bytes.as_ptr() as *const libc::c_void,
                if_bytes.len() as libc::socklen_t,
            )
        };
        if rc != 0 {
            return Err(format!("bind interface {interface} failed: {}", std::io::Error::last_os_error()));
        }
    }

    if !source_ip.is_empty() && !ipv6 {
        if let Ok(src) = source_ip.parse::<Ipv4Addr>() {
            let mut sa: libc::sockaddr_in = unsafe { mem::zeroed() };
            sa.sin_family = libc::AF_INET as libc::sa_family_t;
            sa.sin_addr = libc::in_addr {
                s_addr: u32::from_ne_bytes(src.octets()),
            };
            let rc = unsafe {
                libc::bind(
                    fd.0,
                    (&sa as *const libc::sockaddr_in) as *const libc::sockaddr,
                    mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                )
            };
            if rc != 0 {
                return Err(format!("bind source {source_ip} failed: {}", std::io::Error::last_os_error()));
            }
        }
    }

    let timeout = Duration::from_millis(timeout_ms.max(200));
    let tv = libc::timeval {
        tv_sec: timeout.as_secs() as libc::time_t,
        tv_usec: timeout.subsec_micros() as libc::suseconds_t,
    };
    unsafe {
        let _ = libc::setsockopt(
            fd.0,
            libc::SOL_SOCKET,
            libc::SO_SNDTIMEO,
            (&tv as *const libc::timeval) as *const libc::c_void,
            mem::size_of::<libc::timeval>() as libc::socklen_t,
        );
    }

    let id = (std::process::id() & 0xffff) as u16;
    let seq = ((crate::now_ms() & 0xffff) as u16).max(1);
    let payload = b"veermwan";
    let packet = build_icmp_echo_request(ipv6, id, seq, payload);

    let start = Instant::now();
    let sent = match ip {
        IpAddr::V4(v4) => {
            let mut dst: libc::sockaddr_in = unsafe { mem::zeroed() };
            dst.sin_family = libc::AF_INET as libc::sa_family_t;
            dst.sin_addr = libc::in_addr {
                s_addr: u32::from_ne_bytes(v4.octets()),
            };
            unsafe {
                libc::sendto(
                    fd.0,
                    packet.as_ptr() as *const libc::c_void,
                    packet.len(),
                    0,
                    (&dst as *const libc::sockaddr_in) as *const libc::sockaddr,
                    mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                )
            }
        }
        IpAddr::V6(v6) => {
            let mut dst: libc::sockaddr_in6 = unsafe { mem::zeroed() };
            dst.sin6_family = libc::AF_INET6 as libc::sa_family_t;
            dst.sin6_addr = libc::in6_addr { s6_addr: v6.octets() };
            unsafe {
                libc::sendto(
                    fd.0,
                    packet.as_ptr() as *const libc::c_void,
                    packet.len(),
                    0,
                    (&dst as *const libc::sockaddr_in6) as *const libc::sockaddr,
                    mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
                )
            }
        }
    };
    if sent < 0 {
        return Err(format!("icmp send failed: {}", std::io::Error::last_os_error()));
    }

    let deadline = start + timeout;
    let mut recv_buf = [0u8; 512];
    loop {
        let now = Instant::now();
        if now >= deadline {
            return Err("timeout".to_string());
        }
        let remain = deadline.saturating_duration_since(now);
        let rtv = libc::timeval {
            tv_sec: remain.as_secs() as libc::time_t,
            tv_usec: remain.subsec_micros().max(1000) as libc::suseconds_t,
        };
        unsafe {
            let _ = libc::setsockopt(
                fd.0,
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                (&rtv as *const libc::timeval) as *const libc::c_void,
                mem::size_of::<libc::timeval>() as libc::socklen_t,
            );
        }
        let n = unsafe { libc::recv(fd.0, recv_buf.as_mut_ptr() as *mut libc::c_void, recv_buf.len(), 0) };
        if n < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            if err.kind() == std::io::ErrorKind::WouldBlock || err.kind() == std::io::ErrorKind::TimedOut {
                return Err("timeout".to_string());
            }
            return Err(format!("icmp recv failed: {err}"));
        }
        let expect_id = if is_raw { Some(id) } else { None };
        if parse_icmp_echo_reply(&recv_buf[..n as usize], ipv6, is_raw, expect_id, seq) {
            return Ok(start.elapsed().as_millis().max(1) as u64);
        }
    }
}

#[cfg(test)]
fn execute_icmp_ping(interface: &str, source_ip: &str, target: &str, timeout_ms: u64) -> std::result::Result<u64, String> {
    test_hooks::run_ping_mock(interface, source_ip, target, timeout_ms)
}

#[cfg(all(not(target_os = "linux"), not(test)))]
fn execute_icmp_ping(_interface: &str, _source_ip: &str, _target: &str, _timeout_ms: u64) -> std::result::Result<u64, String> {
    Err("ICMP ping socket requires Linux runtime".to_string())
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
    } else if lower.contains("icmp") {
        "icmp"
    } else {
        "connect"
    }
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
        "max_bytes": 4096,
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
    let status = js::number(g(&resp, "status")) as u64;
    let ok = if expected_status == 0 {
        (200..=399).contains(&status)
    } else {
        status == expected_status
    };
    if !ok {
        return Err(format!("unexpected HTTP status {status}"));
    }
    let reported = js::number(g(&resp, "elapsed_ms")) as u64;
    let rtt = if reported > 0 { reported } else { started.elapsed().as_millis().max(1) as u64 };
    Ok(rtt)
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
    for key in ["addresses", "records", "ips"] {
        for item in js::array(g(&resp, key)) {
            let raw = match &item {
                Value::String(s) => s.as_str(),
                Value::Object(_) => text(&item, "ip").max(text(&item, "address")).max(text(&item, "value")),
                _ => "",
            };
            if let Ok(ip) = raw.parse::<IpAddr>() {
                return Ok(ip);
            }
        }
    }
    Err(format!("dns lookup returned no IP for {target_host}"))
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
    let ip = resolve_tcp_ip(host, interface, resolver_ip, &parsed.host, timeout_ms)?;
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

fn probe_link(host: &Host, interface: &str) -> std::result::Result<u64, String> {
    let link = host
        .call("net.link.get", json!([{"name": interface}]))
        .map_err(|e| format!("link check failed: {e}"))?;
    if js::is_true(g(&link, "up")) {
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
    if let Ok(link) = host.call("net.link.get", json!([{"name": interface}])) {
        if !link.is_null() && !js::is_true(g(&link, "up")) {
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

    let mut last_err = String::new();
    let mut last_target = String::new();
    for target in &targets {
        last_target = target.clone();
        let res = match mode {
            "ping" => execute_icmp_ping(interface, source_ip, target, timeout_ms),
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
        h.last_error = text(v, "last_error").to_string();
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
        self.last_error = outcome.error.clone();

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
