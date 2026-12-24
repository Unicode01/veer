//! The service role and the cores' control API (DESIGN-V2.md §2.2, §2.3.4).
//!
//! A service profile runs a managed core for its listeners only: no slot,
//! WAN, TUN or tunnel adapter, just the process `vpn_<key>`. Its lease keeps
//! the plan, the controller port and the process generation; the repair
//! timers restart it through the same supervisor budget as an exit's core.
//!
//! Every managed Mihomo or sing-box core (exit or service) opens its control
//! API on 127.0.0.1 with a port from CONTROLLER_PORTS and a secret that
//! changes on each explicit apply (Secret `ctl_<key>`). The page reaches it
//! only through `core_api` / `core_api_call`, which forward a whitelisted
//! request over loopback; the secret never leaves the plugin.

use std::collections::BTreeSet;

use veer_plugin::js::{self, get as g, truthy};
use veer_plugin::{bail, json, Map, Result, Value};

use crate::{api_page, drivers, fail, files, flag, iface, inbounds, integer, is_str, now, own_link_name, process_summary, redact_keys, text, token, Ctx, Leases};

/// What the plugin reads of a control API answer: a core answers whole
/// lists (every connection, every rule), which api_page fits into one
/// bounded page result.
const API_FETCH_BYTES_LARGE: i64 = 8 << 20;
const API_FETCH_BYTES_LEGACY: i64 = 4 << 20;
/// Mihomo's home directory for a check of a configuration that reads no
/// uploaded files: geodata Mihomo downloads there stays for the next check.
const CHECK_DIR: &str = "/tmp/veer-vpn-check";
/// The live-node lookup behind a card: at most this many group hops, each a
/// small read that must answer quickly (inspect runs every 15 s while the page
/// is open).
const LIVE_NODE_HOPS: usize = 8;
const LIVE_NODE_BYTES: i64 = 1 << 20;
const LIVE_NODE_TIMEOUT_MS: i64 = 2000;
/// process.exec takes at most 64 KiB per request: its JSON, the escaped
/// configuration, the arguments and the file list.
const CHECK_MAX_BYTES: usize = 64 * 1024;

/// The size of a request as the host measures it: Go's JSON also escapes
/// `<`, `>` and `&` (`\u003c`, five bytes more each).
pub(crate) fn check_request_bytes(request: &Value) -> usize {
    let text = request.to_string();
    text.len() + 5 * text.matches(['<', '>', '&']).count()
}

/// The process.exec request of a core check. A configuration that reads
/// uploaded files (`files`: the rule sets and geodata, as process.start
/// places them) runs in a private directory the host fills with them and
/// removes after the check (control.exec.work_dir.v1): `-D`/`-d
/// {work_dir}` resolve `veer-rulesets/<name>` there, as the running core
/// does in its work directory. None when the host cannot place them. Any
/// other check runs as before. Xray reads no uploaded rule sets.
pub(crate) fn check_request(driver: &str, command: &Value, config: &str, files: &[Value], exec_work_dir: bool) -> Option<Value> {
    if !files.is_empty() && (!exec_work_dir || driver == "xray") {
        return None;
    }
    let work_dir = !files.is_empty();
    let args: Vec<&str> = match driver {
        "mihomo" => vec!["-t", "-d", if work_dir { "{work_dir}" } else { CHECK_DIR }, "-f", "/dev/stdin"],
        "xray" => vec!["run", "-test", "-format", "json", "-c", "stdin:"],
        _ if work_dir => vec!["check", "-c", "stdin", "-D", "{work_dir}"],
        _ => vec!["check", "-c", "stdin"],
    };
    let mut request = json!({"command": command, "args": args, "stdin": config, "timeout_ms": 15000});
    if work_dir {
        request["work_dir"] = json!(true);
        request["files"] = json!(files);
    }
    Some(request)
}

pub fn is_service(p: &Value) -> bool {
    text(p, "role") == "service"
}

pub fn ctl_secret(key: &str) -> String {
    format!("ctl_{key}")
}

/// Whether a plan's core gets a control API: managed Mihomo and sing-box,
/// unless the profile turned it off.
pub fn wants_controller(p: &Value) -> bool {
    matches!(text(p, "driver"), "mihomo" | "sing_box") && !js::is_false(g(p, "controller"))
}

/// What the API calls may do.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum Access {
    Read,
    /// A delay test or provider health check: GET, changes no setting.
    Probe,
    Write,
}

fn segments(raw: &Value) -> Result<Vec<String>> {
    let items: Vec<String> = match raw {
        Value::Array(items) => items.iter().map(js::string).collect(),
        Value::String(text) => text.trim_matches('/').split('/').map(str::to_string).collect(),
        _ => bail!("[core_api_denied] Path is required"),
    };
    if items.is_empty() || items.len() > 4 || items.iter().any(|s| s.is_empty() || s.len() > 256 || s.chars().any(|c| c.is_control())) {
        return Err(fail("core_api_denied", "Path is not allowed"));
    }
    Ok(items)
}

/// The whitelist: which method may reach which path, and what that does.
pub fn route(method: &str, path: &[String]) -> Option<Access> {
    let p: Vec<&str> = path.iter().map(String::as_str).collect();
    use Access::*;
    match (method, p.as_slice()) {
        ("GET", ["version"] | ["configs"] | ["proxies"] | ["proxies", _] | ["group"] | ["group", _] | ["rules"] | ["connections"]) => Some(Read),
        ("GET", ["providers", "proxies"] | ["providers", "proxies", _] | ["providers", "rules"]) => Some(Read),
        ("GET", ["proxies", _, "delay"] | ["group", _, "delay"] | ["providers", "proxies", _, "healthcheck"]) => Some(Probe),
        ("PUT", ["proxies", _] | ["providers", "proxies", _]) => Some(Write),
        ("DELETE", ["connections"] | ["connections", _]) => Some(Write),
        _ => None,
    }
}

/// A control API proxy type as the page names protocols (share links):
/// Mihomo says "Shadowsocks" or "URLTest", sing-box "shadowsocks" or "TUIC".
fn proxy_type(kind: &str) -> String {
    match kind.to_ascii_lowercase().as_str() {
        "shadowsocks" => "ss".into(),
        "urltest" => "url-test".into(),
        "loadbalance" => "load-balance".into(),
        "selector" => "select".into(),
        "block" => "reject".into(),
        other => other.into(),
    }
}

fn encode(segment: &str) -> String {
    let mut out = String::new();
    for b in segment.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Query parameters of the delay tests only.
fn query(raw: &Value) -> Result<(String, f64)> {
    let Value::Object(map) = raw else {
        return Ok((String::new(), 0.0));
    };
    let mut parts = Vec::new();
    let mut timeout = 0.0;
    for (k, v) in map {
        if !matches!(k.as_str(), "url" | "timeout" | "expected") {
            return Err(fail("core_api_denied", "Query parameter is not allowed"));
        }
        let value = js::string(v);
        if value.len() > 512 || value.chars().any(|c| c.is_control()) {
            return Err(fail("core_api_denied", "Query parameter is not allowed"));
        }
        if k == "url" && !(value.starts_with("http://") || value.starts_with("https://")) {
            return Err(fail("core_api_denied", "Delay test URL must be http or https"));
        }
        if k == "timeout" {
            timeout = value.parse::<f64>().ok().filter(|t| (100.0..=10000.0).contains(t)).ok_or_else(|| fail("core_api_denied", "Delay timeout must be 100-10000 ms"))?;
        }
        parts.push(format!("{}={}", k, encode(&value)));
    }
    Ok((parts.join("&"), timeout))
}

/// Why a control API request failed. The host's text never carries the
/// request headers, but the secret is cut from it anyway.
fn api_failure(err: &str, secret: &str, max_bytes: i64) -> veer_plugin::Error {
    let lower = err.to_lowercase();
    if lower.contains("refused") {
        return fail("core_api_unreachable", "Control API unreachable: the core is not listening");
    }
    if lower.contains("exceeds") && lower.contains("bytes") {
        return fail("core_api_too_large", &format!("The core's answer is larger than {} MiB", max_bytes >> 20));
    }
    if lower.contains("deadline") || lower.contains("timeout") || lower.contains("timed out") {
        return fail("core_api_timeout", "The core's control API did not answer in time");
    }
    if lower.contains("reset") || lower.contains("broken pipe") || lower.contains("eof") {
        return fail("core_api_unreachable", "Control API unreachable: the core closed the connection");
    }
    let detail = if secret.is_empty() { err.to_string() } else { err.replace(secret, "[redacted]") };
    let detail: String = redact_keys(&detail).chars().filter(|c| !c.is_control()).take(300).collect();
    fail("core_api_failed", &format!("The control API request failed: {detail}"))
}

/// The last line that reads like an error, without key-shaped text.
pub fn check_message(stdout: &str, stderr: &str) -> String {
    let lines: Vec<&str> = stderr.lines().chain(stdout.lines()).map(str::trim).filter(|l| !l.is_empty()).collect();
    let pick = lines
        .iter()
        .rev()
        .find(|l| {
            let lower = l.to_lowercase();
            (lower.contains("error") || lower.contains("fatal") || lower.contains("failed") || lower.contains("invalid")) && !lower.contains("test failed")
        })
        .or(lines.last())
        .copied()
        .unwrap_or("");
    redact_keys(pick).chars().take(300).collect()
}

/// What a managed core starts with.
#[derive(Default)]
pub(crate) struct CoreStart {
    pub spec: Value,
    /// The port of its control API; null without one.
    pub port: Value,
    /// Built now from the saved configuration, with a control API secret of
    /// its own: store_active keeps both before the start, or the next
    /// recovery would build another one the running core does not match.
    pub fresh: bool,
    secret: Option<String>,
}

impl Ctx<'_> {
    /// A service profile: the core, its optional uplink binding, restart budget.
    pub(crate) fn normalize_service(&self, key: &str, raw: &Value) -> Result<Value> {
        let driver = js::string(g(raw, "driver"));
        if !matches!(driver.as_str(), "mihomo" | "sing_box" | "xray") {
            return Err(fail("role_invalid", "A service profile runs Mihomo, sing-box or xray"));
        }
        let upstream = if truthy(g(raw, "upstream_interface")) { iface(g(raw, "upstream_interface"))? } else { String::new() };
        if !upstream.is_empty() && (upstream == "lo" || own_link_name(&upstream)) {
            return Err(fail("upstream_invalid", "A service binds a physical uplink, or none to use the host's routes"));
        }
        let upstream_ip = if truthy(g(raw, "upstream_ip")) {
            if driver != "sing_box" {
                return Err(fail("upstream_ip_singbox_only", "出站 IP 仅支持 sing-box"));
            }
            if upstream.is_empty() {
                return Err(fail("upstream_invalid", "Select the uplink that owns the outbound IP"));
            }
            self.owned_upstream_ip(&upstream, g(raw, "upstream_ip"))?
        } else {
            String::new()
        };
        let managed = if !truthy(g(raw, "core_path")) { self.host.call("process.binaryStatus", json!([driver]))? } else { Value::Null };
        let path = js::or(g(raw, "core_path"), if truthy(&managed) { g(&managed, "path") } else { &Value::Null }).clone();
        let core_path = drivers::command(&driver, &path)?;
        let config_secret = if truthy(g(raw, "config_secret")) { token(g(raw, "config_secret"))? } else { format!("core_{key}") };
        let max_restarts = integer(g(raw, "max_restarts"), 0.0, 10.0, Some(3.0))? as i64;
        let startup_timeout = integer(g(raw, "startup_timeout_seconds"), 1.0, 300.0, Some(30.0))? as i64;
        let controller = driver != "xray" && !js::is_false(g(raw, "controller"));
        let mut settings = json!({"role": "service", "driver": driver, "upstream_interface": upstream, "core_path": core_path,
            "config_secret": config_secret, "max_restarts": max_restarts, "startup_timeout_seconds": startup_timeout, "controller": controller});
        if !upstream_ip.is_empty() {
            settings["upstream_ip"] = json!(upstream_ip);
        }
        Ok(json!({"key": key, "role": "service", "driver": driver, "upstream_interface": upstream, "upstream_ip": upstream_ip,
            "core_path": core_path, "config_secret": config_secret, "max_restarts": max_restarts,
            "startup_timeout_seconds": startup_timeout, "controller": controller, "settings": settings}))
    }

    /// A free loopback port for this profile's control API, keeping the one
    /// it had.
    pub(crate) fn controller_port(&self, key: &str, old: &Value, leases: &Leases) -> Result<u16> {
        let used: BTreeSet<u64> = leases.iter().filter(|(k, _)| k.as_str() != key).filter_map(|(_, l)| g(l, "controller_port").as_u64()).collect();
        let range = inbounds::CONTROLLER_PORTS;
        if let Some(port) = g(old, "controller_port").as_u64() {
            if range.contains(&(port as u16)) && !used.contains(&port) {
                return Ok(port as u16);
            }
        }
        range.into_iter().find(|p| !used.contains(&(*p as u64))).ok_or_else(|| fail("controller_ports_exhausted", "No free control API port"))
    }

    pub(crate) fn random_secret(&self) -> Result<String> {
        let hex = js::string(&self.host.call("crypto.randomBytes", json!([16]))?);
        if hex.len() != 32 {
            bail!("Random source unavailable");
        }
        Ok(hex)
    }

    /// The control API of a new configuration: port and fresh secret, or
    /// none for a core without one.
    pub(crate) fn plan_controller(&self, key: &str, p: &Value, old: &Value, leases: &Leases) -> Result<Option<(u16, String)>> {
        if !wants_controller(p) {
            return Ok(None);
        }
        Ok(Some((self.controller_port(key, old, leases)?, self.random_secret()?)))
    }

    /// The spec a managed core starts with. A recovery restarts what the
    /// last apply stored; an explicit apply builds afresh, and so does the
    /// recovery of a first apply that ended before it stored anything.
    pub(crate) fn core_spec(&self, key: &str, p: &Value, old: &Value, leases: &Leases, explicit: bool) -> Result<CoreStart> {
        let active = if !explicit && truthy(old) { self.secret_get(&format!("active_{key}"))?.unwrap_or_default() } else { String::new() };
        if !active.is_empty() {
            let spec = json!({"command": p["core_path"], "args": drivers::args(text(p, "driver")), "config": active});
            return Ok(CoreStart { spec, port: g(old, "controller_port").clone(), ..CoreStart::default() });
        }
        let ctl = self.plan_controller(key, p, old, leases)?;
        let saved = self.secret_get(text(p, "config_secret"))?;
        let spec = drivers::build(p, saved.as_deref(), ctl.as_ref().map(|(port, s)| (*port, s.as_str())))?;
        let port = ctl.as_ref().map(|(port, _)| json!(port)).unwrap_or(Value::Null);
        Ok(CoreStart { spec, port, fresh: true, secret: ctl.map(|(_, secret)| secret) })
    }

    /// Stores what is about to start: the configuration and its control API
    /// secret, once the old core has stopped.
    pub(crate) fn store_active(&self, key: &str, core: &CoreStart) -> Result<()> {
        // The two belong together. Cut off in between, there is no stored
        // configuration, and the recovery builds both afresh.
        let active = format!("active_{key}");
        self.secret_delete(&active)?;
        match &core.secret {
            Some(s) => self.secret_set(&ctl_secret(key), s)?,
            None => self.secret_delete(&ctl_secret(key))?,
        }
        self.secret_set(&active, &js::string(&core.spec["config"]))?;
        // The nodes of a subscription refresh are in it.
        self.clear_due(key, true)
    }

    pub(crate) fn apply_service(&mut self, key: &str, raw: &Value, explicit: bool) -> Result<Value> {
        let p = self.normalize_service(key, raw)?;
        let leases = self.all_leases()?;
        let old = leases.get(key).cloned().unwrap_or(Value::Null);
        if truthy(&old) && (!is_service(g(&old, "plan")) || text(g(&old, "plan"), "driver") != text(&p, "driver")) {
            return Err(fail("teardown_required", "Teardown before changing the role or driver"));
        }
        let core = self.core_spec(key, &p, &old, &leases, explicit)?;
        let mut lease = json!({"active": true, "pending": true, "settings": p["settings"], "plan": p, "controller_port": core.port,
            "process_started_at": g(&old, "process_started_at")});
        self.set_lease(key, &lease)?;
        let outcome = (|| -> Result<Value> {
            if explicit {
                self.host.call("process.stop", json!([format!("vpn_{key}")]))?;
            } else {
                self.clear_stopped(key)?;
            }
            if core.fresh {
                self.store_active(key, &core)?;
            }
            let proc = self.start_core(key, &p, &core.spec)?;
            let state = text(&proc, "state").to_string();
            if state != "running" {
                let stopped = state == "exited" || state == "failed";
                let mut status = json!({"phase": if stopped { "failed" } else { "starting" }, "role": "service", "driver": p["driver"],
                    "process": process_summary(&proc), "max_restarts": p["max_restarts"]});
                if stopped {
                    status["error_code"] = json!("core_exited");
                    status["error"] = json!(format!("Core exited with code {} after {} start(s)", js::string(g(&proc, "exit_code")), js::string(g(&proc, "starts"))));
                }
                self.set_status(key, &status, true)?;
                if stopped {
                    self.st.ended.insert(key.to_string(), g(&proc, "started_at").clone());
                }
                return Ok(status);
            }
            let status = json!({"phase": "applied", "role": "service", "driver": p["driver"], "process": process_summary(&proc),
                "upstream_interface": p["upstream_interface"], "controller": !lease["controller_port"].is_null()});
            self.set_status(key, &status, true)?;
            // Last: whatever fails before it leaves a pending lease, and with
            // it a retry.
            lease["pending"] = json!(false);
            lease["process_started_at"] = proc["started_at"].clone();
            self.set_lease(key, &lease)?;
            Ok(status)
        })();
        let result = match outcome {
            Ok(v) => Ok(v),
            Err(err) => {
                let process = process_summary(&self.proc_status(key).unwrap_or(Value::Null));
                self.note_failure_with(key, &p, &err, json!({"process": process, "role": "service"}));
                Err(err)
            }
        };
        self.arm_after_apply();
        result
    }

    /// Returns false when the service could not be repaired.
    pub(crate) fn repair_service(&mut self, key: &str, lease: &Value) -> Result<bool> {
        if self.core_ended(key, lease)? {
            return Ok(true);
        }
        let proc = self.proc_status(key)?;
        if !flag(lease, "pending") && text(&proc, "state") == "running" && crate::eq(g(&proc, "started_at"), g(lease, "process_started_at")) && self.applied(key)? {
            return Ok(true);
        }
        match self.apply(key, g(lease, "settings"), false, &Value::Null) {
            Ok(_) => Ok(true),
            Err(_) => Ok(false),
        }
    }

    pub(crate) fn teardown_service(&mut self, key: &str, lease: &Value) -> Result<()> {
        let p = g(lease, "plan").clone();
        self.host.call("process.stop", json!([format!("vpn_{key}")]))?;
        self.host.kv_delete(&format!("lease_{key}"))?;
        self.host.kv_delete(&format!("applied_{key}"))?;
        self.secret_delete(&format!("active_{key}"))?;
        self.secret_delete(&ctl_secret(key))?;
        self.clear_due(key, false)?;
        self.set_status(key, &json!({"phase": "down", "role": "service", "driver": p["driver"]}), false)?;
        self.arm_repair()
    }

    pub(crate) fn inspect_service(&mut self, key: &str, lease: &Value) -> Result<Value> {
        let p = g(lease, "plan");
        let status = self.status_record(key)?;
        let phase = status.as_ref().filter(|s| truthy(g(s, "data"))).map(|s| s["data"]["phase"].clone()).unwrap_or(json!("missing"));
        Ok(json!({"role": "service", "driver": p["driver"], "phase": phase, "process": process_summary(&self.proc_status(key)?),
            "upstream_interface": p["upstream_interface"], "controller": !g(lease, "controller_port").is_null()}))
    }

    /// Runs the core's own configuration check on what an apply would start.
    pub(crate) fn core_check(&mut self, key: &str) -> Result<Value> {
        let Some(record) = self.host.resources_get("profiles", key)? else {
            return Err(fail("profile_not_saved", "Save the profile first"));
        };
        let raw = g(&record, "data").clone();
        let p = if is_str(g(&raw, "role"), "service") { self.normalize_service(key, &raw)? } else { self.normalize_tun(key, &raw)? };
        let driver = text(&p, "driver").to_string();
        if driver == "tun" {
            return Err(fail("core_check_unavailable", "An external TUN has no managed core"));
        }
        let leases = self.all_leases()?;
        let old = leases.get(key).cloned().unwrap_or(Value::Null);
        let port = if wants_controller(&p) { Some(self.controller_port(key, &old, &leases)?) } else { None };
        let saved = self.secret_get(text(&p, "config_secret"))?;
        let spec = drivers::build(&p, saved.as_deref(), port.map(|port| (port, "0000000000000000")))?;
        let config = js::string(&spec["config"]);
        // The rule sets and geodata the configuration reads, as the core
        // gets them in its work directory (start_core); a name that was
        // never uploaded is the same error an apply gives.
        let lower = config.to_ascii_lowercase();
        let wanted = if driver != "xray" && (lower.contains(files::DIR) || lower.contains("geo") || lower.contains("ip-asn")) {
            files::process_files(&driver, &config, &self.rule_set_files()?)?
        } else {
            Vec::new()
        };
        let Some(request) = check_request(&driver, &spec["command"], &config, &wanted, self.exec_work_dir) else {
            return Ok(json!({"checked": false, "reason": "files_unsupported", "message": "This Veer version cannot give the check the rule-set files the configuration reads; upgrade Veer, or apply it and read the core log"}));
        };
        if check_request_bytes(&request) > CHECK_MAX_BYTES {
            return Ok(json!({"checked": false, "reason": "too_large", "message": "The configuration is too large to check here; apply it and read the core log"}));
        }
        let result = self.host.call("process.exec", json!([request]))?;
        if flag(&result, "timed_out") || flag(&result, "cancelled") {
            return Ok(json!({"checked": false, "reason": "timeout", "message": "The core did not finish its check in 15 s"}));
        }
        let ok = js::number(g(&result, "exit_code")) == 0.0;
        let message = if ok { String::new() } else { check_message(&js::string(js::or(g(&result, "stdout"), &json!(""))), &js::string(js::or(g(&result, "stderr"), &json!("")))) };
        Ok(json!({"checked": true, "ok": ok, "driver": driver, "message": message, "checked_at": js::num(now())}))
    }

    /// Forwards one whitelisted request to the core's control API.
    /// `call`: the runtime_apply action, which may write unless read-only.
    pub(crate) fn core_api(&mut self, key: &str, payload: &Value, call: bool, read_only: bool) -> Result<Value> {
        let method = js::string(js::or(g(payload, "method"), &json!("GET"))).to_uppercase();
        let path = segments(g(payload, "path"))?;
        let Some(access) = route(&method, &path) else {
            return Err(fail("core_api_denied", "This control API request is not allowed"));
        };
        if access == Access::Write && !call {
            return Err(fail("core_api_denied", "Use core_api_call for changes"));
        }
        if access == Access::Write && read_only {
            return Err(fail("read_only", "Read-only mode is on; turn it off with `veer readonly off` to change the core"));
        }
        let leases = self.all_leases()?;
        let lease = leases.get(key).filter(|l| flag(l, "active")).cloned().ok_or_else(|| fail("core_api_unavailable", "Apply the profile first"))?;
        let port = g(&lease, "controller_port").as_u64().ok_or_else(|| fail("core_api_unavailable", "This core has no control API; apply the profile again"))?;
        let secret = self.secret_get(&ctl_secret(key))?.filter(|s| !s.is_empty()).ok_or_else(|| fail("core_api_unavailable", "Apply the profile again to restore the control API"))?;
        let (q, delay) = if access == Access::Probe { query(g(payload, "query"))? } else { (String::new(), 0.0) };
        let page = api_page::Page::parse(payload)?;
        let max_bytes = if self.large_http { API_FETCH_BYTES_LARGE } else { API_FETCH_BYTES_LEGACY };
        let mut url = format!("http://127.0.0.1:{port}/{}", path.iter().map(|s| encode(s)).collect::<Vec<_>>().join("/"));
        if !q.is_empty() {
            url = format!("{url}?{q}");
        }
        let mut request = json!({"interface": "lo", "url": url, "method": method, "follow_redirects": false, "max_response_bytes": max_bytes, "response_body": "text",
            "timeout_ms": if delay > 0.0 { (delay + 3000.0).min(15000.0) } else { 10000.0 },
            "headers": {"Authorization": format!("Bearer {secret}")}});
        if method == "PUT" && path[0] == "proxies" {
            let name = js::string(g(g(payload, "body"), "name"));
            if name.is_empty() || name.len() > 256 {
                return Err(fail("core_api_denied", "Select a node name"));
            }
            request["headers"]["Content-Type"] = json!("application/json");
            request["body_text"] = json!(json!({"name": name}).to_string());
        }
        let response = self.host.call("net.http.request", json!([request])).map_err(|err| api_failure(&err.to_string(), &secret, max_bytes))?;
        let body = js::string(js::or(g(&response, "body_text"), &json!("")));
        let (data, truncated) = api_page::shape(if method == "GET" { &path } else { &[] }, &body, &page);
        // The host returns no result for an apply action: a change the
        // core refused must come back as an error.
        let status = js::number(g(&response, "status_code"));
        if call && status >= 400.0 {
            let said = js::string(js::or(g(&data, "message"), &json!(""))).chars().filter(|c| !c.is_control()).take(200).collect::<String>();
            let said = redact_keys(&said);
            return Err(fail("core_api_failed", &format!("Control API answered HTTP {status}{}", if said.is_empty() { String::new() } else { format!(": {said}") })));
        }
        let mut out = Map::new();
        out.insert("status".into(), response["status_code"].clone());
        out.insert("data".into(), data);
        out.insert("truncated".into(), json!(truncated));
        Ok(Value::Object(out))
    }

    /// One request of the plugin's own to an applied core's control API:
    /// the status and the body. `path` is not checked against the page's
    /// whitelist.
    pub(crate) fn control_request(&self, key: &str, lease: &Value, method: &str, path: &[&str], timeout_ms: i64) -> Result<(i64, String)> {
        let port = g(lease, "controller_port").as_u64().ok_or_else(|| fail("core_api_unavailable", "This core has no control API"))?;
        let secret = self.secret_get(&ctl_secret(key))?.filter(|s| !s.is_empty()).ok_or_else(|| fail("core_api_unavailable", "The control API secret is missing"))?;
        let max_bytes = if self.large_http { API_FETCH_BYTES_LARGE } else { API_FETCH_BYTES_LEGACY };
        let request = json!({"interface": "lo", "url": format!("http://127.0.0.1:{port}/{}", path.iter().map(|s| encode(s)).collect::<Vec<_>>().join("/")),
            "method": method, "follow_redirects": false, "max_response_bytes": max_bytes, "response_body": "text", "timeout_ms": timeout_ms,
            "headers": {"Authorization": format!("Bearer {secret}")}});
        let response = self.host.call("net.http.request", json!([request])).map_err(|err| api_failure(&err.to_string(), &secret, max_bytes))?;
        Ok((g(&response, "status_code").as_i64().unwrap_or(0), js::string(js::or(g(&response, "body_text"), &json!("")))))
    }

    /// The node a running core with strategy groups uses now: the primary
    /// group's choice, followed through nested groups (Proxy -> Auto -> node)
    /// over the control API, one small `/proxies/<name>` read per hop. None
    /// when the core has no control API or does not answer in time; the card
    /// then shows the node of the last apply.
    pub(crate) fn live_node(&mut self, key: &str, lease: &Value, primary: &str) -> Option<Value> {
        if !flag(lease, "active") {
            return None;
        }
        let port = g(lease, "controller_port").as_u64()?;
        let secret = self.secret_get(&ctl_secret(key)).ok()??;
        if secret.is_empty() {
            return None;
        }
        let mut name = primary.to_string();
        let mut path: Vec<String> = Vec::new();
        for _ in 0..LIVE_NODE_HOPS {
            let request = json!({"interface": "lo", "url": format!("http://127.0.0.1:{port}/proxies/{}", encode(&name)), "method": "GET", "follow_redirects": false,
                "max_response_bytes": LIVE_NODE_BYTES, "response_body": "text", "timeout_ms": LIVE_NODE_TIMEOUT_MS, "headers": {"Authorization": format!("Bearer {secret}")}});
            let response = self.host.call("net.http.request", json!([request])).ok()?;
            if js::number(g(&response, "status_code")) != 200.0 {
                return None;
            }
            let item: Value = serde_json::from_str(&js::string(js::or(g(&response, "body_text"), &json!("")))).ok()?;
            let kind = proxy_type(&js::text(g(&item, "type")));
            if !g(&item, "all").is_array() {
                return Some(json!({"name": name, "type": kind, "group": primary, "path": path, "live": true}));
            }
            path.push(name.clone());
            let now = js::text(g(&item, "now"));
            // A load balancer has no single choice; a loop names no node.
            if now.is_empty() || path.contains(&now) {
                return Some(json!({"name": name, "type": kind, "group": primary, "path": path[..path.len() - 1], "live": true}));
            }
            name = now;
        }
        None
    }
}
