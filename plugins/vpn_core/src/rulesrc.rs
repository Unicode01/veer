//! Remote rule sets (DESIGN-V2.md §4.6): a file of the `rulesets` area may
//! name the URL it comes from. A timer downloads it through the host routes
//! or an applied exit, and a proxy where one is set, checks it the way an upload is checked, writes it
//! atomically (files.put) and gives it to the cores whose active
//! configuration reads it while they run, so no connection drops: the host
//! replaces the copy in the core's work directory, sing-box (1.10 on)
//! notices that by itself and Mihomo reloads the rule provider on a control
//! API request. Only a core that cannot do that restarts: geodata, a core
//! without a control API, a sing-box that does not watch its files.
//!
//! The `ruleset_sources` resource has one record per file, keyed by the
//! lowercase file name. The URL and the proxy's password are secret fields:
//! the host keeps them encrypted and redacts them in HTTP and page reads; `url_display` is what
//! the page shows (no query string).

use std::time::{Duration, Instant};

use veer_plugin::js::{self, get as g};
use veer_plugin::{bail, json, Result, Value};

use crate::files::{self, RuleFile, RULESETS};
use crate::webproxy::Proxy;
use crate::{bounds, drivers, eq, fail, flag, now, redact_keys, text, token, Ctx};

pub(crate) const TIMER: &str = "vpn_rulesets";
pub(crate) const RESOURCE: &str = "ruleset_sources";
const MAX_SOURCES: usize = 64;
const URL_MAX: usize = 2048;
/// Inside the 20 s handler limit, with room for the write and the cores.
const FETCH_TIMEOUT_MS: i64 = 15_000;
/// When the update stops asking control APIs, counted from its start.
const RELOAD_BUDGET: Duration = Duration::from_secs(17);
/// One control API request of a reload takes at most this long.
const RELOAD_REQUEST_MS: i64 = 3_000;
/// sing-box reloads a replaced file 100 ms after the change and logs only
/// failures: its log is read for one this long.
const RELOAD_WATCH: Duration = Duration::from_millis(if cfg!(test) { 0 } else { 1500 });
const RELOAD_POLL: Duration = Duration::from_millis(250);
/// The first sing-box that watches the files of local rule sets.
const SING_BOX_WATCHES: (u64, u64) = (1, 10);
/// files.put takes at most 8 MiB; a host without large responses 4 MiB.
const MAX_BYTES_LARGE: i64 = 8 * 1024 * 1024;
const MAX_BYTES_LEGACY: i64 = 4 * 1024 * 1024;
const DEFAULT_HOURS: i64 = 24;
const MAX_HOURS: i64 = 168;
const RETRY_BASE_MS: u64 = 60_000;
const RETRY_MAX_MS: u64 = 3_600_000;
/// Also the pause between two tries whose record could not be written.
const TIMER_MIN_MS: u64 = 1000;
const TIMER_MAX_MS: u64 = 86_400_000;
const HEAD: usize = 4096;
/// files.read returns at most 1 MiB per call.
const READ_CHUNK: usize = 1 << 20;
const TAIL: usize = 128 << 10;

/// The URL a rule set downloads from: http(s), a host, no credentials,
/// no fragment, no spaces.
pub fn validate_url(raw: &str) -> Result<String> {
    let url = raw.trim();
    let bad = |why: &str| fail("ruleset_url_invalid", why);
    if url.is_empty() || url.len() > URL_MAX || url.chars().any(|c| c.is_control() || c.is_whitespace() || c == '\\') {
        return Err(bad("The rule-set URL must be an http:// or https:// URL of at most 2048 characters"));
    }
    let Some(rest) = url.strip_prefix("https://").or_else(|| url.strip_prefix("http://")) else {
        return Err(bad("The rule-set URL must start with https:// or http://"));
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.starts_with(':') {
        return Err(bad("The rule-set URL has no host"));
    }
    if authority.contains('@') {
        return Err(bad("The rule-set URL must not carry a user name or password"));
    }
    if url.contains('#') {
        return Err(bad("The rule-set URL must not have a #fragment"));
    }
    Ok(url.to_string())
}

/// The URL without its query: what the page shows.
pub fn display_url(url: &str) -> String {
    match url.split_once('?') {
        Some((base, _)) => format!("{base}?…"),
        None => url.to_string(),
    }
}

/// Whether a rule-set file is text: downloaded and written as text.
fn text_kind(kind: RuleFile) -> bool {
    matches!(kind, RuleFile::Provider("yaml") | RuleFile::Provider("text") | RuleFile::RuleSet("source"))
}

/// Why a download is not a usable `kind` file, or None. `body` is the
/// text of a text kind.
pub fn check_download(kind: RuleFile, head: &[u8], tail: &[u8], body: Option<&str>) -> Option<String> {
    if head.is_empty() {
        return Some(fail("ruleset_invalid", "The download is empty").to_string());
    }
    if let Some(reason) = files::check_rule_file(kind, head, tail) {
        return Some(reason);
    }
    let body = body?;
    let invalid = |what: &str| Some(fail("ruleset_invalid", what).to_string());
    let start = body.trim_start_matches('\u{feff}').trim_start().get(..15).unwrap_or("").to_ascii_lowercase();
    if start.starts_with("<!doctype html") || start.starts_with("<html") {
        return invalid("The download is a web page, not a rule set");
    }
    let lines = || body.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#'));
    match kind {
        RuleFile::Provider("yaml") if !body.lines().any(|l| l.trim_end().starts_with("payload:")) => invalid("The download is not a Mihomo YAML rule set (no payload: list)"),
        RuleFile::Provider("text") if lines().next().is_none() => invalid("The download has no rules"),
        RuleFile::RuleSet("source") => match bounds::json(body.trim_start_matches('\u{feff}')) {
            Some(value) if value.get("rules").is_some_and(Value::is_array) => None,
            Some(_) => invalid("The download is not a sing-box source rule set (a JSON object with rules)"),
            None => invalid("The download is not valid JSON or takes too much memory"),
        },
        _ => None,
    }
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len() / 2).filter_map(|i| u8::from_str_radix(text.get(2 * i..2 * i + 2)?, 16).ok()).collect()
}

/// Major and minor of a core version text (`sing-box 1.14.4`, `v1.14.4`).
fn version_of(text: &str) -> Option<(u64, u64)> {
    let word = text.split_whitespace().map(|w| w.trim_start_matches('v')).find(|w| w.starts_with(|c: char| c.is_ascii_digit()))?;
    let mut parts = word.split(['.', '-', '+']);
    Some((parts.next()?.parse().ok()?, parts.next()?.parse().ok()?))
}

/// What a core said about a file it did not take, for the page.
fn core_said(text: &str) -> String {
    redact_keys(text).chars().filter(|c| !c.is_control()).take(200).collect::<String>().trim().to_string()
}

/// sing-box's complaint about a replaced rule set in its log, if any.
fn reload_refused(log: &str) -> Option<String> {
    log.lines().find_map(|line| line.find("reload rule-set").map(|at| core_said(&line[at..])))
}

/// What a changed file did to one core that reads it.
enum Reload {
    Done,
    /// The file is in place; the log after this cursor tells of a failure.
    Watched(String),
    /// The core kept its earlier rules, and why.
    Refused(String),
    /// Only a start reads it, and why.
    Restart(String),
}

/// What a changed file did to the cores that read it, by profile key.
#[derive(Default)]
struct Delivered {
    reloaded: Vec<String>,
    restarted: Vec<String>,
    /// `{key, error, started_at}`: a core that kept its earlier rules, and
    /// the run that did.
    refused: Vec<Value>,
}

/// The source record key of a rule-set file name.
fn source_key(name: &str) -> String {
    name.to_ascii_lowercase()
}

/// The record of a source after a failed try at `at`: the file in place
/// stays, and the next try waits longer each time.
fn failed(mut data: Value, at: u64, error: &str) -> Value {
    let failures = g(&data, "consecutive_failures").as_u64().unwrap_or(0).saturating_add(1);
    let backoff = (RETRY_BASE_MS << failures.saturating_sub(1).min(6)).min(RETRY_MAX_MS);
    data["state"] = json!("error");
    data["last_checked_at"] = json!(at);
    data["consecutive_failures"] = json!(failures);
    data["last_error"] = json!(bounds::short_error(error));
    data["next_update_at"] = json!(at.saturating_add(backoff));
    data
}

fn hours(value: &Value) -> Result<i64> {
    if value.is_null() {
        return Ok(DEFAULT_HOURS);
    }
    match value.as_i64() {
        Some(n) if (0..=MAX_HOURS).contains(&n) => Ok(n),
        _ => Err(fail("ruleset_source_invalid", "The update interval must be 0–168 hours")),
    }
}

impl Ctx<'_> {
    fn rule_set_name(&self, value: &Value) -> Result<(String, RuleFile)> {
        let name = js::text(value);
        if !files::name_ok(&name) {
            return Err(fail("file_name_invalid", "File names are at most 64 of A-Z a-z 0-9 . _ - and start with a letter or digit"));
        }
        let Some(kind) = files::rule_file(&name) else {
            return Err(fail("ruleset_unsupported", "Use .mrs, .yaml, .yml, .txt or .list (Mihomo), .srs or .json (sing-box), or GeoSite.dat, GeoIP.dat, Country.mmdb, GeoLite2-ASN.mmdb"));
        };
        Ok((name, kind))
    }

    /// `ruleset_source_save {name, url?, via_exit?, proxy?, proxy_username?,
    /// proxy_password?, interval_hours?}`: an empty URL keeps the stored
    /// one, and so does a password left out. A new source is due at once.
    pub(crate) fn ruleset_source_save(&mut self, payload: &Value, read_only: bool) -> Result<Value> {
        if read_only {
            return Err(fail("read_only", "Read-only mode is on; turn it off with `veer readonly off`"));
        }
        if !self.files {
            return Err(fail("files_unsupported", "This Veer version cannot keep rule-set files; upgrade Veer"));
        }
        let (name, _) = self.rule_set_name(g(payload, "name"))?;
        let key = source_key(&name);
        let existing = self.host.resources_get(RESOURCE, &key)?.map(|r| g(&r, "data").clone());
        if let Some(prev) = &existing {
            if js::text(g(prev, "name")) != name {
                return Err(fail("ruleset_source_invalid", &format!("{} already has a remote source; names differ only in case", js::text(g(prev, "name")))));
            }
        } else if self.host.resources_list(RESOURCE)?.len() >= MAX_SOURCES {
            return Err(fail("ruleset_source_invalid", "At most 64 rule sets can have a remote source"));
        }
        let raw = js::text(g(payload, "url"));
        let url = if !raw.is_empty() {
            validate_url(&raw)?
        } else {
            match existing.as_ref().map(|d| js::text(g(d, "url"))).filter(|u| !u.is_empty()) {
                Some(stored) => stored,
                None => return Err(fail("ruleset_url_invalid", "Enter the URL the rule set downloads from")),
            }
        };
        let via_exit = if js::text(g(payload, "via_exit")).is_empty() { String::new() } else { token(g(payload, "via_exit"))? };
        let interval = hours(g(payload, "interval_hours"))?;
        let prev = existing.unwrap_or_else(|| json!({}));
        let proxy = Proxy::from(payload, &js::text(g(&prev, "proxy_password")))?;
        self.check_proxy(&proxy)?;
        let checked = g(&prev, "last_checked_at").as_u64().unwrap_or(0);
        // Interval 0 is manual only. Otherwise a never-fetched source is due
        // now and the interval counts from the last check.
        let next = if interval == 0 {
            0
        } else if checked == 0 {
            now() as u64
        } else {
            checked.saturating_add(interval as u64 * 3_600_000)
        };
        let state = js::text(g(&prev, "state"));
        let record = json!({
            "name": name,
            "url": url,
            "url_display": display_url(&url),
            "via_exit": via_exit,
            "proxy": proxy.url,
            "proxy_username": proxy.username,
            "proxy_password": proxy.password,
            "has_proxy_password": !proxy.password.is_empty(),
            "interval_hours": interval,
            "state": if state.is_empty() { "never" } else { state.as_str() },
            "last_checked_at": checked,
            "last_updated_at": g(&prev, "last_updated_at").as_u64().unwrap_or(0),
            "last_error": js::text(g(&prev, "last_error")),
            "bytes": g(&prev, "bytes").as_u64().unwrap_or(0),
            "sha256": js::text(g(&prev, "sha256")),
            "reloaded": js::array(g(&prev, "reloaded")),
            "restarted": js::array(g(&prev, "restarted")),
            "refused": js::array(g(&prev, "refused")),
            "direct": g(&prev, "direct").as_bool().unwrap_or(false),
            "changed": g(&prev, "changed").as_bool().unwrap_or(false),
            "next_update_at": next,
            "consecutive_failures": g(&prev, "consecutive_failures").as_u64().unwrap_or(0),
        });
        self.host.resources_set(RESOURCE, &key, &record, true)?;
        self.arm_rule_sources()?;
        Ok(json!({"name": name, "stored": true}))
    }

    /// `ruleset_source_delete {name}`: the file stays.
    pub(crate) fn ruleset_source_delete(&mut self, payload: &Value, read_only: bool) -> Result<Value> {
        if read_only {
            return Err(fail("read_only", "Read-only mode is on; turn it off with `veer readonly off`"));
        }
        let (name, _) = self.rule_set_name(g(payload, "name"))?;
        self.host.resources_delete(RESOURCE, &source_key(&name))?;
        self.arm_rule_sources()?;
        Ok(json!({"name": name, "deleted": true}))
    }

    /// `ruleset_update {name}`: downloads one source now.
    pub(crate) fn ruleset_update(&mut self, payload: &Value, read_only: bool) -> Result<Value> {
        if read_only {
            return Err(fail("read_only", "Read-only mode is on; turn it off with `veer readonly off`"));
        }
        let (name, _) = self.rule_set_name(g(payload, "name"))?;
        self.update_rule_source(&source_key(&name))
    }

    /// Downloads, checks and writes one source, gives a changed file to the
    /// cores that read it and records the outcome.
    fn update_rule_source(&mut self, key: &str) -> Result<Value> {
        let deadline = Instant::now() + RELOAD_BUDGET;
        let Some(record) = self.host.resources_get(RESOURCE, key)? else {
            return Err(fail("ruleset_source_missing", "This rule set has no remote source"));
        };
        let mut data = g(&record, "data").clone();
        let name = js::text(g(&data, "name"));
        let url = js::text(g(&data, "url"));
        // Noted before it begins, so that one that ends the worker is not
        // tried again at once by the next.
        let unfinished = fail("ruleset_fetch_failed", "The download did not finish").to_string();
        let mut attempt = failed(data.clone(), now() as u64, &unfinished);
        if g(&data, "consecutive_failures").as_u64().unwrap_or(0) == 0 {
            // The page may read the record while the download runs: a first
            // try has not failed yet.
            for field in ["state", "last_error", "last_checked_at"] {
                attempt[field] = data[field].clone();
            }
        }
        self.host.resources_set(RESOURCE, key, &attempt, true)?;
        let fetched = Proxy::from(&data, "").and_then(|proxy| self.fetch_rule_set(&name, &url, &js::text(g(&data, "via_exit")), proxy));
        let ts = now() as u64;
        let interval = g(&data, "interval_hours").as_u64().unwrap_or(DEFAULT_HOURS as u64);
        let outcome = fetched.and_then(|(info, changed)| {
            let sha = js::text(g(&info, "sha256"));
            // Also what an attempt has stored that failed after that.
            let changed = changed || (g(&data, "consecutive_failures").as_u64().unwrap_or(0) > 0 && sha != js::text(g(&data, "sha256")));
            // Only new content reaches the kernel's direct table and the
            // cores that read the file.
            let direct = changed && self.direct_refresh(Some(&name))?;
            let mut delivered = if changed { self.deliver_rule_set(&name, deadline)? } else { Delivered::default() };
            if !changed {
                // A core that refused this content still runs without it
                // until it starts again.
                for item in js::array(g(&data, "refused")) {
                    let proc = self.proc_status(&js::text(g(&item, "key")))?;
                    if text(&proc, "state") == "running" && eq(g(&proc, "started_at"), g(&item, "started_at")) {
                        delivered.refused.push(item);
                    }
                }
            }
            if changed || g(&data, "last_updated_at").as_u64().unwrap_or(0) == 0 {
                data["last_updated_at"] = json!(ts);
            }
            data["last_checked_at"] = json!(ts);
            data["changed"] = json!(changed);
            if changed {
                data["reloaded"] = json!(delivered.reloaded);
                data["restarted"] = json!(delivered.restarted);
                data["direct"] = json!(direct);
            }
            data["refused"] = json!(delivered.refused);
            data["state"] = json!("ready");
            data["bytes"] = g(&info, "bytes").clone();
            data["sha256"] = json!(sha);
            data["last_error"] = json!("");
            data["consecutive_failures"] = json!(0);
            data["next_update_at"] = json!(if interval > 0 { ts.saturating_add(interval * 3_600_000) } else { 0 });
            Ok(json!({"name": name, "changed": changed, "bytes": data["bytes"], "reloaded": delivered.reloaded, "restarted": delivered.restarted, "refused": delivered.refused, "direct": direct}))
        });
        if let Err(err) = &outcome {
            data = failed(data, ts, &err.to_string());
        }
        self.host.resources_set(RESOURCE, key, &data, true)?;
        self.arm_rule_sources()?;
        outcome
    }

    /// Whether the stored file `name` holds exactly `content`: same size
    /// from files.stat, then compared 1 MiB at a time with files.read.
    /// Its info when it does.
    fn stored_same(&self, name: &str, content: &[u8]) -> Result<Option<Value>> {
        let info = self.host.call("files.stat", json!([{"area": RULESETS, "name": name}]))?;
        if info.is_null() || g(&info, "bytes").as_u64() != Some(content.len() as u64) {
            return Ok(None);
        }
        let mut offset = 0usize;
        while offset < content.len() {
            let want = (content.len() - offset).min(READ_CHUNK);
            let part = self.host.call("files.read", json!([{"area": RULESETS, "name": name, "offset": offset, "max_bytes": want}]))?;
            let bytes = unhex(&js::text(g(&part, "payload_hex")));
            if bytes.is_empty() || content[offset..].get(..bytes.len()) != Some(bytes.as_slice()) {
                return Ok(None);
            }
            offset += bytes.len();
        }
        Ok(Some(info))
    }

    /// The download, checked, written to the rulesets area unless the
    /// stored file already holds it; the file info and whether it changed.
    fn fetch_rule_set(&self, name: &str, url: &str, via_exit: &str, mut proxy: Proxy) -> Result<(Value, bool)> {
        if !self.files {
            return Err(fail("files_unsupported", "This Veer version cannot keep rule-set files; upgrade Veer"));
        }
        let Some(kind) = files::rule_file(name) else {
            return Err(fail("ruleset_unsupported", "Unsupported rule-set file name"));
        };
        let url = validate_url(url)?;
        self.check_proxy(&proxy)?;
        let (interface, source_ip) = if !via_exit.is_empty() {
            self.exit_route(via_exit, "ruleset_fetch_failed")?
        } else if let Some(name) = self.proxy_interface(&mut proxy, "", "ruleset_fetch_failed")? {
            (name, None)
        } else {
            (self.direct_uplink()?.ok_or_else(|| fail("ruleset_fetch_failed", "No uplink interface to download through"))?, None)
        };
        let max = if self.large_http { MAX_BYTES_LARGE } else { MAX_BYTES_LEGACY };
        let textual = text_kind(kind);
        let mut req = json!({
            "interface": interface,
            "url": url,
            "method": "GET",
            "headers": {"User-Agent": "veer-vpn-core"},
            "timeout_ms": FETCH_TIMEOUT_MS,
            "max_response_bytes": max,
            "response_body": if textual { "text" } else { "hex" },
            "follow_redirects": true,
            "max_redirects": 3,
        });
        if let Some(src) = source_ip {
            req["source_ip"] = json!(src);
        }
        self.exit_dns(&mut req, via_exit)?;
        proxy.put(&mut req);
        let resp = self.host.call("net.http.request", json!([req])).map_err(|err| {
            // The URL may hold a token: never echo it.
            let safe = redact_keys(&err.to_string()).replace(url.as_str(), "[url]");
            let code = if safe.contains("max_response_bytes") || safe.contains("exceeds") { "ruleset_too_large" } else { "ruleset_fetch_failed" };
            fail(code, &format!("Download failed: {safe}"))
        })?;
        self.note_dns_fallback(&format!("Rule set {name}"), &resp);
        let status = g(&resp, "status_code").as_i64().unwrap_or(0);
        if !(200..300).contains(&status) {
            return Err(fail("ruleset_fetch_failed", &format!("The server answered HTTP {status}")));
        }
        let (put, content) = if textual {
            let body = js::string(js::or(g(&resp, "body_text"), &json!("")));
            let bytes = body.as_bytes();
            let tail = &bytes[bytes.len().saturating_sub(TAIL)..];
            if let Some(reason) = check_download(kind, &bytes[..bytes.len().min(HEAD)], tail, Some(&body)) {
                return Err(veer_plugin::Error::msg(reason));
            }
            let content = bytes.to_vec();
            (json!({"area": RULESETS, "name": name, "text": body}), content)
        } else {
            let hex = js::string(js::or(g(&resp, "body_hex"), &json!("")));
            let head = unhex(hex.get(..(HEAD * 2).min(hex.len())).unwrap_or(""));
            let tail = unhex(hex.get(hex.len().saturating_sub(TAIL * 2)..).unwrap_or(""));
            if let Some(reason) = check_download(kind, &head, &tail, None) {
                return Err(veer_plugin::Error::msg(reason));
            }
            let content = unhex(&hex);
            (json!({"area": RULESETS, "name": name, "payload_hex": hex}), content)
        };
        // The same content is not written again (and reaches no core); a
        // comparison that cannot be made just writes the file.
        if let Ok(Some(info)) = self.stored_same(name, &content) {
            return Ok((info, false));
        }
        self.direct_check_file(name, content.len() as u64, &|at, max| Ok(content.get(at as usize..).unwrap_or(&[]).iter().take(max).copied().collect()))?;
        let info = self.host.call("files.put", json!([put])).map_err(|err| fail("ruleset_write_failed", &format!("Could not store the rule set: {err}")))?;
        Ok((info, true))
    }

    /// Gives the changed file `name` to each applied core whose active
    /// configuration reads it, without a restart where the core can do
    /// that. A core that cannot is stopped: the repair after the event
    /// starts it again with the files copied anew.
    fn deliver_rule_set(&mut self, name: &str, deadline: Instant) -> Result<Delivered> {
        let mut out = Delivered::default();
        if !self.work_dir {
            return Ok(out);
        }
        let mut watched = Vec::new();
        for (key, lease) in self.all_leases()? {
            let driver = text(g(&lease, "plan"), "driver").to_string();
            if !flag(&lease, "active") || !matches!(driver.as_str(), "mihomo" | "sing_box") {
                continue;
            }
            let Some(config) = self.secret_get(&format!("active_{key}"))? else {
                continue;
            };
            if !files::reads(&driver, &config, name) {
                continue;
            }
            let proc = self.proc_status(&key)?;
            let refused = |error: String| json!({"key": key, "error": error, "started_at": g(&proc, "started_at")});
            match self.reload_rule_set(&key, &lease, &proc, &config, name, deadline) {
                Reload::Done => out.reloaded.push(key),
                Reload::Watched(cursor) => watched.push((refused(String::new()), key, cursor)),
                Reload::Refused(error) => out.refused.push(refused(error)),
                Reload::Restart(why) => {
                    self.host.info(&format!("Rule set {name}: the core of {key} restarts to read it: {why}"));
                    self.host.call("process.stop", json!([format!("vpn_{key}")]))?;
                    out.restarted.push(key);
                }
            }
        }
        // All sing-box cores reload at the same time: one wait for them.
        let until = Instant::now() + RELOAD_WATCH;
        while !watched.is_empty() {
            let last = Instant::now() >= until;
            watched.retain(|(item, key, cursor)| {
                let log = self.host.call("process.logs", json!([format!("vpn_{key}"), {"since": cursor}])).unwrap_or(Value::Null);
                match reload_refused(&js::text(g(&log, "stderr"))).or_else(|| reload_refused(&js::text(g(&log, "stdout")))) {
                    Some(error) => {
                        let mut item = item.clone();
                        item["error"] = json!(error);
                        out.refused.push(item);
                        false
                    }
                    None if last => {
                        out.reloaded.push(key.clone());
                        false
                    }
                    None => true,
                }
            });
            if !watched.is_empty() {
                std::thread::sleep(RELOAD_POLL);
            }
        }
        for item in &out.refused {
            self.host.warn(&format!("Rule set {name}: the core of {} keeps its earlier rules: {}", js::text(g(item, "key")), js::text(g(item, "error"))));
        }
        if !out.restarted.is_empty() {
            self.arm_event_check()?;
        }
        Ok(out)
    }

    /// Has the running core of `key` read the new `name` without a restart.
    fn reload_rule_set(&self, key: &str, lease: &Value, proc: &Value, config: &str, name: &str, deadline: Instant) -> Reload {
        if text(proc, "state") != "running" {
            return Reload::Restart("it is not running".into());
        }
        let outcome = match (text(g(lease, "plan"), "driver"), files::rule_file(name)) {
            ("sing_box", Some(RuleFile::RuleSet(_))) => self.reload_sing_box(key, lease, proc, config, deadline),
            ("mihomo", Some(RuleFile::Provider(_))) => self.reload_mihomo(key, lease, proc, config, name, deadline),
            _ => Ok(Reload::Restart("it reads this kind of file only when it starts".into())),
        };
        outcome.unwrap_or_else(|err| Reload::Restart(core_said(&err.to_string())))
    }

    /// A control API request of a reload: what is left of the update's time,
    /// at most [`RELOAD_REQUEST_MS`].
    fn reload_request(&self, key: &str, lease: &Value, method: &str, path: &[&str], deadline: Instant) -> Result<(i64, String)> {
        let left = deadline.saturating_duration_since(Instant::now()).as_millis() as i64;
        if left < 100 {
            bail!("the update took too long to ask its control API");
        }
        self.control_request(key, lease, method, path, left.min(RELOAD_REQUEST_MS))
    }

    /// Replaces the changed rule sets in the work directory of a running
    /// core: `process.start` with the specification it runs copies them,
    /// each atomically, and returns the process as it is.
    fn replace_core_files(&self, key: &str, lease: &Value, proc: &Value, config: &str) -> Result<()> {
        let plan = g(lease, "plan");
        let spec = json!({"command": plan["core_path"], "args": drivers::args(text(plan, "driver")), "config": config});
        let now = self.start_core(key, plan, &spec)?;
        if text(&now, "state") != "running" || !eq(g(&now, "started_at"), g(proc, "started_at")) {
            bail!("it stopped during the update");
        }
        Ok(())
    }

    /// sing-box watches the directory of its local rule sets and reloads a
    /// file that is replaced; connections stay.
    fn reload_sing_box(&self, key: &str, lease: &Value, proc: &Value, config: &str, deadline: Instant) -> Result<Reload> {
        if self.sing_box_version(key, lease, deadline).is_none_or(|version| version < SING_BOX_WATCHES) {
            return Ok(Reload::Restart("this sing-box is older than 1.10 or does not tell its version, so it may not watch its rule sets".into()));
        }
        let log = self.host.call("process.logs", json!([format!("vpn_{key}")]))?;
        let said = format!("{}{}", js::text(g(&log, "stdout")), js::text(g(&log, "stderr")));
        if said.contains("watch rule-set file") || said.contains("create rule-set file watcher") {
            return Ok(Reload::Restart("sing-box could not watch its rule-set files".into()));
        }
        self.replace_core_files(key, lease, proc, config)?;
        Ok(Reload::Watched(js::text(g(&log, "next"))))
    }

    /// The version of the sing-box that runs: what it tells over the control
    /// API, else what the installed version it was started from is called.
    fn sing_box_version(&self, key: &str, lease: &Value, deadline: Instant) -> Option<(u64, u64)> {
        if let Ok((200, body)) = self.reload_request(key, lease, "GET", &["version"], deadline) {
            let told = serde_json::from_str::<Value>(&body).ok().and_then(|v| version_of(&js::text(g(&v, "version"))));
            if told.is_some() {
                return told;
            }
        }
        let status = self.host.call("process.binaryStatus", json!(["sing_box"])).ok()?;
        eq(g(&status, "path"), g(g(lease, "plan"), "core_path")).then(|| version_of(&js::text(g(&status, "version"))))?
    }

    /// Mihomo reloads a file rule provider on request and answers when the
    /// new rules apply; connections stay.
    fn reload_mihomo(&self, key: &str, lease: &Value, proc: &Value, config: &str, name: &str, deadline: Instant) -> Result<Reload> {
        let Some(providers) = files::rule_providers(config, name) else {
            return Ok(Reload::Restart("its configuration reads the file outside of a rule provider".into()));
        };
        let (status, body) = self.reload_request(key, lease, "GET", &["providers", "rules"], deadline)?;
        if status != 200 {
            bail!("its control API answered HTTP {status}");
        }
        let listed = serde_json::from_str::<Value>(&body).unwrap_or(Value::Null);
        let from_file = |provider: &String| js::text(g(g(g(&listed, "providers"), provider), "vehicleType")).eq_ignore_ascii_case("file");
        if !providers.iter().all(from_file) {
            return Ok(Reload::Restart("its control API lists no file provider for it".into()));
        }
        self.replace_core_files(key, lease, proc, config)?;
        for provider in &providers {
            let (status, body) = self.reload_request(key, lease, "PUT", &["providers", "rules", provider], deadline)?;
            match status {
                200..=299 => {}
                // The provider could not read the new file.
                503 => {
                    let said = serde_json::from_str::<Value>(&body).map(|v| js::text(g(&v, "message"))).unwrap_or_default();
                    return Ok(Reload::Refused(core_said(&if said.is_empty() { body } else { said })));
                }
                _ => bail!("its control API answered HTTP {status}"),
            }
        }
        Ok(Reload::Done)
    }

    /// Arms the timer for the earliest due source.
    pub(crate) fn arm_rule_sources(&self) -> Result<()> {
        let due = self
            .host
            .resources_list(RESOURCE)?
            .iter()
            .filter_map(|r| g(g(r, "data"), "next_update_at").as_u64().filter(|n| *n > 0))
            .min();
        match due {
            Some(due) => {
                let delay = due.saturating_sub(now() as u64).clamp(TIMER_MIN_MS, TIMER_MAX_MS);
                self.host.timer_set_timeout(TIMER, delay, &json!({}))
            }
            None => self.host.timer_clear(TIMER),
        }
    }

    /// One due source per tick, so a tick stays inside the handler limit;
    /// the next due one follows at once.
    pub(crate) fn rule_sources_tick(&mut self) -> Result<()> {
        let now_ms = now() as u64;
        let due = self
            .host
            .resources_list(RESOURCE)?
            .into_iter()
            .filter_map(|r| {
                let next = g(g(&r, "data"), "next_update_at").as_u64().unwrap_or(0);
                (next > 0 && next <= now_ms).then(|| (next, js::text(g(&r, "key"))))
            })
            .min();
        if let Some((_, key)) = due {
            if let Err(err) = self.update_rule_source(&key) {
                self.host.error(&format!("Rule set {key} update failed: {err}"));
            }
        }
        self.arm_rule_sources()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls() {
        assert_eq!(validate_url(" https://cdn.example.com/rules/cn.mrs ").unwrap(), "https://cdn.example.com/rules/cn.mrs");
        assert!(validate_url("http://192.0.2.1:8080/cn.list").is_ok());
        for bad in ["", "ftp://x/cn.mrs", "https://", "https://user:pw@x/cn.mrs", "https://x/a b", "https://x/cn.mrs#top", "https://:80/x", "file:///etc/passwd"] {
            assert!(validate_url(bad).unwrap_err().to_string().starts_with("[ruleset_url_invalid]"), "{bad}");
        }
        assert!(validate_url(&format!("https://x/{}", "a".repeat(2048))).is_err());
        assert_eq!(display_url("https://x/cn.mrs?token=abc"), "https://x/cn.mrs?…");
        assert_eq!(display_url("https://x/cn.mrs"), "https://x/cn.mrs");
    }

    #[test]
    fn downloads_are_checked_like_uploads() {
        let mrs = RuleFile::Provider("mrs");
        assert!(check_download(mrs, &[0x28, 0xb5, 0x2f, 0xfd, 1], &[], None).is_none());
        assert!(check_download(mrs, b"<html>", &[], None).unwrap().starts_with("[ruleset_invalid]"));
        assert!(check_download(mrs, b"", &[], None).unwrap().contains("empty"));
        let yaml = RuleFile::Provider("yaml");
        let body = "payload:\n  - '+.example.com'\n";
        assert!(check_download(yaml, body.as_bytes(), &[], Some(body)).is_none());
        let page = "<!DOCTYPE html><html><body>404</body></html>";
        assert!(check_download(yaml, page.as_bytes(), &[], Some(page)).unwrap().contains("web page"));
        let other = "rules:\n  - x\n";
        assert!(check_download(yaml, other.as_bytes(), &[], Some(other)).unwrap().contains("payload"));
        let list = RuleFile::Provider("text");
        assert!(check_download(list, b"# only a comment\n", &[], Some("# only a comment\n")).unwrap().contains("no rules"));
        assert!(check_download(list, b"+.example.com\n", &[], Some("+.example.com\n")).is_none());
        let source = RuleFile::RuleSet("source");
        let json = r#"{"version":3,"rules":[{"domain_suffix":["example.com"]}]}"#;
        assert!(check_download(source, json.as_bytes(), &[], Some(json)).is_none());
        assert!(check_download(source, b"{\"version\":3}", &[], Some("{\"version\":3}")).unwrap().contains("rules"));
        let many = format!("{{\"rules\":[{}{{}}]}}", "{\"\":0},".repeat(250_000));
        assert!(check_download(source, &many.as_bytes()[..100], &[], Some(&many)).unwrap().contains("too much memory"));
        assert!(check_download(RuleFile::RuleSet("binary"), b"SRS\x01", &[], None).is_none());
        assert!(check_download(RuleFile::Geo("GeoSite.dat"), &[0x0a, 1], &[], None).is_none());
        assert!(check_download(RuleFile::Geo("Country.mmdb"), &[1, 2], b"no marker", None).is_some());
    }

    #[test]
    fn core_versions_and_reload_errors() {
        assert_eq!(version_of("sing-box 1.14.4"), Some((1, 14)));
        assert_eq!(version_of("v1.9.0-beta.3"), Some((1, 9)));
        assert_eq!(version_of("1.15-alpha"), Some((1, 15)));
        for unknown in ["", "sing-box unknown", "local-0a1b2c", "v2"] {
            assert_eq!(version_of(unknown), None, "{unknown}");
        }
        assert!(version_of("1.9.7").unwrap() < SING_BOX_WATCHES && version_of("1.10.0").unwrap() >= SING_BOX_WATCHES);
        let log = "+0800 2026-12-18 10:00:00 INFO network: updated\n\u{1b}[31mERROR\u{1b}[0m[0042] reload rule-set ads.srs: unsupported version: 9\n";
        assert_eq!(reload_refused(log).unwrap(), "reload rule-set ads.srs: unsupported version: 9");
        assert_eq!(reload_refused("INFO router: updated default interface eth0\n"), None);
    }

    #[test]
    fn intervals() {
        assert_eq!(hours(&Value::Null).unwrap(), 24);
        assert_eq!(hours(&json!(0)).unwrap(), 0);
        assert_eq!(hours(&json!(168)).unwrap(), 168);
        assert!(hours(&json!(169)).is_err());
        assert!(hours(&json!(-1)).is_err());
        assert!(hours(&json!("6")).is_err());
    }
}
