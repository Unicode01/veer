//! Remote rule sets (DESIGN-V2.md §4.6): a file of the `rulesets` area may
//! name the URL it comes from. A timer downloads it through the host routes
//! or an applied exit, checks it the way an upload is checked, writes it
//! atomically (files.put) and restarts the cores whose active configuration
//! reads it, since a core start is when the host copies rule sets into the
//! core's work directory.
//!
//! The `ruleset_sources` resource has one record per file, keyed by the
//! lowercase file name. The URL is a secret field: the host keeps it
//! encrypted and redacts it in HTTP and page reads; `url_display` is what
//! the page shows (no query string).

use veer_plugin::js::{self, get as g};
use veer_plugin::{json, Result, Value};

use crate::files::{self, RuleFile, RULESETS};
use crate::{fail, flag, now, redact_keys, text, token, Ctx};

pub(crate) const TIMER: &str = "vpn_rulesets";
pub(crate) const RESOURCE: &str = "ruleset_sources";
const MAX_SOURCES: usize = 64;
const URL_MAX: usize = 2048;
/// Inside the 20 s handler limit, with room for the write and restarts.
const FETCH_TIMEOUT_MS: i64 = 15_000;
/// files.put takes at most 8 MiB; a host without large responses 4 MiB.
const MAX_BYTES_LARGE: i64 = 8 * 1024 * 1024;
const MAX_BYTES_LEGACY: i64 = 4 * 1024 * 1024;
const DEFAULT_HOURS: i64 = 24;
const MAX_HOURS: i64 = 168;
const RETRY_BASE_MS: u64 = 60_000;
const RETRY_MAX_MS: u64 = 3_600_000;
const TIMER_MIN_MS: u64 = 10;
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
        RuleFile::RuleSet("source") => match serde_json::from_str::<Value>(body.trim_start_matches('\u{feff}')) {
            Ok(value) if value.get("rules").is_some_and(Value::is_array) => None,
            _ => invalid("The download is not a sing-box source rule set (a JSON object with rules)"),
        },
        _ => None,
    }
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len() / 2).filter_map(|i| u8::from_str_radix(text.get(2 * i..2 * i + 2)?, 16).ok()).collect()
}

/// The source record key of a rule-set file name.
fn source_key(name: &str) -> String {
    name.to_ascii_lowercase()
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

    /// `ruleset_source_save {name, url?, via_exit?, interval_hours?}`: an
    /// empty URL keeps the stored one. A new source is due at once.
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
            "interval_hours": interval,
            "state": if state.is_empty() { "never" } else { state.as_str() },
            "last_checked_at": checked,
            "last_updated_at": g(&prev, "last_updated_at").as_u64().unwrap_or(0),
            "last_error": js::text(g(&prev, "last_error")),
            "bytes": g(&prev, "bytes").as_u64().unwrap_or(0),
            "sha256": js::text(g(&prev, "sha256")),
            "restarted": js::array(g(&prev, "restarted")),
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

    /// Downloads, checks and writes one source, records the outcome and
    /// restarts the cores that read a changed file.
    fn update_rule_source(&mut self, key: &str) -> Result<Value> {
        let Some(record) = self.host.resources_get(RESOURCE, key)? else {
            return Err(fail("ruleset_source_missing", "This rule set has no remote source"));
        };
        let mut data = g(&record, "data").clone();
        let name = js::text(g(&data, "name"));
        let url = js::text(g(&data, "url"));
        let fetched = self.fetch_rule_set(&name, &url, &js::text(g(&data, "via_exit")));
        let ts = now() as u64;
        data["last_checked_at"] = json!(ts);
        let interval = g(&data, "interval_hours").as_u64().unwrap_or(DEFAULT_HOURS as u64);
        let outcome = match fetched {
            Ok((info, changed)) => {
                let sha = js::text(g(&info, "sha256"));
                // Only new content restarts the cores that read the file.
                let restarted = if changed { self.restart_rule_set_users(&name)? } else { Vec::new() };
                if changed || g(&data, "last_updated_at").as_u64().unwrap_or(0) == 0 {
                    data["last_updated_at"] = json!(ts);
                }
                data["changed"] = json!(changed);
                if changed {
                    data["restarted"] = json!(restarted);
                }
                data["state"] = json!("ready");
                data["bytes"] = g(&info, "bytes").clone();
                data["sha256"] = json!(sha);
                data["last_error"] = json!("");
                data["consecutive_failures"] = json!(0);
                data["next_update_at"] = json!(if interval > 0 { ts.saturating_add(interval * 3_600_000) } else { 0 });
                Ok(json!({"name": name, "changed": changed, "bytes": data["bytes"], "restarted": restarted}))
            }
            Err(err) => {
                // The file in place stays; retries back off.
                let failures = g(&data, "consecutive_failures").as_u64().unwrap_or(0).saturating_add(1);
                let backoff = (RETRY_BASE_MS << failures.saturating_sub(1).min(6)).min(RETRY_MAX_MS);
                data["state"] = json!("error");
                data["consecutive_failures"] = json!(failures);
                data["last_error"] = json!(err.to_string());
                data["next_update_at"] = json!(ts.saturating_add(backoff));
                Err(err)
            }
        };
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
    fn fetch_rule_set(&self, name: &str, url: &str, via_exit: &str) -> Result<(Value, bool)> {
        if !self.files {
            return Err(fail("files_unsupported", "This Veer version cannot keep rule-set files; upgrade Veer"));
        }
        let Some(kind) = files::rule_file(name) else {
            return Err(fail("ruleset_unsupported", "Unsupported rule-set file name"));
        };
        let url = validate_url(url)?;
        let (interface, source_ip) = if via_exit.is_empty() {
            let first = self.upstream_interfaces()?.into_iter().map(|l| js::text(g(&l, "name"))).find(|n| !n.is_empty());
            (first.ok_or_else(|| fail("ruleset_fetch_failed", "No uplink interface to download through"))?, None)
        } else {
            self.exit_route(via_exit, "ruleset_fetch_failed")?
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
        // The same content is not written again (and restarts nothing); a
        // comparison that cannot be made just writes the file.
        if let Ok(Some(info)) = self.stored_same(name, &content) {
            return Ok((info, false));
        }
        let info = self.host.call("files.put", json!([put])).map_err(|err| fail("ruleset_write_failed", &format!("Could not store the rule set: {err}")))?;
        Ok((info, true))
    }

    /// Stops each applied core whose active configuration reads `name`; the
    /// repair after the event starts it again with the files copied anew.
    fn restart_rule_set_users(&mut self, name: &str) -> Result<Vec<String>> {
        if !self.work_dir {
            return Ok(Vec::new());
        }
        let mut stopped = Vec::new();
        for (key, lease) in self.all_leases()? {
            let driver = text(g(&lease, "plan"), "driver").to_string();
            if !flag(&lease, "active") || !matches!(driver.as_str(), "mihomo" | "sing_box") {
                continue;
            }
            let Some(config) = self.secret_get(&format!("active_{key}"))? else {
                continue;
            };
            if files::reads(&driver, &config, name) {
                self.host.call("process.stop", json!([format!("vpn_{key}")]))?;
                stopped.push(key);
            }
        }
        if !stopped.is_empty() {
            self.arm_event_check()?;
        }
        Ok(stopped)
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
        assert!(check_download(RuleFile::RuleSet("binary"), b"SRS\x01", &[], None).is_none());
        assert!(check_download(RuleFile::Geo("GeoSite.dat"), &[0x0a, 1], &[], None).is_none());
        assert!(check_download(RuleFile::Geo("Country.mmdb"), &[1, 2], b"no marker", None).is_some());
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
