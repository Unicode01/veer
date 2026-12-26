//! Subscription lists: the bounded, chunked download and the stored tables.
//!
//! A download runs on the plugin's `lists` worker instance (`worker.dispatch`)
//! one step per dispatch, so no handler runs long: a step makes at most one
//! HTTP request (10 s at most) for at most 1 MiB and hands it to the reader
//! of the list's format (`formats`), which turns it into entries. The
//! instance keeps the download between steps; when a step is done it sets the
//! one-shot timer [`STEP_TIMER`] with what it did, which wakes the main
//! instance, which dispatches the next step. A worker
//! instance cannot dispatch work itself (`worker.dispatch` belongs to the
//! main instance), hence the round trip.
//!
//! The last step sorts the entries and writes the table into the blob
//! `list-<key>`; the main instance reads it back into the service. Design:
//! docs/plugins/dns_core/DESIGN.md §10.4.
//!
//! A list uploaded as a file goes the same way, read from the plugin's file
//! area in the same parts instead of over HTTP (§14).

use std::net::IpAddr;

use veer_plugin::js::{self, get as g};
use veer_plugin::{json, Host, Value};

use crate::formats::{too_large, Reader, MAX_ENTRIES};
use crate::rules::{blob_header, read_blob_header, ListTable, Table, BLOB_HEADER};

/// The `worker.dispatch` instance that downloads.
pub const WORKER: &str = "lists";
/// The plugin's file area with the uploaded lists.
pub const AREA: &str = "rulesets";
pub const STEP_HANDLER: &str = "onListStep";
/// Set by the `lists` instance after every step: it wakes the main instance.
pub const STEP_TIMER: &str = "dns_core_lists_step";
/// The host's shortest timer.
pub const TIMER_MIN_MS: u64 = 10;

/// The part asked for in one request, halved after a timeout down to
/// [`MIN_CHUNK`].
pub const CHUNK: u64 = 1 << 20;
pub const MIN_CHUNK: u64 = 64 << 10;
/// Requests that time out at one place before the download gives up.
const TRIES: u32 = 3;
pub const REQUEST_TIMEOUT_MS: u64 = 10_000;
/// The host's limit on one response body.
pub const HOST_MAX_RESPONSE: u64 = 4 << 20;
const MAX_REDIRECTS: u32 = 5;
/// How long a download may take, and the bytes per second that give it more
/// time: fewer than the smallest part needs to arrive before its request
/// times out. The other lists wait for this one, and a server that sends a
/// few bytes per part would keep them waiting for days.
const DEADLINE_MS: u64 = 10 * 60_000;
const SLOWEST: u64 = 4 << 10;
/// What an ETag or Last-Modified and an error may take in a list's state,
/// which holds 4096 bytes: most of what they say is up to the server.
const MAX_VALIDATOR: usize = 512;
const MAX_ERROR: usize = 1000;
/// Goes up when a list can be read differently from before. A table read by
/// an earlier version serves on, but the next check fetches its list whole
/// instead of asking whether it has changed.
pub const READER: u64 = 2;
/// What `blob.read` and `blob.write` move at once.
const BLOB_CHUNK: usize = 1 << 20;

/// The blob of a rule set's list: `list-<key>`, shortened with a hash when
/// the key is too long for a blob key (64 characters).
pub fn blob_key(rule: &str) -> String {
    let key = format!("list-{rule}");
    if key.len() <= 64 {
        return key;
    }
    let mut end = rule.len().min(40);
    while end > 0 && !rule.is_char_boundary(end) {
        end -= 1;
    }
    format!("list-{}-{:016x}", &rule[..end], fnv64(rule.as_bytes()))
}

pub fn fnv64(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf2_9ce4_8422_2325u64, |state, byte| (state ^ *byte as u64).wrapping_mul(0x0100_0000_01b3))
}

/// What the `url_hash` of a list's state holds: a fetched table belongs to
/// the address it came from and the categories that were read of it.
pub fn url_hash(url: &str, category: &str) -> String {
    if category.is_empty() {
        return format!("{:016x}", fnv64(url.as_bytes()));
    }
    format!("{:016x}", fnv64(format!("{url}\n{category}").as_bytes()))
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = Vec::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(DIGITS[(byte >> 4) as usize]);
        out.push(DIGITS[(byte & 15) as usize]);
    }
    String::from_utf8(out).unwrap_or_default()
}

pub fn hex_decode(text: &str) -> Option<Vec<u8>> {
    let digit = |byte: u8| (byte as char).to_digit(16).map(|value| value as u8);
    let (pairs, rest) = text.as_bytes().as_chunks::<2>();
    if !rest.is_empty() {
        return None;
    }
    pairs.iter().map(|&[hi, lo]| Some((digit(hi)? << 4) | digit(lo)?)).collect()
}

/// Gives the memory a download freed back to the system. glibc keeps freed
/// blocks of this size for the next request; a list is fetched once a day,
/// so the megabytes of a finished download would be held for nothing.
/// Other allocators return them without being told.
pub fn release_freed_memory() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    // SAFETY: malloc_trim hands free heap pages back to the kernel and
    // touches no block in use.
    unsafe {
        libc::malloc_trim(0);
    }
}

/// How a check ended, as the `lists` instance reports it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Finished {
    /// 304: the list has not changed.
    Unchanged,
    /// A new table is in the blob.
    Fetched { format: String, entries: usize, exceptions: usize, skipped: u64, bytes: u64, etag: String, last_modified: String },
    Failed(String),
}

impl Finished {
    pub fn to_json(&self) -> Value {
        match self {
            Finished::Unchanged => json!({"state": "unchanged"}),
            Finished::Fetched { format, entries, exceptions, skipped, bytes, etag, last_modified } => json!({
                "state": "fetched", "format": format, "entries": entries, "exceptions": exceptions, "skipped": skipped, "bytes": bytes,
                "etag": etag, "last_modified": last_modified,
            }),
            Finished::Failed(error) => json!({"state": "failed", "error": error}),
        }
    }

    pub fn from_json(value: &Value) -> Finished {
        let count = |name: &str| g(value, name).as_u64().unwrap_or(0);
        match js::text(g(value, "state")).as_str() {
            "unchanged" => Finished::Unchanged,
            "fetched" => Finished::Fetched {
                format: js::text(g(value, "format")),
                entries: count("entries") as usize,
                exceptions: count("exceptions") as usize,
                skipped: count("skipped"),
                bytes: count("bytes"),
                etag: js::text(g(value, "etag")),
                last_modified: js::text(g(value, "last_modified")),
            },
            _ => Finished::Failed(js::or(g(value, "error"), &json!("the download failed")).as_str().unwrap_or("the download failed").to_string()),
        }
    }
}

/// A header of a `net.http.request` response; names in any case.
fn header(response: &Value, name: &str) -> String {
    match g(response, "headers") {
        Value::Object(headers) => headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, values)| match values {
                Value::Array(items) => items.first().map(js::text).unwrap_or_default(),
                other => js::text(other),
            })
            .unwrap_or_default()
            .trim()
            .to_string(),
        _ => String::new(),
    }
}

/// `bytes 0-1048575/5000000`: the first and last byte and the total, which
/// may be unknown (`*`).
pub fn content_range(text: &str) -> Option<(u64, u64, Option<u64>)> {
    let rest = text.trim().strip_prefix("bytes")?.trim_start();
    let (range, total) = rest.split_once('/')?;
    let (first, last) = range.trim().split_once('-')?;
    let (first, last): (u64, u64) = (first.trim().parse().ok()?, last.trim().parse().ok()?);
    if last < first {
        return None;
    }
    let total = match total.trim() {
        "*" => None,
        number => {
            let n: u64 = number.parse().ok()?;
            if last.checked_add(1).is_none_or(|end| n < end) {
                return None;
            }
            Some(n)
        }
    };
    Some((first, last, total))
}

fn content_range_total(text: &str) -> Option<u64> {
    let rest = text.trim().strip_prefix("bytes")?.trim_start();
    let (_, total) = rest.split_once('/')?;
    total.trim().parse::<u64>().ok()
}

/// The address `location` points to, seen from `base`.
pub fn resolve_url(base: &str, location: &str) -> Option<String> {
    let location = location.trim().split('#').next().unwrap_or("").trim();
    let lower = location.to_ascii_lowercase();
    if lower.starts_with("http://") || lower.starts_with("https://") {
        return Some(location.to_string());
    }
    let (scheme, rest) = base.split_once("://")?;
    if let Some(network) = location.strip_prefix("//") {
        return Some(format!("{scheme}://{network}"));
    }
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let origin = format!("{scheme}://{}", &rest[..authority_end]);
    if location.starts_with('/') {
        return Some(format!("{origin}{location}"));
    }
    if location.starts_with('?') {
        let path = rest[authority_end..].split(['?', '#']).next().unwrap_or("");
        let path = if path.is_empty() { "/" } else { path };
        return Some(format!("{origin}{path}{location}"));
    }
    if location.contains("://") || location.is_empty() {
        return None;
    }
    let path = rest[authority_end..].split(['?', '#']).next().unwrap_or("");
    let directory = match path.rfind('/') {
        Some(at) => &path[..=at],
        None => "/",
    };
    Some(format!("{origin}{directory}{location}"))
}

/// The host part of an address, without port or brackets.
pub fn url_host(url: &str) -> String {
    let rest = url.split_once("://").map(|(_, rest)| rest).unwrap_or(url);
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if let Some(bracketed) = authority.strip_prefix('[') {
        return bracketed.split(']').next().unwrap_or("").to_string();
    }
    authority.rsplit_once(':').map(|(host, _)| host).unwrap_or(authority).to_string()
}

/// The bytes a character takes in JSON at most.
fn json_len(c: char) -> usize {
    match c {
        '"' | '\\' => 2,
        '\0'..='\x1f' | '<' | '>' | '&' | '\u{2028}' | '\u{2029}' => 6,
        c => c.len_utf8(),
    }
}

/// As much of an error as a list's state has room for.
pub fn cut_error(error: &str) -> String {
    let mut size = 0;
    let fits = |c: &char| {
        size += json_len(*c);
        size <= MAX_ERROR
    };
    error.chars().take_while(fits).collect()
}

fn is_timeout(error: &str) -> bool {
    let lower = error.to_ascii_lowercase();
    lower.contains("timeout") || lower.contains("timed out") || lower.contains("deadline")
}

/// The ETag (if strong) or Last-Modified a ranged request names in
/// `If-Range`; the same values tell whether the file changed between parts.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Validator {
    etag: String,
    last_modified: String,
}

impl Validator {
    /// One that is too long to be kept is as good as none.
    fn of(response: &Value) -> Validator {
        let short = |name: &str| {
            let value = header(response, name);
            if value.chars().map(json_len).sum::<usize>() <= MAX_VALIDATOR { value } else { String::new() }
        };
        Validator { etag: short("ETag"), last_modified: short("Last-Modified") }
    }

    fn if_range(&self) -> Option<&str> {
        if !self.etag.is_empty() && !self.etag.starts_with("W/") {
            return Some(&self.etag);
        }
        (!self.last_modified.is_empty()).then_some(self.last_modified.as_str())
    }

    /// The response is of another version of the file.
    fn differs(&self, response: &Validator) -> bool {
        if !self.etag.is_empty() && !response.etag.is_empty() {
            return self.etag != response.etag;
        }
        !self.last_modified.is_empty() && !response.last_modified.is_empty() && self.last_modified != response.last_modified
    }
}

/// One download, kept by the `lists` instance between its steps.
pub struct Download {
    job: String,
    key: String,
    url: String,
    /// The uploaded file that is read instead of `url`.
    file: String,
    interface: String,
    /// The DNS servers asked for the name the host connects to.
    resolvers: Vec<String>,
    /// `{"url", "username", "password"}`, or null.
    proxy: Value,
    /// What the last successful check stored: the first request is
    /// conditional on it.
    known: Validator,
    /// What the first part of this download said.
    validator: Option<Validator>,
    offset: u64,
    /// The whole file's size, once known.
    total: u64,
    chunk: u64,
    tries: u32,
    redirects: u32,
    restarts: u32,
    category: String,
    reader: Reader,
    bytes: u64,
    /// When it started (the host's monotonic clock), and all that arrived
    /// since then, also before a restart.
    started_ms: u64,
    arrived: u64,
    /// Every byte is in: the next step writes the table.
    received: bool,
}

/// What a step came to.
enum Step {
    More,
    Done(Finished),
}

impl Download {
    pub fn new(payload: &Value, now_ms: u64) -> Download {
        let category = js::text(g(payload, "category"));
        Download {
            job: js::text(g(payload, "job")),
            key: js::text(g(payload, "key")),
            url: js::text(g(payload, "url")),
            file: js::text(g(payload, "file")),
            interface: js::text(g(payload, "interface")),
            resolvers: js::array(g(payload, "resolvers")).iter().map(js::text).collect(),
            proxy: g(payload, "proxy").clone(),
            known: Validator { etag: js::text(g(payload, "etag")), last_modified: js::text(g(payload, "last_modified")) },
            validator: None,
            offset: 0,
            total: 0,
            chunk: CHUNK,
            tries: 0,
            redirects: 0,
            restarts: 0,
            reader: Reader::new(&category),
            category,
            bytes: 0,
            started_ms: now_ms,
            arrived: 0,
            received: false,
        }
    }

    fn request(&self) -> Value {
        let mut headers = json!({"Accept-Encoding": "identity", "Range": format!("bytes={}-{}", self.offset, self.offset + self.chunk - 1)});
        if self.offset == 0 && self.restarts == 0 {
            if !self.known.etag.is_empty() {
                headers["If-None-Match"] = json!(self.known.etag);
            } else if !self.known.last_modified.is_empty() {
                headers["If-Modified-Since"] = json!(self.known.last_modified);
            }
        }
        if self.offset > 0 {
            if let Some(validator) = self.validator.as_ref().and_then(Validator::if_range) {
                headers["If-Range"] = json!(validator);
            }
        }
        // The next part comes over the same connection; a host that does not
        // keep connections leaves the field alone.
        let mut request = json!({
            "url": self.url, "method": "GET", "interface": self.interface, "timeout_ms": REQUEST_TIMEOUT_MS,
            "max_response_bytes": HOST_MAX_RESPONSE, "follow_redirects": false, "headers": headers, "reuse_connection": true,
        });
        // The name this host looks up: the proxy's when there is one, which
        // then looks up the target's itself.
        let proxy = js::text(g(&self.proxy, "url"));
        let dialed = url_host(if proxy.is_empty() { &self.url } else { &proxy });
        if !self.resolvers.is_empty() && dialed.parse::<IpAddr>().is_err() {
            request["resolvers"] = json!(self.resolvers);
        }
        if !proxy.is_empty() {
            request["proxy"] = json!(proxy);
            for (field, value) in [("proxy_username", g(&self.proxy, "username")), ("proxy_password", g(&self.proxy, "password"))] {
                if !js::text(value).is_empty() {
                    request[field] = value.clone();
                }
            }
        }
        request
    }

    fn fail(&self, message: impl Into<String>) -> Step {
        Step::Done(Finished::Failed(cut_error(&message.into())))
    }

    /// The download starts over: the file changed while it ran.
    fn restart(&mut self) -> Option<Step> {
        if self.restarts >= 1 {
            return Some(self.fail("the list changed again while it was being downloaded"));
        }
        self.restarts += 1;
        self.offset = 0;
        self.total = 0;
        self.bytes = 0;
        self.chunk = CHUNK;
        self.tries = 0;
        self.validator = None;
        self.reader = Reader::new(&self.category);
        None
    }

    /// Reads a part of the file, which is `total` bytes long if that is known.
    fn feed(&mut self, body: &[u8], total: Option<u64>) -> Option<Step> {
        self.bytes += body.len() as u64;
        self.arrived += body.len() as u64;
        self.offset += body.len() as u64;
        self.total = total.unwrap_or(0);
        if let Err(error) = self.reader.feed(body) {
            return Some(self.fail(error));
        }
        // What is read of a file with categories can end long before the file.
        let limit = self.reader.max_file();
        if self.bytes.max(total.unwrap_or(0)) > limit && !self.reader.complete() {
            return Some(self.fail(too_large(limit)));
        }
        None
    }

    fn advance(&mut self, host: &Host) -> Step {
        if self.received {
            return self.store(host);
        }
        if !self.file.is_empty() {
            return self.read_file(host);
        }
        if host.monotonic_ms().saturating_sub(self.started_ms) > DEADLINE_MS + self.arrived * 1000 / SLOWEST {
            return self.fail(format!("the server is too slow: {} bytes in {} minutes", self.arrived, (host.monotonic_ms() - self.started_ms) / 60_000));
        }
        let response = match host.call("net.http.request", json!([self.request()])) {
            Ok(response) => response,
            Err(err) => return self.request_failed(&err.to_string()),
        };
        let encoding = header(&response, "Content-Encoding");
        if !encoding.is_empty() && !encoding.eq_ignore_ascii_case("identity") {
            return self.fail(format!("the server sent the list compressed ({encoding}), which is not supported"));
        }
        let status = g(&response, "status_code").as_u64().unwrap_or(0);
        let body = match g(&response, "body_text").as_str() {
            Some(text) => text.as_bytes().to_vec(),
            None => match hex_decode(g(&response, "body_hex").as_str().unwrap_or("")) {
                Some(bytes) => bytes,
                None => return self.fail("the response body could not be read"),
            },
        };
        match status {
            301 | 302 | 303 | 307 | 308 => {
                let location = header(&response, "Location");
                self.redirects += 1;
                if self.redirects > MAX_REDIRECTS {
                    return self.fail(format!("more than {MAX_REDIRECTS} redirects"));
                }
                match resolve_url(&self.url, &location).filter(|u| crate::config::valid_url(u)) {
                    Some(next) => {
                        self.url = next;
                        Step::More
                    }
                    None => self.fail(format!("a redirect to {location:?} cannot be followed")),
                }
            }
            304 if self.offset == 0 && self.restarts == 0 => Step::Done(Finished::Unchanged),
            206 => {
                let Some((first, last, total)) = content_range(&header(&response, "Content-Range")) else {
                    return self.fail("a partial response without a valid Content-Range");
                };
                let expected = last.checked_sub(first).and_then(|diff| diff.checked_add(1));
                if first != self.offset || expected != Some(body.len() as u64) {
                    return self.fail(format!("the server sent bytes {first}-{last} for a request from byte {}", self.offset));
                }
                let seen = Validator::of(&response);
                match &self.validator {
                    None => self.validator = Some(seen),
                    Some(validator) if validator.differs(&seen) => {
                        return self.restart().unwrap_or(Step::More);
                    }
                    Some(_) => {}
                }
                if let Some(step) = self.feed(&body, total) {
                    return step;
                }
                self.tries = 0;
                self.received = self.reader.complete()
                    || match total {
                        Some(total) => self.offset >= total,
                        // Without a total, a short part is the last one.
                        None => (body.len() as u64) < self.chunk,
                    };
                Step::More
            }
            200 => {
                // The whole file: the server ignores ranges, or the file
                // changed since the first part (If-Range).
                if self.offset > 0 {
                    if let Some(step) = self.restart() {
                        return step;
                    }
                }
                self.validator = Some(Validator::of(&response));
                if let Some(step) = self.feed(&body, None) {
                    return step;
                }
                self.received = true;
                Step::More
            }
            // Past the end: nothing more to read, unless the file is
            // another one now (it shrank).
            416 => {
                let shrank = content_range_total(&header(&response, "Content-Range")).is_some_and(|total| total < self.offset);
                if shrank || self.validator.as_ref().is_some_and(|validator| validator.differs(&Validator::of(&response))) {
                    return self.restart().unwrap_or(Step::More);
                }
                self.received = true;
                Step::More
            }
            407 if !js::text(g(&self.proxy, "url")).is_empty() => {
                let missing = js::text(g(&self.proxy, "username")).is_empty();
                self.fail(format!("the proxy {} (HTTP 407)", if missing { "wants a user name and password" } else { "refused the user name or password" }))
            }
            other => self.fail(format!("HTTP {other}")),
        }
    }

    /// The next part of an uploaded file. Its SHA-256 stands where a
    /// download has its ETag: it tells whether the file was replaced since
    /// the last part and, kept in the list's state, since the last import.
    fn read_file(&mut self, host: &Host) -> Step {
        let part = match host.call("files.read", json!([{"area": AREA, "name": self.file, "offset": self.offset, "max_bytes": CHUNK}])) {
            Ok(part) if part.is_null() => return self.fail(format!("the file {} is not there; upload it again", self.file)),
            Ok(part) => part,
            Err(err) => return self.fail(format!("the file {} could not be read: {err}", self.file)),
        };
        let seen = Validator { etag: js::text(g(g(&part, "file"), "sha256")), last_modified: String::new() };
        if self.validator.as_ref().is_some_and(|validator| validator.differs(&seen)) {
            return self.restart().unwrap_or(Step::More);
        }
        self.validator = Some(seen);
        let Some(body) = hex_decode(g(&part, "payload_hex").as_str().unwrap_or("")) else {
            return self.fail(format!("the file {} could not be read", self.file));
        };
        if let Some(step) = self.feed(&body, g(&part, "size").as_u64()) {
            return step;
        }
        self.received = body.is_empty() || js::is_true(g(&part, "eof")) || self.reader.complete();
        Step::More
    }

    fn request_failed(&mut self, error: &str) -> Step {
        if error.contains("exceeds") {
            // A body over the host's limit: the server sent the whole file
            // for a request of one part.
            if self.offset > 0 {
                if let Some(step) = self.restart() {
                    return step;
                }
                return Step::More;
            }
            return self.fail(format!("the list is larger than {} MiB and the server does not support ranged downloads", HOST_MAX_RESPONSE >> 20));
        }
        if is_timeout(error) {
            self.tries += 1;
            if self.tries >= TRIES {
                return self.fail(format!("timed out {TRIES} times at byte {}: {error}", self.offset));
            }
            self.chunk = (self.chunk / 2).max(MIN_CHUNK);
            return Step::More;
        }
        self.fail(error.to_string())
    }

    /// Sorts the entries and writes the table into the blob.
    fn store(&mut self, host: &Host) -> Step {
        let found = match self.reader.finish() {
            Ok(found) => found,
            Err(error) => return self.fail(error),
        };
        // A page that is not a list (an error page, a login page) must not
        // take the place of the table of the last good fetch.
        if found.entries.is_empty() {
            return self.fail(format!("no domain names were found in the list ({} bytes, {} entries skipped)", self.bytes, found.skipped));
        }
        let skipped = found.skipped;
        let entries = Table::from_unsorted(found.entries);
        let exceptions = Table::from_unsorted(found.exceptions);
        let list = ListTable { entries, exceptions };
        if let Err(err) = write_blob(host, &blob_key(&self.key), &list) {
            return self.fail(format!("the list could not be stored: {err}"));
        }
        let validator = self.validator.clone().unwrap_or_default();
        Step::Done(Finished::Fetched {
            format: self.reader.format().to_string(),
            entries: list.entries.len(),
            exceptions: list.exceptions.len(),
            skipped,
            bytes: self.bytes,
            etag: validator.etag,
            last_modified: validator.last_modified,
        })
    }
}

/// The `lists` instance's side: one download at a time.
#[derive(Default)]
pub struct Fetcher {
    download: Option<Download>,
}

impl Fetcher {
    /// Runs one step of the job in `payload` and returns what the main
    /// instance is told.
    pub fn step(&mut self, host: &Host, payload: &Value) -> Value {
        let job = js::text(g(payload, "job"));
        if js::is_true(g(payload, "start")) {
            self.download = Some(Download::new(payload, host.monotonic_ms()));
        }
        let step = match self.download.as_mut() {
            Some(download) if download.job == job => download.advance(host),
            // The instance was made again since the job started.
            _ => Step::Done(Finished::Failed("the download was interrupted".to_string())),
        };
        match step {
            Step::More => {
                let mut report = json!({"job": job, "done": false});
                if let Some(download) = &self.download {
                    (report["bytes"], report["total"], report["received"]) = (json!(download.bytes), json!(download.total), json!(download.received));
                }
                report
            }
            Step::Done(finished) => {
                if self.download.as_ref().is_some_and(|download| download.job == job) {
                    self.download = None;
                }
                json!({"job": job, "done": true, "result": finished.to_json()})
            }
        }
    }

    #[cfg(test)]
    pub fn busy(&self) -> bool {
        self.download.is_some()
    }
}

/// Writes the table in parts of at most 1 MiB.
pub fn write_blob(host: &Host, key: &str, list: &ListTable) -> veer_plugin::Result<()> {
    let (entries, exceptions) = (list.entries.entries(), list.exceptions.entries());
    let total = BLOB_HEADER + 8 * (entries.len() + exceptions.len());
    let upload = host.call("blob.begin", json!([{"key": key, "expected_bytes": total}]))?;
    let upload_id = js::text(g(&upload, "upload_id"));
    let written = (|| -> veer_plugin::Result<()> {
        let mut buffer = Vec::with_capacity(BLOB_CHUNK.min(total));
        buffer.extend_from_slice(&blob_header(entries, exceptions));
        let mut offset = 0usize;
        for value in entries.iter().chain(exceptions) {
            if buffer.len() + 8 > BLOB_CHUNK {
                host.call("blob.write", json!([{"upload_id": upload_id, "offset": offset, "payload_hex": hex_encode(&buffer)}]))?;
                offset += buffer.len();
                buffer.clear();
            }
            buffer.extend_from_slice(&value.to_le_bytes());
        }
        host.call("blob.write", json!([{"upload_id": upload_id, "offset": offset, "payload_hex": hex_encode(&buffer)}]))?;
        host.call("blob.commit", json!([{"upload_id": upload_id}]))?;
        Ok(())
    })();
    if written.is_err() {
        let _ = host.call("blob.abort", json!([{"upload_id": upload_id}]));
    }
    written
}

/// Reads a stored table back, part by part, without a copy of the whole
/// blob. An error when it is missing or does not add up.
pub fn read_blob(host: &Host, key: &str) -> Result<ListTable, String> {
    let mut values: Vec<u64> = Vec::new();
    let mut counts = None;
    let mut offset = 0u64;
    let mut carry: Vec<u8> = Vec::new();
    loop {
        let part = host.call("blob.read", json!([{"key": key, "offset": offset, "max_bytes": BLOB_CHUNK}])).map_err(|err| err.to_string())?;
        if part.is_null() {
            return Err("the stored list is missing".to_string());
        }
        let bytes = hex_decode(g(&part, "payload_hex").as_str().unwrap_or("")).ok_or("the stored list could not be read")?;
        offset += bytes.len() as u64;
        carry.extend_from_slice(&bytes);
        if counts.is_none() && carry.len() >= BLOB_HEADER {
            let (entries, exceptions, sum) = read_blob_header(&carry).ok_or("the stored list has no valid header")?;
            let total_entries = entries.checked_add(exceptions).filter(|&n| n <= MAX_ENTRIES).ok_or("the stored list exceeds the entry limit")?;
            let expected_bytes = (BLOB_HEADER as u64).checked_add((total_entries as u64).checked_mul(8).ok_or("the stored list has the wrong size")?).ok_or("the stored list has the wrong size")?;
            let stored = g(g(&part, "blob"), "bytes").as_u64().unwrap_or(0);
            if stored != expected_bytes {
                return Err("the stored list has the wrong size".to_string());
            }
            values.reserve_exact(total_entries);
            counts = Some((entries, exceptions, sum));
            carry.drain(..BLOB_HEADER);
        }
        if let Some((entries, exceptions, _)) = counts {
            let max_total = entries + exceptions;
            let (chunks, _) = carry.as_chunks::<8>();
            let whole = chunks.len() * 8;
            if values.len().saturating_add(chunks.len()) > max_total {
                return Err("the stored list has the wrong size".to_string());
            }
            values.extend(chunks.iter().copied().map(u64::from_le_bytes));
            carry.drain(..whole);
        }
        if js::is_true(g(&part, "eof")) || bytes.is_empty() {
            break;
        }
    }
    let (entries, exceptions, sum) = counts.ok_or("the stored list has no valid header")?;
    if values.len() != entries + exceptions || !carry.is_empty() {
        return Err("the stored list is cut short".to_string());
    }
    if crate::rules::checksum(&values[..entries], &values[entries..]) != sum {
        return Err("the stored list is damaged".to_string());
    }
    let exception_values = values.split_off(entries);
    let entries = Table::from_sorted(values).ok_or("the stored list is not sorted")?;
    let exceptions = Table::from_sorted(exception_values).ok_or("the stored list is not sorted")?;
    Ok(ListTable { entries, exceptions })
}

/// How long after the `failures`-th failure in a row a list is tried
/// again: 5 min, doubled each time, at most 6 h.
pub fn retry_delay_ms(failures: u64) -> u64 {
    let first = 5 * 60_000u64;
    let doublings = failures.saturating_sub(1).min(16);
    first.saturating_mul(1 << doublings).min(6 * 3_600_000)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn helpers_read_what_servers_send() {
        assert_eq!(content_range("bytes 0-1048575/5000000"), Some((0, 1_048_575, Some(5_000_000))));
        assert_eq!(content_range("bytes 10-19/*"), Some((10, 19, None)));
        for bad in ["", "bytes */100", "bytes 5-4/10", "items 0-1/2", "bytes 0-1"] {
            assert_eq!(content_range(bad), None, "{bad}");
        }
        let base = "https://lists.example/a/b/list.txt?x=1";
        assert_eq!(resolve_url(base, "https://cdn.example/l.txt").as_deref(), Some("https://cdn.example/l.txt"));
        assert_eq!(resolve_url(base, "//cdn.example/l.txt").as_deref(), Some("https://cdn.example/l.txt"));
        assert_eq!(resolve_url(base, "/root.txt").as_deref(), Some("https://lists.example/root.txt"));
        assert_eq!(resolve_url(base, "other.txt").as_deref(), Some("https://lists.example/a/b/other.txt"));
        assert_eq!(resolve_url("http://h.example", "x.txt").as_deref(), Some("http://h.example/x.txt"));
        assert_eq!(resolve_url(base, "ftp://x/y"), None);
        assert_eq!(url_host("https://lists.example:8443/x"), "lists.example");
        assert_eq!(url_host("http://[2001:db8::1]:80/x"), "2001:db8::1");
        assert_eq!(url_host("http://10.0.0.1/x"), "10.0.0.1");
        assert_eq!(hex_decode(&hex_encode(&[0, 1, 0xab, 0xff])), Some(vec![0, 1, 0xab, 0xff]));
        assert_eq!(hex_decode("abc"), None);
        assert_eq!(hex_decode("zz"), None);
        assert_eq!(blob_key("ads"), "list-ads");
        let long = "a".repeat(64);
        assert!(blob_key(&long).len() <= 64);
        assert_ne!(blob_key(&long), blob_key(&("a".repeat(63) + "b")));
        // Pinned: the tables on disk are found again by it.
        assert_eq!(url_hash("http://lists.example/hosts.txt", ""), format!("{:016x}", fnv64(b"http://lists.example/hosts.txt")));
        assert_ne!(url_hash("http://lists.example/geosite.dat", "cn"), url_hash("http://lists.example/geosite.dat", ""));
        assert_ne!(url_hash("http://lists.example/geosite.dat", "cn"), url_hash("http://lists.example/geosite.dat", "google"));
        assert_eq!((retry_delay_ms(1), retry_delay_ms(2), retry_delay_ms(7), retry_delay_ms(40)), (300_000, 600_000, 19_200_000, 21_600_000));
        for finished in [
            Finished::Unchanged,
            Finished::Failed("HTTP 404".into()),
            Finished::Fetched { format: "srs".into(), entries: 3, exceptions: 1, skipped: 2, bytes: 99, etag: "\"x\"".into(), last_modified: String::new() },
        ] {
            assert_eq!(Finished::from_json(&finished.to_json()), finished);
        }
        let weak = Validator { etag: "W/\"1\"".into(), last_modified: "Mon".into() };
        assert_eq!(weak.if_range(), Some("Mon"));
        assert!(weak.differs(&Validator { etag: "W/\"2\"".into(), last_modified: "Mon".into() }));
        assert!(!Validator::default().differs(&weak));
    }
}
