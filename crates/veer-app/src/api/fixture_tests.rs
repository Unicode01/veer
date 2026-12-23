//! The differential corpus of groups 3d-2a, 3d-2 and 3d-3:
//! tests/fixtures/api/cases.json run against the Rust server on loopback,
//! compared with Go's answers (results.jsonl from
//! tests/gocompat/api_server_fixture_test.go.txt). The "plugins" profile
//! serves the fixture plugins of tests/fixtures/api/plugins.json, which
//! both harnesses write into the profile's plugins directory (one fixed
//! modification time); its process manager has the profile's database and
//! configuration and is shutting down (no reconcile runs). Go opened the
//! package, trust and repository routes to it with
//! plugins_remote_install_enabled; Rust serves them to root on the host
//! only (the local socket, `veer plugin install`), so the profile has a
//! second listener with the local chain as root behind the same security
//! headers, and its cases on those routes go there.
//!
//! Normalized on both sides (and only there): the Date header, the random
//! session id and signature inside session cookies (the ticket's JSON is
//! compared), CSRF tokens in bodies (derived from the session id), the
//! reconcile timestamps (`last_attempt_at`, `last_applied_at`),
//! multipart boundaries, the server's loopback address, the test binary's
//! directory (`{{exe_dir}}/`, under which the kernel runtime view shows the
//! module path), the 8-character session ids in log lines, and bodies over
//! 4 KiB (compared by SHA-256); for 3d-3 also the profile's directory
//! (`{{dir}}`, the plugins directory is under it), record, audit and
//! runtime status times, the managed network reload times and the catalog
//! hot reload check and reload times (`<time>`),
//! the secret store's random key ID and the host's uptime.
//!
//! Host data: Go ran the corpus in a network namespace with a fixed set of
//! links (tests/gocompat/api_core_netns.sh) and recorded what its handlers
//! saw in the first line of results.jsonl (`<host>`); this test injects
//! that inventory and those addresses (the API's host data hook and the
//! egress NAT inventory hook), so it compares on any OS. With
//! `RIIR_API_REAL_HOST=1` it reads the real host instead (run it inside the
//! same namespace script on Linux).
//!
//! The "core" profile's process manager is shutting down (Go's too): the
//! synchronous reconcile after a write returns at once as superseded, so
//! writes start no worker; the `runtime_state` action fills the manager
//! with the same workers, stats and plans on both sides.
//!
//! Compare modes: "" everything; "status" and "status_body" for requests
//! the HTTP parser decides (hyper's own replies differ in headers, see the
//! deviations); "host": everything when the test
//! reads the real host (`RIIR_API_REAL_HOST=1` in the namespace script),
//! the status otherwise (the kernel runtime view reads the kernel's
//! capabilities and every link's XDP support, which the injected data does
//! not cover); "host_summary": `/api/host-network`, whose host summary
//! (name, kernel, uptime) is Go's recorded one in injected mode;
//! "pprof": Go serves a profile, Rust 501.
//!
//! `RIIR_API_RUST_RESULTS=<file>` also writes the Rust lines there;
//! `RIIR_API_DUMP_DIR=<dir>` (both harnesses) writes each hashed body, as
//! compared, to `<dir>/<case name>.body`;
//! `RIIR_API_GO_RESULTS=<file>` compares with that Go output instead of the
//! embedded results.jsonl (a `veer_kfuncs` build against a Go binary built
//! with `-tags veer_kfuncs`: the kernel runtime view says whether the
//! helper module support is compiled in).

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use serde_json::Value;
use sha2::Digest;
use veer_gocompat::time::GoTime;

use super::*;
use crate::api_listener::serve_api_listener;
use crate::db::test_support::{open_test_db, TempDir, TestDb};
use crate::gohttp::testclient::{self, RawResponse};
use crate::model::WebSessionTicket;
use crate::system_accounts::tests::{standard_test_accounts, test_accounts_now};
use crate::web_auth::{raw_url_decode, WebAuthOptions, WEB_SESSION_COOKIE_NAME};

const CASES: &str = include_str!("../../tests/fixtures/api/cases.json");
const RESULTS: &str = include_str!("../../tests/fixtures/api/results.jsonl");
const PLUGINS: &str = include_str!("../../tests/fixtures/api/plugins.json");

const TOKEN: &str = "corpus-web-token-0123456789";

fn profile_config(name: &str) -> Config {
    let mut cfg = Config {
        api_key: TOKEN.into(),
        web_auth_realms_setting: vec!["system".to_string(), "token".to_string()].into_iter().collect(),
        ..Default::default()
    };
    match name {
        "proxy" => cfg.web_trusted_proxies = vec!["127.0.0.1".to_string()].into_iter().collect(),
        // The retired switch: it opens nothing now.
        "gate_open" => cfg.plugins_remote_install_enabled = true,
        "noui" => {
            cfg.web_ui_enabled_setting = Some(Box::new(false));
        }
        "tokenonly" => cfg.web_auth_realms_setting = Default::default(),
        "tls" => cfg.web_tls_setting = Some(Box::new(true)),
        "plugins" => cfg = crate::plugin_control_runtime::test_support::plugins_enabled_test_config(cfg),
        _ => {}
    }
    cfg
}

/// Go `riirAPIInstallPlugins`: the fixture plugins under `root`, every
/// file with the fixture's modification time.
fn install_plugins(root: &std::path::Path) {
    let fixture: Value = serde_json::from_str(PLUGINS).unwrap();
    let mtime = std::time::UNIX_EPOCH + Duration::from_secs(fixture["mtime_unix"].as_u64().unwrap());
    for (name, content) in fixture["files"].as_object().unwrap() {
        let path = root.join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, content.as_str().unwrap()).unwrap();
        std::fs::File::options().write(true).open(&path).unwrap().set_modified(mtime).unwrap();
    }
}

struct Profile {
    addr: SocketAddr,
    /// The profile's directory as JSON shows it.
    dir_json: String,
    pm: Arc<ProcessManager>,
    auth: Arc<WebAuth>,
    now: Arc<Mutex<GoTime>>,
    logs: Arc<Mutex<Vec<String>>>,
    server: crate::api_listener::ApiServer,
    /// The local chain as root (the plugins profile): the install routes.
    host: Option<(SocketAddr, crate::api_listener::ApiServer)>,
    _db: TestDb,
    _dir: TempDir,
}

fn start_profile(rt: &tokio::runtime::Runtime, name: &str) -> Profile {
    let _enter = rt.enter();
    let dir = TempDir::new();
    let files = standard_test_accounts(&dir);
    let mut cfg = profile_config(name);
    cfg.plugins_dir = dir.join("plugins");
    if name == "plugins" {
        install_plugins(&dir.0.join("plugins"));
    }
    let cfg = Arc::new(cfg);
    let dir_json = serde_json::to_string(&dir.0.to_string_lossy()).unwrap().trim_matches('"').to_string();
    let db = open_test_db();
    let pm = Arc::new(profile_pm(name, &db, &cfg));
    let now = Arc::new(Mutex::new(test_accounts_now()));
    let logs = Arc::new(Mutex::new(Vec::new()));
    let (clock, sink) = (Arc::clone(&now), Arc::clone(&logs));
    let relay_pm = Arc::clone(&pm);
    let panel_relay: crate::api_listener::PanelRelayFn = Arc::new(move || relay_pm.panel_relay_forward());
    let auth = Arc::new(crate::web_auth::new_web_auth(
        Arc::clone(&cfg),
        Some(db.db.clone()),
        Some(Arc::clone(&panel_relay)),
        WebAuthOptions {
            key: vec![7u8; 32],
            accounts: files,
            now: Some(Arc::new(move || clock.lock().clone())),
            logf: Some(Arc::new(move |line: &str| sink.lock().push(line.to_string()))),
            read_only_keys: None,
        },
    ));
    let handler = build_api_handler_with_auth(Arc::clone(&cfg), Some(db.db.clone()), Some(Arc::clone(&pm)), Arc::clone(&auth));
    let panel = cfg.web_tls_enabled().then(|| Arc::new(crate::api_tls::setup_panel_tls(Some(&cfg), &dir.0.to_string_lossy()).unwrap()));
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = serve_api_listener(listener, handler, panel, Some(panel_relay), api_server_params()).unwrap();
    let host = (name == "plugins").then(|| {
        let local = build_api_handlers(Arc::clone(&cfg), Some(db.db.clone()), Some(Arc::clone(&pm)), Arc::clone(&auth), None, None).local;
        let root: BoxHandler = Arc::new(move |w: &mut ResponseWriter, r: &mut Request| {
            r.ctx = r.ctx.with_value(Arc::new(crate::gohttp::server::UnixPeer { uid: 0, gid: 0, pid: None }));
            local.serve_http(w, r);
        });
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handler = security_headers_middleware(crate::gohttp::gzip::gzip_middleware(root));
        (addr, serve_api_listener(listener, handler, None, None, api_server_params()).unwrap())
    });
    Profile { addr, dir_json, pm, auth, now, logs, server, host, _db: db, _dir: dir }
}

/// Where the case goes: the install routes of a profile with the local
/// chain to the host's listener.
fn case_addr(p: &Profile, c: &Value) -> SocketAddr {
    // The request line of a raw case.
    let raw = s(c, "raw");
    let mut line = raw.split("\r\n").next().unwrap_or_default().split(' ');
    let (method, target) = match s(c, "method").as_str() {
        "" => (line.next().unwrap_or_default().to_string(), line.next().unwrap_or_default().to_string()),
        method => (method.to_string(), s(c, "target")),
    };
    match &p.host {
        Some((host, _)) if !method.is_empty() && s(c, "conn").is_empty() => {
            let request = Request::new(&method, target.split('?').next().unwrap_or_default(), Vec::new());
            if crate::api_plugin_install_policy::plugin_remote_install_api_request(&request) {
                *host
            } else {
                p.addr
            }
        }
        _ => p.addr,
    }
}

impl Drop for Profile {
    /// The plugins profile's reload leaves the applied catalog snapshot
    /// under TMPDIR (the daemon removes it at shutdown): remove it too.
    fn drop(&mut self) {
        self.pm.cleanup_plugin_catalog_snapshot();
    }
}

#[derive(Default, Clone)]
struct Saved {
    cookie: String,
    csrf: String,
}

fn s(v: &Value, key: &str) -> String {
    v.get(key).and_then(Value::as_str).unwrap_or("").to_string()
}

fn ticket(p: &Profile, realm: &str, iat: i64, seen: i64) -> String {
    let now = p.now.lock().unix_sec();
    let t = WebSessionTicket {
        version: 1,
        id: "AAAAAAAAAAAAAAAAAAAAAA".into(),
        realm: realm.into(),
        user: if realm == "system" { "root".into() } else { String::new() },
        issued_at: now + iat,
        seen_at: now + seen,
        fingerprint: p.auth.token_fingerprint(),
    };
    p.auth.encode_ticket(&t)
}

fn expand(p: &Profile, text: &str, saved: &BTreeMap<String, Saved>) -> String {
    let mut text = text.replace("{{addr}}", &p.addr.to_string()).replace("{{token}}", TOKEN);
    for (name, session) in saved {
        text = text.replace(&format!("{{{{cookie:{name}}}}}"), &session.cookie).replace(&format!("{{{{csrf:{name}}}}}"), &session.csrf);
    }
    while let Some(i) = text.find("{{ticket:") {
        let j = i + text[i..].find("}}").unwrap();
        let parts: Vec<&str> = text[i + 9..j].split(':').collect();
        let t = ticket(p, parts[0], parts[1].parse().unwrap(), parts[2].parse().unwrap());
        text = format!("{}{}{}", &text[..i], t, &text[j + 2..]);
    }
    while let Some(i) = text.find("{{repeat:") {
        let j = i + text[i..].find("}}").unwrap();
        let inner = &text[i + 9..j];
        let (what, n) = inner.rsplit_once(':').unwrap();
        let repeated = what.repeat(n.parse().unwrap());
        text = format!("{}{}{}", &text[..i], repeated, &text[j + 2..]);
    }
    text
}

fn request_bytes(p: &Profile, c: &Value, saved: &BTreeMap<String, Saved>) -> Vec<u8> {
    let raw = s(c, "raw");
    if !raw.is_empty() {
        return expand(p, &raw, saved).into_bytes();
    }
    let method = s(c, "method");
    let mut body = expand(p, &s(c, "body"), saved);
    body.push_str(&"a".repeat(c.get("body_repeat").and_then(Value::as_u64).unwrap_or(0) as usize));
    body.push_str(&s(c, "body_suffix"));
    let host = if s(c, "host").is_empty() { p.addr.to_string() } else { s(c, "host") };
    let mut out = format!("{method} {} HTTP/1.1\r\nHost: {host}\r\n", expand(p, &s(c, "target"), saved));
    for h in c.get("headers").and_then(Value::as_array).cloned().unwrap_or_default() {
        out.push_str(&format!("{}: {}\r\n", h[0].as_str().unwrap(), expand(p, h[1].as_str().unwrap(), saved)));
    }
    if !body.is_empty() || method == "POST" || method == "PUT" {
        if !c.get("no_content_type").and_then(Value::as_bool).unwrap_or(false) && !body.is_empty() {
            out.push_str("Content-Type: application/json\r\n");
        }
        out.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    out.push_str("Connection: close\r\n\r\n");
    out.push_str(&body);
    out.into_bytes()
}

/// Go `http.CanonicalHeaderKey`.
fn canonical(k: &str) -> String {
    crate::gohttp::header::canonical_mime_header_key(&k.to_ascii_lowercase())
}

fn normalize_cookie(v: &str) -> String {
    let (value, rest) = match v.split_once(';') {
        Some((a, b)) => (a, Some(b)),
        None => (v, None),
    };
    let Some((name, ticket)) = value.split_once('=') else { return v.to_string() };
    if name != WEB_SESSION_COOKIE_NAME || ticket.is_empty() {
        return v.to_string();
    }
    let body = ticket.split('.').next().unwrap_or("");
    let Some(payload) = raw_url_decode(body) else { return v.to_string() };
    let mut payload_text = String::from_utf8_lossy(&payload).into_owned();
    if let Ok(Value::Object(mut fields)) = serde_json::from_slice::<Value>(&payload) {
        if fields.contains_key("sid") {
            fields.insert("sid".into(), Value::String("<sid>".into()));
        }
        // Go's json.Marshal of a map: keys sorted, as serde_json's map is.
        payload_text = serde_json::to_string(&Value::Object(fields)).unwrap();
    }
    let mut out = format!("{name}=<ticket {payload_text}>");
    if let Some(rest) = rest {
        out.push(';');
        out.push_str(rest);
    }
    out
}

fn mask_hex60(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = String::new();
    let mut i = 0;
    while i < b.len() {
        let run = b[i..].iter().take_while(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(c)).count();
        if run >= 60 {
            // Go's regexp [0-9a-f]{60}: leftmost matches, one after another.
            out.push_str(&"<boundary>".repeat(run / 60));
            out.push_str(&s[i + run / 60 * 60..i + run]);
            i += run;
        } else if run > 0 {
            out.push_str(&s[i..i + run]);
            i += run;
        } else {
            let ch = s[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

fn mask_csrf(body: &str) -> String {
    let key = "\"csrf_token\":\"";
    let mut out = String::new();
    let mut rest = body;
    while let Some(i) = rest.find(key) {
        let start = i + key.len();
        let token_len = rest[start..].bytes().take_while(|c| c.is_ascii_alphanumeric() || *c == b'-' || *c == b'_').count();
        if token_len == 24 && rest[start + 24..].starts_with('"') {
            out.push_str(&rest[..start]);
            out.push_str("<csrf>");
            rest = &rest[start + 24..];
        } else {
            out.push_str(&rest[..start]);
            rest = &rest[start..];
        }
    }
    out.push_str(rest);
    out
}

/// The client's port in log lines (Go: `127\.0\.0\.1:[0-9]+`).
fn mask_client_port(line: &str) -> String {
    let key = "127.0.0.1:";
    let mut out = String::new();
    let mut rest = line;
    while let Some(i) = rest.find(key) {
        let start = i + key.len();
        let n = rest[start..].bytes().take_while(u8::is_ascii_digit).count();
        out.push_str(&rest[..start]);
        if n > 0 {
            out.push_str("<port>");
        }
        rest = &rest[start + n..];
    }
    out.push_str(rest);
    out
}

fn mask_session_ids(line: &str) -> String {
    let mut out = String::new();
    let mut rest = line;
    while let Some(i) = rest.find("session=") {
        let start = i + 8;
        let n = rest[start..].bytes().take_while(|c| c.is_ascii_alphanumeric() || *c == b'-' || *c == b'_').count();
        out.push_str(&rest[..start]);
        if n >= 8 {
            out.push_str("<sid>");
            rest = &rest[start + 8..];
        } else {
            rest = &rest[start..];
        }
    }
    out.push_str(rest);
    out
}

fn normalize(p: &Profile, name: &str, resp: Option<RawResponse>, logs: Vec<String>) -> Value {
    let addr = p.addr.to_string();
    let mask_dir = |text: &str| if p.dir_json.is_empty() { text.to_string() } else { text.replace(&p.dir_json, "{{dir}}") };
    let mut logs: Vec<Value> =
        logs.into_iter().map(|l| Value::String(mask_session_ids(&mask_client_port(&mask_dir(&l.replace(&addr, "{{addr}}")))))).collect();
    let Some(resp) = resp else {
        return serde_json::json!({"name": name, "status": 0, "reason": "", "proto": "", "headers": [], "body": "", "framing": "", "logs": logs, "error": "no response"});
    };
    // A masked reconcile time leaves the body's length to the clock, a
    // masked binary directory to where the binary runs.
    let timed = { let body = String::from_utf8_lossy(&resp.body); mask_volatile(&body) != body };
    let exe_dir = exe_dir_json();
    let has_exe_dir = !exe_dir.is_empty() && String::from_utf8_lossy(&resp.body).contains(&exe_dir);
    let has_dir = !p.dir_json.is_empty() && String::from_utf8_lossy(&resp.body).contains(&p.dir_json);
    // The profile's directory first: it may lie under the binary's (a
    // TMPDIR next to the test binary).
    let mask_exe_dir = |text: &str| {
        let text = if has_dir { mask_dir(text) } else { text.to_string() };
        if has_exe_dir {
            text.replace(&exe_dir, "{{exe_dir}}/")
        } else {
            text
        }
    };
    let mut headers: Vec<(String, String)> = resp
        .headers
        .iter()
        .map(|(k, v)| {
            let k = canonical(k);
            let v = mask_dir(&v.replace(&addr, "{{addr}}"));
            let v = match k.as_str() {
                "Content-Length" if timed || has_exe_dir || has_dir => "<length>".to_string(),
                "Date" => "<date>".to_string(),
                "Set-Cookie" => normalize_cookie(&v),
                _ => v,
            };
            (k, mask_hex60(&v))
        })
        .collect();
    headers.sort_by(|a, b| a.0.cmp(&b.0));
    let body_text = String::from_utf8(resp.body.clone()).ok().filter(|t| resp.body.len() <= 4096 && !t.contains('\u{FFFD}'));
    let body = match body_text {
        Some(t) => mask_hex60(&mask_volatile(&mask_csrf(&mask_exe_dir(&t).replace(&addr, "{{addr}}")))),
        None => {
            let hashed = match std::str::from_utf8(&resp.body) {
                Ok(text) if timed => mask_volatile(&mask_exe_dir(text)).into_bytes(),
                Ok(text) if has_exe_dir || has_dir => mask_exe_dir(text).into_bytes(),
                _ => resp.body.clone(),
            };
            if let Ok(dir) = std::env::var("RIIR_API_DUMP_DIR") {
                let _ = std::fs::write(std::path::Path::new(&dir).join(format!("{}.body", name.replace('/', "_"))), &hashed);
            }
            format!("sha256:{}:{}", hex(&sha2::Sha256::digest(&hashed)), hashed.len())
        }
    };
    logs.retain(|_| true);
    serde_json::json!({
        "name": name,
        "status": resp.status,
        "reason": resp.reason,
        "proto": resp.proto,
        "headers": headers.into_iter().map(|(k, v)| serde_json::json!([k, v])).collect::<Vec<_>>(),
        "body": body,
        "framing": resp.framing,
        "logs": logs,
    })
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn action(p: &Profile, what: &str) {
    match what {
        "runtime_state" => runtime_state(p),
        "set_ready" => p.pm.set_ready(true),
        "set_unready" => p.pm.set_ready(false),
        "begin_reconcile" => {
            p.pm.begin_dataplane_reconcile();
        }
        "prepare_reconcile" => {
            let desired = p.pm.state.lock().reconcile.desired_generation;
            p.pm.mark_dataplane_reconcile_prepared(desired);
        }
        "fail_reconcile" => {
            let desired = p.pm.state.lock().reconcile.desired_generation;
            p.pm.mark_dataplane_reconcile_failed(desired, Some(&anyhow!("attach failed")));
        }
        other => panic!("unknown action {other}"),
    }
}

fn exchange(rt: &tokio::runtime::Runtime, p: &Profile, c: &Value, saved: &BTreeMap<String, Saved>) -> Option<RawResponse> {
    let conn = s(c, "conn");
    let head = s(c, "method") == "HEAD" || s(c, "raw").starts_with("HEAD ");
    if conn == "h2" {
        let headers: Vec<(String, String)> = c
            .get("headers")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default()
            .iter()
            .map(|h| (h[0].as_str().unwrap().to_string(), expand(p, h[1].as_str().unwrap(), saved)))
            .collect();
        let (status, headers, body, _) = rt.block_on(testclient::h2_request(p.addr, &s(c, "method"), &expand(p, &s(c, "target"), saved), &headers)).ok()?;
        return Some(RawResponse { proto: "HTTP/2.0".into(), status, reason: String::new(), headers, body, framing: "h2".into() });
    }
    let request = request_bytes(p, c, saved);
    if conn == "tls" {
        return testclient::raw_tls_exchange(p.addr, &request, head, &[b"http/1.1"]).ok().map(|x| x.response);
    }
    testclient::raw_exchange(case_addr(p, c), &request, head).ok()
}

// The corpus asks for the panel's files and counts the plugins.
#[cfg_attr(not(all(feature = "webui", not(feature = "linked-plugins"))), ignore = "needs the panel and no linked plugins")]
#[test]
fn api_fixture_corpus_matches_go() {
    let go_results = std::env::var("RIIR_API_GO_RESULTS").ok().map(|path| std::fs::read_to_string(&path).unwrap_or_else(|err| panic!("{path}: {err}")));
    let results = go_results.as_deref().unwrap_or(RESULTS);
    if results.trim().is_empty() {
        eprintln!("tests/fixtures/api/results.jsonl is empty: generate it with the Go harness");
        return;
    }
    let _guard = crate::api_listener::tests::LOCAL_OVERRIDE_LOCK.lock();
    let cases: Vec<Value> = serde_json::from_str(CASES).unwrap();
    let want: BTreeMap<String, Value> = results
        .lines()
        .map(|l| {
            let v: Value = serde_json::from_str(l).unwrap();
            (s(&v, "name"), v)
        })
        .collect();
    let _host = want.get("<host>").filter(|_| std::env::var("RIIR_API_REAL_HOST").is_err()).map(HostData::install);
    let host_summary = want.get("<host>").and_then(|record| record["host_summary"].as_str().map(str::to_string));
    let std_lines = Arc::new(Mutex::new(Vec::<String>::new()));
    struct Capture(Arc<Mutex<Vec<String>>>);
    impl std::io::Write for Capture {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            for line in String::from_utf8_lossy(buf).trim_end_matches('\n').split('\n') {
                let line = if line.len() > 20 && line.as_bytes()[4] == b'/' && line.as_bytes()[7] == b'/' { &line[20..] } else { line };
                if line.starts_with("web server: plain HTTP") {
                    self.0.lock().push(line.to_string());
                }
            }
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    veer_gocompat::log::set_output(Some(Box::new(Capture(Arc::clone(&std_lines)))));
    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(4).enable_all().build().unwrap();
    let mut profiles: BTreeMap<String, Profile> = BTreeMap::new();
    let mut saved: BTreeMap<String, BTreeMap<String, Saved>> = BTreeMap::new();
    let mut got_lines = Vec::new();
    let mut failures = Vec::new();
    let (mut compared, mut skipped) = (0, 0);
    for c in &cases {
        let profile = s(c, "profile");
        let name = s(c, "name");
        if !profiles.contains_key(&profile) {
            profiles.insert(profile.clone(), start_profile(&rt, &profile));
            saved.insert(profile.clone(), BTreeMap::new());
        }
        let p = &profiles[&profile];
        if let Some(adv) = c.get("advance").and_then(Value::as_i64) {
            let next = p.now.lock().add(veer_gocompat::time::GoDuration::SECOND * adv);
            *p.now.lock() = next;
        }
        if !s(c, "action").is_empty() {
            action(p, &s(c, "action"));
        }
        if s(c, "method").is_empty() && s(c, "raw").is_empty() {
            continue;
        }
        p.logs.lock().clear();
        std_lines.lock().clear();
        if let Some(host) = &_host {
            host.refresh();
        }
        let resp = exchange(&rt, p, c, &saved[&profile]);
        std::thread::sleep(Duration::from_millis(20));
        let mut logs: Vec<String> = std::mem::take(&mut *p.logs.lock());
        logs.extend(std::mem::take(&mut *std_lines.lock()));
        for key in ["save", "save_cookie"] {
            let target = s(c, key);
            if target.is_empty() {
                continue;
            }
            let session = saved.get_mut(&profile).unwrap().entry(target).or_default();
            if let Some(resp) = &resp {
                for v in resp.headers_named("Set-Cookie") {
                    if let Some(rest) = v.strip_prefix(&format!("{WEB_SESSION_COOKIE_NAME}=")) {
                        session.cookie = rest.split(';').next().unwrap_or("").to_string();
                    }
                }
                if key == "save" {
                    let view: Value = serde_json::from_slice(&resp.body).unwrap_or(Value::Null);
                    session.csrf = s(&view, "csrf_token");
                }
            }
        }
        let got = normalize(p, &name, resp, logs);
        got_lines.push(serde_json::to_string(&got).unwrap());
        let Some(want) = want.get(&name) else {
            failures.push(format!("{name}: no Go result"));
            continue;
        };
        let mode = s(c, "compare");
        let ok = match mode.as_str() {
            "pprof" => {
                skipped += 1;
                if !(got["status"] == 501 && want["status"] == 200) {
                    failures.push(format!("{name}: pprof Go {} Rust {}", want["status"], got["status"]));
                }
                continue;
            }
            "host_summary" if std::env::var("RIIR_API_REAL_HOST").is_err() => {
                let summary = host_summary.as_deref().unwrap_or("");
                let mut got = got.clone();
                if let Some(body) = got["body"].as_str() {
                    got["body"] = Value::String(replace_host_summary(body, summary));
                }
                for h in got["headers"].as_array_mut().into_iter().flatten() {
                    if h[0] == "Content-Length" {
                        h[1] = Value::String("<length>".into());
                    }
                }
                let mut want = want.clone();
                for h in want["headers"].as_array_mut().into_iter().flatten() {
                    if h[0] == "Content-Length" {
                        h[1] = Value::String("<length>".into());
                    }
                }
                got == want
            }
            "status" => got["status"] == want["status"],
            "host" if std::env::var("RIIR_API_REAL_HOST").is_err() => got["status"] == want["status"],
            "status_body" => got["status"] == want["status"] && got["body"] == want["body"],
            _ => got == *want,
        };
        compared += 1;
        if !ok {
            failures.push(format!("{name} ({mode}):\n  go:   {want}\n  rust: {got}"));
        }
    }
    veer_gocompat::log::set_output(None);
    for p in profiles.values() {
        p.server.close();
        if let Some((_, host)) = &p.host {
            host.close();
        }
    }
    if let Ok(path) = std::env::var("RIIR_API_RUST_RESULTS") {
        std::fs::write(path, got_lines.join("\n") + "\n").unwrap();
    }
    eprintln!("api corpus: {compared} compared, {skipped} pprof, {} failures", failures.len());
    assert!(failures.is_empty(), "{} differences:\n{}", failures.len(), failures.join("\n"));
}

// ---- group 3d-2: the core routes ----

/// The "core" profile manager's binary hash (Go `riirAPICoreBinaryHash`).
const CORE_BINARY_HASH: &str = "corpus-binary-hash";

/// Go `riirAPIProfilePM`: the "core" profile's manager is shutting down,
/// so the reconcile after a write returns at once (superseded); the
/// "plugins" profile's too, with the profile's database and configuration.
fn profile_pm(profile: &str, db: &TestDb, cfg: &Arc<Config>) -> ProcessManager {
    let pm = match profile {
        "core" => ProcessManager { binary_hash: CORE_BINARY_HASH.into(), ..ProcessManager::bare() },
        "plugins" => ProcessManager { db: Some(db.db.clone()), cfg: Some(Arc::clone(cfg)), ..ProcessManager::bare() },
        _ => return ProcessManager::bare(),
    };
    pm.state.lock().shutting_down = true;
    pm
}

/// Go `riirAPIRuntimeState`: workers, stats and plans derived from the
/// stored rules, ranges, sites and egress NATs.
fn runtime_state(p: &Profile) {
    use crate::dataplane::{RuleDataplanePlan, RULE_ENGINE_FALLBACK, RULE_ENGINE_KERNEL};
    use crate::kernel_runtime::KERNEL_ENGINE_TC;
    use crate::model::{EgressNATStatsReport, RangeStatsReport, RuleStatsReport, SiteStatsReport};
    use crate::procmgr::{WorkerInfo, WORKER_KIND_RANGE, WORKER_KIND_RULE, WORKER_KIND_SHARED};
    let db = &p._db.db;
    let rules = crate::db::db_get_rules(db).unwrap();
    let ranges = crate::db::db_get_ranges(db).unwrap();
    let sites = crate::db::db_get_sites(db).unwrap();
    let nats = crate::db::db_get_egress_nats(db).unwrap();
    let mut st = p.pm.state.lock();
    st.kernel.kernel_rules.clear();
    st.kernel.kernel_rule_engines.clear();
    st.kernel_stats.kernel_rule_stats.clear();
    st.plans.rule_plans.clear();
    let mut worker_rules = Vec::new();
    for rule in rules {
        if rule.enabled && st.kernel.kernel_rules.is_empty() {
            st.kernel.kernel_rules.insert(rule.id, true);
            st.kernel.kernel_rule_engines.insert(rule.id, KERNEL_ENGINE_TC.into());
            st.plans.rule_plans.insert(rule.id, RuleDataplanePlan { kernel_eligible: true, effective_engine: RULE_ENGINE_KERNEL.into(), ..Default::default() });
            st.kernel_stats.kernel_rule_stats.insert(
                rule.id,
                RuleStatsReport { rule_id: rule.id, active_conns: 4, total_conns: 9, bytes_in: 77, nat_table_size: 2, icmp_nat_size: 1, ..Default::default() },
            );
            continue;
        }
        worker_rules.push(rule);
    }
    let mut rw = WorkerInfo {
        kind: WORKER_KIND_RULE.into(),
        worker_index: 0,
        running: true,
        binary_hash: CORE_BINARY_HASH.into(),
        rules: worker_rules.clone(),
        ..Default::default()
    };
    for (i, rule) in worker_rules.iter().enumerate() {
        let id = rule.id;
        rw.rule_stats.insert(
            id,
            RuleStatsReport {
                rule_id: id,
                active_conns: id % 3,
                total_conns: 10 * id,
                rejected_conns: id % 2,
                bytes_in: 1000 - 7 * id,
                bytes_out: 50 * id,
                speed_in: id * id,
                speed_out: 3,
                nat_table_size: id % 4,
                icmp_nat_size: id % 2,
            },
        );
        if i == 0 {
            st.plans.rule_plans.insert(
                id,
                RuleDataplanePlan {
                    kernel_eligible: true,
                    effective_engine: RULE_ENGINE_FALLBACK.into(),
                    fallback_reason: "tc: verifier rejected program".into(),
                    ..Default::default()
                },
            );
        }
        if i == 1 {
            rw.failed_rules.insert(id, true);
            rw.rule_errors.insert(id, "bind: address already in use".into());
            rw.last_error = "1 rule binding failed".into();
        }
    }
    st.workers.rule_workers = BTreeMap::from([(0, rw)]);
    let mut gw = WorkerInfo {
        kind: WORKER_KIND_RANGE.into(),
        worker_index: 1,
        errored: true,
        binary_hash: "old-binary-hash".into(),
        ranges: ranges.clone(),
        last_error: "range worker exited".into(),
        ..Default::default()
    };
    for (i, pr) in ranges.iter().enumerate() {
        let id = pr.id;
        gw.range_stats.insert(id, RangeStatsReport { range_id: id, active_conns: id, total_conns: 2 * id, bytes_in: 5 * id, nat_table_size: id % 3, ..Default::default() });
        if i == 0 {
            gw.failed_ranges.insert(id, true);
            gw.range_errors.insert(id, "port bindings failed".into());
        }
    }
    st.workers.range_workers = BTreeMap::from([(1, gw)]);
    let mut proxy = WorkerInfo {
        kind: WORKER_KIND_SHARED.into(),
        running: true,
        binary_hash: CORE_BINARY_HASH.into(),
        last_error: "listener unavailable".into(),
        ..Default::default()
    };
    for (i, site) in sites.iter().enumerate().rev() {
        proxy.site_stats_map.push(SiteStatsReport {
            site_id: site.id,
            domain: site.domain.clone(),
            active_conns: site.id,
            total_conns: 3 * site.id,
            bytes_in: 11 * site.id,
            ..Default::default()
        });
        if i == 0 {
            proxy.failed_sites.insert(site.id, true);
        }
    }
    st.workers.shared_proxy = Some(proxy);
    st.workers.draining_workers.clear();
    if worker_rules.len() >= 2 {
        let first = worker_rules[0].id;
        st.workers.draining_workers.push(WorkerInfo {
            kind: WORKER_KIND_RULE.into(),
            worker_index: 7,
            draining: true,
            binary_hash: "old-binary-hash".into(),
            rules: worker_rules[..2].to_vec(),
            active_rule_ids: vec![first],
            rule_stats: BTreeMap::from([(first, RuleStatsReport { rule_id: first, active_conns: 1, total_conns: 1, bytes_in: 1, ..Default::default() })]),
            ..Default::default()
        });
    }
    st.kernel.kernel_egress_nats.clear();
    st.kernel.kernel_egress_nat_engines.clear();
    st.kernel_stats.kernel_egress_nat_stats.clear();
    st.plans.egress_nat_plans.clear();
    let mut enabled_nats = 0;
    for item in nats.iter().filter(|item| item.enabled) {
        let id = item.id;
        st.kernel.kernel_egress_nats.insert(id, true);
        st.kernel_stats.kernel_egress_nat_stats.insert(
            id,
            EgressNATStatsReport {
                egress_natid: id,
                active_conns: id,
                total_conns: 4 * id,
                bytes_in: 9 * id,
                bytes_out: id,
                nat_table_size: id + 1,
                icmp_nat_size: id % 2,
                ..Default::default()
            },
        );
        match enabled_nats {
            0 => {
                st.plans.egress_nat_plans.insert(id, RuleDataplanePlan { kernel_eligible: true, effective_engine: RULE_ENGINE_KERNEL.into(), ..Default::default() });
                st.kernel.kernel_egress_nat_engines.insert(id, KERNEL_ENGINE_TC.into());
            }
            1 => {
                st.plans.egress_nat_plans.insert(
                    id,
                    RuleDataplanePlan {
                        kernel_eligible: false,
                        effective_engine: RULE_ENGINE_FALLBACK.into(),
                        kernel_reason: "tc map ABI mismatch".into(),
                        ..Default::default()
                    },
                );
            }
            _ => {}
        }
        enabled_nats += 1;
    }
}

/// Go `riirAPIExeDir`: the test binary's directory with a slash, as JSON
/// shows it (the kernel runtime view's module path is under it).
fn exe_dir_json() -> String {
    let Some(dir) = std::env::current_exe().ok().and_then(|exe| exe.parent().map(|dir| dir.to_string_lossy().into_owned())) else { return String::new() };
    let quoted = serde_json::to_string(&format!("{dir}/")).unwrap_or_default();
    quoted.trim_matches('"').to_string()
}

/// `"<key>":"..."` becomes `"<key>":"<replacement>"` (Go's
/// `"(key|...)":"[^"]*"` regexps).
fn mask_string_values(body: &str, keys: &[&str], replacement: &str) -> String {
    let mut out = body.to_string();
    for key in keys {
        let key = format!("\"{key}\":\"");
        let mut masked = String::new();
        let mut rest = out.as_str();
        while let Some(i) = rest.find(&key) {
            let start = i + key.len();
            let Some(end) = rest[start..].find('"') else { break };
            masked.push_str(&rest[..start]);
            masked.push_str(replacement);
            rest = &rest[start + end..];
        }
        masked.push_str(rest);
        out = masked;
    }
    out
}

/// Go `riirAPIMaskVolatile`: the reconcile times (`riirAPIReconcileTime`),
/// the 3d-3 routes' times, the secret store's key ID and the uptime.
fn mask_volatile(body: &str) -> String {
    let out = mask_string_values(body, &["last_attempt_at", "last_applied_at"], "<time>");
    let out = mask_string_values(
        &out,
        &["created_at", "updated_at", "due_at", "last_requested_at", "last_started_at", "last_completed_at", "rotated_at", "last_check_at", "last_reload_at"],
        "<time>",
    );
    let out = mask_string_values(&out, &["active_key"], "<key>");
    let key = "\"uptime_seconds\":";
    let mut masked = String::new();
    let mut rest = out.as_str();
    while let Some(i) = rest.find(key) {
        let start = i + key.len();
        let n = rest[start..].bytes().take_while(|c| c.is_ascii_digit() || b"-+.eE".contains(c)).count();
        masked.push_str(&rest[..start]);
        if n > 0 {
            masked.push_str("\"<uptime>\"");
        }
        rest = &rest[start + n..];
    }
    masked.push_str(rest);
    masked
}

/// The `/api/host-network` body with Go's recorded host summary in place
/// of this host's (`{"interfaces":[...],"host":{...}}`).
fn replace_host_summary(body: &str, summary: &str) -> String {
    match body.rfind(",\"host\":") {
        Some(i) => format!("{},\"host\":{summary}}}\n", &body[..i]),
        None => body.to_string(),
    }
}

/// The host data of Go's run (results.jsonl's `<host>` line), installed as
/// the API's host data and the egress NAT inventory until dropped.
struct HostData {
    _egress_guard: crate::gosync::MutexGuard<'static, ()>,
    _managed_guard: crate::gosync::MutexGuard<'static, ()>,
    host_network: Vec<crate::host_network::HostNetworkInterface>,
}

impl HostData {
    fn install(record: &Value) -> HostData {
        let egress_guard = crate::egress_nat::egress_nat_test_hook_guard();
        let mut infos = Vec::new();
        for item in record["interfaces"].as_array().cloned().unwrap_or_default() {
            let list = |key: &str| -> veer_gocompat::json::GoSlice<String> {
                match item[key].as_array() {
                    Some(values) => values.iter().map(|v| v.as_str().unwrap_or("").to_string()).collect::<Vec<_>>().into(),
                    None => veer_gocompat::json::GoSlice::nil(),
                }
            };
            infos.push(crate::host_network::InterfaceInfo {
                name: s(&item, "name"),
                addrs: list("addrs"),
                parent: s(&item, "parent"),
                kind: s(&item, "kind"),
                i_pv4_networks: list("ipv4_networks"),
            });
        }
        let mut host_addrs = crate::dataplane::HostInterfaceAddrs::new();
        for (name, ips) in record["host_addrs"].as_object().cloned().unwrap_or_default() {
            host_addrs.insert(name, ips.as_array().into_iter().flatten().map(|ip| ip.as_str().unwrap_or("").to_string()).collect());
        }
        let egress_infos = infos.clone();
        crate::egress_nat::set_load_interface_infos_for_egress_nat_tests(Some(Arc::new(move || Ok(egress_infos.clone()))));
        let managed_guard = super::managed_networks::managed_network_api_test_hook_guard();
        let preview_infos = infos.clone();
        *super::managed_networks::LOAD_INTERFACE_INFOS_FOR_MANAGED_NETWORK_PREVIEW_TESTS.write() = Some(Arc::new(move || Ok(preview_infos.clone())));
        crate::api_validation::set_host_validation_data_for_tests(Some(crate::api_validation::HostValidationDataOverride { interface_infos: infos, host_addrs }));
        let host_network: Vec<crate::host_network::HostNetworkInterface> = match &record["host_network_interfaces"] {
            Value::Null => Vec::new(),
            value => veer_gocompat::json::from_slice(value.to_string().as_bytes()).expect("host_network_interfaces"),
        };
        let data = HostData { _egress_guard: egress_guard, _managed_guard: managed_guard, host_network };
        data.refresh();
        data
    }

    /// (Re)installs the host network inventory hook, which another test
    /// may clear (it has no guard of its own).
    fn refresh(&self) {
        let items = self.host_network.clone();
        crate::host_network::set_load_host_network_interfaces_for_tests(Some(Arc::new(move || Ok(items.clone()))));
    }
}

impl Drop for HostData {
    fn drop(&mut self) {
        crate::api_validation::set_host_validation_data_for_tests(None);
        crate::egress_nat::set_load_interface_infos_for_egress_nat_tests(None);
        crate::host_network::set_load_host_network_interfaces_for_tests(None);
        *super::managed_networks::LOAD_INTERFACE_INFOS_FOR_MANAGED_NETWORK_PREVIEW_TESTS.write() = None;
    }
}

// ---- across implementations (tests/gocompat/api_interop.sh) ----

fn env(name: &str) -> String {
    std::env::var(name).unwrap_or_default()
}

/// One step of the session interop, Go's TestRIIRAPIAuthInterop:
/// VEER_TEST_API_INTEROP_STEP mint|use|expire, VEER_TEST_API_INTEROP_DIR
/// (shared key, database, account files, state.json),
/// VEER_TEST_API_INTEROP_RESULT.
#[test]
#[ignore = "run by tests/gocompat/api_interop.sh"]
fn riir_api_auth_interop() {
    let (step, dir, result) = (env("VEER_TEST_API_INTEROP_STEP"), env("VEER_TEST_API_INTEROP_DIR"), env("VEER_TEST_API_INTEROP_RESULT"));
    if step.is_empty() {
        eprintln!("set VEER_TEST_API_INTEROP_STEP (tests/gocompat/api_interop.sh)");
        return;
    }
    let join = |name: &str| std::path::Path::new(&dir).join(name).to_string_lossy().into_owned();
    if !std::path::Path::new(&join("passwd")).exists() {
        crate::system_accounts::tests::standard_test_accounts_in(&dir);
    }
    let files = crate::system_accounts::SystemAccountFiles { passwd: join("passwd"), shadow: join("shadow"), group: join("group") };
    let key = crate::web_auth::load_or_create_web_session_key(&dir).unwrap();
    let db = crate::db::init_db(&join("veer.db")).unwrap();
    let mut state: Value = std::fs::read(join("state.json")).ok().and_then(|d| serde_json::from_slice(&d).ok()).unwrap_or(serde_json::json!({}));
    if state["clock"].as_i64().unwrap_or(0) == 0 {
        state["clock"] = Value::from(test_accounts_now().unix_sec());
    }
    let now = Arc::new(Mutex::new(GoTime::unix(state["clock"].as_i64().unwrap(), 0)));
    let logs = Arc::new(Mutex::new(Vec::<String>::new()));
    let cfg = Arc::new(profile_config("plain"));
    let (clock, sink) = (Arc::clone(&now), Arc::clone(&logs));
    let auth = Arc::new(crate::web_auth::new_web_auth(
        Arc::clone(&cfg),
        Some(db.clone()),
        None,
        WebAuthOptions {
            key,
            accounts: files,
            now: Some(Arc::new(move || clock.lock().clone())),
            logf: Some(Arc::new(move |line: &str| sink.lock().push(line.to_string()))),
            read_only_keys: None,
        },
    ));
    let handler = build_api_handler_with_auth(cfg, Some(db.clone()), Some(Arc::new(ProcessManager::bare())), auth);
    let mut report: Vec<String> = if step == "mint" {
        Vec::new()
    } else {
        state["report"].as_array().cloned().unwrap_or_default().iter().map(|v| v.as_str().unwrap_or("").to_string()).collect()
    };
    let do_req = |method: &str, path: &str, body: &str, headers: &[(&str, &str)]| -> ResponseWriter {
        let mut r = Request::client(method, &format!("http://127.0.0.1:8080{path}"), body.as_bytes().to_vec());
        r.remote_addr = "127.0.0.1:40000".into();
        r.host = "127.0.0.1:8080".into();
        if !body.is_empty() {
            r.header.set("Content-Type", "application/json");
        }
        for (k, v) in headers {
            r.header.add(k, v);
        }
        let mut w = ResponseWriter::for_request(&r);
        handler.serve_http(&mut w, &mut r);
        w
    };
    let session_of = |w: &ResponseWriter| -> Value {
        let mut cookie = String::new();
        for v in w.result_header().values("Set-Cookie") {
            if let Some(rest) = v.strip_prefix("veer_session=") {
                cookie = rest.split(';').next().unwrap_or("").to_string();
            }
        }
        let view: Value = serde_json::from_slice(w.body()).unwrap_or(Value::Null);
        serde_json::json!({"cookie": cookie, "csrf": s(&view, "csrf_token")})
    };
    let add = |report: &mut Vec<String>, label: &str, w: &ResponseWriter| {
        let reason = w.result_header().get(crate::web_auth::WEB_AUTH_REASON_HEADER).to_string();
        report.push(format!("{label}: {} {reason} {}", w.code(), mask_csrf(w.body_string().trim())));
    };
    let cookie = |name: &str, state: &Value| format!("veer_session={}", s(&state[name], "cookie"));
    match step.as_str() {
        "mint" => {
            let w = do_req("POST", "/api/auth/login", &format!("{{\"realm\":\"token\",\"token\":\"{TOKEN}\"}}"), &[]);
            add(&mut report, "mint token", &w);
            state["token"] = session_of(&w);
            let w = do_req("POST", "/api/auth/login", "{\"realm\":\"system\",\"username\":\"root\",\"password\":\"Hello world!\"}", &[]);
            add(&mut report, "mint root", &w);
            state["root"] = session_of(&w);
            let w = do_req("POST", "/api/auth/login", "{\"realm\":\"system\",\"username\":\"alice\",\"password\":\"Hello world!\"}", &[]);
            add(&mut report, "mint alice", &w);
            state["alice"] = session_of(&w);
        }
        "use" => {
            add(&mut report, "use token tags", &do_req("GET", "/api/tags", "", &[("Cookie", &cookie("token", &state))]));
            add(&mut report, "use root session", &do_req("GET", "/api/auth/session", "", &[("Cookie", &cookie("root", &state))]));
            let csrf = s(&state["root"], "csrf");
            add(&mut report, "use root unsafe csrf", &do_req("POST", "/api/tags", "", &[("Cookie", &cookie("root", &state)), ("X-Veer-CSRF", &csrf)]));
            add(&mut report, "use root unsafe no csrf", &do_req("POST", "/api/tags", "", &[("Cookie", &cookie("root", &state))]));
            let csrf = s(&state["alice"], "csrf");
            add(&mut report, "use alice logout", &do_req("POST", "/api/auth/logout", "", &[("Cookie", &cookie("alice", &state)), ("X-Veer-CSRF", &csrf)]));
            add(&mut report, "use alice after logout", &do_req("GET", "/api/tags", "", &[("Cookie", &cookie("alice", &state))]));
            state["clock"] = Value::from(state["clock"].as_i64().unwrap() + 20 * 60);
        }
        "expire" => {
            add(&mut report, "expire alice revoked", &do_req("GET", "/api/tags", "", &[("Cookie", &cookie("alice", &state))]));
            add(&mut report, "expire root idle refresh", &do_req("GET", "/api/tags", "", &[("Cookie", &cookie("root", &state))]));
            let later = state["clock"].as_i64().unwrap() + 13 * 3600;
            state["clock"] = Value::from(later);
            *now.lock() = GoTime::unix(later, 0);
            add(&mut report, "expire token after 13h", &do_req("GET", "/api/tags", "", &[("Cookie", &cookie("token", &state))]));
            add(&mut report, "expire session view", &do_req("GET", "/api/auth/session", "", &[("Cookie", &cookie("token", &state))]));
        }
        other => panic!("unknown step {other}"),
    }
    for line in logs.lock().iter() {
        report.push(format!("log {}", mask_session_ids(line)));
    }
    state["report"] = Value::from(report.clone());
    std::fs::write(join("state.json"), serde_json::to_vec_pretty(&state).unwrap()).unwrap();
    std::fs::write(&result, report.join("\n") + "\n").unwrap();
}

/// Go's TestRIIRAPITLSInterop: VEER_TEST_API_TLS_STEP generate|serve with
/// VEER_TEST_API_TLS_DIR and VEER_TEST_API_TLS_RESULT.
#[test]
#[ignore = "run by tests/gocompat/api_interop.sh"]
fn riir_api_tls_interop() {
    let (step, dir, result) = (env("VEER_TEST_API_TLS_STEP"), env("VEER_TEST_API_TLS_DIR"), env("VEER_TEST_API_TLS_RESULT"));
    if step.is_empty() {
        eprintln!("set VEER_TEST_API_TLS_STEP (tests/gocompat/api_interop.sh)");
        return;
    }
    let cfg = profile_config("tls");
    let mut lines = Vec::new();
    match step.as_str() {
        "generate" => {
            let panel = crate::api_tls::setup_panel_tls(Some(&cfg), &dir).unwrap();
            lines.push(format!("generated {}", panel.fingerprint()));
        }
        "serve" => {
            let (cert_path, _) = crate::api_tls::panel_tls_paths(&dir);
            let (fingerprint, leaf) = crate::api_tls::panel_certificate_file_fingerprint(&cert_path).unwrap();
            let panel = Arc::new(crate::api_tls::setup_panel_tls(Some(&cfg), &dir).unwrap());
            lines.push(format!("file {fingerprint} served {} same {}", panel.fingerprint(), fingerprint == panel.fingerprint()));
            let ips: Vec<String> = leaf.ip_addresses.iter().map(veer_sys::goip::ip_string).collect();
            lines.push(format!(
                "leaf cn {} dns [{}] has-loopback {} ten-years {}",
                veer_gocompat::fmt::quote(&leaf.common_name),
                leaf.dns_names.first().cloned().unwrap_or_default(),
                ips.join(",").contains("127.0.0.1"),
                leaf.not_after - leaf.not_before > 9 * 365 * 24 * 3600
            ));
            let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
            let _enter = rt.enter();
            let db = open_test_db();
            let handler = build_api_handler(Arc::new(cfg.clone()), Some(db.db.clone()), Some(Arc::new(ProcessManager::bare())));
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let server = serve_api_listener(listener, handler, Some(Arc::clone(&panel)), None, api_server_params()).unwrap();
            let get = format!("GET /healthz HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
            let (status, body, _) = rt.block_on(testclient::h2_get(addr, "/healthz")).unwrap();
            let h1 = testclient::raw_tls_exchange(addr, get.as_bytes(), false, &[b"http/1.1"]).unwrap();
            let fp = crate::api_tls::panel_certificate_fingerprint(&h1.peer_certificate);
            lines.push(format!("tls h2: HTTP/2.0 {status} {} cert {fp}", String::from_utf8_lossy(&body).trim()));
            lines.push(format!("tls http/1.1: {} {} {} cert {fp}", h1.response.proto, h1.response.status, h1.response.body_string().trim()));
            let plain = testclient::raw_exchange(addr, get.as_bytes(), false).unwrap();
            lines.push(format!("plain loopback: {}", plain.status));
            let relayed_req = format!("GET /api/tags HTTP/1.1\r\nHost: {addr}\r\nX-Forwarded-For: 198.51.100.9\r\nConnection: close\r\n\r\n");
            let relayed = testclient::raw_exchange(addr, relayed_req.as_bytes(), false).unwrap();
            lines.push(format!("plain relayed: {} {}", relayed.status, relayed.header("Location").replace(&addr.to_string(), "{{addr}}")));
            server.close();
        }
        other => panic!("unknown step {other}"),
    }
    std::fs::write(&result, lines.join("\n") + "\n").unwrap();
}

/// Go's TestRIIRAPIShutdown: VEER_TEST_API_SHUTDOWN_RESULT names the report.
#[test]
#[ignore = "run by tests/gocompat/api_interop.sh"]
fn riir_api_shutdown() {
    use std::io::{BufReader, Read, Write};
    let result = env("VEER_TEST_API_SHUTDOWN_RESULT");
    if result.is_empty() {
        eprintln!("set VEER_TEST_API_SHUTDOWN_RESULT (tests/gocompat/api_interop.sh)");
        return;
    }
    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
    let _enter = rt.enter();
    let (tx, rx) = std::sync::mpsc::channel::<()>();
    let tx = Mutex::new(tx);
    let handler: BoxHandler = Arc::new(move |w: &mut ResponseWriter, r: &mut Request| {
        if r.url.path == "/slow" {
            let _ = tx.lock().send(());
            std::thread::sleep(Duration::from_millis(700));
        }
        w.write_str(&format!("done {}", r.url.path));
    });
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = serve_api_listener(listener, handler, None, None, api_server_params()).unwrap();
    let quote = veer_gocompat::fmt::quote;
    let mut lines = Vec::new();
    let fresh = std::net::TcpStream::connect(addr).unwrap();
    let idle = std::net::TcpStream::connect(addr).unwrap();
    (&idle).write_all(b"GET /idle HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
    let mut idle_reader = BufReader::new(idle.try_clone().unwrap());
    let first = testclient::read_response(&mut idle_reader, false).unwrap();
    lines.push(format!("idle first: {} {} connection={}", first.status, quote(&first.body_string()), quote(&first.header("Connection"))));
    let busy = std::net::TcpStream::connect(addr).unwrap();
    (&busy).write_all(b"GET /slow HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
    rx.recv().unwrap();
    let begin = std::time::Instant::now();
    let shut = server.clone();
    let done = rt.spawn(async move { shut.shutdown(Duration::from_secs(10)).await });
    busy.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    match testclient::read_response(&mut BufReader::new(busy), false) {
        Ok(r) => lines.push(format!("busy: {} {} connection={}", r.status, quote(&r.body_string()), quote(&r.header("Connection")))),
        Err(e) => lines.push(format!("busy: {e}")),
    }
    let shutdown = rt.block_on(done).unwrap();
    let elapsed = begin.elapsed();
    let err = match &shutdown {
        Ok(()) => "<nil>".to_string(),
        Err(e) => e.clone(),
    };
    lines.push(format!("shutdown: err={err} within-2s={} waited-for-busy={}", elapsed < Duration::from_secs(2), elapsed >= Duration::from_millis(500)));
    let mut closed = Vec::new();
    for (name, conn) in [("fresh", fresh), ("idle", idle)] {
        conn.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let mut b = [0u8; 1];
        let is_closed = match (&conn).read(&mut b) {
            Ok(0) => true,
            Ok(_) => false,
            Err(e) => !matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut),
        };
        closed.push(format!("{name} after shutdown: closed={is_closed}"));
    }
    closed.sort();
    lines.extend(closed);
    lines.push(format!("dial after shutdown refused={}", std::net::TcpStream::connect_timeout(&addr, Duration::from_secs(1)).is_err()));
    std::fs::write(&result, lines.join("\n") + "\n").unwrap();
}
