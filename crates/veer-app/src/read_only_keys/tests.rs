//! Read-only keys: the file, what such a key may do on every route, how it
//! relates to sign-in and to the count of failed sign-ins, and the routes
//! that make and revoke one.

use std::sync::Arc;

use serde_json::Value;

use super::*;
use crate::api::{build_api_handlers, ApiHandlers};
use crate::api_read_only::tests::REVIEWED_ROUTES;
use crate::api_read_only::{write_read_only_file, ReadOnlyMode, ReadOnlyRecord};
use crate::db::test_support::TempDir;
use crate::gohttp::server::UnixPeer;
use crate::gohttp::ResponseWriter;
use crate::host_backup::test_support::{Install, WEB_TOKEN};
use crate::host_settings::{ApiHost, HostSettings};
use crate::procmgr::ProcessManager;
use crate::web_auth::{new_web_auth, request_web_identity, WebAuth, WebAuthOptions, WEB_AUTH_REASON_HEADER, WEB_CSRF_HEADER, WEB_SESSION_COOKIE_NAME};

const KEYS_PATH: &str = "/api/settings/read-only-keys";

fn keys_in(dir: &TempDir) -> Arc<ReadOnlyKeys> {
    ReadOnlyKeys::in_dir(&dir.0.to_string_lossy())
}

fn code_of(err: &anyhow::Error) -> &'static str {
    err.downcast_ref::<crate::host_settings::SettingsRefusal>().map(|refused| refused.code).unwrap_or("")
}

// ---- the file ----

#[test]
fn a_key_is_kept_as_its_digest_and_revoked_on_its_own() {
    let dir = TempDir::new();
    let keys = keys_in(&dir);
    assert!(keys.list().unwrap().is_empty());
    let (first, first_token) = keys.create("  Prometheus ").unwrap();
    let (second, second_token) = keys.create("备份监控").unwrap();
    assert!(first_token.starts_with(READ_ONLY_KEY_PREFIX) && first_token.len() == READ_ONLY_KEY_PREFIX.len() + 32 && first_token != second_token);
    assert_eq!((first.name.as_str(), second.name.as_str()), ("Prometheus", "备份监控"));
    assert!(first.sha256 == crate::management_token::management_token_sha256_hex(&first_token) && first.sha256.starts_with(&first.id) && first.id.len() == 12);
    assert_eq!(keys.find(&first_token), Some(first.clone()));
    assert_eq!(keys.list().unwrap(), [first.clone(), second.clone()]);

    let text = std::fs::read_to_string(keys.path()).unwrap();
    assert!(text.contains(&first.sha256) && !text.contains(&first_token) && !text.contains(&first_token[READ_ONLY_KEY_PREFIX.len()..]), "{text}");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(keys.path()).unwrap().permissions().mode() & 0o777, 0o600);
    }

    assert_eq!(keys.revoke(&first.id).unwrap(), first);
    assert_eq!((keys.find(&first_token), keys.find(&second_token)), (None, Some(second)));
    assert_eq!(code_of(&keys.revoke(&first.id).unwrap_err()), "key_not_found");
    // Neither the digest nor anything near a key is one.
    for wrong in ["", READ_ONLY_KEY_PREFIX, &first.sha256, &second_token[1..], &format!("{second_token}x"), &second_token.to_uppercase()] {
        assert_eq!(keys.find(wrong), None, "{wrong}");
    }
}

#[test]
fn names_are_checked_and_the_number_of_keys_is_bounded() {
    let dir = TempDir::new();
    let keys = keys_in(&dir);
    for name in ["", "  ", "a\nb", "tab\there", &"x".repeat(READ_ONLY_KEY_NAME_MAX + 1)] {
        assert_eq!(code_of(&keys.create(name).unwrap_err()), "key_name_invalid", "{name:?}");
    }
    assert!(!std::path::Path::new(keys.path()).exists());
    keys.create(&"名".repeat(READ_ONLY_KEY_NAME_MAX)).unwrap();
    keys.create("Grafana").unwrap();
    assert_eq!(code_of(&keys.create(" grafana").unwrap_err()), "key_name_taken");
    for at in 2..READ_ONLY_KEYS_MAX {
        keys.create(&format!("key {at}")).unwrap();
    }
    assert_eq!(code_of(&keys.create("one more").unwrap_err()), "key_limit");
    // A full file of the longest names is still read.
    assert_eq!(keys.list().unwrap().len(), READ_ONLY_KEYS_MAX);
    assert!(std::fs::metadata(keys.path()).unwrap().len() * 2 < KEYS_FILE_MAX_BYTES);
}

/// The two processes of a hot restart: each has its own view of one file.
#[test]
fn another_process_sees_a_revocation_and_loses_no_change() {
    let dir = TempDir::new();
    let (old, new) = (keys_in(&dir), keys_in(&dir));
    let (key, token) = old.create("shared").unwrap();
    assert_eq!(new.find(&token), Some(key.clone()));
    old.revoke(&key.id).unwrap();
    assert_eq!(old.find(&token), None);
    new.invalidate(); // a second later
    assert_eq!(new.find(&token), None);

    let make = |keys: Arc<ReadOnlyKeys>, side: &'static str| std::thread::spawn(move || (0..12).for_each(|at| drop(keys.create(&format!("{side} {at}")).unwrap())));
    let threads = [make(old, "old"), make(Arc::clone(&new), "new")];
    threads.into_iter().for_each(|thread| thread.join().unwrap());
    assert_eq!(new.list().unwrap().len(), 24);
}

#[test]
fn a_file_that_cannot_be_trusted_accepts_no_key_and_is_not_overwritten() {
    let dir = TempDir::new();
    let keys = keys_in(&dir);
    let (key, token) = keys.create("monitor").unwrap();
    let good = std::fs::read_to_string(keys.path()).unwrap();
    let wrong_id = good.replace(&format!("\"id\": \"{}\"", key.id), "\"id\": \"000000000000\"");
    let limited = good.replace("\"name\"", "\"expires_at\": 1,\n      \"name\"");
    for bad in ["", "{", "[]", &wrong_id, &limited, &good.replace(&key.sha256, &key.id), &format!("{good}{}", " ".repeat(KEYS_FILE_MAX_BYTES as usize))] {
        std::fs::write(keys.path(), bad).unwrap();
        keys.invalidate();
        assert_eq!(keys.find(&token), None, "{bad:.80}");
        assert_eq!(code_of(&keys.list().unwrap_err()), "keys_unusable", "{bad:.80}");
        assert_eq!(code_of(&keys.create("another").unwrap_err()), "keys_unusable");
        assert_eq!(code_of(&keys.revoke(&key.id).unwrap_err()), "keys_unusable");
        assert_eq!(std::fs::read_to_string(keys.path()).unwrap(), *bad);
    }
    std::fs::write(keys.path(), &good).unwrap();
    keys.invalidate();
    assert_eq!(keys.find(&token), Some(key.clone()));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(keys.path(), std::fs::Permissions::from_mode(0o622)).unwrap();
        keys.invalidate();
        assert_eq!(keys.find(&token), None);
        std::fs::set_permissions(keys.path(), std::fs::Permissions::from_mode(0o600)).unwrap();
        // Another file under that name is not followed.
        std::fs::rename(keys.path(), dir.0.join("elsewhere.json")).unwrap();
        std::os::unix::fs::symlink(dir.0.join("elsewhere.json"), keys.path()).unwrap();
        keys.invalidate();
        assert_eq!(keys.find(&token), None);
        std::fs::remove_file(keys.path()).unwrap();
    }
    // Deleting the file is the way back, without read-only keys.
    let _ = std::fs::remove_file(keys.path());
    assert!(keys.list().unwrap().is_empty());
}

// ---- requests ----

struct Host {
    _install: Install,
    handlers: ApiHandlers,
    auth: Arc<WebAuth>,
    keys: Arc<ReadOnlyKeys>,
    mode: Arc<ReadOnlyMode>,
    pm: Arc<ProcessManager>,
    logs: Arc<Mutex<Vec<String>>>,
}

struct Answer {
    code: u16,
    body: Value,
    raw: ResponseWriter,
}

impl Answer {
    fn error_code(&self) -> &str {
        self.body["code"].as_str().unwrap_or_default()
    }
}

impl Host {
    fn new() -> Host {
        let install = Install::new("alpha");
        std::fs::remove_dir_all(install.host.tls_dir()).unwrap();
        let base = install.host.base_dir.clone();
        let cfg = Arc::new(crate::config::load_config(&install.host.config_path).unwrap());
        let host = ApiHost { base_dir: base.clone(), config_path: install.host.config_path.clone(), ..Default::default() };
        let settings = Arc::new(HostSettings::new(Arc::clone(&cfg), install.db.clone(), host, None).unwrap());
        let mode = ReadOnlyMode::in_dir(&base);
        let keys = ReadOnlyKeys::in_dir(&base);
        let logs = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&logs);
        let options = WebAuthOptions {
            read_only_keys: Some(Arc::clone(&keys)),
            logf: Some(Arc::new(move |line: &str| sink.lock().push(line.to_string()))),
            ..Default::default()
        };
        let auth = Arc::new(new_web_auth(Arc::clone(&cfg), install.db.clone(), None, options));
        let pm = Arc::new(ProcessManager::bare());
        let handlers = build_api_handlers(cfg, install.db.clone(), Some(Arc::clone(&pm)), Arc::clone(&auth), Some(Arc::clone(&mode)), Some(settings));
        Host { _install: install, handlers, auth, keys, mode, pm, logs }
    }

    fn send(&self, method: &str, path: &str, body: &str, headers: &[(&str, &str)]) -> Answer {
        let mut r = Request::new(method, path, body.as_bytes().to_vec());
        r.remote_addr = "127.0.0.1:40000".into();
        if !body.is_empty() {
            r.header.set("Content-Type", "application/json");
        }
        for (name, value) in headers {
            r.header.set(name, value);
        }
        let mut w = ResponseWriter::for_request(&r);
        self.handlers.tcp.serve_http(&mut w, &mut r);
        Answer { code: w.code(), body: serde_json::from_slice(w.body()).unwrap_or(Value::Null), raw: w }
    }

    fn with_key(&self, token: &str, method: &str, path: &str, body: &str) -> Answer {
        self.send(method, path, body, &[("Authorization", &format!("Bearer {token}"))])
    }

    fn local(&self, method: &str, path: &str, body: &str) -> Answer {
        let mut r = Request::new(method, path, body.as_bytes().to_vec());
        r.ctx = r.ctx.with_value(Arc::new(UnixPeer { uid: 0, gid: 0, pid: Some(1) }));
        if !body.is_empty() {
            r.header.set("Content-Type", "application/json");
        }
        let mut w = ResponseWriter::for_request(&r);
        self.handlers.local.serve_http(&mut w, &mut r);
        Answer { code: w.code(), body: serde_json::from_slice(w.body()).unwrap_or(Value::Null), raw: w }
    }

    fn log_text(&self) -> String {
        self.logs.lock().join("\n")
    }
}

/// Every route of the API with every method: a read-only key gets the
/// reads listed in READ_ONLY_KEY_PATHS and 403 for the rest. A new route is
/// refused until someone puts it in the list.
#[test]
fn a_key_reads_the_listed_paths_and_nothing_else() {
    let host = Host::new();
    let (_, token) = host.keys.create("monitor").unwrap();
    let below: &[(&str, &[&str])] = &[
        (
            "/api/settings/",
            &[
                "", "system", "certificate", "certificate/download", "certificate/check", "certificate/upload", "certificate/self-signed", "backup",
                "backup/export", "backup/upload", "backup/restore", "backup/download/x", "backup/saved/x", "backup/saved/x/download", "backup/saved/x/open",
                "config", "config/check", "restart", "read-only-keys", "read-only-keys/x", "new",
            ],
        ),
        (
            "/api/plugins/",
            &["", "demo", "demo/resources/settings", "demo/resources/settings/default", "demo/actions/query", "demo/logs", "demo/state", "demo/files/cores", "demo/files/cores/x", "demo/assets/ui/index.html"],
        ),
        ("/api/devices/", &["", "settings", "cleanup", "02:00:00:00:00:01", "02:00:00:00:00:01/policy", "02:00:00:00:00:01/name"]),
        ("/debug/pprof/", &["", "heap", "goroutine"]),
    ];
    // What answers without any sign-in answers with a key as well.
    let open = ["/", "/healthz", "/readyz"];
    let mut paths: Vec<String> = vec!["/api".into(), "/api/".into(), "/api/none".into(), "/debug/pprof".into()];
    for route in REVIEWED_ROUTES.iter().filter(|route| !open.contains(route)) {
        match below.iter().find(|(prefix, _)| prefix == route) {
            Some((prefix, rest)) => paths.extend(rest.iter().map(|rest| format!("{prefix}{rest}"))),
            None => {
                assert!(!route.ends_with('/'), "{route} is a subtree: say above what is below it");
                paths.push(route.to_string());
            }
        }
    }
    for listed in READ_ONLY_KEY_PATHS {
        assert!(paths.iter().any(|path| path == listed), "{listed} is no route");
    }
    // A build without a part answers 501 where the full one lists something.
    let expected = |path: &str| {
        let under = |prefixes: &[&str]| prefixes.iter().any(|prefix| path.starts_with(prefix));
        let there = match path {
            "/api/settings/certificate" => crate::edition::NET_API,
            _ if under(&["/api/sites"]) => crate::edition::SITES,
            _ if under(&["/api/managed-network", "/api/ipv6-assignments"]) => crate::edition::MANAGED_NET,
            _ => true,
        };
        if there { 200 } else { 501 }
    };
    let mut read = 0;
    for path in &paths {
        for method in ["GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE", "CONNECT", "get"] {
            let answer = host.with_key(&token, method, path, "");
            if method == "GET" && READ_ONLY_KEY_PATHS.contains(&path.as_str()) {
                assert_eq!(answer.code, expected(path), "{path}: {}", answer.raw.body_string());
                read += 1;
            } else {
                assert_eq!((answer.code, answer.error_code()), (403, READ_ONLY_KEY_ERROR_CODE), "{method} {path}: {}", answer.raw.body_string());
            }
        }
    }
    assert_eq!(read, READ_ONLY_KEY_PATHS.len());
}

/// Other spellings of a path do not reach what the key may not read.
#[test]
fn other_spellings_of_a_path_are_refused() {
    let host = Host::new();
    let (_, token) = host.keys.create("monitor").unwrap();
    for path in [
        "/api/%72ules", "/api%2Frules", "/api/rules/", "/api//rules", "/api/RULES", "/api/rules;x", "/api/tags/../plugins", "/api/tags/%2e%2e/plugins",
        "/api/tags%2F..%2Fplugins", "/api/tags%00", "/api/plugins/%2Fdemo/files/cores", "/api/settings/system/../backup",
    ] {
        let answer = host.with_key(&token, "GET", path, "");
        assert_eq!((answer.code, answer.error_code()), (403, READ_ONLY_KEY_ERROR_CODE), "{path}: {}", answer.raw.body_string());
    }
    // These are no paths of the API: the panel's own files answer them, to a
    // key as to anyone else.
    for path in ["//api/rules", "/metrics/", "/metrics/../api/plugins"] {
        let (answer, open) = (host.with_key(&token, "GET", path, ""), host.send("GET", path, "", &[]));
        assert_eq!((answer.code, answer.raw.body_string()), (open.code, open.raw.body_string()), "{path}");
        assert!(!matches!(answer.code, 200..=299), "{path}");
    }
    for path in ["/api/rules?plugins=1", "/api/workers?page=1&page_size=5", "/api/rules?method=POST"] {
        assert_eq!(host.with_key(&token, "GET", path, "").code, 200, "{path}");
    }
}

#[test]
fn a_key_neither_signs_in_nor_joins_a_session() {
    let host = Host::new();
    let (key, token) = host.keys.create("monitor").unwrap();
    let login = |token: &str| host.send("POST", "/api/auth/login", &format!(r#"{{"realm":"token","token":"{token}"}}"#), &[]);
    for _ in 0..30 {
        let refused = login(&token);
        assert_eq!((refused.code, refused.error_code()), (403, READ_ONLY_KEY_ERROR_CODE), "{}", refused.raw.body_string());
        assert!(refused.raw.result_header().get("Set-Cookie").is_empty());
    }
    // The answer is the same for a key that is none, and none of it counted.
    assert_eq!(login("veer_ro_none").raw.body_string(), login(&token).raw.body_string());
    assert!(host.auth.limiter.is_empty() && !host.log_text().contains("login failed"), "{}", host.log_text());

    let signed_in = login(WEB_TOKEN);
    assert_eq!(signed_in.code, 200, "{}", signed_in.raw.body_string());
    let cookie = signed_in.raw.result_header().get("Set-Cookie").split(';').next().unwrap().to_string();
    assert!(cookie.starts_with(WEB_SESSION_COOKIE_NAME));
    let bearer = format!("Bearer {token}");
    let csrf = signed_in.body["csrf_token"].as_str().unwrap();
    let both = [("Authorization", bearer.as_str()), ("Cookie", cookie.as_str()), (WEB_CSRF_HEADER, csrf)];
    // With both, the key decides.
    assert_eq!(host.send("GET", "/api/plugins", "", &both).code, 403);
    assert_eq!(host.send("POST", KEYS_PATH, r#"{"name":"more"}"#, &both).code, 403);
    assert_eq!(host.send("GET", "/api/plugins", "", &both[1..]).code, 200);

    let session = host.with_key(&token, "GET", "/api/auth/session", "").body;
    assert_eq!((&session["authenticated"], &session["read_only"]), (&Value::from(true), &Value::from(true)), "{session}");
    assert!(session.get("csrf_token").is_none_or(|token| token == "") && session.get("session").is_none(), "{session}");
    assert_eq!((&session["identity"]["realm"], &session["identity"]["user"]), (&Value::from(READ_ONLY_KEY_REALM), &Value::from(key.name.as_str())));
}

#[test]
fn an_unknown_or_revoked_key_gets_401_and_locks_nobody_out() {
    let host = Host::new();
    let (key, token) = host.keys.create("monitor").unwrap();
    // A key that works does not clear the failures of its address: whoever
    // has one could go on guessing the API key.
    let guess = || host.with_key("some-wrong-api-key", "GET", "/api/tags", "").code;
    for _ in 0..crate::api::API_AUTH_FAILURE_LIMIT {
        assert_eq!(guess(), 401);
        assert_eq!(host.with_key(&token, "GET", "/api/tags", "").code, 200);
    }
    assert_eq!(guess(), 429);
    host.auth.limiter.reset("127.0.0.1");
    host.logs.lock().clear();

    host.keys.revoke(&key.id).unwrap();
    let mut codes = Vec::new();
    for _ in 0..crate::api::API_AUTH_FAILURE_LIMIT + 2 {
        let answer = host.with_key(&token, "GET", "/metrics", "");
        if answer.code == 401 {
            assert_eq!(answer.raw.result_header().get(WEB_AUTH_REASON_HEADER), READ_ONLY_KEY_INVALID);
        }
        codes.push(answer.code);
    }
    assert_eq!((codes[0], codes.last()), (401, Some(&429)), "{codes:?}");
    // The administrator behind the same address still signs in, and a log
    // watcher that bans addresses for failed sign-ins has nothing to count.
    assert!(host.auth.limiter.is_empty());
    assert_eq!(host.with_key(WEB_TOKEN, "GET", "/api/tags", "").code, 200);
    let logs = host.log_text();
    assert!(logs.contains("auth: unknown or revoked read-only key client=127.0.0.1"), "{logs}");
    assert!(!logs.contains("bearer token rejected") && !logs.contains("login failed") && !logs.contains(&token), "{logs}");
}

/// A route that is reached without the web login's gate still asks.
#[test]
fn authorized_api_request_asks_what_the_identity_may_do() {
    let cfg = crate::model::Config { api_key: WEB_TOKEN.into(), ..Default::default() };
    let with = |identity: WebIdentity, method: &str, path: &str| {
        let mut r = Request::new(method, path, Vec::new());
        r.ctx = r.ctx.with_value(Arc::new(crate::web_auth::WebAuthRequestState { identity: Some(identity), refused: String::new() }));
        (crate::api::authorized_api_request(Some(&cfg), Some(&r)), request_web_identity(&r).unwrap().name())
    };
    let key = ReadOnlyKey { name: "monitor".into(), ..Default::default() };
    assert_eq!(with(key.identity(), "GET", "/api/rules"), (true, "read-only key monitor".into()));
    assert!(!with(key.identity(), "POST", "/api/rules").0 && !with(key.identity(), "GET", "/api/plugins").0);
    // An identity made without saying what it may do is no administrator.
    assert!(!with(WebIdentity { realm: "token".into(), via: "bearer".into(), ..Default::default() }, "POST", "/api/rules").0);
    assert!(with(WebIdentity { access: WebAccess::Full, ..Default::default() }, "POST", "/api/rules").0);
}

#[test]
fn a_plugin_error_is_not_shown_to_a_key() {
    let host = Host::new();
    let (_, token) = host.keys.create("monitor").unwrap();
    host.pm.state.lock().plugin_reconcile.plugin_reconcile_last_error = "ddns: Get \"https://hooks.example/?token=hunter2\": timeout".into();
    let full = host.with_key(WEB_TOKEN, "GET", "/api/workers", "").body;
    assert!(full["plugins"]["last_error"].as_str().unwrap().contains("hunter2"), "{full}");
    let shown = host.with_key(&token, "GET", "/api/workers", "");
    assert_eq!(shown.body["plugins"]["status"], "error");
    assert!(!shown.raw.body_string().contains("hunter2"), "{}", shown.raw.body_string());
}

#[test]
fn keys_are_made_and_revoked_over_the_api() {
    let host = Host::new();
    let made = host.with_key(WEB_TOKEN, "POST", KEYS_PATH, r#"{"name":"Prometheus"}"#);
    assert_eq!(made.code, 200, "{}", made.raw.body_string());
    assert_eq!(made.raw.result_header().get("Cache-Control"), "no-store");
    let token = made.body["key"].as_str().unwrap();
    assert!(made.body["created_at"].as_str().unwrap().ends_with('Z'));
    assert_eq!(host.with_key(token, "GET", "/api/rules", "").code, 200);

    let listed = host.with_key(WEB_TOKEN, "GET", KEYS_PATH, "");
    assert_eq!((&listed.body["keys"][0]["name"], &listed.body["max"]), (&Value::from("Prometheus"), &Value::from(READ_ONLY_KEYS_MAX)));
    let text = listed.raw.body_string();
    assert!(!text.contains(token) && !text.contains("sha256") && !text.contains(&management_token_sha256(token).iter().map(|b| format!("{b:02x}")).collect::<String>()), "{text}");
    for (body, code, status) in [(r#"{"name":"prometheus"}"#, "key_name_taken", 409), (r#"{"name":" "}"#, "key_name_invalid", 400), (r#"{"name":"x","access":"full"}"#, "", 400)] {
        let answer = host.with_key(WEB_TOKEN, "POST", KEYS_PATH, body);
        assert_eq!((answer.code, answer.error_code()), (status, code), "{body}: {}", answer.raw.body_string());
    }
    let id = format!("{KEYS_PATH}/{}", listed.body["keys"][0]["id"].as_str().unwrap());
    assert_eq!(host.with_key(WEB_TOKEN, "GET", &id, "").code, 405);
    assert_eq!(host.send("GET", KEYS_PATH, "", &[]).code, 401);

    // Read-only mode refuses changes from the network; the host's own
    // commands still revoke.
    write_read_only_file(host.mode.path(), &ReadOnlyRecord { enabled: true, ..Default::default() }).unwrap();
    host.mode.invalidate();
    assert_eq!(host.with_key(WEB_TOKEN, "DELETE", &id, "").code, 423);
    assert_eq!(host.with_key(token, "GET", "/api/rules", "").code, 200);
    let left = host.local("DELETE", &id, "");
    assert_eq!((left.code, &left.body["keys"]), (200, &Value::Array(Vec::new())), "{}", left.raw.body_string());
    assert_eq!(host.with_key(token, "GET", "/api/rules", "").code, 401);
    assert_eq!(host.local("DELETE", &id, "").code, 404);
}

impl crate::api_cli::ApiTransport for Host {
    fn call(&self, method: &str, path: &str, body: Option<&[u8]>) -> Result<crate::api_cli::ApiResponse> {
        let answer = self.local(method, path, std::str::from_utf8(body.unwrap_or_default()).unwrap());
        Ok(crate::api_cli::ApiResponse { status: answer.code, headers: Vec::new(), body: answer.raw.body().to_vec() })
    }
}

#[test]
fn veer_token_makes_lists_and_revokes_keys() {
    let host = Host::new();
    let run = |words: &[&str]| {
        let words: Vec<String> = words.iter().map(|word| word.to_string()).collect();
        let args = crate::api_cli::CliArgs::parse(&words[1..]).unwrap();
        let (mut out, mut note) = (Vec::new(), Vec::new());
        let result = crate::api_cli::run_token_key_command_with(&words[0], &args, &host, &mut out, &mut note);
        result.map(|()| (String::from_utf8(out).unwrap(), String::from_utf8(note).unwrap())).map_err(|err| format!("{err:#}"))
    };
    let (out, note) = run(&["list"]).unwrap();
    assert!(out.is_empty() && note.contains("veer token create NAME"), "{out}{note}");
    let (out, note) = run(&["create", "Home Assistant"]).unwrap();
    let token = out.strip_prefix("read_only_key: ").and_then(|line| line.strip_suffix('\n')).unwrap();
    let id = host.keys.list().unwrap()[0].id.clone();
    assert!(note.contains(&format!("veer token revoke {id}")) && !note.contains(token), "{note}");
    assert_eq!(host.with_key(token, "GET", "/metrics", "").code, 200);
    let made: Value = serde_json::from_str(&run(&["create", "backup", "--json"]).unwrap().0).unwrap();
    assert!(is_read_only_key(made["key"].as_str().unwrap()));
    assert!(run(&["create", "BACKUP"]).unwrap_err().contains("a read-only key named \"BACKUP\" already"));
    assert_eq!(run(&["create"]).unwrap_err(), "a name for the key is required");
    assert!(run(&["create", "a", "b"]).unwrap_err().starts_with("unexpected argument"));

    let (out, _) = run(&["list"]).unwrap();
    let lines: Vec<&str> = out.lines().collect();
    assert!(lines.len() == 3 && lines[0].starts_with("ID ") && lines[1].starts_with(&id) && lines[1].ends_with("Home Assistant"), "{out}");
    assert!(!out.contains(token));
    assert_eq!(run(&["revoke", "home assistant"]).unwrap().0, "read-only key \"Home Assistant\" revoked: requests with it are refused from now on\n");
    assert_eq!(host.with_key(token, "GET", "/metrics", "").code, 401);
    run(&["revoke", made["id"].as_str().unwrap()]).unwrap();
    assert!(host.keys.list().unwrap().is_empty());
    assert!(run(&["revoke", "backup"]).unwrap_err().starts_with("there is no read-only key \"backup\""));

    // An id reaches its own key, also when another one is called like it.
    let (first, _) = host.keys.create("first").unwrap();
    let (second, _) = host.keys.create(&first.id).unwrap();
    run(&["revoke", &first.id]).unwrap();
    assert_eq!(host.keys.list().unwrap(), [second]);
}

/// A backup is no copy of the keys: a restore elsewhere accepts none of
/// them, and an old one does not bring a revoked key back.
#[test]
fn a_backup_holds_no_key() {
    let install = Install::new("alpha");
    let keys = ReadOnlyKeys::in_dir(&install.host.base_dir);
    let (key, _) = keys.create("monitor").unwrap();
    for include_secrets in [false, true] {
        let (archive, made) = install.backup(include_secrets);
        assert!(made.manifest.files.iter().all(|file| !file.path.contains("read-only-keys") && !file.path.starts_with("auth")), "{:?}", made.manifest.files);
        let opened = crate::host_backup::open_host_backup(&archive, &install.path(&format!("opened-{include_secrets}")), &install.host).unwrap();
        let database = std::fs::read(opened.database()).unwrap();
        assert!(!database.windows(key.sha256.len()).any(|window| window == key.sha256.as_bytes()));
        assert!(!std::fs::read_to_string(opened.config()).unwrap().contains(&key.sha256));
    }
}
