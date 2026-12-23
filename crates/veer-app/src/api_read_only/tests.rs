//! Read-only mode: the state file, the request classes, the TCP gate, the
//! local socket chain and plugin actions.

use std::sync::Arc;

use veer_gocompat::json;

use super::*;
use crate::api::{build_api_handlers, build_api_mux, ApiDeps, ApiHandlers};
use crate::db::test_support::{open_test_db, TempDir, TestDb};
use crate::gohttp::server::UnixPeer;
use crate::gohttp::{BoxHandler, Request, ResponseWriter};
use crate::model::{Config, WebSessionView};
use crate::plugin_control_runtime::test_support::{plugins_enabled_test_config, write_plugin_control_script, write_test_plugin};
use crate::procmgr::ProcessManager;
use crate::web_auth::{new_web_auth, WebAuthOptions};

const TOKEN: &str = "read-only-test-token";

fn serve(handler: &BoxHandler, mut req: Request) -> ResponseWriter {
    let mut rec = ResponseWriter::for_request(&req);
    handler.serve_http(&mut rec, &mut req);
    rec
}

fn request(method: &str, path: &str, body: &str, bearer: bool) -> Request {
    let mut req = Request::new(method, path, body.as_bytes().to_vec());
    req.remote_addr = "127.0.0.1:40000".into();
    if !body.is_empty() {
        req.header.set("Content-Type", "application/json");
    }
    if bearer {
        req.header.set("Authorization", &format!("Bearer {TOKEN}"));
    }
    req
}

fn local_request(method: &str, path: &str, body: &str, uid: u32) -> Request {
    let mut req = request(method, path, body, false);
    req.remote_addr = "unix".into();
    req.ctx = req.ctx.with_value(Arc::new(UnixPeer { uid, gid: uid, pid: Some(4242) }));
    req
}

struct Fixture {
    _dir: TempDir,
    mode: Arc<ReadOnlyMode>,
    handlers: ApiHandlers,
    pm: Option<Arc<ProcessManager>>,
    _db: TestDb,
}

impl Fixture {
    fn new() -> Fixture {
        Fixture::with(|_| {}, false)
    }

    /// `plugins`: a control runtime over the plugins in the fixture's
    /// directory (written by `configure`).
    fn with(configure: impl FnOnce(&std::path::Path), plugins: bool) -> Fixture {
        let dir = TempDir::new();
        configure(&dir.0);
        let mut cfg = Config { web_bind: "127.0.0.1".into(), web_port: 8080, api_key: TOKEN.into(), ..Default::default() };
        if plugins {
            cfg = plugins_enabled_test_config(Config { plugins_dir: dir.0.to_string_lossy().into_owned(), ..cfg });
        }
        let cfg = Arc::new(cfg);
        let db = open_test_db();
        let pm = if plugins {
            let pm = Arc::new(ProcessManager { db: Some(db.db.clone()), cfg: Some(Arc::clone(&cfg)), ..ProcessManager::bare() });
            let _ = pm.plugin_control_runtime.set(crate::plugin_control_runtime::new_plugin_control_runtime(&db.db, &cfg, Arc::downgrade(&pm)));
            pm
        } else {
            Arc::new(ProcessManager::bare())
        };
        let mode = ReadOnlyMode::in_dir(&dir.0.to_string_lossy());
        let auth = Arc::new(new_web_auth(Arc::clone(&cfg), Some(db.db.clone()), None, WebAuthOptions::default()));
        let handlers = build_api_handlers(cfg, Some(db.db.clone()), Some(Arc::clone(&pm)), auth, Some(Arc::clone(&mode)), None);
        Fixture { _dir: dir, mode, handlers, pm: plugins.then_some(pm), _db: db }
    }

    fn set(&self, record: Option<ReadOnlyRecord>) {
        match record {
            Some(record) => write_read_only_file(self.mode.path(), &record).unwrap(),
            None => {
                let _ = std::fs::remove_file(self.mode.path());
            }
        }
        self.mode.invalidate();
    }

    fn on(&self) {
        self.set(Some(ReadOnlyRecord { enabled: true, changed_by: "test".into(), ..Default::default() }));
    }

    fn tcp(&self, method: &str, path: &str, body: &str) -> ResponseWriter {
        serve(&self.handlers.tcp, request(method, path, body, true))
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        if let Some(rt) = self.pm.as_ref().and_then(|pm| pm.plugin_control_runtime()) {
            let _ = rt.close();
        }
    }
}

fn is_refusal(rec: &ResponseWriter) -> bool {
    rec.code() == 423 && rec.body_string().contains(r#""code":"read_only""#)
}

#[test]
fn the_state_file_round_trips_and_a_missing_file_is_off() {
    let dir = TempDir::new();
    let path = dir.0.join(READ_ONLY_FILE_NAME).to_string_lossy().into_owned();
    assert_eq!(read_read_only_file(&path), Ok(None));
    let record = ReadOnlyRecord { enabled: true, paused_until: 0, changed_at: 1_700_000_000, changed_by: "root (uid 0) pid 1".into() };
    write_read_only_file(&path, &record).unwrap();
    assert_eq!(read_read_only_file(&path), Ok(Some(record.clone())));
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(text.ends_with("}\n") && !text.contains("paused_until"), "{text}");
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
    }
    // Rewriting replaces it; no temporary file is left behind.
    write_read_only_file(&path, &ReadOnlyRecord { enabled: false, ..record }).unwrap();
    assert!(!read_read_only_file(&path).unwrap().unwrap().enabled);
    assert_eq!(std::fs::read_dir(&dir.0).unwrap().count(), 1);
}

#[test]
fn a_file_that_cannot_be_used_keeps_the_api_read_only() {
    let dir = TempDir::new();
    let path = dir.0.join(READ_ONLY_FILE_NAME).to_string_lossy().into_owned();
    let mode = ReadOnlyMode::new(path.clone());
    std::fs::write(&path, b"{not json").unwrap();
    let status = mode.status();
    assert!(status.active && status.error.starts_with("invalid JSON"), "{status:?}");
    assert!(status.describe().starts_with("on: read-only.json cannot be used"), "{}", status.describe());
    std::fs::write(&path, br#"{"enabled":false,"bogus":1}"#).unwrap();
    mode.invalidate();
    assert!(mode.active(), "an unknown field is not trusted");
    std::fs::remove_file(&path).unwrap();
    std::fs::create_dir(&path).unwrap();
    mode.invalidate();
    assert_eq!(mode.status().error, "not a regular file");
    std::fs::remove_dir(&path).unwrap();
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::PermissionsExt;
        write_read_only_file(&path, &ReadOnlyRecord::default()).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666)).unwrap();
        mode.invalidate();
        let status = mode.status();
        assert!(status.active && status.error.contains("lets other users write it"), "{status:?}");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        mode.invalidate();
        assert!(!mode.active());
    }
}

#[test]
fn a_pause_allows_writes_until_it_ends() {
    let now = 1_800_000_000;
    let on = ReadOnlyRecord { enabled: true, ..Default::default() };
    assert!(record_active(&on, now));
    let paused = ReadOnlyRecord { paused_until: now + 600, ..on.clone() };
    assert!(!record_active(&paused, now));
    assert!(record_active(&paused, now + 600));
    assert!(!record_active(&ReadOnlyRecord { enabled: false, paused_until: now + 600, ..Default::default() }, now));
    let status = ReadOnlyStatus::from_read(&Ok(Some(paused)), now);
    assert!(status.describe().starts_with("paused until "), "{}", status.describe());
    assert_eq!(ReadOnlyStatus::from_read(&Ok(None), now).describe(), "off");
}

#[test]
fn the_daemon_rereads_the_file_at_most_once_a_second() {
    let dir = TempDir::new();
    let mode = ReadOnlyMode::in_dir(&dir.0.to_string_lossy());
    assert!(!mode.active());
    write_read_only_file(mode.path(), &ReadOnlyRecord { enabled: true, ..Default::default() }).unwrap();
    assert!(!mode.active(), "the cached read is reused");
    mode.invalidate();
    assert!(mode.active());
}

#[test]
fn requests_are_classed_by_method_with_listed_exceptions() {
    use ApiRequestClass::*;
    for (method, path, want) in [
        ("GET", "/api/rules", Read),
        ("HEAD", "/api/rules", Read),
        ("OPTIONS", "/api/rules", Read),
        ("POST", "/api/rules", Write),
        ("PUT", "/api/rules", Write),
        ("DELETE", "/api/rules", Write),
        ("PATCH", "/api/rules", Write),
        ("POST", "/api/rules/validate", Read),
        ("POST", "/api/auth/login", Read),
        ("POST", "/api/auth/logout", Read),
        ("POST", "/api/plugins/demo/actions/apply", PluginAction),
        ("POST", "/api/plugins/demo/actions/", Write),
        ("POST", "/api/plugins/demo/actions/apply/extra", Write),
        ("POST", "/api/plugins/demo/resources/settings", Write),
        ("POST", "/api/plugins/reload", Write),
        ("POST", "/metrics", Read),
        ("POST", "/index.html", Read),
    ] {
        assert_eq!(api_request_class(method, path), want, "{method} {path}");
    }
}

#[test]
fn read_only_mode_refuses_writes_over_tcp_and_says_so() {
    let f = Fixture::new();
    let rec = f.tcp("GET", "/api/rules", "");
    assert_eq!(rec.code(), 200, "{}", rec.body_string());
    assert_eq!(rec.result_header().get(READ_ONLY_HEADER), "0");
    assert_ne!(f.tcp("POST", "/api/rules", "{}").code(), 423);

    f.on();
    let rec = f.tcp("GET", "/api/rules", "");
    assert_eq!(rec.code(), 200, "{}", rec.body_string());
    assert_eq!(rec.result_header().get(READ_ONLY_HEADER), "1");
    for (method, path) in [("POST", "/api/rules"), ("PUT", "/api/rules"), ("DELETE", "/api/rules?id=1"), ("POST", "/api/rules/toggle?id=1"), ("POST", "/api/dataplane/flows/evict"), ("PUT", "/api/plugins/state"), ("PUT", "/api/devices/aa:bb:cc:dd:ee:01/policy"), ("DELETE", "/api/devices/192.168.1.50/policy"), ("PUT", "/api/devices/aa:bb:cc:dd:ee:01/name"), ("DELETE", "/api/devices/aa:bb:cc:dd:ee:01"), ("POST", "/api/devices/cleanup"), ("PUT", "/api/devices/settings")] {
        let rec = f.tcp(method, path, "{}");
        assert!(is_refusal(&rec), "{method} {path}: {} {}", rec.code(), rec.body_string());
        assert_eq!(rec.result_header().get(READ_ONLY_HEADER), "1");
        assert_eq!(rec.result_header().get("Cache-Control"), "no-store");
    }
    // Validation changes nothing.
    assert_ne!(f.tcp("POST", "/api/rules/validate", "{}").code(), 423);
    // Neither does watching packet drops.
    assert_ne!(f.tcp("POST", "/api/diagnostics/drops", r#"{"seconds":1}"#).code(), 423);
    assert_ne!(f.tcp("DELETE", "/api/diagnostics/drops", "").code(), 423);
    assert_eq!(f.tcp("GET", "/api/devices", "").code(), 200, "reads go on");
    assert_ne!(f.tcp("GET", "/api/devices/settings", "").code(), 423, "the cleanup setting is a read");
    assert_eq!(f.tcp("GET", "/api/kernel/memory", "").code(), 200, "the kernel memory view is a read");
    // The session view tells the panel.
    let view: WebSessionView = json::from_slice(f.tcp("GET", "/api/auth/session", "").body()).unwrap();
    assert!(view.authenticated && view.read_only, "{view:?}");

    f.set(None);
    assert_ne!(f.tcp("POST", "/api/rules", "{}").code(), 423);
    let view: WebSessionView = json::from_slice(f.tcp("GET", "/api/auth/session", "").body()).unwrap();
    assert!(view.authenticated && !view.read_only, "{view:?}");
}

#[test]
fn a_client_that_is_not_signed_in_learns_nothing_about_the_mode() {
    let f = Fixture::new();
    f.on();
    let rec = serve(&f.handlers.tcp, request("POST", "/api/rules", "{}", false));
    assert_eq!(rec.code(), 401, "{}", rec.body_string());
    assert_eq!(rec.result_header().get(READ_ONLY_HEADER), "");
    let rec = serve(&f.handlers.tcp, request("GET", "/api/auth/session", "", false));
    assert_eq!(rec.result_header().get(READ_ONLY_HEADER), "");
    let view: WebSessionView = json::from_slice(rec.body()).unwrap();
    assert!(!view.authenticated && !view.read_only, "{view:?}");
}

#[test]
fn the_local_socket_serves_root_and_is_never_read_only() {
    let f = Fixture::new();
    f.on();
    let rec = serve(&f.handlers.local, local_request("GET", "/api/rules", "", 0));
    assert_eq!(rec.code(), 200, "{}", rec.body_string());
    assert_eq!(rec.result_header().get(READ_ONLY_HEADER), "1", "the CLI sees the mode");
    let rec = serve(&f.handlers.local, local_request("POST", "/api/rules", "{}", 0));
    assert!(rec.code() != 423 && rec.code() != 401, "{} {}", rec.code(), rec.body_string());
    let view: WebSessionView = json::from_slice(serve(&f.handlers.local, local_request("GET", "/api/auth/session", "", 0)).body()).unwrap();
    let identity = view.identity.expect("identity");
    assert!(view.authenticated && !view.read_only && identity.realm == "local" && identity.user == "root" && identity.via == "socket", "{identity:?}");
    // Not root (and not the daemon's user).
    let rec = serve(&f.handlers.local, local_request("GET", "/api/rules", "", 54321));
    assert_eq!(rec.code(), 403, "{}", rec.body_string());
    // A request that did not come in on the socket.
    let rec = serve(&f.handlers.local, request("GET", "/api/rules", "", true));
    assert_eq!(rec.code(), 403, "{}", rec.body_string());
    // The TCP chain does not take a peer it did not see as a local client.
    let mut forged = request("POST", "/api/rules", "{}", true);
    forged.ctx = forged.ctx.with_value(Arc::new(UnixPeer { uid: 0, gid: 0, pid: None }));
    assert!(is_refusal(&serve(&f.handlers.tcp, forged)));
}

#[test]
fn the_local_socket_passes_the_install_gate() {
    let f = Fixture::new();
    // Over TCP the package routes are closed, on the socket they are root's
    // (veer plugin install).
    let tcp = f.tcp("GET", "/api/plugin-trust", "");
    let local = serve(&f.handlers.local, local_request("GET", "/api/plugin-trust", "", 0));
    assert!(tcp.code() == 403 && tcp.body_string().contains("veer plugin install"), "{} {}", tcp.code(), tcp.body_string());
    assert!(local.code() < 400, "{} {}", local.code(), local.body_string());
}

const ACTIONS_MANIFEST: &str = r#"{"api_version":"v1","id":"ro_plugin","name":"Read-only Plugin","version":"0.1.0","kind":"control","actions":[{"id":"apply","runtime_update":"runtime_apply","max_payload_bytes":1024},{"id":"probe","runtime_update":"runtime_apply","read_only":"plugin","max_payload_bytes":1024},{"id":"stats","runtime_update":"runtime_query","max_payload_bytes":1024}],"control":{"main":"control.js","permissions":["kv"]}}"#;

const ACTIONS_SCRIPT: &str = "\nexports.onAction = function (ctx) {\n  if (ctx.action.id === 'stats') return {request: ctx.request};\n  if (!ctx.request.read_only) kv.set('last_' + ctx.action.id, {request: ctx.request});\n  else kv.set('refused_' + ctx.action.id, {request: ctx.request});\n};\n";

fn kv(f: &Fixture, key: &str) -> Option<String> {
    let db = f.pm.as_ref().unwrap().db.as_ref().unwrap();
    veer_store::get_plugin_record(db, "ro_plugin", crate::plugin_control_runtime::PLUGIN_CONTROL_KV_RESOURCE_ID, key).ok().map(|record| record.data_json)
}

fn actions_fixture() -> Fixture {
    Fixture::with(
        |dir| {
            write_test_plugin(dir, "ro_plugin", ACTIONS_MANIFEST);
            write_plugin_control_script(dir, "ro_plugin", ACTIONS_SCRIPT);
        },
        true,
    )
}

#[test]
fn plugin_actions_get_the_request_and_read_only_mode_decides_per_action() {
    let f = actions_fixture();
    let rec = f.tcp("POST", "/api/plugins/ro_plugin/actions/apply", r#"{"payload":{}}"#);
    assert_eq!(rec.code(), 200, "{}", rec.body_string());
    assert_eq!(kv(&f, "last_apply").unwrap(), r#"{"request":{"read_only":false,"source":"api"}}"#);
    let rec = serve(&f.handlers.local, local_request("POST", "/api/plugins/ro_plugin/actions/probe", r#"{"payload":{}}"#, 0));
    assert_eq!(rec.code(), 200, "{}", rec.body_string());
    assert_eq!(kv(&f, "last_probe").unwrap(), r#"{"request":{"read_only":false,"source":"cli"}}"#);

    f.on();
    // An ordinary action is refused before anything is recorded.
    let rec = f.tcp("POST", "/api/plugins/ro_plugin/actions/apply", r#"{"payload":{}}"#);
    assert!(is_refusal(&rec), "{} {}", rec.code(), rec.body_string());
    assert!(kv(&f, "refused_apply").is_none());
    // An action the plugin decides runs with the flag.
    let rec = f.tcp("POST", "/api/plugins/ro_plugin/actions/probe", r#"{"payload":{}}"#);
    assert_eq!(rec.code(), 200, "{}", rec.body_string());
    assert_eq!(kv(&f, "refused_probe").unwrap(), r#"{"request":{"read_only":true,"source":"api"}}"#);
    // A query runs and sees the flag.
    let rec = f.tcp("POST", "/api/plugins/ro_plugin/actions/stats", r#"{"payload":{}}"#);
    assert_eq!(rec.code(), 200, "{}", rec.body_string());
    assert!(rec.body_string().contains(r#""result":{"request":{"read_only":true,"source":"api"}}"#), "{}", rec.body_string());
    // Plugin data writes are host writes.
    assert!(is_refusal(&f.tcp("POST", "/api/plugins/ro_plugin/resources/kv", r#"{"key":"x","data":{}}"#)));
    // The local socket is not read-only.
    let rec = serve(&f.handlers.local, local_request("POST", "/api/plugins/ro_plugin/actions/apply", r#"{"payload":{}}"#, 0));
    assert_eq!(rec.code(), 200, "{}", rec.body_string());
}

#[test]
fn an_action_read_only_field_is_checked_by_the_manifest() {
    use crate::model::PluginAction;
    use crate::plugin_manifest::normalize_plugin_action;
    let mut ok = PluginAction { id: "probe".into(), runtime_update: "runtime_apply".into(), read_only: " Plugin ".into(), ..Default::default() };
    normalize_plugin_action(&mut ok).unwrap();
    assert_eq!(ok.read_only, "plugin");
    let mut query = PluginAction { id: "stats".into(), runtime_update: "runtime_query".into(), read_only: "plugin".into(), ..Default::default() };
    assert!(format!("{:#}", normalize_plugin_action(&mut query).unwrap_err()).contains("requires runtime_update runtime_apply"));
    let mut bogus = PluginAction { id: "x".into(), runtime_update: "runtime_apply".into(), read_only: "host".into(), ..Default::default() };
    assert!(format!("{:#}", normalize_plugin_action(&mut bogus).unwrap_err()).contains("read_only must be empty"));
}

/// Every route, so a new one is looked at for read-only mode: a GET that
/// changes something goes into READ_ONLY_GET_WRITES, a POST that changes
/// nothing into READ_ONLY_POSTS.
#[test]
fn every_route_has_been_reviewed_for_read_only_mode() {
    let cfg = Arc::new(Config::default());
    let auth = Arc::new(new_web_auth(Arc::clone(&cfg), None, None, WebAuthOptions::default()));
    let patterns = build_api_mux(ApiDeps { cfg, db: None, pm: None, settings: None, auth: None }, &auth).patterns();
    let want: &[&str] = REVIEWED_ROUTES;
    if patterns != want {
        panic!("the API routes changed; review the new ones for read-only mode and update REVIEWED_ROUTES:\n{patterns:#?}");
    }
}

pub(crate) const REVIEWED_ROUTES: &[&str] = &[
    "/api/auth/session",
    "/api/auth/login",
    "/api/auth/logout",
    "/healthz",
    "/readyz",
    "/api/settings/",
    "/metrics",
    "/debug/pprof/",
    "/debug/pprof/cmdline",
    "/debug/pprof/profile",
    "/debug/pprof/symbol",
    "/debug/pprof/trace",
    "/",
    "/api/host-network",
    "/api/interfaces",
    "/api/managed-networks",
    "/api/managed-networks/toggle",
    "/api/managed-networks/persist-bridge",
    "/api/managed-networks/reload-runtime",
    "/api/managed-networks/repair",
    "/api/managed-networks/runtime-status",
    "/api/managed-network-reservations",
    "/api/managed-network-reservation-candidates",
    "/api/ipv6-assignments",
    "/api/tags",
    "/api/plugins",
    "/api/plugin-sdk-contract",
    "/api/plugins/reload",
    "/api/plugin-packages/stage",
    "/api/plugin-packages/apply",
    "/api/plugin-packages/apply-batch",
    "/api/plugin-packages/history",
    "/api/plugin-packages/provenance",
    "/api/plugin-packages/probations",
    "/api/plugin-packages/probation-groups",
    "/api/plugin-packages/rollback",
    "/api/plugin-packages/uninstall",
    "/api/plugin-trust",
    "/api/plugin-repositories",
    "/api/plugin-repositories/catalog",
    "/api/plugin-repositories/refresh",
    "/api/plugin-repositories/stage",
    "/api/plugin-repositories/plan",
    "/api/plugin-repository-policies",
    "/api/plugin-repositories/updates",
    "/api/plugin-audit",
    "/api/plugin-event-dead-letters",
    "/api/plugin-event-dead-letters/retry",
    "/api/plugin-event-dead-letters/discard",
    "/api/plugin-secrets",
    "/api/plugin-admin/status",
    "/api/plugins/",
    "/api/rules/validate",
    "/api/rules/batch",
    "/api/rules",
    "/api/ranges",
    "/api/egress-nats",
    "/api/rules/toggle",
    "/api/rules/enabled",
    "/api/ranges/toggle",
    "/api/egress-nats/toggle",
    "/api/workers",
    "/api/kernel/runtime",
    "/api/kernel/runtime/dismiss-note",
    "/api/kernel/memory",
    "/api/rules/stats",
    "/api/ranges/stats",
    "/api/egress-nats/stats",
    "/api/sites",
    "/api/sites/toggle",
    "/api/sites/enabled",
    "/api/sites/stats",
    "/api/stats/current-conns",
    "/api/egress-targets",
    "/api/dataplane/accounting",
    "/api/dataplane/latency",
    "/api/dataplane/flows/evict",
    "/api/diagnostics/drops",
    "/api/devices",
    "/api/devices/",
];

/// Times carry the local zone's name (gocompat's format writes a literal
/// "MST" for the layout's zone).
#[test]
fn times_name_the_local_zone() {
    let unix = 1_765_400_000;
    let text = unix_time_text(unix);
    let t = veer_gocompat::time::GoTime::unix(unix, 0);
    let (name, _) = t.zone();
    let zone = if name.is_empty() { t.format("-07:00") } else { name };
    assert_eq!(text, format!("{} {zone}", t.format("2006-01-02 15:04:05")));
    let parts: Vec<&str> = text.split(' ').collect();
    assert_eq!(parts.len(), 3, "{text}");
    assert!(parts[0].len() == 10 && parts[1].len() == 8, "{text}");
    if zone != "MST" {
        assert!(!text.contains("MST"), "{text}");
    }
}
