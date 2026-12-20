//! Ports of api_security_test.go, api_health_test.go, the readyz test of
//! readiness_grace_test.go (TestBuildAPIHandlerReadyzStaysReadyWhileReconcileSettles),
//! and checks of the route table and the embedded WebUI.

use std::sync::Arc;

use veer_gocompat::json::{self, GoValue};
use veer_gocompat::time::GoTime;

use super::*;
use crate::dataplane::{RuleDataplanePlan, RULE_ENGINE_FALLBACK, RULE_ENGINE_KERNEL};
use crate::db::test_support::{open_test_db, TempDir};
use crate::kernel_runtime::KERNEL_ENGINE_TC;
use crate::procmgr::{ProcessManager, WorkerInfo};

fn cfg(token: &str) -> Arc<Config> {
    Arc::new(Config { web_bind: "127.0.0.1".into(), web_port: 8080, web_token: token.into(), ..Default::default() })
}

fn serve(handler: &BoxHandler, mut req: Request) -> ResponseWriter {
    let mut rec = ResponseWriter::for_request(&req);
    handler.serve_http(&mut rec, &mut req);
    rec
}

fn get(handler: &BoxHandler, path: &str) -> ResponseWriter {
    serve(handler, Request::new("GET", path, Vec::new()))
}

fn json_body(rec: &ResponseWriter) -> GoValue {
    let mut v = GoValue::Nil;
    json::unmarshal(rec.body(), &mut v).unwrap_or_else(|e| panic!("decode {:?}: {e}", rec.body_string()));
    v
}

fn field<'a>(v: &'a GoValue, key: &str) -> &'a GoValue {
    match v {
        GoValue::Object(m) => m.get(key).unwrap_or(&GoValue::Nil),
        _ => &GoValue::Nil,
    }
}

// TestAPIBindExposesRemoteClients.
#[test]
fn api_bind_exposes_remote_clients_matches_go() {
    let bind = |b: &str| Config { web_bind: b.into(), ..Default::default() };
    assert!(!api_bind_exposes_remote_clients(None));
    for (name, cfg, want) in [
        ("default bind", Config::default(), false),
        ("ipv4 loopback", bind("127.0.0.1"), false),
        ("ipv4 loopback alias", bind("127.0.0.2"), false),
        ("ipv6 loopback", bind("::1"), false),
        ("localhost", bind("localhost"), false),
        ("localhost absolute", bind("localhost."), false),
        ("all ipv4", bind("0.0.0.0"), true),
        ("all ipv6", bind("::"), true),
        ("specific remote ip", bind("192.0.2.10"), true),
        ("hostname", bind("example.com"), true),
    ] {
        assert_eq!(api_bind_exposes_remote_clients(Some(&cfg)), want, "{name}");
    }
}

// TestBuildAPIHandlerRateLimitsInvalidBearerTokens.
#[test]
fn build_api_handler_rate_limits_invalid_bearer_tokens() {
    let db = open_test_db();
    let handler = build_api_handler(cfg("correct-token"), Some(db.db.clone()), Some(Arc::new(ProcessManager::bare())));
    let req = |addr: &str, token: &str| {
        let mut r = Request::new("GET", "/api/tags", Vec::new());
        r.remote_addr = addr.into();
        r.header.set("Authorization", &format!("Bearer {token}"));
        r
    };
    for attempt in 0..API_AUTH_FAILURE_LIMIT {
        assert_eq!(serve(&handler, req("192.0.2.10:12345", "wrong-token")).code(), 401, "invalid attempt {}", attempt + 1);
    }
    let rec = serve(&handler, req("192.0.2.10:54321", "wrong-token"));
    assert_eq!(rec.code(), 429);
    assert!(!rec.result_header().get("Retry-After").is_empty() && rec.result_header().get("Cache-Control") == "no-store");
    assert_eq!(rec.body_string(), "{\"error\":\"too many authentication attempts\"}\n");
    assert_eq!(serve(&handler, req("192.0.2.10:12345", "correct-token")).code(), 200);
    assert_eq!(serve(&handler, req("192.0.2.10:12345", "wrong-token")).code(), 401);
}

// TestAPIAuthFailureLimiterExpiresAndBoundsState.
#[test]
fn api_auth_failure_limiter_expires_and_bounds_state() {
    let now = Arc::new(Mutex::new(GoTime::unix(1000, 0)));
    let clock = Arc::clone(&now);
    let limiter = ApiAuthFailureLimiter::new();
    limiter.set_now(Arc::new(move || clock.lock().clone()));
    for attempt in 0..API_AUTH_FAILURE_LIMIT {
        assert!(limiter.allow_failure("client").0, "attempt {} was unexpectedly blocked", attempt + 1);
    }
    assert!(!limiter.allow_failure("client").0, "attempt after failure limit was allowed");
    let later = now.lock().add(API_AUTH_FAILURE_WINDOW);
    *now.lock() = later;
    assert!(limiter.allow_failure("client").0, "attempt after failure window was blocked");

    let limiter = ApiAuthFailureLimiter::new();
    let clock = Arc::clone(&now);
    limiter.set_now(Arc::new(move || clock.lock().clone()));
    for index in 0..API_AUTH_FAILURE_MAX_CLIENTS {
        assert!(limiter.allow_failure(&format!("client-{index}")).0, "client {index} was unexpectedly blocked");
        let next = now.lock().add(GoDuration::MILLISECOND);
        *now.lock() = next;
    }
    assert!(limiter.allow_failure("overflow-client").0, "a full table refused a new client");
    assert_eq!(limiter.len(), API_AUTH_FAILURE_MAX_CLIENTS);
    assert!(!limiter.contains("client-0"), "the oldest client was not the one evicted");
    assert!(limiter.contains("client-1"), "a newer client was evicted");
    for _ in 1..API_AUTH_FAILURE_LIMIT {
        limiter.allow_failure("overflow-client");
    }
    assert!(!limiter.allow_failure("overflow-client").0, "a client over its limit was allowed in a full table");
}

#[test]
fn api_auth_failure_limiter_release_and_retry_after() {
    let now = Arc::new(Mutex::new(GoTime::unix(1000, 0)));
    let clock = Arc::clone(&now);
    let limiter = ApiAuthFailureLimiter::new();
    limiter.set_now(Arc::new(move || clock.lock().clone()));
    for _ in 0..API_AUTH_FAILURE_LIMIT {
        limiter.allow_failure("192.0.2.1");
    }
    limiter.release("192.0.2.1");
    assert!(limiter.allow_failure("192.0.2.1").0, "a released attempt is not given back");
    let later = now.lock().add(GoDuration::SECOND * 20 + GoDuration::MILLISECOND);
    *now.lock() = later;
    let (allowed, retry) = limiter.allow_failure("192.0.2.1");
    assert!(!allowed);
    assert_eq!(retry, GoDuration::SECOND * 40 - GoDuration::MILLISECOND);
    let mut w = ResponseWriter::new();
    write_api_auth_rate_limit(&mut w, retry);
    assert_eq!(w.result_header().get("Retry-After"), "40");
    let mut w = ResponseWriter::new();
    write_api_auth_rate_limit(&mut w, GoDuration(0));
    assert_eq!(w.result_header().get("Retry-After"), "1");
}

// TestAPIAuthLimiterKeyGroupsIPv6Prefixes.
#[test]
fn api_auth_limiter_key_groups_ipv6_prefixes() {
    for (input, want) in [
        ("192.0.2.7", "192.0.2.7"),
        ("::ffff:192.0.2.7", "192.0.2.7"),
        ("2001:db8:1:2:aaaa::1", "2001:db8:1:2::/64"),
        ("2001:db8:1:2:ffff:ffff::9", "2001:db8:1:2::/64"),
        ("2001:db8:1:3::1", "2001:db8:1:3::/64"),
        ("::1", "::/64"),
        ("unknown", "unknown"),
    ] {
        assert_eq!(api_auth_limiter_key(input), want, "apiAuthLimiterKey({input:?})");
    }
}

// TestBuildAPIHandlerSetsBrowserSecurityHeaders.
#[test]
fn build_api_handler_sets_browser_security_headers() {
    let db = open_test_db();
    let handler = build_api_handler(cfg("test-token"), Some(db.db.clone()), Some(Arc::new(ProcessManager::bare())));
    let rec = get(&handler, "/healthz");
    for (name, want) in [
        ("X-Content-Type-Options", "nosniff"),
        ("X-Frame-Options", "DENY"),
        ("X-Permitted-Cross-Domain-Policies", "none"),
        ("Referrer-Policy", "no-referrer"),
        ("Cross-Origin-Resource-Policy", "same-origin"),
        ("Cross-Origin-Opener-Policy", "same-origin"),
    ] {
        assert_eq!(rec.result_header().get(name), want, "{name}");
    }
    assert!(rec.result_header().get("Permissions-Policy").contains("camera=()"));
    assert!(rec.result_header().get("Content-Security-Policy").contains("frame-ancestors 'none'"));
}

// TestBuildAPIHandlerHealthz.
#[test]
fn build_api_handler_healthz() {
    let db = open_test_db();
    let handler = build_api_handler(cfg("test-token"), Some(db.db.clone()), Some(Arc::new(ProcessManager::bare())));
    let rec = get(&handler, "/healthz");
    assert_eq!(rec.code(), 200);
    assert_eq!(rec.body_string(), "{\"status\":\"ok\"}\n");
    assert_eq!(rec.result_header().get("Cache-Control"), "no-store");
    assert_eq!(serve(&handler, Request::new("HEAD", "/healthz", Vec::new())).code(), 405);
}

// TestBuildAPIHandlerReadyzReflectsProcessManagerState.
#[test]
fn build_api_handler_readyz_reflects_process_manager_state() {
    let db = open_test_db();
    let pm = Arc::new(ProcessManager::bare());
    let handler = build_api_handler(cfg("test-token"), Some(db.db.clone()), Some(Arc::clone(&pm)));
    let rec = get(&handler, "/readyz");
    assert_eq!(rec.code(), 503);
    let body = json_body(&rec);
    assert!(field(&body, "status") == &GoValue::String("starting".into()) && field(&body, "ready") == &GoValue::Bool(false));
    pm.set_ready(true);
    let rec = get(&handler, "/readyz");
    assert_eq!(rec.code(), 200);
    assert_eq!(
        rec.body_string(),
        "{\"dataplane\":{\"applied_generation\":0,\"desired_generation\":0,\"pending_generations\":0,\"status\":\"applied\"},\"plugins\":{\"status\":\"applied\"},\"ready\":true,\"status\":\"ready\"}\n"
    );
    let without_pm = build_api_handler(cfg("test-token"), Some(db.db.clone()), None);
    let rec = get(&without_pm, "/readyz");
    assert_eq!(rec.code(), 503);
    assert!(rec.body_string().contains("\"status\":\"unavailable\""));
}

// TestBuildAPIHandlerReadyzRedactsReconcileErrors.
#[test]
fn build_api_handler_readyz_redacts_reconcile_errors() {
    let db = open_test_db();
    let pm = Arc::new(ProcessManager::bare());
    {
        let mut st = pm.state.lock();
        st.reconcile.ready = true;
        st.reconcile.desired_generation = 2;
        st.reconcile.applied_generation = 1;
        st.plugin_reconcile.plugin_reconcile_last_error = "secret plugin path".into();
        st.workers.rule_workers.insert(0, WorkerInfo { errored: true, last_error: "secret dataplane path".into(), ..Default::default() });
    }
    let handler = build_api_handler(cfg("test-token"), Some(db.db.clone()), Some(pm));
    let rec = get(&handler, "/readyz");
    assert_eq!(rec.code(), 503);
    let text = rec.body_string();
    assert!(!text.contains("secret") && !text.contains("last_error"), "/readyz leaked reconcile detail: {text}");
    let body = json_body(&rec);
    assert_eq!(field(&body, "status"), &GoValue::String("error".into()));
    assert_eq!(field(field(&body, "dataplane"), "status"), &GoValue::String("error".into()));
    assert_eq!(field(field(&body, "plugins"), "status"), &GoValue::String("error".into()));
}

// TestBuildAPIHandlerReadyzRejectsUnavailableEgressNAT.
#[test]
fn build_api_handler_readyz_rejects_unavailable_egress_nat() {
    let db = open_test_db();
    let pm = Arc::new(ProcessManager::bare());
    {
        let mut st = pm.state.lock();
        st.reconcile.ready = true;
        st.plans.egress_nat_plans.insert(
            7,
            RuleDataplanePlan {
                kernel_eligible: true,
                effective_engine: RULE_ENGINE_FALLBACK.into(),
                fallback_reason: "tc map ABI mismatch".into(),
                ..Default::default()
            },
        );
        st.plans.enabled_egress_nats.insert(7, true);
    }
    let handler = build_api_handler(cfg("test-token"), Some(db.db.clone()), Some(Arc::clone(&pm)));
    assert_eq!(get(&handler, "/readyz").code(), 503);
    {
        let mut st = pm.state.lock();
        st.plans
            .egress_nat_plans
            .insert(7, RuleDataplanePlan { kernel_eligible: true, effective_engine: RULE_ENGINE_KERNEL.into(), ..Default::default() });
        st.kernel.kernel_egress_nats.insert(7, true);
        st.kernel.kernel_egress_nat_engines.insert(7, KERNEL_ENGINE_TC.into());
    }
    assert_eq!(get(&handler, "/readyz").code(), 200);
    {
        let mut st = pm.state.lock();
        st.plans.enabled_egress_nats.remove(&7);
        st.plans
            .egress_nat_plans
            .insert(7, RuleDataplanePlan { effective_engine: RULE_ENGINE_FALLBACK.into(), fallback_reason: "disabled".into(), ..Default::default() });
        st.kernel.kernel_egress_nats.remove(&7);
        st.kernel.kernel_egress_nat_engines.remove(&7);
    }
    assert_eq!(get(&handler, "/readyz").code(), 200);
}

// TestBuildAPIHandlerReadyzStaysReadyWhileReconcileSettles.
#[test]
fn build_api_handler_readyz_stays_ready_while_reconcile_settles() {
    let db = open_test_db();
    let pm = Arc::new(ProcessManager::bare());
    pm.set_ready(true);
    let first = pm.begin_dataplane_reconcile();
    pm.mark_dataplane_reconcile_prepared(first);
    pm.begin_dataplane_reconcile();
    let handler = build_api_handler(cfg("test-token"), Some(db.db.clone()), Some(pm));
    let rec = get(&handler, "/readyz");
    assert_eq!(rec.code(), 200);
    let body = json_body(&rec);
    assert_eq!(field(&body, "ready"), &GoValue::Bool(true));
    assert_eq!(field(&body, "status"), &GoValue::String("ready".into()));
    assert_eq!(field(field(&body, "dataplane"), "status"), &GoValue::String("pending".into()));
    assert_eq!(field(field(&body, "dataplane"), "pending_generations"), &GoValue::Float(1.0));
}

// TestAPIListenAddrUsesNormalizedBind.
#[test]
fn api_listen_addr_uses_normalized_bind() {
    let cfg = Config { web_bind: " [::1] ".into(), web_port: 9090, ..Default::default() };
    assert_eq!(api_listen_addr(Some(&cfg)), "[::1]:9090");
    assert_eq!(api_listen_addr(None), "127.0.0.1:8080");
}

// TestBuildAPIHandlerCanDisableStaticWebUIOnly.
#[test]
fn build_api_handler_can_disable_static_web_ui_only() {
    let db = open_test_db();
    let cfg = Arc::new(Config {
        web_bind: "127.0.0.1".into(),
        web_port: 8080,
        web_token: "test-token".into(),
        web_ui_enabled_setting: Some(Box::new(false)),
        ..Default::default()
    });
    let handler = build_api_handler(cfg, Some(db.db.clone()), Some(Arc::new(ProcessManager::bare())));
    assert_eq!(get(&handler, "/").code(), 404);
    let mut req = Request::new("GET", "/api/tags", Vec::new());
    req.header.set("Authorization", "Bearer test-token");
    let rec = serve(&handler, req);
    assert_eq!(rec.code(), 200);
    assert_eq!(rec.body_string(), "[]\n");
}

// TestStartAPIReportsBindFailure.
#[test]
fn start_api_reports_bind_failure() {
    // startAPI keeps its state (session key, certificate) in its base
    // directory (Go's test chdirs to a temporary one).
    let dir = TempDir::new();
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
    let _enter = rt.enter();
    let db = open_test_db();
    let ln = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = ln.local_addr().unwrap().port() as i64;
    let cfg = Arc::new(Config { web_bind: "127.0.0.1".into(), web_port: port, web_token: "test-token".into(), ..Default::default() });
    let host = ApiHost { base_dir: dir.0.to_string_lossy().into_owned(), config_path: "config.json".into(), ..Default::default() };
    match start_api(cfg, Some(db.db.clone()), Some(Arc::new(ProcessManager::bare())), host) {
        Ok(server) => {
            server.close();
            panic!("startAPI() error = nil, want bind failure for port {port}");
        }
        Err(err) => assert!(format!("{err:#}").starts_with(&format!("listen tcp 127.0.0.1:{port}: bind: ")), "{err:#}"),
    }
}

#[test]
fn route_table_auth_and_method_order() {
    let db = open_test_db();
    let cfg = Arc::new(Config { web_token: "tok".into(), plugin_admin_token: "admin-tok".into(), ..Default::default() });
    let handler = build_api_handler(Arc::clone(&cfg), Some(db.db.clone()), Some(Arc::new(ProcessManager::bare())));
    let call = |method: &str, path: &str, headers: &[(&str, &str)]| {
        let mut r = Request::new(method, path, Vec::new());
        r.remote_addr = "127.0.0.1:1".into();
        for (k, v) in headers {
            r.header.set(k, v);
        }
        serve(&handler, r)
    };
    let bearer = ("Authorization", "Bearer tok");
    // Unauthenticated: 401 before the method check; unknown /api paths 404.
    assert_eq!(call("DELETE", "/api/workers", &[]).code(), 401);
    assert_eq!(call("GET", "/api/nope", &[]).code(), 404);
    assert_eq!(call("GET", "/api/rules/", &[]).body_string(), "404 page not found\n");
    // Authenticated method checks of the route table.
    let rec = call("DELETE", "/api/workers", &[bearer]);
    assert_eq!((rec.code(), rec.body_string().as_str()), (405, "method not allowed\n"));
    assert_eq!(rec.result_header().get("Content-Type"), "text/plain; charset=utf-8");
    assert_eq!(rec.result_header().get("Cache-Control"), "no-store");
    assert_eq!(call("PATCH", "/api/rules", &[bearer]).code(), 405);
    // The handler answers once the chain let the request through.
    let rec = call("GET", "/api/rules", &[bearer]);
    assert_eq!((rec.code(), rec.body_string().as_str()), (200, "[]
"));
    assert_eq!(rec.result_header().get("Content-Type"), "application/json");
    // Plugin admin before the method; the install gate before both.
    let rec = call("POST", "/api/plugin-packages/stage", &[bearer]);
    assert_eq!(rec.code(), 403, "{}", rec.body_string());
    assert_eq!(rec.body_string(), "{\"error\":\"remote plugin installation is disabled; configure plugins_remote_install_enabled locally and restart Veer\"}\n");
    // GET under /api/plugin-packages/ stays readable: the admin check answers.
    let rec = call("GET", "/api/plugin-packages/stage", &[bearer]);
    assert_eq!(rec.body_string(), "{\"error\":\"plugin administrator authorization is required\"}\n");
    let rec = call("POST", "/api/plugin-event-dead-letters/retry", &[bearer]);
    assert_eq!(rec.body_string(), "{\"error\":\"plugin administrator authorization is required\"}\n");
    // With the admin token the handler's own method check answers.
    let rec = call("GET", "/api/plugin-event-dead-letters/retry", &[bearer, ("X-Veer-Plugin-Admin", "admin-tok")]);
    assert_eq!((rec.code(), rec.body_string().as_str()), (405, "method not allowed
"));
    let rec = call("GET", "/api/plugin-admin/status", &[bearer, ("X-Veer-Plugin-Admin", "admin-tok")]);
    assert_eq!(rec.body_string(), "{\"authorized\":true,\"configured\":true,\"exec_enabled\":true,\"remote_install_enabled\":false}\n");
    // /api/plugins/ subtree: auth without the JSON preset headers.
    let rec = call("GET", "/api/plugins/x/assets/a.js", &[]);
    assert_eq!((rec.code(), rec.result_header().get("Cache-Control")), (401, "no-store"));
    let rec = call("GET", "/api/plugins/x/assets/a.js", &[bearer]);
    assert_eq!((rec.code(), rec.body_string().as_str()), (404, "404 page not found
"), "an unknown plugin's asset");
    assert_eq!(rec.result_header().get("Cache-Control"), "");
    let no_admin = build_api_handler(Arc::new(Config { web_token: "tok".into(), ..Default::default() }), Some(db.db.clone()), None);
    let mut r = Request::new("POST", "/api/plugin-event-dead-letters/discard", Vec::new());
    r.header.set("Authorization", "Bearer tok");
    let rec = serve(&no_admin, r);
    assert_eq!(rec.body_string(), "{\"error\":\"plugin administration API is disabled; configure plugin_admin_token\"}\n");
}

// A config that keeps only the SHA-256 of its tokens authorizes the same
// requests; the stored hashes are not tokens.
#[test]
fn hashed_tokens_authorize_api_and_plugin_admin_requests() {
    use crate::management_token::management_token_sha256_hex;
    let db = open_test_db();
    let cfg = Arc::new(Config {
        web_token_sha256: management_token_sha256_hex("tok"),
        plugin_admin_token_sha256: management_token_sha256_hex("admin-tok"),
        ..Default::default()
    });
    let handler = build_api_handler(Arc::clone(&cfg), Some(db.db.clone()), Some(Arc::new(ProcessManager::bare())));
    let call = |path: &str, headers: &[(&str, &str)]| {
        let mut r = Request::new("GET", path, Vec::new());
        r.remote_addr = "127.0.0.1:1".into();
        for (k, v) in headers {
            r.header.set(k, v);
        }
        serve(&handler, r)
    };
    assert_eq!(call("/api/rules", &[("Authorization", "Bearer tok")]).code(), 200);
    assert_eq!(call("/api/rules", &[("Authorization", &format!("Bearer {}", cfg.web_token_sha256))]).code(), 401);
    assert_eq!(call("/api/rules", &[]).code(), 401);
    let rec = call("/api/plugin-admin/status", &[("Authorization", "Bearer tok"), ("X-Veer-Plugin-Admin", "admin-tok")]);
    assert_eq!(rec.body_string(), "{\"authorized\":true,\"configured\":true,\"exec_enabled\":true,\"remote_install_enabled\":false}
");
    let hash = cfg.plugin_admin_token_sha256.clone();
    let rec = call("/api/plugin-admin/status", &[("Authorization", "Bearer tok"), ("X-Veer-Plugin-Admin", &hash)]);
    assert_eq!(rec.body_string(), "{\"authorized\":false,\"configured\":true,\"exec_enabled\":true,\"remote_install_enabled\":false}
");
}

#[test]
fn a_build_without_a_plugin_host_refuses_installs() {
    let cfg = cfg("test-token");
    let mut mux = ServeMux::new();
    register_no_plugin_host_routes(&mut mux, &cfg);
    let handler: BoxHandler = Arc::new(move |w: &mut ResponseWriter, r: &mut Request| mux.serve_http(w, r));
    let call = |path: &str| {
        let mut req = Request::new("GET", path, Vec::new());
        req.header.set("Authorization", "Bearer test-token");
        serve(&handler, req)
    };
    let rec = call("/api/plugin-packages/history?plugin_id=x");
    assert_eq!((rec.code(), rec.body_string().as_str()), (200, "[]\n"));
    for path in ["/api/plugin-packages/stage", "/api/plugin-repositories/plan", "/api/plugin-trust", "/api/plugins/reload"] {
        let rec = call(path);
        assert_eq!(rec.code(), 501, "{path}");
        assert!(rec.body_string().contains("no plugin host"), "{path}");
    }
    assert_eq!(serve(&handler, Request::new("GET", "/api/plugin-trust", Vec::new())).code(), 401);
}

#[cfg(not(feature = "webui"))]
#[test]
fn a_build_without_the_panel_serves_no_page() {
    let db = open_test_db();
    let handler = build_api_handler(cfg("test-token"), Some(db.db.clone()), None);
    assert!(WEB_FILES.is_empty());
    assert_eq!(get(&handler, "/").code(), 404);
    assert_eq!(get(&handler, "/healthz").code(), 200);
}

#[cfg(feature = "webui")]
#[test]
fn embedded_web_ui_is_served_like_go() {
    let db = open_test_db();
    let handler = build_api_handler(cfg("test-token"), Some(db.db.clone()), None);
    let rec = get(&handler, "/");
    assert_eq!(rec.code(), 200);
    let h = rec.result_header();
    assert_eq!(h.get("Content-Type"), "text/html; charset=utf-8");
    assert_eq!(h.get("Cache-Control"), "no-store, no-cache, must-revalidate");
    assert_eq!((h.get("Pragma"), h.get("Expires")), ("no-cache", "0"));
    assert_eq!(rec.body(), web_fs().get("index.html").unwrap());
    assert!(!h.has("Last-Modified") && !h.has("Etag"));
    let rec = get(&handler, "/js/core.js");
    assert_eq!(rec.result_header().get("Content-Type"), "text/javascript; charset=utf-8");
    let rec = get(&handler, "/js");
    assert_eq!((rec.code(), rec.result_header().get("Location")), (301, "js/"));
    let rec = get(&handler, "/js/");
    assert!(rec.body_string().starts_with("<!doctype html>\n<meta name=\"viewport\" content=\"width=device-width\">\n<pre>\n<a href=\"auth.js\">auth.js</a>\n"));
    let rec = get(&handler, "/missing.css");
    assert_eq!((rec.code(), rec.result_header().get("Cache-Control")), (404, ""), "serveError drops Cache-Control");
    assert_eq!(rec.result_header().get("Pragma"), "no-cache");
    assert_eq!(get(&handler, "/api/").code(), 404);
    assert!(WEB_FILES.iter().all(|file| !file.name.split('/').any(|p| p.starts_with('.') || p.starts_with('_'))));
    assert!(WEB_FILES.iter().any(|file| file.name == "fonts/LICENSE.txt"));
}

// The files are embedded compressed: a browser gets those bytes, everyone
// else the text, and a range is always of the text.
#[cfg(feature = "webui")]
#[test]
fn the_panel_is_sent_compressed_to_a_browser() {
    use std::io::Read as _;
    let db = open_test_db();
    let handler = build_api_handler(cfg("test-token"), Some(db.db.clone()), None);
    let ask = |method: &str, target: &str, headers: &[(&str, &str)]| {
        let mut r = Request::new(method, target, Vec::new());
        for (name, value) in headers {
            r.header.set(name, value);
        }
        serve(&handler, r)
    };
    let browser = ("Accept-Encoding", "gzip, deflate, br, zstd");
    for (target, name, ctype) in [("/", "index.html", "text/html; charset=utf-8"), ("/js/core.js", "js/core.js", "text/javascript; charset=utf-8"), ("/css/tables.css", "css/tables.css", "text/css; charset=utf-8")] {
        let text = web_fs().get(name).unwrap();
        let rec = ask("GET", target, &[browser]);
        let h = rec.result_header();
        assert_eq!((rec.code(), h.get("Content-Type"), h.get("Content-Encoding"), h.get("Vary")), (200, ctype, "gzip", "Accept-Encoding"), "{target}");
        assert_eq!((h.get("Cache-Control"), h.get("Content-Length")), ("no-store, no-cache, must-revalidate", rec.body().len().to_string().as_str()));
        assert!(rec.body().len() * 2 < text.len(), "{target}: {} of {}", rec.body().len(), text.len());
        let mut got = Vec::new();
        flate2::read::GzDecoder::new(rec.body()).read_to_end(&mut got).unwrap();
        assert!(got == text, "{target}");
        let rec = ask("GET", target, &[]);
        assert!(rec.body() == text && !rec.result_header().has("Content-Encoding"), "{target}");
        let rec = ask("GET", target, &[browser, ("Range", "bytes=0-99")]);
        assert_eq!((rec.code(), rec.body(), rec.result_header().get("Content-Encoding")), (206, &text[..100], ""), "{target}");
    }
    let font = WEB_FILES.iter().find(|file| file.name.ends_with(".woff2")).expect("a font");
    let rec = ask("GET", &format!("/{}", font.name), &[browser]);
    assert!(font.gzip_of.is_none() && rec.body() == font.data && !rec.result_header().has("Content-Encoding"));
}
