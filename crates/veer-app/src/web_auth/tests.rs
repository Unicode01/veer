//! Port of web_auth_test.go.
//!
//! Go mutates `f.cfg` under a live handler in two tests (token rotation,
//! realm removal); the handler here holds an `Arc<Config>`, so those
//! tests rebuild it from the same key and database, which is what a
//! restart does and what the checks look at.

use std::sync::Arc;

use veer_gocompat::json;
use veer_gocompat::time::GoTime;

use super::*;
use crate::api::{build_api_handler_with_auth, API_AUTH_FAILURE_LIMIT, API_AUTH_FAILURE_MAX_CLIENTS, API_AUTH_FAILURE_WINDOW};
use crate::db::test_support::{open_test_db, TempDir, TestDb};
use crate::gohttp::cookie::{read_set_cookies, Cookie, SameSite};
use crate::gohttp::TlsState;
use crate::model::{WebLoginRequest, WebSessionView};
use crate::system_accounts::tests::{standard_test_accounts, test_accounts_now, TEST_HASH_MD5, TEST_HASH_SHA512, TEST_HASH_YES, TEST_PASSWORD};
use crate::system_accounts::SYSTEM_ACCOUNT_FILE_RELOAD_GAP;
use crate::web_auth_api::{WEB_AUTH_LOGIN_PATH, WEB_AUTH_LOGOUT_PATH, WEB_AUTH_SESSION_PATH, WEB_SYSTEM_REALM_DISABLED, WEB_SYSTEM_REALM_INSECURE};

pub(crate) type Opt = Box<dyn Fn(&mut Request)>;

pub(crate) fn from_addr(addr: &str) -> Opt {
    let addr = addr.to_string();
    Box::new(move |r| r.remote_addr = addr.clone())
}

pub(crate) fn over_tls() -> Opt {
    Box::new(|r| r.tls = Some(TlsState::default()))
}

pub(crate) fn with_header(name: &str, value: &str) -> Opt {
    let (name, value) = (name.to_string(), value.to_string());
    Box::new(move |r| r.header.add(&name, &value))
}

pub(crate) fn with_cookie(value: &str) -> Opt {
    let value = value.to_string();
    Box::new(move |r| r.add_cookie(WEB_SESSION_COOKIE_NAME, &value))
}

pub(crate) fn with_host(host: &str) -> Opt {
    let host = host.to_string();
    Box::new(move |r| r.host = host.clone())
}

pub(crate) struct WebAuthFixture {
    pub cfg: Config,
    pub db: TestDb,
    pub key: Vec<u8>,
    pub files: SystemAccountFiles,
    pub now: Arc<Mutex<GoTime>>,
    pub logs: Arc<Mutex<Vec<String>>>,
    pub auth: Arc<WebAuth>,
    pub handler: BoxHandler,
    _dir: TempDir,
}

impl WebAuthFixture {
    pub fn new(configure: impl FnOnce(&mut Config)) -> WebAuthFixture {
        let mut cfg = Config {
            api_key: "fixture-web-token-0123456789".into(),
            web_auth_realms_setting: vec![WEB_AUTH_REALM_SYSTEM.to_string(), WEB_AUTH_REALM_TOKEN.to_string()].into_iter().collect(),
            ..Default::default()
        };
        configure(&mut cfg);
        let dir = TempDir::new();
        let files = standard_test_accounts(&dir);
        let db = open_test_db();
        let now = Arc::new(Mutex::new(test_accounts_now()));
        let logs = Arc::new(Mutex::new(Vec::new()));
        let (auth, handler) = Self::make(&cfg, &db, &[7u8; WEB_SESSION_KEY_BYTES], &files, &now, &logs);
        WebAuthFixture { cfg, db, key: vec![7u8; WEB_SESSION_KEY_BYTES], files, now, logs, auth, handler, _dir: dir }
    }

    fn make(
        cfg: &Config,
        db: &TestDb,
        key: &[u8],
        files: &SystemAccountFiles,
        now: &Arc<Mutex<GoTime>>,
        logs: &Arc<Mutex<Vec<String>>>,
    ) -> (Arc<WebAuth>, BoxHandler) {
        let clock = Arc::clone(now);
        let sink = Arc::clone(logs);
        let cfg = Arc::new(cfg.clone());
        let auth = Arc::new(new_web_auth(
            Arc::clone(&cfg),
            Some(db.db.clone()),
            None,
            WebAuthOptions {
                key: key.to_vec(),
                accounts: files.clone(),
                now: Some(Arc::new(move || clock.lock().clone())),
                logf: Some(Arc::new(move |line: &str| sink.lock().push(line.to_string()))),
                read_only_keys: None,
            },
        ));
        let handler = build_api_handler_with_auth(cfg, Some(db.db.clone()), Some(Arc::new(crate::procmgr::ProcessManager::bare())), Arc::clone(&auth));
        (auth, handler)
    }

    /// Go `build`: a new handler from the same key and database (a
    /// restart or hot restart).
    pub fn build(&mut self) {
        let (auth, handler) = Self::make(&self.cfg, &self.db, &self.key, &self.files, &self.now, &self.logs);
        self.auth = auth;
        self.handler = handler;
    }

    pub fn advance(&self, d: GoDuration) {
        let next = self.now.lock().add(d);
        *self.now.lock() = next;
    }

    pub fn now(&self) -> GoTime {
        self.now.lock().clone()
    }

    pub fn log_text(&self) -> String {
        self.logs.lock().join("\n")
    }

    pub fn do_req(&self, method: &str, path: &str, body: Option<Vec<u8>>, opts: &[Opt]) -> ResponseWriter {
        let has_body = body.is_some();
        let mut req = Request::new(method, path, body.unwrap_or_default());
        req.remote_addr = "127.0.0.1:40000".into();
        if has_body {
            req.header.set("Content-Type", "application/json");
        }
        for opt in opts {
            opt(&mut req);
        }
        let mut rec = ResponseWriter::for_request(&req);
        self.handler.serve_http(&mut rec, &mut req);
        rec
    }

    pub fn login(&self, body: &WebLoginRequest, opts: &[Opt]) -> WebLogin {
        let rec = self.do_req("POST", WEB_AUTH_LOGIN_PATH, Some(json::marshal(body).unwrap()), opts);
        assert_eq!(rec.code(), 200, "login {body:?}: {}", rec.body_string());
        let cookie = session_cookie(&rec).expect("login set no session cookie");
        let view = decode_session_view(&rec);
        WebLogin { cookie: cookie.value, csrf: view.csrf_token.clone(), view }
    }
}

pub(crate) struct WebLogin {
    pub cookie: String,
    pub csrf: String,
    pub view: WebSessionView,
}

pub(crate) fn session_cookie(rec: &ResponseWriter) -> Option<Cookie> {
    read_set_cookies(rec.result_header()).into_iter().find(|c| c.name == WEB_SESSION_COOKIE_NAME)
}

pub(crate) fn decode_session_view(rec: &ResponseWriter) -> WebSessionView {
    let mut view = WebSessionView::default();
    json::unmarshal(rec.body(), &mut view).unwrap_or_else(|e| panic!("decode session view {:?}: {e}", rec.body_string()));
    view
}

fn decode_auth_error(rec: &ResponseWriter) -> String {
    let mut payload: std::collections::BTreeMap<String, String> = Default::default();
    let _ = json::unmarshal(rec.body(), &mut payload);
    payload.get("code").cloned().unwrap_or_default()
}

pub(crate) fn login_body(realm: &str, username: &str, password: &str, token: &str) -> WebLoginRequest {
    WebLoginRequest { realm: realm.into(), username: username.into(), password: password.into(), token: token.into() }
}

pub(crate) fn root_login() -> WebLoginRequest {
    login_body(WEB_AUTH_REALM_SYSTEM, "root", TEST_PASSWORD, "")
}

fn body(v: &WebLoginRequest) -> Option<Vec<u8>> {
    Some(json::marshal(v).unwrap())
}

fn reason(rec: &ResponseWriter) -> String {
    rec.result_header().get(WEB_AUTH_REASON_HEADER).to_string()
}

// TestWebLoginSystemAccountIssuesSession.
#[test]
fn web_login_system_account_issues_session() {
    let f = WebAuthFixture::new(|_| {});
    let rec = f.do_req("POST", WEB_AUTH_LOGIN_PATH, body(&root_login()), &[]);
    assert_eq!(rec.code(), 200, "{}", rec.body_string());
    let cookie = session_cookie(&rec).expect("cookie");
    assert!(cookie.http_only && cookie.same_site == SameSite::Strict && cookie.path == "/", "{cookie:?}");
    assert!(!cookie.secure, "cookie over loopback plain HTTP is Secure");
    assert!(cookie.max_age == 0 && cookie.raw_expires.is_empty(), "cookie persists: {cookie:?}");
    let view = decode_session_view(&rec);
    assert!(view.authenticated && view.identity.as_ref().map(|i| i.name.as_str()) == Some("root@system") && !view.csrf_token.is_empty());
    let session = view.session.as_ref().expect("session");
    assert_eq!(session.idle_timeout_seconds, 1800);
    assert!(session.expires_at.equal(&test_accounts_now().add(GoDuration::HOUR * 12)));
    assert!(!rec.body_string().contains(TEST_PASSWORD));

    assert_eq!(f.do_req("GET", "/api/tags", None, &[with_cookie(&cookie.value)]).code(), 200);
    let session = decode_session_view(&f.do_req("GET", WEB_AUTH_SESSION_PATH, None, &[with_cookie(&cookie.value)]));
    assert!(session.authenticated && session.identity.unwrap().name == "root@system");

    let alice = f.login(&login_body(WEB_AUTH_REALM_SYSTEM, "alice", TEST_PASSWORD, ""), &[]);
    assert_eq!(alice.view.identity.unwrap().name, "alice@system");
    let logs = f.log_text();
    assert!(logs.contains("auth: login accepted client=127.0.0.1 realm=system user=root session="), "{logs}");
    assert!(!logs.contains(TEST_PASSWORD));
}

// TestWebLoginSystemAccountRefusalsLookAlike.
#[test]
fn web_login_system_account_refusals_look_alike() {
    let f = WebAuthFixture::new(|_| {});
    for (user, password, why) in [
        ("root", "wrong", "bad_password"),
        ("carol", TEST_PASSWORD, "not_admin"),
        ("nobody", TEST_PASSWORD, "unknown_user"),
        ("locked", TEST_PASSWORD, "locked"),
        ("expired", TEST_PASSWORD, "account_expired"),
        ("root", "", "empty_password"),
    ] {
        let rec = f.do_req("POST", WEB_AUTH_LOGIN_PATH, body(&login_body(WEB_AUTH_REALM_SYSTEM, user, password, "")), &[]);
        assert!(rec.code() == 401 && decode_auth_error(&rec) == "invalid_credentials" && session_cookie(&rec).is_none(), "{user}/{why}: {}", rec.body_string());
        let want = format!("auth: login failed client=127.0.0.1 realm=system user={user} reason={why}");
        assert!(f.log_text().contains(&want), "missing {want}: {}", f.log_text());
    }
}

// TestWebLoginRootSwitchAndAdminGroups.
#[test]
fn web_login_root_switch_and_admin_groups() {
    let f = WebAuthFixture::new(|cfg| {
        cfg.web_root_login_setting = Some(Box::new(false));
        cfg.web_admin_groups_setting = Some(Box::new(vec!["admins".to_string()].into_iter().collect()));
    });
    assert_eq!(f.do_req("POST", WEB_AUTH_LOGIN_PATH, body(&root_login()), &[]).code(), 401);
    assert!(f.log_text().contains("reason=root_disabled"), "{}", f.log_text());
    assert_eq!(f.do_req("POST", WEB_AUTH_LOGIN_PATH, body(&login_body(WEB_AUTH_REALM_SYSTEM, "alice", TEST_PASSWORD, "")), &[]).code(), 401);
    f.login(&login_body(WEB_AUTH_REALM_SYSTEM, "dave", TEST_PASSWORD, ""), &[]);
    let view = decode_session_view(&f.do_req("GET", WEB_AUTH_SESSION_PATH, None, &[]));
    assert_eq!(view.methods.system.default_user, "");
}

// TestWebLoginSystemAccountNeedsSecureTransport.
#[test]
fn web_login_system_account_needs_secure_transport() {
    let f = WebAuthFixture::new(|cfg| cfg.web_trusted_proxies = vec!["10.0.0.5".to_string(), "fd00::/64".to_string()].into_iter().collect());
    let refused: Vec<(&str, Vec<Opt>)> = vec![
        ("remote plain HTTP", vec![from_addr("198.51.100.7:5000")]),
        ("loopback relayed by an untrusted local proxy", vec![with_header("X-Forwarded-For", "198.51.100.7")]),
        ("loopback relayed with X-Real-IP", vec![with_header("X-Real-IP", "198.51.100.7")]),
        ("untrusted remote proxy claiming HTTPS", vec![from_addr("10.0.0.6:5000"), with_header("X-Forwarded-Proto", "https")]),
        (
            "trusted proxy for a plain HTTP client",
            vec![from_addr("10.0.0.5:5000"), with_header("X-Forwarded-For", "203.0.113.9"), with_header("X-Forwarded-Proto", "http")],
        ),
        ("trusted proxy without a protocol", vec![from_addr("10.0.0.5:5000"), with_header("X-Forwarded-For", "203.0.113.9")]),
        ("same host address, not loopback", vec![from_addr("192.0.2.1:5000")]),
    ];
    for (name, opts) in &refused {
        let rec = f.do_req("POST", WEB_AUTH_LOGIN_PATH, body(&root_login()), opts);
        assert!(rec.code() == 403 && decode_auth_error(&rec) == WEB_SYSTEM_REALM_INSECURE, "{name}: {} {}", rec.code(), rec.body_string());
        let view = decode_session_view(&f.do_req("GET", WEB_AUTH_SESSION_PATH, None, opts));
        assert!(!view.methods.system.available && view.methods.system.reason == WEB_SYSTEM_REALM_INSECURE, "{name}: {:?}", view.methods.system);
    }
    let accepted: Vec<(&str, Vec<Opt>, bool, &str)> = vec![
        ("loopback plain HTTP", vec![], false, "127.0.0.1"),
        ("IPv6 loopback", vec![from_addr("[::1]:5000")], false, "::1"),
        ("remote TLS", vec![from_addr("198.51.100.7:5000"), over_tls()], true, "198.51.100.7"),
        (
            "remote TLS ignores untrusted forwarding headers",
            vec![from_addr("198.51.100.8:5000"), over_tls(), with_header("X-Forwarded-For", "1.2.3.4")],
            true,
            "198.51.100.8",
        ),
        (
            "trusted proxy for an HTTPS client",
            vec![from_addr("10.0.0.5:5000"), with_header("X-Forwarded-For", "198.51.100.9, 10.0.0.5"), with_header("X-Forwarded-Proto", "https")],
            true,
            "198.51.100.9",
        ),
        (
            "trusted IPv6 proxy",
            vec![from_addr("[fd00::2]:5000"), with_header("X-Forwarded-For", "2001:db8::9"), with_header("X-Forwarded-Proto", "https")],
            true,
            "2001:db8::9",
        ),
    ];
    for (name, opts, secure, client) in &accepted {
        let rec = f.do_req("POST", WEB_AUTH_LOGIN_PATH, body(&root_login()), opts);
        assert_eq!(rec.code(), 200, "{name}: {}", rec.body_string());
        assert_eq!(session_cookie(&rec).unwrap().secure, *secure, "{name}: cookie Secure");
        assert!(f.log_text().contains(&format!("login accepted client={client} ")), "{name}: {}", f.log_text());
    }
}

// TestWebLoginTokenRealm.
#[test]
fn web_login_token_realm() {
    let mut f = WebAuthFixture::new(|cfg| cfg.web_auth_realms_setting = Default::default());
    let view = decode_session_view(&f.do_req("GET", WEB_AUTH_SESSION_PATH, None, &[from_addr("198.51.100.7:5000")]));
    assert!(!view.methods.system.enabled && view.methods.system.reason == WEB_SYSTEM_REALM_DISABLED && view.methods.token.available);
    let rec = f.do_req("POST", WEB_AUTH_LOGIN_PATH, body(&root_login()), &[]);
    assert!(rec.code() == 403 && decode_auth_error(&rec) == "realm_disabled", "{}", rec.body_string());
    assert_eq!(
        f.do_req("POST", WEB_AUTH_LOGIN_PATH, body(&login_body(WEB_AUTH_REALM_TOKEN, "", "", "wrong")), &[from_addr("198.51.100.7:5000")]).code(),
        401
    );
    let token = f.cfg.api_key.clone();
    let login = f.login(&login_body(WEB_AUTH_REALM_TOKEN, "", "", &token), &[from_addr("198.51.100.7:5000")]);
    let identity = login.view.identity.clone().unwrap();
    assert!(identity.name == "token" && identity.via == "session");
    assert!(f.log_text().contains("token login over plain HTTP client=198.51.100.7"), "{}", f.log_text());
    assert_eq!(f.do_req("GET", "/api/tags", None, &[from_addr("198.51.100.7:5000"), with_cookie(&login.cookie)]).code(), 200);
    let bearer = decode_session_view(&f.do_req("GET", WEB_AUTH_SESSION_PATH, None, &[with_header("Authorization", &format!("Bearer {token}"))]));
    assert!(bearer.authenticated && bearer.identity.unwrap().via == "bearer" && bearer.csrf_token.is_empty());
    // Rotating the API key ends the sessions signed in with it.
    f.cfg.api_key = "rotated-web-token-0123456789".into();
    f.build();
    let rec = f.do_req("GET", "/api/tags", None, &[from_addr("198.51.100.7:5000"), with_cookie(&login.cookie)]);
    assert!(rec.code() == 401 && reason(&rec) == WEB_SESSION_CREDENTIALS_CHANGED, "{} {:?}", rec.code(), reason(&rec));
}

// A config that keeps only api_key_sha256: the token still signs in,
// works as Bearer, and the hash itself is no token. Moving the same token
// from plaintext to the hash (`veer token hash`) ends token sessions once.
#[test]
fn web_login_token_realm_with_hashed_token() {
    let token = "hashed-web-token-0123456789abcd".to_string();
    let mut f = WebAuthFixture::new(|cfg| cfg.api_key = token.clone());
    let plain = f.login(&login_body(WEB_AUTH_REALM_TOKEN, "", "", &token), &[from_addr("198.51.100.7:5000")]);
    let plain_fingerprint = f.auth.token_fingerprint();
    f.cfg.api_key = String::new();
    f.cfg.api_key_sha256 = crate::management_token::management_token_sha256_hex(&token);
    f.build();
    assert_ne!(f.auth.token_fingerprint(), plain_fingerprint);
    let rec = f.do_req("GET", "/api/tags", None, &[from_addr("198.51.100.7:5000"), with_cookie(&plain.cookie)]);
    assert!(rec.code() == 401 && reason(&rec) == WEB_SESSION_CREDENTIALS_CHANGED, "{} {:?}", rec.code(), reason(&rec));

    let hash = f.cfg.api_key_sha256.clone();
    assert_eq!(
        f.do_req("POST", WEB_AUTH_LOGIN_PATH, body(&login_body(WEB_AUTH_REALM_TOKEN, "", "", &hash)), &[from_addr("198.51.100.7:5000")]).code(),
        401,
        "the stored hash is not a token"
    );
    let login = f.login(&login_body(WEB_AUTH_REALM_TOKEN, "", "", &token), &[from_addr("198.51.100.7:5000")]);
    assert_eq!(login.view.identity.clone().unwrap().name, "token");
    assert_eq!(f.do_req("GET", "/api/tags", None, &[from_addr("198.51.100.7:5000"), with_cookie(&login.cookie)]).code(), 200);
    let bearer = decode_session_view(&f.do_req("GET", WEB_AUTH_SESSION_PATH, None, &[with_header("Authorization", &format!("Bearer {token}"))]));
    assert!(bearer.authenticated && bearer.identity.unwrap().via == "bearer");
    let rejected = decode_session_view(&f.do_req("GET", WEB_AUTH_SESSION_PATH, None, &[with_header("Authorization", &format!("Bearer {hash}"))]));
    assert!(!rejected.authenticated);
    // A new token (`veer token reset`) ends the sessions of the old one.
    f.cfg.api_key_sha256 = crate::management_token::management_token_sha256_hex("another-web-token-0123456789ab");
    f.build();
    let rec = f.do_req("GET", "/api/tags", None, &[from_addr("198.51.100.7:5000"), with_cookie(&login.cookie)]);
    assert!(rec.code() == 401 && reason(&rec) == WEB_SESSION_CREDENTIALS_CHANGED, "{} {:?}", rec.code(), reason(&rec));
}

// TestWebSessionIdleAndAbsoluteExpiry.
#[test]
fn web_session_idle_and_absolute_expiry() {
    let f = WebAuthFixture::new(|_| {});
    let mut cookie = f.login(&root_login(), &[]).cookie;
    for i in 0..3 {
        f.advance(GoDuration::MINUTE * 20);
        let rec = f.do_req("GET", "/api/tags", None, &[with_cookie(&cookie)]);
        assert_eq!(rec.code(), 200, "step {i}");
        cookie = session_cookie(&rec).unwrap_or_else(|| panic!("step {i}: no refreshed cookie")).value;
    }
    for i in 0..2 {
        f.advance(GoDuration::MINUTE * 14);
        let rec = f.do_req("GET", "/api/tags", None, &[with_cookie(&cookie), with_header(WEB_BACKGROUND_HEADER, "1")]);
        assert!(rec.code() == 200 && session_cookie(&rec).is_none(), "background poll {i}");
    }
    f.advance(GoDuration::MINUTE * 2);
    let rec = f.do_req("GET", "/api/tags", None, &[with_cookie(&cookie)]);
    assert!(rec.code() == 401 && reason(&rec) == WEB_SESSION_IDLE, "after 30 idle minutes: {} {:?}", rec.code(), reason(&rec));
    let cleared = session_cookie(&rec).expect("refused cookie not cleared");
    assert!(cleared.max_age < 0);
    let view = decode_session_view(&f.do_req("GET", WEB_AUTH_SESSION_PATH, None, &[with_cookie(&cookie)]));
    assert!(!view.authenticated && view.refused == WEB_SESSION_IDLE);

    let mut cookie = f.login(&root_login(), &[]).cookie;
    let start = f.now();
    while f.now().sub(&start) < GoDuration::HOUR * 12 - GoDuration::MINUTE * 25 {
        f.advance(GoDuration::MINUTE * 25);
        let rec = f.do_req("GET", "/api/tags", None, &[with_cookie(&cookie)]);
        assert_eq!(rec.code(), 200, "active session refused after {:?}: {:?}", f.now().sub(&start), reason(&rec));
        if let Some(refreshed) = session_cookie(&rec) {
            cookie = refreshed.value;
        }
    }
    *f.now.lock() = start.add(GoDuration::HOUR * 12);
    let rec = f.do_req("GET", "/api/tags", None, &[with_cookie(&cookie)]);
    assert!(rec.code() == 401 && reason(&rec) == WEB_SESSION_EXPIRED, "after 12 hours: {} {:?}", rec.code(), reason(&rec));
}

// TestWebSessionTimeoutsFollowConfig.
#[test]
fn web_session_timeouts_follow_config() {
    let f = WebAuthFixture::new(|cfg| {
        cfg.web_session_idle_minutes = 5;
        cfg.web_session_max_hours = 1;
    });
    let login = f.login(&root_login(), &[]);
    let session = login.view.session.clone().unwrap();
    assert!(session.idle_timeout_seconds == 300 && session.expires_at.equal(&f.now().add(GoDuration::HOUR)), "{session:?}");
    f.advance(GoDuration::MINUTE * 5);
    assert_eq!(f.do_req("GET", "/api/tags", None, &[with_cookie(&login.cookie)]).code(), 401);
}

// TestWebSessionLogoutRevokesAcrossRestarts.
#[test]
fn web_session_logout_revokes_across_restarts() {
    let mut f = WebAuthFixture::new(|_| {});
    let kept = f.login(&root_login(), &[]);
    let ended = f.login(&login_body(WEB_AUTH_REALM_SYSTEM, "alice", TEST_PASSWORD, ""), &[]);
    assert_eq!(f.do_req("POST", WEB_AUTH_LOGOUT_PATH, None, &[with_cookie(&ended.cookie)]).code(), 403, "logout without CSRF");
    let rec = f.do_req("POST", WEB_AUTH_LOGOUT_PATH, None, &[with_cookie(&ended.cookie), with_header(WEB_CSRF_HEADER, &ended.csrf)]);
    assert_eq!(rec.code(), 200, "{}", rec.body_string());
    assert_eq!(rec.body_string(), "{\"ok\":true}\n");
    assert!(session_cookie(&rec).map(|c| c.max_age < 0).unwrap_or(false), "logout did not clear the cookie");
    assert!(f.log_text().contains("auth: logout client=127.0.0.1 realm=system user=alice session="), "{}", f.log_text());
    let rec = f.do_req("GET", "/api/tags", None, &[with_cookie(&ended.cookie)]);
    assert!(rec.code() == 401 && reason(&rec) == WEB_SESSION_REVOKED, "{} {:?}", rec.code(), reason(&rec));

    // A hot restart: a new process with the same key file and database.
    f.build();
    let rec = f.do_req("GET", "/api/tags", None, &[with_cookie(&kept.cookie)]);
    assert_eq!(rec.code(), 200, "session after restart: {:?}", reason(&rec));
    assert_eq!(f.do_req("GET", "/api/tags", None, &[with_cookie(&ended.cookie)]).code(), 401);
    let view = decode_session_view(&f.do_req("GET", WEB_AUTH_SESSION_PATH, None, &[with_cookie(&kept.cookie), with_header(WEB_CSRF_HEADER, &kept.csrf)]));
    assert_eq!(view.csrf_token, kept.csrf, "CSRF token changed across restart");

    // A new key (auth/session.key deleted) ends every session.
    f.key = vec![8u8; WEB_SESSION_KEY_BYTES];
    f.build();
    let rec = f.do_req("GET", "/api/tags", None, &[with_cookie(&kept.cookie)]);
    assert!(rec.code() == 401 && reason(&rec) == WEB_SESSION_INVALID, "{} {:?}", rec.code(), reason(&rec));
}

// A service on another port of the panel's host gets the cookie too.
#[test]
fn the_cookie_alone_does_not_yield_the_csrf_token() {
    let f = WebAuthFixture::new(|_| {});
    let login = f.login(&root_login(), &[]);
    let other = f.login(&login_body(WEB_AUTH_REALM_SYSTEM, "alice", TEST_PASSWORD, ""), &[]);
    let token = |opts: &[Opt]| {
        let view = decode_session_view(&f.do_req("GET", WEB_AUTH_SESSION_PATH, None, opts));
        assert!(view.authenticated && view.session.is_some());
        view.csrf_token
    };
    assert_eq!(token(&[with_cookie(&login.cookie)]), "");
    assert_eq!(token(&[with_cookie(&login.cookie), with_header(WEB_CSRF_HEADER, &other.csrf)]), "", "the token of another session");
    assert_eq!(token(&[with_cookie(&login.cookie), with_header(WEB_CSRF_HEADER, &login.csrf)]), login.csrf);
}

#[test]
fn a_page_of_another_site_cannot_sign_the_browser_out() {
    let f = WebAuthFixture::new(|_| {});
    // The cookie is SameSite=Strict, so such a request comes without it.
    for foreign in [with_header("Sec-Fetch-Site", "cross-site"), with_header("Origin", "https://evil.example")] {
        let rec = f.do_req("POST", WEB_AUTH_LOGOUT_PATH, None, &[foreign]);
        assert_eq!((rec.code(), decode_auth_error(&rec).as_str()), (403, "cross_origin"));
        assert!(session_cookie(&rec).is_none(), "the answer deletes the cookie");
    }
    let rec = f.do_req("POST", WEB_AUTH_LOGOUT_PATH, None, &[]);
    assert!(rec.code() == 200 && session_cookie(&rec).is_some_and(|cookie| cookie.max_age < 0), "{}", rec.code());
}

#[test]
fn a_session_that_was_signed_out_stays_out_when_sessions_get_longer() {
    let mut f = WebAuthFixture::new(|cfg| cfg.web_session_max_hours = 1);
    let login = f.login(&root_login(), &[]);
    let mut cookie = login.cookie.clone();
    for _ in 0..2 {
        f.advance(GoDuration::MINUTE * 25);
        cookie = session_cookie(&f.do_req("GET", "/api/tags", None, &[with_cookie(&cookie)])).expect("a refreshed cookie").value;
    }
    let rec = f.do_req("POST", WEB_AUTH_LOGOUT_PATH, None, &[with_cookie(&cookie), with_header(WEB_CSRF_HEADER, &login.csrf)]);
    assert_eq!(rec.code(), 200, "{}", rec.body_string());
    f.advance(GoDuration::MINUTE * 20);
    let refused = |f: &WebAuthFixture| reason(&f.do_req("GET", "/api/tags", None, &[with_cookie(&cookie)]));
    assert_eq!(refused(&f), WEB_SESSION_EXPIRED);
    f.cfg.web_session_max_hours = 24;
    f.build();
    assert_eq!(refused(&f), WEB_SESSION_REVOKED);
}

// TestWebSessionEndsWhenTheAccountChanges.
#[test]
fn web_session_ends_when_the_account_changes() {
    let f = WebAuthFixture::new(|_| {});
    let login = f.login(&root_login(), &[]);
    let alice = f.login(&login_body(WEB_AUTH_REALM_SYSTEM, "alice", TEST_PASSWORD, ""), &[]);
    let shadow = std::fs::read_to_string(&f.files.shadow).unwrap();
    let updated = shadow
        .replacen(&format!("root:{TEST_HASH_SHA512}"), &format!("root:{TEST_HASH_MD5}"), 1)
        .replacen(&format!("alice:{TEST_HASH_YES}"), &format!("alice:!{TEST_HASH_YES}"), 1);
    std::fs::write(&f.files.shadow, updated).unwrap();
    f.advance(SYSTEM_ACCOUNT_FILE_RELOAD_GAP);
    let rec = f.do_req("GET", "/api/tags", None, &[with_cookie(&login.cookie)]);
    assert!(rec.code() == 401 && reason(&rec) == WEB_SESSION_CREDENTIALS_CHANGED, "root: {} {:?}", rec.code(), reason(&rec));
    let rec = f.do_req("GET", "/api/tags", None, &[with_cookie(&alice.cookie)]);
    assert!(rec.code() == 401 && reason(&rec) == WEB_SESSION_ACCOUNT_REFUSED, "alice: {} {:?}", rec.code(), reason(&rec));
    f.login(&root_login(), &[]);
}

// TestWebSessionSystemRealmStaysOnSecureTransport.
#[test]
fn web_session_system_realm_stays_on_secure_transport() {
    let mut f = WebAuthFixture::new(|_| {});
    let login = f.login(&root_login(), &[]);
    let rec = f.do_req("GET", "/api/tags", None, &[with_cookie(&login.cookie), from_addr("198.51.100.7:5000")]);
    assert!(rec.code() == 401 && reason(&rec) == WEB_SESSION_INSECURE, "{} {:?}", rec.code(), reason(&rec));
    f.cfg.web_auth_realms_setting = vec![WEB_AUTH_REALM_TOKEN.to_string()].into_iter().collect();
    f.build();
    let token = f.cfg.api_key.clone();
    let login2 = f.login(&login_body(WEB_AUTH_REALM_TOKEN, "", "", &token), &[]);
    let rec = f.do_req("GET", "/api/tags", None, &[with_cookie(&login.cookie)]);
    assert!(rec.code() == 401 && reason(&rec) == WEB_SESSION_REALM_DISABLED, "{}", rec.code());
    assert_eq!(f.do_req("GET", "/api/tags", None, &[with_cookie(&login2.cookie)]).code(), 200);
}

// TestWebSessionRejectsForgedCookies.
#[test]
fn web_session_rejects_forged_cookies() {
    let f = WebAuthFixture::new(|_| {});
    let login = f.login(&root_login(), &[]);
    let (body_part, sig) = login.cookie.split_once('.').unwrap();
    let ticket = f.auth.decode_ticket(&login.cookie).unwrap();
    let mut forged = ticket.clone();
    forged.user = "alice".into();
    let other = new_web_auth(Arc::new(f.cfg.clone()), None, None, WebAuthOptions { key: vec![9u8; WEB_SESSION_KEY_BYTES], ..Default::default() });
    let forged_encoded = f.auth.encode_ticket(&forged);
    let edited = format!("{}.{sig}", forged_encoded.split('.').next().unwrap());
    for (name, value) in [
        ("garbage", "not-a-ticket".to_string()),
        ("swapped signature", format!("{body_part}.{}", "A".repeat(sig.len()))),
        ("edited payload", edited),
        ("other key", other.encode_ticket(&ticket)),
        ("oversized", "a".repeat(WEB_SESSION_COOKIE_MAX_BYTES + 1)),
    ] {
        let rec = f.do_req("GET", "/api/tags", None, &[with_cookie(&value)]);
        assert!(rec.code() == 401 && reason(&rec) == WEB_SESSION_INVALID, "{name}: {} {:?}", rec.code(), reason(&rec));
    }
}

// TestWebSessionCSRFProtection: posts to /api/rules/validate; the accepted
// requests reach its handler (an empty batch: 200 with the issue).
#[test]
fn web_session_csrf_protection() {
    let mut f = WebAuthFixture::new(|_| {});
    let login = f.login(&root_login(), &[with_header("Origin", "http://127.0.0.1:8889"), with_host("127.0.0.1:8889")]);
    let empty = || Some(b"{}".to_vec());
    let post = |f: &WebAuthFixture, mut opts: Vec<Opt>| {
        let mut all: Vec<Opt> = vec![with_cookie(&login.cookie), with_host("panel.example:8889")];
        all.append(&mut opts);
        f.do_req("POST", "/api/rules/validate", empty(), &all)
    };
    let cases: Vec<(&str, Vec<Opt>, &str)> = vec![
        ("no token", vec![], "csrf"),
        ("wrong token", vec![with_header(WEB_CSRF_HEADER, "AAAA")], "csrf"),
        ("other origin", vec![with_header(WEB_CSRF_HEADER, &login.csrf), with_header("Origin", "https://evil.example")], "cross_origin"),
        ("other port", vec![with_header(WEB_CSRF_HEADER, &login.csrf), with_header("Origin", "https://panel.example:8890")], "cross_origin"),
        ("cross-site fetch", vec![with_header(WEB_CSRF_HEADER, &login.csrf), with_header("Sec-Fetch-Site", "cross-site")], "cross_origin"),
        ("same-site subdomain", vec![with_header(WEB_CSRF_HEADER, &login.csrf), with_header("Sec-Fetch-Site", "same-site")], "cross_origin"),
    ];
    for (name, opts, code) in cases {
        let rec = post(&f, opts);
        assert!(rec.code() == 403 && decode_auth_error(&rec) == code, "{name}: {} {}", rec.code(), rec.body_string());
    }
    let ok_cases: Vec<(&str, Vec<Opt>)> = vec![
        ("token", vec![with_header(WEB_CSRF_HEADER, &login.csrf)]),
        (
            "token and origin",
            vec![
                with_header(WEB_CSRF_HEADER, &login.csrf),
                with_header("Origin", "http://panel.example:8889"),
                with_header("Sec-Fetch-Site", "same-origin"),
            ],
        ),
        ("default https port", vec![with_header(WEB_CSRF_HEADER, &login.csrf), with_header("Origin", "https://panel.example:8889")]),
    ];
    for (name, opts) in ok_cases {
        let rec = post(&f, opts);
        assert!(rec.code() != 403 && rec.code() != 401, "{name}: {} {}", rec.code(), rec.body_string());
        assert!(rec.code() == 200 && rec.body_string().contains("at least one batch operation is required"), "{name}: {}", rec.body_string());
    }
    assert_eq!(f.do_req("GET", "/api/tags", None, &[with_cookie(&login.cookie)]).code(), 200);
    let token = f.cfg.api_key.clone();
    let rec = f.do_req(
        "POST",
        "/api/rules/validate",
        empty(),
        &[with_header("Authorization", &format!("Bearer {token}")), with_header("Origin", "https://evil.example")],
    );
    assert!(rec.code() != 403 && rec.code() != 401, "bearer POST: {} {}", rec.code(), rec.body_string());
    // A trusted proxy's X-Forwarded-Host is the host the browser used.
    f.cfg.web_trusted_proxies = vec!["127.0.0.1".to_string()].into_iter().collect();
    f.build();
    let rec = f.do_req(
        "POST",
        "/api/rules/validate",
        empty(),
        &[
            with_cookie(&login.cookie),
            with_header(WEB_CSRF_HEADER, &login.csrf),
            with_header("Origin", "https://router.example"),
            with_header("X-Forwarded-Host", "router.example"),
            with_header("X-Forwarded-Proto", "https"),
        ],
    );
    assert!(rec.code() != 403 && rec.code() != 401, "proxied POST: {} {}", rec.code(), rec.body_string());
    // Login itself rejects foreign origins and non-JSON bodies.
    assert_eq!(f.do_req("POST", WEB_AUTH_LOGIN_PATH, body(&root_login()), &[with_header("Origin", "https://evil.example")]).code(), 403);
    let mut req = Request::new("POST", WEB_AUTH_LOGIN_PATH, br#"{"realm":"system","username":"root","password":"Hello world!"}"#.to_vec());
    req.remote_addr = "127.0.0.1:1".into();
    req.header.set("Content-Type", "text/plain");
    let mut plain = ResponseWriter::for_request(&req);
    f.handler.serve_http(&mut plain, &mut req);
    assert_eq!(plain.code(), 415);
}

fn via_proxy(client: &str) -> Vec<Opt> {
    vec![from_addr("10.0.0.5:5000"), with_header("X-Forwarded-For", client), with_header("X-Forwarded-Proto", "https")]
}

// TestWebLoginRateLimit.
#[test]
fn web_login_rate_limit() {
    let f = WebAuthFixture::new(|cfg| cfg.web_trusted_proxies = vec!["10.0.0.5".to_string()].into_iter().collect());
    let wrong = login_body(WEB_AUTH_REALM_SYSTEM, "root", "guess", "");
    for i in 0..API_AUTH_FAILURE_LIMIT {
        assert_eq!(f.do_req("POST", WEB_AUTH_LOGIN_PATH, body(&wrong), &via_proxy("203.0.113.1")).code(), 401, "attempt {}", i + 1);
    }
    let rec = f.do_req("POST", WEB_AUTH_LOGIN_PATH, body(&root_login()), &via_proxy("203.0.113.1"));
    assert!(rec.code() == 429 && !rec.result_header().get("Retry-After").is_empty(), "{}", rec.code());
    let token = f.cfg.api_key.clone();
    assert_eq!(f.do_req("POST", WEB_AUTH_LOGIN_PATH, body(&login_body(WEB_AUTH_REALM_TOKEN, "", "", &token)), &via_proxy("203.0.113.1")).code(), 429);
    f.login(&root_login(), &via_proxy("203.0.113.2"));
    f.advance(API_AUTH_FAILURE_WINDOW);
    f.login(&root_login(), &via_proxy("203.0.113.1"));

    for _ in 0..3 * API_AUTH_FAILURE_LIMIT {
        f.do_req("GET", "/api/tags", None, &[from_addr("192.0.2.50:1"), with_cookie("stale")]);
        f.do_req("GET", "/api/tags", None, &[from_addr("192.0.2.50:1")]);
    }
    assert_eq!(f.do_req("POST", WEB_AUTH_LOGIN_PATH, body(&login_body(WEB_AUTH_REALM_TOKEN, "", "", &token)), &[from_addr("192.0.2.50:1")]).code(), 200);
    for _ in 0..API_AUTH_FAILURE_LIMIT {
        f.do_req("GET", "/api/tags", None, &[from_addr("192.0.2.51:1"), with_header("Authorization", "Bearer wrong")]);
    }
    assert_eq!(f.do_req("POST", WEB_AUTH_LOGIN_PATH, body(&login_body(WEB_AUTH_REALM_TOKEN, "", "", &token)), &[from_addr("192.0.2.51:1")]).code(), 429);
    assert!(f.log_text().contains("auth: bearer token rejected client=192.0.2.51"));
}

// TestWebLoginRateLimitHoldsUnderConcurrency.
#[test]
fn web_login_rate_limit_holds_under_concurrency() {
    let f = Arc::new(WebAuthFixture::new(|_| {}));
    let burst = 4 * API_AUTH_FAILURE_LIMIT;
    for realm in [WEB_AUTH_REALM_SYSTEM, WEB_AUTH_REALM_TOKEN] {
        let guess = if realm == WEB_AUTH_REALM_TOKEN { login_body(realm, "", "", "guess") } else { login_body(realm, "root", "guess", "") };
        let client = if realm == WEB_AUTH_REALM_TOKEN { "198.51.100.30:1" } else { "127.0.0.1:1" };
        let barrier = Arc::new(std::sync::Barrier::new(burst as usize));
        let handles: Vec<_> = (0..burst)
            .map(|_| {
                let (f, barrier, guess, client) = (Arc::clone(&f), Arc::clone(&barrier), guess.clone(), client.to_string());
                std::thread::spawn(move || {
                    barrier.wait();
                    f.do_req("POST", WEB_AUTH_LOGIN_PATH, body(&guess), &[from_addr(&client)]).code()
                })
            })
            .collect();
        let mut counts = std::collections::BTreeMap::new();
        for h in handles {
            *counts.entry(h.join().unwrap()).or_insert(0i64) += 1;
        }
        assert!(
            counts.get(&401) == Some(&API_AUTH_FAILURE_LIMIT) && counts.get(&429) == Some(&(burst - API_AUTH_FAILURE_LIMIT)),
            "{realm} burst answers = {counts:?}"
        );
        let why = if realm == WEB_AUTH_REALM_TOKEN { "reason=bad_token" } else { "reason=bad_password" };
        assert_eq!(f.log_text().matches(why).count() as i64, API_AUTH_FAILURE_LIMIT, "{realm} checked credentials");
        let token = f.cfg.api_key.clone();
        let right = if realm == WEB_AUTH_REALM_TOKEN { login_body(realm, "", "", &token) } else { root_login() };
        assert_eq!(f.do_req("POST", WEB_AUTH_LOGIN_PATH, body(&right), &[from_addr(client)]).code(), 429, "{realm} correct credentials after the burst");
    }
    f.advance(API_AUTH_FAILURE_WINDOW);
    f.login(&root_login(), &[]);
}

// TestWebLoginWorksWhenTheFailureTableIsFull.
#[test]
fn web_login_works_when_the_failure_table_is_full() {
    let f = WebAuthFixture::new(|_| {});
    for i in 0..API_AUTH_FAILURE_MAX_CLIENTS {
        let addr = format!("[2001:db8:{:x}:{:x}::1]:1", i >> 8, i & 0xff);
        f.do_req("GET", "/api/tags", None, &[from_addr(&addr), with_header("Authorization", "Bearer wrong")]);
    }
    assert_eq!(f.auth.limiter.len(), API_AUTH_FAILURE_MAX_CLIENTS);
    f.login(&root_login(), &[]);
    let token = f.cfg.api_key.clone();
    f.login(&login_body(WEB_AUTH_REALM_TOKEN, "", "", &token), &[from_addr("198.51.100.50:1")]);
    assert_eq!(f.do_req("GET", "/api/tags", None, &[from_addr("198.51.100.51:1"), with_header("Authorization", &format!("Bearer {token}"))]).code(), 200);
    for i in 0..API_AUTH_FAILURE_LIMIT {
        assert_eq!(
            f.do_req("POST", WEB_AUTH_LOGIN_PATH, body(&login_body(WEB_AUTH_REALM_TOKEN, "", "", "guess")), &[from_addr("198.51.100.52:1")]).code(),
            401,
            "guess {}",
            i + 1
        );
    }
    assert_eq!(f.do_req("POST", WEB_AUTH_LOGIN_PATH, body(&login_body(WEB_AUTH_REALM_TOKEN, "", "", &token)), &[from_addr("198.51.100.52:1")]).code(), 429);
}

// TestWebLoginRateLimitCountsAnIPv6PrefixAsOneClient.
#[test]
fn web_login_rate_limit_counts_an_ipv6_prefix_as_one_client() {
    let f = WebAuthFixture::new(|cfg| cfg.web_trusted_proxies = vec!["10.0.0.5".to_string()].into_iter().collect());
    let mut refused = 0;
    for i in 0..API_AUTH_FAILURE_MAX_CLIENTS {
        let addr = format!("[2001:db8:1:2:{:x}:{:x}::1]:1", i >> 8, i & 0xff);
        match f.do_req("POST", WEB_AUTH_LOGIN_PATH, body(&login_body(WEB_AUTH_REALM_TOKEN, "", "", "guess")), &[from_addr(&addr)]).code() {
            401 => assert!((i as i64) < API_AUTH_FAILURE_LIMIT, "attempt {} from the same /64 was checked", i + 1),
            429 => refused += 1,
            code => panic!("attempt {}: {code}", i + 1),
        }
    }
    assert_eq!(refused, API_AUTH_FAILURE_MAX_CLIENTS - API_AUTH_FAILURE_LIMIT as usize);
    assert!(f.log_text().contains("login failed client=2001:db8:1:2:0:1:0:1 "), "{}", &f.log_text()[..200]);
    let token = f.cfg.api_key.clone();
    let right = login_body(WEB_AUTH_REALM_TOKEN, "", "", &token);
    assert_eq!(f.do_req("POST", WEB_AUTH_LOGIN_PATH, body(&right), &[from_addr("[2001:db8:1:2:ffff::9]:1")]).code(), 429);
    f.login(&right, &[from_addr("[2001:db8:1:3::9]:1")]);
    for i in 0..API_AUTH_FAILURE_LIMIT {
        f.do_req("POST", WEB_AUTH_LOGIN_PATH, body(&login_body(WEB_AUTH_REALM_TOKEN, "", "", "guess")), &via_proxy(&format!("2001:db8:9:9::{:x}", i + 1)));
    }
    assert_eq!(f.do_req("POST", WEB_AUTH_LOGIN_PATH, body(&right), &via_proxy("2001:db8:9:9::ff")).code(), 429);
    f.login(&right, &via_proxy("2001:db8:9:a::1"));
}

// TestWebLoginRefusalsBeforeCheckingKeepAttempts.
#[test]
fn web_login_refusals_before_checking_keep_attempts() {
    let f = WebAuthFixture::new(|cfg| cfg.web_auth_realms_setting = vec![WEB_AUTH_REALM_SYSTEM.to_string()].into_iter().collect());
    let remote = || from_addr("198.51.100.40:1");
    for _ in 0..2 * API_AUTH_FAILURE_LIMIT {
        assert_eq!(f.do_req("POST", WEB_AUTH_LOGIN_PATH, body(&login_body(WEB_AUTH_REALM_TOKEN, "", "", "x")), &[remote()]).code(), 403);
        assert_eq!(f.do_req("POST", WEB_AUTH_LOGIN_PATH, body(&root_login()), &[remote()]).code(), 403);
        assert_eq!(f.do_req("POST", WEB_AUTH_LOGIN_PATH, body(&login_body("pam", "", "", "")), &[remote()]).code(), 400);
        assert_eq!(f.do_req("POST", WEB_AUTH_LOGIN_PATH, Some(br#"{"extra":1,"realm":"system"}"#.to_vec()), &[remote()]).code(), 400);
    }
    let moved = format!("{}.moved", f.files.shadow);
    std::fs::rename(&f.files.shadow, &moved).unwrap();
    for _ in 0..2 * API_AUTH_FAILURE_LIMIT {
        assert_eq!(f.do_req("POST", WEB_AUTH_LOGIN_PATH, body(&root_login()), &[remote(), over_tls()]).code(), 503);
    }
    std::fs::rename(&moved, &f.files.shadow).unwrap();
    f.login(&root_login(), &[remote(), over_tls()]);
    assert!(!f.log_text().contains("reason=bad_password"), "{}", f.log_text());
}

// TestWebAuthLogLinesResistInjection.
#[test]
fn web_auth_log_lines_resist_injection() {
    let f = WebAuthFixture::new(|_| {});
    f.do_req(
        "POST",
        WEB_AUTH_LOGIN_PATH,
        body(&login_body(WEB_AUTH_REALM_SYSTEM, "x client=1.2.3.4 \"\n", "p", "")),
        &[from_addr("198.51.100.20:1"), over_tls()],
    );
    let logs = f.log_text();
    assert!(!logs.contains("client=1.2.3.4") && !logs.contains("\n\""), "{logs:?}");
    assert!(logs.contains("auth: login failed client=198.51.100.20 realm=system user=x?client?1.2.3.4??? reason=invalid_user"), "{logs:?}");
    assert_eq!(sanitize_log_user(&"a".repeat(100)).len(), WEB_LOG_USER_MAX_RUNES + 3);
}

// TestWebSessionKeyFilePersists.
#[test]
fn web_session_key_file_persists() {
    let dir = TempDir::new();
    let base = dir.0.to_string_lossy().into_owned();
    let first = load_or_create_web_session_key(&base).unwrap();
    let second = load_or_create_web_session_key(&base).unwrap();
    assert!(first == second && first.len() == WEB_SESSION_KEY_BYTES);
    let path = dir.0.join(WEB_SESSION_KEY_DIR).join(WEB_SESSION_KEY_FILE);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(std::fs::metadata(path.parent().unwrap()).unwrap().permissions().mode() & 0o777, 0o700);
    }
    std::fs::write(&path, b"short").unwrap();
    assert!(load_or_create_web_session_key(&base).is_err(), "a damaged key was accepted");
}

// TestWebAuthConfigValidation.
#[test]
fn web_auth_config_validation() {
    let load = |extra: &str| {
        let dir = TempDir::new();
        let path = dir.join("config.json");
        std::fs::write(&path, format!("{{\"web_token\":\"test-token\"{extra}}}")).unwrap();
        crate::config::load_config(&path)
    };
    let cfg = load("").unwrap();
    assert_eq!(cfg.web_auth_realms(), vec![WEB_AUTH_REALM_TOKEN.to_string()]);
    assert!(cfg.web_session_idle_timeout() == std::time::Duration::from_secs(1800) && cfg.web_session_lifetime() == std::time::Duration::from_secs(12 * 3600));
    assert!(cfg.web_root_login_allowed());
    assert_eq!(cfg.web_admin_groups().to_vec().join(","), "sudo,wheel");
    let cfg = load(
        r#","web_auth_realms":[" System ","token","system"],"web_session_idle_minutes":99999,"web_session_max_hours":2,"web_admin_groups":[],"web_root_login":false,"web_trusted_proxies":["127.0.0.1"," 10.0.0.0/8 ","::1"]"#,
    )
    .unwrap();
    assert_eq!(cfg.web_auth_realms().join(","), "system,token");
    assert_eq!(cfg.web_session_idle_timeout(), std::time::Duration::from_secs(24 * 3600));
    assert_eq!(cfg.web_session_lifetime(), std::time::Duration::from_secs(2 * 3600));
    assert!(cfg.web_admin_groups().is_empty() && !cfg.web_root_login_allowed());
    assert_eq!(cfg.web_trusted_proxies.to_vec().join(","), "127.0.0.1,10.0.0.0/8,::1");
    for bad in [
        r#","web_auth_realms":[]"#,
        r#","web_auth_realms":["pam"]"#,
        r#","web_session_idle_minutes":-1"#,
        r#","web_admin_groups":["bad:group"]"#,
        r#","web_trusted_proxies":["not-an-ip"]"#,
        r#","web_trusted_proxies":["10.0.0.0/33"]"#,
    ] {
        assert!(load(bad).is_err(), "config {bad} was accepted");
    }
}

#[test]
fn tickets_and_tokens_have_go_layout() {
    let f = WebAuthFixture::new(|_| {});
    let ticket = WebSessionTicket {
        version: 1,
        id: "AAAAAAAAAAAAAAAAAAAAAA".into(),
        realm: "token".into(),
        user: String::new(),
        issued_at: 1_700_000_000,
        seen_at: 1_700_000_060,
        fingerprint: "fp".into(),
    };
    let encoded = f.auth.encode_ticket(&ticket);
    let body = encoded.split('.').next().unwrap();
    assert_eq!(raw_url_decode(body).unwrap(), br#"{"v":1,"sid":"AAAAAAAAAAAAAAAAAAAAAA","realm":"token","iat":1700000000,"seen":1700000060,"fp":"fp"}"#);
    assert_eq!(f.auth.csrf_token(&ticket).len(), 24);
    assert_eq!(f.auth.token_fingerprint().len(), 22);
    assert_eq!(raw_url_encode(b"\xff\xfe"), "__4");
    assert_eq!(raw_url_decode("__4").unwrap(), b"\xff\xfe");
    assert!(raw_url_decode("a").is_none() && raw_url_decode("ab=").is_none());
}
