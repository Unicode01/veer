//! Port of system_accounts_integration_linux_test.go
//! (TestSystemAccountLoginLinuxIntegration): logs in with real host
//! accounts. It creates two throwaway users with useradd/chpasswd (hashes
//! from the system's own libcrypt), signs in through the panel over TLS and
//! changes the accounts with the usual tools to see sessions end. Root and
//! VEER_RUN_SYSTEM_ACCOUNT_TEST=1; the users are removed when it finishes.

use std::sync::Arc;
use std::time::Duration;

use crate::api::{api_server_params, build_api_handler_with_auth};
use crate::api_listener::serve_api_listener;
use crate::db::test_support::{open_test_db, TempDir};
use crate::gohttp::testclient::{raw_exchange, raw_tls_exchange, RawResponse};
use crate::gosync::Mutex;
use crate::model::Config;
use crate::procmgr::ProcessManager;
use crate::system_accounts::{default_system_account_files, new_system_account_store, read_system_account_snapshot, SystemLoginPolicy};
use crate::web_auth::{new_web_auth, WebAuthOptions, WEB_AUTH_REASON_HEADER, WEB_SESSION_COOKIE_NAME};

fn run(name: &str, args: &[&str]) {
    let out = std::process::Command::new(name).args(args).output().unwrap_or_else(|e| panic!("{name}: {e}"));
    assert!(out.status.success(), "{name} {}: {}\n{}{}", args.join(" "), out.status, String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
}

fn succeeds(name: &str, args: &[&str]) -> bool {
    std::process::Command::new(name).args(args).output().map(|o| o.status.success()).unwrap_or(false)
}

fn set_password(user: &str, password: &str, method: &str) -> bool {
    use std::io::Write;
    let mut cmd = std::process::Command::new("chpasswd");
    if !method.is_empty() {
        cmd.args(["-c", method]);
    }
    let mut child = cmd.stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped()).spawn().unwrap();
    child.stdin.take().unwrap().write_all(format!("{user}:{password}\n").as_bytes()).unwrap();
    child.wait_with_output().map(|o| o.status.success()).unwrap_or(false)
}

struct RemoveUsers(Vec<String>);

impl Drop for RemoveUsers {
    fn drop(&mut self) {
        for user in &self.0 {
            let _ = std::process::Command::new("userdel").arg(user).output();
            if succeeds("getent", &["passwd", user]) {
                eprintln!("test account {user} still exists");
            }
        }
    }
}

#[test]
#[ignore = "root: creates and removes two host accounts (VEER_RUN_SYSTEM_ACCOUNT_TEST=1)"]
fn root_system_account_login_linux_integration() {
    if std::env::var("VEER_RUN_SYSTEM_ACCOUNT_TEST").as_deref() != Ok("1") {
        eprintln!("set VEER_RUN_SYSTEM_ACCOUNT_TEST=1 to create temporary host accounts");
        return;
    }
    if !rustix::process::geteuid().is_root() {
        eprintln!("needs root");
        return;
    }
    for tool in ["useradd", "userdel", "chpasswd", "usermod", "chage", "gpasswd", "getent"] {
        if veer_sys::cmdexec::look_path(tool).is_none() {
            eprintln!("{tool} not found");
            return;
        }
    }
    let Some(admin_group) = ["sudo", "wheel"].into_iter().find(|g| succeeds("getent", &["group", g])) else {
        eprintln!("neither sudo nor wheel exists");
        return;
    };
    let suffix = std::process::id() % 100000;
    let admin = format!("veertestadm{suffix}");
    let plain = format!("veertestusr{suffix}");
    let _cleanup = RemoveUsers(vec![admin.clone(), plain.clone()]);
    for user in [&admin, &plain] {
        run("useradd", &["-M", "-s", "/usr/sbin/nologin", user]);
    }
    run("usermod", &["-aG", admin_group, &admin]);
    let password = "Corr3ct-horse battery";
    assert!(set_password(&admin, password, ""));
    assert!(set_password(&plain, password, ""));

    let files = default_system_account_files();
    let store = new_system_account_store(files.clone());
    let shadow_hash = |user: &str| read_system_account_snapshot(&files).unwrap().shadow[user].hash.clone();
    let hash = shadow_hash(&admin);
    eprintln!("default hash scheme of this host: {} ({}...)", veer_unixcrypt::scheme(&hash), &hash[..hash.len().min(10)]);
    assert!(!veer_unixcrypt::scheme(&hash).is_empty(), "unsupported default hash {hash:?}");
    let (root, _) = store.account("root", &SystemLoginPolicy { admin_groups: Vec::new(), root_login: true }).unwrap();
    assert_eq!(root.map(|r| r.uid), Some(0), "root from the real files");

    let cfg = Arc::new(Config {
        api_key: "integration-web-token-0123456789".into(),
        web_auth_realms_setting: vec!["system".to_string(), "token".to_string()].into_iter().collect(),
        ..Default::default()
    });
    let logs = Arc::new(Mutex::new(Vec::<String>::new()));
    let sink = Arc::clone(&logs);
    let db = open_test_db();
    let auth = Arc::new(new_web_auth(
        Arc::clone(&cfg),
        Some(db.db.clone()),
        None,
        WebAuthOptions { logf: Some(Arc::new(move |line: &str| sink.lock().push(line.to_string()))), ..Default::default() },
    ));
    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
    let _enter = rt.enter();
    let dir = TempDir::new();
    let tls_cfg = Config { web_tls_setting: Some(Box::new(true)), ..(*cfg).clone() };
    let panel = Arc::new(crate::api_tls::setup_panel_tls(Some(&tls_cfg), &dir.0.to_string_lossy()).unwrap());
    let handler = build_api_handler_with_auth(Arc::clone(&cfg), Some(db.db.clone()), Some(Arc::new(ProcessManager::bare())), Arc::clone(&auth));
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = serve_api_listener(listener, Arc::clone(&handler), Some(panel), None, api_server_params()).unwrap();

    let cookie = Mutex::new(String::new());
    let tls = |method: &str, path: &str, body: &str| -> RawResponse {
        let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n");
        let c = cookie.lock().clone();
        if !c.is_empty() {
            req.push_str(&format!("Cookie: {WEB_SESSION_COOKIE_NAME}={c}\r\n"));
        }
        if !body.is_empty() {
            req.push_str(&format!("Content-Type: application/json\r\nContent-Length: {}\r\n", body.len()));
        }
        req.push_str("\r\n");
        req.push_str(body);
        let resp = raw_tls_exchange(addr, req.as_bytes(), false, &[b"http/1.1"]).unwrap().response;
        for v in resp.headers_named("Set-Cookie") {
            if let Some(rest) = v.strip_prefix(&format!("{WEB_SESSION_COOKIE_NAME}=")) {
                let value = rest.split(';').next().unwrap_or("").to_string();
                *cookie.lock() = if v.contains("Max-Age=0") { String::new() } else { value };
            }
        }
        resp
    };
    let login = |user: &str, pw: &str| tls("POST", "/api/auth/login", &format!("{{\"realm\":\"system\",\"username\":\"{user}\",\"password\":\"{pw}\"}}"));
    let log_text = || logs.lock().join("\n");

    let start = std::time::Instant::now();
    let resp = login(&admin, password);
    let elapsed = start.elapsed();
    assert_eq!(resp.status, 200, "admin login over TLS: {} {}\n{}", resp.status, resp.body_string(), log_text());
    assert!(resp.body_string().contains(&format!("\"name\":\"{admin}@system\"")), "{}", resp.body_string());
    eprintln!("{} login took {elapsed:?}", veer_unixcrypt::scheme(&hash));
    let set_cookie = resp.header("Set-Cookie");
    assert!(set_cookie.contains("; Secure") && set_cookie.contains("; HttpOnly") && set_cookie.contains("SameSite=Strict"), "{set_cookie}");
    let session = cookie.lock().clone();
    assert_eq!(tls("GET", "/api/tags", "").status, 200, "API with the session");
    assert_eq!(login(&admin, &format!("{password}x")).status, 401, "wrong password");
    assert_eq!(login(&plain, password).status, 401, "non-administrator");
    *cookie.lock() = session;

    let expect_session_ended = |step: &str, reason: &str| {
        auth.accounts.invalidate();
        let resp = tls("GET", "/api/tags", "");
        assert!(resp.status == 401 && resp.header(WEB_AUTH_REASON_HEADER) == reason, "{step}: {} {:?}, want 401 {reason}", resp.status, resp.header(WEB_AUTH_REASON_HEADER));
    };
    let relogin = |pw: &str, want: u16, what: &str| {
        let resp = login(&admin, pw);
        assert_eq!(resp.status, want, "{what}: {}\n{}", resp.body_string(), log_text());
        if want == 200 {
            // keep the new session
        }
    };

    // passwd: the old session ends, the new password works.
    let pw2 = format!("{password}2");
    assert!(set_password(&admin, &pw2, ""));
    expect_session_ended("after a password change", "session_credentials_changed");
    relogin(password, 401, "old password after the change");
    relogin(&pw2, 200, "new password");

    // usermod -L
    run("usermod", &["-L", &admin]);
    expect_session_ended("after usermod -L", "session_account_refused");
    relogin(&pw2, 401, "locked account");
    run("usermod", &["-U", &admin]);

    // chage -E 0: the account expired.
    relogin(&pw2, 200, "unlocked account");
    run("chage", &["-E", "0", &admin]);
    expect_session_ended("after chage -E 0", "session_account_refused");
    relogin(&pw2, 401, "expired account");
    run("chage", &["-E", "-1", &admin]);

    // passwd -e: the password must be changed first.
    run("chage", &["-d", "0", &admin]);
    relogin(&pw2, 401, "password marked expired");
    let today = veer_gocompat::time::GoTime::now().local().format("2006-01-02");
    run("chage", &["-d", &today, &admin]);

    // Leaving the administrator group ends the session.
    relogin(&pw2, 200, "restored account");
    run("gpasswd", &["-d", &admin, admin_group]);
    expect_session_ended(&format!("after leaving {admin_group}"), "session_account_refused");
    run("usermod", &["-aG", admin_group, &admin]);

    // Other hash schemes the host's chpasswd can write.
    let mut current = pw2.clone();
    for method in ["SHA512", "SHA256", "MD5", "YESCRYPT"] {
        let pw = format!("{password}-{method}");
        if !set_password(&admin, &pw, method) {
            eprintln!("chpasswd -c {method} unsupported here");
            continue;
        }
        let scheme = veer_unixcrypt::scheme(&shadow_hash(&admin));
        auth.accounts.invalidate();
        relogin(&pw, 200, &format!("{method} ({scheme}) login"));
        relogin(password, 401, &format!("{method} wrong password"));
        current = pw;
        eprintln!("chpasswd -c {method} wrote {scheme}: login ok");
    }

    // The same handler over plain HTTP: loopback is allowed, a forwarded
    // request from an untrusted local proxy is not.
    let plain_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let plain_addr = plain_listener.local_addr().unwrap();
    let plain_server = serve_api_listener(plain_listener, handler, None, None, api_server_params()).unwrap();
    let body = format!("{{\"realm\":\"system\",\"username\":\"{admin}\",\"password\":\"{current}\"}}");
    let req = |extra: &str| {
        format!(
            "POST /api/auth/login HTTP/1.1\r\nHost: {plain_addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n{extra}Connection: close\r\n\r\n{body}",
            body.len()
        )
    };
    assert_eq!(raw_exchange(plain_addr, req("").as_bytes(), false).unwrap().status, 200, "loopback plain HTTP login");
    assert_eq!(raw_exchange(plain_addr, req("X-Forwarded-For: 198.51.100.7\r\n").as_bytes(), false).unwrap().status, 403, "relayed plain HTTP login");

    let text = log_text();
    for want in [
        format!("auth: login accepted client=127.0.0.1 realm=system user={admin}"),
        "reason=bad_password".to_string(),
        "reason=not_admin".to_string(),
        "reason=locked".to_string(),
        "reason=account_expired".to_string(),
        "reason=password_expired".to_string(),
        "reason=insecure_channel".to_string(),
    ] {
        assert!(text.contains(&want), "log lacks {want:?}:\n{text}");
    }
    assert!(!text.contains(password), "log contains a password");
    plain_server.close();
    server.close();
    std::thread::sleep(Duration::from_millis(50));
}
