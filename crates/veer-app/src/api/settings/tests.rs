use std::sync::Arc;

use serde_json::Value;

use super::*;
use crate::api::{build_api_handlers, ApiHandlers, PLUGIN_ADMIN_TOKEN_HEADER};
use crate::api_read_only::{write_read_only_file, ReadOnlyMode, ReadOnlyRecord};
use crate::api_tls::setup_panel_tls;
use crate::host_backup::test_support::{Install, WEB_TOKEN};
use crate::host_restore::{last_host_restore, recover_pending_host_restore};
use crate::host_settings::ApiHost;
use crate::procmgr::ProcessManager;
use crate::web_auth::{new_web_auth, WebAuthOptions};

const ADMIN_TOKEN: &str = "fixture-admin-token-0001";

struct Panel {
    install: Install,
    handlers: ApiHandlers,
    settings: Arc<HostSettings>,
    mode: Arc<ReadOnlyMode>,
}

struct Answer {
    code: u16,
    body: Value,
    raw: ResponseWriter,
}

impl Panel {
    fn new(marker: &str, extra: &str) -> Panel {
        let install = Install::new(marker);
        let config = std::fs::read_to_string(&install.host.config_path).unwrap();
        std::fs::write(&install.host.config_path, config.replacen('{', &format!("{{{extra}"), 1)).unwrap();
        // The fixture's certificate files are text.
        std::fs::remove_dir_all(install.host.tls_dir()).unwrap();
        let base = install.host.base_dir.clone();
        let cfg = Arc::new(crate::config::load_config(&install.host.config_path).unwrap());
        let panel = cfg.web_tls_enabled().then(|| Arc::new(setup_panel_tls(Some(&cfg), &base).unwrap()));
        let host = ApiHost { base_dir: base.clone(), config_path: install.host.config_path.clone(), ..Default::default() };
        let settings = Arc::new(HostSettings::new(Arc::clone(&cfg), install.db.clone(), host, panel).unwrap());
        let mode = ReadOnlyMode::in_dir(&base);
        let auth = Arc::new(new_web_auth(Arc::clone(&cfg), install.db.clone(), None, WebAuthOptions::default()));
        let handlers =
            build_api_handlers(cfg, install.db.clone(), Some(Arc::new(ProcessManager::bare())), auth, Some(Arc::clone(&mode)), Some(Arc::clone(&settings)));
        Panel { install, handlers, settings, mode }
    }

    fn send(&self, method: &str, path: &str, body: &[u8], admin: bool) -> Answer {
        let mut r = Request::new(method, path, body.to_vec());
        r.host = "panel.example:8443".into();
        r.header.set("Authorization", &format!("Bearer {WEB_TOKEN}"));
        if admin {
            r.header.set(PLUGIN_ADMIN_TOKEN_HEADER, ADMIN_TOKEN);
        }
        let mut w = ResponseWriter::for_request(&r);
        self.handlers.tcp.serve_http(&mut w, &mut r);
        Answer { code: w.code(), body: serde_json::from_slice(w.body()).unwrap_or(Value::Null), raw: w }
    }

    fn get(&self, path: &str) -> Value {
        let answer = self.send("GET", path, b"", false);
        assert_eq!(answer.code, 200, "{path}: {}", answer.raw.body_string());
        answer.body
    }

    fn post(&self, path: &str, body: &str, admin: bool) -> Answer {
        self.send("POST", path, body.as_bytes(), admin)
    }

    fn fetch(&self, url: &str) -> Vec<u8> {
        let answer = self.send("GET", url, b"", false);
        assert_eq!(answer.code, 200, "{}", answer.raw.body_string());
        let file = answer.raw.file_body().expect("sent from the file");
        let mut data = Vec::new();
        (&*file.file).read_to_end(&mut data).unwrap();
        assert_eq!(data.len() as u64, file.len);
        data
    }
}

fn admin_config() -> String {
    format!("\n  \"plugin_admin_token\": \"{ADMIN_TOKEN}\",")
}

#[test]
fn the_system_facts() {
    let panel = Panel::new("alpha", &admin_config());
    let facts = panel.get("/api/settings/system");
    assert_eq!(facts["rollback"]["present"], false);
    assert_eq!(facts["administrator"]["configured"], true);
    assert_eq!(facts["administrator"]["authorized"], false);
    assert_eq!(facts["install_dir"], panel.install.host.base_dir.as_str());
    assert!(facts["version"].is_string() && facts["kernel_helper"]["name"] == "veer_kfuncs", "{facts}");
    std::fs::write(panel.install.path("veer.rollback"), b"old").unwrap();
    let facts = panel.send("GET", "/api/settings/system", b"", true).body;
    assert_eq!((&facts["rollback"]["present"], &facts["rollback"]["bytes"]), (&Value::from(true), &Value::from(3)));
    assert!(facts["rollback"]["saved_at"].as_str().unwrap().ends_with('Z'));
    assert_eq!(facts["administrator"]["authorized"], true);
}

#[test]
fn routes_need_the_panel_sign_in_and_the_right_method() {
    let panel = Panel::new("alpha", "");
    let mut r = Request::new("GET", "/api/settings/backup", Vec::new());
    let mut w = ResponseWriter::for_request(&r);
    panel.handlers.tcp.serve_http(&mut w, &mut r);
    assert_eq!(w.code(), 401);
    for (method, path, code) in [
        ("POST", "/api/settings/system", 405),
        ("GET", "/api/settings/backup/restore", 405),
        ("GET", "/api/settings/other", 404),
        ("GET", "/api/settings/backup/download/nothing", 404),
        ("POST", "/api/settings/backup/export", 400),
    ] {
        assert_eq!(panel.send(method, path, b"", false).code, code, "{method} {path}");
    }
}

#[test]
fn an_export_is_downloaded_from_its_address() {
    let panel = Panel::new("alpha", &admin_config());
    let made = panel.post("/api/settings/backup/export", r#"{"include_secrets": false}"#, false);
    assert_eq!(made.code, 200, "{}", made.raw.body_string());
    let data = panel.fetch(made.body["url"].as_str().unwrap());
    assert_eq!(data.len() as i64, made.body["bytes"].as_i64().unwrap());
    let answer = panel.send("GET", made.body["url"].as_str().unwrap(), b"", false);
    assert!(answer.raw.result_header().get("Content-Disposition").contains(made.body["name"].as_str().unwrap()));

    // The keys take the administrator token.
    let refused = panel.post("/api/settings/backup/export", r#"{"include_secrets": true}"#, false);
    assert_eq!(refused.code, 403);
    let with_keys = panel.post("/api/settings/backup/export", r#"{"include_secrets": true}"#, true);
    assert_eq!(with_keys.code, 200);
    assert!(with_keys.body["name"].as_str().unwrap().contains("with-secrets"));
    // A new export takes the place of the one before.
    assert_eq!(panel.send("GET", made.body["url"].as_str().unwrap(), b"", false).code, 404);
    let left = std::fs::read_dir(panel.install.host.backup_dir()).unwrap().count();
    assert_eq!(left, 1);
    panel.settings.remove_leftovers();
    assert_eq!(std::fs::read_dir(panel.install.host.backup_dir()).unwrap().count(), 0);
}

#[test]
fn a_backup_is_looked_at_and_restored() {
    let source = Panel::new("source-marker", &admin_config());
    let made = source.post("/api/settings/backup/export", r#"{"include_secrets": true}"#, true);
    let archive = source.fetch(made.body["url"].as_str().unwrap());

    let mut panel = Panel::new("target", &admin_config());
    let upload = "/api/settings/backup/upload?name=home.tar.gz";
    assert_eq!(panel.send("POST", upload, &archive, false).code, 403);
    let status = panel.send("POST", upload, &archive, true);
    assert_eq!(status.code, 200, "{}", status.raw.body_string());
    let candidate = &status.body["candidate"];
    assert_eq!((&candidate["file_name"], &candidate["includes_secrets"]), (&Value::from("home.tar.gz"), &Value::from(true)));
    assert_eq!(candidate["panel_access"]["available"], true);
    let rules = candidate["counts"].as_array().unwrap().iter().find(|count| count["name"] == "rules").unwrap().clone();
    assert_eq!((&rules["current"], &rules["backup"]), (&Value::from(1), &Value::from(1)));
    assert!(status.body["candidate"]["warnings"].as_array().unwrap().is_empty(), "{candidate}");

    let id = candidate["id"].as_str().unwrap().to_string();
    let body = |id: &str| format!(r#"{{"id": "{id}", "panel_access": false}}"#);
    assert_eq!(panel.post("/api/settings/backup/restore", &body(&id), false).code, 403);
    let other = panel.post("/api/settings/backup/restore", &body("other"), true);
    assert_eq!((other.code, &other.body["code"]), (409, &Value::from("other_candidate")));
    let started = panel.post("/api/settings/backup/restore", &body(&id), true);
    assert_eq!(started.code, 200, "{}", started.raw.body_string());
    // Started by hand (a test): nobody would start it again.
    assert_eq!(started.body["restarting"], false);
    let status = panel.get("/api/settings/backup");
    assert_eq!((&status["pending"], &status["saved"][0]["name"]), (&Value::from(true), &started.body["safety_backup"]));
    assert!(status["candidate"].is_null());

    // A second one waits its turn; the first can be dropped and done again.
    assert_eq!(panel.send("DELETE", "/api/settings/backup/restore", b"", true).body["pending"], false);
    let status = panel.send("POST", upload, &archive, true);
    let id = status.body["candidate"]["id"].as_str().unwrap().to_string();
    assert_eq!(panel.post("/api/settings/backup/restore", &body(&id), true).code, 200);

    let host = panel.install.host.clone();
    panel.install.close();
    recover_pending_host_restore(&host.database, &host.config_path).unwrap().expect("applied").confirm();
    assert_eq!(panel.install.state().0, "source-marker");
    assert_eq!(last_host_restore(&host).unwrap().outcome, "applied");
}

#[test]
fn the_state_before_a_restore_can_come_back() {
    let panel = Panel::new("alpha", &admin_config());
    let made = panel.post("/api/settings/backup/export", r#"{"include_secrets": false}"#, false);
    let archive = panel.fetch(made.body["url"].as_str().unwrap());
    let status = panel.send("POST", "/api/settings/backup/upload", &archive, true);
    let id = status.body["candidate"]["id"].as_str().unwrap().to_string();
    let started = panel.post("/api/settings/backup/restore", &format!(r#"{{"id": "{id}"}}"#), true);
    let name = started.body["safety_backup"].as_str().unwrap().to_string();
    let saved = format!("/api/settings/backup/saved/{name}");
    for (method, path) in [("POST", format!("{saved}/download")), ("POST", format!("{saved}/open")), ("DELETE", saved.clone())] {
        assert_eq!(panel.send(method, &path, b"", false).code, 403, "{method} {path}");
    }
    let download = panel.send("POST", &format!("{saved}/download"), b"", true);
    assert!(!panel.fetch(download.body["url"].as_str().unwrap()).is_empty());
    let opened = panel.send("POST", &format!("{saved}/open"), b"", true);
    assert_eq!((opened.code, &opened.body["candidate"]["file_name"]), (200, &Value::from(name.as_str())));
    assert_eq!(panel.send("DELETE", "/api/settings/backup/upload", b"", false).body["candidate"], Value::Null);
    assert_eq!(panel.send("DELETE", &saved, b"", true).body["saved"], Value::Array(Vec::new()));
    assert_eq!(panel.send("DELETE", &saved, b"", true).code, 404);
    assert_eq!(panel.send("DELETE", "/api/settings/backup/saved/..%2Fconfig.json", b"", true).code, 404);
}

#[test]
fn a_file_that_is_no_backup_is_explained() {
    let panel = Panel::new("alpha", &admin_config());
    let refused = panel.send("POST", "/api/settings/backup/upload", b"hello", true);
    assert_eq!((refused.code, &refused.body["code"]), (422, &Value::from("invalid_backup")));
    assert!(panel.get("/api/settings/backup")["candidate"].is_null());
    let left = std::fs::read_dir(panel.install.host.backup_dir()).unwrap().count();
    assert_eq!(left, 0, "the upload is removed");
    let refused = panel.post("/api/settings/backup/restore", r#"{"id": "x"}"#, true);
    assert_eq!((refused.code, &refused.body["code"]), (409, &Value::from("no_candidate")));
}

#[test]
fn without_an_administrator_token_the_restore_is_off() {
    let panel = Panel::new("alpha", "");
    assert_eq!(panel.get("/api/settings/system")["administrator"]["configured"], false);
    let refused = panel.send("POST", "/api/settings/backup/upload", b"x", true);
    assert!(refused.code == 403 && refused.body["error"].as_str().unwrap().contains("plugin_admin_token"));
}

#[test]
fn read_only_mode_leaves_looking_and_exporting() {
    let panel = Panel::new("alpha", &format!("{}\n  \"web_tls\": true,", admin_config()));
    write_read_only_file(panel.mode.path(), &ReadOnlyRecord { enabled: true, changed_by: "test".into(), ..Default::default() }).unwrap();
    panel.mode.invalidate();
    for path in ["/api/settings/system", "/api/settings/backup", "/api/settings/certificate"] {
        panel.get(path);
    }
    assert_eq!(panel.post("/api/settings/backup/export", r#"{"include_secrets": false}"#, false).code, 200);
    for (method, path) in [
        ("POST", "/api/settings/backup/upload"),
        ("POST", "/api/settings/backup/restore"),
        ("DELETE", "/api/settings/backup/restore"),
        ("POST", "/api/settings/certificate/upload"),
        ("POST", "/api/settings/certificate/self-signed"),
        ("DELETE", "/api/settings/backup/saved/x"),
    ] {
        assert_eq!(panel.send(method, path, b"{}", true).code, 423, "{method} {path}");
    }
}

#[test]
fn the_certificate_is_shown_checked_and_replaced() {
    let panel = Panel::new("alpha", "\n  \"web_tls\": true,");
    let status = panel.get("/api/settings/certificate");
    assert_eq!((&status["enabled"], &status["origin"]), (&Value::from(true), &Value::from("generated")));
    let before = status["certificate"]["sha256"].as_str().unwrap().to_string();
    assert!(status["certificate"]["self_signed"] == true && status["certificate"]["key_type"] == "ECDSA P-384", "{status}");
    let download = panel.send("GET", "/api/settings/certificate/download", b"", false);
    let pem = download.raw.body_string();
    assert!(pem.starts_with("-----BEGIN CERTIFICATE-----") && !pem.contains("PRIVATE"));
    assert!(download.raw.result_header().get("Content-Disposition").ends_with(".crt\""));

    let renewed = panel.post("/api/settings/certificate/self-signed", r#"{"renew": true}"#, false);
    let after = renewed.body["certificate"]["sha256"].as_str().unwrap().to_string();
    assert!(renewed.code == 200 && after != before);

    let now = GoTime::now().unix_sec();
    let names = crate::api_tls::PanelCertificateNameSet { dns: vec!["panel.example".into()], ips: Vec::new() };
    let (cert, key) = crate::api_tls::x509::generate_self_signed("panel.example", &names, now - 3600, now + 90 * 86400).unwrap();
    let pair = |cert: &[u8], key: &[u8]| serde_json::json!({"certificate": String::from_utf8_lossy(cert), "private_key": String::from_utf8_lossy(key)}).to_string();
    let checked = panel.post("/api/settings/certificate/check", &pair(&cert, &key), false);
    assert_eq!((checked.code, &checked.body["covers_host"], &checked.body["current"]), (200, &Value::from(true), &Value::from(false)));
    assert_eq!(panel.get("/api/settings/certificate")["certificate"]["sha256"], after.as_str(), "a check changes nothing");
    let refused = panel.post("/api/settings/certificate/upload", &pair(&cert, b"nothing"), false);
    assert_eq!((refused.code, &refused.body["code"]), (422, &Value::from("key_pem")));
    let installed = panel.post("/api/settings/certificate/upload", &pair(&cert, &key), false);
    assert_eq!((installed.code, &installed.body["origin"]), (200, &Value::from("uploaded")));
    assert_eq!(installed.body["certificate"]["sha256"], checked.body["sha256"]);
    let back = panel.post("/api/settings/certificate/self-signed", r#"{"renew": false}"#, false);
    assert_eq!((&back.body["origin"], &back.body["certificate"]["sha256"]), (&Value::from("generated"), &Value::from(after)));
}

#[test]
fn without_https_there_is_no_certificate_to_change() {
    let panel = Panel::new("alpha", "");
    assert_eq!(panel.get("/api/settings/certificate"), serde_json::json!({"enabled": false}));
    assert_eq!(panel.send("GET", "/api/settings/certificate/download", b"", false).code, 404);
    let refused = panel.post("/api/settings/certificate/self-signed", r#"{"renew": true}"#, false);
    assert_eq!((refused.code, &refused.body["code"]), (409, &Value::from("tls_off")));
}
