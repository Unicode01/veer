use std::sync::Arc;

use serde_json::Value;

use super::*;
use crate::api::{build_api_handlers, ApiHandlers};
use crate::api_read_only::{write_read_only_file, ReadOnlyMode, ReadOnlyRecord};
use crate::api_tls::setup_panel_tls;
use crate::host_backup::test_support::{Install, WEB_TOKEN};
use crate::host_restore::{last_host_restore, recover_pending_host_restore};
use crate::host_settings::ApiHost;
use crate::procmgr::ProcessManager;
use crate::web_auth::{new_web_auth, WebAuthOptions};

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

    fn send(&self, method: &str, path: &str, body: &[u8]) -> Answer {
        let mut r = Request::new(method, path, body.to_vec());
        r.host = "panel.example:8443".into();
        r.header.set("Authorization", &format!("Bearer {WEB_TOKEN}"));
        let mut w = ResponseWriter::for_request(&r);
        self.handlers.tcp.serve_http(&mut w, &mut r);
        Answer { code: w.code(), body: serde_json::from_slice(w.body()).unwrap_or(Value::Null), raw: w }
    }

    fn get(&self, path: &str) -> Value {
        let answer = self.send("GET", path, b"");
        assert_eq!(answer.code, 200, "{path}: {}", answer.raw.body_string());
        answer.body
    }

    fn post(&self, path: &str, body: &str) -> Answer {
        self.send("POST", path, body.as_bytes())
    }

    fn fetch(&self, url: &str) -> Vec<u8> {
        let answer = self.send("GET", url, b"");
        assert_eq!(answer.code, 200, "{}", answer.raw.body_string());
        let file = answer.raw.file_body().expect("sent from the file");
        let mut data = Vec::new();
        (&*file.file).read_to_end(&mut data).unwrap();
        assert_eq!(data.len() as u64, file.len);
        data
    }
}

#[test]
fn the_system_facts() {
    let panel = Panel::new("alpha", "");
    let facts = panel.get("/api/settings/system");
    assert_eq!(facts["rollback"]["present"], false);
    assert!(facts.get("administrator").is_none(), "{facts}");
    assert_eq!(facts["install_dir"], panel.install.host.base_dir.as_str());
    assert!(facts["version"].is_string() && facts["kernel_helper"]["name"] == "veer_kfuncs", "{facts}");
    std::fs::write(panel.install.path("veer.rollback"), b"old").unwrap();
    let facts = panel.send("GET", "/api/settings/system", b"").body;
    assert_eq!((&facts["rollback"]["present"], &facts["rollback"]["bytes"]), (&Value::from(true), &Value::from(3)));
    assert!(facts["rollback"]["saved_at"].as_str().unwrap().ends_with('Z'));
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
        assert_eq!(panel.send(method, path, b"").code, code, "{method} {path}");
    }
}

#[test]
fn an_export_is_downloaded_from_its_address() {
    let panel = Panel::new("alpha", "");
    let made = panel.post("/api/settings/backup/export", r#"{"include_secrets": false}"#);
    assert_eq!(made.code, 200, "{}", made.raw.body_string());
    let data = panel.fetch(made.body["url"].as_str().unwrap());
    assert_eq!(data.len() as i64, made.body["bytes"].as_i64().unwrap());
    let answer = panel.send("GET", made.body["url"].as_str().unwrap(), b"");
    assert!(answer.raw.result_header().get("Content-Disposition").contains(made.body["name"].as_str().unwrap()));

    // The keys take nothing more than the API key.
    let with_keys = panel.post("/api/settings/backup/export", r#"{"include_secrets": true}"#);
    assert_eq!(with_keys.code, 200);
    assert!(with_keys.body["name"].as_str().unwrap().contains("with-secrets"));
    // A new export takes the place of the one before.
    assert_eq!(panel.send("GET", made.body["url"].as_str().unwrap(), b"").code, 404);
    let left = std::fs::read_dir(panel.install.host.backup_dir()).unwrap().count();
    assert_eq!(left, 1);
    panel.settings.remove_leftovers();
    assert_eq!(std::fs::read_dir(panel.install.host.backup_dir()).unwrap().count(), 0);
}

#[test]
fn a_backup_is_looked_at_and_restored() {
    let source = Panel::new("source-marker", "");
    let made = source.post("/api/settings/backup/export", r#"{"include_secrets": true}"#);
    let archive = source.fetch(made.body["url"].as_str().unwrap());

    let mut panel = Panel::new("target", "");
    let upload = "/api/settings/backup/upload?name=home.tar.gz";
    let status = panel.send("POST", upload, &archive);
    assert_eq!(status.code, 200, "{}", status.raw.body_string());
    let candidate = &status.body["candidate"];
    assert_eq!((&candidate["file_name"], &candidate["includes_secrets"]), (&Value::from("home.tar.gz"), &Value::from(true)));
    assert_eq!(candidate["panel_access"]["available"], true);
    let rules = candidate["counts"].as_array().unwrap().iter().find(|count| count["name"] == "rules").unwrap().clone();
    assert_eq!((&rules["current"], &rules["backup"]), (&Value::from(1), &Value::from(1)));
    assert!(status.body["candidate"]["warnings"].as_array().unwrap().is_empty(), "{candidate}");

    let id = candidate["id"].as_str().unwrap().to_string();
    let body = |id: &str| format!(r#"{{"id": "{id}", "panel_access": false}}"#);
    let other = panel.post("/api/settings/backup/restore", &body("other"));
    assert_eq!((other.code, &other.body["code"]), (409, &Value::from("other_candidate")));
    let started = panel.post("/api/settings/backup/restore", &body(&id));
    assert_eq!(started.code, 200, "{}", started.raw.body_string());
    // Started by hand (a test): nobody would start it again.
    assert_eq!(started.body["restarting"], false);
    let status = panel.get("/api/settings/backup");
    assert_eq!((&status["pending"], &status["saved"][0]["name"]), (&Value::from(true), &started.body["safety_backup"]));
    assert!(status["candidate"].is_null());

    // A second one waits its turn; the first can be dropped and done again.
    assert_eq!(panel.send("DELETE", "/api/settings/backup/restore", b"").body["pending"], false);
    let status = panel.send("POST", upload, &archive);
    let id = status.body["candidate"]["id"].as_str().unwrap().to_string();
    assert_eq!(panel.post("/api/settings/backup/restore", &body(&id)).code, 200);

    let host = panel.install.host.clone();
    panel.install.close();
    recover_pending_host_restore(&host.database, &host.config_path).unwrap().expect("applied").confirm();
    assert_eq!(panel.install.state().0, "source-marker");
    assert_eq!(last_host_restore(&host).unwrap().outcome, "applied");
}

/// The backup's own panel settings are looked at before they come along:
/// what would shut out whoever restores them, or cannot be listened on.
#[test]
#[cfg_attr(not(feature = "net-api"), ignore = "this build has no network API (edition::NET_API)")]
fn panel_settings_that_would_lock_out_do_not_come_along() {
    let taken = std::net::TcpListener::bind("0.0.0.0:0").unwrap();
    let port = taken.local_addr().unwrap().port();
    let target = Panel::new("target", "\n  \"web_bind\": \"0.0.0.0\",");
    let source = Panel::new("source-marker", "");
    let config = source.install.host.config_path.clone();
    let look = |settings: &str| {
        std::fs::write(&config, format!("{{{settings}, \"api_key\": \"another-web-token-0000001\", \"plugins_dir\": \"plugins\"}}")).unwrap();
        let made = source.post("/api/settings/backup/export", r#"{"include_secrets": true}"#);
        let archive = source.fetch(made.body["url"].as_str().unwrap());
        let status = target.send("POST", "/api/settings/backup/upload", &archive);
        assert_eq!(status.code, 200, "{}", status.raw.body_string());
        status.body["candidate"].clone()
    };
    let restore = |id: &Value, access: bool| target.post("/api/settings/backup/restore", &serde_json::json!({"id": id, "panel_access": access}).to_string());

    // The panel is used from another host here.
    let candidate = look("\"web_port\": 8443");
    let access = &candidate["panel_access"];
    assert_eq!((&access["available"], &access["code"], &access["field"]), (&Value::from(false), &Value::from("lockout"), &Value::from("web_bind")), "{access}");
    let refused = restore(&candidate["id"], true);
    assert_eq!((refused.code, &refused.body["code"], &refused.body["field"]), (409, &Value::from("lockout"), &Value::from("web_bind")));
    assert_eq!(target.get("/api/settings/backup")["pending"], false);

    // The same goes for a name that stands for this host alone, as a host's own
    // often does; to the resolver of Unix "127.1" is one of 127.0.0.1.
    #[cfg(unix)]
    {
        let candidate = look("\"web_bind\": \"127.1\", \"web_port\": 8443");
        let access = &candidate["panel_access"];
        assert_eq!((&access["available"], &access["code"], &access["field"]), (&Value::from(false), &Value::from("lockout"), &Value::from("web_bind")), "{access}");
    }

    let candidate = look(&format!("\"web_bind\": \"0.0.0.0\", \"web_port\": {port}"));
    let access = &candidate["panel_access"];
    assert_eq!((&access["available"], &access["code"], &access["field"]), (&Value::from(false), &Value::from("port_in_use"), &Value::from("web_port")), "{access}");
    drop(taken);

    let candidate = look("\"web_bind\": \"0.0.0.0\", \"web_ui_enabled\": false");
    let access = &candidate["panel_access"];
    assert_eq!((&access["available"], &access["code"], &access["field"]), (&Value::from(false), &Value::from("lockout"), &Value::from("web_ui_enabled")), "{access}");

    // A name no one knows here is no port in use.
    let candidate = look("\"web_bind\": \"no such host\", \"web_port\": 8443");
    let access = &candidate["panel_access"];
    assert_eq!((&access["available"], &access["address_here"]), (&Value::from(true), &Value::from(false)), "{access}");

    // An address the LAN of the backup may bring back is only pointed out.
    let candidate = look("\"web_bind\": \"192.0.2.77\", \"web_port\": 8443, \"web_tls\": true");
    let access = &candidate["panel_access"];
    assert_eq!((&access["available"], &access["bind"], &access["port"]), (&Value::from(true), &Value::from("192.0.2.77"), &Value::from(8443)), "{access}");
    assert_eq!((&access["https"], &access["address_here"]), (&Value::from(true), &Value::from(false)), "{access}");
    assert_eq!(restore(&candidate["id"], true).code, 200);
}

#[test]
fn the_state_before_a_restore_can_come_back() {
    let panel = Panel::new("alpha", "");
    let made = panel.post("/api/settings/backup/export", r#"{"include_secrets": false}"#);
    let archive = panel.fetch(made.body["url"].as_str().unwrap());
    let status = panel.send("POST", "/api/settings/backup/upload", &archive);
    let id = status.body["candidate"]["id"].as_str().unwrap().to_string();
    let started = panel.post("/api/settings/backup/restore", &format!(r#"{{"id": "{id}"}}"#));
    let name = started.body["safety_backup"].as_str().unwrap().to_string();
    let saved = format!("/api/settings/backup/saved/{name}");
    let download = panel.send("POST", &format!("{saved}/download"), b"");
    assert!(!panel.fetch(download.body["url"].as_str().unwrap()).is_empty());
    let opened = panel.send("POST", &format!("{saved}/open"), b"");
    assert_eq!((opened.code, &opened.body["candidate"]["file_name"]), (200, &Value::from(name.as_str())));
    assert_eq!(panel.send("DELETE", "/api/settings/backup/upload", b"").body["candidate"], Value::Null);
    assert_eq!(panel.send("DELETE", &saved, b"").body["saved"], Value::Array(Vec::new()));
    assert_eq!(panel.send("DELETE", &saved, b"").code, 404);
    assert_eq!(panel.send("DELETE", "/api/settings/backup/saved/..%2Fconfig.json", b"").code, 404);
}

#[test]
fn a_file_that_is_no_backup_is_explained() {
    let panel = Panel::new("alpha", "");
    let refused = panel.send("POST", "/api/settings/backup/upload", b"hello");
    assert_eq!((refused.code, &refused.body["code"]), (422, &Value::from("invalid_backup")));
    assert!(panel.get("/api/settings/backup")["candidate"].is_null());
    let left = std::fs::read_dir(panel.install.host.backup_dir()).unwrap().count();
    assert_eq!(left, 0, "the upload is removed");
    let refused = panel.post("/api/settings/backup/restore", r#"{"id": "x"}"#);
    assert_eq!((refused.code, &refused.body["code"]), (409, &Value::from("no_candidate")));
}

#[test]
fn read_only_mode_leaves_looking_and_exporting() {
    let panel = Panel::new("alpha", "\n  \"web_tls\": true,");
    write_read_only_file(panel.mode.path(), &ReadOnlyRecord { enabled: true, changed_by: "test".into(), ..Default::default() }).unwrap();
    panel.mode.invalidate();
    for path in ["/api/settings/system", "/api/settings/backup", "/api/settings/certificate"] {
        // The certificate is the network API's (edition/tests.rs).
        if crate::edition::NET_API || !path.ends_with("certificate") {
            panel.get(path);
        }
    }
    assert_eq!(panel.post("/api/settings/backup/export", r#"{"include_secrets": false}"#).code, 200);
    for (method, path) in [
        ("POST", "/api/settings/backup/upload"),
        ("POST", "/api/settings/backup/restore"),
        ("DELETE", "/api/settings/backup/restore"),
        ("DELETE", "/api/settings/backup/saved/x"),
        ("PUT", "/api/settings/config"),
        ("POST", "/api/settings/config/check"),
        ("POST", "/api/settings/restart"),
    ] {
        assert_eq!(panel.send(method, path, b"{}").code, 423, "{method} {path}");
    }
    if crate::edition::NET_API {
        for path in ["/api/settings/certificate/upload", "/api/settings/certificate/self-signed"] {
            assert_eq!(panel.send("POST", path, b"{}").code, 423, "POST {path}");
        }
    }
    panel.get("/api/settings/config");
}

#[test]
#[cfg_attr(not(feature = "net-api"), ignore = "this build has no network API (edition::NET_API)")]
fn the_certificate_is_shown_checked_and_replaced() {
    let panel = Panel::new("alpha", "\n  \"web_tls\": true,");
    let status = panel.get("/api/settings/certificate");
    assert_eq!((&status["enabled"], &status["origin"]), (&Value::from(true), &Value::from("generated")));
    let before = status["certificate"]["sha256"].as_str().unwrap().to_string();
    assert!(status["certificate"]["self_signed"] == true && status["certificate"]["key_type"] == "ECDSA P-384", "{status}");
    let download = panel.send("GET", "/api/settings/certificate/download", b"");
    let pem = download.raw.body_string();
    assert!(pem.starts_with("-----BEGIN CERTIFICATE-----") && !pem.contains("PRIVATE"));
    assert!(download.raw.result_header().get("Content-Disposition").ends_with(".crt\""));

    let renewed = panel.post("/api/settings/certificate/self-signed", r#"{"renew": true}"#);
    let after = renewed.body["certificate"]["sha256"].as_str().unwrap().to_string();
    assert!(renewed.code == 200 && after != before);

    let now = GoTime::now().unix_sec();
    let names = crate::api_tls::PanelCertificateNameSet { dns: vec!["panel.example".into()], ips: Vec::new() };
    let (cert, key) = crate::api_tls::x509::generate_self_signed("panel.example", &names, now - 3600, now + 90 * 86400).unwrap();
    let pair = |cert: &[u8], key: &[u8]| serde_json::json!({"certificate": String::from_utf8_lossy(cert), "private_key": String::from_utf8_lossy(key)}).to_string();
    let checked = panel.post("/api/settings/certificate/check", &pair(&cert, &key));
    assert_eq!((checked.code, &checked.body["covers_host"], &checked.body["current"]), (200, &Value::from(true), &Value::from(false)));
    assert_eq!(panel.get("/api/settings/certificate")["certificate"]["sha256"], after.as_str(), "a check changes nothing");
    let refused = panel.post("/api/settings/certificate/upload", &pair(&cert, b"nothing"));
    assert_eq!((refused.code, &refused.body["code"]), (422, &Value::from("key_pem")));
    let installed = panel.post("/api/settings/certificate/upload", &pair(&cert, &key));
    assert_eq!((installed.code, &installed.body["origin"]), (200, &Value::from("uploaded")));
    assert_eq!(installed.body["certificate"]["sha256"], checked.body["sha256"]);
    let back = panel.post("/api/settings/certificate/self-signed", r#"{"renew": false}"#);
    assert_eq!((&back.body["origin"], &back.body["certificate"]["sha256"]), (&Value::from("generated"), &Value::from(after)));
}

#[test]
#[cfg_attr(not(feature = "net-api"), ignore = "this build has no network API (edition::NET_API)")]
fn without_https_there_is_no_certificate_to_change() {
    let panel = Panel::new("alpha", "");
    assert_eq!(panel.get("/api/settings/certificate"), serde_json::json!({"enabled": false}));
    assert_eq!(panel.send("GET", "/api/settings/certificate/download", b"").code, 404);
    let refused = panel.post("/api/settings/certificate/self-signed", r#"{"renew": true}"#);
    assert_eq!((refused.code, &refused.body["code"]), (409, &Value::from("tls_off")));
}

fn field<'a>(config: &'a Value, key: &str) -> &'a Value {
    config["fields"].as_array().unwrap().iter().find(|field| field["key"] == key).unwrap_or_else(|| panic!("{key} in {config}"))
}

fn change(revision: &Value, changes: Value) -> String {
    serde_json::json!({ "revision": revision, "changes": changes }).to_string()
}

/// With either Veer would end each start before the panel answers, and the
/// service manager would start it again without end.
#[test]
#[cfg_attr(not(feature = "net-api"), ignore = "this build has no network API (edition::NET_API)")]
fn a_port_in_use_and_a_certificate_that_is_gone_are_refused_before_the_restart() {
    let panel = Panel::new("alpha", "\n  \"web_bind\": \"0.0.0.0\",\n  \"web_tls\": false,\n  \"web_tls_cert_file\": \"own/cert.pem\",\n  \"web_tls_key_file\": \"own/key.pem\",");
    let path = panel.install.host.config_path.clone();
    let before = std::fs::read(&path).unwrap();
    let refused = |changes: Value, code: &str, key: &str| {
        for (method, route) in [("POST", "/api/settings/config/check"), ("PUT", "/api/settings/config")] {
            let answer = panel.send(method, route, change(&Value::Null, changes.clone()).as_bytes());
            assert_eq!((answer.code, answer.body["code"].as_str(), answer.body["field"].as_str()), (422, Some(code), Some(key)), "{method} {changes}: {}", answer.raw.body_string());
            assert_eq!(std::fs::read(&path).unwrap(), before);
        }
    };
    let saved = |changes: Value| {
        let answer = panel.send("PUT", "/api/settings/config", change(&Value::Null, changes.clone()).as_bytes());
        assert_eq!(answer.code, 200, "{changes}: {}", answer.raw.body_string());
    };

    let taken = std::net::TcpListener::bind("0.0.0.0:0").unwrap();
    let port = taken.local_addr().unwrap().port();
    refused(serde_json::json!({ "web_port": port }), "port_in_use", "web_port");
    refused(serde_json::json!({ "web_tls": true }), "certificate_unreadable", "web_tls");
    let own = std::path::PathBuf::from(panel.install.path("own"));
    std::fs::create_dir_all(&own).unwrap();
    std::fs::write(own.join("cert.pem"), "no certificate").unwrap();
    std::fs::write(own.join("key.pem"), "no key").unwrap();
    refused(serde_json::json!({ "web_tls": true }), "certificate_unreadable", "web_tls");

    // Other settings are changed all the same, and these once it is mended.
    saved(serde_json::json!({"tags": ["edge"]}));
    let now = GoTime::now().unix_sec();
    let names = crate::api_tls::PanelCertificateNameSet { dns: vec!["panel.example".into()], ips: Vec::new() };
    let (cert, key) = crate::api_tls::x509::generate_self_signed("panel.example", &names, now - 3600, now + 86400).unwrap();
    std::fs::write(own.join("cert.pem"), cert).unwrap();
    std::fs::write(own.join("key.pem"), key).unwrap();
    drop(taken);
    saved(serde_json::json!({"web_port": port, "web_tls": true}));
}

#[test]
fn config_json_is_read_checked_and_saved() {
    // The test request comes from another host, to a panel on every address.
    let panel = Panel::new("alpha", "\n  \"web_bind\": \"0.0.0.0\",\n  \"unknown_setting\": {\"kept\": [1, 2]},");
    let path = panel.install.host.config_path.clone();
    let config = panel.get("/api/settings/config");
    let text = config.to_string();
    assert!(!text.contains("api_key") && !text.contains(WEB_TOKEN), "no keys: {text}");
    let port = field(&config, "web_port");
    assert_eq!((&port["value"], &port["default"], &port["set"], &port["apply"], &port["pending"]), (&Value::from(8443), &Value::from(8080), &Value::from(true), &Value::from("restart"), &Value::from(false)));
    assert_eq!((&field(&config, "tags")["apply"], &field(&config, "kernel_flows_map_limit")["auto"]), (&Value::from("live"), &Value::from(true)));
    assert_eq!(field(&config, "web_ui_enabled")["locked"], true);
    // Settings left to Veer say what that comes to; the others have no such thing.
    for key in ["kernel_rules_map_limit", "kernel_flows_map_limit", "kernel_nat_ports_map_limit", "kernel_tcp_established_idle_timeout_seconds", "max_workers"] {
        let field = field(&config, key);
        let available = field["available"] != false;
        assert_eq!(field["auto_value"].as_i64().is_some_and(|n| n > 1), available, "{field}");
    }
    // A test has no kernel dataplane.
    assert_eq!(field(&config, "default_engine")["auto_value"].as_str(), crate::edition::USERSPACE_FORWARD.then_some("userspace"));
    assert!(port.get("auto_value").is_none(), "{port}");
    assert_eq!(field(&config, "experimental_features.bridge_xdp")["value"], false);
    assert_eq!(config["restart"]["available"], false, "no service manager in a test");

    // A check writes nothing.
    let before = std::fs::read(&path).unwrap();
    let free = std::net::TcpListener::bind("0.0.0.0:0").unwrap().local_addr().unwrap().port();
    let checked = panel.post("/api/settings/config/check", &change(&config["revision"], serde_json::json!({"web_port": free})));
    assert_eq!((checked.code, &checked.body["ok"]), (200, &Value::from(true)), "{}", checked.raw.body_string());
    assert_eq!(std::fs::read(&path).unwrap(), before);

    let saved = panel.send("PUT", "/api/settings/config", change(&config["revision"], serde_json::json!({
        "web_port": free, "tags": ["edge", "lab"], "web_session_idle_minutes": 5, "plugins_resource_limits.control_pids": 80,
    })).as_bytes());
    assert_eq!(saved.code, 200, "{}", saved.raw.body_string());
    let written = std::fs::read_to_string(&path).unwrap();
    assert!(written.contains(&format!("\"web_port\": {free}")) && written.contains(&format!("\"api_key\": \"{WEB_TOKEN}\"")), "{written}");
    assert!(written.contains("\"unknown_setting\": {\"kept\": [1, 2]}"), "{written}");
    assert!(written.contains("\"plugins_resource_limits\": {\"control_pids\":80}"), "{written}");
    let config = saved.body;
    assert_eq!(config["pending_restart"], serde_json::json!(["web_port", "plugins_resource_limits.control_pids"]), "the live ones apply at once");
    assert_eq!((&field(&config, "web_port")["pending"], &field(&config, "tags")["pending"]), (&Value::from(true), &Value::from(false)));
    assert_eq!(panel.get("/api/tags"), serde_json::json!(["edge", "lab"]));

    // The file changed since the page read it.
    let stale = panel.send("PUT", "/api/settings/config", change(&Value::from("0000000000000000"), serde_json::json!({"web_port": 8080})).as_bytes());
    assert_eq!((stale.code, &stale.body["code"]), (409, &Value::from("changed")));
    let revision = &config["revision"];
    for (changes, code, status, key) in [
        (serde_json::json!({"web_port": 70000}), "invalid_value", 422, "web_port"),
        (serde_json::json!({"api_key": "x"}), "unknown_field", 400, "api_key"),
        (serde_json::json!({"web_ui_enabled": false}), "locked", 403, "web_ui_enabled"),
        (serde_json::json!({"kernel_nat_port_min": 40000, "kernel_nat_port_max": 30000}), "invalid_config", 422, ""),
        (serde_json::json!({"web_auth_realms": ["system"]}), "lockout", 409, "web_auth_realms"),
        (serde_json::json!({"web_bind": "127.0.0.1"}), "lockout", 409, "web_bind"),
    ] {
        let refused = panel.send("PUT", "/api/settings/config", change(revision, changes.clone()).as_bytes());
        assert_eq!((refused.code, refused.body["code"].as_str(), refused.body["field"].as_str()), (status, Some(code), Some(key)), "{changes}: {}", refused.raw.body_string());
    }
    assert_eq!(std::fs::read_to_string(&path).unwrap(), written, "nothing refused was written");
    // Back to the default: the setting leaves the file.
    let reset = panel.send("PUT", "/api/settings/config", change(revision, serde_json::json!({"tags": null})).as_bytes());
    assert_eq!(reset.code, 200, "{}", reset.raw.body_string());
    assert!(!std::fs::read_to_string(&path).unwrap().contains("\"tags\""));
    assert_eq!(panel.get("/api/tags"), serde_json::json!([]));
    let restart = panel.post("/api/settings/restart", "{}");
    assert_eq!((restart.code, &restart.body["code"]), (409, &Value::from("no_service_manager")));
}
