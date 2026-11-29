//! Port of api_tls_test.go's certificate tests. The listener tests are in
//! api_listener/tests.rs, TestFindPanelRelayForward in panel_relay.rs, and
//! TestTLSCLIFingerprintAndRegenerate goes with tls_cli.go (coordinator).

use std::sync::Arc;

use veer_gocompat::time::{GoDuration, GoTime};

use super::*;
use crate::db::test_support::TempDir;

const TLS_TEST_TOKEN: &str = "0123456789abcdefghijklmnopqrstuv";

fn write_tls_test_config(dir: &TempDir, extra: &str) -> String {
    let path = dir.join("config.json");
    std::fs::write(&path, format!("{{\"web_bind\":\"127.0.0.1\",\"web_port\":8080,\"web_token\":\"{TLS_TEST_TOKEN}\"{extra}}}")).unwrap();
    path
}

fn base(dir: &TempDir) -> String {
    dir.0.to_string_lossy().into_owned()
}

fn tls_on() -> Config {
    Config { web_tls_setting: Some(Box::new(true)), ..Default::default() }
}

// TestWebTLSConfigDefaultsOffForConfigsWithoutIt.
#[test]
fn web_tls_config_defaults_off_for_configs_without_it() {
    let dir = TempDir::new();
    let cfg = crate::config::load_config(&write_tls_test_config(&dir, "")).unwrap();
    assert!(!cfg.web_tls_enabled(), "a config without web_tls serves HTTPS");
    let cfg = crate::config::load_config(&write_tls_test_config(&dir, ",\"web_tls\":true")).unwrap();
    assert!(cfg.web_tls_enabled());
    let err = crate::config::load_config(&write_tls_test_config(&dir, ",\"web_tls\":true,\"web_tls_cert_file\":\"panel.pem\"")).unwrap_err();
    assert!(format!("{err:#}").contains("set together"), "{err:#}");
}

// TestPanelSelfSignedCertificatePersists.
#[test]
fn panel_self_signed_certificate_persists() {
    let dir = TempDir::new();
    let cfg = tls_on();
    let first = setup_panel_tls(Some(&cfg), &base(&dir)).unwrap();
    let second = setup_panel_tls(Some(&cfg), &base(&dir)).unwrap();
    assert!(first.self_signed && !first.fingerprint.is_empty() && first.fingerprint == second.fingerprint);
    let (cert_path, key_path) = panel_tls_paths(&base(&dir));
    let (fingerprint, leaf) = panel_certificate_file_fingerprint(&cert_path).unwrap();
    assert_eq!(fingerprint, first.fingerprint);
    let ips: Vec<String> = leaf.ip_addresses.iter().map(veer_sys::goip::ip_string).collect();
    assert!(leaf.dns_names.iter().any(|n| n == "localhost") && ips.contains(&"127.0.0.1".to_string()) && ips.contains(&"::1".to_string()), "{leaf:?}");
    assert!(leaf.not_after >= GoTime::now().add(GoDuration::HOUR * 24 * 365 * 9).unix_sec());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&key_path).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(std::fs::metadata(&cert_path).unwrap().permissions().mode() & 0o777, 0o644);
    }
    let _ = key_path;
    assert!(fingerprint.len() == 95 && fingerprint.chars().all(|c| c == ':' || c.is_ascii_hexdigit() && !c.is_ascii_lowercase()));
}

// TestPanelSelfSignedCertificateReplacedWhenExpiredOrBroken.
#[test]
fn panel_self_signed_certificate_replaced_when_expired_or_broken() {
    let dir = TempDir::new();
    let (cert_path, key_path) = panel_tls_paths(&base(&dir));
    let names = panel_certificate_names(None);
    let old = write_self_signed_panel_certificate(&cert_path, &key_path, &names, &GoTime::now().add(-(GoDuration::HOUR * 24 * 365 * 11))).unwrap();
    let (cert, created) = load_or_create_self_signed_panel_certificate(&cert_path, &key_path, &names, &GoTime::now()).unwrap();
    assert!(created && cert.chain[0] != old.chain[0], "expired certificate: want a new one");
    std::fs::write(&cert_path, "not a certificate").unwrap();
    let (_, created) = load_or_create_self_signed_panel_certificate(&cert_path, &key_path, &names, &GoTime::now()).unwrap();
    assert!(created, "broken certificate: want a new one");
    let (_, created) = load_or_create_self_signed_panel_certificate(&cert_path, &key_path, &names, &GoTime::now()).unwrap();
    assert!(!created, "valid certificate: want it kept");
}

// TestPanelConfiguredCertificateReloads.
#[test]
fn panel_configured_certificate_reloads() {
    let dir = TempDir::new();
    let cert_file = dir.join("fullchain.pem");
    let key_file = dir.join("privkey.pem");
    let first = write_self_signed_panel_certificate(&cert_file, &key_file, &panel_certificate_names(None), &GoTime::now()).unwrap();
    let cfg = Config {
        web_tls_cert_file: "fullchain.pem".into(),
        web_tls_key_file: "privkey.pem".into(),
        ..tls_on()
    };
    let panel = setup_panel_tls(Some(&cfg), &base(&dir)).unwrap();
    assert!(!panel.self_signed && panel.fingerprint == panel_certificate_fingerprint(&first.chain[0]));

    let now = Arc::new(Mutex::new(GoTime::now()));
    let clock = Arc::clone(&now);
    let source = ReloadingPanelCertificate::new(&cert_file, &key_file, Arc::new(move || clock.lock().clone()));
    source.load().unwrap();
    // A different size or mtime: Go's renewal is noticed by its stamp.
    std::thread::sleep(std::time::Duration::from_millis(20));
    let renewed = write_self_signed_panel_certificate(&cert_file, &key_file, &panel_certificate_names(None), &GoTime::now()).unwrap();
    assert_eq!(source.get().unwrap().chain[0], first.chain[0], "reloaded before the gap");
    let later = now.lock().add(PANEL_TLS_RELOAD_GAP);
    *now.lock() = later;
    assert_eq!(source.get().unwrap().chain[0], renewed.chain[0], "renewed certificate was not picked up");
    std::fs::write(&cert_file, "half written").unwrap();
    let later = now.lock().add(PANEL_TLS_RELOAD_GAP);
    *now.lock() = later;
    assert_eq!(source.get().unwrap().chain[0], renewed.chain[0], "broken renewal: want the previous certificate kept");
}

#[test]
fn panel_covers_its_names_only() {
    let dir = TempDir::new();
    let cfg = Config { web_bind: "0.0.0.0".into(), ..tls_on() };
    let panel = setup_panel_tls(Some(&cfg), &base(&dir)).unwrap();
    assert!(panel.covers_host("localhost") && panel.covers_host("127.0.0.1") && panel.covers_host("::1"));
    assert!(!panel.covers_host("evil.example") && !panel.covers_host("") && !panel.covers_host("0.0.0.0"));
    let names = panel_certificate_names(Some(&Config { web_bind: "Panel.Example.".into(), ..Default::default() }));
    assert_eq!(&names.dns[..1], &["localhost".to_string()]);
    assert!(names.dns.contains(&"panel.example".to_string()));
    assert!(names.ips.iter().all(|ip| !veer_sys::goip::is_link_local_unicast(ip) && !veer_sys::goip::is_unspecified(ip)));
}

#[test]
fn missing_and_mismatched_files_are_reported_like_go() {
    let dir = TempDir::new();
    let (cert_path, key_path) = panel_tls_paths(&base(&dir));
    let err = load_x509_key_pair(&cert_path, &key_path).unwrap_err();
    assert!(format!("{err:#}").starts_with(&format!("open {cert_path}: ")), "{err:#}");
    let cfg = Config { web_tls_cert_file: "missing.pem".into(), web_tls_key_file: "missing.key".into(), ..tls_on() };
    let err = setup_panel_tls(Some(&cfg), &base(&dir)).unwrap_err();
    assert!(format!("{err:#}").starts_with("web TLS file: stat "), "{err:#}");
}
