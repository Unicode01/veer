use std::sync::Arc;

use super::*;
use crate::api_tls::x509::{generate_self_signed_on, CertificateNames, P256, P384};
use crate::api_tls::{panel_tls_paths, setup_panel_tls};
use crate::plugin_control_runtime::test_support::TempDir;

const DAY: i64 = 24 * 3600;

fn names(host: &str) -> CertificateNames {
    CertificateNames { dns: vec![host.into()], ips: vec!["192.0.2.7".parse().unwrap()] }
}

fn now() -> i64 {
    GoTime::now().unix_sec()
}

fn made(host: &str) -> (Vec<u8>, Vec<u8>) {
    generate_self_signed_on(&P384, host, &names(host), now() - DAY, now() + 90 * DAY).unwrap()
}

struct Panel {
    _dir: TempDir,
    base: String,
    config: String,
    cfg: Config,
    panel: PanelTls,
}

impl Panel {
    fn new(config: &str) -> Panel {
        let dir = TempDir::new();
        let base = dir.0.to_string_lossy().into_owned();
        let path = veer_gocompat::filepath::join(&[&base, "config.json"]);
        std::fs::write(&path, config).unwrap();
        let cfg = load_config_data(config.as_bytes()).unwrap();
        let panel = setup_panel_tls(Some(&cfg), &base).unwrap();
        Panel { _dir: dir, base, config: path, cfg, panel }
    }

    fn store(&self) -> CertificateStore<'_> {
        CertificateStore { base_dir: &self.base, config_path: &self.config }
    }

    fn config_text(&self) -> String {
        std::fs::read_to_string(&self.config).unwrap()
    }

    fn tls_files(&self) -> Vec<String> {
        let dir = resolve_panel_tls_path(&self.base, PANEL_TLS_DIR_NAME);
        let mut names: Vec<String> = std::fs::read_dir(dir).unwrap().map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned()).collect();
        names.sort();
        names
    }
}

const CONFIG: &str = "{\n  \"web_port\": 8443,\n  \"web_token\": \"test-token-for-this-unit\",\n  \"web_tls\": true\n}\n";

fn code(cert: &[u8], key: &[u8]) -> &'static str {
    check_certificate(cert, key, now()).unwrap_err().code
}

#[test]
fn an_uploaded_certificate_is_served_and_survives_a_restart() {
    let p = Panel::new(CONFIG);
    let generated = p.panel.fingerprint();
    assert_eq!(certificate_origin(&p.panel, &p.base), CertificateOrigin::Generated);
    let (cert, key) = made("panel.example");
    p.store().install(&p.panel, &cert, &key).unwrap();
    let served = p.panel.fingerprint();
    assert!(served != generated && p.panel.covers_host("panel.example") && !p.panel.self_signed());
    assert_eq!(certificate_origin(&p.panel, &p.base), CertificateOrigin::Uploaded);
    assert!(p.config_text().starts_with(CONFIG.trim_end_matches("\n}\n")) && p.config_text().contains("\"web_tls_cert_file\": \"tls/uploaded-"), "{}", p.config_text());
    let again = setup_panel_tls(Some(&load_config_data(p.config_text().as_bytes()).unwrap()), &p.base).unwrap();
    assert_eq!(again.fingerprint(), served);
    // The next one replaces it on disk too.
    let (cert, key) = made("other.example");
    p.store().install(&p.panel, &cert, &key).unwrap();
    assert!(p.panel.covers_host("other.example"));
    let files = p.tls_files();
    assert_eq!(files.len(), 4, "{files:?}");
    // Back to the one Veer made, which is still valid.
    p.store().use_self_signed(&p.panel, &p.cfg, false).unwrap();
    assert_eq!(p.panel.fingerprint(), generated);
    assert_eq!(p.config_text(), CONFIG);
    assert_eq!(p.tls_files(), ["panel.crt", "panel.key"]);
}

#[test]
fn renewing_makes_a_new_self_signed_certificate() {
    let p = Panel::new(CONFIG);
    let before = p.panel.fingerprint();
    let pair = p.store().use_self_signed(&p.panel, &p.cfg, true).unwrap();
    assert_ne!(p.panel.fingerprint(), before);
    assert!(pair.leaf.is_self_signed() && pair.leaf.issuer_organization == "Veer");
    let (path, _) = panel_tls_paths(&p.base);
    assert_eq!(crate::api_tls::panel_certificate_file_fingerprint(&path).unwrap().0, p.panel.fingerprint());
    assert_eq!(p.config_text(), CONFIG, "config.json is not touched");
}

#[test]
fn what_no_browser_could_use_is_refused() {
    let (cert, key) = made("panel.example");
    let (other_cert, other_key) = made("panel.example");
    let at = |from: i64, to: i64| generate_self_signed_on(&P384, "x", &names("x.example"), now() + from, now() + to).unwrap();
    assert_eq!(code(&cert, &other_key), "key_mismatch");
    assert_eq!(code(&key, &cert), "switched");
    assert_eq!(code(b"hello", &key), "certificate_pem");
    assert_eq!(code(&cert, b"hello"), "key_pem");
    assert_eq!(code(&cert, b"-----BEGIN ENCRYPTED PRIVATE KEY-----\nAA==\n-----END ENCRYPTED PRIVATE KEY-----\n"), "key_encrypted");
    assert_eq!(code(&cert, b"-----BEGIN PRIVATE KEY-----\nAA==\n-----END PRIVATE KEY-----\n"), "key_unsupported");
    assert_eq!(code(&vec![b'a'; PANEL_PEM_MAX_BYTES + 1], &key), "too_large");
    let (expired, expired_key) = at(-10 * DAY, -DAY);
    assert_eq!(code(&expired, &expired_key), "expired");
    let (early, early_key) = at(DAY, 2 * DAY);
    assert_eq!(code(&early, &early_key), "not_yet_valid");
    let (nameless, nameless_key) = generate_self_signed_on(&P384, "x", &CertificateNames::default(), now() - DAY, now() + DAY).unwrap();
    assert_eq!(code(&nameless, &nameless_key), "no_names");
    // A refused pair changes nothing.
    let p = Panel::new(CONFIG);
    let before = p.panel.fingerprint();
    assert!(p.store().install(&p.panel, &other_cert, &key).is_err());
    assert_eq!((p.panel.fingerprint(), p.config_text()), (before, CONFIG.to_string()));
    assert_eq!(p.tls_files(), ["panel.crt", "panel.key"]);
}

#[test]
fn warnings_say_what_to_look_at() {
    let pair = |curve, until: i64| {
        let (cert, key) = generate_self_signed_on(curve, "x", &names("x.example"), now() - DAY, now() + until).unwrap();
        check_certificate(&cert, &key, now()).unwrap()
    };
    assert!(certificate_warnings(&pair(&P384, 90 * DAY), now()).is_empty());
    assert_eq!(certificate_warnings(&pair(&P256, 10 * DAY), now()), ["expires_soon", "p256_key"]);
    assert_eq!(certificate_warnings(&pair(&P384, 90 * DAY), now() + 100 * DAY), ["expired"]);
    // A chain whose second certificate did not issue the first.
    let (mut cert, key) = made("panel.example");
    cert.extend(made("stranger.example").0);
    let pair = check_certificate(&cert, &key, now()).unwrap();
    assert_eq!(certificate_warnings(&pair, now()), ["chain_order"]);
    assert_eq!(certificate_chain_pem(&pair), cert);
}

#[test]
fn files_kept_by_others_are_left_alone() {
    let dir = TempDir::new();
    let (cert, key) = made("panel.example");
    let path = |name: &str| dir.0.join(name).to_string_lossy().replace('\\', "/");
    std::fs::write(path("site.crt"), &cert).unwrap();
    std::fs::write(path("site.key"), &key).unwrap();
    let config = format!("{{\"web_port\": 8443, \"web_token\": \"test-token-for-this-unit\", \"web_tls\": true, \"web_tls_cert_file\": \"{}\", \"web_tls_key_file\": \"{}\"}}", path("site.crt"), path("site.key"));
    let p = Panel::new(&config);
    assert_eq!(certificate_origin(&p.panel, &p.base), CertificateOrigin::Files);
    let panel = Arc::new(p.panel);
    let store = CertificateStore { base_dir: &p.base, config_path: &p.config };
    store.use_self_signed(&panel, &p.cfg, false).unwrap();
    assert!(panel.self_signed() && std::path::Path::new(&path("site.key")).is_file());
    assert!(!std::fs::read_to_string(&p.config).unwrap().contains("web_tls_cert_file"));
}
