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
    assert!(first.self_signed() && !first.fingerprint().is_empty() && first.fingerprint() == second.fingerprint());
    let (cert_path, key_path) = panel_tls_paths(&base(&dir));
    let (fingerprint, leaf) = panel_certificate_file_fingerprint(&cert_path).unwrap();
    assert_eq!(fingerprint, first.fingerprint());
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
    assert!(!panel.self_signed() && panel.fingerprint() == panel_certificate_fingerprint(&first.chain[0]));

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

/// One in-memory handshake of `client` with the panel: the group both
/// sides agreed on and whether it took a HelloRetryRequest, or the error.
fn panel_handshake(panel: &PanelTls, client: Arc<rustls::ClientConfig>) -> Result<(rustls::NamedGroup, bool), rustls::Error> {
    let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
    let mut server = rustls::ServerConnection::new(Arc::clone(&panel.config)).unwrap();
    let mut client = rustls::ClientConnection::new(client, name).unwrap();
    for _ in 0..16 {
        let mut flight = Vec::new();
        while client.wants_write() {
            client.write_tls(&mut flight).unwrap();
        }
        if !flight.is_empty() {
            server.read_tls(&mut flight.as_slice()).unwrap();
            server.process_new_packets()?;
        }
        let mut flight = Vec::new();
        while server.wants_write() {
            server.write_tls(&mut flight).unwrap();
        }
        if !flight.is_empty() {
            client.read_tls(&mut flight.as_slice()).unwrap();
            client.process_new_packets()?;
        }
        if !client.is_handshaking() && !server.is_handshaking() {
            let group = server.negotiated_key_exchange_group().unwrap().name();
            assert_eq!(client.negotiated_key_exchange_group().map(|g| g.name()), Some(group));
            let retried = client.handshake_kind() == Some(rustls::HandshakeKind::FullWithHelloRetryRequest);
            return Ok((group, retried));
        }
    }
    panic!("handshake did not finish");
}

fn client_with(groups: Vec<&'static dyn rustls::crypto::SupportedKxGroup>, versions: &[&'static rustls::SupportedProtocolVersion]) -> Arc<rustls::ClientConfig> {
    let provider = rustls::crypto::CryptoProvider { kx_groups: groups, ..rustls::crypto::ring::default_provider() };
    crate::gohttp::testclient::insecure_client_config_with(provider, versions, &[b"http/1.1"])
}

#[test]
fn panel_key_exchange_is_hybrid_or_p384() {
    use rustls::crypto::ring::kx_group::{SECP256R1, SECP384R1, X25519};
    use rustls::NamedGroup;
    let dir = TempDir::new();
    let panel = setup_panel_tls(Some(&tls_on()), &base(&dir)).unwrap();
    let tls13: &[&'static rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13];
    let tls12: &[&'static rustls::SupportedProtocolVersion] = &[&rustls::version::TLS12];
    // A browser's list: the hybrid first, its X25519 half shared.
    let got = panel_handshake(&panel, client_with(vec![kx::X25519MLKEM768, X25519, SECP256R1, SECP384R1], rustls::DEFAULT_VERSIONS)).unwrap();
    assert_eq!(got, (NamedGroup::X25519MLKEM768, false));
    assert_eq!(panel_handshake(&panel, client_with(vec![kx::X25519MLKEM768], tls13)).unwrap(), (NamedGroup::X25519MLKEM768, false));
    // Without the hybrid: P-384, after a retry when the client guessed X25519.
    assert_eq!(panel_handshake(&panel, client_with(vec![X25519, SECP256R1, SECP384R1], tls13)).unwrap(), (NamedGroup::secp384r1, true));
    assert_eq!(panel_handshake(&panel, client_with(vec![SECP384R1], tls13)).unwrap(), (NamedGroup::secp384r1, false));
    assert_eq!(panel_handshake(&panel, client_with(vec![kx::X25519MLKEM768, X25519, SECP384R1], tls12)).unwrap(), (NamedGroup::secp384r1, false));
    // X25519 or P-256 alone is no longer enough.
    for groups in [vec![X25519], vec![SECP256R1], vec![X25519, SECP256R1]] {
        assert!(panel_handshake(&panel, client_with(groups, rustls::DEFAULT_VERSIONS)).is_err());
    }
    // The test clients of the other suites (ring's default groups) still connect.
    let got = panel_handshake(&panel, crate::gohttp::testclient::insecure_client_config(&[b"h2"])).unwrap();
    assert_eq!(got.0, NamedGroup::secp384r1);
}

#[test]
fn old_p256_self_signed_certificate_is_kept_until_regenerated() {
    let dir = TempDir::new();
    let (cert_path, key_path) = panel_tls_paths(&base(&dir));
    let names = panel_certificate_names(None);
    let now = GoTime::now();
    let (cert_pem, key_pem) = x509::generate_self_signed_on(
        &x509::P256,
        "Veer panel",
        &names,
        now.add(-PANEL_TLS_BACKDATE).unix_sec(),
        now.add(PANEL_TLS_VALIDITY).unix_sec(),
    )
    .unwrap();
    veer_gocompat::os::mkdir_all(&path_dir(&cert_path), 0o700).unwrap();
    write_panel_tls_file(&key_path, &key_pem, 0o600).unwrap();
    write_panel_tls_file(&cert_path, &cert_pem, 0o644).unwrap();
    let old = setup_panel_tls(Some(&tls_on()), &base(&dir)).unwrap();
    let (fingerprint, leaf) = panel_certificate_file_fingerprint(&cert_path).unwrap();
    assert!(leaf.has_p256_key() && old.fingerprint() == fingerprint, "an existing P-256 certificate must be kept");
    // It is served with the new key exchange.
    assert_eq!(panel_handshake(&old, crate::gohttp::testclient::insecure_client_config(&[b"h2"])).unwrap().0, rustls::NamedGroup::secp384r1);
    // As a configured certificate it is noted; a P-384 one is not.
    let old_pair = load_x509_key_pair(&cert_path, &key_path).unwrap();
    assert!(p256_chain_note(&old_pair).is_some_and(|note| note.starts_with("its own key is ECDSA P-256")));
    let mut chained = old_pair.clone();
    chained.chain = vec![old_pair.chain[0].clone(), old_pair.chain[0].clone()];
    assert!(p256_chain_note(&chained).is_some_and(|note| note.starts_with("an issuing CA certificate") && note.contains("; its own key")));
    // `veer tls regenerate` writes a P-384 one.
    let renewed = write_self_signed_panel_certificate(&cert_path, &key_path, &names, &GoTime::now()).unwrap();
    assert_eq!(p256_chain_note(&renewed), None);
    assert_eq!(renewed.leaf.public_key_name(), "ECDSA P-384");
    let new = setup_panel_tls(Some(&tls_on()), &base(&dir)).unwrap();
    assert!(new.fingerprint() != old.fingerprint() && new.fingerprint() == panel_certificate_fingerprint(&renewed.chain[0]));
}

/// Go's crypto/tls (1.24 or later) against the panel: the Go program of
/// tests/gocompat/tls_kx_interop.go.txt, built and named by
/// VEER_TEST_TLS_KX_GO, connects as a client with several curve lists,
/// then serves this panel's own certificate files (Go reading Rust's P-384
/// key is what a rollback to v0.4.2 does) to a Rust client that offers
/// only X25519MLKEM768. Run with --ignored on Windows or Linux:
///   go build -o $TMP/tls-kx-interop tls_kx_interop.go   (the .txt copied to .go)
///   VEER_TEST_TLS_KX_GO=$TMP/tls-kx-interop cargo test ... riir_panel_tls_kx_interop -- --ignored
#[test]
#[ignore = "needs VEER_TEST_TLS_KX_GO (tests/gocompat/tls_kx_interop.go.txt)"]
fn riir_panel_tls_kx_interop() {
    use std::io::{BufRead, BufReader, Write};
    let go = std::env::var("VEER_TEST_TLS_KX_GO").unwrap_or_default();
    if go.is_empty() {
        eprintln!("set VEER_TEST_TLS_KX_GO to a build of tests/gocompat/tls_kx_interop.go.txt");
        return;
    }
    let dir = TempDir::new();
    let panel = setup_panel_tls(Some(&tls_on()), &base(&dir)).unwrap();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let config = Arc::clone(&panel.config);
    std::thread::spawn(move || {
        for tcp in listener.incoming() {
            let Ok(tcp) = tcp else { continue };
            let config = Arc::clone(&config);
            std::thread::spawn(move || {
                let mut tls = rustls::StreamOwned::new(rustls::ServerConnection::new(config).unwrap(), tcp);
                if tls.conn.complete_io(&mut tls.sock).is_err() {
                    return;
                }
                let group = tls.conn.negotiated_key_exchange_group().map(|g| format!("{:?}", g.name())).unwrap_or_default();
                let _ = writeln!(tls, "{group}");
                let _ = tls.flush();
                tls.conn.send_close_notify();
                let _ = tls.conn.complete_io(&mut tls.sock);
            });
        }
    });
    let run = |args: &[&str]| -> String {
        let out = std::process::Command::new(&go).args(args).output().unwrap();
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };
    for (curves, version, want) in [
        ("default", "tls13", "ok TLS1.3 X25519MLKEM768 panel X25519MLKEM768"),
        ("X25519MLKEM768", "tls13", "ok TLS1.3 X25519MLKEM768 panel X25519MLKEM768"),
        ("X25519,P256,P384", "tls13", "ok TLS1.3 CurveP384 panel secp384r1"),
        ("default", "tls12", "ok TLS1.2 CurveP384 panel secp384r1"),
    ] {
        assert_eq!(run(&["client", &addr, curves, version]), want, "Go client {curves} {version}");
    }
    let refused = run(&["client", &addr, "X25519,P256", "tls13"]);
    assert!(refused.starts_with("error "), "Go client without P-384 or the hybrid: {refused}");

    // Go serves the panel's files; a Rust client offering only the hybrid.
    let (cert_path, key_path) = panel_tls_paths(&base(&dir));
    let mut server = std::process::Command::new(&go)
        .args(["server", &cert_path, &key_path])
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(server.stdout.take().unwrap()).lines();
    let go_addr: std::net::SocketAddr = lines.next().unwrap().unwrap().parse().expect("Go server address");
    let tcp = std::net::TcpStream::connect(go_addr).unwrap();
    let client = client_with(vec![kx::X25519MLKEM768], &[&rustls::version::TLS13]);
    let conn = rustls::ClientConnection::new(client, rustls::pki_types::ServerName::try_from("localhost").unwrap()).unwrap();
    let mut tls = rustls::StreamOwned::new(conn, tcp);
    let mut seen = String::new();
    BufReader::new(&mut tls).read_line(&mut seen).unwrap();
    assert_eq!(seen.trim(), "X25519MLKEM768", "the group the Go server saw");
    assert_eq!(tls.conn.negotiated_key_exchange_group().map(|g| g.name()), Some(rustls::NamedGroup::X25519MLKEM768));
    let served = tls.conn.peer_certificates().unwrap()[0].to_vec();
    assert_eq!(panel_certificate_fingerprint(&served), panel.fingerprint(), "Go did not serve the panel's P-384 certificate");
    writeln!(tls, "rust client ok").unwrap();
    tls.flush().unwrap();
    assert_eq!(lines.next().unwrap().unwrap(), "server got rust client ok");
    let _ = server.wait();
}
