//! TestTLSCLIFingerprintAndRegenerate (api_tls_test.go).

use super::*;
use crate::db::test_support::TempDir;

const TLS_TEST_TOKEN: &str = "0123456789abcdefghijklmnopqrstuv";

/// Go `writeTLSTestConfig`.
fn write_tls_test_config(dir: &TempDir, extra: &str) {
    std::fs::write(dir.join("config.json"), format!("{{\"web_bind\":\"127.0.0.1\",\"web_port\":8080,\"web_token\":\"{TLS_TEST_TOKEN}\"{extra}}}")).unwrap();
}

fn run(dir: &TempDir, items: &[&str]) -> (String, String, Result<()>) {
    let mut args: Vec<String> = items.iter().map(|s| s.to_string()).collect();
    args.push("--install-dir".to_string());
    args.push(dir.0.to_string_lossy().into_owned());
    let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
    let (handled, result) = run_tls_cli(&args, &mut stdout, &mut stderr);
    assert!(handled, "{items:?} not handled");
    (String::from_utf8_lossy(&stdout).trim().to_string(), String::from_utf8_lossy(&stderr).into_owned(), result)
}

// TestTLSCLIFingerprintAndRegenerate.
#[test]
#[cfg_attr(not(feature = "net-api"), ignore = "this build has no network API (edition::NET_API)")]
fn tls_cli_fingerprint_and_regenerate() {
    let dir = TempDir::new();
    write_tls_test_config(&dir, ",\"web_tls\":true");
    let (_, _, result) = run(&dir, &["tls", "fingerprint"]);
    assert!(result.as_ref().is_err_and(|err| format!("{err:#}").contains("does not exist yet")), "fingerprint before the panel ran: {result:?}");
    let (created, _, result) = run(&dir, &["tls", "regenerate"]);
    assert!(result.is_ok() && created.contains(':'), "regenerate: {created:?} {result:?}");
    let (got, _, result) = run(&dir, &["tls", "fingerprint"]);
    assert!(result.is_ok() && got == created, "fingerprint = {got:?} {result:?}, want {created:?}");
    let cfg = Config { web_tls_setting: Some(Box::new(true)), ..Default::default() };
    let panel = crate::api_tls::setup_panel_tls(Some(&cfg), &dir.0.to_string_lossy());
    assert!(panel.as_ref().is_ok_and(|p| p.fingerprint() == created), "panel serves {panel:?}, want the regenerated {created:?}");
    let (out, _, result) = run(&dir, &["tls", "fingerprint", "--json"]);
    let mut report = TlsFingerprintReport::default();
    let decoded = json::unmarshal(out.as_bytes(), &mut report);
    assert!(
        result.is_ok() && decoded.is_ok() && report.sha256 == created && report.self_signed && report.web_tls,
        "fingerprint --json = {out} {result:?}"
    );

    write_tls_test_config(&dir, ",\"web_tls\":true,\"web_tls_cert_file\":\"tls/panel.crt\",\"web_tls_key_file\":\"tls/panel.key\"");
    let (_, _, result) = run(&dir, &["tls", "regenerate"]);
    assert!(result.as_ref().is_err_and(|err| format!("{err:#}").contains("web_tls_cert_file")), "regenerate with a configured certificate: {result:?}");
    // panelTLSMustReadDER: the pair still loads and parses.
    let pair = crate::api_tls::load_x509_key_pair(&dir.join("tls/panel.crt"), &dir.join("tls/panel.key")).unwrap();
    crate::api_tls::x509::parse_certificate(&pair.chain[0]).unwrap();
}
