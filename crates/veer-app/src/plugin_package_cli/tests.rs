//! Port of plugin_package_cli_test.go (and the usage test of
//! plugin_developer_cli_test.go).

use std::path::Path;

use veer_gocompat::json::GoValue;

use super::*;
use crate::db::test_support::TempDir as TestDir;
use crate::plugin_control_runtime::test_support::write_test_plugin;
use crate::plugin_package_container::extract_plugin_package_container;
use crate::plugin_package_trust::test_support::build_plugin_package_container_for_test;

/// Go `runPluginPackageCLIWithError`: stdout, and the error with stderr.
pub fn run_cli(args: &[&str]) -> (Vec<u8>, Result<()>) {
    let mut argv = vec!["plugin".to_string()];
    argv.extend(args.iter().map(|arg| arg.to_string()));
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let (handled, result) = run_plugin_package_cli(&argv, &mut stdout, &mut stderr);
    assert!(handled, "plugin CLI {args:?} not handled");
    let result = match result {
        Err(err) if !stderr.is_empty() => Err(anyhow!("{err:#}: {}", go_trim_space(&String::from_utf8_lossy(&stderr)))),
        other => other,
    };
    (stdout, result)
}

/// Go `runPluginPackageCLIForTest`.
pub fn run_cli_ok(args: &[&str]) -> Vec<u8> {
    let (stdout, result) = run_cli(args);
    if let Err(err) = result {
        panic!("plugin CLI {args:?}: {err:#}");
    }
    stdout
}

pub fn run_cli_err(args: &[&str]) -> String {
    match run_cli(args).1 {
        Ok(()) => String::new(),
        Err(err) => format!("{err:#}"),
    }
}

fn path(dir: &Path, name: &str) -> String {
    dir.join(name).to_string_lossy().into_owned()
}

fn decode(data: &[u8]) -> std::collections::BTreeMap<String, GoValue> {
    json::from_slice(data).unwrap_or_else(|err| panic!("decode {}: {err}", String::from_utf8_lossy(data)))
}

fn text(map: &std::collections::BTreeMap<String, GoValue>, key: &str) -> String {
    map.get(key).and_then(|value| value.as_str()).unwrap_or_default().to_string()
}

/// Go TestPluginPackageCLIEndToEnd.
#[test]
fn end_to_end() {
    let root = TestDir::new();
    write_test_plugin(&root.0, "cli_plugin", r#"{
  "api_version": "v1",
  "id": "cli_plugin",
  "name": "CLI Plugin",
  "version": "1.2.3",
  "kind": "ui",
  "stability": "stable"
}"#);
    let source = path(&root.0, "cli_plugin");
    let archive_a = path(&root.0, "cli-plugin-a.tar.gz");
    let archive_b = path(&root.0, "cli-plugin-b.tar.gz");
    let pack_a = decode(&run_cli_ok(&["pack", "--source", &source, "--output", &archive_a]));
    let pack_b = decode(&run_cli_ok(&["pack", "--source", &source, "--output", &archive_b]));
    assert!(
        text(&pack_a, "plugin_id") == "cli_plugin" && text(&pack_a, "version") == "1.2.3" && !text(&pack_a, "archive_sha256").is_empty() && text(&pack_a, "archive_sha256") == text(&pack_b, "archive_sha256"),
        "pack results A={pack_a:?} B={pack_b:?}"
    );
    let data_a = std::fs::read(&archive_a).expect("archive a");
    assert_eq!(data_a, std::fs::read(&archive_b).expect("archive b"), "deterministic plugin pack produced different archive bytes");

    let private_key = path(&root.0, "publisher.key");
    let public_key = path(&root.0, "publisher.pub");
    let key_info = decode(&run_cli_ok(&["keygen", "--private-key", &private_key, "--public-key", &public_key]));
    assert!(!text(&key_info, "signer_id").is_empty(), "keygen result = {key_info:?}");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&private_key).expect("key").permissions().mode() & 0o777, 0o600);
    }
    let signed_path = path(&root.0, "cli-plugin.veerpkg");
    let sign_info = decode(&run_cli_ok(&["sign", "--archive", &archive_a, "--private-key", &private_key, "--output", &signed_path]));
    assert!(text(&sign_info, "signer_id") == text(&key_info, "signer_id") && text(&sign_info, "package") == signed_path, "sign result = {sign_info:?}");
    let verify_info = decode(&run_cli_ok(&["verify", "--package", &signed_path, "--public-key", &public_key]));
    assert!(verify_info.get("verified") == Some(&GoValue::Bool(true)) && text(&verify_info, "plugin_id") == "cli_plugin", "verify result = {verify_info:?}");

    let other_private = path(&root.0, "other.key");
    let other_public = path(&root.0, "other.pub");
    run_cli_ok(&["keygen", "--private-key", &other_private, "--public-key", &other_public]);
    let err = run_cli_err(&["verify", "--package", &signed_path, "--public-key", &other_public]);
    assert!(err.contains("signer id"), "verify with wrong public key error = {err}");

    let extracted = path(&root.0, "signed-payload.tar.gz");
    let (_, candidate) = extract_plugin_package_container(&signed_path, &extracted).expect("extract");
    assert!(candidate.public_key == text(&key_info, "public_key") && candidate.signer_id == text(&key_info, "signer_id"), "signed package identity = {candidate:?}");
    let mut metadata = PluginPackageSignatureFile {
        version: 1,
        signer_id: candidate.signer_id.clone(),
        public_key: candidate.public_key.clone(),
        archive_sha256: text(&pack_a, "archive_sha256"),
        signature: candidate.signature.clone(),
        created_at: "2026-01-01T00:00:00Z".to_string(),
    };
    std::fs::write(&signed_path, build_plugin_package_container_for_test(&data_a, &metadata)).expect("write");
    let err = run_cli_err(&["verify", "--package", &signed_path, "--public-key", &public_key]);
    assert!(err.contains("version is unsupported"), "verify with v1 metadata error = {err}");
    metadata.version = PLUGIN_PACKAGE_SIGNATURE_FILE_VERSION;
    let mut signature = veer_gocompat::base64::decode_string(&metadata.signature).expect("signature");
    signature[0] ^= 0xff;
    metadata.signature = veer_gocompat::base64::encode_to_string(&signature);
    std::fs::write(&signed_path, build_plugin_package_container_for_test(&data_a, &metadata)).expect("write");
    let err = run_cli_err(&["verify", "--package", &signed_path, "--public-key", &public_key]);
    assert!(err.contains("verification failed"), "verify with tampered signature error = {err}");
}

/// Go TestPluginPackageCLIRejectsUnsafeInputs.
#[test]
fn rejects_unsafe_inputs() {
    let root = TestDir::new();
    write_test_plugin(&root.0, "unsafe_plugin", r#"{
  "api_version": "v1",
  "id": "unsafe_plugin",
  "name": "Unsafe Plugin",
  "version": "1.0.0",
  "kind": "ui"
}"#);
    let source = path(&root.0, "unsafe_plugin");
    let inside = path(&root.0.join("unsafe_plugin"), "package.tar.gz");
    let err = run_cli_err(&["pack", "--source", &source, "--output", &inside]);
    assert!(err.contains("outside the source"), "pack inside source error = {err}");
    let archive = path(&root.0, "unsigned.tar.gz");
    run_cli_ok(&["pack", "--source", &source, "--output", &archive]);
    let private_key = path(&root.0, "publisher.key");
    let public_key = path(&root.0, "publisher.pub");
    run_cli_ok(&["keygen", "--private-key", &private_key, "--public-key", &public_key]);
    let err = run_cli_err(&["sign", "--archive", &archive, "--private-key", &private_key, "--output", &path(&root.0, "legacy.sig")]);
    assert!(err.contains(".veerpkg extension"), "sign with non-.veerpkg output error = {err}");
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(root.0.join("unsafe_plugin").join("plugin.json"), root.0.join("unsafe_plugin").join("manifest-link")).expect("symlink");
        let err = run_cli_err(&["pack", "--source", &source, "--output", &path(&root.0, "unsafe.tar.gz")]);
        assert!(err.contains("symbolic link"), "pack symlink source error = {err}");
    }
    let mut out = Vec::new();
    let mut err_out = Vec::new();
    let (handled, result) = run_plugin_package_cli(&["other".to_string()], &mut out, &mut err_out);
    assert!(!handled && result.is_ok(), "non-plugin CLI handled={handled}");
}

/// Go TestPluginPackageCLIUsageListsAllPluginKinds.
#[test]
fn usage_lists_all_plugin_kinds() {
    let mut out = Vec::new();
    write_plugin_package_cli_usage(&mut out);
    assert!(String::from_utf8_lossy(&out).contains("[--kind control|pipeline|ui]"));
}

/// Go's PEM decoder: blocks found after leading text, rest returned.
#[test]
fn pem_decode_like_go() {
    let pem = keys::pem_encode("PRIVATE KEY", &keys::marshal_pkcs8_ed25519(&[7u8; 32]));
    let mut data = b"leading text\n".to_vec();
    data.extend_from_slice(&pem);
    data.extend_from_slice(b"trailer");
    let (block, rest) = keys::pem_decode(&data);
    let block = block.expect("block");
    assert_eq!(block.block_type, "PRIVATE KEY");
    assert_eq!(rest, b"trailer");
    assert_eq!(keys::parse_pkcs8_ed25519(&block.bytes).expect("parse"), Some([7u8; 32]));
    assert!(keys::pem_decode(b"no pem here").0.is_none());
}
