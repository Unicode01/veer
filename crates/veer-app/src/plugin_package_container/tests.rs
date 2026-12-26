//! Ports of plugin_package_container_test.go (through the container
//! functions; Go went through the package manager's Stage, group 3c-12's
//! stage) and the container written by Go
//! (tests/gocompat/plugin_package_fixture_test.go.txt).

use std::io::Write;

use super::*;
use crate::db::test_support::TempDir;

const GO_ARCHIVE: &[u8] = include_bytes!("../../tests/fixtures/plugin_package/container-archive.bin");
const GO_SIGNATURE: &[u8] = include_bytes!("../../tests/fixtures/plugin_package/container-signature.json");
const GO_CONTAINER: &[u8] = include_bytes!("../../tests/fixtures/plugin_package/container.zip");

fn go_signature() -> PluginPackageSignatureFile {
    let mut signature = PluginPackageSignatureFile::default();
    json::unmarshal(GO_SIGNATURE, &mut signature).unwrap();
    signature
}

/// The writer lays the container out byte for byte as Go's archive/zip.
#[test]
fn writer_matches_go() {
    let dir = TempDir::new();
    let archive = dir.join("archive.tar.gz");
    std::fs::write(&archive, GO_ARCHIVE).unwrap();
    let output = dir.join("out/signed.zip");
    let size = write_plugin_package_container(&archive, &output, &go_signature(), false).unwrap();
    let written = std::fs::read(&output).unwrap();
    assert_eq!(size, written.len() as i64);
    assert!(written == GO_CONTAINER, "the container differs from Go's ({} vs {} bytes)", written.len(), GO_CONTAINER.len());
    let err = write_plugin_package_container(&archive, &output, &go_signature(), false).unwrap_err();
    assert_eq!(format!("{err:#}"), "signed plugin package output already exists");
    write_plugin_package_container(&archive, &output, &go_signature(), true).unwrap();
    let err = write_plugin_package_container(&archive, &archive, &go_signature(), true).unwrap_err();
    assert_eq!(format!("{err:#}"), "signed plugin package output must differ from its input archive");
    let mut changed = go_signature();
    changed.archive_sha256 = "0".repeat(64);
    let err = write_plugin_package_container(&archive, &dir.join("other.zip"), &changed, false).unwrap_err();
    assert_eq!(format!("{err:#}"), "plugin package archive changed while signing");
    assert!(std::fs::read_dir(dir.join("out")).unwrap().count() == 1, "a temp file was left behind");
}

/// The reader takes Go's container.
#[test]
fn reader_takes_go_container() {
    let dir = TempDir::new();
    let container = dir.join("signed.zip");
    std::fs::write(&container, GO_CONTAINER).unwrap();
    assert!(is_plugin_package_container(&container).unwrap());
    let archive = dir.join("payload.tar.gz");
    let (digest, signature) = extract_plugin_package_container(&container, &archive).unwrap();
    assert_eq!(std::fs::read(&archive).unwrap(), GO_ARCHIVE);
    let want = go_signature();
    assert_eq!(digest, want.archive_sha256);
    assert_eq!(signature, PluginPackageSignature { signer_id: want.signer_id, public_key: want.public_key, signature: want.signature });
    assert!(!is_plugin_package_container(&dir.join("payload.tar.gz")).unwrap());
}

/// Go `pluginPackageContainerTestEntry`.
struct Entry {
    name: &'static str,
    data: Vec<u8>,
    deflate: bool,
    extra: Vec<u8>,
}

/// Go `buildCustomPluginPackageContainerForTest`: Go's writer layout with
/// the entry's method and extra field.
fn custom_container(entries: &[Entry]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut directory = Vec::new();
    for entry in entries {
        let offset = out.len() as u32;
        let (method, body) = if entry.deflate {
            let mut encoder = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
            encoder.write_all(&entry.data).unwrap();
            (8u16, encoder.finish().unwrap())
        } else {
            (0u16, entry.data.clone())
        };
        let crc = crc32fast::hash(&entry.data);
        let mut local = Vec::new();
        local.extend_from_slice(&LOCAL_SIGNATURE.to_le_bytes());
        local.extend_from_slice(&20u16.to_le_bytes());
        local.extend_from_slice(&0x8u16.to_le_bytes());
        local.extend_from_slice(&method.to_le_bytes());
        local.extend_from_slice(&[0u8; 16]);
        local.extend_from_slice(&(entry.name.len() as u16).to_le_bytes());
        local.extend_from_slice(&(entry.extra.len() as u16).to_le_bytes());
        local.extend_from_slice(entry.name.as_bytes());
        local.extend_from_slice(&entry.extra);
        out.extend_from_slice(&local);
        out.extend_from_slice(&body);
        out.extend_from_slice(&DESCRIPTOR_SIGNATURE.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&(body.len() as u32).to_le_bytes());
        out.extend_from_slice(&(entry.data.len() as u32).to_le_bytes());
        let mut record = Vec::new();
        record.extend_from_slice(&CENTRAL_SIGNATURE.to_le_bytes());
        record.extend_from_slice(&CREATOR_VERSION.to_le_bytes());
        record.extend_from_slice(&20u16.to_le_bytes());
        record.extend_from_slice(&0x8u16.to_le_bytes());
        record.extend_from_slice(&method.to_le_bytes());
        record.extend_from_slice(&[0u8; 4]);
        record.extend_from_slice(&crc.to_le_bytes());
        record.extend_from_slice(&(body.len() as u32).to_le_bytes());
        record.extend_from_slice(&(entry.data.len() as u32).to_le_bytes());
        record.extend_from_slice(&(entry.name.len() as u16).to_le_bytes());
        record.extend_from_slice(&(entry.extra.len() as u16).to_le_bytes());
        record.extend_from_slice(&[0u8; 6]);
        record.extend_from_slice(&EXTERNAL_ATTRS.to_le_bytes());
        record.extend_from_slice(&offset.to_le_bytes());
        record.extend_from_slice(entry.name.as_bytes());
        record.extend_from_slice(&entry.extra);
        directory.extend_from_slice(&record);
    }
    let start = out.len() as u32;
    out.extend_from_slice(&directory);
    out.extend_from_slice(&END_SIGNATURE.to_le_bytes());
    out.extend_from_slice(&[0u8; 4]);
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(directory.len() as u32).to_le_bytes());
    out.extend_from_slice(&start.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

fn extract_bytes(container: &[u8]) -> Result<(String, PluginPackageSignature)> {
    let dir = TempDir::new();
    let path = dir.join("signed.zip");
    std::fs::write(&path, container).unwrap();
    let archive = dir.join("payload");
    let result = extract_plugin_package_container(&path, &archive);
    if result.is_err() {
        assert!(std::fs::metadata(&archive).is_err(), "a refused container left its payload");
    }
    result
}

/// Go TestPluginPackageContainerRejectsAmbiguousAndUnsafeZIP.
#[test]
fn rejects_ambiguous_and_unsafe_zip() {
    let metadata = String::from_utf8(json::marshal(&go_signature()).unwrap()).unwrap().into_bytes();
    let valid = || vec![
        Entry { name: PLUGIN_PACKAGE_CONTAINER_ARCHIVE_NAME, data: GO_ARCHIVE.to_vec(), deflate: false, extra: vec![] },
        Entry { name: PLUGIN_PACKAGE_CONTAINER_SIGNATURE_NAME, data: metadata.clone(), deflate: false, extra: vec![] },
    ];
    assert!(extract_bytes(&custom_container(&valid())).is_ok(), "the valid custom container is refused");
    let mut bad_digest = go_signature();
    bad_digest.archive_sha256 = "0".repeat(64);
    let bad_digest = json::marshal(&bad_digest).unwrap();
    let cases: Vec<(&str, Vec<Entry>, &str)> = vec![
        ("unexpected entry", {
            let mut entries = valid();
            entries[1].name = "publisher.json";
            entries
        }, "unexpected entry"),
        ("duplicate entry", vec![
            Entry { name: PLUGIN_PACKAGE_CONTAINER_ARCHIVE_NAME, data: GO_ARCHIVE.to_vec(), deflate: false, extra: vec![] },
            Entry { name: PLUGIN_PACKAGE_CONTAINER_ARCHIVE_NAME, data: GO_ARCHIVE.to_vec(), deflate: false, extra: vec![] },
        ], "duplicate entry"),
        ("compressed payload", {
            let mut entries = valid();
            entries[0].deflate = true;
            entries
        }, "unsupported ZIP metadata"),
        ("extended metadata", {
            let mut entries = valid();
            entries[0].extra = vec![1, 0, 0, 0];
            entries
        }, "unsupported ZIP metadata"),
        ("payload digest mismatch", {
            let mut entries = valid();
            entries[1].data = bad_digest.clone();
            entries
        }, "payload digest does not match"),
        ("trailing signature JSON", {
            let mut entries = valid();
            entries[1].data.extend_from_slice(b"\n{}");
            entries
        }, "trailing JSON"),
        ("oversized signature metadata", {
            let mut entries = valid();
            entries[1].data = vec![b'x'; PLUGIN_PACKAGE_MAX_SIGNATURE_BYTES as usize + 1];
            entries
        }, "signature metadata exceeds"),
    ];
    for (name, entries, want) in cases {
        let err = extract_bytes(&custom_container(&entries)).unwrap_err();
        assert!(format!("{err:#}").contains(want), "{name}: error = {err:#}, want {want:?}");
    }
}

/// Go TestPluginPackageContainerRejectsDirectoryCountBeforeZIPExpansion.
#[test]
fn rejects_directory_count_before_zip_expansion() {
    let mut container = GO_CONTAINER.to_vec();
    let end = container.len() - 22;
    container[end + 8..end + 10].copy_from_slice(&0xffffu16.to_le_bytes());
    container[end + 10..end + 12].copy_from_slice(&0xffffu16.to_le_bytes());
    let err = extract_bytes(&container).unwrap_err();
    assert!(format!("{err:#}").contains("exactly two entries"), "error = {err:#}");
}

/// A changed payload byte fails the CRC as in Go's reader (before the
/// digest is compared).
#[test]
fn corrupted_payload_fails_the_checksum() {
    let mut container = GO_CONTAINER.to_vec();
    container[100] ^= 0x01;
    let err = extract_bytes(&container).unwrap_err();
    assert_eq!(format!("{err:#}"), "zip: checksum error");
}

/// The signature file checks of Go's validatePluginPackageSignatureFile.
#[test]
fn signature_file_validation_follows_go() {
    let valid = go_signature();
    validate_plugin_package_signature_file(&valid).unwrap();
    let cases: Vec<(Box<dyn Fn(&mut PluginPackageSignatureFile)>, &str)> = vec![
        (Box::new(|s| s.version = 1), "signed plugin package metadata version is unsupported"),
        (Box::new(|s| s.signer_id = s.signer_id.to_uppercase()), "signed plugin package signer id is invalid"),
        (Box::new(|s| s.archive_sha256.truncate(10)), "signed plugin package archive digest is invalid"),
        (Box::new(|s| s.signer_id = "0".repeat(32)), "signed plugin package signer identity is invalid"),
        (Box::new(|s| s.signature = "AAAA".into()), "Ed25519 signature must be 64 bytes"),
        (Box::new(|s| s.signature = "%%".into()), "plugin package signature must be base64 or hexadecimal"),
        (Box::new(|s| s.created_at = "yesterday".into()), "signed plugin package creation time is invalid"),
    ];
    for (mutate, want) in cases {
        let mut value = valid.clone();
        mutate(&mut value);
        assert_eq!(format!("{:#}", validate_plugin_package_signature_file(&value).unwrap_err()), want);
    }
    // Unpadded base64 is accepted as in Go; 64 hex digits are valid base64
    // too, so Go (and this port) decode them as 48 bytes and refuse them.
    let key = pending::decode_plugin_trust_public_key(&valid.public_key).unwrap();
    let hex: String = key.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(format!("{:#}", pending::decode_plugin_trust_public_key(&hex).unwrap_err()), "Ed25519 public key must be 32 bytes");
    assert_eq!(pending::decode_plugin_package_signature(&"ab".repeat(64)).map(|raw| raw.len()).unwrap_or(0), 0, "128 hex digits are base64 of 96 bytes");
    let raw = valid.public_key.trim_end_matches('=').to_string();
    assert_eq!(pending::decode_plugin_trust_public_key(&raw).unwrap(), key);
    assert_eq!(format!("{:#}", pending::decode_plugin_trust_public_key("AAAA").unwrap_err()), "Ed25519 public key must be 32 bytes");
}

/// Go TestPluginPackageContainerRejectsAmbiguousAndUnsafeZIP, through the
/// package manager's Stage as in Go (a real signed package archive).
#[test]
fn stage_rejects_ambiguous_and_unsafe_zip() {
    use crate::plugin_package_trust::test_support::*;
    let signer = TestSigner::generate();
    let archive = build_plugin_package_for_test(&PluginPackageTestSpec::new("container_safety", "1.0.0"));
    let candidate = sign_plugin_package_for_test(&signer, &archive);
    let metadata = PluginPackageSignatureFile {
        version: PLUGIN_PACKAGE_SIGNATURE_FILE_VERSION,
        signer_id: candidate.signer_id.clone(),
        public_key: candidate.public_key.clone(),
        archive_sha256: Sha256::digest(&archive).iter().map(|b| format!("{b:02x}")).collect(),
        signature: candidate.signature.clone(),
        created_at: "2026-01-01T00:00:00Z".to_string(),
    };
    let metadata_data = json::marshal(&metadata).unwrap();
    let valid = || {
        vec![
            Entry { name: PLUGIN_PACKAGE_CONTAINER_ARCHIVE_NAME, data: archive.clone(), deflate: false, extra: vec![] },
            Entry { name: PLUGIN_PACKAGE_CONTAINER_SIGNATURE_NAME, data: metadata_data.clone(), deflate: false, extra: vec![] },
        ]
    };
    {
        let manager = new_plugin_package_manager_for_test();
        manager.stage(&mut &custom_container(&valid())[..]).expect("the valid custom container is refused");
    }
    let mut bad_digest = metadata.clone();
    bad_digest.archive_sha256 = "0".repeat(64);
    let bad_digest = json::marshal(&bad_digest).unwrap();
    let cases: Vec<(&str, Vec<Entry>, &str)> = vec![
        ("unexpected entry", {
            let mut entries = valid();
            entries[1].name = "publisher.json";
            entries
        }, "unexpected entry"),
        ("duplicate entry", vec![
            Entry { name: PLUGIN_PACKAGE_CONTAINER_ARCHIVE_NAME, data: archive.clone(), deflate: false, extra: vec![] },
            Entry { name: PLUGIN_PACKAGE_CONTAINER_ARCHIVE_NAME, data: archive.clone(), deflate: false, extra: vec![] },
        ], "duplicate entry"),
        ("compressed payload", {
            let mut entries = valid();
            entries[0].deflate = true;
            entries
        }, "unsupported ZIP metadata"),
        ("extended metadata", {
            let mut entries = valid();
            entries[0].extra = vec![1, 0, 0, 0];
            entries
        }, "unsupported ZIP metadata"),
        ("payload digest mismatch", {
            let mut entries = valid();
            entries[1].data = bad_digest.clone();
            entries
        }, "payload digest does not match"),
        ("trailing signature JSON", {
            let mut entries = valid();
            entries[1].data.extend_from_slice(b"\n{}");
            entries
        }, "trailing JSON"),
        ("oversized signature metadata", {
            let mut entries = valid();
            entries[1].data = vec![b'x'; PLUGIN_PACKAGE_MAX_SIGNATURE_BYTES as usize + 1];
            entries
        }, "signature metadata exceeds"),
    ];
    for (name, entries, want) in cases {
        let manager = new_plugin_package_manager_for_test();
        let err = manager.stage(&mut &custom_container(&entries)[..]).unwrap_err();
        assert!(format!("{err:#}").contains(want), "{name}: Stage() error = {err:#}, want {want:?}");
        assert!(err_text_dir_empty(&manager.state_path(&["staging"])), "{name}: a refused stage was left behind");
    }
}

fn err_text_dir_empty(path: &str) -> bool {
    std::fs::read_dir(path).map(|entries| entries.count() == 0).unwrap_or(true)
}

/// Go TestPluginPackageContainerRejectsDirectoryCountBeforeZIPExpansion,
/// through Stage.
#[test]
fn stage_rejects_directory_count_before_zip_expansion() {
    use crate::plugin_package_trust::test_support::*;
    let signer = TestSigner::generate();
    let archive = build_plugin_package_for_test(&PluginPackageTestSpec::new("container_count", "1.0.0"));
    let mut container = sign_plugin_package_archive_for_test(&signer, &archive);
    let end = container.len() - 22;
    container[end + 8..end + 10].copy_from_slice(&0xffffu16.to_le_bytes());
    container[end + 10..end + 12].copy_from_slice(&0xffffu16.to_le_bytes());
    let manager = new_plugin_package_manager_for_test();
    let err = manager.stage(&mut &container[..]).unwrap_err();
    assert!(format!("{err:#}").contains("exactly two entries"), "Stage(directory count) error = {err:#}");
}

#[test]
fn a_damaged_container_is_refused_or_holds_what_was_signed() {
    let dir = TempDir::new();
    let (path, archive) = (dir.join("signed.zip"), dir.join("payload"));
    let mut taken = 0;
    veer_plugin::testing::fuzz::run("package containers", 1_500, |fuzz| {
        // Most faults in the directory and the signature, which are small
        // beside the payload.
        let tail = GO_CONTAINER.len() - 700;
        let container = if fuzz.one_in(3) { fuzz.damaged(GO_CONTAINER) } else { [&GO_CONTAINER[..tail], &fuzz.damaged(&GO_CONTAINER[tail..])[..]].concat() };
        std::fs::write(&path, &container).unwrap();
        let _ = is_plugin_package_container(&path);
        match extract_plugin_package_container(&path, &archive) {
            Err(_) => assert!(std::fs::metadata(&archive).is_err(), "a refused container left its payload"),
            Ok((digest, signature)) => {
                taken += 1;
                assert_eq!((digest, signature.signer_id), (go_signature().archive_sha256, go_signature().signer_id));
                assert_eq!(std::fs::read(&archive).unwrap(), GO_ARCHIVE);
                std::fs::remove_file(&archive).unwrap();
            }
        }
        let mut signature = PluginPackageSignatureFile::default();
        if decode_plugin_package_signature_file(&fuzz.damaged(GO_SIGNATURE), &mut signature).is_ok() {
            assert_eq!(signature.signer_id, go_signature().signer_id);
        }
    });
    assert!(taken > 5 || std::env::var("VEER_FUZZ_SEED").is_ok(), "{taken} containers were taken");
}
