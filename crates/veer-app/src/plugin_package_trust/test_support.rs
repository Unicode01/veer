//! The package test helpers of plugin_package_test.go
//! (`newPluginPackageManagerForTest`, `buildPluginPackageForTest`, the
//! signing and container builders) for the package groups' tests.

use std::ops::{Deref, DerefMut};
use std::sync::Arc;

use ring::signature::KeyPair;
use sha2::{Digest, Sha256};
use veer_gocompat::json::{self, GoSlice};

use super::{hex_encode, new_plugin_package_manager, plugin_trust_key_id, PluginPackageManager};
use crate::db::test_support::{open_test_db, TempDir, TestDb};
use crate::model::{Config, PluginCompatibility, PluginControl, PluginDependency, PluginManifest};
use crate::plugin_control_runtime::test_support::plugins_enabled_test_config;
use crate::plugin_package_container::{
    PluginPackageSignatureFile, StoredZipWriter, PLUGIN_PACKAGE_CONTAINER_ARCHIVE_NAME, PLUGIN_PACKAGE_CONTAINER_SIGNATURE_NAME,
    PLUGIN_PACKAGE_SIGNATURE_FILE_VERSION,
};
use crate::plugin_package_types::{PluginPackageApplyRequest, PluginPackageOperationResult, PluginPackageSignature, PluginPackageStage, PLUGIN_PACKAGE_SIGNATURE_DOMAIN};
use crate::plugin_runtime::{PLUGIN_API_VERSION_V1, PLUGIN_STABILITY_LAB, PLUGIN_STABILITY_PREVIEW, PLUGIN_STABILITY_STABLE};

/// A manager over a private plugins directory and database (Go
/// `newPluginPackageManagerForTest`); the directory and database live as
/// long as it does.
pub struct TestPackageManager {
    pub manager: PluginPackageManager<'static>,
    pub db: TestDb,
    /// Held for the directory's lifetime.
    #[allow(dead_code)]
    pub dir: TempDir,
}

impl Deref for TestPackageManager {
    type Target = PluginPackageManager<'static>;
    fn deref(&self) -> &Self::Target {
        &self.manager
    }
}

impl DerefMut for TestPackageManager {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.manager
    }
}

impl TestPackageManager {
    /// Go `manager.cfg.X = ...`: the configuration to change.
    pub fn cfg_mut(&mut self) -> &mut Config {
        Arc::make_mut(self.manager.cfg.as_mut().expect("test manager has a config"))
    }

    /// Go `newPluginPackageManager(manager.cfg, manager.db, nil)`: a second
    /// manager over the same state (the recovery a restart runs).
    pub fn reopen(&self) -> anyhow::Result<PluginPackageManager<'static>> {
        new_plugin_package_manager(self.manager.cfg.clone(), self.manager.db.clone(), None)
    }
}

/// Go `newPluginPackageManagerForTest`.
pub fn new_plugin_package_manager_for_test() -> TestPackageManager {
    let dir = TempDir::new();
    let db = open_test_db();
    let cfg = plugins_enabled_test_config(Config { plugins_dir: dir.join("plugins"), ..Default::default() });
    let manager = new_plugin_package_manager(Some(Arc::new(cfg)), Some(db.db.clone()), None).expect("newPluginPackageManager");
    TestPackageManager { manager, db, dir }
}

/// Go `pluginPackageTestSpec`.
#[derive(Debug, Clone, Default)]
pub struct PluginPackageTestSpec {
    pub id: &'static str,
    pub version: &'static str,
    pub stability: &'static str,
    pub permissions: Vec<&'static str>,
    pub dependencies: Vec<PluginDependency>,
    pub compatibility: Option<PluginCompatibility>,
    pub control: String,
}

impl PluginPackageTestSpec {
    pub fn new(id: &'static str, version: &'static str) -> PluginPackageTestSpec {
        PluginPackageTestSpec { id, version, ..Default::default() }
    }
}

/// A dependency as Go's `PluginDependency{ID: id, Version: version}`.
pub fn dependency(id: &str, version: &str) -> PluginDependency {
    PluginDependency { id: id.to_string(), version: version.to_string(), ..Default::default() }
}

/// Go `tar.Header{Name, Typeflag, Mode, Size}` with its payload.
pub struct RawTarEntry {
    pub name: String,
    pub kind: u8,
    pub mode: u32,
    pub data: Vec<u8>,
    pub link: String,
}

impl RawTarEntry {
    pub fn dir(name: &str) -> RawTarEntry {
        RawTarEntry { name: name.to_string(), kind: b'5', mode: 0o755, data: Vec::new(), link: String::new() }
    }

    pub fn file(name: &str, data: &[u8]) -> RawTarEntry {
        RawTarEntry { name: name.to_string(), kind: b'0', mode: 0o644, data: data.to_vec(), link: String::new() }
    }
}

/// Go `buildPluginPackageForTest`: a package archive of a control plugin
/// (lab stability unless given; a control script when it has code or
/// permissions, with its digest at stable and preview).
pub fn build_plugin_package_for_test(spec: &PluginPackageTestSpec) -> Vec<u8> {
    let stability = if spec.stability.is_empty() { PLUGIN_STABILITY_LAB } else { spec.stability };
    let mut manifest = PluginManifest {
        api_version: PLUGIN_API_VERSION_V1.to_string(),
        id: spec.id.to_string(),
        name: spec.id.to_string(),
        version: spec.version.to_string(),
        kind: "control".to_string(),
        stability: stability.to_string(),
        dependencies: GoSlice::appended(spec.dependencies.clone()),
        compatibility: spec.compatibility.clone().map(Box::new),
        ..Default::default()
    };
    if !spec.control.is_empty() || !spec.permissions.is_empty() {
        let mut control = PluginControl {
            main: "control.js".to_string(),
            permissions: GoSlice::appended(spec.permissions.iter().map(|p| p.to_string()).collect()),
            ..Default::default()
        };
        if stability == PLUGIN_STABILITY_STABLE || stability == PLUGIN_STABILITY_PREVIEW {
            control.sha256 = hex_encode(&Sha256::digest(spec.control.as_bytes()));
        }
        manifest.control = Some(Box::new(control));
    }
    let mut manifest_data = json::marshal_indent(&manifest, "", "  ").expect("encode manifest");
    manifest_data.push(b'\n');
    let mut entries = vec![RawTarEntry::dir(&format!("{}/", spec.id)), RawTarEntry::file(&format!("{}/plugin.json", spec.id), &manifest_data)];
    if manifest.control.is_some() {
        entries.push(RawTarEntry::file(&format!("{}/control.js", spec.id), spec.control.as_bytes()));
    }
    build_raw_plugin_archive_for_test(&entries)
}

/// Go `buildRawPluginArchiveForTest`: a `.tar.gz` of raw headers (names are
/// written as given, unchecked).
pub fn build_raw_plugin_archive_for_test(entries: &[RawTarEntry]) -> Vec<u8> {
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    {
        let mut builder = tar::Builder::new(&mut gz);
        for entry in entries {
            let mut header = tar::Header::new_ustar();
            let name = entry.name.as_bytes();
            header.as_ustar_mut().expect("ustar header").name[..name.len()].copy_from_slice(name);
            header.set_mode(entry.mode);
            header.set_entry_type(tar::EntryType::new(entry.kind));
            header.set_size(entry.data.len() as u64);
            if !entry.link.is_empty() {
                header.set_link_name(&entry.link).expect("link name");
            }
            header.set_cksum();
            builder.append(&header, entry.data.as_slice()).expect("append tar entry");
        }
        builder.finish().expect("finish tar");
    }
    gz.finish().expect("finish gzip")
}

/// An Ed25519 key pair (Go `ed25519.GenerateKey(rand.Reader)`).
pub struct TestSigner {
    pair: ring::signature::Ed25519KeyPair,
}

impl TestSigner {
    pub fn generate() -> TestSigner {
        let rng = ring::rand::SystemRandom::new();
        let pkcs8 = ring::signature::Ed25519KeyPair::generate_pkcs8(&rng).expect("generate key");
        TestSigner { pair: ring::signature::Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).expect("load key") }
    }

    pub fn public_key(&self) -> Vec<u8> {
        self.pair.public_key().as_ref().to_vec()
    }

    pub fn public_key_base64(&self) -> String {
        veer_gocompat::base64::encode_to_string(&self.public_key())
    }

    pub fn id(&self) -> String {
        plugin_trust_key_id(&self.public_key())
    }

    pub fn sign(&self, message: &[u8]) -> Vec<u8> {
        self.pair.sign(message).as_ref().to_vec()
    }

    /// The package signature of an archive (domain and sha256).
    pub fn sign_archive(&self, archive: &[u8]) -> Vec<u8> {
        let mut message = PLUGIN_PACKAGE_SIGNATURE_DOMAIN.to_vec();
        message.extend_from_slice(&Sha256::digest(archive));
        self.sign(&message)
    }
}

/// Go `signPluginPackageForTest`.
pub fn sign_plugin_package_for_test(signer: &TestSigner, archive: &[u8]) -> PluginPackageSignature {
    PluginPackageSignature {
        signer_id: signer.id(),
        public_key: signer.public_key_base64(),
        signature: veer_gocompat::base64::encode_to_string(&signer.sign_archive(archive)),
    }
}

/// Go `signPluginPackageArchiveForTest`.
pub fn sign_plugin_package_archive_for_test(signer: &TestSigner, archive: &[u8]) -> Vec<u8> {
    build_signed_plugin_package_for_test(archive, &sign_plugin_package_for_test(signer, archive))
}

/// Go `buildSignedPluginPackageForTest`.
pub fn build_signed_plugin_package_for_test(archive: &[u8], signature: &PluginPackageSignature) -> Vec<u8> {
    let metadata = PluginPackageSignatureFile {
        version: PLUGIN_PACKAGE_SIGNATURE_FILE_VERSION,
        signer_id: signature.signer_id.clone(),
        public_key: signature.public_key.clone(),
        archive_sha256: hex_encode(&Sha256::digest(archive)),
        signature: signature.signature.clone(),
        created_at: "2026-01-01T00:00:00Z".to_string(),
    };
    build_plugin_package_container_for_test(archive, &metadata)
}

/// Go `buildPluginPackageContainerForTest`: Go's stored ZIP of the archive
/// and the (compact) signature JSON.
pub fn build_plugin_package_container_for_test(archive: &[u8], metadata: &PluginPackageSignatureFile) -> Vec<u8> {
    let metadata_data = json::marshal(metadata).expect("encode signature");
    let mut zip = StoredZipWriter::new(Vec::new());
    zip.add(PLUGIN_PACKAGE_CONTAINER_ARCHIVE_NAME, &mut &archive[..]).expect("archive entry");
    zip.add(PLUGIN_PACKAGE_CONTAINER_SIGNATURE_NAME, &mut &metadata_data[..]).expect("signature entry");
    zip.finish().expect("finish zip")
}

/// Go `stagePluginPackageForTest`.
pub fn stage_plugin_package_for_test(manager: &PluginPackageManager<'_>, archive: &[u8]) -> PluginPackageStage {
    match manager.stage(&mut &archive[..]) {
        Ok(stage) => stage,
        Err(err) => panic!("Stage() error = {err:#}"),
    }
}

/// Go `stagePluginPackageDeferredForTest`.
pub fn stage_plugin_package_deferred_for_test(manager: &PluginPackageManager<'_>, archive: &[u8]) -> PluginPackageStage {
    match manager.stage_with_deferred_relationships(&mut &archive[..], true) {
        Ok(stage) => stage,
        Err(err) => panic!("StageWithDeferredRelationships() error = {err:#}"),
    }
}

/// Go `installPluginPackageForTest`.
pub fn install_plugin_package_for_test(manager: &PluginPackageManager<'_>, archive: &[u8]) -> PluginPackageOperationResult {
    let stage = stage_plugin_package_for_test(manager, archive);
    match manager.apply_stage(&PluginPackageApplyRequest {
        stage_id: stage.id.clone(),
        approved_privilege_digest: stage.privilege_digest.clone(),
        approve_unsigned: true,
        ..Default::default()
    }) {
        Ok(result) => result,
        Err(err) => panic!("ApplyStage() error = {err:#}"),
    }
}

/// An apply request approving an unsigned stage.
pub fn unsigned_request(stage: &PluginPackageStage) -> PluginPackageApplyRequest {
    PluginPackageApplyRequest { stage_id: stage.id.clone(), approve_unsigned: true, ..Default::default() }
}

/// Go `pluginPackageProvenanceForTest`.
pub fn plugin_package_provenance_for_test(plugin_id: &str, version: &str, digest_byte: &str) -> crate::model::PluginPackageProvenance {
    crate::model::PluginPackageProvenance {
        format_version: crate::plugin_package_provenance::pending::PLUGIN_REPOSITORY_FORMAT_VERSION,
        plugin_id: plugin_id.to_string(),
        version: version.to_string(),
        source: "tuf".to_string(),
        repository_id: "test_repo".to_string(),
        repository_target: format!("plugins/stable/{plugin_id}/{version}/package.tar.gz"),
        repository_channel: crate::plugin_package_provenance::pending::PLUGIN_REPOSITORY_CHANNEL_STABLE.to_string(),
        repository_version: 1,
        archive_sha256: digest_byte.repeat(64),
        applied_at: String::new(),
    }
}

/// `format!("{err:#}")` of a result's error ("" when it succeeded).
pub fn err_text<T>(result: &anyhow::Result<T>) -> String {
    match result {
        Ok(_) => String::new(),
        Err(err) => format!("{err:#}"),
    }
}

/// The names in a directory ("" entries for a missing one).
pub fn dir_names(path: &str) -> Vec<String> {
    match std::fs::read_dir(path) {
        Ok(entries) => {
            let mut names: Vec<String> = entries.filter_map(|entry| entry.ok()).map(|entry| entry.file_name().to_string_lossy().into_owned()).collect();
            names.sort();
            names
        }
        Err(_) => Vec::new(),
    }
}

/// The current RFC3339Nano UTC time.
pub fn now_rfc3339_nano() -> String {
    veer_gocompat::time::GoTime::now().utc().format(veer_gocompat::time::RFC3339_NANO)
}
