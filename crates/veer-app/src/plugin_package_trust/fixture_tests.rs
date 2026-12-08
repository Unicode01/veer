//! The package cases against Go: tests/fixtures/plugin_package/cases.json
//! run through this port must give Go's lines in results.jsonl byte for
//! byte (privilege summaries and digests, runtime surface digests,
//! execution tiers, publisher states and scope checks, trust scope
//! normalization and containment, key states, key and signature decoding,
//! Ed25519 signatures and their verification, probation, group, provenance
//! and transaction validation, history ids, quota numbers, and staging,
//! loading and applying the packages Go built, in stage-archives.json, with
//! the audit rows they leave). The Go side and how to regenerate it:
//! tests/gocompat/plugin_package_fixture_test.go.txt.

use std::collections::BTreeMap;
use std::sync::Arc;

use ring::signature::KeyPair;
use sha2::Digest;
use veer_gocompat::json::{self, GoSlice, GoValue, RawJson};
use veer_gocompat::time::{GoTime, RFC3339_NANO};

use super::*;
use crate::db::test_support::{open_test_db, TempDir, TestDb};
use crate::model::{
    Config, LoadedPlugin, PluginPackageProvenance, PluginRuntimeSurface,
};
use crate::plugin_control_runtime::test_support::plugins_enabled_test_config;
use crate::plugin_package_container::{
    PluginPackageSignatureFile, StoredZipWriter, PLUGIN_PACKAGE_CONTAINER_ARCHIVE_NAME, PLUGIN_PACKAGE_CONTAINER_SIGNATURE_NAME,
    PLUGIN_PACKAGE_SIGNATURE_FILE_VERSION,
};
use crate::plugin_package_types::*;

const CASES: &str = include_str!("../../tests/fixtures/plugin_package/cases.json");
const RESULTS: &str = include_str!("../../tests/fixtures/plugin_package/results.jsonl");
const ARCHIVES: &str = include_str!("../../tests/fixtures/plugin_package/stage-archives.json");

veer_gocompat::go_json_struct! {
    #[derive(Debug, Clone, Default)]
    struct PackageCase ["app.riirPackageCase"] {
        name: String => "name",
        kind: String => "kind",
        input: RawJson => "input",
    }
}

veer_gocompat::go_json_struct! {
    #[derive(Debug, Clone, Default)]
    struct PluginInput ["app.riirPluginInput"] {
        manifest: RawJson => "manifest",
        surface: RawJson => "surface",
        previous: Option<Box<PreviousInput>> => "previous",
        keys: GoSlice<PluginTrustKey> => "keys",
    }
}

veer_gocompat::go_json_struct! {
    #[derive(Debug, Clone, Default)]
    struct PreviousInput ["app.riirPreviousInput"] {
        manifest: RawJson => "manifest",
        surface: RawJson => "surface",
    }
}

veer_gocompat::go_json_struct! {
    #[derive(Debug, Clone, Default)]
    struct ScopeInput ["app.riirScopeInput"] {
        scope: Option<Box<PluginTrustScope>> => "scope",
        other: Option<Box<PluginTrustScope>> => "other",
    }
}

veer_gocompat::go_json_struct! {
    #[derive(Debug, Clone, Default)]
    struct SignInput ["app.riirSignInput"] {
        seed: String => "seed",
        digest: String => "digest",
        mutate: String => "mutate",
        trust: String => "trust",
    }
}

veer_gocompat::go_json_struct! {
    #[derive(Debug, Clone, Default)]
    struct ProvenanceInput ["app.riirProvenanceInput"] {
        plugin_id: String => "plugin_id",
        version: String => "version",
        provenance: Option<Box<PluginPackageProvenance>> => "provenance",
    }
}

veer_gocompat::go_json_struct! {
    #[derive(Debug, Clone, Default)]
    struct HistoryInput ["app.riirHistoryInput"] {
        created_at: String => "created_at",
        tx: String => "tx",
    }
}

veer_gocompat::go_json_struct! {
    #[derive(Debug, Clone, Default)]
    struct QuotaFile ["app.riirQuotaFile"] {
        path: String => "path",
        size: i64 => "size" as "int64",
    }
}

veer_gocompat::go_json_struct! {
    #[derive(Debug, Clone, Default)]
    struct QuotaInput ["app.riirQuotaInput"] {
        files: GoSlice<QuotaFile> => "files",
        dirs: GoSlice<String> => "dirs",
        max_installed: i64 => "max_installed" as "int",
        max_staged: i64 => "max_staged" as "int",
        storage_mb: i64 => "storage_mb" as "int",
        reserve: i64 => "reserve" as "int64",
        additional: i64 => "additional" as "int",
    }
}

veer_gocompat::go_json_struct! {
    #[derive(Debug, Clone, Default)]
    struct TarFile ["app.riirTarFile"] {
        name: String => "name",
        r#type: String => "type",
        data: String => "data",
    }
}

veer_gocompat::go_json_struct! {
    #[derive(Debug, Clone, Default)]
    struct TrustInput ["app.riirTrustInput"] {
        seed: String => "seed",
        name: String => "name",
        scope: Option<Box<PluginTrustScope>> => "scope",
        revoked: bool => "revoked",
    }
}

veer_gocompat::go_json_struct! {
    #[derive(Debug, Clone, Default)]
    struct ApplyInput ["app.riirApplyInput"] {
        approve_unsigned: bool => "approve_unsigned",
        approve_publisher: bool => "approve_publisher",
        remember_publisher: bool => "remember_publisher",
        approve_digest: bool => "approve_digest",
    }
}

veer_gocompat::go_json_struct! {
    #[derive(Debug, Clone, Default)]
    struct StageInput ["app.riirStageInput"] {
        files: GoSlice<TarFile> => "files",
        installed: GoSlice<GoSlice<TarFile>> => "installed",
        install_errors_ok: bool => "install_errors_ok",
        signer: String => "signer",
        trust: GoSlice<TrustInput> => "trust",
        deferred: bool => "deferred",
        remote_install: bool => "remote_install",
        require_signed: bool => "require_signed",
        apply: Option<Box<ApplyInput>> => "apply",
    }
}

fn decode<T: json::Unmarshal + Default>(name: &str, raw: &[u8]) -> T {
    let mut value = T::default();
    json::unmarshal(raw, &mut value).unwrap_or_else(|err| panic!("{name}: decode input: {err}"));
    value
}

fn err_text<T>(result: &Result<T>) -> String {
    match result {
        Ok(_) => String::new(),
        Err(err) => format!("{err:#}"),
    }
}

fn s(value: impl Into<String>) -> GoValue {
    GoValue::String(value.into())
}

/// A manager over a private plugins directory and database (Go
/// `riirPkgTestManager`): the manager, the root to mask, and what must
/// outlive it.
fn test_manager() -> (PluginPackageManager<'static>, String, TempDir, TestDb) {
    let dir = TempDir::new();
    let db = open_test_db();
    let cfg = plugins_enabled_test_config(Config { plugins_dir: dir.join("plugins"), ..Default::default() });
    let manager = new_plugin_package_manager(Some(Arc::new(cfg)), Some(db.db.clone()), None).expect("manager");
    let root = dir.0.to_string_lossy().into_owned();
    (manager, root, dir, db)
}

fn cfg_mut<'m>(manager: &'m mut PluginPackageManager<'_>) -> &'m mut Config {
    Arc::make_mut(manager.cfg.as_mut().unwrap())
}

fn loaded_plugin(name: &str, manifest: &RawJson, surface: &RawJson) -> LoadedPlugin {
    let manifest = crate::plugin_manifest::unmarshal_plugin_manifest(manifest.as_bytes()).unwrap_or_else(|err| panic!("{name}: manifest: {err:#}"));
    let mut plugin = LoadedPlugin::from_manifest(manifest);
    if !surface.is_empty() && surface.as_bytes() != b"null" {
        let surface: PluginRuntimeSurface = decode(name, surface.as_bytes());
        plugin.capabilities = surface.capabilities;
        plugin.virtual_interfaces = surface.virtual_interfaces;
        plugin.objects = surface.objects;
        plugin.hooks = surface.hooks;
        plugin.resources = surface.resources;
        plugin.actions = surface.actions;
        plugin.services = surface.services;
        plugin.event_subscriptions = surface.event_subscriptions;
        plugin.ring_subscriptions = surface.ring_subscriptions;
        plugin.ui = surface.ui;
    }
    plugin
}

const MASKED_FIELDS: &[&str] = &[
    "id",
    "created_at",
    "expires_at",
    "started_at",
    "candidate_fingerprint",
    "existing_fingerprint",
    "history_id",
    "previous_history_id",
    "group_id",
    "revoked_at",
    "stage_id",
    "batch_id",
    "recovery_batch_id",
    "source_fingerprint",
    "applied_at",
];

/// Go `riirPkgMaskText`.
fn mask_text(value: &str, root: &str) -> String {
    let mut value = if root.is_empty() { value.to_string() } else { value.replace(root, "@ROOT@") };
    value = regex::Regex::new(r"[0-9]{8}T[0-9]{6}\.[0-9]{9}Z-[0-9a-f]{8}").unwrap().replace_all(&value, "<history>").into_owned();
    regex::Regex::new(r"[0-9a-f]{32}").unwrap().replace_all(&value, "<id>").into_owned()
}

/// Go `riirPkgMaskValue`.
fn mask_value(value: GoValue, root: &str, key: &str) -> GoValue {
    match value {
        GoValue::Object(map) => GoValue::Object(map.into_iter().map(|(k, v)| {
            let masked = mask_value(v, root, &k);
            (k, masked)
        }).collect()),
        GoValue::Array(items) => GoValue::Array(items.into_iter().map(|item| mask_value(item, root, key)).collect()),
        GoValue::String(text) => {
            if MASKED_FIELDS.contains(&key) && !text.is_empty() {
                return s("<masked>");
            }
            if root.is_empty() {
                GoValue::String(text)
            } else {
                GoValue::String(text.replace(root, "@ROOT@"))
            }
        }
        other => other,
    }
}

/// Go `riirPkgMask`.
fn mask<T: json::Marshal + ?Sized>(value: &T, root: &str) -> GoValue {
    let data = json::marshal(value).expect("marshal");
    let decoded: GoValue = json::from_slice(&data).expect("decode");
    mask_value(decoded, root, "")
}

fn json_path(value: &str) -> String {
    let data = String::from_utf8(json::marshal(&value.to_string()).unwrap()).unwrap();
    data[1..data.len() - 1].to_string()
}

fn seed_pair(seed_hex: &str) -> ring::signature::Ed25519KeyPair {
    let seed = hex_decode(seed_hex).expect("seed hex");
    ring::signature::Ed25519KeyPair::from_seed_unchecked(&seed).expect("seed")
}

/// Go `riirPkgBuildArchive`'s files come from Go: the bytes Go built.
fn archive_bytes(archives: &BTreeMap<String, GoValue>, name: &str) -> Vec<u8> {
    let value = archives.get(name).and_then(|value| value.as_str()).unwrap_or_else(|| panic!("no Go archive for {name}"));
    veer_gocompat::base64::decode_string(value).expect("archive base64")
}

fn audit_rows(db: &veer_store::Db, root: &str) -> GoValue {
    let rows = veer_store::query_rows(db, "SELECT plugin_id, operation, actor, outcome, details_json FROM plugin_audit_logs ORDER BY id", &[], |row| {
        Ok((row.string(0)?, row.string(1)?, row.string(2)?, row.string(3)?, row.string(4)?))
    })
    .expect("audit rows");
    GoValue::Array(
        rows.into_iter()
            .map(|(plugin_id, operation, actor, outcome, details)| {
                let decoded: GoValue = json::from_slice(details.as_bytes()).unwrap_or(GoValue::Nil);
                GoValue::Object(BTreeMap::from([
                    ("plugin_id".to_string(), s(plugin_id)),
                    ("operation".to_string(), s(operation)),
                    ("actor".to_string(), s(actor)),
                    ("outcome".to_string(), s(outcome)),
                    ("details".to_string(), mask_value(decoded, root, "")),
                ]))
            })
            .collect(),
    )
}

fn list_or_null<T: json::Marshal>(result: &Result<Vec<T>>, root: &str) -> GoValue {
    match result {
        Ok(values) => mask(values, root),
        Err(_) => GoValue::Nil,
    }
}

fn run_case(case: &PackageCase, archives: &BTreeMap<String, GoValue>) -> BTreeMap<String, GoValue> {
    let name = case.name.as_str();
    let raw = case.input.as_bytes();
    let mut res: BTreeMap<String, GoValue> = BTreeMap::new();
    match case.kind.as_str() {
        "plugin" => {
            let input: PluginInput = decode(name, raw);
            let plugin = loaded_plugin(name, &input.manifest, &input.surface);
            let (entries, digest) = crate::plugin_package_stage::plugin_privilege_summary(&plugin);
            let surface = crate::plugin_package_stage::plugin_runtime_surface_from_loaded(&plugin);
            res.insert("entries".into(), GoValue::dynamic(entries.clone()));
            res.insert("digest".into(), s(digest));
            res.insert("surface_digest".into(), s(crate::plugin_package_stage::plugin_runtime_surface_digest(&surface)));
            res.insert("surface".into(), GoValue::dynamic(surface));
            res.insert("tier".into(), s(crate::plugin_package_stage::plugin_package_execution_tier(&plugin)));
            if let Some(previous) = input.previous.as_deref() {
                let previous = loaded_plugin(name, &previous.manifest, &previous.surface);
                let (previous_entries, _) = crate::plugin_package_stage::plugin_privilege_summary(&previous);
                res.insert("additions".into(), GoValue::dynamic(crate::plugin_package_stage::plugin_privilege_additions(&previous_entries, &entries)));
            }
            let state = |signed: bool, key: Option<PluginTrustKey>| {
                crate::plugin_package_stage::plugin_package_publisher_state(&PluginPackageVerifiedSignature { signed, trust_key: key, ..Default::default() }, &plugin)
            };
            res.insert("unsigned".into(), s(state(false, None).1));
            res.insert("unknown".into(), s(state(true, None).1));
            let scopes = input
                .keys
                .iter()
                .map(|key| {
                    let (trusted, status) = state(true, Some(key.clone()));
                    GoValue::Object(BTreeMap::from([
                        ("key".to_string(), s(key.id.clone())),
                        ("trusted".to_string(), GoValue::Bool(trusted)),
                        ("status".to_string(), s(status)),
                        ("error".to_string(), s(err_text(&validate_plugin_trust_key_scope(key, &plugin)))),
                    ]))
                })
                .collect();
            res.insert("scopes".into(), GoValue::Array(scopes));
        }
        "scope" => {
            let input: ScopeInput = decode(name, raw);
            let normalized = normalize_plugin_trust_scope(input.scope.as_deref());
            let other_normalized = normalize_plugin_trust_scope(input.other.as_deref());
            res.insert("normalized".into(), GoValue::dynamic(normalized.as_ref().ok().cloned().flatten()));
            res.insert("error".into(), s(err_text(&normalized)));
            res.insert("contains".into(), GoValue::Bool(plugin_trust_scope_contains(input.scope.as_deref(), input.other.as_deref())));
            res.insert("contained".into(), GoValue::Bool(plugin_trust_scope_contains(input.other.as_deref(), input.scope.as_deref())));
            res.insert("equal".into(), GoValue::Bool(equal_plugin_trust_scopes(input.scope.as_deref(), input.other.as_deref())));
            res.insert("restricted".into(), GoValue::Bool(plugin_trust_permissions_restricted(input.scope.as_deref())));
            let contains = match (&normalized, &other_normalized) {
                (Ok(a), Ok(b)) => GoValue::Bool(plugin_trust_scope_contains(a.as_deref(), b.as_deref())),
                _ => GoValue::Nil,
            };
            res.insert("normalized_contains".into(), contains);
        }
        "key_state" => {
            let key: PluginTrustKey = decode(name, raw);
            res.insert("error".into(), s(err_text(&validate_plugin_trust_key_state(&key))));
        }
        "decode" => {
            let value: String = decode(name, raw);
            let public_key = decode_plugin_trust_public_key(&value);
            res.insert("public_key".into(), s(public_key.as_ref().map(|key| hex_encode(key)).unwrap_or_default()));
            res.insert("public_key_error".into(), s(err_text(&public_key)));
            res.insert("key_id".into(), s(public_key.as_ref().map(|key| plugin_trust_key_id(key)).unwrap_or_default()));
            let signature = decode_plugin_package_signature(&value);
            res.insert("signature".into(), s(signature.as_ref().map(|sig| hex_encode(sig)).unwrap_or_default()));
            res.insert("signature_error".into(), s(err_text(&signature)));
        }
        "sign" => {
            let input: SignInput = decode(name, raw);
            let pair = seed_pair(&input.seed);
            let public = pair.public_key().as_ref().to_vec();
            let digest_bytes = hex_decode(&input.digest).unwrap_or_default();
            let mut message = if input.mutate == "v1" { b"veer-plugin-package-v1\x00".to_vec() } else { PLUGIN_PACKAGE_SIGNATURE_DOMAIN.to_vec() };
            message.extend_from_slice(&digest_bytes);
            let mut signature = pair.sign(&message).as_ref().to_vec();
            if input.mutate == "flip" {
                signature[0] ^= 0xff;
            }
            let b64 = veer_gocompat::base64::encode_to_string;
            let raw_b64 = |data: &[u8]| b64(data).trim_end_matches('=').to_string();
            let signer_id = plugin_trust_key_id(&public);
            let mut candidate = PluginPackageSignature { signer_id: signer_id.clone(), public_key: b64(&public), signature: b64(&signature) };
            match input.mutate.as_str() {
                "upper_id" => candidate.signer_id = candidate.signer_id.to_uppercase(),
                "raw" => {
                    candidate.public_key = raw_b64(&public);
                    candidate.signature = raw_b64(&signature);
                }
                "hex_key" => candidate.public_key = hex_encode(&public),
                "other_id" => candidate.signer_id = "0".repeat(32),
                "missing_signature" => candidate.signature.clear(),
                "unsigned" => candidate = PluginPackageSignature::default(),
                _ => {}
            }
            let (manager, root, _dir, _db) = test_manager();
            let mut key = PluginTrustKey {
                id: signer_id.clone(),
                name: "T".into(),
                public_key: b64(&public),
                status: PLUGIN_TRUST_STATUS_ACTIVE.into(),
                created_at: "2026-01-01T00:00:00Z".into(),
                ..Default::default()
            };
            match input.trust.as_str() {
                "revoked" => {
                    key.status = PLUGIN_TRUST_STATUS_REVOKED.into();
                    key.revoked_at = "2026-01-02T00:00:00Z".into();
                }
                "other_key" => {
                    let mut seed = hex_decode(&input.seed).unwrap();
                    seed[0] ^= 1;
                    let other = ring::signature::Ed25519KeyPair::from_seed_unchecked(&seed).unwrap();
                    key.public_key = b64(other.public_key().as_ref());
                }
                "bad_state" => key.replaced_by = "x".into(),
                _ => {}
            }
            if input.trust != "none" {
                write_plugin_package_json_atomic(&manager.state_path(&["trust", &format!("{signer_id}.json")]), &key, false).unwrap();
            }
            let verified = manager.verify_archive_signature(&input.digest, &candidate);
            let ok = verified.as_ref().ok().cloned().unwrap_or_default();
            res.insert("signature".into(), s(b64(&signature)));
            res.insert("signer_id".into(), s(signer_id));
            res.insert("error".into(), s(mask_text(&err_text(&verified), &root)));
            res.insert("signed".into(), GoValue::Bool(ok.signed));
            res.insert("verified_signer".into(), s(ok.signer_id));
            res.insert("verified_key".into(), s(ok.public_key));
            res.insert("trust_key".into(), GoValue::dynamic(ok.trust_key));
        }
        "probation" => {
            let record: PluginPackageProbation = decode(name, raw);
            res.insert("error".into(), s(err_text(&crate::plugin_package_probation::validate_plugin_package_probation(&record))));
        }
        "group" => {
            let group: PluginPackageProbationGroup = decode(name, raw);
            res.insert("error".into(), s(err_text(&crate::plugin_package_probation_group::validate_plugin_package_probation_group(&group))));
        }
        "provenance" => {
            let input: ProvenanceInput = decode(name, raw);
            let result = crate::plugin_package_provenance::validate_plugin_package_provenance_for_package(input.provenance.as_deref(), &input.plugin_id, &input.version);
            res.insert("error".into(), s(err_text(&result)));
        }
        "history_id" => {
            let input: HistoryInput = decode(name, raw);
            let created_at = GoTime::parse(RFC3339_NANO, &input.created_at).expect("created_at");
            let id = crate::plugin_package_apply::plugin_package_history_id(&created_at, &input.tx);
            res.insert("valid".into(), GoValue::Bool(crate::plugin_package_apply::valid_plugin_package_history_id(&id)));
            res.insert("id".into(), s(id));
        }
        "valid_history" => {
            let value: String = decode(name, raw);
            res.insert("valid".into(), GoValue::Bool(crate::plugin_package_apply::valid_plugin_package_history_id(&value)));
        }
        "batch_ids" => {
            let values: GoSlice<String> = decode(name, raw);
            let ids = crate::plugin_package_batch::normalize_plugin_package_batch_plugin_ids(&values);
            res.insert("ids".into(), GoValue::dynamic(GoSlice::from(ids)));
        }
        "fatal" => {
            let value: String = decode(name, raw);
            res.insert("fatal".into(), GoValue::Bool(crate::plugin_package_probation::plugin_package_probation_fatal_control_error(&value)));
        }
        "tx" | "batch_tx" => {
            let (manager, _root, _dir, _db) = test_manager();
            let text = String::from_utf8(raw.to_vec())
                .unwrap()
                .replace("@PLUGINS@", &json_path(&manager.plugins_root))
                .replace("@STATE@", &json_path(&manager.state_root));
            let result = if case.kind == "tx" {
                let tx: PluginPackageTransaction = decode(name, text.as_bytes());
                manager.validate_transaction_paths(&tx)
            } else {
                let tx: PluginPackageBatchTransaction = decode(name, text.as_bytes());
                manager.validate_plugin_package_batch_transaction(&tx)
            };
            res.insert("error".into(), s(err_text(&result)));
        }
        "quota" => {
            let input: QuotaInput = decode(name, raw);
            let (mut manager, root, _dir, _db) = test_manager();
            cfg_mut(&mut manager).plugins_max_installed = input.max_installed;
            cfg_mut(&mut manager).plugins_max_staged = input.max_staged;
            cfg_mut(&mut manager).plugins_storage_limit_mb = input.storage_mb;
            let place = |path: &str| {
                let path = path.replace("@PLUGINS@", &manager.plugins_root).replace("@STATE@", &manager.state_root);
                crate::plugin_control_runtime::pending::filepath_from_slash(&path)
            };
            for dir in input.dirs.iter() {
                std::fs::create_dir_all(place(dir)).unwrap();
            }
            for file in input.files.iter() {
                let path = place(&file.path);
                std::fs::create_dir_all(std::path::Path::new(&path).parent().unwrap()).unwrap();
                std::fs::File::create(&path).unwrap().set_len(file.size as u64).unwrap();
            }
            let usage = crate::plugin_package_quota::measure_plugin_package_managed_usage(&[manager.plugins_root.as_str(), manager.state_root.as_str()]);
            let ok = usage.as_ref().ok().copied().unwrap_or_default();
            res.insert(
                "usage".into(),
                GoValue::Object(BTreeMap::from([
                    ("entries".to_string(), GoValue::Int(ok.entries)),
                    ("bytes".to_string(), GoValue::Int(ok.bytes)),
                    ("error".to_string(), s(err_text(&usage))),
                ])),
            );
            let installed = crate::plugin_package_quota::count_plugin_package_directories(&manager.plugins_root).unwrap_or(0);
            let staged = crate::plugin_package_quota::count_plugin_package_directories(&manager.state_path(&["staging"])).unwrap_or(0);
            res.insert("counts".into(), GoValue::Array(vec![GoValue::Int(installed), GoValue::Int(staged)]));
            res.insert(
                "limits".into(),
                GoValue::Array(vec![
                    GoValue::Int(manager.plugin_package_max_installed()),
                    GoValue::Int(manager.plugin_package_max_staged()),
                    GoValue::Int(manager.plugin_package_storage_limit()),
                ]),
            );
            res.insert("installed_error".into(), s(err_text(&manager.enforce_plugin_package_installed_quota(input.additional))));
            res.insert("storage_error".into(), s(mask_text(&err_text(&manager.enforce_plugin_package_storage_quota(input.reserve)), &root)));
            res.insert("stage_error".into(), s(mask_text(&err_text(&manager.enforce_plugin_package_stage_quota()), &root)));
        }
        "stage" => run_stage_case(case, archives, &mut res),
        other => panic!("{name}: unknown kind {other:?}"),
    }
    res
}

fn signed_container(archive: &[u8], seed: &str) -> Vec<u8> {
    let pair = seed_pair(seed);
    let public = pair.public_key().as_ref().to_vec();
    let digest = sha2::Sha256::digest(archive);
    let mut message = PLUGIN_PACKAGE_SIGNATURE_DOMAIN.to_vec();
    message.extend_from_slice(&digest);
    let metadata = PluginPackageSignatureFile {
        version: PLUGIN_PACKAGE_SIGNATURE_FILE_VERSION,
        signer_id: plugin_trust_key_id(&public),
        public_key: veer_gocompat::base64::encode_to_string(&public),
        archive_sha256: hex_encode(&digest),
        signature: veer_gocompat::base64::encode_to_string(pair.sign(&message).as_ref()),
        created_at: "2026-01-01T00:00:00Z".into(),
    };
    let metadata_data = json::marshal(&metadata).unwrap();
    let mut zip = StoredZipWriter::new(Vec::new());
    zip.add(PLUGIN_PACKAGE_CONTAINER_ARCHIVE_NAME, &mut &archive[..]).unwrap();
    zip.add(PLUGIN_PACKAGE_CONTAINER_SIGNATURE_NAME, &mut &metadata_data[..]).unwrap();
    zip.finish().unwrap()
}

fn run_stage_case(case: &PackageCase, archives: &BTreeMap<String, GoValue>, res: &mut BTreeMap<String, GoValue>) {
    let name = case.name.as_str();
    let input: StageInput = decode(name, case.input.as_bytes());
    let (mut manager, root, _dir, db) = test_manager();
    cfg_mut(&mut manager).plugins_remote_install_enabled = input.remote_install;
    if input.require_signed {
        cfg_mut(&mut manager).plugins_require_signed = Some(Box::new(true));
    }
    let mut installed = Vec::new();
    for i in 0..input.installed.len() {
        let archive = archive_bytes(archives, &format!("{name}#{i}"));
        let result = manager.stage(&mut &archive[..]).and_then(|stage| {
            manager.apply_stage(&PluginPackageApplyRequest {
                stage_id: stage.id.clone(),
                approved_privilege_digest: stage.privilege_digest.clone(),
                approve_unsigned: true,
                ..Default::default()
            })
        });
        assert!(result.is_ok() || input.install_errors_ok, "{name}: install {i}: {:#}", result.as_ref().unwrap_err());
        installed.push(s(mask_text(&err_text(&result), &root)));
    }
    res.insert("installed".into(), GoValue::Array(installed));
    for trust in input.trust.iter() {
        let public = seed_pair(&trust.seed).public_key().as_ref().to_vec();
        let key = manager
            .add_trust_key(&PluginTrustKeyRequest {
                name: trust.name.clone(),
                public_key: veer_gocompat::base64::encode_to_string(&public),
                scope: trust.scope.clone(),
                ..Default::default()
            })
            .unwrap_or_else(|err| panic!("{name}: trust: {err:#}"));
        if trust.revoked {
            manager.delete_trust_key(&key.id).unwrap();
        }
    }
    let upload = archive_bytes(archives, name);
    if !input.signer.is_empty() {
        // The container is Go's bytes; the writer must give the same.
        let scratch = TempDir::new();
        std::fs::write(scratch.join("upload"), &upload).unwrap();
        crate::plugin_package_container::extract_plugin_package_container(&scratch.join("upload"), &scratch.join("archive")).expect("Go's container");
        let archive = std::fs::read(scratch.join("archive")).unwrap();
        assert!(signed_container(&archive, &input.signer) == upload, "{name}: this port's signed container differs from Go's");
    }
    let stage = manager.stage_with_deferred_relationships(&mut &upload[..], input.deferred);
    res.insert("stage_error".into(), s(mask_text(&err_text(&stage), &root)));
    if let Ok(stage) = stage {
        res.insert("stage".into(), mask(&stage, &root));
        let loaded = manager.load_stage(&stage.id);
        res.insert("load_error".into(), s(mask_text(&err_text(&loaded), &root)));
        if let Ok(loaded) = loaded.as_ref() {
            res.insert("loaded".into(), mask(loaded, &root));
        }
        if let Some(apply) = input.apply.as_deref() {
            let mut request = PluginPackageApplyRequest {
                stage_id: stage.id.clone(),
                approve_unsigned: apply.approve_unsigned,
                approve_publisher: apply.approve_publisher,
                remember_publisher: apply.remember_publisher,
                ..Default::default()
            };
            if apply.approve_digest {
                request.approved_privilege_digest = stage.privilege_digest.clone();
            }
            if input.deferred {
                let result = manager.apply_batch(&PluginPackageBatchApplyRequest { stages: GoSlice::from(vec![request]) });
                res.insert("apply_error".into(), s(mask_text(&err_text(&result), &root)));
                res.insert("apply".into(), mask(&result.unwrap_or_default(), &root));
            } else {
                let result = manager.apply_stage(&request);
                res.insert("apply_error".into(), s(mask_text(&err_text(&result), &root)));
                res.insert("apply".into(), mask(&result.unwrap_or_default(), &root));
            }
            let keys = manager.list_trust_keys();
            res.insert("trust_keys".into(), list_or_null(&keys, &root));
            res.insert("trust_error".into(), s(err_text(&keys)));
            let history = manager.list_history(&stage.plugin_id);
            res.insert("history".into(), list_or_null(&history, &root));
            res.insert("history_error".into(), s(err_text(&history)));
            let probations = manager.list_probations();
            res.insert("probations".into(), list_or_null(&probations, &root));
            res.insert("probation_error".into(), s(err_text(&probations)));
            let groups = manager.list_probation_groups();
            res.insert("groups".into(), list_or_null(&groups, &root));
            res.insert("group_error".into(), s(err_text(&groups)));
        }
    }
    res.insert("audit".into(), audit_rows(&db.db, &root));
    let mut names = Vec::new();
    collect_names(&manager.plugins_root, "", &mut names);
    names.sort();
    res.insert("installed_files".into(), GoValue::Array(names.into_iter().map(GoValue::String).collect()));
}

fn collect_names(root: &str, rel: &str, out: &mut Vec<String>) {
    let dir = if rel.is_empty() { root.to_string() } else { std::path::Path::new(root).join(rel).to_string_lossy().into_owned() };
    let Ok(entries) = std::fs::read_dir(&dir) else { return };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let child = if rel.is_empty() { name } else { format!("{rel}/{name}") };
        out.push(child.clone());
        if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
            collect_names(root, &child, out);
        }
    }
}

/// Every case of cases.json gives Go's line.
#[test]
fn package_cases_match_go() {
    let mut cases: GoSlice<PackageCase> = GoSlice::nil();
    json::unmarshal(CASES.as_bytes(), &mut cases).expect("cases.json");
    let archives: BTreeMap<String, GoValue> = json::from_slice(ARCHIVES.as_bytes()).expect("stage-archives.json");
    let want: Vec<&str> = RESULTS.lines().collect();
    assert_eq!(want.len(), cases.len(), "results.jsonl has {} lines for {} cases (regenerate it)", want.len(), cases.len());
    let mut failures = Vec::new();
    for (case, want) in cases.iter().zip(want) {
        let mut result = run_case(case, &archives);
        result.insert("name".into(), s(case.name.clone()));
        let got = String::from_utf8(json::marshal(&GoValue::Object(result)).unwrap()).unwrap();
        if got != want {
            failures.push(format!("{}:\n  got  {got}\n  want {want}", case.name));
        }
    }
    assert!(failures.is_empty(), "{} of {} cases differ from Go:\n{}", failures.len(), cases.len(), failures.join("\n"));
}
