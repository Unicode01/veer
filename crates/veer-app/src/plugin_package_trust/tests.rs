//! Port of plugin_package_trust_scope_test.go and the trust store checks
//! of plugin_package_trust.go.

use veer_gocompat::json::GoSlice;

use super::*;
use crate::model::PluginControl;
use crate::plugin_package_trust::test_support::*;
use crate::plugin_package_types::{
    PluginPackageApplyRequest, PluginPackageStage, PLUGIN_PACKAGE_PUBLISHER_SCOPE_MISMATCH, PLUGIN_PACKAGE_SIGNATURE_DOMAIN,
};
use crate::plugin_runtime::PLUGIN_STABILITY_STABLE;

const ON_RECONCILE: &str = "exports.onReconcile = function () {};";

fn strings(values: &[&str]) -> GoSlice<String> {
    GoSlice::from(values.iter().map(|value| value.to_string()).collect::<Vec<_>>())
}

/// Go `stageSignedPluginPackageForTrustScopeTest`.
fn stage_signed(manager: &PluginPackageManager<'_>, key: &PluginTrustKey, signer: &TestSigner, archive: &[u8]) -> Result<PluginPackageStage> {
    let signature = PluginPackageSignature {
        signer_id: key.id.clone(),
        public_key: key.public_key.clone(),
        signature: veer_gocompat::base64::encode_to_string(&signer.sign_archive(archive)),
    };
    manager.stage(&mut &build_signed_plugin_package_for_test(archive, &signature)[..])
}

/// Go `assertPluginPackagePublisherScopeMismatch`.
fn assert_scope_mismatch(manager: &PluginPackageManager<'_>, key: &PluginTrustKey, signer: &TestSigner, archive: &[u8]) {
    let stage = stage_signed(manager, key, signer, archive).expect("stage scope-mismatched package");
    assert!(stage.signed && !stage.trusted && stage.publisher_status == PLUGIN_PACKAGE_PUBLISHER_SCOPE_MISMATCH, "scope-mismatched stage = {stage:?}");
    let err = err_text(&manager.apply_stage(&PluginPackageApplyRequest {
        stage_id: stage.id.clone(),
        approved_privilege_digest: stage.privilege_digest.clone(),
        ..Default::default()
    }));
    assert!(err.contains("approve_publisher"), "scope-mismatched apply error = {err}");
}

fn stable_control(id: &'static str, version: &'static str, stability: &'static str, permissions: &[&'static str]) -> Vec<u8> {
    let mut spec = PluginPackageTestSpec::new(id, version);
    spec.stability = stability;
    spec.permissions = permissions.to_vec();
    spec.control = ON_RECONCILE.to_string();
    build_plugin_package_for_test(&spec)
}

/// Go TestPluginTrustScopeAllowsOnlyDeclaredPluginAndPermissions.
#[test]
fn scope_allows_only_declared_plugin_and_permissions() {
    let manager = new_plugin_package_manager_for_test();
    let signer = TestSigner::generate();
    let key = manager
        .add_trust_key(&PluginTrustKeyRequest {
            name: "Scoped Publisher".into(),
            public_key: signer.public_key_base64(),
            scope: Some(Box::new(PluginTrustScope {
                plugin_ids: strings(&["vendor_*"]),
                permissions: strings(&["plugin.register"]),
                execution_tiers: strings(&[PLUGIN_PACKAGE_EXECUTION_TIER_CONTROL]),
                stabilities: strings(&[PLUGIN_STABILITY_STABLE]),
                ..Default::default()
            })),
            ..Default::default()
        })
        .expect("AddTrustKey");
    assert!(key.scope.as_ref().is_some_and(|scope| scope.plugin_ids[..] == ["vendor_*".to_string()]), "normalized trust scope = {:?}", key.scope);
    let allowed = stable_control("vendor_router", "1.0.0", PLUGIN_STABILITY_STABLE, &["plugin.register"]);
    let stage = stage_signed(&manager, &key, &signer, &allowed).expect("stage allowed package");
    assert!(equal_plugin_trust_scopes(stage.signer_scope.as_deref(), key.scope.as_deref()), "stage signer scope = {:?}", stage.signer_scope);
    assert_scope_mismatch(&manager, &key, &signer, &stable_control("other_router", "1.0.0", PLUGIN_STABILITY_STABLE, &["plugin.register"]));
    assert_scope_mismatch(&manager, &key, &signer, &stable_control("vendor_router", "1.1.0", PLUGIN_STABILITY_STABLE, &["kv", "plugin.register"]));
    assert_scope_mismatch(&manager, &key, &signer, &stable_control("vendor_router", "1.1.0", crate::plugin_runtime::PLUGIN_STABILITY_PREVIEW, &["plugin.register"]));
}

/// Go TestPluginTrustScopeRejectsDataplaneTier.
#[test]
fn scope_rejects_dataplane_tier() {
    let key = PluginTrustKey {
        id: "a".repeat(32),
        scope: Some(Box::new(PluginTrustScope { execution_tiers: strings(&[PLUGIN_PACKAGE_EXECUTION_TIER_CONTROL]), ..Default::default() })),
        ..Default::default()
    };
    let plugin = LoadedPlugin {
        plugin_manifest_id: "vendor_filter".into(),
        plugin_manifest__stability: PLUGIN_STABILITY_STABLE.into(),
        plugin_manifest__control: Some(Box::new(PluginControl { permissions: strings(&["ebpf.load"]), ..Default::default() })),
        ..Default::default()
    };
    let err = err_text(&validate_plugin_trust_key_scope(&key, &plugin));
    assert!(err.contains("not authorized for dataplane execution tier"), "dataplane scope error = {err}");
}

/// Go TestPluginTrustKeyRotationInheritsAndCannotBroadenScope.
#[test]
fn key_rotation_inherits_and_cannot_broaden_scope() {
    let manager = new_plugin_package_manager_for_test();
    let old_key = manager
        .add_trust_key(&PluginTrustKeyRequest {
            name: "Old Scoped Publisher".into(),
            public_key: TestSigner::generate().public_key_base64(),
            scope: Some(Box::new(PluginTrustScope { plugin_ids: strings(&["vendor_*"]), permissions: strings(&["plugin.register"]), ..Default::default() })),
            ..Default::default()
        })
        .expect("AddTrustKey(old)");
    let inherited = manager
        .add_trust_key(&PluginTrustKeyRequest {
            name: "Inherited Scope".into(),
            public_key: TestSigner::generate().public_key_base64(),
            replaces: old_key.id.clone(),
            ..Default::default()
        })
        .expect("AddTrustKey(inherited)");
    assert!(equal_plugin_trust_scopes(inherited.scope.as_deref(), old_key.scope.as_deref()), "inherited scope = {:?}", inherited.scope);
    let err = err_text(&manager.add_trust_key(&PluginTrustKeyRequest {
        name: "Broader Scope".into(),
        public_key: TestSigner::generate().public_key_base64(),
        replaces: inherited.id.clone(),
        scope: Some(Box::new(PluginTrustScope { permissions: strings(&["plugin.register"]), ..Default::default() })),
    }));
    assert!(err.contains("cannot be broader"), "broader replacement scope error = {err}");
    let narrower = manager
        .add_trust_key(&PluginTrustKeyRequest {
            name: "Narrower Scope".into(),
            public_key: TestSigner::generate().public_key_base64(),
            replaces: inherited.id.clone(),
            scope: Some(Box::new(PluginTrustScope { plugin_ids: strings(&["vendor_router"]), permissions: strings(&["plugin.register"]), ..Default::default() })),
        })
        .expect("narrow replacement scope");
    assert!(narrower.scope.as_ref().is_some_and(|scope| scope.plugin_ids[..] == ["vendor_router".to_string()]), "narrower scope = {:?}", narrower.scope);
}

/// Go TestPluginPackageStageUsesCurrentSignerScope.
#[test]
fn stage_uses_current_signer_scope() {
    let manager = new_plugin_package_manager_for_test();
    let signer = TestSigner::generate();
    let mut key = manager
        .add_trust_key(&PluginTrustKeyRequest {
            name: "Mutable Publisher".into(),
            public_key: signer.public_key_base64(),
            scope: Some(Box::new(PluginTrustScope { plugin_ids: strings(&["vendor_*"]), ..Default::default() })),
            ..Default::default()
        })
        .expect("AddTrustKey");
    let archive = build_plugin_package_for_test(&PluginPackageTestSpec::new("vendor_router", "1.0.0"));
    let stage = stage_signed(&manager, &key, &signer, &archive).expect("Stage()");
    key.scope = Some(Box::new(PluginTrustScope { plugin_ids: strings(&["vendor_router"]), ..Default::default() }));
    write_plugin_package_json_atomic(&manager.state_path(&["trust", &format!("{}.json", key.id)]), &key, true).unwrap();
    let loaded = manager.load_stage(&stage.id).expect("LoadStage() after scope update");
    assert!(loaded.trusted && equal_plugin_trust_scopes(loaded.signer_scope.as_deref(), key.scope.as_deref()), "stage signer scope = {:?}", loaded.signer_scope);
}

/// Go TestNormalizePluginTrustScopeRejectsEmptyAndInvalidValues.
#[test]
fn normalize_trust_scope_rejects_empty_and_invalid_values() {
    for scope in [
        PluginTrustScope::default(),
        PluginTrustScope { plugin_ids: strings(&["../escape"]), ..Default::default() },
        PluginTrustScope { plugin_ids: strings(&["vendor_*_bad"]), ..Default::default() },
        PluginTrustScope { execution_tiers: strings(&["native"]), ..Default::default() },
        PluginTrustScope { stabilities: strings(&["unstable"]), ..Default::default() },
    ] {
        assert!(normalize_plugin_trust_scope(Some(&scope)).is_err(), "normalizePluginTrustScope({scope:?}) succeeded");
    }
}

/// The signature covers the domain and the archive digest; Go's key and
/// signature encodings are accepted.
#[test]
fn signature_verification_follows_go() {
    let manager = new_plugin_package_manager_for_test();
    let signer = TestSigner::generate();
    let archive = b"archive bytes";
    let digest = hex_encode(&sha2::Sha256::digest(archive));
    let mut message = PLUGIN_PACKAGE_SIGNATURE_DOMAIN.to_vec();
    message.extend_from_slice(&sha2::Sha256::digest(archive));
    let signature = signer.sign(&message);
    for (public_key, signature_text) in [
        (signer.public_key_base64(), veer_gocompat::base64::encode_to_string(&signature)),
        (signer.public_key_base64().trim_end_matches('=').to_string(), veer_gocompat::base64::encode_to_string(&signature).trim_end_matches('=').to_string()),
    ] {
        let verified = manager
            .verify_archive_signature(&digest, &PluginPackageSignature { signer_id: signer.id().to_uppercase(), public_key, signature: signature_text })
            .expect("verify");
        assert!(verified.signed && verified.signer_id == signer.id() && verified.public_key == signer.public_key_base64() && verified.trust_key.is_none());
    }
    // 128 hex digits are valid base64 (96 bytes): Go never takes a hex
    // signature, and neither does this port.
    let err = err_text(&manager.verify_archive_signature(
        &digest,
        &PluginPackageSignature { signer_id: signer.id(), public_key: signer.public_key_base64(), signature: hex_encode(&signature) },
    ));
    assert_eq!(err, "Ed25519 signature must be 64 bytes");
    assert!(manager.verify_archive_signature(&digest, &PluginPackageSignature::default()).is_ok_and(|verified| !verified.signed));
    let err = err_text(&manager.verify_archive_signature(&digest, &PluginPackageSignature { signer_id: signer.id(), ..Default::default() }));
    assert_eq!(err, "signer id, public key, and signature are all required");
    let err = err_text(&manager.verify_archive_signature(
        &"0".repeat(63),
        &PluginPackageSignature { signer_id: signer.id(), public_key: signer.public_key_base64(), signature: veer_gocompat::base64::encode_to_string(&signature) },
    ));
    assert_eq!(err, "invalid plugin archive digest");
    let err = err_text(&manager.verify_archive_signature(
        &hex_encode(&sha2::Sha256::digest(b"other")),
        &PluginPackageSignature { signer_id: signer.id(), public_key: signer.public_key_base64(), signature: veer_gocompat::base64::encode_to_string(&signature) },
    ));
    assert_eq!(err, "plugin package signature verification failed");
}

use sha2::Digest;

/// Trust key names, ids and revocation as Go checks them.
#[test]
fn trust_key_store_checks() {
    let manager = new_plugin_package_manager_for_test();
    let signer = TestSigner::generate();
    for name in ["", "  ", "line\nbreak"] {
        let err = err_text(&manager.add_trust_key(&PluginTrustKeyRequest { name: name.into(), public_key: signer.public_key_base64(), ..Default::default() }));
        assert_eq!(err, "trust key name must contain 1 to 128 printable characters", "name {name:?}");
    }
    let key = manager.add_trust_key(&PluginTrustKeyRequest { name: " Publisher ".into(), public_key: signer.public_key_base64(), ..Default::default() }).unwrap();
    assert_eq!(key.name, "Publisher");
    let err = err_text(&manager.add_trust_key(&PluginTrustKeyRequest { name: "Again".into(), public_key: signer.public_key_base64(), ..Default::default() }));
    assert_eq!(err, format!("trust key {} already exists", key.id));
    assert_eq!(err_text(&manager.delete_trust_key("zz")), "invalid trust key id");
    assert_eq!(err_text(&manager.delete_trust_key(&"g".repeat(32))), "invalid trust key id");
    assert_eq!(err_text(&manager.delete_trust_key(&"0".repeat(32))), format!("trust key {} not found", "0".repeat(32)));
    manager.delete_trust_key(&key.id.to_uppercase()).expect("revoke");
    assert_eq!(err_text(&manager.delete_trust_key(&key.id)), format!("trust key {} is already revoked", key.id));
    let keys = manager.list_trust_keys().unwrap();
    assert!(keys.len() == 1 && keys[0].status == PLUGIN_TRUST_STATUS_REVOKED && !keys[0].revoked_at.is_empty());
    // A trust file under another name fails the integrity check.
    std::fs::copy(manager.state_path(&["trust", &format!("{}.json", key.id)]), manager.state_path(&["trust", &format!("{}.json", "1".repeat(32))])).unwrap();
    assert_eq!(err_text(&manager.list_trust_keys()), format!("trust key {}.json failed integrity validation", "1".repeat(32)));
}
