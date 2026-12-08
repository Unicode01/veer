//! Port of plugin_package_trust_rotation_test.go.

use veer_gocompat::time::{GoTime, RFC3339_NANO};

use super::*;
use crate::plugin_package_trust::test_support::*;
use crate::plugin_package_trust::write_plugin_package_json_atomic;
use crate::plugin_package_types::{PluginPackageSignature, PluginTrustKeyRequest, PLUGIN_PACKAGE_PUBLISHER_REVOKED};

/// Go TestPluginTrustRotationRevokesOldSigner.
#[test]
fn rotation_revokes_old_signer() {
    let manager = new_plugin_package_manager_for_test();
    let old_signer = TestSigner::generate();
    let old_key = manager
        .add_trust_key(&PluginTrustKeyRequest { name: "Old Publisher".into(), public_key: old_signer.public_key_base64(), ..Default::default() })
        .expect("AddTrustKey(old)");
    let new_signer = TestSigner::generate();
    let new_key = manager
        .add_trust_key(&PluginTrustKeyRequest {
            name: "New Publisher".into(),
            public_key: new_signer.public_key_base64(),
            replaces: old_key.id.clone(),
            ..Default::default()
        })
        .expect("AddTrustKey(new)");
    let keys = manager.list_trust_keys().expect("ListTrustKeys");
    let old = keys.iter().find(|key| key.id == old_key.id).expect("old key");
    let new = keys.iter().find(|key| key.id == new_key.id).expect("new key");
    assert!(old.status == PLUGIN_TRUST_STATUS_REVOKED && old.replaced_by == new_key.id && !old.revoked_at.is_empty(), "old trust key = {old:?}");
    assert_eq!(new.status, PLUGIN_TRUST_STATUS_ACTIVE, "new trust key = {new:?}");

    let archive = build_plugin_package_for_test(&PluginPackageTestSpec::new("rotated_signer", "1.0.0"));
    let old_signature = veer_gocompat::base64::encode_to_string(&old_signer.sign_archive(&archive));
    let old_stage = manager
        .stage(
            &mut &build_signed_plugin_package_for_test(
                &archive,
                &PluginPackageSignature { signer_id: old_key.id.clone(), public_key: old_key.public_key.clone(), signature: old_signature },
            )[..],
        )
        .expect("revoked publisher stage");
    assert!(old_stage.publisher_status == PLUGIN_PACKAGE_PUBLISHER_REVOKED && !old_stage.trusted, "revoked publisher stage = {old_stage:?}");
    let new_signature = veer_gocompat::base64::encode_to_string(&new_signer.sign_archive(&archive));
    manager
        .stage(
            &mut &build_signed_plugin_package_for_test(
                &archive,
                &PluginPackageSignature { signer_id: new_key.id.clone(), public_key: new_key.public_key.clone(), signature: new_signature },
            )[..],
        )
        .expect("replacement signer stage");
    assert!(
        manager.add_trust_key(&PluginTrustKeyRequest { name: "Revive Old".into(), public_key: old_key.public_key.clone(), ..Default::default() }).is_err(),
        "revoked public key was re-added"
    );
}

/// Go TestPluginTrustRotationJournalRecoversOnManagerStartup.
#[test]
fn rotation_journal_recovers_on_manager_startup() {
    let manager = new_plugin_package_manager_for_test();
    let old_signer = TestSigner::generate();
    let old_key = manager
        .add_trust_key(&PluginTrustKeyRequest { name: "Old".into(), public_key: old_signer.public_key_base64(), ..Default::default() })
        .expect("AddTrustKey");
    let new_signer = TestSigner::generate();
    let now = GoTime::now().utc().format(RFC3339_NANO);
    let new_key = PluginTrustKey {
        id: new_signer.id(),
        name: "New".into(),
        public_key: new_signer.public_key_base64(),
        status: PLUGIN_TRUST_STATUS_ACTIVE.into(),
        created_at: now.clone(),
        ..Default::default()
    };
    let journal = PluginTrustRotationJournal {
        format_version: PLUGIN_TRUST_ROTATION_FORMAT_VERSION,
        id: "a".repeat(32),
        old_key_id: old_key.id.clone(),
        new_key: new_key.clone(),
        created_at: now.clone(),
        revoked_at: now,
    };
    write_plugin_package_json_atomic(&manager.state_path(&["trust-rotations", &format!("{}.json", journal.id)]), &journal, false).unwrap();

    let recovered = manager.reopen().expect("newPluginPackageManager");
    let old_recovered = recovered.load_plugin_trust_key(&old_key.id).expect("old key");
    let new_recovered = recovered.load_plugin_trust_key(&new_key.id).expect("new key");
    assert!(
        old_recovered.status == PLUGIN_TRUST_STATUS_REVOKED && old_recovered.replaced_by == new_key.id && new_recovered.status == PLUGIN_TRUST_STATUS_ACTIVE,
        "recovered trust keys old={old_recovered:?} new={new_recovered:?}"
    );
    assert!(dir_names(&manager.state_path(&["trust-rotations"])).is_empty(), "rotation journals left");
}
