//! Port of plugin_package_test.go: stage, apply, batch, probation,
//! rollback, uninstall and recovery of plugin packages (the repository
//! cases are 3c-13's).

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use veer_gocompat::json::GoSlice;
use veer_gocompat::time::{GoTime, RFC3339_NANO};

use crate::model::{LoadedPlugin, PluginCompatibility, PluginControl, PluginEventAccess, PluginResourceAccess, PluginUI, PluginUIResourceAccess};
use crate::plugin_package_batch::*;
use crate::plugin_package_probation::plugin_package_probation_fatal_control_error;
use crate::plugin_package_stage::{plugin_privilege_additions, plugin_privilege_summary, plugin_directory_fingerprint};
use crate::plugin_package_trust::test_support::*;
use crate::plugin_package_trust::{plugin_package_error_is_not_exist, plugin_trust_key_id, write_plugin_package_json_atomic};
use crate::plugin_package_types::*;
use crate::plugin_runtime::{PLUGIN_STABILITY_LAB, PLUGIN_STABILITY_STABLE};

use super::*;

const ON_RECONCILE: &str = "exports.onReconcile = function () {};";

fn spec(id: &'static str, version: &'static str) -> PluginPackageTestSpec {
    PluginPackageTestSpec::new(id, version)
}

fn with_control(mut spec: PluginPackageTestSpec, permissions: &[&'static str], control: &str) -> PluginPackageTestSpec {
    spec.permissions = permissions.to_vec();
    spec.control = control.to_string();
    spec
}

fn counter() -> Arc<AtomicUsize> {
    Arc::new(AtomicUsize::new(0))
}

fn version_of(manager: &PluginPackageManager<'_>, plugin_id: &str) -> Option<String> {
    manager.load_current_plugin(plugin_id).expect("load current plugin").map(|plugin| plugin.version().to_string())
}

fn assert_contains(result: &anyhow::Result<impl std::fmt::Debug>, want: &str, what: &str) {
    let text = err_text(result);
    assert!(result.is_err() && text.contains(want), "{what}: error = {text:?} (ok = {}), want {want:?}", result.is_ok());
}

/// Go TestPluginPackageStageRejectsUnavailableRequiredHostFeature.
#[test]
fn stage_rejects_unavailable_required_host_feature() {
    crate::plugin_host_preflight::set_plugin_host_kernel_capabilities_override(Some(veer_model::kernelcap::KernelCapabilities {
        os: "linux".to_string(),
        tc: veer_model::kernelcap::CapabilityCheck { reason: "test TC attach unavailable".to_string(), ..Default::default() },
        ..Default::default()
    }));
    let manager = new_plugin_package_manager_for_test();
    let mut needs_tc = spec("needs_tc", "1.0.0");
    needs_tc.compatibility = Some(PluginCompatibility { features: GoSlice::from(vec!["dataplane.tc_pipeline.v2".to_string()]), ..Default::default() });
    let result = manager.stage(&mut &build_plugin_package_for_test(&needs_tc)[..]);
    crate::plugin_host_preflight::set_plugin_host_kernel_capabilities_override(None);
    let text = err_text(&result);
    assert!(text.contains("plugin candidate host preflight failed") && text.contains("test TC attach unavailable"), "Stage() host preflight error = {text}");
}

/// Go TestPluginPackageUnsignedInstallAndPrivilegeApproval.
#[test]
fn unsigned_install_and_privilege_approval() {
    let manager = new_plugin_package_manager_for_test();
    let archive = build_plugin_package_for_test(&with_control(spec("managed_plugin", "1.0.0"), &["kv", "plugin.register"], ON_RECONCILE));
    let stage = manager.stage(&mut &archive[..]).expect("Stage()");
    assert!(!stage.trusted && !stage.signed && !stage.privilege_additions.is_empty(), "stage trust/privileges = {stage:?}");
    assert_contains(
        &manager.apply_stage(&PluginPackageApplyRequest { stage_id: stage.id.clone(), approved_privilege_digest: stage.privilege_digest.clone(), ..Default::default() }),
        "approve_unsigned",
        "ApplyStage(unsigned)",
    );
    assert_contains(&manager.apply_stage(&unsigned_request(&stage)), "approval digest", "ApplyStage(unapproved)");
    let result = manager
        .apply_stage(&PluginPackageApplyRequest { approved_privilege_digest: stage.privilege_digest.clone(), ..unsigned_request(&stage) })
        .expect("ApplyStage()");
    assert!(result.plugin_id == "managed_plugin" && result.version == "1.0.0" && result.operation == "install", "install result = {result:?}");
    assert_eq!(version_of(&manager, "managed_plugin").as_deref(), Some("1.0.0"));
}

/// Go TestPluginPackageUnknownSignedDataplaneCanBeApproved.
#[test]
fn unknown_signed_dataplane_can_be_approved() {
    let mut manager = new_plugin_package_manager_for_test();
    manager.cfg_mut().plugins_require_signed = Some(Box::new(true));
    let signer = TestSigner::generate();
    let archive = build_plugin_package_for_test(&with_control(spec("first_seen_dataplane", "1.0.0"), &["ebpf.load", "plugin.register"], ON_RECONCILE));
    let stage = manager.stage(&mut &sign_plugin_package_archive_for_test(&signer, &archive)[..]).expect("Stage()");
    assert!(
        stage.execution_tier == PLUGIN_PACKAGE_EXECUTION_TIER_DATAPLANE && stage.signed && !stage.trusted && stage.publisher_status == PLUGIN_PACKAGE_PUBLISHER_UNKNOWN,
        "dataplane stage trust classification = {stage:?}"
    );
    let request = PluginPackageApplyRequest { stage_id: stage.id.clone(), approved_privilege_digest: stage.privilege_digest.clone(), ..Default::default() };
    assert_contains(&manager.apply_stage(&request), "approve_publisher", "unapproved publisher");
    manager.apply_stage(&PluginPackageApplyRequest { approve_publisher: true, ..request }).expect("approved first-seen publisher");
}

/// Go TestPluginPackageInstallCanRememberFirstSeenPublisher.
#[test]
fn install_can_remember_first_seen_publisher() {
    let manager = new_plugin_package_manager_for_test();
    let signer = TestSigner::generate();
    let mut remembered = with_control(spec("remembered_plugin", "1.0.0"), &["plugin.register"], ON_RECONCILE);
    remembered.stability = PLUGIN_STABILITY_STABLE;
    let archive = build_plugin_package_for_test(&remembered);
    let stage = manager.stage(&mut &sign_plugin_package_archive_for_test(&signer, &archive)[..]).expect("Stage()");
    manager
        .apply_stage(&PluginPackageApplyRequest {
            stage_id: stage.id.clone(),
            approved_privilege_digest: stage.privilege_digest.clone(),
            approve_publisher: true,
            remember_publisher: true,
            ..Default::default()
        })
        .expect("ApplyStage(remember publisher)");
    let keys = manager.list_trust_keys().expect("ListTrustKeys");
    assert_eq!(keys.len(), 1, "remembered trust keys = {keys:?}");
    let key = &keys[0];
    let scope = key.scope.as_deref().expect("scope");
    assert!(
        key.id == stage.signer_id
            && scope.plugin_ids[..] == ["remembered_plugin".to_string()]
            && scope.permissions[..] == ["plugin.register".to_string()]
            && scope.permissions_restricted
            && scope.execution_tiers[..] == [PLUGIN_PACKAGE_EXECUTION_TIER_CONTROL.to_string()]
            && scope.stabilities[..] == [PLUGIN_STABILITY_STABLE.to_string()],
        "remembered publisher scope = {key:?}"
    );
}

/// Go TestPluginPackageRememberedZeroPermissionPublisherDoesNotAuthorizeNewPermissions.
#[test]
fn remembered_zero_permission_publisher_does_not_authorize_new_permissions() {
    let manager = new_plugin_package_manager_for_test();
    let signer = TestSigner::generate();
    let archive = build_plugin_package_for_test(&spec("zero_permission", "1.0.0"));
    let stage = manager.stage(&mut &sign_plugin_package_archive_for_test(&signer, &archive)[..]).expect("Stage()");
    manager
        .apply_stage(&PluginPackageApplyRequest { stage_id: stage.id.clone(), approve_publisher: true, remember_publisher: true, ..Default::default() })
        .expect("ApplyStage()");
    let keys = manager.list_trust_keys().expect("ListTrustKeys");
    assert!(
        keys.len() == 1 && keys[0].scope.as_ref().is_some_and(|scope| scope.permissions_restricted && scope.permissions.is_empty()),
        "zero-permission remembered scope = {keys:?}"
    );
    let update = build_plugin_package_for_test(&with_control(spec("zero_permission", "2.0.0"), &["kv"], ON_RECONCILE));
    let update_stage = manager.stage(&mut &sign_plugin_package_archive_for_test(&signer, &update)[..]).expect("Stage(update)");
    assert!(
        !update_stage.trusted && update_stage.publisher_status == PLUGIN_PACKAGE_PUBLISHER_SCOPE_MISMATCH,
        "permission-expanding update stage = {update_stage:?}"
    );
}

/// Go TestPluginPackageRememberPublisherRollsBackWhenApplyFails.
#[test]
fn remember_publisher_rolls_back_when_apply_fails() {
    let mut manager = new_plugin_package_manager_for_test();
    manager.runtime_apply = Some(Box::new(|_| Err(anyhow::anyhow!("injected publisher apply failure"))));
    let signer = TestSigner::generate();
    let archive = build_plugin_package_for_test(&spec("failed_remember", "1.0.0"));
    let stage = manager.stage(&mut &sign_plugin_package_archive_for_test(&signer, &archive)[..]).expect("Stage()");
    assert_contains(
        &manager.apply_stage(&PluginPackageApplyRequest { stage_id: stage.id.clone(), approve_publisher: true, remember_publisher: true, ..Default::default() }),
        "injected publisher apply failure",
        "ApplyStage(failing remembered publisher)",
    );
    assert!(manager.list_trust_keys().expect("ListTrustKeys").is_empty(), "trust keys after failed apply");
}

/// Go TestPluginPackageStageBecomesTrustedWhenPublisherIsRememberedLater.
#[test]
fn stage_becomes_trusted_when_publisher_is_remembered_later() {
    let manager = new_plugin_package_manager_for_test();
    let signer = TestSigner::generate();
    let archive = build_plugin_package_for_test(&spec("later_trusted", "1.0.0"));
    let stage = manager.stage(&mut &sign_plugin_package_archive_for_test(&signer, &archive)[..]).expect("Stage()");
    assert!(!stage.trusted && stage.publisher_status == PLUGIN_PACKAGE_PUBLISHER_UNKNOWN, "first-seen stage = {stage:?}");
    manager
        .add_trust_key(&PluginTrustKeyRequest {
            name: "Later Trusted".into(),
            public_key: stage.signer_public_key.clone(),
            scope: Some(Box::new(PluginTrustScope { plugin_ids: GoSlice::from(vec![stage.plugin_id.clone()]), ..Default::default() })),
            ..Default::default()
        })
        .expect("AddTrustKey");
    let loaded = manager.load_stage(&stage.id).expect("LoadStage");
    assert!(loaded.trusted && loaded.publisher_status == PLUGIN_PACKAGE_PUBLISHER_TRUSTED, "stage after adding trust = {loaded:?}");
    manager.apply_stage(&PluginPackageApplyRequest { stage_id: stage.id.clone(), ..Default::default() }).expect("ApplyStage(after adding trust)");
}

/// Go TestPluginPackageStageRejectsMismatchedPublisherIdentity.
#[test]
fn stage_rejects_mismatched_publisher_identity() {
    let manager = new_plugin_package_manager_for_test();
    let signer = TestSigner::generate();
    let other = TestSigner::generate();
    let archive = build_plugin_package_for_test(&spec("mismatched_publisher", "1.0.0"));
    let mut signature = sign_plugin_package_for_test(&signer, &archive);
    signature.public_key = other.public_key_base64();
    assert_contains(&manager.stage(&mut &build_signed_plugin_package_for_test(&archive, &signature)[..]), "signer identity is invalid", "mismatched signer id");
    signature.signer_id = plugin_trust_key_id(&other.public_key());
    assert_contains(&manager.stage(&mut &build_signed_plugin_package_for_test(&archive, &signature)[..]), "signature verification failed", "mismatched signature");
}

/// Go TestPluginPackageStageRejectsV1SignatureDomain.
#[test]
fn stage_rejects_v1_signature_domain() {
    let manager = new_plugin_package_manager_for_test();
    let signer = TestSigner::generate();
    let archive = build_plugin_package_for_test(&spec("legacy_signature", "1.0.0"));
    let mut message = b"veer-plugin-package-v1\x00".to_vec();
    message.extend_from_slice(&sha2::Sha256::digest(&archive));
    let signature = PluginPackageSignature {
        signer_id: signer.id(),
        public_key: signer.public_key_base64(),
        signature: veer_gocompat::base64::encode_to_string(&signer.sign(&message)),
    };
    assert_contains(&manager.stage(&mut &build_signed_plugin_package_for_test(&archive, &signature)[..]), "signature verification failed", "v1 signature domain");
}

use sha2::Digest;

/// Go TestPluginPackageBatchRememberPublisherAggregatesMinimalScope.
#[test]
fn batch_remember_publisher_aggregates_minimal_scope() {
    let manager = new_plugin_package_manager_for_test();
    manager.set_suppress_probation(true);
    let signer = TestSigner::generate();
    let mut requests = GoSlice::new();
    for (id, permission) in [("batch_signed_a", "kv"), ("batch_signed_b", "plugin.register")] {
        let mut item = with_control(spec(id, "1.0.0"), &[permission], ON_RECONCILE);
        item.stability = PLUGIN_STABILITY_STABLE;
        let archive = build_plugin_package_for_test(&item);
        let stage = manager.stage_with_deferred_relationships(&mut &sign_plugin_package_archive_for_test(&signer, &archive)[..], true).expect("Stage()");
        requests.push(PluginPackageApplyRequest {
            stage_id: stage.id.clone(),
            approved_privilege_digest: stage.privilege_digest.clone(),
            approve_publisher: true,
            remember_publisher: true,
            ..Default::default()
        });
    }
    manager.apply_batch(&PluginPackageBatchApplyRequest { stages: requests }).expect("ApplyBatch(remember publisher)");
    let keys = manager.list_trust_keys().expect("ListTrustKeys");
    assert_eq!(keys.len(), 1, "batch remembered keys = {keys:?}");
    let scope = keys[0].scope.as_deref().expect("scope");
    assert_eq!(scope.plugin_ids[..], ["batch_signed_a".to_string(), "batch_signed_b".to_string()]);
    assert_eq!(scope.permissions[..], ["kv".to_string(), "plugin.register".to_string()]);
}

/// Go TestPluginPackageTrustedDataplaneCanBeInstalled.
#[test]
fn trusted_dataplane_can_be_installed() {
    let manager = new_plugin_package_manager_for_test();
    let signer = TestSigner::generate();
    let trust_key = manager
        .add_trust_key(&PluginTrustKeyRequest { name: "Dataplane Publisher".into(), public_key: signer.public_key_base64(), ..Default::default() })
        .expect("AddTrustKey");
    let archive = build_plugin_package_for_test(&with_control(spec("trusted_dataplane", "1.0.0"), &["ebpf.load", "plugin.register"], ON_RECONCILE));
    let signature = PluginPackageSignature {
        signer_id: trust_key.id.clone(),
        public_key: trust_key.public_key.clone(),
        signature: veer_gocompat::base64::encode_to_string(&signer.sign_archive(&archive)),
    };
    let stage = manager.stage(&mut &build_signed_plugin_package_for_test(&archive, &signature)[..]).expect("Stage()");
    assert!(
        stage.trusted && stage.publisher_status == PLUGIN_PACKAGE_PUBLISHER_TRUSTED && stage.execution_tier == PLUGIN_PACKAGE_EXECUTION_TIER_DATAPLANE,
        "trusted dataplane stage = {stage:?}"
    );
    manager
        .apply_stage(&PluginPackageApplyRequest { stage_id: stage.id.clone(), approved_privilege_digest: stage.privilege_digest.clone(), ..Default::default() })
        .expect("apply trusted dataplane package");
}

/// Go TestPluginPackageStageRequiresSchemaVersionForActionContractChanges.
#[test]
fn stage_requires_schema_version_for_action_contract_changes() {
    let manager = new_plugin_package_manager_for_test();
    let control = |version: i64, value_type: &str| {
        format!(
            "\nplugin.action({{\n  id: 'lookup',\n  runtime_update: 'runtime_query',\n  request_schema_version: {version},\n  request_schema: {{\n    type: 'object',\n    properties: {{value: {{type: {}}}}}\n  }}\n}});\nexports.onAction = function (ctx) {{ return ctx.payload; }};\n",
            veer_gocompat::fmt::quote(value_type)
        )
    };
    install_plugin_package_for_test(&manager, &build_plugin_package_for_test(&with_control(spec("schema_upgrade", "1.0.0"), &["plugin.register"], &control(1, "integer"))));
    assert_contains(
        &manager.stage(&mut &build_plugin_package_for_test(&with_control(spec("schema_upgrade", "1.1.0"), &["plugin.register"], &control(1, "string")))[..]),
        "schema changed without increasing schema_version 1",
        "same-version action contract stage",
    );
    let stage = manager
        .stage(&mut &build_plugin_package_for_test(&with_control(spec("schema_upgrade", "1.1.0"), &["plugin.register"], &control(2, "string")))[..])
        .expect("versioned action contract stage");
    assert_eq!(stage.runtime_surface.actions[0].request_schema_version, 2);
}

/// Go TestPluginPackageStageRequiresServiceVersionForEndpointContractChanges.
#[test]
fn stage_requires_service_version_for_endpoint_contract_changes() {
    let manager = new_plugin_package_manager_for_test();
    let control = |service_version: &str, max_payload: i64| {
        format!(
            "\nplugin.action({{id:'apply', runtime_update:'runtime_apply', max_payload_bytes:{max_payload}}});\nplugin.service({{id:'wan.adapter', version:{}, actions:['apply']}});\nexports.onAction = function () {{}};\n",
            veer_gocompat::fmt::quote(service_version)
        )
    };
    install_plugin_package_for_test(&manager, &build_plugin_package_for_test(&with_control(spec("service_upgrade", "1.0.0"), &["plugin.register"], &control("1.0.0", 1024))));
    assert_contains(
        &manager.stage(&mut &build_plugin_package_for_test(&with_control(spec("service_upgrade", "1.1.0"), &["plugin.register"], &control("1.0.0", 2048)))[..]),
        "contract changed without increasing service version 1.0.0",
        "same-version service contract stage",
    );
    let stage = manager
        .stage(&mut &build_plugin_package_for_test(&with_control(spec("service_upgrade", "1.1.0"), &["plugin.register"], &control("1.1.0", 2048)))[..])
        .expect("versioned service contract stage");
    assert!(stage.runtime_surface.services.len() == 1 && stage.runtime_surface.services[0].version == "1.1.0", "staged services = {:?}", stage.runtime_surface.services);
}

/// Go TestPluginPackageManagerRejectsUnsignedPackageByPolicy.
#[test]
fn manager_rejects_unsigned_package_by_policy() {
    let mut manager = new_plugin_package_manager_for_test();
    manager.cfg_mut().plugins_require_signed = Some(Box::new(true));
    let stage = stage_plugin_package_for_test(&manager, &build_plugin_package_for_test(&spec("unsigned_policy", "1.0.0")));
    assert_contains(&manager.apply_stage(&unsigned_request(&stage)), "plugins_require_signed_packages", "unsigned policy");
}

/// Go TestPluginPackageSignedInstallUsesTrustStore.
#[test]
fn signed_install_uses_trust_store() {
    let manager = new_plugin_package_manager_for_test();
    let signer = TestSigner::generate();
    let trust_key = manager
        .add_trust_key(&PluginTrustKeyRequest { name: "Test Publisher".into(), public_key: signer.public_key_base64(), ..Default::default() })
        .expect("AddTrustKey");
    let archive = build_plugin_package_for_test(&spec("signed_plugin", "1.0.0"));
    let signature = signer.sign_archive(&archive);
    let stage = manager
        .stage(
            &mut &build_signed_plugin_package_for_test(
                &archive,
                &PluginPackageSignature {
                    signer_id: trust_key.id.clone(),
                    public_key: trust_key.public_key.clone(),
                    signature: veer_gocompat::base64::encode_to_string(&signature),
                },
            )[..],
        )
        .expect("Stage(signed)");
    assert!(stage.trusted && stage.signed && stage.signer_id == trust_key.id, "signed stage = {stage:?}");
    manager.apply_stage(&PluginPackageApplyRequest { stage_id: stage.id.clone(), ..Default::default() }).expect("ApplyStage(signed)");
    let mut bad = signature.clone();
    bad[0] ^= 0xff;
    assert_contains(
        &manager.stage(
            &mut &build_signed_plugin_package_for_test(
                &archive,
                &PluginPackageSignature { signer_id: trust_key.id.clone(), public_key: trust_key.public_key.clone(), signature: veer_gocompat::base64::encode_to_string(&bad) },
            )[..],
        ),
        "signature verification failed",
        "Stage(bad signature)",
    );
    let keys = manager.list_trust_keys().expect("ListTrustKeys");
    assert!(keys.len() == 1 && keys[0].id == trust_key.id, "ListTrustKeys() = {keys:?}");
}

/// Go TestPluginPackageUpdateFailureRestoresSourceAndRuntime.
#[test]
fn update_failure_restores_source_and_runtime() {
    let mut manager = new_plugin_package_manager_for_test();
    let calls = counter();
    let fail = Arc::new(std::sync::atomic::AtomicBool::new(false));
    {
        let calls = calls.clone();
        let fail = fail.clone();
        manager.runtime_apply = Some(Box::new(move |plugin_id| {
            calls.fetch_add(1, Ordering::SeqCst);
            assert_eq!(plugin_id, "rollback_plugin");
            if fail.swap(false, Ordering::SeqCst) {
                return Err(anyhow::anyhow!("injected runtime failure"));
            }
            Ok(true)
        }));
    }
    install_plugin_package_for_test(&manager, &build_plugin_package_for_test(&spec("rollback_plugin", "1.0.0")));
    let stage = stage_plugin_package_for_test(&manager, &build_plugin_package_for_test(&spec("rollback_plugin", "2.0.0")));
    fail.store(true, Ordering::SeqCst);
    assert_contains(&manager.apply_stage(&unsigned_request(&stage)), "injected runtime failure", "ApplyStage(failing update)");
    assert_eq!(version_of(&manager, "rollback_plugin").as_deref(), Some("1.0.0"));
    assert_eq!(calls.load(Ordering::SeqCst), 3, "runtime calls, want install + failed update + restore");
    assert!(dir_names(&manager.state_path(&["transactions"])).is_empty(), "transactions after rollback");
}

fn install_two(manager: &PluginPackageManager<'_>, ids: [&'static str; 2]) {
    for id in ids {
        install_plugin_package_for_test(manager, &build_plugin_package_for_test(&spec(id, "1.0.0")));
    }
}

fn stage_deferred_requests(manager: &PluginPackageManager<'_>, ids: &[&'static str], version: &'static str) -> GoSlice<PluginPackageApplyRequest> {
    let mut requests = GoSlice::new();
    for id in ids {
        let stage = stage_plugin_package_deferred_for_test(manager, &build_plugin_package_for_test(&spec(id, version)));
        requests.push(unsigned_request(&stage));
    }
    requests
}

/// Go TestPluginPackageBatchAppliesDependentUpdatesAtomically.
#[test]
fn batch_applies_dependent_updates_atomically() {
    let mut manager = new_plugin_package_manager_for_test();
    manager.set_suppress_probation(true);
    install_plugin_package_for_test(&manager, &build_plugin_package_for_test(&spec("batch_dependency", "1.0.0")));
    let mut consumer_v1 = spec("batch_consumer", "1.0.0");
    consumer_v1.dependencies = vec![dependency("batch_dependency", ">=1.0.0 <2.0.0")];
    install_plugin_package_for_test(&manager, &build_plugin_package_for_test(&consumer_v1));
    let dependency_stage = stage_plugin_package_deferred_for_test(&manager, &build_plugin_package_for_test(&spec("batch_dependency", "2.0.0")));
    let mut consumer_v2 = spec("batch_consumer", "2.0.0");
    consumer_v2.dependencies = vec![dependency("batch_dependency", ">=2.0.0 <3.0.0")];
    let consumer_stage = stage_plugin_package_deferred_for_test(&manager, &build_plugin_package_for_test(&consumer_v2));
    assert_contains(&manager.apply_stage(&unsigned_request(&dependency_stage)), "part of a batch", "ApplyStage(deferred)");
    assert_contains(
        &manager.apply_batch(&PluginPackageBatchApplyRequest { stages: GoSlice::from(vec![unsigned_request(&dependency_stage)]) }),
        "batch_consumer",
        "ApplyBatch(incomplete dependency update)",
    );
    let calls = counter();
    {
        let calls = calls.clone();
        manager.runtime_apply_batch = Some(Box::new(move |plugin_ids| {
            calls.fetch_add(1, Ordering::SeqCst);
            assert_eq!(plugin_ids.join(","), "batch_consumer,batch_dependency");
            Ok(true)
        }));
    }
    let result = manager
        .apply_batch(&PluginPackageBatchApplyRequest { stages: GoSlice::from(vec![unsigned_request(&dependency_stage), unsigned_request(&consumer_stage)]) })
        .expect("ApplyBatch()");
    assert!(result.operation == "batch_apply" && result.plugins.len() == 2 && calls.load(Ordering::SeqCst) == 1, "batch result = {result:?}");
    for plugin_id in ["batch_consumer", "batch_dependency"] {
        assert_eq!(version_of(&manager, plugin_id).as_deref(), Some("2.0.0"), "plugin {plugin_id} after batch");
        let history = manager.list_history(plugin_id).expect("ListHistory");
        assert!(history.len() == 1 && history[0].version == "1.0.0", "plugin {plugin_id} history = {history:?}");
    }
    assert!(dir_names(&manager.state_path(&["batches"])).is_empty(), "batch transactions after apply");
}

/// Go TestPluginPackageBatchProbationRecoversDependencyGroupAtomically.
#[test]
fn batch_probation_recovers_dependency_group_atomically() {
    let mut manager = new_plugin_package_manager_for_test();
    manager.set_suppress_probation(true);
    install_plugin_package_for_test(&manager, &build_plugin_package_for_test(&spec("group_dependency", "1.0.0")));
    let mut consumer_v1 = spec("group_consumer", "1.0.0");
    consumer_v1.dependencies = vec![dependency("group_dependency", ">=1.0.0 <2.0.0")];
    install_plugin_package_for_test(&manager, &build_plugin_package_for_test(&consumer_v1));
    manager.set_suppress_probation(false);
    let dependency_stage = stage_plugin_package_deferred_for_test(&manager, &build_plugin_package_for_test(&spec("group_dependency", "2.0.0")));
    let mut consumer_v2 = spec("group_consumer", "2.0.0");
    consumer_v2.dependencies = vec![dependency("group_dependency", ">=2.0.0 <3.0.0")];
    let consumer_stage = stage_plugin_package_deferred_for_test(&manager, &build_plugin_package_for_test(&consumer_v2));
    let calls = counter();
    {
        let calls = calls.clone();
        manager.runtime_apply_batch = Some(Box::new(move |plugin_ids| {
            calls.fetch_add(1, Ordering::SeqCst);
            assert_eq!(plugin_ids.join(","), "group_consumer,group_dependency");
            Ok(true)
        }));
    }
    let result = manager
        .apply_batch(&PluginPackageBatchApplyRequest { stages: GoSlice::from(vec![unsigned_request(&dependency_stage), unsigned_request(&consumer_stage)]) })
        .expect("ApplyBatch()");
    assert!(result.plugins.len() == 2 && result.plugins.iter().all(|plugin| plugin.probation.is_some()), "batch probations = {:?}", result.plugins);
    let group_id = result.plugins[0].probation.as_ref().unwrap().group_id.clone();
    assert!(!group_id.is_empty() && result.plugins[1].probation.as_ref().unwrap().group_id == group_id && group_id == result.id, "probation group ids");
    let group = manager.load_plugin_package_probation_group(&group_id).expect("probation group");
    assert_eq!(group.members.len(), 2);
    manager
        .recover_plugin_package_probation(result.plugins[0].probation.as_ref().unwrap(), "injected grouped runtime failure", "test")
        .expect("recoverPluginPackageProbation(group)");
    assert_eq!(calls.load(Ordering::SeqCst), 2, "runtime calls, want batch apply plus grouped recovery");
    for plugin_id in ["group_consumer", "group_dependency"] {
        assert_eq!(version_of(&manager, plugin_id).as_deref(), Some("1.0.0"), "plugin {plugin_id} after grouped recovery");
        let err = manager.load_plugin_package_probation(plugin_id).unwrap_err();
        assert!(plugin_package_error_is_not_exist(&err), "probation {plugin_id} after grouped recovery error = {err:#}");
    }
    let err = manager.load_plugin_package_probation_group(&group_id).unwrap_err();
    assert!(plugin_package_error_is_not_exist(&err), "probation group after recovery error = {err:#}");
}

/// Go TestPluginPackageBatchProbationRemovesNewInstallsDuringRecovery.
#[test]
fn batch_probation_removes_new_installs_during_recovery() {
    let mut manager = new_plugin_package_manager_for_test();
    manager.set_suppress_probation(true);
    install_plugin_package_for_test(&manager, &build_plugin_package_for_test(&spec("group_existing", "1.0.0")));
    manager.set_suppress_probation(false);
    let existing = stage_plugin_package_deferred_for_test(&manager, &build_plugin_package_for_test(&spec("group_existing", "2.0.0")));
    let added = stage_plugin_package_deferred_for_test(&manager, &build_plugin_package_for_test(&spec("group_added", "1.0.0")));
    manager.runtime_apply_batch = Some(Box::new(|_| Ok(true)));
    let result = manager
        .apply_batch(&PluginPackageBatchApplyRequest { stages: GoSlice::from(vec![unsigned_request(&existing), unsigned_request(&added)]) })
        .expect("ApplyBatch()");
    manager.recover_plugin_package_probation(result.plugins[0].probation.as_ref().unwrap(), "injected install group failure", "test").expect("recover");
    assert_eq!(version_of(&manager, "group_existing").as_deref(), Some("1.0.0"));
    assert_eq!(version_of(&manager, "group_added"), None, "new plugin after recovery, want removed");
    let history = manager.list_history("group_added").expect("ListHistory");
    assert!(history.len() == 1 && history[0].version == "1.0.0", "removed plugin history = {history:?}");
}

/// Go TestPluginPackageBatchProbationRecoveryFailureKeepsWholeCandidateGroup.
#[test]
fn batch_probation_recovery_failure_keeps_whole_candidate_group() {
    let mut manager = new_plugin_package_manager_for_test();
    let ids = ["group_retry_a", "group_retry_b"];
    manager.set_suppress_probation(true);
    install_two(&manager, ids);
    manager.set_suppress_probation(false);
    let requests = stage_deferred_requests(&manager, &ids, "2.0.0");
    let calls = counter();
    {
        let calls = calls.clone();
        manager.runtime_apply_batch = Some(Box::new(move |_| {
            if calls.fetch_add(1, Ordering::SeqCst) + 1 == 2 {
                return Err(anyhow::anyhow!("injected grouped recovery failure"));
            }
            Ok(true)
        }));
    }
    let result = manager.apply_batch(&PluginPackageBatchApplyRequest { stages: requests }).expect("ApplyBatch()");
    let record = result.plugins[0].probation.as_deref().unwrap().clone();
    assert_contains(&manager.recover_plugin_package_probation(&record, "fatal group failure", "test"), "injected grouped recovery failure", "first grouped recovery");
    assert_eq!(calls.load(Ordering::SeqCst), 3, "runtime calls after failed recovery, want apply/fail/restore");
    for plugin_id in ids {
        assert_eq!(version_of(&manager, plugin_id).as_deref(), Some("2.0.0"), "plugin {plugin_id} after failed recovery");
        let probation = manager.load_plugin_package_probation(plugin_id).expect("retry probation");
        assert!(probation.recovery_attempts == 1 && !probation.next_recovery_at.is_empty(), "plugin {plugin_id} retry probation = {probation:?}");
    }
    let group = manager.load_plugin_package_probation_group(&record.group_id).expect("retry group");
    assert!(group.recovery_attempts == 1 && !group.next_recovery_at.is_empty(), "retry group = {group:?}");
    manager.recover_plugin_package_probation(&record, "fatal group failure", "test").expect("retry grouped recovery");
    for plugin_id in ids {
        assert_eq!(version_of(&manager, plugin_id).as_deref(), Some("1.0.0"), "plugin {plugin_id} after retry");
    }
}

/// Go TestPluginPackageBatchProbationRecoveryJournalCompletesAfterRestart.
#[test]
fn batch_probation_recovery_journal_completes_after_restart() {
    let mut manager = new_plugin_package_manager_for_test();
    let ids = ["group_crash_a", "group_crash_b"];
    manager.set_suppress_probation(true);
    install_two(&manager, ids);
    manager.set_suppress_probation(false);
    let requests = stage_deferred_requests(&manager, &ids, "2.0.0");
    manager.runtime_apply_batch = Some(Box::new(|_| Ok(true)));
    let result = manager.apply_batch(&PluginPackageBatchApplyRequest { stages: requests }).expect("ApplyBatch()");
    manager.batch_fault = Some(Box::new(|point| {
        if point == format!("journal.{PLUGIN_PACKAGE_BATCH_PHASE_RUNTIME_APPLIED}") {
            return Err(anyhow::anyhow!("injected recovery journal crash"));
        }
        Ok(())
    }));
    assert_contains(
        &manager.recover_plugin_package_probation(result.plugins[0].probation.as_ref().unwrap(), "fatal group failure", "test"),
        "injected recovery journal crash",
        "group recovery crash",
    );
    manager.batch_fault = None;
    assert_eq!(dir_names(&manager.state_path(&["batches"])).len(), 1, "pending recovery batch");
    manager.recover_batch_transactions().expect("recoverBatchTransactions()");
    for plugin_id in ids {
        assert_eq!(version_of(&manager, plugin_id).as_deref(), Some("1.0.0"), "plugin {plugin_id} after journal recovery");
    }
    let err = manager.load_plugin_package_probation_group(&result.id).unwrap_err();
    assert!(plugin_package_error_is_not_exist(&err), "probation group after journal recovery error = {err:#}");
}

/// Go TestPluginPackageProbationGroupBlocksMemberMutation.
#[test]
fn probation_group_blocks_member_mutation() {
    let mut manager = new_plugin_package_manager_for_test();
    manager.set_suppress_probation(true);
    install_plugin_package_for_test(&manager, &build_plugin_package_for_test(&spec("group_locked", "1.0.0")));
    manager.set_suppress_probation(false);
    let stage = stage_plugin_package_deferred_for_test(&manager, &build_plugin_package_for_test(&spec("group_locked", "2.0.0")));
    manager.runtime_apply_batch = Some(Box::new(|_| Ok(true)));
    let result = manager.apply_batch(&PluginPackageBatchApplyRequest { stages: GoSlice::from(vec![unsigned_request(&stage)]) }).expect("batch");
    assert!(result.plugins[0].probation.is_some(), "batch result = {result:?}");
    let next = stage_plugin_package_for_test(&manager, &build_plugin_package_for_test(&spec("group_locked", "3.0.0")));
    assert_contains(&manager.apply_stage(&unsigned_request(&next)), "probation group", "ApplyStage(group member)");
    assert_contains(
        &manager.uninstall(&PluginPackageUninstallRequest { plugin_id: "group_locked".into(), ..Default::default() }),
        "probation group",
        "Uninstall(group member)",
    );
}

/// Go TestPluginPackageProbationGroupPassesOnlyAfterEveryMember.
#[test]
fn probation_group_passes_only_after_every_member() {
    let mut manager = new_plugin_package_manager_for_test();
    let ids = ["group_pass_a", "group_pass_b"];
    manager.set_suppress_probation(true);
    install_two(&manager, ids);
    manager.set_suppress_probation(false);
    let requests = stage_deferred_requests(&manager, &ids, "2.0.0");
    manager.runtime_apply_batch = Some(Box::new(|_| Ok(true)));
    let result = manager.apply_batch(&PluginPackageBatchApplyRequest { stages: requests }).expect("batch");
    manager.complete_plugin_package_probation(result.plugins[0].probation.as_ref().unwrap(), "test member passed").expect("complete a");
    manager.load_plugin_package_probation_group(&result.id).expect("group removed before every member passed");
    manager.complete_plugin_package_probation(result.plugins[1].probation.as_ref().unwrap(), "test member passed").expect("complete b");
    let err = manager.load_plugin_package_probation_group(&result.id).unwrap_err();
    assert!(plugin_package_error_is_not_exist(&err), "group after all members passed error = {err:#}");
}

/// Go TestPluginPackageBatchRuntimeFailureRestoresEveryPlugin.
#[test]
fn batch_runtime_failure_restores_every_plugin() {
    let mut manager = new_plugin_package_manager_for_test();
    let ids = ["batch_restore_a", "batch_restore_b"];
    manager.set_suppress_probation(true);
    install_two(&manager, ids);
    let requests = stage_deferred_requests(&manager, &ids, "2.0.0");
    let calls = counter();
    {
        let calls = calls.clone();
        manager.runtime_apply_batch = Some(Box::new(move |_| {
            if calls.fetch_add(1, Ordering::SeqCst) == 0 {
                return Err(anyhow::anyhow!("injected batch runtime failure"));
            }
            Ok(true)
        }));
    }
    assert_contains(&manager.apply_batch(&PluginPackageBatchApplyRequest { stages: requests }), "injected batch runtime failure", "ApplyBatch(failing runtime)");
    assert_eq!(calls.load(Ordering::SeqCst), 2, "batch runtime calls, want failed apply plus one restore");
    for plugin_id in ids {
        assert_eq!(version_of(&manager, plugin_id).as_deref(), Some("1.0.0"), "plugin {plugin_id} after rollback");
    }
    assert!(dir_names(&manager.state_path(&["batches"])).is_empty(), "batch transactions after rollback");
}

/// Go TestPluginPackageBatchRecoversEveryJournalPhase.
#[test]
fn batch_recovers_every_journal_phase() {
    for phase in [
        PLUGIN_PACKAGE_BATCH_PHASE_PREPARED,
        PLUGIN_PACKAGE_BATCH_PHASE_SOURCES_APPLYING,
        PLUGIN_PACKAGE_BATCH_PHASE_SOURCES_APPLIED,
        PLUGIN_PACKAGE_BATCH_PHASE_RUNTIME_PREPARING,
        PLUGIN_PACKAGE_BATCH_PHASE_RUNTIME_PREPARED,
        PLUGIN_PACKAGE_BATCH_PHASE_RUNTIME_APPLIED,
    ] {
        let mut manager = new_plugin_package_manager_for_test();
        let ids = ["batch_recover_a", "batch_recover_b"];
        manager.set_suppress_probation(true);
        for plugin_id in ids {
            install_plugin_package_for_test(&manager, &build_plugin_package_for_test(&spec(plugin_id, "1.0.0")));
            manager.apply_plugin_package_provenance(plugin_id, Some(&plugin_package_provenance_for_test(plugin_id, "1.0.0", "a")), &now_rfc3339_nano()).unwrap();
        }
        let requests = stage_deferred_requests(&manager, &ids, "2.0.0");
        let mut candidates = manager.validate_plugin_package_batch_request(&PluginPackageBatchApplyRequest { stages: requests }).expect("validate");
        for candidate in candidates.iter_mut() {
            candidate.stage.provenance = Some(Box::new(plugin_package_provenance_for_test(&candidate.stage.plugin_id.clone(), "2.0.0", "b")));
        }
        let mut tx = manager.prepare_plugin_package_batch_transaction(&candidates).expect("prepare");
        if phase != PLUGIN_PACKAGE_BATCH_PHASE_PREPARED {
            let limit = if phase == PLUGIN_PACKAGE_BATCH_PHASE_SOURCES_APPLYING { 1 } else { tx.items.len() };
            for item in tx.items[..limit].iter() {
                std::fs::rename(&item.target_dir, &item.backup_dir).unwrap();
                std::fs::rename(&item.candidate_dir, &item.target_dir).unwrap();
            }
        }
        tx.phase = phase.to_string();
        manager.write_plugin_package_batch_transaction(&tx).expect("write batch");
        manager.apply_plugin_package_batch_provenance(&tx, true).expect("candidate provenance");
        let calls = counter();
        {
            let calls = calls.clone();
            manager.runtime_apply_batch = Some(Box::new(move |_| {
                calls.fetch_add(1, Ordering::SeqCst);
                Ok(true)
            }));
        }
        manager.recover_batch_transactions().unwrap_or_else(|err| panic!("{phase}: recoverBatchTransactions() error = {err:#}"));
        let committed = phase == PLUGIN_PACKAGE_BATCH_PHASE_RUNTIME_PREPARED || phase == PLUGIN_PACKAGE_BATCH_PHASE_RUNTIME_APPLIED;
        let (want_version, want_history, want_calls) = if committed {
            ("2.0.0", 1, 0)
        } else if phase == PLUGIN_PACKAGE_BATCH_PHASE_RUNTIME_PREPARING {
            ("1.0.0", 0, 1)
        } else {
            ("1.0.0", 0, 0)
        };
        for plugin_id in ids {
            assert_eq!(version_of(&manager, plugin_id).as_deref(), Some(want_version), "{phase}: plugin {plugin_id}");
            let provenance = manager.load_plugin_package_provenance(plugin_id).expect("provenance");
            assert_eq!(provenance.map(|p| p.version.clone()).as_deref(), Some(want_version), "{phase}: plugin {plugin_id} provenance");
            let history = manager.list_history(plugin_id).expect("history");
            assert_eq!(history.len(), want_history, "{phase}: plugin {plugin_id} history = {history:?}");
            if want_history == 1 {
                assert_eq!(history[0].provenance.as_ref().map(|p| p.version.as_str()), Some("1.0.0"), "{phase}: history provenance");
            }
        }
        assert_eq!(calls.load(Ordering::SeqCst), want_calls, "{phase}: runtime calls");
        assert!(dir_names(&manager.state_path(&["batches"])).is_empty(), "{phase}: batch transactions after recovery");
        manager.recover_batch_transactions().expect("second recovery");
        assert_eq!(calls.load(Ordering::SeqCst), want_calls, "{phase}: second recovery changed runtime calls");
    }
}

/// Go TestPluginPackageBatchJournalWriteFailuresRemainAtomic.
#[test]
fn batch_journal_write_failures_remain_atomic() {
    for (phase, want_version, want_calls, want_pending) in [
        (PLUGIN_PACKAGE_BATCH_PHASE_SOURCES_APPLYING, "1.0.0", 0, false),
        (PLUGIN_PACKAGE_BATCH_PHASE_SOURCES_APPLIED, "1.0.0", 0, false),
        (PLUGIN_PACKAGE_BATCH_PHASE_RUNTIME_PREPARING, "1.0.0", 0, false),
        (PLUGIN_PACKAGE_BATCH_PHASE_RUNTIME_PREPARED, "1.0.0", 2, false),
        (PLUGIN_PACKAGE_BATCH_PHASE_RUNTIME_APPLIED, "2.0.0", 1, true),
    ] {
        let mut manager = new_plugin_package_manager_for_test();
        let ids = ["batch_fault_a", "batch_fault_b"];
        manager.set_suppress_probation(true);
        install_two(&manager, ids);
        let requests = stage_deferred_requests(&manager, &ids, "2.0.0");
        let calls = counter();
        {
            let calls = calls.clone();
            manager.runtime_apply_batch = Some(Box::new(move |_| {
                calls.fetch_add(1, Ordering::SeqCst);
                Ok(true)
            }));
        }
        let fault = format!("journal.{phase}");
        manager.batch_fault = Some(Box::new(move |point| if point == fault { Err(anyhow::anyhow!("injected journal write failure")) } else { Ok(()) }));
        assert_contains(&manager.apply_batch(&PluginPackageBatchApplyRequest { stages: requests }), "injected journal write failure", phase);
        manager.batch_fault = None;
        if want_pending {
            assert_eq!(dir_names(&manager.state_path(&["batches"])).len(), 1, "{phase}: pending batch transaction");
            manager.recover_batch_transactions().expect("recoverBatchTransactions()");
        }
        for plugin_id in ids {
            assert_eq!(version_of(&manager, plugin_id).as_deref(), Some(want_version), "{phase}: plugin {plugin_id}");
        }
        assert_eq!(calls.load(Ordering::SeqCst), want_calls, "{phase}: runtime calls");
        assert!(dir_names(&manager.state_path(&["batches"])).is_empty(), "{phase}: batch transactions after handling");
    }
}

/// Go TestPluginPackageBatchCopyFailureDoesNotTouchInstalledSources.
#[test]
fn batch_copy_failure_does_not_touch_installed_sources() {
    let mut manager = new_plugin_package_manager_for_test();
    manager.set_suppress_probation(true);
    install_plugin_package_for_test(&manager, &build_plugin_package_for_test(&spec("batch_disk_full", "1.0.0")));
    let stage = stage_plugin_package_deferred_for_test(&manager, &build_plugin_package_for_test(&spec("batch_disk_full", "2.0.0")));
    manager.batch_fault = Some(Box::new(|point| if point.starts_with("copy.") { Err(anyhow::anyhow!("injected disk full")) } else { Ok(()) }));
    assert_contains(&manager.apply_batch(&PluginPackageBatchApplyRequest { stages: GoSlice::from(vec![unsigned_request(&stage)]) }), "disk full", "copy failure");
    assert_eq!(version_of(&manager, "batch_disk_full").as_deref(), Some("1.0.0"));
    assert!(dir_names(&manager.state_path(&["batches"])).is_empty(), "batch transactions after copy failure");
}

/// The resource migration of `plugin_id/settings` staged as Go's tests do
/// (schema 1 "old" to schema 2 "new").
fn stage_settings_migration(db: &veer_store::Db, migration_id: &str, plugin_id: &str) {
    let previous_state = veer_store::plugin_resource_schema_state_or_nil(db, plugin_id, "settings").expect("schema").expect("previous schema");
    let previous_records = veer_store::get_plugin_records(db, plugin_id, "settings").expect("records");
    let plugin = LoadedPlugin { plugin_manifest_id: plugin_id.to_string(), ..Default::default() };
    let resource = crate::model::PluginResource { id: "settings".into(), schema_version: 2, schema_digest: "schema-v2".into(), ..Default::default() };
    crate::plugin_resource_migration::stage_plugin_resource_migration(
        db,
        migration_id,
        &plugin,
        &resource,
        Some(&previous_state),
        &previous_records,
        &crate::plugin_resource_migration::PluginResourceMigrationResult {
            records: vec![crate::plugin_resource_migration::PluginResourceMigrationOutputRecord {
                key: "default".into(),
                data_json: r#"{"value":"new"}"#.into(),
                enabled: true,
            }],
        },
        None,
    )
    .expect("stage migration");
}

fn seed_settings(db: &veer_store::Db, plugin_id: &str) {
    veer_store::add_plugin_record(
        db,
        &veer_store::PluginRecord {
            plugin_id: plugin_id.into(),
            resource_id: "settings".into(),
            record_key: "default".into(),
            data_json: r#"{"value":"old"}"#.into(),
            enabled: true,
            ..Default::default()
        },
    )
    .expect("record");
    veer_store::upsert_plugin_resource_schema_state(
        db,
        veer_store::PluginResourceSchemaState {
            plugin_id: plugin_id.into(),
            resource_id: "settings".into(),
            schema_version: 1,
            schema_digest: "schema-v1".into(),
            status: "active".into(),
            ..Default::default()
        },
    )
    .expect("schema");
}

fn assert_settings(db: &veer_store::Db, plugin_id: &str, want_schema: i64, want_value: &str, what: &str) {
    let state = veer_store::plugin_resource_schema_state_or_nil(db, plugin_id, "settings").expect("schema").expect("schema state");
    assert!(state.status == "active" && state.transaction_id.is_empty() && state.schema_version == want_schema, "{what}: schema = {state:?}");
    let records = veer_store::get_plugin_records(db, plugin_id, "settings").expect("records");
    assert!(records.len() == 1 && records[0].data_json.contains(&format!(r#""value":"{want_value}""#)), "{what}: records = {records:?}");
}

/// Go TestPluginPackageBatchRecoveryCoordinatesResourceMigration.
#[test]
fn batch_recovery_coordinates_resource_migration() {
    for (phase, want_version, want_schema, want_value) in
        [(PLUGIN_PACKAGE_BATCH_PHASE_RUNTIME_PREPARING, "1.0.0", 1, "old"), (PLUGIN_PACKAGE_BATCH_PHASE_RUNTIME_PREPARED, "2.0.0", 2, "new")]
    {
        let mut manager = new_plugin_package_manager_for_test();
        manager.set_suppress_probation(true);
        install_plugin_package_for_test(&manager, &build_plugin_package_for_test(&spec("batch_migration", "1.0.0")));
        let db = manager.db.db.clone();
        seed_settings(&db, "batch_migration");
        let stage = stage_plugin_package_deferred_for_test(&manager, &build_plugin_package_for_test(&spec("batch_migration", "2.0.0")));
        let candidates = manager
            .validate_plugin_package_batch_request(&PluginPackageBatchApplyRequest { stages: GoSlice::from(vec![unsigned_request(&stage)]) })
            .expect("validate");
        let mut tx = manager.prepare_plugin_package_batch_transaction(&candidates).expect("prepare");
        let item = tx.items[0].clone();
        std::fs::rename(&item.target_dir, &item.backup_dir).unwrap();
        std::fs::rename(&item.candidate_dir, &item.target_dir).unwrap();
        stage_settings_migration(&db, &tx.resource_migration_id, "batch_migration");
        tx.phase = phase.to_string();
        manager.write_plugin_package_batch_transaction(&tx).expect("write batch");
        manager.runtime_apply_batch = Some(Box::new(|_| Ok(true)));
        manager.recover_batch_transactions().expect("recoverBatchTransactions()");
        assert_eq!(version_of(&manager, "batch_migration").as_deref(), Some(want_version), "{phase}");
        assert_settings(&db, "batch_migration", want_schema, want_value, phase);
    }
}

/// Go TestPluginPackageHistoryRollback.
#[test]
fn history_rollback() {
    let manager = new_plugin_package_manager_for_test();
    install_plugin_package_for_test(&manager, &build_plugin_package_for_test(&spec("versioned_plugin", "1.0.0")));
    install_plugin_package_for_test(&manager, &build_plugin_package_for_test(&spec("versioned_plugin", "2.0.0")));
    let history = manager.list_history("versioned_plugin").expect("history");
    assert!(history.len() == 1 && history[0].version == "1.0.0", "history = {history:?}");
    let stage = manager
        .prepare_rollback(&PluginPackageRollbackRequest { plugin_id: "versioned_plugin".into(), history_id: history[0].id.clone() })
        .expect("PrepareRollback()");
    assert!(stage.trusted && stage.history_id == history[0].id && stage.version == "1.0.0", "rollback stage = {stage:?}");
    let result = manager
        .apply_stage(&PluginPackageApplyRequest { stage_id: stage.id.clone(), approved_privilege_digest: stage.privilege_digest.clone(), ..Default::default() })
        .expect("ApplyStage(rollback)");
    assert_eq!(result.operation, "rollback");
    assert_eq!(version_of(&manager, "versioned_plugin").as_deref(), Some("1.0.0"));
    let history = manager.list_history("versioned_plugin").expect("history");
    assert!(history.len() == 2 && history[0].version == "2.0.0", "history after rollback = {history:?}");
}

/// Go TestPluginPackageProbationAutomaticallyRollsBackUpdate.
#[test]
fn probation_automatically_rolls_back_update() {
    let manager = new_plugin_package_manager_for_test();
    install_plugin_package_for_test(&manager, &build_plugin_package_for_test(&spec("probation_update", "1.0.0")));
    let result = install_plugin_package_for_test(&manager, &build_plugin_package_for_test(&spec("probation_update", "2.0.0")));
    let probation = result.probation.as_deref().expect("update probation").clone();
    assert!(!probation.previous_history_id.is_empty() && probation.pending, "update probation = {probation:?}");
    let recovery = manager.recover_plugin_package_probation(&probation, "injected fatal runtime failure", "test").expect("recover");
    assert!(recovery.operation == "rollback" && recovery.version == "1.0.0", "recovery result = {recovery:?}");
    assert_eq!(version_of(&manager, "probation_update").as_deref(), Some("1.0.0"));
    assert!(plugin_package_error_is_not_exist(&manager.load_plugin_package_probation("probation_update").unwrap_err()));
}

/// Go TestPluginPackageProbationDisablesFirstInstallWithoutHistory.
#[test]
fn probation_disables_first_install_without_history() {
    let manager = new_plugin_package_manager_for_test();
    let result = install_plugin_package_for_test(&manager, &build_plugin_package_for_test(&spec("probation_install", "1.0.0")));
    let probation = result.probation.as_deref().expect("install probation").clone();
    assert!(probation.previous_history_id.is_empty(), "install probation = {probation:?}");
    let recovery = manager.recover_plugin_package_probation(&probation, "injected fatal runtime failure", "test").expect("recover");
    assert_eq!(recovery.operation, "auto_disable");
    let state = veer_store::get_plugin_state(&manager.db.db, "probation_install").expect("plugin state");
    assert!(!state.enabled, "plugin state after probation recovery = {state:?}, want disabled");
    assert_eq!(version_of(&manager, "probation_install").as_deref(), Some("1.0.0"), "disabled plugin source, want retained");
}

/// The same in a running daemon, where the plugin has to stop as well. Go
/// looked for an update of the plugin instead, which there was none of: it
/// ran on, shown as disabled.
#[test]
#[cfg_attr(feature = "linked-plugins", ignore = "the plugins of the build are pending updates too")]
fn probation_stops_the_first_install_it_disables() {
    use crate::plugin_control_runtime::test_support::{kv_data, new_test_runtime, plugin_control_vm_exists_for_test};
    use crate::procmgr::ProcessManager;

    // A plugin that fails in the same reconcile is no reason to keep it.
    for other_fails in [false, true] {
        let fx = new_plugin_package_manager_for_test();
        let cfg = fx.cfg.clone().expect("config");
        let control = new_test_runtime(&fx.db, &cfg);
        let pm = Arc::new(ProcessManager { db: Some(fx.db.db.clone()), cfg: Some(cfg.clone()), ..ProcessManager::bare() });
        let _ = pm.plugin_control_runtime.set(control.clone());
        let manager = crate::plugin_package_trust::new_plugin_package_manager(Some(cfg), Some(fx.db.db.clone()), Some(&pm)).expect("package manager");
        let install = |id: &'static str, source: &str| {
            let archive = build_plugin_package_for_test(&with_control(spec(id, "1.0.0"), &["kv", "plugin.register"], source));
            install_plugin_package_for_test(&manager, &archive)
        };
        install("other_plugin", "exports.onReconcile = function () { if (kv.get('fails')) throw new Error('other plugin failed'); };");
        let result = install(
            "probation_install",
            "exports.onReconcile = function () {};\nexports.onDeactivate = function () { kv.set('deactivated', {value: true}); };",
        );
        assert!(result.runtime_applied && plugin_control_vm_exists_for_test(&control, "probation_install"), "install result = {result:?}");

        if other_fails {
            let record = veer_store::PluginRecord {
                plugin_id: "other_plugin".into(),
                resource_id: crate::plugin_control_runtime::PLUGIN_CONTROL_KV_RESOURCE_ID.into(),
                record_key: "fails".into(),
                data_json: "true".into(),
                enabled: true,
                ..Default::default()
            };
            veer_store::add_plugin_record(&fx.db.db, &record).unwrap();
        }
        let probation = result.probation.as_deref().expect("install probation");
        let recovery = manager.recover_plugin_package_probation(probation, "injected fatal runtime failure", "test").expect("recover");
        assert!(recovery.operation == "auto_disable" && recovery.runtime_applied != other_fails, "recovery = {recovery:?}");
        assert!(!plugin_control_vm_exists_for_test(&control, "probation_install"), "the disabled plugin runs on");
        assert!(kv_data(&fx.db, "probation_install", "deactivated").is_some(), "onDeactivate did not run");
        assert!(plugin_package_error_is_not_exist(&manager.load_plugin_package_probation("probation_install").unwrap_err()));
        let _ = control.close_runtime();
    }
}

/// Go TestPluginPackageProbationCleanShutdownAndCrashLoop.
#[test]
fn probation_clean_shutdown_and_crash_loop() {
    let mut manager = new_plugin_package_manager_for_test();
    manager.runtime_apply = Some(Box::new(|_| Ok(true)));
    let result = install_plugin_package_for_test(&manager, &build_plugin_package_for_test(&spec("probation_boot", "1.0.0")));
    assert!(result.probation.as_ref().is_some_and(|probation| !probation.pending), "active probation = {:?}", result.probation);
    manager.mark_plugin_package_probations_clean_shutdown().expect("mark clean shutdown");
    manager.recover_plugin_package_probations_on_startup(&GoTime::now()).expect("recover after clean shutdown");
    let record = manager.load_plugin_package_probation("probation_boot").expect("probation");
    assert!(!record.clean_shutdown && record.unclean_starts == 0, "probation after clean startup = {record:?}");
    for i in 1..=PLUGIN_PACKAGE_PROBATION_BOOTS {
        manager.recover_plugin_package_probations_on_startup(&GoTime::now()).unwrap_or_else(|err| panic!("recover unclean startup {i}: {err:#}"));
    }
    let state = veer_store::get_plugin_state(&manager.db.db, "probation_boot").expect("plugin state");
    assert!(!state.enabled, "plugin state after crash loop = {state:?}, want disabled");
    assert!(plugin_package_error_is_not_exist(&manager.load_plugin_package_probation("probation_boot").unwrap_err()));
}

/// Go TestPluginPackageProbationFatalErrorClassification.
#[test]
fn probation_fatal_error_classification() {
    for message in ["plugin control execution timed out", "plugin host process exited", "out of memory", "plugin host protocol violation", "stack overflow"] {
        assert!(plugin_package_probation_fatal_control_error(message), "fatal error {message:?} was not classified");
    }
    for message in ["PPPoE discovery timed out", "link eth1 not found", "dial tcp: network is unreachable", "authentication rejected"] {
        assert!(!plugin_package_probation_fatal_control_error(message), "external error {message:?} was classified as fatal");
    }
}

/// Go TestPluginPackagePermissionExpansionRequiresNewApproval.
#[test]
fn permission_expansion_requires_new_approval() {
    let manager = new_plugin_package_manager_for_test();
    install_plugin_package_for_test(&manager, &build_plugin_package_for_test(&with_control(spec("permission_plugin", "1.0.0"), &["plugin.register"], ON_RECONCILE)));
    let stage = stage_plugin_package_for_test(
        &manager,
        &build_plugin_package_for_test(&with_control(spec("permission_plugin", "2.0.0"), &["plugin.register", "secret"], ON_RECONCILE)),
    );
    assert_eq!(stage.privilege_additions[..], ["permission:secret".to_string()]);
    assert_contains(
        &manager.apply_stage(&PluginPackageApplyRequest { approved_privilege_digest: "0".repeat(64), ..unsigned_request(&stage) }),
        "approval digest",
        "ApplyStage(wrong approval)",
    );
    manager.apply_stage(&PluginPackageApplyRequest { approved_privilege_digest: stage.privilege_digest.clone(), ..unsigned_request(&stage) }).expect("approved");
}

fn control_plugin(id: &str, control: PluginControl) -> LoadedPlugin {
    LoadedPlugin { plugin_manifest_id: id.to_string(), plugin_manifest__control: Some(Box::new(control)), ..Default::default() }
}

fn strings(values: &[&str]) -> GoSlice<String> {
    GoSlice::from(values.iter().map(|value| value.to_string()).collect::<Vec<_>>())
}

/// Go TestPluginPrivilegeSummaryIncludesCrossPluginEventScope.
#[test]
fn privilege_summary_includes_cross_plugin_event_scope() {
    let event_access = |prefix: &str| GoSlice::from(vec![PluginEventAccess { plugin: "event_source".into(), topic_prefixes: strings(&[prefix]), ..Default::default() }]);
    let base = control_plugin(
        "event_consumer",
        PluginControl { permissions: strings(&["event", "plugin.event", "worker"]), event_access: event_access("plugin.event_source.status"), ..Default::default() },
    );
    let (base_entries, base_digest) = plugin_privilege_summary(&base);
    assert!(base_entries.iter().any(|entry| entry == "event:event_source:plugin.event_source.status"), "privilege entries = {base_entries:?}");
    let mut candidate = base.clone();
    candidate.plugin_manifest__control.as_mut().unwrap().event_access = event_access("plugin.event_source");
    let (candidate_entries, candidate_digest) = plugin_privilege_summary(&candidate);
    assert_ne!(candidate_digest, base_digest, "wider event access did not change privilege digest");
    assert_eq!(plugin_privilege_additions(&base_entries, &candidate_entries)[..], ["event:event_source:plugin.event_source".to_string()]);
}

/// Go TestPluginPrivilegeSummaryIncludesNamespaceScope.
#[test]
fn privilege_summary_includes_namespace_scope() {
    let base = control_plugin("namespace_plugin", PluginControl { permissions: strings(&["net.namespace"]), namespace_access: strings(&["veer-owned"]), ..Default::default() });
    let (base_entries, base_digest) = plugin_privilege_summary(&base);
    let mut candidate = base.clone();
    candidate.plugin_manifest__control.as_mut().unwrap().namespace_access = strings(&["veer-*"]);
    let (candidate_entries, candidate_digest) = plugin_privilege_summary(&candidate);
    assert_ne!(candidate_digest, base_digest, "wider namespace access did not change privilege digest");
    assert_eq!(plugin_privilege_additions(&base_entries, &candidate_entries)[..], ["namespace:veer-*".to_string()]);
}

/// Go TestPluginPrivilegeSummaryIncludesUICapabilities.
#[test]
fn privilege_summary_includes_ui_capabilities() {
    let base = LoadedPlugin {
        ui: Some(Box::new(PluginUI {
            resources: GoSlice::from(vec![PluginUIResourceAccess { resource: "profiles".into(), methods: strings(&["list"]), ..Default::default() }]),
            actions: strings(&["refresh"]),
            resource_access: GoSlice::from(vec![PluginResourceAccess {
                plugin: "wan_core".into(),
                resource: "status".into(),
                methods: strings(&["list"]),
                ..Default::default()
            }]),
            ..Default::default()
        })),
        ..Default::default()
    };
    let (base_entries, base_digest) = plugin_privilege_summary(&base);
    for want in ["ui-resource:profiles:list", "ui-action:refresh", "ui-cross-resource:wan_core/status:list"] {
        assert!(base_entries.iter().any(|entry| entry == want), "privilege entries = {base_entries:?}, want {want:?}");
    }
    let mut candidate = base.clone();
    candidate.ui = crate::plugin_control_lifecycle::clone_plugin_ui(base.ui.as_deref());
    candidate.ui.as_mut().unwrap().actions.push("apply".into());
    let (candidate_entries, candidate_digest) = plugin_privilege_summary(&candidate);
    assert_ne!(candidate_digest, base_digest, "wider UI action access did not change privilege digest");
    assert_eq!(plugin_privilege_additions(&base_entries, &candidate_entries)[..], ["ui-action:apply".to_string()]);
}

/// Go TestPluginPackageUninstallProtectsRequiredDependents.
#[test]
fn uninstall_protects_required_dependents() {
    let manager = new_plugin_package_manager_for_test();
    install_plugin_package_for_test(&manager, &build_plugin_package_for_test(&spec("base_plugin", "1.0.0")));
    let mut dependent = spec("dependent_plugin", "1.0.0");
    dependent.dependencies = vec![dependency("base_plugin", "^1.0.0")];
    install_plugin_package_for_test(&manager, &build_plugin_package_for_test(&dependent));
    assert_contains(&manager.uninstall(&PluginPackageUninstallRequest { plugin_id: "base_plugin".into(), ..Default::default() }), "dependent_plugin", "Uninstall(required)");
    let result = manager.uninstall(&PluginPackageUninstallRequest { plugin_id: "base_plugin".into(), force: true, ..Default::default() }).expect("Uninstall(force)");
    assert!(result.operation == "uninstall" && !result.history_id.is_empty(), "uninstall result = {result:?}");
    assert!(std::fs::symlink_metadata(crate::plugin_control_runtime::pending::filepath_join(&manager.plugins_root, "base_plugin")).is_err(), "base plugin still exists");
}

/// Go TestPluginPackageRejectsUnsafeTarEntries.
#[test]
fn rejects_unsafe_tar_entries() {
    let manager = new_plugin_package_manager_for_test();
    let mut symlink = RawTarEntry::file("unsafe/link", b"");
    symlink.kind = b'2';
    symlink.mode = 0;
    symlink.link = "../outside".into();
    for (name, entry, want) in [
        ("traversal", RawTarEntry::file("../escape", b"x"), "canonical relative path"),
        ("absolute", RawTarEntry::file("/escape", b"x"), "absolute"),
        ("symlink", symlink, "unsupported tar type"),
    ] {
        let archive = build_raw_plugin_archive_for_test(&[entry]);
        assert_contains(&manager.stage(&mut &archive[..]), want, name);
    }
}

/// Go TestPluginPackageRecoversTransactionPhases.
#[test]
fn recovers_transaction_phases() {
    for phase in ["prepared", "old_moved", "new_moved", "runtime_prepared", "runtime_applied"] {
        let mut manager = new_plugin_package_manager_for_test();
        install_plugin_package_for_test(&manager, &build_plugin_package_for_test(&spec("recovery_plugin", "1.0.0")));
        manager
            .apply_plugin_package_provenance("recovery_plugin", Some(&plugin_package_provenance_for_test("recovery_plugin", "1.0.0", "a")), &now_rfc3339_nano())
            .unwrap();
        let mut stage = stage_plugin_package_for_test(&manager, &build_plugin_package_for_test(&spec("recovery_plugin", "2.0.0")));
        stage.provenance = Some(Box::new(plugin_package_provenance_for_test("recovery_plugin", "2.0.0", "b")));
        let current = manager.load_current_plugin("recovery_plugin").expect("load").expect("installed");
        let mut tx = manager.prepare_install_transaction(&stage, Some(&current)).expect("prepareInstallTransaction()");
        match phase {
            "old_moved" => std::fs::rename(&tx.target_dir, &tx.backup_dir).unwrap(),
            "new_moved" | "runtime_prepared" | "runtime_applied" => {
                std::fs::rename(&tx.target_dir, &tx.backup_dir).unwrap();
                std::fs::rename(&tx.candidate_dir, &tx.target_dir).unwrap();
            }
            _ => {}
        }
        tx.phase = phase.to_string();
        manager.write_transaction(&tx).expect("writeTransaction()");
        manager.apply_plugin_package_provenance("recovery_plugin", tx.candidate_provenance.as_deref(), &tx.created_at).unwrap();
        let calls = counter();
        {
            let calls = calls.clone();
            manager.runtime_apply = Some(Box::new(move |plugin_id| {
                calls.fetch_add(1, Ordering::SeqCst);
                assert_eq!(plugin_id, "recovery_plugin");
                Ok(true)
            }));
        }
        manager.recover_transactions().unwrap_or_else(|err| panic!("{phase}: recoverTransactions() error = {err:#}"));
        let committed = phase == "runtime_prepared" || phase == "runtime_applied";
        let (want_version, want_calls, want_history) = if committed { ("2.0.0", 0, 1) } else { ("1.0.0", 1, 0) };
        assert_eq!(version_of(&manager, "recovery_plugin").as_deref(), Some(want_version), "{phase}");
        let provenance = manager.load_plugin_package_provenance("recovery_plugin").expect("provenance");
        assert_eq!(provenance.map(|p| p.version.clone()).as_deref(), Some(want_version), "{phase}: provenance");
        assert_eq!(calls.load(Ordering::SeqCst), want_calls, "{phase}: runtime calls");
        let history = manager.list_history("recovery_plugin").expect("history");
        assert_eq!(history.len(), want_history, "{phase}: history = {history:?}");
        if want_history == 1 {
            assert_eq!(history[0].provenance.as_ref().map(|p| p.version.as_str()), Some("1.0.0"), "{phase}: history provenance");
        }
        assert!(dir_names(&manager.state_path(&["transactions"])).is_empty(), "{phase}: transactions after recovery");
        manager.recover_transactions().expect("second recoverTransactions()");
        assert_eq!(calls.load(Ordering::SeqCst), want_calls, "{phase}: second recovery changed runtime calls");
    }
}

/// Go TestPluginPackageRecoveryCoordinatesResourceMigration.
#[test]
fn recovery_coordinates_resource_migration() {
    for (phase, want_version, want_schema, want_value) in [("new_moved", "1.0.0", 1, "old"), ("runtime_prepared", "2.0.0", 2, "new")] {
        let mut manager = new_plugin_package_manager_for_test();
        install_plugin_package_for_test(&manager, &build_plugin_package_for_test(&spec("migration_recovery", "1.0.0")));
        let db = manager.db.db.clone();
        seed_settings(&db, "migration_recovery");
        let stage = stage_plugin_package_for_test(&manager, &build_plugin_package_for_test(&spec("migration_recovery", "2.0.0")));
        let current = manager.load_current_plugin("migration_recovery").expect("load").expect("installed");
        let mut tx = manager.prepare_install_transaction(&stage, Some(&current)).expect("prepare");
        std::fs::rename(&tx.target_dir, &tx.backup_dir).unwrap();
        std::fs::rename(&tx.candidate_dir, &tx.target_dir).unwrap();
        stage_settings_migration(&db, &tx.resource_migration_id, "migration_recovery");
        tx.phase = phase.to_string();
        manager.write_transaction(&tx).expect("write");
        manager.runtime_apply = Some(Box::new(|_| Ok(true)));
        manager.recover_transactions().expect("recoverTransactions()");
        assert_eq!(version_of(&manager, "migration_recovery").as_deref(), Some(want_version), "{phase}");
        assert_settings(&db, "migration_recovery", want_schema, want_value, phase);
        let migrations = veer_store::get_plugin_resource_migrations(&db, &tx.resource_migration_id).expect("migrations");
        assert!(migrations.is_empty(), "{phase}: pending migrations after recovery = {migrations:?}");
    }
}

/// Go TestPluginPackageHistoryFinalizationIsCrashIdempotent.
#[test]
fn history_finalization_is_crash_idempotent() {
    for crash_point in ["metadata_written", "source_moved"] {
        let manager = new_plugin_package_manager_for_test();
        install_plugin_package_for_test(&manager, &build_plugin_package_for_test(&spec("history_recovery", "1.0.0")));
        let stage = stage_plugin_package_for_test(&manager, &build_plugin_package_for_test(&spec("history_recovery", "2.0.0")));
        let current = manager.load_current_plugin("history_recovery").expect("load").expect("installed");
        let mut tx = manager.prepare_install_transaction(&stage, Some(&current)).expect("prepare");
        std::fs::rename(&tx.target_dir, &tx.backup_dir).unwrap();
        std::fs::rename(&tx.candidate_dir, &tx.target_dir).unwrap();
        tx.phase = "runtime_applied".to_string();
        manager.write_transaction(&tx).expect("write");
        let created_at = GoTime::parse(RFC3339_NANO, &tx.created_at).expect("created_at");
        let history_dir = manager.state_path(&["history", &tx.plugin_id, &tx.history_id]);
        std::fs::create_dir_all(&history_dir).unwrap();
        let entry = PluginPackageHistoryEntry {
            id: tx.history_id.clone(),
            plugin_id: tx.plugin_id.clone(),
            version: tx.previous_version.clone(),
            source_fingerprint: tx.previous_fingerprint.clone(),
            privilege_digest: tx.previous_privilege_digest.clone(),
            created_at: created_at.utc().format(RFC3339_NANO),
            reason: plugin_package_transaction_history_reason(&tx),
            ..Default::default()
        };
        write_plugin_package_json_atomic(&crate::plugin_control_runtime::pending::filepath_join(&history_dir, PLUGIN_PACKAGE_HISTORY_METADATA_FILE), &entry, false).unwrap();
        if crash_point == "source_moved" {
            std::fs::rename(&tx.backup_dir, crate::plugin_control_runtime::pending::filepath_join(&history_dir, "plugin")).unwrap();
        }
        manager.recover_transactions().unwrap_or_else(|err| panic!("{crash_point}: recoverTransactions() error = {err:#}"));
        let history = manager.list_history("history_recovery").expect("history");
        assert!(history.len() == 1 && history[0].id == tx.history_id && history[0].version == "1.0.0", "{crash_point}: history = {history:?}");
        manager.recover_transactions().expect("second recoverTransactions()");
    }
}

/// Go TestPluginPackageStageIntegrityAndBounds.
#[test]
fn stage_integrity_and_bounds() {
    use std::io::Write;
    let append = |path: &str, data: &[u8]| {
        let mut file = std::fs::OpenOptions::new().append(true).open(path).unwrap();
        file.write_all(data).unwrap();
    };
    // archive tampering
    let manager = new_plugin_package_manager_for_test();
    let stage = stage_plugin_package_for_test(&manager, &build_plugin_package_for_test(&spec("archive_tamper", "1.0.0")));
    append(&stage.archive_path, b"tampered");
    assert_contains(&manager.load_stage(&stage.id), "archive failed integrity", "LoadStage(tampered archive)");
    // candidate tampering
    let manager = new_plugin_package_manager_for_test();
    let stage = stage_plugin_package_for_test(&manager, &build_plugin_package_for_test(&spec("candidate_tamper", "1.0.0")));
    append(&crate::plugin_control_runtime::pending::filepath_join(&stage.candidate_dir, "plugin.json"), b" ");
    assert_contains(&manager.load_stage(&stage.id), "candidate failed integrity", "LoadStage(tampered candidate)");
    // metadata trailing JSON
    let manager = new_plugin_package_manager_for_test();
    let stage = stage_plugin_package_for_test(&manager, &build_plugin_package_for_test(&spec("metadata_tamper", "1.0.0")));
    append(&crate::plugin_control_runtime::pending::filepath_join(&stage.stage_dir, PLUGIN_PACKAGE_STAGE_METADATA_FILE), b"{}\n");
    assert_contains(&manager.load_stage(&stage.id), "trailing JSON", "LoadStage(trailing JSON)");
    // duplicate archive entry
    let manager = new_plugin_package_manager_for_test();
    let archive = build_raw_plugin_archive_for_test(&[
        RawTarEntry::dir("duplicate/"),
        RawTarEntry::file("duplicate/plugin.json", b"{}"),
        RawTarEntry::file("duplicate/plugin.json", b"{}"),
    ]);
    assert_contains(&manager.stage(&mut &archive[..]), "duplicate entry", "Stage(duplicate entry)");
    // archive size
    let manager = new_plugin_package_manager_for_test();
    let mut zeros = std::io::Read::take(std::io::repeat(0), (PLUGIN_PACKAGE_MAX_ARCHIVE_BYTES + 1) as u64);
    assert_contains(&manager.stage(&mut zeros), "archive exceeds", "Stage(oversize archive)");
}

/// Go TestNormalizePluginPackageEntryNameRejectsNonPortablePaths.
#[test]
fn normalize_plugin_package_entry_name_rejects_non_portable_paths() {
    use crate::plugin_package_archive::normalize_plugin_package_entry_name;
    for value in [
        "0:/0",
        "C:/escape",
        "plugin/file:stream",
        "plugin/NUL",
        "plugin/con.txt",
        "plugin/COM1.log",
        "plugin/LPT9",
        "plugin/trailing.",
        "plugin/trailing ",
        "plugin/control\x1fbyte",
    ] {
        assert!(normalize_plugin_package_entry_name(value).is_err(), "normalizePluginPackageEntryName({value:?}) succeeded");
    }
    for value in ["plugin/plugin.json", "plugin/ui/index.html", "plugin/com10.txt", "plugin/null.txt"] {
        assert_eq!(normalize_plugin_package_entry_name(value).unwrap(), value);
    }
}

/// Go TestPluginPackageSignedStageReportsRevokedPublisherWithoutBlockingReview.
#[test]
fn signed_stage_reports_revoked_publisher_without_blocking_review() {
    let manager = new_plugin_package_manager_for_test();
    let signer = TestSigner::generate();
    let key = manager
        .add_trust_key(&PluginTrustKeyRequest { name: "Removed Publisher".into(), public_key: signer.public_key_base64(), ..Default::default() })
        .expect("AddTrustKey");
    let archive = build_plugin_package_for_test(&spec("removed_signer", "1.0.0"));
    let signature = PluginPackageSignature {
        signer_id: key.id.clone(),
        public_key: key.public_key.clone(),
        signature: veer_gocompat::base64::encode_to_string(&signer.sign_archive(&archive)),
    };
    let stage = manager.stage(&mut &build_signed_plugin_package_for_test(&archive, &signature)[..]).expect("Stage()");
    manager.delete_trust_key(&key.id).expect("DeleteTrustKey");
    let loaded = manager.load_stage(&stage.id).expect("LoadStage(after publisher revocation)");
    assert!(!loaded.trusted && loaded.publisher_status == PLUGIN_PACKAGE_PUBLISHER_REVOKED, "stage after publisher revocation = {loaded:?}");
    let request = PluginPackageApplyRequest { stage_id: stage.id.clone(), ..Default::default() };
    assert_contains(&manager.apply_stage(&request), "approve_publisher", "unapproved revoked publisher");
    manager.apply_stage(&PluginPackageApplyRequest { approve_publisher: true, ..request }).expect("manually approved revoked publisher");
}

fn plugin_row_count(db: &veer_store::Db, table: &str, plugin_id: &str) -> i64 {
    veer_store::query_row(db, &format!("SELECT COUNT(*) FROM {table} WHERE plugin_id = ?"), &[&plugin_id], |row| row.int64(0)).expect("count")
}

/// Go TestPluginPackageUninstallCanPurgePluginData.
#[test]
fn uninstall_can_purge_plugin_data() {
    let manager = new_plugin_package_manager_for_test();
    install_plugin_package_for_test(&manager, &build_plugin_package_for_test(&spec("purge_plugin", "1.0.0")));
    let blobs = crate::plugin_blob_store::new_plugin_blob_store(manager.cfg.as_deref()).expect("blob store");
    blobs.put("purge_plugin", "generation-a", "state", b"persistent", "").expect("put");
    let blob_dir = crate::plugin_control_runtime::pending::filepath_join(&blobs.blob_root, "purge_plugin");
    blobs.close().expect("close");
    let db = manager.db.db.clone();
    veer_store::add_plugin_record(
        &db,
        &veer_store::PluginRecord {
            plugin_id: "purge_plugin".into(),
            resource_id: "settings".into(),
            record_key: "default".into(),
            data_json: "{}".into(),
            enabled: true,
            ..Default::default()
        },
    )
    .unwrap();
    veer_store::set_plugin_enabled(&db, "purge_plugin", false).unwrap();
    veer_store::upsert_plugin_runtime_status(
        &db,
        veer_store::PluginRuntimeStatus {
            plugin_id: "purge_plugin".into(),
            target_type: "resource".into(),
            target_id: "settings".into(),
            status: "applied".into(),
            ..Default::default()
        },
    )
    .unwrap();
    manager.uninstall(&PluginPackageUninstallRequest { plugin_id: "purge_plugin".into(), purge_data: true, ..Default::default() }).expect("Uninstall(purge_data)");
    for table in ["plugin_records", "plugin_states", "plugin_runtime_status"] {
        assert_eq!(plugin_row_count(&db, table, "purge_plugin"), 0, "{table} retained purge_plugin rows");
    }
    assert!(std::fs::metadata(&blob_dir).is_err(), "purge_data retained plugin blob directory");
}

/// Go TestPluginPackageRecoveryCompletesUninstallDataPurge.
#[test]
fn recovery_completes_uninstall_data_purge() {
    let manager = new_plugin_package_manager_for_test();
    install_plugin_package_for_test(&manager, &build_plugin_package_for_test(&spec("recover_purge", "1.0.0")));
    let blobs = crate::plugin_blob_store::new_plugin_blob_store(manager.cfg.as_deref()).expect("blob store");
    blobs.put("recover_purge", "generation-a", "state", b"persistent", "").expect("put");
    let blob_dir = crate::plugin_control_runtime::pending::filepath_join(&blobs.blob_root, "recover_purge");
    blobs.close().expect("close");
    manager
        .apply_plugin_package_provenance("recover_purge", Some(&plugin_package_provenance_for_test("recover_purge", "1.0.0", "d")), &now_rfc3339_nano())
        .unwrap();
    let previous_provenance = manager.load_plugin_package_provenance("recover_purge").expect("provenance").expect("some provenance");
    let db = manager.db.db.clone();
    veer_store::add_plugin_record(
        &db,
        &veer_store::PluginRecord {
            plugin_id: "recover_purge".into(),
            resource_id: "settings".into(),
            record_key: "default".into(),
            data_json: "{}".into(),
            enabled: true,
            ..Default::default()
        },
    )
    .unwrap();
    let tx_id = crate::plugin_package_trust::new_plugin_package_id().unwrap();
    let tx_dir = manager.state_path(&["transactions", &tx_id]);
    std::fs::create_dir(&tx_dir).unwrap();
    let current = manager.load_current_plugin("recover_purge").expect("load").expect("installed");
    let (_, privilege_digest) = plugin_privilege_summary(&current);
    let fingerprint = plugin_directory_fingerprint(&crate::plugin_control_runtime::pending::filepath_join(&manager.plugins_root, current.id())).unwrap();
    let created_at = GoTime::now().utc();
    let tx = PluginPackageTransaction {
        id: tx_id.clone(),
        history_id: plugin_package_history_id(&created_at, &tx_id),
        operation: "uninstall".into(),
        plugin_id: current.id().to_string(),
        previous_version: current.version().to_string(),
        previous_privilege_digest: privilege_digest,
        previous_fingerprint: fingerprint,
        phase: "runtime_applied".into(),
        target_dir: crate::plugin_control_runtime::pending::filepath_join(&manager.plugins_root, current.id()),
        backup_dir: crate::plugin_control_runtime::pending::filepath_join(&tx_dir, "backup"),
        purge_data: true,
        created_at: created_at.format(RFC3339_NANO),
        previous_provenance: Some(previous_provenance),
        ..Default::default()
    };
    std::fs::rename(&tx.target_dir, &tx.backup_dir).unwrap();
    manager.write_transaction(&tx).expect("write");
    manager.recover_transactions().expect("recoverTransactions()");
    assert_eq!(plugin_row_count(&db, "plugin_records", current.id()), 0, "plugin records after recovered purge");
    assert!(manager.load_plugin_package_provenance(current.id()).expect("provenance").is_none(), "plugin provenance after recovered uninstall");
    let history = manager.list_history(current.id()).expect("history");
    assert!(
        history.len() == 1 && history[0].provenance.as_ref().is_some_and(|provenance| provenance.version == current.version()),
        "plugin history after recovered uninstall = {history:?}"
    );
    assert!(dir_names(&manager.state_path(&["transactions"])).is_empty(), "transactions after recovered purge");
    assert!(std::fs::metadata(&blob_dir).is_err(), "recovered purge retained plugin blob directory");
}

/// Go TestRemotePluginPackageCannotAcquireExec (api_plugin_install_policy_test.go)
/// refused exec to packages installed over the network. Packages come from
/// root on the host only now, who may install a plugin that runs programs;
/// the retired switch changes nothing.
#[test]
fn host_installed_plugin_package_may_request_exec() {
    let mut manager = new_plugin_package_manager_for_test();
    manager.cfg_mut().plugins_remote_install_enabled = true;
    let archive = build_plugin_package_for_test(&with_control(spec("exec_package", "1.0.0"), &["exec"], ON_RECONCILE));
    let stage = manager.stage(&mut &archive[..]).expect("stage a package that asks for exec");
    assert!(stage.permissions.iter().any(|p| p == "exec"), "{:?}", stage.permissions);
}

/// The history id layout (`20060102T150405.000000000Z-<8 hex>`).
#[test]
fn history_id_layout() {
    let created_at = GoTime::parse(RFC3339_NANO, "2026-11-29T03:04:05.000012Z").unwrap();
    assert_eq!(plugin_package_history_id(&created_at, "0123456789abcdef0123456789abcdef"), "20261129T030405.000012000Z-01234567");
    assert!(valid_plugin_package_history_id("20261129T030405.000012000Z-01234567"));
    assert!(!valid_plugin_package_history_id("20261129T030405.000012000Z-0123456G"));
    let _ = PLUGIN_STABILITY_LAB;
}

/// Go TestPluginPackageStageValidatesCandidateInIsolatedHost
/// (plugin_host_test.go; Go's isolated test config is the plugins-enabled
/// one).
#[test]
fn stage_validates_candidate_in_isolated_host() {
    let manager = new_plugin_package_manager_for_test();
    let archive = build_plugin_package_for_test(&with_control(
        spec("isolated_package", "1.0.0"),
        &["plugin.register"],
        "\nplugin.action({id: 'apply', runtime_update: 'none'});\nexports.onReconcile = function () {};\n",
    ));
    let stage = manager.stage(&mut &archive[..]).expect("Stage()");
    assert!(stage.plugin_id == "isolated_package" && stage.version == "1.0.0", "stage = {stage:?}");
}
