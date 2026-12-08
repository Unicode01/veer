//! Port of plugin_repository_test.go and plugin_repository_policy_test.go.

use veer_gocompat::json::{GoSlice, RawJson};

use super::test_support::*;
use super::*;
use crate::model::{PluginPackageApplyRequest, PluginPackageBatchApplyRequest, PluginRepositoryPolicyRequest};
use crate::plugin_package_trust::test_support::*;
use crate::plugin_package_types::{PluginPackageRollbackRequest, PluginPackageUninstallRequest};
use crate::plugin_repository_update::PLUGIN_REPOSITORY_UPDATE_HELD;

const ON_RECONCILE: &str = "exports.onReconcile = function () {};";

fn archive(id: &'static str, version: &'static str, dependencies: Vec<crate::model::PluginDependency>) -> Vec<u8> {
    build_plugin_package_for_test(&PluginPackageTestSpec {
        id,
        version,
        stability: PLUGIN_STABILITY_STABLE,
        permissions: vec!["plugin.register"],
        dependencies,
        control: ON_RECONCILE.to_string(),
        ..Default::default()
    })
}

fn approve(stage: &PluginPackageStage) -> PluginPackageApplyRequest {
    PluginPackageApplyRequest { stage_id: stage.id.clone(), approved_privilege_digest: stage.privilege_digest.clone(), ..Default::default() }
}

fn stage_request(repository: &str, plugin: &str, version: &str) -> PluginRepositoryStageRequest {
    PluginRepositoryStageRequest { repository_id: repository.to_string(), plugin_id: plugin.to_string(), version: version.to_string(), ..Default::default() }
}

fn assert_err_contains<T: std::fmt::Debug>(result: Result<T>, want: &[&str], what: &str) {
    match result {
        Ok(value) => panic!("{what}: unexpected success {value:?}"),
        Err(err) => {
            let text = format!("{err:#}");
            assert!(want.iter().any(|want| text.contains(want)), "{what}: error = {text}, want one of {want:?}");
        }
    }
}

/// Go `assertPluginPackageProvenanceVersion`.
fn assert_provenance_version(manager: &PluginPackageManager<'_>, plugin_id: &str, version: &str) {
    let provenance = manager.load_plugin_package_provenance(plugin_id).expect("load provenance").unwrap_or_else(|| panic!("plugin {plugin_id} has no provenance"));
    assert!(provenance.version == version && provenance.plugin_id == plugin_id && !provenance.applied_at.is_empty(), "plugin {plugin_id} provenance = {provenance:?}; want {version}");
}

/// Go TestPluginRepositoryRequiresHTTPSAndValidTUFRoot.
#[test]
fn requires_https_and_valid_tuf_root() {
    let manager = new_plugin_package_manager_for_test();
    let request = |id: &str, metadata_url: &str| PluginRepositoryRequest {
        id: id.to_string(),
        name: id.to_string(),
        metadata_url: metadata_url.to_string(),
        targets_url: "https://example.test/targets/".to_string(),
        channel: "stable".to_string(),
        root: RawJson::new(b"{}".to_vec()),
    };
    assert_err_contains(manager.add_repository(&request("insecure", "http://example.test/metadata/")), &["absolute HTTPS"], "insecure repository");
    assert_err_contains(manager.add_repository(&request("bad_root", "https://example.test/metadata/")), &["valid TUF metadata"], "invalid root repository");
}

/// Go TestPluginRepositoryStagesTrustedPackageAndPreventsDowngrade.
#[test]
fn stages_trusted_package_and_prevents_downgrade() {
    let mut manager = new_plugin_package_manager_for_test();
    let server = PluginRepositoryTestServer::new();
    server.publish(
        1,
        &[
            PluginRepositoryTestTarget::stable("repo_plugin", "1.0.0", archive("repo_plugin", "1.0.0", vec![])),
            PluginRepositoryTestTarget::stable("repo_plugin", "2.0.0", archive("repo_plugin", "2.0.0", vec![])),
        ],
    );
    let repository = manager.add_repository(&server.request("official", "stable")).unwrap_or_else(|err| panic!("AddRepository() error = {err:#}"));
    manager.repository_http_client = Some(server.server.client());
    let catalog = manager.refresh_repository(&repository.id).unwrap_or_else(|err| panic!("RefreshRepository() error = {err:#}"));
    assert!(catalog.targets.len() == 2 && catalog.targets_version == 1, "RefreshRepository() = {catalog:?}");
    let stage = manager.stage_from_repository(&stage_request(&repository.id, "repo_plugin", "")).unwrap_or_else(|err| panic!("StageFromRepository(latest) error = {err:#}"));
    assert!(stage.trusted && stage.trust_source == "tuf" && stage.version == "2.0.0" && stage.repository_version == 1, "repository stage = {stage:?}");
    let loaded = manager.load_stage(&stage.id).unwrap_or_else(|err| panic!("LoadStage(repository) error = {err:#}"));
    assert!(loaded.trusted && loaded.repository_target == stage.repository_target, "LoadStage(repository) = {loaded:?}");
    let result = manager.apply_stage(&approve(&stage)).unwrap_or_else(|err| panic!("ApplyStage(repository) error = {err:#}"));
    assert_eq!(result.version, "2.0.0");
    assert_err_contains(manager.stage_from_repository(&stage_request(&repository.id, "repo_plugin", "1.0.0")), &["highest trusted version", "not newer"], "repository downgrade");
}

/// Go TestPluginRepositoryProvenanceSurvivesUpdateRollbackAndUninstall.
#[test]
fn provenance_survives_update_rollback_and_uninstall() {
    let mut manager = new_plugin_package_manager_for_test();
    manager.set_suppress_probation(true);
    let server = PluginRepositoryTestServer::new();
    server.publish(
        1,
        &[
            PluginRepositoryTestTarget::stable("provenance_plugin", "1.0.0", archive("provenance_plugin", "1.0.0", vec![])),
            PluginRepositoryTestTarget::stable("provenance_plugin", "2.0.0", archive("provenance_plugin", "2.0.0", vec![])),
        ],
    );
    let repository = manager.add_repository(&server.request("provenance_repo", "stable")).expect("add repository");
    manager.repository_http_client = Some(server.server.client());
    let stage_v1 = manager.stage_from_repository(&stage_request(&repository.id, "provenance_plugin", "1.0.0")).expect("stage v1");
    manager.apply_stage(&approve(&stage_v1)).expect("apply v1");
    assert_provenance_version(&manager, "provenance_plugin", "1.0.0");
    let stage_v2 = manager.stage_from_repository(&stage_request(&repository.id, "provenance_plugin", "2.0.0")).expect("stage v2");
    manager.apply_stage(&approve(&stage_v2)).expect("apply v2");
    assert_provenance_version(&manager, "provenance_plugin", "2.0.0");
    let history = manager.list_history("provenance_plugin").expect("history");
    assert!(history.len() == 1 && history[0].provenance.as_ref().is_some_and(|p| p.version == "1.0.0"), "history after repository update = {history:?}");
    let rollback = manager
        .prepare_rollback(&PluginPackageRollbackRequest { plugin_id: "provenance_plugin".to_string(), history_id: history[0].id.clone() })
        .expect("prepare rollback");
    assert!(rollback.provenance.as_ref().is_some_and(|p| p.version == "1.0.0"), "rollback provenance = {:?}", rollback.provenance);
    manager.apply_stage(&approve(&rollback)).expect("apply rollback");
    assert_provenance_version(&manager, "provenance_plugin", "1.0.0");
    let statuses = manager.list_plugin_package_provenance().expect("provenance");
    assert!(statuses.len() == 1 && statuses[0].status == "trusted", "installed provenance statuses = {statuses:?}");
    manager.uninstall(&PluginPackageUninstallRequest { plugin_id: "provenance_plugin".to_string(), ..Default::default() }).expect("uninstall");
    assert!(manager.load_plugin_package_provenance("provenance_plugin").expect("load").is_none(), "provenance after uninstall");
    let history = manager.list_history("provenance_plugin").expect("history");
    assert!(
        !history.is_empty() && history[0].reason == "uninstalled" && history[0].provenance.as_ref().is_some_and(|p| p.version == "1.0.0"),
        "history after uninstall = {history:?}"
    );
}

/// Go TestPluginRepositoryInstallPlanStagesDependencyClosureAtomically.
#[test]
fn install_plan_stages_dependency_closure_atomically() {
    let mut manager = new_plugin_package_manager_for_test();
    manager.set_suppress_probation(true);
    let server = PluginRepositoryTestServer::new();
    let dep = dependency("plan_dependency", ">=1.0.0 <2.0.0");
    let mut root_target = PluginRepositoryTestTarget::stable("plan_root", "2.0.0", archive("plan_root", "2.0.0", vec![dep.clone()]));
    root_target.dependencies = vec![dep];
    server.publish(1, &[PluginRepositoryTestTarget::stable("plan_dependency", "1.1.0", archive("plan_dependency", "1.1.0", vec![])), root_target]);
    let repository = manager.add_repository(&server.request("plan_repo", "stable")).expect("add repository");
    manager.repository_http_client = Some(server.server.client());
    let plan = manager
        .prepare_repository_install_plan(&PluginRepositoryInstallPlanRequest { repository_id: repository.id.clone(), plugin_id: "plan_root".to_string(), ..Default::default() })
        .unwrap_or_else(|err| panic!("PrepareRepositoryInstallPlan() error = {err:#}"));
    assert!(plan.repository_id == repository.id && plan.requested_plugin == "plan_root" && plan.stages.len() == 2 && plan.reused.is_empty(), "repository install plan = {plan:?}");
    let mut requests = Vec::new();
    for stage in plan.stages.iter() {
        assert!(stage.deferred_relationships && stage.trusted && stage.trust_source == "tuf", "planned stage = {stage:?}");
        requests.push(approve(stage));
    }
    let result = manager.apply_batch(&PluginPackageBatchApplyRequest { stages: GoSlice::from(requests) }).unwrap_or_else(|err| panic!("ApplyBatch(repository plan) error = {err:#}"));
    assert_eq!(result.plugins.len(), 2, "repository plan apply result = {result:?}");
    for (plugin_id, version) in [("plan_dependency", "1.1.0"), ("plan_root", "2.0.0")] {
        let plugin = manager.load_current_plugin(plugin_id).expect("load").unwrap_or_else(|| panic!("plugin {plugin_id} is not installed"));
        assert_eq!(plugin.version(), version);
        assert_provenance_version(&manager, plugin_id, version);
    }
}

/// Go TestPluginRepositoryInstallPlanReusesSatisfiedInstalledDependency.
#[test]
fn install_plan_reuses_satisfied_installed_dependency() {
    let mut manager = new_plugin_package_manager_for_test();
    manager.set_suppress_probation(true);
    install_plugin_package_for_test(&manager, &archive("plan_reused", "1.5.0", vec![]));
    let server = PluginRepositoryTestServer::new();
    let dep = dependency("plan_reused", ">=1.0.0 <2.0.0");
    let mut target = PluginRepositoryTestTarget::stable("plan_reuse_root", "1.0.0", archive("plan_reuse_root", "1.0.0", vec![dep.clone()]));
    target.dependencies = vec![dep];
    server.publish(1, &[target]);
    let repository = manager.add_repository(&server.request("plan_reuse_repo", "stable")).expect("add repository");
    manager.repository_http_client = Some(server.server.client());
    let plan = manager
        .prepare_repository_install_plan(&PluginRepositoryInstallPlanRequest { repository_id: repository.id.clone(), plugin_id: "plan_reuse_root".to_string(), ..Default::default() })
        .unwrap_or_else(|err| panic!("PrepareRepositoryInstallPlan() error = {err:#}"));
    assert!(
        plan.stages.len() == 1 && plan.stages[0].plugin_id == "plan_reuse_root" && plan.reused.len() == 1 && plan.reused[0].plugin_id == "plan_reused" && plan.reused[0].version == "1.5.0",
        "repository reuse plan = {plan:?}"
    );
}

/// Go TestPluginRepositoryInstallPlanBacktracksAcrossSharedDependencyConstraints.
#[test]
fn install_plan_backtracks_across_shared_dependency_constraints() {
    let mut manager = new_plugin_package_manager_for_test();
    let server = PluginRepositoryTestServer::new();
    let left_v2 = dependency("plan_shared", "<2.0.0");
    let left_v1 = dependency("plan_shared", ">=2.0.0 <3.0.0");
    let right = dependency("plan_shared", ">=2.0.0 <3.0.0");
    let root_deps = vec![dependency("plan_left", "*"), dependency("plan_right", "*")];
    let target = |id: &'static str, version: &'static str, deps: Vec<crate::model::PluginDependency>| {
        let mut target = PluginRepositoryTestTarget::stable(id, version, archive(id, version, deps.clone()));
        target.dependencies = deps;
        target
    };
    server.publish(
        1,
        &[
            target("plan_solver_root", "1.0.0", root_deps.clone()),
            target("plan_left", "1.0.0", vec![left_v1]),
            target("plan_left", "2.0.0", vec![left_v2]),
            target("plan_right", "1.0.0", vec![right]),
            target("plan_shared", "2.1.0", vec![]),
        ],
    );
    let repository = manager.add_repository(&server.request("plan_solver_repo", "stable")).expect("add repository");
    manager.repository_http_client = Some(server.server.client());
    let plan = manager
        .prepare_repository_install_plan(&PluginRepositoryInstallPlanRequest { repository_id: repository.id.clone(), plugin_id: "plan_solver_root".to_string(), ..Default::default() })
        .unwrap_or_else(|err| panic!("PrepareRepositoryInstallPlan(backtracking) error = {err:#}"));
    let versions: std::collections::BTreeMap<String, String> = plan.stages.iter().map(|stage| (stage.plugin_id.clone(), stage.version.clone())).collect();
    let want: std::collections::BTreeMap<String, String> = [("plan_solver_root", "1.0.0"), ("plan_left", "1.0.0"), ("plan_right", "1.0.0"), ("plan_shared", "2.1.0")]
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    assert_eq!(versions, want, "backtracked repository plan versions");
}

/// Go TestPluginRepositoryRevocationInvalidatesPendingStage.
#[test]
fn revocation_invalidates_pending_stage() {
    let mut manager = new_plugin_package_manager_for_test();
    let server = PluginRepositoryTestServer::new();
    let mut target = PluginRepositoryTestTarget::stable("revoked_plugin", "1.0.0", archive("revoked_plugin", "1.0.0", vec![]));
    server.publish(1, std::slice::from_ref(&target));
    let repository = manager.add_repository(&server.request("revocations", "stable")).expect("add repository");
    manager.repository_http_client = Some(server.server.client());
    let stage = manager.stage_from_repository(&stage_request(&repository.id, "revoked_plugin", "")).unwrap_or_else(|err| panic!("StageFromRepository() error = {err:#}"));
    target.revoked = true;
    target.reason = "publisher security advisory".to_string();
    server.publish(2, &[target]);
    assert_err_contains(manager.load_stage(&stage.id), &["revoked"], "LoadStage(revoked)");
}

/// Go TestPluginRepositoryTargetDigestCannotChangeAtSameVersion.
#[test]
fn target_digest_cannot_change_at_same_version() {
    let manager = new_plugin_package_manager_for_test();
    let repository = PluginRepository { id: "ledger".to_string(), ..Default::default() };
    let first = PluginRepositoryTarget {
        plugin_id: "same_version".to_string(),
        version: "1.0.0".to_string(),
        sha256: "a".repeat(64),
        target: "plugins/a.tar.gz".to_string(),
        ..Default::default()
    };
    manager.record_plugin_repository_version(&repository, &first).expect("record");
    let changed = PluginRepositoryTarget { sha256: "b".repeat(64), ..first.clone() };
    assert_err_contains(manager.check_plugin_repository_ledger(&repository, &changed), &["changed digest"], "same-version digest change");
}

/// Go TestPluginRepositoryPolicyPinsAndHoldsInstalledVersion.
#[test]
fn policy_pins_and_holds_installed_version() {
    let mut manager = new_plugin_package_manager_for_test();
    manager.set_suppress_probation(true);
    let server = PluginRepositoryTestServer::new();
    server.publish(
        1,
        &[
            PluginRepositoryTestTarget::stable("policy_plugin", "1.0.0", archive("policy_plugin", "1.0.0", vec![])),
            PluginRepositoryTestTarget::stable("policy_plugin", "2.0.0", archive("policy_plugin", "2.0.0", vec![])),
        ],
    );
    let repository = manager.add_repository(&server.request("policy_repo", "stable")).expect("add repository");
    manager.repository_http_client = Some(server.server.client());
    manager.refresh_repository(&repository.id).expect("refresh");
    let policy_request = |pinned: &str, hold: bool| PluginRepositoryPolicyRequest {
        plugin_id: "policy_plugin".to_string(),
        repository_id: repository.id.clone(),
        channel: "stable".to_string(),
        pinned_version: pinned.to_string(),
        hold,
    };
    let policy = manager.set_repository_policy(&policy_request("1.0.0", false)).unwrap_or_else(|err| panic!("SetRepositoryPolicy(pin) error = {err:#}"));
    assert_eq!(policy.pinned_version, "1.0.0");
    let stage = manager.stage_from_repository(&stage_request(&repository.id, "policy_plugin", "")).unwrap_or_else(|err| panic!("StageFromRepository(pinned) error = {err:#}"));
    assert_eq!(stage.version, "1.0.0");
    manager.apply_stage(&approve(&stage)).expect("apply");
    assert_err_contains(manager.set_repository_policy(&policy_request("2.0.0", true)), &["hold requires"], "contradictory hold/pin");
    std::thread::sleep(std::time::Duration::from_millis(2));
    let policy = manager.set_repository_policy(&policy_request("", true)).unwrap_or_else(|err| panic!("SetRepositoryPolicy(hold) error = {err:#}"));
    assert!(policy.hold && policy.created_at != policy.updated_at, "SetRepositoryPolicy(hold) = {policy:?}");
    assert_err_contains(manager.stage_from_repository(&stage_request(&repository.id, "policy_plugin", "2.0.0")), &["on hold"], "held update");
    let updates = manager.list_repository_updates().expect("updates");
    assert!(updates.len() == 1 && updates[0].status == PLUGIN_REPOSITORY_UPDATE_HELD && updates[0].available_version == "2.0.0", "ListRepositoryUpdates(held) = {updates:?}");
    assert_err_contains(manager.delete_repository(&repository.id), &["referenced by policy"], "DeleteRepository(with policy)");
    manager.delete_repository_policy("policy_plugin").expect("delete policy");
}

/// Go TestPluginRepositoryPolicyConstrainsDependencySolver.
#[test]
fn policy_constrains_dependency_solver() {
    let mut manager = new_plugin_package_manager_for_test();
    manager.set_suppress_probation(true);
    let server = PluginRepositoryTestServer::new();
    let dep = dependency("policy_dependency", ">=1.0.0 <3.0.0");
    let mut root = PluginRepositoryTestTarget::stable("policy_root", "1.0.0", archive("policy_root", "1.0.0", vec![dep.clone()]));
    root.dependencies = vec![dep];
    server.publish(
        1,
        &[
            PluginRepositoryTestTarget::stable("policy_dependency", "1.0.0", archive("policy_dependency", "1.0.0", vec![])),
            PluginRepositoryTestTarget::stable("policy_dependency", "2.0.0", archive("policy_dependency", "2.0.0", vec![])),
            root,
        ],
    );
    let repository = manager.add_repository(&server.request("policy_solver", "stable")).expect("add repository");
    manager.repository_http_client = Some(server.server.client());
    let stage = manager.stage_from_repository(&stage_request(&repository.id, "policy_dependency", "1.0.0")).expect("stage");
    manager.apply_stage(&approve(&stage)).expect("apply");
    manager
        .set_repository_policy(&PluginRepositoryPolicyRequest {
            plugin_id: "policy_dependency".to_string(),
            repository_id: repository.id.clone(),
            channel: "stable".to_string(),
            hold: true,
            ..Default::default()
        })
        .expect("hold");
    let plan = manager
        .prepare_repository_install_plan(&PluginRepositoryInstallPlanRequest { repository_id: repository.id.clone(), plugin_id: "policy_root".to_string(), ..Default::default() })
        .expect("plan");
    assert!(
        plan.stages.len() == 1 && plan.stages[0].plugin_id == "policy_root" && plan.reused.len() == 1 && plan.reused[0].plugin_id == "policy_dependency" && plan.reused[0].version == "1.0.0",
        "dependency plan ignored hold policy: {plan:?}"
    );
}
