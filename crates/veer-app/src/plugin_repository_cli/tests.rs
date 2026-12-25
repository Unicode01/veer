//! Port of plugin_repository_cli_test.go.

use std::path::Path;

use veer_gocompat::json::GoValue;

use super::*;
use crate::db::test_support::TempDir as TestDir;
use crate::model::{PluginPackageApplyRequest, PluginRepositoryRequest, PluginRepositoryStageRequest};
use crate::plugin_control_runtime::test_support::write_test_plugin;
use crate::plugin_package_cli::tests::{run_cli_err, run_cli_ok};
use crate::plugin_package_trust::test_support::new_plugin_package_manager_for_test;
use crate::plugin_repository::test_support::TestHttpsServer;
use crate::plugin_repository_lock::is_plugin_repository_publisher_locked;

fn path(dir: &Path, name: &str) -> String {
    dir.join(name).to_string_lossy().into_owned()
}

fn decode(data: &[u8]) -> std::collections::BTreeMap<String, GoValue> {
    veer_gocompat::json::from_slice(data).unwrap_or_else(|err| panic!("decode {}: {err}", String::from_utf8_lossy(data)))
}

fn number(map: &std::collections::BTreeMap<String, GoValue>, key: &str) -> f64 {
    map.get(key).and_then(GoValue::as_f64).unwrap_or(-1.0)
}

/// Go TestPluginRepositoryCLIWorkspaceLockIsExclusive.
#[test]
fn workspace_lock_is_exclusive() {
    let dir = TestDir::new();
    let workspace = path(&dir.0, "repository-workspace");
    run_cli_ok(&["repository", "init", "--directory", &workspace]);
    let (_, mut lock) = acquire_plugin_repository_publisher_lock(&workspace).expect("lock");
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let err = run_plugin_repository_cli(&["status".to_string(), "--directory".to_string(), workspace.clone()], &mut stdout, &mut stderr).unwrap_err();
    assert!(is_plugin_repository_publisher_locked(&err), "status while publisher lock is held: err={err:#}");
    lock.close().expect("unlock");
    run_plugin_repository_cli(&["status".to_string(), "--directory".to_string(), workspace], &mut stdout, &mut stderr).expect("status after publisher lock release");
}

/// Go `preparePluginRepositoryPublishRecoveryTest`.
fn prepare_publish_recovery(dir: &TestDir) -> (String, PluginRepositoryPublisherState, PluginRepositoryPublisherState, PluginRepositoryPublisherJournal) {
    let workspace = path(&dir.0, "repository-workspace");
    run_cli_ok(&["repository", "init", "--directory", &workspace]);
    let (workspace, current) = load_plugin_repository_publisher_workspace(&workspace).expect("load workspace");
    let id = new_plugin_package_id().expect("id");
    let next_name = format!(".public-next-{id}");
    let backup_name = format!(".public-backup-{id}");
    std::fs::create_dir(filepath_join(&workspace, &next_name)).expect("mkdir next");
    let mut candidate = current.clone();
    candidate.metadata_version += 1;
    candidate.updated_at = tuf::now_utc().add(GoDuration::from_secs(1)).format(RFC3339_NANO);
    build_plugin_repository_public_tree(&workspace, &filepath_join(&workspace, &next_name), &current, candidate.metadata_version).expect("build tree");
    let journal = PluginRepositoryPublisherJournal {
        format_version: PLUGIN_REPOSITORY_PUBLISHER_FORMAT_VERSION,
        id,
        phase: "prepared".to_string(),
        next_dir: next_name,
        backup_dir: backup_name,
        state: candidate.clone(),
    };
    (workspace, current, candidate, journal)
}

fn read_state(workspace: &str) -> PluginRepositoryPublisherState {
    let mut state = PluginRepositoryPublisherState::default();
    read_plugin_repository_json(&filepath_join(workspace, PLUGIN_REPOSITORY_PUBLISHER_STATE_FILE), PLUGIN_REPOSITORY_PUBLISHER_MAX_STATE_BYTES, &mut state).expect("read state");
    state
}

/// Go TestPluginRepositoryPublisherRecoversEveryPublishPhase.
#[test]
fn publisher_recovers_every_publish_phase() {
    struct Case {
        name: &'static str,
        phase: &'static str,
        move_old: bool,
        activate_next: bool,
        commit_state: bool,
        remove_backup: bool,
    }
    let case = |name, phase, move_old, activate_next, commit_state, remove_backup| Case { name, phase, move_old, activate_next, commit_state, remove_backup };
    for case in [
        case("prepared", "prepared", false, false, false, false),
        case("old renamed before phase write", "prepared", true, false, false, false),
        case("old moved", "old_moved", true, false, false, false),
        case("candidate activated before phase write", "old_moved", true, true, false, false),
        case("new moved", "new_moved", true, true, false, false),
        case("state committed", "new_moved", true, true, true, false),
        case("backup cleaned", "new_moved", true, true, true, true),
    ] {
        let dir = TestDir::new();
        let (workspace, current, candidate, mut journal) = prepare_publish_recovery(&dir);
        let public_dir = filepath_join(&workspace, "public");
        let next_dir = filepath_join(&workspace, &journal.next_dir);
        let backup_dir = filepath_join(&workspace, &journal.backup_dir);
        journal.phase = case.phase.to_string();
        if case.move_old {
            std::fs::rename(&public_dir, &backup_dir).expect("move old");
        }
        if case.activate_next {
            std::fs::rename(&next_dir, &public_dir).expect("activate next");
        }
        if case.commit_state {
            write_plugin_package_json_atomic(&filepath_join(&workspace, PLUGIN_REPOSITORY_PUBLISHER_STATE_FILE), &candidate, true).expect("commit");
        }
        if case.remove_backup {
            remove_plugin_package_managed_path(&workspace, &backup_dir).expect("remove backup");
        }
        write_plugin_package_json_atomic(&filepath_join(&workspace, PLUGIN_REPOSITORY_PUBLISHER_JOURNAL_FILE), &journal, false).expect("journal");
        recover_plugin_repository_publisher_publish(&workspace).unwrap_or_else(|err| panic!("recover publish from {}: {err:#}", case.name));
        let recovered = read_state(&workspace);
        assert!(deep_equal_publisher_state(&recovered, &candidate), "{}: recovered state = {recovered:?}, want {candidate:?} (previous {current:?})", case.name);
        validate_plugin_repository_publisher_public_tree(&public_dir, &candidate).unwrap_or_else(|err| panic!("{}: recovered public tree: {err:#}", case.name));
        for artifact in [&next_dir, &backup_dir, &filepath_join(&workspace, PLUGIN_REPOSITORY_PUBLISHER_JOURNAL_FILE)] {
            assert!(std::fs::symlink_metadata(artifact).is_err(), "{}: recovery artifact still exists at {artifact}", case.name);
        }
    }
}

/// Go TestPluginRepositoryPublisherRejectsMissingPublishCandidate.
#[test]
fn publisher_rejects_missing_publish_candidate() {
    let dir = TestDir::new();
    let (workspace, current, _, journal) = prepare_publish_recovery(&dir);
    remove_plugin_package_managed_path(&workspace, &filepath_join(&workspace, &journal.next_dir)).expect("remove next");
    write_plugin_package_json_atomic(&filepath_join(&workspace, PLUGIN_REPOSITORY_PUBLISHER_JOURNAL_FILE), &journal, false).expect("journal");
    let err = recover_plugin_repository_publisher_publish(&workspace).unwrap_err();
    assert!(format!("{err:#}").contains("candidate and backup disappeared"), "recover missing candidate error = {err:#}");
    assert!(deep_equal_publisher_state(&read_state(&workspace), &current), "missing candidate changed state");
}

/// Go TestPluginRepositoryPublisherRecoversEveryRotationPhase.
#[test]
fn publisher_recovers_every_rotation_phase() {
    for (name, write_key, write_root, commit_state) in
        [("journal prepared", false, false, false), ("key written", true, false, false), ("root written", true, true, false), ("state committed", true, true, true)]
    {
        let dir = TestDir::new();
        let workspace = path(&dir.0, "repository-workspace");
        run_cli_ok(&["repository", "init", "--directory", &workspace]);
        let (workspace, previous) = load_plugin_repository_publisher_workspace(&workspace).expect("load");
        run_cli_ok(&["repository", "rotate-key", "--directory", &workspace, "--role", "root"]);
        let (_, candidate) = load_plugin_repository_publisher_workspace(&workspace).expect("load");
        let key_path = plugin_repository_publisher_key_path(&workspace, "root", candidate.key_versions["root"]);
        let root_path = plugin_repository_publisher_root_path(&workspace, candidate.root_version);
        let key_pem = std::fs::read(&key_path).expect("key");
        let root_bytes = std::fs::read(&root_path).expect("root");
        let journal = PluginRepositoryPublisherRotationJournal {
            format_version: PLUGIN_REPOSITORY_PUBLISHER_FORMAT_VERSION,
            role: "root".to_string(),
            new_key_version: candidate.key_versions["root"],
            new_root_version: candidate.root_version,
            private_key_pem: GoSlice::from(key_pem.clone()),
            root: RawJson::new(root_bytes.clone()),
            state: candidate.clone(),
        };
        write_plugin_package_json_atomic(&filepath_join(&workspace, PLUGIN_REPOSITORY_PUBLISHER_STATE_FILE), &previous, true).expect("previous");
        std::fs::remove_file(&key_path).expect("remove key");
        std::fs::remove_file(&root_path).expect("remove root");
        if write_key {
            write_plugin_repository_publisher_file_idempotent(&key_path, &key_pem, 0o600).expect("key");
        }
        if write_root {
            write_plugin_repository_publisher_file_idempotent(&root_path, &root_bytes, 0o600).expect("root");
        }
        if commit_state {
            write_plugin_package_json_atomic(&filepath_join(&workspace, PLUGIN_REPOSITORY_PUBLISHER_STATE_FILE), &candidate, true).expect("commit");
        }
        let rotation_path = filepath_join(&workspace, "rotation.json");
        write_plugin_package_json_atomic(&rotation_path, &journal, false).expect("journal");
        recover_plugin_repository_publisher_rotation(&workspace).unwrap_or_else(|err| panic!("recover rotation from {name}: {err:#}"));
        assert!(deep_equal_publisher_state(&read_state(&workspace), &candidate), "{name}: recovered rotation state");
        for (artifact, expected) in [(&key_path, &key_pem), (&root_path, &root_bytes)] {
            assert_eq!(&std::fs::read(artifact).expect("artifact"), expected, "{name}: recovered rotation artifact {artifact} does not match");
        }
        assert!(std::fs::symlink_metadata(&rotation_path).is_err(), "{name}: rotation journal still exists");
    }
}

/// Go `assertPluginRepositoryPublicTreeContainsNoPrivateState`.
fn assert_public_tree_has_no_private_state(dir: &Path) {
    for entry in std::fs::read_dir(dir).expect("read dir") {
        let entry = entry.expect("entry");
        let name = entry.file_name().to_string_lossy().to_lowercase();
        assert!(
            !(name.ends_with(".pem") || name == PLUGIN_REPOSITORY_PUBLISHER_STATE_FILE || name == PLUGIN_REPOSITORY_PUBLISHER_JOURNAL_FILE || name == "rotation.json"),
            "private publisher state leaked into public tree: {}",
            entry.path().display()
        );
        if entry.file_type().expect("type").is_dir() {
            assert_public_tree_has_no_private_state(&entry.path());
        }
    }
}

/// Go TestPluginRepositoryCLIEndToEndWithClientAndKeyRotation.
#[test]
fn end_to_end_with_client_and_key_rotation() {
    let root = TestDir::new();
    write_test_plugin(&root.0, "repository_cli_plugin", r#"{
  "api_version": "v1",
  "id": "repository_cli_plugin",
  "name": "Repository CLI Plugin",
  "description": "Published through the Veer TUF CLI.",
  "version": "1.2.3",
  "kind": "ui",
  "stability": "stable"
}"#);
    let archive = path(&root.0, "repository-cli-plugin.tar.gz");
    run_cli_ok(&["pack", "--source", &path(&root.0, "repository_cli_plugin"), "--output", &archive]);
    let workspace = path(&root.0, "repository-workspace");
    let init = decode(&run_cli_ok(&["repository", "init", "--directory", &workspace]));
    assert!(number(&init, "metadata_version") == 1.0 && number(&init, "target_count") == 0.0, "repository init result = {init:?}");
    let public = Path::new(&workspace).join("public");
    let root_v1 = std::fs::read(public.join("metadata").join("1.root.json")).expect("1.root.json");
    let add = String::from_utf8(run_cli_ok(&["repository", "add", "--directory", &workspace, "--archive", &archive, "--channel", "stable"])).expect("utf8");
    assert!(add.contains("\"status\": \"added\""), "repository add result = {add}");
    let publish = decode(&run_cli_ok(&["repository", "publish", "--directory", &workspace]));
    assert!(number(&publish, "metadata_version") == 2.0 && number(&publish, "target_count") == 1.0, "repository publish result = {publish:?}");
    assert_public_tree_has_no_private_state(&public);

    let server = TestHttpsServer::dir(&public.to_string_lossy(), 0);
    let mut manager = new_plugin_package_manager_for_test();
    manager.set_suppress_probation(true);
    let repository = manager
        .add_repository(&PluginRepositoryRequest {
            id: "cli_repository".to_string(),
            name: "CLI Repository".to_string(),
            metadata_url: format!("{}/metadata/", server.url()),
            targets_url: format!("{}/targets/", server.url()),
            channel: "stable".to_string(),
            root: RawJson::new(root_v1),
        })
        .expect("add repository");
    manager.repository_http_client = Some(server.client());
    let catalog = manager.refresh_repository(&repository.id).unwrap_or_else(|err| panic!("refresh CLI-published catalog: {err:#}"));
    assert_eq!(catalog.targets.len(), 1, "refresh CLI-published catalog = {catalog:?}");
    let stage = manager
        .stage_from_repository(&PluginRepositoryStageRequest { repository_id: repository.id.clone(), plugin_id: "repository_cli_plugin".to_string(), ..Default::default() })
        .unwrap_or_else(|err| panic!("stage CLI-published plugin: {err:#}"));
    assert!(stage.name == "Repository CLI Plugin" && stage.version == "1.2.3" && stage.repository_version == 2, "CLI-published stage = {stage:?}");
    manager
        .apply_stage(&PluginPackageApplyRequest { stage_id: stage.id.clone(), approved_privilege_digest: stage.privilege_digest.clone(), ..Default::default() })
        .unwrap_or_else(|err| panic!("apply CLI-published plugin: {err:#}"));

    run_cli_ok(&["repository", "revoke", "--directory", &workspace, "--plugin", "repository_cli_plugin", "--version", "1.2.3", "--channel", "stable", "--reason", "security advisory"]);
    run_cli_ok(&["repository", "publish", "--directory", &workspace]);
    manager.refresh_repository(&repository.id).unwrap_or_else(|err| panic!("refresh revoked CLI repository: {err:#}"));
    let statuses = manager.list_plugin_package_provenance().expect("provenance");
    assert!(statuses.len() == 1 && statuses[0].status == "revoked" && statuses[0].revocation_reason == "security advisory", "revoked CLI provenance = {statuses:?}");

    run_cli_ok(&["repository", "rotate-key", "--directory", &workspace, "--role", "root"]);
    manager.refresh_repository(&repository.id).unwrap_or_else(|err| panic!("refresh after root rotation: {err:#}"));
    run_cli_ok(&["repository", "rotate-key", "--directory", &workspace, "--role", "targets"]);
    let catalog = manager.refresh_repository(&repository.id).unwrap_or_else(|err| panic!("refresh after targets rotation: {err:#}"));
    assert_eq!(catalog.root_version, 3, "refresh after targets rotation = {catalog:?}");
    let status = decode(&run_cli_ok(&["repository", "status", "--directory", &workspace]));
    assert!(number(&status, "root_version") == 3.0 && number(&status, "metadata_version") == 5.0, "repository status = {status:?}");
    let err = run_cli_err(&["repository", "rotate-key", "--directory", &workspace, "--role", "mirror"]);
    assert!(err.contains("root, targets, snapshot, or timestamp"), "bad role error = {err}");
}

fn copy_tree(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).expect("mkdir");
    for entry in std::fs::read_dir(from).expect("read dir") {
        let entry = entry.expect("entry");
        let to = to.join(entry.file_name());
        if entry.file_type().expect("type").is_dir() {
            copy_tree(&entry.path(), &to);
        } else {
            std::fs::copy(entry.path(), to).expect("copy");
        }
    }
}

/// Whoever has a key that was replaced can still sign what the first root
/// allows. A client that has seen the later root does not go back to it.
#[test]
fn a_key_that_was_replaced_is_not_believed_again() {
    let root = TestDir::new();
    let workspace = path(&root.0, "workspace");
    run_cli_ok(&["repository", "init", "--directory", &workspace]);
    let public = Path::new(&workspace).join("public");
    let first_root = std::fs::read(public.join("metadata").join("1.root.json")).expect("1.root.json");
    let server = TestHttpsServer::dir(&public.to_string_lossy(), 0);
    let mut manager = new_plugin_package_manager_for_test();
    manager.repository_http_client = Some(server.client());
    let request = PluginRepositoryRequest {
        id: "rotated".to_string(),
        name: "Rotated".to_string(),
        metadata_url: format!("{}/metadata/", server.url()),
        targets_url: format!("{}/targets/", server.url()),
        channel: "stable".to_string(),
        root: RawJson::new(first_root.clone()),
    };
    manager.add_repository(&request).expect("add repository");
    let refresh = || manager.refresh_repository("rotated").map(|catalog| catalog.root_version);
    assert_eq!(refresh().unwrap(), 1);

    let old = root.0.join("old");
    copy_tree(&public, &old);
    for role in ["timestamp", "snapshot"] {
        run_cli_ok(&["repository", "rotate-key", "--directory", &workspace, "--role", role]);
    }
    assert_eq!(refresh().unwrap(), 3);
    let cached = Path::new(&manager.state_root).join("repositories").join("rotated").join("metadata").join("root.json");
    let newest_root = std::fs::read(&cached).unwrap();
    assert_eq!(newest_root, std::fs::read(public.join("metadata").join("3.root.json")).unwrap());

    server.set_dir(&old.to_string_lossy());
    let err = format!("{:#}", refresh().unwrap_err());
    assert!(err.contains("Verifying timestamp failed"), "{err}");
    assert_eq!(std::fs::read(&cached).unwrap(), newest_root);
    // Veer v0.7.0 put the first root back before each refresh; a cache can
    // also be lost.
    for lost in [&first_root[..], b"{", b""] {
        std::fs::write(&cached, lost).unwrap();
        let err = format!("{:#}", refresh().unwrap_err());
        assert!(err.contains("root version 1 is older than version 3 of an earlier refresh"), "{err}");
    }
    assert_eq!(manager.list_repositories().unwrap()[0].root_version, 3);

    // The repository itself goes on from each of them.
    run_cli_ok(&["repository", "rotate-key", "--directory", &workspace, "--role", "root"]);
    server.set_dir(&public.to_string_lossy());
    for cache in [&first_root[..], b"{", &newest_root] {
        std::fs::write(&cached, cache).unwrap();
        assert_eq!(refresh().unwrap(), 4);
        assert_eq!(std::fs::read(&cached).unwrap(), std::fs::read(public.join("metadata").join("4.root.json")).unwrap());
    }
}
