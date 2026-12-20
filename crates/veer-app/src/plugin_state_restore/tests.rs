//! Restore cases (journal validation); the end-to-end restore tests are in
//! plugin_state_backup/tests.rs with Go's plugin_state_backup_test.go.

use super::*;

#[test]
fn journal_validation_rejects_foreign_targets() {
    let journal = new_plugin_state_restore_journal(&"a".repeat(32), &"b".repeat(64), "/srv/veer/forward.db", "/srv/veer/plugins", "/srv/veer/.veer-restore-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "/srv/veer/.veer-restore-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/payload");
    assert_eq!(journal.items.len(), 4);
    assert_eq!(journal.items[0].candidate, "/srv/veer/.veer-restore-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-plugins-candidate");
    assert_eq!(journal.items[3].target, "/srv/veer/forward.db");
    validate_plugin_state_restore_journal(&journal, "/srv/veer/forward.db", "/srv/veer/plugins").unwrap();
    let err = validate_plugin_state_restore_journal(&journal, "/srv/other/forward.db", "/srv/veer/plugins").unwrap_err();
    assert_eq!(format!("{err:#}"), "restore journal does not match the requested targets");
    let mut bad = journal.clone();
    bad.items.as_vec_mut()[1].phase = "unknown".into();
    let err = validate_plugin_state_restore_journal(&bad, "/srv/veer/forward.db", "/srv/veer/plugins").unwrap_err();
    assert_eq!(format!("{err:#}"), "restore journal item state has invalid phase");
    let mut bad = journal;
    bad.created_at = "yesterday".into();
    let err = validate_plugin_state_restore_journal(&bad, "/srv/veer/forward.db", "/srv/veer/plugins").unwrap_err();
    assert_eq!(format!("{err:#}"), "invalid restore creation time");
}

#[test]
fn manifest_validation_follows_go() {
    let file = |path: &str| crate::model::PluginStateBackupFile { path: path.into(), sha256: "0".repeat(64), bytes: 1 };
    let manifest = |files: Vec<crate::model::PluginStateBackupFile>| PluginStateBackupManifest { format_version: 1, created_at: "2026-01-01T00:00:00Z".into(), runtime_version: "1.0.0".into(), files: files.into(), host: None };
    assert_eq!(validate_plugin_state_backup_manifest(&manifest(vec![file("database/forward.db"), file("plugins/a/b")])).unwrap().len(), 2);
    let cases = [
        (vec![file("plugins/a")], "backup manifest does not contain database/forward.db"),
        (vec![file("database/forward.db"), file("other/x")], "backup manifest path \"other/x\" is invalid"),
        (vec![file("database/forward.db"), file("plugins/../x")], "backup manifest path \"plugins/../x\" is invalid"),
        (vec![file("database/forward.db"), file("database/forward.db")], "backup manifest path \"database/forward.db\" is duplicated"),
        (vec![], "backup manifest file count is invalid"),
    ];
    for (files, want) in cases {
        let err = validate_plugin_state_backup_manifest(&manifest(files)).unwrap_err();
        assert_eq!(format!("{err:#}"), want);
    }
}
