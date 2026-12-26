use veer_store::query_row;

use super::*;
use crate::host_backup::open_host_backup;
use crate::host_backup::test_support::{Install, WEB_TOKEN};

fn four(marker: &str) -> (String, String, String, String) {
    (marker.into(), marker.into(), marker.into(), marker.into())
}

/// `from`'s backup staged on `to`, whose database is closed.
fn stage(from: &Install, to: &mut Install, include_secrets: bool, panel_access: bool) -> String {
    let id = stage_running(from, to, include_secrets, panel_access);
    to.close();
    id
}

fn stage_running(from: &Install, to: &Install, include_secrets: bool, panel_access: bool) -> String {
    let (archive, _) = from.backup(include_secrets);
    let opened = open_host_backup(&archive, &to.path("opened"), &to.host).unwrap();
    let config = restored_config(&opened, &to.host, panel_access).unwrap();
    let choice = HostRestoreChoice { config: config.data, panel_access, safety_backup: "veer-before-restore-x.tar.gz".into() };
    stage_host_restore(&opened, &to.host, &choice).unwrap()
}

/// The database as a killed daemon leaves it: the last changes are in the
/// log beside it.
fn kill(install: &mut Install) {
    let files = [install.host.database.clone(), format!("{}-wal", install.host.database)];
    let data = files.clone().map(|file| std::fs::read(file).unwrap());
    install.close();
    for (file, data) in files.iter().zip(data) {
        std::fs::write(file, data).unwrap();
    }
}

/// The start-up steps of run.rs that look at the restore journal, in its
/// order; the one for plugin state leaves a full restore alone.
fn start(install: &Install) -> Result<Option<HostRestoreSession>> {
    let session = recover_pending_host_restore(&install.host.database, &install.host.config_path)?;
    let plugin_state = crate::plugin_state_restore::recover_pending_plugin_state_restore(&install.host.database, &install.host.plugins_root)?;
    assert_eq!(plugin_state, Default::default());
    Ok(session)
}

fn change_config(install: &Install, changes: &[(&str, &str)]) {
    let path = &install.host.config_path;
    let config = changes.iter().fold(std::fs::read_to_string(path).unwrap(), |config, (old, new)| config.replace(old, new));
    std::fs::write(path, config).unwrap();
}

fn leftovers(install: &Install) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(&install.host.base_dir).unwrap().map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned()).collect();
    names.retain(|name| name.contains("restore") || name.contains("veer-backup"));
    names.sort();
    names
}

fn audit(db: &Db) -> Vec<String> {
    query_rows(db, "SELECT outcome FROM plugin_audit_logs ORDER BY id", &[], |row| row.string(0)).unwrap()
}

#[test]
fn a_restore_is_applied_at_the_next_start() {
    let source = Install::new("source-marker");
    let mut target = Install::new("target");
    veer_store::RuleStore::exec(target.db(), "INSERT INTO plugin_logs (plugin_id, level, message) VALUES ('demo', 'info', 'kept')", &[]).unwrap();
    let id = stage(&source, &mut target, true, false);
    assert_eq!(target.state(), four("target"), "staging changes nothing");

    let mut session = start(&target).unwrap().expect("applied");
    assert_eq!(session.id(), id);
    assert_eq!(target.state(), four("source-marker"));
    let config = std::fs::read_to_string(&target.host.config_path).unwrap();
    assert!(config.contains("\"max_workers\": 13") && config.contains(WEB_TOKEN), "{config}");
    // Without panel access the certificates stay.
    assert_eq!(std::fs::read_to_string(target.path("tls/panel.key")).unwrap(), "key target");

    let db = crate::db::init_db(&target.host.database).unwrap();
    session.carry_host_tables(&db).unwrap();
    assert_eq!(audit(&db), ["target"], "the host's own log, not the backup's");
    assert_eq!(query_row(&db, "SELECT message FROM plugin_logs", &[], |row| row.string(0)).unwrap(), "kept");
    session.confirm();
    db.close().unwrap();
    assert_eq!(leftovers(&target), Vec::<String>::new());
    let record = last_host_restore(&target.host).unwrap();
    assert_eq!((record.id, record.outcome.as_str()), (id, HOST_RESTORE_APPLIED));
    assert_eq!((record.backup_hostname.as_str(), record.safety_backup.as_str()), ("fixture", "veer-before-restore-x.tar.gz"));
    assert!(start(&target).unwrap().is_none());
    assert_eq!(target.state(), four("source-marker"));
}

#[test]
fn panel_access_comes_along_when_chosen() {
    let source = Install::new("source-marker");
    let other = source.path("config.json");
    std::fs::write(&other, std::fs::read_to_string(&other).unwrap().replace(WEB_TOKEN, "another-web-token-0000001")).unwrap();
    let mut target = Install::new("target");
    stage(&source, &mut target, true, true);
    start(&target).unwrap().expect("applied").confirm();
    assert!(std::fs::read_to_string(&target.host.config_path).unwrap().contains("another-web-token-0000001"));
    assert_eq!(std::fs::read_to_string(target.path("tls/panel.key")).unwrap(), "key source-marker");
    assert!(!std::path::Path::new(&target.path("tls/.panel.crt.tmp-1")).exists());
}

/// A key replaced because it leaked, a port: what was changed on this host
/// after the restore was asked for stays, but for what comes from the
/// backup.
#[test]
fn settings_changed_while_a_restore_waits_stay() {
    const NEW_KEY: &str = "changed-web-token-0000001";
    let source = Install::new("source-marker");
    let restored = |panel_access: bool, changes: &[(&str, &str)]| {
        let mut target = Install::new("target");
        stage(&source, &mut target, true, panel_access);
        std::fs::remove_file(source.path("backup-true.tar.gz")).unwrap();
        change_config(&target, changes);
        start(&target).unwrap().expect("applied").confirm();
        std::fs::read_to_string(&target.host.config_path).unwrap()
    };
    let changes = [(WEB_TOKEN, NEW_KEY), ("8443", "9443"), ("\"max_workers\": 6", "\"max_workers\": 5, \"plugins_require_signed_packages\": true")];
    let config = restored(false, &changes);
    for want in [NEW_KEY, "9443", "\"plugins_require_signed_packages\": true", "\"max_workers\": 13"] {
        assert!(config.contains(want), "{want}: {config}");
    }
    let config = restored(true, &changes);
    for want in [WEB_TOKEN, "8443", "\"plugins_require_signed_packages\": true", "\"max_workers\": 13"] {
        assert!(config.contains(want), "{want}: {config}");
    }
    // A config that does not load any more does not keep the restore, which
    // may be to mend it, from what it was given before.
    for changes in [[("8443", "\"no port\"")], [("{", "")]] {
        let config = restored(false, &changes);
        assert!(config.contains(WEB_TOKEN) && config.contains("8443") && config.contains("\"max_workers\": 13"), "{config}");
    }
}

#[test]
fn a_daemon_that_does_not_come_up_gets_its_state_back() {
    let source = Install::new("source-marker");
    let mut target = Install::new("target");
    stage(&source, &mut target, true, true);
    for _ in 0..HOST_RESTORE_MAX_ATTEMPTS {
        // Applied, then the daemon ends before it serves.
        assert!(start(&target).unwrap().is_some());
        assert_eq!(target.state(), four("source-marker"));
    }
    assert!(start(&target).unwrap().is_none());
    assert_eq!(target.state(), four("target"));
    assert_eq!(std::fs::read_to_string(target.path("tls/panel.key")).unwrap(), "key target");
    let record = last_host_restore(&target.host).unwrap();
    assert_eq!((record.outcome.as_str(), record.error.as_str()), (HOST_RESTORE_ROLLED_BACK, "Veer did not start with the restored state"));
    assert_eq!(leftovers(&target), Vec::<String>::new());

    // A start that knows why it ends leaves the reason, the last one counts.
    std::fs::remove_file(source.path("backup-true.tar.gz")).unwrap();
    std::fs::remove_dir_all(target.path("opened")).unwrap_or_default();
    stage(&source, &mut target, true, true);
    for step in ["load config", "start api"] {
        start(&target).unwrap().unwrap().note_failure(&format!("{step}: no"));
    }
    assert!(start(&target).unwrap().is_none());
    let record = last_host_restore(&target.host).unwrap();
    assert_eq!((record.outcome.as_str(), record.error.as_str()), (HOST_RESTORE_ROLLED_BACK, "Veer did not start with the restored state: start api: no"));
    assert_eq!(target.state(), four("target"));
}

#[test]
fn a_restore_goes_where_no_database_is() {
    let source = Install::new("source-marker");
    let mut target = Install::new("target");
    target.close();
    let before = std::fs::read(&target.host.config_path).unwrap();
    for suffix in ["", PLUGIN_SECRET_KEY_FILE_SUFFIX] {
        std::fs::remove_file(format!("{}{suffix}", target.host.database)).unwrap();
    }
    stage(&source, &mut target, true, false);
    let mut session = start(&target).unwrap().expect("applied");
    let db = crate::db::init_db(&target.host.database).unwrap();
    session.carry_host_tables(&db).unwrap();
    db.close().unwrap();
    assert_eq!(target.state(), four("source-marker"));
    drop(session);

    // Undone, there is none again.
    assert!(start(&target).unwrap().is_some());
    assert!(start(&target).unwrap().is_none());
    assert!(!std::path::Path::new(&target.host.database).exists());
    assert_eq!(std::fs::read(&target.host.config_path).unwrap(), before);
    assert_eq!(leftovers(&target), Vec::<String>::new());
}

#[cfg(unix)]
#[test]
fn stages_nothing_speaks_of_go_after_a_while() {
    let old = std::time::SystemTime::now() - ABANDONED_AFTER;
    let source = Install::new("source-marker");
    let mut target = Install::new("target");
    let work = |install: &Install, name: &str, old_one: bool| {
        std::fs::create_dir_all(install.path(name)).unwrap();
        std::fs::write(install.path(&format!("{name}/config.json")), "{}").unwrap();
        if old_one {
            std::fs::File::open(install.path(name)).unwrap().set_modified(old).unwrap();
        }
    };
    let (cut_off, under_way) = (format!("{PLUGIN_STATE_RESTORE_STAGE_PREFIX}{}", "a".repeat(32)), format!("{PLUGIN_STATE_RESTORE_STAGE_PREFIX}{}", "b".repeat(32)));
    work(&target, &cut_off, true);
    work(&target, &under_way, false);
    work(&target, &format!("{PLUGIN_STATE_RESTORE_STAGE_PREFIX}mine"), true);
    let id = stage(&source, &mut target, true, false);
    let staged = format!("{PLUGIN_STATE_RESTORE_STAGE_PREFIX}{id}");
    std::fs::File::open(target.path(&staged)).unwrap().set_modified(old).unwrap();
    remove_abandoned_stages(&target.host);
    assert!(std::path::Path::new(&target.path(&staged)).is_dir() && std::path::Path::new(&target.path(&cut_off)).is_dir(), "not beside a journal");
    assert!(cancel_host_restore(&target.host.database).unwrap());
    remove_abandoned_stages(&target.host);
    let left = |name: &str| std::path::Path::new(&target.path(name)).is_dir();
    assert!(!left(&cut_off) && left(&under_way) && left(&format!("{PLUGIN_STATE_RESTORE_STAGE_PREFIX}mine")));
}

#[test]
fn a_crash_at_any_rename_goes_on_or_back() {
    // The journal is written before and after each rename: stop the apply
    // after n of its items and start again.
    for installed in 0..6 {
        let source = Install::new("source-marker");
        let mut target = Install::new("target");
        stage(&source, &mut target, true, false);
        change_config(&target, &[("8443", "9443")]);
        let path = journal_path(&target.host.database);
        let journal = pending_host_restore(&target.host.database).unwrap().unwrap();
        let mut session = HostRestoreSession { journal_path: path.clone(), journal };
        session.unpack().unwrap();
        session.journal.phase = PLUGIN_STATE_RESTORE_PHASE_APPLYING.to_string();
        session.save().unwrap();
        for index in 0..session.journal.items.len() {
            prepare_plugin_state_restore_item(&mut session.journal.items.as_vec_mut()[index]).unwrap();
            session.save().unwrap();
        }
        for index in 0..session.journal.items.len().min(installed) {
            install_plugin_state_restore_item(&path, &mut session.journal, index).unwrap();
        }
        drop(session);
        start(&target).unwrap().expect("goes on").confirm();
        assert_eq!(target.state(), four("source-marker"), "after {installed} items");
        let config = std::fs::read_to_string(&target.host.config_path).unwrap();
        assert!(config.contains("9443") && config.contains("\"max_workers\": 13"), "after {installed} items: {config}");
        assert_eq!(leftovers(&target), Vec::<String>::new());
    }
}

#[test]
fn the_log_of_a_killed_daemon_stays_with_its_own_database() {
    if veer_store::ENGINE_NAME != "sqlite" {
        return; // the file store has no log beside it
    }
    let source = Install::new("source-marker");
    let mut target = Install::new("target");
    stage_running(&source, &target, true, false);
    target.db().exec("UPDATE rules SET remark = 'written last'", &[]).unwrap();
    kill(&mut target);
    drop(start(&target).unwrap().expect("applied"));
    assert_eq!(target.state(), four("source-marker"), "the old log was not replayed into the restored database");

    // Nothing confirms it: the state comes back with its last change.
    for _ in 0..2 {
        drop(start(&target));
    }
    assert_eq!(target.state().0, "written last");
    assert_eq!(leftovers(&target), Vec::<String>::new());
}

#[test]
fn a_damaged_stage_changes_nothing() {
    let source = Install::new("source-marker");
    let mut target = Install::new("target");
    let id = stage(&source, &mut target, false, false);
    let archive = target.path(&format!("{PLUGIN_STATE_RESTORE_STAGE_PREFIX}{id}/backup.tar.gz"));
    let mut data = std::fs::read(&archive).unwrap();
    let middle = data.len() / 2;
    data[middle] ^= 0x10;
    std::fs::write(&archive, data).unwrap();
    assert!(start(&target).unwrap().is_none());
    assert_eq!(target.state(), four("target"));
    let record = last_host_restore(&target.host).unwrap();
    assert!(record.outcome == HOST_RESTORE_FAILED && !record.error.is_empty());
    assert_eq!(leftovers(&target), Vec::<String>::new());
}

#[test]
fn a_staged_restore_can_be_cancelled() {
    let source = Install::new("source-marker");
    let mut target = Install::new("target");
    stage(&source, &mut target, true, false);
    assert!(cancel_host_restore(&target.host.database).unwrap());
    assert!(!cancel_host_restore(&target.host.database).unwrap());
    assert!(start(&target).unwrap().is_none());
    assert_eq!((target.state(), leftovers(&target)), (four("target"), Vec::new()));
}

#[test]
fn a_restore_for_another_config_stops_the_start() {
    let source = Install::new("source-marker");
    let mut target = Install::new("target");
    stage(&source, &mut target, true, false);
    let err = recover_pending_host_restore(&target.host.database, &target.path("other.json")).unwrap_err();
    assert!(format!("{err:#}").contains("this Veer runs with"), "{err:#}");
    assert_eq!(target.state(), four("target"));
}

/// The panel's certificate comes along from the backup if it loads: with one
/// that does not, no start would get as far as the panel.
#[test]
fn a_certificate_that_does_not_load_stays_out() {
    let source = Install::new("source-marker");
    let target = Install::new("target");
    std::fs::write(&source.host.config_path, "{\"api_key\": \"source-web-token-0000001\", \"web_tls\": true, \"web_tls_cert_file\": \"tls/panel.crt\", \"web_tls_key_file\": \"tls/panel.key\", \"plugins_dir\": \"plugins\"}").unwrap();
    let certificate = |name: &str| {
        let (archive, _) = source.backup(true);
        let opened = open_host_backup(&archive, &target.path(name), &target.host).unwrap();
        std::fs::remove_file(archive).unwrap();
        let config = restored_config(&opened, &target.host, true).unwrap();
        (config.certificate_missing, config.cfg.web_tls_cert_file)
    };
    // The fixture's files hold no certificate.
    assert_eq!(certificate("broken"), (true, String::new()));
    let (cert, key) = (source.path("tls/panel.crt"), source.path("tls/panel.key"));
    crate::api_tls::write_self_signed_panel_certificate(&cert, &key, &Default::default(), &GoTime::now()).unwrap();
    assert_eq!(certificate("whole"), (false, "tls/panel.crt".to_string()));
}

#[test]
fn the_config_keeps_what_belongs_to_the_host() {
    let source = Install::new("source-marker");
    let target = Install::new("target");
    // A backup from before the API key (its former name and a plugin
    // administrator token) on a host with the key under its present name.
    std::fs::write(&source.host.config_path, "{\"web_port\": 1111, \"web_token\": \"source-web-token-0000001\", \"plugin_admin_token\": \"source-admin-token-000001\", \"web_tls\": true, \"web_tls_cert_file\": \"/nowhere/a.crt\", \"web_tls_key_file\": \"/nowhere/a.key\", \"plugins_dir\": \"plugins\", \"plugins_remote_install_enabled\": true, \"max_workers\": 7}").unwrap();
    std::fs::write(&target.host.config_path, "{\"web_port\": 2222, \"api_key\": \"target-web-token-0000001\", \"plugins_require_signed_packages\": true, \"max_workers\": 3}").unwrap();
    let (archive, _) = source.backup(true);
    let opened = open_host_backup(&archive, &target.path("opened"), &target.host).unwrap();
    let own = restored_config(&opened, &target.host, false).unwrap();
    let text = String::from_utf8(own.data).unwrap();
    for want in ["2222", "target-web-token-0000001", "\"max_workers\": 7", "\"plugins_require_signed_packages\": true"] {
        assert!(text.contains(want), "{want}: {text}");
    }
    for gone in ["1111", "source-web-token", "source-admin-token", "web_tls", "plugins_remote_install_enabled", "plugins_dir"] {
        assert!(!text.contains(gone), "{gone}: {text}");
    }
    let all = restored_config(&opened, &target.host, true).unwrap();
    let text = String::from_utf8(all.data).unwrap();
    assert!(all.certificate_missing && !text.contains("nowhere"), "{text}");
    for want in ["1111", "source-web-token-0000001", "\"web_tls\": true", "\"plugins_require_signed_packages\": true"] {
        assert!(text.contains(want), "{want}: {text}");
    }
    assert!(!text.contains("plugins_remote_install_enabled") && !text.contains("\"api_key\""), "{text}");
    // Tokens can only come from a backup that has them.
    let (archive, _) = source.backup(false);
    let opened = open_host_backup(&archive, &target.path("opened-2"), &target.host).unwrap();
    assert!(restored_config(&opened, &target.host, true).is_err());
}

/// The daemon finds a member of the config without case, and takes a long s
/// for an s and the Kelvin sign for a k: a backup cannot bring a setting of
/// this host in by writing it that way.
#[test]
fn no_spelling_brings_a_setting_of_this_host_from_a_backup() {
    let source = Install::new("source-marker");
    let target = Install::new("target");
    std::fs::write(&target.host.config_path, "{\"api_key\": \"target-web-token-0000001\", \"plugins_require_signed_packages\": true, \"max_workers\": 3}").unwrap();
    // Raw letters and JSON escapes, a member this host has and ones it has
    // not, the same one twice.
    let backup = "{\"plugin\u{17f}_dir\": \"elsewhere\", \"plugin\\u017f_require_\\u017figned_packages\": false, \"PLUGINS_REQUIRE_SIGNED_PACKAGES\": false,
        \"plugin\\u017f_min_\\u017fandbox_level\": \"none\", \"plugin\u{17f}_remote_in\u{17f}tall_enabled\": true, \"web_u\u{17f}ername\": \"x\",
        \"api_\\u212aey\": \"source-web-token-0000001\", \"max_worker\\u017f\": 7, \"meine_schlüssel\": 1}";
    std::fs::write(&source.host.config_path, backup).unwrap();
    let cfg = load_config_data(backup.as_bytes()).unwrap();
    assert_eq!((cfg.plugins_dir.as_str(), cfg.plugins_min_sandbox_level.as_str(), cfg.max_workers), ("elsewhere", "none", 7), "the daemon takes these spellings");
    let (archive, _) = source.backup(true);
    let opened = open_host_backup(&archive, &target.path("opened"), &target.host).unwrap();
    let own = load_config_data(&std::fs::read(&target.host.config_path).unwrap()).unwrap();
    for panel_access in [false, true] {
        let restored = restored_config(&opened, &target.host, panel_access).unwrap();
        let cfg = &restored.cfg;
        assert_eq!(cfg.plugins_dir, own.plugins_dir);
        assert!(cfg.plugins_require_signed_packages());
        assert_eq!(cfg.plugins_min_sandbox_level, own.plugins_min_sandbox_level);
        assert_eq!(cfg.max_workers, 7);
        assert_eq!(cfg.api_key, if panel_access { "source-web-token-0000001" } else { "target-web-token-0000001" });
        let doc = ConfigDocument::parse("restored", restored.data).unwrap();
        let access: &[&str] = if panel_access { &["web_u\u{17f}ername", "api_\u{212a}ey"] } else { &["api_key"] };
        let want = [&["plugins_require_signed_packages"], access, &["max_worker\u{17f}", "meine_schlüssel"]].concat();
        assert_eq!(doc.members.iter().map(|member| member.key.as_str()).collect::<Vec<_>>(), want, "in the backup's order");
    }
}

/// Taking the members out one by one would read the config again for each.
#[test]
fn a_config_with_very_many_members_is_restored_at_once() {
    let source = Install::new("source-marker");
    let target = Install::new("target");
    let members: Vec<String> = (0..30_000).map(|index| format!("\"web_{index}\": 1, \"x{index}\": 1")).collect();
    let text = format!("{{\"api_key\": \"{WEB_TOKEN}\", {}}}", members.join(", "));
    std::fs::write(&source.host.config_path, &text).unwrap();
    let doc = ConfigDocument::read(&source.host.config_path).unwrap();
    let current = ConfigDocument::read(&target.host.config_path).unwrap();
    let begin = std::time::Instant::now();
    let doc = with_host_members(doc, &current, false).unwrap();
    assert!(begin.elapsed() < std::time::Duration::from_secs(20), "{:?}", begin.elapsed());
    assert_eq!(doc.members.len(), 30_000 + 3);
}
