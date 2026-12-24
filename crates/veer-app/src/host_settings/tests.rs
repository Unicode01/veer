use super::*;
use crate::host_backup::test_support::Install;

#[test]
fn versions_compare_only_as_releases() {
    let newer = is_newer_release;
    assert!(newer("v0.8.0", "v0.7.0") && newer("v0.10.0", "v0.9.9") && newer("v1.0.0-rc1", "v0.9.0"));
    assert!(!newer("v0.7.0", "v0.7.0") && !newer("v0.6.9", "v0.7.0"));
    assert!(!newer("v0.8.0", "0123456789ab") && !newer("0123456789ab", "v0.1.0") && !newer("v1.0", "v0.1.0"));
}

#[test]
fn plugins_are_compared_by_version() {
    let plugin = |id: &str, version: &str| HostBackupPlugin { id: id.into(), name: id.to_uppercase(), version: version.into(), enabled: true };
    let backup = [plugin("a", "1.0.0"), plugin("b", "1.2.0"), plugin("c", "2.0.0"), plugin("d", "1.0.0")];
    let installed = [plugin("a", "1.0.0"), plugin("b", "1.10.0"), plugin("c", "1.9.0"), plugin("e", "3.0.0")];
    let compared = compare_plugins(&backup, &installed);
    let states: Vec<(&str, &str)> = compared.iter().map(|compared| (compared.plugin.id.as_str(), compared.state)).collect();
    assert_eq!(states, [("a", "same"), ("b", "newer"), ("c", "older"), ("d", "missing"), ("e", "extra")]);
    let extra = String::from_utf8(veer_gocompat::json::marshal(&plugin_value(&compared[4])).unwrap()).unwrap();
    assert!(extra.contains("\"version\":\"\"") && extra.contains("\"installed_version\":\"3.0.0\""), "{extra}");
}

#[test]
fn three_safety_backups_are_kept() {
    let install = Install::new("alpha");
    let dir = install.host.ensure_backup_dir().unwrap();
    for day in 1..=4 {
        std::fs::write(paths::join(&dir, &format!("{SAFETY_BACKUP_PREFIX}-2026010{day}-000000.tar.gz")), b"old").unwrap();
    }
    let name = make_safety_backup(install.db(), &install.host, HostBackupInfo { store: veer_store::ENGINE_NAME.into(), ..Default::default() }).unwrap();
    let of = |day: u32| format!("{SAFETY_BACKUP_PREFIX}-2026010{day}-000000.tar.gz");
    let left = || {
        let mut left: Vec<String> = std::fs::read_dir(&dir).unwrap().map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned()).collect();
        left.sort();
        left
    };
    assert_eq!(left(), [of(1), of(2), of(3), of(4), name.clone()], "a restore that is not staged removes none");
    // The one being restored stays, however old it is.
    drop_old_safety_backups(&install.host, &name, &of(1)).unwrap();
    assert_eq!(left(), [of(1), of(4), name.clone()]);
    // So does the one just made, with the clock behind.
    for day in [2, 3] {
        std::fs::write(paths::join(&dir, &of(day)), b"old").unwrap();
    }
    drop_old_safety_backups(&install.host, &of(1), "uploaded.tar.gz").unwrap();
    assert_eq!(left(), [of(1), of(4), name.clone()]);
    assert!(valid_saved_name(&name) && !valid_saved_name("../veer-before-restore.tar.gz") && !valid_saved_name("veer-before-restore/x.tar.gz"));
}

#[test]
fn a_restore_that_is_not_staged_leaves_no_saved_state() {
    let install = Install::new("alpha");
    let (file, _) = install.backup(true);
    let opened = open_host_backup(&file, &install.path("opened"), &install.host).unwrap();
    let older = paths::join(&install.host.ensure_backup_dir().unwrap(), &format!("{SAFETY_BACKUP_PREFIX}-20260101-000000.tar.gz"));
    std::fs::write(&older, b"old").unwrap();
    let database = std::fs::read(opened.database()).unwrap();
    for whole in [false, true] {
        let info = HostBackupInfo { store: veer_store::ENGINE_NAME.into(), ..Default::default() };
        let safety_backup = make_safety_backup(install.db(), &install.host, info).unwrap();
        let saved = paths::join(&install.host.backup_dir(), &safety_backup);
        if whole {
            std::fs::write(opened.database(), &database).unwrap();
        } else {
            std::fs::remove_file(opened.database()).unwrap();
        }
        let config = std::fs::read(opened.config()).unwrap();
        let staged = stage_saved_restore(&opened, &install.host, &HostRestoreChoice { config, panel_access: false, safety_backup });
        assert_eq!((staged.is_ok(), std::path::Path::new(&saved).exists()), (whole, whole), "{:?}", staged.err());
        assert!(std::path::Path::new(&older).exists());
    }
}
