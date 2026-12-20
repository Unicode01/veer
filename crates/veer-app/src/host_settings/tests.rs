use super::*;
use crate::host_backup::test_support::Install;

#[test]
fn versions_compare_only_as_releases() {
    assert!(is_newer("v0.8.0", "v0.7.0") && is_newer("v0.10.0", "v0.9.9") && is_newer("v1.0.0-rc1", "v0.9.0"));
    assert!(!is_newer("v0.7.0", "v0.7.0") && !is_newer("v0.6.9", "v0.7.0"));
    assert!(!is_newer("v0.8.0", "0123456789ab") && !is_newer("0123456789ab", "v0.1.0") && !is_newer("v1.0", "v0.1.0"));
}

#[test]
fn plugins_are_compared_by_version() {
    let plugin = |id: &str, version: &str| HostBackupPlugin { id: id.into(), name: id.to_uppercase(), version: version.into(), enabled: true };
    let backup = [plugin("a", "1.0.0"), plugin("b", "1.2.0"), plugin("c", "2.0.0"), plugin("d", "1.0.0")];
    let installed = [plugin("a", "1.0.0"), plugin("b", "1.10.0"), plugin("c", "1.9.0"), plugin("e", "3.0.0")];
    let text = |value: &GoValue| String::from_utf8(veer_gocompat::json::marshal(value).unwrap()).unwrap();
    let states: Vec<(String, String)> = compare_plugins(&backup, &installed)
        .iter()
        .map(|value| {
            let value: serde_json::Value = serde_json::from_str(&text(value)).unwrap();
            (value["id"].as_str().unwrap().to_string(), value["state"].as_str().unwrap().to_string())
        })
        .collect();
    let want = [("a", "same"), ("b", "newer"), ("c", "older"), ("d", "missing"), ("e", "extra")];
    assert_eq!(states, want.map(|(id, state)| (id.to_string(), state.to_string())));
}

#[test]
fn three_safety_backups_are_kept() {
    let install = Install::new("alpha");
    let dir = install.host.ensure_backup_dir().unwrap();
    for day in 1..=4 {
        std::fs::write(paths::join(&dir, &format!("{SAFETY_BACKUP_PREFIX}-2026010{day}-000000.tar.gz")), b"old").unwrap();
    }
    let name = make_safety_backup(install.db(), &install.host, HostBackupInfo { store: veer_store::ENGINE_NAME.into(), ..Default::default() }).unwrap();
    let mut left: Vec<String> = std::fs::read_dir(&dir).unwrap().map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned()).collect();
    left.sort();
    assert_eq!(left, [format!("{SAFETY_BACKUP_PREFIX}-20260103-000000.tar.gz"), format!("{SAFETY_BACKUP_PREFIX}-20260104-000000.tar.gz"), name.clone()]);
    assert!(valid_saved_name(&name) && !valid_saved_name("../veer-before-restore.tar.gz") && !valid_saved_name("veer-before-restore/x.tar.gz"));
}
