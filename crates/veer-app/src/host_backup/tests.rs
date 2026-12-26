use super::test_support::{state_of, Install, WEB_TOKEN};
use super::*;

fn names(manifest: &PluginStateBackupManifest) -> Vec<String> {
    manifest.files.iter().map(|file| file.path.clone()).collect()
}

fn unpack(install: &Install, archive: &str, host: &HostPaths) -> OpenedHostBackup {
    open_host_backup(archive, &install.path("opened"), host).unwrap()
}

fn contains(path: &str, needle: &str) -> bool {
    let data = std::fs::read(path).unwrap();
    data.windows(needle.len()).any(|window| window == needle.as_bytes())
}

#[test]
fn a_backup_without_secrets_holds_none() {
    let install = Install::new("alpha-marker");
    let (archive, made) = install.backup(false);
    assert_eq!(names(&made.manifest), ["config/config.json", "database/forward.db", "state/blobs/demo/blobs.txt", "state/files/demo/files.txt"]);
    assert!(made.bytes > 0 && made.sha256.len() == 64);
    let opened = unpack(&install, &archive, &install.host);
    let config = std::fs::read_to_string(opened.config()).unwrap();
    assert!(!config.contains("token") && config.contains("\"max_workers\": 12"), "{config}");
    // The tables of this host are empty, and what was in them is gone from
    // the file as well.
    let audit = "INSERT INTO";
    assert!(!contains(&opened.database(), audit));
    let db = OpenDb::plain(&opened.database());
    for table in HOST_TABLES {
        assert_eq!(query_row(&db.0, &format!("SELECT COUNT(*) FROM {table}"), &[], |row| row.int64(0)).unwrap(), 0, "{table}");
    }
    assert_eq!(opened.counts.iter().find(|(name, _)| *name == "rules"), Some(&("rules", 1)));
    // This host's own key still opens the secrets.
    assert_eq!(state_of(&db.0), ("alpha-marker".into(), "alpha-marker".into()));
    assert!(opened.lost_secrets.is_empty());
}

#[test]
fn a_backup_with_secrets_holds_the_keys() {
    let install = Install::new("alpha-marker");
    let (archive, made) = install.backup(true);
    let want = [
        "config/config.json",
        "database/forward.db",
        "database/forward.db.veer-secrets.key",
        "state/blobs/demo/blobs.txt",
        "state/files/demo/files.txt",
        "tls/panel.crt",
        "tls/panel.key",
    ];
    assert_eq!(names(&made.manifest), want);
    let other = Install::new("other-host");
    let opened = unpack(&install, &archive, &other.host);
    assert!(std::fs::read_to_string(opened.config()).unwrap().contains(WEB_TOKEN));
    let db = OpenDb::plain(&opened.database());
    assert_eq!(state_of(&db.0).1, "alpha-marker");
}

#[test]
fn secrets_no_key_opens_are_cleared() {
    let install = Install::new("alpha-marker");
    let (archive, _) = install.backup(false);
    let other = Install::new("other-host");
    let opened = unpack(&install, &archive, &other.host);
    assert_eq!(opened.lost_secrets, BTreeMap::from([("demo".to_string(), 1)]));
    let db = OpenDb::plain(&opened.database());
    let data = query_row(&db.0, "SELECT data_json FROM plugin_records", &[], |row| row.string(0)).unwrap();
    assert_eq!(data, "{\"password\":\"\",\"user\":\"u\"}");
}

#[test]
fn damaged_and_foreign_archives_are_refused() {
    let install = Install::new("alpha-marker");
    let (archive, made) = install.backup(false);
    let refused = |path: &str| {
        let payload = install.path("refused");
        let err = format!("{:#}", open_host_backup(path, &payload, &install.host).unwrap_err());
        let _ = std::fs::remove_dir_all(&payload);
        err
    };
    let data = std::fs::read(&archive).unwrap();
    let broken = install.path("broken.tar.gz");
    std::fs::write(&broken, &data[..data.len() / 2]).unwrap();
    assert!(!refused(&broken).is_empty());
    let mut flipped = data.clone();
    let middle = flipped.len() / 2;
    flipped[middle] ^= 0x20;
    std::fs::write(&broken, &flipped).unwrap();
    assert!(!refused(&broken).is_empty());
    std::fs::write(&broken, b"not an archive").unwrap();
    assert!(!refused(&broken).is_empty());

    let check = |change: &dyn Fn(&mut PluginStateBackupManifest)| {
        let mut manifest = made.manifest.clone();
        change(&mut manifest);
        format!("{:#}", validate_host_backup_manifest(&manifest).unwrap_err())
    };
    assert!(check(&|m| (m.format_version, m.host) = (1, None)).contains("veer plugin restore"));
    assert!(check(&|m| m.format_version = 3).contains("update Veer first"));
    assert!(check(&|m| m.host.as_mut().unwrap().store = "other".into()).contains("store"));
    let add = |m: &mut PluginStateBackupManifest, path: &str| m.files.as_vec_mut().push(PluginStateBackupFile { path: path.into(), sha256: "0".repeat(64), bytes: 1 });
    for path in ["plugins/demo/x", "state/cores/x", "state/trust/x", "tls/../x.key", "tls/a.txt", "config/other.json"] {
        assert!(check(&|m| add(m, path)).contains("invalid"), "{path}");
    }
    assert!(check(&|m| add(m, "tls/panel.key")).contains("has some"));
    assert!(check(&|m| m.files.as_vec_mut().retain(|file| file.path != HOST_BACKUP_CONFIG_PATH)).contains("no config.json"));
}

/// The manifest of a later format may have members this build does not
/// know; what it says is still to update Veer.
#[test]
fn a_later_format_is_named_before_its_unknown_members() {
    let install = Install::new("alpha-marker");
    let (_, made) = install.backup(false);
    let manifest = String::from_utf8(veer_gocompat::json::marshal(&made.manifest).unwrap()).unwrap();
    let refused = |manifest: &str| {
        let archive = install.path("later.tar.gz");
        let mut tar = tar::Builder::new(flate2::write::GzEncoder::new(std::fs::File::create(&archive).unwrap(), flate2::Compression::fast()));
        let mut header = tar::Header::new_gnu();
        header.set_size(manifest.len() as u64);
        header.set_mode(0o600);
        header.set_entry_type(tar::EntryType::Regular);
        tar.append_data(&mut header, crate::plugin_state_backup::PLUGIN_STATE_BACKUP_MANIFEST_PATH, manifest.as_bytes()).unwrap();
        tar.into_inner().unwrap().finish().unwrap();
        let payload = install.path("refused");
        let err = format!("{:#}", open_host_backup(&archive, &payload, &install.host).unwrap_err());
        let _ = std::fs::remove_dir_all(&payload);
        err
    };
    let unknown = manifest.replacen('{', "{\"since_format_3\":{\"a\":1},", 1);
    let later = unknown.replacen("\"format_version\":2", "\"format_version\":3", 1);
    assert_ne!(later, unknown);
    assert!(refused(&later).contains("update Veer first"));
    assert!(refused(&unknown).contains("unknown field"));
}

#[test]
fn file_names_say_where_and_when() {
    let name = host_backup_file_name("veer-backup", "gw 1.example", true);
    assert!(name.starts_with("veer-backup-gw-1-example-") && name.ends_with("-with-secrets.tar.gz"), "{name}");
    let name = host_backup_file_name("veer-before-restore", "", false);
    assert_eq!(name.len(), "veer-before-restore-20260102-030405.tar.gz".len(), "{name}");
}

#[test]
fn paths_below_the_installation() {
    let install = Install::new("x");
    let base = &install.host.base_dir;
    let host = HostPaths::new(base, "config.json", "").unwrap();
    assert_eq!(host.plugins_root, paths::join(base, "plugins"));
    assert_eq!(host.database, paths::join(base, "forward.db"));
    assert_eq!(host.config_path, paths::join(base, "config.json"));
    let elsewhere = paths::join(base, "elsewhere/plugins");
    assert_eq!(HostPaths::new(base, "config.json", &elsewhere).unwrap().plugins_root, elsewhere);
}
