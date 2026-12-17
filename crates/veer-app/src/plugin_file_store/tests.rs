use std::sync::Arc;

use super::*;
use crate::db::test_support::TempDir;
use crate::model::{Config, PluginResourceLimitConfig};

fn temp_plugins_dir(name: &str) -> (TempDir, Config) {
    let dir = TempDir::new();
    let plugins = dir.0.join(name);
    let cfg = Config { plugins_dir: plugins.to_string_lossy().into_owned(), ..Default::default() };
    (dir, cfg)
}

fn area(id: &str, max_bytes: i64, max_files: i64) -> PluginFileArea {
    PluginFileArea { area: id.into(), max_bytes, max_files, ..Default::default() }
}

fn sha(data: &[u8]) -> String {
    hex(&Sha256::digest(data))
}

#[test]
fn names_and_areas_are_one_safe_segment() {
    for good in ["a", "geoip.dat", "Country.mmdb", "rule-set_1.srs", "x".repeat(128).as_str()] {
        assert!(plugin_file_name_matches(good), "{good} was refused");
    }
    for bad in ["", ".", "..", ".hidden", "a/b", "a\\b", "-x", "a b", "x".repeat(129).as_str(), "ä.srs"] {
        assert!(!plugin_file_name_matches(bad), "{bad:?} was accepted");
    }
    assert!(plugin_file_area_matches("rulesets") && plugin_file_area_matches("core-uploads_2"));
    for bad in ["", "Rules", "_a", "a.b", "a/b", &"a".repeat(33)] {
        assert!(!plugin_file_area_matches(bad), "{bad:?} was accepted");
    }
    assert_eq!(parse_plugin_file_ref("rulesets/geosite.dat").unwrap(), ("rulesets".to_string(), "geosite.dat".to_string()));
    for bad in ["rulesets", "rulesets/", "/x", "rulesets/../x", "rulesets/a/b", "Rules/x"] {
        assert!(parse_plugin_file_ref(bad).is_err(), "{bad:?} was accepted");
    }
}

#[test]
fn manifest_areas_normalize_and_reject_bad_declarations() {
    let mut areas: GoSlice<PluginFileArea> = vec![PluginFileArea {
        area: " RuleSets ".into(),
        max_bytes: 64 << 20,
        max_files: 64,
        extensions: vec![".SRS".to_string(), ".dat".to_string(), ".srs".to_string()].into_iter().collect(),
        verify_action: "Verify_File".into(),
        ui: vec!["put".to_string(), "list".to_string(), "list".to_string()].into_iter().collect(),
        ..Default::default()
    }]
    .into_iter()
    .collect();
    normalize_plugin_file_areas(&mut areas).unwrap();
    assert_eq!(areas[0].area, "rulesets");
    assert_eq!(areas[0].extensions.to_vec(), vec![".dat".to_string(), ".srs".to_string()]);
    assert_eq!(areas[0].ui.to_vec(), vec!["list".to_string(), "put".to_string()]);
    assert_eq!(areas[0].verify_action, "verify_file");

    let cases: Vec<(PluginFileArea, &str)> = vec![
        (area("a", 0, 1), "max_bytes"),
        (area("a", 1, 0), "max_files"),
        (area("a", 1, PLUGIN_FILE_MAX_FILES_PER_AREA + 1), "max_files"),
        (PluginFileArea { extensions: vec!["srs".to_string()].into_iter().collect(), ..area("a", 1, 1) }, "extension"),
        (PluginFileArea { ui: vec!["write".to_string()].into_iter().collect(), ..area("a", 1, 1) }, "ui method"),
        (PluginFileArea { verify_action: "bad action".into(), ..area("a", 1, 1) }, "verify_action"),
        (area("../x", 1, 1), "must match"),
    ];
    for (declared, want) in cases {
        let mut areas: GoSlice<PluginFileArea> = vec![declared].into_iter().collect();
        let err = normalize_plugin_file_areas(&mut areas).expect_err(want);
        assert!(format!("{err:#}").contains(want), "error {err:#} lacks {want}");
    }
    let mut twice: GoSlice<PluginFileArea> = vec![area("a", 1, 1), area("A", 1, 1)].into_iter().collect();
    assert!(normalize_plugin_file_areas(&mut twice).is_err(), "a duplicate area was accepted");
}

#[test]
fn upload_commit_replace_read_and_delete() {
    let (_dir, cfg) = temp_plugins_dir("plugins");
    let store = plugin_file_store(Some(&cfg)).unwrap();
    let rules = area("rulesets", 1 << 20, 4);

    // Streamed in pieces, hashed while written, invisible until committed.
    let mut upload = store.begin("vpn_core", &rules, "geoip.dat", -1).unwrap();
    upload.write(b"hello ").unwrap();
    upload.write(b"world").unwrap();
    let (bytes, digest) = upload.finish().unwrap();
    assert_eq!((bytes, digest.as_str()), (11, sha(b"hello world").as_str()));
    assert!(store.stat("vpn_core", "rulesets", "geoip.dat").unwrap().is_none(), "an uncommitted upload is visible");
    // The plugin's verify action reads the staged data by upload id; no
    // other plugin can.
    let (size, data, eof) = store.read_upload("vpn_core", upload.id(), 6, 0).unwrap();
    assert_eq!((size, data.as_slice(), eof), (11, &b"world"[..], true));
    assert!(store.read_upload("other", upload.id(), 0, 0).is_err(), "another plugin read the upload");
    let info = upload.commit().unwrap();
    assert_eq!((info.area.as_str(), info.name.as_str(), info.bytes), ("rulesets", "geoip.dat", 11));

    let (got, data, eof) = store.read("vpn_core", "rulesets", "geoip.dat", 0, 5).unwrap().unwrap();
    assert_eq!((got.sha256.as_str(), data.as_slice(), eof), (sha(b"hello world").as_str(), &b"hello"[..], false));

    // A replace is atomic and the old object is collected.
    let replaced = store.put("vpn_core", &rules, "geoip.dat", b"second").unwrap();
    assert_eq!(replaced.sha256, sha(b"second"));
    let objects = regular_files(&store.objects_dir("vpn_core")).unwrap();
    assert_eq!(objects.iter().map(|(name, _)| name.clone()).collect::<Vec<_>>(), vec![sha(b"second")]);

    // Two names with the same content share one object.
    store.put("vpn_core", &rules, "copy.dat", b"second").unwrap();
    assert_eq!(regular_files(&store.objects_dir("vpn_core")).unwrap().len(), 1);
    assert_eq!(store.usage("vpn_core").unwrap(), 6);
    assert!(store.delete("vpn_core", "rulesets", "geoip.dat").unwrap());
    assert_eq!(regular_files(&store.objects_dir("vpn_core")).unwrap().len(), 1, "a shared object was removed");
    assert!(store.delete("vpn_core", "rulesets", "copy.dat").unwrap());
    assert!(!store.delete("vpn_core", "rulesets", "copy.dat").unwrap());
    assert!(regular_files(&store.objects_dir("vpn_core")).unwrap().is_empty(), "an unreferenced object stayed");
    assert!(store.list("vpn_core", "rulesets").unwrap().is_empty());
}

#[test]
fn a_dropped_upload_leaves_nothing() {
    let (_dir, cfg) = temp_plugins_dir("plugins");
    let store = plugin_file_store(Some(&cfg)).unwrap();
    let rules = area("rulesets", 1 << 20, 4);
    let mut upload = store.begin("vpn_core", &rules, "x.srs", -1).unwrap();
    upload.write(b"partial").unwrap();
    let id = upload.id().to_string();
    drop(upload);
    assert!(regular_files(&store.staging).unwrap().is_empty(), "a dropped upload left its staging file");
    assert!(store.read_upload("vpn_core", &id, 0, 0).is_err());
    assert!(store.stat("vpn_core", "rulesets", "x.srs").unwrap().is_none());
}

#[test]
fn area_limits_extensions_and_backstop_quota() {
    let (_dir, mut cfg) = temp_plugins_dir("plugins");
    let store = plugin_file_store(Some(&cfg)).unwrap();
    let small = PluginFileArea { extensions: vec![".srs".to_string()].into_iter().collect(), ..area("rulesets", 8, 2) };

    let err = store.begin("vpn_core", &small, "rules.txt", -1).expect_err("a wrong suffix was accepted");
    assert_eq!(plugin_file_error_kind(&err), Some(PluginFileErrorKind::Invalid));
    let err = store.begin("vpn_core", &small, "big.srs", 9).expect_err("a declared size past max_bytes was accepted");
    assert_eq!(plugin_file_error_kind(&err), Some(PluginFileErrorKind::TooLarge));
    let mut upload = store.begin("vpn_core", &small, "big.srs", -1).unwrap();
    upload.write(b"12345678").unwrap();
    let err = upload.write(b"9").expect_err("data past max_bytes was accepted");
    assert_eq!(plugin_file_error_kind(&err), Some(PluginFileErrorKind::TooLarge));
    drop(upload);

    store.put("vpn_core", &small, "a.srs", b"a").unwrap();
    store.put("vpn_core", &small, "b.srs", b"b").unwrap();
    let err = store.put("vpn_core", &small, "c.srs", b"c").expect_err("max_files was exceeded");
    assert_eq!(plugin_file_error_kind(&err), Some(PluginFileErrorKind::TooMany));
    store.put("vpn_core", &small, "a.srs", b"replaced").expect("a replace counts as no new file");

    // The admin's backstop (config.json) caps what manifests allow.
    cfg.plugins_resource_limits = PluginResourceLimitConfig { plugin_file_mb: 1, global_file_mb: 2, ..Default::default() };
    let store = plugin_file_store(Some(&cfg)).unwrap();
    assert_eq!(store.limits(), (1 << 20, 2 << 20));
    let huge = area("cores", 64 << 20, 4);
    let mut upload = store.begin("vpn_core", &huge, "sing-box.tar.gz", -1).unwrap();
    let chunk = vec![0u8; 256 << 10];
    let mut failed = None;
    for _ in 0..8 {
        if let Err(err) = upload.write(&chunk) {
            failed = Some(err);
            break;
        }
    }
    let err = failed.expect("the backstop quota did not stop the upload");
    assert_eq!(plugin_file_error_kind(&err), Some(PluginFileErrorKind::Quota));
    assert!(format!("{err:#}").contains("plugin_file_mb"), "quota error = {err:#}");
}

#[test]
fn concurrent_uploads_are_bounded() {
    let (_dir, cfg) = temp_plugins_dir("plugins");
    let store = plugin_file_store(Some(&cfg)).unwrap();
    let rules = area("rulesets", 1 << 20, 64);
    let uploads: Vec<_> = (0..PLUGIN_FILE_MAX_UPLOADS_PER_PLUGIN).map(|i| store.begin("vpn_core", &rules, &format!("f{i}"), -1).unwrap()).collect();
    let err = store.begin("vpn_core", &rules, "more", -1).expect_err("too many uploads were accepted");
    assert_eq!(plugin_file_error_kind(&err), Some(PluginFileErrorKind::Busy));
    store.begin("dns_core", &rules, "other", -1).expect("another plugin was blocked");
    drop(uploads);
    store.begin("vpn_core", &rules, "more", -1).expect("finished uploads still counted");
}

#[test]
fn reopening_clears_staging_and_orphans() {
    let (_dir, cfg) = temp_plugins_dir("plugins");
    let store = plugin_file_store(Some(&cfg)).unwrap();
    let rules = area("rulesets", 1 << 20, 4);
    store.put("vpn_core", &rules, "keep.srs", b"keep").unwrap();
    // What a crash leaves: a staged upload, an object no pointer names and
    // a half-written pointer.
    std::fs::write(filepath_join(&store.staging, "upload_dead"), b"x").unwrap();
    std::fs::write(filepath_join(&store.objects_dir("vpn_core"), &sha(b"orphan")), b"orphan").unwrap();
    std::fs::write(filepath_join(&store.area_dir("vpn_core", "rulesets"), ".keep.srs.tmp"), b"{").unwrap();
    let state_root = plugin_file_state_root(Some(&cfg)).unwrap();
    let reopened = Arc::new(PluginFileStore::open_root(&state_root, &store.root).unwrap());
    assert!(regular_files(&reopened.staging).unwrap().is_empty());
    let objects: Vec<String> = regular_files(&reopened.objects_dir("vpn_core")).unwrap().into_iter().map(|(name, _)| name).collect();
    assert_eq!(objects, vec![sha(b"keep")]);
    let (_, data, _) = reopened.read("vpn_core", "rulesets", "keep.srs", 0, 0).unwrap().unwrap();
    assert_eq!(data, b"keep");

    purge_plugin_file_data(&state_root, "vpn_core").unwrap();
    assert!(reopened.list("vpn_core", "rulesets").unwrap().is_empty());
    purge_plugin_file_data(&state_root, "vpn_core").expect("purging twice failed");
}

#[test]
fn a_damaged_pointer_keeps_every_object() {
    let (_dir, cfg) = temp_plugins_dir("plugins");
    let store = plugin_file_store(Some(&cfg)).unwrap();
    let rules = area("rulesets", 1 << 20, 4);
    store.put("vpn_core", &rules, "a.srs", b"a").unwrap();
    store.put("vpn_core", &rules, "b.srs", b"b").unwrap();
    std::fs::write(filepath_join(&store.area_dir("vpn_core", "rulesets"), "a.srs"), b"not json").unwrap();
    store.delete("vpn_core", "rulesets", "b.srs").unwrap();
    assert_eq!(regular_files(&store.objects_dir("vpn_core")).unwrap().len(), 2, "garbage collection trusted a damaged pointer");
    assert!(store.stat("vpn_core", "rulesets", "a.srs").is_err());
}
