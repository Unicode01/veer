use super::*;
use crate::host_backup::test_support::Install;
use crate::host_restore::recover_pending_host_restore;

fn run(args: &[&str]) -> (Result<()>, String, String) {
    let args: Vec<String> = std::iter::once("backup").chain(args.iter().copied()).map(String::from).collect();
    let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
    let (handled, result) = run_backup_cli(&args, &BuildStamp::default(), &mut stdout, &mut stderr);
    assert!(handled);
    (result, String::from_utf8(stdout).unwrap(), String::from_utf8(stderr).unwrap())
}

#[test]
fn a_backup_goes_to_another_host_through_the_command() {
    let mut source = Install::new("source-marker");
    let mut target = Install::new("target");
    source.close();
    target.close();
    let file = source.path("out.tar.gz");
    let (result, stdout, stderr) = run(&["create", "--include-secrets", "--output", &file, "--install-dir", &source.host.base_dir]);
    result.unwrap();
    assert!(stdout.trim_end() == file && stderr.contains("keep it like a password"), "{stdout}{stderr}");
    assert!(run(&["create", "--output", &file, "--install-dir", &source.host.base_dir]).0.is_err(), "never overwrites");

    let dir = target.host.base_dir.clone();
    let (result, stdout, _) = run(&["restore", "--install-dir", &dir, &file]);
    result.unwrap();
    assert!(stdout.contains("rules: 1") && stdout.contains("restart the veer service"), "{stdout}");
    assert!(run(&["restore", "--install-dir", &dir, &file]).0.unwrap_err().to_string().contains("already waits"));
    assert!(run(&["status", "--install-dir", &dir]).1.contains("waits for the next start"));
    recover_pending_host_restore(&target.host.database, &target.host.config_path).unwrap().expect("applied").confirm();
    assert_eq!(target.state().0, "source-marker");
    let (_, stdout, _) = run(&["status", "--install-dir", &dir]);
    assert!(stdout.contains("no restore waits") && stdout.contains("last restore: applied") && stdout.contains("saved: "), "{stdout}");

    run(&["restore", "--install-dir", &dir, &file]).0.unwrap();
    assert!(run(&["cancel", "--install-dir", &dir]).1.contains("dropped"));
    assert!(run(&["cancel", "--install-dir", &dir]).1.contains("no restore waits"));
}

/// The restore of an installation whose database is broken: it says how,
/// and goes on without it.
#[test]
fn a_broken_database_is_moved_aside_first() {
    let mut source = Install::new("source-marker");
    let mut target = Install::new("target");
    let (file, _) = source.backup(true);
    source.close();
    target.close();
    let (dir, database) = (target.host.base_dir.clone(), target.host.database.clone());
    std::fs::write(&database, "this is no database, and longer than the header of one: ".repeat(40)).unwrap();
    let broken = std::fs::read(&database).unwrap();
    let err = run(&["restore", "--install-dir", &dir, &file]).0.unwrap_err().to_string();
    assert!(err.contains("nothing was changed") && err.contains("aside"), "{err}");
    assert_eq!(std::fs::read(&database).unwrap(), broken);
    assert!(run(&["status", "--install-dir", &dir]).1.contains("no restore waits"));

    std::fs::rename(&database, format!("{database}.broken")).unwrap();
    // States with a database, which this one is not: it takes no place of
    // theirs.
    let whole = [1, 2, 3].map(|day| format!("{}/veer-before-restore-2026010{day}-000000.tar.gz", target.host.ensure_backup_dir().unwrap()));
    whole.iter().for_each(|name| std::fs::write(name, "saved").unwrap());
    let (result, stdout, _) = run(&["restore", "--install-dir", &dir, &file]);
    result.unwrap();
    assert!(whole.iter().all(|name| std::path::Path::new(name).exists()));
    assert!(stdout.contains("here to save") && stdout.contains("waits for the next start"), "{stdout}");
    // What else was here is saved, the key of the plugin secrets above all.
    let saved = stdout.lines().find_map(|line| line.strip_prefix("the rest of the present state is saved in ")).expect("a safety backup");
    let opened = open_host_backup(saved, &target.path("saved"), &target.host).unwrap();
    assert!(std::fs::read_to_string(opened.config()).unwrap().contains("web_port"));
    let key = |dir: &str| std::fs::read(format!("{dir}/forward.db{}", crate::plugin_secrets::PLUGIN_SECRET_KEY_FILE_SUFFIX)).unwrap();
    assert_eq!(key(&format!("{}/database", opened.payload)), key(&dir));
    recover_pending_host_restore(&target.host.database, &target.host.config_path).unwrap().expect("applied").confirm();
    assert_eq!(target.state().0, "source-marker");
}

/// `veer backup status` names the saved states; restoring one leaves it.
#[test]
fn a_saved_state_outlives_its_restore() {
    let mut target = Install::new("target");
    let (file, _) = target.backup(true);
    target.close();
    let dir = target.host.base_dir.clone();
    let saved = |day: u32| format!("{}/veer-before-restore-2026010{day}-000000.tar.gz", target.host.ensure_backup_dir().unwrap());
    std::fs::rename(&file, saved(1)).unwrap();
    [2, 3, 4].iter().for_each(|&day| std::fs::write(saved(day), "saved").unwrap());
    run(&["restore", "--install-dir", &dir, &saved(1)]).0.unwrap();
    assert_eq!([1, 2, 3, 4].map(|day| std::path::Path::new(&saved(day)).exists()), [true, false, false, true]);
}

#[test]
#[cfg_attr(not(feature = "net-api"), ignore = "this build has no network API (edition::NET_API)")]
fn the_command_warns_like_the_panel() {
    let source = Install::new("source-marker");
    let mut target = Install::new("target");
    target.close();
    let output = source.path("newer.tar.gz");
    let plugins = vec![crate::model::HostBackupPlugin { id: "gone".into(), name: "Gone".into(), version: "1.2.0".into(), enabled: true }];
    let info = crate::model::HostBackupInfo {
        hostname: "a-host-elsewhere".into(),
        veer_version: "v999.0.0".into(),
        store: veer_store::ENGINE_NAME.into(),
        plugins: plugins.into(),
        ..Default::default()
    };
    create_host_backup(source.db(), &source.host, &HostBackupOptions { include_secrets: true, info }, &output).unwrap();
    let (result, stdout, stderr) = run(&["restore", "--panel-access", "--install-dir", &target.host.base_dir, &output]);
    result.unwrap();
    for want in ["another host", "plugin gone 1.2.0 is not installed here", "only for this host"] {
        assert!(stderr.contains(want), "{want}: {stderr}");
    }
    assert!(stdout.contains("the panel will be at http://127.0.0.1:8443"), "{stdout}");
}

/// README, "When Veer does not start any more": an empty config.json gets a
/// key first, then the restore runs.
#[test]
fn an_emptied_config_needs_a_key_first() {
    let source = Install::new("source-marker");
    let mut target = Install::new("target");
    let (file, _) = source.backup(true);
    target.close();
    let (dir, config) = (target.host.base_dir.clone(), target.host.config_path.clone());
    std::fs::write(&config, "{}").unwrap();
    let restore = || run(&["restore", "--panel-access", "--install-dir", &dir, &file]);
    assert!(restore().0.unwrap_err().to_string().contains("api_key"));
    let args: Vec<String> = ["token", "reset", "--config", &config].map(String::from).into();
    let (handled, result) = crate::token_cli::run_token_cli(&args, &mut Vec::new(), &mut Vec::new());
    assert!(handled);
    result.unwrap();
    restore().0.unwrap();
}

#[test]
fn mistakes_are_explained() {
    assert!(run(&[]).0.is_err());
    assert!(run(&["frob"]).0.unwrap_err().to_string().contains("\"frob\""));
    assert!(run(&["help"]).1.contains("veer backup create"));
    let install = Install::new("x");
    assert!(run(&["restore", "--install-dir", &install.host.base_dir]).0.unwrap_err().to_string().contains("requires the backup file"));
    assert!(run(&["create", "extra", "--install-dir", &install.host.base_dir]).0.is_err());
}
