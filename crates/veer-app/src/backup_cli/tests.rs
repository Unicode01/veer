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
    let (result, stdout, _) = run(&["restore", "--install-dir", &dir, &file]);
    result.unwrap();
    assert!(stdout.contains("no state to save") && stdout.contains("waits for the next start"), "{stdout}");
    recover_pending_host_restore(&target.host.database, &target.host.config_path).unwrap().expect("applied").confirm();
    assert_eq!(target.state().0, "source-marker");
}

#[test]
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

#[test]
fn mistakes_are_explained() {
    assert!(run(&[]).0.is_err());
    assert!(run(&["frob"]).0.unwrap_err().to_string().contains("\"frob\""));
    assert!(run(&["help"]).1.contains("veer backup create"));
    let install = Install::new("x");
    assert!(run(&["restore", "--install-dir", &install.host.base_dir]).0.unwrap_err().to_string().contains("requires the backup file"));
    assert!(run(&["create", "extra", "--install-dir", &install.host.base_dir]).0.is_err());
}
