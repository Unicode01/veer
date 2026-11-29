//! Port of cli_main_test.go. TestVeerMainHelper and
//! TestVeerMainRejectsUnknownCommandsAndReportsCleanErrors call Main: they
//! are in run/tests.rs. The Go fixture cases of writeVeerBuildInfo and the
//! CLI corpus are in cli_corpus_tests.rs.

use super::*;
use crate::db::test_support::TempDir;
use crate::model::VeerBuildInformation;

fn args(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| s.to_string()).collect()
}

fn info_cli(items: &[&str], nonce: &str, stdout: &mut Vec<u8>) -> (bool, Result<()>) {
    let stamp = BuildStamp { nonce: nonce.to_string(), toolchain: "rust1.0.0".to_string(), ..Default::default() };
    run_veer_info_cli(&args(items), &stamp, stdout, &mut std::io::sink())
}

// TestVeerInfoCLIHelpAndVersion.
#[test]
fn veer_info_cli_help_and_version() {
    assert!(!info_cli(&[], "", &mut Vec::new()).0, "no arguments means the daemon");
    assert!(!info_cli(&["--config", "x.json"], "", &mut Vec::new()).0, "daemon flags must fall through");
    let mut out = Vec::new();
    let (handled, err) = info_cli(&["help"], "", &mut out);
    assert!(handled && err.is_ok(), "help: handled={handled} err={err:?}");
    let text = String::from_utf8(out).unwrap();
    for want in ["veer plugin <command>", "veer kfuncs <command>", "veer version"] {
        assert!(text.contains(want), "usage lacks {want:?}:\n{text}");
    }
    assert!(!text.contains("--worker") && !text.contains("--plugin-host"), "internal worker flags must stay out of the usage");

    let mut out = Vec::new();
    info_cli(&["version"], "nonce123", &mut out).1.unwrap();
    let text = String::from_utf8(out).unwrap();
    assert!(text.starts_with("veer ") && text.contains("build id:       nonce123") && text.contains("kernel helper:"), "version output:\n{text}");
    let mut out = Vec::new();
    info_cli(&["version", "--json"], "nonce123", &mut out).1.unwrap();
    let mut info = VeerBuildInformation::default();
    let decoded = json::unmarshal(&out, &mut info);
    assert!(
        decoded.is_ok() && info.build_id == "nonce123" && !info.go_version.is_empty() && info.kernel_helper == crate::kernel_module_status::OPTIONAL_KERNEL_MODULE_COMPILED,
        "version JSON {decoded:?}: {}",
        String::from_utf8_lossy(&out)
    );
    assert!(info_cli(&["version", "extra"], "", &mut Vec::new()).1.is_err(), "version must reject positional arguments");
    let (_, err) = info_cli(&["version", "-h"], "", &mut Vec::new());
    assert!(err.is_ok(), "version -h is not an error: {err:?}");
}

// TestVeerBuildInfoNamesReleaseVersions.
#[test]
fn veer_build_info_names_release_versions() {
    const COMMIT: &str = "6e32b95ab12cd34ef56ab78cd90ef12ab34cd56e";
    let info = |module_version: &str, revision: &str, modified: bool| VeerBuildInformation {
        module_version: module_version.to_string(),
        revision: revision.to_string(),
        modified,
        ..Default::default()
    };
    for (name, info, label, revision) in [
        ("release tag", info("v1.2.3", COMMIT, false), "v1.2.3", true),
        ("release candidate", info("v1.3.0-rc.1", COMMIT, false), "v1.3.0-rc.1", true),
        ("untagged commit", info("v1.2.4-0.20261108120000-6e32b95ab12c", COMMIT, false), "6e32b95ab12c", false),
        ("modified tree", info("v1.2.3+dirty", COMMIT, true), "6e32b95ab12c-dirty", false),
        ("no VCS data", VeerBuildInformation::default(), "devel", false),
    ] {
        let mut out = Vec::new();
        write_veer_build_info(&mut out, &info);
        let text = String::from_utf8(out).unwrap();
        assert!(text.starts_with(&format!("veer {label}\n")), "{name}: label is not {label:?}:\n{text}");
        assert_eq!(text.contains("revision:       6e32b95ab12c\n"), revision, "{name}: revision line shown:\n{text}");
    }
}

// TestKernelHelperCLIHelpFlagIsNotAnError.
#[test]
fn kernel_helper_cli_help_flag_is_not_an_error() {
    for command in ["status", "build"] {
        let (_, err) = crate::kernel_module_cli::run_kernel_helper_cli(&args(&["kfuncs", command, "-h"]), &mut std::io::sink(), &mut std::io::sink());
        assert!(err.is_ok(), "kfuncs {command} -h: {err:?}");
    }
    assert!(cli_flag_error(anyhow!("boom")).is_err(), "other flag errors must pass through");
}

fn state_flags(items: &[&str], default_database: &str) -> (FlagSet, String, String) {
    let mut flags = FlagSet::new("test");
    flags.string("database", default_database, "");
    flags.string("plugins-dir", crate::plugin_runtime::DEFAULT_PLUGINS_DIR, "");
    flags.parse(&args(items), &mut std::io::sink()).unwrap();
    let (database, plugins) = (flags.get_string("database"), flags.get_string("plugins-dir"));
    (flags, database, plugins)
}

// TestApplyInstallStateDefaultsUsesInstallWhenRunFromPATH. Go chdirs to a
// temporary directory and uses the relative default "forward.db"; the
// Rust tests share one working directory, so the default here is that
// file in a temporary directory (the stand-in for the current one).
#[test]
fn apply_install_state_defaults_uses_install_when_run_from_path() {
    let install = TempDir::new();
    let install_dir = install.0.to_string_lossy().into_owned();
    std::fs::write(install.join(VEER_CLI_DATABASE_FILE), b"db").unwrap();
    std::fs::write(install.join("config.json"), br#"{"plugins_dir":"custom-plugins"}"#).unwrap();
    let cwd = TempDir::new();
    let local = cwd.join(VEER_CLI_DATABASE_FILE);
    let default_plugins = crate::plugin_runtime::DEFAULT_PLUGINS_DIR;

    let (flags, mut database, mut plugins) = state_flags(&[], &local);
    let mut stderr = Vec::new();
    apply_install_state_defaults_from(&install_dir, &flags, &mut database, &mut plugins, &mut stderr);
    assert_eq!((database.as_str(), plugins.as_str()), (path_join(&install_dir, VEER_CLI_DATABASE_FILE).as_str(), path_join(&install_dir, "custom-plugins").as_str()));
    assert!(String::from_utf8_lossy(&stderr).contains(&install_dir), "the switch to the install must be announced: {:?}", String::from_utf8_lossy(&stderr));

    let (flags, mut database, mut plugins) = state_flags(&["--plugins-dir", "/srv/plugins"], &local);
    apply_install_state_defaults_from(&install_dir, &flags, &mut database, &mut plugins, &mut std::io::sink());
    assert_eq!((database.as_str(), plugins.as_str()), (path_join(&install_dir, VEER_CLI_DATABASE_FILE).as_str(), "/srv/plugins"), "explicit --plugins-dir must win");

    let (flags, mut database, mut plugins) = state_flags(&["--database", "other.db"], &local);
    apply_install_state_defaults_from(&install_dir, &flags, &mut database, &mut plugins, &mut std::io::sink());
    assert_eq!((database.as_str(), plugins.as_str()), ("other.db", default_plugins), "explicit --database must keep every default");

    std::fs::write(&local, b"local").unwrap();
    let (flags, mut database, mut plugins) = state_flags(&[], &local);
    apply_install_state_defaults_from(&install_dir, &flags, &mut database, &mut plugins, &mut std::io::sink());
    assert_eq!((database.as_str(), plugins.as_str()), (local.as_str(), default_plugins), "a database in the current directory must win");

    std::fs::remove_file(&local).unwrap();
    let other = TempDir::new();
    let (flags, mut database, mut plugins) = state_flags(&[], &local);
    apply_install_state_defaults_from(&other.0.to_string_lossy(), &flags, &mut database, &mut plugins, &mut std::io::sink());
    assert_eq!(database, local, "without an installed database the default stays");
}

// TestInstallPluginsDirFollowsConfig.
#[test]
fn install_plugins_dir_follows_config() {
    let install = TempDir::new();
    let install_dir = install.0.to_string_lossy().into_owned();
    assert_eq!(install_plugins_dir(&install_dir), path_join(&install_dir, crate::plugin_runtime::DEFAULT_PLUGINS_DIR), "missing config");
    let elsewhere = TempDir::new();
    let absolute = path_join(&elsewhere.0.to_string_lossy(), "plugins");
    let data = format!("{{\"plugins_dir\":{}}}", json::marshal_string(&absolute).unwrap());
    std::fs::write(install.join("config.json"), data).unwrap();
    assert_eq!(install_plugins_dir(&install_dir), absolute, "absolute plugins_dir");
}

#[test]
fn release_version_pattern_follows_go() {
    for (s, want) in [
        ("v1.2.3", true),
        ("v0.4.2", true),
        ("v1.3.0-rc.1", true),
        ("v1.3.0-rc..1", true),
        ("v10.20.30-A.b9", true),
        ("v1.2.3-", false),
        ("v1.2.3+dirty", false),
        ("v1.2.3-rc+meta", false),
        ("v1.2", false),
        ("1.2.3", false),
        ("v1.2.3-rc_1", false),
        ("v1.2.3.4", false),
        ("v1.2.3-0.20261108120000-6e32b95ab12c", false),
        ("", false),
    ] {
        assert_eq!(release_version_pattern_matches(s), want, "{s}");
    }
}

// Go fixture (tests/gocompat/cli_build_info_fixture_test.go.txt): the text
// and JSON of `veer version` for each build information of
// build_info_cases.json, and releaseVersionPattern on its strings. The
// Rust text has `rust:` where Go printed `go:` (docs/RIIR.md §5.1).
#[test]
fn build_info_output_matches_go_fixtures() {
    let cases: serde_json::Value = serde_json::from_str(include_str!("../../tests/fixtures/cli/build_info_cases.json")).unwrap();
    let results = include_str!("../../tests/fixtures/cli/build_info_results.jsonl");
    let mut infos = std::collections::BTreeMap::new();
    for case in cases["cases"].as_array().unwrap() {
        let mut info = VeerBuildInformation::default();
        json::unmarshal(case["info"].to_string().as_bytes(), &mut info).unwrap();
        infos.insert(case["name"].as_str().unwrap().to_string(), info);
    }
    let (mut texts, mut patterns) = (0, 0);
    for line in results.lines().filter(|l| !l.is_empty()) {
        let want: serde_json::Value = serde_json::from_str(line).unwrap();
        if let Some(pattern) = want["pattern"].as_str() {
            assert_eq!(release_version_pattern_matches(pattern), want["match"].as_bool().unwrap(), "pattern {pattern:?}");
            patterns += 1;
            continue;
        }
        let name = want["name"].as_str().unwrap();
        let info = &infos[name];
        let mut text = Vec::new();
        write_veer_build_info(&mut text, info);
        let text = String::from_utf8(text).unwrap().replace("\n  rust:           ", "\n  go:             ");
        assert_eq!(text, want["text"].as_str().unwrap(), "{name}: text");
        let mut js = Vec::new();
        let mut encoder = Encoder::new(&mut js);
        encoder.set_indent("", "  ");
        encoder.encode(info).unwrap();
        assert_eq!(String::from_utf8(js).unwrap(), want["json"].as_str().unwrap(), "{name}: JSON");
        texts += 1;
    }
    assert_eq!((texts, patterns), (infos.len(), cases["patterns"].as_array().unwrap().len()), "every case has a Go result");
}
