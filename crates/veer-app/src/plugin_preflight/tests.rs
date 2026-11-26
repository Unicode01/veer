//! Ports of plugin_preflight_test.go. The cases that scan a plugins
//! directory need the catalog loader (3c-3) and are ignored until it
//! lands; classification, the raw control script, the paths where plugins
//! do not run and the text report run now.

use super::*;
use crate::db::test_support::TempDir;
use crate::model::{PluginControl, PluginManifest, PluginNativeLibrary, PluginNativeRegistration};

const SCRIPT_MANIFEST: &str = r#"{
  "api_version": "v1",
  "id": "old_js",
  "name": "Old JS",
  "version": "1.0.0",
  "kind": "control",
  "stability": "lab",
  "control": {"main": "control.js", "permissions": ["kv"]}
}"#;

fn write_install(config: &str, plugins: &[(&str, &str)]) -> TempDir {
    let dir = TempDir::new();
    if !config.is_empty() {
        std::fs::write(dir.0.join("config.json"), config).unwrap();
    }
    for (name, manifest) in plugins {
        let plugin_dir = dir.0.join("plugins").join(name);
        std::fs::create_dir_all(&plugin_dir).unwrap();
        std::fs::write(plugin_dir.join(PLUGIN_MANIFEST_FILE), manifest).unwrap();
        std::fs::write(plugin_dir.join("control.js"), "export function register() {}\n").unwrap();
    }
    dir
}

/// Unix only: its callers are.
#[cfg(unix)]
fn run(dir: &TempDir, json: bool) -> String {
    let mut args = vec!["--install-dir".to_string(), dir.0.to_string_lossy().into_owned()];
    if json {
        args.insert(0, "--json".to_string());
    }
    let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
    run_plugin_preflight_cli(&args, &mut stdout, &mut stderr).unwrap_or_else(|err| panic!("plugin preflight: {err:#} ({})", String::from_utf8_lossy(&stderr)));
    String::from_utf8(stdout).unwrap()
}

/// Unix only: `--install-dir` is made absolute with Unix rules.
#[cfg(unix)]
#[test]
#[ignore = "RIIR-NEEDS(3c-4): plugin_native_embedded_worker_exists (the blocked verdict checks for a shipped worker)"]
fn plugin_preflight_blocks_control_scripts() {
    let unloadable = SCRIPT_MANIFEST.replacen("\"v1\"", "\"v0\"", 1).replacen("old_js", "older_js", 1);
    let dir = write_install(r#"{"plugins_enabled": true}"#, &[("old_js", SCRIPT_MANIFEST), ("older_js", &unloadable)]);
    let mut report = PluginPreflightReport::default();
    json::unmarshal(run(&dir, true).as_bytes(), &mut report).unwrap();
    assert_eq!(report.verdict, PLUGIN_PREFLIGHT_BLOCKED);
    assert_eq!(report.plugins_dir, join_native(&dir.0.to_string_lossy(), "plugins"));
    for name in ["old_js", "older_js"] {
        let plugin = report.plugins.iter().find(|plugin| plugin.dir == name).unwrap();
        assert!(plugin.status == PLUGIN_PREFLIGHT_BLOCKED && plugin.problem == PLUGIN_PREFLIGHT_CONTROL_SCRIPT && plugin.id == name && plugin.version == "1.0.0", "{plugin:?}");
    }
}

#[test]
fn plugin_preflight_skips_when_plugins_do_not_run() {
    for config in ["", r#"{"plugins_enabled": false}"#, r#"{"web_port": 8080}"#] {
        let dir = write_install(config, &[("old_js", SCRIPT_MANIFEST)]);
        let root = dir.0.to_string_lossy().into_owned();
        let report = inspect_plugin_preflight(&root, &join_native(&root, "config.json")).unwrap();
        assert!(report.verdict == PLUGIN_PREFLIGHT_OK && report.plugins.is_empty() && !report.notes.is_empty(), "{config:?}: {report:?}");
    }
}

/// The CLI's text and JSON output (`--install-dir` is made absolute with
/// Unix rules by kernel_helper_cli_install_dir).
#[cfg(unix)]
#[test]
fn plugin_preflight_cli_output() {
    let dir = write_install(r#"{"plugins_enabled": false}"#, &[]);
    let text = run(&dir, false);
    let config = join_native(&dir.0.to_string_lossy(), "config.json");
    let plugins = join_native(&dir.0.to_string_lossy(), "plugins");
    assert_eq!(
        text,
        format!(
            "config:   {config} (plugins_enabled off, plugins_dir {plugins})\nnote:     plugins_enabled is off; installed plugins do not run\nverdict:  ok - every installed plugin can run on this version\n"
        )
    );
    let json_text = run(&dir, true);
    assert!(json_text.starts_with("{\n  \"verdict\": \"ok\",\n  \"config\": "), "{json_text}");
    assert!(json_text.ends_with("  \"worker\": false,\n  \"notes\": [\n    \"plugins_enabled is off; installed plugins do not run\"\n  ],\n  \"plugins\": []\n}\n"), "{json_text}");
}

/// Unix only: `--install-dir` is made absolute with Unix rules.
#[cfg(unix)]
#[test]
#[ignore = "RIIR-NEEDS(3c-4): plugin_native_embedded_worker_exists (the blocked verdict checks for a shipped worker)"]
fn plugin_preflight_absolute_plugins_dir() {
    let plugins = write_install("", &[("old_js", SCRIPT_MANIFEST)]);
    let plugins_dir = join_native(&plugins.0.to_string_lossy(), "plugins");
    let config = json::marshal_string(&json::GoValue::Object(
        [("plugins_enabled".to_string(), json::GoValue::Bool(true)), ("plugins_dir".to_string(), json::GoValue::String(plugins_dir.clone()))].into_iter().collect(),
    ))
    .unwrap();
    let dir = write_install(&config, &[]);
    let mut report = PluginPreflightReport::default();
    json::unmarshal(run(&dir, true).as_bytes(), &mut report).unwrap();
    assert!(report.verdict == PLUGIN_PREFLIGHT_BLOCKED && report.plugins_dir == plugins_dir, "{report:?}");
}

#[test]
fn classify_plugin_preflight_native_plugins() {
    let native = |library_path: &str| {
        let mut plugin = LoadedPlugin::from_manifest(PluginManifest {
            id: "wan_core".into(),
            version: "1.8.0".into(),
            control: Some(Box::new(PluginControl {
                library: [
                    ("x86_64-linux-gnu".to_string(), PluginNativeLibrary { path: "lib/x86_64-linux-gnu/libwan_core.so".into(), ..Default::default() }),
                    ("aarch64-linux-musl".to_string(), PluginNativeLibrary { path: "lib/aarch64-linux-musl/libwan_core.so".into(), ..Default::default() }),
                ]
                .into_iter()
                .collect(),
                ..Default::default()
            })),
            ..Default::default()
        });
        plugin.source = "wan_core".into();
        plugin.root_dir = "/x".into();
        plugin.native_library_path = library_path.into();
        plugin
    };
    let mut declarative = LoadedPlugin::from_manifest(PluginManifest {
        id: "ui_only".into(),
        control: Some(Box::new(PluginControl { register: Some(Box::new(PluginNativeRegistration::default())), ..Default::default() })),
        ..Default::default()
    });
    declarative.root_dir = "/x".into();
    let mut broken = native("");
    broken.status = PLUGIN_STATUS_ERROR.into();
    broken.error = "requires wan_core >= 2".into();
    let mut pipeline_only = LoadedPlugin::from_manifest(PluginManifest { id: "pipeline_only".into(), ..Default::default() });
    pipeline_only.root_dir = "/x".into();
    let cases = [
        ("runs", native("/x/lib/libwan_core.so"), true, PLUGIN_PREFLIGHT_OK, ""),
        ("no worker", native("/x/lib/libwan_core.so"), false, PLUGIN_PREFLIGHT_BLOCKED, PLUGIN_PREFLIGHT_NO_WORKER),
        ("no build for this host", native(""), true, PLUGIN_PREFLIGHT_BLOCKED, PLUGIN_PREFLIGHT_NO_LIBRARY),
        ("declarative plugins need no worker", declarative, false, PLUGIN_PREFLIGHT_OK, ""),
        ("no control at all", pipeline_only, false, PLUGIN_PREFLIGHT_OK, ""),
        ("catalog errors only warn", broken, true, PLUGIN_PREFLIGHT_WARNING, PLUGIN_PREFLIGHT_CATALOG_ERROR),
    ];
    for (name, plugin, worker, status, problem) in cases {
        let got = classify_plugin_preflight(&plugin, "/plugins", "x86_64-linux-musl", worker);
        assert!(got.status == status && got.problem == problem, "{name}: {got:?}");
        if problem == PLUGIN_PREFLIGHT_NO_LIBRARY {
            assert_eq!(got.reason, "no library build for x86_64-linux-musl (builds: aarch64-linux-musl, x86_64-linux-gnu)");
        }
    }
}

#[test]
fn raw_control_script_and_text_report() {
    let dir = write_install("", &[("old_js", SCRIPT_MANIFEST), ("nameless", r#"{"version":"2.0.0","control":{"main":"c.js"}}"#), ("native", r#"{"id":"n","control":{"library":{}}}"#)]);
    let plugins = join_native(&dir.0.to_string_lossy(), "plugins");
    assert_eq!(plugin_preflight_raw_control_script(&join_native(&plugins, "old_js")), Some(("old_js".into(), "1.0.0".into(), "control.js".into())));
    assert_eq!(plugin_preflight_raw_control_script(&join_native(&plugins, "nameless")), Some(("nameless".into(), "2.0.0".into(), "c.js".into())));
    assert_eq!(plugin_preflight_raw_control_script(&join_native(&plugins, "native")), None);
    let mut unloaded = LoadedPlugin { source: "old_js".into(), status: PLUGIN_STATUS_ERROR.into(), ..Default::default() };
    unloaded.plugin_manifest_id = "invalid-1".into();
    let entry = classify_plugin_preflight(&unloaded, &plugins, "", true);
    assert!(entry.status == PLUGIN_PREFLIGHT_BLOCKED && entry.id == "old_js" && entry.version == "1.0.0", "{entry:?}");

    let report = PluginPreflightReport {
        verdict: PLUGIN_PREFLIGHT_BLOCKED.into(),
        config: "/opt/veer/config.json".into(),
        plugins_enabled: true,
        plugins_dir: "/opt/veer/plugins".into(),
        plugins: vec![
            entry,
            PluginPreflightPlugin { id: "ok_one".into(), status: PLUGIN_PREFLIGHT_OK.into(), ..Default::default() },
        ]
        .into(),
        ..Default::default()
    };
    let mut out = Vec::new();
    write_plugin_preflight_report(&mut out, &report);
    assert_eq!(
        String::from_utf8(out).unwrap(),
        "config:   /opt/veer/config.json (plugins_enabled on, plugins_dir /opt/veer/plugins)\nworker:   none (host unsupported platform)\n  BLOCKED   old_js 1.0.0: control script control.js: this version runs native plugin libraries only\n  ok        ok_one\nverdict:  blocked - 1 installed plugin(s) cannot run on this version\n"
    );
}
