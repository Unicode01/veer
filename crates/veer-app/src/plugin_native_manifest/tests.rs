//! Ports of plugin_native_test.go: TestNativePluginManifestValidation, and
//! of TestNativePluginManifestRegistersSurface and
//! TestNativePluginLibraryHashIsVerified the parts that are this module's
//! (registration conditions and library verification; the catalog load is
//! 3c-3's, the registration 3c-2's).

use super::*;
use crate::db::test_support::TempDir;
use crate::model::PluginManifest;
use crate::plugin_manifest::{normalize_plugin_control, normalize_plugin_manifest, unmarshal_plugin_manifest};

fn native_plugin(root: &str, control: &str) -> LoadedPlugin {
    let mut manifest = unmarshal_plugin_manifest(
        format!(r#"{{"api_version":"v1","id":"native_test","name":"Native Test","version":"1.0.0","kind":"control","stability":"lab","control":{control}}}"#).as_bytes(),
    )
    .unwrap();
    normalize_plugin_manifest(&mut manifest).unwrap();
    let mut plugin = LoadedPlugin::from_manifest(manifest);
    plugin.root_dir = root.to_string();
    plugin
}

#[test]
fn native_plugin_manifest_validation() {
    let cases = [
        ("main and library", r#"{"main": "control.js", "library": {"x86_64-linux-gnu": {"path": "lib/x.so"}}}"#),
        ("unknown target", r#"{"library": {"riscv64-linux-gnu": {"path": "lib/x.so"}}}"#),
        ("bad worker", r#"{"library": {"x86_64-linux-gnu": {"path": "lib/x.so"}}, "worker": "Bad Name"}"#),
        ("bad when", r#"{"library": {"x86_64-linux-gnu": {"path": "lib/x.so"}}, "register": {"actions": [{"id": "a", "when": {}}]}}"#),
        ("escaping path", r#"{"library": {"x86_64-linux-gnu": {"path": "../x.so"}}}"#),
        ("register on js", r#"{"main": "control.js", "register": {"capabilities": ["wan"]}}"#),
    ];
    for (name, control) in cases {
        let mut decoder = veer_gocompat::json::Decoder::new(control.as_bytes());
        decoder.disallow_unknown_fields();
        let mut parsed = PluginControl::default();
        decoder.decode(&mut parsed).unwrap_or_else(|err| panic!("{name}: decode: {err}"));
        assert!(normalize_plugin_control(&mut parsed).is_err(), "{name}: normalize succeeded");
    }
}

#[test]
fn register_entries_decode_like_go() {
    let decode = |raw: &str| decode_plugin_native_register_entry(&RawJson::new(raw.as_bytes().to_vec()));
    let (entry, condition) = decode(r#"{"id":"a","n":5,"f":1.5,"e":1e3,"nested":{"x":[2,"y"]},"when":{"feature":" f ","not_feature":"g"}}"#).unwrap();
    assert_eq!(json::marshal_string(&GoValue::Object(entry)).unwrap(), r#"{"e":1000,"f":1.5,"id":"a","n":5,"nested":{"x":[2,"y"]}}"#);
    let condition = condition.unwrap();
    assert_eq!((condition.feature.as_str(), condition.not_feature.as_str()), ("f", "g"));
    for (raw, want) in [
        ("[1]", "entry must be a JSON object: json: cannot unmarshal array into Go value of type map[string]interface {}"),
        ("null", "entry must be a JSON object"),
        (r#"{"a":1,"a":2}"#, "JSON object contains duplicate key \"a\""),
        (r#"{"when":{"bogus":1}}"#, "when: json: unknown field \"bogus\""),
        (r#"{"when":"x"}"#, "when: json: cannot unmarshal string into Go value of type app.pluginNativeRegisterCondition"),
        (r#"{"when":{"feature":" "}}"#, "when needs feature, not_feature or both"),
    ] {
        assert_eq!(format!("{:#}", decode(raw).unwrap_err()), want, "{raw}");
    }
}

#[test]
fn native_registration_follows_feature_conditions() {
    let plugin = native_plugin(
        "",
        r#"{
    "library": {"x86_64-linux-gnu": {"path": "lib/libnative_surface.so"}},
    "permissions": ["kv", "plugin.register", "resource", "event"],
    "register": {
      "capabilities": ["wan"],
      "resources": [{"id": "sessions", "methods": ["list", "get"]}],
      "actions": [
        {"id": "apply", "runtime_update": "runtime_apply"},
        {"id": "status", "runtime_update": "runtime_query", "when": {"feature": "no.such.feature"}},
        {"id": "fallback", "runtime_update": "runtime_query", "when": {"not_feature": "no.such.feature"}},
        {"id": "both", "runtime_update": "runtime_query", "when": {"feature": "control.native.v1", "not_feature": "no.such.feature"}},
        {"id": "neither", "runtime_update": "runtime_query", "when": {"feature": "control.native.v1", "not_feature": "control.native.v1"}}
      ]
    }
  }"#,
    );
    assert!(plugin_uses_native_control(&plugin));
    assert!(!plugin_native_declarative_only(&plugin));
    let available: Vec<String> = crate::plugin_compatibility::PLUGIN_RUNTIME_FEATURES.iter().map(|f| f.to_string()).collect();
    let calls = plugin_native_register_calls(&plugin, &available).unwrap();
    let summary: Vec<String> = calls
        .iter()
        .map(|call| match call.args[0].get("id").and_then(GoValue::as_str) {
            Some(id) => format!("{}:{id}", call.method),
            None => call.method.clone(),
        })
        .collect();
    assert_eq!(summary, ["plugin.capabilities", "plugin.resource:sessions", "plugin.action:apply", "plugin.action:fallback", "plugin.action:both"]);
    assert!(!plugin_native_registration_follows_changing_features(plugin.control().unwrap().register.as_deref()));
    let follows = native_plugin("", r#"{"register":{"ebpf_objects":[{"id":"o","path":"a.o","when":{"not_feature":"dataplane.kfuncs.wan.v1"}}]}}"#);
    assert!(plugin_native_declarative_only(&follows));
    assert!(plugin_native_registration_follows_changing_features(follows.control().unwrap().register.as_deref()));
}

#[test]
fn library_builds_are_verified_and_selected() {
    let dir = TempDir::new();
    std::fs::create_dir_all(dir.0.join("lib")).unwrap();
    std::fs::write(dir.0.join("lib/libgnu.so"), b"gnu build").unwrap();
    std::fs::write(dir.0.join("web.html"), b"<html>").unwrap();
    std::fs::write(dir.0.join("plugin.json"), b"{}").unwrap();
    let root = dir.0.to_string_lossy().into_owned();
    let control = r#"{"library": {"x86_64-linux-gnu": {"path": "lib/libgnu.so"}, "aarch64-linux-musl": {"path": "lib/libmusl.so"}},
        "register": {"ebpf_objects": [{"id": "o", "path": "web.html"}, {"id": "v", "variants": []}], "ui": {"static_dir": ".", "entry": "web.html"}}}"#;
    let mut plugin = native_plugin(&root, control);
    resolve_plugin_native_control_for(&mut plugin, "x86_64-linux-gnu").unwrap();
    let gnu = sha256_hex(b"gnu build");
    assert_eq!(plugin.native_library_sha256, gnu);
    assert!(plugin.native_library_path.ends_with("libgnu.so"), "{}", plugin.native_library_path);
    assert_eq!(plugin.control_main_path, join_native(&root, "plugin.json"));
    let want = sha256_hex(format!("aarch64-linux-musl=missing;x86_64-linux-gnu={gnu}").as_bytes());
    assert_eq!(plugin.control().unwrap().resolved_sha256, want);

    let calls = plugin_native_register_calls(&plugin, &[]).unwrap();
    let html = sha256_hex(b"<html>");
    assert_eq!(calls[0].args[0].get("sha256").and_then(GoValue::as_str), Some(html.as_str()));
    assert!(calls[1].args[0].get("sha256").is_none(), "an object with variants got a digest");
    assert_eq!(calls[2].method, "ui.register");
    assert_eq!(calls[2].args[0].get("sha256").and_then(GoValue::as_str), Some(html.as_str()));

    let mut other_host = native_plugin(&root, control);
    resolve_plugin_native_control_for(&mut other_host, "aarch64-linux-musl").unwrap();
    assert!(other_host.native_library_path.is_empty() && other_host.native_library_sha256.is_empty());

    let mismatch = native_plugin(&root, &format!(r#"{{"library": {{"x86_64-linux-gnu": {{"path": "lib/libgnu.so", "sha256": "{}"}}}}}}"#, "0".repeat(64)));
    let mut mismatch = mismatch;
    assert_eq!(format!("{:#}", resolve_plugin_native_control_for(&mut mismatch, "").unwrap_err()), "library x86_64-linux-gnu sha256 mismatch");

    let mut declarative = LoadedPlugin::from_manifest(PluginManifest {
        control: Some(Box::new(PluginControl { register: Some(Box::default()), ..Default::default() })),
        ..Default::default()
    });
    declarative.root_dir = root.clone();
    resolve_plugin_native_control_for(&mut declarative, "x86_64-linux-gnu").unwrap();
    assert_eq!(declarative.control().unwrap().resolved_sha256, sha256_hex(b""));
}

#[test]
fn host_triple_shape() {
    let triple = detect_plugin_native_host_triple();
    if cfg!(target_os = "linux") && matches!(crate::host_summary::GOARCH, "amd64" | "arm64") {
        assert!(PLUGIN_NATIVE_TARGETS.contains(&triple.as_str()), "{triple}");
    } else {
        assert!(triple.is_empty());
    }
    assert!(plugin_changing_host_features_key().starts_with("kfuncs="));
}
