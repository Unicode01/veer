//! Port of plugin_developer_cli_test.go (the developer CLI tests; the
//! object and state map tests are in plugin_manifest and plugin_object).

use std::path::Path;

use veer_gocompat::json::GoValue;

use super::*;
use crate::db::test_support::TempDir as TestDir;
use crate::plugin_control_runtime::test_support::{test_sha256_hex, write_plugin_control_script, write_test_plugin};
use crate::plugin_package_cli::tests::{run_cli_err, run_cli_ok};

const SDK_HELPERS: &[u8] = include_bytes!("../../../../plugins/include/veer_plugin_helpers.h");
const SDK_CONTRACT: &[u8] = include_bytes!("../../../../sdk/plugin/api-contract.json");

fn path(dir: &Path, name: &str) -> String {
    dir.join(name).to_string_lossy().into_owned()
}

/// Go `pluginSDKCrateForTest`: a directory with a Cargo.toml (init only
/// checks that it is there).
fn sdk_crate(dir: &TestDir) -> String {
    let crate_dir = dir.0.join("sdk").join("native").join("rust").join("veer-plugin");
    std::fs::create_dir_all(&crate_dir).expect("sdk crate");
    std::fs::write(crate_dir.join("Cargo.toml"), "[package]\nname = \"veer-plugin\"\n").expect("Cargo.toml");
    crate_dir.to_string_lossy().into_owned()
}

fn sdk_include(dir: &TestDir) -> String {
    let include = dir.0.join("plugins").join("include");
    std::fs::create_dir_all(&include).expect("include");
    std::fs::write(include.join("veer_plugin_helpers.h"), SDK_HELPERS).expect("helpers");
    include.to_string_lossy().into_owned()
}

fn decode(data: &[u8]) -> std::collections::BTreeMap<String, GoValue> {
    veer_gocompat::json::from_slice(data).unwrap_or_else(|err| panic!("decode {}: {err}", String::from_utf8_lossy(data)))
}

fn lint_result(data: &[u8]) -> PluginDeveloperLintResult {
    veer_gocompat::json::from_slice(data).unwrap_or_else(|err| panic!("decode {}: {err}", String::from_utf8_lossy(data)))
}

/// Go TestPluginDeveloperCLIInitLintAndTest.
#[test]
fn init_lint_and_test() {
    let dir = TestDir::new();
    let crate_dir = sdk_crate(&dir);
    let target = path(&dir.0, "sample_control");
    let initialized = decode(&run_cli_ok(&["init", "--id", "sample_control", "--name", "Sample Control", "--directory", &target, "--sdk-crate", &crate_dir]));
    assert!(initialized["plugin_id"].as_str() == Some("sample_control") && initialized["kind"].as_str() == Some("control"), "init output = {initialized:?}");
    assert_eq!(initialized["next_commands"].as_array().map(Vec::len), Some(4), "init next commands");
    for name in [PLUGIN_MANIFEST_FILE, "Cargo.toml", &from_slash("src/lib.rs")] {
        assert!(Path::new(&target).join(name).is_file(), "generated {name}");
    }
    let manifest = crate::plugin_manifest::unmarshal_plugin_manifest(&std::fs::read(Path::new(&target).join(PLUGIN_MANIFEST_FILE)).expect("manifest")).expect("decode manifest");
    let compatibility = manifest.compatibility.as_deref().expect("compatibility");
    assert!(!compatibility.runtime.is_empty() && compatibility.control_apiabi == PLUGIN_CONTROL_API_ABI, "generated control compatibility = {compatibility:?}");
    for command in ["lint", "test"] {
        let checked = lint_result(&run_cli_ok(&[command, "--source", &target]));
        assert!(checked.plugin_id == "sample_control" && checked.compatible, "{command} result = {checked:?}");
        assert_eq!(checked.registration, command == "test", "{command} registration");
        if command == "test" {
            assert!(checked.registration_stable && checked.package_round_trip && checked.registration_digest.len() == 64, "{command} conformance result = {checked:?}");
        }
        assert!(checked.contract_sha256.len() == 64 && checked.control_apiabi == PLUGIN_CONTROL_API_ABI, "{command} SDK contract result = {checked:?}");
    }
    let text = String::from_utf8(run_cli_ok(&["test", "--source", &target, "--format", "text"])).expect("utf8");
    for expected in ["Plugin: sample_control 0.1.0", "PASS   manifest", "PASS   registration", "Control API ABI: 1"] {
        assert!(text.contains(expected), "text test output missing {expected:?}:\n{text}");
    }
    let lint_text = String::from_utf8(run_cli_ok(&["lint", "--source", &target, "--format", "text"])).expect("utf8");
    assert!(lint_text.contains("Runtime surface: not evaluated (run plugin test)") && !lint_text.contains("Surface: 0 object"), "lint text:\n{lint_text}");
    assert!(run_cli_err(&["test", "--source", &target, "--format", "yaml"]).contains("json or text"));
    assert!(run_cli_err(&["init", "--id", "sample_control", "--directory", &target, "--sdk-crate", &crate_dir]).contains("already exists"));
}

/// Go TestPluginDeveloperCLITestRejectsNondeterministicRegistration.
#[test]
fn test_rejects_nondeterministic_registration() {
    let dir = TestDir::new();
    write_test_plugin(&dir.0, "random_surface", r#"{
  "api_version":"v1","id":"random_surface","name":"Random Surface","version":"1.0.0","kind":"control","stability":"lab",
  "control":{"main":"control.js","permissions":["plugin.register"]}
}"#);
    write_plugin_control_script(&dir.0, "random_surface", "\nplugin.capabilities([\"random_\" + Math.random().toString(36).slice(2)]);\nexports.onReconcile = function () {};\n");
    let err = run_cli_err(&["test", "--source", &path(&dir.0, "random_surface")]);
    assert!(err.contains("not deterministic"), "nondeterministic registration error = {err}");
}

/// Go TestPluginDeveloperCLITestRequiresStableABI.
#[test]
fn test_requires_stable_abi() {
    let dir = TestDir::new();
    let control = "exports.onReconcile = function () {};";
    write_test_plugin(
        &dir.0,
        "stable_missing_abi",
        &format!(
            "{{\n  \"api_version\":\"v1\",\"id\":\"stable_missing_abi\",\"name\":\"Stable Missing ABI\",\"version\":\"1.0.0\",\"kind\":\"control\",\"stability\":\"stable\",\n  \"compatibility\":{{\"runtime\":\">=1.0.0 <2.0.0\"}},\n  \"control\":{{\"main\":\"control.js\",\"sha256\":\"{}\",\"permissions\":[]}}\n}}",
            test_sha256_hex(control)
        ),
    );
    write_plugin_control_script(&dir.0, "stable_missing_abi", control);
    let err = run_cli_err(&["test", "--source", &path(&dir.0, "stable_missing_abi")]);
    assert!(err.contains("control_api_abi=1"), "stable ABI error = {err}");
}

/// Go TestPluginDeveloperCLIInitPipelineCopiesSDK.
#[test]
fn init_pipeline_copies_sdk() {
    let dir = TestDir::new();
    let crate_dir = sdk_crate(&dir);
    let include = sdk_include(&dir);
    let target = path(&dir.0, "sample_pipeline");
    let initialized = decode(&run_cli_ok(&["init", "--id", "sample_pipeline", "--kind", "pipeline", "--directory", &target, "--sdk-include", &include, "--sdk-crate", &crate_dir]));
    let commands = initialized["next_commands"].as_array().expect("next commands");
    assert_eq!(commands.len(), 5, "pipeline init next commands = {commands:?}");
    let command: Vec<&str> = commands[3].as_array().expect("command").iter().filter_map(GoValue::as_str).collect();
    let command = command.join(" ");
    assert!(command.contains("--os linux") && command.contains("--kernel 6.6.0"), "pipeline test next command = {command}");
    for name in [PLUGIN_MANIFEST_FILE.to_string(), "Cargo.toml".to_string(), from_slash("src/lib.rs"), "main.bpf.c".to_string(), from_slash("include/veer_plugin_helpers.h")] {
        assert!(Path::new(&target).join(&name).is_file(), "generated {name}");
    }
    let checked = lint_result(&run_cli_ok(&["lint", "--source", &target, "--os", "linux", "--architecture", crate::host_summary::GOARCH]));
    assert_eq!(checked.plugin_id, "sample_pipeline");
}

/// Go TestPluginDeveloperCLIInitUI.
#[test]
fn init_ui() {
    let dir = TestDir::new();
    let crate_dir = sdk_crate(&dir);
    let target = path(&dir.0, "sample_ui");
    let initialized = decode(&run_cli_ok(&["init", "--id", "sample_ui", "--name", "Sample <UI>", "--kind", "ui", "--directory", &target, "--sdk-crate", &crate_dir]));
    assert!(initialized["plugin_id"].as_str() == Some("sample_ui") && initialized["kind"].as_str() == Some("ui"), "init output = {initialized:?}");
    for name in [PLUGIN_MANIFEST_FILE.to_string(), "Cargo.toml".to_string(), from_slash("src/lib.rs"), from_slash("ui/index.html")] {
        assert!(Path::new(&target).join(&name).is_file(), "generated {name}");
    }
    let manifest = crate::plugin_manifest::unmarshal_plugin_manifest(&std::fs::read(Path::new(&target).join(PLUGIN_MANIFEST_FILE)).expect("manifest")).expect("decode");
    let control = manifest.control.as_deref().expect("control");
    assert!(
        manifest.kind == "ui" && control.permissions.join(",") == "plugin.register,resource,timer,ui" && control.register.as_ref().is_some_and(|register| !register.ui.as_bytes().is_empty()),
        "generated UI manifest = {manifest:?}"
    );
    let ui = String::from_utf8(std::fs::read(Path::new(&target).join("ui").join("index.html")).expect("ui")).expect("utf8");
    assert!(!ui.contains("<title>Sample <UI></title>") && ui.contains("<title>Sample &lt;UI&gt;</title>"), "generated UI title is not HTML-escaped:\n{ui}");
    for command in ["lint", "test"] {
        let checked = lint_result(&run_cli_ok(&[command, "--source", &target]));
        assert!(checked.plugin_id == "sample_ui" && checked.kind == "ui" && checked.compatible, "{command} result = {checked:?}");
        if command == "test" {
            assert!(checked.registration, "{command} did not exercise UI registration: {checked:?}");
        }
    }
}

const GUIDE: &str = include_str!("../../../../docs/PLUGIN-AI.md");

/// The code block of the guide that follows the line `heading`.
fn guide_block(heading: &str) -> String {
    let guide = GUIDE.replace('\r', "");
    let after = guide.split_once(&format!("\n{heading}\n\n```")).unwrap_or_else(|| panic!("docs/PLUGIN-AI.md has no block {heading:?}")).1;
    let (_, code) = after.split_once('\n').expect("the line of the language");
    code.split_once("\n```\n").expect("the end of the block").0.to_string() + "\n"
}

/// docs/PLUGIN-AI.md prints what `plugin init --id demo --name Demo --kind
/// ui` writes. When this fails, copy the changed file into the page.
#[test]
fn guide_prints_the_ui_scaffold() {
    let (manifest, sources) = plugin_developer_scaffold("demo", "Demo", "ui", "/path/to/veer-plugin-sdk/sdk/native/rust/veer-plugin");
    let names: Vec<&str> = sources.iter().map(|(name, _)| name.as_str()).collect();
    assert_eq!(names, ["Cargo.toml", "src/lib.rs", "ui/index.html"], "a new file belongs in the guide as well");
    for (name, contents) in &sources {
        assert_eq!(&guide_block(&format!("`{name}`:")), contents, "{name} in docs/PLUGIN-AI.md");
    }
    // The page shows the manifest in a shorter layout.
    let written = veer_gocompat::json::marshal(&manifest).expect("encode");
    assert_eq!(decode(guide_block("`plugin.json`:").as_bytes()), decode(&written), "plugin.json in docs/PLUGIN-AI.md");
}

/// The host methods the guide names exist, and its table gives their
/// permissions.
#[test]
fn guide_names_methods_of_the_contract() {
    let contract = current_plugin_sdk_api_contract();
    let methods: std::collections::BTreeMap<&str, Vec<&str>> = contract
        .control
        .capabilities
        .iter()
        .map(|capability| (capability.method.as_str(), capability.permissions.iter().chain(capability.any_permissions.iter()).map(String::as_str).collect()))
        .collect();
    let either: std::collections::BTreeSet<&str> = contract.control.capabilities.iter().filter(|capability| !capability.any_permissions.is_empty()).map(|capability| capability.method.as_str()).collect();
    let permissions: std::collections::BTreeSet<&str> = methods.values().flatten().copied().collect();
    let families: std::collections::BTreeSet<&str> = methods.keys().filter_map(|method| method.split_once('.')).map(|(family, _)| family).collect();
    // Names with the prefix of a method family that are something else.
    let others = ["net.link", "net.addr", "ui.resources", "ui.actions", "ui.navigate", "ui.navigate.v1", "timer.name", "timer.payload", "worker.name", "plugin.json", "plugin.demo.changed"];
    let mut rows = 0;
    for line in GUIDE.lines() {
        for (index, code) in line.split('`').enumerate() {
            let name = code.trim_end_matches('*');
            let known = methods.contains_key(name) || permissions.contains(name) || others.contains(&name) || (name != code && methods.keys().any(|method| method.starts_with(name)));
            let is_name = name.split_once('.').is_some_and(|(family, rest)| families.contains(family) && rest.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_'));
            assert!(index % 2 == 0 || !is_name || known, "docs/PLUGIN-AI.md names {code:?}, which is no method or permission");
        }
        // | `method` | `permission` | arguments and result |
        let cells: Vec<&str> = line.split(" | ").map(|cell| cell.trim_matches(['|', ' ', '`'])).collect();
        if let [method, permission, _, ..] = cells[..] {
            if let Some(wanted) = methods.get(method) {
                let wanted = wanted.join(if either.contains(method) { " or " } else { ", " });
                assert_eq!(wanted, permission.replace('`', ""), "the permission of {method} in docs/PLUGIN-AI.md");
                rows += 1;
            }
        }
    }
    assert!(rows >= 15, "the table of host calls was not found: {rows} rows");
}

/// The names in backticks of `text`.
fn names_in(text: &str) -> std::collections::BTreeSet<&str> {
    text.split('`').skip(1).step_by(2).collect()
}

/// The guide lists every field of a manifest: the host refuses all others.
#[test]
fn guide_lists_the_fields_of_the_manifest() {
    let guide = GUIDE.replace('\r', "");
    let line = |start: &str| guide.lines().find_map(|line| line.strip_prefix(start)).unwrap_or_else(|| panic!("docs/PLUGIN-AI.md has no line {start:?}"));
    let top = names_in(line("  - top level: "));
    for field in crate::plugin_manifest::PLUGIN_MANIFEST_STATIC_FIELDS {
        assert!(top.contains(field), "docs/PLUGIN-AI.md does not list the manifest field {field}");
    }
    // What only a plugin without a library had, and what the host fills in.
    let not_for_plugins = ["main", "sha256", "resolved_sha256"];
    let control = crate::model::PluginControl::JSON_FIELDS.iter().copied().filter(|field| !not_for_plugins.contains(field)).collect();
    assert_eq!(names_in(line("  - `control`: ")), control, "the fields of control in docs/PLUGIN-AI.md");
    let register = crate::model::PluginNativeRegistration::JSON_FIELDS.iter().copied().collect();
    assert_eq!(names_in(line("  - `control.register`: ")), register, "the fields of control.register in docs/PLUGIN-AI.md");
}

/// Go TestPluginContractCLIExportsAndChecksCanonicalContract.
#[test]
fn contract_exports_and_checks_canonical_contract() {
    let output = run_cli_ok(&["contract"]);
    let contract = decode_plugin_sdk_api_contract(&output).expect("decode contract");
    assert!(contract.version == crate::plugin_sdk_contract::PLUGIN_SDK_CONTRACT_VERSION && contract.runtime.control_apiabi == PLUGIN_CONTROL_API_ABI);
    let dir = TestDir::new();
    let repo_contract = path(&dir.0, "repo-api-contract.json");
    std::fs::write(&repo_contract, SDK_CONTRACT).expect("contract");
    let checked: PluginContractCLIResult = veer_gocompat::json::from_slice(&run_cli_ok(&["contract", "--check", &repo_contract])).expect("decode");
    assert!(checked.status == "compatible" && checked.control_apiabi == PLUGIN_CONTROL_API_ABI && checked.sha256.len() == 64, "contract check = {checked:?}");
    let target = path(&dir.0, "api-contract.json");
    let written: PluginContractCLIResult = veer_gocompat::json::from_slice(&run_cli_ok(&["contract", "--output", &target])).expect("decode");
    assert!(written.status == "written" && written.path == target, "contract write = {written:?}");
    assert!(run_cli_err(&["contract", "--output", &target]).contains("already exists"));
    assert!(!run_cli_ok(&["contract", "--output", &target, "--force"]).is_empty());
    let mut mismatched = current_plugin_sdk_api_contract();
    mismatched.runtime.control_apiabi += 1;
    let (mismatch_data, _) = encode_plugin_sdk_api_contract(&mismatched, true).expect("encode");
    let mismatch_path = path(&dir.0, "mismatch.json");
    std::fs::write(&mismatch_path, mismatch_data).expect("write");
    assert!(run_cli_err(&["contract", "--check", &mismatch_path]).contains("contract mismatch"));
}

/// Go TestPluginBuildArchitectureAndFlagValidation.
#[test]
fn build_architecture_and_flag_validation() {
    assert_eq!(parse_plugin_build_architectures("x86_64,aarch64,armv7,amd64").expect("parse").join(","), "amd64,arm64,arm");
    assert!(parse_plugin_build_architectures("mips64").is_err());
    validate_plugin_build_extra_flags(&["-O3".to_string(), "-DVALUE=1".to_string()]).expect("safe cflags");
    for value in ["-o", "-oevil.o", "--target=mips", "@args.txt"] {
        assert!(validate_plugin_build_extra_flags(&[value.to_string()]).is_err(), "managed cflag {value} was accepted");
    }
}

/// `veer plugin build` with clang, when it is installed (Go's tests have no
/// clang case; this builds the pipeline scaffold's object).
#[test]
fn build_pipeline_object_with_clang() {
    if veer_sys::cmdexec::look_path("clang").is_none() {
        eprintln!("clang not found; skipping");
        return;
    }
    let dir = TestDir::new();
    let crate_dir = sdk_crate(&dir);
    let include = sdk_include(&dir);
    let target = path(&dir.0, "built_pipeline");
    run_cli_ok(&["init", "--id", "built_pipeline", "--kind", "pipeline", "--directory", &target, "--sdk-include", &include, "--sdk-crate", &crate_dir]);
    let result: PluginBuildResult = veer_gocompat::json::from_slice(&run_cli_ok(&["build", "--source", &target, "--architectures", "amd64"])).expect("decode");
    assert!(result.objects.len() == 1 && result.objects[0].variants.len() == 1 && result.objects[0].variants[0].programs >= 1, "build result = {result:?}");
    assert!(run_cli_err(&["build", "--source", &target, "--architectures", "amd64"]).contains("output already exists"));
}
