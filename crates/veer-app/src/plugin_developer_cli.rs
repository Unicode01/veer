//! Port of internal/app/plugin_developer_cli.go: `veer plugin contract`
//! (the SDK contract a plugin builds against), `init` (a native plugin
//! scaffold: manifest, Rust crate, eBPF source or UI page), `lint` and
//! `test` (manifest, compatibility with a target, and for `test` the
//! conformance ABI, deterministic registration and a package round trip)
//! and `build` (clang for the plugin's `*.bpf.c` objects per
//! architecture).

use std::io::Write;

use anyhow::{anyhow, Result};
use veer_gocompat::flag::{FlagSet, Value};
use veer_gocompat::json::{GoMap, GoSlice, GoValue, RawJson};

use crate::config::go_trim_space;
use crate::model::{
    Config, LoadedPlugin, PluginBuildObject, PluginBuildResult, PluginBuildVariant, PluginCompatibility, PluginContractCLIResult, PluginControl,
    PluginDeveloperCheckResult, PluginDeveloperLintResult, PluginManifest, PluginNativeLibrary, PluginNativeRegistration,
};
use crate::plugin_compatibility::{check_plugin_compatibility, current_plugin_host_environment};
use crate::plugin_control_runtime::pending::{filepath_abs, filepath_is_abs, filepath_join};
use crate::plugin_manifest::normalize_plugin_object_architecture;
use crate::plugin_native_manifest::{PLUGIN_NATIVE_CONTROL_FEATURE, PLUGIN_NATIVE_TARGETS};
use crate::plugin_package_cli::{pack_plugin_directory, parse_flags, write_plugin_package_cli_json, TempDir};
use crate::plugin_package_stage::{path_base, plugin_runtime_surface_digest, plugin_runtime_surface_from_loaded, register_plugin_package_candidate};
use crate::plugin_package_trust::path_error;
use crate::plugin_package_types::PLUGIN_PACKAGE_MAX_ENTRY_BYTES;
use crate::plugin_paths::path_within_root;
use crate::plugin_runtime::{
    plugin_id_matches, plugin_token_matches, PLUGIN_API_VERSION_V1, PLUGIN_CONTROL_API_ABI, PLUGIN_ID_PATTERN, PLUGIN_MANIFEST_FILE, PLUGIN_OBJECT_MAX_SIZE,
    PLUGIN_SANDBOX_LEVEL_NONE, PLUGIN_STABILITY_LAB, PLUGIN_STABILITY_STABLE, PLUGIN_STATUS_ACTIVE, PLUGIN_TC_PIPELINE_ABI,
};
use crate::plugin_sdk_contract::{current_plugin_sdk_api_contract, decode_plugin_sdk_api_contract, encode_plugin_sdk_api_contract};

/// Go `pluginBuildSourceMaxBytes`.
pub const PLUGIN_BUILD_SOURCE_MAX_BYTES: i64 = 4 << 20;

/// Go `pluginCLIStringList`: a repeatable flag.
#[derive(Debug, Clone, Default)]
pub struct PluginCliStringList(pub Vec<String>);

impl Value for PluginCliStringList {
    fn string(&self) -> String {
        self.0.join(",")
    }
    fn set(&mut self, value: &str) -> std::result::Result<(), String> {
        let value = go_trim_space(value);
        if value.is_empty() || value.contains('\0') {
            return Err("value must not be empty".to_string());
        }
        self.0.push(value.to_string());
        Ok(())
    }
}

/// Go `runPluginContractCLI`.
pub fn run_plugin_contract_cli(args: &[String], stdout: &mut dyn Write, stderr: &mut dyn Write) -> Result<()> {
    let mut flags = FlagSet::new("plugin contract");
    flags.string("check", "", "verify a contract file against this Veer runtime");
    flags.string("output", "", "write the canonical contract to a file");
    flags.bool("force", false, "replace an existing regular output file");
    if !parse_flags(&mut flags, args, stderr)? {
        return Ok(());
    }
    let check_path = flags.get_string("check");
    let output_path = flags.get_string("output");
    let selected = [&check_path, &output_path].iter().filter(|value| !go_trim_space(value).is_empty()).count();
    if flags.narg() != 0 || selected > 1 {
        return Err(anyhow!("plugin contract accepts no positional arguments and only one of --check or --output"));
    }
    let contract = current_plugin_sdk_api_contract();
    let (pretty, digest) = encode_plugin_sdk_api_contract(&contract, true)?;
    let mut result = PluginContractCLIResult {
        status: "current".to_string(),
        version: contract.version,
        control_apiabi: contract.runtime.control_apiabi,
        sha256: digest.clone(),
        control_methods: contract.control_methods.len() as i64,
        path: String::new(),
    };
    let check = go_trim_space(&check_path);
    if !check.is_empty() {
        let path = filepath_abs(check)?;
        let data = read_plugin_developer_regular_file(&path, PLUGIN_PACKAGE_MAX_ENTRY_BYTES)?;
        let got = decode_plugin_sdk_api_contract(&data).map_err(|err| anyhow!("decode contract {path}: {err:#}"))?;
        let (got_canonical, got_digest) = encode_plugin_sdk_api_contract(&got, false)?;
        let (want_canonical, _) = encode_plugin_sdk_api_contract(&contract, false)?;
        if got_canonical != want_canonical {
            return Err(anyhow!("plugin SDK contract mismatch: file={got_digest} runtime={digest}"));
        }
        result.status = "compatible".to_string();
        result.path = path;
        return write_plugin_package_cli_json(stdout, &result);
    }
    let output = go_trim_space(&output_path);
    if !output.is_empty() {
        let path = filepath_abs(output)?;
        write_plugin_developer_file(&path, &pretty, flags.get_bool("force"))?;
        result.status = "written".to_string();
        result.path = path;
        return write_plugin_package_cli_json(stdout, &result);
    }
    stdout.write_all(&pretty)?;
    Ok(())
}

/// Go `runPluginInitCLI`.
pub fn run_plugin_init_cli(args: &[String], stdout: &mut dyn Write, stderr: &mut dyn Write) -> Result<()> {
    let mut flags = FlagSet::new("plugin init");
    flags.string("id", "", "plugin id");
    flags.string("name", "", "display name");
    flags.string("kind", "control", "control, pipeline or ui");
    flags.string("directory", "", "target directory");
    flags.string("sdk-include", "", "directory containing veer_plugin_helpers.h");
    flags.string("sdk-crate", "", "path of the veer-plugin Rust crate (sdk/native/rust/veer-plugin)");
    flags.bool("force", false, "replace generated files that already exist");
    if !parse_flags(&mut flags, args, stderr)? {
        return Ok(());
    }
    let force = flags.get_bool("force");
    let plugin_id = go_trim_space(&veer_gocompat::strings::to_lower(&flags.get_string("id"))).to_string();
    if flags.narg() != 0 || !plugin_id_matches(&plugin_id) {
        return Err(anyhow!("plugin init requires --id matching {PLUGIN_ID_PATTERN} and no positional arguments"));
    }
    let kind = go_trim_space(&veer_gocompat::strings::to_lower(&flags.get_string("kind"))).to_string();
    if kind != "control" && kind != "pipeline" && kind != "ui" {
        return Err(anyhow!("plugin init --kind must be control, pipeline or ui"));
    }
    let mut target = go_trim_space(&flags.get_string("directory")).to_string();
    if target.is_empty() {
        target = plugin_id.clone();
    }
    let abs_target = filepath_abs(&target)?;
    ensure_plugin_init_target(&abs_target)?;
    let mut display_name = go_trim_space(&flags.get_string("name")).to_string();
    if display_name.is_empty() {
        display_name = plugin_developer_display_name(&plugin_id);
    }
    let crate_dir = locate_plugin_sdk_crate(&flags.get_string("sdk-crate"))?;
    let (manifest, sources) = plugin_developer_scaffold(&plugin_id, &display_name, &kind, &crate_dir);
    let mut manifest_data = veer_gocompat::json::marshal_indent(&manifest, "", "  ").map_err(|err| anyhow!("{err}"))?;
    manifest_data.push(b'\n');
    let mut files: std::collections::BTreeMap<String, Vec<u8>> = std::collections::BTreeMap::new();
    files.insert(PLUGIN_MANIFEST_FILE.to_string(), manifest_data);
    for (relative, source) in sources {
        files.insert(from_slash(&relative), source.into_bytes());
    }
    if kind == "pipeline" {
        let include_dir = locate_plugin_sdk_include(&flags.get_string("sdk-include"))?;
        let helper = read_plugin_developer_regular_file(&filepath_join(&include_dir, "veer_plugin_helpers.h"), PLUGIN_OBJECT_MAX_SIZE)
            .map_err(|err| anyhow!("read plugin SDK helper: {err:#}"))?;
        files.insert(filepath_join("include", "veer_plugin_helpers.h"), helper);
    }
    // Go sorts the relative paths (with the platform's separators).
    let paths: Vec<String> = files.keys().cloned().collect();
    for relative in &paths {
        let path = filepath_join(&abs_target, relative);
        match std::fs::symlink_metadata(&path) {
            Ok(info) => {
                if !force || info.file_type().is_symlink() || !info.is_file() {
                    return Err(anyhow!("generated file already exists: {path}"));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(path_error("lstat", &path, err)),
        }
    }
    for relative in &paths {
        write_plugin_developer_file(&filepath_join(&abs_target, relative), &files[relative], force)?;
    }
    let mut next_commands: Vec<Vec<String>> = Vec::with_capacity(5);
    next_commands.push(vec!["cargo".into(), "test".into(), "--manifest-path".into(), filepath_join(&abs_target, "Cargo.toml")]);
    next_commands.push(vec!["bash".into(), filepath_join(&parent_dir(&parent_dir(&crate_dir)), "build-plugin.sh"), abs_target.clone()]);
    if kind == "pipeline" {
        next_commands.push(vec!["veer".into(), "plugin".into(), "build".into(), "--source".into(), abs_target.clone(), "--architectures".into(), "all".into()]);
        let mut target_architecture = normalize_plugin_object_architecture(crate::host_summary::GOARCH);
        if !matches!(target_architecture.as_str(), "amd64" | "arm64" | "arm") {
            target_architecture = "amd64".to_string();
        }
        next_commands.push(
            ["veer", "plugin", "test", "--source", &abs_target, "--os", "linux", "--architecture", &target_architecture, "--kernel", "6.6.0", "--format", "text"]
                .iter()
                .map(|s| s.to_string())
                .collect(),
        );
    } else {
        next_commands.push(["veer", "plugin", "test", "--source", &abs_target, "--format", "text"].iter().map(|s| s.to_string()).collect());
    }
    next_commands.push(["veer", "plugin", "pack", "--source", &abs_target].iter().map(|s| s.to_string()).collect());
    let strings = |values: &[String]| GoValue::Array(values.iter().map(|v| GoValue::String(v.clone())).collect());
    let mut result = std::collections::BTreeMap::new();
    result.insert("plugin_id".to_string(), GoValue::String(plugin_id));
    result.insert("kind".to_string(), GoValue::String(kind));
    result.insert("directory".to_string(), GoValue::String(abs_target));
    result.insert("files".to_string(), strings(&paths));
    result.insert("next_commands".to_string(), GoValue::Array(next_commands.iter().map(|command| strings(command)).collect()));
    write_plugin_package_cli_json(stdout, &GoValue::Object(result))
}

fn parent_dir(path: &str) -> String {
    let dir = std::path::Path::new(path).parent().map(|dir| dir.to_string_lossy().into_owned()).unwrap_or_default();
    if dir.is_empty() {
        ".".to_string()
    } else {
        dir
    }
}

/// Go `filepath.FromSlash`.
fn from_slash(path: &str) -> String {
    if cfg!(windows) {
        path.replace('/', "\\")
    } else {
        path.to_string()
    }
}

/// Go `filepath.ToSlash`.
fn to_slash(path: &str) -> String {
    if cfg!(windows) {
        path.replace('\\', "/")
    } else {
        path.to_string()
    }
}

/// Go `runPluginLintCLI` (`registration` for `veer plugin test`).
pub fn run_plugin_lint_cli(args: &[String], stdout: &mut dyn Write, stderr: &mut dyn Write, registration: bool) -> Result<()> {
    let name = if registration { "plugin test" } else { "plugin lint" };
    let mut flags = FlagSet::new(name);
    flags.string("source", "", "plugin source directory");
    flags.string("os", crate::host_summary::GOOS, "target operating system");
    flags.string("architecture", crate::host_summary::GOARCH, "target architecture");
    flags.string("kernel", "", "target kernel release");
    flags.string("format", "json", "output format: json or text");
    if !parse_flags(&mut flags, args, stderr)? {
        return Ok(());
    }
    let source = flags.get_string("source");
    if flags.narg() != 0 || go_trim_space(&source).is_empty() {
        return Err(anyhow!("{name} requires --source and no positional arguments"));
    }
    let format = plugin_developer_output_format(&flags.get_string("format"))?;
    let abs_source = filepath_abs(&source)?;
    validate_plugin_developer_source_root(&abs_source)?;
    let mut plugin = crate::plugin_runtime::load_plugin_from_dir(&abs_source, &path_base(&abs_source))?;
    if plugin.status != PLUGIN_STATUS_ACTIVE {
        return Err(anyhow!("plugin source is invalid: {}", plugin.error));
    }
    let mut environment = current_plugin_host_environment();
    environment.os = go_trim_space(&veer_gocompat::strings::to_lower(&flags.get_string("os"))).to_string();
    environment.arch = normalize_plugin_object_architecture(&flags.get_string("architecture"));
    let kernel = flags.get_string("kernel");
    if !go_trim_space(&kernel).is_empty() {
        environment.kernel_release = go_trim_space(&kernel).to_string();
    }
    if !plugin_token_matches(&environment.os) || !plugin_token_matches(&environment.arch) {
        return Err(anyhow!("target operating system or architecture is invalid"));
    }
    check_plugin_compatibility(&plugin, &environment).map_err(|err| anyhow!("plugin compatibility: {err:#}"))?;
    let check = |id: &str, detail: &str| PluginDeveloperCheckResult { id: id.to_string(), status: "passed".to_string(), detail: detail.to_string() };
    let mut checks = vec![check("manifest", ""), check("compatibility", &format!("{}/{}", environment.os, environment.arch))];
    let mut registration_digest = String::new();
    let mut registration_stable = false;
    let mut package_round_trip = false;
    if registration {
        validate_plugin_conformance_abi(&plugin)?;
        checks.push(check("abi", ""));
        plugin.object_architecture = environment.arch.clone();
        let validation_cfg = Config { plugins_enabled_setting: Some(Box::new(true)), plugins_min_sandbox_level: PLUGIN_SANDBOX_LEVEL_NONE.to_string(), ..Default::default() };
        let first = register_plugin_package_candidate(plugin.clone(), Some(&validation_cfg))?;
        let second = register_plugin_package_candidate(plugin.clone(), Some(&validation_cfg)).map_err(|err| anyhow!("repeat plugin registration: {err:#}"))?;
        let first_digest = plugin_runtime_surface_digest(&plugin_runtime_surface_from_loaded(&first));
        let second_digest = plugin_runtime_surface_digest(&plugin_runtime_surface_from_loaded(&second));
        if first_digest.is_empty() || first_digest != second_digest {
            return Err(anyhow!("plugin registration is not deterministic: first={first_digest} second={second_digest}"));
        }
        plugin = first;
        validate_plugin_conformance_abi(&plugin)?;
        registration_digest = first_digest.clone();
        registration_stable = true;
        checks.push(check("registration", ""));
        checks.push(check("registration_determinism", &first_digest));
        let temp_dir = TempDir::new("veer-plugin-conformance-*")?;
        pack_plugin_directory(&plugin, &filepath_join(&temp_dir.path, &format!("{}.tar.gz", plugin.id())), false).map_err(|err| anyhow!("plugin package round trip: {err:#}"))?;
        package_round_trip = true;
        checks.push(check("package_round_trip", ""));
    }
    let (_, contract_digest) = encode_plugin_sdk_api_contract(&current_plugin_sdk_api_contract(), false)?;
    let result = PluginDeveloperLintResult {
        plugin_id: plugin.id().to_string(),
        version: plugin.version().to_string(),
        kind: plugin.plugin_manifest__kind.clone(),
        stability: plugin.plugin_manifest__stability.clone(),
        control: plugin.control().is_some(),
        compatible: true,
        registration,
        registration_digest,
        registration_stable,
        package_round_trip,
        control_apiabi: PLUGIN_CONTROL_API_ABI,
        contract_sha256: contract_digest,
        object_count: plugin.objects.len() as i64,
        hook_count: plugin.hooks.len() as i64,
        resource_count: plugin.resources.len() as i64,
        action_count: plugin.actions.len() as i64,
        checks: GoSlice::from(checks),
    };
    write_plugin_developer_lint_result(stdout, &result, &format)
}

/// Go `pluginDeveloperOutputFormat`.
pub fn plugin_developer_output_format(value: &str) -> Result<String> {
    let format = go_trim_space(&veer_gocompat::strings::to_lower(value)).to_string();
    match format.as_str() {
        "json" | "text" => Ok(format),
        _ => Err(anyhow!("output format must be json or text")),
    }
}

/// Go `writePluginDeveloperLintResult`.
pub fn write_plugin_developer_lint_result(w: &mut dyn Write, result: &PluginDeveloperLintResult, format: &str) -> Result<()> {
    if format == "json" {
        return write_plugin_package_cli_json(w, result);
    }
    let mut out = format!("Plugin: {} {} ({}, {})\n", result.plugin_id, result.version, result.kind, result.stability);
    for check in result.checks.iter() {
        let mut status = check.status.to_uppercase();
        if status == "PASSED" {
            status = "PASS".to_string();
        }
        out.push_str(&format!("{status:<6} {}", check.id));
        if !check.detail.is_empty() {
            out.push_str(&format!(" - {}", check.detail));
        }
        out.push('\n');
    }
    if result.registration {
        out.push_str(&format!(
            "Surface: {} object(s), {} hook(s), {} resource(s), {} action(s)\n",
            result.object_count, result.hook_count, result.resource_count, result.action_count
        ));
    } else {
        out.push_str("Runtime surface: not evaluated (run plugin test)\n");
    }
    out.push_str(&format!("Control API ABI: {}\nContract SHA-256: {}\n", result.control_apiabi, result.contract_sha256));
    w.write_all(out.as_bytes())?;
    Ok(())
}

/// Go `validatePluginConformanceABI`: a stable plugin declares its runtime
/// and the ABIs it is built for.
pub fn validate_plugin_conformance_abi(plugin: &LoadedPlugin) -> Result<()> {
    if plugin.plugin_manifest__stability != PLUGIN_STABILITY_STABLE {
        return Ok(());
    }
    let compatibility = plugin.plugin_manifest__compatibility.as_deref().filter(|compat| !go_trim_space(&compat.runtime).is_empty());
    let Some(compatibility) = compatibility else {
        return Err(anyhow!("stable plugin {} must declare compatibility.runtime", plugin.id()));
    };
    if plugin.control().is_some() && compatibility.control_apiabi != PLUGIN_CONTROL_API_ABI {
        return Err(anyhow!("stable plugin {} must declare compatibility.control_api_abi={PLUGIN_CONTROL_API_ABI}", plugin.id()));
    }
    if (!plugin.objects.is_empty() || !plugin.hooks.is_empty()) && compatibility.tc_pipeline_abi != PLUGIN_TC_PIPELINE_ABI {
        return Err(anyhow!("stable dataplane plugin {} must declare compatibility.tc_pipeline_abi={PLUGIN_TC_PIPELINE_ABI}", plugin.id()));
    }
    Ok(())
}

/// Go `runPluginBuildCLI`.
pub fn run_plugin_build_cli(args: &[String], stdout: &mut dyn Write, stderr: &mut dyn Write) -> Result<()> {
    let mut flags = FlagSet::new("plugin build");
    flags.string("source", "", "plugin source directory");
    flags.string("output-dir", "build", "output directory relative to the plugin");
    flags.string("architectures", crate::host_summary::GOARCH, "comma-separated amd64,arm64,arm or all");
    flags.string("clang", "clang", "clang executable");
    flags.bool("force", false, "replace existing object files");
    flags.var(Box::new(PluginCliStringList::default()), "source-file", "relative .bpf.c source; repeatable");
    flags.var(Box::new(PluginCliStringList::default()), "include", "additional include directory; repeatable");
    flags.var(Box::new(PluginCliStringList::default()), "cflag", "additional clang argument; repeatable");
    if !parse_flags(&mut flags, args, stderr)? {
        return Ok(());
    }
    let list = |name: &str| flags.value::<PluginCliStringList>(name).map(|list| list.0.clone()).unwrap_or_default();
    let (source_files, include_dirs, extra_flags) = (list("source-file"), list("include"), list("cflag"));
    let source = flags.get_string("source");
    if flags.narg() != 0 || go_trim_space(&source).is_empty() {
        return Err(anyhow!("plugin build requires --source and no positional arguments"));
    }
    let abs_source = filepath_abs(&source)?;
    validate_plugin_developer_source_root(&abs_source)?;
    let plugin = crate::plugin_runtime::load_plugin_from_dir(&abs_source, &path_base(&abs_source))?;
    if plugin.status != PLUGIN_STATUS_ACTIVE {
        return Err(anyhow!("plugin source is invalid: {}", plugin.error));
    }
    let target_architectures = parse_plugin_build_architectures(&flags.get_string("architectures"))?;
    let output = flags.get_string("output-dir");
    let abs_output = plugin_developer_path_within_root(&abs_source, &output, "output directory", false)?;
    let sources = discover_plugin_build_sources(&abs_source, &abs_output, &source_files)?;
    if sources.is_empty() {
        return Err(anyhow!("no *.bpf.c sources found"));
    }
    let mut includes = vec![filepath_join(&abs_source, "include")];
    for value in &include_dirs {
        includes.push(plugin_developer_path_within_root_or_absolute(&abs_source, value, "include directory")?);
    }
    let clang = flags.get_string("clang");
    if go_trim_space(&clang).is_empty() || clang.contains('\0') {
        return Err(anyhow!("clang executable is invalid"));
    }
    validate_plugin_build_extra_flags(&extra_flags)?;
    let mut result = PluginBuildResult {
        plugin_id: plugin.id().to_string(),
        architectures: GoSlice::from(target_architectures.clone()),
        output_dir: to_slash(&output),
        objects: GoSlice::nil(),
    };
    let force = flags.get_bool("force");
    for source_path in &sources {
        let rel_source = to_slash(source_path.strip_prefix(&abs_source).unwrap_or(source_path).trim_start_matches(['/', '\\']));
        let object_rel = format!("{}.o", rel_source.strip_suffix(".bpf.c").unwrap_or(&rel_source));
        let mut object = PluginBuildObject { id: plugin_developer_object_id(&object_rel), source: rel_source.clone(), variants: GoSlice::nil() };
        for architecture in &target_architectures {
            let target = filepath_join(&filepath_join(&abs_output, architecture), &from_slash(&object_rel));
            let variant = compile_plugin_bpf_object(&clang, source_path, &target, architecture, &includes, &extra_flags, &abs_source, force)
                .map_err(|err| anyhow!("build {rel_source} for {architecture}: {err:#}"))?;
            object.variants.push(variant);
        }
        result.objects.push(object);
    }
    write_plugin_package_cli_json(stdout, &result)
}

/// Go `pluginDeveloperScaffold`: the manifest and the files beside it of a
/// native plugin of `kind`.
pub fn plugin_developer_scaffold(id: &str, name: &str, kind: &str, sdk_crate: &str) -> (PluginManifest, Vec<(String, String)>) {
    let mut library = GoMap::new();
    for target in PLUGIN_NATIVE_TARGETS {
        library.insert(target.to_string(), PluginNativeLibrary { path: format!("lib/{target}/lib{id}.so"), sha256: String::new() });
    }
    let mut compatibility = PluginCompatibility {
        runtime: ">=1.0.0 <2.0.0".to_string(),
        control_apiabi: PLUGIN_CONTROL_API_ABI,
        features: GoSlice::from(vec![PLUGIN_NATIVE_CONTROL_FEATURE.to_string()]),
        ..Default::default()
    };
    let mut control = PluginControl {
        library,
        worker: "shared".to_string(),
        permissions: GoSlice::from(vec!["metrics".to_string()]),
        register: Some(Box::new(PluginNativeRegistration::default())),
        ..Default::default()
    };
    let crate_path = veer_gocompat::fmt::quote(&to_slash(sdk_crate));
    let mut sources = vec![
        (
            "Cargo.toml".to_string(),
            format!(
                "[package]\nname = \"veer-plugin-{}\"\nversion = \"0.1.0\"\nedition = \"2021\"\npublish = false\n\n[lib]\nname = {}\ncrate-type = [\"cdylib\", \"rlib\"]\n\n[dependencies]\nveer-plugin = {{ path = {crate_path} }}\n\n[dev-dependencies]\nveer-plugin = {{ path = {crate_path}, features = [\"testing\"] }}\n\n# A plugin is its own workspace, also when it lives inside another one.\n[workspace]\n\n[profile.release]\nopt-level = \"s\"\nlto = true\ncodegen-units = 1\nstrip = true\n# The SDK turns a panic into an error at the ABI boundary; abort would take\n# down every plugin in a shared worker.\npanic = \"unwind\"\n",
                id.replace('_', "-"),
                veer_gocompat::fmt::quote(id),
            ),
        ),
        (
            "src/lib.rs".to_string(),
            format!(
                "//! {name}: a Veer native plugin. The host sends each handler a message\n//! (onReconcile, onAction, onTimer, ...) and serves its host API calls.\n\nuse veer_plugin::{{export_plugin, json, Host, Message, Outcome, Plugin, Result, Value}};\n\npub struct Control;\n\nimpl Plugin for Control {{\n    fn create(_host: &Host, _config: &Value) -> Result<Self> {{\n        Ok(Control)\n    }}\n\n    fn handle(&mut self, host: &Host, msg: &Message) -> Result<Outcome> {{\n        match msg.handler.as_str() {{\n            \"onReconcile\" => {{\n                host.call(\"metrics.counter\", json!([\"reconciles_total\"]))?;\n                Ok(Outcome::Done)\n            }}\n            _ => Ok(Outcome::Unhandled),\n        }}\n    }}\n}}\n\nexport_plugin!(Control, {});\n\n#[cfg(test)]\nmod tests {{\n    use veer_plugin::testing::{{FakeHost, Harness}};\n\n    use super::Control;\n\n    #[test]\n    fn reconcile_counts() {{\n        let fake = FakeHost::new();\n        fake.adapter(\"metrics.counter\", |_| Ok(veer_plugin::Value::Null));\n        let mut harness = Harness::<Control>::load(concat!(env!(\"CARGO_MANIFEST_DIR\"), \"/plugin.json\"), fake.clone());\n        harness.reconcile().unwrap();\n        assert_eq!(fake.call_names(), [\"metrics.counter\"]);\n    }}\n}}\n",
                veer_gocompat::fmt::quote(id),
            ),
        ),
    ];
    match kind {
        "pipeline" => {
            compatibility.tc_pipeline_abi = PLUGIN_TC_PIPELINE_ABI;
            compatibility.os = GoSlice::from(vec!["linux".to_string()]);
            compatibility.architectures = GoSlice::from(vec!["amd64".to_string(), "arm64".to_string(), "arm".to_string()]);
            compatibility.features.push("dataplane.tc_pipeline.v2".to_string());
            compatibility.features.push("ebpf.object_variants.v1".to_string());
            control.permissions = GoSlice::from(vec!["ebpf.load".to_string(), "hook.attach".to_string(), "metrics".to_string(), "plugin.register".to_string()]);
            let register = control.register.as_mut().expect("register set above");
            register.capabilities = GoSlice::from(vec!["tc".to_string()]);
            register.objects = GoSlice::from(vec![RawJson::new(
                "{\"id\":\"main\",\"variants\":[{\"architecture\":\"amd64\",\"path\":\"build/amd64/main.o\"},{\"architecture\":\"arm64\",\"path\":\"build/arm64/main.o\"},{\"architecture\":\"arm\",\"path\":\"build/arm/main.o\"}],\"programs\":[{\"id\":\"pre_forward\",\"section\":\"tc/veer/pre_forward\",\"type\":\"tc\"}]}",
            )]);
            register.pipeline_attach =
                GoSlice::from(vec![RawJson::new("{\"id\":\"pre-forward\",\"direction\":\"forward\",\"priority\":10,\"program\":\"main:pre_forward\",\"mode\":\"observe\"}")]);
            sources.push((
                "main.bpf.c".to_string(),
                "#include \"include/veer_plugin_helpers.h\"\n\nVEER_DECLARE_PROG_CHAIN_V4();\n\nSEC(\"tc/veer/pre_forward\")\nint pre_forward(struct __sk_buff *skb)\n{\n\t(void)veer_packet_family(skb);\n\tveer_continue_pre_forward(skb);\n\treturn TC_ACT_UNSPEC;\n}\n\nchar __license[] SEC(\"license\") = \"GPL\";\n".to_string(),
            ));
        }
        "ui" => {
            control.permissions = GoSlice::from(vec!["metrics".to_string(), "ui".to_string()]);
            let mut page = id.to_string();
            if page == "plugins" || page == "diagnostics" {
                page.push_str("_ui");
            }
            let mut registration = std::collections::BTreeMap::new();
            registration.insert("static_dir".to_string(), GoValue::String("ui".to_string()));
            registration.insert("entry".to_string(), GoValue::String("index.html".to_string()));
            registration.insert("page".to_string(), GoValue::String(page));
            registration.insert("page_title".to_string(), GoValue::String(name.to_string()));
            let encoded = veer_gocompat::json::marshal(&GoValue::Object(registration)).unwrap_or_default();
            control.register.as_mut().expect("register set above").ui = RawJson::new(encoded);
            sources.push((
                "ui/index.html".to_string(),
                format!(
                    "<!doctype html>\n<html lang=\"en\">\n<head>\n  <meta charset=\"utf-8\">\n  <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n  <title>{}</title>\n  <style>\n    body {{ margin: 0; }}\n    .plugin-page {{ padding: 8px; }}\n  </style>\n</head>\n<body>\n  <main class=\"plugin-page\" id=\"app\"></main>\n  <script>\n    (function () {{\n      var host = window.VeerPluginHost;\n      if (!host) {{\n        document.getElementById('app').textContent = 'VeerPluginHost is not available.';\n        return;\n      }}\n      document.getElementById('app').appendChild(host.status('Ready'));\n      host.requestResize();\n    }}());\n  </script>\n</body>\n</html>\n",
                    html_escape_string(name)
                ),
            ));
        }
        _ => {}
    }
    let manifest = PluginManifest {
        api_version: PLUGIN_API_VERSION_V1.to_string(),
        id: id.to_string(),
        name: name.to_string(),
        version: "0.1.0".to_string(),
        kind: kind.to_string(),
        stability: PLUGIN_STABILITY_LAB.to_string(),
        description: "Veer plugin.".to_string(),
        compatibility: Some(Box::new(compatibility)),
        control: Some(Box::new(control)),
        ..Default::default()
    };
    (manifest, sources)
}

/// Go `html.EscapeString`.
fn html_escape_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '&' => out.push_str("&amp;"),
            '\'' => out.push_str("&#39;"),
            '"' => out.push_str("&#34;"),
            _ => out.push(c),
        }
    }
    out
}

fn regular_file_exists(path: &str) -> bool {
    std::fs::metadata(path).is_ok_and(|info| info.is_file())
}

/// Go `locatePluginSDKCrate`: `--sdk-crate`, else `sdk/native/rust/veer-plugin`
/// under the working directory, beside the executable or in `../share/veer`.
pub fn locate_plugin_sdk_crate(explicit: &str) -> Result<String> {
    if !go_trim_space(explicit).is_empty() {
        let crate_dir = filepath_abs(explicit)?;
        if !regular_file_exists(&filepath_join(&crate_dir, "Cargo.toml")) {
            return Err(anyhow!("--sdk-crate {crate_dir} has no Cargo.toml"));
        }
        return Ok(crate_dir);
    }
    let rel = from_slash("sdk/native/rust/veer-plugin");
    let mut candidates = Vec::new();
    if let Ok(cwd) = std::env::current_dir() {
        candidates.push(filepath_join(&cwd.to_string_lossy(), &rel));
    }
    if let Ok(executable) = std::env::current_exe() {
        let base = parent_dir(&executable.to_string_lossy());
        candidates.push(filepath_join(&base, &rel));
        candidates.push(filepath_join(&base, &from_slash(&format!("../share/veer/{}", "sdk/native/rust/veer-plugin"))));
    }
    for candidate in candidates {
        if regular_file_exists(&filepath_join(&candidate, "Cargo.toml")) {
            return filepath_abs(&candidate);
        }
    }
    Err(anyhow!("the veer-plugin Rust crate was not found; pass --sdk-crate"))
}

/// Go `ensurePluginInitTarget`.
pub fn ensure_plugin_init_target(target: &str) -> Result<()> {
    match std::fs::symlink_metadata(target) {
        Ok(info) => {
            if info.file_type().is_symlink() || !info.is_dir() {
                return Err(anyhow!("plugin init target must be a regular directory"));
            }
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => veer_gocompat::os::mkdir_all(target, 0o755).map_err(anyhow::Error::new),
        Err(err) => Err(path_error("lstat", target, err)),
    }
}

/// Go `writePluginDeveloperFile`: through a temporary file (Go's
/// `os.CreateTemp`, 0600), replacing a regular file only with `force`.
pub fn write_plugin_developer_file(path: &str, data: &[u8], force: bool) -> Result<()> {
    let dir = parent_dir(path);
    veer_gocompat::os::mkdir_all(&dir, 0o755).map_err(anyhow::Error::new)?;
    match std::fs::symlink_metadata(path) {
        Ok(info) => {
            if !force || info.file_type().is_symlink() || !info.is_file() {
                return Err(anyhow!("generated file already exists: {path}"));
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(path_error("lstat", path, err)),
    }
    let (mut temp, temp_path) = veer_gocompat::os::create_temp(&dir, ".veer-plugin-init-*").map_err(anyhow::Error::new)?;
    struct Remove(String);
    impl Drop for Remove {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }
    let _remove = Remove(temp_path.clone());
    temp.write_all(data).map_err(|err| path_error("write", &temp_path, err))?;
    temp.sync_all().map_err(|err| path_error("sync", &temp_path, err))?;
    drop(temp);
    if force {
        if let Ok(info) = std::fs::symlink_metadata(path) {
            if info.is_file() && !info.file_type().is_symlink() {
                std::fs::remove_file(path).map_err(|err| path_error("remove", path, err))?;
            }
        }
    }
    crate::plugin_package_trust::rename(&temp_path, path)
}

/// Go `validatePluginDeveloperSourceRoot`.
pub fn validate_plugin_developer_source_root(source: &str) -> Result<()> {
    let info = std::fs::symlink_metadata(source).map_err(|err| path_error("lstat", source, err))?;
    if info.file_type().is_symlink() || !info.is_dir() {
        return Err(anyhow!("plugin source must be a regular directory"));
    }
    Ok(())
}

/// Go `pluginDeveloperPathWithinRoot`.
pub fn plugin_developer_path_within_root(root: &str, value: &str, label: &str, must_exist: bool) -> Result<String> {
    let value = go_trim_space(value);
    if value.is_empty() || filepath_is_abs(value) || value.contains('\0') {
        return Err(anyhow!("{label} must be a relative path"));
    }
    let path = clean_path(&filepath_join(root, &from_slash(value)));
    if !path_within_root(root, &path) {
        return Err(anyhow!("{label} escapes the plugin source"));
    }
    if must_exist {
        std::fs::metadata(&path).map_err(|err| path_error("stat", &path, err))?;
    }
    Ok(path)
}

/// Go `filepath.Clean` with the platform's rules.
fn clean_path(path: &str) -> String {
    if cfg!(unix) {
        veer_gocompat::filepath::clean(path)
    } else {
        // filepath_join already cleans `..` and `.` on Windows.
        path.to_string()
    }
}

/// Go `pluginDeveloperPathWithinRootOrAbsolute`: an existing real
/// directory, relative to `root` unless absolute.
pub fn plugin_developer_path_within_root_or_absolute(root: &str, value: &str, label: &str) -> Result<String> {
    let value = go_trim_space(value);
    if value.is_empty() || value.contains('\0') {
        return Err(anyhow!("{label} is invalid"));
    }
    let path = if filepath_is_abs(value) { value.to_string() } else { filepath_join(root, &from_slash(value)) };
    let abs = filepath_abs(&path)?;
    let info = std::fs::symlink_metadata(&abs).map_err(|err| path_error("lstat", &abs, err))?;
    if info.file_type().is_symlink() || !info.is_dir() {
        return Err(anyhow!("{label} must be a regular directory"));
    }
    Ok(abs)
}

/// Go `locatePluginSDKInclude`.
pub fn locate_plugin_sdk_include(explicit: &str) -> Result<String> {
    if !go_trim_space(explicit).is_empty() {
        return plugin_developer_path_within_root_or_absolute(".", explicit, "SDK include directory");
    }
    let rel = from_slash("plugins/include");
    let mut candidates = Vec::new();
    if let Ok(cwd) = std::env::current_dir() {
        candidates.push(filepath_join(&cwd.to_string_lossy(), &rel));
    }
    if let Ok(executable) = std::env::current_exe() {
        let base = parent_dir(&executable.to_string_lossy());
        candidates.push(filepath_join(&base, &rel));
        candidates.push(filepath_join(&base, &from_slash("../share/veer/plugins/include")));
    }
    for candidate in candidates {
        if regular_file_exists(&filepath_join(&candidate, "veer_plugin_helpers.h")) {
            return Ok(candidate);
        }
    }
    Err(anyhow!("veer_plugin_helpers.h was not found; pass --sdk-include"))
}

/// Go `readPluginDeveloperRegularFile`.
pub fn read_plugin_developer_regular_file(path: &str, max_bytes: i64) -> Result<Vec<u8>> {
    let info = std::fs::symlink_metadata(path).map_err(|err| path_error("lstat", path, err))?;
    if info.file_type().is_symlink() || !info.is_file() || info.len() as i64 > max_bytes {
        return Err(anyhow!("file must be a bounded regular file"));
    }
    std::fs::read(path).map_err(|err| path_error("open", path, err))
}

/// Go `parsePluginBuildArchitectures`.
pub fn parse_plugin_build_architectures(value: &str) -> Result<Vec<String>> {
    let mut value = go_trim_space(&veer_gocompat::strings::to_lower(value)).to_string();
    if value == "all" {
        value = "amd64,arm64,arm".to_string();
    }
    let mut out: Vec<String> = Vec::with_capacity(3);
    for raw in value.split(',') {
        let architecture = normalize_plugin_object_architecture(raw);
        if !matches!(architecture.as_str(), "amd64" | "arm64" | "arm") {
            return Err(anyhow!("unsupported BPF target architecture {}", veer_gocompat::fmt::quote(go_trim_space(raw))));
        }
        if !out.contains(&architecture) {
            out.push(architecture);
        }
    }
    if out.is_empty() {
        return Err(anyhow!("at least one target architecture is required"));
    }
    Ok(out)
}

/// Go `validatePluginBuildExtraFlags`: none may replace the managed output,
/// target or input arguments.
pub fn validate_plugin_build_extra_flags(values: &[String]) -> Result<()> {
    for value in values {
        let trimmed = go_trim_space(value);
        let lower = veer_gocompat::strings::to_lower(trimmed);
        if trimmed == "-o"
            || (trimmed.len() > 2 && trimmed.starts_with("-o"))
            || lower == "-c"
            || lower == "-target"
            || lower == "--target"
            || lower.starts_with("--output")
            || lower.starts_with("-target=")
            || lower.starts_with("--target=")
            || lower.starts_with('@')
        {
            return Err(anyhow!("cflag {} may override a managed compiler argument", veer_gocompat::fmt::quote(value)));
        }
    }
    Ok(())
}

/// Go `discoverPluginBuildSources`: the requested sources, or every
/// `*.bpf.c` under the source outside the output directory.
pub fn discover_plugin_build_sources(root: &str, output: &str, requested: &[String]) -> Result<Vec<String>> {
    if !requested.is_empty() {
        let mut out: Vec<String> = Vec::with_capacity(requested.len());
        for relative in requested {
            let path = plugin_developer_path_within_root(root, relative, "source file", true)?;
            if !veer_gocompat::strings::to_lower(&path).ends_with(".bpf.c") {
                return Err(anyhow!("source file must end with .bpf.c: {relative}"));
            }
            if !out.contains(&path) {
                out.push(path);
            }
        }
        out.sort();
        return Ok(out);
    }
    fn walk(root: &str, dir: &str, output: &str, out: &mut Vec<String>) -> Result<()> {
        let mut names: Vec<String> = Vec::new();
        for entry in std::fs::read_dir(dir).map_err(|err| path_error("open", dir, err))? {
            names.push(entry.map_err(|err| path_error("readdirent", dir, err))?.file_name().to_string_lossy().into_owned());
        }
        names.sort();
        for name in names {
            let path = filepath_join(dir, &name);
            let info = std::fs::symlink_metadata(&path).map_err(|err| path_error("lstat", &path, err))?;
            if info.file_type().is_symlink() {
                return Err(anyhow!("plugin source contains symbolic link {path}"));
            }
            if info.is_dir() {
                if path != root && path_within_root(output, &path) {
                    continue;
                }
                walk(root, &path, output, out)?;
                continue;
            }
            if !info.is_file() {
                return Err(anyhow!("plugin source contains unsupported file {path}"));
            }
            if veer_gocompat::strings::to_lower(&name).ends_with(".bpf.c") {
                if info.len() as i64 > PLUGIN_BUILD_SOURCE_MAX_BYTES {
                    return Err(anyhow!("BPF source {path} exceeds {PLUGIN_BUILD_SOURCE_MAX_BYTES} bytes"));
                }
                out.push(path);
            }
        }
        Ok(())
    }
    let mut out = Vec::new();
    let walked = walk(root, root, output, &mut out);
    out.sort();
    walked.map(|()| out)
}

/// Go `exec.Command(name, args...)` with `Dir`, `.CombinedOutput()`: the
/// merged output, or Go's error text.
fn combined_output_in(name: &str, args: &[String], dir: &str) -> (Vec<u8>, Option<String>) {
    let program = if name.contains('/') || (cfg!(windows) && name.contains('\\')) {
        name.to_string()
    } else {
        match veer_sys::cmdexec::look_path(name) {
            Some(path) => path,
            None => return (Vec::new(), Some(format!("exec: {}: executable file not found in $PATH", veer_gocompat::fmt::quote(name)))),
        }
    };
    let (mut reader, writer) = match std::io::pipe() {
        Ok(pipe) => pipe,
        Err(err) => return (Vec::new(), Some(veer_gocompat::os::io_text(&err))),
    };
    let writer_err = match writer.try_clone() {
        Ok(writer) => writer,
        Err(err) => return (Vec::new(), Some(veer_gocompat::os::io_text(&err))),
    };
    let mut command = std::process::Command::new(&program);
    command.args(args).current_dir(dir).stdin(std::process::Stdio::null()).stdout(writer).stderr(writer_err);
    let child = command.spawn();
    drop(command);
    let mut child = match child {
        Ok(child) => child,
        Err(err) => return (Vec::new(), Some(format!("fork/exec {program}: {}", veer_gocompat::os::io_text(&err)))),
    };
    let mut output = Vec::new();
    let _ = std::io::Read::read_to_end(&mut reader, &mut output);
    match child.wait() {
        Ok(status) if status.success() => (output, None),
        Ok(status) => (output, Some(veer_sys::cmdexec::exit_status_text(&status))),
        Err(err) => (output, Some(format!("wait: {}", veer_gocompat::os::io_text(&err)))),
    }
}

/// Go `compilePluginBPFObject`: one clang run into a temporary object,
/// parsed as an eBPF collection, then moved to `target`.
#[allow(clippy::too_many_arguments)]
pub fn compile_plugin_bpf_object(clang: &str, source: &str, target: &str, architecture: &str, includes: &[String], extra_flags: &[String], root: &str, force: bool) -> Result<PluginBuildVariant> {
    let target_dir = parent_dir(target);
    veer_gocompat::os::mkdir_all(&target_dir, 0o755).map_err(anyhow::Error::new)?;
    match std::fs::symlink_metadata(target) {
        Ok(info) => {
            if !force || info.file_type().is_symlink() || !info.is_file() {
                return Err(anyhow!("output already exists: {target}"));
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(path_error("lstat", target, err)),
    }
    let (temp, temp_path) = veer_gocompat::os::create_temp(&target_dir, ".veer-plugin-bpf-*.o").map_err(anyhow::Error::new)?;
    drop(temp);
    struct Remove(String);
    impl Drop for Remove {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }
    let _remove = Remove(temp_path.clone());
    let target_macro = match architecture {
        "amd64" => "x86",
        "arm64" => "arm64",
        _ => "arm",
    };
    let mut arguments: Vec<String> = vec!["-O2".into(), "-target".into(), "bpf".into(), format!("-D__TARGET_ARCH_{target_macro}")];
    for include in includes {
        if std::fs::metadata(include).is_ok_and(|info| info.is_dir()) {
            arguments.push(format!("-I{include}"));
        }
    }
    arguments.extend(extra_flags.iter().cloned());
    arguments.extend(["-c".to_string(), source.to_string(), "-o".to_string(), temp_path.clone()]);
    let (output, error) = combined_output_in(clang, &arguments, &parent_dir(source));
    if let Some(error) = error {
        return Err(anyhow!("clang: {error}: {}", go_trim_space(&String::from_utf8_lossy(&output))));
    }
    let info = std::fs::metadata(&temp_path).map_err(|err| path_error("stat", &temp_path, err))?;
    if !info.is_file() || info.len() == 0 || info.len() as i64 > PLUGIN_OBJECT_MAX_SIZE {
        return Err(anyhow!("compiled object is empty or exceeds {PLUGIN_OBJECT_MAX_SIZE} bytes"));
    }
    let spec = veer_ebpf::CollectionSpec::from_file(&temp_path).map_err(|err| anyhow!("parse compiled eBPF object: {err:#}"))?;
    let hash = crate::plugin_object::sha256_file(&temp_path)?;
    if force {
        if let Ok(existing) = std::fs::symlink_metadata(target) {
            if existing.is_file() && !existing.file_type().is_symlink() {
                std::fs::remove_file(target).map_err(|err| path_error("remove", target, err))?;
            }
        }
    }
    crate::plugin_package_trust::rename(&temp_path, target)?;
    let rel = to_slash(target.strip_prefix(root).unwrap_or(target).trim_start_matches(['/', '\\']));
    Ok(PluginBuildVariant {
        architecture: architecture.to_string(),
        path: rel,
        sha256: hash,
        bytes: info.len() as i64,
        programs: spec.programs.len() as i64,
        maps: spec.maps.len() as i64,
    })
}

/// Go `pluginDeveloperObjectID`.
pub fn plugin_developer_object_id(path: &str) -> String {
    let base = path.rsplit('/').next().unwrap_or(path);
    let name = match base.rfind('.') {
        Some(i) => &base[..i],
        None => base,
    };
    let name = veer_gocompat::strings::to_lower(&name.replace(['-', '.'], "_"));
    if plugin_id_matches(&name) {
        name
    } else {
        "object".to_string()
    }
}

/// Go `pluginDeveloperDisplayName`: the id's words, capitalized.
pub fn plugin_developer_display_name(id: &str) -> String {
    id.replace(['_', '-'], " ")
        .split_whitespace()
        .map(|part| {
            let mut chars = part.chars();
            match chars.next() {
                Some(first) => format!("{}{}", first.to_uppercase(), chars.as_str()),
                None => String::new(),
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests;
