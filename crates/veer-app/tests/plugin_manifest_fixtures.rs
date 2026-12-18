//! The plugin manifest and catalog functions against the Go daemon:
//! tests/fixtures/plugin_manifest/cases.json holds generated inputs
//! (plugin.json documents, valid and broken; registration entries of every
//! kind; native library builds per host triple; catalogs for compatibility,
//! dependency, conflict and order decisions; hook order and capacity sets;
//! JSON schemas and values; the repository's plugin eBPF objects and
//! mutated copies of them) and results.jsonl what Go (on Linux) makes of
//! each, from tests/gocompat/plugin_manifest_fixture_test.go.txt. Every line
//! must match byte for byte, except the documented deviations:
//! - object parse errors are compared as "parse error" (cilium's and
//!   veer-ebpf's texts differ);
//! - object cases are skipped (and counted) when the local object is not
//!   the one Go read (rebuilt, or missing as away from the checkout:
//!   `VEER_REPO_ROOT` names the tree holding plugins/*/*.o);
//! - native-library cases run on Unix only (they resolve real paths);
//! - the detail of a failed JSON Schema `format` or of an invalid `pattern`
//!   regex comes from boon and the regex crate, not from Go's checkers and
//!   regexp, so the text after "is not valid <format>: " is masked.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use veer_app::model::{LoadedPlugin, PluginAction, PluginCatalog, PluginCompatibility, PluginConflict, PluginControl, PluginDependency, PluginHook, PluginManifest, PluginObject, PluginObjectProgram, PluginObjectResourceUsage, PluginObjectStateMap, PluginResource, PluginUI, PluginVirtualInterface};
use veer_app::plugin_compatibility::{external_plugin_runtime_state, invalid_plugin_runtime_state, plugin_catalog_execution_indexes, plugin_map_execution_order, resolve_plugin_catalog_relationships, PluginHostEnvironment};
use veer_app::plugin_hook_capacity::{admit_plugin_hooks_by_capacity, PluginHookCapacityHook, PluginHookCapacityLimits, PluginHookCapacityPlugin};
use veer_app::plugin_hook_order::{resolve_plugin_hook_order, PluginHookOrderNode};
use veer_app::plugin_manifest::pending::{PLUGIN_RUNTIME_MODE_BUILTIN, PLUGIN_RUNTIME_MODE_DISABLED, PLUGIN_STATUS_ACTIVE, PLUGIN_STATUS_DISABLED, PLUGIN_STATUS_ERROR};
use veer_app::plugin_manifest::{
    normalize_plugin_action, normalize_plugin_control, normalize_plugin_hook, normalize_plugin_manifest, normalize_plugin_object, normalize_plugin_resource,
    normalize_plugin_ui, normalize_plugin_virtual_interface, unmarshal_plugin_manifest,
};
use veer_app::plugin_native_manifest::{plugin_native_register_calls, plugin_native_registration_follows_changing_features, resolve_plugin_native_control_for};
use veer_app::plugin_object_summary::{load_verified_plugin_object_spec_summary, pending::estimate_plugin_map_memory};
use veer_app::plugin_resource_limits::plugin_resource_limits_from_config;
use veer_app::plugin_schema::{normalize_plugin_schema, validate_plugin_schema};
use veer_gocompat::go_json_struct;
use veer_gocompat::json::{self, Decoder, GoMap, GoSlice, GoValue, Marshal, RawJson, Unmarshal};

go_json_struct! {
    #[derive(Debug, Default, Clone)]
    struct Case ["app.riirManifestCase"] {
        op: String => "op",
        name: String => "name",
        data: RawJson => "data",
    }
}

go_json_struct! {
    #[derive(Debug, Default)]
    struct CaseResult ["app.riirManifestResult"] {
        op: String => "op",
        name: String => "name",
        result: RawJson => "result" [omitempty],
        error: String => "error" [omitempty],
    }
}

go_json_struct! {
    #[derive(Debug, Default)]
    struct EntryInput ["app.riirEntryInput"] {
        kind: String => "kind",
        entry: RawJson => "entry",
    }
}

go_json_struct! {
    #[derive(Debug, Default)]
    struct RegisterInput ["app.riirRegisterInput"] {
        manifest: RawJson => "manifest",
        available: GoSlice<String> => "available",
    }
}

go_json_struct! {
    #[derive(Debug, Default)]
    struct RegisterCall ["app.riirRegisterCallResult"] {
        method: String => "method",
        args: GoSlice<GoValue> => "args",
    }
}

go_json_struct! {
    #[derive(Debug, Default)]
    struct RegisterResult ["app.riirRegisterResult"] {
        calls: GoSlice<RegisterCall> => "calls",
        follows: bool => "follows",
    }
}

go_json_struct! {
    #[derive(Debug, Default)]
    struct NativeInput ["app.riirNativeInput"] {
        files: GoMap<String, String> => "files",
        control: RawJson => "control",
        triple: String => "triple",
    }
}

go_json_struct! {
    #[derive(Debug, Default)]
    struct NativeResult ["app.riirNativeResult"] {
        resolved_sha256: String => "resolved_sha256",
        library_path: String => "library_path" [omitempty],
        library_sha256: String => "library_sha256" [omitempty],
        control_main: String => "control_main",
        follows: bool => "follows",
    }
}

go_json_struct! {
    #[derive(Debug, Default, Clone)]
    struct RelationshipPlugin ["app.riirRelationshipPlugin"] {
        id: String => "id",
        version: String => "version",
        builtin: bool => "builtin" [omitempty],
        enabled: bool => "enabled",
        status: String => "status",
        error: String => "error" [omitempty],
        compatibility: Option<Box<PluginCompatibility>> => "compatibility" [omitempty],
        dependencies: GoSlice<PluginDependency> => "dependencies" [omitempty],
        conflicts: GoSlice<PluginConflict> => "conflicts" [omitempty],
    }
}

go_json_struct! {
    #[derive(Debug, Default)]
    struct Environment ["app.riirEnvironment"] {
        runtime_version: String => "runtime_version",
        control_api_abi: i64 => "control_api_abi" as "int",
        tc_pipeline_abi: i64 => "tc_pipeline_abi" as "int",
        os: String => "os",
        arch: String => "arch",
        kernel_release: String => "kernel_release",
        features: GoSlice<String> => "features",
    }
}

go_json_struct! {
    #[derive(Debug, Default)]
    struct RelationshipInput ["app.riirRelationshipInput"] {
        plugins: GoSlice<RelationshipPlugin> => "plugins",
        env: Environment => "env",
    }
}

go_json_struct! {
    #[derive(Debug, Default)]
    struct RelationshipResultPlugin ["app.riirRelationshipResultPlugin"] {
        id: String => "id",
        status: String => "status",
        error: String => "error" [omitempty],
        mode: String => "mode",
        reason: String => "reason" [omitempty],
        resolution_error: bool => "resolution_error" [omitempty],
    }
}

go_json_struct! {
    #[derive(Debug, Default)]
    struct RelationshipResult ["app.riirRelationshipResult"] {
        plugins: GoSlice<RelationshipResultPlugin> => "plugins",
        order: GoSlice<String> => "order",
        reverse: GoSlice<String> => "reverse",
    }
}

go_json_struct! {
    #[derive(Debug, Default, Clone)]
    struct HookOrderNode ["app.riirHookOrderNode"] {
        plugin_id: String => "plugin_id",
        hook_id: String => "hook_id",
        stage: String => "stage",
        priority: i64 => "priority" as "int",
        before: GoSlice<String> => "before" [omitempty],
        after: GoSlice<String> => "after" [omitempty],
    }
}

go_json_struct! {
    #[derive(Debug, Default)]
    struct HookOrderResult ["app.riirHookOrderResult"] {
        order: GoMap<String, i64> => "order",
        invalid: GoMap<String, String> => "invalid",
    }
}

go_json_struct! {
    #[derive(Debug, Default, Clone)]
    struct CapacityHook ["app.riirCapacityHook"] {
        hook_id: String => "hook_id",
        stage: String => "stage",
        group: String => "group",
        attaches: GoSlice<String> => "attaches",
        interfaces: GoSlice<String> => "interfaces" [omitempty],
    }
}

go_json_struct! {
    #[derive(Debug, Default, Clone)]
    struct CapacityPlugin ["app.riirCapacityPlugin"] {
        id: String => "id",
        running: bool => "running" [omitempty],
        hooks: GoSlice<CapacityHook> => "hooks",
    }
}

go_json_struct! {
    #[derive(Debug, Default)]
    struct CapacityLimits ["struct"] {
        engine: String => "engine",
        stage_capacity: i64 => "stage_capacity" as "int",
        interface_stage: i64 => "interface_stage" as "int",
        interface_group: i64 => "interface_group" as "int",
    }
}

go_json_struct! {
    #[derive(Debug, Default)]
    struct CapacityInput ["app.riirCapacityInput"] {
        plugins: GoSlice<CapacityPlugin> => "plugins",
        limits: CapacityLimits => "limits",
    }
}

go_json_struct! {
    #[derive(Debug, Default)]
    struct SchemaInput ["app.riirSchemaInput"] {
        version: i64 => "version" as "int",
        schema: RawJson => "schema",
        instances: GoSlice<RawJson> => "instances",
    }
}

go_json_struct! {
    #[derive(Debug, Default)]
    struct SchemaResult ["app.riirSchemaResult"] {
        version: i64 => "version" as "int",
        schema: RawJson => "schema" [omitempty],
        digest: String => "digest" [omitempty],
        validations: GoSlice<String> => "validations" [omitempty],
    }
}

go_json_struct! {
    #[derive(Debug, Default)]
    struct ObjectInput ["app.riirObjectInput"] {
        path: String => "path",
        sha256: String => "sha256",
        mutation: String => "mutation" [omitempty],
        find: String => "find" [omitempty],
        replace: String => "replace" [omitempty],
        cut: i64 => "cut" [omitempty] as "int",
        state_maps: GoSlice<PluginObjectStateMap> => "state_maps" [omitempty],
    }
}

go_json_struct! {
    #[derive(Debug, Default)]
    struct ObjectMap ["app.riirObjectMap"] {
        name: String => "name",
        r#type: String => "type",
        bytes: u64 => "bytes",
        error: String => "error" [omitempty],
    }
}

go_json_struct! {
    #[derive(Debug, Default)]
    struct ObjectResult ["app.riirObjectResult"] {
        program_count: i64 => "program_count" as "int",
        map_count: i64 => "map_count" as "int",
        programs: GoSlice<PluginObjectProgram> => "programs",
        instructions: GoSlice<GoValue> => "instructions",
        maps: GoSlice<ObjectMap> => "maps",
        usage: Option<Box<PluginObjectResourceUsage>> => "usage" [omitempty],
        usage_error: String => "usage_error" [omitempty],
        state_maps: String => "state_maps" [omitempty],
    }
}

/// The fixtures, built into the test so it runs anywhere.
const CASES: &str = include_str!("fixtures/plugin_manifest/cases.json");
const RESULTS: &str = include_str!("fixtures/plugin_manifest/results.jsonl");

/// The repository root the object cases read plugins/*/*.o from
/// (`VEER_REPO_ROOT` overrides the checkout).
fn repo_root() -> PathBuf {
    std::env::var_os("VEER_REPO_ROOT").map(PathBuf::from).unwrap_or_else(|| Path::new(env!("CARGO_MANIFEST_DIR")).join("../.."))
}

fn decode<T: Unmarshal + Default>(data: &RawJson) -> T {
    let mut value = T::default();
    json::unmarshal(data.as_bytes(), &mut value).unwrap_or_else(|err| panic!("decode case: {err}"));
    value
}

fn strict<T: Unmarshal + Default>(data: &[u8]) -> anyhow::Result<T> {
    let mut value = T::default();
    let mut decoder = Decoder::new(data);
    decoder.disallow_unknown_fields();
    decoder.decode(&mut value)?;
    Ok(value)
}

fn encode(value: &dyn Marshal) -> RawJson {
    RawJson::new(json::marshal(value).unwrap())
}

fn entry_result<T: Unmarshal + Default + Marshal>(data: &[u8], normalize: fn(&mut T) -> anyhow::Result<()>) -> anyhow::Result<RawJson> {
    let mut value: T = strict(data)?;
    normalize(&mut value)?;
    Ok(encode(&value))
}

fn temp_dir(tag: &str) -> PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!("veer-manifest-fixture-{}-{tag}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::SeqCst)));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// The result of one case, or `None` to skip it here.
fn run_case(case: &Case) -> Option<anyhow::Result<RawJson>> {
    Some(match case.op.as_str() {
        "manifest" => {
            let text: String = decode(&case.data);
            unmarshal_plugin_manifest(text.as_bytes()).and_then(|mut manifest| {
                normalize_plugin_manifest(&mut manifest)?;
                Ok(encode(&manifest))
            })
        }
        "entry" => {
            let input: EntryInput = decode(&case.data);
            let data = input.entry.as_bytes();
            match input.kind.as_str() {
                "resource" => entry_result::<PluginResource>(data, normalize_plugin_resource),
                "action" => entry_result::<PluginAction>(data, normalize_plugin_action),
                "object" => entry_result::<PluginObject>(data, normalize_plugin_object),
                "hook" => entry_result::<PluginHook>(data, normalize_plugin_hook),
                "ui" => entry_result::<PluginUI>(data, normalize_plugin_ui),
                "virtual_interface" => entry_result::<PluginVirtualInterface>(data, normalize_plugin_virtual_interface),
                other => panic!("unknown entry kind {other}"),
            }
        }
        "register" => {
            let input: RegisterInput = decode(&case.data);
            (|| {
                let mut manifest: PluginManifest = unmarshal_plugin_manifest(input.manifest.as_bytes())?;
                normalize_plugin_manifest(&mut manifest)?;
                let plugin = LoadedPlugin::from_manifest(manifest);
                let calls = plugin_native_register_calls(&plugin, &input.available)?;
                let follows = plugin_native_registration_follows_changing_features(plugin.control().and_then(|c| c.register.as_deref()));
                let calls = calls.into_iter().map(|call| RegisterCall { method: call.method, args: GoSlice::from_vec(call.args) }).collect();
                Ok(encode(&RegisterResult { calls: GoSlice::from_vec(calls), follows }))
            })()
        }
        "native" => {
            if !cfg!(unix) {
                return None;
            }
            let input: NativeInput = decode(&case.data);
            let dir = temp_dir("native");
            let root = std::fs::canonicalize(&dir).unwrap().to_string_lossy().into_owned();
            for (name, content) in input.files.iter() {
                let path = Path::new(&root).join(name);
                std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                std::fs::write(&path, content).unwrap();
            }
            let result = (|| {
                let mut control: PluginControl = strict(input.control.as_bytes()).expect("control decodes");
                normalize_plugin_control(&mut control)?;
                let mut plugin = LoadedPlugin::from_manifest(PluginManifest { id: "native".into(), control: Some(Box::new(control)), ..Default::default() });
                plugin.root_dir = root.clone();
                resolve_plugin_native_control_for(&mut plugin, &input.triple).map_err(|err| anyhow::anyhow!("{}", format!("{err:#}").replace(&root, "$ROOT")))?;
                let rel = |path: &str| path.strip_prefix(&format!("{root}/")).map(str::to_string).unwrap_or_else(|| path.to_string());
                Ok(encode(&NativeResult {
                    resolved_sha256: plugin.control().unwrap().resolved_sha256.clone(),
                    library_path: if plugin.native_library_path.is_empty() { String::new() } else { rel(&plugin.native_library_path) },
                    library_sha256: plugin.native_library_sha256.clone(),
                    control_main: if plugin.control_main_path == root { ".".into() } else { rel(&plugin.control_main_path) },
                    follows: plugin.native_follows_host_features,
                }))
            })();
            let _ = std::fs::remove_dir_all(&dir);
            result
        }
        "relationships" => {
            let input: RelationshipInput = decode(&case.data);
            let plugins: Vec<LoadedPlugin> = input
                .plugins
                .iter()
                .map(|p| {
                    let mut plugin = LoadedPlugin::from_manifest(PluginManifest {
                        id: p.id.clone(),
                        version: p.version.clone(),
                        compatibility: p.compatibility.clone(),
                        dependencies: p.dependencies.clone(),
                        conflicts: p.conflicts.clone(),
                        ..Default::default()
                    });
                    plugin.builtin = p.builtin;
                    plugin.enabled = p.enabled;
                    plugin.status = p.status.clone();
                    plugin.error = p.error.clone();
                    plugin.runtime = match p.status.as_str() {
                        PLUGIN_STATUS_ACTIVE => external_plugin_runtime_state(),
                        PLUGIN_STATUS_DISABLED => veer_app::model::PluginRuntimeState { mode: PLUGIN_RUNTIME_MODE_DISABLED.into(), reason: "plugin is disabled".into(), ..Default::default() },
                        PLUGIN_STATUS_ERROR => invalid_plugin_runtime_state(),
                        _ => veer_app::model::PluginRuntimeState { mode: PLUGIN_RUNTIME_MODE_BUILTIN.into(), attachable: true, attached: true, ..Default::default() },
                    };
                    plugin
                })
                .collect();
            let env = PluginHostEnvironment {
                runtime_version: input.env.runtime_version.clone(),
                control_api_abi: input.env.control_api_abi,
                tc_pipeline_abi: input.env.tc_pipeline_abi,
                os: input.env.os.clone(),
                arch: input.env.arch.clone(),
                kernel_release: input.env.kernel_release.clone(),
                features: input.env.features.iter().cloned().collect(),
            };
            let catalog = resolve_plugin_catalog_relationships(PluginCatalog { plugins: plugins.into(), ..Default::default() }, &env);
            let catalog = resolve_plugin_catalog_relationships(catalog, &env);
            let mut result = RelationshipResult { order: GoSlice::new(), reverse: GoSlice::new(), ..Default::default() };
            let mut by_id = BTreeMap::new();
            for plugin in catalog.plugins.iter() {
                result.plugins.push(RelationshipResultPlugin {
                    id: plugin.plugin_manifest_id.clone(),
                    status: plugin.status.clone(),
                    error: plugin.error.clone(),
                    mode: plugin.runtime.mode.clone(),
                    reason: plugin.runtime.reason.clone(),
                    resolution_error: plugin.resolution_error,
                });
                by_id.insert(plugin.plugin_manifest_id.clone(), plugin.clone());
            }
            for index in plugin_catalog_execution_indexes(&catalog) {
                result.order.push(catalog.plugins[index].plugin_manifest_id.clone());
            }
            for plugin in plugin_map_execution_order(&by_id, true) {
                result.reverse.push(plugin.plugin_manifest_id);
            }
            Ok(encode(&result))
        }
        "hook_order" => {
            let nodes: GoSlice<HookOrderNode> = decode(&case.data);
            let nodes: Vec<PluginHookOrderNode> = nodes
                .iter()
                .map(|n| PluginHookOrderNode {
                    plugin_id: n.plugin_id.clone(),
                    hook_id: n.hook_id.clone(),
                    stage: n.stage.clone(),
                    priority: n.priority,
                    before: n.before.to_vec(),
                    after: n.after.to_vec(),
                })
                .collect();
            let (order, invalid) = resolve_plugin_hook_order(&nodes);
            Ok(encode(&HookOrderResult { order: order.map_or_else(GoMap::nil, GoMap::from), invalid: invalid.map_or_else(GoMap::nil, GoMap::from) }))
        }
        "hook_capacity" => {
            let input: CapacityInput = decode(&case.data);
            let plugins: Vec<PluginHookCapacityPlugin> = input
                .plugins
                .iter()
                .map(|p| PluginHookCapacityPlugin {
                    id: p.id.clone(),
                    running: p.running,
                    hooks: p
                        .hooks
                        .iter()
                        .map(|h| PluginHookCapacityHook {
                            hook_id: h.hook_id.clone(),
                            stage: h.stage.clone(),
                            group: h.group.clone(),
                            attaches: h.attaches.to_vec(),
                            interfaces: h.interfaces.to_vec(),
                        })
                        .collect(),
                })
                .collect();
            let limits = PluginHookCapacityLimits {
                engine: input.limits.engine.clone(),
                stage_capacity: input.limits.stage_capacity,
                interface_stage: input.limits.interface_stage,
                interface_group: input.limits.interface_group,
            };
            Ok(encode(&GoMap::from(admit_plugin_hooks_by_capacity(&plugins, &limits))))
        }
        "schema" => {
            let mut input: SchemaInput = decode(&case.data);
            let mut raw = input.schema.clone();
            if input.version == -1 {
                let text: String = decode(&input.schema);
                raw = RawJson::new(text.into_bytes());
                input.version = 0;
            }
            let (mut version, mut digest) = (input.version, String::new());
            match normalize_plugin_schema(&mut version, &mut raw, &mut digest) {
                Err(err) => Err(err),
                Ok(()) => {
                    let mut result = SchemaResult { version, schema: raw.clone(), digest: digest.clone(), ..Default::default() };
                    for instance in input.instances.iter() {
                        let text: String = decode(instance);
                        result.validations.push(match validate_plugin_schema(&digest, &raw, text.as_bytes()) {
                            Ok(()) => String::new(),
                            Err(err) => format!("{err:#}"),
                        });
                    }
                    Ok(encode(&result))
                }
            }
        }
        "object" => {
            let input: ObjectInput = decode(&case.data);
            let path = repo_root().join(&input.path);
            let Ok(data) = std::fs::read(&path) else {
                eprintln!("skip {}: {} is missing (set VEER_REPO_ROOT)", case.name, path.display());
                return None;
            };
            if veer_app::plugin_object::sha256_hex(&data) != input.sha256 {
                eprintln!("skip {}: {} is not the object Go read", case.name, path.display());
                return None;
            }
            let data = match input.mutation.as_str() {
                "append" => [data.as_slice(), b"trailing garbage"].concat(),
                "magic" => [&[0x7f, b'E', b'L', b'G'][..], &data[4..]].concat(),
                "cut" => data[..input.cut as usize].to_vec(),
                "replace" => {
                    let find = input.find.as_bytes();
                    match data.windows(find.len()).position(|w| w == find) {
                        Some(at) => [&data[..at], input.replace.as_bytes(), &data[at + find.len()..]].concat(),
                        None => data,
                    }
                }
                _ => data,
            };
            let dir = temp_dir("object");
            let object_path = dir.join("object.o");
            std::fs::write(&object_path, &data).unwrap();
            let result = match load_verified_plugin_object_spec_summary(&object_path.to_string_lossy(), &veer_app::plugin_object::sha256_hex(&data)) {
                Err(_) => Err(anyhow::anyhow!("parse error")),
                Ok(summary) => {
                    let spec = veer_ebpf::CollectionSpec::from_bytes(&data).unwrap();
                    let mut fixed = (*summary).clone();
                    let mut result = ObjectResult {
                        program_count: summary.program_count,
                        map_count: summary.map_count,
                        programs: GoSlice::appended(summary.programs.clone()),
                        instructions: summary.instructions.iter().map(|(name, n)| GoValue::Array(vec![GoValue::String(name.clone()), GoValue::Int(*n)])).collect(),
                        maps: GoSlice::new(),
                        ..Default::default()
                    };
                    for item in fixed.maps.iter_mut() {
                        let estimate = estimate_plugin_map_memory(spec.maps.get(&item.name), 4, 0);
                        let (bytes, error) = match &estimate {
                            Ok(bytes) => (*bytes, String::new()),
                            Err(err) => (0, format!("{err:#}")),
                        };
                        result.maps.push(ObjectMap { name: item.name.clone(), r#type: item.map_type.to_string(), bytes, error: error.clone() });
                        item.bytes = bytes;
                        item.err = (!error.is_empty()).then_some(error);
                    }
                    match fixed.resource_usage(&plugin_resource_limits_from_config(None)) {
                        Ok(usage) => result.usage = Some(Box::new(usage)),
                        Err(err) => result.usage_error = format!("{err:#}"),
                    }
                    if let Err(err) = fixed.validate_state_maps(&input.state_maps) {
                        result.state_maps = format!("{err:#}");
                    }
                    Ok(encode(&result))
                }
            };
            let _ = std::fs::remove_dir_all(&dir);
            result
        }
        other => panic!("unknown op {other}"),
    })
}

#[cfg_attr(not(feature = "webui"), ignore = "a build without the panel registers no pages")]
#[test]
fn plugin_manifest_matches_go() {
    let mut cases: GoSlice<Case> = GoSlice::nil();
    json::unmarshal(CASES.as_bytes(), &mut cases).unwrap();
    let want: Vec<&str> = RESULTS.lines().collect();
    assert_eq!(want.len(), cases.len());

    let mut failures = Vec::new();
    let mut skipped = 0;
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for (case, want) in cases.iter().zip(want) {
        let Some(outcome) = run_case(case) else {
            skipped += 1;
            continue;
        };
        *counts.entry(case.op.clone()).or_default() += 1;
        let mut result = CaseResult { op: case.op.clone(), name: case.name.clone(), ..Default::default() };
        match outcome {
            Ok(raw) => result.result = raw,
            Err(err) => result.error = format!("{err:#}"),
        }
        let got = mask_format_details(&json::marshal_string(&result).unwrap());
        let want = mask_format_details(want);
        if got != want {
            failures.push(format!("  go:   {want}\n  rust: {got}"));
        }
    }
    eprintln!("compared {counts:?}, skipped {skipped}");
    assert!(failures.is_empty(), "{} of {} cases differ:\n{}", failures.len(), cases.len(), failures.join("\n"));
}

/// Masks the checker-specific detail of `format` and regex failures (see
/// the module docs).
fn mask_format_details(line: &str) -> String {
    static DETAIL: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    let re = DETAIL.get_or_init(|| regex::Regex::new(r#"is not valid ([a-z0-9-]+): ((?:[^"\\]|\\.)*?)( - at |")"#).unwrap());
    re.replace_all(line, "is not valid $1: <detail>$3").into_owned()
}
