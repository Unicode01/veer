//! The catalog loader, the hot reload fingerprints and update selection,
//! the runtime capabilities, the service checks and the pure parts of the
//! runtime updates against the Go daemon: tests/fixtures/plugin_catalog/
//! cases.json holds generated inputs (plugin directory trees with valid and
//! broken manifests, duplicate and reserved IDs, missing and escaping
//! control files, native libraries, relationships, stored enabled states
//! and records; directory pairs for updates and merges; selections;
//! configs; services; net_access policies) and results.jsonl what Go (on
//! Linux) makes of each, from tests/gocompat/plugin_catalog_fixture_test.go.txt.
//! Every line must match byte for byte. Cases marked `linux_only` (modes,
//! symlinks, the native host triple, host compatibility) run on Linux only;
//! off Linux a catalog case whose expected text holds an OS error is
//! skipped too (counted), as Windows words those differently.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use veer_app::model::{Config, LoadedPlugin, PluginAction, PluginCatalog, PluginCatalogUpdate, PluginControl, PluginResource, PluginService};
use veer_app::plugin_control::{plugin_control_has_any_net_access, plugin_control_has_net_access, plugin_control_net_endpoint_policy_for, plugin_control_registration_allowed, plugin_control_stability_allowed, plugin_interface_pattern_matches};
use veer_app::plugin_hot_reload::{
    build_plugin_catalog_fingerprint, build_plugin_directory_fingerprint, merge_selected_plugin_catalog_updates, normalize_plugin_catalog_update_selection,
    plugin_catalog_updates_between_dirs, remove_plugin_catalog_snapshot, snapshot_plugin_catalog_directory, PluginCatalogFingerprintCache, PluginCatalogScanMode,
};
use veer_app::plugin_runtime::{load_plugin_catalog_with_state, plugin_runtime_capabilities};
use veer_app::plugin_runtime_update::{plugin_catalog_may_affect_active_core_plans, plugin_may_affect_active_core_plans, plugin_resource_affects_active_core_plans, plugin_resource_mutation_status};
use veer_app::plugin_services::{plugin_service_contract_signature, validate_plugin_service_contract_upgrade, validate_plugin_services};
use veer_gocompat::go_json_struct;
use veer_gocompat::json::{self, GoMap, GoSlice, GoValue, RawJson};
use veer_gocompat::time::GoTime;

const CASES: &str = include_str!("fixtures/plugin_catalog/cases.json");
const RESULTS: &str = include_str!("fixtures/plugin_catalog/results.jsonl");

go_json_struct! {
    #[derive(Debug, Default, Clone)]
    struct Case ["app.riirCatalogCase"] {
        op: String => "op",
        name: String => "name",
        linux_only: bool => "linux_only" [omitempty],
        data: RawJson => "data",
    }
}

go_json_struct! {
    #[derive(Debug, Default)]
    struct CaseResult ["app.riirCatalogResult"] {
        op: String => "op",
        name: String => "name",
        result: RawJson => "result" [omitempty],
        error: String => "error" [omitempty],
    }
}

go_json_struct! {
    #[derive(Debug, Default, Clone)]
    struct TreeEntry ["app.riirTreeEntry"] {
        path: String => "path",
        dir: bool => "dir" [omitempty],
        content: String => "content" [omitempty],
        mode: u32 => "mode" [omitempty],
        symlink: String => "symlink" [omitempty],
        mtime_ns: i64 => "mtime_ns" [omitempty],
        fill: String => "fill" [omitempty],
        repeat: i64 => "repeat" [omitempty],
    }
}

go_json_struct! {
    #[derive(Debug, Default, Clone)]
    struct Tree ["app.riirTree"] {
        missing: bool => "missing" [omitempty],
        file: bool => "file" [omitempty],
        entries: GoSlice<TreeEntry> => "entries",
    }
}

go_json_struct! {
    #[derive(Debug, Default)]
    struct StateRow ["store.PluginState"] {
        plugin_id: String => "PluginID",
        enabled: bool => "Enabled",
    }
}

go_json_struct! {
    #[derive(Debug, Default)]
    struct RecordRow ["app.riirRecord"] {
        plugin_id: String => "plugin_id",
        resource_id: String => "resource_id",
        record_key: String => "record_key",
        data_json: String => "data_json",
        enabled: bool => "enabled",
        repeat: i64 => "repeat" [omitempty],
    }
}

go_json_struct! {
    #[derive(Debug, Default)]
    struct CatalogInput ["app.riirCatalogInput"] {
        config: RawJson => "config",
        tree: Tree => "tree",
        with_db: bool => "with_db",
        states: GoSlice<StateRow> => "states" [omitempty],
        records: GoSlice<RecordRow> => "records" [omitempty],
    }
}

go_json_struct! {
    #[derive(Debug, Default)]
    struct UpdatesInput ["app.riirUpdatesInput"] {
        applied: Tree => "applied",
        detected: Tree => "detected",
        selected: GoSlice<String> => "selected" [omitempty],
    }
}

go_json_struct! {
    #[derive(Debug, Default)]
    struct SelectionInput ["app.riirSelectionInput"] {
        ids: GoSlice<String> => "ids",
        updates: GoSlice<PluginCatalogUpdate> => "updates",
    }
}

go_json_struct! {
    #[derive(Debug, Default)]
    struct CapabilitiesInput ["app.riirCapabilitiesInput"] {
        config: RawJson => "config",
        nil: bool => "nil",
    }
}

go_json_struct! {
    #[derive(Debug, Default)]
    struct PluginJson ["app.riirPluginJSON"] {
        id: String => "id",
        version: String => "version",
        stability: String => "stability",
        status: String => "status",
        actions: GoSlice<PluginAction> => "actions",
        resources: GoSlice<PluginResource> => "resources",
        services: GoSlice<PluginService> => "services",
    }
}

go_json_struct! {
    #[derive(Debug, Default)]
    struct ServicesInput ["app.riirServicesInput"] {
        plugin: RawJson => "plugin",
        candidate: RawJson => "candidate" [omitempty],
    }
}

go_json_struct! {
    #[derive(Debug, Default)]
    struct CorePlansInput ["app.riirCorePlansInput"] {
        plugin: RawJson => "plugin",
        resource: PluginResource => "resource",
        config: RawJson => "config",
    }
}

go_json_struct! {
    #[derive(Debug, Default)]
    struct NetPolicyInput ["app.riirNetPolicyInput"] {
        control: RawJson => "control",
        operation: String => "operation",
        interface: String => "interface",
        host: String => "host",
        ip: String => "ip",
        port: i64 => "port",
    }
}

go_json_struct! {
    #[derive(Debug, Default, Clone)]
    struct UpdateRow ["app.riirUpdateRow"] {
        plugin_id: String => "plugin_id",
        source: String => "source" [omitempty],
        name: String => "name" [omitempty],
        kind: String => "kind" [omitempty],
        change: String => "change",
        applied_version: String => "applied_version" [omitempty],
        detected_version: String => "detected_version" [omitempty],
        applied_source: String => "applied_source",
        detected_source: String => "detected_source",
    }
}

fn decode<T: json::Unmarshal + Default>(raw: &RawJson) -> T {
    let mut out = T::default();
    json::unmarshal(raw.as_bytes(), &mut out).expect("decode case data");
    out
}

fn decode_plugin(raw: &RawJson) -> LoadedPlugin {
    let p: PluginJson = decode(raw);
    let mut plugin = LoadedPlugin { plugin_manifest_id: p.id, plugin_manifest__version: p.version, plugin_manifest__stability: p.stability, ..Default::default() };
    plugin.status = p.status;
    plugin.actions = p.actions;
    plugin.resources = p.resources;
    plugin.services = p.services;
    plugin
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> TempDir {
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!("veer-catalog-fixture-{}-{tag}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::SeqCst)));
        std::fs::create_dir_all(&dir).unwrap();
        TempDir(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        #[cfg(unix)]
        let _ = std::process::Command::new("chmod").args(["-R", "u+rwx"]).arg(&self.0).status();
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn set_mtime(path: &Path, nanos: i64) {
    let time = std::time::UNIX_EPOCH + std::time::Duration::from_nanos(nanos as u64);
    #[cfg(target_os = "linux")]
    {
        let ts = rustix::fs::Timespec { tv_sec: nanos / 1_000_000_000, tv_nsec: nanos % 1_000_000_000 };
        let _ = time;
        rustix::fs::utimensat(rustix::fs::CWD, path, &rustix::fs::Timestamps { last_access: ts, last_modification: ts }, rustix::fs::AtFlags::empty()).expect("utimensat");
    }
    #[cfg(not(target_os = "linux"))]
    {
        let file = std::fs::OpenOptions::new().write(true).open(path).or_else(|_| std::fs::File::open(path)).unwrap();
        let _ = file.set_times(std::fs::FileTimes::new().set_accessed(time).set_modified(time));
    }
}

#[cfg(unix)]
fn chmod(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

#[cfg(not(unix))]
fn chmod(_path: &Path, _mode: u32) {}

fn write_tree(root: &Path, tree: &Tree) {
    if tree.missing {
        return;
    }
    if tree.file {
        std::fs::write(root, "not a directory").unwrap();
        chmod(root, 0o600);
        set_mtime(root, 1_700_000_000_000_000_000);
        return;
    }
    std::fs::create_dir_all(root).unwrap();
    for entry in tree.entries.iter() {
        let path = root.join(&entry.path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        if entry.dir {
            std::fs::create_dir_all(&path).unwrap();
        } else if !entry.symlink.is_empty() {
            #[cfg(unix)]
            std::os::unix::fs::symlink(&entry.symlink, &path).unwrap();
            continue;
        } else {
            let content = format!("{}{}", entry.fill.repeat(entry.repeat as usize), entry.content);
            std::fs::write(&path, content).unwrap();
        }
        let mode = if entry.mode != 0 { entry.mode } else if entry.dir { 0o755 } else { 0o644 };
        chmod(&path, mode);
    }
    let mut paths: Vec<&TreeEntry> = tree.entries.iter().filter(|entry| entry.symlink.is_empty()).collect();
    paths.sort_by(|a, b| b.path.cmp(&a.path));
    for entry in paths {
        let mtime = tree.entries.iter().filter(|other| other.path == entry.path && other.mtime_ns != 0).map(|other| other.mtime_ns).last().unwrap_or(1_700_000_000_000_000_000);
        set_mtime(&root.join(&entry.path), mtime);
    }
}

fn path_text(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

/// The text with every spelling of each path (as written, JSON-escaped,
/// with forward slashes) replaced.
fn replace_paths(text: &str, replacements: &[(&str, &str)]) -> String {
    let mut out = text.to_string();
    for (from, to) in replacements {
        let escaped = String::from_utf8(json::marshal(&GoValue::String(from.to_string())).unwrap()).unwrap();
        let escaped = &escaped[1..escaped.len() - 1];
        out = out.replace(escaped, to).replace(from, to).replace(&from.replace('\\', "/"), to);
    }
    out
}

fn update_rows(updates: &[PluginCatalogUpdate]) -> Vec<UpdateRow> {
    let mut rows: Vec<(String, UpdateRow)> = updates
        .iter()
        .map(|update| {
            let row = UpdateRow {
                plugin_id: update.plugin_id.clone(),
                source: update.source.clone(),
                name: update.name.clone(),
                kind: update.kind.clone(),
                change: update.change.clone(),
                applied_version: update.applied_version.clone(),
                detected_version: update.detected_version.clone(),
                applied_source: update.applied_source.clone(),
                detected_source: update.detected_source.clone(),
            };
            (String::from_utf8(json::marshal(&row).unwrap()).unwrap(), row)
        })
        .collect();
    rows.sort_by(|a, b| a.0.cmp(&b.0));
    rows.into_iter().map(|(_, row)| row).collect()
}

fn object(entries: Vec<(&str, GoValue)>) -> GoValue {
    GoValue::Object(entries.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
}

fn raw<T: json::Marshal>(value: &T) -> RawJson {
    RawJson::new(json::marshal(value).unwrap())
}

fn mask_capabilities(caps: &mut veer_app::model::PluginRuntimeCapabilities) {
    caps.host_os = "$OS".into();
    caps.host_arch = "$ARCH".into();
    caps.kernel_release.clear();
    caps.available_features = GoSlice::default();
    caps.feature_status = GoMap::nil();
}

fn run_case(case: &Case) -> CaseResult {
    let mut out = CaseResult { op: case.op.clone(), name: case.name.clone(), ..Default::default() };
    match case.op.as_str() {
        "catalog" => {
            let input: CatalogInput = decode(&case.data);
            let mut cfg: Config = decode(&input.config);
            let base = TempDir::new("catalog");
            let dir = base.0.join("plugins");
            write_tree(&dir, &input.tree);
            cfg.plugins_dir = path_text(&dir);
            let db_dir = TempDir::new("db");
            let db = if input.with_db || !input.records.is_empty() || !input.states.is_empty() {
                let db = veer_store::init_db(&path_text(&db_dir.0.join("t.db"))).unwrap();
                for state in input.states.iter() {
                    veer_store::set_plugin_enabled(&db, &state.plugin_id, state.enabled).unwrap();
                }
                for item in input.records.iter() {
                    let mut record = veer_store::PluginRecord {
                        plugin_id: item.plugin_id.clone(),
                        resource_id: item.resource_id.clone(),
                        record_key: item.record_key.clone(),
                        data_json: item.data_json.clone(),
                        enabled: item.enabled,
                        ..Default::default()
                    };
                    if item.repeat > 0 {
                        record.data_json = format!("\"{}\"", "z".repeat(item.repeat as usize));
                    }
                    veer_store::add_plugin_record(&db, &record).unwrap();
                }
                Some(db)
            } else {
                None
            };
            let mut catalog: PluginCatalog = load_plugin_catalog_with_state(Some(&cfg), db.as_ref().map(|db| db as &dyn veer_store::RuleStore));
            mask_capabilities(&mut catalog.runtime);
            let text = String::from_utf8(json::marshal(&catalog).unwrap()).unwrap();
            out.result = RawJson::new(replace_paths(&text, &[(&path_text(&dir), "$DIR")]).into_bytes());
            if let Some(db) = db {
                let _ = db.close();
            }
        }
        "fingerprint" => {
            let tree: Tree = decode(&case.data);
            let base = TempDir::new("fp");
            let dir = base.0.join("plugins");
            write_tree(&dir, &tree);
            let dir_text = path_text(&dir);
            let (fingerprint, err) = build_plugin_directory_fingerprint(&dir_text);
            out.result = raw(&fingerprint);
            if let Some(err) = err {
                out.error = replace_paths(&format!("{err:#}"), &[(&dir_text, "$DIR")]);
            }
            let cfg = Config { plugins_dir: dir_text.clone(), plugins_enabled_setting: Some(Box::new(true)), ..Default::default() };
            assert_eq!(build_plugin_catalog_fingerprint(Some(&cfg)).0, fingerprint, "{}: catalog fingerprint differs", case.name);
            let mut cache = PluginCatalogFingerprintCache::default();
            let first = cache.fingerprint(&dir_text, GoTime::unix(0, 1), PluginCatalogScanMode::Auto).0;
            let second = cache.fingerprint(&dir_text, GoTime::unix(0, 2), PluginCatalogScanMode::TrustStat).0;
            assert!(first == fingerprint && second == fingerprint, "{}: cached fingerprint differs", case.name);
        }
        "updates" | "merge" => {
            let input: UpdatesInput = decode(&case.data);
            let base = TempDir::new("updates");
            let applied_src = base.0.join("applied-src");
            let detected_src = base.0.join("detected-src");
            write_tree(&applied_src, &input.applied);
            write_tree(&detected_src, &input.detected);
            if case.op == "updates" {
                out.result = raw(&update_rows(&plugin_catalog_updates_between_dirs(&path_text(&applied_src), &path_text(&detected_src))));
                return out;
            }
            let enabled = |dir: &Path| Config { plugins_dir: path_text(dir), plugins_enabled_setting: Some(Box::new(true)), ..Default::default() };
            let (applied, _, err) = snapshot_plugin_catalog_directory(Some(&enabled(&applied_src)));
            assert!(err.is_none(), "{err:?}");
            let (detected, _, err) = snapshot_plugin_catalog_directory(Some(&enabled(&detected_src)));
            assert!(err.is_none(), "{err:?}");
            let updates = plugin_catalog_updates_between_dirs(&applied, &detected);
            let mut selected: Vec<String> = input.selected.to_vec();
            if selected.is_empty() {
                selected = updates.iter().map(|update| update.plugin_id.clone()).collect();
            }
            match merge_selected_plugin_catalog_updates(&applied, &detected, &updates, &selected) {
                Err(err) => out.error = replace_paths(&format!("{err:#}"), &[(&applied, "$APPLIED"), (&detected, "$DETECTED")]),
                Ok((merged, fingerprint)) => {
                    assert_eq!(build_plugin_directory_fingerprint(&merged).0, fingerprint, "{}: merged fingerprint differs", case.name);
                    // Go marshals map[string]any{"fingerprint", "remaining"}: keys
                    // sorted, but each row keeps its struct field order.
                    let remaining = update_rows(&plugin_catalog_updates_between_dirs(&merged, &detected));
                    let mut text = b"{\"fingerprint\":".to_vec();
                    text.extend(json::marshal(&fingerprint).unwrap());
                    text.extend_from_slice(b",\"remaining\":");
                    text.extend(json::marshal(&remaining).unwrap());
                    text.push(b'}');
                    out.result = RawJson::new(text);
                    let _ = remove_plugin_catalog_snapshot(&merged);
                }
            }
            let _ = remove_plugin_catalog_snapshot(&applied);
            let _ = remove_plugin_catalog_snapshot(&detected);
        }
        "selection" => {
            let input: SelectionInput = decode(&case.data);
            match normalize_plugin_catalog_update_selection(&input.ids, &input.updates) {
                Ok(selected) => out.result = raw(&GoSlice::from(selected)),
                Err(err) => out.error = format!("{err:#}"),
            }
        }
        "capabilities" => {
            let input: CapabilitiesInput = decode(&case.data);
            let cfg: Option<Config> = if input.nil { None } else { Some(decode(&input.config)) };
            let mut caps = plugin_runtime_capabilities(cfg.as_ref());
            mask_capabilities(&mut caps);
            out.result = raw(&caps);
        }
        "services" => {
            let input: ServicesInput = decode(&case.data);
            let mut plugin = decode_plugin(&input.plugin);
            if let Err(err) = validate_plugin_services(&mut plugin) {
                out.error = format!("{err:#}");
            }
            let signatures: Vec<GoValue> = plugin.services.iter().map(|service| GoValue::String(plugin_service_contract_signature(&plugin, service))).collect();
            let services = String::from_utf8(json::marshal(&plugin.services).unwrap()).unwrap();
            let signatures = String::from_utf8(json::marshal(&GoValue::Array(signatures)).unwrap()).unwrap();
            out.result = RawJson::new(format!(r#"{{"services":{services},"signatures":{signatures}}}"#).into_bytes());
        }
        "service_upgrade" => {
            let input: ServicesInput = decode(&case.data);
            let previous = decode_plugin(&input.plugin);
            let candidate = decode_plugin(&input.candidate);
            match validate_plugin_service_contract_upgrade(&previous, &candidate) {
                Ok(()) => out.result = raw(&GoValue::String("ok".into())),
                Err(err) => out.error = format!("{err:#}"),
            }
        }
        "core_plans" => {
            let input: CorePlansInput = decode(&case.data);
            let plugin = decode_plugin(&input.plugin);
            let cfg: Config = decode(&input.config);
            let catalog = PluginCatalog { plugins: vec![plugin.clone()].into(), ..Default::default() };
            let allowed = |(ok, reason): (bool, String)| object(vec![("ok", GoValue::Bool(ok)), ("reason", GoValue::String(reason))]);
            out.result = raw(&object(vec![
                ("mutation_status", GoValue::String(plugin_resource_mutation_status(&input.resource).into())),
                ("resource_affects", GoValue::Bool(plugin_resource_affects_active_core_plans(&plugin, &input.resource, Some(&cfg)))),
                ("plugin_may_affect", GoValue::Bool(plugin_may_affect_active_core_plans(&plugin, Some(&cfg)))),
                ("catalog_may_affect", GoValue::Bool(plugin_catalog_may_affect_active_core_plans(&catalog, Some(&cfg)))),
                ("stability_allowed", allowed(plugin_control_stability_allowed(&plugin, Some(&cfg)))),
                ("registration_allowed", allowed(plugin_control_registration_allowed(&plugin))),
            ]));
        }
        "net_policy" => {
            let input: NetPolicyInput = decode(&case.data);
            let control: Option<Box<PluginControl>> = {
                let mut control: Option<Box<PluginControl>> = None;
                json::unmarshal(input.control.as_bytes(), &mut control).unwrap();
                control
            };
            let plugin = LoadedPlugin { plugin_manifest_id: "p".into(), plugin_manifest__control: control, ..Default::default() };
            let ip = if input.ip.is_empty() { None } else { input.ip.parse().ok() };
            let (policy, result) = plugin_control_net_endpoint_policy_for(&plugin, &input.operation, &input.interface, &input.host, ip, input.port);
            if let Err(err) = result {
                out.error = format!("{err:#}");
            }
            out.result = raw(&object(vec![
                ("authorized", GoValue::Bool(policy.authorized)),
                ("any_ip", GoValue::Bool(policy.any_ip)),
                ("prefixes", GoValue::Int(policy.prefixes.len() as i64)),
                ("has_access", GoValue::Bool(plugin_control_has_net_access(&plugin, &input.operation, &input.interface))),
                ("has_any", GoValue::Bool(plugin_control_has_any_net_access(&plugin, &input.operation))),
                ("pattern_hit", GoValue::Bool(plugin_interface_pattern_matches(&format!("{}*", input.interface), &format!("{}x", input.interface)))),
            ]));
        }
        other => panic!("unknown op {other}"),
    }
    out
}

/// Whether this process runs as root (Linux: the effective UID in
/// /proc/self/status; elsewhere modes do not stop reads, as for root).
fn running_as_root() -> bool {
    if !cfg!(target_os = "linux") {
        return true;
    }
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|status| status.lines().find(|line| line.starts_with("Uid:")).and_then(|line| line.split_whitespace().nth(2).map(|euid| euid == "0")))
        .unwrap_or(false)
}

/// Whether an expected line carries an OS error text (Windows words those
/// differently).
fn os_error_text(line: &str) -> bool {
    ["no such file", "permission denied", "is a directory", "not a directory", "too many levels", "lstat ", "openat ", "readlink "].iter().any(|needle| line.contains(needle))
}

#[cfg_attr(not(feature = "plugin-host"), ignore = "loads plugins from a directory")]
#[test]
fn plugin_catalog_matches_go() {
    let mut cases: GoSlice<Case> = GoSlice::default();
    json::unmarshal(CASES.as_bytes(), &mut cases).expect("decode cases.json");
    let expected: Vec<&str> = RESULTS.lines().collect();
    assert_eq!(cases.len(), expected.len(), "cases.json and results.jsonl disagree; regenerate both with the Go side");
    let mut skipped: BTreeMap<&str, usize> = BTreeMap::new();
    let mut failures: Vec<String> = Vec::new();
    // A kernel compatibility error names the host's kernel release (the
    // corpus was recorded on the test box).
    let host_kernel = regex::Regex::new(r"host is [^\x22\\]+").expect("regex");
    for (case, want) in cases.iter().zip(expected.iter()) {
        if case.linux_only && !cfg!(target_os = "linux") {
            *skipped.entry("linux_only").or_default() += 1;
            continue;
        }
        if !cfg!(target_os = "linux") && case.op == "catalog" && os_error_text(want) {
            *skipped.entry("os_error_text").or_default() += 1;
            continue;
        }
        // Recorded on amd64: a plugin limited to one architecture is
        // accepted or rejected by the host's (x86_64 runs them).
        if case.name.starts_with("compat_host_architectures_") && std::env::consts::ARCH != "x86_64" {
            *skipped.entry("host_arch").or_default() += 1;
            continue;
        }
        // Recorded as root, which reads a manifest whatever its mode.
        if case.name == "manifest_unreadable_mode" && !running_as_root() {
            *skipped.entry("needs_root").or_default() += 1;
            continue;
        }
        let got = String::from_utf8(json::marshal(&run_case(case)).unwrap()).unwrap();
        let got = host_kernel.replace_all(&got, "host is $$KERNEL").into_owned();
        let want = &host_kernel.replace_all(want, "host is $$KERNEL").into_owned();
        if got != *want {
            let at = got.bytes().zip(want.bytes()).position(|(a, b)| a != b).unwrap_or(got.len().min(want.len()));
            let from = at.saturating_sub(120);
            let clip = |text: &str| text.get(from..(at + 200).min(text.len())).unwrap_or("").to_string();
            failures.push(format!("{} {} (at byte {at}):\n  got  ...{}\n  want ...{}", case.op, case.name, clip(&got), clip(want)));
        }
    }
    eprintln!("plugin catalog fixtures: {} cases, skipped {skipped:?}", cases.len());
    assert!(failures.is_empty(), "{} mismatches:\n{}", failures.len(), failures.join("\n"));
}
