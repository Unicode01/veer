//! The Rust half of tests/gocompat/plugin_repository_fixture_test.go.txt:
//! the fixtures Go wrote (tests/fixtures/plugin_repository/) replayed here.
//!
//! - archives.json: the gzip stream and `veer plugin pack` archives, byte
//!   for byte (sha256 and length);
//! - publisher.json: each `veer plugin repository` step run again from the
//!   workspace Go left before it, with Go's keys (read back from the
//!   workspace) and Go's clock (read back from the times it wrote): same
//!   output, same workspace files byte for byte;
//! - client.json: the package manager over the same public trees (a local
//!   HTTPS server): same results, repository state files, metadata cache
//!   bytes, provenance and audit rows (times, ids, URLs masked); and Go's
//!   repository state refreshed here;
//! - attacks.json: the same outcome (error text) for every phase;
//! - validation.jsonl: the same line for every pure check.
//!
//! VEER_TEST_REPOSITORY_FIXTURES=<dir> replays fixtures Go wrote elsewhere
//! (the same cases.json, Go run on Linux) instead of the committed ones.

use std::collections::BTreeMap;
use std::path::Path;

use veer_gocompat::json::{self, GoValue, Marshal};
use veer_gocompat::time::{GoDuration, GoTime, RFC3339_NANO};

use super::test_support::TestHttpsServer;
use super::*;
use crate::db::test_support::TempDir as TestDir;
use crate::model::{PluginPackageApplyRequest, PluginRepositoryPolicyRequest, PluginRepositoryPublisherState};
use crate::plugin_package_trust::test_support::new_plugin_package_manager_for_test;
use crate::plugin_repository_tuf::{test_clock, Metadata, RootType, TargetsType};

const CASES: &str = include_str!("../../tests/fixtures/plugin_repository/cases.json");
const ARCHIVES: &str = include_str!("../../tests/fixtures/plugin_repository/archives.json");
// publisher.json and client.json carry OS-dependent values (Linux adds file
// modes, and a staged package's candidate fingerprint covers its files'
// modes), so Linux replays the pair Go wrote on Linux.
#[cfg(not(target_os = "linux"))]
const PUBLISHER: &str = include_str!("../../tests/fixtures/plugin_repository/publisher.json");
#[cfg(not(target_os = "linux"))]
const CLIENT: &str = include_str!("../../tests/fixtures/plugin_repository/client.json");
#[cfg(target_os = "linux")]
const PUBLISHER: &str = include_str!("../../tests/fixtures/plugin_repository/linux/publisher.json");
#[cfg(target_os = "linux")]
const CLIENT: &str = include_str!("../../tests/fixtures/plugin_repository/linux/client.json");
const ATTACKS: &str = include_str!("../../tests/fixtures/plugin_repository/attacks.json");
const VALIDATION: &str = include_str!("../../tests/fixtures/plugin_repository/validation.jsonl");

type Object = BTreeMap<String, GoValue>;

/// A fixture: the file of that name in $VEER_TEST_REPOSITORY_FIXTURES when
/// set (fixtures Go wrote on another OS, e.g. Linux), else the committed one.
fn fixture(name: &str, committed: &str) -> String {
    match std::env::var_os("VEER_TEST_REPOSITORY_FIXTURES") {
        Some(dir) => std::fs::read_to_string(Path::new(&dir).join(name)).unwrap_or_else(|err| panic!("fixture {name}: {err}")),
        None => committed.to_string(),
    }
}

fn parse(text: &str) -> Object {
    json::from_slice(text.as_bytes()).expect("fixture JSON")
}

fn field<'a>(value: &'a GoValue, key: &str) -> &'a GoValue {
    value.get(key).unwrap_or(&GoValue::Nil)
}

fn s(value: &GoValue) -> String {
    value.as_str().unwrap_or_default().to_string()
}

fn b64(value: &GoValue) -> Vec<u8> {
    veer_gocompat::base64::decode_string(&s(value)).expect("base64")
}

fn sha256_hex(data: &[u8]) -> String {
    hex_encode(&Sha256::digest(data))
}

// ---- generated inputs (Go riirRandom, riirText, riirGenerate) ----

fn random(seed: u64, n: usize) -> Vec<u8> {
    let mut x = seed ^ 0x9E3779B97F4A7C15;
    if x == 0 {
        x = 1;
    }
    let mut out = Vec::with_capacity(n);
    while out.len() < n {
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        let v = x.wrapping_mul(0x2545F4914F6CDD1D);
        for i in 0..8 {
            if out.len() < n {
                out.push((v >> (8 * i)) as u8);
            }
        }
    }
    out
}

fn text(first_line: usize, n: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(n + 64);
    let mut i = first_line;
    while out.len() < n {
        out.extend_from_slice(format!("line {i}: the quick brown fox jumps over the lazy dog\n").as_bytes());
        i += 1;
    }
    out.truncate(n);
    out
}

fn generate(kind: &str, size: usize, seed: u64) -> Vec<u8> {
    match kind {
        "zeros" => vec![0; size],
        "text" => text(0, size),
        "random" => random(seed, size),
        "mixed" => {
            let mut out: Vec<u8> = Vec::with_capacity(size + 1000);
            let mut b = 0usize;
            while out.len() < size {
                match b % 3 {
                    0 => out.extend_from_slice(&random(seed + b as u64, 1000)),
                    1 => out.extend_from_slice(&text(b * 20, 1000)),
                    _ => {
                        let block = out[(b - 2) * 1000..(b - 1) * 1000].to_vec();
                        out.extend_from_slice(&block);
                    }
                }
                b += 1;
            }
            out.truncate(size);
            out
        }
        other => panic!("unknown kind {other}"),
    }
}

// ---- masking (Go riirMaskPaths, riirMaskAll, riirErrText) ----

fn mask_paths(text: &str, root: &str, json: bool) -> String {
    let mut text = text.to_string();
    if !root.is_empty() {
        text = text.replace(&root.replace('\\', "\\\\"), "$ROOT");
        text = text.replace(root, "$ROOT");
        text = text.replace(&root.replace('\\', "/"), "$ROOT");
    }
    if json {
        text.replace("\\\\", "/")
    } else {
        text.replace('\\', "/")
    }
}

fn time_pattern() -> regex::Regex {
    regex::Regex::new(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]+)?(Z|[+-][0-9]{2}:[0-9]{2})").expect("regex")
}

fn id_pattern() -> regex::Regex {
    regex::Regex::new(r"(?-u:\b)[0-9a-f]{32}(?-u:\b)").expect("regex")
}

fn mask_times_ids(text: &str) -> String {
    let text = time_pattern().replace_all(text, "$$TIME").into_owned();
    id_pattern().replace_all(&text, "$$ID").into_owned()
}

fn mask_all(text: &str, root: &str, url: &str) -> String {
    let mut text = text.to_string();
    if !url.is_empty() {
        text = text.replace(url, "$URL");
    }
    mask_times_ids(&mask_paths(&text, root, true))
}

fn err_text<T>(result: &Result<T>, root: &str, url: &str) -> String {
    match result {
        Ok(_) => String::new(),
        Err(err) => {
            let mut text = format!("{err:#}");
            if !url.is_empty() {
                text = text.replace(url, "$URL");
            }
            mask_times_ids(&mask_paths(&text, root, false))
        }
    }
}

fn indent<T: Marshal + ?Sized>(value: &T) -> String {
    String::from_utf8(json::marshal_indent(value, "", "  ").expect("marshal")).expect("utf8")
}

/// The CLI run as Go's riirCLI: stdout, and the error with stderr.
fn cli(args: &[String]) -> (Vec<u8>, Result<()>) {
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    crate::plugin_package_cli::tests::run_cli(&args)
}

// ---- archives ----

#[test]
fn gzip_streams_match_go() {
    let cases = parse(&fixture("cases.json", CASES));
    let archives = parse(&fixture("archives.json", ARCHIVES));
    let want = field(&GoValue::Object(archives), "gzip").as_array().expect("gzip").clone();
    let cases = field(&GoValue::Object(cases), "gzip").as_array().expect("gzip").clone();
    assert_eq!(cases.len(), want.len());
    for (case, want) in cases.iter().zip(want.iter()) {
        let name = s(field(case, "name"));
        let size = field(case, "size").as_f64().unwrap_or_default() as usize;
        let seed = field(case, "seed").as_f64().unwrap_or_default() as u64;
        let data = generate(&s(field(case, "kind")), size, seed);
        let mut gzip = crate::plugin_package_cli::goarchive::GoGzipWriter::new(Vec::new());
        std::io::Write::write_all(&mut gzip, &data).expect("write");
        let out = gzip.finish().expect("finish");
        if let Some(expected) = want.get("base64").and_then(GoValue::as_str) {
            assert_eq!(veer_gocompat::base64::encode_to_string(&out), expected, "gzip {name}: bytes");
        }
        assert_eq!(out.len() as f64, field(want, "length").as_f64().unwrap_or_default(), "gzip {name}: length");
        assert_eq!(sha256_hex(&out), s(field(want, "sha256")), "gzip {name}: sha256");
    }
}

#[test]
fn pack_archives_match_go() {
    let cases = GoValue::Object(parse(&fixture("cases.json", CASES)));
    let archives = GoValue::Object(parse(&fixture("archives.json", ARCHIVES)));
    let want = field(&archives, "pack").as_array().expect("pack");
    for (case, want) in field(&cases, "pack").as_array().expect("pack").iter().zip(want.iter()) {
        let name = s(field(case, "name"));
        let dir = TestDir::new();
        let root = dir.0.to_string_lossy().into_owned();
        let plugin_id = s(field(case, "plugin_id"));
        let source = dir.0.join(&plugin_id);
        std::fs::create_dir_all(&source).expect("source");
        std::fs::write(source.join("plugin.json"), s(field(case, "manifest"))).expect("manifest");
        for file in field(case, "files").as_array().expect("files") {
            if let Some(sub) = file.get("dir").and_then(GoValue::as_str) {
                std::fs::create_dir_all(source.join(sub)).expect("dir");
                continue;
            }
            let data = match file.get("text").and_then(GoValue::as_str) {
                Some(text) => text.as_bytes().to_vec(),
                None => generate(&s(field(file, "kind")), field(file, "size").as_f64().unwrap_or_default() as usize, field(file, "seed").as_f64().unwrap_or_default() as u64),
            };
            let path = source.join(s(field(file, "path")));
            std::fs::create_dir_all(path.parent().expect("parent")).expect("parent");
            std::fs::write(path, data).expect("file");
        }
        let archive = dir.0.join("out").join(format!("{plugin_id}.tar.gz"));
        let (output, result) = cli(&["pack".into(), "--source".into(), source.to_string_lossy().into_owned(), "--output".into(), archive.to_string_lossy().into_owned()]);
        assert_eq!(mask_paths(&String::from_utf8_lossy(&output), &root, true), s(field(want, "output")), "pack {name}: output");
        assert_eq!(err_text(&result, &root, ""), want.get("error").map(s).unwrap_or_default(), "pack {name}: error");
        if result.is_ok() {
            let data = std::fs::read(&archive).expect("archive");
            if let Some(expected) = want.get("base64").and_then(GoValue::as_str) {
                assert_eq!(veer_gocompat::base64::encode_to_string(&data), expected, "pack {name}: bytes");
            }
            assert_eq!(sha256_hex(&data), s(field(want, "sha256")), "pack {name}: sha256");
        }
    }
}

// ---- publisher ----

/// The workspace after each step (Go's diffs applied in order).
fn publisher_states(steps: &[GoValue]) -> Vec<BTreeMap<String, Vec<u8>>> {
    let mut state: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut out = Vec::new();
    for step in steps {
        if let Some(files) = step.get("files").and_then(GoValue::as_object) {
            for (path, data) in files {
                state.insert(path.clone(), b64(data));
            }
        }
        if let Some(removed) = step.get("removed").and_then(GoValue::as_array) {
            for path in removed {
                state.remove(&s(path));
            }
        }
        out.push(state.clone());
    }
    out
}

fn materialize(dir: &Path, files: &BTreeMap<String, Vec<u8>>) {
    for (path, data) in files {
        let target = dir.join(path);
        std::fs::create_dir_all(target.parent().expect("parent")).expect("mkdir");
        std::fs::write(&target, data).expect("write");
    }
}

/// Go riirDumpModes: the permission bits of `root` and everything under it
/// (Unix only; Go records none on Windows).
fn dump_modes(root: &Path, prefix: &str) -> BTreeMap<String, String> {
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut out = BTreeMap::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fn walk(root: &Path, path: &Path, prefix: &str, out: &mut BTreeMap<String, String>) {
            let Ok(info) = std::fs::symlink_metadata(path) else { return };
            let rel = path.strip_prefix(root).expect("rel").to_string_lossy().into_owned();
            let rel = match (prefix.is_empty(), rel.is_empty()) {
                (true, true) => ".".to_string(),
                (true, false) => rel,
                (false, true) => prefix.to_string(),
                (false, false) => format!("{prefix}/{rel}"),
            };
            out.insert(rel, format!("{:04o}", info.permissions().mode() & 0o777));
            if info.is_dir() {
                for entry in std::fs::read_dir(path).expect("read_dir") {
                    walk(root, &entry.expect("entry").path(), prefix, out);
                }
            }
        }
        walk(root, root, prefix, &mut out);
    }
    #[cfg(not(unix))]
    let _ = (root, prefix);
    out
}

/// The modes Go recorded (`modes`), if any, as a sorted map.
fn want_modes(value: &GoValue) -> Option<BTreeMap<String, String>> {
    value.get("modes").and_then(GoValue::as_object).map(|modes| modes.iter().map(|(path, mode)| (path.clone(), s(mode))).collect())
}

/// A workspace restored with Go's modes: directories and the lock file Go
/// had (empty ones included), every entry chmod-ed as Go left it.
#[cfg(unix)]
fn apply_modes(dir: &Path, files: &BTreeMap<String, Vec<u8>>, modes: &BTreeMap<String, String>) {
    use std::os::unix::fs::PermissionsExt;
    for path in modes.keys() {
        let target = dir.join(path);
        if path == crate::plugin_repository_lock::PLUGIN_REPOSITORY_PUBLISHER_LOCK_FILE {
            std::fs::write(&target, b"").expect("lock file");
        } else if path != "." && !files.contains_key(path) {
            std::fs::create_dir_all(&target).expect("mkdir");
        }
    }
    // Deepest first, so a private directory is closed after its contents.
    for (path, mode) in modes.iter().rev() {
        let mode = u32::from_str_radix(mode, 8).expect("mode");
        std::fs::set_permissions(dir.join(path), std::fs::Permissions::from_mode(mode)).expect("chmod");
    }
}

fn dump_tree(dir: &Path) -> BTreeMap<String, Vec<u8>> {
    fn walk(root: &Path, dir: &Path, out: &mut BTreeMap<String, Vec<u8>>) {
        let Ok(entries) = std::fs::read_dir(dir) else { return };
        for entry in entries {
            let entry = entry.expect("entry");
            let path = entry.path();
            if entry.file_type().expect("type").is_dir() {
                walk(root, &path, out);
                continue;
            }
            let rel = path.strip_prefix(root).expect("rel").to_string_lossy().replace('\\', "/");
            if rel == crate::plugin_repository_lock::PLUGIN_REPOSITORY_PUBLISHER_LOCK_FILE {
                continue;
            }
            out.insert(rel, std::fs::read(&path).expect("read"));
        }
    }
    let mut out = BTreeMap::new();
    walk(dir, dir, &mut out);
    out
}

fn parse_time(value: &str) -> GoTime {
    GoTime::parse(RFC3339_NANO, value).unwrap_or_else(|err| panic!("time {value}: {err}"))
}

fn days(n: i64) -> GoDuration {
    GoDuration::from_secs(n * 24 * 60 * 60)
}

/// The instants Go's `time.Now()` calls returned during a step, read back
/// from what it wrote.
fn step_clock(name: &str, after: &BTreeMap<String, Vec<u8>>) -> Vec<GoTime> {
    let Some(state_data) = after.get("repository.json") else { return Vec::new() };
    let state: PluginRepositoryPublisherState = json::from_slice(state_data).expect("state");
    let updated = parse_time(&state.updated_at);
    let tree_now = || {
        let data = &after[&format!("public/metadata/{}.targets.json", state.metadata_version)];
        Metadata::<TargetsType>::from_bytes(data).expect("targets").signed.expires.add(days(-30))
    };
    let root_now = || {
        let data = &after[&format!("roots/{}.root.json", state.root_version)];
        Metadata::<RootType>::from_bytes(data).expect("root").signed.expires.add(days(-365))
    };
    if name == "init" {
        return vec![parse_time(&state.created_at), tree_now(), updated];
    }
    if name.starts_with("publish") {
        return vec![tree_now(), updated];
    }
    if name.starts_with("rotate_") && state.root_version > 1 {
        return vec![root_now(), updated.clone(), tree_now(), updated];
    }
    vec![updated]
}

fn key_seed(after: &BTreeMap<String, Vec<u8>>, role: &str, version: i64) -> [u8; 32] {
    let pem = &after[&format!("keys/{role}-{version}.pem")];
    let key = crate::plugin_repository_cli::parse_plugin_repository_private_key_pem(pem).expect("key");
    key[..32].try_into().expect("seed")
}

#[test]
fn publisher_steps_match_go() {
    let publisher = GoValue::Object(parse(&fixture("publisher.json", PUBLISHER)));
    let steps = field(&publisher, "steps").as_array().expect("steps").clone();
    let states = publisher_states(&steps);
    let archives = field(&publisher, "archives");
    for (i, step) in steps.iter().enumerate() {
        let name = s(field(step, "name"));
        let dir = TestDir::new();
        let root = dir.0.to_string_lossy().into_owned();
        std::fs::write(dir.0.join("published_stable-1.4.0.tar.gz"), b64(field(archives, "stable"))).expect("archive");
        std::fs::write(dir.0.join("published_preview-0.3.0-beta.1.tar.gz"), b64(field(archives, "preview"))).expect("archive");
        let workspace = dir.0.join("workspace");
        if i > 0 {
            std::fs::create_dir_all(&workspace).expect("workspace");
            materialize(&workspace, &states[i - 1]);
            #[cfg(unix)]
            if let Some(modes) = want_modes(&steps[i - 1]) {
                apply_modes(&workspace, &states[i - 1], &modes);
            }
        }
        let after = &states[i];
        let state: Option<PluginRepositoryPublisherState> = after.get("repository.json").map(|data| json::from_slice(data).expect("state"));
        let mut seeds = Vec::new();
        if name == "init" {
            for role in ["root", "targets", "snapshot", "timestamp"] {
                seeds.push(key_seed(after, role, 1));
            }
        } else if let Some(role) = name.strip_prefix("rotate_") {
            if let Some(version) = state.as_ref().and_then(|state| state.key_versions.get(role).copied()) {
                if after.contains_key(&format!("keys/{role}-{version}.pem")) {
                    seeds.push(key_seed(after, role, version));
                }
            }
        }
        crate::plugin_package_cli::test_seeds::set(seeds);
        test_clock::set_sequence(step_clock(&name, after));
        let args: Vec<String> = field(step, "args").as_array().expect("args").iter().map(|arg| s(arg).replace("$ROOT", &root)).collect();
        let (output, result) = cli(&args);
        test_clock::set(None);
        crate::plugin_package_cli::test_seeds::set(Vec::new());
        assert_eq!(err_text(&result, &root, ""), step.get("error").map(s).unwrap_or_default(), "step {name}: error");
        assert_eq!(mask_paths(&String::from_utf8_lossy(&output), &root, true), s(field(step, "output")), "step {name}: output");
        let got = dump_tree(&workspace);
        let paths: std::collections::BTreeSet<&String> = got.keys().chain(after.keys()).collect();
        for path in paths {
            match (got.get(path), after.get(path)) {
                (Some(got), Some(want)) => assert!(got == want, "step {name}: {path} differs:\nrust: {}\ngo:   {}", String::from_utf8_lossy(got), String::from_utf8_lossy(want)),
                (Some(_), None) => panic!("step {name}: {path} written here only"),
                (None, Some(_)) => panic!("step {name}: {path} written by Go only"),
                (None, None) => {}
            }
        }
        if let Some(modes) = want_modes(step) {
            let got = dump_modes(&workspace, "");
            for path in got.keys().chain(modes.keys()).collect::<std::collections::BTreeSet<_>>() {
                assert_eq!(got.get(path), modes.get(path), "step {name}: mode of {path}");
            }
        }
    }
}

// ---- client ----

/// The manager state Go's client fixture dumps.
fn client_state(manager: &PluginPackageManager<'_>, state_root: &str, url: &str) -> Object {
    let mut state = Object::new();
    let repo_root = Path::new(&manager.state_root).join("repositories");
    for (rel, data) in dump_tree(&repo_root) {
        let value = if rel.ends_with(".json") && !rel.contains("/metadata/") {
            mask_all(&String::from_utf8_lossy(&data), state_root, url)
        } else {
            format!("sha256:{}", sha256_hex(&data))
        };
        state.insert(rel, GoValue::String(value));
    }
    for dir in ["provenance", "repository-policies"] {
        let Ok(entries) = std::fs::read_dir(Path::new(&manager.state_root).join(dir)) else { continue };
        let mut names: Vec<String> = entries.map(|entry| entry.expect("entry").file_name().to_string_lossy().into_owned()).collect();
        names.sort();
        for entry in names {
            let data = std::fs::read(Path::new(&manager.state_root).join(dir).join(&entry)).expect("read");
            state.insert(format!("{dir}/{entry}"), GoValue::String(mask_all(&String::from_utf8_lossy(&data), state_root, url)));
        }
    }
    state
}

fn client_audit(manager: &PluginPackageManager<'_>, state_root: &str, url: &str) -> Vec<String> {
    let logs = veer_store::get_plugin_audit_logs(manager.db().expect("db"), "", 500, 0).expect("audit");
    logs.iter().rev().map(|entry| mask_all(&format!("{} {} {} {} {}", entry.plugin_id, entry.operation, entry.actor, entry.outcome, entry.details_json), state_root, url)).collect()
}

fn client_modes(manager: &PluginPackageManager<'_>) -> BTreeMap<String, String> {
    let mut modes = BTreeMap::new();
    for dir in ["repositories", "provenance", "repository-policies"] {
        modes.extend(dump_modes(&Path::new(&manager.state_root).join(dir), dir));
    }
    modes
}

fn compare_action(want: &GoValue, name: &str, result: String, error: String, state: Object, modes: BTreeMap<String, String>, audit: Vec<String>) {
    let want_name = s(field(want, "name"));
    assert_eq!(want_name, name, "action order");
    assert_eq!(error, want.get("error").map(s).unwrap_or_default(), "action {name}: error");
    assert_eq!(result, s(field(want, "result")), "action {name}: result");
    let want_state = field(want, "state").as_object().cloned().unwrap_or_default();
    for path in want_state.keys().chain(state.keys()).collect::<std::collections::BTreeSet<_>>() {
        assert_eq!(state.get(path).map(s), want_state.get(path).map(s), "action {name}: state {path}");
    }
    if let Some(want_modes) = want_modes(want) {
        for path in want_modes.keys().chain(modes.keys()).collect::<std::collections::BTreeSet<_>>() {
            assert_eq!(modes.get(path), want_modes.get(path), "action {name}: mode of {path}");
        }
    }
    let want_audit: Vec<String> = field(want, "audit").as_array().map(|items| items.iter().map(s).collect()).unwrap_or_default();
    assert_eq!(audit, want_audit, "action {name}: audit rows");
}

/// The public trees of the publisher session, by step.
fn public_trees(dir: &Path) -> BTreeMap<String, String> {
    let publisher = GoValue::Object(parse(&fixture("publisher.json", PUBLISHER)));
    let steps = field(&publisher, "steps").as_array().expect("steps").clone();
    let states = publisher_states(&steps);
    let mut trees = BTreeMap::new();
    for (step, state) in steps.iter().zip(states.iter()) {
        let name = s(field(step, "name"));
        if !(name.starts_with("publish") || name.starts_with("rotate_")) || step.get("error").is_some() {
            continue;
        }
        let tree_dir = dir.join(format!("public-{name}"));
        let public: BTreeMap<String, Vec<u8>> = state.iter().filter_map(|(path, data)| path.strip_prefix("public/").map(|rel| (rel.to_string(), data.clone()))).collect();
        materialize(&tree_dir, &public);
        trees.insert(name, tree_dir.to_string_lossy().into_owned());
    }
    trees
}

/// The clock of the client replay: the last instant of the session (every
/// timestamp Go served was still valid then).
fn session_end() -> GoTime {
    let publisher = GoValue::Object(parse(&fixture("publisher.json", PUBLISHER)));
    let steps = field(&publisher, "steps").as_array().expect("steps").clone();
    let states = publisher_states(&steps);
    let state: PluginRepositoryPublisherState = json::from_slice(&states.last().expect("state")["repository.json"]).expect("state");
    parse_time(&state.updated_at)
}

#[test]
fn client_session_matches_go() {
    let client = GoValue::Object(parse(&fixture("client.json", CLIENT)));
    let want = field(&client, "actions").as_array().expect("actions").clone();
    let trees_dir = TestDir::new();
    let trees = public_trees(&trees_dir.0);
    test_clock::set(Some(session_end()));
    let server = TestHttpsServer::dir(&trees["publish"], 0);
    let url = server.url();
    let mut manager = new_plugin_package_manager_for_test();
    manager.set_suppress_probation(true);
    manager.repository_http_client = Some(server.client());
    let state_root = Path::new(&manager.state_root).parent().expect("parent").to_string_lossy().into_owned();
    let mut index = 0;
    let mut check = |manager: &PluginPackageManager<'_>, name: &str, result: Option<String>, error: String| {
        let result = result.unwrap_or_default();
        let result = if result.is_empty() { result } else { mask_all(&result, &state_root, &url) };
        compare_action(&want[index], name, result, error, client_state(manager, &state_root, &url), client_modes(manager), client_audit(manager, &state_root, &url));
        index += 1;
    };
    macro_rules! act {
        ($name:expr, $call:expr) => {{
            let outcome = $call;
            let error = err_text(&outcome, &state_root, &url);
            let value = outcome.unwrap_or_default();
            check(&manager, $name, Some(indent(&value)), error);
            value
        }};
    }
    let initial_root = std::fs::read(Path::new(&trees["publish"]).join("metadata").join("1.root.json")).expect("root");
    act!(
        "add",
        manager.add_repository(&PluginRepositoryRequest {
            id: "Fixture_Repo".to_string(),
            name: " Fixture Repository ".to_string(),
            metadata_url: format!("{url}/metadata"),
            targets_url: format!("{url}/targets//"),
            channel: String::new(),
            root: veer_gocompat::json::RawJson::new(initial_root),
        })
    );
    act!("refresh", manager.refresh_repository("fixture_repo"));
    act!("load_catalog", manager.load_repository_catalog("fixture_repo"));
    let stage = act!("stage_stable", manager.stage_from_repository(&PluginRepositoryStageRequest { repository_id: "fixture_repo".into(), plugin_id: "published_stable".into(), ..Default::default() }));
    let applied = manager.apply_stage(&PluginPackageApplyRequest { stage_id: stage.id.clone(), approved_privilege_digest: stage.privilege_digest.clone(), ..Default::default() });
    let error = err_text(&applied, &state_root, &url);
    let applied = applied.unwrap_or_default();
    check(&manager, "apply_stable", Some(indent(&format!("{} {} {}", applied.plugin_id, applied.version, applied.operation))), error);
    let outcome = manager.stage_from_repository(&PluginRepositoryStageRequest { repository_id: "fixture_repo".into(), plugin_id: "published_preview".into(), ..Default::default() });
    check(&manager, "stage_preview_on_stable", None, err_text(&outcome, &state_root, &url));
    let outcome = manager.stage_from_repository(&PluginRepositoryStageRequest { repository_id: "fixture_repo".into(), plugin_id: "published_stable".into(), version: "1.4.0".into(), ..Default::default() });
    check(&manager, "stage_installed_version", None, err_text(&outcome, &state_root, &url));
    let updates = manager.list_repository_updates().map(veer_gocompat::json::GoSlice::from);
    let error = err_text(&updates, &state_root, &url);
    check(&manager, "updates", Some(indent(&updates.unwrap_or_default())), error);
    server.set_dir(&trees["publish_revoked"]);
    act!("refresh_revoked", manager.refresh_repository("fixture_repo"));
    let provenance = manager.list_plugin_package_provenance().map(veer_gocompat::json::GoSlice::from);
    let error = err_text(&provenance, &state_root, &url);
    check(&manager, "provenance_revoked", Some(indent(&provenance.unwrap_or_default())), error);
    let updates = manager.list_repository_updates().map(veer_gocompat::json::GoSlice::from);
    let error = err_text(&updates, &state_root, &url);
    check(&manager, "updates_revoked", Some(indent(&updates.unwrap_or_default())), error);
    act!(
        "policy_preview",
        manager.set_repository_policy(&PluginRepositoryPolicyRequest {
            plugin_id: "published_preview".into(),
            repository_id: "fixture_repo".into(),
            channel: "preview".into(),
            ..Default::default()
        })
    );
    let staged = manager.stage_from_repository(&PluginRepositoryStageRequest { repository_id: "fixture_repo".into(), plugin_id: "published_preview".into(), ..Default::default() });
    let error = err_text(&staged, &state_root, &url);
    let staged_ok = staged.is_ok();
    check(&manager, "stage_preview_policy", Some(indent(&staged.unwrap_or_default())), error);
    if staged_ok {
        let outcome = manager.delete_repository("fixture_repo");
        check(&manager, "delete_with_policy_and_stage", None, err_text(&outcome, &state_root, &url));
    }
    for step in ["rotate_root", "rotate_targets", "rotate_snapshot", "rotate_timestamp"] {
        server.set_dir(&trees[step]);
        act!(&format!("refresh_{step}"), manager.refresh_repository("fixture_repo"));
    }
    let results = manager.refresh_all_repositories();
    let error = err_text(&plugin_repository_refresh_results_error_for_test(&results), &state_root, &url);
    check(&manager, "refresh_all", Some(indent(&veer_gocompat::json::GoSlice::from(results))), error);
    let repositories = manager.list_repositories().map(veer_gocompat::json::GoSlice::from);
    let error = err_text(&repositories, &state_root, &url);
    check(&manager, "list", Some(indent(&repositories.unwrap_or_default())), error);
    assert_eq!(index, want.len(), "every Go action replayed");
    test_clock::set(None);
}

fn plugin_repository_refresh_results_error_for_test(results: &[crate::model::PluginRepositoryRefreshResult]) -> Result<()> {
    crate::plugin_repository_update::plugin_repository_refresh_results_error(results)
}

/// Go's repository state (metadata cache included) refreshed here: the
/// same repository files as Go's next refresh left.
#[test]
fn go_cache_is_refreshed_here() {
    let client = GoValue::Object(parse(&fixture("client.json", CLIENT)));
    let cache = field(&client, "cache_after_rotate_root").as_object().expect("cache").clone();
    let want = field(&client, "actions").as_array().expect("actions").iter().find(|action| s(field(action, "name")) == "refresh_rotate_targets").expect("action").clone();
    let trees_dir = TestDir::new();
    let trees = public_trees(&trees_dir.0);
    test_clock::set(Some(session_end()));
    let server = TestHttpsServer::dir(&trees["rotate_targets"], 0);
    let url = server.url();
    let mut manager = new_plugin_package_manager_for_test();
    manager.repository_http_client = Some(server.client());
    let repo_dir = Path::new(&manager.state_root).join("repositories").join("fixture_repo");
    for (path, data) in &cache {
        let mut data = b64(data);
        if path == "repository.json" {
            data = String::from_utf8(data).expect("utf8").replace("$URL", &url).into_bytes();
        }
        let target = repo_dir.join(path);
        std::fs::create_dir_all(target.parent().expect("parent")).expect("mkdir");
        std::fs::write(target, data).expect("write");
    }
    let state_root = Path::new(&manager.state_root).parent().expect("parent").to_string_lossy().into_owned();
    let catalog = manager.refresh_repository("fixture_repo").unwrap_or_else(|err| panic!("refresh Go's cache: {err:#}"));
    assert_eq!(mask_all(&indent(&catalog), &state_root, &url), s(field(&want, "result")), "refresh of Go's cache: catalog");
    let state = client_state(&manager, &state_root, &url);
    let want_state = field(&want, "state").as_object().cloned().unwrap_or_default();
    for (path, value) in want_state.iter().filter(|(path, _)| path.starts_with("fixture_repo/") && !path.ends_with("versions.json") && !path.contains("/targets/")) {
        assert_eq!(state.get(path).map(s), Some(s(value)), "refresh of Go's cache: {path}");
    }
    test_clock::set(None);
}

// ---- attacks ----

#[test]
fn attack_outcomes_match_go() {
    let attacks = GoValue::Object(parse(&fixture("attacks.json", ATTACKS)));
    for case in field(&attacks, "cases").as_array().expect("cases") {
        let name = s(field(case, "name"));
        let server = TestHttpsServer::files();
        let url = server.url();
        let mut manager = new_plugin_package_manager_for_test();
        manager.repository_http_client = Some(server.client());
        let root = b64(field(case, "root"));
        manager
            .add_repository(&PluginRepositoryRequest {
                id: "attack".into(),
                name: "Attack".into(),
                metadata_url: format!("{url}/metadata/"),
                targets_url: format!("{url}/targets/"),
                channel: "stable".into(),
                root: veer_gocompat::json::RawJson::new(root),
            })
            .unwrap_or_else(|err| panic!("{name}: add: {err:#}"));
        let state_root = Path::new(&manager.state_root).parent().expect("parent").to_string_lossy().into_owned();
        for (index, phase) in field(case, "phases").as_array().expect("phases").iter().enumerate() {
            let files: BTreeMap<String, Vec<u8>> = field(phase, "files").as_object().map(|files| files.iter().map(|(k, v)| (k.clone(), b64(v))).collect()).unwrap_or_default();
            for (path, data) in &files {
                if path.starts_with("/metadata/") {
                    round_trip_metadata(&name, path, data);
                }
            }
            server.set_files(files);
            let (result, error) = match s(field(phase, "action")).as_str() {
                "refresh" => {
                    let outcome = manager.refresh_repository("attack");
                    (outcome.as_ref().map(|catalog| mask_all(&indent(catalog), &state_root, &url)).unwrap_or_default(), err_text(&outcome, &state_root, &url))
                }
                _ => {
                    let outcome = manager.stage_from_repository(&PluginRepositoryStageRequest { repository_id: "attack".into(), plugin_id: "attack_plugin".into(), ..Default::default() });
                    let result = outcome.as_ref().map(|stage| indent(&format!("{} {} {} {}", stage.plugin_id, stage.version, stage.trust_source, stage.repository_target))).unwrap_or_default();
                    (mask_all(&result, &state_root, &url), err_text(&outcome, &state_root, &url))
                }
            };
            assert_eq!(error, phase.get("error").map(s).unwrap_or_default(), "attack {name} phase {index}: error");
            assert_eq!(result, s(field(phase, "result")), "attack {name} phase {index}: result");
        }
    }
}

/// A metadata file Go wrote decodes and encodes back to the same bytes.
fn round_trip_metadata(case: &str, path: &str, data: &[u8]) {
    // Only files in Go's json.Marshal form (some attacks edit the text).
    let mut tree = GoValue::Nil;
    if json::unmarshal(data, &mut tree).is_err() || json::marshal(&tree).ok().as_deref() != Some(data) {
        return;
    }
    let encoded = if path.ends_with("root.json") {
        Metadata::<RootType>::from_bytes(data).and_then(|meta| meta.to_bytes())
    } else if path.ends_with("timestamp.json") {
        Metadata::<crate::plugin_repository_tuf::TimestampType>::from_bytes(data).and_then(|meta| meta.to_bytes())
    } else if path.ends_with("snapshot.json") {
        Metadata::<crate::plugin_repository_tuf::SnapshotType>::from_bytes(data).and_then(|meta| meta.to_bytes())
    } else {
        Metadata::<TargetsType>::from_bytes(data).and_then(|meta| meta.to_bytes())
    };
    // Files Go's own decoder refuses are the attack; nothing to re-encode.
    let Ok(encoded) = encoded else { return };
    assert!(encoded == data, "{case}: {path}: re-encoded bytes differ:\nrust: {}\ngo:   {}", String::from_utf8_lossy(&encoded), String::from_utf8_lossy(data));
}

// ---- validation ----

fn emit(kind: &str, input: &str, result: Result<GoValue>) -> String {
    let mut line = Object::new();
    line.insert("kind".into(), GoValue::String(kind.into()));
    line.insert("input".into(), GoValue::String(input.into()));
    match result {
        Ok(value) => {
            let data = String::from_utf8(json::marshal(&value).expect("marshal")).expect("utf8");
            let masked = time_pattern().replace_all(&data, "$$TIME").into_owned();
            line.insert("result".into(), GoValue::Raw(veer_gocompat::json::RawJson::new(masked.into_bytes())));
        }
        Err(err) => {
            line.insert("error".into(), GoValue::String(mask_times_ids(&format!("{err:#}").replace('\\', "/"))));
        }
    }
    String::from_utf8(json::marshal(&GoValue::Object(line)).expect("marshal")).expect("utf8")
}

fn dynamic<T: Marshal + Send + Sync + Clone + 'static>(value: &T) -> GoValue {
    GoValue::dynamic(value.clone())
}

/// Go riirNewTree's root and the variants of the validation fixture.
fn fixture_roots() -> (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>, [u8; 64]) {
    let far = GoTime::date(2100, 1, 1, 0, 0, 0, 0, veer_gocompat::time::Location::Utc);
    let past = GoTime::date(2001, 1, 1, 0, 0, 0, 0, veer_gocompat::time::Location::Utc);
    let key = |n: u8| crate::plugin_package_cli::private_key_from_seed(&[n; 32]).expect("key");
    let sign = |meta: &mut Metadata<RootType>, private_key: &[u8; 64]| crate::plugin_repository_cli::sign_plugin_repository_metadata(meta, private_key).expect("sign");
    let mut root = crate::plugin_repository_tuf::new_root(far.clone());
    for (i, role) in ["root", "targets", "snapshot", "timestamp"].iter().enumerate() {
        root.signed.add_key(&tuf::Key::from_ed25519_public_key(&key(i as u8 + 1)[32..]), role).expect("add");
    }
    let root_key = key(1);
    sign(&mut root, &root_key);
    let mut expired = crate::plugin_repository_tuf::new_root(past);
    let metadata_key = tuf::Key::from_ed25519_public_key(&root_key[32..]);
    for role in ["root", "targets", "snapshot", "timestamp"] {
        expired.signed.add_key(&metadata_key, role).expect("add");
    }
    sign(&mut expired, &root_key);
    let mut unsigned = crate::plugin_repository_tuf::new_root(far.clone());
    unsigned.signed.add_key(&metadata_key, "root").expect("add");
    let mut zero = crate::plugin_repository_tuf::new_root(far);
    zero.signed.version = 0;
    zero.signed.add_key(&metadata_key, "root").expect("add");
    sign(&mut zero, &root_key);
    (root.to_bytes().expect("root"), expired.to_bytes().expect("root"), unsigned.to_bytes().expect("root"), zero.to_bytes().expect("root"), root_key)
}

#[test]
fn validation_lines_match_go() {
    let validation = fixture("validation.jsonl", VALIDATION);
    let want: Vec<&str> = validation.lines().collect();
    let mut got: Vec<String> = Vec::new();
    let inputs = |kind: &str| -> Vec<String> {
        want.iter()
            .filter_map(|line| {
                let value: Object = json::from_slice(line.as_bytes()).expect("line");
                (s(&value["kind"]) == kind).then(|| s(&value["input"]))
            })
            .collect()
    };
    for value in inputs("url") {
        got.push(emit("url", &value, normalize_plugin_repository_url(&value).map(GoValue::String)));
    }
    for value in inputs("target_path") {
        got.push(emit("target_path", &value, Ok(GoValue::Bool(valid_plugin_repository_target_path(&value)))));
    }
    for value in inputs("channel") {
        got.push(emit("channel", &value, normalize_plugin_repository_channel(&value).map(GoValue::String)));
    }
    for value in inputs("stability") {
        let (channel, stability) = value.split_once('/').expect("pair");
        got.push(emit("stability", &value, validate_plugin_repository_candidate_stability(channel, stability).map(|()| GoValue::String("ok".into()))));
    }
    let (root, expired, unsigned, zero, _) = fixture_roots();
    let manager = new_plugin_package_manager_for_test();
    let base = |mutate: &dyn Fn(&mut PluginRepositoryRequest)| {
        let mut req = PluginRepositoryRequest {
            id: "valid_repo".into(),
            name: "Valid".into(),
            metadata_url: "https://example.test/metadata/".into(),
            targets_url: "https://example.test/targets/".into(),
            channel: "stable".into(),
            root: veer_gocompat::json::RawJson::new(root.clone()),
        };
        mutate(&mut req);
        req
    };
    let raw = |data: &[u8]| veer_gocompat::json::RawJson::new(data.to_vec());
    let requests: Vec<(&str, PluginRepositoryRequest)> = vec![
        ("valid", base(&|_| {})),
        ("duplicate", base(&|_| {})),
        ("upper_id", base(&|r| r.id = " Second_Repo ".into())),
        ("bad_id", base(&|r| r.id = "bad-id!".into())),
        ("reserved_id", base(&|r| r.id = "veer".into())),
        ("empty_name", base(&|r| {
            r.id = "n1".into();
            r.name = "  ".into();
        })),
        ("long_name", base(&|r| {
            r.id = "n2".into();
            r.name = "n".repeat(129);
        })),
        ("newline_name", base(&|r| {
            r.id = "n3".into();
            r.name = "a\nb".into();
        })),
        ("http_metadata", base(&|r| {
            r.id = "u1".into();
            r.metadata_url = "http://example.test/".into();
        })),
        ("query_targets", base(&|r| {
            r.id = "u2".into();
            r.targets_url = "https://example.test/t?x=1".into();
        })),
        ("bad_channel", base(&|r| {
            r.id = "c1".into();
            r.channel = "edge".into();
        })),
        ("preview_channel", base(&|r| {
            r.id = "c2".into();
            r.channel = "PREVIEW".into();
        })),
        ("empty_root", base(&|r| {
            r.id = "r1".into();
            r.root = veer_gocompat::json::RawJson::nil();
        })),
        ("invalid_json_root", base(&|r| {
            r.id = "r2".into();
            r.root = raw(b"{\"signed\":");
        })),
        ("not_tuf_root", base(&|r| {
            r.id = "r3".into();
            r.root = raw(b"{\"signed\":{\"_type\":\"timestamp\"},\"signatures\":[]}");
        })),
        ("unsigned_root", base(&|r| {
            r.id = "r4".into();
            r.root = raw(&unsigned);
        })),
        ("expired_root", base(&|r| {
            r.id = "r5".into();
            r.root = raw(&expired);
        })),
        ("version_zero_root", base(&|r| {
            r.id = "r6".into();
            r.root = raw(&zero);
        })),
        ("oversize_root", base(&|r| {
            r.id = "r7".into();
            r.root = raw(format!("\"{}\"", "x".repeat(600 << 10)).as_bytes());
        })),
    ];
    for (name, request) in requests {
        let outcome = manager.add_repository(&request);
        let value = outcome.as_ref().map(dynamic).map_err(|err| anyhow!("{err:#}"));
        got.push(emit("add_repository", name, value));
    }
    got.push(emit("list_repositories", "", manager.list_repositories().map(|items| GoValue::dynamic(veer_gocompat::json::GoSlice::from(items)))));
    for id in ["valid_repo", "missing_repo", "Bad!"] {
        got.push(emit("load_catalog", id, manager.load_repository_catalog(id).map(|_| GoValue::Nil)));
    }
    for request in [
        PluginRepositoryPolicyRequest { plugin_id: "bad!".into(), repository_id: "valid_repo".into(), ..Default::default() },
        PluginRepositoryPolicyRequest { plugin_id: "p1".into(), repository_id: "missing".into(), ..Default::default() },
        PluginRepositoryPolicyRequest { plugin_id: "p1".into(), repository_id: "valid_repo".into(), channel: "edge".into(), ..Default::default() },
        PluginRepositoryPolicyRequest { plugin_id: "p1".into(), repository_id: "valid_repo".into(), pinned_version: "1.0".into(), ..Default::default() },
        PluginRepositoryPolicyRequest { plugin_id: "p1".into(), repository_id: "Valid_Repo".into(), pinned_version: "1.0.0".into(), hold: true, ..Default::default() },
        PluginRepositoryPolicyRequest { plugin_id: "p2".into(), repository_id: "valid_repo".into(), ..Default::default() },
    ] {
        let input = String::from_utf8(json::marshal(&request).expect("marshal")).expect("utf8");
        got.push(emit("set_policy", &input, manager.set_repository_policy(&request).as_ref().map(dynamic).map_err(|err| anyhow!("{err:#}"))));
    }
    got.push(emit("list_policies", "", manager.list_repository_policies().map(|items| GoValue::dynamic(veer_gocompat::json::GoSlice::from(items)))));
    let missing = manager.delete_repository_policy("p9").err().is_some_and(|err| plugin_package_error_is_not_exist(&err));
    got.push(emit("delete_policy_missing_is_not_exist", "p9", Ok(GoValue::Bool(missing))));
    got.push(emit("delete_repository_with_policy", "valid_repo", manager.delete_repository("valid_repo").map(|()| GoValue::Nil)));
    got.push(emit("delete_policy", "p1", manager.delete_repository_policy("P1").map(|()| GoValue::Nil)));
    got.push(emit("delete_repository_missing", "missing", manager.delete_repository("missing").map(|()| GoValue::Nil)));
    let repo_dir = manager.plugin_repository_dir("valid_repo");
    for content in inputs("ledger") {
        std::fs::write(Path::new(&repo_dir).join("versions.json"), &content).expect("ledger");
        got.push(emit("ledger", &content, manager.load_plugin_repository_ledger("valid_repo").as_ref().map(dynamic).map_err(|err| anyhow!("{err:#}"))));
    }
    let _ = std::fs::remove_file(Path::new(&repo_dir).join("versions.json"));
    let target = |id: &str, version: &str, channel: &str, revoked: bool| PluginRepositoryTarget {
        target: format!("plugins/{channel}/{id}/{version}/package.tar.gz"),
        plugin_id: id.into(),
        name: id.into(),
        version: version.into(),
        channel: channel.into(),
        stability: "stable".into(),
        length: 10,
        sha256: "a".repeat(64),
        revoked,
        revocation_reason: if revoked { "revoked".into() } else { String::new() },
        ..Default::default()
    };
    let catalog = PluginRepositoryCatalog {
        repository_id: "valid_repo".into(),
        refreshed_at: "2026-01-01T00:00:00Z".into(),
        root_version: 1,
        timestamp_version: 1,
        snapshot_version: 1,
        targets_version: 1,
        targets: GoSlice::from(vec![
            target("a", "1.0.0", "stable", false),
            target("a", "1.2.0", "stable", false),
            target("a", "2.0.0", "stable", true),
            target("a", "3.0.0", "preview", false),
            target("b", "0.1.0", "stable", false),
        ]),
    };
    for query in inputs("select") {
        let parts: Vec<&str> = query.split('/').collect();
        got.push(emit("select", &query, select_plugin_repository_target(&catalog, parts[0], parts[1], parts[2]).as_ref().map(dynamic).map_err(|err| anyhow!("{err:#}"))));
    }
    let repository = manager.load_plugin_repository("valid_repo").unwrap_or_default();
    for name in inputs("validate_catalog") {
        let mut copy: PluginRepositoryCatalog = json::from_slice(&json::marshal(&catalog).expect("marshal")).expect("copy");
        let first = &mut copy.targets.as_vec_mut()[0];
        match name.as_str() {
            "valid" => {}
            "wrong_repository" => copy.repository_id = "other".into(),
            "zero_version" => copy.snapshot_version = 0,
            "bad_time" => copy.refreshed_at = "now".into(),
            "duplicate_target" => {
                let duplicate = copy.targets[0].clone();
                copy.targets.push(duplicate);
            }
            "duplicate_version" => {
                let mut duplicate = copy.targets[0].clone();
                duplicate.target = "plugins/x.tar.gz".into();
                copy.targets.push(duplicate);
            }
            "bad_name" => first.name = " a".into(),
            "bad_description" => first.description = "a\rb".into(),
            "bad_version" => first.version = "01.0.0".into(),
            "bad_channel" => first.channel = "Stable".into(),
            "bad_stability" => first.stability = "preview".into(),
            "bad_length" => first.length = 0,
            "bad_digest" => first.sha256 = "z".repeat(64),
            "bad_compatibility" => first.compatibility = Some(Box::new(PluginCompatibility { runtime: ">>1".into(), ..Default::default() })),
            "unnormalized_compat" => first.compatibility = Some(Box::new(PluginCompatibility { os: GoSlice::from(vec!["Linux".to_string()]), ..Default::default() })),
            "bad_dependencies" => first.dependencies = GoSlice::from(vec![PluginDependency { id: "a".into(), ..Default::default() }]),
            "bad_conflicts" => first.conflicts = GoSlice::from(vec![PluginConflict { id: "a".into(), ..Default::default() }]),
            "overlap" => {
                first.dependencies = GoSlice::from(vec![PluginDependency { id: "z".into(), ..Default::default() }]);
                first.conflicts = GoSlice::from(vec![PluginConflict { id: "z".into(), ..Default::default() }]);
            }
            "bad_revocation" => first.revocation_reason = "x".into(),
            "bad_identity" => first.plugin_id = "Bad".into(),
            other => panic!("unknown catalog case {other}"),
        }
        got.push(emit("validate_catalog", &name, validate_plugin_repository_catalog(&repository, &copy).map(|()| GoValue::Nil)));
    }
    got.push(emit("results_error", "none", crate::plugin_repository_update::plugin_repository_refresh_results_error(&[]).map(|()| GoValue::Nil)));
    let results = vec![
        crate::model::PluginRepositoryRefreshResult { repository_id: "a".into(), error: "x".into(), ..Default::default() },
        crate::model::PluginRepositoryRefreshResult { repository_id: "b".into(), refreshed: true, ..Default::default() },
        crate::model::PluginRepositoryRefreshResult { error: "list failed".into(), ..Default::default() },
    ];
    got.push(emit("results_error", "two", crate::plugin_repository_update::plugin_repository_refresh_results_error(&results).map(|()| GoValue::Nil)));
    for input in inputs("validate_policy") {
        let policy: crate::model::PluginRepositoryPolicy = json::from_slice(input.as_bytes()).expect("policy");
        got.push(emit("validate_policy", &input, crate::plugin_repository_policy::validate_plugin_repository_policy(&policy).map(|()| GoValue::Nil)));
    }
    let object = |entries: Vec<(&str, GoValue)>| GoValue::Object(entries.into_iter().map(|(k, v)| (k.to_string(), v)).collect());
    for value in [
        object(vec![("b", GoValue::Int(1)), ("a", GoValue::Array(vec![GoValue::String("x\"y\\z".into()), GoValue::Bool(true), GoValue::Nil])), ("c", object(vec![]))]),
        object(vec![("html", GoValue::String("<&>\u{2028}".into())), ("n", GoValue::Int(0)), ("big", GoValue::Int(12345678901234))]),
        object(vec![("f", GoValue::Float(1.5))]),
        object(vec![("e", GoValue::Float(1e21))]),
    ] {
        let input = String::from_utf8(json::marshal(&value).expect("marshal")).expect("utf8");
        let encoded = crate::plugin_repository_tuf::cjson::encode_canonical(&value).map(|data| GoValue::String(String::from_utf8(data).expect("utf8")));
        got.push(emit("cjson", &input, encoded));
    }
    for seed in [1u8, 2, 9, 200] {
        let key = crate::plugin_package_cli::private_key_from_seed(&[seed; 32]).expect("key");
        got.push(emit("key_id", &seed.to_string(), tuf::Key::from_ed25519_public_key(&key[32..]).id().map(GoValue::String)));
    }
    let got_sorted: Vec<&str> = got.iter().map(String::as_str).collect();
    for (index, (got, want)) in got_sorted.iter().zip(want.iter()).enumerate() {
        assert_eq!(got, want, "validation line {index}");
    }
    assert_eq!(got_sorted.len(), want.len(), "validation line count");
}

// ---- CLI cases ----

const CLI: &str = include_str!("../../tests/fixtures/plugin_repository/cli.json");

fn hex_bytes(text: &str) -> Vec<u8> {
    crate::plugin_package_trust::hex_decode(text).expect("hex")
}

/// Go riirKeyFile.
fn key_file(seed: u8, format: &str) -> Vec<u8> {
    use crate::plugin_package_cli::keys::{marshal_pkcs8_ed25519, pem_encode};
    let seed_bytes = [seed; 32];
    let private = crate::plugin_package_cli::private_key_from_seed(&seed_bytes).expect("key");
    let public = &private[32..];
    let b64 = veer_gocompat::base64::encode_to_string;
    match format {
        "pkcs8_pem" => pem_encode("PRIVATE KEY", &marshal_pkcs8_ed25519(&seed_bytes)),
        "base64_public" => format!("{}\n", b64(public)).into_bytes(),
        "pkix_pem" => pem_encode("PUBLIC KEY", &[hex_bytes("302a300506032b6570032100"), public.to_vec()].concat()),
        "hex_seed" => hex_encode(&seed_bytes).into_bytes(),
        "base64_seed" => b64(&seed_bytes).into_bytes(),
        "raw_base64_seed" => b64(&seed_bytes).trim_end_matches('=').as_bytes().to_vec(),
        "base64_private" => b64(&private).into_bytes(),
        "bad_private" => b64(&[seed_bytes.to_vec(), vec![0x55; 32]].concat()).into_bytes(),
        "x25519_pem" => pem_encode("PRIVATE KEY", &[hex_bytes("302e020100300506032b656e04220420"), seed_bytes.to_vec()].concat()),
        "x25519_pkix_pem" => pem_encode("PUBLIC KEY", &[hex_bytes("302a300506032b656e032100"), public.to_vec()].concat()),
        "garbage" => b"not a key\n".to_vec(),
        "bad_der_pem" => pem_encode("PRIVATE KEY", &[0x30, 0x03, 0x02, 0x01]),
        "short" => b64(&[seed; 10]).into_bytes(),
        other => panic!("unknown key format {other}"),
    }
}

fn write_file(path: &Path, data: &[u8], private: bool) {
    std::fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
    std::fs::write(path, data).expect("write");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(if private { 0o600 } else { 0o644 })).expect("chmod");
    }
    #[cfg(not(unix))]
    let _ = private;
}

#[test]
fn cli_cases_match_go() {
    let cases = GoValue::Object(parse(&fixture("cases.json", CASES)));
    let results = GoValue::Object(parse(&fixture("cli.json", CLI)));
    let signer = regex::Regex::new(r#""signer_id": "[0-9a-f]{32}""#).expect("regex");
    let public = regex::Regex::new(r#""public_key": "[A-Za-z0-9+/=]{44}""#).expect("regex");
    let bytes = regex::Regex::new(r#""bytes": [0-9]+"#).expect("regex");
    for (case, want) in field(&cases, "cli").as_array().expect("cli").iter().zip(field(&results, "cases").as_array().expect("cases")) {
        let name = s(field(case, "name"));
        let dir = TestDir::new();
        let root = dir.0.to_string_lossy().into_owned();
        for item in field(case, "setup").as_array().expect("setup") {
            if let Some(plugin) = item.get("plugin").and_then(GoValue::as_str) {
                let plugin_dir = dir.0.join(plugin);
                write_file(&plugin_dir.join("plugin.json"), s(field(item, "manifest")).as_bytes(), false);
                for file in item.get("files").and_then(GoValue::as_array).cloned().unwrap_or_default() {
                    write_file(&plugin_dir.join(s(field(&file, "path"))), s(field(&file, "text")).as_bytes(), false);
                }
            } else if let Some(file) = item.get("file").and_then(GoValue::as_str) {
                write_file(&dir.0.join(file), s(field(item, "text")).as_bytes(), false);
            } else if let Some(sdk) = item.get("sdk_crate").and_then(GoValue::as_str) {
                write_file(&dir.0.join(sdk).join("Cargo.toml"), b"[package]\nname = \"veer-plugin\"\n", false);
            } else if let Some(key) = item.get("key").and_then(GoValue::as_str) {
                let seed = field(item, "seed").as_f64().unwrap_or_default() as u8;
                write_file(&dir.0.join(key), &key_file(seed, &s(field(item, "format"))), true);
            }
        }
        let commands = field(case, "commands").as_array().expect("commands");
        let want_commands = field(want, "commands").as_array().expect("commands");
        for (command, want_command) in commands.iter().zip(want_commands.iter()) {
            let raw: Vec<String> = command.as_array().expect("args").iter().map(s).collect();
            let args: Vec<String> = raw
                .iter()
                .map(|arg| if arg.contains("$ROOT") { arg.replace("$ROOT", &root).replace('/', std::path::MAIN_SEPARATOR_STR) } else { arg.clone() })
                .collect();
            let (output, result) = cli(&args);
            let mut text = mask_paths(&String::from_utf8_lossy(&output), &root, true);
            // `init` suggests a `plugin test` for this host's architecture,
            // and `build`'s usage gives it as the -architectures default
            // (Go's runtime.GOARCH); the corpus was recorded on amd64.
            let host_arch = crate::plugin_manifest::normalize_plugin_object_architecture(crate::host_summary::GOARCH);
            text = text
                .replace(&format!("\"--architecture\",\n      \"{host_arch}\""), "\"--architecture\",\n      \"amd64\"")
                .replace(&format!("or all (default \"{host_arch}\")"), "or all (default \"amd64\")");
            text = signer.replace_all(&text, r#""signer_id": "$$SIGNER""#).into_owned();
            text = public.replace_all(&text, r#""public_key": "$$PUBLIC""#).into_owned();
            if matches!(raw.first().map(String::as_str), Some("sign" | "verify")) {
                text = bytes.replace_all(&text, r#""bytes": $$BYTES"#).into_owned();
            }
            if text.len() > 4096 {
                text = format!("sha256:{}", sha256_hex(text.as_bytes()));
            }
            // The usage now also lists the commands that go through the daemon.
            let want_output = s(field(want_command, "output")).replace(crate::plugin_package_cli::PLUGIN_PACKAGE_CLI_USAGE, &crate::plugin_package_cli::plugin_cli_usage());
            assert_eq!(text, want_output, "cli {name} {raw:?}: output");
            // A flag error carries the usage text, with the same default.
            let err = err_text(&result, &root, "").replace(&format!("or all (default \"{host_arch}\")"), "or all (default \"amd64\")");
            let want_err = want_command.get("error").map(s).unwrap_or_default().replace(crate::plugin_package_cli::PLUGIN_PACKAGE_CLI_USAGE.trim_end(), crate::plugin_package_cli::plugin_cli_usage().trim_end());
            assert_eq!(err, want_err, "cli {name} {raw:?}: error");
        }
        if let Some(files) = want.get("files").and_then(GoValue::as_object) {
            let mut got = BTreeMap::new();
            for sub in field(case, "dump").as_array().expect("dump") {
                for (rel, data) in dump_tree(&dir.0.join(s(sub))) {
                    got.insert(format!("{}/{rel}", s(sub)), mask_paths(&String::from_utf8_lossy(&data), &root, false));
                }
            }
            // The sources come from templates, which plugin_developer_cli's
            // tests check.
            got.retain(|path, _| !["/src/lib.rs", "/main.bpf.c", "/ui/index.html"].iter().any(|name| path.ends_with(name)));
            for path in files.keys().chain(got.keys()).collect::<std::collections::BTreeSet<_>>() {
                assert_eq!(got.get(path).cloned(), files.get(path).map(s), "cli {name}: generated {path}");
            }
        }
    }
}

// ---- interop (tests/gocompat/plugin_repository_interop.sh) ----

/// Go riirSmallPlugin: a small UI plugin packed with the CLI.
fn small_plugin(dir: &Path, id: &str, name: &str, version: &str, stability: &str) -> String {
    crate::plugin_control_runtime::test_support::write_test_plugin(
        dir,
        id,
        &format!(
            "{{\n  \"api_version\": \"v1\",\n  \"id\": \"{id}\",\n  \"name\": \"{name}\",\n  \"description\": \"Published by the 3c-13 fixture.\",\n  \"version\": \"{version}\",\n  \"kind\": \"ui\",\n  \"stability\": \"{stability}\"\n}}"
        ),
    );
    let archive = dir.join(format!("{id}-{version}.tar.gz")).to_string_lossy().into_owned();
    let (_, result) = cli(&["pack".into(), "--source".into(), dir.join(id).to_string_lossy().into_owned(), "--output".into(), archive.clone()]);
    result.expect("pack");
    archive
}

/// One step of the repository interop scenario (see the Go file).
#[test]
#[ignore = "driven by VEER_TEST_REPOSITORY_INTEROP_* (plugin_repository_interop.sh)"]
fn riir_repository_interop() {
    let (Ok(step), Ok(dir)) = (std::env::var("VEER_TEST_REPOSITORY_INTEROP_STEP"), std::env::var("VEER_TEST_REPOSITORY_INTEROP_DIR")) else {
        return;
    };
    // Go filepath.Clean of the driver's `/`-joined directory.
    let dir = if cfg!(windows) { dir.replace('/', "\\") } else { dir };
    let result_path = std::env::var("VEER_TEST_REPOSITORY_INTEROP_RESULT").unwrap_or_default();
    let base = Path::new(&dir);
    let workspace = base.join("workspace").to_string_lossy().into_owned();
    if step == "publish" {
        let stable = small_plugin(base, "published_stable", "Published Stable", "1.4.0", "stable");
        let preview = small_plugin(base, "published_preview", "Published Preview", "0.3.0-beta.1", "preview");
        for args in [
            vec!["repository", "init", "--directory", &workspace],
            vec!["repository", "add", "--directory", &workspace, "--archive", &stable, "--channel", "stable"],
            vec!["repository", "add", "--directory", &workspace, "--archive", &preview, "--channel", "preview"],
            vec!["repository", "publish", "--directory", &workspace],
            vec!["repository", "rotate-key", "--directory", &workspace, "--role", "root"],
            vec!["repository", "rotate-key", "--directory", &workspace, "--role", "targets"],
        ] {
            let args: Vec<String> = args.into_iter().map(str::to_string).collect();
            let (_, result) = cli(&args);
            result.unwrap_or_else(|err| panic!("{args:?}: {err:#}"));
        }
        return;
    }
    let server = TestHttpsServer::dir(&base.join("workspace").join("public").to_string_lossy(), 0);
    let url = server.url();
    let db = veer_store::init_db(&base.join("client").join("veer.db").to_string_lossy()).expect("db");
    let cfg = crate::plugin_control_runtime::test_support::plugins_enabled_test_config(crate::model::Config {
        plugins_dir: base.join("client").join("plugins").to_string_lossy().into_owned(),
        ..Default::default()
    });
    let mut manager = crate::plugin_package_trust::new_plugin_package_manager(Some(std::sync::Arc::new(cfg)), Some(db), None).expect("manager");
    manager.set_suppress_probation(true);
    manager.repository_http_client = Some(server.client());
    let repository_json = Path::new(&manager.plugin_repository_dir("interop")).join("repository.json");
    let swap_url = |from: &str, to: &str| {
        let data = std::fs::read_to_string(&repository_json).expect("repository.json");
        std::fs::write(&repository_json, data.replace(from, to)).expect("repository.json");
    };
    let mut dump = Object::new();
    let mut record = |name: &str, value: Result<String>| {
        let text = match value {
            Ok(text) => mask_all(&text, &dir, &url),
            Err(err) => format!("error: {}", err_text::<()>(&Err(err), &dir, &url)),
        };
        dump.insert(name.to_string(), GoValue::String(text));
    };
    if step == "consume" {
        let root = std::fs::read(base.join("workspace").join("public").join("metadata").join("1.root.json")).expect("root");
        record(
            "add",
            manager
                .add_repository(&PluginRepositoryRequest {
                    id: "interop".into(),
                    name: "Interop".into(),
                    metadata_url: format!("{url}/metadata/"),
                    targets_url: format!("{url}/targets/"),
                    channel: String::new(),
                    root: veer_gocompat::json::RawJson::new(root),
                })
                .map(|value| indent(&value)),
        );
        record("refresh", manager.refresh_repository("interop").map(|value| indent(&value)));
        let stage = manager.stage_from_repository(&PluginRepositoryStageRequest { repository_id: "interop".into(), plugin_id: "published_stable".into(), ..Default::default() });
        let (id, digest) = stage.as_ref().map(|stage| (stage.id.clone(), stage.privilege_digest.clone())).unwrap_or_default();
        record("stage", stage.map(|value| indent(&value)));
        let applied = manager.apply_stage(&PluginPackageApplyRequest { stage_id: id, approved_privilege_digest: digest, ..Default::default() });
        record("apply", applied.map(|applied| indent(&format!("{} {} {}", applied.plugin_id, applied.version, applied.operation))));
    } else {
        swap_url("$URL", &url);
        record("refresh_again", manager.refresh_repository("interop").map(|value| indent(&value)));
        record("provenance", manager.list_plugin_package_provenance().map(|value| indent(&veer_gocompat::json::GoSlice::from(value))));
        record("updates", manager.list_repository_updates().map(|value| indent(&veer_gocompat::json::GoSlice::from(value))));
        let stage = manager.stage_from_repository(&PluginRepositoryStageRequest { repository_id: "interop".into(), plugin_id: "published_stable".into(), ..Default::default() });
        record("stage_again", stage.map(|_| "null".to_string()));
    }
    let state_root = Path::new(&manager.state_root).join("repositories");
    for (rel, data) in dump_tree(&state_root) {
        let value = if rel.ends_with(".json") && !rel.contains("/metadata/") {
            mask_all(&String::from_utf8_lossy(&data), &dir, &url)
        } else {
            format!("sha256:{}", sha256_hex(&data))
        };
        dump.insert(format!("state {rel}"), GoValue::String(value));
    }
    let logs = veer_store::get_plugin_audit_logs(manager.db().expect("db"), "", 500, 0).expect("audit");
    for (index, entry) in logs.iter().rev().enumerate() {
        dump.insert(
            format!("audit {index:03}"),
            GoValue::String(mask_all(&format!("{} {} {} {} {}", entry.plugin_id, entry.operation, entry.actor, entry.outcome, entry.details_json), &dir, &url)),
        );
    }
    swap_url(&url, "$URL");
    let mut data = json::marshal_indent(&GoValue::Object(dump), "", "  ").expect("marshal");
    data.push(b'\n');
    std::fs::write(result_path, data).expect("result");
}
