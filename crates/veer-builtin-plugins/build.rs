//! Embeds what the plugins linked into this binary ship besides their code:
//! the manifest, the eBPF objects it names (build artifacts of
//! plugins/<id>/build.sh, not in git) and, with the `webui` feature, the
//! page. OUT_DIR/builtin_files.rs lists them for src/lib.rs.
//!
//! `VEER_PLUGINS_SOURCE_DIR` is where the plugins are read from (default:
//! the checkout's plugins directory). A missing object is a build warning,
//! as for veer's own objects (crates/veer-app/build.rs); the plugin then
//! reports it when it loads.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use serde_json::Value;

/// The bundled plugins, by directory name; the feature of each is
/// `plugin-<id>` with dashes.
const PLUGINS: &[&str] = &[
    "ddns",
    "dns_core",
    "firewall",
    "lan_core",
    "multiwan",
    "packet_observer",
    "pppoe_client",
    "qos",
    "router_wizard",
    "upnp",
    "vpn_core",
    "vtolocal",
    "wan_core",
];

fn feature(name: &str) -> bool {
    env::var_os(format!("CARGO_FEATURE_{}", name.to_uppercase().replace('-', "_"))).is_some()
}

/// Every string in `value` that names an eBPF object.
fn object_paths(value: &Value, out: &mut Vec<String>) {
    match value {
        Value::String(text) if text.ends_with(".o") => out.push(text.clone()),
        Value::Array(items) => items.iter().for_each(|item| object_paths(item, out)),
        Value::Object(map) => map.values().for_each(|item| object_paths(item, out)),
        _ => {}
    }
}

/// The files beneath `dir`, as paths relative to the plugin.
fn page_files(dir: &Path, rel: &str, out: &mut Vec<String>) {
    println!("cargo:rerun-if-changed={}", dir.display());
    let Ok(entries) = fs::read_dir(dir) else { return };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let child = format!("{rel}/{name}");
        if entry.path().is_dir() {
            page_files(&entry.path(), &child, out);
        } else {
            out.push(child);
        }
    }
}

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let out = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    println!("cargo:rerun-if-env-changed=VEER_PLUGINS_SOURCE_DIR");
    let source = env::var_os("VEER_PLUGINS_SOURCE_DIR").map(PathBuf::from).unwrap_or_else(|| manifest_dir.join("..").join("..").join("plugins"));
    let mut code = String::from("/// The plugins of this binary and the files they ship.\npub static PLUGINS: &[BuiltinPlugin] = &[\n");
    for id in PLUGINS {
        if !feature(&format!("plugin-{id}")) {
            continue;
        }
        let root = source.join(id);
        let manifest_path = root.join("plugin.json");
        println!("cargo:rerun-if-changed={}", manifest_path.display());
        let manifest = fs::read(&manifest_path).unwrap_or_else(|err| panic!("read {}: {err}", manifest_path.display()));
        let parsed: Value = serde_json::from_slice(&manifest).unwrap_or_else(|err| panic!("{}: {err}", manifest_path.display()));
        let text = |pointer: &str| parsed.pointer(pointer).and_then(Value::as_str).unwrap_or_default().to_string();
        assert_eq!(text("/id"), *id, "{}", manifest_path.display());

        let mut files = vec!["plugin.json".to_string()];
        object_paths(&parsed, &mut files);
        let page = text("/control/register/ui/static_dir");
        if feature("webui") && !page.is_empty() {
            page_files(&root.join(&page), &page, &mut files);
        }
        files[1..].sort();
        files.dedup();
        code.push_str(&format!("    BuiltinPlugin {{ id: {id:?}, version: {:?}, files: &[\n", text("/version")));
        for file in &files {
            let path = root.join(file);
            println!("cargo:rerun-if-changed={}", path.display());
            let data = match fs::read(&path) {
                Ok(data) => data,
                Err(err) => {
                    println!("cargo:warning=plugin {id}: {} unavailable ({err}); build it first (plugins/{id}/build.sh)", path.display());
                    continue;
                }
            };
            let copy = out.join(id).join(file);
            fs::create_dir_all(copy.parent().expect("parent")).expect("create OUT_DIR/<plugin>");
            fs::write(&copy, data).expect("write embedded plugin file");
            code.push_str(&format!("        ({file:?}, include_bytes!({:?})),\n", copy.display().to_string()));
        }
        code.push_str("    ] },\n");
    }
    code.push_str("];\n");
    fs::write(out.join("builtin_files.rs"), code).expect("write builtin_files.rs");
}
