//! Embeds the eBPF objects the Go daemon embeds with //go:embed
//! (internal/app/ebpf/*.o). They are build artifacts (scripts/build-ebpf.sh,
//! release.sh), not in git. For a Linux target each object is copied from
//! `VEER_EBPF_OBJECT_DIR` (an absolute path; default: the checkout's
//! internal/app/ebpf) into OUT_DIR, where the code `include_bytes!`s it. A
//! relative path ends the build. A missing object is a
//! build warning and embeds as empty, which the runtime reports the way Go
//! does for an empty embed ("embedded tc eBPF object is empty; build ...").
//! Other targets embed nothing.
//!
//! With the `veer_kfuncs` feature (Go's `veer_kfuncs` build tag) a Linux
//! build also embeds the optional module's ABI probes
//! (internal/app/ebpf/veer-kfuncs-*-probe-bpf.o, kernel_module_linux.go) and
//! the module source of kernel/source.go `HelperSource`
//! (kernel/veer_kfuncs/{Kbuild,Makefile,build.sh,veer_kfuncs.c}), copied to
//! OUT_DIR/veer_kfuncs/.
//!
//! The plugin worker (Go internal/app/plugin_native_worker_embed.go,
//! `//go:embed pluginworker`): release builds place veer-plugin-worker
//! builds under internal/app/pluginworker/<triple>/ before compiling
//! (scripts/build-native-plugins.sh), as for the Go build. A Linux build
//! embeds the ones of its architecture that exist there (gnu and musl; the
//! host's libc picks one at run time) and lists them in
//! OUT_DIR/plugin_native_workers.rs (only with the `plugin-host` feature);
//! without any, nothing is embedded and
//! the worker comes from VEER_PLUGIN_WORKER or a file next to the
//! executable, as in Go.
//!
//! With `VEER_EBPF_GZIP=1` (build-edition.sh --gzip-ebpf) the
//! objects of OBJECTS are stored as gzip, after their line info is gone,
//! and src/embedded_object.rs unpacks them on each use; the build sets
//! VEER_EBPF_OBJECTS_GZIP for it either way. A missing object stays
//! empty.
//!
//! The WebUI (Go api.go `//go:embed web`, 3d-2a): internal/app/web is
//! listed into OUT_DIR/web_files.rs and `include_bytes!`d by api.rs, with
//! the `webui` feature. A file that gets smaller is embedded as gzip
//! (OUT_DIR/web/), which is also how browsers get it.

use std::env;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};

#[path = "build/line_info.rs"]
mod line_info;

/// The objects the kernel runtimes embed (kernel_runtime_linux.rs, kernel_runtime_xdp_linux.rs,
/// the XDP plugin dispatcher of kernel_plugin_xdp_linux.rs, the packet drop watch of drop_watch_linux.rs);
/// later groups add theirs.
const OBJECTS: &[&str] = &["forward-tc-bpf.o", "forward-xdp-bpf.o", "plugin-xdp-dispatcher-bpf.o", "drop-watch-bpf.o"];

/// The objects of [`OBJECTS`] only the `xdp` feature uses; without it they
/// are embedded empty.
const XDP_OBJECTS: &[&str] = &["forward-xdp-bpf.o", "plugin-xdp-dispatcher-bpf.o"];

/// The probes of the optional kernel module (kernel_module_linux.rs), with
/// the `veer_kfuncs` feature.
const KFUNCS_OBJECTS: &[&str] = &["veer-kfuncs-probe-bpf.o", "veer-kfuncs-ingress-probe-bpf.o", "veer-kfuncs-wan-probe-bpf.o", "veer-kfuncs-bridge-probe-bpf.o"];

/// kernel/source.go `HelperSource`, with the `veer_kfuncs` feature.
const KFUNCS_SOURCE: &[&str] = &["Kbuild", "Makefile", "build.sh", "veer_kfuncs.c"];

fn copy_or_empty(src: &Path, dst: &Path, linux: bool, what: &str) {
    println!("cargo:rerun-if-changed={}", src.display());
    let data = if linux {
        match fs::read(src) {
            Ok(data) => data,
            Err(err) => {
                println!("cargo:warning={what} {} unavailable ({err}); embedding it empty", src.display());
                Vec::new()
            }
        }
    } else {
        Vec::new()
    };
    fs::write(dst, data).expect("write embedded file");
}

/// The worker builds a Linux target of `arch` can embed.
fn plugin_worker_triples(arch: &str) -> Vec<String> {
    match arch {
        "x86_64" | "aarch64" => vec![format!("{arch}-linux-gnu"), format!("{arch}-linux-musl")],
        _ => Vec::new(),
    }
}

fn embed_plugin_workers(manifest: &Path, out: &Path, linux: bool) {
    let dir = manifest.join("..").join("..").join("internal").join("app").join("pluginworker");
    // The directory (tracked, with its README) changes when a build lands in it.
    println!("cargo:rerun-if-changed={}", dir.display());
    let arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    let mut entries = String::new();
    if linux {
        for triple in plugin_worker_triples(&arch) {
            let source = dir.join(&triple).join("veer-plugin-worker");
            let Ok(data) = fs::read(&source) else { continue };
            if data.is_empty() {
                continue;
            }
            let dest_dir = out.join("pluginworker").join(&triple);
            fs::create_dir_all(&dest_dir).expect("create OUT_DIR/pluginworker");
            fs::write(dest_dir.join("veer-plugin-worker"), data).expect("write embedded plugin worker");
            entries.push_str(&format!(
                "    ({triple:?}, include_bytes!(concat!(env!(\"OUT_DIR\"), \"/pluginworker/{triple}/veer-plugin-worker\"))),\n"
            ));
        }
    }
    let code = format!(
        "/// The plugin worker builds embedded at build time: (triple, executable).\npub const EMBEDDED_PLUGIN_NATIVE_WORKERS: &[(&str, &[u8])] = &[\n{entries}];\n"
    );
    fs::write(out.join("plugin_native_workers.rs"), code).expect("write plugin_native_workers.rs");
}

fn feature(name: &str) -> bool {
    env::var_os(format!("CARGO_FEATURE_{name}")).is_some()
}

fn main() {
    let out = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let manifest = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let linux = env::var("CARGO_CFG_TARGET_OS").map(|os| os == "linux").unwrap_or(false);
    let kfuncs = feature("VEER_KFUNCS");
    println!("cargo:rerun-if-env-changed=VEER_EBPF_OBJECT_DIR");
    let dir = env::var_os("VEER_EBPF_OBJECT_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| manifest.join("..").join("..").join("internal").join("app").join("ebpf"));
    // Cargo runs this in the crate's directory, not in the caller's: every object would be
    // missing there and be embedded empty, for a daemon without a kernel dataplane.
    assert!(!linux || dir.is_absolute(), "VEER_EBPF_OBJECT_DIR must be an absolute path, not {}", dir.display());
    println!("cargo:rerun-if-env-changed=VEER_EBPF_LINE_INFO");
    let line_info = env::var("VEER_EBPF_LINE_INFO").map(|value| value != "0").unwrap_or(true);
    println!("cargo:rerun-if-env-changed=VEER_EBPF_GZIP");
    let gzip = env::var("VEER_EBPF_GZIP").is_ok_and(|value| value == "1");
    println!("cargo:rustc-env=VEER_EBPF_OBJECTS_GZIP={}", u8::from(gzip));
    for name in OBJECTS {
        let copy = out.join(name);
        copy_or_empty(&dir.join(name), &copy, linux && (feature("XDP") || !XDP_OBJECTS.contains(name)), "eBPF object");
        if !line_info {
            if let Some(object) = line_info::without_line_info(&fs::read(&copy).expect("read embedded file")) {
                fs::write(&copy, object).expect("write embedded file");
            }
        }
        if gzip {
            gzip_in_place(&copy);
        }
    }
    embed_plugin_workers(&manifest, &out, linux && feature("PLUGIN_HOST"));
    embed_web_ui(&manifest, &out, feature("WEBUI"));
    if kfuncs {
        for name in KFUNCS_OBJECTS {
            copy_or_empty(&dir.join(name), &out.join(name), linux, "eBPF object");
        }
        let source = manifest.join("..").join("..").join("kernel").join("veer_kfuncs");
        let dest = out.join("veer_kfuncs");
        fs::create_dir_all(&dest).expect("create OUT_DIR/veer_kfuncs");
        for name in KFUNCS_SOURCE {
            copy_or_empty(&source.join(name), &dest.join(name), linux, "veer_kfuncs source");
        }
    }
}

/// Replaces a non-empty file with its gzip, which must unpack to it again
/// (the runtime trusts the trailer's size and expects no error).
fn gzip_in_place(path: &Path) {
    use std::io::Read as _;
    let data = fs::read(path).expect("read embedded file");
    if data.is_empty() {
        return;
    }
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
    encoder.write_all(&data).expect("compress an eBPF object");
    let gzip = encoder.finish().expect("compress an eBPF object");
    let mut back = Vec::new();
    flate2::read::GzDecoder::new(&gzip[..]).read_to_end(&mut back).expect("unpack an eBPF object");
    assert!(back == data && u32::from_le_bytes(gzip[gzip.len() - 4..].try_into().unwrap()) as usize == data.len(), "{} does not unpack to itself", path.display());
    fs::write(path, gzip).expect("write embedded file");
}

/// The WebUI (Go internal/app/api.go `//go:embed web`): every file under
/// internal/app/web except names starting with '.' or '_' (Go's rule for
/// a directory pattern), listed in OUT_DIR/web_files.rs for api.rs.
fn embed_web_ui(manifest: &Path, out: &Path, enabled: bool) {
    fn collect(dir: &Path, rel: &str, files: &mut Vec<(String, PathBuf)>) {
        let Ok(entries) = fs::read_dir(dir) else { return };
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with('.') || name.starts_with('_') {
                continue;
            }
            let path = entry.path();
            let child = if rel.is_empty() { name.clone() } else { format!("{rel}/{name}") };
            if path.is_dir() {
                println!("cargo:rerun-if-changed={}", path.display());
                collect(&path, &child, files);
            } else {
                files.push((child, path));
            }
        }
    }
    let root = manifest.join("..").join("..").join("internal").join("app").join("web");
    let mut files = Vec::new();
    if enabled {
        println!("cargo:rerun-if-changed={}", root.display());
        collect(&root, "", &mut files);
    }
    files.sort();
    let packed = out.join("web");
    let mut src = String::from("/// internal/app/web as Go embeds it (`//go:embed web`).\npub static WEB_FILES: &[EmbeddedFile] = &[\n");
    for (index, (rel, path)) in files.iter().enumerate() {
        println!("cargo:rerun-if-changed={}", path.display());
        let data = fs::read(path).expect("read a WebUI file");
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
        encoder.write_all(&data).expect("compress a WebUI file");
        let gzip = encoder.finish().expect("compress a WebUI file");
        let (file, size) = if gzip.len() < data.len() / 10 * 9 {
            fs::create_dir_all(&packed).expect("create OUT_DIR/web");
            let file = packed.join(format!("{index}.gz"));
            fs::write(&file, gzip).expect("write a compressed WebUI file");
            (file, Some(data.len()))
        } else {
            (path.clone(), None)
        };
        src.push_str(&format!("    EmbeddedFile {{ name: {rel:?}, data: include_bytes!({:?}), gzip_of: {size:?} }},\n", file.display().to_string()));
    }
    src.push_str("];\n");
    fs::write(out.join("web_files.rs"), src).expect("write web_files.rs");
}
