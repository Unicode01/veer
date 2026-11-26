//! Embeds the eBPF objects the Go daemon embeds with //go:embed
//! (internal/app/ebpf/*.o). They are build artifacts (scripts/build-ebpf.sh,
//! release.sh), not in git. For a Linux target each object is copied from
//! `VEER_EBPF_OBJECT_DIR` (default: the checkout's internal/app/ebpf) into
//! OUT_DIR, where the code `include_bytes!`s it. A missing object is a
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

use std::env;
use std::fs;
use std::path::{Path, PathBuf};

/// The objects the kernel runtimes embed (kernel_runtime_linux.rs, kernel_runtime_xdp_linux.rs);
/// later groups add theirs.
const OBJECTS: &[&str] = &["forward-tc-bpf.o", "forward-xdp-bpf.o"];

/// The probes of the optional kernel module (kernel_module_linux.rs), with
/// the `veer_kfuncs` feature.
const KFUNCS_OBJECTS: &[&str] = &["veer-kfuncs-probe-bpf.o", "veer-kfuncs-ingress-probe-bpf.o", "veer-kfuncs-wan-probe-bpf.o"];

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

fn main() {
    let out = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let manifest = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let linux = env::var("CARGO_CFG_TARGET_OS").map(|os| os == "linux").unwrap_or(false);
    let kfuncs = env::var_os("CARGO_FEATURE_VEER_KFUNCS").is_some();
    println!("cargo:rerun-if-env-changed=VEER_EBPF_OBJECT_DIR");
    let dir = env::var_os("VEER_EBPF_OBJECT_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| manifest.join("..").join("..").join("internal").join("app").join("ebpf"));
    for name in OBJECTS {
        copy_or_empty(&dir.join(name), &out.join(name), linux, "eBPF object");
    }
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
