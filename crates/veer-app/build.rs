//! Embeds the eBPF objects the Go daemon embeds with //go:embed
//! (internal/app/ebpf/*.o). They are build artifacts (scripts/build-ebpf.sh,
//! release.sh), not in git. For a Linux target each object is copied from
//! `VEER_EBPF_OBJECT_DIR` (default: the checkout's internal/app/ebpf) into
//! OUT_DIR, where the code `include_bytes!`s it. A missing object is a
//! build warning and embeds as empty, which the runtime reports the way Go
//! does for an empty embed ("embedded tc eBPF object is empty; build ...").
//! Other targets embed nothing.

use std::env;
use std::fs;
use std::path::PathBuf;

/// The objects the kernel runtimes embed (kernel_runtime_linux.rs, kernel_runtime_xdp_linux.rs);
/// later groups add theirs.
const OBJECTS: &[&str] = &["forward-tc-bpf.o", "forward-xdp-bpf.o"];

fn main() {
    let out = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let manifest = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let linux = env::var("CARGO_CFG_TARGET_OS").map(|os| os == "linux").unwrap_or(false);
    println!("cargo:rerun-if-env-changed=VEER_EBPF_OBJECT_DIR");
    let dir = env::var_os("VEER_EBPF_OBJECT_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| manifest.join("..").join("..").join("internal").join("app").join("ebpf"));
    for name in OBJECTS {
        let src = dir.join(name);
        println!("cargo:rerun-if-changed={}", src.display());
        let data = if linux {
            match fs::read(&src) {
                Ok(data) => data,
                Err(err) => {
                    println!("cargo:warning=eBPF object {} unavailable ({err}); embedding it empty", src.display());
                    Vec::new()
                }
            }
        } else {
            Vec::new()
        };
        fs::write(out.join(name), data).expect("write embedded eBPF object");
    }
}
