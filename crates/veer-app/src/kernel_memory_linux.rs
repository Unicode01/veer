//! The Linux side of the kernel memory view (crate::kernel_memory): one pass
//! over the daemon's descriptors. For each one, the link in /proc/self/fd
//! says whether it is a BPF map or program (`anon_inode:bpf-map`,
//! `anon_inode:bpf-prog`); only those have their fdinfo read and their
//! object info taken (the name, and the JIT length of a program). A
//! descriptor closed or reused during the pass is skipped: the info must
//! name the id the fdinfo gave.

use std::collections::HashMap;
use std::sync::Arc;

use crate::kernel_memory::{build_kernel_memory_response, parse_bpf_fdinfo, parse_bpf_stats_enabled, BpfFdInfo, BpfFdSample, KernelMemoryContext};
use crate::kernel_runtime::KernelRuleRuntime;
use crate::model::KernelMemoryResponse;

const FD_DIR: &str = "/proc/self/fd";
const FDINFO_DIR: &str = "/proc/self/fdinfo";
const BPF_STATS_ENABLED_PATH: &str = "/proc/sys/kernel/bpf_stats_enabled";
const BPF_MAP_LINK: &str = "anon_inode:bpf-map";
const BPF_PROG_LINK: &str = "anon_inode:bpf-prog";

/// The text of a fixed-size, NUL-padded object name.
fn object_name(raw: &[u8]) -> String {
    let len = raw.iter().position(|b| *b == 0).unwrap_or(raw.len());
    String::from_utf8_lossy(&raw[..len]).into_owned()
}

/// The descriptor numbers of the daemon whose link names a BPF map or
/// program, and how many descriptors it holds.
fn bpf_object_fds() -> (Vec<i32>, i64) {
    let Ok(dir) = std::fs::read_dir(FD_DIR) else {
        return (Vec::new(), 0);
    };
    let mut fds = Vec::new();
    let mut scanned = 0;
    for entry in dir.flatten() {
        let Some(fd) = entry.file_name().to_str().and_then(|name| name.parse::<i32>().ok()) else {
            continue;
        };
        scanned += 1;
        let Ok(target) = std::fs::read_link(entry.path()) else {
            continue;
        };
        let target = target.as_os_str().to_string_lossy();
        if target == BPF_MAP_LINK || target == BPF_PROG_LINK {
            fds.push(fd);
        }
    }
    (fds, scanned)
}

/// The fdinfo and object info of one descriptor; None when it is no longer
/// a BPF map or program, or no longer the same one.
fn sample_fd(fd: i32) -> Option<BpfFdSample> {
    let text = std::fs::read_to_string(format!("{FDINFO_DIR}/{fd}")).ok()?;
    let info = parse_bpf_fdinfo(&text)?;
    match info {
        BpfFdInfo::Map(map) => {
            let raw = veer_ebpf::sys::map_info(fd).ok()?;
            if raw.id != map.id {
                return None;
            }
            Some(BpfFdSample { fd, info: Some(info), name: object_name(&raw.name), jited_len: 0 })
        }
        BpfFdInfo::Program(prog) => {
            let mut raw = veer_ebpf::sys::BpfProgInfo::default();
            veer_ebpf::sys::obj_info(fd, &mut raw).ok()?;
            if raw.id != prog.id {
                return None;
            }
            Some(BpfFdSample { fd, info: Some(info), name: object_name(&raw.name), jited_len: raw.jited_prog_len })
        }
    }
}

/// The engine name of every descriptor of the engines' loaded objects.
fn engine_owners(rt: Option<&dyn KernelRuleRuntime>) -> (HashMap<i32, String>, Vec<Arc<veer_ebpf::Collection>>) {
    let mut owners = HashMap::new();
    let mut held = Vec::new();
    for (engine, coll) in rt.map(|rt| rt.loaded_engine_collections()).unwrap_or_default() {
        for map in coll.maps.values() {
            owners.insert(map.fd(), engine.clone());
        }
        for prog in coll.programs.values() {
            owners.insert(prog.fd(), engine.clone());
        }
        held.push(coll);
    }
    (owners, held)
}

/// One view of the daemon's BPF maps and programs.
pub fn collect_kernel_memory(rt: Option<&dyn KernelRuleRuntime>) -> KernelMemoryResponse {
    // The collections stay referenced until the pass ends, so their
    // descriptors keep the numbers the owner labels use.
    let (owners, _held) = engine_owners(rt);
    let (fds, scanned_fds) = bpf_object_fds();
    let samples: Vec<BpfFdSample> = fds.into_iter().filter_map(sample_fd).collect();
    let bpf_stats_enabled = std::fs::read_to_string(BPF_STATS_ENABLED_PATH).ok().and_then(|text| parse_bpf_stats_enabled(&text));
    let ctx = KernelMemoryContext {
        kernel_release: crate::kernel_runtime_linux::kernel_release(),
        owners,
        bpf_stats_enabled,
        sampled_at_ns: crate::kernel_runtime_linux::kernel_monotonic_now_ns().0,
        scanned_fds,
    };
    build_kernel_memory_response(&samples, &ctx)
}

#[cfg(test)]
mod tests;
