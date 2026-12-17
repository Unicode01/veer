//! The kernel memory of the daemon's eBPF maps and programs and, when the
//! kernel already counts it, their run time: `GET /api/kernel/memory`, shown
//! by the diagnostics page.
//!
//! Everything comes from the daemon's own file descriptors on demand
//! (/proc/self/fdinfo and the object info of the same descriptor, see
//! kernel_memory_linux.rs): nothing is added to any eBPF program and no
//! kernel statistic is switched on. A view is reused for 5 s, so callers
//! that poll faster cost nothing more.
//!
//! What `memlock` in fdinfo counts depends on the kernel:
//! - maps on 6.4 and later: the map's real usage (`map_mem_usage`);
//! - maps on 5.11 to 6.3: the static footprint (rounded key and value size
//!   times max_entries, times the CPUs for per-CPU maps), an estimate;
//! - maps before 5.11: the pages charged to the map;
//! - programs: the pages of the program structure and its translated
//!   instructions. The JIT image is separate; its length comes from the
//!   program info, rounded up to whole pages.

use std::collections::{BTreeMap, HashMap};
use std::time::{Duration, Instant};

use veer_gocompat::json::GoSlice;

use crate::gosync::Mutex;
use crate::model::{KernelMemoryCpu, KernelMemoryMap, KernelMemoryResponse};

/// How long a view is reused.
pub const KERNEL_MEMORY_SHARE_TTL: Duration = Duration::from_secs(5);

/// `accuracy` on 6.4 and later: memlock is the maps' real usage.
pub const KERNEL_MEMORY_ACCURACY_USAGE: &str = "usage";
/// `accuracy` before 6.4: memlock is the size the map was created with.
pub const KERNEL_MEMORY_ACCURACY_FOOTPRINT: &str = "footprint";

const PAGE_SIZE: u64 = 4096;

/// The fields of a BPF map's fdinfo the view uses.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BpfMapFdInfo {
    pub id: u32,
    pub map_type: u32,
    pub key_size: u32,
    pub value_size: u32,
    pub max_entries: u32,
    pub memlock: u64,
}

/// The fields of a BPF program's fdinfo the view uses. `run_time_ns` and
/// `run_cnt` grow only while kernel.bpf_stats_enabled is 1.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BpfProgFdInfo {
    pub id: u32,
    pub prog_type: u32,
    pub memlock: u64,
    pub run_time_ns: u64,
    pub run_cnt: u64,
}

/// What an fdinfo text describes, when it is a BPF map or program.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BpfFdInfo {
    Map(BpfMapFdInfo),
    Program(BpfProgFdInfo),
}

/// Parses the text of /proc/<pid>/fdinfo/<fd>: a map has `map_id:`, a
/// program `prog_id:` and `memlock:`. A BPF link's fdinfo names its program
/// too (`prog_id:`) but has `link_type:` and no `memlock:`; links and every
/// other kind of descriptor give None, as does a map or program without an
/// id.
pub fn parse_bpf_fdinfo(text: &str) -> Option<BpfFdInfo> {
    let mut fields: HashMap<&str, &str> = HashMap::new();
    for line in text.lines() {
        if let Some((key, value)) = line.split_once(':') {
            fields.insert(key.trim(), value.trim());
        }
    }
    let num = |key: &str| -> Option<u64> { fields.get(key).and_then(|value| value.parse::<u64>().ok()) };
    let num32 = |key: &str| -> u32 { num(key).and_then(|value| u32::try_from(value).ok()).unwrap_or(0) };
    if fields.contains_key("link_type") {
        return None;
    }
    if let Some(id) = num("map_id").and_then(|id| u32::try_from(id).ok()).filter(|id| *id != 0) {
        return Some(BpfFdInfo::Map(BpfMapFdInfo {
            id,
            map_type: num32("map_type"),
            key_size: num32("key_size"),
            value_size: num32("value_size"),
            max_entries: num32("max_entries"),
            memlock: num("memlock").unwrap_or(0),
        }));
    }
    let id = num("prog_id").and_then(|id| u32::try_from(id).ok()).filter(|id| *id != 0)?;
    let memlock = num("memlock")?;
    Some(BpfFdInfo::Program(BpfProgFdInfo {
        id,
        prog_type: num32("prog_type"),
        memlock,
        run_time_ns: num("run_time_ns").unwrap_or(0),
        run_cnt: num("run_cnt").unwrap_or(0),
    }))
}

/// One descriptor of a BPF map or program with what its object info adds:
/// the name and, for a program, the length of its JIT image.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BpfFdSample {
    pub fd: i32,
    pub info: Option<BpfFdInfo>,
    pub name: String,
    pub jited_len: u32,
}

/// The kernel release's major and minor version ("6.12.0-1-amd64" is 6.12).
pub fn kernel_release_version(release: &str) -> Option<(u32, u32)> {
    let mut parts = release.trim().split(|c: char| !c.is_ascii_digit());
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next()?.parse().ok()?;
    Some((major, minor))
}

/// `accuracy` of a kernel release: map memlock is the real usage from 6.4
/// on and the creation size before (also when the release does not parse).
pub fn kernel_memory_accuracy(release: &str) -> &'static str {
    match kernel_release_version(release) {
        Some(version) if version >= (6, 4) => KERNEL_MEMORY_ACCURACY_USAGE,
        _ => KERNEL_MEMORY_ACCURACY_FOOTPRINT,
    }
}

/// The bytes of a JIT image of `len` bytes: whole pages.
pub fn jited_bytes(len: u32) -> u64 {
    (len as u64).div_ceil(PAGE_SIZE) * PAGE_SIZE
}

/// The inputs of one view besides the descriptors.
#[derive(Debug, Clone, Default)]
pub struct KernelMemoryContext {
    pub kernel_release: String,
    /// The engine name of each descriptor of an engine's loaded objects.
    pub owners: HashMap<i32, String>,
    /// kernel.bpf_stats_enabled; None when it could not be read.
    pub bpf_stats_enabled: Option<bool>,
    pub sampled_at_ns: u64,
    pub scanned_fds: i64,
}

/// Builds the view from the descriptors: one entry per map or program id
/// (the daemon holds several descriptors of some objects), labelled with
/// the engine that owns any of its descriptors, maps sorted by bytes, the
/// largest first.
pub fn build_kernel_memory_response(samples: &[BpfFdSample], ctx: &KernelMemoryContext) -> KernelMemoryResponse {
    let mut maps: BTreeMap<u32, KernelMemoryMap> = BTreeMap::new();
    let mut programs: BTreeMap<u32, (BpfProgFdInfo, u32)> = BTreeMap::new();
    for sample in samples {
        let owner = ctx.owners.get(&sample.fd).cloned().unwrap_or_default();
        match sample.info {
            Some(BpfFdInfo::Map(info)) => {
                let entry = maps.entry(info.id).or_insert_with(|| KernelMemoryMap {
                    name: sample.name.clone(),
                    id: info.id,
                    map_type: veer_ebpf::MapType(info.map_type).to_string(),
                    key_size: info.key_size,
                    value_size: info.value_size,
                    max_entries: info.max_entries,
                    bytes: info.memlock,
                    owner: String::new(),
                });
                if entry.owner.is_empty() {
                    entry.owner = owner;
                }
            }
            Some(BpfFdInfo::Program(info)) => {
                programs.entry(info.id).or_insert((info, sample.jited_len));
            }
            None => {}
        }
    }
    let mut maps: Vec<KernelMemoryMap> = maps.into_values().collect();
    maps.sort_by(|a, b| b.bytes.cmp(&a.bytes).then_with(|| a.id.cmp(&b.id)));

    let mut resp = KernelMemoryResponse { scanned_fds: ctx.scanned_fds, kernel_release: ctx.kernel_release.clone(), ..Default::default() };
    if !maps.is_empty() || !programs.is_empty() {
        resp.accuracy = kernel_memory_accuracy(&ctx.kernel_release).to_string();
    }
    resp.map_count = maps.len() as i64;
    resp.map_bytes = maps.iter().map(|map| map.bytes).sum();
    resp.program_count = programs.len() as i64;
    resp.program_translated_bytes = programs.values().map(|(info, _)| info.memlock).sum();
    resp.program_jited_bytes = programs.values().map(|(_, len)| jited_bytes(*len)).sum();
    resp.program_bytes = resp.program_translated_bytes + resp.program_jited_bytes;
    resp.total_bytes = resp.map_bytes + resp.program_bytes;
    resp.maps = GoSlice::from_vec(maps);
    resp.cpu = ctx.bpf_stats_enabled.map(|enabled| {
        if !enabled {
            return KernelMemoryCpu::default();
        }
        KernelMemoryCpu {
            bpf_stats_enabled: true,
            run_time_ns: programs.values().map(|(info, _)| info.run_time_ns).sum(),
            run_count: programs.values().map(|(info, _)| info.run_cnt).sum(),
            sampled_at_ns: ctx.sampled_at_ns,
        }
    });
    resp
}

/// Parses kernel.bpf_stats_enabled ("0" or "1" and a newline).
pub fn parse_bpf_stats_enabled(text: &str) -> Option<bool> {
    match text.trim() {
        "0" => Some(false),
        "" => None,
        other => other.parse::<u64>().ok().map(|value| value != 0),
    }
}

/// The last view and when it was taken. The lock is held while a view is
/// collected, so concurrent callers wait for that one instead of scanning
/// the descriptors again.
#[derive(Default)]
pub struct KernelMemoryCache {
    last: Mutex<Option<(Instant, KernelMemoryResponse)>>,
}

impl KernelMemoryCache {
    /// The view of the last `KERNEL_MEMORY_SHARE_TTL`, or a new one from
    /// `collect`.
    pub fn get_or_collect(&self, now: Instant, collect: impl FnOnce() -> KernelMemoryResponse) -> KernelMemoryResponse {
        let mut last = self.last.lock();
        if let Some((at, view)) = last.as_ref() {
            if now.checked_duration_since(*at).is_some_and(|age| age < KERNEL_MEMORY_SHARE_TTL) {
                return view.clone();
            }
        }
        let view = collect();
        *last = Some((now, view.clone()));
        view
    }
}

/// One view of the daemon's descriptors; `rt` names the engines' objects.
/// Empty on hosts without eBPF.
#[cfg(target_os = "linux")]
pub fn collect_kernel_memory(rt: Option<&dyn crate::kernel_runtime::KernelRuleRuntime>) -> KernelMemoryResponse {
    crate::kernel_memory_linux::collect_kernel_memory(rt)
}

/// One view of the daemon's descriptors: empty on hosts without eBPF.
#[cfg(not(target_os = "linux"))]
pub fn collect_kernel_memory(_rt: Option<&dyn crate::kernel_runtime::KernelRuleRuntime>) -> KernelMemoryResponse {
    KernelMemoryResponse::default()
}

impl crate::procmgr::ProcessManager {
    /// The kernel memory view the API serves, reused for 5 s. Blocks while
    /// it reads the descriptors (a few milliseconds).
    pub fn snapshot_kernel_memory(&self) -> KernelMemoryResponse {
        self.kernel_memory.get_or_collect(Instant::now(), || collect_kernel_memory(self.kernel_runtime.as_deref()))
    }
}

#[cfg(test)]
mod tests;
