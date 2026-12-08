//! The daemon's memory allocator settings on Linux.
//!
//! The release daemon is static musl and keeps musl's malloc, mallocng
//! ([`Allocator`] is the system allocator). cargo-zigbuild links zig's C
//! library, and from zig 0.16 that library's malloc is Zig's SmpAllocator
//! instead of musl's: release builds use zig 0.15 (release.sh checks).
//! With SmpAllocator the daemon's resident set grew under churn by 12-15
//! MB per 30 cycles of TestDaemonChurnSoak and by about 10 MB per 15
//! minutes of the A/B soak; with mallocng it stays flat
//! (docs/riir/phase5.md §11).
//!
//! [`configure`] runs first thing in `main` and turns transparent huge
//! pages off for the process (`PR_SET_THP_DISABLE`), so that the kernel's
//! THP mode `always` (Debian's default) does not back the daemon's heap
//! with 2 MiB pages.
//!
//! mimalloc was tried and dropped (§8, §10): it keeps about 110 KB of
//! every exited thread's heap, and the daemon turns threads over (the
//! managed network's per-port IPv6 services, the user-space worker
//! connections, the blocking pool), so its memory grew without bound
//! under the same churn.
//!
//! The THP flag is inherited across fork and kept across exec. The plugin
//! worker and the process keeper (sdk/native/worker main.rs) clear it at
//! start, so they and the programs the keeper starts run with the
//! system's setting. Short commands the daemon runs keep it, which does
//! not matter for them.

/// The global allocator of the veer binary: musl's malloc.
#[cfg(not(feature = "heap-stats"))]
pub use std::alloc::System as Allocator;
/// Diagnostic build: the counting allocator (see [`heap_stats`]).
#[cfg(all(target_os = "linux", feature = "heap-stats"))]
pub use heap_stats::Counting as Allocator;

/// What [`configure`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Configured {
    /// Transparent huge pages are off for this process.
    pub thp_disabled: bool,
}

/// Turns transparent huge pages off for this process; see the module
/// documentation. Call it once, first thing in `main`. Elsewhere than
/// Linux it does nothing.
pub fn configure() -> Configured {
    #[cfg(target_os = "linux")]
    {
        // SAFETY: PR_SET_THP_DISABLE takes integer arguments only and
        // changes no memory of this process.
        let thp_disabled = unsafe { libc::prctl(libc::PR_SET_THP_DISABLE, 1 as libc::c_ulong, 0 as libc::c_ulong, 0 as libc::c_ulong, 0 as libc::c_ulong) } == 0;
        #[cfg(feature = "heap-stats")]
        heap_stats::start();
        Configured { thp_disabled }
    }
    #[cfg(not(target_os = "linux"))]
    {
        Configured::default()
    }
}

/// Diagnostic builds only (`--features heap-stats`): the global allocator
/// counts what is live, in total and per power-of-two size, and with
/// `VEER_HEAP_STATS_DIR` set a thread writes those counts every
/// `VEER_HEAP_STATS_INTERVAL` s (default 5) as one JSON line to
/// `<dir>/heap-<pid>.jsonl`. Live bytes that keep growing are objects the
/// program keeps; a resident set that grows over flat live bytes is the
/// allocator's.
#[cfg(all(target_os = "linux", feature = "heap-stats"))]
pub mod heap_stats {
    use std::alloc::{GlobalAlloc, Layout, System};
    use std::io::Write;
    use std::sync::atomic::{AtomicI64, AtomicU64, Ordering::Relaxed};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    /// Bucket k holds sizes in [2^(k-1), 2^k); the last one everything
    /// from 2 GiB up.
    const BUCKETS: usize = 33;
    static LIVE_BYTES: AtomicI64 = AtomicI64::new(0);
    static LIVE: AtomicI64 = AtomicI64::new(0);
    static ALLOCS: AtomicU64 = AtomicU64::new(0);
    static COUNT_BY: [AtomicI64; BUCKETS] = [const { AtomicI64::new(0) }; BUCKETS];
    static BYTES_BY: [AtomicI64; BUCKETS] = [const { AtomicI64::new(0) }; BUCKETS];

    fn bucket(size: usize) -> usize {
        ((usize::BITS - size.leading_zeros()) as usize).min(BUCKETS - 1)
    }

    fn add(size: usize) {
        let b = bucket(size);
        LIVE_BYTES.fetch_add(size as i64, Relaxed);
        LIVE.fetch_add(1, Relaxed);
        ALLOCS.fetch_add(1, Relaxed);
        COUNT_BY[b].fetch_add(1, Relaxed);
        BYTES_BY[b].fetch_add(size as i64, Relaxed);
    }

    fn sub(size: usize) {
        let b = bucket(size);
        LIVE_BYTES.fetch_sub(size as i64, Relaxed);
        LIVE.fetch_sub(1, Relaxed);
        COUNT_BY[b].fetch_sub(1, Relaxed);
        BYTES_BY[b].fetch_sub(size as i64, Relaxed);
    }

    /// The counting global allocator, over the system allocator.
    pub struct Counting;

    // SAFETY: every call goes to the system allocator with the caller's
    // arguments unchanged; the counters are plain atomics.
    unsafe impl GlobalAlloc for Counting {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            // SAFETY: forwarded as received.
            let p = unsafe { System.alloc(layout) };
            if !p.is_null() {
                add(layout.size());
            }
            p
        }

        unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
            // SAFETY: forwarded as received.
            let p = unsafe { System.alloc_zeroed(layout) };
            if !p.is_null() {
                add(layout.size());
            }
            p
        }

        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
            // SAFETY: forwarded as received.
            unsafe { System.dealloc(ptr, layout) };
            sub(layout.size());
        }

        unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
            // SAFETY: forwarded as received.
            let p = unsafe { System.realloc(ptr, layout, new_size) };
            if !p.is_null() {
                sub(layout.size());
                add(new_size);
            }
            p
        }
    }

    /// One JSON line of the counts.
    pub fn snapshot_line() -> String {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis());
        let mut buckets = String::new();
        for b in 0..BUCKETS {
            let (count, bytes) = (COUNT_BY[b].load(Relaxed), BYTES_BY[b].load(Relaxed));
            if count != 0 || bytes != 0 {
                if !buckets.is_empty() {
                    buckets.push(',');
                }
                let floor: u64 = if b == 0 { 0 } else { 1 << (b - 1) };
                buckets.push_str(&format!("\"{floor}\":[{count},{bytes}]"));
            }
        }
        format!(
            "{{\"t_ms\":{now},\"live_bytes\":{},\"live\":{},\"allocs\":{},\"buckets\":{{{buckets}}}}}",
            LIVE_BYTES.load(Relaxed),
            LIVE.load(Relaxed),
            ALLOCS.load(Relaxed)
        )
    }

    /// Starts the writer thread when `VEER_HEAP_STATS_DIR` is set.
    pub fn start() {
        let Some(dir) = std::env::var_os("VEER_HEAP_STATS_DIR").filter(|dir| !dir.is_empty()) else { return };
        let interval = std::env::var("VEER_HEAP_STATS_INTERVAL").ok().and_then(|v| v.parse::<u64>().ok()).filter(|&v| v > 0).unwrap_or(5);
        let path = std::path::Path::new(&dir).join(format!("heap-{}.jsonl", std::process::id()));
        let _ = std::thread::Builder::new().name("heap-stats".into()).spawn(move || loop {
            if let Ok(mut file) = std::fs::OpenOptions::new().create(true).append(true).open(&path) {
                let _ = writeln!(file, "{}", snapshot_line());
            }
            std::thread::sleep(Duration::from_secs(interval));
        });
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn configure_turns_thp_off() {
        assert_eq!(configure(), Configured { thp_disabled: true });
        // Kernels before 6.x name the line differently or not at all; where
        // it exists it must say 0.
        let status = std::fs::read_to_string("/proc/self/status").unwrap();
        let line = status.lines().find(|line| line.starts_with("THP_enabled:")).unwrap_or("");
        assert!(line.is_empty() || line.ends_with('0'), "{line}");
        // SAFETY: integer arguments only; gives the test process the
        // system's setting back.
        unsafe { libc::prctl(libc::PR_SET_THP_DISABLE, 0 as libc::c_ulong, 0 as libc::c_ulong, 0 as libc::c_ulong, 0 as libc::c_ulong) };
    }
}
