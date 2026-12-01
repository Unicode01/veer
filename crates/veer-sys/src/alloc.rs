//! The daemon's memory allocator on Linux: mimalloc instead of musl's
//! malloc (the release builds are static musl). musl gives every
//! allocation of a few pages or more its own mapping and unmaps it on
//! free, so in a long-running daemon with many threads a response body or
//! a netlink buffer cost an mmap, page faults and an munmap with a TLB
//! shootdown on every request (docs/riir/phase5.md §8).
//!
//! The veer binary installs [`Allocator`] as its global allocator and
//! calls [`configure`] first thing in `main`, which tunes mimalloc for a
//! small router rather than for throughput:
//! - purge delay 0: freed pages go back to the OS at once, not after
//!   mimalloc's default 1 s;
//! - full page retention 0: no full pages are kept per size class;
//! - transparent huge pages off for the process (`PR_SET_THP_DISABLE`):
//!   with the kernel's THP mode `always`, mimalloc's aligned arena memory
//!   is otherwise backed by 2 MiB pages, which inflates the resident set.
//!
//! With mimalloc's defaults the daemon's Pss was 90 MB against Go's 61;
//! with these settings it was 50 (§8).
//!
//! The THP flag is inherited across fork and kept across exec. The plugin
//! worker and the process keeper (sdk/native/worker main.rs) clear it at
//! start, so they and the programs the keeper starts run with the
//! system's setting. Short commands the daemon runs keep it, which does
//! not matter for them.

/// The global allocator of the veer binary.
#[cfg(all(target_os = "linux", not(feature = "system-alloc"), not(feature = "heap-stats")))]
pub use mimalloc::MiMalloc as Allocator;
/// Diagnostic build: the system allocator.
#[cfg(all(target_os = "linux", feature = "system-alloc", not(feature = "heap-stats")))]
pub use std::alloc::System as Allocator;
/// Diagnostic build: the counting allocator (see [`heap_stats`]).
#[cfg(all(target_os = "linux", feature = "heap-stats"))]
pub use heap_stats::Counting as Allocator;

/// The mimalloc release whose `mi_option_t` numbers are used below
/// (`MI_MALLOC_VERSION`, major + 2 digits minor + 2 digits patch).
/// libmimalloc-sys's bindings name only mimalloc 2's options, so the
/// numbers come from mimalloc 3's include/mimalloc.h. A different version
/// may number them differently: [`configure`] then leaves the options
/// alone, and the tests fail until the numbers are checked.
pub const MIMALLOC_VERSION: i32 = 30302;
/// `mi_option_purge_delay` in mimalloc 3.3.
pub const MI_OPTION_PURGE_DELAY: i32 = 15;
/// `mi_option_page_full_retain` in mimalloc 3.3.
pub const MI_OPTION_PAGE_FULL_RETAIN: i32 = 36;

/// What [`configure`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Configured {
    /// The mimalloc options were set (the linked mimalloc is
    /// [`MIMALLOC_VERSION`]).
    pub options: bool,
    /// Transparent huge pages are off for this process.
    pub thp_disabled: bool,
}

/// Tunes the allocator and turns transparent huge pages off for this
/// process; see the module documentation. Call it once, first thing in
/// `main`. Elsewhere than Linux it does nothing.
pub fn configure() -> Configured {
    #[cfg(target_os = "linux")]
    {
        use libmimalloc_sys::{mi_option_set, mi_version};
        let mut out = Configured::default();
        // SAFETY: mi_version and mi_option_set only read and write
        // mimalloc's option table; any option number and value is safe to
        // pass, and the numbers are used only for the version they belong
        // to.
        unsafe {
            if mi_version() == MIMALLOC_VERSION {
                mi_option_set(MI_OPTION_PURGE_DELAY, 0);
                mi_option_set(MI_OPTION_PAGE_FULL_RETAIN, 0);
                out.options = true;
            }
        }
        // SAFETY: PR_SET_THP_DISABLE takes integer arguments only and
        // changes no memory of this process.
        out.thp_disabled = unsafe { libc::prctl(libc::PR_SET_THP_DISABLE, 1 as libc::c_ulong, 0 as libc::c_ulong, 0 as libc::c_ulong, 0 as libc::c_ulong) } == 0;
        #[cfg(feature = "heap-stats")]
        heap_stats::start();
        out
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
/// `<dir>/heap-<pid>.jsonl`, with mimalloc's committed and resident
/// bytes. Live bytes that keep growing are objects the program keeps; a
/// resident set that grows over flat live bytes is the allocator's.
#[cfg(all(target_os = "linux", feature = "heap-stats"))]
pub mod heap_stats {
    use std::alloc::{GlobalAlloc, Layout};
    use std::io::Write;
    use std::sync::atomic::{AtomicI64, AtomicU64, Ordering::Relaxed};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    #[cfg(not(feature = "system-alloc"))]
    const INNER: mimalloc::MiMalloc = mimalloc::MiMalloc;
    #[cfg(feature = "system-alloc")]
    const INNER: std::alloc::System = std::alloc::System;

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

    /// The counting global allocator.
    pub struct Counting;

    // SAFETY: every call goes to the inner allocator with the caller's
    // arguments unchanged; the counters are plain atomics.
    unsafe impl GlobalAlloc for Counting {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            // SAFETY: forwarded as received.
            let p = unsafe { INNER.alloc(layout) };
            if !p.is_null() {
                add(layout.size());
            }
            p
        }

        unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
            // SAFETY: forwarded as received.
            let p = unsafe { INNER.alloc_zeroed(layout) };
            if !p.is_null() {
                add(layout.size());
            }
            p
        }

        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
            // SAFETY: forwarded as received.
            unsafe { INNER.dealloc(ptr, layout) };
            sub(layout.size());
        }

        unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
            // SAFETY: forwarded as received.
            let p = unsafe { INNER.realloc(ptr, layout, new_size) };
            if !p.is_null() {
                sub(layout.size());
                add(new_size);
            }
            p
        }
    }

    /// mimalloc's (current committed, current resident) bytes; 0 with the
    /// system allocator.
    fn inner_memory() -> (usize, usize) {
        #[cfg(not(feature = "system-alloc"))]
        {
            let (mut elapsed, mut user, mut system, mut rss, mut peak_rss, mut commit, mut peak_commit, mut faults) = (0, 0, 0, 0, 0, 0, 0, 0);
            // SAFETY: mi_process_info writes the eight values through
            // pointers to locals that outlive the call.
            unsafe { libmimalloc_sys::mi_process_info(&mut elapsed, &mut user, &mut system, &mut rss, &mut peak_rss, &mut commit, &mut peak_commit, &mut faults) };
            (commit, rss)
        }
        #[cfg(feature = "system-alloc")]
        {
            (0, 0)
        }
    }

    /// One JSON line of the counts.
    pub fn snapshot_line() -> String {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis());
        let (commit, rss) = inner_memory();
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
            "{{\"t_ms\":{now},\"live_bytes\":{},\"live\":{},\"allocs\":{},\"inner_commit\":{commit},\"inner_rss\":{rss},\"buckets\":{{{buckets}}}}}",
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
        // VEER_HEAP_COLLECT=1: mi_collect(true) before each line, which
        // purges every arena's freed memory (an experiment: what the
        // allocator holds beyond the live bytes).
        let collect = std::env::var("VEER_HEAP_COLLECT").is_ok_and(|v| v == "1");
        let _ = std::thread::Builder::new().name("heap-stats".into()).spawn(move || loop {
            #[cfg(not(feature = "system-alloc"))]
            if collect {
                // SAFETY: mi_collect takes a flag and works on mimalloc's
                // own state.
                unsafe { libmimalloc_sys::mi_collect(true) };
            }
            #[cfg(feature = "system-alloc")]
            let _ = collect;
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
    use libmimalloc_sys::{mi_option_get, mi_version};

    fn thp_enabled_line() -> String {
        std::fs::read_to_string("/proc/self/status").unwrap().lines().find(|line| line.starts_with("THP_enabled:")).unwrap_or("").to_string()
    }

    /// The option numbers belong to the linked mimalloc: its version, and
    /// the defaults mimalloc 3.3 gives those two options (1000 ms, 2
    /// pages), or 0 where the other test has run `configure` already.
    #[test]
    fn option_numbers_match_the_linked_mimalloc() {
        // SAFETY: reads mimalloc's version and option table.
        let (version, purge_delay, full_retain) = unsafe { (mi_version(), mi_option_get(MI_OPTION_PURGE_DELAY), mi_option_get(MI_OPTION_PAGE_FULL_RETAIN)) };
        assert_eq!(version, MIMALLOC_VERSION, "a new mimalloc: check the option numbers in alloc.rs against its include/mimalloc.h");
        assert!(purge_delay == 1000 || purge_delay == 0, "mi_option {MI_OPTION_PURGE_DELAY} = {purge_delay}: not purge_delay");
        assert!(full_retain == 2 || full_retain == 0, "mi_option {MI_OPTION_PAGE_FULL_RETAIN} = {full_retain}: not page_full_retain");
    }

    #[test]
    fn configure_sets_the_options_and_turns_thp_off() {
        let configured = configure();
        assert_eq!(configured, Configured { options: true, thp_disabled: true });
        // SAFETY: reads mimalloc's option table.
        unsafe {
            assert_eq!(mi_option_get(MI_OPTION_PURGE_DELAY), 0);
            assert_eq!(mi_option_get(MI_OPTION_PAGE_FULL_RETAIN), 0);
        }
        // Kernels before 6.x name the line differently or not at all; where
        // it exists it must say 0.
        let line = thp_enabled_line();
        assert!(line.is_empty() || line.ends_with('0'), "{line}");
        // SAFETY: integer arguments only; gives the test process the
        // system's setting back.
        unsafe { libc::prctl(libc::PR_SET_THP_DISABLE, 0 as libc::c_ulong, 0 as libc::c_ulong, 0 as libc::c_ulong, 0 as libc::c_ulong) };
    }
}
