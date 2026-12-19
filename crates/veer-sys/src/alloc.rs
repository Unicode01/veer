//! The daemon's memory allocator settings on Linux.
//!
//! The release daemon is static musl and keeps musl's malloc, mallocng,
//! with a small cache of freed blocks in front of it ([`block_cache`]).
//! cargo-zigbuild links zig's C library, and from zig 0.16 that library's
//! malloc is Zig's SmpAllocator instead of musl's: release builds use zig
//! 0.15 (release.sh checks).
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

/// The global allocator of the veer binary: musl's malloc behind a small
/// cache of freed blocks.
#[cfg(not(feature = "heap-stats"))]
pub use block_cache::Cached as Allocator;
/// Diagnostic build: the counting allocator (see [`heap_stats`]).
#[cfg(all(target_os = "linux", feature = "heap-stats"))]
pub use heap_stats::Counting as Allocator;

/// Freed blocks of 1 to 32 KB, kept for the next allocation of the size.
///
/// mallocng maps its blocks of this size in small groups and gives a group
/// back to the kernel as soon as it is empty. A proxied connection takes
/// and frees a handful of them (hyper's 8 KB buffers, the connection's
/// task), so each one cost several mmap/munmap pairs and the page faults
/// after them: a request over its own connection costs the site proxy a
/// quarter less CPU with the cache (500 -> 380 us on the test machine). The
/// cache keeps at most [`block_cache::MAX_BYTES`] in all. It holds whole
/// mallocng blocks: a request is rounded up to the size class mallocng
/// would serve it from anyway, so nothing grows.
#[cfg(not(feature = "heap-stats"))]
pub mod block_cache {
    use std::alloc::{GlobalAlloc, Layout, System};
    use std::ptr::null_mut;
    use std::sync::atomic::{AtomicPtr, AtomicUsize, Ordering::Acquire, Ordering::Relaxed, Ordering::Release};

    /// What the cache may hold.
    pub const MAX_BYTES: usize = 512 << 10;
    /// mallocng's classes of this range: 16 bytes a unit, 4 of them its own.
    const UNITS: [usize; 20] = [72, 84, 102, 127, 146, 170, 204, 255, 292, 340, 409, 511, 584, 682, 818, 1023, 1169, 1364, 1637, 2047];
    const SMALLEST: usize = 63 * 16 - 4; // the class below the first
    const SLOTS: usize = 8;

    const fn class_size(class: usize) -> usize {
        UNITS[class] * 16 - 4
    }

    const LARGEST: usize = class_size(UNITS.len() - 1);

    #[allow(clippy::declare_interior_mutable_const)]
    const EMPTY: [AtomicPtr<u8>; SLOTS] = [const { AtomicPtr::new(null_mut()) }; SLOTS];
    static BLOCKS: [[AtomicPtr<u8>; SLOTS]; UNITS.len()] = [EMPTY; UNITS.len()];
    static BYTES: AtomicUsize = AtomicUsize::new(0);

    /// The class a layout is served from, when the cache covers it. It
    /// depends on the layout only, so a block goes back where it came from.
    fn class_of(layout: Layout) -> Option<usize> {
        let size = layout.size();
        if size <= SMALLEST || size > LARGEST || layout.align() > 16 {
            return None;
        }
        UNITS.iter().position(|units| size <= units * 16 - 4)
    }

    fn rounded(layout: Layout, class: usize) -> Layout {
        // SAFETY: the alignment is the caller's and the size is at most LARGEST.
        unsafe { Layout::from_size_align_unchecked(class_size(class), layout.align()) }
    }

    fn take(class: usize) -> Option<*mut u8> {
        for slot in &BLOCKS[class] {
            if !slot.load(Relaxed).is_null() {
                let block = slot.swap(null_mut(), Acquire);
                if !block.is_null() {
                    BYTES.fetch_sub(class_size(class), Relaxed);
                    return Some(block);
                }
            }
        }
        None
    }

    fn keep(class: usize, block: *mut u8) -> bool {
        let size = class_size(class);
        // Counted before it is there for others to take.
        if BYTES.fetch_add(size, Relaxed) + size <= MAX_BYTES {
            for slot in &BLOCKS[class] {
                if slot.load(Relaxed).is_null() && slot.compare_exchange(null_mut(), block, Release, Relaxed).is_ok() {
                    return true;
                }
            }
        }
        BYTES.fetch_sub(size, Relaxed);
        false
    }

    /// The system allocator with the cache in front.
    pub struct Cached;

    // SAFETY: every block comes from the system allocator, with a size of at
    // least the layout's and the layout's alignment. A block of the cache's
    // range is always allocated with its class's size and goes back to the
    // system with the same layout. The cache hands a block to one caller
    // only: it leaves its slot in one atomic exchange.
    unsafe impl GlobalAlloc for Cached {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            match class_of(layout) {
                // SAFETY: forwarded, see above.
                Some(class) => take(class).unwrap_or_else(|| unsafe { System.alloc(rounded(layout, class)) }),
                // SAFETY: forwarded as received.
                None => unsafe { System.alloc(layout) },
            }
        }

        unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
            match class_of(layout) {
                Some(class) => match take(class) {
                    Some(block) => {
                        // SAFETY: the block holds at least layout.size() bytes.
                        unsafe { block.write_bytes(0, layout.size()) };
                        block
                    }
                    // SAFETY: forwarded, see above.
                    None => unsafe { System.alloc_zeroed(rounded(layout, class)) },
                },
                // SAFETY: forwarded as received.
                None => unsafe { System.alloc_zeroed(layout) },
            }
        }

        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
            match class_of(layout) {
                Some(class) if keep(class, ptr) => {}
                // SAFETY: allocated with this layout, see above.
                Some(class) => unsafe { System.dealloc(ptr, rounded(layout, class)) },
                // SAFETY: forwarded as received.
                None => unsafe { System.dealloc(ptr, layout) },
            }
        }

        unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
            // SAFETY: the caller promises that new_size fits with this alignment.
            let new_layout = unsafe { Layout::from_size_align_unchecked(new_size, layout.align()) };
            let (old, new) = (class_of(layout), class_of(new_layout));
            if old.is_some() && old == new {
                return ptr;
            }
            let held = old.map_or(layout, |class| rounded(layout, class));
            // SAFETY: allocated with `held`, see above.
            unsafe { System.realloc(ptr, held, new.map_or(new_size, class_size)) }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn layout(size: usize) -> Layout {
            Layout::from_size_align(size, 8).unwrap()
        }

        #[test]
        fn classes_cover_the_range_without_gaps() {
            assert_eq!((class_of(layout(SMALLEST)), class_of(layout(SMALLEST + 1))), (None, Some(0)));
            assert_eq!((class_of(layout(LARGEST)), class_of(layout(LARGEST + 1))), (Some(UNITS.len() - 1), None));
            assert_eq!(class_of(Layout::from_size_align(4096, 4096).unwrap()), None);
            for size in SMALLEST + 1..=LARGEST {
                let class = class_of(layout(size)).unwrap();
                assert!(size <= class_size(class) && (class == 0 || size > class_size(class - 1)), "{size}");
            }
        }

        // One test: the cache is the process's.
        #[test]
        fn blocks_come_back_within_the_budget_and_belong_to_one_owner() {
            let (a, size) = (Cached, 9000);
            assert_eq!(class_of(layout(size)), class_of(layout(size - 100)));
            // SAFETY: every block is used within its size and freed once with
            // the layout it was allocated with (the new size after realloc).
            unsafe {
                let first = a.alloc(layout(size));
                first.write_bytes(7, size);
                a.dealloc(first, layout(size));
                let again = a.alloc_zeroed(layout(size - 100));
                assert_eq!(again, first, "the freed block is used again");
                assert!((0..size - 100).all(|i| *again.add(i) == 0));
                let grown = a.realloc(again, layout(size - 100), size);
                assert_eq!(grown, again, "the same class stays in place");
                grown.write_bytes(9, size);
                let larger = a.realloc(grown, layout(size), 40000);
                let smaller = a.realloc(larger, layout(40000), 2000);
                assert!((0..2000).all(|i| *smaller.add(i) == 9));
                a.dealloc(smaller, layout(2000));

                let workers: Vec<_> = (0..4u8)
                    .map(|id| {
                        std::thread::spawn(move || {
                            for round in 0..20_000usize {
                                let size = SMALLEST + 1 + (round * 977) % (LARGEST - SMALLEST);
                                let block = Cached.alloc(layout(size));
                                block.write(id);
                                block.add(size - 1).write(id);
                                std::thread::yield_now();
                                assert_eq!((block.read(), block.add(size - 1).read()), (id, id));
                                Cached.dealloc(block, layout(size));
                            }
                        })
                    })
                    .collect();
                for worker in workers {
                    worker.join().unwrap();
                }
                let blocks: Vec<_> = (0..100).map(|_| a.alloc(layout(30000))).collect();
                for block in blocks {
                    a.dealloc(block, layout(30000));
                }
                let held = || BLOCKS.iter().enumerate().map(|(class, slots)| slots.iter().filter(|slot| !slot.load(Relaxed).is_null()).count() * class_size(class)).sum::<usize>();
                assert_eq!(held(), BYTES.load(Relaxed));
                assert!(held() <= MAX_BYTES, "{}", held());
                for class in 0..UNITS.len() {
                    while let Some(block) = take(class) {
                        System.dealloc(block, Layout::from_size_align(class_size(class), 8).unwrap());
                    }
                }
                assert_eq!((held(), BYTES.load(Relaxed)), (0, 0));
            }
        }
    }
}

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
