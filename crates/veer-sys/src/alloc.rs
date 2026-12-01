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
#[cfg(target_os = "linux")]
pub use mimalloc::MiMalloc as Allocator;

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
        out
    }
    #[cfg(not(target_os = "linux"))]
    {
        Configured::default()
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
