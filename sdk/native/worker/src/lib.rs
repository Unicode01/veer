//! Runs Veer native plugins and connects them to the Veer host over unix
//! sockets. Two users:
//!
//! - the `veer-plugin-worker` program ([`main`]): a process of its own that
//!   loads plugins (`.so`) with dlopen, its control socket inherited as fd
//!   3. Run as `veer-process-keeper` (argv[0]), the same program is the
//!   process keeper instead: it keeps one program a plugin manages
//!   (keeper.rs).
//! - a veer built with plugins linked in (crates/veer-builtin-plugins):
//!   [`serve_linked`] speaks the same protocol on a socket pair, on threads
//!   of the daemon itself.
//!
//! The host decides which plugins share a worker. Each plugin instance gets
//! its own dispatch thread, so one slow plugin does not hold up the others;
//! the host never sends a second message to an instance before the first one
//! returns.

// frame, local and keeper_proto build everywhere so their tests run on any
// host; only the Linux worker uses them.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
mod frame;
#[cfg(target_os = "linux")]
mod keeper;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
mod keeper_proto;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
mod local;
#[cfg(target_os = "linux")]
mod worker;

#[cfg(target_os = "linux")]
pub use worker::serve_linked;

/// A plugin linked into the binary: what a LOAD frame calls its library and
/// the plugin's entry point.
#[derive(Clone, Copy)]
pub struct LinkedPlugin {
    pub name: &'static str,
    pub entry: veer_plugin::sys::veer_plugin_entry_fn,
}

/// The `veer-plugin-worker` program.
#[cfg(feature = "libraries")]
pub fn main() -> ! {
    #[cfg(target_os = "linux")]
    {
        run_keeper_if_invoked();
        restore_transparent_huge_pages();
        std::process::exit(worker::run());
    }
    #[cfg(not(target_os = "linux"))]
    {
        eprintln!("veer-plugin-worker only runs on Linux");
        std::process::exit(2);
    }
}

/// Becomes the process keeper, and does not return, when this process was
/// started as `veer-process-keeper`. The first thing a program that can be
/// one does: the keeper expects only its control socket, and no threads.
pub fn run_keeper_if_invoked() {
    #[cfg(target_os = "linux")]
    if keeper::invoked() {
        restore_transparent_huge_pages();
        std::process::exit(keeper::run());
    }
}

/// The daemon turns transparent huge pages off for itself (veer-sys
/// alloc.rs), and the flag survives fork and exec: the worker, the keeper
/// and the programs the keeper starts get the system's setting back.
#[cfg(target_os = "linux")]
fn restore_transparent_huge_pages() {
    // SAFETY: integer arguments only.
    unsafe { libc::prctl(libc::PR_SET_THP_DISABLE, 0 as libc::c_ulong, 0 as libc::c_ulong, 0 as libc::c_ulong, 0 as libc::c_ulong) };
}
