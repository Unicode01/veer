//! Port of internal/netservice/iface_events.go.
//!
//! The DHCP and RA servers check whether their sockets still match the
//! interfaces; for DHCPv4 that lists every link. Go checked after every
//! receive and every 2 s poll timeout. While the daemon's netlink monitor
//! reports link and address changes, a check that saw no change since its
//! last lookup is skipped, with a lookup at least every
//! `INTERFACE_RECHECK_EVERY` as a safety net, and the servers sleep on their
//! sockets until a change wakes them (`InterfaceWatch`) instead of every
//! 2 s. Without the monitor every check looks the interfaces up, every 2 s.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

static INTERFACE_EVENTS_AVAILABLE: AtomicBool = AtomicBool::new(false);
static INTERFACE_GENERATION: AtomicU64 = AtomicU64::new(0);

pub(crate) const INTERFACE_RECHECK_EVERY: Duration = Duration::from_secs(60);
/// Go's poll timeout: how often the interfaces are checked without events.
pub(crate) const INTERFACE_POLL_EVERY: Duration = Duration::from_secs(2);
/// The least time between two lookups while changes keep coming, so that a
/// burst of link and address events (a guest's tap is created, joins the
/// bridge and comes up within milliseconds) costs a few lookups a second.
pub(crate) const INTERFACE_CHECK_SPACING: Duration = Duration::from_millis(250);
/// The longest wait before opening sockets again after a failure, with
/// interface events (a change ends the wait).
pub(crate) const INTERFACE_REOPEN_BACKOFF_MAX: Duration = Duration::from_secs(30);

/// Tells the servers whether `note_interface_change` is being called for
/// every link and address change.
pub fn set_interface_events_available(available: bool) {
    INTERFACE_GENERATION.fetch_add(1, Ordering::SeqCst);
    INTERFACE_EVENTS_AVAILABLE.store(available, Ordering::SeqCst);
    // Waits sized for one mode end, so the next is sized for the other.
    #[cfg(target_os = "linux")]
    watch::signal_all();
}

/// Reports a link or address change.
pub fn note_interface_change() {
    INTERFACE_GENERATION.fetch_add(1, Ordering::SeqCst);
    #[cfg(target_os = "linux")]
    watch::signal_all();
}

fn interface_events_available() -> bool {
    INTERFACE_EVENTS_AVAILABLE.load(Ordering::SeqCst)
}

/// How long a server waits before opening its sockets again after its
/// `failures`-th failure in a row: Go's 2 s, and with interface events 2 s
/// doubling up to `INTERFACE_REOPEN_BACKOFF_MAX`, as an interface change
/// ends the wait at once.
pub(crate) fn interface_reopen_delay(failures: u32) -> Duration {
    if !interface_events_available() {
        return INTERFACE_POLL_EVERY;
    }
    let doublings = failures.saturating_sub(1).min(8);
    (INTERFACE_POLL_EVERY * (1u32 << doublings)).min(INTERFACE_REOPEN_BACKOFF_MAX)
}

/// Remembers the last interface lookup of one socket set.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct InterfaceCheckGate {
    generation: u64,
    checked_at: Option<Instant>,
    valid: bool,
}

impl InterfaceCheckGate {
    /// Calls check unless nothing changed since its last call returned
    /// false, or it ran less than `INTERFACE_CHECK_SPACING` ago, and returns
    /// what check returned (false when skipped).
    pub(crate) fn run(&mut self, now: Instant, check: impl FnOnce() -> bool) -> bool {
        let generation = INTERFACE_GENERATION.load(Ordering::SeqCst);
        if interface_events_available() && self.valid {
            if let Some(at) = self.checked_at {
                let since = now.saturating_duration_since(at);
                if since < INTERFACE_RECHECK_EVERY && (generation == self.generation || since < INTERFACE_CHECK_SPACING) {
                    return false;
                }
            }
        }
        if check() {
            self.valid = false;
            return true;
        }
        *self = InterfaceCheckGate { generation, checked_at: Some(now), valid: true };
        false
    }

    /// How long the server may wait on its sockets before it calls `run`
    /// again: until a change that waits out the spacing is due, else until
    /// the safety recheck. Without interface events (or before the first
    /// lookup) Go's 2 s.
    pub(crate) fn wait_timeout(&self, now: Instant) -> Duration {
        let Some(at) = self.checked_at.filter(|_| self.valid && interface_events_available()) else {
            return INTERFACE_POLL_EVERY;
        };
        let due = if INTERFACE_GENERATION.load(Ordering::SeqCst) != self.generation {
            INTERFACE_CHECK_SPACING
        } else {
            INTERFACE_RECHECK_EVERY
        };
        due.saturating_sub(now.saturating_duration_since(at))
    }
}

#[cfg(target_os = "linux")]
pub(crate) use watch::InterfaceWatch;

#[cfg(target_os = "linux")]
mod watch {
    use std::os::fd::{AsRawFd, OwnedFd, RawFd};
    use std::sync::{Arc, Mutex, Weak};

    use crate::sys;

    /// The live watches, signalled on every change.
    static WATCHES: Mutex<Vec<Weak<InterfaceWatch>>> = Mutex::new(Vec::new());

    /// An eventfd of one server thread that turns readable on every
    /// interface change (and every switch of the event source), so the
    /// thread can sleep on its sockets without a timeout.
    pub(crate) struct InterfaceWatch {
        fd: Option<OwnedFd>,
    }

    impl InterfaceWatch {
        pub(crate) fn new() -> Arc<InterfaceWatch> {
            let watch = Arc::new(InterfaceWatch { fd: sys::eventfd() });
            let mut watches = WATCHES.lock().unwrap_or_else(|e| e.into_inner());
            watches.retain(|w| w.strong_count() > 0);
            watches.push(Arc::downgrade(&watch));
            watch
        }

        /// The eventfd to poll, or none: waits then fall back to Go's 2 s.
        pub(crate) fn raw_fd(&self) -> Option<RawFd> {
            self.fd.as_ref().map(|fd| fd.as_raw_fd())
        }

        /// Reads the eventfd empty, so it turns readable again only on the
        /// next change.
        pub(crate) fn drain(&self) {
            if let Some(fd) = &self.fd {
                let mut buf = [0u8; 8];
                // SAFETY: reads at most 8 bytes into a live buffer; the
                // eventfd is non-blocking.
                let _ = unsafe { libc::read(fd.as_raw_fd(), buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
            }
        }
    }

    impl Drop for InterfaceWatch {
        fn drop(&mut self) {
            WATCHES.lock().unwrap_or_else(|e| e.into_inner()).retain(|w| w.strong_count() > 0);
        }
    }

    pub(super) fn signal_all() {
        let watches: Vec<Arc<InterfaceWatch>> =
            WATCHES.lock().unwrap_or_else(|e| e.into_inner()).iter().filter_map(Weak::upgrade).collect();
        for watch in watches {
            if let Some(fd) = watch.raw_fd() {
                sys::eventfd_signal(fd);
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::sync::Mutex;

    /// Serialises the tests that flip the process-wide event switch.
    pub(crate) static EVENTS_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn interface_check_gate_skips_checks_while_nothing_changed() {
        let _guard = EVENTS_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        set_interface_events_available(true);
        struct Reset;
        impl Drop for Reset {
            fn drop(&mut self) {
                set_interface_events_available(false);
            }
        }
        let _reset = Reset;
        let calls = std::cell::Cell::new(0);
        let check = |result: bool| {
            let calls = &calls;
            move || {
                calls.set(calls.get() + 1);
                result
            }
        };
        let mut gate = InterfaceCheckGate::default();
        let now = Instant::now();
        let secs = Duration::from_secs;
        assert!(!gate.run(now, check(false)) && calls.get() == 1, "first check: calls = {}", calls.get());
        assert!(
            !gate.run(now + secs(1), check(false)) && calls.get() == 1,
            "a check without a change ran: calls = {}",
            calls.get()
        );
        note_interface_change();
        assert!(
            !gate.run(now + secs(2), check(false)) && calls.get() == 2,
            "a check after a change was skipped: calls = {}",
            calls.get()
        );
        assert!(
            !gate.run(now + secs(2) + INTERFACE_RECHECK_EVERY, check(false)) && calls.get() == 3,
            "the safety recheck did not run: calls = {}",
            calls.get()
        );
        // A check that wants a reopen is repeated until it no longer does.
        note_interface_change();
        assert!(
            gate.run(now + 3 * INTERFACE_RECHECK_EVERY, check(true)) && calls.get() == 4,
            "reopen not reported: calls = {}",
            calls.get()
        );
        assert!(
            gate.run(now + 3 * INTERFACE_RECHECK_EVERY, check(true)) && calls.get() == 5,
            "a check that wanted a reopen was skipped: calls = {}",
            calls.get()
        );
        // Without the event source every check runs.
        set_interface_events_available(false);
        gate = InterfaceCheckGate::default();
        gate.run(now, check(false));
        gate.run(now, check(false));
        assert_eq!(calls.get(), 7, "checks without events");
    }

    #[test]
    fn interface_check_gate_spaces_checks_and_sizes_waits() {
        let _guard = EVENTS_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let secs = Duration::from_secs;
        let now = Instant::now();
        let mut gate = InterfaceCheckGate::default();
        set_interface_events_available(false);
        assert_eq!(gate.wait_timeout(now), INTERFACE_POLL_EVERY, "wait without events");
        assert_eq!(interface_reopen_delay(5), INTERFACE_POLL_EVERY, "reopen delay without events");

        set_interface_events_available(true);
        struct Reset;
        impl Drop for Reset {
            fn drop(&mut self) {
                set_interface_events_available(false);
            }
        }
        let _reset = Reset;
        assert_eq!(gate.wait_timeout(now), INTERFACE_POLL_EVERY, "wait before the first lookup");
        let calls = std::cell::Cell::new(0);
        let check = || calls.set(calls.get() + 1);
        gate.run(now, || {
            check();
            false
        });
        assert_eq!(gate.wait_timeout(now + secs(10)), INTERFACE_RECHECK_EVERY - secs(10), "wait while nothing changed");
        // A change right after a lookup waits out the spacing, then runs.
        note_interface_change();
        let early = INTERFACE_CHECK_SPACING / 5;
        assert_eq!(gate.wait_timeout(now + early), INTERFACE_CHECK_SPACING - early, "wait for a spaced change");
        gate.run(now + early, || {
            check();
            false
        });
        assert_eq!(calls.get(), 1, "a change within the spacing was looked up at once");
        assert_eq!(gate.wait_timeout(now + secs(2)), Duration::ZERO, "a due change");
        gate.run(now + secs(2), || {
            check();
            false
        });
        assert_eq!(calls.get(), 2, "a change after the spacing was not looked up");
        assert_eq!(gate.wait_timeout(now + secs(2)), INTERFACE_RECHECK_EVERY, "wait after the lookup");

        let delays: Vec<u64> = (1..=6).map(|n| interface_reopen_delay(n).as_secs()).collect();
        assert_eq!(delays, [2, 4, 8, 16, 30, 30], "reopen delays with events");
        assert_eq!(interface_reopen_delay(u32::MAX), INTERFACE_REOPEN_BACKOFF_MAX);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn interface_watch_turns_readable_on_a_change() {
        let _guard = EVENTS_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let readable = |watch: &InterfaceWatch| {
            let mut fds = [libc::pollfd { fd: watch.raw_fd().unwrap(), events: libc::POLLIN, revents: 0 }];
            // SAFETY: fds is a live, writable array of one pollfd.
            unsafe { libc::poll(fds.as_mut_ptr(), 1, 0) == 1 }
        };
        let watch = InterfaceWatch::new();
        let other = InterfaceWatch::new();
        assert!(!readable(&watch), "a new watch is readable");
        note_interface_change();
        assert!(readable(&watch) && readable(&other), "a change did not reach every watch");
        watch.drain();
        assert!(!readable(&watch) && readable(&other), "drain");
        other.drain();
        set_interface_events_available(false);
        assert!(readable(&watch), "a switch of the event source did not reach the watch");
        drop(other);
        note_interface_change();
        assert!(readable(&watch));
    }
}
