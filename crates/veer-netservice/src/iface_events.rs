//! Port of internal/netservice/iface_events.go.
//!
//! The DHCP and RA servers check after every receive and poll timeout
//! whether their sockets still match the interfaces; for DHCPv4 that lists
//! every link. While the daemon's netlink monitor reports link and address
//! changes, a check that saw no change since its last lookup is skipped, with
//! a lookup at least every `INTERFACE_RECHECK_EVERY` as a safety net. Without
//! the monitor every check looks the interfaces up.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

static INTERFACE_EVENTS_AVAILABLE: AtomicBool = AtomicBool::new(false);
static INTERFACE_GENERATION: AtomicU64 = AtomicU64::new(0);

pub(crate) const INTERFACE_RECHECK_EVERY: Duration = Duration::from_secs(60);

/// Tells the servers whether `note_interface_change` is being called for
/// every link and address change.
pub fn set_interface_events_available(available: bool) {
    INTERFACE_GENERATION.fetch_add(1, Ordering::SeqCst);
    INTERFACE_EVENTS_AVAILABLE.store(available, Ordering::SeqCst);
}

/// Reports a link or address change.
pub fn note_interface_change() {
    INTERFACE_GENERATION.fetch_add(1, Ordering::SeqCst);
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
    /// false, and returns what check returned (false when skipped).
    pub(crate) fn run(&mut self, now: Instant, check: impl FnOnce() -> bool) -> bool {
        let generation = INTERFACE_GENERATION.load(Ordering::SeqCst);
        if INTERFACE_EVENTS_AVAILABLE.load(Ordering::SeqCst)
            && self.valid
            && generation == self.generation
            && self
                .checked_at
                .map(|at| now.saturating_duration_since(at) < INTERFACE_RECHECK_EVERY)
                .unwrap_or(false)
        {
            return false;
        }
        if check() {
            self.valid = false;
            return true;
        }
        *self = InterfaceCheckGate { generation, checked_at: Some(now), valid: true };
        false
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
}
