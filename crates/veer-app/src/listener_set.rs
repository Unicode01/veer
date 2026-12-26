//! Port of internal/app/listener_set.go.
//!
//! RIIR (3a): Go's sync.Pool buffer pools and time.Timer helpers have no
//! direct counterpart; the user-space forwarding port (group 3b-8) decides
//! how it reuses buffers and arms timers (tokio). The constants, the UDP NAT
//! entry budget and the stats intervals are here.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::time::Duration;

use crate::gosync::Mutex;

pub const UDP_CLEANUP_INTERVAL: Duration = Duration::from_secs(30);
pub const UDP_NAT_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
/// How long a session lives that the backend has never answered (as the
/// kernel's connection tracking has it).
pub const UDP_NAT_UNANSWERED_TIMEOUT: Duration = Duration::from_secs(30);
pub const TCP_PROXY_BUFFER_SIZE: usize = 128 * 1024;
pub const UDP_PACKET_BUFFER_SIZE: usize = 65535;
pub const UDP_SOCKET_BUFFER_SIZE: usize = 4 * 1024 * 1024;
pub const USERSPACE_UDP_NAT_MAX_ENTRIES_PER_PROCESS: i64 = 1024;

pub const WORKER_STATS_ACTIVE_UPDATE_INTERVAL: Duration = Duration::from_secs(1);
pub const WORKER_STATS_IDLE_UPDATE_INTERVAL: Duration = Duration::from_secs(5);
pub const WORKER_STATS_ACTIVE_SEND_INTERVAL: Duration = Duration::from_secs(2);
pub const WORKER_STATS_IDLE_SEND_INTERVAL: Duration = Duration::from_secs(10);

/// Go `userspaceUDPNATBudget`: the UDP sessions of this process.
pub static USERSPACE_UDP_SESSIONS: UdpSessions = UdpSessions::new(USERSPACE_UDP_NAT_MAX_ENTRIES_PER_PROCESS);

/// An id for a UDP session; a later one has a higher id.
pub fn next_udp_session_id() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

/// How often a session that is not confirmed takes a new place among those
/// that are not ([`UdpSessions::moved`]).
pub const UDP_SESSION_MOVE_INTERVAL: Duration = Duration::from_millis(100);

/// The budget of UDP sessions. One datagram opens a session, also one with
/// a forged source address, so a session counts as unconfirmed until its
/// client has spoken again after an answer. When the budget is used up, the
/// unconfirmed session at the first place makes room for a new one.
pub struct UdpSessions {
    budget: UdpNatEntryBudget,
    unconfirmed: Mutex<BTreeMap<u64, Box<dyn FnOnce() + Send>>>,
}

impl UdpSessions {
    pub const fn new(limit: i64) -> Self {
        UdpSessions { budget: UdpNatEntryBudget::new(limit), unconfirmed: Mutex::new(BTreeMap::new()) }
    }

    /// Room for one more session; [`Self::release`] gives it back. Call it
    /// without a lock that the sessions' `end` takes.
    pub fn try_acquire(&self) -> bool {
        loop {
            if self.budget.try_acquire() {
                return true;
            }
            let oldest = self.unconfirmed.lock().pop_first();
            let Some((_, end)) = oldest else { return false };
            end();
        }
    }

    pub fn release(&self) {
        self.budget.release();
    }

    /// A session has opened, with its id for its place. `end` ends it, and
    /// does nothing once it is gone.
    pub fn opened(&self, id: u64, end: impl FnOnce() + Send + 'static) {
        self.unconfirmed.lock().insert(id, Box::new(end));
    }

    /// The session is in use although its client may never speak again (a
    /// stream one of the two sends): its new place, the last one.
    pub fn moved(&self, place: u64) -> u64 {
        let mut unconfirmed = self.unconfirmed.lock();
        let Some(end) = unconfirmed.remove(&place) else { return place };
        let place = next_udp_session_id();
        unconfirmed.insert(place, end);
        place
    }

    /// The session is confirmed, or has ended.
    pub fn settled(&self, place: u64) {
        self.unconfirmed.lock().remove(&place);
    }
}

/// Go `udpNATEntryBudget`.
#[derive(Debug)]
pub struct UdpNatEntryBudget {
    active: AtomicI64,
    limit: i64,
}

impl UdpNatEntryBudget {
    pub const fn new(limit: i64) -> Self {
        UdpNatEntryBudget { active: AtomicI64::new(0), limit }
    }

    pub fn try_acquire(&self) -> bool {
        self.try_acquire_n(1)
    }

    pub fn try_acquire_n(&self, count: i64) -> bool {
        if self.limit <= 0 {
            return false;
        }
        loop {
            let active = self.active.load(Ordering::SeqCst);
            if count <= 0 || count > self.limit - active {
                return false;
            }
            if self.active.compare_exchange(active, active + count, Ordering::SeqCst, Ordering::SeqCst).is_ok() {
                return true;
            }
        }
    }

    pub fn release(&self) {
        self.release_n(1)
    }

    pub fn release_n(&self, count: i64) {
        loop {
            let active = self.active.load(Ordering::SeqCst);
            if active <= 0 || count <= 0 {
                return;
            }
            if self.active.compare_exchange(active, (active - count).max(0), Ordering::SeqCst, Ordering::SeqCst).is_ok() {
                return;
            }
        }
    }

    pub fn active_entries(&self) -> i64 {
        self.active.load(Ordering::SeqCst)
    }
}

pub fn stats_update_interval(active: bool) -> Duration {
    if active {
        WORKER_STATS_ACTIVE_UPDATE_INTERVAL
    } else {
        WORKER_STATS_IDLE_UPDATE_INTERVAL
    }
}

pub fn stats_send_interval(active: bool) -> Duration {
    if active {
        WORKER_STATS_ACTIVE_SEND_INTERVAL
    } else {
        WORKER_STATS_IDLE_SEND_INTERVAL
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn budget_stops_at_the_limit_and_never_goes_negative() {
        let budget = UdpNatEntryBudget::new(3);
        assert!(budget.try_acquire_n(2));
        assert!(!budget.try_acquire_n(2));
        assert!(budget.try_acquire());
        assert!(!budget.try_acquire());
        budget.release_n(5);
        assert_eq!(budget.active_entries(), 0);
        budget.release();
        assert_eq!(budget.active_entries(), 0);
        assert!(!UdpNatEntryBudget::new(0).try_acquire());
    }

    #[test]
    fn unconfirmed_sessions_make_room_oldest_first() {
        use std::sync::Arc;
        let sessions = Arc::new(UdpSessions::new(3));
        let ended = Arc::new(Mutex::new(Vec::new()));
        let open = |id: u64| {
            assert!(sessions.try_acquire(), "session {id}");
            let (of, ended) = (sessions.clone(), ended.clone());
            sessions.opened(id, move || {
                ended.lock().push(id);
                of.settled(id);
                of.release();
            });
        };
        for id in 1..=3 {
            open(id);
        }
        sessions.settled(1);
        open(4);
        open(5);
        assert_eq!(*ended.lock(), [2, 3]);
        sessions.settled(4);
        sessions.settled(5);
        assert!(!sessions.try_acquire(), "every session is confirmed");
        assert_eq!(*ended.lock(), [2, 3]);
        sessions.release();
        assert!(sessions.try_acquire());
        // One that ended by itself gives no room of its own.
        sessions.opened(6, || {});
        assert!(!sessions.try_acquire());
    }
}
