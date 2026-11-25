//! Port of internal/app/listener_set.go.
//!
//! RIIR (3a): Go's sync.Pool buffer pools and time.Timer helpers have no
//! direct counterpart; the user-space forwarding port (group 3b-8) decides
//! how it reuses buffers and arms timers (tokio). The constants, the UDP NAT
//! entry budget and the stats intervals are here.

use std::sync::atomic::{AtomicI64, Ordering};
use std::time::Duration;

pub const UDP_CLEANUP_INTERVAL: Duration = Duration::from_secs(30);
pub const UDP_NAT_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
pub const TCP_PROXY_BUFFER_SIZE: usize = 128 * 1024;
pub const UDP_PACKET_BUFFER_SIZE: usize = 65535;
pub const UDP_SOCKET_BUFFER_SIZE: usize = 4 * 1024 * 1024;
pub const USERSPACE_UDP_NAT_MAX_ENTRIES_PER_PROCESS: i64 = 1024;

pub const WORKER_STATS_ACTIVE_UPDATE_INTERVAL: Duration = Duration::from_secs(1);
pub const WORKER_STATS_IDLE_UPDATE_INTERVAL: Duration = Duration::from_secs(5);
pub const WORKER_STATS_ACTIVE_SEND_INTERVAL: Duration = Duration::from_secs(2);
pub const WORKER_STATS_IDLE_SEND_INTERVAL: Duration = Duration::from_secs(10);

/// Go `userspaceUDPNATBudget`: the process-wide UDP NAT entry budget.
pub static USERSPACE_UDP_NAT_BUDGET: UdpNatEntryBudget = UdpNatEntryBudget::new(USERSPACE_UDP_NAT_MAX_ENTRIES_PER_PROCESS);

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
}
