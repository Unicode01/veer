//! Port of internal/app/shared_proxy_health.go: whether the shared proxy's
//! listeners still serve, per site.

use std::collections::BTreeSet;

use crate::procmgr::Latch;
use crate::shared_proxy::{SharedProxyApplyResult, SharedProxyState};
use crate::worker::sorted_int64_set_keys;

/// Go `sharedListenerStopped(done)`: a listener without a done signal (Go's
/// nil channel) never counts as stopped.
pub fn shared_listener_stopped(done: Option<&Latch>) -> bool {
    done.is_some_and(Latch::is_closed)
}

impl SharedProxyState {
    /// Go `listenerStatusLocked`: the sites of listeners that are not
    /// serving (and of failed routes), with `TCP <iface> <addr>` / `UDP
    /// ...` entries.
    pub fn listener_status_locked(&self) -> SharedProxyApplyResult {
        let mut failed: BTreeSet<i64> = self.route_failures.clone();
        let mut result = SharedProxyApplyResult::default();
        for (key, sites) in &self.listener_sites {
            if self.listeners.get(key).is_some_and(|l| !shared_listener_stopped(l.done.as_deref())) {
                result.active_listener_count += 1;
                continue;
            }
            failed.extend(sites.iter().copied());
            result.failed_listeners.push(format!("TCP {}", key.replace('\0', " ")));
        }
        for (key, sites) in &self.quic_listener_sites {
            if self.quic_listeners.get(key).is_some_and(|l| !shared_listener_stopped(l.done.as_deref())) {
                result.active_listener_count += 1;
                continue;
            }
            failed.extend(sites.iter().copied());
            result.failed_listeners.push(format!("UDP {}", key.replace('\0', " ")));
        }
        result.failed_site_ids = sorted_int64_set_keys(&failed);
        result.failed_listeners.sort();
        result
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::sync::Arc;

    use super::*;
    use crate::shared_proxy::{ManagedListener, ManagedQuicListener};

    // shared_proxy_health_test.go TestSharedProxyListenerStatusTracksRuntimeFailureBySite.
    #[test]
    fn listener_status_tracks_runtime_failure_by_site() {
        let done = Arc::new(Latch::new());
        let mut state = SharedProxyState {
            listeners: BTreeMap::from([("http".to_string(), ManagedListener { done: Some(done.clone()), ..Default::default() }), ("https".to_string(), ManagedListener::default())]),
            listener_sites: BTreeMap::from([("http".to_string(), BTreeSet::from([1])), ("https".to_string(), BTreeSet::from([2]))]),
            quic_listener_sites: BTreeMap::from([("quic".to_string(), BTreeSet::from([2]))]),
            ..Default::default()
        };
        let result = state.listener_status_locked();
        assert_eq!((result.active_listener_count, result.failed_site_ids.clone()), (2, vec![2]), "startup status {result:?}");
        done.close();
        let result = state.listener_status_locked();
        assert_eq!((result.active_listener_count, result.failed_site_ids.clone()), (1, vec![1, 2]), "dead listener status {result:?}");
        state.listeners.get_mut("http").unwrap().done = Some(Arc::new(Latch::new()));
        state.quic_listeners = BTreeMap::from([("quic".to_string(), ManagedQuicListener::default())]);
        let result = state.listener_status_locked();
        assert_eq!(result.active_listener_count, 3);
        assert!(result.failed_site_ids.is_empty());
    }
}
