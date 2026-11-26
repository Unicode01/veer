//! Port of internal/app/plugin_control_net_locks.go: serialize only
//! overlapping network resource mutations. Plugin VMs run concurrently; an
//! ownership check followed by netlink must not race another VM's claim or
//! crash recovery. Entries disappear when the last waiter releases its
//! lease.
//!
//! Go keyed the locks by the `*sql.DB` and the resource; here the key is the
//! `Db`'s pool identity, which its clones share.

use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Condvar, LazyLock, Mutex};

use veer_store::Db;

use crate::plugin_control_net::pending::{
    check_pending_plugin_net_resources, plugin_control_net_scoped_resource_key, recover_plugin_net_transactions_for_resources, PluginOwnedResourceRef,
    PLUGIN_OWNED_RESOURCE_TYPE_LINK, PLUGIN_OWNED_RESOURCE_TYPE_NAMESPACE,
};
use crate::plugin_control::normalize_plugin_control_namespace;
use crate::plugin_control_runtime::{throwf, HostResult, PluginControlHost};

/// Go `pluginNetResourceLockKey`.
type PluginNetResourceLockKey = (usize, PluginOwnedResourceRef);

/// Go `pluginNetResourceLock`: a mutex that is held past the call that took
/// it (a flag and a condition variable) and the number of waiters and
/// holders.
#[derive(Default)]
struct PluginNetResourceLock {
    locked: Mutex<bool>,
    released: Condvar,
    refs: Mutex<usize>,
}

impl PluginNetResourceLock {
    fn lock(&self) {
        let mut locked = self.locked.lock().unwrap_or_else(|err| err.into_inner());
        while *locked {
            locked = self.released.wait(locked).unwrap_or_else(|err| err.into_inner());
        }
        *locked = true;
    }

    fn unlock(&self) {
        *self.locked.lock().unwrap_or_else(|err| err.into_inner()) = false;
        self.released.notify_one();
    }
}

/// Go `pluginNetResourceLocks`.
static PLUGIN_NET_RESOURCE_LOCKS: LazyLock<Mutex<HashMap<PluginNetResourceLockKey, Arc<PluginNetResourceLock>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// The identity of a database for the lock keys (Go: the `*sql.DB`; no
/// database is the nil pointer).
fn db_lock_identity(db: Option<&Db>) -> usize {
    db.map(Db::pool_id).unwrap_or(0)
}

/// What Go's returned `unlock` function does, run on drop: the locks are
/// released in reverse order, then entries nobody waits for are removed.
pub struct PluginNetResourceGuard {
    db: usize,
    ordered: Vec<PluginOwnedResourceRef>,
    locks: Vec<Arc<PluginNetResourceLock>>,
}

impl Drop for PluginNetResourceGuard {
    fn drop(&mut self) {
        for lock in self.locks.iter().rev() {
            lock.unlock();
        }
        let mut items = PLUGIN_NET_RESOURCE_LOCKS.lock().unwrap_or_else(|err| err.into_inner());
        for (lock, item) in self.locks.iter().zip(self.ordered.iter()) {
            let mut refs = lock.refs.lock().unwrap_or_else(|err| err.into_inner());
            *refs -= 1;
            if *refs == 0 {
                items.remove(&(self.db, item.clone()));
            }
        }
    }
}

/// Go `lockPluginNetResources`: every distinct ref locked in type, then key
/// order.
pub fn lock_plugin_net_resources(db: Option<&Db>, refs: &[PluginOwnedResourceRef]) -> PluginNetResourceGuard {
    let ordered: Vec<PluginOwnedResourceRef> = refs.iter().cloned().collect::<BTreeSet<_>>().into_iter().collect();
    let db = db_lock_identity(db);
    let locks: Vec<Arc<PluginNetResourceLock>> = {
        let mut items = PLUGIN_NET_RESOURCE_LOCKS.lock().unwrap_or_else(|err| err.into_inner());
        ordered
            .iter()
            .map(|item| {
                let lock = items.entry((db, item.clone())).or_default().clone();
                *lock.refs.lock().unwrap_or_else(|err| err.into_inner()) += 1;
                lock
            })
            .collect()
    };
    for lock in &locks {
        lock.lock();
    }
    PluginNetResourceGuard { db, ordered, locks }
}

/// Go `pluginNetResourceSlot`.
pub fn plugin_net_resource_slot(item: &PluginOwnedResourceRef) -> String {
    format!("{}\x00{}", item.resource_type, item.resource_key)
}

impl PluginControlHost {
    /// Go `lockPluginNetMutation`: retry pending recovery of the slots,
    /// lock them and `related`, then refuse slots with pending recovery.
    pub fn lock_plugin_net_mutation(
        &self,
        refs: &[PluginOwnedResourceRef],
        operation: &str,
        related: &[PluginOwnedResourceRef],
    ) -> HostResult<PluginNetResourceGuard> {
        let db = self.db();
        // Retry pending work before taking our locks; recovery may need
        // several slots. A failed unrelated slot never prevents this
        // mutation.
        let admin = self.net_admin();
        let _ = recover_plugin_net_transactions_for_resources(db.as_ref(), admin.as_deref(), refs, "");
        let mut lock_refs: Vec<PluginOwnedResourceRef> = refs.to_vec();
        lock_refs.extend_from_slice(related);
        let unlock = lock_plugin_net_resources(db.as_ref(), &lock_refs);
        if let Err(err) = check_pending_plugin_net_resources(db.as_ref(), self.plugin().id(), refs) {
            drop(unlock);
            throwf!("{operation}: {err:#}");
        }
        Ok(unlock)
    }

    /// Go `lockPluginNetLinks`: the namespace (unless the host's) and every
    /// named link.
    pub fn lock_plugin_net_links(&self, namespace: &str, operation: &str, names: &[&str]) -> HostResult<PluginNetResourceGuard> {
        let mut refs: Vec<PluginOwnedResourceRef> = Vec::new();
        let normalized = normalize_plugin_control_namespace(namespace);
        if normalized != "host" {
            refs.push(PluginOwnedResourceRef::new(PLUGIN_OWNED_RESOURCE_TYPE_NAMESPACE, &normalized));
        }
        for name in names {
            if !name.is_empty() {
                refs.push(PluginOwnedResourceRef::new(PLUGIN_OWNED_RESOURCE_TYPE_LINK, &plugin_control_net_scoped_resource_key(namespace, name)));
            }
        }
        self.lock_plugin_net_mutation(&refs, operation, &[])
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use super::*;

    fn link(key: &str) -> PluginOwnedResourceRef {
        PluginOwnedResourceRef::new(PLUGIN_OWNED_RESOURCE_TYPE_LINK, key)
    }

    #[test]
    fn overlapping_locks_serialize_and_entries_are_removed() {
        let db = crate::db::test_support::open_test_db();
        let inside = Arc::new(AtomicUsize::new(0));
        let max_inside = Arc::new(AtomicUsize::new(0));
        let threads: Vec<_> = (0..8)
            .map(|i| {
                let db = db.clone();
                let inside = inside.clone();
                let max_inside = max_inside.clone();
                std::thread::spawn(move || {
                    // Each thread takes "shared" plus its own key, in a
                    // different order: the sorted acquisition cannot
                    // deadlock.
                    let refs = if i % 2 == 0 { vec![link("shared"), link(&format!("own{i}"))] } else { vec![link(&format!("own{i}")), link("shared")] };
                    let _guard = lock_plugin_net_resources(Some(&db), &refs);
                    let now = inside.fetch_add(1, Ordering::SeqCst) + 1;
                    max_inside.fetch_max(now, Ordering::SeqCst);
                    std::thread::sleep(Duration::from_millis(5));
                    inside.fetch_sub(1, Ordering::SeqCst);
                })
            })
            .collect();
        for thread in threads {
            thread.join().unwrap();
        }
        assert_eq!(max_inside.load(Ordering::SeqCst), 1, "the shared slot was held twice");
        let identity = db_lock_identity(Some(&db));
        let items = PLUGIN_NET_RESOURCE_LOCKS.lock().unwrap();
        assert!(!items.keys().any(|(owner, _)| *owner == identity), "lock entries were left behind");
    }

    #[test]
    fn disjoint_locks_and_duplicates_do_not_block() {
        let db = crate::db::test_support::open_test_db();
        let first = lock_plugin_net_resources(Some(&db), &[link("a"), link("a")]);
        let second = lock_plugin_net_resources(Some(&db), &[link("b")]);
        drop(first);
        drop(second);
        let _again = lock_plugin_net_resources(Some(&db), &[link("a"), link("b")]);
    }

    #[test]
    fn slot_text_is_type_nul_key() {
        assert_eq!(plugin_net_resource_slot(&link("eth0")), "net.link\x00eth0");
    }
}
