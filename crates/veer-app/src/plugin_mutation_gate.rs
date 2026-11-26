//! Port of internal/app/plugin_mutation_gate.go.
//!
//! The gate keeps plugin changes apart from one another and from the plugin
//! reconcile passes the daemon starts by itself (a retry after a failed
//! pass, the dataplane self-heal). The changes are the actions, resource
//! writes, enable/disable and catalog reloads made through the API, and the
//! automatic rollback of a package on probation.
//!
//! A reconcile pass journals every resource the plugins write during it so
//! that a failed pass can restore them, and refuses other writes to those
//! resources until it commits or rolls back. Many changes run a pass of
//! their own, so they take turns: one waits while another change or a
//! background pass runs. A background pass does not start while a change
//! runs, so the maintenance loop is never held up behind one and simply
//! tries again later. The passes a change runs belong to it and do not take
//! the gate again (it is not reentrant).
//!
//! Lock order: the gate, then `plugin_reconcile_mu` (procmgr.rs).

use anyhow::Result;

use crate::gosync::{Condvar, Mutex};
use crate::procmgr::ProcessManager;

#[cfg(test)]
mod tests;

#[derive(Debug, Default)]
struct GateState {
    changing: bool,
    pass: bool,
}

/// Go `pluginMutationGate`.
#[derive(Debug, Default)]
pub struct PluginMutationGate {
    mu: Mutex<GateState>,
    cond: Condvar,
}

/// Leaves the gate when dropped or released (Go's returned release
/// function, guarded by a `sync.Once`).
#[must_use = "the change ends when the guard is released or dropped"]
pub struct PluginChangeGuard<'a> {
    gate: Option<&'a PluginMutationGate>,
}

impl PluginChangeGuard<'_> {
    /// Go calling the release function (once; later calls do nothing).
    pub fn release(&mut self) {
        if let Some(gate) = self.gate.take() {
            let mut st = gate.mu.lock();
            st.changing = false;
            gate.cond.notify_all();
        }
    }
}

impl Drop for PluginChangeGuard<'_> {
    fn drop(&mut self) {
        self.release();
    }
}

impl PluginMutationGate {
    /// Go `enterMutation`: waits until no other change and no background
    /// pass runs and admits a change.
    pub fn enter_mutation(&self) -> PluginChangeGuard<'_> {
        let mut st = self.mu.lock();
        while st.pass || st.changing {
            st = self.cond.wait(st);
        }
        st.changing = true;
        PluginChangeGuard { gate: Some(self) }
    }

    /// Go `tryEnterPass`: admits a background pass unless a change or
    /// another background pass runs.
    pub fn try_enter_pass(&self) -> bool {
        let mut st = self.mu.lock();
        if st.pass || st.changing {
            return false;
        }
        st.pass = true;
        true
    }

    /// Go `leavePass`.
    pub fn leave_pass(&self) {
        let mut st = self.mu.lock();
        st.pass = false;
        self.cond.notify_all();
    }

    /// Whether a change or a pass runs (tests).
    pub fn busy(&self) -> (bool, bool) {
        let st = self.mu.lock();
        (st.changing, st.pass)
    }
}

/// Go `pluginResourceMigrationTransactionRuntime`'s method the gate needs
/// (plugin_resource_migration.go, 3c-8).
pub trait PluginResourceMigrationTransactionBegin {
    /// Go `BeginPluginResourceMigrationTransactionWithID`.
    fn begin_plugin_resource_migration_transaction_with_id(&self, id: &str) -> Result<()>;
}

impl ProcessManager {
    /// Go `reconcilePluginsInBackground`: a reconcile pass the daemon
    /// starts by itself. It reports false, without running, while a change
    /// runs; the caller tries again later. The gate is taken before
    /// `plugin_reconcile_mu`: a running change may need that lock for its
    /// own runtime update.
    pub fn reconcile_plugins_in_background(&self) -> (bool, Result<()>) {
        if !self.plugin_mutation_gate.try_enter_pass() {
            return (false, Ok(()));
        }
        struct Leave<'a>(&'a PluginMutationGate);
        impl Drop for Leave<'_> {
            fn drop(&mut self) {
                self.0.leave_pass();
            }
        }
        let _leave = Leave(&self.plugin_mutation_gate);
        let (_, err) = self.reconcile_plugins_for_runtime_with_error();
        (true, err)
    }

    /// Go `beginPluginResourceMigrationAfterPass`: opens a package's
    /// resource migration transaction (install, batch install, probation
    /// rollback) once no reconcile pass runs. A pass owns a transaction of
    /// its own until it ends; passes that start later run inside the
    /// package's transaction, as part of the change it applies.
    pub fn begin_plugin_resource_migration_after_pass(&self, runtime: &dyn PluginResourceMigrationTransactionBegin, id: &str) -> Result<()> {
        let _reconcile = self.plugin_reconcile_mu.lock();
        runtime.begin_plugin_resource_migration_transaction_with_id(id)
    }

    /// Go `enterPluginChange`: admits a plugin change; see the module docs.
    /// Nothing a change runs may enter again: the gate is not reentrant.
    pub fn enter_plugin_change(&self) -> PluginChangeGuard<'_> {
        self.plugin_mutation_gate.enter_mutation()
    }
}
