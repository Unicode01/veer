//! Port of internal/app/plugin_control_log_persistence.go: plugin log
//! entries written to the `plugin_logs` table in batches of 64, 250 ms
//! after the first entry of a batch (queue of 2048; a full queue or a
//! failed write counts as dropped per plugin).
//!
//! Go ran a goroutine selecting on the entry channel, a flush timer and
//! the flush and stop requests. Here one OS thread waits on a condition
//! variable over the same state; a flush or close waits for the thread's
//! acknowledgement with Go's timeouts. The row format (`fields_json` is
//! Go's `json.Marshal` of the redacted fields, `{}` when there are none) is
//! what the logs API and Go read back.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use veer_gocompat::json;
use veer_gocompat::log;
use veer_store::{Db, PluginLog};

use crate::gosync::{Condvar, Mutex, RwLock};
use crate::model::PluginLogEntry;
use crate::procmgr::Latch;

pub const PLUGIN_LOG_PERSIST_QUEUE_SIZE: usize = 2048;
pub const PLUGIN_LOG_PERSIST_BATCH_SIZE: usize = 64;
pub const PLUGIN_LOG_PERSIST_INTERVAL: Duration = Duration::from_millis(250);
pub const PLUGIN_LOG_PERSIST_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Default)]
struct PersistState {
    /// Go `queue` (bounded by [`PLUGIN_LOG_PERSIST_QUEUE_SIZE`]).
    queue: VecDeque<PluginLogEntry>,
    /// Go `flush`: requests waiting for the queue to be written.
    flushes: Vec<Arc<Latch>>,
    /// Go `stop`: the close request, acknowledged once all is written.
    stop: Option<Arc<Latch>>,
    /// The handle is gone without a close: exit without acknowledging.
    abandoned: bool,
}

struct PersistShared {
    db: Db,
    state: Mutex<PersistState>,
    cond: Condvar,
    closed: AtomicBool,
    /// Go `mu`: enqueue holds it shared, close exclusively.
    mu: RwLock<()>,
    dropped: Mutex<HashMap<String, u64>>,
}

/// Go `pluginLogPersistence`.
pub struct PluginLogPersistence {
    shared: Arc<PersistShared>,
}

impl std::fmt::Debug for PluginLogPersistence {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PluginLogPersistence").finish_non_exhaustive()
    }
}

/// Go `newPluginLogPersistence`: None without a database.
pub fn new_plugin_log_persistence(db: Option<&Db>) -> Option<PluginLogPersistence> {
    let db = db?.clone();
    let shared = Arc::new(PersistShared {
        db,
        state: Mutex::new(PersistState::default()),
        cond: Condvar::new(),
        closed: AtomicBool::new(false),
        mu: RwLock::new(()),
        dropped: Mutex::new(HashMap::new()),
    });
    let runner = shared.clone();
    if let Err(err) = std::thread::Builder::new().name("plugin-log-persist".to_string()).spawn(move || runner.run()) {
        log::printf!("plugin log persistence could not start: {}", err);
        shared.closed.store(true, Ordering::SeqCst);
    }
    Some(PluginLogPersistence { shared })
}

impl PluginLogPersistence {
    /// Go `enqueue`: false when closed or the queue is full (then counted
    /// as dropped).
    pub fn enqueue(&self, entry: PluginLogEntry) -> bool {
        let _guard = self.shared.mu.read();
        if self.shared.closed.load(Ordering::SeqCst) {
            return false;
        }
        let mut state = self.shared.state.lock();
        if state.queue.len() >= PLUGIN_LOG_PERSIST_QUEUE_SIZE {
            drop(state);
            self.shared.record_dropped(&entry.plugin_id, 1);
            return false;
        }
        state.queue.push_back(entry);
        drop(state);
        self.shared.cond.notify_all();
        true
    }

    /// Go `flushPending`: waits until everything queued is written; false
    /// on timeout.
    pub fn flush_pending(&self, timeout: Duration) -> bool {
        if self.shared.closed.load(Ordering::SeqCst) {
            return true;
        }
        let ack = Arc::new(Latch::new());
        self.shared.state.lock().flushes.push(ack.clone());
        self.shared.cond.notify_all();
        ack.wait_blocking_timeout(timeout)
    }

    /// Go `closeAndFlush`: writes what is queued and stops the writer;
    /// false on timeout.
    pub fn close_and_flush(&self, timeout: Duration) -> bool {
        let ack = {
            let _guard = self.shared.mu.write();
            if self.shared.closed.swap(true, Ordering::SeqCst) {
                return true;
            }
            let ack = Arc::new(Latch::new());
            self.shared.state.lock().stop = Some(ack.clone());
            self.shared.cond.notify_all();
            ack
        };
        ack.wait_blocking_timeout(timeout)
    }

    /// Go `droppedEntries`.
    pub fn dropped_entries(&self, plugin_id: &str) -> u64 {
        self.shared.dropped.lock().get(plugin_id).copied().unwrap_or(0)
    }
}

impl Drop for PluginLogPersistence {
    fn drop(&mut self) {
        // A runtime dropped without Close: let the writer finish what is
        // queued and exit instead of waiting forever.
        self.shared.closed.store(true, Ordering::SeqCst);
        self.shared.state.lock().abandoned = true;
        self.shared.cond.notify_all();
    }
}

impl PersistShared {
    /// Go `recordDropped`.
    fn record_dropped(&self, plugin_id: &str, count: u64) {
        if plugin_id.is_empty() || count == 0 {
            return;
        }
        *self.dropped.lock().entry(plugin_id.to_string()).or_default() += count;
    }

    /// Go's `persist` closure: one batch as rows.
    fn persist(&self, batch: &mut Vec<PluginLogEntry>) {
        if batch.is_empty() {
            return;
        }
        let items: Vec<PluginLog> = batch.iter().map(plugin_log_row).collect();
        if let Err(err) = veer_store::add_plugin_logs(Some(&self.db), &items) {
            for entry in batch.iter() {
                self.record_dropped(&entry.plugin_id, 1);
            }
            log::printf!("plugin log persistence failed for {} entry(s): {:#}", batch.len(), err);
        }
        batch.clear();
    }

    /// Takes queued entries into the batch, writing every full batch.
    fn take(&self, batch: &mut Vec<PluginLogEntry>, entries: VecDeque<PluginLogEntry>) {
        for entry in entries {
            batch.push(entry);
            if batch.len() >= PLUGIN_LOG_PERSIST_BATCH_SIZE {
                self.persist(batch);
            }
        }
    }

    /// Go `run`: writes queued entries in batches. The flush deadline runs
    /// only while a batch is waiting, so an idle plugin host wakes nothing.
    fn run(&self) {
        let mut batch: Vec<PluginLogEntry> = Vec::with_capacity(PLUGIN_LOG_PERSIST_BATCH_SIZE);
        let mut flush_due: Option<Instant> = None;
        loop {
            let mut state = self.state.lock();
            loop {
                if state.stop.is_some() || state.abandoned || !state.flushes.is_empty() || !state.queue.is_empty() {
                    break;
                }
                if flush_due.is_some_and(|due| Instant::now() >= due) {
                    break;
                }
                state = match flush_due {
                    Some(due) => self.cond.wait_until(state, due).0,
                    None => self.cond.wait(state),
                };
            }
            if let Some(ack) = state.stop.take() {
                let queued = std::mem::take(&mut state.queue);
                let flushes = std::mem::take(&mut state.flushes);
                drop(state);
                self.take(&mut batch, queued);
                self.persist(&mut batch);
                for flush in flushes {
                    flush.close();
                }
                ack.close();
                return;
            }
            if state.abandoned {
                let queued = std::mem::take(&mut state.queue);
                drop(state);
                self.take(&mut batch, queued);
                self.persist(&mut batch);
                return;
            }
            let flushes = std::mem::take(&mut state.flushes);
            let queued = std::mem::take(&mut state.queue);
            drop(state);
            self.take(&mut batch, queued);
            if !flushes.is_empty() || flush_due.is_some_and(|due| Instant::now() >= due) {
                self.persist(&mut batch);
                flush_due = None;
            }
            for flush in flushes {
                flush.close();
            }
            if batch.is_empty() {
                flush_due = None;
            } else if flush_due.is_none() {
                flush_due = Some(Instant::now() + PLUGIN_LOG_PERSIST_INTERVAL);
            }
        }
    }
}

/// The `plugin_logs` row of an entry (Go's loop in `persist`):
/// `fields_json` is `{}` without fields.
pub fn plugin_log_row(entry: &PluginLogEntry) -> PluginLog {
    let mut fields_json = "{}".to_string();
    if !entry.fields.is_empty() {
        if let Ok(raw) = json::marshal(&entry.fields) {
            fields_json = String::from_utf8_lossy(&raw).into_owned();
        }
    }
    PluginLog {
        id: 0,
        plugin_id: entry.plugin_id.clone(),
        level: entry.level.clone(),
        message: entry.message.clone(),
        fields_json,
        event: entry.event.clone(),
        worker: entry.worker.clone(),
        created_at: entry.created_at.clone(),
    }
}

#[cfg(test)]
mod tests;
