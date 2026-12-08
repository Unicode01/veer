//! Port of internal/app/kernel_runtime_log.go.
//!
//! Go's map[string]struct{} line sets are BTreeSet<String> here. The
//! ProcessManager's `...Locked` method is a method on `PmState`.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use veer_gocompat::json::GoSlice;
use veer_gocompat::time::GoTime;

use crate::config::go_trim_space;
use crate::model::{KernelRuntimeResponse, Rule};
use crate::procmgr::{PmState, ProcessManager};

/// Go `kernelSkipSummary`.
#[derive(Debug, Clone, Default)]
pub struct KernelSkipSummary {
    pub reason: String,
    pub rule_ids: BTreeSet<i64>,
    pub range_ids: BTreeSet<i64>,
    pub entry_count: i64,
}

/// Go `kernelSkipLogger`.
#[derive(Debug, Clone, Default)]
pub struct KernelSkipLogger {
    pub engine: String,
    pub items: BTreeMap<String, KernelSkipSummary>,
}

impl KernelSkipLogger {
    pub fn new(engine: &str) -> Self {
        KernelSkipLogger { engine: engine.to_string(), items: BTreeMap::new() }
    }

    /// Go `Add(rule, err)`; `err` is the error's text (Go `err.Error()`).
    pub fn add(&mut self, rule: &Rule, err: &str) {
        let mut reason = go_trim_space(err).to_string();
        if reason.is_empty() {
            reason = "unknown reason".to_string();
        }
        let item = self.items.entry(reason.clone()).or_insert_with(|| KernelSkipSummary { reason, ..Default::default() });
        match kernel_rule_log_kind(rule).as_str() {
            "range" => {
                item.range_ids.insert(kernel_rule_log_owner_id(rule));
            }
            _ => {
                item.rule_ids.insert(kernel_rule_log_owner_id(rule));
            }
        }
        item.entry_count += 1;
    }

    pub fn snapshot(&self) -> BTreeSet<String> {
        self.items.values().map(|item| format!("{} dataplane skipped: {}", self.engine, item.reason)).collect()
    }
}

/// Go `kernelStateLogger`: logs a line only when it differs from the last.
#[derive(Debug, Clone, Default)]
pub struct KernelStateLogger {
    pub last: String,
}

impl KernelStateLogger {
    /// Go `Logf` with the message already formatted.
    pub fn log(&mut self, line: String) {
        if line == self.last {
            return;
        }
        veer_gocompat::log::output(&line);
        self.last = line;
    }

    pub fn reset(&mut self) {
        self.last.clear();
    }
}

/// Go `kernelCountLogState`: rate-limits a line about things maintenance
/// passes removed. The first removal is reported at once; later ones are
/// added up and reported at most once per interval, so a steady trickle
/// costs one line per interval however much the per-pass counts vary.
#[derive(Debug, Clone, Default)]
pub struct KernelCountLogState {
    pub pending: i64,
    pub last_at: Option<Instant>,
}

impl KernelCountLogState {
    /// Adds one pass's count and returns the total to report now, if a line
    /// is due: on the first removal, or once repeat_every has passed since
    /// the last line. A pass that removed nothing still reports what earlier
    /// passes left pending once the interval is up.
    pub fn observe(&mut self, count: i64, now: Instant, repeat_every: Duration) -> Option<i64> {
        if count > 0 {
            self.pending += count;
        }
        if self.pending == 0 {
            return None;
        }
        if let Some(last_at) = self.last_at {
            if !repeat_every.is_zero() && now.saturating_duration_since(last_at) < repeat_every {
                return None;
            }
        }
        let total = self.pending;
        self.pending = 0;
        self.last_at = Some(now);
        Some(total)
    }
}

/// Go `kernelKeyedStateLogger`: per key, logs a line only when it differs
/// from the key's last line.
#[derive(Debug, Clone, Default)]
pub struct KernelKeyedStateLogger {
    pub last: BTreeMap<String, String>,
}

impl KernelKeyedStateLogger {
    /// Go `Logf(key, ...)` with the message already formatted.
    pub fn log(&mut self, key: &str, line: String) {
        if self.last.get(key) == Some(&line) {
            return;
        }
        veer_gocompat::log::output(&line);
        self.last.insert(key.to_string(), line);
    }

    pub fn retain(&mut self, keys: &BTreeSet<String>) {
        if keys.is_empty() {
            self.last.clear();
            return;
        }
        self.last.retain(|key, _| keys.contains(key));
    }
}

/// Go `logKernelLineSetDelta`: logs the lines of next that previous lacks,
/// sorted, and returns next.
pub fn log_kernel_line_set_delta(previous: &BTreeSet<String>, next: &BTreeSet<String>) -> BTreeSet<String> {
    for line in next.difference(previous) {
        veer_gocompat::log::output(line);
    }
    next.clone()
}

/// Go `logKernelLineSetOnce`: logs the lines of next not seen before,
/// sorted, and returns the union.
pub fn log_kernel_line_set_once(seen: &BTreeSet<String>, next: &BTreeSet<String>) -> BTreeSet<String> {
    for line in next.difference(seen) {
        veer_gocompat::log::output(line);
    }
    seen.union(next).cloned().collect()
}

pub fn kernel_rule_log_kind(rule: &Rule) -> String {
    let kind = go_trim_space(&rule.kernel_log_kind);
    if kind.is_empty() {
        "rule".to_string()
    } else {
        kind.to_string()
    }
}

pub fn kernel_rule_log_owner_id(rule: &Rule) -> i64 {
    if rule.kernel_log_owner_id != 0 {
        rule.kernel_log_owner_id
    } else {
        rule.id
    }
}

pub fn kernel_rule_log_label(rule: &Rule) -> String {
    format!("{} {}", kernel_rule_log_kind(rule), kernel_rule_log_owner_id(rule))
}

pub fn normalize_kernel_runtime_note_key(key: &str) -> String {
    go_trim_space(key).to_string()
}

impl PmState {
    /// Go `snapshotKernelRuntimeDismissedNoteKeysLocked`: the dismissed
    /// note keys, sorted; nil when there are none.
    pub fn snapshot_kernel_runtime_dismissed_note_keys_locked(&self) -> GoSlice<String> {
        let keys: Vec<String> = self
            .kernel_stats
            .kernel_runtime_dismissed_note_keys
            .iter()
            .map(|key| normalize_kernel_runtime_note_key(key))
            .filter(|key| !key.is_empty())
            .collect::<BTreeSet<String>>()
            .into_iter()
            .collect();
        if keys.is_empty() {
            return GoSlice::nil();
        }
        GoSlice::from_vec(keys)
    }
}

impl ProcessManager {
    /// Go `dismissKernelRuntimeNote`: hides a runtime note from the panel,
    /// drops the cached runtime view so the next one leaves it out, and
    /// returns the dismissed keys (nil for a blank key).
    pub fn dismiss_kernel_runtime_note(&self, key: &str) -> GoSlice<String> {
        let key = normalize_kernel_runtime_note_key(key);
        if key.is_empty() {
            return GoSlice::nil();
        }
        let mut st = self.state.lock();
        let stats = &mut st.kernel_stats;
        stats.kernel_runtime_dismissed_note_keys.insert(key);
        stats.kernel_runtime_snapshot = KernelRuntimeResponse::default();
        stats.kernel_runtime_snapshot_at = GoTime::default();
        st.snapshot_kernel_runtime_dismissed_note_keys_locked()
    }
}

#[cfg(test)]
mod tests {
    //! Port of kernel_runtime_log_test.go, and the ProcessManager methods.

    use super::*;

    #[test]
    fn kernel_skip_logger_snapshot_aggregates_by_reason() {
        let mut logger = KernelSkipLogger::new("xdp");
        let reason = "xdp dataplane currently supports only transparent rules";
        logger.add(&Rule { id: 1, ..Default::default() }, reason);
        logger.add(&Rule { id: 2, ..Default::default() }, reason);
        logger.add(&Rule { id: 2, ..Default::default() }, reason);
        let mut range = Rule { id: 9, ..Default::default() };
        range.kernel_log_kind = "range".into();
        range.kernel_log_owner_id = 9;
        logger.add(&range, reason);

        let snapshot = logger.snapshot();
        assert_eq!(snapshot.len(), 1);
        assert!(snapshot.contains("xdp dataplane skipped: xdp dataplane currently supports only transparent rules"), "{snapshot:?}");
    }

    #[test]
    fn log_kernel_line_set_once_keeps_seen_lines() {
        let set = |lines: &[&str]| lines.iter().map(|s| s.to_string()).collect::<BTreeSet<String>>();
        let seen = log_kernel_line_set_once(&BTreeSet::new(), &set(&["first", "second"]));
        assert_eq!(seen.len(), 2);
        let seen = log_kernel_line_set_once(&seen, &BTreeSet::new());
        assert_eq!(seen.len(), 2);
        let seen = log_kernel_line_set_once(&seen, &set(&["second", "third"]));
        assert_eq!(seen.len(), 3);
        assert!(seen.contains("first"), "lost a previously seen line");
    }

    #[test]
    fn kernel_count_log_state_reports_a_trickle_once_per_interval() {
        let mut state = KernelCountLogState::default();
        let now = Instant::now();
        // (at seconds, count, reported total)
        let steps: [(u64, i64, Option<i64>); 11] = [
            (0, 0, None),       // nothing removed yet
            (10, 3, Some(3)),   // the first removal reports at once
            (40, 5, None),      // counts that differ do not break the limit
            (50, 0, None),      // nor does a pass that removed nothing
            (60, 7, None),
            (70, 1, Some(13)),  // a minute on: everything since the last line
            (80, 0, None),
            (100, 2, None),
            (130, 0, Some(2)),  // a quiet pass still reports what is pending
            (400, 0, None),     // nothing pending, nothing to say
            (500, 4, Some(4)),  // after a quiet spell, at once again
        ];
        for (at, count, want) in steps {
            let got = state.observe(count, now + Duration::from_secs(at), Duration::from_secs(60));
            assert_eq!(got, want, "at {at}s count {count}");
        }
    }

    #[test]
    fn dismissed_note_keys_are_sorted_and_reset_the_cached_view() {
        let pm = ProcessManager::bare();
        assert!(pm.dismiss_kernel_runtime_note("  ").is_nil());
        assert!(pm.state.lock().snapshot_kernel_runtime_dismissed_note_keys_locked().is_nil());
        {
            let mut st = pm.state.lock();
            st.kernel_stats.kernel_runtime_snapshot.available = true;
            st.kernel_stats.kernel_runtime_snapshot_at = GoTime::unix(100, 0);
        }
        pm.dismiss_kernel_runtime_note(" tc-pressure ");
        let keys = pm.dismiss_kernel_runtime_note("bridge-xdp");
        assert_eq!(keys.iter().cloned().collect::<Vec<_>>(), vec!["bridge-xdp".to_string(), "tc-pressure".to_string()]);
        let st = pm.state.lock();
        assert!(!st.kernel_stats.kernel_runtime_snapshot.available);
        assert!(st.kernel_stats.kernel_runtime_snapshot_at.is_zero());
    }

    #[test]
    fn count_log_state_reports_a_trickle_once_per_interval() {
        let mut state = KernelCountLogState::default();
        let start = Instant::now();
        let every = Duration::from_secs(600);
        assert_eq!(state.observe(3, start, every), Some(3));
        assert_eq!(state.observe(2, start + Duration::from_secs(30), every), None);
        assert_eq!(state.observe(0, start + Duration::from_secs(60), every), None);
        assert_eq!(state.observe(0, start + Duration::from_secs(601), every), Some(2));
        assert_eq!(state.observe(0, start + Duration::from_secs(1300), every), None);
    }

    #[test]
    fn skip_logger_groups_by_reason() {
        let mut logger = KernelSkipLogger::new("tc");
        let rule = Rule { id: 7, ..Default::default() };
        let mut range = Rule { id: 9, ..Default::default() };
        range.kernel_log_kind = "range".to_string();
        range.kernel_log_owner_id = 3;
        logger.add(&rule, " no route ");
        logger.add(&range, "no route");
        logger.add(&rule, "");
        let item = &logger.items["no route"];
        assert_eq!(item.entry_count, 2);
        assert!(item.rule_ids.contains(&7) && item.range_ids.contains(&3));
        let lines: Vec<_> = logger.snapshot().into_iter().collect();
        assert_eq!(lines, vec!["tc dataplane skipped: no route".to_string(), "tc dataplane skipped: unknown reason".to_string()]);
    }
}
