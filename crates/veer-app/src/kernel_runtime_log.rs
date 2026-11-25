//! Port of internal/app/kernel_runtime_log.go.
//!
//! RIIR (3a): the ProcessManager methods of the file
//! (snapshotKernelRuntimeDismissedNoteKeysLocked, dismissKernelRuntimeNote)
//! follow with the ProcessManager port; Go's map[string]struct{} line sets
//! are BTreeSet<String> here.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use crate::config::go_trim_space;
use crate::model::Rule;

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

#[cfg(test)]
mod tests {
    use super::*;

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
