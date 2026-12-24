//! Worker timers (`timer.local.*`): kept by the instance's dispatch thread,
//! which waits on a timerfd for the earliest one and calls the plugin's
//! `onLocalTimer` without the host. They take effect when set (no handler
//! transaction), live as long as the instance, and the host never sees them;
//! plugins set them again from a host handler such as onReconcile.

use std::collections::BTreeMap;

use veer_plugin::Value;

use super::{arg, Failure, Local, Outcome};

/// Timers one instance may keep.
pub const MAX_LOCAL_TIMERS: usize = 32;
/// The host's PLUGIN_CONTROL_MIN_TIMER_DELAY and _MAX_TIMER_DELAY.
pub const MIN_DELAY_MS: i64 = 10;
pub const MAX_DELAY_MS: i64 = 24 * 60 * 60 * 1000;
/// The host's PLUGIN_CONTROL_MAX_TIMER_PAYLOAD_BYTES.
pub const MAX_PAYLOAD_BYTES: usize = 16 << 10;
const MAX_NAME_BYTES: usize = 64;

#[derive(Debug, Clone, PartialEq)]
pub struct LocalTimer {
    pub name: String,
    pub interval: bool,
    pub delay_ms: u64,
    pub payload: Value,
    /// When it fires next, on the monotonic clock (ms).
    pub due_ms: u64,
}

impl LocalTimer {
    pub fn kind(&self) -> &'static str {
        if self.interval {
            "interval"
        } else {
            "timeout"
        }
    }
}

#[derive(Debug, Default)]
pub struct LocalTimers {
    timers: BTreeMap<String, LocalTimer>,
}

impl LocalTimers {
    /// Adds or replaces a timer; a new name past the limit is refused.
    pub fn set(&mut self, timer: LocalTimer) -> Result<(), Failure> {
        if !self.timers.contains_key(&timer.name) && self.timers.len() >= MAX_LOCAL_TIMERS {
            return Err(Failure::error(format!("worker timer limit reached: {MAX_LOCAL_TIMERS}")));
        }
        self.timers.insert(timer.name.clone(), timer);
        Ok(())
    }

    pub fn clear(&mut self, name: &str) {
        self.timers.remove(name);
    }

    pub fn clear_all(&mut self) {
        self.timers.clear();
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.timers.len()
    }

    #[cfg(test)]
    pub fn is_empty(&self) -> bool {
        self.timers.is_empty()
    }

    /// The earliest due time, if any timer is set.
    pub fn next_due(&self) -> Option<u64> {
        self.timers.values().map(|timer| timer.due_ms).min()
    }

    /// The earliest timer due at `now_ms`: an interval moves to its next
    /// period (skipping periods already missed), a timeout is removed.
    pub fn take_due(&mut self, now_ms: u64) -> Option<LocalTimer> {
        let name = self.timers.values().filter(|timer| timer.due_ms <= now_ms).min_by_key(|timer| timer.due_ms)?.name.clone();
        let fired = self.timers.get(&name)?.clone();
        if fired.interval {
            let timer = self.timers.get_mut(&name)?;
            let mut next = timer.due_ms.saturating_add(timer.delay_ms);
            if next <= now_ms {
                next = now_ms.saturating_add(timer.delay_ms);
            }
            timer.due_ms = next;
        } else {
            self.timers.remove(&name);
        }
        Some(fired)
    }

    /// The handler of the timer `name` ended. An interval that is due again
    /// by then starts over: what the handler told the host with a post may
    /// set the timer anew, and gets the interval to do so.
    pub fn ended(&mut self, name: &str, now_ms: u64) {
        if let Some(timer) = self.timers.get_mut(name).filter(|timer| timer.interval && timer.due_ms <= now_ms) {
            timer.due_ms = now_ms.saturating_add(timer.delay_ms);
        }
    }

    pub fn list(&self, now_ms: u64) -> Value {
        Value::Array(
            self.timers
                .values()
                .map(|timer| {
                    veer_plugin::json!({
                        "name": timer.name,
                        "kind": timer.kind(),
                        "delay_ms": timer.delay_ms,
                        "remaining_ms": timer.due_ms.saturating_sub(now_ms),
                        "payload": timer.payload,
                    })
                })
                .collect(),
        )
    }
}

fn valid_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= MAX_NAME_BYTES && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

fn name_arg(args: &[Value]) -> Result<String, Failure> {
    let value = arg(args, 0);
    let name = match value {
        Value::Null => return Err(Failure::error("timer is required")),
        Value::String(text) => text.trim().to_string(),
        other => other.to_string(),
    };
    if !valid_name(&name) {
        return Err(Failure::error(format!("timer: invalid name {name:?}")));
    }
    Ok(name)
}

fn set(local: &Local, kind: u32, args: &[Value], interval: bool) -> Outcome {
    local.policy().require(kind, "timer")?;
    let name = name_arg(args)?;
    let delay = arg(args, 1);
    if delay.is_null() {
        return Err(Failure::error("timer delay is required"));
    }
    let number = veer_plugin::js::number(delay);
    let delay_ms = if number.is_finite() { number.trunc() as i64 } else { 0 };
    if !(MIN_DELAY_MS..=MAX_DELAY_MS).contains(&delay_ms) {
        return Err(Failure::error(format!("timer delay must be between {MIN_DELAY_MS} and {MAX_DELAY_MS} ms")));
    }
    let payload = match arg(args, 2) {
        Value::Null => Value::Object(Default::default()),
        value => value.clone(),
    };
    if payload.to_string().len() > MAX_PAYLOAD_BYTES {
        return Err(Failure::error(format!("timer payload exceeds {MAX_PAYLOAD_BYTES} bytes")));
    }
    let due_ms = super::monotonic_ms().saturating_add(delay_ms as u64);
    local.timers.borrow_mut().set(LocalTimer { name, interval, delay_ms: delay_ms as u64, payload, due_ms })?;
    Ok(Value::Null)
}

pub fn set_interval(local: &Local, kind: u32, args: &[Value]) -> Outcome {
    set(local, kind, args, true)
}

pub fn set_timeout(local: &Local, kind: u32, args: &[Value]) -> Outcome {
    set(local, kind, args, false)
}

pub fn clear(local: &Local, kind: u32, args: &[Value]) -> Outcome {
    local.policy().require(kind, "timer")?;
    let name = name_arg(args)?;
    local.timers.borrow_mut().clear(&name);
    Ok(Value::Null)
}

pub fn list(local: &Local, kind: u32, _args: &[Value]) -> Outcome {
    local.policy().require(kind, "timer")?;
    Ok(local.timers.borrow().list(super::monotonic_ms()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use veer_plugin::json;

    fn timer(name: &str, interval: bool, delay_ms: u64, due_ms: u64) -> LocalTimer {
        LocalTimer { name: name.into(), interval, delay_ms, payload: json!({}), due_ms }
    }

    #[test]
    fn intervals_keep_their_period_and_timeouts_fire_once() {
        let mut timers = LocalTimers::default();
        timers.set(timer("echo", true, 1000, 1000)).unwrap();
        timers.set(timer("once", false, 1500, 1500)).unwrap();
        assert_eq!(timers.next_due(), Some(1000));
        assert!(timers.take_due(999).is_none());
        assert_eq!(timers.take_due(1003).unwrap().name, "echo");
        assert_eq!(timers.next_due(), Some(1500));
        assert_eq!(timers.take_due(1500).unwrap().name, "once");
        assert_eq!(timers.len(), 1);
        // Late by more than a period: the missed periods are skipped.
        assert_eq!(timers.take_due(4500).unwrap().due_ms, 2000);
        assert_eq!(timers.next_due(), Some(5500));
    }

    #[test]
    fn an_interval_shorter_than_its_handler_starts_over_when_that_ends() {
        let mut timers = LocalTimers::default();
        timers.set(timer("slow", true, 500, 1000)).unwrap();
        timers.set(timer("other", true, 500, 1200)).unwrap();
        assert_eq!(timers.take_due(1000).unwrap().name, "slow");
        timers.ended("slow", 1650);
        assert_eq!(timers.next_due(), Some(1200), "only the one that ran");
        timers.clear("other");
        assert_eq!(timers.next_due(), Some(2150));
        // One that ends in time keeps its period, and one that its handler
        // set again or cleared stays as it is.
        assert_eq!(timers.take_due(2150).unwrap().name, "slow");
        timers.ended("slow", 2300);
        assert_eq!(timers.next_due(), Some(2650));
        timers.set(timer("slow", true, 9000, 11300)).unwrap();
        timers.ended("slow", 2300);
        assert_eq!(timers.next_due(), Some(11300));
        timers.clear("slow");
        timers.ended("slow", 2300);
        assert!(timers.is_empty());
    }

    #[test]
    fn the_earliest_due_timer_fires_first() {
        let mut timers = LocalTimers::default();
        timers.set(timer("b", false, 10, 20)).unwrap();
        timers.set(timer("a", false, 10, 30)).unwrap();
        assert_eq!(timers.take_due(40).unwrap().name, "b");
        assert_eq!(timers.take_due(40).unwrap().name, "a");
        assert!(timers.take_due(40).is_none());
    }

    #[test]
    fn the_limit_counts_names() {
        let mut timers = LocalTimers::default();
        for i in 0..MAX_LOCAL_TIMERS {
            timers.set(timer(&format!("t{i}"), false, 10, 10)).unwrap();
        }
        assert!(timers.set(timer("extra", false, 10, 10)).is_err());
        timers.set(timer("t0", true, 20, 20)).unwrap();
    }

    fn local() -> Local {
        Local::new(&json!({"permissions": ["timer"]}))
    }

    #[test]
    fn methods_check_arguments_and_permission() {
        let local = local();
        let (status, reply) = local.call(4, "timer.local.setInterval", br#"["echo", 5, {}]"#).unwrap();
        assert_ne!(status, veer_plugin::sys::VEER_OK);
        assert!(String::from_utf8(reply).unwrap().contains("between 10 and"));
        let (status, _) = local.call(4, "timer.local.setInterval", br#"["bad name", 100]"#).unwrap();
        assert_ne!(status, veer_plugin::sys::VEER_OK);
        let (status, _) = local.call(4, "timer.local.setInterval", br#"["echo", 10000, {"a": 1}]"#).unwrap();
        assert_eq!(status, veer_plugin::sys::VEER_OK);
        let (status, reply) = local.call(4, "timer.local.list", b"[]").unwrap();
        assert_eq!(status, veer_plugin::sys::VEER_OK);
        let list: Value = serde_json::from_slice(&reply).unwrap();
        assert_eq!(list[0]["name"], "echo");
        assert_eq!(list[0]["kind"], "interval");
        assert_eq!(list[0]["payload"]["a"], 1);
        let (status, _) = local.call(4, "timer.local.clear", br#"["echo"]"#).unwrap();
        assert_eq!(status, veer_plugin::sys::VEER_OK);
        assert!(local.timers.borrow().is_empty());

        let denied = Local::new(&json!({"permissions": []}));
        let (status, reply) = denied.call(4, "timer.local.setTimeout", br#"["echo", 100]"#).unwrap();
        assert_eq!(status, veer_plugin::sys::VEER_EPERM);
        assert!(String::from_utf8(reply).unwrap().contains("permission timer"));
        // Refused during upgrade snapshot/restore, like the host's timers.
        let (status, _) = local.call(9, "timer.local.setTimeout", br#"["echo", 100]"#).unwrap();
        assert_eq!(status, veer_plugin::sys::VEER_EPERM);
    }
}
