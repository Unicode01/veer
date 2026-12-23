//! What the main instance remembers of a profile between two passes: what the
//! last look for its address found, and when the next look and the next retry
//! are due. It is in memory only, so that an idle plugin writes nothing; a new
//! instance looks at every profile once. The times are on the monotonic
//! clock, which stays when the system clock is set.

use veer_plugin::js::get as g;
use veer_plugin::{Host, Value};

use crate::config::{Profile, SourceMode};
use crate::ip::{check_over_http, detect_addresses, http_egress, Answers, DetectedAddresses};
use crate::now_ms;

pub const RETRY_BASE_MS: u64 = 15_000;
const RETRY_MAX_MS: u64 = 900_000;
/// After a pass without time for all lookups. The next one has its whole time
/// again if it does not have to wait for this one.
const POSTPONED_MS: u64 = 1_000;

pub fn backoff_ms(consecutive_failures: u64) -> u64 {
    let shift = consecutive_failures.saturating_sub(1).min(8) as u32;
    RETRY_BASE_MS.saturating_mul(1u64 << shift).min(RETRY_MAX_MS)
}

/// How long a new instance waits with the retry noted in `state`. A time
/// further away than any back-off was noted before the clock was set back.
pub fn stored_retry_ms(state: &Value, now: u64) -> u64 {
    let wait = g(state, "next_retry_at").as_u64().unwrap_or(0).saturating_sub(now);
    if wait > RETRY_MAX_MS { 0 } else { wait }
}

/// One look at every profile.
pub struct Pass<'a> {
    pub trigger: &'a str,
    pub force: bool,
    /// Its beginning, on the system clock and on the monotonic one.
    pub now: u64,
    pub start: u64,
    answers: Answers,
}

impl<'a> Pass<'a> {
    pub fn begin(host: &Host, trigger: &'a str, force: bool) -> Self {
        Pass { trigger, force, now: now_ms(), start: host.monotonic_ms(), answers: Answers::new() }
    }
}

/// How a look for the addresses of a profile went.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Look {
    Done,
    /// The last answer of the check service still holds.
    Remembered,
    /// The check service was not reached or named no usable address.
    Failed,
    /// There was no time left to ask it for every address.
    Postponed,
}

#[derive(Debug, Default)]
pub struct Plan {
    pub found: DetectedAddresses,
    /// When that was, on the system clock.
    pub looked_at: u64,
    /// When to look again. None: when an event asks for it.
    look_due: Option<u64>,
    /// When to ask the provider again after a failure.
    pub retry_due: Option<u64>,
    /// How many looks failed in a row.
    failures: u64,
    /// For which profile, with credentials saved when, a check service gave
    /// the answer. None: there is no answer that still holds.
    asked_for: Option<(Profile, u64)>,
}

impl Plan {
    /// Looks for the profile's addresses. A check service is asked only when
    /// that is due or its last answer may be wrong by now.
    pub fn look(&mut self, host: &Host, pass: &mut Pass<'_>, profile: &Profile, saved_at: u64) -> (DetectedAddresses, Look) {
        let mut asked_for = None;
        let mut look = Look::Done;
        let found = if profile.source_mode == SourceMode::Http {
            let egress = http_egress(host, profile);
            asked_for = Some((profile.clone(), saved_at));
            let holds = self.asked_for == asked_for && self.found.egress_interface == egress;
            let fresh = pass.force || pass.trigger == "manual" || !holds;
            if !fresh && self.look_due.is_none_or(|due| pass.start < due) {
                return (self.found.clone(), Look::Remembered);
            }
            let mut found = check_over_http(host, profile, egress, &mut pass.answers);
            if fresh {
                self.failures = 0;
            }
            if found.out_of_time {
                look = Look::Postponed;
                if holds {
                    found.ipv4 = found.ipv4.or(self.found.ipv4);
                    found.ipv6 = found.ipv6.or(self.found.ipv6);
                }
            } else if !found.warnings.is_empty() {
                look = Look::Failed;
            }
            found
        } else {
            detect_addresses(host, profile, &mut pass.answers)
        };
        self.asked_for = asked_for;
        self.looked_at = pass.now;
        self.found = found.clone();
        (found, look)
    }

    /// The answer of a check service, while it holds.
    pub fn answer(&self) -> Option<&DetectedAddresses> {
        self.asked_for.as_ref().map(|_| &self.found)
    }

    /// Notes that the last answer of the check service may be wrong if it
    /// came over `interface`; None stands for every interface.
    pub fn interface_changed(&mut self, interface: Option<&str>) {
        if interface.is_none_or(|name| name == self.found.egress_interface) {
            self.asked_for = None;
        }
    }

    /// The same if the address is the one of this WAN.
    pub fn wan_changed(&mut self, wan_id: &str) {
        if self.asked_for.as_ref().is_some_and(|(profile, _)| profile.interface.is_empty() && profile.wan_id == wan_id) {
            self.asked_for = None;
        }
    }

    /// Plans the next look after this one.
    pub fn looked(&mut self, host: &Host, pass: &Pass<'_>, look: Look, interval_seconds: u64) {
        match look {
            Look::Done => {
                self.failures = 0;
                self.look_due = (interval_seconds > 0).then(|| pass.start + interval_seconds * 1000);
            }
            Look::Remembered => {}
            Look::Failed => self.back_off(host, interval_seconds),
            Look::Postponed => self.look_due = Some(host.monotonic_ms() + POSTPONED_MS),
        }
    }

    pub fn back_off(&mut self, host: &Host, interval_seconds: u64) {
        self.failures += 1;
        let mut wait = backoff_ms(self.failures);
        if interval_seconds > 0 {
            // Behind another router no event tells that the line is back.
            wait = wait.min(interval_seconds * 1000);
        }
        self.look_due = Some(host.monotonic_ms() + wait);
    }

    /// When the profile's turn comes. A retry is under way while a job
    /// `waits` or runs.
    pub fn next(&self, waits: bool) -> Option<u64> {
        let retry = self.retry_due.filter(|_| !waits);
        self.look_due.into_iter().chain(retry).min()
    }
}
