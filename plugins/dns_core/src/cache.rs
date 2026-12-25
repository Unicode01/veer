//! Answers as the server keeps them, and the cache that holds them.
//!
//! An [`Answer`] is an upstream's response made ready to be sent to any
//! client that asks the same question: its OPT record is cut off, its TTLs
//! are brought inside the configured limits, and the places of its TTLs are
//! known, so an answer for a client is a copy with a few fields changed.
//!
//! Nothing here runs on a timer. An entry that is too old is dropped when it
//! is asked for, and a full cache drops what was used longest ago.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::wire::{self, Asker, Response, FLAG_AA, FLAG_AD, FLAG_CD, FLAG_QR, FLAG_RA, FLAG_RCODE, FLAG_RD, FLAG_TC, HEADER_LEN};

/// Larger answers are passed on but not kept.
pub const MAX_ENTRY_BYTES: usize = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TtlLimits {
    /// Answers with records are kept at least this long.
    pub min_ttl: u32,
    /// No record is served with a larger TTL.
    pub max_ttl: u32,
    /// "No such name" and "no such record" are kept at most this long.
    pub negative_max_ttl: u32,
}

impl Default for TtlLimits {
    fn default() -> Self {
        TtlLimits { min_ttl: 0, max_ttl: 86_400, negative_max_ttl: 600 }
    }
}

fn u32_at(bytes: &[u8], at: usize) -> u32 {
    u32::from_be_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
}

/// Which upstream group and rule set a name went by: places in the
/// configuration. The cache is emptied when those change.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Route {
    pub group: u16,
    /// [`NO_RULE`] when no rule set had a say.
    pub rule: u16,
}

pub const NO_RULE: u16 = u16::MAX;

impl Default for Route {
    fn default() -> Route {
        Route { group: 0, rule: NO_RULE }
    }
}

pub struct Answer {
    bytes: Vec<u8>,
    ttl_offsets: Vec<u16>,
    flags: u16,
    /// The response had an OPT record that could not be cut off.
    has_opt: bool,
    /// Seconds this answer may be served from the cache; zero means never.
    ttl: u32,
    /// From a group whose names belong behind a VPN exit.
    pub through_exit: bool,
    pub route: Route,
}

impl Answer {
    /// `msg` must be the message `response` was parsed from.
    pub fn from_response(msg: &[u8], response: &Response, limits: &TtlLimits) -> Answer {
        let last_opt = response.opt.filter(|(_, end)| *end == response.end);
        // Cutting it out elsewhere would move the records after it, and with
        // them the names later records point at.
        let has_opt = response.opt.is_some() && last_opt.is_none();
        // Copied without it: it may be far larger than the answer, and what
        // is allocated here is what the cache holds.
        let mut bytes = msg[..last_opt.map_or(response.end, |(start, _)| start)].to_vec();
        if last_opt.is_some() {
            let additionals = u16::from_be_bytes([bytes[10], bytes[11]]).saturating_sub(1);
            bytes[10..12].copy_from_slice(&additionals.to_be_bytes());
        }
        let rcode = response.rcode();
        let positive = rcode == wire::RCODE_NOERROR && response.answers > 0;
        let negative = rcode == wire::RCODE_NXDOMAIN || (rcode == wire::RCODE_NOERROR && response.answers == 0);
        let floor = if positive && response.negative_ttl.is_none() { limits.min_ttl } else { 0 };
        let mut shortest = u32::MAX;
        for offset in &response.ttl_offsets {
            let at = *offset as usize;
            let given = u32_at(&bytes, at);
            let served = if given > i32::MAX as u32 { 0 } else { given }.min(limits.max_ttl).max(floor);
            if served != given {
                bytes[at..at + 4].copy_from_slice(&served.to_be_bytes());
            }
            shortest = shortest.min(served);
        }
        // Failures are never kept, and a negative answer without an SOA
        // says nothing about how long it holds (RFC 2308 §5).
        let keepable = (positive || negative) && response.flags & FLAG_TC == 0 && !has_opt && !response.ttl_offsets.is_empty();
        let ttl = match response.negative_ttl {
            _ if !keepable => 0,
            Some(negative_ttl) => shortest.min(negative_ttl).min(limits.negative_max_ttl),
            None if positive => shortest,
            None => 0,
        };
        Answer { bytes, ttl_offsets: response.ttl_offsets.clone(), flags: response.flags, has_opt, ttl, through_exit: false, route: Route::default() }
    }

    #[cfg(test)]
    pub fn rcode(&self) -> u8 {
        (self.flags & FLAG_RCODE) as u8
    }

    /// Seconds this answer may be served from the cache.
    pub fn ttl(&self) -> u32 {
        self.ttl
    }

    /// The addresses in it ([`wire::addresses`]).
    pub fn addresses(&self) -> Vec<IpAddr> {
        wire::parse_response(&self.bytes).map(|response| wire::addresses(&self.bytes, &response)).unwrap_or_default()
    }

    pub fn cacheable(&self) -> bool {
        self.ttl > 0 && self.bytes.len() <= MAX_ENTRY_BYTES
    }

    /// Writes this answer for `asker`, `age` seconds after it was received:
    /// under the asker's ID, with the question as the asker spelled it,
    /// TTLs counted down, and an OPT record if the asker sent one.
    pub fn render(&self, out: &mut Vec<u8>, asker: &Asker, age: u32) {
        out.clear();
        out.extend_from_slice(&self.bytes);
        out[0..2].copy_from_slice(&asker.id.to_be_bytes());
        // AD is only for clients that asked for DNSSEC data (RFC 6840 §5.7).
        let kept = self.flags & (FLAG_AA | FLAG_RCODE | if asker.do_bit() { FLAG_AD } else { 0 });
        let flags = FLAG_QR | FLAG_RA | (asker.flags & (FLAG_RD | FLAG_CD)) | kept;
        out[2..4].copy_from_slice(&flags.to_be_bytes());
        let question_end = HEADER_LEN + asker.question.len();
        if out.len() >= question_end {
            out[HEADER_LEN..question_end].copy_from_slice(asker.question);
        }
        if age > 0 {
            let stale = age >= self.ttl;
            for offset in &self.ttl_offsets {
                let at = *offset as usize;
                let left = if stale { STALE_TTL } else { u32_at(out, at).saturating_sub(age) };
                out[at..at + 4].copy_from_slice(&left.to_be_bytes());
            }
        }
        if asker.edns.is_some() && !self.has_opt {
            wire::push_opt(out, asker.do_bit());
            let additionals = u16::from_be_bytes([out[10], out[11]]).saturating_add(1);
            out[10..12].copy_from_slice(&additionals.to_be_bytes());
        }
    }
}

/// What a client is told an answer past its TTL is good for: until the new
/// one is here.
const STALE_TTL: u32 = 5;
/// An answer asked for this often since it came is worth asking for anew
/// before it runs out.
const HOT: u32 = 2;
/// An answer is asked for anew at most this often.
const REFRESH_AGAIN: Duration = Duration::from_secs(5);

const NIL: usize = usize::MAX;

struct Slot {
    key: Arc<[u8]>,
    answer: Answer,
    stored: Instant,
    hits: u32,
    /// When a newer answer was last asked for.
    refreshed: Option<Instant>,
    newer: usize,
    older: usize,
}

/// Answers by [`wire::Key`], least recently used out first.
pub struct Cache {
    index: HashMap<Arc<[u8]>, usize>,
    slots: Vec<Option<Slot>>,
    free: Vec<usize>,
    newest: usize,
    oldest: usize,
    capacity: usize,
    evictions: u64,
    /// How long past its TTL an answer may be given, in seconds.
    stale: u32,
    prefetch: bool,
}

/// An answer found in the cache.
pub struct Hit<'a> {
    pub answer: &'a Answer,
    pub age: u32,
    /// Its TTL is over.
    pub stale: bool,
    /// The caller is to ask for a newer one.
    pub refresh: bool,
}

impl Cache {
    pub fn new(capacity: usize) -> Cache {
        Cache { index: HashMap::new(), slots: Vec::new(), free: Vec::new(), newest: NIL, oldest: NIL, capacity, evictions: 0, stale: 0, prefetch: false }
    }

    pub fn len(&self) -> usize {
        self.index.len()
    }

    pub fn capacity(&self) -> usize {
        self.capacity
    }

    /// Entries dropped to make room.
    pub fn evictions(&self) -> u64 {
        self.evictions
    }

    pub fn set_capacity(&mut self, capacity: usize) {
        self.capacity = capacity;
        while self.index.len() > capacity {
            self.remove(self.oldest);
        }
    }

    /// Whether answers are given `stale` seconds past their TTL, and whether
    /// those in use are asked for anew before it.
    pub fn set_refresh(&mut self, stale: u32, prefetch: bool) {
        self.stale = stale;
        self.prefetch = prefetch;
    }

    pub fn clear(&mut self) -> usize {
        let dropped = self.index.len();
        self.index.clear();
        self.slots.clear();
        self.free.clear();
        self.newest = NIL;
        self.oldest = NIL;
        dropped
    }

    /// The answer kept under `key`. Past its TTL it is only given if the
    /// cache is set to, and for so long.
    pub fn get(&mut self, key: &[u8], now: Instant) -> Option<Hit<'_>> {
        let at = *self.index.get(key)?;
        let slot = self.slots[at].as_mut()?;
        let age = now.saturating_duration_since(slot.stored).as_secs();
        let ttl = slot.answer.ttl as u64;
        if age >= ttl + self.stale as u64 {
            self.remove(at);
            return None;
        }
        slot.hits = slot.hits.saturating_add(1);
        let stale = age >= ttl;
        let ending = self.prefetch && slot.hits >= HOT && ttl.saturating_sub(age) <= (ttl / 10).max(1);
        let refresh = (stale || ending) && slot.refreshed.is_none_or(|then| now.saturating_duration_since(then) >= REFRESH_AGAIN);
        if refresh {
            slot.refreshed = Some(now);
        }
        if self.newest != at {
            self.unlink(at);
            self.link_newest(at);
        }
        self.slots[at].as_ref().map(|slot| Hit { answer: &slot.answer, age: age as u32, stale, refresh })
    }

    /// The answers that still hold, each with the seconds it has left.
    pub fn answers(&self, now: Instant) -> impl Iterator<Item = (&Answer, u32)> {
        self.slots.iter().flatten().filter_map(move |slot| {
            let left = (slot.answer.ttl as u64).saturating_sub(now.saturating_duration_since(slot.stored).as_secs());
            (left > 0).then_some((&slot.answer, left as u32))
        })
    }

    pub fn insert(&mut self, key: &[u8], answer: Answer, now: Instant) {
        if let Some(&at) = self.index.get(key) {
            self.remove(at);
        }
        if self.capacity == 0 || !answer.cacheable() {
            return;
        }
        while self.index.len() >= self.capacity {
            self.remove(self.oldest);
            self.evictions += 1;
        }
        let key: Arc<[u8]> = Arc::from(key);
        let slot = Slot { key: key.clone(), answer, stored: now, hits: 0, refreshed: None, newer: NIL, older: NIL };
        let at = match self.free.pop() {
            Some(at) => {
                self.slots[at] = Some(slot);
                at
            }
            None => {
                self.slots.push(Some(slot));
                self.slots.len() - 1
            }
        };
        self.index.insert(key, at);
        self.link_newest(at);
    }

    fn link_newest(&mut self, at: usize) {
        let previous = self.newest;
        if let Some(slot) = self.slots[at].as_mut() {
            slot.newer = NIL;
            slot.older = previous;
        }
        if previous != NIL {
            if let Some(slot) = self.slots[previous].as_mut() {
                slot.newer = at;
            }
        } else {
            self.oldest = at;
        }
        self.newest = at;
    }

    fn unlink(&mut self, at: usize) {
        let Some((newer, older)) = self.slots[at].as_ref().map(|slot| (slot.newer, slot.older)) else {
            return;
        };
        match newer {
            NIL => self.newest = older,
            _ => {
                if let Some(slot) = self.slots[newer].as_mut() {
                    slot.older = older;
                }
            }
        }
        match older {
            NIL => self.oldest = newer,
            _ => {
                if let Some(slot) = self.slots[older].as_mut() {
                    slot.newer = newer;
                }
            }
        }
    }

    fn remove(&mut self, at: usize) {
        if at == NIL {
            return;
        }
        self.unlink(at);
        if let Some(slot) = self.slots[at].take() {
            self.index.remove(&slot.key);
            self.free.push(at);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::testing::*;
    use crate::wire::{parse_query, parse_response, answer_records, AnswerRecord, RCODE_NOERROR, RCODE_NXDOMAIN, RCODE_SERVFAIL, TYPE_A, TYPE_NS};
    use std::time::Duration;

    fn answer(msg: &[u8], limits: &TtlLimits) -> Answer {
        Answer::from_response(msg, &parse_response(msg).unwrap(), limits)
    }

    fn rendered(answer: &Answer, query: &[u8], age: u32) -> Vec<u8> {
        let mut out = Vec::new();
        answer.render(&mut out, &parse_query(query).unwrap().asker(), age);
        out
    }

    #[test]
    fn an_answer_is_rewritten_for_each_asker() {
        let first = query(0x1111, "Example.COM", TYPE_A, Some((1232, false)));
        let kept = answer(&a_response(&first, 300, &[[192, 0, 2, 1]]), &TtlLimits::default());
        assert_eq!(kept.ttl(), 300);
        assert!(kept.cacheable());

        // A client without EDNS, another spelling, 40 seconds later.
        let second = query(0x2222, "example.com", TYPE_A, None);
        let out = rendered(&kept, &second, 40);
        let reply = parse_response(&out).unwrap();
        assert_eq!(reply.id, 0x2222);
        assert_eq!(reply.opt, None, "no OPT record for a client that sent none");
        assert_eq!(&out[HEADER_LEN..reply.question_end], parse_query(&second).unwrap().question);
        assert_eq!(answer_records(&out), vec![AnswerRecord { rtype: TYPE_A, ttl: 260, data: "192.0.2.1".into() }]);
        assert_eq!(reply.flags & (FLAG_QR | FLAG_RA | FLAG_RD), FLAG_QR | FLAG_RA | FLAG_RD);

        // A client with EDNS gets an OPT record of this server's.
        let out = rendered(&kept, &first, 0);
        let reply = parse_response(&out).unwrap();
        assert_eq!(reply.id, 0x1111);
        assert!(reply.opt.is_some());
        assert_eq!(&out[HEADER_LEN..reply.question_end], parse_query(&first).unwrap().question);
        assert_eq!(answer_records(&out)[0].ttl, 300);
        // Past its TTL it is only good until the next one is here.
        assert_eq!(answer_records(&rendered(&kept, &second, 299))[0].ttl, 1);
        assert_eq!(answer_records(&rendered(&kept, &second, 300))[0].ttl, STALE_TTL);
    }

    #[test]
    fn answers_past_their_ttl_are_given_for_a_while_and_asked_for_anew() {
        let start = Instant::now();
        let q = query(1, "a.example", TYPE_A, None);
        let key = parse_query(&q).unwrap().key;
        let mut cache = Cache::new(10);
        cache.set_refresh(60, false);
        let store = |cache: &mut Cache, at| cache.insert(key.as_bytes(), answer(&a_response(&q, 100, &[[192, 0, 2, 1]]), &TtlLimits::default()), at);
        store(&mut cache, start);
        let look = |cache: &mut Cache, seconds: u64| cache.get(key.as_bytes(), start + Duration::from_secs(seconds)).map(|hit| (hit.age, hit.stale, hit.refresh));
        assert_eq!(look(&mut cache, 99), Some((99, false, false)), "not before it runs out");
        assert_eq!(look(&mut cache, 100), Some((100, true, true)));
        assert_eq!(look(&mut cache, 104), Some((104, true, false)), "the new one is under way");
        assert_eq!(look(&mut cache, 105), Some((105, true, true)), "it did not come");
        assert_eq!(look(&mut cache, 159), Some((159, true, true)));
        assert_eq!(look(&mut cache, 160), None);
        assert_eq!(cache.len(), 0);
        // One that may not be kept takes the old one with it.
        store(&mut cache, start);
        cache.insert(key.as_bytes(), answer(&a_response(&q, 0, &[[192, 0, 2, 2]]), &TtlLimits::default()), start);
        assert_eq!(cache.len(), 0);
    }

    #[test]
    fn answers_in_use_are_asked_for_before_they_run_out() {
        let start = Instant::now();
        let q = query(1, "a.example", TYPE_A, None);
        let key = parse_query(&q).unwrap().key;
        let refreshes = |ttl: u32, looks: &[u64]| -> Vec<bool> {
            let mut cache = Cache::new(10);
            cache.set_refresh(0, true);
            cache.insert(key.as_bytes(), answer(&a_response(&q, ttl, &[[192, 0, 2, 1]]), &TtlLimits::default()), start);
            looks.iter().map(|seconds| cache.get(key.as_bytes(), start + Duration::from_secs(*seconds)).unwrap().refresh).collect()
        };
        assert_eq!(refreshes(100, &[1, 89, 90, 94, 95]), [false, false, true, false, true], "in the last tenth, every 5 seconds");
        assert_eq!(refreshes(100, &[95, 96]), [false, true], "one use is not enough");
        assert_eq!(refreshes(3, &[0, 1, 2]), [false, false, true], "the last second of a short one");
    }

    #[test]
    fn the_ad_flag_is_only_for_askers_that_set_do() {
        let q = query(1, "signed.example", TYPE_A, Some((1232, true)));
        let kept = answer(&response(&q, RCODE_NOERROR, FLAG_AD, [&[record(TYPE_A, 60, &[192, 0, 2, 1])], &[], &[]], true), &TtlLimits::default());
        assert_eq!(parse_response(&rendered(&kept, &q, 0)).unwrap().flags & FLAG_AD, FLAG_AD);
        let plain = query(2, "signed.example", TYPE_A, Some((1232, false)));
        assert_eq!(parse_response(&rendered(&kept, &plain, 0)).unwrap().flags & FLAG_AD, 0);
    }

    #[test]
    fn ttls_are_brought_inside_the_limits() {
        let q = query(1, "example.com", TYPE_A, None);
        let limits = TtlLimits { min_ttl: 60, max_ttl: 3600, negative_max_ttl: 120 };
        let records = [record(TYPE_A, 5, &[192, 0, 2, 1]), record(TYPE_A, 999_999, &[192, 0, 2, 2])];
        let kept = answer(&response(&q, RCODE_NOERROR, 0, [&records, &[], &[]], false), &limits);
        assert_eq!(kept.ttl(), 60, "the shortest record after the limits");
        let ttls: Vec<u32> = answer_records(&rendered(&kept, &q, 0)).iter().map(|record| record.ttl).collect();
        assert_eq!(ttls, [60, 3600]);

        // Without a floor, a zero TTL means "do not keep".
        let zero = answer(&a_response(&q, 0, &[[192, 0, 2, 1]]), &TtlLimits::default());
        assert_eq!(zero.ttl(), 0);
        assert!(!zero.cacheable());
    }

    #[test]
    fn negative_answers_are_kept_by_their_soa() {
        let q = query(1, "nope.example", TYPE_A, None);
        let limits = TtlLimits { min_ttl: 300, max_ttl: 86_400, negative_max_ttl: 120 };
        let nxdomain = answer(&response(&q, RCODE_NXDOMAIN, 0, [&[], &[soa(900, 60)], &[]], false), &limits);
        assert_eq!((nxdomain.rcode(), nxdomain.ttl()), (RCODE_NXDOMAIN, 60), "min(SOA TTL, MINIMUM); the floor is for answers with records");
        let nodata = answer(&response(&q, RCODE_NOERROR, 0, [&[], &[soa(900, 600)], &[]], false), &limits);
        assert_eq!(nodata.ttl(), 120, "capped by negative_max_ttl");
        let without_soa = answer(&response(&q, RCODE_NXDOMAIN, 0, [&[], &[record(TYPE_NS, 300, &[0])], &[]], false), &limits);
        assert_eq!(without_soa.ttl(), 0);
        let empty = answer(&response(&q, RCODE_NOERROR, 0, [&[], &[], &[]], false), &limits);
        assert_eq!(empty.ttl(), 0);
        let failure = answer(&response(&q, RCODE_SERVFAIL, 0, [&[], &[soa(900, 60)], &[]], false), &limits);
        assert_eq!(failure.ttl(), 0, "a failure is not kept, whatever it carries");
    }

    #[test]
    fn truncated_and_oversized_answers_are_not_kept() {
        let q = query(1, "example.com", TYPE_A, None);
        let truncated = answer(&response(&q, RCODE_NOERROR, FLAG_TC, [&[record(TYPE_A, 60, &[192, 0, 2, 1])], &[], &[]], false), &TtlLimits::default());
        assert_eq!(truncated.ttl(), 0);
        let many: Vec<Vec<u8>> = (0..300).map(|n| record(TYPE_A, 60, &[10, 0, (n >> 8) as u8, n as u8])).collect();
        let big = answer(&response(&q, RCODE_NOERROR, 0, [&many, &[], &[]], false), &TtlLimits::default());
        assert_eq!(big.ttl(), 60);
        assert!(!big.cacheable(), "{} bytes", rendered(&big, &q, 0).len());
    }

    #[test]
    fn a_kept_answer_takes_no_more_memory_than_its_records() {
        let q = query(1, "example.com", TYPE_A, None);
        let padding = record(crate::wire::TYPE_OPT, 0, &vec![0; 65_000]);
        let msg = response(&q, RCODE_NOERROR, 0, [&[record(TYPE_A, 60, &[192, 0, 2, 1])], &[], &[padding]], false);
        let kept = answer(&msg, &TtlLimits::default());
        assert!(kept.cacheable());
        assert!(kept.bytes.capacity() <= MAX_ENTRY_BYTES, "{} bytes", kept.bytes.capacity());
        assert_eq!(parse_response(&rendered(&kept, &q, 0)).unwrap().opt, None);
    }

    #[test]
    fn an_opt_record_in_the_middle_is_left_alone_and_the_answer_is_not_kept() {
        let q = query(1, "example.com", TYPE_A, Some((1232, false)));
        let mut msg = response(&q, RCODE_NOERROR, 0, [&[record(TYPE_A, 60, &[192, 0, 2, 1])], &[], &[]], true);
        msg.extend_from_slice(&record(TYPE_A, 60, &[192, 0, 2, 2]));
        msg[11] = 2;
        let kept = answer(&msg, &TtlLimits::default());
        assert_eq!(kept.ttl(), 0);
        let out = rendered(&kept, &q, 0);
        assert_eq!(out.len(), msg.len(), "no second OPT record is added");
        assert!(parse_response(&out).unwrap().opt.is_some());
    }

    fn cached(name: &str) -> (Vec<u8>, Answer) {
        let q = query(1, name, TYPE_A, None);
        let key = parse_query(&q).unwrap().key.as_bytes().to_vec();
        (key, answer(&a_response(&q, 100, &[[192, 0, 2, 1]]), &TtlLimits::default()))
    }

    #[test]
    fn entries_expire_when_asked_for_after_their_ttl() {
        let mut cache = Cache::new(8);
        let start = Instant::now();
        let (key, kept) = cached("example.com");
        cache.insert(&key, kept, start);
        assert_eq!(cache.get(&key, start).map(|hit| hit.age), Some(0));
        assert_eq!(cache.get(&key, start + Duration::from_millis(99_900)).map(|hit| hit.age), Some(99));
        assert!(cache.get(&key, start + Duration::from_secs(100)).is_none());
        assert_eq!(cache.len(), 0, "the expired entry is gone");
        assert!(cache.get(b"missing", start).is_none());
    }

    #[test]
    fn a_full_cache_drops_what_was_used_longest_ago() {
        let mut cache = Cache::new(3);
        let now = Instant::now();
        let entries: Vec<(Vec<u8>, Answer)> = ["a.example", "b.example", "c.example", "d.example", "e.example"].iter().map(|name| cached(name)).collect();
        let keys: Vec<Vec<u8>> = entries.iter().map(|(key, _)| key.clone()).collect();
        let mut entries = entries.into_iter();
        for _ in 0..3 {
            let (key, kept) = entries.next().unwrap();
            cache.insert(&key, kept, now);
        }
        assert!(cache.get(&keys[0], now).is_some(), "a is used again, so b is the oldest");
        let (key, kept) = entries.next().unwrap();
        cache.insert(&key, kept, now);
        assert_eq!(cache.len(), 3);
        assert!(cache.get(&keys[1], now).is_none(), "b was dropped");
        assert!(cache.get(&keys[0], now).is_some());
        assert!(cache.get(&keys[2], now).is_some());
        assert!(cache.get(&keys[3], now).is_some());
        assert_eq!(cache.evictions(), 1);

        // Replacing an entry does not evict another.
        let (key, kept) = cached("a.example");
        cache.insert(&key, kept, now);
        assert_eq!((cache.len(), cache.evictions()), (3, 1));

        // Shrinking keeps the most recently used; order now: a, d, c.
        cache.set_capacity(1);
        assert_eq!(cache.len(), 1);
        assert!(cache.get(&keys[0], now).is_some());
        let (key, kept) = entries.next().unwrap();
        cache.insert(&key, kept, now);
        assert!(cache.get(&keys[0], now).is_none());
        assert!(cache.get(&keys[4], now).is_some());

        assert_eq!(cache.clear(), 1);
        assert_eq!(cache.len(), 0);
        cache.set_capacity(0);
        let (key, kept) = cached("f.example");
        cache.insert(&key, kept, now);
        assert_eq!(cache.len(), 0, "a cache of size zero keeps nothing");
    }
}
