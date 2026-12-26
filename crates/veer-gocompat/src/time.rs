//! Go `time`: [`GoTime`] (time.Time), [`GoDuration`] (time.Duration),
//! locations with Go's `time.Local` rules, RFC 3339 formatting and parsing,
//! and the JSON encodings.
//!
//! Port of time/time.go (Now, Unix, Sub, Add, Equal, IsZero, MarshalJSON,
//! UnmarshalJSON, Duration.String), time/format.go (Format and Parse for
//! the numeric layouts the daemon uses: RFC3339, RFC3339Nano,
//! "2006-01-02", "15:04:05.000", "20060102T150405.000000000Z"),
//! time/format_rfc3339.go, time/zoneinfo.go (lookup, tzset),
//! time/zoneinfo_read.go (TZif) and time/zoneinfo_unix.go (initLocal).

use std::borrow::Cow;
use std::fmt;
use std::sync::{Arc, OnceLock, RwLock};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use crate::json::{DecodeState, EncodeState, Error as JsonError, Marshal, Result as JsonResult, Unmarshal};

// ---- durations -----------------------------------------------------------

/// Go `time.Duration`: nanoseconds as i64. JSON is the integer.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct GoDuration(pub i64);

impl GoDuration {
    pub const NANOSECOND: GoDuration = GoDuration(1);
    pub const MICROSECOND: GoDuration = GoDuration(1_000);
    pub const MILLISECOND: GoDuration = GoDuration(1_000_000);
    pub const SECOND: GoDuration = GoDuration(1_000_000_000);
    pub const MINUTE: GoDuration = GoDuration(60_000_000_000);
    pub const HOUR: GoDuration = GoDuration(3_600_000_000_000);
    pub const MAX: GoDuration = GoDuration(i64::MAX);
    pub const MIN: GoDuration = GoDuration(i64::MIN);

    pub const fn from_nanos(n: i64) -> GoDuration {
        GoDuration(n)
    }

    pub const fn from_millis(ms: i64) -> GoDuration {
        GoDuration(ms.wrapping_mul(1_000_000))
    }

    pub const fn from_secs(s: i64) -> GoDuration {
        GoDuration(s.wrapping_mul(1_000_000_000))
    }

    pub const fn nanoseconds(self) -> i64 {
        self.0
    }

    pub const fn microseconds(self) -> i64 {
        self.0 / 1_000
    }

    pub const fn milliseconds(self) -> i64 {
        self.0 / 1_000_000
    }

    /// Go `Duration.Seconds` (float).
    pub fn seconds(self) -> f64 {
        let sec = self.0 / 1_000_000_000;
        let nsec = self.0 % 1_000_000_000;
        sec as f64 + nsec as f64 / 1e9
    }

    /// Go `Duration.Minutes`.
    pub fn minutes(self) -> f64 {
        let m = self.0 / 60_000_000_000;
        let nsec = self.0 % 60_000_000_000;
        m as f64 + nsec as f64 / 60e9
    }

    /// Go `Duration.Hours`.
    pub fn hours(self) -> f64 {
        let h = self.0 / 3_600_000_000_000;
        let nsec = self.0 % 3_600_000_000_000;
        h as f64 + nsec as f64 / 3600e9
    }

    /// Converts to `std::time::Duration` (negative becomes zero).
    pub fn to_std(self) -> std::time::Duration {
        if self.0 <= 0 {
            std::time::Duration::ZERO
        } else {
            std::time::Duration::from_nanos(self.0 as u64)
        }
    }

    /// From `std::time::Duration`, saturating like Go's int64.
    pub fn from_std(d: std::time::Duration) -> GoDuration {
        GoDuration(i64::try_from(d.as_nanos()).unwrap_or(i64::MAX))
    }

    /// Go `Duration.String`: "1h2m3.5s", "1.5ms", "0s".
    pub fn go_string(self) -> String {
        let mut buf = [0u8; 32];
        let mut w = buf.len();
        let neg = self.0 < 0;
        let mut u = self.0.unsigned_abs();
        if u < 1_000_000_000 {
            let prec;
            w -= 1;
            buf[w] = b's';
            w -= 1;
            if u == 0 {
                buf[w] = b'0';
                return String::from_utf8(buf[w..].to_vec()).expect("ascii");
            } else if u < 1_000 {
                prec = 0;
                buf[w] = b'n';
            } else if u < 1_000_000 {
                prec = 3;
                // U+00B5 MICRO SIGN.
                w -= 1;
                buf[w] = 0xC2;
                buf[w + 1] = 0xB5;
            } else {
                prec = 6;
                buf[w] = b'm';
            }
            let (nw, nu) = fmt_frac(&mut buf[..w], u, prec);
            w = fmt_int(&mut buf[..nw], nu);
        } else {
            w -= 1;
            buf[w] = b's';
            let (nw, nu) = fmt_frac(&mut buf[..w], u, 9);
            u = nu;
            w = fmt_int(&mut buf[..nw], u % 60);
            u /= 60;
            if u > 0 {
                w -= 1;
                buf[w] = b'm';
                w = fmt_int(&mut buf[..w], u % 60);
                u /= 60;
                if u > 0 {
                    w -= 1;
                    buf[w] = b'h';
                    w = fmt_int(&mut buf[..w], u);
                }
            }
        }
        if neg {
            w -= 1;
            buf[w] = b'-';
        }
        String::from_utf8(buf[w..].to_vec()).expect("duration text is UTF-8")
    }
}

fn fmt_frac(buf: &mut [u8], mut v: u64, prec: usize) -> (usize, u64) {
    let mut w = buf.len();
    let mut print = false;
    for _ in 0..prec {
        let digit = v % 10;
        print = print || digit != 0;
        if print {
            w -= 1;
            buf[w] = digit as u8 + b'0';
        }
        v /= 10;
    }
    if print {
        w -= 1;
        buf[w] = b'.';
    }
    (w, v)
}

fn fmt_int(buf: &mut [u8], mut v: u64) -> usize {
    let mut w = buf.len();
    if v == 0 {
        w -= 1;
        buf[w] = b'0';
    } else {
        while v > 0 {
            w -= 1;
            buf[w] = (v % 10) as u8 + b'0';
            v /= 10;
        }
    }
    w
}

impl fmt::Display for GoDuration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.go_string())
    }
}

impl std::ops::Add for GoDuration {
    type Output = GoDuration;
    fn add(self, rhs: GoDuration) -> GoDuration {
        GoDuration(self.0.wrapping_add(rhs.0))
    }
}

impl std::ops::Sub for GoDuration {
    type Output = GoDuration;
    fn sub(self, rhs: GoDuration) -> GoDuration {
        GoDuration(self.0.wrapping_sub(rhs.0))
    }
}

impl std::ops::Mul<i64> for GoDuration {
    type Output = GoDuration;
    fn mul(self, rhs: i64) -> GoDuration {
        GoDuration(self.0.wrapping_mul(rhs))
    }
}

impl std::ops::Div<i64> for GoDuration {
    type Output = GoDuration;
    fn div(self, rhs: i64) -> GoDuration {
        GoDuration(self.0 / rhs)
    }
}

impl std::ops::Neg for GoDuration {
    type Output = GoDuration;
    fn neg(self) -> GoDuration {
        GoDuration(self.0.wrapping_neg())
    }
}

impl Marshal for GoDuration {
    fn marshal_json(&self, e: &mut EncodeState) -> JsonResult<()> {
        self.0.marshal_json(e)
    }
    fn marshal_json_quoted(&self, e: &mut EncodeState) -> JsonResult<()> {
        self.0.marshal_json_quoted(e)
    }
    fn is_empty_value(&self) -> bool {
        self.0 == 0
    }
    fn is_zero_value(&self) -> bool {
        self.0 == 0
    }
}

impl Unmarshal for GoDuration {
    fn unmarshal_json(&mut self, d: &mut DecodeState<'_>) -> JsonResult<()> {
        let decl = d.declared().or(Some("time.Duration"));
        d.with_declared(decl, |d| self.0.unmarshal_json(d))
    }
    fn unmarshal_json_quoted(&mut self, d: &mut DecodeState<'_>, item: &[u8]) -> JsonResult<()> {
        let decl = d.declared().or(Some("time.Duration"));
        d.with_declared(decl, |d| self.0.unmarshal_json_quoted(d, item))
    }
    fn go_type_name() -> Cow<'static, str> {
        Cow::Borrowed("time.Duration")
    }
}

// ---- calendar --------------------------------------------------------------

const SECONDS_PER_DAY: i64 = 86_400;
/// Unix seconds of Go's zero Time (January 1, year 1, 00:00:00 UTC).
const ZERO_UNIX: i64 = -62_135_596_800;

/// Days since 1970-01-01 of a proleptic Gregorian date.
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// (year, month 1-12, day 1-31) of days since 1970-01-01.
fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

fn is_leap(year: i64) -> bool {
    year % 4 == 0 && (year % 100 != 0 || year % 400 == 0)
}

fn days_in(month: i64, year: i64) -> i64 {
    match month {
        2 => {
            if is_leap(year) {
                29
            } else {
                28
            }
        }
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// Go's `daysBefore[m]`: days before month m (1-12) in a non-leap year.
fn days_before(month: i64) -> i64 {
    const DB: [i64; 13] = [0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334, 365];
    DB[(month - 1).clamp(0, 12) as usize]
}

// ---- locations -------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
struct Zone {
    name: String,
    offset: i32,
    is_dst: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ZoneTrans {
    when: i64,
    index: u8,
}

/// Zone data loaded from a TZif file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZoneData {
    name: String,
    zone: Vec<Zone>,
    tx: Vec<ZoneTrans>,
    extend: String,
}

const ALPHA: i64 = i64::MIN;

impl ZoneData {
    /// Go `LoadLocationFromTZData`.
    pub fn from_tzif(name: &str, data: &[u8]) -> Result<ZoneData, String> {
        let bad = || "unknown time zone ".to_string() + name;
        let mut d = DataIo { p: data, error: false };
        if d.read(4) != b"TZif" {
            return Err(bad());
        }
        let p = d.read(16);
        if p.len() != 16 {
            return Err(bad());
        }
        let version = match p[0] {
            0 => 1,
            b'2' => 2,
            b'3' => 3,
            _ => return Err(bad()),
        };
        let mut n = [0usize; 6];
        for v in n.iter_mut() {
            *v = d.big4().ok_or_else(bad)? as usize;
        }
        // NUTCLocal, NStdWall, NLeap, NTime, NZone, NChar
        let mut is64 = false;
        if version > 1 {
            let skip = n[3] * 4 + n[3] + n[4] * 6 + n[5] + n[2] * 8 + n[1] + n[0] + 4 + 16;
            d.read(skip);
            is64 = true;
            for v in n.iter_mut() {
                *v = d.big4().ok_or_else(bad)? as usize;
            }
        }
        let size = if is64 { 8 } else { 4 };
        let mut txtimes = DataIo { p: d.read(n[3] * size), error: false };
        let txzones = d.read(n[3]).to_vec();
        let mut zonedata = DataIo { p: d.read(n[4] * 6), error: false };
        let abbrev = d.read(n[5]).to_vec();
        d.read(n[2] * (size + 4));
        d.read(n[1]);
        d.read(n[0]);
        if d.error {
            return Err(bad());
        }
        let rest = d.p;
        let extend = if rest.len() > 2 && rest[0] == b'\n' && rest[rest.len() - 1] == b'\n' {
            String::from_utf8_lossy(&rest[1..rest.len() - 1]).into_owned()
        } else {
            String::new()
        };
        if n[4] == 0 {
            return Err(bad());
        }
        let mut zones = Vec::with_capacity(n[4]);
        for _ in 0..n[4] {
            let off = zonedata.big4().ok_or_else(bad)?;
            let isdst = zonedata.byte().ok_or_else(bad)?;
            let idx = zonedata.byte().ok_or_else(bad)? as usize;
            if idx >= abbrev.len() {
                return Err(bad());
            }
            let end = abbrev[idx..].iter().position(|&c| c == 0).map(|p| idx + p).unwrap_or(abbrev.len());
            zones.push(Zone {
                name: String::from_utf8_lossy(&abbrev[idx..end]).into_owned(),
                offset: off as i32,
                is_dst: isdst != 0,
            });
        }
        let mut tx = Vec::with_capacity(n[3]);
        for i in 0..n[3] {
            let when = if is64 {
                txtimes.big8().ok_or_else(bad)? as i64
            } else {
                txtimes.big4().ok_or_else(bad)? as i32 as i64
            };
            let index = txzones[i];
            if index as usize >= zones.len() {
                return Err(bad());
            }
            tx.push(ZoneTrans { when, index });
        }
        if tx.is_empty() {
            tx.push(ZoneTrans { when: ALPHA, index: 0 });
        }
        Ok(ZoneData { name: name.to_string(), zone: zones, tx, extend })
    }

    fn lookup_first_zone(&self) -> usize {
        if !self.tx.iter().any(|t| t.index == 0) {
            return 0;
        }
        if !self.tx.is_empty() && self.zone[self.tx[0].index as usize].is_dst {
            let mut zi = self.tx[0].index as isize - 1;
            while zi >= 0 {
                if !self.zone[zi as usize].is_dst {
                    return zi as usize;
                }
                zi -= 1;
            }
        }
        self.zone.iter().position(|z| !z.is_dst).unwrap_or(0)
    }

    /// Go `Location.lookup`: (name, offset, isDST).
    fn lookup(&self, sec: i64) -> (String, i32, bool) {
        if self.zone.is_empty() {
            return ("UTC".to_string(), 0, false);
        }
        if self.tx.is_empty() || sec < self.tx[0].when {
            let z = &self.zone[self.lookup_first_zone()];
            return (z.name.clone(), z.offset, z.is_dst);
        }
        let tx = &self.tx;
        let mut lo = 0;
        let mut hi = tx.len();
        while hi - lo > 1 {
            let m = (lo + hi) / 2;
            if sec < tx[m].when {
                hi = m;
            } else {
                lo = m;
            }
        }
        let z = &self.zone[tx[lo].index as usize];
        let start = tx[lo].when;
        if lo == tx.len() - 1 && !self.extend.is_empty() {
            if let Some((name, offset, is_dst)) = tzset(&self.extend, start, sec) {
                return (name, offset, is_dst);
            }
        }
        (z.name.clone(), z.offset, z.is_dst)
    }
}

struct DataIo<'a> {
    p: &'a [u8],
    error: bool,
}

impl<'a> DataIo<'a> {
    fn read(&mut self, n: usize) -> &'a [u8] {
        if self.p.len() < n {
            self.p = &[];
            self.error = true;
            return &[];
        }
        let (a, b) = self.p.split_at(n);
        self.p = b;
        a
    }
    fn big4(&mut self) -> Option<u32> {
        let p = self.read(4);
        if p.len() < 4 {
            self.error = true;
            return None;
        }
        Some(u32::from_be_bytes([p[0], p[1], p[2], p[3]]))
    }
    fn big8(&mut self) -> Option<u64> {
        let n1 = self.big4()?;
        let n2 = self.big4()?;
        Some((n1 as u64) << 32 | n2 as u64)
    }
    fn byte(&mut self) -> Option<u8> {
        let p = self.read(1);
        if p.is_empty() {
            self.error = true;
            return None;
        }
        Some(p[0])
    }
}

fn tzset_name(s: &str) -> Option<(&str, &str)> {
    if s.is_empty() {
        return None;
    }
    if !s.starts_with('<') {
        for (i, r) in s.char_indices() {
            if matches!(r, '0'..='9' | ',' | '-' | '+') {
                if i < 3 {
                    return None;
                }
                return Some((&s[..i], &s[i..]));
            }
        }
        if s.len() < 3 {
            return None;
        }
        Some((s, ""))
    } else {
        let i = s.find('>')?;
        Some((&s[1..i], &s[i + 1..]))
    }
}

fn tzset_num(s: &str, min: i64, max: i64) -> Option<(i64, &str)> {
    if s.is_empty() {
        return None;
    }
    let mut num: i64 = 0;
    for (i, r) in s.char_indices() {
        if !r.is_ascii_digit() {
            if i == 0 || num < min {
                return None;
            }
            return Some((num, &s[i..]));
        }
        num = num * 10 + (r as i64 - '0' as i64);
        if num > max {
            return None;
        }
    }
    if num < min {
        return None;
    }
    Some((num, ""))
}

fn tzset_offset(s: &str) -> Option<(i64, &str)> {
    if s.is_empty() {
        return None;
    }
    let (neg, s) = match s.as_bytes()[0] {
        b'+' => (false, &s[1..]),
        b'-' => (true, &s[1..]),
        _ => (false, s),
    };
    let (hours, s) = tzset_num(s, 0, 24 * 7)?;
    let mut off = hours * 3600;
    if s.is_empty() || !s.starts_with(':') {
        return Some((if neg { -off } else { off }, s));
    }
    let (mins, s) = tzset_num(&s[1..], 0, 59)?;
    off += mins * 60;
    if s.is_empty() || !s.starts_with(':') {
        return Some((if neg { -off } else { off }, s));
    }
    let (secs, s) = tzset_num(&s[1..], 0, 59)?;
    off += secs;
    Some((if neg { -off } else { off }, s))
}

#[derive(Debug, Clone, Copy)]
enum RuleKind {
    Julian,
    Doy,
    MonthWeekDay,
}

#[derive(Debug, Clone, Copy)]
struct Rule {
    kind: RuleKind,
    day: i64,
    week: i64,
    mon: i64,
    time: i64,
}

fn tzset_rule(s: &str) -> Option<(Rule, &str)> {
    if s.is_empty() {
        return None;
    }
    let mut r = Rule { kind: RuleKind::Doy, day: 0, week: 0, mon: 0, time: 0 };
    let mut s = s;
    if let Some(rest) = s.strip_prefix('J') {
        let (jday, rest) = tzset_num(rest, 1, 365)?;
        r.kind = RuleKind::Julian;
        r.day = jday;
        s = rest;
    } else if let Some(rest) = s.strip_prefix('M') {
        let (mon, rest) = tzset_num(rest, 1, 12)?;
        let rest = rest.strip_prefix('.')?;
        let (week, rest) = tzset_num(rest, 1, 5)?;
        let rest = rest.strip_prefix('.')?;
        let (day, rest) = tzset_num(rest, 0, 6)?;
        r.kind = RuleKind::MonthWeekDay;
        r.day = day;
        r.week = week;
        r.mon = mon;
        s = rest;
    } else {
        let (day, rest) = tzset_num(s, 0, 365)?;
        r.kind = RuleKind::Doy;
        r.day = day;
        s = rest;
    }
    if s.is_empty() || !s.starts_with('/') {
        r.time = 2 * 3600;
        return Some((r, s));
    }
    let (offset, rest) = tzset_offset(&s[1..])?;
    r.time = offset;
    Some((r, rest))
}

fn tzrule_time(year: i64, r: Rule, off: i64) -> i64 {
    let s = match r.kind {
        RuleKind::Julian => {
            let mut s = (r.day - 1) * SECONDS_PER_DAY;
            if is_leap(year) && r.day >= 60 {
                s += SECONDS_PER_DAY;
            }
            s
        }
        RuleKind::Doy => r.day * SECONDS_PER_DAY,
        RuleKind::MonthWeekDay => {
            let m1 = (r.mon + 9) % 12 + 1;
            let mut yy0 = year;
            if r.mon <= 2 {
                yy0 -= 1;
            }
            let yy1 = yy0 / 100;
            let yy2 = yy0 % 100;
            let mut dow = ((26 * m1 - 2) / 10 + 1 + yy2 + yy2 / 4 + yy1 / 4 - 2 * yy1) % 7;
            if dow < 0 {
                dow += 7;
            }
            let mut d = r.day - dow;
            if d < 0 {
                d += 7;
            }
            for _ in 1..r.week {
                if d + 7 >= days_in(r.mon, year) {
                    break;
                }
                d += 7;
            }
            d += days_before(r.mon);
            if is_leap(year) && r.mon > 2 {
                d += 1;
            }
            d * SECONDS_PER_DAY
        }
    };
    s + r.time - off
}

/// Go `tzset`: the zone for `sec` from a POSIX TZ rule string.
fn tzset(s: &str, _last_tx_sec: i64, sec: i64) -> Option<(String, i32, bool)> {
    let (std_name, s) = tzset_name(s)?;
    let (std_offset, s) = tzset_offset(s)?;
    let std_offset = -std_offset;
    if s.is_empty() || s.starts_with(',') {
        return Some((std_name.to_string(), std_offset as i32, false));
    }
    let (dst_name, s) = tzset_name(s)?;
    let (dst_offset, s) = if s.is_empty() || s.starts_with(',') {
        (std_offset + 3600, s)
    } else {
        let (o, s) = tzset_offset(s)?;
        (-o, s)
    };
    let s = if s.is_empty() { ",M3.2.0,M11.1.0" } else { s };
    if !s.starts_with(',') && !s.starts_with(';') {
        return None;
    }
    let s = &s[1..];
    let (start_rule, s) = tzset_rule(s)?;
    let s = s.strip_prefix(',')?;
    let (end_rule, s) = tzset_rule(s)?;
    if !s.is_empty() {
        return None;
    }
    let days = sec.div_euclid(SECONDS_PER_DAY);
    let (year, _, _) = civil_from_days(days);
    let yday = days - days_from_civil(year, 1, 1) + 1;
    let ysec = (yday - 1) * SECONDS_PER_DAY + sec % SECONDS_PER_DAY;
    let mut start_sec = tzrule_time(year, start_rule, std_offset);
    let mut end_sec = tzrule_time(year, end_rule, dst_offset);
    let (mut std_name, mut dst_name) = (std_name, dst_name);
    let (mut std_off, mut dst_off) = (std_offset, dst_offset);
    let (mut dst_is_dst, mut std_is_dst) = (true, false);
    if end_sec < start_sec {
        std::mem::swap(&mut start_sec, &mut end_sec);
        std::mem::swap(&mut std_name, &mut dst_name);
        std::mem::swap(&mut std_off, &mut dst_off);
        std::mem::swap(&mut std_is_dst, &mut dst_is_dst);
    }
    if ysec < start_sec || ysec >= end_sec {
        Some((std_name.to_string(), std_off as i32, std_is_dst))
    } else {
        Some((dst_name.to_string(), dst_off as i32, dst_is_dst))
    }
}

/// A Go `*time.Location`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Location {
    /// `time.UTC`.
    Utc,
    /// `time.Local` (TZ or /etc/localtime, see [`set_local_zone`]).
    Local,
    /// `time.FixedZone(name, offset)`.
    Fixed { name: Arc<str>, offset: i32 },
    /// A location loaded from TZif data.
    Zone(Arc<ZoneData>),
}

impl Location {
    /// `time.FixedZone`.
    pub fn fixed(name: &str, offset: i32) -> Location {
        Location::Fixed { name: Arc::from(name), offset }
    }

    /// Go `Location.lookup(sec)`: (zone abbreviation, offset seconds).
    pub fn lookup(&self, unix_sec: i64) -> (String, i32) {
        match self {
            Location::Utc => ("UTC".to_string(), 0),
            Location::Fixed { name, offset } => (name.to_string(), *offset),
            Location::Zone(z) => {
                let (n, o, _) = z.lookup(unix_sec);
                (n, o)
            }
            Location::Local => match local_zone() {
                Some(z) => {
                    let (n, o, _) = z.lookup(unix_sec);
                    (n, o)
                }
                None => ("UTC".to_string(), 0),
            },
        }
    }

    /// Go `Location.String()`.
    pub fn name(&self) -> String {
        match self {
            Location::Utc => "UTC".to_string(),
            Location::Local => local_name(),
            Location::Fixed { name, .. } => name.to_string(),
            Location::Zone(z) => z.name.clone(),
        }
    }
}

struct LocalState {
    zone: Option<Arc<ZoneData>>,
    name: String,
}

static LOCAL: OnceLock<RwLock<LocalState>> = OnceLock::new();

fn local_state() -> &'static RwLock<LocalState> {
    LOCAL.get_or_init(|| RwLock::new(init_local()))
}

/// Go `initLocal` (zoneinfo_unix.go). On non-Linux hosts the local zone is
/// UTC unless TZ names a readable zone file.
fn init_local() -> LocalState {
    let utc = LocalState { zone: None, name: "UTC".to_string() };
    let load = |path: &str, name: &str| -> Option<Arc<ZoneData>> {
        let data = std::fs::read(path).ok()?;
        ZoneData::from_tzif(name, &data).ok().map(Arc::new)
    };
    match std::env::var_os("TZ") {
        None => {
            if cfg!(unix) {
                if let Some(z) = load("/etc/localtime", "Local") {
                    return LocalState { zone: Some(z), name: "Local".to_string() };
                }
            }
            utc
        }
        Some(tz) => {
            let tz = tz.to_string_lossy().into_owned();
            if tz.is_empty() {
                return utc;
            }
            let tz = tz.strip_prefix(':').unwrap_or(&tz).to_string();
            if tz.starts_with('/') {
                if let Some(z) = load(&tz, &tz) {
                    let name = if tz == "/etc/localtime" { "Local".to_string() } else { tz.clone() };
                    return LocalState { zone: Some(z), name };
                }
            } else if !tz.is_empty() && tz != "UTC" {
                for dir in ["/usr/share/zoneinfo/", "/usr/share/lib/zoneinfo/", "/usr/lib/locale/TZ/", "/etc/zoneinfo"] {
                    let path = format!("{dir}{tz}");
                    if let Some(z) = load(&path, &tz) {
                        return LocalState { zone: Some(z), name: tz };
                    }
                }
            }
            utc
        }
    }
}

fn local_zone() -> Option<Arc<ZoneData>> {
    local_state().read().unwrap_or_else(|e| e.into_inner()).zone.clone()
}

fn local_name() -> String {
    local_state().read().unwrap_or_else(|e| e.into_inner()).name.clone()
}

/// Replaces the zone `time.Local` resolves to (tests, or hosts where the
/// zone comes from elsewhere). `None` means UTC.
pub fn set_local_zone(zone: Option<ZoneData>, name: &str) {
    let mut st = local_state().write().unwrap_or_else(|e| e.into_inner());
    st.zone = zone.map(Arc::new);
    st.name = name.to_string();
}

// ---- time ----------------------------------------------------------------

/// Go `time.Time`: an instant with nanosecond precision, a location, and
/// (from [`GoTime::now`]) a monotonic reading used by `sub`/`since`.
///
/// `==` compares the instant and the location like Go's `==` on times
/// without monotonic readings; use [`GoTime::equal`] for Go's `Equal`.
#[derive(Clone)]
pub struct GoTime {
    sec: i64,
    nsec: u32,
    loc: Location,
    mono: Option<Instant>,
}

impl Default for GoTime {
    /// The zero Time (January 1, year 1, 00:00:00 UTC).
    fn default() -> GoTime {
        GoTime { sec: ZERO_UNIX, nsec: 0, loc: Location::Utc, mono: None }
    }
}

impl PartialEq for GoTime {
    fn eq(&self, other: &GoTime) -> bool {
        self.sec == other.sec && self.nsec == other.nsec && self.loc == other.loc
    }
}

impl Eq for GoTime {}

impl fmt::Debug for GoTime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "GoTime({})", self.format_rfc3339_nano())
    }
}

/// Go `time.ParseError`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseError {
    pub layout: String,
    pub value: String,
    pub layout_elem: String,
    pub value_elem: String,
    pub message: String,
}

/// time's own `quote` (non-ASCII and control bytes as `\xNN`).
fn time_quote(s: &str) -> String {
    const LOWERHEX: &[u8; 16] = b"0123456789abcdef";
    let mut buf = String::with_capacity(s.len() + 2);
    buf.push('"');
    for c in s.chars() {
        if (c as u32) >= 0x80 || (c as u32) < 0x20 {
            let mut tmp = [0u8; 4];
            for b in c.encode_utf8(&mut tmp).bytes() {
                buf.push_str("\\x");
                buf.push(LOWERHEX[(b >> 4) as usize] as char);
                buf.push(LOWERHEX[(b & 0xF) as usize] as char);
            }
        } else {
            if c == '"' || c == '\\' {
                buf.push('\\');
            }
            buf.push(c);
        }
    }
    buf.push('"');
    buf
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.message.is_empty() {
            write!(
                f,
                "parsing time {} as {}: cannot parse {} as {}",
                time_quote(&self.value),
                time_quote(&self.layout),
                time_quote(&self.value_elem),
                time_quote(&self.layout_elem)
            )
        } else {
            write!(f, "parsing time {}{}", time_quote(&self.value), self.message)
        }
    }
}

impl std::error::Error for ParseError {}

/// `time.RFC3339`.
pub const RFC3339: &str = "2006-01-02T15:04:05Z07:00";
/// `time.RFC3339Nano`.
pub const RFC3339_NANO: &str = "2006-01-02T15:04:05.999999999Z07:00";

impl GoTime {
    /// `time.Now()` (local location, with a monotonic reading).
    pub fn now() -> GoTime {
        let mono = Instant::now();
        let d = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
        GoTime { sec: d.as_secs() as i64, nsec: d.subsec_nanos(), loc: Location::Local, mono: Some(mono) }
    }

    /// `time.Unix(sec, nsec)` (local location).
    pub fn unix(sec: i64, nsec: i64) -> GoTime {
        let mut sec = sec;
        let mut nsec = nsec;
        if !(0..1_000_000_000).contains(&nsec) {
            let n = nsec / 1_000_000_000;
            sec += n;
            nsec -= n * 1_000_000_000;
            if nsec < 0 {
                nsec += 1_000_000_000;
                sec -= 1;
            }
        }
        GoTime { sec, nsec: nsec as u32, loc: Location::Local, mono: None }
    }

    /// `time.UnixMilli(ms)`.
    pub fn unix_milli_time(ms: i64) -> GoTime {
        GoTime::unix(ms.div_euclid(1000), ms.rem_euclid(1000) * 1_000_000)
    }

    /// `time.Date(year, month, day, hour, min, sec, nsec, loc)` (values
    /// outside their ranges are normalized like Go).
    #[allow(clippy::too_many_arguments)]
    pub fn date(year: i64, month: i64, day: i64, hour: i64, min: i64, sec: i64, nsec: i64, loc: Location) -> GoTime {
        // Normalize month and nanoseconds first, like Go.
        let mut m = month - 1;
        let mut year = year;
        year += m.div_euclid(12);
        m = m.rem_euclid(12);
        let mut sec = sec + nsec.div_euclid(1_000_000_000);
        let nsec = nsec.rem_euclid(1_000_000_000);
        sec += min * 60 + hour * 3600;
        let days = days_from_civil(year, m + 1, 1) + (day - 1);
        let local = days * SECONDS_PER_DAY + sec;
        let unix = match &loc {
            Location::Utc => local,
            Location::Fixed { offset, .. } => local - *offset as i64,
            _ => {
                // Go: look up the offset at local - offset, then adjust
                // once if the guess lands in another zone period.
                let (_, offset) = loc.lookup(local);
                let mut unix = local - offset as i64;
                let (_, offset2) = loc.lookup(unix);
                if offset2 != offset {
                    unix = local - offset2 as i64;
                }
                unix
            }
        };
        GoTime { sec: unix, nsec: nsec as u32, loc, mono: None }
    }

    /// `t.IsZero()`.
    pub fn is_zero(&self) -> bool {
        self.sec == ZERO_UNIX && self.nsec == 0
    }

    pub fn location(&self) -> &Location {
        &self.loc
    }

    /// `t.UTC()` (drops the monotonic reading).
    pub fn utc(&self) -> GoTime {
        GoTime { sec: self.sec, nsec: self.nsec, loc: Location::Utc, mono: None }
    }

    /// `t.Local()`.
    pub fn local(&self) -> GoTime {
        GoTime { sec: self.sec, nsec: self.nsec, loc: Location::Local, mono: None }
    }

    /// `t.In(loc)`.
    pub fn in_location(&self, loc: Location) -> GoTime {
        GoTime { sec: self.sec, nsec: self.nsec, loc, mono: None }
    }

    /// `t.Round(0)`: strips the monotonic reading.
    pub fn strip_monotonic(&self) -> GoTime {
        GoTime { mono: None, ..self.clone() }
    }

    /// `t.Unix()`.
    pub fn unix_sec(&self) -> i64 {
        self.sec
    }

    /// `t.UnixMilli()`.
    pub fn unix_milli(&self) -> i64 {
        self.sec.wrapping_mul(1000).wrapping_add(self.nsec as i64 / 1_000_000)
    }

    /// `t.UnixMicro()`.
    pub fn unix_micro(&self) -> i64 {
        self.sec.wrapping_mul(1_000_000).wrapping_add(self.nsec as i64 / 1_000)
    }

    /// `t.UnixNano()`.
    pub fn unix_nano(&self) -> i64 {
        self.sec.wrapping_mul(1_000_000_000).wrapping_add(self.nsec as i64)
    }

    /// `t.Nanosecond()`.
    pub fn nanosecond(&self) -> u32 {
        self.nsec
    }

    /// Zone abbreviation and offset (`t.Zone()`).
    pub fn zone(&self) -> (String, i32) {
        self.loc.lookup(self.sec)
    }

    /// Local wall-clock fields: (year, month, day, hour, min, sec).
    pub fn fields(&self) -> (i64, i64, i64, i64, i64, i64) {
        let (_, offset) = self.zone();
        let local = self.sec + offset as i64;
        let days = local.div_euclid(SECONDS_PER_DAY);
        let secs = local.rem_euclid(SECONDS_PER_DAY);
        let (y, m, d) = civil_from_days(days);
        (y, m, d, secs / 3600, secs % 3600 / 60, secs % 60)
    }

    pub fn year(&self) -> i64 {
        self.fields().0
    }

    /// `t.Add(d)` (keeps the monotonic reading).
    pub fn add(&self, d: GoDuration) -> GoTime {
        let mut dsec = d.0 / 1_000_000_000;
        let mut nsec = self.nsec as i64 + d.0 % 1_000_000_000;
        if nsec >= 1_000_000_000 {
            dsec += 1;
            nsec -= 1_000_000_000;
        } else if nsec < 0 {
            dsec -= 1;
            nsec += 1_000_000_000;
        }
        let mono = self.mono.and_then(|m| {
            if d.0 >= 0 {
                m.checked_add(std::time::Duration::from_nanos(d.0 as u64))
            } else {
                m.checked_sub(std::time::Duration::from_nanos(d.0.unsigned_abs()))
            }
        });
        GoTime { sec: self.sec.wrapping_add(dsec), nsec: nsec as u32, loc: self.loc.clone(), mono }
    }

    /// `t.Sub(u)`: monotonic when both have readings, else wall clock,
    /// saturating like Go.
    pub fn sub(&self, u: &GoTime) -> GoDuration {
        if let (Some(a), Some(b)) = (self.mono, u.mono) {
            return if a >= b {
                GoDuration::from_std(a - b)
            } else {
                let d = GoDuration::from_std(b - a);
                if d.0 == i64::MAX {
                    GoDuration::MIN
                } else {
                    GoDuration(-d.0)
                }
            };
        }
        let ds = (self.sec as i128 - u.sec as i128) * 1_000_000_000 + (self.nsec as i128 - u.nsec as i128);
        GoDuration(ds.clamp(i64::MIN as i128, i64::MAX as i128) as i64)
    }

    /// `time.Since(t)`.
    pub fn since(t: &GoTime) -> GoDuration {
        GoTime::now().sub(t)
    }

    /// `time.Until(t)`.
    pub fn until(t: &GoTime) -> GoDuration {
        t.sub(&GoTime::now())
    }

    /// `t.Equal(u)`: same instant.
    pub fn equal(&self, u: &GoTime) -> bool {
        self.sec == u.sec && self.nsec == u.nsec
    }

    /// `t.Before(u)`.
    pub fn before(&self, u: &GoTime) -> bool {
        if let (Some(a), Some(b)) = (self.mono, u.mono) {
            return a < b;
        }
        (self.sec, self.nsec) < (u.sec, u.nsec)
    }

    /// `t.After(u)`.
    pub fn after(&self, u: &GoTime) -> bool {
        if let (Some(a), Some(b)) = (self.mono, u.mono) {
            return a > b;
        }
        (self.sec, self.nsec) > (u.sec, u.nsec)
    }

    /// `t.Compare(u)`.
    pub fn compare(&self, u: &GoTime) -> std::cmp::Ordering {
        if let (Some(a), Some(b)) = (self.mono, u.mono) {
            return a.cmp(&b);
        }
        (self.sec, self.nsec).cmp(&(u.sec, u.nsec))
    }

    /// Go `appendFormatRFC3339`.
    fn append_rfc3339(&self, b: &mut Vec<u8>, nanos: bool) {
        let (_, offset) = self.zone();
        let (y, m, d, hh, mm, ss) = self.fields();
        append_int(b, y, 4);
        b.push(b'-');
        append_int(b, m, 2);
        b.push(b'-');
        append_int(b, d, 2);
        b.push(b'T');
        append_int(b, hh, 2);
        b.push(b':');
        append_int(b, mm, 2);
        b.push(b':');
        append_int(b, ss, 2);
        if nanos {
            append_nano(b, self.nsec as i64, 9, true, b'.');
        }
        if offset == 0 {
            b.push(b'Z');
            return;
        }
        let mut zone = offset / 60;
        if zone < 0 {
            b.push(b'-');
            zone = -zone;
        } else {
            b.push(b'+');
        }
        append_int(b, (zone / 60) as i64, 2);
        b.push(b':');
        append_int(b, (zone % 60) as i64, 2);
    }

    /// `t.Format(time.RFC3339)`.
    pub fn format_rfc3339(&self) -> String {
        let mut b = Vec::with_capacity(25);
        self.append_rfc3339(&mut b, false);
        String::from_utf8(b).expect("ascii")
    }

    /// `t.Format(time.RFC3339Nano)`.
    pub fn format_rfc3339_nano(&self) -> String {
        let mut b = Vec::with_capacity(35);
        self.append_rfc3339(&mut b, true);
        String::from_utf8(b).expect("ascii")
    }

    /// `t.Format(layout)` for numeric layouts (year, month, day, hour,
    /// minute, second, fractions, numeric zones); other text is literal.
    pub fn format(&self, layout: &str) -> String {
        if layout == RFC3339 {
            return self.format_rfc3339();
        }
        if layout == RFC3339_NANO {
            return self.format_rfc3339_nano();
        }
        let (_, offset) = self.zone();
        let (y, m, d, hh, mm, ss) = self.fields();
        let mut b = Vec::with_capacity(layout.len() + 10);
        let mut layout = layout;
        loop {
            let (prefix, std, suffix) = next_std_chunk(layout);
            b.extend_from_slice(prefix.as_bytes());
            let Some(std) = std else { break };
            layout = suffix;
            match std {
                Std::LongYear => append_int(&mut b, y, 4),
                Std::Year => append_int(&mut b, y.rem_euclid(100), 2),
                Std::ZeroMonth => append_int(&mut b, m, 2),
                Std::NumMonth => append_int(&mut b, m, 0),
                Std::ZeroDay => append_int(&mut b, d, 2),
                Std::Day => append_int(&mut b, d, 0),
                Std::Hour => append_int(&mut b, hh, 2),
                Std::Hour12 => append_int(&mut b, if hh % 12 == 0 { 12 } else { hh % 12 }, 0),
                Std::ZeroHour12 => append_int(&mut b, if hh % 12 == 0 { 12 } else { hh % 12 }, 2),
                Std::ZeroMinute => append_int(&mut b, mm, 2),
                Std::Minute => append_int(&mut b, mm, 0),
                Std::ZeroSecond => append_int(&mut b, ss, 2),
                Std::Second => append_int(&mut b, ss, 0),
                Std::Frac { digits, trim, sep } => append_nano(&mut b, self.nsec as i64, digits, trim, sep),
                Std::Tz { iso, colon, short, seconds } => {
                    if iso && offset == 0 {
                        b.push(b'Z');
                        continue;
                    }
                    let mut zone = offset / 60;
                    let mut absoffset = offset;
                    if zone < 0 {
                        b.push(b'-');
                        zone = -zone;
                        absoffset = -absoffset;
                    } else {
                        b.push(b'+');
                    }
                    append_int(&mut b, (zone / 60) as i64, 2);
                    if colon {
                        b.push(b':');
                    }
                    if !short {
                        append_int(&mut b, (zone % 60) as i64, 2);
                    }
                    if seconds {
                        if colon {
                            b.push(b':');
                        }
                        append_int(&mut b, (absoffset % 60) as i64, 2);
                    }
                }
            }
        }
        String::from_utf8(b).expect("format output is UTF-8")
    }

    /// `time.Parse(layout, value)` for the layouts [`GoTime::format`]
    /// supports.
    pub fn parse(layout: &str, value: &str) -> Result<GoTime, ParseError> {
        if layout == RFC3339 || layout == RFC3339_NANO {
            if let Some(t) = parse_rfc3339(value.as_bytes()) {
                return Ok(t);
            }
        }
        parse_layout(layout, value)
    }
}

fn append_int(b: &mut Vec<u8>, x: i64, width: usize) {
    let mut u = x.unsigned_abs();
    if x < 0 {
        b.push(b'-');
    }
    let mut digits = Vec::with_capacity(20);
    if u == 0 {
        digits.push(b'0');
    }
    while u > 0 {
        digits.push(b'0' + (u % 10) as u8);
        u /= 10;
    }
    for _ in digits.len()..width {
        b.push(b'0');
    }
    digits.reverse();
    b.extend_from_slice(&digits);
}

/// Go `appendNano`.
fn append_nano(b: &mut Vec<u8>, nanosec: i64, n: usize, trim: bool, dot: u8) {
    if trim && (n == 0 || nanosec == 0) {
        return;
    }
    b.push(dot);
    let start = b.len();
    append_int(b, nanosec, 9);
    if n < 9 {
        b.truncate(start + n);
    }
    if trim {
        while b.last() == Some(&b'0') {
            b.pop();
        }
        if b.last() == Some(&dot) {
            b.pop();
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Std {
    LongYear,
    Year,
    ZeroMonth,
    NumMonth,
    ZeroDay,
    Day,
    Hour,
    Hour12,
    ZeroHour12,
    ZeroMinute,
    Minute,
    ZeroSecond,
    Second,
    Frac { digits: usize, trim: bool, sep: u8 },
    Tz { iso: bool, colon: bool, short: bool, seconds: bool },
}

/// Go `nextStdChunk`, for the numeric elements.
fn next_std_chunk(layout: &str) -> (&str, Option<Std>, &str) {
    let b = layout.as_bytes();
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        let rest = &layout[i..];
        match c {
            b'0' => {
                if b.len() >= i + 2 && (b'1'..=b'6').contains(&b[i + 1]) {
                    let std = match b[i + 1] {
                        b'1' => Std::ZeroMonth,
                        b'2' => Std::ZeroDay,
                        b'3' => Std::ZeroHour12,
                        b'4' => Std::ZeroMinute,
                        b'5' => Std::ZeroSecond,
                        _ => Std::Year,
                    };
                    return (&layout[..i], Some(std), &layout[i + 2..]);
                }
            }
            b'1' => {
                if b.len() >= i + 2 && b[i + 1] == b'5' {
                    return (&layout[..i], Some(Std::Hour), &layout[i + 2..]);
                }
                return (&layout[..i], Some(Std::NumMonth), &layout[i + 1..]);
            }
            b'2' => {
                if rest.starts_with("2006") {
                    return (&layout[..i], Some(Std::LongYear), &layout[i + 4..]);
                }
                return (&layout[..i], Some(Std::Day), &layout[i + 1..]);
            }
            b'3' => return (&layout[..i], Some(Std::Hour12), &layout[i + 1..]),
            b'4' => return (&layout[..i], Some(Std::Minute), &layout[i + 1..]),
            b'5' => return (&layout[..i], Some(Std::Second), &layout[i + 1..]),
            b'Z' | b'-' => {
                let iso = c == b'Z';
                for (pat, colon, short, seconds) in [
                    ("070000", false, false, true),
                    ("07:00:00", true, false, true),
                    ("0700", false, false, false),
                    ("07:00", true, false, false),
                    ("07", false, true, false),
                ] {
                    if rest[1..].starts_with(pat) {
                        return (
                            &layout[..i],
                            Some(Std::Tz { iso, colon, short, seconds }),
                            &layout[i + 1 + pat.len()..],
                        );
                    }
                }
            }
            b'.' | b',' => {
                if i + 1 < b.len() && (b[i + 1] == b'0' || b[i + 1] == b'9') {
                    let ch = b[i + 1];
                    let mut j = i + 1;
                    while j < b.len() && b[j] == ch {
                        j += 1;
                    }
                    if !(j < b.len() && b[j].is_ascii_digit()) {
                        return (
                            &layout[..i],
                            Some(Std::Frac { digits: j - (i + 1), trim: ch == b'9', sep: c }),
                            &layout[j..],
                        );
                    }
                }
            }
            _ => {}
        }
        i += 1;
    }
    (layout, None, "")
}

fn std_text(layout_before: &str, layout_after: &str) -> String {
    layout_before[..layout_before.len() - layout_after.len()].to_string()
}

fn is_digit(s: &[u8], i: usize) -> bool {
    i < s.len() && s[i].is_ascii_digit()
}

/// Go `getnum`.
fn getnum(s: &str, fixed: bool) -> Option<(i64, &str)> {
    let b = s.as_bytes();
    if !is_digit(b, 0) {
        return None;
    }
    if !is_digit(b, 1) {
        if fixed {
            return None;
        }
        return Some(((b[0] - b'0') as i64, &s[1..]));
    }
    Some((((b[0] - b'0') as i64) * 10 + (b[1] - b'0') as i64, &s[2..]))
}

fn cutspace(s: &str) -> &str {
    s.trim_start_matches(' ')
}

/// Go `skip`.
fn skip<'a>(value: &'a str, prefix: &str) -> Result<&'a str, &'a str> {
    let mut value = value;
    let mut prefix = prefix;
    while !prefix.is_empty() {
        if prefix.starts_with(' ') {
            if !value.is_empty() && !value.starts_with(' ') {
                return Err(value);
            }
            prefix = cutspace(prefix);
            value = cutspace(value);
            continue;
        }
        if value.is_empty() || value.as_bytes()[0] != prefix.as_bytes()[0] {
            return Err(value);
        }
        prefix = &prefix[1..];
        value = &value[1..];
    }
    Ok(value)
}

/// Go `atoi` (time package): optional sign, digits only.
fn time_atoi(s: &str) -> Option<i64> {
    let (neg, s) = match s.as_bytes().first() {
        Some(b'-') => (true, &s[1..]),
        Some(b'+') => (false, &s[1..]),
        _ => (false, s),
    };
    let mut x: u64 = 0;
    let mut i = 0;
    let b = s.as_bytes();
    while i < b.len() && b[i].is_ascii_digit() {
        if x > (1u64 << 63) / 10 {
            return None;
        }
        x = x * 10 + (b[i] - b'0') as u64;
        if x > 1u64 << 63 {
            return None;
        }
        i += 1;
    }
    if i < b.len() {
        return None;
    }
    let v = x as i64;
    Some(if neg { v.wrapping_neg() } else { v })
}

/// Go `parseNanoseconds`: Ok(nsec) or Err(range error text) / None (bad).
fn parse_nanoseconds(value: &str, nbytes: usize) -> Result<i64, Option<&'static str>> {
    let b = value.as_bytes();
    if b[0] != b'.' && b[0] != b',' {
        return Err(None);
    }
    let nbytes = nbytes.min(10);
    let ns = value.get(1..nbytes).and_then(time_atoi).ok_or(None)?;
    if ns < 0 {
        return Err(Some("fractional second"));
    }
    let mut ns = ns;
    for _ in 0..(10 - nbytes) {
        ns *= 10;
    }
    Ok(ns)
}

/// Go `parseRFC3339` (the fast path of Parse/UnmarshalJSON).
fn parse_rfc3339(s: &[u8]) -> Option<GoTime> {
    let mut ok = true;
    let mut parse_uint = |s: &[u8], min: i64, max: i64| -> i64 {
        let mut x: i64 = 0;
        for &c in s {
            if !c.is_ascii_digit() {
                ok = false;
                return min;
            }
            x = x * 10 + (c - b'0') as i64;
        }
        if x < min || max < x {
            ok = false;
            return min;
        }
        x
    };
    if s.len() < "2006-01-02T15:04:05".len() {
        return None;
    }
    let year = parse_uint(&s[0..4], 0, 9999);
    let month = parse_uint(&s[5..7], 1, 12);
    let day = parse_uint(&s[8..10], 1, days_in(month, year));
    let hour = parse_uint(&s[11..13], 0, 23);
    let min = parse_uint(&s[14..16], 0, 59);
    let sec = parse_uint(&s[17..19], 0, 59);
    if !ok || !(s[4] == b'-' && s[7] == b'-' && s[10] == b'T' && s[13] == b':' && s[16] == b':') {
        return None;
    }
    let mut s = &s[19..];
    let mut nsec = 0;
    if s.len() >= 2 && s[0] == b'.' && is_digit(s, 1) {
        let mut n = 2;
        while n < s.len() && is_digit(s, n) {
            n += 1;
        }
        nsec = parse_nanoseconds(std::str::from_utf8(&s[..n]).ok()?, n).unwrap_or(0);
        s = &s[n..];
    }
    let mut t = GoTime::date(year, month, day, hour, min, sec, nsec, Location::Utc);
    if s.len() != 1 || s[0] != b'Z' {
        if s.len() != "-07:00".len() {
            return None;
        }
        let mut ok = true;
        let mut num = |s: &[u8], max: i64| -> i64 {
            let mut x = 0;
            for &c in s {
                if !c.is_ascii_digit() {
                    ok = false;
                    return 0;
                }
                x = x * 10 + (c - b'0') as i64;
            }
            if x > max {
                ok = false;
                return 0;
            }
            x
        };
        let hr = num(&s[1..3], 23);
        let mm = num(&s[4..6], 59);
        if !ok || !((s[0] == b'-' || s[0] == b'+') && s[3] == b':') {
            return None;
        }
        let mut zone_offset = (hr * 60 + mm) * 60;
        if s[0] == b'-' {
            zone_offset = -zone_offset;
        }
        t.sec -= zone_offset;
        let (_, local_offset) = Location::Local.lookup(t.sec);
        if local_offset as i64 == zone_offset {
            t.loc = Location::Local;
        } else {
            t.loc = Location::fixed("", zone_offset as i32);
        }
    }
    Some(t)
}

/// Go `parse(layout, value, UTC, Local)` for the supported elements. Go cuts
/// the value by bytes; where that would be inside a character here, the part
/// is no number either.
fn parse_layout(layout0: &str, value0: &str) -> Result<GoTime, ParseError> {
    let perr = |layout_elem: &str, value_elem: &str, message: &str| ParseError {
        layout: layout0.to_string(),
        value: value0.to_string(),
        layout_elem: layout_elem.to_string(),
        value_elem: value_elem.to_string(),
        message: message.to_string(),
    };
    let mut layout = layout0;
    let mut value = value0;
    let (mut year, mut month, mut day) = (0i64, -1i64, -1i64);
    let (mut hour, mut min, mut sec, mut nsec) = (0i64, 0i64, 0i64, 0i64);
    let mut utc_z = false;
    let mut zone_offset: i64 = -1;
    loop {
        let (prefix, std, suffix) = next_std_chunk(layout);
        let stdstr = std_text(&layout[prefix.len()..], suffix);
        value = match skip(value, prefix) {
            Ok(v) => v,
            Err(v) => return Err(perr(prefix, v, "")),
        };
        let Some(std) = std else {
            if !value.is_empty() {
                return Err(perr("", value, &format!(": extra text: {}", time_quote(value))));
            }
            break;
        };
        layout = suffix;
        let hold = value;
        let mut range_err: Option<&'static str> = None;
        let mut bad = false;
        match std {
            Std::Year => match value.get(..2).and_then(time_atoi) {
                Some(y) => {
                    year = if y >= 69 { y + 1900 } else { y + 2000 };
                    value = &value[2..];
                }
                None => bad = true,
            },
            Std::LongYear => match value.get(..4).filter(|_| is_digit(value.as_bytes(), 0)).and_then(time_atoi) {
                Some(y) => {
                    year = y;
                    value = &value[4..];
                }
                None => bad = true,
            },
            Std::NumMonth | Std::ZeroMonth => match getnum(value, std == Std::ZeroMonth) {
                Some((m, rest)) => {
                    month = m;
                    value = rest;
                    if m <= 0 || 12 < m {
                        range_err = Some("month");
                    }
                }
                None => bad = true,
            },
            Std::Day | Std::ZeroDay => match getnum(value, std == Std::ZeroDay) {
                Some((d, rest)) => {
                    day = d;
                    value = rest;
                }
                None => bad = true,
            },
            Std::Hour => match getnum(value, false) {
                Some((h, rest)) => {
                    hour = h;
                    value = rest;
                    if !(0..24).contains(&h) {
                        range_err = Some("hour");
                    }
                }
                None => bad = true,
            },
            Std::Hour12 | Std::ZeroHour12 => match getnum(value, std == Std::ZeroHour12) {
                Some((h, rest)) => {
                    hour = h;
                    value = rest;
                    if !(0..=12).contains(&h) {
                        range_err = Some("hour");
                    }
                }
                None => bad = true,
            },
            Std::Minute | Std::ZeroMinute => match getnum(value, std == Std::ZeroMinute) {
                Some((m, rest)) => {
                    min = m;
                    value = rest;
                    if !(0..60).contains(&m) {
                        range_err = Some("minute");
                    }
                }
                None => bad = true,
            },
            Std::Second | Std::ZeroSecond => match getnum(value, std == Std::ZeroSecond) {
                Some((s, rest)) => {
                    sec = s;
                    value = rest;
                    if !(0..60).contains(&s) {
                        range_err = Some("second");
                    } else {
                        let vb = value.as_bytes();
                        if vb.len() >= 2 && (vb[0] == b'.' || vb[0] == b',') && is_digit(vb, 1) {
                            let (_, next, _) = next_std_chunk(layout);
                            if !matches!(next, Some(Std::Frac { .. })) {
                                let mut n = 2;
                                while n < vb.len() && is_digit(vb, n) {
                                    n += 1;
                                }
                                match parse_nanoseconds(value, n) {
                                    Ok(ns) => nsec = ns,
                                    Err(Some(r)) => range_err = Some(r),
                                    Err(None) => bad = true,
                                }
                                value = &value[n..];
                            }
                        }
                    }
                }
                None => bad = true,
            },
            Std::Tz { iso, colon, short, seconds } => {
                if iso && value.starts_with('Z') {
                    value = &value[1..];
                    utc_z = true;
                } else {
                    let parts = || {
                        let part = |from: usize, to: usize| value.get(from..to);
                        let colon_at = |at: usize| value.as_bytes().get(at) == Some(&b':');
                        Some(if colon && !seconds {
                            if !colon_at(3) {
                                return None;
                            }
                            (part(0, 1)?, part(1, 3)?, part(4, 6)?, "00", value.get(6..)?)
                        } else if short {
                            (part(0, 1)?, part(1, 3)?, "00", "00", value.get(3..)?)
                        } else if colon && seconds {
                            if !colon_at(3) || !colon_at(6) {
                                return None;
                            }
                            (part(0, 1)?, part(1, 3)?, part(4, 6)?, part(7, 9)?, value.get(9..)?)
                        } else if seconds {
                            (part(0, 1)?, part(1, 3)?, part(3, 5)?, part(5, 7)?, value.get(7..)?)
                        } else {
                            (part(0, 1)?, part(1, 3)?, part(3, 5)?, "00", value.get(5..)?)
                        })
                    };
                    match parts() {
                        None => bad = true,
                        Some((sign, h, m, s, rest)) => {
                            value = rest;
                            let hr = getnum(h, true).map(|x| x.0);
                            let mm = getnum(m, true).map(|x| x.0);
                            let ss = getnum(s, true).map(|x| x.0);
                            match (hr, mm, ss) {
                                (Some(hr), Some(mm), Some(ss)) => {
                                    if hr > 24 {
                                        range_err = Some("time zone offset hour");
                                    }
                                    if mm > 60 {
                                        range_err = Some("time zone offset minute");
                                    }
                                    if ss > 60 {
                                        range_err = Some("time zone offset second");
                                    }
                                    zone_offset = (hr * 60 + mm) * 60 + ss;
                                    match sign.as_bytes()[0] {
                                        b'+' => {}
                                        b'-' => zone_offset = -zone_offset,
                                        _ => bad = true,
                                    }
                                }
                                _ => bad = true,
                            }
                        }
                    }
                }
            }
            Std::Frac { digits, trim, .. } => {
                if !trim {
                    let ndigit = 1 + digits;
                    match value.get(ndigit..) {
                        None => bad = true,
                        Some(rest) => {
                            match parse_nanoseconds(value, ndigit) {
                                Ok(ns) => nsec = ns,
                                Err(Some(r)) => range_err = Some(r),
                                Err(None) => bad = true,
                            }
                            value = rest;
                        }
                    }
                } else {
                    let vb = value.as_bytes();
                    if vb.len() >= 2 && (vb[0] == b'.' || vb[0] == b',') && vb[1].is_ascii_digit() {
                        let mut i = 0;
                        while i + 1 < vb.len() && vb[i + 1].is_ascii_digit() {
                            i += 1;
                        }
                        match parse_nanoseconds(value, 1 + i) {
                            Ok(ns) => nsec = ns,
                            Err(Some(r)) => range_err = Some(r),
                            Err(None) => bad = true,
                        }
                        value = &value[1 + i..];
                    }
                }
            }
        }
        if let Some(r) = range_err {
            return Err(perr(&stdstr, value, &format!(": {r} out of range")));
        }
        if bad {
            return Err(perr(&stdstr, hold, ""));
        }
    }
    if month < 0 {
        month = 1;
    }
    if day < 0 {
        day = 1;
    }
    if day < 1 || day > days_in(month, year) {
        return Err(perr("", value, ": day out of range"));
    }
    if utc_z {
        return Ok(GoTime::date(year, month, day, hour, min, sec, nsec, Location::Utc));
    }
    if zone_offset != -1 {
        let mut t = GoTime::date(year, month, day, hour, min, sec, nsec, Location::Utc);
        t.sec -= zone_offset;
        let (_, offset) = Location::Local.lookup(t.sec);
        if offset as i64 == zone_offset {
            t.loc = Location::Local;
        } else {
            t.loc = Location::fixed("", zone_offset as i32);
        }
        return Ok(t);
    }
    Ok(GoTime::date(year, month, day, hour, min, sec, nsec, Location::Utc))
}

impl fmt::Display for GoTime {
    /// RFC 3339 with nanoseconds (not Go's `String()`, which adds the zone
    /// name and monotonic reading).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.format_rfc3339_nano())
    }
}

impl Marshal for GoTime {
    /// Go `Time.MarshalJSON`.
    fn marshal_json(&self, e: &mut EncodeState) -> JsonResult<()> {
        let mut b = Vec::with_capacity(37);
        b.push(b'"');
        self.append_rfc3339(&mut b, true);
        let n0 = 1;
        let bad_year = b.get(n0 + 4) != Some(&b'-');
        let bad_zone = !bad_year && *b.last().unwrap() != b'Z' && {
            let c = b[b.len() - 6];
            let hh = (b[b.len() - 5] - b'0') * 10 + (b[b.len() - 4] - b'0');
            c.is_ascii_digit() || hh >= 24
        };
        if bad_year || bad_zone {
            let msg = if bad_year {
                "Time.MarshalJSON: year outside of range [0,9999]"
            } else {
                "Time.MarshalJSON: timezone hour outside of range [0,23]"
            };
            return Err(JsonError::Marshaler {
                type_name: "time.Time".to_string(),
                source_func: "MarshalJSON",
                err: Box::new(JsonError::Message(msg.to_string())),
            });
        }
        b.push(b'"');
        e.write_raw(&b);
        Ok(())
    }
    fn is_zero_value(&self) -> bool {
        self.is_zero()
    }
}

impl Unmarshal for GoTime {
    /// Go `Time.UnmarshalJSON` (errors abort the decode).
    fn unmarshal_json(&mut self, d: &mut DecodeState<'_>) -> JsonResult<()> {
        let data = d.raw_value();
        if data == b"null" {
            return Ok(());
        }
        if data.len() < 2 || data[0] != b'"' || data[data.len() - 1] != b'"' {
            return Err(JsonError::Message("Time.UnmarshalJSON: input is not a JSON string".to_string()));
        }
        let inner = &data[1..data.len() - 1];
        match parse_rfc3339(inner) {
            Some(t) => *self = t,
            None => {
                let s = crate::unicode::lossy_string(inner);
                match parse_layout(RFC3339, &s) {
                    Ok(t) => *self = t,
                    Err(e) => {
                        // Go assigns the zero Time along with the error.
                        *self = GoTime::default();
                        return Err(JsonError::Message(e.to_string()));
                    }
                }
            }
        }
        Ok(())
    }
    fn go_type_name() -> Cow<'static, str> {
        Cow::Borrowed("time.Time")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn duration_strings() {
        let cases: &[(i64, &str)] = &[
            (0, "0s"),
            (1, "1ns"),
            (1_100, "1.1\u{b5}s"),
            (2_200_000, "2.2ms"),
            (3_300_000_000, "3.3s"),
            (4 * 60_000_000_000 + 5_000_000_000, "4m5s"),
            (4 * 60_000_000_000 + 5_001_000_000, "4m5.001s"),
            (5 * 3_600_000_000_000 + 6 * 60_000_000_000 + 7_001_000_000, "5h6m7.001s"),
            (8 * 60_000_000_000 + 1, "8m0.000000001s"),
            (i64::MAX, "2562047h47m16.854775807s"),
            (i64::MIN, "-2562047h47m16.854775808s"),
            (-1_500_000, "-1.5ms"),
        ];
        for (d, want) in cases {
            assert_eq!(GoDuration(*d).go_string(), *want);
        }
    }

    #[test]
    fn rfc3339_round_trip() {
        let t = GoTime::date(2024, 2, 29, 13, 4, 5, 120_000_000, Location::Utc);
        assert_eq!(t.format_rfc3339_nano(), "2024-02-29T13:04:05.12Z");
        assert_eq!(t.format_rfc3339(), "2024-02-29T13:04:05Z");
        let f = t.in_location(Location::fixed("", 8 * 3600 + 30 * 60));
        assert_eq!(f.format_rfc3339_nano(), "2024-02-29T21:34:05.12+08:30");
        let p = GoTime::parse(RFC3339_NANO, "2024-02-29T21:34:05.12+08:30").unwrap();
        assert!(p.equal(&t));
        assert_eq!(GoTime::default().format_rfc3339_nano(), "0001-01-01T00:00:00Z");
        assert!(GoTime::default().is_zero());
        assert_eq!(f.format("2006-01-02"), "2024-02-29");
        assert_eq!(f.format("15:04:05.000"), "21:34:05.120");
        assert_eq!(t.format("20060102T150405.000000000Z"), "20240229T130405.120000000Z");
    }

    #[test]
    fn parse_errors_like_go() {
        let e = GoTime::parse(RFC3339, "2024-13-01T00:00:00Z").unwrap_err();
        assert_eq!(e.to_string(), "parsing time \"2024-13-01T00:00:00Z\": month out of range");
        let e = GoTime::parse(RFC3339, "nope").unwrap_err();
        assert_eq!(
            e.to_string(),
            "parsing time \"nope\" as \"2006-01-02T15:04:05Z07:00\": cannot parse \"nope\" as \"2006\""
        );
        let e = GoTime::parse(RFC3339, "2024-01-01T00:00:00Zjunk").unwrap_err();
        assert_eq!(e.to_string(), "parsing time \"2024-01-01T00:00:00Zjunk\": extra text: \"junk\"");
        let t = GoTime::parse(RFC3339, "2024-01-01T1:02:03Z").unwrap();
        assert_eq!(t.format_rfc3339(), "2024-01-01T01:02:03Z");
        let t = GoTime::parse(RFC3339, "2024-01-01T01:02:03,5Z").unwrap();
        assert_eq!(t.nanosecond(), 500_000_000);
    }

    /// Go cuts the value by bytes, also inside a character.
    #[test]
    fn letters_in_a_time_are_an_error() {
        let of = |layout: &str, value: &str| GoTime::parse(layout, value).unwrap_err().to_string();
        assert_eq!(of(RFC3339, "1éé"), "parsing time \"1\\xc3\\xa9\\xc3\\xa9\" as \"2006-01-02T15:04:05Z07:00\": cannot parse \"1\\xc3\\xa9\\xc3\\xa9\" as \"2006\"");
        for zone in ["€:00", "+0é:00", "+00:0é", "+é:00", "é+0:00"] {
            let value = format!("2026-01-01T00:00:00{zone}");
            assert!(of(RFC3339, &value).ends_with(" as \"Z07:00\""), "{value}: {}", of(RFC3339, &value));
        }
        for (layout, value) in [("06", "é9"), ("06", "1é"), ("-0700", "+0é00"), ("-07", "+€"), ("-070000", "+0000é1"), ("-07:00:00", "+00:00:€"), (".000", ".0€"), (".000000000000", ".00000000é00")] {
            assert!(of(layout, value).contains("cannot parse"), "{layout} {value}: {}", of(layout, value));
        }
    }
}
