//! The kernel's direct table (DESIGN-V2.md §4.11): destinations steered
//! clients reach by the default uplink, past every exit and its TUN. It
//! holds the plan's own prefixes and the addresses of its direct rule sets,
//! up to 65,536 IPv4 and 32,768 IPv6 prefixes in two LPM tries that the
//! vpn_steer hook looks up once per new flow.
//!
//! steer_config[1] holds a fingerprint of what the table was built from:
//! the prefixes and, per rule set, the file's SHA-256. A sync whose
//! fingerprint matches reads no file and no table, so it is cheap at every
//! exit change; any other writes only the difference. A rule set that
//! cannot be read or has no addresses adds nothing, so its destinations go
//! through the exit, and the page says why.

use std::cell::Cell;
use std::collections::BTreeSet;

use veer_plugin::js::{self, get as g};
use veer_plugin::{json, Error, Result, Value};

use crate::files::{self, RuleFile, RULESETS};
use crate::ipset::{self, IpSet, ReadAt};
use crate::steer::{CONFIG_MAP, OBJECT, TX_LIMIT};
use crate::{fail, flag, prefix, text, u32hex, Ctx};

/// Runs a sync once an accepted upload is in place.
pub(crate) const TIMER: &str = "vpn_direct";
pub(crate) const TIMER_MS: u64 = 1000;
pub(crate) const MAX_SETS: usize = 16;
/// What the last build found, for the page.
const STATE: &str = "steer_direct";
/// Goes up when the same files would compile to other entries.
const FORMAT: u32 = 1;
/// steer_config[1] while the table is being written.
const BUILDING: u64 = 1;

struct Family {
    map: &'static str,
    /// Bits of an address, and the entries vpn_steer.bpf.c has room for.
    width: u32,
    capacity: usize,
}
const V4: Family = Family { map: "steer_bypass_v4", width: 32, capacity: 65_536 };
const V6: Family = Family { map: "steer_bypass_v6", width: 128, capacity: 32_768 };
/// The hook looks at 2000::/3 only: the rest of IPv6 is never forwarded to
/// the default uplink.
const GLOBAL_V6: (u128, u128) = (0x2000 << 112, (0x4000 << 112) - 1);

/// What made an entry: the plan's own prefix, or a rule set. A longer
/// prefix wins in the kernel, so list prefixes inside an own one are left
/// out: its value is then the one found.
const OWN: u32 = 1;
const LISTED: u32 = 2;

/// (address, prefix length, value), in this order.
type Entry = (u128, u32, u32);

/// The destinations a plan sends direct, none while no rule uses an exit.
#[derive(Clone, Default, Debug, PartialEq)]
pub(crate) struct Direct {
    pub own: Vec<String>,
    /// Rule-set files, each with the country of GeoIP.dat or nothing.
    pub sets: Vec<(String, String)>,
}

/// A compiled table.
#[derive(Default)]
pub(crate) struct Table {
    fingerprint: u64,
    v4: Vec<Entry>,
    v6: Vec<Entry>,
    /// `{file, value?, v4, v6, skipped, error?}` per rule set.
    reports: Vec<Value>,
}

/// Validates a plan's `bypass_sets`: `[{file, value?}]`.
pub(crate) fn normalize(raw: &Value) -> Result<Vec<Value>> {
    let items = match raw {
        Value::Null => return Ok(Vec::new()),
        Value::Array(items) if items.len() <= MAX_SETS => items,
        Value::Array(_) => return Err(fail("steer_limit", &format!("At most {MAX_SETS} direct rule sets"))),
        _ => return Err(fail("steer_invalid", "bypass_sets must be a list")),
    };
    let mut out: Vec<Value> = Vec::new();
    for item in items {
        let file = js::text(g(item, "file"));
        let Some(kind) = files::rule_file(&file).filter(|_| files::name_ok(&file)) else {
            return Err(fail("steer_set_unsupported", &format!("{file:?} is not a rule-set file")));
        };
        let set = match kind {
            RuleFile::Geo("GeoIP.dat") => {
                let value = js::lower(g(item, "value"));
                if value.is_empty() || value.len() > 32 || !value.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')) {
                    return Err(fail("steer_invalid", &format!("{file} needs a country code such as cn")));
                }
                json!({"file": file, "value": value})
            }
            RuleFile::Geo(name) => return Err(fail("steer_set_unsupported", &format!("{name} cannot be a direct destination list; use GeoIP.dat or an IP rule set"))),
            _ => json!({"file": file}),
        };
        if !out.contains(&set) {
            out.push(set);
        }
    }
    Ok(out)
}

/// What `plan` sends direct.
pub(crate) fn of(plan: &Value) -> Direct {
    if !js::array(g(plan, "rules")).iter().any(|r| flag(r, "enabled") && text(r, "action") == "exit") {
        return Direct::default();
    }
    Direct {
        own: js::array(g(plan, "bypass")).iter().map(js::string).collect(),
        sets: js::array(g(plan, "bypass_sets")).iter().map(|s| (text(s, "file").to_string(), text(s, "value").to_string())).collect(),
    }
}

impl Direct {
    fn is_empty(&self) -> bool {
        self.own.is_empty() && self.sets.is_empty()
    }

    /// Part of every client's signature: a change of what the plan sends
    /// direct moves their connections, new content of a file does not.
    pub(crate) fn signature(&self) -> String {
        let mut out = self.own.join(",");
        for (file, value) in &self.sets {
            out.push_str(&format!("|{file}:{value}"));
        }
        out
    }
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len() / 2).filter_map(|i| u8::from_str_radix(text.get(2 * i..2 * i + 2)?, 16).ok()).collect()
}

/// A little-endian number of a map value.
fn number(hex: &str) -> u64 {
    unhex(hex).iter().take(8).rev().fold(0, |n, b| n << 8 | u64::from(*b))
}

fn number_hex(n: u64) -> String {
    n.to_le_bytes().iter().map(|b| format!("{b:02x}")).collect()
}

impl Family {
    fn key(&self, entry: &Entry) -> String {
        format!("{}{:0width$x}", u32hex(entry.1.into()), entry.0, width = self.width as usize / 4)
    }

    fn entry(&self, key: &str, value: &str) -> Option<Entry> {
        let bits = number(key.get(..8)?) as u32;
        Some((u128::from_str_radix(key.get(8..)?, 16).ok()?, bits, number(value) as u32))
    }
}

/// The first and last address of a prefix.
fn range(width: u32, bits: u32, at: u128) -> (u128, u128) {
    let host = if width == bits { 0 } else { u128::MAX >> (128 - (width - bits)) };
    (at, at | host)
}

/// The prefixes of a set the hook can meet, IPv4 and IPv6. None when they
/// would fill the table several times; a few more than fit may still be
/// inside the plan's own prefixes.
fn split(set: &IpSet) -> Option<[Vec<(u32, u128)>; 2]> {
    let v6 = set.v6.iter().map(|(from, to)| (*from.max(&GLOBAL_V6.0), *to.min(&GLOBAL_V6.1))).filter(|(from, to)| from <= to).collect();
    Some([ipset::prefixes(set.v4.clone(), V4.width, 4 * V4.capacity)?, ipset::prefixes(v6, V6.width, 4 * V6.capacity)?])
}

fn too_large(file: &str) -> Error {
    fail("steer_set_too_large", &format!("{file} does not fit: the direct table holds {} IPv4 and {} IPv6 prefixes", V4.capacity, V6.capacity))
}

/// The entries of one family: the plan's own prefixes, and what the sets
/// add outside them.
fn entries(family: &Family, own: &[(u32, u128)], listed: Vec<(u32, u128)>) -> Vec<Entry> {
    let held: Vec<(u128, u128)> = own.iter().map(|(bits, at)| range(family.width, *bits, *at)).collect();
    let mut out: Vec<Entry> = own.iter().map(|(bits, at)| (*at, *bits, OWN)).collect();
    out.extend(listed.into_iter().filter_map(|(bits, at)| {
        let (from, to) = range(family.width, bits, at);
        (!held.iter().any(|(a, b)| *a <= from && to <= *b)).then_some((at, bits, LISTED))
    }));
    out.sort_unstable();
    out.dedup_by_key(|e| (e.0, e.1));
    out
}

/// The operations that turn `current` into `want`, both sorted: puts before
/// deletes, so a destination in both tables is direct throughout, unless
/// the map has no room for that.
fn changes(family: &Family, current: &[Entry], want: &[Entry]) -> Vec<Value> {
    let (mut puts, mut deletes) = (Vec::new(), Vec::new());
    let mut added = 0;
    let mut have = current.iter().peekable();
    for entry in want {
        while let Some(old) = have.next_if(|old| (old.0, old.1) < (entry.0, entry.1)) {
            deletes.push(json!({"op": "delete", "object": OBJECT, "map": family.map, "key": family.key(old)}));
        }
        let old = have.next_if(|old| (old.0, old.1) == (entry.0, entry.1));
        if old != Some(entry) {
            added += usize::from(old.is_none());
            puts.push(json!({"op": "put", "object": OBJECT, "map": family.map, "key": family.key(entry), "value": u32hex(entry.2.into())}));
        }
    }
    deletes.extend(have.map(|old| json!({"op": "delete", "object": OBJECT, "map": family.map, "key": family.key(old)})));
    let (mut first, second) = if current.len() + added > family.capacity { (deletes, puts) } else { (puts, deletes) };
    first.extend(second);
    first
}

impl Ctx<'_> {
    fn stored_bytes(&self, name: &str, offset: u64, max: usize) -> Result<Vec<u8>> {
        let part = self.host.call("files.read", json!([{"area": RULESETS, "name": name, "offset": offset, "max_bytes": max}]))?;
        Ok(unhex(&js::text(g(&part, "payload_hex"))))
    }

    /// The addresses of one rule set in its file of `size` bytes: an inner
    /// error is about its content, an outer one about reading it.
    fn direct_set(&self, file: &str, value: &str, size: u64, read: &ReadAt<'_>) -> Result<Result<IpSet>> {
        let unreadable = Cell::new(false);
        let read = |at: u64, max: usize| read(at, max).inspect_err(|_| unreadable.set(true));
        let Some(kind) = files::rule_file(file) else { return Ok(Err(fail("steer_set_unsupported", &format!("{file} is not a rule-set file")))) };
        let set = ipset::parse(kind, value, size, &read);
        if unreadable.get() {
            return set.map(Ok);
        }
        Ok(set.and_then(|set| {
            if split(&set).ok_or_else(|| too_large(file))?.iter().all(Vec::is_empty) {
                return Err(fail("steer_set_empty", &format!("{file} has no rules that go by the destination address alone, so it cannot be used as direct destinations")));
            }
            Ok(set)
        }))
    }

    /// What the table is built from: its fingerprint and, per rule set, the
    /// size of the stored file (None when it is missing).
    fn direct_inputs(&self, want: &Direct) -> Result<(u64, Vec<Option<u64>>)> {
        if want.is_empty() {
            return Ok((0, Vec::new()));
        }
        let mut content = format!("{FORMAT}\n{}", want.own.join(","));
        let mut sizes = Vec::new();
        for (file, value) in &want.sets {
            let info = if self.files { self.host.call("files.stat", json!([{"area": RULESETS, "name": file}]))? } else { Value::Null };
            content.push_str(&format!("\n{file}\t{value}\t{}", js::text(g(&info, "sha256"))));
            sizes.push(g(&info, "bytes").as_u64());
        }
        // 0 stands for an empty table and BUILDING for an unfinished one.
        Ok((crate::steer::fnv64(&content).max(BUILDING + 1), sizes))
    }

    /// Reads the rule sets and compiles the table.
    pub(crate) fn direct_build(&self, want: &Direct) -> Result<Table> {
        let (fingerprint, sizes) = self.direct_inputs(want)?;
        let mut own = [Vec::new(), Vec::new()];
        for p in want.own.iter().filter_map(|text| prefix(&json!(text), false).ok()) {
            let at = p.bytes.iter().fold(0u128, |n, b| n << 8 | u128::from(*b));
            own[usize::from(p.family != '4')].push((p.bits, at));
        }
        let mut table = Table { fingerprint, v4: entries(&V4, &own[0], Vec::new()), v6: entries(&V6, &own[1], Vec::new()), reports: Vec::new() };
        let mut all = IpSet::default();
        for ((file, value), size) in want.sets.iter().zip(sizes) {
            let mut report = json!({"file": file, "v4": 0, "v6": 0, "skipped": 0});
            if !value.is_empty() {
                report["value"] = json!(value);
            }
            let set = match size {
                None => Err(fail("steer_set_missing", &format!("Rule set {file} is not uploaded"))),
                Some(size) => self.direct_set(file, value, size, &|at, max| self.stored_bytes(file, at, max))?,
            };
            let joined = set.and_then(|set| {
                let [v4, v6] = split(&set).ok_or_else(|| too_large(file))?;
                let skipped = set.skipped;
                let ranges = (all.v4.len(), all.v6.len());
                all.extend(set);
                let joined = split(&all).map(|[v4, v6]| (entries(&V4, &own[0], v4), entries(&V6, &own[1], v6)));
                let Some(fits) = joined.filter(|(v4, v6)| v4.len() <= V4.capacity && v6.len() <= V6.capacity) else {
                    all.v4.truncate(ranges.0);
                    all.v6.truncate(ranges.1);
                    return Err(too_large(file));
                };
                (table.v4, table.v6) = fits;
                all.join();
                Ok((v4.len(), v6.len(), skipped))
            });
            match joined {
                Ok((v4, v6, skipped)) => {
                    report["v4"] = json!(v4);
                    report["v6"] = json!(v6);
                    report["skipped"] = json!(skipped);
                }
                Err(err) => report["error"] = json!(err.to_string()),
            }
            table.reports.push(report);
        }
        Ok(table)
    }

    /// Why a set `plan` adds cannot be used, if one cannot. The table built
    /// for the answer is kept for the sync that follows.
    pub(crate) fn direct_check_plan(&mut self, plan: &Value, previous: &Value) -> Result<()> {
        let sets = js::array(g(plan, "bypass_sets"));
        let known = js::array(g(previous, "bypass_sets"));
        if sets.iter().all(|set| known.contains(set)) {
            return Ok(());
        }
        if !self.files {
            return Err(fail("files_unsupported", "This Veer version cannot keep rule-set files; upgrade Veer"));
        }
        let mut want = of(plan);
        want.sets = sets.iter().map(|s| (text(s, "file").to_string(), text(s, "value").to_string())).collect();
        let table = self.direct_build(&want)?;
        for (set, report) in sets.iter().zip(&table.reports) {
            if let Some(error) = g(report, "error").as_str().filter(|_| !known.contains(set)) {
                return Err(veer_plugin::Error::msg(error.to_string()));
            }
        }
        self.st.direct_ready = Some(table);
        Ok(())
    }

    /// Why new content of `file` cannot replace what the plan reads, if it
    /// cannot; nothing when the plan does not read it.
    pub(crate) fn direct_check_file(&self, file: &str, size: u64, read: &ReadAt<'_>) -> Result<()> {
        for set in js::array(g(&self.steer_plan()?, "bypass_sets")).iter().filter(|s| text(s, "file") == file) {
            self.direct_set(file, text(set, "value"), size, read)??;
        }
        Ok(())
    }

    /// Whether the plan's direct destinations read `file`.
    pub(crate) fn direct_reads(&self, file: &str) -> Result<bool> {
        Ok(js::array(g(&self.steer_plan()?, "bypass_sets")).iter().any(|s| text(s, "file") == file))
    }

    fn direct_scan(&self, family: &Family) -> Result<Vec<Entry>> {
        let mut out = Vec::new();
        let mut cursor = String::new();
        loop {
            let page = self.host.call("ebpf.mapScan", json!([OBJECT, family.map, {"cursor": cursor, "limit": 256}]))?;
            for entry in g(&page, "entries").as_array().into_iter().flatten() {
                out.extend(family.entry(text(entry, "key"), text(entry, "value")));
            }
            let next = js::string(js::or(g(&page, "cursor"), &json!("")));
            // A trie that stops making progress (or grows past its size)
            // is not ours to loop on.
            if js::is_true(g(&page, "done")) || next.is_empty() || next == cursor || out.len() > 2 * family.capacity {
                break;
            }
            cursor = next;
        }
        out.sort_unstable();
        out.dedup();
        Ok(out)
    }

    /// Brings the kernel's table in line with `want`; whether it changed.
    pub(crate) fn direct_sync(&mut self, want: &Direct) -> Result<bool> {
        let ready = self.st.direct_ready.take();
        let saved = self.host.kv_get(STATE)?.map(|r| g(&r, "data").clone()).unwrap_or(Value::Null);
        // A plugin that never sent anything direct does not touch the object.
        if want.is_empty() && saved.is_null() {
            return Ok(false);
        }
        let (fingerprint, _) = self.direct_inputs(want)?;
        let current = number(&js::text(&self.host.call("ebpf.mapGet", json!([OBJECT, CONFIG_MAP, u32hex(1)]))?));
        if current == fingerprint && fingerprint == 0 {
            self.host.kv_delete(STATE)?;
            return Ok(false);
        }
        if current == fingerprint && text(&saved, "fingerprint") == number_hex(fingerprint) {
            return Ok(false);
        }
        let table = match ready {
            Some(table) if table.fingerprint == fingerprint => table,
            _ => self.direct_build(want)?,
        };
        let mark = |n: u64| json!({"op": "put", "object": OBJECT, "map": CONFIG_MAP, "key": u32hex(1), "value": number_hex(n)});
        let write = |ops: &[Value]| self.host.call("ebpf.mapTransaction", json!([{"operations": ops}]));
        let mut ops = Vec::new();
        for (family, want) in [(&V4, &table.v4), (&V6, &table.v6)] {
            ops.extend(changes(family, &self.direct_scan(family)?, want));
        }
        ops.push(mark(table.fingerprint));
        // On its own: a transaction takes each entry once.
        write(&[mark(BUILDING)])?;
        for chunk in ops.chunks(TX_LIMIT) {
            write(chunk)?;
        }
        if table.fingerprint == 0 {
            self.host.kv_delete(STATE)?;
        } else {
            self.host.kv_set(STATE, &json!({"fingerprint": number_hex(table.fingerprint), "v4": table.v4.len(), "v6": table.v6.len(), "sets": table.reports, "at": crate::now()}))?;
        }
        for report in &table.reports {
            if let Some(error) = g(report, "error").as_str() {
                self.host.warn(&format!("Direct rule set {}: {error}", text(report, "file")));
            }
        }
        self.host.info(&format!("Direct destinations: {} IPv4 and {} IPv6 prefixes", table.v4.len(), table.v6.len()));
        Ok(true)
    }

    /// A rule-set file may have new content: whether the plan reads it and
    /// the table took it. A failure is logged and retried by the map check.
    pub(crate) fn direct_refresh(&mut self, file: Option<&str>) -> Result<bool> {
        let want = of(&self.steer_plan()?);
        if want.sets.is_empty() || file.is_some_and(|file| !want.sets.iter().any(|(name, _)| name == file)) {
            return Ok(false);
        }
        match self.direct_sync(&want) {
            Ok(_) => Ok(true),
            Err(err) => {
                self.st.steer_written = None;
                if !crate::steer::not_loaded(&err) {
                    self.host.error(&format!("Direct destinations were not updated: {err}"));
                }
                Ok(false)
            }
        }
    }

    /// The table for the page: what each rule set gave and how full it is.
    pub(crate) fn direct_view(&self, plan: &Value) -> Result<Value> {
        let saved = self.host.kv_get(STATE)?.map(|r| g(&r, "data").clone()).unwrap_or(Value::Null);
        let files: BTreeSet<&str> = g(plan, "bypass_sets").as_array().into_iter().flatten().map(|s| text(s, "file")).collect();
        let sets: Vec<Value> = js::array(g(&saved, "sets")).into_iter().filter(|s| files.contains(text(s, "file"))).collect();
        let count = |name: &str| g(&saved, name).as_u64().unwrap_or(0);
        Ok(json!({"v4": count("v4"), "v6": count("v6"), "max_v4": V4.capacity, "max_v6": V6.capacity, "max_sets": MAX_SETS, "sets": sets, "at": g(&saved, "at")}))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v4(text: &str) -> (u32, u128) {
        let p = prefix(&json!(text), false).unwrap();
        (p.bits, p.bytes.iter().fold(0, |n, b| n << 8 | u128::from(*b)))
    }

    #[test]
    fn own_prefixes_hide_the_list_prefixes_inside_them() {
        let own = [v4("10.0.0.0/8"), v4("1.2.3.0/24")];
        let listed = vec![v4("1.2.0.0/16"), v4("1.2.3.0/24"), v4("1.2.3.128/25"), v4("10.1.0.0/16"), v4("36.0.0.0/8")];
        let got: Vec<String> = entries(&V4, &own, listed).iter().map(|e| format!("{}={}", V4.key(e), e.2)).collect();
        assert_eq!(got, ["1000000001020000=2", "1800000001020300=1", "080000000a000000=1", "0800000024000000=2"]);
        for key in ["1000000001020000", "20000000ffffffff"] {
            assert_eq!(V4.key(&V4.entry(key, "02000000").unwrap()), key);
        }
        let key = "2300000020010250000000000000000000000000";
        assert_eq!(V6.entry(key, "02000000"), Some((0x2001_0250 << 96, 35, 2)));
        assert_eq!(V6.key(&V6.entry(key, "02000000").unwrap()), key);
    }

    #[test]
    fn only_the_difference_is_written() {
        let list = |texts: &[&str], value: u32| -> Vec<Entry> {
            let mut out: Vec<Entry> = texts.iter().map(|t| v4(t)).map(|(bits, at)| (at, bits, value)).collect();
            out.sort_unstable();
            out
        };
        let short = |ops: Vec<Value>| -> Vec<String> { ops.iter().map(|op| format!("{} {}", text(op, "op"), text(op, "key"))).collect() };
        let old = list(&["1.0.0.0/8", "2.0.0.0/8", "3.0.0.0/8"], LISTED);
        assert!(changes(&V4, &old, &old).is_empty());
        let mut new = list(&["1.0.0.0/8", "3.0.0.0/8", "3.0.0.0/16", "9.0.0.0/8"], LISTED);
        new[0].2 = OWN;
        assert_eq!(
            short(changes(&V4, &old, &new)),
            ["put 0800000001000000", "put 1000000003000000", "put 0800000009000000", "delete 0800000002000000"]
        );
        assert_eq!(short(changes(&V4, &old, &[])).len(), 3);
        // No room for both tables: the old entries go first.
        let small = Family { capacity: 4, ..V4 };
        assert_eq!(short(changes(&small, &old, &new))[0], "delete 0800000002000000");
    }

    #[test]
    fn only_global_ipv6_is_kept() {
        let mut set = IpSet::default();
        set.add("::".parse().unwrap(), "2001::ffff".parse().unwrap());
        set.add("fc00::".parse().unwrap(), "fdff::".parse().unwrap());
        let [v4, v6] = split(&set).unwrap();
        assert!(v4.is_empty());
        assert_eq!(v6, [(16, 0x2000 << 112), (112, 0x2001 << 112)]);
    }
}
