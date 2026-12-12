//! Domain rules: the tables of the rule sets and the decision for one name.
//!
//! A table is a sorted array of 64-bit entries. An entry is the hash of a
//! name, computed over its labels from right to left (`com`, `com.example`,
//! `com.example.www`), with the lowest bit telling whether it covers the
//! name only or the name and everything under it (a suffix entry). Hashing
//! from the right gives the hashes of all suffixes of a queried name in one
//! pass; a lookup is one binary search per suffix. The hash is fixed (FNV-1a
//! with a final mix), so a table can be stored as it is and read back.
//!
//! Lists come in as text, chunk by chunk ([`LineParser`]): hosts files,
//! plain domain lists, AdBlock-style `||name^` lines and dnsmasq
//! `address=/name/…` lines. The text is never kept.
//! Design: docs/plugins/dns_core/DESIGN.md §10.

use std::sync::Arc;

const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;
/// The bit that makes an entry a suffix entry.
const SUFFIX: u64 = 1;
/// The most labels a name has (255 bytes in wire form).
const MAX_LABELS: usize = 128;
/// The longest name in text form, without the trailing dot.
pub const MAX_NAME_TEXT: usize = 253;
const MAX_LABEL: usize = 63;
/// A longer line is skipped without being kept.
pub const MAX_LINE: usize = 4096;

/// The hash state after one more label, to the left of those before it.
fn add_label(mut state: u64, label: &[u8]) -> u64 {
    for &byte in label {
        state ^= byte.to_ascii_lowercase() as u64;
        state = state.wrapping_mul(FNV_PRIME);
    }
    state ^= b'.' as u64;
    state.wrapping_mul(FNV_PRIME)
}

/// The final mix (MurmurHash3's fmix64): FNV-1a alone leaves the high bits
/// of short inputs poorly spread.
fn mix(mut value: u64) -> u64 {
    value ^= value >> 33;
    value = value.wrapping_mul(0xff51_afd7_ed55_8ccd);
    value ^= value >> 33;
    value = value.wrapping_mul(0xc4ce_b9fe_1a85_ec53);
    value ^ (value >> 33)
}

fn entry(state: u64, suffix: bool) -> u64 {
    (mix(state) & !SUFFIX) | suffix as u64
}

/// The hash states of every suffix of a queried name: `states[k]` covers
/// its last `k + 1` labels.
pub struct Suffixes {
    states: [u64; MAX_LABELS],
    len: usize,
}

impl Suffixes {
    /// From a name in lowercase wire form. `None` for the root and for
    /// anything that is not a name.
    pub fn of_wire(name: &[u8]) -> Option<Suffixes> {
        let mut starts = [0usize; MAX_LABELS];
        let mut count = 0;
        let mut pos = 0;
        loop {
            let len = *name.get(pos)? as usize;
            if len == 0 {
                break;
            }
            if len > MAX_LABEL || count == MAX_LABELS || pos + 1 + len > name.len() {
                return None;
            }
            starts[count] = pos;
            count += 1;
            pos += 1 + len;
        }
        if count == 0 {
            return None;
        }
        let mut suffixes = Suffixes { states: [0; MAX_LABELS], len: count };
        let mut state = FNV_OFFSET;
        for (k, &start) in starts[..count].iter().rev().enumerate() {
            let len = name[start] as usize;
            state = add_label(state, &name[start + 1..start + 1 + len]);
            suffixes.states[k] = state;
        }
        Some(suffixes)
    }

    /// The number of labels.
    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.len
    }
}

/// A name in text form (`ads.example.com`, a trailing dot allowed) checked
/// and turned into its entry: ASCII letters, digits, `-` and `_` only,
/// labels of 1 to 63 bytes, at most 253 bytes in all.
pub fn name_entry(text: &[u8], suffix: bool) -> Option<u64> {
    let text = text.strip_suffix(b".").unwrap_or(text);
    if text.is_empty() || text.len() > MAX_NAME_TEXT {
        return None;
    }
    let mut state = FNV_OFFSET;
    for label in text.rsplit(|&byte| byte == b'.') {
        let valid = !label.is_empty() && label.len() <= MAX_LABEL && label.iter().all(|byte| byte.is_ascii_alphanumeric() || *byte == b'-' || *byte == b'_');
        if !valid {
            return None;
        }
        state = add_label(state, label);
    }
    Some(entry(state, suffix))
}

/// One entry of the `domains` field of a rule set: `example.com` (the name
/// and everything under it; `*.example.com` and `.example.com` say the
/// same) or `=host.example.com` (that name only).
pub fn domain_entry(text: &str) -> Option<u64> {
    let text = text.trim();
    if let Some(exact) = text.strip_prefix('=') {
        return name_entry(exact.trim().as_bytes(), false);
    }
    let suffix = text.strip_prefix("*.").or_else(|| text.strip_prefix('.')).unwrap_or(text);
    name_entry(suffix.as_bytes(), true)
}

/// A sorted array of entries without repeats.
#[derive(Clone, Debug, Default)]
pub struct Table {
    entries: Vec<u64>,
    /// A hash of the entries, so two tables compare without walking them.
    digest: u64,
}

impl PartialEq for Table {
    fn eq(&self, other: &Self) -> bool {
        self.entries.len() == other.entries.len() && self.digest == other.digest
    }
}

impl Eq for Table {}

fn digest(entries: &[u64]) -> u64 {
    if entries.is_empty() {
        return 0;
    }
    entries.iter().fold(FNV_OFFSET, |state, entry| (state ^ entry).wrapping_mul(FNV_PRIME))
}

impl Table {
    pub fn from_unsorted(mut entries: Vec<u64>) -> Table {
        entries.sort_unstable();
        entries.dedup();
        entries.shrink_to_fit();
        Table { digest: digest(&entries), entries }
    }

    /// A table read back from storage: `None` unless strictly ascending.
    pub fn from_sorted(entries: Vec<u64>) -> Option<Table> {
        if entries.windows(2).any(|pair| pair[0] >= pair[1]) {
            return None;
        }
        Some(Table { digest: digest(&entries), entries })
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn entries(&self) -> &[u64] {
        &self.entries
    }

    fn has(&self, entry: u64) -> bool {
        self.entries.binary_search(&entry).is_ok()
    }

    /// How many labels of the name the longest matching entry covers; 0
    /// when nothing matches. The name itself matches an exact or a suffix
    /// entry, each name above it only a suffix entry.
    pub fn longest(&self, name: &Suffixes) -> usize {
        if self.entries.is_empty() || name.len == 0 {
            return 0;
        }
        let full = mix(name.states[name.len - 1]) & !SUFFIX;
        if self.has(full) || self.has(full | SUFFIX) {
            return name.len;
        }
        (1..name.len).rev().find(|&labels| self.has(entry(name.states[labels - 1], true))).unwrap_or(0)
    }
}

/// A subscribed list: its entries and its own exceptions (`@@||name^`),
/// which count against this list only.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ListTable {
    pub entries: Table,
    pub exceptions: Table,
}

impl ListTable {
    pub fn longest(&self, name: &Suffixes) -> usize {
        if self.entries.is_empty() || self.exceptions.longest(name) > 0 {
            return 0;
        }
        self.entries.longest(name)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Block,
    /// Not blocked by any rule set.
    Allow,
    /// Asked of the rule set's upstream group.
    Forward,
}

impl Action {
    pub fn as_str(self) -> &'static str {
        match self {
            Action::Block => "block",
            Action::Allow => "allow",
            Action::Forward => "forward",
        }
    }
}

/// One rule set as the service uses it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleSet {
    pub key: String,
    pub action: Action,
    /// The upstream group of a `forward` rule set.
    pub group: usize,
    /// The entries written in the record.
    pub inline: Table,
    /// The entries of its subscription, once fetched.
    pub list: Option<Arc<ListTable>>,
}

impl RuleSet {
    pub fn matches(&self, name: &Suffixes) -> usize {
        let listed = self.list.as_ref().map_or(0, |list| list.longest(name));
        self.inline.longest(name).max(listed)
    }

    pub fn entries(&self) -> usize {
        self.inline.len() + self.list.as_ref().map_or(0, |list| list.entries.len())
    }
}

/// What the rules say about a name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Decision {
    /// The first `block` rule set that matched, when no `allow` set did.
    pub block: Option<usize>,
    /// The `allow` rule set that kept a block away.
    pub allow: Option<usize>,
    /// The `forward` rule set that picks the group.
    pub forward: Option<usize>,
}

/// The rule sets in force, ordered by key.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Rules {
    pub sets: Vec<RuleSet>,
}

impl Rules {
    pub fn new(mut sets: Vec<RuleSet>) -> Rules {
        sets.sort_by(|a, b| a.key.cmp(&b.key));
        Rules { sets }
    }

    pub fn is_empty(&self) -> bool {
        self.sets.is_empty()
    }

    /// Allow beats block; among `forward` sets the longest matching suffix
    /// wins, and of two as long the one with the smaller key.
    pub fn decide(&self, name: &[u8]) -> Decision {
        let mut decision = Decision { block: None, allow: None, forward: None };
        let Some(suffixes) = Suffixes::of_wire(name) else {
            return decision;
        };
        let matching = |action: Action| self.sets.iter().position(|set| set.action == action && set.matches(&suffixes) > 0);
        if let Some(block) = matching(Action::Block) {
            match matching(Action::Allow) {
                Some(allow) => decision.allow = Some(allow),
                None => {
                    decision.block = Some(block);
                    return decision;
                }
            }
        }
        let mut longest = 0;
        for (index, set) in self.sets.iter().enumerate().filter(|(_, set)| set.action == Action::Forward) {
            let labels = set.matches(&suffixes);
            if labels > longest {
                longest = labels;
                decision.forward = Some(index);
            }
        }
        decision
    }
}

/// How a line of a list was read.
#[derive(Debug, PartialEq, Eq)]
enum Line {
    /// Blank or a comment.
    Nothing,
    Entries,
    Skipped,
}

/// Names a hosts file lists for the machine itself.
const HOSTS_OWN_NAMES: [&[u8]; 11] = [
    b"localhost",
    b"localhost.localdomain",
    b"local",
    b"broadcasthost",
    b"ip6-localhost",
    b"ip6-loopback",
    b"ip6-localnet",
    b"ip6-mcastprefix",
    b"ip6-allnodes",
    b"ip6-allrouters",
    b"ip6-allhosts",
];

/// Reads a list fed in chunks of any size. A line cut by the end of a chunk
/// waits for the rest; a line longer than [`MAX_LINE`] is skipped without
/// being kept.
#[derive(Default)]
pub struct LineParser {
    pub entries: Vec<u64>,
    pub exceptions: Vec<u64>,
    /// Lines that are neither blank, a comment nor understood.
    pub skipped: u64,
    carry: Vec<u8>,
    /// Inside a line that is too long, until its end.
    discarding: bool,
    started: bool,
}

impl LineParser {
    pub fn feed(&mut self, mut chunk: &[u8]) {
        if !self.started && !chunk.is_empty() {
            self.started = true;
            chunk = chunk.strip_prefix(b"\xef\xbb\xbf").unwrap_or(chunk);
        }
        while !chunk.is_empty() {
            let (line, rest, ended) = match chunk.iter().position(|&byte| byte == b'\n') {
                Some(at) => (&chunk[..at], &chunk[at + 1..], true),
                None => (chunk, &chunk[chunk.len()..], false),
            };
            chunk = rest;
            if self.discarding {
                self.discarding = !ended;
                continue;
            }
            if self.carry.len() + line.len() > MAX_LINE {
                self.carry.clear();
                self.skipped += 1;
                self.discarding = !ended;
                continue;
            }
            if !ended {
                self.carry.extend_from_slice(line);
                break;
            }
            if self.carry.is_empty() {
                self.line(line);
            } else {
                let mut whole = std::mem::take(&mut self.carry);
                whole.extend_from_slice(line);
                self.line(&whole);
                whole.clear();
                self.carry = whole;
            }
        }
    }

    /// The end of the list: a last line without a newline counts.
    pub fn finish(&mut self) {
        if !self.discarding && !self.carry.is_empty() {
            let last = std::mem::take(&mut self.carry);
            self.line(&last);
        }
        self.carry = Vec::new();
        self.discarding = false;
    }

    /// Entries and exceptions read so far, repeats included.
    pub fn count(&self) -> usize {
        self.entries.len() + self.exceptions.len()
    }

    fn line(&mut self, line: &[u8]) {
        if self.read_line(line) == Line::Skipped {
            self.skipped += 1;
        }
    }

    fn read_line(&mut self, line: &[u8]) -> Line {
        let line = line.trim_ascii();
        if line.is_empty() || line[0] == b'#' || line[0] == b'!' || line[0] == b'[' {
            return Line::Nothing;
        }
        // A comment after the content: ` # …`.
        let line = match line.windows(2).position(|pair| pair[0].is_ascii_whitespace() && pair[1] == b'#') {
            Some(at) => line[..at].trim_ascii(),
            None => line,
        };
        if let Some(rule) = line.strip_prefix(b"@@||") {
            return self.adblock(rule, true);
        }
        if let Some(rule) = line.strip_prefix(b"||") {
            return self.adblock(rule, false);
        }
        for prefix in [&b"address="[..], b"server=", b"local="] {
            if let Some(rest) = line.strip_prefix(prefix) {
                return self.dnsmasq(rest);
            }
        }
        let mut words = line.split(|byte| byte.is_ascii_whitespace()).filter(|word| !word.is_empty());
        let Some(first) = words.next() else {
            return Line::Nothing;
        };
        if matches!(first, b"0.0.0.0" | b"127.0.0.1" | b"::" | b"::1") {
            return self.hosts(words);
        }
        if words.next().is_some() {
            return Line::Skipped;
        }
        let name = first.strip_prefix(b"*.").or_else(|| first.strip_prefix(b".")).unwrap_or(first);
        match name_entry(name, true) {
            Some(entry) => {
                self.entries.push(entry);
                Line::Entries
            }
            None => Line::Skipped,
        }
    }

    /// `||name^` and `||name^$important`: the name and everything under it.
    fn adblock(&mut self, rule: &[u8], exception: bool) -> Line {
        let name = match rule.strip_suffix(b"^$important").or_else(|| rule.strip_suffix(b"^")) {
            Some(name) => name,
            None => return Line::Skipped,
        };
        match name_entry(name, true) {
            Some(entry) => {
                if exception {
                    self.exceptions.push(entry);
                } else {
                    self.entries.push(entry);
                }
                Line::Entries
            }
            None => Line::Skipped,
        }
    }

    /// `/a.com/b.com/target`: every name between the slashes.
    fn dnsmasq(&mut self, rest: &[u8]) -> Line {
        let Some(rest) = rest.strip_prefix(b"/") else {
            return Line::Skipped;
        };
        let Some(end) = rest.iter().rposition(|&byte| byte == b'/') else {
            return Line::Skipped;
        };
        let mut found = Vec::new();
        for name in rest[..end].split(|&byte| byte == b'/') {
            match name_entry(name, true) {
                Some(entry) => found.push(entry),
                None => return Line::Skipped,
            }
        }
        if found.is_empty() {
            return Line::Skipped;
        }
        self.entries.extend(found);
        Line::Entries
    }

    /// The names after a hosts file's address, each one alone.
    fn hosts<'a>(&mut self, names: impl Iterator<Item = &'a [u8]>) -> Line {
        let mut line = Line::Nothing;
        for name in names {
            if HOSTS_OWN_NAMES.iter().any(|own| own.eq_ignore_ascii_case(name)) || name == b"0.0.0.0" {
                continue;
            }
            match name_entry(name, false) {
                Some(entry) => {
                    self.entries.push(entry);
                    line = Line::Entries;
                }
                None if line == Line::Nothing => line = Line::Skipped,
                None => {}
            }
        }
        line
    }
}

/// The two tables as stored in a blob: a 16-byte header (magic, entry
/// count, exception count, checksum of what follows), the entries, then the
/// exceptions, all little-endian.
pub const BLOB_MAGIC: &[u8; 4] = b"DNL1";
pub const BLOB_HEADER: usize = 16;

/// A checksum of the stored entries: a torn or damaged read shows.
pub fn checksum(entries: &[u64], exceptions: &[u64]) -> u32 {
    let mut state = 0x811c_9dc5u32;
    for value in entries.iter().chain(exceptions) {
        for byte in value.to_le_bytes() {
            state ^= byte as u32;
            state = state.wrapping_mul(0x0100_0193);
        }
    }
    state
}

pub fn blob_header(entries: &[u64], exceptions: &[u64]) -> [u8; BLOB_HEADER] {
    let mut header = [0u8; BLOB_HEADER];
    header[..4].copy_from_slice(BLOB_MAGIC);
    header[4..8].copy_from_slice(&(entries.len() as u32).to_le_bytes());
    header[8..12].copy_from_slice(&(exceptions.len() as u32).to_le_bytes());
    header[12..16].copy_from_slice(&checksum(entries, exceptions).to_le_bytes());
    header
}

/// The counts and checksum a header holds.
pub fn read_blob_header(header: &[u8]) -> Option<(usize, usize, u32)> {
    if header.len() < BLOB_HEADER || &header[..4] != BLOB_MAGIC {
        return None;
    }
    let word = |at: usize| u32::from_le_bytes([header[at], header[at + 1], header[at + 2], header[at + 3]]);
    Some((word(4) as usize, word(8) as usize, word(12)))
}

/// The whole blob at once, for the tests of the format.
#[cfg(test)]
pub fn encode_blob(list: &ListTable) -> Vec<u8> {
    let mut out = Vec::with_capacity(BLOB_HEADER + 8 * (list.entries.len() + list.exceptions.len()));
    out.extend_from_slice(&blob_header(list.entries.entries(), list.exceptions.entries()));
    for value in list.entries.entries().iter().chain(list.exceptions.entries()) {
        out.extend_from_slice(&value.to_le_bytes());
    }
    out
}

/// Reads a whole blob back. `None` when it does not add up.
#[cfg(test)]
pub fn decode_blob(bytes: &[u8]) -> Option<ListTable> {
    let (entries, exceptions, sum) = read_blob_header(bytes)?;
    if bytes.len() != BLOB_HEADER + 8 * (entries + exceptions) {
        return None;
    }
    let values: Vec<u64> = bytes[BLOB_HEADER..].chunks_exact(8).map(|chunk| u64::from_le_bytes(chunk.try_into().unwrap_or_default())).collect();
    if checksum(&values[..entries], &values[entries..]) != sum {
        return None;
    }
    let exception_values = values[entries..].to_vec();
    let mut entry_values = values;
    entry_values.truncate(entries);
    Some(ListTable { entries: Table::from_sorted(entry_values)?, exceptions: Table::from_sorted(exception_values)? })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::name_from_text;

    fn suffixes(name: &str) -> Suffixes {
        Suffixes::of_wire(&name_from_text(name).unwrap()).unwrap()
    }

    fn table(domains: &[&str]) -> Table {
        Table::from_unsorted(domains.iter().map(|domain| domain_entry(domain).unwrap_or_else(|| panic!("{domain}"))).collect())
    }

    fn set(key: &str, action: Action, group: usize, domains: &[&str]) -> RuleSet {
        RuleSet { key: key.into(), action, group, inline: table(domains), list: None }
    }

    #[test]
    fn the_hash_is_fixed_and_runs_from_the_right() {
        // Stored tables depend on these values: they must never change.
        let suffix = name_entry(b"example.com", true).unwrap();
        let exact = name_entry(b"example.com", false).unwrap();
        assert_eq!(suffix & 1, 1);
        assert_eq!(exact & 1, 0);
        assert_eq!(suffix & !1, exact, "the flag is the only difference");
        assert_eq!(name_entry(b"Example.COM.", true), Some(suffix), "case and a trailing dot do not matter");
        // The state of a suffix is shared by every name under it.
        let name = suffixes("www.example.com");
        assert_eq!(name.len(), 3);
        assert_eq!(entry(name.states[1], true), suffix);
        assert_eq!(entry(name.states[0], true), name_entry(b"com", true).unwrap());
        // Labels are kept apart: ab.c is not a.bc.
        assert_ne!(name_entry(b"ab.c", false), name_entry(b"a.bc", false));
        assert_ne!(name_entry(b"abc", false), name_entry(b"ab.c", false));
    }

    #[test]
    fn the_hash_values_are_pinned() {
        // A change here breaks every table stored on disk.
        assert_eq!(mix(add_label(FNV_OFFSET, b"com")), {
            let mut state = FNV_OFFSET;
            for byte in b"com." {
                state ^= *byte as u64;
                state = state.wrapping_mul(FNV_PRIME);
            }
            mix(state)
        });
        assert_eq!(mix(0), 0);
        assert_eq!(mix(1), 0xb456_bcfc_34c2_cb2c);
        assert_eq!(name_entry(b"example.com", true), Some(0x9d06_9aca_7c26_3b6b));
        assert_eq!(name_entry(b"www.example.com", false), Some(0xab93_a107_1599_8a0a));
    }

    #[test]
    fn names_are_checked() {
        for bad in ["", ".", "a..b", "a b", "ü.example", &"a".repeat(64), &vec!["a".repeat(63); 4].join("."), "a/b", "a*b"] {
            assert_eq!(name_entry(bad.as_bytes(), true), None, "{bad:?}");
        }
        assert!(name_entry("a".repeat(63).as_bytes(), true).is_some());
        assert!(name_entry(format!("{}.{}.{}.{}", "a".repeat(63), "a".repeat(63), "a".repeat(63), "a".repeat(61)).as_bytes(), true).is_some(), "253 bytes");
        assert!(name_entry(b"_dmarc.example.com", false).is_some());
        assert_eq!(domain_entry("=host.example.com"), name_entry(b"host.example.com", false));
        for same in ["example.com", "*.example.com", ".example.com", " example.com "] {
            assert_eq!(domain_entry(same), name_entry(b"example.com", true), "{same}");
        }
        assert_eq!(domain_entry("=*.example.com"), None);
        assert_eq!(domain_entry("*"), None);
    }

    #[test]
    fn exact_and_suffix_entries_match_as_they_should() {
        let t = table(&["example.com", "=host.example.org", "=only.example.net"]);
        assert_eq!(t.longest(&suffixes("example.com")), 2);
        assert_eq!(t.longest(&suffixes("www.example.com")), 2);
        assert_eq!(t.longest(&suffixes("a.b.example.com")), 2);
        assert_eq!(t.longest(&suffixes("notexample.com")), 0);
        assert_eq!(t.longest(&suffixes("com")), 0);
        assert_eq!(t.longest(&suffixes("host.example.org")), 3);
        assert_eq!(t.longest(&suffixes("www.host.example.org")), 0, "an exact entry covers the name only");
        assert_eq!(t.longest(&suffixes("example.org")), 0);
        assert_eq!(t.longest(&suffixes("WWW.Example.COM")), 2);
        let both = table(&["example.com", "=www.example.com"]);
        assert_eq!(both.longest(&suffixes("www.example.com")), 3, "the longest entry");
        assert!(Suffixes::of_wire(&[0]).is_none(), "the root");
        assert!(Suffixes::of_wire(&[3, b'a', b'b']).is_none(), "cut short");
    }

    #[test]
    fn tables_sort_dedup_and_search() {
        let entries: Vec<u64> = (0..1000u64).map(|i| name_entry(format!("host{}.example", i % 600).as_bytes(), i % 2 == 0).unwrap()).collect();
        let t = Table::from_unsorted(entries);
        assert!(t.entries().windows(2).all(|pair| pair[0] < pair[1]));
        assert_eq!(t.len(), 600);
        for i in 0..600 {
            assert!(t.has(name_entry(format!("host{i}.example").as_bytes(), i % 2 == 0).unwrap()), "{i}");
        }
        assert!(!t.has(name_entry(b"host600.example", true).unwrap()));
        assert!(Table::from_sorted(vec![1, 2, 2]).is_none());
        assert!(Table::from_sorted(vec![3, 2]).is_none());
        assert_eq!(Table::from_sorted(t.entries().to_vec()).unwrap(), t);
        assert_ne!(Table::from_unsorted(vec![4, 6]), Table::from_unsorted(vec![4, 8]));
    }

    #[test]
    fn allow_beats_block_and_the_longest_forward_suffix_picks_the_group() {
        let rules = Rules::new(vec![
            set("ads", Action::Block, 0, &["ads.example", "tracker.example"]),
            set("ok", Action::Allow, 0, &["=good.ads.example"]),
            set("cn", Action::Forward, 1, &["cn"]),
            set("b-corp", Action::Forward, 2, &["corp.cn", "ads.example"]),
            set("a-corp", Action::Forward, 3, &["corp.cn"]),
        ]);
        let keys: Vec<&str> = rules.sets.iter().map(|set| set.key.as_str()).collect();
        assert_eq!(keys, ["a-corp", "ads", "b-corp", "cn", "ok"]);
        let decide = |name: &str| rules.decide(&name_from_text(name).unwrap());
        assert_eq!(decide("x.ads.example"), Decision { block: Some(1), allow: None, forward: None });
        assert_eq!(decide("tracker.example").block, Some(1));
        let lifted = decide("good.ads.example");
        assert_eq!((lifted.block, lifted.allow), (None, Some(4)));
        assert_eq!(lifted.forward, Some(2), "a name kept from a block is still forwarded by the rules");
        assert_eq!(decide("www.baidu.cn").forward, Some(3));
        assert_eq!(decide("mail.corp.cn").forward, Some(0), "same length: the smaller key");
        assert_eq!(decide("example.org"), Decision { block: None, allow: None, forward: None });
        assert_eq!(rules.decide(&[0]), Decision { block: None, allow: None, forward: None });
    }

    #[test]
    fn a_lists_exceptions_count_for_that_list_only() {
        let mut parser = LineParser::default();
        parser.feed(b"||ads.example^\n@@||cdn.ads.example^\n");
        parser.finish();
        let list = ListTable { entries: Table::from_unsorted(parser.entries), exceptions: Table::from_unsorted(parser.exceptions) };
        assert_eq!(list.longest(&suffixes("x.ads.example")), 2);
        assert_eq!(list.longest(&suffixes("cdn.ads.example")), 0);
        assert_eq!(list.longest(&suffixes("img.cdn.ads.example")), 0);
        let blocked = RuleSet { list: Some(Arc::new(list)), ..set("list", Action::Block, 0, &[]) };
        let other = set("mine", Action::Block, 0, &["=cdn.ads.example"]);
        let rules = Rules::new(vec![blocked.clone()]);
        assert_eq!(rules.decide(&name_from_text("cdn.ads.example").unwrap()).block, None);
        let rules = Rules::new(vec![blocked.clone(), other]);
        assert_eq!(rules.decide(&name_from_text("cdn.ads.example").unwrap()).block, Some(1), "another rule set still blocks it");
        let with_inline = RuleSet { inline: table(&["=cdn.ads.example"]), ..blocked };
        assert_eq!(with_inline.matches(&suffixes("cdn.ads.example")), 3, "the record's own domains are not the list's");
    }

    fn parse(text: &str) -> LineParser {
        let mut parser = LineParser::default();
        parser.feed(text.as_bytes());
        parser.finish();
        parser
    }

    fn sorted(entries: &[u64]) -> Vec<u64> {
        Table::from_unsorted(entries.to_vec()).entries().to_vec()
    }

    #[test]
    fn every_list_format_is_read() {
        let parsed = parse(concat!(
            "# comment\n",
            "! adblock comment\n",
            "[Adblock Plus 2.0]\n",
            "\n",
            "0.0.0.0 a.example b.example # trailing\n",
            "127.0.0.1 localhost\n",
            "::1 ip6-localhost c.example\n",
            ":: d.example\r\n",
            "e.example\n",
            "*.f.example\n",
            ".g.example\n",
            "||h.example^\n",
            "||i.example^$important\n",
            "@@||j.example^\n",
            "address=/k.example/l.example/0.0.0.0\n",
            "server=/m.example/1.2.3.4\n",
            "local=/n.example/\n",
            "||o.example^$third-party\n",
            "||p.example/path^\n",
            "||*.q.example^\n",
            "192.168.1.1 router.example\n",
            "two words\n",
            "ü.example\n",
            "address=/#/0.0.0.0\n",
            "r.example",
        ));
        let exact = ["a.example", "b.example", "c.example", "d.example"].map(|name| name_entry(name.as_bytes(), false).unwrap());
        let suffix = ["e.example", "f.example", "g.example", "h.example", "i.example", "k.example", "l.example", "m.example", "n.example", "r.example"]
            .map(|name| name_entry(name.as_bytes(), true).unwrap());
        let mut expected: Vec<u64> = exact.to_vec();
        expected.extend(suffix);
        assert_eq!(sorted(&parsed.entries), sorted(&expected));
        assert_eq!(parsed.exceptions, vec![name_entry(b"j.example", true).unwrap()]);
        assert_eq!(parsed.skipped, 7, "o, p, q, the router line, two words, non-ASCII, address=/#/");
    }

    #[test]
    fn a_line_cut_between_chunks_is_read_whole() {
        let text = "0.0.0.0 first.example\n||second.example^\nthird.example\r\n";
        let whole = parse(text);
        for size in 1..text.len() {
            let mut parser = LineParser::default();
            for chunk in text.as_bytes().chunks(size) {
                parser.feed(chunk);
            }
            parser.finish();
            assert_eq!(parser.entries, whole.entries, "chunks of {size}");
            assert_eq!(parser.skipped, 0);
        }
        assert_eq!(whole.entries.len(), 3);
    }

    #[test]
    fn an_overlong_line_is_skipped_without_being_kept() {
        let mut parser = LineParser::default();
        parser.feed(b"a.example\n");
        let long = vec![b'x'; MAX_LINE + 10];
        for chunk in long.chunks(1000) {
            parser.feed(chunk);
            assert!(parser.carry.len() <= MAX_LINE);
        }
        parser.feed(b"yyy\nb.example\n");
        parser.feed(&vec![b'z'; MAX_LINE + 1]);
        parser.finish();
        assert_eq!(parser.entries, vec![name_entry(b"a.example", true).unwrap(), name_entry(b"b.example", true).unwrap()]);
        assert_eq!(parser.skipped, 2);
        // A byte-order mark at the start is not part of the first name.
        let bom = parse("\u{feff}a.example\n");
        assert_eq!(bom.entries, vec![name_entry(b"a.example", true).unwrap()]);
    }

    #[test]
    fn a_blob_reads_back_and_a_damaged_one_does_not() {
        let list = ListTable { entries: table(&["a.example", "=b.example"]), exceptions: table(&["c.example"]) };
        let blob = encode_blob(&list);
        assert_eq!(blob.len(), BLOB_HEADER + 24);
        assert_eq!(&blob[..4], BLOB_MAGIC);
        assert_eq!(decode_blob(&blob), Some(list));
        let mut damaged = blob.clone();
        damaged[20] ^= 1;
        assert_eq!(decode_blob(&damaged), None);
        assert_eq!(decode_blob(&blob[..blob.len() - 1]), None);
        assert_eq!(decode_blob(b"nope"), None);
        let empty = ListTable::default();
        assert_eq!(decode_blob(&encode_blob(&empty)), Some(empty));
    }
}
