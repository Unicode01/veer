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
//! How subscribed lists become entries is in `formats`.
//! Design: docs/plugins/dns_core/DESIGN.md §10.

use std::sync::Arc;

use crate::clients::{ClientSet, View};

const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;
/// The bit that makes an entry a suffix entry.
const SUFFIX: u64 = 1;
/// The most labels a name has (255 bytes in wire form).
const MAX_LABELS: usize = 128;
/// The longest name in text form, without the trailing dot.
pub const MAX_NAME_TEXT: usize = 253;
const MAX_LABEL: usize = 63;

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

/// The entry for the name of `entry` alone.
pub fn exact(entry: u64) -> u64 {
    entry & !SUFFIX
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

/// A sorted array of entries without repeats, and without the name alone
/// where its suffix entry covers it.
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
        // The two entries of a name are neighbours, the suffix entry last.
        entries.dedup_by(|next, kept| {
            let same = exact(*next) == exact(*kept);
            if same {
                *kept |= *next;
            }
            same
        });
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
    /// The clients it is limited to; None is for everyone.
    pub clients: Option<ClientSet>,
    /// It names no domains and has no list, so it is for every name of its
    /// clients.
    pub any: bool,
}

impl RuleSet {
    /// Whether it says something about `name`: how many labels of it an
    /// entry matches, 0 for one that is for every name.
    fn applies(&self, name: Option<&Suffixes>) -> Option<usize> {
        match name.map_or(0, |name| self.matches(name)) {
            0 => self.any.then_some(0),
            labels => Some(labels),
        }
    }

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
    /// wins, of two as long the one limited to clients, then the one with
    /// the smaller key. A limited set counts only for clients whose `view`
    /// has it.
    pub fn decide(&self, name: &[u8], view: View) -> Decision {
        let mut decision = Decision { block: None, allow: None, forward: None };
        let suffixes = Suffixes::of_wire(name);
        let sets = |action: Action| self.sets.iter().enumerate().filter(move |(place, set)| set.action == action && (set.clients.is_none() || view.has(*place)));
        let matching = |action: Action| sets(action).find(|(_, set)| set.applies(suffixes.as_ref()).is_some()).map(|(place, _)| place);
        if let Some(block) = matching(Action::Block) {
            match matching(Action::Allow) {
                Some(allow) => decision.allow = Some(allow),
                None => {
                    decision.block = Some(block);
                    return decision;
                }
            }
        }
        let mut best = None;
        for (place, set) in sets(Action::Forward) {
            let rank = set.applies(suffixes.as_ref()).map(|labels| (labels, set.clients.is_some()));
            if rank > best {
                best = rank;
                decision.forward = Some(place);
            }
        }
        decision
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
    let values: Vec<u64> = bytes[BLOB_HEADER..].as_chunks::<8>().0.iter().copied().map(u64::from_le_bytes).collect();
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
        RuleSet { key: key.into(), action, group, inline: table(domains), list: None, clients: None, any: false }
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
        // A name written both ways is kept once, with what is under it.
        let both = table(&["=a.example", "a.example", "=a.example", "=b.example", "a.example"]);
        assert_eq!(both, table(&["a.example", "=b.example"]));
        assert_eq!(both.longest(&suffixes("x.a.example")), 2);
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
        let decide = |name: &str| rules.decide(&name_from_text(name).unwrap(), View::default());
        assert_eq!(decide("x.ads.example"), Decision { block: Some(1), allow: None, forward: None });
        assert_eq!(decide("tracker.example").block, Some(1));
        let lifted = decide("good.ads.example");
        assert_eq!((lifted.block, lifted.allow), (None, Some(4)));
        assert_eq!(lifted.forward, Some(2), "a name kept from a block is still forwarded by the rules");
        assert_eq!(decide("www.baidu.cn").forward, Some(3));
        assert_eq!(decide("mail.corp.cn").forward, Some(0), "same length: the smaller key");
        assert_eq!(decide("example.org"), Decision { block: None, allow: None, forward: None });
        assert_eq!(rules.decide(&[0], View::default()), Decision { block: None, allow: None, forward: None });
    }

    #[test]
    fn a_rule_set_limited_to_clients_counts_for_them_alone() {
        let limited = |set: RuleSet| RuleSet { any: set.inline.is_empty(), clients: Some(ClientSet::default()), ..set };
        let rules = Rules::new(vec![
            set("a-cn", Action::Forward, 1, &["cn"]),
            set("b-ads", Action::Block, 0, &["ads.example"]),
            limited(set("c-tv", Action::Allow, 0, &[])),
            limited(set("d-kids", Action::Block, 0, &["games.example"])),
            limited(set("e-cn", Action::Forward, 2, &["cn"])),
            limited(set("f-all", Action::Forward, 3, &[])),
            limited(set("g-all", Action::Forward, 4, &[])),
        ]);
        let decide = |name: &str, sets: &[usize]| {
            let decision = rules.decide(&name_from_text(name).unwrap(), View { sets: sets.iter().map(|set| 1 << set).sum(), group: 0 });
            (decision.block, decision.allow, decision.forward)
        };
        assert_eq!(decide("games.example", &[]), (None, None, None));
        assert_eq!(decide("games.example", &[3]), (Some(3), None, None));
        assert_eq!(decide("ads.example", &[3]), (Some(1), None, None));
        assert_eq!(decide("ads.example", &[2]), (None, Some(2), None), "without domains it is for every name");
        assert_eq!(decide("www.cn", &[]), (None, None, Some(0)));
        assert_eq!(decide("www.cn", &[4]), (None, None, Some(4)), "of two as long the limited one");
        assert_eq!(decide("www.cn", &[5]), (None, None, Some(0)), "one for every name matches the least");
        assert_eq!(decide("www.org", &[6, 5]), (None, None, Some(5)), "then the smaller key");
        assert_eq!(rules.decide(&[0], View { sets: 1 << 5, group: 0 }).forward, Some(5), "every name: the root, too");
    }

    #[test]
    fn a_lists_exceptions_count_for_that_list_only() {
        let list = ListTable { entries: table(&["ads.example"]), exceptions: table(&["cdn.ads.example"]) };
        assert_eq!(list.longest(&suffixes("x.ads.example")), 2);
        assert_eq!(list.longest(&suffixes("cdn.ads.example")), 0);
        assert_eq!(list.longest(&suffixes("img.cdn.ads.example")), 0);
        let blocked = RuleSet { list: Some(Arc::new(list)), ..set("list", Action::Block, 0, &[]) };
        let other = set("mine", Action::Block, 0, &["=cdn.ads.example"]);
        let rules = Rules::new(vec![blocked.clone()]);
        assert_eq!(rules.decide(&name_from_text("cdn.ads.example").unwrap(), View::default()).block, None);
        let rules = Rules::new(vec![blocked.clone(), other]);
        assert_eq!(rules.decide(&name_from_text("cdn.ads.example").unwrap(), View::default()).block, Some(1), "another rule set still blocks it");
        let with_inline = RuleSet { inline: table(&["=cdn.ads.example"]), ..blocked };
        assert_eq!(with_inline.matches(&suffixes("cdn.ads.example")), 3, "the record's own domains are not the list's");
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
