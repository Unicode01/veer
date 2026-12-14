//! NPTv6 (RFC 6296) of IPv6 egress targets in mode "nptv6"
//! (docs/EGRESS-IPV6.md): the prefixes of a target's record, the block its
//! LAN prefix maps to, and the checksum-neutral translation the TC
//! programs do (`nptv6_*` in forward-tc-bpf.c), which
//! [`Nptv6Rule::translate`] mirrors for the tests.
//!
//! The translation replaces the prefix bits of an address and adds the
//! one's complement difference of the two prefixes to one 16-bit word
//! outside the prefix: word 3 (the subnet ID) for a prefix of /48 or
//! shorter, else the first of words 4-7 that is not 0xffff. The 16-bit
//! one's complement sum of the address does not change, so neither does
//! any checksum over it. A result of 0xffff is written as 0, and an
//! address whose words 4-7 are all 0xffff has no translation, as in
//! RFC 6296 section 3.5 and Linux's ip6t_NPT.

use std::collections::BTreeMap;
use std::fmt;
use std::net::Ipv6Addr;

use anyhow::{anyhow, Result};

/// The longest prefix NPTv6 translates (the interface identifier stays).
pub const NPTV6_MAX_PREFIX_LEN: u8 = 64;

/// An IPv6 prefix with no bits set after its length.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Nptv6Prefix {
    pub addr: Ipv6Addr,
    pub len: u8,
}

fn masked(addr: Ipv6Addr, len: u8) -> Ipv6Addr {
    let mask = if len == 0 { 0 } else { u128::MAX << (128 - u32::from(len.min(128))) };
    Ipv6Addr::from(u128::from(addr) & mask)
}

impl Nptv6Prefix {
    /// Parses "addr/len"; bits after the length are an error.
    pub fn parse(text: &str) -> Result<Nptv6Prefix> {
        let text = text.trim();
        let (addr, len) = text.split_once('/').ok_or_else(|| anyhow!("{text:?} is not an IPv6 prefix (address/length)"))?;
        let addr: Ipv6Addr = addr.parse().map_err(|_| anyhow!("{text:?} is not an IPv6 prefix"))?;
        let len: u8 = len.parse().ok().filter(|len| *len <= 128).ok_or_else(|| anyhow!("{text:?} has an invalid prefix length"))?;
        if masked(addr, len) != addr {
            return Err(anyhow!("{text:?} has bits set after /{len}"));
        }
        Ok(Nptv6Prefix { addr, len })
    }

    /// Whether the prefix holds `addr`.
    pub fn contains(&self, addr: Ipv6Addr) -> bool {
        masked(addr, self.len) == self.addr
    }

    /// Whether the two prefixes share an address.
    pub fn overlaps(&self, other: &Nptv6Prefix) -> bool {
        let len = self.len.min(other.len);
        masked(self.addr, len) == masked(other.addr, len)
    }

    /// The block `lan` maps to behind `prefix` (no longer than `lan`): the
    /// bits of `prefix`, then those of `lan` up to its length. A LAN that
    /// is subnet k of one delegated prefix maps to subnet k of another.
    pub fn mapped(lan: &Nptv6Prefix, prefix: &Nptv6Prefix) -> Nptv6Prefix {
        let keep = if prefix.len == 0 { 0 } else { u128::MAX << (128 - u32::from(prefix.len)) };
        let bits = (u128::from(prefix.addr) & keep) | (u128::from(lan.addr) & !keep);
        Nptv6Prefix { addr: masked(Ipv6Addr::from(bits), lan.len), len: lan.len }
    }
}

impl fmt::Display for Nptv6Prefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.len)
    }
}

/// One's complement addition of two 16-bit words.
fn add16(a: u16, b: u16) -> u16 {
    let sum = u32::from(a) + u32::from(b);
    ((sum & 0xffff) + (sum >> 16)) as u16
}

fn sum16(addr: Ipv6Addr) -> u16 {
    addr.segments().iter().fold(0, |sum, word| add16(sum, *word))
}

/// The translation of the addresses of one prefix into another of the
/// same length, as struct nptv6_rule_v1 holds it (packet byte order).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Nptv6Rule {
    /// The first 64 bits of the prefix written.
    pub prefix: [u8; 8],
    /// The bits of the prefix.
    pub mask: [u8; 8],
    /// What is added to the adjusted word.
    pub adjustment: [u8; 2],
    /// 3 for a prefix of /48 or shorter, else 0 (the first of words 4-7
    /// that is not 0xffff).
    pub adj_word: u8,
}

impl Nptv6Rule {
    /// The translation of `from` into `to`, both of the same length, at
    /// most [`NPTV6_MAX_PREFIX_LEN`].
    pub fn new(from: &Nptv6Prefix, to: &Nptv6Prefix) -> Nptv6Rule {
        debug_assert_eq!(from.len, to.len);
        let len = to.len.min(NPTV6_MAX_PREFIX_LEN);
        let mask = masked(Ipv6Addr::from(u128::MAX), len).octets();
        let prefix = to.addr.octets();
        Nptv6Rule {
            prefix: prefix[..8].try_into().expect("8 bytes"),
            mask: mask[..8].try_into().expect("8 bytes"),
            adjustment: add16(sum16(from.addr), !sum16(to.addr)).to_be_bytes(),
            adj_word: if len <= 48 { 3 } else { 0 },
        }
    }

    /// What the TC programs write for `addr`, None for an address they
    /// drop (words 4-7 all 0xffff behind a prefix longer than /48).
    pub fn translate(&self, addr: Ipv6Addr) -> Option<Ipv6Addr> {
        let mut bytes = addr.octets();
        for i in 0..8 {
            bytes[i] = (bytes[i] & !self.mask[i]) | self.prefix[i];
        }
        let mut words = Ipv6Addr::from(bytes).segments();
        let index = if self.adj_word == 3 { 3 } else { (4..8).find(|&i| words[i] != 0xffff)? };
        let word = add16(words[index], u16::from_be_bytes(self.adjustment));
        words[index] = if word == 0xffff { 0 } else { word };
        Some(Ipv6Addr::from(words))
    }
}

/// The direction of a translation entry: egress rewrites sources from the
/// LAN prefix, ingress destinations back to it.
pub const NPTV6_DIR_EGRESS: u32 = 0;
pub const NPTV6_DIR_INGRESS: u32 = 1;

/// A target in mode "nptv6" whose exit is up, as the plan takes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Nptv6Exit {
    pub egress_id: u32,
    pub out_interface: String,
    pub ifindex: i32,
    /// Whether the exit's frames carry a link-layer (Ethernet) header.
    pub l2: bool,
    pub lan: Nptv6Prefix,
    /// The block of the line's prefix the LAN prefix maps to.
    pub mapped: Nptv6Prefix,
}

/// Where a translation applies: the exit, the direction and the prefix
/// the address (source on egress, destination on ingress) is in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Nptv6EntryKey {
    pub ifindex: u32,
    pub dir: u32,
    pub prefix: Nptv6Prefix,
}

/// What the exits of the targets in mode "nptv6" translate.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Nptv6Plan {
    pub entries: BTreeMap<Nptv6EntryKey, Nptv6Rule>,
    /// The exits that run the programs, by ifindex: whether each has a
    /// link-layer header.
    pub exits: BTreeMap<i64, bool>,
    /// The targets left out, with why: their IPv6 side is down.
    pub errors: BTreeMap<u32, String>,
    /// A target waits for programs a reconcile has yet to attach.
    pub awaiting_attach: bool,
}

/// Plans the translations of `targets`, by egress_id. A target is left out
/// when its block holds an address of this host (`local`: address and
/// interface), which the translation would take from it, or when its
/// prefixes overlap those of a target before it on the same exit (two
/// targets with the same pair share it). With `attached` (the exits whose
/// programs a reconcile attached) a target on another exit waits for the
/// next reconcile.
pub fn plan_nptv6(targets: &[Nptv6Exit], local: &[(Ipv6Addr, String)], attached: Option<&BTreeMap<i64, bool>>) -> Nptv6Plan {
    let mut plan = Nptv6Plan::default();
    let mut ordered: Vec<&Nptv6Exit> = targets.iter().collect();
    ordered.sort_by_key(|target| target.egress_id);
    let mut accepted: Vec<&Nptv6Exit> = Vec::new();
    for target in ordered {
        if let Some((addr, ifname)) = local.iter().find(|(addr, _)| target.mapped.contains(*addr)) {
            plan.errors.insert(target.egress_id, format!("{} holds address {addr} of {ifname:?}", target.mapped));
            continue;
        }
        let mut shared = false;
        let mut conflict = None;
        for other in accepted.iter().filter(|other| other.ifindex == target.ifindex) {
            if other.lan == target.lan && other.mapped == target.mapped {
                shared = true;
            } else if [other.lan, other.mapped].iter().any(|a| [target.lan, target.mapped].iter().any(|b| a.overlaps(b))) {
                conflict = Some(other.egress_id);
                break;
            }
        }
        if let Some(other) = conflict {
            plan.errors.insert(target.egress_id, format!("its prefixes overlap those of egress target {other} on {:?}", target.out_interface));
            continue;
        }
        let ifindex = i64::from(target.ifindex);
        if attached.is_some_and(|attached| attached.get(&ifindex) != Some(&target.l2)) {
            plan.errors.insert(target.egress_id, format!("waiting for the NPTv6 programs on {:?}", target.out_interface));
            plan.awaiting_attach = true;
            continue;
        }
        plan.exits.insert(ifindex, target.l2);
        if !shared {
            let index = target.ifindex as u32;
            plan.entries.insert(Nptv6EntryKey { ifindex: index, dir: NPTV6_DIR_EGRESS, prefix: target.lan }, Nptv6Rule::new(&target.lan, &target.mapped));
            plan.entries.insert(Nptv6EntryKey { ifindex: index, dir: NPTV6_DIR_INGRESS, prefix: target.mapped }, Nptv6Rule::new(&target.mapped, &target.lan));
        }
        accepted.push(target);
    }
    plan
}

#[cfg(test)]
mod tests {
    use super::*;

    fn prefix(text: &str) -> Nptv6Prefix {
        Nptv6Prefix::parse(text).unwrap()
    }

    fn addr(text: &str) -> Ipv6Addr {
        text.parse().unwrap()
    }

    #[test]
    fn rfc6296_example() {
        // RFC 6296 section 3.6's example, both ways.
        let internal = prefix("fd01:203:405::/48");
        let external = prefix("2001:db8:1::/48");
        let out = Nptv6Rule::new(&internal, &external);
        assert_eq!(out.adj_word, 3);
        assert_eq!(out.translate(addr("fd01:203:405:1::1234")), Some(addr("2001:db8:1:d550::1234")));
        let back = Nptv6Rule::new(&external, &internal);
        assert_eq!(back.translate(addr("2001:db8:1:d550::1234")), Some(addr("fd01:203:405:1::1234")));
    }

    #[test]
    fn translation_keeps_the_checksum_and_goes_back() {
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = move || {
            seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
            seed
        };
        for (lan, line) in [
            ("2001:db8:a:5::/64", "2001:db8:b2:77::/64"),
            ("fd00:1234:5678:9a00::/56", "2001:db8:ff00:ab00::/56"),
            ("fd12:3456:789a::/48", "2001:db8:1::/48"),
            ("fd12:3450::/28", "2001:db0::/28"),
            ("2001:db8:a:50::/60", "2a02:1:2:30::/60"),
        ] {
            let (lan, line) = (prefix(lan), prefix(line));
            let out = Nptv6Rule::new(&lan, &line);
            let back = Nptv6Rule::new(&line, &lan);
            for _ in 0..2000 {
                let low = (u128::from(next()) << 64 | u128::from(next())) & (u128::MAX >> lan.len);
                let inside = Ipv6Addr::from(u128::from(lan.addr) | low);
                let Some(outside) = out.translate(inside) else {
                    assert!(lan.len > 48 && inside.segments()[4..].iter().all(|word| *word == 0xffff));
                    continue;
                };
                assert!(line.contains(outside), "{inside} -> {outside} outside {line}");
                assert_eq!(sum16(inside) == 0xffff || sum16(inside) == 0, sum16(outside) == 0xffff || sum16(outside) == 0);
                if sum16(inside) != 0xffff && sum16(inside) != 0 {
                    assert_eq!(sum16(inside), sum16(outside), "{inside} -> {outside}");
                }
                assert_eq!(back.translate(outside), Some(inside), "{inside} -> {outside} and back");
            }
        }
    }

    #[test]
    fn an_identifier_of_all_ones_has_no_translation() {
        let out = Nptv6Rule::new(&prefix("2001:db8:a::/64"), &prefix("2001:db8:b::/64"));
        assert_eq!(out.translate(addr("2001:db8:a::ffff:ffff:ffff:ffff")), None);
        // The first word that is not 0xffff takes the difference.
        let mapped = out.translate(addr("2001:db8:a::ffff:1:ffff:ffff")).unwrap();
        assert_eq!(mapped.segments()[..4], [0x2001, 0xdb8, 0xb, 0]);
        assert_eq!(mapped.segments()[4], 0xffff);
        assert_ne!(mapped.segments()[5], 1);
        // A /48 adjusts the subnet ID instead.
        let wide = Nptv6Rule::new(&prefix("2001:db8:a::/48"), &prefix("2001:db8:b::/48"));
        assert!(wide.translate(addr("2001:db8:a:0:ffff:ffff:ffff:ffff")).is_some());
    }

    #[test]
    fn mapped_blocks_keep_the_subnet_of_the_lan() {
        assert_eq!(Nptv6Prefix::mapped(&prefix("2001:db8:a:5::/64"), &prefix("2001:db8:b200::/56")), prefix("2001:db8:b200:5::/64"));
        assert_eq!(Nptv6Prefix::mapped(&prefix("2001:db8:a:5::/64"), &prefix("2001:db8:b2:9::/64")), prefix("2001:db8:b2:9::/64"));
        assert_eq!(Nptv6Prefix::mapped(&prefix("fd00:0:0:a5::/64"), &prefix("2001:db8:b2::/48")), prefix("2001:db8:b2:a5::/64"));
    }

    fn exit(egress_id: u32, ifindex: i32, lan: &str, mapped: &str) -> Nptv6Exit {
        Nptv6Exit { egress_id, out_interface: format!("wan{ifindex}"), ifindex, l2: true, lan: prefix(lan), mapped: prefix(mapped) }
    }

    #[test]
    fn plans_entries_both_ways_per_exit() {
        let targets = [exit(2, 7, "2001:db8:a::/64", "2001:db8:b2::/64"), exit(1, 8, "2001:db8:a::/64", "2001:db8:c3:1::/64")];
        let plan = plan_nptv6(&targets, &[], None);
        assert!(plan.errors.is_empty() && !plan.awaiting_attach);
        assert_eq!(plan.exits, BTreeMap::from([(7, true), (8, true)]));
        assert_eq!(plan.entries.len(), 4);
        let out = plan.entries[&Nptv6EntryKey { ifindex: 7, dir: NPTV6_DIR_EGRESS, prefix: prefix("2001:db8:a::/64") }];
        assert_eq!(out.translate(addr("2001:db8:a::42")).map(|a| prefix("2001:db8:b2::/64").contains(a)), Some(true));
        let back = plan.entries[&Nptv6EntryKey { ifindex: 7, dir: NPTV6_DIR_INGRESS, prefix: prefix("2001:db8:b2::/64") }];
        assert_eq!(back.translate(out.translate(addr("2001:db8:a::42")).unwrap()), Some(addr("2001:db8:a::42")));
        assert!(plan.entries.contains_key(&Nptv6EntryKey { ifindex: 8, dir: NPTV6_DIR_INGRESS, prefix: prefix("2001:db8:c3:1::/64") }));
    }

    #[test]
    fn plans_leave_out_conflicts_local_blocks_and_unattached_exits() {
        let targets = [
            exit(1, 7, "2001:db8:a::/64", "2001:db8:b2::/64"),
            // The same pair on the same exit: shared.
            exit(2, 7, "2001:db8:a::/64", "2001:db8:b2::/64"),
            // The same LAN to another block of the same exit.
            exit(3, 7, "2001:db8:a::/64", "2001:db8:b2:1::/64"),
            // Another LAN into the first one's block.
            exit(4, 7, "2001:db8:d::/64", "2001:db8:b2::/64"),
            // Another LAN to another block: fine.
            exit(5, 7, "2001:db8:e::/64", "2001:db8:b2:2::/64"),
            // A block that holds an address of the host.
            exit(6, 9, "2001:db8:a::/64", "2001:db8:f1::/64"),
        ];
        let local = [(addr("2001:db8:f1::1"), "wan9".to_string())];
        let plan = plan_nptv6(&targets, &local, None);
        assert_eq!(plan.errors.keys().copied().collect::<Vec<_>>(), vec![3, 4, 6], "{:?}", plan.errors);
        assert!(plan.errors[&3].contains("egress target 1 on \"wan7\""), "{}", plan.errors[&3]);
        assert!(plan.errors[&6].contains("2001:db8:f1::1 of \"wan9\""), "{}", plan.errors[&6]);
        assert_eq!(plan.exits, BTreeMap::from([(7, true)]));
        assert_eq!(plan.entries.len(), 4);

        // Once attached, a target on an exit without its programs waits.
        let attached = BTreeMap::from([(7, true)]);
        let moved = [exit(1, 7, "2001:db8:a::/64", "2001:db8:b2::/64"), exit(5, 12, "2001:db8:e::/64", "2001:db8:b2:2::/64")];
        let plan = plan_nptv6(&moved, &[], Some(&attached));
        assert!(plan.awaiting_attach);
        assert_eq!(plan.errors.keys().copied().collect::<Vec<_>>(), vec![5]);
        assert_eq!(plan.exits, attached);
        // An exit that lost its link-layer header needs the other programs.
        let l3 = [Nptv6Exit { l2: false, ..exit(1, 7, "2001:db8:a::/64", "2001:db8:b2::/64") }];
        assert!(plan_nptv6(&l3, &[], Some(&attached)).awaiting_attach);
    }

    #[test]
    fn prefixes_parse_and_compare() {
        assert_eq!(prefix(" 2001:db8::/32 ").to_string(), "2001:db8::/32");
        assert!(Nptv6Prefix::parse("2001:db8::1/64").unwrap_err().to_string().contains("bits set after /64"));
        assert!(Nptv6Prefix::parse("2001:db8::").is_err());
        assert!(Nptv6Prefix::parse("2001:db8::/129").is_err());
        assert!(Nptv6Prefix::parse("10.0.0.0/8").is_err());
        assert!(prefix("2001:db8::/32").overlaps(&prefix("2001:db8:5::/48")));
        assert!(!prefix("2001:db8:4::/48").overlaps(&prefix("2001:db8:5::/48")));
        assert!(prefix("2001:db8:5::/48").contains(addr("2001:db8:5:1::1")));
        assert!(!prefix("2001:db8:5::/48").contains(addr("2001:db8:6::1")));
    }
}
