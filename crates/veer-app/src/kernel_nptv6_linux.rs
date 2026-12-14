//! The kernel side of NPTv6 for IPv6 egress targets in mode "nptv6"
//! (docs/EGRESS-IPV6.md, option B; the translation is crate::nptv6). Such
//! a target routes like one in mode "route" (kernel_egress_route_v6_linux)
//! and its exit runs `nptv6_egress` and `nptv6_ingress` (`_l3` on an exit
//! without a link-layer header) ahead of every other program there, at
//! [`KERNEL_NPTV6_FILTER_PRIO`] on both hooks: they rewrite the prefixes of
//! the packets whose addresses the entries of nptv6_v1 hold.
//!
//! The programs attach through the core's attachment plans, so tcx, hot
//! restarts and the attachment repair treat them as every other position;
//! interfaces without such a target get nothing.

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv6Addr};

use anyhow::{anyhow, Result};
use veer_ebpf::netlink as tcnl;
use veer_ebpf::Map;
use veer_sys::netlink::AF_INET6;
use veer_sys::nlretry;

use crate::kernel_runtime_linux::{kernel_attachment_key_set, KernelAttachment, KernelAttachmentKey};
use crate::nptv6::{Nptv6EntryKey, Nptv6Rule};

/// The translation entries (struct nptv6_key_v1 -> struct nptv6_rule_v1).
pub const KERNEL_NPTV6_MAP_NAME: &str = "nptv6_v1";
/// The position of the programs on both hooks of an exit: ahead of the
/// flow cache programs of earlier releases (5), reply (10, 11) and forward
/// (20, 21).
pub const KERNEL_NPTV6_FILTER_PRIO: u16 = 2;
pub const KERNEL_NPTV6_FILTER_HANDLE: u16 = 2;
pub const KERNEL_NPTV6_INGRESS_PROGRAM_NAME: &str = "nptv6_ingress";
pub const KERNEL_NPTV6_EGRESS_PROGRAM_NAME: &str = "nptv6_egress";
pub const KERNEL_NPTV6_INGRESS_L3_PROGRAM_NAME: &str = "nptv6_ingress_l3";
pub const KERNEL_NPTV6_EGRESS_L3_PROGRAM_NAME: &str = "nptv6_egress_l3";

veer_ebpf::pod! {
    /// struct nptv6_key_v1 (28 bytes): an LPM key whose prefixlen counts
    /// ifindex and dir (64 bits) and the address prefix.
    #[derive(Debug, PartialEq, Eq, Hash)]
    pub struct Nptv6KeyV1 {
        pub prefixlen: u32,
        pub ifindex: u32,
        pub dir: u32,
        pub addr: [u8; 16],
    }
}

veer_ebpf::pod! {
    /// struct nptv6_rule_v1 (20 bytes), in packet byte order.
    #[derive(Debug, PartialEq, Eq)]
    pub struct Nptv6RuleV1 {
        pub prefix: [u8; 8],
        pub mask: [u8; 8],
        pub adjustment: [u8; 2],
        pub adj_word: u8,
        pub reserved: u8,
    }
}

/// The map entry of a planned translation.
pub fn encode_nptv6_entry(key: &Nptv6EntryKey, rule: &Nptv6Rule) -> (Nptv6KeyV1, Nptv6RuleV1) {
    (
        Nptv6KeyV1 { prefixlen: 64 + u32::from(key.prefix.len), ifindex: key.ifindex, dir: key.dir, addr: key.prefix.addr.octets() },
        Nptv6RuleV1 { prefix: rule.prefix, mask: rule.mask, adjustment: rule.adjustment, adj_word: rule.adj_word, reserved: 0 },
    )
}

/// Makes nptv6_v1 hold `entries` and nothing else.
pub fn sync_kernel_nptv6_map(map: &Map, entries: &BTreeMap<Nptv6EntryKey, Nptv6Rule>) -> Result<()> {
    let desired: HashMap<Nptv6KeyV1, Nptv6RuleV1> = entries.iter().map(|(key, rule)| encode_nptv6_entry(key, rule)).collect();
    let mut stale = Vec::new();
    let mut current = HashMap::new();
    let mut iter = map.iterate();
    while let Some((key, value)) = iter.next::<Nptv6KeyV1, Nptv6RuleV1>() {
        if desired.contains_key(&key) {
            current.insert(key, value);
        } else {
            stale.push(key);
        }
    }
    if let Some(err) = iter.into_err() {
        return Err(anyhow!("iterate {KERNEL_NPTV6_MAP_NAME}: {err}"));
    }
    for (key, value) in &desired {
        if current.get(key) == Some(value) {
            continue;
        }
        map.put(key, value).map_err(|err| anyhow!("write NPTv6 entry for ifindex {} dir {}: {err}", key.ifindex, key.dir))?;
    }
    for key in stale {
        if let Err(err) = map.delete(&key) {
            if !err.is_key_not_exist() {
                return Err(anyhow!("delete NPTv6 entry for ifindex {} dir {}: {err}", key.ifindex, key.dir));
            }
        }
    }
    Ok(())
}

/// The IPv6 addresses of this host with the names of their interfaces.
pub fn local_ipv6_addresses() -> Result<Vec<(Ipv6Addr, String)>> {
    let names: BTreeMap<i32, String> =
        nlretry::link_list().map_err(|err| err.context("list links"))?.iter().map(|link| (link.attrs().index, link.attrs().name.clone())).collect();
    let addrs = nlretry::addr_list(None, AF_INET6).map_err(|err| err.context("list IPv6 addresses"))?;
    Ok(addrs
        .iter()
        .filter_map(|addr| match addr.ip() {
            Some(IpAddr::V6(ip)) => Some((ip, names.get(&addr.link_index).cloned().unwrap_or_else(|| format!("ifindex {}", addr.link_index)))),
            _ => None,
        })
        .collect())
}

impl KernelAttachmentKey {
    /// Whether the position is one of the NPTv6 programs.
    pub fn is_nptv6(&self) -> bool {
        self.priority == KERNEL_NPTV6_FILTER_PRIO && self.handle == tcnl::make_handle(0, KERNEL_NPTV6_FILTER_HANDLE)
    }
}

/// Drops the NPTv6 programs `planned` does not hold: an in-place reconcile
/// keeps the other positions it does not plan, but a program left on an
/// exit no target uses would keep translating.
pub fn without_unplanned_nptv6(attachments: &[KernelAttachment], planned: &[KernelAttachment]) -> Vec<KernelAttachment> {
    let planned_keys = kernel_attachment_key_set(planned);
    attachments
        .iter()
        .filter(|att| match att.key() {
            Some(key) if key.is_nptv6() => planned_keys.contains(&key),
            _ => true,
        })
        .cloned()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nptv6::{Nptv6Prefix, NPTV6_DIR_INGRESS};

    #[test]
    fn entries_encode_as_the_c_layout() {
        assert_eq!(std::mem::size_of::<Nptv6KeyV1>(), 28);
        assert_eq!(std::mem::size_of::<Nptv6RuleV1>(), 20);
        let lan = Nptv6Prefix::parse("2001:db8:a::/64").unwrap();
        let line = Nptv6Prefix::parse("2001:db8:b2::/48").unwrap();
        let mapped = Nptv6Prefix::mapped(&lan, &line);
        let key = Nptv6EntryKey { ifindex: 7, dir: NPTV6_DIR_INGRESS, prefix: mapped };
        let (k, v) = encode_nptv6_entry(&key, &Nptv6Rule::new(&mapped, &lan));
        assert_eq!((k.prefixlen, k.ifindex, k.dir), (128, 7, 1));
        assert_eq!(k.addr, "2001:db8:b2::".parse::<Ipv6Addr>().unwrap().octets());
        assert_eq!(v.prefix, [0x20, 0x01, 0x0d, 0xb8, 0x00, 0x0a, 0x00, 0x00]);
        assert_eq!(v.mask, [0xff; 8]);
        assert_eq!(v.adj_word, 0);
    }
}
