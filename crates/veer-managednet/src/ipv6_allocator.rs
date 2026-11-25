//! Port of internal/managednet/ipv6_allocator.go.
//!
//! Guests' IPv6 addresses come from here: the bit placement of
//! [`allocate_single_ipv6`] and [`allocate_delegated_ipv6_prefix`] and the
//! probe order of [`allocate_ipv6_prefix`] are a contract (a difference
//! renumbers guests); tests/fixtures/ipv6_allocator.json holds Go's output.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv6Addr};

use anyhow::{anyhow, Result};
use veer_sys::goip::{self, IpNet};
use veer_sys::netutil::ipv6_prefixes_overlap;

pub const IPV6_ASSIGNMENT_MODE_SINGLE_128: &str = "single_128";
pub const IPV6_ASSIGNMENT_MODE_PREFIX_64: &str = "prefix_64";

/// Go `IPv6PrefixIndex`: the used prefixes sorted for the overlap checks of
/// one assignment mode.
#[derive(Clone, Debug, Default)]
pub struct IPv6PrefixIndex {
    mode: String,
    exact128: HashSet<u128>,
    exact64: HashSet<u128>,
    broader: Vec<IpNet>,
    narrower: Vec<IpNet>,
    generic: Vec<IpNet>,
}

fn key(ip: &IpAddr) -> u128 {
    u128::from_be_bytes(goip::to16(ip))
}

impl IPv6PrefixIndex {
    /// Go `NewIPv6PrefixIndex`.
    pub fn new(mode: &str, used: &[IpNet]) -> IPv6PrefixIndex {
        IPv6PrefixIndex::with_capacity(mode, used, 0)
    }

    /// Go `NewIPv6PrefixIndexWithCapacity`.
    pub fn with_capacity(mode: &str, used: &[IpNet], additional_exact: usize) -> IPv6PrefixIndex {
        let mut index = IPv6PrefixIndex { mode: mode.to_string(), ..Default::default() };
        if additional_exact > 0 {
            match mode {
                IPV6_ASSIGNMENT_MODE_SINGLE_128 => index.exact128.reserve(used.len() + additional_exact),
                IPV6_ASSIGNMENT_MODE_PREFIX_64 => index.exact64.reserve(used.len() + additional_exact),
                _ => {}
            }
        }
        for prefix in used {
            index.add(prefix);
        }
        index
    }

    /// Go `(*IPv6PrefixIndex).Add`.
    pub fn add(&mut self, prefix: &IpNet) {
        let (ones, bits) = prefix.size();
        if bits != 128 {
            self.generic.push(*prefix);
            return;
        }
        match (self.mode.as_str(), ones) {
            (IPV6_ASSIGNMENT_MODE_SINGLE_128, 128) => {
                self.exact128.insert(key(&prefix.ip));
            }
            (IPV6_ASSIGNMENT_MODE_SINGLE_128, _) => self.broader.push(*prefix),
            (IPV6_ASSIGNMENT_MODE_PREFIX_64, 64) => {
                self.exact64.insert(key(&prefix.ip));
            }
            (IPV6_ASSIGNMENT_MODE_PREFIX_64, ones) if ones < 64 => self.broader.push(*prefix),
            (IPV6_ASSIGNMENT_MODE_PREFIX_64, _) => self.narrower.push(*prefix),
            _ => self.generic.push(*prefix),
        }
    }

    /// Go `(*IPv6PrefixIndex).Overlaps`: whether `prefix` overlaps a used
    /// prefix; `used` is the list the index was built from (checked directly
    /// for prefixes the index does not cover).
    pub fn overlaps(&self, prefix: &IpNet, used: &[IpNet]) -> bool {
        let (ones, bits) = prefix.size();
        let expected = match self.mode.as_str() {
            IPV6_ASSIGNMENT_MODE_SINGLE_128 => 128,
            IPV6_ASSIGNMENT_MODE_PREFIX_64 => 64,
            _ => return ipv6_prefix_overlaps_any(Some(prefix), used),
        };
        if bits != 128 || ones != expected {
            return ipv6_prefix_overlaps_any(Some(prefix), used);
        }
        let exact = if expected == 128 { &self.exact128 } else { &self.exact64 };
        exact.contains(&key(&prefix.ip))
            || self.broader.iter().any(|current| current.contains(&prefix.ip))
            || self.narrower.iter().any(|current| prefix.contains(&current.ip))
            || self.generic.iter().any(|current| ipv6_prefixes_overlap(Some(prefix), Some(current)))
    }
}

/// Go `IPv6PrefixOverlapsAny`.
pub fn ipv6_prefix_overlaps_any(prefix: Option<&IpNet>, used: &[IpNet]) -> bool {
    prefix.is_some_and(|prefix| used.iter().any(|current| ipv6_prefixes_overlap(Some(prefix), Some(current))))
}

/// Go `AllocateIPv6Prefix`: probes `seed`, `seed+1`, ... (4096 values,
/// wrapping) until the candidate overlaps nothing used. Returns the prefix
/// text and the prefix.
pub fn allocate_ipv6_prefix(mode: &str, parent_prefix: Option<&IpNet>, seed: u64, used: &[IpNet], index: Option<&IPv6PrefixIndex>) -> Result<(String, IpNet)> {
    let Some(parent_prefix) = parent_prefix else {
        return Err(anyhow!("parent prefix is required"));
    };
    let allocate: fn(Option<&IpNet>, u64) -> Result<(String, IpNet)> = match mode {
        IPV6_ASSIGNMENT_MODE_SINGLE_128 => allocate_single_ipv6,
        IPV6_ASSIGNMENT_MODE_PREFIX_64 => allocate_delegated_ipv6_prefix,
        _ => return Err(anyhow!("unsupported ipv6 assignment mode {}", veer_gocompat::fmt::quote(mode))),
    };
    let owned;
    let index = match index {
        Some(index) => index,
        None => {
            owned = IPv6PrefixIndex::new(mode, used);
            &owned
        }
    };
    for probe in 0..4096u64 {
        let (text, prefix) = allocate(Some(parent_prefix), seed.wrapping_add(probe))?;
        if !index.overlaps(&prefix, used) {
            return Ok((text, prefix));
        }
    }
    Err(anyhow!("no free ipv6 allocation slot remains inside {parent_prefix}"))
}

/// The parent's network bits as an integer (Go keeps only the first
/// `ones` bits of the parent address).
fn parent_bits(parent: &IpNet, ones: i32) -> u128 {
    let mask = if ones <= 0 { 0 } else { u128::MAX << (128 - ones as u32) };
    key(&parent.ip) & mask
}

/// Go `AllocateSingleIPv6`: a /128 whose host bits come from `seed`, masked
/// to the host bits when they fit in 64 (0 becomes 1 when there are more
/// than one), the low 64 bits otherwise.
pub fn allocate_single_ipv6(parent_prefix: Option<&IpNet>, seed: u64) -> Result<(String, IpNet)> {
    let Some(parent) = parent_prefix else {
        return Err(anyhow!("parent prefix is required"));
    };
    let (ones, bits) = parent.size();
    if bits != 128 || ones >= 128 {
        return Err(anyhow!("parent prefix must leave room for /128 assignments"));
    }
    let host_bits = 128 - ones;
    let mut value = seed;
    if host_bits <= 64 {
        value &= bit_mask(host_bits);
        if host_bits > 1 && value == 0 {
            value = 1;
        }
    }
    let ip = Ipv6Addr::from(parent_bits(parent, ones) | value as u128);
    Ok((prefix_text(&ip, "/128"), IpNet::new(IpAddr::V6(ip), 128)))
}

/// Go `AllocateDelegatedIPv6Prefix`: a /64 whose bits `ones..63` are the
/// low `64-ones` bits of `seed`.
pub fn allocate_delegated_ipv6_prefix(parent_prefix: Option<&IpNet>, seed: u64) -> Result<(String, IpNet)> {
    let Some(parent) = parent_prefix else {
        return Err(anyhow!("parent prefix is required"));
    };
    let (ones, bits) = parent.size();
    if bits != 128 {
        return Err(anyhow!("parent prefix must be a valid IPv6 prefix"));
    }
    if ones >= 64 {
        return Err(anyhow!("parent prefix must be shorter than /64 for prefix_64 mode"));
    }
    let value = seed & bit_mask(64 - ones);
    let ip = Ipv6Addr::from(parent_bits(parent, ones) | (value as u128) << 64);
    Ok((prefix_text(&ip, "/64"), IpNet::new(IpAddr::V6(ip), 64)))
}

/// Go `prefixText`: netip's form of the 16-byte address (an IPv4-mapped one
/// as `::ffff:a.b.c.d`) and the suffix.
fn prefix_text(ip: &Ipv6Addr, suffix: &str) -> String {
    let text = match ip.to_ipv4_mapped() {
        Some(v4) => format!("::ffff:{v4}"),
        None => goip::ipv6_string(ip),
    };
    text + suffix
}

fn bit_mask(bits: i32) -> u64 {
    match bits {
        ..=0 => 0,
        64.. => u64::MAX,
        bits => (1u64 << bits) - 1,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use veer_sys::netutil::normalize_ipv6_prefix;

    fn must_allocator_prefix(text: &str) -> IpNet {
        normalize_ipv6_prefix(text).expect("valid prefix").1
    }

    #[test]
    fn allocate_single_ipv6_preserves_parent_bits() {
        let parent = must_allocator_prefix("2001:db8:100:200::/80");
        let (text, prefix) = allocate_single_ipv6(Some(&parent), 0x1122334455667788).unwrap();
        let want = "2001:db8:100:200:0:3344:5566:7788/128";
        assert_eq!(text, want);
        assert_eq!(prefix.to_string(), want);
    }

    #[test]
    fn ipv6_prefix_index_tracks_broader_and_narrower_prefixes() {
        let exact = must_allocator_prefix("2001:db8:100:1::/64");
        let used = vec![must_allocator_prefix("2001:db8:100::/56"), exact, must_allocator_prefix("2001:db8:100:2::1/128")];
        let index = IPv6PrefixIndex::new(IPV6_ASSIGNMENT_MODE_PREFIX_64, &used);
        assert!(index.overlaps(&exact, &used) && index.overlaps(&must_allocator_prefix("2001:db8:100:2::/64"), &used), "IPv6PrefixIndex did not detect exact or narrower overlap");
        assert!(!index.overlaps(&must_allocator_prefix("2001:db8:101:1::/64"), &used), "IPv6PrefixIndex reported unrelated overlap");
    }
}
