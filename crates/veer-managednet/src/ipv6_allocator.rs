//! Port of internal/managednet/ipv6_allocator.go.
//!
//! The addresses handed to guests come from here: the bit placement of
//! `allocate_single_ipv6` and `allocate_delegated_ipv6_prefix` and the probe
//! order of `allocate_ipv6_prefix` must stay exactly as in Go, or guests are
//! renumbered.

use std::collections::HashSet;

use anyhow::{anyhow, Result};

use crate::gocompat::{self, cidr_mask, IPMask, IPNet, IP};

pub const IPV6_ASSIGNMENT_MODE_SINGLE_128: &str = "single_128";
pub const IPV6_ASSIGNMENT_MODE_PREFIX_64: &str = "prefix_64";

fn ipv6_full_mask() -> IPMask {
    cidr_mask(128, 128)
}

fn ipv6_prefix64_mask() -> IPMask {
    cidr_mask(64, 128)
}

#[derive(Clone, Debug, Default)]
pub struct IPv6PrefixIndex {
    mode: String,
    exact128: HashSet<[u8; 16]>,
    exact64: HashSet<[u8; 16]>,
    broader: Vec<IPNet>,
    narrower: Vec<IPNet>,
    generic: Vec<IPNet>,
}

impl IPv6PrefixIndex {
    /// Go `NewIPv6PrefixIndex`.
    pub fn new(mode: &str, used: &[IPNet]) -> IPv6PrefixIndex {
        IPv6PrefixIndex::with_capacity(mode, used, 0)
    }

    /// Go `NewIPv6PrefixIndexWithCapacity`.
    pub fn with_capacity(mode: &str, used: &[IPNet], additional_exact: usize) -> IPv6PrefixIndex {
        let mut index = IPv6PrefixIndex { mode: mode.to_string(), ..Default::default() };
        if additional_exact > 0 {
            let exact_capacity = used.len() + additional_exact;
            match mode {
                IPV6_ASSIGNMENT_MODE_SINGLE_128 => index.exact128.reserve(exact_capacity),
                IPV6_ASSIGNMENT_MODE_PREFIX_64 => index.exact64.reserve(exact_capacity),
                _ => {}
            }
        }
        for prefix in used {
            index.add(prefix);
        }
        index
    }

    /// Go `(*IPv6PrefixIndex).Add`.
    pub fn add(&mut self, prefix: &IPNet) {
        let (ones, bits) = prefix.mask.size();
        if bits != 128 {
            self.generic.push(prefix.clone());
            return;
        }
        match self.mode.as_str() {
            IPV6_ASSIGNMENT_MODE_SINGLE_128 => {
                if ones == 128 {
                    match ipv6_address_key(&prefix.ip) {
                        Some(key) => {
                            self.exact128.insert(key);
                        }
                        None => self.generic.push(prefix.clone()),
                    }
                    return;
                }
                // ones < 128 here.
                self.broader.push(prefix.clone());
            }
            IPV6_ASSIGNMENT_MODE_PREFIX_64 => {
                if ones == 64 {
                    match ipv6_address_key(&prefix.ip) {
                        Some(key) => {
                            self.exact64.insert(key);
                        }
                        None => self.generic.push(prefix.clone()),
                    }
                    return;
                }
                if ones < 64 {
                    self.broader.push(prefix.clone());
                } else {
                    self.narrower.push(prefix.clone());
                }
            }
            _ => self.generic.push(prefix.clone()),
        }
    }

    /// Go `(*IPv6PrefixIndex).Overlaps`.
    pub fn overlaps(&self, prefix: &IPNet, used: &[IPNet]) -> bool {
        let (ones, bits) = prefix.mask.size();
        if bits != 128 {
            return ipv6_prefix_overlaps_any(Some(prefix), used);
        }
        match self.mode.as_str() {
            IPV6_ASSIGNMENT_MODE_SINGLE_128 => {
                if ones != 128 {
                    return ipv6_prefix_overlaps_any(Some(prefix), used);
                }
                if let Some(key) = ipv6_address_key(&prefix.ip) {
                    if self.exact128.contains(&key) {
                        return true;
                    }
                }
                if self.broader.iter().any(|current| current.contains(&prefix.ip)) {
                    return true;
                }
            }
            IPV6_ASSIGNMENT_MODE_PREFIX_64 => {
                if ones != 64 {
                    return ipv6_prefix_overlaps_any(Some(prefix), used);
                }
                if let Some(key) = ipv6_address_key(&prefix.ip) {
                    if self.exact64.contains(&key) {
                        return true;
                    }
                }
                if self.broader.iter().any(|current| current.contains(&prefix.ip)) {
                    return true;
                }
                if self.narrower.iter().any(|current| prefix.contains(&current.ip)) {
                    return true;
                }
            }
            _ => return ipv6_prefix_overlaps_any(Some(prefix), used),
        }
        self.generic.iter().any(|current| ipv6_prefixes_overlap(prefix, current))
    }
}

/// Go `AllocateIPv6Prefix`: probes `seed`, `seed+1`, ... (4096 values) until
/// the candidate overlaps nothing in `used`. Returns the prefix text and
/// prefix.
pub fn allocate_ipv6_prefix(mode: &str, parent_prefix: Option<&IPNet>, seed: u64, used: &[IPNet], index: Option<&IPv6PrefixIndex>) -> Result<(String, IPNet)> {
    let Some(parent_prefix) = parent_prefix else {
        return Err(anyhow!("parent prefix is required"));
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
        let value = seed.wrapping_add(probe);
        let (prefix_text, prefix_net) = match mode {
            IPV6_ASSIGNMENT_MODE_SINGLE_128 => allocate_single_ipv6(Some(parent_prefix), value)?,
            IPV6_ASSIGNMENT_MODE_PREFIX_64 => allocate_delegated_ipv6_prefix(Some(parent_prefix), value)?,
            _ => return Err(anyhow!("unsupported ipv6 assignment mode {}", gocompat::quote(mode))),
        };
        if !index.overlaps(&prefix_net, used) {
            return Ok((prefix_text, prefix_net));
        }
    }
    Err(anyhow!("no free ipv6 allocation slot remains inside {}", parent_prefix.go_string()))
}

/// Go `AllocateSingleIPv6`: the low host bits of the parent prefix come from
/// `seed` (masked to the host bits when they fit in 64 bits; 0 becomes 1).
pub fn allocate_single_ipv6(parent_prefix: Option<&IPNet>, seed: u64) -> Result<(String, IPNet)> {
    let Some(parent_prefix) = parent_prefix else {
        return Err(anyhow!("parent prefix is required"));
    };
    let (ones, bits) = parent_prefix.mask.size();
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
    let ip = apply_low_bits_ipv6(&parent_prefix.ip, value, ones);
    let text = prefix_text(&ip, "/128");
    Ok((text, IPNet { ip, mask: ipv6_full_mask() }))
}

/// Go `AllocateDelegatedIPv6Prefix`: bits `parentLen..63` come from the low
/// `64-parentLen` bits of `seed`.
pub fn allocate_delegated_ipv6_prefix(parent_prefix: Option<&IPNet>, seed: u64) -> Result<(String, IPNet)> {
    let Some(parent_prefix) = parent_prefix else {
        return Err(anyhow!("parent prefix is required"));
    };
    let (ones, bits) = parent_prefix.mask.size();
    if bits != 128 {
        return Err(anyhow!("parent prefix must be a valid IPv6 prefix"));
    }
    if ones >= 64 {
        return Err(anyhow!("parent prefix must be shorter than /64 for prefix_64 mode"));
    }
    let value = seed & bit_mask(64 - ones);
    let ip = apply_high_bits_ipv6(&parent_prefix.ip, value, ones, 64).mask(&ipv6_prefix64_mask());
    let text = prefix_text(&ip, "/64");
    Ok((text, IPNet { ip, mask: ipv6_prefix64_mask() }))
}

/// Go `netutil.IPv6PrefixesOverlap`.
// RIIR-NEEDS: veer_sys::netutil::ipv6_prefixes_overlap.
pub(crate) fn ipv6_prefixes_overlap(a: &IPNet, b: &IPNet) -> bool {
    let (_, a_bits) = a.mask.size();
    let (_, b_bits) = b.mask.size();
    if a_bits != 128 || b_bits != 128 {
        return false;
    }
    a.contains(&b.ip.mask(&b.mask)) || b.contains(&a.ip.mask(&a.mask))
}

/// Go `IPv6PrefixOverlapsAny`.
pub fn ipv6_prefix_overlaps_any(prefix: Option<&IPNet>, used: &[IPNet]) -> bool {
    let Some(prefix) = prefix else {
        return false;
    };
    used.iter().any(|current| ipv6_prefixes_overlap(prefix, current))
}

fn ipv6_address_key(ip: &IP) -> Option<[u8; 16]> {
    let ip16 = ip.to16()?;
    let mut key = [0u8; 16];
    key.copy_from_slice(&ip16.0);
    Some(key)
}

fn prefix_text(ip: &IP, suffix: &str) -> String {
    if let Some(key) = ipv6_address_key(ip) {
        return gocompat::format_ipv6(&key) + suffix;
    }
    // Go netutil.CanonicalIPLiteral of an IP that is neither 4 nor 16 bytes.
    let literal = if ip.is_nil() {
        String::new()
    } else if let Some(ip4) = ip.to4() {
        ip4.go_string()
    } else {
        ip.go_string()
    };
    literal + suffix
}

fn bit_mask(bits: i64) -> u64 {
    if bits <= 0 {
        0
    } else if bits >= 64 {
        u64::MAX
    } else {
        (1u64 << bits) - 1
    }
}

/// Go `applyLowBitsIPv6`: clears everything after `prefix_len` and writes
/// `value` into the low 64 bits, never touching the first `prefix_len` bits.
fn apply_low_bits_ipv6(base_ip: &IP, value: u64, prefix_len: i64) -> IP {
    let Some(ip) = base_ip.to16() else {
        return IP::nil();
    };
    let mut out = ip.0;
    if prefix_len <= 0 {
        out.iter_mut().for_each(|b| *b = 0);
    } else if prefix_len < 128 {
        let mut full_bytes = (prefix_len / 8) as usize;
        let rem_bits = (prefix_len % 8) as u32;
        if rem_bits != 0 {
            out[full_bytes] &= 0xffu8 << (8 - rem_bits);
            full_bytes += 1;
        }
        for b in out.iter_mut().skip(full_bytes) {
            *b = 0;
        }
    }
    let low = value.to_be_bytes();
    if prefix_len <= 64 {
        out[8..].copy_from_slice(&low);
        return IP(out);
    }
    if prefix_len >= 128 {
        return IP(out);
    }
    let keep_bits = (prefix_len - 64) as usize;
    let keep_bytes = keep_bits / 8;
    let keep_remainder = (keep_bits % 8) as u32;
    let target = &mut out[8..];
    if keep_remainder == 0 {
        target[keep_bytes..].copy_from_slice(&low[keep_bytes..]);
        return IP(out);
    }
    let mask = 0xffu8 << (8 - keep_remainder);
    target[keep_bytes] = (target[keep_bytes] & mask) | (low[keep_bytes] & !mask);
    target[keep_bytes + 1..].copy_from_slice(&low[keep_bytes + 1..]);
    IP(out)
}

/// Go `applyHighBitsIPv6`: bit i of `value` goes to bit position
/// `target_prefix_len-1-i`.
fn apply_high_bits_ipv6(base_ip: &IP, value: u64, prefix_len: i64, target_prefix_len: i64) -> IP {
    let mut ip = base_ip.mask(&cidr_mask(prefix_len, 128));
    if ip.len() != gocompat::IPV6LEN {
        ip = base_ip.to16().unwrap_or_default();
    }
    let available_bits = target_prefix_len - prefix_len;
    let mut i = 0i64;
    while i < available_bits && i < 64 {
        let bit_pos = target_prefix_len - 1 - i;
        set_ipv6_bit(&mut ip, bit_pos, (value >> i) & 1 == 1);
        i += 1;
    }
    ip
}

/// Go `netutil.SetIPv6Bit`.
// RIIR-NEEDS: veer_sys::netutil::set_ipv6_bit.
fn set_ipv6_bit(ip: &mut IP, bit_pos: i64, on: bool) {
    if ip.len() != gocompat::IPV6LEN || !(0..128).contains(&bit_pos) {
        return;
    }
    let byte_index = (bit_pos / 8) as usize;
    let bit_index = 7 - (bit_pos % 8) as u32;
    if on {
        ip.0[byte_index] |= 1 << bit_index;
    } else {
        ip.0[byte_index] &= !(1u8 << bit_index);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Go `netutil.NormalizeIPv6Prefix`.
    pub(crate) fn must_allocator_prefix(text: &str) -> IPNet {
        let (ip, prefix) = gocompat::parse_cidr(text.trim()).expect("valid CIDR");
        assert!(ip.to4().is_none(), "{text} is IPv4");
        let ip16 = ip.to16().unwrap();
        IPNet { ip: ip16.mask(&prefix.mask), mask: prefix.mask }
    }

    #[test]
    fn allocate_single_ipv6_preserves_parent_bits() {
        let parent = must_allocator_prefix("2001:db8:100:200::/80");
        let (text, prefix) = allocate_single_ipv6(Some(&parent), 0x1122334455667788).unwrap();
        let want = "2001:db8:100:200:0:3344:5566:7788/128";
        assert_eq!(text, want);
        assert_eq!(prefix.go_string(), want);
    }

    #[test]
    fn ipv6_prefix_index_tracks_broader_and_narrower_prefixes() {
        let broader = must_allocator_prefix("2001:db8:100::/56");
        let exact = must_allocator_prefix("2001:db8:100:1::/64");
        let narrower = must_allocator_prefix("2001:db8:100:2::1/128");
        let other = must_allocator_prefix("2001:db8:101:1::/64");
        let used = vec![broader, exact.clone(), narrower];
        let index = IPv6PrefixIndex::new(IPV6_ASSIGNMENT_MODE_PREFIX_64, &used);
        assert!(index.overlaps(&exact, &used) && index.overlaps(&must_allocator_prefix("2001:db8:100:2::/64"), &used), "IPv6PrefixIndex did not detect exact or narrower overlap");
        assert!(!index.overlaps(&other, &used), "IPv6PrefixIndex reported unrelated overlap");
    }
}
