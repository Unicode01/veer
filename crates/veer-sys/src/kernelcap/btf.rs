//! The one BTF lookup kernelcap makes (Go `btf.LoadKernelSpec()` then
//! `spec.TypeByName(name, &*btf.Func)`): whether the kernel's BTF has a
//! function of a given name. A minimal reader of the BTF type section, not a
//! BTF library.

use anyhow::{anyhow, Result};

const BTF_MAGIC: u16 = 0xeb9f;
const KIND_FUNC: u32 = 12;

/// The outcome of looking a function up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FuncLookup {
    Found,
    /// No type of that name (Go: "not found").
    NoSuchName,
    /// Types of that name, none a function (Go: "*btf.Func NAME: not found").
    NotAFunc,
    /// Several functions of that name (Go: multiple matching types).
    Multiple,
}

fn u32_at(b: &[u8], off: usize, swap: bool) -> Option<u32> {
    let v = u32::from_le_bytes(b.get(off..off + 4)?.try_into().ok()?);
    Some(if swap { v.swap_bytes() } else { v })
}

/// Looks `name` up among the types of raw BTF (`/sys/kernel/btf/vmlinux`).
pub fn find_func(raw: &[u8], name: &str) -> Result<FuncLookup> {
    let bad = || anyhow!("load vmlinux: invalid BTF");
    let magic = u16::from_le_bytes(raw.get(0..2).ok_or_else(bad)?.try_into().map_err(|_| bad())?);
    let swap = if magic == BTF_MAGIC {
        false
    } else if magic.swap_bytes() == BTF_MAGIC {
        true
    } else {
        return Err(bad());
    };
    let hdr_len = u32_at(raw, 4, swap).ok_or_else(bad)? as usize;
    let type_off = u32_at(raw, 8, swap).ok_or_else(bad)? as usize;
    let type_len = u32_at(raw, 12, swap).ok_or_else(bad)? as usize;
    let str_off = u32_at(raw, 16, swap).ok_or_else(bad)? as usize;
    let str_len = u32_at(raw, 20, swap).ok_or_else(bad)? as usize;
    let types = raw.get(hdr_len + type_off..hdr_len + type_off + type_len).ok_or_else(bad)?;
    let strings = raw.get(hdr_len + str_off..hdr_len + str_off + str_len).ok_or_else(bad)?;
    let name_at = |off: usize| -> &[u8] {
        let rest = strings.get(off..).unwrap_or_default();
        let end = rest.iter().position(|&c| c == 0).unwrap_or(rest.len());
        &rest[..end]
    };

    let (mut named, mut funcs) = (0usize, 0usize);
    let mut off = 0;
    while off + 12 <= types.len() {
        let name_off = u32_at(types, off, swap).ok_or_else(bad)? as usize;
        let info = u32_at(types, off + 4, swap).ok_or_else(bad)?;
        let vlen = (info & 0xffff) as usize;
        let kind = (info >> 24) & 0x1f;
        if name_off != 0 && name_at(name_off) == name.as_bytes() {
            named += 1;
            if kind == KIND_FUNC {
                funcs += 1;
            }
        }
        let extra = match kind {
            1 => 4,                // INT
            3 => 12,               // ARRAY
            4 | 5 => vlen * 12,    // STRUCT, UNION
            6 => vlen * 8,         // ENUM
            13 => vlen * 8,        // FUNC_PROTO
            14 => 4,               // VAR
            15 => vlen * 12,       // DATASEC
            17 => 4,               // DECL_TAG
            19 => vlen * 12,       // ENUM64
            2 | 7..=12 | 16 | 18 => 0,
            _ => return Err(anyhow!("load vmlinux: unknown BTF kind {kind}")),
        };
        off += 12 + extra;
    }
    Ok(match (named, funcs) {
        (0, _) => FuncLookup::NoSuchName,
        (_, 0) => FuncLookup::NotAFunc,
        (_, 1) => FuncLookup::Found,
        _ => FuncLookup::Multiple,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn btf(types: &[(u32, u32, u32, Vec<u8>)], strings: &[u8]) -> Vec<u8> {
        let mut t = Vec::new();
        for (name_off, info, size, extra) in types {
            t.extend_from_slice(&name_off.to_le_bytes());
            t.extend_from_slice(&info.to_le_bytes());
            t.extend_from_slice(&size.to_le_bytes());
            t.extend_from_slice(extra);
        }
        let mut b = Vec::new();
        b.extend_from_slice(&BTF_MAGIC.to_le_bytes());
        b.extend_from_slice(&[1, 0]);
        b.extend_from_slice(&24u32.to_le_bytes());
        b.extend_from_slice(&0u32.to_le_bytes());
        b.extend_from_slice(&(t.len() as u32).to_le_bytes());
        b.extend_from_slice(&(t.len() as u32).to_le_bytes());
        b.extend_from_slice(&(strings.len() as u32).to_le_bytes());
        b.extend_from_slice(&t);
        b.extend_from_slice(strings);
        b
    }

    #[test]
    fn functions_are_found_by_name_and_kind() {
        let strings = b"\0int\0bpf_dynptr_from_skb\0skb\0";
        let raw = btf(
            &[
                (1, 1 << 24, 4, vec![0, 0, 0, 32]),          // INT int
                (0, (13 << 24) | 1, 1, vec![0; 8]),          // FUNC_PROTO, one param
                (5, 12 << 24, 2, Vec::new()),                // FUNC bpf_dynptr_from_skb
                (25, (4 << 24) | 1, 8, vec![0; 12]),         // STRUCT skb, one member
            ],
            strings,
        );
        assert_eq!(find_func(&raw, "bpf_dynptr_from_skb").unwrap(), FuncLookup::Found);
        assert_eq!(find_func(&raw, "skb").unwrap(), FuncLookup::NotAFunc);
        assert_eq!(find_func(&raw, "nothing").unwrap(), FuncLookup::NoSuchName);
        assert!(find_func(b"junk", "x").is_err());
    }
}
