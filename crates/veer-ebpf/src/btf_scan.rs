//! A minimal raw BTF walker for what aya-obj does not do: finding kfuncs in
//! the kernel's and modules' (split) BTF, and making an object's `.ksyms`
//! externs loadable as program BTF.

use crate::err;
use crate::error::Result;

const BTF_MAGIC: u16 = 0xeB9F;
const KIND_INT: u32 = 1;
const KIND_STRUCT: u32 = 4;
const KIND_FUNC: u32 = 12;
const KIND_DATASEC: u32 = 15;
const BTF_FUNC_STATIC: u32 = 0;
const BTF_FUNC_EXTERN: u32 = 2;

/// One type record of a BTF blob.
#[derive(Clone, Copy, Debug)]
pub struct TypeRecord {
    /// Byte offset of the record in the blob.
    pub at: usize,
    pub kind: u32,
    pub vlen: u32,
    pub name_off: u32,
    pub size_or_type: u32,
}

/// A parsed BTF header and its type records.
pub struct Blob<'a> {
    pub data: &'a [u8],
    pub strings: std::ops::Range<usize>,
    pub types: Vec<TypeRecord>,
}

fn u32_at(data: &[u8], at: usize) -> Result<u32> {
    data.get(at..at + 4)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
        .ok_or_else(|| err!("BTF truncated at {at}"))
}

fn extra_size(kind: u32, vlen: u32) -> Result<usize> {
    let vlen = vlen as usize;
    Ok(match kind {
        1 => 4,             // INT
        2 | 7..=12 => 0,    // PTR FWD TYPEDEF VOLATILE CONST RESTRICT FUNC
        3 => 12,            // ARRAY
        4 | 5 => vlen * 12, // STRUCT UNION
        6 => vlen * 8,      // ENUM
        13 => vlen * 8,     // FUNC_PROTO
        14 => 4,            // VAR
        15 => vlen * 12,    // DATASEC
        16 | 18 => 0,       // FLOAT TYPE_TAG
        17 => 4,            // DECL_TAG
        19 => vlen * 12,    // ENUM64
        other => return Err(err!("unknown BTF kind {other}")),
    })
}

impl<'a> Blob<'a> {
    pub fn parse(data: &'a [u8]) -> Result<Blob<'a>> {
        let magic = u16::from_le_bytes([*data.first().unwrap_or(&0), *data.get(1).unwrap_or(&0)]);
        if magic != BTF_MAGIC {
            return Err(err!("not little-endian BTF (magic {magic:#x})"));
        }
        let hdr_len = u32_at(data, 4)? as usize;
        let type_off = u32_at(data, 8)? as usize;
        let type_len = u32_at(data, 12)? as usize;
        let str_off = u32_at(data, 16)? as usize;
        let str_len = u32_at(data, 20)? as usize;
        let types_start = hdr_len + type_off;
        let types_end = types_start + type_len;
        let strings = hdr_len + str_off..hdr_len + str_off + str_len;
        if types_end > data.len() || strings.end > data.len() {
            return Err(err!("BTF sections out of bounds"));
        }
        let mut types = Vec::new();
        let mut at = types_start;
        while at < types_end {
            let name_off = u32_at(data, at)?;
            let info = u32_at(data, at + 4)?;
            let size_or_type = u32_at(data, at + 8)?;
            let kind = (info >> 24) & 0x1f;
            let vlen = info & 0xffff;
            types.push(TypeRecord { at, kind, vlen, name_off, size_or_type });
            at += 12 + extra_size(kind, vlen)?;
        }
        Ok(Blob { data, strings, types })
    }

    /// A string of this blob's own table.
    pub fn string(&self, off: u32) -> Option<&'a str> {
        let start = self.strings.start + off as usize;
        if start >= self.strings.end {
            return None;
        }
        let rest = &self.data[start..self.strings.end];
        let end = rest.iter().position(|&b| b == 0)?;
        std::str::from_utf8(&rest[..end]).ok()
    }

    pub fn strings_len(&self) -> u32 {
        (self.strings.end - self.strings.start) as u32
    }
}

/// The type ID of the FUNC named `name` in vmlinux BTF.
pub fn find_func(vmlinux: &Blob<'_>, name: &str) -> Option<u32> {
    vmlinux
        .types
        .iter()
        .position(|t| t.kind == KIND_FUNC && vmlinux.string(t.name_off) == Some(name))
        .map(|i| i as u32 + 1)
}

/// The type ID of the FUNC named `name` in a module's split BTF, whose IDs
/// and string offsets continue those of vmlinux.
pub fn find_func_split(base: &Blob<'_>, module: &Blob<'_>, name: &str) -> Option<u32> {
    let base_strings = base.strings_len();
    let base_types = base.types.len() as u32;
    module
        .types
        .iter()
        .position(|t| {
            if t.kind != KIND_FUNC {
                return false;
            }
            let found = if t.name_off < base_strings {
                base.string(t.name_off)
            } else {
                module.string(t.name_off - base_strings)
            };
            found == Some(name)
        })
        .map(|i| base_types + i as u32 + 1)
}

/// The kfunc names an object declares in its `.ksyms` DATASEC.
pub fn ksym_funcs(object_btf: &[u8]) -> Result<Vec<String>> {
    let blob = Blob::parse(object_btf)?;
    let mut names = Vec::new();
    for t in &blob.types {
        if t.kind != KIND_DATASEC || blob.string(t.name_off) != Some(".ksyms") {
            continue;
        }
        for i in 0..t.vlen as usize {
            let entry = t.at + 12 + i * 12;
            let type_id = u32_at(blob.data, entry)? as usize;
            let target = blob.types.get(type_id.wrapping_sub(1)).ok_or_else(|| err!(".ksyms entry with bad type {type_id}"))?;
            if target.kind == KIND_FUNC {
                names.push(blob.string(target.name_off).unwrap_or_default().to_string());
            }
        }
    }
    Ok(names)
}

/// Makes an object's `.ksyms` externs acceptable to BTF_LOAD in place, as
/// libbpf does before loading object BTF: extern FUNCs become static (the
/// kernel accepts only static and global linkage), and the `.ksyms` DATASEC,
/// which lists FUNCs where the kernel wants VARs, becomes an anonymous STRUCT
/// of ints (records keep their size). Returns whether anything changed.
pub fn sanitize_ksyms(object_btf: &mut [u8]) -> Result<bool> {
    let (types, int_id) = {
        let blob = Blob::parse(object_btf)?;
        let int_id = blob
            .types
            .iter()
            .position(|t| t.kind == KIND_INT && t.size_or_type == 4)
            .map(|i| i as u32 + 1);
        let types: Vec<(TypeRecord, bool)> = blob
            .types
            .iter()
            .map(|t| (*t, t.kind == KIND_DATASEC && blob.string(t.name_off) == Some(".ksyms")))
            .collect();
        (types, int_id)
    };
    let mut changed = false;
    for (t, is_ksyms) in &types {
        if t.kind == KIND_FUNC && t.vlen == BTF_FUNC_EXTERN {
            let info = (KIND_FUNC << 24) | BTF_FUNC_STATIC;
            object_btf[t.at + 4..t.at + 8].copy_from_slice(&info.to_le_bytes());
            changed = true;
        }
        if *is_ksyms {
            let int_id = int_id.ok_or_else(|| err!("object BTF has no 4-byte int for its .ksyms struct"))?;
            let info = (KIND_STRUCT << 24) | t.vlen;
            object_btf[t.at..t.at + 4].copy_from_slice(&0u32.to_le_bytes());
            object_btf[t.at + 4..t.at + 8].copy_from_slice(&info.to_le_bytes());
            object_btf[t.at + 8..t.at + 12].copy_from_slice(&(t.vlen * 4).to_le_bytes());
            for i in 0..t.vlen as usize {
                let entry = t.at + 12 + i * 12;
                let type_id = u32_at(object_btf, entry)? as usize;
                let name_off = types.get(type_id.wrapping_sub(1)).map(|(r, _)| r.name_off).unwrap_or(0);
                object_btf[entry..entry + 4].copy_from_slice(&name_off.to_le_bytes());
                object_btf[entry + 4..entry + 8].copy_from_slice(&int_id.to_le_bytes());
                object_btf[entry + 8..entry + 12].copy_from_slice(&((i as u32) * 32).to_le_bytes());
            }
            changed = true;
        }
    }
    Ok(changed)
}
