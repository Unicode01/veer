//! A minimal raw BTF walker for what aya-obj does not do: finding kfuncs in
//! the kernel's and modules' (split) BTF, checking a kfunc's prototype
//! against the kernel's (cilium's btf.CheckTypeCompatibility), and the
//! FUNC linkage changes of localizePluginObjectContextFunctions.

use crate::err;
use crate::error::Result;

const BTF_MAGIC: u16 = 0xeB9F;
pub const KIND_INT: u32 = 1;
pub const KIND_PTR: u32 = 2;
pub const KIND_ARRAY: u32 = 3;
pub const KIND_STRUCT: u32 = 4;
pub const KIND_UNION: u32 = 5;
pub const KIND_ENUM: u32 = 6;
pub const KIND_FWD: u32 = 7;
pub const KIND_TYPEDEF: u32 = 8;
pub const KIND_VOLATILE: u32 = 9;
pub const KIND_CONST: u32 = 10;
pub const KIND_RESTRICT: u32 = 11;
pub const KIND_FUNC: u32 = 12;
pub const KIND_FUNC_PROTO: u32 = 13;
pub const KIND_DATASEC: u32 = 15;
pub const KIND_FLOAT: u32 = 16;
pub const KIND_DECL_TAG: u32 = 17;
pub const KIND_TYPE_TAG: u32 = 18;
pub const KIND_ENUM64: u32 = 19;
const BTF_FUNC_STATIC: u32 = 0;
const BTF_FUNC_GLOBAL: u32 = 1;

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
        KIND_INT => 4,
        KIND_PTR | KIND_FWD..=KIND_FUNC => 0,
        KIND_ARRAY => 12,
        KIND_STRUCT | KIND_UNION => vlen * 12,
        KIND_ENUM => vlen * 8,
        KIND_FUNC_PROTO => vlen * 8,
        14 => 4, // VAR
        KIND_DATASEC => vlen * 12,
        KIND_FLOAT | KIND_TYPE_TAG => 0,
        KIND_DECL_TAG => 4,
        KIND_ENUM64 => vlen * 12,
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

    fn u32(&self, at: usize) -> u32 {
        u32_at(self.data, at).unwrap_or(0)
    }
}

/// A BTF type graph: a base blob (vmlinux or a standalone object) and, for
/// a module, its split blob whose IDs and string offsets continue the base.
pub struct Graph<'a> {
    pub base: &'a Blob<'a>,
    pub split: Option<&'a Blob<'a>>,
}

impl<'a> Graph<'a> {
    pub fn standalone(base: &'a Blob<'a>) -> Graph<'a> {
        Graph { base, split: None }
    }

    /// The record of a type ID (0 is void and has no record).
    pub fn get(&self, id: u32) -> Option<(&'a Blob<'a>, TypeRecord)> {
        if id == 0 {
            return None;
        }
        let base_len = self.base.types.len() as u32;
        if id <= base_len {
            return Some((self.base, self.base.types[(id - 1) as usize]));
        }
        let split = self.split?;
        split.types.get((id - base_len - 1) as usize).map(|t| (split, *t))
    }

    pub fn name(&self, record: &TypeRecord) -> Option<&'a str> {
        let base_strings = self.base.strings_len();
        match self.split {
            Some(split) if record.name_off >= base_strings => split.string(record.name_off - base_strings),
            _ => self.base.string(record.name_off),
        }
    }

    /// UnderlyingType: skips typedefs and qualifiers.
    pub fn underlying(&self, mut id: u32) -> u32 {
        for _ in 0..64 {
            match self.get(id) {
                Some((_, t)) if matches!(t.kind, KIND_TYPEDEF | KIND_VOLATILE | KIND_CONST | KIND_RESTRICT | KIND_TYPE_TAG) => {
                    id = t.size_or_type;
                }
                _ => return id,
            }
        }
        id
    }

    /// The type ID of the FUNC named `name` in the split blob if there is
    /// one, else in the base.
    pub fn find_func(&self, name: &str) -> Option<u32> {
        match self.split {
            Some(split) => {
                let base_len = self.base.types.len() as u32;
                split
                    .types
                    .iter()
                    .position(|t| t.kind == KIND_FUNC && self.name(t) == Some(name))
                    .map(|i| base_len + i as u32 + 1)
            }
            None => self
                .base
                .types
                .iter()
                .position(|t| t.kind == KIND_FUNC && self.base.string(t.name_off) == Some(name))
                .map(|i| i as u32 + 1),
        }
    }
}

/// BTF_KIND_FLAG of a struct or union: its members' offsets carry the size
/// of bit fields in the top byte.
const KIND_FLAG: u32 = 1 << 31;

impl Graph<'_> {
    /// The type ID of the struct, union or enum `name` in the base blob.
    fn find_type(&self, kinds: &[u32], name: &str) -> Option<u32> {
        self.base
            .types
            .iter()
            .position(|t| kinds.contains(&t.kind) && t.vlen != 0 && self.base.string(t.name_off) == Some(name))
            .map(|i| i as u32 + 1)
    }

    /// The bit offset and type of the member `name` of a struct or union,
    /// looked for in its unnamed members too. None for a bit field.
    fn member(&self, id: u32, name: &str, depth: u32) -> Option<(u32, u32)> {
        let (blob, record) = self.get(self.underlying(id))?;
        if !matches!(record.kind, KIND_STRUCT | KIND_UNION) || depth > 16 {
            return None;
        }
        let flagged = blob.u32(record.at + 4) & KIND_FLAG != 0;
        for index in 0..record.vlen as usize {
            let at = record.at + 12 + index * 12;
            let (name_off, member_type, raw) = (blob.u32(at), blob.u32(at + 4), blob.u32(at + 8));
            let (bits, width) = if flagged { (raw & 0x00ff_ffff, raw >> 24) } else { (raw, 0) };
            if name_off != 0 {
                if blob.string(name_off) == Some(name) {
                    return (width == 0).then_some((bits, member_type));
                }
            } else if let Some((inner, inner_type)) = self.member(member_type, name, depth + 1) {
                return Some((bits + inner, inner_type));
            }
        }
        None
    }

    /// The byte offset of `path` in the struct `name`: each step names a
    /// member of the struct the one before is made of (no pointer is
    /// followed).
    pub fn member_offset(&self, name: &str, path: &[&str]) -> Option<u32> {
        let mut id = self.find_type(&[KIND_STRUCT], name)?;
        let mut bits = 0;
        for step in path {
            let (offset, member_type) = self.member(id, step, 0)?;
            bits += offset;
            id = member_type;
        }
        (bits % 8 == 0).then_some(bits / 8)
    }

    /// The names and values of the enum `name`.
    pub fn enumerators(&self, name: &str) -> Option<Vec<(String, u32)>> {
        let (blob, record) = self.get(self.find_type(&[KIND_ENUM], name)?)?;
        Some(
            (0..record.vlen as usize)
                .filter_map(|index| {
                    let at = record.at + 12 + index * 8;
                    Some((blob.string(blob.u32(at))?.to_string(), blob.u32(at + 4)))
                })
                .collect(),
        )
    }
}

/// The type ID of the FUNC named `name` in vmlinux BTF.
pub fn find_func(vmlinux: &Blob<'_>, name: &str) -> Option<u32> {
    Graph::standalone(vmlinux).find_func(name)
}

/// The type ID of the FUNC named `name` in a module's split BTF.
pub fn find_func_split(base: &Blob<'_>, module: &Blob<'_>, name: &str) -> Option<u32> {
    Graph { base, split: Some(module) }.find_func(name)
}

fn kind_name(kind: u32) -> &'static str {
    match kind {
        0 => "Void",
        KIND_INT => "Int",
        KIND_PTR => "Pointer",
        KIND_ARRAY => "Array",
        KIND_STRUCT => "Struct",
        KIND_UNION => "Union",
        KIND_ENUM | KIND_ENUM64 => "Enum",
        KIND_FWD => "Fwd",
        KIND_FUNC => "Func",
        KIND_FUNC_PROTO => "FuncProto",
        KIND_FLOAT => "Float",
        _ => "Type",
    }
}

/// cilium's coreAreTypesCompatible (btf.CheckTypeCompatibility): kinds
/// must match after skipping typedefs and qualifiers; structs, unions,
/// enums, forwards and ints are compatible by kind; pointers and arrays
/// recurse; prototypes need compatible return types and the same number of
/// compatible parameters. Errors read like cilium's.
pub fn types_compatible(local: &Graph<'_>, local_id: u32, target: &Graph<'_>, target_id: u32, depth: u32) -> Result<()> {
    if depth > 32 {
        return Ok(());
    }
    let local_id = local.underlying(local_id);
    let target_id = target.underlying(target_id);
    let lt = local.get(local_id).map(|(_, t)| t);
    let tt = target.get(target_id).map(|(_, t)| t);
    let lkind = lt.map(|t| if t.kind == KIND_ENUM64 { KIND_ENUM } else { t.kind }).unwrap_or(0);
    let tkind = tt.map(|t| if t.kind == KIND_ENUM64 { KIND_ENUM } else { t.kind }).unwrap_or(0);
    if lkind != tkind {
        return Err(err!("type mismatch between {} and {}: incompatible types", kind_name(lkind), kind_name(tkind)));
    }
    match lkind {
        0 | KIND_STRUCT | KIND_UNION | KIND_ENUM | KIND_FWD | KIND_INT => Ok(()),
        KIND_PTR => types_compatible(local, lt.unwrap().size_or_type, target, tt.unwrap().size_or_type, depth + 1),
        KIND_ARRAY => {
            let (lb, l) = local.get(local_id).unwrap();
            let (tb, t) = target.get(target_id).unwrap();
            // struct btf_array { type, index_type, nelems }
            types_compatible(local, lb.u32(l.at + 16), target, tb.u32(t.at + 16), depth + 1)?;
            types_compatible(local, lb.u32(l.at + 12), target, tb.u32(t.at + 12), depth + 1)
        }
        KIND_FUNC_PROTO => {
            let (lb, l) = local.get(local_id).unwrap();
            let (tb, t) = target.get(target_id).unwrap();
            types_compatible(local, l.size_or_type, target, t.size_or_type, depth + 1)?;
            if l.vlen != t.vlen {
                return Err(err!("function param mismatch: incompatible types"));
            }
            for i in 0..l.vlen as usize {
                // struct btf_param { name_off, type }
                let lp = lb.u32(l.at + 12 + i * 8 + 4);
                let tp = tb.u32(t.at + 12 + i * 8 + 4);
                types_compatible(local, lp, target, tp, depth + 1)?;
            }
            Ok(())
        }
        other => Err(err!("unsupported type {}", kind_name(other))),
    }
}

/// The prototype type ID of a FUNC.
pub fn func_proto(graph: &Graph<'_>, func_id: u32) -> Option<u32> {
    match graph.get(func_id) {
        Some((_, t)) if t.kind == KIND_FUNC => Some(t.size_or_type),
        _ => None,
    }
}

/// The FUNC of an object's BTF named `name` (an extern kfunc declaration).
pub fn object_func(blob: &Blob<'_>, name: &str) -> Option<u32> {
    find_func(blob, name)
}

/// localizePluginObjectContextFunctions' test for one function: a global
/// FUNC whose prototype has a parameter that is a pointer to a struct named
/// `__sk_buff` or `xdp_md`.
pub fn is_global_context_function(blob: &Blob<'_>, func_id: u32) -> bool {
    let graph = Graph::standalone(blob);
    let Some((_, func)) = graph.get(func_id) else { return false };
    if func.kind != KIND_FUNC || func.vlen != BTF_FUNC_GLOBAL {
        return false;
    }
    let proto_id = graph.underlying(func.size_or_type);
    let Some((pb, proto)) = graph.get(proto_id) else { return false };
    if proto.kind != KIND_FUNC_PROTO {
        return false;
    }
    for i in 0..proto.vlen as usize {
        let param = pb.u32(proto.at + 12 + i * 8 + 4);
        let pointer_id = graph.underlying(param);
        let Some((_, pointer)) = graph.get(pointer_id) else { continue };
        if pointer.kind != KIND_PTR {
            continue;
        }
        let target_id = graph.underlying(pointer.size_or_type);
        let Some((_, target)) = graph.get(target_id) else { continue };
        if target.kind != KIND_STRUCT {
            continue;
        }
        if matches!(graph.name(&target), Some("__sk_buff") | Some("xdp_md")) {
            return true;
        }
    }
    false
}

/// Sets the linkage of FUNC `func_id` to static in serialized BTF.
pub fn set_func_static(btf: &mut [u8], func_id: u32) -> Result<()> {
    let at = {
        let blob = Blob::parse(btf)?;
        let record = blob
            .types
            .get((func_id as usize).wrapping_sub(1))
            .ok_or_else(|| err!("BTF has no type {func_id}"))?;
        if record.kind != KIND_FUNC {
            return Err(err!("BTF type {func_id} is not a FUNC"));
        }
        record.at
    };
    let info = (KIND_FUNC << 24) | BTF_FUNC_STATIC;
    btf[at + 4..at + 8].copy_from_slice(&info.to_le_bytes());
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Builds a BTF blob from (kind, vlen, name_off, size_or_type, extra)
    /// records and a string table.
    pub fn build(types: &[(u32, u32, u32, u32, Vec<u32>)], strings: &[u8]) -> Vec<u8> {
        let mut body = Vec::new();
        for (kind, vlen, name, size, extra) in types {
            body.extend_from_slice(&name.to_le_bytes());
            body.extend_from_slice(&((kind << 24) | vlen).to_le_bytes());
            body.extend_from_slice(&size.to_le_bytes());
            for e in extra {
                body.extend_from_slice(&e.to_le_bytes());
            }
        }
        let mut out = Vec::new();
        out.extend_from_slice(&0xeB9Fu16.to_le_bytes());
        out.push(1);
        out.push(0);
        out.extend_from_slice(&24u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&(body.len() as u32).to_le_bytes());
        out.extend_from_slice(&(body.len() as u32).to_le_bytes());
        out.extend_from_slice(&(strings.len() as u32).to_le_bytes());
        out.extend_from_slice(&body);
        out.extend_from_slice(strings);
        out
    }

    #[test]
    fn context_functions_and_compatibility() {
        // 1 int; 2 struct __sk_buff; 3 ptr->2; 4 proto(int, ptr); 5 FUNC global f;
        // 6 proto(int, int); 7 FUNC global g; 8 typedef ctx_t -> 3.
        let strings = b"\0int\0__sk_buff\0f\0g\0a\0ctx_t\0";
        let types = vec![
            (KIND_INT, 0, 1, 4, vec![32]),
            (KIND_STRUCT, 0, 5, 0, vec![]),
            (KIND_PTR, 0, 0, 2, vec![]),
            (KIND_FUNC_PROTO, 1, 0, 1, vec![19, 8]),
            (KIND_FUNC, BTF_FUNC_GLOBAL, 15, 4, vec![]),
            (KIND_FUNC_PROTO, 1, 0, 1, vec![19, 1]),
            (KIND_FUNC, BTF_FUNC_GLOBAL, 17, 6, vec![]),
            (KIND_TYPEDEF, 0, 21, 3, vec![]),
        ];
        let mut data = build(&types, strings);
        let blob = Blob::parse(&data).unwrap();
        assert!(is_global_context_function(&blob, 5));
        assert!(!is_global_context_function(&blob, 7));
        let g = Graph::standalone(&blob);
        assert!(types_compatible(&g, 4, &g, 4, 0).is_ok());
        let e = types_compatible(&g, 4, &g, 6, 0).unwrap_err();
        assert_eq!(e.to_string(), "type mismatch between Pointer and Int: incompatible types");
        assert_eq!(g.underlying(8), 3);
        assert_eq!(find_func(&blob, "g"), Some(7));
        set_func_static(&mut data, 5).unwrap();
        let blob = Blob::parse(&data).unwrap();
        assert!(!is_global_context_function(&blob, 5));
    }

    #[test]
    fn member_offsets_and_enumerators() {
        // 1 int; 2 struct inner {int a@0; int b@32}; 3 union {inner u@0} unnamed;
        // 4 struct outer {int first@0; unnamed union@64; int bits:3@128}
        // (bit fields flagged); 5 typedef outer_t -> 4; 6 struct holder
        // {outer_t o@32}; 7 enum reason {NONE = 0, LOST = 7};
        // 8 a forward declaration of outer without members.
        let strings = b"\0int\0inner\0a\0b\0u\0outer\0first\0bits\0outer_t\0holder\0o\0reason\0NONE\0LOST\0";
        let name = |text: &str| {
            let padded = [&[0u8][..], text.as_bytes(), &[0u8]].concat();
            strings.windows(padded.len()).position(|w| w == padded).unwrap() as u32 + 1
        };
        // build() puts vlen beside the kind; the flag goes into it too.
        let types = vec![
            (KIND_INT, 0, name("int"), 4, vec![32]),
            (KIND_STRUCT, 2, name("inner"), 8, vec![name("a"), 1, 0, name("b"), 1, 32]),
            (KIND_UNION, 1, 0, 8, vec![name("u"), 2, 0]),
            (KIND_STRUCT, 3 | KIND_FLAG, name("outer"), 20, vec![name("first"), 1, 0, 0, 3, 64, name("bits"), 1, (3 << 24) | 128]),
            (KIND_TYPEDEF, 0, name("outer_t"), 4, vec![]),
            (KIND_STRUCT, 1, name("holder"), 24, vec![name("o"), 5, 32]),
            (KIND_ENUM, 2, name("reason"), 4, vec![name("NONE"), 0, name("LOST"), 7]),
            (KIND_STRUCT, 0, name("outer"), 0, vec![]),
        ];
        let data = build(&types, strings);
        let blob = Blob::parse(&data).unwrap();
        let graph = Graph::standalone(&blob);
        assert_eq!(graph.member_offset("outer", &["first"]), Some(0));
        assert_eq!(graph.member_offset("outer", &["u", "b"]), Some(12));
        assert_eq!(graph.member_offset("holder", &["o", "u", "b"]), Some(16));
        assert_eq!(graph.member_offset("outer", &["bits"]), None);
        assert_eq!(graph.member_offset("outer", &["missing"]), None);
        assert_eq!(graph.member_offset("missing", &["first"]), None);
        assert_eq!(graph.enumerators("reason"), Some(vec![("NONE".to_string(), 0), ("LOST".to_string(), 7)]));
        assert_eq!(graph.enumerators("outer"), None);
    }
}
