//! Takes the source lines out of an eBPF object (build.rs, with
//! `VEER_EBPF_LINE_INFO=0`; docs/EDITIONS.md).
//!
//! `.BTF.ext` names the source line of nearly every instruction. The kernel
//! keeps a copy per loaded program and quotes it when the verifier refuses
//! one; nothing else reads it. In forward-tc-bpf.o it is five of eight and
//! a half megabytes. The instructions, the functions' types (`func_info`)
//! and the CO-RE relocations stay as they are.

const SECTION_HEADER: usize = 64;
const SHT_NOBITS: u32 = 8;

fn number(data: &[u8], at: usize, size: usize) -> usize {
    data[at..at + size].iter().rev().fold(0, |value, byte| value << 8 | *byte as usize)
}

fn put(data: &mut [u8], at: usize, size: usize, value: usize) {
    data[at..at + size].copy_from_slice(&(value as u64).to_le_bytes()[..size]);
}

/// A section's header and data.
struct Section {
    header: Vec<u8>,
    data: Vec<u8>,
}

/// `object` without its line information, or `None` when it is not a
/// relocatable little-endian ELF64 file with any.
pub fn without_line_info(object: &[u8]) -> Option<Vec<u8>> {
    if object.len() < 64 || object[..6] != *b"\x7fELF\x02\x01" || number(object, 0x38, 2) != 0 {
        return None;
    }
    let (table, count, names) = (number(object, 0x28, 8), number(object, 0x3c, 2), number(object, 0x3e, 2));
    let mut sections: Vec<Section> = (0..count)
        .map(|index| {
            let header = object[table + index * SECTION_HEADER..][..SECTION_HEADER].to_vec();
            let (kind, start, size) = (number(&header, 4, 4) as u32, number(&header, 0x18, 8), number(&header, 0x20, 8));
            let data = if kind == SHT_NOBITS { Vec::new() } else { object[start..start + size].to_vec() };
            Section { header, data }
        })
        .collect();
    let name = |section: &Section| {
        let rest = &sections[names].data[number(&section.header, 0, 4)..];
        rest[..rest.iter().position(|byte| *byte == 0).unwrap_or(rest.len())].to_vec()
    };
    let ext = sections.iter().position(|section| name(section) == b".BTF.ext")?;
    let relocations = sections.iter().position(|section| name(section) == b".rel.BTF.ext");

    // struct btf_ext_header: the parts' offsets count from its end.
    let old = std::mem::take(&mut sections[ext].data);
    let head = number(&old, 4, 4);
    let part = |at: usize| if at + 8 <= head { (head + number(&old, at, 4), number(&old, at + 4, 4)) } else { (head, 0) };
    let (functions, lines, relocated) = (part(8), part(16), part(24));
    if lines.1 == 0 {
        return None;
    }
    let mut data = old[..head].to_vec();
    data.extend_from_slice(&old[functions.0..][..functions.1]);
    data.extend_from_slice(&old[relocated.0..][..relocated.1]);
    for (at, value) in [(8, 0), (12, functions.1), (16, functions.1), (20, 0), (24, functions.1), (28, relocated.1)] {
        if at < head {
            put(&mut data, at, 4, value);
        }
    }
    sections[ext].data = data;
    if let Some(index) = relocations {
        let entry = number(&sections[index].header, 0x38, 8).max(16);
        let mut kept = Vec::new();
        for record in sections[index].data.chunks_exact(entry) {
            let offset = number(record, 0, 8);
            for (part, start) in [(functions, head), (relocated, head + functions.1)] {
                if (part.0..part.0 + part.1).contains(&offset) {
                    let mut record = record.to_vec();
                    put(&mut record, 0, 8, offset - part.0 + start);
                    kept.extend_from_slice(&record);
                }
            }
        }
        sections[index].data = kept;
    }

    let mut out = object[..64].to_vec();
    for section in &mut sections {
        if number(&section.header, 4, 4) as u32 == SHT_NOBITS {
            continue;
        }
        let align = number(&section.header, 0x30, 8).max(1);
        out.resize(out.len().next_multiple_of(align), 0);
        if !section.data.is_empty() {
            put(&mut section.header, 0x18, 8, out.len());
        }
        put(&mut section.header, 0x20, 8, section.data.len());
        out.extend_from_slice(&section.data);
    }
    out.resize(out.len().next_multiple_of(8), 0);
    let table = out.len();
    put(&mut out, 0x28, 8, table);
    for section in &sections {
        out.extend_from_slice(&section.header);
    }
    Some(out)
}
