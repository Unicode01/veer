//! What we read from the ELF ourselves, next to aya-obj's parse: the
//! program sections' real names (cilium/ebpf picks the program type from
//! them), global symbols, and whether `.BTF.ext` carries CO-RE relocations.
//!
//! aya-obj 0.2 refuses section names cilium/ebpf accepts, such as
//! `xdp/veer_plugin_dispatch` (only `xdp/cpumap` and `xdp/devmap` may follow
//! `xdp/`) and `tc`. It fails the whole object on them. Before parsing we
//! rename such sections, in `.shstrtab` and in the `.BTF` strings that
//! `.BTF.ext` uses to find their func and line info, to a name of the same
//! length that aya-obj accepts. The program type comes from the real name
//! (see [`program_kind`]); aya-obj's `ProgramSection` is not used.

use std::collections::HashMap;
use std::str::FromStr;

use object::elf::{FileHeader64, SHN_UNDEF};
use object::read::elf::{ElfFile64, FileHeader, SectionHeader};
use object::{Endianness, Object, ObjectSection, ObjectSymbol, SectionKind};

use crate::err;
use crate::error::Result;

/// BPF_PROG_TYPE_SCHED_CLS
pub const PROG_TYPE_SCHED_CLS: u32 = 3;
/// BPF_PROG_TYPE_XDP
pub const PROG_TYPE_XDP: u32 = 6;
/// BPF_XDP
pub const ATTACH_XDP: u32 = 37;
/// BPF_XDP_DEVMAP
pub const ATTACH_XDP_DEVMAP: u32 = 38;
/// BPF_XDP_CPUMAP
pub const ATTACH_XDP_CPUMAP: u32 = 39;

/// The program type and expected attach type cilium/ebpf gives a section.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProgramKind {
    pub prog_type: u32,
    pub expected_attach_type: u32,
}

/// Maps a program section name to its type the way cilium/ebpf v0.22's
/// elfSectionDefs do, for the sections Veer's objects use. A pattern without
/// a trailing `/` or `+` matches as a prefix there, so `xdp/anything` is an
/// XDP program with expected attach type BPF_XDP.
pub fn program_kind(section: &str) -> Option<ProgramKind> {
    let section = section.strip_prefix('?').unwrap_or(section);
    let (head, _) = section.split_once('/').unwrap_or((section, ""));
    if section.starts_with("xdp.frags") {
        // BPF_F_XDP_HAS_FRAGS programs: not used by Veer.
        return None;
    }
    if section == "xdp/devmap" || section.starts_with("xdp/devmap/") {
        return Some(ProgramKind { prog_type: PROG_TYPE_XDP, expected_attach_type: ATTACH_XDP_DEVMAP });
    }
    if section == "xdp/cpumap" || section.starts_with("xdp/cpumap/") {
        return Some(ProgramKind { prog_type: PROG_TYPE_XDP, expected_attach_type: ATTACH_XDP_CPUMAP });
    }
    if section.starts_with("xdp") {
        return Some(ProgramKind { prog_type: PROG_TYPE_XDP, expected_attach_type: ATTACH_XDP });
    }
    if head == "tcx" || head == "netkit" {
        // tcx/ingress etc. carry their attach type; not used by Veer's objects.
        return None;
    }
    if section.starts_with("classifier") || section.starts_with("tc") {
        return Some(ProgramKind { prog_type: PROG_TYPE_SCHED_CLS, expected_attach_type: 0 });
    }
    None
}

/// A global symbol of the object.
#[derive(Clone, Debug)]
pub struct ElfSymbol {
    pub name: String,
    pub section_index: usize,
    pub section_name: String,
    pub offset: u64,
    pub size: u64,
}

/// The object bytes aya-obj parses, and what we read from the original.
pub struct PreparedElf {
    /// The object with aliased section names, for aya-obj.
    pub bytes: Vec<u8>,
    /// Section index to the section's real name.
    pub section_names: HashMap<usize, String>,
    /// Sections renamed for aya-obj: real name to alias.
    pub aliases: Vec<(String, String)>,
    /// Data symbols by name (globals and locals with a name).
    pub symbols: HashMap<String, ElfSymbol>,
    /// `.BTF.ext` has CO-RE relocations, which need the kernel's BTF.
    pub has_core_relocations: bool,
    /// Calls of `.ksyms` extern kfuncs.
    pub kfunc_sites: Vec<KfuncSite>,
}

/// A call of an extern kfunc (`__attribute__((section(".ksyms")))`): the
/// relocation of a call instruction to an undefined symbol that the object's
/// `.ksyms` DATASEC lists as a FUNC, as cilium/ebpf's ELF reader finds them.
#[derive(Clone, Debug)]
pub struct KfuncSite {
    pub section_index: usize,
    /// Byte offset of the call in its section.
    pub offset: u64,
    pub name: String,
    pub weak: bool,
}

/// Same-length names aya-obj accepts, for section names it refuses.
fn alias_for(name: &str) -> Option<String> {
    if let Some(rest) = name.strip_prefix("xdp/") {
        return Some(format!("lsm/{rest}"));
    }
    if name == "tc" {
        return Some("tp".to_string());
    }
    if let Some(rest) = name.strip_prefix("tc/") {
        return Some(format!("tp/{rest}"));
    }
    None
}

fn read_u32(data: &[u8], at: usize) -> Result<u32> {
    data.get(at..at + 4)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
        .ok_or_else(|| err!("truncated header at {at}"))
}

/// Reads the object and renames the program sections aya-obj would refuse.
pub fn prepare(data: &[u8]) -> Result<PreparedElf> {
    let file = ElfFile64::<Endianness>::parse(data).map_err(|e| err!("parse ELF: {e}"))?;
    let endian = file.endian();
    if endian != Endianness::Little {
        return Err(err!("big-endian eBPF objects are not supported"));
    }
    let header: &FileHeader64<Endianness> = file.elf_header();
    let shstrndx = header.shstrndx(endian, data).map_err(|e| err!("read e_shstrndx: {e}"))?;
    let table = file.elf_section_table();
    let shstrtab = table
        .section(object::SectionIndex(shstrndx as usize))
        .map_err(|e| err!("read .shstrtab header: {e}"))?;
    let shstrtab_offset = shstrtab.sh_offset(endian) as usize;

    let mut bytes = data.to_vec();
    let mut section_names = HashMap::new();
    let mut aliases = Vec::new();
    let mut renames: Vec<(usize, String)> = Vec::new();
    let mut btf_range = None;
    let mut btf_ext_range = None;
    for section in file.sections() {
        let name = section.name().map_err(|e| err!("read section name: {e}"))?.to_string();
        section_names.insert(section.index().0, name.clone());
        let file_range = section.file_range();
        if name == ".BTF" {
            btf_range = file_range;
        } else if name == ".BTF.ext" {
            btf_ext_range = file_range;
        }
        if section.kind() != SectionKind::Text || section.size() == 0 || name.starts_with(".text") {
            continue;
        }
        if aya_obj::ProgramSection::from_str(&name).is_ok() {
            continue;
        }
        let alias = alias_for(&name)
            .ok_or_else(|| err!("program section {name:?}: aya-obj cannot parse it and there is no alias for it"))?;
        if program_kind(&name).is_none() {
            return Err(err!("program section {name:?} has no program type"));
        }
        let sh_name = section.elf_section_header().sh_name(endian) as usize;
        renames.push((shstrtab_offset + sh_name, alias.clone()));
        aliases.push((name, alias));
    }
    for (at, alias) in &renames {
        bytes[*at..*at + alias.len()].copy_from_slice(alias.as_bytes());
    }

    // .BTF.ext finds each section's func and line info by name in the BTF
    // strings: rename them there too.
    if !aliases.is_empty() {
        if let Some((start, size)) = btf_range {
            let (start, size) = (start as usize, size as usize);
            let btf = &data[start..start + size];
            let hdr_len = read_u32(btf, 4)? as usize;
            let str_off = read_u32(btf, 16)? as usize;
            let str_len = read_u32(btf, 20)? as usize;
            let strings_start = start + hdr_len + str_off;
            let strings_end = strings_start + str_len;
            if strings_end > data.len() {
                return Err(err!(".BTF string section is out of bounds"));
            }
            for (name, alias) in &aliases {
                let needle: Vec<u8> = [&[0u8][..], name.as_bytes(), &[0u8][..]].concat();
                let haystack = &data[strings_start..strings_end];
                let mut found = false;
                let mut from = 0;
                while let Some(pos) = haystack[from..].windows(needle.len()).position(|w| w == needle.as_slice()) {
                    let at = strings_start + from + pos + 1;
                    bytes[at..at + alias.len()].copy_from_slice(alias.as_bytes());
                    found = true;
                    from += pos + 1;
                }
                if !found && btf_ext_range.is_some() {
                    return Err(err!("section {name:?} is missing from the .BTF strings"));
                }
            }
        }
    }

    // Extern kfuncs: aya-obj links them like local calls and fails. Find
    // their call sites, and make their BTF loadable.
    let mut kfunc_sites = Vec::new();
    if let Some((start, size)) = btf_range {
        let (start, size) = (start as usize, size as usize);
        let ksyms = crate::btf_scan::ksym_funcs(&data[start..start + size])?;
        if !ksyms.is_empty() {
            crate::btf_scan::sanitize_ksyms(&mut bytes[start..start + size])?;
            for section in file.sections() {
                if section.kind() != SectionKind::Text {
                    continue;
                }
                for (offset, relocation) in section.relocations() {
                    let object::RelocationTarget::Symbol(index) = relocation.target() else { continue };
                    let Ok(symbol) = file.symbol_by_index(index) else { continue };
                    if !symbol.is_undefined() {
                        continue;
                    }
                    let name = symbol.name().unwrap_or_default();
                    if !ksyms.iter().any(|k| k == name) {
                        continue;
                    }
                    let at = offset as usize;
                    let code = section.data().ok().and_then(|d| d.get(at).copied()).unwrap_or(0);
                    if code != 0x85 {
                        return Err(err!("kfunc {name}: only calls are supported (insn code {code:#x})"));
                    }
                    kfunc_sites.push(KfuncSite {
                        section_index: section.index().0,
                        offset,
                        name: name.to_string(),
                        weak: symbol.is_weak(),
                    });
                }
            }
        }
    }

    let mut has_core_relocations = false;
    if let Some((start, size)) = btf_ext_range {
        let ext = &data[start as usize..(start + size) as usize];
        let hdr_len = read_u32(ext, 4)?;
        if hdr_len >= 32 {
            has_core_relocations = read_u32(ext, 28)? > 0;
        }
    }

    let mut symbols = HashMap::new();
    for symbol in file.symbols() {
        let Ok(name) = symbol.name() else { continue };
        if name.is_empty() {
            continue;
        }
        let Some(index) = symbol.section_index() else { continue };
        if index.0 == SHN_UNDEF as usize {
            continue;
        }
        let section_name = section_names.get(&index.0).cloned().unwrap_or_default();
        symbols.insert(
            name.to_string(),
            ElfSymbol {
                name: name.to_string(),
                section_index: index.0,
                section_name,
                offset: symbol.address(),
                size: symbol.size(),
            },
        );
    }

    Ok(PreparedElf { bytes, section_names, aliases, symbols, has_core_relocations, kfunc_sites })
}

/// The name cilium/ebpf gives the kernel for a map or program: characters
/// other than `[A-Za-z0-9._]` dropped, cut to BPF_OBJ_NAME_LEN - 1 bytes.
pub fn kernel_object_name(name: &str) -> [u8; 16] {
    let mut out = [0u8; 16];
    let sanitized: Vec<u8> = name
        .bytes()
        .filter(|c| c.is_ascii_alphanumeric() || *c == b'.' || *c == b'_')
        .take(15)
        .collect();
    out[..sanitized.len()].copy_from_slice(&sanitized);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn program_kinds_follow_cilium() {
        assert_eq!(program_kind("classifier/forward_ingress").unwrap().prog_type, PROG_TYPE_SCHED_CLS);
        assert_eq!(program_kind("tc").unwrap().prog_type, PROG_TYPE_SCHED_CLS);
        let xdp = program_kind("xdp").unwrap();
        assert_eq!((xdp.prog_type, xdp.expected_attach_type), (PROG_TYPE_XDP, ATTACH_XDP));
        let dispatch = program_kind("xdp/veer_plugin_dispatch").unwrap();
        assert_eq!((dispatch.prog_type, dispatch.expected_attach_type), (PROG_TYPE_XDP, ATTACH_XDP));
        assert_eq!(program_kind("xdp/devmap").unwrap().expected_attach_type, ATTACH_XDP_DEVMAP);
        assert!(program_kind("kprobe/foo").is_none());
    }

    #[test]
    fn aliases_keep_length() {
        for name in ["xdp/veer_plugin_continue", "tc", "tc/foo"] {
            let alias = alias_for(name).unwrap();
            assert_eq!(alias.len(), name.len());
            assert!(aya_obj::ProgramSection::from_str(&alias).is_ok(), "{alias}");
        }
    }

    #[test]
    fn kernel_names_are_cut() {
        let name = kernel_object_name("tc_packet_meta_generation_v4");
        assert_eq!(&name[..15], b"tc_packet_meta_");
        assert_eq!(name[15], 0);
        assert_eq!(&kernel_object_name(".rodata")[..8], b".rodata\0");
    }
}
