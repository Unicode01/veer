//! What we read from the ELF ourselves, next to aya-obj's parse: program
//! types from section names (cilium/ebpf's elfSectionDefs), the object's
//! symbols (for `.rodata` variables and extern kfuncs), and whether
//! `.BTF.ext` carries CO-RE relocations.

use std::collections::HashMap;

use object::elf::{SHN_UNDEF, STB_WEAK};
use object::read::elf::ElfFile64;
use object::{Endianness, Object, ObjectSection, ObjectSymbol};

use crate::err;
use crate::error::Result;
use crate::types::{AttachType, ProgramType};

/// BPF_F_SLEEPABLE
pub const BPF_F_SLEEPABLE: u32 = 1 << 4;
/// BPF_F_XDP_HAS_FRAGS
pub const BPF_F_XDP_HAS_FRAGS: u32 = 1 << 5;

const SEC_SLEEPABLE: u8 = 1;
const SEC_XDP_FRAGS: u8 = 2;

/// cilium/ebpf v0.22 elfSectionDefs: pattern, program type, attach type,
/// flags. Order matters: the first match wins.
const SECTION_DEFS: &[(&str, u32, u32, u8)] = &[
    ("socket", 1, 0, 0),
    ("sk_reuseport/migrate", 21, 40, 0),
    ("sk_reuseport", 21, 39, 0),
    ("kprobe+", 2, 0, 0),
    ("uprobe+", 2, 0, 0),
    ("uprobe.s+", 2, 0, SEC_SLEEPABLE),
    ("kretprobe+", 2, 0, 0),
    ("uretprobe+", 2, 0, 0),
    ("uretprobe.s+", 2, 0, SEC_SLEEPABLE),
    ("kprobe.multi+", 2, 42, 0),
    ("kretprobe.multi+", 2, 42, 0),
    ("kprobe.session+", 2, 56, 0),
    ("uprobe.multi+", 2, 48, 0),
    ("uretprobe.multi+", 2, 48, 0),
    ("uprobe.session+", 2, 57, 0),
    ("uprobe.multi.s+", 2, 48, SEC_SLEEPABLE),
    ("uretprobe.multi.s+", 2, 48, SEC_SLEEPABLE),
    ("uprobe.session.s+", 2, 57, SEC_SLEEPABLE),
    ("ksyscall+", 2, 0, 0),
    ("kretsyscall+", 2, 0, 0),
    ("usdt+", 2, 0, 0),
    ("usdt.s+", 2, 0, SEC_SLEEPABLE),
    ("tc/ingress", 3, 46, 0),
    ("tc/egress", 3, 47, 0),
    ("tcx/ingress", 3, 46, 0),
    ("tcx/egress", 3, 47, 0),
    ("tc", 3, 0, 0),
    ("classifier", 3, 0, 0),
    ("action", 4, 0, 0),
    ("netkit/primary", 3, 54, 0),
    ("netkit/peer", 3, 55, 0),
    ("tracepoint+", 5, 0, 0),
    ("tp+", 5, 0, 0),
    ("raw_tracepoint+", 17, 0, 0),
    ("raw_tp+", 17, 0, 0),
    ("raw_tracepoint.w+", 24, 0, 0),
    ("raw_tp.w+", 24, 0, 0),
    ("tp_btf+", 26, 23, 0),
    ("fentry+", 26, 24, 0),
    ("fmod_ret+", 26, 26, 0),
    ("fexit+", 26, 25, 0),
    ("fentry.s+", 26, 24, SEC_SLEEPABLE),
    ("fmod_ret.s+", 26, 26, SEC_SLEEPABLE),
    ("fexit.s+", 26, 25, SEC_SLEEPABLE),
    ("freplace+", 28, 0, 0),
    ("lsm+", 29, 27, 0),
    ("lsm.s+", 29, 27, SEC_SLEEPABLE),
    ("lsm_cgroup+", 29, 43, 0),
    ("iter+", 26, 28, 0),
    ("iter.s+", 26, 28, SEC_SLEEPABLE),
    ("syscall", 31, 0, SEC_SLEEPABLE),
    ("xdp.frags/devmap", 6, 33, SEC_XDP_FRAGS),
    ("xdp/devmap", 6, 33, 0),
    ("xdp.frags/cpumap", 6, 35, SEC_XDP_FRAGS),
    ("xdp/cpumap", 6, 35, 0),
    ("xdp.frags", 6, 37, SEC_XDP_FRAGS),
    ("xdp", 6, 37, 0),
    ("perf_event", 7, 0, 0),
    ("lwt_in", 10, 0, 0),
    ("lwt_out", 11, 0, 0),
    ("lwt_xmit", 12, 0, 0),
    ("lwt_seg6local", 19, 0, 0),
    ("sockops", 13, 3, 0),
    ("sk_skb/stream_parser", 14, 4, 0),
    ("sk_skb/stream_verdict", 14, 5, 0),
    ("sk_skb/verdict", 14, 38, 0),
    ("sk_skb", 14, 0, 0),
    ("sk_msg", 16, 7, 0),
    ("lirc_mode2", 20, 16, 0),
    ("flow_dissector", 22, 17, 0),
    ("cgroup_skb/ingress", 8, 0, 0),
    ("cgroup_skb/egress", 8, 1, 0),
    ("cgroup/skb", 8, 0, 0),
    ("cgroup/sock_create", 9, 2, 0),
    ("cgroup/sock_release", 9, 34, 0),
    ("cgroup/sock", 9, 2, 0),
    ("cgroup/post_bind4", 9, 12, 0),
    ("cgroup/post_bind6", 9, 13, 0),
    ("cgroup/bind4", 18, 8, 0),
    ("cgroup/bind6", 18, 9, 0),
    ("cgroup/connect4", 18, 10, 0),
    ("cgroup/connect6", 18, 11, 0),
    ("cgroup/connect_unix", 18, 49, 0),
    ("cgroup/sendmsg4", 18, 14, 0),
    ("cgroup/sendmsg6", 18, 15, 0),
    ("cgroup/sendmsg_unix", 18, 50, 0),
    ("cgroup/recvmsg4", 18, 19, 0),
    ("cgroup/recvmsg6", 18, 20, 0),
    ("cgroup/recvmsg_unix", 18, 51, 0),
    ("cgroup/getpeername4", 18, 29, 0),
    ("cgroup/getpeername6", 18, 30, 0),
    ("cgroup/getpeername_unix", 18, 52, 0),
    ("cgroup/getsockname4", 18, 31, 0),
    ("cgroup/getsockname6", 18, 32, 0),
    ("cgroup/getsockname_unix", 18, 53, 0),
    ("cgroup/sysctl", 23, 18, 0),
    ("cgroup/getsockopt", 25, 21, 0),
    ("cgroup/setsockopt", 25, 22, 0),
    ("cgroup/dev", 15, 6, 0),
    ("struct_ops+", 27, 0, 0),
    ("struct_ops.s+", 27, 0, SEC_SLEEPABLE),
    ("sk_lookup", 30, 36, 0),
    ("netfilter", 32, 45, 0),
];

/// What a section name says about its programs (getProgType).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProgramKind {
    pub program_type: ProgramType,
    pub attach_type: AttachType,
    /// BPF_F_SLEEPABLE / BPF_F_XDP_HAS_FRAGS for PROG_LOAD.
    pub flags: u32,
}

/// matchSectionName, as libbpf's sec_def_matches.
fn match_section_name(section: &str, pattern: &str) -> bool {
    let (have, found) = match section.split_once('/') {
        Some((have, _)) => (have, true),
        None => (section, false),
    };
    let want = pattern.trim_end_matches(['+', '/']);
    if pattern.ends_with('/') {
        return have == want && found;
    }
    if pattern.ends_with('+') {
        return have == want;
    }
    section.starts_with(pattern)
}

/// getProgType: the program type, attach type and flags cilium/ebpf v0.22
/// gives a section; unknown sections are UnspecifiedProgram (cilium still
/// parses them; loading such a program fails).
pub fn program_kind(section: &str) -> ProgramKind {
    let section = section.strip_prefix('?').unwrap_or(section);
    for (pattern, program_type, attach_type, flags) in SECTION_DEFS {
        if !match_section_name(section, pattern) {
            continue;
        }
        let mut prog_flags = 0;
        if flags & SEC_SLEEPABLE != 0 {
            prog_flags |= BPF_F_SLEEPABLE;
        }
        if flags & SEC_XDP_FRAGS != 0 {
            prog_flags |= BPF_F_XDP_HAS_FRAGS;
        }
        return ProgramKind {
            program_type: ProgramType(*program_type),
            attach_type: AttachType(*attach_type),
            flags: prog_flags,
        };
    }
    ProgramKind { program_type: ProgramType::UNSPECIFIED, attach_type: AttachType::NONE, flags: 0 }
}

/// A symbol of the object.
#[derive(Clone, Debug)]
pub struct ElfSymbol {
    pub index: usize,
    pub name: String,
    pub section_index: Option<usize>,
    pub section_name: String,
    pub offset: u64,
    pub size: u64,
    pub weak: bool,
}

/// What we read from the ELF next to aya-obj.
#[derive(Clone, Debug, Default)]
pub struct ElfInfo {
    /// Section index to the section's name.
    pub section_names: HashMap<usize, String>,
    /// Defined symbols with a name, by name.
    pub symbols: HashMap<String, ElfSymbol>,
    /// Every symbol by ELF index, defined or not (extern kfuncs are
    /// undefined symbols; the linker keeps their index in the call).
    pub by_index: HashMap<usize, ElfSymbol>,
    /// `.BTF.ext` has CO-RE relocations, which need the kernel's BTF.
    pub has_core_relocations: bool,
}

fn read_u32(data: &[u8], at: usize) -> Result<u32> {
    data.get(at..at + 4)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
        .ok_or_else(|| err!("truncated header at {at}"))
}

/// Reads sections and symbols.
/// A copy of an object that starts on an 8-byte boundary. The ELF parsers
/// (object, and aya-obj through it) cast the 64-bit headers in place and
/// refuse data that is not 8-byte aligned ("Invalid ELF header size or
/// alignment"); `include_bytes!` data and byte vectors do not promise that.
pub(crate) struct AlignedCopy {
    buf: Vec<u8>,
    start: usize,
}

impl AlignedCopy {
    pub(crate) fn new(data: &[u8]) -> AlignedCopy {
        // The capacity covers the padding, so the buffer never moves.
        let mut buf = Vec::with_capacity(data.len() + 7);
        let start = (8 - buf.as_ptr() as usize % 8) % 8;
        buf.resize(start, 0);
        buf.extend_from_slice(data);
        AlignedCopy { buf, start }
    }

    pub(crate) fn as_slice(&self) -> &[u8] {
        &self.buf[self.start..]
    }
}

/// Whether `data` can go to the ELF parsers as it is.
pub(crate) fn is_aligned(data: &[u8]) -> bool {
    data.as_ptr() as usize % 8 == 0
}

pub fn read(data: &[u8]) -> Result<ElfInfo> {
    let file = ElfFile64::<Endianness>::parse(data).map_err(|e| err!("parse ELF: {e}"))?;
    if file.endian() != Endianness::Little {
        return Err(err!("big-endian eBPF objects are not supported"));
    }
    let mut info = ElfInfo::default();
    let mut btf_ext_range = None;
    for section in file.sections() {
        let name = section.name().map_err(|e| err!("read section name: {e}"))?.to_string();
        if name == ".BTF.ext" {
            btf_ext_range = section.file_range();
        }
        info.section_names.insert(section.index().0, name);
    }
    if let Some((start, size)) = btf_ext_range {
        let ext = &data[start as usize..(start + size) as usize];
        let hdr_len = read_u32(ext, 4)?;
        if hdr_len >= 32 {
            info.has_core_relocations = read_u32(ext, 28)? > 0;
        }
    }
    for symbol in file.symbols() {
        let Ok(name) = symbol.name() else { continue };
        if name.is_empty() {
            continue;
        }
        let section_index = symbol.section_index().map(|i| i.0).filter(|i| *i != SHN_UNDEF as usize);
        let weak = symbol.elf_symbol().st_bind() == STB_WEAK;
        let item = ElfSymbol {
            index: symbol.index().0,
            name: name.to_string(),
            section_index,
            section_name: section_index.and_then(|i| info.section_names.get(&i).cloned()).unwrap_or_default(),
            offset: symbol.address(),
            size: symbol.size(),
            weak,
        };
        info.by_index.insert(item.index, item.clone());
        if section_index.is_some() {
            info.symbols.insert(item.name.clone(), item);
        }
    }
    Ok(info)
}

/// The name cilium/ebpf gives the kernel for a map or program
/// (internal.SanitizeName then cut to BPF_OBJ_NAME_LEN - 1): characters
/// other than `[A-Za-z0-9._]` dropped.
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
        let k = program_kind("classifier/forward_ingress");
        assert_eq!((k.program_type, k.attach_type), (ProgramType::SCHED_CLS, AttachType::NONE));
        assert_eq!(program_kind("tc").program_type, ProgramType::SCHED_CLS);
        assert_eq!(program_kind("tc/veer/pre_forward").attach_type, AttachType::NONE);
        assert_eq!(program_kind("tc/ingress").attach_type, AttachType::TCX_INGRESS);
        assert_eq!(program_kind("tcx/egress").attach_type, AttachType::TCX_EGRESS);
        let xdp = program_kind("xdp");
        assert_eq!((xdp.program_type, xdp.attach_type), (ProgramType::XDP, AttachType::XDP));
        let dispatch = program_kind("xdp/veer_plugin_dispatch");
        assert_eq!((dispatch.program_type, dispatch.attach_type), (ProgramType::XDP, AttachType::XDP));
        assert_eq!(program_kind("xdp/devmap").attach_type, AttachType::XDP_DEV_MAP);
        assert_eq!(program_kind("xdp.frags").flags, BPF_F_XDP_HAS_FRAGS);
        let nf = program_kind("netfilter");
        assert_eq!((nf.program_type, nf.attach_type), (ProgramType::NETFILTER, AttachType::NETFILTER));
        assert_eq!(program_kind("kprobe/foo").program_type, ProgramType::KPROBE);
        assert_eq!(program_kind("whatever").program_type, ProgramType::UNSPECIFIED);
        assert_eq!(program_kind("?tc").program_type, ProgramType::SCHED_CLS);
    }

    #[test]
    fn kernel_names_are_cut() {
        let name = kernel_object_name("tc_packet_meta_generation_v4");
        assert_eq!(&name[..15], b"tc_packet_meta_");
        assert_eq!(name[15], 0);
        assert_eq!(&kernel_object_name(".rodata")[..8], b".rodata\0");
        assert_eq!(&kernel_object_name("a-b/c")[..4], b"abc\0");
    }
}
