//! Kernel feature probes: cilium's `features.HaveMapType`,
//! `HaveProgramType` and `HaveProgramHelper`, plus the probes the loader
//! itself needs (BTF kinds aya-obj sanitizes, mmapable data maps).
//! Results are cached per process like cilium's feature tests.

use std::collections::HashMap;
use std::ffi::CString;
use std::sync::{Mutex, OnceLock};

use aya_obj::btf::{
    Btf, BtfEnum64, BtfParam, BtfType, DataSec, DataSecEntry, DeclTag, Enum64, Float, Func, FuncLinkage, FuncProto, Int,
    IntEncoding, Ptr, TypeTag, Var, VarLinkage,
};

use crate::asm::Instruction;
use crate::error::{Error, Result};
use crate::pod;
use crate::sys;
use crate::types::{MapType, ProgramType};

pub use sys::remove_memlock_limit;

/// rlimit.RemoveMemlock.
pub fn remove_memlock() -> Result<()> {
    sys::remove_memlock_limit()
}

/// ebpf.PossibleCPU.
pub fn possible_cpu() -> Result<usize> {
    sys::possible_cpus()
}

/// Kernel features the loader adapts to, probed once.
#[derive(Clone, Copy, Debug, Default)]
pub struct Features {
    pub btf_func: bool,
    pub btf_func_global: bool,
    pub btf_datasec: bool,
    pub btf_float: bool,
    pub btf_decl_tag: bool,
    pub btf_type_tag: bool,
    pub btf_enum64: bool,
    pub mmapable_maps: bool,
    pub ktime_get_coarse_ns: bool,
}

impl Features {
    pub fn btf_features(&self) -> aya_obj::btf::BtfFeatures {
        aya_obj::btf::BtfFeatures::new(
            self.btf_func,
            self.btf_func_global,
            self.btf_datasec,
            self.btf_float,
            self.btf_decl_tag,
            self.btf_type_tag,
            self.btf_enum64,
        )
    }
}

/// The loader's feature probes, run once.
pub fn features() -> &'static Features {
    static FEATURES: OnceLock<Features> = OnceLock::new();
    FEATURES.get_or_init(|| Features {
        btf_func: probe_btf(btf_func(FuncLinkage::Static)),
        btf_func_global: probe_btf(btf_func(FuncLinkage::Global)),
        btf_datasec: probe_btf(btf_datasec()),
        btf_float: probe_btf(btf_float()),
        btf_decl_tag: probe_btf(btf_decl_tag()),
        btf_type_tag: probe_btf(btf_type_tag()),
        btf_enum64: probe_btf(btf_enum64()),
        mmapable_maps: probe_mmapable(),
        ktime_get_coarse_ns: have_program_helper(ProgramType::SCHED_CLS, crate::asm::FN_KTIME_GET_COARSE_NS).is_ok(),
    })
}

fn probe_btf(btf: Btf) -> bool {
    sys::btf_load(&btf.to_bytes()).is_ok()
}

fn btf_int(btf: &mut Btf) -> u32 {
    let name = btf.add_string("int");
    btf.add_type(BtfType::Int(Int::new(name, 4, IntEncoding::Signed, 0)))
}

fn btf_func(linkage: FuncLinkage) -> Btf {
    let mut btf = Btf::new();
    let int = btf_int(&mut btf);
    let a = btf.add_string("a");
    let b = btf.add_string("b");
    let params = vec![BtfParam { name_offset: a, btf_type: int }, BtfParam { name_offset: b, btf_type: int }];
    let proto = btf.add_type(BtfType::FuncProto(FuncProto::new(params, int)));
    let name = btf.add_string("inc");
    btf.add_type(BtfType::Func(Func::new(name, proto, linkage)));
    btf
}

fn btf_datasec() -> Btf {
    let mut btf = Btf::new();
    let int = btf_int(&mut btf);
    let name = btf.add_string("foo");
    let var = btf.add_type(BtfType::Var(Var::new(name, int, VarLinkage::Static)));
    let name = btf.add_string(".data");
    let entries = vec![DataSecEntry { btf_type: var, offset: 0, size: 4 }];
    btf.add_type(BtfType::DataSec(DataSec::new(name, entries, 4)));
    btf
}

fn btf_float() -> Btf {
    let mut btf = Btf::new();
    let name = btf.add_string("float");
    btf.add_type(BtfType::Float(Float::new(name, 16)));
    btf
}

fn btf_decl_tag() -> Btf {
    let mut btf = Btf::new();
    let int = btf_int(&mut btf);
    let name = btf.add_string("foo");
    let var = btf.add_type(BtfType::Var(Var::new(name, int, VarLinkage::Static)));
    let name = btf.add_string("decl_tag");
    btf.add_type(BtfType::DeclTag(DeclTag::new(name, var, -1)));
    btf
}

fn btf_type_tag() -> Btf {
    let mut btf = Btf::new();
    let int = btf.add_type(BtfType::Int(Int::new(0, 4, IntEncoding::Signed, 0)));
    let name = btf.add_string("int");
    let tag = btf.add_type(BtfType::TypeTag(TypeTag::new(name, int)));
    btf.add_type(BtfType::Ptr(Ptr::new(0, tag)));
    btf
}

fn btf_enum64() -> Btf {
    let mut btf = Btf::new();
    let name = btf.add_string("enum64");
    let a = btf.add_string("a");
    btf.add_type(BtfType::Enum64(Enum64::new(name, true, vec![BtfEnum64::new(a, 1)])));
    btf
}

fn probe_mmapable() -> bool {
    sys::map_create(&sys::MapCreate {
        map_type: MapType::ARRAY.0,
        key_size: 4,
        value_size: 4,
        max_entries: 1,
        map_flags: crate::spec::BPF_F_MMAPABLE,
        ..Default::default()
    })
    .is_ok()
}

/// A probe's outcome: supported, not supported (what), or another error
/// (text and errno), which callers must not mistake for "not supported".
#[derive(Clone)]
enum Probe {
    Supported,
    NotSupported(String),
    Failed(String, Option<i32>),
}

fn cached(key: (u8, u32, i32), probe: impl FnOnce() -> Probe) -> Result<()> {
    static CACHE: OnceLock<Mutex<HashMap<(u8, u32, i32), Probe>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let found = cache.lock().unwrap().get(&key).cloned();
    let result = match found {
        Some(result) => result,
        None => {
            let result = probe();
            cache.lock().unwrap().insert(key, result.clone());
            result
        }
    };
    match result {
        Probe::Supported => Ok(()),
        Probe::NotSupported(what) => Err(Error::NotSupported(what)),
        Probe::Failed(text, Some(errno)) => Err(Error::Errno(errno).with_hint(&text, "")),
        Probe::Failed(text, None) => Err(Error::Msg(text)),
    }
}

fn classify(err: Error, what: String, not_supported: &[i32]) -> Probe {
    match err.raw_os_error() {
        Some(errno) if not_supported.contains(&errno) => Probe::NotSupported(what),
        errno => Probe::Failed(what, errno),
    }
}

/// features.HaveMapType: ErrNotSupported when the kernel cannot create a
/// map of this type.
pub fn have_map_type(map_type: MapType) -> Result<()> {
    cached((0, map_type.0, 0), || {
        let (key_size, value_size, max_entries, flags) = match map_type {
            MapType::RING_BUF => (0, 0, 4096, 0),
            MapType::LPM_TRIE => (8, 4, 1, crate::spec::BPF_F_NO_PREALLOC),
            MapType::DEV_MAP_HASH | MapType::DEV_MAP | MapType::CPU_MAP | MapType::XSK_MAP => (4, 4, 1, 0),
            MapType::QUEUE | MapType::STACK => (0, 4, 1, 0),
            _ => (4, 4, 1, 0),
        };
        match sys::map_create(&sys::MapCreate { map_type: map_type.0, key_size, value_size, max_entries, map_flags: flags, ..Default::default() }) {
            Ok(_) => Probe::Supported,
            Err(err) => classify(err, format!("{map_type} map"), &[libc::EINVAL, libc::E2BIG]),
        }
    })
}

/// A minimal program of a type, as cilium's feature probes build them.
fn probe_program(program_type: ProgramType, insns: &[Instruction], expected_attach_type: u32) -> Result<std::os::fd::OwnedFd> {
    let license = CString::new("GPL").unwrap();
    let mut log_attrs = sys::LogAttrs::default();
    let mut log = Vec::new();
    sys::prog_load(
        &sys::ProgLoad {
            prog_type: program_type.0,
            expected_attach_type,
            prog_flags: 0,
            kern_version: 0,
            name: [0; 16],
            license: &license,
            insns: pod::slice_bytes(insns),
            btf_fd: None,
            func_info: &[],
            line_info: &[],
            fd_array: &[],
        },
        &mut log_attrs,
        &mut log,
    )
}

/// features.HaveProgramType.
pub fn have_program_type(program_type: ProgramType) -> Result<()> {
    cached((1, program_type.0, 0), || {
        let attach = if program_type == ProgramType::NETFILTER { crate::types::AttachType::NETFILTER.0 } else { 0 };
        let insns = [Instruction::mov64_imm(0, 0), Instruction::exit()];
        match probe_program(program_type, &insns, attach) {
            Ok(_) => Probe::Supported,
            Err(err) => classify(err, format!("{program_type} program"), &[libc::EINVAL, libc::E2BIG]),
        }
    })
}

/// Whether TC programs may call bpf_skb_set_tstamp (Linux 5.18), the
/// helper of [`crate::fold::TERMINAL_PACING_VARIABLE`]. The probe passes its
/// arguments (the context, a zero time of no type), which
/// [`have_program_helper`]'s bare call leaves unset.
pub fn have_skb_set_tstamp() -> Result<()> {
    let helper = crate::fold::FN_SKB_SET_TSTAMP;
    cached((3, ProgramType::SCHED_CLS.0, helper), || {
        let insns = [Instruction::mov64_imm(2, 0), Instruction::mov64_imm(3, 0), Instruction::call(helper), Instruction::mov64_imm(0, 0), Instruction::exit()];
        match probe_program(ProgramType::SCHED_CLS, &insns, 0) {
            Ok(_) => Probe::Supported,
            Err(err) => classify(err, format!("helper {helper} for program type {}", ProgramType::SCHED_CLS), &[libc::EINVAL, libc::E2BIG, libc::EACCES]),
        }
    })
}

/// features.HaveProgramHelper: whether programs of a type may call the
/// helper.
pub fn have_program_helper(program_type: ProgramType, helper: i32) -> Result<()> {
    cached((2, program_type.0, helper), || {
        let insns = [Instruction::call(helper), Instruction::mov64_imm(0, 0), Instruction::exit()];
        match probe_program(program_type, &insns, 0) {
            Ok(_) => Probe::Supported,
            Err(err) => classify(err, format!("helper {helper} for program type {program_type}"), &[libc::EINVAL, libc::E2BIG, libc::EACCES]),
        }
    })
}
