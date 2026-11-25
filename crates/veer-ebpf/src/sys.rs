//! The bpf(2) commands the loader needs, with our own attribute structs
//! (layouts from include/uapi/linux/bpf.h). Fields a kernel does not know
//! are left zero, which every kernel accepts.

use std::ffi::CString;
use std::io;
use std::mem;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::OnceLock;

use aya_obj::btf::{
    Btf, BtfEnum64, BtfParam, BtfType, DataSec, DataSecEntry, DeclTag, Enum64, Float, Func, FuncLinkage, FuncProto, Int,
    IntEncoding, Ptr, TypeTag, Var, VarLinkage,
};
use aya_obj::generated::{bpf_insn, bpf_map_info, bpf_prog_info};

const BPF_MAP_CREATE: i32 = 0;
const BPF_MAP_LOOKUP_ELEM: i32 = 1;
const BPF_MAP_UPDATE_ELEM: i32 = 2;
const BPF_MAP_DELETE_ELEM: i32 = 3;
const BPF_MAP_GET_NEXT_KEY: i32 = 4;
const BPF_PROG_LOAD: i32 = 5;
const BPF_OBJ_PIN: i32 = 6;
const BPF_OBJ_GET: i32 = 7;
const BPF_MAP_GET_FD_BY_ID: i32 = 14;
const BPF_OBJ_GET_INFO_BY_FD: i32 = 15;
const BPF_PROG_QUERY: i32 = 16;
const BPF_BTF_LOAD: i32 = 18;
const BPF_MAP_FREEZE: i32 = 22;
const BPF_LINK_CREATE: i32 = 28;
const BPF_ENABLE_STATS: i32 = 32;
const BPF_LINK_DETACH: i32 = 34;

pub const BPF_MAP_TYPE_ARRAY: u32 = 2;
pub const BPF_MAP_TYPE_PROG_ARRAY: u32 = 3;
pub const BPF_MAP_TYPE_PERCPU_HASH: u32 = 5;
pub const BPF_MAP_TYPE_PERCPU_ARRAY: u32 = 6;
pub const BPF_MAP_TYPE_LRU_PERCPU_HASH: u32 = 10;
pub const BPF_MAP_TYPE_DEVMAP: u32 = 14;
pub const BPF_MAP_TYPE_DEVMAP_HASH: u32 = 25;

pub const BPF_F_RDONLY_PROG: u32 = 1 << 7;
pub const BPF_F_MMAPABLE: u32 = 1 << 10;
pub const BPF_F_AFTER: u32 = 1 << 4;
pub const BPF_F_BEFORE: u32 = 1 << 3;
pub const BPF_F_ID: u32 = 1 << 5;
pub const BPF_F_LINK: u32 = 1 << 13;
pub const BPF_TCX_INGRESS: u32 = 46;
pub const BPF_TCX_EGRESS: u32 = 47;
pub const BPF_LOG_STATS: u32 = 4;

fn sys_bpf<T>(cmd: i32, attr: &mut T) -> io::Result<i64> {
    // SAFETY: attr is a repr(C) attribute struct for cmd, sized as passed.
    let ret = unsafe {
        libc::syscall(libc::SYS_bpf, cmd as libc::c_long, attr as *mut T as *mut libc::c_void, mem::size_of::<T>() as libc::c_uint)
    };
    if ret < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(ret)
    }
}

fn sys_bpf_fd<T>(cmd: i32, attr: &mut T) -> io::Result<OwnedFd> {
    let fd = sys_bpf(cmd, attr)?;
    // SAFETY: the command returned a new file descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(fd as RawFd) })
}

/// Lifts RLIMIT_MEMLOCK like cilium's rlimit.RemoveMemlock; kernels that
/// charge BPF memory to the cgroup (5.11+) do not need it.
pub fn remove_memlock_limit() -> io::Result<()> {
    let limit = libc::rlimit { rlim_cur: libc::RLIM_INFINITY, rlim_max: libc::RLIM_INFINITY };
    // SAFETY: plain setrlimit with a valid struct.
    if unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &limit) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[repr(C)]
#[derive(Default)]
struct MapCreateAttr {
    map_type: u32,
    key_size: u32,
    value_size: u32,
    max_entries: u32,
    map_flags: u32,
    inner_map_fd: u32,
    numa_node: u32,
    map_name: [u8; 16],
    map_ifindex: u32,
    btf_fd: u32,
    btf_key_type_id: u32,
    btf_value_type_id: u32,
    btf_vmlinux_value_type_id: u32,
    map_extra: u64,
}

/// A map to create.
#[derive(Clone, Debug)]
pub struct MapCreate {
    pub map_type: u32,
    pub key_size: u32,
    pub value_size: u32,
    pub max_entries: u32,
    pub map_flags: u32,
    pub name: [u8; 16],
}

pub fn map_create(spec: &MapCreate) -> io::Result<OwnedFd> {
    let mut attr = MapCreateAttr {
        map_type: spec.map_type,
        key_size: spec.key_size,
        value_size: spec.value_size,
        max_entries: spec.max_entries,
        map_flags: spec.map_flags,
        map_name: spec.name,
        ..Default::default()
    };
    sys_bpf_fd(BPF_MAP_CREATE, &mut attr)
}

#[repr(C)]
#[derive(Default)]
struct MapElemAttr {
    map_fd: u32,
    _pad: u32,
    key: u64,
    value: u64,
    flags: u64,
}

pub fn map_update(fd: RawFd, key: &[u8], value: &[u8], flags: u64) -> io::Result<()> {
    let mut attr = MapElemAttr {
        map_fd: fd as u32,
        key: key.as_ptr() as u64,
        value: value.as_ptr() as u64,
        flags,
        ..Default::default()
    };
    sys_bpf(BPF_MAP_UPDATE_ELEM, &mut attr).map(|_| ())
}

/// Looks up key; `value` must hold the map's value (times possible CPUs for
/// per-CPU maps). Returns false when the key is absent.
pub fn map_lookup(fd: RawFd, key: &[u8], value: &mut [u8]) -> io::Result<bool> {
    let mut attr = MapElemAttr {
        map_fd: fd as u32,
        key: key.as_ptr() as u64,
        value: value.as_mut_ptr() as u64,
        ..Default::default()
    };
    match sys_bpf(BPF_MAP_LOOKUP_ELEM, &mut attr) {
        Ok(_) => Ok(true),
        Err(err) if err.raw_os_error() == Some(libc::ENOENT) => Ok(false),
        Err(err) => Err(err),
    }
}

pub fn map_delete(fd: RawFd, key: &[u8]) -> io::Result<()> {
    let mut attr = MapElemAttr { map_fd: fd as u32, key: key.as_ptr() as u64, ..Default::default() };
    sys_bpf(BPF_MAP_DELETE_ELEM, &mut attr).map(|_| ())
}

/// The key after `key` (the first key for None), or None at the end.
pub fn map_next_key(fd: RawFd, key: Option<&[u8]>, key_size: usize) -> io::Result<Option<Vec<u8>>> {
    let mut next = vec![0u8; key_size];
    let mut attr = MapElemAttr {
        map_fd: fd as u32,
        key: key.map(|k| k.as_ptr() as u64).unwrap_or(0),
        value: next.as_mut_ptr() as u64,
        ..Default::default()
    };
    match sys_bpf(BPF_MAP_GET_NEXT_KEY, &mut attr) {
        Ok(_) => Ok(Some(next)),
        Err(err) if err.raw_os_error() == Some(libc::ENOENT) => Ok(None),
        Err(err) => Err(err),
    }
}

/// All keys of a map, in the kernel's iteration order.
pub fn map_keys(fd: RawFd, key_size: usize) -> io::Result<Vec<Vec<u8>>> {
    let mut keys = Vec::new();
    let mut current: Option<Vec<u8>> = None;
    while let Some(next) = map_next_key(fd, current.as_deref(), key_size)? {
        keys.push(next.clone());
        current = Some(next);
        if keys.len() > 16 * 1024 * 1024 {
            return Err(io::Error::new(io::ErrorKind::Other, "map iteration does not end"));
        }
    }
    Ok(keys)
}

#[repr(C)]
#[derive(Default)]
struct MapFdAttr {
    map_fd: u32,
}

pub fn map_freeze(fd: RawFd) -> io::Result<()> {
    let mut attr = MapFdAttr { map_fd: fd as u32 };
    sys_bpf(BPF_MAP_FREEZE, &mut attr).map(|_| ())
}

#[repr(C)]
#[derive(Default)]
struct ObjAttr {
    pathname: u64,
    bpf_fd: u32,
    file_flags: u32,
}

pub fn obj_pin(fd: RawFd, path: &str) -> io::Result<()> {
    let path = CString::new(path).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let mut attr = ObjAttr { pathname: path.as_ptr() as u64, bpf_fd: fd as u32, file_flags: 0 };
    sys_bpf(BPF_OBJ_PIN, &mut attr).map(|_| ())
}

pub fn obj_get(path: &str) -> io::Result<OwnedFd> {
    let path = CString::new(path).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let mut attr = ObjAttr { pathname: path.as_ptr() as u64, ..Default::default() };
    sys_bpf_fd(BPF_OBJ_GET, &mut attr)
}

#[repr(C)]
#[derive(Default)]
struct GetFdByIdAttr {
    id: u32,
    next_id: u32,
    open_flags: u32,
}

pub fn map_fd_by_id(id: u32) -> io::Result<OwnedFd> {
    let mut attr = GetFdByIdAttr { id, ..Default::default() };
    sys_bpf_fd(BPF_MAP_GET_FD_BY_ID, &mut attr)
}

const BPF_BTF_GET_FD_BY_ID: i32 = 19;
const BPF_BTF_GET_NEXT_ID: i32 = 23;

/// The kernel BTF objects of loaded modules, in ID order (load order), as
/// cilium's btf.HandleIterator walks them: (module name, BTF fd).
pub fn module_btfs() -> io::Result<Vec<(String, OwnedFd)>> {
    let mut out = Vec::new();
    let mut id = 0u32;
    loop {
        let mut attr = GetFdByIdAttr { id, ..Default::default() };
        match sys_bpf(BPF_BTF_GET_NEXT_ID, &mut attr) {
            Ok(_) => id = attr.next_id,
            Err(err) if err.raw_os_error() == Some(libc::ENOENT) => break,
            Err(err) => return Err(err),
        }
        let mut attr = GetFdByIdAttr { id, ..Default::default() };
        let fd = match sys_bpf_fd(BPF_BTF_GET_FD_BY_ID, &mut attr) {
            Ok(fd) => fd,
            // Unloaded since the ID was listed.
            Err(err) if err.raw_os_error() == Some(libc::ENOENT) => continue,
            Err(err) => return Err(err),
        };
        let mut name = [0u8; 64];
        // SAFETY: bpf_btf_info is plain data.
        let mut info: aya_obj::generated::bpf_btf_info = unsafe { mem::zeroed() };
        info.name = name.as_mut_ptr() as u64;
        info.name_len = name.len() as u32;
        match obj_info(fd.as_raw_fd(), &mut info) {
            Ok(()) => {}
            // Before 5.11 bpf_btf_info has no name or kernel_btf, and there
            // is no module BTF at all.
            Err(err) if err.raw_os_error() == Some(libc::E2BIG) => return Ok(Vec::new()),
            Err(err) => return Err(err),
        }
        if info.kernel_btf == 0 {
            continue;
        }
        let name = log_string(&name);
        if name == "vmlinux" || name.is_empty() {
            continue;
        }
        out.push((name, fd));
    }
    Ok(out)
}

#[repr(C)]
#[derive(Default)]
struct InfoAttr {
    bpf_fd: u32,
    info_len: u32,
    info: u64,
}

fn obj_info<T>(fd: RawFd, info: &mut T) -> io::Result<()> {
    let mut attr = InfoAttr { bpf_fd: fd as u32, info_len: mem::size_of::<T>() as u32, info: info as *mut T as u64 };
    sys_bpf(BPF_OBJ_GET_INFO_BY_FD, &mut attr).map(|_| ())
}

pub fn map_info(fd: RawFd) -> io::Result<bpf_map_info> {
    // SAFETY: bpf_map_info is plain data.
    let mut info: bpf_map_info = unsafe { mem::zeroed() };
    obj_info(fd, &mut info)?;
    Ok(info)
}

/// A program's info and the IDs of the maps it uses.
pub fn prog_info(fd: RawFd) -> io::Result<(bpf_prog_info, Vec<u32>)> {
    // SAFETY: bpf_prog_info is plain data.
    let mut info: bpf_prog_info = unsafe { mem::zeroed() };
    obj_info(fd, &mut info)?;
    let count = info.nr_map_ids as usize;
    let mut ids = vec![0u32; count];
    if count > 0 {
        // SAFETY: as above.
        let mut second: bpf_prog_info = unsafe { mem::zeroed() };
        second.nr_map_ids = count as u32;
        second.map_ids = ids.as_mut_ptr() as u64;
        obj_info(fd, &mut second)?;
        ids.truncate(second.nr_map_ids.min(count as u32) as usize);
        info.nr_map_ids = second.nr_map_ids;
    }
    Ok((info, ids))
}

#[repr(C)]
#[derive(Default)]
struct ProgLoadAttr {
    prog_type: u32,
    insn_cnt: u32,
    insns: u64,
    license: u64,
    log_level: u32,
    log_size: u32,
    log_buf: u64,
    kern_version: u32,
    prog_flags: u32,
    prog_name: [u8; 16],
    prog_ifindex: u32,
    expected_attach_type: u32,
    prog_btf_fd: u32,
    func_info_rec_size: u32,
    func_info: u64,
    func_info_cnt: u32,
    line_info_rec_size: u32,
    line_info: u64,
    line_info_cnt: u32,
    attach_btf_id: u32,
    attach_prog_fd: u32,
    core_relo_cnt: u32,
    fd_array: u64,
    core_relos: u64,
    core_relo_rec_size: u32,
    log_true_size: u32,
}

/// A program to load.
pub struct ProgLoad<'a> {
    pub prog_type: u32,
    pub expected_attach_type: u32,
    pub name: [u8; 16],
    pub license: &'a CString,
    pub insns: &'a [bpf_insn],
    pub btf_fd: Option<RawFd>,
    /// Encoded bpf_func_info records (8 bytes each).
    pub func_info: &'a [u8],
    /// Encoded bpf_line_info records (16 bytes each).
    pub line_info: &'a [u8],
    /// Module BTF fds for kfunc calls; index 0 is reserved (vmlinux).
    pub fd_array: &'a [i32],
    pub log_level: u32,
    pub log_size: u32,
}

/// A load failure with the verifier log.
#[derive(Debug)]
pub struct ProgLoadError {
    pub error: io::Error,
    pub log: String,
}

/// Loads a program. With a log level the verifier log comes back with the
/// program, as cilium/ebpf keeps it in Program.VerifierLog. EAGAIN is
/// retried as cilium's sys.ProgLoad does.
pub fn prog_load(spec: &ProgLoad<'_>) -> Result<(OwnedFd, String), ProgLoadError> {
    let mut log = vec![0u8; if spec.log_level != 0 { spec.log_size as usize } else { 0 }];
    let mut attr = ProgLoadAttr {
        prog_type: spec.prog_type,
        insn_cnt: spec.insns.len() as u32,
        insns: spec.insns.as_ptr() as u64,
        license: spec.license.as_ptr() as u64,
        prog_name: spec.name,
        expected_attach_type: spec.expected_attach_type,
        ..Default::default()
    };
    if let Some(btf_fd) = spec.btf_fd {
        attr.prog_btf_fd = btf_fd as u32;
        if !spec.func_info.is_empty() {
            attr.func_info_rec_size = 8;
            attr.func_info = spec.func_info.as_ptr() as u64;
            attr.func_info_cnt = (spec.func_info.len() / 8) as u32;
        }
        if !spec.line_info.is_empty() {
            attr.line_info_rec_size = 16;
            attr.line_info = spec.line_info.as_ptr() as u64;
            attr.line_info_cnt = (spec.line_info.len() / 16) as u32;
        }
    }
    if !spec.fd_array.is_empty() {
        attr.fd_array = spec.fd_array.as_ptr() as u64;
    }
    if spec.log_level != 0 {
        attr.log_level = spec.log_level;
        attr.log_size = log.len() as u32;
        attr.log_buf = log.as_mut_ptr() as u64;
    }
    let mut attempts = 0;
    loop {
        match sys_bpf_fd(BPF_PROG_LOAD, &mut attr) {
            Ok(fd) => return Ok((fd, log_string(&log))),
            Err(err) if err.raw_os_error() == Some(libc::EAGAIN) && attempts < 5 => attempts += 1,
            Err(error) => return Err(ProgLoadError { error, log: log_string(&log) }),
        }
    }
}

fn log_string(log: &[u8]) -> String {
    let end = log.iter().position(|&b| b == 0).unwrap_or(log.len());
    String::from_utf8_lossy(&log[..end]).into_owned()
}

/// The `processed N insns` count of a verifier log.
pub fn verifier_processed(log: &str) -> Option<u64> {
    let at = log.rfind("processed ")?;
    let rest = &log[at + "processed ".len()..];
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    if !rest[digits.len()..].starts_with(" insns") {
        return None;
    }
    digits.parse().ok()
}

#[repr(C)]
#[derive(Default)]
struct BtfLoadAttr {
    btf: u64,
    btf_log_buf: u64,
    btf_size: u32,
    btf_log_size: u32,
    btf_log_level: u32,
    btf_log_true_size: u32,
}

/// Loads BTF; on failure the error carries the kernel's BTF log.
pub fn btf_load(data: &[u8]) -> Result<OwnedFd, ProgLoadError> {
    let mut attr = BtfLoadAttr { btf: data.as_ptr() as u64, btf_size: data.len() as u32, ..Default::default() };
    match sys_bpf_fd(BPF_BTF_LOAD, &mut attr) {
        Ok(fd) => Ok(fd),
        Err(_) => {
            let mut log = vec![0u8; 1 << 20];
            let mut attr = BtfLoadAttr {
                btf: data.as_ptr() as u64,
                btf_size: data.len() as u32,
                btf_log_buf: log.as_mut_ptr() as u64,
                btf_log_size: log.len() as u32,
                btf_log_level: 1,
                ..Default::default()
            };
            match sys_bpf_fd(BPF_BTF_LOAD, &mut attr) {
                Ok(fd) => Ok(fd),
                Err(error) => Err(ProgLoadError { error, log: log_string(&log) }),
            }
        }
    }
}

#[repr(C)]
#[derive(Default)]
struct LinkCreateAttr {
    prog_fd: u32,
    target_ifindex: u32,
    attach_type: u32,
    flags: u32,
    relative_id: u32,
    _pad: u32,
    expected_revision: u64,
}

/// Attaches a program to a device's tcx list. `after_link` places it after
/// that link, as cilium's link.AfterLinkByID anchor does.
pub fn tcx_attach(prog_fd: RawFd, ifindex: u32, attach_type: u32, anchor: Option<(u32, bool)>) -> io::Result<OwnedFd> {
    let mut attr = LinkCreateAttr { prog_fd: prog_fd as u32, target_ifindex: ifindex, attach_type, ..Default::default() };
    if let Some((link_id, before)) = anchor {
        attr.flags = BPF_F_LINK | BPF_F_ID | if before { BPF_F_BEFORE } else { BPF_F_AFTER };
        attr.relative_id = link_id;
    }
    sys_bpf_fd(BPF_LINK_CREATE, &mut attr)
}

#[repr(C)]
#[derive(Default)]
struct LinkDetachAttr {
    link_fd: u32,
}

pub fn link_detach(fd: RawFd) -> io::Result<()> {
    let mut attr = LinkDetachAttr { link_fd: fd as u32 };
    sys_bpf(BPF_LINK_DETACH, &mut attr).map(|_| ())
}

/// The ID of a link (bpf_link_info.id at offset 4).
pub fn link_id(fd: RawFd) -> io::Result<u32> {
    let mut info = [0u32; 32];
    obj_info(fd, &mut info)?;
    Ok(info[1])
}

#[repr(C)]
#[derive(Default)]
struct ProgQueryAttr {
    target_ifindex: u32,
    attach_type: u32,
    query_flags: u32,
    attach_flags: u32,
    prog_ids: u64,
    count: u32,
    _pad: u32,
    prog_attach_flags: u64,
    link_ids: u64,
    link_attach_flags: u64,
    revision: u64,
}

/// The program and link IDs attached to a device's tcx hook, in order.
pub fn tcx_query(ifindex: u32, attach_type: u32) -> io::Result<Vec<(u32, u32)>> {
    let mut prog_ids = vec![0u32; 64];
    let mut link_ids = vec![0u32; 64];
    let mut attr = ProgQueryAttr {
        target_ifindex: ifindex,
        attach_type,
        prog_ids: prog_ids.as_mut_ptr() as u64,
        link_ids: link_ids.as_mut_ptr() as u64,
        count: 64,
        ..Default::default()
    };
    sys_bpf(BPF_PROG_QUERY, &mut attr)?;
    let count = attr.count.min(64) as usize;
    Ok((0..count).map(|i| (prog_ids[i], link_ids[i])).collect())
}

#[repr(C)]
#[derive(Default)]
struct EnableStatsAttr {
    stats_type: u32,
}

/// Turns on run_cnt/run_time_ns accounting while the returned fd is open.
pub fn enable_run_stats() -> io::Result<OwnedFd> {
    let mut attr = EnableStatsAttr { stats_type: 0 };
    sys_bpf_fd(BPF_ENABLE_STATS, &mut attr)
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
        ktime_get_coarse_ns: probe_helper(crate::elf::PROG_TYPE_SCHED_CLS, 160),
    })
}

fn probe_btf(btf: Btf) -> bool {
    btf_load(&btf.to_bytes()).is_ok()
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
    map_create(&MapCreate {
        map_type: BPF_MAP_TYPE_ARRAY,
        key_size: 4,
        value_size: 4,
        max_entries: 1,
        map_flags: BPF_F_MMAPABLE,
        name: [0; 16],
    })
    .is_ok()
}

fn raw_insn(code: u8, dst: u8, src: u8, off: i16, imm: i32) -> bpf_insn {
    // SAFETY: bpf_insn is plain data.
    let mut ins: bpf_insn = unsafe { mem::zeroed() };
    ins.code = code;
    ins.set_dst_reg(dst);
    ins.set_src_reg(src);
    ins.off = off;
    ins.imm = imm;
    ins
}

/// Whether a program of prog_type may call the helper, as cilium's
/// features.HaveProgramHelper probes it.
fn probe_helper(prog_type: u32, helper: i32) -> bool {
    let insns = [raw_insn(0x85, 0, 0, 0, helper), raw_insn(0xb7, 0, 0, 0, 0), raw_insn(0x95, 0, 0, 0, 0)];
    let license = CString::new("GPL").unwrap();
    prog_load(&ProgLoad {
        prog_type,
        expected_attach_type: 0,
        name: [0; 16],
        license: &license,
        insns: &insns,
        btf_fd: None,
        func_info: &[],
        line_info: &[],
        fd_array: &[],
        log_level: 0,
        log_size: 0,
    })
    .is_ok()
}

#[repr(C)]
#[derive(Default)]
struct TestRunAttr {
    prog_fd: u32,
    retval: u32,
    data_size_in: u32,
    data_size_out: u32,
    data_in: u64,
    data_out: u64,
    repeat: u32,
    duration: u32,
}

/// BPF_PROG_TEST_RUN with `data` as the packet; returns the program's
/// return value (Program.Test).
pub fn prog_test_run(fd: RawFd, data: &[u8]) -> io::Result<u32> {
    let mut out = vec![0u8; data.len() + 256];
    let mut attr = TestRunAttr {
        prog_fd: fd as u32,
        data_size_in: data.len() as u32,
        data_size_out: out.len() as u32,
        data_in: data.as_ptr() as u64,
        data_out: out.as_mut_ptr() as u64,
        repeat: 1,
        ..Default::default()
    };
    sys_bpf(10, &mut attr)?;
    Ok(attr.retval)
}

/// The number of possible CPUs (/sys/devices/system/cpu/possible), for
/// per-CPU map values.
pub fn possible_cpus() -> io::Result<usize> {
    let text = std::fs::read_to_string("/sys/devices/system/cpu/possible")?;
    let mut count = 0;
    for part in text.trim().split(',') {
        match part.split_once('-') {
            Some((a, b)) => {
                let a: usize = a.parse().map_err(|_| io::Error::new(io::ErrorKind::InvalidData, text.clone()))?;
                let b: usize = b.parse().map_err(|_| io::Error::new(io::ErrorKind::InvalidData, text.clone()))?;
                count += b - a + 1;
            }
            None => count += 1,
        }
    }
    Ok(count)
}

/// A raw fd, borrowed for a call.
pub fn raw(fd: &OwnedFd) -> RawFd {
    fd.as_raw_fd()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn struct_sizes_match_uapi() {
        assert_eq!(mem::size_of::<MapCreateAttr>(), 72);
        assert_eq!(mem::size_of::<MapElemAttr>(), 32);
        assert_eq!(mem::size_of::<ProgLoadAttr>(), 144);
        assert_eq!(memoffset_prog_name(), 48);
        assert_eq!(mem::size_of::<LinkCreateAttr>(), 32);
        assert_eq!(mem::size_of::<ProgQueryAttr>(), 56);
    }

    fn memoffset_prog_name() -> usize {
        let attr = ProgLoadAttr::default();
        (&attr.prog_name as *const _ as usize) - (&attr as *const _ as usize)
    }

    #[test]
    fn parses_processed() {
        assert_eq!(verifier_processed("x\nprocessed 1234 insns (limit 1000000) max_states"), Some(1234));
        assert_eq!(verifier_processed("nothing"), None);
    }
}
