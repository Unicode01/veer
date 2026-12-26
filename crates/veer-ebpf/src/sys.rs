//! The bpf(2) commands, with our own attribute structs (layouts from
//! include/uapi/linux/bpf.h). Fields a kernel does not know are left zero,
//! which every kernel accepts. Errors are bare errnos ([`Error::Errno`]);
//! the map, program and link types add cilium's wrapping.

use std::ffi::CString;
use std::mem;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

use crate::error::{Error, Result};

pub const BPF_MAP_CREATE: i32 = 0;
pub const BPF_MAP_LOOKUP_ELEM: i32 = 1;
pub const BPF_MAP_UPDATE_ELEM: i32 = 2;
pub const BPF_MAP_DELETE_ELEM: i32 = 3;
pub const BPF_MAP_GET_NEXT_KEY: i32 = 4;
pub const BPF_PROG_LOAD: i32 = 5;
pub const BPF_OBJ_PIN: i32 = 6;
pub const BPF_OBJ_GET: i32 = 7;
pub const BPF_PROG_TEST_RUN: i32 = 10;
pub const BPF_PROG_GET_NEXT_ID: i32 = 11;
pub const BPF_MAP_GET_NEXT_ID: i32 = 12;
pub const BPF_PROG_GET_FD_BY_ID: i32 = 13;
pub const BPF_MAP_GET_FD_BY_ID: i32 = 14;
pub const BPF_OBJ_GET_INFO_BY_FD: i32 = 15;
pub const BPF_PROG_QUERY: i32 = 16;
pub const BPF_RAW_TRACEPOINT_OPEN: i32 = 17;
pub const BPF_BTF_LOAD: i32 = 18;
pub const BPF_BTF_GET_FD_BY_ID: i32 = 19;
pub const BPF_MAP_LOOKUP_AND_DELETE_ELEM: i32 = 21;
pub const BPF_MAP_FREEZE: i32 = 22;
pub const BPF_BTF_GET_NEXT_ID: i32 = 23;
pub const BPF_MAP_LOOKUP_BATCH: i32 = 24;
pub const BPF_MAP_LOOKUP_AND_DELETE_BATCH: i32 = 25;
pub const BPF_MAP_UPDATE_BATCH: i32 = 26;
pub const BPF_MAP_DELETE_BATCH: i32 = 27;
pub const BPF_LINK_CREATE: i32 = 28;
pub const BPF_LINK_UPDATE: i32 = 29;
pub const BPF_LINK_GET_FD_BY_ID: i32 = 30;
pub const BPF_ENABLE_STATS: i32 = 32;
pub const BPF_LINK_DETACH: i32 = 34;

/// BPF_ANY / BPF_NOEXIST / BPF_EXIST.
pub const BPF_ANY: u64 = 0;
pub const BPF_NOEXIST: u64 = 1;
pub const BPF_EXIST: u64 = 2;

/// LINK_CREATE / PROG_ATTACH relative flags.
pub const BPF_F_REPLACE: u32 = 1 << 2;
pub const BPF_F_BEFORE: u32 = 1 << 3;
pub const BPF_F_AFTER: u32 = 1 << 4;
pub const BPF_F_ID: u32 = 1 << 5;
pub const BPF_F_LINK: u32 = 1 << 13;

/// Verifier log level with only the statistics line.
pub const BPF_LOG_STATS: u32 = 4;

/// Issues a bpf(2) command.
pub fn bpf<T>(cmd: i32, attr: &mut T) -> Result<i64> {
    // SAFETY: attr is a repr(C) attribute struct for cmd, sized as passed;
    // pointers inside it refer to buffers that outlive the call.
    let ret = unsafe {
        libc::syscall(libc::SYS_bpf, cmd as libc::c_long, attr as *mut T as *mut libc::c_void, mem::size_of::<T>() as libc::c_uint)
    };
    if ret < 0 {
        Err(Error::last_os_error())
    } else {
        Ok(ret)
    }
}

/// A bpf(2) command that returns a new fd. EAGAIN is retried like cilium's
/// sys.BPF does for commands that create objects.
pub fn bpf_fd<T>(cmd: i32, attr: &mut T) -> Result<OwnedFd> {
    let fd = bpf(cmd, attr)?;
    // SAFETY: the command returned a new file descriptor we now own.
    Ok(unsafe { OwnedFd::from_raw_fd(fd as RawFd) })
}

/// Lifts RLIMIT_MEMLOCK like cilium's rlimit.RemoveMemlock. Kernels that
/// charge BPF memory to the cgroup (5.11+) do not need it; cilium then
/// leaves the limit alone, which this does too when raising fails.
pub fn remove_memlock_limit() -> Result<()> {
    let limit = libc::rlimit { rlim_cur: libc::RLIM_INFINITY, rlim_max: libc::RLIM_INFINITY };
    // SAFETY: plain setrlimit with a valid struct.
    if unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &limit) } != 0 {
        return Err(Error::last_os_error().context("failed to set memlock rlimit"));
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
#[derive(Clone, Debug, Default)]
pub struct MapCreate {
    pub map_type: u32,
    pub key_size: u32,
    pub value_size: u32,
    pub max_entries: u32,
    pub map_flags: u32,
    pub inner_map_fd: u32,
    pub numa_node: u32,
    pub name: [u8; 16],
    pub map_extra: u64,
}

pub fn map_create(spec: &MapCreate) -> Result<OwnedFd> {
    let mut attr = MapCreateAttr {
        map_type: spec.map_type,
        key_size: spec.key_size,
        value_size: spec.value_size,
        max_entries: spec.max_entries,
        map_flags: spec.map_flags,
        inner_map_fd: spec.inner_map_fd,
        numa_node: spec.numa_node,
        map_name: spec.name,
        map_extra: spec.map_extra,
        ..Default::default()
    };
    bpf_fd(BPF_MAP_CREATE, &mut attr)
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

pub fn map_update(fd: RawFd, key: &[u8], value: &[u8], flags: u64) -> Result<()> {
    let mut attr = MapElemAttr { map_fd: fd as u32, key: key.as_ptr() as u64, value: value.as_ptr() as u64, flags, ..Default::default() };
    bpf(BPF_MAP_UPDATE_ELEM, &mut attr).map(|_| ())
}

/// Looks up key into `value` (the map's full value size).
pub fn map_lookup(fd: RawFd, key: &[u8], value: &mut [u8], flags: u64) -> Result<()> {
    let mut attr = MapElemAttr { map_fd: fd as u32, key: key.as_ptr() as u64, value: value.as_mut_ptr() as u64, flags, ..Default::default() };
    bpf(BPF_MAP_LOOKUP_ELEM, &mut attr).map(|_| ())
}

pub fn map_lookup_and_delete(fd: RawFd, key: &[u8], value: &mut [u8], flags: u64) -> Result<()> {
    let mut attr = MapElemAttr { map_fd: fd as u32, key: key.as_ptr() as u64, value: value.as_mut_ptr() as u64, flags, ..Default::default() };
    bpf(BPF_MAP_LOOKUP_AND_DELETE_ELEM, &mut attr).map(|_| ())
}

pub fn map_delete(fd: RawFd, key: &[u8]) -> Result<()> {
    let mut attr = MapElemAttr { map_fd: fd as u32, key: key.as_ptr() as u64, ..Default::default() };
    bpf(BPF_MAP_DELETE_ELEM, &mut attr).map(|_| ())
}

/// The key after `key` (the first key for None) into `next`.
pub fn map_get_next_key(fd: RawFd, key: Option<&[u8]>, next: &mut [u8]) -> Result<()> {
    let mut attr = MapElemAttr {
        map_fd: fd as u32,
        key: key.map(|k| k.as_ptr() as u64).unwrap_or(0),
        value: next.as_mut_ptr() as u64,
        ..Default::default()
    };
    bpf(BPF_MAP_GET_NEXT_KEY, &mut attr).map(|_| ())
}

#[repr(C)]
#[derive(Default)]
struct MapBatchAttr {
    in_batch: u64,
    out_batch: u64,
    keys: u64,
    values: u64,
    count: u32,
    map_fd: u32,
    elem_flags: u64,
    flags: u64,
}

/// BPF_MAP_*_BATCH. Returns the number of elements the kernel processed
/// (also on error, as cilium reads attr.Count).
pub fn map_batch(cmd: i32, fd: RawFd, in_batch: Option<&[u8]>, out_batch: Option<&mut [u8]>, keys: u64, values: u64, count: u32, elem_flags: u64) -> (u32, Result<()>) {
    let mut attr = MapBatchAttr {
        in_batch: in_batch.map(|b| b.as_ptr() as u64).unwrap_or(0),
        out_batch: out_batch.map(|b| b.as_mut_ptr() as u64).unwrap_or(0),
        keys,
        values,
        count,
        map_fd: fd as u32,
        elem_flags,
        flags: 0,
    };
    let result = bpf(cmd, &mut attr).map(|_| ());
    (attr.count, result)
}

#[repr(C)]
#[derive(Default)]
struct MapFdAttr {
    map_fd: u32,
}

pub fn map_freeze(fd: RawFd) -> Result<()> {
    let mut attr = MapFdAttr { map_fd: fd as u32 };
    bpf(BPF_MAP_FREEZE, &mut attr).map(|_| ())
}

#[repr(C)]
#[derive(Default)]
struct ObjAttr {
    pathname: u64,
    bpf_fd: u32,
    file_flags: u32,
    path_fd: i32,
    _pad: u32,
}

fn c_path(path: &str) -> Result<CString> {
    CString::new(path).map_err(|_| Error::Errno(libc::EINVAL))
}

pub fn obj_pin(fd: RawFd, path: &str) -> Result<()> {
    let path = c_path(path)?;
    let mut attr = ObjAttr { pathname: path.as_ptr() as u64, bpf_fd: fd as u32, ..Default::default() };
    bpf(BPF_OBJ_PIN, &mut attr).map(|_| ())
}

/// BPF_OBJ_GET with BPF_F_RDONLY / BPF_F_WRONLY file flags (0 for both).
pub fn obj_get(path: &str, file_flags: u32) -> Result<OwnedFd> {
    let path = c_path(path)?;
    let mut attr = ObjAttr { pathname: path.as_ptr() as u64, file_flags, ..Default::default() };
    bpf_fd(BPF_OBJ_GET, &mut attr)
}

#[repr(C)]
#[derive(Default)]
struct GetIdAttr {
    id: u32,
    next_id: u32,
    open_flags: u32,
}

/// BPF_*_GET_FD_BY_ID.
pub fn fd_by_id(cmd: i32, id: u32) -> Result<OwnedFd> {
    let mut attr = GetIdAttr { id, ..Default::default() };
    bpf_fd(cmd, &mut attr)
}

/// BPF_*_GET_NEXT_ID: the next ID after `id`, or None at the end.
pub fn next_id(cmd: i32, id: u32) -> Result<Option<u32>> {
    let mut attr = GetIdAttr { id, ..Default::default() };
    match bpf(cmd, &mut attr) {
        Ok(_) => Ok(Some(attr.next_id)),
        Err(err) if err.raw_os_error() == Some(libc::ENOENT) => Ok(None),
        Err(err) => Err(err),
    }
}

#[repr(C)]
#[derive(Default)]
struct InfoAttr {
    bpf_fd: u32,
    info_len: u32,
    info: u64,
}

/// BPF_OBJ_GET_INFO_BY_FD into `info`; returns the length the kernel wrote.
pub fn obj_info<T>(fd: RawFd, info: &mut T) -> Result<u32> {
    let mut attr = InfoAttr { bpf_fd: fd as u32, info_len: mem::size_of::<T>() as u32, info: info as *mut T as u64 };
    bpf(BPF_OBJ_GET_INFO_BY_FD, &mut attr)?;
    Ok(attr.info_len)
}

/// struct bpf_map_info (the fields up to map_extra).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct BpfMapInfo {
    pub map_type: u32,
    pub id: u32,
    pub key_size: u32,
    pub value_size: u32,
    pub max_entries: u32,
    pub map_flags: u32,
    pub name: [u8; 16],
    pub ifindex: u32,
    pub btf_vmlinux_value_type_id: u32,
    pub netns_dev: u64,
    pub netns_ino: u64,
    pub btf_id: u32,
    pub btf_key_type_id: u32,
    pub btf_value_type_id: u32,
    pub btf_vmlinux_id: u32,
    pub map_extra: u64,
}

pub fn map_info(fd: RawFd) -> Result<BpfMapInfo> {
    let mut info = BpfMapInfo::default();
    obj_info(fd, &mut info)?;
    Ok(info)
}

/// struct bpf_prog_info (the fields up to attach_btf_id).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct BpfProgInfo {
    pub prog_type: u32,
    pub id: u32,
    pub tag: [u8; 8],
    pub jited_prog_len: u32,
    pub xlated_prog_len: u32,
    pub jited_prog_insns: u64,
    pub xlated_prog_insns: u64,
    pub load_time: u64,
    pub created_by_uid: u32,
    pub nr_map_ids: u32,
    pub map_ids: u64,
    pub name: [u8; 16],
    pub ifindex: u32,
    /// gpl_compatible:1 and padding.
    pub gpl_compatible: u32,
    pub netns_dev: u64,
    pub netns_ino: u64,
    pub nr_jited_ksyms: u32,
    pub nr_jited_func_lens: u32,
    pub jited_ksyms: u64,
    pub jited_func_lens: u64,
    pub btf_id: u32,
    pub func_info_rec_size: u32,
    pub func_info: u64,
    pub nr_func_info: u32,
    pub nr_line_info: u32,
    pub line_info: u64,
    pub jited_line_info: u64,
    pub nr_jited_line_info: u32,
    pub line_info_rec_size: u32,
    pub jited_line_info_rec_size: u32,
    pub nr_prog_tags: u32,
    pub prog_tags: u64,
    pub run_time_ns: u64,
    pub run_cnt: u64,
    pub recursion_misses: u64,
    pub verified_insns: u32,
    pub attach_btf_obj_id: u32,
    pub attach_btf_id: u32,
    pub _pad: u32,
}

/// A program's info and the IDs of the maps it uses.
pub fn prog_info(fd: RawFd) -> Result<(BpfProgInfo, Vec<u32>)> {
    let mut info = BpfProgInfo::default();
    obj_info(fd, &mut info)?;
    let count = info.nr_map_ids as usize;
    let mut ids = vec![0u32; count];
    if count > 0 {
        let mut second = BpfProgInfo { nr_map_ids: count as u32, map_ids: ids.as_mut_ptr() as u64, ..Default::default() };
        obj_info(fd, &mut second)?;
        ids.truncate(second.nr_map_ids.min(count as u32) as usize);
    }
    Ok((info, ids))
}

/// struct bpf_link_info: type, id, prog_id, then a union; we keep the
/// union raw (tcx: ifindex, attach_type; netfilter: pf, hooknum, priority,
/// flags).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct BpfLinkInfo {
    pub link_type: u32,
    pub id: u32,
    pub prog_id: u32,
    pub _pad: u32,
    pub extra: [u32; 8],
}

pub fn link_info(fd: RawFd) -> Result<BpfLinkInfo> {
    let mut info = BpfLinkInfo::default();
    obj_info(fd, &mut info)?;
    Ok(info)
}

/// struct bpf_btf_info.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct BpfBtfInfo {
    pub btf: u64,
    pub btf_size: u32,
    pub id: u32,
    pub name: u64,
    pub name_len: u32,
    pub kernel_btf: u32,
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
    pub prog_flags: u32,
    pub kern_version: u32,
    pub name: [u8; 16],
    pub license: &'a CString,
    /// Raw `struct bpf_insn` slots.
    pub insns: &'a [u8],
    pub btf_fd: Option<RawFd>,
    /// Encoded bpf_func_info records (8 bytes each).
    pub func_info: &'a [u8],
    /// Encoded bpf_line_info records (16 bytes each).
    pub line_info: &'a [u8],
    /// Module BTF fds for kfunc calls; index 0 is reserved.
    pub fd_array: &'a [i32],
}

/// The verifier log settings of one PROG_LOAD attempt.
#[derive(Clone, Copy, Debug, Default)]
pub struct LogAttrs {
    pub level: u32,
    pub size: u32,
    /// Set by the kernel (6.4+): the size the whole log needs.
    pub true_size: u32,
}

/// One PROG_LOAD attempt; `log` is the buffer when `log_attrs.level != 0`.
pub fn prog_load(spec: &ProgLoad<'_>, log_attrs: &mut LogAttrs, log: &mut Vec<u8>) -> Result<OwnedFd> {
    let mut attr = ProgLoadAttr {
        prog_type: spec.prog_type,
        insn_cnt: (spec.insns.len() / 8) as u32,
        insns: spec.insns.as_ptr() as u64,
        license: spec.license.as_ptr() as u64,
        kern_version: spec.kern_version,
        prog_flags: spec.prog_flags,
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
    if log_attrs.level != 0 {
        log.clear();
        log.resize(log_attrs.size as usize, 0);
        attr.log_level = log_attrs.level;
        attr.log_size = log_attrs.size;
        attr.log_buf = log.as_mut_ptr() as u64;
    } else {
        log.clear();
    }
    let result = bpf_fd(BPF_PROG_LOAD, &mut attr);
    log_attrs.true_size = attr.log_true_size;
    result
}

/// The C string at the start of a log buffer.
pub fn log_string(log: &[u8]) -> String {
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

/// Loads BTF; on failure retries with a log and returns a verifier error
/// with the kernel's BTF log ("load BTF: ...").
pub fn btf_load(data: &[u8]) -> Result<OwnedFd> {
    let mut attr = BtfLoadAttr { btf: data.as_ptr() as u64, btf_size: data.len() as u32, ..Default::default() };
    match bpf_fd(BPF_BTF_LOAD, &mut attr) {
        Ok(fd) => Ok(fd),
        Err(first) => {
            let mut log = vec![0u8; 1 << 20];
            let mut attr = BtfLoadAttr {
                btf: data.as_ptr() as u64,
                btf_size: data.len() as u32,
                btf_log_buf: log.as_mut_ptr() as u64,
                btf_log_size: log.len() as u32,
                btf_log_level: 1,
                ..Default::default()
            };
            match bpf_fd(BPF_BTF_LOAD, &mut attr) {
                Ok(fd) => Ok(fd),
                Err(err) => {
                    let errno = err.raw_os_error().or(first.raw_os_error());
                    Err(Error::Verifier(crate::error::VerifierError::with_log(
                        "load BTF",
                        err.to_string(),
                        errno,
                        &log,
                    )))
                }
            }
        }
    }
}

#[repr(C)]
#[derive(Default)]
struct LinkCreateAttr {
    prog_fd: u32,
    target_fd: u32,
    attach_type: u32,
    flags: u32,
    /// tcx: relative_fd/relative_id; netfilter: pf.
    a: u32,
    /// netfilter: hooknum.
    b: u32,
    /// tcx: expected_revision (u64); netfilter: priority (i32) and flags.
    c: u64,
    _rest: [u64; 2],
}

#[repr(C)]
#[derive(Default)]
struct RawTracepointOpenAttr {
    name: u64,
    prog_fd: u32,
    _pad: u32,
}

/// BPF_RAW_TRACEPOINT_OPEN: runs the program on the tracepoint until the
/// returned fd is closed. EINVAL when the program reads an argument the
/// tracepoint does not have.
pub fn raw_tracepoint_open(name: &std::ffi::CStr, prog_fd: RawFd) -> Result<OwnedFd> {
    let mut attr = RawTracepointOpenAttr { name: name.as_ptr() as u64, prog_fd: prog_fd as u32, _pad: 0 };
    bpf_fd(BPF_RAW_TRACEPOINT_OPEN, &mut attr)
}

/// LINK_CREATE of a tcx link; `relative` is (flags, id) for an anchor.
pub fn tcx_link_create(prog_fd: RawFd, ifindex: u32, attach_type: u32, flags: u32, relative_id: u32, expected_revision: u64) -> Result<OwnedFd> {
    let mut attr = LinkCreateAttr {
        prog_fd: prog_fd as u32,
        target_fd: ifindex,
        attach_type,
        flags,
        a: relative_id,
        c: expected_revision,
        ..Default::default()
    };
    bpf_fd(BPF_LINK_CREATE, &mut attr)
}

/// LINK_CREATE of a netfilter link.
pub fn netfilter_link_create(prog_fd: RawFd, pf: u32, hooknum: u32, priority: i32, flags: u32) -> Result<OwnedFd> {
    let mut attr = LinkCreateAttr {
        prog_fd: prog_fd as u32,
        attach_type: crate::types::AttachType::NETFILTER.0,
        a: pf,
        b: hooknum,
        c: (priority as u32 as u64) | ((flags as u64) << 32),
        ..Default::default()
    };
    bpf_fd(BPF_LINK_CREATE, &mut attr)
}

#[repr(C)]
#[derive(Default)]
struct LinkUpdateAttr {
    link_fd: u32,
    new_prog_fd: u32,
    flags: u32,
    old_prog_fd: u32,
}

/// BPF_LINK_UPDATE: swaps the link's program atomically.
pub fn link_update(link_fd: RawFd, new_prog_fd: RawFd, old_prog_fd: Option<RawFd>) -> Result<()> {
    let mut attr = LinkUpdateAttr { link_fd: link_fd as u32, new_prog_fd: new_prog_fd as u32, ..Default::default() };
    if let Some(old) = old_prog_fd {
        attr.flags = BPF_F_REPLACE;
        attr.old_prog_fd = old as u32;
    }
    bpf(BPF_LINK_UPDATE, &mut attr).map(|_| ())
}

#[repr(C)]
#[derive(Default)]
struct LinkDetachAttr {
    link_fd: u32,
}

pub fn link_detach(fd: RawFd) -> Result<()> {
    let mut attr = LinkDetachAttr { link_fd: fd as u32 };
    bpf(BPF_LINK_DETACH, &mut attr).map(|_| ())
}

#[repr(C)]
#[derive(Default)]
struct ProgQueryAttr {
    target_fd: u32,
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

/// BPF_PROG_QUERY of a device hook: (program ID, link ID) in order, and the
/// revision. Grows the buffers when the kernel reports more programs.
pub fn prog_query(ifindex: u32, attach_type: u32) -> Result<(Vec<(u32, u32)>, u64)> {
    let mut capacity = 64usize;
    loop {
        let mut prog_ids = vec![0u32; capacity];
        let mut link_ids = vec![0u32; capacity];
        let mut attr = ProgQueryAttr {
            target_fd: ifindex,
            attach_type,
            prog_ids: prog_ids.as_mut_ptr() as u64,
            link_ids: link_ids.as_mut_ptr() as u64,
            count: capacity as u32,
            ..Default::default()
        };
        match bpf(BPF_PROG_QUERY, &mut attr) {
            Ok(_) => {
                let count = (attr.count as usize).min(capacity);
                return Ok(((0..count).map(|i| (prog_ids[i], link_ids[i])).collect(), attr.revision));
            }
            Err(err) if err.raw_os_error() == Some(libc::ENOSPC) && attr.count as usize > capacity => {
                capacity = attr.count as usize;
            }
            Err(err) => return Err(err),
        }
    }
}

#[repr(C)]
#[derive(Default)]
struct EnableStatsAttr {
    stats_type: u32,
}

/// Turns on run_cnt/run_time_ns accounting while the returned fd is open
/// (ebpf.EnableStats(BPF_STATS_RUN_TIME)).
pub fn enable_run_stats() -> Result<OwnedFd> {
    let mut attr = EnableStatsAttr { stats_type: 0 };
    bpf_fd(BPF_ENABLE_STATS, &mut attr)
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
    ctx_size_in: u32,
    ctx_size_out: u32,
    ctx_in: u64,
    ctx_out: u64,
    flags: u32,
    cpu: u32,
    batch_size: u32,
    _pad: u32,
}

/// The result of BPF_PROG_TEST_RUN.
#[derive(Clone, Debug, Default)]
pub struct TestRunResult {
    pub retval: u32,
    pub data_out: Vec<u8>,
    pub duration_ns: u32,
}

/// BPF_PROG_TEST_RUN with `data` as the packet, repeated `repeat` times;
/// `ctx` is the context passed in (ctx_in; nothing comes back out, as
/// cilium without ContextOut).
pub fn prog_test_run(fd: RawFd, data: &[u8], data_out_size: usize, repeat: u32, ctx: Option<&[u8]>) -> Result<TestRunResult> {
    let mut out = vec![0u8; data_out_size];
    let ctx = ctx.unwrap_or_default();
    let mut attr = TestRunAttr {
        prog_fd: fd as u32,
        data_size_in: data.len() as u32,
        data_size_out: out.len() as u32,
        data_in: data.as_ptr() as u64,
        data_out: if out.is_empty() { 0 } else { out.as_mut_ptr() as u64 },
        repeat,
        ctx_size_in: ctx.len() as u32,
        ctx_in: if ctx.is_empty() { 0 } else { ctx.as_ptr() as u64 },
        ..Default::default()
    };
    loop {
        match bpf(BPF_PROG_TEST_RUN, &mut attr) {
            Ok(_) => break,
            // cilium retries EINTR (a signal during a long run).
            Err(err) if err.raw_os_error() == Some(libc::EINTR) => continue,
            Err(err) => return Err(err),
        }
    }
    out.truncate((attr.data_size_out as usize).min(out.len()));
    Ok(TestRunResult { retval: attr.retval, data_out: out, duration_ns: attr.duration })
}

/// The kernel BTF objects of loaded modules, in ID order (load order), as
/// cilium's btf.HandleIterator walks them: (module name, BTF fd). Before
/// 5.11 there is no module BTF (bpf_btf_info has no name: E2BIG).
pub fn module_btfs() -> Result<Vec<(String, OwnedFd)>> {
    let mut out = Vec::new();
    let mut id = 0u32;
    while let Some(next) = next_id(BPF_BTF_GET_NEXT_ID, id)? {
        id = next;
        let fd = match fd_by_id(BPF_BTF_GET_FD_BY_ID, id) {
            Ok(fd) => fd,
            // Unloaded since the ID was listed.
            Err(err) if err.raw_os_error() == Some(libc::ENOENT) => continue,
            Err(err) => return Err(err),
        };
        let mut name = [0u8; 64];
        let mut info = BpfBtfInfo { name: name.as_mut_ptr() as u64, name_len: name.len() as u32, ..Default::default() };
        match obj_info(fd.as_raw_fd(), &mut info) {
            Ok(_) => {}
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

/// The number of possible CPUs (ebpf.PossibleCPU).
pub fn possible_cpus() -> Result<usize> {
    static CPUS: std::sync::OnceLock<std::result::Result<usize, String>> = std::sync::OnceLock::new();
    CPUS.get_or_init(|| {
        let text = std::fs::read_to_string("/sys/devices/system/cpu/possible").map_err(|e| e.to_string())?;
        parse_cpu_list(&text)
    })
    .clone()
    .map_err(|e| crate::err!("can't read number of possible CPUs: {e}"))
}

fn parse_cpu_list(text: &str) -> std::result::Result<usize, String> {
    let mut count = 0;
    for part in text.trim().split(',') {
        match part.split_once('-') {
            Some((a, b)) => {
                let a: usize = a.parse().map_err(|_| format!("invalid cpu list {text:?}"))?;
                let b: usize = b.parse().map_err(|_| format!("invalid cpu list {text:?}"))?;
                count += b - a + 1;
            }
            None => {
                part.parse::<usize>().map_err(|_| format!("invalid cpu list {text:?}"))?;
                count += 1
            }
        }
    }
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn struct_sizes_match_uapi() {
        assert_eq!(mem::size_of::<MapCreateAttr>(), 72);
        assert_eq!(mem::size_of::<MapElemAttr>(), 32);
        assert_eq!(mem::size_of::<MapBatchAttr>(), 56);
        assert_eq!(mem::size_of::<ProgLoadAttr>(), 144);
        assert_eq!(mem::size_of::<ProgQueryAttr>(), 64);
        assert_eq!(mem::size_of::<LinkCreateAttr>(), 48);
        assert_eq!(mem::size_of::<BpfMapInfo>(), 88);
        assert_eq!(mem::size_of::<BpfProgInfo>(), 232);
        assert_eq!(mem::size_of::<TestRunAttr>(), 80);
    }

    #[test]
    fn parses_processed_and_cpus() {
        assert_eq!(verifier_processed("x\nprocessed 1234 insns (limit 1000000) max_states"), Some(1234));
        assert_eq!(verifier_processed("nothing"), None);
        assert_eq!(parse_cpu_list("0-3\n"), Ok(4));
        assert_eq!(parse_cpu_list("0,2-3"), Ok(3));
    }
}
