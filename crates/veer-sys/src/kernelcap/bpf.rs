//! The few bpf(2) commands the capability probes need: create a map, load a
//! two-instruction program, create a link. (cilium/ebpf's `features`
//! package and `link` attach did this in Go.) Linux only.
//!
//! RIIR-NEEDS: veer-ebpf has the same syscalls for the loader; once its API
//! settles these probes could use it instead.

use std::io;
use std::os::fd::{FromRawFd, OwnedFd, RawFd};

pub const BPF_MAP_TYPE_HASH: u32 = 1;
pub const BPF_MAP_TYPE_ARRAY: u32 = 2;
pub const BPF_MAP_TYPE_PROG_ARRAY: u32 = 3;
pub const BPF_MAP_TYPE_PERCPU_HASH: u32 = 5;
pub const BPF_MAP_TYPE_PERCPU_ARRAY: u32 = 6;
pub const BPF_MAP_TYPE_LRU_HASH: u32 = 9;
pub const BPF_MAP_TYPE_DEVMAP_HASH: u32 = 25;
pub const BPF_MAP_TYPE_RINGBUF: u32 = 27;

pub const BPF_PROG_TYPE_SCHED_CLS: u32 = 3;
pub const BPF_PROG_TYPE_XDP: u32 = 6;
pub const BPF_PROG_TYPE_NETFILTER: u32 = 32;

pub const BPF_NETFILTER: u32 = 45;
pub const BPF_TCX_INGRESS: u32 = 46;

const BPF_MAP_CREATE: libc::c_long = 0;
const BPF_PROG_LOAD: libc::c_long = 5;
const BPF_LINK_CREATE: libc::c_long = 28;

const ATTR_SIZE: usize = 128;

fn bpf(cmd: libc::c_long, attr: &mut [u8; ATTR_SIZE]) -> io::Result<OwnedFd> {
    // SAFETY: bpf(2) with a zero-padded attribute buffer of the given size.
    let fd = unsafe { libc::syscall(libc::SYS_bpf, cmd, attr.as_mut_ptr(), ATTR_SIZE as u32) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a successful call returns a new descriptor we own.
    Ok(unsafe { OwnedFd::from_raw_fd(fd as RawFd) })
}

fn put_u32(attr: &mut [u8; ATTR_SIZE], off: usize, v: u32) {
    attr[off..off + 4].copy_from_slice(&v.to_ne_bytes());
}

fn put_u64(attr: &mut [u8; ATTR_SIZE], off: usize, v: u64) {
    attr[off..off + 8].copy_from_slice(&v.to_ne_bytes());
}

/// BPF_MAP_CREATE.
pub fn map_create(map_type: u32, key_size: u32, value_size: u32, max_entries: u32) -> io::Result<OwnedFd> {
    let mut attr = [0u8; ATTR_SIZE];
    put_u32(&mut attr, 0, map_type);
    put_u32(&mut attr, 4, key_size);
    put_u32(&mut attr, 8, value_size);
    put_u32(&mut attr, 12, max_entries);
    bpf(BPF_MAP_CREATE, &mut attr)
}

/// One BPF instruction.
#[derive(Clone, Copy)]
pub struct Insn {
    pub code: u8,
    pub regs: u8,
    pub off: i16,
    pub imm: i32,
}

/// `r0 = imm` (BPF_ALU64 | BPF_MOV | BPF_K).
pub fn mov_r0(imm: i32) -> Insn {
    Insn { code: 0xb7, regs: 0, off: 0, imm }
}

/// `exit`.
pub fn exit() -> Insn {
    Insn { code: 0x95, regs: 0, off: 0, imm: 0 }
}

/// `r0 = 0 ll` (two instructions), what cilium's type probes load.
pub fn load_imm64_r0_zero() -> [Insn; 2] {
    [Insn { code: 0x18, regs: 0, off: 0, imm: 0 }, Insn { code: 0, regs: 0, off: 0, imm: 0 }]
}

/// BPF_PROG_LOAD without a verifier log.
pub fn prog_load(prog_type: u32, expected_attach_type: u32, insns: &[Insn], license: &str, name: &str) -> io::Result<OwnedFd> {
    let mut raw = Vec::with_capacity(insns.len() * 8);
    for insn in insns {
        raw.push(insn.code);
        raw.push(insn.regs);
        raw.extend_from_slice(&insn.off.to_ne_bytes());
        raw.extend_from_slice(&insn.imm.to_ne_bytes());
    }
    let license = std::ffi::CString::new(license).unwrap_or_default();
    let mut attr = [0u8; ATTR_SIZE];
    put_u32(&mut attr, 0, prog_type);
    put_u32(&mut attr, 4, insns.len() as u32);
    put_u64(&mut attr, 8, raw.as_ptr() as u64);
    put_u64(&mut attr, 16, license.as_ptr() as u64);
    let n = name.len().min(15);
    attr[48..48 + n].copy_from_slice(&name.as_bytes()[..n]);
    put_u32(&mut attr, 68, expected_attach_type);
    let res = bpf(BPF_PROG_LOAD, &mut attr);
    // A kernel too old for program names refuses the attribute: retry
    // without it, as cilium does.
    match res {
        Err(err) if err.raw_os_error() == Some(libc::EINVAL) && n > 0 => {
            attr[48..64].fill(0);
            bpf(BPF_PROG_LOAD, &mut attr)
        }
        other => other,
    }
}

/// BPF_LINK_CREATE for a tcx attach point (`target` is the ifindex).
pub fn link_create_tcx(prog_fd: RawFd, ifindex: u32, attach_type: u32) -> io::Result<OwnedFd> {
    let mut attr = [0u8; ATTR_SIZE];
    put_u32(&mut attr, 0, prog_fd as u32);
    put_u32(&mut attr, 4, ifindex);
    put_u32(&mut attr, 8, attach_type);
    bpf(BPF_LINK_CREATE, &mut attr)
}

/// BPF_LINK_CREATE for a netfilter hook.
pub fn link_create_netfilter(prog_fd: RawFd, pf: u32, hooknum: u32, priority: i32) -> io::Result<OwnedFd> {
    let mut attr = [0u8; ATTR_SIZE];
    put_u32(&mut attr, 0, prog_fd as u32);
    put_u32(&mut attr, 8, BPF_NETFILTER);
    put_u32(&mut attr, 16, pf);
    put_u32(&mut attr, 20, hooknum);
    put_u32(&mut attr, 24, priority as u32);
    bpf(BPF_LINK_CREATE, &mut attr)
}
