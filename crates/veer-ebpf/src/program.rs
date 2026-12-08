//! `ebpf.Program`: a loaded program, and the PROG_LOAD path with
//! cilium/ebpf's verifier log handling (prog.go newProgramWithOptions and
//! retryLogAttrs): load with the log off, and on failure retry with
//! LogLevelBranch and a buffer that grows until the log fits.

use std::ffi::CString;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd, RawFd};

use crate::asm::Instruction;
use crate::elf;
use crate::err;
use crate::error::{libc_errno, Error, Result, VerifierError};
use crate::map::{pin_object, unpin_object};
use crate::pod;
use crate::spec::{FuncInfo, LineInfo, ProgramSpec};
use crate::sys;
use crate::types::{log_level, ProgramType};

/// minVerifierLogSize
pub const MIN_VERIFIER_LOG_SIZE: u32 = 64 * 1024;
/// maxVerifierLogSize
pub const MAX_VERIFIER_LOG_SIZE: u32 = u32::MAX >> 2;
/// maxVerifierAttempts
const MAX_VERIFIER_ATTEMPTS: u32 = 30;
/// outputPad of Program.Test: XDP_PACKET_HEADROOM + NET_IP_ALIGN.
const OUTPUT_PAD: usize = 256 + 2;

/// ebpf.ProgramOptions.
#[derive(Clone, Copy, Debug, Default)]
pub struct ProgramOptions {
    /// LogLevel: 0 loads without a log first and retries with
    /// LogLevelBranch on failure; non-zero always logs (VerifierLog).
    pub log_level: u32,
    /// LogSizeStart: the first log buffer size (clamped to
    /// [64 KiB, 1 GiB)).
    pub log_size_start: u32,
    /// LogDisabled: never log, never retry.
    pub log_disabled: bool,
}

/// What PROG_LOAD gets for one program, after map and kfunc resolution.
pub(crate) struct LoadAttrs<'a> {
    pub name: &'a str,
    pub program_type: ProgramType,
    pub expected_attach_type: u32,
    pub prog_flags: u32,
    pub kernel_version: u32,
    pub license: &'a str,
    pub instructions: &'a [Instruction],
    pub btf_fd: Option<RawFd>,
    pub func_info: &'a [FuncInfo],
    pub line_info: &'a [LineInfo],
    pub fd_array: &'a [i32],
}

fn between(value: u32, lower: u32, upper: u32) -> u32 {
    value.clamp(lower, upper)
}

/// retryLogAttrs: whether to try again, and with what log settings.
fn retry_log_attrs(attrs: &mut sys::LogAttrs, start_size: u32, errno: Option<i32>) -> bool {
    if attrs.size == MAX_VERIFIER_LOG_SIZE {
        return false;
    }
    if errno == Some(libc_errno::ENOSPC) {
        if attrs.true_size != 0 {
            attrs.size = attrs.true_size;
            return true;
        }
        const FACTOR: u32 = 2;
        if attrs.size >= MAX_VERIFIER_LOG_SIZE / FACTOR {
            attrs.size = MAX_VERIFIER_LOG_SIZE;
            return true;
        }
        attrs.size = between(attrs.size, MIN_VERIFIER_LOG_SIZE, MAX_VERIFIER_LOG_SIZE / FACTOR) * FACTOR;
        return true;
    }
    if attrs.level == 0 {
        attrs.level = log_level::BRANCH;
        attrs.size = between(start_size, MIN_VERIFIER_LOG_SIZE, MAX_VERIFIER_LOG_SIZE);
        return true;
    }
    false
}

/// Loads one program with cilium's log and retry behaviour. Returns the fd
/// and the verifier log (only when a log level was requested).
pub(crate) fn load(attrs: &LoadAttrs<'_>, opts: &ProgramOptions) -> Result<(OwnedFd, String)> {
    if attrs.program_type == ProgramType::UNSPECIFIED {
        return Err(err!("cannot load program {}: program type is unspecified", attrs.name));
    }
    let license = CString::new(attrs.license).map_err(|_| err!("program {}: license contains a NUL byte", attrs.name))?;
    let func_info = encode(attrs.func_info);
    let line_info = encode(attrs.line_info);
    let spec = sys::ProgLoad {
        prog_type: attrs.program_type.0,
        expected_attach_type: attrs.expected_attach_type,
        prog_flags: attrs.prog_flags,
        kern_version: attrs.kernel_version,
        name: elf::kernel_object_name(attrs.name),
        license: &license,
        insns: pod::slice_bytes(attrs.instructions),
        btf_fd: attrs.btf_fd,
        func_info: &func_info,
        line_info: &line_info,
        fd_array: attrs.fd_array,
    };
    let mut log_attrs = sys::LogAttrs::default();
    let mut log = Vec::new();
    if opts.log_disabled {
        return sys::prog_load(&spec, &mut log_attrs, &mut log).map(|fd| (fd, String::new())).map_err(|e| finish_error(e, &log, attrs));
    }
    if opts.log_level != 0 {
        log_attrs.level = opts.log_level;
        log_attrs.size = between(opts.log_size_start, MIN_VERIFIER_LOG_SIZE, MAX_VERIFIER_LOG_SIZE);
    }
    let mut attempts = 1;
    let mut eagain = 0;
    loop {
        match sys::prog_load(&spec, &mut log_attrs, &mut log) {
            Ok(fd) => return Ok((fd, sys::log_string(&log))),
            Err(err) => {
                // sys.ProgLoad retries EAGAIN (a signal during verification).
                if err.raw_os_error() == Some(libc_errno::EAGAIN) && eagain < 10 {
                    eagain += 1;
                    continue;
                }
                if !retry_log_attrs(&mut log_attrs, opts.log_size_start, err.raw_os_error()) {
                    return Err(finish_error(err, &log, attrs));
                }
                if attempts >= MAX_VERIFIER_ATTEMPTS {
                    return Err(err.with_hint("load program", &format!(" (bug: hit {MAX_VERIFIER_ATTEMPTS} verifier attempts)")));
                }
                attempts += 1;
            }
        }
    }
}

/// The error cilium returns after the last attempt: hints for EPERM with an
/// empty log (memlock) and EFAULT (verifier bug), else a VerifierError.
fn finish_error(err: Error, log: &[u8], attrs: &LoadAttrs<'_>) -> Error {
    let errno = err.raw_os_error();
    match errno {
        Some(libc_errno::EPERM) if log.first().copied().unwrap_or(0) == 0 => {
            return err.with_hint("load program", " (MEMLOCK may be too low, consider rlimit.RemoveMemlock)");
        }
        Some(libc_errno::EFAULT) => {
            return err.with_hint("load program", " (hit verifier bug, increase LogSizeStart to fit the log and check dmesg)");
        }
        _ => {}
    }
    let _ = attrs;
    Error::Verifier(VerifierError::with_log("load program", err.to_string(), errno, log))
}

fn encode<T>(items: &[T]) -> Vec<u8> {
    let size = std::mem::size_of_val(items);
    // SAFETY: FuncInfo and LineInfo are repr(C) plain data without padding.
    unsafe { std::slice::from_raw_parts(items.as_ptr() as *const u8, size) }.to_vec()
}

/// ebpf.ProgramInfo (what Veer reads of it).
#[derive(Clone, Debug, Default)]
pub struct ProgramInfo {
    pub program_type: ProgramType,
    /// The kernel's program tag as hex (ProgramInfo.Tag).
    pub tag: String,
    pub name: String,
    id: u32,
    map_ids: Option<Vec<u32>>,
    btf_id: u32,
    /// xlated_prog_len in bytes.
    pub xlated_len: u32,
    pub jited_len: u32,
    verified_insns: u32,
    pub run_count: u64,
    pub run_time_ns: u64,
}

impl ProgramInfo {
    /// ProgramInfo.ID().
    pub fn id(&self) -> Option<u32> {
        (self.id != 0).then_some(self.id)
    }

    /// ProgramInfo.MapIDs().
    pub fn map_ids(&self) -> Option<&[u32]> {
        self.map_ids.as_deref()
    }

    /// ProgramInfo.BTFID().
    pub fn btf_id(&self) -> Option<u32> {
        (self.btf_id != 0).then_some(self.btf_id)
    }

    /// ProgramInfo.VerifiedInstructions() (5.16+).
    pub fn verified_instructions(&self) -> Option<u32> {
        (self.verified_insns != 0).then_some(self.verified_insns)
    }

    /// Instructions after the verifier (xlated_prog_len / 8).
    pub fn xlated_instructions(&self) -> u32 {
        self.xlated_len / 8
    }

    pub(crate) fn read(fd: RawFd) -> Result<ProgramInfo> {
        let (info, map_ids) = sys::prog_info(fd)?;
        Ok(ProgramInfo {
            program_type: ProgramType(info.prog_type),
            tag: info.tag.iter().map(|b| format!("{b:02x}")).collect(),
            name: sys::log_string(&info.name),
            id: info.id,
            map_ids: Some(map_ids),
            btf_id: info.btf_id,
            xlated_len: info.xlated_prog_len,
            jited_len: info.jited_prog_len,
            verified_insns: info.verified_insns,
            run_count: info.run_cnt,
            run_time_ns: info.run_time_ns,
        })
    }
}

/// ebpf.ProgramStats.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ProgramStats {
    pub run_count: u64,
    pub run_time_ns: u64,
}

/// ebpf.RunOptions.
#[derive(Clone, Debug, Default)]
pub struct RunOptions<'a> {
    pub data: &'a [u8],
    /// Size of the output buffer; 0 means len(data) + 258 as Program.Test.
    pub data_out_size: usize,
    pub repeat: u32,
    /// RunOptions.Context: the context the program sees, as the bytes of
    /// its UAPI struct (struct __sk_buff, struct xdp_md); None lets the
    /// kernel make one.
    pub context: Option<&'a [u8]>,
}

/// An open program (ebpf.Program). Dropping it closes the fd.
#[derive(Debug)]
pub struct Program {
    name: String,
    fd: OwnedFd,
    program_type: ProgramType,
    pinned_path: Option<String>,
    /// Program.VerifierLog: the log of a load with a log level.
    pub verifier_log: String,
}

impl Program {
    /// ebpf.NewProgram for a spec without map references (probes).
    pub fn new(spec: &ProgramSpec) -> Result<Program> {
        Program::new_with_options(spec, &ProgramOptions::default())
    }

    /// ebpf.NewProgramWithOptions for a spec without map references or
    /// kfunc calls; collections load their programs with
    /// [`Collection`](crate::collection::Collection).
    pub fn new_with_options(spec: &ProgramSpec, opts: &ProgramOptions) -> Result<Program> {
        for i in 0..spec.instructions.len() {
            if let Some(map) = spec.map_reference(i) {
                return Err(err!("program {}: map {map}: unresolved map reference; load it with its collection", spec.name));
            }
            if spec.kfunc(i).is_some() {
                return Err(err!("program {}: kfunc calls need a collection load", spec.name));
            }
        }
        let attrs = LoadAttrs {
            name: &spec.name,
            program_type: spec.program_type,
            expected_attach_type: spec.attach_type.0,
            prog_flags: spec.flags,
            kernel_version: spec.kernel_version,
            license: &spec.license,
            instructions: &spec.instructions,
            btf_fd: None,
            func_info: &[],
            line_info: &[],
            fd_array: &[],
        };
        let (fd, log) = load(&attrs, opts)?;
        Ok(Program { name: spec.name.clone(), fd, program_type: spec.program_type, pinned_path: None, verifier_log: log })
    }

    pub(crate) fn from_loaded(name: &str, program_type: ProgramType, fd: OwnedFd, log: String) -> Program {
        Program { name: name.to_string(), fd, program_type, pinned_path: None, verifier_log: log }
    }

    /// NewProgramFromFD.
    pub fn from_fd(fd: OwnedFd) -> Result<Program> {
        let info = ProgramInfo::read(fd.as_raw_fd()).map_err(|e| e.context("info"))?;
        Ok(Program { name: info.name.clone(), fd, program_type: info.program_type, pinned_path: None, verifier_log: String::new() })
    }

    /// NewProgramFromID. ENOENT when no program has that ID.
    pub fn from_id(id: u32) -> Result<Program> {
        let fd = sys::fd_by_id(sys::BPF_PROG_GET_FD_BY_ID, id).map_err(|e| e.context(format!("get program by id {id}")))?;
        Program::from_fd(fd)
    }

    /// LoadPinnedProgram(path, nil).
    pub fn load_pinned(path: &str) -> Result<Program> {
        let fd = sys::obj_get(path, 0).map_err(|e| e.context(format!("open pinned program {path}")))?;
        let mut prog = Program::from_fd(fd)?;
        prog.pinned_path = Some(path.to_string());
        Ok(prog)
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn program_type(&self) -> ProgramType {
        self.program_type
    }

    /// Program.FD.
    pub fn fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }

    /// Program.Info.
    pub fn info(&self) -> Result<ProgramInfo> {
        ProgramInfo::read(self.fd())
    }

    /// The program's kernel ID (ProgramInfo.ID()).
    pub fn id(&self) -> Result<u32> {
        self.info()?.id().ok_or_else(|| Error::NotSupported("program ID".into()))
    }

    /// Program.Clone.
    pub fn try_clone(&self) -> Result<Program> {
        let fd = self.fd.try_clone().map_err(|e| Error::from(e).context("can't clone program"))?;
        Ok(Program {
            name: self.name.clone(),
            fd,
            program_type: self.program_type,
            pinned_path: None,
            verifier_log: self.verifier_log.clone(),
        })
    }

    /// Program.Pin.
    pub fn pin(&mut self, path: &str) -> Result<()> {
        pin_object(self.pinned_path.as_deref(), path, self.fd()).map_err(|e| e.context(format!("pin program {}", self.name)))?;
        self.pinned_path = Some(path.to_string());
        Ok(())
    }

    /// Program.Unpin.
    pub fn unpin(&mut self) -> Result<()> {
        unpin_object(self.pinned_path.as_deref())?;
        self.pinned_path = None;
        Ok(())
    }

    pub fn is_pinned(&self) -> bool {
        self.pinned_path.is_some()
    }

    /// Program.Test(in): one run on `data`; returns the return value and
    /// the output packet.
    pub fn test(&self, data: &[u8]) -> Result<(u32, Vec<u8>)> {
        let result = self.run(&RunOptions { data, data_out_size: data.len() + OUTPUT_PAD, repeat: 1, context: None })?;
        Ok((result.retval, result.data_out))
    }

    /// Program.Run.
    pub fn run(&self, opts: &RunOptions<'_>) -> Result<sys::TestRunResult> {
        let out = if opts.data_out_size == 0 { opts.data.len() + OUTPUT_PAD } else { opts.data_out_size };
        sys::prog_test_run(self.fd(), opts.data, out, opts.repeat.max(1), opts.context).map_err(|e| e.context("test program"))
    }

    /// Program.Stats: run count and time (needs BPF_ENABLE_STATS or the
    /// sysctl).
    pub fn stats(&self) -> Result<ProgramStats> {
        let info = self.info()?;
        Ok(ProgramStats { run_count: info.run_count, run_time_ns: info.run_time_ns })
    }

    /// Program.Close.
    pub fn close(self) {}
}

impl AsFd for Program {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn log_retry_follows_cilium() {
        // A failure without a log turns the log on at the start size.
        let mut attrs = sys::LogAttrs::default();
        assert!(retry_log_attrs(&mut attrs, 4 << 20, Some(libc_errno::EACCES)));
        assert_eq!((attrs.level, attrs.size), (log_level::BRANCH, 4 << 20));
        // ENOSPC grows the buffer, or takes the kernel's true size.
        assert!(retry_log_attrs(&mut attrs, 4 << 20, Some(libc_errno::ENOSPC)));
        assert_eq!(attrs.size, 8 << 20);
        attrs.true_size = 9 << 20;
        assert!(retry_log_attrs(&mut attrs, 4 << 20, Some(libc_errno::ENOSPC)));
        assert_eq!(attrs.size, 9 << 20);
        // Another failure with the log on stops.
        assert!(!retry_log_attrs(&mut attrs, 4 << 20, Some(libc_errno::EACCES)));
        // A tiny start size is raised to the minimum.
        let mut attrs = sys::LogAttrs::default();
        assert!(retry_log_attrs(&mut attrs, 10, Some(libc_errno::EINVAL)));
        assert_eq!(attrs.size, MIN_VERIFIER_LOG_SIZE);
    }
}
