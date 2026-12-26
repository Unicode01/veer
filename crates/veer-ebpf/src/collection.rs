//! `ebpf.Collection` and `ebpf.NewCollectionWithOptions`.
//!
//! Order, as cilium's collectionLoader: every map is created (data sections
//! with BPF_F_MMAPABLE when the kernel has it, contents written and
//! `.rodata` frozen before any program is verified) or taken from
//! MapReplacements after MapSpec.Compatible; then each program gets the
//! real map fds in place of the spec's placeholders, its kfunc calls
//! resolved, and is loaded with the object's BTF (fixed up for this kernel
//! by aya-obj) and cilium's verifier-log retry.

use std::collections::{BTreeMap, HashMap};
use std::os::fd::{AsRawFd, OwnedFd};

use crate::asm::Instruction;
use crate::err;
use crate::error::{Error, Result};
use crate::features;
use crate::kfunc::{self, KernelBtf};
use crate::map::{mmapable_flag, Map};
use crate::program::{self, LoadAttrs, Program};
use crate::spec::{self, CollectionSpec, MapSpec, ProgramSpec};
use crate::sys;

pub use crate::program::ProgramOptions;

/// ebpf.CollectionOptions.
#[derive(Default)]
pub struct CollectionOptions<'a> {
    pub programs: ProgramOptions,
    /// MapReplacements: existing maps to use instead of creating the named
    /// ones. Each is cloned; the caller keeps its own.
    pub map_replacements: HashMap<String, &'a Map>,
}

impl<'a> CollectionOptions<'a> {
    /// kernelCollectionOptions(mapReplacements): LogSizeStart 4 MiB
    /// (kernelVerifierLogSize).
    pub fn kernel(map_replacements: HashMap<String, &'a Map>) -> CollectionOptions<'a> {
        CollectionOptions {
            programs: ProgramOptions { log_size_start: KERNEL_VERIFIER_LOG_SIZE, ..ProgramOptions::default() },
            map_replacements,
        }
    }
}

/// kernelVerifierLogSize.
pub const KERNEL_VERIFIER_LOG_SIZE: u32 = 4 * 1024 * 1024;

/// ebpf.Collection: the maps and programs of a loaded spec. Dropping it
/// closes every fd (Collection.Close); maps and programs taken out with
/// [`Collection::take_map`]/[`Collection::take_program`] live on.
#[derive(Debug, Default)]
pub struct Collection {
    pub maps: BTreeMap<String, Map>,
    pub programs: BTreeMap<String, Program>,
    /// The object BTF the programs were loaded with.
    pub btf: Option<OwnedFd>,
}

impl Collection {
    /// ebpf.NewCollection.
    pub fn new(spec: &CollectionSpec) -> Result<Collection> {
        Collection::new_with_options(spec, &CollectionOptions::default())
    }

    /// ebpf.NewCollectionWithOptions.
    pub fn new_with_options(spec: &CollectionSpec, opts: &CollectionOptions<'_>) -> Result<Collection> {
        let mut names: Vec<&String> = opts.map_replacements.keys().collect();
        names.sort();
        for name in names {
            if !spec.maps.contains_key(name) {
                return Err(err!("replacement map {name} not found in CollectionSpec"));
            }
        }
        let mut coll = Collection::default();
        for (name, map_spec) in &spec.maps {
            let map = load_map(map_spec, opts)?;
            coll.maps.insert(name.clone(), map);
        }
        coll.btf = load_object_btf(spec)?;
        let mut kernel = KernelBtf::default();
        let object_btf = spec.btf.as_ref().map(|b| b.raw.as_slice());
        for (name, prog_spec) in &spec.programs {
            let program = load_program(spec, prog_spec, &coll, object_btf, &mut kernel, &opts.programs)
                .map_err(|e| e.context(format!("program {name}")))?;
            coll.programs.insert(name.clone(), program);
        }
        Ok(coll)
    }

    pub fn map(&self, name: &str) -> Option<&Map> {
        self.maps.get(name)
    }

    pub fn program(&self, name: &str) -> Option<&Program> {
        self.programs.get(name)
    }

    /// The map, or an error naming it ("collection has no map ...").
    pub fn require_map(&self, name: &str) -> Result<&Map> {
        self.maps.get(name).ok_or_else(|| err!("collection has no map {name:?}"))
    }

    /// The program, or an error naming it.
    pub fn require_program(&self, name: &str) -> Result<&Program> {
        self.programs.get(name).ok_or_else(|| err!("collection has no program {name:?}"))
    }

    /// Detaches a map from the collection (Collection.DetachMap).
    pub fn take_map(&mut self, name: &str) -> Option<Map> {
        self.maps.remove(name)
    }

    /// Detaches a program from the collection (Collection.DetachProgram).
    pub fn take_program(&mut self, name: &str) -> Option<Program> {
        self.programs.remove(name)
    }

    /// Collection.Close.
    pub fn close(self) {}
}

fn load_map(map_spec: &MapSpec, opts: &CollectionOptions<'_>) -> Result<Map> {
    let mut spec = map_spec.clone();
    if spec.is_data_section() {
        spec.flags |= mmapable_flag();
    }
    if let Some(replacement) = opts.map_replacements.get(&spec.name) {
        spec.compatible(&replacement.descriptor()).map_err(|e| e.context(format!("using replacement map {}", spec.name)))?;
        return replacement.try_clone();
    }
    Map::create(&spec, 0)
}

/// The object BTF, fixed up and sanitized for this kernel, with
/// localizePluginObjectContextFunctions' linkage changes.
fn load_object_btf(spec: &CollectionSpec) -> Result<Option<OwnedFd>> {
    let Some(btf) = &spec.btf else { return Ok(None) };
    let feats = features::features();
    if !feats.btf_func {
        // No program BTF on this kernel; programs load without it.
        return Ok(None);
    }
    let mut object = btf.object.clone();
    let fixed = object
        .fixup_and_sanitize_btf(&feats.btf_features())
        .map_err(|e| err!("fix up BTF: {}", spec::aya_error_chain(&e)))?;
    let Some(fixed) = fixed else { return Ok(None) };
    let mut bytes = fixed.to_bytes();
    for id in &spec.localized_functions {
        crate::btf_scan::set_func_static(&mut bytes, *id)?;
    }
    sys::btf_load(&bytes).map(Some)
}

fn load_program(
    spec: &CollectionSpec,
    prog: &ProgramSpec,
    coll: &Collection,
    object_btf: Option<&[u8]>,
    kernel: &mut KernelBtf,
    opts: &ProgramOptions,
) -> Result<Program> {
    let mut insns: Vec<Instruction> = prog.instructions.clone();
    let mut i = 0;
    while i < insns.len() {
        if insns[i].is_load_from_map() {
            let name = spec::placeholder_map(spec, insns[i].imm)
                .ok_or_else(|| err!("instruction {i}: map placeholder {:#x} has no map", insns[i].imm))?;
            let map = coll.maps.get(name).ok_or_else(|| err!("map {name}: missing map"))?;
            insns[i].imm = map.fd();
        }
        i += if insns[i].is_ld_imm64() { 2 } else { 1 };
    }
    crate::fold::resolve_precise_clock(&mut insns);
    let fd_array = kfunc::fixup_kfuncs(prog, &mut insns, object_btf, kernel).map_err(|e| e.context("fixing up kfuncs"))?;
    let btf_fd = coll.btf.as_ref().map(|fd| fd.as_raw_fd());
    let attrs = LoadAttrs {
        name: &prog.name,
        program_type: prog.program_type,
        expected_attach_type: prog.attach_type.0,
        prog_flags: prog.flags,
        kernel_version: prog.kernel_version,
        license: &prog.license,
        instructions: &insns,
        btf_fd,
        func_info: if btf_fd.is_some() { &prog.func_info } else { &[] },
        line_info: if btf_fd.is_some() { &prog.line_info } else { &[] },
        fd_array: &fd_array,
    };
    let (fd, log) = program::load(&attrs, opts)?;
    Ok(Program::from_loaded(&prog.name, prog.program_type, fd, log))
}

/// kernelCollectionLoadError: the message the Go runtime logs and reports
/// for a failed collection load, with hints for missing privileges and
/// verifier bugs. `memlock` is the result of RemoveMemlock.
pub fn kernel_collection_load_error(err: &Error, memlock_err: Option<&Error>, memlock_status: &str, kernel_release: &str) -> String {
    let mut msg = format!("create kernel collection: {err}");
    let text = err.to_string().to_lowercase();
    if text.contains("operation not permitted") {
        msg.push_str(&format!("; check service capabilities CAP_BPF/CAP_NET_ADMIN/CAP_PERFMON and memlock limit ({memlock_status})"));
        if let Some(memlock) = memlock_err {
            msg.push_str(&format!("; memlock auto-raise unavailable: {memlock}"));
        }
    }
    if text.contains("prohibited for !root") {
        msg.push_str("; kernel treated the loader as unprivileged, CAP_PERFMON or CAP_SYS_ADMIN may be missing");
    }
    if text.contains("hit verifier bug") {
        msg.push_str(&format!("; kernel verifier bug detected on {kernel_release}, upgrade to a kernel with the verifier fix"));
    }
    msg
}

/// logKernelVerifierDetails: the verifier log lines the Go runtime prints
/// after a failed load (empty when the error has no log).
pub fn kernel_verifier_log_lines(err: &Error) -> Vec<String> {
    match err.verifier() {
        Some(v) if !v.log.is_empty() => {
            let mut lines = vec!["kernel dataplane verifier log: begin".to_string()];
            lines.extend(v.log.iter().map(|line| format!("kernel dataplane verifier: {line}")));
            lines.push("kernel dataplane verifier log: end".to_string());
            lines
        }
        _ => Vec::new(),
    }
}
