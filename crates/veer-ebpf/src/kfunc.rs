//! Extern kfunc calls: cilium/ebpf's fixupKfuncs. Each call gets the BTF ID
//! of the kernel FUNC of that name, looked up in vmlinux, then in each
//! module's split BTF in load order; the module's BTF fd goes into the
//! program's fd_array (index 0 reserved; one entry per call, as cilium's
//! handles.add) and its index into `off`. The prototype must be compatible
//! with the object's declaration (btf.CheckTypeCompatibility). A weak kfunc
//! the kernel lacks becomes a call of the poison helper; a missing strong
//! one is ErrNotSupported.

use std::os::fd::{AsRawFd, OwnedFd};

use crate::asm::Instruction;
use crate::btf_scan::{self, Blob, Graph};
use crate::err;
use crate::error::{Error, Result};
use crate::spec::ProgramSpec;
use crate::sys;

/// cilium's kfuncCallPoisonBase: the helper a missing weak kfunc becomes.
pub const KFUNC_CALL_POISON: i32 = 0xdedc0de;

/// vmlinux BTF and the loaded modules' BTF, read once per collection load
/// (cilium's btf.Cache).
#[derive(Default)]
pub(crate) struct KernelBtf {
    loaded: bool,
    vmlinux: Option<Vec<u8>>,
    modules: Vec<(String, OwnedFd, Vec<u8>)>,
}

impl KernelBtf {
    fn ensure(&mut self) -> Result<()> {
        if self.loaded {
            return Ok(());
        }
        self.loaded = true;
        // A kernel without BTF: every kfunc is "not found" (weak ones are
        // poisoned), as cilium does.
        self.vmlinux = std::fs::read("/sys/kernel/btf/vmlinux").ok();
        if self.vmlinux.is_none() {
            return Ok(());
        }
        for (name, fd) in sys::module_btfs().map_err(|e| e.context("find target in modules: iterate modules"))? {
            let data = std::fs::read(format!("/sys/kernel/btf/{name}"))
                .map_err(|e| Error::from(e).context(format!("find target in modules: parse types for module {name}")))?;
            self.modules.push((name, fd, data));
        }
        Ok(())
    }
}

/// Resolves the kfunc calls in `insns` (a copy of `spec`'s instructions)
/// and returns the fd_array (empty when no module is involved).
pub(crate) fn fixup_kfuncs(spec: &ProgramSpec, insns: &mut [Instruction], object_btf: Option<&[u8]>, kernel: &mut KernelBtf) -> Result<Vec<i32>> {
    if !insns.iter().any(Instruction::is_kfunc_call) {
        return Ok(Vec::new());
    }
    kernel.ensure()?;
    let object_blob = match object_btf {
        Some(data) => Some(Blob::parse(data)?),
        None => None,
    };
    let vmlinux_blob = match &kernel.vmlinux {
        Some(data) => Some(Blob::parse(data)?),
        None => None,
    };
    let module_blobs: Vec<Blob<'_>> = kernel.modules.iter().map(|(_, _, data)| Blob::parse(data)).collect::<Result<_>>()?;
    let mut handles: Vec<i32> = Vec::new();
    for i in 0..insns.len() {
        if !insns[i].is_kfunc_call() {
            continue;
        }
        let ext = spec.kfunc(i).ok_or_else(|| err!("kfunc call #{i} has no extern symbol"))?.clone();
        // findTargetInKernel: vmlinux first, then modules in load order.
        let mut target: Option<(Graph<'_>, u32, Option<i32>)> = None;
        if let Some(vmlinux) = &vmlinux_blob {
            let graph = Graph::standalone(vmlinux);
            if let Some(id) = graph.find_func(&ext.name) {
                target = Some((graph, id, None));
            } else {
                for (index, module) in module_blobs.iter().enumerate() {
                    let graph = Graph { base: vmlinux, split: Some(module) };
                    if let Some(id) = graph.find_func(&ext.name) {
                        target = Some((graph, id, Some(kernel.modules[index].1.as_raw_fd())));
                        break;
                    }
                }
            }
        }
        let Some((graph, id, module_fd)) = target else {
            if ext.weak {
                insns[i] = Instruction::call(KFUNC_CALL_POISON);
                continue;
            }
            return Err(Error::NotSupported(format!("kfunc {:?}", ext.name)));
        };
        let index = match module_fd {
            Some(fd) => {
                if handles.len() == i16::MAX as usize {
                    return Err(err!("can't add more than {} module FDs to fdArray", i16::MAX));
                }
                handles.push(fd);
                handles.len() as i16
            }
            None => 0,
        };
        if let Some(object) = &object_blob {
            let local = Graph::standalone(object);
            if let (Some(local_func), Some(target_proto)) = (btf_scan::object_func(object, &ext.name), btf_scan::func_proto(&graph, id)) {
                if let Some(local_proto) = btf_scan::func_proto(&local, local_func) {
                    if let Err(e) = btf_scan::types_compatible(&local, local_proto, &graph, target_proto, 0) {
                        return Err(err!("kfunc {:?}: {e}", ext.name));
                    }
                }
            }
        }
        insns[i].imm = id as i32;
        insns[i].off = index;
    }
    if handles.is_empty() {
        return Ok(Vec::new());
    }
    let mut fd_array = vec![0i32];
    fd_array.extend(handles);
    Ok(fd_array)
}
