//! Loading a collection: what cilium/ebpf's LoadCollectionSpec plus
//! NewCollectionWithOptions do for Veer's objects, with Veer's own steps
//! (load-time settings, coarse clock, map sizing, replacement maps) at the
//! points the Go daemon applies them.
//!
//! Order: parse (aya-obj), set the settings in `.rodata`, size the maps,
//! create the maps or take the replacements (checked like
//! MapSpec.Compatible), load the object's BTF, relocate maps and calls,
//! fold the settings and switch the clock in each linked program, load the
//! programs.

use std::collections::{BTreeMap, HashMap};
use std::ffi::CString;
use std::io;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};

use aya_obj::generated::bpf_insn;
use aya_obj::{EbpfSectionKind, Object};

use crate::capacity::{self, MapCapacities};
use crate::elf::{self, PreparedElf, ProgramKind};
use crate::err;
use crate::error::{Context, Result};
use crate::fold;
use crate::sys;

/// An open map with what the kernel reports about it.
#[derive(Debug)]
pub struct MapHandle {
    pub name: String,
    pub fd: OwnedFd,
    pub map_type: u32,
    pub key_size: u32,
    pub value_size: u32,
    pub max_entries: u32,
    pub flags: u32,
    pub id: u32,
    /// The map came from the caller (a replacement), not from MAP_CREATE.
    pub adopted: bool,
}

impl MapHandle {
    pub fn from_fd(name: &str, fd: OwnedFd) -> io::Result<MapHandle> {
        let info = sys::map_info(fd.as_raw_fd())?;
        Ok(MapHandle {
            name: name.to_string(),
            fd,
            map_type: info.type_,
            key_size: info.key_size,
            value_size: info.value_size,
            max_entries: info.max_entries,
            flags: info.map_flags,
            id: info.id,
            adopted: false,
        })
    }

    /// ebpf.LoadPinnedMap(path, nil).
    pub fn open_pinned(name: &str, path: &str) -> io::Result<MapHandle> {
        MapHandle::from_fd(name, sys::obj_get(path)?)
    }

    pub fn raw(&self) -> RawFd {
        self.fd.as_raw_fd()
    }

    /// Map.Clone: a second fd for the same map.
    pub fn try_clone(&self) -> io::Result<MapHandle> {
        Ok(MapHandle {
            name: self.name.clone(),
            fd: self.fd.try_clone()?,
            map_type: self.map_type,
            key_size: self.key_size,
            value_size: self.value_size,
            max_entries: self.max_entries,
            flags: self.flags,
            id: self.id,
            adopted: self.adopted,
        })
    }

    pub fn keys(&self) -> io::Result<Vec<Vec<u8>>> {
        sys::map_keys(self.raw(), self.key_size as usize)
    }

    pub fn put_u32(&self, key: u32, value: u32) -> io::Result<()> {
        sys::map_update(self.raw(), &key.to_ne_bytes(), &value.to_ne_bytes(), 0)
    }

    pub fn pin(&self, path: &str) -> io::Result<()> {
        sys::obj_pin(self.raw(), path)
    }
}

/// What the object asks of a map (cilium's MapSpec), after sizing.
#[derive(Clone, Debug)]
pub struct MapSpec {
    pub name: String,
    pub map_type: u32,
    pub key_size: u32,
    pub value_size: u32,
    pub max_entries: u32,
    pub flags: u32,
    pub data_section: bool,
}

/// A parsed object with Veer's settings applied: cilium's CollectionSpec.
pub struct ObjectSpec {
    pub elf: PreparedElf,
    pub obj: Object,
    /// The traffic stats setting's offset in `.rodata`, and its value, once set.
    setting: Option<(usize, u32, i64)>,
}

impl ObjectSpec {
    pub fn parse(bytes: &[u8]) -> Result<ObjectSpec> {
        let elf = elf::prepare(bytes)?;
        let obj = Object::parse(&elf.bytes).map_err(|e| err!("parse eBPF object: {e} ({e:?})"))?;
        Ok(ObjectSpec { elf, obj, setting: None })
    }

    pub fn has_setting(&self, name: &str) -> bool {
        self.elf.symbols.contains_key(name)
    }

    /// setKernelLoadSettings: writes forward_load_traffic_stats into `.rodata`
    /// and remembers it for folding.
    pub fn set_traffic_stats(&mut self, enabled: bool) -> Result<()> {
        let name = fold::TRAFFIC_STATS_VARIABLE;
        let symbol = self
            .elf
            .symbols
            .get(name)
            .ok_or_else(|| err!("eBPF object has no {name} setting"))?
            .clone();
        if !symbol.section_name.starts_with(".rodata") {
            return Err(err!("eBPF setting {name} is not read-only, so the verifier would keep both paths"));
        }
        let value: u32 = enabled as u32;
        let bytes = value.to_le_bytes();
        let mut globals = hashbrown::HashMap::new();
        globals.insert(name, (&bytes[..], true));
        self.obj.patch_map_data(globals).map_err(|e| err!("set eBPF setting {name}: {e}"))?;
        self.setting = Some((symbol.section_index, symbol.offset as u32, value as i64));
        Ok(())
    }

    /// The maps as the object declares them now (cilium's spec.Maps).
    pub fn map_specs(&self) -> BTreeMap<String, MapSpec> {
        self.obj
            .maps
            .iter()
            .map(|(name, map)| {
                let data_section = matches!(
                    map.section_kind(),
                    EbpfSectionKind::Data | EbpfSectionKind::Rodata | EbpfSectionKind::Bss
                );
                (
                    name.clone(),
                    MapSpec {
                        name: name.clone(),
                        map_type: map.map_type(),
                        key_size: map.key_size(),
                        value_size: map.value_size(),
                        max_entries: map.max_entries(),
                        flags: map.map_flags(),
                        data_section,
                    },
                )
            })
            .collect()
    }

    /// applyKernelMapCapacitiesWithOccupancy with decided capacities.
    pub fn apply_capacities(&mut self, capacities: MapCapacities, include_nat: bool) -> Result<()> {
        let mut sizes: HashMap<String, u32> = self.obj.maps.iter().map(|(n, m)| (n.clone(), m.max_entries())).collect();
        capacity::apply(&mut sizes, capacities, include_nat)?;
        for (name, size) in sizes {
            if let Some(map) = self.obj.maps.get_mut(&name) {
                map.set_max_entries(size);
            }
        }
        Ok(())
    }

    /// Sets one map's max_entries (kernelCollectionSpecWithReplacementMapCapacities).
    pub fn set_max_entries(&mut self, name: &str, max_entries: u32) -> Result<()> {
        let map = self.obj.maps.get_mut(name).ok_or_else(|| err!("map {name:?} is preserved but missing from current object"))?;
        map.set_max_entries(max_entries);
        Ok(())
    }

    pub fn program_names(&self) -> Vec<String> {
        let mut names: Vec<String> = self.obj.programs.keys().cloned().collect();
        names.sort();
        names
    }
}

/// Per-load options (cilium's CollectionOptions plus Veer's clock switch).
#[derive(Clone, Debug)]
pub struct LoadOptions {
    /// useKernelCoarseClock, applied when the kernel has the helper.
    pub coarse_clock: bool,
    /// 0, or sys::BPF_LOG_STATS to keep the `processed N insns` line.
    pub log_level: u32,
    pub log_size: u32,
    /// foldKernelLoadSettings; off only to measure what folding saves.
    pub fold_settings: bool,
}

impl Default for LoadOptions {
    fn default() -> Self {
        // kernelVerifierLogSize
        LoadOptions { coarse_clock: false, log_level: 0, log_size: 4 * 1024 * 1024, fold_settings: true }
    }
}

/// A loaded program and what the kernel reports about it.
#[derive(Debug)]
pub struct LoadedProgram {
    pub name: String,
    pub section: String,
    pub kind: ProgramKind,
    pub fd: OwnedFd,
    /// Raw instructions handed to the kernel.
    pub insns: usize,
    pub folded: usize,
    pub coarse_calls: usize,
    pub log: String,
    /// `processed N insns` from a stats log.
    pub processed: Option<u64>,
    pub id: u32,
    /// Instructions after the verifier (xlated_prog_len / 8).
    pub xlated_insns: u32,
    /// bpf_prog_info.verified_insns (5.16+, else 0).
    pub verified_insns: u32,
    pub map_ids: Vec<u32>,
    /// The kernel's program tag (a hash of the instructions with map fds zeroed).
    pub tag: [u8; 8],
}

impl LoadedProgram {
    pub fn raw(&self) -> RawFd {
        self.fd.as_raw_fd()
    }
}

/// A loaded collection (cilium's Collection).
pub struct Collection {
    pub maps: BTreeMap<String, MapHandle>,
    pub programs: BTreeMap<String, LoadedProgram>,
    pub btf_fd: Option<OwnedFd>,
    pub folded: usize,
    pub coarse_calls: usize,
}

impl Collection {
    pub fn map(&self, name: &str) -> Result<&MapHandle> {
        self.maps.get(name).ok_or_else(|| err!("collection has no map {name:?}"))
    }

    pub fn program(&self, name: &str) -> Result<&LoadedProgram> {
        self.programs.get(name).ok_or_else(|| err!("collection has no program {name:?}"))
    }
}

/// MapSpec.Compatible: a replacement must match the spec exactly, flags
/// included (devmaps may add BPF_F_RDONLY_PROG).
fn compatible(spec: &MapSpec, flags: u32, map: &MapHandle) -> Result<()> {
    let mut diffs = Vec::new();
    if map.map_type != spec.map_type {
        diffs.push(format!("Type: {} changed to {}", map.map_type, spec.map_type));
    }
    if map.key_size != spec.key_size {
        diffs.push(format!("KeySize: {} changed to {}", map.key_size, spec.key_size));
    }
    if map.value_size != spec.value_size {
        diffs.push(format!("ValueSize: {} changed to {}", map.value_size, spec.value_size));
    }
    if map.max_entries != spec.max_entries {
        diffs.push(format!("MaxEntries: {} changed to {}", map.max_entries, spec.max_entries));
    }
    let mut want = flags;
    if spec.map_type == sys::BPF_MAP_TYPE_DEVMAP || spec.map_type == sys::BPF_MAP_TYPE_DEVMAP_HASH {
        want |= map.flags & sys::BPF_F_RDONLY_PROG;
    }
    if map.flags != want {
        diffs.push(format!("Flags: {} changed to {}", map.flags, want));
    }
    if diffs.is_empty() {
        Ok(())
    } else {
        Err(err!("{}: map spec is incompatible with existing map", diffs.join(", ")))
    }
}

fn encode<T>(items: &[T]) -> Vec<u8> {
    let size = std::mem::size_of_val(items);
    // SAFETY: bpf_func_info and bpf_line_info are plain data.
    unsafe { std::slice::from_raw_parts(items.as_ptr() as *const u8, size) }.to_vec()
}

/// NewCollectionWithOptions(spec, {MapReplacements: replacements}).
pub fn load(mut spec: ObjectSpec, replacements: &HashMap<String, MapHandle>, opts: &LoadOptions) -> Result<Collection> {
    let features = *sys::features();
    for name in replacements.keys() {
        if !spec.obj.maps.contains_key(name) {
            return Err(err!("replacement map {name} not found in CollectionSpec"));
        }
    }

    // Maps first: programs need their fds.
    let specs = spec.map_specs();
    let mut maps: BTreeMap<String, MapHandle> = BTreeMap::new();
    for (name, map_spec) in &specs {
        let mut flags = map_spec.flags;
        if map_spec.data_section && features.mmapable_maps {
            flags |= sys::BPF_F_MMAPABLE;
        }
        if let Some(replacement) = replacements.get(name) {
            compatible(map_spec, flags, replacement).with_context(|| format!("using replacement map {name}"))?;
            let mut handle = replacement.try_clone().with_context(|| format!("clone replacement map {name}"))?;
            handle.adopted = true;
            maps.insert(name.clone(), handle);
            continue;
        }
        let fd = sys::map_create(&sys::MapCreate {
            map_type: map_spec.map_type,
            key_size: map_spec.key_size,
            value_size: map_spec.value_size,
            max_entries: map_spec.max_entries,
            map_flags: flags,
            name: elf::kernel_object_name(name),
        })
        .with_context(|| {
            format!(
                "map {name}: map create (type={} key={} value={} max_entries={} flags={flags:#x})",
                map_spec.map_type, map_spec.key_size, map_spec.value_size, map_spec.max_entries
            )
        })?;
        let handle = MapHandle::from_fd(name, fd).with_context(|| format!("map {name}: info"))?;
        if map_spec.data_section {
            // Map.finalize: contents, then freeze constant sections, before
            // any program is verified.
            let data = spec.obj.maps[name].data().to_vec();
            sys::map_update(handle.raw(), &0u32.to_ne_bytes(), &data, 0).with_context(|| format!("finalizing map {name}: put"))?;
            if name.starts_with(".rodata") {
                sys::map_freeze(handle.raw()).with_context(|| format!("finalizing map {name}: freeze"))?;
            }
        }
        maps.insert(name.clone(), handle);
    }

    // The object's BTF, fixed up for this kernel, for func and line info.
    let btf_fd = match spec.obj.fixup_and_sanitize_btf(&features.btf_features()).map_err(|e| err!("fix up BTF: {e}"))? {
        Some(btf) => {
            let bytes = btf.to_bytes();
            Some(sys::btf_load(&bytes).map_err(|e| err!("load BTF: {} ({} bytes)\n{}", e.error, bytes.len(), tail(&e.log, 20)))?)
        }
        None => None,
    };

    if spec.elf.has_core_relocations {
        let data = std::fs::read("/sys/kernel/btf/vmlinux").context("read kernel BTF for CO-RE relocations")?;
        let target = aya_obj::btf::Btf::parse(&data, object::Endianness::Little).map_err(|e| err!("parse kernel BTF: {e}"))?;
        spec.obj.relocate_btf(&target).map_err(|e| err!("apply CO-RE relocations: {e}"))?;
    }

    mark_kfunc_calls(&mut spec)?;
    let text_sections: hashbrown::HashSet<usize> = spec.obj.functions.keys().map(|(section, _)| *section).collect();
    let obj_maps: Vec<(String, RawFd, aya_obj::Map)> =
        spec.obj.maps.iter().map(|(name, map)| (name.clone(), maps[name].raw(), map.clone())).collect();
    spec.obj
        .relocate_maps(obj_maps.iter().map(|(name, fd, map)| (name.as_str(), *fd, map)), &text_sections)
        .map_err(|e| err!("relocate maps: {e} ({e:?})"))?;
    spec.obj.relocate_calls(&text_sections).map_err(|e| err!("relocate calls: {e} ({e:?})"))?;

    let setting = match spec.setting {
        Some((section_index, offset, value)) => {
            let rodata = spec
                .obj
                .maps
                .iter()
                .find(|(_, m)| m.section_index() == section_index)
                .map(|(name, _)| maps[name].raw())
                .ok_or_else(|| err!("no map for the section of {}", fold::TRAFFIC_STATS_VARIABLE))?;
            Some((rodata, offset, value))
        }
        None => None,
    };
    let coarse = opts.coarse_clock && features.ktime_get_coarse_ns;
    let mut kernel_btf: Option<KernelBtf> = None;

    let mut programs = BTreeMap::new();
    let mut folded_total = 0;
    let mut coarse_total = 0;
    for name in spec.program_names() {
        let program = &spec.obj.programs[&name];
        let section = spec.elf.section_names.get(&program.section_index).cloned().unwrap_or_default();
        let kind = elf::program_kind(&section).ok_or_else(|| err!("program {name}: section {section:?} has no program type"))?;
        let function = spec
            .obj
            .functions
            .get(&program.function_key())
            .ok_or_else(|| err!("program {name}: no linked function"))?;
        let mut insns: Vec<bpf_insn> = function.instructions.clone();
        let folded = match setting {
            Some((fd, offset, value)) if opts.fold_settings => fold::fold_setting(&mut insns, fd, offset, value),
            _ => 0,
        };
        let coarse_calls = if coarse { fold::use_coarse_clock(&mut insns) } else { 0 };
        let fd_array = resolve_kfunc_calls(&mut insns, &spec.elf.kfunc_sites, &mut kernel_btf)
            .with_context(|| format!("program {name}: fixing up kfuncs"))?;
        folded_total += folded;
        coarse_total += coarse_calls;
        let func_info = encode(&function.func_info.func_info);
        let line_info = encode(&function.line_info.line_info);
        let license = CString::new(program.license.as_bytes()).map_err(|e| err!("program {name}: license: {e}"))?;
        let loaded = sys::prog_load(&sys::ProgLoad {
            prog_type: kind.prog_type,
            expected_attach_type: kind.expected_attach_type,
            name: elf::kernel_object_name(&name),
            license: &license,
            insns: &insns,
            btf_fd: btf_fd.as_ref().map(|fd| fd.as_raw_fd()),
            func_info: &func_info,
            line_info: &line_info,
            fd_array: &fd_array,
            log_level: opts.log_level,
            log_size: opts.log_size,
        });
        let (fd, log) = match loaded {
            Ok(loaded) => loaded,
            Err(failure) => {
                return Err(err!(
                    "program {name}: load program: {} ({} insns)\nverifier log tail:\n{}",
                    failure.error,
                    insns.len(),
                    tail(&failure.log, 40)
                ))
            }
        };
        let (info, map_ids) = sys::prog_info(fd.as_raw_fd()).with_context(|| format!("program {name}: info"))?;
        programs.insert(
            name.clone(),
            LoadedProgram {
                name: name.clone(),
                section,
                kind,
                fd,
                insns: insns.len(),
                folded,
                coarse_calls,
                processed: sys::verifier_processed(&log),
                log,
                id: info.id,
                xlated_insns: info.xlated_prog_len / 8,
                verified_insns: info.verified_insns,
                map_ids,
                tag: info.tag,
            },
        );
    }

    Ok(Collection { maps, programs, btf_fd, folded: folded_total, coarse_calls: coarse_total })
}

const BPF_PSEUDO_CALL: u8 = 1;
const BPF_PSEUDO_KFUNC_CALL: u8 = 2;
/// Marks a kfunc call between relocation and resolution: imm = base + site.
const KFUNC_SITE_BASE: i32 = i32::MIN;
/// cilium's kfuncCallPoisonBase: the helper a missing weak kfunc becomes.
const KFUNC_CALL_POISON: i32 = 0xdedc0de;

/// Turns the extern kfunc calls into BPF_PSEUDO_KFUNC_CALL before aya-obj
/// links calls (it would treat them as local calls), keeping the site index
/// in imm, as cilium's ELF reader sets PseudoKfuncCall.
fn mark_kfunc_calls(spec: &mut ObjectSpec) -> Result<()> {
    for (index, site) in spec.elf.kfunc_sites.iter().enumerate() {
        let function = spec
            .obj
            .functions
            .values_mut()
            .find(|f| {
                f.section_index.0 == site.section_index
                    && (f.section_offset as u64) <= site.offset
                    && site.offset < (f.section_offset + f.instructions.len() * 8) as u64
            })
            .ok_or_else(|| err!("kfunc {}: no function holds its call", site.name))?;
        let at = (site.offset as usize - function.section_offset) / 8;
        let ins = &mut function.instructions[at];
        if ins.code != 0x85 || ins.src_reg() != BPF_PSEUDO_CALL {
            return Err(err!("kfunc {}: not a call (code {:#x} src {})", site.name, ins.code, ins.src_reg()));
        }
        ins.set_src_reg(BPF_PSEUDO_KFUNC_CALL);
        ins.imm = KFUNC_SITE_BASE + index as i32;
    }
    Ok(())
}

/// vmlinux BTF and the loaded modules' BTF, read once per load.
struct KernelBtf {
    vmlinux: Vec<u8>,
    modules: Vec<(String, OwnedFd, Vec<u8>)>,
}

impl KernelBtf {
    fn read() -> Result<KernelBtf> {
        let vmlinux = std::fs::read("/sys/kernel/btf/vmlinux").context("read kernel BTF")?;
        let mut modules = Vec::new();
        for (name, fd) in sys::module_btfs().context("iterate module BTF")? {
            let data = std::fs::read(format!("/sys/kernel/btf/{name}")).with_context(|| format!("read BTF of module {name}"))?;
            modules.push((name, fd, data));
        }
        Ok(KernelBtf { vmlinux, modules })
    }
}

/// fixupKfuncs: each kfunc call gets the BTF ID of the kernel's FUNC of that
/// name, looked up in vmlinux, then in modules in load order; a module's
/// BTF fd goes into the program's fd_array and its index into `off`. A weak
/// kfunc the kernel lacks becomes a call of the poison helper; a missing
/// strong one fails the load. Returns the fd_array.
fn resolve_kfunc_calls(insns: &mut [bpf_insn], sites: &[elf::KfuncSite], kernel: &mut Option<KernelBtf>) -> Result<Vec<i32>> {
    let mut fd_array: Vec<i32> = Vec::new();
    for ins in insns.iter_mut() {
        if ins.code != 0x85 || ins.src_reg() != BPF_PSEUDO_KFUNC_CALL {
            continue;
        }
        let index = ins.imm.wrapping_sub(KFUNC_SITE_BASE) as usize;
        let site = sites.get(index).ok_or_else(|| err!("kfunc call with unknown site {index}"))?;
        if kernel.is_none() {
            *kernel = Some(KernelBtf::read()?);
        }
        let btf = kernel.as_ref().unwrap();
        let vmlinux = crate::btf_scan::Blob::parse(&btf.vmlinux)?;
        let mut found = crate::btf_scan::find_func(&vmlinux, &site.name).map(|id| (id, None));
        if found.is_none() {
            for (_, fd, data) in &btf.modules {
                let module = crate::btf_scan::Blob::parse(data)?;
                if let Some(id) = crate::btf_scan::find_func_split(&vmlinux, &module, &site.name) {
                    found = Some((id, Some(fd.as_raw_fd())));
                    break;
                }
            }
        }
        match found {
            Some((id, module)) => {
                ins.imm = id as i32;
                ins.off = match module {
                    Some(fd) => {
                        if fd_array.is_empty() {
                            fd_array.push(0);
                        }
                        fd_array.push(fd);
                        (fd_array.len() - 1) as i16
                    }
                    None => 0,
                };
            }
            None if site.weak => {
                ins.set_src_reg(0);
                ins.imm = KFUNC_CALL_POISON;
                ins.off = 0;
            }
            None => return Err(err!("kfunc {:?}: not supported (not in vmlinux or any module BTF)", site.name)),
        }
    }
    Ok(fd_array)
}

/// The last `lines` lines of a log.
pub fn tail(log: &str, lines: usize) -> String {
    let all: Vec<&str> = log.lines().collect();
    all[all.len().saturating_sub(lines)..].join("\n")
}
