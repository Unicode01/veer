//! `ebpf.CollectionSpec`, `MapSpec`, `ProgramSpec` and `VariableSpec`.
//!
//! Like cilium/ebpf, a spec is parsed once and its programs are linked when
//! it is parsed (cilium's flattenPrograms): each [`ProgramSpec`] holds its
//! instructions with the BPF-to-BPF callees appended, so the Go code's
//! rewrites (setting folds, the coarse clock) work on the spec before load
//! and report the same counts. aya-obj does the parsing and linking; map
//! references are relocated to placeholders (`MAP_REF_BASE + index`) that
//! [`ProgramSpec::map_reference`] resolves to the map name and the loader
//! replaces with real fds, so any map, including a replacement, can stand
//! in for any name. Extern kfunc calls keep their ELF symbol (the aya-obj
//! patch) until the loader resolves them against the kernel's BTF.
//!
//! Everything here is plain data and builds on any host.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use aya_obj::{EbpfSectionKind, Object};

use crate::asm::Instruction;
use crate::elf::{self, ElfInfo};
use crate::err;
use crate::error::{Error, Result};
use crate::fold;
use crate::types::{AttachType, MapType, PinType, ProgramType};

/// Map placeholders in spec instructions are `MAP_REF_BASE + index`; never
/// a valid fd.
pub const MAP_REF_BASE: i32 = 0x4000_0000;

/// What the kernel needs to describe a map: MapSpec.Compatible compares
/// these (cilium compares the fields of `*ebpf.Map`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct MapDescriptor {
    pub map_type: MapType,
    pub key_size: u32,
    pub value_size: u32,
    pub max_entries: u32,
    pub flags: u32,
}

/// The section a map comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MapSection {
    /// Legacy `SEC("maps")` definitions.
    Maps,
    /// BTF-defined `SEC(".maps")`.
    BtfMaps,
    Data,
    Rodata,
    Bss,
}

/// ebpf.MapSpec.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MapSpec {
    pub name: String,
    pub map_type: MapType,
    pub key_size: u32,
    pub value_size: u32,
    pub max_entries: u32,
    pub flags: u32,
    pub pinning: PinType,
    /// The initial value of a data section (`Contents[0]`, key 0); None for
    /// other maps.
    pub contents: Option<Vec<u8>>,
    pub section: MapSection,
}

impl MapSpec {
    pub fn descriptor(&self) -> MapDescriptor {
        MapDescriptor {
            map_type: self.map_type,
            key_size: self.key_size,
            value_size: self.value_size,
            max_entries: self.max_entries,
            flags: self.flags,
        }
    }

    /// isDataSection: `.data*`, `.rodata*`, `.bss*` (and `.kconfig`).
    pub fn is_data_section(&self) -> bool {
        matches!(self.section, MapSection::Data | MapSection::Rodata | MapSection::Bss)
    }

    /// isConstantDataSection: frozen after its contents are written.
    pub fn is_constant_data_section(&self) -> bool {
        self.name.starts_with(".rodata")
    }

    /// MapSpec.Compatible: an existing map may stand in for this spec when
    /// type, key and value size, max_entries and flags are equal (devmaps
    /// may add BPF_F_RDONLY_PROG). Error wraps ErrMapIncompatible.
    pub fn compatible(&self, existing: &MapDescriptor) -> Result<()> {
        let mut diffs = Vec::new();
        if existing.map_type != self.map_type {
            diffs.push(format!("Type: {} changed to {}", existing.map_type, self.map_type));
        }
        if existing.key_size != self.key_size {
            diffs.push(format!("KeySize: {} changed to {}", existing.key_size, self.key_size));
        }
        if existing.value_size != self.value_size {
            diffs.push(format!("ValueSize: {} changed to {}", existing.value_size, self.value_size));
        }
        if existing.max_entries != self.max_entries {
            diffs.push(format!("MaxEntries: {} changed to {}", existing.max_entries, self.max_entries));
        }
        let mut flags = self.flags;
        if self.map_type == MapType::DEV_MAP || self.map_type == MapType::DEV_MAP_HASH {
            flags |= existing.flags & BPF_F_RDONLY_PROG;
        }
        if existing.flags != flags {
            diffs.push(format!("Flags: {} changed to {}", existing.flags, flags));
        }
        if diffs.is_empty() {
            Ok(())
        } else {
            Err(Error::MapIncompatible(diffs.join(", ")))
        }
    }
}

/// BPF_F_RDONLY_PROG
pub const BPF_F_RDONLY_PROG: u32 = 1 << 7;
/// BPF_F_MMAPABLE
pub const BPF_F_MMAPABLE: u32 = 1 << 10;
/// BPF_F_NO_PREALLOC
pub const BPF_F_NO_PREALLOC: u32 = 1;

/// One `struct bpf_func_info`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct FuncInfo {
    pub insn_off: u32,
    pub type_id: u32,
}

/// One `struct bpf_line_info`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct LineInfo {
    pub insn_off: u32,
    pub file_name_off: u32,
    pub line_off: u32,
    pub line_col: u32,
}

/// An extern symbol a program calls (a `__ksym` kfunc).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExternSymbol {
    pub name: String,
    pub weak: bool,
}

/// What the instructions of a collection's programs refer to.
#[derive(Debug, Default)]
pub(crate) struct References {
    /// Placeholder index to map name.
    pub maps: Vec<String>,
    /// ELF symbol index to extern symbol.
    pub externs: HashMap<usize, ExternSymbol>,
}

/// ebpf.ProgramSpec.
#[derive(Clone, Debug)]
pub struct ProgramSpec {
    pub name: String,
    pub section_name: String,
    pub program_type: ProgramType,
    pub attach_type: AttachType,
    /// BPF_F_SLEEPABLE / BPF_F_XDP_HAS_FRAGS from the section.
    pub flags: u32,
    pub license: String,
    pub kernel_version: u32,
    /// The linked instructions (callees appended), map references as
    /// placeholders.
    pub instructions: Vec<Instruction>,
    pub func_info: Vec<FuncInfo>,
    pub line_info: Vec<LineInfo>,
    pub(crate) refs: Arc<References>,
}

impl ProgramSpec {
    /// A program from raw instructions without map references, like an
    /// `ebpf.ProgramSpec` literal (kernelcap's probe programs).
    pub fn new(name: &str, program_type: ProgramType, attach_type: AttachType, instructions: Vec<Instruction>, license: &str) -> ProgramSpec {
        ProgramSpec {
            name: name.to_string(),
            section_name: String::new(),
            program_type,
            attach_type,
            flags: 0,
            license: license.to_string(),
            kernel_version: 0,
            instructions,
            func_info: Vec::new(),
            line_info: Vec::new(),
            refs: Arc::new(References::default()),
        }
    }

    /// The map an instruction refers to (`ins.Reference()`), for an
    /// `LD_IMM64` of a map fd or value.
    pub fn map_reference(&self, index: usize) -> Option<&str> {
        let ins = self.instructions.get(index)?;
        if !ins.is_load_from_map() {
            return None;
        }
        map_ref_name(&self.refs, ins.imm)
    }

    /// The placeholder of a map in this program's instructions.
    pub fn map_placeholder(&self, map: &str) -> Option<i32> {
        self.refs.maps.iter().position(|name| name == map).map(|i| MAP_REF_BASE + i as i32)
    }

    /// The extern a kfunc call refers to (cilium's kfunc metadata).
    pub fn kfunc(&self, index: usize) -> Option<&ExternSymbol> {
        let ins = self.instructions.get(index)?;
        if !ins.is_kfunc_call() {
            return None;
        }
        self.refs.externs.get(&(ins.imm as usize))
    }

    /// len(ProgramSpec.Instructions) in cilium: an `LD_IMM64` counts once.
    pub fn instruction_count(&self) -> usize {
        let mut count = 0;
        let mut i = 0;
        while i < self.instructions.len() {
            i += if self.instructions[i].is_ld_imm64() { 2 } else { 1 };
            count += 1;
        }
        count
    }

    /// The maps the program refers to, sorted and deduplicated.
    pub fn map_references(&self) -> Vec<String> {
        let mut names: Vec<String> = (0..self.instructions.len())
            .filter_map(|i| self.map_reference(i).map(str::to_string))
            .collect();
        names.sort();
        names.dedup();
        names
    }
}

pub(crate) fn map_ref_name(refs: &References, imm: i32) -> Option<&str> {
    let index = imm.checked_sub(MAP_REF_BASE)?;
    if index < 0 {
        return None;
    }
    refs.maps.get(index as usize).map(String::as_str)
}

/// ebpf.VariableSpec: a global in a data section.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VariableSpec {
    pub name: String,
    /// The data section map holding it (`.rodata`, `.data`, ...).
    pub section_name: String,
    pub offset: u32,
    pub size: u32,
}

impl VariableSpec {
    /// VariableSpec.Constant: in a read-only section.
    pub fn constant(&self) -> bool {
        self.section_name.starts_with(".rodata")
    }
}

/// The object's BTF, kept for loading: aya-obj fixes it up per kernel.
#[derive(Debug)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) struct ObjectBtf {
    /// The parsed object with its functions, programs and maps dropped
    /// (fixup_and_sanitize_btf needs only its BTF and section data).
    pub object: Object,
    /// The `.BTF` section as it is in the ELF.
    pub raw: Vec<u8>,
}

/// ebpf.CollectionSpec.
#[derive(Clone, Debug)]
pub struct CollectionSpec {
    pub maps: BTreeMap<String, MapSpec>,
    pub programs: BTreeMap<String, ProgramSpec>,
    pub variables: BTreeMap<String, VariableSpec>,
    pub(crate) btf: Option<Arc<ObjectBtf>>,
    pub(crate) refs: Arc<References>,
    /// localizePluginObjectContextFunctions was applied (see
    /// [`CollectionSpec::localize_context_functions`]).
    pub(crate) localized_functions: Vec<u32>,
}

fn map_section(kind: EbpfSectionKind) -> MapSection {
    match kind {
        EbpfSectionKind::Data => MapSection::Data,
        EbpfSectionKind::Rodata => MapSection::Rodata,
        EbpfSectionKind::Bss => MapSection::Bss,
        EbpfSectionKind::BtfMaps => MapSection::BtfMaps,
        _ => MapSection::Maps,
    }
}

#[cfg(test)]
impl CollectionSpec {
    /// A collection of these maps alone.
    pub(crate) fn of_maps(maps: impl IntoIterator<Item = MapSpec>) -> CollectionSpec {
        CollectionSpec {
            maps: maps.into_iter().map(|map| (map.name.clone(), map)).collect(),
            programs: BTreeMap::new(),
            variables: BTreeMap::new(),
            btf: None,
            refs: Default::default(),
            localized_functions: Vec::new(),
        }
    }
}

impl CollectionSpec {
    /// ebpf.LoadCollectionSpecFromReader.
    pub fn from_bytes(data: &[u8]) -> Result<CollectionSpec> {
        if !elf::is_aligned(data) {
            return CollectionSpec::from_bytes(elf::AlignedCopy::new(data).as_slice());
        }
        let info: ElfInfo = elf::read(data)?;
        let mut obj = Object::parse(data).map_err(|e| err!("parse eBPF object: {e}"))?;
        let raw_btf = btf_section(data)?;

        // Map placeholders, by name.
        let mut map_names: Vec<String> = obj.maps.keys().cloned().collect();
        map_names.sort();
        let placeholders: Vec<(String, i32, aya_obj::Map)> = map_names
            .iter()
            .enumerate()
            .map(|(i, name)| (name.clone(), MAP_REF_BASE + i as i32, obj.maps[name].clone()))
            .collect();
        if info.has_core_relocations {
            apply_core_relocations(&mut obj)?;
        }
        let text_sections: hashbrown::HashSet<usize> = obj.functions.keys().map(|(section, _)| *section).collect();
        obj.relocate_maps(placeholders.iter().map(|(name, fd, map)| (name.as_str(), *fd, map)), &text_sections)
            .map_err(|e| err!("relocate maps: {}", aya_error_chain(&e)))?;
        obj.relocate_calls(&text_sections).map_err(|e| err!("link programs: {}", aya_error_chain(&e)))?;

        let mut externs = HashMap::new();
        let mut programs: Vec<(String, ProgramSpec)> = Vec::new();
        for (name, program) in &obj.programs {
            let function = obj
                .functions
                .get(&program.function_key())
                .ok_or_else(|| err!("program {name}: no linked function"))?;
            let section_name = info.section_names.get(&program.section_index).cloned().unwrap_or_default();
            let kind = elf::program_kind(&section_name);
            let instructions: Vec<Instruction> = function
                .instructions
                .iter()
                .map(|ins| Instruction {
                    code: ins.code,
                    regs: (ins.src_reg() << 4) | (ins.dst_reg() & 0x0f),
                    off: ins.off,
                    imm: ins.imm,
                })
                .collect();
            for ins in &instructions {
                if ins.is_kfunc_call() {
                    let index = ins.imm as usize;
                    let symbol = info
                        .by_index
                        .get(&index)
                        .ok_or_else(|| err!("program {name}: kfunc call of unknown symbol #{index}"))?;
                    externs.insert(index, ExternSymbol { name: symbol.name.clone(), weak: symbol.weak });
                }
            }
            let func_info = function
                .func_info
                .func_info
                .iter()
                .map(|f| FuncInfo { insn_off: f.insn_off, type_id: f.type_id })
                .collect();
            let line_info = function
                .line_info
                .line_info
                .iter()
                .map(|l| LineInfo {
                    insn_off: l.insn_off,
                    file_name_off: l.file_name_off,
                    line_off: l.line_off,
                    line_col: l.line_col,
                })
                .collect();
            programs.push((
                name.clone(),
                ProgramSpec {
                    name: name.clone(),
                    section_name,
                    program_type: kind.program_type,
                    attach_type: kind.attach_type,
                    flags: kind.flags,
                    license: program.license.to_string_lossy().into_owned(),
                    kernel_version: program.kernel_version.unwrap_or(0),
                    instructions,
                    func_info,
                    line_info,
                    refs: Arc::new(References::default()),
                },
            ));
        }

        let mut maps = BTreeMap::new();
        for name in &map_names {
            let map = &obj.maps[name];
            let section = map_section(map.section_kind());
            let data_section = matches!(section, MapSection::Data | MapSection::Rodata | MapSection::Bss);
            maps.insert(
                name.clone(),
                MapSpec {
                    name: name.clone(),
                    map_type: MapType(map.map_type()),
                    key_size: map.key_size(),
                    value_size: map.value_size(),
                    max_entries: map.max_entries(),
                    flags: map.map_flags(),
                    pinning: match map.pinning() {
                        aya_obj::maps::PinningType::ByName => PinType::BY_NAME,
                        _ => PinType::NONE,
                    },
                    contents: data_section.then(|| map.data().to_vec()),
                    section,
                },
            );
        }

        let mut variables = BTreeMap::new();
        for symbol in info.symbols.values() {
            let Some(map) = maps.get(&symbol.section_name) else { continue };
            if !map.is_data_section() || symbol.size == 0 {
                continue;
            }
            variables.insert(
                symbol.name.clone(),
                VariableSpec {
                    name: symbol.name.clone(),
                    section_name: symbol.section_name.clone(),
                    offset: symbol.offset as u32,
                    size: symbol.size as u32,
                },
            );
        }

        let refs = Arc::new(References { maps: map_names, externs });
        let programs = programs
            .into_iter()
            .map(|(name, mut program)| {
                program.refs = refs.clone();
                (name, program)
            })
            .collect();

        // Keep only what the BTF fixup needs.
        obj.functions.clear();
        obj.programs.clear();
        obj.maps.clear();
        let btf = match raw_btf {
            Some(raw) if obj.btf.is_some() => Some(Arc::new(ObjectBtf { object: obj, raw })),
            _ => None,
        };
        Ok(CollectionSpec {
            maps,
            programs,
            variables,
            btf,
            refs,
            localized_functions: Vec::new(),
        })
    }

    /// ebpf.LoadCollectionSpec(path).
    pub fn from_file(path: &str) -> Result<CollectionSpec> {
        let data = std::fs::read(path).map_err(|e| Error::from(e).context(format!("open {path}")))?;
        CollectionSpec::from_bytes(&data)
    }

    /// CollectionSpec.Copy (a deep copy; Clone does the same).
    pub fn copy(&self) -> CollectionSpec {
        self.clone()
    }

    pub fn map(&self, name: &str) -> Option<&MapSpec> {
        self.maps.get(name)
    }

    pub fn map_mut(&mut self, name: &str) -> Option<&mut MapSpec> {
        self.maps.get_mut(name)
    }

    /// `spec.Maps[name].MaxEntries`, writable (veer_sys::kernelcap's
    /// MapSpecs sizes specs through it).
    pub fn max_entries_mut(&mut self, name: &str) -> Option<&mut u32> {
        self.maps.get_mut(name).map(|m| &mut m.max_entries)
    }

    pub fn program(&self, name: &str) -> Option<&ProgramSpec> {
        self.programs.get(name)
    }

    pub fn variable(&self, name: &str) -> Option<&VariableSpec> {
        self.variables.get(name)
    }

    /// VariableSpec.Set: writes the value into its section's contents.
    pub fn set_variable(&mut self, name: &str, value: &[u8]) -> Result<()> {
        let variable = self.variables.get(name).ok_or_else(|| err!("variable {name} not found"))?.clone();
        if value.len() != variable.size as usize {
            return Err(err!("variable {name}: size mismatch: variable has {} bytes, value has {}", variable.size, value.len()));
        }
        let map = self
            .maps
            .get_mut(&variable.section_name)
            .ok_or_else(|| err!("variable {name}: getting memory for map {}: missing map", variable.section_name))?;
        let contents = map.contents.get_or_insert_with(Vec::new);
        let end = variable.offset as usize + value.len();
        if end > contents.len() {
            return Err(err!("variable {name}: offset {} exceeds section {}", variable.offset, variable.section_name));
        }
        contents[variable.offset as usize..end].copy_from_slice(value);
        Ok(())
    }

    /// The bytes of a variable as the spec holds them now.
    pub fn variable_value(&self, name: &str) -> Option<&[u8]> {
        let variable = self.variables.get(name)?;
        let contents = self.maps.get(&variable.section_name)?.contents.as_ref()?;
        contents.get(variable.offset as usize..(variable.offset + variable.size) as usize)
    }

    /// The map placeholder of `map` in this spec's instructions.
    pub fn map_placeholder(&self, map: &str) -> Option<i32> {
        self.refs.maps.iter().position(|name| name == map).map(|i| MAP_REF_BASE + i as i32)
    }

    /// foldKernelLoadSettings(spec, variable, value) over every program.
    /// Returns the number of reads folded.
    pub fn fold_variable(&mut self, name: &str, value: i64) -> Result<usize> {
        let variable = self.variables.get(name).ok_or_else(|| err!("variable {name} not found"))?.clone();
        let map_ref = self
            .map_placeholder(&variable.section_name)
            .ok_or_else(|| err!("variable {name}: no map for section {}", variable.section_name))?;
        Ok(self
            .programs
            .values_mut()
            .map(|prog| fold::fold_setting(&mut prog.instructions, map_ref, variable.offset, value))
            .sum())
    }

    /// setKernelLoadSettings(spec, settings): sets the load-time settings
    /// and folds their reads. Every object has forward_load_traffic_stats;
    /// forward_load_terminals is set where the object has it (the TC
    /// object) and refused on when it does not. Returns the number of reads
    /// folded.
    pub fn set_kernel_load_settings(&mut self, settings: fold::LoadSettings) -> Result<usize> {
        let mut folded = self.set_load_setting(fold::TRAFFIC_STATS_VARIABLE, settings.traffic_stats)?;
        if self.variables.contains_key(fold::TERMINALS_VARIABLE) || settings.terminals {
            folded += self.set_load_setting(fold::TERMINALS_VARIABLE, settings.terminals)?;
        }
        if self.variables.contains_key(fold::TERMINAL_PACING_VARIABLE) || settings.terminal_pacing {
            folded += self.set_load_setting(fold::TERMINAL_PACING_VARIABLE, settings.terminal_pacing)?;
        }
        if self.variables.contains_key(fold::TCP_LATENCY_VARIABLE) || settings.tcp_latency {
            folded += self.set_load_setting(fold::TCP_LATENCY_VARIABLE, settings.tcp_latency)?;
        }
        if self.variables.contains_key(fold::BRIDGE_KFUNC_VARIABLE) || settings.bridge_kfunc {
            folded += self.set_load_setting(fold::BRIDGE_KFUNC_VARIABLE, settings.bridge_kfunc)?;
        }
        if !settings.bridge_kfunc {
            self.poison_kfunc(fold::BRIDGE_KFUNC);
        }
        Ok(folded)
    }

    /// Turns every call of the kfunc `name` into the poison helper call a
    /// missing weak kfunc becomes, for a call its setting leaves on a path
    /// the verifier never takes: the program then needs no BTF of the kfunc
    /// and holds no reference to the module that has it. Returns the number
    /// of calls changed.
    pub fn poison_kfunc(&mut self, name: &str) -> usize {
        let mut changed = 0;
        for prog in self.programs.values_mut() {
            for i in 0..prog.instructions.len() {
                if prog.instructions[i].is_kfunc_call() && prog.kfunc(i).is_some_and(|ext| ext.name == name) {
                    prog.instructions[i] = Instruction::call(fold::KFUNC_CALL_POISON);
                    changed += 1;
                }
            }
        }
        changed
    }

    /// One load-time setting: written into .rodata and folded.
    fn set_load_setting(&mut self, name: &str, enabled: bool) -> Result<usize> {
        let variable = self.variables.get(name).ok_or_else(|| err!("eBPF object has no {name} setting"))?;
        if !variable.constant() {
            return Err(err!("eBPF setting {name} is not read-only, so the verifier would keep both paths"));
        }
        let value = enabled as u32;
        self.set_variable(name, &value.to_ne_bytes()).map_err(|e| e.context(format!("set eBPF setting {name}")))?;
        self.fold_variable(name, value as i64)
    }

    /// useKernelCoarseClock: every bpf_ktime_get_ns call becomes
    /// bpf_ktime_get_coarse_ns. Returns the number of calls changed.
    pub fn use_coarse_clock(&mut self) -> usize {
        self.programs.values_mut().map(|prog| fold::use_coarse_clock(&mut prog.instructions)).sum()
    }

    /// localizePluginObjectContextFunctions: global subprograms (not the
    /// entry point) whose prototype takes a pointer to `__sk_buff` or
    /// `xdp_md` get static linkage in the BTF the programs load with, so the
    /// verifier checks them in their caller's context. Go does this only
    /// when the kernel has no vmlinux BTF to check them independently.
    /// Returns the number of functions changed.
    pub fn localize_context_functions(&mut self) -> Result<usize> {
        let Some(btf) = self.btf.clone() else { return Ok(0) };
        let blob = crate::btf_scan::Blob::parse(&btf.raw)?;
        let mut changed = Vec::new();
        for program in self.programs.values() {
            for info in &program.func_info {
                if info.insn_off == 0 || changed.contains(&info.type_id) {
                    continue;
                }
                if crate::btf_scan::is_global_context_function(&blob, info.type_id) {
                    changed.push(info.type_id);
                }
            }
        }
        changed.sort();
        let count = changed.len();
        for id in changed {
            if !self.localized_functions.contains(&id) {
                self.localized_functions.push(id);
            }
        }
        Ok(count)
    }

    /// The extern a placeholder imm refers to.
    pub fn externs(&self) -> impl Iterator<Item = &ExternSymbol> {
        self.refs.externs.values()
    }
}

/// CO-RE relocations against the running kernel's BTF. cilium applies
/// them at load time; the spec is parsed on the machine that loads it, so
/// applying them while parsing gives the same instructions. None of Veer's
/// objects uses CO-RE.
#[cfg(target_os = "linux")]
fn apply_core_relocations(obj: &mut Object) -> Result<()> {
    let data = std::fs::read("/sys/kernel/btf/vmlinux").map_err(|e| Error::from(e).context("read kernel BTF for CO-RE relocations"))?;
    let target = aya_obj::btf::Btf::parse(&data, object::Endianness::Little).map_err(|e| err!("parse kernel BTF: {e}"))?;
    obj.relocate_btf(&target).map_err(|e| err!("apply CO-RE relocations: {}", aya_error_chain(&e)))
}

#[cfg(not(target_os = "linux"))]
fn apply_core_relocations(_obj: &mut Object) -> Result<()> {
    Err(Error::NotSupported("CO-RE relocations without a Linux kernel".into()))
}

/// The `.BTF` section bytes.
fn btf_section(data: &[u8]) -> Result<Option<Vec<u8>>> {
    use object::{Object as _, ObjectSection};
    let file = object::read::File::parse(data).map_err(|e| err!("parse ELF: {e}"))?;
    match file.section_by_name(".BTF") {
        Some(section) => Ok(Some(section.data().map_err(|e| err!("read .BTF: {e}"))?.to_vec())),
        None => Ok(None),
    }
}

/// An aya-obj error with its sources.
pub(crate) fn aya_error_chain(err: &dyn std::error::Error) -> String {
    let mut text = err.to_string();
    let mut source = err.source();
    while let Some(e) = source {
        text.push_str(": ");
        text.push_str(&e.to_string());
        source = e.source();
    }
    text
}

/// A map reference placeholder's map name in a spec.
pub fn placeholder_map(spec: &CollectionSpec, imm: i32) -> Option<&str> {
    map_ref_name(&spec.refs, imm)
}

#[allow(dead_code)]
fn _assert_send_sync() {
    fn is<T: Send + Sync>() {}
    is::<CollectionSpec>();
    is::<ProgramSpec>();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hotrestart::names;

    /// An object built in the working tree (git-ignored), if present. The
    /// core objects come from VEER_EBPF_OBJECT_DIR when it is set, as
    /// veer-app's build embeds them.
    pub(crate) fn object(path: &str) -> Option<Vec<u8>> {
        if let (Some(name), Some(dir)) = (path.strip_prefix("internal/app/ebpf/"), std::env::var_os("VEER_EBPF_OBJECT_DIR")) {
            if let Ok(data) = std::fs::read(std::path::Path::new(&dir).join(name)) {
                return Some(data);
            }
        }
        let full = format!("{}/../../{path}", env!("CARGO_MANIFEST_DIR"));
        std::fs::read(full).ok()
    }

    fn counts(spec: &CollectionSpec) -> (usize, usize) {
        (spec.programs.len(), spec.maps.len())
    }

    /// No program reads `setting` through a load right after its address.
    fn assert_no_unfolded_read(spec: &CollectionSpec, setting: &str) {
        let variable = spec.variable(setting).unwrap().clone();
        let map_ref = spec.map_placeholder(&variable.section_name).unwrap();
        for (name, prog) in &spec.programs {
            let insns = &prog.instructions;
            for i in 0..insns.len().saturating_sub(2) {
                let (addr, next) = (insns[i], insns[i + 2]);
                if addr.is_load_from_map()
                    && addr.src() == crate::asm::PSEUDO_MAP_VALUE
                    && addr.imm == map_ref
                    && insns[i + 1].imm as u32 == variable.offset
                {
                    assert!(!(next.class() == crate::asm::CLASS_LDX && next.src() == addr.dst()), "{name} still reads {setting} at {i}");
                }
            }
        }
    }

    // Objects at any address parse (include_bytes! data has no alignment);
    // the ELF parsers themselves need 8-byte aligned headers.
    #[test]
    fn unaligned_objects_parse() {
        let copy = elf::AlignedCopy::new(b"abc");
        assert!(elf::is_aligned(copy.as_slice()) && copy.as_slice() == b"abc");
        let Some(data) = object("internal/app/ebpf/forward-tc-bpf.o") else { return };
        let mut buf = vec![0u8; data.len() + 8];
        let off = (0..8).find(|o| (buf.as_ptr() as usize + o) % 8 == 3).unwrap();
        buf[off..off + data.len()].copy_from_slice(&data);
        let unaligned = &buf[off..off + data.len()];
        assert!(!elf::is_aligned(unaligned));
        assert!(elf::read(unaligned).is_err(), "the parser accepts unaligned headers now; AlignedCopy may be unnecessary");
        assert_eq!(counts(&CollectionSpec::from_bytes(unaligned).unwrap()), counts(&CollectionSpec::from_bytes(&data).unwrap()));
    }

    /// The TC object's calls of the bridge path kfunc (one per inlined
    /// next hop lookup) and reads of its setting. Clang 14, 18 and 21 agree.
    const TC_BRIDGE_KFUNC_CALLS: usize = 66;
    const TC_BRIDGE_KFUNC_READS: usize = 170;
    /// Reads of the terminal table's pacing setting: one in each place its
    /// limiter is inlined (terminal_admit).
    const TC_TERMINAL_PACING_READS: usize = 43;
    /// Reads of the handshake times' setting: where the reply programs time
    /// one, and the clock of the programs that open egress NAT flows.
    const TC_LATENCY_READS: usize = 11;

    #[test]
    fn tc_object_folds_and_switches_like_go() {
        let Some(data) = object("internal/app/ebpf/forward-tc-bpf.o") else { return };
        let spec = CollectionSpec::from_bytes(&data).unwrap();
        assert_eq!(counts(&spec), (42, 74));
        let rodata = &spec.maps[".rodata"];
        assert_eq!((rodata.map_type, rodata.flags & BPF_F_RDONLY_PROG), (MapType::ARRAY, BPF_F_RDONLY_PROG));
        assert!(spec.variable(fold::TRAFFIC_STATS_VARIABLE).unwrap().constant());
        assert!(spec.variable(fold::TERMINALS_VARIABLE).unwrap().constant());
        assert!(spec.variable(fold::BRIDGE_KFUNC_VARIABLE).unwrap().constant());
        assert!(spec.variable(fold::TERMINAL_PACING_VARIABLE).unwrap().constant());
        let kfunc_calls = |spec: &CollectionSpec| -> usize {
            spec.programs
                .values()
                .map(|prog| (0..prog.instructions.len()).filter(|&i| prog.instructions[i].is_kfunc_call() && prog.kfunc(i).is_some_and(|ext| ext.name == fold::BRIDGE_KFUNC)).count())
                .sum()
        };
        assert_eq!(kfunc_calls(&spec), TC_BRIDGE_KFUNC_CALLS);
        for (stats, terminals, terminal_pacing, tcp_latency, bridge_kfunc) in
            [(false, false, false, false, false), (true, false, false, true, true), (false, true, true, false, false), (true, true, true, true, true)]
        {
            let mut spec = spec.clone();
            // Go's numbers (docs/riir/spike-ebpf.md): 356 folded reads and
            // 212 switched clock calls over the TC object; the shared NAT
            // reservations' retry memory (forward_common.h) added 8 calls.
            // Since the NAT keys moved to scratch memory (scratch_keys),
            // clang 14, 18 and 21 all merge two of the egress NAT program's
            // inlined fragment records (remember_ipv4_fragment): 218. The
            // terminal table adds 61 reads of its own setting and, in each
            // of the 37 places its limiter is inlined, a clock call of its
            // own (terminal_admit): 255. The transparent forwards' fast path
            // (try_transparent_forward_fast_v4), inlined in forward_ingress
            // and the three forward dispatchers, adds 11 reads and 4 clock
            // calls, and the time of the next hops they confirm
            // (TC_REDIRECT_CONFIRM) 20 calls: 279. Clang 14, 18 and 21
            // agree. The two programs of local listeners
            // (forward_local_listener_v4, local_listener_reply_v4) add 5
            // reads of the traffic statistics, 3 of the terminal table and 4
            // clock calls: 283. The bridge path kfunc adds
            // TC_BRIDGE_KFUNC_READS reads of its setting: 436 + those.
            // The later fragments' terminals (terminal_admit_later_fragment)
            // add 6 reads, and dropping them with their first one
            // (drop_later_fragments_v4) 20 clock calls besides the limiter's
            // two; holding them back with one too large for its exit
            // (the path MTU check) 17: 442 and 322. The two programs of the
            // devices' IPv6 (device_ingress_v6, device_egress_v6) have one
            // limiter each: 444 and 324. Each of the ten places a transparent
            // forward is inlined in asks how long a flow has been half-open
            // (tcp_flow_yields): 334.
            let settings = fold::LoadSettings { traffic_stats: stats, terminals, terminal_pacing, tcp_latency, bridge_kfunc };
            assert_eq!(spec.set_kernel_load_settings(settings).unwrap(), 444 + TC_BRIDGE_KFUNC_READS + TC_TERMINAL_PACING_READS + TC_LATENCY_READS);
            assert_eq!(spec.variable_value(fold::TRAFFIC_STATS_VARIABLE).unwrap(), &(stats as u32).to_ne_bytes());
            assert_eq!(spec.variable_value(fold::TERMINALS_VARIABLE).unwrap(), &(terminals as u32).to_ne_bytes());
            assert_eq!(spec.variable_value(fold::BRIDGE_KFUNC_VARIABLE).unwrap(), &(bridge_kfunc as u32).to_ne_bytes());
            assert_eq!(spec.variable_value(fold::TERMINAL_PACING_VARIABLE).unwrap(), &(terminal_pacing as u32).to_ne_bytes());
            assert_eq!(spec.variable_value(fold::TCP_LATENCY_VARIABLE).unwrap(), &(tcp_latency as u32).to_ne_bytes());
            assert_eq!(spec.use_coarse_clock(), 334);
            // TestEmbeddedObjectsFoldEveryTrafficStatsRead: no read of
            // any setting is left.
            for setting in [fold::TRAFFIC_STATS_VARIABLE, fold::TERMINALS_VARIABLE, fold::TERMINAL_PACING_VARIABLE, fold::TCP_LATENCY_VARIABLE, fold::BRIDGE_KFUNC_VARIABLE] {
                assert_no_unfolded_read(&spec, setting);
            }
            // Off, the kfunc's calls are poison helper calls: the programs
            // load without the module and hold no reference to it.
            assert_eq!(kfunc_calls(&spec), if bridge_kfunc { TC_BRIDGE_KFUNC_CALLS } else { 0 });
            for (name, prog) in &spec.programs {
                // TestEmbeddedTCObjectsReadTheClockThroughSwitchableCalls.
                assert!(!prog.instructions.iter().any(|ins| ins.is_builtin_call() && ins.imm == crate::asm::FN_KTIME_GET_NS), "{name}");
            }
        }
        // The terminal table's maps: the object's sizes with the setting
        // on, one entry each with it off.
        let sizes = |spec: &CollectionSpec| {
            [names::TERMINAL_IDS, names::TERMINALS, names::TERMINAL_STATS].map(|name| spec.maps[name].max_entries)
        };
        assert_eq!(sizes(&spec), [4095, 4096, 4096]);
        assert_eq!((spec.maps[names::TERMINALS].value_size, spec.maps[names::TERMINAL_STATS].value_size), (56, 48));
        let mut sized = spec.clone();
        crate::capacity::apply_terminal_capacities(&mut sized, true).unwrap();
        assert_eq!(sizes(&sized), [4095, 4096, 4096]);
        crate::capacity::apply_terminal_capacities(&mut sized, false).unwrap();
        assert_eq!(sizes(&sized), [1, 1, 1]);
        // Each setting folds on its own: the terminal table's reads are its
        // 72, and folding the traffic statistics leaves them in place.
        let mut only_terminals = spec.clone();
        assert_eq!(only_terminals.fold_variable(fold::TRAFFIC_STATS_VARIABLE, 0).unwrap(), 372);
        assert_eq!(only_terminals.fold_variable(fold::TERMINALS_VARIABLE, 1).unwrap(), 72);
        assert_no_unfolded_read(&only_terminals, fold::TERMINALS_VARIABLE);
        assert_eq!(only_terminals.fold_variable(fold::BRIDGE_KFUNC_VARIABLE, 1).unwrap(), TC_BRIDGE_KFUNC_READS);
        assert_eq!(only_terminals.fold_variable(fold::TERMINAL_PACING_VARIABLE, 1).unwrap(), TC_TERMINAL_PACING_READS);
        assert_eq!(only_terminals.fold_variable(fold::TCP_LATENCY_VARIABLE, 1).unwrap(), TC_LATENCY_READS);
        // The handshake times' map, one entry while they are off.
        let mut sized = spec.clone();
        crate::capacity::apply_tcp_latency_capacity(&mut sized, true).unwrap();
        assert_eq!((sized.maps[names::TCP_LATENCY].max_entries, sized.maps[names::TCP_LATENCY].value_size), (2048, 224));
        crate::capacity::apply_tcp_latency_capacity(&mut sized, false).unwrap();
        assert_eq!(sized.maps[names::TCP_LATENCY].max_entries, 1);
        // The helper the pacing calls: once in each of those places.
        let set_tstamp_calls: usize = spec
            .programs
            .values()
            .map(|prog| prog.instructions.iter().filter(|ins| ins.is_builtin_call() && ins.imm == fold::FN_SKB_SET_TSTAMP).count())
            .sum();
        assert_eq!(set_tstamp_calls, TC_TERMINAL_PACING_READS);
        // The phase 1 table's raw instruction counts (forward_ingress 2569,
        // forward_egress_pipeline 20951) depend on the clang that built the
        // object (CI's differs by a few); the folds and switches above are
        // the contract.
        for name in ["forward_ingress", "forward_egress_pipeline"] {
            assert!(!spec.programs[name].instructions.is_empty(), "{name}");
        }
        assert_eq!(spec.programs["fragment_reply_v4"].section_name, "classifier/fragment_reply_v4");
        assert_eq!(spec.programs["forward_ingress"].program_type, ProgramType::SCHED_CLS);
        let refs = spec.programs["forward_ingress_dispatch"].map_references();
        assert!(refs.iter().any(|m| m == "tc_prog_chain_v4"), "{refs:?}");
    }

    #[test]
    fn xdp_and_dispatcher_objects() {
        if let Some(data) = object("internal/app/ebpf/forward-xdp-bpf.o") {
            let mut spec = CollectionSpec::from_bytes(&data).unwrap();
            assert_eq!(counts(&spec), (8, 38));
            assert!(spec.variable(fold::TERMINALS_VARIABLE).is_none(), "the xdp object has no terminal table");
            let err = spec.clone().set_kernel_load_settings(fold::LoadSettings { traffic_stats: true, terminals: true, ..Default::default() }).unwrap_err();
            assert_eq!(err.to_string(), "eBPF object has no forward_load_terminals setting");
            assert_eq!(spec.set_kernel_load_settings(fold::LoadSettings::traffic_stats(true)).unwrap(), 24);
            // The XDP runtime never switches the clock (its object has 10
            // bpf_ktime_get_ns calls that stay).
            let prog = &spec.programs["forward_xdp"];
            assert_eq!((prog.section_name.as_str(), prog.program_type, prog.attach_type), ("xdp", ProgramType::XDP, AttachType::XDP));
            // 9762 instructions in the phase 1 table; the count follows clang.
            assert!(!spec.programs["forward_xdp_v4_fullnat_forward"].instructions.is_empty());
        }
        if let Some(data) = object("internal/app/ebpf/plugin-xdp-dispatcher-bpf.o") {
            let spec = CollectionSpec::from_bytes(&data).unwrap();
            assert_eq!(counts(&spec), (2, 6));
            let prog = &spec.programs["veer_xdp_plugin_dispatch"];
            assert_eq!((prog.section_name.as_str(), prog.attach_type), ("xdp/veer_plugin_dispatch", AttachType::XDP));
            // 78 and 986 instructions in the phase 1 table; counts follow clang.
            assert!(!prog.instructions.is_empty());
            assert!(!spec.programs["veer_xdp_plugin_continue"].instructions.is_empty());
        }
        if let Some(data) = object("internal/app/ebpf/drop-watch-bpf.o") {
            let mut spec = CollectionSpec::from_bytes(&data).unwrap();
            // Its two maps and .rodata.
            assert_eq!(counts(&spec), (1, 3));
            let prog = &spec.programs["veer_drop_watch"];
            assert_eq!((prog.section_name.as_str(), prog.program_type), ("raw_tracepoint/kfree_skb", ProgramType::RAW_TRACEPOINT));
            assert_eq!(spec.fold_variable("drop_watch_reason", 0).unwrap(), 1, "the reason is read in one place");
        }
    }

    #[test]
    fn kfunc_probes_keep_their_extern_calls() {
        for (path, kfuncs) in [
            ("internal/app/ebpf/veer-kfuncs-probe-bpf.o", &["veer_kfuncs_abi_v1", "veer_skb_handoff_v1"][..]),
            ("internal/app/ebpf/veer-kfuncs-wan-probe-bpf.o", &["veer_kfuncs_wan_v1"][..]),
            ("internal/app/ebpf/veer-kfuncs-ingress-probe-bpf.o", &["veer_skb_handoff_ingress_v1"][..]),
            ("internal/app/ebpf/veer-kfuncs-bridge-probe-bpf.o", &["veer_bridge_path_v1"][..]),
        ] {
            let Some(data) = object(path) else { continue };
            let spec = CollectionSpec::from_bytes(&data).unwrap();
            let prog = &spec.programs["veer_kfuncs_probe"];
            assert_eq!((prog.section_name.as_str(), prog.program_type), ("tc", ProgramType::SCHED_CLS));
            let mut called: Vec<&str> = (0..prog.instructions.len()).filter_map(|i| prog.kfunc(i)).map(|e| e.name.as_str()).collect();
            called.sort();
            called.dedup();
            for k in kfuncs {
                assert!(called.contains(k), "{path}: {called:?}");
            }
            // The object BTF still parses with its .ksyms externs.
            assert!(spec.btf.is_some());
        }
    }

    #[test]
    fn plugin_objects_parse_with_their_sections() {
        for path in [
            "plugins/firewall/firewall.o",
            "plugins/pppoe_client/pppoe_tunnel.o",
            "plugins/pppoe_client/pppoe_tunnel-kfuncs.o",
            "plugins/vpn_core/tunnel_adapter.o",
            "plugins/vpn_core/tunnel_adapter-kfuncs.o",
            "plugins/vpn_core/tunnel_adapter-direct.o",
        ] {
            let Some(data) = object(path) else { continue };
            let spec = CollectionSpec::from_bytes(&data).unwrap_or_else(|e| panic!("{path}: {e}"));
            assert!(!spec.programs.is_empty(), "{path}");
            for prog in spec.programs.values() {
                assert_ne!(prog.program_type, ProgramType::UNSPECIFIED, "{path}: {}", prog.section_name);
            }
        }
    }

    #[test]
    fn variables_and_compatibility() {
        let Some(data) = object("internal/app/ebpf/forward-xdp-bpf.o") else { return };
        let mut spec = CollectionSpec::from_bytes(&data).unwrap();
        assert!(spec.set_variable(fold::TRAFFIC_STATS_VARIABLE, &[1, 0]).is_err());
        let flows = spec.maps["flows_v4"].clone();
        let mut d = flows.descriptor();
        assert!(flows.compatible(&d).is_ok());
        d.max_entries += 1;
        let err = flows.compatible(&d).unwrap_err();
        assert!(err.is_map_incompatible());
        assert!(err.to_string().starts_with(&format!("MaxEntries: {} changed to {}", d.max_entries, flows.max_entries)));
        *spec.max_entries_mut("flows_v4").unwrap() = 7;
        assert_eq!(spec.maps["flows_v4"].max_entries, 7);
    }
}
