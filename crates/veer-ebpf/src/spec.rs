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

use crate::asm::{self, Instruction};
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
    pub(crate) has_core_relocations: bool,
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

impl CollectionSpec {
    /// ebpf.LoadCollectionSpecFromReader.
    pub fn from_bytes(data: &[u8]) -> Result<CollectionSpec> {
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
            has_core_relocations: info.has_core_relocations,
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

    /// setKernelLoadSettings(spec, enableTrafficStats): sets
    /// forward_load_traffic_stats and folds its reads. Returns the number
    /// of reads folded.
    pub fn set_kernel_load_settings(&mut self, enable_traffic_stats: bool) -> Result<usize> {
        let name = fold::TRAFFIC_STATS_VARIABLE;
        let variable = self.variables.get(name).ok_or_else(|| err!("eBPF object has no {name} setting"))?;
        if !variable.constant() {
            return Err(err!("eBPF setting {name} is not read-only, so the verifier would keep both paths"));
        }
        let value = enable_traffic_stats as u32;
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

impl std::ops::Index<&str> for CollectionSpec {
    type Output = ProgramSpec;
    fn index(&self, name: &str) -> &ProgramSpec {
        &self.programs[name]
    }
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
    let _ = asm::OP_CALL;
}
