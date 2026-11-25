//! The eBPF loader of the Rust rewrite: github.com/cilium/ebpf v0.22 and
//! the vishvananda/netlink BPF filter and XDP calls, as much as Veer uses
//! them, with the same semantics, so internal/app's kernel runtime can be
//! ported call by call (the table below maps the names).
//!
//! aya-obj (vendored in third_party/aya-obj) parses the ELF and BTF and
//! links the programs; everything that talks to the kernel is our own: the
//! bpf(2) commands in [`sys`] and the rtnetlink messages in [`netlink`].
//! The parts that only rewrite bytes ([`spec`], [`fold`], [`elf`],
//! [`btf_scan`], [`capacity`]) build and test on any host.
//!
//! | cilium/ebpf | here |
//! |---|---|
//! | `ebpf.CollectionSpec`, `MapSpec`, `ProgramSpec`, `VariableSpec` | [`spec`] |
//! | `ebpf.Collection`, `CollectionOptions`, `MapReplacements` | [`collection`] |
//! | `ebpf.Map`, `MapIterator`, `MapBatchCursor`, `MapInfo` | [`map`] |
//! | `ebpf.Program`, `ProgramInfo` | [`program`] |
//! | `link.AttachTCX`, `link.Link`, `link.QueryPrograms`, `link.AttachNetfilter` | [`link`] |
//! | `netlink.BpfFilter`, `FilterReplace/Del/List`, `QdiscReplace/Del/List`, `LinkSetXdpFdWithFlags` | [`netlink`] |
//! | `ringbuf.Reader` | [`ringbuf`] |
//! | `features.HaveMapType/HaveProgramType/HaveProgramHelper`, `rlimit.RemoveMemlock`, `ebpf.PossibleCPU` | [`features`] |
//! | `asm` | [`asm`] |
//! | `ebpf.ErrKeyNotExist`, `*ebpf.VerifierError`, ... | [`error`] |

pub mod asm;
pub mod btf_scan;
pub mod capacity;
pub mod elf;
pub mod error;
pub mod fold;
pub mod hotrestart;
pub mod pod;
pub mod spec;
pub mod types;

#[cfg(target_os = "linux")]
pub mod chains;
#[cfg(target_os = "linux")]
pub mod collection;
#[cfg(target_os = "linux")]
pub mod features;
#[cfg(target_os = "linux")]
mod kfunc;
#[cfg(target_os = "linux")]
pub mod layout_copy;
#[cfg(target_os = "linux")]
pub mod link;
#[cfg(target_os = "linux")]
pub mod map;
#[cfg(target_os = "linux")]
pub mod netlink;
#[cfg(target_os = "linux")]
pub mod program;
#[cfg(target_os = "linux")]
pub mod ringbuf;
#[cfg(target_os = "linux")]
pub mod sys;

#[cfg(all(test, target_os = "linux"))]
mod linux_tests;

pub use error::{Error, Result, VerifierError};
pub use pod::Pod;
pub use spec::{CollectionSpec, MapDescriptor, MapSpec, ProgramSpec, VariableSpec};
pub use types::{AttachType, MapType, PinType, ProgramType};

#[cfg(target_os = "linux")]
pub use collection::{Collection, CollectionOptions, ProgramOptions};
#[cfg(target_os = "linux")]
pub use map::{Map, MapBatchCursor, MapInfo, UpdateFlags};
#[cfg(target_os = "linux")]
pub use program::{Program, ProgramInfo};
