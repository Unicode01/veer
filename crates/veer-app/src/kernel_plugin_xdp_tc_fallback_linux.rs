//! Port of internal/app/kernel_plugin_xdp_tc_fallback_linux.go: the TC
//! fallback and TC egress positions of XDP plugin hooks.
//!
//! An xdp hook may name a tc program of its own object as tc_fallback. On
//! an interface without native XDP the host runs those programs at TC
//! ingress instead of the dispatcher in generic mode. Generic XDP needs a
//! linear skb with XDP headroom, so it copies every GRO aggregate; TC
//! reads the skb in place and sees one aggregate once.
//!
//! Generic XDP runs before TC, so only the tail of an interface's chain can
//! move there: the hooks after the last one without a fallback. When every
//! hook has one the dispatcher stays off the interface. Otherwise the
//! dispatcher runs the head in generic mode and the tail runs at TC beside
//! it, left out of the dispatcher's mask for that interface; with native
//! XDP the whole chain stays in the dispatcher.
//!
//! The programs are attached directly, in hook order, ahead of the Veer
//! core: tcx at the head of the list on kernels with tcx, where it runs
//! before any cls_bpf filter, and cls_bpf filters with priorities below the
//! core's otherwise. The choice follows the core's own attach API, so the
//! fallback is never on the slower of the two lists. Each program returns
//! TC_ACT_UNSPEC (TCX_NEXT) to pass the packet on and TC_ACT_SHOT to drop
//! it; no dispatcher or tail call is involved.
//!
//! An xdp hook may also name a tc_egress program of its own object. The
//! host attaches it the same way at TC egress of every interface the hook
//! is bound to, whatever runs the hook at ingress, so a plugin can see what
//! leaves the interfaces it filters (the firewall learns the connections it
//! lets replies in for). It sits at the head of the egress list too, after
//! the core's NPTv6 program only: at ingress the hook runs before the prefix
//! of the line becomes that of the LAN again, so at egress it has to see the
//! packet with the line's prefix as well. It must return TC_ACT_UNSPEC:
//! egress positions observe, they never drop. Both directions share one list
//! of positions, told apart by the key's parent.
//!
//! A tcx position's link is shared (`Arc`) by the position lists of
//! consecutive reconciles, as Go's `*kernelTCXSlot` is.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{anyhow, Result};
use veer_ebpf::link::{self as bpflink, Anchor, Link};
use veer_ebpf::netlink::{self as tcnl, BpfFilter, ETH_P_ALL, HANDLE_MIN_EGRESS, HANDLE_MIN_INGRESS};
use veer_ebpf::{AttachType, Program};
use veer_gocompat::log;

use crate::config::EXPERIMENTAL_FEATURE_KERNEL_TC_LEGACY_ATTACH;
use crate::gosync::Mutex;
use crate::kernel_plugin_pipeline_linux::PluginProgramHandle;
use crate::kernel_plugin_xdp_linux::{
    join_error_list, KernelXDPPluginDesiredPlugin, KernelXDPPluginHandoff, KernelXDPPluginHookPlan, LoadedKernelXDPPluginProgram, XdpPluginState,
    KERNEL_XDP_PLUGIN_RUNTIME_ENGINE,
};
use crate::kernel_runtime_hotrestart_linux::kernel_hot_restart_engine_dir;
use crate::kernel_runtime_linux::{ensure_clsact_qdisc, KernelAttachmentKey};
use crate::kernel_runtime_xdp_linux::{kernel_program_id, xdp_interface_label, XdpAttachment};
use crate::kernel_tc_tcx_linux::{detach_kernel_tcx_slot, kernel_tcx_supported, new_kernel_tcx_slot, KernelTCXSlot};
use crate::model::{Config, KernelHotRestartTCAttachment};

pub const KERNEL_XDP_PLUGIN_TC_FALLBACK_PRIORITY_BASE: u16 = 1;
/// Priorities 1..8 stay below kernelReplyFilterPrio (10).
pub const KERNEL_XDP_PLUGIN_TC_FALLBACK_MAX_PER_INTERFACE: usize = 8;
/// The first position at egress, whose priority is the one after the NPTv6
/// program's. Earlier releases started at 0: their positions are still
/// ours to take down, and they know this one the same way.
pub const KERNEL_XDP_PLUGIN_TC_EGRESS_FIRST: usize = (crate::kernel_nptv6_linux::KERNEL_NPTV6_FILTER_PRIO + 1 - KERNEL_XDP_PLUGIN_TC_FALLBACK_PRIORITY_BASE) as usize;
pub const KERNEL_XDP_PLUGIN_TC_FALLBACK_HANDLE_BASE: u16 = 0xfa00;
pub const KERNEL_XDP_PLUGIN_TC_FALLBACK_PIN_DIR: &str = "tc-fallback-links";
pub const KERNEL_XDP_PLUGIN_TC_FALLBACK_MODE: &str = "tc";

/// Go `kernelXDPPluginTCFallback`: one tc program position on one
/// interface, a cls_bpf filter or a tcx link, at ingress (a tc_fallback) or
/// at egress (a tc_egress program).
#[derive(Debug, Clone, Default)]
pub struct KernelXDPPluginTCFallback {
    pub key: KernelAttachmentKey,
    pub name: String,
    pub plugin_id: String,
    pub hook_id: String,
    pub filter: Option<BpfFilter>,
    pub slot: Option<Arc<Mutex<KernelTCXSlot>>>,
}

/// Go `kernelXDPPluginTCFallbackSplit`: how an interface's hooks divide
/// between the dispatcher and TC: the first `in_xdp` hooks in the
/// dispatcher, the tc programs of the rest at TC.
#[derive(Debug, Clone, Default)]
pub struct KernelXDPPluginTCFallbackSplit {
    pub in_xdp: usize,
    pub tc: Vec<LoadedKernelXDPPluginProgram>,
}

/// Go `kernelXDPPluginTCFallbackPlan`: the tc programs of one interface in
/// hook order (their tc_fallback programs, or with `egress` their tc_egress
/// programs).
#[derive(Debug, Clone, Default)]
pub struct KernelXDPPluginTCFallbackPlan {
    pub ifindex: i64,
    pub egress: bool,
    pub programs: Vec<LoadedKernelXDPPluginProgram>,
}

impl KernelXDPPluginTCFallbackPlan {
    /// Go `program`.
    pub fn program<'a>(&self, item: &'a LoadedKernelXDPPluginProgram) -> Option<&'a PluginProgramHandle> {
        if self.egress {
            item.egress_prog.as_ref()
        } else {
            item.tc_prog.as_ref()
        }
    }
}

impl KernelXDPPluginTCFallback {
    /// Go `egress`: the position sits at TC egress.
    pub fn egress(&self) -> bool {
        self.key.parent == HANDLE_MIN_EGRESS
    }

    /// The tcx link ID (0 for a filter or a closed link).
    pub fn link_id(&self) -> u32 {
        self.slot.as_ref().map(|slot| slot.lock().link_id).unwrap_or(0)
    }

    fn live_link_id(&self) -> Option<u32> {
        let slot = self.slot.as_ref()?.lock();
        slot.link.as_ref().map(|_| slot.link_id)
    }

    /// Go `replace`: swaps the program of an existing position in one
    /// operation.
    pub fn replace(&mut self, prog: Option<&Program>) -> Result<()> {
        let Some(prog) = prog else { return Err(anyhow!("tc fallback program is not loaded")) };
        if self.key.tcx {
            let Some(slot) = self.slot.as_ref() else { return Err(anyhow!("tcx link is closed")) };
            let slot = slot.lock();
            let Some(link) = slot.link.as_ref() else { return Err(anyhow!("tcx link is closed")) };
            return link.update(prog).map_err(Into::into);
        }
        let filter = self.filter.get_or_insert_with(|| kernel_xdp_plugin_tc_fallback_filter(&self.key));
        filter.fd = prog.fd();
        filter.name = self.name.clone();
        filter.id = kernel_program_id(Some(prog));
        filter.direct_action = true;
        tcnl::filter_replace(filter).map_err(Into::into)
    }

    /// Go `detach`: a filter that is gone with its device (or never made)
    /// counts as detached.
    pub fn detach(&self) -> Result<()> {
        if self.key.tcx {
            if let Some(slot) = self.slot.as_ref() {
                detach_kernel_tcx_slot(slot);
            }
            return Ok(());
        }
        let filter = self.filter.clone().unwrap_or_else(|| kernel_xdp_plugin_tc_fallback_filter(&self.key));
        match tcnl::filter_del(&filter) {
            Ok(()) => Ok(()),
            Err(err) if matches!(err.raw_os_error(), Some(2 | 19 | 22)) => Ok(()),
            Err(err) => Err(err.into()),
        }
    }
}

/// Go `kernelXDPPluginTCEgressPlans`: per bound interface, the tc_egress
/// programs of the hooks bound there, in hook order.
pub fn kernel_xdp_plugin_tc_egress_plans(programs: &[LoadedKernelXDPPluginProgram]) -> Vec<KernelXDPPluginTCFallbackPlan> {
    let mut by_index: BTreeMap<i64, Vec<LoadedKernelXDPPluginProgram>> = BTreeMap::new();
    for item in programs {
        if item.egress_prog.is_none() {
            continue;
        }
        for ifindex in item.plan.interface_indexes.iter() {
            if *ifindex == 0 {
                continue;
            }
            by_index.entry(*ifindex as i64).or_default().push(item.clone());
        }
    }
    by_index.into_iter().map(|(ifindex, programs)| KernelXDPPluginTCFallbackPlan { ifindex, egress: true, programs }).collect()
}

/// Go `kernelXDPPluginTCEgressExpected`: the egress positions the hooks of
/// `desired` need.
pub fn kernel_xdp_plugin_tc_egress_expected(desired: &[KernelXDPPluginDesiredPlugin]) -> usize {
    desired
        .iter()
        .flat_map(|plugin| plugin.hooks.iter())
        .filter(|hook| !hook.tc_egress_ref.is_empty())
        .map(|hook| hook.interface_indexes.iter().filter(|ifindex| **ifindex != 0).count())
        .sum()
}

/// Go `kernelXDPPluginTCFallbackUseTCX`: tcx unless the legacy attach
/// experiment is on, on kernels that have it.
pub fn kernel_xdp_plugin_tc_fallback_use_tcx(cfg: Option<&Config>) -> bool {
    if cfg.is_some_and(|cfg| cfg.experimental_feature_enabled(EXPERIMENTAL_FEATURE_KERNEL_TC_LEGACY_ATTACH)) {
        return false;
    }
    kernel_tcx_supported()
}

/// Go `kernelXDPPluginTCFallbackKey`.
pub fn kernel_xdp_plugin_tc_fallback_key(ifindex: i64, position: usize, tcx: bool) -> KernelAttachmentKey {
    kernel_xdp_plugin_tc_position_key(ifindex, position, tcx, false)
}

/// Go `kernelXDPPluginTCPositionKey`: the key of a position at ingress or,
/// with `egress`, at egress. cls_bpf keeps a separate filter list per
/// direction, so both use the same priorities and handles.
pub fn kernel_xdp_plugin_tc_position_key(ifindex: i64, position: usize, tcx: bool, egress: bool) -> KernelAttachmentKey {
    KernelAttachmentKey {
        link_index: ifindex,
        parent: if egress { HANDLE_MIN_EGRESS } else { HANDLE_MIN_INGRESS },
        priority: KERNEL_XDP_PLUGIN_TC_FALLBACK_PRIORITY_BASE + position as u16,
        handle: (KERNEL_XDP_PLUGIN_TC_FALLBACK_HANDLE_BASE as u32).wrapping_add(position as u32) & 0xffff,
        tcx,
    }
}

/// Go `kernelXDPPluginTCAttachType`.
pub fn kernel_xdp_plugin_tc_attach_type(key: &KernelAttachmentKey) -> AttachType {
    if key.parent == HANDLE_MIN_EGRESS {
        AttachType::TCX_EGRESS
    } else {
        AttachType::TCX_INGRESS
    }
}

/// Go `kernelXDPPluginTCFallbackPosition`.
pub fn kernel_xdp_plugin_tc_fallback_position(key: &KernelAttachmentKey) -> i64 {
    key.priority as i64 - KERNEL_XDP_PLUGIN_TC_FALLBACK_PRIORITY_BASE as i64
}

/// Go `kernelXDPPluginTCFallbackCandidates`: per interface, the longest tail
/// of its chain whose hooks all have a tc fallback, at most
/// KERNEL_XDP_PLUGIN_TC_FALLBACK_MAX_PER_INTERFACE of them. `programs` is
/// in hook order.
pub fn kernel_xdp_plugin_tc_fallback_candidates(programs: &[LoadedKernelXDPPluginProgram]) -> BTreeMap<i64, KernelXDPPluginTCFallbackSplit> {
    let mut by_index: BTreeMap<i64, Vec<&LoadedKernelXDPPluginProgram>> = BTreeMap::new();
    for item in programs {
        for ifindex in item.plan.interface_indexes.iter() {
            if *ifindex > 0 {
                by_index.entry(*ifindex as i64).or_default().push(item);
            }
        }
    }
    let mut out = BTreeMap::new();
    for (ifindex, items) in by_index {
        let mut first = items.len();
        while first > 0 && items[first - 1].tc_prog.is_some() && items.len() - first < KERNEL_XDP_PLUGIN_TC_FALLBACK_MAX_PER_INTERFACE {
            first -= 1;
        }
        if first < items.len() {
            out.insert(ifindex, KernelXDPPluginTCFallbackSplit { in_xdp: first, tc: items[first..].iter().map(|item| (*item).clone()).collect() });
        }
    }
    out
}

/// Go `kernelXDPPluginTCFallbackHookKey`.
pub fn kernel_xdp_plugin_tc_fallback_hook_key(plugin_id: &str, hook_id: &str) -> String {
    format!("{plugin_id}/{hook_id}")
}

/// Go `kernelXDPPluginTCFallbackPositionKey`.
pub fn kernel_xdp_plugin_tc_fallback_position_key(plugin_id: &str, hook_id: &str, ifindex: i64) -> String {
    format!("{plugin_id}/{hook_id}@{ifindex}")
}

/// Go `kernelXDPPluginTCFallbackHookSet`: the hook and interface of every
/// ingress position.
pub fn kernel_xdp_plugin_tc_fallback_hook_set(positions: &[KernelXDPPluginTCFallback]) -> BTreeSet<String> {
    positions
        .iter()
        .filter(|position| !position.egress())
        .map(|position| kernel_xdp_plugin_tc_fallback_position_key(&position.plugin_id, &position.hook_id, position.key.link_index))
        .collect()
}

/// Go `kernelXDPPluginTCFallbackExclusions`: for each interface that also
/// runs the dispatcher, the hooks that run at TC there.
pub fn kernel_xdp_plugin_tc_fallback_exclusions(attachments: &[XdpAttachment], positions: &[KernelXDPPluginTCFallback]) -> BTreeMap<u32, BTreeSet<String>> {
    let dispatched: BTreeSet<i64> = attachments.iter().map(|att| att.ifindex).collect();
    let mut out: BTreeMap<u32, BTreeSet<String>> = BTreeMap::new();
    for position in positions {
        let ifindex = position.key.link_index;
        if !dispatched.contains(&ifindex) || position.egress() {
            continue;
        }
        out.entry(ifindex as u32).or_default().insert(kernel_xdp_plugin_tc_fallback_hook_key(&position.plugin_id, &position.hook_id));
    }
    out
}

/// Go `kernelXDPPluginTCFallbackName`.
pub fn kernel_xdp_plugin_tc_fallback_name(plan: &KernelXDPPluginHookPlan, egress: bool) -> String {
    if egress {
        return format!("veer_xdp_egress:{}/{}", plan.plugin_id, plan.hook_id);
    }
    format!("veer_xdp_fallback:{}/{}", plan.plugin_id, plan.hook_id)
}

impl XdpPluginState {
    /// Go `reconcileTCFallbacksLocked`: puts the programs of `plans` into
    /// place. A position this process or a hot-restart predecessor already
    /// holds swaps its program atomically; a new one is attached after the
    /// positions before it. Returns every position of `plans` and the ones
    /// attached from scratch, which a caller rolls back by detaching.
    /// Positions in `tc_fallbacks` that `plans` no longer use are left for
    /// `detach_stale_kernel_xdp_plugin_tc_fallbacks`.
    pub fn reconcile_tc_fallbacks_locked(
        &self,
        plans: &[KernelXDPPluginTCFallbackPlan],
        mut handoff: Option<&mut KernelXDPPluginHandoff>,
        tcx: bool,
    ) -> (Vec<KernelXDPPluginTCFallback>, Vec<KernelXDPPluginTCFallback>, Result<()>) {
        let current: BTreeMap<KernelAttachmentKey, KernelXDPPluginTCFallback> =
            self.tc_fallbacks.iter().map(|position| (position.key, position.clone())).collect();
        let mut result: Vec<KernelXDPPluginTCFallback> = Vec::new();
        let mut added: Vec<KernelXDPPluginTCFallback> = Vec::new();
        for plan in plans {
            let (what, first) = if plan.egress { ("tc egress program", KERNEL_XDP_PLUGIN_TC_EGRESS_FIRST) } else { ("tc fallback", 0) };
            let limit = KERNEL_XDP_PLUGIN_TC_FALLBACK_MAX_PER_INTERFACE - first;
            if plan.programs.len() > limit {
                let err = anyhow!(
                    "{} has {} xdp hooks with a {what}, limit {limit}",
                    xdp_interface_label(plan.ifindex),
                    plan.programs.len()
                );
                return (result, added, Err(err));
            }
            let mut previous: Option<KernelXDPPluginTCFallback> = None;
            for (i, item) in plan.programs.iter().enumerate() {
                let key = kernel_xdp_plugin_tc_position_key(plan.ifindex, first + i, tcx, plan.egress);
                let name = kernel_xdp_plugin_tc_fallback_name(&item.plan, plan.egress);
                let prog = plan.program(item).and_then(PluginProgramHandle::program);
                let existing = current.get(&key).cloned().or_else(|| handoff.as_deref_mut().and_then(|h| h.adopt_tc_fallback(&key)));
                if let Some(mut position) = existing {
                    position.name = name;
                    position.plugin_id = item.plan.plugin_id.clone();
                    position.hook_id = item.plan.hook_id.clone();
                    if let Err(err) = position.replace(prog) {
                        let err = anyhow!(
                            "replace {what} of {}/{} on {}: {err:#}",
                            item.plan.plugin_id,
                            item.plan.hook_id,
                            xdp_interface_label(plan.ifindex)
                        );
                        return (result, added, Err(err));
                    }
                    previous = Some(position.clone());
                    result.push(position);
                    continue;
                }
                let next = kernel_xdp_plugin_tc_fallback_next(&current, &key);
                match attach_kernel_xdp_plugin_tc_fallback(&key, &name, prog, previous.as_ref(), next.as_ref()) {
                    Ok(mut position) => {
                        position.plugin_id = item.plan.plugin_id.clone();
                        position.hook_id = item.plan.hook_id.clone();
                        previous = Some(position.clone());
                        result.push(position.clone());
                        added.push(position);
                    }
                    Err(err) => {
                        let err = anyhow!(
                            "attach {what} of {}/{} on {}: {err:#}",
                            item.plan.plugin_id,
                            item.plan.hook_id,
                            xdp_interface_label(plan.ifindex)
                        );
                        return (result, added, Err(err));
                    }
                }
            }
        }
        (result, added, Ok(()))
    }
}

/// Go `kernelXDPPluginTCFallbackNext`: the position after `key` that this
/// process already holds, if any: a new tcx link goes before it.
pub fn kernel_xdp_plugin_tc_fallback_next(
    current: &BTreeMap<KernelAttachmentKey, KernelXDPPluginTCFallback>,
    key: &KernelAttachmentKey,
) -> Option<KernelXDPPluginTCFallback> {
    let start = kernel_xdp_plugin_tc_fallback_position(key) + 1;
    for position in start..KERNEL_XDP_PLUGIN_TC_FALLBACK_MAX_PER_INTERFACE as i64 {
        let next_key = kernel_xdp_plugin_tc_position_key(key.link_index, position as usize, key.tcx, key.parent == HANDLE_MIN_EGRESS);
        if let Some(next) = current.get(&next_key) {
            if next.live_link_id().is_some() {
                return Some(next.clone());
            }
        }
    }
    None
}

/// The link of the NPTv6 program on the tcx egress list of an interface,
/// by the program's name: it may still be a hot-restart predecessor's.
fn nptv6_egress_link(ifindex: i64) -> Option<u32> {
    use crate::kernel_nptv6_linux::{KERNEL_NPTV6_EGRESS_L3_PROGRAM_NAME, KERNEL_NPTV6_EGRESS_PROGRAM_NAME};
    let attached = bpflink::query_programs(ifindex as i32, AttachType::TCX_EGRESS).ok()?;
    let translates = |id: u32| {
        Program::from_id(id).is_ok_and(|prog| [KERNEL_NPTV6_EGRESS_PROGRAM_NAME, KERNEL_NPTV6_EGRESS_L3_PROGRAM_NAME].contains(&prog.name()))
    };
    attached.programs.iter().find(|item| translates(item.id)).and_then(|item| item.link_id())
}

/// Go `attachKernelXDPPluginTCFallback`: a tcx link anchored after the
/// previous position (or before the next one, or at the head, at egress
/// after the NPTv6 program), or a cls_bpf filter at the position's priority.
pub fn attach_kernel_xdp_plugin_tc_fallback(
    key: &KernelAttachmentKey,
    name: &str,
    prog: Option<&Program>,
    previous: Option<&KernelXDPPluginTCFallback>,
    next: Option<&KernelXDPPluginTCFallback>,
) -> Result<KernelXDPPluginTCFallback> {
    let Some(prog) = prog else { return Err(anyhow!("tc fallback program is not loaded")) };
    if key.tcx {
        // The head of the list runs before the core, wherever the core put
        // its own links; later positions keep hook order.
        let attach = |anchor| {
            bpflink::attach_tcx(&bpflink::TcxOptions {
                interface: key.link_index as i32,
                program: prog,
                attach: kernel_xdp_plugin_tc_attach_type(key),
                anchor: Some(anchor),
                expected_revision: 0,
            })
        };
        let link = match (previous.and_then(KernelXDPPluginTCFallback::live_link_id), next) {
            (Some(id), _) => attach(Anchor::AfterLinkById(id)),
            (None, Some(next)) => attach(Anchor::BeforeLinkById(next.link_id())),
            (None, None) => match if key.parent == HANDLE_MIN_EGRESS { nptv6_egress_link(key.link_index) } else { None } {
                // It may have gone since.
                Some(id) => attach(Anchor::AfterLinkById(id)).or_else(|_| attach(Anchor::Head)),
                None => attach(Anchor::Head),
            },
        }?;
        let slot = new_kernel_tcx_slot(link)?;
        return Ok(KernelXDPPluginTCFallback { key: *key, name: name.to_string(), slot: Some(Arc::new(Mutex::new(slot))), ..Default::default() });
    }
    ensure_clsact_qdisc(key.link_index)?;
    let mut position = KernelXDPPluginTCFallback { key: *key, name: name.to_string(), filter: Some(kernel_xdp_plugin_tc_fallback_filter(key)), ..Default::default() };
    position.replace(Some(prog))?;
    Ok(position)
}

/// Go `kernelXDPPluginTCFallbackFilter`.
pub fn kernel_xdp_plugin_tc_fallback_filter(key: &KernelAttachmentKey) -> BpfFilter {
    BpfFilter {
        link_index: key.link_index as i32,
        parent: key.parent,
        priority: key.priority,
        handle: key.handle,
        protocol: ETH_P_ALL,
        fd: -1,
        direct_action: true,
        ..Default::default()
    }
}

/// Go `detachKernelXDPPluginTCFallbacks`: in reverse order; the positions
/// that could not be detached are returned.
pub fn detach_kernel_xdp_plugin_tc_fallbacks(positions: &[KernelXDPPluginTCFallback]) -> (Vec<KernelXDPPluginTCFallback>, Result<()>) {
    let mut pending = Vec::new();
    let mut failures = Vec::new();
    for position in positions.iter().rev() {
        if let Err(err) = position.detach() {
            pending.push(position.clone());
            failures.push(anyhow!("detach tc fallback from {}: {err:#}", xdp_interface_label(position.key.link_index)));
        }
    }
    (pending, join_error_list(failures))
}

/// Go `detachStaleKernelXDPPluginTCFallbacks`: takes down the positions of
/// `old` that `next` no longer uses.
pub fn detach_stale_kernel_xdp_plugin_tc_fallbacks(
    old: &[KernelXDPPluginTCFallback],
    next: &[KernelXDPPluginTCFallback],
) -> (Vec<KernelXDPPluginTCFallback>, Result<()>) {
    let active: BTreeSet<KernelAttachmentKey> = next.iter().map(|position| position.key).collect();
    let stale: Vec<KernelXDPPluginTCFallback> = old.iter().filter(|position| !active.contains(&position.key)).cloned().collect();
    detach_kernel_xdp_plugin_tc_fallbacks(&stale)
}

/// Go `kernelXDPPluginTCFallbacksPresent`: the kernel still runs every
/// position, whichever program it holds.
pub fn kernel_xdp_plugin_tc_fallbacks_present(positions: &[KernelXDPPluginTCFallback]) -> bool {
    let mut tcx_links: BTreeMap<(i64, u32), BTreeSet<u32>> = BTreeMap::new();
    let mut filters: BTreeMap<(i64, u32), Vec<tcnl::Filter>> = BTreeMap::new();
    for position in positions {
        let which = (position.key.link_index, position.key.parent);
        if position.key.tcx {
            let Some(link_id) = position.live_link_id() else { return false };
            if !tcx_links.contains_key(&which) {
                let Ok(result) = bpflink::query_programs(position.key.link_index as i32, kernel_xdp_plugin_tc_attach_type(&position.key)) else {
                    return false;
                };
                tcx_links.insert(which, result.programs.iter().filter_map(|prog| prog.link_id()).collect());
            }
            if !tcx_links[&which].contains(&link_id) {
                return false;
            }
            continue;
        }
        if !filters.contains_key(&which) {
            let Ok(list) = tcnl::filter_list(position.key.link_index as i32, position.key.parent) else { return false };
            filters.insert(which, list);
        }
        let found = filters[&which].iter().any(|filter| filter.bpf.is_some() && filter.priority == position.key.priority && filter.handle == position.key.handle);
        if !found {
            return false;
        }
    }
    true
}

/// Go `kernelXDPPluginTCFallbackInterfaces`: the interfaces that run some
/// hook's tc_fallback; egress positions do not count.
pub fn kernel_xdp_plugin_tc_fallback_interfaces(positions: &[KernelXDPPluginTCFallback]) -> BTreeSet<i64> {
    positions.iter().filter(|position| !position.egress()).map(|position| position.key.link_index).collect()
}

/// Go `kernelXDPPluginTCEgressCount`.
pub fn kernel_xdp_plugin_tc_egress_count(positions: &[KernelXDPPluginTCFallback]) -> usize {
    positions.iter().filter(|position| position.egress()).count()
}

/// Go `kernelXDPPluginTCFallbackMetadata`: the positions as handoff
/// metadata, by interface, ingress (ffff:fff2) before egress (ffff:fff3),
/// then priority.
pub fn kernel_xdp_plugin_tc_fallback_metadata(positions: &[KernelXDPPluginTCFallback]) -> Vec<KernelHotRestartTCAttachment> {
    let mut out: Vec<KernelHotRestartTCAttachment> = positions
        .iter()
        .map(|position| KernelHotRestartTCAttachment {
            link_index: position.key.link_index,
            parent: position.key.parent,
            priority: position.key.priority,
            handle: position.key.handle,
            tcx: position.key.tcx,
        })
        .collect();
    out.sort_by(|a, b| (a.link_index, a.parent, a.priority).cmp(&(b.link_index, b.parent, b.priority)));
    out
}

/// Go `kernelXDPPluginTCFallbackKeyFromMetadata`: the key of a recorded
/// position, when it is one of this layout's.
pub fn kernel_xdp_plugin_tc_fallback_key_from_metadata(item: &KernelHotRestartTCAttachment) -> Option<KernelAttachmentKey> {
    let key = KernelAttachmentKey { link_index: item.link_index, parent: item.parent, priority: item.priority, handle: item.handle, tcx: item.tcx };
    let position = kernel_xdp_plugin_tc_fallback_position(&key);
    let egress = item.parent == HANDLE_MIN_EGRESS;
    if item.link_index <= 0 || (item.parent != HANDLE_MIN_INGRESS && !egress) || position < 0 || position >= KERNEL_XDP_PLUGIN_TC_FALLBACK_MAX_PER_INTERFACE as i64 {
        return None;
    }
    if key != kernel_xdp_plugin_tc_position_key(item.link_index, position as usize, item.tcx, egress) {
        return None;
    }
    Some(key)
}

/// Go `kernelXDPPluginTCFallbackPinPath`:
/// `<xdp-plugin engine dir>/tc-fallback-links/<ifindex>-<position>` (or
/// `-e<position>` at egress).
pub fn kernel_xdp_plugin_tc_fallback_pin_path(key: &KernelAttachmentKey) -> PathBuf {
    let position = kernel_xdp_plugin_tc_fallback_position(key);
    let name = if key.parent == HANDLE_MIN_EGRESS { format!("{}-e{position}", key.link_index) } else { format!("{}-{position}", key.link_index) };
    kernel_hot_restart_engine_dir(KERNEL_XDP_PLUGIN_RUNTIME_ENGINE).join(KERNEL_XDP_PLUGIN_TC_FALLBACK_PIN_DIR).join(name)
}

/// Go `pinKernelXDPPluginTCFallbacks`: keeps the tcx links attached after
/// this process exits; cls_bpf filters stay on their own. The successor
/// opens the pins and swaps the programs in place.
pub fn pin_kernel_xdp_plugin_tc_fallbacks(positions: &[KernelXDPPluginTCFallback]) -> Result<()> {
    for position in positions {
        if !position.key.tcx {
            continue;
        }
        let Some(slot) = position.slot.as_ref() else { continue };
        let mut slot = slot.lock();
        let Some(link) = slot.link.as_mut() else { continue };
        let path = kernel_xdp_plugin_tc_fallback_pin_path(&position.key);
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).map_err(|err| anyhow!("create tc fallback pin dir: {err}"))?;
        }
        // A link adopted from a pin still remembers that path.
        let _ = link.unpin();
        let _ = std::fs::remove_file(&path);
        link.pin(&path.to_string_lossy())
            .map_err(|err| anyhow!("pin tc fallback on {}: {err}", xdp_interface_label(position.key.link_index)))?;
    }
    Ok(())
}

/// Go `loadKernelXDPPluginTCFallbackPredecessor`: opens a position a
/// predecessor left for this process.
pub fn load_kernel_xdp_plugin_tc_fallback_predecessor(key: &KernelAttachmentKey) -> Option<KernelXDPPluginTCFallback> {
    if !key.tcx {
        return Some(KernelXDPPluginTCFallback { key: *key, filter: Some(kernel_xdp_plugin_tc_fallback_filter(key)), ..Default::default() });
    }
    let path = kernel_xdp_plugin_tc_fallback_pin_path(key);
    let link = match Link::load_pinned(&path.to_string_lossy()) {
        Ok(link) => link,
        Err(err) => {
            if err.raw_os_error() != Some(2) {
                log::printf!("xdp plugin pipeline hot restart: open tc fallback pin {}: {err}", path.display());
            }
            return None;
        }
    };
    let slot = new_kernel_tcx_slot(link).ok()?;
    Some(KernelXDPPluginTCFallback { key: *key, slot: Some(Arc::new(Mutex::new(slot))), ..Default::default() })
}

/// Go `detachKernelXDPPluginTCFallbackMetadata`: takes down positions
/// recorded by a predecessor or a crashed owner. A tcx link that no pin
/// keeps went away with its process.
pub fn detach_kernel_xdp_plugin_tc_fallback_metadata(items: &[KernelHotRestartTCAttachment]) -> Result<()> {
    let mut failures = Vec::new();
    for item in items {
        let Some(key) = kernel_xdp_plugin_tc_fallback_key_from_metadata(item) else { continue };
        let Some(position) = load_kernel_xdp_plugin_tc_fallback_predecessor(&key) else { continue };
        if let Err(err) = position.detach() {
            failures.push(anyhow!("detach tc fallback from {}: {err:#}", xdp_interface_label(key.link_index)));
        }
    }
    join_error_list(failures)
}

#[cfg(test)]
pub(crate) mod tests;
