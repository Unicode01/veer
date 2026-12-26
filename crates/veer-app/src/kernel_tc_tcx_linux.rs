//! Port of internal/app/kernel_tc_tcx_linux.go: the core TC programs on
//! the device's tcx program list (Linux 6.6+) instead of cls_bpf filters.
//!
//! tcx programs run before any cls_bpf filter and use the same verdicts,
//! except that tcx has no TC_ACT_STOLEN: it continues with the next
//! program instead. Plugin stages run as tail calls of the core programs,
//! so the plugin contract excludes TC_ACT_STOLEN; a plugin that took a
//! packet over returns a redirect without a target device
//! (veer_tc_consumed), which both attach APIs treat alike.
//!
//! State: a position's link lives in a [`KernelTCXSlot`] shared (`Arc`) by
//! the attachment lists of consecutive reconciles, as Go's `*kernelTCXSlot`
//! is, so a rollback through an older list reaches the current link. The
//! slot's mutex only guards the link handle; callers hold the runtime's
//! state lock around attach and detach as Go held `rt.mu`. The link pin
//! paths and the predecessor link loading are veer-ebpf's
//! (`hotrestart::tcx_link_pin_path`, `hotrestart::pins`).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use anyhow::{anyhow, Result};
use veer_ebpf::hotrestart::{self, TcPosition};
use veer_ebpf::link::{self as bpflink, Anchor, Link};
use veer_ebpf::netlink as tcnl;
use veer_ebpf::{AttachType, Program};
use veer_gocompat::log;

use crate::gosync::Mutex;
use crate::kernel_runtime_capability_linux::detect_kernel_runtime_capabilities;
use crate::kernel_runtime_linux::{KernelAttachment, KernelAttachmentKey, KernelAttachmentPlan};

/// Go `kernelTCXSupported`: the kernel has tcx (the capability probe runs
/// once per process).
pub fn kernel_tcx_supported() -> bool {
    detect_kernel_runtime_capabilities().tcx_attach.available
}

/// Go `kernelTCXSlot`: the link of one core program position.
#[derive(Debug, Default)]
pub struct KernelTCXSlot {
    pub link: Option<Link>,
    pub link_id: u32,
}

/// Go `kernelTCXAttachment`. `prog` is a second handle of the program this
/// attachment put into the slot, `None` for a slot adopted from a
/// hot-restart predecessor.
#[derive(Debug, Default)]
pub struct KernelTCXAttachment {
    pub key: KernelAttachmentKey,
    pub name: String,
    pub prog: Option<Program>,
    pub slot: Arc<Mutex<KernelTCXSlot>>,
}

/// Go `kernelTCXAttachType`.
pub fn kernel_tcx_attach_type(parent: u32) -> AttachType {
    if parent == tcnl::HANDLE_MIN_EGRESS {
        AttachType::TCX_EGRESS
    } else {
        AttachType::TCX_INGRESS
    }
}

/// Go `newKernelTCXSlot`.
pub fn new_kernel_tcx_slot(link: Link) -> Result<KernelTCXSlot> {
    let link_id = link.info()?.id;
    Ok(KernelTCXSlot { link: Some(link), link_id })
}

/// Go `findKernelTCXSlot`: the live slot of a position among the lists.
pub fn find_kernel_tcx_slot(key: &KernelAttachmentKey, attachments: &[&[KernelAttachment]]) -> Option<Arc<Mutex<KernelTCXSlot>>> {
    attachments
        .iter()
        .flat_map(|list| list.iter())
        .filter_map(|att| att.tcx.as_ref())
        .find(|tcx| tcx.key == *key && tcx.slot.lock().link.is_some())
        .map(|tcx| tcx.slot.clone())
}

/// Go `kernelTCXAnchor`: keeps the core programs of one hook in priority
/// order, as the cls_bpf priorities do: reply before forward, IPv4 before
/// IPv6. Only links the kernel still lists for the hook are used as
/// anchors. The NPTv6 program goes to the head of an egress list, ahead of
/// the egress programs of XDP plugins (kernel_plugin_xdp_tc_fallback_linux),
/// and is no anchor there: what follows it would run ahead of those too.
pub fn kernel_tcx_anchor(key: &KernelAttachmentKey, attachments: &[&[KernelAttachment]]) -> Result<Option<Anchor>> {
    if key.is_nptv6() && key.parent == tcnl::HANDLE_MIN_EGRESS {
        return Ok(Some(Anchor::Head));
    }
    let result = bpflink::query_programs(key.link_index as i32, kernel_tcx_attach_type(key.parent))?;
    let attached: BTreeSet<u32> = result.programs.iter().filter_map(|prog| prog.link_id()).collect();
    let mut before: Option<(u16, u32)> = None;
    let mut after: Option<(u16, u32)> = None;
    for other in attachments.iter().flat_map(|list| list.iter()).filter_map(|att| att.tcx.as_ref()) {
        if other.key == *key || other.key.link_index != key.link_index || other.key.parent != key.parent {
            continue;
        }
        if other.key.is_nptv6() && key.parent == tcnl::HANDLE_MIN_EGRESS {
            continue;
        }
        let link_id = {
            let slot = other.slot.lock();
            if slot.link.is_none() {
                continue;
            }
            slot.link_id
        };
        if !attached.contains(&link_id) {
            continue;
        }
        let priority = other.key.priority;
        if priority > key.priority {
            if before.is_none_or(|(p, _)| priority < p) {
                before = Some((priority, link_id));
            }
        } else if after.is_none_or(|(p, _)| priority > p) {
            after = Some((priority, link_id));
        }
    }
    Ok(match (before, after) {
        (Some((_, id)), _) => Some(Anchor::BeforeLinkById(id)),
        (None, Some((_, id))) => Some(Anchor::AfterLinkById(id)),
        (None, None) => None,
    })
}

/// Go `attachKernelTCX`: points the position of `plan` at `plan.prog`. A
/// link that already holds the position is updated in place, which swaps
/// the program atomically like FilterReplace does for a cls_bpf filter.
pub fn attach_kernel_tcx(plan: &KernelAttachmentPlan<'_>, live: &[&[KernelAttachment]]) -> Result<KernelAttachment> {
    let Some(prog) = plan.prog else {
        return Err(anyhow!("tc program {} is unavailable", veer_gocompat::fmt::quote(plan.name)));
    };
    let slot = find_kernel_tcx_slot(&plan.key, live);
    if let Some(slot) = &slot {
        let updated = {
            let guard = slot.lock();
            match guard.link.as_ref() {
                Some(link) => match link.update(prog) {
                    Ok(()) => Ok(()),
                    Err(err) => Err((guard.link_id, err)),
                },
                None => Err((guard.link_id, veer_ebpf::Error::msg("link closed"))),
            }
        };
        match updated {
            Ok(()) => return Ok(new_kernel_tcx_attachment(plan, prog, slot.clone())),
            Err((link_id, err)) => {
                // The device of the link went away; only a new link can
                // serve the position.
                log::printf!("kernel dataplane attach: replace tcx link {link_id} of {} on ifindex {}: {err}", plan.name, plan.ifindex);
                detach_kernel_tcx_slot(slot);
            }
        }
    }
    let anchor = kernel_tcx_anchor(&plan.key, live).map_err(|err| err.context("query tcx programs"))?;
    let link = bpflink::attach_tcx(&bpflink::TcxOptions {
        interface: plan.ifindex as i32,
        program: prog,
        attach: kernel_tcx_attach_type(plan.key.parent),
        anchor,
        expected_revision: 0,
    })?;
    let created = match new_kernel_tcx_slot(link) {
        Ok(created) => created,
        Err(err) => return Err(err.context("read tcx link info")),
    };
    let slot = match slot {
        None => Arc::new(Mutex::new(created)),
        Some(slot) => {
            *slot.lock() = created;
            slot
        }
    };
    Ok(new_kernel_tcx_attachment(plan, prog, slot))
}

/// Go `newKernelTCXAttachment`.
pub fn new_kernel_tcx_attachment(plan: &KernelAttachmentPlan<'_>, prog: &Program, slot: Arc<Mutex<KernelTCXSlot>>) -> KernelAttachment {
    KernelAttachment {
        filter: None,
        tcx: Some(Arc::new(KernelTCXAttachment { key: plan.key, name: plan.name.to_string(), prog: prog.try_clone().ok(), slot })),
    }
}

/// Go `detachKernelTCXSlot`: takes the program off the hook even while a
/// pin still refers to the link.
pub fn detach_kernel_tcx_slot(slot: &Arc<Mutex<KernelTCXSlot>>) {
    let mut slot = slot.lock();
    let Some(mut link) = slot.link.take() else { return };
    let _ = link.detach();
    let _ = link.unpin();
    link.close();
    slot.link_id = 0;
}

/// Go `observeKernelTCXAttachments`: which tcx positions among `keys` the
/// kernel still runs, and with which program. Go filled
/// `kernelAttachmentObservation`s (group 3b-3's view code); this returns
/// the program ID per position, which that code turns into observations
/// (present, BPF, direct action).
pub fn observe_kernel_tcx_attachments(keys: &[KernelAttachmentKey], attachments: &[KernelAttachment]) -> BTreeMap<KernelAttachmentKey, u32> {
    let mut slots: BTreeMap<KernelAttachmentKey, u32> = BTreeMap::new();
    for tcx in attachments.iter().filter_map(|att| att.tcx.as_ref()) {
        let slot = tcx.slot.lock();
        if slot.link.is_some() {
            slots.insert(tcx.key, slot.link_id);
        }
    }
    let mut attached_by_hook: BTreeMap<(i64, u32), Option<BTreeMap<u32, u32>>> = BTreeMap::new();
    let mut observed = BTreeMap::new();
    for key in keys {
        let Some(&link_id) = slots.get(key) else { continue };
        if !key.tcx {
            continue;
        }
        let attached = attached_by_hook.entry((key.link_index, key.parent)).or_insert_with(|| {
            bpflink::query_programs(key.link_index as i32, kernel_tcx_attach_type(key.parent))
                .ok()
                .map(|result| result.programs.iter().filter_map(|prog| prog.link_id().map(|id| (id, prog.id))).collect())
        });
        if let Some(program_id) = attached.as_ref().and_then(|attached| attached.get(&link_id)) {
            observed.insert(*key, *program_id);
        }
    }
    observed
}

/// Go's `kernelHotRestartTCAttachment` of a position (veer-ebpf's
/// `TcPosition`).
pub fn kernel_tcx_position(key: &KernelAttachmentKey) -> TcPosition {
    TcPosition { link_index: key.link_index as i32, parent: key.parent, priority: key.priority, handle: key.handle, tcx: key.tcx }
}

/// Go `kernelHotRestartTCXLinkPinPath`.
pub fn kernel_hot_restart_tcx_link_pin_path(key: &KernelAttachmentKey) -> std::path::PathBuf {
    hotrestart::tcx_link_pin_path(&kernel_tcx_position(key))
}

/// Go `pinKernelTCXAttachments`: keeps the tcx links attached after this
/// process exits. The successor opens the pins and updates the links in
/// place; a successor that does not know tcx removes the pins with the rest
/// of the handoff state, which detaches the links.
pub fn pin_kernel_tcx_attachments(attachments: &[KernelAttachment]) -> Result<()> {
    let mut created = false;
    for tcx in attachments.iter().filter_map(|att| att.tcx.as_ref()) {
        let mut slot = tcx.slot.lock();
        let Some(link) = slot.link.as_mut() else { continue };
        let path = kernel_hot_restart_tcx_link_pin_path(&tcx.key);
        if !created {
            if let Some(dir) = path.parent() {
                std::fs::create_dir_all(dir).map_err(|err| anyhow::Error::from(err).context("create tcx link pin dir"))?;
            }
            created = true;
        }
        // A link adopted from a pin still remembers that path, and Pin
        // returns early for the path a link remembers.
        let _ = link.unpin();
        let _ = std::fs::remove_file(&path);
        link.pin(&path.to_string_lossy()).map_err(|err| {
            anyhow::Error::from(err).context(format!("pin tcx link of {} on ifindex {}", tcx.name, tcx.key.link_index))
        })?;
    }
    Ok(())
}

/// Go `loadKernelTCXPredecessorAttachment`: the predecessor's pinned link
/// at a position, if any.
pub fn load_kernel_tcx_predecessor_attachment(item: &TcPosition) -> Option<KernelAttachment> {
    let key = KernelAttachmentKey { link_index: item.link_index as i64, parent: item.parent, priority: item.priority, handle: item.handle, tcx: true };
    let path = kernel_hot_restart_tcx_link_pin_path(&key);
    let link = match Link::load_pinned(&path.to_string_lossy()) {
        Ok(link) => link,
        Err(err) => {
            if path.exists() {
                log::printf!("kernel dataplane hot restart: open tcx link pin {}: {err}", path.display());
            }
            return None;
        }
    };
    let slot = match new_kernel_tcx_slot(link) {
        Ok(slot) => slot,
        Err(err) => {
            log::printf!("kernel dataplane hot restart: read tcx link pin {}: {err:#}", path.display());
            return None;
        }
    };
    Some(KernelAttachment {
        filter: None,
        tcx: Some(Arc::new(KernelTCXAttachment { key, name: String::new(), prog: None, slot: Arc::new(Mutex::new(slot)) })),
    })
}

/// Go `detachKernelTCXPredecessorLinks`: drops the links a predecessor
/// pinned for a handoff that will not happen.
pub fn detach_kernel_tcx_predecessor_links(items: &[TcPosition]) {
    for item in items.iter().filter(|item| item.tcx) {
        if let Some(KernelAttachment { tcx: Some(tcx), .. }) = load_kernel_tcx_predecessor_attachment(item) {
            detach_kernel_tcx_slot(&tcx.slot);
        }
    }
}

/// Go `closeKernelTCXAttachments`: releases this process's references
/// without detaching; pins, if any, keep the links attached.
pub fn close_kernel_tcx_attachments(attachments: &[KernelAttachment]) {
    for tcx in attachments.iter().filter_map(|att| att.tcx.as_ref()) {
        let mut slot = tcx.slot.lock();
        if let Some(link) = slot.link.take() {
            link.close();
        }
        slot.link_id = 0;
    }
}

#[cfg(test)]
mod tests {
    //! kernel_tc_tcx_linux_test.go (TestDesiredKernelAttachmentPlans... and
    //! TestKernelAttachmentKeys... are in kernel_runtime_linux.rs; the
    //! metadata test is group 3b-5's).
    use veer_ebpf::asm::Instruction;
    use veer_ebpf::{ProgramSpec, ProgramType};
    use veer_sys::netlink;

    use super::*;
    use crate::kernel_runtime_linux::{
        TcRuntimeState, KERNEL_FORWARD_FILTER_HANDLE, KERNEL_FORWARD_FILTER_HANDLE_V6, KERNEL_FORWARD_FILTER_PRIO, KERNEL_FORWARD_FILTER_PRIO_V6,
        KERNEL_REPLY_FILTER_HANDLE, KERNEL_REPLY_FILTER_PRIO,
    };
    use crate::kernel_nptv6_linux::{KERNEL_NPTV6_FILTER_HANDLE, KERNEL_NPTV6_FILTER_PRIO};

    #[test]
    fn attach_types_and_positions_follow_go() {
        assert_eq!(kernel_tcx_attach_type(tcnl::HANDLE_MIN_EGRESS), AttachType::TCX_EGRESS);
        assert_eq!(kernel_tcx_attach_type(tcnl::HANDLE_MIN_INGRESS), AttachType::TCX_INGRESS);
        let key = KernelAttachmentKey { link_index: 7, parent: tcnl::HANDLE_MIN_INGRESS, priority: 20, handle: tcnl::make_handle(0, 10), tcx: true };
        assert!(kernel_hot_restart_tcx_link_pin_path(&key).ends_with("tc/tcx-links/7-fffffff2-20-a"));
        assert!(find_kernel_tcx_slot(&key, &[]).is_none());
        assert!(observe_kernel_tcx_attachments(&[key], &[]).is_empty());
    }

    fn program(name: &str) -> Program {
        let spec = ProgramSpec::new(name, ProgramType::SCHED_CLS, AttachType::NONE, vec![Instruction::mov64_imm(0, -1), Instruction::exit()], "GPL");
        Program::new(&spec).expect("load program")
    }

    fn plan<'a>(ifindex: i64, priority: u16, handle: u16, name: &'static str, prog: &'a Program) -> KernelAttachmentPlan<'a> {
        KernelAttachmentPlan {
            key: KernelAttachmentKey { link_index: ifindex, parent: tcnl::HANDLE_MIN_INGRESS, priority, handle: tcnl::make_handle(0, handle), tcx: true },
            ifindex,
            priority,
            handle_minor: handle,
            name,
            prog: Some(prog),
            reply: false,
            attach: 0,
            nptv6: false,
        }
    }

    // TestKernelTCXAttachmentLifecycle (the parts of this group: attach
    // order, in-place update, rollback, pins and predecessor links; the
    // observations and metadata are groups 3b-3's and 3b-5's). Runs in the
    // test's private network namespace with VEER_TEST_BPFFS set.
    #[test]
    #[ignore = "needs root, tcx (Linux 6.6+) and VEER_TEST_BPFFS"]
    fn root_kernel_tcx_attachment_lifecycle() {
        let Ok(bpffs) = std::env::var("VEER_TEST_BPFFS") else { return };
        if !kernel_tcx_supported() {
            eprintln!("skipped: kernel has no tcx");
            return;
        }
        let _ = veer_ebpf::features::remove_memlock();
        std::env::set_var("VEER_BPF_STATE_DIR", format!("{bpffs}/veer-tcx-test-{}", std::process::id()));
        let mut attrs = netlink::LinkAttrs::new();
        attrs.name = "tcxlife0".into();
        let _ = netlink::link_del(&netlink::Link::new(attrs.clone(), netlink::LinkKind::Dummy));
        netlink::link_add(&mut netlink::Link::new(attrs, netlink::LinkKind::Dummy)).expect("add dummy");
        let ifindex = netlink::link_by_name("tcxlife0").unwrap().attrs().index as i64;
        let chain = || -> Vec<u32> { bpflink::query_programs(ifindex as i32, AttachType::TCX_INGRESS).unwrap().programs.iter().map(|p| p.id).collect() };
        let id = |p: &Program| p.info().unwrap().id().unwrap();

        let (forward_old, reply_old) = (program("fwd_old"), program("reply_old"));
        let (forward_new, reply_new) = (program("fwd_new"), program("reply_new"));
        let mut rt = TcRuntimeState::default();
        let mut attachments = Vec::new();
        // Forward first: the reply program still has to run before it.
        rt.attach_program_locked(&mut attachments, &plan(ifindex, KERNEL_FORWARD_FILTER_PRIO, KERNEL_FORWARD_FILTER_HANDLE, "forward", &forward_old), &[])
            .unwrap();
        rt.attach_program_locked(&mut attachments, &plan(ifindex, KERNEL_REPLY_FILTER_PRIO, KERNEL_REPLY_FILTER_HANDLE, "reply", &reply_old), &[])
            .unwrap();
        rt.attachments = attachments;
        assert_eq!(chain(), vec![id(&reply_old), id(&forward_old)]);
        let forward_link = rt.attachments[0].tcx.as_ref().unwrap().slot.lock().link_id;

        // A reconcile updates the existing links in place, and its rollback
        // puts the previous programs back.
        let mut installed = Vec::new();
        let live = rt.attachments.clone();
        rt.attach_program_locked(&mut installed, &plan(ifindex, KERNEL_REPLY_FILTER_PRIO, KERNEL_REPLY_FILTER_HANDLE, "reply", &reply_new), &live).unwrap();
        rt.attach_program_locked(&mut installed, &plan(ifindex, KERNEL_FORWARD_FILTER_PRIO, KERNEL_FORWARD_FILTER_HANDLE, "forward", &forward_new), &live)
            .unwrap();
        assert_eq!(chain(), vec![id(&reply_new), id(&forward_new)]);
        assert_eq!(installed[1].tcx.as_ref().unwrap().slot.lock().link_id, forward_link);
        let keys: Vec<KernelAttachmentKey> = installed.iter().map(|att| att.tcx.as_ref().unwrap().key).collect();
        let observed = observe_kernel_tcx_attachments(&keys, &installed);
        assert_eq!(observed.get(&keys[0]), Some(&id(&reply_new)));
        assert_eq!(observed.get(&keys[1]), Some(&id(&forward_new)));
        let extra = program("fwd_v6");
        rt.attach_program_locked(&mut installed, &plan(ifindex, KERNEL_FORWARD_FILTER_PRIO_V6, KERNEL_FORWARD_FILTER_HANDLE_V6, "forward6", &extra), &live)
            .unwrap();
        assert_eq!(chain(), vec![id(&reply_new), id(&forward_new), id(&extra)]);
        // Go rolls back through discardAttachmentsLocked, whose cls_bpf half
        // is group 3c-10's (PluginDirectTCUpdate); its tcx half is these two
        // steps: the position created in this pass is detached and the
        // existing ones get their previous programs back in place.
        detach_kernel_tcx_slot(&installed[2].tcx.as_ref().unwrap().slot);
        let mut restored = Vec::new();
        rt.attach_program_locked(&mut restored, &plan(ifindex, KERNEL_REPLY_FILTER_PRIO, KERNEL_REPLY_FILTER_HANDLE, "reply", &reply_old), &installed)
            .unwrap();
        rt.attach_program_locked(&mut restored, &plan(ifindex, KERNEL_FORWARD_FILTER_PRIO, KERNEL_FORWARD_FILTER_HANDLE, "forward", &forward_old), &installed)
            .unwrap();
        assert_eq!(chain(), vec![id(&reply_old), id(&forward_old)]);
        assert_eq!(restored[1].tcx.as_ref().unwrap().slot.lock().link_id, forward_link);

        // Handoff: the pins keep the links attached without this process's
        // references, and the successor updates them in place.
        pin_kernel_tcx_attachments(&rt.attachments).unwrap();
        let positions: Vec<TcPosition> = rt.attachments.iter().map(|att| kernel_tcx_position(&att.key().unwrap())).collect();
        close_kernel_tcx_attachments(&rt.attachments);
        assert_eq!(chain(), vec![id(&reply_old), id(&forward_old)]);
        let predecessor: Vec<KernelAttachment> = positions.iter().filter_map(load_kernel_tcx_predecessor_attachment).collect();
        assert_eq!(predecessor.len(), 2);
        let successor = TcRuntimeState::default();
        let mut next = Vec::new();
        successor
            .attach_program_locked(&mut next, &plan(ifindex, KERNEL_REPLY_FILTER_PRIO, KERNEL_REPLY_FILTER_HANDLE, "reply", &reply_new), &predecessor)
            .unwrap();
        successor.delete_stale_attachments_locked(&predecessor, &next);
        hotrestart::clear_state(hotrestart::ENGINE_TC);
        assert_eq!(chain(), vec![id(&reply_new)]);

        // A second handoff from the adopted link pins it again.
        pin_kernel_tcx_attachments(&next).unwrap();
        assert!(kernel_hot_restart_tcx_link_pin_path(&next[0].key().unwrap()).exists(), "adopted link was not pinned again");
        // An abandoned handoff detaches the pinned links.
        close_kernel_tcx_attachments(&next);
        detach_kernel_tcx_predecessor_links(&[kernel_tcx_position(&next[0].key().unwrap())]);
        hotrestart::clear_state(hotrestart::ENGINE_TC);
        assert!(chain().is_empty());

        // On egress the program of an NPTv6 exit is first, then those of XDP
        // plugins, then the core's, whenever each of them comes.
        let egress = |priority, handle, name, prog| {
            let mut plan = plan(ifindex, priority, handle, name, prog);
            plan.key.parent = tcnl::HANDLE_MIN_EGRESS;
            plan
        };
        let chain = || -> Vec<u32> { bpflink::query_programs(ifindex as i32, AttachType::TCX_EGRESS).unwrap().programs.iter().map(|p| p.id).collect() };
        let (nptv6, plugin, forward6) = (program("nptv6"), program("plugin"), program("fwd_v6"));
        for nptv6_first in [true, false] {
            let mut attachments = Vec::new();
            let mut attach = |plan: &KernelAttachmentPlan<'_>| {
                let live = attachments.clone();
                rt.attach_program_locked(&mut attachments, plan, &live).unwrap();
            };
            let exit = egress(KERNEL_NPTV6_FILTER_PRIO, KERNEL_NPTV6_FILTER_HANDLE, "nptv6", &nptv6);
            if nptv6_first {
                attach(&exit);
            }
            let anchor = if nptv6_first { None } else { Some(Anchor::Head) };
            let options = bpflink::TcxOptions { interface: ifindex as i32, program: &plugin, attach: AttachType::TCX_EGRESS, anchor, expected_revision: 0 };
            let observer = bpflink::attach_tcx(&options).unwrap();
            attach(&egress(KERNEL_FORWARD_FILTER_PRIO_V6, KERNEL_FORWARD_FILTER_HANDLE_V6, "forward6", &forward6));
            attach(&egress(KERNEL_FORWARD_FILTER_PRIO, KERNEL_FORWARD_FILTER_HANDLE, "forward", &forward_new));
            attach(&exit);
            assert_eq!(chain(), vec![id(&nptv6), id(&plugin), id(&forward_new), id(&forward6)], "{nptv6_first}");
            attachments.iter().for_each(|att| detach_kernel_tcx_slot(&att.tcx.as_ref().unwrap().slot));
            drop(observer);
            assert!(chain().is_empty());
        }
        let _ = netlink::link_del(&netlink::link_by_name("tcxlife0").unwrap());
    }
}
