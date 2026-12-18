//! Reply programs no rule plans any more. An in-place reconcile keeps the
//! positions it does not plan, because connections of the replaced rules may
//! still need them. On a LAN port the reply program left by the last port
//! forward would then look at every packet the LAN sends out, for nothing.
//! So the reconcile detaches the reply positions it does not plan as soon as
//! no flow is keyed on their interface, and the full maintenance passes try
//! the ones that still had flows again.

use std::collections::BTreeSet;

use anyhow::Result;
use veer_ebpf::{netlink as tcnl, Map};
use veer_gocompat::log;

use crate::kernel_runtime::KERNEL_ENGINE_TC;
use crate::kernel_runtime_hotrestart_linux::write_kernel_runtime_metadata;
use crate::kernel_runtime_linux::{
    coll_map, delete_kernel_attachment, iterate_flows_v4, iterate_flows_v6, kernel_attachment_key_set, KernelAttachment, KernelAttachmentKey,
    TcRuntimeState, KERNEL_FLOW_FLAG_FRONT_ENTRY, KERNEL_IF_PARENT_MAP_NAME, KERNEL_REPLY_FILTER_PRIO, KERNEL_REPLY_FILTER_PRIO_V6,
};
use crate::kernel_runtime_view_linux::{kernel_runtime_map_refs_from_collection, KernelRuntimeMapRefs};

impl KernelAttachmentKey {
    /// Whether the position is the core's reply program on an ingress hook.
    pub fn is_reply_ingress(&self) -> bool {
        self.parent == tcnl::HANDLE_MIN_INGRESS && (self.priority == KERNEL_REPLY_FILTER_PRIO || self.priority == KERNEL_REPLY_FILTER_PRIO_V6)
    }
}

/// The reply positions of `attachments` that `planned` does not hold.
pub fn unplanned_reply_positions(attachments: &[KernelAttachment], planned: &[KernelAttachment]) -> BTreeSet<KernelAttachmentKey> {
    let planned = kernel_attachment_key_set(planned);
    attachments.iter().filter_map(|att| att.key()).filter(|key| key.is_reply_ingress() && !planned.contains(key)).collect()
}

/// The interfaces the reply entries of every flow bank are keyed on.
pub fn kernel_reply_flow_interfaces(refs: &KernelRuntimeMapRefs<'_>) -> Result<BTreeSet<u32>> {
    let mut used = BTreeSet::new();
    for flows in [refs.flows_v4, refs.flows_old_v4].into_iter().flatten() {
        let err = iterate_flows_v4(flows, false, |key, value| {
            if value.flags & KERNEL_FLOW_FLAG_FRONT_ENTRY == 0 {
                used.insert(key.if_index);
            }
        });
        if let Some(err) = err {
            return Err(anyhow::Error::from(err).context("iterate kernel IPv4 flows map for reply interfaces"));
        }
    }
    for flows in [refs.flows_v6, refs.flows_old_v6].into_iter().flatten() {
        let err = iterate_flows_v6(flows, |key, value| {
            if value.flags & KERNEL_FLOW_FLAG_FRONT_ENTRY == 0 {
                used.insert(key.if_index);
            }
        });
        if let Some(err) = err {
            return Err(err.context("iterate kernel IPv6 flows map for reply interfaces"));
        }
    }
    Ok(used)
}

/// Whether the reply program on `ifindex` can find an entry keyed on one of
/// `used`: it looks under the interface itself and, for a bridge port or a
/// VLAN, under the parent the rules gave it (`resolve_parent_ifindex`).
fn reply_interface_in_use(ifindex: i64, parents: Option<&Map>, used: &BTreeSet<u32>) -> bool {
    let ifindex = ifindex as u32;
    if used.contains(&ifindex) {
        return true;
    }
    match parents.map(|m| m.lookup::<u32, u32>(&ifindex)) {
        Some(Ok(parent)) => used.contains(&parent),
        Some(Err(err)) => !err.is_key_not_exist(),
        None => false,
    }
}

impl TcRuntimeState {
    /// Detaches the unplanned reply positions no flow can need, given the
    /// interfaces the reply entries are keyed on. Returns how many.
    pub fn detach_idle_replies_locked(&mut self, used: &BTreeSet<u32>) -> usize {
        let Some(coll) = self.coll.clone() else { return 0 };
        let parents = coll_map(&coll, KERNEL_IF_PARENT_MAP_NAME);
        let idle: BTreeSet<KernelAttachmentKey> =
            self.unplanned_replies.iter().filter(|key| !reply_interface_in_use(key.link_index, parents, used)).copied().collect();
        if idle.is_empty() {
            return 0;
        }
        let mut detached = 0;
        self.attachments.retain(|att| {
            if !att.key().is_some_and(|key| idle.contains(&key)) {
                return true;
            }
            delete_kernel_attachment(att);
            detached += 1;
            false
        });
        self.unplanned_replies.retain(|key| !idle.contains(key));
        if detached > 0 {
            log::printf!("kernel dataplane: detached {detached} reply program(s) no rule or connection uses any more");
        }
        detached
    }

    /// The same at the end of an in-place reconcile, where most of them go:
    /// it has purged the flows of the rules it replaced. Nothing is scanned
    /// while a purge is still owed or a rule's flows wait for its return.
    pub fn detach_idle_replies_after_reconcile_locked(&mut self) -> usize {
        if self.unplanned_replies.is_empty() || !self.flow_purge_retry.targets.is_empty() || !self.deferred_flows.items.is_empty() {
            return 0;
        }
        let Some(coll) = self.coll.clone() else { return 0 };
        match kernel_reply_flow_interfaces(&kernel_runtime_map_refs_from_collection(Some(&coll))) {
            Ok(used) => self.detach_idle_replies_locked(&used),
            Err(err) => {
                log::printf!("kernel dataplane reconcile: check unused reply programs: {err:#}");
                0
            }
        }
    }

    /// The same at the end of a full maintenance pass; the successor of a
    /// hot restart must not look for the positions that went.
    pub fn detach_idle_replies_after_maintenance_locked(&mut self, used: &BTreeSet<u32>) {
        if self.detach_idle_replies_locked(used) == 0 || self.attachments.is_empty() {
            return;
        }
        if let Err(err) = write_kernel_runtime_metadata(KERNEL_ENGINE_TC, &self.runtime_metadata()) {
            log::printf!("kernel dataplane runtime metadata: refresh tc runtime metadata after detaching reply programs failed: {err:#}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kernel_runtime_linux::{KERNEL_FORWARD_FILTER_PRIO, KERNEL_REPLY_FILTER_HANDLE};

    fn attachment(ifindex: i32, parent: u32, priority: u16) -> KernelAttachment {
        let filter = tcnl::BpfFilter {
            link_index: ifindex,
            parent,
            priority,
            handle: tcnl::make_handle(0, KERNEL_REPLY_FILTER_HANDLE),
            ..Default::default()
        };
        KernelAttachment { filter: Some(filter), ..Default::default() }
    }

    #[test]
    fn only_the_reply_programs_no_plan_holds_are_unplanned() {
        let wan = attachment(2, tcnl::HANDLE_MIN_INGRESS, KERNEL_REPLY_FILTER_PRIO);
        let lan = attachment(3, tcnl::HANDLE_MIN_INGRESS, KERNEL_REPLY_FILTER_PRIO);
        let lan_v6 = attachment(3, tcnl::HANDLE_MIN_INGRESS, KERNEL_REPLY_FILTER_PRIO_V6);
        let lan_forward = attachment(3, tcnl::HANDLE_MIN_INGRESS, KERNEL_FORWARD_FILTER_PRIO);
        let lan_egress = attachment(3, tcnl::HANDLE_MIN_EGRESS, KERNEL_REPLY_FILTER_PRIO);
        let kept = [wan.clone(), lan.clone(), lan_v6.clone(), lan_forward, lan_egress];
        let want: BTreeSet<KernelAttachmentKey> = [&lan, &lan_v6].iter().filter_map(|att| att.key()).collect();
        assert_eq!(unplanned_reply_positions(&kept, &[wan]), want);
        assert!(unplanned_reply_positions(&kept, &kept).is_empty());
    }

    #[test]
    fn an_interface_with_flows_keeps_its_reply_program() {
        let used = BTreeSet::from([7]);
        assert!(reply_interface_in_use(7, None, &used));
        assert!(!reply_interface_in_use(8, None, &used));
    }
}
