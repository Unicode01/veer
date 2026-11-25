//! Port of internal/managednet/repair_linux.go (the host half): re-creating
//! missing or downed managed bridges and re-attaching Proxmox guest links.

use std::collections::BTreeMap;

use anyhow::{anyhow, Result};
use veer_gocompat::strings::equal_fold;
use veer_sys::netlink::{self, link::IFF_UP, Link};
use veer_sys::nlretry;

use crate::helpers::sort_and_dedupe_strings;
use crate::repair_links::{load_pve_bridge_bindings, repair_pve_bridge_links};
use crate::runtime::interface_spec_for_item;
use crate::runtime_linux::ensure_managed_network_interface_linux;
use crate::types::{normalize_managed_network, ManagedNetwork, RepairLinkOps, RepairOptions, RepairResult, BRIDGE_MODE_CREATE};

/// The real link calls (Go `linuxRepairLinkOps`).
pub struct LinuxRepairLinkOps;

impl RepairLinkOps for LinuxRepairLinkOps {
    fn link_by_name(&self, name: &str) -> Result<Link> {
        nlretry::link_by_name(name)
    }

    fn link_by_index(&self, index: i32) -> Result<Link> {
        netlink::link_by_index(index)
    }

    fn link_set_no_master(&self, link: &mut Link) -> Result<()> {
        netlink::link_set_no_master(link)
    }

    fn link_set_master(&self, link: &mut Link, master: &Link) -> Result<()> {
        netlink::link_set_master(link, Some(master))
    }

    fn link_set_up(&self, link: &mut Link) -> Result<()> {
        netlink::link_set_up(link)
    }
}

/// Go `RepairHostState`: for each enabled network (first per bridge, by
/// bridge name) whose bridge is missing, not a bridge in create mode, or
/// down, ensures it as the runtime does; then re-attaches the Proxmox
/// guest links bound to those bridges. The result lists what changed even
/// when an error is returned.
pub fn repair_host_state(items: &[ManagedNetwork], opts: &RepairOptions) -> (RepairResult, Result<()>) {
    let mut result = RepairResult::default();
    let mut enabled: BTreeMap<String, ManagedNetwork> = BTreeMap::new();
    for item in items.iter().map(normalize_managed_network) {
        if item.enabled && !item.bridge.is_empty() && !enabled.contains_key(&item.bridge) {
            enabled.insert(item.bridge.clone(), item);
        }
    }
    if enabled.is_empty() {
        return (result, Ok(()));
    }

    let mut errs: Vec<String> = Vec::new();
    for item in enabled.values() {
        if !managed_network_interface_needs_repair(item) {
            continue;
        }
        match ensure_managed_network_interface_linux(&interface_spec_for_item(item)) {
            Ok(()) => result.bridges.push(item.bridge.clone()),
            Err(err) => errs.push(format!("ensure managed interface {}: {err:#}", item.bridge)),
        }
    }

    match load_pve_bridge_bindings(opts) {
        Err(err) => errs.push(format!("load proxmox guest bridge bindings: {err:#}")),
        Ok(bindings) if !bindings.is_empty() => {
            let ops: &dyn RepairLinkOps = match &opts.link_ops {
                Some(ops) => ops.as_ref(),
                None => &LinuxRepairLinkOps,
            };
            let (link_result, err) = repair_pve_bridge_links(&enabled, &bindings, ops);
            result.guest_links.extend(link_result.guest_links);
            if let Err(err) = err {
                errs.push(format!("{err:#}"));
            }
        }
        Ok(_) => {}
    }
    result.bridges = sort_and_dedupe_strings(&result.bridges);
    result.guest_links = sort_and_dedupe_strings(&result.guest_links);
    if errs.is_empty() {
        (result, Ok(()))
    } else {
        (result, Err(anyhow!("{}", errs.join("; "))))
    }
}

/// Go `managedNetworkInterfaceNeedsRepair`.
fn managed_network_interface_needs_repair(item: &ManagedNetwork) -> bool {
    if item.bridge.is_empty() {
        return false;
    }
    match nlretry::link_by_name(&item.bridge) {
        Ok(link) if link.attrs.index > 0 => {
            (item.bridge_mode == BRIDGE_MODE_CREATE && !equal_fold(&link.link_type(), "bridge")) || link.attrs.raw_flags & IFF_UP == 0
        }
        _ => true,
    }
}
