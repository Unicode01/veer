//! Port of the host-independent half of internal/managednet/repair_linux.go:
//! loading Proxmox guest configs and re-attaching guest links through
//! [`RepairLinkOps`].
//!
//! Go deviation: Go builds these only on Linux (stubs elsewhere); they are
//! plain logic over the ops and the file system, so they build everywhere
//! here and their fake-ops tests run on any host.

use std::collections::{BTreeMap, HashMap};

use anyhow::{anyhow, Result};
use veer_sys::netlink::{link::IFF_UP, Link};

use crate::gostd::{filepath, path_error};
use crate::helpers::sort_and_dedupe_strings;
use crate::pve::{current_pve_config, parse_pve_guest_nics, sort_pve_guest_nics};
use crate::repair::{is_pve_placement, parse_pve_bridge_bindings, pve_guest_link_candidates};
use crate::types::{ManagedNetwork, PVEBridgeBinding, PVEGuestNIC, RepairLinkOps, RepairOptions, RepairResult};

const MANAGED_NETWORK_PVE_CONFIG_GLOBS: [&str; 2] = ["/etc/pve/qemu-server/*.conf", "/etc/pve/lxc/*.conf"];

/// Proxmox VE's nftables firewall, which filters on the bridge itself and
/// needs no firewall bridges, and the file that says it is not in use
/// (PVE::Firewall::Helpers::is_nftables).
const PVE_NFTABLES_FIREWALL: &str = "/usr/libexec/proxmox/proxmox-firewall";
const PVE_NFTABLES_DISABLED: &str = "/run/proxmox-nftables-firewall-force-disable";

fn pve_uses_nftables_firewall(opts: &RepairOptions) -> bool {
    let exists = |path: &str| std::path::Path::new(path).exists();
    opts.pve_nftables_firewall.unwrap_or_else(|| exists(PVE_NFTABLES_FIREWALL) && !exists(PVE_NFTABLES_DISABLED))
}

/// Go `LoadPVEBridgeBindings`: sorted by bridge, VMID, slot.
pub fn load_pve_bridge_bindings(opts: &RepairOptions) -> Result<Vec<PVEBridgeBinding>> {
    let mut out: Vec<PVEBridgeBinding> = load_pve_configs(opts)?.iter().flat_map(|(vmid, content)| parse_pve_bridge_bindings(vmid, content)).collect();
    if pve_uses_nftables_firewall(opts) {
        out.iter_mut().for_each(|binding| binding.firewall = false);
    }
    out.sort_by(|a, b| a.bridge.cmp(&b.bridge).then_with(|| a.vmid.cmp(&b.vmid)).then_with(|| a.slot.cmp(&b.slot)));
    Ok(out)
}

/// Go `LoadPVEGuestNICs`: sorted by VMID, config key, bridge, MAC.
pub fn load_pve_guest_nics(opts: &RepairOptions) -> Result<Vec<PVEGuestNIC>> {
    let mut out: Vec<PVEGuestNIC> = load_pve_configs(opts)?.iter().flat_map(|(vmid, content)| parse_pve_guest_nics(vmid, content)).collect();
    sort_pve_guest_nics(&mut out);
    Ok(out)
}

/// The guests' configs as they are now. Go also read the snapshots' network
/// interfaces as if the guest had them.
fn load_pve_configs(opts: &RepairOptions) -> Result<HashMap<String, String>> {
    let mut configs = match &opts.load_pve_configs {
        Some(load) => load()?,
        None => load_pve_configs_from_globs(&MANAGED_NETWORK_PVE_CONFIG_GLOBS)?,
    };
    for content in configs.values_mut() {
        content.truncate(current_pve_config(content).len());
    }
    Ok(configs)
}

/// Go `LoadPVEConfigsFromGlobs`: VMID (file name without its extension) ->
/// content, over the sorted matches of all patterns (a later path wins a
/// VMID). Files that vanish meanwhile are skipped.
pub fn load_pve_configs_from_globs(patterns: &[&str]) -> Result<HashMap<String, String>> {
    let mut paths: Vec<String> = Vec::new();
    for pattern in patterns.iter().map(|p| p.trim()).filter(|p| !p.is_empty()) {
        paths.extend(filepath::glob(pattern)?);
    }
    paths.sort();
    let mut configs = HashMap::with_capacity(paths.len());
    for path in &paths {
        let body = match std::fs::read(path) {
            Ok(body) => body,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => return Err(anyhow!("{}", path_error(if std::fs::metadata(path).is_ok_and(|m| m.is_dir()) { "read" } else { "open" }, path, &err))),
        };
        let base = filepath::base(path);
        let vmid = base.strip_suffix(filepath::ext(path)).unwrap_or(&base).trim();
        if !vmid.is_empty() {
            configs.insert(vmid.to_string(), String::from_utf8_lossy(&body).into_owned());
        }
    }
    Ok(configs)
}

/// Go `RepairPVEBridgeLinks`: for every binding to one of `networks` (keyed
/// by bridge), sets the bridge up and attaches the guest's link to it.
pub fn repair_pve_bridge_links(networks: &BTreeMap<String, ManagedNetwork>, bindings: &[PVEBridgeBinding], ops: &dyn RepairLinkOps) -> (RepairResult, Result<()>) {
    let mut result = RepairResult::default();
    let mut bridges: HashMap<String, Link> = HashMap::new();
    let mut errs: Vec<String> = Vec::new();
    for binding in bindings {
        let bridge_name = binding.bridge.trim();
        if !networks.contains_key(bridge_name) {
            continue;
        }
        if !bridges.contains_key(bridge_name) {
            let mut link = match ops.link_by_name(bridge_name) {
                Ok(link) if link.attrs.index > 0 => link,
                // Go prints the nil error as <nil>.
                Ok(_) => {
                    errs.push(format!("resolve bridge {bridge_name}: <nil>"));
                    continue;
                }
                Err(err) => {
                    errs.push(format!("resolve bridge {bridge_name}: {err:#}"));
                    continue;
                }
            };
            if let Err(err) = ensure_repair_link_up(&mut link, ops) {
                errs.push(format!("set bridge {bridge_name} up: {err:#}"));
                continue;
            }
            bridges.insert(bridge_name.to_string(), link);
        }
        match repair_pve_guest_link(binding, &bridges[bridge_name], ops) {
            Ok(Some(changed)) => result.guest_links.push(changed),
            Ok(None) => {}
            Err(err) => errs.push(format!("{err:#}")),
        }
    }
    result.guest_links = sort_and_dedupe_strings(&result.guest_links);
    if errs.is_empty() {
        (result, Ok(()))
    } else {
        (result, Err(anyhow!("{}", errs.join("; "))))
    }
}

/// Go `repairPVEGuestLink`: the first existing candidate link of the guest
/// NIC is attached; `<link>-><bridge>` when that changed anything. A link
/// in a bridge Proxmox VE put it in stays there (not in Go).
fn repair_pve_guest_link(binding: &PVEBridgeBinding, bridge: &Link, ops: &dyn RepairLinkOps) -> Result<Option<String>> {
    if bridge.attrs.index <= 0 {
        return Ok(None);
    }
    for name in pve_guest_link_candidates(binding) {
        let mut link = match ops.link_by_name(&name) {
            Ok(link) if link.attrs.index > 0 => link,
            _ => continue,
        };
        let master = link.attrs.master_index;
        if master > 0 && ops.link_by_index(master).is_ok_and(|master| is_pve_placement(binding, &bridge.attrs.name, &master.attrs.name)) {
            return Ok(None);
        }
        let changed = ensure_guest_link_attached(&mut link, bridge, ops).map_err(|err| anyhow!("repair guest link {name} -> {}: {err:#}", bridge.attrs.name))?;
        if !changed {
            return Ok(None);
        }
        veer_gocompat::log::printf!("managed network repair: reattached guest link {} to {}", name, bridge.attrs.name);
        return Ok(Some(format!("{name}->{}", bridge.attrs.name)));
    }
    Ok(None)
}

/// Go `EnsureGuestLinkAttached`: moves `link` under `bridge` (detaching it
/// from another master first) and sets it up; true when it changed
/// anything.
pub fn ensure_guest_link_attached(link: &mut Link, bridge: &Link, ops: &dyn RepairLinkOps) -> Result<bool> {
    if bridge.attrs.index <= 0 {
        return Ok(false);
    }
    let master = link.attrs.master_index;
    if master == bridge.attrs.index || (master > 0 && ops.link_by_index(master).is_ok_and(|current| current.attrs.index == bridge.attrs.index)) {
        return ensure_repair_link_up(link, ops);
    }
    if master > 0 {
        ops.link_set_no_master(link)?;
    }
    ops.link_set_master(link, bridge)?;
    ensure_repair_link_up(link, ops)?;
    Ok(true)
}

pub(crate) fn ensure_repair_link_up(link: &mut Link, ops: &dyn RepairLinkOps) -> Result<bool> {
    if link.attrs.raw_flags & IFF_UP != 0 {
        return Ok(false);
    }
    ops.link_set_up(link)?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use veer_sys::netlink::{Bridge, LinkAttrs, LinkKind};

    #[derive(Default)]
    struct FakeState {
        by_name: HashMap<String, Link>,
        by_index: HashMap<i32, Link>,
        no_master: Vec<String>,
        set_master: Vec<String>,
        set_up: Vec<String>,
    }

    /// Go fakeManagedNetworkRepairLinkOps (internal/app
    /// managed_network_repair_linux_test.go): the fake updates its own copy
    /// of a link as well as the caller's, like Go's shared pointers.
    #[derive(Default)]
    struct FakeRepairLinkOps {
        state: Mutex<FakeState>,
    }

    impl FakeRepairLinkOps {
        fn new(links: &[&Link]) -> FakeRepairLinkOps {
            let ops = FakeRepairLinkOps::default();
            for link in links {
                Self::update(&mut ops.state.lock().unwrap(), link);
            }
            ops
        }

        fn update(state: &mut FakeState, link: &Link) {
            state.by_name.insert(link.attrs.name.clone(), link.clone());
            state.by_index.insert(link.attrs.index, link.clone());
        }
    }

    impl RepairLinkOps for FakeRepairLinkOps {
        fn link_by_name(&self, name: &str) -> Result<Link> {
            self.state.lock().unwrap().by_name.get(name).cloned().ok_or_else(|| anyhow!("link {name} not found"))
        }

        fn link_by_index(&self, index: i32) -> Result<Link> {
            self.state.lock().unwrap().by_index.get(&index).cloned().ok_or_else(|| anyhow!("link index {index} not found"))
        }

        fn link_set_no_master(&self, link: &mut Link) -> Result<()> {
            let mut state = self.state.lock().unwrap();
            state.no_master.push(link.attrs.name.clone());
            link.attrs.master_index = 0;
            Self::update(&mut state, link);
            Ok(())
        }

        fn link_set_master(&self, link: &mut Link, master: &Link) -> Result<()> {
            let mut state = self.state.lock().unwrap();
            state.set_master.push(format!("{}->{}", link.attrs.name, master.attrs.name));
            link.attrs.master_index = master.attrs.index;
            Self::update(&mut state, link);
            Ok(())
        }

        fn link_set_up(&self, link: &mut Link) -> Result<()> {
            let mut state = self.state.lock().unwrap();
            state.set_up.push(link.attrs.name.clone());
            link.attrs.raw_flags |= IFF_UP;
            Self::update(&mut state, link);
            Ok(())
        }
    }

    fn bridge(name: &str, index: i32, raw_flags: u32) -> Link {
        Link::new(LinkAttrs { name: name.to_string(), index, raw_flags, ..Default::default() }, LinkKind::Bridge(Bridge::default()))
    }

    fn dummy(name: &str, index: i32, master_index: i32, raw_flags: u32) -> Link {
        Link::new(LinkAttrs { name: name.to_string(), index, master_index, raw_flags, ..Default::default() }, LinkKind::Dummy)
    }

    fn networks(bridge: &str) -> BTreeMap<String, ManagedNetwork> {
        [(bridge.to_string(), ManagedNetwork { bridge: bridge.to_string(), enabled: true, ..Default::default() })].into_iter().collect()
    }

    fn binding(vmid: &str, slot: &str, bridge: &str) -> PVEBridgeBinding {
        PVEBridgeBinding { vmid: vmid.to_string(), slot: slot.to_string(), bridge: bridge.to_string(), ..Default::default() }
    }

    /// The links and moves of one repair of guest 202's NIC on vmbr0.
    fn repair_202(config: &str, nftables: bool, links: &[&Link]) -> (Vec<String>, Vec<String>) {
        let config = config.to_string();
        let opts = RepairOptions {
            load_pve_configs: Some(std::sync::Arc::new(move || Ok(HashMap::from([("202".to_string(), config.clone())])))),
            pve_nftables_firewall: Some(nftables),
            ..Default::default()
        };
        let ops = FakeRepairLinkOps::new(links);
        let (_, err) = repair_pve_bridge_links(&networks("vmbr0"), &load_pve_bridge_bindings(&opts).unwrap(), &ops);
        err.expect("repair_pve_bridge_links");
        let state = ops.state.into_inner().unwrap();
        (state.no_master, state.set_master)
    }

    // pve-bridge attaches a starting guest step by step; a link change
    // repair that runs between two of them must not attach the tap itself.
    #[test]
    fn a_starting_guest_with_a_firewall_is_left_to_proxmox() {
        const CONFIG: &str = "name: vm\nnet0: virtio=BC:24:11:31:53:DB,bridge=vmbr0,firewall=1\n";
        let vmbr0 = bridge("vmbr0", 4, IFF_UP);
        let fwbr = bridge("fwbr202i0", 21, IFF_UP);
        let tap = |master| dummy("tap202i0", 20, master, IFF_UP);
        let fwln = |master| dummy("fwln202i0", 22, master, IFF_UP);
        let fwpr = |master| dummy("fwpr202p0", 23, master, IFF_UP);
        let none = (Vec::new(), Vec::new());
        assert_eq!(repair_202(CONFIG, false, &[&vmbr0, &tap(0)]), none, "the tap alone");
        assert_eq!(repair_202(CONFIG, false, &[&vmbr0, &tap(0), &fwbr]), none, "its firewall bridge");
        assert_eq!(repair_202(CONFIG, false, &[&vmbr0, &tap(0), &fwbr, &fwln(0), &fwpr(4)]), none, "joined to vmbr0");
        assert_eq!(repair_202(CONFIG, false, &[&vmbr0, &tap(21), &fwbr, &fwln(21), &fwpr(4)]), none, "complete");
        // The far end lost its bridge, as when vmbr0 was made anew.
        assert_eq!(repair_202(CONFIG, false, &[&vmbr0, &tap(21), &fwbr, &fwln(21), &fwpr(0)]), (Vec::new(), vec!["fwpr202p0->vmbr0".to_string()]));
        // The nftables firewall has no chain: the tap is the bridge's port.
        assert_eq!(repair_202(CONFIG, true, &[&vmbr0, &tap(0)]), (Vec::new(), vec!["tap202i0->vmbr0".to_string()]));
    }

    #[test]
    fn links_in_a_bridge_of_proxmox_are_not_moved() {
        let vmbr0 = bridge("vmbr0", 4, IFF_UP);
        let none = (Vec::new(), Vec::new());
        // A snapshot from before the firewall was turned on says nothing
        // about the running guest.
        let config = "net0: virtio=BC:24:11:31:53:DB,bridge=vmbr0,firewall=1\n\n[before]\nnet0: virtio=BC:24:11:31:53:DB,bridge=vmbr0\n";
        assert_eq!(repair_202(config, false, &[&vmbr0, &dummy("tap202i0", 20, 0, IFF_UP)]), none);
        // Turned off in the config, the chain still runs.
        let config = "net0: virtio=BC:24:11:31:53:DB,bridge=vmbr0\n";
        assert_eq!(repair_202(config, false, &[&vmbr0, &bridge("fwbr202i0", 21, IFF_UP), &dummy("tap202i0", 20, 21, IFF_UP)]), none);
        // A VLAN on a bridge that is not VLAN aware has a bridge of its own.
        let config = "net0: virtio=BC:24:11:31:53:DB,bridge=vmbr0,tag=20\n";
        let vlan = bridge("vmbr0v20", 24, IFF_UP);
        assert_eq!(repair_202(config, false, &[&vmbr0, &vlan, &dummy("tap202i0", 20, 24, IFF_UP)]), none);
        assert_eq!(
            repair_202("net0: virtio=BC:24:11:31:53:DB,bridge=vmbr0\n", false, &[&vmbr0, &vlan, &dummy("tap202i0", 20, 24, IFF_UP)]),
            (vec!["tap202i0".to_string()], vec!["tap202i0->vmbr0".to_string()])
        );
    }

    #[test]
    fn repair_managed_network_pve_bridge_links_prefers_fwpr_when_present() {
        let ops = FakeRepairLinkOps::new(&[&bridge("vmbr1", 10, 0), &dummy("fwpr100p0", 11, 0, 0), &dummy("tap100i0", 12, 0, 0)]);
        let (result, err) = repair_pve_bridge_links(&networks("vmbr1"), &[binding("100", "0", "vmbr1")], &ops);
        err.expect("repair_pve_bridge_links");
        assert_eq!(result.guest_links, vec!["fwpr100p0->vmbr1"]);
        let state = ops.state.lock().unwrap();
        assert_eq!(state.set_master, vec!["fwpr100p0->vmbr1"]);
        assert_eq!(state.set_up, vec!["vmbr1", "fwpr100p0"]);
    }

    #[test]
    fn repair_managed_network_pve_bridge_links_falls_back_to_lxc_veth() {
        let ops = FakeRepairLinkOps::new(&[&bridge("vmbr1", 10, 0), &dummy("veth101i0", 11, 0, 0)]);
        let (result, err) = repair_pve_bridge_links(&networks("vmbr1"), &[binding("101", "0", "vmbr1")], &ops);
        err.expect("repair_pve_bridge_links");
        assert_eq!(result.guest_links, vec!["veth101i0->vmbr1"]);
        let state = ops.state.lock().unwrap();
        assert_eq!(state.set_master, vec!["veth101i0->vmbr1"]);
        assert_eq!(state.set_up, vec!["vmbr1", "veth101i0"]);
    }

    #[test]
    fn repair_pve_bridge_links_reports_missing_bridges_and_skips_others() {
        let ops = FakeRepairLinkOps::new(&[&dummy("tap100i0", 12, 0, 0)]);
        let (result, err) = repair_pve_bridge_links(&networks("vmbr1"), &[binding("100", "0", "vmbr1"), binding("100", "1", "vmbr2")], &ops);
        assert!(result.guest_links.is_empty());
        assert_eq!(format!("{:#}", err.unwrap_err()), "resolve bridge vmbr1: link vmbr1 not found");
    }

    #[cfg(unix)]
    #[test]
    fn load_managed_network_pve_configs_from_globs_includes_qemu_and_lxc() {
        let root = std::env::temp_dir().join(format!("veer-managednet-pve-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for (dir, file, body) in [("qemu-server", "100.conf", "name: vm-100\n"), ("lxc", "101.conf", "hostname: ct-101\n")] {
            std::fs::create_dir_all(root.join(dir)).unwrap();
            std::fs::write(root.join(dir).join(file), body).unwrap();
        }
        let qemu = format!("{}/qemu-server/*.conf", root.display());
        let lxc = format!("{}/lxc/*.conf", root.display());
        let got = load_pve_configs_from_globs(&[&qemu, &lxc]);
        let _ = std::fs::remove_dir_all(&root);
        let got = got.expect("load_pve_configs_from_globs");
        assert_eq!(got.len(), 2);
        assert_eq!(got["100"], "name: vm-100\n");
        assert_eq!(got["101"], "hostname: ct-101\n");
    }

    #[test]
    fn ensure_managed_network_guest_link_attached_detaches_old_master_before_reattach() {
        let vmbr1 = bridge("vmbr1", 10, 0);
        let mut tap = dummy("tap100i0", 11, 99, 0);
        let ops = FakeRepairLinkOps::new(&[&vmbr1, &bridge("vmbr9", 99, 0), &tap]);
        assert!(ensure_guest_link_attached(&mut tap, &vmbr1, &ops).expect("ensure_guest_link_attached"));
        let state = ops.state.lock().unwrap();
        assert_eq!(state.no_master, vec!["tap100i0"]);
        assert_eq!(state.set_master, vec!["tap100i0->vmbr1"]);
        assert_eq!(state.set_up, vec!["tap100i0"]);
    }

    #[test]
    fn ensure_managed_network_guest_link_attached_does_nothing_when_already_attached_and_up() {
        let vmbr1 = bridge("vmbr1", 10, IFF_UP);
        let mut tap = dummy("tap100i0", 11, 10, IFF_UP);
        let ops = FakeRepairLinkOps::new(&[&vmbr1, &tap]);
        assert!(!ensure_guest_link_attached(&mut tap, &vmbr1, &ops).expect("ensure_guest_link_attached"));
        let state = ops.state.lock().unwrap();
        assert!(state.no_master.is_empty() && state.set_master.is_empty() && state.set_up.is_empty());
    }

    #[test]
    fn ensure_guest_link_attached_counts_setting_up_as_change() {
        let vmbr1 = bridge("vmbr1", 10, IFF_UP);
        let mut tap = dummy("tap100i0", 11, 10, 0);
        let ops = FakeRepairLinkOps::new(&[&vmbr1, &tap]);
        assert!(ensure_guest_link_attached(&mut tap, &vmbr1, &ops).unwrap());
        assert_eq!(ops.state.lock().unwrap().set_up, vec!["tap100i0"]);
    }
}
