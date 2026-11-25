//! Port of internal/managednet/repair_linux.go: re-creating missing or
//! downed managed bridges and re-attaching Proxmox guest links to them.

use std::collections::{BTreeMap, HashMap};

use anyhow::{anyhow, Result};

use crate::gocompat::{self, filepath};
use crate::helpers::sort_and_dedupe_strings;
use crate::nl::{self, Link, NlError, NlResult};
use crate::pve::{parse_pve_guest_nics, sort_pve_guest_nics};
use crate::repair::{parse_pve_bridge_bindings, pve_guest_link_candidates};
use crate::runtime_linux::ensure_managed_network_interface_linux;
use crate::types::{
    normalize_managed_network, normalize_managed_network_bridge_mode, ManagedNetwork, PVEBridgeBinding, PVEGuestNIC, RepairLinkOps, RepairOptions, RepairResult, BRIDGE_MODE_CREATE,
};

const MANAGED_NETWORK_PVE_CONFIG_GLOBS: [&str; 2] = ["/etc/pve/qemu-server/*.conf", "/etc/pve/lxc/*.conf"];

/// The real link calls (Go `linuxRepairLinkOps`).
pub struct LinuxRepairLinkOps;

impl RepairLinkOps for LinuxRepairLinkOps {
    fn link_by_name(&self, name: &str) -> NlResult<Link> {
        nl::link_by_name(name)
    }

    fn link_by_index(&self, index: i32) -> NlResult<Link> {
        nl::link_by_index(index)
    }

    fn link_set_no_master(&self, link: &mut Link) -> NlResult<()> {
        nl::link_set_no_master(link)
    }

    fn link_set_master(&self, link: &mut Link, master: &Link) -> NlResult<()> {
        nl::link_set_master(link, master)
    }

    fn link_set_up(&self, link: &mut Link) -> NlResult<()> {
        nl::link_set_up(link)
    }
}

/// Go `RepairHostState`.
pub fn repair_host_state(items: &[ManagedNetwork], opts: &RepairOptions) -> (RepairResult, Result<()>) {
    let mut result = RepairResult::default();
    if items.is_empty() {
        return (result, Ok(()));
    }

    let mut enabled: BTreeMap<String, ManagedNetwork> = BTreeMap::new();
    let mut bridge_names: Vec<String> = Vec::with_capacity(items.len());
    for item in items {
        let item = normalize_managed_network(item.clone());
        let bridge = gocompat::trim_space(&item.bridge).to_string();
        if !item.enabled || bridge.is_empty() || enabled.contains_key(&bridge) {
            continue;
        }
        enabled.insert(bridge.clone(), item);
        bridge_names.push(bridge);
    }
    if enabled.is_empty() {
        return (result, Ok(()));
    }
    bridge_names.sort();

    let mut errs: Vec<String> = Vec::new();
    for bridge in &bridge_names {
        let item = &enabled[bridge];
        if !managed_network_interface_needs_repair(item) {
            continue;
        }
        let item = normalize_managed_network(item.clone());
        if let Err(err) = ensure_managed_network_interface_linux(&item.bridge, &item.bridge_mode, item.bridge_mtu, item.bridge_vlan_aware) {
            errs.push(format!("ensure managed interface {}: {err:#}", item.bridge));
            continue;
        }
        result.bridges.push(item.bridge.clone());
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
        return (result, Ok(()));
    }
    (result, Err(anyhow!("{}", errs.join("; "))))
}

/// Go `LoadPVEBridgeBindings`: sorted by bridge, VMID, slot.
pub fn load_pve_bridge_bindings(opts: &RepairOptions) -> Result<Vec<PVEBridgeBinding>> {
    let configs = load_pve_configs(opts)?;
    let mut out: Vec<PVEBridgeBinding> = Vec::new();
    for (vmid, content) in &configs {
        out.extend(parse_pve_bridge_bindings(vmid, content));
    }
    out.sort_by(|a, b| a.bridge.cmp(&b.bridge).then_with(|| a.vmid.cmp(&b.vmid)).then_with(|| a.slot.cmp(&b.slot)));
    Ok(out)
}

/// Go `LoadPVEGuestNICs`.
pub fn load_pve_guest_nics(opts: &RepairOptions) -> Result<Vec<PVEGuestNIC>> {
    let configs = load_pve_configs(opts)?;
    let mut out: Vec<PVEGuestNIC> = Vec::new();
    for (vmid, content) in &configs {
        out.extend(parse_pve_guest_nics(vmid, content));
    }
    sort_pve_guest_nics(&mut out);
    Ok(out)
}

fn load_pve_configs(opts: &RepairOptions) -> Result<HashMap<String, String>> {
    if let Some(load) = &opts.load_pve_configs {
        return load();
    }
    load_pve_configs_from_globs(&MANAGED_NETWORK_PVE_CONFIG_GLOBS)
}

/// Go `LoadPVEConfigsFromGlobs`: VMID (file name without extension) ->
/// content. Files that vanish are skipped; a later path wins a VMID.
pub fn load_pve_configs_from_globs(patterns: &[&str]) -> Result<HashMap<String, String>> {
    let mut paths: Vec<String> = Vec::new();
    for pattern in patterns {
        let pattern = gocompat::trim_space(pattern);
        if pattern.is_empty() {
            continue;
        }
        let matches = filepath::glob(pattern).map_err(|err| anyhow!("{err}"))?;
        paths.extend(matches);
    }
    paths.sort();

    let mut configs = HashMap::with_capacity(paths.len());
    for path in &paths {
        let body = match go_read_file(path) {
            Ok(body) => body,
            Err((err, not_exist)) => {
                if not_exist {
                    continue;
                }
                return Err(err);
            }
        };
        let base = filepath::base(path);
        let ext = filepath::ext(path);
        let vmid = gocompat::trim_space(base.strip_suffix(ext).unwrap_or(&base)).to_string();
        if vmid.is_empty() {
            continue;
        }
        configs.insert(vmid, String::from_utf8_lossy(&body).into_owned());
    }
    Ok(configs)
}

/// Go `os.ReadFile` with Go's error text; the flag tells ErrNotExist.
pub(crate) fn go_read_file(path: &str) -> Result<Vec<u8>, (anyhow::Error, bool)> {
    use std::io::Read;
    let mut file = std::fs::File::open(path).map_err(|err| {
        let not_exist = err.kind() == std::io::ErrorKind::NotFound;
        (anyhow!("{}", gocompat::path_error("open", path, &err)), not_exist)
    })?;
    let mut body = Vec::new();
    file.read_to_end(&mut body).map_err(|err| (anyhow!("{}", gocompat::path_error("read", path, &err)), false))?;
    Ok(body)
}

/// Go `RepairPVEBridgeLinks`: `networks` is keyed by bridge name.
pub fn repair_pve_bridge_links(networks: &BTreeMap<String, ManagedNetwork>, bindings: &[PVEBridgeBinding], ops: &dyn RepairLinkOps) -> (RepairResult, Result<()>) {
    let mut result = RepairResult::default();
    if networks.is_empty() || bindings.is_empty() {
        return (result, Ok(()));
    }

    let mut bridges: HashMap<String, Link> = HashMap::new();
    let mut errs: Vec<String> = Vec::new();
    for binding in bindings {
        let bridge_name = gocompat::trim_space(&binding.bridge).to_string();
        if !networks.contains_key(&bridge_name) {
            continue;
        }
        if !bridges.contains_key(&bridge_name) {
            let mut link = match ops.link_by_name(&bridge_name) {
                Ok(link) if link.index > 0 => link,
                Ok(_) => {
                    // Go prints the nil error as <nil>.
                    errs.push(format!("resolve bridge {bridge_name}: <nil>"));
                    continue;
                }
                Err(err) => {
                    errs.push(format!("resolve bridge {bridge_name}: {err}"));
                    continue;
                }
            };
            if let Err(err) = ensure_repair_link_up(&mut link, ops) {
                errs.push(format!("set bridge {bridge_name} up: {err}"));
                continue;
            }
            bridges.insert(bridge_name.clone(), link);
        }
        let bridge_link = bridges[&bridge_name].clone();

        let (link_result, err) = repair_pve_guest_link(binding, &bridge_link, ops);
        result.guest_links.extend(link_result.guest_links);
        if let Err(err) = err {
            errs.push(format!("{err:#}"));
        }
    }
    result.guest_links = sort_and_dedupe_strings(&result.guest_links);

    if errs.is_empty() {
        return (result, Ok(()));
    }
    (result, Err(anyhow!("{}", errs.join("; "))))
}

fn repair_pve_guest_link(binding: &PVEBridgeBinding, bridge: &Link, ops: &dyn RepairLinkOps) -> (RepairResult, Result<()>) {
    let mut result = RepairResult::default();
    if bridge.index <= 0 {
        return (result, Ok(()));
    }
    for name in pve_guest_link_candidates(binding) {
        let mut link = match ops.link_by_name(&name) {
            Ok(link) if link.index > 0 => link,
            _ => continue,
        };
        let changed = match ensure_guest_link_attached(&mut link, bridge, ops) {
            Ok(changed) => changed,
            Err(err) => return (result, Err(anyhow!("repair guest link {name} -> {}: {err}", bridge.name))),
        };
        if changed {
            result.guest_links.push(format!("{name}->{}", bridge.name));
            gocompat::log_printf(&format!("managed network repair: reattached guest link {name} to {}", bridge.name));
        }
        return (result, Ok(()));
    }
    (result, Ok(()))
}

/// Go `EnsureGuestLinkAttached`: moves `link` under `bridge` (detaching it
/// from another master first) and sets it up; true when it changed
/// anything.
pub fn ensure_guest_link_attached(link: &mut Link, bridge: &Link, ops: &dyn RepairLinkOps) -> NlResult<bool> {
    if bridge.index <= 0 {
        return Ok(false);
    }
    if link.master_index == bridge.index {
        return ensure_repair_link_up(link, ops);
    }
    if link.master_index > 0 {
        if let Ok(current_master) = ops.link_by_index(link.master_index) {
            if current_master.index == bridge.index {
                return ensure_repair_link_up(link, ops);
            }
        }
        ops.link_set_no_master(link)?;
    }
    ops.link_set_master(link, bridge)?;
    ensure_repair_link_up(link, ops)?;
    Ok(true)
}

fn managed_network_interface_needs_repair(item: &ManagedNetwork) -> bool {
    let item = normalize_managed_network(item.clone());
    let bridge_name = gocompat::trim_space(&item.bridge);
    if bridge_name.is_empty() {
        return false;
    }
    let link = match nl::link_by_name(bridge_name) {
        Ok(link) if link.index > 0 => link,
        _ => return true,
    };
    if normalize_managed_network_bridge_mode(&item.bridge_mode) == BRIDGE_MODE_CREATE && !gocompat::equal_fold(gocompat::trim_space(link.link_type()), "bridge") {
        return true;
    }
    !repair_link_admin_up(&link)
}

fn ensure_repair_link_up(link: &mut Link, ops: &dyn RepairLinkOps) -> NlResult<bool> {
    if repair_link_admin_up(link) {
        return Ok(false);
    }
    ops.link_set_up(link)?;
    Ok(true)
}

fn repair_link_admin_up(link: &Link) -> bool {
    link.raw_flags & nl::IFF_UP != 0
}


#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[derive(Default)]
    struct FakeState {
        by_name: HashMap<String, Link>,
        by_index: HashMap<i32, Link>,
        no_master: Vec<String>,
        set_master: Vec<String>,
        set_up: Vec<String>,
    }

    /// Go fakeManagedNetworkRepairLinkOps: the links are shared like Go's
    /// pointers, so the fake updates its own copies as well as the caller's.
    #[derive(Default)]
    struct FakeRepairLinkOps {
        state: Mutex<FakeState>,
    }

    impl FakeRepairLinkOps {
        fn new(links: &[Link]) -> FakeRepairLinkOps {
            let ops = FakeRepairLinkOps::default();
            {
                let mut state = ops.state.lock().unwrap();
                for link in links {
                    state.by_name.insert(link.name.clone(), link.clone());
                    state.by_index.insert(link.index, link.clone());
                }
            }
            ops
        }

        fn update(state: &mut FakeState, link: &Link) {
            state.by_name.insert(link.name.clone(), link.clone());
            state.by_index.insert(link.index, link.clone());
        }
    }

    impl RepairLinkOps for FakeRepairLinkOps {
        fn link_by_name(&self, name: &str) -> NlResult<Link> {
            self.state.lock().unwrap().by_name.get(name).cloned().ok_or_else(|| NlError::Other(format!("link {name} not found")))
        }

        fn link_by_index(&self, index: i32) -> NlResult<Link> {
            self.state.lock().unwrap().by_index.get(&index).cloned().ok_or_else(|| NlError::Other(format!("link index {index} not found")))
        }

        fn link_set_no_master(&self, link: &mut Link) -> NlResult<()> {
            let mut state = self.state.lock().unwrap();
            state.no_master.push(link.name.clone());
            link.master_index = 0;
            Self::update(&mut state, link);
            Ok(())
        }

        fn link_set_master(&self, link: &mut Link, master: &Link) -> NlResult<()> {
            let mut state = self.state.lock().unwrap();
            state.set_master.push(format!("{}->{}", link.name, master.name));
            link.master_index = master.index;
            Self::update(&mut state, link);
            Ok(())
        }

        fn link_set_up(&self, link: &mut Link) -> NlResult<()> {
            let mut state = self.state.lock().unwrap();
            state.set_up.push(link.name.clone());
            link.raw_flags |= nl::IFF_UP;
            Self::update(&mut state, link);
            Ok(())
        }
    }

    fn link(name: &str, index: i32, kind: &str, master_index: i32, raw_flags: u32) -> Link {
        Link { name: name.to_string(), index, kind: kind.to_string(), master_index, raw_flags, ..Default::default() }
    }

    fn networks(bridge: &str) -> BTreeMap<String, ManagedNetwork> {
        [(bridge.to_string(), ManagedNetwork { bridge: bridge.to_string(), enabled: true, ..Default::default() })].into_iter().collect()
    }

    fn binding(vmid: &str, slot: &str, bridge: &str) -> PVEBridgeBinding {
        PVEBridgeBinding { vmid: vmid.to_string(), slot: slot.to_string(), bridge: bridge.to_string() }
    }

    #[test]
    fn repair_managed_network_pve_bridge_links_prefers_fwpr_when_present() {
        let ops = FakeRepairLinkOps::new(&[link("vmbr1", 10, "bridge", 0, 0), link("fwpr100p0", 11, "dummy", 0, 0), link("tap100i0", 12, "dummy", 0, 0)]);
        let (result, err) = repair_pve_bridge_links(&networks("vmbr1"), &[binding("100", "0", "vmbr1")], &ops);
        err.expect("repair_pve_bridge_links");
        assert_eq!(result.guest_links, vec!["fwpr100p0->vmbr1"]);
        let state = ops.state.lock().unwrap();
        assert_eq!(state.set_master, vec!["fwpr100p0->vmbr1"]);
        assert_eq!(state.set_up, vec!["vmbr1", "fwpr100p0"]);
    }

    #[test]
    fn repair_managed_network_pve_bridge_links_falls_back_to_lxc_veth() {
        let ops = FakeRepairLinkOps::new(&[link("vmbr1", 10, "bridge", 0, 0), link("veth101i0", 11, "dummy", 0, 0)]);
        let (result, err) = repair_pve_bridge_links(&networks("vmbr1"), &[binding("101", "0", "vmbr1")], &ops);
        err.expect("repair_pve_bridge_links");
        assert_eq!(result.guest_links, vec!["veth101i0->vmbr1"]);
        let state = ops.state.lock().unwrap();
        assert_eq!(state.set_master, vec!["veth101i0->vmbr1"]);
        assert_eq!(state.set_up, vec!["vmbr1", "veth101i0"]);
    }

    #[test]
    fn load_managed_network_pve_configs_from_globs_includes_qemu_and_lxc() {
        let root = std::env::temp_dir().join(format!("veer-managednet-pve-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let qemu_dir = root.join("qemu-server");
        let lxc_dir = root.join("lxc");
        std::fs::create_dir_all(&qemu_dir).unwrap();
        std::fs::create_dir_all(&lxc_dir).unwrap();
        std::fs::write(qemu_dir.join("100.conf"), "name: vm-100\n").unwrap();
        std::fs::write(lxc_dir.join("101.conf"), "hostname: ct-101\n").unwrap();
        let qemu_glob = format!("{}/*.conf", qemu_dir.display());
        let lxc_glob = format!("{}/*.conf", lxc_dir.display());
        let got = load_pve_configs_from_globs(&[&qemu_glob, &lxc_glob]);
        let _ = std::fs::remove_dir_all(&root);
        let got = got.expect("load_pve_configs_from_globs");
        assert_eq!(got.len(), 2);
        assert_eq!(got["100"], "name: vm-100\n");
        assert_eq!(got["101"], "hostname: ct-101\n");
    }

    #[test]
    fn ensure_managed_network_guest_link_attached_detaches_old_master_before_reattach() {
        let bridge = Link { hardware_addr: Some(vec![0x02, 0x00, 0x5e, 0x10, 0x00, 0x01]), ..link("vmbr1", 10, "bridge", 0, 0) };
        let mut tap = link("tap100i0", 11, "dummy", 99, 0);
        let ops = FakeRepairLinkOps::new(&[bridge.clone(), link("vmbr9", 99, "bridge", 0, 0), tap.clone()]);
        let changed = ensure_guest_link_attached(&mut tap, &bridge, &ops).expect("ensure_guest_link_attached");
        assert!(changed, "changed = false, want true");
        let state = ops.state.lock().unwrap();
        assert_eq!(state.no_master, vec!["tap100i0"]);
        assert_eq!(state.set_master, vec!["tap100i0->vmbr1"]);
        assert_eq!(state.set_up, vec!["tap100i0"]);
    }

    #[test]
    fn ensure_managed_network_guest_link_attached_does_nothing_when_already_attached_and_up() {
        let bridge = link("vmbr1", 10, "bridge", 0, nl::IFF_UP);
        let mut tap = link("tap100i0", 11, "dummy", 10, nl::IFF_UP);
        let ops = FakeRepairLinkOps::new(&[bridge.clone(), tap.clone()]);
        let changed = ensure_guest_link_attached(&mut tap, &bridge, &ops).expect("ensure_guest_link_attached");
        assert!(!changed, "changed = true, want false");
        let state = ops.state.lock().unwrap();
        assert!(state.no_master.is_empty() && state.set_master.is_empty() && state.set_up.is_empty());
    }
}
