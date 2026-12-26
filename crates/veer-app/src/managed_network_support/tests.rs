//! Port of managed_network_persist_bridge_test.go, managed_network_pve_test.go,
//! managed_network_repair_test.go, managed_network_repair_linux_test.go,
//! managed_network_reservation_candidates_test.go and
//! managed_network_reservation_candidates_linux_test.go, through this
//! module's wrappers (veer-managednet carries the same cases against its
//! own functions). The Linux-only Go files run everywhere here: the
//! wrapped code is portable.

use std::collections::{BTreeMap, HashMap, HashSet};

use anyhow::anyhow;
use veer_gocompat::json::GoSlice;
use veer_sys::netlink::{Bridge, LinkAttrs, LinkKind};

use super::*;
use crate::db::test_support::{open_test_db, TempDir};
use crate::db::{db_add_managed_network, db_add_managed_network_reservation};
use crate::gosync::Mutex;

const IFF_UP: u32 = 1;

// TestBuildManagedNetworkPersistedBridgeBlock.
#[test]
fn build_persisted_bridge_block_matches_go() {
    let block = build_managed_network_persisted_bridge_block(&ManagedNetworkPersistedBridgeSpec {
        name: "vmbr9".into(),
        bridge_mtu: 9000,
        bridge_vlan_aware: true,
        hardware_addr: vec![0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee],
    })
    .unwrap();
    for line in [
        "# BEGIN forward managed bridge vmbr9",
        "auto vmbr9",
        "iface vmbr9 inet manual",
        "\tbridge-ports none",
        "\tbridge-stp off",
        "\tbridge-fd 0",
        "\thwaddress ether 02:aa:bb:cc:dd:ee",
        "\tmtu 9000",
        "\tbridge-vlan-aware yes",
        "# END forward managed bridge vmbr9",
    ] {
        assert!(block.contains(&format!("{line}\n")), "block missing {line:?}:\n{block}");
    }
}

// TestAppendManagedNetworkBridgeBlockSkipsExistingInterfaceDefinition.
#[test]
fn append_bridge_block_skips_existing_interface_definition() {
    let content = "auto vmbr9\niface vmbr9 inet manual\n\tbridge-ports none\n";
    let (updated, existed) =
        append_managed_network_bridge_block(content, &ManagedNetworkPersistedBridgeSpec { name: "vmbr9".into(), hardware_addr: vec![0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee], ..Default::default() })
            .unwrap();
    assert!(existed);
    assert_eq!(updated, content);
}

// TestManagedNetworkInterfacesDirectivePathsIncludesSourceAndSourceDirectory.
#[test]
fn interfaces_directive_paths_include_source_and_source_directory() {
    let dir = TempDir::new();
    let base = dir.0.to_string_lossy().replace('\\', "/");
    std::fs::create_dir(dir.0.join("interfaces.d")).unwrap();
    let paths: Vec<String> = ["extra-a.cfg", "extra-b.cfg", "interfaces.d/10-vmbr0.cfg", "interfaces.d/20-vmbr1.cfg"].iter().map(|p| format!("{base}/{p}")).collect();
    for path in &paths {
        std::fs::write(path, "# test\n").unwrap();
    }
    let got = managed_network_interfaces_directive_paths(&format!("{base}/interfaces"), "source extra-*.cfg\nsource-directory interfaces.d");
    assert_eq!(got, paths);
}

// TestParseManagedNetworkPVEGuestNICsIncludesGuestMetadata.
#[test]
fn parse_pve_guest_nics_includes_guest_metadata() {
    let got = parse_managed_network_pve_guest_nics(
        "100",
        "\nname: web-100\nnet0: virtio=BC:24:11:31:53:DB,bridge=vmbr1,firewall=1\nnet1: virtio=BC:24:11:31:53:DC,bridge=vmbr2,tag=20\nnet2: virtio=BC:24:11:31:53:DD,bridge=none\n",
    );
    assert_eq!(got.len(), 3);
    assert_eq!(
        (got[0].vmid.as_str(), got[0].guest_name.as_str(), got[0].config_key.as_str(), got[0].bridge.as_str(), got[0].mac_address.as_str()),
        ("100", "web-100", "net0", "vmbr1", "bc:24:11:31:53:db")
    );
    assert_eq!((got[2].config_key.as_str(), got[2].bridge.as_str()), ("net2", ""));
}

// TestParseManagedNetworkPVEGuestNICsSupportsLXCMetadata.
#[test]
fn parse_pve_guest_nics_supports_lxc_metadata() {
    let got = parse_managed_network_pve_guest_nics("101", "\nhostname: ct-101\nnet0: name=eth0,bridge=vmbr1,hwaddr=BC:24:11:31:53:DB,type=veth\n");
    assert_eq!(got.len(), 1);
    assert_eq!(
        (got[0].vmid.as_str(), got[0].guest_name.as_str(), got[0].config_key.as_str(), got[0].bridge.as_str(), got[0].mac_address.as_str()),
        ("101", "ct-101", "net0", "vmbr1", "bc:24:11:31:53:db")
    );
}

fn discovered(network: i64, child: &str, mac: &str) -> ManagedNetworkDiscoveredMAC {
    ManagedNetworkDiscoveredMAC { managed_network_id: network, child_interface: child.into(), mac_address: mac.into(), ..Default::default() }
}

fn guest_nic(vmid: &str, guest: &str) -> ManagedNetworkPVEGuestNIC {
    ManagedNetworkPVEGuestNIC {
        vmid: vmid.into(),
        guest_name: guest.into(),
        slot: "0".into(),
        config_key: "net0".into(),
        bridge: "vmbr1".into(),
        mac_address: "bc:24:11:31:53:db".into(),
        ..Default::default()
    }
}

// TestEnrichManagedNetworkDiscoveredMACsWithPVEGuestNICsMatchesVMIDSlotAndMAC
// and ...SupportsLXCVeth.
#[test]
fn enrich_discovered_macs_with_pve_guest_nics() {
    for (network, child, vmid, guest) in [(7, "fwpr100p0", "100", "web-100"), (8, "veth101i0", "101", "ct-101")] {
        let got = enrich_managed_network_discovered_macs_with_pve_guest_nics(&[discovered(network, child, "bc:24:11:31:53:db")], &[guest_nic(vmid, guest)]);
        assert_eq!(got.len(), 1);
        assert_eq!((got[0].pve_vmid.as_str(), got[0].pve_guest_name.as_str(), got[0].pve_guest_nic.as_str()), (vmid, guest, "net0"), "{child}");
    }
}

// TestParseManagedNetworkPVEBridgeBindings.
#[test]
fn parse_pve_bridge_bindings_matches_go() {
    let got = parse_managed_network_pve_bridge_bindings(
        "100",
        "\n# comment\nnet0: virtio=BC:24:11:31:53:DB,bridge=vmbr1,firewall=1\nnet1: virtio=BC:24:11:31:53:DC,bridge=vmbr2,tag=20\nscsi0: local-lvm:vm-100-disk-0\nnet2: virtio=BC:24:11:31:53:DD,bridge=none\n",
    );
    assert_eq!(got.len(), 2);
    assert_eq!((got[0].vmid.as_str(), got[0].slot.as_str(), got[0].bridge.as_str()), ("100", "0", "vmbr1"));
    assert_eq!((got[1].vmid.as_str(), got[1].slot.as_str(), got[1].bridge.as_str()), ("100", "1", "vmbr2"));
}

// TestManagedNetworkRepairResultInterfaceNames.
#[test]
fn repair_result_interface_names_matches_go() {
    let got = managed_network_repair_result_interface_names(&ManagedNetworkRepairResult {
        bridges: vec!["vmbr1".into()],
        guest_links: vec!["fwpr100p0->vmbr1".into(), "tap100i0->vmbr1".into()],
    });
    assert_eq!(got, ["vmbr1", "fwpr100p0", "tap100i0"]);
}

// TestManagedNetworkPVEGuestLinkCandidatesIncludesLXCVeth.
#[test]
fn pve_guest_link_candidates_include_lxc_veth() {
    let got = managed_network_pve_guest_link_candidates(&ManagedNetworkPVEBridgeBinding { vmid: "101".into(), slot: "0".into(), ..Default::default() });
    assert_eq!(got, ["fwpr101p0", "tap101i0", "veth101i0"]);
}

// TestDetectManagedNetworkDetachedPVEGuestLinkSupportsLXCVeth.
#[test]
fn detect_detached_pve_guest_link_supports_lxc_veth() {
    let (detached, name) = detect_managed_network_detached_pve_guest_link(
        &ManagedNetworkPVEBridgeBinding { vmid: "101".into(), slot: "0".into(), bridge: "vmbr1".into(), ..Default::default() },
        "vmbr1",
        &HashMap::from([("veth101i0".to_string(), "vmbr9".to_string())]),
    );
    assert_eq!((detached, name.as_str()), (true, "veth101i0"));
}

// ---- managed_network_repair_linux_test.go ----

#[derive(Default)]
struct FakeRepairState {
    by_name: HashMap<String, Link>,
    by_index: HashMap<i32, Link>,
    no_master: Vec<String>,
    set_master: Vec<String>,
    set_up: Vec<String>,
}

/// Go `fakeManagedNetworkRepairLinkOps`: a call updates the fake's copy of
/// the link as well as the caller's, like Go's shared pointers.
#[derive(Default)]
struct FakeRepairLinkOps(Mutex<FakeRepairState>);

impl FakeRepairLinkOps {
    fn new(links: &[&Link]) -> FakeRepairLinkOps {
        let ops = FakeRepairLinkOps::default();
        for link in links {
            Self::update(&mut ops.0.lock(), link);
        }
        ops
    }

    fn update(state: &mut FakeRepairState, link: &Link) {
        state.by_name.insert(link.attrs.name.clone(), link.clone());
        state.by_index.insert(link.attrs.index, link.clone());
    }
}

impl RepairLinkOps for FakeRepairLinkOps {
    fn link_by_name(&self, name: &str) -> Result<Link> {
        self.0.lock().by_name.get(name).cloned().ok_or_else(|| anyhow!("link {name} not found"))
    }
    fn link_by_index(&self, index: i32) -> Result<Link> {
        self.0.lock().by_index.get(&index).cloned().ok_or_else(|| anyhow!("link index {index} not found"))
    }
    fn link_set_no_master(&self, link: &mut Link) -> Result<()> {
        let mut st = self.0.lock();
        st.no_master.push(link.attrs.name.clone());
        link.attrs.master_index = 0;
        Self::update(&mut st, link);
        Ok(())
    }
    fn link_set_master(&self, link: &mut Link, master: &Link) -> Result<()> {
        let mut st = self.0.lock();
        st.set_master.push(format!("{}->{}", link.attrs.name, master.attrs.name));
        link.attrs.master_index = master.attrs.index;
        Self::update(&mut st, link);
        Ok(())
    }
    fn link_set_up(&self, link: &mut Link) -> Result<()> {
        let mut st = self.0.lock();
        st.set_up.push(link.attrs.name.clone());
        link.attrs.raw_flags |= IFF_UP;
        Self::update(&mut st, link);
        Ok(())
    }
}

fn bridge(name: &str, index: i32, raw_flags: u32) -> Link {
    Link::new(LinkAttrs { name: name.into(), index, raw_flags, ..Default::default() }, LinkKind::Bridge(Bridge::default()))
}

fn dummy(name: &str, index: i32, master_index: i32, raw_flags: u32) -> Link {
    Link::new(LinkAttrs { name: name.into(), index, master_index, raw_flags, ..Default::default() }, LinkKind::Dummy)
}

fn vmbr1_networks() -> BTreeMap<String, ManagedNetwork> {
    BTreeMap::from([("vmbr1".to_string(), ManagedNetwork { bridge: "vmbr1".into(), enabled: true, ..Default::default() })])
}

// TestRepairManagedNetworkPVEBridgeLinksPrefersFwprWhenPresent.
#[test]
fn repair_pve_bridge_links_prefers_fwpr_when_present() {
    let ops = FakeRepairLinkOps::new(&[&bridge("vmbr1", 10, 0), &dummy("fwpr100p0", 11, 0, 0), &dummy("tap100i0", 12, 0, 0)]);
    let (result, err) = repair_managed_network_pve_bridge_links(
        &vmbr1_networks(),
        &[ManagedNetworkPVEBridgeBinding { vmid: "100".into(), slot: "0".into(), bridge: "vmbr1".into(), ..Default::default() }],
        &ops,
    );
    err.unwrap();
    assert_eq!(result.guest_links, ["fwpr100p0->vmbr1"]);
    let st = ops.0.lock();
    assert_eq!(st.set_master, ["fwpr100p0->vmbr1"]);
    assert_eq!(st.set_up, ["vmbr1", "fwpr100p0"]);
}

// TestRepairManagedNetworkPVEBridgeLinksFallsBackToLXCVeth.
#[test]
fn repair_pve_bridge_links_falls_back_to_lxc_veth() {
    let ops = FakeRepairLinkOps::new(&[&bridge("vmbr1", 10, 0), &dummy("veth101i0", 11, 0, 0)]);
    let (result, err) = repair_managed_network_pve_bridge_links(
        &vmbr1_networks(),
        &[ManagedNetworkPVEBridgeBinding { vmid: "101".into(), slot: "0".into(), bridge: "vmbr1".into(), ..Default::default() }],
        &ops,
    );
    err.unwrap();
    assert_eq!(result.guest_links, ["veth101i0->vmbr1"]);
    let st = ops.0.lock();
    assert_eq!(st.set_master, ["veth101i0->vmbr1"]);
    assert_eq!(st.set_up, ["vmbr1", "veth101i0"]);
}

// TestLoadManagedNetworkPVEConfigsFromGlobsIncludesQEMUAndLXC.
#[test]
fn load_pve_configs_from_globs_includes_qemu_and_lxc() {
    let dir = TempDir::new();
    let root = dir.0.to_string_lossy().replace('\\', "/");
    std::fs::create_dir_all(format!("{root}/qemu-server")).unwrap();
    std::fs::create_dir_all(format!("{root}/lxc")).unwrap();
    std::fs::write(format!("{root}/qemu-server/100.conf"), "name: vm-100\n").unwrap();
    std::fs::write(format!("{root}/lxc/101.conf"), "hostname: ct-101\n").unwrap();
    let got = load_managed_network_pve_configs_from_globs(&[&format!("{root}/qemu-server/*.conf"), &format!("{root}/lxc/*.conf")]).unwrap();
    assert_eq!(got.len(), 2);
    assert_eq!(got["100"], "name: vm-100\n");
    assert_eq!(got["101"], "hostname: ct-101\n");
}

// TestEnsureManagedNetworkGuestLinkAttachedDetachesOldMasterBeforeReattach.
#[test]
fn ensure_guest_link_attached_detaches_old_master_before_reattach() {
    let mut br = bridge("vmbr1", 10, 0);
    br.attrs.hardware_addr = Some(vec![0x02, 0x00, 0x5e, 0x10, 0x00, 0x01]);
    let mut link = dummy("tap100i0", 11, 99, 0);
    let ops = FakeRepairLinkOps::new(&[&br, &bridge("vmbr9", 99, 0), &link]);
    assert!(ensure_managed_network_guest_link_attached(&mut link, &br, &ops).unwrap());
    let st = ops.0.lock();
    assert_eq!(st.no_master, ["tap100i0"]);
    assert_eq!(st.set_master, ["tap100i0->vmbr1"]);
    assert_eq!(st.set_up, ["tap100i0"]);
}

// TestEnsureManagedNetworkGuestLinkAttachedDoesNothingWhenAlreadyAttachedAndUp.
#[test]
fn ensure_guest_link_attached_does_nothing_when_attached_and_up() {
    let br = bridge("vmbr1", 10, IFF_UP);
    let mut link = dummy("tap100i0", 11, 10, IFF_UP);
    let ops = FakeRepairLinkOps::new(&[&br, &link]);
    assert!(!ensure_managed_network_guest_link_attached(&mut link, &br, &ops).unwrap());
    let st = ops.0.lock();
    assert!(st.no_master.is_empty() && st.set_master.is_empty() && st.set_up.is_empty());
}

// ---- managed_network_reservation_candidates_test.go ----

fn v4_network(id: i64, name: &str, bridge: &str, cidr: &str, start: &str, end: &str) -> ManagedNetwork {
    ManagedNetwork {
        id,
        name: name.into(),
        bridge: bridge.into(),
        i_pv4_enabled: true,
        i_pv4_cidr: cidr.into(),
        i_pv4_pool_start: start.into(),
        i_pv4_pool_end: end.into(),
        enabled: true,
        ..Default::default()
    }
}

fn pve(item: ManagedNetworkDiscoveredMAC, vmid: &str, guest: &str, nic: &str) -> ManagedNetworkDiscoveredMAC {
    ManagedNetworkDiscoveredMAC { pve_vmid: vmid.into(), pve_guest_name: guest.into(), pve_guest_nic: nic.into(), ..item }
}

// TestBuildManagedNetworkReservationCandidatesSuggestsFreeIPsAndMarksReserved.
#[test]
fn reservation_candidates_suggest_free_ips_and_mark_reserved() {
    let items = build_managed_network_reservation_candidates(
        &[v4_network(7, "vm100-lan", "vmbr10", "10.0.0.1/24", "10.0.0.100", "10.0.0.101")],
        &[ManagedNetworkReservation { id: 12, managed_network_id: 7, mac_address: "aa:bb:cc:dd:ee:ff".into(), i_pv4_address: "10.0.0.100".into(), remark: "vm100".into() }],
        &[
            pve(discovered(7, "tap100i0", "aa:bb:cc:dd:ee:ff"), "100", "web-100", "net0"),
            pve(discovered(7, "tap101i0", "aa:bb:cc:dd:ee:11"), "101", "db-101", "net0"),
            discovered(7, "tap102i0", "aa:bb:cc:dd:ee:22"),
        ],
    );
    assert_eq!(items.len(), 3);
    assert_eq!(
        (items[0].status.as_str(), items[0].existing_reservation_id, items[0].suggested_i_pv4.as_str()),
        (MANAGED_NETWORK_RESERVATION_CANDIDATE_STATUS_RESERVED, 12, "10.0.0.100")
    );
    assert_eq!(items[0].i_pv4_candidates.as_slice(), ["10.0.0.100"]);
    assert_eq!((items[0].suggested_remark.as_str(), items[0].pve_guest_name.as_str(), items[0].pvevmid.as_str()), ("web-100 / net0", "web-100", "100"));
    assert_eq!((items[1].status.as_str(), items[1].suggested_i_pv4.as_str()), (MANAGED_NETWORK_RESERVATION_CANDIDATE_STATUS_AVAILABLE, "10.0.0.101"));
    assert_eq!(items[1].i_pv4_candidates.as_slice(), ["10.0.0.101"]);
    assert_eq!(items[1].suggested_remark, "db-101 / net0");
    assert_eq!((items[2].status.as_str(), items[2].suggested_i_pv4.as_str()), (MANAGED_NETWORK_RESERVATION_CANDIDATE_STATUS_UNAVAILABLE, ""));
    assert!(items[2].i_pv4_candidates.is_empty());
}

// TestDedupeManagedNetworkDiscoveredMACsPrefersRicherPVEGuestMetadata.
#[test]
fn dedupe_discovered_macs_prefers_richer_pve_guest_metadata() {
    let got = dedupe_managed_network_discovered_macs(&[
        ManagedNetworkDiscoveredMAC { observed_ipv4s: vec!["192.168.4.6".into()], ..discovered(7, "fwpr100p0", "aa:bb:cc:dd:ee:ff") },
        pve(discovered(7, "tap100i0", "aa:bb:cc:dd:ee:ff"), "100", "web-100", "net0"),
    ]);
    assert_eq!(got.len(), 1);
    assert_eq!((got[0].child_interface.as_str(), got[0].pve_guest_name.as_str()), ("tap100i0", "web-100"));
    assert_eq!(got[0].observed_ipv4s, ["192.168.4.6"]);
}

// TestBuildManagedNetworkReservationCandidatesPrefersChildInterfaceIPv4.
#[test]
fn reservation_candidates_prefer_child_interface_ipv4() {
    let items = build_managed_network_reservation_candidates_with_infos(
        &[v4_network(7, "vm101-lan", "vmbr10", "192.168.4.1/24", "192.168.4.2", "192.168.4.50")],
        &[],
        &[ManagedNetworkDiscoveredMAC { pve_vmid: "101".into(), ..discovered(7, "tap101i0", "aa:bb:cc:dd:ee:11") }],
        &[InterfaceInfo { name: "tap101i0".into(), addrs: GoSlice::from_vec(vec!["192.168.4.3".into()]), ..Default::default() }],
    );
    assert_eq!(items.len(), 1);
    assert_eq!((items[0].status.as_str(), items[0].suggested_i_pv4.as_str()), (MANAGED_NETWORK_RESERVATION_CANDIDATE_STATUS_AVAILABLE, "192.168.4.3"));
    let candidates = items[0].i_pv4_candidates.as_slice();
    assert!(candidates.len() >= 2 && candidates[0] == "192.168.4.3", "{candidates:?}");
    assert!(candidates[1..].iter().any(|c| c == "192.168.4.2"), "{candidates:?}");
}

// TestBuildManagedNetworkReservationCandidatesPrefersObservedGuestIPv4OverPoolFallback.
#[test]
fn reservation_candidates_prefer_observed_guest_ipv4_over_pool_fallback() {
    let items = build_managed_network_reservation_candidates_with_infos(
        &[v4_network(7, "vm104-lan", "vmbr0", "192.168.4.1/24", "192.168.4.5", "192.168.4.50")],
        &[],
        &[pve(ManagedNetworkDiscoveredMAC { observed_ipv4s: vec!["192.168.4.6".into()], ..discovered(7, "tap104i0", "bc:24:11:84:f5:2c") }, "104", "SelfWindows", "net0")],
        &[],
    );
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].suggested_i_pv4, "192.168.4.6");
    let candidates = items[0].i_pv4_candidates.as_slice();
    assert!(candidates.len() >= 2 && candidates[0] == "192.168.4.6" && candidates[1] == "192.168.4.5", "{candidates:?}");
}

// ---- managed_network_reservation_candidates_linux_test.go ----

// TestNormalizeManagedNetworkReservationCandidateMACRejectsInvalidAndNormalizesValid.
#[test]
fn normalize_reservation_candidate_mac_rejects_invalid_and_normalizes_valid() {
    assert_eq!(normalize_managed_network_reservation_candidate_mac(&[0xff; 6]), "");
    assert_eq!(normalize_managed_network_reservation_candidate_mac(&[0; 6]), "");
    assert_eq!(normalize_managed_network_reservation_candidate_mac(&[0xBC, 0x24, 0x11, 0x31, 0x53, 0xDB]), "bc:24:11:31:53:db");
}

// TestCollectManagedNetworkObservedIPv4sForNetworkPrefersHigherQualityNeighborState.
#[test]
fn collect_observed_ipv4s_prefers_higher_quality_neighbor_state() {
    const NUD_REACHABLE: i32 = 0x02;
    const NUD_STALE: i32 = 0x04;
    const NUD_FAILED: i32 = 0x20;
    let mac = "bc:24:11:84:f5:2c";
    let guest = vec![0xbc, 0x24, 0x11, 0x84, 0xf5, 0x2c];
    let neigh = |ip: [u8; 4], hw: Vec<u8>, link_index: i32, state: i32| Neigh {
        ip: Some(std::net::IpAddr::from(ip)),
        hardware_addr: Some(hw),
        link_index,
        state,
        ..Default::default()
    };
    let got = collect_managed_network_observed_ipv4s_for_network(
        &ManagedNetwork { id: 1, name: "vmbr".into(), bridge: "vmbr0".into(), i_pv4_enabled: true, i_pv4_cidr: "192.168.4.1/24".into(), enabled: true, ..Default::default() },
        5,
        &HashSet::from([7]),
        &HashSet::from(["84:47:09:4c:53:f2".to_string()]),
        &HashSet::from([mac.to_string()]),
        &[
            neigh([192, 168, 4, 5], guest.clone(), 5, NUD_STALE),
            neigh([192, 168, 4, 6], guest.clone(), 7, NUD_REACHABLE),
            neigh([192, 168, 4, 1], guest.clone(), 5, NUD_REACHABLE),
            neigh([192, 168, 4, 9], vec![0x84, 0x47, 0x09, 0x4c, 0x53, 0xf2], 5, NUD_REACHABLE),
            neigh([192, 168, 4, 10], guest.clone(), 11, NUD_REACHABLE),
            neigh([192, 168, 4, 11], guest, 5, NUD_FAILED),
        ],
    );
    assert_eq!(got[mac], ["192.168.4.6", "192.168.4.5"]);
}

#[test]
fn reservation_candidates_load_the_enabled_networks_through_the_hook() {
    let _guard = managed_network_test_hook_guard();
    let db = open_test_db();
    let enabled = db_add_managed_network(&*db, &v4_network(0, "lab", "vmbr1", "192.0.2.1/24", "", "")).unwrap();
    db_add_managed_network(&*db, &ManagedNetwork { enabled: false, ..v4_network(0, "off", "vmbr2", "198.51.100.1/24", "", "") }).unwrap();
    db_add_managed_network_reservation(
        &*db,
        &ManagedNetworkReservation { managed_network_id: enabled, mac_address: "02:00:00:00:00:01".into(), i_pv4_address: "192.0.2.10".into(), ..Default::default() },
    )
    .unwrap();
    set_managed_network_test_hooks(Some(ManagedNetworkTestHooks {
        load_managed_network_reservation_candidates: Some(Arc::new(|networks: &[ManagedNetwork], reservations: &[ManagedNetworkReservation]| {
            Ok(vec![ManagedNetworkReservationCandidate {
                managed_network_name: networks.iter().map(|n| n.name.clone()).collect::<Vec<_>>().join(","),
                mac_address: reservations.iter().map(|r| r.mac_address.clone()).collect::<Vec<_>>().join(","),
                ..Default::default()
            }])
        })),
        ..Default::default()
    }));
    let got = load_managed_network_reservation_candidates(&*db);
    set_managed_network_test_hooks(None);
    let got = got.unwrap();
    assert_eq!((got[0].managed_network_name.as_str(), got[0].mac_address.as_str()), ("lab", "02:00:00:00:00:01"));
}

#[test]
fn conversions_follow_go() {
    let item = ManagedNetwork { id: 3, i_pv4_dns_servers: "1.1.1.1".into(), skip_i_pv4_address_management: true, ..Default::default() };
    let converted = to_managed_net_managed_network(&item);
    assert!(!converted.skip_ipv4_address_management, "managed_network_support.go's conversion drops skipIPv4AddressManagement");
    assert!(crate::managed_network_runtime::to_managednet_managed_network(&item).skip_ipv4_address_management, "the runtime's keeps it");
    assert_eq!(converted.ipv4_dns_servers, "1.1.1.1");
    let infos = to_managed_net_interface_infos(&[InterfaceInfo { name: "a".into(), i_pv4_networks: GoSlice::from_vec(vec!["10.0.0.0/8".into()]), ..Default::default() }]);
    assert!(infos[0].i_pv4_networks.is_empty());
    let candidate = from_managed_net_reservation_candidate(&veer_managednet::ReservationCandidate::default());
    assert!(candidate.i_pv4_candidates.is_nil());
}
