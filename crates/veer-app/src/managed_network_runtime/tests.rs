//! Port of managed_network_runtime_test.go and
//! managed_network_ipv4_runtime_test.go.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::anyhow;

use super::*;
use crate::gosync::{Mutex, MutexGuard};

fn iface(name: &str, parent: &str, kind: &str) -> InterfaceInfo {
    InterfaceInfo { name: name.into(), parent: parent.into(), kind: kind.into(), ..Default::default() }
}

fn v6_network() -> ManagedNetwork {
    ManagedNetwork {
        id: 1,
        name: "lab".into(),
        bridge: "vmbr0".into(),
        i_pv6_enabled: true,
        i_pv6_parent_interface: "vmbr0".into(),
        i_pv6_parent_prefix: "2001:db8:100::/64".into(),
        i_pv6_assignment_mode: MANAGED_NETWORK_IPV6_ASSIGNMENT_MODE_SINGLE128.into(),
        enabled: true,
        ..Default::default()
    }
}

fn explicit_tap100() -> IPv6Assignment {
    IPv6Assignment {
        id: 99,
        parent_interface: "vmbr0".into(),
        target_interface: "tap100i0".into(),
        parent_prefix: "2001:db8:100::/64".into(),
        assigned_prefix: "2001:db8:100::1234/128".into(),
        enabled: true,
        ..Default::default()
    }
}

fn targets(compiled: &ManagedNetworkRuntimeCompilation) -> BTreeMap<String, String> {
    let mut seen = BTreeMap::new();
    for item in &compiled.ipv6_assignments {
        if let Some(current) = seen.insert(item.target_interface.clone(), item.assigned_prefix.clone()) {
            panic!("duplicate target {} with prefixes {current} and {}", item.target_interface, item.assigned_prefix);
        }
    }
    seen
}

// TestCompileManagedNetworkRuntimeGeneratesIPv6AssignmentsAndAutoEgressNAT.
#[test]
fn compile_generates_ipv6_assignments_and_auto_egress_nat() {
    let network = ManagedNetwork { uplink_interface: "eno1".into(), auto_egress_nat: true, ..v6_network() };
    let compiled = compile_managed_network_runtime(
        &[network],
        &[],
        &[],
        &[iface("eno1", "", "device"), iface("tap100i0", "vmbr0", "tap"), iface("tap101i0", "vmbr0", "tap"), iface("vmbr0", "", "bridge")],
    );
    assert!(compiled.warnings.is_empty(), "warnings = {:?}", compiled.warnings);
    assert_eq!(compiled.ipv6_assignments.len(), 2);
    assert_eq!(compiled.egress_nats.len(), 1);
    assert!(compiled.redistribute_ifaces.contains("vmbr0") && compiled.redistribute_ifaces.contains("eno1"));
    for item in &compiled.ipv6_assignments {
        assert_eq!((item.parent_interface.as_str(), item.parent_prefix.as_str()), ("vmbr0", "2001:db8:100::/64"));
        assert!(item.prefix_len == 128 && item.assigned_prefix.ends_with("/128"), "{item:?}");
        assert!(item.id < 0 && item.remark.starts_with("lab / "));
    }
    let seen = targets(&compiled);
    assert_eq!(seen.len(), 2);
    assert_ne!(seen["tap100i0"], seen["tap101i0"]);
    let item = &compiled.egress_nats[0];
    assert_eq!((item.parent_interface.as_str(), item.out_interface.as_str(), item.protocol.as_str()), ("vmbr0", "eno1", "tcp+udp+icmp"));
    assert_eq!(item.id, managed_network_synthetic_id("egress_nat", 1, "vmbr0"));
}

// TestCompileManagedNetworkRuntimePrefersExplicitIPv6AssignmentPerTarget.
#[test]
fn compile_prefers_explicit_ipv6_assignment_per_target() {
    let compiled = compile_managed_network_runtime(
        &[v6_network()],
        &[explicit_tap100()],
        &[],
        &[iface("tap100i0", "vmbr0", "tap"), iface("tap101i0", "vmbr0", "tap"), iface("vmbr0", "", "bridge")],
    );
    assert_eq!(compiled.ipv6_assignments.len(), 1);
    assert_eq!(compiled.ipv6_assignments[0].target_interface, "tap101i0");
    assert!(compiled.warnings.len() == 1 && compiled.warnings[0].contains("#99 (2001:db8:100::1234/128)"), "{:?}", compiled.warnings);
    let preview = &compiled.previews[&1];
    assert!(preview.warnings.len() == 1 && preview.warnings[0].contains("#99 (2001:db8:100::1234/128)"));
}

// TestCompileManagedNetworkRuntimeResolvesProxmoxFirewallPortToTapForIPv6.
#[test]
fn compile_resolves_proxmox_firewall_port_to_tap_for_ipv6() {
    let compiled = compile_managed_network_runtime(
        &[v6_network()],
        &[],
        &[],
        &[
            iface("vmbr0", "", "bridge"),
            iface("fwpr100p0", "vmbr0", "veth"),
            iface("fwbr100i0", "", "bridge"),
            iface("tap100i0", "fwbr100i0", "tap"),
            iface("fwln100i0", "fwbr100i0", "veth"),
            iface("tap101i0", "vmbr0", "tap"),
        ],
    );
    let seen = targets(&compiled);
    assert_eq!(seen.keys().map(String::as_str).collect::<Vec<_>>(), ["tap100i0", "tap101i0"]);
    assert_eq!(compiled.previews[&1].child_interfaces, vec!["tap100i0".to_string(), "tap101i0".to_string()]);
}

// TestCompileManagedNetworkRuntimePrefersExplicitTapAssignmentOverResolvedFirewallPort.
#[test]
fn compile_prefers_explicit_tap_assignment_over_resolved_firewall_port() {
    let compiled = compile_managed_network_runtime(
        &[v6_network()],
        &[explicit_tap100()],
        &[],
        &[
            iface("vmbr0", "", "bridge"),
            iface("fwpr100p0", "vmbr0", "veth"),
            iface("fwbr100i0", "", "bridge"),
            iface("tap100i0", "fwbr100i0", "tap"),
            iface("tap101i0", "vmbr0", "tap"),
        ],
    );
    assert_eq!(compiled.ipv6_assignments.len(), 1);
    assert_eq!(compiled.ipv6_assignments[0].target_interface, "tap101i0");
}

// TestCompileManagedNetworkRuntimeResolvesProxmoxFirewallPortToLXCVethForIPv6.
#[test]
fn compile_resolves_proxmox_firewall_port_to_lxc_veth_for_ipv6() {
    let compiled = compile_managed_network_runtime(
        &[v6_network()],
        &[],
        &[],
        &[
            iface("vmbr0", "", "bridge"),
            iface("fwpr100p0", "vmbr0", "veth"),
            iface("fwbr100i0", "", "bridge"),
            iface("veth100i0", "fwbr100i0", "veth"),
            iface("veth101i0", "vmbr0", "veth"),
        ],
    );
    let seen = targets(&compiled);
    assert_eq!(seen.keys().map(String::as_str).collect::<Vec<_>>(), ["veth100i0", "veth101i0"]);
    assert_eq!(compiled.previews[&1].child_interfaces, vec!["veth100i0".to_string(), "veth101i0".to_string()]);
}

// TestCompileManagedNetworkRuntimeSkipsOverlappingAutoEgressNAT.
#[test]
fn compile_skips_overlapping_auto_egress_nat() {
    let compiled = compile_managed_network_runtime(
        &[ManagedNetwork { id: 1, name: "lab".into(), bridge: "vmbr0".into(), uplink_interface: "eno1".into(), auto_egress_nat: true, enabled: true, ..Default::default() }],
        &[],
        &[EgressNAT {
            id: 10,
            parent_interface: "vmbr0".into(),
            out_interface: "eno1".into(),
            protocol: "tcp+udp".into(),
            nat_type: EGRESS_NAT_TYPE_SYMMETRIC.into(),
            enabled: true,
            ..Default::default()
        }],
        &[iface("eno1", "", "device"), iface("vmbr0", "", "bridge")],
    );
    assert!(compiled.egress_nats.is_empty());
    assert!(!compiled.warnings.is_empty() && compiled.warnings[0].contains("overlaps egress nat #10"), "{:?}", compiled.warnings);
}

// TestParseManagedNetworkProxmoxGuestPort.
#[test]
fn parse_managed_network_proxmox_guest_port_matches_go() {
    for (input, want) in [
        ("tap100i0", Some(("100", "0"))),
        ("veth404i3", Some(("404", "3"))),
        ("fwpr101p1", Some(("101", "1"))),
        ("fwln202i0", Some(("202", "0"))),
        ("  tap303i2  ", Some(("303", "2"))),
        ("tap100i", None),
        ("veth404p3", None),
        ("tap100x0", None),
        ("Tap100i0", None),
        ("fwpr100p0a", None),
    ] {
        let got = parse_managed_network_proxmox_guest_port(input);
        assert_eq!(got.as_ref().map(|(v, s)| (v.as_str(), s.as_str())), want, "{input:?}");
    }
}

fn prefix(text: &str) -> IpNet {
    normalize_ipv6_prefix(text).unwrap().1
}

// TestManagedNetworkUsedIPv6PrefixIndexSingle128.
#[test]
fn used_ipv6_prefix_index_single128() {
    let (broader, exact, other) = (prefix("2001:db8:100::/64"), prefix("2001:db8:100::1234/128"), prefix("2001:db8:101::1234/128"));
    let used = [broader, exact];
    let index = new_managed_network_used_ipv6_prefix_index(MANAGED_NETWORK_IPV6_ASSIGNMENT_MODE_SINGLE128, &used);
    assert!(index.overlaps(&exact, &used), "single_128 index should report exact /128 overlap");
    assert!(index.overlaps(&broader, &used), "single_128 index should fall back for non-/128 candidates");
    assert!(!index.overlaps(&other, &used), "single_128 index reported overlap for unrelated /128");
}

// TestManagedNetworkUsedIPv6PrefixIndexPrefix64.
#[test]
fn used_ipv6_prefix_index_prefix64() {
    let (broader, exact, narrower, other) =
        (prefix("2001:db8:100::/56"), prefix("2001:db8:100:1::/64"), prefix("2001:db8:100:2::1234/128"), prefix("2001:db8:101:1::/64"));
    let used = [broader, exact, narrower];
    let index = new_managed_network_used_ipv6_prefix_index(MANAGED_NETWORK_IPV6_ASSIGNMENT_MODE_PREFIX64, &used);
    assert!(index.overlaps(&exact, &used));
    assert!(index.overlaps(&narrower, &used));
    assert!(!index.overlaps(&other, &used));
}

// TestAllocateManagedNetworkSingleIPv6.
#[test]
fn allocate_managed_network_single_ipv6_matches_go() {
    for (name, parent, hash, want) in [
        ("slash64 keeps lower 64 bits", "2001:db8:100::/64", 1u64, "2001:db8:100::1/128"),
        ("slash120 masks to last octet", "2001:db8:100::/120", 0x1234, "2001:db8:100::34/128"),
        ("slash127 allows zero", "2001:db8:100::/127", 0, "2001:db8:100::/128"),
        ("slash80 preserves parent bits", "2001:db8:100:200::/80", 0x1122334455667788, "2001:db8:100:200:0:3344:5566:7788/128"),
    ] {
        let (got, net) = allocate_managed_network_single_ipv6(Some(&prefix(parent)), hash).unwrap();
        assert_eq!(got, want, "{name}");
        assert_eq!(net.to_string(), want, "{name}");
    }
}

#[test]
fn synthetic_ids_and_hash_follow_go_bytes() {
    // FNV-1a 64 of "1\x00tap100i0" and of "1\x00ipv6:tap100i0".
    assert_eq!(managed_network_hash(1, " tap100i0 "), veer_gocompat::hash::fnv64a(b"1\x00tap100i0"));
    let id = managed_network_synthetic_id("ipv6", 1, "tap100i0");
    assert_eq!(id, -((veer_gocompat::hash::fnv64a(b"1\x00ipv6:tap100i0") & 0x3fff_ffff_ffff_ffff) as i64));
    assert_eq!(managed_network_prefix_address("2001:db8::1/128"), "2001:db8::1");
    assert_eq!(managed_network_prefix_address("/64"), "/64");
    assert_eq!(build_managed_network_ipv6_remark(&ManagedNetwork::default(), " tap1 "), "managed network tap1");
}

// ---- managed_network_ipv4_runtime_test.go ----

/// Go `fakeManagedNetworkNetOps`.
#[derive(Default)]
struct FakeNetOpsState {
    forwarding_calls: usize,
    forwarding_interfaces: Vec<String>,
    ensure_interfaces: Vec<ManagedNetworkInterfaceSpec>,
    ensure_addresses: Vec<ManagedNetworkIPv4AddressSpec>,
    delete_addresses: Vec<ManagedNetworkIPv4AddressSpec>,
    ensure_dhcpv4: Vec<ManagedNetworkDHCPv4Config>,
    delete_dhcpv4: Vec<String>,
    snapshot_states: HashMap<String, ManagedNetworkDHCPv4RuntimeState>,
    delete_dhcpv4_delay: Duration,
    delete_dhcpv4_active: usize,
    delete_dhcpv4_max: usize,
    ensure_address_err: Option<String>,
    delete_err: Option<String>,
}

#[derive(Default)]
struct FakeNetOps(Mutex<FakeNetOpsState>);

impl FakeNetOps {
    fn st(&self) -> MutexGuard<'_, FakeNetOpsState> {
        self.0.lock()
    }
}

fn fail(err: &Option<String>) -> Result<()> {
    match err {
        Some(text) => Err(anyhow!("{text}")),
        None => Ok(()),
    }
}

impl ManagedNetworkNetOps for FakeNetOps {
    fn ensure_ipv4_forwarding_enabled(&self) -> Result<()> {
        self.st().forwarding_calls += 1;
        Ok(())
    }
    fn ensure_ipv4_forwarding_enabled_on_interface(&self, name: &str) -> Result<()> {
        self.st().forwarding_interfaces.push(name.into());
        Ok(())
    }
    fn ensure_managed_network_interface(&self, spec: &ManagedNetworkInterfaceSpec) -> Result<()> {
        self.st().ensure_interfaces.push(spec.clone());
        Ok(())
    }
    fn ensure_managed_network_ipv4_address(&self, spec: &ManagedNetworkIPv4AddressSpec) -> Result<()> {
        let mut st = self.st();
        st.ensure_addresses.push(spec.clone());
        fail(&st.ensure_address_err)
    }
    fn delete_managed_network_ipv4_address(&self, spec: &ManagedNetworkIPv4AddressSpec) -> Result<()> {
        let mut st = self.st();
        st.delete_addresses.push(spec.clone());
        fail(&st.delete_err)
    }
    fn set_managed_network_gateways(&self, _gateways: &BTreeMap<String, std::net::Ipv4Addr>) -> Result<()> {
        Ok(())
    }
    fn ensure_managed_network_dhcpv4(&self, config: &ManagedNetworkDHCPv4Config) -> Result<()> {
        self.st().ensure_dhcpv4.push(config.clone());
        Ok(())
    }
    fn delete_managed_network_dhcpv4(&self, bridge: &str) -> Result<()> {
        let delay = {
            let mut st = self.st();
            st.delete_dhcpv4.push(bridge.into());
            st.delete_dhcpv4_delay
        };
        if !delay.is_zero() {
            {
                let mut st = self.st();
                st.delete_dhcpv4_active += 1;
                st.delete_dhcpv4_max = st.delete_dhcpv4_max.max(st.delete_dhcpv4_active);
            }
            std::thread::sleep(delay);
            self.st().delete_dhcpv4_active -= 1;
        }
        fail(&self.st().delete_err)
    }
    fn snapshot_managed_network_dhcpv4_states(&self) -> HashMap<String, ManagedNetworkDHCPv4RuntimeState> {
        self.st().snapshot_states.clone()
    }
    fn snapshot_managed_network_dhcpv4_leases(&self) -> Vec<veer_managednet::DHCPv4LeaseRecord> {
        Vec::new()
    }
    fn restore_managed_network_dhcpv4_leases(&self, _records: Vec<veer_managednet::DHCPv4LeaseRecord>) {}
}

fn ipv4_runtime() -> (Arc<FakeNetOps>, ManagedNetworkRuntimeAdapter) {
    let ops = Arc::new(FakeNetOps::default());
    let rt = new_managed_ipv4_network_runtime(Some(ops.clone()));
    assert!(rt.inner.is_some(), "newManagedIPv4NetworkRuntime() = nil");
    (ops, rt)
}

fn v4_network(id: i64, bridge: &str, cidr: &str) -> ManagedNetwork {
    ManagedNetwork { id, name: "lab".into(), bridge: bridge.into(), i_pv4_enabled: true, i_pv4_cidr: cidr.into(), enabled: true, ..Default::default() }
}

// TestBuildManagedNetworkIPv4PlanDerivesGatewayAndPool.
#[test]
fn build_ipv4_plan_derives_gateway_and_pool() {
    let network = ManagedNetwork { uplink_interface: "eno1".into(), i_pv4_dns_servers: "1.1.1.1, 8.8.8.8".into(), ..v4_network(1, "vmbr0", "192.0.2.1/24") };
    let plan = build_managed_network_ipv4_plan(&network, &[]).unwrap();
    assert_eq!(plan.address_spec.cidr, "192.0.2.1/24");
    assert_eq!(plan.dhcpv4.gateway, "192.0.2.1");
    assert_eq!((plan.dhcpv4.pool_start.as_str(), plan.dhcpv4.pool_end.as_str()), ("192.0.2.2", "192.0.2.254"));
    assert_eq!(plan.dhcpv4.dns_servers.join(","), "1.1.1.1,8.8.8.8");
    assert!(plan.needs_forwarding);
}

// TestBuildManagedNetworkIPv4PlanRejectsTooManyDNSServers.
#[test]
fn build_ipv4_plan_rejects_too_many_dns_servers() {
    let network = ManagedNetwork {
        i_pv4_dns_servers: "192.0.2.2,192.0.2.3,192.0.2.4,192.0.2.5,192.0.2.6,192.0.2.7,192.0.2.8,192.0.2.9,192.0.2.10".into(),
        ..v4_network(1, "vmbr0", "192.0.2.1/24")
    };
    let err = build_managed_network_ipv4_plan(&network, &[]).unwrap_err();
    assert!(format!("{err:#}").contains("cannot contain more than 8 addresses"), "{err:#}");
}

// TestBuildManagedNetworkIPv4PlanRejectsOversizedDHCPPool.
#[test]
fn build_ipv4_plan_rejects_oversized_dhcp_pool() {
    let network = ManagedNetwork { i_pv4_pool_start: "10.1.0.1".into(), i_pv4_pool_end: "10.2.0.1".into(), ..v4_network(1, "vmbr0", "10.0.0.1/8") };
    let err = build_managed_network_ipv4_plan(&network, &[]).unwrap_err();
    assert!(format!("{err:#}").contains("cannot contain more than 65536 addresses"), "{err:#}");
}

// TestManagedIPv4NetworkRuntimeReconcileCreatesAndDeletesState.
#[test]
fn ipv4_runtime_reconcile_creates_and_deletes_state() {
    let (ops, rt) = ipv4_runtime();
    let network = ManagedNetwork {
        bridge_mtu: 9000,
        bridge_vlan_aware: true,
        uplink_interface: "eno1".into(),
        i_pv4_pool_start: "192.0.2.100".into(),
        i_pv4_pool_end: "192.0.2.120".into(),
        i_pv4_dns_servers: "1.1.1.1".into(),
        ..v4_network(1, "vmbr0", "192.0.2.1/24")
    };
    rt.reconcile(&[network], &[]).expect("first Reconcile()");
    {
        let st = ops.st();
        assert_eq!(st.forwarding_calls, 1);
        assert!(st.ensure_addresses.len() == 1 && st.ensure_addresses[0].interface_name == "vmbr0");
        assert!(st.ensure_interfaces.len() == 1 && st.ensure_interfaces[0].name == "vmbr0" && st.ensure_interfaces[0].mode == MANAGED_NETWORK_BRIDGE_MODE_CREATE);
        assert!(st.ensure_interfaces[0].bridge_mtu == 9000 && st.ensure_interfaces[0].bridge_vlan_aware);
        assert!(st.ensure_dhcpv4.len() == 1 && st.ensure_dhcpv4[0].bridge == "vmbr0");
    }
    rt.reconcile(&[], &[]).expect("second Reconcile()");
    let st = ops.st();
    assert_eq!(st.delete_dhcpv4, vec!["vmbr0".to_string()]);
    assert!(st.delete_addresses.len() == 1 && st.delete_addresses[0].interface_name == "vmbr0");
}

// TestManagedIPv4NetworkRuntimeRetriesFailedDeletes.
#[test]
fn ipv4_runtime_retries_failed_deletes() {
    let (ops, rt) = ipv4_runtime();
    rt.reconcile(&[v4_network(1, "vmbr0", "192.0.2.1/24")], &[]).expect("Reconcile(create)");
    ops.st().delete_err = Some("temporary delete failure".into());
    let err = rt.reconcile(&[], &[]).unwrap_err();
    assert!(format!("{err:#}").contains("temporary delete failure"));
    assert_eq!(delete_counts(&ops), (1, 1));
    ops.st().delete_err = None;
    rt.reconcile(&[], &[]).expect("Reconcile(retry delete)");
    assert_eq!(delete_counts(&ops), (2, 2));
    rt.reconcile(&[], &[]).expect("Reconcile(after delete)");
    assert_eq!(delete_counts(&ops), (2, 2), "completed deletes were retried");
}

// TestManagedIPv4NetworkRuntimeReplacesChangedAddressAfterNewAddressIsReady.
#[test]
fn ipv4_runtime_replaces_changed_address_after_new_address_is_ready() {
    let (ops, rt) = ipv4_runtime();
    let mut item = v4_network(1, "vmbr0", "192.0.2.1/24");
    rt.reconcile(&[item.clone()], &[]).expect("Reconcile(initial)");
    item.i_pv4_cidr = "198.51.100.1/24".into();
    ops.st().ensure_address_err = Some("temporary address apply failure".into());
    let err = rt.reconcile(&[item.clone()], &[]).unwrap_err();
    assert!(format!("{err:#}").contains("temporary address apply failure"));
    assert!(ops.st().delete_addresses.is_empty(), "old address deleted before replacement was ready");
    ops.st().ensure_address_err = None;
    rt.reconcile(&[item], &[]).expect("Reconcile(replacement)");
    let st = ops.st();
    assert!(st.delete_addresses.len() == 1 && st.delete_addresses[0].cidr == "192.0.2.1/24");
    assert_eq!(st.ensure_addresses.last().unwrap().cidr, "198.51.100.1/24");
}

// TestManagedIPv4NetworkRuntimeDHCPOnlyPlanDoesNotOwnGatewayAddress.
#[test]
fn ipv4_runtime_dhcp_only_plan_does_not_own_gateway_address() {
    let (ops, rt) = ipv4_runtime();
    let item = ManagedNetwork {
        id: -7,
        name: "plugin lan_core/default".into(),
        bridge_mode: MANAGED_NETWORK_BRIDGE_MODE_EXISTING.into(),
        bridge: "br-lan".into(),
        i_pv4_enabled: true,
        i_pv4_cidr: "192.168.50.1/24".into(),
        i_pv4_dns_servers: "1.1.1.1".into(),
        enabled: true,
        skip_i_pv4_address_management: true,
        ..Default::default()
    };
    let reservation = ManagedNetworkReservation {
        id: -8,
        managed_network_id: item.id,
        mac_address: "02:00:00:00:00:10".into(),
        i_pv4_address: "192.168.50.10".into(),
        remark: "plugin reservation".into(),
    };
    rt.reconcile(&[item], &[reservation.clone()]).expect("Reconcile(DHCP-only)");
    {
        let st = ops.st();
        assert!(st.ensure_dhcpv4.len() == 1 && st.ensure_addresses.is_empty(), "DHCP without address ownership");
        let got = &st.ensure_dhcpv4[0].reservations;
        assert!(got.len() == 1 && got[0].mac_address == reservation.mac_address && got[0].ipv4_address == reservation.i_pv4_address, "{got:?}");
    }
    rt.reconcile(&[], &[]).expect("Reconcile(nil)");
    let st = ops.st();
    assert!(st.delete_dhcpv4.len() == 1 && st.delete_addresses.is_empty(), "listener cleanup without gateway deletion");
}

// TestManagedIPv4NetworkRuntimeSnapshotStatusRefreshesLiveDHCPState.
#[test]
fn ipv4_runtime_snapshot_status_refreshes_live_dhcp_state() {
    let (ops, rt) = ipv4_runtime();
    rt.reconcile(&[ManagedNetwork { uplink_interface: "eno1".into(), ..v4_network(1, "vmbr0", "192.0.2.1/24") }], &[]).unwrap();
    let status = rt.snapshot_status();
    assert_eq!((status[&1].runtime_status.as_str(), status[&1].runtime_detail.as_str()), ("draining", "waiting for dhcpv4 listener"));
    ops.st().snapshot_states.insert(
        "vmbr0".into(),
        ManagedNetworkDHCPv4RuntimeState { status: "running".into(), detail: "listening for dhcpv4 (replies=2)".into(), reply_count: 2 },
    );
    let status = rt.snapshot_status();
    assert_eq!(
        (status[&1].runtime_status.as_str(), status[&1].runtime_detail.as_str(), status[&1].dhcpv4_reply_count),
        ("running", "listening for dhcpv4 (replies=2)", 2)
    );
}

// TestManagedIPv4NetworkRuntimeCloseStopsDHCPv4InParallel.
#[test]
fn ipv4_runtime_close_stops_dhcpv4_in_parallel() {
    let (ops, rt) = ipv4_runtime();
    ops.st().delete_dhcpv4_delay = Duration::from_millis(150);
    rt.reconcile(
        &[v4_network(1, "vmbr0", "192.0.2.1/24"), v4_network(2, "vmbr1", "198.51.100.1/24"), v4_network(3, "vmbr2", "203.0.113.1/24")],
        &[],
    )
    .unwrap();
    let start = Instant::now();
    rt.close().unwrap();
    let elapsed = start.elapsed();
    let max = ops.st().delete_dhcpv4_max;
    assert!(max >= 2, "DeleteManagedNetworkDHCPv4 max concurrency = {max}");
    assert!(elapsed < Duration::from_millis(300), "Close() took {elapsed:?}, want parallel shutdown under 300ms");
}

// TestBuildManagedNetworkIPv4PlanRejectsGatewayMismatch.
#[test]
fn build_ipv4_plan_rejects_gateway_mismatch() {
    let network = ManagedNetwork { i_pv4_gateway: "192.0.2.254".into(), ..v4_network(1, "vmbr0", "192.0.2.1/24") };
    assert!(format!("{:#}", build_managed_network_ipv4_plan(&network, &[]).unwrap_err()).contains("ipv4_gateway must match"));
}

// TestManagedIPv4NetworkRuntimeReconcileEnsuresInterfaceForIPv6OnlyManagedNetwork.
#[test]
fn ipv4_runtime_ensures_interface_for_ipv6_only_managed_network() {
    let (ops, rt) = ipv4_runtime();
    rt.reconcile(&[ManagedNetwork { id: 1, name: "lab-v6".into(), bridge: "vmbr9".into(), i_pv6_enabled: true, enabled: true, ..Default::default() }], &[]).unwrap();
    let st = ops.st();
    assert!(st.ensure_interfaces.len() == 1 && st.ensure_interfaces[0].name == "vmbr9" && st.ensure_interfaces[0].mode == MANAGED_NETWORK_BRIDGE_MODE_CREATE);
    assert!(st.ensure_addresses.is_empty() && st.ensure_dhcpv4.is_empty());
}

// TestBuildManagedNetworkIPv4PlanIncludesReservations.
#[test]
fn build_ipv4_plan_includes_reservations() {
    let plan = build_managed_network_ipv4_plan(
        &v4_network(7, "vmbr7", "192.0.2.1/24"),
        &[ManagedNetworkReservation { id: 11, managed_network_id: 7, mac_address: "aa:bb:cc:dd:ee:ff".into(), i_pv4_address: "192.0.2.10".into(), remark: "vm100".into() }],
    )
    .unwrap();
    assert_eq!(plan.dhcpv4.reservations.len(), 1);
    assert_eq!((plan.dhcpv4.reservations[0].mac_address.as_str(), plan.dhcpv4.reservations[0].ipv4_address.as_str()), ("aa:bb:cc:dd:ee:ff", "192.0.2.10"));
}

// TestBuildManagedNetworkIPv4PlanPreservesExistingBridgeMode.
#[test]
fn build_ipv4_plan_preserves_existing_bridge_mode() {
    let network = ManagedNetwork { bridge_mode: MANAGED_NETWORK_BRIDGE_MODE_EXISTING.into(), ..v4_network(9, "eno2", "192.0.2.1/24") };
    assert_eq!(build_managed_network_ipv4_plan(&network, &[]).unwrap().bridge_mode, MANAGED_NETWORK_BRIDGE_MODE_EXISTING);
}

#[test]
fn normalizers_match_go() {
    assert_eq!(normalize_managed_network_ipv6_assignment_mode(" Prefix "), MANAGED_NETWORK_IPV6_ASSIGNMENT_MODE_PREFIX64);
    assert_eq!(normalize_managed_network_ipv6_assignment_mode("ip_128"), MANAGED_NETWORK_IPV6_ASSIGNMENT_MODE_SINGLE128);
    assert_eq!(normalize_managed_network_ipv6_assignment_mode(" Odd "), "odd");
    assert_eq!(normalize_managed_network_bridge_mode(" EXISTING "), MANAGED_NETWORK_BRIDGE_MODE_EXISTING);
    let item = normalize_managed_network(ManagedNetwork { bridge_mode: "existing".into(), bridge_mtu: 9000, bridge_vlan_aware: true, name: " x ".into(), ..Default::default() });
    assert_eq!((item.bridge_mtu, item.bridge_vlan_aware, item.name.as_str()), (0, false, "x"));
}

// ---- network_inventory_stability_test.go: the compiler on the stable inventory ----

fn stable_snapshot(infos: Vec<InterfaceInfo>) -> crate::egress_nat::EgressNATInterfaceSnapshot {
    crate::egress_nat::new_egress_nat_interface_snapshot(infos, None)
}

// TestStableNetworkInventoryPreservesProxmoxGuestAssociationAcrossTopologyJitter.
#[test]
fn stable_inventory_preserves_proxmox_guest_association_across_topology_jitter() {
    use veer_gocompat::time::{GoDuration, GoTime};
    let pm = crate::procmgr::ProcessManager::bare();
    let started_at = GoTime::unix(4000, 0);
    pm.stabilize_network_interface_snapshot_at(
        stable_snapshot(vec![
            iface("vmbr1", "", "bridge"),
            iface("fwbr100i0", "", "bridge"),
            iface("fwpr100p0", "vmbr1", "veth"),
            iface("fwln100i0", "fwbr100i0", "veth"),
            iface("tap100i0", "fwbr100i0", "tuntap"),
        ]),
        started_at.clone(),
    );
    let stable = pm.stabilize_network_interface_snapshot_at(
        stable_snapshot(vec![iface("vmbr1", "", "bridge"), iface("fwbr100i0", "", "bridge"), iface("fwpr100p0", "", "veth"), iface("fwln100i0", "fwbr100i0", "veth")]),
        started_at.add(GoDuration::from_secs(1)),
    );
    let inventory = build_managed_network_interface_inventory(&stable.infos, true);
    assert_eq!(collect_managed_network_ipv6_target_names_from_inventory("vmbr1", "", &inventory), ["tap100i0"]);
    let st = pm.state.lock();
    assert_eq!(st.inventory.missing_interface_states["fwpr100p0"].full_confirmations, 1);
    assert_eq!(st.inventory.missing_interface_states["tap100i0"].full_confirmations, 1);
}

// TestStableManagedNetworkInventoryKeepsThenRemovesAutoIPv6Assignment.
#[test]
fn stable_managed_network_inventory_keeps_then_removes_auto_ipv6_assignment() {
    use veer_gocompat::time::{GoDuration, GoTime};
    let pm = crate::procmgr::ProcessManager::bare();
    let started_at = GoTime::unix(5000, 0);
    let mut network = ManagedNetwork {
        id: 1,
        name: "lab".into(),
        bridge: "vmbr1".into(),
        i_pv6_enabled: true,
        i_pv6_parent_interface: "eno1".into(),
        i_pv6_parent_prefix: "2001:db8:100::/56".into(),
        i_pv6_assignment_mode: MANAGED_NETWORK_IPV6_ASSIGNMENT_MODE_PREFIX64.into(),
        enabled: true,
        ..Default::default()
    };
    let full = vec![iface("eno1", "", "device"), iface("vmbr1", "", "bridge"), iface("tap100i0", "vmbr1", "tuntap")];
    pm.stabilize_network_interface_snapshot_at(stable_snapshot(full.clone()), started_at.clone());
    let missing = || stable_snapshot(vec![iface("eno1", "", "device"), iface("vmbr1", "", "bridge")]);
    let stable = pm.stabilize_network_interface_snapshot_at(missing(), started_at.add(GoDuration::from_secs(1)));
    let compiled = compile_managed_network_runtime(&[network.clone()], &[], &[], &stable.infos);
    assert!(compiled.ipv6_assignments.len() == 1 && compiled.ipv6_assignments[0].target_interface == "tap100i0", "inside grace: {:?}", compiled.ipv6_assignments);
    let stable = pm.stabilize_network_interface_snapshot_at(missing(), started_at.add(GoDuration::from_secs(12)));
    assert!(compile_managed_network_runtime(&[network.clone()], &[], &[], &stable.infos).ipv6_assignments.is_empty(), "after confirmed removal");
    network.enabled = false;
    assert!(compile_managed_network_runtime(&[network], &[], &[], &full).ipv6_assignments.is_empty(), "disabled network retained IPv6 assignments");
}

fn delete_counts(ops: &FakeNetOps) -> (usize, usize) {
    let st = ops.st();
    (st.delete_dhcpv4.len(), st.delete_addresses.len())
}
