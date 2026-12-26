//! Ported from internal/app/managed_network_ipv4_runtime_test.go, which
//! drives this package through thin app wrappers.

use super::*;
use crate::types::{BRIDGE_MODE_CREATE, BRIDGE_MODE_EXISTING};
use std::time::{Duration, Instant};

#[derive(Default)]
struct FakeState {
    forwarding_calls: usize,
    forwarding_interfaces: Vec<String>,
    ensure_interfaces: Vec<InterfaceSpec>,
    ensure_addresses: Vec<IPv4AddressSpec>,
    delete_addresses: Vec<IPv4AddressSpec>,
    ensure_dhcpv4: Vec<DHCPv4Config>,
    delete_dhcpv4: Vec<String>,
    snapshot_states: HashMap<String, DHCPv4RuntimeState>,
    delete_dhcpv4_active: usize,
    delete_dhcpv4_max: usize,
    gateways: BTreeMap<String, Ipv4Addr>,
    ensure_address_err: Option<String>,
    delete_err: Option<String>,
}

#[derive(Default)]
struct FakeNetOps {
    state: Mutex<FakeState>,
    delete_dhcpv4_delay: Duration,
}

impl FakeNetOps {
    fn state(&self) -> std::sync::MutexGuard<'_, FakeState> {
        self.state.lock().unwrap()
    }
}

impl NetOps for FakeNetOps {
    fn ensure_ipv4_forwarding_enabled(&self) -> Result<()> {
        self.state().forwarding_calls += 1;
        Ok(())
    }

    fn ensure_ipv4_forwarding_enabled_on_interface(&self, interface_name: &str) -> Result<()> {
        self.state().forwarding_interfaces.push(interface_name.to_string());
        Ok(())
    }

    fn ensure_managed_network_interface(&self, spec: &InterfaceSpec) -> Result<()> {
        self.state().ensure_interfaces.push(spec.clone());
        Ok(())
    }

    fn ensure_managed_network_ipv4_address(&self, spec: &IPv4AddressSpec) -> Result<()> {
        let mut state = self.state();
        state.ensure_addresses.push(spec.clone());
        match &state.ensure_address_err {
            Some(err) => Err(anyhow!("{err}")),
            None => Ok(()),
        }
    }

    fn delete_managed_network_ipv4_address(&self, spec: &IPv4AddressSpec) -> Result<()> {
        let mut state = self.state();
        state.delete_addresses.push(spec.clone());
        match &state.delete_err {
            Some(err) => Err(anyhow!("{err}")),
            None => Ok(()),
        }
    }

    fn set_managed_network_gateways(&self, gateways: &BTreeMap<String, Ipv4Addr>) -> Result<()> {
        self.state().gateways = gateways.clone();
        Ok(())
    }

    fn ensure_managed_network_dhcpv4(&self, config: &DHCPv4Config) -> Result<()> {
        self.state().ensure_dhcpv4.push(config.clone());
        Ok(())
    }

    fn delete_managed_network_dhcpv4(&self, bridge: &str) -> Result<()> {
        self.state().delete_dhcpv4.push(bridge.to_string());
        if !self.delete_dhcpv4_delay.is_zero() {
            {
                let mut state = self.state();
                state.delete_dhcpv4_active += 1;
                if state.delete_dhcpv4_active > state.delete_dhcpv4_max {
                    state.delete_dhcpv4_max = state.delete_dhcpv4_active;
                }
            }
            std::thread::sleep(self.delete_dhcpv4_delay);
            self.state().delete_dhcpv4_active -= 1;
        }
        match &self.state().delete_err {
            Some(err) => Err(anyhow!("{err}")),
            None => Ok(()),
        }
    }

    fn snapshot_managed_network_dhcpv4_states(&self) -> HashMap<String, DHCPv4RuntimeState> {
        self.state().snapshot_states.clone()
    }

    fn snapshot_managed_network_dhcpv4_leases(&self) -> Vec<DHCPv4LeaseRecord> {
        Vec::new()
    }

    fn restore_managed_network_dhcpv4_leases(&self, _records: Vec<DHCPv4LeaseRecord>) {}
}

fn new_runtime(ops: &Arc<FakeNetOps>) -> IPv4Runtime {
    let ops: Arc<dyn NetOps> = ops.clone();
    IPv4Runtime::new(Some(ops), None).expect("IPv4Runtime::new")
}

fn lab(id: i64, name: &str, bridge: &str, cidr: &str) -> ManagedNetwork {
    ManagedNetwork { id, name: name.to_string(), bridge: bridge.to_string(), ipv4_enabled: true, ipv4_cidr: cidr.to_string(), enabled: true, ..Default::default() }
}

#[test]
fn build_managed_network_ipv4_plan_derives_gateway_and_pool() {
    let plan = build_ipv4_plan(
        &ManagedNetwork { uplink_interface: "eno1".to_string(), ipv4_dns_servers: "1.1.1.1, 8.8.8.8".to_string(), ..lab(1, "lab", "vmbr0", "192.0.2.1/24") },
        &[],
    )
    .expect("build_ipv4_plan");
    assert_eq!(plan.address_spec.cidr, "192.0.2.1/24");
    assert_eq!(plan.dhcpv4.gateway, "192.0.2.1");
    assert_eq!((plan.dhcpv4.pool_start.as_str(), plan.dhcpv4.pool_end.as_str()), ("192.0.2.2", "192.0.2.254"));
    assert_eq!(plan.dhcpv4.dns_servers.join(","), "1.1.1.1,8.8.8.8");
    assert!(plan.needs_forwarding, "NeedsForwarding = false, want true when uplink is set");
}

#[test]
fn build_managed_network_ipv4_plan_rejects_too_many_dns_servers() {
    let err = build_ipv4_plan(
        &ManagedNetwork {
            ipv4_dns_servers: "192.0.2.2,192.0.2.3,192.0.2.4,192.0.2.5,192.0.2.6,192.0.2.7,192.0.2.8,192.0.2.9,192.0.2.10".to_string(),
            ..lab(1, "lab", "vmbr0", "192.0.2.1/24")
        },
        &[],
    )
    .unwrap_err();
    assert!(format!("{err:#}").contains("cannot contain more than 8 addresses"), "{err:#}");
}

#[test]
fn build_managed_network_ipv4_plan_rejects_oversized_dhcp_pool() {
    let err = build_ipv4_plan(&ManagedNetwork { ipv4_pool_start: "10.1.0.1".to_string(), ipv4_pool_end: "10.2.0.1".to_string(), ..lab(1, "lab", "vmbr0", "10.0.0.1/8") }, &[]).unwrap_err();
    assert!(format!("{err:#}").contains("cannot contain more than 65536 addresses"), "{err:#}");
}

#[test]
fn managed_ipv4_network_runtime_reconcile_creates_and_deletes_state() {
    let ops = Arc::new(FakeNetOps::default());
    let rt = new_runtime(&ops);
    rt.reconcile(
        &[ManagedNetwork {
            bridge_mtu: 9000,
            bridge_vlan_aware: true,
            uplink_interface: "eno1".to_string(),
            ipv4_pool_start: "192.0.2.100".to_string(),
            ipv4_pool_end: "192.0.2.120".to_string(),
            ipv4_dns_servers: "1.1.1.1".to_string(),
            ..lab(1, "lab", "vmbr0", "192.0.2.1/24")
        }],
        &[],
    )
    .expect("first Reconcile");
    {
        let state = ops.state();
        assert_eq!(state.forwarding_calls, 1);
        assert!(state.ensure_addresses.len() == 1 && state.ensure_addresses[0].interface_name == "vmbr0", "{:?}", state.ensure_addresses);
        assert!(state.ensure_interfaces.len() == 1 && state.ensure_interfaces[0].name == "vmbr0" && state.ensure_interfaces[0].mode == BRIDGE_MODE_CREATE, "{:?}", state.ensure_interfaces);
        assert!(state.ensure_interfaces[0].bridge_mtu == 9000 && state.ensure_interfaces[0].bridge_vlan_aware, "{:?}", state.ensure_interfaces);
        assert!(state.ensure_dhcpv4.len() == 1 && state.ensure_dhcpv4[0].bridge == "vmbr0", "{:?}", state.ensure_dhcpv4);
        let mut forwarding = state.forwarding_interfaces.clone();
        forwarding.sort();
        assert_eq!(forwarding, vec!["eno1", "vmbr0"]);
        assert_eq!(state.gateways, BTreeMap::from([("vmbr0".to_string(), Ipv4Addr::new(192, 0, 2, 1))]));
    }
    rt.reconcile(&[], &[]).expect("second Reconcile");
    let state = ops.state();
    assert!(state.gateways.is_empty(), "{:?}", state.gateways);
    assert_eq!(state.delete_dhcpv4, vec!["vmbr0"]);
    assert!(state.delete_addresses.len() == 1 && state.delete_addresses[0].interface_name == "vmbr0", "{:?}", state.delete_addresses);
}

#[test]
fn managed_ipv4_network_runtime_retries_failed_deletes() {
    let ops = Arc::new(FakeNetOps::default());
    let rt = new_runtime(&ops);
    rt.reconcile(&[lab(1, "lab", "vmbr0", "192.0.2.1/24")], &[]).expect("Reconcile(create)");

    ops.state().delete_err = Some("temporary delete failure".to_string());
    let err = rt.reconcile(&[], &[]).unwrap_err();
    assert!(format!("{err:#}").contains("temporary delete failure"), "{err:#}");
    assert!(ops.state().delete_dhcpv4.len() == 1 && ops.state().delete_addresses.len() == 1);

    ops.state().delete_err = None;
    rt.reconcile(&[], &[]).expect("Reconcile(retry delete)");
    assert!(ops.state().delete_dhcpv4.len() == 2 && ops.state().delete_addresses.len() == 2);
    rt.reconcile(&[], &[]).expect("Reconcile(after delete)");
    assert!(ops.state().delete_dhcpv4.len() == 2 && ops.state().delete_addresses.len() == 2, "completed deletes were retried");
}

#[test]
fn managed_ipv4_network_runtime_replaces_changed_address_after_new_address_is_ready() {
    let ops = Arc::new(FakeNetOps::default());
    let rt = new_runtime(&ops);
    let mut item = lab(1, "lab", "vmbr0", "192.0.2.1/24");
    rt.reconcile(std::slice::from_ref(&item), &[]).expect("Reconcile(initial)");

    item.ipv4_cidr = "198.51.100.1/24".to_string();
    ops.state().ensure_address_err = Some("temporary address apply failure".to_string());
    let err = rt.reconcile(std::slice::from_ref(&item), &[]).unwrap_err();
    assert!(format!("{err:#}").contains("temporary address apply failure"), "{err:#}");
    assert!(ops.state().delete_addresses.is_empty(), "old address deleted before replacement was ready");

    ops.state().ensure_address_err = None;
    rt.reconcile(std::slice::from_ref(&item), &[]).expect("Reconcile(replacement)");
    let state = ops.state();
    assert!(state.delete_addresses.len() == 1 && state.delete_addresses[0].cidr == "192.0.2.1/24", "{:?}", state.delete_addresses);
    assert_eq!(state.ensure_addresses.last().unwrap().cidr, "198.51.100.1/24");
}

#[test]
fn managed_ipv4_network_runtime_dhcp_only_plan_does_not_own_gateway_address() {
    let ops = Arc::new(FakeNetOps::default());
    let rt = new_runtime(&ops);
    let item = ManagedNetwork {
        bridge_mode: BRIDGE_MODE_EXISTING.to_string(),
        ipv4_dns_servers: "1.1.1.1".to_string(),
        skip_ipv4_address_management: true,
        ..lab(-7, "plugin lan_core/default", "br-lan", "192.168.50.1/24")
    };
    let reservation = ManagedNetworkReservation {
        id: -8,
        managed_network_id: item.id,
        mac_address: "02:00:00:00:00:10".to_string(),
        ipv4_address: "192.168.50.10".to_string(),
        remark: "plugin reservation".to_string(),
    };
    rt.reconcile(std::slice::from_ref(&item), std::slice::from_ref(&reservation)).expect("Reconcile(DHCP-only)");
    {
        let state = ops.state();
        assert!(state.ensure_dhcpv4.len() == 1 && state.ensure_addresses.is_empty());
        let got = &state.ensure_dhcpv4[0].reservations;
        assert!(got.len() == 1 && got[0].mac_address == reservation.mac_address && got[0].ipv4_address == reservation.ipv4_address, "{got:?}");
    }
    rt.reconcile(&[], &[]).expect("Reconcile(nil)");
    let state = ops.state();
    assert!(state.delete_dhcpv4.len() == 1 && state.delete_addresses.is_empty());
}

#[test]
fn managed_ipv4_network_runtime_snapshot_status_refreshes_live_dhcp_state() {
    let ops = Arc::new(FakeNetOps::default());
    let rt = new_runtime(&ops);
    rt.reconcile(&[ManagedNetwork { uplink_interface: "eno1".to_string(), ..lab(1, "lab", "vmbr0", "192.0.2.1/24") }], &[]).expect("Reconcile");
    let status = rt.snapshot_status();
    assert!(status[&1].runtime_status == "draining" && status[&1].runtime_detail == "waiting for dhcpv4 listener", "{:?}", status[&1]);

    ops.state().snapshot_states =
        [("vmbr0".to_string(), DHCPv4RuntimeState { status: "running".to_string(), detail: "listening for dhcpv4 (replies=2)".to_string(), reply_count: 2 })].into_iter().collect();
    let status = rt.snapshot_status();
    assert!(
        status[&1].runtime_status == "running" && status[&1].runtime_detail == "listening for dhcpv4 (replies=2)" && status[&1].dhcpv4_reply_count == 2,
        "{:?}",
        status[&1]
    );
}

#[test]
fn managed_ipv4_network_runtime_close_stops_dhcpv4_in_parallel() {
    let ops = Arc::new(FakeNetOps { delete_dhcpv4_delay: Duration::from_millis(150), ..Default::default() });
    let rt = new_runtime(&ops);
    rt.reconcile(&[lab(1, "lab-0", "vmbr0", "192.0.2.1/24"), lab(2, "lab-1", "vmbr1", "198.51.100.1/24"), lab(3, "lab-2", "vmbr2", "203.0.113.1/24")], &[]).expect("Reconcile");
    let start = Instant::now();
    rt.close().expect("Close");
    let elapsed = start.elapsed();
    assert!(ops.state().delete_dhcpv4_max >= 2, "max concurrency = {}", ops.state().delete_dhcpv4_max);
    assert!(elapsed < Duration::from_millis(300), "Close() took {elapsed:?}, want parallel shutdown under 300ms");
}

#[test]
fn build_managed_network_ipv4_plan_rejects_gateway_mismatch() {
    let err = build_ipv4_plan(&ManagedNetwork { ipv4_gateway: "192.0.2.254".to_string(), ..lab(1, "lab", "vmbr0", "192.0.2.1/24") }, &[]).unwrap_err();
    assert!(format!("{err:#}").contains("ipv4_gateway must match"), "{err:#}");
}

#[test]
fn managed_ipv4_network_runtime_reconcile_ensures_interface_for_ipv6_only_managed_network() {
    let ops = Arc::new(FakeNetOps::default());
    let rt = new_runtime(&ops);
    rt.reconcile(&[ManagedNetwork { ipv4_enabled: false, ipv6_enabled: true, ..lab(1, "lab-v6", "vmbr9", "") }], &[]).expect("Reconcile");
    let state = ops.state();
    assert!(state.ensure_interfaces.len() == 1 && state.ensure_interfaces[0].name == "vmbr9" && state.ensure_interfaces[0].mode == BRIDGE_MODE_CREATE, "{:?}", state.ensure_interfaces);
    assert!(state.ensure_addresses.is_empty());
    assert!(state.ensure_dhcpv4.is_empty());
}

#[test]
fn build_managed_network_ipv4_plan_includes_reservations() {
    let plan = build_ipv4_plan(
        &lab(7, "lab", "vmbr7", "192.0.2.1/24"),
        &[ManagedNetworkReservation { id: 11, managed_network_id: 7, mac_address: "aa:bb:cc:dd:ee:ff".to_string(), ipv4_address: "192.0.2.10".to_string(), remark: "vm100".to_string() }],
    )
    .expect("build_ipv4_plan");
    assert_eq!(plan.dhcpv4.reservations.len(), 1);
    assert!(plan.dhcpv4.reservations[0].mac_address == "aa:bb:cc:dd:ee:ff" && plan.dhcpv4.reservations[0].ipv4_address == "192.0.2.10");
}

#[test]
fn build_managed_network_ipv4_plan_preserves_existing_bridge_mode() {
    let plan = build_ipv4_plan(&ManagedNetwork { bridge_mode: BRIDGE_MODE_EXISTING.to_string(), ..lab(9, "lab", "eno2", "192.0.2.1/24") }, &[]).expect("build_ipv4_plan");
    assert_eq!(plan.bridge_mode, BRIDGE_MODE_EXISTING);
}
