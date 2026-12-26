//! Port of internal/managednet/runtime.go (the IPv4 side of managed
//! networks: bridge, gateway address, forwarding sysctls and the DHCPv4
//! server per bridge).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex};

use anyhow::{anyhow, Result};
use veer_sys::goip::{self, IpNet};

pub use veer_netservice::{DHCPv4Config, DHCPv4LeaseRecord, DHCPv4Reservation, DHCPv4RuntimeState, MAX_DHCPV4_POOL_ADDRESSES};

use crate::reservation_ipv4::{normalize_managed_network_ipv4_cidr, normalize_managed_network_ipv4_gateway, normalize_managed_network_ipv4_literal, normalize_managed_network_ipv4_pool, Subnet};
use crate::types::{normalize_managed_network, ManagedNetwork, ManagedNetworkReservation};

const MANAGED_NETWORK_MAX_IPV4_DNS_SERVERS: usize = 8;

/// Go `managednet.Runtime`.
pub trait Runtime: Send + Sync {
    fn reconcile(&self, items: &[ManagedNetwork], reservations: &[ManagedNetworkReservation]) -> Result<()>;
    fn snapshot_status(&self) -> HashMap<i64, RuntimeStatus>;
    fn close(&self) -> Result<()>;
    /// The ACKed, unexpired DHCPv4 leases of every bridge. Not in Go.
    fn dhcpv4_leases(&self) -> Vec<DHCPv4LeaseRecord>;
    /// Saved DHCPv4 leases, each bridge's loaded into its server when the
    /// server is created. Not in Go.
    fn restore_dhcpv4_leases(&self, records: Vec<DHCPv4LeaseRecord>);
    /// The DHCPv4 configs the last reconcile applied, by bridge. Not in Go.
    fn dhcpv4_configs(&self) -> Vec<DHCPv4Config>;
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RuntimeStatus {
    pub runtime_status: String,
    pub runtime_detail: String,
    pub dhcpv4_reply_count: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct IPv4AddressSpec {
    pub interface_name: String,
    pub cidr: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InterfaceSpec {
    pub name: String,
    pub mode: String,
    pub bridge_mtu: i64,
    pub bridge_vlan_aware: bool,
}

/// Go `managednet.NetOps`: the host changes the runtime makes.
pub trait NetOps: Send + Sync {
    fn ensure_ipv4_forwarding_enabled(&self) -> Result<()>;
    fn ensure_ipv4_forwarding_enabled_on_interface(&self, interface_name: &str) -> Result<()>;
    fn ensure_managed_network_interface(&self, spec: &InterfaceSpec) -> Result<()>;
    fn ensure_managed_network_ipv4_address(&self, spec: &IPv4AddressSpec) -> Result<()>;
    fn delete_managed_network_ipv4_address(&self, spec: &IPv4AddressSpec) -> Result<()>;
    /// The host's address on every bridge of a managed network, for the
    /// guests' ARP requests. Not in Go.
    fn set_managed_network_gateways(&self, gateways: &BTreeMap<String, Ipv4Addr>) -> Result<()>;
    fn ensure_managed_network_dhcpv4(&self, config: &DHCPv4Config) -> Result<()>;
    fn delete_managed_network_dhcpv4(&self, bridge: &str) -> Result<()>;
    fn snapshot_managed_network_dhcpv4_states(&self) -> HashMap<String, DHCPv4RuntimeState>;
    /// The ACKed, unexpired leases of every DHCPv4 server. Not in Go.
    fn snapshot_managed_network_dhcpv4_leases(&self) -> Vec<DHCPv4LeaseRecord>;
    /// Saved leases for servers created later. Not in Go.
    fn restore_managed_network_dhcpv4_leases(&self, records: Vec<DHCPv4LeaseRecord>);
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IPv4Plan {
    pub id: i64,
    pub name: String,
    pub bridge_mode: String,
    pub bridge: String,
    pub uplink_interface: String,
    pub address_spec: IPv4AddressSpec,
    pub dhcpv4: DHCPv4Config,
    pub needs_forwarding: bool,
    pub skip_address_management: bool,
}

#[derive(Default)]
struct IPv4RuntimeState {
    addresses: BTreeSet<IPv4AddressSpec>,
    dhcpv4: BTreeMap<String, DHCPv4Config>,
    bridges: BTreeMap<i64, String>,
    status: HashMap<i64, RuntimeStatus>,
}

pub type PreserveStateOnClose = Box<dyn Fn() -> bool + Send + Sync>;

/// Go `managednet.IPv4Runtime`.
pub struct IPv4Runtime {
    mu: Mutex<IPv4RuntimeState>,
    ops: Arc<dyn NetOps>,
    preserve_state_on_close: Option<PreserveStateOnClose>,
}

impl IPv4Runtime {
    /// Go `NewIPv4Runtime`; `None` ops give no runtime (Go's nil).
    pub fn new(ops: Option<Arc<dyn NetOps>>, preserve_state_on_close: Option<PreserveStateOnClose>) -> Option<IPv4Runtime> {
        let ops = ops?;
        Some(IPv4Runtime { mu: Mutex::new(IPv4RuntimeState::default()), ops, preserve_state_on_close })
    }
}

/// Go `InterfaceSpecForItem`.
pub fn interface_spec_for_item(item: &ManagedNetwork) -> InterfaceSpec {
    let item = normalize_managed_network(item);
    InterfaceSpec { name: item.bridge, mode: item.bridge_mode, bridge_mtu: item.bridge_mtu, bridge_vlan_aware: item.bridge_vlan_aware }
}

/// Go `BuildIPv4Plan`.
pub fn build_ipv4_plan(item: &ManagedNetwork, reservations: &[ManagedNetworkReservation]) -> Result<IPv4Plan> {
    let item = normalize_managed_network(item);
    if !item.enabled || !item.ipv4_enabled {
        return Err(anyhow!("ipv4 is disabled"));
    }
    if item.bridge.is_empty() {
        return Err(anyhow!("bridge is required"));
    }
    let (server_cidr, server_ip, subnet) = normalize_managed_network_ipv4_cidr(&item.ipv4_cidr)?;
    let gateway = normalize_managed_network_ipv4_gateway(&item.ipv4_gateway, server_ip)?;
    let (pool_start, pool_end) = normalize_managed_network_ipv4_pool(&item.ipv4_pool_start, &item.ipv4_pool_end, server_ip, subnet)?;
    let dns_servers = normalize_managed_network_ipv4_dns_servers(&item.ipv4_dns_servers)?;

    Ok(IPv4Plan {
        id: item.id,
        name: item.name.clone(),
        bridge_mode: item.bridge_mode.clone(),
        bridge: item.bridge.clone(),
        uplink_interface: item.uplink_interface.clone(),
        address_spec: IPv4AddressSpec { interface_name: item.bridge.clone(), cidr: server_cidr.clone() },
        dhcpv4: DHCPv4Config {
            bridge: item.bridge.clone(),
            uplink_interface: item.uplink_interface.clone(),
            server_cidr,
            server_ip: server_ip.to_string(),
            gateway: gateway.to_string(),
            pool_start: pool_start.to_string(),
            pool_end: pool_end.to_string(),
            dns_servers,
            reservations: build_managed_network_dhcpv4_reservations(reservations),
        },
        needs_forwarding: !item.uplink_interface.is_empty(),
        skip_address_management: item.skip_ipv4_address_management,
    })
}

/// Go `NormalizeIPv4CIDR`: the server address with its prefix, the server
/// address and the subnet (network address and prefix).
pub fn normalize_ipv4_cidr(value: &str) -> Result<(String, String, IpNet)> {
    let (cidr, server_ip, subnet) = normalize_managed_network_ipv4_cidr(value)?;
    Ok((cidr, server_ip.to_string(), subnet.ipnet()))
}

/// Go `NormalizeIPv4Gateway`: empty means `server_ip`, anything else must be
/// that address.
pub fn normalize_ipv4_gateway(value: &str, server_ip: &str) -> Result<String> {
    let server_ip = server_ip.trim();
    if server_ip.is_empty() {
        return Err(anyhow!("gateway is unavailable"));
    }
    let value = value.trim();
    if value.is_empty() {
        return Ok(server_ip.to_string());
    }
    let normalized = normalize_managed_network_ipv4_literal(value).map_err(|err| anyhow!("ipv4_gateway {err:#}"))?.to_string();
    if normalized != server_ip {
        return Err(anyhow!("ipv4_gateway must match the host address in ipv4_cidr"));
    }
    Ok(normalized)
}

/// Go `NormalizeIPv4Literal`.
pub fn normalize_ipv4_literal(value: &str) -> Result<String> {
    normalize_managed_network_ipv4_literal(value).map(|ip| ip.to_string())
}

/// Go `IsReservedIPv4Host(ip, subnet.IP, subnet.Mask)`: whether `ip` is the
/// network or broadcast address of the IPv4 `subnet` (anything that is not
/// IPv4 counts as reserved).
pub fn is_reserved_ipv4_host(ip: Option<&IpAddr>, subnet: &IpNet) -> bool {
    let (Some(ip4), IpAddr::V4(network)) = (ip.and_then(goip::to4), subnet.ip) else {
        return true;
    };
    Subnet { network: u32::from(network), prefix_len: subnet.prefix_len }.is_reserved_host(ip4)
}

fn error_status(detail: &str) -> RuntimeStatus {
    RuntimeStatus { runtime_status: "error".to_string(), runtime_detail: detail.trim().to_string(), dhcpv4_reply_count: 0 }
}

fn waiting_status(detail: &str) -> RuntimeStatus {
    RuntimeStatus { runtime_status: "draining".to_string(), runtime_detail: detail.to_string(), dhcpv4_reply_count: 0 }
}

impl Runtime for IPv4Runtime {
    /// Go `(*IPv4Runtime).Reconcile`. Go walks its maps in random order; the
    /// order here is sorted by key, which only fixes the order of the joined
    /// error text.
    fn reconcile(&self, items: &[ManagedNetwork], reservations: &[ManagedNetworkReservation]) -> Result<()> {
        let mut state = self.mu.lock().unwrap_or_else(|e| e.into_inner());

        let mut desired_addresses: BTreeSet<IPv4AddressSpec> = BTreeSet::new();
        let mut address_apply_failed: BTreeSet<String> = BTreeSet::new();
        let mut desired_dhcpv4: BTreeMap<String, DHCPv4Config> = BTreeMap::new();
        let mut desired_bridges: BTreeMap<i64, String> = BTreeMap::new();
        let mut desired_forwarding: BTreeSet<String> = BTreeSet::new();
        let mut desired_interfaces: BTreeMap<String, InterfaceSpec> = BTreeMap::new();
        let mut plans_by_bridge: BTreeMap<String, IPv4Plan> = BTreeMap::new();
        let mut reservations_by_network: HashMap<i64, Vec<ManagedNetworkReservation>> = HashMap::new();
        let mut desired_status: HashMap<i64, RuntimeStatus> = HashMap::new();
        let mut errs: Vec<String> = Vec::new();

        let mark_bridge_error = |desired_status: &mut HashMap<i64, RuntimeStatus>, plans_by_bridge: &BTreeMap<String, IPv4Plan>, bridge: &str, detail: &str| {
            if let Some(plan) = plans_by_bridge.get(bridge) {
                desired_status.insert(plan.id, error_status(detail));
            }
        };
        let mark_plan_error = |desired_status: &mut HashMap<i64, RuntimeStatus>, id: i64, detail: &str| {
            if id == 0 {
                return;
            }
            desired_status.insert(id, error_status(detail));
        };

        for item in reservations {
            if item.managed_network_id == 0 {
                continue;
            }
            reservations_by_network.entry(item.managed_network_id).or_default().push(item.clone());
        }

        let mut networks = items.to_vec();
        networks.sort_by_key(|n| n.id);
        for item in networks {
            let item = normalize_managed_network(&item);
            if !item.enabled {
                continue;
            }
            if !item.bridge.is_empty() {
                desired_interfaces.insert(item.bridge.clone(), interface_spec_for_item(&item));
            }
            if !item.ipv4_enabled {
                continue;
            }
            desired_status.insert(item.id, waiting_status("waiting for dhcpv4 runtime apply"));
            let plan = match build_ipv4_plan(&item, reservations_by_network.get(&item.id).map(Vec::as_slice).unwrap_or(&[])) {
                Ok(plan) => plan,
                Err(err) => {
                    errs.push(format!("managed network #{} ({}): {err:#}", item.id, item.name));
                    desired_status.insert(item.id, RuntimeStatus { runtime_status: "error".to_string(), runtime_detail: format!("{err:#}"), dhcpv4_reply_count: 0 });
                    continue;
                }
            };
            if let Some(existing) = plans_by_bridge.get(&plan.bridge) {
                errs.push(format!(
                    "managed network #{} ({}): bridge {} conflicts with managed network #{} ({})",
                    plan.id, plan.name, plan.bridge, existing.id, existing.name
                ));
                desired_status.insert(
                    item.id,
                    RuntimeStatus {
                        runtime_status: "error".to_string(),
                        runtime_detail: format!("bridge {} conflicts with managed network #{} ({})", plan.bridge, existing.id, existing.name),
                        dhcpv4_reply_count: 0,
                    },
                );
                continue;
            }
            desired_bridges.insert(plan.id, plan.bridge.clone());
            desired_interfaces.insert(plan.bridge.clone(), interface_spec_for_item(&item));
            if !plan.skip_address_management {
                desired_addresses.insert(plan.address_spec.clone());
            }
            desired_dhcpv4.insert(plan.bridge.clone(), plan.dhcpv4.clone());
            if plan.needs_forwarding {
                desired_forwarding.insert(plan.bridge.clone());
                let uplink = plan.uplink_interface.trim();
                if !uplink.is_empty() {
                    desired_forwarding.insert(uplink.to_string());
                }
            }
            plans_by_bridge.insert(plan.bridge.clone(), plan);
        }

        for (name, spec) in &desired_interfaces {
            if let Err(err) = self.ops.ensure_managed_network_interface(spec) {
                let msg = format!("ensure managed interface {name}: {err:#}");
                errs.push(msg.clone());
                desired_addresses.retain(|address| &address.interface_name != name);
                address_apply_failed.insert(name.clone());
                desired_dhcpv4.remove(name);
                desired_forwarding.remove(name);
                mark_bridge_error(&mut desired_status, &plans_by_bridge, name, &msg);
            }
        }

        if !desired_forwarding.is_empty() {
            if let Err(err) = self.ops.ensure_ipv4_forwarding_enabled() {
                let msg = format!("enable ipv4 forwarding: {err:#}");
                errs.push(msg.clone());
                // Go markAllPlanErrors: every status not already an error.
                let detail = msg.trim().to_string();
                if !detail.is_empty() {
                    let ids: Vec<i64> = desired_status.iter().filter(|(_, s)| s.runtime_status != "error").map(|(id, _)| *id).collect();
                    for id in ids {
                        mark_plan_error(&mut desired_status, id, &detail);
                    }
                }
            }
            for name in &desired_forwarding {
                if let Err(err) = self.ops.ensure_ipv4_forwarding_enabled_on_interface(name) {
                    let msg = format!("enable ipv4 forwarding on {name}: {err:#}");
                    errs.push(msg.clone());
                    for plan in plans_by_bridge.values() {
                        if &plan.bridge == name || plan.uplink_interface.trim() == name {
                            mark_plan_error(&mut desired_status, plan.id, &msg);
                        }
                    }
                }
            }
        }

        for spec in &desired_addresses {
            if let Err(err) = self.ops.ensure_managed_network_ipv4_address(spec) {
                let msg = format!("configure ipv4 address on {}: {err:#}", spec.interface_name);
                errs.push(msg.clone());
                mark_bridge_error(&mut desired_status, &plans_by_bridge, &spec.interface_name, &msg);
                address_apply_failed.insert(spec.interface_name.clone());
            }
        }
        let gateway_of = |plan: &IPv4Plan| plan.address_spec.cidr.split('/').next()?.parse::<Ipv4Addr>().ok();
        let gateways = plans_by_bridge.iter().filter_map(|(bridge, plan)| Some((bridge.clone(), gateway_of(plan)?))).collect();
        if let Err(err) = self.ops.set_managed_network_gateways(&gateways) {
            errs.push(format!("guests' firewall bridges: {err:#}"));
        }
        for (bridge, config) in &desired_dhcpv4 {
            if let Err(err) = self.ops.ensure_managed_network_dhcpv4(config) {
                let msg = format!("serve dhcpv4 on {bridge}: {err:#}");
                errs.push(msg.clone());
                mark_bridge_error(&mut desired_status, &plans_by_bridge, bridge, &msg);
            }
        }

        let states = self.ops.snapshot_managed_network_dhcpv4_states();
        if !states.is_empty() {
            for (bridge, plan) in &plans_by_bridge {
                if desired_status.get(&plan.id).is_some_and(|s| s.runtime_status == "error") {
                    continue;
                }
                match states.get(bridge) {
                    None => {
                        desired_status.insert(plan.id, waiting_status("waiting for dhcpv4 listener"));
                    }
                    Some(state) => {
                        desired_status.insert(
                            plan.id,
                            RuntimeStatus { runtime_status: state.status.clone(), runtime_detail: state.detail.clone(), dhcpv4_reply_count: state.reply_count },
                        );
                    }
                }
            }
        } else {
            for plan in plans_by_bridge.values() {
                if desired_status.get(&plan.id).is_some_and(|s| s.runtime_status == "error") {
                    continue;
                }
                desired_status.insert(plan.id, waiting_status("waiting for dhcpv4 listener"));
            }
        }

        for (bridge, config) in &state.dhcpv4 {
            if desired_dhcpv4.contains_key(bridge) {
                continue;
            }
            if let Err(err) = self.ops.delete_managed_network_dhcpv4(&config.bridge) {
                errs.push(format!("remove dhcpv4 on {bridge}: {err:#}"));
                desired_dhcpv4.insert(bridge.clone(), config.clone());
            }
        }
        for spec in &state.addresses {
            if desired_addresses.contains(spec) {
                continue;
            }
            if address_apply_failed.contains(&spec.interface_name) {
                desired_addresses.insert(spec.clone());
                continue;
            }
            if let Err(err) = self.ops.delete_managed_network_ipv4_address(spec) {
                errs.push(format!("remove ipv4 address on {}: {err:#}", spec.interface_name));
                desired_addresses.insert(spec.clone());
            }
        }

        state.addresses = desired_addresses;
        state.dhcpv4 = desired_dhcpv4;
        state.bridges = desired_bridges;
        state.status = desired_status;
        if errs.is_empty() {
            return Ok(());
        }
        Err(anyhow!("{}", errs.join("; ")))
    }

    /// Go `(*IPv4Runtime).SnapshotStatus`: the last reconcile's statuses with
    /// the live DHCPv4 state of every planned bridge.
    fn snapshot_status(&self) -> HashMap<i64, RuntimeStatus> {
        let (mut out, bridges) = {
            let state = self.mu.lock().unwrap_or_else(|e| e.into_inner());
            if state.status.is_empty() {
                return HashMap::new();
            }
            (state.status.clone(), state.bridges.clone())
        };
        if bridges.is_empty() {
            return out;
        }
        let states = self.ops.snapshot_managed_network_dhcpv4_states();
        for (id, bridge) in bridges {
            let status = out.get(&id).cloned().unwrap_or_default();
            if status.runtime_status == "error" {
                continue;
            }
            match states.get(&bridge) {
                None => {
                    out.insert(id, waiting_status("waiting for dhcpv4 listener"));
                }
                Some(state) => {
                    out.insert(id, RuntimeStatus { runtime_status: state.status.clone(), runtime_detail: state.detail.clone(), dhcpv4_reply_count: state.reply_count });
                }
            }
        }
        out
    }

    /// Go `(*IPv4Runtime).Close`: stops every DHCPv4 server (in parallel) and
    /// removes the gateway addresses unless the state is preserved for a hot
    /// restart.
    fn close(&self) -> Result<()> {
        let (dhcpv4, addresses, preserve_addresses) = {
            let mut state = self.mu.lock().unwrap_or_else(|e| e.into_inner());
            let preserve_addresses = self.preserve_state_on_close.as_ref().map(|f| f()).unwrap_or(false);
            let dhcpv4: Vec<DHCPv4Config> = state.dhcpv4.values().cloned().collect();
            let addresses: Vec<IPv4AddressSpec> = if preserve_addresses { Vec::new() } else { state.addresses.iter().cloned().collect() };
            *state = IPv4RuntimeState::default();
            (dhcpv4, addresses, preserve_addresses)
        };

        let mut errs = close_dhcpv4_configs(&self.ops, &dhcpv4);
        if !preserve_addresses {
            for spec in &addresses {
                if let Err(err) = self.ops.delete_managed_network_ipv4_address(spec) {
                    errs.push(format!("remove ipv4 address on {}: {err:#}", spec.interface_name));
                }
            }
        }
        if errs.is_empty() {
            return Ok(());
        }
        errs.sort();
        Err(anyhow!("{}", errs.join("; ")))
    }

    fn dhcpv4_leases(&self) -> Vec<DHCPv4LeaseRecord> {
        self.ops.snapshot_managed_network_dhcpv4_leases()
    }

    fn restore_dhcpv4_leases(&self, records: Vec<DHCPv4LeaseRecord>) {
        self.ops.restore_managed_network_dhcpv4_leases(records);
    }

    fn dhcpv4_configs(&self) -> Vec<DHCPv4Config> {
        self.mu.lock().unwrap_or_else(|e| e.into_inner()).dhcpv4.values().cloned().collect()
    }
}

fn build_managed_network_dhcpv4_reservations(items: &[ManagedNetworkReservation]) -> Vec<DHCPv4Reservation> {
    let mut out: Vec<DHCPv4Reservation> = items
        .iter()
        .filter_map(|item| {
            let mac_address = item.mac_address.trim();
            let ipv4_address = item.ipv4_address.trim();
            if mac_address.is_empty() || ipv4_address.is_empty() {
                return None;
            }
            Some(DHCPv4Reservation { mac_address: mac_address.to_string(), ipv4_address: ipv4_address.to_string(), remark: item.remark.trim().to_string() })
        })
        .collect();
    out.sort_by(|a, b| a.ipv4_address.cmp(&b.ipv4_address).then_with(|| a.mac_address.cmp(&b.mac_address)));
    out
}

/// Split on `, ; \n \r \t` and space, IPv4 only, deduplicated, at most 8,
/// in the order given: clients ask the first server first, so the order is
/// the caller's to choose (the Go daemon sorted them as strings).
pub(crate) fn normalize_managed_network_ipv4_dns_servers(value: &str) -> Result<Vec<String>> {
    let value = value.trim();
    if value.is_empty() {
        return Ok(Vec::new());
    }
    let fields = value.split([',', ';', '\n', '\r', '\t', ' ']).filter(|f| !f.is_empty());
    let mut out: Vec<String> = Vec::new();
    let mut seen = BTreeSet::new();
    for field in fields {
        let field = field.trim();
        if field.is_empty() {
            continue;
        }
        let normalized = normalize_managed_network_ipv4_literal(field).map_err(|err| anyhow!("ipv4_dns_servers {err:#}"))?.to_string();
        if !seen.insert(normalized.clone()) {
            continue;
        }
        out.push(normalized);
        if out.len() > MANAGED_NETWORK_MAX_IPV4_DNS_SERVERS {
            return Err(anyhow!("ipv4_dns_servers cannot contain more than {} addresses", MANAGED_NETWORK_MAX_IPV4_DNS_SERVERS));
        }
    }
    Ok(out)
}

/// Go `closeDHCPv4Configs`: one goroutine per server.
fn close_dhcpv4_configs(ops: &Arc<dyn NetOps>, configs: &[DHCPv4Config]) -> Vec<String> {
    if configs.is_empty() {
        return Vec::new();
    }
    std::thread::scope(|scope| {
        let handles: Vec<_> = configs
            .iter()
            .map(|config| {
                let ops = Arc::clone(ops);
                scope.spawn(move || ops.delete_managed_network_dhcpv4(&config.bridge).err().map(|err| format!("remove dhcpv4 on {}: {err:#}", config.bridge)))
            })
            .collect();
        handles.into_iter().filter_map(|h| h.join().ok().flatten()).collect()
    })
}

#[cfg(test)]
#[path = "runtime_tests.rs"]
mod tests;
