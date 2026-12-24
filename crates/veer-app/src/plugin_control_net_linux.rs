//! Port of internal/app/plugin_control_net_linux.go: the net admin of the
//! host (`linuxPluginControlNetAdmin`) on the veer-sys netlink layer, which
//! sends the requests vishvananda/netlink sent. Every operation runs in the
//! calling thread's network namespace; the scoped admin
//! (plugin_control_net_scope.rs) moves it into another one through
//! [`LinuxPluginControlNetAdmin::run_in_namespace`].

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::sync::Arc;

use anyhow::{anyhow, Context, Result};
use veer_gocompat::fmt::quote;
use veer_gocompat::json::GoSlice;
use veer_sys::goip::{self, IpNet};
use veer_sys::netlink::{self, Errno, Link, LinkAttrs, LinkKind, MacvlanMode, Ndmsg, Neigh, NexthopInfo, Route, Rule};
use veer_sys::nlretry;

use crate::config::go_trim_space;
use crate::model::{
    PluginControlNetAddrRequest, PluginControlNetNeighRequest, PluginControlNetNeighState, PluginControlNetRouteNexthopState,
    PluginControlNetRouteRequest, PluginControlNetRouteState, PluginControlNetRuleRequest, PluginControlNetRuleState,
};
use crate::plugin_control_net::pending::{plugin_control_net_route_request_for_state, validate_plugin_control_route_request};
use crate::plugin_control_netns::PluginControlNetworkProvider;
use crate::plugin_control_net::{
    is_allowed_plugin_control_offload_feature, normalize_plugin_control_unicast_mac, PluginControlNetAdmin, PluginControlNetBridgeRequest,
    PluginControlNetDummyRequest, PluginControlNetDummyResult, PluginControlNetFDBInfo, PluginControlNetGSORequest, PluginControlNetLinkInfo,
    PluginControlNetLinkStatistics, PluginControlNetMacvlanRequest, PluginControlNetMacvlanResult, PluginControlNetMasterRequest,
    PluginControlNetNeighborInfo, PluginControlNetOffloadRequest, PluginControlNetReadAdmin, PluginControlNetReadRequest, PluginControlNetVLANRequest,
    PluginControlNetVLANResult, PluginControlNetVRFRequest, PluginControlNetVRFResult, PluginControlNetVethRequest, PluginControlNetVethResult,
};
use crate::plugin_control_net_offloads_linux::open_plugin_offload_device;
use crate::plugin_control_net_scope::PluginControlNetNamespaceRunner;

const IFNAMSIZ: usize = 16;
const NUD_INCOMPLETE: i32 = 0x01;
const NUD_REACHABLE: i32 = 0x02;
const NUD_STALE: i32 = 0x04;
const NUD_DELAY: i32 = 0x08;
const NUD_PROBE: i32 = 0x10;
const NUD_FAILED: i32 = 0x20;
const NUD_NOARP: i32 = 0x40;
const NUD_PERMANENT: i32 = 0x80;
const RT_TABLE_MAIN: i64 = 254;

/// Go `pluginControlNetEthernetAttrs`: supply the address in RTM_NEWLINK,
/// before udev can apply its persistent-MAC policy. A kernel-generated
/// random address can otherwise change after the ownership lease and
/// protocol maps have already recorded it.
pub fn plugin_control_net_ethernet_attrs(name: &str) -> Result<LinkAttrs> {
    let mut attrs = LinkAttrs::new();
    attrs.name = name.to_string();
    let mut mac = [0u8; 6];
    getrandom::fill(&mut mac).map_err(|err| anyhow!("generate link address: {err}"))?;
    mac[0] = (mac[0] | 2) & 0xfe;
    attrs.hardware_addr = Some(mac.to_vec());
    Ok(attrs)
}

/// Go `newPluginControlNetAdmin`: the admin with its namespace and TUN/TAP
/// provider.
pub fn new_plugin_control_net_admin() -> Arc<dyn PluginControlNetAdmin> {
    Arc::new(LinuxPluginControlNetAdmin::new())
}

/// Go `linuxPluginControlNetAdmin`: the net operations, and the namespace
/// and TUN/TAP provider (`linuxPluginNetworkProvider`,
/// plugin_control_netns_linux.rs) when it has one (a zero admin, as Go's
/// zero struct, has none).
#[derive(Debug, Default)]
pub struct LinuxPluginControlNetAdmin {
    pub provider: Option<Arc<crate::plugin_control_netns_linux::LinuxPluginNetworkProvider>>,
}

impl LinuxPluginControlNetAdmin {
    /// Go `&linuxPluginControlNetAdmin{provider: newLinuxPluginNetworkProvider()}`.
    pub fn new() -> LinuxPluginControlNetAdmin {
        LinuxPluginControlNetAdmin { provider: Some(Arc::new(crate::plugin_control_netns_linux::LinuxPluginNetworkProvider::new())) }
    }
}

impl PluginControlNetNamespaceRunner for LinuxPluginControlNetAdmin {
    /// Go `RunInNamespace`.
    fn run_in_namespace(&self, name: &str, f: &mut (dyn FnMut() -> Result<()> + Send)) -> Result<()> {
        let name = crate::plugin_control_netns::validate_plugin_control_namespace_name(name, false)?;
        crate::plugin_control_netns_linux::linux_plugin_run_in_namespace(&name, f)
    }
}

fn errno_error(code: i32) -> anyhow::Error {
    anyhow::Error::new(Errno(code))
}

fn errno_of_io(err: rustix::io::Errno) -> anyhow::Error {
    errno_error(err.raw_os_error())
}

/// Go `pluginControlNetLinkByName`: SIOCGIFINDEX, then the link by index.
pub fn plugin_control_net_link_by_name(name: &str) -> Result<Link> {
    // Go unix.NewIfreq: the name and its NUL must fit IFNAMSIZ.
    if name.len() >= IFNAMSIZ {
        return Err(errno_error(libc_einval())).context(format!("resolve link {}", quote(name)));
    }
    let socket = rustix::net::socket_with(rustix::net::AddressFamily::INET, rustix::net::SocketType::DGRAM, rustix::net::SocketFlags::CLOEXEC, None)
        .map_err(errno_of_io)
        .with_context(|| format!("resolve link {}", quote(name)))?;
    let index = match rustix::net::netdevice::name_to_index(&socket, name) {
        Ok(index) => index,
        Err(err) if err == rustix::io::Errno::NODEV || err == rustix::io::Errno::NXIO => return Err(anyhow!("link not found: {name}")),
        Err(err) => return Err(errno_of_io(err)).context(format!("resolve link {} index", quote(name))),
    };
    plugin_control_net_link_by_index(index as i32)
}

fn libc_einval() -> i32 {
    rustix::io::Errno::INVAL.raw_os_error()
}

/// Go `pluginControlNetLinkByIndex`.
pub fn plugin_control_net_link_by_index(index: i32) -> Result<Link> {
    plugin_control_net_retry_link_lookup(|| netlink::link_by_index(index))
}

/// Go `pluginControlNetRetryLinkLookup`.
pub fn plugin_control_net_retry_link_lookup(lookup: impl FnMut() -> Result<Link>) -> Result<Link> {
    plugin_control_net_retry_dump(lookup)
}

/// Go `pluginControlNetRetryDump`: dumps again when the kernel flags a dump
/// as interrupted; see nlretry.
pub fn plugin_control_net_retry_dump<T>(operation: impl FnMut() -> Result<T>) -> Result<T> {
    nlretry::do_retry(operation)
}

fn mtu_differs(link: &Link, mtu: i64) -> bool {
    link.attrs.mtu as i64 != mtu
}

fn is_up(link: &Link) -> bool {
    link.attrs.flags & netlink::link::FLAG_UP != 0
}

impl LinuxPluginControlNetAdmin {
    /// Go `linkEnsureSingle`: a dummy or (`veerwan`) a helper WAN link.
    pub fn link_ensure_single(&self, req: &PluginControlNetDummyRequest, kind: &str) -> Result<PluginControlNetDummyResult> {
        let name = go_trim_space(&req.name).to_string();
        if name.is_empty() {
            return Err(anyhow!("name is required"));
        }
        let mut created = false;
        let mut link = plugin_control_net_link_by_name(&name);
        if matches!(&link, Err(err) if plugin_control_net_link_not_found(err)) {
            let mut attrs = plugin_control_net_ethernet_attrs(&name)?;
            if req.mtu > 0 {
                attrs.mtu = req.mtu as i32;
            }
            let link_kind = if kind == "veerwan" { LinkKind::Generic(kind.to_string()) } else { LinkKind::Dummy };
            netlink::link_add(&mut Link::new(attrs, link_kind)).with_context(|| format!("create {kind} {name}"))?;
            created = true;
            link = plugin_control_net_link_by_name(&name);
        }
        let link = link.with_context(|| format!("resolve {kind} {}", quote(&name)))?;
        let cleanup_created = |cause: anyhow::Error| -> Result<PluginControlNetDummyResult> {
            if created {
                let _ = netlink::link_del(&link);
            }
            Err(cause)
        };
        if link.link_type() != kind {
            return cleanup_created(anyhow!("existing link {} is {}, want {kind}", quote(&name), link.link_type()));
        }
        if req.mtu > 0 && mtu_differs(&link, req.mtu) {
            if let Err(err) = netlink::link_set_mtu(&link, req.mtu as i32) {
                return cleanup_created(err.context(format!("set {kind} mtu")));
            }
        }
        if req.up && !is_up(&link) {
            if let Err(err) = netlink::link_set_up(&link) {
                return cleanup_created(err.context(format!("set {kind} up")));
            }
        }
        match self.link_get(&name) {
            Ok(info) => Ok(PluginControlNetDummyResult { link: info, created }),
            Err(err) => cleanup_created(err),
        }
    }
}

/// Go `pluginControlNetValidateVethPeers`.
fn plugin_control_net_validate_veth_peers(host: &Link, peer: &Link) -> Result<()> {
    let host_peer_index = netlink::veth_peer_index(host).with_context(|| format!("verify veth peer for {}", quote(&host.attrs.name)))?;
    let peer_peer_index = netlink::veth_peer_index(peer).with_context(|| format!("verify veth peer for {}", quote(&peer.attrs.name)))?;
    if host_peer_index != peer.attrs.index || peer_peer_index != host.attrs.index {
        return Err(anyhow!("existing veth links {} and {} are not a pair", quote(&host.attrs.name), quote(&peer.attrs.name)));
    }
    Ok(())
}

/// Go `pluginControlNetMacvlanMode`.
pub fn plugin_control_net_macvlan_mode(value: &str) -> Result<MacvlanMode> {
    match go_trim_space(&veer_gocompat::strings::to_lower(value)) {
        "" | "bridge" => Ok(MacvlanMode::Bridge),
        "private" => Ok(MacvlanMode::Private),
        "vepa" => Ok(MacvlanMode::Vepa),
        "passthru" => Ok(MacvlanMode::Passthru),
        _ => Err(anyhow!("unsupported macvlan mode {}", quote(value))),
    }
}

/// Go `pluginControlNetMacvlanModeName`.
pub fn plugin_control_net_macvlan_mode_name(mode: MacvlanMode) -> String {
    match mode {
        MacvlanMode::Bridge => "bridge".into(),
        MacvlanMode::Private => "private".into(),
        MacvlanMode::Vepa => "vepa".into(),
        MacvlanMode::Passthru => "passthru".into(),
        other => format!("unknown({})", other as i32),
    }
}

impl PluginControlNetReadAdmin for LinuxPluginControlNetAdmin {
    /// Go `NeighList`.
    fn neigh_list(&self, req: &PluginControlNetReadRequest) -> Result<Vec<PluginControlNetNeighborInfo>> {
        let link = plugin_control_net_link_by_name(go_trim_space(&req.interface))?;
        let family = match req.family.as_str() {
            "ipv4" => netlink::AF_INET,
            "ipv6" => netlink::AF_INET6,
            _ => netlink::AF_UNSPEC,
        };
        let neighbors = plugin_control_net_retry_dump(|| netlink::neigh_list(link.attrs.index, family))?;
        let mut out = Vec::with_capacity(neighbors.len());
        for neighbor in neighbors {
            let Some(ip) = neighbor.ip else { continue };
            let Ok(family_name) = plugin_control_net_address_family_name(neighbor.family) else { continue };
            out.push(PluginControlNetNeighborInfo {
                interface: req.interface.clone(),
                ip: goip::ip_string(&ip),
                mac: hardware_addr_text(&neighbor.hardware_addr),
                family: family_name,
                state: plugin_control_net_readable_neigh_state_name(neighbor.state),
                vlan: neighbor.vlan as i64,
                flags: neighbor.flags as i64,
                flags_ext: neighbor.flags_ext as i64,
                r#type: neighbor.ty as i64,
                ..Default::default()
            });
        }
        out.sort_by(|left, right| left.family.cmp(&right.family).then_with(|| left.ip.cmp(&right.ip)));
        Ok(out)
    }

    /// Go `BridgeFDBList`.
    fn bridge_fdb_list(&self, req: &PluginControlNetReadRequest) -> Result<Vec<PluginControlNetFDBInfo>> {
        let target = plugin_control_net_link_by_name(go_trim_space(&req.interface))?;
        let links = plugin_control_net_retry_dump(netlink::link_list)?;
        let link_by_index: HashMap<i32, &Link> = links.iter().map(|link| (link.attrs.index, link)).collect();
        let entries = plugin_control_net_retry_dump(|| netlink::neigh_list_execute(Ndmsg { family: netlink::AF_BRIDGE as u8, ..Default::default() }))?;
        let target_index = target.attrs.index;
        let target_is_bridge = veer_gocompat::strings::equal_fold(go_trim_space(&target.link_type()), "bridge");
        let mut out = Vec::new();
        for entry in entries {
            let Some(entry_link) = link_by_index.get(&entry.link_index) else { continue };
            let mut master_index = entry.master_index;
            if master_index <= 0 {
                master_index = entry_link.attrs.master_index;
            }
            if target_is_bridge {
                if master_index != target_index && entry.link_index != target_index {
                    continue;
                }
            } else if entry.link_index != target_index {
                continue;
            }
            let bridge = link_by_index.get(&master_index).map(|master| go_trim_space(&master.attrs.name).to_string()).unwrap_or_default();
            out.push(PluginControlNetFDBInfo {
                interface: go_trim_space(&entry_link.attrs.name).to_string(),
                bridge,
                mac: hardware_addr_text(&entry.hardware_addr),
                state: plugin_control_net_readable_neigh_state_name(entry.state),
                vlan: entry.vlan as i64,
                flags: entry.flags as i64,
                flags_ext: entry.flags_ext as i64,
                r#type: entry.ty as i64,
                ..Default::default()
            });
        }
        out.sort_by(|left, right| left.interface.cmp(&right.interface).then(left.vlan.cmp(&right.vlan)).then_with(|| left.mac.cmp(&right.mac)));
        Ok(out)
    }
}

impl PluginControlNetAdmin for LinuxPluginControlNetAdmin {
    fn link_get(&self, name: &str) -> Result<PluginControlNetLinkInfo> {
        let link = plugin_control_net_link_by_name(go_trim_space(name))?;
        plugin_control_net_link_info_from_link(&link)
    }

    fn link_lookup(&self, name: &str) -> Result<(PluginControlNetLinkInfo, bool)> {
        match plugin_control_net_link_by_name(go_trim_space(name)) {
            Err(err) if plugin_control_net_link_not_found(&err) => Ok((PluginControlNetLinkInfo::default(), false)),
            Err(err) => Err(err),
            Ok(link) => plugin_control_net_link_info_from_link(&link).map(|info| (info, true)),
        }
    }

    fn link_list(&self) -> Result<Vec<PluginControlNetLinkInfo>> {
        let links = plugin_control_net_retry_dump(netlink::link_list)?;
        let addrs = nlretry::addrs_by_link_index(netlink::AF_UNSPEC)?;
        let names: HashMap<i32, String> = links.iter().map(|link| (link.attrs.index, link.attrs.name.clone())).collect();
        let link_name = |index: i32| names.get(&index).cloned().unwrap_or_else(|| plugin_control_net_link_name_by_index(index));
        Ok(links
            .iter()
            .map(|link| plugin_control_net_link_info_with(link, addrs.get(&link.attrs.index).map(Vec::as_slice).unwrap_or(&[]), &link_name))
            .collect())
    }

    fn link_ensure_veth(&self, req: &PluginControlNetVethRequest) -> Result<PluginControlNetVethResult> {
        let host_name = go_trim_space(&req.host).to_string();
        let peer_name = go_trim_space(&req.peer).to_string();
        if host_name.is_empty() || peer_name.is_empty() {
            return Err(anyhow!("host and peer are required"));
        }
        let host = plugin_control_net_link_by_name(&host_name);
        let peer = plugin_control_net_link_by_name(&peer_name);
        let mut created = false;
        let cleanup_created = |created: bool, cause: anyhow::Error| -> Result<PluginControlNetVethResult> {
            if created {
                if let Ok(link) = plugin_control_net_link_by_name(&host_name) {
                    let _ = netlink::link_del(&link);
                }
            }
            Err(cause)
        };
        let host_missing = matches!(&host, Err(err) if plugin_control_net_link_not_found(err));
        let peer_missing = matches!(&peer, Err(err) if plugin_control_net_link_not_found(err));
        let (host, peer) = match (host, peer) {
            (Err(err), _) if !host_missing => return Err(err.context(format!("resolve host link {}", quote(&host_name)))),
            (_, Err(err)) if !peer_missing => return Err(err.context(format!("resolve peer link {}", quote(&peer_name)))),
            (host, peer) => (host.ok(), peer.ok()),
        };
        if host_missing != peer_missing {
            return Err(anyhow!("veth pair is partially present: host_exists={} peer_exists={}", !host_missing, !peer_missing));
        }
        let (host, peer) = if host_missing && peer_missing {
            let mut attrs = plugin_control_net_ethernet_attrs(&host_name)?;
            let peer_attrs = plugin_control_net_ethernet_attrs(&peer_name)?;
            if req.mtu > 0 {
                attrs.mtu = req.mtu as i32;
            }
            let veth = netlink::Veth { peer_name: peer_name.clone(), peer_hardware_addr: peer_attrs.hardware_addr, ..Default::default() };
            netlink::link_add(&mut Link::new(attrs, LinkKind::Veth(veth))).with_context(|| format!("create veth {host_name}<->{peer_name}"))?;
            created = true;
            let host = match plugin_control_net_link_by_name(&host_name) {
                Ok(host) => host,
                Err(err) => return cleanup_created(created, err.context(format!("resolve created host link {}", quote(&host_name)))),
            };
            let peer = match plugin_control_net_link_by_name(&peer_name) {
                Ok(peer) => peer,
                Err(err) => return cleanup_created(created, err.context(format!("resolve created peer link {}", quote(&peer_name)))),
            };
            (host, peer)
        } else {
            let (host, peer) = (host.expect("present"), peer.expect("present"));
            if host.link_type() != "veth" || peer.link_type() != "veth" {
                return Err(anyhow!("existing links must both be veth devices"));
            }
            plugin_control_net_validate_veth_peers(&host, &peer)?;
            (host, peer)
        };
        if req.mtu > 0 {
            if mtu_differs(&host, req.mtu) {
                if let Err(err) = netlink::link_set_mtu(&host, req.mtu as i32) {
                    return cleanup_created(created, err.context("set host mtu"));
                }
            }
            if mtu_differs(&peer, req.mtu) {
                if let Err(err) = netlink::link_set_mtu(&peer, req.mtu as i32) {
                    return cleanup_created(created, err.context("set peer mtu"));
                }
            }
        }
        if req.up {
            if !is_up(&host) {
                if let Err(err) = netlink::link_set_up(&host) {
                    return cleanup_created(created, err.context("set host up"));
                }
            }
            if !is_up(&peer) {
                if let Err(err) = netlink::link_set_up(&peer) {
                    return cleanup_created(created, err.context("set peer up"));
                }
            }
        }
        let mut host_info = self.link_get(&host_name)?;
        let mut peer_info = self.link_get(&peer_name)?;
        host_info.peer_name = peer_info.name.clone();
        host_info.peer_if_index = peer_info.if_index;
        peer_info.peer_name = host_info.name.clone();
        peer_info.peer_if_index = host_info.if_index;
        Ok(PluginControlNetVethResult { host: host_info, peer: peer_info, created })
    }

    fn link_ensure_dummy(&self, req: &PluginControlNetDummyRequest) -> Result<PluginControlNetDummyResult> {
        self.link_ensure_single(req, "dummy")
    }

    fn link_ensure_helper_wan(&self, req: &PluginControlNetDummyRequest) -> Result<PluginControlNetDummyResult> {
        self.link_ensure_single(req, "veerwan")
    }

    fn link_ensure_macvlan(&self, req: &PluginControlNetMacvlanRequest) -> Result<PluginControlNetMacvlanResult> {
        let name = go_trim_space(&req.name).to_string();
        let parent_name = go_trim_space(&req.parent).to_string();
        if name.is_empty() || parent_name.is_empty() {
            return Err(anyhow!("name and parent are required"));
        }
        let parent = plugin_control_net_link_by_name(&parent_name).with_context(|| format!("resolve parent link {}", quote(&parent_name)))?;
        let mode = plugin_control_net_macvlan_mode(&req.mode)?;
        let mut hardware_addr: Option<Vec<u8>> = None;
        if !go_trim_space(&req.mac).is_empty() {
            let normalized = normalize_plugin_control_unicast_mac(&req.mac)?;
            hardware_addr = goip::parse_mac(&normalized);
        }
        let mut created = false;
        let mut link = plugin_control_net_link_by_name(&name);
        if matches!(&link, Err(err) if plugin_control_net_link_not_found(err)) {
            let mut attrs = LinkAttrs::new();
            attrs.name = name.clone();
            attrs.parent_index = parent.attrs.index;
            if req.mtu > 0 {
                attrs.mtu = req.mtu as i32;
            }
            if hardware_addr.as_ref().is_some_and(|addr| !addr.is_empty()) {
                attrs.hardware_addr = hardware_addr.clone();
            }
            let macvlan = netlink::Macvlan { mode, ..Default::default() };
            netlink::link_add(&mut Link::new(attrs, LinkKind::Macvlan(macvlan))).with_context(|| format!("create macvlan {name} on {parent_name}"))?;
            created = true;
            link = plugin_control_net_link_by_name(&name);
        }
        let link = link.with_context(|| format!("resolve macvlan {}", quote(&name)))?;
        let cleanup_created = |cause: anyhow::Error| -> Result<PluginControlNetMacvlanResult> {
            if created {
                let _ = netlink::link_del(&link);
            }
            Err(cause)
        };
        let current_mode = match &link.kind {
            LinkKind::Macvlan(macvlan) if link.link_type() == "macvlan" => macvlan.mode,
            _ => return cleanup_created(anyhow!("existing link {} is {}, want macvlan", quote(&name), link.link_type())),
        };
        if link.attrs.parent_index != parent.attrs.index {
            return cleanup_created(anyhow!(
                "existing macvlan {} parent is {}, want {}",
                quote(&name),
                quote(&plugin_control_net_link_name_by_index(link.attrs.parent_index)),
                quote(&parent_name)
            ));
        }
        if current_mode != mode {
            return cleanup_created(anyhow!(
                "existing macvlan {} mode is {}, want {}",
                quote(&name),
                plugin_control_net_macvlan_mode_name(current_mode),
                plugin_control_net_macvlan_mode_name(mode)
            ));
        }
        if let Some(wanted) = hardware_addr.as_ref().filter(|addr| !addr.is_empty()) {
            let current = hardware_addr_text(&link.attrs.hardware_addr);
            let wanted = goip::hardware_addr_string(wanted);
            if !veer_gocompat::strings::equal_fold(&current, &wanted) {
                return cleanup_created(anyhow!("existing macvlan {} mac is {current}, want {wanted}", quote(&name)));
            }
        }
        if req.mtu > 0 && mtu_differs(&link, req.mtu) {
            if let Err(err) = netlink::link_set_mtu(&link, req.mtu as i32) {
                return cleanup_created(err.context("set macvlan mtu"));
            }
        }
        if req.up {
            if let Err(err) = netlink::link_set_up(&link) {
                return cleanup_created(err.context("set macvlan up"));
            }
        }
        match self.link_get(&name) {
            Ok(info) => Ok(PluginControlNetDummyResult { link: info, created }),
            Err(err) => cleanup_created(err),
        }
    }

    fn link_ensure_vlan(&self, req: &PluginControlNetVLANRequest) -> Result<PluginControlNetVLANResult> {
        let name = go_trim_space(&req.name).to_string();
        let parent_name = go_trim_space(&req.parent).to_string();
        if name.is_empty() || parent_name.is_empty() {
            return Err(anyhow!("name and parent are required"));
        }
        let parent = plugin_control_net_link_by_name(&parent_name).with_context(|| format!("resolve parent link {}", quote(&parent_name)))?;
        let protocol = netlink::link::string_to_vlan_protocol(go_trim_space(&veer_gocompat::strings::to_lower(&req.protocol)));
        if protocol == netlink::link::VLAN_PROTOCOL_UNKNOWN {
            return Err(anyhow!("unsupported vlan protocol {}", quote(&req.protocol)));
        }
        let mut created = false;
        let mut link = plugin_control_net_link_by_name(&name);
        if matches!(&link, Err(err) if plugin_control_net_link_not_found(err)) {
            let mut attrs = LinkAttrs::new();
            attrs.name = name.clone();
            attrs.parent_index = parent.attrs.index;
            if req.mtu > 0 {
                attrs.mtu = req.mtu as i32;
            }
            let vlan = netlink::Vlan { vlan_id: req.vlan_id as i32, vlan_protocol: protocol, ..Default::default() };
            netlink::link_add(&mut Link::new(attrs, LinkKind::Vlan(vlan))).with_context(|| format!("create vlan {name} on {parent_name}"))?;
            created = true;
            link = plugin_control_net_link_by_name(&name);
        }
        let link = link.with_context(|| format!("resolve vlan {}", quote(&name)))?;
        let cleanup_created = |cause: anyhow::Error| -> Result<PluginControlNetVLANResult> {
            if created {
                let _ = netlink::link_del(&link);
            }
            Err(cause)
        };
        let (vlan_id, vlan_protocol) = match &link.kind {
            LinkKind::Vlan(vlan) if link.link_type() == "vlan" => (vlan.vlan_id, vlan.vlan_protocol),
            _ => return cleanup_created(anyhow!("existing link {} is {}, want vlan", quote(&name), link.link_type())),
        };
        if link.attrs.parent_index != parent.attrs.index {
            return cleanup_created(anyhow!(
                "existing vlan {} parent is {}, want {}",
                quote(&name),
                quote(&plugin_control_net_link_name_by_index(link.attrs.parent_index)),
                quote(&parent_name)
            ));
        }
        if vlan_id as i64 != req.vlan_id || vlan_protocol != protocol {
            return cleanup_created(anyhow!(
                "existing vlan {} is id={vlan_id} protocol={}, want id={} protocol={}",
                quote(&name),
                netlink::link::vlan_protocol_string(vlan_protocol),
                req.vlan_id,
                netlink::link::vlan_protocol_string(protocol)
            ));
        }
        if req.mtu > 0 && mtu_differs(&link, req.mtu) {
            if let Err(err) = netlink::link_set_mtu(&link, req.mtu as i32) {
                return cleanup_created(err.context("set vlan mtu"));
            }
        }
        if req.up {
            if let Err(err) = netlink::link_set_up(&link) {
                return cleanup_created(err.context("set vlan up"));
            }
        }
        match self.link_get(&name) {
            Ok(info) => Ok(PluginControlNetDummyResult { link: info, created }),
            Err(err) => cleanup_created(err),
        }
    }

    fn link_ensure_vrf(&self, req: &PluginControlNetVRFRequest) -> Result<PluginControlNetVRFResult> {
        let name = go_trim_space(&req.name).to_string();
        if name.is_empty() || req.table == 0 {
            return Err(anyhow!("name and table are required"));
        }
        let mut created = false;
        let mut link = plugin_control_net_link_by_name(&name);
        if matches!(&link, Err(err) if plugin_control_net_link_not_found(err)) {
            let attrs = plugin_control_net_ethernet_attrs(&name)?;
            netlink::link_add(&mut Link::new(attrs, LinkKind::Vrf { table: req.table })).with_context(|| format!("create vrf {name}"))?;
            created = true;
            link = plugin_control_net_link_by_name(&name);
        }
        let link = link.with_context(|| format!("resolve vrf {}", quote(&name)))?;
        let cleanup_created = |cause: anyhow::Error| -> Result<PluginControlNetVRFResult> {
            if created {
                let _ = netlink::link_del(&link);
            }
            Err(cause)
        };
        let table = match &link.kind {
            LinkKind::Vrf { table } if link.link_type() == "vrf" => *table,
            _ => return cleanup_created(anyhow!("existing link {} is {}, want vrf", quote(&name), link.link_type())),
        };
        if table != req.table {
            return cleanup_created(anyhow!("existing vrf {} table is {table}, want {}", quote(&name), req.table));
        }
        if req.up {
            if let Err(err) = netlink::link_set_up(&link) {
                return cleanup_created(err.context("set vrf up"));
            }
        }
        match self.link_get(&name) {
            Ok(info) => Ok(PluginControlNetDummyResult { link: info, created }),
            Err(err) => cleanup_created(err),
        }
    }

    fn link_ensure_bridge(&self, req: &PluginControlNetBridgeRequest) -> Result<PluginControlNetLinkInfo> {
        let name = go_trim_space(&req.name).to_string();
        if name.is_empty() {
            return Err(anyhow!("name is required"));
        }
        let mut created = false;
        let mut link = plugin_control_net_link_by_name(&name);
        if matches!(&link, Err(err) if plugin_control_net_link_not_found(err)) {
            let mut attrs = plugin_control_net_ethernet_attrs(&name)?;
            if req.mtu > 0 {
                attrs.mtu = req.mtu as i32;
            }
            netlink::link_add(&mut Link::new(attrs, LinkKind::Bridge(netlink::Bridge::default()))).with_context(|| format!("create bridge {name}"))?;
            created = true;
            link = plugin_control_net_link_by_name(&name);
        }
        let link = link.with_context(|| format!("resolve bridge {}", quote(&name)))?;
        if link.link_type() != "bridge" {
            return Err(anyhow!("existing link {} is {}, want bridge", quote(&name), link.link_type()));
        }
        if req.mtu > 0 && mtu_differs(&link, req.mtu) {
            netlink::link_set_mtu(&link, req.mtu as i32).context("set bridge mtu")?;
        }
        if req.up && !is_up(&link) {
            netlink::link_set_up(&link).context("set bridge up")?;
        }
        let mut info = self.link_get(&name)?;
        info.created = created;
        Ok(info)
    }

    fn link_delete(&self, name: &str) -> Result<()> {
        match plugin_control_net_link_by_name(go_trim_space(name)) {
            Err(err) if plugin_control_net_link_not_found(&err) => Ok(()),
            Err(err) => Err(err),
            Ok(link) => netlink::link_del(&link),
        }
    }

    fn link_set_master(&self, req: &PluginControlNetMasterRequest) -> Result<PluginControlNetLinkInfo> {
        let link_name = go_trim_space(&req.link).to_string();
        let master_name = go_trim_space(&req.master).to_string();
        let link = plugin_control_net_link_by_name(&link_name).with_context(|| format!("resolve link {}", quote(&link_name)))?;
        let master = plugin_control_net_link_by_name(&master_name).with_context(|| format!("resolve master {}", quote(&master_name)))?;
        if master.link_type() != "bridge" && master.link_type() != "vrf" {
            return Err(anyhow!("master {} is {}, want bridge or vrf", quote(&master_name), master.link_type()));
        }
        if link.attrs.master_index != master.attrs.index {
            if link.attrs.master_index != 0 {
                return Err(anyhow!("link {} is already enslaved to {}", quote(&link_name), quote(&plugin_control_net_link_name_by_index(link.attrs.master_index))));
            }
            netlink::link_set_master(&link, Some(&master)).with_context(|| format!("set {link_name} master {master_name}"))?;
        }
        if req.up {
            netlink::link_set_up(&link).context("set link up")?;
        }
        self.link_get(&link_name)
    }

    fn link_clear_master(&self, name: &str) -> Result<PluginControlNetLinkInfo> {
        let link_name = go_trim_space(name).to_string();
        let link = plugin_control_net_link_by_name(&link_name)?;
        if link.attrs.master_index != 0 {
            netlink::link_set_no_master(&link).with_context(|| format!("clear {link_name} master"))?;
        }
        self.link_get(&link_name)
    }

    fn link_set_up(&self, name: &str, up: bool) -> Result<()> {
        let link = plugin_control_net_link_by_name(go_trim_space(name))?;
        if up {
            netlink::link_set_up(&link)
        } else {
            netlink::link_set_down(&link)
        }
    }

    fn link_set_mtu(&self, name: &str, mtu: i64) -> Result<()> {
        let link = plugin_control_net_link_by_name(go_trim_space(name))?;
        netlink::link_set_mtu(&link, mtu as i32)
    }

    fn link_set_arp(&self, name: &str, enabled: bool) -> Result<PluginControlNetLinkInfo> {
        let name = go_trim_space(name);
        let link = plugin_control_net_link_by_name(name)?;
        if enabled {
            netlink::link_set_arp_on(&link)?;
        } else {
            netlink::link_set_arp_off(&link)?;
        }
        self.link_get(name)
    }

    fn link_set_promiscuous(&self, name: &str, enabled: bool) -> Result<PluginControlNetLinkInfo> {
        let name = go_trim_space(name);
        let link = plugin_control_net_link_by_name(name)?;
        if enabled {
            netlink::set_promisc_on(&link)?;
        } else {
            netlink::set_promisc_off(&link)?;
        }
        self.link_get(name)
    }

    fn link_get_offloads(&self, name: &str) -> Result<BTreeMap<String, bool>> {
        let name = go_trim_space(name);
        if name.is_empty() {
            return Err(anyhow!("interface is required"));
        }
        plugin_control_net_link_by_name(name)?;
        let device = open_plugin_offload_device(name)?;
        let mut features = device.read()?;
        // Not a state to set: what the "tx" of this device covers.
        if let Some(generic) = device.tx_generic() {
            features.insert("tx_generic".to_string(), generic);
        }
        Ok(features)
    }

    fn link_set_offloads(&self, req: &PluginControlNetOffloadRequest) -> Result<()> {
        let name = go_trim_space(&req.interface);
        if name.is_empty() {
            return Err(anyhow!("interface is required"));
        }
        plugin_control_net_link_by_name(name)?;
        if req.features.is_empty() {
            return Err(anyhow!("features are required"));
        }
        if let Some(feature) = req.features.keys().find(|feature| !is_allowed_plugin_control_offload_feature(feature)) {
            return Err(anyhow!("unsupported offload feature {}", quote(feature)));
        }
        open_plugin_offload_device(name)?.set(&req.features)
    }

    fn link_set_gso(&self, req: &PluginControlNetGSORequest) -> Result<PluginControlNetLinkInfo> {
        let name = go_trim_space(&req.interface);
        if name.is_empty() {
            return Err(anyhow!("interface is required"));
        }
        let link = plugin_control_net_link_by_name(name)?;
        if !(576..=65536).contains(&req.max_size) {
            return Err(anyhow!("max_size must be between 576 and 65536"));
        }
        if !(1..=65535).contains(&req.max_segs) {
            return Err(anyhow!("max_segs must be between 1 and 65535"));
        }
        let previous_max_size = link.attrs.gso_max_size as i64;
        netlink::link_set_gso_max_size(&link, req.max_size as i32).context("set gso max size")?;
        if let Err(err) = netlink::link_set_gso_max_segs(&link, req.max_segs as i32) {
            if previous_max_size > 0 {
                let _ = netlink::link_set_gso_max_size(&link, previous_max_size as i32);
            }
            return Err(err.context("set gso max segments"));
        }
        let updated = plugin_control_net_link_by_index(link.attrs.index).context("inspect updated link")?;
        plugin_control_net_link_info_from_link(&updated)
    }

    fn addr_replace(&self, req: &PluginControlNetAddrRequest) -> Result<()> {
        let link = plugin_control_net_link_by_name(go_trim_space(&req.interface))?;
        if req.expected_if_index > 0 && link.attrs.index as i64 != req.expected_if_index {
            return Err(anyhow!("address interface {} was recreated", req.interface));
        }
        let mut addr = netlink::parse_addr(go_trim_space(&req.cidr))?;
        let current = nlretry::addr_list(Some(&link), netlink::FAMILY_ALL).with_context(|| format!("list addresses on {}", go_trim_space(&req.interface)))?;
        let wanted = addr.ipnet.map(|ipnet| ipnet.to_string()).unwrap_or_default();
        if !wanted.is_empty() && current.iter().any(|existing| existing.ipnet.is_some_and(|ipnet| ipnet.to_string() == wanted)) {
            return Ok(());
        }
        netlink::addr_replace(Some(&link), &mut addr)
    }

    fn addr_delete(&self, req: &PluginControlNetAddrRequest) -> Result<()> {
        let link = plugin_control_net_link_by_name(go_trim_space(&req.interface))?;
        if req.expected_if_index > 0 && link.attrs.index as i64 != req.expected_if_index {
            return Err(anyhow!("address interface {} was recreated", req.interface));
        }
        let mut addr = netlink::parse_addr(go_trim_space(&req.cidr))?;
        match netlink::addr_del(Some(&link), &mut addr) {
            Err(err) if !plugin_control_net_addr_not_found(&err) => Err(err),
            _ => Ok(()),
        }
    }

    fn route_snapshot(&self, req: &PluginControlNetRouteRequest) -> Result<Vec<PluginControlNetRouteState>> {
        let desired = plugin_control_net_route(req)?;
        let family = plugin_control_net_route_family(&desired);
        let filter = Route { table: desired.table, ..Default::default() };
        let routes = plugin_control_net_retry_dump(|| netlink::route_list_filtered(family, Some(&filter), netlink::route::RT_FILTER_TABLE))?;
        let mut out = Vec::new();
        for route in &routes {
            if !plugin_control_net_route_occupies_slot(route, &desired, req) {
                continue;
            }
            out.push(plugin_control_net_route_state_from_route(route, family)?);
        }
        out.sort_by_key(plugin_control_net_route_state_sort_key);
        Ok(out)
    }

    fn route_restore(&self, states: &[PluginControlNetRouteState]) -> Result<()> {
        for state in states {
            let route = plugin_control_net_route_from_state(state)?;
            netlink::route_replace(&route)?;
        }
        Ok(())
    }

    fn route_replace(&self, req: &PluginControlNetRouteRequest) -> Result<()> {
        let route = plugin_control_net_route(req)?;
        netlink::route_replace(&route)
    }

    fn route_delete(&self, req: &PluginControlNetRouteRequest) -> Result<()> {
        let route = plugin_control_net_route(req)?;
        match netlink::route_del(&route) {
            Err(err) if !plugin_control_net_route_not_found(&err) => Err(err),
            _ => Ok(()),
        }
    }

    fn rule_snapshot(&self, req: &PluginControlNetRuleRequest) -> Result<Vec<PluginControlNetRuleState>> {
        let desired = plugin_control_net_rule(req)?;
        let rules = plugin_control_net_retry_dump(|| netlink::rule_list(desired.family))?;
        let mut out = Vec::with_capacity(1);
        for rule in &rules {
            if !plugin_control_net_rule_matches(rule, &desired) {
                continue;
            }
            out.push(plugin_control_net_rule_state_from_rule(rule)?);
        }
        Ok(out)
    }

    fn rule_restore(&self, states: &[PluginControlNetRuleState]) -> Result<()> {
        for state in states {
            let rule = plugin_control_net_rule_from_state(state)?;
            if let Err(err) = netlink::rule_add(&rule) {
                if !netlink::errno_is(&err, rustix::io::Errno::EXIST.raw_os_error()) {
                    return Err(err);
                }
            }
        }
        Ok(())
    }

    fn rule_replace(&self, req: &PluginControlNetRuleRequest) -> Result<()> {
        // RuleSnapshot returns exact selector/table matches, not every rule
        // at this priority. Keep a matching rule continuously installed.
        if !self.rule_snapshot(req)?.is_empty() {
            return Ok(());
        }
        let rule = plugin_control_net_rule(req)?;
        netlink::rule_add(&rule)
    }

    fn rule_delete(&self, req: &PluginControlNetRuleRequest) -> Result<()> {
        for state in self.rule_snapshot(req)? {
            let rule = plugin_control_net_rule_from_state(&state)?;
            if let Err(err) = netlink::rule_del(&rule) {
                if !plugin_control_net_mutation_not_found(&err) {
                    return Err(err);
                }
            }
        }
        Ok(())
    }

    fn neigh_snapshot(&self, req: &PluginControlNetNeighRequest) -> Result<Vec<PluginControlNetNeighState>> {
        let (link, ip, family) = plugin_control_net_neigh_target(req)?;
        let neighbors = plugin_control_net_retry_dump(|| netlink::neigh_list(link.attrs.index, family))?;
        let mut out = Vec::with_capacity(1);
        for neighbor in neighbors {
            if !goip::ip_opt_equal(neighbor.ip.as_ref(), Some(&ip)) || neighbor.vlan as i64 != req.vlan {
                continue;
            }
            let ip_text = goip::ip_string(&ip);
            if neighbor.state & NUD_PERMANENT == 0 && neighbor.state & NUD_NOARP == 0 {
                return Err(anyhow!("existing neighbor {ip_text} on {} is dynamic and cannot be leased safely", req.interface));
            }
            let state_name = plugin_control_net_neigh_state_name(neighbor.state)?;
            if neighbor.hardware_addr.as_ref().map(Vec::len) != Some(6) {
                return Err(anyhow!("existing static neighbor {ip_text} on {} has no usable ethernet address", req.interface));
            }
            out.push(PluginControlNetNeighState {
                request: PluginControlNetNeighRequest {
                    interface: req.interface.clone(),
                    ip: ip_text,
                    mac: hardware_addr_text(&neighbor.hardware_addr),
                    state: state_name,
                    vlan: neighbor.vlan as i64,
                    ..Default::default()
                },
                family: family as i64,
                link_if_index: link.attrs.index as i64,
                flags: neighbor.flags as i64,
                flags_ext: neighbor.flags_ext as i64,
                r#type: neighbor.ty as i64,
            });
        }
        Ok(out)
    }

    fn neigh_restore(&self, states: &[PluginControlNetNeighState]) -> Result<()> {
        for state in states {
            let neighbor = plugin_control_net_neigh_from_state(state)?;
            netlink::neigh_set(&neighbor)?;
        }
        Ok(())
    }

    fn neigh_replace(&self, req: &PluginControlNetNeighRequest) -> Result<()> {
        let neighbor = plugin_control_net_neigh(req)?;
        netlink::neigh_set(&neighbor)
    }

    fn neigh_delete(&self, req: &PluginControlNetNeighRequest) -> Result<()> {
        for state in self.neigh_snapshot(req)? {
            let neighbor = plugin_control_net_neigh_from_state(&state)?;
            if let Err(err) = netlink::neigh_del(&neighbor) {
                if !plugin_control_net_mutation_not_found(&err) {
                    return Err(err);
                }
            }
        }
        Ok(())
    }

    fn read_admin(&self) -> Option<&dyn PluginControlNetReadAdmin> {
        Some(self)
    }

    fn qdisc_admin(&self) -> Option<&dyn crate::plugin_control_net_qdisc::PluginControlNetQdiscAdmin> {
        Some(self)
    }

    fn namespace_runner(&self) -> Option<&dyn PluginControlNetNamespaceRunner> {
        Some(self)
    }

    fn network_provider(&self) -> Option<&dyn PluginControlNetworkProvider> {
        Some(self)
    }

    /// Go `workerCanReplace`: its link reads are plain netlink and ethtool
    /// queries the plugin worker makes itself.
    fn worker_can_replace(&self) -> bool {
        true
    }
}

fn hardware_addr_text(addr: &Option<Vec<u8>>) -> String {
    addr.as_deref().map(goip::hardware_addr_string).unwrap_or_default()
}

/// Go `pluginControlNetReadableNeighStateName`.
pub fn plugin_control_net_readable_neigh_state_name(value: i32) -> String {
    let states = [
        (NUD_INCOMPLETE, "incomplete"),
        (NUD_REACHABLE, "reachable"),
        (NUD_STALE, "stale"),
        (NUD_DELAY, "delay"),
        (NUD_PROBE, "probe"),
        (NUD_FAILED, "failed"),
        (NUD_NOARP, "noarp"),
        (NUD_PERMANENT, "permanent"),
    ];
    let parts: Vec<&str> = states.iter().filter(|(bit, _)| value & bit != 0).map(|(_, name)| *name).collect();
    if parts.is_empty() {
        return "none".to_string();
    }
    parts.join("|")
}

/// Go `pluginControlNetRule`.
pub fn plugin_control_net_rule(req: &PluginControlNetRuleRequest) -> Result<Rule> {
    let family = plugin_control_net_address_family(&req.family)?;
    let mut rule = Rule::new();
    rule.family = family;
    rule.priority = req.priority as i32;
    rule.table = req.table as i32;
    rule.mark = req.mark;
    if req.has_mask {
        rule.mask = Some(req.mask);
    }
    rule.iif_name = req.iif.clone();
    rule.oif_name = req.oif.clone();
    rule.invert = req.invert;
    if !req.src.is_empty() {
        rule.src = Some(goip::parse_cidr(&req.src).map_err(|err| anyhow!("src: {err}"))?.1);
    }
    if !req.dst.is_empty() {
        rule.dst = Some(goip::parse_cidr(&req.dst).map_err(|err| anyhow!("dst: {err}"))?.1);
    }
    Ok(rule)
}

/// Go `pluginControlNetRuleMatches`.
pub fn plugin_control_net_rule_matches(got: &Rule, want: &Rule) -> bool {
    if got.family != want.family
        || got.priority != want.priority
        || got.table != want.table
        || got.mark != want.mark
        || got.iif_name != want.iif_name
        || got.oif_name != want.oif_name
        || got.invert != want.invert
    {
        return false;
    }
    if !plugin_control_net_ip_net_equal(got.src.as_ref(), want.src.as_ref()) || !plugin_control_net_ip_net_equal(got.dst.as_ref(), want.dst.as_ref()) {
        return false;
    }
    got.mask.unwrap_or(u32::MAX) == want.mask.unwrap_or(u32::MAX)
}

/// Go `pluginControlNetRuleStateFromRule`.
pub fn plugin_control_net_rule_state_from_rule(rule: &Rule) -> Result<PluginControlNetRuleState> {
    if rule.tos != 0
        || rule.tun_id != 0
        || rule.goto > 0
        || rule.flow > 0
        || rule.suppress_ifgroup >= 0
        || rule.suppress_prefixlen >= 0
        || rule.dport.is_some()
        || rule.sport.is_some()
        || rule.ip_proto != 0
        || rule.uid_range.is_some()
    {
        return Err(anyhow!("policy rule contains advanced selectors that cannot be leased safely"));
    }
    let family = plugin_control_net_address_family_name(rule.family)?;
    let mut req = PluginControlNetRuleRequest {
        family,
        priority: rule.priority as i64,
        table: rule.table as i64,
        mark: rule.mark,
        iif: rule.iif_name.clone(),
        oif: rule.oif_name.clone(),
        invert: rule.invert,
        ..Default::default()
    };
    if let Some(src) = &rule.src {
        req.src = src.to_string();
    }
    if let Some(dst) = &rule.dst {
        req.dst = dst.to_string();
    }
    if let Some(mask) = rule.mask {
        req.has_mask = true;
        req.mask = mask;
    }
    Ok(PluginControlNetRuleState { request: req, protocol: rule.protocol, r#type: rule.ty })
}

/// Go `pluginControlNetRuleFromState`.
pub fn plugin_control_net_rule_from_state(state: &PluginControlNetRuleState) -> Result<Rule> {
    let mut rule = plugin_control_net_rule(&state.request)?;
    rule.protocol = state.protocol;
    rule.ty = state.r#type;
    Ok(rule)
}

/// Go `pluginControlNetNeigh`.
pub fn plugin_control_net_neigh(req: &PluginControlNetNeighRequest) -> Result<Neigh> {
    let (link, ip, family) = plugin_control_net_neigh_target(req)?;
    let mac = match goip::parse_mac(&req.mac) {
        Some(mac) if mac.len() == 6 => mac,
        _ => return Err(anyhow!("mac must be a 6-byte address")),
    };
    let state = plugin_control_net_neigh_state_value(&req.state)?;
    Ok(Neigh {
        link_index: link.attrs.index,
        family,
        state,
        ty: netlink::route::RTN_UNICAST,
        ip: Some(ip),
        hardware_addr: Some(mac),
        vlan: req.vlan as i32,
        ..Default::default()
    })
}

/// Go `pluginControlNetNeighTarget`: the link, the IP (4-byte for IPv4) and
/// its family.
pub fn plugin_control_net_neigh_target(req: &PluginControlNetNeighRequest) -> Result<(Link, IpAddr, i32)> {
    let link = plugin_control_net_link_by_name(go_trim_space(&req.interface))?;
    if req.expected_if_index > 0 && link.attrs.index as i64 != req.expected_if_index {
        return Err(anyhow!("neighbor interface {} changed during transaction", req.interface));
    }
    let Some(ip) = goip::parse_ip(go_trim_space(&req.ip)) else { return Err(anyhow!("invalid neighbor ip")) };
    Ok(match goip::to4(&ip) {
        Some(v4) => (link, IpAddr::V4(v4), netlink::AF_INET),
        None => (link, ip, netlink::AF_INET6),
    })
}

/// Go `pluginControlNetNeighFromState`.
pub fn plugin_control_net_neigh_from_state(state: &PluginControlNetNeighState) -> Result<Neigh> {
    let mut neighbor = plugin_control_net_neigh(&state.request)?;
    if state.link_if_index > 0 && neighbor.link_index as i64 != state.link_if_index {
        return Err(anyhow!("neighbor interface identity changed"));
    }
    neighbor.family = state.family as i32;
    neighbor.flags = state.flags as i32;
    neighbor.flags_ext = state.flags_ext as i32;
    neighbor.ty = state.r#type as i32;
    Ok(neighbor)
}

/// Go `pluginControlNetNeighStateValue`.
pub fn plugin_control_net_neigh_state_value(value: &str) -> Result<i32> {
    match go_trim_space(&veer_gocompat::strings::to_lower(value)) {
        "" | "permanent" => Ok(NUD_PERMANENT),
        "noarp" => Ok(NUD_NOARP),
        _ => Err(anyhow!("neighbor state must be permanent or noarp")),
    }
}

/// Go `pluginControlNetNeighStateName`.
pub fn plugin_control_net_neigh_state_name(value: i32) -> Result<String> {
    if value & NUD_PERMANENT != 0 {
        return Ok("permanent".into());
    }
    if value & NUD_NOARP != 0 {
        return Ok("noarp".into());
    }
    Err(anyhow!("unsupported neighbor state {value}"))
}

/// Go `pluginControlNetAddressFamily`.
pub fn plugin_control_net_address_family(value: &str) -> Result<i32> {
    match go_trim_space(&veer_gocompat::strings::to_lower(value)) {
        "ipv4" | "inet" | "4" => Ok(netlink::AF_INET),
        "ipv6" | "inet6" | "6" => Ok(netlink::AF_INET6),
        _ => Err(anyhow!("family must be ipv4 or ipv6")),
    }
}

/// Go `pluginControlNetAddressFamilyName`.
pub fn plugin_control_net_address_family_name(value: i32) -> Result<String> {
    match value {
        netlink::AF_INET => Ok("ipv4".into()),
        netlink::AF_INET6 => Ok("ipv6".into()),
        _ => Err(anyhow!("unsupported address family {value}")),
    }
}

/// Go `pluginControlNetMutationNotFound`.
pub fn plugin_control_net_mutation_not_found(err: &anyhow::Error) -> bool {
    netlink::errno_is(err, rustix::io::Errno::NOENT.raw_os_error()) || netlink::errno_is(err, rustix::io::Errno::SRCH.raw_os_error())
}

fn is_v6(ip: &IpAddr) -> bool {
    goip::to4(ip).is_none()
}

/// Go `pluginControlNetRouteFamily`.
pub fn plugin_control_net_route_family(route: &Route) -> i32 {
    if route.family == netlink::FAMILY_V6
        || route.dst.as_ref().is_some_and(|dst| is_v6(&dst.ip))
        || route.gw.as_ref().is_some_and(is_v6)
        || route.src.as_ref().is_some_and(is_v6)
        || route.multi_path.iter().any(|nexthop| nexthop.gw.as_ref().is_some_and(is_v6))
    {
        return netlink::FAMILY_V6;
    }
    netlink::FAMILY_V4
}

/// Go `pluginControlNetRouteOccupiesSlot`.
pub fn plugin_control_net_route_occupies_slot(route: &Route, desired: &Route, req: &PluginControlNetRouteRequest) -> bool {
    if route.table != desired.table || route.priority != desired.priority || route.tos != desired.tos {
        return false;
    }
    if !plugin_control_net_route_dst_equal(route.dst.as_ref(), desired.dst.as_ref()) {
        return false;
    }
    if desired.multi_path.is_empty() && desired.link_index != 0 && route.link_index != desired.link_index {
        return false;
    }
    if req.scope != 0 && route.scope != desired.scope {
        return false;
    }
    true
}

/// A route's destination as the slot sees it: a request for a default
/// route carries none, while the kernel dumps one with a zero destination
/// (as iproute2 shows it). Go compared them as they were, so a snapshot never
/// found a default route, and every replace of one rewrote it.
pub fn plugin_control_net_route_dst_equal(route: Option<&IpNet>, desired: Option<&IpNet>) -> bool {
    let default = |dst: Option<&IpNet>| !matches!(dst, Some(dst) if dst.prefix_len > 0);
    if default(route) || default(desired) {
        return default(route) && default(desired);
    }
    plugin_control_net_ip_net_equal(route, desired)
}

/// Go `pluginControlNetIPNetEqual` (also `pluginControlNetOptionalIPNetEqual`).
pub fn plugin_control_net_ip_net_equal(left: Option<&IpNet>, right: Option<&IpNet>) -> bool {
    match (left, right) {
        (Some(left), Some(right)) => left.to_string() == right.to_string(),
        (None, None) => true,
        _ => false,
    }
}

/// Go `pluginControlNetIPString`.
pub fn plugin_control_net_ip_string(ip: Option<&IpAddr>) -> String {
    ip.map(goip::ip_string).unwrap_or_default()
}

/// Go `pluginControlNetRouteStateFromRoute`.
pub fn plugin_control_net_route_state_from_route(route: &Route, family: i32) -> Result<PluginControlNetRouteState> {
    if route.mpls_dst.is_some() || route.new_dst.is_some() || route.encap.is_some() || route.via.is_some() || route.i_link_index != 0 {
        return Err(anyhow!("route slot contains an advanced route that cannot be leased safely"));
    }
    let dst = match &route.dst {
        Some(dst) => dst.to_string(),
        None if family == netlink::FAMILY_V6 => "::/0".to_string(),
        None => "0.0.0.0/0".to_string(),
    };
    if !route.multi_path.is_empty() && (route.link_index != 0 || route.gw.is_some()) {
        return Err(anyhow!("multipath route contains conflicting single-path attributes"));
    }
    let mut dev = String::new();
    if route.link_index > 0 {
        dev = plugin_control_net_link_name_by_index(route.link_index);
        if dev.is_empty() {
            return Err(anyhow!("resolve route interface index {}", route.link_index));
        }
    }
    let mut nexthops = Vec::with_capacity(route.multi_path.len());
    for (index, nexthop) in route.multi_path.iter().enumerate() {
        if nexthop.link_index < 1 || nexthop.hops < 0 || nexthop.hops > 255 || nexthop.new_dst.is_some() || nexthop.encap.is_some() || nexthop.via.is_some() {
            return Err(anyhow!("multipath route nexthop {index} is invalid or uses unsupported attributes"));
        }
        let nexthop_dev = plugin_control_net_link_name_by_index(nexthop.link_index);
        if nexthop_dev.is_empty() {
            return Err(anyhow!("resolve route nexthop interface index {}", nexthop.link_index));
        }
        nexthops.push(PluginControlNetRouteNexthopState {
            gateway: plugin_control_net_ip_string(nexthop.gw.as_ref()),
            dev: nexthop_dev,
            dev_if_index: nexthop.link_index as i64,
            weight: nexthop.hops as i64 + 1,
            onlink: nexthop.flags & netlink::route::FLAG_ONLINK != 0,
            flags: nexthop.flags as i64,
        });
    }
    nexthops.sort_by_key(plugin_control_net_route_nexthop_state_sort_key);
    Ok(PluginControlNetRouteState {
        namespace: String::new(),
        dst,
        gateway: plugin_control_net_ip_string(route.gw.as_ref()),
        dev,
        dev_if_index: route.link_index as i64,
        src: plugin_control_net_ip_string(route.src.as_ref()),
        table: route.table as i64,
        metric: route.priority as i64,
        scope: route.scope as i64,
        protocol: route.protocol as i64,
        r#type: route.ty as i64,
        tos: route.tos as i64,
        flags: route.flags as i64,
        realm: route.realm as i64,
        mtu: route.mtu as i64,
        mtu_lock: route.mtu_lock,
        window: route.window as i64,
        rtt: route.rtt as i64,
        rtt_var: route.rtt_var as i64,
        ss_thresh: route.ssthresh as i64,
        cwnd: route.cwnd as i64,
        adv_mss: route.adv_mss as i64,
        reordering: route.reordering as i64,
        hoplimit: route.hoplimit as i64,
        init_cwnd: route.init_cwnd as i64,
        features: route.features as i64,
        rto_min: route.rto_min as i64,
        rto_min_lock: route.rto_min_lock,
        init_rwnd: route.init_rwnd as i64,
        quick_ack: route.quick_ack as i64,
        congctl: route.congctl.clone(),
        fast_open_no_cookie: route.fast_open_no_cookie as i64,
        nexthops: GoSlice::from_vec(nexthops),
    })
}

/// Go `pluginControlNetRouteNexthopStateSortKey`.
pub fn plugin_control_net_route_nexthop_state_sort_key(nexthop: &PluginControlNetRouteNexthopState) -> String {
    format!("{}\x00{}\x00{:03}\x00{:010}", nexthop.dev, nexthop.gateway, nexthop.weight, nexthop.flags)
}

/// Go `pluginControlNetRouteStateSortKey`.
pub fn plugin_control_net_route_state_sort_key(state: &PluginControlNetRouteState) -> String {
    let parts: Vec<String> = state.nexthops.iter().map(plugin_control_net_route_nexthop_state_sort_key).collect();
    format!("{}|{}|{}|{}|{}|{}", state.dst, state.dev, state.gateway, state.table, state.metric, parts.join(","))
}

/// Go `pluginControlNetRouteFromState`.
pub fn plugin_control_net_route_from_state(state: &PluginControlNetRouteState) -> Result<Route> {
    let req = plugin_control_net_route_request_for_state(state)?;
    let mut route = plugin_control_net_route(&req)?;
    if state.dev_if_index > 0 && route.link_index as i64 != state.dev_if_index {
        return Err(anyhow!("route interface {} changed identity", state.dev));
    }
    if route.multi_path.len() != state.nexthops.len() {
        return Err(anyhow!("route nexthop count changed"));
    }
    for (nexthop, saved) in route.multi_path.iter_mut().zip(state.nexthops.iter()) {
        if saved.dev_if_index > 0 && nexthop.link_index as i64 != saved.dev_if_index {
            return Err(anyhow!("route nexthop interface {} changed identity", saved.dev));
        }
        nexthop.flags = saved.flags as i32;
    }
    route.protocol = state.protocol as i32;
    route.ty = state.r#type as i32;
    route.tos = state.tos as i32;
    route.flags = state.flags as i32;
    route.realm = state.realm as i32;
    route.mtu = state.mtu as i32;
    route.mtu_lock = state.mtu_lock;
    route.window = state.window as i32;
    route.rtt = state.rtt as i32;
    route.rtt_var = state.rtt_var as i32;
    route.ssthresh = state.ss_thresh as i32;
    route.cwnd = state.cwnd as i32;
    route.adv_mss = state.adv_mss as i32;
    route.reordering = state.reordering as i32;
    route.hoplimit = state.hoplimit as i32;
    route.init_cwnd = state.init_cwnd as i32;
    route.features = state.features as i32;
    route.rto_min = state.rto_min as i32;
    route.rto_min_lock = state.rto_min_lock;
    route.init_rwnd = state.init_rwnd as i32;
    route.quick_ack = state.quick_ack as i32;
    route.congctl = state.congctl.clone();
    route.fast_open_no_cookie = state.fast_open_no_cookie as i32;
    Ok(route)
}

/// Go `pluginControlNetLinkInfoFromLink`.
pub fn plugin_control_net_link_info_from_link(link: &Link) -> Result<PluginControlNetLinkInfo> {
    let addrs = nlretry::addr_list(Some(link), netlink::AF_UNSPEC)?;
    Ok(plugin_control_net_link_info_with(link, &addrs, &plugin_control_net_link_name_by_index))
}

/// Go `pluginControlNetLinkInfoWith`: a link's view from its addresses and
/// a lookup of link names by index, so a caller that reads every link dumps
/// the addresses and the names once instead of once per link.
pub fn plugin_control_net_link_info_with(link: &Link, addrs: &[netlink::Addr], link_name: &dyn Fn(i32) -> String) -> PluginControlNetLinkInfo {
    let attrs = &link.attrs;
    let mut info = PluginControlNetLinkInfo {
        name: attrs.name.clone(),
        alias: attrs.alias.clone(),
        if_index: attrs.index as i64,
        kind: link.link_type(),
        mtu: attrs.mtu as i64,
        mac: hardware_addr_text(&attrs.hardware_addr),
        up: attrs.flags & netlink::link::FLAG_UP != 0,
        arp: attrs.raw_flags & netlink::link::IFF_NOARP == 0,
        oper_state: attrs.oper_state.to_string(),
        addresses: addrs.iter().filter_map(|addr| addr.ipnet.map(|ipnet| ipnet.to_string())).collect(),
        master_if_index: attrs.master_index as i64,
        promiscuous: attrs.promisc > 0,
        gso_max_size: attrs.gso_max_size as i64,
        gso_max_segs: attrs.gso_max_segs as i64,
        ..Default::default()
    };
    if let Some(stats) = &attrs.statistics {
        info.statistics = Some(PluginControlNetLinkStatistics {
            rx_packets: stats.rx_packets,
            tx_packets: stats.tx_packets,
            rx_bytes: stats.rx_bytes,
            tx_bytes: stats.tx_bytes,
            rx_errors: stats.rx_errors,
            tx_errors: stats.tx_errors,
            rx_dropped: stats.rx_dropped,
            tx_dropped: stats.tx_dropped,
        });
    }
    if attrs.parent_index > 0 {
        info.parent = link_name(attrs.parent_index);
        if link.link_type() == "veth" {
            info.peer_if_index = attrs.parent_index as i64;
            info.peer_name = info.parent.clone();
        }
    }
    if attrs.master_index > 0 {
        info.master_name = link_name(attrs.master_index);
    }
    match &link.kind {
        LinkKind::Tuntap(tuntap) => {
            if tuntap.mode == netlink::link::TUNTAP_MODE_TUN {
                info.tun_mode = "tun".into();
            } else if tuntap.mode == netlink::link::TUNTAP_MODE_TAP {
                info.tun_mode = "tap".into();
            }
            info.tun_vnet_header = tuntap.flags & netlink::link::TUNTAP_VNET_HDR != 0;
        }
        LinkKind::Vlan(vlan) => {
            info.vlan_id = vlan.vlan_id as i64;
            info.vlan_protocol = netlink::link::vlan_protocol_string(vlan.vlan_protocol);
        }
        LinkKind::Vrf { table } => info.vrf_table = *table,
        _ => {}
    }
    info
}

/// The metric the kernel gives an IPv6 route added without one.
pub const IP6_RT_PRIO_USER: i32 = 1024;

/// Go `pluginControlNetRoute`: the netlink route of a request.
pub fn plugin_control_net_route(req: &PluginControlNetRouteRequest) -> Result<Route> {
    let req = validate_plugin_control_route_request(req)?;
    let mut dst = None;
    if !plugin_control_net_is_default_route(&req.dst) {
        dst = Some(plugin_control_net_parse_cidr(&req.dst).map_err(|err| anyhow!("dst: {err:#}"))?);
    }
    let mut link_index = 0;
    if !go_trim_space(&req.dev).is_empty() {
        let link = plugin_control_net_link_by_name(go_trim_space(&req.dev)).with_context(|| format!("dev {}", quote(&req.dev)))?;
        link_index = link.attrs.index;
        if let Some(expected) = req.expected_link_indices.get(&req.dev).copied().filter(|expected| *expected > 0) {
            if link_index as i64 != expected {
                return Err(anyhow!("route interface {} changed during transaction", req.dev));
            }
        }
    }
    let mut gw = None;
    if !go_trim_space(&req.gateway).is_empty() {
        gw = Some(goip::parse_ip(go_trim_space(&req.gateway)).ok_or_else(|| anyhow!("gateway must be an IP address"))?);
    }
    let mut src = None;
    if !go_trim_space(&req.src).is_empty() {
        src = Some(goip::parse_ip(go_trim_space(&req.src)).ok_or_else(|| anyhow!("src must be an IP address"))?);
    }
    let mut table = req.table;
    if table == 0 {
        table = RT_TABLE_MAIN;
    }
    let mut multi_path = Vec::with_capacity(req.nexthops.len());
    for nexthop in req.nexthops.iter() {
        let link = plugin_control_net_link_by_name(&nexthop.dev).with_context(|| format!("nexthop dev {}", quote(&nexthop.dev)))?;
        let mut info = NexthopInfo { link_index: link.attrs.index, hops: (nexthop.weight - 1) as i32, ..Default::default() };
        if let Some(expected) = req.expected_link_indices.get(&nexthop.dev).copied().filter(|expected| *expected > 0) {
            if info.link_index as i64 != expected {
                return Err(anyhow!("route interface {} changed during transaction", nexthop.dev));
            }
        }
        if !nexthop.gateway.is_empty() {
            info.gw = goip::parse_ip(&nexthop.gateway);
        }
        if nexthop.onlink {
            info.flags |= netlink::route::FLAG_ONLINK;
        }
        multi_path.push(info);
    }
    let mut route = Route { link_index, dst, gw, src, table: table as i32, priority: req.metric as i32, multi_path, ..Default::default() };
    route.family = match goip::parse_cidr(&req.dst) {
        Ok((_, network)) if is_v6(&network.ip) => netlink::FAMILY_V6,
        _ => netlink::FAMILY_V4,
    };
    if route.family == netlink::FAMILY_V6 {
        // The kernel keeps an IPv6 route asked for with metric 0 at 1024 and
        // every IPv6 route at universe scope. Ask for what it keeps, so a
        // snapshot of the slot finds the route this request installs.
        if route.priority == 0 {
            route.priority = IP6_RT_PRIO_USER;
        }
    } else if req.scope != 0 {
        route.scope = req.scope as u8;
    }
    Ok(route)
}

/// Go `pluginControlNetIsDefaultRoute`.
pub fn plugin_control_net_is_default_route(value: &str) -> bool {
    let value = veer_gocompat::strings::to_lower(go_trim_space(value));
    value.is_empty() || value == "default" || value == "0.0.0.0/0" || value == "::/0"
}

/// Go `pluginControlNetParseCIDR`: a CIDR (masked) or a host address.
pub fn plugin_control_net_parse_cidr(value: &str) -> Result<IpNet> {
    let value = go_trim_space(value);
    if value.is_empty() {
        return Err(anyhow!("value is required"));
    }
    if value.contains('/') {
        return Ok(goip::parse_cidr(value)?.1);
    }
    let ip = goip::parse_ip(value).ok_or_else(|| anyhow!("must be an IP address or CIDR"))?;
    let bits = if goip::to4(&ip).is_some() { 32 } else { 128 };
    Ok(IpNet::new(ip, bits))
}

/// Go `pluginControlNetLinkNameByIndex`: "" when the link cannot be read.
pub fn plugin_control_net_link_name_by_index(index: i32) -> String {
    plugin_control_net_link_by_index(index).map(|link| link.attrs.name).unwrap_or_default()
}

/// Go `pluginControlNetLinkNotFound`.
pub fn plugin_control_net_link_not_found(err: &anyhow::Error) -> bool {
    if netlink::is_link_not_found(err) {
        return true;
    }
    let text = veer_gocompat::strings::to_lower(&format!("{err:#}"));
    text.contains("link not found") || text.contains("no such network interface")
}

/// Go `pluginControlNetAddrNotFound`.
pub fn plugin_control_net_addr_not_found(err: &anyhow::Error) -> bool {
    let text = veer_gocompat::strings::to_lower(&format!("{err:#}"));
    text.contains("cannot assign requested address") || text.contains("no such process")
}

/// Go `pluginControlNetRouteNotFound`.
pub fn plugin_control_net_route_not_found(err: &anyhow::Error) -> bool {
    let text = veer_gocompat::strings::to_lower(&format!("{err:#}"));
    text.contains("no such process") || text.contains("not found")
}

#[cfg(test)]
mod tests;
