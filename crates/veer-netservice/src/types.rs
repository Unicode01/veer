//! Port of internal/netservice/types.go and types_linux.go.

use std::collections::BTreeMap;
use std::time::SystemTime;

pub const MAX_DHCPV4_POOL_ADDRESSES: usize = 1 << 16;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DHCPv4Reservation {
    pub mac_address: String,
    pub ipv4_address: String,
    pub remark: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DHCPv4Config {
    pub bridge: String,
    pub uplink_interface: String,
    pub server_cidr: String,
    pub server_ip: String,
    pub gateway: String,
    pub pool_start: String,
    pub pool_end: String,
    pub dns_servers: Vec<String>,
    pub reservations: Vec<DHCPv4Reservation>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DHCPv4RuntimeState {
    pub status: String,
    pub detail: String,
    pub reply_count: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RAConfig {
    pub target_interface: String,
    pub managed: bool,
    pub prefixes: Vec<String>,
    pub routes: Vec<String>,
    pub dns_servers: Vec<String>,
    /// When the delegation a prefix comes from stops being preferred and
    /// valid, by prefix as written in `prefixes`. The lifetimes advertised
    /// for it never reach past those times. A prefix with no entry, or no
    /// time, has only the advertiser's own limits.
    pub prefix_lifetimes: BTreeMap<String, RAPrefixLifetime>,
}

/// When an advertised prefix stops being preferred and valid; `None` (Go's
/// zero time) means no such limit.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RAPrefixLifetime {
    pub preferred_until: Option<SystemTime>,
    pub valid_until: Option<SystemTime>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DHCPv6Config {
    pub target_interface: String,
    pub addresses: Vec<String>,
    pub dns_servers: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IPv6RuntimeCounter {
    pub ra_advertisement_count: u64,
    pub dhcpv6_reply_count: u64,
    pub ra_status: String,
    pub ra_status_detail: String,
    pub dhcpv6_status: String,
    pub dhcpv6_status_detail: String,
}

/// The fields of Go's `netinfo.InterfaceInfo`.
// RIIR-NEEDS: veer-sys::netinfo::InterfaceInfo (and LoadInterfaceInfos);
// this is a local copy until veer-sys has it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InterfaceInfo {
    pub name: String,
    pub addrs: Vec<String>,
    pub parent: String,
    pub kind: String,
    pub ipv4_networks: Vec<String>,
}

/// Go `buildInterfaceInfoMap`: by name, the last of equal names winning.
pub(crate) fn build_interface_info_map(items: &[InterfaceInfo]) -> BTreeMap<&str, &InterfaceInfo> {
    let mut out = BTreeMap::new();
    for item in items {
        out.insert(item.name.as_str(), item);
    }
    out
}

/// A Go `*net.Interface` as this package uses it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NetInterface {
    pub index: i32,
    pub mtu: i32,
    pub name: String,
    /// Empty when the interface has none (or an all-zero one).
    pub hardware_addr: Vec<u8>,
}
