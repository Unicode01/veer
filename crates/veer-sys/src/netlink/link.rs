//! Links: github.com/vishvananda/netlink v1.3.1 link.go and the parts of
//! link_linux.go Veer uses — the attribute encoding of `LinkModify`/
//! `LinkAdd` and of the `LinkSet*` setters, and `LinkDeserialize`.
//! Portable: building and parsing only.

use std::net::IpAddr;

use anyhow::{anyhow, Result};

use super::nl::{self, IfInfomsg, NetlinkRequest, RtAttr};
use crate::goip;

// net.Flags bits.
pub const FLAG_UP: u32 = 1 << 0;
pub const FLAG_BROADCAST: u32 = 1 << 1;
pub const FLAG_LOOPBACK: u32 = 1 << 2;
pub const FLAG_POINT_TO_POINT: u32 = 1 << 3;
pub const FLAG_MULTICAST: u32 = 1 << 4;
pub const FLAG_RUNNING: u32 = 1 << 5;

// IFF_* (raw interface flags).
pub const IFF_UP: u32 = 0x1;
pub const IFF_BROADCAST: u32 = 0x2;
pub const IFF_LOOPBACK: u32 = 0x8;
pub const IFF_POINTOPOINT: u32 = 0x10;
pub const IFF_RUNNING: u32 = 0x40;
pub const IFF_NOARP: u32 = 0x80;
pub const IFF_PROMISC: u32 = 0x100;
pub const IFF_ALLMULTI: u32 = 0x200;
pub const IFF_MULTICAST: u32 = 0x1000;

// IFLA_* attributes.
pub const IFLA_ADDRESS: u16 = 1;
pub const IFLA_IFNAME: u16 = 3;
pub const IFLA_MTU: u16 = 4;
pub const IFLA_LINK: u16 = 5;
pub const IFLA_STATS: u16 = 7;
pub const IFLA_MASTER: u16 = 10;
pub const IFLA_PROTINFO: u16 = 12;
pub const IFLA_TXQLEN: u16 = 13;
pub const IFLA_OPERSTATE: u16 = 16;
pub const IFLA_LINKINFO: u16 = 18;
pub const IFLA_NET_NS_PID: u16 = 19;
pub const IFLA_IFALIAS: u16 = 20;
pub const IFLA_VFINFO_LIST: u16 = 22;
pub const IFLA_STATS64: u16 = 23;
pub const IFLA_EXT_MASK: u16 = 29;
pub const IFLA_PROMISCUITY: u16 = 30;
pub const IFLA_NUM_TX_QUEUES: u16 = 31;
pub const IFLA_NUM_RX_QUEUES: u16 = 32;
pub const IFLA_PHYS_SWITCH_ID: u16 = 36;
pub const IFLA_GROUP: u16 = 27;
pub const IFLA_NET_NS_FD: u16 = 28;
pub const IFLA_LINK_NETNSID: u16 = 37;
pub const IFLA_GSO_MAX_SEGS: u16 = 40;
pub const IFLA_GSO_MAX_SIZE: u16 = 41;
pub const IFLA_XDP: u16 = 43;
pub const IFLA_PROP_LIST: u16 = 52;
pub const IFLA_ALT_IFNAME: u16 = 53;
pub const IFLA_PERM_ADDRESS: u16 = 54;
pub const IFLA_PARENT_DEV_NAME: u16 = 56;
pub const IFLA_PARENT_DEV_BUS_NAME: u16 = 57;
pub const IFLA_GRO_MAX_SIZE: u16 = 58;
pub const IFLA_TSO_MAX_SIZE: u16 = 59;
pub const IFLA_TSO_MAX_SEGS: u16 = 60;
pub const IFLA_GSO_IPV4_MAX_SIZE: u16 = 63;
pub const IFLA_GRO_IPV4_MAX_SIZE: u16 = 64;

pub const IFLA_INFO_KIND: u16 = 1;
pub const IFLA_INFO_DATA: u16 = 2;
pub const IFLA_INFO_SLAVE_KIND: u16 = 4;
pub const IFLA_INFO_SLAVE_DATA: u16 = 5;
/// IFLA_BRPORT_STATE in a bridge port's IFLA_INFO_SLAVE_DATA.
const IFLA_BRPORT_STATE: u16 = 1;
/// The spanning tree port states (BR_STATE_*).
pub const BR_STATE_DISABLED: u8 = 0;
pub const BR_STATE_LISTENING: u8 = 1;
pub const BR_STATE_LEARNING: u8 = 2;
pub const BR_STATE_FORWARDING: u8 = 3;
pub const BR_STATE_BLOCKING: u8 = 4;
pub const VETH_INFO_PEER: u16 = 1;

pub const IFLA_XDP_FD: u16 = 1;
pub const IFLA_XDP_ATTACHED: u16 = 2;
pub const IFLA_XDP_FLAGS: u16 = 3;
pub const IFLA_XDP_PROG_ID: u16 = 4;

pub const XDP_FLAGS_UPDATE_IF_NOEXIST: u32 = 1 << 0;
pub const XDP_FLAGS_SKB_MODE: u32 = 1 << 1;
pub const XDP_FLAGS_DRV_MODE: u32 = 1 << 2;
pub const XDP_FLAGS_HW_MODE: u32 = 1 << 3;
pub const XDP_FLAGS_REPLACE: u32 = 1 << 4;
pub const XDP_ATTACHED_NONE: u32 = 0;
pub const XDP_ATTACHED_DRV: u32 = 1;
pub const XDP_ATTACHED_SKB: u32 = 2;
pub const XDP_ATTACHED_HW: u32 = 3;
pub const XDP_ATTACHED_MULTI: u32 = 4;

pub const RTEXT_FILTER_VF: u32 = 1 << 0;

const IFLA_VLAN_ID: u16 = 1;
const IFLA_VLAN_FLAGS: u16 = 2;
const IFLA_VLAN_EGRESS_QOS: u16 = 3;
const IFLA_VLAN_INGRESS_QOS: u16 = 4;
const IFLA_VLAN_PROTOCOL: u16 = 5;
const IFLA_VLAN_QOS_MAPPING: u16 = 1;
const VLAN_FLAG_REORDER_HDR: u32 = 1;
const VLAN_FLAG_GVRP: u32 = 2;
const VLAN_FLAG_LOOSE_BINDING: u32 = 4;
const VLAN_FLAG_MVRP: u32 = 8;
const VLAN_FLAG_BRIDGE_BINDING: u32 = 16;

const IFLA_MACVLAN_MODE: u16 = 1;
const IFLA_MACVLAN_MACADDR_DATA: u16 = 5;
const IFLA_MACVLAN_MACADDR_COUNT: u16 = 6;
const IFLA_MACVLAN_BC_QUEUE_LEN: u16 = 7;
const IFLA_MACVLAN_BC_QUEUE_LEN_USED: u16 = 8;

const IFLA_VRF_TABLE: u16 = 1;

const IFLA_BR_HELLO_TIME: u16 = 2;
const IFLA_BR_AGEING_TIME: u16 = 4;
const IFLA_BR_STP_STATE: u16 = 5;
const IFLA_BR_VLAN_FILTERING: u16 = 7;
const IFLA_BR_VLAN_PROTOCOL: u16 = 8;
const IFLA_BR_MULTI_BOOLOPT: u16 = 46;
/// enum br_boolopt_id's BR_BOOLOPT_MST_ENABLE.
const BR_BOOLOPT_MST_ENABLE: u32 = 2;
const IFLA_BR_GROUP_FWD_MASK: u16 = 9;
const IFLA_BR_MCAST_SNOOPING: u16 = 23;
const IFLA_BR_VLAN_DEFAULT_PVID: u16 = 39;

const IFLA_TUN_OWNER: u16 = 1;
const IFLA_TUN_GROUP: u16 = 2;
const IFLA_TUN_TYPE: u16 = 3;
const IFLA_TUN_PI: u16 = 4;
const IFLA_TUN_VNET_HDR: u16 = 5;
const IFLA_TUN_PERSIST: u16 = 6;
const IFLA_TUN_MULTI_QUEUE: u16 = 7;
const IFLA_TUN_NUM_QUEUES: u16 = 8;
const IFLA_TUN_NUM_DISABLED_QUEUES: u16 = 9;

const IFLA_GRE_LOCAL: u16 = 6;
const IFLA_VTI_LOCAL: u16 = 4;

pub const IFF_TUN: u32 = 0x1;
pub const IFF_TAP: u32 = 0x2;
pub const IFF_MULTI_QUEUE: u32 = 0x100;
pub const IFF_PERSIST: u32 = 0x800;
pub const IFF_NO_PI: u32 = 0x1000;
pub const IFF_ONE_QUEUE: u32 = 0x2000;
pub const IFF_VNET_HDR: u32 = 0x4000;
pub const IFF_TUN_EXCL: u32 = 0x8000;

/// Go `netlink.TuntapMode`.
pub const TUNTAP_MODE_TUN: u16 = IFF_TUN as u16;
pub const TUNTAP_MODE_TAP: u16 = IFF_TAP as u16;
/// Go `netlink.TuntapFlag` values.
pub const TUNTAP_DEFAULTS: u16 = (IFF_TUN_EXCL | IFF_ONE_QUEUE) as u16;
pub const TUNTAP_VNET_HDR: u16 = IFF_VNET_HDR as u16;
pub const TUNTAP_TUN_EXCL: u16 = IFF_TUN_EXCL as u16;
pub const TUNTAP_NO_PI: u16 = IFF_NO_PI as u16;
pub const TUNTAP_ONE_QUEUE: u16 = IFF_ONE_QUEUE as u16;
pub const TUNTAP_MULTI_QUEUE: u16 = IFF_MULTI_QUEUE as u16;
pub const TUNTAP_MULTI_QUEUE_DEFAULTS: u16 = TUNTAP_MULTI_QUEUE | TUNTAP_NO_PI;

/// Go `netlink.VlanProtocol` values.
pub const VLAN_PROTOCOL_UNKNOWN: u16 = 0;
pub const VLAN_PROTOCOL_8021Q: u16 = 0x8100;
pub const VLAN_PROTOCOL_8021AD: u16 = 0x88A8;

/// Go `VlanProtocol.String()`.
pub fn vlan_protocol_string(p: u16) -> String {
    match p {
        VLAN_PROTOCOL_8021Q => "802.1q".to_string(),
        VLAN_PROTOCOL_8021AD => "802.1ad".to_string(),
        _ => format!("VlanProtocol({p})"),
    }
}

/// Go `StringToVlanProtocol`.
pub fn string_to_vlan_protocol(s: &str) -> u16 {
    match s {
        "802.1q" => VLAN_PROTOCOL_8021Q,
        "802.1ad" => VLAN_PROTOCOL_8021AD,
        _ => VLAN_PROTOCOL_UNKNOWN,
    }
}

/// Go `netlink.MacvlanMode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MacvlanMode {
    #[default]
    Default = 0,
    Private = 1,
    Vepa = 2,
    Bridge = 3,
    Passthru = 4,
    Source = 5,
}

impl MacvlanMode {
    /// The kernel's MACVLAN_MODE_* bit (Go `macvlanModes[mode]`).
    pub fn kernel_value(self) -> u32 {
        match self {
            MacvlanMode::Default => 0,
            MacvlanMode::Private => 1,
            MacvlanMode::Vepa => 2,
            MacvlanMode::Bridge => 4,
            MacvlanMode::Passthru => 8,
            MacvlanMode::Source => 16,
        }
    }
}

/// Go `netlink.LinkOperState`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct LinkOperState(pub u8);

impl LinkOperState {
    pub const UNKNOWN: LinkOperState = LinkOperState(0);
    pub const NOT_PRESENT: LinkOperState = LinkOperState(1);
    pub const DOWN: LinkOperState = LinkOperState(2);
    pub const LOWER_LAYER_DOWN: LinkOperState = LinkOperState(3);
    pub const TESTING: LinkOperState = LinkOperState(4);
    pub const DORMANT: LinkOperState = LinkOperState(5);
    pub const UP: LinkOperState = LinkOperState(6);
}

impl std::fmt::Display for LinkOperState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self.0 {
            1 => "not-present",
            2 => "down",
            3 => "lower-layer-down",
            4 => "testing",
            5 => "dormant",
            6 => "up",
            _ => "unknown",
        })
    }
}

/// Go `netlink.LinkStatistics` (`LinkStatistics64`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct LinkStatistics {
    pub rx_packets: u64,
    pub tx_packets: u64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_errors: u64,
    pub tx_errors: u64,
    pub rx_dropped: u64,
    pub tx_dropped: u64,
    pub multicast: u64,
    pub collisions: u64,
    pub rx_length_errors: u64,
    pub rx_over_errors: u64,
    pub rx_crc_errors: u64,
    pub rx_frame_errors: u64,
    pub rx_fifo_errors: u64,
    pub rx_missed_errors: u64,
    pub tx_aborted_errors: u64,
    pub tx_carrier_errors: u64,
    pub tx_fifo_errors: u64,
    pub tx_heartbeat_errors: u64,
    pub tx_window_errors: u64,
    pub rx_compressed: u64,
    pub tx_compressed: u64,
}

impl LinkStatistics {
    const FIELDS: usize = 23;

    fn from_words(words: &[u64]) -> LinkStatistics {
        LinkStatistics {
            rx_packets: words[0],
            tx_packets: words[1],
            rx_bytes: words[2],
            tx_bytes: words[3],
            rx_errors: words[4],
            tx_errors: words[5],
            rx_dropped: words[6],
            tx_dropped: words[7],
            multicast: words[8],
            collisions: words[9],
            rx_length_errors: words[10],
            rx_over_errors: words[11],
            rx_crc_errors: words[12],
            rx_frame_errors: words[13],
            rx_fifo_errors: words[14],
            rx_missed_errors: words[15],
            tx_aborted_errors: words[16],
            tx_carrier_errors: words[17],
            tx_fifo_errors: words[18],
            tx_heartbeat_errors: words[19],
            tx_window_errors: words[20],
            rx_compressed: words[21],
            tx_compressed: words[22],
        }
    }

    /// Go `binary.Read` of `LinkStatistics64`: fails when the attribute is
    /// shorter than the struct, ignores the rest.
    fn parse64(b: &[u8]) -> Option<LinkStatistics> {
        if b.len() < Self::FIELDS * 8 {
            return None;
        }
        let words: Vec<u64> = (0..Self::FIELDS).map(|i| nl::native_u64(&b[i * 8..])).collect();
        Some(Self::from_words(&words))
    }

    /// `LinkStatistics32` widened with Go's `to64`.
    fn parse32(b: &[u8]) -> Option<LinkStatistics> {
        if b.len() < Self::FIELDS * 4 {
            return None;
        }
        let words: Vec<u64> = (0..Self::FIELDS).map(|i| nl::native_u32(&b[i * 4..]) as u64).collect();
        Some(Self::from_words(&words))
    }
}

/// Go `netlink.LinkXdp`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct LinkXdp {
    pub fd: i32,
    pub attached: bool,
    pub attach_mode: u32,
    pub flags: u32,
    pub prog_id: u32,
}

/// Go `netlink.Namespace` of a link: `NsPid` or `NsFd`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Namespace {
    Pid(i32),
    Fd(i32),
}

/// Go `netlink.LinkAttrs`. `Default` is Go's zero value (`LinkAttrs{}`, whose
/// `TxQLen` 0 is sent on creation); [`LinkAttrs::new`] is `NewLinkAttrs()`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LinkAttrs {
    pub index: i32,
    pub mtu: i32,
    pub tx_q_len: i32,
    pub name: String,
    /// Go `net.HardwareAddr`: `None` is nil.
    pub hardware_addr: Option<Vec<u8>>,
    /// Go `net.Flags` (FLAG_*).
    pub flags: u32,
    /// The interface's IFF_* flags.
    pub raw_flags: u32,
    pub parent_index: i32,
    pub master_index: i32,
    pub namespace: Option<Namespace>,
    pub alias: String,
    pub alt_names: Option<Vec<String>>,
    pub statistics: Option<LinkStatistics>,
    pub promisc: i32,
    pub allmulti: i32,
    pub multi: i32,
    pub xdp: Option<LinkXdp>,
    pub encap_type: String,
    pub oper_state: LinkOperState,
    pub phys_switch_id: i32,
    pub net_ns_id: i32,
    pub num_tx_queues: i32,
    pub num_rx_queues: i32,
    pub tso_max_segs: u32,
    pub tso_max_size: u32,
    pub gso_max_segs: u32,
    pub gso_max_size: u32,
    pub gro_max_size: u32,
    pub gso_ipv4_max_size: u32,
    pub gro_ipv4_max_size: u32,
    pub group: u32,
    pub perm_hw_addr: Option<Vec<u8>>,
    pub parent_dev: String,
    pub parent_dev_bus: String,
    /// Not in Go: a bridge port's spanning tree state (IFLA_BRPORT_STATE of
    /// its bridge slave data, `BR_STATE_*`), read only.
    pub bridge_port_state: Option<u8>,
}

impl LinkAttrs {
    /// Go `netlink.NewLinkAttrs()`: TxQLen -1 (not sent) and NetNsID -1.
    pub fn new() -> LinkAttrs {
        LinkAttrs { net_ns_id: -1, tx_q_len: -1, ..Default::default() }
    }
}

/// Go `netlink.Bridge`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Bridge {
    pub multicast_snooping: Option<bool>,
    pub ageing_time: Option<u32>,
    pub hello_time: Option<u32>,
    pub vlan_filtering: Option<bool>,
    pub vlan_default_pvid: Option<u16>,
    pub group_fwd_mask: Option<u16>,
    /// Not in Go: IFLA_BR_STP_STATE (0 is off), read only.
    pub stp_state: Option<u32>,
    /// Not in Go: IFLA_BR_VLAN_PROTOCOL (0x8100 or 0x88a8), read only.
    pub vlan_protocol: Option<u16>,
    /// Not in Go: per-VLAN spanning trees (BR_BOOLOPT_MST_ENABLE of
    /// IFLA_BR_MULTI_BOOLOPT), read only.
    pub mst_enabled: Option<bool>,
}

/// Go `netlink.Veth`. `Default` is Go's zero value: `PeerTxQLen` 0, which Go
/// sends for the peer.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Veth {
    pub peer_name: String,
    pub peer_hardware_addr: Option<Vec<u8>>,
    pub peer_namespace: Option<Namespace>,
    pub peer_tx_q_len: i32,
    pub peer_num_tx_queues: u32,
    pub peer_num_rx_queues: u32,
    pub peer_mtu: u32,
}

/// Go `netlink.Macvlan` (and `Macvtap`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Macvlan {
    pub mode: MacvlanMode,
    /// Go `MACAddrs`: `None` until the kernel reports a count.
    pub mac_addrs: Option<Vec<Vec<u8>>>,
    pub bc_queue_len: u32,
    pub used_bc_queue_len: u32,
}

/// Go `netlink.Vlan`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Vlan {
    pub vlan_id: i32,
    pub vlan_protocol: u16,
    pub ingress_qos_map: Option<Vec<(u32, u32)>>,
    pub egress_qos_map: Option<Vec<(u32, u32)>>,
    pub reorder_hdr: Option<bool>,
    pub gvrp: Option<bool>,
    pub loose_binding: Option<bool>,
    pub mvrp: Option<bool>,
    pub bridge_binding: Option<bool>,
}

/// Go `netlink.Tuntap`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Tuntap {
    /// TUNTAP_MODE_TUN or TUNTAP_MODE_TAP.
    pub mode: u16,
    /// TUNTAP_* flags.
    pub flags: u16,
    pub non_persist: bool,
    pub queues: i32,
    pub disabled_queues: i32,
    pub owner: u32,
    pub group: u32,
}

/// The concrete type of a link: Go's `Link` implementations. Kinds Veer only
/// ever reads are `Other` with the library's `Type()` string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LinkKind {
    /// No IFLA_INFO_KIND: a hardware device (`*netlink.Device`).
    Device,
    Dummy,
    Ifb,
    Bridge(Bridge),
    Vlan(Vlan),
    Veth(Veth),
    Macvlan(Macvlan),
    Macvtap(Macvlan),
    Vrf { table: u32 },
    Tuntap(Tuntap),
    Wireguard,
    /// gretap / ip6gretap: the type follows the local address.
    Gretap { local: Option<IpAddr> },
    /// gre / ip6gre.
    Gretun { local: Option<IpAddr> },
    /// vti / vti6.
    Vti { local: Option<IpAddr> },
    /// A kind the library has a type for with a fixed `Type()` (vxlan, bond,
    /// ipvlan, ipvtap, geneve, ipip, ip6tnl, sit, gtp, xfrm, ipoib, can,
    /// bareudp, netkit) whose data Veer does not read.
    Other(&'static str),
    /// `*netlink.GenericLink`: any other kind, passed through.
    Generic(String),
}

/// A Go `netlink.Link`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Link {
    pub attrs: LinkAttrs,
    pub kind: LinkKind,
}

impl Link {
    pub fn new(attrs: LinkAttrs, kind: LinkKind) -> Link {
        Link { attrs, kind }
    }

    /// Go `link.Attrs()`.
    pub fn attrs(&self) -> &LinkAttrs {
        &self.attrs
    }

    pub fn attrs_mut(&mut self) -> &mut LinkAttrs {
        &mut self.attrs
    }

    /// Go `link.Type()`.
    pub fn link_type(&self) -> String {
        let v6 = |local: &Option<IpAddr>| local.as_ref().and_then(goip::to4).is_none();
        match &self.kind {
            LinkKind::Device => "device".into(),
            LinkKind::Dummy => "dummy".into(),
            LinkKind::Ifb => "ifb".into(),
            LinkKind::Bridge(_) => "bridge".into(),
            LinkKind::Vlan(_) => "vlan".into(),
            LinkKind::Veth(_) => "veth".into(),
            LinkKind::Macvlan(_) => "macvlan".into(),
            LinkKind::Macvtap(_) => "macvtap".into(),
            LinkKind::Vrf { .. } => "vrf".into(),
            LinkKind::Tuntap(_) => "tuntap".into(),
            LinkKind::Wireguard => "wireguard".into(),
            LinkKind::Gretap { local } => if v6(local) { "ip6gretap" } else { "gretap" }.into(),
            LinkKind::Gretun { local } => if v6(local) { "ip6gre" } else { "gre" }.into(),
            LinkKind::Vti { local } => if v6(local) { "vti6" } else { "vti" }.into(),
            LinkKind::Other(kind) => (*kind).into(),
            LinkKind::Generic(kind) => kind.clone(),
        }
    }
}

/// Go `linkFlags`.
pub fn link_flags(raw_flags: u32) -> u32 {
    let mut f = 0;
    if raw_flags & IFF_UP != 0 {
        f |= FLAG_UP;
    }
    if raw_flags & IFF_BROADCAST != 0 {
        f |= FLAG_BROADCAST;
    }
    if raw_flags & IFF_LOOPBACK != 0 {
        f |= FLAG_LOOPBACK;
    }
    if raw_flags & IFF_POINTOPOINT != 0 {
        f |= FLAG_POINT_TO_POINT;
    }
    if raw_flags & IFF_MULTICAST != 0 {
        f |= FLAG_MULTICAST;
    }
    if raw_flags & IFF_RUNNING != 0 {
        f |= FLAG_RUNNING;
    }
    f
}

/// Go `(*nl.IfInfomsg).EncapType()`.
pub fn encap_type(ty: u16) -> String {
    let name = match ty {
        0 => "generic",
        0x1 => "ether",
        0x2 => "eether",
        0x3 => "ax25",
        0x4 => "pronet",
        0x5 => "chaos",
        0x6 => "ieee802",
        0x7 => "arcnet",
        0x8 => "atalk",
        0xf => "dlci",
        0x13 => "atm",
        0x17 => "metricom",
        0x18 => "ieee1394",
        0x20 => "infiniband",
        0x100 => "slip",
        0x101 => "cslip",
        0x102 => "slip6",
        0x103 => "cslip6",
        0x104 => "rsrvd",
        0x108 => "adapt",
        0x10e => "rose",
        0x10f => "x25",
        0x110 => "hwx25",
        0x200 => "ppp",
        0x201 => "hdlc",
        0x204 => "lapb",
        0x205 => "ddcmp",
        0x206 => "rawhdlc",
        0x300 => "ipip",
        0x301 => "tunnel6",
        0x302 => "frad",
        0x303 => "skip",
        0x304 => "loopback",
        0x305 => "ltalk",
        0x306 => "fddi",
        0x307 => "bif",
        0x308 => "sit",
        0x309 => "ip/ddp",
        0x30a => "gre",
        0x30b => "pimreg",
        0x30c => "hippi",
        0x30d => "ash",
        0x30e => "econet",
        0x30f => "irda",
        0x310 => "fcpp",
        0x311 => "fcal",
        0x312 => "fcpl",
        0x313 => "fcfb0",
        0x314..=0x31f => return format!("fcfb{}", ty - 0x313),
        0x320 => "tr",
        0x321 => "ieee802.11",
        0x322 => "ieee802.11/prism",
        0x323 => "ieee802.11/radiotap",
        0x324 => "ieee802.15.4",
        65534 => "none",
        65535 => "void",
        _ => return format!("unknown{ty}"),
    };
    name.to_string()
}

/// The error of [`link_deserialize`]: an attribute that does not parse.
fn parse_err() -> anyhow::Error {
    anyhow::Error::new(super::Errno(libc_einval()))
}

pub(crate) fn libc_einval() -> i32 {
    22
}

/// Go `LinkDeserialize(hdr, m)`, without the bridge port info
/// (IFLA_PROTINFO), VF list and bond/VRF slave data, which Veer never reads.
/// `sysfs` reads /sys/class/net/<name>/<prop> for the tuntap fallback
/// (`None` on hosts without sysfs).
pub fn link_deserialize(m: &[u8], sysfs: &dyn Fn(&str, &str) -> Option<i64>) -> Result<Link> {
    let msg = IfInfomsg::deserialize(m);
    let attrs = nl::parse_route_attr(m.get(nl::SIZEOF_IFINFOMSG..).unwrap_or(&[])).map_err(|_| parse_err())?;

    let mut base = LinkAttrs::new();
    base.index = msg.index;
    base.raw_flags = msg.flags;
    base.flags = link_flags(msg.flags);
    base.encap_type = encap_type(msg.ty);
    base.net_ns_id = -1;
    if msg.flags & IFF_ALLMULTI != 0 {
        base.allmulti = 1;
    }
    if msg.flags & IFF_MULTICAST != 0 {
        base.multi = 1;
    }

    let mut kind: Option<LinkKind> = None;
    let mut link_type = String::new();
    let mut slave_kind = String::new();
    let mut stats32: Option<LinkStatistics> = None;
    let mut stats64: Option<LinkStatistics> = None;
    for attr in &attrs {
        match attr.ty {
            IFLA_LINKINFO => {
                let infos = nl::parse_route_attr(&attr.value).map_err(|_| parse_err())?;
                for info in &infos {
                    match info.ty {
                        IFLA_INFO_KIND => {
                            link_type = nl::string_without_last(&info.value);
                            kind = Some(kind_for(&link_type));
                        }
                        IFLA_INFO_DATA => {
                            let data = nl::parse_route_attr(&info.value).map_err(|_| parse_err())?;
                            if let Some(kind) = kind.as_mut() {
                                parse_kind_data(kind, &link_type, &data);
                            }
                        }
                        IFLA_INFO_SLAVE_KIND => slave_kind = nl::string_without_last(&info.value),
                        // The kernel puts the slave kind first.
                        IFLA_INFO_SLAVE_DATA if slave_kind == "bridge" => {
                            let data = nl::parse_route_attr(&info.value).map_err(|_| parse_err())?;
                            for datum in &data {
                                if datum.ty == IFLA_BRPORT_STATE {
                                    base.bridge_port_state = datum.value.first().copied();
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
            IFLA_ADDRESS => {
                if attr.value.iter().any(|&b| b != 0) {
                    base.hardware_addr = Some(attr.value.clone());
                }
            }
            IFLA_IFNAME => base.name = nl::string_without_last(&attr.value),
            IFLA_MTU => base.mtu = nl::native_u32(&attr.value) as i32,
            IFLA_PROMISCUITY => base.promisc = nl::native_u32(&attr.value) as i32,
            IFLA_LINK => base.parent_index = nl::native_u32(&attr.value) as i32,
            IFLA_MASTER => base.master_index = nl::native_u32(&attr.value) as i32,
            IFLA_TXQLEN => base.tx_q_len = nl::native_u32(&attr.value) as i32,
            IFLA_IFALIAS => base.alias = nl::string_without_last(&attr.value),
            IFLA_STATS => stats32 = Some(LinkStatistics::parse32(&attr.value).ok_or_else(|| anyhow!("unexpected EOF"))?),
            IFLA_STATS64 => stats64 = Some(LinkStatistics::parse64(&attr.value).ok_or_else(|| anyhow!("unexpected EOF"))?),
            IFLA_XDP => base.xdp = Some(parse_link_xdp(&attr.value)?),
            t if t == IFLA_PROP_LIST | nl::NLA_F_NESTED => {
                let props = nl::parse_route_attr(&attr.value).map_err(|_| parse_err())?;
                let mut names = Vec::new();
                for prop in &props {
                    if prop.ty == IFLA_ALT_IFNAME {
                        names.push(nl::bytes_to_string(&prop.value));
                    }
                }
                base.alt_names = Some(names);
            }
            IFLA_OPERSTATE => base.oper_state = LinkOperState(attr.value.first().copied().unwrap_or(0)),
            IFLA_PHYS_SWITCH_ID => base.phys_switch_id = nl::native_u32(&attr.value) as i32,
            IFLA_LINK_NETNSID => base.net_ns_id = nl::native_u32(&attr.value) as i32,
            IFLA_TSO_MAX_SEGS => base.tso_max_segs = nl::native_u32(&attr.value),
            IFLA_TSO_MAX_SIZE => base.tso_max_size = nl::native_u32(&attr.value),
            IFLA_GSO_MAX_SEGS => base.gso_max_segs = nl::native_u32(&attr.value),
            IFLA_GSO_MAX_SIZE => base.gso_max_size = nl::native_u32(&attr.value),
            IFLA_GRO_MAX_SIZE => base.gro_max_size = nl::native_u32(&attr.value),
            IFLA_GSO_IPV4_MAX_SIZE => base.gso_ipv4_max_size = nl::native_u32(&attr.value),
            IFLA_GRO_IPV4_MAX_SIZE => base.gro_ipv4_max_size = nl::native_u32(&attr.value),
            IFLA_NUM_TX_QUEUES => base.num_tx_queues = nl::native_u32(&attr.value) as i32,
            IFLA_NUM_RX_QUEUES => base.num_rx_queues = nl::native_u32(&attr.value) as i32,
            IFLA_GROUP => base.group = nl::native_u32(&attr.value),
            IFLA_PERM_ADDRESS => {
                if attr.value.iter().any(|&b| b != 0) {
                    base.perm_hw_addr = Some(attr.value.clone());
                }
            }
            IFLA_PARENT_DEV_NAME => base.parent_dev = nl::string_without_last(&attr.value),
            IFLA_PARENT_DEV_BUS_NAME => base.parent_dev_bus = nl::string_without_last(&attr.value),
            _ => {}
        }
    }
    if stats64.is_some() {
        base.statistics = stats64;
    } else if stats32.is_some() {
        base.statistics = stats32;
    }

    let mut kind = kind.unwrap_or(LinkKind::Device);
    // If the tuntap attributes are not updated by netlink due to an older
    // driver, use sysfs.
    if link_type == "tun" {
        if let LinkKind::Tuntap(tuntap) = &mut kind {
            if tuntap.mode == 0 {
                if let Some(flags) = sysfs(&base.name, "tun_flags") {
                    let flags = flags as u32;
                    if flags & IFF_TUN != 0 {
                        tuntap.mode = TUNTAP_MODE_TUN;
                    } else if flags & IFF_TAP != 0 {
                        tuntap.mode = TUNTAP_MODE_TAP;
                    }
                    tuntap.non_persist = flags & IFF_PERSIST == 0;
                }
                if let Some(owner) = sysfs(&base.name, "owner").filter(|&v| v > 0) {
                    tuntap.owner = owner as u32;
                }
                if let Some(group) = sysfs(&base.name, "group").filter(|&v| v > 0) {
                    tuntap.group = group as u32;
                }
            }
        }
    }
    Ok(Link { attrs: base, kind })
}

fn kind_for(link_type: &str) -> LinkKind {
    match link_type {
        "dummy" => LinkKind::Dummy,
        "ifb" => LinkKind::Ifb,
        "bridge" => LinkKind::Bridge(Bridge::default()),
        "vlan" => LinkKind::Vlan(Vlan::default()),
        "netkit" => LinkKind::Other("netkit"),
        "veth" => LinkKind::Veth(Veth::default()),
        "wireguard" => LinkKind::Wireguard,
        "vxlan" => LinkKind::Other("vxlan"),
        "bond" => LinkKind::Other("bond"),
        "ipvlan" => LinkKind::Other("ipvlan"),
        "ipvtap" => LinkKind::Other("ipvtap"),
        "macvlan" => LinkKind::Macvlan(Macvlan::default()),
        "macvtap" => LinkKind::Macvtap(Macvlan::default()),
        "geneve" => LinkKind::Other("geneve"),
        "gretap" | "ip6gretap" => LinkKind::Gretap { local: None },
        "ipip" => LinkKind::Other("ipip"),
        "ip6tnl" => LinkKind::Other("ip6tnl"),
        "sit" => LinkKind::Other("sit"),
        "gre" | "ip6gre" => LinkKind::Gretun { local: None },
        "vti" | "vti6" => LinkKind::Vti { local: None },
        "vrf" => LinkKind::Vrf { table: 0 },
        "gtp" => LinkKind::Other("gtp"),
        "xfrm" => LinkKind::Other("xfrm"),
        "tun" => LinkKind::Tuntap(Tuntap::default()),
        "ipoib" => LinkKind::Other("ipoib"),
        "can" => LinkKind::Other("can"),
        "bareudp" => LinkKind::Other("bareudp"),
        other => LinkKind::Generic(other.to_string()),
    }
}

fn parse_kind_data(kind: &mut LinkKind, link_type: &str, data: &[nl::NetlinkRouteAttr]) {
    match (kind, link_type) {
        (LinkKind::Vlan(vlan), "vlan") => {
            for datum in data {
                match datum.ty {
                    IFLA_VLAN_ID => vlan.vlan_id = nl::native_u16(&datum.value) as i32,
                    IFLA_VLAN_FLAGS => {
                        let flags = nl::native_u32(&datum.value);
                        vlan.reorder_hdr = Some(flags & VLAN_FLAG_REORDER_HDR != 0);
                        vlan.gvrp = Some(flags & VLAN_FLAG_GVRP != 0);
                        vlan.loose_binding = Some(flags & VLAN_FLAG_LOOSE_BINDING != 0);
                        vlan.mvrp = Some(flags & VLAN_FLAG_MVRP != 0);
                        vlan.bridge_binding = Some(flags & VLAN_FLAG_BRIDGE_BINDING != 0);
                    }
                    IFLA_VLAN_EGRESS_QOS => vlan.egress_qos_map = parse_vlan_qos_map(&datum.value),
                    IFLA_VLAN_INGRESS_QOS => vlan.ingress_qos_map = parse_vlan_qos_map(&datum.value),
                    IFLA_VLAN_PROTOCOL => {
                        if datum.value.len() >= 2 {
                            vlan.vlan_protocol = u16::from_be_bytes([datum.value[0], datum.value[1]]);
                        }
                    }
                    _ => {}
                }
            }
        }
        (LinkKind::Macvlan(macv), "macvlan") | (LinkKind::Macvtap(macv), "macvtap") => {
            for datum in data {
                match datum.ty {
                    IFLA_MACVLAN_MODE => match nl::native_u32(&datum.value) {
                        1 => macv.mode = MacvlanMode::Private,
                        2 => macv.mode = MacvlanMode::Vepa,
                        4 => macv.mode = MacvlanMode::Bridge,
                        8 => macv.mode = MacvlanMode::Passthru,
                        16 => macv.mode = MacvlanMode::Source,
                        _ => {}
                    },
                    IFLA_MACVLAN_MACADDR_COUNT => macv.mac_addrs = Some(Vec::with_capacity(nl::native_u32(&datum.value) as usize)),
                    IFLA_MACVLAN_MACADDR_DATA => {
                        if let Ok(macs) = nl::parse_route_attr(&datum.value) {
                            let list = macv.mac_addrs.get_or_insert_with(Vec::new);
                            for mac in macs {
                                list.push(mac.value[..mac.value.len().min(6)].to_vec());
                            }
                        }
                    }
                    IFLA_MACVLAN_BC_QUEUE_LEN => macv.bc_queue_len = nl::native_u32(&datum.value),
                    IFLA_MACVLAN_BC_QUEUE_LEN_USED => macv.used_bc_queue_len = nl::native_u32(&datum.value),
                    _ => {}
                }
            }
        }
        (LinkKind::Vrf { table }, "vrf") => {
            for datum in data {
                if datum.ty == IFLA_VRF_TABLE {
                    *table = nl::native_u32(&datum.value);
                }
            }
        }
        (LinkKind::Bridge(br), "bridge") => {
            for datum in data {
                match datum.ty {
                    IFLA_BR_AGEING_TIME => br.ageing_time = Some(nl::native_u32(&datum.value)),
                    IFLA_BR_STP_STATE => br.stp_state = Some(nl::native_u32(&datum.value)),
                    IFLA_BR_HELLO_TIME => br.hello_time = Some(nl::native_u32(&datum.value)),
                    IFLA_BR_MCAST_SNOOPING => br.multicast_snooping = Some(datum.value.first() == Some(&1)),
                    IFLA_BR_VLAN_FILTERING => br.vlan_filtering = Some(datum.value.first() == Some(&1)),
                    IFLA_BR_VLAN_DEFAULT_PVID => br.vlan_default_pvid = Some(nl::native_u16(&datum.value)),
                    IFLA_BR_VLAN_PROTOCOL if datum.value.len() >= 2 => br.vlan_protocol = Some(u16::from_be_bytes([datum.value[0], datum.value[1]])),
                    // struct br_boolopt_multi { optval, optmask }.
                    IFLA_BR_MULTI_BOOLOPT if datum.value.len() >= 4 => {
                        br.mst_enabled = Some(nl::native_u32(&datum.value[..4]) & (1 << BR_BOOLOPT_MST_ENABLE) != 0)
                    }
                    IFLA_BR_GROUP_FWD_MASK => br.group_fwd_mask = Some(nl::native_u16(&datum.value)),
                    _ => {}
                }
            }
        }
        (LinkKind::Tuntap(tuntap), "tun") => {
            for datum in data {
                let first = datum.value.first().copied().unwrap_or(0);
                match datum.ty {
                    IFLA_TUN_OWNER => tuntap.owner = nl::native_u32(&datum.value),
                    IFLA_TUN_GROUP => tuntap.group = nl::native_u32(&datum.value),
                    IFLA_TUN_TYPE => tuntap.mode = first as u16,
                    IFLA_TUN_PI => {
                        if first == 0 {
                            tuntap.flags |= TUNTAP_NO_PI;
                        }
                    }
                    IFLA_TUN_VNET_HDR => {
                        if first == 1 {
                            tuntap.flags |= TUNTAP_VNET_HDR;
                        }
                    }
                    IFLA_TUN_PERSIST => tuntap.non_persist = first == 0,
                    IFLA_TUN_MULTI_QUEUE => {
                        if first == 1 {
                            tuntap.flags |= TUNTAP_MULTI_QUEUE;
                        }
                    }
                    IFLA_TUN_NUM_QUEUES => tuntap.queues = nl::native_u32(&datum.value) as i32,
                    IFLA_TUN_NUM_DISABLED_QUEUES => tuntap.disabled_queues = nl::native_u32(&datum.value) as i32,
                    _ => {}
                }
            }
        }
        (LinkKind::Gretap { local }, "gretap" | "ip6gretap") | (LinkKind::Gretun { local }, "gre" | "ip6gre") => {
            for datum in data {
                if datum.ty == IFLA_GRE_LOCAL {
                    *local = goip::ip_from_bytes(&datum.value);
                }
            }
        }
        (LinkKind::Vti { local }, "vti" | "vti6") => {
            for datum in data {
                if datum.ty == IFLA_VTI_LOCAL {
                    *local = goip::ip_from_bytes(&datum.value);
                }
            }
        }
        _ => {}
    }
}

fn parse_vlan_qos_map(data: &[u8]) -> Option<Vec<(u32, u32)>> {
    let values = nl::parse_route_attr(data).ok()?;
    let mut out = Vec::new();
    for value in values {
        if value.ty == IFLA_VLAN_QOS_MAPPING && value.value.len() >= 8 {
            out.push((nl::native_u32(&value.value[0..4]), nl::native_u32(&value.value[4..8])));
        }
    }
    Some(out)
}

fn parse_link_xdp(data: &[u8]) -> Result<LinkXdp> {
    let attrs = nl::parse_route_attr(data).map_err(|_| parse_err())?;
    let mut xdp = LinkXdp::default();
    for attr in attrs {
        match attr.ty {
            IFLA_XDP_FD => xdp.fd = nl::native_u32(&attr.value) as i32,
            IFLA_XDP_ATTACHED => {
                xdp.attach_mode = attr.value.first().copied().unwrap_or(0) as u32;
                xdp.attached = xdp.attach_mode != 0;
            }
            IFLA_XDP_FLAGS => xdp.flags = nl::native_u32(&attr.value),
            IFLA_XDP_PROG_ID => xdp.prog_id = nl::native_u32(&attr.value),
            _ => {}
        }
    }
    Ok(xdp)
}

fn bool_to_byte(v: bool) -> Vec<u8> {
    vec![v as u8]
}

/// The RTM_NEWLINK request of Go `linkModify(link, flags)` for every kind
/// but tuntap (which is created with ioctls). The caller has resolved the
/// index (Go `ensureIndex`) where it needs one.
pub fn link_modify_request(link: &Link, flags: u16) -> Result<NetlinkRequest> {
    let base = &link.attrs;
    if base.name.is_empty() {
        return Err(anyhow!("LinkAttrs.Name cannot be empty"));
    }
    let mut req = NetlinkRequest::new(nl::RTM_NEWLINK, flags);
    let mut msg = IfInfomsg::new(0);
    if base.flags & FLAG_UP != 0 {
        msg.change = IFF_UP;
        msg.flags = IFF_UP;
    }
    if base.flags & FLAG_BROADCAST != 0 {
        msg.change |= IFF_BROADCAST;
        msg.flags |= IFF_BROADCAST;
    }
    if base.flags & FLAG_LOOPBACK != 0 {
        msg.change |= IFF_LOOPBACK;
        msg.flags |= IFF_LOOPBACK;
    }
    if base.flags & FLAG_POINT_TO_POINT != 0 {
        msg.change |= IFF_POINTOPOINT;
        msg.flags |= IFF_POINTOPOINT;
    }
    if base.flags & FLAG_MULTICAST != 0 {
        msg.change |= IFF_MULTICAST;
        msg.flags |= IFF_MULTICAST;
    }
    if base.index != 0 {
        msg.index = base.index;
    }
    req.add_data(msg.data());

    let link_type = link.link_type();
    if base.parent_index != 0 {
        req.add_attr(RtAttr::new(IFLA_LINK, nl::put_u32(base.parent_index as u32)));
    } else if link_type == "ipvlan" || link_type == "ipoib" {
        return Err(anyhow!("Can't create {link_type} link without ParentIndex"));
    }
    req.add_attr(RtAttr::new(IFLA_IFNAME, nl::zero_terminated(&base.name)));
    if !base.alias.is_empty() {
        req.add_attr(RtAttr::new(IFLA_IFALIAS, base.alias.as_bytes().to_vec()));
    }
    if base.mtu > 0 {
        req.add_attr(RtAttr::new(IFLA_MTU, nl::put_u32(base.mtu as u32)));
    }
    if base.tx_q_len >= 0 {
        req.add_attr(RtAttr::new(IFLA_TXQLEN, nl::put_u32(base.tx_q_len as u32)));
    }
    if let Some(hw) = &base.hardware_addr {
        req.add_attr(RtAttr::new(IFLA_ADDRESS, hw.clone()));
    }
    if base.num_tx_queues > 0 {
        req.add_attr(RtAttr::new(IFLA_NUM_TX_QUEUES, nl::put_u32(base.num_tx_queues as u32)));
    }
    if base.num_rx_queues > 0 {
        req.add_attr(RtAttr::new(IFLA_NUM_RX_QUEUES, nl::put_u32(base.num_rx_queues as u32)));
    }
    if base.gso_max_segs > 0 {
        req.add_attr(RtAttr::new(IFLA_GSO_MAX_SEGS, nl::put_u32(base.gso_max_segs)));
    }
    if base.gso_max_size > 0 {
        req.add_attr(RtAttr::new(IFLA_GSO_MAX_SIZE, nl::put_u32(base.gso_max_size)));
    }
    if base.gro_max_size > 0 {
        req.add_attr(RtAttr::new(IFLA_GRO_MAX_SIZE, nl::put_u32(base.gro_max_size)));
    }
    if base.gso_ipv4_max_size > 0 {
        req.add_attr(RtAttr::new(IFLA_GSO_IPV4_MAX_SIZE, nl::put_u32(base.gso_ipv4_max_size)));
    }
    if base.gro_ipv4_max_size > 0 {
        req.add_attr(RtAttr::new(IFLA_GRO_IPV4_MAX_SIZE, nl::put_u32(base.gro_ipv4_max_size)));
    }
    if base.group > 0 {
        req.add_attr(RtAttr::new(IFLA_GROUP, nl::put_u32(base.group)));
    }
    if let Some(ns) = base.namespace {
        req.add_attr(namespace_attr(ns));
    }
    if let Some(xdp) = &base.xdp {
        req.add_attr(xdp_attrs(xdp.fd, xdp.flags));
    }

    let mut link_info = RtAttr::new(IFLA_LINKINFO, Vec::new());
    link_info.add_rt_attr(IFLA_INFO_KIND, link_type.as_bytes().to_vec());
    match &link.kind {
        LinkKind::Vlan(vlan) => {
            let data = link_info.add_rt_attr(IFLA_INFO_DATA, Vec::new());
            data.add_rt_attr(IFLA_VLAN_ID, nl::put_u16(vlan.vlan_id as u16));
            let (mut vlan_flags, mut vlan_flags_mask) = (0u32, 0u32);
            for (setting, flag) in [
                (vlan.reorder_hdr, VLAN_FLAG_REORDER_HDR),
                (vlan.gvrp, VLAN_FLAG_GVRP),
                (vlan.mvrp, VLAN_FLAG_MVRP),
                (vlan.loose_binding, VLAN_FLAG_LOOSE_BINDING),
                (vlan.bridge_binding, VLAN_FLAG_BRIDGE_BINDING),
            ] {
                if let Some(on) = setting {
                    vlan_flags_mask |= flag;
                    if on {
                        vlan_flags |= flag;
                    } else {
                        vlan_flags &= !flag;
                    }
                }
            }
            let mut flags_value = nl::put_u32(vlan_flags);
            flags_value.extend_from_slice(&nl::put_u32(vlan_flags_mask));
            data.add_rt_attr(IFLA_VLAN_FLAGS, flags_value);
            // Go ranges over the QoS maps, whose order is random; the
            // pairs go out here in the order given.
            for (ty, map) in [(IFLA_VLAN_INGRESS_QOS, &vlan.ingress_qos_map), (IFLA_VLAN_EGRESS_QOS, &vlan.egress_qos_map)] {
                if let Some(map) = map {
                    let attr = data.add_rt_attr(ty, Vec::new());
                    for (from, to) in map {
                        let mut v = nl::put_u32(*from);
                        v.extend_from_slice(&nl::put_u32(*to));
                        attr.add_rt_attr(IFLA_VLAN_QOS_MAPPING, v);
                    }
                }
            }
            if vlan.vlan_protocol != VLAN_PROTOCOL_UNKNOWN {
                data.add_rt_attr(IFLA_VLAN_PROTOCOL, vlan.vlan_protocol.to_be_bytes().to_vec());
            }
        }
        LinkKind::Veth(veth) => {
            let data = link_info.add_rt_attr(IFLA_INFO_DATA, Vec::new());
            let peer = data.add_rt_attr(VETH_INFO_PEER, Vec::new());
            peer.add_child(IfInfomsg::new(0).data());
            peer.add_rt_attr(IFLA_IFNAME, nl::zero_terminated(&veth.peer_name));
            if veth.peer_tx_q_len >= 0 {
                peer.add_rt_attr(IFLA_TXQLEN, nl::put_u32(veth.peer_tx_q_len as u32));
            } else if base.tx_q_len >= 0 {
                peer.add_rt_attr(IFLA_TXQLEN, nl::put_u32(base.tx_q_len as u32));
            }
            if veth.peer_num_tx_queues > 0 {
                peer.add_rt_attr(IFLA_NUM_TX_QUEUES, nl::put_u32(veth.peer_num_tx_queues));
            } else if base.num_tx_queues > 0 {
                peer.add_rt_attr(IFLA_NUM_TX_QUEUES, nl::put_u32(base.num_tx_queues as u32));
            }
            if veth.peer_num_rx_queues > 0 {
                peer.add_rt_attr(IFLA_NUM_RX_QUEUES, nl::put_u32(veth.peer_num_rx_queues));
            } else if base.num_rx_queues > 0 {
                peer.add_rt_attr(IFLA_NUM_RX_QUEUES, nl::put_u32(base.num_rx_queues as u32));
            }
            if veth.peer_mtu > 0 {
                peer.add_rt_attr(IFLA_MTU, nl::put_u32(veth.peer_mtu));
            } else if base.mtu > 0 {
                peer.add_rt_attr(IFLA_MTU, nl::put_u32(base.mtu as u32));
            }
            if let Some(hw) = &veth.peer_hardware_addr {
                peer.add_rt_attr(IFLA_ADDRESS, hw.clone());
            }
            if let Some(ns) = veth.peer_namespace {
                let attr = namespace_attr(ns);
                peer.add_rt_attr(attr.ty, attr.data);
            }
        }
        LinkKind::Macvlan(macvlan) | LinkKind::Macvtap(macvlan) => {
            if macvlan.mode != MacvlanMode::Default || macvlan.bc_queue_len > 0 {
                let data = link_info.add_rt_attr(IFLA_INFO_DATA, Vec::new());
                if macvlan.mode != MacvlanMode::Default {
                    data.add_rt_attr(IFLA_MACVLAN_MODE, nl::put_u32(macvlan.mode.kernel_value()));
                }
                if macvlan.bc_queue_len > 0 {
                    data.add_rt_attr(IFLA_MACVLAN_BC_QUEUE_LEN, nl::put_u32(macvlan.bc_queue_len));
                }
            }
        }
        LinkKind::Vrf { table } => {
            let data = link_info.add_rt_attr(IFLA_INFO_DATA, Vec::new());
            data.add_rt_attr(IFLA_VRF_TABLE, nl::put_u32(*table));
        }
        LinkKind::Bridge(bridge) => {
            let data = link_info.add_rt_attr(IFLA_INFO_DATA, Vec::new());
            if let Some(v) = bridge.multicast_snooping {
                data.add_rt_attr(IFLA_BR_MCAST_SNOOPING, bool_to_byte(v));
            }
            if let Some(v) = bridge.ageing_time {
                data.add_rt_attr(IFLA_BR_AGEING_TIME, nl::put_u32(v));
            }
            if let Some(v) = bridge.hello_time {
                data.add_rt_attr(IFLA_BR_HELLO_TIME, nl::put_u32(v));
            }
            if let Some(v) = bridge.vlan_filtering {
                data.add_rt_attr(IFLA_BR_VLAN_FILTERING, bool_to_byte(v));
            }
            if let Some(v) = bridge.vlan_default_pvid {
                data.add_rt_attr(IFLA_BR_VLAN_DEFAULT_PVID, nl::put_u16(v));
            }
            if let Some(v) = bridge.group_fwd_mask {
                data.add_rt_attr(IFLA_BR_GROUP_FWD_MASK, nl::put_u16(v));
            }
        }
        LinkKind::Device | LinkKind::Dummy | LinkKind::Ifb | LinkKind::Wireguard | LinkKind::Generic(_) => {}
        LinkKind::Tuntap(_) => return Err(anyhow!("tuntap links are created with ioctls, not RTM_NEWLINK")),
        LinkKind::Gretap { .. } | LinkKind::Gretun { .. } | LinkKind::Vti { .. } | LinkKind::Other(_) => {
            // Go adds kind-specific attributes for these; Veer never creates
            // them, so the port does not either.
            return Err(anyhow!("creating {link_type} links is not supported by the Rust netlink layer"));
        }
    }
    req.add_attr(link_info);
    Ok(req)
}

fn namespace_attr(ns: Namespace) -> RtAttr {
    match ns {
        Namespace::Pid(pid) => RtAttr::new(IFLA_NET_NS_PID, nl::put_u32(pid as u32)),
        Namespace::Fd(fd) => RtAttr::new(IFLA_NET_NS_FD, nl::put_u32(fd as u32)),
    }
}

/// Go `addXdpAttrs`.
pub fn xdp_attrs(fd: i32, flags: u32) -> RtAttr {
    let mut attrs = RtAttr::new(IFLA_XDP | nl::NLA_F_NESTED, Vec::new());
    attrs.add_rt_attr(IFLA_XDP_FD, nl::put_u32(fd as u32));
    if flags != 0 {
        attrs.add_rt_attr(IFLA_XDP_FLAGS, nl::put_u32(flags));
    }
    attrs
}

/// A request carrying only an ifinfomsg for `index` and, optionally, one
/// attribute: the shape of every `LinkSet*` setter.
pub fn link_set_request(ty: u16, index: i32, change: u32, flags: u32, attr: Option<RtAttr>) -> NetlinkRequest {
    let mut req = NetlinkRequest::new(ty, nl::NLM_F_ACK);
    let mut msg = IfInfomsg::new(0);
    msg.index = index;
    msg.change = change;
    msg.flags = flags;
    req.add_data(msg.data());
    if let Some(attr) = attr {
        req.add_attr(attr);
    }
    req
}

/// The RTM_GETLINK request of Go `LinkByIndex`.
pub fn link_by_index_request(index: i32) -> NetlinkRequest {
    let mut req = NetlinkRequest::new(nl::RTM_GETLINK, nl::NLM_F_ACK);
    let mut msg = IfInfomsg::new(0);
    msg.index = index;
    req.add_data(msg.data());
    req.add_attr(RtAttr::new(IFLA_EXT_MASK, nl::put_u32(RTEXT_FILTER_VF)));
    req
}

/// The RTM_GETLINK request of Go `LinkByName`; names longer than 15 bytes go
/// out as IFLA_ALT_IFNAME.
pub fn link_by_name_request(name: &str) -> NetlinkRequest {
    let mut req = NetlinkRequest::new(nl::RTM_GETLINK, nl::NLM_F_ACK);
    req.add_data(IfInfomsg::new(0).data());
    req.add_attr(RtAttr::new(IFLA_EXT_MASK, nl::put_u32(RTEXT_FILTER_VF)));
    let ty = if name.len() > 15 { IFLA_ALT_IFNAME } else { IFLA_IFNAME };
    req.add_attr(RtAttr::new(ty, nl::zero_terminated(name)));
    req
}

/// The RTM_GETLINK dump of Go `LinkList`.
pub fn link_list_request() -> NetlinkRequest {
    let mut req = NetlinkRequest::new(nl::RTM_GETLINK, nl::NLM_F_DUMP);
    req.add_data(IfInfomsg::new(0).data());
    req.add_attr(RtAttr::new(IFLA_EXT_MASK, nl::put_u32(RTEXT_FILTER_VF)));
    req
}

/// The RTM_DELLINK request of Go `LinkDel`.
pub fn link_del_request(index: i32) -> NetlinkRequest {
    link_set_request(nl::RTM_DELLINK, index, 0, 0, None)
}

