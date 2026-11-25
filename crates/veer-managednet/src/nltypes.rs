//! The netlink values of github.com/vishvananda/netlink v1.3.1 that
//! internal/managednet passes around (`netlink.Link`, `netlink.Addr`,
//! `netlink.Neigh` and the library's errors). Portable, so the repair
//! interfaces build everywhere; the calls themselves are in `nl` (Linux).
//!
// RIIR-NEEDS: veer-sys (netlink types); replace with its types once ready.

use std::fmt;

use crate::gocompat::{self, IPNet, IP};

/// The errors of the Go netlink library, printed the same way.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NlError {
    /// `syscall.Errno`.
    Errno(i32),
    /// `netlink.LinkNotFoundError` (its text, e.g. `Link not found`).
    LinkNotFound(String),
    /// `netlink.ErrDumpInterrupted`.
    DumpInterrupted,
    /// Any other library error text.
    Other(String),
}

impl fmt::Display for NlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            NlError::Errno(code) => f.write_str(&gocompat::errno_text(*code)),
            NlError::LinkNotFound(text) | NlError::Other(text) => f.write_str(text),
            NlError::DumpInterrupted => f.write_str("results may be incomplete or inconsistent"),
        }
    }
}

impl std::error::Error for NlError {}

impl NlError {
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) fn from_io(err: std::io::Error) -> NlError {
        match err.raw_os_error() {
            Some(code) => NlError::Errno(code),
            None => NlError::Other(err.to_string()),
        }
    }

    /// Go `errors.Is(err, unix.Exxx)`.
    pub fn is_errno(&self, code: i32) -> bool {
        matches!(self, NlError::Errno(c) if *c == code)
    }
}

pub type NlResult<T> = Result<T, NlError>;

/// `netlink.LinkXdp` as parsed from a link dump.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LinkXdp {
    pub fd: i32,
    pub attached: bool,
    pub attach_mode: u32,
    pub flags: u32,
    pub prog_id: u32,
}

/// The `netlink.Bridge` fields parsed from IFLA_INFO_DATA.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BridgeAttrs {
    pub multicast_snooping: Option<bool>,
    pub ageing_time: Option<u32>,
    pub hello_time: Option<u32>,
    pub vlan_filtering: Option<bool>,
    pub vlan_default_pvid: Option<u16>,
    pub group_fwd_mask: Option<u16>,
}

/// `netlink.Link` (the `LinkAttrs` fields the library re-sends and this
/// crate reads).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Link {
    pub index: i32,
    pub name: String,
    pub raw_flags: u32,
    /// `ifi_type` (ARPHRD_*).
    pub encap_type: u16,
    pub master_index: i32,
    pub parent_index: i32,
    pub mtu: i32,
    pub tx_qlen: i32,
    pub alias: String,
    /// Only set when non-zero, as the library does.
    pub hardware_addr: Option<Vec<u8>>,
    pub alt_names: Vec<String>,
    pub num_tx_queues: i32,
    pub num_rx_queues: i32,
    pub gso_max_segs: u32,
    pub gso_max_size: u32,
    pub gro_max_size: u32,
    pub gso_ipv4_max_size: u32,
    pub gro_ipv4_max_size: u32,
    pub group: u32,
    pub xdp: Option<LinkXdp>,
    /// IFLA_INFO_KIND, empty without link info.
    pub kind: String,
    /// Set for kind `bridge`.
    pub bridge: Option<BridgeAttrs>,
}

impl Default for Link {
    fn default() -> Link {
        // Go NewLinkAttrs: TxQLen -1.
        Link {
            index: 0,
            name: String::new(),
            raw_flags: 0,
            encap_type: 0,
            master_index: 0,
            parent_index: 0,
            mtu: 0,
            tx_qlen: -1,
            alias: String::new(),
            hardware_addr: None,
            alt_names: Vec::new(),
            num_tx_queues: 0,
            num_rx_queues: 0,
            gso_max_segs: 0,
            gso_max_size: 0,
            gro_max_size: 0,
            gso_ipv4_max_size: 0,
            gro_ipv4_max_size: 0,
            group: 0,
            xdp: None,
            kind: String::new(),
            bridge: None,
        }
    }
}

impl Link {
    /// Go `Link.Type()`: the link kind, `device` without link info,
    /// `tuntap` for `tun`.
    // Other kinds the library renames (GRE/VTI by family, ...) never reach
    // the checks in this crate, which only compare with `bridge`.
    pub fn link_type(&self) -> &str {
        match self.kind.as_str() {
            "" => "device",
            "tun" => "tuntap",
            kind => kind,
        }
    }

    pub fn hardware_addr_bytes(&self) -> &[u8] {
        self.hardware_addr.as_deref().unwrap_or(&[])
    }
}

/// `netlink.Addr` (the fields this crate reads).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Addr {
    pub ipnet: Option<IPNet>,
    pub peer: Option<IPNet>,
    pub link_index: i32,
    pub label: String,
    pub broadcast: IP,
    pub flags: i32,
}

/// `netlink.Neigh` (the fields this crate reads).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Neigh {
    pub link_index: i32,
    pub family: i32,
    pub state: i32,
    pub neigh_type: i32,
    pub flags: i32,
    pub ip: IP,
    pub hardware_addr: Vec<u8>,
    pub ll_ip_addr: IP,
    pub master_index: i32,
}
