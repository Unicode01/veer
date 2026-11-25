//! Generic netlink: github.com/vishvananda/netlink v1.3.1 genetlink.go and
//! genetlink_linux.go (`GenlFamilyGet`, `GenlFamilyList`), with the fix the
//! Go code ends up with: the 4-byte genl header always carries a zero
//! reserved field. The library's `nl.Genlmsg` holds two bytes but serializes
//! four through unsafe, so its reserved field picks up whatever memory
//! follows; the ctrl family ignores it but the netdev family answers a
//! non-zero one with EINVAL (internal/kernelcap/xdp_native_linux.go).
//! Portable.

use anyhow::Result;

use super::nl::{self, NetlinkRequest, RtAttr};

pub const GENL_ID_CTRL: u16 = 0x10;
pub const GENL_CTRL_VERSION: u8 = 2;
pub const GENL_CTRL_CMD_GETFAMILY: u8 = 3;

const GENL_CTRL_ATTR_FAMILY_ID: u16 = 1;
const GENL_CTRL_ATTR_FAMILY_NAME: u16 = 2;
const GENL_CTRL_ATTR_VERSION: u16 = 3;
const GENL_CTRL_ATTR_HDRSIZE: u16 = 4;
const GENL_CTRL_ATTR_MAXATTR: u16 = 5;
const GENL_CTRL_ATTR_OPS: u16 = 6;
const GENL_CTRL_ATTR_MCAST_GROUPS: u16 = 7;
const GENL_CTRL_ATTR_OP_ID: u16 = 1;
const GENL_CTRL_ATTR_OP_FLAGS: u16 = 2;
const GENL_CTRL_ATTR_MCAST_GRP_NAME: u16 = 1;
const GENL_CTRL_ATTR_MCAST_GRP_ID: u16 = 2;

/// Go `netlink.GenlOp`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct GenlOp {
    pub id: u32,
    pub flags: u32,
}

/// Go `netlink.GenlMulticastGroup`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GenlMulticastGroup {
    pub id: u32,
    pub name: String,
}

/// Go `netlink.GenlFamily`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GenlFamily {
    pub id: u16,
    pub hdr_size: u32,
    pub name: String,
    pub version: u32,
    pub max_attr: u32,
    pub ops: Vec<GenlOp>,
    pub groups: Vec<GenlMulticastGroup>,
}

/// The 4-byte generic netlink header with its reserved field zeroed.
pub fn genl_header(cmd: u8, version: u8) -> [u8; 4] {
    [cmd, version, 0, 0]
}

/// A generic netlink request: the netlink header, the genl header (reserved
/// zero) and nothing else yet.
pub fn genl_request(family_id: u16, flags: u16, cmd: u8, version: u8) -> NetlinkRequest {
    let mut req = NetlinkRequest::new(family_id, flags);
    req.add_raw_data(&genl_header(cmd, version));
    req
}

/// The CTRL_CMD_GETFAMILY request of Go `GenlFamilyGet(name)`. The genl
/// header goes first, as data, so the name attribute follows it.
pub fn genl_family_get_request(name: &str) -> NetlinkRequest {
    let mut req = NetlinkRequest::new(GENL_ID_CTRL, 0);
    req.add_data(nl::RequestData::Raw(genl_header(GENL_CTRL_CMD_GETFAMILY, GENL_CTRL_VERSION).to_vec()));
    req.add_attr(RtAttr::new(GENL_CTRL_ATTR_FAMILY_NAME, nl::zero_terminated(name)));
    req
}

/// The dump of Go `GenlFamilyList`.
pub fn genl_family_list_request() -> NetlinkRequest {
    let mut req = NetlinkRequest::new(GENL_ID_CTRL, nl::NLM_F_DUMP);
    req.add_data(nl::RequestData::Raw(genl_header(GENL_CTRL_CMD_GETFAMILY, GENL_CTRL_VERSION).to_vec()));
    req
}

fn einval() -> anyhow::Error {
    anyhow::Error::new(super::Errno(super::link::libc_einval()))
}

/// Go `parseFamilies`.
pub fn parse_families(msgs: &[Vec<u8>]) -> Result<Vec<GenlFamily>> {
    let mut families = Vec::with_capacity(msgs.len());
    for m in msgs {
        let attrs = nl::parse_route_attr(m.get(nl::SIZEOF_GENLMSG..).unwrap_or(&[])).map_err(|_| einval())?;
        let mut family = GenlFamily::default();
        for a in &attrs {
            match a.ty {
                GENL_CTRL_ATTR_FAMILY_NAME => family.name = nl::bytes_to_string(&a.value),
                GENL_CTRL_ATTR_FAMILY_ID => family.id = nl::native_u16(&a.value),
                GENL_CTRL_ATTR_VERSION => family.version = nl::native_u32(&a.value),
                GENL_CTRL_ATTR_HDRSIZE => family.hdr_size = nl::native_u32(&a.value),
                GENL_CTRL_ATTR_MAXATTR => family.max_attr = nl::native_u32(&a.value),
                GENL_CTRL_ATTR_OPS => {
                    for op_attr in nl::parse_route_attr(&a.value).map_err(|_| einval())? {
                        let mut op = GenlOp::default();
                        for na in nl::parse_route_attr(&op_attr.value).map_err(|_| einval())? {
                            match na.ty {
                                GENL_CTRL_ATTR_OP_ID => op.id = nl::native_u32(&na.value),
                                GENL_CTRL_ATTR_OP_FLAGS => op.flags = nl::native_u32(&na.value),
                                _ => {}
                            }
                        }
                        family.ops.push(op);
                    }
                }
                GENL_CTRL_ATTR_MCAST_GROUPS => {
                    for group_attr in nl::parse_route_attr(&a.value).map_err(|_| einval())? {
                        let mut group = GenlMulticastGroup::default();
                        for na in nl::parse_route_attr(&group_attr.value).map_err(|_| einval())? {
                            match na.ty {
                                GENL_CTRL_ATTR_MCAST_GRP_NAME => group.name = nl::bytes_to_string(&na.value),
                                GENL_CTRL_ATTR_MCAST_GRP_ID => group.id = nl::native_u32(&na.value),
                                _ => {}
                            }
                        }
                        family.groups.push(group);
                    }
                }
                _ => {}
            }
        }
        families.push(family);
    }
    Ok(families)
}
