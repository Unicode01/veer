//! Routes: github.com/vishvananda/netlink v1.3.1 route.go/route_linux.go —
//! the request of `prepareRouteReq` (RouteAdd/Replace/Del, dumps, filters),
//! `deserializeRoute`, the list filter and `RouteGetWithOptions`. Portable.
//!
//! MPLS destinations, lightweight-tunnel encaps and RTA_VIA are carried as
//! raw attributes: Veer only checks whether a route has them.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use anyhow::{anyhow, Result};

use super::nl::{self, NetlinkRequest, RequestData, RtAttr, RtMsg, RtNexthop};
use super::{get_ip_family, FAMILY_ALL, FAMILY_MPLS, FAMILY_V4, FAMILY_V6};
use crate::goip::{self, IpNet};

pub const RTA_DST: u16 = 1;
pub const RTA_SRC: u16 = 2;
pub const RTA_IIF: u16 = 3;
pub const RTA_OIF: u16 = 4;
pub const RTA_GATEWAY: u16 = 5;
pub const RTA_PRIORITY: u16 = 6;
pub const RTA_PREFSRC: u16 = 7;
pub const RTA_METRICS: u16 = 8;
pub const RTA_MULTIPATH: u16 = 9;
pub const RTA_FLOW: u16 = 11;
pub const RTA_TABLE: u16 = 15;
pub const RTA_MARK: u16 = 16;
pub const RTA_VIA: u16 = 18;
pub const RTA_NEWDST: u16 = 19;
pub const RTA_ENCAP_TYPE: u16 = 21;
pub const RTA_ENCAP: u16 = 22;
pub const RTA_UID: u16 = 25;

pub const RTAX_LOCK: u16 = 1;
pub const RTAX_MTU: u16 = 2;
pub const RTAX_WINDOW: u16 = 3;
pub const RTAX_RTT: u16 = 4;
pub const RTAX_RTTVAR: u16 = 5;
pub const RTAX_SSTHRESH: u16 = 6;
pub const RTAX_CWND: u16 = 7;
pub const RTAX_ADVMSS: u16 = 8;
pub const RTAX_REORDERING: u16 = 9;
pub const RTAX_HOPLIMIT: u16 = 10;
pub const RTAX_INITCWND: u16 = 11;
pub const RTAX_FEATURES: u16 = 12;
pub const RTAX_RTO_MIN: u16 = 13;
pub const RTAX_INITRWND: u16 = 14;
pub const RTAX_QUICKACK: u16 = 15;
pub const RTAX_CC_ALGO: u16 = 16;
pub const RTAX_FASTOPEN_NO_COOKIE: u16 = 17;

pub const RTM_F_CLONED: u32 = 0x200;
pub const RTM_F_LOOKUP_TABLE: u32 = 0x1000;
pub const RTM_F_FIB_MATCH: u32 = 0x2000;

pub const RT_TABLE_UNSPEC: i32 = 0;
pub const RT_TABLE_MAIN: i32 = 254;
pub const RT_TABLE_LOCAL: i32 = 255;

pub const RTN_UNICAST: i32 = 1;
pub const RTN_LOCAL: i32 = 2;
pub const RTN_BLACKHOLE: i32 = 6;
pub const RTN_UNREACHABLE: i32 = 7;
pub const RTN_PROHIBIT: i32 = 8;

pub const RTPROT_KERNEL: i32 = 2;
pub const RTPROT_STATIC: i32 = 4;

pub const SCOPE_UNIVERSE: u8 = 0;
pub const SCOPE_SITE: u8 = 200;
pub const SCOPE_LINK: u8 = 253;
pub const SCOPE_HOST: u8 = 254;
pub const SCOPE_NOWHERE: u8 = 255;

pub const FLAG_ONLINK: i32 = 0x4;
pub const FLAG_PERVASIVE: i32 = 0x8;

// Route list filter mask bits (RT_FILTER_*).
pub const RT_FILTER_PROTOCOL: u64 = 1 << 0;
pub const RT_FILTER_SCOPE: u64 = 1 << 1;
pub const RT_FILTER_TYPE: u64 = 1 << 2;
pub const RT_FILTER_TOS: u64 = 1 << 3;
pub const RT_FILTER_IIF: u64 = 1 << 4;
pub const RT_FILTER_OIF: u64 = 1 << 5;
pub const RT_FILTER_DST: u64 = 1 << 6;
pub const RT_FILTER_SRC: u64 = 1 << 7;
pub const RT_FILTER_GW: u64 = 1 << 8;
pub const RT_FILTER_TABLE: u64 = 1 << 9;
pub const RT_FILTER_HOPLIMIT: u64 = 1 << 10;
pub const RT_FILTER_PRIORITY: u64 = 1 << 11;
pub const RT_FILTER_MARK: u64 = 1 << 12;
pub const RT_FILTER_MASK: u64 = 1 << 13;
pub const RT_FILTER_REALM: u64 = 1 << 14;

const LWTUNNEL_ENCAP_MPLS: u16 = 1;
const LWTUNNEL_ENCAP_SEG6: u16 = 5;
const LWTUNNEL_ENCAP_BPF: u16 = 6;
const LWTUNNEL_ENCAP_SEG6_LOCAL: u16 = 7;

/// A route encap kept as the kernel sent it (Go's `Encap` for the types the
/// library decodes: MPLS, SEG6, SEG6 local, BPF).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawEncap {
    pub encap_type: u16,
    pub data: Vec<u8>,
}

/// Go `netlink.NexthopInfo`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NexthopInfo {
    pub link_index: i32,
    pub hops: i32,
    pub gw: Option<IpAddr>,
    pub flags: i32,
    /// RTA_NEWDST, raw (only MPLS in the library).
    pub new_dst: Option<Vec<u8>>,
    /// Only MPLS encaps, as the library decodes.
    pub encap: Option<RawEncap>,
    /// RTA_VIA, raw.
    pub via: Option<Vec<u8>>,
}

/// Go `netlink.Route`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Route {
    pub link_index: i32,
    pub i_link_index: i32,
    pub scope: u8,
    pub dst: Option<IpNet>,
    pub src: Option<IpAddr>,
    pub gw: Option<IpAddr>,
    pub multi_path: Vec<NexthopInfo>,
    pub protocol: i32,
    pub priority: i32,
    pub family: i32,
    pub table: i32,
    pub ty: i32,
    pub tos: i32,
    pub flags: i32,
    pub mpls_dst: Option<i32>,
    pub new_dst: Option<Vec<u8>>,
    pub encap: Option<RawEncap>,
    pub via: Option<Vec<u8>>,
    pub realm: i32,
    pub mtu: i32,
    pub mtu_lock: bool,
    pub window: i32,
    pub rtt: i32,
    pub rtt_var: i32,
    pub ssthresh: i32,
    pub cwnd: i32,
    pub adv_mss: i32,
    pub reordering: i32,
    pub hoplimit: i32,
    pub init_cwnd: i32,
    pub features: i32,
    pub rto_min: i32,
    pub rto_min_lock: bool,
    pub init_rwnd: i32,
    pub quick_ack: i32,
    pub congctl: String,
    pub fast_open_no_cookie: i32,
}

/// Go `netlink.RouteUpdate`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteUpdate {
    pub ty: u16,
    pub nl_flags: u16,
    pub route: Route,
}

/// Go `netlink.RouteGetOptions`; `iif`/`oif`/`vrf_name` are resolved to
/// indexes by the caller ([`super::Handle::route_get_with_options`]).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RouteGetOptions {
    pub iif: String,
    pub iif_index: i32,
    pub oif: String,
    pub oif_index: i32,
    pub vrf_name: String,
    pub src_addr: Option<IpAddr>,
    pub uid: Option<u32>,
    pub mark: u32,
    pub fib_match: bool,
}

fn family_bytes(ip: &IpAddr, family: i32) -> Vec<u8> {
    if family == FAMILY_V4 {
        goip::to4(ip).map(|v4| v4.octets().to_vec()).unwrap_or_default()
    } else {
        goip::to16(ip).to_vec()
    }
}

/// Go `prepareRouteReq(route, req, msg)`: adds the rtmsg and attributes of
/// `route` to `req`. `msg` is `NewRtMsg()`, `NewRtDelMsg()` or a zero rtmsg
/// with the family of a dump.
pub fn prepare_route_req(route: &Route, req: &mut NetlinkRequest, mut msg: RtMsg) -> Result<()> {
    if req.ty != nl::RTM_GETROUTE && route.dst.is_none() && route.src.is_none() && route.gw.is_none() && route.mpls_dst.is_none() {
        return Err(anyhow!("either Dst.IP, Src.IP or Gw must be set"));
    }
    let mut family: i32 = -1;
    let mut rt_attrs: Vec<RtAttr> = Vec::new();

    if let Some(dst) = &route.dst {
        let (dst_len, _) = dst.size();
        msg.dst_len = dst_len as u8;
        let dst_family = get_ip_family(Some(&dst.ip));
        family = dst_family;
        rt_attrs.push(RtAttr::new(RTA_DST, family_bytes(&dst.ip, dst_family)));
    } else if let Some(label) = route.mpls_dst {
        family = FAMILY_MPLS;
        msg.dst_len = 20;
        msg.ty = nl::RTN_UNICAST;
        rt_attrs.push(RtAttr::new(RTA_DST, encode_mpls_stack(&[label as u32])));
    }

    if let Some(new_dst) = &route.new_dst {
        rt_attrs.push(RtAttr::new(RTA_NEWDST, new_dst.clone()));
    }

    if let Some(encap) = &route.encap {
        rt_attrs.push(RtAttr::new(RTA_ENCAP_TYPE, nl::put_u16(encap.encap_type)));
        let ty = if encap.encap_type == LWTUNNEL_ENCAP_BPF { RTA_ENCAP | nl::NLA_F_NESTED } else { RTA_ENCAP };
        rt_attrs.push(RtAttr::new(ty, encap.data.clone()));
    }

    if let Some(src) = &route.src {
        let src_family = get_ip_family(Some(src));
        if family != -1 && family != src_family {
            return Err(anyhow!("source and destination ip are not the same IP family"));
        }
        family = src_family;
        // The commonly used src ip for routes is actually PREFSRC.
        rt_attrs.push(RtAttr::new(RTA_PREFSRC, family_bytes(src, src_family)));
    }

    if let Some(gw) = &route.gw {
        let gw_family = get_ip_family(Some(gw));
        if family != -1 && family != gw_family {
            return Err(anyhow!("gateway, source, and destination ip are not the same IP family"));
        }
        family = gw_family;
        rt_attrs.push(RtAttr::new(RTA_GATEWAY, family_bytes(gw, gw_family)));
    }

    if let Some(via) = &route.via {
        rt_attrs.push(RtAttr::new(RTA_VIA, via.clone()));
    }

    if !route.multi_path.is_empty() {
        let mut buf = Vec::new();
        for nh in &route.multi_path {
            let mut rtnh = RtNexthop { hops: nh.hops as u8, ifindex: nh.link_index, flags: nh.flags as u8, children: Vec::new() };
            if let Some(gw) = &nh.gw {
                let gw_family = get_ip_family(Some(gw));
                if family != -1 && family != gw_family {
                    return Err(anyhow!("gateway, source, and destination ip are not the same IP family"));
                }
                rtnh.children.push(RequestData::Attr(RtAttr::new(RTA_GATEWAY, family_bytes(gw, gw_family))));
            }
            if let Some(new_dst) = &nh.new_dst {
                rtnh.children.push(RequestData::Attr(RtAttr::new(RTA_NEWDST, new_dst.clone())));
            }
            if let Some(encap) = &nh.encap {
                rtnh.children.push(RequestData::Attr(RtAttr::new(RTA_ENCAP_TYPE, nl::put_u16(encap.encap_type))));
                rtnh.children.push(RequestData::Attr(RtAttr::new(RTA_ENCAP, encap.data.clone())));
            }
            if let Some(via) = &nh.via {
                rtnh.children.push(RequestData::Attr(RtAttr::new(RTA_VIA, via.clone())));
            }
            buf.extend_from_slice(&rtnh.serialize());
        }
        rt_attrs.push(RtAttr::new(RTA_MULTIPATH, buf));
    }

    if route.table > 0 {
        if route.table >= 256 {
            msg.table = nl::RT_TABLE_UNSPEC;
            rt_attrs.push(RtAttr::new(RTA_TABLE, nl::put_u32(route.table as u32)));
        } else {
            msg.table = route.table as u8;
        }
    }
    if route.priority > 0 {
        rt_attrs.push(RtAttr::new(RTA_PRIORITY, nl::put_u32(route.priority as u32)));
    }
    if route.realm > 0 {
        rt_attrs.push(RtAttr::new(RTA_FLOW, nl::put_u32(route.realm as u32)));
    }
    if route.tos > 0 {
        msg.tos = route.tos as u8;
    }
    if route.protocol > 0 {
        msg.protocol = route.protocol as u8;
    }
    if route.ty > 0 {
        msg.ty = route.ty as u8;
    }

    let mut metrics: Vec<RtAttr> = Vec::new();
    let u32_metric = |ty: u16, v: i32| RtAttr::new(ty, nl::put_u32(v as u32));
    if route.mtu > 0 {
        metrics.push(u32_metric(RTAX_MTU, route.mtu));
        if route.mtu_lock {
            metrics.push(RtAttr::new(RTAX_LOCK, nl::put_u32(1 << RTAX_MTU)));
        }
    }
    for (ty, v) in [
        (RTAX_WINDOW, route.window),
        (RTAX_RTT, route.rtt),
        (RTAX_RTTVAR, route.rtt_var),
        (RTAX_SSTHRESH, route.ssthresh),
        (RTAX_CWND, route.cwnd),
        (RTAX_ADVMSS, route.adv_mss),
        (RTAX_REORDERING, route.reordering),
        (RTAX_HOPLIMIT, route.hoplimit),
        (RTAX_INITCWND, route.init_cwnd),
        (RTAX_FEATURES, route.features),
    ] {
        if v > 0 {
            metrics.push(u32_metric(ty, v));
        }
    }
    if route.rto_min > 0 {
        metrics.push(u32_metric(RTAX_RTO_MIN, route.rto_min));
        if route.rto_min_lock {
            metrics.push(RtAttr::new(RTAX_LOCK, nl::put_u32(1 << RTAX_RTO_MIN)));
        }
    }
    if route.init_rwnd > 0 {
        metrics.push(u32_metric(RTAX_INITRWND, route.init_rwnd));
    }
    if route.quick_ack > 0 {
        metrics.push(u32_metric(RTAX_QUICKACK, route.quick_ack));
    }
    if !route.congctl.is_empty() {
        metrics.push(RtAttr::new(RTAX_CC_ALGO, nl::zero_terminated(&route.congctl)));
    }
    if route.fast_open_no_cookie > 0 {
        metrics.push(u32_metric(RTAX_FASTOPEN_NO_COOKIE, route.fast_open_no_cookie));
    }
    if !metrics.is_empty() {
        let mut attr = RtAttr::new(RTA_METRICS, Vec::new());
        for metric in metrics {
            attr.add_child(RequestData::Attr(metric));
        }
        rt_attrs.push(attr);
    }

    msg.flags = route.flags as u32;
    msg.scope = route.scope;
    // Only overwrite the family if it was not set in msg; a family of -1
    // (no address at all) goes out as 255, as in Go.
    if msg.family == 0 {
        msg.family = family as u8;
    }
    req.add_data(msg.data());
    for attr in rt_attrs {
        req.add_attr(attr);
    }
    if req.ty != nl::RTM_GETROUTE || route.link_index > 0 {
        req.add_attr(RtAttr::new(RTA_OIF, nl::put_u32(route.link_index as u32)));
    }
    Ok(())
}

/// Go `nl.EncodeMPLSStack`.
fn encode_mpls_stack(labels: &[u32]) -> Vec<u8> {
    let mut b = Vec::with_capacity(4 * labels.len());
    for (i, label) in labels.iter().enumerate() {
        let mut v = label << 12;
        if i == labels.len() - 1 {
            v |= 1 << 8;
        }
        b.extend_from_slice(&v.to_be_bytes());
    }
    b
}

/// Go `nl.DecodeMPLSStack`.
fn decode_mpls_stack(mut buf: &[u8]) -> Vec<i32> {
    let mut stack = Vec::new();
    while buf.len() >= 4 {
        let l = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
        buf = &buf[4..];
        stack.push((l >> 12) as i32);
        if l & (1 << 8) != 0 {
            break;
        }
    }
    stack
}

/// The request of Go `RouteAdd` (flags CREATE|EXCL|ACK), `RouteReplace`
/// (CREATE|REPLACE|ACK), `RouteAppend`, `RouteChange` and `RouteDel`.
pub fn route_request(route: &Route, ty: u16, flags: u16) -> Result<NetlinkRequest> {
    let mut req = NetlinkRequest::new(ty, flags);
    let msg = if ty == nl::RTM_DELROUTE { RtMsg::new_del() } else { RtMsg::new() };
    prepare_route_req(route, &mut req, msg)?;
    Ok(req)
}

/// The dump request of Go `RouteListFilteredIter(family, filter, mask)`.
pub fn route_list_request(family: i32, filter: Option<&Route>) -> Result<NetlinkRequest> {
    let mut req = NetlinkRequest::new(nl::RTM_GETROUTE, nl::NLM_F_DUMP);
    let msg = RtMsg { family: family as u8, ..Default::default() };
    let empty = Route::default();
    prepare_route_req(filter.unwrap_or(&empty), &mut req, msg)?;
    Ok(req)
}

/// The zero network of a family (Go `genZeroIPNet`).
fn gen_zero_ipnet(family: i32) -> Option<IpNet> {
    match family {
        FAMILY_V4 => Some(IpNet::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)),
        FAMILY_V6 => Some(IpNet::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)),
        _ => None,
    }
}

/// Go `ipNetEqual`.
fn ipnet_equal(a: Option<&IpNet>, b: Option<&IpNet>) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(a), Some(b)) => {
            let (a_ones, a_bits) = a.size();
            let (b_ones, b_bits) = b.size();
            goip::ip_equal(&a.ip, &b.ip) && a_ones == b_ones && a_bits == b_bits
        }
        _ => false,
    }
}

/// Go's per-message filter of `RouteListFilteredIter`: `Some(route)` for a
/// route the caller gets. `filter_dst` is the filter's Dst after Go's lazy
/// `genZeroIPNet` (the caller keeps it across messages).
pub fn route_list_filter(m: &[u8], family: i32, filter: Option<&Route>, filter_mask: u64, filter_dst: &mut Option<IpNet>) -> Result<Option<Route>> {
    let msg = RtMsg::deserialize(m);
    if family != FAMILY_ALL && msg.family != family as u8 {
        return Ok(None);
    }
    if msg.flags & RTM_F_CLONED != 0 {
        return Ok(None);
    }
    if msg.table != nl::RT_TABLE_MAIN && (filter.is_none() || filter_mask & RT_FILTER_TABLE == 0) {
        return Ok(None);
    }
    let route = deserialize_route(m)?;
    if let Some(filter) = filter {
        let skip = if filter_mask & RT_FILTER_TABLE != 0 && filter.table != RT_TABLE_UNSPEC && route.table != filter.table {
            true
        } else if filter_mask & RT_FILTER_PROTOCOL != 0 && route.protocol != filter.protocol {
            true
        } else if filter_mask & RT_FILTER_SCOPE != 0 && route.scope != filter.scope {
            true
        } else if filter_mask & RT_FILTER_TYPE != 0 && route.ty != filter.ty {
            true
        } else if filter_mask & RT_FILTER_TOS != 0 && route.tos != filter.tos {
            true
        } else if filter_mask & RT_FILTER_REALM != 0 && route.realm != filter.realm {
            true
        } else if filter_mask & RT_FILTER_OIF != 0 && route.link_index != filter.link_index {
            true
        } else if filter_mask & RT_FILTER_IIF != 0 && route.i_link_index != filter.i_link_index {
            true
        } else if filter_mask & RT_FILTER_GW != 0 && !goip::ip_opt_equal(route.gw.as_ref(), filter.gw.as_ref()) {
            true
        } else if filter_mask & RT_FILTER_SRC != 0 && !goip::ip_opt_equal(route.src.as_ref(), filter.src.as_ref()) {
            true
        } else if filter_mask & RT_FILTER_DST != 0 {
            let mpls_equal = matches!((filter.mpls_dst, route.mpls_dst), (Some(a), Some(b)) if a == b);
            if !mpls_equal {
                if filter_dst.is_none() {
                    *filter_dst = gen_zero_ipnet(family);
                }
                !ipnet_equal(route.dst.as_ref(), filter_dst.as_ref())
            } else {
                false
            }
        } else {
            filter_mask & RT_FILTER_HOPLIMIT != 0 && route.hoplimit != filter.hoplimit
        };
        if skip {
            return Ok(None);
        }
    }
    Ok(Some(route))
}

/// Go `deserializeRoute`.
pub fn deserialize_route(m: &[u8]) -> Result<Route> {
    let msg = RtMsg::deserialize(m);
    let einval = || anyhow::Error::new(super::Errno(super::link::libc_einval()));
    let attrs = nl::parse_route_attr(m.get(nl::SIZEOF_RTMSG..).unwrap_or(&[])).map_err(|_| einval())?;
    let mut route = Route {
        scope: msg.scope,
        protocol: msg.protocol as i32,
        table: msg.table as i32,
        ty: msg.ty as i32,
        tos: msg.tos as i32,
        flags: msg.flags as i32,
        family: msg.family as i32,
        ..Default::default()
    };
    let mut encap: Option<Vec<u8>> = None;
    let mut encap_type: Option<Vec<u8>> = None;
    for attr in &attrs {
        match attr.ty {
            RTA_GATEWAY => route.gw = goip::ip_from_bytes(&attr.value),
            RTA_PREFSRC => route.src = goip::ip_from_bytes(&attr.value),
            RTA_DST => {
                if msg.family as i32 == FAMILY_MPLS {
                    let stack = decode_mpls_stack(&attr.value);
                    if stack.len() != 1 {
                        return Err(anyhow!("invalid MPLS RTA_DST"));
                    }
                    route.mpls_dst = Some(stack[0]);
                } else if let Some(ip) = goip::ip_from_bytes(&attr.value) {
                    let bits = 8 * attr.value.len() as u8;
                    route.dst = Some(IpNet::new(ip, msg.dst_len.min(bits)));
                }
            }
            RTA_OIF => route.link_index = nl::native_u32(&attr.value) as i32,
            RTA_IIF => route.i_link_index = nl::native_u32(&attr.value) as i32,
            RTA_PRIORITY => route.priority = nl::native_u32(&attr.value) as i32,
            RTA_FLOW => route.realm = nl::native_u32(&attr.value) as i32,
            RTA_TABLE => route.table = nl::native_u32(&attr.value) as i32,
            RTA_MULTIPATH => {
                let mut rest: &[u8] = &attr.value;
                while !rest.is_empty() {
                    if rest.len() < nl::SIZEOF_RTNEXTHOP {
                        return Err(anyhow!("lack of bytes"));
                    }
                    let nh_len = nl::native_u16(&rest[0..2]) as usize;
                    if rest.len() < nh_len || nh_len < nl::SIZEOF_RTNEXTHOP {
                        return Err(anyhow!("lack of bytes"));
                    }
                    let mut info = NexthopInfo {
                        flags: rest[2] as i32,
                        hops: rest[3] as i32,
                        link_index: nl::native_u32(&rest[4..8]) as i32,
                        ..Default::default()
                    };
                    let nh_attrs = nl::parse_route_attr(&rest[nl::SIZEOF_RTNEXTHOP..nh_len]).map_err(|_| einval())?;
                    let (mut nh_encap, mut nh_encap_type) = (None, None);
                    for nh_attr in &nh_attrs {
                        match nh_attr.ty {
                            RTA_GATEWAY => info.gw = goip::ip_from_bytes(&nh_attr.value),
                            RTA_NEWDST => info.new_dst = Some(nh_attr.value.clone()),
                            RTA_ENCAP_TYPE => nh_encap_type = Some(nh_attr.value.clone()),
                            RTA_ENCAP => nh_encap = Some(nh_attr.value.clone()),
                            RTA_VIA => info.via = Some(nh_attr.value.clone()),
                            _ => {}
                        }
                    }
                    if let (Some(data), Some(ty)) = (nh_encap, nh_encap_type) {
                        if !data.is_empty() && !ty.is_empty() && nl::native_u16(&ty) == LWTUNNEL_ENCAP_MPLS {
                            info.encap = Some(RawEncap { encap_type: LWTUNNEL_ENCAP_MPLS, data });
                        }
                    }
                    route.multi_path.push(info);
                    rest = &rest[nh_len..];
                }
            }
            RTA_NEWDST => route.new_dst = Some(attr.value.clone()),
            RTA_VIA => route.via = Some(attr.value.clone()),
            RTA_ENCAP_TYPE => encap_type = Some(attr.value.clone()),
            RTA_ENCAP => encap = Some(attr.value.clone()),
            RTA_METRICS => {
                let metrics = nl::parse_route_attr(&attr.value).map_err(|_| einval())?;
                for metric in &metrics {
                    let v = nl::native_u32(&metric.value) as i32;
                    match metric.ty {
                        RTAX_MTU => route.mtu = v,
                        RTAX_LOCK => {
                            let lock = nl::native_u32(&metric.value);
                            route.mtu_lock = lock == 1 << RTAX_MTU;
                            route.rto_min_lock = lock == 1 << RTAX_RTO_MIN;
                        }
                        RTAX_WINDOW => route.window = v,
                        RTAX_RTT => route.rtt = v,
                        RTAX_RTTVAR => route.rtt_var = v,
                        RTAX_SSTHRESH => route.ssthresh = v,
                        RTAX_CWND => route.cwnd = v,
                        RTAX_ADVMSS => route.adv_mss = v,
                        RTAX_REORDERING => route.reordering = v,
                        RTAX_HOPLIMIT => route.hoplimit = v,
                        RTAX_INITCWND => route.init_cwnd = v,
                        RTAX_FEATURES => route.features = v,
                        RTAX_RTO_MIN => route.rto_min = v,
                        RTAX_INITRWND => route.init_rwnd = v,
                        RTAX_QUICKACK => route.quick_ack = v,
                        RTAX_CC_ALGO => route.congctl = nl::bytes_to_string(&metric.value),
                        RTAX_FASTOPEN_NO_COOKIE => route.fast_open_no_cookie = v,
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
    // Same logic to generate "default" dst as iproute2.
    if route.dst.is_none() && route.mpls_dst.is_none() {
        match msg.family as i32 {
            FAMILY_V4 => route.dst = Some(IpNet::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), msg.dst_len.min(32))),
            FAMILY_V6 => route.dst = Some(IpNet::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), msg.dst_len.min(128))),
            _ => {}
        }
    }
    if let (Some(data), Some(ty)) = (encap, encap_type) {
        if !data.is_empty() && !ty.is_empty() {
            let t = nl::native_u16(&ty);
            if matches!(t, LWTUNNEL_ENCAP_MPLS | LWTUNNEL_ENCAP_SEG6 | LWTUNNEL_ENCAP_SEG6_LOCAL | LWTUNNEL_ENCAP_BPF) {
                route.encap = Some(RawEncap { encap_type: t, data });
            }
        }
    }
    Ok(route)
}

/// The request of Go `RouteGetWithOptions` once names are resolved:
/// `vrf_index`, `iif_index` and `oif_index` are 0 when not given.
pub fn route_get_request(destination: &IpAddr, options: Option<&RouteGetOptions>, vrf_index: i32, iif_index: i32, oif_index: i32) -> NetlinkRequest {
    let mut req = NetlinkRequest::new(nl::RTM_GETROUTE, nl::NLM_F_REQUEST);
    let family = get_ip_family(Some(destination));
    let (destination_data, bitlen) = if family == FAMILY_V4 {
        (family_bytes(destination, FAMILY_V4), 32u8)
    } else {
        (goip::to16(destination).to_vec(), 128u8)
    };
    let mut msg = RtMsg { family: family as u8, dst_len: bitlen, ..Default::default() };
    if options.is_some_and(|o| o.src_addr.is_some()) {
        msg.src_len = bitlen;
    }
    msg.flags = RTM_F_LOOKUP_TABLE;
    if options.is_some_and(|o| o.fib_match) {
        msg.flags |= RTM_F_FIB_MATCH;
    }
    req.add_data(msg.data());
    req.add_attr(RtAttr::new(RTA_DST, destination_data));
    if let Some(options) = options {
        if !options.vrf_name.is_empty() {
            req.add_attr(RtAttr::new(RTA_OIF, nl::put_u32(vrf_index as u32)));
        }
        if iif_index > 0 {
            req.add_attr(RtAttr::new(RTA_IIF, nl::put_u32(iif_index as u32)));
        }
        if oif_index > 0 {
            req.add_attr(RtAttr::new(RTA_OIF, nl::put_u32(oif_index as u32)));
        }
        if let Some(src) = &options.src_addr {
            let src_data = if family == FAMILY_V4 { family_bytes(src, FAMILY_V4) } else { goip::to16(src).to_vec() };
            req.add_attr(RtAttr::new(RTA_SRC, src_data));
        }
        if let Some(uid) = options.uid {
            req.add_attr(RtAttr::new(RTA_UID, nl::put_u32(uid)));
        }
        if options.mark > 0 {
            req.add_attr(RtAttr::new(RTA_MARK, nl::put_u32(options.mark)));
        }
    }
    req
}

/// Go `RouteProtocol.String()`.
pub fn route_protocol_string(p: i32) -> String {
    match p {
        0x2a => "babel".into(),
        0xba => "bgp".into(),
        0x0c => "bird".into(),
        0x03 => "boot".into(),
        0x10 => "dhcp".into(),
        0x0d => "dnrouted".into(),
        0xc0 => "eigrp".into(),
        0x08 => "gated".into(),
        0xbb => "isis".into(),
        0x02 => "kernel".into(),
        0x11 => "mrouted".into(),
        0x0a => "mrt".into(),
        0x0f => "ntk".into(),
        0xbc => "ospf".into(),
        0x09 => "ra".into(),
        0x01 => "redirect".into(),
        0xbd => "rip".into(),
        0x04 => "static".into(),
        0x00 => "unspec".into(),
        0x0e => "xorp".into(),
        0x0b => "zebra".into(),
        _ => p.to_string(),
    }
}

/// Go `Scope.String()`.
pub fn scope_string(s: u8) -> String {
    match s {
        SCOPE_UNIVERSE => "universe".into(),
        SCOPE_SITE => "site".into(),
        SCOPE_LINK => "link".into(),
        SCOPE_HOST => "host".into(),
        SCOPE_NOWHERE => "nowhere".into(),
        _ => "unknown".into(),
    }
}
