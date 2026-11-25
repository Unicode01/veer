//! Policy rules: github.com/vishvananda/netlink v1.3.1 rule.go and
//! rule_linux.go (RuleAdd/RuleDel encoding, RuleListFiltered parsing).
//! Portable.

use std::net::IpAddr;

use anyhow::{anyhow, Result};

use super::nl::{self, IfInfomsg, NetlinkRequest, RtAttr, RtMsg};
use super::{get_ip_family, route, FAMILY_V4};
use crate::goip::{self, IpNet};

pub const FIB_RULE_INVERT: u32 = 0x2;

pub const FRA_DST: u16 = 1;
pub const FRA_SRC: u16 = 2;
pub const FRA_IIFNAME: u16 = 3;
pub const FRA_GOTO: u16 = 4;
pub const FRA_PRIORITY: u16 = 6;
pub const FRA_FWMARK: u16 = 10;
pub const FRA_FLOW: u16 = 11;
pub const FRA_TUN_ID: u16 = 12;
pub const FRA_SUPPRESS_IFGROUP: u16 = 13;
pub const FRA_SUPPRESS_PREFIXLEN: u16 = 14;
pub const FRA_TABLE: u16 = 15;
pub const FRA_FWMASK: u16 = 16;
pub const FRA_OIFNAME: u16 = 17;
pub const FRA_PROTOCOL: u16 = 21;
pub const FRA_IP_PROTO: u16 = 22;
pub const FRA_SPORT_RANGE: u16 = 23;
pub const FRA_DPORT_RANGE: u16 = 24;
pub const FRA_UID_RANGE: u16 = 20;
pub const FR_ACT_GOTO: u8 = 2;

/// Go `netlink.Rule`. `Default` is Go's zero value; [`Rule::new`] is
/// `NewRule()`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Rule {
    pub priority: i32,
    pub family: i32,
    pub table: i32,
    pub mark: u32,
    pub mask: Option<u32>,
    pub tun_id: u64,
    pub goto: i32,
    pub src: Option<IpNet>,
    pub dst: Option<IpNet>,
    pub flow: i32,
    pub iif_name: String,
    pub oif_name: String,
    pub suppress_ifgroup: i32,
    pub suppress_prefixlen: i32,
    pub invert: bool,
    pub dport: Option<(u16, u16)>,
    pub sport: Option<(u16, u16)>,
    pub ip_proto: i32,
    pub uid_range: Option<(u32, u32)>,
    pub protocol: u8,
    pub ty: u8,
    pub tos: u32,
}

impl Rule {
    /// Go `netlink.NewRule()`.
    pub fn new() -> Rule {
        Rule { suppress_ifgroup: -1, suppress_prefixlen: -1, priority: -1, goto: -1, flow: -1, ..Default::default() }
    }
}

fn family_bytes(ip: &IpAddr, family: u8) -> Vec<u8> {
    if family as i32 == FAMILY_V4 {
        goip::to4(ip).map(|v4| v4.octets().to_vec()).unwrap_or_default()
    } else {
        goip::to16(ip).to_vec()
    }
}

/// The request of Go `ruleHandle(rule, req)` for RTM_NEWRULE
/// (CREATE|EXCL|ACK) or RTM_DELRULE (ACK).
pub fn rule_request(rule: &Rule, ty: u16, flags: u16) -> Result<NetlinkRequest> {
    let mut req = NetlinkRequest::new(ty, flags);
    let mut msg = RtMsg::new();
    msg.family = FAMILY_V4 as u8;
    msg.protocol = nl::RTPROT_BOOT;
    msg.scope = nl::RT_SCOPE_UNIVERSE;
    msg.table = nl::RT_TABLE_UNSPEC;
    msg.ty = rule.ty;
    if msg.ty == 0 && req.flags & nl::NLM_F_CREATE > 0 {
        msg.ty = nl::RTN_UNICAST;
    }
    if rule.invert {
        msg.flags |= FIB_RULE_INVERT;
    }
    if rule.family != 0 {
        msg.family = rule.family as u8;
    }
    if rule.table >= 0 && rule.table < 256 {
        msg.table = rule.table as u8;
    }
    if rule.tos != 0 {
        msg.tos = rule.tos as u8;
    }
    let mut dst_family = 0u8;
    let mut rt_attrs = Vec::new();
    if let Some(dst) = &rule.dst {
        let (dst_len, _) = dst.size();
        msg.dst_len = dst_len as u8;
        msg.family = get_ip_family(Some(&dst.ip)) as u8;
        dst_family = msg.family;
        rt_attrs.push(RtAttr::new(route::RTA_DST, family_bytes(&dst.ip, msg.family)));
    }
    if let Some(src) = &rule.src {
        msg.family = get_ip_family(Some(&src.ip)) as u8;
        if dst_family != 0 && dst_family != msg.family {
            return Err(anyhow!("source and destination ip are not the same IP family"));
        }
        let (src_len, _) = src.size();
        msg.src_len = src_len as u8;
        rt_attrs.push(RtAttr::new(route::RTA_SRC, family_bytes(&src.ip, msg.family)));
    }

    // Go adds the message first and then fixes msg.Type for FRA_GOTO, which
    // the serialized message still sees: build the attributes first.
    let mut tail: Vec<RtAttr> = Vec::new();
    if rule.priority >= 0 {
        tail.push(RtAttr::new(FRA_PRIORITY, nl::put_u32(rule.priority as u32)));
    }
    if rule.mark != 0 || rule.mask.is_some() {
        tail.push(RtAttr::new(FRA_FWMARK, nl::put_u32(rule.mark)));
    }
    if let Some(mask) = rule.mask {
        tail.push(RtAttr::new(FRA_FWMASK, nl::put_u32(mask)));
    }
    if rule.flow >= 0 {
        tail.push(RtAttr::new(FRA_FLOW, nl::put_u32(rule.flow as u32)));
    }
    if rule.tun_id > 0 {
        tail.push(RtAttr::new(FRA_TUN_ID, nl::put_u32(rule.tun_id as u32)));
    }
    if rule.table >= 256 {
        tail.push(RtAttr::new(FRA_TABLE, nl::put_u32(rule.table as u32)));
    }
    if msg.table > 0 {
        if rule.suppress_prefixlen >= 0 {
            tail.push(RtAttr::new(FRA_SUPPRESS_PREFIXLEN, nl::put_u32(rule.suppress_prefixlen as u32)));
        }
        if rule.suppress_ifgroup >= 0 {
            tail.push(RtAttr::new(FRA_SUPPRESS_IFGROUP, nl::put_u32(rule.suppress_ifgroup as u32)));
        }
    }
    if !rule.iif_name.is_empty() {
        tail.push(RtAttr::new(FRA_IIFNAME, nl::zero_terminated(&rule.iif_name)));
    }
    if !rule.oif_name.is_empty() {
        tail.push(RtAttr::new(FRA_OIFNAME, nl::zero_terminated(&rule.oif_name)));
    }
    if rule.goto >= 0 {
        msg.ty = FR_ACT_GOTO;
        tail.push(RtAttr::new(FRA_GOTO, nl::put_u32(rule.goto as u32)));
    }
    if rule.ip_proto > 0 {
        tail.push(RtAttr::new(FRA_IP_PROTO, nl::put_u32(rule.ip_proto as u32)));
    }
    if let Some((start, end)) = rule.dport {
        let mut b = nl::put_u16(start);
        b.extend_from_slice(&nl::put_u16(end));
        tail.push(RtAttr::new(FRA_DPORT_RANGE, b));
    }
    if let Some((start, end)) = rule.sport {
        let mut b = nl::put_u16(start);
        b.extend_from_slice(&nl::put_u16(end));
        tail.push(RtAttr::new(FRA_SPORT_RANGE, b));
    }
    if let Some((start, end)) = rule.uid_range {
        let mut b = nl::put_u32(start);
        b.extend_from_slice(&nl::put_u32(end));
        tail.push(RtAttr::new(FRA_UID_RANGE, b));
    }
    if rule.protocol > 0 {
        tail.push(RtAttr::new(FRA_PROTOCOL, vec![rule.protocol]));
    }

    req.add_data(msg.data());
    for attr in rt_attrs.into_iter().chain(tail) {
        req.add_attr(attr);
    }
    Ok(req)
}

/// The RTM_GETRULE dump of Go `RuleListFiltered` (an ifinfomsg, as Go
/// sends).
pub fn rule_list_request(family: i32) -> NetlinkRequest {
    let mut req = NetlinkRequest::new(nl::RTM_GETRULE, nl::NLM_F_DUMP | nl::NLM_F_REQUEST);
    req.add_data(IfInfomsg::new(family as u8).data());
    req
}

/// The rule of one RTM_NEWRULE message, as Go's `RuleListFiltered` builds
/// it (msg.Table and msg.Type are not read; FRA_TABLE always comes).
pub fn deserialize_rule(m: &[u8]) -> Result<Rule> {
    let msg = RtMsg::deserialize(m);
    let attrs = nl::parse_route_attr(m.get(nl::SIZEOF_RTMSG..).unwrap_or(&[]))
        .map_err(|_| anyhow::Error::new(super::Errno(super::link::libc_einval())))?;
    let mut rule = Rule::new();
    rule.priority = 0;
    rule.invert = msg.flags & FIB_RULE_INVERT > 0;
    rule.family = msg.family as i32;
    rule.tos = msg.tos as u32;
    for attr in &attrs {
        let v = &attr.value;
        match attr.ty {
            FRA_TABLE => rule.table = nl::native_u32(v) as i32,
            FRA_SRC => {
                if let Some(ip) = goip::ip_from_bytes(v) {
                    rule.src = Some(IpNet::new(ip, msg.src_len.min(8 * v.len() as u8)));
                }
            }
            FRA_DST => {
                if let Some(ip) = goip::ip_from_bytes(v) {
                    rule.dst = Some(IpNet::new(ip, msg.dst_len.min(8 * v.len() as u8)));
                }
            }
            FRA_FWMARK => rule.mark = nl::native_u32(v),
            FRA_FWMASK => rule.mask = Some(nl::native_u32(v)),
            FRA_TUN_ID => rule.tun_id = nl::native_u64(v),
            FRA_IIFNAME => rule.iif_name = nl::string_without_last(v),
            FRA_OIFNAME => rule.oif_name = nl::string_without_last(v),
            FRA_SUPPRESS_PREFIXLEN => {
                let i = nl::native_u32(v);
                if i != 0xffff_ffff {
                    rule.suppress_prefixlen = i as i32;
                }
            }
            FRA_SUPPRESS_IFGROUP => {
                let i = nl::native_u32(v);
                if i != 0xffff_ffff {
                    rule.suppress_ifgroup = i as i32;
                }
            }
            FRA_FLOW => rule.flow = nl::native_u32(v) as i32,
            FRA_GOTO => rule.goto = nl::native_u32(v) as i32,
            FRA_PRIORITY => rule.priority = nl::native_u32(v) as i32,
            FRA_IP_PROTO => rule.ip_proto = nl::native_u32(v) as i32,
            FRA_DPORT_RANGE => rule.dport = Some((nl::native_u16(v), nl::native_u16(v.get(2..).unwrap_or(&[])))),
            FRA_SPORT_RANGE => rule.sport = Some((nl::native_u16(v), nl::native_u16(v.get(2..).unwrap_or(&[])))),
            FRA_UID_RANGE => rule.uid_range = Some((nl::native_u32(v), nl::native_u32(v.get(4..).unwrap_or(&[])))),
            FRA_PROTOCOL => rule.protocol = v.first().copied().unwrap_or(0),
            _ => {}
        }
    }
    Ok(rule)
}

/// Go's filter of `RuleListFiltered`: whether `rule` stays.
pub fn rule_list_keep(rule: &Rule, filter: Option<&Rule>, filter_mask: u64) -> bool {
    let Some(filter) = filter else {
        return true;
    };
    let net_string = |n: Option<&IpNet>| goip::ipnet_opt_string(n);
    !((filter_mask & route::RT_FILTER_SRC != 0 && (rule.src.is_none() || net_string(rule.src.as_ref()) != net_string(filter.src.as_ref())))
        || (filter_mask & route::RT_FILTER_DST != 0 && (rule.dst.is_none() || net_string(rule.dst.as_ref()) != net_string(filter.dst.as_ref())))
        || (filter_mask & route::RT_FILTER_TABLE != 0 && filter.table != route::RT_TABLE_UNSPEC && rule.table != filter.table)
        || (filter_mask & route::RT_FILTER_TOS != 0 && rule.tos != filter.tos)
        || (filter_mask & route::RT_FILTER_PRIORITY != 0 && rule.priority != filter.priority)
        || (filter_mask & route::RT_FILTER_MARK != 0 && rule.mark != filter.mark)
        || (filter_mask & route::RT_FILTER_MASK != 0 && rule.mask != filter.mask))
}
