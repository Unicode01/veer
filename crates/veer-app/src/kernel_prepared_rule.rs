//! Port of internal/app/kernel_prepared_rule.go (Linux only, as in Go): the
//! family-independent addresses of a prepared rule.

use std::net::IpAddr;

use anyhow::{anyhow, Result};
use veer_gocompat::fmt::quote;
use veer_sys::goip;

use crate::ip_family::{
    analyze_ip_literal_pair, kernel_family_label, normalize_kernel_family_ip, parse_kernel_explicit_ip, parse_kernel_inbound_ip,
    IP_FAMILY_IPV4, IP_FAMILY_IPV6,
};
use crate::model::Rule;

/// Go `kernelPreparedAddr` (`[16]byte`): an IPv6 address, or an IPv4
/// address in the last four bytes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KernelPreparedAddr(pub [u8; 16]);

/// Go `kernelPreparedRuleSpec`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KernelPreparedRuleSpec {
    pub family: String,
    pub dst_addr: KernelPreparedAddr,
    pub backend_addr: KernelPreparedAddr,
    pub nat_addr: KernelPreparedAddr,
}

/// Go `kernelPreparedAddrFromIP`.
pub fn kernel_prepared_addr_from_ip(ip: Option<&IpAddr>, family: &str) -> Result<KernelPreparedAddr> {
    let mut out = KernelPreparedAddr::default();
    let Some(ip) = normalize_kernel_family_ip(ip, family) else {
        return Err(anyhow!("invalid {} address", kernel_family_label(family)));
    };
    let bytes = goip::ip_bytes(&ip);
    if family == IP_FAMILY_IPV4 {
        // Go copies the 4-byte form into the last four bytes.
        let n = bytes.len().min(4);
        out.0[12..12 + n].copy_from_slice(&bytes[..n]);
        return Ok(out);
    }
    let n = bytes.len().min(16);
    out.0[..n].copy_from_slice(&bytes[..n]);
    Ok(out)
}

/// Go `kernelPreparedAddrFromIPv4Uint32`.
pub fn kernel_prepared_addr_from_ipv4_uint32(value: u32) -> KernelPreparedAddr {
    let mut out = KernelPreparedAddr::default();
    out.0[12..16].copy_from_slice(&value.to_be_bytes());
    out
}

impl KernelPreparedAddr {
    /// Go `isZero`.
    pub fn is_zero(&self) -> bool {
        self.0 == [0; 16]
    }

    /// Go `ipv4Uint32` (host order; Go's error is always nil).
    pub fn ipv4_uint32(&self) -> Result<u32> {
        if self.is_zero() {
            return Ok(0);
        }
        Ok(u32::from_be_bytes([self.0[12], self.0[13], self.0[14], self.0[15]]))
    }
}

/// Go `buildKernelPreparedForwardRuleSpec`. `resolve_nat` returns the NAT
/// source address for a family (Go's nil IP is `None`); a nil resolver is
/// `None`.
pub fn build_kernel_prepared_forward_rule_spec(
    rule: &Rule,
    resolve_nat: Option<&mut dyn FnMut(&str) -> Result<Option<IpAddr>>>,
) -> Result<KernelPreparedRuleSpec> {
    let pair = analyze_ip_literal_pair(&rule.in_ip, &rule.out_ip);
    if pair.mixed_family() {
        return Err(anyhow!("kernel dataplane does not support mixed IPv4/IPv6 forwarding"));
    }
    let mut family = pair.first_family.clone();
    if family.is_empty() {
        family = pair.second_family.clone();
    }
    if family.is_empty() {
        return Err(anyhow!("kernel dataplane requires valid inbound/outbound IP addresses"));
    }
    let family = family.as_str();
    let (in_addr, _) = parse_kernel_inbound_ip(&rule.in_ip, family).map_err(|err| err.context(format!("parse inbound ip {}", quote(&rule.in_ip))))?;
    let out_addr = parse_kernel_explicit_ip(&rule.out_ip, family).map_err(|err| err.context(format!("parse outbound ip {}", quote(&rule.out_ip))))?;

    let label = kernel_family_label(family);
    let mut spec = KernelPreparedRuleSpec { family: family.to_string(), ..Default::default() };
    spec.dst_addr = kernel_prepared_addr_from_ip(Some(&in_addr), family).map_err(|err| err.context(format!("prepare inbound {label} address")))?;
    spec.backend_addr =
        kernel_prepared_addr_from_ip(Some(&out_addr), family).map_err(|err| err.context(format!("prepare outbound {label} address")))?;

    if rule.transparent {
        if family == IP_FAMILY_IPV6 {
            return Err(anyhow!("kernel dataplane currently does not support transparent IPv6 rules"));
        }
        return Ok(spec);
    }
    let Some(resolve_nat) = resolve_nat else {
        return Err(anyhow!("missing outbound nat {label} resolver"));
    };
    let nat_ip = resolve_nat(family)?;
    let nat_ip = normalize_kernel_family_ip(nat_ip.as_ref(), family);
    let Some(nat_ip) = nat_ip.filter(|ip| !goip::is_unspecified(ip)) else {
        return Err(anyhow!("missing outbound nat {label} address"));
    };
    spec.nat_addr =
        kernel_prepared_addr_from_ip(Some(&nat_ip), family).map_err(|err| err.context(format!("prepare outbound nat {label} address")))?;
    Ok(spec)
}

#[cfg(test)]
mod tests {
    //! kernel_prepared_rule_test.go (the parts 3b-1 did not port).
    use super::*;

    fn addr(literal: &str, family: &str) -> KernelPreparedAddr {
        kernel_prepared_addr_from_ip(crate::ip_family::parse_ip_literal(literal).as_ref(), family).unwrap()
    }

    #[test]
    fn prepared_addr_round_trips_ipv4() {
        let a = addr("192.0.2.1", IP_FAMILY_IPV4);
        assert_eq!(a.0[12..], [192, 0, 2, 1]);
        assert_eq!(a.ipv4_uint32().unwrap(), 0xc000_0201);
        assert_eq!(kernel_prepared_addr_from_ipv4_uint32(0xc000_0201), a);
        assert!(KernelPreparedAddr::default().is_zero());
        assert_eq!(KernelPreparedAddr::default().ipv4_uint32().unwrap(), 0);
        let v6 = addr("2001:db8::10", IP_FAMILY_IPV6);
        assert_eq!(v6.0[..4], [0x20, 0x01, 0x0d, 0xb8]);
        assert_eq!(v6.0[15], 0x10);
        assert_eq!(format!("{:#}", kernel_prepared_addr_from_ip(None, IP_FAMILY_IPV6).unwrap_err()), "invalid IPv6 address");
    }

    fn forward_rule(in_ip: &str, out_ip: &str, transparent: bool) -> Rule {
        Rule { id: 1, in_ip: in_ip.into(), out_ip: out_ip.into(), in_port: 80, out_port: 8080, protocol: "tcp".into(), transparent, ..Default::default() }
    }

    #[test]
    fn build_kernel_prepared_forward_rule_spec_follows_go() {
        // IPv6 full NAT.
        let mut resolve = |family: &str| -> Result<Option<IpAddr>> {
            assert_eq!(family, IP_FAMILY_IPV6);
            Ok(crate::ip_family::parse_ip_literal("2001:db8::30"))
        };
        let spec = build_kernel_prepared_forward_rule_spec(&forward_rule("2001:db8::10", "2001:db8::20", false), Some(&mut resolve)).unwrap();
        assert_eq!(spec.family, IP_FAMILY_IPV6);
        assert_eq!(spec.dst_addr, addr("2001:db8::10", IP_FAMILY_IPV6));
        assert_eq!(spec.backend_addr, addr("2001:db8::20", IP_FAMILY_IPV6));
        assert_eq!(spec.nat_addr, addr("2001:db8::30", IP_FAMILY_IPV6));
        // TestBuildKernelPreparedForwardRuleSpecIPv4.
        let mut resolve_v4 = |family: &str| -> Result<Option<IpAddr>> {
            assert_eq!(family, IP_FAMILY_IPV4);
            Ok(crate::ip_family::parse_ip_literal("203.0.113.30"))
        };
        let spec = build_kernel_prepared_forward_rule_spec(&forward_rule("198.51.100.10", "192.0.2.20", false), Some(&mut resolve_v4)).unwrap();
        assert_eq!(spec.family, IP_FAMILY_IPV4);
        assert_eq!(
            (spec.dst_addr.ipv4_uint32().unwrap(), spec.backend_addr.ipv4_uint32().unwrap(), spec.nat_addr.ipv4_uint32().unwrap()),
            (0xc633_640a, 0xc000_0214, 0xcb00_711e)
        );
        // Wildcard IPv4 inbound, transparent: no NAT address.
        let spec = build_kernel_prepared_forward_rule_spec(&forward_rule("0.0.0.0", "192.0.2.20", true), None).unwrap();
        assert!(spec.dst_addr.is_zero() && spec.nat_addr.is_zero());
        assert_eq!(spec.backend_addr.ipv4_uint32().unwrap(), 0xc000_0214);
        // Errors.
        let err = |rule: Rule, resolve: Option<&mut dyn FnMut(&str) -> Result<Option<IpAddr>>>| {
            format!("{:#}", build_kernel_prepared_forward_rule_spec(&rule, resolve).unwrap_err())
        };
        assert_eq!(err(forward_rule("192.0.2.1", "2001:db8::1", false), None), "kernel dataplane does not support mixed IPv4/IPv6 forwarding");
        assert_eq!(err(forward_rule("", "", false), None), "kernel dataplane requires valid inbound/outbound IP addresses");
        assert_eq!(err(forward_rule("2001:db8::1", "2001:db8::2", true), None), "kernel dataplane currently does not support transparent IPv6 rules");
        assert_eq!(err(forward_rule("192.0.2.1", "192.0.2.2", false), None), "missing outbound nat IPv4 resolver");
        let mut unspecified = |_: &str| -> Result<Option<IpAddr>> { Ok(crate::ip_family::parse_ip_literal("0.0.0.0")) };
        assert_eq!(err(forward_rule("192.0.2.1", "192.0.2.2", false), Some(&mut unspecified)), "missing outbound nat IPv4 address");
        let mut none = |_: &str| -> Result<Option<IpAddr>> { Ok(None) };
        assert_eq!(err(forward_rule("192.0.2.1", "192.0.2.2", false), Some(&mut none)), "missing outbound nat IPv4 address");
        let mut failing = |_: &str| -> Result<Option<IpAddr>> { Err(anyhow!("no usable address")) };
        assert_eq!(err(forward_rule("192.0.2.1", "192.0.2.2", false), Some(&mut failing)), "no usable address");
        assert!(err(forward_rule("192.0.2.1", "0.0.0.0", false), None).starts_with("parse outbound ip \"0.0.0.0\": "));
    }
}
