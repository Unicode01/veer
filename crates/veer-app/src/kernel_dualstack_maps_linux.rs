//! Port of internal/app/kernel_dualstack_maps_linux.go: the IPv6 map
//! mirrors, the per-family encoding of prepared rules and the rule
//! revision (the flow contract hash stored in every flow).

use std::cmp::Ordering;

use anyhow::{anyhow, Result};
use sha2::{Digest, Sha256};
use veer_ebpf::hotrestart::names;
use veer_gocompat::fmt::quote;

use crate::ip_family::{ip_literal_family, IP_FAMILY_IPV4, IP_FAMILY_IPV6};
use crate::kernel_prepared_rule::{KernelPreparedAddr, KernelPreparedRuleSpec};
use crate::kernel_runtime_linux::{
    kernel_rule_protocol, PreparedKernelRule, TcRuleKeyV4, KERNEL_RULE_FLAG_EGRESS_NAT, KERNEL_RULE_FLAG_FULL_CONE,
    KERNEL_RULE_FLAG_FULL_NAT, KERNEL_RULE_FLAG_PASSTHROUGH,
};

pub use pending::*;

pub const KERNEL_RULES_MAP_NAME_V4: &str = names::RULES_V4;
pub const KERNEL_FLOWS_MAP_NAME_V4: &str = names::FLOWS_V4;
pub const KERNEL_NAT_PORTS_MAP_NAME_V4: &str = names::NAT_PORTS_V4;
pub const KERNEL_NAT_PEERS_MAP_NAME_V4: &str = names::NAT_PEERS_V4;
pub const KERNEL_RULES_MAP_NAME_V6: &str = names::RULES_V6;
pub const KERNEL_FLOWS_MAP_NAME_V6: &str = names::FLOWS_V6;
pub const KERNEL_NAT_PORTS_MAP_NAME_V6: &str = names::NAT_PORTS_V6;
pub const KERNEL_NAT_PEERS_MAP_NAME_V6: &str = names::NAT_PEERS_V6;

/// Go `kernelRuleFlowContractFlags`: the rule flags that are part of the
/// flow contract.
pub const KERNEL_RULE_FLOW_CONTRACT_FLAGS: u16 =
    KERNEL_RULE_FLAG_FULL_NAT | KERNEL_RULE_FLAG_EGRESS_NAT | KERNEL_RULE_FLAG_PASSTHROUGH | KERNEL_RULE_FLAG_FULL_CONE;

veer_ebpf::pod! {
    /// Go `tcRuleKeyV6` (struct rule_key_v6, 24 bytes).
    #[derive(Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
    pub struct TcRuleKeyV6 {
        pub if_index: u32,
        pub dst_addr: [u8; 16],
        pub dst_port: u16,
        pub proto: u8,
        pub pad: u8,
    }
}

veer_ebpf::pod! {
    /// Go `tcRuleValueV6` (struct rule_value_v6, 64 bytes).
    #[derive(Debug, PartialEq, Eq, Hash)]
    pub struct TcRuleValueV6 {
        pub rule_id: u32,
        pub backend_addr: [u8; 16],
        pub backend_port: u16,
        pub flags: u16,
        pub out_if_index: u32,
        pub nat_addr: [u8; 16],
        pub src_mac: [u8; 6],
        pub dst_mac: [u8; 6],
        pub revision: u64,
    }
}

veer_ebpf::pod! {
    /// Go `tcFlowKeyV6` (struct flow_key_v6, 44 bytes).
    #[derive(Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
    pub struct TcFlowKeyV6 {
        pub if_index: u32,
        pub src_addr: [u8; 16],
        pub dst_addr: [u8; 16],
        pub src_port: u16,
        pub dst_port: u16,
        pub proto: u8,
        pub pad: [u8; 3],
    }
}

veer_ebpf::pod! {
    /// Go `tcFlowFastV6` (struct flow_fast_v6, 56 bytes): the IPv6 flow
    /// cache record; see `TcFlowFastV4`.
    #[derive(Debug, PartialEq, Eq, Hash)]
    pub struct TcFlowFastV6 {
        pub stamp: u32,
        pub out_if_index: u32,
        pub in_if_index: u32,
        pub max_len: u16,
        pub dst_port: u16,
        pub dmac: [u8; 6],
        pub smac: [u8; 6],
        pub in_dmac: [u8; 6],
        pub pad: [u8; 2],
        pub dst_addr: [u8; 16],
        pub pad2: u32,
    }
}

veer_ebpf::pod! {
    /// Go `tcFlowValueV6` (struct flow_value_v6 of the tc object, 168
    /// bytes). The xdp object's entries end before `fast`
    /// ([`XdpFlowValueV6`]); single reads of either object's IPv6 flows
    /// decode into this type ([`TcFlowValueV6::unmarshal_binary`]), and
    /// nothing in user space writes them.
    #[derive(Debug, PartialEq, Eq, Hash)]
    pub struct TcFlowValueV6 {
        pub rule_id: u32,
        pub front_addr: [u8; 16],
        pub client_addr: [u8; 16],
        pub nat_addr: [u8; 16],
        pub in_if_index: u32,
        pub front_port: u16,
        pub client_port: u16,
        pub nat_port: u16,
        pub flags: u16,
        pub front_mac: [u8; 6],
        pub client_mac: [u8; 6],
        pub pad: u32,
        pub last_seen_ns: u64,
        pub front_close_seen_ns: u64,
        pub rule_revision: u64,
        pub session_id: u64,
        pub fast: TcFlowFastV6,
    }
}

veer_ebpf::pod! {
    /// Go `xdpFlowValueV6` (struct flow_value_v6 of the xdp object, 112
    /// bytes): [`TcFlowValueV6`] without `fast`.
    #[derive(Debug, PartialEq, Eq, Hash)]
    pub struct XdpFlowValueV6 {
        pub rule_id: u32,
        pub front_addr: [u8; 16],
        pub client_addr: [u8; 16],
        pub nat_addr: [u8; 16],
        pub in_if_index: u32,
        pub front_port: u16,
        pub client_port: u16,
        pub nat_port: u16,
        pub flags: u16,
        pub front_mac: [u8; 6],
        pub client_mac: [u8; 6],
        pub pad: u32,
        pub last_seen_ns: u64,
        pub front_close_seen_ns: u64,
        pub rule_revision: u64,
        pub session_id: u64,
    }
}

/// Go `xdpFlowValueV6Size`.
pub const XDP_FLOW_VALUE_V6_SIZE: usize = std::mem::size_of::<XdpFlowValueV6>();

impl TcFlowValueV6 {
    /// Go `UnmarshalBinary`: an IPv6 flow entry of either object, a tc
    /// entry or an xdp entry (which leaves `fast` zero).
    pub fn unmarshal_binary(data: &[u8]) -> Result<TcFlowValueV6> {
        let size = std::mem::size_of::<TcFlowValueV6>();
        if data.len() != size && data.len() != XDP_FLOW_VALUE_V6_SIZE {
            return Err(anyhow!("IPv6 flow entry has {} bytes, want {} or {}", data.len(), size, XDP_FLOW_VALUE_V6_SIZE));
        }
        let mut out = TcFlowValueV6::default();
        veer_ebpf::pod::bytes_of_mut(&mut out)[..data.len()].copy_from_slice(data);
        Ok(out)
    }
}

impl XdpFlowValueV6 {
    /// Go `tc`: the entry with an empty flow cache record.
    pub fn tc(&self) -> TcFlowValueV6 {
        let mut out = TcFlowValueV6::default();
        veer_ebpf::pod::bytes_of_mut(&mut out)[..XDP_FLOW_VALUE_V6_SIZE].copy_from_slice(veer_ebpf::pod::bytes_of(self));
        out
    }
}

veer_ebpf::pod! {
    /// Go `tcNATPortKeyV6` (struct nat_port_key_v6, 24 bytes).
    #[derive(Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
    pub struct TcNATPortKeyV6 {
        pub if_index: u32,
        pub nat_addr: [u8; 16],
        pub nat_port: u16,
        pub proto: u8,
        pub pad: u8,
    }
}

/// Go `normalizedKernelPreparedRuleFamily`.
pub fn normalized_kernel_prepared_rule_family(family: &str) -> &'static str {
    if family == IP_FAMILY_IPV6 {
        IP_FAMILY_IPV6
    } else {
        IP_FAMILY_IPV4
    }
}

/// Go `normalizedKernelPreparedRuleSpec`.
pub fn normalized_kernel_prepared_rule_spec(spec: &KernelPreparedRuleSpec) -> KernelPreparedRuleSpec {
    KernelPreparedRuleSpec { family: normalized_kernel_prepared_rule_family(&spec.family).to_string(), ..spec.clone() }
}

/// Go `sameKernelPreparedRuleSpec`.
pub fn same_kernel_prepared_rule_spec(a: &KernelPreparedRuleSpec, b: &KernelPreparedRuleSpec) -> bool {
    normalized_kernel_prepared_rule_spec(a) == normalized_kernel_prepared_rule_spec(b)
}

/// Go `kernelPreparedRuleFamily`: the spec's family, or the family of the
/// rule's addresses when the spec has none.
pub fn kernel_prepared_rule_family(item: &PreparedKernelRule) -> &'static str {
    if item.spec.family.is_empty() {
        let family = ip_literal_family(&item.rule.in_ip);
        if !family.is_empty() {
            return normalized_kernel_prepared_rule_family(family);
        }
        let family = ip_literal_family(&item.rule.out_ip);
        if !family.is_empty() {
            return normalized_kernel_prepared_rule_family(family);
        }
    }
    normalized_kernel_prepared_rule_family(&item.spec.family)
}

/// Go `kernelPreparedRuleMapNames`: the rules, flows and NAT port maps of
/// a family.
pub fn kernel_prepared_rule_map_names(family: &str) -> Result<(&'static str, &'static str, &'static str)> {
    match family.trim() {
        "" | IP_FAMILY_IPV4 => Ok((KERNEL_RULES_MAP_NAME_V4, KERNEL_FLOWS_MAP_NAME_V4, KERNEL_NAT_PORTS_MAP_NAME_V4)),
        IP_FAMILY_IPV6 => Ok((KERNEL_RULES_MAP_NAME_V6, KERNEL_FLOWS_MAP_NAME_V6, KERNEL_NAT_PORTS_MAP_NAME_V6)),
        _ => Err(anyhow!("unsupported kernel rule family {}", quote(family))),
    }
}

/// Go `encodePreparedKernelRuleV4`.
pub fn encode_prepared_kernel_rule_v4(item: &PreparedKernelRule) -> Result<(TcRuleKeyV4, crate::kernel_runtime_linux::TcRuleValueV4)> {
    if kernel_prepared_rule_family(item) != IP_FAMILY_IPV4 {
        return Err(anyhow!("prepared kernel rule family {} is not encodable as IPv4", quote(&item.spec.family)));
    }
    Ok((item.key, item.value))
}

/// Go `encodePreparedKernelRuleV6`.
pub fn encode_prepared_kernel_rule_v6(item: &PreparedKernelRule) -> Result<(TcRuleKeyV6, TcRuleValueV6)> {
    if kernel_prepared_rule_family(item) != IP_FAMILY_IPV6 {
        return Err(anyhow!("prepared kernel rule family {} is not encodable as IPv6", quote(&item.spec.family)));
    }
    if item.rule.id <= 0 || item.rule.id > u32::MAX as i64 {
        return Err(anyhow!("kernel dataplane requires a rule id in uint32 range"));
    }
    let mut out_if_index = item.value.out_if_index;
    if out_if_index == 0 && item.out_if_index > 0 {
        out_if_index = item.out_if_index as u32;
    }
    Ok((
        TcRuleKeyV6 {
            if_index: item.in_if_index as u32,
            dst_addr: item.spec.dst_addr.0,
            dst_port: item.rule.in_port as u16,
            proto: kernel_rule_protocol(&item.rule.protocol),
            pad: 0,
        },
        TcRuleValueV6 {
            rule_id: item.rule.id as u32,
            backend_addr: item.spec.backend_addr.0,
            backend_port: item.rule.out_port as u16,
            flags: item.value.flags,
            out_if_index,
            nat_addr: item.spec.nat_addr.0,
            src_mac: item.value.src_mac,
            dst_mac: item.value.dst_mac,
            revision: item.value.revision,
        },
    ))
}

/// Go `kernelRuleFlowRevisionV4`: the hash of `kernelRuleFlowContractV4`.
pub fn kernel_rule_flow_revision_v4(key: &TcRuleKeyV4, backend_addr: u32, backend_port: u16, flags: u16, out_if_index: u32, nat_addr: u32) -> Result<u64> {
    // binary.Write(LittleEndian) of the packed contract (28 bytes).
    let mut payload = Vec::with_capacity(28);
    payload.extend_from_slice(&key.if_index.to_le_bytes());
    payload.extend_from_slice(&key.dst_addr.to_le_bytes());
    payload.extend_from_slice(&key.dst_port.to_le_bytes());
    payload.push(key.proto);
    payload.push(key.pad);
    payload.extend_from_slice(&backend_addr.to_le_bytes());
    payload.extend_from_slice(&backend_port.to_le_bytes());
    payload.extend_from_slice(&(flags & KERNEL_RULE_FLOW_CONTRACT_FLAGS).to_le_bytes());
    payload.extend_from_slice(&out_if_index.to_le_bytes());
    payload.extend_from_slice(&nat_addr.to_le_bytes());
    Ok(hash_kernel_rule_flow_contract(&payload))
}

/// Go `kernelRuleFlowRevisionV6`: the hash of `kernelRuleFlowContractV6`.
pub fn kernel_rule_flow_revision_v6(
    key: &TcRuleKeyV6,
    backend_addr: [u8; 16],
    backend_port: u16,
    flags: u16,
    out_if_index: u32,
    nat_addr: [u8; 16],
) -> Result<u64> {
    // binary.Write(LittleEndian) of the packed contract (64 bytes).
    let mut payload = Vec::with_capacity(64);
    payload.extend_from_slice(&key.if_index.to_le_bytes());
    payload.extend_from_slice(&key.dst_addr);
    payload.extend_from_slice(&key.dst_port.to_le_bytes());
    payload.push(key.proto);
    payload.push(key.pad);
    payload.extend_from_slice(&backend_addr);
    payload.extend_from_slice(&backend_port.to_le_bytes());
    payload.extend_from_slice(&(flags & KERNEL_RULE_FLOW_CONTRACT_FLAGS).to_le_bytes());
    payload.extend_from_slice(&out_if_index.to_le_bytes());
    payload.extend_from_slice(&nat_addr);
    Ok(hash_kernel_rule_flow_contract(&payload))
}

/// Go `hashKernelRuleFlowContract`: the first 8 bytes of the SHA-256 of
/// the little-endian contract, as a little-endian u64; 0 becomes 1.
pub fn hash_kernel_rule_flow_contract(payload: &[u8]) -> u64 {
    let sum = Sha256::digest(payload);
    let revision = u64::from_le_bytes(sum[..8].try_into().expect("8 bytes"));
    if revision == 0 {
        1
    } else {
        revision
    }
}

/// Go `assignPreparedKernelRuleRevision`.
pub fn assign_prepared_kernel_rule_revision(item: &mut PreparedKernelRule) -> Result<()> {
    if kernel_prepared_rule_family(item) == IP_FAMILY_IPV6 {
        let (key, value) = encode_prepared_kernel_rule_v6(item)?;
        item.value.revision = kernel_rule_flow_revision_v6(
            &key,
            value.backend_addr,
            value.backend_port,
            value.flags,
            prepared_kernel_rule_flow_out_if_index(item),
            value.nat_addr,
        )?;
    } else {
        item.value.revision = kernel_rule_flow_revision_v4(
            &item.key,
            item.value.backend_addr,
            item.value.backend_port,
            item.value.flags,
            prepared_kernel_rule_flow_out_if_index(item),
            item.value.nat_addr,
        )?;
    }
    Ok(())
}

/// Go `preparedKernelRuleFlowOutIfIndex`: the out interface of the flow
/// contract; for a transparent rule on a bridge port, the bridge.
pub fn prepared_kernel_rule_flow_out_if_index(item: &PreparedKernelRule) -> u32 {
    let mut out_if_index = item.value.out_if_index;
    if out_if_index == 0 && item.out_if_index > 0 {
        out_if_index = item.out_if_index as u32;
    }
    if !item.rule.transparent {
        return out_if_index;
    }
    for mapping in &item.reply_if_parents {
        if mapping.ifindex > 0 && mapping.ifindex as u32 == out_if_index && mapping.parent_if_index > 0 {
            return mapping.parent_if_index as u32;
        }
    }
    out_if_index
}

/// Go `preparedKernelRuleFlowRevision`: the stored revision, or the one it
/// would get.
pub fn prepared_kernel_rule_flow_revision(item: &PreparedKernelRule) -> Result<u64> {
    if item.value.revision != 0 {
        return Ok(item.value.revision);
    }
    let mut item = item.clone();
    assign_prepared_kernel_rule_revision(&mut item)?;
    Ok(item.value.revision)
}

/// Go `kernelRuleFlowContractFlagsFromXDP`: the XDP flags of the flow
/// contract as TC flag bits.
pub fn kernel_rule_flow_contract_flags_from_xdp(flags: u16) -> u16 {
    let mut normalized = 0;
    if flags & XDP_RULE_FLAG_FULL_NAT != 0 {
        normalized |= KERNEL_RULE_FLAG_FULL_NAT;
    }
    if flags & XDP_RULE_FLAG_EGRESS_NAT != 0 {
        normalized |= KERNEL_RULE_FLAG_EGRESS_NAT;
    }
    if flags & XDP_RULE_FLAG_FULL_CONE != 0 {
        normalized |= KERNEL_RULE_FLAG_FULL_CONE;
    }
    normalized
}

/// Go `assignPreparedXDPKernelRuleRevision`.
pub fn assign_prepared_xdp_kernel_rule_revision(item: &mut PreparedXDPKernelRule) -> Result<()> {
    if xdp_prepared_rule_family(item) == IP_FAMILY_IPV6 {
        let value = &item.value_v6;
        item.value_v6.revision = kernel_rule_flow_revision_v6(
            &item.key_v6,
            value.backend_addr,
            value.backend_port,
            kernel_rule_flow_contract_flags_from_xdp(value.flags),
            value.out_if_index,
            value.nat_addr,
        )?;
    } else {
        let value = &item.value_v4;
        item.value_v4.revision = kernel_rule_flow_revision_v4(
            &item.key_v4,
            value.backend_addr,
            value.backend_port,
            kernel_rule_flow_contract_flags_from_xdp(value.flags),
            value.out_if_index,
            value.nat_addr,
        )?;
    }
    Ok(())
}

/// Go `preparedXDPKernelRuleFlowRevision`.
pub fn prepared_xdp_kernel_rule_flow_revision(item: &PreparedXDPKernelRule) -> Result<u64> {
    let family = xdp_prepared_rule_family(item);
    if family == IP_FAMILY_IPV6 && item.value_v6.revision != 0 {
        return Ok(item.value_v6.revision);
    }
    if family == IP_FAMILY_IPV4 && item.value_v4.revision != 0 {
        return Ok(item.value_v4.revision);
    }
    let mut item = item.clone();
    assign_prepared_xdp_kernel_rule_revision(&mut item)?;
    if family == IP_FAMILY_IPV6 {
        return Ok(item.value_v6.revision);
    }
    Ok(item.value_v4.revision)
}

/// Go `compareKernelPreparedAddr`.
pub fn compare_kernel_prepared_addr(a: &KernelPreparedAddr, b: &KernelPreparedAddr) -> Ordering {
    a.0.cmp(&b.0)
}

/// Items of other groups' files this module uses (3b-4: the XDP engine).
pub mod pending {
    use super::{TcRuleKeyV6, IP_FAMILY_IPV4};
    use crate::kernel_dualstack_maps_linux::normalized_kernel_prepared_rule_family;
    use crate::kernel_prepared_rule::KernelPreparedRuleSpec;
    use crate::kernel_runtime_linux::TcRuleKeyV4;
    use crate::model::Rule;

    /// RIIR-NEEDS(3b-4): kernel_runtime_xdp_linux.go `xdpRuleFlagFullNAT`.
    pub const XDP_RULE_FLAG_FULL_NAT: u16 = 0x1;
    /// RIIR-NEEDS(3b-4): `xdpRuleFlagBridgeL2`.
    pub const XDP_RULE_FLAG_BRIDGE_L2: u16 = 0x2;
    /// RIIR-NEEDS(3b-4): `xdpRuleFlagBridgeIngressL2`.
    pub const XDP_RULE_FLAG_BRIDGE_INGRESS_L2: u16 = 0x4;
    /// RIIR-NEEDS(3b-4): `xdpRuleFlagTrafficStats`.
    pub const XDP_RULE_FLAG_TRAFFIC_STATS: u16 = 0x8;
    /// RIIR-NEEDS(3b-4): `xdpRuleFlagPreparedL2`.
    pub const XDP_RULE_FLAG_PREPARED_L2: u16 = 0x10;
    /// RIIR-NEEDS(3b-4): `xdpRuleFlagEgressNAT`.
    pub const XDP_RULE_FLAG_EGRESS_NAT: u16 = 0x20;
    /// RIIR-NEEDS(3b-4): `xdpRuleFlagFullCone`.
    pub const XDP_RULE_FLAG_FULL_CONE: u16 = 0x40;

    veer_ebpf::pod! {
        /// RIIR-NEEDS(3b-4): `xdpRuleValueV4` (faithful; struct
        /// rule_value_v4 of the xdp object, 40 bytes).
        #[derive(Debug, PartialEq, Eq, Hash)]
        pub struct XdpRuleValueV4 {
            pub rule_id: u32,
            pub backend_addr: u32,
            pub backend_port: u16,
            pub flags: u16,
            pub out_if_index: u32,
            pub nat_addr: u32,
            pub src_mac: [u8; 6],
            pub dst_mac: [u8; 6],
            pub revision: u64,
        }
    }

    veer_ebpf::pod! {
        /// RIIR-NEEDS(3b-4): `xdpRuleValueV6` (faithful, 64 bytes).
        #[derive(Debug, PartialEq, Eq, Hash)]
        pub struct XdpRuleValueV6 {
            pub rule_id: u32,
            pub backend_addr: [u8; 16],
            pub backend_port: u16,
            pub flags: u16,
            pub out_if_index: u32,
            pub nat_addr: [u8; 16],
            pub src_mac: [u8; 6],
            pub dst_mac: [u8; 6],
            pub revision: u64,
        }
    }

    /// RIIR-NEEDS(3b-4): `preparedXDPKernelRule` (faithful).
    #[derive(Debug, Clone, Default)]
    pub struct PreparedXDPKernelRule {
        pub rule: Rule,
        pub in_if_index: i64,
        pub out_if_index: i64,
        pub ingress_mac: [u8; 6],
        pub spec: KernelPreparedRuleSpec,
        pub key_v4: TcRuleKeyV4,
        pub value_v4: XdpRuleValueV4,
        pub key_v6: TcRuleKeyV6,
        pub value_v6: XdpRuleValueV6,
    }

    /// RIIR-NEEDS(3b-4): `xdpPreparedRuleFamily` (a faithful copy, so the
    /// XDP revision above can be tested; 3b-4 replaces it).
    pub fn xdp_prepared_rule_family(item: &PreparedXDPKernelRule) -> &'static str {
        if !item.spec.family.is_empty() {
            return normalized_kernel_prepared_rule_family(&item.spec.family);
        }
        let family = crate::ip_family::ip_literal_family(&item.rule.in_ip);
        if !family.is_empty() {
            return normalized_kernel_prepared_rule_family(family);
        }
        let family = crate::ip_family::ip_literal_family(&item.rule.out_ip);
        if !family.is_empty() {
            return normalized_kernel_prepared_rule_family(family);
        }
        IP_FAMILY_IPV4
    }
}

#[cfg(test)]
mod tests {
    //! kernel_dualstack_maps_linux_test.go, and the revision cases of the Go
    //! differential fixture (tests/gocompat/kernel_helpers_fixture_test.go.txt).
    use super::*;
    use crate::ip_family::parse_ip_literal;
    use crate::kernel_prepared_rule::kernel_prepared_addr_from_ip;
    use crate::kernel_rule_id::fixture_lcg::{Lcg, RESULTS};
    use crate::kernel_runtime_linux::{same_prepared_kernel_rule_dataplane, TcRuleValueV4, KERNEL_RULE_FLAG_TRAFFIC_STATS};
    use crate::model::Rule;

    fn addr(literal: &str, family: &str) -> KernelPreparedAddr {
        kernel_prepared_addr_from_ip(parse_ip_literal(literal).as_ref(), family).unwrap()
    }

    // The rule revision is stored in every flow and compared across hot
    // restarts between Go and Rust: it must match Go bit for bit.
    #[test]
    fn rule_revisions_match_the_go_fixture() {
        let mut g = Lcg(0x5eed);
        let mut lines = Vec::new();
        for i in 0..200 {
            let protos = [6u8, 17, 1];
            let if_index = g.pick(64) as u32;
            let dst_addr = g.next() as u32;
            let dst_port = g.next() as u16;
            let proto = protos[g.pick(3) as usize];
            let key = TcRuleKeyV4 { if_index, dst_addr, dst_port, proto, pad: 0 };
            let (backend_addr, backend_port, flags) = (g.next() as u32, g.next() as u16, g.next() as u16);
            let (out_if_index, nat_addr) = (g.pick(1000) as u32, g.next() as u32);
            let revision = kernel_rule_flow_revision_v4(&key, backend_addr, backend_port, flags, out_if_index, nat_addr).unwrap();
            lines.push(format!("{{\"kind\":\"revision_v4\",\"case\":{i},\"revision\":{revision}}}"));
        }
        for i in 0..100 {
            let if_index = g.pick(64) as u32;
            let dst_addr = g.bytes16();
            let dst_port = g.next() as u16;
            let proto = g.pick(18) as u8;
            let key = TcRuleKeyV6 { if_index, dst_addr, dst_port, proto, pad: 0 };
            let backend_addr = g.bytes16();
            let (backend_port, flags) = (g.next() as u16, g.next() as u16);
            let out_if_index = g.pick(1000) as u32;
            let nat_addr = g.bytes16();
            let revision = kernel_rule_flow_revision_v6(&key, backend_addr, backend_port, flags, out_if_index, nat_addr).unwrap();
            lines.push(format!("{{\"kind\":\"revision_v6\",\"case\":{i},\"revision\":{revision}}}"));
        }
        let want: Vec<&str> = RESULTS.lines().filter(|line| line.contains("\"kind\":\"revision_v")).collect();
        assert_eq!(lines.len(), want.len());
        for (got, want) in lines.iter().zip(want) {
            assert_eq!(got, want);
        }
    }

    // TestKernelPreparedRuleMapNames.
    #[test]
    fn kernel_prepared_rule_map_names_follow_go() {
        assert_eq!(kernel_prepared_rule_map_names(IP_FAMILY_IPV4).unwrap(), ("rules_v4", "flows_v4", "nat_ports_v4"));
        assert_eq!(kernel_prepared_rule_map_names("").unwrap(), ("rules_v4", "flows_v4", "nat_ports_v4"));
        assert_eq!(kernel_prepared_rule_map_names(IP_FAMILY_IPV6).unwrap(), ("rules_v6", "flows_v6", "nat_ports_v6"));
        assert_eq!(format!("{:#}", kernel_prepared_rule_map_names("bogus").unwrap_err()), "unsupported kernel rule family \"bogus\"");
    }

    // TestEncodePreparedKernelRuleV6.
    #[test]
    fn encode_prepared_kernel_rule_v6_follows_go() {
        let item = PreparedKernelRule {
            rule: Rule { id: 7, in_port: 443, out_port: 8443, protocol: "tcp".into(), ..Default::default() },
            in_if_index: 4,
            out_if_index: 9,
            spec: KernelPreparedRuleSpec {
                family: IP_FAMILY_IPV6.into(),
                dst_addr: addr("2001:db8::10", IP_FAMILY_IPV6),
                backend_addr: addr("2001:db8::20", IP_FAMILY_IPV6),
                nat_addr: addr("2001:db8::30", IP_FAMILY_IPV6),
            },
            value: TcRuleValueV4 {
                flags: KERNEL_RULE_FLAG_FULL_NAT | KERNEL_RULE_FLAG_TRAFFIC_STATS,
                out_if_index: 9,
                src_mac: [0, 1, 2, 3, 4, 5],
                dst_mac: [6, 7, 8, 9, 10, 11],
                ..Default::default()
            },
            ..Default::default()
        };
        let (key, value) = encode_prepared_kernel_rule_v6(&item).unwrap();
        assert_eq!((key.if_index, key.dst_port, key.proto), (4, 443, kernel_rule_protocol("tcp")));
        assert_eq!(key.dst_addr, item.spec.dst_addr.0);
        assert_eq!((value.rule_id, value.backend_port, value.out_if_index), (7, 8443, 9));
        assert_eq!((value.backend_addr, value.nat_addr), (item.spec.backend_addr.0, item.spec.nat_addr.0));
        assert_eq!((value.flags, value.src_mac, value.dst_mac), (item.value.flags, item.value.src_mac, item.value.dst_mac));
    }

    // TestEncodePreparedKernelRuleV6RejectsIPv4Spec.
    #[test]
    fn encode_prepared_kernel_rule_v6_rejects_ipv4_spec() {
        let item = PreparedKernelRule {
            rule: Rule { id: 1, protocol: "tcp".into(), ..Default::default() },
            spec: KernelPreparedRuleSpec { family: IP_FAMILY_IPV4.into(), ..Default::default() },
            ..Default::default()
        };
        assert_eq!(format!("{:#}", encode_prepared_kernel_rule_v6(&item).unwrap_err()), "prepared kernel rule family \"ipv4\" is not encodable as IPv6");
        let v6 = PreparedKernelRule { spec: KernelPreparedRuleSpec { family: IP_FAMILY_IPV6.into(), ..Default::default() }, ..Default::default() };
        assert_eq!(format!("{:#}", encode_prepared_kernel_rule_v6(&v6).unwrap_err()), "kernel dataplane requires a rule id in uint32 range");
        assert!(encode_prepared_kernel_rule_v4(&v6).is_err());
    }

    // TestKernelDualstackMapStructSizes.
    #[test]
    fn kernel_dualstack_map_struct_sizes() {
        use std::mem::size_of;
        assert_eq!(size_of::<TcRuleKeyV6>(), 24);
        assert_eq!(size_of::<TcRuleValueV6>(), 64);
        assert_eq!(size_of::<TcFlowKeyV6>(), 44);
        assert_eq!(size_of::<TcFlowFastV6>(), 56);
        assert_eq!(size_of::<TcFlowValueV6>(), 168);
        assert_eq!(size_of::<XdpFlowValueV6>(), 112);
        assert_eq!(size_of::<TcNATPortKeyV6>(), 24);
        assert_eq!(size_of::<XdpRuleValueV4>(), 40);
        assert_eq!(size_of::<XdpRuleValueV6>(), 64);
        assert_eq!(size_of::<crate::kernel_runtime_occupancy_linux::KernelOccupancyValueV4>(), 32);
        // Field offsets the BPF side relies on (dataplane.md 2.3).
        let value = TcFlowValueV6 { last_seen_ns: 1, ..Default::default() };
        assert_eq!(&veer_ebpf::pod::bytes_of(&value)[80..88], &1u64.to_ne_bytes());
        let mut value = TcFlowValueV6::default();
        value.fast.stamp = 2;
        assert_eq!(&veer_ebpf::pod::bytes_of(&value)[112..116], &2u32.to_ne_bytes());
    }

    // TestSamePreparedKernelRuleDataplaneDetectsSpecDifference.
    #[test]
    #[ignore = "RIIR-NEEDS(3b-5): same_prepared_kernel_rule_dataplane is a stub"]
    fn same_prepared_kernel_rule_dataplane_detects_spec_difference() {
        let base = PreparedKernelRule {
            rule: Rule { id: 9, protocol: "tcp".into(), ..Default::default() },
            in_if_index: 1,
            out_if_index: 2,
            spec: KernelPreparedRuleSpec {
                family: IP_FAMILY_IPV4.into(),
                dst_addr: addr("198.51.100.10", IP_FAMILY_IPV4),
                backend_addr: addr("192.0.2.20", IP_FAMILY_IPV4),
                ..Default::default()
            },
            key: TcRuleKeyV4 { if_index: 1, dst_addr: 1, dst_port: 443, proto: 6, pad: 0 },
            value: TcRuleValueV4 { rule_id: 9, backend_addr: 2, backend_port: 8443, out_if_index: 2, ..Default::default() },
            ..Default::default()
        };
        let mut diff = base.clone();
        diff.spec.family = IP_FAMILY_IPV6.into();
        diff.spec.dst_addr = addr("2001:db8::10", IP_FAMILY_IPV6);
        diff.spec.backend_addr = addr("2001:db8::20", IP_FAMILY_IPV6);
        assert!(!same_prepared_kernel_rule_dataplane(&base, &diff));
    }

    // TestKernelPreparedRuleFamilyFallsBackToRuleIPs.
    #[test]
    fn kernel_prepared_rule_family_falls_back_to_rule_ips() {
        let item = PreparedKernelRule { rule: Rule { in_ip: "2001:db8::10".into(), out_ip: "2001:db8::20".into(), ..Default::default() }, ..Default::default() };
        assert_eq!(kernel_prepared_rule_family(&item), IP_FAMILY_IPV6);
        assert_eq!(kernel_prepared_rule_family(&PreparedKernelRule::default()), IP_FAMILY_IPV4);
        let a = KernelPreparedRuleSpec { family: String::new(), ..Default::default() };
        let b = KernelPreparedRuleSpec { family: IP_FAMILY_IPV4.into(), ..Default::default() };
        assert!(same_kernel_prepared_rule_spec(&a, &b));
    }

    // TestPreparedXDPKernelRuleFlowRevisionNormalizesXDPFlags.
    #[test]
    fn prepared_xdp_kernel_rule_flow_revision_normalizes_xdp_flags() {
        let mut base = PreparedXDPKernelRule {
            rule: Rule { id: 17, protocol: "udp".into(), ..Default::default() },
            spec: KernelPreparedRuleSpec { family: IP_FAMILY_IPV4.into(), ..Default::default() },
            key_v4: TcRuleKeyV4 { if_index: 3, dst_addr: 0xc000_0201, dst_port: 443, proto: 17, pad: 0 },
            value_v4: XdpRuleValueV4 {
                rule_id: 17,
                backend_addr: 0xc000_0202,
                backend_port: 8443,
                flags: XDP_RULE_FLAG_FULL_NAT | XDP_RULE_FLAG_EGRESS_NAT,
                out_if_index: 4,
                nat_addr: 0xc000_0203,
                ..Default::default()
            },
            ..Default::default()
        };
        assign_prepared_xdp_kernel_rule_revision(&mut base).unwrap();
        let mut non_flow = base.clone();
        non_flow.value_v4.revision = 0;
        non_flow.value_v4.flags |= XDP_RULE_FLAG_BRIDGE_L2 | XDP_RULE_FLAG_BRIDGE_INGRESS_L2 | XDP_RULE_FLAG_TRAFFIC_STATS | XDP_RULE_FLAG_PREPARED_L2;
        assign_prepared_xdp_kernel_rule_revision(&mut non_flow).unwrap();
        assert_eq!(non_flow.value_v4.revision, base.value_v4.revision, "non-flow XDP flags changed the revision");
        let mut full_cone = base.clone();
        full_cone.value_v4.revision = 0;
        full_cone.value_v4.flags |= XDP_RULE_FLAG_FULL_CONE;
        assign_prepared_xdp_kernel_rule_revision(&mut full_cone).unwrap();
        assert_ne!(full_cone.value_v4.revision, base.value_v4.revision, "the full-cone XDP flag kept the revision");
        assert_eq!(prepared_xdp_kernel_rule_flow_revision(&base).unwrap(), base.value_v4.revision);
        // The XDP revision equals the TC one of the same contract.
        let tc = kernel_rule_flow_revision_v4(&base.key_v4, 0xc000_0202, 8443, KERNEL_RULE_FLAG_FULL_NAT | KERNEL_RULE_FLAG_EGRESS_NAT, 4, 0xc000_0203).unwrap();
        assert_eq!(tc, base.value_v4.revision);
    }

    #[test]
    fn transparent_rules_hash_the_bridge_as_out_interface() {
        let mut item = PreparedKernelRule {
            rule: Rule { id: 5, transparent: true, ..Default::default() },
            out_if_index: 12,
            reply_if_parents: vec![crate::kernel_runtime_linux::KernelIfParentMapping { ifindex: 12, parent_if_index: 11 }],
            ..Default::default()
        };
        assert_eq!(prepared_kernel_rule_flow_out_if_index(&item), 11);
        item.rule.transparent = false;
        assert_eq!(prepared_kernel_rule_flow_out_if_index(&item), 12);
        assert_eq!(compare_kernel_prepared_addr(&addr("192.0.2.1", IP_FAMILY_IPV4), &addr("192.0.2.2", IP_FAMILY_IPV4)), Ordering::Less);
        assert_eq!(hash_kernel_rule_flow_contract(&[]), u64::from_le_bytes(Sha256::digest([]).as_slice()[..8].try_into().unwrap()));
        assert_ne!(prepared_kernel_rule_flow_revision(&item).unwrap(), 0);
    }
}
