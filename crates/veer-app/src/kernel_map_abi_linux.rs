//! Port of internal/app/kernel_map_abi_linux.go: the key and value sizes
//! the user-space map mirrors encode, checked against the maps of the
//! embedded objects (docs/riir/dataplane.md 2.3).
//!
//! Go kept the mirror types (`interface{}`) and took `binary.Size` of them;
//! here a contract holds the sizes, taken with `size_of` from the mirrors
//! (`pod!` types have no padding, so `size_of` is Go's `binary.Size`).
//! Mirrors of groups not ported yet are their C sizes in [`pending`].

use std::mem::size_of;

use anyhow::{anyhow, Result};
use veer_ebpf::{CollectionSpec, Pod};
use veer_gocompat::fmt::quote;

use crate::device_table::{TerminalIdKey, TerminalStateValue, TerminalStatsValue};
use crate::kernel_dualstack_maps_linux::{
    TcFlowKeyV6, TcFlowValueV6, TcNATPortKeyV6, TcRuleKeyV6, TcRuleValueV6, XdpFlowValueV6, XdpRuleValueV4, XdpRuleValueV6,
    KERNEL_FLOWS_MAP_NAME_V4, KERNEL_FLOWS_MAP_NAME_V6, KERNEL_NAT_PEERS_MAP_NAME_V4, KERNEL_NAT_PEERS_MAP_NAME_V6,
    KERNEL_NAT_PORTS_MAP_NAME_V4, KERNEL_NAT_PORTS_MAP_NAME_V6, KERNEL_RULES_MAP_NAME_V4, KERNEL_RULES_MAP_NAME_V6,
};
use crate::kernel_hairpin_linux::{TcHairpinAddrsV4, TcHairpinKeyV4, KERNEL_HAIRPIN_ADDRS_MAP_NAME_V4, KERNEL_HAIRPIN_MAP_NAME_V4};
use crate::kernel_local_nets_linux::KernelLocalNetKeyV4;
use crate::kernel_runtime_linux::{
    KernelLocalMACValue, TcFlowKeyV4, TcFlowValueV4, TcNATConfigValueV4, TcNATPeerKeyV4, TcNATPeerKeyV6, TcNATPeerValue, TcNATPortKeyV4,
    TcNATPortValue, TcRuleKeyV4, TcRuleValueV4, XdpFlowValueV4, KERNEL_DIAG_MAP_NAME, KERNEL_IF_PARENT_MAP_NAME, KERNEL_LOCAL_IPV4_MAP_NAME,
    KERNEL_LOCAL_MAC_MAP_NAME, KERNEL_LOCAL_NETS_MAP_NAME, KERNEL_NAT_CONFIG_MAP_NAME, KERNEL_OCCUPANCY_MAP_NAME, KERNEL_STATS_MAP_NAME,
    KERNEL_TC_FLOWS_OLD_MAP_NAME_V4, KERNEL_TC_FLOWS_OLD_MAP_NAME_V6, KERNEL_TC_FLOW_MIGRATION_STATE_MAP_NAME,
    KERNEL_TC_NAT_PEERS_OLD_MAP_NAME_V4, KERNEL_TC_NAT_PEERS_OLD_MAP_NAME_V6, KERNEL_TC_NAT_PORTS_OLD_MAP_NAME_V4,
    KERNEL_TC_NAT_PORTS_OLD_MAP_NAME_V6, KERNEL_TC_PACKET_METADATA_GENERATION_MAP_NAME_V4, KERNEL_TC_PACKET_METADATA_GENERATION_MAP_NAME_V6,
    KERNEL_TC_PLUGIN_CONFIG_MAP_NAME, KERNEL_TC_PLUGIN_HOOKS_MAP_NAME, KERNEL_TC_PLUGIN_INTERFACES_MAP_NAME, KERNEL_TC_PLUGIN_METRICS_MAP_NAME,
    KERNEL_TC_PROGRAM_CHAIN_MAP_NAME,
};
use crate::kernel_runtime_occupancy_linux::KernelOccupancyValueV4;
use crate::kernel_tc_bridge_ports_linux::{TcBridgePortKey, KERNEL_TC_BRIDGE_LINKS_MAP_NAME, KERNEL_TC_BRIDGE_PORTS_MAP_NAME};
use crate::kernel_tc_egress_nat_new_linux::KERNEL_TC_EGRESS_NAT_NEW_CHAIN_MAP_NAME;
use crate::kernel_tc_flow_cache_linux::{TcFlowCacheStateV4, KERNEL_TC_FLOW_CACHE_STATE_MAP_NAME};
use crate::kernel_tc_fragment_linux::{TcFragmentKeyV4, TcFragmentValueV4, KERNEL_TC_FRAGMENTS_MAP_NAME, KERNEL_TC_FRAGMENT_CHAIN_MAP_NAME};
use crate::kernel_tc_icmp_error_linux::KERNEL_TC_ICMP_ERROR_CHAIN_MAP_NAME;
use crate::kernel_tc_ifindex_hints_linux::KERNEL_TC_IFINDEX_HINTS_MAP_NAME;

pub use pending::*;

/// Go `kernelMapABIContract`: a map and the sizes Go encodes its keys and
/// values with.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct KernelMapABIContract {
    pub name: &'static str,
    pub key_size: u32,
    pub value_size: u32,
}

impl KernelMapABIContract {
    /// A contract of the mirror types K and V.
    pub fn of<K: Pod, V: Pod>(name: &'static str) -> KernelMapABIContract {
        KernelMapABIContract { name, key_size: size_of::<K>() as u32, value_size: size_of::<V>() as u32 }
    }

    /// A contract of a mirror known by its size only.
    pub const fn sized(name: &'static str, key_size: u32, value_size: u32) -> KernelMapABIContract {
        KernelMapABIContract { name, key_size, value_size }
    }
}

/// Go `validateKernelMapABIContracts`: every map must be there.
pub fn validate_kernel_map_abi_contracts(spec: Option<&CollectionSpec>, object_label: &str, contracts: &[KernelMapABIContract]) -> Result<()> {
    validate_kernel_map_abi_contracts_with_presence(spec, object_label, contracts, true)
}

/// Go `validatePresentKernelMapABIContracts`: maps the object lacks are
/// left out.
pub fn validate_present_kernel_map_abi_contracts(spec: &CollectionSpec, object_label: &str, contracts: &[KernelMapABIContract]) -> Result<()> {
    validate_kernel_map_abi_contracts_with_presence(Some(spec), object_label, contracts, false)
}

/// Go `validateKernelMapABIContractsWithPresence`.
pub fn validate_kernel_map_abi_contracts_with_presence(
    spec: Option<&CollectionSpec>,
    object_label: &str,
    contracts: &[KernelMapABIContract],
    require_all: bool,
) -> Result<()> {
    let Some(spec) = spec else {
        return Err(anyhow!("embedded {object_label} eBPF object is missing"));
    };
    for contract in contracts {
        let Some(map_spec) = spec.maps.get(contract.name) else {
            if require_all {
                return Err(anyhow!("embedded {object_label} eBPF object is missing map {}", quote(contract.name)));
            }
            continue;
        };
        if map_spec.key_size != contract.key_size || map_spec.value_size != contract.value_size {
            return Err(anyhow!(
                "embedded {object_label} eBPF object map {} ABI mismatch: key_size={} value_size={}, Go encoding expects key_size={} value_size={}; rebuild eBPF objects before compiling",
                quote(contract.name),
                map_spec.key_size,
                map_spec.value_size,
                contract.key_size,
                contract.value_size,
            ));
        }
    }
    Ok(())
}

/// Go `tcKernelMapABIContracts`.
pub fn tc_kernel_map_abi_contracts() -> Vec<KernelMapABIContract> {
    type C = KernelMapABIContract;
    vec![
        C::of::<TcRuleKeyV4, TcRuleValueV4>(KERNEL_RULES_MAP_NAME_V4),
        C::of::<TcRuleKeyV6, TcRuleValueV6>(KERNEL_RULES_MAP_NAME_V6),
        C::of::<TcFlowKeyV4, TcFlowValueV4>(KERNEL_FLOWS_MAP_NAME_V4),
        C::of::<TcFlowKeyV4, TcFlowValueV4>(KERNEL_TC_FLOWS_OLD_MAP_NAME_V4),
        C::of::<u32, TcFlowValueV4>("scratch_flow_v4"),
        C::of::<u32, TcFlowValueV4>("scratch_flow_aux_v4"),
        C::of::<u32, TcFlowKeyV4>("scratch_flow_key_v4"),
        C::of::<TcFlowKeyV6, TcFlowValueV6>(KERNEL_FLOWS_MAP_NAME_V6),
        C::of::<TcFlowKeyV6, TcFlowValueV6>(KERNEL_TC_FLOWS_OLD_MAP_NAME_V6),
        C::of::<u32, TcFlowValueV6>("scratch_flow_v6"),
        C::of::<u32, TcFlowValueV6>("scratch_flow_aux_v6"),
        C::of::<u32, TcFlowKeyV6>("scratch_flow_key_v6"),
        C::of::<TcNATPortKeyV4, TcNATPortValue>(KERNEL_NAT_PORTS_MAP_NAME_V4),
        C::of::<TcNATPortKeyV4, TcNATPortValue>(KERNEL_TC_NAT_PORTS_OLD_MAP_NAME_V4),
        C::of::<TcNATPortKeyV6, TcNATPortValue>(KERNEL_NAT_PORTS_MAP_NAME_V6),
        C::of::<TcNATPortKeyV6, TcNATPortValue>(KERNEL_TC_NAT_PORTS_OLD_MAP_NAME_V6),
        C::of::<TcNATPeerKeyV4, TcNATPeerValue>(KERNEL_NAT_PEERS_MAP_NAME_V4),
        C::of::<TcNATPeerKeyV4, TcNATPeerValue>(KERNEL_TC_NAT_PEERS_OLD_MAP_NAME_V4),
        C::of::<TcNATPeerKeyV6, TcNATPeerValue>(KERNEL_NAT_PEERS_MAP_NAME_V6),
        C::of::<TcNATPeerKeyV6, TcNATPeerValue>(KERNEL_TC_NAT_PEERS_OLD_MAP_NAME_V6),
        C::of::<u32, u32>(KERNEL_IF_PARENT_MAP_NAME),
        C::of::<TcBridgePortKey, u32>(KERNEL_TC_BRIDGE_PORTS_MAP_NAME),
        C::of::<u32, u32>(KERNEL_TC_BRIDGE_LINKS_MAP_NAME),
        C::of::<u32, u32>(KERNEL_TC_IFINDEX_HINTS_MAP_NAME),
        C::of::<u32, u8>(KERNEL_LOCAL_IPV4_MAP_NAME),
        C::of::<KernelLocalNetKeyV4, u8>(KERNEL_LOCAL_NETS_MAP_NAME),
        C::of::<u32, KernelLocalMACValue>(KERNEL_LOCAL_MAC_MAP_NAME),
        C::of::<TcHairpinKeyV4, TcRuleValueV4>(KERNEL_HAIRPIN_MAP_NAME_V4),
        C::of::<u32, TcHairpinAddrsV4>(KERNEL_HAIRPIN_ADDRS_MAP_NAME_V4),
        C::of::<u32, TcNATConfigValueV4>(KERNEL_NAT_CONFIG_MAP_NAME),
        C::sized(KERNEL_STATS_MAP_NAME, 4, KERNEL_STATS_VALUE_V4_SIZE),
        C::sized(KERNEL_DIAG_MAP_NAME, 4, KERNEL_DIAG_VALUE_V4_SIZE),
        C::of::<u32, KernelOccupancyValueV4>(KERNEL_OCCUPANCY_MAP_NAME),
        C::of::<u32, u32>(KERNEL_TC_FLOW_MIGRATION_STATE_MAP_NAME),
        C::of::<u32, u32>(KERNEL_TC_PROGRAM_CHAIN_MAP_NAME),
        C::of::<u32, u32>(KERNEL_TC_ICMP_ERROR_CHAIN_MAP_NAME),
        C::of::<u32, u32>(KERNEL_TC_EGRESS_NAT_NEW_CHAIN_MAP_NAME),
        C::of::<u32, u32>(KERNEL_TC_FRAGMENT_CHAIN_MAP_NAME),
        C::of::<TcFragmentKeyV4, TcFragmentValueV4>(KERNEL_TC_FRAGMENTS_MAP_NAME),
        C::of::<u32, u32>(KERNEL_TC_PLUGIN_HOOKS_MAP_NAME),
        C::sized(KERNEL_TC_PLUGIN_CONFIG_MAP_NAME, 4, KERNEL_TC_PLUGIN_CONFIG_V4_SIZE),
        C::sized(KERNEL_TC_PLUGIN_INTERFACES_MAP_NAME, KERNEL_TC_PLUGIN_INTERFACE_KEY_V4_SIZE, KERNEL_TC_PLUGIN_INTERFACE_VALUE_V4_SIZE),
        C::sized(KERNEL_TC_PLUGIN_METRICS_MAP_NAME, 4, KERNEL_TC_PLUGIN_METRIC_VALUE_SIZE),
        C::of::<u32, u64>(KERNEL_TC_PACKET_METADATA_GENERATION_MAP_NAME_V4),
        C::of::<u32, u64>(KERNEL_TC_PACKET_METADATA_GENERATION_MAP_NAME_V6),
        C::of::<u32, TcFlowCacheStateV4>(KERNEL_TC_FLOW_CACHE_STATE_MAP_NAME),
        C::of::<u32, TcRuleValueV4>(crate::kernel_runtime_linux::KERNEL_TC_EGRESS_TARGETS_MAP_NAME_V4),
        C::of::<u32, u32>(crate::kernel_egress_route_v6_linux::KERNEL_TC_EGRESS_TARGETS_MAP_NAME_V6),
        C::of::<crate::kernel_nptv6_linux::Nptv6KeyV1, crate::kernel_nptv6_linux::Nptv6RuleV1>(crate::kernel_nptv6_linux::KERNEL_NPTV6_MAP_NAME),
        C::sized(crate::kernel_runtime_linux::KERNEL_TC_POLICY_MAP_NAME, 4, KERNEL_TC_POLICY_VALUE_V1_SIZE),
        C::of::<u32, crate::kernel_policy_linux::TcPolicyAccountingValue>(crate::kernel_runtime_linux::KERNEL_TC_POLICY_ACCOUNTING_MAP_NAME),
        C::of::<TerminalIdKey, u32>(veer_ebpf::hotrestart::names::TERMINAL_IDS),
        C::of::<u32, TerminalStateValue>(veer_ebpf::hotrestart::names::TERMINALS),
        C::of::<u32, TerminalStatsValue>(veer_ebpf::hotrestart::names::TERMINAL_STATS),
    ]
}

/// struct tc_policy_v1: egress_id, accounting_group, flags, two reserved.
pub const KERNEL_TC_POLICY_VALUE_V1_SIZE: u32 = 16;

/// Go `xdpKernelMapABIContracts`.
pub fn xdp_kernel_map_abi_contracts() -> Vec<KernelMapABIContract> {
    type C = KernelMapABIContract;
    vec![
        C::of::<TcRuleKeyV4, XdpRuleValueV4>(KERNEL_RULES_MAP_NAME_V4),
        C::of::<TcRuleKeyV6, XdpRuleValueV6>(KERNEL_RULES_MAP_NAME_V6),
        C::of::<TcFlowKeyV4, XdpFlowValueV4>(KERNEL_FLOWS_MAP_NAME_V4),
        C::of::<TcFlowKeyV4, XdpFlowValueV4>(KERNEL_XDP_FLOWS_OLD_MAP_NAME_V4),
        C::of::<u32, XdpFlowValueV4>(KERNEL_XDP_FLOW_SCRATCH_V4_MAP_NAME),
        C::of::<u32, XdpFlowValueV4>(KERNEL_XDP_FLOW_AUX_SCRATCH_V4_MAP_NAME),
        C::of::<TcFlowKeyV6, XdpFlowValueV6>(KERNEL_FLOWS_MAP_NAME_V6),
        C::of::<TcFlowKeyV6, XdpFlowValueV6>(KERNEL_XDP_FLOWS_OLD_MAP_NAME_V6),
        C::of::<u32, XdpFlowValueV6>(KERNEL_XDP_FLOW_SCRATCH_V6_MAP_NAME),
        C::of::<u32, XdpFlowValueV6>(KERNEL_XDP_FLOW_AUX_SCRATCH_V6_MAP_NAME),
        C::of::<u32, TcFlowKeyV6>("xdp_flow_key_scratch_v6"),
        C::of::<u32, TcFlowKeyV6>("xdp_flow_aux_key_scratch_v6"),
        C::of::<u32, TcRuleKeyV6>("xdp_rule_key_scratch_v6"),
        C::of::<TcNATPortKeyV4, TcNATPortValue>(KERNEL_NAT_PORTS_MAP_NAME_V4),
        C::of::<TcNATPortKeyV4, TcNATPortValue>(KERNEL_TC_NAT_PORTS_OLD_MAP_NAME_V4),
        C::of::<TcNATPortKeyV6, TcNATPortValue>(KERNEL_NAT_PORTS_MAP_NAME_V6),
        C::of::<TcNATPortKeyV6, TcNATPortValue>(KERNEL_TC_NAT_PORTS_OLD_MAP_NAME_V6),
        C::of::<TcNATPeerKeyV4, TcNATPeerValue>(KERNEL_NAT_PEERS_MAP_NAME_V4),
        C::of::<TcNATPeerKeyV4, TcNATPeerValue>(KERNEL_TC_NAT_PEERS_OLD_MAP_NAME_V4),
        C::of::<TcNATPeerKeyV6, TcNATPeerValue>(KERNEL_NAT_PEERS_MAP_NAME_V6),
        C::of::<TcNATPeerKeyV6, TcNATPeerValue>(KERNEL_TC_NAT_PEERS_OLD_MAP_NAME_V6),
        C::of::<u32, u8>(KERNEL_LOCAL_IPV4_MAP_NAME),
        C::of::<KernelLocalNetKeyV4, u8>(KERNEL_LOCAL_NETS_MAP_NAME),
        C::of::<u32, KernelLocalMACValue>(KERNEL_LOCAL_MAC_MAP_NAME),
        C::of::<u32, TcNATConfigValueV4>(KERNEL_NAT_CONFIG_MAP_NAME),
        C::sized(KERNEL_STATS_MAP_NAME, 4, KERNEL_STATS_VALUE_V4_SIZE),
        C::sized(KERNEL_DIAG_MAP_NAME, 4, KERNEL_DIAG_VALUE_V4_SIZE),
        C::of::<u32, KernelOccupancyValueV4>(KERNEL_OCCUPANCY_MAP_NAME),
        C::of::<u32, u32>(KERNEL_XDP_FLOW_MIGRATION_STATE_MAP_NAME),
        C::of::<u32, u32>(KERNEL_XDP_REDIRECT_MAP_NAME),
        C::of::<u32, u32>(KERNEL_XDP_PROGRAM_CHAIN_MAP_NAME),
    ]
}

/// Go `setPresentKernelMapABISizesForTest`: gives the maps of a test spec
/// the sizes of their contracts.
#[cfg(test)]
pub fn set_present_kernel_map_abi_sizes_for_test(spec: &mut CollectionSpec, contracts: &[KernelMapABIContract]) {
    for contract in contracts {
        if let Some(map_spec) = spec.maps.get_mut(contract.name) {
            map_spec.key_size = contract.key_size;
            map_spec.value_size = contract.value_size;
        }
    }
}

/// Items of other groups' files this module uses: the sizes of map
/// mirrors not ported yet (their C sizes, docs/riir/dataplane.md 2.3) and
/// the XDP map names. Each group replaces its size with
/// `size_of::<TheirMirror>()`.
pub mod pending {
    /// kernel_runtime_stats_linux.go `kernelStatsValueV4` size (group 3b-3).
    pub const KERNEL_STATS_VALUE_V4_SIZE: u32 = std::mem::size_of::<crate::kernel_runtime_stats_linux::KernelStatsValueV4>() as u32;
    /// kernel_runtime_diag_linux.go `kernelDiagValueV4` size (group 3b-5).
    pub const KERNEL_DIAG_VALUE_V4_SIZE: u32 = std::mem::size_of::<crate::kernel_runtime_diag_linux::KernelDiagValueV4>() as u32;
    /// kernel_plugin_pipeline_linux.go `kernelTCPluginConfigV4` size (group 3c-9).
    pub const KERNEL_TC_PLUGIN_CONFIG_V4_SIZE: u32 = std::mem::size_of::<crate::kernel_plugin_pipeline_linux::KernelTCPluginConfigV4>() as u32;
    /// `kernelTCPluginInterfaceKeyV4` size (group 3c-9).
    pub const KERNEL_TC_PLUGIN_INTERFACE_KEY_V4_SIZE: u32 = std::mem::size_of::<crate::kernel_plugin_pipeline_linux::KernelTCPluginInterfaceKeyV4>() as u32;
    /// `kernelTCPluginInterfaceValueV4` size (group 3c-9).
    pub const KERNEL_TC_PLUGIN_INTERFACE_VALUE_V4_SIZE: u32 = std::mem::size_of::<crate::kernel_plugin_pipeline_linux::KernelTCPluginInterfaceValueV4>() as u32;
    /// `kernelTCPluginMetricValue` size (group 3c-9).
    pub const KERNEL_TC_PLUGIN_METRIC_VALUE_SIZE: u32 = std::mem::size_of::<crate::kernel_plugin_pipeline_linux::KernelTCPluginMetricValue>() as u32;

    pub use crate::kernel_runtime_xdp_linux::{
        KERNEL_XDP_FLOWS_OLD_MAP_NAME_V4, KERNEL_XDP_FLOWS_OLD_MAP_NAME_V6, KERNEL_XDP_FLOW_AUX_SCRATCH_V4_MAP_NAME,
        KERNEL_XDP_FLOW_AUX_SCRATCH_V6_MAP_NAME, KERNEL_XDP_FLOW_MIGRATION_STATE_MAP_NAME, KERNEL_XDP_FLOW_SCRATCH_V4_MAP_NAME,
        KERNEL_XDP_FLOW_SCRATCH_V6_MAP_NAME, KERNEL_XDP_PROGRAM_CHAIN_MAP_NAME, KERNEL_XDP_REDIRECT_MAP_NAME,
    };
}

#[cfg(test)]
mod tests {
    //! kernel_map_abi_linux_test.go.
    use veer_ebpf::spec::{MapSection, MapSpec};
    use veer_ebpf::{MapType, PinType};

    use super::*;

    /// A spec with only these maps (Go's `&ebpf.CollectionSpec{Maps: ...}`);
    /// veer-ebpf builds specs from objects only, so this empties the
    /// embedded one (None when it was not embedded).
    fn empty_spec(maps: &[(&str, u32, u32)]) -> Option<CollectionSpec> {
        let object = crate::kernel_runtime_linux::EMBEDDED_FORWARD_TC_OBJECT.get();
        let object: &[u8] = &object;
        if object.is_empty() {
            eprintln!("skipped: forward-tc-bpf.o was not embedded");
            return None;
        }
        let mut spec = CollectionSpec::from_bytes(object).expect("parse the embedded tc object");
        spec.maps.clear();
        for (name, key_size, value_size) in maps {
            spec.maps.insert(
                name.to_string(),
                MapSpec {
                    name: name.to_string(),
                    map_type: MapType::UNSPECIFIED,
                    key_size: *key_size,
                    value_size: *value_size,
                    max_entries: 0,
                    flags: 0,
                    pinning: PinType::NONE,
                    contents: None,
                    section: MapSection::Maps,
                },
            );
        }
        Some(spec)
    }

    #[test]
    fn validate_kernel_map_abi_contracts_rejects_stale_object() {
        let Some(spec) = empty_spec(&[(KERNEL_RULES_MAP_NAME_V4, 12, 44)]) else { return };
        let err = validate_kernel_map_abi_contracts(Some(&spec), "tc", &[KernelMapABIContract::of::<TcRuleKeyV4, TcRuleValueV4>(KERNEL_RULES_MAP_NAME_V4)])
            .unwrap_err();
        let text = format!("{err:#}");
        for want in ["rules_v4", "value_size=44", "value_size=56", "rebuild eBPF objects"] {
            assert!(text.contains(want), "{text} lacks {want}");
        }
        assert_eq!(
            text,
            "embedded tc eBPF object map \"rules_v4\" ABI mismatch: key_size=12 value_size=44, Go encoding expects key_size=12 value_size=56; rebuild eBPF objects before compiling"
        );
    }

    #[test]
    fn validate_present_kernel_map_abi_contracts_allows_missing_maps() {
        let Some(mut spec) = empty_spec(&[(KERNEL_RULES_MAP_NAME_V4, 0, 0)]) else { return };
        set_present_kernel_map_abi_sizes_for_test(&mut spec, &tc_kernel_map_abi_contracts());
        validate_present_kernel_map_abi_contracts(&spec, "tc", &tc_kernel_map_abi_contracts()).unwrap();
        let err = validate_kernel_map_abi_contracts(Some(&spec), "tc", &tc_kernel_map_abi_contracts()).unwrap_err();
        assert_eq!(format!("{err:#}"), "embedded tc eBPF object is missing map \"rules_v6\"");
        assert_eq!(format!("{:#}", validate_kernel_map_abi_contracts(None, "xdp", &[]).unwrap_err()), "embedded xdp eBPF object is missing");
    }

    /// The contracts' sizes are the C sizes of docs/riir/dataplane.md 2.3.
    #[test]
    fn contract_sizes_match_the_c_layouts() {
        let tc = tc_kernel_map_abi_contracts();
        let get = |contracts: &[KernelMapABIContract], name: &str| {
            let c = contracts.iter().find(|c| c.name == name).unwrap_or_else(|| panic!("no contract for {name}"));
            (c.key_size, c.value_size)
        };
        assert_eq!(tc.len(), 54);
        assert_eq!(get(&tc, "rules_v4"), (12, 56));
        assert_eq!(get(&tc, "flows_v6"), (44, 168));
        assert_eq!(get(&tc, "nat_peers_v6"), (44, 16));
        assert_eq!(get(&tc, "local_nets_v4"), (8, 1));
        assert_eq!(get(&tc, "hairpin_v4"), (8, 56));
        assert_eq!(get(&tc, "hairpin_addrs_v4"), (4, 36));
        assert_eq!(get(&tc, "occupancy_v4"), (4, 32));
        assert_eq!(get(&tc, "tc_fragments_v4"), (16, 24));
        assert_eq!(get(&tc, "tc_flow_cache_state_v4"), (4, 8));
        assert_eq!(get(&tc, "egress_targets_v4"), (4, 56));
        assert_eq!(get(&tc, "egress_targets_v6"), (4, 4));
        assert_eq!(get(&tc, "nptv6_v1"), (28, 20));
        assert_eq!(get(&tc, "tc_policy_v1"), (4, 16));
        assert_eq!(get(&tc, "tc_policy_accounting_v1"), (4, 32));
        assert_eq!(get(&tc, "terminal_ids"), (8, 4));
        assert_eq!(get(&tc, "terminals"), (4, 56));
        assert_eq!(get(&tc, "terminal_stats"), (4, 48));
        assert_eq!(get(&tc, "tc_bridge_ports"), (12, 4));
        assert_eq!(get(&tc, "tc_bridge_links"), (4, 4));
        let xdp = xdp_kernel_map_abi_contracts();
        assert_eq!(xdp.len(), 31);
        assert_eq!(get(&xdp, "rules_v4"), (12, 40));
        assert_eq!(get(&xdp, "flows_v4"), (20, 72));
        assert_eq!(get(&xdp, "flows_v6"), (44, 112));
    }

    // TestEmbeddedKernelMapABIs (the tc object; the xdp object is in
    // kernel_runtime_xdp_linux's tests).
    #[test]
    fn embedded_kernel_map_abis() {
        if crate::kernel_runtime_linux::EMBEDDED_FORWARD_TC_OBJECT.is_empty() {
            eprintln!("skipped: forward-tc-bpf.o was not embedded");
            return;
        }
        for enable_traffic_stats in [false, true] {
            let spec = crate::kernel_runtime_linux::load_embedded_kernel_collection_spec(enable_traffic_stats).unwrap();
            validate_kernel_map_abi_contracts(Some(&spec), "tc", &tc_kernel_map_abi_contracts()).unwrap();
        }
    }
}
