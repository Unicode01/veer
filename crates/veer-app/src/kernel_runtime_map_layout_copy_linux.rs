//! Port of internal/app/kernel_runtime_map_layout_copy_linux.go.
//!
//! A hot restart copies a preserved map whose value layout the successor's
//! object grew (by appending fields) into the successor's map of that role,
//! twice: after the collection loads and again after attach. All of it is
//! veer-ebpf's: the rules (`hotrestart::tc_layout_rule`, Go's
//! `kernelTCMapLayoutRules`), `LayoutRule::copies` and the copy itself
//! (`layout_copy::LayoutCopy` with `copy_into`, `catch_up` and `close`).
//! This module keeps Go's names for them.

pub use veer_ebpf::hotrestart::{tc_layout_rule, LayoutRule as KernelMapLayoutRule};
pub use veer_ebpf::layout_copy::{CopyResult as KernelMapLayoutCopyResult, LayoutCopy as KernelMapLayoutCopy};

/// Go `kernelTCMapLayoutRules[name]`.
pub fn kernel_tc_map_layout_rule(name: &str) -> Option<KernelMapLayoutRule> {
    tc_layout_rule(name)
}

#[cfg(test)]
mod tests {
    //! kernel_runtime_map_layout_copy_linux_test.go: the rules against the
    //! mirrors (the copy itself is tested in veer-ebpf's linux_tests).
    use std::mem::size_of;

    use super::*;
    use crate::kernel_dualstack_maps_linux::{TcFlowFastV6, TcFlowValueV6, XdpFlowValueV6, KERNEL_FLOWS_MAP_NAME_V6};
    use crate::kernel_runtime_linux::{
        TcFlowFastV4, TcFlowValueV4, KERNEL_FLOWS_MAP_NAME, KERNEL_TC_FLOWS_OLD_MAP_NAME_V4, KERNEL_TC_FLOWS_OLD_MAP_NAME_V6,
    };

    // TestKernelTCMapLayoutRulesMatchFlowValue: each prefix is the value
    // layout before an appended record, and the banks are the family's two.
    #[test]
    fn kernel_tc_map_layout_rules_match_flow_value() {
        let v4 = kernel_tc_map_layout_rule(KERNEL_FLOWS_MAP_NAME).unwrap();
        assert_eq!(v4.prefixes.to_vec(), vec![(size_of::<TcFlowValueV4>() - size_of::<TcFlowFastV4>()) as u32]);
        assert_eq!(v4.banks.to_vec(), vec![KERNEL_FLOWS_MAP_NAME, KERNEL_TC_FLOWS_OLD_MAP_NAME_V4]);
        assert_eq!(kernel_tc_map_layout_rule(KERNEL_TC_FLOWS_OLD_MAP_NAME_V4).unwrap().prefixes.to_vec(), v4.prefixes.to_vec());
        let v6 = kernel_tc_map_layout_rule(KERNEL_FLOWS_MAP_NAME_V6).unwrap();
        assert_eq!(v6.prefixes.to_vec(), vec![(size_of::<TcFlowValueV6>() - size_of::<TcFlowFastV6>()) as u32]);
        assert_eq!(v6.prefixes.to_vec(), vec![size_of::<XdpFlowValueV6>() as u32]);
        assert_eq!(v6.banks.to_vec(), vec![KERNEL_FLOWS_MAP_NAME_V6, KERNEL_TC_FLOWS_OLD_MAP_NAME_V6]);
        assert!(kernel_tc_map_layout_rule("nat_ports_v4").is_none());
    }

    // TestTCFlowValueV6DecodesBothLayouts.
    #[test]
    fn tc_flow_value_v6_decodes_both_layouts() {
        let mut tc = TcFlowValueV6 { rule_id: 7, session_id: 9, ..Default::default() };
        tc.fast.stamp = 3;
        assert_eq!(TcFlowValueV6::unmarshal_binary(veer_ebpf::pod::bytes_of(&tc)).unwrap(), tc);
        let xdp = XdpFlowValueV6 { rule_id: 7, session_id: 9, last_seen_ns: 11, ..Default::default() };
        let decoded = TcFlowValueV6::unmarshal_binary(veer_ebpf::pod::bytes_of(&xdp)).unwrap();
        assert_eq!((decoded.rule_id, decoded.session_id, decoded.last_seen_ns, decoded.fast), (7, 9, 11, TcFlowFastV6::default()));
        assert_eq!(decoded, xdp.tc());
        let err = TcFlowValueV6::unmarshal_binary(&[0; 64]).unwrap_err();
        assert_eq!(format!("{err:#}"), "IPv6 flow entry has 64 bytes, want 168 or 112");
    }
}
