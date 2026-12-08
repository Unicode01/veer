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

    // TestKernelMapLayoutCopyCopiesThenCatchesUp: the first pass copies
    // every entry zero-extended; the catch-up applies what the predecessor
    // changed until attach and keeps what the successor changed since, in
    // any bank.
    #[test]
    #[ignore = "root: creates kernel maps"]
    fn root_kernel_map_layout_copy_copies_then_catches_up() {
        use std::collections::BTreeMap;

        use veer_ebpf::spec::{MapDescriptor, MapSection};
        use veer_ebpf::{Map, MapSpec, MapType, PinType, UpdateFlags};

        const FROM_SIZE: usize = 8;
        const TO_SIZE: usize = 16;
        let _ = veer_ebpf::features::remove_memlock();
        let new_map = |name: &str, value_size: usize| {
            Map::new(&MapSpec {
                name: name.into(),
                map_type: MapType::HASH,
                key_size: 4,
                value_size: value_size as u32,
                max_entries: 32,
                flags: 0,
                pinning: PinType::NONE,
                contents: None,
                section: MapSection::Maps,
            })
            .unwrap_or_else(|err| panic!("create {name}: {err}"))
        };
        let source = new_map("layout_src", FROM_SIZE);
        let mut maps = BTreeMap::new();
        maps.insert("dst".to_string(), new_map("layout_dst", TO_SIZE));
        maps.insert("other".to_string(), new_map("layout_other", TO_SIZE));
        let value = |size: usize, n: u64| {
            let mut value = vec![0u8; size];
            value[..8].copy_from_slice(&n.to_le_bytes());
            value
        };
        let put = |m: &Map, key: u32, value: Vec<u8>| m.update_raw(&key.to_le_bytes(), &value, UpdateFlags::ANY).unwrap_or_else(|err| panic!("put {key}: {err}"));
        let del = |m: &Map, key: u32| m.delete_raw(&key.to_le_bytes()).unwrap_or_else(|err| panic!("delete {key}: {err}"));
        for key in 1..=8u32 {
            put(&source, key, value(FROM_SIZE, key as u64));
        }

        let rule = KernelMapLayoutRule { prefixes: &[FROM_SIZE as u32], banks: &["dst", "other"] };
        let actual = MapDescriptor { map_type: MapType::HASH, key_size: 4, value_size: FROM_SIZE as u32, max_entries: 0, flags: 0 };
        let desired = MapDescriptor { value_size: TO_SIZE as u32, ..actual };
        let mut copy = KernelMapLayoutCopy::new("dst", source.try_clone().expect("clone source"), rule, actual, desired);
        let result = copy.copy_into(&maps).unwrap_or_else(|err| panic!("copyInto() error = {err}"));
        assert_eq!(result.copied, 8, "copyInto() copied entries");
        let dst = &maps["dst"];
        assert_eq!(dst.lookup_bytes(&1u32.to_le_bytes()).unwrap(), Some(value(TO_SIZE, 1)), "dst[1]: want the old value followed by zeros");

        // Until the successor attaches, the predecessor updates entries 1
        // and 2, closes 3 and 7, and opens 104, 105 and 106.
        put(&source, 1, value(FROM_SIZE, 101));
        put(&source, 2, value(FROM_SIZE, 102));
        del(&source, 3);
        del(&source, 7);
        put(&source, 104, value(FROM_SIZE, 104));
        put(&source, 105, value(FROM_SIZE, 105));
        put(&source, 106, value(FROM_SIZE, 106));
        // From attach on, the successor changes entries 2 and 7, closes 8,
        // and opens 105 in the other bank and 106 in this one.
        put(dst, 2, value(TO_SIZE, 202));
        put(dst, 7, value(TO_SIZE, 207));
        del(dst, 8);
        put(&maps["other"], 105, value(TO_SIZE, 5));
        put(dst, 106, value(TO_SIZE, 6));

        let result = copy.catch_up(&maps).unwrap_or_else(|err| panic!("catchUp() error = {err}"));
        assert_eq!(result, KernelMapLayoutCopyResult { added: 1, updated: 1, deleted: 1, ..Default::default() }, "catchUp()");
        let want: BTreeMap<u32, Vec<u8>> = [
            (1, value(TO_SIZE, 101)),
            (2, value(TO_SIZE, 202)),
            (4, value(TO_SIZE, 4)),
            (5, value(TO_SIZE, 5)),
            (6, value(TO_SIZE, 6)),
            (7, value(TO_SIZE, 207)),
            (104, value(TO_SIZE, 104)),
            (106, value(TO_SIZE, 6)),
        ]
        .into_iter()
        .collect();
        let mut got = BTreeMap::new();
        let mut iter = dst.iterate();
        let (mut key, mut entry) = ([0u8; 4], vec![0u8; TO_SIZE]);
        while iter.next_raw(&mut key, &mut entry) {
            got.insert(u32::from_le_bytes(key), entry.clone());
        }
        if let Some(err) = iter.into_err() {
            panic!("iterate dst: {err}");
        }
        assert_eq!(got, want, "dst after the catch-up");
        copy.close();
    }
}
