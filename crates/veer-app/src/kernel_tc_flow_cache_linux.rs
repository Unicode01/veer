//! Port of internal/app/kernel_tc_flow_cache_linux.go: the flow cache
//! state map (`tc_flow_cache_state_v4`), its generation bumps and the
//! cleanup of the separate flow cache program of earlier releases.
//!
//! The flow cache (the kernel_tc_flow_cache setting): the core records in
//! the flow entry of an established flow how it sent the packet
//! (`TcFlowFastV4`, `TcFlowFastV6`), and the dispatcher sends the flow's
//! next packets the same way straight from its flow lookup, before the rule
//! lookup. A record lasts until its entry's fast-path window ends; bumping
//! the generation in tc_flow_cache_state_v4 retires all of them at once.
//!
//! State: Go's package-level `kernelTCFlowCacheBumpMu` is a process-wide
//! mutex here too ([`KERNEL_TC_FLOW_CACHE_BUMP_MU`]); the delayed second
//! invalidation runs on a short-lived thread with its own map handle (Go's
//! `time.AfterFunc` on a cloned map).

use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};

use anyhow::Result;
use veer_ebpf::netlink as tcnl;
use veer_ebpf::{Collection, Map};
use veer_gocompat::log;

use crate::config::{EXPERIMENTAL_FEATURE_KERNEL_TC_REDIRECT_NEIGH_FAST, EXPERIMENTAL_FEATURE_KERNEL_TC_REPLY_L2_CACHE};
use crate::gosync::Mutex;
use crate::kernel_runtime_linux::{
    kernel_attachment_key_set, KernelAttachment, KernelAttachmentKey, KernelAttachmentPrograms, TcRuntimeState,
};

pub use pending::*;

pub const KERNEL_TC_FLOW_CACHE_STATE_MAP_NAME: &str = "tc_flow_cache_state_v4";
/// Earlier releases attached a separate tc_flow_cache program here, ahead
/// of the reply (10) and forward (20) programs. Reconciles drop any such
/// filter they find ([`without_unplanned_flow_cache`]).
pub const KERNEL_FLOW_CACHE_FILTER_PRIO: u16 = 5;
pub const KERNEL_FLOW_CACHE_FILTER_HANDLE: u16 = 5;

veer_ebpf::pod! {
    /// Go `tcFlowCacheStateV4` (struct tc_flow_cache_state_v4, 8 bytes).
    #[derive(Debug, PartialEq, Eq, Hash)]
    pub struct TcFlowCacheStateV4 {
        pub generation: u32,
        /// 0 while the cache is off, else TC_FLOW_CACHE_ON with the
        /// settings the fast paths read here.
        pub enabled: u32,
    }
}

/// FORWARD_TC_FLOW_CACHE_ON.
pub const TC_FLOW_CACHE_ON: u32 = 0x1;
/// FORWARD_TC_FLOW_CACHE_MARK_LAN_SENDER (crate::lan_sender_mark_linux).
pub const TC_FLOW_CACHE_MARK_LAN_SENDER: u32 = 0x2;

/// Go `kernelTCFlowCacheDisabledBy`: the experimental feature that keeps a
/// configured flow cache off, or "". With the reply L2 cache or the
/// neighbour redirect, the core's fast paths send packets without a next
/// hop from the FIB, so it records no entry and the cache could only miss.
pub fn kernel_tc_flow_cache_disabled_by(reply_l2_cache: bool, redirect_neigh_fast: bool) -> String {
    if reply_l2_cache {
        EXPERIMENTAL_FEATURE_KERNEL_TC_REPLY_L2_CACHE.to_string()
    } else if redirect_neigh_fast {
        EXPERIMENTAL_FEATURE_KERNEL_TC_REDIRECT_NEIGH_FAST.to_string()
    } else {
        String::new()
    }
}

impl TcRuntimeState {
    /// Go `completeAttachmentPrograms`: adds what this runtime decides for
    /// every hook besides the core programs: the attach API, and the NPTv6
    /// programs of the collection (crate::kernel_nptv6_linux).
    pub fn complete_attachment_programs<'a>(&self, programs: &mut KernelAttachmentPrograms<'a>, coll: &'a Collection) {
        use crate::kernel_nptv6_linux::*;
        programs.tcx = self.conf.use_tcx();
        programs.nptv6_ingress_prog = coll.programs.get(KERNEL_NPTV6_INGRESS_PROGRAM_NAME);
        programs.nptv6_egress_prog = coll.programs.get(KERNEL_NPTV6_EGRESS_PROGRAM_NAME);
        programs.nptv6_ingress_l3_prog = coll.programs.get(KERNEL_NPTV6_INGRESS_L3_PROGRAM_NAME);
        programs.nptv6_egress_l3_prog = coll.programs.get(KERNEL_NPTV6_EGRESS_L3_PROGRAM_NAME);
    }
}

impl KernelAttachmentKey {
    /// Go `isFlowCache`: the position where earlier releases attached the
    /// flow cache program on an ingress hook.
    pub fn is_flow_cache(&self) -> bool {
        self.parent == tcnl::HANDLE_MIN_INGRESS && self.priority == KERNEL_FLOW_CACHE_FILTER_PRIO
    }
}

/// Go `withoutUnplannedFlowCache`: drops flow cache programs that `planned`
/// does not hold. A program left by an earlier release would keep running
/// ahead of the core, with nothing recording its entries.
pub fn without_unplanned_flow_cache(attachments: &[KernelAttachment], planned: &[KernelAttachment]) -> Vec<KernelAttachment> {
    let planned_keys = kernel_attachment_key_set(planned);
    attachments
        .iter()
        .filter(|att| match att.key() {
            Some(key) if key.is_flow_cache() => planned_keys.contains(&key),
            _ => true,
        })
        .cloned()
        .collect()
}

/// A random u32 (Go `rand.Uint32()`, which need not be cryptographic):
/// std's randomly keyed hasher.
fn random_u32() -> u32 {
    let mut hasher = RandomState::new().build_hasher();
    hasher.write_u64(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos() as u64).unwrap_or(0));
    hasher.finish() as u32
}

/// Go `configureKernelTCFlowCache`: lets the core of a freshly loaded
/// collection record fast-path records. Entries carried over from the
/// previous collection keep their records, so a new collection starts at a
/// random generation, which those records do not carry.
pub fn configure_kernel_tc_flow_cache(m: Option<&Map>, enabled: bool, mark_lan_sender: bool) -> Result<()> {
    let Some(m) = m else { return Ok(()) };
    let state = TcFlowCacheStateV4 { generation: random_u32(), enabled: flow_cache_enabled_value(enabled, mark_lan_sender) };
    m.put(&0u32, &state).map_err(anyhow::Error::from)
}

fn flow_cache_enabled_value(enabled: bool, mark_lan_sender: bool) -> u32 {
    match (enabled, mark_lan_sender) {
        (false, _) => 0,
        (true, false) => TC_FLOW_CACHE_ON,
        (true, true) => TC_FLOW_CACHE_ON | TC_FLOW_CACHE_MARK_LAN_SENDER,
    }
}

/// Switches the fast paths' marks (crate::lan_sender_mark_linux) while the
/// cache is on; the records stay good.
pub fn set_kernel_tc_flow_cache_lan_sender_marks(m: Option<&Map>, on: bool) {
    let Some(m) = m else { return };
    let _bump = KERNEL_TC_FLOW_CACHE_BUMP_MU.lock();
    let Ok(mut state) = m.lookup::<u32, TcFlowCacheStateV4>(&0u32) else { return };
    let enabled = flow_cache_enabled_value(state.enabled != 0, on);
    if enabled != state.enabled {
        state.enabled = enabled;
        let _ = m.put(&0u32, &state);
    }
}

/// Go `kernelTCFlowCacheBumpMu`: makes each generation bump a single step.
pub static KERNEL_TC_FLOW_CACHE_BUMP_MU: Mutex<()> = Mutex::new(());

/// Go `invalidateKernelTCFlowCache`: makes every fast-path record stale and
/// reports whether the cache is enabled.
pub fn invalidate_kernel_tc_flow_cache(m: Option<&Map>) -> bool {
    let Some(m) = m else { return false };
    let _bump = KERNEL_TC_FLOW_CACHE_BUMP_MU.lock();
    let mut state: TcFlowCacheStateV4 = match m.lookup(&0u32) {
        Ok(state) => state,
        Err(_) => return false,
    };
    if state.enabled == 0 {
        return false;
    }
    state.generation = state.generation.wrapping_add(1);
    m.put(&0u32, &state).is_ok()
}

/// Go `settleKernelTCFlowCache`: invalidates now, after a change, and once
/// more when the packets that were in flight during it have left the BPF
/// programs. The second invalidation runs after the grace period against
/// its own handle of the map, so callers do not hold their locks through it
/// and a collection closed meanwhile does not matter.
pub fn settle_kernel_tc_flow_cache(m: Option<&Map>) {
    let Some(map) = m else { return };
    if !invalidate_kernel_tc_flow_cache(m) {
        return;
    }
    let grace = KERNEL_PLUGIN_PIPELINE_UPDATE_GRACE;
    match map.try_clone() {
        Err(err) => {
            log::printf!(
                "kernel dataplane flow cache: delayed invalidation unavailable, invalidating after the grace period inline: {err}"
            );
            std::thread::sleep(grace);
            invalidate_kernel_tc_flow_cache(m);
        }
        Ok(handle) => {
            let spawned = std::thread::Builder::new().name("veer-flow-cache-settle".into()).spawn(move || {
                std::thread::sleep(grace);
                invalidate_kernel_tc_flow_cache(Some(&handle));
            });
            if spawned.is_err() {
                std::thread::sleep(grace);
                invalidate_kernel_tc_flow_cache(m);
            }
        }
    }
}

/// Items of other groups' files this module uses.
pub mod pending {
    /// kernel_plugin_pipeline_linux.go `kernelPluginPipelineUpdateGrace` (group 3c-9).
    pub use crate::kernel_plugin_pipeline_linux::KERNEL_PLUGIN_PIPELINE_UPDATE_GRACE;
}

/// The program-test helpers of kernel_tc_flow_cache_prog_linux_test.go,
/// shared with the other BPF program tests of this group.
#[cfg(test)]
pub(crate) mod prog_test_support {
    use std::collections::BTreeMap;
    use std::net::Ipv4Addr;

    use veer_ebpf::{Collection, MapType, Program};

    #[allow(dead_code)]
    pub const TC_ACT_SHOT: u32 = 2;
    pub const TC_ACT_REDIRECT: u32 = 7;
    /// TC_ACT_UNSPEC (-1).
    pub const TC_ACT_UNSPEC: u32 = u32::MAX;

    /// Go `loadTCProgramsForTest`: the named programs of the embedded TC
    /// object with only the maps they use, hash maps cut down to test size
    /// (None when the object was not embedded).
    pub fn load_tc_programs_for_test(names: &[&str]) -> Option<Collection> {
        load_tc_programs_with_stats_for_test(false, names)
    }

    /// Go `loadTCProgramsWithStatsForTest`.
    pub fn load_tc_programs_with_stats_for_test(traffic_stats: bool, names: &[&str]) -> Option<Collection> {
        if crate::kernel_runtime_linux::EMBEDDED_FORWARD_TC_OBJECT.is_empty() {
            eprintln!("skipped: forward-tc-bpf.o was not embedded");
            return None;
        }
        let _ = veer_ebpf::features::remove_memlock();
        let mut spec = crate::kernel_runtime_linux::load_embedded_kernel_collection_spec(traffic_stats).expect("load the embedded spec");
        let mut programs = BTreeMap::new();
        let mut maps = BTreeMap::new();
        for name in names {
            let prog = spec.programs.get(*name).unwrap_or_else(|| panic!("embedded tc object has no {name} program")).clone();
            for map in prog.map_references() {
                if let Some(m) = spec.maps.get(&map) {
                    maps.insert(map.clone(), m.clone());
                }
            }
            programs.insert(name.to_string(), prog);
        }
        for m in maps.values_mut() {
            if (m.map_type == MapType::HASH || m.map_type == MapType::LRU_HASH) && m.max_entries > 4096 {
                m.max_entries = 4096;
            }
        }
        spec.variables.retain(|_, v| maps.contains_key(&v.section_name));
        spec.programs = programs;
        spec.maps = maps;
        Some(Collection::new(&spec).unwrap_or_else(|err| panic!("load {names:?}: {err}")))
    }

    /// Go `flowCacheTestFrame`: an untagged IPv4 UDP frame.
    pub fn flow_cache_test_frame(dst_mac: [u8; 6], src: Ipv4Addr, dst: Ipv4Addr, src_port: u16, dst_port: u16) -> Vec<u8> {
        let payload = b"veer flow cache test payload....";
        let mut frame = vec![0u8; 14 + 20 + 8 + payload.len()];
        frame[0..6].copy_from_slice(&dst_mac);
        frame[6..12].copy_from_slice(&[0x02, 0, 0, 0, 0, 0x01]);
        frame[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        {
            let ip = &mut frame[14..34];
            ip[0] = 0x45;
            ip[2..4].copy_from_slice(&((20 + 8 + payload.len()) as u16).to_be_bytes());
            ip[8] = 64;
            ip[9] = 17;
            ip[12..16].copy_from_slice(&src.octets());
            ip[16..20].copy_from_slice(&dst.octets());
            let sum = ipv4_header_checksum_for_test(ip);
            ip[10..12].copy_from_slice(&sum.to_be_bytes());
        }
        frame[34..36].copy_from_slice(&src_port.to_be_bytes());
        frame[36..38].copy_from_slice(&dst_port.to_be_bytes());
        frame[38..40].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        frame[42..].copy_from_slice(payload);
        frame
    }

    /// Go `ipv4HeaderChecksumForTest`.
    pub fn ipv4_header_checksum_for_test(header: &[u8]) -> u16 {
        let mut sum: u32 = 0;
        let mut i = 0;
        while i + 1 < header.len() {
            if i != 10 {
                sum += u16::from_be_bytes([header[i], header[i + 1]]) as u32;
            }
            i += 2;
        }
        while sum > 0xffff {
            sum = (sum >> 16) + (sum & 0xffff);
        }
        !(sum as u16)
    }

    /// Go `ipv4ToHostOrderForTest`.
    pub fn ipv4_to_host_order_for_test(ip: Ipv4Addr) -> u32 {
        u32::from(ip)
    }

    /// Runs a program on a frame (Go `prog.Run` with a DataOut of
    /// len(frame)+64), returning the verdict and the frame's bytes after.
    pub fn run_program_for_test(prog: &Program, frame: &[u8]) -> (u32, Vec<u8>) {
        let result = prog.run(&veer_ebpf::program::RunOptions { data: frame, data_out_size: frame.len() + 64, repeat: 1, context: None }).expect("run");
        let mut out = result.data_out;
        out.resize(frame.len(), 0);
        (result.retval, out)
    }

    /// Go `flowFastStampForTest`: mirrors flow_fast_stamp_v4.
    pub fn flow_fast_stamp_for_test(last_seen_ns: u64, generation: u32) -> u32 {
        ((last_seen_ns as u32) ^ generation.wrapping_mul(0x9e37_79b9)) | 1
    }

    /// Go `monotonicNowNSForTest`.
    pub fn monotonic_now_ns_for_test() -> u64 {
        let (now, ok) = crate::kernel_runtime_linux::kernel_monotonic_now_ns();
        assert!(ok, "read the monotonic clock");
        now
    }

    /// Go `flowCacheHitsForTest`: the diag map's flow cache hits, summed
    /// over the CPUs.
    pub fn flow_cache_hits_for_test(diag: &veer_ebpf::Map) -> u64 {
        use crate::kernel_runtime_diag_linux::{aggregate_kernel_per_cpu_diag, KernelDiagValueV4};
        let values: Vec<KernelDiagValueV4> = diag.lookup_per_cpu(&0u32).unwrap_or_else(|err| panic!("read diag counters: {err}"));
        aggregate_kernel_per_cpu_diag(&values).flow_cache_hit
    }

    /// Go `flowCacheTestFrameV6`: an untagged IPv6 UDP frame.
    pub fn flow_cache_test_frame_v6(dst_mac: [u8; 6], src: std::net::Ipv6Addr, dst: std::net::Ipv6Addr, src_port: u16, dst_port: u16) -> Vec<u8> {
        let payload = b"veer flow cache test payload....";
        let mut frame = vec![0u8; 14 + 40 + 8 + payload.len()];
        frame[0..6].copy_from_slice(&dst_mac);
        frame[6..12].copy_from_slice(&[0x02, 0, 0, 0, 0, 0x01]);
        frame[12..14].copy_from_slice(&0x86ddu16.to_be_bytes());
        frame[14..18].copy_from_slice(&(6u32 << 28).to_be_bytes());
        frame[18..20].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        frame[20] = 17;
        frame[21] = 64;
        frame[22..38].copy_from_slice(&src.octets());
        frame[38..54].copy_from_slice(&dst.octets());
        frame[54..56].copy_from_slice(&src_port.to_be_bytes());
        frame[56..58].copy_from_slice(&dst_port.to_be_bytes());
        frame[58..60].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        frame[62..].copy_from_slice(payload);
        frame
    }
}

#[cfg(test)]
mod tests {
    //! The unit parts of kernel_tc_flow_cache_linux_test.go, and
    //! kernel_tc_flow_recycle_linux_test.go.
    use std::sync::Arc;

    use super::*;
    use crate::kernel_runtime_linux::{KernelTCXAttachment, KERNEL_FORWARD_FILTER_HANDLE, KERNEL_FORWARD_FILTER_PRIO};

    fn filter_attachment(link_index: i32, priority: u16, handle: u16) -> KernelAttachment {
        KernelAttachment {
            filter: Some(tcnl::BpfFilter {
                link_index,
                parent: tcnl::HANDLE_MIN_INGRESS,
                priority,
                handle: tcnl::make_handle(0, handle),
                ..Default::default()
            }),
            tcx: None,
        }
    }

    // TestWithoutUnplannedFlowCacheKeepsOnlyPlannedCaches.
    #[test]
    fn without_unplanned_flow_cache_keeps_only_planned_caches() {
        let old_cache = filter_attachment(3, KERNEL_FLOW_CACHE_FILTER_PRIO, KERNEL_FLOW_CACHE_FILTER_HANDLE);
        let planned_cache = filter_attachment(4, KERNEL_FLOW_CACHE_FILTER_PRIO, KERNEL_FLOW_CACHE_FILTER_HANDLE);
        let forward = filter_attachment(3, KERNEL_FORWARD_FILTER_PRIO, KERNEL_FORWARD_FILTER_HANDLE);
        let tcx_cache = KernelAttachment {
            filter: None,
            tcx: Some(Arc::new(KernelTCXAttachment {
                key: KernelAttachmentKey { link_index: 5, parent: tcnl::HANDLE_MIN_INGRESS, priority: KERNEL_FLOW_CACHE_FILTER_PRIO, handle: 5, tcx: true },
                ..Default::default()
            })),
        };
        let all = vec![old_cache, planned_cache.clone(), forward, tcx_cache];
        let kept = without_unplanned_flow_cache(&all, &[planned_cache]);
        let keys: Vec<(i64, u16)> = kept.iter().map(|att| att.key().unwrap()).map(|key| (key.link_index, key.priority)).collect();
        assert_eq!(keys, vec![(4, KERNEL_FLOW_CACHE_FILTER_PRIO), (3, KERNEL_FORWARD_FILTER_PRIO)]);
        let egress = KernelAttachmentKey { parent: tcnl::HANDLE_MIN_EGRESS, priority: KERNEL_FLOW_CACHE_FILTER_PRIO, ..Default::default() };
        assert!(!egress.is_flow_cache());
    }

    // TestKernelAttachmentPlansHoldNoFlowCacheProgram.
    #[test]
    fn kernel_attachment_plans_hold_no_flow_cache_program() {
        use std::collections::BTreeMap;

        use crate::kernel_runtime_linux::{desired_kernel_attachment_plans_for_rule_sets, KernelAttachmentRuleSets};
        let sets = KernelAttachmentRuleSets {
            forward_ingress: BTreeMap::from([(3, vec![1])]),
            reply_ingress: BTreeMap::from([(3, vec![2]), (4, vec![1])]),
            forward_egress: BTreeMap::from([(5, vec![1])]),
            ..Default::default()
        };
        for tcx in [false, true] {
            let plans = desired_kernel_attachment_plans_for_rule_sets(&sets, &KernelAttachmentPrograms { tcx, ..Default::default() });
            assert!(!plans.is_empty());
            assert!(plans.iter().all(|plan| !plan.key.is_flow_cache()), "a plan takes the flow cache position");
        }
    }

    // TestTCRuntimeKeepsFlowCacheOffBesideOptionsItCannotServe.
    #[test]
    fn tc_runtime_keeps_flow_cache_off_beside_options_it_cannot_serve() {
        use crate::config::{EXPERIMENTAL_FEATURE_KERNEL_TC_PREPARED_L2, EXPERIMENTAL_FEATURE_KERNEL_TRAFFIC};
        use crate::kernel_runtime_linux::new_tc_kernel_rule_runtime;
        use crate::model::Config;

        let config = |setting: Option<bool>, feature: &str| {
            let mut cfg = Config { kernel_tc_flow_cache_setting: setting.map(Box::new), ..Default::default() };
            if !feature.is_empty() {
                cfg.experimental.insert(feature.to_string(), true);
            }
            cfg
        };
        for (feature, want) in [
            ("", ""),
            // Packets sent from records count into their rules.
            (EXPERIMENTAL_FEATURE_KERNEL_TRAFFIC, ""),
            (EXPERIMENTAL_FEATURE_KERNEL_TC_REPLY_L2_CACHE, EXPERIMENTAL_FEATURE_KERNEL_TC_REPLY_L2_CACHE),
            (EXPERIMENTAL_FEATURE_KERNEL_TC_REDIRECT_NEIGH_FAST, EXPERIMENTAL_FEATURE_KERNEL_TC_REDIRECT_NEIGH_FAST),
            // Prepared L2 only affects its own rules; the others still record.
            (EXPERIMENTAL_FEATURE_KERNEL_TC_PREPARED_L2, ""),
        ] {
            let rt = new_tc_kernel_rule_runtime(Some(&config(Some(true), feature)));
            assert_eq!((rt.conf.flow_cache_disabled_by.as_str(), rt.conf.enable_flow_cache), (want, want.is_empty()), "with {feature:?}");
        }
        // Unconfigured, the cache is on by default and yields the same way.
        for cfg in [None, Some(Config::default())] {
            let rt = new_tc_kernel_rule_runtime(cfg.as_ref());
            assert!(rt.conf.enable_flow_cache && rt.conf.flow_cache_disabled_by.is_empty());
        }
        let rt = new_tc_kernel_rule_runtime(Some(&config(None, EXPERIMENTAL_FEATURE_KERNEL_TC_REPLY_L2_CACHE)));
        assert!(!rt.conf.enable_flow_cache && rt.conf.flow_cache_disabled_by == EXPERIMENTAL_FEATURE_KERNEL_TC_REPLY_L2_CACHE);
        // Switched off, it stays off without a reason, whatever else is on.
        let rt = new_tc_kernel_rule_runtime(Some(&config(Some(false), EXPERIMENTAL_FEATURE_KERNEL_TC_REPLY_L2_CACHE)));
        assert!(!rt.conf.enable_flow_cache && rt.conf.flow_cache_disabled_by.is_empty());
    }

    #[test]
    fn flow_cache_disabled_by_names_the_feature() {
        assert_eq!(kernel_tc_flow_cache_disabled_by(false, false), "");
        assert_eq!(kernel_tc_flow_cache_disabled_by(true, true), EXPERIMENTAL_FEATURE_KERNEL_TC_REPLY_L2_CACHE);
        assert_eq!(kernel_tc_flow_cache_disabled_by(false, true), EXPERIMENTAL_FEATURE_KERNEL_TC_REDIRECT_NEIGH_FAST);
    }

    // kernel_tc_flow_recycle_linux_test.go
    // TestTCReplyDispatchIgnoresFlowEntryOfAnotherFlow: the flow maps hand a
    // deleted element to the next insert at once, so a packet can find its
    // flow and then read another flow's entry from the same memory. Such a
    // lookup must count as finding nothing.
    #[test]
    #[ignore = "needs root"]
    fn root_tc_reply_dispatch_ignores_flow_entry_of_another_flow() {
        use std::net::Ipv4Addr;

        use super::prog_test_support::*;
        use crate::kernel_runtime_linux::{
            kernel_monotonic_now_ns, TcFlowKeyV4, TcFlowValueV4, KERNEL_FLOWS_MAP_NAME, KERNEL_FLOW_FLAG_EGRESS_NAT, KERNEL_FLOW_FLAG_FULL_NAT,
            KERNEL_FLOW_FLAG_REPLY_SEEN, KERNEL_REPLY_DISPATCH_PROGRAM_NAME,
        };

        let Some(coll) = load_tc_programs_for_test(&[KERNEL_REPLY_DISPATCH_PROGRAM_NAME]) else { return };
        let prog = &coll.programs[KERNEL_REPLY_DISPATCH_PROGRAM_NAME];
        let flows = &coll.maps[KERNEL_FLOWS_MAP_NAME];
        let (now, ok) = kernel_monotonic_now_ns();
        assert!(ok);
        // BPF_PROG_TEST_RUN runs on the loopback device unless told otherwise.
        let arrival = 1;
        let router_mac = [0x02, 0, 0, 0, 0, 0xaa];
        let (client, remote, nat) = (Ipv4Addr::new(192, 168, 10, 2), Ipv4Addr::new(198, 51, 100, 7), Ipv4Addr::new(203, 0, 113, 1));
        let key = TcFlowKeyV4 {
            if_index: arrival,
            src_addr: ipv4_to_host_order_for_test(remote),
            dst_addr: ipv4_to_host_order_for_test(nat),
            src_port: 443,
            dst_port: 40000,
            proto: 17,
            pad: [0; 3],
        };
        for (name, nat_port, client_port, translated) in
            [("entry of the reply's flow", 40000u16, 51000u16, true), ("entry reused by another flow", 40001, 52000, false)]
        {
            let value = TcFlowValueV4 {
                rule_id: 7,
                front_addr: ipv4_to_host_order_for_test(remote),
                client_addr: ipv4_to_host_order_for_test(client),
                nat_addr: ipv4_to_host_order_for_test(nat),
                in_if_index: arrival,
                front_port: 443,
                client_port,
                nat_port,
                flags: KERNEL_FLOW_FLAG_FULL_NAT | KERNEL_FLOW_FLAG_EGRESS_NAT | KERNEL_FLOW_FLAG_REPLY_SEEN,
                // Outside the fast-path window, so the full path runs.
                last_seen_ns: now - 2_000_000_000,
                rule_revision: 1,
                session_id: 0x5eed,
                ..Default::default()
            };
            flows.put(&key, &value).unwrap();
            let frame = flow_cache_test_frame(router_mac, remote, nat, 443, 40000);
            let (ret, out) = run_program_for_test(prog, &frame);
            let mut keys = Vec::new();
            let mut iter = flows.iterate();
            while let Some((k, _)) = iter.next::<TcFlowKeyV4, TcFlowValueV4>() {
                keys.push(k);
            }
            for k in keys {
                let _ = flows.delete(&k);
            }
            if !translated {
                assert_eq!(ret, TC_ACT_UNSPEC, "{name}: verdict");
                assert_eq!(out, frame, "{name}: a reply was translated by an entry of another flow");
                continue;
            }
            assert_eq!(Ipv4Addr::new(out[30], out[31], out[32], out[33]), client, "{name}: destination (verdict {})", ret as i32);
            assert_eq!(u16::from_be_bytes([out[36], out[37]]), client_port, "{name}: destination port");
        }
    }

    #[test]
    #[ignore = "needs root"]
    fn root_flow_cache_generation_bumps_only_when_enabled() {
        let _ = veer_ebpf::features::remove_memlock();
        let m = Map::new(&veer_ebpf::MapSpec {
            name: KERNEL_TC_FLOW_CACHE_STATE_MAP_NAME.into(),
            map_type: veer_ebpf::MapType::ARRAY,
            key_size: 4,
            value_size: 8,
            max_entries: 1,
            flags: 0,
            pinning: veer_ebpf::PinType::NONE,
            contents: None,
            section: veer_ebpf::spec::MapSection::Maps,
        })
        .unwrap();
        configure_kernel_tc_flow_cache(Some(&m), false, true).unwrap();
        let off: TcFlowCacheStateV4 = m.lookup(&0u32).unwrap();
        assert_eq!(off.enabled, 0);
        assert!(!invalidate_kernel_tc_flow_cache(Some(&m)));
        assert_eq!(m.lookup::<u32, TcFlowCacheStateV4>(&0u32).unwrap(), off);
        configure_kernel_tc_flow_cache(Some(&m), true, false).unwrap();
        let on: TcFlowCacheStateV4 = m.lookup(&0u32).unwrap();
        assert_eq!(on.enabled, 1);
        assert!(invalidate_kernel_tc_flow_cache(Some(&m)));
        assert_eq!(m.lookup::<u32, TcFlowCacheStateV4>(&0u32).unwrap().generation, on.generation.wrapping_add(1));
        settle_kernel_tc_flow_cache(Some(&m));
        assert_eq!(m.lookup::<u32, TcFlowCacheStateV4>(&0u32).unwrap().generation, on.generation.wrapping_add(2));
        std::thread::sleep(KERNEL_PLUGIN_PIPELINE_UPDATE_GRACE * 4);
        assert_eq!(m.lookup::<u32, TcFlowCacheStateV4>(&0u32).unwrap().generation, on.generation.wrapping_add(3));
        assert!(!invalidate_kernel_tc_flow_cache(None));
        configure_kernel_tc_flow_cache(None, true, true).unwrap();
    }
}

/// The root cases of kernel_tc_flow_cache_prog_linux_test.go,
/// kernel_tc_flow_cache_linux_test.go and
/// kernel_tc_flow_cache_plugin_reload_linux_test.go (group 4e).
#[cfg(test)]
mod root_tests;
