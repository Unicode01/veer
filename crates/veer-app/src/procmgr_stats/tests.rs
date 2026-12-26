//! Port of procmgr_current_conns_test.go, procmgr_demand_test.go,
//! procmgr_kernel_stats_test.go, procmgr_runtime_snapshot_linux_test.go
//! and kernel_reconcile_gate_test.go's TestKernelViews* (the shared views
//! of a runtime that is reconciling).

use std::sync::atomic::{AtomicBool, AtomicI32, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;

use super::*;
use crate::model::Config;
use crate::dataplane::RULE_ENGINE_AUTO;

use crate::kernel_runtime::{KernelReconcileProgressRuntime, KernelRuleApplyResults, KernelRuleRuntime, KernelRuleStats};
use crate::model::Rule;
use crate::procmgr::{KernelCandidateOwner, WorkerInfo};

// TestCurrentConnCountForProtocolDatagrams.
#[test]
fn current_conn_count_for_protocol_datagrams_follows_the_protocol() {
    for (protocol, want) in [("tcp", 3), ("udp", 4), ("icmp", 5), ("udp+icmp", 9), ("tcp+udp+icmp", 12), ("", 12)] {
        assert_eq!(current_conn_count_for_protocol_datagrams(protocol, 3, 4, 5), want, "{protocol:?}");
    }
    assert_eq!(current_conn_count_for_protocol_with_icmp("udp", 1, 3, 5), 0, "the UDP share never goes negative");
    assert_eq!(current_conn_protocol_stats_from_report(2, 7, 3), CurrentConnProtocolStats { active_conns: 2, udp_nat_entries: 4, icmp_nat_entries: 3 });
}

/// Go `stubKernelStatsRuntime`.
#[derive(Default)]
struct StubKernelStatsRuntime {
    snapshot: KernelRuleStatsSnapshot,
}

impl KernelRuleRuntime for StubKernelStatsRuntime {
    fn available(&self) -> (bool, String) {
        (true, "ok".into())
    }
    fn reconcile(&self, _rules: &[Rule]) -> Result<KernelRuleApplyResults> {
        Ok(KernelRuleApplyResults::new())
    }
    fn snapshot_stats(&self) -> Result<KernelRuleStatsSnapshot> {
        Ok(self.snapshot.clone())
    }
    fn maintain(&self) -> Result<()> {
        Ok(())
    }
    fn snapshot_assignments(&self) -> BTreeMap<i64, String> {
        BTreeMap::new()
    }
    fn close(&self) -> Result<()> {
        Ok(())
    }
}

fn snapshot_of(id: u32, stats: KernelRuleStats) -> KernelRuleStatsSnapshot {
    KernelRuleStatsSnapshot { by_rule_id: BTreeMap::from([(id, stats)]) }
}

fn rule_owner(id: i64) -> KernelCandidateOwner {
    KernelCandidateOwner { kind: WORKER_KIND_RULE.into(), id }
}

// TestShouldRefreshKernelStatsLockedRequiresRecentDemand.
#[test]
fn should_refresh_kernel_stats_requires_recent_demand() {
    let now = GoTime::now();
    let pm = ProcessManager { kernel_runtime: Some(Arc::new(StubKernelStatsRuntime::default())), ..ProcessManager::bare() };
    let mut st = pm.state.lock();
    st.kernel.kernel_rules.insert(1, true);
    assert!(!st.should_refresh_kernel_stats_locked(&pm, &now), "without demand");
    st.kernel_stats.kernel_stats_demand_at = now.add(-(KERNEL_STATS_DEMAND_WINDOW + GoDuration::SECOND));
    assert!(!st.should_refresh_kernel_stats_locked(&pm, &now), "with expired demand");
    st.kernel_stats.kernel_stats_demand_at = now.clone();
    st.kernel_stats.kernel_stats_at = now.add(-(KERNEL_STATS_REFRESH_INTERVAL + GoDuration::SECOND));
    assert!(st.should_refresh_kernel_stats_locked(&pm, &now), "recent demand and a stale cache");
    st.kernel_stats.kernel_stats_at = now.clone();
    assert!(!st.should_refresh_kernel_stats_locked(&pm, &now), "with a fresh cache");
    drop(st);
    pm.mark_kernel_stats_demand();
    assert!(!pm.state.lock().kernel_stats.kernel_stats_demand_at.is_zero());
}

fn traffic_config(enabled: bool) -> Arc<Config> {
    let mut cfg = Config::default();
    if enabled {
        cfg.experimental.insert(EXPERIMENTAL_FEATURE_KERNEL_TRAFFIC.into(), true);
    }
    Arc::new(cfg)
}

// TestRefreshKernelStatsCacheIncludesTrafficWhenExperimentalEnabled.
#[test]
fn refresh_kernel_stats_cache_includes_traffic_when_enabled() {
    let rt = StubKernelStatsRuntime {
        snapshot: snapshot_of(11, KernelRuleStats { tcp_active_conns: 3, udp_nat_entries: 2, total_conns: 9, bytes_in: 4000, bytes_out: 7000, ..Default::default() }),
    };
    let pm = ProcessManager { cfg: Some(traffic_config(true)), kernel_runtime: Some(Arc::new(rt)), ..ProcessManager::bare() };
    {
        let mut st = pm.state.lock();
        st.kernel.kernel_flow_owners.insert(11, rule_owner(101));
        st.kernel.kernel_rules.insert(101, true);
        st.kernel_stats.kernel_rule_stats.insert(101, RuleStatsReport { rule_id: 101, bytes_in: 1000, bytes_out: 2000, ..Default::default() });
        st.kernel_stats.kernel_stats_at = GoTime::now().add(-GoDuration::from_secs(2));
    }
    pm.refresh_kernel_stats_cache();
    let got = pm.state.lock().kernel_stats.kernel_rule_stats[&101].clone();
    assert!(got.active_conns == 3 && got.nat_table_size == 2 && got.total_conns == 9, "{got:?}");
    assert!(got.bytes_in == 4000 && got.bytes_out == 7000, "{got:?}");
    assert!(got.speed_in > 0 && got.speed_out > 0, "{got:?}");
    let merged = pm.collect_rule_stats();
    assert_eq!(merged[&101].active_conns, 3);
}

// TestRefreshKernelStatsCacheSkipsTrafficWhenExperimentalDisabled.
#[test]
fn refresh_kernel_stats_cache_skips_traffic_when_disabled() {
    let rt = StubKernelStatsRuntime {
        snapshot: snapshot_of(11, KernelRuleStats { tcp_active_conns: 1, udp_nat_entries: 1, total_conns: 5, bytes_in: 9000, bytes_out: 12000, ..Default::default() }),
    };
    let pm = ProcessManager { cfg: Some(traffic_config(false)), kernel_runtime: Some(Arc::new(rt)), ..ProcessManager::bare() };
    {
        let mut st = pm.state.lock();
        st.kernel.kernel_flow_owners.insert(11, rule_owner(101));
        st.kernel.kernel_rules.insert(101, true);
    }
    pm.refresh_kernel_stats_cache();
    let got = pm.state.lock().kernel_stats.kernel_rule_stats[&101].clone();
    assert!(got.active_conns == 1 && got.nat_table_size == 1 && got.total_conns == 5, "{got:?}");
    assert!(got.bytes_in == 0 && got.bytes_out == 0 && got.speed_in == 0 && got.speed_out == 0, "{got:?}");
}

/// Go `blockingKernelStatsRuntime`.
struct BlockingKernelStatsRuntime {
    snapshot: KernelRuleStatsSnapshot,
    started: Latch,
    release: Latch,
    snapshot_calls: AtomicUsize,
}

impl KernelRuleRuntime for BlockingKernelStatsRuntime {
    fn available(&self) -> (bool, String) {
        (true, "ok".into())
    }
    fn reconcile(&self, _rules: &[Rule]) -> Result<KernelRuleApplyResults> {
        Ok(KernelRuleApplyResults::new())
    }
    fn snapshot_stats(&self) -> Result<KernelRuleStatsSnapshot> {
        self.snapshot_calls.fetch_add(1, Ordering::SeqCst);
        self.started.close();
        self.release.wait_blocking();
        Ok(self.snapshot.clone())
    }
    fn maintain(&self) -> Result<()> {
        Ok(())
    }
    fn snapshot_assignments(&self) -> BTreeMap<i64, String> {
        BTreeMap::new()
    }
    fn close(&self) -> Result<()> {
        Ok(())
    }
}

// TestRefreshKernelStatsCacheDeduplicatesConcurrentRefreshes.
#[test]
fn refresh_kernel_stats_cache_deduplicates_concurrent_refreshes() {
    let rt = Arc::new(BlockingKernelStatsRuntime {
        snapshot: snapshot_of(11, KernelRuleStats { tcp_active_conns: 4, udp_nat_entries: 2, total_conns: 7, ..Default::default() }),
        started: Latch::new(),
        release: Latch::new(),
        snapshot_calls: AtomicUsize::new(0),
    });
    let pm = Arc::new(ProcessManager { cfg: Some(traffic_config(false)), kernel_runtime: Some(rt.clone()), ..ProcessManager::bare() });
    {
        let mut st = pm.state.lock();
        st.kernel.kernel_flow_owners.insert(11, rule_owner(101));
        st.kernel.kernel_rules.insert(101, true);
    }
    let callers: Vec<_> = (0..4)
        .map(|_| {
            let pm = pm.clone();
            std::thread::spawn(move || pm.refresh_kernel_stats_cache())
        })
        .collect();
    assert!(rt.started.wait_blocking_timeout(Duration::from_secs(2)), "timed out waiting for the first SnapshotStats call");
    rt.release.close();
    for caller in callers {
        caller.join().unwrap();
    }
    assert_eq!(rt.snapshot_calls.load(Ordering::SeqCst), 1);
    let got = pm.state.lock().kernel_stats.kernel_rule_stats[&101].clone();
    assert!(got.active_conns == 4 && got.nat_table_size == 2 && got.total_conns == 7, "{got:?}");
}

/// Go `reconcilingKernelRuntimeTest`.
#[derive(Default)]
struct ReconcilingKernelRuntime {
    reconciling: AtomicBool,
    reads: AtomicI32,
}

impl KernelRuleRuntime for ReconcilingKernelRuntime {
    fn available(&self) -> (bool, String) {
        self.reads.fetch_add(1, Ordering::SeqCst);
        (true, String::new())
    }
    fn reconcile(&self, _rules: &[Rule]) -> Result<KernelRuleApplyResults> {
        Ok(KernelRuleApplyResults::new())
    }
    fn snapshot_stats(&self) -> Result<KernelRuleStatsSnapshot> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        Ok(snapshot_of(7, KernelRuleStats { tcp_active_conns: 3, ..Default::default() }))
    }
    fn maintain(&self) -> Result<()> {
        Ok(())
    }
    fn snapshot_assignments(&self) -> BTreeMap<i64, String> {
        BTreeMap::new()
    }
    fn close(&self) -> Result<()> {
        Ok(())
    }
    fn as_reconcile_progress(&self) -> Option<&dyn KernelReconcileProgressRuntime> {
        Some(self)
    }
}

impl KernelReconcileProgressRuntime for ReconcilingKernelRuntime {
    fn reconcile_in_progress(&self) -> bool {
        self.reconciling.load(Ordering::SeqCst)
    }
}

fn auto_config() -> Arc<Config> {
    Arc::new(Config { default_engine: RULE_ENGINE_AUTO.into(), ..Default::default() })
}

// TestKernelViewsAnswerFromTheLastResultWhileAReconcileRuns.
#[test]
fn kernel_views_answer_from_the_last_result_while_a_reconcile_runs() {
    let rt = Arc::new(ReconcilingKernelRuntime::default());
    let pm = ProcessManager { cfg: Some(auto_config()), kernel_runtime: Some(rt.clone()), ..ProcessManager::bare() };
    let view = pm.snapshot_kernel_runtime_shared(GoTime::default(), false);
    let (stats, sampled_at) = pm.snapshot_kernel_stats_shared(GoTime::default()).unwrap();
    let reads = rt.reads.load(Ordering::SeqCst);
    assert!(reads > 0, "the first views did not read the runtime");

    rt.reconciling.store(true, Ordering::SeqCst);
    let later = GoTime::now().add(GoDuration::HOUR);
    let got = pm.snapshot_kernel_runtime_shared(later.clone(), true);
    assert!(got.available == view.available && got.default_engine == view.default_engine);
    let (got_stats, got_at) = pm.snapshot_kernel_stats_shared(later.clone()).unwrap();
    assert!(got_at.equal(&sampled_at) && got_stats.by_rule_id[&7] == stats.by_rule_id[&7]);
    assert_eq!(rt.reads.load(Ordering::SeqCst), reads, "the views read the runtime during a reconcile");

    rt.reconciling.store(false, Ordering::SeqCst);
    pm.snapshot_kernel_runtime_shared(later.clone(), true);
    pm.snapshot_kernel_stats_shared(later).unwrap();
    assert_ne!(rt.reads.load(Ordering::SeqCst), reads, "the views kept the old result after the reconcile");
}

// TestKernelViewsReadTheRuntimeWhenNothingIsCachedYet.
#[test]
fn kernel_views_read_the_runtime_when_nothing_is_cached_yet() {
    let rt = Arc::new(ReconcilingKernelRuntime::default());
    rt.reconciling.store(true, Ordering::SeqCst);
    let pm = ProcessManager { cfg: Some(auto_config()), kernel_runtime: Some(rt.clone()), ..ProcessManager::bare() };
    let (stats, _) = pm.snapshot_kernel_stats_shared(GoTime::default()).unwrap();
    assert!(rt.reads.load(Ordering::SeqCst) == 1 && stats.by_rule_id[&7].tcp_active_conns == 3);
}

#[test]
fn current_conn_stats_sum_workers_draining_and_kernel() {
    let rt = StubKernelStatsRuntime {
        snapshot: KernelRuleStatsSnapshot {
            by_rule_id: BTreeMap::from([
                (11, KernelRuleStats { tcp_active_conns: 2, udp_nat_entries: 1, ..Default::default() }),
                (12, KernelRuleStats { icmp_nat_entries: 4, ..Default::default() }),
                (99, KernelRuleStats { tcp_active_conns: 50, ..Default::default() }),
            ]),
        },
    };
    let pm = ProcessManager { kernel_runtime: Some(Arc::new(rt)), ..ProcessManager::bare() };
    {
        let mut st = pm.state.lock();
        st.workers.rule_workers.insert(
            0,
            WorkerInfo { rule_stats: BTreeMap::from([(1, RuleStatsReport { rule_id: 1, active_conns: 1, nat_table_size: 3, icmp_nat_size: 1, ..Default::default() })]), ..Default::default() },
        );
        st.workers.draining_workers.push(WorkerInfo {
            kind: WORKER_KIND_SHARED.into(),
            site_stats_map: vec![SiteStatsReport { site_id: 5, active_conns: 2, ..Default::default() }],
            rule_stats: BTreeMap::from([(1, RuleStatsReport { rule_id: 1, active_conns: 4, ..Default::default() })]),
            ..Default::default()
        });
        st.workers.shared_proxy = Some(WorkerInfo { site_stats_map: vec![SiteStatsReport { site_id: 5, active_conns: 1, ..Default::default() }], ..Default::default() });
        st.kernel.kernel_flow_owners.insert(11, rule_owner(1));
        st.kernel.kernel_flow_owners.insert(12, KernelCandidateOwner { kind: WORKER_KIND_EGRESS_NAT.into(), id: 8 });
    }
    let (rules, ranges, sites, egress) = pm.collect_current_conn_stats().unwrap();
    assert_eq!(rules[&1], CurrentConnProtocolStats { active_conns: 7, udp_nat_entries: 3, icmp_nat_entries: 1 });
    assert!(ranges.is_empty());
    assert_eq!(sites[&5], 3);
    assert_eq!(egress[&8], CurrentConnProtocolStats { icmp_nat_entries: 4, ..Default::default() });
    assert_eq!(pm.collect_site_stats().len(), 2);
}

// Not in Go. Traffic steered to an egress target counts under the target's
// own rule ID, so it is nobody's without the target.
#[test]
fn egress_targets_have_statistics_of_their_own() {
    let target = EgressTarget { egress_id: 64001, plugin_id: "vpn_core".into(), out_interface: "veervpn1".into(), ..Default::default() };
    let rule_id = target.rule_id();
    let id = i64::from(rule_id);
    let counts = KernelRuleStats { tcp_active_conns: 3, udp_nat_entries: 2, icmp_nat_entries: 1, total_conns: 9, bytes_in: 4000, bytes_out: 7000 };
    // Rule 11 is the Egress NAT the steered flows matched; 0xffff0007 is a
    // target nobody declares.
    let mut snapshot = snapshot_of(rule_id, counts);
    snapshot.by_rule_id.insert(11, KernelRuleStats::default());
    snapshot.by_rule_id.insert(0xffff_0007, counts);
    let rt = Arc::new(StubKernelStatsRuntime { snapshot });
    let pm = ProcessManager { cfg: Some(traffic_config(true)), kernel_runtime: Some(rt.clone()), ..ProcessManager::bare() };
    {
        let mut st = pm.state.lock();
        st.kernel.egress_targets = vec![target.clone()];
        // A target alone is reason enough to sample.
        let now = GoTime::now();
        st.kernel_stats.kernel_stats_demand_at = now.clone();
        assert!(st.should_refresh_kernel_stats_locked(&pm, &now));
        st.kernel.kernel_flow_owners.insert(11, KernelCandidateOwner { kind: WORKER_KIND_EGRESS_NAT.into(), id: 8 });
        st.kernel.kernel_egress_nats.insert(8, true);
        st.kernel_stats.kernel_egress_nat_stats.insert(id, EgressNATStatsReport { egress_natid: id, bytes_in: 1000, bytes_out: 1000, ..Default::default() });
        st.kernel_stats.kernel_stats_at = now.add(-GoDuration::from_secs(2));
    }
    pm.refresh_kernel_stats_cache();
    let stats = pm.collect_egress_nat_stats();
    assert_eq!(stats.keys().copied().collect::<Vec<_>>(), vec![8, id]);
    let got = &stats[&id];
    assert!(got.egress_natid == id && got.active_conns == 3 && got.nat_table_size == 3 && got.icmp_nat_size == 1 && got.total_conns == 9, "{got:?}");
    assert!(got.bytes_in == 4000 && got.bytes_out == 7000 && got.speed_in > 0 && got.speed_out > got.speed_in, "{got:?}");
    assert_eq!(stats[&8].active_conns, 0, "the matched Egress NAT does not count them");
    assert_eq!(pm.egress_targets_by_rule_id(), BTreeMap::from([(id, target)]));

    let (rules, _, _, egress) = pm.collect_current_conn_stats().unwrap();
    assert!(rules.is_empty());
    assert_eq!(egress[&id], CurrentConnProtocolStats { active_conns: 3, udp_nat_entries: 2, icmp_nat_entries: 1 });
    assert_eq!(egress.keys().copied().collect::<Vec<_>>(), vec![8, id]);

    // Without kernel_traffic_stats the bytes stay out, as for the others.
    let pm = ProcessManager { cfg: Some(traffic_config(false)), kernel_runtime: Some(rt), ..ProcessManager::bare() };
    pm.state.lock().kernel.egress_targets = vec![EgressTarget { egress_id: 64001, ..Default::default() }];
    pm.refresh_kernel_stats_cache();
    let got = pm.collect_egress_nat_stats()[&id].clone();
    assert!(got.active_conns == 3 && got.bytes_in == 0 && got.bytes_out == 0 && got.speed_in == 0, "{got:?}");
}

#[test]
fn traffic_speed_is_bytes_per_second() {
    assert_eq!(kernel_traffic_speed(3000, 1000, GoDuration::from_secs(2)), 1000);
    assert_eq!(kernel_traffic_speed(1000, 1000, GoDuration::SECOND), 0);
    assert_eq!(kernel_traffic_speed(2000, 1000, GoDuration(0)), 0);
    assert_eq!(kernel_traffic_speed(1001, 1000, GoDuration::from_secs(3)), 0, "truncated like Go's int64 conversion");
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use crate::gosync::Mutex;

    /// Go `blockingKernelRuntimeSnapshotRuntime`.
    struct BlockingRuntimeSnapshotRuntime {
        started: Latch,
        release: Latch,
        available_calls: AtomicUsize,
        hold: Mutex<()>,
    }

    impl KernelRuleRuntime for BlockingRuntimeSnapshotRuntime {
        fn available(&self) -> (bool, String) {
            let _held = self.hold.lock();
            self.available_calls.fetch_add(1, Ordering::SeqCst);
            self.started.close();
            self.release.wait_blocking();
            (true, "ok".into())
        }
        fn reconcile(&self, _rules: &[Rule]) -> Result<KernelRuleApplyResults> {
            Ok(KernelRuleApplyResults::new())
        }
        fn snapshot_stats(&self) -> Result<KernelRuleStatsSnapshot> {
            Ok(KernelRuleStatsSnapshot::default())
        }
        fn maintain(&self) -> Result<()> {
            Ok(())
        }
        fn snapshot_assignments(&self) -> BTreeMap<i64, String> {
            BTreeMap::new()
        }
        fn close(&self) -> Result<()> {
            Ok(())
        }
    }

    fn blocking_runtime() -> Arc<BlockingRuntimeSnapshotRuntime> {
        Arc::new(BlockingRuntimeSnapshotRuntime { started: Latch::new(), release: Latch::new(), available_calls: AtomicUsize::new(0), hold: Mutex::new(()) })
    }

    // TestSnapshotKernelRuntimeSharedDeduplicatesConcurrentSnapshots.
    #[test]
    fn snapshot_kernel_runtime_shared_deduplicates_concurrent_snapshots() {
        let rt = blocking_runtime();
        let pm = Arc::new(ProcessManager { cfg: Some(auto_config()), kernel_runtime: Some(rt.clone()), ..ProcessManager::bare() });
        let callers: Vec<_> = (0..4)
            .map(|_| {
                let pm = pm.clone();
                std::thread::spawn(move || pm.snapshot_kernel_runtime_shared(GoTime::default(), false))
            })
            .collect();
        assert!(rt.started.wait_blocking_timeout(Duration::from_secs(2)));
        rt.release.close();
        for caller in callers {
            let result = caller.join().unwrap();
            assert!(result.available && result.available_reason == "ok", "{result:?}");
        }
        assert_eq!(rt.available_calls.load(Ordering::SeqCst), 1);
        let cached = pm.snapshot_kernel_runtime_shared(GoTime::default(), false);
        assert!(cached.available);
        assert_eq!(rt.available_calls.load(Ordering::SeqCst), 1);
        let fresh = pm.snapshot_kernel_runtime_shared(GoTime::default(), true);
        assert!(fresh.available && fresh.available_reason == "ok");
        assert_eq!(rt.available_calls.load(Ordering::SeqCst), 2);
    }

    // TestSnapshotKernelRuntimeSharedDeduplicatesConcurrentForcedSnapshots.
    #[test]
    fn snapshot_kernel_runtime_shared_deduplicates_concurrent_forced_snapshots() {
        let rt = blocking_runtime();
        let pm = Arc::new(ProcessManager { cfg: Some(auto_config()), kernel_runtime: Some(rt.clone()), ..ProcessManager::bare() });
        let first = {
            let pm = pm.clone();
            std::thread::spawn(move || pm.snapshot_kernel_runtime_shared(GoTime::default(), true))
        };
        assert!(rt.started.wait_blocking_timeout(Duration::from_secs(2)));
        let queued: Vec<_> = (1..4)
            .map(|_| {
                let pm = pm.clone();
                std::thread::spawn(move || pm.snapshot_kernel_runtime_shared(GoTime::default(), true))
            })
            .collect();
        std::thread::sleep(Duration::from_millis(50));
        rt.release.close();
        assert!(first.join().unwrap().available);
        for caller in queued {
            let result = caller.join().unwrap();
            assert!(result.available && result.available_reason == "ok");
        }
        assert_eq!(rt.available_calls.load(Ordering::SeqCst), 1, "forced callers joined the in-flight snapshot");
    }

    // TestSnapshotKernelRuntimeSharedForceRefreshBypassesKernelPressureTTL.
    #[test]
    #[ignore = "needs root (BPF maps)"]
    fn root_snapshot_kernel_runtime_shared_force_refresh_bypasses_pressure_ttl() {
        use veer_ebpf::spec::MapSection;
        use veer_ebpf::{Collection, Map, MapSpec, MapType, PinType};

        use crate::kernel_runtime::KERNEL_ENGINE_TC;
        use crate::kernel_runtime_linux::{
            new_tc_kernel_rule_runtime, PreparedKernelRule, TcFlowKeyV4, TcFlowValueV4, TcNATPortKeyV4, TcNATPortValue, KERNEL_FLOWS_MAP_NAME,
            KERNEL_NAT_PORTS_MAP_NAME, KERNEL_OCCUPANCY_MAP_NAME,
        };
        use crate::kernel_runtime_occupancy_linux::KernelOccupancyValueV4;

        fn new_map(name: &str, map_type: MapType, key_size: u32, value_size: u32) -> Map {
            let _ = veer_ebpf::features::remove_memlock();
            Map::new(&MapSpec { name: name.into(), map_type, key_size, value_size, max_entries: 1, flags: 0, pinning: PinType::NONE, contents: None, section: MapSection::Maps })
                .expect("create map")
        }
        fn size<T>() -> u32 {
            std::mem::size_of::<T>() as u32
        }
        let occupancy = new_map(KERNEL_OCCUPANCY_MAP_NAME, MapType::ARRAY, 4, size::<KernelOccupancyValueV4>());
        let flows = new_map(KERNEL_FLOWS_MAP_NAME, MapType::HASH, size::<TcFlowKeyV4>(), size::<TcFlowValueV4>());
        let nat = new_map(KERNEL_NAT_PORTS_MAP_NAME, MapType::HASH, size::<TcNATPortKeyV4>(), size::<TcNATPortValue>());
        flows.put(&TcFlowKeyV4 { if_index: 1, ..Default::default() }, &TcFlowValueV4 { rule_id: 1, ..Default::default() }).unwrap();
        nat.put(&TcNATPortKeyV4 { if_index: 1, ..Default::default() }, &TcNATPortValue { rule_id: 1, session_id: 1, ..Default::default() }).unwrap();

        let now = GoTime::now();
        let rt = new_tc_kernel_rule_runtime(None);
        {
            let mut st = rt.state.lock();
            st.available = true;
            st.available_reason = "ready".into();
            st.coll = Some(Arc::new(Collection {
                maps: [(KERNEL_OCCUPANCY_MAP_NAME, occupancy), (KERNEL_FLOWS_MAP_NAME, flows), (KERNEL_NAT_PORTS_MAP_NAME, nat)]
                    .into_iter()
                    .map(|(name, m)| (name.to_string(), m))
                    .collect(),
                programs: BTreeMap::new(),
                btf: None,
            }));
            st.prepared_rules = vec![PreparedKernelRule { rule: Rule { id: 1, ..Default::default() }, ..Default::default() }];
            st.flows_map_capacity = 1;
            st.nat_map_capacity = 1;
            st.runtime_map_counts.sampled_at = now.clone();
            st.pressure_state.sampled_at = now.clone();
        }
        let rt: Arc<dyn KernelRuleRuntime> = Arc::new(rt);
        let cfg = Arc::new(Config { default_engine: crate::dataplane::RULE_ENGINE_KERNEL.into(), kernel_engine_order: vec![KERNEL_ENGINE_TC.to_string()].into(), ..Default::default() });
        let pm = ProcessManager { cfg: Some(cfg), kernel_runtime: Some(rt.clone()), ..ProcessManager::bare() };
        let find = |resp: &KernelRuntimeResponse| resp.engines.iter().find(|engine| engine.name == KERNEL_ENGINE_TC).cloned().expect("the tc engine");

        let stale = pm.snapshot_kernel_runtime_shared(GoTime::default(), false);
        let engine = find(&stale);
        assert!(!engine.pressure_active, "the cached pressure sample is still fresh");
        assert_eq!((engine.flows_map_entries, engine.nat_map_entries), (1, 1));
        assert!(stale.available);

        let fresh = pm.snapshot_kernel_runtime_shared(GoTime::default(), true);
        let engine = find(&fresh);
        assert!(engine.pressure_active && engine.pressure_level == "full", "{engine:?}");
        assert!(engine.pressure_reason.contains("saturation watermark"), "{}", engine.pressure_reason);
        assert!(!fresh.available);
        assert!(fresh.available_reason.contains("selected tc kernel engine") || fresh.available_reason.contains("saturation watermark"), "{}", fresh.available_reason);
    }
}
