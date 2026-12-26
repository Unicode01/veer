//! Port of internal/app/kernel_runtime_pressure_linux.go: how full the flow
//! and NAT maps of a running engine are, the hold/shed/full watermarks, the
//! sampling cadence and the engines' availability under pressure.
//!
//! Go's `...Locked` methods of the TC and XDP runtimes are methods on
//! [`TcRuntimeState`] and [`XdpRuntimeState`] (Go's `rt.mu` with what it
//! guards); `pressureSnapshot` takes the lock itself, as in Go.

use veer_gocompat::fmt::f_float;
use veer_gocompat::log;
use veer_gocompat::time::{GoDuration, GoTime};

use crate::config::go_trim_space;
use crate::kernel_capacity::kernel_map_is_placeholder;
use crate::kernel_runtime::{KERNEL_ENGINE_TC, KERNEL_ENGINE_XDP};
use crate::kernel_runtime_chain_linux::OrderedKernelRuleRuntime;
use crate::kernel_runtime_degraded_linux::kernel_runtime_counts_for_idle_growth_decision;
use crate::kernel_runtime_linux::{LinuxKernelRuleRuntime, TcRuntimeState};
use crate::kernel_runtime_pressure::{KernelPressureAwareRuntime, KernelRuntimePressureLevel, KernelRuntimePressureSnapshot};
use crate::kernel_runtime_view_linux::{
    count_tc_kernel_runtime_map_entry_details, count_xdp_kernel_runtime_map_entry_details, kernel_runtime_flow_map_capacity,
    kernel_runtime_flow_map_capacity_breakdown, kernel_runtime_map_refs_from_collection, kernel_runtime_nat_map_capacity,
    kernel_runtime_nat_map_capacity_breakdown, KernelRuntimeMapCountSnapshot, KernelRuntimeMapRefs,
};
use crate::kernel_runtime_xdp_linux::{
    prepared_xdp_kernel_rules_need_nat_map, xdp_runtime_nat_state_for_decision, XdpKernelRuleRuntime, XdpRuntimeState,
};

/// Go `kernelRuntimePressureSampleTTL`.
pub const KERNEL_RUNTIME_PRESSURE_SAMPLE_TTL: GoDuration = GoDuration::from_secs(5);
/// Go `kernelRuntimePressureIdleSampleTTL`.
pub const KERNEL_RUNTIME_PRESSURE_IDLE_SAMPLE_TTL: GoDuration = GoDuration::from_secs(20);
/// Go `kernelRuntimePressureHoldWatermarkPct`.
pub const KERNEL_RUNTIME_PRESSURE_HOLD_WATERMARK_PCT: i64 = 92;
/// Go `kernelRuntimePressureShedWatermarkPct`.
pub const KERNEL_RUNTIME_PRESSURE_SHED_WATERMARK_PCT: i64 = 96;
/// Go `kernelRuntimePressureFullWatermarkPct`.
pub const KERNEL_RUNTIME_PRESSURE_FULL_WATERMARK_PCT: i64 = 99;
/// Go `kernelRuntimePressureReleaseWatermarkPct`.
pub const KERNEL_RUNTIME_PRESSURE_RELEASE_WATERMARK_PCT: i64 = 85;

/// Go `kernelRuntimePressureState`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KernelRuntimePressureState {
    pub sampled_at: GoTime,
    pub level: KernelRuntimePressureLevel,
    pub active: bool,
    pub reason: String,
    pub flows_entries: i64,
    pub flows_capacity: i64,
    pub nat_entries: i64,
    pub nat_capacity: i64,
    /// The next maintenance pass reclaims unused shared NAT ports
    /// ([`kernel_nat_ports_crowded`]). No pressure: nothing moves to
    /// userspace for it.
    pub nat_ports_crowded: bool,
    /// How long this sample is trusted; see
    /// [`kernel_runtime_pressure_sample_every`].
    pub sample_every: GoDuration,
}

impl KernelRuntimePressureState {
    /// Every maintenance pass scans all maps: under pressure, as in Go, and
    /// while unused shared NAT ports crowd a nat_ports map.
    pub fn wants_full_maintenance(&self) -> bool {
        self.active || self.nat_ports_crowded
    }

    /// Go `trustedFor`.
    pub fn trusted_for(&self) -> GoDuration {
        if self.sample_every > GoDuration(0) {
            return self.sample_every;
        }
        KERNEL_RUNTIME_PRESSURE_SAMPLE_TTL
    }
}

/// Not in Go: whether the detail counts of this sample were all read
/// exactly (they carry the sample's time only then). The pressure refresh
/// then has the exact flow and NAT totals, which Go counted again, map by
/// map, whenever they were zero: on an idle runtime every flow and NAT map
/// was walked twice per sample, and a hash map walk reads every bucket
/// (131072 per map by default) however few entries it holds.
pub fn detail_counts_exact_at(counts: &KernelRuntimeMapCountSnapshot, now: &GoTime) -> bool {
    !now.is_zero() && counts.detail_sampled_at == *now
}

/// Whether an active nat_ports map of `capacity` entries is half full, its
/// shared ports included.
///
/// A shared port keeps its entry when its last mapping ends, until the
/// second full maintenance pass after that reclaims it, with passes one to
/// two minutes apart, and the programs take ports in turn. So many short
/// connections leave an entry for every port of the NAT port range (12768
/// by default), for each protocol and uplink. Those do not count as NAT entries and cause no pressure, but a
/// full map has no room for a port another uplink needs. Ports in use are
/// no more than mappings, which always fit (kernelcap
/// `nat_map_limit_for_flows`), so with a pass every ten seconds from half
/// full on, the unused ones make room again. Not in Go, whose NAT maps had
/// as many entries as the flow map.
pub fn kernel_nat_ports_crowded(capacity: u32, entries: i64) -> bool {
    !kernel_map_is_placeholder(capacity) && entries * 2 >= capacity as i64
}

/// [`kernel_nat_ports_crowded`] for either family's active map.
fn kernel_runtime_nat_ports_crowded(refs: &KernelRuntimeMapRefs<'_>, counts: &KernelRuntimeMapCountSnapshot) -> bool {
    [(refs.nat_v4, counts.nat_ports_map_entries_v4), (refs.nat_v6, counts.nat_ports_map_entries_v6)]
        .into_iter()
        .any(|(m, entries)| m.is_some_and(|m| kernel_nat_ports_crowded(m.max_entries(), entries)))
}

/// The level of a pressure state (Go reads `state.level`).
pub fn kernel_runtime_pressure_level(pressure: &KernelRuntimePressureState) -> KernelRuntimePressureLevel {
    pressure.level
}

/// The reason of a pressure state (Go reads `state.reason`).
pub fn kernel_runtime_pressure_reason(pressure: &KernelRuntimePressureState) -> String {
    pressure.reason.clone()
}

/// Go `kernelRuntimePressureSampleEvery`: spaces pressure samples by
/// headroom. Each sample counts every flow and NAT entry, so while every
/// map is under a quarter full and would not reach the hold watermark
/// within four idle intervals at the rate it grew since the last sample,
/// the next one waits the idle TTL instead of the sample TTL.
pub fn kernel_runtime_pressure_sample_every(previous: &KernelRuntimePressureState, next: &KernelRuntimePressureState) -> GoDuration {
    if next.active || next.level != KernelRuntimePressureLevel::None {
        return KERNEL_RUNTIME_PRESSURE_SAMPLE_TTL;
    }
    let elapsed = next.sampled_at.sub(&previous.sampled_at).seconds();
    for (entries, capacity, before) in
        [(next.flows_entries, next.flows_capacity, previous.flows_entries), (next.nat_entries, next.nat_capacity, previous.nat_entries)]
    {
        if capacity <= 0 {
            continue;
        }
        if entries * 4 >= capacity {
            return KERNEL_RUNTIME_PRESSURE_SAMPLE_TTL;
        }
        if previous.sampled_at.is_zero() || elapsed <= 0.0 || entries <= before {
            continue;
        }
        let per_second = (entries - before) as f64 / elapsed;
        let room = (capacity * KERNEL_RUNTIME_PRESSURE_HOLD_WATERMARK_PCT / 100 - entries) as f64;
        if room / per_second < 4.0 * KERNEL_RUNTIME_PRESSURE_IDLE_SAMPLE_TTL.seconds() {
            return KERNEL_RUNTIME_PRESSURE_SAMPLE_TTL;
        }
    }
    KERNEL_RUNTIME_PRESSURE_IDLE_SAMPLE_TTL
}

/// Go `kernelRuntimePressureUsageSample`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KernelRuntimePressureUsageSample {
    pub label: String,
    pub entries: i64,
    pub capacity: i64,
}

impl TcRuntimeState {
    /// Go `currentAvailabilityLocked`.
    pub fn current_availability_locked(&mut self, now: &GoTime) -> (bool, String) {
        self.current_availability_locked_with_force(now, false)
    }

    /// Go `currentAvailabilityLockedWithForce`.
    pub fn current_availability_locked_with_force(&mut self, now: &GoTime, force: bool) -> (bool, String) {
        if !self.available {
            return (false, self.available_reason.clone());
        }
        let pressure = self.refresh_pressure_locked_with_force(now, force);
        if pressure.level.blocks_kernel_availability() {
            return (false, pressure.reason);
        }
        (true, self.available_reason.clone())
    }

    /// Go `refreshPressureLocked`.
    pub fn refresh_pressure_locked(&mut self, now: &GoTime) -> KernelRuntimePressureState {
        self.refresh_pressure_locked_with_force(now, false)
    }

    /// Go `refreshPressureLockedWithForce`.
    pub fn refresh_pressure_locked_with_force(&mut self, now: &GoTime, force: bool) -> KernelRuntimePressureState {
        let coll = match self.coll.clone() {
            Some(coll) if self.available => coll,
            _ => {
                self.pressure_state = KernelRuntimePressureState::default();
                self.observability.update_pressure(false, now);
                return self.pressure_state.clone();
            }
        };
        if self.prepared_rules.is_empty() {
            self.pressure_state = KernelRuntimePressureState::default();
            self.observability.update_pressure(false, now);
            return self.pressure_state.clone();
        }
        if !force && !self.pressure_state.sampled_at.is_zero() && now.sub(&self.pressure_state.sampled_at) < self.pressure_state.trusted_for() {
            return self.pressure_state.clone();
        }

        let refs = kernel_runtime_map_refs_from_collection(Some(&coll));
        let counts = self.current_runtime_map_counts_locked_with_force(now, force);
        let counts = count_tc_kernel_runtime_map_entry_details(now, &refs, counts, true);
        let counts = if detail_counts_exact_at(&counts, now) {
            counts
        } else {
            kernel_runtime_counts_for_idle_growth_decision(&refs, counts, true, "kernel dataplane pressure")
        };
        self.runtime_map_counts = counts.clone();
        let mut next = build_kernel_runtime_pressure_state_from_detailed_counts(&self.pressure_state.level, &refs, &counts, true);
        next.sampled_at = now.clone();
        next.nat_ports_crowded = kernel_runtime_nat_ports_crowded(&refs, &counts);
        next.sample_every = kernel_runtime_pressure_sample_every(&self.pressure_state, &next);
        log_kernel_runtime_pressure_transition(KERNEL_ENGINE_TC, &self.pressure_state, &next);
        self.pressure_state = next;
        self.observability.update_pressure(self.pressure_state.active, now);
        self.pressure_state.clone()
    }

    /// Go `invalidatePressureStateLocked`.
    pub fn invalidate_pressure_state_locked(&mut self) {
        self.pressure_state = KernelRuntimePressureState::default();
    }
}

impl XdpRuntimeState {
    /// Go `currentAvailabilityLocked`.
    pub fn current_availability_locked(&mut self, now: &GoTime) -> (bool, String) {
        self.current_availability_locked_with_force(now, false)
    }

    /// Go `currentAvailabilityLockedWithForce`.
    pub fn current_availability_locked_with_force(&mut self, now: &GoTime, force: bool) -> (bool, String) {
        if !self.available {
            return (false, self.available_reason.clone());
        }
        let pressure = self.refresh_pressure_locked_with_force(now, force);
        if pressure.level.blocks_kernel_availability() {
            return (false, pressure.reason);
        }
        (true, self.available_reason.clone())
    }

    /// Go `refreshPressureLocked`.
    pub fn refresh_pressure_locked(&mut self, now: &GoTime) -> KernelRuntimePressureState {
        self.refresh_pressure_locked_with_force(now, false)
    }

    /// Go `refreshPressureLockedWithForce`.
    pub fn refresh_pressure_locked_with_force(&mut self, now: &GoTime, force: bool) -> KernelRuntimePressureState {
        let coll = match self.coll.clone() {
            Some(coll) if self.available => coll,
            _ => {
                self.pressure_state = KernelRuntimePressureState::default();
                self.observability.update_pressure(false, now);
                return self.pressure_state.clone();
            }
        };
        if self.prepared_rules.is_empty() {
            self.pressure_state = KernelRuntimePressureState::default();
            self.observability.update_pressure(false, now);
            return self.pressure_state.clone();
        }
        if !force && !self.pressure_state.sampled_at.is_zero() && now.sub(&self.pressure_state.sampled_at) < self.pressure_state.trusted_for() {
            return self.pressure_state.clone();
        }

        let refs = kernel_runtime_map_refs_from_collection(Some(&coll));
        let counts = self.current_runtime_map_counts_locked_with_force(now, force);
        let counts = count_xdp_kernel_runtime_map_entry_details(now, &refs, counts);
        let (counts, include_nat) = if detail_counts_exact_at(&counts, now) {
            let include_nat = prepared_xdp_kernel_rules_need_nat_map(&self.prepared_rules) || counts.nat_entries > 0;
            (counts, include_nat)
        } else {
            let counts = kernel_runtime_counts_for_idle_growth_decision(&refs, counts, false, "xdp dataplane pressure");
            xdp_runtime_nat_state_for_decision(&self.prepared_rules, &refs, counts, "xdp dataplane pressure")
        };
        self.runtime_map_counts = counts.clone();
        let mut next = build_kernel_runtime_pressure_state_from_detailed_counts(&self.pressure_state.level, &refs, &counts, include_nat);
        next.sampled_at = now.clone();
        next.nat_ports_crowded = kernel_runtime_nat_ports_crowded(&refs, &counts);
        next.sample_every = kernel_runtime_pressure_sample_every(&self.pressure_state, &next);
        log_kernel_runtime_pressure_transition(KERNEL_ENGINE_XDP, &self.pressure_state, &next);
        self.pressure_state = next;
        self.observability.update_pressure(self.pressure_state.active, now);
        self.pressure_state.clone()
    }

    /// Go `invalidatePressureStateLocked`.
    pub fn invalidate_pressure_state_locked(&mut self) {
        self.pressure_state = KernelRuntimePressureState::default();
    }
}

/// The snapshot `pressureSnapshot` returns for a sampled state.
fn pressure_snapshot_of(engine: &str, pressure: KernelRuntimePressureState, assigned_entries: usize) -> KernelRuntimePressureSnapshot {
    KernelRuntimePressureSnapshot {
        engine: engine.to_string(),
        level: pressure.level,
        active: pressure.active,
        reason: pressure.reason,
        assigned_entries: assigned_entries as i64,
        sampled_at: pressure.sampled_at,
        flows_entries: pressure.flows_entries,
        flows_capacity: pressure.flows_capacity,
        nat_entries: pressure.nat_entries,
        nat_capacity: pressure.nat_capacity,
    }
}

impl KernelPressureAwareRuntime for LinuxKernelRuleRuntime {
    /// Go `pressureSnapshot`.
    fn pressure_snapshot(&self) -> KernelRuntimePressureSnapshot {
        let mut st = self.state.lock();
        let pressure = st.refresh_pressure_locked(&GoTime::now());
        pressure_snapshot_of(KERNEL_ENGINE_TC, pressure, st.prepared_rules.len())
    }
}

impl KernelPressureAwareRuntime for XdpKernelRuleRuntime {
    /// Go `pressureSnapshot`.
    fn pressure_snapshot(&self) -> KernelRuntimePressureSnapshot {
        let mut st = self.state.lock();
        let pressure = st.refresh_pressure_locked(&GoTime::now());
        pressure_snapshot_of(KERNEL_ENGINE_XDP, pressure, st.prepared_rules.len())
    }
}

impl KernelPressureAwareRuntime for OrderedKernelRuleRuntime {
    /// Go `pressureSnapshot`: the first active engine with assigned
    /// entries, else the first active one.
    fn pressure_snapshot(&self) -> KernelRuntimePressureSnapshot {
        let entries = self.entries_snapshot();
        let mut first_active = KernelRuntimePressureSnapshot::default();
        for entry in &entries {
            let Some(aware) = entry.rt.as_pressure_aware() else { continue };
            let mut snapshot = aware.pressure_snapshot();
            if snapshot.engine.is_empty() {
                snapshot.engine = entry.name.clone();
            }
            if !snapshot.active {
                continue;
            }
            if snapshot.assigned_entries > 0 {
                return snapshot;
            }
            if !first_active.active {
                first_active = snapshot;
            }
        }
        first_active
    }
}

/// Go `buildKernelRuntimePressureState`.
pub fn build_kernel_runtime_pressure_state(
    previous_level: &KernelRuntimePressureLevel,
    flows_entries: i64,
    flows_capacity: i64,
    nat_entries: i64,
    nat_capacity: i64,
    include_nat: bool,
) -> KernelRuntimePressureState {
    let flow_samples = vec![KernelRuntimePressureUsageSample { label: "flows".into(), entries: flows_entries, capacity: flows_capacity }];
    let mut nat_samples = Vec::new();
    if include_nat {
        nat_samples.push(KernelRuntimePressureUsageSample { label: "nat".into(), entries: nat_entries, capacity: nat_capacity });
    }
    build_kernel_runtime_pressure_state_from_samples(previous_level, &flow_samples, &nat_samples)
}

/// Go `buildKernelRuntimePressureStateFromDetailedCounts`: the pressure of
/// the per-family samples, or of the totals when those rank higher.
pub fn build_kernel_runtime_pressure_state_from_detailed_counts(
    previous_level: &KernelRuntimePressureLevel,
    refs: &KernelRuntimeMapRefs<'_>,
    counts: &KernelRuntimeMapCountSnapshot,
    include_nat: bool,
) -> KernelRuntimePressureState {
    let (flow_samples, nat_samples) = kernel_runtime_pressure_samples_from_detailed_counts(refs, counts, include_nat);
    let mut state = build_kernel_runtime_pressure_state_from_samples(previous_level, &flow_samples, &nat_samples);
    if state.active {
        return state;
    }

    let flows_capacity = kernel_runtime_flow_map_capacity(refs);
    let nat_capacity = if include_nat { kernel_runtime_nat_map_capacity(refs) } else { 0 };
    let fallback = build_kernel_runtime_pressure_state(previous_level, counts.flows_entries, flows_capacity, counts.nat_entries, nat_capacity, include_nat);
    if kernel_runtime_pressure_level_rank(&fallback.level) > kernel_runtime_pressure_level_rank(&state.level) {
        return fallback;
    }
    if state.flows_capacity == 0 {
        state.flows_entries = counts.flows_entries;
        state.flows_capacity = flows_capacity;
    }
    if include_nat && state.nat_capacity == 0 {
        state.nat_entries = counts.nat_entries;
        state.nat_capacity = nat_capacity;
    }
    state
}

/// Go `buildKernelRuntimePressureStateFromSamples`.
pub fn build_kernel_runtime_pressure_state_from_samples(
    previous_level: &KernelRuntimePressureLevel,
    flow_samples: &[KernelRuntimePressureUsageSample],
    nat_samples: &[KernelRuntimePressureUsageSample],
) -> KernelRuntimePressureState {
    let (flows_level, flow_sample) = kernel_runtime_pressure_max_sample(previous_level, flow_samples);
    let (nat_level, nat_sample) = kernel_runtime_pressure_max_sample(previous_level, nat_samples);
    let level = max_kernel_runtime_pressure_level(flows_level, nat_level);

    let mut state = KernelRuntimePressureState {
        flows_entries: flow_sample.entries,
        flows_capacity: flow_sample.capacity,
        nat_entries: nat_sample.entries,
        nat_capacity: nat_sample.capacity,
        ..Default::default()
    };
    if !level.active() {
        return state;
    }

    let mut parts = Vec::with_capacity(2);
    if flows_level.active() {
        parts.push(kernel_runtime_pressure_usage_sample_text(&flow_sample));
    }
    if nat_level.active() {
        parts.push(kernel_runtime_pressure_usage_sample_text(&nat_sample));
    }

    state.level = level;
    state.active = true;
    state.reason = kernel_runtime_pressure_reason_for(level, &parts.join(", "));
    state
}

/// Go `kernelRuntimePressureSamplesFromDetailedCounts`: the flow and NAT
/// samples per family (both banks' capacity).
pub fn kernel_runtime_pressure_samples_from_detailed_counts(
    refs: &KernelRuntimeMapRefs<'_>,
    counts: &KernelRuntimeMapCountSnapshot,
    include_nat: bool,
) -> (Vec<KernelRuntimePressureUsageSample>, Vec<KernelRuntimePressureUsageSample>) {
    let mut flows = Vec::with_capacity(2);
    let (flows_cap_v4, flows_old_cap_v4, flows_cap_v6, flows_old_cap_v6) = kernel_runtime_flow_map_capacity_breakdown(refs);
    let capacity = flows_cap_v4 + flows_old_cap_v4;
    if capacity > 0 {
        flows.push(KernelRuntimePressureUsageSample { label: "flows ipv4".into(), entries: counts.flows_entries_v4, capacity });
    }
    let capacity = flows_cap_v6 + flows_old_cap_v6;
    if capacity > 0 {
        flows.push(KernelRuntimePressureUsageSample { label: "flows ipv6".into(), entries: counts.flows_entries_v6, capacity });
    }

    let mut nats = Vec::with_capacity(2);
    if include_nat {
        let (nat_cap_v4, nat_old_cap_v4, nat_cap_v6, nat_old_cap_v6) = kernel_runtime_nat_map_capacity_breakdown(refs);
        let capacity = nat_cap_v4 + nat_old_cap_v4;
        if capacity > 0 {
            nats.push(KernelRuntimePressureUsageSample { label: "nat ipv4".into(), entries: counts.nat_entries_v4, capacity });
        }
        let capacity = nat_cap_v6 + nat_old_cap_v6;
        if capacity > 0 {
            nats.push(KernelRuntimePressureUsageSample { label: "nat ipv6".into(), entries: counts.nat_entries_v6, capacity });
        }
    }
    (flows, nats)
}

/// Go `kernelRuntimePressureMaxSample`: the sample with the highest level,
/// the fullest one among equals.
pub fn kernel_runtime_pressure_max_sample(
    previous_level: &KernelRuntimePressureLevel,
    samples: &[KernelRuntimePressureUsageSample],
) -> (KernelRuntimePressureLevel, KernelRuntimePressureUsageSample) {
    let mut best_level = KernelRuntimePressureLevel::None;
    let mut best_sample = KernelRuntimePressureUsageSample::default();
    let mut best_usage = -1.0;
    for sample in samples {
        let level = kernel_runtime_pressure_level_for_usage(sample.entries, sample.capacity, previous_level);
        let usage = kernel_runtime_pressure_usage_ratio(sample.entries, sample.capacity);
        let rank = kernel_runtime_pressure_level_rank(&level);
        let best_rank = kernel_runtime_pressure_level_rank(&best_level);
        if rank > best_rank || (rank == best_rank && usage > best_usage) {
            best_level = level;
            best_sample = sample.clone();
            best_usage = usage;
        }
    }
    (best_level, best_sample)
}

/// Go `kernelRuntimePressureUsageSampleText`.
pub fn kernel_runtime_pressure_usage_sample_text(sample: &KernelRuntimePressureUsageSample) -> String {
    if go_trim_space(&sample.label).is_empty() {
        return kernel_runtime_pressure_usage(sample.entries, sample.capacity);
    }
    format!("{} {}", sample.label, kernel_runtime_pressure_usage(sample.entries, sample.capacity))
}

/// Go `kernelRuntimePressureUsageRatio`.
pub fn kernel_runtime_pressure_usage_ratio(entries: i64, capacity: i64) -> f64 {
    if capacity <= 0 {
        return 0.0;
    }
    entries as f64 / capacity as f64
}

/// Go `kernelRuntimePressureReason` (named `_for` here: the reason of a
/// state is [`kernel_runtime_pressure_reason`]).
pub fn kernel_runtime_pressure_reason_for(level: KernelRuntimePressureLevel, usage: &str) -> String {
    match level {
        KernelRuntimePressureLevel::Hold => format!(
            "kernel dataplane pressure: {usage} exceeded {KERNEL_RUNTIME_PRESSURE_HOLD_WATERMARK_PCT}% high watermark, keeping existing kernel owners and routing new owners to userspace until usage drops below {KERNEL_RUNTIME_PRESSURE_RELEASE_WATERMARK_PCT}%"
        ),
        KernelRuntimePressureLevel::Shed => format!(
            "kernel dataplane pressure: {usage} exceeded {KERNEL_RUNTIME_PRESSURE_SHED_WATERMARK_PCT}% shed watermark, shedding a subset of kernel owners and routing new owners to userspace until usage drops below {KERNEL_RUNTIME_PRESSURE_RELEASE_WATERMARK_PCT}%"
        ),
        KernelRuntimePressureLevel::Full => format!(
            "kernel dataplane pressure: {usage} exceeded {KERNEL_RUNTIME_PRESSURE_FULL_WATERMARK_PCT}% saturation watermark, routing all kernel owners to userspace until usage drops below {KERNEL_RUNTIME_PRESSURE_RELEASE_WATERMARK_PCT}%"
        ),
        KernelRuntimePressureLevel::None => String::new(),
    }
}

/// Go `kernelRuntimePressureLevelForUsage`: the level of a usage, with the
/// release watermark as hysteresis while pressure is active.
pub fn kernel_runtime_pressure_level_for_usage(entries: i64, capacity: i64, previous_level: &KernelRuntimePressureLevel) -> KernelRuntimePressureLevel {
    if capacity <= 0 || entries <= 0 {
        return KernelRuntimePressureLevel::None;
    }
    if entries >= kernel_runtime_pressure_threshold(capacity, KERNEL_RUNTIME_PRESSURE_FULL_WATERMARK_PCT) {
        KernelRuntimePressureLevel::Full
    } else if entries >= kernel_runtime_pressure_threshold(capacity, KERNEL_RUNTIME_PRESSURE_SHED_WATERMARK_PCT) {
        KernelRuntimePressureLevel::Shed
    } else if previous_level.active() && entries >= kernel_runtime_pressure_threshold(capacity, KERNEL_RUNTIME_PRESSURE_RELEASE_WATERMARK_PCT) {
        KernelRuntimePressureLevel::Hold
    } else if entries >= kernel_runtime_pressure_threshold(capacity, KERNEL_RUNTIME_PRESSURE_HOLD_WATERMARK_PCT) {
        KernelRuntimePressureLevel::Hold
    } else {
        KernelRuntimePressureLevel::None
    }
}

/// Go `kernelRuntimePressureThreshold`: the entries at a watermark,
/// rounded up, at least one.
pub fn kernel_runtime_pressure_threshold(capacity: i64, watermark: i64) -> i64 {
    if capacity <= 0 {
        return 0;
    }
    ((capacity * watermark + 99) / 100).max(1)
}

/// Go `kernelRuntimePressureUsage`: `entries/capacity (pct%)`.
pub fn kernel_runtime_pressure_usage(entries: i64, capacity: i64) -> String {
    if capacity <= 0 {
        return format!("{entries}/0");
    }
    format!("{entries}/{capacity} ({}%)", f_float((entries as f64 * 100.0) / capacity as f64, 1))
}

/// Go `logKernelRuntimePressureTransition`.
pub fn log_kernel_runtime_pressure_transition(engine: &str, previous: &KernelRuntimePressureState, next: &KernelRuntimePressureState) {
    if next.active && (!previous.active || previous.reason != next.reason) {
        log::printf!("{engine} dataplane pressure: {}", next.reason);
    } else if previous.active && !next.active {
        log::printf!("{engine} dataplane pressure cleared: {}", kernel_runtime_pressure_state_summary(next));
    }
}

/// Go `kernelRuntimePressureStateSummary`.
pub fn kernel_runtime_pressure_state_summary(state: &KernelRuntimePressureState) -> String {
    let mut parts = vec![
        format!("level={}", kernel_runtime_pressure_level_label(&state.level)),
        format!("flows={}", kernel_runtime_pressure_usage(state.flows_entries, state.flows_capacity)),
    ];
    if state.nat_capacity > 0 {
        parts.push(format!("nat={}", kernel_runtime_pressure_usage(state.nat_entries, state.nat_capacity)));
    }
    parts.join(" ")
}

/// Go `kernelRuntimePressureLevelLabel`.
pub fn kernel_runtime_pressure_level_label(level: &KernelRuntimePressureLevel) -> &'static str {
    if *level == KernelRuntimePressureLevel::None {
        return "none";
    }
    level.as_str()
}

/// Go `maxKernelRuntimePressureLevel`.
pub fn max_kernel_runtime_pressure_level(left: KernelRuntimePressureLevel, right: KernelRuntimePressureLevel) -> KernelRuntimePressureLevel {
    if kernel_runtime_pressure_level_rank(&right) > kernel_runtime_pressure_level_rank(&left) {
        return right;
    }
    left
}

/// Go `kernelRuntimePressureLevelRank`.
pub fn kernel_runtime_pressure_level_rank(level: &KernelRuntimePressureLevel) -> i64 {
    match level {
        KernelRuntimePressureLevel::Hold => 1,
        KernelRuntimePressureLevel::Shed => 2,
        KernelRuntimePressureLevel::Full => 3,
        KernelRuntimePressureLevel::None => 0,
    }
}

#[cfg(test)]
mod tests;
