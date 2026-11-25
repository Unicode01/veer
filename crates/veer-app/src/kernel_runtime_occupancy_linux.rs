//! Port of internal/app/kernel_runtime_occupancy_linux.go: the occupancy
//! counters (occupancy_v4), the NAT bank maps of a family and the live
//! state a full maintenance pass collects.
//!
//! The live-state types are filled by group 3b-3's stats code
//! (kernel_runtime_stats_linux.go); Go's nil maps are `None` here.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use anyhow::{anyhow, Result};
use veer_ebpf::{Collection, Map};

use crate::kernel_dualstack_maps_linux::TcNATPortKeyV6;
use crate::kernel_runtime_linux::{
    kernel_runtime_flow_map_capacity, kernel_runtime_map_refs_from_collection, KernelOrphanFrontsByBank,
    KernelRuntimeMapRefs, KernelStatsValueV4, StaleKernelFlow, StaleKernelFlowV6, TcNATPeerKeyV4, TcNATPeerKeyV6, TcNATPortKeyV4,
};

pub use pending::*;

veer_ebpf::pod! {
    /// Go `kernelOccupancyValueV4` (struct kernel_occupancy_value_v4, 32
    /// bytes; `pad_end` is the C tail padding).
    #[derive(Debug, PartialEq, Eq, Hash)]
    pub struct KernelOccupancyValueV4 {
        pub flow_entries: i64,
        pub nat_entries: i64,
        pub flow_capacity: u32,
        pub nat_capacity: u32,
        pub pad: u32,
        pub pad_end: [u8; 4],
    }
}

/// Go `kernelNATReservationOwnerV4`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KernelNATReservationOwnerV4 {
    pub key: TcNATPortKeyV4,
    pub session_id: u64,
}

/// Go `kernelNATReservationOwnerV6`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KernelNATReservationOwnerV6 {
    pub key: TcNATPortKeyV6,
    pub session_id: u64,
}

/// Go `kernelNATPeerOwner[K]`: the flow session a NAT peer entry belongs
/// to.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KernelNATPeerOwner<K> {
    pub key: K,
    pub session_id: u64,
}

pub type KernelNATPeerOwnerV4 = KernelNATPeerOwner<TcNATPeerKeyV4>;
pub type KernelNATPeerOwnerV6 = KernelNATPeerOwner<TcNATPeerKeyV6>;

/// Go `kernelNATPeerKey[C]`: a NAT peer map key; `class` is the key of the
/// shared port it uses.
pub trait KernelNATPeerKey: Copy + Ord {
    type Class: Copy + Ord;
    fn class(&self) -> Self::Class;
}

impl KernelNATPeerKey for TcNATPeerKeyV4 {
    type Class = TcNATPortKeyV4;
    fn class(&self) -> TcNATPortKeyV4 {
        self.port
    }
}

impl KernelNATPeerKey for TcNATPeerKeyV6 {
    type Class = TcNATPortKeyV6;
    fn class(&self) -> TcNATPortKeyV6 {
        self.port
    }
}

/// Go `kernelNATBankUsage`: the NAT entries the flows of each bank use.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KernelNATBankUsage {
    pub active_v4: Option<BTreeSet<KernelNATReservationOwnerV4>>,
    pub old_v4: Option<BTreeSet<KernelNATReservationOwnerV4>>,
    pub active_v6: Option<BTreeSet<KernelNATReservationOwnerV6>>,
    pub old_v6: Option<BTreeSet<KernelNATReservationOwnerV6>>,
    pub peers_active_v4: Option<BTreeSet<KernelNATPeerOwnerV4>>,
    pub peers_old_v4: Option<BTreeSet<KernelNATPeerOwnerV4>>,
    pub peers_active_v6: Option<BTreeSet<KernelNATPeerOwnerV6>>,
    pub peers_old_v6: Option<BTreeSet<KernelNATPeerOwnerV6>>,
}

/// Go `kernelFlowLiveStateSnapshot`: what a full pass found in the flow
/// maps.
#[derive(Debug, Clone, Default)]
pub struct KernelFlowLiveStateSnapshot {
    pub by_rule_id: BTreeMap<u32, KernelStatsValueV4>,
    pub used_nat_v4: Option<BTreeSet<KernelNATReservationOwnerV4>>,
    pub used_nat_v6: Option<BTreeSet<KernelNATReservationOwnerV6>>,
    pub used_nat_peers_v4: Option<BTreeSet<KernelNATPeerOwnerV4>>,
    pub used_nat_peers_v6: Option<BTreeSet<KernelNATPeerOwnerV6>>,
    pub nat_by_bank: KernelNATBankUsage,
    pub orphan_fronts_by_bank: KernelOrphanFrontsByBank,
    pub flow_entries: i64,
    pub orphan_fronts_v4: Option<HashSet<StaleKernelFlow>>,
    pub orphan_fronts_v6: Option<HashSet<StaleKernelFlowV6>>,
}

/// Go `kernelNATBankMaps`: one bank's NAT maps of one family, the port
/// classes and the mappings on shared ports.
#[derive(Debug, Clone, Copy, Default)]
pub struct KernelNATBankMaps<'a> {
    pub ports: Option<&'a Map>,
    pub peers: Option<&'a Map>,
}

impl<'a> KernelRuntimeMapRefs<'a> {
    /// Go `natBankV4`.
    pub fn nat_bank_v4(&self) -> KernelNATBankMaps<'a> {
        KernelNATBankMaps { ports: self.nat_v4, peers: self.nat_peers_v4 }
    }

    /// Go `natOldBankV4`.
    pub fn nat_old_bank_v4(&self) -> KernelNATBankMaps<'a> {
        KernelNATBankMaps { ports: self.nat_old_v4, peers: self.nat_peers_old_v4 }
    }

    /// Go `natBankV6`.
    pub fn nat_bank_v6(&self) -> KernelNATBankMaps<'a> {
        KernelNATBankMaps { ports: self.nat_v6, peers: self.nat_peers_v6 }
    }

    /// Go `natOldBankV6`.
    pub fn nat_old_bank_v6(&self) -> KernelNATBankMaps<'a> {
        KernelNATBankMaps { ports: self.nat_old_v6, peers: self.nat_peers_old_v6 }
    }
}

/// Go `newKernelFlowLiveStateSnapshot`.
pub fn new_kernel_flow_live_state_snapshot(include_nat: bool) -> KernelFlowLiveStateSnapshot {
    let mut out = KernelFlowLiveStateSnapshot::default();
    if include_nat {
        out.used_nat_v4 = Some(BTreeSet::new());
        out.used_nat_v6 = Some(BTreeSet::new());
        out.used_nat_peers_v4 = Some(BTreeSet::new());
        out.used_nat_peers_v6 = Some(BTreeSet::new());
    }
    out
}

/// Go `clampKernelOccupancyEntries`.
pub fn clamp_kernel_occupancy_entries(entries: i64, capacity: u32) -> i64 {
    if entries <= 0 {
        return 0;
    }
    if capacity > 0 && entries > capacity as i64 {
        return capacity as i64;
    }
    entries
}

/// Go `normalizeKernelOccupancyCapacity`.
pub fn normalize_kernel_occupancy_capacity(capacity: i64) -> u32 {
    if capacity <= 0 {
        return 0;
    }
    capacity.min(u32::MAX as i64) as u32
}

/// Go `snapshotKernelOccupancyEntriesWithCapacities`: the counters,
/// clamped to the capacities (the map's own when it has them).
pub fn snapshot_kernel_occupancy_entries_with_capacities(
    occupancy_map: Option<&Map>,
    flow_capacity: i64,
    nat_capacity: i64,
    include_nat: bool,
) -> Result<(i64, i64)> {
    let Some(occupancy_map) = occupancy_map else {
        return Err(anyhow!("kernel occupancy map unavailable"));
    };
    let value: KernelOccupancyValueV4 = match occupancy_map.lookup(&0u32) {
        Ok(value) => value,
        Err(err) if err.is_key_not_exist() => return Ok((0, 0)),
        Err(err) => return Err(anyhow::Error::from(err).context("lookup kernel occupancy map")),
    };
    let mut flow_capacity_u32 = value.flow_capacity;
    if flow_capacity_u32 == 0 {
        flow_capacity_u32 = normalize_kernel_occupancy_capacity(flow_capacity);
    }
    let mut nat_capacity_u32 = value.nat_capacity;
    if nat_capacity_u32 == 0 {
        nat_capacity_u32 = normalize_kernel_occupancy_capacity(nat_capacity);
    }
    let flows_entries = clamp_kernel_occupancy_entries(value.flow_entries, flow_capacity_u32);
    let nat_entries = if include_nat { clamp_kernel_occupancy_entries(value.nat_entries, nat_capacity_u32) } else { 0 };
    Ok((flows_entries, nat_entries))
}

/// Go `snapshotKernelRuntimeOccupancyEntries`.
pub fn snapshot_kernel_runtime_occupancy_entries(refs: &KernelRuntimeMapRefs<'_>, include_nat: bool) -> Result<(i64, i64)> {
    snapshot_kernel_occupancy_entries_with_capacities(
        refs.occupancy,
        kernel_runtime_flow_map_capacity(refs),
        kernel_runtime_nat_map_capacity(refs),
        include_nat,
    )
}

/// Go `syncKernelOccupancyMap`: writes exact counts and the capacities.
pub fn sync_kernel_occupancy_map(
    occupancy_map: Option<&Map>,
    flows_entries: i64,
    nat_entries: i64,
    flow_capacity: i64,
    nat_capacity: i64,
) -> Result<()> {
    let Some(occupancy_map) = occupancy_map else { return Ok(()) };
    let value = KernelOccupancyValueV4 {
        flow_entries: flows_entries.max(0),
        nat_entries: nat_entries.max(0),
        flow_capacity: normalize_kernel_occupancy_capacity(flow_capacity.max(0)),
        nat_capacity: normalize_kernel_occupancy_capacity(nat_capacity.max(0)),
        ..Default::default()
    };
    occupancy_map.put(&0u32, &value).map_err(|err| anyhow::Error::from(err).context("sync kernel occupancy map"))
}

/// Go `syncKernelOccupancyMapForCollection`.
pub fn sync_kernel_occupancy_map_for_collection(coll: Option<&Collection>, flows_entries: i64, nat_entries: i64) -> Result<()> {
    let Some(coll) = coll else { return Ok(()) };
    let refs = kernel_runtime_map_refs_from_collection(Some(coll));
    if refs.occupancy.is_none() {
        return Ok(());
    }
    sync_kernel_occupancy_map(
        refs.occupancy,
        flows_entries,
        nat_entries,
        kernel_runtime_flow_map_capacity(&refs),
        kernel_runtime_nat_map_capacity(&refs),
    )
}

/// Go `syncKernelOccupancyMapForRuntimeRefs`.
pub fn sync_kernel_occupancy_map_for_runtime_refs(refs: &KernelRuntimeMapRefs<'_>, flows_entries: i64, nat_entries: i64) -> Result<()> {
    sync_kernel_occupancy_map(
        refs.occupancy,
        flows_entries,
        nat_entries,
        kernel_runtime_flow_map_capacity(refs),
        kernel_runtime_nat_map_capacity(refs),
    )
}

/// Go `syncKernelOccupancyMapFromCollectionExact`: counts the entries and
/// writes the counters.
pub fn sync_kernel_occupancy_map_from_collection_exact(coll: &Collection, include_nat: bool) -> Result<()> {
    let refs = kernel_runtime_map_refs_from_collection(Some(coll));
    let flows_entries = count_kernel_runtime_flow_entries_exact(&refs)?;
    let nat_entries = if include_nat { count_kernel_runtime_nat_entries_exact(&refs)? } else { 0 };
    sync_kernel_occupancy_map_for_collection(Some(coll), flows_entries, nat_entries)
}

/// Items of other groups' files this module uses.
#[allow(unused_variables)]
pub mod pending {
    use anyhow::Result;

    use crate::kernel_runtime_linux::KernelRuntimeMapRefs;

    /// RIIR-NEEDS(3b-3): kernel_runtime_view_linux.go `kernelRuntimeNATMapCapacity`.
    pub fn kernel_runtime_nat_map_capacity(refs: &KernelRuntimeMapRefs<'_>) -> i64 {
        todo!("RIIR-NEEDS(3b-3): kernel_runtime_nat_map_capacity")
    }

    /// RIIR-NEEDS(3b-3): `countKernelRuntimeFlowEntriesExact`.
    pub fn count_kernel_runtime_flow_entries_exact(refs: &KernelRuntimeMapRefs<'_>) -> Result<i64> {
        todo!("RIIR-NEEDS(3b-3): count_kernel_runtime_flow_entries_exact")
    }

    /// RIIR-NEEDS(3b-3): `countKernelRuntimeNATEntriesExact`.
    pub fn count_kernel_runtime_nat_entries_exact(refs: &KernelRuntimeMapRefs<'_>) -> Result<i64> {
        todo!("RIIR-NEEDS(3b-3): count_kernel_runtime_nat_entries_exact")
    }
}

#[cfg(test)]
mod tests {
    //! kernel_runtime_occupancy_linux_test.go.
    use super::*;

    #[test]
    fn clamp_kernel_occupancy_entries_follows_go() {
        for (name, entries, capacity, want) in [
            ("negative", -3i64, 64u32, 0i64),
            ("zero", 0, 64, 0),
            ("within capacity", 17, 64, 17),
            ("clamped to capacity", 128, 64, 64),
            ("no capacity", 9, 0, 9),
        ] {
            assert_eq!(clamp_kernel_occupancy_entries(entries, capacity), want, "{name}");
        }
        assert_eq!(normalize_kernel_occupancy_capacity(-1), 0);
        assert_eq!(normalize_kernel_occupancy_capacity(1 << 40), u32::MAX);
        assert_eq!(std::mem::size_of::<KernelOccupancyValueV4>(), 32);
    }

    #[test]
    fn new_live_state_snapshot_has_nat_sets_only_with_nat() {
        let with = new_kernel_flow_live_state_snapshot(true);
        assert!(with.used_nat_v4.is_some() && with.used_nat_peers_v6.is_some());
        let without = new_kernel_flow_live_state_snapshot(false);
        assert!(without.used_nat_v4.is_none() && without.used_nat_peers_v6.is_none());
        let key = TcNATPeerKeyV4 { port: TcNATPortKeyV4 { if_index: 3, ..Default::default() }, ..Default::default() };
        assert_eq!(key.class().if_index, 3);
    }

    fn map(map_type: veer_ebpf::MapType, key: u32, value: u32, max: u32) -> Map {
        let _ = veer_ebpf::features::remove_memlock();
        Map::new(&veer_ebpf::MapSpec {
            name: "test".into(),
            map_type,
            key_size: key,
            value_size: value,
            max_entries: max,
            flags: 0,
            pinning: veer_ebpf::PinType::NONE,
            contents: None,
            section: veer_ebpf::spec::MapSection::Maps,
        })
        .expect("create map")
    }

    // TestSyncKernelOccupancyMapForRuntimeRefs.
    #[test]
    #[ignore = "RIIR-NEEDS(3b-3): kernel_runtime_flow_map_capacity is a stub; needs root"]
    fn sync_kernel_occupancy_map_for_runtime_refs_writes_counts_and_capacities() {
        let occupancy = map(veer_ebpf::MapType::ARRAY, 4, 32, 1);
        let flows = map(veer_ebpf::MapType::HASH, 4, 4, 64);
        let nat = map(veer_ebpf::MapType::HASH, 4, 4, 32);
        let refs = KernelRuntimeMapRefs { occupancy: Some(&occupancy), flows_v4: Some(&flows), nat_v4: Some(&nat), ..Default::default() };
        sync_kernel_occupancy_map_for_runtime_refs(&refs, 11, 7).unwrap();
        let value: KernelOccupancyValueV4 = occupancy.lookup(&0u32).unwrap();
        assert_eq!((value.flow_entries, value.nat_entries), (11, 7));
        assert_eq!((value.flow_capacity, value.nat_capacity), (64, 32));
    }

    #[test]
    #[ignore = "needs root"]
    fn root_sync_and_snapshot_kernel_occupancy_map() {
        let occupancy = map(veer_ebpf::MapType::ARRAY, 4, 32, 1);
        sync_kernel_occupancy_map(Some(&occupancy), 70, 9, 64, 0).unwrap();
        assert_eq!(snapshot_kernel_occupancy_entries_with_capacities(Some(&occupancy), 0, 4, true).unwrap(), (64, 4));
        assert_eq!(snapshot_kernel_occupancy_entries_with_capacities(Some(&occupancy), 0, 0, false).unwrap(), (64, 0));
        sync_kernel_occupancy_map(Some(&occupancy), -1, -1, -1, -1).unwrap();
        let value: KernelOccupancyValueV4 = occupancy.lookup(&0u32).unwrap();
        assert_eq!(value, KernelOccupancyValueV4::default());
        assert!(sync_kernel_occupancy_map(None, 1, 1, 1, 1).is_ok());
        assert_eq!(
            format!("{:#}", snapshot_kernel_occupancy_entries_with_capacities(None, 0, 0, true).unwrap_err()),
            "kernel occupancy map unavailable"
        );
    }
}
