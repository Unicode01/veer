//! The old flow and NAT banks of an engine while its programs run (not in
//! Go, which left them on until the next rebuild).
//!
//! A rebuild or a hot restart that does not keep an active bank
//! (`hotrestart::bank_stays`) makes it the old bank and sets its flag in the
//! engine's flow migration state. While the flag is on, the programs look
//! into the old bank for every packet the active one does not know, which
//! is all traffic of the host itself, and its capacity counts for the
//! pressure. The flag is only of use while the bank holds flows: the
//! programs add an entry to an old bank only for a flow they just found
//! there, new connections go to the active one. So an old flow bank that is
//! empty stays empty, and the maintenance turns its flag off. NAT entries
//! left in it belong to no connection then; the orphan prune reclaims them.
//! The drained maps go with the next rebuild or hot restart, which keeps
//! the active bank.

use veer_ebpf::hotrestart::{FamilyBanks, FAMILY_BANKS, FLOW_MIGRATION_FLAG_V4_OLD};
use veer_ebpf::{Collection, Map};
use veer_gocompat::log;

/// The old banks of the loaded collection.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct KernelOldBanks {
    /// The migration flags the programs see.
    in_use: u32,
    /// The banks in use that the last maintenance pass found without a flow.
    empty: u32,
}

impl KernelOldBanks {
    /// A collection that starts with these migration flags.
    pub fn loaded(flags: u32) -> KernelOldBanks {
        KernelOldBanks { in_use: flags, empty: 0 }
    }

    /// Whether the programs look into the old bank of this flag.
    pub fn in_use(&self, flag: u32) -> bool {
        self.in_use & flag != 0
    }

    /// At the end of a maintenance pass over `coll`, the loaded collection:
    /// turns off the old banks without a flow in this pass and the one
    /// before, by when a packet that was in a program at the first one is
    /// long through. `state_map` holds the engine's migration flags.
    pub fn settle(&mut self, coll: &Collection, state_map: &str, engine: &str) {
        let is_empty = |banks: &&FamilyBanks| self.in_use(banks.old_flag) && coll.maps.get(banks.old.flows).is_none_or(map_is_empty);
        let empty = FAMILY_BANKS.iter().filter(is_empty).fold(0, |flags, banks| flags | banks.old_flag);
        let drained = empty & self.empty;
        self.empty = empty;
        if drained == 0 {
            return;
        }
        let in_use = self.in_use & !drained;
        let written = match coll.maps.get(state_map) {
            Some(state) => state.put(&0u32, &in_use).map_err(anyhow::Error::from),
            None => Err(anyhow::anyhow!("the collection has no map {state_map}")),
        };
        if let Err(err) = written {
            log::printf!("{engine} maintenance: turn off drained old flow banks failed, trying again: {err:#}");
            return;
        }
        *self = KernelOldBanks::loaded(in_use);
        for banks in FAMILY_BANKS.iter().filter(|banks| drained & banks.old_flag != 0) {
            let family = if banks.old_flag == FLOW_MIGRATION_FLAG_V4_OLD { "IPv4" } else { "IPv6" };
            log::printf!("{engine} maintenance: the old {family} flow bank is empty, lookups leave it out from here on");
        }
    }
}

/// Whether a map holds no entry; not when it cannot be read.
fn map_is_empty(m: &Map) -> bool {
    matches!(m.next_key_bytes(None), Ok(None))
}
