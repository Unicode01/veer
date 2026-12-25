//! The addresses of names that belong behind a VPN exit, in vpn_core's
//! steering maps (its DESIGN-V2.md §4.12).
//!
//! vpn_core sends destinations inside the country directly, by address. A
//! name outside it may be served from such an address; only whoever resolves
//! the name can tell. So the service writes the addresses in every answer of
//! an upstream group marked `through_exit` into two kernel maps before the
//! answer goes out, and the steering program sends them through the exit.
//!
//! An entry ends an hour after the answer's TTL, which is an hour at most
//! ([`MAX_TTL`]); the program keeps those in use. Nothing runs on a timer:
//! entries that ended go when new ones come.

use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use veer_plugin::{SharedMap, MAP_FULL};

/// How long an address stays after its answer's TTL: clients keep using
/// addresses for longer than DNS says. vpn_steer.bpf.c renews by the same.
const KEEP_SECONDS: u64 = 3600;
/// The longest TTL of an answer whose addresses are kept here. A full table
/// drops what ends first: names with a TTL of a day would stay in it at the
/// cost of those in use. The answer itself gets this TTL, so that nobody
/// uses it for longer than its addresses are known.
pub const MAX_TTL: u32 = 3600;
const SECOND: u64 = 1_000_000_000;
/// Entries a table may have before the ones that ended are looked for.
const FIRST_SWEEP: usize = 4096;
const SWEEP_EVERY: u64 = 3600 * SECOND;
/// Entries dropped at a time: each takes two system calls, and queries wait.
const DROPS: usize = 1024;

/// One of the two maps and what was written to it: address -> the
/// CLOCK_MONOTONIC nanoseconds it ends at. The kernel's may be later, as
/// the program renews entries in use.
struct Table {
    map: SharedMap,
    until: HashMap<IpAddr, u64>,
    sweep_at: usize,
    swept: u64,
}

pub struct Exits {
    v4: Table,
    v6: Table,
    pub written: u64,
    /// Addresses the map did not take, and the last reason.
    pub failed: u64,
    pub error: String,
}

fn key(address: &IpAddr) -> Vec<u8> {
    match address {
        IpAddr::V4(v4) => v4.octets().to_vec(),
        IpAddr::V6(v6) => v6.octets().to_vec(),
    }
}

fn address(key: &[u8]) -> Option<IpAddr> {
    match key.len() {
        4 => Some(Ipv4Addr::from(<[u8; 4]>::try_from(key).ok()?).into()),
        16 => Some(Ipv6Addr::from(<[u8; 16]>::try_from(key).ok()?).into()),
        _ => None,
    }
}

impl Table {
    /// Takes over what is in the map: after a restart of this plugin its
    /// entries are still good.
    fn open(map: SharedMap, size: usize, now: u64) -> io::Result<Table> {
        if map.key_size != size || map.value_size != 8 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "the steering map has another shape"));
        }
        let mut until = HashMap::new();
        for key in map.keys()? {
            if let (Some(address), Some(end)) = (address(&key), Self::read(&map, &key)?) {
                until.insert(address, end);
            }
        }
        Ok(Table { sweep_at: FIRST_SWEEP.max(2 * until.len()), map, until, swept: now })
    }

    fn read(map: &SharedMap, key: &[u8]) -> io::Result<Option<u64>> {
        Ok(map.get(key)?.and_then(|value| <[u8; 8]>::try_from(value.as_slice()).ok()).map(u64::from_ne_bytes))
    }

    /// Whether it had to be written.
    fn hold(&mut self, address: IpAddr, seconds: u32, now: u64) -> io::Result<bool> {
        let ttl = seconds as u64 * SECOND;
        let known = self.until.get(&address).copied();
        // Written not long ago: it outlives this answer as well.
        if known.is_some_and(|end| end >= now + ttl + KEEP_SECONDS * SECOND / 2) {
            return Ok(false);
        }
        if known.is_none() && (self.until.len() >= self.sweep_at || now.saturating_sub(self.swept) >= SWEEP_EVERY) {
            if self.drop_soonest(DROPS, now)? < DROPS {
                self.swept = now;
                self.sweep_at = FIRST_SWEEP.max(2 * self.until.len());
            }
        }
        let end = now + ttl + KEEP_SECONDS * SECOND;
        let key = key(&address);
        match self.map.put(&key, &end.to_ne_bytes()) {
            Err(err) if err.raw_os_error() == Some(MAP_FULL) => {
                // Full: what would end first goes, over yet or not.
                self.drop_soonest((self.map.max_entries / 8).clamp(1, DROPS), u64::MAX)?;
                self.map.put(&key, &end.to_ne_bytes())?;
            }
            other => other?,
        }
        self.until.insert(address, end);
        Ok(true)
    }

    /// Deletes the entries that end first, at most `count` and none that ends
    /// after `by`. The program renews entries in use, so each is read first.
    fn drop_soonest(&mut self, count: usize, by: u64) -> io::Result<usize> {
        let mut ends: BinaryHeap<_> = self.until.iter().map(|(address, end)| Reverse((*end, *address))).collect();
        let mut dropped = 0;
        while dropped < count {
            let Some(Reverse((end, address))) = ends.pop().filter(|Reverse((end, _))| *end <= by) else { break };
            let key = key(&address);
            match Self::read(&self.map, &key)? {
                Some(renewed) if renewed > end => {
                    self.until.insert(address, renewed);
                    ends.push(Reverse((renewed, address)));
                }
                _ => {
                    self.map.delete(&key)?;
                    self.until.remove(&address);
                    dropped += 1;
                }
            }
        }
        Ok(dropped)
    }
}

impl Exits {
    pub fn open(v4: SharedMap, v6: SharedMap, now: u64) -> io::Result<Exits> {
        Ok(Exits { v4: Table::open(v4, 4, now)?, v6: Table::open(v6, 16, now)?, written: 0, failed: 0, error: String::new() })
    }

    /// The addresses in the maps, as far as this side knows.
    pub fn held(&self) -> usize {
        self.v4.until.len() + self.v6.until.len()
    }

    pub fn holds(&self, address: &IpAddr) -> bool {
        let table = if address.is_ipv4() { &self.v4 } else { &self.v6 };
        table.until.contains_key(address)
    }

    /// Keeps `addresses` behind the exit for `seconds` and an hour.
    pub fn hold(&mut self, addresses: &[IpAddr], seconds: u32, now: u64) {
        for address in addresses {
            let table = if address.is_ipv4() { &mut self.v4 } else { &mut self.v6 };
            match table.hold(*address, seconds, now) {
                Ok(written) => self.written += written as u64,
                Err(err) => {
                    self.failed += 1;
                    self.error = err.to_string();
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use veer_plugin::testing::MemoryMap;

    const HOUR: u64 = 3600 * SECOND;

    fn maps(entries: usize) -> (MemoryMap, MemoryMap) {
        (MemoryMap::new(4, 8, entries), MemoryMap::new(16, 8, entries))
    }

    fn ip(n: u32) -> IpAddr {
        Ipv4Addr::from(n).into()
    }

    fn end(map: &MemoryMap, address: IpAddr) -> Option<u64> {
        map.entries.lock().unwrap().get(&key(&address)).map(|value| u64::from_ne_bytes(value.as_slice().try_into().unwrap()))
    }

    #[test]
    fn an_address_is_held_past_its_ttl_and_rewritten_only_when_it_has_to() {
        let (v4, v6) = maps(16);
        let mut exits = Exits::open(v4.open(), v6.open(), 0).unwrap();
        let six: IpAddr = "2001:db8::1".parse().unwrap();
        exits.hold(&[ip(1), six], 300, HOUR);
        assert_eq!(end(&v4, ip(1)), Some(2 * HOUR + 300 * SECOND));
        assert_eq!(end(&v6, six), Some(2 * HOUR + 300 * SECOND));
        assert_eq!((exits.held(), exits.written), (2, 2));
        // The same answer again: what is there lasts.
        exits.hold(&[ip(1)], 300, HOUR + 600 * SECOND);
        assert_eq!(exits.written, 2);
        exits.hold(&[ip(1)], 300, HOUR + 1900 * SECOND);
        assert_eq!((exits.written, end(&v4, ip(1))), (3, Some(2 * HOUR + 2200 * SECOND)));
        // An answer that lasts longer than what is there.
        exits.hold(&[ip(1)], 86_400, HOUR + 1900 * SECOND);
        assert_eq!(end(&v4, ip(1)), Some(26 * HOUR + 1900 * SECOND));
        assert_eq!((exits.failed, exits.error.as_str()), (0, ""));
    }

    #[test]
    fn entries_that_ended_go_unless_the_program_renewed_them() {
        let (v4, v6) = maps(16);
        let mut exits = Exits::open(v4.open(), v6.open(), 0).unwrap();
        exits.hold(&[ip(1), ip(2)], 60, 0);
        v4.entries.lock().unwrap().insert(key(&ip(2)), (5 * HOUR).to_ne_bytes().to_vec());
        exits.hold(&[ip(3)], 60, 2 * HOUR);
        assert_eq!((end(&v4, ip(1)), end(&v4, ip(2)), end(&v4, ip(3))), (None, Some(5 * HOUR), Some(3 * HOUR + 60 * SECOND)));
        assert_eq!(exits.held(), 2);
    }

    #[test]
    fn many_ended_entries_go_a_part_at_a_time() {
        let (v4, v6) = maps(32_768);
        let mut exits = Exits::open(v4.open(), v6.open(), 0).unwrap();
        let many: Vec<IpAddr> = (0..2500).map(ip).collect();
        exits.hold(&many, 60, 0);
        for (n, left) in [(5000, 1477), (5001, 454), (5002, 3), (5003, 4)] {
            exits.hold(&[ip(n)], 60, 2 * HOUR);
            assert_eq!(exits.held(), left);
        }
    }

    #[test]
    fn a_full_map_drops_what_ends_first() {
        let (v4, v6) = maps(16);
        let mut exits = Exits::open(v4.open(), v6.open(), 0).unwrap();
        for n in 0..16 {
            exits.hold(&[ip(n)], 60 + n, 0);
        }
        // The first is in use, so the next two go.
        v4.entries.lock().unwrap().insert(key(&ip(0)), (9 * HOUR).to_ne_bytes().to_vec());
        exits.hold(&[ip(100)], 60, 1);
        assert_eq!((exits.held(), exits.failed), (15, 0));
        assert_eq!((end(&v4, ip(0)).is_some(), end(&v4, ip(1)), end(&v4, ip(2)), end(&v4, ip(3)).is_some(), end(&v4, ip(100)).is_some()), (true, None, None, true, true));
    }

    #[test]
    fn what_is_in_the_maps_is_taken_over() {
        let (v4, v6) = maps(16);
        Exits::open(v4.open(), v6.open(), 0).unwrap().hold(&[ip(1)], 60, 0);
        let mut again = Exits::open(v4.open(), v6.open(), SECOND).unwrap();
        assert_eq!(again.held(), 1);
        again.hold(&[ip(1)], 60, SECOND);
        assert_eq!(again.written, 0);
        assert!(Exits::open(v6.open(), v4.open(), 0).is_err());
    }
}
