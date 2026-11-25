//! Port of internal/app/kernel_local_nets_linux.go: the egress NAT local
//! inventory in the local address map (local_ipv4s_v4) and the local
//! network LPM trie (local_nets_v4).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr};

use anyhow::{anyhow, Result};
use veer_ebpf::Map;
use veer_gocompat::log;

use crate::kernel_runtime_linux::{sync_kernel_local_ipv4_map, KernelEgressNATLocalInventory};

pub use pending::*;

veer_ebpf::pod! {
    /// Go `kernelLocalNetKeyV4` (struct local_net_key_v4, the key of an LPM
    /// trie): the prefix length, then the address in network byte order.
    #[derive(Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
    pub struct KernelLocalNetKeyV4 {
        pub prefix_len: u32,
        pub addr: [u8; 4],
    }
}

/// Go `netip.Prefix` as the local network inventory holds it: an address
/// and a prefix length (not necessarily masked).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KernelLocalNetPrefix {
    pub addr: IpAddr,
    pub bits: u8,
}

impl KernelLocalNetPrefix {
    pub fn new(addr: IpAddr, bits: u8) -> KernelLocalNetPrefix {
        KernelLocalNetPrefix { addr, bits }
    }

    /// Go `netip.ParsePrefix`.
    pub fn parse(text: &str) -> Result<KernelLocalNetPrefix> {
        let (addr, bits) = text.split_once('/').ok_or_else(|| anyhow!("netip.ParsePrefix({text:?}): no '/'"))?;
        let addr: IpAddr = addr.parse().map_err(|_| anyhow!("netip.ParsePrefix({text:?}): bad address"))?;
        let bits: u8 = bits.parse().map_err(|_| anyhow!("netip.ParsePrefix({text:?}): bad bits"))?;
        let max = if addr.is_ipv4() { 32 } else { 128 };
        if bits > max {
            return Err(anyhow!("netip.ParsePrefix({text:?}): prefix length out of range"));
        }
        Ok(KernelLocalNetPrefix { addr, bits })
    }

    /// Go `prefix.Masked().Addr().As4()` of an IPv4 prefix.
    pub fn masked_v4(&self) -> Option<[u8; 4]> {
        let IpAddr::V4(addr) = self.addr else { return None };
        let mask = if self.bits == 0 { 0 } else { u32::MAX << (32 - self.bits.min(32) as u32) };
        Some((u32::from(addr) & mask).to_be_bytes())
    }
}

impl fmt::Display for KernelLocalNetPrefix {
    /// Go `netip.Prefix.String()`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", veer_sys::goip::ip_string(&self.addr), self.bits)
    }
}

/// Go `syncKernelEgressNATLocalMaps`: writes the egress NAT local inventory
/// to the address and network maps of a program. Only the address map is
/// required: without the network map egress NAT translates traffic for the
/// host's other networks, as before it knew them, so a network map it
/// cannot write is emptied and logged instead of failing the rules.
pub fn sync_kernel_egress_nat_local_maps(addrs: Option<&Map>, nets: Option<&Map>, inv: &KernelEgressNATLocalInventory) -> Result<()> {
    let (inv_addrs, inv_networks) = kernel_egress_nat_local_inventory_parts(inv);
    sync_kernel_local_ipv4_map(addrs, Some(&inv_addrs))?;
    let Some(nets) = nets else { return Ok(()) };
    if let Err(err) = sync_kernel_local_net_map(Some(nets), Some(&inv_networks)) {
        log::printf!("kernel dataplane: sync local network map failed, egress NAT translates traffic for local networks: {err:#}");
        if let Err(clear_err) = sync_kernel_local_net_map(Some(nets), None) {
            log::printf!("kernel dataplane: clear local network map failed: {clear_err:#}");
        }
    }
    Ok(())
}

/// Go `syncKernelLocalNetMap`: makes the map hold `desired` (prefix ->
/// routed around the NAT). Networks that keep the NAT go in before the
/// networks routed around it and leave after them, so no step lets traffic
/// for an uplink network out untranslated.
pub fn sync_kernel_local_net_map(m: Option<&Map>, desired: Option<&BTreeMap<KernelLocalNetPrefix, bool>>) -> Result<()> {
    let Some(m) = m else { return Err(anyhow!("kernel local network map is nil")) };
    let mut want: BTreeMap<KernelLocalNetKeyV4, u8> = BTreeMap::new();
    for (prefix, routed) in desired.into_iter().flatten() {
        let Some(addr) = prefix.masked_v4() else { continue };
        want.insert(KernelLocalNetKeyV4 { prefix_len: prefix.bits as u32, addr }, *routed as u8);
    }

    let mut existing: BTreeMap<KernelLocalNetKeyV4, u8> = BTreeMap::new();
    let mut iter = m.iterate();
    while let Some((key, value)) = iter.next::<KernelLocalNetKeyV4, u8>() {
        existing.insert(key, value);
    }
    if let Some(err) = iter.into_err() {
        return Err(anyhow::Error::from(err).context("iterate kernel local network map"));
    }

    for pass in [0u8, 1] {
        for (key, value) in &want {
            if *value != pass || existing.get(key) == Some(value) {
                continue;
            }
            m.put(key, value)
                .map_err(|err| anyhow::Error::from(err).context(format!("update local network {}", format_kernel_local_net_key_v4(key))))?;
        }
    }
    let stale: BTreeSet<&KernelLocalNetKeyV4> = existing.keys().filter(|key| !want.contains_key(key)).collect();
    for pass in [1u8, 0] {
        for key in &stale {
            if existing[*key] != pass {
                continue;
            }
            match m.delete(*key) {
                Ok(()) => {}
                Err(err) if err.is_key_not_exist() => {}
                Err(err) => {
                    return Err(anyhow::Error::from(err).context(format!("delete stale local network {}", format_kernel_local_net_key_v4(key))))
                }
            }
        }
    }
    Ok(())
}

/// Go `formatKernelLocalNetKeyV4`.
pub fn format_kernel_local_net_key_v4(key: &KernelLocalNetKeyV4) -> String {
    format!("{}/{}", Ipv4Addr::from(key.addr), key.prefix_len)
}

/// Items of other groups' files this module uses.
#[allow(unused_variables)]
pub mod pending {
    use std::collections::BTreeMap;

    use super::KernelLocalNetPrefix;
    use crate::kernel_runtime_linux::KernelEgressNATLocalInventory;

    /// RIIR-NEEDS(3b-7): egress_nat.go `kernelEgressNATLocalInventory.Addrs`
    /// (`map[uint32]uint8`, host-order addresses) and `.Networks`
    /// (`map[netip.Prefix]bool`); the placeholder has no fields yet. 3b-7
    /// gives the type those fields (the networks keyed by
    /// [`KernelLocalNetPrefix`]) and replaces this with them.
    pub fn kernel_egress_nat_local_inventory_parts(
        inv: &KernelEgressNATLocalInventory,
    ) -> (BTreeMap<u32, u8>, BTreeMap<KernelLocalNetPrefix, bool>) {
        todo!("RIIR-NEEDS(3b-7): KernelEgressNATLocalInventory addrs/networks")
    }
}

#[cfg(test)]
mod tests {
    //! kernel_local_nets_linux_test.go.
    use super::*;

    #[test]
    fn prefixes_mask_and_print_like_netip() {
        let prefix = KernelLocalNetPrefix::parse("10.20.3.4/16").unwrap();
        assert_eq!(prefix.masked_v4(), Some([10, 20, 0, 0]));
        assert_eq!(prefix.to_string(), "10.20.3.4/16");
        assert_eq!(KernelLocalNetPrefix::parse("0.0.0.0/0").unwrap().masked_v4(), Some([0, 0, 0, 0]));
        assert_eq!(KernelLocalNetPrefix::parse("2001:db8::/32").unwrap().masked_v4(), None);
        assert_eq!(format_kernel_local_net_key_v4(&KernelLocalNetKeyV4 { prefix_len: 24, addr: [192, 168, 101, 0] }), "192.168.101.0/24");
        assert_eq!(std::mem::size_of::<KernelLocalNetKeyV4>(), 8);
        assert_eq!(format!("{:#}", sync_kernel_local_net_map(None, None).unwrap_err()), "kernel local network map is nil");
    }

    // TestSyncKernelLocalNetMapMatchesMostSpecificNetwork.
    #[test]
    #[ignore = "needs root"]
    fn root_sync_kernel_local_net_map_matches_most_specific_network() {
        let _ = veer_ebpf::features::remove_memlock();
        let m = Map::new(&veer_ebpf::MapSpec {
            name: "local_nets_test".into(),
            map_type: veer_ebpf::MapType::LPM_TRIE,
            key_size: 8,
            value_size: 1,
            max_entries: 16,
            flags: 1, // BPF_F_NO_PREALLOC
            pinning: veer_ebpf::PinType::NONE,
            contents: None,
            section: veer_ebpf::spec::MapSection::Maps,
        })
        .unwrap();
        let lookup = |addr: &str| -> Option<u8> {
            let addr: Ipv4Addr = addr.parse().unwrap();
            m.lookup::<KernelLocalNetKeyV4, u8>(&KernelLocalNetKeyV4 { prefix_len: 32, addr: addr.octets() }).ok()
        };
        let prefixes = |items: &[(&str, bool)]| -> BTreeMap<KernelLocalNetPrefix, bool> {
            items.iter().map(|(text, routed)| (KernelLocalNetPrefix::parse(text).unwrap(), *routed)).collect()
        };
        sync_kernel_local_net_map(Some(&m), Some(&prefixes(&[("10.0.0.0/8", true), ("10.20.0.0/24", false), ("192.168.101.0/24", true)]))).unwrap();
        for (addr, want) in [("10.9.9.9", 1), ("10.20.0.7", 0), ("192.168.101.20", 1)] {
            assert_eq!(lookup(addr), Some(want), "{addr}");
        }
        assert_eq!(lookup("8.8.8.8"), None);
        sync_kernel_local_net_map(Some(&m), Some(&prefixes(&[("10.0.0.0/8", false), ("172.16.0.0/12", true)]))).unwrap();
        for (addr, want) in [("10.20.0.7", 0), ("10.9.9.9", 0), ("172.20.1.1", 1)] {
            assert_eq!(lookup(addr), Some(want), "after update {addr}");
        }
        assert_eq!(lookup("192.168.101.20"), None, "stale network 192.168.101.0/24 still matches");
        sync_kernel_local_net_map(Some(&m), None).unwrap();
        assert_eq!(lookup("172.20.1.1"), None, "cleared map still matches 172.20.1.1");
    }
}
