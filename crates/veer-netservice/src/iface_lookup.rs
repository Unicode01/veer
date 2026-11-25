//! Port of internal/netservice/iface_lookup_linux.go.
//!
//! The DHCP and router advertisement servers check, on every poll timeout
//! and after every batch of frames, that each socket's interface is still
//! the one it was opened on. Two ioctls answer that without dumping every
//! link.

use crate::types::NetInterface;

/// Go `interfaceByName`: the index and, for an ethernet interface, the
/// hardware address (empty when all zeros, as `net.InterfaceByName` reports
/// it).
pub(crate) fn interface_by_name(name: &str) -> anyhow::Result<NetInterface> {
    crate::sys::interface_by_name_ioctl(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The ioctl lookup returns what rtnetlink (Go's `net.Interfaces`)
    /// returns for every interface the namespace has: the index, and the
    /// ethernet address or none.
    #[test]
    fn interface_by_name_matches_rtnetlink() {
        let links = veer_sys::nlretry::link_list().expect("link list");
        for link in links {
            let want = crate::packet::net_interface_of(&link);
            let got = interface_by_name(&want.name).unwrap_or_else(|err| panic!("{}: {err:#}", want.name));
            assert_eq!((got.index, got.name.as_str()), (want.index, want.name.as_str()));
            if want.hardware_addr.len() > 6 {
                continue; // not ethernet; the servers never look these up
            }
            assert_eq!(got.hardware_addr, want.hardware_addr, "{}", want.name);
        }
        assert!(interface_by_name("veer-no-such0").is_err(), "a missing interface was found");
        let err = interface_by_name("veer-no-such0").unwrap_err();
        assert_eq!(format!("{err:#}"), "no such network interface: veer-no-such0");
    }
}
