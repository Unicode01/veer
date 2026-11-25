//! Port of internal/app/kernel_egress_nat_redirect_linux.go: the MACs an
//! egress NAT rule with `redirect_mode: prepared_l2` sends by, and the
//! Ethernet exits without ARP that send that way by default.

use anyhow::{anyhow, Result};
use veer_gocompat::fmt::quote;
use veer_sys::netlink::{self, link::IFF_NOARP, Link};

use crate::kernel_runtime_linux::is_valid_hardware_addr;
use crate::kernel_runtime_tc_bridge_linux::hardware_addr_to_array;

fn link_hardware_addr(link: &Link) -> &[u8] {
    link.attrs().hardware_addr.as_deref().unwrap_or(&[])
}

/// Go `resolveKernelEgressNATPreparedL2Redirect`: the source and
/// destination MACs of frames sent out of a veth (its own and its peer's),
/// or of a dummy or veerwan boundary a plugin consumes on TC egress (its
/// own, twice).
pub fn resolve_kernel_egress_nat_prepared_l2_redirect(out_link: &Link) -> Result<([u8; 6], [u8; 6])> {
    let attrs = out_link.attrs();
    let link_type = out_link.link_type();
    let kind = link_type.trim().to_lowercase();
    if kind != "veth" && kind != "dummy" && kind != "veerwan" {
        return Err(anyhow!("prepared_l2 redirect requires a veth, dummy or veerwan outbound interface, got {}", quote(&link_type)));
    }
    let hw = link_hardware_addr(out_link);
    if !is_valid_hardware_addr(hw) {
        return Err(anyhow!("outbound interface {} has no usable MAC", quote(&attrs.name)));
    }
    // A protocol plugin consumes a single boundary on TC egress. Its
    // synthetic Ethernet destination belongs to that boundary itself.
    if kind == "dummy" || kind == "veerwan" {
        let mac = hardware_addr_to_array(hw);
        return Ok((mac, mac));
    }
    let peer_index = read_linux_interface_peer_index(&attrs.name, attrs.index as i64)?;
    let peer = netlink::link_by_index(peer_index as i32)
        .map_err(|err| err.context(format!("resolve veth peer ifindex {peer_index} for {}", quote(&attrs.name))))?;
    let peer_hw = link_hardware_addr(&peer);
    if !is_valid_hardware_addr(peer_hw) {
        return Err(anyhow!("veth peer ifindex {peer_index} for {} has no usable MAC", quote(&attrs.name)));
    }
    Ok((hardware_addr_to_array(hw), hardware_addr_to_array(peer_hw)))
}

/// Go `kernelEgressNATExitWithoutARP`: the MAC address of an Ethernet
/// egress NAT exit that does not use ARP (a VPN core's veervpn*/veerwg*
/// dummy or ARP-less veth, or a veerwan device). Every frame such a device
/// sends is addressed from and to its own address, so a rule without a
/// redirect_mode sends by this address as prepared_l2, with no lookup.
pub fn kernel_egress_nat_exit_without_arp(out_link: &Link) -> Option<[u8; 6]> {
    let attrs = out_link.attrs();
    let encap = attrs.encap_type.trim().to_lowercase();
    if !encap.is_empty() && encap != "ether" {
        return None;
    }
    let hw = link_hardware_addr(out_link);
    if attrs.raw_flags & IFF_NOARP == 0 || hw.len() != 6 || !is_valid_hardware_addr(hw) {
        return None;
    }
    Some(hardware_addr_to_array(hw))
}

/// Go `readLinuxInterfacePeerIndex`: a veth's peer ifindex from sysfs.
pub fn read_linux_interface_peer_index(name: &str, self_index: i64) -> Result<i64> {
    if name.trim().is_empty() {
        return Err(anyhow!("interface name is empty"));
    }
    let path = std::path::Path::new("/sys/class/net").join(name).join("iflink");
    let path_text = path.to_string_lossy();
    let raw = std::fs::read_to_string(&path)
        .map_err(|err| anyhow!("read peer ifindex for {}: {}", quote(name), crate::goerr::path_error("open", &path_text, &err)))?;
    let peer_index = veer_gocompat::strconv::atoi(raw.trim()).map_err(|err| anyhow::Error::from(err).context(format!("parse peer ifindex for {}", quote(name))))?;
    if peer_index <= 0 || peer_index == self_index {
        return Err(anyhow!("interface {} does not expose a veth peer ifindex", quote(name)));
    }
    Ok(peer_index)
}

#[cfg(test)]
mod tests {
    //! The unit part of kernel_egress_nat_redirect_linux_test.go (the VPN
    //! boundary integration test needs the whole runtime).
    use veer_sys::netlink::{LinkAttrs, LinkKind};

    use super::*;

    const IFF_UP: u32 = 0x1;
    const IFF_POINTOPOINT: u32 = 0x10;

    // TestKernelEgressNATExitWithoutARP.
    #[test]
    #[ignore = "RIIR-NEEDS(3b-4): is_valid_hardware_addr and hardware_addr_to_array are stubs"]
    fn kernel_egress_nat_exit_without_arp_follows_go() {
        let mac = vec![0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let link = |kind: LinkKind, flags: u32, encap: &str, hw: Option<Vec<u8>>| {
            let attrs = LinkAttrs { name: "x".into(), index: 7, raw_flags: flags, encap_type: encap.into(), hardware_addr: hw, ..Default::default() };
            Link::new(attrs, kind)
        };
        for (name, link, want) in [
            ("dummy without ARP", link(LinkKind::Dummy, IFF_UP | IFF_NOARP, "ether", Some(mac.clone())), true),
            ("veerwan without ARP", link(LinkKind::Generic("veerwan".into()), IFF_NOARP, "ether", Some(mac.clone())), true),
            ("veth without ARP", link(LinkKind::Veth(Default::default()), IFF_UP | IFF_NOARP, "", Some(mac.clone())), true),
            ("dummy with ARP", link(LinkKind::Dummy, IFF_UP, "ether", Some(mac.clone())), false),
            ("veth with ARP", link(LinkKind::Veth(Default::default()), IFF_UP, "ether", Some(mac.clone())), false),
            ("without a MAC", link(LinkKind::Dummy, IFF_NOARP, "ether", None), false),
            ("zero MAC", link(LinkKind::Dummy, IFF_NOARP, "ether", Some(vec![0; 6])), false),
            ("tun", link(LinkKind::Tuntap(Default::default()), IFF_NOARP | IFF_POINTOPOINT, "none", None), false),
            ("infiniband", link(LinkKind::Generic("ipoib".into()), IFF_NOARP, "infiniband", Some(vec![0; 20])), false),
        ] {
            let got = kernel_egress_nat_exit_without_arp(&link);
            assert_eq!(got.is_some(), want, "{name}");
            if let Some(got) = got {
                assert_eq!(got.to_vec(), mac, "{name}");
            }
        }
    }

    #[test]
    fn prepared_l2_redirect_needs_a_veth_dummy_or_veerwan() {
        let link = Link::new(LinkAttrs { name: "eth0".into(), ..Default::default() }, LinkKind::Device);
        let err = resolve_kernel_egress_nat_prepared_l2_redirect(&link).unwrap_err();
        assert_eq!(format!("{err:#}"), "prepared_l2 redirect requires a veth, dummy or veerwan outbound interface, got \"device\"");
        assert_eq!(format!("{:#}", read_linux_interface_peer_index(" ", 1).unwrap_err()), "interface name is empty");
    }
}
