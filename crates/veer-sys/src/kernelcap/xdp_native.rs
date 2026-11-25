//! Port of internal/kernelcap/xdp_native.go and xdp_native_{linux,other}.go:
//! what each device's driver reports about running XDP programs itself
//! (driver mode), read from the kernel's netdev generic netlink family
//! (Linux 6.3+). Reading only: attaching a program in driver mode to find
//! out makes many drivers rebuild their rings, and the link drops for a
//! moment.

// The helpers serve the Linux inventory (and the portable tests).
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use veer_gocompat::json::GoSlice;

use super::{XDPNativeDevice, XDPNativeReport};

/// The netdev_xdp_act bits of include/uapi/linux/netdev.h, in bit order.
const XDP_NATIVE_FEATURE_NAMES: [&str; 7] = ["basic", "redirect", "ndo-xmit", "xsk-zerocopy", "hw-offload", "rx-sg", "ndo-xmit-sg"];

const XDP_FEATURE_BASIC: u64 = 1 << 0;
const XDP_FEATURE_NDO_XMIT: u64 = 1 << 2;

/// Go `xdpNativeDeviceFromFeatures`: `native` is NETDEV_XDP_ACT_BASIC,
/// `redirect_target` NETDEV_XDP_ACT_NDO_XMIT (Intel's igb, ixgbe and i40e
/// report it only while a program is attached); bits the kernel may add
/// later are left out of the names.
pub(crate) fn xdp_native_device_from_features(name: &str, index: i64, kind: &str, features: u64) -> XDPNativeDevice {
    let names: Vec<String> = XDP_NATIVE_FEATURE_NAMES.iter().enumerate().filter(|(bit, _)| features & (1 << bit) != 0).map(|(_, n)| n.to_string()).collect();
    XDPNativeDevice {
        name: name.to_string(),
        index,
        r#type: kind.to_string(),
        native: features & XDP_FEATURE_BASIC != 0,
        redirect_target: features & XDP_FEATURE_NDO_XMIT != 0,
        features: if names.is_empty() { GoSlice(None) } else { GoSlice(Some(names)) },
    }
}

/// Go `sortXDPNativeDevices`: physical devices first (the ones a reader
/// looks for among bridges, taps and veths), then by name.
pub(crate) fn sort_xdp_native_devices(devices: &mut [XDPNativeDevice]) {
    devices.sort_by(|a, b| (b.r#type == "device").cmp(&(a.r#type == "device")).then_with(|| a.name.cmp(&b.name)));
}

/// Go `DetectXDPNativeDevices` off Linux.
#[cfg(not(target_os = "linux"))]
pub fn detect_xdp_native_devices() -> XDPNativeReport {
    XDPNativeReport { available: false, reason: "XDP requires Linux".to_string(), devices: GoSlice(None) }
}

#[cfg(target_os = "linux")]
pub use linux::*;

#[cfg(target_os = "linux")]
mod linux {
    use std::collections::HashMap;
    use std::time::Duration;

    use anyhow::{anyhow, Result};
    use veer_gocompat::json::GoSlice;

    use super::*;
    use crate::netlink::{self, genl, nl, socket::NetlinkSocket, DumpInterrupted, Errno};
    use crate::nlretry;

    const NETDEV_FAMILY_NAME: &str = "netdev";
    const NETDEV_FAMILY_VERSION: u8 = 1;
    pub(crate) const NETDEV_CMD_DEV_GET: u8 = 1;
    const NETDEV_ATTR_DEV_IFINDEX: u16 = 1;
    const NETDEV_ATTR_DEV_XDP_FEATURES: u16 = 3;

    /// Bounds each wait for the next part of the reply.
    const NETDEV_DUMP_TIMEOUT: Duration = Duration::from_secs(2);

    fn unavailable_report(reason: String) -> XDPNativeReport {
        XDPNativeReport { available: false, reason, devices: GoSlice(None) }
    }

    /// Go `DetectXDPNativeDevices`: each device's XDP features, loopback
    /// left out. Blocking (netlink dumps).
    pub fn detect_xdp_native_devices() -> XDPNativeReport {
        let family = match netlink::genl_family_get(NETDEV_FAMILY_NAME) {
            Ok(family) => family,
            Err(err) if netlink::errno_is(&err, libc::ENOENT) => {
                return unavailable_report("the kernel reports no per-device XDP features (needs Linux 6.3 or later)".to_string());
            }
            Err(err) => return unavailable_report(format!("netdev netlink family lookup: {err:#}")),
        };
        let features = match nlretry::do_retry(|| dump_netdev_xdp_features(family.id)) {
            Ok(features) => features,
            Err(err) => return unavailable_report(format!("netdev XDP feature dump: {err:#}")),
        };
        let links = match nlretry::link_list() {
            Ok(links) => links,
            Err(err) => return unavailable_report(format!("link list: {err:#}")),
        };
        let mut devices = Vec::with_capacity(links.len());
        for link in &links {
            if link.attrs.flags & netlink::link::FLAG_LOOPBACK != 0 {
                continue;
            }
            // A link created between the two dumps has no features yet.
            let Some(&flags) = features.get(&link.attrs.index) else {
                continue;
            };
            devices.push(xdp_native_device_from_features(&link.attrs.name, link.attrs.index as i64, &link.link_type(), flags));
        }
        sort_xdp_native_devices(&mut devices);
        XDPNativeReport { available: true, reason: String::new(), devices: if devices.is_empty() { GoSlice(None) } else { GoSlice(Some(devices)) } }
    }

    /// The NETDEV_CMD_DEV_GET dump request: the genl header with its
    /// reserved field zero (the netdev family answers a non-zero one with
    /// EINVAL; Go's nl.Genlmsg sent garbage there).
    pub(crate) fn netdev_dev_get_dump_request(family_id: u16) -> nl::NetlinkRequest {
        genl::genl_request(family_id, nl::NLM_F_DUMP, NETDEV_CMD_DEV_GET, NETDEV_FAMILY_VERSION)
    }

    /// Go `dumpNetdevXDPFeatures`: reads the reply up to NLMSG_DONE itself,
    /// as the netdev family sends dump parts without NLM_F_MULTI on some
    /// kernels (6.12 does) and a reader that stops at the first part sees
    /// loopback alone.
    fn dump_netdev_xdp_features(family_id: u16) -> Result<HashMap<i32, u64>> {
        let sock = NetlinkSocket::new(nl::NETLINK_GENERIC)?;
        sock.set_receive_timeout(NETDEV_DUMP_TIMEOUT)?;
        let pid = sock.pid()?;
        let req = netdev_dev_get_dump_request(family_id);
        sock.send(&req).map_err(|err| anyhow!("send: {err:#}"))?;
        let mut msgs: Vec<Vec<u8>> = Vec::new();
        let mut interrupted = false;
        loop {
            let (replies, _) = sock.receive().map_err(|err| anyhow!("receive: {err:#}"))?;
            for m in replies {
                if m.header.seq != req.seq || m.header.pid != pid {
                    continue;
                }
                if m.header.flags & nl::NLM_F_DUMP_INTR != 0 {
                    interrupted = true;
                }
                if m.header.ty == nl::NLMSG_DONE || m.header.ty == nl::NLMSG_ERROR {
                    if m.data.len() >= 4 {
                        let errno = nl::message_errno(&m.data);
                        if errno != 0 {
                            return Err(anyhow!("kernel: {}", Errno(-errno)));
                        }
                    }
                    if interrupted {
                        return Err(anyhow::Error::new(DumpInterrupted));
                    }
                    return parse_netdev_xdp_features(&msgs);
                }
                msgs.push(m.data);
            }
        }
    }

    /// Go `parseNetdevXDPFeatures`: ifindex to the netdev_xdp_act bits of
    /// each NETDEV_CMD_DEV_GET reply.
    pub(crate) fn parse_netdev_xdp_features(msgs: &[Vec<u8>]) -> Result<HashMap<i32, u64>> {
        let mut out = HashMap::with_capacity(msgs.len());
        for msg in msgs {
            if msg.len() < nl::SIZEOF_GENLMSG {
                return Err(anyhow!("netdev reply of {} bytes is shorter than its header", msg.len()));
            }
            let attrs = nl::parse_route_attr(&msg[nl::SIZEOF_GENLMSG..]).map_err(|_| anyhow!("netdev reply attributes: {}", Errno(libc::EINVAL)))?;
            let (mut index, mut features) = (0i32, 0u64);
            for attr in attrs {
                match attr.ty & nl::NLA_TYPE_MASK {
                    NETDEV_ATTR_DEV_IFINDEX if attr.value.len() >= 4 => index = nl::native_u32(&attr.value) as i32,
                    NETDEV_ATTR_DEV_XDP_FEATURES if attr.value.len() >= 8 => features = nl::native_u64(&attr.value),
                    _ => {}
                }
            }
            if index > 0 {
                out.insert(index, features);
            }
        }
        Ok(out)
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn netdev_dev_get_dump_request_keeps_the_reserved_field_zero() {
            for _ in 0..1000 {
                let mut req = netdev_dev_get_dump_request(20);
                req.seq = 0;
                let msg = req.serialize();
                assert_eq!(msg.len(), 20, "a 16-byte header and a 4-byte genl header");
                assert_eq!(&msg[16..], &[NETDEV_CMD_DEV_GET, NETDEV_FAMILY_VERSION, 0, 0]);
            }
        }

        fn reply(attrs: &[nl::RtAttr]) -> Vec<u8> {
            let mut msg = vec![NETDEV_CMD_DEV_GET, NETDEV_FAMILY_VERSION, 0, 0];
            for attr in attrs {
                msg.extend(attr.serialize());
            }
            msg
        }

        #[test]
        fn parse_netdev_xdp_features_reads_each_device() {
            let msgs = vec![
                reply(&[
                    nl::RtAttr::new(NETDEV_ATTR_DEV_IFINDEX, nl::put_u32(2)),
                    nl::RtAttr::new(2, Vec::new()), // NETDEV_A_DEV_PAD
                    nl::RtAttr::new(NETDEV_ATTR_DEV_XDP_FEATURES, nl::put_u64(0xb)),
                    nl::RtAttr::new(4, nl::put_u32(1)), // NETDEV_A_DEV_XDP_ZC_MAX_SEGS
                ]),
                reply(&[nl::RtAttr::new(NETDEV_ATTR_DEV_IFINDEX, nl::put_u32(7))]),
                reply(&[nl::RtAttr::new(NETDEV_ATTR_DEV_XDP_FEATURES, nl::put_u64(0x7))]),
            ];
            let got = parse_netdev_xdp_features(&msgs).unwrap();
            assert_eq!(got.len(), 2);
            assert_eq!((got[&2], got[&7]), (0xb, 0));
            assert!(parse_netdev_xdp_features(&[vec![1]]).is_err(), "a reply shorter than the genl header must fail");
        }

        /// Runs against this host's kernel; it only checks the report holds
        /// together, since devices differ per host.
        #[test]
        #[ignore = "reads the host's netdev family; run on the test box"]
        fn detect_xdp_native_devices_reads_the_host() {
            let report = detect_xdp_native_devices();
            if !report.available {
                assert!(!report.reason.is_empty(), "an unavailable report must say why");
                eprintln!("no per-device XDP features here: {}", report.reason);
                return;
            }
            // The netdev family on 6.12 marks dump replies as single
            // messages; a reader that stops at the first one sees loopback
            // alone.
            let links = netlink::link_list().unwrap();
            let others = links.iter().filter(|l| l.attrs.flags & netlink::link::FLAG_LOOPBACK == 0).count();
            let devices = report.devices.0.unwrap_or_default();
            assert_eq!(devices.len(), others, "report lists {} devices, the host has {others} besides loopback", devices.len());
            for device in &devices {
                assert!(!device.name.is_empty() && device.index > 0, "device {device:?} lacks a name or index");
                assert_ne!(device.name, "lo", "loopback must be left out");
                println!("{} ({}): native={} redirect_target={} {:?}", device.name, device.r#type, device.native, device.redirect_target, device.features.0);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn device(name: &str, kind: &str, native: bool, redirect: bool, features: &[&str]) -> XDPNativeDevice {
        XDPNativeDevice {
            name: name.into(),
            index: 2,
            r#type: kind.into(),
            native,
            redirect_target: redirect,
            features: if features.is_empty() { GoSlice(None) } else { GoSlice(Some(features.iter().map(|s| s.to_string()).collect())) },
        }
    }

    fn same(a: &XDPNativeDevice, b: &XDPNativeDevice) -> bool {
        a.name == b.name && a.index == b.index && a.r#type == b.r#type && a.native == b.native && a.redirect_target == b.redirect_target && a.features.0 == b.features.0
    }

    #[test]
    fn xdp_native_device_from_features_names_every_flag() {
        for (name, features, want) in [
            // igb without an XDP program: it reports ndo-xmit only once one
            // is attached.
            ("igb", 0xb, device("igb", "device", true, false, &["basic", "redirect", "xsk-zerocopy"])),
            ("tun", 0x7, device("tun", "device", true, true, &["basic", "redirect", "ndo-xmit"])),
            ("bridge", 0, device("bridge", "device", false, false, &[])),
            // Bits the kernel may add later are left out.
            ("future", 1 << 6 | 1 << 40, device("future", "device", false, false, &["ndo-xmit-sg"])),
        ] {
            let got = xdp_native_device_from_features(name, 2, "device", features);
            assert!(same(&got, &want), "{name}: got {got:?}, want {want:?}");
        }
    }

    #[test]
    fn sort_xdp_native_devices_puts_physical_devices_first() {
        let mut devices: Vec<XDPNativeDevice> = [("vmbr0", "bridge"), ("enp6s0f1", "device"), ("fwpr100p0", "veth"), ("enp6s0f0", "device"), ("tap100i0", "tuntap")]
            .iter()
            .map(|(n, k)| device(n, k, false, false, &[]))
            .collect();
        sort_xdp_native_devices(&mut devices);
        let got: Vec<&str> = devices.iter().map(|d| d.name.as_str()).collect();
        assert_eq!(got, vec!["enp6s0f0", "enp6s0f1", "fwpr100p0", "tap100i0", "vmbr0"]);
    }
}
