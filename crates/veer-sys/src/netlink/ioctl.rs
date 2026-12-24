//! The ioctls github.com/vishvananda/netlink v1.3.1 uses beside netlink:
//! TUNSETIFF/TUNSETOWNER/TUNSETGROUP/TUNSETPERSIST for tuntap links
//! (link_linux.go `linkModify`) and SIOCETHTOOL for `VethPeerIndex`
//! (ioctl_linux.go). Linux only.

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

use anyhow::{anyhow, Result};

use super::Errno;

const TUNSETIFF: libc::c_ulong = 0x4004_54ca;
const TUNSETPERSIST: libc::c_ulong = 0x4004_54cb;
const TUNSETOWNER: libc::c_ulong = 0x4004_54cc;
const TUNSETGROUP: libc::c_ulong = 0x4004_54ce;
const SIOCETHTOOL: libc::c_ulong = 0x8946;
const ETHTOOL_GSSET_INFO: u32 = 0x37;
const ETHTOOL_GSTATS: u32 = 0x1d;
const ETH_SS_STATS: u32 = 1;
const ETHTOOL_GSTRINGS: u32 = 0x1b;
const ETHTOOL_GFEATURES: u32 = 0x3a;
const ETH_SS_FEATURES: u32 = 4;
const IFNAMSIZ: usize = 16;

#[repr(C)]
struct IfReqFlags {
    name: [u8; IFNAMSIZ],
    flags: u16,
    _pad: [u8; 22],
}

#[repr(C)]
struct IfReqData {
    name: [u8; IFNAMSIZ],
    data: *mut libc::c_void,
    _pad: [u8; 16],
}

fn last_errno() -> i32 {
    io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO)
}

/// One queue of a tuntap link: opens /dev/net/tun and runs TUNSETIFF,
/// TUNSETOWNER and TUNSETGROUP, keeping the fd in `fds`. Returns the name
/// the kernel gave the link. Errors read like Go's.
pub(super) fn tun_set_iff(name: &str, flags: u16, owner: u32, group: u32, queue: i32, fds: &mut Vec<OwnedFd>) -> Result<String> {
    let path = c"/dev/net/tun";
    // SAFETY: open(2) on a constant path; the result is checked.
    let raw = unsafe { libc::open(path.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
    if raw < 0 {
        return Err(anyhow::Error::new(Errno(last_errno())));
    }
    // SAFETY: raw is a fresh descriptor we own.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    let mut req = IfReqFlags { name: [0; IFNAMSIZ], flags, _pad: [0; 22] };
    let n = name.len().min(IFNAMSIZ - 1);
    req.name[..n].copy_from_slice(&name.as_bytes()[..n]);
    // SAFETY: TUNSETIFF reads and writes an ifreq.
    if unsafe { libc::ioctl(fd.as_raw_fd(), TUNSETIFF as _, &mut req as *mut IfReqFlags) } < 0 {
        return Err(anyhow!("Tuntap IOCTL TUNSETIFF failed [{queue}], errno {}", Errno(last_errno())));
    }
    // SAFETY: TUNSETOWNER takes the uid by value.
    if unsafe { libc::ioctl(fd.as_raw_fd(), TUNSETOWNER as _, owner as libc::c_ulong) } < 0 {
        return Err(anyhow!("Tuntap IOCTL TUNSETOWNER failed [{queue}], errno {}", Errno(last_errno())));
    }
    // SAFETY: TUNSETGROUP takes the gid by value.
    if unsafe { libc::ioctl(fd.as_raw_fd(), TUNSETGROUP as _, group as libc::c_ulong) } < 0 {
        return Err(anyhow!("Tuntap IOCTL TUNSETGROUP failed [{queue}], errno {}", Errno(last_errno())));
    }
    let end = req.name.iter().position(|&b| b == 0).unwrap_or(IFNAMSIZ);
    let actual = String::from_utf8_lossy(&req.name[..end]).into_owned();
    fds.push(fd);
    Ok(actual)
}

/// TUNSETPERSIST on a queue fd; the errno on failure.
pub(super) fn tun_set_persist(fd: &OwnedFd, on: bool) -> std::result::Result<(), i32> {
    // SAFETY: TUNSETPERSIST takes its flag by value.
    if unsafe { libc::ioctl(fd.as_raw_fd(), TUNSETPERSIST as _, on as libc::c_ulong) } < 0 {
        return Err(last_errno());
    }
    Ok(())
}

/// Go `VethPeerIndex`: ETHTOOL_GSSET_INFO for the number of statistics,
/// then ETHTOOL_GSTATS, whose first value the veth driver fills with the
/// peer's ifindex.
pub(super) fn veth_peer_index(name: &str) -> Result<i32> {
    // SAFETY: socket(2) with constant arguments; the result is checked.
    let raw = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if raw < 0 {
        return Err(anyhow::Error::new(Errno(last_errno())));
    }
    // SAFETY: raw is a fresh descriptor we own.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    // struct ethtool_sset_info: cmd, reserved, sset_mask (u64), data[1].
    let mut sset = [0u32; 6];
    sset[0] = ETHTOOL_GSSET_INFO;
    let mask: u64 = 1 << ETH_SS_STATS;
    sset[2] = mask as u32;
    sset[3] = (mask >> 32) as u32;
    if cfg!(target_endian = "big") {
        sset[2] = (mask >> 32) as u32;
        sset[3] = mask as u32;
    }
    let mut ifreq = IfReqData { name: [0; IFNAMSIZ], data: sset.as_mut_ptr() as *mut libc::c_void, _pad: [0; 16] };
    let n = name.len().min(IFNAMSIZ - 1);
    ifreq.name[..n].copy_from_slice(&name.as_bytes()[..n]);
    // SAFETY: SIOCETHTOOL with an ifreq whose data points at sset.
    if unsafe { libc::ioctl(fd.as_raw_fd(), SIOCETHTOOL as _, &mut ifreq as *mut IfReqData) } < 0 {
        return Err(anyhow!("SIOCETHTOOL request for {name:?} failed, errno={}", Errno(last_errno())));
    }
    let n_stats = sset[4] as usize;
    // struct ethtool_stats: cmd, n_stats, then n_stats u64.
    let mut buffer = vec![0u64; 1 + n_stats];
    let header = ETHTOOL_GSTATS as u64 | (n_stats as u64) << 32;
    buffer[0] = if cfg!(target_endian = "big") { (ETHTOOL_GSTATS as u64) << 32 | n_stats as u64 } else { header };
    ifreq.data = buffer.as_mut_ptr() as *mut libc::c_void;
    // SAFETY: SIOCETHTOOL with an ifreq whose data points at a buffer of
    // 8 + 8*n_stats bytes.
    if unsafe { libc::ioctl(fd.as_raw_fd(), SIOCETHTOOL as _, &mut ifreq as *mut IfReqData) } < 0 {
        return Err(anyhow!("SIOCETHTOOL request for {name:?} failed, errno={}", Errno(last_errno())));
    }
    if n_stats == 0 {
        // Go reads Cmd, NStats and Peer from an 8-byte buffer and fails.
        return Err(anyhow!("unexpected EOF"));
    }
    Ok(buffer[1] as i32)
}

/// `struct ethtool_value`.
#[repr(C)]
struct EthtoolValue {
    cmd: u32,
    data: u32,
}

/// One legacy SIOCETHTOOL request that takes a `struct ethtool_value`
/// (ETHTOOL_[GS]{RXCSUM,TXCSUM,SG,TSO,UFO,GSO,GRO,FLAGS} and the like) for
/// interface `name` on `fd`, a socket in the network namespace to ask
/// (AF_INET datagram, as ethtool uses). Returns the value the kernel wrote
/// back, or the errno.
pub fn ethtool_value(fd: std::os::fd::BorrowedFd<'_>, name: &str, cmd: u32, data: u32) -> std::result::Result<u32, i32> {
    if name.is_empty() || name.len() >= IFNAMSIZ || name.as_bytes().contains(&0) {
        return Err(libc::EINVAL);
    }
    let mut value = EthtoolValue { cmd, data };
    let mut req = IfReqData { name: [0; IFNAMSIZ], data: (&mut value as *mut EthtoolValue).cast(), _pad: [0; 16] };
    req.name[..name.len()].copy_from_slice(name.as_bytes());
    // SAFETY: SIOCETHTOOL reads the interface name and the ifr_data pointer
    // from an ifreq (IfReqData is its layout, 40 bytes) and reads and
    // writes the ethtool_value it points to; both live on this stack frame
    // for the whole call, and the commands this is for take exactly an
    // ethtool_value.
    if unsafe { libc::ioctl(fd.as_raw_fd(), SIOCETHTOOL as _, &mut req as *mut IfReqData) } < 0 {
        return Err(last_errno());
    }
    Ok(value.data)
}

/// Whether the checksum offload of interface `name` is the generic one
/// (`tx-checksum-ip-generic` of `ethtool -k`, NETIF_F_HW_CSUM): it finishes
/// the checksum of any packet, from the offsets the kernel gives it. Any
/// other checksum offload covers plain IPv4 or IPv6 packets only, which the
/// card finds itself. `fd` as for [`ethtool_value`]; the errno on failure.
pub fn ethtool_tx_generic(fd: std::os::fd::BorrowedFd<'_>, name: &str) -> std::result::Result<bool, i32> {
    if name.is_empty() || name.len() >= IFNAMSIZ || name.as_bytes().contains(&0) {
        return Err(libc::EINVAL);
    }
    let request = |data: &mut [u32]| {
        let mut req = IfReqData { name: [0; IFNAMSIZ], data: data.as_mut_ptr().cast(), _pad: [0; 16] };
        req.name[..name.len()].copy_from_slice(name.as_bytes());
        // SAFETY: SIOCETHTOOL reads the interface name and the ifr_data
        // pointer from an ifreq (IfReqData is its layout) and reads and
        // writes the request it points to; both live for the whole call, and
        // each caller sizes the buffer for its command.
        if unsafe { libc::ioctl(fd.as_raw_fd(), SIOCETHTOOL as _, &mut req as *mut IfReqData) } < 0 {
            return Err(last_errno());
        }
        Ok(())
    };
    // struct ethtool_sset_info: cmd, reserved, sset_mask (u64), data[1].
    let mut sset = [0u32; 6];
    sset[0] = ETHTOOL_GSSET_INFO;
    sset[if cfg!(target_endian = "big") { 3 } else { 2 }] = 1 << ETH_SS_FEATURES;
    request(&mut sset)?;
    let count = sset[4] as usize;
    // struct ethtool_gstrings: cmd, string_set, len, then len names of 32
    // bytes. The numbers of the features are the kernel's own; the names
    // are its interface.
    let mut names = vec![0u32; 3 + count * 8];
    (names[0], names[1], names[2]) = (ETHTOOL_GSTRINGS, ETH_SS_FEATURES, count as u32);
    request(&mut names)?;
    let names: Vec<u8> = names[3..].iter().flat_map(|word| word.to_ne_bytes()).collect();
    let Some(bit) = names.chunks(32).position(|text| text.starts_with(b"tx-checksum-ip-generic\0")) else {
        return Err(libc::EOPNOTSUPP);
    };
    // struct ethtool_gfeatures: cmd, size, then size blocks of available,
    // requested, active, never_changed.
    let blocks = count.div_ceil(32);
    let mut features = vec![0u32; 2 + blocks * 4];
    (features[0], features[1]) = (ETHTOOL_GFEATURES, blocks as u32);
    request(&mut features)?;
    Ok(features[2 + bit / 32 * 4 + 2] >> (bit % 32) & 1 != 0)
}

/// TUNSETIFF on an open /dev/net/tun descriptor for `name` with `flags`
/// (IFF_TUN or IFF_TAP, IFF_NO_PI, IFF_TUN_EXCL, ...): Go's
/// `unix.IoctlIfreq(fd, unix.TUNSETIFF, ifr)` after `unix.NewIfreq(name)`
/// and `ifr.SetUint16(flags)`. The device lives as long as the descriptor
/// (no TUNSETPERSIST). A name NewIfreq rejects (IFNAMSIZ bytes or more) is
/// EINVAL, as in Go.
pub fn tun_set_iff_fd(fd: std::os::fd::BorrowedFd<'_>, name: &str, flags: u16) -> std::result::Result<(), Errno> {
    if name.len() >= IFNAMSIZ {
        return Err(Errno(libc::EINVAL));
    }
    let mut req = IfReqFlags { name: [0; IFNAMSIZ], flags, _pad: [0; 22] };
    req.name[..name.len()].copy_from_slice(name.as_bytes());
    // SAFETY: TUNSETIFF reads the interface name and flags from an ifreq
    // (IfReqFlags is its layout, 40 bytes) and writes the name the kernel
    // chose back into it; the ifreq lives on this stack frame for the call.
    if unsafe { libc::ioctl(fd.as_raw_fd(), TUNSETIFF as _, &mut req as *mut IfReqFlags) } < 0 {
        return Err(Errno(last_errno()));
    }
    Ok(())
}
