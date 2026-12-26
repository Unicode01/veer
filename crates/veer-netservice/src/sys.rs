//! The system calls netservice makes besides netlink: packet sockets
//! (`AF_PACKET` listeners with ALLMULTI/PROMISC membership and a classic BPF
//! filter, and link-layer sends), the ioctl interface lookup of
//! iface_lookup_linux.go, and eventfd/poll for `ServiceWaker`. Linux only.
// RIIR-NEEDS: veer-sys (packet sockets, SIOCGIFINDEX/SIOCGIFHWADDR lookup,
// eventfd, poll). This private module holds all of this crate's unsafe code
// until veer-sys has these calls; move it there.

use crate::types::NetInterface;
use veer_gocompat::fmt::quote;
use veer_sys::netlink::Errno;
use anyhow::anyhow;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::time::Duration;

fn last_errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

fn errno_error() -> anyhow::Error {
    anyhow::Error::new(Errno(last_errno()))
}

/// Go's `htons` (`htonsUnix`).
pub(crate) fn htons(value: u16) -> u16 {
    (value << 8) & 0xff00 | value >> 8
}

// ---------------------------------------------------------------- sockets

fn socket(domain: i32, kind: i32, protocol: i32) -> anyhow::Result<OwnedFd> {
    // SAFETY: socket(2) takes no pointers; a non-negative result is a new
    // descriptor that only this OwnedFd owns.
    let fd = unsafe { libc::socket(domain, kind, protocol) };
    if fd < 0 {
        return Err(errno_error());
    }
    // SAFETY: fd was just returned by socket(2) and is owned by no one else.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn setsockopt<T>(fd: RawFd, level: i32, name: i32, value: &T) -> anyhow::Result<()> {
    // SAFETY: value points to a live T of the given size for the call.
    let rc = unsafe {
        libc::setsockopt(
            fd,
            level,
            name,
            value as *const T as *const libc::c_void,
            std::mem::size_of::<T>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(errno_error());
    }
    Ok(())
}

fn packet_mreq(ifindex: i32, kind: u16) -> libc::packet_mreq {
    libc::packet_mreq { mr_ifindex: ifindex, mr_type: kind, mr_alen: 0, mr_address: [0; 8] }
}

fn sockaddr_ll(ifindex: i32, protocol: u16, dst_mac: Option<&[u8]>) -> libc::sockaddr_ll {
    let mut addr = libc::sockaddr_ll {
        sll_family: libc::AF_PACKET as u16,
        sll_protocol: htons(protocol),
        sll_ifindex: ifindex,
        sll_hatype: 0,
        sll_pkttype: 0,
        sll_halen: 0,
        sll_addr: [0; 8],
    };
    if let Some(mac) = dst_mac {
        addr.sll_halen = 6;
        addr.sll_addr[..6].copy_from_slice(&mac[..6]);
    }
    addr
}

/// `PACKET_IGNORE_OUTGOING` (linux/if_packet.h, Linux 4.20).
const PACKET_IGNORE_OUTGOING: libc::c_int = 23;

/// Go `openPacketListenerSocket` after the interface lookup:
/// `AF_PACKET`/`SOCK_RAW`/`ETH_P_ALL`, `SO_RCVTIMEO`, `PACKET_MR_ALLMULTI`
/// then `PACKET_MR_PROMISC` membership, bound to ifindex, filter attached.
/// Unlike Go's `unix.Socket` the descriptor is close-on-exec.
///
/// Not in Go: the socket hears only what the interface receives. The
/// listeners answer clients, so they have no use for what the interface
/// sends, and an `ETH_P_ALL` socket that does not say so makes the kernel
/// clone every frame the interface transmits to run the filter on it
/// (dev_queue_xmit_nit), forwarded traffic included. On a bridge port it
/// also heard the other ports' broadcasts on their way out and answered
/// them a second time, out of the wrong port.
pub(crate) fn open_packet_listener(
    ifindex: i32,
    timeout: Duration,
    filter: &[crate::packet::SockFilter],
) -> anyhow::Result<OwnedFd> {
    let fd = socket(libc::AF_PACKET, libc::SOCK_RAW | libc::SOCK_CLOEXEC, i32::from(htons(libc::ETH_P_ALL as u16)))?;
    let raw = fd.as_raw_fd();
    let tv = libc::timeval {
        tv_sec: timeout.as_secs() as _,
        tv_usec: timeout.subsec_micros() as _,
    };
    setsockopt(raw, libc::SOL_SOCKET, libc::SO_RCVTIMEO, &tv)?;
    setsockopt(raw, libc::SOL_PACKET, libc::PACKET_ADD_MEMBERSHIP, &packet_mreq(ifindex, libc::PACKET_MR_ALLMULTI as u16))?;
    setsockopt(raw, libc::SOL_PACKET, libc::PACKET_ADD_MEMBERSHIP, &packet_mreq(ifindex, libc::PACKET_MR_PROMISC as u16))?;
    let addr = sockaddr_ll(ifindex, libc::ETH_P_ALL as u16, None);
    // SAFETY: addr is a live sockaddr_ll and the length is its size.
    let rc = unsafe {
        libc::bind(
            raw,
            &addr as *const libc::sockaddr_ll as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(errno_error());
    }
    // Kernels before 4.20 do not have the option; the socket then hears
    // both directions as it always did.
    let _ = setsockopt(raw, libc::SOL_PACKET, PACKET_IGNORE_OUTGOING, &(1 as libc::c_int));
    if !filter.is_empty() {
        let mut insts: Vec<libc::sock_filter> = filter
            .iter()
            .map(|f| libc::sock_filter { code: f.code, jt: f.jt, jf: f.jf, k: f.k })
            .collect();
        let prog = libc::sock_fprog { len: insts.len() as u16, filter: insts.as_mut_ptr() };
        setsockopt(raw, libc::SOL_SOCKET, libc::SO_ATTACH_FILTER, &prog)?;
    }
    Ok(fd)
}

/// Sends frame on a fresh `AF_PACKET`/`SOCK_RAW` socket of the given
/// ethertype to ifindex, link-layer destination dst_mac (6 bytes).
pub(crate) fn send_packet_frame(ether_type: u16, ifindex: i32, dst_mac: &[u8], frame: &[u8]) -> anyhow::Result<()> {
    let fd = socket(libc::AF_PACKET, libc::SOCK_RAW | libc::SOCK_CLOEXEC, i32::from(htons(ether_type)))?;
    let addr = sockaddr_ll(ifindex, ether_type, Some(dst_mac));
    // SAFETY: frame and addr are live for the call; the lengths are theirs.
    let rc = unsafe {
        libc::sendto(
            fd.as_raw_fd(),
            frame.as_ptr() as *const libc::c_void,
            frame.len(),
            0,
            &addr as *const libc::sockaddr_ll as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        return Err(errno_error());
    }
    Ok(())
}

/// The frames a server looks at before it turns to its other sockets and to
/// whether it is to stop. The poll reports what is left again.
pub(crate) const READ_ATTEMPTS: usize = 32;

/// `recvfrom(fd, buf, MSG_DONTWAIT)`.
pub(crate) fn recv_dontwait(fd: RawFd, buf: &mut [u8]) -> anyhow::Result<usize> {
    // SAFETY: buf is a live, writable buffer of buf.len() bytes; the source
    // address is not requested.
    let n = unsafe {
        libc::recvfrom(
            fd,
            buf.as_mut_ptr() as *mut libc::c_void,
            buf.len(),
            libc::MSG_DONTWAIT,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    if n < 0 {
        return Err(errno_error());
    }
    Ok(n as usize)
}

// ---------------------------------------------------------------- eventfd and poll

pub(crate) fn eventfd() -> Option<OwnedFd> {
    // SAFETY: eventfd(2) takes no pointers.
    let fd = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK) };
    if fd < 0 {
        return None;
    }
    // SAFETY: fd was just returned by eventfd(2) and is owned by no one else.
    Some(unsafe { OwnedFd::from_raw_fd(fd) })
}

pub(crate) fn eventfd_signal(fd: RawFd) {
    let one: u64 = 1;
    // SAFETY: writes 8 bytes from a live u64.
    let _ = unsafe { libc::write(fd, &one as *const u64 as *const libc::c_void, 8) };
}

/// `poll(2)` over (fd, events) pairs; fills revents. Errors carry the errno.
pub(crate) fn poll(fds: &mut [libc::pollfd], timeout_ms: i32) -> anyhow::Result<i32> {
    // SAFETY: fds is a live, writable slice of pollfd of the given length.
    let rc = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, timeout_ms) };
    if rc < 0 {
        return Err(errno_error());
    }
    Ok(rc)
}

// ---------------------------------------------------------------- ioctl lookup

#[repr(C)]
struct IfreqIndex {
    name: [u8; libc::IFNAMSIZ],
    index: i32,
    _pad: [u8; 20],
}

#[repr(C)]
struct IfreqHwAddr {
    name: [u8; libc::IFNAMSIZ],
    family: u16,
    data: [u8; 14],
    _pad: [u8; 8],
}

/// Go `interfaceByName` (iface_lookup_linux.go): the index and, for an
/// ethernet interface, the hardware address (empty when all zeros), from two
/// ioctls.
pub(crate) fn interface_by_name_ioctl(name: &str) -> anyhow::Result<NetInterface> {
    if name.is_empty() || name.len() >= libc::IFNAMSIZ {
        return Err(anyhow!("invalid interface name {}", quote(name)));
    }
    let fd = socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0)
        .map_err(|err| anyhow!("interface {name}: {err:#}"))?;

    let mut index = IfreqIndex { name: [0; libc::IFNAMSIZ], index: 0, _pad: [0; 20] };
    index.name[..name.len()].copy_from_slice(name.as_bytes());
    // SAFETY: SIOCGIFINDEX reads the name from and writes the index into a
    // live struct ifreq-sized buffer.
    let rc = unsafe { libc::ioctl(fd.as_raw_fd(), libc::SIOCGIFINDEX as _, &mut index as *mut IfreqIndex) };
    if rc != 0 {
        let errno = last_errno();
        if errno == libc::ENODEV {
            return Err(anyhow!("no such network interface: {name}"));
        }
        return Err(anyhow::Error::new(Errno(errno)).context(format!("interface {name}")));
    }
    let mut iface = NetInterface { index: index.index, name: name.to_string(), ..Default::default() };

    let mut hw = IfreqHwAddr { name: [0; libc::IFNAMSIZ], family: 0, data: [0; 14], _pad: [0; 8] };
    hw.name[..name.len()].copy_from_slice(name.as_bytes());
    // SAFETY: SIOCGIFHWADDR reads the name from and writes a sockaddr into a
    // live struct ifreq-sized buffer.
    let rc = unsafe { libc::ioctl(fd.as_raw_fd(), libc::SIOCGIFHWADDR as _, &mut hw as *mut IfreqHwAddr) };
    if rc != 0 {
        return Err(anyhow::Error::new(Errno(last_errno())).context(format!("interface {name} hardware address")));
    }
    if hw.family == libc::ARPHRD_ETHER {
        let mac = &hw.data[..6];
        if mac.iter().any(|b| *b != 0) {
            iface.hardware_addr = mac.to_vec();
        }
    }
    Ok(iface)
}

