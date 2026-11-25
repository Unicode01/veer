//! The system calls netservice makes: packet sockets, the ioctl interface
//! lookup, eventfd/poll, and the rtnetlink link, address and neighbour reads
//! (Go's `net.InterfaceByName`/`InterfaceByIndex`/`Interface.Addrs` and
//! vishvananda's `LinkList`/`LinkByName`/`NeighList` behind `nlretry`).
// RIIR-NEEDS: veer-sys (netlink link/addr/neigh reads with the nlretry
// DUMP_INTR retry, netinfo::LoadInterfaceInfos, packet socket and eventfd
// helpers). This private module holds all of this crate's unsafe code until
// veer-sys has the same calls; move it there.

use crate::gocompat::{go_quote, GoErrno};
use crate::types::{InterfaceInfo, NetInterface};
use anyhow::anyhow;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::time::Duration;

fn last_errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

fn errno_error() -> anyhow::Error {
    anyhow::Error::new(GoErrno(last_errno()))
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

/// Go `openPacketListenerSocket` after the interface lookup:
/// `AF_PACKET`/`SOCK_RAW`/`ETH_P_ALL`, `SO_RCVTIMEO`, `PACKET_MR_ALLMULTI`
/// then `PACKET_MR_PROMISC` membership, bound to ifindex, filter attached.
/// Unlike Go's `unix.Socket` the descriptor is close-on-exec.
pub(crate) fn open_packet_listener(
    ifindex: i32,
    timeout: Duration,
    filter: &[crate::packet::SockFilter],
) -> anyhow::Result<OwnedFd> {
    let fd = socket(libc::AF_PACKET, libc::SOCK_RAW | libc::SOCK_CLOEXEC, i32::from(htons(libc::ETH_P_ALL as u16)))?;
    let raw = fd.as_raw_fd();
    let tv = libc::timeval {
        tv_sec: timeout.as_secs() as libc::time_t,
        tv_usec: libc::suseconds_t::from(timeout.subsec_micros() as i32),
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
        return Err(anyhow!("invalid interface name {}", go_quote(name)));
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
        return Err(anyhow::Error::new(GoErrno(errno)).context(format!("interface {name}")));
    }
    let mut iface = NetInterface { index: index.index, name: name.to_string(), ..Default::default() };

    let mut hw = IfreqHwAddr { name: [0; libc::IFNAMSIZ], family: 0, data: [0; 14], _pad: [0; 8] };
    hw.name[..name.len()].copy_from_slice(name.as_bytes());
    // SAFETY: SIOCGIFHWADDR reads the name from and writes a sockaddr into a
    // live struct ifreq-sized buffer.
    let rc = unsafe { libc::ioctl(fd.as_raw_fd(), libc::SIOCGIFHWADDR as _, &mut hw as *mut IfreqHwAddr) };
    if rc != 0 {
        return Err(anyhow::Error::new(GoErrno(last_errno())).context(format!("interface {name} hardware address")));
    }
    if hw.family == libc::ARPHRD_ETHER {
        let mac = &hw.data[..6];
        if mac.iter().any(|b| *b != 0) {
            iface.hardware_addr = mac.to_vec();
        }
    }
    Ok(iface)
}

// ---------------------------------------------------------------- rtnetlink

const NLMSG_HDRLEN: usize = 16;
const NLM_F_REQUEST: u16 = 0x1;
const NLM_F_MULTI: u16 = 0x2;
const NLM_F_DUMP_INTR: u16 = 0x10;
const NLM_F_DUMP: u16 = 0x300;
const NLMSG_ERROR: u16 = 0x2;
const NLMSG_DONE: u16 = 0x3;
const RTM_NEWLINK: u16 = 16;
const RTM_GETLINK: u16 = 18;
const RTM_NEWADDR: u16 = 20;
const RTM_GETADDR: u16 = 22;
const RTM_NEWNEIGH: u16 = 28;
const RTM_GETNEIGH: u16 = 30;
const IFLA_ADDRESS: u16 = 1;
const IFLA_IFNAME: u16 = 3;
const IFLA_MTU: u16 = 4;
const IFLA_LINK: u16 = 5;
const IFLA_MASTER: u16 = 10;
const IFLA_LINKINFO: u16 = 18;
const IFLA_INFO_KIND: u16 = 1;
const IFA_ADDRESS: u16 = 1;
const IFA_LOCAL: u16 = 2;
const NDA_DST: u16 = 1;
const NDA_LLADDR: u16 = 2;
const NLA_TYPE_MASK: u16 = 0x3fff;

/// Why a netlink request failed.
#[derive(Debug)]
pub(crate) enum NetlinkError {
    /// The kernel or a syscall returned this errno.
    Errno(i32),
    /// A dump ran while the table changed (`NLM_F_DUMP_INTR`).
    DumpInterrupted,
    /// The reply could not be parsed.
    Malformed,
}

impl std::fmt::Display for NetlinkError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NetlinkError::Errno(errno) => GoErrno(*errno).fmt(f),
            NetlinkError::DumpInterrupted => f.write_str("results may be incomplete or inconsistent"),
            NetlinkError::Malformed => f.write_str("malformed netlink message"),
        }
    }
}

impl std::error::Error for NetlinkError {}

fn align4(n: usize) -> usize {
    (n + 3) & !3
}

/// Iterates the rtattrs in data as (type without flags, value).
fn attrs(mut data: &[u8]) -> impl Iterator<Item = (u16, &[u8])> {
    std::iter::from_fn(move || {
        if data.len() < 4 {
            return None;
        }
        let len = usize::from(u16::from_ne_bytes([data[0], data[1]]));
        let kind = u16::from_ne_bytes([data[2], data[3]]) & NLA_TYPE_MASK;
        if len < 4 || len > data.len() {
            return None;
        }
        let value = &data[4..len];
        data = &data[align4(len).min(data.len())..];
        Some((kind, value))
    })
}

fn push_attr(buf: &mut Vec<u8>, kind: u16, value: &[u8]) {
    let len = 4 + value.len();
    buf.extend_from_slice(&(len as u16).to_ne_bytes());
    buf.extend_from_slice(&kind.to_ne_bytes());
    buf.extend_from_slice(value);
    buf.resize(align4(buf.len()), 0);
}

/// Sends one rtnetlink request and collects the payloads of the replies of
/// type want (a dump until `NLMSG_DONE`, else the first reply).
fn rtnl_request(msg_type: u16, flags: u16, body: &[u8], want: u16) -> Result<Vec<Vec<u8>>, NetlinkError> {
    // SAFETY: socket(2) takes no pointers.
    let fd = unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_RAW | libc::SOCK_CLOEXEC, libc::NETLINK_ROUTE) };
    if fd < 0 {
        return Err(NetlinkError::Errno(last_errno()));
    }
    // SAFETY: fd was just returned by socket(2) and is owned by no one else.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    // SAFETY: sockaddr_nl is plain data; all-zero is a valid value.
    let mut local: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    local.nl_family = libc::AF_NETLINK as u16;
    // SAFETY: local is a live sockaddr_nl and the length is its size.
    let rc = unsafe {
        libc::bind(
            fd.as_raw_fd(),
            &local as *const libc::sockaddr_nl as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(NetlinkError::Errno(last_errno()));
    }
    let mut addr_len = std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t;
    // SAFETY: local and addr_len are live and sized for getsockname(2).
    let rc = unsafe {
        libc::getsockname(fd.as_raw_fd(), &mut local as *mut libc::sockaddr_nl as *mut libc::sockaddr, &mut addr_len)
    };
    if rc != 0 {
        return Err(NetlinkError::Errno(last_errno()));
    }
    let pid = local.nl_pid;
    let seq: u32 = 1;

    let mut req = Vec::with_capacity(NLMSG_HDRLEN + body.len());
    req.extend_from_slice(&((NLMSG_HDRLEN + body.len()) as u32).to_ne_bytes());
    req.extend_from_slice(&msg_type.to_ne_bytes());
    req.extend_from_slice(&(flags | NLM_F_REQUEST).to_ne_bytes());
    req.extend_from_slice(&seq.to_ne_bytes());
    req.extend_from_slice(&0u32.to_ne_bytes());
    req.extend_from_slice(body);
    // SAFETY: sockaddr_nl is plain data; all-zero addresses the kernel.
    let mut kernel: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    kernel.nl_family = libc::AF_NETLINK as u16;
    // SAFETY: req and kernel are live for the call; the lengths are theirs.
    let rc = unsafe {
        libc::sendto(
            fd.as_raw_fd(),
            req.as_ptr() as *const libc::c_void,
            req.len(),
            0,
            &kernel as *const libc::sockaddr_nl as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        return Err(NetlinkError::Errno(last_errno()));
    }

    let dump = flags & NLM_F_DUMP == NLM_F_DUMP;
    let mut out = Vec::new();
    let mut interrupted = false;
    let mut buf = vec![0u8; 65536];
    loop {
        // SAFETY: buf is a live, writable buffer of buf.len() bytes.
        let n = unsafe { libc::recv(fd.as_raw_fd(), buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0) };
        if n < 0 {
            let errno = last_errno();
            if errno == libc::EINTR {
                continue;
            }
            return Err(NetlinkError::Errno(errno));
        }
        let mut data = &buf[..n as usize];
        while data.len() >= NLMSG_HDRLEN {
            let len = u32::from_ne_bytes([data[0], data[1], data[2], data[3]]) as usize;
            let kind = u16::from_ne_bytes([data[4], data[5]]);
            let msg_flags = u16::from_ne_bytes([data[6], data[7]]);
            let msg_seq = u32::from_ne_bytes([data[8], data[9], data[10], data[11]]);
            let msg_pid = u32::from_ne_bytes([data[12], data[13], data[14], data[15]]);
            if len < NLMSG_HDRLEN || len > data.len() {
                return Err(NetlinkError::Malformed);
            }
            let payload = &data[NLMSG_HDRLEN..len];
            data = &data[align4(len).min(data.len())..];
            if msg_seq != seq || msg_pid != pid {
                continue;
            }
            if msg_flags & NLM_F_DUMP_INTR != 0 {
                interrupted = true;
            }
            match kind {
                NLMSG_DONE => {
                    if payload.len() >= 4 {
                        let code = i32::from_ne_bytes([payload[0], payload[1], payload[2], payload[3]]);
                        if code != 0 {
                            return Err(NetlinkError::Errno(-code));
                        }
                    }
                    return finish(out, interrupted);
                }
                NLMSG_ERROR => {
                    if payload.len() < 4 {
                        return Err(NetlinkError::Malformed);
                    }
                    let code = i32::from_ne_bytes([payload[0], payload[1], payload[2], payload[3]]);
                    if code != 0 {
                        return Err(NetlinkError::Errno(-code));
                    }
                    return finish(out, interrupted);
                }
                _ => {
                    if kind == want {
                        out.push(payload.to_vec());
                    }
                    if !dump && msg_flags & NLM_F_MULTI == 0 {
                        return finish(out, interrupted);
                    }
                }
            }
        }
    }
}

fn finish(out: Vec<Vec<u8>>, interrupted: bool) -> Result<Vec<Vec<u8>>, NetlinkError> {
    if interrupted {
        return Err(NetlinkError::DumpInterrupted);
    }
    Ok(out)
}

/// Go `nlretry.Do`: dumps again, up to 8 times with 1, 2, 4, ... ms between,
/// while the dump comes back interrupted.
fn retry_dump<T>(mut dump: impl FnMut() -> Result<T, NetlinkError>) -> Result<T, NetlinkError> {
    const ATTEMPTS: u32 = 8;
    let mut last = NetlinkError::DumpInterrupted;
    for attempt in 0..ATTEMPTS {
        match dump() {
            Ok(value) => return Ok(value),
            Err(NetlinkError::DumpInterrupted) => {
                last = NetlinkError::DumpInterrupted;
                if attempt + 1 < ATTEMPTS {
                    std::thread::sleep(Duration::from_millis(1 << attempt));
                }
            }
            Err(err) => return Err(err),
        }
    }
    Err(last)
}

/// A link as rtnetlink reports it.
#[derive(Clone, Debug, Default)]
pub(crate) struct LinkAttrs {
    pub index: i32,
    pub arphrd: u16,
    pub name: String,
    pub mtu: i32,
    /// `IFLA_ADDRESS` as sent.
    pub address: Vec<u8>,
    pub master_index: i32,
    pub parent_index: i32,
    /// vishvananda's `link.Type()`.
    pub kind: String,
}

impl LinkAttrs {
    /// What Go's `net.Interface` holds for this link: the hardware address
    /// unless it is all zeros or the IP address of an IP tunnel.
    pub(crate) fn net_interface(&self) -> NetInterface {
        const ARPHRD_TUNNEL: u16 = 768;
        const ARPHRD_TUNNEL6: u16 = 769;
        const ARPHRD_SIT: u16 = 776;
        const ARPHRD_IPGRE: u16 = 778;
        const ARPHRD_IP6GRE: u16 = 823;
        let mut hardware_addr = self.address.clone();
        let tunnel = match hardware_addr.len() {
            4 => matches!(self.arphrd, ARPHRD_TUNNEL | ARPHRD_IPGRE | ARPHRD_SIT),
            16 => matches!(self.arphrd, ARPHRD_TUNNEL6 | ARPHRD_IP6GRE),
            _ => false,
        };
        if tunnel || hardware_addr.iter().all(|b| *b == 0) {
            hardware_addr.clear();
        }
        NetInterface { index: self.index, mtu: self.mtu, name: self.name.clone(), hardware_addr }
    }
}

fn parse_link(payload: &[u8]) -> Option<LinkAttrs> {
    if payload.len() < 16 {
        return None;
    }
    let mut link = LinkAttrs {
        arphrd: u16::from_ne_bytes([payload[2], payload[3]]),
        index: i32::from_ne_bytes([payload[4], payload[5], payload[6], payload[7]]),
        ..Default::default()
    };
    for (kind, value) in attrs(&payload[16..]) {
        match kind {
            IFLA_ADDRESS => link.address = value.to_vec(),
            IFLA_IFNAME => link.name = c_string(value),
            IFLA_MTU if value.len() >= 4 => link.mtu = u32_ne(value) as i32,
            IFLA_LINK if value.len() >= 4 => link.parent_index = u32_ne(value) as i32,
            IFLA_MASTER if value.len() >= 4 => link.master_index = u32_ne(value) as i32,
            IFLA_LINKINFO => {
                for (info_kind, info_value) in attrs(value) {
                    if info_kind == IFLA_INFO_KIND {
                        link.kind = c_string(info_value);
                    }
                }
            }
            _ => {}
        }
    }
    link.kind = match link.kind.as_str() {
        "" => "device".to_string(),
        "tun" => "tuntap".to_string(),
        other => other.to_string(),
    };
    Some(link)
}

fn c_string(value: &[u8]) -> String {
    let end = value.iter().position(|b| *b == 0).unwrap_or(value.len());
    String::from_utf8_lossy(&value[..end]).into_owned()
}

fn u32_ne(value: &[u8]) -> u32 {
    u32::from_ne_bytes([value[0], value[1], value[2], value[3]])
}

fn ifinfomsg(index: i32) -> Vec<u8> {
    let mut body = vec![0u8; 16];
    body[0] = libc::AF_UNSPEC as u8;
    body[4..8].copy_from_slice(&index.to_ne_bytes());
    body
}

fn get_link(body: Vec<u8>) -> Result<LinkAttrs, NetlinkError> {
    let replies = rtnl_request(RTM_GETLINK, 0, &body, RTM_NEWLINK)?;
    replies.first().and_then(|payload| parse_link(payload)).ok_or(NetlinkError::Errno(libc::ENODEV))
}

/// The link named name (`RTM_GETLINK` by `IFLA_IFNAME`).
pub(crate) fn link_by_name(name: &str) -> Result<LinkAttrs, NetlinkError> {
    // Go's net looks the name up in a dump of every link, so a name no link
    // can have is simply not found.
    if name.is_empty() || name.len() >= libc::IFNAMSIZ || name.contains('\0') {
        return Err(NetlinkError::Errno(libc::ENODEV));
    }
    let mut body = ifinfomsg(0);
    let mut value = name.as_bytes().to_vec();
    value.push(0);
    push_attr(&mut body, IFLA_IFNAME, &value);
    get_link(body)
}

/// The link with index (`RTM_GETLINK` by `ifi_index`).
pub(crate) fn link_by_index(index: i32) -> Result<LinkAttrs, NetlinkError> {
    get_link(ifinfomsg(index))
}

/// Every link (vishvananda `LinkList` under `nlretry`).
pub(crate) fn link_list() -> Result<Vec<LinkAttrs>, NetlinkError> {
    retry_dump(|| {
        let replies = rtnl_request(RTM_GETLINK, NLM_F_DUMP, &ifinfomsg(0), RTM_NEWLINK)?;
        Ok(replies.iter().filter_map(|payload| parse_link(payload)).collect())
    })
}

/// Go's error for a failed `net.InterfaceByName`/`InterfaceByIndex`.
pub(crate) fn net_interface_error(err: NetlinkError) -> anyhow::Error {
    match err {
        NetlinkError::Errno(libc::ENODEV) => anyhow!("route ip+net: no such network interface"),
        other => anyhow!("route ip+net: netlinkrib: {other}"),
    }
}

/// Go `net.InterfaceByName`.
pub(crate) fn net_interface_by_name(name: &str) -> anyhow::Result<NetInterface> {
    link_by_name(name).map(|link| link.net_interface()).map_err(net_interface_error)
}

/// Go `(*net.Interface).Addrs()` for IPv6: each address of the interface in
/// the kernel's order, as Go's `newAddr` picks it (the first attribute,
/// skipping `IFA_ADDRESS` when an `IFA_LOCAL` is present).
pub(crate) fn interface_ipv6_addrs(index: i32) -> anyhow::Result<Vec<[u8; 16]>> {
    let mut body = vec![0u8; 8];
    body[0] = libc::AF_INET6 as u8;
    let replies = rtnl_request(RTM_GETADDR, NLM_F_DUMP, &body, RTM_NEWADDR)
        .map_err(|err| anyhow!("route ip+net: netlinkrib: {err}"))?;
    let mut out = Vec::new();
    for payload in replies {
        if payload.len() < 8 || payload[0] != libc::AF_INET6 as u8 {
            continue;
        }
        let ifindex = u32::from_ne_bytes([payload[4], payload[5], payload[6], payload[7]]) as i32;
        if ifindex != index {
            continue;
        }
        let point_to_point = attrs(&payload[8..]).any(|(kind, _)| kind == IFA_LOCAL);
        for (kind, value) in attrs(&payload[8..]) {
            if point_to_point && kind == IFA_ADDRESS {
                continue;
            }
            let mut ip = [0u8; 16];
            let n = value.len().min(16);
            ip[..n].copy_from_slice(&value[..n]);
            out.push(ip);
            break;
        }
    }
    Ok(out)
}

/// A neighbour entry's address and link-layer address.
pub(crate) struct Neigh {
    pub ip: Vec<u8>,
    pub hardware_addr: Vec<u8>,
}

/// vishvananda `NeighList(index, family)` under `nlretry`.
pub(crate) fn neigh_list(index: i32, family: u8) -> Result<Vec<Neigh>, NetlinkError> {
    retry_dump(|| {
        let mut body = vec![0u8; 12];
        body[0] = family;
        body[4..8].copy_from_slice(&index.to_ne_bytes());
        let replies = rtnl_request(RTM_GETNEIGH, NLM_F_DUMP, &body, RTM_NEWNEIGH)?;
        let mut out = Vec::new();
        for payload in replies {
            if payload.len() < 12 {
                continue;
            }
            let ifindex = i32::from_ne_bytes([payload[4], payload[5], payload[6], payload[7]]);
            if index != 0 && ifindex != index {
                continue;
            }
            if family != 0 && payload[0] != family {
                continue;
            }
            let mut neigh = Neigh { ip: Vec::new(), hardware_addr: Vec::new() };
            for (kind, value) in attrs(&payload[12..]) {
                match kind {
                    NDA_DST => neigh.ip = value.to_vec(),
                    NDA_LLADDR => neigh.hardware_addr = value.to_vec(),
                    _ => {}
                }
            }
            out.push(neigh);
        }
        Ok(out)
    })
}

/// Go `netinfo.LoadInterfaceInfos` reduced to what netservice reads: name,
/// parent (master, else link) and kind, sorted by name.
pub(crate) fn load_interface_infos() -> anyhow::Result<Vec<InterfaceInfo>> {
    let links = link_list().map_err(|err| anyhow!("{err}"))?;
    let mut name_by_index = std::collections::HashMap::new();
    for link in &links {
        if link.name.trim().is_empty() {
            continue;
        }
        name_by_index.insert(link.index, link.name.clone());
    }
    let mut out = Vec::with_capacity(links.len());
    for link in &links {
        if link.name.trim().is_empty() {
            continue;
        }
        let mut info = InterfaceInfo { name: link.name.clone(), kind: link.kind.trim().to_string(), ..Default::default() };
        if link.master_index > 0 {
            info.parent = name_by_index.get(&link.master_index).cloned().unwrap_or_default();
        } else if link.parent_index > 0 {
            info.parent = name_by_index.get(&link.parent_index).cloned().unwrap_or_default();
        }
        out.push(info);
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(out)
}
