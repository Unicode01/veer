//! The rtnetlink requests the Go daemon makes through
//! github.com/vishvananda/netlink for cls_bpf and XDP: QdiscReplace of a
//! clsact qdisc, FilterReplace/FilterDel of a direct-action bpf filter, and
//! LinkSetXdpFdWithFlags.

use std::io;
use std::mem;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

const NETLINK_ROUTE: i32 = 0;
const NLM_F_REQUEST: u16 = 0x1;
const NLM_F_ACK: u16 = 0x4;
const NLM_F_REPLACE: u16 = 0x100;
const NLM_F_CREATE: u16 = 0x400;
const NLMSG_ERROR: u16 = 0x2;
const RTM_SETLINK: u16 = 19;
const RTM_NEWQDISC: u16 = 36;
const RTM_NEWTFILTER: u16 = 44;
const RTM_DELTFILTER: u16 = 45;
const TCA_KIND: u16 = 1;
const TCA_OPTIONS: u16 = 2;
const TCA_BPF_FD: u16 = 6;
const TCA_BPF_NAME: u16 = 7;
const TCA_BPF_FLAGS: u16 = 8;
const TCA_BPF_FLAG_ACT_DIRECT: u32 = 1;
const IFLA_XDP: u16 = 43;
const IFLA_XDP_FD: u16 = 1;
const IFLA_XDP_FLAGS: u16 = 3;
const NLA_F_NESTED: u16 = 0x8000;
const ETH_P_ALL: u16 = 0x0003;

/// TC_H_CLSACT
pub const HANDLE_CLSACT: u32 = 0xFFFF_FFF1;
/// netlink.HANDLE_MIN_INGRESS
pub const HANDLE_MIN_INGRESS: u32 = 0xFFFF_FFF2;
/// netlink.HANDLE_MIN_EGRESS
pub const HANDLE_MIN_EGRESS: u32 = 0xFFFF_FFF3;
pub const XDP_FLAGS_SKB_MODE: u32 = 1 << 1;
pub const XDP_FLAGS_DRV_MODE: u32 = 1 << 2;

struct Message {
    buf: Vec<u8>,
    nests: Vec<usize>,
}

impl Message {
    fn new(msg_type: u16, flags: u16) -> Self {
        let mut buf = vec![0u8; 16];
        buf[4..6].copy_from_slice(&msg_type.to_ne_bytes());
        buf[6..8].copy_from_slice(&(flags | NLM_F_REQUEST | NLM_F_ACK).to_ne_bytes());
        buf[8..12].copy_from_slice(&1u32.to_ne_bytes());
        Message { buf, nests: Vec::new() }
    }

    fn put(&mut self, data: &[u8]) {
        self.buf.extend_from_slice(data);
        while self.buf.len() % 4 != 0 {
            self.buf.push(0);
        }
    }

    fn attr(&mut self, attr_type: u16, data: &[u8]) {
        let len = (4 + data.len()) as u16;
        let mut header = Vec::with_capacity(4);
        header.extend_from_slice(&len.to_ne_bytes());
        header.extend_from_slice(&attr_type.to_ne_bytes());
        self.buf.extend_from_slice(&header);
        self.put(data);
    }

    fn begin(&mut self, attr_type: u16) {
        self.nests.push(self.buf.len());
        self.buf.extend_from_slice(&0u16.to_ne_bytes());
        self.buf.extend_from_slice(&attr_type.to_ne_bytes());
    }

    fn end(&mut self) {
        let start = self.nests.pop().expect("nested attribute");
        let len = (self.buf.len() - start) as u16;
        self.buf[start..start + 2].copy_from_slice(&len.to_ne_bytes());
    }

    fn finish(mut self) -> Vec<u8> {
        let len = self.buf.len() as u32;
        self.buf[0..4].copy_from_slice(&len.to_ne_bytes());
        self.buf
    }
}

fn tcmsg(ifindex: i32, handle: u32, parent: u32, info: u32) -> [u8; 20] {
    let mut msg = [0u8; 20];
    msg[4..8].copy_from_slice(&ifindex.to_ne_bytes());
    msg[8..12].copy_from_slice(&handle.to_ne_bytes());
    msg[12..16].copy_from_slice(&parent.to_ne_bytes());
    msg[16..20].copy_from_slice(&info.to_ne_bytes());
    msg
}

fn socket() -> io::Result<OwnedFd> {
    // SAFETY: plain socket(2).
    let fd = unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_RAW | libc::SOCK_CLOEXEC, NETLINK_ROUTE) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: socket returned a new fd.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    // SAFETY: zeroed sockaddr_nl binds to a kernel-assigned port.
    let mut addr: libc::sockaddr_nl = unsafe { mem::zeroed() };
    addr.nl_family = libc::AF_NETLINK as u16;
    let ret = unsafe {
        libc::bind(fd.as_raw_fd(), &addr as *const _ as *const libc::sockaddr, mem::size_of::<libc::sockaddr_nl>() as u32)
    };
    if ret < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(fd)
}

/// Sends one request and waits for its acknowledgement.
fn request(message: Vec<u8>) -> io::Result<()> {
    let sock = socket()?;
    let fd: RawFd = sock.as_raw_fd();
    // SAFETY: sending our own buffer.
    let sent = unsafe { libc::send(fd, message.as_ptr() as *const libc::c_void, message.len(), 0) };
    if sent < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut buf = vec![0u8; 65536];
    loop {
        // SAFETY: receiving into our own buffer.
        let n = unsafe { libc::recv(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0) };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut at = 0usize;
        let n = n as usize;
        while at + 16 <= n {
            let len = u32::from_ne_bytes(buf[at..at + 4].try_into().unwrap()) as usize;
            let msg_type = u16::from_ne_bytes(buf[at + 4..at + 6].try_into().unwrap());
            if len < 16 || at + len > n {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "short netlink message"));
            }
            if msg_type == NLMSG_ERROR {
                let code = i32::from_ne_bytes(buf[at + 16..at + 20].try_into().unwrap());
                if code == 0 {
                    return Ok(());
                }
                return Err(io::Error::from_raw_os_error(-code));
            }
            at += (len + 3) & !3;
        }
    }
}

/// QdiscReplace of the clsact qdisc (ensureClsactQdisc).
pub fn ensure_clsact(ifindex: i32) -> io::Result<()> {
    let mut msg = Message::new(RTM_NEWQDISC, NLM_F_CREATE | NLM_F_REPLACE);
    msg.put(&tcmsg(ifindex, 0xFFFF_0000, HANDLE_CLSACT, 0));
    msg.attr(TCA_KIND, b"clsact\0");
    request(msg.finish())
}

/// netlink.MakeHandle(prio, htons(ETH_P_ALL)) for tcm_info.
fn filter_info(priority: u16) -> u32 {
    ((priority as u32) << 16) | (ETH_P_ALL.to_be() as u32)
}

/// FilterReplace of a direct-action cls_bpf filter, as
/// attachProgramLocked builds it.
pub fn filter_replace(ifindex: i32, parent: u32, priority: u16, handle_minor: u16, prog_fd: RawFd, name: &str) -> io::Result<()> {
    let mut msg = Message::new(RTM_NEWTFILTER, NLM_F_CREATE | NLM_F_REPLACE);
    msg.put(&tcmsg(ifindex, handle_minor as u32, parent, filter_info(priority)));
    msg.attr(TCA_KIND, b"bpf\0");
    msg.begin(TCA_OPTIONS);
    msg.attr(TCA_BPF_FD, &(prog_fd as u32).to_ne_bytes());
    let mut cname = name.as_bytes().to_vec();
    cname.push(0);
    msg.attr(TCA_BPF_NAME, &cname);
    msg.attr(TCA_BPF_FLAGS, &TCA_BPF_FLAG_ACT_DIRECT.to_ne_bytes());
    msg.end();
    request(msg.finish())
}

/// FilterDel of a filter at the given position.
pub fn filter_delete(ifindex: i32, parent: u32, priority: u16, handle_minor: u16) -> io::Result<()> {
    let mut msg = Message::new(RTM_DELTFILTER, 0);
    msg.put(&tcmsg(ifindex, handle_minor as u32, parent, filter_info(priority)));
    msg.attr(TCA_KIND, b"bpf\0");
    request(msg.finish())
}

/// LinkSetXdpFdWithFlags: fd -1 detaches.
pub fn set_xdp(ifindex: i32, prog_fd: RawFd, flags: u32) -> io::Result<()> {
    let mut msg = Message::new(RTM_SETLINK, 0);
    let mut ifinfo = [0u8; 16];
    ifinfo[4..8].copy_from_slice(&ifindex.to_ne_bytes());
    msg.put(&ifinfo);
    msg.begin(IFLA_XDP | NLA_F_NESTED);
    msg.attr(IFLA_XDP_FD, &(prog_fd as i32).to_ne_bytes());
    if flags != 0 {
        msg.attr(IFLA_XDP_FLAGS, &flags.to_ne_bytes());
    }
    msg.end();
    request(msg.finish())
}

pub fn ifindex(name: &str) -> io::Result<i32> {
    let cname = std::ffi::CString::new(name).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    // SAFETY: valid C string.
    let index = unsafe { libc::if_nametoindex(cname.as_ptr()) };
    if index == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(index as i32)
}
