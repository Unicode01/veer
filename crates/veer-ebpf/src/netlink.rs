//! The rtnetlink requests the Go daemon makes through
//! github.com/vishvananda/netlink for cls_bpf and XDP, byte-compatible with
//! it: QdiscReplace/QdiscDel/QdiscList of clsact, FilterReplace/FilterDel/
//! FilterList of direct-action bpf filters, LinkSetXdpFdWithFlags, the raw
//! XDP_FLAGS_REPLACE request of kernel_plugin_xdp_linux.go
//! (replaceXDPProgram), and the XDP attributes of LinkByIndex.

use std::cell::Cell;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

use crate::error::{Error, Result};

const NETLINK_ROUTE: i32 = 0;
const NLM_F_REQUEST: u16 = 0x1;
const NLM_F_ACK: u16 = 0x4;
const NLM_F_DUMP: u16 = 0x300;
const NLM_F_REPLACE: u16 = 0x100;
const NLM_F_CREATE: u16 = 0x400;
const NLMSG_ERROR: u16 = 0x2;
const NLMSG_DONE: u16 = 0x3;
const RTM_NEWLINK: u16 = 16;
const RTM_GETLINK: u16 = 18;
const RTM_SETLINK: u16 = 19;
const RTM_NEWQDISC: u16 = 36;
const RTM_DELQDISC: u16 = 37;
const RTM_GETQDISC: u16 = 38;
const RTM_NEWTFILTER: u16 = 44;
const RTM_DELTFILTER: u16 = 45;
const RTM_GETTFILTER: u16 = 46;
const TCA_KIND: u16 = 1;
const TCA_OPTIONS: u16 = 2;
const TCA_BPF_CLASSID: u16 = 3;
const TCA_BPF_FD: u16 = 6;
const TCA_BPF_NAME: u16 = 7;
const TCA_BPF_FLAGS: u16 = 8;
const TCA_BPF_TAG: u16 = 10;
const TCA_BPF_ID: u16 = 11;
const TCA_BPF_FLAG_ACT_DIRECT: u32 = 1;
const IFLA_XDP: u16 = 43;
const IFLA_XDP_FD: u16 = 1;
const IFLA_XDP_ATTACHED: u16 = 2;
const IFLA_XDP_FLAGS: u16 = 3;
const IFLA_XDP_PROG_ID: u16 = 4;
const IFLA_XDP_EXPECTED_FD: u16 = 8;
const NLA_F_NESTED: u16 = 0x8000;
const NLA_TYPE_MASK: u16 = 0x3fff;

/// TC_H_CLSACT (netlink.HANDLE_CLSACT)
pub const HANDLE_CLSACT: u32 = 0xFFFF_FFF1;
/// netlink.HANDLE_MIN_INGRESS
pub const HANDLE_MIN_INGRESS: u32 = 0xFFFF_FFF2;
/// netlink.HANDLE_MIN_EGRESS
pub const HANDLE_MIN_EGRESS: u32 = 0xFFFF_FFF3;
/// ETH_P_ALL
pub const ETH_P_ALL: u16 = 0x0003;
pub const XDP_FLAGS_UPDATE_IF_NOEXIST: u32 = 1 << 0;
pub const XDP_FLAGS_SKB_MODE: u32 = 1 << 1;
pub const XDP_FLAGS_DRV_MODE: u32 = 1 << 2;
pub const XDP_FLAGS_HW_MODE: u32 = 1 << 3;
pub const XDP_FLAGS_REPLACE: u32 = 1 << 4;
/// IFLA_XDP_ATTACHED modes (nl.XDP_ATTACHED_*).
pub const XDP_ATTACHED_NONE: u8 = 0;
pub const XDP_ATTACHED_DRV: u8 = 1;
pub const XDP_ATTACHED_SKB: u8 = 2;
pub const XDP_ATTACHED_HW: u8 = 3;
pub const XDP_ATTACHED_MULTI: u8 = 4;

/// netlink.MakeHandle.
pub const fn make_handle(major: u16, minor: u16) -> u32 {
    ((major as u32) << 16) | minor as u32
}

struct Message {
    buf: Vec<u8>,
    nests: Vec<usize>,
}

impl Message {
    fn new(msg_type: u16, flags: u16) -> Self {
        let mut buf = vec![0u8; 16];
        buf[4..6].copy_from_slice(&msg_type.to_ne_bytes());
        buf[6..8].copy_from_slice(&(flags | NLM_F_REQUEST).to_ne_bytes());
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
        self.buf.extend_from_slice(&len.to_ne_bytes());
        self.buf.extend_from_slice(&attr_type.to_ne_bytes());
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

fn ifinfomsg(ifindex: i32) -> [u8; 16] {
    let mut msg = [0u8; 16];
    msg[4..8].copy_from_slice(&ifindex.to_ne_bytes());
    msg
}

fn socket() -> Result<OwnedFd> {
    // SAFETY: plain socket(2).
    let fd = unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_RAW | libc::SOCK_CLOEXEC, NETLINK_ROUTE) };
    if fd < 0 {
        return Err(Error::last_os_error());
    }
    // SAFETY: socket returned a new fd we own.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    // SAFETY: a zeroed sockaddr_nl binds to a kernel-assigned port.
    let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    addr.nl_family = libc::AF_NETLINK as u16;
    // SAFETY: bind with a valid sockaddr_nl.
    let ret = unsafe { libc::bind(fd.as_raw_fd(), &addr as *const _ as *const libc::sockaddr, std::mem::size_of::<libc::sockaddr_nl>() as u32) };
    if ret < 0 {
        return Err(Error::last_os_error());
    }
    Ok(fd)
}

thread_local! {
    /// [`execute`]'s receive buffer, one per thread: a fresh 64 KiB buffer
    /// per request is an mmap, page faults and an munmap with musl's
    /// allocator.
    static RECEIVE_BUFFER: Cell<Vec<u8>> = const { Cell::new(Vec::new()) };
}

/// Sends a request and collects the reply messages (type, payload) until
/// the acknowledgement or the end of a dump.
fn execute(message: Vec<u8>) -> Result<Vec<(u16, Vec<u8>)>> {
    let mut buf = RECEIVE_BUFFER.try_with(Cell::take).unwrap_or_default();
    if buf.len() < 1 << 16 {
        buf.resize(1 << 16, 0);
    }
    let result = execute_with(message, &mut buf);
    let _ = RECEIVE_BUFFER.try_with(|cell| cell.set(buf));
    result
}

fn execute_with(message: Vec<u8>, buf: &mut [u8]) -> Result<Vec<(u16, Vec<u8>)>> {
    let sock = socket()?;
    let fd: RawFd = sock.as_raw_fd();
    // SAFETY: sending our own buffer.
    let sent = unsafe { libc::send(fd, message.as_ptr() as *const libc::c_void, message.len(), 0) };
    if sent < 0 {
        return Err(Error::last_os_error());
    }
    let mut out = Vec::new();
    loop {
        // SAFETY: receiving into our own buffer.
        let n = unsafe { libc::recv(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0) };
        if n < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err(err.into());
        }
        let n = n as usize;
        let mut at = 0usize;
        while at + 16 <= n {
            let len = u32::from_ne_bytes(buf[at..at + 4].try_into().unwrap()) as usize;
            let msg_type = u16::from_ne_bytes(buf[at + 4..at + 6].try_into().unwrap());
            if len < 16 || at + len > n {
                return Err(Error::Msg("short netlink message".into()));
            }
            match msg_type {
                NLMSG_ERROR => {
                    let code = i32::from_ne_bytes(buf[at + 16..at + 20].try_into().unwrap());
                    if code == 0 {
                        return Ok(out);
                    }
                    return Err(Error::Errno(-code));
                }
                NLMSG_DONE => return Ok(out),
                _ => out.push((msg_type, buf[at + 16..at + len].to_vec())),
            }
            at += (len + 3) & !3;
        }
    }
}

/// Attributes of a message body after `skip` header bytes.
fn attrs(data: &[u8], skip: usize) -> Vec<(u16, &[u8])> {
    let mut out = Vec::new();
    let mut at = skip;
    while at + 4 <= data.len() {
        let len = u16::from_ne_bytes([data[at], data[at + 1]]) as usize;
        let attr_type = u16::from_ne_bytes([data[at + 2], data[at + 3]]) & NLA_TYPE_MASK;
        if len < 4 || at + len > data.len() {
            break;
        }
        out.push((attr_type, &data[at + 4..at + len]));
        at += (len + 3) & !3;
    }
    out
}

fn attr_u32(data: &[u8]) -> u32 {
    data.get(..4).map(|b| u32::from_ne_bytes(b.try_into().unwrap())).unwrap_or(0)
}

fn attr_string(data: &[u8]) -> String {
    let end = data.iter().position(|&b| b == 0).unwrap_or(data.len());
    String::from_utf8_lossy(&data[..end]).into_owned()
}

/// netlink.QdiscAttrs of a GenericQdisc (Veer only uses clsact).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Qdisc {
    pub link_index: i32,
    pub handle: u32,
    pub parent: u32,
    pub kind: String,
}

impl Qdisc {
    /// The clsact qdisc ensureClsactQdisc replaces: handle ffff:0, parent
    /// HANDLE_CLSACT.
    pub fn clsact(link_index: i32) -> Qdisc {
        Qdisc { link_index, handle: make_handle(0xffff, 0), parent: HANDLE_CLSACT, kind: "clsact".into() }
    }
}

/// netlink.QdiscReplace.
pub fn qdisc_replace(qdisc: &Qdisc) -> Result<()> {
    let mut msg = Message::new(RTM_NEWQDISC, NLM_F_CREATE | NLM_F_REPLACE | NLM_F_ACK);
    msg.put(&tcmsg(qdisc.link_index, qdisc.handle, qdisc.parent, 0));
    msg.attr(TCA_KIND, format!("{}\0", qdisc.kind).as_bytes());
    execute(msg.finish()).map(|_| ())
}

/// netlink.QdiscDel.
pub fn qdisc_del(qdisc: &Qdisc) -> Result<()> {
    let mut msg = Message::new(RTM_DELQDISC, NLM_F_ACK);
    msg.put(&tcmsg(qdisc.link_index, qdisc.handle, qdisc.parent, 0));
    msg.attr(TCA_KIND, format!("{}\0", qdisc.kind).as_bytes());
    execute(msg.finish()).map(|_| ())
}

/// netlink.QdiscList(link).
pub fn qdisc_list(link_index: i32) -> Result<Vec<Qdisc>> {
    let mut msg = Message::new(RTM_GETQDISC, NLM_F_DUMP);
    msg.put(&tcmsg(link_index, 0, 0, 0));
    let mut out = Vec::new();
    for (msg_type, body) in execute(msg.finish())? {
        if msg_type != RTM_NEWQDISC || body.len() < 20 {
            continue;
        }
        let ifindex = i32::from_ne_bytes(body[4..8].try_into().unwrap());
        if link_index != 0 && ifindex != link_index {
            continue;
        }
        let kind = attrs(&body, 20).into_iter().find(|(t, _)| *t == TCA_KIND).map(|(_, v)| attr_string(v)).unwrap_or_default();
        out.push(Qdisc {
            link_index: ifindex,
            handle: u32::from_ne_bytes(body[8..12].try_into().unwrap()),
            parent: u32::from_ne_bytes(body[12..16].try_into().unwrap()),
            kind,
        });
    }
    Ok(out)
}

/// netlink.BpfFilter (with its FilterAttrs).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BpfFilter {
    pub link_index: i32,
    pub handle: u32,
    pub parent: u32,
    pub priority: u16,
    pub protocol: u16,
    /// The program fd to attach (FilterReplace); -1 for none.
    pub fd: i32,
    pub name: String,
    pub direct_action: bool,
    pub class_id: u32,
    /// The attached program's ID (from FilterList).
    pub id: u32,
    /// The attached program's tag as hex (from FilterList).
    pub tag: String,
}

/// A filter of any kind from FilterList; `bpf` is set for bpf filters.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Filter {
    pub link_index: i32,
    pub handle: u32,
    pub parent: u32,
    pub priority: u16,
    pub protocol: u16,
    pub kind: String,
    pub bpf: Option<BpfFilter>,
}

/// tcm_info: MakeHandle(prio, htons(protocol)).
fn filter_info(priority: u16, protocol: u16) -> u32 {
    ((priority as u32) << 16) | (protocol.to_be() as u32)
}

/// netlink.FilterReplace of a bpf filter (RTM_NEWTFILTER with
/// NLM_F_CREATE|NLM_F_REPLACE): replacing at the same position swaps the
/// program atomically.
pub fn filter_replace(filter: &BpfFilter) -> Result<()> {
    filter_modify(filter, NLM_F_CREATE | NLM_F_REPLACE)
}

/// netlink.FilterAdd of a bpf filter.
pub fn filter_add(filter: &BpfFilter) -> Result<()> {
    filter_modify(filter, NLM_F_CREATE | 0x200)
}

fn filter_modify(filter: &BpfFilter, flags: u16) -> Result<()> {
    let mut msg = Message::new(RTM_NEWTFILTER, flags | NLM_F_ACK);
    msg.put(&tcmsg(filter.link_index, filter.handle, filter.parent, filter_info(filter.priority, filter.protocol)));
    msg.attr(TCA_KIND, b"bpf\0");
    msg.begin(TCA_OPTIONS);
    if filter.fd >= 0 {
        msg.attr(TCA_BPF_FD, &(filter.fd as u32).to_ne_bytes());
    }
    if !filter.name.is_empty() {
        msg.attr(TCA_BPF_NAME, format!("{}\0", filter.name).as_bytes());
    }
    if filter.direct_action {
        msg.attr(TCA_BPF_FLAGS, &TCA_BPF_FLAG_ACT_DIRECT.to_ne_bytes());
    }
    if filter.class_id != 0 {
        msg.attr(TCA_BPF_CLASSID, &filter.class_id.to_ne_bytes());
    }
    msg.end();
    execute(msg.finish()).map(|_| ())
}

/// netlink.FilterDel at the filter's position.
pub fn filter_del(filter: &BpfFilter) -> Result<()> {
    let mut msg = Message::new(RTM_DELTFILTER, NLM_F_ACK);
    msg.put(&tcmsg(filter.link_index, filter.handle, filter.parent, filter_info(filter.priority, filter.protocol)));
    msg.attr(TCA_KIND, b"bpf\0");
    execute(msg.finish()).map(|_| ())
}

/// netlink.FilterList(link, parent): the detailed filters (the ones with options).
pub fn filter_list(link_index: i32, parent: u32) -> Result<Vec<Filter>> {
    let mut msg = Message::new(RTM_GETTFILTER, NLM_F_DUMP);
    msg.put(&tcmsg(link_index, 0, parent, 0));
    let mut out = Vec::new();
    for (msg_type, body) in execute(msg.finish())? {
        if msg_type != RTM_NEWTFILTER || body.len() < 20 {
            continue;
        }
        let ifindex = i32::from_ne_bytes(body[4..8].try_into().unwrap());
        let handle = u32::from_ne_bytes(body[8..12].try_into().unwrap());
        let parent = u32::from_ne_bytes(body[12..16].try_into().unwrap());
        let info = u32::from_ne_bytes(body[16..20].try_into().unwrap());
        let priority = (info >> 16) as u16;
        let protocol = u16::from_be((info & 0xffff) as u16);
        let mut kind = String::new();
        let mut options: Option<Vec<u8>> = None;
        for (t, v) in attrs(&body, 20) {
            match t {
                TCA_KIND => kind = attr_string(v),
                TCA_OPTIONS => options = Some(v.to_vec()),
                _ => {}
            }
        }
        // vishvananda returns only the detailed version of a filter (one
        // with TCA_OPTIONS): the classifier head the kernel dumps for each
        // priority (handle 0, no options) is left out.
        if options.is_none() {
            continue;
        }
        let bpf = if kind == "bpf" {
            let mut filter = BpfFilter { link_index: ifindex, handle, parent, priority, protocol, fd: -1, ..Default::default() };
            if let Some(options) = &options {
                for (t, v) in attrs(options, 0) {
                    match t {
                        TCA_BPF_FD => filter.fd = attr_u32(v) as i32,
                        TCA_BPF_NAME => filter.name = attr_string(v),
                        TCA_BPF_CLASSID => filter.class_id = attr_u32(v),
                        TCA_BPF_FLAGS => filter.direct_action = attr_u32(v) & TCA_BPF_FLAG_ACT_DIRECT != 0,
                        TCA_BPF_ID => filter.id = attr_u32(v),
                        TCA_BPF_TAG => filter.tag = v.iter().map(|b| format!("{b:02x}")).collect(),
                        _ => {}
                    }
                }
            }
            Some(filter)
        } else {
            None
        };
        out.push(Filter { link_index: ifindex, handle, parent, priority, protocol, kind, bpf });
    }
    Ok(out)
}

/// netlink.LinkSetXdpFdWithFlags: fd -1 detaches.
pub fn link_set_xdp_fd_with_flags(ifindex: i32, fd: RawFd, flags: u32) -> Result<()> {
    let mut msg = Message::new(RTM_SETLINK, NLM_F_ACK);
    msg.put(&ifinfomsg(ifindex));
    msg.begin(IFLA_XDP | NLA_F_NESTED);
    msg.attr(IFLA_XDP_FD, &(fd as i32).to_ne_bytes());
    if flags != 0 {
        msg.attr(IFLA_XDP_FLAGS, &flags.to_ne_bytes());
    }
    msg.end();
    execute(msg.finish()).map(|_| ())
}

/// replaceXDPProgram: installs `new_fd` (-1 detaches) only while
/// `expected_fd` is attached, as one operation (XDP_FLAGS_REPLACE and
/// IFLA_XDP_EXPECTED_FD, Linux 5.7+). EEXIST when another program is
/// attached.
pub fn xdp_replace(ifindex: i32, new_fd: RawFd, expected_fd: RawFd, flags: u32) -> Result<()> {
    let mut msg = Message::new(RTM_SETLINK, NLM_F_ACK);
    msg.put(&ifinfomsg(ifindex));
    msg.begin(IFLA_XDP | NLA_F_NESTED);
    msg.attr(IFLA_XDP_FD, &(new_fd as i32 as u32).to_ne_bytes());
    msg.attr(IFLA_XDP_FLAGS, &(flags | XDP_FLAGS_REPLACE).to_ne_bytes());
    msg.attr(IFLA_XDP_EXPECTED_FD, &(expected_fd as u32).to_ne_bytes());
    msg.end();
    execute(msg.finish()).map(|_| ())
}

/// netlink.LinkXdp: the XDP attributes LinkByIndex reports.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LinkXdp {
    pub attached: bool,
    pub attach_mode: u8,
    pub flags: u32,
    pub prog_id: u32,
}

/// The XDP state of a link (LinkByIndex(ifindex).Attrs().Xdp).
pub fn link_xdp(ifindex: i32) -> Result<LinkXdp> {
    let mut msg = Message::new(RTM_GETLINK, NLM_F_ACK);
    msg.put(&ifinfomsg(ifindex));
    let mut xdp = LinkXdp::default();
    for (msg_type, body) in execute(msg.finish())? {
        if msg_type != RTM_NEWLINK || body.len() < 16 {
            continue;
        }
        for (t, v) in attrs(&body, 16) {
            if t != IFLA_XDP {
                continue;
            }
            for (xt, xv) in attrs(v, 0) {
                match xt {
                    IFLA_XDP_ATTACHED => {
                        xdp.attach_mode = xv.first().copied().unwrap_or(0);
                        xdp.attached = xdp.attach_mode != XDP_ATTACHED_NONE;
                    }
                    IFLA_XDP_FLAGS => xdp.flags = attr_u32(xv),
                    IFLA_XDP_PROG_ID => xdp.prog_id = attr_u32(xv),
                    _ => {}
                }
            }
        }
    }
    Ok(xdp)
}

/// if_nametoindex.
pub fn ifindex(name: &str) -> Result<i32> {
    let cname = std::ffi::CString::new(name).map_err(|_| Error::Errno(libc::EINVAL))?;
    // SAFETY: valid C string.
    let index = unsafe { libc::if_nametoindex(cname.as_ptr()) };
    if index == 0 {
        return Err(Error::last_os_error());
    }
    Ok(index as i32)
}
