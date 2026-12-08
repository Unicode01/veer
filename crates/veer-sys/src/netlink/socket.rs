//! Netlink sockets and request execution: github.com/vishvananda/netlink
//! v1.3.1 nl/nl_linux.go (`NetlinkSocket`, `Subscribe`, `Execute`,
//! `ExecuteIter`). Linux only.
//!
//! Go's sockets are non-blocking with a 60 s deadline per send and receive
//! (`SocketTimeoutTv`); here they are blocking with SO_SNDTIMEO/SO_RCVTIMEO,
//! which ends a wait the same way (EAGAIN).

use std::cell::Cell;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::Mutex;
use std::time::Duration;

use anyhow::{anyhow, Result};

use super::nl::{self, NetlinkMessage, NetlinkRequest};
use super::{DumpInterrupted, Errno};

/// Go `SocketTimeoutTv`: 60 s.
pub const SOCKET_TIMEOUT: Duration = Duration::from_secs(60);

thread_local! {
    /// [`NetlinkSocket::receive`]'s buffer, one per thread.
    static RECEIVE_BUFFER: Cell<Vec<u8>> = const { Cell::new(Vec::new()) };
}

const SOL_NETLINK: libc::c_int = 270;
pub const NETLINK_ADD_MEMBERSHIP: libc::c_int = 1;
pub const NETLINK_EXT_ACK: libc::c_int = 11;
pub const NETLINK_GET_STRICT_CHK: libc::c_int = 12;

fn errno_err(err: io::Error) -> anyhow::Error {
    anyhow::Error::new(Errno(err.raw_os_error().unwrap_or(libc::EIO)))
}

/// Go `nl.NetlinkSocket`.
#[derive(Debug)]
pub struct NetlinkSocket {
    fd: OwnedFd,
    /// The groups the socket was bound to (Go's `lsa`).
    groups: u32,
    lock: Mutex<()>,
}

fn timeval(d: Duration) -> libc::timeval {
    libc::timeval { tv_sec: d.as_secs() as _, tv_usec: d.subsec_micros() as _ }
}

impl NetlinkSocket {
    fn open(protocol: i32, groups: u32) -> Result<NetlinkSocket> {
        // SAFETY: socket(2) with constant arguments; the result is checked.
        let raw = unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_RAW | libc::SOCK_CLOEXEC, protocol) };
        if raw < 0 {
            return Err(errno_err(io::Error::last_os_error()));
        }
        // SAFETY: raw is a fresh descriptor we own.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        // SAFETY: an all-zero sockaddr_nl is valid.
        let mut lsa: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        lsa.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        lsa.nl_groups = groups;
        // SAFETY: lsa is a valid sockaddr_nl of the given size.
        let rc = unsafe { libc::bind(fd.as_raw_fd(), &lsa as *const libc::sockaddr_nl as *const libc::sockaddr, std::mem::size_of::<libc::sockaddr_nl>() as u32) };
        if rc < 0 {
            return Err(errno_err(io::Error::last_os_error()));
        }
        Ok(NetlinkSocket { fd, groups, lock: Mutex::new(()) })
    }

    /// Go `getNetlinkSocket(protocol)`.
    pub fn new(protocol: i32) -> Result<NetlinkSocket> {
        NetlinkSocket::open(protocol, 0)
    }

    /// Go `nl.Subscribe(protocol, groups...)`: bound to the legacy group
    /// bitmask (`1 << (g-1)` for each group).
    pub fn subscribe(protocol: i32, groups: &[u32]) -> Result<NetlinkSocket> {
        let mut mask = 0u32;
        for &g in groups {
            mask |= 1u32.wrapping_shl(g.wrapping_sub(1));
        }
        NetlinkSocket::open(protocol, mask)
    }

    pub fn fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }

    pub fn groups(&self) -> u32 {
        self.groups
    }

    fn set_timeout(&self, opt: libc::c_int, d: Duration) -> Result<()> {
        let tv = timeval(d);
        // SAFETY: tv is a valid timeval for SO_SNDTIMEO/SO_RCVTIMEO.
        let rc = unsafe {
            libc::setsockopt(self.fd(), libc::SOL_SOCKET, opt, &tv as *const libc::timeval as *const libc::c_void, std::mem::size_of::<libc::timeval>() as u32)
        };
        if rc < 0 {
            return Err(errno_err(io::Error::last_os_error()));
        }
        Ok(())
    }

    pub fn set_send_timeout(&self, d: Duration) -> Result<()> {
        self.set_timeout(libc::SO_SNDTIMEO, d)
    }

    pub fn set_receive_timeout(&self, d: Duration) -> Result<()> {
        self.set_timeout(libc::SO_RCVTIMEO, d)
    }

    pub fn set_sockopt_int(&self, level: libc::c_int, opt: libc::c_int, value: libc::c_int) -> Result<()> {
        // SAFETY: value is a valid int option.
        let rc = unsafe { libc::setsockopt(self.fd(), level, opt, &value as *const libc::c_int as *const libc::c_void, std::mem::size_of::<libc::c_int>() as u32) };
        if rc < 0 {
            return Err(errno_err(io::Error::last_os_error()));
        }
        Ok(())
    }

    /// Go `SetReceiveBufferSize(size, force)`.
    pub fn set_receive_buffer_size(&self, size: i32, force: bool) -> Result<()> {
        let opt = if force { libc::SO_RCVBUFFORCE } else { libc::SO_RCVBUF };
        self.set_sockopt_int(libc::SOL_SOCKET, opt, size)
    }

    /// NETLINK_GET_STRICT_CHK (Linux 4.20+).
    pub fn set_strict_check(&self) -> Result<()> {
        self.set_sockopt_int(SOL_NETLINK, NETLINK_GET_STRICT_CHK, 1)
    }

    /// NETLINK_ADD_MEMBERSHIP for a group beyond the 32 of the bind mask.
    pub fn add_membership(&self, group: u32) -> Result<()> {
        self.set_sockopt_int(SOL_NETLINK, NETLINK_ADD_MEMBERSHIP, group as libc::c_int)
    }

    /// Go `GetPid`.
    pub fn pid(&self) -> Result<u32> {
        // SAFETY: an all-zero sockaddr_nl is valid; getsockname fills it.
        let mut lsa: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t;
        // SAFETY: lsa and len describe a writable buffer of the right size.
        let rc = unsafe { libc::getsockname(self.fd(), &mut lsa as *mut libc::sockaddr_nl as *mut libc::sockaddr, &mut len) };
        if rc < 0 {
            return Err(errno_err(io::Error::last_os_error()));
        }
        Ok(lsa.nl_pid)
    }

    /// Go `Send`: the serialized request to the kernel.
    pub fn send(&self, req: &NetlinkRequest) -> Result<()> {
        self.send_bytes(&req.serialize())
    }

    pub fn send_bytes(&self, b: &[u8]) -> Result<()> {
        // SAFETY: an all-zero sockaddr_nl addresses the kernel.
        let mut to: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        to.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        to.nl_groups = self.groups;
        loop {
            // SAFETY: b is a readable buffer and `to` a valid address.
            let rc = unsafe {
                libc::sendto(self.fd(), b.as_ptr() as *const libc::c_void, b.len(), 0, &to as *const libc::sockaddr_nl as *const libc::sockaddr, std::mem::size_of::<libc::sockaddr_nl>() as u32)
            };
            if rc < 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                return Err(errno_err(err));
            }
            return Ok(());
        }
    }

    /// Go `Receive`: one datagram's messages and the sender's port id.
    pub fn receive(&self) -> Result<(Vec<NetlinkMessage>, u32)> {
        // The receive buffer is the thread's, reused: a fresh 64 KiB buffer
        // per datagram is an mmap, 16 page faults and an munmap with musl's
        // allocator (a dump of the links and addresses took five of each).
        let mut rb = RECEIVE_BUFFER.try_with(Cell::take).unwrap_or_default();
        if rb.len() < nl::RECEIVE_BUFFER_SIZE {
            rb.resize(nl::RECEIVE_BUFFER_SIZE, 0);
        }
        let result = self.receive_into(&mut rb);
        let _ = RECEIVE_BUFFER.try_with(|cell| cell.set(rb));
        result
    }

    fn receive_into(&self, rb: &mut [u8]) -> Result<(Vec<NetlinkMessage>, u32)> {
        let (nr, from_pid) = loop {
            // SAFETY: an all-zero sockaddr_nl is valid; recvfrom fills it.
            let mut from: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
            let mut len = std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t;
            // SAFETY: rb is a writable buffer of its length.
            let rc = unsafe {
                libc::recvfrom(self.fd(), rb.as_mut_ptr() as *mut libc::c_void, rb.len(), 0, &mut from as *mut libc::sockaddr_nl as *mut libc::sockaddr, &mut len)
            };
            if rc < 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                return Err(errno_err(err));
            }
            break (rc as usize, from.nl_pid);
        };
        if nr < nl::NLMSG_HDRLEN {
            return Err(anyhow!("Got short response from netlink"));
        }
        let msg_len = nl::nlm_align_of(nr).min(rb.len());
        // The alignment padding past the datagram reads as zeros, as from a
        // fresh buffer, not as the previous datagram's bytes.
        rb[nr..msg_len].fill(0);
        let msgs = nl::parse_netlink_message(&rb[..msg_len]).map_err(|_| anyhow::Error::new(Errno(libc::EINVAL)))?;
        Ok((msgs, from_pid))
    }
}

impl AsRawFd for NetlinkSocket {
    fn as_raw_fd(&self) -> RawFd {
        self.fd()
    }
}

/// Go `nl.SocketHandle`: a socket kept by a `Handle` and its sequence.
#[derive(Debug)]
pub struct SocketHandle {
    pub seq: std::sync::atomic::AtomicU32,
    pub socket: NetlinkSocket,
}

/// Go `ExecuteIter`: sends `req` and hands the payload of every reply of
/// type `res_type` (any type when 0) to `f` until it returns false. With a
/// shared socket (`shared`), the request's sequence comes from the handle and
/// replies of other requests are skipped instead of failing.
pub fn execute_iter(req: &mut NetlinkRequest, protocol: i32, res_type: u16, shared: Option<&SocketHandle>, f: &mut dyn FnMut(&[u8]) -> bool) -> Result<()> {
    let owned;
    let guard;
    let s: &NetlinkSocket = match shared {
        Some(sh) => {
            req.seq = sh.seq.fetch_add(1, std::sync::atomic::Ordering::SeqCst).wrapping_add(1);
            guard = sh.socket.lock.lock().unwrap_or_else(|e| e.into_inner());
            let _ = &guard;
            &sh.socket
        }
        None => {
            owned = NetlinkSocket::new(protocol)?;
            owned.set_send_timeout(SOCKET_TIMEOUT)?;
            owned.set_receive_timeout(SOCKET_TIMEOUT)?;
            &owned
        }
    };
    let shared_socket = shared.is_some();
    s.send(req)?;
    let pid = s.pid()?;
    let mut dump_intr = false;
    let mut deliver = true;
    'done: loop {
        let (msgs, from) = s.receive()?;
        if from != nl::PID_KERNEL {
            return Err(anyhow!("Wrong sender portid {from}, expected {}", nl::PID_KERNEL));
        }
        for m in &msgs {
            if m.header.seq != req.seq {
                if shared_socket {
                    continue;
                }
                return Err(anyhow!("Wrong Seq nr {}, expected {}", m.header.seq, req.seq));
            }
            if m.header.pid != pid {
                continue;
            }
            if m.header.flags & nl::NLM_F_DUMP_INTR != 0 {
                dump_intr = true;
            }
            if m.header.ty == nl::NLMSG_DONE || m.header.ty == nl::NLMSG_ERROR {
                // NLMSG_DONE might have no payload, if so assume no error.
                if m.header.ty == nl::NLMSG_DONE && m.data.is_empty() {
                    break 'done;
                }
                let errno = nl::message_errno(&m.data);
                if errno == 0 {
                    break 'done;
                }
                // Extended ack messages are not requested (Go's
                // EnableErrorMessageReporting is false), so the error is the
                // bare errno.
                return Err(anyhow::Error::new(Errno(-errno)));
            }
            if res_type != 0 && m.header.ty != res_type {
                continue;
            }
            if deliver && !f(&m.data) {
                deliver = false;
            }
            if m.header.flags & nl::NLM_F_MULTI == 0 {
                break 'done;
            }
        }
    }
    if dump_intr {
        return Err(anyhow::Error::new(DumpInterrupted));
    }
    Ok(())
}

/// Go `Execute`: the payloads of the replies.
pub fn execute(req: &mut NetlinkRequest, protocol: i32, res_type: u16, shared: Option<&SocketHandle>) -> Result<Vec<Vec<u8>>> {
    let mut res = Vec::new();
    execute_iter(req, protocol, res_type, shared, &mut |msg| {
        res.push(msg.to_vec());
        true
    })?;
    Ok(res)
}
