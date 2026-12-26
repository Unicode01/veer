//! Multicast subscriptions: github.com/vishvananda/netlink v1.3.1
//! `LinkSubscribeWithOptions`, `AddrSubscribeWithOptions`,
//! `RouteSubscribeWithOptions` and `NeighSubscribeWithOptions`, and the raw
//! group sockets of internal/app/procmgr_plugin_netevents_linux.go. Linux
//! only.
//!
//! A typed subscription reads on a thread of its own and sends updates into
//! a tokio channel with `blocking_send`, so the receiver is async. As in Go:
//! the subscription's socket is opened before the call returns (its error is
//! the call's error); a receive error, ENOBUFS included ("Receive failed: no
//! buffer space available"), goes to the error callback and ends the
//! subscription, which closes the channel; other errors are reported and
//! skipped. Dropping or closing the [`Subscription`] is Go's `done` channel:
//! the reader stops (reporting "Receive failed: use of closed file" to the
//! callback, as Go does after closing the socket) and the channel closes.

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, Result};
use tokio::sync::mpsc;

use super::addr::{self, AddrUpdate};
use super::netns::{self, NsHandle};
use super::nl::{self, IfInfomsg, NetlinkMessage, NetlinkRequest, NlMsghdr};
use super::qdisc::{self, QdiscUpdate};
use super::route::{self, RouteUpdate};
use super::socket::NetlinkSocket;
use super::{handle, neigh, DumpInterrupted, Errno, Link, NeighUpdate};

/// Go `netlink.LinkUpdate`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkUpdate {
    pub ifinfomsg: IfInfomsg,
    pub header: NlMsghdr,
    pub link: Link,
}

/// The options common to Go's `*SubscribeOptions`.
#[derive(Default)]
pub struct SubscribeOptions<'a> {
    /// Go `Namespace`: the socket is opened in this namespace.
    pub namespace: Option<&'a NsHandle>,
    /// Go `ErrorCallback`.
    pub error_callback: Option<Box<dyn Fn(anyhow::Error) + Send + Sync>>,
    /// Go `ListExisting`: dump the current objects first.
    pub list_existing: bool,
    /// Go `ReceiveBufferSize` (0 leaves the default).
    pub receive_buffer_size: i32,
    /// Go `ReceiveBufferForceSize`: SO_RCVBUFFORCE instead of SO_RCVBUF.
    pub receive_buffer_force_size: bool,
    /// Go `ReceiveTimeout`.
    pub receive_timeout: Option<Duration>,
}

/// A running subscription. Dropping it stops the reader (Go's `done`).
pub struct Subscription {
    stop: Arc<OwnedFd>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Subscription {
    /// Stops the reader and waits for it.
    pub fn close(mut self) {
        self.stop_reader();
    }

    fn stop_reader(&mut self) {
        let one: u64 = 1;
        // SAFETY: writing 8 bytes to an eventfd.
        unsafe { libc::write(self.stop.as_raw_fd(), &one as *const u64 as *const libc::c_void, 8) };
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

impl Drop for Subscription {
    fn drop(&mut self) {
        self.stop_reader();
    }
}

fn new_eventfd() -> Result<OwnedFd> {
    // SAFETY: eventfd(2) with constant flags; the result is checked.
    let raw = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC) };
    if raw < 0 {
        return Err(anyhow::Error::new(Errno(io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO))));
    }
    // SAFETY: raw is a fresh descriptor we own.
    Ok(unsafe { OwnedFd::from_raw_fd(raw) })
}

/// Waits until the socket is readable or `stop` fires (or the receive
/// timeout passes, which surfaces as EAGAIN from the receive). True when
/// stopped.
fn wait_readable(sock: RawFd, stop: RawFd, timeout: Option<Duration>) -> bool {
    let mut fds = [libc::pollfd { fd: sock, events: libc::POLLIN, revents: 0 }, libc::pollfd { fd: stop, events: libc::POLLIN, revents: 0 }];
    let timeout_ms = timeout.map(|d| d.as_millis().min(i32::MAX as u128) as i32).unwrap_or(-1);
    loop {
        // SAFETY: fds is a valid array of two pollfd.
        let rc = unsafe { libc::poll(fds.as_mut_ptr(), 2, timeout_ms) };
        if rc < 0 && io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        return fds[1].revents != 0;
    }
}

type Handler<T> = Box<dyn FnMut(&NetlinkMessage, &mut dyn FnMut(anyhow::Error)) -> Step<T> + Send>;

/// What a message means to a subscription.
enum Step<T> {
    Skip,
    Deliver(T),
    /// End the subscription (after the error was reported).
    End,
}

/// Opens the subscription socket (Go `nl.SubscribeAt`) and applies the
/// options.
fn open_subscription(groups: &[u32], options: &SubscribeOptions<'_>) -> Result<NetlinkSocket> {
    let s = netns::execute_in_netns(options.namespace, || NetlinkSocket::subscribe(nl::NETLINK_ROUTE, groups))??;
    if let Some(timeout) = options.receive_timeout {
        s.set_receive_timeout(timeout)?;
    }
    if options.receive_buffer_size != 0 {
        s.set_receive_buffer_size(options.receive_buffer_size, options.receive_buffer_force_size)?;
    }
    Ok(s)
}

fn spawn_reader<T: Send + 'static>(
    s: Arc<NetlinkSocket>,
    tx: mpsc::Sender<T>,
    error_callback: Option<Box<dyn Fn(anyhow::Error) + Send + Sync>>,
    receive_timeout: Option<Duration>,
    mut handler: Handler<T>,
    name: &str,
) -> Result<Subscription> {
    let stop = Arc::new(new_eventfd()?);
    let stop_fd = stop.clone();
    let thread = std::thread::Builder::new()
        .name(format!("netlink-{name}"))
        .spawn(move || {
            let report = |err: anyhow::Error| {
                if let Some(cb) = &error_callback {
                    cb(err);
                }
            };
            loop {
                if wait_readable(s.fd(), stop_fd.as_raw_fd(), receive_timeout) {
                    report(anyhow!("Receive failed: use of closed file"));
                    return;
                }
                let (msgs, from) = match s.receive() {
                    Ok(v) => v,
                    Err(err) => {
                        report(anyhow!("Receive failed: {err:#}"));
                        return;
                    }
                };
                if from != nl::PID_KERNEL {
                    report(anyhow!("Wrong sender portid {from}, expected {}", nl::PID_KERNEL));
                    continue;
                }
                for m in &msgs {
                    let mut cb = |err: anyhow::Error| report(err);
                    match handler(m, &mut cb) {
                        Step::Skip => {}
                        Step::Deliver(update) => {
                            if !send_or_stop(&tx, update, stop_fd.as_raw_fd()) {
                                return;
                            }
                        }
                        Step::End => return,
                    }
                }
            }
        })
        .map_err(|e| anyhow!("start netlink {name} reader: {e}"))?;
    Ok(Subscription { stop, thread: Some(thread) })
}

/// Sends `update`, waiting while the channel is full. False when the
/// receiver is gone or the subscription is stopped while waiting: a plain
/// `blocking_send` would keep the reader on a full channel nobody drains,
/// and `Subscription`'s drop, which joins the reader, would then hang (Go
/// only leaked the goroutine there).
fn send_or_stop<T>(tx: &mpsc::Sender<T>, mut update: T, stop: RawFd) -> bool {
    loop {
        match tx.try_send(update) {
            Ok(()) => return true,
            Err(mpsc::error::TrySendError::Closed(_)) => return false,
            Err(mpsc::error::TrySendError::Full(back)) => {
                update = back;
                let mut fds = [libc::pollfd { fd: stop, events: libc::POLLIN, revents: 0 }];
                // SAFETY: fds is a valid array of one pollfd.
                let rc = unsafe { libc::poll(fds.as_mut_ptr(), 1, 10) };
                if rc > 0 && fds[0].revents != 0 {
                    return false;
                }
            }
        }
    }
}

#[cfg(test)]
mod send_tests {
    use super::*;

    #[test]
    fn a_full_channel_does_not_keep_a_stopped_reader() {
        let (tx, mut rx) = mpsc::channel::<u32>(1);
        tx.try_send(1).unwrap();
        let stop = Arc::new(new_eventfd().unwrap());
        let stop_fd = stop.clone();
        let reader = std::thread::spawn(move || send_or_stop(&tx, 2, stop_fd.as_raw_fd()));
        std::thread::sleep(Duration::from_millis(50));
        let one: u64 = 1;
        // SAFETY: writing 8 bytes to an eventfd.
        unsafe { libc::write(stop.as_raw_fd(), &one as *const u64 as *const libc::c_void, 8) };
        assert!(!reader.join().unwrap(), "stopped while the channel was full");
        assert_eq!(rx.try_recv().unwrap(), 1);

        let (tx, mut rx) = mpsc::channel::<u32>(1);
        let stop = new_eventfd().unwrap();
        assert!(send_or_stop(&tx, 3, stop.as_raw_fd()));
        assert_eq!(rx.try_recv().unwrap(), 3);
        drop(rx);
        assert!(!send_or_stop(&tx, 4, stop.as_raw_fd()), "receiver gone");
    }
}

/// Go's handling of DONE/ERROR messages in the link, address and route
/// readers: DONE skipped, ERROR 0 skipped, other errors reported.
fn done_or_error(m: &NetlinkMessage, report: &mut dyn FnMut(anyhow::Error)) -> bool {
    if m.header.ty == nl::NLMSG_DONE {
        return true;
    }
    if m.header.ty == nl::NLMSG_ERROR {
        let errno = nl::message_errno(&m.data);
        if errno != 0 {
            report(anyhow!("error message: {}", Errno(-errno)));
        }
        return true;
    }
    false
}

/// Go `netlink.LinkSubscribeWithOptions(ch, done, options)`.
pub fn link_subscribe_with_options(tx: mpsc::Sender<LinkUpdate>, options: SubscribeOptions<'_>) -> Result<Subscription> {
    let s = open_subscription(&[nl::RTNLGRP_LINK], &options)?;
    if options.list_existing {
        let mut req = NetlinkRequest::new(nl::RTM_GETLINK, nl::NLM_F_DUMP);
        req.add_data(IfInfomsg::new(0).data());
        s.send(&req)?;
    }
    let handler: Handler<LinkUpdate> = Box::new(|m, report| {
        if m.header.flags & nl::NLM_F_DUMP_INTR != 0 {
            report(anyhow::Error::new(DumpInterrupted));
        }
        if done_or_error(m, report) {
            return Step::Skip;
        }
        let ifinfomsg = IfInfomsg::deserialize(&m.data);
        match handle::link_deserialize(&m.data) {
            Ok(link) => Step::Deliver(LinkUpdate { ifinfomsg, header: m.header, link }),
            Err(err) => {
                report(err);
                Step::Skip
            }
        }
    });
    spawn_reader(Arc::new(s), tx, options.error_callback, options.receive_timeout, handler, "link")
}

/// Go `netlink.AddrSubscribeWithOptions(ch, done, options)`.
pub fn addr_subscribe_with_options(tx: mpsc::Sender<AddrUpdate>, options: SubscribeOptions<'_>) -> Result<Subscription> {
    let s = open_subscription(&[nl::RTNLGRP_IPV4_IFADDR, nl::RTNLGRP_IPV6_IFADDR], &options)?;
    if options.list_existing {
        let mut req = NetlinkRequest::new(nl::RTM_GETADDR, nl::NLM_F_DUMP);
        req.add_data(IfInfomsg::new(0).data());
        s.send(&req)?;
    }
    let handler: Handler<AddrUpdate> = Box::new(|m, report| {
        if done_or_error(m, report) {
            return Step::Skip;
        }
        if m.header.ty != nl::RTM_NEWADDR && m.header.ty != nl::RTM_DELADDR {
            report(anyhow!("bad message type: {}", m.header.ty));
            return Step::Skip;
        }
        match addr::parse_addr_message(&m.data) {
            Ok((addr, _)) => match addr.ipnet {
                Some(ipnet) => Step::Deliver(AddrUpdate {
                    link_address: ipnet,
                    link_index: addr.link_index,
                    new_addr: m.header.ty == nl::RTM_NEWADDR,
                    flags: addr.flags,
                    scope: addr.scope,
                    prefered_lft: addr.prefered_lft,
                    valid_lft: addr.valid_lft,
                }),
                // Go dereferences a nil IPNet here and panics; the kernel
                // always sends an address.
                None => Step::Skip,
            },
            Err(err) => {
                report(anyhow!("could not parse address: {err:#}"));
                Step::Skip
            }
        }
    });
    spawn_reader(Arc::new(s), tx, options.error_callback, options.receive_timeout, handler, "addr")
}

/// Go `netlink.RouteSubscribeWithOptions(ch, done, options)`.
pub fn route_subscribe_with_options(tx: mpsc::Sender<RouteUpdate>, options: SubscribeOptions<'_>) -> Result<Subscription> {
    let s = open_subscription(&[nl::RTNLGRP_IPV4_ROUTE, nl::RTNLGRP_IPV6_ROUTE], &options)?;
    if options.list_existing {
        let mut req = NetlinkRequest::new(nl::RTM_GETROUTE, nl::NLM_F_DUMP);
        req.add_data(IfInfomsg::new(0).data());
        s.send(&req)?;
    }
    let handler: Handler<RouteUpdate> = Box::new(|m, report| {
        if m.header.flags & nl::NLM_F_DUMP_INTR != 0 {
            report(anyhow::Error::new(DumpInterrupted));
        }
        if done_or_error(m, report) {
            return Step::Skip;
        }
        match route::deserialize_route(&m.data) {
            Ok(route) => Step::Deliver(RouteUpdate {
                ty: m.header.ty,
                nl_flags: m.header.flags & (nl::NLM_F_REPLACE | nl::NLM_F_EXCL | nl::NLM_F_CREATE | nl::NLM_F_APPEND),
                route,
            }),
            Err(err) => {
                report(err);
                Step::Skip
            }
        }
    });
    spawn_reader(Arc::new(s), tx, options.error_callback, options.receive_timeout, handler, "route")
}

/// Qdisc notifications (`RTNLGRP_TC`): every qdisc added, changed or
/// deleted on any link, `clsact` and child qdiscs included, and the filters
/// on qdiscs other than `clsact` and `ingress` (`QdiscUpdate::is_filter`);
/// the class messages of the same group are skipped. Not in Go.
pub fn qdisc_subscribe_with_options(tx: mpsc::Sender<QdiscUpdate>, options: SubscribeOptions<'_>) -> Result<Subscription> {
    let s = open_subscription(&[nl::RTNLGRP_TC], &options)?;
    if options.list_existing {
        let mut req = NetlinkRequest::new(nl::RTM_GETQDISC, nl::NLM_F_DUMP);
        req.add_data(nl::RequestData::Raw(qdisc::Tcmsg::default().serialize()));
        s.send(&req)?;
    }
    let handler: Handler<QdiscUpdate> = Box::new(|m, report| {
        if done_or_error(m, report) {
            return Step::Skip;
        }
        match qdisc::qdisc_update(m.header.ty, &m.data) {
            Some(Ok(update)) => Step::Deliver(update),
            Some(Err(err)) => {
                report(anyhow!("could not parse qdisc: {err:#}"));
                Step::Skip
            }
            None => Step::Skip,
        }
    });
    spawn_reader(Arc::new(s), tx, options.error_callback, options.receive_timeout, handler, "qdisc")
}

/// Go `netlink.NeighSubscribeWithOptions(ch, done, options)`: neighbours of
/// every family, bridge FDB entries included. Unlike the other readers, an
/// error message or an entry that does not parse ends it.
pub fn neigh_subscribe_with_options(tx: mpsc::Sender<NeighUpdate>, options: SubscribeOptions<'_>) -> Result<Subscription> {
    let s = Arc::new(open_subscription(&[nl::RTNLGRP_NEIGH], &options)?);
    let make_request = |s: &NetlinkSocket, family: u8| -> Result<()> {
        let mut req = NetlinkRequest::new(nl::RTM_GETNEIGH, nl::NLM_F_DUMP);
        req.add_data(nl::RequestData::Raw(neigh::Ndmsg { family, ..Default::default() }.serialize()));
        s.send(&req)
    };
    let mut list_existing = options.list_existing;
    if list_existing {
        make_request(&s, super::AF_UNSPEC as u8)?;
    }
    let sender = s.clone();
    let handler: Handler<NeighUpdate> = Box::new(move |m, report| {
        if m.header.flags & nl::NLM_F_DUMP_INTR != 0 {
            report(anyhow::Error::new(DumpInterrupted));
        }
        if m.header.ty == nl::NLMSG_DONE {
            if list_existing {
                if let Err(err) = make_request(&sender, super::AF_BRIDGE as u8) {
                    report(err);
                    return Step::End;
                }
                list_existing = false;
            }
            return Step::Skip;
        }
        if m.header.ty == nl::NLMSG_ERROR {
            let errno = nl::message_errno(&m.data);
            if errno == 0 {
                return Step::Skip;
            }
            report(anyhow::Error::new(Errno(-errno)));
            return Step::End;
        }
        match handle::neigh_deserialize(&m.data) {
            Ok(neigh) => Step::Deliver(NeighUpdate { ty: m.header.ty, neigh }),
            Err(err) => {
                report(err);
                Step::End
            }
        }
    });
    spawn_reader(s, tx, options.error_callback, options.receive_timeout, handler, "neigh")
}

/// A raw multicast socket of internal/app/procmgr_plugin_netevents_linux.go
/// (`openNetlinkGroups`): non-blocking, bound without groups, joined to each
/// group with NETLINK_ADD_MEMBERSHIP, SO_RCVBUF best effort. Read it with
/// [`GroupSocket::recv`]; ENOBUFS there means events were lost.
#[derive(Debug)]
pub struct GroupSocket {
    fd: OwnedFd,
}

impl GroupSocket {
    pub fn fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }

    /// One read (Go `file.Read`): Err(WouldBlock) when nothing is queued,
    /// an error with `raw_os_error() == Some(ENOBUFS)` after an overrun.
    pub fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        // SAFETY: buf is a writable buffer of its length.
        let rc = unsafe { libc::recv(self.fd(), buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0) };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(rc as usize)
    }
}

impl std::os::fd::AsFd for GroupSocket {
    fn as_fd(&self) -> std::os::fd::BorrowedFd<'_> {
        std::os::fd::AsFd::as_fd(&self.fd)
    }
}

impl AsRawFd for GroupSocket {
    fn as_raw_fd(&self) -> RawFd {
        self.fd()
    }
}

/// Go `openNetlinkGroups(protocol, groups...)` with the receive buffer size
/// it sets afterwards (`pluginNetEventReceiveBuffer`, 1 MiB).
pub fn open_netlink_groups(protocol: i32, groups: &[u32], receive_buffer: i32) -> Result<GroupSocket> {
    // SAFETY: socket(2) with constant arguments; the result is checked.
    let raw = unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_RAW | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK, protocol) };
    if raw < 0 {
        return Err(anyhow::Error::new(Errno(io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO))));
    }
    // SAFETY: raw is a fresh descriptor we own.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    // SAFETY: an all-zero sockaddr_nl is valid.
    let mut lsa: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    lsa.nl_family = libc::AF_NETLINK as libc::sa_family_t;
    // SAFETY: lsa is a valid sockaddr_nl.
    if unsafe { libc::bind(fd.as_raw_fd(), &lsa as *const libc::sockaddr_nl as *const libc::sockaddr, std::mem::size_of::<libc::sockaddr_nl>() as u32) } < 0 {
        return Err(anyhow::Error::new(Errno(io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO))));
    }
    for &group in groups {
        let value = group as libc::c_int;
        // SAFETY: NETLINK_ADD_MEMBERSHIP takes an int.
        if unsafe { libc::setsockopt(fd.as_raw_fd(), 270, 1, &value as *const libc::c_int as *const libc::c_void, 4) } < 0 {
            return Err(anyhow::Error::new(Errno(io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO))));
        }
    }
    let size = receive_buffer as libc::c_int;
    // SAFETY: SO_RCVBUF takes an int; failure is ignored as in Go.
    unsafe { libc::setsockopt(fd.as_raw_fd(), libc::SOL_SOCKET, libc::SO_RCVBUF, &size as *const libc::c_int as *const libc::c_void, 4) };
    Ok(GroupSocket { fd })
}

/// Go `syscall.ParseNetlinkMessage` for what [`GroupSocket::recv`] read.
pub fn parse_netlink_messages(b: &[u8]) -> Result<Vec<NetlinkMessage>> {
    nl::parse_netlink_message(b).map_err(|_| anyhow::Error::new(Errno(libc::EINVAL)))
}
