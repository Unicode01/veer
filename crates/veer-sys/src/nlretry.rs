//! Port of internal/nlretry (nlretry_linux.go): netlink dumps retried while
//! the kernel reports them interrupted.
//!
//! A dump that ran while the kernel changed the table comes back flagged
//! (NLM_F_DUMP_INTR): the netlink layer then fails with [`DumpInterrupted`],
//! and the result may miss entries or hold stale ones. On a router whose
//! guests start and stop, interfaces and neighbours change all the time, so
//! a single dump failing that way is routine: the panel answered such a
//! request with HTTP 500 and a reconcile failed over it. [`do_retry`] dumps
//! again a few times before it gives up and returns the error.
//!
//! The wrappers over the netlink dumps (and addr_linux.go's per-link
//! address dump) are Linux only.

use std::fmt;
use std::time::Duration;

use anyhow::Result;

/// Go `netlink.ErrDumpInterrupted`: NLM_F_DUMP_INTR was set in a reply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DumpInterrupted;

impl fmt::Display for DumpInterrupted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("results may be incomplete or inconsistent")
    }
}

impl std::error::Error for DumpInterrupted {}

/// Go `errors.Is(err, netlink.ErrDumpInterrupted)`.
pub fn is_dump_interrupted(err: &anyhow::Error) -> bool {
    err.chain().any(|e| e.is::<DumpInterrupted>())
}

/// Bounds the retries: with the backoff below, the last dump starts about
/// 127 ms after the first.
pub const ATTEMPTS: u32 = 8;

/// Go `nlretry.Do`: runs `dump` until it is not interrupted, up to
/// [`ATTEMPTS`] times, and returns its first uninterrupted result. Any other
/// error ends it at once. It sleeps between attempts (1, 2, 4, ... ms,
/// about 127 ms at most) with `std::thread::sleep`: like every netlink call
/// of this crate it blocks, so async callers run it in
/// `tokio::task::spawn_blocking`.
pub fn do_retry<T>(mut dump: impl FnMut() -> Result<T>) -> Result<T> {
    let mut last_err = None;
    for attempt in 0..ATTEMPTS {
        match dump() {
            Ok(value) => return Ok(value),
            Err(err) if !is_dump_interrupted(&err) => return Err(err),
            Err(err) => last_err = Some(err),
        }
        if attempt + 1 < ATTEMPTS {
            std::thread::sleep(Duration::from_millis(1 << attempt));
        }
    }
    Err(last_err.expect("ATTEMPTS > 0"))
}

#[cfg(target_os = "linux")]
pub use linux::*;

#[cfg(target_os = "linux")]
mod linux {
    //! Port of internal/nlretry/nlretry_linux.go's wrappers and addr_linux.go.
    //!
    //! `netlink::addr_list(link, family)` dumps every address in the
    //! namespace and drops the other links' in user space: the request never
    //! carries the link's index. A host with many guest taps then pays for
    //! all of their addresses on every single-link read, and a loop over the
    //! links pays for them once per link. With NETLINK_GET_STRICT_CHK set
    //! (Linux 4.20+) the kernel honours ifa_index and dumps that one device,
    //! so [`addr_list`] asks for it that way and keeps the full dump for
    //! kernels that refuse.

    use std::collections::HashMap;
    use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

    use anyhow::Result;

    use super::do_retry;
    use crate::netlink::{self, addr, nl, socket, Addr, Link, Neigh, Route, Rule};

    /// Set once the kernel turned the strict per-link dump down, so later
    /// reads go straight to the full dump.
    pub(crate) static STRICT_ADDR_DUMP_REFUSED: AtomicBool = AtomicBool::new(false);

    /// A refusal of the strict request itself, as opposed to an error the
    /// full dump would hit as well.
    #[derive(Debug)]
    pub(crate) struct StrictAddrDumpRefused(pub(crate) anyhow::Error);

    impl std::fmt::Display for StrictAddrDumpRefused {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "strict address dump: {:#}", self.0)
        }
    }

    impl std::error::Error for StrictAddrDumpRefused {}

    /// Go `nlretry.LinkList`.
    pub fn link_list() -> Result<Vec<Link>> {
        do_retry(netlink::link_list)
    }

    /// Go `nlretry.LinkByName` (it dumps all links on kernels that cannot
    /// look one up by name).
    pub fn link_by_name(name: &str) -> Result<Link> {
        do_retry(|| netlink::link_by_name(name))
    }

    /// Go `nlretry.RouteList`.
    pub fn route_list(link: Option<&Link>, family: i32) -> Result<Vec<Route>> {
        do_retry(|| netlink::route_list(link, family))
    }

    /// Go `nlretry.RouteListFiltered`.
    pub fn route_list_filtered(family: i32, filter: Option<&Route>, filter_mask: u64) -> Result<Vec<Route>> {
        do_retry(|| netlink::route_list_filtered(family, filter, filter_mask))
    }

    /// Go `nlretry.NeighList`.
    pub fn neigh_list(link_index: i32, family: i32) -> Result<Vec<Neigh>> {
        do_retry(|| netlink::neigh_list(link_index, family))
    }

    /// Go `nlretry.NeighProxyList`.
    pub fn neigh_proxy_list(link_index: i32, family: i32) -> Result<Vec<Neigh>> {
        do_retry(|| netlink::neigh_proxy_list(link_index, family))
    }

    /// Go `nlretry.RuleList`.
    pub fn rule_list(family: i32) -> Result<Vec<Rule>> {
        do_retry(|| netlink::rule_list(family))
    }

    /// Go `nlretry.AddrList`: for a link with a known index only that
    /// link's addresses are dumped.
    pub fn addr_list(link: Option<&Link>, family: i32) -> Result<Vec<Addr>> {
        if let Some(link) = link {
            let index = link.attrs.index;
            if index > 0 && !STRICT_ADDR_DUMP_REFUSED.load(Ordering::Relaxed) {
                match do_retry(|| link_addr_list(index, family)) {
                    Err(err) if err.chain().any(|e| e.is::<StrictAddrDumpRefused>()) => STRICT_ADDR_DUMP_REFUSED.store(true, Ordering::Relaxed),
                    other => return other,
                }
            }
        }
        do_retry(|| netlink::addr_list(link, family))
    }

    /// Go `nlretry.AddrsByLinkIndex`: one dump of the namespace's addresses,
    /// grouped by link index.
    pub fn addrs_by_link_index(family: i32) -> Result<HashMap<i32, Vec<Addr>>> {
        let addrs = do_retry(|| netlink::addr_list(None, family))?;
        let mut out: HashMap<i32, Vec<Addr>> = HashMap::new();
        for addr in addrs {
            out.entry(addr.link_index).or_default().push(addr);
        }
        Ok(out)
    }

    /// The addresses of one link, dumped on a fresh strict socket in the
    /// calling thread's namespace.
    pub(crate) fn link_addr_list(index: i32, family: i32) -> Result<Vec<Addr>> {
        let s = socket::NetlinkSocket::new(nl::NETLINK_ROUTE)?;
        if let Err(err) = s.set_strict_check() {
            return Err(anyhow::Error::new(StrictAddrDumpRefused(err)));
        }
        s.set_send_timeout(socket::SOCKET_TIMEOUT)?;
        s.set_receive_timeout(socket::SOCKET_TIMEOUT)?;
        let sh = socket::SocketHandle { seq: AtomicU32::new(0), socket: s };

        let mut req = addr::addr_list_request(family);
        req.data.clear();
        let mut msg = nl::IfAddrmsg::new(family as u8);
        msg.index = index as u32;
        req.add_data(msg.data());
        let msgs = match socket::execute(&mut req, nl::NETLINK_ROUTE, nl::RTM_NEWADDR, Some(&sh)) {
            Ok(msgs) => msgs,
            Err(err) => {
                // The full dump of a link that is gone finds nothing; the
                // strict one fails on the index instead.
                if netlink::errno_is(&err, libc::ENODEV) {
                    return Ok(Vec::new());
                }
                if netlink::errno_is(&err, libc::EINVAL) || netlink::errno_is(&err, libc::EOPNOTSUPP) {
                    return Err(anyhow::Error::new(StrictAddrDumpRefused(err)));
                }
                return Err(err);
            }
        };
        let mut res = Vec::new();
        for m in &msgs {
            let (addr, msg_family) = addr::parse_addr_message(m)?;
            // A kernel that ignores ifa_index for some family dumps them
            // all: filter as the full dump does.
            if addr.link_index != index {
                continue;
            }
            if family != netlink::FAMILY_ALL && msg_family != family {
                continue;
            }
            res.push(addr);
        }
        Ok(res)
    }

    /// Port of internal/nlretry/addr_linux_test.go.
    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::netlink::{netns, LinkAttrs, LinkKind};

        fn same_addrs(label: &str, got: &[Addr], want: &[Addr]) {
            assert_eq!(got, want, "{label}: per-link dump vs full dump");
        }

        const FAMILIES: [i32; 3] = [netlink::FAMILY_ALL, netlink::FAMILY_V4, netlink::FAMILY_V6];

        #[test]
        fn addr_list_matches_the_full_dump_on_loopback() {
            let Ok(lo) = netlink::link_by_name("lo") else {
                eprintln!("no loopback");
                return;
            };
            for family in FAMILIES {
                let want = netlink::addr_list(Some(&lo), family).expect("full dump");
                let got = addr_list(Some(&lo), family).expect("AddrList");
                same_addrs("lo", &got, &want);
            }
            if STRICT_ADDR_DUMP_REFUSED.load(Ordering::Relaxed) {
                eprintln!("kernel refused the strict per-link dump; the full dump was used");
            }
        }

        #[test]
        fn link_addr_list_of_a_missing_link_is_empty() {
            match link_addr_list(1 << 30, netlink::FAMILY_ALL) {
                Err(err) if err.chain().any(|e| e.is::<StrictAddrDumpRefused>()) => eprintln!("kernel refused the strict dump: {err:#}"),
                Ok(addrs) => assert!(addrs.is_empty(), "linkAddrList(missing) = {addrs:?}"),
                Err(err) => panic!("linkAddrList(missing) = {err:#}; want nothing"),
            }
        }

        /// The per-link dump must return what the full dump returns for every
        /// address shape the parser distinguishes: a plain IPv4 prefix, an
        /// IPv4 address with a peer, a label, an IPv6 prefix and an IPv6
        /// address with a peer, while the addresses of other links stay out.
        #[test]
        #[ignore = "needs root for a network namespace (run on the test box)"]
        fn addr_list_matches_the_full_dump_on_every_address_shape() {
            std::thread::spawn(|| {
                netns::new().expect("new network namespace");
                let add = |name: &str| {
                    let mut l = netlink::Link::new(LinkAttrs { name: name.into(), ..Default::default() }, LinkKind::Dummy);
                    netlink::link_add(&mut l).unwrap_or_else(|e| panic!("add {name}: {e:#}"));
                    let l = netlink::link_by_name(name).unwrap();
                    netlink::link_set_up(&l).unwrap();
                    l
                };
                let addr = |l: &netlink::Link, cidr: &str, peer: &str, label: &str| {
                    let mut a = netlink::parse_addr(cidr).unwrap();
                    if !peer.is_empty() {
                        a.peer = Some(crate::goip::parse_cidr(peer).unwrap().1);
                    }
                    a.label = label.into();
                    a.flags = netlink::addr::IFA_F_NODAD;
                    netlink::addr_add(Some(l), &mut a).unwrap_or_else(|e| panic!("add {cidr} on {}: {e:#}", l.attrs.name));
                };
                let first = add("nlrtest0");
                let second = add("nlrtest1");
                addr(&first, "192.0.2.1/24", "", "nlrtest0:a");
                addr(&first, "198.51.100.1/32", "198.51.100.2/32", "");
                addr(&first, "2001:db8::1/64", "", "");
                addr(&first, "2001:db8:1::1/128", "2001:db8:1::2/128", "");
                addr(&second, "203.0.113.1/24", "", "");
                addr(&second, "2001:db8:2::1/64", "", "");

                for l in [&first, &second] {
                    for family in FAMILIES {
                        let want = netlink::addr_list(Some(l), family).unwrap();
                        let got = addr_list(Some(l), family).unwrap();
                        same_addrs(&l.attrs.name, &got, &want);
                        assert!(got.iter().all(|a| a.link_index == l.attrs.index), "{} got another link's address", l.attrs.name);
                    }
                }
                assert!(!STRICT_ADDR_DUMP_REFUSED.load(Ordering::Relaxed), "kernel refused the strict per-link dump");
                let first_all = netlink::addr_list(Some(&first), netlink::FAMILY_ALL).unwrap();
                assert_eq!(first_all.len(), 4 + 1, "four addresses and the link-local one");
                let by_index = addrs_by_link_index(netlink::FAMILY_ALL).unwrap();
                for l in [&first, &second] {
                    let want = netlink::addr_list(Some(l), netlink::FAMILY_ALL).unwrap();
                    same_addrs(&format!("grouped {}", l.attrs.name), by_index.get(&l.attrs.index).map(Vec::as_slice).unwrap_or_default(), &want);
                }
            })
            .join()
            .unwrap();
        }
    }
}

#[cfg(test)]
mod tests {
    use anyhow::anyhow;

    use super::*;

    #[test]
    fn do_retries_an_interrupted_dump() {
        let mut calls = 0;
        let got = do_retry(|| {
            calls += 1;
            if calls < 3 {
                return Err(anyhow::Error::new(DumpInterrupted));
            }
            Ok(7)
        });
        assert_eq!(got.unwrap(), 7);
        assert_eq!(calls, 3);
    }

    #[test]
    fn do_returns_other_errors_at_once() {
        let mut calls = 0;
        let err = do_retry::<i32>(|| {
            calls += 1;
            Err(anyhow!("no such device"))
        })
        .unwrap_err();
        assert_eq!(err.to_string(), "no such device");
        assert_eq!(calls, 1);
    }

    #[test]
    fn do_gives_up_after_its_attempts() {
        let mut calls = 0;
        let err = do_retry::<Vec<i32>>(|| {
            calls += 1;
            Err(anyhow::Error::new(DumpInterrupted).context("link list"))
        })
        .unwrap_err();
        assert!(is_dump_interrupted(&err));
        assert_eq!(calls, ATTEMPTS);
    }
}
