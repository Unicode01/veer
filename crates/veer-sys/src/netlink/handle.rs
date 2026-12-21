//! The netlink operations of github.com/vishvananda/netlink v1.3.1:
//! `netlink.Handle` and the package-level functions (which use the package
//! handle: a fresh socket per request in the calling thread's namespace).
//! Linux only.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use anyhow::{anyhow, Result};

use super::nl::{self, NetlinkRequest, RtAttr};
use super::socket::{self, NetlinkSocket, SocketHandle};
use super::{addr, genl, link, neigh, qdisc, route, rule};
use super::{Addr, Errno, GenlFamily, Link, LinkKind, LinkNotFoundError, Ndmsg, Neigh, Route, RouteGetOptions, Rule, FAMILY_ALL};

/// Go `netlink.Handle`. [`Handle::pkg`] is the package handle the free
/// functions of this module use.
#[derive(Debug, Default)]
pub struct Handle {
    sockets: Option<HashMap<i32, SocketHandle>>,
    lookup_by_dump: AtomicBool,
}

static PKG_HANDLE: Handle = Handle { sockets: None, lookup_by_dump: AtomicBool::new(false) };

/// Reads /sys/class/net/<name>/<prop> as Go `readSysPropAsInt64` does.
fn read_sys_prop_as_int64(ifname: &str, prop: &str) -> Option<i64> {
    let contents = std::fs::read_to_string(format!("/sys/class/net/{ifname}/{prop}")).ok()?;
    go_parse_int_base0(contents.trim())
}

/// Go `strconv.ParseInt(s, 0, 64)`.
fn go_parse_int_base0(s: &str) -> Option<i64> {
    let (neg, body) = match s.as_bytes().first() {
        Some(b'-') => (true, &s[1..]),
        Some(b'+') => (false, &s[1..]),
        _ => (false, s),
    };
    let lower = body.to_ascii_lowercase();
    let (radix, digits) = if let Some(rest) = lower.strip_prefix("0x") {
        (16, rest.to_string())
    } else if let Some(rest) = lower.strip_prefix("0o") {
        (8, rest.to_string())
    } else if let Some(rest) = lower.strip_prefix("0b") {
        (2, rest.to_string())
    } else if lower.len() > 1 && lower.starts_with('0') {
        (8, lower[1..].to_string())
    } else {
        (10, lower.clone())
    };
    let digits: String = digits.chars().filter(|&c| c != '_').collect();
    if digits.is_empty() {
        return None;
    }
    let v = i64::from_str_radix(&digits, radix).ok()?;
    Some(if neg { -v } else { v })
}

fn sysfs_reader() -> impl Fn(&str, &str) -> Option<i64> {
    read_sys_prop_as_int64
}

impl Handle {
    /// The package handle (Go `pkgHandle`).
    pub fn pkg() -> &'static Handle {
        &PKG_HANDLE
    }

    /// Go `netlink.NewHandleAt(ns)`: a handle whose route socket lives in
    /// the namespace `ns`. Other protocols use fresh sockets in the calling
    /// thread's namespace, as in Go when the handle has no socket for them.
    pub fn new_at(ns: &super::netns::NsHandle) -> Result<Handle> {
        let socket = super::netns::execute_in_netns(Some(ns), || NetlinkSocket::new(nl::NETLINK_ROUTE))??;
        socket.set_send_timeout(socket::SOCKET_TIMEOUT)?;
        socket.set_receive_timeout(socket::SOCKET_TIMEOUT)?;
        let mut sockets = HashMap::new();
        sockets.insert(nl::NETLINK_ROUTE, SocketHandle { seq: AtomicU32::new(0), socket });
        Ok(Handle { sockets: Some(sockets), lookup_by_dump: AtomicBool::new(false) })
    }

    /// Go `Handle.Close`/`Delete`: drops the sockets.
    pub fn close(self) {}

    fn shared(&self, protocol: i32) -> Option<&SocketHandle> {
        self.sockets.as_ref().and_then(|s| s.get(&protocol))
    }

    /// Go `NetlinkRequest.Execute` through this handle.
    pub fn execute(&self, req: &mut NetlinkRequest, protocol: i32, res_type: u16) -> Result<Vec<Vec<u8>>> {
        socket::execute(req, protocol, res_type, self.shared(protocol))
    }

    fn execute_iter(&self, req: &mut NetlinkRequest, protocol: i32, res_type: u16, f: &mut dyn FnMut(&[u8]) -> bool) -> Result<()> {
        socket::execute_iter(req, protocol, res_type, self.shared(protocol), f)
    }

    /// Go `ensureIndex`: the link's index, looked up by name when it is 0
    /// (errors ignored, leaving 0).
    pub fn ensure_index(&self, attrs: &link::LinkAttrs) -> i32 {
        if attrs.index != 0 {
            return attrs.index;
        }
        match self.link_by_name(&attrs.name) {
            Ok(found) => found.attrs.index,
            Err(_) => 0,
        }
    }

    fn deserialize_link(&self, m: &[u8]) -> Result<Link> {
        link::link_deserialize(m, &sysfs_reader())
    }

    // ---- links ----

    fn exec_get_link(&self, mut req: NetlinkRequest) -> Result<Link> {
        let msgs = match self.execute(&mut req, nl::NETLINK_ROUTE, 0) {
            Ok(msgs) => msgs,
            Err(err) => {
                if err.downcast_ref::<Errno>().is_some_and(|e| e.0 == libc::ENODEV) {
                    return Err(anyhow::Error::new(LinkNotFoundError("Link not found".into())));
                }
                return Err(err);
            }
        };
        match msgs.len() {
            0 => Err(anyhow::Error::new(LinkNotFoundError("Link not found".into()))),
            1 => self.deserialize_link(&msgs[0]),
            _ => Err(anyhow!("More than one link found")),
        }
    }

    /// Go `LinkByName`, with the dump fallback for kernels that cannot look
    /// a link up by name.
    pub fn link_by_name(&self, name: &str) -> Result<Link> {
        if self.lookup_by_dump.load(Ordering::Relaxed) {
            return self.link_by_name_dump(name);
        }
        match self.exec_get_link(link::link_by_name_request(name)) {
            Err(err) if err.downcast_ref::<Errno>().is_some_and(|e| e.0 == libc::EINVAL) => {
                self.lookup_by_dump.store(true, Ordering::Relaxed);
                self.link_by_name_dump(name)
            }
            other => other,
        }
    }

    fn link_by_name_dump(&self, name: &str) -> Result<Link> {
        let links = self.link_list()?;
        for link in links {
            if link.attrs.name == name || link.attrs.alt_names.as_ref().is_some_and(|names| names.iter().any(|n| n == name)) {
                return Ok(link);
            }
        }
        Err(anyhow::Error::new(LinkNotFoundError(format!("Link {name} not found"))))
    }

    /// Go `LinkByIndex`.
    pub fn link_by_index(&self, index: i32) -> Result<Link> {
        self.exec_get_link(link::link_by_index_request(index))
    }

    /// Go `LinkList`.
    pub fn link_list(&self) -> Result<Vec<Link>> {
        let mut req = link::link_list_request();
        let msgs = self.execute(&mut req, nl::NETLINK_ROUTE, nl::RTM_NEWLINK)?;
        msgs.iter().map(|m| self.deserialize_link(m)).collect()
    }

    /// Go `LinkAdd`: creates the link and, like Go, stores the new index
    /// into `link` and enslaves it when `master_index` is set.
    pub fn link_add(&self, link: &mut Link) -> Result<()> {
        self.link_modify_flags(link, nl::NLM_F_CREATE | nl::NLM_F_EXCL | nl::NLM_F_ACK)
    }

    /// Go `LinkModify`.
    pub fn link_modify(&self, link: &mut Link) -> Result<()> {
        self.link_modify_flags(link, nl::NLM_F_REQUEST | nl::NLM_F_ACK)
    }

    fn link_modify_flags(&self, link: &mut Link, flags: u16) -> Result<()> {
        if let LinkKind::Tuntap(_) = link.kind {
            return self.tuntap_add(link);
        }
        let mut req = link::link_modify_request(link, flags)?;
        self.execute(&mut req, nl::NETLINK_ROUTE, 0)?;
        link.attrs.index = self.ensure_index(&link.attrs);
        // Can't set master during create, so set it afterwards.
        if link.attrs.master_index != 0 {
            return self.link_set_master_by_index(link, link.attrs.master_index);
        }
        Ok(())
    }

    /// Go `linkModify` for a `*Tuntap`: TUNSETIFF/TUNSETOWNER/TUNSETGROUP
    /// on /dev/net/tun per queue, TUNSETPERSIST unless NonPersist. The queue
    /// files are closed again (Go keeps them only when Queues > 0, in
    /// `Tuntap.Fds`, which Veer does not use).
    fn tuntap_add(&self, link: &mut Link) -> Result<()> {
        let LinkKind::Tuntap(tuntap) = &link.kind else {
            unreachable!()
        };
        let tuntap = tuntap.clone();
        if tuntap.mode < link::TUNTAP_MODE_TUN || tuntap.mode > link::TUNTAP_MODE_TAP {
            return Err(anyhow!("Tuntap.Mode {} unknown", tuntap.mode));
        }
        let mut flags = tuntap.flags;
        let mut queues = tuntap.queues;
        if queues == 0 {
            queues = 1;
            if tuntap.flags == 0 {
                flags = link::TUNTAP_DEFAULTS;
            }
        } else if tuntap.flags == 0 {
            flags = link::TUNTAP_MULTI_QUEUE_DEFAULTS;
        }
        flags |= tuntap.mode;
        let mut fds: Vec<std::os::fd::OwnedFd> = Vec::new();
        for i in 0..queues {
            let name = super::ioctl::tun_set_iff(&link.attrs.name, flags, tuntap.owner, tuntap.group, i, &mut fds)?;
            if i == 0 {
                link.attrs.name = name;
            }
        }
        if !tuntap.non_persist {
            super::ioctl::tun_set_persist(&fds[0], true).map_err(|errno| anyhow!("Tuntap IOCTL TUNSETPERSIST failed, errno {}", Errno(errno)))?;
        }
        link.attrs.index = self.ensure_index(&link.attrs);
        if link.attrs.master_index != 0 {
            if let Err(err) = self.link_set_master_by_index(link, link.attrs.master_index) {
                if !tuntap.non_persist {
                    let _ = super::ioctl::tun_set_persist(&fds[0], false);
                }
                return Err(err);
            }
        }
        Ok(())
    }

    /// Go `LinkDel`.
    pub fn link_del(&self, link: &Link) -> Result<()> {
        let index = self.ensure_index(&link.attrs);
        let mut req = link::link_del_request(index);
        self.execute(&mut req, nl::NETLINK_ROUTE, 0).map(|_| ())
    }

    fn link_set(&self, link: &Link, ty: u16, change: u32, flags: u32, attr: Option<RtAttr>) -> Result<()> {
        let index = self.ensure_index(&link.attrs);
        let mut req = link::link_set_request(ty, index, change, flags, attr);
        self.execute(&mut req, nl::NETLINK_ROUTE, 0).map(|_| ())
    }

    /// Go `LinkSetUp`.
    pub fn link_set_up(&self, link: &Link) -> Result<()> {
        self.link_set(link, nl::RTM_NEWLINK, link::IFF_UP, link::IFF_UP, None)
    }

    /// Go `LinkSetDown`.
    pub fn link_set_down(&self, link: &Link) -> Result<()> {
        self.link_set(link, nl::RTM_NEWLINK, link::IFF_UP, 0, None)
    }

    /// Go `LinkSetMTU`.
    pub fn link_set_mtu(&self, link: &Link, mtu: i32) -> Result<()> {
        self.link_set(link, nl::RTM_SETLINK, 0, 0, Some(RtAttr::new(link::IFLA_MTU, nl::put_u32(mtu as u32))))
    }

    /// Go `LinkSetName`.
    pub fn link_set_name(&self, link: &Link, name: &str) -> Result<()> {
        self.link_set(link, nl::RTM_SETLINK, 0, 0, Some(RtAttr::new(link::IFLA_IFNAME, name.as_bytes().to_vec())))
    }

    /// Go `LinkSetAlias`.
    pub fn link_set_alias(&self, link: &Link, alias: &str) -> Result<()> {
        self.link_set(link, nl::RTM_SETLINK, 0, 0, Some(RtAttr::new(link::IFLA_IFALIAS, alias.as_bytes().to_vec())))
    }

    /// Go `LinkSetHardwareAddr`.
    pub fn link_set_hardware_addr(&self, link: &Link, hwaddr: &[u8]) -> Result<()> {
        self.link_set(link, nl::RTM_SETLINK, 0, 0, Some(RtAttr::new(link::IFLA_ADDRESS, hwaddr.to_vec())))
    }

    /// Go `LinkSetMaster`.
    pub fn link_set_master(&self, link: &Link, master: Option<&Link>) -> Result<()> {
        let index = match master {
            Some(master) => self.ensure_index(&master.attrs),
            None => 0,
        };
        if index <= 0 {
            return Err(anyhow!("Device does not exist"));
        }
        self.link_set_master_by_index(link, index)
    }

    /// Go `LinkSetNoMaster`.
    pub fn link_set_no_master(&self, link: &Link) -> Result<()> {
        self.link_set_master_by_index(link, 0)
    }

    /// Go `LinkSetMasterByIndex`.
    pub fn link_set_master_by_index(&self, link: &Link, master_index: i32) -> Result<()> {
        self.link_set(link, nl::RTM_SETLINK, 0, 0, Some(RtAttr::new(link::IFLA_MASTER, nl::put_u32(master_index as u32))))
    }

    /// Go `LinkSetNsPid`.
    pub fn link_set_ns_pid(&self, link: &Link, pid: i32) -> Result<()> {
        self.link_set(link, nl::RTM_SETLINK, 0, 0, Some(RtAttr::new(link::IFLA_NET_NS_PID, nl::put_u32(pid as u32))))
    }

    /// Go `LinkSetNsFd`.
    pub fn link_set_ns_fd(&self, link: &Link, fd: i32) -> Result<()> {
        self.link_set(link, nl::RTM_SETLINK, 0, 0, Some(RtAttr::new(link::IFLA_NET_NS_FD, nl::put_u32(fd as u32))))
    }

    /// Go `LinkSetGSOMaxSegs`.
    pub fn link_set_gso_max_segs(&self, link: &Link, max_segs: i32) -> Result<()> {
        self.link_set(link, nl::RTM_SETLINK, 0, 0, Some(RtAttr::new(link::IFLA_GSO_MAX_SEGS, nl::put_u32(max_segs as u32))))
    }

    /// Go `LinkSetGSOMaxSize`.
    pub fn link_set_gso_max_size(&self, link: &Link, max_size: i32) -> Result<()> {
        self.link_set(link, nl::RTM_SETLINK, 0, 0, Some(RtAttr::new(link::IFLA_GSO_MAX_SIZE, nl::put_u32(max_size as u32))))
    }

    /// Go `LinkSetGROMaxSize`.
    pub fn link_set_gro_max_size(&self, link: &Link, max_size: i32) -> Result<()> {
        self.link_set(link, nl::RTM_SETLINK, 0, 0, Some(RtAttr::new(link::IFLA_GRO_MAX_SIZE, nl::put_u32(max_size as u32))))
    }

    /// Go `LinkSetTxQLen`.
    pub fn link_set_tx_q_len(&self, link: &Link, qlen: i32) -> Result<()> {
        self.link_set(link, nl::RTM_SETLINK, 0, 0, Some(RtAttr::new(link::IFLA_TXQLEN, nl::put_u32(qlen as u32))))
    }

    /// Go `LinkSetARPOff`.
    pub fn link_set_arp_off(&self, link: &Link) -> Result<()> {
        self.link_set(link, nl::RTM_SETLINK, link::IFF_NOARP, link::IFF_NOARP, None)
    }

    /// Go `LinkSetARPOn`.
    pub fn link_set_arp_on(&self, link: &Link) -> Result<()> {
        self.link_set(link, nl::RTM_SETLINK, link::IFF_NOARP, 0, None)
    }

    /// Go `SetPromiscOn`.
    pub fn set_promisc_on(&self, link: &Link) -> Result<()> {
        self.link_set(link, nl::RTM_SETLINK, link::IFF_PROMISC, link::IFF_PROMISC, None)
    }

    /// Go `SetPromiscOff`.
    pub fn set_promisc_off(&self, link: &Link) -> Result<()> {
        self.link_set(link, nl::RTM_SETLINK, link::IFF_PROMISC, 0, None)
    }

    /// Go `BridgeSetVlanFiltering`: sets the field on the bridge and sends
    /// the whole link again (`linkModify(bridge, NLM_F_ACK)`).
    pub fn bridge_set_vlan_filtering(&self, link: &mut Link, on: bool) -> Result<()> {
        match &mut link.kind {
            LinkKind::Bridge(bridge) => bridge.vlan_filtering = Some(on),
            _ => return Err(anyhow!("BridgeSetVlanFiltering needs a bridge")),
        }
        self.link_modify_flags(link, nl::NLM_F_ACK)
    }

    /// Go `BridgeSetMcastSnoop`.
    pub fn bridge_set_mcast_snoop(&self, link: &mut Link, on: bool) -> Result<()> {
        match &mut link.kind {
            LinkKind::Bridge(bridge) => bridge.multicast_snooping = Some(on),
            _ => return Err(anyhow!("BridgeSetMcastSnoop needs a bridge")),
        }
        self.link_modify_flags(link, nl::NLM_F_ACK)
    }

    // ---- addresses ----

    fn addr_handle(&self, link: Option<&Link>, addr: &mut Addr, ty: u16, flags: u16) -> Result<()> {
        let index = match link {
            Some(link) => self.ensure_index(&link.attrs),
            None => addr.link_index,
        };
        let mut req = addr::addr_request(ty, flags, index, addr)?;
        self.execute(&mut req, nl::NETLINK_ROUTE, 0).map(|_| ())
    }

    /// Go `AddrAdd`.
    pub fn addr_add(&self, link: Option<&Link>, addr: &mut Addr) -> Result<()> {
        self.addr_handle(link, addr, nl::RTM_NEWADDR, nl::NLM_F_CREATE | nl::NLM_F_EXCL | nl::NLM_F_ACK)
    }

    /// Go `AddrReplace`.
    pub fn addr_replace(&self, link: Option<&Link>, addr: &mut Addr) -> Result<()> {
        self.addr_handle(link, addr, nl::RTM_NEWADDR, nl::NLM_F_CREATE | nl::NLM_F_REPLACE | nl::NLM_F_ACK)
    }

    /// Go `AddrDel`.
    pub fn addr_del(&self, link: Option<&Link>, addr: &mut Addr) -> Result<()> {
        self.addr_handle(link, addr, nl::RTM_DELADDR, nl::NLM_F_ACK)
    }

    /// Go `AddrList(link, family)`: one dump of every address, filtered by
    /// the link (when given) and the family in user space.
    pub fn addr_list(&self, link: Option<&Link>, family: i32) -> Result<Vec<Addr>> {
        let mut req = addr::addr_list_request(family);
        let msgs = self.execute(&mut req, nl::NETLINK_ROUTE, nl::RTM_NEWADDR)?;
        let index_filter = link.map(|link| self.ensure_index(&link.attrs));
        let mut res = Vec::new();
        for m in &msgs {
            let (addr, msg_family) = addr::parse_addr_message(m)?;
            if index_filter.is_some_and(|index| addr.link_index != index) {
                continue;
            }
            if family != FAMILY_ALL && msg_family != family {
                continue;
            }
            res.push(addr);
        }
        Ok(res)
    }

    // ---- routes ----

    fn route_handle(&self, route: &Route, ty: u16, flags: u16) -> Result<()> {
        let mut req = route::route_request(route, ty, flags)?;
        self.execute(&mut req, nl::NETLINK_ROUTE, 0).map(|_| ())
    }

    /// Go `RouteAdd`.
    pub fn route_add(&self, route: &Route) -> Result<()> {
        self.route_handle(route, nl::RTM_NEWROUTE, nl::NLM_F_CREATE | nl::NLM_F_EXCL | nl::NLM_F_ACK)
    }

    /// Go `RouteAppend`.
    pub fn route_append(&self, route: &Route) -> Result<()> {
        self.route_handle(route, nl::RTM_NEWROUTE, nl::NLM_F_CREATE | nl::NLM_F_APPEND | nl::NLM_F_ACK)
    }

    /// Go `RouteChange`.
    pub fn route_change(&self, route: &Route) -> Result<()> {
        self.route_handle(route, nl::RTM_NEWROUTE, nl::NLM_F_REPLACE | nl::NLM_F_ACK)
    }

    /// Go `RouteReplace`.
    pub fn route_replace(&self, route: &Route) -> Result<()> {
        self.route_handle(route, nl::RTM_NEWROUTE, nl::NLM_F_CREATE | nl::NLM_F_REPLACE | nl::NLM_F_ACK)
    }

    /// Go `RouteDel`.
    pub fn route_del(&self, route: &Route) -> Result<()> {
        self.route_handle(route, nl::RTM_DELROUTE, nl::NLM_F_ACK)
    }

    /// Go `RouteList(link, family)`.
    pub fn route_list(&self, link: Option<&Link>, family: i32) -> Result<Vec<Route>> {
        match link {
            Some(link) => {
                let filter = Route { link_index: link.attrs.index, ..Default::default() };
                self.route_list_filtered(family, Some(&filter), route::RT_FILTER_OIF)
            }
            None => self.route_list_filtered(family, Some(&Route::default()), 0),
        }
    }

    /// Go `RouteListFiltered(family, filter, filterMask)`.
    pub fn route_list_filtered(&self, family: i32, filter: Option<&Route>, filter_mask: u64) -> Result<Vec<Route>> {
        let mut req = route::route_list_request(family, filter)?;
        let mut res = Vec::new();
        let mut parse_err = None;
        let mut filter_dst = filter.and_then(|f| f.dst);
        let exec = self.execute_iter(&mut req, nl::NETLINK_ROUTE, 0, &mut |m| match route::route_list_filter(m, family, filter, filter_mask, &mut filter_dst) {
            Ok(Some(route)) => {
                res.push(route);
                true
            }
            Ok(None) => true,
            Err(err) => {
                parse_err = Some(err);
                false
            }
        });
        if let Err(err) = exec {
            if !super::is_dump_interrupted(&err) {
                return Err(err);
            }
            if let Some(err) = parse_err {
                return Err(err);
            }
            return Err(err);
        }
        if let Some(err) = parse_err {
            return Err(err);
        }
        Ok(res)
    }

    /// Go `RouteGet(destination)`.
    pub fn route_get(&self, destination: &IpAddr) -> Result<Vec<Route>> {
        self.route_get_with_options(destination, None)
    }

    /// Go `RouteGetWithOptions(destination, options)`.
    pub fn route_get_with_options(&self, destination: &IpAddr, options: Option<&RouteGetOptions>) -> Result<Vec<Route>> {
        let (mut vrf_index, mut iif_index, mut oif_index) = (0, 0, 0);
        if let Some(options) = options {
            if !options.vrf_name.is_empty() {
                vrf_index = self.link_by_name(&options.vrf_name)?.attrs.index;
            }
            if !options.iif.is_empty() {
                iif_index = self.link_by_name(&options.iif)?.attrs.index;
            } else if options.iif_index > 0 {
                iif_index = options.iif_index;
            }
            if !options.oif.is_empty() {
                oif_index = self.link_by_name(&options.oif)?.attrs.index;
            } else if options.oif_index > 0 {
                oif_index = options.oif_index;
            }
        }
        let mut req = route::route_get_request(destination, options, vrf_index, iif_index, oif_index);
        let msgs = self.execute(&mut req, nl::NETLINK_ROUTE, nl::RTM_NEWROUTE)?;
        msgs.iter().map(|m| route::deserialize_route(m)).collect()
    }

    // ---- rules ----

    /// Go `RuleAdd`.
    pub fn rule_add(&self, rule: &Rule) -> Result<()> {
        let mut req = rule::rule_request(rule, nl::RTM_NEWRULE, nl::NLM_F_CREATE | nl::NLM_F_EXCL | nl::NLM_F_ACK)?;
        self.execute(&mut req, nl::NETLINK_ROUTE, 0).map(|_| ())
    }

    /// Go `RuleDel`.
    pub fn rule_del(&self, rule: &Rule) -> Result<()> {
        let mut req = rule::rule_request(rule, nl::RTM_DELRULE, nl::NLM_F_ACK)?;
        self.execute(&mut req, nl::NETLINK_ROUTE, 0).map(|_| ())
    }

    /// Go `RuleList(family)`.
    pub fn rule_list(&self, family: i32) -> Result<Vec<Rule>> {
        self.rule_list_filtered(family, None, 0)
    }

    /// Go `RuleListFiltered(family, filter, filterMask)`.
    pub fn rule_list_filtered(&self, family: i32, filter: Option<&Rule>, filter_mask: u64) -> Result<Vec<Rule>> {
        let mut req = rule::rule_list_request(family);
        let msgs = self.execute(&mut req, nl::NETLINK_ROUTE, nl::RTM_NEWRULE)?;
        let mut res = Vec::new();
        for m in &msgs {
            let rule = rule::deserialize_rule(m)?;
            if rule::rule_list_keep(&rule, filter, filter_mask) {
                res.push(rule);
            }
        }
        Ok(res)
    }

    // ---- neighbours ----

    fn neigh_handle(&self, neigh: &Neigh, ty: u16, flags: u16) -> Result<()> {
        let mut req = neigh::neigh_request(neigh, ty, flags);
        self.execute(&mut req, nl::NETLINK_ROUTE, 0).map(|_| ())
    }

    /// Go `NeighAdd`.
    pub fn neigh_add(&self, neigh: &Neigh) -> Result<()> {
        self.neigh_handle(neigh, nl::RTM_NEWNEIGH, nl::NLM_F_CREATE | nl::NLM_F_EXCL | nl::NLM_F_ACK)
    }

    /// Go `NeighSet`.
    pub fn neigh_set(&self, neigh: &Neigh) -> Result<()> {
        self.neigh_handle(neigh, nl::RTM_NEWNEIGH, nl::NLM_F_CREATE | nl::NLM_F_REPLACE | nl::NLM_F_ACK)
    }

    /// Go `NeighAppend`.
    pub fn neigh_append(&self, neigh: &Neigh) -> Result<()> {
        self.neigh_handle(neigh, nl::RTM_NEWNEIGH, nl::NLM_F_CREATE | nl::NLM_F_APPEND | nl::NLM_F_ACK)
    }

    /// Go `NeighDel`.
    pub fn neigh_del(&self, neigh: &Neigh) -> Result<()> {
        self.neigh_handle(neigh, nl::RTM_DELNEIGH, nl::NLM_F_ACK)
    }

    /// Go `NeighList(linkIndex, family)`.
    pub fn neigh_list(&self, link_index: i32, family: i32) -> Result<Vec<Neigh>> {
        self.neigh_list_execute(Ndmsg { family: family as u8, index: link_index as u32, ..Default::default() })
    }

    /// Go `NeighProxyList(linkIndex, family)`.
    pub fn neigh_proxy_list(&self, link_index: i32, family: i32) -> Result<Vec<Neigh>> {
        self.neigh_list_execute(Ndmsg { family: family as u8, index: link_index as u32, flags: neigh::NTF_PROXY as u8, ..Default::default() })
    }

    /// Go `NeighListExecute(msg)`: entries that fail to parse are skipped.
    pub fn neigh_list_execute(&self, msg: Ndmsg) -> Result<Vec<Neigh>> {
        let mut req = neigh::neigh_list_request(&msg);
        let msgs = self.execute(&mut req, nl::NETLINK_ROUTE, nl::RTM_NEWNEIGH)?;
        let mut res = Vec::new();
        for m in &msgs {
            if !neigh::neigh_list_keep(m, &msg) {
                continue;
            }
            if let Ok(neigh) = neigh_deserialize(m) {
                res.push(neigh);
            }
        }
        Ok(res)
    }

    // ---- generic netlink ----

    /// Go `GenlFamilyGet(name)`. ENOENT when the kernel has no such family.
    pub fn genl_family_get(&self, name: &str) -> Result<GenlFamily> {
        let mut req = genl::genl_family_get_request(name);
        let msgs = self.execute(&mut req, nl::NETLINK_GENERIC, 0)?;
        let mut families = genl::parse_families(&msgs)?;
        if families.len() != 1 {
            return Err(anyhow!("invalid response for GENL_CTRL_CMD_GETFAMILY"));
        }
        Ok(families.remove(0))
    }

    /// Go `GenlFamilyList()`.
    pub fn genl_family_list(&self) -> Result<Vec<GenlFamily>> {
        let mut req = genl::genl_family_list_request();
        let msgs = self.execute(&mut req, nl::NETLINK_GENERIC, 0)?;
        genl::parse_families(&msgs)
    }

    // ---- qdiscs (not in the Go library) ----

    /// Every qdisc of the namespace (`tc qdisc show`); entries that fail
    /// to parse are skipped.
    pub fn qdisc_list(&self) -> Result<Vec<qdisc::Qdisc>> {
        let mut req = qdisc::qdisc_list_request();
        let msgs = self.execute(&mut req, nl::NETLINK_ROUTE, nl::RTM_NEWQDISC)?;
        Ok(msgs.iter().filter_map(|m| qdisc::qdisc_deserialize(m).ok()).collect())
    }

    /// The root qdisc of the link (every link has one; a link without a
    /// queue shows `noqueue`). `None` if the dump has none for it.
    pub fn qdisc_root(&self, ifindex: i32) -> Result<Option<qdisc::Qdisc>> {
        Ok(self.qdisc_list()?.into_iter().find(|q| q.ifindex == ifindex && q.parent == qdisc::TC_H_ROOT))
    }

    /// `tc qdisc replace dev <ifindex> root <kind> <options>`, see
    /// [`qdisc::qdisc_replace_request`].
    pub fn qdisc_replace_root(&self, ifindex: i32, kind: &str, options: Option<RtAttr>) -> Result<()> {
        let mut req = qdisc::qdisc_replace_request(ifindex, kind, options);
        self.execute(&mut req, nl::NETLINK_ROUTE, 0)?;
        Ok(())
    }

    /// The qdisc of the class `parent`, see
    /// [`qdisc::qdisc_replace_at_request`].
    pub fn qdisc_replace_at(&self, ifindex: i32, parent: u32, kind: &str, options: Option<RtAttr>) -> Result<()> {
        let mut req = qdisc::qdisc_replace_at_request(ifindex, parent, kind, options);
        self.execute(&mut req, nl::NETLINK_ROUTE, 0)?;
        Ok(())
    }

    /// `tc qdisc del dev <ifindex> root handle <handle>`, see
    /// [`qdisc::qdisc_delete_request`].
    pub fn qdisc_delete_root(&self, ifindex: i32, handle: u32) -> Result<()> {
        let mut req = qdisc::qdisc_delete_request(ifindex, handle);
        self.execute(&mut req, nl::NETLINK_ROUTE, 0)?;
        Ok(())
    }
}

/// Go `NeighDeserialize` with the package handle's `LinkByIndex` lookup for
/// 16-byte link-layer addresses.
pub fn neigh_deserialize(m: &[u8]) -> Result<Neigh> {
    neigh::neigh_deserialize(m, &|index| Handle::pkg().link_by_index(index).ok().map(|link| link.attrs.encap_type))
}

/// Go `LinkDeserialize(nil, m)`.
pub fn link_deserialize(m: &[u8]) -> Result<Link> {
    link::link_deserialize(m, &sysfs_reader())
}

// ---- package-level functions (Go `netlink.X` = `pkgHandle.X`) ----

macro_rules! pkg_fns {
    ($( $(#[$doc:meta])* fn $name:ident($($arg:ident: $ty:ty),*) -> $ret:ty; )*) => {
        $( $(#[$doc])* pub fn $name($($arg: $ty),*) -> $ret { Handle::pkg().$name($($arg),*) } )*
    };
}

pkg_fns! {
    /// Go `netlink.LinkByName`.
    fn link_by_name(name: &str) -> Result<Link>;
    /// Go `netlink.LinkByIndex`.
    fn link_by_index(index: i32) -> Result<Link>;
    /// Go `netlink.LinkList`.
    fn link_list() -> Result<Vec<Link>>;
    /// Go `netlink.LinkAdd`.
    fn link_add(link: &mut Link) -> Result<()>;
    /// Go `netlink.LinkModify`.
    fn link_modify(link: &mut Link) -> Result<()>;
    /// Go `netlink.LinkDel`.
    fn link_del(link: &Link) -> Result<()>;
    /// Go `netlink.LinkSetUp`.
    fn link_set_up(link: &Link) -> Result<()>;
    /// Go `netlink.LinkSetDown`.
    fn link_set_down(link: &Link) -> Result<()>;
    /// Go `netlink.LinkSetMTU`.
    fn link_set_mtu(link: &Link, mtu: i32) -> Result<()>;
    /// Go `netlink.LinkSetName`.
    fn link_set_name(link: &Link, name: &str) -> Result<()>;
    /// Go `netlink.LinkSetAlias`.
    fn link_set_alias(link: &Link, alias: &str) -> Result<()>;
    /// Go `netlink.LinkSetHardwareAddr`.
    fn link_set_hardware_addr(link: &Link, hwaddr: &[u8]) -> Result<()>;
    /// Go `netlink.LinkSetMaster`.
    fn link_set_master(link: &Link, master: Option<&Link>) -> Result<()>;
    /// Go `netlink.LinkSetNoMaster`.
    fn link_set_no_master(link: &Link) -> Result<()>;
    /// Go `netlink.LinkSetMasterByIndex`.
    fn link_set_master_by_index(link: &Link, master_index: i32) -> Result<()>;
    /// Go `netlink.LinkSetNsPid`.
    fn link_set_ns_pid(link: &Link, pid: i32) -> Result<()>;
    /// Go `netlink.LinkSetNsFd`.
    fn link_set_ns_fd(link: &Link, fd: i32) -> Result<()>;
    /// Go `netlink.LinkSetGSOMaxSegs`.
    fn link_set_gso_max_segs(link: &Link, max_segs: i32) -> Result<()>;
    /// Go `netlink.LinkSetGSOMaxSize`.
    fn link_set_gso_max_size(link: &Link, max_size: i32) -> Result<()>;
    /// Go `netlink.LinkSetGROMaxSize`.
    fn link_set_gro_max_size(link: &Link, max_size: i32) -> Result<()>;
    /// Go `netlink.LinkSetTxQLen`.
    fn link_set_tx_q_len(link: &Link, qlen: i32) -> Result<()>;
    /// Go `netlink.LinkSetARPOff`.
    fn link_set_arp_off(link: &Link) -> Result<()>;
    /// Go `netlink.LinkSetARPOn`.
    fn link_set_arp_on(link: &Link) -> Result<()>;
    /// Go `netlink.SetPromiscOn`.
    fn set_promisc_on(link: &Link) -> Result<()>;
    /// Go `netlink.SetPromiscOff`.
    fn set_promisc_off(link: &Link) -> Result<()>;
    /// Go `netlink.BridgeSetVlanFiltering`.
    fn bridge_set_vlan_filtering(link: &mut Link, on: bool) -> Result<()>;
    /// Go `netlink.BridgeSetMcastSnoop`.
    fn bridge_set_mcast_snoop(link: &mut Link, on: bool) -> Result<()>;
    /// Go `netlink.AddrAdd`.
    fn addr_add(link: Option<&Link>, addr: &mut Addr) -> Result<()>;
    /// Go `netlink.AddrReplace`.
    fn addr_replace(link: Option<&Link>, addr: &mut Addr) -> Result<()>;
    /// Go `netlink.AddrDel`.
    fn addr_del(link: Option<&Link>, addr: &mut Addr) -> Result<()>;
    /// Go `netlink.AddrList`.
    fn addr_list(link: Option<&Link>, family: i32) -> Result<Vec<Addr>>;
    /// Go `netlink.RouteAdd`.
    fn route_add(route: &Route) -> Result<()>;
    /// Go `netlink.RouteAppend`.
    fn route_append(route: &Route) -> Result<()>;
    /// Go `netlink.RouteChange`.
    fn route_change(route: &Route) -> Result<()>;
    /// Go `netlink.RouteReplace`.
    fn route_replace(route: &Route) -> Result<()>;
    /// Go `netlink.RouteDel`.
    fn route_del(route: &Route) -> Result<()>;
    /// Go `netlink.RouteList`.
    fn route_list(link: Option<&Link>, family: i32) -> Result<Vec<Route>>;
    /// Go `netlink.RouteListFiltered`.
    fn route_list_filtered(family: i32, filter: Option<&Route>, filter_mask: u64) -> Result<Vec<Route>>;
    /// Go `netlink.RouteGet`.
    fn route_get(destination: &IpAddr) -> Result<Vec<Route>>;
    /// Go `netlink.RouteGetWithOptions`.
    fn route_get_with_options(destination: &IpAddr, options: Option<&RouteGetOptions>) -> Result<Vec<Route>>;
    /// Go `netlink.RuleAdd`.
    fn rule_add(rule: &Rule) -> Result<()>;
    /// Go `netlink.RuleDel`.
    fn rule_del(rule: &Rule) -> Result<()>;
    /// Go `netlink.RuleList`.
    fn rule_list(family: i32) -> Result<Vec<Rule>>;
    /// Go `netlink.RuleListFiltered`.
    fn rule_list_filtered(family: i32, filter: Option<&Rule>, filter_mask: u64) -> Result<Vec<Rule>>;
    /// Go `netlink.NeighAdd`.
    fn neigh_add(neigh: &Neigh) -> Result<()>;
    /// Go `netlink.NeighSet`.
    fn neigh_set(neigh: &Neigh) -> Result<()>;
    /// Go `netlink.NeighAppend`.
    fn neigh_append(neigh: &Neigh) -> Result<()>;
    /// Go `netlink.NeighDel`.
    fn neigh_del(neigh: &Neigh) -> Result<()>;
    /// Go `netlink.NeighList`.
    fn neigh_list(link_index: i32, family: i32) -> Result<Vec<Neigh>>;
    /// Go `netlink.NeighProxyList`.
    fn neigh_proxy_list(link_index: i32, family: i32) -> Result<Vec<Neigh>>;
    /// Go `netlink.NeighListExecute`.
    fn neigh_list_execute(msg: Ndmsg) -> Result<Vec<Neigh>>;
    /// Go `netlink.GenlFamilyGet`.
    fn genl_family_get(name: &str) -> Result<GenlFamily>;
    /// Go `netlink.GenlFamilyList`.
    fn genl_family_list() -> Result<Vec<GenlFamily>>;
    /// [`Handle::qdisc_list`].
    fn qdisc_list() -> Result<Vec<qdisc::Qdisc>>;
    /// [`Handle::qdisc_root`].
    fn qdisc_root(ifindex: i32) -> Result<Option<qdisc::Qdisc>>;
    /// [`Handle::qdisc_replace_root`].
    fn qdisc_replace_root(ifindex: i32, kind: &str, options: Option<RtAttr>) -> Result<()>;
    /// [`Handle::qdisc_replace_at`].
    fn qdisc_replace_at(ifindex: i32, parent: u32, kind: &str, options: Option<RtAttr>) -> Result<()>;
    /// [`Handle::qdisc_delete_root`].
    fn qdisc_delete_root(ifindex: i32, handle: u32) -> Result<()>;
}

/// Go `netlink.LinkSetXdpFdWithFlags`: always through the package handle
/// (Go has no Handle method for it). `fd` -1 detaches.
pub fn link_set_xdp_fd_with_flags(link: &Link, fd: i32, flags: u32) -> Result<()> {
    let h = Handle::pkg();
    let index = h.ensure_index(&link.attrs);
    let mut req = NetlinkRequest::new(nl::RTM_SETLINK, nl::NLM_F_ACK);
    let mut msg = nl::IfInfomsg::new(0);
    msg.index = index;
    req.add_data(msg.data());
    req.add_attr(link::xdp_attrs(fd, flags));
    h.execute(&mut req, nl::NETLINK_ROUTE, 0).map(|_| ())
}

/// Go `netlink.LinkSetXdpFd`.
pub fn link_set_xdp_fd(link: &Link, fd: i32) -> Result<()> {
    link_set_xdp_fd_with_flags(link, fd, 0)
}

/// Go `netlink.VethPeerIndex`: the peer's ifindex from the veth driver's
/// ethtool statistics.
pub fn veth_peer_index(link: &Link) -> Result<i32> {
    super::ioctl::veth_peer_index(&link.attrs.name)
}

#[cfg(test)]
mod tests {
    use super::go_parse_int_base0;

    #[test]
    fn parse_int_base0_follows_go() {
        assert_eq!(go_parse_int_base0("0x1002"), Some(0x1002));
        assert_eq!(go_parse_int_base0("-1"), Some(-1));
        assert_eq!(go_parse_int_base0("010"), Some(8));
        assert_eq!(go_parse_int_base0("0"), Some(0));
        assert_eq!(go_parse_int_base0(""), None);
    }
}
