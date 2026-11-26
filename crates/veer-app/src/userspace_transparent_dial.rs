//! Port of internal/app/userspace_transparent_dial.go,
//! userspace_transparent_dial_linux.go and
//! userspace_transparent_dial_other.go: how a transparent user-space
//! forward dials its backend.
//!
//! A transparent user space forward dials its backend from the client's own
//! address. Two things around that dial decide whether the backend's answers
//! come back to it:
//!
//!   - A client in the backend's own network (a guest reaching a guest on the
//!     same bridge through the host's public address) would be answered
//!     directly, past this host, and drop the answer it never asked for. Such
//!     a client is dialled from this host's address instead, as a kernel
//!     hairpin forward does.
//!   - SO_BINDTODEVICE on the dial pins it to the outbound interface. When the
//!     route to the backend leaves by that interface anyway the binding adds
//!     nothing, and it hides the socket from lookups made on another device: a
//!     backend behind egress NAT answers through its bridge port, where the TC
//!     program must find this socket to leave the answer to the host (see
//!     egress_nat_reply_to_host_socket_v4). The binding is kept only where it
//!     changes the route.
//!
//! The lookups (route and interface prefixes) block on netlink; call
//! [`configure_transparent_tcp_dialer`] and [`plan_userspace_transparent_dial`]
//! from a blocking thread.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use anyhow::Result;
use veer_sys::goip::{self, IpNet};
use veer_sys::socketio::Dialer;

use crate::gosync::{Mutex, RwLock};
use crate::runtime_support::{configure_outbound_tcp_dialer, control_transparent};

/// Go `userspaceTransparentDialPlan`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UserspaceTransparentDialPlan {
    /// Dial from the client's address.
    pub transparent: bool,
    /// SO_BINDTODEVICE for the dial; "" for none.
    pub bind_iface: String,
}

/// Go `userspaceDialLookupTTL`.
pub const USERSPACE_DIAL_LOOKUP_TTL: Duration = Duration::from_secs(5);
/// Go `userspaceDialLookupCacheLimit`: past it, the cache starts over.
pub const USERSPACE_DIAL_LOOKUP_CACHE_LIMIT: usize = 4096;

pub type RouteIfaceLookup = Arc<dyn Fn(&IpAddr) -> String + Send + Sync>;
pub type IfacePrefixLookup = Arc<dyn Fn(&str) -> Vec<IpNet> + Send + Sync>;

struct CachedRoute {
    iface: String,
    expires: Instant,
}

struct CachedPrefixes {
    nets: Vec<IpNet>,
    expires: Instant,
}

#[derive(Default)]
struct LookupCache {
    routes: HashMap<String, CachedRoute>,
    prefixes: HashMap<String, CachedPrefixes>,
}

/// Go `userspaceDialLookupCache` together with the two lookups it caches
/// (Go's package variables `userspaceRouteIfaceLookup` and
/// `userspaceIfacePrefixLookup`, which tests replace).
pub struct UserspaceDialLookups {
    route_iface: RouteIfaceLookup,
    iface_prefixes: IfacePrefixLookup,
    cache: Mutex<LookupCache>,
}

impl UserspaceDialLookups {
    /// Go `newUserspaceDialLookupCache` over the given lookups.
    pub fn new(route_iface: RouteIfaceLookup, iface_prefixes: IfacePrefixLookup) -> UserspaceDialLookups {
        UserspaceDialLookups { route_iface, iface_prefixes, cache: Mutex::new(LookupCache::default()) }
    }

    /// The host's lookups: the main routing decision and the interface
    /// addresses.
    pub fn host() -> UserspaceDialLookups {
        UserspaceDialLookups::new(Arc::new(lookup_userspace_route_iface), Arc::new(lookup_userspace_iface_prefixes))
    }

    /// Go `routeIface`.
    pub fn route_iface(&self, ip: &IpAddr) -> String {
        let key = goip::ip_string(ip);
        let now = Instant::now();
        if let Some(item) = self.cache.lock().routes.get(&key) {
            if now < item.expires {
                return item.iface.clone();
            }
        }
        let iface = (self.route_iface)(ip);
        let mut cache = self.cache.lock();
        if cache.routes.len() >= USERSPACE_DIAL_LOOKUP_CACHE_LIMIT {
            cache.routes = HashMap::new();
        }
        cache.routes.insert(key, CachedRoute { iface: iface.clone(), expires: now + USERSPACE_DIAL_LOOKUP_TTL });
        iface
    }

    /// Go `ifacePrefixes`.
    pub fn iface_prefixes(&self, name: &str) -> Vec<IpNet> {
        let now = Instant::now();
        if let Some(item) = self.cache.lock().prefixes.get(name) {
            if now < item.expires {
                return item.nets.clone();
            }
        }
        let nets = (self.iface_prefixes)(name);
        let mut cache = self.cache.lock();
        if cache.prefixes.len() >= USERSPACE_DIAL_LOOKUP_CACHE_LIMIT {
            cache.prefixes = HashMap::new();
        }
        cache.prefixes.insert(name.to_string(), CachedPrefixes { nets: nets.clone(), expires: now + USERSPACE_DIAL_LOOKUP_TTL });
        nets
    }

    /// Go `planUserspaceTransparentDial(client, backend, outIface)`.
    pub fn plan(&self, client: Option<&IpAddr>, backend: Option<&IpAddr>, out_iface: &str) -> UserspaceTransparentDialPlan {
        let route_iface = match backend {
            Some(backend) => self.route_iface(backend),
            None => String::new(),
        };
        let via = if out_iface.is_empty() { route_iface.as_str() } else { out_iface };
        if let (false, Some(client), Some(backend)) = (via.is_empty(), client, backend) {
            for prefix in self.iface_prefixes(via) {
                if prefix.contains(client) && prefix.contains(backend) {
                    return UserspaceTransparentDialPlan { transparent: false, bind_iface: out_iface.to_string() };
                }
            }
        }
        let bind = if !out_iface.is_empty() && route_iface == out_iface { String::new() } else { out_iface.to_string() };
        UserspaceTransparentDialPlan { transparent: true, bind_iface: bind }
    }

    /// Go `configureTransparentTCPDialer(dialer, client, backend,
    /// outIface)`: sets `dialer` up for a transparent forward of the
    /// client's connection to `backend` (`host:port` or an IP) and returns
    /// the network to dial.
    pub fn configure_transparent_tcp_dialer(&self, dialer: &mut Dialer, client: &IpAddr, backend: &str, out_iface: &str) -> Result<&'static str> {
        let mut backend_ip = goip::parse_ip(backend);
        if let Ok((host, _)) = veer_sys::netutil::split_host_port(backend) {
            backend_ip = goip::parse_ip(&host);
        }
        let client_ip = goip::canonical(client);
        let plan = self.plan(Some(&client_ip), backend_ip.as_ref(), out_iface);
        if !plan.transparent {
            configure_outbound_tcp_dialer(dialer, &plan.bind_iface, "")?;
            return Ok("tcp");
        }
        dialer.local_addr = Some(SocketAddr::new(client_ip, 0));
        dialer.control = control_transparent(Some(client_ip), &plan.bind_iface);
        Ok("tcp4")
    }
}

static DIAL_LOOKUPS: OnceLock<RwLock<Arc<UserspaceDialLookups>>> = OnceLock::new();

fn dial_lookups_slot() -> &'static RwLock<Arc<UserspaceDialLookups>> {
    DIAL_LOOKUPS.get_or_init(|| RwLock::new(Arc::new(UserspaceDialLookups::host())))
}

/// Go's package variable `userspaceDialLookups`.
pub fn userspace_dial_lookups() -> Arc<UserspaceDialLookups> {
    dial_lookups_slot().read().clone()
}

/// Replaces the process-wide lookups (tests; Go tests swap the package
/// variables).
pub fn set_userspace_dial_lookups(lookups: Arc<UserspaceDialLookups>) {
    *dial_lookups_slot().write() = lookups;
}

/// Go `planUserspaceTransparentDial`.
pub fn plan_userspace_transparent_dial(client: Option<&IpAddr>, backend: Option<&IpAddr>, out_iface: &str) -> UserspaceTransparentDialPlan {
    userspace_dial_lookups().plan(client, backend, out_iface)
}

/// Go `configureTransparentTCPDialer`.
pub fn configure_transparent_tcp_dialer(dialer: &mut Dialer, client: &IpAddr, backend: &str, out_iface: &str) -> Result<&'static str> {
    userspace_dial_lookups().configure_transparent_tcp_dialer(dialer, client, backend, out_iface)
}

/// Go `lookupUserspaceIfacePrefixes`: the networks of the addresses on the
/// named interface (masked).
#[cfg(target_os = "linux")]
pub fn lookup_userspace_iface_prefixes(name: &str) -> Vec<IpNet> {
    let Ok(link) = veer_sys::nlretry::link_by_name(name) else { return Vec::new() };
    let Ok(addrs) = veer_sys::netlink::addr_list(Some(&link), veer_sys::netlink::FAMILY_ALL) else { return Vec::new() };
    addrs
        .into_iter()
        .filter_map(|addr| addr.ipnet)
        .map(|net| {
            let ip = net.masked_ip().unwrap_or(net.ip);
            IpNet::new(ip, net.prefix_len)
        })
        .collect()
}

/// Go `lookupUserspaceIfacePrefixes` on other systems (Go's
/// `net.InterfaceByName` finds nothing the forward could use here).
#[cfg(not(target_os = "linux"))]
pub fn lookup_userspace_iface_prefixes(_name: &str) -> Vec<IpNet> {
    Vec::new()
}

/// Go `lookupUserspaceRouteIface`: the interface the main routing decision
/// sends packets for `ip` through, or "".
#[cfg(target_os = "linux")]
pub fn lookup_userspace_route_iface(ip: &IpAddr) -> String {
    let Ok(routes) = veer_sys::netlink::route_get(ip) else { return String::new() };
    let Some(route) = routes.first() else { return String::new() };
    if route.link_index <= 0 {
        return String::new();
    }
    match veer_sys::netlink::link_by_index(route.link_index) {
        Ok(link) => link.attrs().name.clone(),
        Err(_) => String::new(),
    }
}

/// Go `lookupUserspaceRouteIface` on other systems: "".
#[cfg(not(target_os = "linux"))]
pub fn lookup_userspace_route_iface(_ip: &IpAddr) -> String {
    String::new()
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    /// Go `withUserspaceDialLookups`.
    fn lookups(routes: &[(&str, &str)], prefixes: &[(&str, &[&str])]) -> UserspaceDialLookups {
        let routes: BTreeMap<String, String> = routes.iter().map(|(a, b)| (a.to_string(), b.to_string())).collect();
        let prefixes: BTreeMap<String, Vec<IpNet>> =
            prefixes.iter().map(|(name, cidrs)| (name.to_string(), cidrs.iter().map(|c| goip::parse_cidr(c).unwrap().1).collect())).collect();
        UserspaceDialLookups::new(
            Arc::new(move |ip: &IpAddr| routes.get(&goip::ip_string(ip)).cloned().unwrap_or_default()),
            Arc::new(move |name: &str| prefixes.get(name).cloned().unwrap_or_default()),
        )
    }

    // userspace_loopback_test.go TestPlanUserspaceTransparentDial.
    #[test]
    fn plan_userspace_transparent_dial_matches_go() {
        let l = lookups(&[("198.18.0.3", "vmbr1"), ("10.9.0.3", "wg0")], &[("vmbr1", &["198.18.0.0/24"]), ("wg0", &["10.9.0.0/24"])]);
        let plan = |t: bool, b: &str| UserspaceTransparentDialPlan { transparent: t, bind_iface: b.into() };
        let cases = [
            ("203.0.113.7", "198.18.0.3", "vmbr1", plan(true, "")),
            ("203.0.113.7", "10.9.0.3", "vmbr1", plan(true, "vmbr1")),
            ("198.18.0.2", "198.18.0.3", "vmbr1", plan(false, "vmbr1")),
            ("198.18.0.2", "198.18.0.3", "", plan(false, "")),
            ("203.0.113.7", "198.18.0.3", "", plan(true, "")),
        ];
        for (client, backend, out, want) in cases {
            assert_eq!(l.plan(Some(&ip(client)), Some(&ip(backend)), out), want, "{client} -> {backend} via {out:?}");
        }
    }

    // userspace_loopback_test.go TestConfigureTransparentTCPDialerDialsSameNetworkClientsFromTheHost.
    #[test]
    fn same_network_clients_dial_from_the_host() {
        let l = lookups(&[("198.18.0.3", "vmbr1")], &[("vmbr1", &["198.18.0.0/24"])]);
        let mut dialer = Dialer::default();
        let network = l.configure_transparent_tcp_dialer(&mut dialer, &ip("198.18.0.2"), "198.18.0.3:22", "vmbr1").unwrap();
        assert_eq!(network, "tcp");
        assert!(dialer.local_addr.is_none());

        let mut dialer = Dialer::default();
        let network = l.configure_transparent_tcp_dialer(&mut dialer, &ip("203.0.113.7"), "198.18.0.3:22", "vmbr1").unwrap();
        assert_eq!(network, "tcp4");
        assert_eq!(dialer.local_addr, Some("203.0.113.7:0".parse().unwrap()));
        // IPv4-mapped clients (a dual-stack listener) dial from the IPv4 form.
        let mut dialer = Dialer::default();
        l.configure_transparent_tcp_dialer(&mut dialer, &ip("::ffff:203.0.113.8"), "198.18.0.3:22", "vmbr1").unwrap();
        assert_eq!(dialer.local_addr, Some("203.0.113.8:0".parse().unwrap()));
    }

    #[test]
    fn lookups_are_cached() {
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = calls.clone();
        let l = UserspaceDialLookups::new(
            Arc::new(move |_: &IpAddr| {
                counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                "eth0".to_string()
            }),
            Arc::new(|_: &str| Vec::new()),
        );
        for _ in 0..3 {
            assert_eq!(l.route_iface(&ip("192.0.2.1")), "eth0");
        }
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    }
}
