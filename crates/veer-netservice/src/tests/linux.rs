//! The Linux-only Go tests (router_advertisement_linux_test.go
//! TestIsLinkGoneOrDownError, ipv6_manager_linux_test.go,
//! service_waker_linux_test.go's privileged stop test) and the live A/B
//! test against the Go servers. The privileged ones are `#[ignore]`d: run
//! them as root in a scratch network namespace (see `live`).

use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::dhcpv6::IPv6DHCPv6Server;
use crate::router_advertisement::{is_link_gone_or_down_error, IPv6RouterAdvertiser};
use crate::types::*;
use crate::IPv6Manager;
use veer_sys::netlink::Errno;

mod live;

#[test]
fn is_link_gone_or_down_error_matches_go() {
    let lookup_err = crate::packet::net_interface_by_name("veer-no-such-link").unwrap_err();
    let cases: Vec<(anyhow::Error, bool)> = vec![
        (anyhow::Error::new(Errno(libc::ENETDOWN)).context("recvfrom"), true),
        (anyhow::Error::new(Errno(libc::ENODEV)).context("recvfrom"), true),
        (anyhow::Error::new(Errno(libc::ENXIO)).context("bind"), true),
        (lookup_err, true),
        (anyhow::anyhow!("route ip+net: no such network interface"), true),
        (anyhow::Error::new(Errno(libc::EIO)).context("recvfrom"), false),
        (anyhow::anyhow!("permission denied"), false),
    ];
    for (err, want) in cases {
        assert_eq!(is_link_gone_or_down_error(&err), want, "{err:#}");
    }
}

#[test]
fn interface_lookup_of_a_missing_link_reads_like_go() {
    let err = crate::packet::net_interface_by_name("veer-no-such0").unwrap_err();
    assert_eq!(format!("{err:#}"), "route ip+net: no such network interface");
}

#[test]
fn manager_ignores_equivalent_runtime_updates() {
    let manager = IPv6Manager::new();
    let ra_config = RAConfig { target_interface: "br-lan".into(), prefixes: vec!["2001:db8:100::/64".into()], ..Default::default() };
    let advertiser = Arc::new(IPv6RouterAdvertiser::new(&ra_config));
    let dhcp_config = DHCPv6Config { target_interface: "br-lan".into(), addresses: vec!["2001:db8:100::10".into()], ..Default::default() };
    let server = Arc::new(IPv6DHCPv6Server::new(&dhcp_config));
    manager.insert_for_test(Some(advertiser.clone()), Some(server.clone()));

    manager.ensure_ra(&ra_config.clone()).unwrap();
    assert!(!std::mem::take(&mut advertiser.signals().wake), "equivalent EnsureRA triggered an advertisement");
    let changed_ra = RAConfig { dns_servers: vec!["2001:4860:4860::8888".into()], ..ra_config };
    manager.ensure_ra(&changed_ra).unwrap();
    assert!(std::mem::take(&mut advertiser.signals().wake), "changed EnsureRA did not trigger an advertisement");

    manager.ensure_dhcpv6(&dhcp_config.clone()).unwrap();
    let changed_dhcp = DHCPv6Config { dns_servers: vec!["2001:4860:4860::8888".into()], ..dhcp_config };
    manager.ensure_dhcpv6(&changed_dhcp).unwrap();
    assert_eq!(server.snapshot().dns_servers, ["2001:4860:4860::8888"]);
}

/// A PPPoE redial disables the LAN assignment while the WAN is down and
/// brings the new delegated prefix back as a new advertiser.
#[test]
fn manager_deprecates_the_prefix_of_a_stopped_advertiser() {
    let manager = IPv6Manager::new();
    let iface = "veerra-nonexist";
    let ensure = |prefix: &str| {
        manager.ensure_ra(&RAConfig { target_interface: iface.into(), prefixes: vec![prefix.into()], ..Default::default() }).unwrap();
        manager.advertiser(iface).unwrap()
    };
    let deprecated = |adv: &IPv6RouterAdvertiser| adv.deprecated_prefixes(Instant::now()).join(",");

    ensure("2001:db8:1::/64");
    manager.delete_ra(iface).unwrap();
    let renumbered = ensure("2001:db8:2::/64");
    assert_eq!(deprecated(&renumbered), "2001:db8:1::/64");
    manager.delete_ra(iface).unwrap();
    let back = ensure("2001:db8:1::/64");
    assert_eq!(deprecated(&back), "2001:db8:2::/64");
    manager.delete_ra(iface).unwrap();
    manager
        .ensure_ra(&RAConfig { target_interface: "veerra-other".into(), prefixes: vec!["2001:db8:9::/64".into()], ..Default::default() })
        .unwrap();
    assert_eq!(deprecated(&manager.advertiser("veerra-other").unwrap()), "");
    manager.close().unwrap();
}

/// Stopping a service ends its wait at once (not at the 2 s receive
/// timeout) and never closes a descriptor it does not own. Go's
/// TestNetworkServicesStopWithoutClosingForeignDescriptors, reduced to the
/// part that can fail here: Rust's `OwnedFd` closes each socket once, on
/// the thread that owns it.
#[test]
#[ignore = "needs root in a scratch network namespace (unshare --net); VEER_RUN_NETSERVICE_PRIVILEGED_TESTS=1"]
fn services_stop_promptly_without_closing_foreign_descriptors() {
    if std::env::var("VEER_RUN_NETSERVICE_PRIVILEGED_TESTS").as_deref() != Ok("1") {
        return;
    }
    let (target, bridge, port) = ("veersvc0", "veersvcbr0", "veersvcp0");
    let ip = |args: &[&str]| live::run("ip", args);
    for name in [target, port, bridge] {
        let _ = std::process::Command::new("ip").args(["link", "del", name]).output();
    }
    ip(&["link", "add", target, "type", "dummy"]);
    ip(&["link", "add", bridge, "type", "bridge"]);
    ip(&["link", "add", port, "type", "dummy"]);
    ip(&["link", "set", port, "master", bridge]);
    for name in [target, port, bridge] {
        ip(&["link", "set", name, "up"]);
    }
    let victim = std::fs::File::open("/proc/self/exe").unwrap();
    use std::os::fd::AsRawFd;
    let victim_fd = victim.as_raw_fd();

    let ipv6 = IPv6Manager::new();
    let dhcpv4 = crate::DHCPv4Manager::new();
    for round in 0..6 {
        ipv6.ensure_ra(&RAConfig { target_interface: target.into(), ..Default::default() }).unwrap();
        ipv6.ensure_dhcpv6(&DHCPv6Config { target_interface: target.into(), ..Default::default() }).unwrap();
        dhcpv4
            .ensure(&DHCPv4Config {
                bridge: bridge.into(),
                server_cidr: "192.0.2.1/24".into(),
                server_ip: "192.0.2.1".into(),
                gateway: "192.0.2.1".into(),
                pool_start: "192.0.2.100".into(),
                pool_end: "192.0.2.200".into(),
                ..Default::default()
            })
            .unwrap();
        let adv = ipv6.advertiser(target).unwrap();
        let srv6 = ipv6.dhcpv6_server(target).unwrap();
        let srv4 = dhcpv4.server(bridge).unwrap();
        let wait = |what: &str, listening: &dyn Fn() -> bool| {
            let deadline = Instant::now() + Duration::from_secs(5);
            while !listening() {
                assert!(Instant::now() < deadline, "round {round}: {what} never opened its socket");
                std::thread::sleep(Duration::from_millis(10));
            }
        };
        wait("router advertisement", &|| adv.lock().current_rs_fd.is_some());
        wait("dhcpv6", &|| srv6.lock().current_fd.is_some());
        wait("dhcpv4", &|| !srv4.lock().current_fds.is_empty());
        std::thread::sleep(Duration::from_millis(50));
        let stops: [(&str, Box<dyn Fn() -> anyhow::Result<()>>); 3] = [
            ("router advertisement", Box::new(|| ipv6.delete_ra(target))),
            ("dhcpv6", Box::new(|| ipv6.delete_dhcpv6(target))),
            ("dhcpv4", Box::new(|| dhcpv4.delete(bridge))),
        ];
        for (name, stop) in stops {
            let begin = Instant::now();
            stop().unwrap();
            assert!(begin.elapsed() < Duration::from_secs(1), "round {round}: stopping {name} took {:?}", begin.elapsed());
        }
        let mut buf = [0u8; 4];
        assert!(std::io::Read::read(&mut &victim, &mut buf).is_ok(), "round {round}: fd {victim_fd} was closed under the test");
    }
    for name in [target, port, bridge] {
        let _ = std::process::Command::new("ip").args(["link", "del", name]).output();
    }
}
