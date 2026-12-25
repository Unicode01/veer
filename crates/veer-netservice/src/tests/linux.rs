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
        let dns_servers = vec![prefix.replace("::/64", "::1")];
        manager.ensure_ra(&RAConfig { target_interface: iface.into(), prefixes: vec![prefix.into()], dns_servers, ..Default::default() }).unwrap();
        manager.advertiser(iface).unwrap()
    };
    let deprecated = |adv: &IPv6RouterAdvertiser| adv.deprecated_prefixes(Instant::now()).join(",");

    ensure("2001:db8:1::/64");
    manager.delete_ra(iface).unwrap();
    let renumbered = ensure("2001:db8:2::/64");
    assert_eq!(deprecated(&renumbered), "2001:db8:1::/64");
    assert_eq!(renumbered.retired_dns_servers(Instant::now()), ["2001:db8:1::1"]);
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

/// Saved leases wait for their bridge's server and are in it before the
/// server's thread starts; the manager lists them like its own.
#[test]
fn manager_restores_saved_leases_when_the_server_is_created() {
    use crate::dhcpv4::{unix_now, DHCPv4LeaseRecord};
    let manager = crate::DHCPv4Manager::new();
    let bridge = "veerdhcp-nonexist";
    let record = DHCPv4LeaseRecord {
        bridge: bridge.into(),
        client_key: b"id:client-a".to_vec(),
        mac: "aa:bb:cc:dd:ee:01".into(),
        ip: "192.0.2.100".into(),
        hostname: "laptop".into(),
        expires_at: unix_now() + 3600,
    };
    manager.restore(vec![record.clone()]);
    assert!(manager.leases().is_empty(), "no server yet");
    let config = DHCPv4Config { bridge: bridge.into(), pool_start: "192.0.2.100".into(), pool_end: "192.0.2.100".into(), ..Default::default() };
    manager.ensure(&config).unwrap();
    let server = manager.server(bridge).expect("server");
    assert_eq!(server.lock().ip_owners.get("192.0.2.100").map(Vec::as_slice), Some(b"id:client-a".as_slice()));
    let leases = manager.leases();
    assert_eq!(leases.len(), 1);
    assert!((record.expires_at - 2..=record.expires_at).contains(&leases[0].expires_at), "{leases:?}");
    assert_eq!(DHCPv4LeaseRecord { expires_at: record.expires_at, ..leases[0].clone() }, record);
    manager.close().unwrap();
}

/// The context switches of this process's threads with these names.
fn thread_switches(names: &[&str]) -> u64 {
    let mut total = 0;
    for task in std::fs::read_dir("/proc/self/task").unwrap().flatten() {
        let comm = std::fs::read_to_string(task.path().join("comm")).unwrap_or_default();
        if !names.contains(&comm.trim()) {
            continue;
        }
        let status = std::fs::read_to_string(task.path().join("status")).unwrap_or_default();
        for line in status.lines() {
            if let Some(count) = line.strip_prefix("voluntary_ctxt_switches:").or_else(|| line.strip_prefix("nonvoluntary_ctxt_switches:")) {
                total += count.trim().parse::<u64>().unwrap_or(0);
            }
        }
    }
    total
}

/// While interface changes are reported (as the daemon's netlink monitor
/// does), the DHCPv4, DHCPv6 and RS listener threads sleep on their sockets:
/// none of them wakes while nothing happens, a change wakes them at once to
/// reopen on the new interfaces, and one that brings a missing interface
/// back ends the wait between failed opens rather than the backoff.
#[test]
#[ignore = "needs root in a scratch network namespace (unshare --net); VEER_RUN_NETSERVICE_PRIVILEGED_TESTS=1"]
fn servers_sleep_until_an_interface_changes() {
    if std::env::var("VEER_RUN_NETSERVICE_PRIVILEGED_TESTS").as_deref() != Ok("1") {
        return;
    }
    let _events = crate::iface_events::tests::EVENTS_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    crate::set_interface_events_available(true);
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            crate::set_interface_events_available(false);
        }
    }
    let _reset = Reset;
    let (target, bridge, port) = ("veerwk0", "veerwkbr0", "veerwkp0");
    let ip = |args: &[&str]| live::run("ip", args);
    let cleanup = || {
        for name in [target, port, bridge] {
            let _ = std::process::Command::new("ip").args(["link", "del", name]).output();
        }
    };
    cleanup();
    ip(&["link", "add", target, "type", "dummy"]);
    ip(&["link", "add", bridge, "type", "bridge"]);
    ip(&["link", "set", bridge, "address", "02:00:5e:10:00:02"]);
    for name in [target, bridge] {
        ip(&["link", "set", name, "up"]);
    }
    let ipv6 = IPv6Manager::new();
    let dhcpv4 = crate::DHCPv4Manager::new();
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
    // One lock per read: the state locks are not reentrant.
    let rs_since = || {
        let st = adv.lock();
        st.rs_listening_since.filter(|_| st.current_rs_fd.is_some())
    };
    let v6_since = || {
        let st = srv6.lock();
        st.listening_since.filter(|_| st.current_fd.is_some())
    };
    let v4_since = || {
        let st = srv4.lock();
        st.listening_since.filter(|_| !st.current_fds.is_empty())
    };
    let wait_open = |what: &str, since: &dyn Fn() -> Option<Instant>, after: Option<Instant>, within: Duration| -> Instant {
        let deadline = Instant::now() + within;
        loop {
            if let Some(at) = since().filter(|at| after.is_none_or(|after| *at > after)) {
                return at;
            }
            assert!(Instant::now() < deadline, "{what} did not open its socket(s) within {within:?}");
            std::thread::sleep(Duration::from_millis(10));
        }
    };
    let five = Duration::from_secs(5);
    let rs_opened = wait_open("RS listener", &rs_since, None, five);
    let v6_opened = wait_open("dhcpv6", &v6_since, None, five);
    let v4_opened = wait_open("dhcpv4", &v4_since, None, five);
    let names = ["veer-dhcpv4", "veer-dhcpv6", "veer-ra-rs"];

    // The first lookup comes 2 s after the sockets open; then nothing.
    std::thread::sleep(Duration::from_secs(3));
    let before = thread_switches(&names);
    std::thread::sleep(Duration::from_secs(6));
    let woke = thread_switches(&names) - before;
    assert!(woke <= 1, "the server threads woke {woke} times in 6 s without a change");
    assert_eq!((rs_since(), v6_since(), v4_since()), (Some(rs_opened), Some(v6_opened), Some(v4_opened)), "a socket was reopened");

    // The bridge's first port: DHCPv4 listens on the ports, not the bridge.
    ip(&["link", "add", port, "type", "dummy"]);
    ip(&["link", "set", port, "master", bridge]);
    ip(&["link", "set", port, "up"]);
    let changed = Instant::now();
    crate::note_interface_change();
    let reopened = wait_open("dhcpv4 on the new port", &v4_since, Some(v4_opened), Duration::from_millis(1500));
    eprintln!("dhcpv4 reopened {:?} after the change", reopened.saturating_duration_since(changed));

    // The target goes away: RA and DHCPv6 fail to open it until it is back.
    ip(&["link", "del", target]);
    crate::note_interface_change();
    std::thread::sleep(Duration::from_secs(7));
    assert!(adv.lock().current_rs_fd.is_none() && srv6.lock().current_fd.is_none(), "the sockets of a deleted link are open");
    ip(&["link", "add", target, "type", "dummy"]);
    ip(&["link", "set", target, "up"]);
    let back = Instant::now();
    crate::note_interface_change();
    let rs_back = wait_open("RS listener after the link came back", &rs_since, Some(rs_opened), Duration::from_millis(1500));
    let v6_back = wait_open("dhcpv6 after the link came back", &v6_since, Some(v6_opened), Duration::from_millis(1500));
    eprintln!(
        "RS listener and dhcpv6 reopened {:?} and {:?} after the link came back",
        rs_back.saturating_duration_since(back),
        v6_back.saturating_duration_since(back)
    );

    for (name, stop) in [
        ("router advertisement", Box::new(|| ipv6.delete_ra(target)) as Box<dyn Fn() -> anyhow::Result<()>>),
        ("dhcpv6", Box::new(|| ipv6.delete_dhcpv6(target))),
        ("dhcpv4", Box::new(|| dhcpv4.delete(bridge))),
    ] {
        let begin = Instant::now();
        stop().unwrap();
        assert!(begin.elapsed() < Duration::from_secs(1), "stopping {name} took {:?}", begin.elapsed());
    }
    cleanup();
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

/// A listener hears what its interface receives and nothing the interface
/// sends: every frame it would hear on the way out is one the kernel has to
/// copy for it, forwarded traffic included.
#[test]
#[ignore = "needs root in a scratch network namespace (unshare --net); VEER_RUN_NETSERVICE_PRIVILEGED_TESTS=1"]
fn packet_listener_hears_only_what_its_interface_receives() {
    if std::env::var("VEER_RUN_NETSERVICE_PRIVILEGED_TESTS").as_deref() != Ok("1") {
        return;
    }
    use std::os::fd::AsRawFd;
    let (near, far) = ("veerlsn0", "veerlsn1");
    let ip = |args: &[&str]| live::run("ip", args);
    let _ = std::process::Command::new("ip").args(["link", "del", near]).output();
    ip(&["link", "add", near, "type", "veth", "peer", "name", far]);
    for name in [near, far] {
        ip(&["link", "set", name, "up"]);
    }
    let (near_iface, _) = crate::packet::net_interface_by_name(near).unwrap();
    let (far_iface, _) = crate::packet::net_interface_by_name(far).unwrap();
    let listener = crate::sys::open_packet_listener(near_iface.index, Duration::from_millis(100), &[]).unwrap();

    // An experimental ethertype, so the links' own chatter is told apart.
    const ETHER_TYPE: u16 = 0x88b5;
    let frame = |tag: u8| {
        let mut frame = vec![0xffu8; 6];
        frame.extend_from_slice(&[0x02, 0, 0, 0, 0, tag]);
        frame.extend_from_slice(&ETHER_TYPE.to_be_bytes());
        frame.extend_from_slice(&[tag; 46]);
        frame
    };
    let (sent_by_near, sent_by_far) = (frame(1), frame(2));
    // The sent frame first: a listener that heard it would have it queued
    // ahead of the received one.
    crate::sys::send_packet_frame(ETHER_TYPE, near_iface.index, &sent_by_near[0..6], &sent_by_near).unwrap();
    crate::sys::send_packet_frame(ETHER_TYPE, far_iface.index, &sent_by_far[0..6], &sent_by_far).unwrap();

    let mut heard = Vec::new();
    let mut buf = vec![0u8; 2048];
    let deadline = Instant::now() + Duration::from_secs(5);
    while !heard.contains(&sent_by_far) {
        assert!(Instant::now() < deadline, "the listener never heard the frame its interface received");
        let mut fds = [libc::pollfd { fd: listener.as_raw_fd(), events: libc::POLLIN, revents: 0 }];
        if crate::sys::poll(&mut fds, 100).unwrap_or(0) == 0 {
            continue;
        }
        while let Ok(n) = crate::sys::recv_dontwait(listener.as_raw_fd(), &mut buf) {
            if n >= 14 && buf[12..14] == ETHER_TYPE.to_be_bytes() {
                heard.push(buf[..n].to_vec());
            }
        }
    }
    assert_eq!(heard, [sent_by_far], "the listener heard a frame its own interface sent");
    let _ = std::process::Command::new("ip").args(["link", "del", near]).output();
}

/// A client of another VLAN whose link runs through the same port is not one
/// of this network. A tag with priority only (VLAN 0) names no VLAN.
#[test]
#[ignore = "needs root in a scratch network namespace (unshare --net); VEER_RUN_NETSERVICE_PRIVILEGED_TESTS=1"]
fn tagged_requests_of_other_vlans_are_not_heard() {
    if std::env::var("VEER_RUN_NETSERVICE_PRIVILEGED_TESTS").as_deref() != Ok("1") {
        return;
    }
    use std::os::fd::AsRawFd;
    let (near, far) = ("veervln0", "veervln1");
    let ip = |args: &[&str]| live::run("ip", args);
    let _ = std::process::Command::new("ip").args(["link", "del", near]).output();
    ip(&["link", "add", near, "type", "veth", "peer", "name", far]);
    for name in [near, far] {
        ip(&["link", "set", name, "up"]);
    }
    let (near_iface, _) = crate::packet::net_interface_by_name(near).unwrap();
    let (far_iface, _) = crate::packet::net_interface_by_name(far).unwrap();
    let filter = crate::packet::assemble_filter(&crate::dhcpv4::build_managed_network_dhcpv4_socket_filter()).unwrap();
    let listener = crate::sys::open_packet_listener(near_iface.index, Duration::from_millis(100), &filter).unwrap();
    let request = |last: u8, tag: Option<u16>| {
        let mut frame = [[0xff; 6], [0x02, 0, 0, 0, 0, last]].concat();
        if let Some(tag) = tag {
            frame.extend_from_slice(&[0x81, 0x00]);
            frame.extend_from_slice(&tag.to_be_bytes());
        }
        frame.extend_from_slice(&[0x08, 0x00, 0x45, 0, 0, 48, 0, 0, 0, 0, 64, 17, 0, 0, 0, 0, 0, 0, 255, 255, 255, 255]);
        frame.extend_from_slice(&[0, 68, 0, 67, 0, 28, 0, 0]);
        frame.extend_from_slice(&[0; 20]);
        frame
    };
    for frame in [request(1, Some(20)), request(2, Some(7 << 13 | 20)), request(3, Some(7 << 13)), request(4, None)] {
        crate::sys::send_packet_frame(libc::ETH_P_IP as u16, far_iface.index, &frame[0..6], &frame).unwrap();
    }
    let mut heard = Vec::new();
    let mut buf = vec![0u8; 2048];
    let deadline = Instant::now() + Duration::from_secs(5);
    while heard.last() != Some(&4) {
        assert!(Instant::now() < deadline, "the untagged request was never heard, only {heard:?}");
        let mut fds = [libc::pollfd { fd: listener.as_raw_fd(), events: libc::POLLIN, revents: 0 }];
        if crate::sys::poll(&mut fds, 100).unwrap_or(0) == 0 {
            continue;
        }
        while crate::sys::recv_dontwait(listener.as_raw_fd(), &mut buf).is_ok() {
            heard.push(buf[11]);
        }
    }
    assert_eq!(heard, [3, 4]);
    let _ = std::process::Command::new("ip").args(["link", "del", near]).output();
}
