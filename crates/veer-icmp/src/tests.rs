use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use super::*;

fn v4(text: &str) -> IpAddr {
    text.parse().unwrap()
}

fn params(remote: &str) -> Params {
    Params { remote: Some(v4(remote)), ..Params::default() }
}

#[test]
fn request_defaults() {
    let req = Request::new(&params("192.0.2.1")).unwrap();
    assert_eq!(req.remote, v4("192.0.2.1"));
    assert_eq!(req.count, 1);
    assert_eq!(req.interval, Duration::from_millis(1000));
    assert_eq!(req.timeout, Duration::from_millis(1000));
    assert_eq!(req.size, 56);
    assert_eq!(req.ttl, None);
    assert_eq!(req.total(), Duration::from_millis(1000));
    assert!(!req.is_v6());
}

#[test]
fn request_unmaps_ipv4_mapped_addresses() {
    let mut p = params("::ffff:198.51.100.7");
    p.local = Some(v4("::ffff:198.51.100.1"));
    let req = Request::new(&p).unwrap();
    assert_eq!(req.remote, v4("198.51.100.7"));
    assert_eq!(req.local, Some(v4("198.51.100.1")));
}

#[test]
fn request_rejects_bad_fields() {
    let cases: Vec<(Params, &str)> = vec![
        (Params::default(), "remote_ip is required"),
        (params("0.0.0.0"), "net.icmp.ping remote_ip must be a unicast address"),
        (params("224.0.0.1"), "net.icmp.ping remote_ip must be a unicast address"),
        (params("255.255.255.255"), "net.icmp.ping remote_ip must be a unicast address"),
        (params("ff02::1"), "net.icmp.ping remote_ip must be a unicast address"),
        (Params { local: Some(v4("2001:db8::1")), ..params("192.0.2.1") }, "net.icmp.ping local_ip and remote_ip must be of the same IP family"),
        (Params { count: Some(0), ..params("192.0.2.1") }, "net.icmp.ping count must be between 1 and 10"),
        (Params { count: Some(11), ..params("192.0.2.1") }, "net.icmp.ping count must be between 1 and 10"),
        (Params { interval_ms: Some(9), ..params("192.0.2.1") }, "net.icmp.ping interval_ms must be between 10 and 10000"),
        (Params { timeout_ms: Some(0), ..params("192.0.2.1") }, "net.icmp.ping timeout_ms must be between 1 and 30000"),
        (Params { size: Some(7), ..params("192.0.2.1") }, "net.icmp.ping size must be between 8 and 1400"),
        (Params { size: Some(1401), ..params("192.0.2.1") }, "net.icmp.ping size must be between 8 and 1400"),
        (Params { ttl: Some(256), ..params("192.0.2.1") }, "net.icmp.ping ttl must be between 1 and 255"),
        (Params { ttl: Some(-1), ..params("192.0.2.1") }, "net.icmp.ping ttl must be between 1 and 255"),
        (
            Params { count: Some(10), interval_ms: Some(3000), timeout_ms: Some(5000), ..params("192.0.2.1") },
            "net.icmp.ping: (count - 1) * interval_ms + timeout_ms is 32000 ms, more than 30000",
        ),
    ];
    for (p, want) in cases {
        assert_eq!(Request::new(&p).unwrap_err(), want, "{p:?}");
    }
}

#[test]
fn request_bounds_and_ttl() {
    let p = Params { count: Some(10), interval_ms: Some(2000), timeout_ms: Some(12_000), size: Some(1400), ttl: Some(64), ..params("2001:db8::1") };
    let req = Request::new(&p).unwrap();
    assert_eq!(req.total(), Duration::from_millis(30_000));
    assert_eq!(req.ttl, Some(64));
    assert!(req.is_v6());
    assert_eq!(Request::new(&Params { ttl: Some(0), ..params("192.0.2.1") }).unwrap().ttl, None);
}

#[test]
fn payload_starts_with_the_cookie() {
    let cookie = [1, 2, 3, 4, 5, 6, 7, 8];
    assert_eq!(payload(&cookie, 8), cookie.to_vec());
    let data = payload(&cookie, 12);
    assert_eq!(data, vec![1, 2, 3, 4, 5, 6, 7, 8, 8, 9, 10, 11]);
}

#[test]
fn checksum_matches_rfc1071_examples() {
    // RFC 1071 section 3's example words sum to 0xddf2; the checksum is its
    // complement.
    assert_eq!(checksum(&[0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7]), !0xddf2);
    // An odd length pads the last byte with a zero.
    assert_eq!(checksum(&[0xab]), !0xab00);
    // A message with its checksum filled in sums to zero.
    let packet = echo_request(false, 0x1234, 7, b"abcdefgh");
    assert_eq!(checksum(&packet), 0);
}

#[test]
fn echo_request_layout() {
    let packet = echo_request(false, 0xbeef, 3, &[9; 8]);
    assert_eq!(&packet[..2], &[8, 0]);
    assert_eq!(&packet[4..8], &[0xbe, 0xef, 0, 3]);
    assert_eq!(&packet[8..], &[9; 8]);
    let packet = echo_request(true, 0xbeef, 3, &[9; 8]);
    assert_eq!(&packet[..4], &[128, 0, 0, 0], "the kernel fills in the ICMPv6 checksum");
}

/// An echo reply as the remote would send it, with the IPv4 header a raw
/// socket sees when `with_ip` is set.
fn reply(v6: bool, id: u16, seq: u16, data: &[u8], source: Ipv4Addr, with_ip: bool) -> Vec<u8> {
    let mut icmp = echo_request(v6, id, seq, data);
    icmp[0] = if v6 { 129 } else { 0 };
    if !v6 {
        icmp[2] = 0;
        icmp[3] = 0;
        let sum = checksum(&icmp);
        icmp[2..4].copy_from_slice(&sum.to_be_bytes());
    }
    if !with_ip {
        return icmp;
    }
    let total = (20 + icmp.len()) as u16;
    let mut ip = vec![0x45, 0, 0, 0, 0, 0, 0, 0, 64, 1, 0, 0];
    ip[2..4].copy_from_slice(&total.to_be_bytes());
    ip.extend_from_slice(&source.octets());
    ip.extend_from_slice(&[192, 0, 2, 99]);
    ip.extend_from_slice(&icmp);
    ip
}

#[test]
fn match_reply_accepts_only_this_calls_replies() {
    let cookie = [0xa1; 8];
    let data = payload(&cookie, 16);
    let remote = Ipv4Addr::new(192, 0, 2, 1);
    let expect = Expect { v6: false, ip_header: true, remote: IpAddr::V4(remote), id: Some(0x4242), payload: &data };
    let good = reply(false, 0x4242, 2, &data, remote, true);
    // The raw socket's sockaddr is the remote too; the header's source counts.
    assert_eq!(match_reply(&expect, &good, IpAddr::V4(remote)), Some((2, 24)));

    let other_id = reply(false, 0x4243, 2, &data, remote, true);
    assert_eq!(match_reply(&expect, &other_id, IpAddr::V4(remote)), None, "another process's identifier");

    let other_source = reply(false, 0x4242, 2, &data, Ipv4Addr::new(192, 0, 2, 2), true);
    assert_eq!(match_reply(&expect, &other_source, IpAddr::V4(remote)), None, "a reply from another host");

    let mut other_cookie = data.clone();
    other_cookie[0] ^= 1;
    let forged = reply(false, 0x4242, 2, &other_cookie, remote, true);
    assert_eq!(match_reply(&expect, &forged, IpAddr::V4(remote)), None, "a payload this call did not send");

    let mut bad_sum = good.clone();
    bad_sum[22] ^= 0xff;
    assert_eq!(match_reply(&expect, &bad_sum, IpAddr::V4(remote)), None, "a broken ICMP checksum");

    let mut request = good.clone();
    request[20] = 8;
    assert_eq!(match_reply(&expect, &request, IpAddr::V4(remote)), None, "an echo request is no reply");

    let mut code = good.clone();
    code[21] = 1;
    assert_eq!(match_reply(&expect, &code, IpAddr::V4(remote)), None, "an echo reply with a code");

    let mut not_icmp = good.clone();
    not_icmp[9] = 17;
    assert_eq!(match_reply(&expect, &not_icmp, IpAddr::V4(remote)), None, "not an ICMP datagram");

    assert_eq!(match_reply(&expect, &good[..27], IpAddr::V4(remote)), None, "a truncated datagram");

    let mut options = vec![0x46];
    options.extend_from_slice(&good[1..20]);
    options.extend_from_slice(&[1, 1, 1, 0]);
    options.extend_from_slice(&good[20..]);
    let total = options.len() as u16;
    options[2..4].copy_from_slice(&total.to_be_bytes());
    assert_eq!(match_reply(&expect, &options, IpAddr::V4(remote)), Some((2, 24)), "an IPv4 header with options");
}

#[test]
fn match_reply_on_datagram_sockets() {
    let data = payload(&[7; 8], 8);
    let remote = Ipv4Addr::new(198, 51, 100, 5);
    let message = reply(false, 0x99, 1, &data, remote, false);
    let expect = Expect { v6: false, ip_header: false, remote: IpAddr::V4(remote), id: Some(0x99), payload: &data };
    assert_eq!(match_reply(&expect, &message, IpAddr::V4(remote)), Some((1, 16)));
    assert_eq!(match_reply(&expect, &message, v4("198.51.100.6")), None);
    // Before the first send bound the socket, any identifier goes.
    let unbound = Expect { id: None, ..expect.clone() };
    assert_eq!(match_reply(&unbound, &reply(false, 0x1234, 1, &data, remote, false), IpAddr::V4(remote)), Some((1, 16)));

    let remote6: Ipv6Addr = "2001:db8::5".parse().unwrap();
    let message6 = reply(true, 0x99, 4, &data, remote, false);
    let expect6 = Expect { v6: true, ip_header: false, remote: IpAddr::V6(remote6), id: Some(0x99), payload: &data };
    assert_eq!(match_reply(&expect6, &message6, IpAddr::V6(remote6)), Some((4, 16)));
    assert_eq!(match_reply(&expect6, &message, IpAddr::V6(remote6)), None, "an ICMPv4 echo reply type");
}

#[test]
fn outcome_counts() {
    let outcome = Outcome {
        socket: SocketKind::Raw,
        local: None,
        probes: vec![
            Probe { seq: 1, rtt: Some(Duration::from_micros(100)), bytes: 64, error: None },
            Probe { seq: 2, rtt: None, bytes: 0, error: None },
            Probe { seq: 3, rtt: Some(Duration::from_micros(400)), bytes: 64, error: None },
            Probe { seq: 4, rtt: None, bytes: 0, error: Some("sendto: network is unreachable".into()) },
        ],
        error: None,
    };
    assert_eq!(outcome.sent(), 3);
    assert_eq!(outcome.received(), 2);
    assert_eq!(outcome.rtt_us(), Some((100, 250, 400)));
    assert_eq!(SocketKind::Raw.as_str(), "raw");
    assert_eq!(SocketKind::Datagram.as_str(), "dgram");
    let none = Outcome { probes: vec![Probe { seq: 1, ..Probe::default() }], ..outcome };
    assert_eq!(none.rtt_us(), None);
}

#[test]
fn errno_texts() {
    assert_eq!(errno_text(113), "no route to host");
    assert_eq!(errno_text(1), "operation not permitted");
    assert_eq!(errno_text(4242), "errno 4242");
}

#[cfg(target_os = "linux")]
#[test]
fn ping_loopback_when_permitted() {
    // Unprivileged test hosts may allow neither socket (ping_group_range
    // and no CAP_NET_RAW): then the call says so and the test has nothing
    // to check.
    let req = Request::new(&Params { count: Some(2), interval_ms: Some(10), timeout_ms: Some(500), ..params("127.0.0.1") }).unwrap();
    match ping(&req) {
        Ok(outcome) => {
            assert_eq!(outcome.sent(), 2, "{outcome:?}");
            assert_eq!(outcome.received(), 2, "{outcome:?}");
            assert!(outcome.probes.iter().all(|probe| probe.bytes == 64), "{outcome:?}");
        }
        Err(err) => assert!(err.starts_with("socket: "), "{err}"),
    }
}
