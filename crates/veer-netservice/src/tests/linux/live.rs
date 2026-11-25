//! Live A/B test: the Rust and the Go DHCPv4, RA and DHCPv6 servers answer
//! the same client frames with the same bytes on a real topology, and a
//! real DHCP client (busybox udhcpc) gets the same lease from both.
//!
//! Run as root inside a scratch network namespace, with the Go server built
//! from tests/gocompat/netservice_live_server_test.go.txt:
//!
//! ```sh
//! unshare --net sh -c 'ip link set lo up; VEER_NETSERVICE_LIVE=1 \
//!   VEER_NETSERVICE_GO_SERVER=/path/netservice.test \
//!   ./veer_netservice-<hash> --ignored --exact tests::linux::live::rust_and_go_servers_answer_alike'
//! ```

use std::collections::BTreeMap;
use std::net::Ipv6Addr;
use std::os::fd::{AsRawFd, OwnedFd};
use std::process::Command;
use std::time::{Duration, Instant};

use crate::dhcpv4::*;
use crate::types::*;
use crate::{sys, DHCPv4Manager, IPv6Manager};

const BRIDGE: &str = "vnsbr0";
const PORT: &str = "vnsp0";
const CLIENT: &str = "vnsc0";
const BRIDGE_MAC: &str = "02:00:5e:10:00:01";
const CLIENT_MAC: [u8; 6] = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];
const CLIENT_LL: Ipv6Addr = Ipv6Addr::new(0xfe80, 0, 0, 0, 0x5054, 0x00ff, 0xfe12, 0x3456);

/// Runs a command and returns its stdout; panics with its output when it
/// fails.
pub(crate) fn run(cmd: &str, args: &[&str]) -> String {
    let out = Command::new(cmd).args(args).output().unwrap_or_else(|err| panic!("{cmd} {args:?}: {err}"));
    assert!(out.status.success(), "{cmd} {args:?}: {}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout).into_owned()
}

// The servers' configuration; netservice_live_server_test.go.txt has the same.
fn dhcpv4_config() -> DHCPv4Config {
    DHCPv4Config {
        bridge: BRIDGE.into(),
        server_cidr: "192.0.2.1/24".into(),
        server_ip: "192.0.2.1".into(),
        gateway: "192.0.2.1".into(),
        pool_start: "192.0.2.100".into(),
        pool_end: "192.0.2.199".into(),
        dns_servers: vec!["223.5.5.5".into(), "1.1.1.1".into()],
        ..Default::default()
    }
}

fn ra_config() -> RAConfig {
    RAConfig {
        target_interface: PORT.into(),
        managed: true,
        prefixes: vec!["2001:db8:100::/64".into()],
        routes: vec!["2001:db8::/48".into()],
        dns_servers: vec!["2001:db8::53".into()],
        ..Default::default()
    }
}

fn dhcpv6_config() -> DHCPv6Config {
    DHCPv6Config {
        target_interface: PORT.into(),
        addresses: vec!["2001:db8:100::10".into()],
        dns_servers: vec!["2001:db8::53".into()],
    }
}

fn setup() {
    teardown();
    let ip = |args: &[&str]| run("ip", args);
    ip(&["link", "add", BRIDGE, "type", "bridge"]);
    ip(&["link", "set", BRIDGE, "address", BRIDGE_MAC]);
    ip(&["link", "add", PORT, "type", "veth", "peer", "name", CLIENT]);
    ip(&["link", "set", CLIENT, "address", "52:54:00:12:34:56"]);
    ip(&["link", "set", PORT, "master", BRIDGE]);
    for name in [BRIDGE, PORT, CLIENT] {
        ip(&["link", "set", name, "up"]);
    }
    ip(&["addr", "add", "192.0.2.1/24", "dev", BRIDGE]);
    let deadline = Instant::now() + Duration::from_secs(10);
    while !run("ip", &["-6", "addr", "show", "dev", BRIDGE]).contains("fe80::") {
        assert!(Instant::now() < deadline, "{BRIDGE} has no link-local address");
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn teardown() {
    for name in [BRIDGE, PORT] {
        let _ = Command::new("ip").args(["link", "del", name]).output();
    }
}

/// A packet socket on the client end of the veth pair.
struct Client {
    fd: OwnedFd,
    ifindex: i32,
}

impl Client {
    fn open() -> Client {
        let (iface, _) = crate::packet::net_interface_by_name(CLIENT).unwrap();
        let fd = sys::open_packet_listener(iface.index, Duration::from_millis(100), &[]).unwrap();
        Client { fd, ifindex: iface.index }
    }

    fn send(&self, frame: &[u8]) {
        let ether_type = u16::from_be_bytes([frame[12], frame[13]]);
        sys::send_packet_frame(ether_type, self.ifindex, &frame[0..6], frame).unwrap();
    }

    /// The next received frame (not one of ours) that matches.
    fn wait(&self, timeout: Duration, matches: &dyn Fn(&[u8]) -> bool) -> Option<Vec<u8>> {
        let deadline = Instant::now() + timeout;
        let mut buf = vec![0u8; 4096];
        while Instant::now() < deadline {
            let mut fds = [libc::pollfd { fd: self.fd.as_raw_fd(), events: libc::POLLIN, revents: 0 }];
            if sys::poll(&mut fds, 100).unwrap_or(0) == 0 {
                continue;
            }
            while let Ok(n) = sys::recv_dontwait(self.fd.as_raw_fd(), &mut buf) {
                let frame = &buf[..n];
                if frame.len() > 12 && frame[6..12] != CLIENT_MAC && matches(frame) {
                    return Some(frame.to_vec());
                }
            }
        }
        None
    }

    /// Sends frame every 500 ms until a matching answer comes.
    fn ask(&self, frame: &[u8], timeout: Duration, matches: &dyn Fn(&[u8]) -> bool) -> Option<Vec<u8>> {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            self.send(frame);
            if let Some(reply) = self.wait(Duration::from_millis(500), matches) {
                return Some(reply);
            }
        }
        None
    }
}

fn dhcpv4_request(message_type: u8, requested: Option<[u8; 4]>) -> Vec<u8> {
    let mut payload = vec![0u8; 240];
    payload[..3].copy_from_slice(&[1, 1, 6]);
    payload[4..8].copy_from_slice(&0x1122_3344u32.to_be_bytes());
    payload[28..34].copy_from_slice(&CLIENT_MAC);
    payload[236..240].copy_from_slice(&DHCPV4_MAGIC_COOKIE.to_be_bytes());
    payload.extend(build_dhcpv4_option(DHCPV4_OPTION_MESSAGE_TYPE, &[message_type]));
    if let Some(ip) = requested {
        payload.extend(build_dhcpv4_option(DHCPV4_OPTION_REQUESTED_IP, &ip));
        payload.extend(build_dhcpv4_option(DHCPV4_OPTION_SERVER_ID, &[192, 0, 2, 1]));
    }
    payload.push(DHCPV4_OPTION_END);
    let udp_len = 8 + payload.len();
    let mut frame = Vec::new();
    frame.extend_from_slice(&[0xff; 6]);
    frame.extend_from_slice(&CLIENT_MAC);
    frame.extend_from_slice(&0x0800u16.to_be_bytes());
    let mut ip = vec![0x45, 0, 0, 0, 0, 0, 0, 0, 64, 17, 0, 0, 0, 0, 0, 0, 255, 255, 255, 255];
    ip[2..4].copy_from_slice(&((20 + udp_len) as u16).to_be_bytes());
    let checksum = internet_checksum(&ip);
    ip[10..12].copy_from_slice(&checksum.to_be_bytes());
    frame.extend(ip);
    frame.extend_from_slice(&DHCPV4_CLIENT_PORT.to_be_bytes());
    frame.extend_from_slice(&DHCPV4_SERVER_PORT.to_be_bytes());
    frame.extend_from_slice(&(udp_len as u16).to_be_bytes());
    frame.extend_from_slice(&[0, 0]);
    frame.extend(payload);
    frame
}

fn ipv6_frame(dst_mac: [u8; 6], dst: Ipv6Addr, next_header: u8, hop_limit: u8, payload: &[u8]) -> Vec<u8> {
    let mut frame = Vec::new();
    frame.extend_from_slice(&dst_mac);
    frame.extend_from_slice(&CLIENT_MAC);
    frame.extend_from_slice(&0x86ddu16.to_be_bytes());
    frame.extend_from_slice(&[0x60, 0, 0, 0]);
    frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    frame.extend_from_slice(&[next_header, hop_limit]);
    frame.extend_from_slice(&CLIENT_LL.octets());
    frame.extend_from_slice(&dst.octets());
    frame.extend_from_slice(payload);
    frame
}

fn router_solicitation() -> Vec<u8> {
    let all_routers = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 2);
    let mut icmp = vec![133, 0, 0, 0, 0, 0, 0, 0, 1, 1];
    icmp.extend_from_slice(&CLIENT_MAC);
    let checksum = crate::router_advertisement::icmpv6_checksum(&CLIENT_LL, &all_routers, &icmp);
    icmp[2..4].copy_from_slice(&checksum.to_be_bytes());
    ipv6_frame([0x33, 0x33, 0, 0, 0, 2], all_routers, 58, 255, &icmp)
}

fn dhcpv6_solicit() -> Vec<u8> {
    let mut msg = vec![1, 0xab, 0xcd, 0xef];
    msg.extend(crate::dhcpv6::build_dhcpv6_option(1, &crate::dhcpv6::build_dhcpv6_duid(&CLIENT_MAC)).unwrap());
    msg.extend(crate::dhcpv6::build_dhcpv6_option(8, &[0, 0]).unwrap());
    msg.extend(crate::dhcpv6::build_dhcpv6_option(3, &[0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0]).unwrap());
    let mut udp = Vec::new();
    udp.extend_from_slice(&546u16.to_be_bytes());
    udp.extend_from_slice(&547u16.to_be_bytes());
    udp.extend_from_slice(&((8 + msg.len()) as u16).to_be_bytes());
    udp.extend_from_slice(&[0, 0]);
    udp.extend(msg);
    let dst = crate::dhcpv6::DHCPV6_ALL_SERVERS_AND_RELAYS;
    let checksum = crate::dhcpv6::udp_checksum_ipv6(&CLIENT_LL, &dst, &udp);
    udp[6..8].copy_from_slice(&checksum.to_be_bytes());
    ipv6_frame([0x33, 0x33, 0, 1, 0, 2], dst, 17, 1, &udp)
}

fn is_dhcpv4_reply(kind: u8) -> impl Fn(&[u8]) -> bool {
    move |frame: &[u8]| {
        parse_reply_payload(frame).and_then(|p| parse_dhcpv4_message(&p).ok()).is_some_and(|m| m.op == 2 && m.message_type == kind)
    }
}

/// The BOOTP payload of a server reply (UDP 67 -> 68).
fn parse_reply_payload(frame: &[u8]) -> Option<Vec<u8>> {
    if frame.len() < 14 + 28 || frame[12..14] != [0x08, 0x00] || frame[14 + 9] != 17 || frame[34..36] != [0, 67] {
        return None;
    }
    Some(frame[42..].to_vec())
}

fn is_router_advertisement(frame: &[u8]) -> bool {
    frame.len() > 54 && frame[12..14] == [0x86, 0xdd] && frame[20] == 58 && frame[54] == 134
}

fn is_dhcpv6_advertise(frame: &[u8]) -> bool {
    frame.len() > 62 && frame[12..14] == [0x86, 0xdd] && frame[20] == 17 && frame[54..56] == [0x02, 0x23] && frame[62] == 2
}

/// What a server implementation answered.
fn exchange(client: &Client) -> BTreeMap<&'static str, Vec<u8>> {
    let mut out = BTreeMap::new();
    let ra = client.wait(Duration::from_secs(5), &is_router_advertisement).expect("unsolicited router advertisement");
    out.insert("1 unsolicited RA", ra);
    let offer = client.ask(&dhcpv4_request(DHCPV4_MESSAGE_DISCOVER, None), Duration::from_secs(8), &is_dhcpv4_reply(DHCPV4_MESSAGE_OFFER)).expect("DHCPOFFER");
    let yiaddr: [u8; 4] = parse_reply_payload(&offer).unwrap()[16..20].try_into().unwrap();
    out.insert("2 offer", offer);
    let ack = client.ask(&dhcpv4_request(DHCPV4_MESSAGE_REQUEST, Some(yiaddr)), Duration::from_secs(5), &is_dhcpv4_reply(DHCPV4_MESSAGE_ACK)).expect("DHCPACK");
    out.insert("3 ack", ack);
    client.send(&router_solicitation());
    let solicited = client.wait(Duration::from_secs(6), &is_router_advertisement).expect("solicited router advertisement");
    out.insert("4 solicited RA", solicited);
    let advertise = client.ask(&dhcpv6_solicit(), Duration::from_secs(5), &is_dhcpv6_advertise).expect("DHCPv6 ADVERTISE");
    out.insert("5 dhcpv6 advertise", advertise);
    out
}

/// busybox udhcpc's lease line.
fn udhcpc_lease() -> String {
    let out = Command::new("busybox")
        .args(["udhcpc", "-i", CLIENT, "-f", "-q", "-n", "-t", "5", "-T", "1", "-s", "/bin/true"])
        .output()
        .expect("busybox udhcpc");
    let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    text.lines().find(|l| l.contains("lease of")).map(|l| l.trim().to_string()).unwrap_or_else(|| panic!("udhcpc: {text}"))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
#[ignore = "needs root in a scratch network namespace, busybox and the Go live server; VEER_NETSERVICE_LIVE=1"]
fn rust_and_go_servers_answer_alike() {
    if std::env::var("VEER_NETSERVICE_LIVE").as_deref() != Ok("1") {
        return;
    }
    let go_server = std::env::var("VEER_NETSERVICE_GO_SERVER").expect("VEER_NETSERVICE_GO_SERVER");
    setup();

    // Rust.
    let client = Client::open();
    let dhcpv4 = DHCPv4Manager::new();
    let ipv6 = IPv6Manager::new();
    dhcpv4.ensure(&dhcpv4_config()).unwrap();
    ipv6.ensure_ra(&ra_config()).unwrap();
    ipv6.ensure_dhcpv6(&dhcpv6_config()).unwrap();
    let rust = exchange(&client);
    let rust_lease = udhcpc_lease();
    let status = dhcpv4.snapshot();
    let counters = ipv6.snapshot();
    ipv6.close().unwrap();
    dhcpv4.close().unwrap();
    drop(client);
    eprintln!("rust dhcpv4 status: {status:?}\nrust ipv6 counters: {counters:?}");
    assert_eq!(status[BRIDGE].status, "running", "{status:?}");
    assert_eq!(counters[PORT].ra_status, "running", "{counters:?}");
    assert_eq!(counters[PORT].dhcpv6_status, "running", "{counters:?}");

    // Go, on the same topology (its servers start fresh, as the Rust ones did).
    let stop_file = std::env::temp_dir().join(format!("veer-netservice-live-stop-{}", std::process::id()));
    let _ = std::fs::remove_file(&stop_file);
    let client = Client::open();
    let mut child = Command::new(&go_server)
        .args(["-test.run", "^TestRIIRLiveServer$"])
        .env("RIIR_LIVE_STOP", &stop_file)
        .spawn()
        .expect("start the Go live server");
    let go = exchange(&client);
    let go_lease = udhcpc_lease();
    std::fs::write(&stop_file, b"").unwrap();
    let exit = child.wait().unwrap();
    let _ = std::fs::remove_file(&stop_file);
    teardown();
    assert!(exit.success(), "Go live server: {exit}");

    for (name, frame) in &rust {
        eprintln!("{name}: {} bytes", frame.len());
        assert_eq!(hex(frame), hex(&go[name]), "{name}: the Rust and Go servers answered differently");
    }
    eprintln!("udhcpc: rust {rust_lease:?}, go {go_lease:?}");
    assert_eq!(rust_lease, go_lease, "udhcpc got different leases");
}
