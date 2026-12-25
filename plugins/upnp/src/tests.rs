use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream, UdpSocket};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use veer_plugin::testing::{FakeHost, Harness};
use veer_plugin::{json, MsgKind, Value};

use crate::config::{Ipv4Cidr, PortRange, Settings};
use crate::protocol::{
    extract_xml_tag, matching_targets, parse_http_request, parse_msearch, parse_soap_action, render_root_desc_xml, xml_escape, HttpParse,
    URN_WAN_IP_CONN_V1,
};
use crate::{Upnp, CLOCK_SHIFT_MS, EVENT_TIMER, EXPIRY_TIMER, RESTART_TIMER, TEST_BIND_OVERRIDES};

const MANIFEST: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/plugin.json");

struct TestEnv {
    fake: Arc<FakeHost>,
    links: Arc<Mutex<HashMap<String, Value>>>,
    wans: Arc<Mutex<HashMap<String, Value>>>,
    firewall_snap: Arc<Mutex<Option<Value>>>,
}

impl TestEnv {
    fn new() -> Self {
        let fake = FakeHost::new();
        let links = Arc::new(Mutex::new(HashMap::<String, Value>::new()));
        let wans = Arc::new(Mutex::new(HashMap::<String, Value>::new()));
        let firewall_snap = Arc::new(Mutex::new(None::<Value>));

        let l_get = links.clone();
        fake.adapter("net.link.get", move |args| {
            let name = args.first().and_then(Value::as_str).unwrap_or("");
            Ok(l_get.lock().unwrap().get(name).cloned().unwrap_or(Value::Null))
        });
        let l_list = links.clone();
        fake.adapter("net.link.list", move |_args| {
            Ok(Value::Array(l_list.lock().unwrap().values().cloned().collect()))
        });
        let w_get = wans.clone();
        let fw_get = firewall_snap.clone();
        fake.adapter("plugins.resources.get", move |args| {
            let plugin = args.first().and_then(Value::as_str).unwrap_or("");
            let res = args.get(1).and_then(Value::as_str).unwrap_or("");
            let key = args.get(2).and_then(Value::as_str).unwrap_or("");
            if plugin == "wan_core" && res == "status" {
                Ok(w_get.lock().unwrap().get(key).cloned().unwrap_or(Value::Null))
            } else if plugin == "firewall" && res == "snapshots" && key == "applied" {
                Ok(fw_get.lock().unwrap().clone().unwrap_or(Value::Null))
            } else {
                Ok(Value::Null)
            }
        });
        let w_list = wans.clone();
        fake.adapter("plugins.resources.list", move |args| {
            let plugin = args.first().and_then(Value::as_str).unwrap_or("");
            let res = args.get(1).and_then(Value::as_str).unwrap_or("");
            if plugin == "wan_core" && res == "status" {
                Ok(Value::Array(w_list.lock().unwrap().values().cloned().collect()))
            } else {
                Ok(Value::Array(Vec::new()))
            }
        });
        fake.adapter("crypto.randomBytes", |_args| Ok(json!({"hex": "0123456789abcdef0123456789abcdef"})));

        TestEnv { fake, links, wans, firewall_snap }
    }

    fn set_wan(&self, key: &str, data: Value) {
        self.wans.lock().unwrap().insert(key.to_string(), json!({"key": key, "enabled": true, "data": data}));
    }

    fn set_link(&self, name: &str, addresses: &[&str], up: bool) {
        self.links
            .lock()
            .unwrap()
            .insert(name.to_string(), json!({"name": name, "up": up, "kind": "bridge", "addresses": addresses}));
    }

    fn harness(&self) -> Harness<Upnp> {
        Harness::<Upnp>::load(MANIFEST, self.fake.clone())
    }
}

fn http_exchange(addr: SocketAddr, request: &str) -> String {
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).expect("connect http");
    stream.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    stream.write_all(request.as_bytes()).unwrap();
    let mut resp = String::new();
    stream.read_to_string(&mut resp).unwrap();
    resp
}

fn soap_call(addr: SocketAddr, action: &str, body_inner: &str) -> String {
    let xml = format!(
        "<?xml version=\"1.0\"?>\
         <s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\">\
         <s:Body><u:{action} xmlns:u=\"{URN_WAN_IP_CONN_V1}\">{body_inner}</u:{action}></s:Body>\
         </s:Envelope>"
    );
    let req = format!(
        "POST /ctl/IPConn HTTP/1.1\r\n\
         Host: {addr}\r\n\
         Content-Type: text/xml; charset=\"utf-8\"\r\n\
         Content-Length: {}\r\n\
         SOAPAction: \"{URN_WAN_IP_CONN_V1}#{action}\"\r\n\r\n{xml}",
        xml.len()
    );
    http_exchange(addr, &req)
}

fn wait_for_post(fake: &Arc<FakeHost>, expected_count: usize) {
    let deadline = Instant::now() + Duration::from_secs(3);
    while fake.posts().len() < expected_count {
        assert!(Instant::now() < deadline, "timed out waiting for service post");
        std::thread::sleep(Duration::from_millis(10));
    }
}

// ---- Pure config & protocol tests

#[test]
fn settings_port_ranges_and_cidr_whitelists_validate_boundaries() {
    let r = PortRange::parse("1024-65535").unwrap();
    assert!(r.contains(1024) && r.contains(8080) && !r.contains(80));
    assert_eq!(PortRange::parse("8080").unwrap().to_string(), "8080");
    assert!(PortRange::parse("0-100").is_err());
    assert!(PortRange::parse("5000-4000").is_err());

    let c = Ipv4Cidr::parse("192.168.1.0/24").unwrap();
    assert!(c.contains(Ipv4Addr::new(192, 168, 1, 55)));
    assert!(!c.contains(Ipv4Addr::new(192, 168, 2, 1)));
    assert!(Ipv4Cidr::parse("192.168.1.1/33").is_err());
    assert!(Ipv4Cidr::parse("not-an-ip").is_err());

    let s = Settings::from_record(&json!({
        "enabled": true,
        "lan_interfaces": ["br-lan"],
        "http_port": 49152,
        "allowed_external_ports": ["10000-20000"],
        "default_lease_seconds": 600,
        "max_lease_seconds": 3600,
        "allow_permanent_lease": false
    }))
    .unwrap();
    assert_eq!(s.effective_lease_seconds(0), Some(600));
    assert_eq!(s.effective_lease_seconds(99999), Some(3600));
    assert_eq!(s.effective_lease_seconds(10), Some(60));
    assert!(s.allows_external_port(15000));
    assert!(!s.allows_external_port(80));

    // Reject invalid boundaries
    assert!(Settings::from_record(&json!({"http_port": 80})).is_err());
    assert!(Settings::from_record(&json!({"max_mappings": 0})).is_err());
    assert!(Settings::from_record(&json!({"default_lease_seconds": 7200, "max_lease_seconds": 3600})).is_err());
    assert!(Settings::from_record(&json!({"allowed_external_ports": []})).is_err());
}

#[test]
fn ssdp_and_soap_protocol_parsers_handle_valid_and_malformed_inputs() {
    let raw = b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 3\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:2\r\n\r\n";
    let parsed = parse_msearch(raw).unwrap();
    assert_eq!(parsed.mx, 3);
    assert_eq!(matching_targets(&parsed.st, "abc").len(), 1);
    assert_eq!(matching_targets("ssdp:all", "abc").len(), 7);
    assert!(parse_msearch(b"NOTIFY * HTTP/1.1\r\n").is_none());

    let desc = render_root_desc_xml("Veer <Lab> & Router", "1234", Ipv4Addr::new(192, 168, 1, 1), 49152);
    assert!(desc.contains("Veer &lt;Lab&gt; &amp; Router"));
    assert!(desc.contains("http://192.168.1.1:49152/"));
    assert_eq!(xml_escape("a<b>c\"d'e&f"), "a&lt;b&gt;c&quot;d&apos;e&amp;f");

    let (svc, act) = parse_soap_action("\"urn:schemas-upnp-org:service:WANIPConnection:1#AddPortMapping\"").unwrap();
    assert_eq!(svc, URN_WAN_IP_CONN_V1);
    assert_eq!(act, "AddPortMapping");

    let soap = "<s:Body><u:AddPortMapping><NewExternalPort>3074</NewExternalPort><u:NewPortMappingDescription>Xbox &amp; Live</u:NewPortMappingDescription></u:AddPortMapping></s:Body>";
    assert_eq!(extract_xml_tag(soap, "NewExternalPort").as_deref(), Some("3074"));
    assert_eq!(extract_xml_tag(soap, "NewPortMappingDescription").as_deref(), Some("Xbox & Live"));
    assert_eq!(extract_xml_tag("<NewRemoteHost/>", "NewRemoteHost").as_deref(), Some(""));

    assert_eq!(parse_http_request(b"GET /rootDesc.xml HTTP/1.1\r\nHost: x\r\n"), HttpParse::Incomplete);
    assert!(matches!(parse_http_request(b"GET /rootDesc.xml HTTP/1.1\r\nHost: x\r\n\r\n"), HttpParse::Complete(_)));
}

// ---- Full live ServiceThread + SSDP + SOAP + forward_rule_plans integration

#[test]
fn live_ssdp_soap_forward_plans_lease_expiry_and_revoke() {
    // Bind ephemeral SSDP UDP and HTTP TCP ports on 127.0.0.1 for local test isolation.
    TEST_BIND_OVERRIDES.with(|c| *c.borrow_mut() = Some((Some(0), Some(0))));
    CLOCK_SHIFT_MS.with(|c| c.set(0));

    let env = TestEnv::new();
    env.set_wan("default", json!({"usable": true, "local_interface": "veerwan0", "ipv4": "203.0.113.77"}));
    // The router is 127.0.0.2; test clients connect from 127.0.0.1.
    env.set_link("br-lan", &["127.0.0.2/8"], true);
    *env.firewall_snap.lock().unwrap() = Some(json!({
        "key": "applied",
        "data": {
            "settings": {"interfaces": ["veerwan0"]},
            "policies": [{"protocol": "any", "default_action": "drop"}]
        }
    }));

    env.fake.put_record(
        "settings",
        "default",
        json!({
            "enabled": true,
            "wan_id": "default",
            "lan_interfaces": ["br-lan"],
            "http_port": 49152,
            "friendly_name": "Veer Test IGD",
            "secure_mode": true,
            "allowed_external_ports": ["10000-20000"],
            "allowed_internal_ports": ["10000-20000"],
            "default_lease_seconds": 120,
            "max_lease_seconds": 600,
            "allow_permanent_lease": false
        }),
        true,
    );

    let mut h = env.harness();
    h.reconcile().unwrap();

    let st = env.fake.data("status", "default");
    assert_eq!(st["state"], "running");
    assert_eq!(st["wan_ip"], "203.0.113.77");
    assert_eq!(st["ssdp_listening"], true);
    // Firewall conflict warning must surface cleanly
    assert!(st["warnings"].as_array().unwrap().iter().any(|w| w.as_str().unwrap_or("").contains("firewall")));

    let http_addr: SocketAddr = st["listeners"][0]["address"].as_str().unwrap().parse().unwrap();
    let ssdp_addr: SocketAddr = st["ssdp_address"].as_str().unwrap().parse().unwrap();

    // 1. Real SSDP M-SEARCH UDP round-trip
    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    udp.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let msearch = "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: urn:schemas-upnp-org:service:WANIPConnection:1\r\n\r\n";
    udp.send_to(msearch.as_bytes(), ssdp_addr).unwrap();
    let mut buf = [0u8; 2048];
    let (n, _) = udp.recv_from(&mut buf).unwrap();
    let reply = String::from_utf8_lossy(&buf[..n]);
    assert!(reply.starts_with("HTTP/1.1 200 OK"));
    assert!(reply.contains(&format!("LOCATION: http://{http_addr}/rootDesc.xml")));

    // 2. Real GET /rootDesc.xml and /WANIPCn.xml
    let root_xml = http_exchange(http_addr, &format!("GET /rootDesc.xml HTTP/1.1\r\nHost: {http_addr}\r\n\r\n"));
    assert!(root_xml.contains("200 OK"));
    assert!(root_xml.contains("Veer Test IGD"));
    let scpd_xml = http_exchange(http_addr, &format!("GET /WANIPCn.xml HTTP/1.1\r\nHost: {http_addr}\r\n\r\n"));
    assert!(scpd_xml.contains("AddPortMapping"));

    // 3. Real SOAP GetExternalIPAddress
    let ext_ip = soap_call(http_addr, "GetExternalIPAddress", "");
    assert!(ext_ip.contains("<NewExternalIPAddress>203.0.113.77</NewExternalIPAddress>"));

    // 4. Policy rejections: privileged port & secure_mode spoofing another IP
    let bad_port = soap_call(
        http_addr,
        "AddPortMapping",
        "<NewRemoteHost></NewRemoteHost><NewExternalPort>22</NewExternalPort><NewProtocol>TCP</NewProtocol><NewInternalPort>12000</NewInternalPort><NewInternalClient>127.0.0.1</NewInternalClient><NewEnabled>1</NewEnabled><NewPortMappingDescription>ssh</NewPortMappingDescription><NewLeaseDuration>120</NewLeaseDuration>",
    );
    assert!(bad_port.contains("500 Internal Server Error"));
    assert!(bad_port.contains("<errorCode>501</errorCode>"));

    let bad_client = soap_call(
        http_addr,
        "AddPortMapping",
        "<NewRemoteHost></NewRemoteHost><NewExternalPort>15000</NewExternalPort><NewProtocol>TCP</NewProtocol><NewInternalPort>15000</NewInternalPort><NewInternalClient>192.168.1.99</NewInternalClient><NewEnabled>1</NewEnabled><NewPortMappingDescription>spoof</NewPortMappingDescription><NewLeaseDuration>120</NewLeaseDuration>",
    );
    assert!(bad_client.contains("<errorCode>718</errorCode>"));

    // 5. Valid AddPortMapping (duration 0 clamped to default 120 s) -> service posts wake -> host creates forward_rule_plans!
    let add_ok = soap_call(
        http_addr,
        "AddPortMapping",
        "<NewRemoteHost></NewRemoteHost><NewExternalPort>15000</NewExternalPort><NewProtocol>UDP</NewProtocol><NewInternalPort>15001</NewInternalPort><NewInternalClient>127.0.0.1</NewInternalClient><NewEnabled>1</NewEnabled><NewPortMappingDescription>Game Lobby</NewPortMappingDescription><NewLeaseDuration>0</NewLeaseDuration>",
    );
    assert!(add_ok.contains("200 OK"));
    wait_for_post(&env.fake, 1);
    let post_payload = env.fake.posts().last().unwrap().clone();
    h.run(MsgKind::Wake, "onWake", json!({"payload": post_payload})).unwrap();

    // Verify forward_rule_plans record and expiry timer
    let plan = env.fake.data("forward_rule_plans", "upnp_udp_15000");
    assert_eq!(plan["in_interface"], "veerwan0");
    assert_eq!(plan["in_ip"], "203.0.113.77");
    assert_eq!(plan["in_port"], 15000);
    assert_eq!(plan["out_interface"], "br-lan");
    assert_eq!(plan["out_ip"], "127.0.0.1");
    assert_eq!(plan["out_port"], 15001);
    assert_eq!(plan["protocol"], "udp");
    assert_eq!(plan["tag"], "upnp");
    assert!(env.fake.timer(EXPIRY_TIMER).is_some());

    // Query via SOAP GetGenericPortMappingEntry
    let entry = soap_call(http_addr, "GetGenericPortMappingEntry", "<NewPortMappingIndex>0</NewPortMappingIndex>");
    assert!(entry.contains("<NewExternalPort>15000</NewExternalPort>"));
    assert!(entry.contains("<NewPortMappingDescription>Game Lobby</NewPortMappingDescription>"));

    // Read-only mode blocks revoke_mapping and clear_mappings, allows status
    for action in ["revoke_mapping", "clear_mappings"] {
        let ctx = json!({
            "action": {"id": action, "runtime_update": "runtime_apply"},
            "payload": {"key": "upnp_udp_15000"},
            "request": {"source": "api", "read_only": true}
        });
        assert!(h.run(MsgKind::Action, "onAction", ctx).is_err());
    }
    let query_st = h.query("status", json!({}));
    assert_eq!(query_st["mappings"].as_array().unwrap().len(), 1);

    // 6. Manual revoke removes mapping & forward_rule_plans
    h.action("revoke_mapping", json!({"key": "upnp_udp_15000"})).unwrap();
    assert!(env.fake.record("forward_rule_plans", "upnp_udp_15000").is_none());
    assert!(env.fake.record("mappings", "upnp_udp_15000").is_none());
    assert!(env.fake.timer(EXPIRY_TIMER).is_none());

    // 7. Add another mapping and verify automatic expiration cleans up forward_rule_plans
    let add2 = soap_call(
        http_addr,
        "AddPortMapping",
        "<NewRemoteHost></NewRemoteHost><NewExternalPort>16000</NewExternalPort><NewProtocol>TCP</NewProtocol><NewInternalPort>16000</NewInternalPort><NewInternalClient>127.0.0.1</NewInternalClient><NewEnabled>1</NewEnabled><NewPortMappingDescription>Temp App</NewPortMappingDescription><NewLeaseDuration>60</NewLeaseDuration>",
    );
    assert!(add2.contains("200 OK"));
    wait_for_post(&env.fake, 2);
    let post2 = env.fake.posts().last().unwrap().clone();
    h.run(MsgKind::Wake, "onWake", json!({"payload": post2})).unwrap();
    assert!(env.fake.record("forward_rule_plans", "upnp_tcp_16000").is_some());

    // Advance plugin wall clock past 60 s and fire EXPIRY_TIMER
    CLOCK_SHIFT_MS.with(|c| c.set(120_000));
    h.fire_timer(EXPIRY_TIMER).unwrap();
    assert!(env.fake.record("forward_rule_plans", "upnp_tcp_16000").is_none());
    assert!(env.fake.record("mappings", "upnp_tcp_16000").is_none());

    // 8. Network address change debounces via EVENT_TIMER
    h.emit("net.addr", json!({"operation": "add", "interface": "veerwan0", "cidr": "203.0.113.88/32"})).unwrap();
    assert!(env.fake.timer(EVENT_TIMER).is_some());

    // 9. Deactivate stops service thread and clears all timers
    h.deactivate().unwrap();
    assert!(env.fake.timers().is_empty());
    assert_eq!(env.fake.data("status", "default")["state"], "disabled");

    TEST_BIND_OVERRIDES.with(|c| *c.borrow_mut() = None);
    CLOCK_SHIFT_MS.with(|c| c.set(0));
}

#[test]
fn mappings_never_point_at_the_router_itself() {
    TEST_BIND_OVERRIDES.with(|c| *c.borrow_mut() = Some((None, Some(0))));
    let env = TestEnv::new();
    env.set_wan("default", json!({"usable": true, "local_interface": "veerwan0", "ipv4": "203.0.113.20"}));
    // The router is 127.0.0.2; test clients connect from 127.0.0.1.
    env.set_link("br-lan", &["127.0.0.2/8"], true);
    env.fake.put_record(
        "settings",
        "default",
        json!({
            "enabled": true,
            "wan_id": "default",
            "lan_interfaces": ["br-lan"],
            "secure_mode": false,
            "allowed_external_ports": ["10000-20000"],
            "allowed_internal_ports": ["10000-20000"]
        }),
        true,
    );
    let mut h = env.harness();
    h.reconcile().unwrap();
    let addr: SocketAddr = env.fake.data("status", "default")["listeners"][0]["address"].as_str().unwrap().parse().unwrap();
    let add = |client: &str, port: u16| {
        soap_call(
            addr,
            "AddPortMapping",
            &format!("<NewRemoteHost></NewRemoteHost><NewExternalPort>{port}</NewExternalPort><NewProtocol>TCP</NewProtocol><NewInternalPort>{port}</NewInternalPort><NewInternalClient>{client}</NewInternalClient><NewEnabled>1</NewEnabled><NewPortMappingDescription>x</NewPortMappingDescription><NewLeaseDuration>120</NewLeaseDuration>"),
        )
    };
    // Without secure mode a client may map another LAN address, but never
    // the router's own: that would open the router's services to the WAN.
    let own = add("127.0.0.2", 15040);
    assert!(own.contains("<errorCode>501</errorCode>"), "{own}");
    assert!(own.contains("must not be the router"), "{own}");
    assert!(add("127.0.0.1", 15041).contains("200 OK"));
    h.deactivate().unwrap();
    TEST_BIND_OVERRIDES.with(|c| *c.borrow_mut() = None);
}

/// The service on 127.0.0.2, and the address it answers HTTP on.
fn running(env: &TestEnv, settings: Value) -> (Harness<Upnp>, SocketAddr) {
    TEST_BIND_OVERRIDES.with(|c| *c.borrow_mut() = Some((Some(0), Some(0))));
    env.set_wan("default", json!({"usable": true, "local_interface": "veerwan0", "ipv4": "203.0.113.22"}));
    env.set_link("br-lan", &["127.0.0.2/8"], true);
    let mut all = json!({"enabled": true, "wan_id": "default", "lan_interfaces": ["br-lan"], "allowed_external_ports": ["1024-65535"]});
    all.as_object_mut().unwrap().extend(settings.as_object().unwrap().clone());
    env.fake.put_record("settings", "default", all, true);
    let mut h = env.harness();
    h.reconcile().unwrap();
    TEST_BIND_OVERRIDES.with(|c| *c.borrow_mut() = None);
    let addr = env.fake.data("status", "default")["listeners"][0]["address"].as_str().unwrap().parse().unwrap();
    (h, addr)
}

/// A connection from an address of the loopback network.
fn connect_from(source: &str, addr: SocketAddr) -> TcpStream {
    let socket = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None).unwrap();
    socket.bind(&SocketAddr::new(source.parse().unwrap(), 0).into()).unwrap();
    socket.connect(&addr.into()).unwrap();
    socket.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    socket.into()
}

fn add_mapping(addr: SocketAddr, port: u16) -> String {
    soap_call(
        addr,
        "AddPortMapping",
        &format!("<NewRemoteHost></NewRemoteHost><NewExternalPort>{port}</NewExternalPort><NewProtocol>UDP</NewProtocol><NewInternalPort>{port}</NewInternalPort><NewInternalClient>127.0.0.1</NewInternalClient><NewEnabled>1</NewEnabled><NewPortMappingDescription>x</NewPortMappingDescription><NewLeaseDuration>120</NewLeaseDuration>"),
    )
}

#[test]
fn web_pages_are_no_devices() {
    let env = TestEnv::new();
    let (mut h, addr) = running(&env, json!({}));
    let ask = |headers: &str| http_exchange(addr, &format!("GET /rootDesc.xml HTTP/1.1\r\n{headers}\r\n"));
    for headers in ["", "Host:\r\n", "Host: 127.0.0.2\r\n", "Host: 127.0.0.2:5000\r\n"] {
        assert!(ask(headers).starts_with("HTTP/1.1 200 "), "{headers:?}");
    }
    for headers in ["Host: router.example\r\n", "Host: router.example:5000\r\n", "Host: 127.0.0.2\r\nOrigin: http://a.example\r\n", "Host: 127.0.0.2\r\nOrigin: null\r\n"] {
        assert!(ask(headers).starts_with("HTTP/1.1 403 "), "{headers:?}");
    }
    h.deactivate().unwrap();
}

#[test]
fn idle_connections_leave_room_for_other_devices() {
    let env = TestEnv::new();
    let (mut h, addr) = running(&env, json!({}));
    let mut idle: Vec<Vec<TcpStream>> = Vec::new();
    for device in 11..15 {
        idle.push((0..8).map(|_| connect_from(&format!("127.0.0.{device}"), addr)).collect());
    }
    // No more than eight of one device.
    let mut more = connect_from("127.0.0.11", addr);
    assert!(!matches!(more.read(&mut [0; 16]), Ok(n) if n > 0));
    // All places are taken, until one of them ends.
    let mut waiting = connect_from("127.0.0.20", addr);
    waiting.write_all(b"GET /rootDesc.xml HTTP/1.1\r\nHost: 127.0.0.2\r\n\r\n").unwrap();
    std::thread::sleep(Duration::from_millis(100));
    drop(idle[0].pop());
    let mut answer = String::new();
    waiting.read_to_string(&mut answer).unwrap();
    assert!(answer.starts_with("HTTP/1.1 200 "), "{answer}");
    h.deactivate().unwrap();
}

#[test]
fn every_search_of_a_burst_is_read() {
    let env = TestEnv::new();
    let (mut h, _) = running(&env, json!({}));
    let ssdp: SocketAddr = env.fake.data("status", "default")["ssdp_address"].as_str().unwrap().parse().unwrap();
    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    for _ in 0..200 {
        udp.send_to(b"M-SEARCH * HTTP/1.1\r\nMAN: \"ssdp:discover\"\r\nST: urn:nobody\r\n\r\n", ssdp).unwrap();
    }
    let deadline = Instant::now() + Duration::from_secs(3);
    while h.query("status", json!({}))["stats"]["ssdp_searches"] != 200 {
        assert!(Instant::now() < deadline, "{}", h.query("status", json!({}))["stats"]);
        std::thread::sleep(Duration::from_millis(20));
    }
    h.deactivate().unwrap();
}

#[test]
fn a_device_that_never_stops_asking_is_one_among_others() {
    let env = TestEnv::new();
    let (mut h, addr) = running(&env, json!({"max_mappings": 20}));
    // Half of the table is the most that one address gets.
    for port in 15000..15010 {
        assert!(add_mapping(addr, port).contains("200 OK"), "{port}");
    }
    assert!(add_mapping(addr, 15010).contains("<errorCode>501</errorCode>"));
    // Renewed without end, they wake the plugin a few times and not each time.
    for _ in 0..5 {
        for port in 15000..15010 {
            assert!(add_mapping(addr, port).contains("200 OK"), "{port}");
        }
    }
    let posts = env.fake.posts().len();
    assert!((10..40).contains(&posts), "{posts} posts");
    h.deactivate().unwrap();
}

#[test]
fn the_last_of_many_changes_is_reported_too() {
    use crate::server::{Reports, REPORT_BURST, REPORT_EVERY};
    let start = Instant::now();
    let mut reports = Reports::new(start);
    assert!(!reports.take(start) && reports.wait(start).is_none(), "nothing changed");
    for _ in 0..REPORT_BURST {
        reports.due = true;
        assert!(reports.take(start));
    }
    reports.due = true;
    assert!(!reports.take(start));
    assert_eq!(reports.wait(start), Some(REPORT_EVERY));
    let later = start + REPORT_EVERY;
    assert_eq!(reports.wait(later), Some(Duration::ZERO));
    assert!(reports.take(later));
    assert!(!reports.take(later) && reports.wait(later).is_none());
    // A quiet hour gives back the burst, and no more than that.
    let quiet = start + Duration::from_secs(3600);
    let reported = (0..100).filter(|_| {
        reports.due = true;
        reports.take(quiet)
    });
    assert_eq!(reported.count(), REPORT_BURST as usize);
}

#[test]
fn ports_the_router_itself_uses_on_the_wan_are_not_mapped() {
    let wan: Ipv4Addr = "203.0.113.20".parse().unwrap();
    let word = |ip: Ipv4Addr| format!("{:08X}", u32::from_ne_bytes(ip.octets()));
    let table = |local: &str, state: &str| {
        format!("  sl  local_address rem_address   st tx_queue rx_queue\n   0: {local} 00000000:0000 {state} 00000000:00000000 00:00000000 00000000\n")
    };
    let panel = table(&format!("{}:20FB", word(Ipv4Addr::UNSPECIFIED)), "0A");
    assert!(crate::server::proc_net_port_in_use(&panel, true, 8443, Some(wan)), "a wildcard listener");
    assert!(!crate::server::proc_net_port_in_use(&panel, true, 8444, Some(wan)));
    assert!(!crate::server::proc_net_port_in_use(&panel, false, 8443, Some(wan)), "07 is the UDP state");
    let on_wan = table(&format!("{}:3A98", word(wan)), "0A");
    assert!(crate::server::proc_net_port_in_use(&on_wan, true, 15000, Some(wan)));
    let on_lan = table(&format!("{}:3A98", word("192.168.1.1".parse().unwrap())), "0A");
    assert!(!crate::server::proc_net_port_in_use(&on_lan, true, 15000, Some(wan)), "a LAN-only listener is not reached from the WAN");
    let connected = table(&format!("{}:3A98", word(wan)), "01");
    assert!(!crate::server::proc_net_port_in_use(&connected, true, 15000, Some(wan)), "an established connection is not a service");
    let udp6 = table("00000000000000000000000000000000:3A98", "07");
    assert!(crate::server::proc_net_port_in_use(&udp6, false, 15000, Some(wan)), "a dual-stack wildcard socket");
}

#[cfg(target_os = "linux")]
#[test]
fn a_port_the_router_listens_on_is_refused() {
    TEST_BIND_OVERRIDES.with(|c| *c.borrow_mut() = Some((None, Some(0))));
    let busy = std::net::TcpListener::bind("0.0.0.0:0").unwrap();
    let port = busy.local_addr().unwrap().port();
    let env = TestEnv::new();
    env.set_wan("default", json!({"usable": true, "local_interface": "veerwan0", "ipv4": "203.0.113.21"}));
    // The router is 127.0.0.2; test clients connect from 127.0.0.1.
    env.set_link("br-lan", &["127.0.0.2/8"], true);
    env.fake.put_record(
        "settings",
        "default",
        json!({"enabled": true, "wan_id": "default", "lan_interfaces": ["br-lan"], "allowed_external_ports": ["1024-65535"]}),
        true,
    );
    let mut h = env.harness();
    h.reconcile().unwrap();
    let addr: SocketAddr = env.fake.data("status", "default")["listeners"][0]["address"].as_str().unwrap().parse().unwrap();
    let reply = soap_call(
        addr,
        "AddPortMapping",
        &format!("<NewRemoteHost></NewRemoteHost><NewExternalPort>{port}</NewExternalPort><NewProtocol>TCP</NewProtocol><NewInternalPort>15050</NewInternalPort><NewInternalClient>127.0.0.1</NewInternalClient><NewEnabled>1</NewEnabled><NewPortMappingDescription>x</NewPortMappingDescription><NewLeaseDuration>120</NewLeaseDuration>"),
    );
    assert!(reply.contains("<errorCode>718</errorCode>"), "{reply}");
    drop(busy);
    h.deactivate().unwrap();
    TEST_BIND_OVERRIDES.with(|c| *c.borrow_mut() = None);
}

#[test]
fn loopback_clients_are_allowed_only_inside_a_lan_subnet() {
    let settings = Settings::default();
    let lan = Ipv4Cidr::parse("192.168.1.1/24").unwrap();
    assert!(settings.allows_client("192.168.1.20".parse().unwrap(), &[lan]));
    assert!(!settings.allows_client("127.0.0.1".parse().unwrap(), &[lan]), "a WAN port must never reach the router's loopback");
    let test_lan = Ipv4Cidr::parse("127.0.0.2/8").unwrap();
    assert!(settings.allows_client("127.0.0.1".parse().unwrap(), &[test_lan]));
}

#[test]
fn soap_read_only_mode_rejects_mutations_and_service_panic_schedules_restart() {
    TEST_BIND_OVERRIDES.with(|c| *c.borrow_mut() = Some((None, Some(0))));
    let env = TestEnv::new();
    env.set_wan("default", json!({"usable": true, "local_interface": "veerwan0", "ipv4": "203.0.113.10"}));
    // The router is 127.0.0.2; test clients connect from 127.0.0.1.
    env.set_link("br-lan", &["127.0.0.2/8"], true);
    env.fake.put_record(
        "settings",
        "default",
        json!({
            "enabled": true,
            "wan_id": "default",
            "lan_interfaces": ["br-lan"],
            "soap_read_only": true
        }),
        true,
    );

    let mut h = env.harness();
    h.reconcile().unwrap();
    let addr: SocketAddr = env.fake.data("status", "default")["listeners"][0]["address"].as_str().unwrap().parse().unwrap();

    // Queries still work
    let ext = soap_call(addr, "GetExternalIPAddress", "");
    assert!(ext.contains("<NewExternalIPAddress>203.0.113.10</NewExternalIPAddress>"));

    // Mutations rejected
    let add = soap_call(
        addr,
        "AddPortMapping",
        "<NewRemoteHost></NewRemoteHost><NewExternalPort>12345</NewExternalPort><NewProtocol>TCP</NewProtocol><NewInternalPort>12345</NewInternalPort><NewInternalClient>127.0.0.1</NewInternalClient><NewEnabled>1</NewEnabled><NewPortMappingDescription>blocked</NewPortMappingDescription><NewLeaseDuration>120</NewLeaseDuration>",
    );
    assert!(add.contains("<errorCode>501</errorCode>"));
    assert!(add.contains("read-only"));

    // Simulated service thread panic wake schedules restart timer
    h.run(MsgKind::Wake, "onWake", json!({"payload": {"service": "upnp", "event": "panicked", "message": "boom"}}))
        .unwrap();
    assert!(env.fake.timer(RESTART_TIMER).is_some());

    h.deactivate().unwrap();
    TEST_BIND_OVERRIDES.with(|c| *c.borrow_mut() = None);
}

#[test]
fn host_read_only_startup_and_live_events_cooperate_with_soap_read_only() {
    TEST_BIND_OVERRIDES.with(|c| *c.borrow_mut() = Some((None, Some(0))));
    let env = TestEnv::new();
    env.fake.set_read_only(true, 0);
    env.set_wan("default", json!({"usable": true, "local_interface": "veerwan0", "ipv4": "203.0.113.55"}));
    // The router is 127.0.0.2; test clients connect from 127.0.0.1.
    env.set_link("br-lan", &["127.0.0.2/8"], true);
    env.fake.put_record(
        "settings",
        "default",
        json!({
            "enabled": true,
            "wan_id": "default",
            "lan_interfaces": ["br-lan"],
            "soap_read_only": false,
            "allowed_external_ports": ["10000-20000"],
            "allowed_internal_ports": ["10000-20000"]
        }),
        true,
    );

    let mut h = env.harness();
    h.reconcile().unwrap();

    // 1. Startup reads plugin.host().read_only == true and blocks SOAP AddPortMapping immediately
    let st = env.fake.data("status", "default");
    assert_eq!(st["host_read_only"], true);
    assert_eq!(st["soap_read_only"], false);
    assert_eq!(st["effective_read_only"], true);
    assert_eq!(st["read_only_paused_until"], 0);
    let addr: SocketAddr = st["listeners"][0]["address"].as_str().unwrap().parse().unwrap();

    // Queries still work in host read-only mode
    let ext = soap_call(addr, "GetExternalIPAddress", "");
    assert!(ext.contains("<NewExternalIPAddress>203.0.113.55</NewExternalIPAddress>"));

    // AddPortMapping is rejected with router read-only error
    let blocked_add = soap_call(
        addr,
        "AddPortMapping",
        "<NewRemoteHost></NewRemoteHost><NewExternalPort>15010</NewExternalPort><NewProtocol>UDP</NewProtocol><NewInternalPort>15010</NewInternalPort><NewInternalClient>127.0.0.1</NewInternalClient><NewEnabled>1</NewEnabled><NewPortMappingDescription>blocked</NewPortMappingDescription><NewLeaseDuration>120</NewLeaseDuration>",
    );
    assert!(blocked_add.contains("<errorCode>501</errorCode>"));
    assert!(blocked_add.contains("Router is in read-only mode"));

    // 2. Host pauses read-only (`veer readonly off --for ...`) -> readonly.changed lifts SOAP block in-place without rebinding!
    env.fake.set_read_only(false, 1_700_000_600);
    assert_eq!(h.emit("readonly.changed", json!({"read_only": false, "paused_until": 1_700_000_600})).unwrap(), 1);
    let st_paused = env.fake.data("status", "default");
    assert_eq!(st_paused["host_read_only"], false);
    assert_eq!(st_paused["effective_read_only"], false);
    assert_eq!(st_paused["read_only_paused_until"], 1_700_000_600);
    // Listener socket stayed bound on the exact same ephemeral port (no teardown/rebind!)
    assert_eq!(st_paused["listeners"][0]["address"].as_str().unwrap(), addr.to_string());

    let ok_add = soap_call(
        addr,
        "AddPortMapping",
        "<NewRemoteHost></NewRemoteHost><NewExternalPort>15010</NewExternalPort><NewProtocol>UDP</NewProtocol><NewInternalPort>15010</NewInternalPort><NewInternalClient>127.0.0.1</NewInternalClient><NewEnabled>1</NewEnabled><NewPortMappingDescription>allowed</NewPortMappingDescription><NewLeaseDuration>120</NewLeaseDuration>",
    );
    assert!(ok_add.contains("200 OK"));
    wait_for_post(&env.fake, 1);
    let post = env.fake.posts().last().unwrap().clone();
    h.run(MsgKind::Wake, "onWake", json!({"payload": post})).unwrap();
    assert!(env.fake.record("forward_rule_plans", "upnp_udp_15010").is_some());

    // 3. Pause expires -> readonly.changed re-locks SOAP both for AddPortMapping and DeletePortMapping
    env.fake.set_read_only(true, 0);
    assert_eq!(h.emit("readonly.changed", json!({"read_only": true, "paused_until": 0})).unwrap(), 1);
    let st_relocked = env.fake.data("status", "default");
    assert_eq!(st_relocked["host_read_only"], true);
    assert_eq!(st_relocked["effective_read_only"], true);
    assert_eq!(st_relocked["read_only_paused_until"], 0);
    assert_eq!(st_relocked["mapping_count"], 1);
    assert_eq!(st_relocked["listeners"][0]["address"].as_str().unwrap(), addr.to_string());

    let blocked_del = soap_call(
        addr,
        "DeletePortMapping",
        "<NewRemoteHost></NewRemoteHost><NewExternalPort>15010</NewExternalPort><NewProtocol>UDP</NewProtocol>",
    );
    assert!(blocked_del.contains("<errorCode>501</errorCode>"));
    assert!(blocked_del.contains("Router is in read-only mode"));
    assert!(env.fake.record("forward_rule_plans", "upnp_udp_15010").is_some());

    // 4. Cooperation with settings.soap_read_only: when both are enabled, turning host read-only off keeps SOAP locked!
    env.fake.put_record(
        "settings",
        "default",
        json!({
            "enabled": true,
            "wan_id": "default",
            "lan_interfaces": ["br-lan"],
            "soap_read_only": true,
            "allowed_external_ports": ["10000-20000"],
            "allowed_internal_ports": ["10000-20000"]
        }),
        true,
    );
    h.reconcile().unwrap();
    let addr2: SocketAddr = env.fake.data("status", "default")["listeners"][0]["address"].as_str().unwrap().parse().unwrap();

    env.fake.set_read_only(false, 0);
    assert_eq!(h.emit("readonly.changed", json!({"read_only": false, "paused_until": 0})).unwrap(), 1);
    let st_coop = env.fake.data("status", "default");
    assert_eq!(st_coop["host_read_only"], false);
    assert_eq!(st_coop["soap_read_only"], true);
    assert_eq!(st_coop["effective_read_only"], true);

    let still_blocked = soap_call(
        addr2,
        "AddPortMapping",
        "<NewRemoteHost></NewRemoteHost><NewExternalPort>15020</NewExternalPort><NewProtocol>TCP</NewProtocol><NewInternalPort>15020</NewInternalPort><NewInternalClient>127.0.0.1</NewInternalClient><NewEnabled>1</NewEnabled><NewPortMappingDescription>soap-ro</NewPortMappingDescription><NewLeaseDuration>120</NewLeaseDuration>",
    );
    assert!(still_blocked.contains("<errorCode>501</errorCode>"));
    assert!(still_blocked.contains("UPnP service is in read-only mode"));

    // 5. Batched readonly.changed events apply the latest state in the batch
    let batch_ctx = json!({
        "events": [
            {"topic": "readonly.changed", "payload": {"read_only": true, "paused_until": 0}},
            {"topic": "readonly.changed", "payload": {"read_only": false, "paused_until": 1_800_000_000}}
        ]
    });
    h.run(MsgKind::Event, "onReadOnlyChange", batch_ctx).unwrap();
    let st_batch = env.fake.data("status", "default");
    assert_eq!(st_batch["host_read_only"], false);
    assert_eq!(st_batch["read_only_paused_until"], 1_800_000_000);

    h.deactivate().unwrap();
    TEST_BIND_OVERRIDES.with(|c| *c.borrow_mut() = None);
}

#[test]
fn host_read_only_guards_raced_wake_and_updates_disabled_status() {
    TEST_BIND_OVERRIDES.with(|c| *c.borrow_mut() = Some((None, Some(0))));
    let env = TestEnv::new();
    env.set_wan("default", json!({"usable": true, "local_interface": "veerwan0", "ipv4": "203.0.113.66"}));
    // The router is 127.0.0.2; test clients connect from 127.0.0.1.
    env.set_link("br-lan", &["127.0.0.2/8"], true);
    env.fake.put_record(
        "settings",
        "default",
        json!({
            "enabled": true,
            "wan_id": "default",
            "lan_interfaces": ["br-lan"],
            "allowed_external_ports": ["10000-20000"],
            "allowed_internal_ports": ["10000-20000"]
        }),
        true,
    );

    let mut h = env.harness();
    h.reconcile().unwrap();
    let addr: SocketAddr = env.fake.data("status", "default")["listeners"][0]["address"].as_str().unwrap().parse().unwrap();

    // Client adds mapping while writable, generating a queued `mappings_changed` wake.
    let add_ok = soap_call(
        addr,
        "AddPortMapping",
        "<NewRemoteHost></NewRemoteHost><NewExternalPort>15030</NewExternalPort><NewProtocol>UDP</NewProtocol><NewInternalPort>15030</NewInternalPort><NewInternalClient>127.0.0.1</NewInternalClient><NewEnabled>1</NewEnabled><NewPortMappingDescription>raced</NewPortMappingDescription><NewLeaseDuration>120</NewLeaseDuration>",
    );
    assert!(add_ok.contains("200 OK"));
    wait_for_post(&env.fake, 1);
    let raced_post = env.fake.posts().last().unwrap().clone();

    // Host flips read-only ON before the queued wake is dispatched.
    assert_eq!(h.emit("readonly.changed", json!({"read_only": true, "paused_until": 0})).unwrap(), 1);
    h.run(MsgKind::Wake, "onWake", json!({"payload": raced_post})).unwrap();

    // Neither forward_rule_plans nor persisted mappings may be mutated, and service memory rolls back.
    assert!(env.fake.record("forward_rule_plans", "upnp_udp_15030").is_none());
    assert!(env.fake.record("mappings", "upnp_udp_15030").is_none());
    assert_eq!(h.query("status", json!({}))["mappings"].as_array().unwrap().len(), 0);

    // When plugin is disabled, readonly.changed still refreshes disabled status fields cleanly.
    env.fake.put_record("settings", "default", json!({"enabled": false}), true);
    h.reconcile().unwrap();
    assert_eq!(h.emit("readonly.changed", json!({"read_only": false, "paused_until": 1_750_000_000})).unwrap(), 1);
    let disabled = env.fake.data("status", "default");
    assert_eq!(disabled["state"], "disabled");
    assert_eq!(disabled["host_read_only"], false);
    assert_eq!(disabled["read_only_paused_until"], 1_750_000_000);
    assert_eq!(disabled["effective_read_only"], false);

    h.deactivate().unwrap();
    TEST_BIND_OVERRIDES.with(|c| *c.borrow_mut() = None);
}

/// A client renews its own mapping every few minutes: that is no reason to
/// store all the others again.
#[test]
fn a_renewal_stores_the_renewed_mapping_only() {
    TEST_BIND_OVERRIDES.with(|c| *c.borrow_mut() = Some((Some(0), Some(0))));
    CLOCK_SHIFT_MS.with(|c| c.set(0));
    let env = TestEnv::new();
    env.set_wan("default", json!({"usable": true, "local_interface": "veerwan0", "ipv4": "203.0.113.77"}));
    env.set_link("br-lan", &["127.0.0.2/8"], true);
    env.fake.put_record("settings", "default", json!({"enabled": true, "wan_id": "default", "lan_interfaces": ["br-lan"]}), true);
    let mut h = env.harness();
    h.reconcile().unwrap();
    let addr: SocketAddr = env.fake.data("status", "default")["listeners"][0]["address"].as_str().unwrap().parse().unwrap();
    let map = |h: &mut Harness<Upnp>, port: u16| {
        let posts = env.fake.posts().len();
        let answer = soap_call(
            addr,
            "AddPortMapping",
            &format!("<NewRemoteHost></NewRemoteHost><NewExternalPort>{port}</NewExternalPort><NewProtocol>TCP</NewProtocol><NewInternalPort>{port}</NewInternalPort><NewInternalClient>127.0.0.1</NewInternalClient><NewEnabled>1</NewEnabled><NewPortMappingDescription>game</NewPortMappingDescription><NewLeaseDuration>600</NewLeaseDuration>"),
        );
        assert!(answer.contains("200 OK"), "{answer}");
        wait_for_post(&env.fake, posts + 1);
        let post = env.fake.posts().last().unwrap().clone();
        h.run(MsgKind::Wake, "onWake", json!({"payload": post})).unwrap();
    };
    for port in [15000, 15001, 15002] {
        map(&mut h, port);
    }
    std::thread::sleep(Duration::from_millis(1_100));
    env.fake.clear_calls();
    map(&mut h, 15001);
    let stored: Vec<Value> = env.fake.calls_to("resources.set").into_iter().filter(|args| args[0] == "mappings").map(|args| args[1].clone()).collect();
    assert_eq!(stored, [json!("upnp_tcp_15001")]);
    // The page still counts down.
    let shown = h.query("status", json!({}));
    let left: Vec<u64> = shown["mappings"].as_array().unwrap().iter().map(|mapping| mapping["remaining_seconds"].as_u64().unwrap()).collect();
    assert_eq!(left.len(), 3);
    assert!(left.iter().all(|seconds| (590..=600).contains(seconds)) && left.iter().any(|seconds| *seconds < 600), "{left:?}");
}
