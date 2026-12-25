//! Random and damaged input for what any device on the LAN can send: SSDP
//! searches, HTTP requests and SOAP calls. Whatever comes, a device gets no
//! mapping the settings do not allow it.

use veer_plugin::testing::fuzz::{self, Fuzz};
use veer_plugin::testing::FakeHost;

use super::*;
use crate::config::MAX_DESCRIPTION_LEN;
use crate::protocol::{xml_escape, xml_unescape, URN_IGD_V1};

const CLIENTS: [&str; 5] = ["192.168.1.10", "192.168.1.11", "192.168.1.1", "10.9.9.9", "127.0.0.1"];

#[test]
fn searches() {
    let valid = format!("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: {URN_IGD_V1}\r\n\r\n");
    assert!(parse_msearch(valid.as_bytes()).is_some());
    let mut read = 0;
    fuzz::run("ssdp searches", 20_000, |fuzz| {
        let datagram = if fuzz.one_in(8) { fuzz.bytes(200) } else { fuzz.damaged(valid.as_bytes()) };
        let Some(search) = parse_msearch(&datagram) else { return };
        read += 1;
        assert!((1..=5).contains(&search.mx));
        for (st, usn) in matching_targets(&search.st, "uuid:1") {
            // What the search asked for is in the answer: no line of its own
            // comes with it.
            let answer = format_msearch_response("http://192.168.1.1:5000/", &st, &usn, 1800);
            assert_eq!(answer.lines().count(), 8, "{answer:?}");
        }
    });
    assert!(read > 1000, "{read} searches read");
}

#[test]
fn http_requests() {
    let valid = b"POST /ctl/IPConn?x HTTP/1.1\r\nHost: 192.168.1.1\r\nContent-Length: 11\r\nSOAPAction: \"a#b\"\r\n\r\nhello world";
    let mut read = 0;
    fuzz::run("upnp http requests", 40_000, |fuzz| {
        let input = fuzz.damaged(valid);
        let whole = parse_http_request(&input);
        if let HttpParse::Complete(request) = &whole {
            read += 1;
            // Bytes that are not UTF-8 become up to three.
            assert!(request.path.len() <= input.len() && request.body.len() <= 3 * input.len());
        }
        // In pieces it is the same request, or none before the last piece.
        let mut seen = Vec::new();
        for piece in fuzz.pieces(&input) {
            seen.extend_from_slice(piece);
            match parse_http_request(&seen) {
                HttpParse::Incomplete => {}
                parsed => return assert_eq!(parsed, whole),
            }
        }
        assert!(matches!(whole, HttpParse::Incomplete));
    });
    assert!(read > 1000, "{read} requests read");
    assert!(matches!(parse_http_request(&vec![b'a'; MAX_HTTP_REQUEST_BYTES + 1]), HttpParse::Invalid));
}

#[test]
fn xml_texts() {
    let valid = "<?xml version=\"1.0\"?><s:Envelope><s:Body><u:Add xmlns:u=\"urn\"><NewA>1 &amp;lt; 2</NewA><n:NewB x='1'/><NewC></NewC></u:Add></s:Body></s:Envelope>";
    fuzz::run("upnp xml", 40_000, |fuzz| {
        let xml = fuzz.damaged_text(valid, &["<", ">", "</", "/>", "<NewA>", "</NewA>", "</n:NewA >", ":", "&amp;", "&", "<!--"]);
        for tag in ["NewA", "NewB", "NewC", "Body", ""] {
            assert!(extract_xml_tag(&xml, tag).is_none_or(|text| text.len() <= xml.len()));
        }
        let text: String = xml.chars().filter(|c| !c.is_control()).collect();
        let escaped = xml_escape(&text);
        assert!(!escaped.contains(['<', '>', '"', '\'']));
        assert_eq!(xml_unescape(&escaped), text);
        let description = sanitize_description(&xml);
        assert!(!description.is_empty() && description.chars().count() <= MAX_DESCRIPTION_LEN && !description.contains(char::is_control));
        let _ = parse_soap_action(&xml);
    });
}

/// /proc/net tables come from the kernel, and must still not end the thread.
#[test]
fn socket_tables() {
    let valid = "  sl  local_address rem_address   st tx_queue\n   0: 00000000:1F90 00000000:0000 0A 00000000:00000000\n   1: 0A01A8C0:0050 00000000:0000 07 0\n";
    fuzz::run("socket tables", 20_000, |fuzz| {
        let table = fuzz.damaged_text(valid, &[":", " ", "\n", "0A", "é", "00000000000000000000000000000000"]);
        let _ = proc_net_port_in_use(&table, fuzz.one_in(2), 8080, Some(Ipv4Addr::new(192, 168, 1, 10)));
    });
}

fn server(fuzz: &mut Fuzz) -> Server {
    let endpoint = LanEndpoint { interface: "lan0".into(), ip: Ipv4Addr::new(192, 168, 1, 1), subnet: Ipv4Cidr::parse("192.168.1.0/24").unwrap() };
    let mut server = Server::new(Poll::new().unwrap(), FakeHost::new().host());
    server.config = Some(ServerConfig {
        settings: Settings { enabled: true, secure_mode: !fuzz.one_in(4), max_mappings: 4, ..Settings::default() },
        host_read_only: false,
        udn: "uuid:1".into(),
        wan_ip: Some(Ipv4Addr::new(203, 0, 113, 5)),
        wan_connected: true,
        lan_endpoints: vec![endpoint],
        ssdp_port: None,
        bind_http_port: 0,
    });
    server
}

/// Several devices ask one router for mappings, with requests that are valid,
/// damaged, or for somebody else.
#[test]
fn soap_calls() {
    let mut added = 0;
    fuzz::run("soap calls", 1_500, |fuzz| {
        let mut server = server(fuzz);
        let cfg = server.config.clone().unwrap();
        for _ in 0..12 {
            let peer: Ipv4Addr = CLIENTS[fuzz.below(CLIENTS.len())].parse().unwrap();
            let target = if fuzz.one_in(3) { CLIENTS[fuzz.below(CLIENTS.len())].to_string() } else { peer.to_string() };
            let port = [80, 1023, 1024, 40000, 40001, 40002, 40003, 65535, 65536][fuzz.below(9)];
            let action = fuzz.pick(&["AddPortMapping", "AddPortMapping", "AddPortMapping", "DeletePortMapping", "GetSpecificPortMappingEntry", "GetGenericPortMappingEntry"]);
            let mut body = format!(
                "<?xml version=\"1.0\"?><s:Envelope><s:Body><u:{action} xmlns:u=\"{URN_WAN_IP_CONN_V1}\"><NewRemoteHost></NewRemoteHost><NewExternalPort>{port}</NewExternalPort><NewProtocol>{}</NewProtocol><NewInternalPort>{port}</NewInternalPort><NewInternalClient>{target}</NewInternalClient><NewEnabled>1</NewEnabled><NewPortMappingDescription>a &amp; b</NewPortMappingDescription><NewLeaseDuration>{}</NewLeaseDuration><NewPortMappingIndex>0</NewPortMappingIndex></u:{action}></s:Body></s:Envelope>",
                if fuzz.one_in(2) { "TCP" } else { "UDP" },
                [0, 1, 3600, u32::MAX][fuzz.below(4)],
            );
            if fuzz.one_in(2) {
                body = fuzz.damaged_text(&body, &["<", ">", "</", "&lt;", "<NewInternalClient>", "0", "-1", "99999999999999999999"]);
            }
            let request = format!("POST /ctl/IPConn HTTP/1.1\r\nContent-Length: {}\r\nSOAPAction: \"{URN_WAN_IP_CONN_V1}#{action}\"\r\n\r\n{body}", body.len());
            let HttpParse::Complete(request) = parse_http_request(request.as_bytes()) else { panic!("not read: {request}") };
            let before = server.mappings.clone();
            let answer = server.handle_http_request(&request, SocketAddr::from((peer, 5000)), &cfg.lan_endpoints[0], 5000);
            assert!(answer.starts_with(b"HTTP/1.1 "));
            assert!(server.mappings.len() <= cfg.settings.max_mappings);
            for (key, mapping) in &server.mappings {
                if before.get(key) == Some(mapping) {
                    continue;
                }
                added += 1;
                assert_eq!(*key, (mapping.protocol, mapping.external_port));
                assert_eq!(mapping.requester_ip, peer);
                assert!(!cfg.settings.secure_mode || mapping.internal_ip == peer, "{mapping:?} for {peer}");
                assert!(cfg.lan_endpoints[0].subnet.contains(mapping.internal_ip) && mapping.internal_ip != cfg.lan_endpoints[0].ip, "{mapping:?}");
                assert!(mapping.external_port >= 1024 && mapping.internal_port >= 1024, "{mapping:?}");
                assert!(mapping.expires_at_ms.is_some() && mapping.lease_duration <= cfg.settings.max_lease_seconds, "{mapping:?}");
            }
            for (key, mapping) in &before {
                let taken = server.mappings.get(key).is_none_or(|now| now.internal_ip != mapping.internal_ip);
                assert!(!taken || !cfg.settings.secure_mode || mapping.internal_ip == peer, "{peer} took {mapping:?}");
            }
        }
    });
    assert!(added > 1000, "{added} mappings added");
}
