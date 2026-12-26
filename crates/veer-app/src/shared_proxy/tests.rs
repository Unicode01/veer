//! shared_proxy_test.go, shared_site_domain_test.go (the apply part),
//! shared_proxy_http_test.go TestSharedRoutesKeepProtocolSpecificMetadata,
//! shared_proxy_health_test.go TestSharedHTTPSClosedListenerDoesNotSpin,
//! and the proxy process against a fake daemon.

use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use super::*;
use crate::shared_proxy_quic_initial::tests_support::build_shared_quic_test_client_hello;
use crate::worker::test_support::{free_port, port_guard, FakeDaemon, TcpDialerForTests};

fn want_forwarding(lines: &[String]) {
    let got = &lines[lines.len() - 3..];
    assert_eq!(got, ["X-Forwarded-For: 203.0.113.10", "X-Real-IP: 203.0.113.10", "Forwarded: for=203.0.113.10"]);
}

// TestReadSharedProxyHTTPHeadersAddsForwardedFor.
#[test]
fn read_headers_adds_forwarded_for() {
    let mut input: &[u8] = b"GET / HTTP/1.1\r\nHost: Example.com:443\r\nUser-Agent: test\r\n\r\n";
    let headers = read_shared_proxy_http_headers(&mut input, "203.0.113.10").unwrap();
    assert_eq!(headers.host, "example.com");
    assert!(headers.lines.len() >= 4);
    want_forwarding(&headers.lines);
}

// TestReadSharedProxyHTTPHeadersSanitizesClientForwardingHeaders.
#[test]
fn read_headers_sanitizes_client_forwarding_headers() {
    let mut input: &[u8] = b"GET / HTTP/1.1\r\nHost: example.com\r\nX-Forwarded-For: 127.0.0.1\r\nX-Real-IP: 127.0.0.1\r\nForwarded: for=127.0.0.1\r\n\r\n";
    let headers = read_shared_proxy_http_headers(&mut input, "203.0.113.10").unwrap();
    assert!(headers.lines.iter().all(|l| !l.contains("127.0.0.1")), "{:?}", headers.lines);
    want_forwarding(&headers.lines);
}

// TestReadSharedProxyHTTPHeadersRejectsDuplicateHost and
// TestReadSharedProxyHTTPHeadersRejectsOversizedLine.
#[test]
fn read_headers_rejects_duplicate_host_and_oversized_line() {
    let mut input: &[u8] = b"GET / HTTP/1.1\r\nHost: example.com\r\nHost: attacker.example\r\n\r\n";
    assert_eq!(format!("{:#}", read_shared_proxy_http_headers(&mut input, "203.0.113.10").unwrap_err()), "duplicate host header");
    let long = format!("{}\r\n\r\n", "a".repeat(SHARED_PROXY_HTTP_READ_BUFFER_SIZE + 1));
    let mut input = long.as_bytes();
    assert_eq!(format!("{:#}", read_shared_proxy_http_headers(&mut input, "").unwrap_err()), "http header line exceeds 8192 bytes");
}

// TestPeekSharedProxyTLSRecord and TestPeekSharedProxyTLSRecordRejectsOversizedRecord.
#[tokio::test]
async fn peek_tls_record() {
    let payload = vec![1u8; 5000];
    let mut record = vec![0x16, 3, 3, (payload.len() >> 8) as u8, payload.len() as u8];
    record.extend_from_slice(&payload);
    let mut br = PeekReader::new(&record[..], SHARED_PROXY_TLS_READ_BUFFER_SIZE);
    assert_eq!(peek_shared_proxy_tls_record(&mut br).await.unwrap(), record);
    let len = SHARED_PROXY_MAX_TLS_RECORD_BYTES + 1;
    let record = [0x16, 3, 3, (len >> 8) as u8, len as u8];
    let mut br = PeekReader::new(&record[..], SHARED_PROXY_TLS_READ_BUFFER_SIZE);
    assert_eq!(format!("{:#}", peek_shared_proxy_tls_record(&mut br).await.unwrap_err()), "tls record exceeds 16384 bytes");
}

#[test]
fn host_headers_and_client_ips_normalize_like_go() {
    for (input, want) in [("Example.com:443", "example.com"), ("[2001:DB8::1]:80", "2001:db8::1"), ("[::1]", "::1"), (" a.test ", "a.test")] {
        assert_eq!(normalize_shared_proxy_host_header(input).unwrap(), want, "{input}");
    }
    for (input, err) in [("", "empty host header"), ("a b", "invalid host header"), ("a,b", "invalid host header"), ("::1", "invalid host header"), ("[::1", "invalid host header"), (":80", "empty host header")] {
        assert_eq!(format!("{:#}", normalize_shared_proxy_host_header(input).unwrap_err()), err, "{input:?}");
    }
    assert_eq!(normalize_shared_proxy_client_ip("fe80::1%eth0"), "fe80::1");
    assert_eq!(normalize_shared_proxy_client_ip("::ffff:10.0.0.1"), "10.0.0.1");
    assert_eq!(build_shared_proxy_forwarding_headers("2001:db8::1")[2], "Forwarded: for=\"[2001:db8::1]\"");
    assert!(build_shared_proxy_forwarding_headers("bogus").is_empty());
}

#[test]
fn summaries_read_like_go() {
    let r = |ids: Vec<i64>, listeners: Vec<&str>| SharedProxyApplyResult { failed_site_ids: ids, failed_listeners: listeners.into_iter().map(String::from).collect(), active_listener_count: 0 };
    assert_eq!(r(vec![], vec![]).summary(), "");
    assert_eq!(r(vec![1, 2], vec![]).summary(), "2 site listener(s) unavailable");
    assert_eq!(r(vec![1], vec![":80"]).summary(), "listener unavailable: :80");
    assert_eq!(r(vec![1], vec![":80", "UDP :443"]).summary(), "2 listeners unavailable: :80, UDP :443");
}

// shared_site_domain_test.go TestSharedSiteHistoricalAliasCollisionFailsClosed.
#[tokio::test]
async fn historical_alias_collision_fails_closed() {
    let engine = SharedProxyEngine::new(SharedProxyState::default());
    let sites = [
        Site { id: 1, domain: "a.test".into(), backend_http: 80, backend_ip: "192.0.2.1".into(), ..Default::default() },
        Site { id: 2, domain: "A.TEST.".into(), backend_http: 80, backend_ip: "192.0.2.2".into(), ..Default::default() },
    ];
    let result = engine.apply_sites(&Ctx::background(), &sites, 1).await;
    assert_eq!(result.failed_site_ids, [1, 2]);
    assert!(engine.state.read().http_routes.is_empty());
    assert_eq!(engine.state.read().listener_status_locked().failed_site_ids, [1, 2]);
}

// shared_proxy_http_test.go TestSharedRoutesKeepProtocolSpecificMetadata.
#[tokio::test]
async fn routes_keep_protocol_specific_metadata() {
    let mut state = SharedProxyState::default();
    for port in ["80", "443"] {
        state.listeners.insert(listener_key("", &join_host_port("127.0.0.1", port)), ManagedListener::default());
    }
    state.quic_listeners.insert(listener_key("", "127.0.0.1:443"), ManagedListener::default());
    let engine = SharedProxyEngine::new(state);
    let mut sites = vec![
        Site { id: 1, domain: "a.test".into(), listen_ip: "127.0.0.1".into(), backend_ip: "192.0.2.1".into(), backend_http: 80, backend_source_ip: "192.0.2.10".into(), ..Default::default() },
        Site { id: 2, domain: "a.test".into(), listen_ip: "127.0.0.1".into(), backend_ip: "192.0.2.2".into(), backend_https: 443, transparent: true, quic: true, ..Default::default() },
    ];
    engine.apply_sites(&Ctx::background(), &sites, 1).await;
    let first = engine.state.read().domain_stats[&1].clone();
    for _ in 0..2 {
        {
            let state = engine.state.read();
            let (http, https) = (&state.http_routes["a.test"], &state.https_routes["a.test"]);
            assert_eq!(http.source_ip, "192.0.2.10");
            assert!(!http.transparent && https.transparent && https.source_ip.is_empty());
            assert!(!Arc::ptr_eq(http.stats.as_ref().unwrap(), https.stats.as_ref().unwrap()));
            assert!(Arc::ptr_eq(http.stats.as_ref().unwrap(), &first));
            assert_eq!(&state.quic_routes["a.test"], https);
        }
        sites.swap(0, 1);
        engine.apply_sites(&Ctx::background(), &sites, 2).await;
    }
}

// shared_proxy_health_test.go TestSharedHTTPSClosedListenerDoesNotSpin
// (here the listener's context is cancelled: the loop returns).
#[tokio::test]
async fn https_closed_listener_does_not_spin() {
    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ctx = Ctx::background();
    ctx.cancel();
    let engine = SharedProxyEngine::new(SharedProxyState::default());
    tokio::time::timeout(Duration::from_secs(1), engine.serve_https(&ctx, ln)).await.expect("HTTPS accept loop spun on a closed listener");
}

#[test]
fn sni_extraction_follows_go() {
    let hello = build_shared_quic_test_client_hello("Sni.Example.Test.");
    let mut record = vec![0x16, 3, 1, (hello.len() >> 8) as u8, hello.len() as u8];
    record.extend_from_slice(&hello);
    assert_eq!(extract_sni(&record), b"Sni.Example.Test.");
    assert!(extract_sni(&record[..20]).is_empty());
    assert!(extract_sni(b"\x17\x03\x03\x00\x00").is_empty());
}

async fn tcp_echo() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    tokio::spawn(async move {
        while let Ok((mut conn, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 8192];
                while let Ok(n) = conn.read(&mut buf).await {
                    if n == 0 || conn.write_all(&buf[..n]).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    addr
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn proxy_process_speaks_the_daemon_protocol_and_routes_sni() {
    let _ports = port_guard().await;
    let daemon = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dialer = TcpDialerForTests(daemon.local_addr().unwrap());
    let proxy = SharedProxyProcess::new(Ctx::background(), "h1".into());
    let task = {
        let proxy = proxy.clone();
        tokio::spawn(async move { run_shared_proxy_with(proxy, &dialer, false).await })
    };
    let mut d = FakeDaemon::accept(&daemon).await;
    assert_eq!(d.line().await, r#"{"type":"register_proxy","binary_hash":"h1"}"#);

    let backend = tcp_echo().await;
    let (backend_ip, backend_port) = backend.rsplit_once(':').unwrap();
    // Listen on a free port pair: the sites use 80/443, so the test binds
    // the HTTPS listener through apply with a site on 127.0.0.1 and then
    // checks routing through handle_https_conn directly.
    let site = Site { id: 9, domain: "tls.test".into(), listen_ip: "127.0.0.2".into(), backend_ip: backend_ip.into(), backend_https: backend_port.parse().unwrap(), enabled: true, ..Default::default() };
    d.send(&IPCMessage { r#type: "sites_config".into(), generation: 5, sites: vec![site].into(), binary_hash: "h1".into(), ..Default::default() }).await;
    let status = d.expect_type("status").await;
    // Port 443 may be taken or need privileges: either it serves or it
    // reports the listener.
    assert!(
        status == r#"{"type":"status","generation":5,"status":"running"}"#
            || status == r#"{"type":"status","generation":5,"status":"error","error":"listener unavailable: 127.0.0.2:443","failed_site_ids":[9]}"#,
        "{status}"
    );

    // SNI routing on a connection handed to the HTTPS handler.
    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = ln.local_addr().unwrap();
    let engine = proxy.engine.clone();
    tokio::spawn(async move {
        let (conn, peer) = ln.accept().await.unwrap();
        engine.handle_https_conn(&Ctx::background(), conn, peer).await;
    });
    let hello = build_shared_quic_test_client_hello("TLS.test.");
    let mut wire = vec![0x16, 3, 1, (hello.len() >> 8) as u8, hello.len() as u8];
    wire.extend_from_slice(&hello);
    let mut client = TcpStream::connect(addr).await.unwrap();
    client.write_all(&wire).await.unwrap();
    client.write_all(b"after").await.unwrap();
    let mut back = vec![0u8; wire.len() + 5];
    tokio::time::timeout(Duration::from_secs(10), client.read_exact(&mut back)).await.unwrap().unwrap();
    assert_eq!(&back[..wire.len()], &wire[..], "the ClientHello reaches the backend unchanged");
    assert_eq!(&back[wire.len()..], b"after");
    let stats = proxy.engine.state.read().domain_stats[&9].clone();
    assert_eq!(stats.total_conns.load(Ordering::Relaxed), 1);
    assert_eq!(stats.active_conns.load(Ordering::Relaxed), 1);
    drop(client);

    // A new binary drains; no sessions are left once the client is gone.
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while stats.active_conns.load(Ordering::Relaxed) != 0 {
        assert!(std::time::Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    d.send(&IPCMessage { r#type: "sites_config".into(), generation: 6, binary_hash: "h2".into(), ..Default::default() }).await;
    assert_eq!(d.expect_type("status").await, r#"{"type":"status","generation":6,"status":"draining"}"#);
    assert!(proxy.pending_upgrade());
    assert!(proxy.engine.state.read().listeners.is_empty());
    tokio::time::timeout(Duration::from_secs(10), task).await.expect("drained proxy exits").unwrap();
    let _ = free_port();
}

#[tokio::test]
async fn proxy_process_answers_idle_and_stop() {
    let daemon = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dialer = TcpDialerForTests(daemon.local_addr().unwrap());
    let proxy = SharedProxyProcess::new(Ctx::background(), String::new());
    let task = {
        let proxy = proxy.clone();
        tokio::spawn(async move { run_shared_proxy_with(proxy, &dialer, false).await })
    };
    let mut d = FakeDaemon::accept(&daemon).await;
    assert_eq!(d.line().await, r#"{"type":"register_proxy"}"#);
    d.send(&IPCMessage { r#type: "sites_config".into(), generation: 1, ..Default::default() }).await;
    assert_eq!(d.line().await, r#"{"type":"status","generation":1,"status":"idle"}"#);
    let bad = Site { id: 3, domain: "bad_name".into(), backend_http: 80, ..Default::default() };
    d.send(&IPCMessage { r#type: "sites_config".into(), generation: 2, sites: vec![bad].into(), ..Default::default() }).await;
    assert_eq!(d.line().await, r#"{"type":"status","generation":2,"status":"error","error":"1 site listener(s) unavailable","failed_site_ids":[3]}"#);
    d.send(&IPCMessage { r#type: "stop".into(), ..Default::default() }).await;
    tokio::time::timeout(Duration::from_secs(5), task).await.expect("stop ends the proxy").unwrap();
}

/// The name of a TLS ClientHello is a part of it or none, and a Host header
/// gives a name without anything that parts a header or a path.
#[test]
fn random_server_names_and_hosts() {
    let hello = build_shared_quic_test_client_hello("random.example.test");
    let mut record = vec![0x16, 3, 1, (hello.len() >> 8) as u8, hello.len() as u8];
    record.extend_from_slice(&hello);
    assert_eq!(extract_sni(&record), b"random.example.test");
    let tokens = [":", "[", "]", ",", "/", " ", "\r\n", "443", ".", "\u{212a}", "\u{e9}", "%", "::1"];
    veer_plugin::testing::fuzz::run("server_names", 40_000, |fuzz| {
        let input = fuzz.damaged(&record);
        let name = extract_sni(&input);
        assert!(name.is_empty() || input.windows(name.len()).any(|part| part == name));

        let host = fuzz.pick(&["Example.com:443", "[2001:DB8::1]:443", "[::1]", "a.b"]);
        let host = fuzz.damaged_text(host, &tokens);
        if let Ok(name) = normalize_shared_proxy_host_header(&host) {
            assert!(!name.contains([' ', '\t', ',', '/', '\r', '\n']), "{host:?} -> {name:?}");
        }
        let head = format!("GET / HTTP/1.1\r\nHost: {host}\r\nX-Forwarded-For: 198.51.100.1\r\nA: b\r\n\r\n");
        let head = fuzz.damaged(head.as_bytes());
        if let Ok(headers) = read_shared_proxy_http_headers(&mut &head[..], "203.0.113.10") {
            want_forwarding(&headers.lines);
            assert!(!headers.lines[1..headers.lines.len() - 3].iter().any(|line| line.to_ascii_lowercase().starts_with("x-forwarded-for:")), "{:?}", headers.lines);
        }
    });
}

/// The address of a client is read like the standard library reads it.
#[test]
fn random_client_addresses() {
    let tokens = [":", "::", ".", "0", "1", "00", "255", "256", "ffff", "::ffff:", "%", "[", " ", "\u{e9}"];
    veer_plugin::testing::fuzz::run("client_addresses", 40_000, |fuzz| {
        let text = fuzz.pick(&["192.0.2.1", "2001:db8::1:0:0:1", "::ffff:192.0.2.1", "fe80::1%eth0", "1:2:3:4:5:6:7:8", "::"]);
        let text = fuzz.damaged_text(text, &tokens);
        let plain = crate::config::go_trim_space(&text).split('%').next().unwrap_or_default();
        let want = plain.parse::<std::net::IpAddr>().map(|ip| ip.to_canonical().to_string()).unwrap_or_default();
        assert_eq!(normalize_shared_proxy_client_ip(&text), want, "{text:?}");
    });
}
