//! Ports of api_tls_test.go's listener tests (TestAPIPlainRequestIsLocal,
//! TestAPIPlainHTTPRefusal, TestAPIPlainRedirectTarget,
//! TestServeAPIListenerSplitsProtocols) and api_shutdown_test.go.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use super::*;
use crate::api_tls::setup_panel_tls;
use crate::db::test_support::TempDir;
use crate::gohttp::testclient::{h2_get, raw_exchange, raw_tls_exchange};
use crate::model::Config;

/// Tests that read or replace `apiPlainRequestIsLocal` run one at a time.
pub(crate) static LOCAL_OVERRIDE_LOCK: Mutex<()> = Mutex::new(());

fn request(path: &str, remote: &str, local: &str, headers: &[(&str, &str)]) -> Request {
    let mut r = Request::client("GET", &format!("http://panel{path}"), Vec::new());
    r.remote_addr = remote.to_string();
    if !local.is_empty() {
        r.local_addr = Some(local.parse::<SocketAddr>().unwrap());
    }
    for (k, v) in headers {
        r.header.set(k, v);
    }
    r
}

// TestAPIPlainRequestIsLocal.
#[test]
fn api_plain_request_is_local_matches_go() {
    let _guard = LOCAL_OVERRIDE_LOCK.lock();
    for (remote, local, want) in [
        ("127.0.0.1:5000", "127.0.0.1:8080", true),
        ("[::1]:5000", "[::1]:8080", true),
        ("10.0.0.5:5000", "10.0.0.5:8080", true),
        ("[::ffff:10.0.0.5]:5000", "10.0.0.5:8080", true),
        ("10.0.0.6:5000", "10.0.0.5:8080", false),
        ("10.0.0.6:5000", "", false),
    ] {
        assert_eq!(api_plain_request_is_local(&request("/", remote, local, &[])), want, "remote {remote} local {local}");
    }
}

// TestAPIPlainHTTPRefusal.
#[test]
fn api_plain_http_refusal_matches_go() {
    let _guard = LOCAL_OVERRIDE_LOCK.lock();
    let (local, here) = ("127.0.0.1:5000", "127.0.0.1:8080");
    let no_relay: PanelRelayFn = Arc::new(String::new);
    let relay: PanelRelayFn = Arc::new(|| "rule #7".to_string());
    let cases: Vec<(&str, Request, Option<&PanelRelayFn>, bool)> = vec![
        ("local", request("/api/rules", local, here, &[]), Some(&no_relay), false),
        ("local without a relay func", request("/api/rules", local, here, &[]), None, false),
        ("remote", request("/api/rules", "198.51.100.9:5000", "10.0.0.5:8080", &[]), Some(&no_relay), true),
        ("proxy relayed plain", request("/api/rules", local, here, &[("X-Forwarded-For", "198.51.100.9")]), Some(&no_relay), true),
        ("proxy says http", request("/api/rules", local, here, &[("X-Forwarded-Proto", "http")]), Some(&no_relay), true),
        (
            "proxy relayed https",
            request("/api/rules", local, here, &[("X-Forwarded-For", "198.51.100.9"), ("X-Forwarded-Proto", "HTTPS, http")]),
            Some(&no_relay),
            false,
        ),
        (
            "forwarded proto https",
            request("/api/rules", local, here, &[("Forwarded", "for=198.51.100.9;proto=\"https\", for=10.0.0.1;proto=http")]),
            Some(&no_relay),
            false,
        ),
        ("forwarded without proto", request("/api/rules", local, here, &[("Forwarded", "for=198.51.100.9")]), Some(&no_relay), true),
        ("proxy relayed probe", request("/readyz", local, here, &[("X-Real-IP", "198.51.100.9")]), Some(&no_relay), false),
        ("veer forward to the panel", request("/api/rules", local, here, &[]), Some(&relay), true),
        ("veer forward, health probe", request("/healthz", local, here, &[]), Some(&relay), false),
        ("veer forward, remote probe", request("/healthz", "198.51.100.9:5000", "10.0.0.5:8080", &[]), Some(&relay), true),
    ];
    for (name, r, relay, refused) in cases {
        let got = api_plain_http_refusal(&r, relay);
        assert_eq!(!got.is_empty(), refused, "{name}: refusal = {got:?}");
    }
}

// TestAPIPlainRedirectTarget.
#[test]
fn api_plain_redirect_target_matches_go() {
    let dir = TempDir::new();
    let cfg = Config { web_tls_setting: Some(Box::new(true)), web_bind: "0.0.0.0".into(), ..Default::default() };
    let panel = setup_panel_tls(Some(&cfg), &dir.0.to_string_lossy()).unwrap();
    for (host, local, want) in [
        ("127.0.0.1:8080", "127.0.0.1:8080", "https://127.0.0.1:8080/app?tab=1"),
        ("localhost:8080", "10.0.0.5:8080", "https://localhost:8080/app?tab=1"),
        ("evil.example", "10.0.0.5:8080", "https://10.0.0.5:8080/app?tab=1"),
        ("evil.example:8080", "[2001:db8::5]:8080", "https://[2001:db8::5]:8080/app?tab=1"),
        ("evil.example", "127.0.0.1:8080", ""),
        ("", "", ""),
    ] {
        let mut r = request("/app?tab=1", "198.51.100.9:5000", local, &[]);
        r.host = host.to_string();
        assert_eq!(api_plain_redirect_target(&r, Some(&panel)), want, "Host {host:?} via {local}");
    }
    let r = request("/", "198.51.100.9:5000", "127.0.0.1:8080", &[]);
    assert_eq!(api_plain_redirect_target(&r, None), "");
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap()
}

fn get_req(path: &str, addr: SocketAddr, extra: &str) -> Vec<u8> {
    format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\n{extra}Connection: close\r\n\r\n").into_bytes()
}

// TestServeAPIListenerSplitsProtocols.
#[test]
fn serve_api_listener_splits_protocols() {
    let _guard = LOCAL_OVERRIDE_LOCK.lock();
    let rt = runtime();
    let _enter = rt.enter();
    let dir = TempDir::new();
    let cfg = Config { web_tls_setting: Some(Box::new(true)), ..Default::default() };
    let panel = Arc::new(setup_panel_tls(Some(&cfg), &dir.0.to_string_lossy()).unwrap());
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handler: BoxHandler = Arc::new(|w: &mut ResponseWriter, r: &mut Request| {
        let scheme = if r.tls.is_some() { "https" } else { "http" };
        w.write_str(&format!("{scheme} {}", r.method));
    });
    let params = ServerParams { read_header_timeout: Some(Duration::from_secs(5)), ..Default::default() };
    let server = serve_api_listener(listener, handler, Some(Arc::clone(&panel)), None, params).unwrap();

    // A client that connects and says nothing holds up no one else.
    let idle = std::net::TcpStream::connect(addr).unwrap();

    let (status, body, alpn) = rt.block_on(h2_get(addr, "/api/x")).unwrap();
    assert_eq!((status, String::from_utf8_lossy(&body).as_ref(), alpn.as_str()), (200, "https GET", "h2"));
    let tls = raw_tls_exchange(addr, &get_req("/api/x", addr, ""), false, &[b"http/1.1"]).unwrap();
    assert_eq!(tls.response.body_string(), "https GET");
    assert_eq!(tls.alpn.as_deref(), Some(&b"http/1.1"[..]));
    assert_eq!(crate::api_tls::panel_certificate_fingerprint(&tls.peer_certificate), panel.fingerprint());

    let resp = raw_exchange(addr, &get_req("/api/x", addr, ""), false).unwrap();
    assert_eq!(resp.body_string(), "http GET", "plain HTTP from this host: {resp:?}");

    let resp = raw_exchange(addr, &get_req("/api/x", addr, "X-Forwarded-For: 198.51.100.9\r\n"), false).unwrap();
    assert_eq!((resp.status, resp.header("Location")), (308, format!("https://{addr}/api/x")));
    assert_eq!(resp.header("Cache-Control"), "no-store");
    assert!(resp.header("X-Frame-Options").is_empty(), "the guard sits outside the security headers");

    set_api_plain_request_is_local(Some(Arc::new(|_: &Request| false)));
    let resp = raw_exchange(addr, &get_req("/app?tab=rules", addr, ""), false).unwrap();
    assert_eq!((resp.status, resp.header("Location")), (308, format!("https://{addr}/app?tab=rules")));
    let post = format!("POST /api/rules HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}");
    let resp = raw_exchange(addr, post.as_bytes(), false).unwrap();
    set_api_plain_request_is_local(None);
    assert!(resp.status == 400 && resp.body_string().contains("HTTPS") && !resp.body_string().contains("http POST"), "{resp:?}");
    assert_eq!(resp.body_string(), "{\"error\":\"this panel accepts remote requests over HTTPS only\"}\n");

    rt.block_on(server.shutdown(Duration::from_secs(5))).unwrap();
    drop(idle);
    assert!(std::net::TcpStream::connect_timeout(&addr, Duration::from_secs(1)).is_err(), "the panel port still accepts connections");
}

fn start_test_server(rt: &tokio::runtime::Runtime, handler: BoxHandler) -> (ApiServer, SocketAddr) {
    let _enter = rt.enter();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let params = ServerParams {
        read_header_timeout: Some(crate::api::API_SERVER_READ_HEADER_TIMEOUT),
        idle_timeout: Some(crate::api::API_SERVER_IDLE_TIMEOUT),
        ..Default::default()
    };
    (serve_api_listener(listener, handler, None, None, params).unwrap(), addr)
}

// TestAPIServerShutdownClosesConnectionsWithoutARequest.
#[test]
fn api_server_shutdown_closes_connections_without_a_request() {
    use std::io::Read;
    let rt = runtime();
    let (server, addr) = start_test_server(&rt, Arc::new(|w: &mut ResponseWriter, _r: &mut Request| w.write_str("ok")));
    let mut conn = std::net::TcpStream::connect(addr).unwrap();
    std::thread::sleep(Duration::from_millis(100));
    let begin = Instant::now();
    rt.block_on(server.shutdown(Duration::from_secs(15))).unwrap();
    assert!(begin.elapsed() < Duration::from_secs(2), "Shutdown took {:?}", begin.elapsed());
    conn.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let mut b = [0u8; 1];
    assert!(matches!(conn.read(&mut b), Ok(0) | Err(_)), "the connection without a request is still open after Shutdown");
}

// TestAPIServerShutdownWaitsForARequestInFlight.
#[test]
fn api_server_shutdown_waits_for_a_request_in_flight() {
    let rt = runtime();
    let (started_tx, started_rx) = std::sync::mpsc::channel::<()>();
    let started_tx = Mutex::new(Some(started_tx));
    let (server, addr) = start_test_server(
        &rt,
        Arc::new(move |w: &mut ResponseWriter, _r: &mut Request| {
            if let Some(tx) = started_tx.lock().take() {
                let _ = tx.send(());
            }
            std::thread::sleep(Duration::from_millis(500));
            w.write_str("finished");
        }),
    );
    let client = std::thread::spawn(move || raw_exchange(addr, &get_req("/", addr, ""), false));
    started_rx.recv().unwrap();
    rt.block_on(server.shutdown(Duration::from_secs(15))).unwrap();
    let resp = client.join().unwrap().unwrap();
    assert_eq!(resp.body_string(), "finished", "request in flight during Shutdown: {resp:?}");
}

#[test]
fn idle_keep_alive_connections_close_at_shutdown_and_busy_ones_after_their_reply() {
    use std::io::{BufReader, Write};
    let rt = runtime();
    let (server, addr) = start_test_server(&rt, Arc::new(|w: &mut ResponseWriter, _r: &mut Request| w.write_str("ok")));
    let stream = std::net::TcpStream::connect(addr).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut writer = stream.try_clone().unwrap();
    writer.write_all(format!("GET / HTTP/1.1\r\nHost: {addr}\r\n\r\n").as_bytes()).unwrap();
    let mut reader = BufReader::new(stream);
    let resp = crate::gohttp::testclient::read_response(&mut reader, false).unwrap();
    assert_eq!(resp.body_string(), "ok");
    assert_eq!(server.open_connections(), 1);
    let begin = Instant::now();
    rt.block_on(server.shutdown(Duration::from_secs(15))).unwrap();
    assert!(begin.elapsed() < Duration::from_secs(2), "an idle keep-alive connection held Shutdown {:?}", begin.elapsed());
}

/// Go's http.Server timeouts: ReadHeaderTimeout from a request's first
/// byte (from the connection's start for the first request), IdleTimeout
/// between requests, ReadTimeout over the body, WriteTimeout over the
/// reply.
#[test]
fn server_timeouts_follow_go() {
    use std::io::{BufReader, Read, Write};
    let rt = runtime();
    let _enter = rt.enter();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handler: BoxHandler = Arc::new(|w: &mut ResponseWriter, r: &mut Request| {
        if r.url.path == "/slow" {
            std::thread::sleep(Duration::from_millis(1500));
        }
        match r.body.read_all() {
            Ok(body) => w.write_str(&format!("read {}", body.len())),
            Err(e) => {
                w.write_header(400);
                w.write_str(&e.to_string());
            }
        }
    });
    let params = ServerParams {
        read_header_timeout: Some(Duration::from_millis(400)),
        read_timeout: Some(Duration::from_millis(900)),
        write_timeout: Some(Duration::from_millis(1000)),
        idle_timeout: Some(Duration::from_millis(600)),
        max_header_bytes: 0,
        max_conns: 0,
    };
    let server = serve_api_listener(listener, handler, None, None, params).unwrap();
    let closed_within = |mut conn: &std::net::TcpStream, limit: Duration| {
        conn.set_read_timeout(Some(limit)).unwrap();
        let begin = Instant::now();
        let mut b = [0u8; 64];
        let closed = matches!(conn.read(&mut b), Ok(0)) || begin.elapsed() < limit;
        (closed, begin.elapsed())
    };
    // A connection that never sends anything: closed at ReadHeaderTimeout.
    let silent = std::net::TcpStream::connect(addr).unwrap();
    let (closed, after) = closed_within(&silent, Duration::from_secs(3));
    assert!(closed && after < Duration::from_millis(1500), "silent connection: closed={closed} after {after:?}");
    // A head that stalls: closed at ReadHeaderTimeout.
    let partial = std::net::TcpStream::connect(addr).unwrap();
    (&partial).write_all(b"GET / HTTP/1.1\r\nHost: x\r\n").unwrap();
    let (closed, after) = closed_within(&partial, Duration::from_secs(3));
    assert!(closed && after < Duration::from_millis(1500), "partial head: closed={closed} after {after:?}");
    // Keep-alive: a second request later than IdleTimeout finds the
    // connection closed; one sooner is served.
    let conn = std::net::TcpStream::connect(addr).unwrap();
    conn.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let mut reader = BufReader::new(conn.try_clone().unwrap());
    (&conn).write_all(b"GET /a HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
    assert_eq!(crate::gohttp::testclient::read_response(&mut reader, false).unwrap().body_string(), "read 0");
    std::thread::sleep(Duration::from_millis(300));
    (&conn).write_all(b"GET /b HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
    assert_eq!(crate::gohttp::testclient::read_response(&mut reader, false).unwrap().body_string(), "read 0");
    let (closed, after) = closed_within(&conn, Duration::from_secs(3));
    assert!(closed && after < Duration::from_millis(1500), "idle keep-alive: closed={closed} after {after:?}");
    // A body that stops arriving: the read fails at ReadTimeout.
    let slow_body = std::net::TcpStream::connect(addr).unwrap();
    slow_body.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    (&slow_body).write_all(b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 10\r\n\r\nabc").unwrap();
    let resp = crate::gohttp::testclient::read_response(&mut BufReader::new(slow_body), false).unwrap();
    assert_eq!((resp.status, resp.body_string().as_str()), (400, "i/o timeout"), "{resp:?}");
    // A reply later than WriteTimeout is lost.
    let late = std::net::TcpStream::connect(addr).unwrap();
    late.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    (&late).write_all(b"GET /slow HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
    assert!(crate::gohttp::testclient::read_response(&mut BufReader::new(late), false).is_err(), "a late reply was sent");
    server.close();
}

/// A handler that moves a large body: the timeouts bound each wait for the
/// client, not the whole request, and a client that stops is let go.
#[test]
fn large_bodies_are_timed_by_their_waits() {
    use std::io::{BufReader, Read, Write};
    const SIZE: usize = 24 << 20;
    let rt = runtime();
    let _enter = rt.enter();
    let dir = TempDir::new();
    let panel = Arc::new(setup_panel_tls(Some(&Config { web_tls_setting: Some(Box::new(true)), ..Default::default() }), &dir.0.to_string_lossy()).unwrap());
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let data: Vec<u8> = (0..SIZE).map(|i| (i / 7) as u8).collect();
    let file = dir.0.join("large");
    std::fs::write(&file, &data).unwrap();
    let handler: BoxHandler = Arc::new(move |w: &mut ResponseWriter, r: &mut Request| match r.url.path.as_str() {
        "/upload" => {
            r.body.allow_slow();
            match r.body.read_all() {
                Ok(body) => w.write_str(&format!("read {}", body.len())),
                Err(err) => {
                    w.write_header(400);
                    w.write_str(&err.to_string());
                }
            }
        }
        path => {
            w.header().set("Content-Type", "application/octet-stream");
            let promised = if path == "/short" { SIZE + 10 } else { SIZE };
            w.send_file(std::fs::File::open(&file).unwrap(), promised as u64);
        }
    });
    let timeout = Some(Duration::from_millis(700));
    let params = ServerParams { read_timeout: timeout, write_timeout: timeout, ..Default::default() };
    let server = serve_api_listener(listener, handler, Some(panel), None, params).unwrap();
    // Plain HTTP is served to this machine itself.
    let connect = |head: &str| {
        let conn = std::net::TcpStream::connect(addr).unwrap();
        conn.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        (&conn).write_all(format!("{head} HTTP/1.1\r\nHost: {addr}\r\n").as_bytes()).unwrap();
        conn
    };

    // An upload twice as long as both timeouts, on a connection that goes on.
    let conn = connect("POST /upload");
    (&conn).write_all(b"Content-Length: 5\r\n\r\n").unwrap();
    for _ in 0..5 {
        std::thread::sleep(Duration::from_millis(300));
        (&conn).write_all(b"x").unwrap();
    }
    let mut reader = BufReader::new(conn.try_clone().unwrap());
    assert_eq!(crate::gohttp::testclient::read_response(&mut reader, false).unwrap().body_string(), "read 5");
    (&conn).write_all(b"HEAD /file HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
    let head = crate::gohttp::testclient::read_response(&mut reader, true).unwrap();
    assert_eq!((head.status, head.header("Content-Length")), (200, SIZE.to_string()));
    // One that stops.
    let conn = connect("POST /upload");
    (&conn).write_all(b"Content-Length: 5\r\n\r\nab").unwrap();
    let resp = crate::gohttp::testclient::read_response(&mut BufReader::new(conn), false).unwrap();
    assert_eq!((resp.status, resp.body_string().as_str()), (400, "i/o timeout"));

    // A client slower than the write timeout gets the whole file.
    let download = |path: &str, pause: &dyn Fn(usize)| {
        let conn = connect(&format!("GET {path}"));
        (&conn).write_all(b"Connection: close\r\n\r\n").unwrap();
        let (mut got, mut buffer, mut reads) = (Vec::new(), vec![0u8; 4 << 20], 0);
        while let Ok(n) = (&conn).read(&mut buffer) {
            if n == 0 {
                break;
            }
            got.extend_from_slice(&buffer[..n]);
            if got.len() >= (reads + 1) * (4 << 20) {
                reads += 1;
                pause(reads);
            }
        }
        let body = got.windows(4).position(|window| window == b"\r\n\r\n").expect("head") + 4;
        got.split_off(body)
    };
    let begin = Instant::now();
    let got = download("/file", &|_| std::thread::sleep(Duration::from_millis(300)));
    assert!(got == data && begin.elapsed() > Duration::from_millis(1400), "{} bytes after {:?}", got.len(), begin.elapsed());
    // One that stops taking it is cut off.
    let got = download("/file", &|reads| std::thread::sleep(Duration::from_millis(if reads == 1 { 2500 } else { 0 })));
    assert!(got.len() < SIZE, "a stalled client was waited for");
    // A file shorter than promised ends short; nothing is made up. The
    // connection is cut at once, so what it still had buffered is lost too.
    let got = download("/short", &|_| ());
    assert!(!got.is_empty() && data.starts_with(&got), "{} bytes that are not the file's", got.len());

    let (status, body, alpn) = rt.block_on(h2_get(addr, "/file")).unwrap();
    assert!((status, alpn.as_str()) == (200, "h2") && body == data);
    assert!(rt.block_on(h2_get(addr, "/short")).is_err());
    server.close();
}

/// An HTTP/2 client spoken by hand, so that it answers nothing it is not
/// told to.
struct RawH2 {
    tls: rustls::StreamOwned<rustls::ClientConnection, std::net::TcpStream>,
    next_stream: u32,
}

impl RawH2 {
    /// Ends the TLS handshake and says nothing more.
    fn silent(addr: SocketAddr) -> RawH2 {
        let mut tcp = std::net::TcpStream::connect(addr).unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let config = crate::gohttp::testclient::insecure_client_config(&[b"h2"]);
        let mut conn = rustls::ClientConnection::new(config, "localhost".try_into().unwrap()).unwrap();
        while conn.is_handshaking() {
            conn.complete_io(&mut tcp).unwrap();
        }
        assert_eq!(conn.alpn_protocol(), Some(&b"h2"[..]));
        RawH2 { tls: rustls::StreamOwned::new(conn, tcp), next_stream: 1 }
    }

    /// A client that lets each stream have `window` bytes.
    fn open(addr: SocketAddr, window: u32) -> RawH2 {
        let mut client = RawH2::silent(addr);
        std::io::Write::write_all(&mut client.tls, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n").unwrap();
        // SETTINGS_INITIAL_WINDOW_SIZE.
        client.frame(4, 0, 0, &[&4u16.to_be_bytes()[..], &window.to_be_bytes()].concat());
        client
    }

    fn frame(&mut self, kind: u8, flags: u8, stream: u32, payload: &[u8]) {
        let mut out = (payload.len() as u32).to_be_bytes()[1..].to_vec();
        out.extend([kind, flags]);
        out.extend(stream.to_be_bytes());
        out.extend(payload);
        std::io::Write::write_all(&mut self.tls, &out).unwrap();
    }

    fn get(&mut self, path: &str) {
        // GET, https, then `:path` and `:authority` as plain literals.
        let mut head = vec![0x82, 0x87, 0x04, path.len() as u8];
        head.extend(path.as_bytes());
        head.extend(b"\x01\x05panel");
        self.frame(1, 0x5, self.next_stream, &head);
        self.next_stream += 2;
    }
}

/// The panel port with both kinds of answers, and 300 ms for a client to
/// take a part of one or to ask for something.
fn h2_test_server(rt: &tokio::runtime::Runtime, dir: &TempDir, data: &[u8]) -> (ApiServer, SocketAddr) {
    let _enter = rt.enter();
    let panel = Arc::new(setup_panel_tls(Some(&Config { web_tls_setting: Some(Box::new(true)), ..Default::default() }), &dir.0.to_string_lossy()).unwrap());
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let file = dir.0.join("large");
    std::fs::write(&file, data).unwrap();
    let (text, size) = (data[..200 << 10].to_vec(), data.len() as u64);
    let handler: BoxHandler = Arc::new(move |w: &mut ResponseWriter, r: &mut Request| match r.url.path.as_str() {
        "/file" => {
            w.header().set("Content-Type", "application/octet-stream");
            w.send_file(std::fs::File::open(&file).unwrap(), size);
        }
        "/text" => w.write_str(std::str::from_utf8(&text).unwrap()),
        "/slow" => {
            r.body.allow_slow();
            std::thread::sleep(Duration::from_millis(1200));
            w.write_str("late");
        }
        _ => w.write_str("ok"),
    });
    let timeout = Some(Duration::from_millis(300));
    let params = ServerParams { write_timeout: timeout, idle_timeout: timeout, ..Default::default() };
    (serve_api_listener(listener, handler, Some(panel), None, params).unwrap(), addr)
}

/// How long the connections take to be gone, at most `limit`.
fn until_closed(server: &ApiServer, limit: Duration) -> Duration {
    let begin = Instant::now();
    while server.open_connections() > 0 && begin.elapsed() < limit {
        std::thread::sleep(Duration::from_millis(10));
    }
    begin.elapsed()
}

/// A laptop that sleeps, a browser frozen in the background, somebody who
/// only opens connections: none of them answers when it is told to go.
#[test]
fn an_idle_h2_client_that_answers_nothing_is_let_go() {
    let rt = runtime();
    let dir = TempDir::new();
    let (server, addr) = h2_test_server(&rt, &dir, &vec![b'a'; 200 << 10]);
    for what in ["without a preface", "after an answer"] {
        let client = if what == "without a preface" {
            RawH2::silent(addr)
        } else {
            let mut client = RawH2::open(addr, 65_535);
            client.get("/");
            client
        };
        assert_eq!(server.open_connections(), 1, "{what}");
        let took = until_closed(&server, Duration::from_secs(5));
        assert!(took < Duration::from_secs(3), "{what}: open after {took:?}");
        drop(client);
    }

    // Nor does one hold up the end of the daemon.
    let _client = RawH2::silent(addr);
    let begin = Instant::now();
    rt.block_on(server.shutdown(Duration::from_secs(10))).unwrap();
    assert!(begin.elapsed() < Duration::from_secs(3), "Shutdown took {:?}", begin.elapsed());
}

/// A client that takes no more of an answer does not keep the answer, the
/// file and the connection for good; one that is only slow gets all of it.
#[test]
fn an_h2_client_that_takes_nothing_is_let_go_and_a_slow_one_is_not() {
    use http_body_util::BodyExt;
    let rt = runtime();
    let dir = TempDir::new();
    let data: Vec<u8> = (0..24usize << 20).map(|i| b'a' + (i / 7 % 26) as u8).collect();
    let (server, addr) = h2_test_server(&rt, &dir, &data);
    for (path, window) in [("/text", 0), ("/text", 1), ("/file", 0), ("/file", 65_535)] {
        let mut client = RawH2::open(addr, window);
        client.get(path);
        client.get(path);
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(server.open_connections(), 1, "{path} {window}");
        let took = until_closed(&server, Duration::from_secs(5));
        assert!(took < Duration::from_secs(3), "{path} with a window of {window}: open after {took:?}");
    }

    let handshake = || async {
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let connector = tokio_rustls::TlsConnector::from(crate::gohttp::testclient::insecure_client_config(&[b"h2"]));
        let tls = connector.connect("localhost".try_into().unwrap(), tcp).await.unwrap();
        let io = hyper_util::rt::TokioIo::new(tls);
        let (sender, conn) = hyper::client::conn::http2::handshake(hyper_util::rt::TokioExecutor::new(), io).await.unwrap();
        (sender, tokio::spawn(conn))
    };
    let request = |path: &str| hyper::Request::get(format!("https://{addr}{path}")).body(http_body_util::Empty::<bytes::Bytes>::new()).unwrap();
    rt.block_on(async {
        let (mut sender, conn) = handshake().await;
        let mut body = sender.send_request(request("/file")).await.unwrap().into_body();
        let (begin, mut got) = (Instant::now(), Vec::new());
        while let Some(frame) = body.frame().await {
            let before = got.len() >> 21;
            got.extend_from_slice(frame.unwrap().data_ref().unwrap());
            if got.len() >> 21 > before {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
        assert!(got == data && begin.elapsed() > Duration::from_millis(900), "{} bytes after {:?}", got.len(), begin.elapsed());

        // A handler that takes its time is no client that takes nothing,
        // and one that answers is told to go in good order.
        drop((sender, conn));
        let (mut sender, conn) = handshake().await;
        let answer = sender.send_request(request("/slow")).await.unwrap();
        assert_eq!(answer.into_body().collect().await.unwrap().to_bytes(), "late");
        assert!(tokio::time::timeout(Duration::from_secs(3), conn).await.expect("still open").unwrap().is_ok());

        // One answer nobody takes ends the connection, but none of what the
        // others on it still have to get.
        let (mut sender, conn) = handshake().await;
        let left = sender.send_request(request("/file")).await.unwrap().into_body();
        let late = tokio::spawn(sender.send_request(request("/slow")));
        let mut body = sender.send_request(request("/file")).await.unwrap().into_body();
        let mut got = Vec::new();
        while let Some(frame) = body.frame().await {
            let before = got.len() >> 20;
            got.extend_from_slice(frame.unwrap().data_ref().unwrap());
            if got.len() >> 20 > before {
                tokio::time::sleep(Duration::from_millis(60)).await;
            }
        }
        assert!(got == data, "{} bytes beside an answer nobody takes", got.len());
        assert_eq!(late.await.unwrap().unwrap().into_body().collect().await.unwrap().to_bytes(), "late");
        assert!(tokio::time::timeout(Duration::from_secs(3), conn).await.is_ok(), "still open");
        drop(left);
    });
    server.close();
}

/// A handler of a request without a body runs on the connection's own
/// thread (block_in_place); one whose body is still arriving goes to the
/// blocking pool, since HTTP/1's connection task feeds that body. Slow
/// handlers on more connections than worker threads all run at once, and
/// a body sent in two parts reaches the handler whole.
#[test]
fn handlers_neither_starve_the_runtime_nor_wait_on_their_own_body() {
    use std::io::{BufReader, Write};
    let rt = runtime();
    let _enter = rt.enter();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handler: BoxHandler = Arc::new(|w: &mut ResponseWriter, r: &mut Request| {
        if r.url.path == "/slow" {
            std::thread::sleep(Duration::from_millis(400));
        }
        let body = r.body.read_all().unwrap_or_default();
        w.write_str(&format!("{} {}", r.url.path, String::from_utf8_lossy(&body)));
    });
    let params = ServerParams { read_timeout: Some(Duration::from_secs(5)), ..Default::default() };
    let server = serve_api_listener(listener, handler, None, None, params).unwrap();

    // Six slow GETs against two worker threads: together, not one by one.
    let begin = Instant::now();
    let slow: Vec<_> = (0..6)
        .map(|_| {
            std::thread::spawn(move || raw_exchange(addr, &get_req("/slow", addr, ""), false).unwrap())
        })
        .collect();
    for t in slow {
        let reply = t.join().unwrap();
        assert_eq!((reply.status, reply.body_string().as_str()), (200, "/slow "));
    }
    assert!(begin.elapsed() < Duration::from_millis(1500), "six 400 ms handlers took {:?}", begin.elapsed());

    // A POST whose body comes 300 ms after its head.
    let conn = std::net::TcpStream::connect(addr).unwrap();
    conn.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    (&conn).write_all(b"POST /post HTTP/1.1\r\nHost: x\r\nContent-Length: 10\r\nConnection: close\r\n\r\nhello").unwrap();
    std::thread::sleep(Duration::from_millis(300));
    (&conn).write_all(b"world").unwrap();
    let resp = crate::gohttp::testclient::read_response(&mut BufReader::new(conn), false).unwrap();
    assert_eq!((resp.status, resp.body_string().as_str()), (200, "/post helloworld"), "{resp:?}");
    server.close();
}

/// Clients that announce a body and hold it back keep no thread waiting:
/// with far more of them than threads the panel still answers, and each
/// body is read once it comes.
#[test]
fn withheld_bodies_keep_no_thread() {
    use std::io::{BufReader, Write};
    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).max_blocking_threads(4).enable_all().build().unwrap();
    let _enter = rt.enter();
    let dir = TempDir::new();
    let panel = Arc::new(setup_panel_tls(Some(&Config { web_tls_setting: Some(Box::new(true)), ..Default::default() }), &dir.0.to_string_lossy()).unwrap());
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handler: BoxHandler = Arc::new(|w: &mut ResponseWriter, r: &mut Request| match r.body.read_all() {
        Ok(body) => w.write_str(&format!("read {}", body.len())),
        Err(err) => {
            w.write_header(400);
            w.write_str(&err.to_string());
        }
    });
    let params = ServerParams { read_timeout: Some(Duration::from_secs(20)), write_timeout: Some(Duration::from_secs(20)), ..Default::default() };
    let server = serve_api_listener(listener, handler, Some(panel), None, params).unwrap();
    let post = |length: usize, body: &[u8]| {
        let conn = std::net::TcpStream::connect(addr).unwrap();
        conn.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        (&conn).write_all(format!("POST / HTTP/1.1\r\nHost: {addr}\r\nContent-Length: {length}\r\n\r\n").as_bytes()).unwrap();
        (&conn).write_all(body).unwrap();
        conn
    };
    let answer = |conn: std::net::TcpStream| {
        let resp = crate::gohttp::testclient::read_response(&mut BufReader::new(conn), false).unwrap();
        (resp.status, resp.body_string())
    };
    let ok = |length: usize| (200, format!("read {length}"));

    let held: Vec<_> = (0..12).map(|_| post(10, b"abc")).collect();
    let mut h2 = RawH2::open(addr, 65_535);
    for stream in 0..20 {
        // POST, https, `/`, no END_STREAM, and three bytes of a body.
        h2.frame(1, 0x4, 1 + 2 * stream, b"\x83\x87\x84\x01\x05panel");
        h2.frame(0, 0, 1 + 2 * stream, b"abc");
    }
    std::thread::sleep(Duration::from_millis(300));
    let begin = Instant::now();
    assert_eq!(answer(post(0, b"")), ok(0));
    assert_eq!(answer(post(10, b"0123456789")), ok(10));
    assert!(begin.elapsed() < Duration::from_secs(2), "{:?}", begin.elapsed());
    for conn in held {
        (&conn).write_all(b"defghij").unwrap();
        assert_eq!(answer(conn), ok(10));
    }
    server.close();
}

/// Only so many requests at a time may wait on a thread for the rest of a
/// large body. One too many is turned away, small ones are served.
#[test]
fn large_uploads_have_a_limit() {
    use std::io::{BufReader, Write};
    let rt = runtime();
    let _enter = rt.enter();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handler: BoxHandler = Arc::new(|w: &mut ResponseWriter, r: &mut Request| {
        let read = r.body.read_all().map(|body| body.len());
        w.write_str(&format!("{read:?}"));
    });
    let server = serve_api_listener(listener, handler, None, None, ServerParams { read_timeout: Some(Duration::from_secs(20)), ..Default::default() }).unwrap();
    const SIZE: usize = 100_000;
    let post = |length: usize, body: &[u8]| {
        let conn = std::net::TcpStream::connect(addr).unwrap();
        conn.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        (&conn).write_all(format!("POST / HTTP/1.1\r\nHost: x\r\nContent-Length: {length}\r\n\r\n").as_bytes()).unwrap();
        (&conn).write_all(body).unwrap();
        conn
    };
    let answer = |conn: std::net::TcpStream| {
        let resp = crate::gohttp::testclient::read_response(&mut BufReader::new(conn), false).unwrap();
        (resp.status, resp.body_string())
    };
    let body = vec![7u8; SIZE];
    let mut held: Vec<_> = (0..32).map(|_| post(SIZE, &body[..SIZE / 2])).collect();
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(answer(post(SIZE, &body[..SIZE / 2])).0, 503);
    assert_eq!(answer(post(5, b"small")), (200, "Ok(5)".to_string()));
    let first = held.remove(0);
    (&first).write_all(&body[SIZE / 2..]).unwrap();
    assert_eq!(answer(first), (200, format!("Ok({SIZE})")));
    assert_eq!(answer(post(SIZE, &body)), (200, format!("Ok({SIZE})")));
    // One that breaks off is an error for the handler, not a short body.
    let broken = held.remove(0);
    broken.shutdown(std::net::Shutdown::Write).unwrap();
    let short = post(10, b"abc");
    short.shutdown(std::net::Shutdown::Write).unwrap();
    for conn in [broken, short] {
        let (status, body) = answer(conn);
        assert!(status == 200 && body.starts_with("Err("), "{status} {body}");
    }
    server.close();
}

/// A handler that refuses a request for its head answers before any of a
/// long body has come, and holds no place among the uploads.
#[test]
fn a_refused_upload_need_not_be_sent() {
    use std::io::{BufReader, Write};
    let rt = runtime();
    let _enter = rt.enter();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handler: BoxHandler = Arc::new(|w: &mut ResponseWriter, _: &mut Request| w.write_header(413));
    let server = serve_api_listener(listener, handler, None, None, ServerParams { read_timeout: Some(Duration::from_secs(20)), ..Default::default() }).unwrap();
    let held: Vec<_> = (0..40)
        .map(|_| {
            let conn = std::net::TcpStream::connect(addr).unwrap();
            conn.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            (&conn).write_all(b"POST / HTTP/1.1\r\nHost: x\r\nExpect: 100-continue\r\nContent-Length: 30000\r\n\r\n").unwrap();
            let resp = crate::gohttp::testclient::read_response(&mut BufReader::new(&conn), false).unwrap();
            assert_eq!(resp.status, 413, "asked for the body first");
            conn
        })
        .collect();
    drop(held);
    server.close();
}

/// Whether the server has closed a connection that expects no answer.
fn closed(conn: &mut impl std::io::Read) -> bool {
    use std::io::ErrorKind::*;
    match conn.read(&mut [0u8; 1]) {
        Ok(read) => read == 0,
        Err(err) => matches!(err.kind(), ConnectionReset | ConnectionAborted | UnexpectedEof),
    }
}

/// `check` holds before long.
fn before_long(what: &str, mut check: impl FnMut() -> bool) {
    let begin = Instant::now();
    while !check() {
        assert!(begin.elapsed() < Duration::from_secs(5), "{what}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// The connections of one client are not without end: one that waits for its
/// next request makes room, one with a request or an answer under way does
/// not, nor one that has just begun.
#[test]
fn connections_have_a_limit() {
    use std::io::{BufReader, Read, Write};
    const LARGE: usize = 32 << 20;
    let rt = runtime();
    let _enter = rt.enter();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handler: BoxHandler = Arc::new(|w: &mut ResponseWriter, r: &mut Request| w.write_str(&"a".repeat(if r.url.path == "/large" { LARGE } else { 2 })));
    let server = serve_api_listener(listener, handler, None, None, ServerParams { max_conns: 3, ..Default::default() }).unwrap();
    let connect = || {
        let conn = std::net::TcpStream::connect(addr).unwrap();
        conn.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        conn
    };
    let ask = |mut conn: &std::net::TcpStream, path: &str| conn.write_all(format!("GET {path} HTTP/1.1\r\nHost: x\r\n\r\n").as_bytes()).unwrap();
    let answer = |conn: &std::net::TcpStream| crate::gohttp::testclient::read_response(&mut BufReader::with_capacity(1, conn), false).unwrap().body.len();
    let served = || raw_exchange(addr, &get_req("/", addr, ""), false).is_ok_and(|resp| resp.body_string() == "aa");
    let settled = |count: usize| before_long("the connections do not end", || server.open_connections() == count);

    let idle: Vec<_> = (0..3)
        .map(|_| {
            let conn = connect();
            ask(&conn, "/");
            assert_eq!(answer(&conn), 2);
            conn
        })
        .collect();
    assert!(served());
    assert!(closed(&mut &idle[0]), "the one that waited for longest makes room");
    ask(&idle[1], "/");
    assert_eq!(answer(&idle[1]), 2);
    drop(idle);
    settled(0);

    // The start of a request, an answer that is not taken, and nothing yet.
    // Windows takes an answer of any length in one write: only the start of
    // the request there too.
    let mut busy = [connect(), connect(), connect()];
    (&busy[0]).write_all(b"GET").unwrap();
    let request = b"GET /large HTTP/1.1\r\nHost: x\r\n\r\n";
    let (first, later) = request.split_at(if cfg!(windows) { 3 } else { request.len() });
    (&busy[1]).write_all(first).unwrap();
    settled(3);
    std::thread::sleep(Duration::from_millis(300));
    assert!(closed(&mut connect()), "a fourth connection was served");
    assert_eq!(server.open_connections(), 3);
    (&busy[1]).write_all(later).unwrap();
    assert_eq!(answer(&busy[1]), LARGE);
    before_long("the one that has its answer makes room", served);
    assert!(closed(&mut busy[1]));
    let [begun, _, silent] = busy;
    drop(silent);
    settled(1);
    (&begun).write_all(b" / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").unwrap();
    let mut rest = String::new();
    (&begun).read_to_string(&mut rest).unwrap();
    assert!(rest.ends_with("aa"), "{rest}");
    server.close();
}

/// An HTTP/2 connection makes room once its streams have ended.
#[test]
fn an_h2_connection_makes_room_once_its_streams_have_ended() {
    let rt = runtime();
    let _enter = rt.enter();
    let dir = TempDir::new();
    let panel = Arc::new(setup_panel_tls(Some(&Config { web_tls_setting: Some(Box::new(true)), ..Default::default() }), &dir.0.to_string_lossy()).unwrap());
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let (started, wait_started) = std::sync::mpsc::channel();
    let (go_on, wait) = std::sync::mpsc::channel::<()>();
    let wait = Mutex::new(wait);
    let handler: BoxHandler = Arc::new(move |w: &mut ResponseWriter, r: &mut Request| {
        if r.url.path == "/wait" {
            started.send(()).unwrap();
            let _ = wait.lock().recv_timeout(Duration::from_secs(20));
        }
        w.write_str("ok");
    });
    let server = serve_api_listener(listener, handler, Some(panel), None, ServerParams { max_conns: 1, ..Default::default() }).unwrap();
    let refused = || {
        let mut conn = std::net::TcpStream::connect(addr).unwrap();
        conn.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        closed(&mut conn)
    };
    let mut client = RawH2::open(addr, 65_535);
    assert!(refused(), "a connection makes room before its first request");
    client.get("/wait");
    wait_started.recv_timeout(Duration::from_secs(5)).unwrap();
    assert!(refused(), "a connection with an open stream makes room");
    go_on.send(()).unwrap();
    before_long("a connection without a stream makes no room", || raw_exchange(addr, &get_req("/", addr, ""), false).is_ok_and(|resp| resp.status > 0));
    server.close();
}
