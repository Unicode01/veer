//! shared_proxy_http_test.go: the HTTP port against real backends.

use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::http::request::Parts;
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

use super::clean_query_params;
use crate::gocontext::Ctx;
use crate::userspace_accept::TcpBudgetPermit;
use crate::shared_proxy::{SharedProxyEngine, SharedProxyRoute, SharedProxyState, SiteStats};

/// A hyper backend answering with `handler(request, body)`.
async fn backend<F>(handler: F) -> String
where
    F: Fn(&Parts, Vec<u8>) -> String + Send + Sync + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let handler = Arc::new(handler);
    tokio::spawn(async move {
        while let Ok((conn, _)) = listener.accept().await {
            let handler = handler.clone();
            tokio::spawn(async move {
                let service = hyper::service::service_fn(move |req: Request<Incoming>| {
                    let handler = handler.clone();
                    async move {
                        let (parts, body) = req.into_parts();
                        let body = body.collect().await.map(|b| b.to_bytes().to_vec()).unwrap_or_default();
                        let text = handler(&parts, body);
                        Ok::<_, std::convert::Infallible>(Response::new(Full::new(Bytes::from(text))))
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new().serve_connection(TokioIo::new(conn), service).await;
            });
        }
    });
    addr
}

/// The proxy's HTTP port with the given routes (Go
/// `startSharedHTTPTestProxy`).
async fn start_proxy(routes: Vec<(&str, SharedProxyRoute)>) -> (String, Arc<SharedProxyEngine>) {
    let engine = SharedProxyEngine::new(SharedProxyState { http_routes: routes.into_iter().map(|(h, r)| (h.to_string(), r)).collect(), ..Default::default() });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let e = engine.clone();
    tokio::spawn(async move { e.serve_http(&Ctx::background(), listener).await });
    (addr, engine)
}

struct RawResponse {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl RawResponse {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(n, _)| n.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }
}

/// Go `http.ReadResponse` for the test responses (Content-Length or
/// chunked bodies; none for 101).
async fn read_response<R: tokio::io::AsyncBufRead + Unpin>(r: &mut R) -> RawResponse {
    let mut line = String::new();
    r.read_line(&mut line).await.unwrap();
    let status: u16 = line.split_whitespace().nth(1).expect("status").parse().unwrap();
    let mut headers = Vec::new();
    loop {
        let mut h = String::new();
        r.read_line(&mut h).await.unwrap();
        let h = h.trim_end();
        if h.is_empty() {
            break;
        }
        let (n, v) = h.split_once(':').unwrap();
        headers.push((n.trim().to_string(), v.trim().to_string()));
    }
    let mut res = RawResponse { status, headers, body: Vec::new() };
    if status == 101 {
        return res;
    }
    if let Some(len) = res.header("content-length") {
        let mut body = vec![0u8; len.parse().unwrap()];
        r.read_exact(&mut body).await.unwrap();
        res.body = body;
    } else if res.header("transfer-encoding").is_some_and(|v| v.eq_ignore_ascii_case("chunked")) {
        loop {
            let mut size = String::new();
            r.read_line(&mut size).await.unwrap();
            let size = usize::from_str_radix(size.trim(), 16).unwrap();
            let mut chunk = vec![0u8; size + 2];
            r.read_exact(&mut chunk).await.unwrap();
            if size == 0 {
                break;
            }
            res.body.extend_from_slice(&chunk[..size]);
        }
    }
    res
}

fn route(backend: &str, stats: Option<Arc<SiteStats>>) -> SharedProxyRoute {
    SharedProxyRoute { backend: backend.to_string(), stats, ..Default::default() }
}

fn header(req: &Parts, name: &str) -> String {
    req.headers.get(name).map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned()).unwrap_or_default()
}

fn host(req: &Parts) -> String {
    header(req, "host")
}

// TestSharedHTTPKeepAlivePipeliningRoutesAndSanitizesEveryRequest.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn keep_alive_pipelining_routes_and_sanitizes_every_request() {
    let make = |name: &'static str| {
        move |req: &Parts, body: Vec<u8>| {
            format!("{name}|{}|{}|{}|{}|{}", host(req), header(req, "x-forwarded-for"), header(req, "x-real-ip"), header(req, "forwarded"), String::from_utf8_lossy(&body))
        }
    };
    let a = backend(make("a")).await;
    let b = backend(make("b")).await;
    let stats_a = Arc::new(SiteStats::default());
    let stats_b = Arc::new(SiteStats::default());
    let (addr, _) = start_proxy(vec![("a.test", route(&a, Some(stats_a.clone()))), ("b.test", route(&b, Some(stats_b.clone())))]).await;
    let conn = TcpStream::connect(&addr).await.unwrap();
    let (r, mut w) = conn.into_split();
    let mut requests = String::new();
    for host in ["a.test", "a.test", "b.test"] {
        requests += &format!("POST / HTTP/1.1\r\nHost: {host}\r\nContent-Length: 3\r\nX-Forwarded-For: spoof\r\nX-Real-IP: spoof\r\nForwarded: spoof\r\nConnection: X-Real-IP\r\n\r\nabc");
    }
    w.write_all(requests.as_bytes()).await.unwrap();
    let mut br = BufReader::new(r);
    for name in ["a", "a", "b"] {
        let res = tokio::time::timeout(Duration::from_secs(10), read_response(&mut br)).await.unwrap();
        assert_eq!(String::from_utf8(res.body).unwrap(), format!("{name}|{name}.test|127.0.0.1|127.0.0.1|for=127.0.0.1|abc"));
    }
    assert_eq!(stats_a.total_conns.load(Ordering::Relaxed), 1, "backend keepalive not preserved");
    assert_eq!(stats_b.total_conns.load(Ordering::Relaxed), 1);
    assert!(stats_a.bytes_in.load(Ordering::Relaxed) > 0 && stats_a.bytes_out.load(Ordering::Relaxed) > 0);
}

// TestSharedHTTPChunkedBodyAbsoluteURIAndUnknownHost.
#[tokio::test]
async fn chunked_body_absolute_uri_and_unknown_host() {
    let backend = backend(|req, body| format!("{}|{}|{}", host(req), req.uri, String::from_utf8_lossy(&body))).await;
    let (addr, _) = start_proxy(vec![("a.test", route(&backend, None))]).await;
    let conn = TcpStream::connect(&addr).await.unwrap();
    let (r, mut w) = conn.into_split();
    w.write_all(b"POST http://a.test/path?q=1 HTTP/1.1\r\nHost: ignored.test\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\nGET / HTTP/1.1\r\nHost: unknown.test\r\n\r\n").await.unwrap();
    let mut br = BufReader::new(r);
    let res = read_response(&mut br).await;
    assert_eq!(String::from_utf8(res.body).unwrap(), "a.test|/path?q=1|abc");
    let res = read_response(&mut br).await;
    assert_eq!(res.status, 421);
    assert_eq!(res.body, b"unknown host\n");
    assert_eq!(res.header("content-type"), Some("text/plain; charset=utf-8"));
    assert_eq!(res.header("x-content-type-options"), Some("nosniff"));
}

/// IIS and lighttpd answer 411 to a POST without a length, also to an
/// empty one.
#[tokio::test]
async fn an_empty_body_keeps_its_length() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend = listener.local_addr().unwrap().to_string();
    // Not hyper: the head has to be read as it was sent.
    tokio::spawn(async move {
        while let Ok((conn, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut br = BufReader::new(conn);
                loop {
                    let mut head = String::new();
                    while !head.ends_with("\r\n\r\n") {
                        if br.read_line(&mut head).await.unwrap_or(0) == 0 {
                            return;
                        }
                    }
                    let length: Vec<&str> = head.lines().filter(|line| ["content-length", "transfer-encoding"].iter().any(|name| line.to_ascii_lowercase().starts_with(name))).collect();
                    let answer = format!("{} {}", head.split(' ').next().unwrap(), length.join(",").to_ascii_lowercase());
                    if head.to_ascii_lowercase().contains("length: 3") {
                        br.read_exact(&mut [0; 3]).await.unwrap();
                    }
                    br.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{answer}", answer.len()).as_bytes()).await.unwrap();
                }
            });
        }
    });
    let (addr, _) = start_proxy(vec![("a.test", route(&backend, None))]).await;
    let (r, mut w) = TcpStream::connect(&addr).await.unwrap().into_split();
    let mut br = BufReader::new(r);
    for (request, want) in [
        ("POST / HTTP/1.1\r\nHost: a.test\r\nContent-Length: 0\r\n\r\n", "POST content-length: 0"),
        ("PUT / HTTP/1.1\r\nHost: a.test\r\n\r\n", "PUT content-length: 0"),
        ("PATCH / HTTP/1.1\r\nHost: a.test\r\nContent-Length: 0\r\n\r\n", "PATCH content-length: 0"),
        ("POST / HTTP/1.1\r\nHost: a.test\r\nContent-Length: 3\r\n\r\nabc", "POST content-length: 3"),
        ("GET / HTTP/1.1\r\nHost: a.test\r\n\r\n", "GET "),
        ("DELETE / HTTP/1.1\r\nHost: a.test\r\nContent-Length: 0\r\n\r\n", "DELETE "),
    ] {
        w.write_all(request.as_bytes()).await.unwrap();
        let res = read_response(&mut br).await;
        assert_eq!(String::from_utf8(res.body).unwrap(), want, "{request}");
    }
}

#[tokio::test]
async fn bad_requests_are_rejected_like_go() {
    let (addr, _) = start_proxy(vec![]).await;
    for (request, status, body) in [
        ("GET / HTTP/1.1\r\n\r\n", 400, &b"400 Bad Request: missing required Host header"[..]),
        ("GET / HTTP/1.1\r\nHost: a b\r\n\r\n", 400, b"invalid request\n"),
        ("GET / HTTP/1.0\r\n\r\n", 400, b"invalid request\n"),
        ("GET / HTTP/1.1\r\nHost: nowhere.test\r\n\r\n", 421, b"unknown host\n"),
    ] {
        let mut conn = TcpStream::connect(&addr).await.unwrap();
        conn.write_all(request.as_bytes()).await.unwrap();
        let mut br = BufReader::new(conn);
        let res = read_response(&mut br).await;
        assert_eq!((res.status, res.body.as_slice()), (status, body), "{request:?}");
    }
}

#[tokio::test]
async fn backend_failures_answer_502() {
    let dead = TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap().to_string();
    let (addr, _) = start_proxy(vec![("a.test", route(&dead, None))]).await;
    let mut conn = TcpStream::connect(&addr).await.unwrap();
    conn.write_all(b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n").await.unwrap();
    let mut br = BufReader::new(conn);
    let res = read_response(&mut br).await;
    assert_eq!(res.status, 502);
    assert!(res.body.is_empty());
}

// TestSharedHTTPUpgradePreservesBufferedBytes.
#[tokio::test]
async fn upgrade_preserves_buffered_bytes() {
    // A backend that switches protocols and echoes (Go's hijacking
    // handler).
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend = listener.local_addr().unwrap().to_string();
    tokio::spawn(async move {
        let Ok((conn, _)) = listener.accept().await else { return };
        let mut br = BufReader::new(conn);
        loop {
            let mut line = String::new();
            if br.read_line(&mut line).await.unwrap_or(0) == 0 || line == "\r\n" {
                break;
            }
        }
        let mut conn = br.into_inner();
        conn.write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: echo\r\n\r\n").await.unwrap();
        let mut buf = [0u8; 64];
        while let Ok(n) = conn.read(&mut buf).await {
            if n == 0 || conn.write_all(&buf[..n]).await.is_err() {
                return;
            }
        }
    });
    let stats = Arc::new(SiteStats::default());
    let (addr, _) = start_proxy(vec![("a.test", route(&backend, Some(stats.clone())))]).await;
    let conn = TcpStream::connect(&addr).await.unwrap();
    let (r, mut w) = conn.into_split();
    w.write_all(b"GET / HTTP/1.1\r\nHost: a.test\r\nConnection: Upgrade\r\nUpgrade: echo\r\n\r\nping").await.unwrap();
    let mut br = BufReader::new(r);
    let res = tokio::time::timeout(Duration::from_secs(10), read_response(&mut br)).await.unwrap();
    assert_eq!(res.status, 101);
    let mut buf = [0u8; 4];
    tokio::time::timeout(Duration::from_secs(10), br.read_exact(&mut buf)).await.unwrap().unwrap();
    assert_eq!(&buf, b"ping");
    assert_eq!(stats.total_conns.load(Ordering::Relaxed), 1);
}

/// A connection that became a tunnel keeps its place in the budget until
/// the tunnel ends.
#[tokio::test]
async fn a_tunnel_counts_until_it_ends() {
    use crate::listener_set::UdpNatEntryBudget;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend = listener.local_addr().unwrap().to_string();
    let server = tokio::spawn(async move {
        let (mut conn, _) = listener.accept().await.unwrap();
        let _ = conn.read(&mut [0u8; 1024]).await.unwrap();
        conn.write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: echo\r\n\r\n").await.unwrap();
        conn
    });
    let engine = SharedProxyEngine::new(SharedProxyState { http_routes: [("a.test".to_string(), route(&backend, None))].into(), ..Default::default() });
    let budget: &'static UdpNatEntryBudget = Box::leak(Box::new(UdpNatEntryBudget::new(2)));
    let front = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut client = TcpStream::connect(front.local_addr().unwrap()).await.unwrap();
    let (conn, peer) = front.accept().await.unwrap();
    let connection = tokio::spawn(super::serve_http_conn(engine, conn, peer, TcpBudgetPermit::of(budget).unwrap()));
    client.write_all(b"GET / HTTP/1.1\r\nHost: a.test\r\nConnection: Upgrade\r\nUpgrade: echo\r\n\r\n").await.unwrap();
    let mut head = [0u8; 12];
    client.read_exact(&mut head).await.unwrap();
    assert_eq!(&head, b"HTTP/1.1 101");
    connection.await.unwrap();
    assert_eq!(budget.active_entries(), 1, "the tunnel has no place in the budget");
    drop((client, server.await.unwrap()));
    for _ in 0..250 {
        if budget.active_entries() == 0 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("the tunnel ended and keeps its place");
}

#[test]
fn clean_query_params_matches_go() {
    assert_eq!(clean_query_params("a=1&b=2"), "a=1&b=2");
    assert_eq!(clean_query_params("b=2;c=3&a=x y"), "a=x+y");
    assert_eq!(clean_query_params("q=%zz&r=1"), "r=1");
    assert_eq!(clean_query_params("z=1&a=%41&a=2;"), "a=A&z=1");
    veer_plugin::testing::fuzz::run("clean_query", 20_000, |fuzz| {
        let query = fuzz.damaged_text("a=1&b=x+y&c=%41;d&=&e", &["&", "=", ";", "%", "%zz", "%3b", "+", "\u{e9}", " "]);
        let clean = clean_query_params(&query);
        assert_eq!(clean_query_params(&clean), clean, "{query:?}");
    });
}
