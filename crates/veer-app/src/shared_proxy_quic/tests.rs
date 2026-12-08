//! shared_proxy_quic_test.go (the relay parts). Go's end-to-end test runs a
//! real QUIC client and server (golang.org/x/net/quic); here the relay is
//! driven with protected Initials and backend packets built by hand, which
//! exercises the same routing, CID learning and stats.

use std::time::Duration;

use super::*;
use crate::shared_proxy::{SharedProxyRoute, SharedProxyState};
use crate::shared_proxy_quic_initial::tests_support::{build_shared_quic_test_client_hello, build_shared_quic_test_initial};

// TestSharedQUICSessionMatchesGreasedShortHeaderAndCapsCIDs.
#[tokio::test]
async fn session_matches_greased_short_header_and_caps_cids() {
    let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let relay = SharedQuicRelay::new(SharedProxyEngine::new(SharedProxyState::default()), socket.clone(), ReplySocketInfo { local_ip: None, v4: true });
    let session = Arc::new(SharedQuicSession::new_for_test("client", socket));
    relay.insert_session_for_test(session.clone());
    let cid = b"server01";
    relay.add_session_cid(&session, cid);
    let mut packet = vec![0x00];
    packet.extend_from_slice(cid);
    packet.push(0xaa);
    assert_eq!(relay.find_session("client", &packet).map(|s| s.id), Some(session.id));
    for i in 0..SHARED_QUIC_MAX_SESSION_CIDS + 10 {
        relay.add_session_cid(&session, &[i as u8 + 1]);
    }
    assert_eq!(relay.session_cid_count(session.id), SHARED_QUIC_MAX_SESSION_CIDS);
}

#[test]
fn aliases_follow_go() {
    assert_eq!(shared_quic_alias("ep", b"ab"), b"ep\x002\x00ab".to_vec());
    assert!(shared_quic_alias("", b"ab").is_empty());
    assert!(shared_quic_alias("ep", &[0u8; 21]).is_empty());
    assert_eq!(shared_quic_aliases("ep", &[b"ab", b"ab", b""]).len(), 1);
}

async fn recv(client: &UdpSocket, proxy_addr: SocketAddr) -> Vec<u8> {
    let mut buf = [0u8; 2048];
    let (n, from) = tokio::time::timeout(Duration::from_secs(5), client.recv_from(&mut buf)).await.expect("reply").unwrap();
    assert_eq!(from, proxy_addr, "replies leave from the address the client reached");
    buf[..n].to_vec()
}

fn backend_long_header(scid: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut p = vec![0xe0, 0, 0, 0, 1, 4, b'c', b'l', b'i', b'1', scid.len() as u8];
    p.extend_from_slice(scid);
    p.extend_from_slice(payload);
    p
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn relay_routes_initials_and_learns_backend_cids() {
    // The backend: answers the first datagram with a long header that
    // carries its source CID, then echoes.
    let backend = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let backend_addr = backend.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        let mut first = true;
        while let Ok((n, from)) = backend.recv_from(&mut buf).await {
            if first {
                first = false;
                let _ = backend.send_to(&backend_long_header(b"server01", b"hello"), from).await;
                continue;
            }
            let _ = backend.send_to(&buf[..n], from).await;
        }
    });
    let stats = Arc::new(SiteStats::default());
    let engine = SharedProxyEngine::new(SharedProxyState {
        quic_routes: HashMap::from([("quic.example.test".to_string(), SharedProxyRoute { backend: backend_addr.to_string(), stats: Some(stats.clone()), ..Default::default() })]),
        ..Default::default()
    });
    let listener = listen_shared_proxy_quic("", "127.0.0.1:0").unwrap();
    let proxy_addr = listener.socket.local_addr().unwrap();
    let ctx = Ctx::background();
    let serve = {
        let (engine, ctx) = (engine.clone(), ctx.clone());
        tokio::spawn(async move { engine.serve_quic(&ctx, listener, "test").await })
    };

    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    // An Initial for an unknown site is dropped; one split over two
    // datagrams for the site opens the session.
    let hello = build_shared_quic_test_client_hello("QUIC.example.test.");
    let unknown = build_shared_quic_test_initial(SHARED_QUIC_VERSION1, b"zzzzzzzz", 0, 0, &build_shared_quic_test_client_hello("other.test"));
    client.send_to(&unknown, proxy_addr).await.unwrap();
    let split = hello.len() / 2;
    client.send_to(&build_shared_quic_test_initial(SHARED_QUIC_VERSION1, b"cli1cli1", 1, split as u64, &hello[split..]), proxy_addr).await.unwrap();
    client.send_to(&build_shared_quic_test_initial(SHARED_QUIC_VERSION1, b"cli1cli1", 0, 0, &hello[..split]), proxy_addr).await.unwrap();
    assert_eq!(recv(&client, proxy_addr).await, backend_long_header(b"server01", b"hello"));
    // Both buffered datagrams reached the backend (they are echoed only
    // after the first): the second one comes back.
    let echoed = recv(&client, proxy_addr).await;
    assert_eq!(echoed[0] & 0x80, 0x80);
    // A short header addressed to the learned CID reaches the session.
    let mut short = vec![0x40];
    short.extend_from_slice(b"server01");
    short.extend_from_slice(b"data");
    client.send_to(&short, proxy_addr).await.unwrap();
    assert_eq!(recv(&client, proxy_addr).await, short);
    assert_eq!(stats.total_conns.load(Ordering::Relaxed), 1);
    assert_eq!(stats.active_conns.load(Ordering::Relaxed), 1);
    assert!(stats.bytes_in.load(Ordering::Relaxed) > 0 && stats.bytes_out.load(Ordering::Relaxed) > 0);
    ctx.cancel();
    tokio::time::timeout(Duration::from_secs(2), serve).await.expect("QUIC proxy stops").unwrap();
    assert_eq!(stats.active_conns.load(Ordering::Relaxed), 0, "sessions end with the listener");
}
