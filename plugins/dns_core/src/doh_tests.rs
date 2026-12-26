//! DNS over HTTPS as bytes. The exchanges with real HTTP servers are in
//! secure_tests.rs; here is what those do not say or do not do.

use super::*;

fn headers(stream: u32, flags: u8, block: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    frame(&mut out, HEADERS, flags, stream, block);
    out
}

fn data(stream: u32, flags: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    frame(&mut out, DATA, flags, stream, body);
    out
}

/// A client that has sent `requests` requests, on the streams 1, 3, ...
fn client(requests: usize) -> Http2 {
    let mut out = Vec::new();
    let mut http = Http2::new(&mut out);
    for n in 0..requests {
        assert_eq!(http.request("dns.example", "/q", &mut out), 2 * n as u32 + 1);
    }
    http
}

fn feed(http: &mut Http2, bytes: &[u8]) -> (Result<(), String>, Vec<u8>, Vec<(u32, Reply)>) {
    let (mut out, mut replies) = (Vec::new(), Vec::new());
    let result = http.feed(bytes, &mut out, &mut replies);
    (result, out, replies)
}

#[test]
fn the_question_goes_into_the_url() {
    assert_eq!(target("/dns-query", &[0, 0, 1, 0]), "/dns-query?dns=AAABAA");
    assert_eq!(target("/q?ct=x", &[0xff, 0xee, 0xbf]), "/q?ct=x&dns=_-6_");
    assert_eq!(target("/", &[0xfb, 0xff]), "/?dns=-_8");
}

#[test]
fn an_http2_client_begins_with_its_settings_and_a_request() {
    let mut out = Vec::new();
    let mut http = Http2::new(&mut out);
    let begin = out.len();
    assert_eq!(&out[..PREFACE.len()], PREFACE);
    assert_eq!(&out[PREFACE.len()..], [0, 0, 12, SETTINGS, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0]);
    // A long path does not fit in the prefix of its length, nor in one
    // frame.
    let path = format!("/{}", "x".repeat(20_000));
    assert_eq!(http.request("dns.example", &path, &mut out), 1);
    let sent = &out[begin..];
    assert_eq!((&sent[..3], sent[3], sent[4], &sent[5..9]), (&[0, 0x40, 0][..], HEADERS, END_STREAM, &[0, 0, 0, 1][..]));
    let rest = &sent[9 + MAX_FRAME..];
    assert_eq!((rest[3], rest[4], &rest[5..9]), (CONTINUATION, END_HEADERS, &[0, 0, 0, 1][..]));
    let block = [&sent[9..9 + MAX_FRAME], &rest[9..]].concat();
    assert_eq!(&block[..15], b"\x82\x87\x01\x0bdns.example");
    assert_eq!(&block[15..20], [4, 0x7f, 0xa2, 0x9b, 1], "20001 = 127 + 34 + 155 * 128");
    assert!(block[20..].starts_with(path.as_bytes()));
}

#[test]
fn answers_are_taken_however_they_are_cut() {
    // An interim response, a status in every form, padding, priority, a
    // block in two frames, data in two, trailers, and frames of no meaning.
    let mut bytes = Vec::new();
    frame(&mut bytes, SETTINGS, 0, 0, &[0, 3, 0, 0, 0, 7, 0, 99, 1, 2, 3, 4]);
    frame(&mut bytes, SETTINGS, ACK, 0, &[]);
    frame(&mut bytes, 0xbe, 0, 0, b"unknown");
    frame(&mut bytes, PING, 0, 0, b"12345678");
    bytes.extend(headers(1, END_HEADERS, &[0x20, 0x08, 3, b'1', b'0', b'3']));
    bytes.extend(headers(1, PADDED | PRIORITY | END_HEADERS, &[2, 0, 0, 0, 0, 9, 0x88, 0x5f, 1, b'x', 0, 0]));
    bytes.extend(data(1, 0, b"one "));
    bytes.extend(data(1, PADDED, &[3, b'b', b'o', b'd', b'y', 0, 0, 0]));
    bytes.extend(headers(1, END_HEADERS | END_STREAM, &[0x40, 1, b't', 1, b'1']));
    frame(&mut bytes, HEADERS, 0, 3, &[0x48, 0x82]);
    // 502 in Huffman code: 011011 00000 00010.
    frame(&mut bytes, CONTINUATION, 0, 3, &[0b0110_1100]);
    frame(&mut bytes, CONTINUATION, END_HEADERS, 3, &[0b0000_0010]);
    bytes.extend(data(3, END_STREAM, b"no"));
    bytes.extend(headers(5, END_HEADERS | END_STREAM, &[0x8d]));

    for step in [1, 7, bytes.len()] {
        let mut http = client(3);
        let (mut out, mut replies) = (Vec::new(), Vec::new());
        for part in bytes.chunks(step) {
            http.feed(part, &mut out, &mut replies).unwrap();
        }
        assert_eq!(replies, [(1, Reply::Message(b"one body".to_vec())), (3, Reply::Failed("HTTP 502".to_string())), (5, Reply::Failed("HTTP 404".to_string()))]);
        let mut answered = Vec::new();
        frame(&mut answered, SETTINGS, ACK, 0, &[]);
        frame(&mut answered, PING, ACK, 0, b"12345678");
        assert_eq!(out, answered);
        assert_eq!((http.limit(), http.closing()), (7, false));
    }
}

#[test]
fn status_codes_in_huffman_code() {
    // 200, 103, 999 and something that is not a number ("a" is 00011).
    for (bytes, status) in [(&[0b0001_0000, 0b0000_0001][..], Some(200)), (&[0b0000_1000, 0b0001_1001][..], Some(103)), (&[0b0111_1101, 0b1111_0111, 0b1111_1111][..], Some(999)), (&[0b0001_1000, 0b1100_0111][..], None), (&[0b0001_0000][..], None)] {
        assert_eq!(huffman_digits(bytes), status, "{bytes:?}");
    }
}

#[test]
fn received_bytes_are_given_back() {
    let mut http = client(2);
    feed(&mut http, &headers(1, END_HEADERS, &[0x88])).0.unwrap();
    let mut given = 0;
    for _ in 0..3 {
        let (result, out, _) = feed(&mut http, &data(1, 0, &[0; 16_000]));
        result.unwrap();
        if !out.is_empty() {
            assert_eq!((out.len(), out[3], &out[5..9]), (13, WINDOW_UPDATE, &[0, 0, 0, 0][..]), "for the connection");
            given += u32::from_be_bytes([out[9], out[10], out[11], out[12]]);
        }
    }
    assert_eq!(given, 32_000);
    let (result, ..) = feed(&mut http, &data(1, 0, &[0; 16_384]));
    result.unwrap();
    assert_eq!(feed(&mut http, &data(1, 0, &[0; 16_000])).0, Err("HTTP/2: an answer is too large".to_string()));
}

#[test]
fn refused_requests_may_go_elsewhere() {
    let mut http = client(4);
    let mut bytes = Vec::new();
    frame(&mut bytes, RST_STREAM, 0, 1, &REFUSED_STREAM.to_be_bytes());
    frame(&mut bytes, RST_STREAM, 0, 3, &2u32.to_be_bytes());
    // Goes away: nothing after stream 5 was looked at.
    frame(&mut bytes, GOAWAY, 0, 0, &[0, 0, 0, 5, 0, 0, 0, 0, b'b', b'y', b'e']);
    let (result, _, replies) = feed(&mut http, &bytes);
    result.unwrap();
    assert_eq!(replies, [(1, Reply::Refused), (3, Reply::Failed("HTTP/2 error 2".to_string())), (7, Reply::Refused)]);
    assert!(http.closing());
    let (_, _, replies) = feed(&mut http, &[headers(5, END_HEADERS, &[0x88]), data(5, END_STREAM, b"last")].concat());
    assert_eq!(replies, [(5, Reply::Message(b"last".to_vec()))]);
}

#[test]
fn a_broken_http2_server_ends_the_connection() {
    let frame_of = |kind, flags, stream, payload: &[u8]| {
        let mut out = Vec::new();
        frame(&mut out, kind, flags, stream, payload);
        out
    };
    for (bytes, error) in [
        (vec![0, 0x40, 1, DATA, 0, 0, 0, 0, 1], "a frame is too large"),
        (frame_of(DATA, PADDED, 1, &[9, 1]), "bad padding"),
        (frame_of(DATA, PADDED, 1, &[]), "bad padding"),
        (frame_of(HEADERS, PRIORITY | END_HEADERS, 1, &[1, 2]), "a short frame"),
        (frame_of(PUSH_PROMISE, 0, 1, &[0; 4]), "a push this client refused"),
        (frame_of(GOAWAY, 0, 0, &[0]), "a short frame"),
        (frame_of(CONTINUATION, 0, 1, &[]), "a header block was interrupted"),
        ([frame_of(HEADERS, 0, 1, &[0x88]), frame_of(DATA, 0, 1, &[])].concat(), "a header block was interrupted"),
        ([frame_of(HEADERS, 0, 1, &[0x88]), frame_of(CONTINUATION, 0, 3, &[])].concat(), "a header block was interrupted"),
    ] {
        assert_eq!(feed(&mut client(1), &bytes).0, Err(format!("HTTP/2: {error}")), "{bytes:?}");
    }
    let (_, _, replies) = feed(&mut client(1), &headers(1, END_HEADERS, &[0x40, 1, b'x', 1, b'y']));
    assert_eq!(replies, [(1, Reply::Failed("HTTP/2: a response without a status".to_string()))]);
    // What follows on that stream, or comes on one nobody asked on, is
    // nothing.
    assert_eq!(feed(&mut client(1), &[headers(9, END_HEADERS, &[0x88]), data(9, END_STREAM, b"x")].concat()).2, []);
}

#[test]
fn http1_responses_end_in_several_ways() {
    let whole = |bytes: &str, ended: bool| {
        // A byte at a time is the same as all at once.
        let mut slow = Http1::default();
        let mut found = Ok(None);
        for (at, byte) in bytes.bytes().enumerate() {
            assert!(!matches!(found, Ok(Some(_))), "{bytes:?} at {at}");
            found = slow.feed(&[byte], ended && at + 1 == bytes.len());
            if found.is_err() {
                return (found, slow.closing());
            }
        }
        let mut http = Http1::default();
        assert_eq!(http.feed(bytes.as_bytes(), ended), found, "{bytes:?}");
        (found, http.closing())
    };
    let message = |text: &str| Ok(Some(Reply::Message(text.as_bytes().to_vec())));
    assert_eq!(whole("HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nbody", false), (message("body"), false));
    assert_eq!(whole("HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\ncontent-length:2\r\nConnection: Close\r\n\r\nab", false), (message("ab"), true));
    assert_eq!(whole("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2;x=y\r\nde\r\n0\r\nT: 1\r\n\r\n", false), (message("abcde"), false));
    assert_eq!(whole("HTTP/1.0 200 OK\r\n\r\nrest", true), (message("rest"), true));
    assert_eq!(whole("HTTP/1.1 200 OK\r\n\r\nrest", false), (Ok(None), false));
    assert_eq!(whole("HTTP/1.1 204 No Content\r\n\r\n", false), (Ok(Some(Reply::Failed("HTTP 204".to_string()))), false));
    assert_eq!(whole("HTTP/1.1 503 Busy\r\nContent-Length: 0\r\n\r\n", false), (Ok(Some(Reply::Failed("HTTP 503".to_string()))), false));
    for (bytes, error) in [
        ("SSH-2.0-x\r\n\r\n", "the server does not speak HTTP"),
        ("HTTP/1.1 200 OK\r\nContent-Length: x\r\n\r\n", "HTTP/1.1: a bad Content-Length"),
        ("HTTP/1.1 200 OK\r\nContent-Length: 65536\r\n\r\n", "HTTP/1.1: an answer is too large"),
        ("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n", "HTTP/1.1: a bad chunk"),
        ("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nffff0\r\n", "HTTP/1.1: a bad chunk"),
        // A size that no sum with what is there may hold.
        ("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nx\r\nffffffffffffffff\r\n", "HTTP/1.1: a bad chunk"),
    ] {
        assert_eq!(whole(bytes, false).0, Err(error.to_string()), "{bytes:?}");
    }
    assert!(Http1::default().feed(&[b'x'; MAX_HEAD + 1], false).is_err());
    // An extension of a chunk, and trailers, that never end.
    for (start, part) in [("1;", "x".repeat(1000)), ("0\r\n", "T: 1\r\n".repeat(200))] {
        let mut http = Http1::default();
        let mut fed = http.feed(format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{start}").as_bytes(), false);
        for _ in 0..=MAX_INPUT / part.len() {
            assert_eq!(fed, Ok(None));
            fed = http.feed(part.as_bytes(), false);
            if fed.is_err() {
                break;
            }
        }
        assert_eq!(fed, Err("HTTP/1.1: an answer is too large".to_string()), "{start:?}");
    }
}
