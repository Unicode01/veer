//! Random and damaged input for everything here that reads bytes or text
//! somebody else wrote: clients, upstream servers, proxies and the servers
//! lists come from.

use std::net::{Ipv4Addr, Ipv6Addr};

use veer_plugin::testing::fuzz::{self, Fuzz};

use crate::cache::{Answer, TtlLimits};
use crate::doh::{Http1, Http2, Reply};
use crate::formats::{self, Reader};
use crate::lists;
use crate::rules::{Suffixes, Table};
use crate::tunnel::{Tunnel, Via};
use crate::wire::{self, testing, LocalData};

const LIMITS: TtlLimits = TtlLimits { min_ttl: 60, max_ttl: 3600, negative_max_ttl: 300 };

fn a_query(fuzz: &mut Fuzz) -> Vec<u8> {
    let name = *fuzz.pick(&[&"www.example.com", &"a.b.c.d.e.example", &"4.3.2.1.in-addr.arpa", &"x", &"_dns.resolver.arpa"]);
    let edns = fuzz.one_in(2).then(|| (fuzz.number() as u16, fuzz.one_in(2)));
    testing::query(fuzz.number() as u16, name, *fuzz.pick(&[&wire::TYPE_A, &wire::TYPE_AAAA, &wire::TYPE_PTR, &wire::TYPE_HTTPS]), edns)
}

/// What a server says to its own reply: nothing it writes may be something
/// it could not read itself.
#[track_caller]
fn readable(message: &[u8], question: &[u8]) {
    let response = wire::parse_response(message).unwrap_or_else(|| panic!("not a response: {message:02x?}"));
    assert_eq!(response.end, message.len());
    assert!(wire::same_question(&message[wire::HEADER_LEN..response.question_end], question));
}

#[test]
fn queries() {
    fuzz::run("dns queries", 15_000, |fuzz| {
        let valid = a_query(fuzz);
        let message = if fuzz.one_in(5) { fuzz.bytes(600) } else { fuzz.damaged(&valid) };
        let Ok(query) = wire::parse_query(&message) else { return };
        let asker = query.asker();
        assert!((wire::UDP_PLAIN_SIZE..=wire::UDP_EDNS_SIZE).contains(&asker.udp_limit()));
        assert!(wire::name_text(&message, wire::HEADER_LEN).is_some());
        let _ = wire::reverse_address(query.key.name());
        let _ = Suffixes::of_wire(query.key.name());
        let mut out = Vec::new();
        wire::empty_reply(&mut out, &asker, wire::FLAG_TC, wire::RCODE_SERVFAIL);
        readable(&out, asker.question);
        for how in [wire::BlockResponse::Zero, wire::BlockResponse::Nxdomain] {
            out.clear();
            wire::blocked_reply(&mut out, &asker, query.qtype, how);
            readable(&out, asker.question);
        }
        let (v4, v6) = ([Ipv4Addr::LOCALHOST; 3], [Ipv6Addr::LOCALHOST; 2]);
        for data in [LocalData::A(&v4), LocalData::Aaaa(&v6), LocalData::Ptr(b"\x03nas\x03lan\0"), LocalData::Empty] {
            out.clear();
            wire::local_reply(&mut out, &asker, 60, &data);
            readable(&out, asker.question);
        }
        out.clear();
        wire::upstream_query(&mut out, 7, asker.question, asker.do_bit(), false);
        assert!(wire::parse_query(&out).is_ok_and(|again| again.key.name() == query.key.name()));
    });
}

#[test]
fn answers() {
    fuzz::run("dns answers", 15_000, |fuzz| {
        let query = a_query(fuzz);
        let records: Vec<Vec<u8>> = (0..fuzz.below(4))
            .map(|_| match fuzz.below(6) {
                0 => testing::record(wire::TYPE_A, fuzz.number() as u32, &[10, 0, 0, 1]),
                1 => testing::record(wire::TYPE_AAAA, 300, &[0x20; 16]),
                2 => testing::record(wire::TYPE_CNAME, 300, &[1, b'x', 0xc0, 12]),
                3 => testing::record(wire::TYPE_HTTPS, 300, &[0, 1, 0, 0, 4, 0, 8, 1, 1, 1, 1, 2, 2, 2, 2, 0, 6, 0, 16, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]),
                4 => testing::record(wire::TYPE_TXT, 300, b"\x03abc\x05hello"),
                _ => testing::record(wire::TYPE_MX, 300, &[0, 10, 4, b'm', b'a', b'i', b'l', 0xc0, 12]),
            })
            .collect();
        let valid = testing::response(&query, *fuzz.pick(&[&0, &2, &3]), 0, [&records, &[testing::soa(600, 60)], &records], fuzz.one_in(2));
        let message = if fuzz.one_in(8) { valid } else { fuzz.damaged(&valid) };
        let _ = wire::answer_records(&message);
        let Some(response) = wire::parse_response(&message) else { return };
        assert!(wire::addresses(&message, &response).len() <= wire::MAX_ADDRESSES);
        let answer = Answer::from_response(&message, &response, &LIMITS);
        assert!(answer.ttl() <= LIMITS.max_ttl);
        let _ = answer.addresses();
        // Asked by the client whose question it answers.
        let query = wire::parse_query(&query).unwrap();
        let asker = query.asker();
        if !wire::same_question(&message[wire::HEADER_LEN..response.question_end], asker.question) {
            return;
        }
        let mut out = Vec::new();
        for age in [0, 1, u32::MAX] {
            answer.render(&mut out, &asker, age);
            readable(&out, asker.question);
        }
    });
}

/// The end of a conversation and the answers in it.
type Heard<T> = (Option<String>, Vec<T>);

#[test]
fn http2_servers() {
    // SETTINGS, their acknowledgement, a response on stream 1 in two DATA
    // frames, one on stream 3 with padding, a header block in two frames.
    let frame = |kind: u8, flags: u8, stream: u8, payload: &[u8]| [&[0, (payload.len() >> 8) as u8, payload.len() as u8, kind, flags, 0, 0, 0, stream], payload].concat();
    let valid = [
        frame(4, 0, 0, &[0, 3, 0, 0, 0, 100]),
        frame(4, 1, 0, &[]),
        frame(1, 4, 1, &[0x20, 0x88]),
        frame(0, 0, 1, b"answer "),
        frame(0, 1, 1, b"one"),
        frame(1, 4 | 8, 3, &[2, 0x08, 3, b'2', b'0', b'0', 0, 0]),
        frame(6, 0, 0, &[1; 8]),
        frame(0, 1 | 8, 3, &[3, b'a', b'b', 0, 0, 0]),
        frame(1, 1, 5, &[0x48, 0x82]),
        frame(9, 4, 5, &[0x64, 0x02]),
        frame(3, 0, 7, &[0, 0, 0, 7]),
        frame(7, 0, 0, &[0, 0, 0, 7, 0, 0, 0, 0]),
    ]
    .concat();
    let listen = |parts: &[&[u8]]| -> (Heard<(u32, Reply)>, usize) {
        let mut out = Vec::new();
        let mut http = Http2::new(&mut out);
        for _ in 0..6 {
            http.request("dns.example", "/dns-query?dns=AAAA", &mut out);
        }
        out.clear();
        let mut replies = Vec::new();
        let mut end = None;
        for part in parts {
            if let Err(error) = http.feed(part, &mut out, &mut replies) {
                end = Some(error);
                break;
            }
        }
        replies.sort_by_key(|(stream, _)| *stream);
        ((end, replies), out.len())
    };
    assert_eq!(listen(&[&valid]).0 .1.len(), 6, "every request has its answer");
    fuzz::run("http2 servers", 10_000, |fuzz| {
        let input = if fuzz.one_in(10) { fuzz.bytes(400) } else { fuzz.damaged(&valid) };
        let (whole, said) = listen(&[&input]);
        assert!(whole.1.len() <= 6, "at most one answer to a request");
        assert!(said <= 2 * input.len() + 64, "{said} bytes said to {}", input.len());
        assert_eq!(listen(&fuzz.pieces(&input)).0, whole, "the same however it arrives");
    });
}

#[test]
fn http1_servers() {
    let valid: [&[u8]; 4] = [
        b"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: 10\r\n\r\n0123456789HTTP/1.1 404 No\r\nContent-Length: 0\r\n\r\n",
        b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5;x=y\r\nhello\r\n1\r\n!\r\n0\r\nTrailer: x\r\n\r\n",
        b"HTTP/1.0 200 OK\r\n\r\nuntil the end",
        b"HTTP/1.1 200 OK\r\nConnection: close\r\ncontent-length: 3\r\n\r\nabc",
    ];
    let tokens = ["\r\n", "\r\n\r\n", "Content-Length: ", "Transfer-Encoding: chunked\r\n", "ffffffffffffffff\r\n", "18446744073709551615", "0\r\n\r\n", "-1", ";"];
    let listen = |parts: &[&[u8]]| -> Heard<Reply> {
        let (mut http, mut replies) = (Http1::default(), Vec::new());
        // The end of the connection comes last, on its own.
        for (part, ended) in parts.iter().map(|part| (*part, false)).chain([(&b""[..], true)]) {
            let mut part = part;
            loop {
                match http.feed(part, ended) {
                    Ok(Some(reply)) => replies.push(reply),
                    Ok(None) => break,
                    Err(error) => return (Some(error), replies),
                }
                part = b"";
                assert!(replies.len() <= 100, "answers without end");
            }
        }
        (None, replies)
    };
    fuzz::run("http1 servers", 10_000, |fuzz| {
        let text = String::from_utf8(fuzz.pick(&valid).to_vec()).unwrap();
        let input = if fuzz.one_in(3) { fuzz.damaged(text.as_bytes()) } else { fuzz.damaged_text(&text, &tokens).into_bytes() };
        assert_eq!(listen(&fuzz.pieces(&input)), listen(&[&input]), "the same however it arrives");
    });
}

#[test]
fn proxies() {
    let valid: [(bool, &[u8]); 3] = [
        (false, b"HTTP/1.1 200 Connection established\r\nX: y\r\n\r\n"),
        (true, &[5, 0, 5, 0, 0, 1, 10, 0, 0, 1, 0, 80]),
        (true, &[5, 2, 1, 0, 5, 0, 0, 3, 2, b'h', b'i', 0, 80]),
    ];
    fuzz::run("proxies", 10_000, |fuzz| {
        let (socks, answer) = valid[fuzz.below(valid.len())];
        let answer = fuzz.damaged(answer);
        let via = Via { socks, username: "user".to_string(), password: "secret".to_string() };
        let talk = |parts: &[&[u8]]| {
            let mut out = Vec::new();
            let mut tunnel = Tunnel::start(&via, "dns.example", 853, &mut out);
            for part in parts {
                match tunnel.feed(part, &mut out) {
                    Ok(false) => {}
                    end => return (end, out),
                }
            }
            (Ok(false), out)
        };
        assert_eq!(talk(&fuzz.pieces(&answer)), talk(&[&answer]), "the same however it arrives");
    });
}

fn read(category: &str, parts: &[&[u8]]) -> Result<(Table, Table, u64, &'static str), String> {
    let mut reader = Reader::new(category);
    for part in parts {
        reader.feed(part)?;
    }
    let found = reader.finish()?;
    assert!(found.count() <= formats::MAX_ENTRIES);
    Ok((Table::from_unsorted(found.entries), Table::from_unsorted(found.exceptions), found.skipped, reader.format()))
}

#[test]
fn list_files() {
    let files: Vec<Vec<u8>> = ["v1.srs", "v2.srs", "mixed.srs", "adguard.srs", "many.srs", "plain.mrs", "many.mrs", "geosite.dat"].map(formats::tests::file).to_vec();
    fuzz::run("binary lists", 1_500, |fuzz| {
        let which = fuzz.below(files.len());
        let file = fuzz.damaged(&files[which]);
        let category = if which == files.len() - 1 { "google@cn" } else { "" };
        // Errors name the first thing wrong, which may be another one when
        // the file comes in parts; what is read must not differ.
        let whole = read(category, &[&file]);
        assert_eq!(read(category, &fuzz.pieces(&file)).ok(), whole.clone().ok());
        let _ = Reader::check_start(&file, file.len() as u64);
    });
}

#[test]
fn list_texts() {
    let texts = [
        "# hosts\n0.0.0.0 a.example b.example\n::1 localhost\n||c.example^$important\n@@||d.example^\naddress=/e.example/0.0.0.0\nDOMAIN-SUFFIX,f.example,Proxy\n",
        "payload:\n  - '+.a.example'\n  - \"b.example\" # x\n  - DOMAIN,c.example\n",
        "domain:a.example @ads\nfull:b.example\nregexp:^x$\ninclude:other\nkeyword:y\n",
        r#"{"version":3,"rules":[{"domain":["a.example"],"domain_suffix":[".b.example","c.example"]},{"type":"logical","mode":"and","rules":[{"domain":"x"},{"port":[1,2]}]},{"domain_regex":"\u0061\\.b","invert":true}]}"#,
    ];
    let tokens = ["{", "}", "[", "]", "\"", ":", ",", "\\u", "\\ud800", "||", "^", "@@", "#", "'", "- ", "\n", "payload:", "rules", "domain", "1e999", "true", "invert", "\"domain\":", "address=/", "."];
    fuzz::run("text lists", 10_000, |fuzz| {
        let text = fuzz.pick(&texts).to_string();
        let mut bytes = fuzz.damaged_text(&text, &tokens).into_bytes();
        if fuzz.one_in(4) {
            bytes = fuzz.damaged(&bytes);
        }
        let whole = read("", &[&bytes]);
        assert_eq!(read("", &fuzz.pieces(&bytes)), whole, "{}", String::from_utf8_lossy(&bytes));
    });
}

#[test]
fn list_servers() {
    let urls = ["https://lists.example:8443/a/b.txt?x=1#y", "http://[2001:db8::1]:80/x", "https://example.com"];
    let targets = ["/other", "//cdn.example/x", "?page=2", "../up.txt", "https://elsewhere.example/", "javascript:alert(1)"];
    let tokens = ["://", "//", "/", "?", "#", "@", "[", "]", ":", "%2f", "\\", ".."];
    fuzz::run("list servers", 10_000, |fuzz| {
        let url = fuzz.pick(&urls).to_string();
        let base = fuzz.damaged_text(&url, &tokens);
        let target = fuzz.pick(&targets).to_string();
        let target = fuzz.damaged_text(&target, &tokens);
        let _ = lists::url_host(&base);
        if let Some(next) = lists::resolve_url(&base, &target) {
            assert!(next.len() <= base.len() + target.len() + 4);
        }
        let range = fuzz.damaged_text("bytes 0-1048575/5000000", &["-", "/", "*", "18446744073709551615", "bytes"]);
        if let Some((first, last, total)) = lists::content_range(&range) {
            assert!(first <= last && total.is_none_or(|total| last < total), "{range}");
        }
        let _ = formats::parse_category(&fuzz.damaged_text("google@cn@!ads", &["@", "!", ",", " "]));
    });
}
