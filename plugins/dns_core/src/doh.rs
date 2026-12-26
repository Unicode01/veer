//! DNS over HTTPS (RFC 8484) as bytes: the requests and responses of a GET
//! with `?dns=`, over HTTP/2 (RFC 9113) or HTTP/1.1. Nothing here knows of
//! sockets or TLS; [`crate::secure`] moves the bytes.
//!
//! This is as much of HTTP/2 as a client needs that sends GET requests
//! without bodies and reads small answers. The server is told to keep no
//! header table (`SETTINGS_HEADER_TABLE_SIZE` 0), so its header blocks stand
//! on their own, and all that is read from them is `:status`, which comes
//! first.

use std::collections::HashMap;

/// The largest DNS message, and so the largest body.
const MAX_BODY: usize = 65_535;
const MAX_HEAD: usize = 16 * 1024;
/// What an HTTP/1.1 server may send for one answer: its head, the body and
/// what comes with the chunks of one.
const MAX_INPUT: usize = MAX_HEAD + 4 * MAX_BODY;
const MEDIA_TYPE: &str = "application/dns-message";
const USER_AGENT: &str = "veer-dns";
/// An answer an HTTP cache kept would come with TTLs that have not counted
/// down.
const CACHE_CONTROL: &str = "no-cache";

/// What became of one request.
#[derive(Debug, PartialEq, Eq)]
pub enum Reply {
    Message(Vec<u8>),
    /// The server did not work on it: it may be sent again elsewhere.
    Refused,
    Failed(String),
}

/// `path` with the question in its query string.
pub fn target(path: &str, message: &[u8]) -> String {
    const DIGITS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut target = String::with_capacity(path.len() + 5 + message.len().div_ceil(3) * 4);
    target.push_str(path);
    target.push_str(if path.contains('?') { "&dns=" } else { "?dns=" });
    for chunk in message.chunks(3) {
        let bits = chunk.iter().fold(0u32, |bits, byte| bits << 8 | *byte as u32) << (8 * (3 - chunk.len()));
        for place in 0..=chunk.len() {
            target.push(DIGITS[(bits >> (18 - 6 * place) & 63) as usize] as char);
        }
    }
    target
}

// ---- HTTP/2 ---------------------------------------------------------

const DATA: u8 = 0;
const HEADERS: u8 = 1;
const RST_STREAM: u8 = 3;
const SETTINGS: u8 = 4;
const PUSH_PROMISE: u8 = 5;
const PING: u8 = 6;
const GOAWAY: u8 = 7;
const WINDOW_UPDATE: u8 = 8;
const CONTINUATION: u8 = 9;

const ACK: u8 = 1;
const END_STREAM: u8 = 1;
const END_HEADERS: u8 = 4;
const PADDED: u8 = 8;
const PRIORITY: u8 = 0x20;

const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
/// What a frame may hold unless the receiver allows more; this one does not.
const MAX_FRAME: usize = 16_384;
const REFUSED_STREAM: u32 = 7;
/// Received bytes are given back to the connection's window in portions.
const WINDOW_PORTION: usize = 16_384;
/// Stream numbers are not reused; a connection that used many is replaced.
const LAST_STREAM: u32 = 1 << 30;

fn frame(out: &mut Vec<u8>, kind: u8, flags: u8, stream: u32, payload: &[u8]) {
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes()[1..]);
    out.extend_from_slice(&[kind, flags]);
    out.extend_from_slice(&stream.to_be_bytes());
    out.extend_from_slice(payload);
}

/// An HPACK integer (RFC 7541 §5.1) with `prefix` bits in the first byte,
/// whose other bits are `first`.
fn push_int(out: &mut Vec<u8>, first: u8, prefix: u32, mut value: usize) {
    let full = (1usize << prefix) - 1;
    if value < full {
        out.push(first | value as u8);
        return;
    }
    out.push(first | full as u8);
    value -= full;
    while value >= 128 {
        out.push(value as u8 | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

fn read_int(bytes: &mut &[u8], prefix: u32) -> Option<usize> {
    let full = (1usize << prefix) - 1;
    let (first, mut rest) = bytes.split_first()?;
    let mut value = *first as usize & full;
    if value == full {
        for shift in (0..28).step_by(7) {
            let (byte, after) = rest.split_first()?;
            rest = after;
            value += (*byte as usize & 0x7f) << shift;
            if byte & 0x80 == 0 {
                *bytes = rest;
                return Some(value);
            }
        }
        return None;
    }
    *bytes = rest;
    Some(value)
}

/// A header with a name of the static table, not to be kept by the server.
fn push_header(out: &mut Vec<u8>, name: usize, value: &str) {
    push_int(out, 0, 4, name);
    push_int(out, 0, 7, value.len());
    out.extend_from_slice(value.as_bytes());
}

/// The status a response's header block begins with.
fn status_of(mut block: &[u8]) -> Option<u16> {
    loop {
        let first = *block.first()?;
        if first & 0xe0 == 0x20 {
            // The table size this client asked for, acknowledged.
            read_int(&mut block, 5)?;
            continue;
        }
        if first & 0x80 != 0 {
            let status = [200, 204, 206, 304, 400, 404, 500];
            return status.get(read_int(&mut block, 7)?.checked_sub(8)?).copied();
        }
        let name = read_int(&mut block, if first & 0x40 != 0 { 6 } else { 4 })?;
        if !(8..=14).contains(&name) {
            return None;
        }
        let huffman = *block.first()? & 0x80 != 0;
        let len = read_int(&mut block, 7)?;
        let value = block.get(..len)?;
        return if huffman { huffman_digits(value) } else { std::str::from_utf8(value).ok()?.parse().ok() };
    }
}

/// Three digits in HPACK's Huffman code: 0 to 2 take five bits, the others
/// six.
fn huffman_digits(bytes: &[u8]) -> Option<u16> {
    let bits = bytes.iter().take(4).fold(0u32, |bits, byte| bits << 8 | *byte as u32) << (32 - 8 * bytes.len().min(4) as u32).min(31);
    let (mut at, mut number) = (0, 0);
    for _ in 0..3 {
        let five = bits << at >> 27;
        let digit = if five < 3 {
            at += 5;
            five
        } else {
            let six = bits << at >> 26;
            at += 6;
            six.checked_sub(0x19)? + 3
        };
        if digit > 9 {
            return None;
        }
        number = number * 10 + digit;
    }
    (at as usize <= 8 * bytes.len()).then_some(number as u16)
}

#[derive(Default)]
struct Response {
    status: u16,
    body: Vec<u8>,
}

/// The client's end of one HTTP/2 connection.
pub struct Http2 {
    input: Vec<u8>,
    /// A header block that goes on in the next frame: its stream, whether
    /// the stream ends with it, and what there is of it.
    block: Option<(u32, bool, Vec<u8>)>,
    responses: HashMap<u32, Response>,
    next: u32,
    /// How many requests the server takes at once.
    limit: usize,
    /// Received and not given back to the connection's window yet.
    taken: usize,
    /// The server takes no more requests on this connection.
    closing: bool,
}

impl Http2 {
    /// Also writes what a client begins with.
    pub fn new(out: &mut Vec<u8>) -> Http2 {
        out.extend_from_slice(PREFACE);
        // HEADER_TABLE_SIZE 0, ENABLE_PUSH 0.
        frame(out, SETTINGS, 0, 0, &[0, 1, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0]);
        Http2 { input: Vec::new(), block: None, responses: HashMap::new(), next: 1, limit: 100, taken: 0, closing: false }
    }

    pub fn closing(&self) -> bool {
        self.closing || self.next > LAST_STREAM
    }

    /// How many requests may be under way at once.
    pub fn limit(&self) -> usize {
        self.limit
    }

    /// Writes a request and names its stream.
    pub fn request(&mut self, authority: &str, target: &str, out: &mut Vec<u8>) -> u32 {
        // :method GET and :scheme https are whole entries of the table.
        let mut block = vec![0x82, 0x87];
        push_header(&mut block, 1, authority);
        push_header(&mut block, 4, target);
        push_header(&mut block, 19, MEDIA_TYPE);
        push_header(&mut block, 24, CACHE_CONTROL);
        push_header(&mut block, 58, USER_AGENT);
        let stream = self.next;
        self.next += 2;
        let mut parts = block.chunks(MAX_FRAME).peekable();
        let mut kind = HEADERS;
        while let Some(part) = parts.next() {
            let end = if parts.peek().is_none() { END_HEADERS } else { 0 };
            frame(out, kind, end | if kind == HEADERS { END_STREAM } else { 0 }, stream, part);
            kind = CONTINUATION;
        }
        self.responses.insert(stream, Response::default());
        stream
    }

    /// Takes what the server sent: answers go to `replies`, what has to be
    /// said in return to `out`. An error ends the connection.
    pub fn feed(&mut self, bytes: &[u8], out: &mut Vec<u8>, replies: &mut Vec<(u32, Reply)>) -> Result<(), String> {
        self.input.extend_from_slice(bytes);
        let input = std::mem::take(&mut self.input);
        let mut rest = input.as_slice();
        while rest.len() >= 9 {
            let len = u32::from_be_bytes([0, rest[0], rest[1], rest[2]]) as usize;
            if len > MAX_FRAME {
                return Err("HTTP/2: a frame is too large".to_string());
            }
            let Some(payload) = rest.get(9..9 + len) else { break };
            let stream = u32::from_be_bytes([rest[5], rest[6], rest[7], rest[8]]) & 0x7fff_ffff;
            self.frame(rest[3], rest[4], stream, payload, out, replies)?;
            rest = &rest[9 + len..];
        }
        self.input = rest.to_vec();
        Ok(())
    }

    fn frame(&mut self, kind: u8, flags: u8, stream: u32, payload: &[u8], out: &mut Vec<u8>, replies: &mut Vec<(u32, Reply)>) -> Result<(), String> {
        let broken = |what: &str| Err(format!("HTTP/2: {what}"));
        if self.block.is_some() && kind != CONTINUATION {
            return broken("a header block was interrupted");
        }
        match kind {
            DATA => {
                let Some(body) = unpadded(payload, flags) else { return broken("bad padding") };
                if let Some(response) = self.responses.get_mut(&stream) {
                    if response.body.len() + body.len() > MAX_BODY {
                        return broken("an answer is too large");
                    }
                    response.body.extend_from_slice(body);
                }
                self.taken += payload.len();
                if self.taken >= WINDOW_PORTION {
                    frame(out, WINDOW_UPDATE, 0, 0, &(self.taken as u32).to_be_bytes());
                    self.taken = 0;
                }
                if flags & END_STREAM != 0 {
                    self.finish(stream, replies);
                }
            }
            HEADERS => {
                let Some(mut block) = unpadded(payload, flags) else { return broken("bad padding") };
                if flags & PRIORITY != 0 {
                    let Some(after) = block.get(5..) else { return broken("a short frame") };
                    block = after;
                }
                let end = flags & END_STREAM != 0;
                if flags & END_HEADERS == 0 {
                    self.block = Some((stream, end, block.to_vec()));
                } else {
                    self.headers(stream, end, block, replies);
                }
            }
            CONTINUATION => {
                let Some((of, end, mut block)) = self.block.take().filter(|(of, _, _)| *of == stream) else {
                    return broken("a header block was interrupted");
                };
                block.extend_from_slice(payload);
                if block.len() > 4 * MAX_HEAD {
                    return broken("a header block is too large");
                }
                if flags & END_HEADERS == 0 {
                    self.block = Some((of, end, block));
                } else {
                    self.headers(of, end, &block, replies);
                }
            }
            RST_STREAM => {
                if self.responses.remove(&stream).is_some() {
                    let code = payload.try_into().map(u32::from_be_bytes).unwrap_or(0);
                    replies.push((stream, if code == REFUSED_STREAM { Reply::Refused } else { Reply::Failed(format!("HTTP/2 error {code}")) }));
                }
            }
            SETTINGS if flags & ACK == 0 => {
                for setting in payload.chunks_exact(6) {
                    if setting[..2] == [0, 3] {
                        self.limit = u32::from_be_bytes([setting[2], setting[3], setting[4], setting[5]]) as usize;
                    }
                }
                frame(out, SETTINGS, ACK, 0, &[]);
            }
            PUSH_PROMISE => return broken("a push this client refused"),
            PING if flags & ACK == 0 => frame(out, PING, ACK, 0, payload),
            GOAWAY => {
                let Some(last) = payload.get(..4) else { return broken("a short frame") };
                let last = u32::from_be_bytes([last[0], last[1], last[2], last[3]]) & 0x7fff_ffff;
                self.closing = true;
                let unseen: Vec<u32> = self.responses.keys().copied().filter(|stream| *stream > last).collect();
                for stream in unseen {
                    self.responses.remove(&stream);
                    replies.push((stream, Reply::Refused));
                }
            }
            // Nothing is sent that has a window, and what is unknown is
            // ignored (RFC 9113 §4.1).
            _ => {}
        }
        Ok(())
    }

    fn headers(&mut self, stream: u32, end: bool, block: &[u8], replies: &mut Vec<(u32, Reply)>) {
        let Some(response) = self.responses.get_mut(&stream) else { return };
        // The first block has the status, after any interim responses; a
        // later one has trailers.
        if response.status < 200 {
            response.status = status_of(block).unwrap_or(0);
            if response.status == 0 {
                self.responses.remove(&stream);
                replies.push((stream, Reply::Failed("HTTP/2: a response without a status".to_string())));
                return;
            }
        }
        if end {
            self.finish(stream, replies);
        }
    }

    fn finish(&mut self, stream: u32, replies: &mut Vec<(u32, Reply)>) {
        if let Some(response) = self.responses.remove(&stream) {
            replies.push((stream, reply(response.status, response.body)));
        }
    }
}

fn reply(status: u16, body: Vec<u8>) -> Reply {
    if status == 200 {
        Reply::Message(body)
    } else {
        Reply::Failed(format!("HTTP {status}"))
    }
}

fn unpadded(payload: &[u8], flags: u8) -> Option<&[u8]> {
    if flags & PADDED == 0 {
        return Some(payload);
    }
    let (padding, rest) = payload.split_first()?;
    rest.get(..rest.len().checked_sub(*padding as usize)?)
}

// ---- HTTP/1.1 -------------------------------------------------------

/// The client's end of an HTTP/1.1 connection: one request at a time.
#[derive(Default)]
pub struct Http1 {
    input: Vec<u8>,
    closing: bool,
}

enum Length {
    Bytes(usize),
    Chunked,
    /// Up to the end of the connection.
    Rest,
}

impl Http1 {
    /// The server closes the connection after its last response.
    pub fn closing(&self) -> bool {
        self.closing
    }

    pub fn request(authority: &str, target: &str, out: &mut Vec<u8>) {
        out.extend_from_slice(format!("GET {target} HTTP/1.1\r\nHost: {authority}\r\nAccept: {MEDIA_TYPE}\r\nCache-Control: {CACHE_CONTROL}\r\nUser-Agent: {USER_AGENT}\r\n\r\n").as_bytes());
    }

    /// Takes what the server sent and gives the response once it is whole.
    /// `ended`: the server closed the connection.
    pub fn feed(&mut self, bytes: &[u8], ended: bool) -> Result<Option<Reply>, String> {
        self.input.extend_from_slice(bytes);
        // Extensions of chunks and trailers may go on for as long as the
        // server likes.
        if self.input.len() > MAX_INPUT {
            return Err("HTTP/1.1: an answer is too large".to_string());
        }
        loop {
            let Some(end) = self.input.windows(4).position(|window| window == b"\r\n\r\n") else {
                return if self.input.len() > MAX_HEAD { Err("HTTP/1.1: the head of a response is too large".to_string()) } else { Ok(None) };
            };
            let head = String::from_utf8_lossy(&self.input[..end]).into_owned();
            let mut lines = head.split("\r\n");
            let mut words = lines.next().unwrap_or("").split(' ');
            let version = words.next().unwrap_or("");
            let status: u16 = match words.next().and_then(|word| word.parse().ok()) {
                Some(status) if version.starts_with("HTTP/1.") => status,
                _ => return Err("the server does not speak HTTP".to_string()),
            };
            if (100..200).contains(&status) {
                self.input.drain(..end + 4);
                continue;
            }
            let mut length = Length::Rest;
            let mut closing = version == "HTTP/1.0";
            for line in lines {
                let Some((name, value)) = line.split_once(':') else { continue };
                let value = value.trim().to_ascii_lowercase();
                match name.to_ascii_lowercase().as_str() {
                    "transfer-encoding" if value.ends_with("chunked") => length = Length::Chunked,
                    "content-length" if !matches!(length, Length::Chunked) => {
                        length = Length::Bytes(value.parse().map_err(|_| "HTTP/1.1: a bad Content-Length".to_string())?);
                    }
                    "connection" => closing |= value.contains("close"),
                    _ => {}
                }
            }
            if matches!(status, 204 | 304) {
                length = Length::Bytes(0);
            }
            let body = &self.input[end + 4..];
            let (body, used) = match length {
                Length::Bytes(count) if count > MAX_BODY => return Err("HTTP/1.1: an answer is too large".to_string()),
                Length::Bytes(count) => match body.get(..count) {
                    Some(body) => (body.to_vec(), count),
                    None => return Ok(None),
                },
                Length::Chunked => match chunks(body)? {
                    Some(done) => done,
                    None => return Ok(None),
                },
                Length::Rest if body.len() > MAX_BODY => return Err("HTTP/1.1: an answer is too large".to_string()),
                Length::Rest if !ended => return Ok(None),
                Length::Rest => (body.to_vec(), body.len()),
            };
            self.input.drain(..end + 4 + used);
            self.closing |= closing;
            return Ok(Some(reply(status, body)));
        }
    }
}

/// A chunked body and how many bytes it took, once it is whole.
fn chunks(bytes: &[u8]) -> Result<Option<(Vec<u8>, usize)>, String> {
    let line = |from: usize| bytes[from..].windows(2).position(|window| window == b"\r\n").map(|len| from + len);
    let (mut body, mut at) = (Vec::new(), 0);
    loop {
        let Some(end) = line(at) else { return Ok(None) };
        let size = std::str::from_utf8(&bytes[at..end]).ok().and_then(|text| usize::from_str_radix(text.split(';').next()?.trim(), 16).ok());
        let Some(size) = size.filter(|size| *size <= MAX_BODY - body.len()) else {
            return Err("HTTP/1.1: a bad chunk".to_string());
        };
        at = end + 2;
        if size == 0 {
            // Trailers, up to an empty line.
            loop {
                let Some(end) = line(at) else { return Ok(None) };
                let empty = end == at;
                at = end + 2;
                if empty {
                    return Ok(Some((body, at)));
                }
            }
        }
        let Some(chunk) = bytes.get(at..at + size) else { return Ok(None) };
        body.extend_from_slice(chunk);
        at += size + 2;
        if at > bytes.len() {
            return Ok(None);
        }
    }
}

#[cfg(test)]
#[path = "doh_tests.rs"]
mod tests;
