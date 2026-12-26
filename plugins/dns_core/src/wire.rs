//! DNS wire format: only what a caching forwarder needs. It reads the header
//! and the question of a query, walks the records of a response to find
//! their TTLs, the SOA that bounds a negative answer and the OPT record, and
//! builds the few messages the server writes itself.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::clients::View;

pub const HEADER_LEN: usize = 12;
pub const MAX_NAME_LEN: usize = 255;
pub const MAX_LABEL_LEN: usize = 63;

pub const TYPE_A: u16 = 1;
pub const TYPE_NS: u16 = 2;
pub const TYPE_CNAME: u16 = 5;
pub const TYPE_SOA: u16 = 6;
pub const TYPE_PTR: u16 = 12;
pub const TYPE_MX: u16 = 15;
pub const TYPE_TXT: u16 = 16;
pub const TYPE_AAAA: u16 = 28;
pub const TYPE_SRV: u16 = 33;
pub const TYPE_OPT: u16 = 41;
pub const TYPE_SVCB: u16 = 64;
pub const TYPE_HTTPS: u16 = 65;
pub const TYPE_ANY: u16 = 255;

pub const CLASS_IN: u16 = 1;

pub const RCODE_NOERROR: u8 = 0;
pub const RCODE_FORMERR: u8 = 1;
pub const RCODE_SERVFAIL: u8 = 2;
pub const RCODE_NXDOMAIN: u8 = 3;
pub const RCODE_NOTIMP: u8 = 4;
pub const RCODE_REFUSED: u8 = 5;

pub const FLAG_QR: u16 = 0x8000;
pub const FLAG_OPCODE: u16 = 0x7800;
pub const FLAG_AA: u16 = 0x0400;
pub const FLAG_TC: u16 = 0x0200;
pub const FLAG_RD: u16 = 0x0100;
pub const FLAG_RA: u16 = 0x0080;
pub const FLAG_AD: u16 = 0x0020;
pub const FLAG_CD: u16 = 0x0010;
pub const FLAG_RCODE: u16 = 0x000f;

/// The largest answer a client without EDNS takes over UDP.
pub const UDP_PLAIN_SIZE: usize = 512;
/// The largest UDP answer this server sends or asks for: it fits one
/// packet on any path with the IPv6 minimum MTU.
pub const UDP_EDNS_SIZE: usize = 1232;

const KEY_DO: u8 = 1;
const KEY_CD: u8 = 2;

fn u16_at(msg: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*msg.get(at)?, *msg.get(at + 1)?]))
}

fn u32_at(msg: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(msg.get(at..at + 4)?.try_into().ok()?))
}

/// What a client's query says about EDNS.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Edns {
    pub udp_size: u16,
    pub do_bit: bool,
}

/// What follows the name in a [`Key`].
pub const KEY_TAIL: usize = 5 + View::BYTES;

/// A cache key: the name in lowercase wire form, then type, class, the
/// query bits that change the answer (DO, CD) and the view of the client.
#[derive(Clone)]
pub struct Key {
    len: usize,
    name_len: usize,
    bytes: [u8; MAX_NAME_LEN + KEY_TAIL],
}

impl Key {
    fn finish(&mut self, qtype: u16, qclass: u16, do_bit: bool, cd: bool) {
        let at = self.name_len;
        self.bytes[at..at + 2].copy_from_slice(&qtype.to_be_bytes());
        self.bytes[at + 2..at + 4].copy_from_slice(&qclass.to_be_bytes());
        self.bytes[at + 4] = (if do_bit { KEY_DO } else { 0 }) | (if cd { KEY_CD } else { 0 });
        self.bytes[at + 5..at + KEY_TAIL].fill(0);
        self.len = at + KEY_TAIL;
    }

    /// For whom the answer is; a parsed query is for [`View::default`].
    pub fn set_view(&mut self, view: View) {
        self.bytes[self.len - View::BYTES..self.len].copy_from_slice(&view.to_bytes());
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }

    /// The name in lowercase wire form.
    pub fn name(&self) -> &[u8] {
        &self.bytes[..self.name_len]
    }
}

/// Who an answer is for: the parts of a query its answer repeats.
#[derive(Clone, Copy)]
pub struct Asker<'a> {
    pub id: u16,
    pub flags: u16,
    pub edns: Option<Edns>,
    /// The question section exactly as the client sent it.
    pub question: &'a [u8],
}

impl Asker<'_> {
    pub fn do_bit(&self) -> bool {
        self.edns.is_some_and(|edns| edns.do_bit)
    }

    /// The largest answer this client takes over UDP.
    pub fn udp_limit(&self) -> usize {
        match self.edns {
            Some(edns) => (edns.udp_size as usize).clamp(UDP_PLAIN_SIZE, UDP_EDNS_SIZE),
            None => UDP_PLAIN_SIZE,
        }
    }
}

/// A standard query with one question.
pub struct Query<'a> {
    pub id: u16,
    pub flags: u16,
    pub question: &'a [u8],
    pub key: Key,
    pub qtype: u16,
    pub qclass: u16,
    pub edns: Option<Edns>,
}

impl<'a> Query<'a> {
    pub fn asker(&self) -> Asker<'a> {
        Asker { id: self.id, flags: self.flags, edns: self.edns, question: self.question }
    }
}

/// Why a message is not a query this server answers.
#[derive(Debug, PartialEq, Eq)]
pub enum Rejected {
    /// Not worth an answer: too short, or not a query at all.
    Drop,
    /// Answer with this rcode and no question.
    Reply { id: u16, flags: u16, rcode: u8 },
}

struct Record {
    rtype: u16,
    class: u16,
    ttl_at: usize,
    rdata: usize,
    rdlen: usize,
    end: usize,
}

/// The offset after the name at `pos`. A compression pointer ends the name
/// and must point backwards, so a name can never loop.
fn skip_name(msg: &[u8], mut pos: usize) -> Option<usize> {
    let start = pos;
    loop {
        let len = *msg.get(pos)? as usize;
        match len & 0xc0 {
            0x00 => {
                if len == 0 {
                    return Some(pos + 1);
                }
                pos += 1 + len;
                if pos - start > MAX_NAME_LEN {
                    return None;
                }
            }
            0xc0 => {
                let target = ((len & 0x3f) << 8) | *msg.get(pos + 1)? as usize;
                return (target < pos).then_some(pos + 2);
            }
            _ => return None,
        }
    }
}

fn read_record(msg: &[u8], pos: usize) -> Option<Record> {
    let fixed = skip_name(msg, pos)?;
    let rdlen = u16_at(msg, fixed + 8)? as usize;
    let rdata = fixed + 10;
    let end = rdata + rdlen;
    if end > msg.len() {
        return None;
    }
    Some(Record { rtype: u16_at(msg, fixed)?, class: u16_at(msg, fixed + 2)?, ttl_at: fixed + 4, rdata, rdlen, end })
}

/// Reads the uncompressed name at `start` into `out` in lowercase and
/// returns its length and the offset after it.
fn read_question_name(msg: &[u8], start: usize, out: &mut [u8]) -> Option<(usize, usize)> {
    let mut pos = start;
    let mut len = 0;
    loop {
        let label = *msg.get(pos)? as usize;
        // The label, its length byte and, unless this is the root, the root after it.
        if label > MAX_LABEL_LEN || len + 1 + label + (label != 0) as usize > MAX_NAME_LEN {
            return None;
        }
        out[len] = label as u8;
        len += 1;
        pos += 1;
        if label == 0 {
            return Some((len, pos));
        }
        for byte in msg.get(pos..pos + label)? {
            out[len] = byte.to_ascii_lowercase();
            len += 1;
        }
        pos += label;
    }
}

/// Parses a client's query.
pub fn parse_query(msg: &[u8]) -> Result<Query<'_>, Rejected> {
    if msg.len() < HEADER_LEN {
        return Err(Rejected::Drop);
    }
    let id = u16::from_be_bytes([msg[0], msg[1]]);
    let flags = u16::from_be_bytes([msg[2], msg[3]]);
    if flags & FLAG_QR != 0 {
        return Err(Rejected::Drop);
    }
    let reject = |rcode| Rejected::Reply { id, flags, rcode };
    if flags & FLAG_OPCODE != 0 {
        return Err(reject(RCODE_NOTIMP));
    }
    let counts = [4, 6, 8, 10].map(|at| u16::from_be_bytes([msg[at], msg[at + 1]]));
    if counts[0] != 1 || counts[1] != 0 || counts[2] != 0 {
        return Err(reject(RCODE_FORMERR));
    }
    let mut key = Key { len: 0, name_len: 0, bytes: [0; MAX_NAME_LEN + KEY_TAIL] };
    let (name_len, after_name) = read_question_name(msg, HEADER_LEN, &mut key.bytes).ok_or_else(|| reject(RCODE_FORMERR))?;
    let question_end = after_name + 4;
    let (Some(qtype), Some(qclass)) = (u16_at(msg, after_name), u16_at(msg, after_name + 2)) else {
        return Err(reject(RCODE_FORMERR));
    };
    let mut edns = None;
    let mut pos = question_end;
    for _ in 0..counts[3] {
        let record = read_record(msg, pos).ok_or_else(|| reject(RCODE_FORMERR))?;
        if record.rtype == TYPE_OPT {
            if msg[pos] != 0 || edns.is_some() {
                return Err(reject(RCODE_FORMERR));
            }
            edns = Some(Edns { udp_size: record.class, do_bit: msg[record.ttl_at + 2] & 0x80 != 0 });
        }
        pos = record.end;
    }
    key.name_len = name_len;
    key.finish(qtype, qclass, edns.is_some_and(|edns| edns.do_bit), flags & FLAG_CD != 0);
    Ok(Query { id, flags, question: &msg[HEADER_LEN..question_end], key, qtype, qclass, edns })
}

/// What the server needs to know about an upstream's response.
#[derive(Debug)]
pub struct Response {
    pub id: u16,
    pub flags: u16,
    pub answers: u16,
    pub question_end: usize,
    /// The end of the last record; anything after it is dropped.
    pub end: usize,
    /// Where each record's TTL is, the OPT record left out.
    pub ttl_offsets: Vec<u16>,
    /// The smallest TTL of those records; `u32::MAX` without any.
    pub min_ttl: u32,
    /// `min(TTL, MINIMUM)` of the SOA in the authority section: how long a
    /// negative answer may be kept (RFC 2308).
    pub negative_ttl: Option<u32>,
    /// The byte range of the OPT record.
    pub opt: Option<(usize, usize)>,
}

impl Response {
    pub fn rcode(&self) -> u8 {
        (self.flags & FLAG_RCODE) as u8
    }
}

/// Parses a response with one question. `None` for anything else.
pub fn parse_response(msg: &[u8]) -> Option<Response> {
    if msg.len() < HEADER_LEN || msg.len() > u16::MAX as usize {
        return None;
    }
    let id = u16_at(msg, 0)?;
    let flags = u16_at(msg, 2)?;
    if flags & FLAG_QR == 0 || flags & FLAG_OPCODE != 0 || u16_at(msg, 4)? != 1 {
        return None;
    }
    let (answers, authorities, additionals) = (u16_at(msg, 6)?, u16_at(msg, 8)?, u16_at(msg, 10)?);
    let mut scratch = [0u8; MAX_NAME_LEN + 5];
    let (_, after_name) = read_question_name(msg, HEADER_LEN, &mut scratch)?;
    let question_end = after_name + 4;
    if question_end > msg.len() {
        return None;
    }
    let mut response =
        Response { id, flags, answers, question_end, end: question_end, ttl_offsets: Vec::new(), min_ttl: u32::MAX, negative_ttl: None, opt: None };
    let authority = answers as usize..answers as usize + authorities as usize;
    let total = authority.end + additionals as usize;
    let mut pos = question_end;
    for index in 0..total {
        let record = read_record(msg, pos)?;
        if record.rtype == TYPE_OPT {
            // One at most, and only here (RFC 6891 §6.1.1): whoever cuts it
            // off counts one additional record less.
            if response.opt.is_some() || index < authority.end {
                return None;
            }
            response.opt = Some((pos, record.end));
        } else {
            // RFC 2181 §8: a TTL with the top bit set counts as zero.
            let ttl = u32_at(msg, record.ttl_at).filter(|ttl| *ttl <= i32::MAX as u32).unwrap_or(0);
            response.ttl_offsets.push(record.ttl_at as u16);
            response.min_ttl = response.min_ttl.min(ttl);
            if record.rtype == TYPE_SOA && authority.contains(&index) && response.negative_ttl.is_none() && record.rdlen >= 22 {
                response.negative_ttl = Some(ttl.min(u32_at(msg, record.rdata + record.rdlen - 4)?));
            }
        }
        pos = record.end;
    }
    response.end = pos;
    Some(response)
}

/// The most addresses taken from one answer, far more than a name has. An
/// answer has room for 16,000: each is compared with those before it, and a
/// few such answers would fill the tables of the VPN exits.
pub const MAX_ADDRESSES: usize = 128;

/// The addresses a client may connect to because of this answer: those of
/// its A and AAAA records, the hints in its SVCB and HTTPS records, and the
/// addresses sent along with those. The first [`MAX_ADDRESSES`] of them.
pub fn addresses(msg: &[u8], response: &Response) -> Vec<IpAddr> {
    let mut found = Vec::new();
    let mut add = |bytes: &[u8]| {
        if found.len() == MAX_ADDRESSES {
            return;
        }
        let address = match bytes.len() {
            4 => <[u8; 4]>::try_from(bytes).ok().map(IpAddr::from),
            16 => <[u8; 16]>::try_from(bytes).ok().map(IpAddr::from),
            _ => None,
        };
        if let Some(address) = address.filter(|address| !found.contains(address)) {
            found.push(address);
        }
    };
    let (answers, authorities) = (response.answers as usize, u16_at(msg, 8).unwrap_or(0) as usize);
    let total = answers + authorities + u16_at(msg, 10).unwrap_or(0) as usize;
    let mut services = false;
    let mut pos = response.question_end;
    for index in 0..total {
        let Some(record) = read_record(msg, pos) else { break };
        pos = record.end;
        // Elsewhere addresses belong to name servers.
        let wanted = index < answers || (services && index >= answers + authorities);
        if !wanted || record.class != CLASS_IN {
            continue;
        }
        let data = &msg[record.rdata..record.end];
        match (record.rtype, data.len()) {
            (TYPE_A, 4) | (TYPE_AAAA, 16) => add(data),
            (TYPE_SVCB | TYPE_HTTPS, _) if index < answers => {
                services = true;
                service_hints(data, &mut add);
            }
            _ => {}
        }
    }
    found
}

/// The ipv4hint and ipv6hint addresses of SVCB data (RFC 9460 §7.3).
fn service_hints(data: &[u8], add: &mut impl FnMut(&[u8])) {
    const IPV4HINT: u16 = 4;
    const IPV6HINT: u16 = 6;
    // The target name after the priority is never compressed.
    let Some(mut pos) = skip_name(data, 2) else { return };
    while let (Some(key), Some(len)) = (u16_at(data, pos), u16_at(data, pos + 2)) {
        let Some(value) = data.get(pos + 4..pos + 4 + len as usize) else { return };
        match key {
            IPV4HINT => value.chunks_exact(4).for_each(&mut *add),
            IPV6HINT => value.chunks_exact(16).for_each(&mut *add),
            _ => {}
        }
        pos += 4 + len as usize;
    }
}

/// Two question sections ask the same thing: names equal without regard
/// to case, type and class equal.
pub fn same_question(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() || a.len() < 5 {
        return false;
    }
    let name = a.len() - 4;
    a[..name].eq_ignore_ascii_case(&b[..name]) && a[name..] == b[name..]
}

pub fn response_flags(asker: &Asker, extra: u16, rcode: u8) -> u16 {
    FLAG_QR | FLAG_RA | (asker.flags & (FLAG_RD | FLAG_CD)) | extra | (rcode as u16 & FLAG_RCODE)
}

fn push_header(out: &mut Vec<u8>, id: u16, flags: u16, counts: [u16; 4]) {
    out.clear();
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&flags.to_be_bytes());
    for count in counts {
        out.extend_from_slice(&count.to_be_bytes());
    }
}

/// Appends an OPT record. The caller counts it in ARCOUNT.
pub fn push_opt(out: &mut Vec<u8>, do_bit: bool) {
    out.push(0);
    out.extend_from_slice(&TYPE_OPT.to_be_bytes());
    out.extend_from_slice(&(UDP_EDNS_SIZE as u16).to_be_bytes());
    out.extend_from_slice(&[0, 0, if do_bit { 0x80 } else { 0 }, 0, 0, 0]);
}

/// An answer without records: an error, an empty NOERROR, or with
/// `FLAG_TC` in `extra` the request to ask again over TCP.
pub fn empty_reply(out: &mut Vec<u8>, asker: &Asker, extra: u16, rcode: u8) {
    push_header(out, asker.id, response_flags(asker, extra, rcode), [1, 0, 0, asker.edns.is_some() as u16]);
    out.extend_from_slice(asker.question);
    if asker.edns.is_some() {
        push_opt(out, asker.do_bit());
    }
}

/// An answer to a message whose question could not be read.
pub fn header_only_reply(out: &mut Vec<u8>, id: u16, flags: u16, rcode: u8) {
    push_header(out, id, FLAG_QR | (flags & (FLAG_OPCODE | FLAG_RD)) | rcode as u16, [0; 4]);
}

/// What a local name answers with.
pub enum LocalData<'a> {
    A(&'a [Ipv4Addr]),
    Aaaa(&'a [Ipv6Addr]),
    /// A name in wire form.
    Ptr(&'a [u8]),
    /// The name exists; it has nothing of the type asked for.
    Empty,
}

/// An authoritative answer from the local table. Every record's owner is a
/// pointer to the question's name.
pub fn local_reply(out: &mut Vec<u8>, asker: &Asker, ttl: u32, data: &LocalData) {
    let count = match data {
        LocalData::A(addresses) => addresses.len(),
        LocalData::Aaaa(addresses) => addresses.len(),
        LocalData::Ptr(_) => 1,
        LocalData::Empty => 0,
    };
    push_header(out, asker.id, response_flags(asker, FLAG_AA, RCODE_NOERROR), [1, count as u16, 0, asker.edns.is_some() as u16]);
    out.extend_from_slice(asker.question);
    let record = |out: &mut Vec<u8>, rtype: u16, rdata: &[u8]| {
        out.extend_from_slice(&[0xc0, HEADER_LEN as u8]);
        out.extend_from_slice(&rtype.to_be_bytes());
        out.extend_from_slice(&CLASS_IN.to_be_bytes());
        out.extend_from_slice(&ttl.to_be_bytes());
        out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        out.extend_from_slice(rdata);
    };
    match data {
        LocalData::A(addresses) => addresses.iter().for_each(|address| record(out, TYPE_A, &address.octets())),
        LocalData::Aaaa(addresses) => addresses.iter().for_each(|address| record(out, TYPE_AAAA, &address.octets())),
        LocalData::Ptr(name) => record(out, TYPE_PTR, name),
        LocalData::Empty => {}
    }
    if asker.edns.is_some() {
        push_opt(out, asker.do_bit());
    }
}

/// How a blocked name is answered (`settings.block_response`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlockResponse {
    /// `0.0.0.0` for A, `::` for AAAA, an empty answer for other types.
    Zero,
    Nxdomain,
}

impl BlockResponse {
    pub fn as_str(self) -> &'static str {
        match self {
            BlockResponse::Zero => "zero",
            BlockResponse::Nxdomain => "nxdomain",
        }
    }
}

/// The TTL of a blocked answer and the MINIMUM of its SOA.
pub const BLOCK_TTL: u32 = 60;

/// The answer to a blocked name. An empty answer and an NXDOMAIN carry an
/// SOA for the name in the authority section, so a client may keep the
/// negative answer (RFC 2308) for `BLOCK_TTL`.
pub fn blocked_reply(out: &mut Vec<u8>, asker: &Asker, qtype: u16, response: BlockResponse) {
    let address: Option<&[u8]> = match (response, qtype) {
        (BlockResponse::Zero, TYPE_A) => Some(&[0; 4]),
        (BlockResponse::Zero, TYPE_AAAA) => Some(&[0; 16]),
        _ => None,
    };
    let rcode = if response == BlockResponse::Nxdomain { RCODE_NXDOMAIN } else { RCODE_NOERROR };
    let counts = [1, address.is_some() as u16, address.is_none() as u16, asker.edns.is_some() as u16];
    push_header(out, asker.id, response_flags(asker, FLAG_AA, rcode), counts);
    out.extend_from_slice(asker.question);
    // The owner of the record is the question's name.
    out.extend_from_slice(&[0xc0, HEADER_LEN as u8]);
    match address {
        Some(rdata) => {
            out.extend_from_slice(&qtype.to_be_bytes());
            out.extend_from_slice(&CLASS_IN.to_be_bytes());
            out.extend_from_slice(&BLOCK_TTL.to_be_bytes());
            out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
            out.extend_from_slice(rdata);
        }
        None => {
            out.extend_from_slice(&TYPE_SOA.to_be_bytes());
            out.extend_from_slice(&CLASS_IN.to_be_bytes());
            out.extend_from_slice(&BLOCK_TTL.to_be_bytes());
            // MNAME and RNAME the root, then serial, refresh, retry,
            // expire and MINIMUM.
            out.extend_from_slice(&22u16.to_be_bytes());
            out.extend_from_slice(&[0, 0]);
            for value in [1u32, 3600, 600, 86400, BLOCK_TTL] {
                out.extend_from_slice(&value.to_be_bytes());
            }
        }
    }
    if asker.edns.is_some() {
        push_opt(out, asker.do_bit());
    }
}

/// The query this server sends upstream: the client's question under an ID
/// of its own, recursion wanted, with an OPT record of its own.
pub fn upstream_query(out: &mut Vec<u8>, id: u16, question: &[u8], do_bit: bool, cd: bool) {
    push_header(out, id, FLAG_RD | if cd { FLAG_CD } else { 0 }, [1, 0, 0, 1]);
    out.extend_from_slice(question);
    push_opt(out, do_bit);
}

/// A name in lowercase wire form from text such as `nas.lan` or `nas.lan.`.
pub fn name_from_text(text: &str) -> Option<Vec<u8>> {
    let text = text.strip_suffix('.').unwrap_or(text);
    let mut name = Vec::with_capacity(text.len() + 2);
    if !text.is_empty() {
        for label in text.split('.') {
            let valid = !label.is_empty() && label.len() <= MAX_LABEL_LEN && label.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_');
            if !valid {
                return None;
            }
            name.push(label.len() as u8);
            name.extend(label.bytes().map(|byte| byte.to_ascii_lowercase()));
        }
    }
    name.push(0);
    (name.len() <= MAX_NAME_LEN).then_some(name)
}

fn push_label_text(out: &mut String, label: &[u8]) {
    for &byte in label {
        match byte {
            b'.' | b'\\' => {
                out.push('\\');
                out.push(byte as char);
            }
            0x21..=0x7e => out.push(byte as char),
            _ => out.push_str(&format!("\\{byte:03}")),
        }
    }
}

/// The text form of the name at `pos`, following compression pointers.
/// The root is `.`.
pub fn name_text(msg: &[u8], mut pos: usize) -> Option<String> {
    let mut out = String::new();
    let (mut jumps, mut total) = (0, 0);
    loop {
        let len = *msg.get(pos)? as usize;
        match len & 0xc0 {
            0x00 => {
                if len == 0 {
                    break;
                }
                total += len + 1;
                if total > MAX_NAME_LEN {
                    return None;
                }
                if !out.is_empty() {
                    out.push('.');
                }
                push_label_text(&mut out, msg.get(pos + 1..pos + 1 + len)?);
                pos += 1 + len;
            }
            0xc0 => {
                let target = ((len & 0x3f) << 8) | *msg.get(pos + 1)? as usize;
                jumps += 1;
                if target >= pos || jumps > 64 {
                    return None;
                }
                pos = target;
            }
            _ => return None,
        }
    }
    if out.is_empty() {
        out.push('.');
    }
    Some(out)
}

/// The address a reverse-lookup name (`4.3.2.1.in-addr.arpa`, the nibble
/// form under `ip6.arpa`) asks about. `name` is in lowercase wire form.
pub fn reverse_address(name: &[u8]) -> Option<IpAddr> {
    let mut labels = Vec::with_capacity(34);
    let mut pos = 0;
    while let Some(&len) = name.get(pos) {
        if len == 0 {
            break;
        }
        labels.push(name.get(pos + 1..pos + 1 + len as usize)?);
        pos += 1 + len as usize;
    }
    match labels.as_slice() {
        [d, c, b, a, b"in-addr", b"arpa"] => {
            let mut octets = [0u8; 4];
            for (octet, label) in octets.iter_mut().zip([a, b, c, d]) {
                let text = std::str::from_utf8(label).ok()?;
                if text.len() > 3 || (text.len() > 1 && text.starts_with('0')) {
                    return None;
                }
                *octet = text.parse().ok()?;
            }
            Some(IpAddr::V4(Ipv4Addr::from(octets)))
        }
        [nibbles @ .., b"ip6", b"arpa"] if nibbles.len() == 32 => {
            let mut octets = [0u8; 16];
            for (index, label) in nibbles.iter().rev().enumerate() {
                let [digit] = label else { return None };
                let value = (*digit as char).to_digit(16)? as u8;
                octets[index / 2] |= if index % 2 == 0 { value << 4 } else { value };
            }
            Some(IpAddr::V6(Ipv6Addr::from(octets)))
        }
        _ => None,
    }
}

const TYPE_NAMES: [(u16, &str); 12] = [
    (TYPE_A, "A"),
    (TYPE_NS, "NS"),
    (TYPE_CNAME, "CNAME"),
    (TYPE_SOA, "SOA"),
    (TYPE_PTR, "PTR"),
    (TYPE_MX, "MX"),
    (TYPE_TXT, "TXT"),
    (TYPE_AAAA, "AAAA"),
    (TYPE_SRV, "SRV"),
    (TYPE_SVCB, "SVCB"),
    (TYPE_HTTPS, "HTTPS"),
    (TYPE_ANY, "ANY"),
];

/// A record type from `A`, `aaaa`, `TYPE65` or `65`.
pub fn type_from_text(text: &str) -> Option<u16> {
    let upper = text.trim().to_ascii_uppercase();
    if let Some((code, _)) = TYPE_NAMES.iter().find(|(_, name)| *name == upper) {
        return Some(*code);
    }
    upper.strip_prefix("TYPE").unwrap_or(&upper).parse().ok().filter(|code| *code != 0 && *code != TYPE_OPT)
}

pub fn type_text(rtype: u16) -> String {
    match TYPE_NAMES.iter().find(|(code, _)| *code == rtype) {
        Some((_, name)) => (*name).to_string(),
        None => format!("TYPE{rtype}"),
    }
}

pub fn rcode_text(rcode: u8) -> String {
    match rcode {
        RCODE_NOERROR => "NOERROR".to_string(),
        RCODE_FORMERR => "FORMERR".to_string(),
        RCODE_SERVFAIL => "SERVFAIL".to_string(),
        RCODE_NXDOMAIN => "NXDOMAIN".to_string(),
        RCODE_NOTIMP => "NOTIMP".to_string(),
        RCODE_REFUSED => "REFUSED".to_string(),
        other => format!("RCODE{other}"),
    }
}

/// One record of an answer, for people to read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnswerRecord {
    pub rtype: u16,
    pub ttl: u32,
    pub data: String,
}

/// The answer section of a response in text form.
pub fn answer_records(msg: &[u8]) -> Vec<AnswerRecord> {
    let mut records = Vec::new();
    let Some(response) = parse_response(msg) else {
        return records;
    };
    let mut pos = response.question_end;
    for _ in 0..response.answers {
        let Some(record) = read_record(msg, pos) else {
            break;
        };
        let rdata = &msg[record.rdata..record.end];
        let data = match record.rtype {
            TYPE_A if rdata.len() == 4 => Some(Ipv4Addr::new(rdata[0], rdata[1], rdata[2], rdata[3]).to_string()),
            TYPE_AAAA if rdata.len() == 16 => <[u8; 16]>::try_from(rdata).ok().map(|octets| Ipv6Addr::from(octets).to_string()),
            TYPE_CNAME | TYPE_NS | TYPE_PTR => name_text(msg, record.rdata),
            TYPE_MX if rdata.len() > 2 => name_text(msg, record.rdata + 2).map(|name| format!("{} {name}", u16::from_be_bytes([rdata[0], rdata[1]]))),
            TYPE_TXT => {
                let mut text = String::new();
                let mut at = 0;
                while let Some(&len) = rdata.get(at) {
                    let Some(chunk) = rdata.get(at + 1..at + 1 + len as usize) else { break };
                    text.push_str(&String::from_utf8_lossy(chunk));
                    at += 1 + len as usize;
                }
                Some(text)
            }
            _ => None,
        };
        records.push(AnswerRecord {
            rtype: record.rtype,
            ttl: u32_at(msg, record.ttl_at).unwrap_or(0),
            data: data.unwrap_or_else(|| format!("({} bytes)", record.rdlen)),
        });
        pos = record.end;
    }
    records
}

#[cfg(test)]
pub(crate) mod testing {
    //! Builders for the messages tests feed the server.
    use super::*;

    pub fn question(name: &str, qtype: u16) -> Vec<u8> {
        let mut out = Vec::new();
        for label in name.trim_end_matches('.').split('.').filter(|label| !label.is_empty()) {
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
        out.push(0);
        out.extend_from_slice(&qtype.to_be_bytes());
        out.extend_from_slice(&CLASS_IN.to_be_bytes());
        out
    }

    /// A client's query. `edns` is the UDP size and the DO bit.
    pub fn query(id: u16, name: &str, qtype: u16, edns: Option<(u16, bool)>) -> Vec<u8> {
        let mut out = Vec::new();
        push_header(&mut out, id, FLAG_RD, [1, 0, 0, edns.is_some() as u16]);
        out.extend_from_slice(&question(name, qtype));
        if let Some((size, do_bit)) = edns {
            out.push(0);
            out.extend_from_slice(&TYPE_OPT.to_be_bytes());
            out.extend_from_slice(&size.to_be_bytes());
            out.extend_from_slice(&[0, 0, if do_bit { 0x80 } else { 0 }, 0, 0, 0]);
        }
        out
    }

    /// One record whose owner is the question's name.
    pub fn record(rtype: u16, ttl: u32, rdata: &[u8]) -> Vec<u8> {
        let mut out = vec![0xc0, HEADER_LEN as u8];
        out.extend_from_slice(&rtype.to_be_bytes());
        out.extend_from_slice(&CLASS_IN.to_be_bytes());
        out.extend_from_slice(&ttl.to_be_bytes());
        out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        out.extend_from_slice(rdata);
        out
    }

    /// An SOA for the question's name with this TTL and MINIMUM.
    pub fn soa(ttl: u32, minimum: u32) -> Vec<u8> {
        let mut rdata = vec![2, b'n', b's', 0, 0];
        for value in [1u32, 3600, 600, 86400, minimum] {
            rdata.extend_from_slice(&value.to_be_bytes());
        }
        record(TYPE_SOA, ttl, &rdata)
    }

    /// A response to `query` (any message starting with a header and one
    /// question). `sections` are the answer, authority and additional
    /// records; an OPT record is added last when `opt` is set.
    pub fn response(query: &[u8], rcode: u8, extra_flags: u16, sections: [&[Vec<u8>]; 3], opt: bool) -> Vec<u8> {
        let parsed = parse_query(query).unwrap_or_else(|err| panic!("test query does not parse: {err:?}"));
        let mut out = Vec::new();
        let counts = [1, sections[0].len() as u16, sections[1].len() as u16, sections[2].len() as u16 + opt as u16];
        push_header(&mut out, parsed.id, FLAG_QR | FLAG_RD | FLAG_RA | extra_flags | rcode as u16, counts);
        out.extend_from_slice(parsed.question);
        for section in sections {
            for record in section {
                out.extend_from_slice(record);
            }
        }
        if opt {
            push_opt(&mut out, false);
        }
        out
    }

    pub fn a_response(query: &[u8], ttl: u32, addresses: &[[u8; 4]]) -> Vec<u8> {
        let answers: Vec<Vec<u8>> = addresses.iter().map(|address| record(TYPE_A, ttl, address)).collect();
        response(query, RCODE_NOERROR, 0, [&answers, &[], &[]], true)
    }
}

#[cfg(test)]
mod tests {
    use super::testing::*;
    use super::*;

    #[test]
    fn a_query_is_read_with_its_key_in_lowercase() {
        let msg = query(0x1234, "WwW.Example.COM", TYPE_AAAA, Some((4096, true)));
        let parsed = parse_query(&msg).unwrap();
        assert_eq!(parsed.id, 0x1234);
        assert_eq!(parsed.qtype, TYPE_AAAA);
        assert_eq!(parsed.qclass, CLASS_IN);
        assert_eq!(parsed.edns, Some(Edns { udp_size: 4096, do_bit: true }));
        assert_eq!(parsed.key.name(), name_from_text("www.example.com").unwrap().as_slice());
        assert_eq!(parsed.question, &question("WwW.Example.COM", TYPE_AAAA)[..]);
        let plain = query(1, "www.example.com", TYPE_AAAA, None);
        let other = parse_query(&plain).unwrap();
        assert_eq!(other.edns, None);
        assert_ne!(other.key.as_bytes(), parsed.key.as_bytes(), "the DO bit is part of the key");
        assert_eq!(other.key.name(), parsed.key.name());
        assert_eq!(parsed.asker().udp_limit(), UDP_EDNS_SIZE);
        assert_eq!(other.asker().udp_limit(), UDP_PLAIN_SIZE);
    }

    #[test]
    fn messages_that_are_not_plain_queries_are_rejected() {
        assert_eq!(parse_query(&[0; 11]).err(), Some(Rejected::Drop));
        let mut response = query(7, "a.example", TYPE_A, None);
        response[2] |= 0x80;
        assert_eq!(parse_query(&response).err(), Some(Rejected::Drop));
        let mut update = query(7, "a.example", TYPE_A, None);
        update[2] |= 0x28;
        assert!(matches!(parse_query(&update), Err(Rejected::Reply { id: 7, rcode: RCODE_NOTIMP, .. })));
        let mut two = query(7, "a.example", TYPE_A, None);
        two[5] = 2;
        assert!(matches!(parse_query(&two), Err(Rejected::Reply { rcode: RCODE_FORMERR, .. })));
        // A compression pointer where the question's name should be.
        let mut pointer = query(7, "a.example", TYPE_A, None);
        pointer[12] = 0xc0;
        assert!(matches!(parse_query(&pointer), Err(Rejected::Reply { rcode: RCODE_FORMERR, .. })));
        // The question runs off the end.
        let cut = query(7, "a.example", TYPE_A, None);
        assert!(matches!(parse_query(&cut[..cut.len() - 3]), Err(Rejected::Reply { rcode: RCODE_FORMERR, .. })));
        // A name longer than 255 bytes.
        let long = query(7, &vec!["a".repeat(63); 5].join("."), TYPE_A, None);
        assert!(matches!(parse_query(&long), Err(Rejected::Reply { rcode: RCODE_FORMERR, .. })));
        // An additional record that claims more data than the message has.
        let mut short = query(7, "a.example", TYPE_A, Some((1232, false)));
        let end = short.len();
        short[end - 1] = 9;
        assert!(matches!(parse_query(&short), Err(Rejected::Reply { rcode: RCODE_FORMERR, .. })));
    }

    #[test]
    fn a_response_gives_its_ttls_its_negative_ttl_and_its_opt_record() {
        let q = query(9, "example.com", TYPE_A, Some((1232, false)));
        let msg = a_response(&q, 300, &[[192, 0, 2, 1], [192, 0, 2, 2]]);
        let parsed = parse_response(&msg).unwrap();
        assert_eq!((parsed.id, parsed.answers, parsed.rcode()), (9, 2, RCODE_NOERROR));
        assert_eq!(parsed.ttl_offsets.len(), 2);
        assert_eq!(parsed.min_ttl, 300);
        assert_eq!(parsed.negative_ttl, None);
        let (opt_start, opt_end) = parsed.opt.unwrap();
        assert_eq!((opt_end, opt_end - opt_start), (msg.len(), 11));
        assert_eq!(parsed.end, msg.len());
        for offset in &parsed.ttl_offsets {
            assert_eq!(u32_at(&msg, *offset as usize), Some(300));
        }

        let negative = response(&q, RCODE_NXDOMAIN, 0, [&[], &[soa(900, 60)], &[]], false);
        let parsed = parse_response(&negative).unwrap();
        assert_eq!(parsed.rcode(), RCODE_NXDOMAIN);
        assert_eq!(parsed.negative_ttl, Some(60));
        assert_eq!(parsed.min_ttl, 900);
        assert_eq!(parsed.opt, None);

        // An SOA in the answer section is an answer, not a negative TTL.
        let soa_answer = response(&q, RCODE_NOERROR, 0, [&[soa(900, 60)], &[], &[]], false);
        assert_eq!(parse_response(&soa_answer).unwrap().negative_ttl, None);
    }

    #[test]
    fn a_response_that_does_not_add_up_is_refused() {
        let q = query(9, "example.com", TYPE_A, None);
        let msg = a_response(&q, 300, &[[192, 0, 2, 1]]);
        assert!(parse_response(&q).is_none(), "a query is not a response");
        assert!(parse_response(&msg[..msg.len() - 1]).is_none(), "a record cut short");
        let mut more = msg.clone();
        more[7] = 5;
        assert!(parse_response(&more).is_none(), "more records promised than present");
        // A record whose owner points at itself.
        let mut looping = response(&q, RCODE_NOERROR, 0, [&[record(TYPE_A, 1, &[1, 2, 3, 4])], &[], &[]], false);
        let owner = parse_response(&looping).unwrap().question_end;
        looping[owner + 1] = owner as u8;
        assert!(parse_response(&looping).is_none(), "a pointer must point backwards");
        // An OPT record among the answers or name servers: without it one of
        // their counts would be wrong.
        let opt = |section: usize| {
            let mut sections: [&[Vec<u8>]; 3] = [&[], &[], &[]];
            let records = [record(TYPE_A, 60, &[1, 2, 3, 4]), record(TYPE_OPT, 0, &[])];
            sections[section] = &records;
            parse_response(&response(&q, RCODE_NOERROR, 0, sections, false)).map(|parsed| parsed.opt.is_some())
        };
        assert_eq!([opt(0), opt(1), opt(2)], [None, None, Some(true)]);
        // A TTL with the top bit set is zero.
        let negative_ttl = response(&q, RCODE_NOERROR, 0, [&[record(TYPE_A, 0x8000_0001, &[1, 2, 3, 4])], &[], &[]], false);
        assert_eq!(parse_response(&negative_ttl).unwrap().min_ttl, 0);
    }

    #[test]
    fn questions_compare_without_regard_to_case_but_not_type() {
        assert!(same_question(&question("Example.COM", TYPE_A), &question("example.com", TYPE_A)));
        assert!(!same_question(&question("example.com", TYPE_A), &question("example.com", TYPE_AAAA)));
        assert!(!same_question(&question("example.com", TYPE_A), &question("example.org", TYPE_A)));
        // 'A' (65) and 'a' (97) as type numbers are different types.
        assert!(!same_question(&question("example.com", 65), &question("example.com", 97)));
        assert!(!same_question(&[], &[]));
    }

    #[test]
    fn local_and_empty_replies_repeat_the_question_and_the_edns_choice() {
        let q = query(0x4242, "NAS.lan", TYPE_A, Some((1232, false)));
        let parsed = parse_query(&q).unwrap();
        let mut out = Vec::new();
        local_reply(&mut out, &parsed.asker(), 60, &LocalData::A(&[Ipv4Addr::new(192, 168, 1, 10), Ipv4Addr::new(192, 168, 1, 11)]));
        let reply = parse_response(&out).unwrap();
        assert_eq!((reply.id, reply.answers, reply.rcode()), (0x4242, 2, RCODE_NOERROR));
        assert_eq!(reply.flags & (FLAG_AA | FLAG_RA | FLAG_RD), FLAG_AA | FLAG_RA | FLAG_RD);
        assert!(reply.opt.is_some(), "a client with EDNS gets an OPT record back");
        assert_eq!(&out[HEADER_LEN..reply.question_end], parsed.question, "the question keeps the client's case");
        assert_eq!(
            answer_records(&out),
            vec![
                AnswerRecord { rtype: TYPE_A, ttl: 60, data: "192.168.1.10".into() },
                AnswerRecord { rtype: TYPE_A, ttl: 60, data: "192.168.1.11".into() }
            ]
        );

        let plain = query(5, "nas.lan", TYPE_AAAA, None);
        let parsed = parse_query(&plain).unwrap();
        local_reply(&mut out, &parsed.asker(), 60, &LocalData::Empty);
        let reply = parse_response(&out).unwrap();
        assert_eq!((reply.answers, reply.rcode(), reply.opt), (0, RCODE_NOERROR, None));

        empty_reply(&mut out, &parsed.asker(), FLAG_TC, RCODE_NOERROR);
        let reply = parse_response(&out).unwrap();
        assert_eq!(reply.flags & FLAG_TC, FLAG_TC);
        assert_eq!(out.len(), HEADER_LEN + parsed.question.len());

        header_only_reply(&mut out, 77, FLAG_RD | 0x2800, RCODE_NOTIMP);
        assert_eq!(out, [0, 77, 0xa9, 0x04, 0, 0, 0, 0, 0, 0, 0, 0]);
    }

    #[test]
    fn blocked_answers_are_zero_addresses_or_nxdomain_with_an_soa() {
        let mut out = Vec::new();
        let a = query(0x0101, "Ads.Example", TYPE_A, Some((1232, false)));
        let parsed = parse_query(&a).unwrap();
        blocked_reply(&mut out, &parsed.asker(), TYPE_A, BlockResponse::Zero);
        let reply = parse_response(&out).unwrap();
        assert_eq!((reply.id, reply.rcode(), reply.answers), (0x0101, RCODE_NOERROR, 1));
        assert_eq!(reply.flags & FLAG_AA, FLAG_AA);
        assert!(reply.opt.is_some());
        assert_eq!(&out[HEADER_LEN..reply.question_end], parsed.question);
        assert_eq!(answer_records(&out), vec![AnswerRecord { rtype: TYPE_A, ttl: BLOCK_TTL, data: "0.0.0.0".into() }]);
        assert_eq!(reply.negative_ttl, None);

        let aaaa = query(2, "ads.example", TYPE_AAAA, None);
        let parsed = parse_query(&aaaa).unwrap();
        blocked_reply(&mut out, &parsed.asker(), TYPE_AAAA, BlockResponse::Zero);
        assert_eq!(answer_records(&out), vec![AnswerRecord { rtype: TYPE_AAAA, ttl: BLOCK_TTL, data: "::".into() }]);
        assert_eq!(parse_response(&out).unwrap().opt, None);

        // Other types get an empty answer with an SOA a client can keep.
        let https = query(3, "ads.example", TYPE_HTTPS, None);
        let parsed = parse_query(&https).unwrap();
        blocked_reply(&mut out, &parsed.asker(), TYPE_HTTPS, BlockResponse::Zero);
        let reply = parse_response(&out).unwrap();
        assert_eq!((reply.rcode(), reply.answers, reply.negative_ttl), (RCODE_NOERROR, 0, Some(BLOCK_TTL)));

        for qtype in [TYPE_A, TYPE_AAAA, TYPE_TXT] {
            let q = query(4, "ads.example", qtype, None);
            let parsed = parse_query(&q).unwrap();
            blocked_reply(&mut out, &parsed.asker(), qtype, BlockResponse::Nxdomain);
            let reply = parse_response(&out).unwrap();
            assert_eq!((reply.rcode(), reply.answers, reply.negative_ttl), (RCODE_NXDOMAIN, 0, Some(BLOCK_TTL)), "{qtype}");
            assert_eq!(u16_at(&out, 8), Some(1), "one authority record");
        }
    }

    #[test]
    fn the_upstream_query_carries_the_question_and_an_opt_record() {
        let mut out = Vec::new();
        upstream_query(&mut out, 0xbeef, &question("Example.com", TYPE_A), true, true);
        let parsed = parse_query(&out).unwrap();
        assert_eq!(parsed.id, 0xbeef);
        assert_eq!(parsed.flags, FLAG_RD | FLAG_CD);
        assert_eq!(parsed.edns, Some(Edns { udp_size: UDP_EDNS_SIZE as u16, do_bit: true }));
        assert_eq!(parsed.question, &question("Example.com", TYPE_A)[..]);
    }

    #[test]
    fn names_convert_between_text_and_wire_form() {
        assert_eq!(name_from_text("NAS.Lan."), Some(vec![3, b'n', b'a', b's', 3, b'l', b'a', b'n', 0]));
        assert_eq!(name_from_text(""), Some(vec![0]));
        assert_eq!(name_from_text("_dmarc.example.com").map(|name| name.len()), Some(20));
        for bad in ["a..b", "a b.lan", "ü.lan", ".lan", &"a".repeat(64), &vec!["a".repeat(63); 5].join(".")] {
            assert_eq!(name_from_text(bad), None, "{bad:?}");
        }
        let q = query(1, "www.example.com", TYPE_A, None);
        assert_eq!(name_text(&q, HEADER_LEN).as_deref(), Some("www.example.com"));
        assert_eq!(name_text(&[0], 0).as_deref(), Some("."));
        assert_eq!(name_text(&[3, b'a', b'.', 0xff, 0], 0).as_deref(), Some("a\\.\\255"));
        assert_eq!(name_text(&[0xc0, 0], 0), None, "a pointer to itself");
    }

    #[test]
    fn reverse_names_give_their_address() {
        let v4 = name_from_text("10.1.168.192.in-addr.arpa").unwrap();
        assert_eq!(reverse_address(&v4), Some("192.168.1.10".parse().unwrap()));
        let nibbles: Vec<String> = "fd00000000000000000000000000abcd".chars().rev().map(|c| c.to_string()).collect();
        let v6 = name_from_text(&format!("{}.ip6.arpa", nibbles.join("."))).unwrap();
        assert_eq!(reverse_address(&v6), Some("fd00::abcd".parse().unwrap()));
        for bad in ["1.168.192.in-addr.arpa", "256.1.168.192.in-addr.arpa", "01.1.168.192.in-addr.arpa", "a.ip6.arpa", "example.com"] {
            assert_eq!(reverse_address(&name_from_text(bad).unwrap()), None, "{bad}");
        }
    }

    #[test]
    fn record_types_have_names() {
        assert_eq!(type_from_text("aaaa"), Some(TYPE_AAAA));
        assert_eq!(type_from_text("TYPE65"), Some(TYPE_HTTPS));
        assert_eq!(type_from_text("99"), Some(99));
        assert_eq!(type_from_text("OPT"), None);
        assert_eq!(type_from_text("nope"), None);
        assert_eq!(type_text(TYPE_HTTPS), "HTTPS");
        assert_eq!(type_text(99), "TYPE99");
        assert_eq!(rcode_text(RCODE_NXDOMAIN), "NXDOMAIN");
    }

    #[test]
    fn the_addresses_of_an_answer_are_those_a_client_connects_to() {
        let found = |qtype: u16, sections: [&[Vec<u8>]; 3]| -> Vec<String> {
            let message = response(&query(1, "cdn.example", qtype, None), RCODE_NOERROR, 0, sections, true);
            let parsed = parse_response(&message).unwrap();
            addresses(&message, &parsed).iter().map(|address| address.to_string()).collect()
        };
        let a = |last: u8| record(TYPE_A, 60, &[192, 0, 2, last]);
        let cname = record(TYPE_CNAME, 60, &[1, b'x', 0]);
        assert_eq!(found(TYPE_A, [&[cname, a(1), a(2), a(1)], &[record(TYPE_NS, 60, &[1, b'n', 0])], &[a(53)]]), ["192.0.2.1", "192.0.2.2"], "not the name server's");

        // Priority 1, target ".", alpn h3, two IPv4 hints, one IPv6 hint.
        let mut service = vec![0, 1, 0, 0, 1, 0, 3, 2, b'h', b'3', 0, 4, 0, 8, 192, 0, 2, 10, 192, 0, 2, 11, 0, 6, 0, 16];
        service.extend_from_slice(&"2001:db8::1".parse::<Ipv6Addr>().unwrap().octets());
        assert_eq!(found(TYPE_HTTPS, [&[record(TYPE_HTTPS, 60, &service)], &[], &[a(12)]]), ["192.0.2.10", "192.0.2.11", "2001:db8::1", "192.0.2.12"]);
        // Cut off inside a hint: what came before it counts.
        service.truncate(service.len() - 1);
        assert_eq!(found(TYPE_SVCB, [&[record(TYPE_SVCB, 60, &service)], &[], &[]]), ["192.0.2.10", "192.0.2.11"]);
        assert!(found(TYPE_HTTPS, [&[record(TYPE_HTTPS, 60, &[0])], &[], &[]]).is_empty());

        // No more than there is use for, wherever they stand.
        let many: Vec<Vec<u8>> = (0..300u32).map(|n| record(TYPE_A, 60, &n.to_be_bytes())).collect();
        assert_eq!(found(TYPE_A, [&many, &[], &[]]).len(), MAX_ADDRESSES);
        let mut service = vec![0, 1, 0, 0, 4];
        service.extend_from_slice(&(4 * 16_000u16).to_be_bytes());
        service.extend((0..16_000u32).flat_map(u32::to_be_bytes));
        let hints = found(TYPE_HTTPS, [&[record(TYPE_HTTPS, 60, &service)], &[], &[a(12)]]);
        assert_eq!((hints.len(), hints[MAX_ADDRESSES - 1].as_str()), (MAX_ADDRESSES, "0.0.0.127"));
    }
}
