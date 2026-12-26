//! Go `http.FileServer`, `serveFile`, `serveContent` and their helpers
//! (net/http/fs.go, Go 1.26.11): `/index.html` redirected to `./`,
//! directories redirected to a trailing slash and served by their
//! index.html or listed, preconditions (If-Match, If-Unmodified-Since,
//! If-None-Match, If-Modified-Since, If-Range), Range and multipart
//! ranges, Content-Type by extension then sniffing, and `serveError`
//! dropping Cache-Control, Content-Encoding, ETag and Last-Modified.
//!
//! [`EmbedFs`] is Go's `embed.FS` (behind `http.FS`): files with no
//! modification time, so no Last-Modified and no If-Modified-Since.

use std::io::Read as _;

use veer_gocompat::time::GoTime;

use super::gzip::accepts_gzip;
use super::header::trim_string;
use super::mime::type_by_extension;
use super::request::Request;
use super::response::ResponseWriter;
use super::sniff::{detect_content_type, SNIFF_LEN};
use super::url::{self, Url};
use super::{error, html_escape, Handler};

/// Go `http.TimeFormat`.
pub const TIME_FORMAT: &str = "Mon, 02 Jan 2006 15:04:05 GMT";

/// Go `fs.FileInfo`.
#[derive(Debug, Clone)]
pub struct FileInfo {
    pub name: String,
    pub size: i64,
    pub is_dir: bool,
    /// `None` is Go's zero time.
    pub mod_time: Option<GoTime>,
}

/// The errors `toHTTPError` tells apart.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FsError {
    NotExist,
    Permission,
    Other(String),
}

/// Go `http.File`.
pub trait File {
    fn stat(&self) -> Result<FileInfo, FsError>;
    /// Go `ReadDir(-1)`: the directory's entries.
    fn read_dir(&mut self) -> Result<Vec<FileInfo>, FsError>;
    /// The whole content.
    fn read_all(&mut self) -> Result<Vec<u8>, FsError>;
    /// The content as gzip, where the file system keeps it that way.
    fn gzipped(&self) -> Option<&'static [u8]> {
        None
    }
}

/// Go `http.FileSystem`: `name` is slash-separated and starts with `/`.
pub trait FileSystem: Send + Sync {
    fn open(&self, name: &str) -> Result<Box<dyn File>, FsError>;
}

/// Go `fs.ValidPath`.
pub fn valid_path(name: &str) -> bool {
    if name == "." {
        return true;
    }
    if name.is_empty() {
        return false;
    }
    name.split('/').all(|elem| !elem.is_empty() && elem != "." && elem != "..")
}

/// A file of an [`EmbedFs`].
pub struct EmbeddedFile {
    pub name: &'static str,
    /// The content, as gzip with `gzip_of`.
    pub data: &'static [u8],
    /// The size of the content `data` is the gzip of.
    pub gzip_of: Option<usize>,
}

impl EmbeddedFile {
    fn size(&self) -> i64 {
        self.gzip_of.unwrap_or(self.data.len()) as i64
    }

    fn content(&self) -> std::io::Result<Vec<u8>> {
        let Some(size) = self.gzip_of else { return Ok(self.data.to_vec()) };
        let mut content = Vec::with_capacity(size);
        flate2::read::GzDecoder::new(self.data).read_to_end(&mut content)?;
        Ok(content)
    }
}

/// Go's `embed.FS` behind `http.FS`: a static table of files.
pub struct EmbedFs {
    files: &'static [EmbeddedFile],
}

struct EmbedFile {
    fs: &'static [EmbeddedFile],
    name: String,
    file: Option<&'static EmbeddedFile>,
}

impl EmbedFs {
    pub const fn new(files: &'static [EmbeddedFile]) -> EmbedFs {
        EmbedFs { files }
    }

    /// The file's content (tests).
    pub fn get(&self, name: &str) -> Option<Vec<u8>> {
        self.files.iter().find(|file| file.name == name).and_then(|file| file.content().ok())
    }
}

impl FileSystem for EmbedFs {
    fn open(&self, name: &str) -> Result<Box<dyn File>, FsError> {
        let name = if name == "/" { "." } else { name.strip_prefix('/').unwrap_or(name) };
        if !valid_path(name) {
            return Err(FsError::NotExist);
        }
        if let Some(file) = self.files.iter().find(|file| file.name == name) {
            return Ok(Box::new(EmbedFile { fs: self.files, name: name.to_string(), file: Some(file) }));
        }
        let prefix = if name == "." { String::new() } else { format!("{name}/") };
        if self.files.iter().any(|file| file.name.starts_with(&prefix)) {
            return Ok(Box::new(EmbedFile { fs: self.files, name: name.to_string(), file: None }));
        }
        Err(FsError::NotExist)
    }
}

impl File for EmbedFile {
    fn stat(&self) -> Result<FileInfo, FsError> {
        let base = url::path_base(&self.name);
        Ok(FileInfo {
            name: base,
            size: self.file.map(|file| file.size()).unwrap_or(0),
            is_dir: self.file.is_none(),
            mod_time: None,
        })
    }

    fn read_dir(&mut self) -> Result<Vec<FileInfo>, FsError> {
        if self.file.is_some() {
            return Err(FsError::Other("not a directory".into()));
        }
        let prefix = if self.name == "." { String::new() } else { format!("{}/", self.name) };
        let mut entries: Vec<FileInfo> = Vec::new();
        for file in self.fs {
            let Some(rest) = file.name.strip_prefix(&prefix) else { continue };
            let (first, is_dir) = match rest.split_once('/') {
                Some((first, _)) => (first, true),
                None => (rest, false),
            };
            if entries.iter().any(|e| e.name == first) {
                continue;
            }
            entries.push(FileInfo { name: first.to_string(), size: if is_dir { 0 } else { file.size() }, is_dir, mod_time: None });
        }
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(entries)
    }

    fn read_all(&mut self) -> Result<Vec<u8>, FsError> {
        let file = self.file.ok_or_else(|| FsError::Other("is a directory".into()))?;
        file.content().map_err(|err| FsError::Other(err.to_string()))
    }

    fn gzipped(&self) -> Option<&'static [u8]> {
        self.file.filter(|file| file.gzip_of.is_some()).map(|file| file.data)
    }
}

/// Go `http.FileServer(root)`.
pub struct FileServer<F: FileSystem> {
    pub root: F,
}

impl<F: FileSystem + 'static> Handler for FileServer<F> {
    fn serve_http(&self, w: &mut ResponseWriter, r: &mut Request) {
        if !r.url.path.starts_with('/') {
            r.url.path = format!("/{}", r.url.path);
        }
        let name = url::path_clean(&r.url.path);
        serve_file(w, r, &self.root, &name, true);
    }
}

/// Go `isZeroTime`.
fn is_zero_time(t: &Option<GoTime>) -> bool {
    match t {
        None => true,
        Some(t) => t.is_zero() || t.unix_sec() == 0 && t.nanosecond() == 0,
    }
}

/// Go `http.ParseTime`: `http.TimeFormat` (RFC 1123 with "GMT"), RFC 850
/// and ANSI C dates, in that order. RIIR-NEEDS(veer-gocompat): `GoTime`'s
/// `parse`/`format` handle numeric layouts only, so the day and month
/// names of these three layouts are parsed here, with Go's rules: names
/// case-insensitive, two-digit day (space-padded for ANSI C), minute and
/// second, a one- or two-digit hour, ranges checked, a two-digit year from
/// 1969, any zone name read as UTC (Go makes an unknown abbreviation a
/// zero-offset zone; these dates are GMT).
pub fn parse_http_time(text: &str) -> Option<GoTime> {
    parse_rfc1123(text).or_else(|| parse_rfc850(text)).or_else(|| parse_ansic(text))
}

const SHORT_DAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
const LONG_DAYS: [&str; 7] = ["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"];
const SHORT_MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

/// A cursor over the text of a date (Go's `time.Parse` steps).
struct DateText<'a>(&'a str);

impl DateText<'_> {
    /// Go `skip`: the literal, a space matching a run of spaces.
    fn literal(&mut self, lit: &str) -> Option<()> {
        let mut lit = lit;
        while let Some(c) = lit.chars().next() {
            if c == ' ' {
                if !self.0.starts_with(' ') {
                    return None;
                }
                lit = lit.trim_start_matches(' ');
                self.0 = self.0.trim_start_matches(' ');
                continue;
            }
            self.0 = self.0.strip_prefix(c)?;
            lit = &lit[c.len_utf8()..];
        }
        Some(())
    }

    /// Go `lookup`: the index of the name the text starts with (ASCII
    /// case-insensitive).
    fn name(&mut self, names: &[&str]) -> Option<usize> {
        for (i, name) in names.iter().enumerate() {
            if self.0.len() >= name.len() && self.0.as_bytes()[..name.len()].eq_ignore_ascii_case(name.as_bytes()) {
                self.0 = &self.0[name.len()..];
                return Some(i);
            }
        }
        None
    }

    /// Go `getnum(s, fixed)`.
    fn num(&mut self, fixed: bool) -> Option<i64> {
        let b = self.0.as_bytes();
        if b.is_empty() || !b[0].is_ascii_digit() {
            return None;
        }
        if b.len() < 2 || !b[1].is_ascii_digit() {
            if fixed {
                return None;
            }
            self.0 = &self.0[1..];
            return Some((b[0] - b'0') as i64);
        }
        self.0 = &self.0[2..];
        Some(((b[0] - b'0') * 10 + (b[1] - b'0')) as i64)
    }

    fn digits(&mut self, n: usize) -> Option<i64> {
        let b = self.0.as_bytes();
        if b.len() < n || !b[..n].iter().all(u8::is_ascii_digit) {
            return None;
        }
        self.0 = &self.0[n..];
        Some(b[..n].iter().fold(0, |acc, d| acc * 10 + (d - b'0') as i64))
    }

    /// Go's `stdTZ`: an upper-case zone abbreviation (3 to 5 letters, or
    /// "UTC"/"GMT" forms Go accepts); the offset is UTC here.
    fn zone(&mut self) -> Option<()> {
        let n = self.0.bytes().take_while(u8::is_ascii_uppercase).count();
        if n < 3 {
            return None;
        }
        self.0 = &self.0[n..];
        Some(())
    }

    fn clock(&mut self) -> Option<(i64, i64, i64)> {
        let hour = self.num(false)?;
        self.literal(":")?;
        let min = self.num(true)?;
        self.literal(":")?;
        let sec = self.num(true)?;
        (hour < 24 && min < 60 && sec < 60).then_some((hour, min, sec))
    }
}

fn days_in(year: i64, month: i64) -> i64 {
    match month {
        2 if year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

fn http_date(year: i64, month: i64, day: i64, (hour, min, sec): (i64, i64, i64)) -> Option<GoTime> {
    (day >= 1 && day <= days_in(year, month)).then(|| GoTime::date(year, month, day, hour, min, sec, 0, veer_gocompat::time::Location::Utc))
}

fn parse_rfc1123(text: &str) -> Option<GoTime> {
    let mut t = DateText(text);
    t.name(&SHORT_DAYS)?;
    t.literal(", ")?;
    let day = t.num(true)?;
    t.literal(" ")?;
    let month = t.name(&SHORT_MONTHS)? as i64 + 1;
    t.literal(" ")?;
    let year = t.digits(4)?;
    t.literal(" ")?;
    let clock = t.clock()?;
    t.literal(" GMT")?;
    t.0.is_empty().then_some(())?;
    http_date(year, month, day, clock)
}

fn parse_rfc850(text: &str) -> Option<GoTime> {
    let mut t = DateText(text);
    t.name(&LONG_DAYS)?;
    t.literal(", ")?;
    let day = t.num(true)?;
    t.literal("-")?;
    let month = t.name(&SHORT_MONTHS)? as i64 + 1;
    t.literal("-")?;
    let yy = t.digits(2)?;
    let year = if yy >= 69 { 1900 + yy } else { 2000 + yy };
    t.literal(" ")?;
    let clock = t.clock()?;
    t.literal(" ")?;
    t.zone()?;
    t.0.is_empty().then_some(())?;
    http_date(year, month, day, clock)
}

fn parse_ansic(text: &str) -> Option<GoTime> {
    let mut t = DateText(text);
    t.name(&SHORT_DAYS)?;
    t.literal(" ")?;
    let month = t.name(&SHORT_MONTHS)? as i64 + 1;
    t.literal(" ")?;
    // Go `stdUnderDay`: a space then one digit, or two digits.
    if t.0.starts_with(' ') {
        t.0 = &t.0[1..];
    }
    let day = t.num(false)?;
    t.literal(" ")?;
    let clock = t.clock()?;
    t.literal(" ")?;
    let year = t.digits(4)?;
    t.0.is_empty().then_some(())?;
    http_date(year, month, day, clock)
}

/// `t.UTC().Format(http.TimeFormat)`. RIIR-NEEDS(veer-gocompat): see
/// [`parse_http_time`].
pub fn format_http_time(t: &GoTime) -> String {
    let t = t.utc();
    let (year, month, day, hour, min, sec) = t.fields();
    let weekday = (t.unix_sec().div_euclid(86400) + 4).rem_euclid(7) as usize;
    format!("{}, {day:02} {} {year:04} {hour:02}:{min:02}:{sec:02} GMT", SHORT_DAYS[weekday], SHORT_MONTHS[(month - 1) as usize])
}

fn set_last_modified(w: &mut ResponseWriter, modtime: &Option<GoTime>) {
    if let Some(t) = modtime {
        if !is_zero_time(modtime) {
            w.header().set("Last-Modified", &format_http_time(t));
        }
    }
}

fn write_not_modified(w: &mut ResponseWriter) {
    let h = w.header();
    h.del("Content-Type");
    h.del("Content-Length");
    h.del("Content-Encoding");
    if !h.get("Etag").is_empty() {
        h.del("Last-Modified");
    }
    w.write_header(304);
}

#[derive(PartialEq, Eq, Clone, Copy)]
enum Cond {
    None,
    True,
    False,
}

/// Go `scanETag`.
fn scan_etag(s: &str) -> (&str, &str) {
    let s = trim_string(s);
    let b = s.as_bytes();
    let start = if s.starts_with("W/") { 2 } else { 0 };
    if b.len() - start < 2 || b[start] != b'"' {
        return ("", "");
    }
    for i in start + 1..b.len() {
        let c = b[i];
        if c == 0x21 || (0x23..=0x7e).contains(&c) || c >= 0x80 {
            continue;
        }
        if c == b'"' {
            return (&s[..i + 1], &s[i + 1..]);
        }
        return ("", "");
    }
    ("", "")
}

fn etag_strong_match(a: &str, b: &str) -> bool {
    a == b && !a.is_empty() && a.starts_with('"')
}

fn etag_weak_match(a: &str, b: &str) -> bool {
    a.strip_prefix("W/").unwrap_or(a) == b.strip_prefix("W/").unwrap_or(b)
}

fn check_if_match(w: &mut ResponseWriter, r: &Request) -> Cond {
    let mut im = r.header.get("If-Match");
    if im.is_empty() {
        return Cond::None;
    }
    loop {
        im = trim_string(im);
        if im.is_empty() {
            break;
        }
        if let Some(rest) = im.strip_prefix(',') {
            im = rest;
            continue;
        }
        if im.starts_with('*') {
            return Cond::True;
        }
        let (etag, remain) = scan_etag(im);
        if etag.is_empty() {
            break;
        }
        if etag_strong_match(etag, w.header().get("Etag")) {
            return Cond::True;
        }
        im = remain;
    }
    Cond::False
}

fn check_if_unmodified_since(r: &Request, modtime: &Option<GoTime>) -> Cond {
    let ius = r.header.get("If-Unmodified-Since");
    if ius.is_empty() || is_zero_time(modtime) {
        return Cond::None;
    }
    let Some(t) = parse_http_time(ius) else { return Cond::None };
    let m = modtime.as_ref().map(|m| m.unix_sec()).unwrap_or(0);
    if m <= t.unix_sec() {
        Cond::True
    } else {
        Cond::False
    }
}

fn check_if_none_match(w: &mut ResponseWriter, r: &Request) -> Cond {
    let mut buf = r.header.get("If-None-Match");
    if buf.is_empty() {
        return Cond::None;
    }
    loop {
        buf = trim_string(buf);
        if buf.is_empty() {
            break;
        }
        if let Some(rest) = buf.strip_prefix(',') {
            buf = rest;
            continue;
        }
        if buf.starts_with('*') {
            return Cond::False;
        }
        let (etag, remain) = scan_etag(buf);
        if etag.is_empty() {
            break;
        }
        if etag_weak_match(etag, w.header().get("Etag")) {
            return Cond::False;
        }
        buf = remain;
    }
    Cond::True
}

fn check_if_modified_since(r: &Request, modtime: &Option<GoTime>) -> Cond {
    if r.method != "GET" && r.method != "HEAD" {
        return Cond::None;
    }
    let ims = r.header.get("If-Modified-Since");
    if ims.is_empty() || is_zero_time(modtime) {
        return Cond::None;
    }
    let Some(t) = parse_http_time(ims) else { return Cond::None };
    let m = modtime.as_ref().map(|m| m.unix_sec()).unwrap_or(0);
    if m <= t.unix_sec() {
        Cond::False
    } else {
        Cond::True
    }
}

fn check_if_range(w: &mut ResponseWriter, r: &Request, modtime: &Option<GoTime>) -> Cond {
    if r.method != "GET" && r.method != "HEAD" {
        return Cond::None;
    }
    let ir = r.header.get("If-Range");
    if ir.is_empty() {
        return Cond::None;
    }
    let (etag, _) = scan_etag(ir);
    if !etag.is_empty() {
        return if etag_strong_match(etag, w.header().get("Etag")) { Cond::True } else { Cond::False };
    }
    let Some(m) = modtime else { return Cond::False };
    if m.is_zero() {
        return Cond::False;
    }
    match parse_http_time(ir) {
        Some(t) if t.unix_sec() == m.unix_sec() => Cond::True,
        _ => Cond::False,
    }
}

/// Go `checkPreconditions`: whether the response is done, and the Range
/// header still to honour.
fn check_preconditions(w: &mut ResponseWriter, r: &Request, modtime: &Option<GoTime>) -> (bool, String) {
    let mut ch = check_if_match(w, r);
    if ch == Cond::None {
        ch = check_if_unmodified_since(r, modtime);
    }
    if ch == Cond::False {
        w.write_header(412);
        return (true, String::new());
    }
    match check_if_none_match(w, r) {
        Cond::False => {
            if r.method == "GET" || r.method == "HEAD" {
                write_not_modified(w);
            } else {
                w.write_header(412);
            }
            return (true, String::new());
        }
        Cond::None => {
            if check_if_modified_since(r, modtime) == Cond::False {
                write_not_modified(w);
                return (true, String::new());
            }
        }
        Cond::True => {}
    }
    let mut range = r.header.get("Range").to_string();
    if !range.is_empty() && check_if_range(w, r, modtime) == Cond::False {
        range = String::new();
    }
    (false, range)
}

/// Go `serveError`.
fn serve_error(w: &mut ResponseWriter, text: &str, code: u16) {
    for k in ["Cache-Control", "Content-Encoding", "Etag", "Last-Modified"] {
        w.header().del(k);
    }
    error(w, text, code);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct HttpRange {
    start: i64,
    length: i64,
}

impl HttpRange {
    fn content_range(&self, size: i64) -> String {
        format!("bytes {}-{}/{}", self.start, self.start + self.length - 1, size)
    }
}

enum RangeError {
    Invalid,
    NoOverlap,
}

/// Go `parseRange`.
fn parse_range(s: &str, size: i64) -> Result<Vec<HttpRange>, RangeError> {
    if s.is_empty() {
        return Ok(Vec::new());
    }
    let Some(spec) = s.strip_prefix("bytes=") else { return Err(RangeError::Invalid) };
    if spec.matches(',').count() + 1 > 200 {
        return Ok(Vec::new());
    }
    let mut ranges = Vec::new();
    let mut no_overlap = false;
    let parse_i64 = |v: &str| veer_gocompat::strconv::parse_int(v, 10, 64).ok();
    for ra in spec.split(',') {
        let ra = trim_string(ra);
        if ra.is_empty() {
            continue;
        }
        let Some((start, end)) = ra.split_once('-') else { return Err(RangeError::Invalid) };
        let (start, end) = (trim_string(start), trim_string(end));
        let mut r = HttpRange { start: 0, length: 0 };
        if start.is_empty() {
            if end.is_empty() || end.starts_with('-') {
                return Err(RangeError::Invalid);
            }
            let Some(mut i) = parse_i64(end).filter(|i| *i >= 0) else { return Err(RangeError::Invalid) };
            if i > size {
                i = size;
            }
            r.start = size - i;
            r.length = size - r.start;
        } else {
            let Some(i) = parse_i64(start).filter(|i| *i >= 0) else { return Err(RangeError::Invalid) };
            if i >= size {
                no_overlap = true;
                continue;
            }
            r.start = i;
            if end.is_empty() {
                r.length = size - r.start;
            } else {
                let Some(mut i) = parse_i64(end).filter(|i| r.start <= *i) else { return Err(RangeError::Invalid) };
                if i >= size {
                    i = size - 1;
                }
                r.length = i - r.start + 1;
            }
        }
        ranges.push(r);
    }
    if no_overlap && ranges.is_empty() {
        return Err(RangeError::NoOverlap);
    }
    Ok(ranges)
}

/// Go `multipart.Writer` output for byte ranges.
fn multipart_ranges(boundary: &str, ranges: &[HttpRange], ctype: &str, size: i64, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for (i, ra) in ranges.iter().enumerate() {
        if i > 0 {
            out.extend_from_slice(format!("\r\n--{boundary}\r\n").as_bytes());
        } else {
            out.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
        }
        out.extend_from_slice(format!("Content-Range: {}\r\nContent-Type: {ctype}\r\n\r\n", ra.content_range(size)).as_bytes());
        let start = ra.start as usize;
        let end = (ra.start + ra.length) as usize;
        out.extend_from_slice(&content[start.min(content.len())..end.min(content.len())]);
    }
    out.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    out
}

/// Go `randomBoundary`: 30 random bytes in hex.
fn random_boundary() -> String {
    let mut b = [0u8; 30];
    let _ = getrandom::fill(&mut b);
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Go `serveContent` for content held in memory.
pub fn serve_content(w: &mut ResponseWriter, r: &Request, name: &str, modtime: &Option<GoTime>, content: &[u8]) {
    set_last_modified(w, modtime);
    let (done, range_req) = check_preconditions(w, r, modtime);
    if done {
        return;
    }
    let mut code = 200;
    let ctype = if !w.header().has("Content-Type") {
        let ext = veer_gocompat::filepath::ext(name);
        let mut ctype = type_by_extension(ext);
        if ctype.is_empty() {
            ctype = detect_content_type(&content[..content.len().min(SNIFF_LEN)]).to_string();
        }
        w.header().set("Content-Type", &ctype);
        ctype
    } else {
        w.header().values("Content-Type").first().cloned().unwrap_or_default()
    };
    let size = content.len() as i64;
    let mut ranges = match parse_range(&range_req, size) {
        Ok(r) => r,
        Err(RangeError::NoOverlap) if size == 0 => Vec::new(),
        Err(RangeError::NoOverlap) => {
            w.header().set("Content-Range", &format!("bytes */{size}"));
            serve_error(w, "invalid range: failed to overlap", 416);
            return;
        }
        Err(RangeError::Invalid) => {
            serve_error(w, "invalid range", 416);
            return;
        }
    };
    if ranges.iter().map(|r| r.length).sum::<i64>() > size {
        ranges.clear();
    }
    let send: Vec<u8>;
    if ranges.len() == 1 {
        let ra = ranges[0];
        code = 206;
        w.header().set("Content-Range", &ra.content_range(size));
        send = content[ra.start as usize..(ra.start + ra.length) as usize].to_vec();
    } else if ranges.len() > 1 {
        code = 206;
        let boundary = random_boundary();
        w.header().set("Content-Type", &format!("multipart/byteranges; boundary={boundary}"));
        send = multipart_ranges(&boundary, &ranges, &ctype, size, content);
    } else {
        send = content.to_vec();
    }
    w.header().set("Accept-Ranges", "bytes");
    if !ranges.is_empty() || w.header().get("Content-Encoding").is_empty() {
        w.header().set("Content-Length", &send.len().to_string());
    }
    w.write_header(code);
    if r.method != "HEAD" {
        let _ = w.write(&send);
    }
}

/// Go `localRedirect`.
fn local_redirect(w: &mut ResponseWriter, r: &Request, new_path: &str) {
    let mut new_path = new_path.to_string();
    if !r.url.raw_query.is_empty() {
        new_path.push('?');
        new_path.push_str(&r.url.raw_query);
    }
    w.header().set("Location", &new_path);
    w.write_header(301);
}

fn to_http_error(err: &FsError) -> (&'static str, u16) {
    match err {
        FsError::NotExist => ("404 page not found", 404),
        FsError::Permission => ("403 Forbidden", 403),
        FsError::Other(_) => ("500 Internal Server Error", 500),
    }
}

/// Go `dirList`.
fn dir_list(w: &mut ResponseWriter, f: &mut dyn File) {
    let mut dirs = match f.read_dir() {
        Ok(d) => d,
        Err(err) => {
            veer_gocompat::log::printf!("http: error reading directory: {err:?}");
            error(w, "Error reading directory", 500);
            return;
        }
    };
    dirs.sort_by(|a, b| a.name.cmp(&b.name));
    w.header().set("Content-Type", "text/html; charset=utf-8");
    let mut out = String::from("<!doctype html>\n<meta name=\"viewport\" content=\"width=device-width\">\n<pre>\n");
    for d in dirs {
        let mut name = d.name.clone();
        if d.is_dir {
            name.push('/');
        }
        let u = Url { path: name.clone(), ..Default::default() };
        out.push_str(&format!("<a href=\"{}\">{}</a>\n", u.string(), html_escape(&name)));
    }
    out.push_str("</pre>\n");
    w.write_str(&out);
}

/// Go `serveFile`.
pub fn serve_file(w: &mut ResponseWriter, r: &Request, fs: &dyn FileSystem, name: &str, redirect: bool) {
    const INDEX_PAGE: &str = "/index.html";
    if r.url.path.ends_with(INDEX_PAGE) {
        local_redirect(w, r, "./");
        return;
    }
    let mut f = match fs.open(name) {
        Ok(f) => f,
        Err(err) => {
            let (msg, code) = to_http_error(&err);
            serve_error(w, msg, code);
            return;
        }
    };
    let mut d = match f.stat() {
        Ok(d) => d,
        Err(err) => {
            let (msg, code) = to_http_error(&err);
            serve_error(w, msg, code);
            return;
        }
    };
    if redirect {
        let u = r.url.path.as_str();
        if d.is_dir {
            if !u.ends_with('/') {
                local_redirect(w, r, &format!("{}/", url::path_base(u)));
                return;
            }
        } else if u.ends_with('/') {
            let base = url::path_base(u);
            if base == "/" || base == "." {
                serve_error(w, "http: attempting to traverse a non-directory", 500);
                return;
            }
            local_redirect(w, r, &format!("../{base}"));
            return;
        }
    }
    if d.is_dir {
        let u = r.url.path.as_str();
        if u.is_empty() || !u.ends_with('/') {
            local_redirect(w, r, &format!("{}/", url::path_base(u)));
            return;
        }
        let index = format!("{}{INDEX_PAGE}", name.strip_suffix('/').unwrap_or(name));
        if let Ok(ff) = fs.open(&index) {
            if let Ok(dd) = ff.stat() {
                d = dd;
                f = ff;
            }
        }
    }
    if d.is_dir {
        if check_if_modified_since(r, &d.mod_time) == Cond::False {
            write_not_modified(w);
            return;
        }
        set_last_modified(w, &d.mod_time);
        dir_list(w, f.as_mut());
        return;
    }
    // Already compressed: sent as it is to a client that takes it. A range
    // is of the plain content, and a file with a date may be unchanged.
    if let Some(gzip) = f.gzipped().filter(|_| accepts_gzip(r) && !r.header.has("Range") && is_zero_time(&d.mod_time)) {
        let ctype = type_by_extension(veer_gocompat::filepath::ext(&d.name));
        if !ctype.is_empty() {
            w.header().set("Content-Type", &ctype);
            w.header().set("Content-Encoding", "gzip");
            w.header().set("Vary", "Accept-Encoding");
            w.header().set("Content-Length", &gzip.len().to_string());
            let _ = w.write(gzip);
            return;
        }
    }
    match f.read_all() {
        Ok(content) => serve_content(w, r, &d.name, &d.mod_time, &content),
        Err(err) => {
            let (msg, code) = to_http_error(&err);
            serve_error(w, msg, code);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const fn plain(name: &'static str, data: &'static [u8]) -> EmbeddedFile {
        EmbeddedFile { name, data, gzip_of: None }
    }

    static FILES: &[EmbeddedFile] =
        &[plain("index.html", b"<!doctype html><p>panel</p>"), plain("css/a.css", b"body{}"), plain("js/b.js", b"let x = 1;\n"), plain("fonts/f.woff2", b"wOF2\x00\x01")];

    fn get(target: &str, headers: &[(&str, &str)]) -> ResponseWriter {
        let server = FileServer { root: EmbedFs::new(FILES) };
        let mut r = Request::new("GET", target, Vec::new());
        for (k, v) in headers {
            r.header.set(k, v);
        }
        let mut w = ResponseWriter::new();
        server.serve_http(&mut w, &mut r);
        w
    }

    /// Go `http.TimeFormat` and `http.ParseTime` (net/http's three
    /// layouts), as Go answers them.
    #[test]
    fn http_dates_format_and_parse_like_go() {
        assert_eq!(format_http_time(&GoTime::unix(1700000000, 5)), "Tue, 14 Nov 2023 22:13:20 GMT");
        assert_eq!(format_http_time(&GoTime::unix(951782400, 0)), "Tue, 29 Feb 2000 00:00:00 GMT");
        let at = |text: &str| parse_http_time(text).map(|t| t.unix_sec());
        assert_eq!(at("Tue, 14 Nov 2023 22:13:20 GMT"), Some(1700000000));
        assert_eq!(at("tue, 14 nov 2023 22:13:20 GMT"), Some(1700000000), "names fold case");
        assert_eq!(at("Mon, 14 Nov 2023 22:13:20 GMT"), Some(1700000000), "the day name is not checked");
        assert_eq!(at("Tue,  14 Nov 2023 22:13:20 GMT"), Some(1700000000), "a space matches a run");
        assert_eq!(at("Tue, 14 Nov 2023 2:13:20 GMT"), Some(1699928000), "a one-digit hour");
        assert_eq!(at("Tuesday, 14-Nov-23 22:13:20 GMT"), Some(1700000000));
        assert_eq!(at("Friday, 14-Nov-69 22:13:20 UTC"), Some(-4067200), "a two-digit year from 1969");
        assert_eq!(at("Wednesday, 14-Nov-68 22:13:20 UTC"), Some(3120156800), "68 is 2068");
        assert_eq!(at("Tue Nov 14 22:13:20 2023"), Some(1700000000));
        assert_eq!(at("Sun Nov  5 00:00:00 2023"), Some(1699142400));
        for bad in ["", "Tue, 4 Nov 2023 22:13:20 GMT", "Tue, 31 Nov 2023 22:13:20 GMT", "Tue, 14 Nov 2023 24:00:00 GMT", "Tue, 14 Nov 2023 22:13:20 UTC", "Tue, 14 Nov 2023 22:13:20 GMT x", "2023-11-14T22:13:20Z"] {
            assert_eq!(at(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn serves_like_go_file_server() {
        let w = get("/", &[]);
        assert_eq!(w.code(), 200);
        assert_eq!(w.result_header().get("Content-Type"), "text/html; charset=utf-8");
        assert_eq!(w.result_header().get("Accept-Ranges"), "bytes");
        assert_eq!(w.body(), FILES[0].data);
        let w = get("/index.html?x=1", &[]);
        assert_eq!((w.code(), w.result_header().get("Location")), (301, "./?x=1"));
        let w = get("/css", &[]);
        assert_eq!((w.code(), w.result_header().get("Location")), (301, "css/"));
        let w = get("/css/", &[]);
        assert_eq!(w.body_string(), "<!doctype html>\n<meta name=\"viewport\" content=\"width=device-width\">\n<pre>\n<a href=\"a.css\">a.css</a>\n</pre>\n");
        let w = get("/js/b.js/", &[]);
        assert_eq!((w.code(), w.result_header().get("Location")), (301, "../b.js"));
        let w = get("/missing", &[("Cache-Control", "x")]);
        assert_eq!((w.code(), w.body_string().as_str()), (404, "404 page not found\n"));
        let w = get("/fonts/f.woff2", &[]);
        assert_eq!(w.result_header().get("Content-Type"), "font/woff2");
        let w = get("/js/b.js", &[("Range", "bytes=1-3")]);
        assert_eq!((w.code(), w.result_header().get("Content-Range"), w.body_string().as_str()), (206, "bytes 1-3/11", "et "));
        let w = get("/js/b.js", &[("Range", "bytes=50-")]);
        assert_eq!((w.code(), w.result_header().get("Content-Range")), (416, "bytes */11"));
        let w = get("/js/b.js", &[("Range", "bytes=0-0"), ("If-Range", "Mon, 02 Jan 2006 15:04:05 GMT")]);
        assert_eq!(w.code(), 200);
        let w = get("/js/b.js", &[("If-Modified-Since", "Mon, 02 Jan 2006 15:04:05 GMT")]);
        assert_eq!(w.code(), 200);
        // Long lists are read once, not once for each entry.
        let begin = std::time::Instant::now();
        for list in [",".repeat(1 << 20), "\"a\",".repeat(1 << 18), "W/\"a\" , ".repeat(1 << 17)] {
            assert_eq!(get("/js/b.js", &[("If-None-Match", list.as_str())]).code(), 200);
            assert_eq!(get("/js/b.js", &[("If-Match", list.as_str())]).code(), 412);
        }
        assert!(begin.elapsed() < std::time::Duration::from_secs(20), "{:?}", begin.elapsed());
        let w = get("/js/b.js", &[("If-None-Match", "*")]);
        assert_eq!(w.code(), 304);
    }

    /// Whatever the conditions and ranges ask for, the answer is one of
    /// those there are and no larger than the file and a head for each part.
    #[test]
    fn random_conditions_and_ranges() {
        let valid = [
            ("Range", "bytes=1-3,5-,-2"),
            ("If-Range", "\"abc\""),
            ("If-None-Match", "\"a\", W/\"b\" ,*"),
            ("If-Match", "\"a\",\"b\""),
            ("If-Modified-Since", "Tue, 14 Nov 2023 22:13:20 GMT"),
            ("If-Unmodified-Since", "Tuesday, 14-Nov-23 22:13:20 GMT"),
        ];
        let tokens = ["bytes=", "-", ",", "0-0", "9223372036854775807", "-1", "\"", "W/", "*", "Nov", " ", "\u{e9}", ":"];
        veer_plugin::testing::fuzz::run("http_conditions", 20_000, |fuzz| {
            let mut headers: Vec<(&str, String)> = Vec::new();
            for (name, value) in valid {
                if fuzz.one_in(3) {
                    headers.push((name, if fuzz.one_in(4) { value.to_string() } else { fuzz.damaged_text(value, &tokens) }));
                }
            }
            let headers: Vec<(&str, &str)> = headers.iter().map(|(name, value)| (*name, value.as_str())).collect();
            let w = get("/js/b.js", &headers);
            assert!(matches!(w.code(), 200 | 206 | 304 | 412 | 416), "{} for {headers:?}", w.code());
            assert!(w.body().len() <= 11 + 200 * 200, "{} bytes for {headers:?}", w.body().len());
        });
    }
}
