//! The formats a subscribed list comes in, told apart by what they start
//! with, not by their name:
//!
//! - text and YAML (`text`): hosts files, plain domain lists, AdBlock,
//!   dnsmasq, Clash / Mihomo / Surge / Quantumult X and v2fly lines;
//! - sing-box rule sets: JSON source (`json`) and binary `.srs` (`packed`);
//! - Mihomo's binary domain sets, `.mrs` (`packed`);
//! - V2Ray's `geosite.dat`, of which only some categories are read
//!   (`geosite`).
//!
//! A list arrives in parts of any size and becomes hashes on the way: text,
//! JSON and geosite.dat are never kept. The packed formats have to be whole
//! before they can be read, so they have smaller limits. Whatever a list
//! holds, reading it takes no more memory than the limits here allow.
//! Design: docs/plugins/dns_core/DESIGN.md §13.

mod geosite;
mod json;
mod packed;
mod text;

use crate::rules::{exact, name_entry};

pub use geosite::parse_category;

type Result<T> = std::result::Result<T, String>;

/// The most names a list may have, repeats included.
pub const MAX_ENTRIES: usize = 1_000_000;
/// The largest file of a format that is read as it arrives.
pub const MAX_FILE: u64 = 64 << 20;
/// The largest `.srs` or `.mrs` file, which is kept until it is whole.
pub const MAX_PACKED: u64 = 8 << 20;
/// The most characters looked at in the names of a binary rule set, with those
/// that do not count in the end: a small file can hold the same long ends of
/// names thousands of times. A million names of usual length take a quarter.
const MAX_WALK: u64 = 128_000_000;
/// What [`Reader`] looks at to tell the format: enough for the header of the
/// first category of a geosite.dat.
const HEAD: usize = 512;

/// What a list holds, as far as it has been read.
#[derive(Debug, Default)]
pub struct Found {
    pub entries: Vec<u64>,
    pub exceptions: Vec<u64>,
    /// Names of which the list as a whole tells whether they cover what is
    /// under them (text.rs).
    bare: Vec<u64>,
    /// What cannot be used: lines that are not understood, keywords,
    /// patterns, addresses, rules with further conditions.
    pub skipped: u64,
    /// There were more than [`MAX_ENTRIES`]; the rest was left out.
    full: bool,
    /// Counts up to [`MAX_WALK`]; what is taken back stays counted.
    walked: u64,
}

impl Found {
    /// Entries and exceptions, repeats included.
    pub fn count(&self) -> usize {
        self.entries.len() + self.exceptions.len() + self.bare.len()
    }

    fn room(&mut self) -> bool {
        self.full |= self.count() >= MAX_ENTRIES;
        !self.full
    }

    fn push(&mut self, entry: u64) {
        if self.room() {
            self.entries.push(entry);
        }
    }

    /// A name with (`suffix`) or without what is under it; one that is no
    /// name is counted as skipped.
    fn add(&mut self, name: &[u8], suffix: bool) {
        match name_entry(name, suffix) {
            Some(entry) => self.push(entry),
            None => self.skipped += 1,
        }
    }

    /// A rule that turns out to depend on more than the name takes its names
    /// back: [`Found::take_back`].
    fn mark(&self) -> (usize, u64) {
        (self.entries.len(), self.skipped)
    }

    fn take_back(&mut self, (entries, skipped): (usize, u64)) {
        self.entries.truncate(entries);
        self.skipped = skipped + 1;
    }

    /// Settles the bare names: those names only, or with what is under them.
    fn settle(&mut self, only: bool) {
        let mut bare = std::mem::take(&mut self.bare);
        if only {
            bare.iter_mut().for_each(|entry| *entry = exact(*entry));
        }
        if self.entries.is_empty() {
            self.entries = bare;
        } else {
            self.entries.append(&mut bare);
        }
    }

    fn check(&self) -> Result<()> {
        if self.full {
            return Err(format!("the list has more than {MAX_ENTRIES} entries"));
        }
        if self.walked > MAX_WALK {
            return Err("the names in the rule set are too long together".to_string());
        }
        Ok(())
    }
}

enum Kind {
    Text(text::Text),
    Json(json::Json),
    Srs(Vec<u8>),
    Mrs(Vec<u8>),
    Geosite(geosite::Geosite),
}

/// Reads a list fed in parts of any size.
pub struct Reader {
    category: String,
    head: Vec<u8>,
    kind: Option<Kind>,
    found: Found,
}

impl Reader {
    /// `category` names the categories of a geosite.dat to read; the other
    /// formats have none.
    pub fn new(category: &str) -> Reader {
        Reader { category: category.to_string(), head: Vec::new(), kind: None, found: Found::default() }
    }

    pub fn feed(&mut self, mut part: &[u8]) -> Result<()> {
        if self.kind.is_none() {
            let (head, rest) = part.split_at(part.len().min(HEAD - self.head.len()));
            self.head.extend_from_slice(head);
            if self.head.len() < HEAD {
                return Ok(());
            }
            self.start()?;
            part = rest;
        }
        self.pass(part)
    }

    /// The end of the list. An error when it ends early or its format has
    /// something wrong with it.
    pub fn finish(&mut self) -> Result<Found> {
        if self.kind.is_none() {
            self.start()?;
        }
        let found = &mut self.found;
        match &mut self.kind {
            Some(Kind::Text(text)) => text.finish(found),
            Some(Kind::Json(json)) => json.finish()?,
            Some(Kind::Srs(data)) => packed::srs(&std::mem::take(data), found)?,
            Some(Kind::Mrs(data)) => packed::mrs(std::mem::take(data), found)?,
            Some(Kind::Geosite(geosite)) => geosite.finish()?,
            None => {}
        }
        found.check()?;
        Ok(std::mem::take(found))
    }

    /// Everything asked for has been read: the rest of the file is of no use.
    pub fn complete(&self) -> bool {
        matches!(&self.kind, Some(Kind::Geosite(geosite)) if geosite.complete())
    }

    /// The largest file of this format.
    pub fn max_file(&self) -> u64 {
        match self.kind {
            Some(Kind::Srs(_) | Kind::Mrs(_)) => MAX_PACKED,
            _ => MAX_FILE,
        }
    }

    /// The format as the page names it; empty while it is not known.
    pub fn format(&self) -> &'static str {
        match &self.kind {
            Some(Kind::Text(text)) if text.yaml() => "yaml",
            Some(Kind::Text(_)) => "text",
            Some(Kind::Json(_)) => "json",
            Some(Kind::Srs(_)) => "srs",
            Some(Kind::Mrs(_)) => "mrs",
            Some(Kind::Geosite(_)) => "geosite",
            None => "",
        }
    }

    /// Whether a file of `size` bytes that starts with `head` can be a list
    /// at all, told before the file is kept. Reading it tells the rest.
    pub fn check_start(head: &[u8], size: u64) -> Result<()> {
        if size == 0 {
            return Err("the file is empty".to_string());
        }
        let head = &head[..head.len().min(HEAD)];
        // Any category: which one is wanted is not known yet.
        let mut reader = Reader::new("cn");
        reader.head = head.to_vec();
        reader.start()?;
        let limit = reader.max_file();
        if size > limit {
            return Err(too_large(limit));
        }
        if matches!(reader.kind, Some(Kind::Text(_))) {
            let start = head.trim_ascii_start();
            let page = |tag: &[u8]| start.len() >= tag.len() && start[..tag.len()].eq_ignore_ascii_case(tag);
            if head.contains(&0) || start.starts_with(b"PK\x03\x04") {
                return Err("the file is in no format that is known here".to_string());
            }
            if page(b"<!doctype") || page(b"<html") {
                return Err("the file is a web page, not a list".to_string());
            }
        }
        Ok(())
    }

    fn start(&mut self) -> Result<()> {
        let head = std::mem::take(&mut self.head);
        let head = head.strip_prefix(b"\xef\xbb\xbf").unwrap_or(&head);
        // A control character follows each of these: no text has that.
        let kind = if head.starts_with(b"SRS") && head.get(3).is_some_and(|version| *version < b'\t') {
            Kind::Srs(Vec::new())
        } else if head.starts_with(&packed::ZSTD_MAGIC) {
            Kind::Mrs(Vec::new())
        } else if head.starts_with(b"\x1f\x8b") {
            return Err("the list is a gzip file, which is not supported".to_string());
        } else if geosite::starts(head) {
            Kind::Geosite(geosite::Geosite::new(&self.category)?)
        } else if head.trim_ascii_start().starts_with(b"{") {
            Kind::Json(json::Json::default())
        } else {
            Kind::Text(text::Text::default())
        };
        self.kind = Some(kind);
        self.pass(head)
    }

    fn pass(&mut self, part: &[u8]) -> Result<()> {
        match &mut self.kind {
            Some(Kind::Text(text)) => text.feed(part, &mut self.found),
            Some(Kind::Json(json)) => json.feed(part, &mut self.found)?,
            Some(Kind::Srs(data) | Kind::Mrs(data)) => {
                if (data.len() + part.len()) as u64 > MAX_PACKED {
                    return Err(too_large(MAX_PACKED));
                }
                data.extend_from_slice(part);
            }
            Some(Kind::Geosite(geosite)) => geosite.feed(part, &mut self.found)?,
            None => {}
        }
        self.found.check()
    }
}

pub fn too_large(limit: u64) -> String {
    format!("the list is larger than {} MiB", limit >> 20)
}

#[cfg(test)]
pub mod tests;
