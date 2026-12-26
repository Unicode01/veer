//! Lists of lines, and the YAML lists of Clash and Mihomo.

use super::Found;
use crate::rules::name_entry;

/// A longer line is skipped without being kept.
pub const MAX_LINE: usize = 4096;

/// How a line was read.
#[derive(Debug, PartialEq, Eq)]
enum Line {
    /// Blank or a comment.
    Nothing,
    Entries,
    Skipped,
}

/// Names a hosts file lists for the machine itself.
const HOSTS_OWN_NAMES: [&[u8]; 11] = [
    b"localhost",
    b"localhost.localdomain",
    b"local",
    b"broadcasthost",
    b"ip6-localhost",
    b"ip6-loopback",
    b"ip6-localnet",
    b"ip6-mcastprefix",
    b"ip6-allnodes",
    b"ip6-allrouters",
    b"ip6-allhosts",
];

/// Reads lines fed in chunks of any size. A line cut by the end of a chunk
/// waits for the rest.
#[derive(Default)]
pub struct Text {
    carry: Vec<u8>,
    /// Inside a line that is too long, until its end.
    discarding: bool,
    /// Set once the list is YAML: whether its items are rules.
    yaml: Option<bool>,
    /// A `+.name` was there.
    plus: bool,
}

impl Text {
    pub fn yaml(&self) -> bool {
        self.yaml.is_some()
    }

    #[cfg(test)]
    pub fn carried(&self) -> usize {
        self.carry.len()
    }

    pub fn feed(&mut self, mut chunk: &[u8], found: &mut Found) {
        while !chunk.is_empty() {
            let (line, rest, ended) = match chunk.iter().position(|&byte| byte == b'\n') {
                Some(at) => (&chunk[..at], &chunk[at + 1..], true),
                None => (chunk, &chunk[chunk.len()..], false),
            };
            chunk = rest;
            if self.discarding {
                self.discarding = !ended;
                continue;
            }
            if self.carry.len() + line.len() > MAX_LINE {
                self.carry.clear();
                found.skipped += 1;
                self.discarding = !ended;
                continue;
            }
            if !ended {
                self.carry.extend_from_slice(line);
                break;
            }
            if self.carry.is_empty() {
                self.line(line, found);
            } else {
                let mut whole = std::mem::take(&mut self.carry);
                whole.extend_from_slice(line);
                self.line(&whole, found);
                whole.clear();
                self.carry = whole;
            }
        }
    }

    /// The end of the list: a last line without a newline counts. Bare names
    /// are the name alone in the lists of Clash and Mihomo, which write
    /// `+.name` for a name and everything under it.
    pub fn finish(&mut self, found: &mut Found) {
        let last = std::mem::take(&mut self.carry);
        if !std::mem::take(&mut self.discarding) {
            self.line(&last, found);
        }
        found.settle(self.yaml() || self.plus);
    }

    fn line(&mut self, line: &[u8], found: &mut Found) {
        if self.read_line(line, found) == Line::Skipped {
            found.skipped += 1;
        }
    }

    fn read_line(&mut self, line: &[u8], found: &mut Found) -> Line {
        let line = line.trim_ascii();
        if line.is_empty() || matches!(line[0], b'#' | b'!' | b'[' | b';') || line.starts_with(b"//") || line == b"---" {
            return Line::Nothing;
        }
        if matches!(without_comment(line), b"payload:" | b"rules:") {
            self.yaml = Some(true);
            return Line::Nothing;
        }
        match self.yaml {
            None => self.rule(without_comment(line), found),
            Some(true) if line[0] == b'-' => self.rule(scalar(&line[1..]), found),
            // The items of another key.
            Some(_) if line[0] == b'-' => Line::Nothing,
            Some(_) if line.contains(&b':') => {
                self.yaml = Some(false);
                Line::Nothing
            }
            Some(_) => Line::Skipped,
        }
    }

    fn rule(&mut self, line: &[u8], found: &mut Found) -> Line {
        if let Some(rule) = line.strip_prefix(b"@@||") {
            return adblock(rule, true, found);
        }
        if let Some(rule) = line.strip_prefix(b"||") {
            return adblock(rule, false, found);
        }
        for prefix in [&b"address="[..], b"server=", b"local="] {
            if let Some(rest) = line.strip_prefix(prefix) {
                return dnsmasq(rest, found);
            }
        }
        // The lists of v2fly's releases put commas into what follows a name.
        let v2fly = [(&b"full:"[..], false), (b"domain:", true)].into_iter().find_map(|(prefix, suffix)| Some((line.strip_prefix(prefix)?, suffix)));
        if let (None, Some(at)) = (v2fly, line.iter().position(|&byte| byte == b',')) {
            return classical(&line[..at], &line[at + 1..], found);
        }
        let line = v2fly.map_or(line, |(line, _)| line);
        let mut words = line.split(|byte| byte.is_ascii_whitespace()).filter(|word| !word.is_empty());
        let Some(first) = words.next() else {
            return Line::Skipped;
        };
        if matches!(first, b"0.0.0.0" | b"127.0.0.1" | b"::" | b"::1") {
            return hosts(words, found);
        }
        // v2fly's lists: attributes (`@ads`) and groups (`&google`) follow
        // the name.
        if words.any(|word| !matches!(word[0], b'@' | b'&')) {
            return Line::Skipped;
        }
        if let Some((_, suffix)) = v2fly {
            // `name:@ads,@cn` in the lists of its releases.
            let name = first.split(|&byte| byte == b':').next().unwrap_or(first);
            return entry(name, suffix, found);
        }
        if let Some(name) = first.strip_prefix(b"+.") {
            let line = entry(name, true, found);
            self.plus |= line == Line::Entries;
            return line;
        }
        if let Some(name) = first.strip_prefix(b"*.").or_else(|| first.strip_prefix(b".")) {
            return entry(name, true, found);
        }
        match name_entry(first, true) {
            Some(entry) => {
                if found.room() {
                    found.bare.push(entry);
                }
                Line::Entries
            }
            None => Line::Skipped,
        }
    }
}

fn entry(name: &[u8], suffix: bool, found: &mut Found) -> Line {
    match name_entry(name, suffix) {
        Some(entry) => {
            found.push(entry);
            Line::Entries
        }
        None => Line::Skipped,
    }
}

/// The line without a comment after its content: ` # …`.
fn without_comment(line: &[u8]) -> &[u8] {
    match line.windows(2).position(|pair| pair[0].is_ascii_whitespace() && pair[1] == b'#') {
        Some(at) => line[..at].trim_ascii(),
        None => line,
    }
}

/// The text of a YAML list item, without quotes or a comment after it.
fn scalar(item: &[u8]) -> &[u8] {
    let item = item.trim_ascii();
    match item.first() {
        Some(quote @ (b'\'' | b'"')) => item[1..].split(|byte| byte == quote).next().unwrap_or(b"").trim_ascii(),
        _ => without_comment(item),
    }
}

/// `||name^` and `||name^$important`: the name and everything under it.
fn adblock(rule: &[u8], exception: bool, found: &mut Found) -> Line {
    let Some(name) = rule.strip_suffix(b"^$important").or_else(|| rule.strip_suffix(b"^")) else {
        return Line::Skipped;
    };
    if !exception {
        return entry(name, true, found);
    }
    match name_entry(name, true) {
        Some(entry) => {
            if found.room() {
                found.exceptions.push(entry);
            }
            Line::Entries
        }
        None => Line::Skipped,
    }
}

/// `/a.com/b.com/target`: every name between the slashes.
fn dnsmasq(rest: &[u8], found: &mut Found) -> Line {
    let Some(rest) = rest.strip_prefix(b"/") else {
        return Line::Skipped;
    };
    let Some(end) = rest.iter().rposition(|&byte| byte == b'/') else {
        return Line::Skipped;
    };
    let names = || rest[..end].split(|&byte| byte == b'/').map(|name| name_entry(name.strip_prefix(b"*.").or_else(|| name.strip_prefix(b".")).unwrap_or(name), true));
    if names().any(|name| name.is_none()) {
        return Line::Skipped;
    }
    names().flatten().for_each(|entry| found.push(entry));
    Line::Entries
}

/// `DOMAIN-SUFFIX,example.com,Proxy` of Clash, Mihomo and Surge, and
/// `host-suffix, example.com, proxy` of Quantumult X. Rules about anything
/// but a name are left out.
fn classical(kind: &[u8], rest: &[u8], found: &mut Found) -> Line {
    let kind = kind.trim_ascii();
    let is = |name: &[u8]| kind.eq_ignore_ascii_case(name);
    let suffix = is(b"DOMAIN-SUFFIX") || is(b"HOST-SUFFIX");
    if !suffix && !is(b"DOMAIN") && !is(b"HOST") {
        return Line::Skipped;
    }
    let name = rest.split(|&byte| byte == b',').next().unwrap_or(rest).trim_ascii();
    // `name // a comment`
    let name = name.split(|byte| byte.is_ascii_whitespace()).next().unwrap_or(name);
    entry(if suffix { name.strip_prefix(b".").unwrap_or(name) } else { name }, suffix, found)
}

/// The names after a hosts file's address, each one alone.
fn hosts<'a>(names: impl Iterator<Item = &'a [u8]>, found: &mut Found) -> Line {
    let mut line = Line::Nothing;
    for name in names {
        if HOSTS_OWN_NAMES.iter().any(|own| own.eq_ignore_ascii_case(name)) || name == b"0.0.0.0" {
            continue;
        }
        match name_entry(name, false) {
            Some(entry) => {
                found.push(entry);
                line = Line::Entries;
            }
            None if line == Line::Nothing => line = Line::Skipped,
            None => {}
        }
    }
    line
}
