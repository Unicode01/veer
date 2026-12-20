//! The last queries, for the page. They are kept in this process's memory
//! and nowhere else: a ring of [`CAPACITY`] entries that exists only while
//! the log is on. An entry takes the place of the oldest with its buffer, so
//! a full ring allocates nothing.

use std::collections::VecDeque;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use veer_plugin::{json, Value};

use crate::cache::Route;
use crate::server::Source;
use crate::wire;

pub const CAPACITY: usize = 1000;
/// The most entries one request gets, and the most text: an action's result
/// may have 64 KiB.
pub const MAX_PAGE: usize = 100;
const MAX_PAGE_BYTES: usize = 48 * 1024;

/// One answered query, as the server hands it over.
pub struct Seen<'a> {
    pub client: IpAddr,
    /// The name asked for, in wire form and lower case.
    pub name: &'a [u8],
    pub qtype: u16,
    pub rcode: u8,
    pub source: Source,
    pub route: Route,
    /// The upstream server that answered.
    pub server: Option<Arc<str>>,
    pub micros: u32,
    /// For the answer of a group marked `through_exit`: its addresses, and
    /// how many of them vpn_core's table has.
    pub exit: Option<(usize, usize)>,
}

struct Entry {
    sequence: u64,
    /// Milliseconds since the Unix epoch.
    time: u64,
    client: IpAddr,
    name: Vec<u8>,
    qtype: u16,
    rcode: u8,
    source: Source,
    rule: Option<Arc<str>>,
    group: Option<Arc<str>>,
    server: Option<Arc<str>>,
    micros: u32,
    exit: Option<(u8, u8)>,
}

/// Which entries a request wants.
#[derive(Clone, Debug, Default)]
pub struct Wanted {
    /// Part of a name, of a client's address or of a rule set's key, in
    /// lower case.
    pub search: String,
    /// Rule sets that are meant by `search`, too: the log knows their keys,
    /// the page their names.
    pub rules: Vec<String>,
    /// The sources wanted; empty wants all.
    pub sources: Vec<Source>,
    /// Only entries older than this one.
    pub before: Option<u64>,
    pub limit: usize,
}

#[derive(Default)]
pub struct QueryLog {
    on: bool,
    entries: VecDeque<Entry>,
    sequence: u64,
    /// The keys of the rule sets and groups in force, by their places.
    rules: Vec<Arc<str>>,
    groups: Vec<Arc<str>>,
}

impl QueryLog {
    pub fn on(&self) -> bool {
        self.on
    }

    pub fn configure<'a>(&mut self, on: bool, rules: impl Iterator<Item = &'a str>, groups: impl Iterator<Item = &'a str>) {
        self.on = on;
        self.rules = rules.map(Arc::from).collect();
        self.groups = groups.map(Arc::from).collect();
        if !on {
            self.entries = VecDeque::new();
        }
    }

    pub fn clear(&mut self) -> usize {
        let dropped = self.entries.len();
        self.entries = VecDeque::new();
        dropped
    }

    pub fn add(&mut self, seen: Seen) {
        if !self.on {
            return;
        }
        let mut name = if self.entries.len() >= CAPACITY { self.entries.pop_front().map(|entry| entry.name).unwrap_or_default() } else { Vec::new() };
        name.clear();
        name.extend_from_slice(seen.name);
        self.sequence += 1;
        let asked = matches!(seen.source, Source::Cache | Source::Stale | Source::Upstream | Source::Failed);
        self.entries.push_back(Entry {
            sequence: self.sequence,
            time: SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |since| since.as_millis() as u64),
            client: seen.client,
            name,
            qtype: seen.qtype,
            rcode: seen.rcode,
            source: seen.source,
            rule: self.rules.get(seen.route.rule as usize).cloned(),
            group: self.groups.get(seen.route.group as usize).filter(|_| asked).cloned(),
            server: seen.server,
            micros: seen.micros,
            exit: seen.exit.map(|(addresses, held)| (addresses.min(255) as u8, held.min(255) as u8)),
        });
    }

    /// The newest entries that are wanted, newest first. `next` is the
    /// `before` of the request for those after them, or null.
    pub fn page(&self, wanted: &Wanted) -> Value {
        let limit = wanted.limit.clamp(1, MAX_PAGE);
        let (mut found, mut bytes, mut next) = (Vec::new(), 0, None);
        for entry in self.entries.iter().rev() {
            if wanted.before.is_some_and(|before| entry.sequence >= before) || !(wanted.sources.is_empty() || wanted.sources.contains(&entry.source)) {
                continue;
            }
            let name = wire::name_text(&entry.name, 0).unwrap_or_default();
            let matches = wanted.search.is_empty()
                || name.contains(&wanted.search)
                || entry.client.to_string().contains(&wanted.search)
                || entry.rule.as_ref().is_some_and(|rule| rule.to_ascii_lowercase().contains(&wanted.search) || wanted.rules.iter().any(|key| **key == **rule));
            if !matches {
                continue;
            }
            if found.len() == limit || bytes > MAX_PAGE_BYTES {
                next = found.last().map(|(sequence, _)| *sequence);
                break;
            }
            let json = entry.json(&name);
            bytes += json.to_string().len();
            found.push((entry.sequence, json));
        }
        json!({
            "enabled": self.on,
            "capacity": CAPACITY,
            "total": self.entries.len(),
            "entries": found.into_iter().map(|(_, json)| json).collect::<Vec<_>>(),
            "next": next,
        })
    }
}

impl Entry {
    fn json(&self, name: &str) -> Value {
        json!({
            "sequence": self.sequence,
            "time": self.time,
            "client": self.client.to_string(),
            "name": name,
            "type": wire::type_text(self.qtype),
            "rcode": wire::rcode_text(self.rcode),
            "source": self.source.as_str(),
            "rule": self.rule.as_deref(),
            "upstream": self.group.as_deref(),
            "server": self.server.as_deref(),
            "elapsed_ms": self.micros as f64 / 1000.0,
            "exit": self.exit.map(|(addresses, held)| json!({"addresses": addresses, "kept": held})),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cache::NO_RULE;

    fn seen(name: &[u8], source: Source, rule: u16) -> Seen<'_> {
        Seen {
            client: "192.168.1.7".parse().unwrap(),
            name,
            qtype: wire::TYPE_A,
            rcode: 0,
            source,
            route: Route { group: 1, rule },
            server: None,
            micros: 1500,
            exit: None,
        }
    }

    fn names(page: &Value) -> Vec<String> {
        page["entries"].as_array().unwrap().iter().map(|entry| entry["name"].as_str().unwrap().to_string()).collect()
    }

    fn log() -> QueryLog {
        let mut log = QueryLog::default();
        log.configure(true, ["ads", "cn"].into_iter(), ["default", "vpn"].into_iter());
        log
    }

    #[test]
    fn it_keeps_the_last_entries_and_gives_them_in_parts() {
        let mut log = log();
        for n in 0..CAPACITY + 5 {
            log.add(seen(&wire::name_from_text(&format!("n{n}.example")).unwrap(), Source::Upstream, NO_RULE));
        }
        let page = log.page(&Wanted { limit: 2, ..Wanted::default() });
        assert_eq!((page["total"].as_u64(), page["capacity"].as_u64()), (Some(1000), Some(1000)));
        assert_eq!(names(&page), ["n1004.example", "n1003.example"]);
        let more = log.page(&Wanted { limit: 2, before: page["next"].as_u64(), ..Wanted::default() });
        assert_eq!(names(&more), ["n1002.example", "n1001.example"]);
        let last = log.page(&Wanted { limit: 100, before: Some(7), ..Wanted::default() });
        assert_eq!((names(&last), &last["next"]), (vec!["n5.example".to_string()], &Value::Null));
        // Turned off it holds nothing and takes nothing.
        log.configure(false, std::iter::empty(), std::iter::empty());
        log.add(seen(&wire::name_from_text("x.example").unwrap(), Source::Upstream, NO_RULE));
        let off = log.page(&Wanted::default());
        assert_eq!((off["enabled"].as_bool(), off["total"].as_u64()), (Some(false), Some(0)));
    }

    #[test]
    fn it_is_searched_by_name_client_rule_and_source() {
        let mut log = log();
        let [a, b, c] = ["a.example", "ads.test", "b.example"].map(|name| wire::name_from_text(name).unwrap());
        log.add(seen(&a, Source::Cache, NO_RULE));
        log.add(Seen { client: "fd00::9".parse().unwrap(), rcode: 3, ..seen(&b, Source::Blocked, 0) });
        log.add(Seen { server: Some("tls://dns.example".into()), exit: Some((2, 1)), ..seen(&c, Source::Upstream, 1) });
        let find = |search: &str, sources: &[Source]| names(&log.page(&Wanted { search: search.to_string(), sources: sources.to_vec(), rules: Vec::new(), before: None, limit: 50 }));
        assert_eq!(find("", &[]), ["b.example", "ads.test", "a.example"]);
        assert_eq!(find(".example", &[]), ["b.example", "a.example"]);
        assert_eq!(find("fd00", &[]), ["ads.test"]);
        assert_eq!(find("cn", &[]), ["b.example"], "by the rule set");
        assert_eq!(find("", &[Source::Blocked, Source::Cache]), ["ads.test", "a.example"]);
        assert_eq!(find("nothing", &[]), Vec::<String>::new());
        let page = log.page(&Wanted { limit: 50, ..Wanted::default() });
        let mut entry = page["entries"][0].clone();
        assert!(entry["time"].take().as_u64().unwrap() > 1_700_000_000_000);
        assert_eq!(
            entry,
            json!({"sequence": 3, "time": null, "client": "192.168.1.7", "name": "b.example", "type": "A", "rcode": "NOERROR", "source": "upstream", "rule": "cn", "upstream": "vpn",
                "server": "tls://dns.example", "elapsed_ms": 1.5, "exit": {"addresses": 2, "kept": 1}})
        );
        let blocked = &page["entries"][1];
        assert_eq!((blocked["rule"].as_str(), &blocked["upstream"], blocked["rcode"].as_str()), (Some("ads"), &Value::Null, Some("NXDOMAIN")));
    }

    #[test]
    fn a_page_of_long_names_stays_small_enough() {
        let mut log = log();
        let name = wire::name_from_text(&["x".repeat(61).as_str(); 4].join(".")).unwrap();
        for _ in 0..200 {
            log.add(seen(&name, Source::Upstream, 1));
        }
        let mut wanted = Wanted { limit: MAX_PAGE, ..Wanted::default() };
        let mut got = 0;
        loop {
            let page = log.page(&wanted);
            assert!(page.to_string().len() < 56 * 1024);
            got += names(&page).len();
            wanted.before = page["next"].as_u64();
            if wanted.before.is_none() {
                break;
            }
        }
        assert_eq!(got, 200);
    }
}
