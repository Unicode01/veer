//! Fits a core's control API answer into one page result (DESIGN-V2.md
//! §2.3.4).
//!
//! A core answers whole lists: every open connection, every rule, every
//! proxy with its delay history. The plugin fetches up to the host's large
//! response limit and gives the page a bounded result instead: lists are
//! filtered, sorted and paged, proxies lose their history, and an answer
//! that still does not fit comes back as `truncated` (runtime_query results
//! are bounded at 64 KiB including escaping).

use std::cmp::Ordering;

use veer_plugin::js::{self, get as g};
use veer_plugin::{json, Map, Result, Value};

use crate::fail;

/// The most one result holds, as JSON text.
pub const BUDGET: usize = 56 * 1024;
const PAGE_DEFAULT: usize = 100;
const PAGE_MAX: usize = 500;
/// Long strings (a rule payload, a host name) are cut here.
const FIELD_MAX: usize = 512;
const CHAIN_MAX: usize = 16;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum Sort {
    /// The order the core answers in.
    #[default]
    Core,
    /// Most recently opened first.
    Newest,
    /// Most bytes (both directions) first.
    Traffic,
}

/// What part of a list the page asks for.
#[derive(Debug, Default, Clone)]
pub struct Page {
    pub offset: usize,
    pub limit: usize,
    /// Lowercased; empty matches everything.
    pub filter: String,
    pub sort: Sort,
    /// `/proxies`: only the groups (entries with members), not every node.
    pub groups_only: bool,
}

impl Page {
    pub fn parse(payload: &Value) -> Result<Page> {
        let count = |key: &str, max: usize, fallback: usize| -> Result<usize> {
            let value = g(payload, key);
            if value.is_null() {
                return Ok(fallback);
            }
            let n = js::number(value);
            if !n.is_finite() || n.fract() != 0.0 || n < 0.0 || n > max as f64 {
                return Err(fail("core_api_denied", &format!("{key} must be a whole number from 0 to {max}")));
            }
            Ok(n as usize)
        };
        let filter = js::string(js::or(g(payload, "filter"), &json!("")));
        if filter.chars().count() > 256 || filter.chars().any(char::is_control) {
            return Err(fail("core_api_denied", "The filter must be at most 256 characters"));
        }
        let sort = match js::string(js::or(g(payload, "sort"), &json!(""))).as_str() {
            "" | "core" => Sort::Core,
            "newest" => Sort::Newest,
            "traffic" => Sort::Traffic,
            _ => return Err(fail("core_api_denied", "Sort must be core, newest or traffic")),
        };
        Ok(Page {
            offset: count("offset", 1_000_000, 0)?,
            limit: count("limit", PAGE_MAX, PAGE_DEFAULT)?,
            filter: filter.trim().to_lowercase(),
            sort,
            groups_only: js::truthy(g(payload, "groups_only")),
        })
    }
}

/// The page result for one answer and whether it was dropped as too large.
pub fn shape(path: &[String], body: &str, page: &Page) -> (Value, bool) {
    let parsed = match serde_json::from_str::<Value>(body) {
        Ok(value) => value,
        Err(_) if body.is_empty() => return (Value::Null, false),
        Err(_) => return (json!(clip(body, 2000)), false),
    };
    let p: Vec<&str> = path.iter().map(String::as_str).collect();
    let shaped = match p.as_slice() {
        ["connections"] => connections(parsed, page),
        ["rules"] => rules(parsed, page),
        ["proxies"] | ["group"] => proxies(parsed, page.groups_only),
        ["proxies", _] | ["group", _] => proxy(parsed),
        ["providers", "proxies"] => providers(parsed),
        ["providers", "proxies", _] => provider(parsed),
        _ => parsed,
    };
    if size(&shaped) > BUDGET {
        (Value::Null, true)
    } else {
        (shaped, false)
    }
}

fn size(value: &Value) -> usize {
    serde_json::to_string(value).map(|s| s.len()).unwrap_or(usize::MAX)
}

fn clip(text: &str, max: usize) -> String {
    text.chars().take(max).collect()
}

fn take_array(value: &mut Value, key: &str) -> Vec<Value> {
    match value.get_mut(key).map(Value::take) {
        Some(Value::Array(items)) => items,
        _ => Vec::new(),
    }
}

/// Copies `keys` that hold a string (cut to FIELD_MAX), number or bool.
fn pick(from: &Value, keys: &[&str]) -> Map<String, Value> {
    let mut out = Map::new();
    for key in keys {
        match from.get(*key) {
            Some(Value::String(s)) => {
                out.insert((*key).into(), json!(clip(s, FIELD_MAX)));
            }
            Some(v @ (Value::Number(_) | Value::Bool(_))) => {
                out.insert((*key).into(), v.clone());
            }
            _ => {}
        }
    }
    out
}

fn strings(value: Option<&Value>, max: usize) -> Value {
    Value::Array(value.and_then(Value::as_array).map(|items| items.iter().take(max).map(|s| json!(clip(&js::string(s), FIELD_MAX)))).into_iter().flatten().collect())
}

/// Filters, sorts and pages `items`, keeping as many as fit in the budget
/// next to `head`. Returns the result with total, matched, offset, partial.
fn paged(mut head: Map<String, Value>, list_key: &str, items: Vec<Value>, page: &Page, haystack: impl Fn(&Value) -> String, compact: impl Fn(Value) -> Value) -> Value {
    let total = items.len();
    let matched: Vec<Value> = if page.filter.is_empty() { items } else { items.into_iter().filter(|item| haystack(item).to_lowercase().contains(&page.filter)).collect() };
    head.insert("total".into(), json!(total));
    head.insert("matched".into(), json!(matched.len()));
    head.insert("offset".into(), json!(page.offset));
    head.insert("partial".into(), json!(false));
    let mut used = size(&Value::Object(head.clone())) + list_key.len() + 8;
    let mut shown = Vec::new();
    let mut partial = false;
    for item in matched.into_iter().skip(page.offset).take(page.limit) {
        let item = compact(item);
        let n = size(&item) + 1;
        if used + n > BUDGET {
            partial = true;
            break;
        }
        used += n;
        shown.push(item);
    }
    head.insert("partial".into(), json!(partial));
    head.insert(list_key.into(), Value::Array(shown));
    Value::Object(head)
}

fn connection_traffic(c: &Value) -> f64 {
    js::number(g(c, "upload")).max(0.0) + js::number(g(c, "download")).max(0.0)
}

fn connections(mut answer: Value, page: &Page) -> Value {
    let mut items = take_array(&mut answer, "connections");
    match page.sort {
        Sort::Core => {}
        // RFC 3339 times from one core sort as text (same zone; a missing
        // fraction sorts before any fraction).
        Sort::Newest => items.sort_by(|a, b| js::string(g(b, "start")).cmp(&js::string(g(a, "start")))),
        Sort::Traffic => items.sort_by(|a, b| connection_traffic(b).partial_cmp(&connection_traffic(a)).unwrap_or(Ordering::Equal)),
    }
    let head = pick(&answer, &["uploadTotal", "downloadTotal", "memory"]);
    paged(
        head,
        "connections",
        items,
        page,
        |c| {
            let m = g(c, "metadata");
            let mut parts: Vec<String> = ["host", "sniffHost", "destinationIP", "destinationPort", "sourceIP", "process"].iter().map(|k| js::string(g(m, k))).collect();
            parts.extend(["rule", "rulePayload"].iter().map(|k| js::string(g(c, k))));
            parts.extend(g(c, "chains").as_array().into_iter().flatten().map(js::string));
            parts.join(" ")
        },
        |c| {
            let mut out = pick(&c, &["id", "upload", "download", "start", "rule", "rulePayload"]);
            out.insert("chains".into(), strings(c.get("chains"), CHAIN_MAX));
            let meta = pick(g(&c, "metadata"), &["network", "type", "sourceIP", "sourcePort", "destinationIP", "destinationPort", "host", "sniffHost", "process", "inboundName"]);
            out.insert("metadata".into(), Value::Object(meta));
            Value::Object(out)
        },
    )
}

fn rules(mut answer: Value, page: &Page) -> Value {
    let items = take_array(&mut answer, "rules");
    paged(
        Map::new(),
        "rules",
        items,
        page,
        |r| ["type", "payload", "proxy"].iter().map(|k| js::string(g(r, k))).collect::<Vec<_>>().join(" "),
        |r| Value::Object(pick(&r, &["type", "payload", "proxy", "size"])),
    )
}

fn is_group(p: &Value) -> bool {
    p.get("all").is_some_and(Value::is_array)
}

/// One proxy without its delay history: the last delay stays as `delay`.
fn compact_proxy(p: &Value) -> Value {
    if !p.is_object() {
        return p.clone();
    }
    let mut out = pick(p, &["name", "type", "now", "udp", "alive", "hidden", "icon", "testUrl", "fixed"]);
    if is_group(p) {
        out.insert("all".into(), strings(p.get("all"), usize::MAX));
    }
    if let Some(last) = g(p, "history").as_array().and_then(|h| h.last()) {
        out.insert("delay".into(), json!(js::number(g(last, "delay"))));
    }
    Value::Object(out)
}

fn proxy(answer: Value) -> Value {
    compact_proxy(&answer)
}

fn proxies(mut answer: Value, groups_only: bool) -> Value {
    let keep = |p: &Value| !groups_only || is_group(p);
    match answer.get_mut("proxies").map(Value::take) {
        // Mihomo /proxies: name -> proxy.
        Some(Value::Object(map)) => json!({"proxies": map.into_iter().filter(|(_, p)| keep(p)).map(|(name, p)| (name, compact_proxy(&p))).collect::<Map<String, Value>>()}),
        // Mihomo /group: a list of groups.
        Some(Value::Array(items)) => json!({"proxies": items.iter().filter(|p| keep(p)).map(compact_proxy).collect::<Vec<_>>()}),
        Some(other) => {
            answer["proxies"] = other;
            answer
        }
        None => answer,
    }
}

fn provider(answer: Value) -> Value {
    if !answer.is_object() {
        return answer;
    }
    let mut out = pick(&answer, &["name", "type", "vehicleType", "updatedAt", "testUrl"]);
    out.insert("proxies".into(), Value::Array(g(&answer, "proxies").as_array().into_iter().flatten().map(compact_proxy).collect()));
    Value::Object(out)
}

fn providers(mut answer: Value) -> Value {
    match answer.get_mut("providers").map(Value::take) {
        Some(Value::Object(map)) => json!({"providers": map.into_iter().map(|(name, p)| (name, provider(p))).collect::<Map<String, Value>>()}),
        Some(other) => {
            answer["providers"] = other;
            answer
        }
        None => answer,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn path(p: &str) -> Vec<String> {
        p.split('/').map(str::to_string).collect()
    }

    fn conn(i: usize) -> Value {
        json!({"id": format!("c{i}"), "upload": i, "download": i * 10, "start": format!("2026-12-16T10:00:{:02}+08:00", i % 60),
            "chains": ["node", "Proxy"], "rule": "MATCH", "rulePayload": "",
            "metadata": {"network": "tcp", "type": "HTTP", "sourceIP": "192.168.1.2", "sourcePort": "50000", "destinationIP": "1.1.1.1",
                "destinationPort": "443", "host": format!("host{i}.example.com"), "dnsMode": "normal", "processPath": "/x"}})
    }

    #[test]
    fn a_large_connection_list_is_paged_inside_the_budget() {
        let body = json!({"uploadTotal": 7, "downloadTotal": 9, "memory": 1, "connections": (0..20000).map(conn).collect::<Vec<_>>()}).to_string();
        assert!(body.len() > 4 << 20, "the answer is several MiB");
        let page = Page::parse(&json!({"limit": 500})).unwrap();
        let (data, truncated) = shape(&path("connections"), &body, &page);
        assert!(!truncated);
        assert!(size(&data) <= BUDGET, "{}", size(&data));
        assert_eq!(data["uploadTotal"], 7);
        assert_eq!(data["downloadTotal"], 9);
        assert_eq!(data["total"], 20000);
        assert_eq!(data["matched"], 20000);
        assert_eq!(data["partial"], true, "500 connections do not fit; the page says so");
        let shown = data["connections"].as_array().unwrap();
        assert!(shown.len() > 100 && shown.len() < 500, "{}", shown.len());
        assert_eq!(shown[0]["id"], "c0");
        assert!(shown[0]["metadata"].get("processPath").is_none() && shown[0]["metadata"]["host"] == "host0.example.com");
    }

    #[test]
    fn connections_filter_sort_and_offset() {
        let body = json!({"uploadTotal": 1, "downloadTotal": 2, "connections": (0..50).map(conn).collect::<Vec<_>>()}).to_string();
        let page = Page::parse(&json!({"filter": "HOST4", "limit": 3, "offset": 1, "sort": "traffic"})).unwrap();
        let (data, _) = shape(&path("connections"), &body, &page);
        // host4, host40..host49 match: 11, by traffic 49, 48, ... skipping the first.
        assert_eq!(data["matched"], 11);
        let ids: Vec<String> = data["connections"].as_array().unwrap().iter().map(|c| js::string(&c["id"])).collect();
        assert_eq!(ids, ["c48", "c47", "c46"]);
        assert_eq!(data["partial"], false);
        let (newest, _) = shape(&path("connections"), &body, &Page::parse(&json!({"sort": "newest", "limit": 1})).unwrap());
        assert_eq!(newest["connections"][0]["id"], "c49");
        let (none, _) = shape(&path("connections"), &body, &Page::parse(&json!({"limit": 0})).unwrap());
        assert_eq!(none["connections"], json!([]));
        assert_eq!(none["total"], 50);
    }

    #[test]
    fn page_requests_are_bounded() {
        for bad in [json!({"limit": 501}), json!({"offset": -1}), json!({"limit": 1.5}), json!({"sort": "random"}), json!({"filter": "x".repeat(257)}), json!({"filter": "a\nb"})] {
            assert!(Page::parse(&bad).unwrap_err().to_string().contains("core_api_denied"), "{bad}");
        }
        let page = Page::parse(&json!({})).unwrap();
        assert_eq!((page.offset, page.limit, page.sort), (0, 100, Sort::Core));
    }

    #[test]
    fn rules_are_paged_and_filtered() {
        let rules: Vec<Value> = (0..30000).map(|i| json!({"type": "DomainSuffix", "payload": format!("site{i}.example"), "proxy": if i % 2 == 0 { "Proxy" } else { "DIRECT" }, "size": -1, "extra": {"x": 1}})).collect();
        let body = json!({"rules": rules}).to_string();
        let (data, truncated) = shape(&path("rules"), &body, &Page::parse(&json!({"filter": "site2999"})).unwrap());
        assert!(!truncated);
        assert_eq!(data["total"], 30000);
        assert_eq!(data["matched"], 11);
        assert_eq!(data["rules"][0], json!({"type": "DomainSuffix", "payload": "site2999.example", "proxy": "DIRECT", "size": -1}));
    }

    #[test]
    fn proxies_lose_their_history_and_can_list_groups_only() {
        let mut map = Map::new();
        for i in 0..400 {
            map.insert(format!("node{i}"), json!({"name": format!("node{i}"), "type": "Shadowsocks", "udp": true, "alive": true,
                "history": (0..10).map(|t| json!({"time": "2026-12-16T10:00:00+08:00", "delay": 100 + t})).collect::<Vec<_>>(),
                "extra": {"https://www.gstatic.com/generate_204": {"alive": true, "history": [{"delay": 1}]}}}));
        }
        map.insert("Proxy".into(), json!({"name": "Proxy", "type": "Selector", "now": "node1", "all": (0..400).map(|i| format!("node{i}")).collect::<Vec<_>>(), "history": []}));
        map.insert("Auto".into(), json!({"name": "Auto", "type": "URLTest", "now": "node2", "all": ["node1", "node2"], "history": [{"delay": 80}]}));
        let body = json!({"proxies": map}).to_string();
        let (all, truncated) = shape(&path("proxies"), &body, &Page::default());
        assert!(!truncated, "{} bytes", size(&all));
        assert_eq!(all["proxies"]["node3"], json!({"name": "node3", "type": "Shadowsocks", "udp": true, "alive": true, "delay": 109.0}));
        let (groups, _) = shape(&path("proxies"), &body, &Page::parse(&json!({"groups_only": true})).unwrap());
        let mut names: Vec<&String> = groups["proxies"].as_object().unwrap().keys().collect();
        names.sort();
        assert_eq!(names, ["Auto", "Proxy"]);
        assert_eq!(groups["proxies"]["Auto"]["delay"], 80.0);
        // Mihomo /group answers a list.
        let (listed, _) = shape(&path("group"), &json!({"proxies": [map["Proxy"].clone()]}).to_string(), &Page::default());
        assert_eq!(listed["proxies"][0]["all"].as_array().unwrap().len(), 400);
        assert!(listed["proxies"][0].get("history").is_none());
    }

    #[test]
    fn an_answer_that_cannot_fit_is_reported_and_plain_text_is_kept_short() {
        let body = json!({"configs": "x".repeat(BUDGET + 1)}).to_string();
        assert_eq!(shape(&path("configs"), &body, &Page::default()), (Value::Null, true));
        let (text, truncated) = shape(&path("version"), &"y".repeat(5000), &Page::default());
        assert!(!truncated);
        assert_eq!(js::string(&text).len(), 2000);
        assert_eq!(shape(&path("connections"), "", &Page::default()), (Value::Null, false));
    }
}
