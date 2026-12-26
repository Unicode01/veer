//! Plugin file areas (control.files.v1, DESIGN-V2.md §2.6): uploaded cores
//! waiting for import and the rule sets the cores read. The host streams an
//! upload to disk and asks `file_verify` before it takes effect; nothing
//! large passes through an action. A core start copies the rule sets its
//! configuration names into the core's work directory.

use std::collections::BTreeSet;

use veer_plugin::js::{self, get as g};
use veer_plugin::{json, Map, Result, Value};

use crate::{fail, Ctx};

pub const FEATURE: &str = "control.files.v1";
pub const CORES: &str = "cores";
pub const RULESETS: &str = "rulesets";
/// The work directory folder rule sets land in. A configuration names a
/// rule set as `veer-rulesets/<name>` (Mihomo `./veer-rulesets/<name>`).
pub const DIR: &str = "veer-rulesets";
/// A core start copies at most this many files (the host's limit).
const MAX_PROCESS_FILES: usize = 32;
/// Rule-set names become work directory names of at most 64 characters.
const NAME_MAX: usize = 64;
/// At most this many rule-set rules per profile.
const RULES_MAX: usize = 64;
/// Mihomo reads geodata from its home directory by these names; the
/// keyword is what a configuration that needs the file mentions.
const GEODATA: [(&str, &str); 4] = [("GeoSite.dat", "geosite"), ("GeoIP.dat", "geoip"), ("Country.mmdb", "geoip"), ("GeoLite2-ASN.mmdb", "ip-asn")];
const MMDB_MARKER: &[u8] = b"\xab\xcd\xefMaxMind.com";

/// What a rule-set file is, by its name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RuleFile {
    /// A Mihomo rule provider in this format: mrs, yaml or text.
    Provider(&'static str),
    /// A sing-box rule set: binary (.srs) or source (.json).
    RuleSet(&'static str),
    /// Mihomo geodata, by its canonical name.
    Geo(&'static str),
}

/// A file name the areas accept: `[A-Za-z0-9][A-Za-z0-9._-]*`.
pub(crate) fn name_ok(name: &str) -> bool {
    let bytes = name.as_bytes();
    !bytes.is_empty() && bytes.len() <= NAME_MAX && bytes[0].is_ascii_alphanumeric() && bytes.iter().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')) && !name.contains("..")
}

pub fn rule_file(name: &str) -> Option<RuleFile> {
    let lower = name.to_ascii_lowercase();
    if let Some((canonical, _)) = GEODATA.iter().find(|(c, _)| c.to_ascii_lowercase() == lower) {
        return Some(RuleFile::Geo(canonical));
    }
    let (_, ext) = lower.rsplit_once('.')?;
    Some(match ext {
        "mrs" => RuleFile::Provider("mrs"),
        "yaml" | "yml" => RuleFile::Provider("yaml"),
        "txt" | "list" => RuleFile::Provider("text"),
        "srs" => RuleFile::RuleSet("binary"),
        "json" => RuleFile::RuleSet("source"),
        _ => return None,
    })
}

/// Whether `driver` reads `kind`.
fn driver_reads(driver: &str, kind: RuleFile) -> bool {
    match kind {
        RuleFile::Provider(_) | RuleFile::Geo(_) => driver == "mihomo",
        RuleFile::RuleSet(_) => driver == "sing_box",
    }
}

/// The process.binaryInstall format of an uploaded core, by its name.
pub fn core_format(name: &str) -> &'static str {
    let lower = name.to_ascii_lowercase();
    if lower.ends_with(".tar.gz") || lower.ends_with(".tgz") {
        "tar.gz"
    } else if lower.ends_with(".gz") {
        "gzip"
    } else if lower.ends_with(".zip") {
        "zip"
    } else {
        "raw"
    }
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len() / 2).filter_map(|i| u8::from_str_radix(text.get(2 * i..2 * i + 2)?, 16).ok()).collect()
}

/// UTF-8 text without NUL; a character cut at the end of `head` is fine.
fn is_text(head: &[u8]) -> bool {
    if head.contains(&0) {
        return false;
    }
    match std::str::from_utf8(head) {
        Ok(_) => true,
        Err(err) => err.error_len().is_none(),
    }
}

/// Why an uploaded core is not one, or None.
fn check_core(name: &str, head: &[u8]) -> Option<String> {
    let ok = match core_format(name) {
        "tar.gz" | "gzip" => head.starts_with(&[0x1f, 0x8b]),
        "zip" => head.starts_with(b"PK\x03\x04"),
        _ => head.starts_with(b"\x7fELF"),
    };
    (!ok).then(|| fail("core_file_invalid", "Not a Linux executable or a .gz, .tar.gz or .zip archive of one").to_string())
}

/// Why `head` (and `tail`, for a MaxMind database) is not a `kind` file.
pub(crate) fn check_rule_file(kind: RuleFile, head: &[u8], tail: &[u8]) -> Option<String> {
    let invalid = |what: &str| Some(fail("ruleset_invalid", &format!("The file is not {what}")).to_string());
    match kind {
        // Mihomo writes .mrs through zstd.
        RuleFile::Provider("mrs") => (!head.starts_with(&[0x28, 0xb5, 0x2f, 0xfd])).then(|| invalid("a Mihomo .mrs rule set")).flatten(),
        RuleFile::Provider(_) if !is_text(head) => invalid("a text or YAML rule list"),
        RuleFile::RuleSet("binary") => (!head.starts_with(b"SRS")).then(|| invalid("a sing-box .srs rule set")).flatten(),
        RuleFile::RuleSet(_) => {
            let text = head.strip_prefix(b"\xef\xbb\xbf").unwrap_or(head);
            if !is_text(text) || text.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{') {
                return invalid("a sing-box source rule set (a JSON object)");
            }
            None
        }
        // GeoSiteList and GeoIPList start with their first entry (field 1).
        RuleFile::Geo(name) if name.ends_with(".dat") && head.first() != Some(&0x0a) => invalid("V2Ray geodata"),
        RuleFile::Geo(name) if name.ends_with(".mmdb") && !tail.windows(MMDB_MARKER.len()).any(|w| w == MMDB_MARKER) => invalid("a MaxMind database"),
        _ => None,
    }
}

/// Validates the rule-set rules of a managed profile: `[{file, value?,
/// behavior?, target}]`, null for none.
pub fn normalize(raw: &Value, driver: &str) -> Result<Value> {
    let items = js::array(raw);
    if items.is_empty() {
        return Ok(Value::Null);
    }
    if !matches!(driver, "mihomo" | "sing_box") {
        return Err(fail("rule_sets_unsupported_driver", "Rule sets are supported for Mihomo and sing-box only"));
    }
    if items.len() > RULES_MAX {
        return Err(fail("rule_set_invalid", "At most 64 rule-set rules are allowed"));
    }
    let invalid = |message: String| fail("rule_set_invalid", &message);
    let word = |v: &str| !v.is_empty() && v.len() <= 64 && !v.chars().any(|c| c.is_control() || c.is_whitespace() || c == ',');
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let file = js::text(g(&item, "file"));
        let Some(kind) = rule_file(&file).filter(|_| name_ok(&file)) else {
            return Err(invalid(format!("Unsupported rule-set file {file:?}")));
        };
        if !driver_reads(driver, kind) {
            return Err(invalid(format!("{file} is not a rule set this core reads")));
        }
        let target = {
            let t = js::text(g(&item, "target"));
            if t.is_empty() { "DIRECT".to_string() } else { t }
        };
        if !word(&target) {
            return Err(invalid(format!("Invalid rule target {target:?}")));
        }
        let mut rule = json!({"file": file, "target": target});
        match kind {
            RuleFile::Geo(_) => {
                let value = js::text(g(&item, "value"));
                if !word(&value) {
                    return Err(invalid(format!("{file} needs a category or country code")));
                }
                rule["value"] = json!(value);
            }
            RuleFile::Provider(format) => {
                let behavior = js::lower(g(&item, "behavior"));
                let behavior = if behavior.is_empty() { if format == "text" || format == "yaml" { "classical".to_string() } else { "domain".to_string() } } else { behavior };
                let allowed: &[&str] = if format == "mrs" { &["domain", "ipcidr"] } else { &["domain", "ipcidr", "classical"] };
                if !allowed.contains(&behavior.as_str()) {
                    return Err(invalid(format!("Behavior of {file} must be one of {}", allowed.join(", "))));
                }
                rule["behavior"] = json!(behavior);
            }
            RuleFile::RuleSet(_) => {}
        }
        out.push(rule);
    }
    Ok(Value::Array(out))
}

/// Adds a profile's rule-set rules to its generated configuration, after
/// the direct rules and before the final one. A target is a node or
/// strategy group of the configuration, DIRECT, REJECT, or PROXY: where the
/// final rule sends the rest (the selected node or the first group).
pub fn apply(c: &mut Value, driver: &str, rules: &Value) -> Result<()> {
    let items = js::array(rules);
    if items.is_empty() {
        return Ok(());
    }
    let invalid = |message: String| fail("rule_set_invalid", &message);
    let names = |list: &Value, key: &str| js::array(list).iter().map(|v| js::text(g(v, key))).collect::<Vec<_>>();
    if driver == "mihomo" {
        let mut targets: BTreeSet<String> = ["DIRECT", "REJECT", "REJECT-DROP", "PASS"].iter().map(|s| s.to_string()).collect();
        targets.extend(names(g(c, "proxies"), "name"));
        targets.extend(names(g(c, "proxy-groups"), "name"));
        let proxy = js::array(g(c, "rules")).iter().rev().find_map(|r| js::string(r).strip_prefix("MATCH,").map(str::to_string)).unwrap_or_else(|| "DIRECT".into());
        let mut providers = Map::new();
        let mut lines = Vec::new();
        let mut geoip = None;
        for item in &items {
            let file = js::text(g(item, "file"));
            let target = match js::text(g(item, "target")) {
                t if t == "PROXY" => proxy.clone(),
                t => t,
            };
            if !targets.contains(&target) {
                return Err(invalid(format!("Rule target {target:?} is not a node, a strategy group, DIRECT or REJECT")));
            }
            let value = js::text(g(item, "value"));
            match rule_file(&file) {
                Some(RuleFile::Provider(format)) => {
                    let behavior = js::text(g(item, "behavior"));
                    let provider = json!({"type": "file", "behavior": behavior, "format": format, "path": format!("./{DIR}/{file}")});
                    if providers.get(&file).is_some_and(|p| *p != provider) {
                        return Err(invalid(format!("{file} is used with two behaviors")));
                    }
                    providers.insert(file.clone(), provider);
                    lines.push(format!("RULE-SET,{file},{target}"));
                }
                Some(RuleFile::Geo("GeoSite.dat")) => lines.push(format!("GEOSITE,{value},{target}")),
                Some(RuleFile::Geo("GeoLite2-ASN.mmdb")) => lines.push(format!("IP-ASN,{value},{target},no-resolve")),
                Some(RuleFile::Geo(source)) => {
                    // GEOIP reads either the MaxMind database or GeoIP.dat (geodata mode).
                    if geoip.is_some_and(|other| other != source) {
                        return Err(invalid("GEOIP rules use either Country.mmdb or GeoIP.dat, not both".into()));
                    }
                    geoip = Some(source);
                    lines.push(format!("GEOIP,{value},{target},no-resolve"));
                }
                _ => return Err(invalid(format!("{file} is not a Mihomo rule set"))),
            }
        }
        if geoip == Some("GeoIP.dat") {
            c["geodata-mode"] = json!(true);
        }
        if !providers.is_empty() {
            let mut all = g(c, "rule-providers").as_object().cloned().unwrap_or_default();
            all.extend(providers);
            c["rule-providers"] = Value::Object(all);
        }
        let mut list = js::array(g(c, "rules"));
        let at = list.iter().rposition(|r| js::string(r).starts_with("MATCH,")).unwrap_or(list.len());
        list.splice(at..at, lines.into_iter().map(Value::String));
        c["rules"] = Value::Array(list);
        // Domain rules see TUN traffic by its sniffed name.
        if g(c, "sniffer").is_null() {
            c["sniffer"] = json!({"enable": true, "parse-pure-ip": true, "override-destination": false,
                "sniff": {"HTTP": {"ports": [80, 8080]}, "TLS": {"ports": [443]}, "QUIC": {"ports": [443]}}});
        }
        return Ok(());
    }
    // sing-box
    let mut targets: BTreeSet<String> = ["DIRECT", "REJECT"].iter().map(|s| s.to_string()).collect();
    targets.extend(names(g(c, "outbounds"), "tag"));
    let proxy = match js::text(g(g(c, "route"), "final")) {
        f if f.is_empty() || f == "direct" => "DIRECT".to_string(),
        f => f,
    };
    let mut sets = Vec::new();
    let mut seen = BTreeSet::new();
    let mut rules = Vec::new();
    for item in &items {
        let file = js::text(g(item, "file"));
        let target = match js::text(g(item, "target")) {
            t if t == "PROXY" => proxy.clone(),
            t => t,
        };
        let Some(RuleFile::RuleSet(format)) = rule_file(&file) else {
            return Err(invalid(format!("{file} is not a sing-box rule set")));
        };
        if !targets.contains(&target) {
            return Err(invalid(format!("Rule target {target:?} is not a node, a strategy group, DIRECT or REJECT")));
        }
        if seen.insert(file.clone()) {
            sets.push(json!({"type": "local", "tag": file, "format": format, "path": format!("{DIR}/{file}")}));
        }
        rules.push(match target.as_str() {
            "REJECT" => json!({"rule_set": [file], "action": "reject"}),
            "DIRECT" => json!({"rule_set": [file], "action": "route", "outbound": "direct"}),
            _ => json!({"rule_set": [file], "action": "route", "outbound": target}),
        });
    }
    if !c["route"].is_object() {
        c["route"] = json!({});
    }
    let mut list = js::array(g(&c["route"], "rules"));
    if !list.iter().any(|r| js::text(g(r, "action")) == "sniff") {
        list.insert(0, json!({"action": "sniff", "sniffer": ["http", "tls", "quic"], "timeout": "300ms"}));
    }
    list.extend(rules);
    c["route"]["rules"] = Value::Array(list);
    let mut all = js::array(g(&c["route"], "rule_set"));
    all.extend(sets);
    c["route"]["rule_set"] = Value::Array(all);
    Ok(())
}

/// Whether `config` names `veer-rulesets/<name>` (not a longer name).
fn names_file(config: &str, name: &str) -> bool {
    let needle = format!("{DIR}/{name}");
    config.match_indices(&needle).any(|(at, _)| {
        config[at + needle.len()..].chars().next().is_none_or(|c| !(c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-')))
    })
}

/// The rule-set names `config` refers to under `veer-rulesets/`.
fn referenced(config: &str) -> BTreeSet<String> {
    let prefix = format!("{DIR}/");
    config
        .match_indices(&prefix)
        .map(|(at, _)| config[at + prefix.len()..].chars().take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-')).collect::<String>())
        .filter(|name| !name.is_empty())
        .collect()
}

/// Whether a core of `driver` started with `config` reads the rule-set
/// file `name`: the files process_files would copy for it.
pub fn reads(driver: &str, config: &str, name: &str) -> bool {
    match rule_file(name) {
        Some(RuleFile::Geo(canonical)) => {
            let keyword = GEODATA.iter().find(|(c, _)| *c == canonical).map(|(_, k)| *k).unwrap_or_default();
            names_file(config, name) || (driver == "mihomo" && config.to_ascii_lowercase().contains(keyword))
        }
        Some(kind) => driver_reads(driver, kind) && names_file(config, name),
        None => false,
    }
}

/// The Mihomo rule providers of `config` (JSON, or block-style YAML) that
/// read the uploaded file `name`: what the control API can reload. None
/// when none does, or when something else in the configuration names the
/// file too: then only a start of the core reads a new one everywhere.
pub fn rule_providers(config: &str, name: &str) -> Option<Vec<String>> {
    const KEY: &str = "rule-providers";
    let mut found = Vec::new();
    if let Ok(Value::Object(mut map)) = serde_json::from_str::<Value>(config) {
        if let Some(Value::Object(providers)) = map.remove(KEY) {
            found.extend(providers.iter().filter(|(_, p)| names_file(&p.to_string(), name)).map(|(key, _)| key.clone()));
        }
        return (!found.is_empty() && !names_file(&Value::Object(map).to_string(), name)).then_some(found);
    }
    // One entry per provider, at the indent of the first one.
    let (mut inside, mut entry, mut indent) = (false, None::<String>, None::<usize>);
    for line in config.lines() {
        let text = line.trim_start();
        if text.is_empty() || text.starts_with('#') {
            continue;
        }
        let depth = line.len() - text.len();
        if depth == 0 {
            inside = crate::coreconf::top_key(line).as_deref() == Some(KEY);
            (entry, indent) = (None, None);
        } else if inside && *indent.get_or_insert(depth) == depth {
            entry = crate::coreconf::top_key(text);
        }
        if names_file(line, name) {
            let key = entry.clone()?;
            if !found.contains(&key) {
                found.push(key);
            }
        }
    }
    (!found.is_empty()).then_some(found)
}

/// The process.start `files` of a core: each uploaded rule set `config`
/// names, and for Mihomo the geodata a configuration of its kind may read.
/// A name under `veer-rulesets/` that was never uploaded is an error.
pub fn process_files(driver: &str, config: &str, uploaded: &[Value]) -> Result<Vec<Value>> {
    if driver == "xray" {
        return Ok(Vec::new());
    }
    let lower = config.to_ascii_lowercase();
    let mut out = Vec::new();
    let mut found = BTreeSet::new();
    for info in uploaded {
        let name = js::text(g(info, "name"));
        match rule_file(&name) {
            Some(RuleFile::Geo(canonical)) => {
                let keyword = GEODATA.iter().find(|(c, _)| *c == canonical).map(|(_, k)| *k).unwrap_or_default();
                if driver == "mihomo" && lower.contains(keyword) {
                    out.push(json!({"name": canonical, "file": format!("{RULESETS}/{name}")}));
                }
                if names_file(config, &name) {
                    found.insert(name.clone());
                }
            }
            Some(_) if names_file(config, &name) => {
                found.insert(name.clone());
                out.push(json!({"name": format!("{DIR}/{name}"), "file": format!("{RULESETS}/{name}")}));
            }
            _ => {}
        }
    }
    if let Some(missing) = referenced(config).into_iter().find(|name| !found.contains(name)) {
        return Err(fail("ruleset_missing", &format!("Rule set {missing} named by the configuration is not uploaded")));
    }
    if out.len() > MAX_PROCESS_FILES {
        return Err(fail("rule_sets_too_many", "A core can read at most 32 uploaded rule sets"));
    }
    Ok(out)
}

impl Ctx<'_> {
    fn upload_bytes(&self, upload: &str, offset: i64, max: i64) -> Result<Vec<u8>> {
        let read = self.host.call("files.read", json!([{"upload": upload, "offset": offset, "max_bytes": max}]))?;
        Ok(unhex(&js::string(g(&read, "payload_hex"))))
    }

    /// `file_verify`, the areas' verify action: whether an upload or a
    /// delete may take effect, `{accept, error}`.
    pub(crate) fn file_verify(&self, payload: &Value) -> Result<Value> {
        let (op, area, name) = (js::text(g(payload, "op")), js::text(g(payload, "area")), js::text(g(payload, "name")));
        let refuse = |reason: String| Ok(json!({"accept": false, "error": reason}));
        if op == "delete" {
            if area == RULESETS {
                if let Some(user) = self.rule_set_user(&name)? {
                    return refuse(fail("ruleset_in_use", &format!("Rule set {name} is used by {user}")).to_string());
                }
                if self.direct_reads(&name)? {
                    return refuse(fail("ruleset_in_use", &format!("Rule set {name} is used by steering; remove it from the direct destinations there first")).to_string());
                }
            }
            return Ok(json!({"accept": true}));
        }
        if op != "put" {
            return refuse(format!("Unsupported file operation {op:?}"));
        }
        if !name_ok(&name) {
            return refuse(fail("file_name_invalid", "File names are at most 64 of A-Z a-z 0-9 . _ - and start with a letter or digit").to_string());
        }
        let upload = js::text(g(payload, "upload"));
        let bytes = g(payload, "bytes").as_i64().unwrap_or(0);
        if bytes <= 0 {
            return refuse(fail("file_empty", "The file is empty").to_string());
        }
        let head = self.upload_bytes(&upload, 0, 4096)?;
        let reason = match area.as_str() {
            CORES => check_core(&name, &head),
            RULESETS => match rule_file(&name) {
                None => Some(
                    fail("ruleset_unsupported", "Use .mrs, .yaml, .yml, .txt or .list (Mihomo), .srs or .json (sing-box), or GeoSite.dat, GeoIP.dat, Country.mmdb, GeoLite2-ASN.mmdb").to_string(),
                ),
                Some(kind) => {
                    let tail = if matches!(kind, RuleFile::Geo(n) if n.ends_with(".mmdb")) {
                        let length = bytes.min(128 << 10);
                        self.upload_bytes(&upload, bytes - length, length)?
                    } else {
                        Vec::new()
                    };
                    check_rule_file(kind, &head, &tail)
                }
            },
            _ => Some(format!("Unknown file area {area:?}")),
        };
        if reason.is_none() && area == RULESETS && self.direct_reads(&name)? {
            // The kernel's direct table reads this file: its content has to
            // work there, and the table takes it once it is in place.
            let read = |offset: u64, max: usize| self.upload_bytes(&upload, offset as i64, max as i64);
            if let Err(err) = self.direct_check_file(&name, bytes as u64, &read) {
                return refuse(err.to_string());
            }
            self.host.timer_set_timeout(crate::direct::TIMER, crate::direct::TIMER_MS, &json!({}))?;
        }
        match reason {
            Some(reason) => refuse(reason),
            None => Ok(json!({"accept": true})),
        }
    }

    /// The first profile whose core reads `name`, and what to do about it: by
    /// its saved configuration, or by the one that was applied last. A core
    /// does not start without a file its configuration names, and every start
    /// before the next apply is with the applied one.
    fn rule_set_user(&self, name: &str) -> Result<Option<String>> {
        for record in self.host.resources_list("profiles")? {
            let data = g(&record, "data");
            if !matches!(js::text(g(data, "driver")).as_str(), "mihomo" | "sing_box") {
                continue;
            }
            let key = js::text(g(&record, "key"));
            let secret = {
                let s = js::text(g(data, "config_secret"));
                if s.is_empty() { format!("core_{key}") } else { s }
            };
            let Some(raw) = self.secret_get(&secret)? else {
                continue;
            };
            let used = match serde_json::from_str::<Value>(&raw).ok().filter(crate::coreconf::is_managed) {
                // Transparent proxy options name files outside the rule-set rules.
                Some(saved) => {
                    js::array(g(&saved, "rule_sets")).iter().any(|rule| js::text(g(rule, "file")) == name)
                        || crate::coreconf::generate(&saved).map(|config| names_file(&config.to_string(), name)).unwrap_or(false)
                }
                None => names_file(&raw, name),
            };
            if used {
                return Ok(Some(format!("{key}; remove it from that profile's configuration first")));
            }
        }
        for (key, lease) in self.all_leases()? {
            if !crate::flag(&lease, "active") || !matches!(js::text(g(g(&lease, "plan"), "driver")).as_str(), "mihomo" | "sing_box") {
                continue;
            }
            if self.secret_get(&format!("active_{key}"))?.is_some_and(|config| names_file(&config, name)) {
                return Ok(Some(format!("the running configuration of {key}; apply that profile again first")));
            }
        }
        Ok(None)
    }

    /// The uploaded rule sets, or none without file areas.
    pub(crate) fn rule_set_files(&self) -> Result<Vec<Value>> {
        if !self.files {
            return Ok(Vec::new());
        }
        Ok(js::array(&self.host.call("files.list", json!([{"area": RULESETS}]))?))
    }

    /// `core_import`: installs an uploaded core (`cores/<name>`) as a
    /// version of `driver`, then drops the upload either way.
    pub(crate) fn core_import(&self, driver: &str, payload: &Value) -> Result<Value> {
        if !self.files {
            return Err(fail("files_unsupported", "This Veer version cannot upload files; upgrade Veer"));
        }
        let name = js::text(g(payload, "name"));
        if !name_ok(&name) {
            return Err(fail("core_file_missing", "Upload a core file first"));
        }
        let Some(info) = Some(self.host.call("files.stat", json!([{"area": CORES, "name": name}]))?).filter(|v| !v.is_null()) else {
            return Err(fail("core_file_missing", "Upload a core file first"));
        };
        let version = {
            let v = js::text(g(payload, "version"));
            if v.is_empty() { format!("local-{}", js::string(g(&info, "sha256")).get(..12).unwrap_or("0")) } else { v }
        };
        let request = crate::drivers::import(driver, &name, &version, &js::text(g(payload, "member")), core_format(&name));
        let outcome = request.and_then(|request| self.host.call("process.binaryInstall", json!([request])));
        // The host opened the file; the upload is not needed any more.
        let _ = self.host.call("files.delete", json!([{"area": CORES, "name": name}]));
        outcome
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rule_files_by_name() {
        assert_eq!(rule_file("cn.mrs"), Some(RuleFile::Provider("mrs")));
        assert_eq!(rule_file("ads.YAML"), Some(RuleFile::Provider("yaml")));
        assert_eq!(rule_file("direct.list"), Some(RuleFile::Provider("text")));
        assert_eq!(rule_file("geosite-cn.srs"), Some(RuleFile::RuleSet("binary")));
        assert_eq!(rule_file("my.json"), Some(RuleFile::RuleSet("source")));
        assert_eq!(rule_file("geosite.dat"), Some(RuleFile::Geo("GeoSite.dat")));
        assert_eq!(rule_file("country.MMDB"), Some(RuleFile::Geo("Country.mmdb")));
        assert_eq!(rule_file("other.dat"), None);
        assert_eq!(rule_file("noext"), None);
        assert_eq!(core_format("sing-box-1.12.0-linux-amd64.tar.gz"), "tar.gz");
        assert_eq!(core_format("mihomo.gz"), "gzip");
        assert_eq!(core_format("Xray-linux-64.zip"), "zip");
        assert_eq!(core_format("mihomo"), "raw");
    }

    #[test]
    fn file_checks() {
        assert!(check_core("core", b"\x7fELF\x02").is_none());
        assert!(check_core("core.tgz", &[0x1f, 0x8b, 8]).is_none());
        assert!(check_core("core.zip", b"PK\x03\x04").is_none());
        assert!(check_core("core", b"#!/bin/sh").unwrap().starts_with("[core_file_invalid]"));
        assert!(check_core("core.zip", &[0x1f, 0x8b]).is_some());
        assert!(check_rule_file(RuleFile::Provider("mrs"), &[0x28, 0xb5, 0x2f, 0xfd, 0], &[]).is_none());
        assert!(check_rule_file(RuleFile::Provider("mrs"), b"payload:", &[]).is_some());
        assert!(check_rule_file(RuleFile::Provider("yaml"), "payload:\n  - '+.cn' # 中".as_bytes(), &[]).is_none());
        // A character cut by the head is fine; a NUL or a broken one is not.
        assert!(check_rule_file(RuleFile::Provider("text"), &"中".as_bytes()[..2], &[]).is_none());
        assert!(check_rule_file(RuleFile::Provider("text"), b"a\0b", &[]).is_some());
        assert!(check_rule_file(RuleFile::Provider("text"), b"\xff\xfe a", &[]).is_some());
        assert!(check_rule_file(RuleFile::RuleSet("binary"), b"SRS\x03", &[]).is_none());
        assert!(check_rule_file(RuleFile::RuleSet("binary"), b"{}", &[]).is_some());
        assert!(check_rule_file(RuleFile::RuleSet("source"), b"\xef\xbb\xbf  {\"version\": 3}", &[]).is_none());
        assert!(check_rule_file(RuleFile::RuleSet("source"), b"[1]", &[]).is_some());
        assert!(check_rule_file(RuleFile::Geo("GeoSite.dat"), &[0x0a, 0x10], &[]).is_none());
        assert!(check_rule_file(RuleFile::Geo("GeoIP.dat"), b"PK", &[]).is_some());
        let mut tail = vec![0u8; 100];
        tail.extend_from_slice(MMDB_MARKER);
        assert!(check_rule_file(RuleFile::Geo("Country.mmdb"), &[0], &tail).is_none());
        assert!(check_rule_file(RuleFile::Geo("Country.mmdb"), &[0], &[0; 64]).is_some());
    }

    #[test]
    fn rule_providers_that_read_a_file() {
        let of = |config: &str| rule_providers(config, "cn.mrs");
        let names = |list: &[&str]| Some(list.iter().map(|n| n.to_string()).collect::<Vec<_>>());
        // JSON, as the plugin generates it.
        let json = r#"{"rule-providers":{"cn.mrs":{"type":"file","path":"./veer-rulesets/cn.mrs"},"b":{"type":"file","path":"./veer-rulesets/cn.mrs.old"}},"rules":["RULE-SET,cn.mrs,DIRECT"]}"#;
        assert_eq!(of(json), names(&["cn.mrs"]));
        assert_eq!(of(r#"{"proxy-providers":{"p":{"type":"file","path":"./veer-rulesets/cn.mrs"}}}"#), None);
        assert_eq!(of(r#"{"rule-providers":{"a":{"path":"./veer-rulesets/cn.mrs"}},"proxy-providers":{"p":{"path":"./veer-rulesets/cn.mrs"}}}"#), None);
        // YAML: block and flow entries, quoted names, comments.
        let yaml = "# ./veer-rulesets/cn.mrs\nrule-providers:\n  google:\n    type: file\n    path: ./veer-rulesets/google.list\n  'cn sites':\n    type: file\n    # the list\n    path: ./veer-rulesets/cn.mrs\n  cn2: {type: file, behavior: domain, path: ./veer-rulesets/cn.mrs}\nrules:\n  - RULE-SET,cn sites,DIRECT\n";
        assert_eq!(of(yaml), names(&["cn sites", "cn2"]));
        assert_eq!(rule_providers(yaml, "google.list"), names(&["google"]));
        assert_eq!(rule_providers(yaml, "ads.mrs"), None);
        // Read elsewhere as well, or in a shape this does not follow.
        assert_eq!(of(&format!("{yaml}proxy-providers:\n  p:\n    path: ./veer-rulesets/cn.mrs\n")), None);
        assert_eq!(of("rule-providers: {cn: {type: file, path: ./veer-rulesets/cn.mrs}}\n"), None);
        assert_eq!(of("rule-providers:\n  \"a:b\":\n    path: ./veer-rulesets/cn.mrs\n"), None);
    }

    #[test]
    fn process_files_follow_the_configuration() {
        let uploaded: Vec<Value> = ["cn.mrs", "cn.mrs.old", "ads.srs", "GeoSite.dat", "country.mmdb"].iter().map(|n| json!({"name": n})).collect();
        let files = process_files("mihomo", "rule-providers: {cn: {path: ./veer-rulesets/cn.mrs}}\nrules: [GEOSITE,cn,DIRECT]", &uploaded).unwrap();
        assert_eq!(
            files,
            vec![
                json!({"name": "veer-rulesets/cn.mrs", "file": "rulesets/cn.mrs"}),
                json!({"name": "GeoSite.dat", "file": "rulesets/GeoSite.dat"}),
            ]
        );
        let files = process_files("sing_box", r#"{"route":{"rule_set":[{"path":"veer-rulesets/ads.srs"}]},"x":"geosite"}"#, &uploaded).unwrap();
        assert_eq!(files, vec![json!({"name": "veer-rulesets/ads.srs", "file": "rulesets/ads.srs"})]);
        assert!(process_files("mihomo", "path: ./veer-rulesets/gone.mrs", &uploaded).unwrap_err().to_string().starts_with("[ruleset_missing]"));
        // A provider's own cache path elsewhere is not Veer's business.
        assert!(process_files("mihomo", "path: ./ruleset/remote.yaml", &uploaded).unwrap().is_empty());
        assert!(process_files("xray", "veer-rulesets/gone", &uploaded).unwrap().is_empty());
    }
}
