//! The `settings` record (docs/plugins/qos/DESIGN.md 3.2), parsed and
//! checked. Every refusal names the field.

use std::collections::BTreeMap;

use veer_plugin::js::get as g;
use veer_plugin::netconf::iface_name;
use veer_plugin::{bail, Result, Value};

pub const MAX_LINES: usize = 8;
pub const MAX_LAN_SHARES: usize = 32;
/// A direction's rate: 100 kbit/s to 10 Gbit/s; 0 leaves it unshaped.
pub const MIN_KBPS: u64 = 100;
pub const MAX_KBPS: u64 = 10_000_000;
/// The longest WAN status record id or LAN id accepted.
const MAX_ID: usize = 64;

/// The line type: how much each packet costs on the line (cake's
/// overhead compensation).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Link {
    /// `pppoe` when WAN Core says the line's driver is pppoe, otherwise
    /// `ethernet`.
    Auto,
    Ethernet,
    Pppoe,
    Docsis,
    Vdsl2,
    Vdsl2Pppoe,
    AdslPppoe,
    /// No compensation: the length the kernel sees.
    Raw,
    /// The line's own `overhead`, `mpu` and `link_layer`.
    Custom,
}

const LINKS: [(&str, Link); 9] = [
    ("auto", Link::Auto),
    ("ethernet", Link::Ethernet),
    ("pppoe", Link::Pppoe),
    ("docsis", Link::Docsis),
    ("vdsl2", Link::Vdsl2),
    ("vdsl2-pppoe", Link::Vdsl2Pppoe),
    ("adsl-pppoe", Link::AdslPppoe),
    ("raw", Link::Raw),
    ("custom", Link::Custom),
];

/// Overhead compensation: bytes added to each packet's network-layer
/// length, the smallest length a packet is counted as, and the link layer
/// cell framing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Compensation {
    pub overhead: i64,
    pub mpu: i64,
    pub link_layer: &'static str,
}

impl Link {
    pub fn parse(text: &str) -> Option<Link> {
        LINKS.iter().find(|(name, _)| *name == text).map(|(_, link)| *link)
    }

    pub fn as_str(self) -> &'static str {
        LINKS.iter().find(|(_, link)| *link == self).map(|(name, _)| *name).unwrap_or("auto")
    }

    /// The values of the `tc-cake(8)` keyword of the same name, None for
    /// the types without a preset.
    pub fn preset(self) -> Option<Compensation> {
        let (overhead, mpu, link_layer) = match self {
            Link::Ethernet => (38, 84, "none"),
            Link::Pppoe => (46, 84, "none"),
            Link::Docsis => (18, 64, "none"),
            Link::Vdsl2 => (22, 0, "ptm"),
            Link::Vdsl2Pppoe => (30, 0, "ptm"),
            Link::AdslPppoe => (40, 0, "atm"),
            Link::Auto | Link::Raw | Link::Custom => return None,
        };
        Some(Compensation { overhead, mpu, link_layer })
    }
}

/// `ack_filter`: on the upload only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AckFilter {
    /// On when the line's download is at least ten times its upload.
    Auto,
    On,
    Off,
}

/// One entry of `lines`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Line {
    /// A WAN Core status record id, or empty when `interface` is given.
    pub wan: String,
    /// The egress interface itself, or empty when `wan` is given.
    pub interface: String,
    pub upload_kbps: u64,
    pub download_kbps: u64,
    pub link: Link,
    pub overhead: Option<i64>,
    pub mpu: Option<i64>,
    pub link_layer: Option<&'static str>,
    pub ack_filter: AckFilter,
}

impl Line {
    /// The line's name in the status: its WAN id or its interface.
    pub fn name(&self) -> &str {
        if self.wan.is_empty() {
            &self.interface
        } else {
            &self.wan
        }
    }

    /// The compensation for the line resolved to `link` (never `Auto`):
    /// the preset with the line's own values over it, those values alone
    /// for `custom`, None (raw) for `raw`.
    pub fn compensation(&self, link: Link) -> Option<Compensation> {
        let base = match link {
            Link::Raw => return None,
            Link::Custom | Link::Auto => Compensation { overhead: 0, mpu: 0, link_layer: "none" },
            preset => preset.preset().expect("a link with a preset"),
        };
        Some(Compensation {
            overhead: self.overhead.unwrap_or(base.overhead),
            mpu: self.mpu.unwrap_or(base.mpu),
            link_layer: self.link_layer.unwrap_or(base.link_layer),
        })
    }
}

/// The `settings` record.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Settings {
    pub enabled: bool,
    pub lines: Vec<Line>,
    /// LAN Core status record id -> percent of the download.
    pub lan_shares: BTreeMap<String, u64>,
    /// Packets over a device's rate limit wait instead of being dropped: fq
    /// on the ports they leave by (docs/DEVICES.md 3.6). Also without
    /// shaping.
    pub pace_limits: bool,
}

/// A whole number, also when JSON wrote it as 100.0.
fn whole(value: &Value) -> Option<i64> {
    if let Some(number) = value.as_i64() {
        return Some(number);
    }
    value.as_f64().filter(|number| number.is_finite() && number.fract() == 0.0 && number.abs() < 9.0e15).map(|number| number as i64)
}

fn check_fields(data: &Value, allowed: &[&str], label: &str) -> Result<()> {
    let Some(object) = data.as_object() else { bail!("{label} must be an object") };
    for key in object.keys() {
        if !allowed.contains(&key.as_str()) {
            bail!("{label}: unknown field {key:?}");
        }
    }
    Ok(())
}

fn flag(data: &Value, key: &str, label: &str) -> Result<bool> {
    match g(data, key) {
        Value::Null => Ok(false),
        Value::Bool(flag) => Ok(*flag),
        _ => bail!("{label}{key} must be true or false"),
    }
}

fn rate(line: &Value, key: &str, label: &str) -> Result<u64> {
    let value = g(line, key);
    if value.is_null() {
        return Ok(0);
    }
    match whole(value) {
        Some(0) => Ok(0),
        Some(number) if (MIN_KBPS as i64..=MAX_KBPS as i64).contains(&number) => Ok(number as u64),
        _ => bail!("{label}.{key} must be 0 (not shaped) or a whole number from {MIN_KBPS} to {MAX_KBPS} (kbit/s)"),
    }
}

fn optional_int(line: &Value, key: &str, min: i64, max: i64, label: &str) -> Result<Option<i64>> {
    let value = g(line, key);
    if value.is_null() {
        return Ok(None);
    }
    match whole(value) {
        Some(number) if (min..=max).contains(&number) => Ok(Some(number)),
        _ => bail!("{label}.{key} must be a whole number from {min} to {max}, or null"),
    }
}

/// A string field, empty when null or absent.
fn text(line: &Value, key: &str, label: &str) -> Result<String> {
    match g(line, key) {
        Value::Null => Ok(String::new()),
        Value::String(text) => Ok(text.trim().to_string()),
        _ => bail!("{label}.{key} must be a string"),
    }
}

fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id != "."
        && id != ".."
        && id.len() <= MAX_ID
        && id.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-' | ':'))
}

fn valid_interface(name: &str, label: &str) -> Result<String> {
    let checked = iface_name(name, label)?;
    if checked == "." || checked == ".." || checked.contains(':') || checked.chars().any(char::is_control) {
        bail!("{label} {checked:?} is not a valid interface name");
    }
    Ok(checked)
}

fn parse_line(value: &Value, index: usize) -> Result<Line> {
    let label = format!("lines[{index}]");
    check_fields(
        value,
        &["wan", "interface", "upload_kbps", "download_kbps", "link", "overhead", "mpu", "link_layer", "ack_filter"],
        &label,
    )?;
    let wan = text(value, "wan", &label)?;
    let interface = text(value, "interface", &label)?;
    match (wan.is_empty(), interface.is_empty()) {
        (true, true) => bail!("{label}: give wan (a WAN Core line) or interface"),
        (false, false) => bail!("{label}: give wan or interface, not both"),
        _ => {}
    }
    if !wan.is_empty() && !valid_id(&wan) {
        bail!("{label}.wan {wan:?} is not a WAN id");
    }
    let interface = if interface.is_empty() { interface } else { valid_interface(&interface, &format!("{label}.interface"))? };
    let link = match g(value, "link") {
        Value::Null => Link::Auto,
        Value::String(text) => match Link::parse(text) {
            Some(link) => link,
            None => bail!("{label}.link must be one of {}, not {text:?}", LINKS.map(|(name, _)| name).join(", ")),
        },
        _ => bail!("{label}.link must be a string"),
    };
    let link_layer = match g(value, "link_layer") {
        Value::Null => None,
        Value::String(text) => match text.as_str() {
            "none" => Some("none"),
            "atm" => Some("atm"),
            "ptm" => Some("ptm"),
            _ => bail!("{label}.link_layer must be none, atm or ptm, not {text:?}"),
        },
        _ => bail!("{label}.link_layer must be a string or null"),
    };
    let overhead = optional_int(value, "overhead", -64, 256, &label)?;
    let mpu = optional_int(value, "mpu", 0, 256, &label)?;
    if link == Link::Raw && (overhead.is_some() || mpu.is_some() || link_layer.is_some()) {
        bail!("{label}: link raw counts packets as the kernel sees them and takes no overhead, mpu or link_layer");
    }
    let ack_filter = match g(value, "ack_filter") {
        Value::Null => AckFilter::Auto,
        Value::String(text) => match text.as_str() {
            "auto" => AckFilter::Auto,
            "on" => AckFilter::On,
            "off" => AckFilter::Off,
            _ => bail!("{label}.ack_filter must be auto, on or off, not {text:?}"),
        },
        _ => bail!("{label}.ack_filter must be a string"),
    };
    Ok(Line {
        wan,
        interface,
        upload_kbps: rate(value, "upload_kbps", &label)?,
        download_kbps: rate(value, "download_kbps", &label)?,
        link,
        overhead,
        mpu,
        link_layer,
        ack_filter,
    })
}

impl Settings {
    /// The record's data; null (no record) is the default, disabled.
    pub fn from_record(data: &Value) -> Result<Settings> {
        if data.is_null() {
            return Ok(Settings::default());
        }
        check_fields(data, &["enabled", "lines", "lan_shares", "pace_limits"], "settings")?;
        let mut lines = Vec::new();
        match g(data, "lines") {
            Value::Null => {}
            Value::Array(items) => {
                if items.len() > MAX_LINES {
                    bail!("at most {MAX_LINES} lines");
                }
                for (index, item) in items.iter().enumerate() {
                    let line = parse_line(item, index)?;
                    if let Some(other) = lines.iter().position(|other: &Line| other.wan == line.wan && other.interface == line.interface) {
                        bail!("lines[{index}]: {} is already lines[{other}]", line.name());
                    }
                    lines.push(line);
                }
            }
            _ => bail!("lines must be a list"),
        }
        let mut lan_shares = BTreeMap::new();
        match g(data, "lan_shares") {
            Value::Null => {}
            Value::Object(shares) => {
                if shares.len() > MAX_LAN_SHARES {
                    bail!("at most {MAX_LAN_SHARES} lan_shares");
                }
                for (lan, share) in shares {
                    if !valid_id(lan) {
                        bail!("lan_shares: {lan:?} is not a LAN id");
                    }
                    match whole(share) {
                        Some(percent) if (0..=100).contains(&percent) => {
                            lan_shares.insert(lan.clone(), percent as u64);
                        }
                        _ => bail!("lan_shares.{lan} must be a whole number of percent from 0 to 100"),
                    }
                }
                let total: u64 = lan_shares.values().sum();
                if total > 100 {
                    bail!("lan_shares add up to {total}%, more than 100%");
                }
            }
            _ => bail!("lan_shares must be an object of LAN id -> percent"),
        }
        Ok(Settings { enabled: flag(data, "enabled", "")?, lines, lan_shares, pace_limits: flag(data, "pace_limits", "")? })
    }
}
