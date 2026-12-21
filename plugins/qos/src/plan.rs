//! What should be shaped where (docs/plugins/qos/DESIGN.md 3.2, 3.3 step
//! 2): from the settings, what WAN Core says about each line, LAN Core's
//! bridges and the interfaces that exist. Pure: the handlers read the
//! inputs and apply the result.

use std::collections::{BTreeMap, BTreeSet};

use veer_plugin::{json, Value};

use crate::config::{AckFilter, Compensation, Line, Link, Settings};

/// Added to the overhead of an upload shaper on a line whose PPPoE
/// header Veer's dataplane writes itself (WAN Core driver `pppoe`).
///
/// Measured (DESIGN.md 3.7): on the physical interface the network header
/// of these frames is the PPPoE header (`tc -s qdisc`: "average network
/// hdr offset: 14", largest network layer size 1500 at an MTU of 1492), so
/// the 8 bytes of it are already in the length cake measures, and the
/// line types, which count from the IP packet, are 8 too many. With 0 a
/// 19 Mbit/s setting passed 18.9 Mbit/s (19000 * 1538 / 1546).
pub const PPPOE_UPLOAD_OVERHEAD_ADJUST: i64 = -8;

/// The upload's ACK filter goes on (`auto`) when the download is at least
/// this many times the upload.
pub const ACK_FILTER_RATIO: u64 = 10;

/// What WAN Core (or the interface itself) says about one line.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LineView {
    pub usable: bool,
    /// The physical interface the upload goes out on.
    pub interface: String,
    /// WAN Core's `driver` (`pppoe`, `dhcp`...), empty for an interface line.
    pub driver: String,
    /// Why the line is not usable.
    pub reason: String,
}

/// A LAN of LAN Core that has a bridge.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Lan {
    pub id: String,
    pub bridge: String,
}

/// One row of the status's `interfaces`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub interface: String,
    /// `upload` or `download`.
    pub role: &'static str,
    /// Upload: the lines shaped on the interface (more than one when they
    /// share it). Download: empty.
    pub lines: Vec<String>,
    /// Download: the LAN.
    pub lan: String,
    pub state: &'static str,
    pub bandwidth_kbps: u64,
    pub link: &'static str,
    pub message: String,
}

impl Entry {
    pub fn to_json(&self) -> Value {
        match self.role {
            "upload" => json!({
                "interface": self.interface, "role": self.role, "line": self.lines.first().cloned().unwrap_or_default(), "lines": self.lines,
                "state": self.state, "bandwidth_kbps": self.bandwidth_kbps, "link": self.link, "message": self.message,
            }),
            _ => json!({
                "interface": self.interface, "role": self.role, "lan": self.lan,
                "state": self.state, "bandwidth_kbps": self.bandwidth_kbps, "link": self.link, "message": self.message,
            }),
        }
    }
}

/// A shaper to set: the interface and the full cake options.
#[derive(Clone, Debug, PartialEq)]
pub struct Shaper {
    pub interface: String,
    pub options: Value,
    /// The entry it reports in.
    pub entry: usize,
}

/// A global notice: a code the page translates and the text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Warning {
    pub code: &'static str,
    pub message: String,
}

impl Warning {
    pub fn to_json(&self) -> Value {
        json!({"code": self.code, "message": self.message})
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Plan {
    pub shapers: Vec<Shaper>,
    pub entries: Vec<Entry>,
    pub warnings: Vec<Warning>,
    /// Every interface the plan names: a link event on one of them can
    /// change it.
    pub watched: BTreeSet<String>,
}

/// A link as `net.link.list` shows it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Port {
    pub name: String,
    pub ifindex: i64,
    pub kind: String,
    pub parent: String,
    pub master: String,
}

/// One row of the status's `interfaces` for the device limits: a line's
/// interface or a LAN's bridge, and the ports fq goes on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pacer {
    pub interface: String,
    pub line: String,
    pub lan: String,
    pub ports: Vec<String>,
    pub state: &'static str,
    pub message: String,
}

impl Pacer {
    pub fn to_json(&self) -> Value {
        json!({
            "interface": self.interface, "role": "pace", "line": self.line, "lan": self.lan, "ports": self.ports,
            "state": self.state, "message": self.message,
        })
    }
}

/// The fq a device limit needs. The kernel's defaults, but for the flows of
/// forwarded packets: they are told apart by 16 bits of their hash instead
/// of 10, since a packet that shares a flow with one that waits waits too;
/// and one connection may have the 50 ms of a fast limit queued.
pub fn fq_options() -> Value {
    json!({"limit": 10_000, "flow_limit": 1_000, "orphan_mask": 65_535})
}

/// The port that queues what `name` sends: a VLAN's frames wait at its
/// parent.
fn queueing_port(name: &str, ports: &[Port]) -> String {
    let mut name = name;
    for _ in 0..4 {
        match ports.iter().find(|port| port.name == name) {
            Some(port) if port.kind == "vlan" && !port.parent.is_empty() => name = &port.parent,
            _ => break,
        }
    }
    name.to_string()
}

/// Where the device limits' packets leave: the interfaces of the usable
/// lines (name and interface) and the ports of the LAN bridges. An interface
/// with an upload shaper (`shaped`) keeps it: cake does not hold packets
/// for later, so the limit goes on dropping there.
pub fn pacers(lines: &[(String, String)], lans: &[Lan], ports: &[Port], shaped: &BTreeSet<String>) -> Vec<Pacer> {
    let mut out: Vec<Pacer> = Vec::new();
    let exists = |name: &str| ports.iter().any(|port| port.name == name);
    for (line, interface) in lines {
        if out.iter().any(|row| row.interface == *interface) {
            continue;
        }
        let port = queueing_port(interface, ports);
        let (state, message) = if !exists(&port) {
            ("waiting", format!("interface {port} does not exist"))
        } else if shaped.contains(&port) {
            ("shaped", "the upload shaper is here: device limits drop".to_string())
        } else {
            ("active", String::new())
        };
        out.push(Pacer { interface: interface.clone(), line: line.clone(), lan: String::new(), ports: vec![port], state, message });
    }
    for lan in lans {
        if out.iter().any(|row| row.interface == lan.bridge) {
            continue;
        }
        let mut members: Vec<String> = ports.iter().filter(|port| port.master == lan.bridge).map(|port| queueing_port(&port.name, ports)).collect();
        members.sort();
        members.dedup();
        let (state, message) = if !exists(&lan.bridge) {
            ("waiting", format!("bridge {} does not exist", lan.bridge))
        } else if members.is_empty() {
            ("waiting", format!("bridge {} has no ports", lan.bridge))
        } else if members.iter().any(|port| shaped.contains(port)) {
            ("shaped", "a port has an upload shaper: device limits drop".to_string())
        } else {
            ("active", String::new())
        };
        out.push(Pacer { interface: lan.bridge.clone(), line: String::new(), lan: lan.id.clone(), ports: members, state, message });
    }
    out
}

/// The line type a line resolves to.
pub fn resolve_link(line: &Line, view: &LineView) -> Link {
    match line.link {
        Link::Auto if view.driver == "pppoe" => Link::Pppoe,
        Link::Auto => Link::Ethernet,
        link => link,
    }
}

/// What the host says that the plan depends on.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HostView {
    /// The configured core engine order has the XDP engine.
    pub xdp: bool,
    /// Whether an uplink's cake can tell the LAN devices behind Veer's NAT
    /// apart (the option `veer_nat`). None: the host does not know the
    /// option. Some(false): it does, but the kernel did not take it.
    pub veer_nat: Option<bool>,
}

/// The full option set of a cake shaper, every option `net.qdisc.list`
/// reports, so the result compares with what it lists and replaces the
/// whole state. `compensation` None is raw; `veer_nat` None leaves the
/// option out (see [`HostView`]).
pub fn cake_options(
    bandwidth_kbps: u64, diffserv: &str, flow_mode: &str, veer_nat: Option<bool>, ingress: bool, ack_filter: bool, compensation: Option<Compensation>,
) -> Value {
    let (overhead, mpu, link_layer) = compensation.map(|c| (c.overhead.clamp(-64, 256), c.mpu, c.link_layer)).unwrap_or((0, 0, "none"));
    let mut options = json!({
        "bandwidth_bps": bandwidth_kbps * 1000,
        "diffserv": diffserv,
        "flow_mode": flow_mode,
        "nat": false,
        "ack_filter": if ack_filter { "on" } else { "off" },
        "overhead": overhead,
        "mpu": mpu,
        "link_layer": link_layer,
        "raw": compensation.is_none(),
        "rtt_us": 100_000,
        "memory_limit": 0,
        "wash": false,
        "ingress": ingress,
        "split_gso": true,
        "autorate_ingress": false,
        "fwmark": 0,
    });
    if let Some(veer_nat) = veer_nat {
        options["veer_nat"] = json!(veer_nat);
    }
    options
}

/// Whether the options a list item reports are the ones wanted.
pub fn options_match(current: &Value, wanted: &Value) -> bool {
    let Some(wanted) = wanted.as_object() else { return false };
    wanted.iter().all(|(key, value)| {
        let have = &current[key.as_str()];
        match (have.as_f64(), value.as_f64()) {
            (Some(a), Some(b)) => a == b,
            _ => have == value,
        }
    })
}

/// The download each LAN gets, in kbit/s: its share of `total`, LANs
/// without one splitting what the written shares leave, never below the
/// smallest rate.
pub fn lan_bandwidths(lans: &[Lan], shares: &BTreeMap<String, u64>, total: u64) -> Vec<u64> {
    let written: u64 = lans.iter().filter_map(|lan| shares.get(&lan.id)).sum();
    let unwritten = lans.iter().filter(|lan| !shares.contains_key(&lan.id)).count() as u64;
    let left = 100u64.saturating_sub(written);
    lans.iter()
        .map(|lan| {
            // Per mille, so that three LANs splitting 100% get 33.3% each.
            let permille = match shares.get(&lan.id) {
                Some(percent) => percent.saturating_mul(10),
                None => left.saturating_mul(10) / unwritten.max(1),
            };
            (total.saturating_mul(permille) / 1000).max(crate::config::MIN_KBPS)
        })
        .collect()
}

/// The plan. `present` are the interfaces that exist.
pub fn build(settings: &Settings, views: &[LineView], lans: &[Lan], present: &BTreeSet<String>, host: HostView) -> Plan {
    let mut plan = Plan::default();
    if host.xdp {
        plan.warnings.push(Warning {
            code: "xdp_engine",
            message: "the XDP forwarding engine is in kernel_engine_order: traffic it forwards bypasses the qdiscs and is not shaped".into(),
        });
    }

    // Upload: one shaper per physical interface, the lines on it summed.
    let mut groups: Vec<(String, Vec<usize>)> = Vec::new();
    for (index, line) in settings.lines.iter().enumerate() {
        let Some(view) = views.get(index) else {
            break;
        };
        if !view.interface.is_empty() {
            plan.watched.insert(view.interface.clone());
        }
        if line.upload_kbps == 0 {
            continue;
        }
        let waiting = if !view.usable {
            Some(view.reason.clone())
        } else if !present.contains(&view.interface) {
            Some(format!("interface {} does not exist", view.interface))
        } else {
            None
        };
        if let Some(message) = waiting {
            plan.entries.push(Entry {
                interface: view.interface.clone(),
                role: "upload",
                lines: vec![line.name().to_string()],
                lan: String::new(),
                state: "waiting",
                bandwidth_kbps: line.upload_kbps,
                link: resolve_link(line, view).as_str(),
                message,
            });
            continue;
        }
        match groups.iter_mut().find(|(interface, _)| *interface == view.interface) {
            Some((_, members)) => members.push(index),
            None => groups.push((view.interface.clone(), vec![index])),
        }
    }
    // After the NAT every IPv4 packet has the line's address. With veer_nat
    // cake still knows the devices: fair between them, then between each
    // one's flows. Without it only flows can be told apart.
    let upload_flow_mode = if host.veer_nat == Some(true) { "dual-srchost" } else { "triple-isolate" };
    for (interface, members) in groups {
        let first = &settings.lines[members[0]];
        let view = &views[members[0]];
        let link = resolve_link(first, view);
        let upload: u64 = members.iter().map(|&index| settings.lines[index].upload_kbps).sum();
        let download: u64 = members.iter().map(|&index| settings.lines[index].download_kbps).sum();
        let ack = match first.ack_filter {
            AckFilter::On => true,
            AckFilter::Off => false,
            AckFilter::Auto => download > 0 && download >= upload * ACK_FILTER_RATIO,
        };
        let mut compensation = first.compensation(link);
        if let Some(c) = compensation.as_mut().filter(|_| view.driver == "pppoe") {
            c.overhead += PPPOE_UPLOAD_OVERHEAD_ADJUST;
        }
        let names: Vec<String> = members.iter().map(|&index| settings.lines[index].name().to_string()).collect();
        let message = if names.len() > 1 { format!("shared by lines {}", names.join(", ")) } else { String::new() };
        plan.shapers.push(Shaper {
            interface: interface.clone(),
            options: cake_options(upload, "diffserv3", upload_flow_mode, host.veer_nat, false, ack, compensation),
            entry: plan.entries.len(),
        });
        plan.entries.push(Entry { interface, role: "upload", lines: names, lan: String::new(), state: "active", bandwidth_kbps: upload, link: link.as_str(), message });
    }

    // Download: on every LAN bridge, the usable lines' download summed and
    // split between the LANs.
    let configured = settings.lines.iter().any(|line| line.download_kbps > 0);
    if !configured {
        return plan;
    }
    let usable: Vec<usize> = (0..settings.lines.len().min(views.len()))
        .filter(|&index| settings.lines[index].download_kbps > 0 && views[index].usable)
        .collect();
    let total: u64 = usable.iter().map(|&index| settings.lines[index].download_kbps).fold(0u64, u64::saturating_add);
    // The line type of the first usable line (the download's bottleneck is
    // the line too); without one, of the first line with a download.
    let reference = usable.first().copied().or_else(|| settings.lines.iter().position(|line| line.download_kbps > 0)).unwrap_or(0);
    let Some(ref_view) = views.get(reference) else {
        return plan;
    };
    let link = resolve_link(&settings.lines[reference], ref_view);
    let compensation = settings.lines[reference].compensation(link);
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    let mut unique_lans = Vec::new();
    for lan in lans {
        if seen.insert(lan.bridge.as_str()) {
            unique_lans.push(lan.clone());
        } else {
            plan.warnings.push(Warning {
                code: "duplicate_bridge",
                message: format!("LAN {} shares bridge {} with another LAN and was skipped", lan.id, lan.bridge),
            });
        }
    }
    let lans = unique_lans;
    let bandwidths = lan_bandwidths(&lans, &settings.lan_shares, total);
    if total > 0 && bandwidths.iter().sum::<u64>() > total {
        plan.warnings.push(Warning {
            code: "lan_shares",
            message: format!(
                "the LANs' download shares add up to {} kbit/s, more than the {total} kbit/s of the usable lines: a LAN without a share gets the smallest rate",
                bandwidths.iter().sum::<u64>()
            ),
        });
    }
    let upload_interfaces: BTreeSet<String> = plan.shapers.iter().map(|shaper| shaper.interface.clone()).collect();
    for (lan, bandwidth) in lans.iter().zip(bandwidths) {
        plan.watched.insert(lan.bridge.clone());
        let mut entry = Entry {
            interface: lan.bridge.clone(),
            role: "download",
            lines: Vec::new(),
            lan: lan.id.clone(),
            state: "waiting",
            bandwidth_kbps: if total > 0 { bandwidth } else { 0 },
            link: link.as_str(),
            message: String::new(),
        };
        if total == 0 {
            entry.message = "no line with a download rate is usable".into();
        } else if !present.contains(&lan.bridge) {
            entry.message = format!("bridge {} does not exist", lan.bridge);
        } else if upload_interfaces.contains(&lan.bridge) {
            entry.state = "error";
            entry.message = format!("{} is also a line's upload interface", lan.bridge);
        } else {
            entry.state = "active";
            plan.shapers.push(Shaper {
                interface: lan.bridge.clone(),
                options: cake_options(bandwidth, "besteffort", "dual-dsthost", host.veer_nat.map(|_| false), true, false, compensation),
                entry: plan.entries.len(),
            });
        }
        plan.entries.push(entry);
    }
    plan
}
