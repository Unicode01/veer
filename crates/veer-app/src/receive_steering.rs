//! Receive packet steering (`kernel_receive_steering`, docs/README.md): the
//! forwarding programs run on the CPU a packet was received on, and a port
//! with one receive queue, or one whose queues cannot tell the connections
//! apart (the port under a PPPoE session), hands every packet to one CPU.
//! The kernel can spread the packets by connection after the driver
//! (`/sys/class/net/<port>/queues/rx-<n>/rps_cpus`); with the setting on
//! Veer turns that on for the ports its forwarding receives on, and off
//! again when it stops or no longer uses the port.
//!
//! A mask somebody else wrote is left alone. The ports Veer wrote are kept
//! in a file next to the runtime metadata, so that the next start knows
//! them after a hot restart or a crash.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use veer_gocompat::json::{self, GoMap, GoSlice};
use veer_gocompat::log;

use crate::device_table::HookOutput;
use crate::gosync::Mutex;
use crate::model::ReceiveSteeringPort;

#[cfg(test)]
mod tests;

/// What a link is to [`steered_ports`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum SteerKind {
    /// A network card, physical or of a virtual machine.
    Card,
    Veth,
    Bridge,
    Bond,
    #[default]
    Other,
}

#[derive(Debug, Clone, Default)]
pub struct SteerLink {
    pub name: String,
    pub ifindex: i32,
    pub master: i32,
    /// A VLAN's parent.
    pub lower: i32,
    /// A veth's other end, by the index it has in its own namespace.
    pub peer: i32,
    pub kind: SteerKind,
}

/// The ports packets for `interfaces` come in on, and for each whether it
/// is under a session: its frames are encapsulated (a hook sends its output
/// there), and a card's receive queues see only the outer header. A bridge
/// stands for its cards, a bond for its members, a VLAN for its parent; a
/// veth counts when its other end is in another namespace (the uplink of a
/// container), not when both ends are a boundary in this one.
pub fn steered_ports(links: &[SteerLink], interfaces: &[String], outputs: &[HookOutput]) -> BTreeMap<String, bool> {
    let mut out = BTreeMap::new();
    let mut walk: Vec<(&SteerLink, bool, bool)> = Vec::new();
    let by_name = |name: &str| links.iter().find(|link| link.name == name);
    for (name, session) in interfaces.iter().map(|name| (name, false)).chain(outputs.iter().map(|output| (&output.output, true))) {
        walk.extend(by_name(name).map(|link| (link, session, true)));
    }
    let mut seen: BTreeSet<(i32, bool)> = BTreeSet::new();
    while let Some((link, session, direct)) = walk.pop() {
        if !seen.insert((link.ifindex, session)) {
            continue;
        }
        let boundary = || links.iter().any(|other| other.ifindex == link.peer && other.kind == SteerKind::Veth && other.peer == link.ifindex);
        match link.kind {
            SteerKind::Card => *out.entry(link.name.clone()).or_default() |= session,
            SteerKind::Veth if direct && !boundary() => *out.entry(link.name.clone()).or_default() |= session,
            SteerKind::Bridge | SteerKind::Bond => walk.extend(links.iter().filter(|port| port.master == link.ifindex).map(|port| (port, session, false))),
            _ if link.lower > 0 => walk.extend(links.iter().filter(|parent| parent.ifindex == link.lower).map(|parent| (parent, session, direct))),
            _ => {}
        }
    }
    out
}

/// The CPUs of a kernel list (`0-3,8`).
pub fn parse_cpu_list(text: &str) -> BTreeSet<u32> {
    let mut out = BTreeSet::new();
    for part in text.trim().split(',') {
        let (first, last) = part.split_once('-').unwrap_or((part, part));
        if let (Ok(first), Ok(last)) = (first.trim().parse::<u32>(), last.trim().parse::<u32>()) {
            out.extend(first..=last.min(first.saturating_add(8191)));
        }
    }
    out
}

/// `cpus` as the kernel writes a mask: 32 bits a group, the highest first.
pub fn cpu_mask(cpus: &BTreeSet<u32>) -> String {
    let groups = cpus.last().map_or(1, |last| last / 32 + 1);
    let words = (0..groups).rev().map(|group| cpus.iter().filter(|cpu| *cpu / 32 == group).fold(0u32, |word, cpu| word | 1 << (cpu % 32)));
    let mut out = String::new();
    for (i, word) in words.enumerate() {
        out.push_str(&if i == 0 { format!("{word:x}") } else { format!(",{word:08x}") });
    }
    out
}

/// A mask without the leading zeros and commas, which the kernel writes by
/// the number of possible CPUs; empty for no CPU.
fn plain_mask(mask: &str) -> String {
    mask.chars().filter(|c| c.is_ascii_hexdigit()).collect::<String>().trim_start_matches('0').to_ascii_lowercase()
}

/// The setting at work: `apply` after each reconcile, `release` at a stop.
pub struct ReceiveSteering {
    enabled: bool,
    sysfs: PathBuf,
    record: PathBuf,
    state: Mutex<SteeringState>,
}

#[derive(Default)]
struct SteeringState {
    /// The mask Veer wrote, by port.
    ours: BTreeMap<String, String>,
    report: Vec<ReceiveSteeringPort>,
    /// The links the last look saw, with their masters.
    links: BTreeMap<i32, i32>,
}

pub const RECEIVE_STEERING_RECORD: &str = "receive-steering.json";

/// [`ReceiveSteeringPort::state`]: spread by Veer.
pub const STEERING_ON: &str = "on";
/// Somebody else set a mask.
pub const STEERING_KEPT: &str = "kept";
/// The port has a receive queue for every CPU and can use them.
pub const STEERING_QUEUES: &str = "queues";
pub const STEERING_FAILED: &str = "failed";

impl ReceiveSteering {
    /// `record`: the file with the ports an earlier run wrote. With the
    /// setting off they are put back now.
    pub fn new(enabled: bool, sysfs: impl Into<PathBuf>, record: impl Into<PathBuf>) -> ReceiveSteering {
        let steering = ReceiveSteering { enabled, sysfs: sysfs.into(), record: record.into(), state: Mutex::new(SteeringState::default()) };
        if let Ok(data) = std::fs::read(&steering.record) {
            let mut ours: GoMap<String, String> = GoMap::default();
            if json::unmarshal(&data, &mut ours).is_ok() {
                steering.state.lock().ours = ours.iter().map(|(name, mask)| (name.clone(), mask.clone())).collect();
            }
            if !enabled {
                steering.release();
            }
        }
        steering
    }

    pub fn enabled(&self) -> bool {
        self.enabled
    }

    /// What was done with each port, by name.
    pub fn report(&self) -> Vec<ReceiveSteeringPort> {
        self.state.lock().report.clone()
    }

    fn queues(&self, port: &str) -> Vec<PathBuf> {
        let mut out: Vec<PathBuf> = std::fs::read_dir(self.sysfs.join("class/net").join(port).join("queues"))
            .map(|entries| entries.flatten().filter(|entry| entry.file_name().to_string_lossy().starts_with("rx-")).map(|entry| entry.path().join("rps_cpus")).collect())
            .unwrap_or_default();
        out.sort();
        out
    }

    /// The CPUs a port's packets may go to: the online ones, of the card's
    /// own memory node when that has more than one.
    fn cpus(&self, port: &str) -> BTreeSet<u32> {
        let read = |path: PathBuf| std::fs::read_to_string(path).map(|text| parse_cpu_list(&text)).unwrap_or_default();
        let online = read(self.sysfs.join("devices/system/cpu/online"));
        let local = read(self.sysfs.join("class/net").join(port).join("device/local_cpulist"));
        let near: BTreeSet<u32> = online.intersection(&local).copied().collect();
        if near.len() > 1 { near } else { online }
    }

    /// Spreads the packets of `ports` (see [`steered_ports`]) and puts back
    /// the ports it no longer has.
    pub fn apply(&self, ports: &BTreeMap<String, bool>) {
        if !self.enabled {
            return;
        }
        let mut state = self.state.lock();
        let mut ours = BTreeMap::new();
        let mut report = Vec::new();
        for (port, session) in ports {
            let (queues, cpus) = (self.queues(port), self.cpus(port));
            if queues.is_empty() {
                continue;
            }
            let mask = cpu_mask(&cpus);
            let mut item = ReceiveSteeringPort { interface: port.clone(), queues: queues.len() as i64, cpus: cpus.len() as i64, ..Default::default() };
            if cpus.len() < 2 || (queues.len() >= cpus.len() && !session) {
                item.state = STEERING_QUEUES.to_string();
                report.push(item);
                continue;
            }
            let known = state.ours.get(port).map(|mask| plain_mask(mask));
            for queue in &queues {
                let current = std::fs::read_to_string(queue).map(|text| plain_mask(&text)).unwrap_or_default();
                if !current.is_empty() && Some(&current) != known.as_ref() {
                    item.state = STEERING_KEPT.to_string();
                    break;
                }
            }
            if item.state.is_empty() {
                let failed = queues.iter().find_map(|queue| {
                    let current = std::fs::read_to_string(queue).map(|text| plain_mask(&text)).unwrap_or_default();
                    if current == plain_mask(&mask) { None } else { std::fs::write(queue, &mask).err() }
                });
                // Also after a failure: some queues may have it.
                ours.insert(port.clone(), mask.clone());
                item.state = if failed.is_some() { STEERING_FAILED } else { STEERING_ON }.to_string();
                item.error = failed.map(|err| err.to_string()).unwrap_or_default();
            }
            report.push(item);
        }
        for (port, mask) in &state.ours {
            if !ours.contains_key(port) {
                self.put_back(port, mask);
            }
        }
        for item in &report {
            if state.report.iter().any(|before| before == item) {
                continue;
            }
            match item.state.as_str() {
                STEERING_ON => log::printf!("receive steering: {} ({} receive queue(s)) spreads its packets over {} CPUs", item.interface, item.queues, item.cpus),
                STEERING_KEPT => log::printf!("receive steering: {} keeps the CPUs somebody else set", item.interface),
                STEERING_FAILED => log::printf!("receive steering: {}: {}", item.interface, item.error),
                _ => {}
            }
        }
        if ours != state.ours {
            self.write_record(&ours);
        }
        state.ours = ours;
        state.report = report;
    }

    /// Whether a link event calls for another look: a link the last one did
    /// not see, or another master. Traffic, state and address changes do
    /// not.
    pub fn link_changed(&self, ifindex: i32, master: i32, deleted: bool) -> bool {
        let mut state = self.state.lock();
        if deleted {
            state.links.remove(&ifindex);
            return false;
        }
        state.links.insert(ifindex, master) != Some(master)
    }

    /// The links of the look that `apply` follows.
    pub fn saw_links(&self, links: &[SteerLink]) {
        self.state.lock().links = links.iter().map(|link| (link.ifindex, link.master)).collect();
    }

    /// Puts back every port Veer wrote.
    pub fn release(&self) {
        let mut state = self.state.lock();
        for (port, mask) in std::mem::take(&mut state.ours) {
            self.put_back(&port, &mask);
        }
        state.report.clear();
        self.write_record(&BTreeMap::new());
    }

    /// No CPUs again on the queues of `port` that still have `mask`.
    fn put_back(&self, port: &str, mask: &str) {
        for queue in self.queues(port) {
            if std::fs::read_to_string(&queue).is_ok_and(|text| plain_mask(&text) == plain_mask(mask)) {
                if let Err(err) = std::fs::write(&queue, "0") {
                    log::printf!("receive steering: put {port} back: {err}");
                }
            }
        }
    }

    fn write_record(&self, ours: &BTreeMap<String, String>) {
        let written = if ours.is_empty() {
            match std::fs::remove_file(&self.record) {
                Err(err) if err.kind() != std::io::ErrorKind::NotFound => Err(err),
                _ => Ok(()),
            }
        } else {
            let record: GoMap<String, String> = ours.iter().map(|(name, mask)| (name.clone(), mask.clone())).collect();
            let _ = self.record.parent().map(Path::to_path_buf).map(std::fs::create_dir_all);
            json::marshal(&record).map_err(std::io::Error::other).and_then(|data| std::fs::write(&self.record, data))
        };
        if let Err(err) = written {
            log::printf!("receive steering: record {}: {err}", self.record.display());
        }
    }
}

/// The steering of a daemon.
#[cfg(target_os = "linux")]
pub fn new_receive_steering(cfg: &crate::model::Config) -> Option<ReceiveSteering> {
    let record = crate::kernel_runtime_hotrestart_linux::kernel_metadata_state_root().join(RECEIVE_STEERING_RECORD);
    Some(ReceiveSteering::new(cfg.kernel_receive_steering, "/sys", record))
}

#[cfg(not(target_os = "linux"))]
pub fn new_receive_steering(_cfg: &crate::model::Config) -> Option<ReceiveSteering> {
    None
}

/// The links of this namespace.
#[cfg(target_os = "linux")]
fn steer_links() -> Option<Vec<SteerLink>> {
    use veer_sys::netlink::LinkKind;
    const IFF_LOOPBACK: u32 = 0x8;
    let links = veer_sys::nlretry::link_list().ok()?;
    Some(
        links
            .iter()
            .map(|link| SteerLink {
                name: link.attrs.name.clone(),
                ifindex: link.attrs.index,
                master: link.attrs.master_index,
                lower: if matches!(link.kind, LinkKind::Vlan(_)) { link.attrs.parent_index } else { 0 },
                peer: if matches!(link.kind, LinkKind::Veth(_)) { link.attrs.parent_index } else { 0 },
                kind: match link.kind {
                    LinkKind::Device if link.attrs.raw_flags & IFF_LOOPBACK == 0 => SteerKind::Card,
                    LinkKind::Veth(_) => SteerKind::Veth,
                    LinkKind::Bridge(_) => SteerKind::Bridge,
                    LinkKind::Other("bond") => SteerKind::Bond,
                    _ => SteerKind::Other,
                },
            })
            .collect(),
    )
}

impl crate::procmgr::ProcessManager {
    /// The ports the forwarding receives on, as the kernel runtime and the
    /// plugins' hooks stand now. Nothing but a test of a flag with the
    /// setting off.
    pub fn sync_receive_steering(&self) {
        let Some(steering) = self.receive_steering.as_ref().filter(|steering| steering.enabled()) else { return };
        #[cfg(target_os = "linux")]
        {
            let Some(links) = steer_links() else { return };
            steering.saw_links(&links);
            let attached = self.kernel_runtime.as_deref().map(|rt| rt.forwarding_link_indexes()).unwrap_or_default();
            let interfaces: Vec<String> = links.iter().filter(|link| attached.contains(&(link.ifindex as i64))).map(|link| link.name.clone()).collect();
            let outputs = self.hook_outputs.lock().clone();
            steering.apply(&steered_ports(&links, &interfaces, &outputs));
        }
        #[cfg(not(target_os = "linux"))]
        let _ = steering;
    }

    /// A link event from the netlink monitor.
    pub fn note_receive_steering_link(&self, ifindex: i32, master: i32, deleted: bool) {
        if self.receive_steering.as_ref().is_some_and(|steering| steering.enabled() && steering.link_changed(ifindex, master, deleted)) {
            self.sync_receive_steering();
        }
    }

    pub fn receive_steering_report(&self) -> GoSlice<ReceiveSteeringPort> {
        self.receive_steering.as_ref().map(|steering| steering.report().into()).unwrap_or_default()
    }
}
