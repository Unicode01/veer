//! The terminal table (docs/DEVICES.md): the devices behind the LAN
//! interfaces, by MAC address, each with an index in the TC dataplane's
//! `terminal_ids` / `terminals` / `terminal_stats` maps, a policy (a rate
//! limit per direction, blocked) and counters.
//!
//! The table follows the neighbour table of the LAN interfaces (the parent
//! interfaces of the egress NAT entries the kernel runtime runs): the
//! daemon's netlink monitor hands it neighbour events, and a device it
//! already knows costs a memory update only. Counters are read when the API
//! asks; the store is written when a policy changes and when the daemon
//! stops, never on a timer.
//!
//! The logic here is portable and runs against the [`TerminalMaps`] and
//! [`DeviceNetwork`] traits; crate::device_table_linux has the eBPF maps
//! and netlink behind them.

use std::collections::{BTreeMap, VecDeque};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::Result;
use veer_gocompat::log;
use veer_gocompat::time::{GoTime, RFC3339};
use veer_store::{DeviceRecord, Db};

use crate::gosync::Mutex;

/// Devices the table holds: index 0 stands for "no device".
pub const DEVICE_TABLE_CAPACITY: u32 = 4095;
/// A rate limit lets a burst of this many milliseconds at its rate through
/// (docs/DEVICES.md 3.4). It has to cover a TCP sender's retransmission
/// timeout (at least 200 ms on Linux, 300 ms on Windows): a sender that
/// lost a whole flight to the limit sends nothing for that long, and the
/// limit gives back only as much of the pause as the burst holds. Measured
/// on the test box at 10 Mbit/s and 0.1 ms round trip: 100 ms carried 49%
/// to 88% of the limit, 200 ms 94% to 99%, 400 ms 99% to 101%...
pub const DEVICE_LIMIT_BURST_MS: u64 = 400;
/// ...and never less than this many bytes.
pub const DEVICE_LIMIT_BURST_BYTES: u64 = 65_536;
/// In a paced direction (docs/DEVICES.md 3.6) a packet over the limit waits
/// in fq for its turn instead of being dropped, for at most this many
/// milliseconds at the rate: the queue the device's own traffic may build...
pub const DEVICE_PACE_HORIZON_MS: u64 = 50;
/// ...and no less than this many bytes (a few full-size packets at low
/// rates).
pub const DEVICE_PACE_HORIZON_BYTES: u64 = 16_384;
/// The highest rate limit the API takes, in kbit/s.
pub const DEVICE_LIMIT_MAX_KBPS: u64 = 10_000_000;
/// The longest name a device can be given (docs/DEVICES.md 10), in
/// characters.
pub const DEVICE_NAME_MAX_CHARS: usize = 64;
/// Recycled indices kept queued once every index has been used, so the
/// index of a device just recycled is not given to the next new device at
/// once: a download-only flow still carrying it gets time to drop it
/// (docs/DEVICES.md 2.4, 3.2).
pub const DEVICE_RECYCLE_RESERVE: usize = 16;

/// `terminals` flags bit: drop every packet of the device.
pub const TERMINAL_FLAG_BLOCKED: u32 = 0x1;
/// `terminals` flags bit, shifted left by the direction: the direction is
/// paced (FORWARD_TERMINAL_FLAG_PACE_UP).
pub const TERMINAL_FLAG_PACE_UP: u32 = 0x2;
/// Directions in `terminals` and `terminal_stats`.
pub const TERMINAL_UP: usize = 0;
pub const TERMINAL_DOWN: usize = 1;

/// Neighbour states that are not a device (linux/neighbour.h).
/// The default of the automatic cleanup (docs/DEVICES.md 9.4): devices
/// offline for longer than this many days lose their record; 0 turns it off.
pub const DEVICE_AUTO_CLEANUP_DEFAULT_DAYS: u32 = 30;
/// The longest offline time the automatic cleanup accepts, in days.
pub const DEVICE_AUTO_CLEANUP_MAX_DAYS: u32 = 3650;
/// The store's name of the automatic cleanup setting.
pub const DEVICE_SETTING_AUTO_CLEANUP_DAYS: &str = "auto_cleanup_days";
pub const NUD_INCOMPLETE: i32 = 0x01;
pub const NUD_FAILED: i32 = 0x20;

veer_ebpf::pod! {
    /// struct terminal_id_key (8 bytes).
    #[derive(Debug, PartialEq, Eq)]
    pub struct TerminalIdKey {
        pub mac: [u8; 6],
        pub pad: u16,
    }
}

veer_ebpf::pod! {
    /// struct terminal_limit (24 bytes).
    #[derive(Debug, PartialEq, Eq)]
    pub struct TerminalLimit {
        pub cost_q16: u64,
        pub burst_ns: u64,
        pub tat_ns: u64,
    }
}

veer_ebpf::pod! {
    /// struct terminal_state (56 bytes): `limit` by direction.
    #[derive(Debug, PartialEq, Eq)]
    pub struct TerminalStateValue {
        pub flags: u32,
        pub pad: u32,
        pub limit: [TerminalLimit; 2],
    }
}

veer_ebpf::pod! {
    /// struct terminal_stats (per CPU, 48 bytes), by direction.
    #[derive(Debug, PartialEq, Eq)]
    pub struct TerminalStatsValue {
        pub bytes: [u64; 2],
        pub packets: [u64; 2],
        pub dropped: [u64; 2],
    }
}

/// A device's counters, by direction.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DeviceCounters {
    pub bytes: [u64; 2],
    pub packets: [u64; 2],
    pub dropped: [u64; 2],
}

impl DeviceCounters {
    pub fn add(&self, other: &DeviceCounters) -> DeviceCounters {
        let sum = |a: [u64; 2], b: [u64; 2]| [a[0].wrapping_add(b[0]), a[1].wrapping_add(b[1])];
        DeviceCounters { bytes: sum(self.bytes, other.bytes), packets: sum(self.packets, other.packets), dropped: sum(self.dropped, other.dropped) }
    }

    /// The sum of the per-CPU values of one device.
    pub fn sum_per_cpu(values: &[TerminalStatsValue]) -> DeviceCounters {
        values.iter().fold(DeviceCounters::default(), |acc, value| {
            acc.add(&DeviceCounters { bytes: value.bytes, packets: value.packets, dropped: value.dropped })
        })
    }
}

/// What applies to a device. Rates in kbit/s, 0 for no limit.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DevicePolicy {
    pub upload_kbps: u64,
    pub download_kbps: u64,
    pub blocked: bool,
}

impl DevicePolicy {
    /// Whether the device has a limit or is blocked: such devices are never
    /// recycled.
    pub fn is_set(&self) -> bool {
        self.upload_kbps != 0 || self.download_kbps != 0 || self.blocked
    }

    /// The `terminals` value: both limits idle (`tat_ns` 0). A limited
    /// direction `pacing` paces has its flag and waits up to
    /// [`pace_horizon_ns`] instead of the burst.
    pub fn state(&self, pacing: &DevicePacing) -> TerminalStateValue {
        let mut flags = if self.blocked { TERMINAL_FLAG_BLOCKED } else { 0 };
        let mut limit = |direction: usize, kbps: u64| {
            let paced = kbps != 0 && pacing.paces(direction);
            if paced {
                flags |= TERMINAL_FLAG_PACE_UP << direction;
            }
            let burst_ns = if paced { pace_horizon_ns(kbps) } else { limit_burst_ns(kbps) };
            TerminalLimit { cost_q16: limit_cost_q16(kbps), burst_ns, tat_ns: 0 }
        };
        let limits = [limit(TERMINAL_UP, self.upload_kbps), limit(TERMINAL_DOWN, self.download_kbps)];
        TerminalStateValue { flags, pad: 0, limit: limits }
    }
}

/// Which directions the dataplane paces (docs/DEVICES.md 3.6).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DevicePacing {
    /// The TC programs can pace (Linux 5.18, bpf_skb_set_tstamp).
    pub available: bool,
    /// By direction: fq is the root qdisc of every interface the direction
    /// leaves by ([`interface_paces`]).
    pub fq: [bool; 2],
}

impl DevicePacing {
    /// Whether limits of `direction` are paced.
    pub fn paces(&self, direction: usize) -> bool {
        self.available && self.fq[direction]
    }

    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({"available": self.available, "upload": self.paces(TERMINAL_UP), "download": self.paces(TERMINAL_DOWN)})
    }
}

/// Nanoseconds one byte costs at `kbps`, with 16 fractional bits; 0 for no
/// limit.
pub fn limit_cost_q16(kbps: u64) -> u64 {
    if kbps == 0 {
        return 0;
    }
    (8_000_000u64 << 16) / kbps
}

/// How far a limit's clock may run ahead: [`DEVICE_LIMIT_BURST_MS`] at the
/// rate, and no less than [`DEVICE_LIMIT_BURST_BYTES`] at it; 0 for no
/// limit.
pub fn limit_burst_ns(kbps: u64) -> u64 {
    if kbps == 0 {
        return 0;
    }
    let by_time = DEVICE_LIMIT_BURST_MS * 1_000_000;
    let by_bytes = DEVICE_LIMIT_BURST_BYTES * 8_000_000 / kbps;
    by_time.max(by_bytes)
}

/// How long a packet of a paced limit may wait: [`DEVICE_PACE_HORIZON_MS`],
/// and no less than [`DEVICE_PACE_HORIZON_BYTES`] at the rate; 0 for no
/// limit.
pub fn pace_horizon_ns(kbps: u64) -> u64 {
    if kbps == 0 {
        return 0;
    }
    let by_time = DEVICE_PACE_HORIZON_MS * 1_000_000;
    let by_bytes = DEVICE_PACE_HORIZON_BYTES * 8_000_000 / kbps;
    by_time.max(by_bytes)
}

/// A link as [`interface_paces`] sees it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PaceLink {
    pub name: String,
    pub ifindex: i32,
    /// The bridge it is a port of, 0 for none.
    pub master: i32,
    pub bridge: bool,
    /// The link its frames go on to: a VLAN's parent, or where the plugin
    /// hook that takes them sends them ([`follow_hook_outputs`]); 0 for none.
    pub lower: i32,
    /// For a veth, the other end; 0 otherwise.
    pub peer: i32,
    /// A hook at its egress takes the frames before its own qdisc.
    pub taken: bool,
}

/// Where a plugin's TC hook sends the frames it takes from `interface`
/// (`output_interface` of its binding record), such as the PPPoE client's
/// from its local boundary to the physical port. `egress`: it runs at the
/// interface's egress, before the qdisc there.
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct HookOutput {
    pub interface: String,
    pub output: String,
    pub egress: bool,
}

/// Points the links whose frames a plugin hook takes at the link it sends
/// them by. A hook at a veth's ingress takes what the other end sent, which
/// has been through that end's qdisc.
pub fn follow_hook_outputs(links: &mut [PaceLink], outputs: &[HookOutput]) {
    let find = |links: &[PaceLink], name: &str| links.iter().find(|link| link.name == name).map(|link| (link.ifindex, link.peer));
    for output in outputs {
        let (Some((ifindex, peer)), Some((lower, _))) = (find(links, &output.interface), find(links, &output.output)) else { continue };
        let target = if output.egress { ifindex } else { peer };
        // Both ends have to name each other: a peer in another namespace
        // has an ifindex that means another link here.
        for link in links.iter_mut().filter(|link| link.ifindex == target && (output.egress || link.peer == ifindex)) {
            link.lower = lower;
            link.taken = output.egress;
        }
    }
}

/// A qdisc as [`interface_paces`] sees it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PaceQdisc {
    pub ifindex: i32,
    pub handle: u32,
    pub parent: u32,
    pub kind: String,
}

/// TC_H_ROOT.
const QDISC_ROOT: u32 = 0xffff_ffff;

/// Whether what `name` sends leaves by fq, which honours the departure
/// time a paced limit gives a packet: fq is its root qdisc, or mq is and
/// every queue of it has fq. A bridge's packets leave by its ports, each of
/// which must; a link without a queue of its own (noqueue) leaves by the one
/// below it: a VLAN by its parent, the boundary of a plugin's session by the
/// interface the plugin's hook names. A bridge without ports and a link that is not there do not.
pub fn interface_paces(name: &str, links: &[PaceLink], qdiscs: &[PaceQdisc]) -> bool {
    let Some(link) = links.iter().find(|link| link.name == name) else { return false };
    if !link.bridge {
        return link_paces(link, links, qdiscs, 0);
    }
    let mut ports = links.iter().filter(|port| port.master == link.ifindex).peekable();
    ports.peek().is_some() && ports.all(|port| link_paces(port, links, qdiscs, 0))
}

fn link_paces(link: &PaceLink, links: &[PaceLink], qdiscs: &[PaceQdisc], depth: usize) -> bool {
    let ifindex = link.ifindex;
    let below = || depth < 4 && links.iter().find(|lower| lower.ifindex == link.lower).is_some_and(|lower| link_paces(lower, links, qdiscs, depth + 1));
    if link.taken {
        return below();
    }
    let root = qdiscs.iter().find(|q| q.ifindex == ifindex && q.parent == QDISC_ROOT);
    match root.map(|q| q.kind.as_str()) {
        Some("fq") => true,
        Some("mq") => {
            let major = root.map_or(0, |q| q.handle & 0xffff_0000);
            let mut queues = qdiscs.iter().filter(|q| q.ifindex == ifindex && q.parent != QDISC_ROOT && q.parent & 0xffff_0000 == major).peekable();
            queues.peek().is_some() && queues.all(|q| q.kind == "fq")
        }
        // Without a queue of its own the frames queue at the link below
        // (stacked VLANs, a PPPoE session on one: a few levels at most).
        Some("noqueue") | None if link.lower != 0 => below(),
        _ => false,
    }
}

// ---- addresses ----

/// `aa:bb:cc:dd:ee:ff` or `aa-bb-cc-dd-ee-ff`, any case.
pub fn parse_mac(text: &str) -> Option<[u8; 6]> {
    let text = text.trim();
    let separator = if text.contains('-') { '-' } else { ':' };
    let parts: Vec<&str> = text.split(separator).collect();
    if parts.len() != 6 {
        return None;
    }
    let mut mac = [0u8; 6];
    for (slot, part) in mac.iter_mut().zip(parts) {
        if part.len() != 2 {
            return None;
        }
        *slot = u8::from_str_radix(part, 16).ok()?;
    }
    Some(mac)
}

/// Lowercase `aa:bb:cc:dd:ee:ff`.
pub fn format_mac(mac: &[u8; 6]) -> String {
    mac.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(":")
}

/// A unicast address other than all zeros.
pub fn mac_is_unicast(mac: &[u8; 6]) -> bool {
    mac[0] & 0x01 == 0 && *mac != [0u8; 6]
}

/// The `{device}` of the API paths.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeviceRef {
    Mac([u8; 6]),
    Ip(IpAddr),
}

pub fn parse_device_ref(text: &str) -> Result<DeviceRef, DeviceTableError> {
    if let Some(mac) = parse_mac(text) {
        if !mac_is_unicast(&mac) {
            return Err(DeviceTableError::Invalid(format!("{} is not a unicast MAC address", format_mac(&mac))));
        }
        return Ok(DeviceRef::Mac(mac));
    }
    match text.trim().parse::<IpAddr>() {
        Ok(ip) => Ok(DeviceRef::Ip(ip)),
        Err(_) => Err(DeviceTableError::Invalid(format!("device {text:?} is neither a MAC address nor an IP address"))),
    }
}

/// The device a neighbour entry stands for, if any: an IPv4 or IPv6 entry
/// with a unicast link-layer address that is not INCOMPLETE or FAILED.
pub fn neighbour_device_mac(family: i32, state: i32, hardware_addr: Option<&[u8]>) -> Option<[u8; 6]> {
    const AF_INET: i32 = 2;
    const AF_INET6: i32 = 10;
    if family != AF_INET && family != AF_INET6 {
        return None;
    }
    if state & (NUD_INCOMPLETE | NUD_FAILED) != 0 {
        return None;
    }
    let mac: [u8; 6] = hardware_addr?.try_into().ok()?;
    mac_is_unicast(&mac).then_some(mac)
}

// ---- errors ----

/// Why an API call failed, with its HTTP status.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DeviceTableError {
    /// 400.
    Invalid(String),
    /// 404.
    NotFound(String),
    /// 409.
    Disabled,
    /// 409: the request does not fit the device's state (it is online, has
    /// a policy or a reservation).
    Conflict(String),
    /// 507.
    Full,
    /// 500.
    Internal(String),
}

impl DeviceTableError {
    pub fn status(&self) -> u16 {
        match self {
            DeviceTableError::Invalid(_) => 400,
            DeviceTableError::NotFound(_) => 404,
            DeviceTableError::Disabled | DeviceTableError::Conflict(_) => 409,
            DeviceTableError::Full => 507,
            DeviceTableError::Internal(_) => 500,
        }
    }

    pub fn message(&self) -> String {
        match self {
            DeviceTableError::Invalid(text) | DeviceTableError::NotFound(text) | DeviceTableError::Conflict(text) | DeviceTableError::Internal(text) => text.clone(),
            DeviceTableError::Disabled => "the device table is off (config device_table)".into(),
            DeviceTableError::Full => format!("the device table is full: all {DEVICE_TABLE_CAPACITY} devices have a policy"),
        }
    }
}

/// Reads a policy body: `upload_kbps`, `download_kbps` (0 to
/// [`DEVICE_LIMIT_MAX_KBPS`]) and `blocked`; a field left out is 0 or false.
pub fn parse_policy_body(body: &serde_json::Value) -> Result<DevicePolicy, DeviceTableError> {
    let Some(fields) = body.as_object() else {
        return Err(DeviceTableError::Invalid("invalid request body".into()));
    };
    let rate = |name: &str| -> Result<u64, DeviceTableError> {
        match fields.get(name) {
            None | Some(serde_json::Value::Null) => Ok(0),
            Some(value) => match value.as_u64() {
                Some(kbps) if kbps <= DEVICE_LIMIT_MAX_KBPS => Ok(kbps),
                _ => Err(DeviceTableError::Invalid(format!("{name} must be an integer from 0 to {DEVICE_LIMIT_MAX_KBPS}"))),
            },
        }
    };
    let blocked = match fields.get("blocked") {
        None | Some(serde_json::Value::Null) => false,
        Some(serde_json::Value::Bool(blocked)) => *blocked,
        Some(_) => return Err(DeviceTableError::Invalid("blocked must be a boolean".into())),
    };
    Ok(DevicePolicy { upload_kbps: rate("upload_kbps")?, download_kbps: rate("download_kbps")?, blocked })
}

/// Reads the body of `PUT /api/devices/{mac}/name`: `name`, without the
/// spaces around it; empty takes the name back.
pub fn parse_name_body(body: &serde_json::Value) -> Result<String, DeviceTableError> {
    let Some(name) = body.get("name").and_then(serde_json::Value::as_str) else {
        return Err(DeviceTableError::Invalid("name is required and must be a string".into()));
    };
    let name = name.trim();
    if name.chars().count() > DEVICE_NAME_MAX_CHARS {
        return Err(DeviceTableError::Invalid(format!("name must have at most {DEVICE_NAME_MAX_CHARS} characters")));
    }
    if name.chars().any(char::is_control) {
        return Err(DeviceTableError::Invalid("name must not have line breaks or other control characters".into()));
    }
    Ok(name.to_string())
}

// ---- what the table runs against ----

/// The three dataplane maps.
pub trait TerminalMaps: Send {
    fn write_state(&self, index: u32, value: &TerminalStateValue) -> Result<()>;
    fn write_id(&self, mac: &[u8; 6], index: u32) -> Result<()>;
    /// A missing key is no error.
    fn delete_id(&self, mac: &[u8; 6]) -> Result<()>;
    fn clear_stats(&self, index: u32) -> Result<()>;
    /// The sum over the possible CPUs.
    fn read_stats(&self, index: u32) -> Result<DeviceCounters>;
}

/// One neighbour entry that is a device.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceNeighbour {
    pub mac: [u8; 6],
    pub ip: Option<IpAddr>,
}

/// The host's links and neighbour tables.
pub trait DeviceNetwork {
    fn link_index(&self, name: &str) -> Option<i32>;
    /// The entries of one interface that are devices (IPv4 and IPv6).
    fn neighbours(&self, ifindex: i32) -> Vec<DeviceNeighbour>;
    /// Whether there are `names` and each of them [`interface_paces`], with
    /// `outputs` followed ([`follow_hook_outputs`]).
    fn paces(&self, _names: &[String], _outputs: &[HookOutput]) -> bool {
        false
    }
}

/// A network with no links (other systems, and tests that need none).
pub struct NoDeviceNetwork;

impl DeviceNetwork for NoDeviceNetwork {
    fn link_index(&self, _name: &str) -> Option<i32> {
        None
    }

    fn neighbours(&self, _ifindex: i32) -> Vec<DeviceNeighbour> {
        Vec::new()
    }
}

// ---- the table ----

/// One device in memory.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeviceEntry {
    pub mac: [u8; 6],
    pub index: u32,
    pub policy: DevicePolicy,
    /// Counters from the store and from maps this process no longer uses.
    pub base: DeviceCounters,
    /// The current maps' counters when last read.
    pub seen: DeviceCounters,
    /// Unix seconds.
    pub first_seen: i64,
    pub last_seen: i64,
}

/// A device as the API shows it. The fields after `last_seen` come from
/// the device inventory (crate::device_inventory, docs/DEVICES.md 6.7).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeviceView {
    pub mac: [u8; 6],
    pub interface: String,
    pub addresses: Vec<String>,
    pub counters: DeviceCounters,
    pub policy: DevicePolicy,
    pub first_seen: String,
    pub last_seen: String,
    /// The bridge member port the device is behind, when `interface` is a
    /// bridge that learned it.
    pub port: String,
    /// Whether a LAN interface has a neighbour entry for the device.
    pub online: bool,
    /// The name it was given on the panel (docs/DEVICES.md 10).
    pub name: String,
    /// The host name of its DHCPv4 lease, as the device sent it.
    pub hostname: String,
    pub lease: Option<DeviceLease>,
    pub reservation: Option<DeviceReservation>,
    /// Where the device is known from: `table`, `neighbour`, `lease`,
    /// `reservation`, in that order.
    pub sources: Vec<&'static str>,
    /// Its live flows in the dataplane, when the list counted them
    /// (docs/DEVICES.md 7.4): devices of the terminal table only.
    pub connections: Option<u64>,
    /// How long its TCP connections took to open lately, when the dataplane
    /// times them (config `tcp_latency`): devices of the terminal table
    /// only.
    pub tcp_latency: Option<crate::tcp_latency::TcpLatencyHistogram>,
    /// The flow entries a policy write that blocked the device removed
    /// (docs/DEVICES.md 8.2); only when it did evict.
    pub evicted: Option<u64>,
    /// Whether its record may be removed (docs/DEVICES.md 9.1): it has one,
    /// is offline, has no policy and no reservation.
    pub removable: bool,
}

/// The DHCPv4 lease a device holds.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeviceLease {
    /// The bridge of the DHCPv4 server.
    pub interface: String,
    pub address: String,
    /// Unix seconds.
    pub expires_at: i64,
}

/// The DHCPv4 reservation of a device.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeviceReservation {
    /// The bridge of the managed network.
    pub interface: String,
    pub address: String,
    pub remark: String,
}

/// Where a device is known from (`DeviceView::sources`).
pub const DEVICE_SOURCE_TABLE: &str = "table";
pub const DEVICE_SOURCE_NEIGHBOUR: &str = "neighbour";
pub const DEVICE_SOURCE_LEASE: &str = "lease";
pub const DEVICE_SOURCE_RESERVATION: &str = "reservation";

impl DeviceView {
    pub fn to_json(&self) -> serde_json::Value {
        let c = &self.counters;
        let mut out = serde_json::json!({
            "mac": format_mac(&self.mac),
            "interface": self.interface,
            "port": self.port,
            "addresses": self.addresses,
            "online": self.online,
            "name": self.name,
            "hostname": self.hostname,
            "sources": self.sources,
            "upload_bytes": c.bytes[TERMINAL_UP],
            "download_bytes": c.bytes[TERMINAL_DOWN],
            "upload_packets": c.packets[TERMINAL_UP],
            "download_packets": c.packets[TERMINAL_DOWN],
            "upload_dropped": c.dropped[TERMINAL_UP],
            "download_dropped": c.dropped[TERMINAL_DOWN],
            "upload_kbps": self.policy.upload_kbps,
            "download_kbps": self.policy.download_kbps,
            "blocked": self.policy.blocked,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "removable": self.removable,
        });
        if let Some(connections) = self.connections {
            out["connections"] = serde_json::json!(connections);
        }
        if let Some(latency) = &self.tcp_latency {
            out["tcp_latency"] = latency.to_json();
        }
        if let Some(evicted) = self.evicted {
            out["evicted"] = serde_json::json!(evicted);
        }
        if let Some(lease) = &self.lease {
            out["lease"] = serde_json::json!({
                "interface": lease.interface,
                "address": lease.address,
                "expires_at": format_unix(lease.expires_at),
            });
        }
        if let Some(reservation) = &self.reservation {
            out["reservation"] = serde_json::json!({
                "interface": reservation.interface,
                "address": reservation.address,
                "remark": reservation.remark,
            });
        }
        out
    }

    fn from_record(record: &DeviceRecord) -> Option<DeviceView> {
        Some(DeviceView {
            mac: parse_mac(&record.mac)?,
            counters: record_counters(record),
            policy: record_policy(record),
            first_seen: record.first_seen.clone(),
            last_seen: record.last_seen.clone(),
            sources: vec![DEVICE_SOURCE_TABLE],
            ..Default::default()
        })
    }
}

/// `GET /api/devices`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeviceList {
    pub enabled: bool,
    pub devices: Vec<DeviceView>,
    /// When the counters were read, Unix milliseconds; 0 with the table
    /// off (docs/DEVICES.md 7.3).
    pub sampled_at_ms: i64,
    /// When the connections were counted, Unix milliseconds; 0 when the
    /// list did not count them (7.4).
    pub connections_sampled_at_ms: i64,
    /// The cleanup's setting and what it would remove now (docs/DEVICES.md
    /// 9.4); only in the daemon's list.
    pub cleanup: Option<DeviceCleanupView>,
    /// Which directions the rate limits pace (docs/DEVICES.md 3.6); with the table on.
    pub pacing: Option<DevicePacing>,
}

/// `cleanup` of `GET /api/devices`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DeviceCleanupView {
    /// Days offline after which a record goes; 0: no automatic cleanup.
    pub auto_cleanup_days: u32,
    /// The devices a cleanup would remove now.
    pub removable: usize,
}

impl DeviceList {
    pub fn to_json(&self) -> serde_json::Value {
        let mut out = serde_json::json!({
            "enabled": self.enabled,
            "capacity": DEVICE_TABLE_CAPACITY,
            "sampled_at_ms": self.sampled_at_ms,
            "devices": self.devices.iter().map(DeviceView::to_json).collect::<Vec<_>>(),
        });
        if self.connections_sampled_at_ms > 0 {
            out["connections_sampled_at_ms"] = serde_json::json!(self.connections_sampled_at_ms);
        }
        if let Some(cleanup) = self.cleanup {
            out["cleanup"] = serde_json::json!({"auto_cleanup_days": cleanup.auto_cleanup_days, "removable": cleanup.removable});
        }
        if let Some(pacing) = self.pacing {
            out["pacing"] = pacing.to_json();
        }
        out
    }
}

/// Why a device's record may not be removed (docs/DEVICES.md 9.1), None
/// when it may: it must have a record, be offline and have neither a policy
/// nor a static IP reservation.
pub fn removal_refusal(view: &DeviceView) -> Option<DeviceTableError> {
    let mac = format_mac(&view.mac);
    if !view.sources.contains(&DEVICE_SOURCE_TABLE) {
        return Some(DeviceTableError::NotFound(format!("device {mac} has no record in the device table")));
    }
    if view.online {
        return Some(DeviceTableError::Conflict(format!("device {mac} is online; only offline devices can be removed")));
    }
    if view.policy.is_set() {
        return Some(DeviceTableError::Conflict(format!("device {mac} has a rate limit or a block; clear its policy first")));
    }
    if let Some(reservation) = &view.reservation {
        return Some(DeviceTableError::Conflict(format!("device {mac} has a static IP reservation on {}; remove the reservation first", reservation.interface)));
    }
    None
}

/// When a device was last seen, Unix seconds: `last_seen`, else
/// `first_seen`, else 0.
pub fn view_last_seen(view: &DeviceView) -> i64 {
    [&view.last_seen, &view.first_seen].into_iter().map(|text| parse_unix(text)).find(|&sec| sec > 0).unwrap_or(0)
}

/// What a removal did: the devices whose record went, by MAC.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeviceRemoval {
    pub removed: Vec<[u8; 6]>,
}

impl DeviceRemoval {
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({"removed": self.removed.iter().map(format_mac).collect::<Vec<_>>(), "count": self.removed.len()})
    }
}

pub(crate) fn format_unix(sec: i64) -> String {
    if sec <= 0 {
        return String::new();
    }
    GoTime::unix(sec, 0).utc().format_rfc3339()
}

fn parse_unix(text: &str) -> i64 {
    GoTime::parse(RFC3339, text).map(|t| t.unix_sec()).unwrap_or(0)
}

fn record_counters(record: &DeviceRecord) -> DeviceCounters {
    DeviceCounters {
        bytes: [record.upload_bytes, record.download_bytes],
        packets: [record.upload_packets, record.download_packets],
        dropped: [record.upload_dropped, record.download_dropped],
    }
}

fn record_policy(record: &DeviceRecord) -> DevicePolicy {
    let rate = |kbps: i64| (kbps.max(0) as u64).min(DEVICE_LIMIT_MAX_KBPS);
    DevicePolicy { upload_kbps: rate(record.upload_kbps), download_kbps: rate(record.download_kbps), blocked: record.blocked }
}

fn entry_record(entry: &DeviceEntry, totals: &DeviceCounters) -> DeviceRecord {
    DeviceRecord {
        mac: format_mac(&entry.mac),
        device_index: entry.index as i64,
        upload_kbps: entry.policy.upload_kbps as i64,
        download_kbps: entry.policy.download_kbps as i64,
        blocked: entry.policy.blocked,
        upload_bytes: totals.bytes[TERMINAL_UP],
        download_bytes: totals.bytes[TERMINAL_DOWN],
        upload_packets: totals.packets[TERMINAL_UP],
        download_packets: totals.packets[TERMINAL_DOWN],
        upload_dropped: totals.dropped[TERMINAL_UP],
        download_dropped: totals.dropped[TERMINAL_DOWN],
        first_seen: format_unix(entry.first_seen),
        last_seen: format_unix(entry.last_seen),
    }
}

struct AttachedMaps {
    identity: Vec<u32>,
    maps: Box<dyn TerminalMaps>,
}

/// Everything behind the table's lock.
struct DeviceTableState {
    capacity: u32,
    reserve: usize,
    devices: BTreeMap<[u8; 6], DeviceEntry>,
    /// The device holding each index (slot 0 unused).
    owners: Vec<Option<[u8; 6]>>,
    /// The next index to try that may never have been used.
    fresh: u32,
    /// Recycled indices, the earliest recycled first.
    free: VecDeque<u32>,
    maps: Option<AttachedMaps>,
    /// LAN interfaces by ifindex.
    lan: BTreeMap<i32, String>,
    full_logged: bool,
    pacing: DevicePacing,
    /// By direction, the interfaces it leaves by.
    pace_names: [Vec<String>; 2],
    /// Where plugin hooks send what they take ([`TerminalTable::set_hook_outputs`]).
    hook_outputs: Vec<HookOutput>,
}

impl DeviceTableState {
    fn new(capacity: u32, reserve: usize) -> DeviceTableState {
        DeviceTableState {
            capacity,
            reserve,
            devices: BTreeMap::new(),
            owners: vec![None; capacity as usize + 1],
            fresh: 1,
            free: VecDeque::new(),
            maps: None,
            lan: BTreeMap::new(),
            full_logged: false,
            pacing: DevicePacing::default(),
            pace_names: [Vec::new(), Vec::new()],
            hook_outputs: Vec::new(),
        }
    }

    fn map_op(&self, what: &str, op: impl FnOnce(&dyn TerminalMaps) -> Result<()>) -> Result<(), DeviceTableError> {
        match &self.maps {
            Some(attached) => op(attached.maps.as_ref()).map_err(|err| DeviceTableError::Internal(format!("device table: {what}: {err:#}"))),
            None => Ok(()),
        }
    }

    /// The current maps' counters of a device (zero without maps).
    fn current(&self, index: u32) -> DeviceCounters {
        match &self.maps {
            Some(attached) if index != 0 => attached.maps.read_stats(index).unwrap_or_else(|err| {
                log::printf!("device table: read counters of index {index}: {err:#}");
                DeviceCounters::default()
            }),
            _ => DeviceCounters::default(),
        }
    }

    /// An index for a new device: one never used, else the earliest
    /// recycled one, recycling devices without a policy (least recently seen
    /// first) to keep [`DEVICE_RECYCLE_RESERVE`] queued behind it.
    fn allocate(&mut self) -> Option<u32> {
        while self.fresh <= self.capacity {
            let index = self.fresh;
            self.fresh += 1;
            if self.owners[index as usize].is_none() {
                return Some(index);
            }
        }
        if self.free.len() <= self.reserve {
            self.recycle(self.reserve + 1 - self.free.len());
        }
        self.free.pop_front()
    }

    /// Takes up to `count` devices without a policy out of the table:
    /// `terminal_ids` first, then their state and counters.
    fn recycle(&mut self, count: usize) {
        let mut candidates: Vec<(i64, u32, [u8; 6])> =
            self.devices.values().filter(|e| !e.policy.is_set() && e.index != 0).map(|e| (e.last_seen, e.index, e.mac)).collect();
        candidates.sort();
        for (_, index, mac) in candidates.into_iter().take(count) {
            self.forget("recycle", mac, index);
        }
    }

    /// Takes one device out: `terminal_ids` first, then its state and
    /// counters; its index joins the end of the free queue, so it waits
    /// [`DEVICE_RECYCLE_RESERVE`] registrations before it is used again.
    fn forget(&mut self, what: &str, mac: [u8; 6], index: u32) {
        if index != 0 {
            if let Err(err) = self.map_op(what, |maps| {
                maps.delete_id(&mac)?;
                maps.write_state(index, &TerminalStateValue::default())?;
                maps.clear_stats(index)
            }) {
                log::printf!("{}", err.message());
            }
            self.owners[index as usize] = None;
            self.free.push_back(index);
        }
        self.devices.remove(&mac);
        self.full_logged = false;
    }

    /// Adds a device: its state, then its id, so an index in `terminal_ids`
    /// always finds its own device's state.
    fn register(&mut self, mac: [u8; 6], policy: DevicePolicy, now: i64) -> Result<&mut DeviceEntry, DeviceTableError> {
        let Some(index) = self.allocate() else {
            return Err(DeviceTableError::Full);
        };
        self.owners[index as usize] = Some(mac);
        let entry = DeviceEntry { mac, index, policy, first_seen: now, last_seen: now, ..Default::default() };
        let state = policy.state(&self.pacing);
        let programmed = self.map_op("register", |maps| {
            maps.clear_stats(index)?;
            maps.write_state(index, &state)?;
            maps.write_id(&mac, index)
        });
        self.devices.insert(mac, entry);
        programmed?;
        Ok(self.devices.get_mut(&mac).expect("just inserted"))
    }

    /// A neighbour entry on a LAN interface: a device the table knows only
    /// moves its last-seen time; a new one is registered.
    fn note(&mut self, mac: [u8; 6], now: i64) {
        if let Some(entry) = self.devices.get_mut(&mac) {
            entry.last_seen = now;
            return;
        }
        match self.register(mac, DevicePolicy::default(), now) {
            Ok(_) => {}
            Err(DeviceTableError::Full) => {
                if !self.full_logged {
                    self.full_logged = true;
                    log::printf!("device table: full, every device has a policy; {} is not registered", format_mac(&mac));
                }
            }
            Err(err) => log::printf!("{}", err.message()),
        }
    }

    /// Every device written to `maps`, state before id.
    fn program_all(&self) {
        for entry in self.devices.values() {
            if let Err(err) = self.map_op("program", |maps| {
                maps.write_state(entry.index, &entry.policy.state(&self.pacing))?;
                maps.write_id(&entry.mac, entry.index)
            }) {
                log::printf!("{}", err.message());
            }
        }
    }

    /// Takes `pacing` and writes the state of every device with a limit
    /// again if it changed what applies.
    fn apply_pacing(&mut self, pacing: DevicePacing) {
        if self.pacing == pacing {
            return;
        }
        let paced = |pacing: &DevicePacing| [pacing.paces(TERMINAL_UP), pacing.paces(TERMINAL_DOWN)];
        let changed = paced(&self.pacing) != paced(&pacing);
        self.pacing = pacing;
        if !changed {
            return;
        }
        let word = |on: bool| if on { "paced" } else { "dropped" };
        log::printf!(
            "device table: traffic over a rate limit is {} on upload, {} on download",
            word(pacing.paces(TERMINAL_UP)),
            word(pacing.paces(TERMINAL_DOWN))
        );
        for entry in self.devices.values().filter(|e| e.policy.upload_kbps != 0 || e.policy.download_kbps != 0) {
            if let Err(err) = self.map_op("pace", |maps| maps.write_state(entry.index, &entry.policy.state(&pacing))) {
                log::printf!("{}", err.message());
            }
        }
    }

    /// Reads every device's counters, moving its last-seen time when they
    /// moved; the totals by MAC.
    fn read_totals(&mut self, now: i64) -> BTreeMap<[u8; 6], DeviceCounters> {
        let current: Vec<([u8; 6], DeviceCounters)> = self.devices.values().map(|e| (e.mac, self.current(e.index))).collect();
        let mut totals = BTreeMap::new();
        for (mac, counters) in current {
            let entry = self.devices.get_mut(&mac).expect("device");
            if counters != entry.seen {
                entry.seen = counters;
                if now > 0 {
                    entry.last_seen = now;
                }
            }
            totals.insert(mac, entry.base.add(&counters));
        }
        totals
    }

    fn neighbour_index(&self, net: &dyn DeviceNetwork) -> BTreeMap<[u8; 6], (String, Vec<String>)> {
        let mut out: BTreeMap<[u8; 6], (String, Vec<String>)> = BTreeMap::new();
        for (ifindex, name) in &self.lan {
            for neighbour in net.neighbours(*ifindex) {
                let item = out.entry(neighbour.mac).or_insert_with(|| (name.clone(), Vec::new()));
                if let Some(ip) = neighbour.ip {
                    let ip = ip.to_string();
                    if !item.1.contains(&ip) {
                        item.1.push(ip);
                    }
                }
            }
        }
        out
    }

    fn view(&self, entry: &DeviceEntry, totals: DeviceCounters, neighbours: &BTreeMap<[u8; 6], (String, Vec<String>)>) -> DeviceView {
        let (interface, addresses) = neighbours.get(&entry.mac).cloned().unwrap_or_default();
        DeviceView {
            mac: entry.mac,
            interface,
            addresses,
            counters: totals,
            policy: entry.policy,
            first_seen: format_unix(entry.first_seen),
            last_seen: format_unix(entry.last_seen),
            sources: vec![DEVICE_SOURCE_TABLE],
            ..Default::default()
        }
    }
}

/// The process's terminal table.
pub struct DeviceTable {
    enabled: bool,
    db: Option<Db>,
    /// Whether the table holds every stored device: not after a start that
    /// could not read the store, and then a save adds to the stored rows
    /// instead of replacing them.
    store_read: AtomicBool,
    state: Mutex<DeviceTableState>,
}

impl DeviceTable {
    /// The table of a daemon; `enabled` is config `device_table` on a
    /// system with the TC dataplane.
    pub fn new(enabled: bool, db: Option<Db>) -> DeviceTable {
        DeviceTable::with_capacity(enabled, db, DEVICE_TABLE_CAPACITY, DEVICE_RECYCLE_RESERVE)
    }

    /// [`DeviceTable::new`] with another size (tests).
    pub fn with_capacity(enabled: bool, db: Option<Db>, capacity: u32, reserve: usize) -> DeviceTable {
        DeviceTable { enabled, db, store_read: AtomicBool::new(true), state: Mutex::new(DeviceTableState::new(capacity, reserve)) }
    }

    pub fn enabled(&self) -> bool {
        self.enabled
    }

    /// Takes the stored devices at start: indices as they were (an index
    /// out of range or taken twice gets a new one if the device has a
    /// policy, else the device is dropped), counters as the base.
    pub fn load(&self, records: &[DeviceRecord]) {
        let mut st = self.state.lock();
        let mut pending = Vec::new();
        for record in records {
            let Some(mac) = parse_mac(&record.mac) else { continue };
            if !mac_is_unicast(&mac) || st.devices.contains_key(&mac) {
                continue;
            }
            let entry = DeviceEntry {
                mac,
                index: 0,
                policy: record_policy(record),
                base: record_counters(record),
                seen: DeviceCounters::default(),
                first_seen: parse_unix(&record.first_seen),
                last_seen: parse_unix(&record.last_seen),
            };
            let index = record.device_index;
            if index >= 1 && index <= st.capacity as i64 && st.owners[index as usize].is_none() {
                st.owners[index as usize] = Some(mac);
                st.devices.insert(mac, DeviceEntry { index: index as u32, ..entry });
            } else if entry.policy.is_set() {
                pending.push(entry);
            }
        }
        for entry in pending {
            if let Some(index) = st.allocate() {
                st.owners[index as usize] = Some(entry.mac);
                st.devices.insert(entry.mac, DeviceEntry { index, ..entry });
            }
        }
    }

    /// Loads the stored devices from the core database.
    pub fn load_from_store(&self) -> Result<()> {
        let Some(db) = &self.db else { return Ok(()) };
        let records = match veer_store::get_devices(db) {
            Ok(records) => records,
            Err(err) => {
                self.store_read.store(false, Ordering::Relaxed);
                return Err(err);
            }
        };
        self.load(&records);
        Ok(())
    }

    /// Uses the dataplane maps `identity` names, made by `make` when they
    /// are not the maps in use. Counters of the maps it replaces become the
    /// devices' base; every device is written to the new maps.
    pub fn attach_maps(&self, identity: Vec<u32>, make: impl FnOnce() -> Result<Box<dyn TerminalMaps>>) -> Result<bool> {
        if !self.enabled {
            return Ok(false);
        }
        let mut st = self.state.lock();
        if st.maps.as_ref().is_some_and(|attached| attached.identity == identity) {
            return Ok(false);
        }
        let maps = make()?;
        let current: Vec<([u8; 6], DeviceCounters)> = st.devices.values().map(|e| (e.mac, st.current(e.index))).collect();
        for (mac, counters) in current {
            let entry = st.devices.get_mut(&mac).expect("device");
            entry.base = entry.base.add(&counters);
            entry.seen = DeviceCounters::default();
        }
        st.maps = Some(AttachedMaps { identity, maps });
        st.program_all();
        Ok(true)
    }

    /// The LAN interfaces by name; the neighbours of interfaces new to the
    /// table are registered.
    pub fn set_lan_interfaces(&self, names: &[String], net: &dyn DeviceNetwork, now: i64) {
        if !self.enabled {
            return;
        }
        let mut lan = BTreeMap::new();
        for name in names {
            if let Some(ifindex) = net.link_index(name) {
                lan.insert(ifindex, name.clone());
            }
        }
        let mut st = self.state.lock();
        if st.lan == lan {
            return;
        }
        let added: Vec<i32> = lan.keys().filter(|ifindex| !st.lan.contains_key(ifindex)).copied().collect();
        st.lan = lan;
        for ifindex in added {
            for neighbour in net.neighbours(ifindex) {
                st.note(neighbour.mac, now);
            }
        }
    }

    /// Which directions the rate limits pace (docs/DEVICES.md 3.6).
    pub fn pacing(&self) -> DevicePacing {
        self.state.lock().pacing
    }

    /// Whether the dataplane can pace (`available`) and, by direction, the
    /// interfaces the direction leaves by: upload the ones egress NAT and
    /// egress targets send to, download the LAN interfaces. A direction is
    /// paced when fq is at the root of all of them ([`interface_paces`]);
    /// a change writes every device with a limit again.
    pub fn set_pacing_interfaces(&self, available: bool, names: [Vec<String>; 2], net: &dyn DeviceNetwork) {
        if !self.enabled {
            return;
        }
        let outputs = self.state.lock().hook_outputs.clone();
        let fq = if available { [net.paces(&names[TERMINAL_UP], &outputs), net.paces(&names[TERMINAL_DOWN], &outputs)] } else { [false; 2] };
        let mut st = self.state.lock();
        st.pace_names = names;
        st.apply_pacing(DevicePacing { available, fq });
        let stale = st.hook_outputs != outputs;
        drop(st);
        if stale {
            self.refresh_pacing(net);
        }
    }

    /// Where the plugins' hooks send the frames they take, which decides
    /// what an interface such a hook empties leaves by.
    pub fn set_hook_outputs(&self, outputs: Vec<HookOutput>, net: &dyn DeviceNetwork) {
        if !self.enabled {
            return;
        }
        {
            let mut st = self.state.lock();
            if st.hook_outputs == outputs {
                return;
            }
            st.hook_outputs = outputs;
        }
        self.refresh_pacing(net);
    }

    /// Looks at the interfaces of [`Self::set_pacing_interfaces`] again: a
    /// root qdisc or a bridge's ports changed.
    pub fn refresh_pacing(&self, net: &dyn DeviceNetwork) {
        if !self.enabled {
            return;
        }
        let (pacing, names, outputs) = {
            let st = self.state.lock();
            (st.pacing, st.pace_names.clone(), st.hook_outputs.clone())
        };
        if !pacing.available {
            return;
        }
        let fq = [net.paces(&names[TERMINAL_UP], &outputs), net.paces(&names[TERMINAL_DOWN], &outputs)];
        let mut st = self.state.lock();
        // A newer set of interfaces has been looked at meanwhile.
        if st.pace_names == names && st.hook_outputs == outputs {
            st.apply_pacing(DevicePacing { fq, ..pacing });
        }
    }

    /// A neighbour event (a new or changed entry that is a device, see
    /// [`neighbour_device_mac`]). A known device costs a memory update.
    pub fn note_neighbour(&self, ifindex: i32, mac: [u8; 6], now: i64) {
        if !self.enabled {
            return;
        }
        let mut st = self.state.lock();
        if !st.lan.contains_key(&ifindex) {
            return;
        }
        st.note(mac, now);
    }

    /// `GET /api/devices`. With the table off, the stored devices.
    pub fn list(&self, net: &dyn DeviceNetwork, now: i64) -> Result<DeviceList, DeviceTableError> {
        if !self.enabled {
            let records = match &self.db {
                Some(db) => veer_store::get_devices(db).map_err(|err| DeviceTableError::Internal(format!("read devices: {err:#}")))?,
                None => Vec::new(),
            };
            return Ok(DeviceList { enabled: false, devices: records.iter().filter_map(DeviceView::from_record).collect(), ..Default::default() });
        }
        let mut st = self.state.lock();
        // Entries an event never brought (a lost netlink message) join here.
        let neighbours = st.neighbour_index(net);
        for mac in neighbours.keys() {
            if !st.devices.contains_key(mac) {
                st.note(*mac, now);
            }
        }
        let sampled_at_ms = unix_now_ms();
        let totals = st.read_totals(now);
        let devices = st.devices.values().map(|entry| st.view(entry, totals.get(&entry.mac).copied().unwrap_or_default(), &neighbours)).collect();
        Ok(DeviceList { enabled: true, devices, sampled_at_ms, pacing: Some(st.pacing), ..Default::default() })
    }

    fn resolve(st: &DeviceTableState, net: &dyn DeviceNetwork, device: DeviceRef) -> Result<[u8; 6], DeviceTableError> {
        match device {
            DeviceRef::Mac(mac) => Ok(mac),
            DeviceRef::Ip(ip) => {
                for ifindex in st.lan.keys() {
                    if let Some(neighbour) = net.neighbours(*ifindex).into_iter().find(|n| n.ip == Some(ip)) {
                        return Ok(neighbour.mac);
                    }
                }
                Err(DeviceTableError::NotFound(format!("no device has address {ip} on the LAN interfaces")))
            }
        }
    }

    /// `PUT /api/devices/{device}/policy`.
    pub fn put_policy(&self, net: &dyn DeviceNetwork, device: &str, policy: DevicePolicy, now: i64) -> Result<DeviceView, DeviceTableError> {
        self.put_policy_change(net, device, policy, now).map(|(view, _)| view)
    }

    /// [`Self::put_policy`], also saying whether the write blocked a device
    /// that was not blocked before (docs/DEVICES.md 8.2). The flag is in
    /// the dataplane when this returns.
    pub fn put_policy_change(&self, net: &dyn DeviceNetwork, device: &str, policy: DevicePolicy, now: i64) -> Result<(DeviceView, bool), DeviceTableError> {
        let device = parse_device_ref(device)?;
        if !self.enabled {
            return Err(DeviceTableError::Disabled);
        }
        let mut st = self.state.lock();
        let mac = DeviceTable::resolve(&st, net, device)?;
        let newly_blocked = match st.devices.get_mut(&mac) {
            Some(entry) => {
                let was_blocked = entry.policy.blocked;
                entry.policy = policy;
                let index = entry.index;
                let state = policy.state(&st.pacing);
                st.map_op("write policy", |maps| maps.write_state(index, &state))?;
                policy.blocked && !was_blocked
            }
            None => {
                st.register(mac, policy, now)?;
                policy.blocked
            }
        };
        Ok((self.finish_policy_change(&mut st, net, mac)?, newly_blocked))
    }

    /// `DELETE /api/devices/{device}/policy`.
    pub fn delete_policy(&self, net: &dyn DeviceNetwork, device: &str) -> Result<DeviceView, DeviceTableError> {
        let device = parse_device_ref(device)?;
        if !self.enabled {
            return Err(DeviceTableError::Disabled);
        }
        let mut st = self.state.lock();
        let mac = DeviceTable::resolve(&st, net, device)?;
        let Some(entry) = st.devices.get_mut(&mac) else {
            return Err(DeviceTableError::NotFound(format!("device {} is not in the device table", format_mac(&mac))));
        };
        entry.policy = DevicePolicy::default();
        let index = entry.index;
        let state = DevicePolicy::default().state(&st.pacing);
        st.map_op("clear policy", |maps| maps.write_state(index, &state))?;
        self.finish_policy_change(&mut st, net, mac)
    }

    /// Stores the changed device and answers with it.
    fn finish_policy_change(&self, st: &mut DeviceTableState, net: &dyn DeviceNetwork, mac: [u8; 6]) -> Result<DeviceView, DeviceTableError> {
        let entry = st.devices.get(&mac).cloned().expect("device");
        let current = st.current(entry.index);
        let totals = entry.base.add(&current);
        if let Some(db) = &self.db {
            veer_store::upsert_device(db, &entry_record(&entry, &totals)).map_err(|err| DeviceTableError::Internal(format!("store device: {err:#}")))?;
        }
        let neighbours = st.neighbour_index(net);
        Ok(st.view(&entry, totals, &neighbours))
    }

    /// Removes the records of `macs` (docs/DEVICES.md 9): the store's rows,
    /// then, with the table on, the devices and their map entries. A device
    /// that has a policy by now stays. The devices removed, by MAC.
    pub fn remove(&self, macs: &[[u8; 6]]) -> Result<DeviceRemoval, DeviceTableError> {
        let internal = |what: &str, err: anyhow::Error| DeviceTableError::Internal(format!("{what}: {err:#}"));
        let mut st = self.state.lock();
        let stored: BTreeMap<[u8; 6], DevicePolicy> = match (&self.db, self.enabled) {
            (Some(db), false) => {
                let records = veer_store::get_devices(db).map_err(|err| internal("read devices", err))?;
                records.iter().filter_map(|record| Some((parse_mac(&record.mac)?, record_policy(record)))).collect()
            }
            _ => BTreeMap::new(),
        };
        let removed: Vec<[u8; 6]> = macs
            .iter()
            .copied()
            .filter(|mac| match (self.enabled, st.devices.get(mac), stored.get(mac)) {
                (true, Some(entry), _) => !entry.policy.is_set(),
                (false, _, Some(policy)) => !policy.is_set(),
                _ => false,
            })
            .collect();
        if let Some(db) = &self.db {
            veer_store::delete_devices(db, &removed.iter().map(format_mac).collect::<Vec<_>>()).map_err(|err| internal("delete devices", err))?;
        }
        if self.enabled {
            for mac in &removed {
                let index = st.devices.get(mac).map(|entry| entry.index).unwrap_or(0);
                st.forget("remove", *mac, index);
            }
        }
        Ok(DeviceRemoval { removed })
    }

    /// Every device as the store keeps it, counters read now.
    pub fn records(&self) -> Vec<DeviceRecord> {
        let mut st = self.state.lock();
        let totals = st.read_totals(0);
        st.devices.values().map(|entry| entry_record(entry, totals.get(&entry.mac).unwrap_or(&DeviceCounters::default()))).collect()
    }

    /// Writes every device to the store in one transaction (the daemon
    /// stops). Nothing while the table is off.
    pub fn save(&self) -> Result<()> {
        if !self.enabled {
            return Ok(());
        }
        let Some(db) = &self.db else { return Ok(()) };
        let records = self.records();
        if self.store_read.load(Ordering::Relaxed) {
            return veer_store::replace_devices(db, &records);
        }
        for record in &records {
            veer_store::upsert_device(db, record)?;
        }
        Ok(())
    }

    /// The devices and the indices they hold.
    pub fn snapshot_indices(&self) -> BTreeMap<[u8; 6], u32> {
        self.state.lock().devices.values().map(|e| (e.mac, e.index)).collect()
    }
}

// ---- the process manager's side ----

/// The table of a daemon: on when config `device_table` asks for it on
/// Linux; the stored devices loaded.
pub fn new_device_table(cfg: &crate::model::Config, db: Option<Db>) -> DeviceTable {
    let enabled = cfg!(target_os = "linux") && cfg.device_table;
    let table = DeviceTable::new(enabled, db);
    if enabled {
        if let Err(err) = table.load_from_store() {
            log::printf!("device table: load stored devices: {err:#}");
        }
    }
    table
}

/// Unix seconds now.
pub fn unix_now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

/// Unix milliseconds now.
pub fn unix_now_ms() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as i64).unwrap_or(0)
}

/// The host's links and neighbours.
pub fn host_device_network() -> Box<dyn DeviceNetwork> {
    #[cfg(target_os = "linux")]
    {
        Box::new(crate::device_table_linux::NetlinkDeviceNetwork)
    }
    #[cfg(not(target_os = "linux"))]
    {
        Box::new(NoDeviceNetwork)
    }
}

/// Whether the TC programs pace the rate limits: the kernel lets them set a
/// packet's departure time (Linux 5.18). The TC runtime loads them so with
/// the table on.
pub fn device_pacing_available() -> bool {
    #[cfg(target_os = "linux")]
    {
        crate::kernel_runtime_linux::kernel_terminal_pacing_available()
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

/// Programs `coll`'s terminal maps unless the table already uses them.
#[cfg(target_os = "linux")]
fn attach_device_table_collection(table: &DeviceTable, coll: &veer_ebpf::Collection) {
    let identity = match crate::device_table_linux::terminal_maps_identity(coll) {
        Ok(identity) => identity,
        Err(err) => {
            log::printf!("device table: {err:#}");
            return;
        }
    };
    let make = || -> Result<Box<dyn TerminalMaps>> { Ok(Box::new(crate::device_table_linux::CollectionTerminalMaps::from_collection(coll)?)) };
    match table.attach_maps(identity, make) {
        Ok(true) => log::printf!("device table: programmed the dataplane maps"),
        Ok(false) => {}
        Err(err) => log::printf!("device table: {err:#}"),
    }
}

impl crate::procmgr::ProcessManager {
    pub(crate) fn enabled_device_table(&self) -> Option<&DeviceTable> {
        self.device_table.as_ref().filter(|table| table.enabled())
    }

    /// Follows the TC collection's terminal maps (a collection built from
    /// scratch has new ones).
    fn attach_device_table_maps(&self, table: &DeviceTable) {
        #[cfg(target_os = "linux")]
        if let Some(coll) = self.kernel_runtime.as_ref().and_then(|rt| rt.device_table_collection()) {
            attach_device_table_collection(table, &coll);
        }
        #[cfg(not(target_os = "linux"))]
        let _ = table;
    }

    /// Has the TC engine hand the table each collection it builds before
    /// the collection's programs attach, so no packet meets programs whose
    /// terminal maps are still empty (a blocked device would get through
    /// until the next reconcile pass ended).
    pub fn install_device_table_hook(self: &std::sync::Arc<Self>) {
        #[cfg(target_os = "linux")]
        if let (Some(_), Some(rt)) = (self.enabled_device_table(), self.kernel_runtime.as_ref()) {
            let pm = std::sync::Arc::downgrade(self);
            rt.set_device_table_hook(std::sync::Arc::new(move |coll| {
                if let Some(pm) = pm.upgrade() {
                    if let Some(table) = pm.enabled_device_table() {
                        attach_device_table_collection(table, coll);
                    }
                }
            }));
        }
    }

    /// After a dataplane reconcile: the current maps, `lan` (the parent
    /// interfaces of the egress NAT entries the kernel runtime runs) as the
    /// LAN interfaces, and `wan` (the interfaces those entries and the
    /// egress targets send to) with `lan` as the interfaces the rate limits'
    /// directions leave by.
    pub fn sync_device_table(&self, lan: &[String], wan: &[String]) {
        let Some(table) = self.enabled_device_table() else { return };
        self.attach_device_table_maps(table);
        let net = host_device_network();
        table.set_lan_interfaces(lan, net.as_ref(), unix_now());
        table.set_pacing_interfaces(device_pacing_available(), [wan.to_vec(), lan.to_vec()], net.as_ref());
    }

    /// A root qdisc came, went or changed, or a link did (a bridge may have
    /// gained or lost a port): which directions are paced may change.
    pub fn refresh_device_pacing(&self) {
        let Some(table) = self.enabled_device_table() else { return };
        table.refresh_pacing(host_device_network().as_ref());
    }

    /// The hooks of `catalog` that say where they send what they take (the
    /// PPPoE client's from its boundary to the physical port).
    pub fn sync_device_hook_outputs(&self, outputs: Vec<HookOutput>) {
        let Some(table) = self.enabled_device_table() else { return };
        table.set_hook_outputs(outputs, host_device_network().as_ref());
    }

    /// A neighbour event from the netlink monitor.
    pub fn note_device_neighbour(&self, deleted: bool, ifindex: i32, family: i32, state: i32, hardware_addr: Option<&[u8]>) {
        let Some(table) = self.enabled_device_table() else { return };
        if deleted {
            return;
        }
        if let Some(mac) = neighbour_device_mac(family, state, hardware_addr) {
            table.note_neighbour(ifindex, mac, unix_now());
        }
    }

    /// `GET /api/devices`: the device inventory (crate::device_inventory),
    /// whether or not the table is on; with `connections`, each device of
    /// the table carries its live flows (docs/DEVICES.md 7.4).
    pub fn list_devices(&self, connections: bool) -> Result<DeviceList, DeviceTableError> {
        if let Some(table) = self.enabled_device_table() {
            self.attach_device_table_maps(table);
        }
        let mut list = self.inventory_with_cleanup(true)?;
        self.attach_device_tcp_latency(&mut list);
        if connections {
            self.attach_device_connections(&mut list);
        }
        Ok(list)
    }

    /// Gives each device of the terminal table the handshake times of its
    /// connections, while the dataplane times them.
    fn attach_device_tcp_latency(&self, list: &mut DeviceList) {
        let Some(table) = self.enabled_device_table() else { return };
        let by_device = match self.tcp_latency_snapshot() {
            Ok(Some(snapshot)) => snapshot.by_device(),
            Ok(None) => return,
            Err(err) => return log::printf!("devices: read the handshake times: {err:#}"),
        };
        let indices = table.snapshot_indices();
        for device in &mut list.devices {
            if let Some(index) = indices.get(&device.mac) {
                device.tcp_latency = Some(by_device.get(index).copied().unwrap_or_default());
            }
        }
    }

    /// Gives each device of the terminal table its live flows: the kernel
    /// runtime counts them by terminal index at most every
    /// [`crate::device_inventory::INVENTORY_CONNECTIONS_TTL`].
    fn attach_device_connections(&self, list: &mut DeviceList) {
        let Some(table) = self.enabled_device_table() else { return };
        let Some(runtime) = self.kernel_runtime.as_ref() else { return };
        let counted = self.device_inventory.connections(std::time::Instant::now(), || match runtime.count_flows_by_terminal() {
            Ok(counts) => counts,
            Err(err) => {
                log::printf!("devices: count the flows by device: {err:#}");
                None
            }
        });
        let Some((sampled_at_ms, by_index)) = counted else { return };
        let indices = table.snapshot_indices();
        for device in &mut list.devices {
            if let Some(index) = indices.get(&device.mac) {
                device.connections = Some(by_index.get(index).copied().unwrap_or(0));
            }
        }
        list.connections_sampled_at_ms = sampled_at_ms;
    }

    /// `PUT /api/devices/{device}/policy`.
    pub fn put_device_policy(&self, device: &str, policy: DevicePolicy) -> Result<DeviceView, DeviceTableError> {
        let Some(table) = &self.device_table else {
            parse_device_ref(device)?;
            return Err(DeviceTableError::Disabled);
        };
        if table.enabled() {
            self.attach_device_table_maps(table);
        }
        let (view, newly_blocked) = table.put_policy_change(host_device_network().as_ref(), device, policy, unix_now())?;
        let evicted = if newly_blocked { self.evict_blocked_device(&view.mac) } else { None };
        let mut view = self.inventory_view(view);
        view.evicted = evicted;
        Ok(view)
    }

    /// docs/DEVICES.md 8.2: a device just blocked loses its flows, so its
    /// connections end instead of resuming after an unblock. Runs after the
    /// flag is in the dataplane (a packet meanwhile is dropped, it builds no
    /// entry). A failure only logs: the block holds either way.
    fn evict_blocked_device(&self, mac: &[u8; 6]) -> Option<u64> {
        match self.evict_dataplane_flows(&serde_json::json!({ "client_mac": format_mac(mac) })) {
            Ok(result) => Some(result.flows.max(0) as u64),
            Err(err) => {
                log::printf!("devices: evict the flows of blocked device {}: {err:#}", format_mac(mac));
                None
            }
        }
    }

    /// `DELETE /api/devices/{device}/policy`.
    pub fn delete_device_policy(&self, device: &str) -> Result<DeviceView, DeviceTableError> {
        let Some(table) = &self.device_table else {
            parse_device_ref(device)?;
            return Err(DeviceTableError::Disabled);
        };
        if table.enabled() {
            self.attach_device_table_maps(table);
        }
        let view = table.delete_policy(host_device_network().as_ref(), device)?;
        Ok(self.inventory_view(view))
    }

    /// The table, or the store alone when the manager has none.
    fn device_records<T>(&self, op: impl FnOnce(&DeviceTable) -> T) -> T {
        match &self.device_table {
            Some(table) => op(table),
            None => op(&DeviceTable::new(false, self.db.clone())),
        }
    }

    /// The inventory with the cleanup's setting and count (docs/DEVICES.md
    /// 9.5).
    fn inventory_with_cleanup(&self, confirm: bool) -> Result<DeviceList, DeviceTableError> {
        let mut list = self.inventory_list(confirm)?;
        list.cleanup = Some(DeviceCleanupView { auto_cleanup_days: self.device_auto_cleanup_days(), removable: list.devices.iter().filter(|view| view.removable).count() });
        Ok(list)
    }

    /// `PUT /api/devices/{mac}/name` (docs/DEVICES.md 10): the name of a
    /// device on the list, whether or not the table is on. It is kept by MAC
    /// address, apart from the record.
    pub fn put_device_name(&self, device: &str, name: &str) -> Result<DeviceView, DeviceTableError> {
        let mac = match parse_device_ref(device)? {
            DeviceRef::Mac(mac) => mac,
            DeviceRef::Ip(_) => return Err(DeviceTableError::Invalid("give the device's MAC address: a name belongs to a device, not to an address".into())),
        };
        let Some(db) = &self.db else { return Err(DeviceTableError::Internal("no store for the device names".into())) };
        if let Some(table) = self.enabled_device_table() {
            self.attach_device_table_maps(table);
        }
        let list = self.inventory_list(false)?;
        let Some(mut view) = list.devices.into_iter().find(|view| view.mac == mac) else {
            return Err(DeviceTableError::NotFound(format!("device {} is not on the device list", format_mac(&mac))));
        };
        veer_store::set_device_name(db, &format_mac(&mac), name).map_err(|err| DeviceTableError::Internal(format!("store the device name: {err:#}")))?;
        view.name = name.to_string();
        Ok(view)
    }

    /// `DELETE /api/devices/{mac}` (docs/DEVICES.md 9.2): the record of an
    /// offline device without a policy or a reservation.
    pub fn remove_device(&self, device: &str) -> Result<DeviceRemoval, DeviceTableError> {
        let mac = match parse_device_ref(device)? {
            DeviceRef::Mac(mac) => mac,
            DeviceRef::Ip(_) => return Err(DeviceTableError::Invalid("give the device's MAC address: an offline device has no address on the LAN".into())),
        };
        if let Some(table) = self.enabled_device_table() {
            self.attach_device_table_maps(table);
        }
        let list = self.inventory_list(false)?;
        let Some(view) = list.devices.iter().find(|view| view.mac == mac) else {
            return Err(DeviceTableError::NotFound(format!("device {} has no record in the device table", format_mac(&mac))));
        };
        if let Some(refusal) = removal_refusal(view) {
            return Err(refusal);
        }
        let removal = self.device_records(|table| table.remove(&[mac]))?;
        if removal.removed.is_empty() {
            // A policy came in meanwhile.
            return Err(DeviceTableError::Conflict(format!("device {} has a rate limit or a block; clear its policy first", format_mac(&mac))));
        }
        Ok(removal)
    }

    /// `POST /api/devices/cleanup` (docs/DEVICES.md 9.3) and the automatic
    /// cleanup (9.4): every removable device, or with `offline_days` only
    /// those last seen more than that many days ago.
    pub fn clean_offline_devices(&self, offline_days: u32, confirm: bool) -> Result<DeviceRemoval, DeviceTableError> {
        if let Some(table) = self.enabled_device_table() {
            self.attach_device_table_maps(table);
        }
        let list = self.inventory_list(confirm)?;
        let cutoff = unix_now() - i64::from(offline_days) * 86_400;
        let macs: Vec<[u8; 6]> = list.devices.iter().filter(|view| view.removable && (offline_days == 0 || view_last_seen(view) <= cutoff)).map(|view| view.mac).collect();
        if macs.is_empty() {
            return Ok(DeviceRemoval::default());
        }
        self.device_records(|table| table.remove(&macs))
    }

    /// The automatic cleanup's offline days: the stored setting, else
    /// [`DEVICE_AUTO_CLEANUP_DEFAULT_DAYS`].
    pub fn device_auto_cleanup_days(&self) -> u32 {
        let mut cached = self.device_inventory.auto_cleanup_days();
        if let Some(days) = *cached {
            return days;
        }
        let Some(db) = &self.db else { return DEVICE_AUTO_CLEANUP_DEFAULT_DAYS };
        let days = match veer_store::get_device_setting(db, DEVICE_SETTING_AUTO_CLEANUP_DAYS) {
            Ok(Some(days)) => days.clamp(0, i64::from(DEVICE_AUTO_CLEANUP_MAX_DAYS)) as u32,
            Ok(None) => DEVICE_AUTO_CLEANUP_DEFAULT_DAYS,
            Err(err) => {
                // Not kept: the next read tries the store again.
                log::printf!("devices: read the cleanup setting: {err:#}");
                return DEVICE_AUTO_CLEANUP_DEFAULT_DAYS;
            }
        };
        *cached = Some(days);
        days
    }

    /// `PUT /api/devices/settings`.
    pub fn put_device_auto_cleanup_days(&self, days: u32) -> Result<u32, DeviceTableError> {
        let Some(db) = &self.db else { return Err(DeviceTableError::Internal("no store for the device settings".into())) };
        veer_store::set_device_setting(db, DEVICE_SETTING_AUTO_CLEANUP_DAYS, i64::from(days)).map_err(|err| DeviceTableError::Internal(format!("store device settings: {err:#}")))?;
        *self.device_inventory.auto_cleanup_days() = Some(days);
        Ok(days)
    }

    /// The monitor's part (docs/DEVICES.md 9.4): due an hour after the last
    /// run, it removes the records of devices offline for longer than the
    /// setting. It confirms stale neighbours like a list (at most every
    /// 30 s for everyone), so a device that left is offline by the next run.
    pub fn auto_clean_devices(&self, now: std::time::Instant) {
        if !self.device_inventory.take_auto_cleanup(now) || (self.device_table.is_none() && self.db.is_none()) {
            return;
        }
        let days = self.device_auto_cleanup_days();
        if days == 0 {
            return;
        }
        match self.clean_offline_devices(days, true) {
            Ok(removal) if !removal.removed.is_empty() => log::printf!("devices: removed the records of {} devices offline for more than {days} days", removal.removed.len()),
            Ok(_) => {}
            Err(err) => log::printf!("devices: automatic cleanup: {}", err.message()),
        }
    }

    /// Stores every device (the daemon stops).
    pub fn save_device_table(&self) -> Result<()> {
        match self.enabled_device_table() {
            Some(table) => table.save(),
            None => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests;
