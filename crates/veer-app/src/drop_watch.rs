//! Which packets the kernel drops, and why: `/api/diagnostics/drops`, the
//! panel's "Packet Drops" card and `veer drops` (docs/KERNEL.md "Packet
//! drops").
//!
//! A watch runs for the seconds it was asked for (60 at most). Only then is
//! a small eBPF program on the kernel's kfree_skb tracepoint
//! (internal/app/ebpf/drop-watch-bpf.c, crate::drop_watch_linux); it counts
//! by reason, function, interface and protocol. This module keeps the one
//! watch there can be, ends it, and turns its counts into a report.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::BufRead;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use anyhow::{anyhow, Result};
use serde_json::{json, Value};

pub const DROP_WATCH_DEFAULT_SECONDS: u64 = 10;
pub const DROP_WATCH_MAX_SECONDS: u64 = 60;

/// The entries a report lists, the most packets first.
const REPORT_ENTRIES: usize = 200;

/// Where the kernel frees a packet a program redirected to interface 0:
/// how the programs that hand packets to the kernel module end the original
/// of each packet the module sent on (veer_tc_consumed in
/// plugins/include/veer_plugin_helpers.h).
const HANDED_OVER_FUNCTION: &str = "skb_do_redirect";

/// Frees the packets a large one was merged from, after the large one: its
/// own entry, if it was dropped, says why, and these are no drops of their
/// own.
const PARTS_FUNCTION: &str = "skb_release_data";

/// The first packet of an entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DropExample {
    /// None for packets that are neither IPv4 nor IPv6.
    pub addresses: Option<(IpAddr, IpAddr)>,
    pub source_port: u16,
    pub destination_port: u16,
    pub length: u32,
}

/// The packets freed from one place in the kernel for one reason.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DropCount {
    /// A kernel address; it stays in the daemon.
    pub location: u64,
    pub reason: u32,
    pub if_index: u32,
    /// EtherType.
    pub protocol: u16,
    /// The IP protocol number.
    pub transport: u8,
    pub packets: u64,
    pub bytes: u64,
    pub example: DropExample,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DropCounts {
    pub entries: Vec<DropCount>,
    /// Packets of other network namespaces (containers).
    pub other_namespaces: u64,
    /// Messages between local programs, which the kernel frees the same way.
    pub not_packets: u64,
    /// Packets the kernel's table had no room for.
    pub not_recorded: u64,
}

/// What a network card counts by itself: packets it could not hand to the
/// kernel, so the kernel never saw them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CardCounters {
    pub if_index: u32,
    pub name: String,
    pub rx_missed: u64,
    pub rx_errors: u64,
    pub tx_errors: u64,
}

/// A running watch in the kernel; dropping it ends it.
pub trait DropSource: Send {
    fn read(&self) -> Result<DropCounts>;
    /// Whether the kernel gives reasons (Linux 5.17).
    fn has_reasons(&self) -> bool;
    /// Whether interfaces and addresses could be read (kernel BTF).
    fn has_packets(&self) -> bool;
    /// The kernel's name of a reason without its prefix.
    fn reason_name(&self, reason: u32) -> Option<String>;
    /// Whether the optional kernel module is loaded.
    fn module_loaded(&self) -> bool;
    /// The interfaces of the daemon's network namespace.
    fn cards(&self) -> Vec<CardCounters>;
    /// The functions the addresses are in, of those it finds.
    fn functions(&self, locations: &BTreeSet<u64>) -> HashMap<u64, String>;
}

/// Opens a watch in the running kernel.
pub fn open_drop_source() -> Result<Box<dyn DropSource>> {
    #[cfg(target_os = "linux")]
    return crate::drop_watch_linux::open_kernel_drop_source();
    #[cfg(not(target_os = "linux"))]
    Err(anyhow!("packet drops can only be watched on Linux"))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DropWatchError {
    /// A watch is running already.
    Running,
    /// Not between 1 and [`DROP_WATCH_MAX_SECONDS`].
    Seconds,
}

impl std::fmt::Display for DropWatchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DropWatchError::Running => f.write_str("packet drops are being watched already"),
            DropWatchError::Seconds => write!(f, "seconds must be between 1 and {DROP_WATCH_MAX_SECONDS}"),
        }
    }
}

impl std::error::Error for DropWatchError {}

struct Watch {
    /// Tells a watch from the one after it.
    number: u64,
    source: Box<dyn DropSource>,
    started: Instant,
    seconds: u64,
    cards_before: Vec<CardCounters>,
    /// The functions looked up so far; None where there is no name.
    functions: HashMap<u64, Option<String>>,
}

#[derive(Default)]
struct State {
    watches: u64,
    running: Option<Watch>,
    finished: Option<Value>,
}

#[derive(Default)]
struct Shared {
    state: Mutex<State>,
    ended: Condvar,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Keeps the report of the running watch and takes its program out of
    /// the kernel.
    fn finish(&self, state: &mut State) {
        if let Some(mut watch) = state.running.take() {
            state.finished = Some(watch.report("finished"));
        }
        self.ended.notify_all();
    }

    fn end_in_time(&self, number: u64) {
        let mut state = self.lock();
        while let Some(watch) = state.running.as_ref().filter(|watch| watch.number == number) {
            let left = Duration::from_secs(watch.seconds).saturating_sub(watch.started.elapsed());
            if left.is_zero() {
                return self.finish(&mut state);
            }
            state = self.ended.wait_timeout(state, left).unwrap_or_else(PoisonError::into_inner).0;
        }
    }
}

/// The daemon's drop watch (ProcessManager::drop_watch).
#[derive(Default)]
pub struct DropWatch {
    shared: Arc<Shared>,
}

impl DropWatch {
    /// Starts a watch and returns its first view.
    pub fn start(&self, seconds: u64) -> Result<Value> {
        self.start_with(seconds, open_drop_source)
    }

    fn start_with(&self, seconds: u64, open: impl FnOnce() -> Result<Box<dyn DropSource>>) -> Result<Value> {
        if !(1..=DROP_WATCH_MAX_SECONDS).contains(&seconds) {
            return Err(DropWatchError::Seconds.into());
        }
        let mut state = self.shared.lock();
        if state.running.is_some() {
            return Err(DropWatchError::Running.into());
        }
        let source = open()?;
        state.watches += 1;
        let number = state.watches;
        let cards_before = source.cards();
        let mut watch = Watch { number, source, started: Instant::now(), seconds, cards_before, functions: HashMap::new() };
        let shared = self.shared.clone();
        std::thread::Builder::new()
            .name("drop-watch".into())
            .spawn(move || shared.end_in_time(number))
            .map_err(|err| anyhow!("start the thread that ends the watch: {err}"))?;
        let view = watch.report("running");
        state.running = Some(watch);
        Ok(view)
    }

    /// Ends a running watch before its time; the view after it.
    pub fn stop(&self) -> Value {
        self.shared.finish(&mut self.shared.lock());
        self.view()
    }

    /// The running watch so far, else the last one, else `idle`.
    pub fn view(&self) -> Value {
        let mut state = self.shared.lock();
        match &mut state.running {
            Some(watch) => watch.report("running"),
            None => state.finished.clone().unwrap_or_else(|| json!({ "state": "idle" })),
        }
    }
}

impl Watch {
    fn report(&mut self, state: &str) -> Value {
        let elapsed = self.started.elapsed().as_secs_f64().min(self.seconds as f64);
        let mut view = json!({
            "state": state,
            "seconds": self.seconds,
            "elapsed_seconds": (elapsed * 10.0).round() / 10.0,
        });
        match self.source.read() {
            Ok(counts) => {
                self.look_up_functions(&counts);
                let cards = self.source.cards();
                let body = build_report(&counts, self, &cards);
                if let (Value::Object(view), Value::Object(body)) = (&mut view, body) {
                    view.extend(body);
                }
            }
            Err(err) => view["error"] = Value::String(format!("{err:#}")),
        }
        view
    }

    fn look_up_functions(&mut self, counts: &DropCounts) {
        let unknown: BTreeSet<u64> = counts.entries.iter().map(|entry| entry.location).filter(|at| !self.functions.contains_key(at)).collect();
        if unknown.is_empty() {
            return;
        }
        let mut found = self.source.functions(&unknown);
        for at in unknown {
            self.functions.insert(at, found.remove(&at));
        }
    }
}

/// What entries are listed by.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct ReportKey {
    function: Option<String>,
    reason: u32,
    if_index: u32,
    protocol: u16,
    transport: u8,
}

fn build_report(counts: &DropCounts, watch: &Watch, cards: &[CardCounters]) -> Value {
    let handed_over_here = watch.source.module_loaded();
    let mut handed_over = 0;
    // One line for the places of a function that free for the same reason.
    let mut merged: BTreeMap<ReportKey, DropCount> = BTreeMap::new();
    for entry in &counts.entries {
        let function = watch.functions.get(&entry.location).cloned().flatten();
        if function.as_deref() == Some(PARTS_FUNCTION) {
            continue;
        }
        if handed_over_here && function.as_deref() == Some(HANDED_OVER_FUNCTION) {
            handed_over += entry.packets;
            continue;
        }
        let key = ReportKey { function, reason: entry.reason, if_index: entry.if_index, protocol: entry.protocol, transport: entry.transport };
        merged
            .entry(key)
            .and_modify(|known| {
                known.packets += entry.packets;
                known.bytes += entry.bytes;
            })
            .or_insert_with(|| entry.clone());
    }
    let packets: u64 = merged.values().map(|entry| entry.packets).sum();
    let bytes: u64 = merged.values().map(|entry| entry.bytes).sum();
    let mut entries: Vec<(ReportKey, DropCount)> = merged.into_iter().collect();
    entries.sort_by(|a, b| b.1.packets.cmp(&a.1.packets).then_with(|| a.0.cmp(&b.0)));
    let left_out = entries.len().saturating_sub(REPORT_ENTRIES);
    entries.truncate(REPORT_ENTRIES);
    let names: HashMap<u32, &str> = cards.iter().map(|card| (card.if_index, card.name.as_str())).collect();
    json!({
        "has_reasons": watch.source.has_reasons(),
        "has_packets": watch.source.has_packets(),
        "packets": packets,
        "bytes": bytes,
        "handed_over": handed_over,
        "other_namespaces": counts.other_namespaces,
        "not_recorded": counts.not_recorded,
        "entries_left_out": left_out,
        "entries": entries.iter().map(|(key, entry)| entry_json(key, entry, watch, &names)).collect::<Vec<_>>(),
        "cards": card_changes(&watch.cards_before, cards),
    })
}

fn entry_json(key: &ReportKey, entry: &DropCount, watch: &Watch, names: &HashMap<u32, &str>) -> Value {
    let mut out = json!({
        "function": key.function.as_deref().unwrap_or(""),
        "ifindex": key.if_index,
        "interface": names.get(&key.if_index).copied().unwrap_or(""),
        "protocol": protocol_name(key.protocol),
        "transport": transport_name(key.transport),
        "packets": entry.packets,
        "bytes": entry.bytes,
    });
    if watch.source.has_reasons() {
        out["reason_code"] = key.reason.into();
        out["reason"] = watch.source.reason_name(key.reason).unwrap_or_default().into();
    }
    if watch.source.has_packets() {
        let example = &entry.example;
        let mut first = json!({ "length": example.length });
        if let Some((source, destination)) = example.addresses {
            first["source"] = source.to_string().into();
            first["destination"] = destination.to_string().into();
            if example.source_port != 0 || example.destination_port != 0 {
                first["source_port"] = example.source_port.into();
                first["destination_port"] = example.destination_port.into();
            }
        }
        out["example"] = first;
    }
    out
}

/// The cards whose own counters went up since the watch began.
fn card_changes(before: &[CardCounters], now: &[CardCounters]) -> Vec<Value> {
    let before: HashMap<u32, &CardCounters> = before.iter().map(|card| (card.if_index, card)).collect();
    now.iter()
        .filter_map(|card| {
            let old = before.get(&card.if_index)?;
            let missed = card.rx_missed.saturating_sub(old.rx_missed);
            let rx_errors = card.rx_errors.saturating_sub(old.rx_errors);
            let tx_errors = card.tx_errors.saturating_sub(old.tx_errors);
            (missed + rx_errors + tx_errors > 0)
                .then(|| json!({ "interface": card.name, "ifindex": card.if_index, "rx_missed": missed, "rx_errors": rx_errors, "tx_errors": tx_errors }))
        })
        .collect()
}

/// What an EtherType is called in the report; "" for none.
fn protocol_name(protocol: u16) -> String {
    match protocol {
        0 => String::new(),
        0x0800 => "IPv4".into(),
        0x0806 => "ARP".into(),
        0x86dd => "IPv6".into(),
        0x8100 | 0x88a8 => "VLAN".into(),
        0x8863 => "PPPoE discovery".into(),
        0x8864 => "PPPoE".into(),
        0x88cc => "LLDP".into(),
        other => format!("0x{other:04x}"),
    }
}

fn transport_name(transport: u8) -> String {
    match transport {
        0 => String::new(),
        1 => "ICMP".into(),
        2 => "IGMP".into(),
        4 => "IPIP".into(),
        6 => "TCP".into(),
        17 => "UDP".into(),
        41 => "IPv6".into(),
        47 => "GRE".into(),
        50 => "ESP".into(),
        58 => "ICMPv6".into(),
        other => format!("IP {other}"),
    }
}

/// The addresses of an example as the program stores them: network byte
/// order, an IPv4 address in the first four bytes.
pub fn example_addresses(protocol: u16, source: [u8; 16], destination: [u8; 16]) -> Option<(IpAddr, IpAddr)> {
    let v4 = |raw: [u8; 16]| IpAddr::V4(Ipv4Addr::new(raw[0], raw[1], raw[2], raw[3]));
    if source == [0; 16] && destination == [0; 16] {
        return None;
    }
    match protocol {
        0x0800 => Some((v4(source), v4(destination))),
        0x86dd => Some((IpAddr::V6(Ipv6Addr::from(source)), IpAddr::V6(Ipv6Addr::from(destination)))),
        _ => None,
    }
}

/// The functions `addresses` are in, from the text of /proc/kallsyms: for
/// each, the code symbol closest below it. What the compiler adds to a name
/// (`.constprop.0`) is left out. Where the kernel hides addresses all of
/// them read 0 and none is found.
pub fn kernel_functions(symbols: impl BufRead, addresses: &BTreeSet<u64>) -> HashMap<u64, String> {
    let addresses: Vec<u64> = addresses.iter().copied().collect();
    let mut closest: Vec<Option<(u64, String)>> = vec![None; addresses.len()];
    for line in symbols.lines() {
        let Ok(line) = line else { break };
        let mut parts = line.split_ascii_whitespace();
        let (Some(at), Some(kind), Some(name)) = (parts.next(), parts.next(), parts.next()) else { continue };
        if !matches!(kind, "t" | "T" | "w" | "W") {
            continue;
        }
        let Some(at) = u64::from_str_radix(at, 16).ok().filter(|at| *at != 0) else { continue };
        // A packet is freed by a call, and the address is where the call
        // returns to: past the start of the function it is in.
        let first = addresses.partition_point(|address| *address <= at);
        if let Some(slot) = closest.get_mut(first) {
            if slot.as_ref().is_none_or(|(known, _)| *known < at) {
                *slot = Some((at, name.split('.').next().unwrap_or(name).to_string()));
            }
        }
    }
    let mut out = HashMap::new();
    let mut last: Option<(u64, String)> = None;
    for (address, found) in addresses.into_iter().zip(closest) {
        // Every address above a symbol's is above those below it too.
        if found.is_some() {
            last = found;
        }
        if let Some((_, name)) = &last {
            out.insert(address, name.clone());
        }
    }
    out
}

#[cfg(test)]
mod tests;
