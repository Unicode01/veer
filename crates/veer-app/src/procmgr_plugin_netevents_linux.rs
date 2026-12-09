//! Port of internal/app/procmgr_plugin_netevents_linux.go: policy rules and
//! device offloads have no netlink subscription in the library. These
//! monitors listen on the routing rule groups and on ethtool's netlink
//! monitor group and publish net.rule and net.offload, so a plugin that
//! keeps rules or offloads in place can repair them when they change
//! instead of polling for drift. With no plugin subscribed a message is
//! read and dropped.
//!
//! Each monitor runs on its own thread (Go: a goroutine) and sleeps in
//! poll(2) on its socket and the stop latch's eventfd, so it wakes only for
//! a message or the stop, where Go closed the file under a blocked read.

use std::collections::BTreeMap;
use std::os::fd::AsFd;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, Result};
use rustix::event::{poll, PollFd, PollFlags, Timespec};
use veer_gocompat::json::GoValue;
use veer_gocompat::log;
use veer_sys::netlink::nl::{NetlinkMessage, NETLINK_GENERIC, NETLINK_ROUTE, RTNLGRP_IPV4_RULE, RTNLGRP_IPV6_RULE};
use veer_sys::netlink::subscribe::{open_netlink_groups, parse_netlink_messages, GroupSocket};

use crate::plugin_control_events::{PLUGIN_EVENT_TOPIC_NET_OFFLOAD, PLUGIN_EVENT_TOPIC_NET_RULE};
use crate::procmgr::{Latch, ProcessManager};

/// Go `pluginNetEventReceiveBuffer`.
pub const PLUGIN_NET_EVENT_RECEIVE_BUFFER: i32 = 1 << 20;
/// Go `pluginNetEventRetryMin`.
pub const PLUGIN_NET_EVENT_RETRY_MIN: Duration = Duration::from_secs(1);
/// Go `pluginNetEventRetryMax`.
pub const PLUGIN_NET_EVENT_RETRY_MAX: Duration = Duration::from_secs(30);
/// Go `fibRuleHeaderLen`: sizeof(struct fib_rule_hdr).
pub const FIB_RULE_HEADER_LEN: usize = 12;
/// Go `nlaTypeMask`.
pub const NLA_TYPE_MASK: u16 = 0x3fff;

const RTM_NEWRULE: u16 = 32;
const RTM_DELRULE: u16 = 33;
const FRA_IIFNAME: u16 = 3;
const FRA_PRIORITY: u16 = 6;
const FRA_TABLE: u16 = 15;
const FRA_OIFNAME: u16 = 17;
const GENL_HDRLEN: usize = 4;
const ETHTOOL_GENL_NAME: &str = "ethtool";
const ETHTOOL_MCGRP_MONITOR_NAME: &str = "monitor";
const ETHTOOL_MSG_FEATURES_NTF: u8 = 13;
const ETHTOOL_A_FEATURES_HEADER: u16 = 1;
const ETHTOOL_A_HEADER_DEV_INDEX: u16 = 1;
const ETHTOOL_A_HEADER_DEV_NAME: u16 = 2;
const SIZEOF_RTATTR: usize = 4;
const RTA_ALIGNTO: usize = 4;

/// How long a read waits before it looks at the stop latch again, when
/// the latch has no eventfd to wait on.
const STOP_POLL_INTERVAL: Duration = Duration::from_millis(250);

type OpenFn = fn() -> Result<(GroupSocket, u16)>;
type HandleFn = fn(&ProcessManager, u16, &[NetlinkMessage]);

impl ProcessManager {
    /// Go `startPluginNetEventMonitors`: the rule and offload monitors.
    pub fn start_plugin_net_event_monitors(self: &Arc<Self>, stop: Arc<Latch>) {
        for (kind, open, handle) in [
            ("rule", open_rule_event_socket as OpenFn, ProcessManager::handle_rule_event_messages as HandleFn),
            ("offload", open_offload_event_socket as OpenFn, ProcessManager::handle_offload_event_messages as HandleFn),
        ] {
            let pm = Arc::downgrade(self);
            let stop = stop.clone();
            let spawned = std::thread::Builder::new().name(format!("veer-plugin-{kind}-events")).spawn(move || {
                run_plugin_net_event_monitor(&pm, &stop, kind, open, handle);
            });
            if let Err(err) = spawned {
                log::printf!("plugin {kind} events unavailable: {err}");
            }
        }
    }

    /// Go `pluginNetEventsLost`: the monitor may have missed messages (the
    /// socket overflowed or had to be opened again).
    pub fn plugin_net_events_lost(&self, kind: &str) {
        self.publish_plugin_net_resync(&format!("{kind}_events_lost"));
    }

    /// Go `handleRuleEventMessages`.
    pub fn handle_rule_event_messages(&self, _family: u16, msgs: &[NetlinkMessage]) {
        for msg in msgs.iter().filter(|msg| msg.header.ty == RTM_NEWRULE || msg.header.ty == RTM_DELRULE) {
            if let Some(payload) = plugin_rule_event_payload(msg) {
                self.publish_plugin_system_event_for(PLUGIN_EVENT_TOPIC_NET_RULE, || payload);
            }
        }
    }

    /// Go `handleOffloadEventMessages`.
    pub fn handle_offload_event_messages(&self, family: u16, msgs: &[NetlinkMessage]) {
        for msg in msgs.iter().filter(|msg| msg.header.ty == family) {
            if let Some(payload) = plugin_offload_event_payload(msg) {
                self.publish_plugin_system_event_for(PLUGIN_EVENT_TOPIC_NET_OFFLOAD, || payload);
            }
        }
    }
}

/// Go `runPluginNetEventMonitor`: reads one event socket until stop,
/// opening it again with backoff when it fails. A socket that cannot be
/// opened at all (no ethtool netlink in this kernel) ends the monitor. The
/// monitor also ends when the process manager is gone.
fn run_plugin_net_event_monitor(pm: &std::sync::Weak<ProcessManager>, stop: &Latch, kind: &str, open: OpenFn, handle: HandleFn) {
    let mut backoff = PLUGIN_NET_EVENT_RETRY_MIN;
    let mut opened = false;
    loop {
        let (socket, family) = match open() {
            Ok(opened_socket) => opened_socket,
            Err(err) => {
                if !opened {
                    log::printf!("plugin {kind} events unavailable: {err:#}");
                    return;
                }
                if stop.wait_blocking_timeout(backoff) {
                    return;
                }
                backoff = (2 * backoff).min(PLUGIN_NET_EVENT_RETRY_MAX);
                continue;
            }
        };
        if opened {
            let Some(pm) = pm.upgrade() else { return };
            pm.plugin_net_events_lost(kind);
        }
        opened = true;
        backoff = PLUGIN_NET_EVENT_RETRY_MIN;
        let result = read_plugin_net_events(&socket, stop, family, &mut |family, msgs| match pm.upgrade() {
            Some(pm) => {
                handle(&pm, family, msgs);
                true
            }
            None => false,
        }, &mut || {
            if let Some(pm) = pm.upgrade() {
                pm.plugin_net_events_lost(kind);
            }
        });
        if stop.is_closed() || pm.strong_count() == 0 {
            return;
        }
        if let Err(err) = result {
            log::printf!("plugin {kind} events: {err:#}; subscribing again");
        }
    }
}

/// Go `readPluginNetEvents`: reads until an error (ENOBUFS only reports
/// lost messages), the stop latch, or `handle` saying to stop.
fn read_plugin_net_events(
    socket: &GroupSocket,
    stop: &Latch,
    family: u16,
    handle: &mut dyn FnMut(u16, &[NetlinkMessage]) -> bool,
    lost: &mut dyn FnMut(),
) -> Result<()> {
    let mut buf = vec![0u8; 64 << 10];
    let fd = socket.as_fd();
    let stop_fd = stop.poll_fd();
    let timeout = Timespec { tv_sec: 0, tv_nsec: STOP_POLL_INTERVAL.as_nanos() as i64 };
    loop {
        if stop.is_closed() {
            return Ok(());
        }
        let mut fds = [PollFd::new(&fd, PollFlags::IN)];
        let ready = match &stop_fd {
            Some(stop_fd) => poll(&mut [PollFd::new(&fd, PollFlags::IN), PollFd::new(stop_fd, PollFlags::IN)], None),
            None => poll(&mut fds, Some(&timeout)),
        };
        match ready {
            Ok(0) => continue,
            Ok(_) => {}
            Err(rustix::io::Errno::INTR) => continue,
            Err(err) => return Err(anyhow!("{err}")),
        }
        if stop.is_closed() {
            return Ok(());
        }
        let n = match socket.recv(&mut buf) {
            Ok(n) => n,
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock || err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) if err.raw_os_error() == Some(nix::libc::ENOBUFS) => {
                // Messages were dropped; the socket itself is fine.
                lost();
                continue;
            }
            Err(err) => return Err(anyhow!("{err}")),
        };
        let Ok(msgs) = parse_netlink_messages(&buf[..n]) else { continue };
        if !handle(family, &msgs) {
            return Ok(());
        }
    }
}

/// Go `openRuleEventSocket`.
pub fn open_rule_event_socket() -> Result<(GroupSocket, u16)> {
    Ok((open_netlink_groups(NETLINK_ROUTE, &[RTNLGRP_IPV4_RULE, RTNLGRP_IPV6_RULE], PLUGIN_NET_EVENT_RECEIVE_BUFFER)?, 0))
}

/// Go `openOffloadEventSocket`: ethtool's monitor group; the message type
/// to read is the family ID.
pub fn open_offload_event_socket() -> Result<(GroupSocket, u16)> {
    let family = veer_sys::netlink::genl_family_get(ETHTOOL_GENL_NAME)?;
    let group = family.groups.iter().filter(|candidate| candidate.name == ETHTOOL_MCGRP_MONITOR_NAME).map(|candidate| candidate.id).next_back().unwrap_or(0);
    if group == 0 {
        return Err(anyhow!("ethtool netlink has no monitor group"));
    }
    Ok((open_netlink_groups(NETLINK_GENERIC, &[group], PLUGIN_NET_EVENT_RECEIVE_BUFFER)?, family.id))
}

fn native_u32(value: &[u8]) -> Option<i64> {
    value.get(..4).map(|bytes| u32::from_ne_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as i64)
}

fn object(entries: BTreeMap<String, GoValue>) -> GoValue {
    GoValue::Object(entries)
}

/// Go `pluginRuleEventPayload`: an RTM_NEWRULE or RTM_DELRULE message.
pub fn plugin_rule_event_payload(msg: &NetlinkMessage) -> Option<GoValue> {
    if msg.data.len() < FIB_RULE_HEADER_LEN {
        return None;
    }
    let operation = if msg.header.ty == RTM_DELRULE { "delete" } else { "update" };
    let mut payload = BTreeMap::new();
    payload.insert("operation".to_string(), GoValue::from(operation));
    payload.insert("family".to_string(), GoValue::Int(msg.data[0] as i64));
    payload.insert("table".to_string(), GoValue::Int(msg.data[4] as i64));
    payload.insert("action".to_string(), GoValue::Int(msg.data[7] as i64));
    for attr in parse_netlink_attrs(&msg.data[FIB_RULE_HEADER_LEN..]) {
        match attr.kind {
            FRA_PRIORITY => {
                if let Some(value) = native_u32(attr.value) {
                    payload.insert("priority".to_string(), GoValue::Int(value));
                }
            }
            FRA_TABLE => {
                if let Some(value) = native_u32(attr.value) {
                    payload.insert("table".to_string(), GoValue::Int(value));
                }
            }
            FRA_IIFNAME => {
                payload.insert("iif".to_string(), GoValue::from(netlink_attr_string(attr.value).as_str()));
            }
            FRA_OIFNAME => {
                payload.insert("oif".to_string(), GoValue::from(netlink_attr_string(attr.value).as_str()));
            }
            _ => {}
        }
    }
    Some(object(payload))
}

/// Go `pluginOffloadEventPayload`: an ETHTOOL_MSG_FEATURES_NTF message, the
/// device whose offload features changed.
pub fn plugin_offload_event_payload(msg: &NetlinkMessage) -> Option<GoValue> {
    if msg.data.len() < GENL_HDRLEN || msg.data[0] != ETHTOOL_MSG_FEATURES_NTF {
        return None;
    }
    let attr = parse_netlink_attrs(&msg.data[GENL_HDRLEN..]).into_iter().find(|attr| attr.kind == ETHTOOL_A_FEATURES_HEADER)?;
    let mut payload = BTreeMap::new();
    payload.insert("operation".to_string(), GoValue::from("update"));
    let mut name = String::new();
    for field in parse_netlink_attrs(attr.value) {
        match field.kind {
            ETHTOOL_A_HEADER_DEV_INDEX => {
                if let Some(index) = native_u32(field.value) {
                    payload.insert("ifindex".to_string(), GoValue::Int(index));
                }
            }
            ETHTOOL_A_HEADER_DEV_NAME => {
                name = netlink_attr_string(field.value);
                payload.insert("interface".to_string(), GoValue::from(name.as_str()));
            }
            _ => {}
        }
    }
    if name.is_empty() {
        return None;
    }
    Some(object(payload))
}

/// Go `netlinkAttr`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetlinkAttr<'a> {
    pub kind: u16,
    pub value: &'a [u8],
}

/// Go `parseNetlinkAttrs`: the attributes up to the first malformed one.
pub fn parse_netlink_attrs(mut data: &[u8]) -> Vec<NetlinkAttr<'_>> {
    let mut attrs = Vec::new();
    while data.len() >= SIZEOF_RTATTR {
        let length = u16::from_ne_bytes([data[0], data[1]]) as usize;
        if length < SIZEOF_RTATTR || length > data.len() {
            break;
        }
        attrs.push(NetlinkAttr { kind: u16::from_ne_bytes([data[2], data[3]]) & NLA_TYPE_MASK, value: &data[SIZEOF_RTATTR..length] });
        let aligned = (length + RTA_ALIGNTO - 1) & !(RTA_ALIGNTO - 1);
        if aligned > data.len() {
            break;
        }
        data = &data[aligned..];
    }
    attrs
}

/// Go `netlinkAttrString`: the attribute without its trailing NULs.
pub fn netlink_attr_string(value: &[u8]) -> String {
    String::from_utf8_lossy(value).trim_end_matches('\0').to_string()
}

#[cfg(test)]
mod tests;
