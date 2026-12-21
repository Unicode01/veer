//! Root qdiscs over rtnetlink (`RTM_NEWQDISC`, `RTM_DELQDISC`,
//! `RTM_GETQDISC`) and the options and statistics of the cake qdisc.
//! Portable: the requests are built and the replies decoded here, the
//! kernel calls are in handle.rs.
//!
//! Every number comes from the kernel's UAPI headers: `struct tcmsg` and the
//! `TCA_*` attributes from linux/rtnetlink.h, `TC_H_*` and the `TCA_CAKE_*`
//! enums from linux/pkt_sched.h, `TCA_STATS_*` and `struct gnet_stats_*`
//! from linux/gen_stats.h. Units are the kernel's: cake rates are bytes per
//! second, times are microseconds.

use anyhow::{anyhow, Result};

use super::nl::{self, NetlinkRequest, RequestData, RtAttr};

// ---- linux/pkt_sched.h: handles ----

pub const TC_H_MAJ_MASK: u32 = 0xFFFF_0000;
pub const TC_H_MIN_MASK: u32 = 0x0000_FFFF;
pub const TC_H_UNSPEC: u32 = 0;
pub const TC_H_ROOT: u32 = 0xFFFF_FFFF;
pub const TC_H_INGRESS: u32 = 0xFFFF_FFF1;

// ---- linux/rtnetlink.h: enum TCA_* ----

pub const TCA_KIND: u16 = 1;
pub const TCA_OPTIONS: u16 = 2;
pub const TCA_STATS: u16 = 3;
pub const TCA_XSTATS: u16 = 4;
pub const TCA_RATE: u16 = 5;
pub const TCA_FCNT: u16 = 6;
pub const TCA_STATS2: u16 = 7;

// ---- linux/gen_stats.h: enum TCA_STATS_* ----

pub const TCA_STATS_BASIC: u16 = 1;
pub const TCA_STATS_RATE_EST: u16 = 2;
pub const TCA_STATS_QUEUE: u16 = 3;
pub const TCA_STATS_APP: u16 = 4;
pub const TCA_STATS_RATE_EST64: u16 = 5;
pub const TCA_STATS_PAD: u16 = 6;
pub const TCA_STATS_BASIC_HW: u16 = 7;
pub const TCA_STATS_PKT64: u16 = 8;

// ---- linux/pkt_sched.h: cake ----

pub const TCA_CAKE_PAD: u16 = 1;
pub const TCA_CAKE_BASE_RATE64: u16 = 2;
pub const TCA_CAKE_DIFFSERV_MODE: u16 = 3;
pub const TCA_CAKE_ATM: u16 = 4;
pub const TCA_CAKE_FLOW_MODE: u16 = 5;
pub const TCA_CAKE_OVERHEAD: u16 = 6;
pub const TCA_CAKE_RTT: u16 = 7;
pub const TCA_CAKE_TARGET: u16 = 8;
pub const TCA_CAKE_AUTORATE: u16 = 9;
pub const TCA_CAKE_MEMORY: u16 = 10;
pub const TCA_CAKE_NAT: u16 = 11;
pub const TCA_CAKE_RAW: u16 = 12;
pub const TCA_CAKE_WASH: u16 = 13;
pub const TCA_CAKE_MPU: u16 = 14;
pub const TCA_CAKE_INGRESS: u16 = 15;
pub const TCA_CAKE_ACK_FILTER: u16 = 16;
pub const TCA_CAKE_SPLIT_GSO: u16 = 17;
pub const TCA_CAKE_FWMARK: u16 = 18;

pub const TCA_CAKE_STATS_PAD: u16 = 1;
pub const TCA_CAKE_STATS_CAPACITY_ESTIMATE64: u16 = 2;
pub const TCA_CAKE_STATS_MEMORY_LIMIT: u16 = 3;
pub const TCA_CAKE_STATS_MEMORY_USED: u16 = 4;
pub const TCA_CAKE_STATS_AVG_NETOFF: u16 = 5;
pub const TCA_CAKE_STATS_MIN_NETLEN: u16 = 6;
pub const TCA_CAKE_STATS_MAX_NETLEN: u16 = 7;
pub const TCA_CAKE_STATS_MIN_ADJLEN: u16 = 8;
pub const TCA_CAKE_STATS_MAX_ADJLEN: u16 = 9;
pub const TCA_CAKE_STATS_TIN_STATS: u16 = 10;

pub const TCA_CAKE_TIN_STATS_PAD: u16 = 1;
pub const TCA_CAKE_TIN_STATS_SENT_PACKETS: u16 = 2;
pub const TCA_CAKE_TIN_STATS_SENT_BYTES64: u16 = 3;
pub const TCA_CAKE_TIN_STATS_DROPPED_PACKETS: u16 = 4;
pub const TCA_CAKE_TIN_STATS_DROPPED_BYTES64: u16 = 5;
pub const TCA_CAKE_TIN_STATS_ACKS_DROPPED_PACKETS: u16 = 6;
pub const TCA_CAKE_TIN_STATS_ACKS_DROPPED_BYTES64: u16 = 7;
pub const TCA_CAKE_TIN_STATS_ECN_MARKED_PACKETS: u16 = 8;
pub const TCA_CAKE_TIN_STATS_ECN_MARKED_BYTES64: u16 = 9;
pub const TCA_CAKE_TIN_STATS_BACKLOG_PACKETS: u16 = 10;
pub const TCA_CAKE_TIN_STATS_BACKLOG_BYTES: u16 = 11;
pub const TCA_CAKE_TIN_STATS_THRESHOLD_RATE64: u16 = 12;
pub const TCA_CAKE_TIN_STATS_TARGET_US: u16 = 13;
pub const TCA_CAKE_TIN_STATS_INTERVAL_US: u16 = 14;
pub const TCA_CAKE_TIN_STATS_WAY_INDIRECT_HITS: u16 = 15;
pub const TCA_CAKE_TIN_STATS_WAY_MISSES: u16 = 16;
pub const TCA_CAKE_TIN_STATS_WAY_COLLISIONS: u16 = 17;
pub const TCA_CAKE_TIN_STATS_PEAK_DELAY_US: u16 = 18;
pub const TCA_CAKE_TIN_STATS_AVG_DELAY_US: u16 = 19;
pub const TCA_CAKE_TIN_STATS_BASE_DELAY_US: u16 = 20;
pub const TCA_CAKE_TIN_STATS_SPARSE_FLOWS: u16 = 21;
pub const TCA_CAKE_TIN_STATS_BULK_FLOWS: u16 = 22;
pub const TCA_CAKE_TIN_STATS_UNRESPONSIVE_FLOWS: u16 = 23;
pub const TCA_CAKE_TIN_STATS_MAX_SKBLEN: u16 = 24;
pub const TCA_CAKE_TIN_STATS_FLOW_QUANTUM: u16 = 25;
pub const TC_CAKE_MAX_TINS: usize = 8;

pub const CAKE_FLOW_NONE: u32 = 0;
pub const CAKE_FLOW_SRC_IP: u32 = 1;
pub const CAKE_FLOW_DST_IP: u32 = 2;
pub const CAKE_FLOW_HOSTS: u32 = 3;
pub const CAKE_FLOW_FLOWS: u32 = 4;
pub const CAKE_FLOW_DUAL_SRC: u32 = 5;
pub const CAKE_FLOW_DUAL_DST: u32 = 6;
pub const CAKE_FLOW_TRIPLE: u32 = 7;

pub const CAKE_DIFFSERV_DIFFSERV3: u32 = 0;
pub const CAKE_DIFFSERV_DIFFSERV4: u32 = 1;
pub const CAKE_DIFFSERV_DIFFSERV8: u32 = 2;
pub const CAKE_DIFFSERV_BESTEFFORT: u32 = 3;
pub const CAKE_DIFFSERV_PRECEDENCE: u32 = 4;

pub const CAKE_ACK_NONE: u32 = 0;
pub const CAKE_ACK_FILTER: u32 = 1;
pub const CAKE_ACK_AGGRESSIVE: u32 = 2;

pub const CAKE_ATM_NONE: u32 = 0;
pub const CAKE_ATM_ATM: u32 = 1;
pub const CAKE_ATM_PTM: u32 = 2;

/// `struct tcmsg`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Tcmsg {
    pub family: u8,
    pub ifindex: i32,
    pub handle: u32,
    pub parent: u32,
    pub info: u32,
}

impl Tcmsg {
    pub fn serialize(&self) -> Vec<u8> {
        let mut b = vec![0u8; nl::SIZEOF_TCMSG];
        b[0] = self.family;
        b[4..8].copy_from_slice(&self.ifindex.to_ne_bytes());
        b[8..12].copy_from_slice(&self.handle.to_ne_bytes());
        b[12..16].copy_from_slice(&self.parent.to_ne_bytes());
        b[16..20].copy_from_slice(&self.info.to_ne_bytes());
        b
    }

    pub fn deserialize(b: &[u8]) -> Tcmsg {
        let mut a = [0u8; nl::SIZEOF_TCMSG];
        let n = b.len().min(nl::SIZEOF_TCMSG);
        a[..n].copy_from_slice(&b[..n]);
        Tcmsg {
            family: a[0],
            ifindex: nl::native_u32(&a[4..8]) as i32,
            handle: nl::native_u32(&a[8..12]),
            parent: nl::native_u32(&a[12..16]),
            info: nl::native_u32(&a[16..20]),
        }
    }
}

/// A handle as `tc` prints it: `8001:` or `8001:2` (hexadecimal).
pub fn handle_string(handle: u32) -> String {
    let (major, minor) = (handle >> 16, handle & TC_H_MIN_MASK);
    if minor == 0 {
        format!("{major:x}:")
    } else {
        format!("{major:x}:{minor:x}")
    }
}

/// The cake settings, in the kernel's units. [`Default`] is what a cake
/// added without options has (`cake_init` in net/sched/sch_cake.c): no rate
/// limit, diffserv3, triple-isolate, raw (no overhead compensation), rtt
/// 100 ms with target 5 ms, automatic memory limit, GSO splitting on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CakeOptions {
    /// `TCA_CAKE_BASE_RATE64`: bytes per second, 0 = unlimited.
    pub base_rate: u64,
    pub diffserv_mode: u32,
    pub atm_mode: u32,
    pub flow_mode: u32,
    /// `TCA_CAKE_OVERHEAD` (signed).
    pub overhead: i32,
    /// `TCA_CAKE_RAW` present: no overhead compensation.
    pub raw: bool,
    /// `TCA_CAKE_RTT`: the interval, µs.
    pub rtt: u32,
    /// `TCA_CAKE_TARGET`: µs.
    pub target: u32,
    pub autorate: bool,
    /// `TCA_CAKE_MEMORY`: bytes, 0 = automatic.
    pub memory: u32,
    pub nat: bool,
    pub wash: bool,
    pub mpu: u32,
    pub ingress: bool,
    pub ack_filter: u32,
    pub split_gso: bool,
    pub fwmark: u32,
}

impl Default for CakeOptions {
    fn default() -> Self {
        CakeOptions {
            base_rate: 0,
            diffserv_mode: CAKE_DIFFSERV_DIFFSERV3,
            atm_mode: CAKE_ATM_NONE,
            flow_mode: CAKE_FLOW_TRIPLE,
            overhead: 0,
            raw: true,
            rtt: 100_000,
            target: 5_000,
            autorate: false,
            memory: 0,
            nat: false,
            wash: false,
            mpu: 0,
            ingress: false,
            ack_filter: CAKE_ACK_NONE,
            split_gso: true,
            fwmark: 0,
        }
    }
}

fn put_u32(v: u32) -> Vec<u8> {
    nl::put_u32(v)
}

fn put_bool(v: bool) -> Vec<u8> {
    nl::put_u32(v as u32)
}

/// The `TCA_OPTIONS` nest that sets every cake option to `o`.
///
/// `cake_change` changes only the attributes a message carries, so the
/// whole set is sent each time; an absent attribute would keep the value a
/// previous message left. Two exceptions, both from `cake_change`:
/// - `TCA_CAKE_RAW` has no value, its presence clears overhead
///   compensation (applied after `TCA_CAKE_OVERHEAD`, which sets it): raw
///   sends both, with the overhead, as `tc ... raw` does;
/// - `TCA_CAKE_NAT`, even 0, fails with EOPNOTSUPP on a kernel without
///   conntrack. It is sent when `o.nat` is on or when `send_nat` (the
///   caller's: the root is a cake with nat on that this message changes in
///   place, so nat must be turned off); a new cake starts with nat off.
pub fn cake_options_attr(o: &CakeOptions, send_nat: bool) -> RtAttr {
    let mut a = RtAttr::new(TCA_OPTIONS, Vec::new());
    a.add_rt_attr(TCA_CAKE_BASE_RATE64, nl::put_u64(o.base_rate));
    a.add_rt_attr(TCA_CAKE_DIFFSERV_MODE, put_u32(o.diffserv_mode));
    a.add_rt_attr(TCA_CAKE_ATM, put_u32(o.atm_mode));
    a.add_rt_attr(TCA_CAKE_FLOW_MODE, put_u32(o.flow_mode));
    a.add_rt_attr(TCA_CAKE_OVERHEAD, o.overhead.to_ne_bytes().to_vec());
    a.add_rt_attr(TCA_CAKE_RTT, put_u32(o.rtt));
    a.add_rt_attr(TCA_CAKE_TARGET, put_u32(o.target));
    a.add_rt_attr(TCA_CAKE_AUTORATE, put_bool(o.autorate));
    a.add_rt_attr(TCA_CAKE_MEMORY, put_u32(o.memory));
    if o.nat || send_nat {
        a.add_rt_attr(TCA_CAKE_NAT, put_bool(o.nat));
    }
    if o.raw {
        a.add_rt_attr(TCA_CAKE_RAW, put_u32(0));
    }
    a.add_rt_attr(TCA_CAKE_WASH, put_bool(o.wash));
    a.add_rt_attr(TCA_CAKE_MPU, put_u32(o.mpu));
    a.add_rt_attr(TCA_CAKE_INGRESS, put_bool(o.ingress));
    a.add_rt_attr(TCA_CAKE_ACK_FILTER, put_u32(o.ack_filter));
    a.add_rt_attr(TCA_CAKE_SPLIT_GSO, put_bool(o.split_gso));
    a.add_rt_attr(TCA_CAKE_FWMARK, put_u32(o.fwmark));
    a
}

fn parse_attrs(b: &[u8]) -> Result<Vec<nl::NetlinkRouteAttr>> {
    nl::parse_route_attr(b).map_err(|_| anyhow!("malformed netlink attributes"))
}

/// The cake options of a dump's `TCA_OPTIONS` payload (`cake_dump`). The
/// kernel dumps every option; `raw` is the presence of `TCA_CAKE_RAW`.
pub fn decode_cake_options(b: &[u8]) -> Result<CakeOptions> {
    let mut o = CakeOptions { raw: false, ..Default::default() };
    for attr in parse_attrs(b)? {
        let v = &attr.value;
        match attr.ty & nl::NLA_TYPE_MASK {
            TCA_CAKE_BASE_RATE64 => o.base_rate = nl::native_u64(v),
            TCA_CAKE_DIFFSERV_MODE => o.diffserv_mode = nl::native_u32(v),
            TCA_CAKE_ATM => o.atm_mode = nl::native_u32(v),
            TCA_CAKE_FLOW_MODE => o.flow_mode = nl::native_u32(v),
            TCA_CAKE_OVERHEAD => o.overhead = nl::native_u32(v) as i32,
            TCA_CAKE_RTT => o.rtt = nl::native_u32(v),
            TCA_CAKE_TARGET => o.target = nl::native_u32(v),
            TCA_CAKE_AUTORATE => o.autorate = nl::native_u32(v) != 0,
            TCA_CAKE_MEMORY => o.memory = nl::native_u32(v),
            TCA_CAKE_NAT => o.nat = nl::native_u32(v) != 0,
            TCA_CAKE_RAW => o.raw = true,
            TCA_CAKE_WASH => o.wash = nl::native_u32(v) != 0,
            TCA_CAKE_MPU => o.mpu = nl::native_u32(v),
            TCA_CAKE_INGRESS => o.ingress = nl::native_u32(v) != 0,
            TCA_CAKE_ACK_FILTER => o.ack_filter = nl::native_u32(v),
            TCA_CAKE_SPLIT_GSO => o.split_gso = nl::native_u32(v) != 0,
            TCA_CAKE_FWMARK => o.fwmark = nl::native_u32(v),
            _ => {}
        }
    }
    Ok(o)
}

// ---- linux/pkt_sched.h: fq ----

pub const TCA_FQ_PLIMIT: u16 = 1;
pub const TCA_FQ_FLOW_PLIMIT: u16 = 2;
pub const TCA_FQ_ORPHAN_MASK: u16 = 10;

/// The fq settings Veer reads and sets. [`Default`] is what an fq added
/// without options has (`fq_init` in net/sched/sch_fq.c).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FqOptions {
    /// `TCA_FQ_PLIMIT`: packets in the queue.
    pub limit: u32,
    /// `TCA_FQ_FLOW_PLIMIT`: packets of one flow.
    pub flow_limit: u32,
    /// `TCA_FQ_ORPHAN_MASK`: how many bits of the hash tell the flows of
    /// packets without a local socket (forwarded ones) apart. Two in one
    /// flow share their waiting: a packet behind one with a later departure
    /// time waits too.
    pub orphan_mask: u32,
}

impl Default for FqOptions {
    fn default() -> Self {
        FqOptions { limit: 10_000, flow_limit: 100, orphan_mask: 1023 }
    }
}

/// The `TCA_OPTIONS` nest that sets every option of `o`.
pub fn fq_options_attr(o: &FqOptions) -> RtAttr {
    let mut a = RtAttr::new(TCA_OPTIONS, Vec::new());
    a.add_rt_attr(TCA_FQ_PLIMIT, put_u32(o.limit));
    a.add_rt_attr(TCA_FQ_FLOW_PLIMIT, put_u32(o.flow_limit));
    a.add_rt_attr(TCA_FQ_ORPHAN_MASK, put_u32(o.orphan_mask));
    a
}

/// The fq options of a dump's `TCA_OPTIONS` payload (`fq_dump`).
pub fn decode_fq_options(b: &[u8]) -> Result<FqOptions> {
    let mut o = FqOptions::default();
    for attr in parse_attrs(b)? {
        let v = &attr.value;
        match attr.ty & nl::NLA_TYPE_MASK {
            TCA_FQ_PLIMIT => o.limit = nl::native_u32(v),
            TCA_FQ_FLOW_PLIMIT => o.flow_limit = nl::native_u32(v),
            TCA_FQ_ORPHAN_MASK => o.orphan_mask = nl::native_u32(v),
            _ => {}
        }
    }
    Ok(o)
}

/// The generic counters of `TCA_STATS2`: `struct gnet_stats_basic`
/// (`TCA_STATS_BASIC`, packets from `TCA_STATS_PKT64` when present) and
/// `struct gnet_stats_queue` (`TCA_STATS_QUEUE`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct QdiscStats {
    pub bytes: u64,
    pub packets: u64,
    pub qlen: u32,
    pub backlog: u32,
    pub drops: u32,
    pub requeues: u32,
    pub overlimits: u32,
}

/// The cake xstats (`TCA_STATS_APP` of `TCA_STATS2`, `cake_dump_stats`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CakeStats {
    /// Bytes per second.
    pub capacity_estimate: u64,
    pub memory_limit: u32,
    pub memory_used: u32,
    pub tins: Vec<CakeTinStats>,
}

/// One tin of [`CakeStats`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CakeTinStats {
    /// Bytes per second.
    pub threshold_rate: u64,
    pub sent_bytes: u64,
    pub sent_packets: u32,
    pub dropped_packets: u32,
    pub ecn_marked_packets: u32,
    pub backlog_bytes: u32,
    pub peak_delay_us: u32,
    pub avg_delay_us: u32,
    pub base_delay_us: u32,
    pub sparse_flows: u32,
    pub bulk_flows: u32,
    pub unresponsive_flows: u32,
}

/// Decodes the `TCA_STATS_APP` payload of a cake qdisc. The tins are the
/// children of `TCA_CAKE_STATS_TIN_STATS` (attribute type = tin number,
/// from 1), in tin order.
pub fn decode_cake_stats(b: &[u8]) -> Result<CakeStats> {
    let mut out = CakeStats::default();
    for attr in parse_attrs(b)? {
        let v = &attr.value;
        match attr.ty & nl::NLA_TYPE_MASK {
            TCA_CAKE_STATS_CAPACITY_ESTIMATE64 => out.capacity_estimate = nl::native_u64(v),
            TCA_CAKE_STATS_MEMORY_LIMIT => out.memory_limit = nl::native_u32(v),
            TCA_CAKE_STATS_MEMORY_USED => out.memory_used = nl::native_u32(v),
            TCA_CAKE_STATS_TIN_STATS => {
                let mut tins: Vec<(u16, CakeTinStats)> = Vec::new();
                for tin in parse_attrs(v)? {
                    tins.push((tin.ty & nl::NLA_TYPE_MASK, decode_cake_tin_stats(&tin.value)?));
                }
                tins.sort_by_key(|(number, _)| *number);
                out.tins = tins.into_iter().map(|(_, tin)| tin).take(TC_CAKE_MAX_TINS).collect();
            }
            _ => {}
        }
    }
    Ok(out)
}

fn decode_cake_tin_stats(b: &[u8]) -> Result<CakeTinStats> {
    let mut t = CakeTinStats::default();
    for attr in parse_attrs(b)? {
        let v = &attr.value;
        match attr.ty & nl::NLA_TYPE_MASK {
            TCA_CAKE_TIN_STATS_THRESHOLD_RATE64 => t.threshold_rate = nl::native_u64(v),
            TCA_CAKE_TIN_STATS_SENT_BYTES64 => t.sent_bytes = nl::native_u64(v),
            TCA_CAKE_TIN_STATS_SENT_PACKETS => t.sent_packets = nl::native_u32(v),
            TCA_CAKE_TIN_STATS_DROPPED_PACKETS => t.dropped_packets = nl::native_u32(v),
            TCA_CAKE_TIN_STATS_ECN_MARKED_PACKETS => t.ecn_marked_packets = nl::native_u32(v),
            TCA_CAKE_TIN_STATS_BACKLOG_BYTES => t.backlog_bytes = nl::native_u32(v),
            TCA_CAKE_TIN_STATS_PEAK_DELAY_US => t.peak_delay_us = nl::native_u32(v),
            TCA_CAKE_TIN_STATS_AVG_DELAY_US => t.avg_delay_us = nl::native_u32(v),
            TCA_CAKE_TIN_STATS_BASE_DELAY_US => t.base_delay_us = nl::native_u32(v),
            TCA_CAKE_TIN_STATS_SPARSE_FLOWS => t.sparse_flows = nl::native_u32(v),
            TCA_CAKE_TIN_STATS_BULK_FLOWS => t.bulk_flows = nl::native_u32(v),
            TCA_CAKE_TIN_STATS_UNRESPONSIVE_FLOWS => t.unresponsive_flows = nl::native_u32(v),
            _ => {}
        }
    }
    Ok(t)
}

/// One qdisc of a dump.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Qdisc {
    pub ifindex: i32,
    pub handle: u32,
    pub parent: u32,
    pub kind: String,
    /// The raw `TCA_OPTIONS` payload (its layout depends on the kind).
    pub options: Vec<u8>,
    /// `TCA_STATS2` counters, when the message has them.
    pub stats: Option<QdiscStats>,
    /// The raw `TCA_STATS_APP` payload (the kind's xstats), empty if none.
    pub app_stats: Vec<u8>,
}

impl Qdisc {
    /// A qdisc the kernel attached itself (`noqueue`, `pfifo_fast`,
    /// `mq`, the default `fq_codel`...): its handle has major 0.
    pub fn is_default(&self) -> bool {
        self.handle & TC_H_MAJ_MASK == 0
    }
}

/// Decodes one `RTM_NEWQDISC` message payload (after the netlink header).
pub fn qdisc_deserialize(m: &[u8]) -> Result<Qdisc> {
    if m.len() < nl::SIZEOF_TCMSG {
        return Err(anyhow!("short tcmsg"));
    }
    let msg = Tcmsg::deserialize(m);
    let mut q = Qdisc { ifindex: msg.ifindex, handle: msg.handle, parent: msg.parent, ..Default::default() };
    for attr in parse_attrs(&m[nl::nlm_align_of(nl::SIZEOF_TCMSG)..])? {
        match attr.ty & nl::NLA_TYPE_MASK {
            TCA_KIND => q.kind = nl::bytes_to_string(&attr.value),
            TCA_OPTIONS => q.options = attr.value.clone(),
            TCA_STATS2 => {
                let mut stats = QdiscStats::default();
                let mut pkt64: Option<u64> = None;
                for item in parse_attrs(&attr.value)? {
                    let v = &item.value;
                    match item.ty & nl::NLA_TYPE_MASK {
                        TCA_STATS_BASIC => {
                            stats.bytes = nl::native_u64(v);
                            stats.packets = nl::native_u32(v.get(8..).unwrap_or(&[])) as u64;
                        }
                        TCA_STATS_PKT64 => pkt64 = Some(nl::native_u64(v)),
                        TCA_STATS_QUEUE => {
                            let field = |i: usize| nl::native_u32(v.get(i * 4..).unwrap_or(&[]));
                            stats.qlen = field(0);
                            stats.backlog = field(1);
                            stats.drops = field(2);
                            stats.requeues = field(3);
                            stats.overlimits = field(4);
                        }
                        TCA_STATS_APP => q.app_stats = v.clone(),
                        _ => {}
                    }
                }
                if let Some(packets) = pkt64 {
                    stats.packets = packets;
                }
                q.stats = Some(stats);
            }
            _ => {}
        }
    }
    Ok(q)
}

/// A notification of the `RTNLGRP_TC` group about a qdisc (`ty` is
/// `RTM_NEWQDISC`, added or changed, or `RTM_DELQDISC`) or about a filter on
/// a qdisc (`RTM_NEWTFILTER`, `RTM_DELTFILTER`; `qdisc` then holds the
/// filter's handle and kind, and the qdisc's handle as the parent).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QdiscUpdate {
    pub ty: u16,
    pub qdisc: Qdisc,
}

impl QdiscUpdate {
    /// The root qdisc of its link (not a child, `clsact` or `ingress`).
    pub fn is_root(&self) -> bool {
        !self.is_filter() && self.qdisc.parent == TC_H_ROOT
    }

    /// A filter on a qdisc other than `clsact` and `ingress`.
    pub fn is_filter(&self) -> bool {
        matches!(self.ty, nl::RTM_NEWTFILTER | nl::RTM_DELTFILTER)
    }
}

/// The update one message of the `RTNLGRP_TC` group carries, or None for a
/// message about a class, or about a filter of `clsact` or `ingress` (the
/// group delivers those too).
pub fn qdisc_update(ty: u16, data: &[u8]) -> Option<Result<QdiscUpdate>> {
    match ty {
        nl::RTM_NEWQDISC | nl::RTM_DELQDISC => Some(qdisc_deserialize(data).map(|qdisc| QdiscUpdate { ty, qdisc })),
        // The handles of clsact and ingress, and a shared block's, have
        // this major; Veer's own programs hang there.
        nl::RTM_NEWTFILTER | nl::RTM_DELTFILTER if Tcmsg::deserialize(data).parent & TC_H_MAJ_MASK == TC_H_MAJ_MASK => None,
        nl::RTM_NEWTFILTER | nl::RTM_DELTFILTER => Some(qdisc_deserialize(data).map(|qdisc| QdiscUpdate { ty, qdisc })),
        _ => None,
    }
}

fn tcmsg_data(ifindex: i32, handle: u32, parent: u32) -> RequestData {
    RequestData::Raw(Tcmsg { ifindex, handle, parent, ..Default::default() }.serialize())
}

/// `tc qdisc replace dev <ifindex> root <kind> <options>`: RTM_NEWQDISC
/// with CREATE|REPLACE, parent `TC_H_ROOT`, handle 0 (the kernel picks
/// one). The kernel changes a root of the same kind in place (only the
/// attributes the message has) and replaces a root of another kind.
pub fn qdisc_replace_request(ifindex: i32, kind: &str, options: Option<RtAttr>) -> NetlinkRequest {
    qdisc_replace_at_request(ifindex, TC_H_ROOT, kind, options)
}

/// [`qdisc_replace_request`] for the qdisc of a class (`parent`): of a
/// queue of an `mq` root, `<major>:<queue + 1>`.
pub fn qdisc_replace_at_request(ifindex: i32, parent: u32, kind: &str, options: Option<RtAttr>) -> NetlinkRequest {
    let mut req = NetlinkRequest::new(nl::RTM_NEWQDISC, nl::NLM_F_CREATE | nl::NLM_F_REPLACE | nl::NLM_F_ACK);
    req.add_data(tcmsg_data(ifindex, 0, parent));
    req.add_attr(RtAttr::new(TCA_KIND, nl::zero_terminated(kind)));
    if let Some(options) = options {
        req.add_attr(options);
    }
    req
}

/// `tc qdisc del dev <ifindex> root handle <handle>`: the kernel refuses
/// (EINVAL) when the root's handle is another, and answers ENOENT for a
/// default root (handle major 0).
pub fn qdisc_delete_request(ifindex: i32, handle: u32) -> NetlinkRequest {
    let mut req = NetlinkRequest::new(nl::RTM_DELQDISC, nl::NLM_F_ACK);
    req.add_data(tcmsg_data(ifindex, handle, TC_H_ROOT));
    req
}

/// The RTM_GETQDISC dump of every qdisc of the namespace (the kernel does
/// not filter qdisc dumps by ifindex; callers filter).
pub fn qdisc_list_request() -> NetlinkRequest {
    let mut req = NetlinkRequest::new(nl::RTM_GETQDISC, nl::NLM_F_DUMP);
    req.add_data(tcmsg_data(0, 0, 0));
    req
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An attribute as the kernel writes it: length without padding, the
    /// payload padded to 4 bytes.
    fn attr(ty: u16, payload: &[u8]) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(&((4 + payload.len()) as u16).to_ne_bytes());
        b.extend_from_slice(&ty.to_ne_bytes());
        b.extend_from_slice(payload);
        while b.len() % 4 != 0 {
            b.push(0);
        }
        b
    }

    fn u32a(ty: u16, v: u32) -> Vec<u8> {
        attr(ty, &v.to_ne_bytes())
    }

    fn u64a(ty: u16, v: u64) -> Vec<u8> {
        attr(ty, &v.to_ne_bytes())
    }

    #[test]
    fn header_numbers_match_the_kernel() {
        // linux/rtnetlink.h: RTM_NEWQDISC = 36, then DEL and GET.
        assert_eq!((nl::RTM_NEWQDISC, nl::RTM_DELQDISC, nl::RTM_GETQDISC), (36, 37, 38));
        assert_eq!(nl::SIZEOF_TCMSG, 20);
        assert_eq!((TCA_KIND, TCA_OPTIONS, TCA_STATS2), (1, 2, 7));
        assert_eq!((TCA_STATS_BASIC, TCA_STATS_QUEUE, TCA_STATS_APP, TCA_STATS_PKT64), (1, 3, 4, 8));
        assert_eq!((TCA_CAKE_BASE_RATE64, TCA_CAKE_RAW, TCA_CAKE_FWMARK), (2, 12, 18));
        assert_eq!((TCA_CAKE_STATS_TIN_STATS, TCA_CAKE_TIN_STATS_UNRESPONSIVE_FLOWS), (10, 23));
        assert_eq!((CAKE_FLOW_TRIPLE, CAKE_DIFFSERV_BESTEFFORT, CAKE_DIFFSERV_PRECEDENCE, CAKE_ACK_AGGRESSIVE, CAKE_ATM_PTM), (7, 3, 4, 2, 2));
        assert_eq!(handle_string(0x8001_0000), "8001:");
        assert_eq!(handle_string(0), "0:");
        assert_eq!(handle_string(0x0001_0002), "1:2");
    }

    /// The replace request for ifindex 3, cake 20 Mbit/s with overhead -34,
    /// byte for byte (little endian).
    #[cfg(target_endian = "little")]
    #[test]
    fn replace_request_bytes() {
        let o = CakeOptions { base_rate: 2_500_000, overhead: -34, raw: false, ..Default::default() };
        let mut req = qdisc_replace_request(3, "cake", Some(cake_options_attr(&o, false)));
        req.seq = 1;
        let wire = req.serialize();
        #[rustfmt::skip]
        let want: Vec<u8> = vec![
            176, 0, 0, 0, 36, 0, 0x05, 0x05, 1, 0, 0, 0, 0, 0, 0, 0,
            // tcmsg: family 0, ifindex 3, handle 0, parent TC_H_ROOT, info 0
            0, 0, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0,
            // TCA_KIND "cake\0"
            9, 0, 1, 0, b'c', b'a', b'k', b'e', 0, 0, 0, 0,
            // TCA_OPTIONS
            128, 0, 2, 0,
            12, 0, 2, 0, 0xa0, 0x25, 0x26, 0, 0, 0, 0, 0, // BASE_RATE64 2500000
            8, 0, 3, 0, 0, 0, 0, 0,                       // DIFFSERV_MODE diffserv3
            8, 0, 4, 0, 0, 0, 0, 0,                       // ATM none
            8, 0, 5, 0, 7, 0, 0, 0,                       // FLOW_MODE triple-isolate
            8, 0, 6, 0, 0xde, 0xff, 0xff, 0xff,           // OVERHEAD -34
            8, 0, 7, 0, 0xa0, 0x86, 0x01, 0,              // RTT 100000
            8, 0, 8, 0, 0x88, 0x13, 0, 0,                 // TARGET 5000
            8, 0, 9, 0, 0, 0, 0, 0,                       // AUTORATE off
            8, 0, 10, 0, 0, 0, 0, 0,                      // MEMORY auto
            8, 0, 13, 0, 0, 0, 0, 0,                      // WASH off
            8, 0, 14, 0, 0, 0, 0, 0,                      // MPU 0
            8, 0, 15, 0, 0, 0, 0, 0,                      // INGRESS off
            8, 0, 16, 0, 0, 0, 0, 0,                      // ACK_FILTER off
            8, 0, 17, 0, 1, 0, 0, 0,                      // SPLIT_GSO on
            8, 0, 18, 0, 0, 0, 0, 0,                      // FWMARK 0
        ];
        assert_eq!(wire, want);
    }

    /// fq for the second queue of the mq root 8001: on ifindex 3, byte for
    /// byte (little endian).
    #[cfg(target_endian = "little")]
    #[test]
    fn fq_request_bytes() {
        let o = FqOptions { limit: 10_000, flow_limit: 1_000, orphan_mask: 65_535 };
        let mut req = qdisc_replace_at_request(3, 0x8001_0002, "fq", Some(fq_options_attr(&o)));
        req.seq = 1;
        #[rustfmt::skip]
        let want: Vec<u8> = vec![
            72, 0, 0, 0, 36, 0, 0x05, 0x05, 1, 0, 0, 0, 0, 0, 0, 0,
            // tcmsg: family 0, ifindex 3, handle 0, parent 8001:2, info 0
            0, 0, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0, 0x02, 0, 0x01, 0x80, 0, 0, 0, 0,
            // TCA_KIND "fq\0"
            7, 0, 1, 0, b'f', b'q', 0, 0,
            // TCA_OPTIONS
            28, 0, 2, 0,
            8, 0, 1, 0, 0x10, 0x27, 0, 0,     // PLIMIT 10000
            8, 0, 2, 0, 0xe8, 0x03, 0, 0,     // FLOW_PLIMIT 1000
            8, 0, 10, 0, 0xff, 0xff, 0, 0,    // ORPHAN_MASK 65535
        ];
        assert_eq!(req.serialize(), want);
    }

    #[test]
    fn fq_options_round_trip() {
        for o in [FqOptions::default(), FqOptions { limit: 1, flow_limit: u32::MAX, orphan_mask: 1 }] {
            let b = fq_options_attr(&o).serialize();
            assert_eq!(decode_fq_options(&b[4..]).unwrap(), o);
        }
        // Attributes Veer does not set (TCA_FQ_QUANTUM) change nothing.
        let mut b = u32a(3, 3028);
        b.extend(u32a(TCA_FQ_PLIMIT, 50));
        assert_eq!(decode_fq_options(&b).unwrap(), FqOptions { limit: 50, ..Default::default() });
        assert!(decode_fq_options(&[8, 0, 1, 0]).is_err(), "an attribute longer than the payload");
    }

    #[test]
    fn raw_and_nat_attributes() {
        let types = |o: &CakeOptions, send_nat: bool| -> Vec<u16> {
            let a = cake_options_attr(o, send_nat);
            let b = a.serialize();
            parse_attrs(&b[4..]).unwrap().iter().map(|attr| attr.ty).collect()
        };
        let default = CakeOptions::default();
        // raw: RAW after OVERHEAD (0); no NAT for a new cake.
        let t = types(&default, false);
        assert!(t.contains(&TCA_CAKE_RAW) && t.contains(&TCA_CAKE_OVERHEAD) && !t.contains(&TCA_CAKE_NAT), "{t:?}");
        // NAT 0 turns a previous nat off.
        assert!(types(&default, true).contains(&TCA_CAKE_NAT));
        let nat = CakeOptions { nat: true, raw: false, ..default };
        let t = types(&nat, false);
        assert!(t.contains(&TCA_CAKE_NAT) && !t.contains(&TCA_CAKE_RAW), "{t:?}");
    }

    #[test]
    fn options_round_trip() {
        let cases = [
            CakeOptions::default(),
            CakeOptions {
                base_rate: 12_500_000_000,
                diffserv_mode: CAKE_DIFFSERV_DIFFSERV8,
                atm_mode: CAKE_ATM_PTM,
                flow_mode: CAKE_FLOW_DUAL_DST,
                overhead: -64,
                raw: false,
                rtt: 1_000,
                target: 50,
                autorate: true,
                memory: 65_536,
                nat: true,
                wash: true,
                mpu: 256,
                ingress: true,
                ack_filter: CAKE_ACK_AGGRESSIVE,
                split_gso: false,
                fwmark: 0xffff_ffff,
            },
        ];
        for o in cases {
            let b = cake_options_attr(&o, true).serialize();
            assert_eq!(decode_cake_options(&b[4..]).unwrap(), o);
        }
    }

    /// A dump message as the kernel writes it for a cake root with one tin.
    #[test]
    fn deserialize_cake_root_with_stats() {
        let mut m = Tcmsg { ifindex: 3, handle: 0x8001_0000, parent: TC_H_ROOT, info: 2, ..Default::default() }.serialize();
        m.extend(attr(TCA_KIND, b"cake\0"));
        let mut options = Vec::new();
        options.extend(u64a(TCA_CAKE_BASE_RATE64, 2_500_000));
        options.extend(u32a(TCA_CAKE_FLOW_MODE, CAKE_FLOW_HOSTS));
        options.extend(u32a(TCA_CAKE_RTT, 100_000));
        options.extend(u32a(TCA_CAKE_TARGET, 5_000));
        options.extend(u32a(TCA_CAKE_NAT, 1));
        options.extend(u32a(TCA_CAKE_DIFFSERV_MODE, CAKE_DIFFSERV_BESTEFFORT));
        options.extend(u32a(TCA_CAKE_OVERHEAD, 0));
        options.extend(u32a(TCA_CAKE_RAW, 0));
        options.extend(u32a(TCA_CAKE_SPLIT_GSO, 1));
        m.extend(attr(TCA_OPTIONS, &options));
        let mut basic = Vec::new();
        basic.extend(1000u64.to_ne_bytes());
        basic.extend(10u32.to_ne_bytes());
        basic.extend([0u8; 4]); // struct padding on 64-bit
        let mut queue = Vec::new();
        for v in [1u32, 1500, 2, 0, 3] {
            queue.extend(v.to_ne_bytes());
        }
        let mut tin = Vec::new();
        tin.extend(u64a(TCA_CAKE_TIN_STATS_THRESHOLD_RATE64, 2_500_000));
        tin.extend(u64a(TCA_CAKE_TIN_STATS_SENT_BYTES64, 900));
        tin.extend(u32a(TCA_CAKE_TIN_STATS_BACKLOG_BYTES, 100));
        tin.extend(u32a(TCA_CAKE_TIN_STATS_SENT_PACKETS, 9));
        tin.extend(u32a(TCA_CAKE_TIN_STATS_DROPPED_PACKETS, 1));
        tin.extend(u32a(TCA_CAKE_TIN_STATS_ECN_MARKED_PACKETS, 4));
        tin.extend(u32a(TCA_CAKE_TIN_STATS_PEAK_DELAY_US, 300));
        tin.extend(u32a(TCA_CAKE_TIN_STATS_AVG_DELAY_US, 200));
        tin.extend(u32a(TCA_CAKE_TIN_STATS_BASE_DELAY_US, 100));
        tin.extend(u32a(TCA_CAKE_TIN_STATS_SPARSE_FLOWS, 1));
        tin.extend(u32a(TCA_CAKE_TIN_STATS_BULK_FLOWS, 2));
        tin.extend(u32a(TCA_CAKE_TIN_STATS_UNRESPONSIVE_FLOWS, 5));
        let mut app = Vec::new();
        app.extend(u64a(TCA_CAKE_STATS_CAPACITY_ESTIMATE64, 2_400_000));
        app.extend(u32a(TCA_CAKE_STATS_MEMORY_LIMIT, 4_194_304));
        app.extend(u32a(TCA_CAKE_STATS_MEMORY_USED, 1024));
        app.extend(attr(TCA_CAKE_STATS_TIN_STATS, &attr(1, &tin)));
        let mut stats2 = Vec::new();
        stats2.extend(attr(TCA_STATS_BASIC, &basic));
        stats2.extend(attr(TCA_STATS_QUEUE, &queue));
        stats2.extend(attr(TCA_STATS_APP, &app));
        m.extend(attr(TCA_STATS2, &stats2));

        let q = qdisc_deserialize(&m).unwrap();
        assert_eq!((q.ifindex, q.handle, q.parent, q.kind.as_str()), (3, 0x8001_0000, TC_H_ROOT, "cake"));
        assert!(!q.is_default());
        let o = decode_cake_options(&q.options).unwrap();
        assert_eq!(
            o,
            CakeOptions {
                base_rate: 2_500_000,
                flow_mode: CAKE_FLOW_HOSTS,
                nat: true,
                diffserv_mode: CAKE_DIFFSERV_BESTEFFORT,
                raw: true,
                ..CakeOptions::default()
            }
        );
        assert_eq!(q.stats, Some(QdiscStats { bytes: 1000, packets: 10, qlen: 1, backlog: 1500, drops: 2, requeues: 0, overlimits: 3 }));
        let cake = decode_cake_stats(&q.app_stats).unwrap();
        assert_eq!((cake.capacity_estimate, cake.memory_limit, cake.memory_used), (2_400_000, 4_194_304, 1024));
        assert_eq!(
            cake.tins,
            vec![CakeTinStats {
                threshold_rate: 2_500_000,
                sent_bytes: 900,
                sent_packets: 9,
                dropped_packets: 1,
                ecn_marked_packets: 4,
                backlog_bytes: 100,
                peak_delay_us: 300,
                avg_delay_us: 200,
                base_delay_us: 100,
                sparse_flows: 1,
                bulk_flows: 2,
                unresponsive_flows: 5,
            }]
        );
    }

    #[test]
    fn deserialize_default_root_and_pkt64() {
        let mut m = Tcmsg { ifindex: 2, handle: 0, parent: TC_H_ROOT, ..Default::default() }.serialize();
        m.extend(attr(TCA_KIND, b"noqueue\0"));
        let mut basic = Vec::new();
        basic.extend(7u64.to_ne_bytes());
        basic.extend(u32::MAX.to_ne_bytes());
        basic.extend([0u8; 4]);
        let mut stats2 = attr(TCA_STATS_BASIC, &basic);
        stats2.extend(u64a(TCA_STATS_PKT64, 1 << 33));
        m.extend(attr(TCA_STATS2, &stats2));
        let q = qdisc_deserialize(&m).unwrap();
        assert!(q.is_default() && q.kind == "noqueue" && q.options.is_empty() && q.app_stats.is_empty());
        assert_eq!(q.stats.unwrap().packets, 1 << 33);
        assert!(qdisc_deserialize(&[0u8; 8]).is_err());
    }

    #[test]
    fn tc_group_messages_become_qdisc_updates_only_for_qdiscs() {
        // linux/rtnetlink.h: RTNLGRP_TC = 4; classes 40..42, filters 44..46.
        assert_eq!(nl::RTNLGRP_TC, 4);
        let message = |handle: u32, parent: u32, kind: &[u8]| {
            let mut m = Tcmsg { ifindex: 7, handle, parent, ..Default::default() }.serialize();
            m.extend(attr(TCA_KIND, kind));
            m
        };
        let cake = message(0x8001_0000, TC_H_ROOT, b"cake\0");
        let added = qdisc_update(nl::RTM_NEWQDISC, &cake).unwrap().unwrap();
        assert_eq!((added.ty, added.qdisc.ifindex, added.qdisc.kind.as_str(), added.is_root()), (nl::RTM_NEWQDISC, 7, "cake", true));
        let deleted = qdisc_update(nl::RTM_DELQDISC, &cake).unwrap().unwrap();
        assert!(deleted.ty == nl::RTM_DELQDISC && deleted.is_root());
        // clsact and ingress hang below their own parent, not the root.
        let clsact = qdisc_update(nl::RTM_NEWQDISC, &message(0xFFFF_0000, 0xFFFF_FFF1, b"clsact\0")).unwrap().unwrap();
        assert!(!clsact.is_root());
        for ty in [40u16, 41] {
            assert!(qdisc_update(ty, &cake).is_none(), "message type {ty}");
        }
        // A filter on the cake, but none of clsact's.
        assert_eq!((nl::RTM_NEWTFILTER, nl::RTM_DELTFILTER), (44, 45));
        for ty in [44u16, 45] {
            let filter = qdisc_update(ty, &message(1, 0x8001_0000, b"bpf\0")).unwrap().unwrap();
            assert!(filter.is_filter() && !filter.is_root());
            assert_eq!((filter.qdisc.ifindex, filter.qdisc.parent, filter.qdisc.kind.as_str()), (7, 0x8001_0000, "bpf"));
            assert!(qdisc_update(ty, &message(1, 0xFFFF_FFF2, b"bpf\0")).is_none());
        }
        assert!(qdisc_update(nl::RTM_NEWQDISC, &[0u8; 4]).unwrap().is_err());
    }

    #[cfg(target_endian = "little")]
    #[test]
    fn delete_and_list_request_bytes() {
        let mut req = qdisc_delete_request(4, 0x8001_0000);
        req.seq = 2;
        #[rustfmt::skip]
        let want: Vec<u8> = vec![
            36, 0, 0, 0, 37, 0, 0x05, 0, 2, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 4, 0, 0, 0, 0, 0, 0x01, 0x80, 0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0,
        ];
        assert_eq!(req.serialize(), want);
        let mut req = qdisc_list_request();
        req.seq = 3;
        let wire = req.serialize();
        assert_eq!(&wire[..8], &[36, 0, 0, 0, 38, 0, 0x01, 0x03]);
        assert_eq!(&wire[16..], &[0u8; 20]);
    }
}
