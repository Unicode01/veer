//! Reads the handshake times of the TC dataplane (tcp_latency_v4 in
//! forward-tc-bpf.c); crate::tcp_latency says what they are.

use std::collections::BTreeMap;

use anyhow::{anyhow, Result};
use veer_ebpf::Map;

use crate::tcp_latency::{TcpLatencyHistogram, TcpLatencySnapshot, TCP_LATENCY_BUCKETS};

pub const KERNEL_TCP_LATENCY_MAP_NAME: &str = veer_ebpf::hotrestart::names::TCP_LATENCY;

/// FORWARD_TCP_LATENCY_SLOT_SHIFT: a window counts 2^36 ns.
const SLOT_SHIFT: u32 = 36;

veer_ebpf::pod! {
    /// struct tcp_latency_key.
    #[derive(Debug, PartialEq, Eq)]
    pub struct TcpLatencyKey {
        pub if_index: u32,
        pub terminal: u32,
    }
}

veer_ebpf::pod! {
    /// struct tcp_latency_window.
    #[derive(Debug, PartialEq, Eq)]
    pub struct TcpLatencyWindow {
        pub slot: u32,
        pub late: u32,
        pub buckets: [u32; TCP_LATENCY_BUCKETS],
        pub pad: u32,
    }
}

veer_ebpf::pod! {
    /// struct tcp_latency_value (per CPU).
    #[derive(Debug, PartialEq, Eq)]
    pub struct TcpLatencyValue {
        pub windows: [TcpLatencyWindow; 2],
    }
}

/// Adds the windows of the current slot and the one before it. A CPU that
/// has counted nothing for longer still holds older ones.
fn add_recent(total: &mut TcpLatencyHistogram, value: &TcpLatencyValue, slot: u32) {
    for window in value.windows.iter().filter(|window| window.slot == slot || window.slot.wrapping_add(1) == slot) {
        let mut histogram = TcpLatencyHistogram { late: window.late.into(), ..Default::default() };
        for (to, from) in histogram.buckets.iter_mut().zip(window.buckets) {
            *to = from.into();
        }
        total.merge(&histogram);
    }
}

pub fn read_kernel_tcp_latency(map: &Map, now_ns: u64) -> Result<TcpLatencySnapshot> {
    let slot = (now_ns >> SLOT_SHIFT) as u32;
    let mut counts = BTreeMap::new();
    for raw in map.keys().map_err(|err| anyhow!("list the handshake times: {err}"))? {
        let Some(key) = veer_ebpf::pod::from_bytes::<TcpLatencyKey>(&raw) else { continue };
        // The kernel gives up the least recently used entries when it is full.
        let Ok(per_cpu) = map.lookup_per_cpu::<TcpLatencyKey, TcpLatencyValue>(&key) else { continue };
        let mut total = TcpLatencyHistogram::default();
        for value in &per_cpu {
            add_recent(&mut total, value, slot);
        }
        if total != TcpLatencyHistogram::default() {
            counts.insert((key.if_index, key.terminal), total);
        }
    }
    let into_slot = now_ns & ((1 << SLOT_SHIFT) - 1);
    Ok(TcpLatencySnapshot { window_seconds: ((1u64 << SLOT_SHIFT) + into_slot) / 1_000_000_000, counts })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mirrors_match_the_c_layouts() {
        assert_eq!((std::mem::size_of::<TcpLatencyKey>(), std::mem::size_of::<TcpLatencyValue>()), (8, 224));
    }

    #[test]
    fn only_the_last_two_slots_count() {
        let window = |slot, count| {
            let mut out = TcpLatencyWindow { slot, late: 1, ..Default::default() };
            out.buckets[4] = count;
            out
        };
        let mut total = TcpLatencyHistogram::default();
        add_recent(&mut total, &TcpLatencyValue { windows: [window(10, 1), window(9, 2)] }, 10);
        assert_eq!((total.buckets[4], total.late), (3, 2));
        // Another CPU's are older, or from before the start of the clock.
        add_recent(&mut total, &TcpLatencyValue { windows: [window(8, 4), window(7, 8)] }, 10);
        add_recent(&mut total, &TcpLatencyValue::default(), 10);
        assert_eq!((total.buckets[4], total.late), (3, 2));
    }
}
