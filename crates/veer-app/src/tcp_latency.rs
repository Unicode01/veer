//! How long TCP handshakes take, per exit and per device (config
//! `tcp_latency`, docs/README.md "TCP handshake times").
//!
//! The TC dataplane counts the time from the SYN of an IPv4 egress NAT
//! connection to its SYN-ACK (tcp_latency_v4 in forward-tc-bpf.c,
//! crate::kernel_tcp_latency_linux reads it). This module turns the counts
//! into what the API, the panel and plugins show: how many handshakes, their
//! median and 90th percentile, and how many took a second or more.

use std::collections::BTreeMap;

use anyhow::Result;
use serde_json::{json, Value};

/// The time buckets of tcp_latency_v4 (FORWARD_TCP_LATENCY_BUCKETS).
pub const TCP_LATENCY_BUCKETS: usize = 25;

/// Handshakes by how long they took: bucket 0 is below 256 us, then two for
/// each doubling, up to one second; `late` took longer.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TcpLatencyHistogram {
    pub buckets: [u64; TCP_LATENCY_BUCKETS],
    pub late: u64,
}

impl TcpLatencyHistogram {
    pub fn merge(&mut self, other: &TcpLatencyHistogram) {
        for (total, count) in self.buckets.iter_mut().zip(other.buckets) {
            *total += count;
        }
        self.late += other.late;
    }

    /// The handshakes that were timed.
    pub fn samples(&self) -> u64 {
        self.buckets.iter().sum()
    }

    /// The time in microseconds that a share (0 to 1) of the timed
    /// handshakes stayed within, as if those of a bucket were spread evenly
    /// over it. None without any.
    pub fn quantile_us(&self, share: f64) -> Option<u64> {
        let samples = self.samples();
        if samples == 0 {
            return None;
        }
        let want = share.clamp(0.0, 1.0) * samples as f64;
        let mut before = 0.0;
        let mut last = 0;
        for (index, &count) in self.buckets.iter().enumerate().filter(|(_, count)| **count > 0) {
            let (low, high) = bucket_range_us(index);
            last = high;
            if before + count as f64 >= want {
                return Some(low + ((high - low) as f64 * ((want - before) / count as f64)) as u64);
            }
            before += count as f64;
        }
        Some(last)
    }

    /// `{samples, late, median_us, p90_us}`; the times are left out while
    /// nothing was timed.
    pub fn to_json(&self) -> Value {
        let mut out = json!({"samples": self.samples(), "late": self.late});
        if let (Some(median), Some(p90)) = (self.quantile_us(0.5), self.quantile_us(0.9)) {
            out["median_us"] = json!(median);
            out["p90_us"] = json!(p90);
        }
        out
    }
}

/// The times a bucket covers: from the first up to but without the second.
pub fn bucket_range_us(index: usize) -> (u64, u64) {
    if index == 0 {
        return (0, 256);
    }
    let base = 256u64 << ((index - 1) / 2);
    match (index - 1) % 2 {
        0 => (base, base + base / 2),
        // The last one ends where late begins.
        _ => (base + base / 2, (2 * base).min(1_000_000)),
    }
}

/// The handshakes of about the last one to two minutes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TcpLatencySnapshot {
    /// How far back the counts go.
    pub window_seconds: u64,
    /// By the interface the connections leave on and the index their device
    /// has in the device table (0 for none).
    pub counts: BTreeMap<(u32, u32), TcpLatencyHistogram>,
}

impl TcpLatencySnapshot {
    /// By the interface the connections leave on.
    pub fn by_interface(&self) -> BTreeMap<u32, TcpLatencyHistogram> {
        self.fold(|(interface, _)| interface)
    }

    /// By device table index, without the connections of no known device.
    pub fn by_device(&self) -> BTreeMap<u32, TcpLatencyHistogram> {
        let mut out = self.fold(|(_, device)| device);
        out.remove(&0);
        out
    }

    fn fold(&self, key: impl Fn((u32, u32)) -> u32) -> BTreeMap<u32, TcpLatencyHistogram> {
        let mut out: BTreeMap<u32, TcpLatencyHistogram> = BTreeMap::new();
        for (from, histogram) in &self.counts {
            out.entry(key(*from)).or_default().merge(histogram);
        }
        out
    }

    /// `{enabled, window_seconds, interfaces}`, the interfaces by name.
    /// One that is gone meanwhile is left out.
    pub fn to_json(&self, name: impl Fn(u32) -> Option<String>) -> Value {
        let mut interfaces: Vec<(String, TcpLatencyHistogram)> =
            self.by_interface().into_iter().filter_map(|(index, histogram)| name(index).map(|name| (name, histogram))).collect();
        interfaces.sort_by(|a, b| a.0.cmp(&b.0));
        let interfaces: Vec<Value> = interfaces
            .into_iter()
            .map(|(name, histogram)| {
                let mut item = histogram.to_json();
                item["interface"] = json!(name);
                item
            })
            .collect();
        json!({"enabled": true, "window_seconds": self.window_seconds, "interfaces": interfaces})
    }
}

/// What [`TcpLatencySnapshot::to_json`] is while nothing is timed.
pub fn disabled_view() -> Value {
    json!({"enabled": false, "window_seconds": 0, "interfaces": []})
}

fn interface_name(index: u32) -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        veer_sys::netlink::link_by_index(index as i32).ok().map(|link| link.attrs.name)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = index;
        None
    }
}

impl crate::procmgr::ProcessManager {
    /// The handshake times the dataplane holds; None while they are off.
    pub fn tcp_latency_snapshot(&self) -> Result<Option<TcpLatencySnapshot>> {
        match self.dataplane_policy_runtime() {
            Some(policy) => policy.read_tcp_latency(),
            None => Ok(None),
        }
    }

    /// `dataplane.latency.read` and `GET /api/dataplane/latency`.
    pub fn tcp_latency_view(&self) -> Result<Value> {
        Ok(match self.tcp_latency_snapshot()? {
            Some(snapshot) => snapshot.to_json(interface_name),
            None => disabled_view(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn histogram(counts: &[(usize, u64)], late: u64) -> TcpLatencyHistogram {
        let mut out = TcpLatencyHistogram { late, ..Default::default() };
        for &(index, count) in counts {
            out.buckets[index] = count;
        }
        out
    }

    #[test]
    fn buckets_follow_each_other_up_to_a_second() {
        let mut end = 0;
        for index in 0..TCP_LATENCY_BUCKETS {
            let (low, high) = bucket_range_us(index);
            assert_eq!(low, end, "bucket {index}");
            assert!(high > low, "bucket {index}");
            end = high;
        }
        assert_eq!(end, 1_000_000);
        assert_eq!(bucket_range_us(1), (256, 384));
        assert_eq!(bucket_range_us(2), (384, 512));
    }

    #[test]
    fn quantiles_lie_within_their_bucket() {
        assert_eq!(TcpLatencyHistogram::default().quantile_us(0.5), None);
        // Ten in [16384, 24576), one in [131072, 196608).
        let h = histogram(&[(13, 10), (19, 1)], 2);
        assert_eq!((bucket_range_us(13), bucket_range_us(19)), ((16384, 24576), (131072, 196608)));
        assert_eq!(h.samples(), 11);
        assert_eq!(h.quantile_us(0.5), Some(16384 + 8192 * 55 / 100));
        assert!(h.quantile_us(0.95).unwrap() > 131072);
        assert_eq!(h.quantile_us(1.0), Some(196608));
        assert_eq!(h.quantile_us(0.0), Some(16384));
    }

    #[test]
    fn nothing_timed_gives_no_times() {
        assert_eq!(histogram(&[], 3).to_json(), json!({"samples": 0, "late": 3}));
        let one = histogram(&[(0, 1)], 0).to_json();
        assert_eq!(one, json!({"samples": 1, "late": 0, "median_us": 128, "p90_us": 230}));
    }

    #[test]
    fn a_snapshot_adds_up_exits_and_devices() {
        let snapshot = TcpLatencySnapshot {
            window_seconds: 100,
            counts: BTreeMap::from([
                ((7, 0), histogram(&[(1, 1)], 0)),
                ((7, 3), histogram(&[(1, 2)], 1)),
                ((9, 3), histogram(&[(5, 4)], 0)),
                ((11, 4), histogram(&[(5, 4)], 0)),
            ]),
        };
        assert_eq!(snapshot.by_device(), BTreeMap::from([(3, histogram(&[(1, 2), (5, 4)], 1)), (4, histogram(&[(5, 4)], 0))]));
        // Interface 11 is gone.
        let view = snapshot.to_json(|index| match index {
            7 => Some("wan1".into()),
            9 => Some("ppp0".into()),
            _ => None,
        });
        assert_eq!((view["enabled"].clone(), view["window_seconds"].clone()), (json!(true), json!(100)));
        let items = view["interfaces"].as_array().unwrap();
        // The fields docs/PLUGIN-AI.md gives plugins.
        let row = include_str!("../../../docs/PLUGIN-AI.md").lines().find(|line| line.starts_with("| `dataplane.latency.read` |")).expect("the row in docs/PLUGIN-AI.md");
        let shape = row.split("→ `").nth(1).and_then(|rest| rest.split('`').next()).unwrap();
        let named: std::collections::BTreeSet<&str> = shape.split(|c: char| !c.is_ascii_alphanumeric() && c != '_').filter(|name| !name.is_empty()).collect();
        let real = view.as_object().unwrap().keys().chain(items[0].as_object().unwrap().keys()).map(String::as_str).collect();
        assert_eq!(named, real);
        assert_eq!(items.iter().map(|item| (item["interface"].as_str().unwrap(), item["samples"].as_u64().unwrap(), item["late"].as_u64().unwrap())).collect::<Vec<_>>(), [("ppp0", 4, 0), ("wan1", 3, 1)]);
    }
}
