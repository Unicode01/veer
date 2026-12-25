//! Compilation of Multi-WAN settings, WAN health, and IPv4/IPv6 policy routing
//! rules into eBPF maps (`multiwan_steer`), `egress_target_plans` (including
//! v33 `route` and v34 `nptv6`), and `hook_bindings`.

use std::collections::BTreeMap;

use veer_plugin::js::{self, get as g};
use veer_plugin::{json, Value};

use crate::config::{
    flag, parse_ip_cidr, parse_mac_bytes, text, validate_nptv6_pair, IpPrefix, EGRESS_BLACKHOLE, MAX_CUSTOM_POOLS,
    RING_SLOTS,
};

pub const OBJECT: &str = "multiwan_steer";
pub const HOOK: &str = "mwan-steer";
pub const CONFIG_MAP: &str = "mwan_config";
pub const RING_MAP: &str = "mwan_rings";
pub const POLICY_MAPS: [&str; 7] = [
    "mwan_ports",
    "mwan_dst_v4",
    "mwan_dst_v6",
    "mwan_macs",
    "mwan_src_v4",
    "mwan_src_v6",
    "mwan_ifaces",
];

/// Entries of `mwan_ports` and `mwan_ifaces`: what one bridge can have.
pub const PORT_CAPACITY: usize = 1024;

pub const FLAG_ENABLED: u32 = 1;
pub const STICKY_SRC_IP: u32 = 0;
pub const STICKY_SRC_DST: u32 = 1;
pub const STICKY_FIVE_TUPLE: u32 = 2;

pub const CHOICE_DIRECT: u16 = 0;
pub const CHOICE_EGRESS: u16 = 1;
pub const CHOICE_POOL: u16 = 2;

/// Resolved WAN member state fed into the compiler.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedWan {
    pub key: String,
    pub name: String,
    pub enabled: bool,
    pub interface: String,
    pub source_ip: String,
    pub slot: u64,
    pub egress_id: u64,
    pub weight: u64,
    pub tier: u64,
    pub healthy: bool,
    pub ipv6_mode: String,
    pub ipv6_lan_prefix: String,
    pub ipv6_prefix: String,
    pub pd_prefix: String,
    pub remark: String,
}

/// Bridge / LAN link info discovered from `net.link.list`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LanLink {
    pub ifindex: u32,
    pub mac: Option<[u8; 6]>,
    pub ports: Vec<(String, u32)>,
}

impl LanLink {
    /// Where the program goes: the ports of a bridge, else the link itself.
    pub fn bound(&self, name: &str) -> Vec<(String, u32)> {
        if self.ports.is_empty() {
            vec![(name.to_string(), self.ifindex)]
        } else {
            self.ports.clone()
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Compiled {
    pub active: bool,
    pub active_tier: Option<u64>,
    pub active_wans: Vec<String>,
    pub steer_interfaces: Vec<String>,
    pub missing_interfaces: Vec<String>,
    pub warnings: Vec<String>,
    /// Policy map entries (excluding `mwan_config` and `mwan_rings`): `(map_name, key_hex) -> val_hex`.
    pub policy_entries: BTreeMap<(String, String), String>,
    /// Ring slots by pool_id (`0..=15`), each 256 `egress_id` values.
    pub rings: BTreeMap<u16, [u32; RING_SLOTS]>,
    /// Percentage/slot breakdown of pool 0 for UI display: `wan_key -> slot_count`.
    pub pool0_shares: BTreeMap<String, usize>,
    /// `egress_target_plans` entries keyed by WAN key.
    pub egress_targets: BTreeMap<String, Value>,
    /// Per-WAN IPv6 resolution/validation notices.
    pub ipv6_notes: BTreeMap<String, String>,
    /// Packed `mwan_config` payload excluding `generation` (stored in bytes 0..8).
    pub config_flags: u32,
    pub sticky_mode: u32,
    pub sticky_seed: u32,
    pub default_pool_id: u32,
}

pub fn u32_le_hex(v: u32) -> String {
    v.to_le_bytes().iter().map(|b| format!("{b:02x}")).collect()
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn encode_config_v1(generation: u64, flags: u32, sticky_mode: u32, sticky_seed: u32, default_pool_id: u32) -> String {
    let mut buf = [0u8; 24];
    buf[0..8].copy_from_slice(&generation.to_le_bytes());
    buf[8..12].copy_from_slice(&flags.to_le_bytes());
    buf[12..16].copy_from_slice(&sticky_mode.to_le_bytes());
    buf[16..20].copy_from_slice(&sticky_seed.to_le_bytes());
    buf[20..24].copy_from_slice(&default_pool_id.to_le_bytes());
    hex(&buf)
}

pub fn encode_choice_v1(mode: u16, egress_id: u32, pool_id: u16) -> String {
    let mut buf = [0u8; 8];
    buf[0..4].copy_from_slice(&egress_id.to_le_bytes());
    buf[4..6].copy_from_slice(&mode.to_le_bytes());
    buf[6..8].copy_from_slice(&pool_id.to_le_bytes());
    hex(&buf)
}

pub fn encode_port_v1(router_mac: [u8; 6]) -> String {
    let mut buf = [0u8; 8];
    buf[0..6].copy_from_slice(&router_mac);
    hex(&buf)
}

pub fn encode_mac_key(mac: [u8; 6]) -> String {
    let mut buf = [0u8; 8];
    buf[0..6].copy_from_slice(&mac);
    hex(&buf)
}

pub fn encode_lpm_v4_key(prefix_len: u8, addr: [u8; 4]) -> String {
    let mut buf = [0u8; 8];
    buf[0..4].copy_from_slice(&(prefix_len as u32).to_le_bytes());
    buf[4..8].copy_from_slice(&addr);
    hex(&buf)
}

pub fn encode_lpm_v6_key(prefix_len: u8, addr: [u8; 16]) -> String {
    let mut buf = [0u8; 20];
    buf[0..4].copy_from_slice(&(prefix_len as u32).to_le_bytes());
    buf[4..20].copy_from_slice(&addr);
    hex(&buf)
}

/// Computes exact integer slot counts summing to `RING_SLOTS` (256) using the
/// largest-remainder (Hamilton) method so configured weights map faithfully.
pub fn allocate_ring_counts(members: &[(u32, u64)]) -> Vec<(u32, usize)> {
    if members.is_empty() {
        return Vec::new();
    }
    let total_weight: u64 = members.iter().map(|(_, w)| (*w).max(1)).sum();
    let mut counts: Vec<(u32, usize, u64)> = members
        .iter()
        .map(|(egress_id, w)| {
            let eff = (*w).max(1);
            let num = eff * (RING_SLOTS as u64);
            let base = (num / total_weight) as usize;
            let rem = num % total_weight;
            (*egress_id, base, rem)
        })
        .collect();

    let assigned: usize = counts.iter().map(|(_, c, _)| *c).sum();
    let mut leftover = RING_SLOTS.saturating_sub(assigned);
    if leftover > 0 {
        let mut order: Vec<usize> = (0..counts.len()).collect();
        order.sort_by(|a, b| counts[*b].2.cmp(&counts[*a].2).then_with(|| counts[*a].0.cmp(&counts[*b].0)));
        for idx in order {
            if leftover == 0 {
                break;
            }
            counts[idx].1 += 1;
            leftover -= 1;
        }
    }
    for i in 0..counts.len() {
        if counts[i].1 == 0 {
            if let Some(donor) = (0..counts.len()).max_by_key(|idx| counts[*idx].1) {
                if counts[donor].1 > 1 {
                    counts[donor].1 -= 1;
                    counts[i].1 = 1;
                }
            }
        }
    }
    counts.into_iter().map(|(id, c, _)| (id, c)).collect()
}

/// Builds a 256-slot weighted ring with minimal-churn incremental updates.
pub fn build_weighted_ring(
    members: &[(u32, u64)],
    empty_egress: u32,
    prev: Option<&[u32; RING_SLOTS]>,
) -> [u32; RING_SLOTS] {
    if members.is_empty() {
        return [empty_egress; RING_SLOTS];
    }
    let quotas = allocate_ring_counts(members);
    let mut quota_map: BTreeMap<u32, usize> = quotas.iter().copied().collect();

    if let Some(prev_ring) = prev {
        if prev_ring.iter().any(|&v| v != 0 && v != EGRESS_BLACKHOLE as u32) {
            let mut ring = [0u32; RING_SLOTS];
            let mut free_slots = Vec::new();
            for (idx, &old_egress) in prev_ring.iter().enumerate() {
                if let Some(rem) = quota_map.get_mut(&old_egress) {
                    if *rem > 0 {
                        ring[idx] = old_egress;
                        *rem -= 1;
                        continue;
                    }
                }
                free_slots.push(idx);
            }
            let mut deficits: Vec<(u32, i64, usize)> = quotas
                .iter()
                .filter_map(|&(id, _)| {
                    let rem = quota_map.get(&id).copied().unwrap_or(0);
                    (rem > 0).then_some((id, 0i64, rem))
                })
                .collect();
            for slot_idx in free_slots {
                let active_total: i64 = deficits.iter().map(|(_, _, rem)| *rem as i64).sum();
                if active_total == 0 {
                    ring[slot_idx] = empty_egress;
                    continue;
                }
                let mut best = 0usize;
                for item in &mut deficits {
                    if item.2 > 0 {
                        item.1 += item.2 as i64;
                    }
                }
                for i in 0..deficits.len() {
                    if deficits[i].2 > 0
                        && (deficits[best].2 == 0
                            || deficits[i].1 > deficits[best].1
                            || (deficits[i].1 == deficits[best].1 && deficits[i].0 < deficits[best].0))
                    {
                        best = i;
                    }
                }
                ring[slot_idx] = deficits[best].0;
                deficits[best].1 -= active_total;
                deficits[best].2 -= 1;
            }
            return ring;
        }
    }

    let mut ring = [empty_egress; RING_SLOTS];
    let mut state: Vec<(u32, i64, usize)> = quotas.iter().map(|&(id, q)| (id, 0i64, q)).collect();
    for slot in &mut ring {
        let total: i64 = state.iter().map(|(_, _, rem)| *rem as i64).sum();
        if total == 0 {
            break;
        }
        for item in &mut state {
            if item.2 > 0 {
                item.1 += item.2 as i64;
            }
        }
        let mut best = 0usize;
        for i in 0..state.len() {
            if state[i].2 > 0
                && (state[best].2 == 0
                    || state[i].1 > state[best].1
                    || (state[i].1 == state[best].1 && state[i].0 < state[best].0))
            {
                best = i;
            }
        }
        *slot = state[best].0;
        state[best].1 -= total;
        state[best].2 -= 1;
    }
    ring
}

/// Selects healthy enabled WANs in the lowest (highest-priority) available tier.
pub fn select_active_tier<'a>(wans: &'a [ResolvedWan], subset: Option<&[String]>) -> (Option<u64>, Vec<&'a ResolvedWan>) {
    let eligible: Vec<&ResolvedWan> = wans
        .iter()
        .filter(|w| {
            w.enabled
                && w.healthy
                && !w.interface.is_empty()
                && match subset {
                    Some(keys) if !keys.is_empty() => keys.iter().any(|k| k == &w.key),
                    _ => true,
                }
        })
        .collect();
    let Some(min_tier) = eligible.iter().map(|w| w.tier).min() else {
        return (None, Vec::new());
    };
    let mut active: Vec<&ResolvedWan> = eligible.into_iter().filter(|w| w.tier == min_tier).collect();
    active.sort_by(|a, b| a.key.cmp(&b.key));
    (Some(min_tier), active)
}

pub fn compile(
    settings: &Value,
    wans: &[ResolvedWan],
    rules: &[(String, Value)],
    prev_rings: &BTreeMap<u16, [u32; RING_SLOTS]>,
    lookup_lan: &dyn Fn(&str) -> Option<LanLink>,
) -> Compiled {
    let enabled = flag(settings, "enabled");
    let sticky_mode = match text(settings, "sticky_mode") {
        "src_dst" => STICKY_SRC_DST,
        "five_tuple" => STICKY_FIVE_TUPLE,
        _ => STICKY_SRC_IP,
    };
    let sticky_seed = js::number(g(settings, "sticky_seed")) as u32;
    let empty_egress = if text(settings, "fail_policy") == "blackhole" {
        EGRESS_BLACKHOLE as u32
    } else {
        0u32
    };

    let mut egress_targets = BTreeMap::new();
    let mut ipv6_notes = BTreeMap::new();
    let mut warnings: Vec<String> = Vec::new();
    let mut wan_by_key: BTreeMap<String, &ResolvedWan> = BTreeMap::new();
    let mut key_by_egress: BTreeMap<u32, String> = BTreeMap::new();

    for w in wans {
        wan_by_key.insert(w.key.clone(), w);
        key_by_egress.insert(w.egress_id as u32, w.key.clone());
        if enabled && w.enabled && !w.interface.is_empty() {
            let remark = if w.remark.is_empty() {
                format!("Multi-WAN {}", w.name)
            } else {
                format!("Multi-WAN {} ({})", w.name, w.remark)
            };
            let mut target = json!({
                "egress_id": w.egress_id,
                "out_interface": w.interface,
                "out_source_ip": w.source_ip,
                "redirect_mode": "",
                "enabled": true,
                "remark": remark,
            });
            match w.ipv6_mode.as_str() {
                "route" => {
                    target["ipv6"] = json!({"mode": "route"});
                }
                "nptv6" => {
                    if w.ipv6_lan_prefix.is_empty() {
                        let note = format!("WAN {}: NPTv6 waiting for LAN IPv6 prefix", w.key);
                        ipv6_notes.insert(w.key.clone(), note.clone());
                        warnings.push(note);
                    } else if w.ipv6_prefix.is_empty() {
                        let note = format!("WAN {}: NPTv6 waiting for the prefix the ISP delegates", w.key);
                        ipv6_notes.insert(w.key.clone(), note.clone());
                        warnings.push(note);
                    } else {
                        match validate_nptv6_pair(&w.ipv6_lan_prefix, &w.ipv6_prefix) {
                            Ok((lan_p, line_p)) => {
                                target["ipv6"] = json!({
                                    "mode": "nptv6",
                                    "lan_prefix": lan_p,
                                    "prefix": line_p,
                                });
                            }
                            Err(err) => {
                                let note = format!("WAN {}: NPTv6 prefix invalid: {err}", w.key);
                                ipv6_notes.insert(w.key.clone(), note.clone());
                                warnings.push(note);
                            }
                        }
                    }
                }
                _ => {}
            }
            egress_targets.insert(w.key.clone(), target);
        }
    }

    let (active_tier, active_tier_wans) = select_active_tier(wans, None);
    let active_wans: Vec<String> = active_tier_wans.iter().map(|w| w.key.clone()).collect();

    let mut rings: BTreeMap<u16, [u32; RING_SLOTS]> = BTreeMap::new();
    let pool0_members: Vec<(u32, u64)> = active_tier_wans
        .iter()
        .map(|w| (w.egress_id as u32, w.weight))
        .collect();
    let pool0 = build_weighted_ring(&pool0_members, empty_egress, prev_rings.get(&0));
    let mut pool0_shares: BTreeMap<String, usize> = BTreeMap::new();
    for &eid in &pool0 {
        if let Some(key) = key_by_egress.get(&eid) {
            *pool0_shares.entry(key.clone()).or_insert(0) += 1;
        }
    }
    rings.insert(0, pool0);

    let mut policy_entries: BTreeMap<(String, String), String> = BTreeMap::new();
    let mut steer_ports: BTreeMap<String, u32> = BTreeMap::new();
    let mut missing_interfaces: Vec<String> = Vec::new();
    let mut lan_cache: BTreeMap<String, Option<LanLink>> = BTreeMap::new();

    let mut resolve_lan = |name: &str| -> Option<LanLink> {
        if let Some(cached) = lan_cache.get(name) {
            return cached.clone();
        }
        let info = lookup_lan(name);
        lan_cache.insert(name.to_string(), info.clone());
        info
    };

    if !enabled {
        return Compiled {
            active: false,
            active_tier,
            active_wans,
            steer_interfaces: Vec::new(),
            missing_interfaces,
            warnings,
            policy_entries,
            rings,
            pool0_shares,
            egress_targets,
            ipv6_notes,
            config_flags: 0,
            sticky_mode,
            sticky_seed,
            default_pool_id: 0,
        };
    }

    for iface_val in js::array(g(settings, "lan_interfaces")) {
        let name = js::string(&iface_val);
        if name.is_empty() {
            continue;
        }
        match resolve_lan(&name) {
            Some(link) => {
                steer_ports.extend(link.bound(&name));
                if let Some(mac) = link.mac {
                    for (_, port_idx) in &link.ports {
                        policy_entries.insert(("mwan_ports".to_string(), u32_le_hex(*port_idx)), encode_port_v1(mac));
                    }
                }
            }
            None => {
                if !missing_interfaces.contains(&name) {
                    missing_interfaces.push(name);
                }
            }
        }
    }

    let mut sorted_rules: Vec<(&String, &Value)> = rules
        .iter()
        .filter(|(_, r)| flag(r, "enabled"))
        .map(|(k, r)| (k, r))
        .collect();
    sorted_rules.sort_by(|a, b| {
        let pa = js::number(g(a.1, "priority")) as u64;
        let pb = js::number(g(b.1, "priority")) as u64;
        pa.cmp(&pb).then_with(|| a.0.cmp(b.0))
    });

    let mut custom_pool_ids: BTreeMap<(Vec<String>, String), u16> = BTreeMap::new();
    let mut next_pool_id: u16 = 1;

    for (rule_key, rule) in sorted_rules {
        let action = text(rule, "action");
        let choice = match action {
            "direct" => encode_choice_v1(CHOICE_DIRECT, 0, 0),
            "blackhole" => encode_choice_v1(CHOICE_EGRESS, EGRESS_BLACKHOLE as u32, 0),
            "wan" => {
                let target_key = text(rule, "target_wan");
                let target = wan_by_key.get(target_key).copied();
                if let Some(w) = target.filter(|w| w.enabled && w.healthy && !w.interface.is_empty()) {
                    encode_choice_v1(CHOICE_EGRESS, w.egress_id as u32, 0)
                } else {
                    match text(rule, "fallback") {
                        "direct" => encode_choice_v1(CHOICE_DIRECT, 0, 0),
                        "blackhole" => encode_choice_v1(CHOICE_EGRESS, EGRESS_BLACKHOLE as u32, 0),
                        _ => encode_choice_v1(CHOICE_POOL, 0, 0),
                    }
                }
            }
            "pool" => {
                let mut subset: Vec<String> = js::array(g(rule, "pool_wans"))
                    .into_iter()
                    .map(|v| js::string(&v))
                    .filter(|s| !s.is_empty())
                    .collect();
                subset.sort();
                subset.dedup();
                if subset.is_empty() {
                    encode_choice_v1(CHOICE_POOL, 0, 0)
                } else {
                    let fb = text(rule, "fallback").to_string();
                    let cache_key = (subset.clone(), fb.clone());
                    let pool_id = if let Some(&existing) = custom_pool_ids.get(&cache_key) {
                        existing
                    } else {
                        let (_, pool_active) = select_active_tier(wans, Some(&subset));
                        if pool_active.is_empty() && fb == "pool" {
                            0u16
                        } else if (next_pool_id as usize) <= MAX_CUSTOM_POOLS {
                            let pid = next_pool_id;
                            next_pool_id += 1;
                            let sub_members: Vec<(u32, u64)> = pool_active
                                .iter()
                                .map(|w| (w.egress_id as u32, w.weight))
                                .collect();
                            let sub_empty = if fb == "blackhole" { EGRESS_BLACKHOLE as u32 } else { 0u32 };
                            let ring = build_weighted_ring(&sub_members, sub_empty, prev_rings.get(&pid));
                            rings.insert(pid, ring);
                            custom_pool_ids.insert(cache_key, pid);
                            pid
                        } else {
                            warnings.push(format!(
                                "Rule {rule_key}: exceeded {MAX_CUSTOM_POOLS} distinct custom pools; falling back to default pool"
                            ));
                            0u16
                        }
                    };
                    encode_choice_v1(CHOICE_POOL, 0, pool_id)
                }
            }
            _ => continue,
        };

        let match_type = text(rule, "match_type");
        let match_val = text(rule, "match_value");
        match match_type {
            "dest_cidr" => {
                if let Ok(cidr) = parse_ip_cidr(match_val) {
                    match cidr {
                        IpPrefix::V4(v4) => {
                            policy_entries
                                .entry(("mwan_dst_v4".to_string(), encode_lpm_v4_key(v4.prefix_len, v4.addr)))
                                .or_insert(choice);
                        }
                        IpPrefix::V6(v6) => {
                            policy_entries
                                .entry(("mwan_dst_v6".to_string(), encode_lpm_v6_key(v6.prefix_len, v6.addr)))
                                .or_insert(choice);
                        }
                    }
                }
            }
            "mac" => {
                if let Some(mac) = parse_mac_bytes(match_val) {
                    policy_entries
                        .entry(("mwan_macs".to_string(), encode_mac_key(mac)))
                        .or_insert(choice);
                }
            }
            "source_cidr" => {
                if let Ok(cidr) = parse_ip_cidr(match_val) {
                    match cidr {
                        IpPrefix::V4(v4) => {
                            policy_entries
                                .entry(("mwan_src_v4".to_string(), encode_lpm_v4_key(v4.prefix_len, v4.addr)))
                                .or_insert(choice);
                        }
                        IpPrefix::V6(v6) => {
                            policy_entries
                                .entry(("mwan_src_v6".to_string(), encode_lpm_v6_key(v6.prefix_len, v6.addr)))
                                .or_insert(choice);
                        }
                    }
                }
            }
            "interface" => {
                if let Some(link) = resolve_lan(match_val) {
                    let bound = link.bound(match_val);
                    if let Some(mac) = link.mac {
                        for (_, port_idx) in &link.ports {
                            policy_entries
                                .entry(("mwan_ports".to_string(), u32_le_hex(*port_idx)))
                                .or_insert_with(|| encode_port_v1(mac));
                        }
                    }
                    for (_, idx) in &bound {
                        policy_entries
                            .entry(("mwan_ifaces".to_string(), u32_le_hex(*idx)))
                            .or_insert_with(|| choice.clone());
                    }
                    steer_ports.extend(bound);
                } else if !missing_interfaces.contains(&match_val.to_string()) {
                    missing_interfaces.push(match_val.to_string());
                }
            }
            _ => {}
        }
    }

    // A port without its entries would have switched frames steered too.
    let left_out: Vec<String> = steer_ports.keys().skip(PORT_CAPACITY).cloned().collect();
    if !left_out.is_empty() {
        warnings.push(format!(
            "Multi-WAN steers at most {PORT_CAPACITY} LAN ports: {} more are left out, and what is behind them uses the main routing table",
            left_out.len()
        ));
    }
    for (_, idx) in left_out.iter().filter_map(|name| steer_ports.remove_entry(name)) {
        for map in ["mwan_ports", "mwan_ifaces"] {
            policy_entries.remove(&(map.to_string(), u32_le_hex(idx)));
        }
    }
    let steer_interfaces: Vec<String> = steer_ports.into_keys().collect();
    let active = enabled && !steer_interfaces.is_empty();

    Compiled {
        active,
        active_tier,
        active_wans,
        steer_interfaces,
        missing_interfaces,
        warnings,
        policy_entries,
        rings,
        pool0_shares,
        egress_targets,
        ipv6_notes,
        config_flags: if active { FLAG_ENABLED } else { 0 },
        sticky_mode,
        sticky_seed,
        default_pool_id: 0,
    }
}
