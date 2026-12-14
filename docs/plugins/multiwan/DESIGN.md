# Multi-WAN Plugin Design (`plugins/multiwan`)

## 1. Overview & Goals

`plugins/multiwan` implements Roadmap items **3b–3c** (Multi-WAN load balancing, health probing with automatic failover/recovery, and policy routing) as a built-in native Rust + TC eBPF plugin.

Key design guarantees:
- **Preserves TC `flow_cache`**: attaches a single `pre_forward` TC ingress hook (`mwan-steer`, priority `110`) declaring `"flow_cache": "new_flows"` and `"policy": ["egress"]`, with **no** `accounting` policy, **no** `packet_metadata`, and **no** `reply` hook. Established connections continue running directly through Veer Core's TC flow cache without re-entering the plugin hook on every packet.
- **Native `egress_target_plans` integration**: declares one egress target per enabled WAN in the reserved ID range **`63001..=63016`** (`63000 + slot`), cleanly disjoint from `vpn_core` (`64000..=64999`). Undeclared ID **`63999`** is used for fail-closed blackhole policies.
- **Minimal-churn weighted stickiness**: compiles healthy active-tier WANs into a 256-slot ring (`mwan_rings`) using exact Hamilton/largest-remainder quotas and minimal-disruption incremental slot updates so healthy WAN clients do not shift egress when a sibling WAN fails or recovers.
- **Non-blocking health probing (`ping` / `tcp` / `http` / `link`)**: probes execute asynchronously via `worker.dispatch` (`onProbeRun`) with multi-target ANY-pass semantics, rise/fall hysteresis, EWMA RTT tracking, automatic failover, and optional `dataplane.flows.evict` on failure/recovery.
- **Read-only mode (`control.read_only.v1`)**: query actions (`status`, `interfaces`, `events`) remain fully functional while all resource mutations and write actions (`apply`, `probe_now`, `force_state`, `evict_flows`, `reset_health`) are rejected when read-only mode is active.

---

## 2. Dataplane Architecture (`multiwan_steer.bpf.c`)

### 2.1 Hook Attachment & Coexistence with `vpn_core`

| Field | Value | Reason |
| --- | --- | --- |
| `id` | `mwan-steer` | Bound dynamically via `hook_bindings` (`binding_required: true`) |
| `direction` / `attach` | `forward` / `ingress` | `pre_forward` stage (required by `flow_cache: "new_flows"`) |
| `priority` | `110` | Runs before `vpn_core`'s `steer` (`priority: 150`); last-write-wins `veer_policy_select_egress` lets `vpn_core` selectively override individual LAN clients to a VPN exit while all other traffic is load-balanced across WANs |
| `mode` | `observe` | Never returns `TC_ACT_SHOT`; blackhole is handled fail-closed via undeclared `egress_id = 63999` |
| `policy` | `["egress"]` | No `accounting`, complying with `docs/FLOW-CACHE-HOOKS.md` |
| `flow_cache` | `"new_flows"` | Keeps Veer Core's TC flow cache enabled on steered LAN interfaces |

### 2.2 Bridge Member Port Expansion

Just like `vpn_core`, when a steered LAN interface is a Linux bridge with member ports, `multiwan` binds `mwan-steer` to each member port and populates `mwan_ports[port_ifindex] = bridge_router_mac`. The BPF program checks `eth->h_dest == router_mac` on bridge ports so intra-LAN L2 traffic switched by the bridge is never intercepted or steered.

### 2.3 BPF Maps & Binary Layout (Little-Endian)

| Map | Type | Key | Value | Purpose |
| --- | --- | --- | --- | --- |
| `mwan_config` | `ARRAY(1)` | `u32` (`0`) | `mwan_config_v1` (24B: `u64 generation`, `u32 flags`, `u32 sticky_mode`, `u32 sticky_seed`, `u32 default_pool_id`) | Runtime config + self-healing map sentinel (`generation == 0` after reload triggers re-sync) |
| `mwan_ports` | `HASH(64)` | `u32 ifindex` | `mwan_port_v1` (8B: `u8 router_mac[6]`, `u16 pad`) | Bridge member port router-MAC filter |
| `mwan_rings` | `ARRAY(4096)` | `u32 ((pool_id << 8) \| slot)` | `u32 egress_id` | 16 pools × 256 slots (`pool 0` = global active-tier ring; `1..=15` = custom policy rule pools) |
| `mwan_dst_v4` | `LPM_TRIE(128)` | `mwan_lpm_v4_key` (8B) | `mwan_choice_v1` (8B: `u32 egress_id`, `u16 mode`, `u16 pool_id`) | Destination IPv4 CIDR policy rules |
| `mwan_macs` | `HASH(128)` | `mwan_mac_key_v1` (8B) | `mwan_choice_v1` (8B) | Source client MAC policy rules |
| `mwan_src_v4` | `LPM_TRIE(128)` | `mwan_lpm_v4_key` (8B) | `mwan_choice_v1` (8B) | Source IPv4 CIDR policy rules |
| `mwan_ifaces` | `HASH(64)` | `u32 ifindex` | `mwan_choice_v1` (8B) | Ingress LAN interface policy rules |

### 2.4 Lookup Precedence & Stickiness Hashing

For every IPv4 new flow entering a bound LAN interface:
1. Destination IPv4 CIDR (`mwan_dst_v4`, longest prefix match)
2. Source Client MAC (`mwan_macs`)
3. Source IPv4 CIDR (`mwan_src_v4`, longest prefix match)
4. Ingress Interface (`mwan_ifaces`)
5. Global Default Active-Tier Weighted Pool (`mwan_rings[0..255]`)

When a pool is selected (`MWAN_CHOICE_POOL` or default), a zero-loop, zero-division Murmur3 `fmix32` hash selects `slot = hash & 0xff`:
- `src_ip` (`0`, default): hashes `ip->saddr ^ seed` (keeps banking/session-sensitive clients pinned to one WAN)
- `src_dst` (`1`): hashes `(saddr, daddr)`
- `five_tuple` (`2`): hashes `(saddr, daddr, proto, sport, dport)` for maximum per-flow spreading

---

## 3. Control Plane, Weighted Ring & Failover

### 3.1 Priority Tiers & Minimal-Churn Ring Allocation

- Each WAN has `tier` (`1..=8`, lower = higher priority) and `weight` (`1..=100`).
- Only healthy, enabled WANs in the **lowest available tier** enter Pool `0`. If all Tier-1 WANs fail, Tier-2 backup WANs automatically become active.
- Exact slot quotas summing to `256` are computed via the largest-remainder (Hamilton) method (guaranteeing every active WAN receives at least 1 slot).
- On incremental topology/health updates, slots already belonging to a still-healthy WAN remain unchanged up to its new quota, and only freed/over-quota slots are filled via smooth weighted round-robin — minimizing churn for unaffected clients.

### 3.2 Health Probing (`ping`, `tcp`, `http`, `link`)

- Dispatched asynchronously via `worker.dispatch("probe_<wan>", "onProbeRun", ...)` driven by a single one-shot earliest-due timer (`mwan_probe_tick`), writing results to KV (`mwan_probe_result_<wan>`) and waking `mwan_probe_done` (`10 ms`).
- Up to 4 targets per WAN with **ANY-pass** semantics (first reachable target succeeds).
- **Hysteresis**: requires `fall` consecutive failures (default `3`) before marking a WAN `down`, and `rise` consecutive successes (default `2`) before returning a `down` WAN to `up`.
- **Manual override (`force_state`)**: operators can set a WAN to `down` (maintenance drain), `up`, or `auto`.
- **Flow eviction**: when `evict_on_failover` is enabled (default `true`), marking a WAN unhealthy immediately calls `dataplane.flows.evict({"egress_id": ...})` so active connections shift promptly to healthy uplinks; optional `evict_on_recovery` preemptively evicts lower-priority backup flows when a higher-priority tier recovers.

### 3.3 Egress ID & Traffic Telemetry

- Egress IDs: `63001..=63016` (`63000 + slot`), `63999` (undeclared fail-closed blackhole).
- Traffic statistics per WAN are read directly from `dataplane.egressTargets.list()` (maintained by Veer Core per egress rule ID `0xFFFF0000 | egress_id`) without requiring any `accounting` hook.

---

## 4. Known Host SDK / Dataplane Gaps (No `crates/` Changes)

Per project isolation boundaries, `crates/` was not modified. The following host SDK / dataplane limitations are documented for future host releases:

1. **No host-sandboxed `net.icmp.ping` control API**:
   - `sdk/plugin/api-contract.json` provides `net.http.request`, `net.dns.lookup`, `net.socket.*` (TCP/UDP), `net.udp.*`, and `net.l2.*`, but no ICMP Echo API.
   - Workaround: `plugins/multiwan` runs with `"worker": "dedicated"` and implements native Linux ICMPv4/ICMPv6 Echo (`SOCK_DGRAM` `IPPROTO_ICMP`/`IPPROTO_ICMPV6` with `SOCK_RAW` fallback and `SO_BINDTODEVICE`) directly inside `onProbeRun`. As documented in `docs/PLUGIN.md`, sockets opened directly by a native plugin bypass host `net_access` policy enforcement; adding a sandboxed `net.icmp.ping` method to the host contract would bring ICMP probes under the same `net_access` audit boundary as HTTP and TCP probes.
2. **IPv6 `egress_target_plans` support**:
   - Veer Core's `egress_target_plans` and `veer_policy_select_egress` currently steer IPv4 Egress NAT flows only (`docs/PLUGIN.md` §政策记录 ABI v1). `multiwan_steer.bpf.c` passes IPv6 packets untouched through `veer_continue_pre_forward`. Native IPv6 multi-WAN NPTv6/source-routed egress selection requires host dataplane support.
3. **No local `clang` BPF compilation check on Windows host**:
   - `multiwan_steer.o` is built during Linux packaging via `plugins/multiwan/build.sh` (`clang -O2 -g -target bpf -mcpu=v1`), matching `plugins/vpn_core/build.sh`.
