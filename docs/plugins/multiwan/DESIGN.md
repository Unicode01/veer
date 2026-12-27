# Multi-WAN Plugin Design (`plugins/multiwan`)

English | [简体中文](DESIGN.zh-CN.md)

## 1. Overview & Goals

`plugins/multiwan` implements Roadmap items **3b–3c** (Multi-WAN load balancing, health probing with automatic failover/recovery, and IPv4 + IPv6 policy routing) as a built-in native Rust + TC eBPF plugin aligned with Veer SDK **contract v34**.

Key design guarantees:
- **Preserves TC `flow_cache`**: attaches a single `pre_forward` TC ingress hook (`mwan-steer`, priority `110`) declaring `"flow_cache": "new_flows"` and `"policy": ["egress"]`, with **no** `accounting` policy, **no** `packet_metadata`, and **no** `reply` hook. Established IPv4 connections remain on Veer Core's TC flow cache fast path.
- **Native `egress_target_plans` integration (IPv4 + IPv6 `route` v33 + `nptv6` v34)**: declares one egress target per enabled WAN in the reserved ID range **`63001..=63016`** (`63000 + slot`), cleanly disjoint from `vpn_core` (`64000..=64999`). Undeclared ID **`63999`** is used for fail-closed blackhole policies.
- **Automatic `wan_core` `pd_prefix` tracking for NPTv6**: resolves `wan.adapter` (`control.typed_services.v1`) and subscribes to `resource.changed` on `wan_core/status` and `lan_core/status`. Whenever an ISP delegates or rotates a DHCPv6-PD prefix (`pd_prefix`), `multiwan` writes the explicit `prefix` and `lan_prefix` into `egress_target_plans` (never passing `"auto"`, matching SDK v34).
- **Minimal-churn weighted stickiness**: compiles healthy active-tier WANs into a 256-slot ring (`mwan_rings`) using exact Hamilton/largest-remainder quotas and minimal-disruption incremental slot updates so healthy WAN clients do not shift egress when a sibling WAN fails or recovers.
- **Host-governed health probing (`net.icmp.ping` v28 / TCP / HTTP / link)**: all probes run asynchronously via `worker.dispatch` (`onProbeRun`) in a lightweight `"shared"` worker — zero custom raw sockets and zero `libc` dependency. `net.icmp.ping` runs locally in the Linux worker under host `net_access` (`operations: ["icmp"]`) enforcement.
- **Read-only mode (`control.read_only.v1`)**: query actions (`status`, `interfaces`, `events`, `check_record`) remain fully functional while all resource mutations and write actions (`apply`, `probe_now`, `force_state`, `evict_flows`, `reset_health`) are rejected when read-only mode is active.

---

## 2. Dataplane Architecture (`multiwan_steer.bpf.c`)

### 2.1 Hook Attachment & Coexistence with `vpn_core`

| Field | Value | Reason |
| --- | --- | --- |
| `id` | `mwan-steer` | Bound dynamically via `hook_bindings` (`binding_required: true`) |
| `direction` / `attach` | `forward` / `ingress` | `pre_forward` stage (required by `flow_cache: "new_flows"`) |
| `priority` | `110` | Runs before `vpn_core`'s `steer` (`priority: 150`); last-write-wins `veer_policy_select_egress` lets `vpn_core` override individual clients to a VPN exit while all other traffic is load-balanced across WANs |
| `mode` | `drop` | Required so IPv6 blackhole (`egress_id == 63999`) returns `TC_ACT_SHOT` directly (Veer Core ignores undeclared egress IDs on IPv6) |
| `policy` | `["egress"]` | No `accounting`, complying with `docs/FLOW-CACHE-HOOKS.md` |
| `flow_cache` | `"new_flows"` | Keeps Veer Core's TC flow cache enabled on steered LAN interfaces |

### 2.2 Bridge Member Port Expansion

When a steered LAN interface is a Linux bridge with member ports, `multiwan` binds `mwan-steer` to each member port and populates `mwan_ports[port_ifindex] = bridge_router_mac`. The BPF program checks `eth->h_dest == router_mac` on bridge ports so intra-LAN L2 frames switched by the bridge are never intercepted. Frames of a VLAN (a tag with an ID other than 0) are left alone as well: they belong to the VLAN's own interface, which has to be steered itself.

### 2.3 BPF Maps & Binary Layout (Little-Endian)

| Map | Type | Key | Value | Purpose |
| --- | --- | --- | --- | --- |
| `mwan_config` | `ARRAY(1)` | `u32` (`0`) | `mwan_config_v1` (24B: `u64 generation`, `u32 flags`, `u32 sticky_mode`, `u32 sticky_seed`, `u32 default_pool_id`) | Runtime config + self-healing map sentinel |
| `mwan_ports` | `HASH(1024)` | `u32 ifindex` | `mwan_port_v1` (8B: `u8 router_mac[6]`, `u16 pad`) | Bridge member port router-MAC filter |
| `mwan_rings` | `ARRAY(4096)` | `u32 ((pool_id << 8) \| slot)` | `u32 egress_id` | 16 pools × 256 slots (`pool 0` = global active-tier ring; `1..=15` = custom policy rule pools) |
| `mwan_dst_v4` / `mwan_dst_v6` | `LPM_TRIE(128)` | `mwan_lpm_v4_key` (8B) / `mwan_lpm_v6_key` (20B) | `mwan_choice_v1` (8B: `u32 egress_id`, `u16 mode`, `u16 pool_id`) | Destination IPv4/IPv6 CIDR policy rules |
| `mwan_macs` | `HASH(128)` | `mwan_mac_key_v1` (8B) | `mwan_choice_v1` (8B) | Source client MAC policy rules (applies to IPv4 & IPv6) |
| `mwan_src_v4` / `mwan_src_v6` | `LPM_TRIE(128)` | `mwan_lpm_v4_key` (8B) / `mwan_lpm_v6_key` (20B) | `mwan_choice_v1` (8B) | Source IPv4/IPv6 CIDR policy rules |
| `mwan_ifaces` | `HASH(1024)` | `u32 ifindex` | `mwan_choice_v1` (8B) | Ingress LAN interface policy rules (applies to IPv4 & IPv6) |

All of them are declared in `state_maps` with `preserve` (`0.1.8`): a hot restart keeps their contents until the plugin has started again and synced, so new connections go by the rules meanwhile.

### 2.4 Lookup Precedence & Stickiness Hashing (IPv4 & IPv6)

For IPv4 packets and IPv6 global unicast packets (`2000::/3`) entering a bound LAN interface:
1. Destination CIDR (`mwan_dst_v4` / `mwan_dst_v6`, longest prefix match)
2. Source Client MAC (`mwan_macs`)
3. Source CIDR (`mwan_src_v4` / `mwan_src_v6`, longest prefix match)
4. Ingress Interface (`mwan_ifaces`)
5. Global Default Active-Tier Weighted Pool (`mwan_rings[0..255]`)

When a pool is selected (`MWAN_CHOICE_POOL` or default), a zero-loop, zero-division Murmur3 `fmix32` hash selects `slot = hash & 0xff`:
- `src_ip` (`0`, default): hashes source IPv4/IPv6 address with `sticky_seed` (recommended for sessions and IPv6 fragmentation stability, per `docs/EGRESS-IPV6.md` §4 & §6)
- `src_dst` (`1`): hashes `(src_ip, dst_ip)`
- `five_tuple` (`2`): hashes `(src_ip, dst_ip, proto/nexthdr, sport, dport)`

---

## 3. Control Plane, IPv6 Egress Modes & Health Probing

### 3.1 IPv6 Egress Target Modes (`egress_target_plans.ipv6`)

- **`off` (default)**: omits `ipv6`; target steers IPv4 only.
- **`route` (SDK v33, `dataplane.egress_targets.ipv6_route.v1`)**: emits `{"mode": "route"}`. Suitable for TUN exits or uplinks whose own prefix is already assigned to the LAN. Veer Core marks packets with `0x76650000 | egress_id` and routes via per-target kernel routing tables (`fail-closed` with `unreachable default`).
- **`nptv6` (SDK v34, `dataplane.egress_targets.ipv6_nptv6.v1`)**: emits `{"mode": "nptv6", "lan_prefix": "...", "prefix": "..."}`. Suitable for multiple ISP lines sharing a single LAN prefix under BCP 38 source-address filtering.
  - `lan_prefix`: per-WAN `ipv6_lan_prefix`, falling back to `settings.ipv6_lan_prefix`, then `lan_core/status` (`ipv6_assignment_plan.assigned_prefix` / `parent_prefix`).
  - `prefix`: per-WAN `ipv6_prefix`, or dynamically tracked from `wan_core/status` (`pd_prefix` / `pd_prefixes[0].prefix`) via the `wan.adapter` service. Never writes `"auto"`; validates `prefix_len <= lan_prefix_len` and disjointness before publishing.

### 3.2 Health Probing (`net.icmp.ping`, `tcp`, `http`, `link`)

- **Worker model**: `"worker": "shared"` (no custom sockets or background threads). Probes dispatch via `worker.dispatch("probe_<slot>", "onProbeRun", ...)` scheduled by a single earliest-due one-shot timer (`mwan_probe_tick`). Intervals and deadlines do not depend on the wall clock being right: setting it back does not stop the probes. A probe gets at most 15 seconds over all its targets; one that never reports counts as a failure.
- **What is stored**: a probe hands its result over in the payload of a one-shot timer, and the counts and round-trip times live in the plugin's memory (an update passes them on). Only a line that goes up or down, a manual override and a reset are written, so a healthy router's probes write nothing to disk. The `status` record therefore holds the state of each line; the current probe numbers come from the `status` action.
- **`ping`**: calls host `net.icmp.ping` (`control.net_icmp.v1`, `net.icmp` permission, dedicated `net_access` `operations: ["icmp"]` entry without `remote_ports`). Executes locally in the Linux worker (`crates/veer-icmp`), passing `local_ip` only when matching the target's address family.
- **`tcp`**: resolves hostnames via `net.dns.lookup`, opens and immediately closes a connection via `net.socket.open` / `net.socket.close`.
- **`http`**: calls `net.http.request` (`response_body: "hex"`, `max_response_bytes: 65536`) bound to the WAN interface and optional `source_ip`/`resolver_ip`.
- **`link`**: checks only that the interface is switched on and has a carrier (`up` and `oper_state` of `net.link.get`). The other probes require that too, so a pulled cable takes a line out at once, without waiting for `fall` failures. For a line of WAN Core that leaves by a virtual interface (PPPoE) the port below it counts as well. When the carrier is back, a line with one of the other probes is probed at once, then every 15 seconds if its own interval is longer, and carries traffic again only after a probe has passed: a modem that restarts has its carrier long before its uplink.
- Up to 4 targets per WAN with ANY-pass semantics, configurable `rise` / `fall` hysteresis, EWMA RTT, manual `force_state` (`auto`/`up`/`down`), and automatic `dataplane.flows.evict` on IPv4 failover/recovery.
- Next to the probes, the WAN table shows how long the clients' own TCP connections took to open over each line, when the host times them (config `tcp_latency`, `dataplane.latency.read`, host contract 46). It is shown only; choosing a line does not use it.

---

## 4. Packaging & Verification Notes

All previously recorded SDK gaps (`net.icmp.ping` and IPv6 `route`/`nptv6` egress targets) have been resolved in Veer SDK contract v34 and fully adopted above.

- **eBPF object packaging**: `multiwan_steer.o` is compiled on Linux packaging hosts via [build.sh](../../../plugins/multiwan/build.sh) (`clang -O2 -g -target bpf -mcpu=v1`), matching `plugins/vpn_core/build.sh` (`.o` artifacts are not tracked in git).
