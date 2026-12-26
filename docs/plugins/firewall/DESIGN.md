# Design of the Firewall Plugin (draft)

English | [简体中文](DESIGN.zh-CN.md)

Status: P0 and P1 are implemented and released as stable 1.0.0 with the default plugin bundle (`plugins/firewall/`). 1.1.0 filled in the most valuable gaps compared with nftables (section 11): connection tracking and "deny inbound by default", sets of addresses (blocklists, elements added at run time, honeypot writes), policies for ICMP / other IP protocols / all traffic, "TCP: new connections only", and a security baseline (bogon sources, invalid TCP flags, fragments, reverse path checks). Hosts it works with: Veer dev (after e011ecb, with `xdp_generic` on by default), plugin ABI `control_api_abi=1`, `dataplane.xdp_pipeline.v1`, `dataplane.xdp_tc_fallback.v1`; connection tracking also needs `dataplane.xdp_tc_egress.v1` (SDK contract 18), and on hosts without it everything else still works.

## 1. Background and goals

Port forwards in Veer cannot restrict access by source at present: anybody who knows the incoming port can open connections. Measured on a production host, a public port forwarded to a Windows remote desktop gets 30–60 thousand SYNs an hour during the day, nearly all of them from scanners; the same machine has several forwards to SSH that are exposed to the Internet in the same way.

Goals:

- Allow / deny source CIDRs by destination port (and optionally destination address), for IPv4 and IPv6.
- Limit the rate of new TCP connections (SYN) per source, with a temporary ban beyond the limit.
- Drop packets before they reach the network stack and Veer's core, with the path of dropping as cheap as possible; do not slow down the forwarding of established connections, and above all do not turn off the TC flow cache.
- No cost for those who do not use it; compatible with the plugins maintained in the repository, all dataplane engines of Veer, and common network cards and kernel versions, with a clear error on a conflict instead of silently not working.
- Changes of rules must not lock the administrator out.

Not goals (first version):

- A stateful firewall ("deny inbound by default, let only replies through"). XDP cannot see the core's connection table, and such policies are left to nftables. Since 1.1 the plugin does this with a connection table of its own, see section 11.2.
- Filtering outbound traffic, inside the LAN, or at a VPN entry.
- Recognizing layer 7, GeoIP, policies by VLAN.

## 2. Conclusion: an XDP dataplane plugin

### 2.1 Why not in the core

- The instruction budget of the core's programs is tight already: the largest one, `forward_ingress_v4_plugin_continue`, has 25751 static instructions built with clang 14, and the limit for patching 16-bit jumps in 6.x kernels is about 27k; the verifier of 5.15.0-25 processes up to 507k for a single program, with a limit of 1 million.
- A plugin is loaded only when it is enabled; without XDP hooks the Dispatcher is removed from the interfaces completely, and the hot path gets no additional lookup (see "XDP dataplane plugins" in [PLUGIN.md](../../PLUGIN.md)).
- The plugin matches by destination address / port, so it protects more than Veer's rules: the host's own SSH, management ports and VMs bridged to public addresses are covered too.
- A plugin has its own signature, releases, atomic installation and rollback, and keeps its state with `state_maps`.

### 2.2 Why XDP and not a TC hook

A TC hook that has to see every packet and the flow cache exclude each other: as soon as an interface has one, packets that enter it write no flow cache records (`tc_flow_cache_writable()` → `tc_flow_cache_plugin_hooked()` in [forward-tc-bpf.c](../../../internal/app/ebpf/forward-tc-bpf.c)), because packets that hit the cache would go around the chain of plugins. The exception, a hook with `flow_cache: "new_flows"` (see [FLOW-CACHE-HOOKS.md](../../FLOW-CACHE-HOOKS.md)), sees only the first packets of a connection, which is enough to choose an exit but not for policies that apply at once to existing connections, rate limits and counters. A firewall in TC `pre_forward` on the WAN port would take the flow cache away from all inbound forwarding of that port and add two tail calls to every packet.

An XDP hook does not count here (the check reads only the configuration of TC plugins), it runs before TC, and packets are dropped before an skb is allocated, which is cheaper than in TC.

On interfaces without native XDP the same hook runs its `tc_fallback` instead: the tc program `tc_firewall` in the same object, attached directly at the very beginning of TC ingress, before Veer's core (see 2.3). It is not a TC plugin hook, does not count in `tc_flow_cache_plugin_hooked()` either, and needs no tail call.

A Netfilter hook does not fit either: the TC core redirects forwarded traffic at ingress already, and those packets never pass netfilter.

### 2.3 Native XDP and the TC fallback

First some terms: hardware offload (the program runs on the network card; hardly any card supports it, and the firewall does not need it), native XDP (driver mode, before the driver allocates an skb), generic XDP (skb mode, at the beginning of `__netif_receive_skb_core`, still before TC ingress and Veer's core), and the TC fallback (the same filter logic compiled as a tc program, attached directly at the very beginning of TC ingress).

Many common environments have no native XDP:

- Realtek cards common in soft routers and small machines (the mainline driver `r8169`, including the RTL8125 with 2.5G), Intel `e1000`/`e1000e`, USB network cards;
- virtual and L3 devices: bridge, VLAN, macvlan, PPP, WireGuard, tun;
- interfaces whose MTU exceeds the driver's limit for a single buffer (the Dispatcher does not support XDP multi-buffer).

On these interfaces the TC fallback runs, and both it and native XDP are regular paths. The choice is automatic per interface: the host tries the native mode first, and when that fails, it attaches the hook's `tc_fallback` at TC ingress. When other plugins have XDP hooks without `tc_fallback` on the same interface, XDP and TC are attached at the same time: the hooks before the firewall are run by a Dispatcher in generic mode, the firewall still runs in TC, and the Dispatcher skips it on this interface, so it judges only once. Only when a hook after the firewall has no fallback (generic always runs before TC, so the firewall cannot be moved after it), or with the experimental switch `xdp_plugin_no_tc_fallback`, does the firewall run in generic XDP.

| | Native XDP | TC fallback | Generic XDP |
|---|---|---|---|
| When it runs | When the driver receives, before an skb is allocated | After GRO, at the very beginning of TC ingress (the head of the tcx list, or a cls_bpf with priority 1–8, following the way the core is attached) | After GRO, before TC |
| What dropping saves | Allocating the skb, GRO, the network stack, Veer's core | The network stack, Veer's core | The network stack, Veer's core |
| Additional cost | None | No copy; a packet merged by GRO is judged only once; `bpf_skb_pull_data` only when the headers are not in the linear area | Every skb is turned into an xdp_buff, and a nonlinear or cloned skb is first copied into a linear buffer: up to about 64 KB per packet merged by GRO |
| Interfaces | Cards whose driver supports it | Any interface, including L3 devices | Any interface |
| tcpdump | Does not see dropped packets | Sees them (its capture point is before TC), but not that they were dropped | Does not see them |

The copy of generic XDP does not depend on the program: an empty program on a veth that only returns XDP_PASS costs bulk TCP about 40% as well (section 8). The TC fallback reads the skb in place; for the results with bulk TCP see section 8.

Other costs:

- Only stateless filtering is possible (see "Not goals" in section 1).
- The host tries the native mode first on all interfaces (`xdp_plugin_attach_order`). When it fails, the TC fallback is used; falling back to generic also depends on the top-level setting `xdp_generic` (on by default).
- The counters of the TC fallback count skbs: a packet merged by GRO counts as one packet, with its real bytes.
- As long as an XDP plugin hook is running, the core always forwards in TC (`entries_for_catalog_locked` in [kernel_runtime_chain_linux.rs](../../../crates/veer-app/src/kernel_runtime_chain_linux.rs)). Users who chose the XDP forwarding engine fall back to TC when they enable the firewall, which the interface and the documentation have to say.

## 3. Scope and phases

| Phase | Contents |
|---|---|
| P0 | Policies: protocol + range of destination ports + optional destination CIDRs; a list of source CIDRs that allow / deny by the longest prefix, with the policy's default action when none matches; global trusted sources; native XDP attached to interfaces the user chooses; parsing of 802.1Q/802.1ad and PPPoE sessions; counters per policy; confirmation within a time limit after an apply, and rollback on a timeout |
| P1 (implemented) | A rate limit and temporary bans for TCP SYNs per source; viewing the list of bans and lifting them by hand; a sampled log of drops |
| 1.1 (implemented) | Connection tracking and the policy for all traffic (deny inbound by default); policies for ICMP/ICMPv6 by type and code and for other IP protocols by protocol number; TCP: new connections only; sets of addresses: blocklists, references from policy sources, adding and removing at run time (with timeouts), writing dropped sources into a set; the security baseline: bogon sources, invalid TCP flags, dropping fragments, reverse path checks. See section 11 |
| P2 | Packet rate limits for UDP per source; importing from Veer's rules (needs host support, see section 9); policies by interface; GeoIP; importing nft rules; official support for VPN / L3 entries |

## 4. Design of the dataplane

### 4.1 Attaching, and the declaration of the hook

```js
ebpf.loadObject({
  id: 'firewall', path: OBJECT_PATH, sha256: crypto.sha256File(OBJECT_PATH),
  programs: [
    {id: 'filter', section: 'xdp/veer/firewall', type: 'xdp'},
    {id: 'filter_tc', section: 'tc/veer/firewall', type: 'tc'}
  ],
  state_maps: [
    {name: 'fw_rate', policy: 'preserve', schema_version: 1},
    {name: 'fw_ban', policy: 'preserve', schema_version: 1},
    {name: 'fw_stats', policy: 'preserve', schema_version: 1}
  ]
});
hooks.attach({
  id: 'wan-filter', engine: 'xdp', stage: 'pre_forward', priority: 10,
  program: 'firewall:filter', tc_fallback: 'firewall:filter_tc',
  mode: 'drop', binding_required: true
});
```

- Both programs share the same code for parsing and judging (`fw_parse`, `fw_judge`) and all maps of the object, so the control plane keeps only one state. When `tc_firewall` lets a packet through it returns `TC_ACT_UNSPEC` (it goes on to the core), and for a drop `TC_ACT_SHOT`.

- `binding_required: true` together with the `hook_bindings` resource (the same pattern as pppoe_client and vpn_core): the interfaces are entirely the user's choice, and without a record nothing is attached; it never turns into a global hook.
- Priority 10, before other XDP plugins in the future; plugins that have to decapsulate first (VXLAN, for example) and filter afterwards state their order with `before/after`.
- One XDP hook per interface is used; the limits are 14 per interface and 32 on the whole machine.
- All maps with rules, rate limits, bans and counters declare `preserve` (a ring buffer cannot). An update of the plugin's object uses the old maps again; in a hot restart of Veer the host pins these maps and gives them to the new process (`plugin_map_handoff_linux.go`), so when the new Dispatcher takes over, the rules are in the maps already, and counters and bans go on. When the host cannot take over (an older host, a changed map layout), the maps start empty, and the control plane writes them again from the snapshot, see section 6.2.

### 4.2 Parsing packets

Parsed in this order; anything not recognized at any step is a `PASS` (fail-open):

1. The Ethernet header; at most two 802.1Q/802.1ad tags (`VEER_MAX_VLAN_DEPTH`). On cards that strip VLAN tags in hardware XDP does not see the tag, and policies do not depend on VLANs. L3 devices such as PPP, WireGuard and tun have no Ethernet header in the TC fallback and in generic mode, and their packets start with the IP header: the control plane marks these interfaces in `fw_ifaces` (ifindex → link type), the program then skips parsing L2, and the IP version comes from the first byte. An interface that is made again under the same name has another ifindex: since 1.2.9 the marks follow the link events of the bound interfaces, and every sync compares them, so that such an interface is not parsed as Ethernet, which would let everything on it pass.
2. PPPoE sessions (ethertype `0x8864`): a PPPoE header of 6 bytes plus the PPP protocol number of 2 bytes, `0x0021` is treated as IPv4 and `0x0057` as IPv6. The discovery stage (`0x8863`) and PPP control protocols (LCP/IPCP/IPV6CP/PAP/CHAP) are always a `PASS`, otherwise dialling would break.
3. IPv4: the IHL is checked; a fragment whose offset is not 0 (not the first one) has no ports and is a `PASS`.
4. IPv6: the extension headers are walked by the program itself (at most 6, with an L4 offset of at most 2047 bytes); a fragment header with an offset other than 0 is a `PASS`. The helper's `veer_ipv6_l4` is not used: it moves a packet pointer along, the range of offsets differs on every path, the verifier cannot merge them, and this program would unfold to about 280 thousand instructions; here integer offsets are used, checked against the upper bound at every step and then masked to 0–2047 behind an asm barrier, which brings the number down to about 16 thousand.
5. Only TCP and UDP are handled (P0/P1), other protocols are a `PASS`. Only the first 4 bytes of the L4 header (the ports) are read, and a complete TCP header is not required; the exception is the first fragment, where TCP also has to contain the flags in byte 14, by which the SYN limit recognizes new connections (16 bytes, since Linux keeps only whole blocks of 8 bytes of a fragment). Where a first fragment ends is what its IP header says: Ethernet pads short frames, and the padding does not count as flags.
6. **Packets that evade parsing**: more than 6 IPv6 extension headers or an L4 start beyond 2047 bytes, IPv4/IPv6 first fragments whose ports (for TCP also the flags) cannot be read, and frames with a third VLAN tag (Linux takes any number of priority tags off, one after another). Linux receives and reassembles such packets as usual, so letting them through would be a way around the filter; as soon as anything would judge them (a policy, a blocklist or a baseline check), they are dropped and counted globally, and otherwise they pass as usual.

### 4.3 How matching works

A policy contains:

- `protocol`: `tcp` / `udp` / `tcp+udp`
- `ports`: a number of ranges of destination ports
- `destinations`: an optional list of destination CIDRs, empty means any destination
- `default_action`: `allow` or `drop`
- `sources`: a list of CIDR → `allow` / `drop`, matched by the longest prefix; `default_action` when none matches. A pure allowlist is `default_action=drop` plus a number of `allow` entries; a pure blocklist is the opposite.
- `syn_limit` (P1): `{max_new, window_seconds, ban_seconds}`

There are also global `trusted_sources`: a match passes at once and skips all policies and bans; they are for management networks, so that nobody is locked out.

Policies for the same protocol, port and destination must not overlap; the control plane refuses them in its checks.

### 4.4 Map layout

(The maps of 1.0; for those new in 1.1 see section 11.3.)

| Map | Type | Key → Value | Description |
|---|---|---|---|
| `fw_cfg` | ARRAY[1] | 0 → {present generation, flags} | The selector of the atomic switch; flags: has L3 interfaces, has policies, written by the control plane (which tells an empty map after a restart apart) |
| `fw_ifaces` | HASH 64 | ifindex → link type (Ethernet / no L2) | Written by the control plane from the bound interfaces; interfaces that are not in it are treated as Ethernet |
| `fw_port_bits` | ARRAY[2×2×1024] u64 | (generation, protocol, port/64) → bitmap | The fast path: ports whose bit is 0 pass at once; 32 KiB |
| `fw_ports` | LPM_TRIE 16384 | (generation, protocol, port prefix) → port class | Port ranges are split into aligned blocks of powers of 2, at most about 30 prefixes per range; an array with one entry per port would need 65535 writes for a range such as 1–65535, beyond the limit of a transaction |
| `fw_class` | ARRAY[2×1024] | (generation, port class) → {policy for any destination, has policies with destinations} | The control plane gets the port classes by partitioning the port ranges; 256 policies give at most 513 classes |
| `fw_dst4` / `fw_dst6` | LPM_TRIE | (generation, port class, destination address) → policy slot | Looked up only when the port class says that it has policies with destinations |
| `fw_policy` | ARRAY[2×256] | (generation, policy slot) → {flags, default action} | Flags: valid, has a SYN limit |
| `fw_limit` | ARRAY[2×256] | (generation, policy slot) → {new connections per window, window in seconds, ban in seconds, IPv6 prefix, IPv6 mask of 16 bytes} | Switched with the generation of the rules; the mask is computed by the control plane, see 4.6 |
| `fw_src4` / `fw_src6` | LPM_TRIE | (generation, policy slot, source address) → allow/drop | Policy slot 0 is reserved for the global trusted sources |
| `fw_ban` | LRU_HASH 65536 | {address family, prefix length, policy slot, source address (masked)} → end of the ban (ktime ns) | Expired entries are ignored when found, and LRU reclaims them |
| `fw_rate` | LRU_HASH 65536 | As for `fw_ban` → {start of the window in ns, count} | |
| `fw_stats` | PERCPU_ARRAY | policy slot × 4 → u64: passed, dropped (all reasons), trusted; the 4th item of slot 0 is the drops of packets that evade parsing | The mapping of slots to policy records is in KV and stays the same over edits |
| `fw_lstats` | PERCPU_ARRAY | policy slot × 4 → u64: dropped by a ban, dropped by the limit; slot 0 also has the number of log events written and lost because the ring was full | A new map, so that the layout of `fw_stats` does not change and the state maps are handed over as usual on an upgrade from 0.1.0 |
| `fw_log_cfg` / `fw_log_tat` | ARRAY[1] / PERCPU_ARRAY[1] | The rate of the log (interval and tolerance of the GCRA) / the theoretical arrival time of the next event per CPU | |
| `fw_events` | RINGBUF 256 KiB | Sampled drops (56 bytes: time, interface, policy slot, reason, protocol, ports, source and destination address) | Cannot be in state_maps; limited per CPU on the BPF side |

Source prefixes: /32 for IPv4 and /64 by default for IPv6 (configurable), so that an attacker cannot get around limits and bans by changing addresses within one /64.

Estimate of memory (4 CPUs): 32 KiB for the port bitmap, some ten MiB for the two LRUs together, 256 KiB for the ring, and the LPMs by their number of entries. This is far below the host's default budget (64 MiB per map, 256 MiB per plugin, see `plugin_resource_limits.go`).

Large tables are created only when a feature uses them (1.2.6, host feature `dataplane.idle_maps.v1`): `fw_rate` and `fw_ban` need a policy with `syn_limit`, `fw_ct` needs connection tracking; otherwise the binding record lists them in `idle_maps`, the host creates them with 1 entry, and about 28 MB of kernel memory is saved. The present rules and those confirmed last both count, so while a confirmation is pending, the bans and connection records that a rollback needs are not lost, and the memory is given back only after the confirmation.

### 4.5 What happens to every packet

(The flow of 1.0; for the stages added in 1.1 see section 11.3.)

```text
evades parsing, and there is a policy, blocklist or baseline check ... DROP(evasive)
parsing failed / not TCP or UDP / not the first fragment ....... PASS
g = fw_cfg.generation; bit in fw_port_bits[g][proto][dport] is 0  PASS   ← unprotected port: 2 array lookups
cls = fw_ports LPM; policy = has destinations ? fw_dst LPM : fw_class.any
match in the trusted sources LPM ............................... PASS
banned and the ban has not expired ............................. DROP(ban)
source LPM (default action without a match) → drop ............. DROP(acl)
TCP SYN without ACK, policy has a limit: count +1, ban beyond it  DROP(rate)
............................................................... PASS → veer_xdp_continue
```

Traffic to unprotected ports (nearly all established connections and the replies of outbound ones) costs only two more array lookups besides parsing. Only packets to protected ports reach the LPMs.

### 4.6 The SYN limit and bans (P1, implemented)

- Counting in fixed windows: the value of `fw_rate` is `{window_start_ns, count}`. When the window is over it is reset; counting uses `__sync_fetch_and_add`, which `-mcpu=v1` compiles to XADD, available on 5.10. XADD of v1 does not return the old value, so the code must not use its return value and reads the count again afterwards to decide whether it is over the limit. With several CPUs at the same time a small error is accepted.
- Beyond the limit `now + ban_seconds` is written into `fw_ban`; an expired entry counts as absent the next time it is found, and LRU reclaims the space.
- Lifting a ban by hand: `ebpf.mapDelete` in the control plane. LRU maps cannot be in a `mapTransaction` (the host refuses), so it works entry by entry.
- Only SYNs are counted, so packets of established connections never trigger the limit.
- In a policy: `syn_limit: {max_new, window_seconds, ban_seconds, ipv6_prefix}`, only for policies with TCP. With `ban_seconds` 0 only the SYNs beyond the limit are dropped, without a ban; `ipv6_prefix` is 64 by default (32–128). Bans are per policy: the same source is not affected in other policies.
- The order of decisions: trusted sources → bans → source rules → SYN limit. Packets dropped by a source rule do not count for the limit; bans also apply to addresses that a source rule allows.
- The IPv6 mask is computed by the control plane from the prefix and written into `fw_limit`, and the program only does an AND byte by byte. When the mask was computed byte by byte from the prefix, clang 14 compiled every byte to a branch, and the different masks on the stack kept the verifier from merging paths: on 5.10/5.15 it exceeded 1 million instructions and was refused. With the table it is 39 thousand / 57 thousand.
- When a new policy takes over a slot, the control plane first deletes the old entries of this slot in `fw_ban` and `fw_rate`; `unban` also deletes the `fw_rate` count of the source, otherwise the next SYN would ban it again at once.

### 4.7 Atomic updates

With the commit mode of `ebpf.mapTransaction` ("ebpf.map_transactions.v1" in [PLUGIN.md](../../PLUGIN.md)):

1. The control plane scans the LPM maps, deletes the old entries of the inactive generation and writes the new ones; array maps are cleared at the positions written last time, which are recorded in KV, and then written (without a record the whole generation is cleared).
2. The last step is a separate `mapPut fw_cfg` that switches to the new generation. The packet path reads only the generation that the selector points to and never sees rules that are half new and half old.
3. A transaction has at most 256 operations and 1 MiB, so the inactive generation is written in several of them; when any step fails, there is no switch, the old generation stays in effect, the state is marked dirty, and it is tried again by a timer.

### 4.8 Counters and the log

- Counters per policy: matches, passed, dropped by the ACL, by a ban, by the limit; and globally the passes by parsing and of fragments after the first. The control plane adds them up with `ebpf.mapGetPerCPU`.
- Packets dropped in XDP are visible neither to tcpdump nor to TC plugins that observe (AF_PACKET and TC are both after XDP). Troubleshooting depends on this plugin's counters and log alone, and the page has to say so.
- The sampled log of drops (P1, implemented): every reason for a drop (rule, ban, limit, evading parsing) can write to the log. On the BPF side every CPU has a GCRA limiter, with the rate from the setting `log_per_second` (default 10, 0 turns it off) and a burst equal to the number per second. `ebpf.ringSubscribe` delivers batches to the worker `drop_log`, which keeps the last 500 in memory; the action `events` reads them through `worker.call`. They are not stored in the database and are gone after a restart of Veer. Timestamps are ktime and are converted to wall clock time when the host offers a monotonic clock.

### 4.9 Budget of instructions and the verifier

- One program per entry, without tail calls (except the Dispatcher's continue); all loops are bounded (VLAN ≤ 2, IPv6 extension headers ≤ 6).
- Measured (P0): 790–850 static instructions; the verifier processes about 16 thousand on 6.12, about 17–18 thousand on 5.10.0-32 and about 30–32 thousand on 5.15.0-25 (clang 14/18/21).
- Measured (P1): 1505–1694 static instructions; the verifier processes about 30–38 thousand on 6.12, about 30–39 thousand on 5.10.0-32 and about 52–57 thousand on 5.15.0-25 (clang 14/18/21). All paths that drop meet at the one exit in the program's entry, so the code of the log is inlined only once.
- After adding the TC fallback (with `fw_parse`/`fw_judge` split off): `xdp_firewall` has 1359–1731 static instructions and 23–38 thousand processed; `tc_firewall` 2083–2646 static and 40–60 thousand processed (clang 14/18/21 × 5.10.0-32, 5.15.0-25, 6.12; all 18 combinations pass).
- Like the core it is built with `-mcpu=v1` (5.10 refuses the atomic instructions of v3) and verified with clang 14, 18 and 21 on 5.10.0-32, 5.15.0-25 and 6.12; pointers chosen by a condition have to be hidden behind an asm barrier before the null check here too.

## 5. Design of the control plane

### 5.1 Manifest

```json
{
  "id": "firewall", "version": "1.0.1", "kind": "pipeline", "stability": "stable",
  "compatibility": {
    "runtime": ">=1.0.0 <2.0.0", "control_api_abi": 1, "tc_pipeline_abi": 2,
    "os": ["linux"], "architectures": ["amd64", "arm64"], "kernel": ">=5.10.0",
    "features": ["dataplane.xdp_pipeline.v1", "dataplane.hook_bindings.v1",
                 "ebpf.map_state.v1", "ebpf.map_transactions.v1", "ui.capabilities.v1"]
  },
  "control": {
    "library": {"x86_64-linux-gnu": {"path": "lib/x86_64-linux-gnu/libfirewall.so"}, "...": {}},
    "permissions": ["plugin.register", "resource", "kv", "timer", "ui", "crypto", "net.admin",
                    "ebpf.load", "ebpf.map_read", "ebpf.map_write", "hook.attach", "worker"],
    "register": {"ebpf_objects": ["..."], "hooks": ["..."], "resources": ["..."], "actions": ["..."], "ui": {}}
  }
}
```

The sampled log of drops needs the permission `worker` and the feature `ebpf.ring_push.v1`.

### 5.2 Resources and actions

| Name | Type | Description |
|---|---|---|
| `policies` | Resource with a JSON Schema | The policies of section 4.3; at most 256, with at most 1024 CIDRs as sources each |
| `settings` | Resource | Record `default`: `interfaces`, `trusted_sources`, `confirm_timeout_seconds` (30–600, default 120), `log_per_second` (0–1000, default 10) |
| `snapshots` | Resource, read-only in the page | Records `applied` and `confirmed`: a complete rule set each (policy records plus settings), at most 1 MiB per record, so one write replaces it atomically; after a restart of Veer the maps are rebuilt from it |
| `hook_bindings` | Resource, read-only in the page | The interfaces it is attached to, for the hook `wan-filter`; written only by apply and rollback |
| `check` | Action, `runtime_query` | Checks the draft and writes nothing: it returns the errors that prevent an apply, the warnings that need consent (sections 5.3 and 5.4) and a token for this set of warnings. A warning has an `id`, the key of its policy, a `message` in Chinese and `params` with its figures, from which the page builds the sentence in the language of the panel |
| `apply` | Action, `runtime_apply` | Checks the draft (with warnings, `accept_warnings` has to equal the token that `check` returned), binds the interfaces, writes the inactive generation and switches, and starts the confirmation timer |
| `confirm` | Action, `runtime_apply` | Cancels the timer and records this rule set as confirmed |
| `rollback` | Action, `runtime_apply` | Back to the rule set confirmed last |
| `status` | Action, `runtime_query` | The present generation, the deadline of the confirmation, counters per policy, drops of packets that evade parsing, whether the draft equals what is applied |
| `interfaces` | Action, `runtime_query` | The interfaces that can be bound, with their type, the bridge above them and whether they are L3 |
| `bans` | Action, `runtime_query` | Reads the bans page by page (`mapScan`, ≤ 256 per page): source prefix, policy, seconds left; expired ones are skipped when the host offers a monotonic clock |
| `unban` | Action, `runtime_apply` | `{key}` lifts one, `{policy}` all of a policy, `{all: true}` all of them; the SYN count of the source is cleared as well |
| `events` | Action, `runtime_query` | The latest sampled drops, newest first, with the names of policy and interface |

Actions that change state, such as `apply`, are `runtime_apply`, and the host returns the handler's error to the page; only the result of a `runtime_query` action appears in the HTTP response, so after an apply the page calls `status` to read the result.

### 5.3 Against locking yourself out

The host does not give the caller's address to the action handlers, so the plugin cannot tell "will this change block me". There are therefore two layers of protection:

1. **Confirmation within a time limit**: after `apply` a `timer.setTimeout` runs (120 seconds by default). The page calls `confirm` by itself after a successful apply; when the new rules block the administrator, the browser cannot send `confirm`, and when the timer is due, the rule set confirmed last is restored. When Veer restarts while a confirmation is pending (the maps of the new process are empty), the rule set confirmed last is restored and not the unconfirmed one. Maps that are empty because the host loaded the object again in the same process, for example after a bound interface was made again, are no restart: the pending rule set is written again and its deadline stays (since 1.2.9). When the deadline passed while Veer was down, the next reconcile rolls back. An apply first stores that it has begun, before it writes the binding, the rule set or a map (since 1.2.8): when power is lost, the worker is killed or a step fails before the apply is complete, the confirmed rule set comes back and not the half-applied one. After a killed worker this happens when the host reconciles the plugin: within seconds on a host that does so after every handler that was cut off ([PLUGIN.md](../../PLUGIN.md), `control.worker`), otherwise with the next reconcile. A rollback stores the same mark before it starts: from then on the change cannot be confirmed, and the page offers only "Roll back now". One that fails is tried again every 10 seconds, also when the maps cannot be written, for as long as packets are judged by the unconfirmed rules. An apply or a rollback always writes the generation packets do not read, which `fw_cfg` tells and not the stored state.
2. **Warnings before applying**: when a TCP policy that drops by default covers 22 (SSH), 8006 (Proxmox VE) or 8080 (the default `web_port` of Veer) and there are no `trusted_sources`, `check` gives a warning. The plugin cannot read Veer's real `web_port`, so with a changed port only the first layer protects. A token is computed from these warnings together with those of section 5.4 about replies; `apply` runs only when `accept_warnings` equals the present token, so calling the API directly does not get around it, and when the draft changes after `check`, the token no longer fits and `check` is needed again. The page lists the warnings at the top, and the dialog that confirms the apply says how many there are.

### 5.4 Rules for the checks

- CIDRs are normalized with the host bits removed; IPv4-mapped IPv6 addresses are treated as IPv4.
- Policies for the same protocol, port and destination must not overlap.
- A warning (that needs consent, see section 5.3) when ports overlap with the ports of replies: the port pool of Veer's kernel NAT is 20000–65535 by default, and without the host's ephemeral ports the real window is 20000–32767; the replies of the host's outbound connections go to `ip_local_port_range` (32768–60999 by default on Linux). A stateless `default_action=drop` that covers these ports drops the replies of outbound connections. The warning comes when a policy that drops by default covers any port in the NAT window, or covers ephemeral ports with a range of ports; a single port among the ephemeral ports gives none, because when a program on the machine listens on it, the kernel does not assign it to outbound connections. The plugin cannot read the real NAT window and `ip_local_port_range` (see section 9) and uses the defaults. When the NAT window towards one peer is used up, symmetric egress NAT and port forwards use ports outside the window (the client's source port or others ≥1024), and those replies are not covered by the warning.
- When port classes or LPM entries exceed the capacity, it is refused and nothing is cut off.

## 6. Compatibility

### 6.1 With the plugins maintained in the repository

| Plugin | Where it is in the dataplane | Relation and handling |
|---|---|---|
| pppoe_client | TC `pre_forward`, priority 20, at the ingress of the physical PPPoE port and of the local boundary; with kfuncs also at the egress of the local boundary | The firewall runs first, in XDP of the same physical port, and sees PPPoE session frames, so it has to parse PPPoE (section 4.2); the discovery stage and PPP control frames always pass. It does not go through TC and does not affect PPPoE's TC chain |
| wan_core (direct / segmented_veth / direct_gro) | Decapsulation is in TC of the physical port; direct_gro brings replies into `veerwan` with a kfunc | The same: at the physical port XDP sees the frames before decapsulation. The firewall is not attached to internal boundaries such as `veerwan`, `local0` or the pipeline veth |
| vpn_core | TC `pre_forward`: priority 20 on the tunnel interface (ingress and egress), priority 150 on the steered LAN ports | A VPN entry is an L3 device such as tun or WireGuard without native XDP, so the TC fallback without L2 parsing is used. VPNs mostly serve as exits with few inbound connections, and the first version does not aim at them; it works when bound, and XDP runs before its TC hooks. The LAN ports it steers are not interfaces the firewall is meant for |
| multiwan | TC `pre_forward` priority 110 on the LAN ports; IPv6 of a line in NPTv6 mode is translated on the WAN | The firewall is on the WANs, multiwan's hook on the LAN side, so they do not meet. On a line in NPTv6 mode the firewall sees the line's prefix in both directions, see 11.2 |
| lan_core / vtolocal / managed networks | Internal bridges, taps, dummies | Not interfaces the firewall is meant for; bound to a bridge it uses the TC fallback and sees only packets that go up to the host, and the page suggests the physical port instead |
| packet_observer and other TC plugins that observe | TC | They do not see packets dropped in XDP, as expected |
| router_wizard | Only arranges other plugins | Not integrated in the first version; later a typed service could offer one-click operations such as "protect the management ports" |
| XDP plugins in the future | The same Dispatcher | Sorted by priority and `before/after`; the number of hooks is limited to 14 per interface and 32 on the machine, and beyond that only the plugin that does not fit is refused |

### 6.2 With Veer's core

| Aspect | Effect |
|---|---|
| The TC engine and the flow cache | Not affected: neither the XDP hook nor its TC fallback counts in `tc_flow_cache_plugin_hooked()`, and packets that pass go on to the TC core and the flow cache as usual |
| The XDP forwarding engine | With any running XDP plugin hook the core always uses TC: the core's XDP engine is taken off the interfaces entirely (its rules are not merely cleared), and the plugin Dispatcher is attached afterwards; when all hooks are gone, the Dispatcher is removed first and the core goes back to XDP. When Veer prefers the XDP engine, the page has a notice (`kernel_engine_order` and `core_engine_pinned_to_tc` of `plugin.host()`). `TestFirewallSystemXDPEnginePinning` covers the way there and back |
| The userspace engine, shared sites (80/443) | Covered: XDP is before the network stack |
| Egress NAT | Replies arrive in the window of NAT ports, do not cover these ports with a default action that drops (section 5.4) |
| Transparent forwarding and full NAT | XDP sees the original packet: the source is the real client, the destination the incoming address and port, whatever the kind of rule |
| Hot restart of Veer | The old process does not remove the Dispatcher, and the old chain runs until the new process replaces it atomically with `XDP_FLAGS_REPLACE` (needs Linux 5.7+, and Veer needs at least 5.10). The TC fallback has no gap either: the tcx link is pinned by the old process, a cls_bpf filter stays where it is, and the new process replaces the program in the same place. The new chain uses the very maps the old process handed over, so there is no window without filtering, and counters and bans are not cleared. The integration test keeps opening connections from a refused source during the hot restart: 13 got through when the host did not hand over the maps, 0 when it does. A rule set waiting for its confirmation goes on waiting, and the control plane sets the timer again with the time that is left (plugin timers do not survive the process). When the host cannot take over the maps, the control plane writes them again from the snapshot, and a rule set waiting for its confirmation is rolled back to the one confirmed last |
| `veer hot-restart check` | Checks only the TC maps of the core; keeping plugin maps is up to the contract of the plugin's `state_maps` |
| The management interface | The firewall can block the management port; section 5.3 protects against locking yourself out |

### 6.3 Network cards and drivers

| Case | Description |
|---|---|
| Native XDP | Supported by igb, igc, ixgbe, i40e, ice, mlx5, bnxt, virtio_net, ena, hv_netvsc, veth and others; vmxnet3 needs 6.6+ |
| No native XDP | Realtek `r8169` (with RTL8125), `e1000`/`e1000e`, USB and wireless cards, and bridge, VLAN, macvlan, PPP, WireGuard, tun. They run the TC fallback, see 2.3 |
| Attaching the first / removing the last program | Many drivers rebuild their receive queues when changing between "no program" and "a program" (igb, for example, closes and opens the device), which interrupts traffic for a moment; replacing a program does not. Enabling and disabling the firewall belongs in a maintenance window; while it is enabled the hook stays attached even without policies, so that it does not change back and forth |
| Jumbo MTUs | Neither the Dispatcher nor the plugin supports XDP multi-buffer (`xdp.frags`); when the MTU exceeds the driver's limit for a single buffer (about 3.5 KB for many drivers), attaching natively fails and the TC fallback is used |
| bridge | On a physical member port it sees all inbound packets (including those bridged directly to VMs); on the bridge itself (TC fallback) only packets that go up to the host, which is the part that Veer's core handles |
| VLAN subinterfaces / PPP / WireGuard / tun | The TC fallback works (the outer VLAN tag that TC sees is already in `skb->vlan_tci`); L3 devices are parsed without L2 as in 4.2. Where the physical port below can be used, prefer it |
| sit / GRE / IPIP / ip6tnl | Since 1.2.10 marked as L3 devices too; before, their packets were taken for Ethernet frames and all of them passed. From kernel 5.14 on the policies judge the packets inside the tunnel. Before 5.14 TC gets them with the outer headers still in front, by which no policy could judge them. The program cannot tell this from a tunnel in the tunnel, so on such an interface packets of protocols 4, 41 and 47 always pass. vti and vti6 also show an IP address, but their incoming packets keep the Ethernet header of the IPsec packet around them, and they are filtered like an Ethernet interface. IPsec packets that arrive on an interface without such headers, kernel PPP for example, bring none, and what vti gets from them passes, as does everything on an xfrm interface |
| bond | Attach it to the bond master (newer kernels support native XDP for the common modes), not to the member ports |
| The interface has another XDP program already | Veer does not replace it and reports a conflict for this interface; the others are attached as usual |
| VLAN stripping in hardware | XDP may not see the tag; policies do not depend on VLANs anyway |
| Several queues / RSS | Counters are per CPU; the count of the rate limit uses an atomic add, with a small error allowed when several CPUs count at the same time |

### 6.4 Kernels and distributions

- At least 5.10 (like Veer). It uses XDP, LPM_TRIE, LRU_HASH, PERCPU_ARRAY, `bpf_ktime_get_ns` and XADD; RINGBUF needs 5.8+.
- The verification matrix: clang 14 / 18 / 21 × 5.10.0-32 / 5.15.0-25 / 6.12 (test machine, for the numbers of P1 see 4.9), plus the runner kernels covered by kernel-load-matrix in CI (including 7.x).
- The architectures amd64 / arm64: BPF bytecode does not depend on the CPU architecture (both are little-endian), so one object serves both, and the control plane checks it with `crypto.sha256File` when loading; `veer plugin test` passes for both.

### 6.5 Kinds of deployment

| Kind | Advice |
|---|---|
| PVE / KVM host with its public port in vmbr0 | Attach it to the physical port below vmbr0 (for example `enp*`), not to vmbr0; public VMs bridged to vmbr0 are then protected too |
| Cloud servers | virtio_net, ENA and hv_netvsc have native XDP; ENA has a limit for the MTU; with Azure's accelerated networking the traffic uses the VF, so attach it to the netvsc device and the kernel passes it on to the VF |
| Home routers / soft routers with PPPoE | Attach it to the physical PPPoE port; this relies on the PPPoE parsing of section 4.2; Realtek cards use the TC fallback |
| Several WANs | Bind the physical port of every WAN |
| LXC / containers without privileges | They cannot load BPF; the checks before installing a plugin package refuse it, so nothing is half installed |

### 6.6 With the system's firewall

XDP runs before nftables, iptables and pve-firewall. It only drops packets and never lets through what those would refuse, so they add up. Packets dropped in XDP do not appear in the counters of nftables.

## 7. Failures and degradation

Always fail-open: when something is wrong with the firewall, traffic passes as usual and no service is blocked.

| Failure | Result |
|---|---|
| Loading the object fails or the verifier refuses it | Nothing is attached, and traffic is not affected. At a start with rules in force, the plugin has a runtime error (`runtime.error`, while the plugin itself stays enabled). In an `apply`, the action fails with that error and the rule set confirmed last is restored; when that one binds no interface, no runtime error is left (`TestFirewallSystemBrokenObjectFailsOpen`) |
| Attaching to one interface fails | `status.attachments` shows state, mode (driver / generic / tc) and error for every interface; when the host reports an error for attaching, `apply` rolls back to the rules confirmed last and reports the error, and the page never confirms rules that are not in effect |
| A transaction of rules fails | The selector is not committed, and the old generation stays in effect |
| Not confirmed after an apply | When the timer is due, the rule set confirmed last is restored |
| Power is lost, or a step fails, during an apply | The rule set confirmed last is restored: at the next start, or at once with the reason in the error (see 5.3) |
| The plugin is disabled or uninstalled | The Dispatcher is removed (which can make the driver rebuild its queues, see 6.3); after enabling it again filtering is back within about 3–5 seconds (the retry of the sync), covered by `TestFirewallSystemDisableDetaches` |
| A bound interface appears only later, or is made again | The host attaches the hook to it, and the plugin writes the rules and its L3 mark. The sync is tried again every 3 seconds, after 20 tries once a minute (every 10 seconds while packets are judged by an older rule set), and an event of the interface starts a new round (since 1.2.9) |
| Hot restart of Veer | The old chain is in effect while the Dispatcher is handed over, and the new one uses the same maps; when the host cannot take over the maps, there may be a short time without filtering between the new chain taking over and the rules being written (see 6.2) |
| The ring is full / the worker is slow | Only log entries are lost, filtering is not affected |

## 8. Tests

Implemented tests (those for Linux need root, and a skip counts as a failure in `scripts/verify-plugin-release.sh`):

- **Unit tests of the control plane** (Rust, `plugins/firewall/src/tests.rs`, 81 tests, `cargo test -p veer-plugin-firewall`): compiling and the map layout, port ranges and conflicts, rules for warnings and tokens, checks of the SYN limit and its mask, decoding of bans and the log; apply / confirm / rollback at the deadline / recovery after a restart / staying over a hot restart, check and accept_warnings, writing the configuration of limits and the log, bans / unban / events, clean-up when a slot is used again, comparing drafts after the host has stored records sorted by key, the state of attachments and the core's engine, rollback when attaching fails; an apply and a rollback cut off (power lost, worker killed) or failing at every single write they make, with all entries of the live generation compared with the confirmed rule set and no write into the live generation; an undo whose reconcile pass the host takes back; bound interfaces that come late, go or are made again, also while an apply waits for its confirmation.
- **BPF unit tests** (`BPF_PROG_TEST_RUN`, `crates/veer-app/src/plugin_firewall_prog_linux_tests/`): `root_firewall_program_verdicts` (IPv4/IPv6, one and two VLAN tags, PPPoE sessions, discovery frames and LCP, first and later IPv4/IPv6 fragments, extension headers and too many of them, truncated packets, L3 interfaces, longest prefix, trusted sources, policies with destinations), `root_firewall_program_without_config_passes`, `firewall_map_keys_match_compiler` (the encoding of keys in the host's tests equals the bytes of the plugin's `src/compile.rs`), `root_firewall_program_syn_limit` (passes within the window, drops and bans beyond the limit, bans apply to established connections, other policies are not affected, ACK and SYN-ACK are not counted, trusted sources are not limited, drops by a rule do not count for the limit, IPv6 by /64, expired bans have no effect, `ban_seconds` 0 only drops without a ban, the contents of log events, limiting and turning off the log). All of them were run with the objects built by clang 14, 18 and 21. Every program test runs for `xdp_firewall` and for `tc_firewall`; with TC the frame truncated to 30 bytes is skipped (`BPF_PROG_RUN` refuses TC frames below 34 bytes with an incomplete IP header), and headers outside the linear area cannot be tested (`BPF_PROG_RUN` only makes linear skbs); the path that pulls data is covered indirectly by the packets merged by GSO in the performance tests (all packets of protected ports are counted as passed by the policy).
- **The TC fallback of the host**: `root_kernel_xdp_plugin_tc_fallback_runs_ahead_of_core` (for tcx and cls_bpf: the fallback is before a program that stands for the core, and packets it drops never reach the core; when a hook after it on the same interface has no fallback, everything uses generic; when that hook is before it, XDP and TC are attached at the same time, the hook before in a generic Dispatcher and the firewall in TC, each running only once; after removing it, only TC is left without remains), `root_kernel_xdp_plugin_tc_fallback_hot_restart_hands_off_in_place` (after the old process has exited, the fallback goes on dropping; the new process takes over the same tcx link or cls_bpf position with its own program, and the pins are cleaned up), and unit tests of checking the fields, the rule of being in the same object, and the required feature.
- **The verifier matrix**: clang 14 / 18 / 21 × 6.12 (native) / 5.10.0-32 / 5.15.0-25 (QEMU), with the numbers in 4.9. kernel-load-matrix in CI loads `firewall.o` with `root_load_bundled_plugin_objects_smoke` on the runner kernels (including 7.x) and in guest kernels.
- **Integration tests** (a real daemon; the black-box tests of the Go baseline d136a63, run by the Go driver against the Rust daemon, see `scripts/verify-plugin-release.sh`):
  - `TestFirewallPluginLinuxIntegration`: both ways of attaching, native XDP on a veth and the TC fallback on a bridge (the bridge has no XDP program, the first program at TC ingress is `tc_firewall`, and the mode in the state is `tc`); everything dropped except one source; the log of drops can be read right after the first apply (the ring reader starts as soon as the control plane binds an interface); during a hot restart a refused source keeps opening connections, 0 get through (13 when the host does not hand over the maps), and the counters are not cleared; rollback without a confirmation; the SYN limit: 5 connections pass, the 6th is dropped and banned, `bans` lists the source, `events` has drops by the limit, the ban survives a hot restart, and `unban` restores access; after unbinding XDP is removed.
  - `TestFirewallSystemPortForwardAllowlist`: the incoming ports of Veer's port forwards (IPv4 transparent, IPv4 full NAT, IPv6 full NAT) are opened by an allowlist, and forwards that are not protected are not affected.
  - `TestFirewallSystemFlowCacheUnaffected`: the hit rate of the TC flow cache is the same without the firewall installed, installed but not bound, and bound (about 76–77% for transparent forwarding, 100% for full NAT).
  - `TestFirewallSystemXDPEnginePinning`: the core serves rules with the XDP engine at first; after binding the rules move to TC, the plugin's program is attached and filtering is in effect; after unbinding the rules go back to XDP and forwarding works again at once.
  - `TestFirewallSystemDisableDetaches`: after disabling the plugin XDP is removed and traffic is back; after enabling it filtering is back; the same with deleting the plugin.
  - `TestFirewallSystemBrokenObjectFailsOpen`: with an object that the verifier refuses or that is not an ELF file, in the first `apply` as well as after a cold restart, there is an error, nothing is attached, and the ports are reachable.
- **Together with other plugins**: `TestFirewallCoexistVPNCore` (the firewall is on the WAN and lets only the WireGuard peer through; the WireGuard exit of vpn_core works as usual, LAN traffic leaves through the exit, and other sources are blocked) and the PPPoE black box with `VEER_PPPOE_BLACKBOX_FIREWALL=1` (`plugins/pppoe_client/test-blackbox-linux.sh`; the firewall is bound to the physical port of the PPPoE client before dialling: the discovery stage and LCP work as usual and the session comes up; TCP inside PPPoE session frames is passed and dropped by the policies, and changes take effect at once; the LAN's egress NAT over PPPoE works; Veer's own LCP keepalive is keepalive_ok all the time and the session does not change; dialling again after a disconnect works) both pass. The PPPoE test needs PPP in the kernel (the cloud kernel of the test machine is built without it, so the modules ppp_generic, ppp_async and slhc were built from the source of the same version). The LCP echo settings of the PPPoE server are those of the black-box test of pppoe_client: pppoe_client answers the server's echoes only while it is receiving and sending control frames itself, so a server that asks every second and disconnects after 3 missing answers would disconnect without a firewall too (checked for comparison).
- **Performance** (test machine: a KVM guest with 6.12 and 4 vCPUs, EPYC 7763; results are the median of the ratios of adjacent pairs over 3 runs):
  - Cost per packet (`root_benchmark_firewall_program`, with a gate of 1000 ns for each case): an empty XDP program 29 ns; not loaded or an unprotected port 47–49 ns; a trusted source 228 ns; allowing IPv4 363 ns and IPv6 315 ns; dropping IPv4 390 ns and IPv6 372 ns; with a SYN limit 327 ns for packets of established connections and 380 ns for SYNs that are counted. The cost for protected ports is mostly LPM lookups (about 90–100 ns each); the path of drops takes about 75 ns more than in P0, for the timestamp of the log of drops and the check of its limiter.
  - Forwarding throughput (`TestFirewallPluginThroughput`, through Veer's transparent forwarding): UDP with 64 bytes in native mode 1.013 for an unprotected and 0.989 for a protected port, which meets "a loss of < 3% in native mode". For bulk TCP on a veth any native XDP program (including an empty one that only returns PASS) brings the throughput down to about 8–9%, which is a property of veth (native XDP turns off the peer's TSO and copies skbs one by one) and has nothing to do with the firewall; compared with the empty XDP program the firewall has 0.957 for an unprotected and 0.949 for a protected port, with single pairs varying by ±8%, so this machine cannot resolve the goal of 3%. By the cost per packet, an unprotected port takes about 18 ns per packet more than the empty program, which for 10 Gbit/s with packets of 1500 bytes is about 1.5% of a core.
  - Interfaces without native XDP (a veth with MTU 9000, where attaching natively fails), median of 3 runs:
    | Case | TC fallback | generic |
    |---|---|---|
    | Bulk TCP, unprotected port | 0.989 | 0.644 |
    | Bulk TCP, protected port | 0.947 | about 0.61 (measured earlier) |
    | UDP with 64 bytes, unprotected port | 0.988 | 0.977 |
    | UDP with 64 bytes, protected port | 1.03 | — |

    The TC fallback brings the loss of generic for bulk TCP (about 36–40%) down to 1–5%: it reads the skb in place, judges a packet merged by GRO only once, and copies nothing. Single pairs still vary by ±8% (one run of the protected port had 0.69, where the baseline of that run was unusually high). The release gate requires at least 0.85 for `tcp_tc_unprotected` and at least 0.93 for `udp_tc_unprotected`.
  - The generic mode (used only with `xdp_plugin_no_tc_fallback` or when a hook after the firewall on the same interface has no fallback): bulk TCP loses about 40% (0.61), and **an empty XDP_PASS program loses 40% as well (0.60)**, so this is the price of generic XDP itself and not of the firewall. Generic XDP runs on an skb that has been built already and needs it to be linear and writable with 256 bytes of headroom; with TSO/GSO on, every packet on a veth is a merged one of 64 KB, for each of which the kernel has to allocate a new linear buffer, clear its pages and copy everything (`perf`: `clear_page_erms` goes from 6% to 12.8%, with 6% more of `__memcpy`), whatever the program does. The same happens on a plain veth without Veer (25–28 → 15.5 Gbit/s, about 0.03 of a core more per Gbit/s); at a fixed 1 Gbit/s no difference can be measured. On gigabit cards without native XDP (r8169, e1000e and so on) it is therefore hardly noticeable, while fast virtual links (veth, bridges) and links from 10G take clearly more CPU. Turning off TSO/GSO/GRO (which the core's XDP engine does on veth) avoids the copy, but bulk TCP itself then loses 79%, which is not worth it; with them off, the firewall in generic mode is about 7 percentage points below the empty program. UDP with 64 bytes loses 3.8% in generic mode. This is why the TC fallback was added.
  - SYN floods (`TestFirewallPluginSYNFlood`, sending from one core, median of 3 runs, sent with XDP):
    | Target | Method | Reaching the host | Result | Softirq per packet |
    |---|---|---|---|---|
    | Port of the host | Firewall, native | 1.80 Mpps | All dropped | 406 ns |
    | Port of the host | Firewall, generic | 1.07 Mpps | All dropped | 790 ns |
    | Port of the host | Firewall, TC fallback | 1.09 Mpps | All dropped | 765 ns |
    | Port of the host | nftables netdev ingress | 0.78 Mpps | All dropped | 1116 ns |
    | Port of the host | No filter (syncookies) | 91 kpps | All reach TCP | 10.7 µs |
    | Port forwarded by Veer | Firewall, native | 1.78 Mpps | All dropped | 400 ns |
    | Port forwarded by Veer | Firewall, generic | 1.05 Mpps | All dropped | 791 ns |
    | Port forwarded by Veer | Firewall, TC fallback | 1.09 Mpps | All dropped | 758 ns |
    | Port forwarded by Veer | nftables netdev ingress | 86 kpps | **Not one dropped**, all forwarded | 11.5 µs |
    | Port forwarded by Veer | No filter | 86 kpps | All forwarded to the backend | 11.4 µs |

    SYNs are single small packets without merged ones whose copy could be saved, so in a flood the TC fallback and generic are about equal, as both allocate an skb first; native XDP drops before allocating an skb, at about 400 ns per packet. TC ingress is before netfilter's netdev ingress, and Veer's forwarding has sent the packets away by then, so nftables cannot block ports that Veer forwards at ingress; of the three methods only the firewall protects them. Sent with AF_PACKET, all three filters reach about 0.36 Mpps (the sender is the bottleneck). Dropping is about 70 ns slower than in P0, for the timestamp of the log of drops and the check of its limiter.
    The earlier observation that "without a filter only about 146 pps reach the backend" was a problem of the sender: the live frame mode of `BPF_PROG_RUN` does not initialize the contents of recycled pages again, so the headers that Veer had rewritten in place when forwarding (MAC, address and port of the backend) came back to the sending program with the page, the destination MAC of the frames sent next was no longer that of the host's veth, and the kernel dropped them in `ip_rcv_core` as `OTHERHOST`. The sender now writes the template headers again every time.
- **The release gate**: the privileged tier runs the integration and coexistence tests above; the performance tier runs the cost per packet, the forwarding throughput and the SYN flood (the thresholds can be tightened with `VEER_PLUGIN_RELEASE_FIREWALL_*` / `VEER_PLUGIN_RELEASE_XDP_FIREWALL_MAX_NS`).

Problems of the host that were found and fixed while testing:

- When the control plane wrote a `plugin_reconcile` resource (a hook binding, for example), only the dataplane was computed again and the ring reader was not restarted: after an interface was bound for the first time, the log of drops stayed empty until Veer restarted. This path now subscribes to the ring again as well.
- Changing between the core's XDP engine and the Dispatcher of XDP plugins: the engine only cleared its rules and its programs stayed on the interface, so the Dispatcher could not be attached; on unbinding, the engine was attached again before the Dispatcher was removed, the two interfaces ended up in different modes, and forwarding was interrupted. Now the engine is removed entirely when it gives way, and the Dispatcher is coordinated in the right order for each direction.
- When the offload protection for the generic mode of the core's XDP engine looked for the veth peer, it took the ifindex of a peer in another network namespace and looked it up in the present one: the first veth in a namespace and the uplink port of the host usually both have ifindex 2, so it turned off TSO/GSO/GRO on the host's uplink. Now a peer in another namespace is looked for only in the named namespaces, and it is checked that the peer points back to this interface (`TestXDPGenericOffloadTargetsFindPeerInItsNamespace`).

## 9. What the host should add

Items 1, 6, 7 and 9 are done; the others block nothing:

1. ~~Keeping plugin maps over a hot restart of Veer~~: implemented. The maps of TC pipeline, XDP and Netfilter plugins that declare `preserve` are pinned by the old process in the hot restart directory, taken over by the new process by the contract of `state_maps`, and released after the reconcile at the start. `tunnel_links` of vpn_core declares it too since vpn_core `0.24.4`; before that the control plane wrote it again after each hot restart.
2. **Reading the core's forwarding rules**: at present plugins can only write `forward_rule_plans` and cannot read the rules the user configured in the core. "Importing from Veer's rules" in P2 needs a read-only resource or a host API.
3. **The window of NAT ports and `ip_local_port_range`**: for exact checks in section 5.4 instead of warnings by default values.
4. **The caller's address in action handlers**: with it one could tell before applying whether new rules block the present administrator.
5. **`xdp.frags` in the Dispatcher**: lifts the limit for jumbo MTUs.
6. ~~Allowing the generic mode for single plugin hooks~~: instead the top-level setting `xdp_generic` is on by default, and the plugin Dispatcher tries native first and generic next. If the mode has to be given per hook later, `xdp_mode: auto | native | generic` can be added.
7. ~~TC hooks that are attached directly and can drop packets~~: implemented as `tc_fallback` of XDP hooks (`dataplane.xdp_tc_fallback.v1`). On interfaces without native XDP the host attaches the tc program of the same object directly at the very beginning of TC ingress, before the core, and it does not count in `tc_flow_cache_plugin_hooked()`; when the same interface has hooks without a fallback, hooks after them still run in TC, attached at the same time as a generic Dispatcher; generic is used only when the fallback is turned off or the last hook of the chain has none.
8. **The XDP forwarding engine at the end of the Dispatcher chain**: so that enabling an XDP plugin does not make the core fall back to TC. One condition has to stay when this is done: with connection tracking on in the firewall, the core must still use TC. Packets that the XDP engine forwards with XDP_REDIRECT do not pass TC egress, so the egress program would not see these connections, and the policy for all traffic would drop their replies (measured in section 11.2: the XDP engine forwarded about 900 thousand packets, and egress saw none of them).
9. ~~An egress program for XDP hooks~~: implemented as `tc_egress` (`dataplane.xdp_tc_egress.v1`, see "TC egress programs" in [PLUGIN.md](../../PLUGIN.md)); connection tracking records outbound connections with it.

## 10. Open questions

1. ~~`firewall` as the plugin ID, or a name with a prefix~~: `firewall`, released with 1.0.0.
2. ~~Whether P0 includes the SYN limit~~: 1.0.0 has only ACLs, the SYN limit stays in P1.
3. ~~Bans per policy or global~~: per policy. The same source is not affected in other policies; against scans over several ports one policy with a limit can be made for those ports.
4. Whether policies by interface are needed (different policies for different WANs, for example), or one set for all.
5. ~~How many entries the sampled log keeps, and whether they can be exported~~: the last 500 in memory, not stored and not exported.

## 11. 1.1: closing the gaps to nftables

Compared with nftables, 1.0 lacked, in the order of their value: connection tracking, named sets and blocklists, policies for ICMP / any protocol, a security baseline, general rate limits, policies by interface, GeoIP and so on. 1.1 has the first four and "TCP: new connections only". What it does not do: general chains of rules (jump/goto), synproxy, mark, notrack, reject (TCP RST / ICMP unreachable), connlimit.

### 11.1 The model of rules

Policies (the resource `policies`, schema version 2; records of 1.0 stay valid as they are):

| Field | Description |
|---|---|
| `protocol` | New: `icmp`, `icmpv6`, `ip`, `any`. `tcp`/`udp`/`tcp+udp` still match by `ports` |
| `icmp_types` | For `icmp`/`icmpv6`: `"8"` (all codes of a type), `"3/4"` (a single code) or a name (`echo-request`, `destination-unreachable` and so on); empty means all types |
| `ip_protocols` | For `ip`: protocol numbers or names (`gre`, `esp`, `ah`, `sctp`, `ospf`, `vrrp` and so on); 1, 6, 17 and 58 have their own kinds of policies |
| `any` | The policy for all traffic: packets that no other policy matches (any port, any protocol) belong to it, for "deny inbound by default". It can have destination addresses; only one per destination. Where the policies of a port all name destinations, it also judges that port on every other address |
| `tcp_new_only` | Judges only attempts to open a TCP connection (SYN without ACK) and lets all other TCP packets through. Replies of outbound connections pass without connection tracking, at no cost. The price: sessions that are established already are not affected by new rules |
| `sources[].set` | A source entry can refer to a set: `{set, action}`, at most 4 per policy. The order: first the longest prefix of the address entries, without a match the sets in the order of the list, and the default action when nothing matches |
| `add_to_set` | `{set, timeout_seconds, ipv6_prefix}`: sources dropped by the source rules of this policy are written into the set (for TCP only SYNs, so that the victim of an attack with forged sources does not get in), IPv6 by prefix (/64 by default). Together with a blocklist this is a honeypot port. Source addresses can be forged, those of a SYN included, so anybody can get an address listed: DNS servers, the gateway and VPN peers belong in the trusted sources, which no blocklist touches |

New settings (the resource `settings`, schema version 2): `connection_tracking`, `blocklists` (at most 4 sets), `baseline` (`bogon_sources: off|reserved|all`, `invalid_tcp_flags`, `drop_fragments`, `urpf: off|loose|strict`).

Sets (the new resource `sets`): the key of the record is the name of the set (lower case letters, digits, `-`, `_`), `elements` are the static elements (at most 4096 per set and 32768 in total); like policies they are a draft and take effect with "Apply". Elements at run time are added and removed by actions and take effect at once:

| Action | Description |
|---|---|
| `set_add` | `{set, elements, timeout_seconds}`: at most 256 at a time, optionally with a timeout. Elements that a static one covers already are skipped. Added elements are recorded in KV (at most 1024 in total) and restored after a cold restart of Veer (the time left is converted by the wall clock); in a hot restart the maps are handed over and nothing has to be restored |
| `set_del` | `{set, elements}`: removes only elements added at run time |
| `set_flush` | `{set}`: removes all elements of the set that were added at run time |
| `set_list` | `{set, cursor, limit}`: lists elements page by page with their origin (static / api / policy) and the seconds left |

Tools such as fail2ban can call these actions directly (HTTP `POST /api/plugins/firewall/actions/set_add`). Elements written by policies (`add_to_set`) are not in KV and are gone after a cold restart. The dataplane ignores expired elements when it finds them, and the control plane deletes them when the next one expires: a clean-up scan notes the earliest expiry, the expiry of elements that policies write is estimated by the shortest timeout of the enabled `add_to_set` policies, and two clean-ups are at least 60 seconds and at most 24 hours apart; when no element can expire (only permanent ones, and policies with a timeout of 0), no timer is set (since 1.2.1; before it scanned every 60 seconds). Expired elements that are not deleted yet are simply overwritten when a policy writes them again; a reconcile and `set_add` only bring a pending clean-up forward and never push it back.

### 11.2 Connection tracking

The XDP program sees only packets that come in. For 1.1 XDP hooks got the host feature `tc_egress` (see "TC egress programs" in [PLUGIN.md](../../PLUGIN.md)): `tc_firewall_egress` of the same object is attached at the very beginning of TC egress of the bound interfaces and records the connections that this side opens; the ingress program lets replies through when they belong to these connections.

**Which outbound packets it sees** (measured on the test machine with 6.12, with a read-only counting program at the egress of the WAN veth, compared with the veth's send counter step by step): with the core in TC (attached with tcx as well as cls_bpf), IPv4 transparent forwarding, IPv4/IPv6 full NAT, egress NAT (TCP, UDP, 300 short connections), IPv6 forwarded by the kernel, and TCP of the router itself all have 0 packets missed and exactly the same bytes; what it sees are the addresses after NAT, those of NPTv6 included (see below); packets of the fast path of the flow cache pass egress too (v4 transparent TCP: 242757 cache hits, 242775 skbs at egress). For bulk TCP every egress skb has about 30 GSO segments on average; the egress program runs per skb, so the cost is spread over the segments. With the core in its XDP engine, egress saw none of the about 900 thousand packets forwarded with XDP_REDIRECT, so connection tracking needs the core in TC; at present the core always uses TC while any XDP plugin hook is running (item 8 of section 9 has the condition for later).

**What is recorded** (`fw_ct`, LRU with 131072 entries; the key is the 5-tuple on leaving: local address and port, peer address and port; ICMP echo uses the identifier as the local port):

- TCP: only when this side sends a SYN (without ACK). Connections opened from outside (this side sends a SYN-ACK) are never recorded, and policies judge them packet by packet as usual. A change of rules therefore applies at once to existing inbound sessions, and the confirmation cannot be fooled by a keep-alive connection that the browser holds: when new rules block the management port, the confirmation request cannot get through and the rollback happens as usual.
- UDP: any outbound packet records it when the local port is not covered by an explicit UDP policy (UDP does not show who started; ports covered by a policy are taken for services of this machine and are not recorded). So when a UDP policy that drops by default covers the NAT port pool or the ephemeral ports, `check` still warns, with connection tracking on, that replies will be dropped.
- ICMP/ICMPv6: echo requests are recorded, for the echo replies.
- An outbound packet that matches a record refreshes its time (at most once per second), and for TCP a FIN/RST marks it as closing. Timeouts: 1 day for TCP, 120 seconds after closing, 180 seconds for UDP, 30 seconds for ICMP; inbound matches refresh it too.

**The decision for inbound packets**: replies (the reversed tuple is found in `fw_ct`) and "related" ICMP errors (IPv4 types 3/11/12, IPv6 types 1/3/4: the original header quoted in the error is parsed and looked up in `fw_ct`; only quoted TCP and UDP, an error about an Echo request goes to the policies) pass before all policies, and they are also exempt from the checks for bogon sources and reverse paths (a modem or a peer with a private address that this side connects to works as usual), but not from blocklists (as with fail2ban: banned is banned). The table is looked up only when the packet would be judged by a policy (its port is covered, or there is a policy for all traffic) or dropped by the baseline; packets to unprotected ports do not pay for it.

**Limits**:

- Outbound TCP connections that were established before tracking was turned on have no record (connections are not picked up midway as nf_conntrack does, for the reason above), so the policy for all traffic drops them, and connecting again solves it; the same after a cold restart of Veer, when `fw_ct` is empty. A hot restart hands over the map and is not affected (covered by the integration tests).
- Asymmetric routes (out through one interface, replies through another bound one) work, because the table is global; connections that leave through an interface that is not bound have no record.
- On an exit with NPTv6 (`multiwan` lines, or any egress target with `"mode": "nptv6"`) policies, lists and records all go by the line's prefix, not by the LAN's: the ingress program runs before the prefix is translated back, and the host runs the egress program after the translation (tested with tcx and cls_bpf, and with either of the two attached first: replies of TCP, UDP, Echo and ICMPv6 errors pass a policy that drops all traffic by default, unasked packets do not). In v0.7.0 and before the egress program ran first and recorded the LAN's address, so on a line without PPPoE such a policy dropped the replies to IPv6 connections of the LAN. Connections that were open when Veer was updated from there keep a record that does not match; opening them again solves it. On a PPPoE line with the firewall on the physical port the prefix is translated before the encapsulation, so the record holds the line's address as well; this follows from the code and has not been run.
- When the LRU is full, the least recently used records are pushed out and their replies dropped (like nf_conntrack with a full table). An entry takes about 100 bytes, 131072 entries about 13 MB.
- It needs the host feature `dataplane.xdp_tc_egress.v1`; without it `check` gives an error, and everything else works. With tracking off the binding record has `tc_egress: false` and the host removes the egress program, so it costs nothing for those who do not use it. `fw_ct` then takes no memory either (see the estimate of memory in 4.4).

### 11.3 The dataplane

New maps, without changes to the layout of maps that 1.0 declared as preserve (an upgrade from 1.0.x hands over the old maps as usual):

| Map | Type | Description |
|---|---|---|
| `fw_gcfg` | ARRAY[2] | Global settings per generation: flags (tracking, bogons, invalid flags, fragments, uRPF loose/strict, has protocol policies), the port class of the policy for all traffic, the IDs of the blocklist sets (at most 4) |
| `fw_pext` | ARRAY[2×256] | Extensions per generation and policy: new connections only, writing into a set (set, timeout, IPv6 prefix and mask), source sets (at most 4, with their actions) |
| `fw_sets` | LPM_TRIE 65536 | All sets in one tree: key {address family, set ID, address}, one lookup for both address families; value {expiry, origin}. It has no generations: elements added at run time stay over an apply, new static elements are written before the generation switches and old ones deleted after it. Strangers decide how many elements `add_to_set` makes: when the tree is full, those that expire first make room for what an apply writes. The list of bogons has the reserved ID 0xfff0 |
| `fw_ct` | LRU_HASH 131072 | The connection table, see 11.2 |
| `fw_gstats` | PERCPU_ARRAY | Global counters: replies passed, related ICMP, packets that always pass, drops by blocklist / bogon / reverse path / invalid flags / fragment, egress records and failures, writes into sets |
| `fw_scratch` | PERCPU_ARRAY[1] | Room for the parameters of route lookups and for log events (too large for the stack), not used across packets |

The protocol byte of `fw_ports` is extended: 2 = ICMP, 3 = ICMPv6 (the "port" is type << 8 | code, so by type it is a /8 prefix and by code a /16), 4 = other IP protocols (protocol number << 8, a /8 prefix). The port bitmap still covers only TCP/UDP.

**What happens to every packet**:

```text
parsing failed, not IP ......................................... PASS
evades parsing, and there is a policy, blocklist or baseline check ... DROP(evasive)
not the first fragment: DROP when fragments are dropped, else PASS
TCP/UDP to a port that is not covered, without a policy for all traffic, blocklist or baseline check ... PASS  ← the fast path of 1.0
always: ICMP PTB, ICMPv6 neighbour discovery/MLD/PTB, replies to a DHCP(v6) client ...... PASS
baseline: fragments, invalid TCP flags ......................... DROP
source: blocklist sets → bogons → reverse path (bpf_fib_lookup) … the reason is noted
class: port bitmap + LPM for TCP/UDP, LPM by ICMP type or protocol number, else the policy for all traffic
connection tracking (only with a class or a baseline reason): reply/related ICMP ... PASS (except for a blocklist reason)
blocklist/baseline reason: PASS for trusted sources, else ...... DROP
policy: trusted → ban → new connections only → source addresses → source sets → default action → SYN limit;
      a drop by a rule writes into the set
```

**The security baseline**:

- Bogon sources: `reserved` are sources that no packet from outside should have (0/8, 127/8, 192.0.0.0/24, the documentation networks, 198.18/15, multicast and reserved from 224/3 on, `::`, `::1`, `100::/64`, `2001:db8::/32`, `ff00::/8`); `all` adds private, shared (CGNAT) and link-local addresses. When the WAN is behind a modem or carrier-grade NAT, private sources are normal, so use `reserved`. Requests of DHCPv4 clients from 0.0.0.0 to port 67 are exempt from the checks for bogons and reverse paths, so bound to an interface where Veer offers DHCP it does not break leases; policies for port 67 judge them as usual.
- Invalid TCP flags: SYN+FIN, SYN+RST, FIN+RST, FIN/PSH/URG without ACK, no flags. For all TCP packets, not only for protected ports.
- Dropping fragments: all IPv4/IPv6 fragments (the first and later ones). Large UDP (DNSSEC answers, some VPNs) is affected, so it is off by default.
- The reverse path: Veer forwards packets at TC ingress already, so the kernel's `rp_filter` never gets to see them, and packets with forged LAN sources could be forwarded into the LAN. A route lookup asks "a packet came in through this interface, how would one get to its source": the loose mode drops when there is no usable route (blackhole, unreachable, prohibit, or the source is an address of this machine); the strict mode also requires that the route leaves through the receiving interface. Cases without an answer, such as an interface with forwarding off or a lightweight tunnel route, pass. The strict mode does not fit several uplinks, asymmetric routes, and VLAN or PPPoE frames (their route is on a subinterface and not on the physical port), about which `check` warns.
- Trusted sources are exempt from blocklists and baseline checks; replies are exempt from the checks for bogons and reverse paths. PTB and neighbour discovery always pass, so that denying by default does not break IPv6 and path MTU discovery.

### 11.4 Budget of the verifier and instructions

None of the three entries is in the core's chain of tail calls, and there are no bpf-to-bpf calls (before 6.0 ARM64 cannot mix them with tail calls); everything is inlined. The parameters of route lookups and log events do not fit on the stack and are in a per-CPU scratch map. The decisions of the new stages are all scalars, and no pointer is kept from one stage to the next (the same problem as "pointers chosen by a condition" in 4.9).

clang 14 / 18 / 21 × 6.12 / 5.10.0-32 / 5.15.0-25, all 27 combinations pass:

| Program | Static instructions | Processed by the verifier |
|---|---|---|
| `xdp_firewall` | 2843–2951 | 94–123 thousand |
| `tc_firewall` | 3611–3804 | 125–195 thousand (the highest on 5.15.0-25 / clang 14) |
| `tc_firewall_egress` | 760–772 | 9 thousand |

1.0 had 23–38 thousand for xdp and 40–60 thousand for tc. The limit is 1 million, and the 16-bit jumps of 6.x allow about 27k static instructions, so there is plenty of room.

### 11.5 Tests

- Unit tests of the control plane (node, 48 tests): the compiler (ICMP types, protocol numbers, the policy for all traffic, conflicts, source sets, writing into sets, warnings, the byte layout of `fw_pext`/`fw_gcfg`/`fw_sets`, stable set IDs, decoding events); the control script (sets are written with an apply and old elements deleted after the switch, `set_add`/`set_list`/`set_del`/`set_flush`, recovery from KV after a cold restart, cleaning up expired elements, the binding field of connection tracking and the rollback when egress is not attached, baseline flags and bogons, global counters, the name of the set for drops by a blocklist, refusing connection tracking on an older host).
- BPF program tests (`BPF_PROG_TEST_RUN`, for both entries xdp and tc, with the objects of clang 14/18/21 all passing): `TestFirewallProgramProtocolsAndCatchAll`, `TestFirewallProgramBaseline`, `TestFirewallProgramSets` (blocklists, the exemption of trusted sources, expired elements, the order of source sets, honeypot writes with an IPv6 /64, no write for a SYN-ACK), `TestFirewallProgramNewOnly`, `TestFirewallProgramConnectionTracking` (the egress program records, connections opened from outside are not recorded, nor UDP ports covered by a policy, ICMP echo, ICMP errors pass by the quoted connection, IPv6, blocklists win, the timeouts of 1 day for TCP and 120 seconds after closing, no records with tracking off), `TestFirewallExtMapKeysMatchCompiler`.
- The host: `TestKernelXDPPluginTCEgress*` (tcx and cls_bpf: attached at the very beginning of egress, outbound packets pass it, removed with the binding `tc_egress: false`, attached with native XDP too, handed over in place in a hot restart), and unit tests of the checks of the `tc_egress` field, the rule of being in the same object, the required feature and the binding options.
- The system test `TestFirewallSystemConnectionTracking` (a real daemon): the policy for all traffic drops by default, a port forward on tcp 8101 is open, and connection tracking is on; outbound IPv4/IPv6 of the machine, outbound of the LAN through egress NAT, and pings from the machine and the LAN to the outside all work, while connections from outside to ports of the machine and pings to it do not, and the port forward is reachable; with tracking off the same rules make all outbound traffic fail, and turning it on brings it back; a connection held during a hot restart goes on afterwards; after `set_add` puts the peer into a blocklist it cannot connect, and after `set_del` it can; access from outside with a forged source in the LAN's network is dropped by the strict reverse path check. The earlier integration and system tests (the allowlist for port forwards, the flow cache not affected, changing the XDP engine, disabling and removing, broken objects fail-open) still pass.
- Playwright: in the real page how policies for all traffic and for ICMP are shown, the field for types instead of ports for a new ICMP policy, the list of elements of a set at run time and adding one at once, saving connection tracking, blocklists and the baseline in the settings; checks of contrast at desktop size and 375px in the light and the dark theme.

### 11.6 Performance

The test machine is that of section 8 (a KVM guest with 6.12 and 4 vCPUs, EPYC 7763). The cost per packet is measured with `BPF_PROG_TEST_RUN` (objects of clang 18, 2 million runs per group, median of 3, with the objects of 1.0.2 and 1.1.0 run in turn in the same period; on this machine two runs of the same object can differ by ±8 ns).

Paths that 1.0 had already (`BenchmarkFirewallProgram`):

| Case | 1.0.2 | 1.1.0 |
|---|---|---|
| Unprotected port | 64.9 | 73.1 (three runs 60.9 / 78.9 / 73.1; the same path is 62.7–68.7 in the benchmark of stages) |
| Not loaded | 60.9 | 63.9 |
| Trusted source | 236.6 | 242.9 |
| Allowing IPv4 / IPv6 | 349.0 / 313.0 | 361.0 / 324.8 |
| Dropping IPv4 / IPv6 | 388.9 / 361.0 | 400.9 / 366.4 |
| Policy with a SYN limit: established / SYN | 318.8 / 362.9 | 328.8 / 377.0 |

Protected ports take 5–14 ns more (about 3%: one array lookup each for the global settings and the extension of the policy, and a few decisions). Unprotected ports use the same fast path as in 1.0, and the difference is within the noise; without this fast path about 10 ns more were measured.

The new stages (`BenchmarkFirewallProgramStages`, on the same rule set, in ns per packet):

| Case | Cost |
|---|---|
| Unprotected port (baseline) | 65.2 |
| Unprotected port with connection tracking on (no lookup) | 65.0 |
| Replies of established connections under a policy for all traffic, IPv4 / IPv6 | 178.9 / 177.1 |
| Drop by the policy for all traffic: not found in the table / tracking off | 263.0 / 223.0 |
| Blocklist on (1001 prefixes), no match, IPv4 / IPv6 | 180.9 / 144.5 |
| Drop by a blocklist | 291.1 |
| Bogon check, no match / drop | 118.9 / 234.9 |
| Check for invalid TCP flags (a valid packet) | 76.9 |
| Reverse path loose / strict (passes) | 232.9 / 228.8 |
| ICMP policy allows / drops | 182.8 / 232.8 |
| Source sets (match in the 2nd set) | 302.5 |
| Egress program: tracking off / tracked connection / packet not tracked | 36.9 / 144.2 / 82.9 |

So a lookup in the connection table takes about 115 ns, and a reply under a policy for all traffic 179 ns, which is even cheaper than the stateless way of letting it through in 1.0 (by the source LPM, 349–361 ns). With a blocklist on, every inbound packet has one more LPM lookup (about 115 ns for IPv4), the bogon check takes about 54 ns and the reverse path check about 165 ns; all three are optional. The egress program takes about 107 ns per skb for tracked connections and about 46 ns for those not tracked (the answers of inbound connections, for example); bulk TCP has about 30 segments per skb, so it is a few ns per segment. Opening a connection has to insert into the LRU (about 100–200 ns more, once per connection).

**Compared with nftables** (`TestFirewallPluginEstablishedFlood`): the host first sends a UDP packet to the client's namespace, and the client then sends "replies" of this flow back as fast as it can to a UDP socket on the host that nobody reads. Three cases are compared: no filter; the firewall (native XDP, the policy for all traffic drops by default, with connection tracking); nftables (the input chain of an `inet` table: `ct state established,related accept` on this interface, the rest dropped). Two more groups send a flow that the host never opened, which both drop. Sending from one core, median of 3 runs, softirq cost per packet:

| Sending method | Case | pps reaching the host | pps delivered to the socket | Softirq ns per packet |
|---|---|---|---|---|
| XDP (frames as a network card receives them, without an skb) | No filter | 569k | 569k | 1631 |
| | Firewall with connection tracking, replies | 498k | 498k | 1866 |
| | nftables conntrack, replies | 462k | 462k | 2034 |
| | Firewall, a flow never opened (dropped) | 2.09M | 0 | 346 |
| | nftables, a flow never opened (dropped) | 468k | 0 | 1998 |
| AF_PACKET (an skb from the beginning) | No filter | 231k | 231k | 2099 |
| | Firewall with connection tracking, replies | 179k | 180k | 3290 |
| | nftables conntrack, replies | 206k | 206k | 2658 |
| | Firewall, a flow never opened (dropped) | 280k | 0 | 1416 |
| | nftables, a flow never opened (dropped) | 208k | 0 | 2611 |

Sent with XDP (as with a physical card), letting an established connection through costs about 235 ns more with the firewall and about 403 ns more with nftables; dropping a flow that was never opened takes the firewall 346 ns per packet, 1/5.8 of nftables (which has to allocate an skb and create a conntrack entry before it drops). Sent with AF_PACKET, the veth has to copy every skb into an XDP buffer before a native XDP program can run (section 8; it has nothing to do with the firewall, and physical cards do not have this step), so here the firewall's path for letting packets through is more expensive than nftables; its path for drops is still nearly half as cheap. Besides, nftables does not see in the input chain the traffic that Veer forwards at TC ingress (the SYN flood of section 8), so only the firewall's connection tracking can handle connections of egress NAT and port forwards.
