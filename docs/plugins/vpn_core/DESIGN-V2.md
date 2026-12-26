# VPN Plugin 2.0: Design and Phases

English | [简体中文](DESIGN-V2.zh-CN.md)

Status: the first phase is implemented as described here, the second is a design (not implemented). The plugin ID is still `vpn_core`, and the first phase was released as 0.15.0.

## 0. Goals and what changes

`vpn_core` is at present a "pure WAN adapter for VPN exits": it connects kernel WireGuard, Mihomo, sing-box or an external TUN as a WAN of WAN Core, which the user then chooses in egress NAT. This work makes it a complete VPN plugin, with abilities on a level with the common proxy GUIs (Zashboard / MetaCubeXD / Nikki / HomeProxy / v2rayN):

| Ability | What the common GUIs do | This plugin |
| --- | --- | --- |
| Steering for a transparent proxy | Nikki/HomeProxy: nftables + tproxy/redirect, by interface, MAC, IP | First phase: a TC pre_forward hook classifies and writes policy records, and Veer Core acts on abstract exit IDs (without netfilter and without changing policy routes) |
| Inbound listeners | All support SOCKS/HTTP/Mixed and server protocols | First phase: form + native configuration, for three proxy cores |
| The complete core configuration | All open up rules/dns/providers | First phase: opened up, with a few keys still managed by Veer |
| Control API | Zashboard/MetaCubeXD connect directly to external-controller | First phase: bound to loopback only, with the plugin as an authenticated proxy for the WebUI |
| WireGuard server | Panels like wg-easy | First phase: several peers, client configurations, QR codes |
| Xray | v2rayN | First phase: an xray driver (installing official releases, exits, inbounds) |
| Subscriptions, latency tests, choosing nodes, connections, logs, editing rules | All | Second phase (see section 4) |

**What was rejected before and what has changed.** On 2026-11-21 the user rejected adding Geo routing and advanced DNS to exits (reason: an exit is a TUN, and routing and DNS can be configured in a virtual machine), and the plugin therefore removed or refused Mihomo's `dns.listen`, listening ports and control ports and sing-box's `experimental` and `endpoints`, and kept only "the chosen node + direct". This time the user explicitly asked to open up the cores' dns / rules / providers / endpoints / route / rule_set and to offer inbounds and the control API, and this decision applies:

- Native configurations no longer have whole sections (dns, rules, listeners, endpoints, experimental) removed; only the reserved keys listed in section 2.3 are overridden.
- What the form mode (sharing links) generates does not change; in addition there is an "overlay" that can add rules, DNS and providers to the generated result.
- Geo routing itself still gets no form (that is for the rule editor of the second phase); users can write rule-set and rule-providers in the native configuration / the overlay themselves.
- An exit is still a TUN + WAN boundary, and the existing meaning of exits, repairs, health checks, proxy chains and chained exits do not change.

## 1. Present state (0.14.0)

- Resources: `profiles` (≤8, drafts of exits), `status`, `hook_bindings` (≤2: `tunnel-links`, `tunnel-direct-out`). Leases (`lease_<key>`) and the last apply (`applied_<key>`) are in KV, keys and core configurations in Secrets.
- Dataplane: the `tunnel_adapter` object translates in both directions between the tunnel interface and the pipeline end of the WAN boundary (a segmented veth or kfuncs direct), and packets without a mapping are dropped. Since `0.24.4` its map is declared in `state_maps` with `preserve`. Before that it was empty from the moment a hot restart loaded the object until the plugin had started again, and the exits stood still that long: with six plugins 3.4 seconds for an open TCP connection, now 34 milliseconds (`scripts/plugins-box/run.sh together`).
- An exit gets traffic only when the user chooses the `veerwgN` / `veervpnN` boundary in egress NAT.
- Proxy cores: sharing links generate a "node + direct" configuration, or native JSON (with listeners, controls, experimental and endpoints removed).
- Management of cores: downloading, checking, switching and rolling back official releases of Mihomo / sing-box (the host's binary store, raw / gzip / tar.gz).

## 2. First phase

### 2.1 Exit targets and steering in the kernel

#### 2.1.1 Every exit is declared as an exit target automatically

The plugin declares the resource `egress_target_plans` (a resource of the host with a fixed meaning, see "Exit targets" in PLUGIN.md). A record is written when the lease of an exit takes effect and deleted on a teardown:

```json
{"egress_id": 64001, "out_interface": "veervpn1", "out_source_ip": "10.78.1.1", "redirect_mode": "prepared_l2", "remark": "VPN hk"}
```

- `egress_id = 64000 + slot` (slot 1..8, unique over all drivers), with the key of the exit as the key of the record. This range of numbers (64000..64999) is reserved for vpn_core by the numbering convention in PLUGIN.md; `64999` is never declared and serves as the "blackhole" (see fail-closed).
- `out_interface` is the local end of the WAN boundary (`veerwgN` / `veervpnN`), and `out_source_ip` the WAN IPv4 of the exit (the tunnel address for WG, the internal /32 for proxies).
- While an exit is paused (the core restarts, the TUN is rebuilt, the exit in front is not ready) the record stays: the boundary is still there, and packets that enter it are dropped by `tunnel_adapter` because the mapping has been withdrawn; when the boundary disappears, the host marks the target as `down` and drops the packets. In neither case do they fall back to the default WAN.
- The previous way, "choose the VPN boundary in egress NAT", still works and is not migrated.

#### 2.1.2 Steering rules

A new resource `steering` with the single record `plan` (checked and applied as a whole, so that the set to evict can be computed at once):

```json
{
  "interfaces": ["br-lan"],
  "bypass": ["192.168.0.0/16", "10.0.0.0/8", "fd00::/8"],
  "bypass_sets": [{"file": "geoip-cn.srs"}, {"file": "GeoIP.dat", "value": "cn"}],
  "rules": [
    {"id": "r1", "match": "mac", "value": "aa:bb:cc:dd:ee:01", "action": "exit", "exit": "hk", "ipv6": "block", "enabled": true, "remark": "TV"},
    {"id": "r2", "match": "source", "value": "192.168.1.64/27", "action": "exit", "exit": "us", "ipv6": "block", "enabled": true},
    {"id": "r3", "match": "source", "value": "192.168.1.70", "action": "direct", "enabled": true},
    {"id": "r4", "match": "interface", "value": "br-guest", "action": "exit", "exit": "hk", "ipv6": "allow", "enabled": true}
  ]
}
```

- `match`: `interface` (a whole ingress interface), `mac` (the source MAC), `source` (a source IPv4/IPv6 address or CIDR). `action`: `exit` (to the exit given in `exit`) or `direct` (excluded, using the original egress NAT, for devices that should be left out).
- Priority: MAC > source address (longest prefix) > interface. Frames of a VLAN (a tag with an ID other than 0) are steered at the VLAN's own interface, not at the one below. A match with `direct` ends the search. Among interface rules, one for a bridge member port goes before the one for its bridge, whatever their order.
- `interfaces`: the ingress interfaces on which MAC / source address rules apply (usually the LAN bridge); the interfaces of interface rules are added automatically. A bridge with member ports is steered at the member ports: Veer Core expands the egress NAT of a bridge to its member ports, and IPv4 is translated and forwarded there and never reaches the bridge itself. The plugin expands the bridge with the host's list of links (`master_name`) and binds the hook to the member ports, with a copy of interface rules for the bridge and every member port without a rule of its own; the member ports, also one that a rule or `interfaces` names itself, have the MAC of the bridge in `steer_ports`, and the hook handles only frames to the router (the bridge's MAC), so frames that the bridge switches between two LAN devices are not steered, not counted, and their IPv6 is not dropped. The exception is a port named itself whose bridge has no address other than link-local ones, such as the one Proxmox VE puts before a guest with a firewall: the router is behind another port then, with another MAC, so the hook handles every frame there until the bridge gets an address, also when the plan names the bridge as well. A rule for such a bridge itself matches nothing: name the port of the guest. Changes of member ports cause `net.link` events, and the next sync binds again.
- `bypass`: a list of destination addresses to bypass; matching packets choose no exit (and use the original egress NAT). Packets to the router itself and to local networks keep their exit in Veer Core anyway.
- `bypass_sets` (`0.20.0`): rule-set files whose contents go into the bypass list as well, for example geoip cn, see 4.11. Without rule sets this field is not stored.
- `ipv6` has three modes:
  - `block` (default): IPv6 packets to global unicast (`2000::/3`) and to NAT64 (`64:ff9b::/32`, since `0.24.4`), which stands for the IPv4 Internet on some lines, that are not in `bypass` are dropped by the hook on their first packet (without a flow or cache record), to prevent leaks through the default WAN.
  - `route` (SDK contract 33, `dataplane.egress_targets.ipv6_route.v1`): native IPv6 is steered along with a TUN / dual-stack exit. For exits that support IPv6 (Mihomo / sing-box / Xray / TUN, and WireGuard with an IPv6 address) the plugin declares `"ipv6": {"mode": "route"}` in `egress_target_plans` and gives the TUN of a managed core an internal ULA address (`fdfe:dcba:9876:<slot>::1/126`); for global unicast IPv6 that matches `STEER_F_ROUTE_V6`, `tc_steer` calls `veer_policy_select_egress(egress_id, 0)` (with the blackhole `64999` of a missing exit it still returns `TC_ACT_SHOT` on the first packet to stay fail-closed), and Veer Core routes it into the TUN with the kernel routing table of the exit (which has `unreachable default`, fail-closed).
  - `allow`: neither blocked nor moved to another exit; IPv6 uses the main routes as usual.
  ND, link-local, ULA and IPv6 to the router itself are not affected (of its own global addresses those on the interface steered at, since `0.24.0`, see 4.15). For IPv6 packets rules are found by source MAC, IPv6 source prefix and ingress interface.
- The fields `group` / `next_group` of older versions are no longer assigned after the move to `flow_cache: "new_flows"` (ignored on input for compatibility, left out when saving), so that the TC flow cache is not blocked.
- Upper limits: 255 rules (one less than a source address map holds, because before Linux 6.13 a full LPM trie takes no change), 64 bypass prefixes, 16 direct rule sets, 8 ingress interfaces, 256 bridge member ports, 1,024 interfaces and member ports with an interface rule. A plan that leaves out ports which the plan in force does not is refused before it is saved (`steer_too_many_ports`).
- A bridge may outgrow the maps while its plan is in force. The hook then still runs on every port, MAC and source address rules apply everywhere, and the ports with the lowest index get the entries. A port without an entry in `steer_links` sends clients without a rule of their own to the default uplink; a port without one in `steer_ports` is steered, but blocked IPv6 is blocked there between LAN devices, too. The plugin logs this as an error, once until it changes, and `steering_get` lists the ports of the first kind.

Actions: `steering_get` (runtime_query, returns the plan, the interfaces that can be chosen, the state of every exit target and `flow_cache: "new_flows"`; `missing` are interfaces that do not exist, `missing_exits` exits that rules point to and that are not applied, `unsteered` interfaces and ports whose interface rule found no room in the maps), `steering_apply` (runtime_apply, checks and saves, writes the maps, evicts the affected flows), `steering_stats` (runtime_query, returns `flow_cache: "new_flows"` and the counters of both directions by exit target). In read-only mode the host refuses `steering_apply`.

#### 2.1.3 Dataplane: the `vpn_steer` object (3a, `flow_cache: "new_flows"`)

The eBPF object `vpn_steer.o` (separate from `tunnel_adapter` and independent of the kfuncs variants) keeps only one `pre_forward` program so that the TC flow cache stays on (see `docs/FLOW-CACHE-HOOKS.md`):

| Program | pipeline_attach | Purpose |
| --- | --- | --- |
| `tc_steer` | `steer`: forward / ingress / priority 150 / `policy: ["egress"]` / `flow_cache: "new_flows"` / `binding_required` | Classifies only the first packet of new connections (and uncached packets) at the LAN ingress and writes the exit target; drops IPv6 that would leak by the rules on the first packet (without a flow or cache record) |

Note: the former `tc_steer_reply` (`steer-reply`, `post_reply`) and `policy: ["accounting"]` have been removed, because the host does not allow a `new_flows` hook to declare `accounting`, and any hook on an interface that is not `new_flows` or is in the reply direction turns the TC flow cache of that interface off. On an upgrade the plugin deletes a leftover `hook_bindings/steer-reply` record of older versions.

Private maps (written by the plugin at once with `ebpf.mapTransaction`):

| map | Type | Key → value |
| --- | --- | --- |
| `steer_links` (`0.24.1`) | HASH 1024 | ifindex of an interface or bridge member port → choice |
| `steer_ifaces` | HASH 64 | The first entries of `steer_links` once more. Versions up to `0.24.0` know only this map, and the hook looks here for an interface that `steer_links` does not have |
| `steer_ports` | HASH 256 | ifindex of a bridge member port → MAC of the bridge |
| `steer_macs` | HASH 256 | MAC → choice |
| `steer_src_v4` / `steer_src_v6` | LPM_TRIE 256 | Source prefix → choice |
| `steer_bypass_v4` / `steer_bypass_v6` | LPM_TRIE 65536 / 32768 (both 64 before `0.20.0`) | Destination prefix → 1 (written in the list) or 2 (from a rule set) |
| `steer_proxy_v4` / `steer_proxy_v6` (`0.21.0`) | HASH 32768, allocated on demand | Address → time of expiry (CLOCK_MONOTONIC nanoseconds), written by dns_core, see 4.12 |
| `steer_own_v6` (`0.24.0`) | HASH 256 | A global IPv6 address of the router on a steered interface → 1, see 4.15 |
| `steer_config` | ARRAY 2 | 0: the generation last written by the control plane; 1: the fingerprint of the direct table |

All these maps are declared in `state_maps` with `preserve`: their contents stay when the object is loaded again and in a hot restart of the daemon, so tens of thousands of entries need not be rewritten, and there is no moment with an empty table. An update from `0.24.0` brings an empty `steer_links`, which the plugin can only fill once the object is loaded; until then `steer_ifaces` has the interface rules, so no client goes past its exit. After a step back to `0.24.0` the same holds for the first 64 interfaces and ports; that version has no room for more, and clients at the others that have no rule of their own use the default uplink until the plugin is updated again. `scripts/vpn-box/run.sh update` checks updates, step backs and restarts on a test machine with an earlier release.

`choice = {egress_id, reserved0, flags, reserved1}`, where `flags` has `DIRECT` (`0x1`), `BLOCK_V6` (`0x2`) and `ROUTE_V6` (`0x4`). When the exit a rule points to does not exist (deleted, not applied), `egress_id` is the blackhole `64999`: IPv4 is dropped by the Core because it finds no target, and IPv6 with `ROUTE_V6` gets `TC_ACT_SHOT` directly from `tc_steer`; neither falls back.

Cost: without enabled rules the binding record of `steer` is disabled, the hook is not attached, and the data path does not change at all. With rules, one tail call and a few map lookups (five for a client that no rule matches, eight at most) happen only for the **first packet of a new connection** (and the first packet after a rule change has triggered `dataplane.flows.evict`); established connections use the fast path of Veer Core's TC `flow_cache`, and LAN ports with VPN steering no longer give up the flow cache. When a LAN port is shared with `multiwan` (priority 110, `flow_cache: "new_flows"`), `vpn_steer` runs at priority 150 and overrides the exit of the given devices because the last write wins, and both together keep the TC `flow_cache` of this LAN port on.

#### 2.1.4 Taking effect, eviction and fail-closed

On `steering_apply` and when exits change:

1. The rules are compiled into map entries, compared with the present maps and written, at most 256 operations per transaction: new entries first, then the old ones are deleted, and the generation last. In a map that has no room for both and one more, the old ones are deleted first.
2. The affected clients are computed: rules that were added, deleted or have another exit / action / IPv6 policy. `dataplane.flows.evict` is called by the type of rule: MAC → `{client_mac}`, source address → `{client_ip}`, interface → `{in_ifindex}` (a bridge together with its member ports, because a flow records the member port it entered through; since `0.24.1` all of them in one call where the host takes a list, `dataplane.flow_evict.interfaces.v1`, because each call walks the whole flow table). When `bypass` changes, the clients of all enabled `exit` rules are evicted. The next packet creates a flow by the new policy.
   A change of `bypass_sets` is handled like one of `bypass`; an update of the contents of the same rule set evicts nothing: existing connections stay on their path, and new ones follow the new table.
   When a port joins or leaves a steered bridge, no choice has changed, and only the flows of that port are evicted (since `0.22.3`; before, those of all its siblings were too): that of a port that joined, because what entered there before the hook was attached took the default WAN, and that of one that left. The filter is always `{in_ifindex}` (since `0.24.0`): the name of a port may be gone by the time its flows are evicted. For MAC and source address rules the filter also names the client. The plugin's KV record `steer_state` therefore keeps the choices (`selectors`) and the interfaces they apply at (`places`, number → ifindex; up to `0.24.0` name → ifindex) apart. `scripts/vpn-box/ports.py` checks this on a test machine with open connections.
   When entries that were written earlier are missing, their clients are evicted as well, because meanwhile they went past the exit. This happens after a cold start, which empties the maps. The plugin therefore brings the steering up to date before it restores or repairs the exits when it takes over or finds the maps empty: clients of an exit that is not up yet are dropped until it is. Maps that are intact, as after a hot restart, are only read: nothing is written and nothing evicted.
3. When an exit is deleted or rebuilt (the contents of its target change), the host clears the flows of this target; while an exit is paused, its flows stay but their packets are dropped, and they go on after it recovers.

Fail-closed in summary: no such exit → blackhole; exit paused → the adapter drops; boundary gone → the target is `down` and drops; public IPv6 of devices sent to an exit → dropped by the hook. A known limit: packets that match no egress NAT at all are not handled by the Core but left to the kernel, and choosing an exit has no effect on them (by the host's ABI the exit changes only when an egress NAT matches); a device needs an egress NAT to reach the Internet anyway. When the plugin is disabled, its hook is detached and traffic goes back to the default WAN (which is the purpose of disabling). The router's own DNS (a device that uses the router as its DNS) is still resolved through the router's own uplink, unless dns_core follows the exits (4.15).

#### 2.1.5 Statistics

- By exit: `bytes_in / bytes_out / active_flows` of every target in `dataplane.egressTargets.list()` (kept by Veer Core directly under the rule ID `0xFFFF0000 | egress_id`, compatible with the TC `flow_cache`).
- The former accounting per packet by rule (`dataplane.accounting.read` + `steer-reply`) was given up because of the constraints of `flow_cache: "new_flows"`; `steering_stats` returns `flow_cache: "new_flows"`, `rules: []` and `targets`.
- Needs the permission `dataplane.flow_evict` (`dataplane.egressTargets.list` accepts `dataplane.flow_evict`, and `dataplane.accounting_read` is no longer needed).

#### 2.1.6 WebUI

The new "Steering" tab: choosing the ingress interfaces, the table of rules (type / value / action / exit / IPv6 / note / enabled / forward / reply / rate), the bypass list, direct rule sets (4.11), save and apply. The exit card shows the state of its exit target (`running` / `down` with the reason) and its traffic. In read-only mode the save button is locked.

### 2.2 Roles: exit, service, WireGuard server

A profile has the new field `role`:

| role | Drivers | Meaning |
| --- | --- | --- |
| `exit` (default, old configurations do not change) | All | The existing TUN/WG exit; a proxy core can have inbound listeners at the same time |
| `service` | mihomo / sing_box / xray | Only runs the core with inbound listeners, without a TUN, WAN boundary, slot or exit target; outbounds follow the core's configuration (with an optional uplink) |
| `server` | wireguard | A WireGuard server: several peers, client configurations and QR codes |

`service` and `server` take no slot; the upper limit of profiles goes from 8 to 16 (exits still at most 8, limited by the slots). The host allows at most 8 managed processes per plugin (32 in total), and proxy exits and services take one each (process ID `vpn_<key>`), so at most 8 proxy cores run at the same time; WireGuard exits and servers take no process.

### 2.3 Inbounds and the complete core configuration

#### 2.3.1 Storage

The core configuration is still stored encrypted in the Secret `core_<key>`. The format of the sharing link mode is extended to:

```json
{"veer_proxy": 1, "driver": "sing_box", "links": "...", "selected": 0, "via": [1], "options": {...},
 "inbounds": [ ... ], "overlay": {"format": "json", "text": "..."}}
```

`inbounds` and `overlay` can be left out, and old records are read as before. In native mode the Secret is the native configuration itself (JSON; for Mihomo also YAML), with its listeners, dns, rules and so on kept as they are.

#### 2.3.2 The inbound form (a description independent of the core)

```json
{"tag": "lan-mixed", "type": "mixed", "listen": "192.168.1.1", "port": 7890,
 "users": [{"name": "u1", "password": "..."}], "udp": true}
{"tag": "vless-in", "type": "vless", "listen": "::", "port": 443,
 "users": [{"name": "phone", "uuid": "...", "flow": "xtls-rprx-vision"}],
 "tls": {"mode": "reality", "server_name": "www.example.com", "handshake": "www.example.com:443",
         "private_key": "...", "short_ids": ["0123abcd"]}}
```

Types: `socks`, `http`, `mixed`, `shadowsocks`, `vmess`, `vless`, `trojan`, `anytls`, `hysteria2`, `tuic`, `wireguard`. They are checked against what the core supports (xray, for example, has no hysteria2/tuic/anytls inbounds; a wireguard inbound becomes wireguard in `listeners` for Mihomo and wireguard in `endpoints` for sing-box). TLS: `none` / `tls` (certificate and private key as PEM) / `reality`. The generator `inbounds.rs` has a part for each of the three cores (Mihomo `listeners`, sing-box `inbounds`/`endpoints`, xray `inbounds`), and inbounds by default use the chosen node (role exit) or direct (role service without a node).

Security rules:

- socks / http / mixed without authentication can listen only on loopback and private (RFC1918 / ULA / link-local) addresses, so that no open proxy appears on the WAN;
- ports 1..65535, unique within a profile; the same port on the same address in another profile is refused;
- the port of the Veer panel is taken by the host, and a core that fails to start is shown as `core_exited`;
- when listening on 0.0.0.0 / ::, the page says that the firewall has to allow or restrict it.

#### 2.3.3 Overlay and native configuration

- Overlay (sharing link mode): JSON, merged deeply by object into the generated result; for array keys (rules, rule_set, listeners, proxies …) the elements of the overlay are put before the generated ones, so that the user's rules come before the generated direct rules and `MATCH`.
- Native configuration: JSON for sing-box / xray; JSON or YAML for Mihomo. YAML is handled in blocks by top-level key: the blocks of reserved keys are removed and Veer's overriding block is added (JSON flow style is YAML too), and everything else (comments, anchors, merge keys) is given to Mihomo as it is.
- Checks: the structure is checked in the plugin; the action `core_check` runs the configuration check of the installed core itself (`mihomo -t`, `sing-box check`, `xray run -test`) and returns the first line with an error (anything that looks like a key is replaced by `[redacted]`). `core_check` is a runtime_query: the host's HTTP action interface returns results only for query actions, it changes nothing, and it works in read-only mode as well.

Reserved keys (overridden by Veer in the form as well as in native mode):

| Core | Overridden | Refused |
| --- | --- | --- |
| Mihomo | `tun` (generated by Veer for the role exit, disabled for the role service), `interface-name` (role exit), `external-controller*`, `secret`, `external-ui*`, `external-doh-server` | — |
| sing-box | Inbounds of the type `tun` are replaced by Veer's, `route.auto_detect_interface` / `default_interface` (role exit), `experimental.clash_api`; `external_ui*` is removed | `auto_route` / `auto_redirect`, endpoints with `system: true` (which would create interfaces on the host) |
| xray | Inbounds with the protocol `tun` are replaced by Veer's (their `sniffing` moves to Veer's TUN), `sockopt.interface` of outbounds (role exit, except those with `dialerProxy`); the `api` section and its dokodemo-door inbound are removed | `tun` inbounds in the role service |

#### 2.3.4 The control API of the cores

- Mihomo: `external-controller: 127.0.0.1:<port>`, `secret: <random>`; sing-box: `experimental.clash_api {external_controller: "127.0.0.1:<port>", secret}`. The port is assigned from 39090..39121 (32 ports) and recorded in the lease; the secret is random for every apply (`crypto.randomBytes`), stored in the Secret `ctl_<key>`, and appears in no resource or state.
- xray's API is gRPC and is not opened in the first phase: the `api` section of a configuration is removed, and xray profiles have no control panel (connected in the second phase).
- The plugin's `net_access` gets `{"interfaces": ["lo"], "operations": ["http"], "remote_cidrs": ["127.0.0.1/32"], "remote_ports": [39090..39121]}`.
- Recoveries (a restart, a repair) use the port of the lease and the stored effective configuration and secret; an explicit apply takes a new secret on the same port. Inbound listeners cannot use ports in 39090..39121, nor since `0.23.0` in 39122..39129 (4.14).
- The actions `core_api` (runtime_query, only GET) and `core_api_call` (runtime_apply, `read_only: "plugin"`) forward `{key, method, path, query, body}` by an allowlist: `/version`, `/configs` (GET), `/proxies`, `/proxies/<name>` (GET/PUT), `/proxies/<name>/delay`, `/group/<name>/delay`, `/providers/proxies[/<name>[/healthcheck]]`, `/rules`, `/connections` (GET/DELETE), `/connections/<id>` (DELETE). In read-only mode only GET and latency tests are allowed (a test does not change the configuration), and switching nodes and closing connections are refused by the plugin. Responses are cut to 60 KiB. The host does not return results of runtime_apply actions, so `core_api_call` turns an HTTP status ≥ 400 of the core into an error (`core_api_failed` with the core's `message`), which the page shows; GET uses `core_api`, with the status code in the result as usual. For the same reason the page reads the record, `steering_get` or `core_form` again after `wg_peer_add`, `steering_apply` and `set_core_config` and does not rely on the result of the action.
- The panel only ever talks to vpn_core, the control port is not reachable from outside, and the WebUI never gets the secret.

#### 2.3.5 WireGuard server

The profile (`driver: "wireguard", role: "server"`): `listen_port` (required), `addresses` (tunnel addresses of the server, such as `10.66.0.1/24`), `peers[]` (`name`, `public_key`, `allowed_ips` (the client's /32, /128), `preshared_key_secret`, `keepalive`), `endpoint_host` (the public address or name that clients connect to), `client_dns`, `client_allowed_ips` (default `0.0.0.0/0, ::/0`), `masquerade` (source address translation when clients reach the Internet through this machine).

- The interface is `vwg<key>`, marked as owned by its alias; it is an ordinary layer 3 interface without WAN Core, without `tunnel_adapter` and without a slot.
- `wg_peer_add` (runtime_apply): the plugin generates the client's key with `wg genkey`, stores the private key in the Secret `wgc_<key>_<n>` and assigns the next free tunnel address; it is also possible to give only the public key of the client (no private key is stored). `wg_peer_remove`, `wg_peer_config` (runtime_query, returns the text of the client configuration with the private key, which like the "core logs" is an explicit read of credentials), `wg_peer_forget_key` (deletes the stored private key).
- QR codes are generated on the page by `ui/qr.js` (plain JS, byte mode, error correction M), without the network.
- `masquerade`: the plugin keeps an nftables table of its own, `inet veer_vpn_<key>` (a comment on the table marks the owner), with only one postrouting masquerade for the tunnel network when the output interface is not this tunnel; on a teardown it is deleted after the comment has been verified.
- The host's firewall has to allow the UDP port it listens on; the page says so.

### 2.4 The xray driver

- Installation: official releases of `XTLS/Xray-core`, the asset `Xray-linux-{64|32|arm64-v8a|arm32-v5|mips32|mips32le|mips64|mips64le|riscv64|loong64}.zip`, taking `xray` from the package (on 32-bit MIPS `xray_softfloat`, as soft float is chosen for the other two cores too), `check_args ["version"]`. zip64, encryption and links are not supported in zips, and members are checked by the size and CRC-32 of the central directory. geoip.dat / geosite.dat of the package are not installed: to use `geoip:` / `geosite:` rules in a native configuration, provide the data files yourself. The host's binary store gets the format `zip` (it extracts only the one regular file given by `archive_path`, deflate / stored) with the feature `control.process_binaries.zip.v1`; on older hosts installing xray returns `[core_format_unsupported]`.
- Starting: `xray run -format json -c {config.json}`. Xray reads only configuration files with a known extension (even with `-format`), and the `config` the host wrote before has none; the host gets the new placeholder `{config.json}` (`control.process.config_json.v1`, contract 23), which names the private configuration file `config.json`. On hosts without this feature Xray exits report `core_format_unsupported`.
- Exit: the TUN inbound of xray from v26 on, `{"protocol":"tun","settings":{"name":"vtun<key>","mtu":1420,"gateway":["198.18.<slot>.1/30"],"autoOutboundsInterface":"<uplink>"}}`, without `autoSystemRoutingTable` (the host's routes are not changed). There is no GSO, and the boundary uses the segmented path.
- Sharing links: vless / vmess / trojan / shadowsocks become xray outbounds (`vnext`/`servers`, `streamSettings`: tcp / ws / grpc, tls / reality); proxy chains use `sockopt.dialerProxy`; in the role exit every outbound gets `sockopt.interface`. hysteria2 / anytls links, the HTTP/2 transport (removed from xray; XHTTP instead needs a native configuration) and aes-192-gcm are errors on import, with the same message from the implementations in the page and in the plugin.
- Direct networks / domains and taking over DNS generate xray's `routing.rules` and `dns` with the same meaning as for the other two cores: xray's own resolver (tag `veer-dns`) asks the bootstrap DNS directly, with DNS taken over it asks the remote DNS through the node, and the clients' traffic to port 53 goes to the `dns` outbound; direct domains need sniffing, so the generated configuration has a placeholder TUN inbound `veer-vpn` with only `sniffing`, which the driver moves to the TUN that Veer creates.
- Inbounds: socks / http / mixed (Xray's mixed is its socks inbound, which also answers HTTP proxy requests) / shadowsocks / vmess / vless (with reality) / trojan / wireguard. For connections from server inbounds such as VLESS / VMess / Trojan / Shadowsocks / WireGuard the freedom outbound of Xray blocks private and reserved addresses by default (Xray's own security policy, see its `finalRules` / `firewall`); TUN, socks and http inbounds are not affected. The plugin does not relax this default: to reach the LAN at home through a server inbound of Xray, write a rule that allows it for the direct outbound in the native configuration.
- Control API: see 2.3.4.

### 2.5 Manifest, permissions, compatibility

- `compatibility.features` gets `dataplane.policy.v1`, `dataplane.egress_targets.v1`, `dataplane.flow_evict.v1` (and loses `dataplane.accounting.v1` after the move to `flow_cache: "new_flows"`); `control.process_binaries.zip.v1` is not listed as required (decided at run time).
- `permissions` gets `dataplane.flow_evict` and `crypto` (the key of the control API is generated with `crypto.randomBytes`); after the move to `new_flows`, `dataplane.accounting_read` is no longer needed; `net_access` gets the loopback control ports. A unit test checks that every host method called in the source is covered by the permissions of the manifest (FakeHost does not check permissions).
- Resources: the upper limit of `hook_bindings` goes from 2 to 4, of `profiles` from 8 to 16, and `steering` and `egress_target_plans` are new.
- The `profiles` schema gets `role`, `controller`, `endpoint_host`, `client_dns`, `client_allowed_ips`, `masquerade`, `name` of a peer, and the driver `xray`.
- Upgrade: the leases of 0.14.0 are read as before; the first reconcile writes the exit target records of applied exits without rebuilding them.

### 2.6 Tests

| Layer | Contents |
| --- | --- |
| Rust unit tests / FakeHost | Checking and compiling rules, map entries, the set to evict, assigning groups, exit target records that follow apply / teardown / delete; generating inbounds (three cores × all types), merging overlays, overriding reserved keys, blocks of Mihomo YAML; the allowlist of the control API and read-only mode; adding and removing peers of a WG server, the configuration text, the nft table; install requests and configurations for xray; extracting zips in the host |
| node (`npm test`) | share.js gives the same results as Rust (with xray), comparison of the qr.js encoding, the page model of the steering rules |
| Playwright | The VPN page: adding and removing rules on the steering tab, read-only locking, peers and QR codes of a WG server, the inbound form |
| Root netns on the test machine | Steering (MAC / source / interface → exit, direct to exclude, bypass), evict after a rule change, fail-closed after deleting an exit / stopping a core (a capture without leaks), IPv6 block, accounting in both directions, Mihomo / sing-box inbounds work, xray exits and inbounds, connectivity of clients of a WG server |

## 3. Division of the implementation (first phase)

| Step | Contents |
| --- | --- |
| 1a | `vpn_steer.bpf.c`, the manifest, exit target records, the steering resource and actions, compiling maps, eviction, statistics |
| 1b | The steering tab and the target state on exit cards |
| 1c | Roles, generating inbounds, opening up overlay / native configurations with the reserved keys, `core_check` |
| 1d | Assigning the control API and the proxy actions |
| 1e | The WireGuard server, `qr.js` |
| 1f | The zip format in the host, the xray driver |
| 1g | Tests, verification on the test machine, documents (README, the numbering convention in PLUGIN.md) |

## 4. Second phase (design, and the state of the implementation in `0.16.0`)

### 4.1 Subscriptions and managing nodes (the core of it is in `0.16.0`)

- **Implemented**:
  - The resource `subscriptions`: `{name, user_agent, interval_hours, interface?, via_exit?, filter{include, exclude, types}}`; the original subscription URL (which may contain credentials) and the parsed node credentials are all stored in encrypted Secrets of the host (`sub_url_<key>`, `sub_nodes_<key>`), and the public resource has only redacted summaries of the nodes and the mark `has_url`.
  - Downloads use the host's `net.http.request`, directly through a physical uplink or through the boundary of an applied exit (`via_exit` binds `plan.local` and the source IP of the exit); Base64 / lists of sharing links / Clash YAML `proxies:` (flow and block style) / sing-box JSON `outbounds` are parsed, with node IDs generated from the contents that stay stable over renames, and marks for the compatible drivers (`mihomo` / `sing_box` / `xray`).
  - `upload` / `download` / `total` / `expire` are parsed from the response header `subscription-userinfo`, and the subscription page shows a progress bar and the expiry time.
  - Periodic updates use the one-shot timer `vpn_sub`; on a failure the last version of the nodes is kept and it is retried with an exponential backoff (from 1 minute, at most 1 hour), and URLs are redacted in error messages. The time of the next try is stored before a refresh begins, so that one that ends the worker, or whose result cannot be stored, waits like a failed one (after two that ended the worker the page shows it as failed). Of one answer at most 4,096 links are looked at and 128 nodes with 256 KiB of links are kept; JSON whose values would take more than about 128 MiB of memory is refused.
  - The actions `sub_list` / `sub_save` / `sub_refresh` / `sub_delete` / `sub_apply_to_profile` (which fully follow `read_only` mode); after a successful `sub_refresh` the managed profiles that use the subscription are synchronized automatically, and affected exits/services that are running are applied again.
  - `sub_list` has no lists of nodes, only `node_count`: 32 subscriptions with 128 nodes each would exceed the host's limit of 64 KiB for query results, and reading the whole list would fail. When "Nodes" is clicked on the page, it is read once more with `{"nodes": <key of the subscription>}`, only this subscription has its first 50 nodes, and the page says that it shows the first N of M nodes. The record itself keeps no more than these, and fewer when long names would take it past the 32 KiB of `max_record_bytes`; the links of all nodes are in `sub_nodes_<key>`.
- **Adaptation to SDK contract v29 and its limits**:
  - Now decided at run time by `control.http_large_response.v1` (v29): the full 8 MiB of `max_response_bytes` with an explicit `"response_body": "text"` (older hosts fall back to 4 MiB + `"text"`), which removes the former limit of 1 MiB in the plugin.
  - Updates of the nodes take effect by applying the affected profiles again at present and do not use the hot reload of Mihomo's control API, `PUT /configs?force=true` (so as not to break the allowlist of `core_api`; sing-box has no API for a hot reload either).

### 4.2 Strategy groups and latency tests in batches (in `0.16.0` for Mihomo / sing-box)

- **Implemented**:
  - `coreconf::normalize_groups` and `generate_with_groups` generate complete strategy groups for Mihomo (`select` / `url-test` / `fallback` / `load-balance`) and sing-box (`selector` / `urltest`); Xray returns `groups_unsupported_driver` and allows importing only compatible nodes.
  - The control API panel is now a view of cards by group: an adjustable test timeout, testing a whole group with `/group/<name>/delay` (falling back to testing node by node with 8 at a time when it fails), latency chips with colours, and switching the node with one click (locked in read-only mode).
- **Compared with `docs/PLUGIN-P2-EVAL.md` (Xray's API)**:
  - The host explicitly does not add `net.grpc` (for the evaluation see `docs/PLUGIN-P2-EVAL.md` §3); when dynamic statistics or occasional management of Xray are needed later, the plugin can call the `xray api` subcommands with `process.exec`, or poll Xray's own HTTP `metrics` endpoint with `net.http.request`.

### 4.3 Connections, rules, logs (adapted to contracts v30/v31)

- **Implemented**:
  - Active connections: `GET /connections` is polled every 2 seconds while the page is visible (following `document.visibilityState`), with the domain/IP, the matched rule (`rule` / `rulePayload`), the outbound chain, live up and down rates computed from differences, and filtering by keyword; outside read-only mode one or all connections can be closed.
  - Viewing rules, and a visual way to add rules to the overlay: the control API panel has a viewer of `/rules` with a filter; the overlay section of the form has a rule builder (`DOMAIN-SUFFIX` / `DOMAIN` / `DOMAIN-KEYWORD` / `IP-CIDR` / `RULE-SET`) that generates the overlay JSON in the format of the present core (Mihomo `rules` / sing-box `route.rules` / Xray `routing.rules`).
  - **v30, persistent work directories (`control.process.work_dir.v1`)**: when the host supports them at run time, `start_core` gives a managed core `work_dir: true` and rewrites its arguments (Mihomo `-d {work_dir}`, sing-box `-D {work_dir}`, for Xray the work directory moves to the persistent one), so that `rule-providers` of Mihomo and `rule_set` / `cache_file` of sing-box survive restarts and hot restarts; when `delete_profile` deletes a managed configuration, `process.clearWorkDir` is called automatically to free the quota of the directory.
  - **v31, incremental log cursors (`control.process.logs_cursor.v1`)**: `core_logs` accepts an optional `since`, passes it on to `process.logs(id, {since})` and returns the new part of `stdout`/`stderr`, the new cursor `next` and the mark `reset`; the log viewer of the WebUI appends new parts in place (starting over on a `reset`), and the filter box keeps its focus.
- **Compared with `docs/PLUGIN-P2-EVAL.md` (DNS follows the exit)**:
  - DNS traffic directly to port 53 in the Internet already uses the proxy exit with `veer_policy_select_egress` and is taken over by the core's `dns-hijack`; for queries to port 53 of the router itself the host's evaluation decided against a DNAT in TC to the local machine (see `docs/PLUGIN-P2-EVAL.md` §1), and `dns_core` does it on the plugin side instead: it matches by client and reads the assignments of `vpn_core` (4.15).

### 4.4 Rule sets, local cores and large lists (`0.17.0`, SDK contract 35)

- **File areas**: `plugin.json` declares two areas in `control.files`: `cores` (256 MiB × 4, `list/put/delete` for the page) and `rulesets` (128 MiB × 128, `list/get/put/delete`), both with `file_verify` (`runtime_query`) as their `verify_action`. The host takes care of streaming to disk, SHA-256, atomic replacement and quotas; `file_verify` (`src/files.rs`) judges the contents by name and magic numbers: cores are ELF / gzip / zip, and rule sets are checked by extension for the zstd header, the `SRS` header, UTF-8 text, a JSON object, the first protobuf byte of `.dat` and the MaxMind metadata marker; geodata is accepted only with its canonical file names. Before a rule set is deleted, the stored configurations of all exits are scanned, and it is refused while one refers to it (`ruleset_in_use`).
- **Local cores**: `core_import({driver, name, version?, member?})` calls `process.binaryInstall({file: "cores/<name>", ...})`; the host unpacks it and verifies the architecture and the version command, and afterwards the plugin always deletes the uploaded file. The default version is `local-<first 12 digits of the sha256>`.
- **Downloads through an exit**: `via_exit` of `core_install` takes the local interface and the source address of this exit (with the same `exit_route` as fetching subscriptions) and gives them to `process.binaryInstall` as `interface` / `source_ip`; `http` in `net_access` covers the local interfaces of exits, `veervpn*` / `veerwg*`, the usual WAN uplinks (`eth*`, `en*`, `wan*`, `ppp*`, `pppoe*`, `vlan*`, `bond*`, `team*`, `br*`, `vmbr*`, `wl*`, `wwan*`, `usb*`) and `veerwan*` / `veerlocal*` of wan_core (with segmented access such as PPPoE, the machine's own traffic uses `veerlocal0`); `lo` is allowed only for the ports of the core control API, and `*` is not used.
- **Rule-set routing**: `rule_sets` of `set_core_config` is `[{file, target, value?, behavior?}]` with at most 64 rows, stored in the core configuration; `PROXY` stands for where the final rule goes. In the generated configuration they come after the direct rules and before the final one: Mihomo gets `rule-providers` (`type: file`, `path: ./veer-rulesets/<file>`) and `RULE-SET` / `GEOSITE` / `GEOIP` / `IP-ASN` rules, and `GeoIP.dat` turns on `geodata-mode`; sing-box gets `route.rule_set` (`type: local`) and rules with the actions `route` / `reject`. Sniffing is added automatically when it is missing.
- **Delivery**: with a persistent work directory, `start_core` scans the generated configuration and gives the host the `veer-rulesets/<name>` it refers to and the geodata that Mihomo uses as `files` of `process.start`, to be copied into the work directory (≤ 32); a reference to a file that was not uploaded gives `ruleset_missing`.
- **Control API**: `src/api_page.rs` cuts the complete answer of the core down to one page (≤ 56 KiB): connections and rules are filtered, sorted and paged with the totals kept, proxies lose their latency history, and long fields are cut; failures are `core_api_unreachable` / `core_api_timeout` / `core_api_too_large` / `core_api_failed`. These are all business errors returned by the handler itself, and the host does not count them for the circuit breaker.
- **How the list of connections is shown (`0.17.2`)**: the list is a table (`role=table`, with the headers "Destination / Source, chain and rule / Traffic and rate / Action"). The whole table shares its column widths (the list is a grid, and every row a subgrid of it), so whichever row has the longer traffic text, the whole column gets wider and the left edges of all rows line up; source, chain and rule wrap inside their own column without squeezing the others. The traffic column has two lines (total, rate) in tabular figures (`tabular-nums`). Rates are computed by the real time between two refreshes, so they are fractions: below 1 KiB/s they are rounded to bytes, above they keep one decimal; latencies are rounded as well. At phone width every row is stacked and the headers are hidden. The list of strategy groups and the list of WireGuard clients use shared columns in the same way. Test: Playwright "VPN connection list rounds rates and lines up its columns across rows".
- **Tests**: `src/tests.rs` (rule sets into the configuration and the work directory, references in native configurations, checks and protection of files in use, deleting the upload after an import, downloads through an exit), `test-model.test.js` (recognizing files, file names, snippets), Playwright "VPN rule sets and local cores go through the plugin file areas" and "VPN control API refreshes connections in place…".

### 4.5 Cards show the node a strategy group really uses (`0.17.1`, compatible with hot upgrades since `0.17.2`)

- For an import from sharing links with strategy groups (such as Proxy / Auto, generated when a subscription is applied with `select_auto`), `applied_<key>` records on an apply, besides `node` (`nodes[selected]`, the 0th after applying a subscription), the primary strategy group `group`: the first of `groups`, where the final rule of the generated configuration goes (`MATCH` of Mihomo, `route.final` of sing-box). Imports without strategy groups (a single node, Xray) record `group: ""` (since `0.17.2`), native configurations record nothing, and neither behaves differently.
- Compatible with hot upgrades (`0.17.2`): an `applied_<key>` written before `0.17.1` has no `group` field. When `inspect` meets such a record (with a `node` and the core Mihomo / sing-box / Xray), it reads the stored configuration from `config_secret` of the running plan, finds the primary strategy group with `coreconf::primary_group` and then reads the control API as usual. After a hot upgrade the card therefore shows the live node without applying again; the next apply writes `group`, and the configuration is not read afterwards. When the stored configuration was changed after the last apply, the core does not have this group, the control API returns 404, and the card falls back to the `node` of the apply. Names of strategy groups can be Chinese and emoji, and percent-encoded the control API URL often exceeds 64 bytes, so the host has to check it by the limit of URLs (4096 bytes; hosts since v0.7.0).
- When the exit is applied and the core has its control API on, `inspect` reads `GET /proxies/<name>` level by level from the primary strategy group (≤ 1 MiB and a 2 s timeout per level, at most 8 levels) and follows `now` to the final node: `{name, type, group, path, live: true}`, where `path` are the groups on the way (such as `["Proxy","Auto"]`) and `type` becomes the page's name of the protocol (`Shadowsocks` → `ss`). `load-balance` has no single choice, so it stops at that group; when groups form a cycle, it stops at the one that leads back. When the core is unreachable, times out or returns anything but 200, it falls back to the `node` of the apply.
- The `inspect` of the page every 15 seconds updates the "Node" on cards and in the details in place (`node · protocol · strategy group Proxy → Auto`); after the node is switched successfully in the control API panel it is read again at once without waiting for the next round.
- Tests: `inspect_names_the_node_the_strategy_groups_chose`, `inspect_keeps_the_applied_node_without_strategy_groups`, `inspect_resolves_the_group_of_a_record_from_before_0_17_1` (`src/tests.rs`), `nodeLabel` in `test-model.test.js`, the VPN page cases of `dashboard.spec.js` (the card shows where PROXY → AUTO ends and updates at once after switching).

### 4.6 The Cores page and remote updates of rule sets (`0.18.0`)

- **The Cores page**: the cards for Mihomo / sing-box / Xray on the left show directly the state (installed / installing / install failed / not installed) and the present default version; opening the tab reads `core_status` of the three cores in parallel, and as long as none was chosen by hand, the first installed core gets the focus. On the right are, in order, the summary (name, state, default version, previous version, progress), the section "Installed versions" (a dropdown with "Set as default / Roll back to previous version / Delete version"; the whole section is hidden without any version, and rolling back is not shown without a previous version) and the section for installing a version (the two segments "Install online / Upload a local core" on the same level, with their own buttons right after their own fields). All rows of buttons are left-aligned and no longer stretch over the card.
- **Remote rule sets**: the resource `ruleset_sources` (at most 64 per plugin; `url` is in `secret_fields`, HTTP / the page read `__redacted__`, and the page shows only `url_display` without the query string). Fields: `name` (the name of the rule-set file, with the same rules as for uploads), `url` (http / https, without user name and password, `#` fragment and white space, at most 2048), `via_exit` (empty for direct, or the key of an applied exit), `interval_hours` (0–168, 0 for manual updates only, default 24), and the results `state` (never / ready / error), `last_checked_at`, `last_updated_at`, `last_error`, `bytes`, `sha256`, `next_update_at`, `consecutive_failures`.
- Actions: `ruleset_source_save` (create or change; an empty URL keeps the previous one), `ruleset_source_delete` (only deletes the remote settings and keeps the file; "Delete" on the page first deletes the file and then the settings), `ruleset_update` (update now). The timer `vpn_rulesets` handles only one source that is due each time.
- Download: `net.http.request`; a direct one is bound to the interface of the default route (`direct_uplink`: one UDP connect to a public address, which sends no packet, shows which interface has the source address the kernel chose; before `0.20.0` it was the uplink whose name sorts first, which could be a LAN bridge), one through an exit uses the local interface of that exit (as for downloading cores through an exit; when the exit is not applied, `ruleset_fetch_failed`); the timeout is 15 seconds, and the limit 8 MiB when the host has `control.http_large_response.v1`, otherwise 4 MiB, beyond which it is `ruleset_too_large`. URLs in error messages are always replaced by `[url]`, so that no token of a query string gets out.
- Checks and replacement: the contents get the same check by extension as uploads (`files::check_rule_file`); HTML pages, YAML without `payload:`, texts without a rule and sing-box source formats without a `rules` array are refused as well; then `files.put` replaces the file atomically (files the plugin writes itself do not pass `verify_action`, so the check is in the plugin). On a failure the previous file stays, and it is retried with a backoff from 60 seconds, doubled up to 1 hour. As with subscriptions (4.1), the time of the next try is stored before the download begins, and JSON has the same limit of memory.
- Reloading: when the SHA-256 of the contents has changed (or on the first download), the applied Mihomo / sing-box exits whose configuration reads this file are found (`files::reads`) and given the new file: cores that can load it hot are not restarted, the others get a `process.stop` and are restarted by the repair timer with the applied configuration (since `0.19.0`, see 4.10; before that all were restarted). When the contents have not changed, nothing happens.
- Tests: the unit tests of `rulesrc` (URLs, checks of downloaded contents, intervals), `vpn_remote_rule_sets_download_check_replace_and_restart_their_cores` (`src/tests.rs`), "VPN rule sets and local cores" of `dashboard.spec.js` (remote settings, states, no token on the page, the states and the alignment of the Cores page).

### 4.7 Transparent proxy switches and DNS split by rule set (`0.18.0`)

For Mihomo / sing-box exits imported from sharing links these are set under "Routing and advanced settings → Transparent proxy" and stored in `options`; new fields appear only once they are set, and old configurations read back unchanged. `src/tproxy.rs` writes them into the configuration after the nodes, strategy groups and rule-set rules are generated and before the overlay JSON, so fields of the same name in the overlay still win. Xray supports none of them, and saving is refused (`xrayOptions`).

| Option | Mihomo | sing-box |
|---|---|---|
| `block_quic`, block QUIC | The first rule is `AND,((NETWORK,UDP),(DST-PORT,443)),REJECT` | The first route rule after sniffing and DNS hijacking is `{network: udp, port: 443, action: reject}` |
| `persist_selection`, remember the chosen node | `profile.store-selected: true` (`cache.db` is in the work directory) | `experimental.cache_file {enabled, path: "cache.db"}` |
| `ipv6_mode: "ipv4_only"` | `ipv6: false`, `dns.ipv6: false` | The route rule `{ip_version: 6, action: reject}` (DNS is `ipv4_only` anyway) |
| `ipv6_mode: "block_listed"` + `ipv6_block` | `dns.ipv6: true`, and entries of the list get the original servers with `#disable-ipv6=true` in `nameserver-policy` | DNS `strategy: prefer_ipv4`, and the DNS rule `{query_type: [AAAA], domain_suffix / rule_set, action: predefined, rcode: NOERROR}` |
| `dns_direct` + `direct_dns` | `+.<domain>` / `rule-set:<file>` / `geosite:<category>` in `nameserver-policy` point to the direct DNS | The DNS server `local` (UDP, not through the node) and the DNS rule `{domain_suffix / rule_set, action: route, server: local}` |
| `dns_follow_rules` | Direct domains and the domain rule sets and GeoSite rules that go to DIRECT join the list above | Direct domains and rule sets that go to DIRECT join as well |

- The list has one entry per line: a domain suffix (without a leading `.` or `*.`, in lower case, not an IP), `rule-set:<file>` (with an extension that fits the core) or `geosite:<category>` (Mihomo only, needs an uploaded `GeoSite.dat`), with at most 128 entries per list, duplicates removed. When no route rule declares a rule set of the list, Mihomo declares the provider with `behavior: domain` and sing-box adds it to `route.rule_set`; files that are declared as `ipcidr` / `classical` in Mihomo cannot be used for DNS.
- `block_listed` and the DNS split make sense only with DNS hijacking on (the core has to answer the DNS of the LAN): without it, saving `block_listed` is refused (`ipv6Hijack`) and the DNS split is not written into the configuration, and the page shows them only with hijacking on. `direct_dns` is an IPv4 address; left empty, the bootstrap DNS is used.
- The proxy DNS (`proxy_dns`) can be an IPv4 address or a DoH address `https://host[:port][/path]` (without a query string, at most 512): Mihomo gets `<address>#<primary strategy group>` as usual; sing-box gets `{type: https, server, server_port, path, detour}`, with the host name resolved by `domain_resolver: bootstrap`.
- Tests: the unit tests of `tproxy` (every switch of both cores, expanding lists, what is refused, complete configurations through `coreconf::generate`), two more groups of switches in `generated_configurations_pass_the_real_core_check` (checked in CI with the real Mihomo / sing-box), the cases for options and DoH in `test-share.test.js` (with the same expectations as Rust), "VPN WAN saves drafts…" (what is shown, saving, reading back) and "VPN rule sets and local cores" (inserting a rule set, following direct rules) of `dashboard.spec.js`.

### 4.8 DNS fallback through an exit, no restart without a change, page messages (`0.18.1`, SDK contract 36)

- **DNS fallback**: `net.http.request`, `net.dns.lookup` and `process.binaryInstall` of the host get `resolvers` (1–4 DNS addresses, `ip`, `ip:port` or `[v6]:port`, default port 53; not together with `resolver_ip`), each of which has to be within the `dns` rules of `net_access`. The host asks them in order: SERVFAIL, REFUSED and other non-zero RCODEs, timeouts and failed connections go on to the next, NXDOMAIN is returned directly. Errors give the name of the RCODE and the EDE (RFC 8914, such as `EDE 10 RRSIGs Missing`); when several fail, each is listed, and when a later server answers, `resolver_failures` is returned.
- Plugin: `resolvers` of `health_settings` (default `[resolver_ip, 8.8.8.8, 9.9.9.9]`, at most 4 without duplicates, `resolver_ip` is the first). Health checks, fetching subscriptions through an exit and downloading rule sets and cores through an exit all use this list (`subs::exit_dns`); direct requests do not and use the machine's resolv.conf. With `resolver_failures` a warn line is logged (without URLs and tokens).
- **No restart without a change**: for every bound exit `sync_linked_profiles` first generates the new stored form, and when it is the same as before, nothing is written or applied (`unchanged`); when the stored form changed but `coreconf::generate` gives the same result, it is only written and not restarted (counted as `updated` and as `unchanged`); only when the core configuration changed is it written and, if the exit is running, applied again (`restarted`). When the links of `sub_nodes_<key>` have not changed, they are not rewritten. The result goes into `last_sync {at, nodes_changed, updated, restarted, unchanged, failed, waiting}` of the subscription record (`failed` are exits whose apply failed; `waiting`, since 0.24.3, are exits that are still starting, or stand behind one that is: they are applied again with the new nodes once that is over), because `sub_refresh` is a runtime_apply and HTTP returns no result, and `sub_save` keeps it.
- Remote rule sets: the downloaded contents are compared first by size with `files.stat` and then in pieces with `files.read` (≤ 1 MiB each); when they are the same, there is no `files.put` and no restart, and `changed: false` is recorded; a first download whose file already exists with the same contents restarts nothing either.
- **Page messages**: the results and failures of one-time operations use the host's `notify` (4 seconds for success and information, 8 seconds for warnings and errors); the banner is only for the list of a tab that could not be loaded, with "Retry", remembered per tab and gone after it loads or is closed; when loading `index.html` fails, the whole page shows a banner with a retry. `VPNI18n.explain` finds the first `[code]` with an explanation in the whole error, drops the host's prefix `control handler … failed:` and gives the original text in addition.
- Tests: `default_broker_dns_lookup_falls_back_across_resolvers`, `default_broker_http_falls_back_across_resolvers`, `resolvers_reach_the_broker_inside_net_access` (host), `exit_requests_ask_the_exit_dns_list`, `health_settings_keep_an_ordered_exit_dns_list`, `sub_apply_to_profile_and_strategy_groups_for_mihomo_sing_box_and_xray` (the second refresh writes nothing and restarts nothing), `vpn_remote_rule_sets_download_check_replace_and_restart_their_cores` (plugin), `test-i18n.test.js` (extracting error codes, where messages go), and the cases for refreshing subscriptions and the banner after a failed load in `dashboard.spec.js`.

### 4.9 Rule sets in the configuration check, the edit page with strategy groups (`0.18.2`, SDK contract 37)

- **Configuration check**: `core_check` runs the core's own check with `process.exec`, and the host used to run the command in `/`, so that the relative path `veer-rulesets/<name>` in a configuration became `/veer-rulesets/<name>`. `process.exec` of the host gets `work_dir: true` and `files` (`control.exec.work_dir.v1`): every call creates a private directory (0700, on Linux under the private root of managed processes, cleaned up at the next start after Veer was killed), copies and checks the files by the rules of `process.start`, uses it as the current directory of the command and for `{work_dir}` in argv, and deletes it after the command together with any files the command left (without following symbolic links). The plugin computes the files by the same condition as `start_core` (`files::process_files`), and `service::check_request` builds the request: when the configuration reads uploaded files, sing-box gets `check -c stdin -D {work_dir}` and Mihomo `-t -d {work_dir} -f /dev/stdin`; checks that read no uploaded files are as before (Mihomo still uses the shared `/tmp/veer-vpn-check`, where the geodata it downloads stays for the next check). On hosts without this feature a configuration that needs files returns `{checked: false, reason: "files_unsupported"}`. The size of the request is computed as the host does (the whole JSON, with 5 more bytes for `<`, `>` and `&` by Go's escaping), and over 64 KiB it returns `too_large`.
- **The edit page**: when `form.groups` is not empty, "Node" and the proxy chain are replaced by an explanation (the name of the primary strategy group, the number of groups, switching in the "Control API", going back to a single node in the subscription); saving still sends the previous `selected` / `via`, which the backend does not use with strategy groups. After the groups are emptied ("Single node" as the preset of the subscription), the edit page has both again when it is opened next.
- **Collapsible boxes**: the host's default style for `<details>` now has zero specificity; "Routing and advanced settings", which has a border all around, uses `.vpn-advanced.vpn-proxy-advanced { padding: 2px 16px }` with 16 px at the bottom when open, and no longer touches its border. The colour and size rules of `.vpn-advanced summary`, which the host overrode and which never took effect, were removed, so the look does not change.
- Tests: `exec_work_dir_holds_files_and_is_removed`, `exec_work_dir_through_the_broker`, `validates_request` in the host; `the_core_check_gets_the_rule_sets_the_configuration_reads`, `rule_set_configurations_pass_the_real_core_check_in_a_work_dir` in the plugin (the real Mihomo / sing-box; with the old arguments in `/` they should report no such file); the check of the padding of bordered collapsible boxes in `plugin_pages.spec.js` and "VPN editor names the strategy group…".

### 4.10 Hot reload of rule sets (`0.19.0`)

After a remote update has written new contents, `deliver_rule_set` (`src/rulesrc.rs`) chooses one way for every applied exit whose configuration reads the file:

- **Replacing the file**: `process.start` is called once more with the specification that is running (`active_<key>`, `plan.core_path`, `files::process_files`, the same as on the repair path). The host is idempotent for the same specification: it first writes the files of the file area whose contents changed to temporary files one by one and renames them to `veer-rulesets/<name>`, and then returns the existing process. No new host interface is therefore needed, and hosts since contract 32 (v0.7.0) work. When the returned `started_at` has changed or the state is not `running`, the process exited meanwhile, and the exit is restarted. When the specification differs (for example geodata that the configuration reads was uploaded after the start), the host gives an error, and the exit is restarted too.
- **sing-box** (`.srs`, `.json`): since 1.10 the core watches the directories of local rule sets with fswatch and loads them again within 100 ms after a replacement by rename; a success is not logged, a failure logs `reload rule-set <tag>: …` and keeps the previous rules. Since 1.14.8 there is one shared watcher that loads only rule sets that rules refer to, with the same behaviour. The plugin first confirms the version (`GET /version` of the control API, without it `process.binaryStatus` for the same path; when neither is known, it restarts) and that the log has no `watch rule-set file` / `create rule-set file watcher` error, and after replacing the file it reads the log for 1.5 seconds from the previous cursor. All sing-box exits are waited for together, not one by one.
- **Mihomo** (`.mrs`, `.yaml`, `.yml`, `.txt`, `.list`): `files::rule_providers` finds the providers that read this file in the running configuration (JSON, or `rule-providers` in block YAML); `GET /providers/rules` confirms that they have the type `File`, and after the file is replaced there is a `PUT /providers/rules/<name>` for each. 204 means loaded, 503 that the contents cannot be parsed (the core keeps the previous rules). When the file is also referenced elsewhere (such as in `proxy-providers`), a provider is not in the list, its type is not `File` (a PUT for an HTTP one would download again and overwrite the file), there is no control API or a request fails, the exit is restarted.
- **Geodata**: the core reads it only at its start, so it is always restarted.
- **Time limits**: a download takes at most 15 seconds, every request to the control API at most 3 seconds, and none is sent later than 17 seconds after the beginning of the update, so that everything ends within the handler's limit of 20 seconds; exits for which there is no time left are restarted.
- **Result**: `reloaded` and `restarted` (lists of exit keys, updated only when the contents changed) and `refused` (`{key, error, started_at}`) in the source record. When a core refuses the new contents, it is not restarted: after a restart it would read the same file and fail to start, and connections would be cut. When the same contents are downloaded later, a `refused` with the same `started_at` is kept, and one whose core has been started again is removed. The reason for a restart is written into the plugin log.
- Tests: `src/tests/reload.rs`, in which `real_cores_load_a_changed_rule_set_and_keep_their_connections` verifies with the real Mihomo / sing-box (`vpn-cores` in CI) that an open connection is not cut by the update, new connections follow the new rules, contents that cannot be parsed do not change the rules, and the process stays the same; `start_again_replaces_changed_files_of_the_running_process` in the host; "VPN rule sets and local cores" of `dashboard.spec.js` (messages and cards for the four results).

### 4.11 The direct table in the kernel: rule sets directly in steering (`0.20.0`)

For devices with an exit to reach addresses in China there were two ways: up to 64 prefixes written by hand in `bypass`, or all traffic into the core with its rules choosing DIRECT, which costs every packet an extra trip through the TUN and userspace. Now address rule sets such as geoip cn can be given directly to the direct table of steering: matching destination addresses choose no exit and use the default egress NAT, and from the second packet on they are forwarded in the TC flow cache without entering the core.

**The table**: `steer_bypass_v4` with 65,536 entries and `steer_bypass_v6` with 32,768, both LPM_TRIEs that allocate memory on demand. geoip cn has some thousand IPv4 ranges and some thousand IPv6 ranges after merging, which leaves room. The value 1 is a prefix written in the plan itself, 2 comes from a rule set: the proxy table of 4.12 can only pull addresses with the value 2 back to the exit, and prefixes the user wrote explicitly always go direct. Entries of a rule set inside a prefix written by hand are not put into the table, because the longer prefix would cover the value 1 with a 2. Of IPv6 only the part within `2000::/3` is taken; steering does not handle other addresses anyway.

**Usable files** (`src/ipset.rs`, parsed by the plugin itself without a core):

| File | What is taken |
| --- | --- |
| `.txt` `.list` `.yaml` `.yml` | One address or CIDR per line, or `IP-CIDR` / `IP-CIDR6` rules |
| `.json` | `ip_cidr` of a sing-box source rule set |
| `.srs` | sing-box binary rule sets, versions 1–5 (zlib, with `miniz_oxide`) |
| `.mrs` | Mihomo binary rule sets with the behaviour ipcidr (zstd, with the decoder in `src/zstd.rs`) |
| `GeoIP.dat` | One country code (`value`, such as `cn`) |

Only rules that can be decided by the destination address alone are taken. Rules with other conditions such as domains, ports or processes, inverted rules and rules for source addresses are skipped, and the user is told how many, because a few addresses less going direct only means a detour, while too many would leak. `GeoSite.dat`, `Country.mmdb` and ASN databases are not supported. Ranges are deduplicated, adjacent ones merged and split into the fewest prefixes; one file can give at most as many as the table holds, and one that has several times as many is refused without keeping them all in memory. Files are read through a window (1 MiB at a time), and of `GeoIP.dat` only the needed country is read.

**When it is checked**:

- `steering_apply`: newly added rule sets are read once each; a missing file (`steer_set_missing`), an unsupported type (`steer_set_unsupported`), no usable address (`steer_set_empty`), no such country (`steer_set_no_country`) or too many in total (`steer_set_too_large`) refuse the whole plan. A rule set that was in the plan before and has gone bad since does not prevent other changes.
- Uploading, editing on the page, remote updates: before a file in use is replaced, the new contents are checked, and when they cannot be used, the file is not replaced and the direct table stays as it is.
- Deleting: a file the plan still uses cannot be deleted (`ruleset_in_use`).

**How it is written into the kernel** (`direct_sync` in `src/direct.rs`):

1. The fingerprint is computed from the version of the format, the prefixes written by hand and the file name, country code and SHA-256 of every rule set, and stored in `steer_config[1]`. With the same fingerprint nothing is done: every sync costs only one `files.stat` and one map read.
2. Otherwise the fingerprint is first set to 1 (being written), the files are read and the wanted table computed, the present table of the kernel is read page by page, and only the differences are written: additions first, then deletions, so that while old and new coexist, the only addresses that go direct in excess are those the old table had anyway. When there is not enough room, deletions come first. Every transaction has at most 256 entries. The new fingerprint is written at the end. After an interruption the fingerprint is 1, and the next time starts over.
3. The result goes into KV `steer_direct` (how many ranges every rule set gave, how many rules were skipped, any error), which `direct` of `steering_get` and the page use.
4. A failed sync does not affect anything else: the hook is bound as usual, and addresses that are not in the table use the exit; the map check tries again.

**Following rule-set updates**: `ruleset_update` and periodic updates refresh the direct table after writing the new file and before telling the cores; the result has `direct: true`, and so does the source record. After an upload or an edit the timer `vpn_direct` refreshes it 1 second later.

**Page**: the section "Direct rule sets" on the steering page, where each entry chooses a file (only usable ones are listed), with a country code for `GeoIP.dat`, and below it how many ranges it gave, how many rules were ignored or the error, and the use of the whole table.

**Limits**:

- Only the destination address counts. When one address has domains in China as well as abroad (CDNs, cloud hosts), those abroad go direct too; for devices that resolve with dns_core, 4.12 handles this.
- Domain rule sets are of no use here; going direct by domain is still done in the core or with dns_core.
- Direct connections do not pass the core and are not in its list of connections or its traffic statistics.

**Tests**:

- Unit tests: `src/ipset.rs` (every format, skipped rules, damaged files), `src/zstd.rs` (35 reference frames), `src/direct.rs` (priority, differences, deleting first without enough room), `src/tests/steer.rs` (writing, updates that write only differences, refusals, deleting, upper limits, retries when the host fails to read). The samples of `.srs` and `.mrs` were written by the code of sing-box and Mihomo itself (`src/tests/data/rulesets.go`), those of zstd by Python 3.14 (`src/tests/data/zstd.py`).
- Verifier: `vpn_steer.o` built with clang 14 / 18 / 21 loads on 5.10.0-32, 5.15.0-25, 5.15.0-203 and 6.12, with at most 1,612 instructions.
- Test machine (`scripts/vpn-box/direct.py`, a real daemon, a WireGuard exit, and on each side a server that answers for the same addresses, so that the answer shows which way was taken).

Results on the test machine (2026-12-18, kernel 6.12, 4 cores):

| Item | Result |
| --- | --- |
| A list of 14,002 prefixes (8,846 IPv4 and 4,991 IPv6 ranges after merging) | Applied in 0.3 seconds, 707 KiB of kernel memory; applying again without a change 14 ms |
| Remote update (119 ranges changed, with the download) | 0.19 seconds; new connections follow the new table at once, and two existing connections paused for less than 30 ms each |
| 65,000 ranges | Applied in 1.7 seconds, 3 MiB; adding another 8,846 ranges is refused and the table does not change |
| Upload with a single connection (veth) | Direct 18 Gbit/s with 0 packets on the exit interface; through the WireGuard exit 1.3 Gbit/s |
| Cost per packet (IPv6, where every packet passes the steering program) | Match 610 → 642 ns, no match 488 → 506 ns (one entry or an empty table → the full table); IPv4 looks up the table only for the first packet of a new connection |
| Hot restart | Of 2,540 new connections meanwhile none took the wrong way, and 1 timed out; the longest pause of existing connections was 0.23 seconds; the same table is used on, without rewriting |
| Cold restart | The same 8,846 ranges after recovery |

### 4.12 Addresses in a rule set whose names should use the exit (`0.21.0`, with dns_core `0.3.0`)

The direct table only looks at addresses. When a website abroad uses an address in China (a CDN, a cloud host, a company's node in China), it is let through, and nobody can tell this from the address; only who resolves names for the device knows which name the address is used for. So dns_core writes the addresses that should use the exit into a table with a higher priority.

**The tables**: `steer_proxy_v4` and `steer_proxy_v6` with 32,768 entries each. When the steering program finds the destination address in the direct table with the value 2 (from a rule set), it also looks in this table: with an entry that has not expired, the packet counts as not being in the direct table and uses the exit by the rules (IPv6 by `block` / `route` of the rule). Direct prefixes the user wrote (value 1) are not affected. Packets that are not in the direct table cost no additional lookup, and for IPv4 only the first packet of a new connection gets here.

**Expiry**: the value is the time of expiry. dns_core writes the TTL plus 1 hour, because programs often use an address for longer than its TTL. When the program finds less than half an hour left, it extends it to 1 hour: for IPv6 every packet passes steering, and without this step a long connection would change its way in the middle. Expired entries count as absent and are cleaned up by dns_core when it writes new ones; there is no timer.

**Who writes**: the host gets `ebpf.mapShare` (the feature `ebpf.map_share.v1`, SDK contract 39, see PLUGIN.md). While the plan has direct rule sets and steering is in use, vpn_core shares these two tables with dns_core, takes them back when they are not used, and publishes the event `plugin.vpn_core.proxy_addresses` on changes (`{shared, v4, v6}`, the latter two being the kernel's map IDs). dns_core opens or drops them accordingly. It can also start before or after vpn_core and tries to open them itself when it applies its configuration. The grant has no other plugins and only these two tables.

**On the side of dns_core**: an upstream group has the switch "These names use the VPN exit", see section 12 of [the design of dns_core](../dns_core/DESIGN.md). The addresses are written before the answer is sent to the device, so the very first connection goes the right way.

**Without it**: when the host does not have this feature, dns_core is not installed or no group is marked, everything is as in 4.11, by address only. vpn_core does not wait for it and reports no error.

**Limits**:

- Other websites on the same address also use the exit while the entry is valid: a detour, not a leak.
- When a device uses another DNS itself (DoH in a browser, a hard-coded 8.8.8.8), dns_core does not see it, and only the address decides.
- A cold restart empties both tables. Addresses that devices have cached follow the direct table until their next query; a hot restart and reloading the plugin keep the tables.
- A core resolving a name once more has nothing to do with this: the packet is in the exit by then.

**Tests**: `the_proxied_addresses_are_shared_with_dns_core` in `src/tests/steer.rs`; `src/exits.rs`, `src/server_tests.rs` and `src/tests.rs` of dns_core; `plugin_control_map_share/tests.rs` of the host; `src/maps.rs` of the SDK. Verifier: `vpn_steer.o` of clang 14 / 18 / 21 loads on 5.10.0-32, 5.15.0-25, 5.15.0-203 and 6.12, with at most 1,800 instructions. Test machine: `scripts/vpn-box/run.sh names`.

**Measured** (test machine, kernel 6.12; all 39 checks of `names` and all 40 of `direct` pass):

| Item | Result |
|---|---|
| Two websites in the direct table, after the one abroad is marked | IPv4 and IPv6 of the one in China go direct; IPv4 of the one abroad uses the exit, and its IPv6 is blocked by the rule |
| Removing the direct rule set and adding it again | The addresses of answers still in the cache are back in the table at once |
| Disabling and enabling vpn_core and dns_core one after the other | The tables are opened again, and both ways stay the same |
| Resolving and connecting every 20 ms during a hot restart (more than 2,100 times) | The kernel still has the same tables; not once the wrong way; 7 without an answer in the gap of DNS |
| After a cold restart | Restored by resolving once |
| The steering program per packet (IPv6, 36,864 entries in the direct table) | Not in the direct table 494 ns, in it and direct 632–644 ns, the same as in 4.11 |
| dns_core answering with 60 new addresses to write | Median 0.5 ms (including the round trip of the query); with a full table p99 6 ms, at most 10 ms |
| Memory of the tables | As much as is used, about 2.8 MB with all 32,768 entries |

### 4.13 Downloads through a proxy (`0.22.0`, SDK contracts 41 and 42)

Subscriptions, remote rule sets and cores can be downloaded through an HTTP or SOCKS5 proxy, next to the interface or exit they already could use: `proxy` (`http://host:port` or `socks5://host:port`), `proxy_username` and `proxy_password` in `sub_save`, `ruleset_source_save` and `core_install`.

- **The way to the proxy**: with `via_exit`, the proxy is reached through the exit; with `interface` (subscriptions), over that one; otherwise over the interface that the host's route to the proxy uses, which can be that of a LAN. A proxy given by name is then used by the address found for it. The proxy resolves the name of the target.
- **The password** is never in a record or an answer that the page can read: for a subscription it is in the Secret `sub_url_<key>` together with the URL, for a rule set it is one of the `secret_fields` of `ruleset_sources`, for cores it is in the Secret `core_download_proxy`. Records say only `has_proxy_password`. Leaving the field out keeps the saved password, an empty one removes it, and so does removing the proxy or the user name.
- **Cores** have one proxy for all three. `core_install` keeps it for the next download, `core_status` returns it as `download_proxy` without the password. A call without `proxy` downloads directly and leaves the saved one alone; `proxy: ""` forgets it.
- **A proxy on this host** is refused (`proxy_local`). On `lo`, `net_access` allows the control ports of the cores and nothing else, and it stays like that: a proxy of this host is usually a core of this plugin, which `via_exit` uses without a detour.
- Older hosts would ignore the fields of `net.http.request` and connect directly, so the plugin looks for `control.http_proxy.v1` and `control.process_binaries.proxy.v1` first and refuses the proxy with `proxy_unsupported` when they are missing.
- Not tried yet: a proxy that other people run, and a download over a real exit to a proxy.

### 4.14 TCP in the kernel (`0.23.0`, SDK contract 45)

Mihomo and sing-box read the packets of a TUN with a TCP stack of their own (gVisor), and for downloads that is most of what an exit costs. With `kernel_tcp: true` in the profile of an exit (off by default, "TCP in the kernel" on the page) the kernel's TCP does this work: the connections of the LAN open directly on a transparent listener of the core.

- **How**: the core gets one more inbound next to its TUN, `veer-tcp`, a TPROXY listener for TCP on `127.0.0.1` at port 39121 + slot (39122..39129; other listeners cannot use these). The egress target of the exit names the port in `tcp_listener_port`, and the host hands the connections over (see "TCP for a listener on this host" in [PLUGIN.md](../../PLUGIN.md)). The core sees the real addresses of the clients instead of the address of the exit, so rules by source address work and the connections panel shows the device.
- **What stays on the TUN**: UDP, IPv6, ICMP, and TCP to port 53, because the cores answer the DNS of the LAN on the TUN. Health checks and other traffic of the host use it too.
- **When it cannot work**, TCP uses the TUN as before: Linux before 5.7, a host without `dataplane.egress_targets.tcp_listener.v1`, the seconds in which the core does not listen yet. The card of the exit says so. A connection never falls back to the default WAN.
- **The firewall of the host**: the packets pass its `INPUT` chain. When that accepts only known ports, TCP through the exit cannot connect until packets with the mark `0x76670000/0xffff0000` are accepted; the plugin cannot tell this from a client that gives up, which is why the option is off by default.
- **Native configurations**: a JSON configuration keeps its own listeners next to `veer-tcp`. A Mihomo YAML document that has `listeners` is refused with `kernel_tcp_listeners`, because the plugin does not rewrite lists in it. Rules that name the inbound `veer-vpn` or the type TUN do not match these connections; name `veer-tcp` as well.
- Xray and external TUNs are refused with `kernel_tcp_driver`.
- Tests: `kernel_tcp_adds_a_listener_next_to_the_tun_and_names_it_in_the_target` and the two after it in `src/tests/core.rs`; the generated configurations pass the check of the real cores in CI; `scripts/vpn-box/run.sh tcp` with a real sing-box: one connection over a Shadowsocks node down 497 and up 1593 Mbit/s through the TUN, 2801 and 4084 Mbit/s with the option (on the test machine, 4 CPUs, without a network card in the way), limits and blocks of a device, a hot restart with open connections, and a killed core.

### 4.15 The assignments of clients, for the resolver of the router (`0.24.0`, with dns_core `0.7.0`)

A DNS query to the router itself is no forwarded traffic, so the steering program cannot send it into an exit. The plugin therefore publishes which client uses which exit, and dns_core asks the DNS servers of that exit (chapter 16 of its [DESIGN.md](../dns_core/DESIGN.md)).

- **The record**: resource `steering_assignments`, key `current`, readable by plugins that name it in `resource_access`: `interfaces` (where the hook looks at clients: those of the plan, and those of interface rules), `clients` (`match`: `mac` / `source` / `interface`, `value`, `exit`; an empty `exit` is the default uplink), `exits` (`key`, `interface`, `dns`). Disabled rules are left out, and the lists are empty when no enabled rule names an exit.
- **How to read it**: as the steering program decides. The MAC address comes first, then the longest prefix, then the interface; "direct" ends the search.
- **An exit that is not applied** has no `interface` and no `dns`: its clients reach nothing, and a reader must not send their queries another way.
- `dns` are the DNS servers that the plugin itself asks through this exit (`resolvers` of `health_settings`, by default 1.1.1.1, 8.8.8.8 and 9.9.9.9), to be asked over `interface`.
- **When it is written**: with every sync of the steering (a plan, an exit applied, paused or removed, a repair) and after a change of the health check settings, but only when something changed: the host then tells the subscribers of `resource.changed`. It is written as soon as the maps of the steering program are, before the hook's interfaces and the open connections follow, and also when one of these steps fails. Disabling the plugin empties it. Whoever never steered a client has no record. A failed write is a warning; the steering itself does not depend on it. The check of the maps (every 5 s while clients are steered, and until everything is written) makes up for a failed write and for a failed sync. It also compares the record with what was written, whether or not the sync succeeds: the host takes back everything written in a reconcile pass when the pass fails, be it by another plugin, and tells nobody.
- **IPv6 queries of a blocked client**: a rule with `ipv6: "block"` also dropped what its client sent to a global address of the router itself, which is what lan_core hands out as DNS server in RA, so these queries timed out. The map `steer_own_v6` now has the router's own global addresses (2000::/3, at most 256) on the interfaces it steers at, for a port of a bridge those of the bridge. A packet that would be dropped passes when its destination is one of them; one that is steered or passes anyway does not look. A route lookup would not do: it gives the same answer for "the router itself" and "no route", and does not see a route that a policy rule gives the packet later. The addresses are read with every sync; the plugin follows `net.addr` and syncs only when an event really changes the set, so the renewal of an address by a router advertisement costs one message to the plugin and no sync. `vpn_steer.o` of clang 14 / 18 / 21 loads on 5.10.0-32, 5.15.0-25, 5.15.0-203 and 6.12, with at most 1,795 instructions.
- Tests: `tests/steer.rs` (the record of a plan, the interfaces, the largest plan within the size of a record, the record when a later step fails or the host takes it back, the router's addresses and their events); `scripts/vpn-box/run.sh follow` with both plugins.

## 5. Risks

- `vpn_steer` now uses `flow_cache: "new_flows"`, and LAN ports with steering keep the TC flow cache (not all packets fall back to the slow path any more); after rules change, established connections rely on `dataplane.flows.evict` to move at once.
- The IPv6 mode `route` is forwarded by the host kernel's policy routing without state (no Veer flows are created), and `ipv6: "block"` is still the default for new rules, to prevent leaks when no IPv6 exit is enabled; a WireGuard exit with only IPv4 does not declare `ipv6.mode = "route"`. For targets without the route mode the host forwards IPv6 by the main table, so when a rule has `route` while its exit has not declared the route mode (the host does not have the feature, or the exit does not carry IPv6), the rule is compiled to `STEER_F_BLOCK_V6` and blocked instead of being sent through the default WAN; `exits[].ipv6_route` of `steering_get` says for every exit whether it has declared the route mode.
- With native configurations opened up, users can write configurations with which the core does not start: `core_check` and the state `core_exited` give the reason, and the exit stays fail-closed as usual.
- The TUN of xray is a fairly new ability (v26); an older xray can be installed but fails to start as an exit, and the page mentions the version.
- The control port is on loopback, and other processes on the machine that know the port still need the secret, which changes on every apply.
- Open proxies are checked only for inbounds of the form (socks/http/mixed without users may not listen on addresses that are not private); ports that the core opens itself in a native configuration (such as `allow-lan` and `mixed-port` of Mihomo) take effect as they are, and are the user's responsibility.
