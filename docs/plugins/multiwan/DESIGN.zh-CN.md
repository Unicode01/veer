# 多 WAN 插件设计（`plugins/multiwan`）

[English](DESIGN.md) | 简体中文

## 1. 概述与目标

`plugins/multiwan` 实现路线图的 **3b–3c** 两项：多 WAN 负载均衡，带自动切换和恢复的健康探测，以及 IPv4 + IPv6 策略路由。它是自带的原生插件（Rust + TC eBPF），按 Veer SDK **契约 v34** 编写。

设计上保证的几点：
- **保留 TC `flow_cache`**：只挂一个 `pre_forward` 的 TC ingress Hook（`mwan-steer`，优先级 `110`），声明 `"flow_cache": "new_flows"` 和 `"policy": ["egress"]`，**没有** `accounting` 策略，**没有** `packet_metadata`，也**没有** `reply` Hook。已建立的 IPv4 连接一直走 Veer Core 的 TC 连接缓存快路径。
- **原生接入 `egress_target_plans`（IPv4 + IPv6 `route` v33 + `nptv6` v34）**：每个启用的 WAN 声明一个出口目标，编号在保留区间 **`63001..=63016`**（`63000 + slot`），与 `vpn_core`（`64000..=64999`）不相交。不声明的编号 **`63999`** 用作故障关闭的黑洞策略。
- **NPTv6 自动跟随 `wan_core` 的 `pd_prefix`**：解析 `wan.adapter`（`control.typed_services.v1`），并订阅 `wan_core/status` 和 `lan_core/status` 的 `resource.changed`。运营商下发或更换 DHCPv6-PD 前缀（`pd_prefix`）时，`multiwan` 把明确的 `prefix` 和 `lan_prefix` 写进 `egress_target_plans`（从不写 `"auto"`，与 SDK v34 一致）。
- **变动最小的加权粘滞**：把当前优先级里健康的 WAN 编成 256 格的环（`mwan_rings`），格数按精确的 Hamilton（最大余数）法分配，更新时只改必须改的格子，所以一条 WAN 故障或恢复时，用着其他健康 WAN 的终端不会换出口。
- **由宿主管控的健康探测（`net.icmp.ping` v28 / TCP / HTTP / 链路）**：所有探测都经 `worker.dispatch`（`onProbeRun`）在轻量的 `"shared"` worker 里异步执行，没有自己的原始套接字，也不依赖 `libc`。`net.icmp.ping` 在 Linux worker 本地执行，受宿主 `net_access`（`operations: ["icmp"]`）约束。
- **只读模式（`control.read_only.v1`）**：查询动作（`status`、`interfaces`、`events`、`check_record`）完全可用；只读模式开着时，所有资源修改和写动作（`apply`、`probe_now`、`force_state`、`evict_flows`、`reset_health`）都会被拒绝。

---

## 2. 数据面结构（`multiwan_steer.bpf.c`）

### 2.1 Hook 挂载，以及与 `vpn_core` 共存

| 字段 | 值 | 原因 |
| --- | --- | --- |
| `id` | `mwan-steer` | 经 `hook_bindings` 动态绑定（`binding_required: true`） |
| `direction` / `attach` | `forward` / `ingress` | `pre_forward` 阶段（`flow_cache: "new_flows"` 的要求） |
| `priority` | `110` | 排在 `vpn_core` 的 `steer`（`priority: 150`）之前；`veer_policy_select_egress` 以最后一次写入为准，所以 `vpn_core` 可以把个别终端改到 VPN 出口，其余流量仍在各条 WAN 之间均衡 |
| `mode` | `drop` | IPv6 黑洞（`egress_id == 63999`）要直接返回 `TC_ACT_SHOT`，必须是这个模式（Veer Core 在 IPv6 上会忽略没有声明的出口编号） |
| `policy` | `["egress"]` | 没有 `accounting`，符合 `docs/FLOW-CACHE-HOOKS.md` |
| `flow_cache` | `"new_flows"` | 被分流的 LAN 接口继续使用 Veer Core 的 TC 连接缓存 |

### 2.2 网桥展开到成员口

被分流的 LAN 接口是带成员口的 Linux 网桥时，`multiwan` 把 `mwan-steer` 绑到每个成员口，并写入 `mwan_ports[port_ifindex] = bridge_router_mac`。BPF 程序在网桥的成员口上检查 `eth->h_dest == router_mac`，所以网桥在 LAN 内部交换的二层帧不会被截住。VLAN 的帧（标签 ID 不为 0）同样不处理：它们属于 VLAN 自己的接口，要分流就把那个接口也选上。

### 2.3 BPF map 与二进制布局（小端）

| Map | 类型 | 键 | 值 | 用途 |
| --- | --- | --- | --- | --- |
| `mwan_config` | `ARRAY(1)` | `u32`（`0`） | `mwan_config_v1`（24 字节：`u64 generation`、`u32 flags`、`u32 sticky_mode`、`u32 sticky_seed`、`u32 default_pool_id`） | 运行时配置，兼作 map 自愈的标记 |
| `mwan_ports` | `HASH(1024)` | `u32 ifindex` | `mwan_port_v1`（8 字节：`u8 router_mac[6]`、`u16 pad`） | 网桥成员口上的路由器 MAC 过滤 |
| `mwan_rings` | `ARRAY(4096)` | `u32 ((pool_id << 8) \| slot)` | `u32 egress_id` | 16 个池 × 256 格（`pool 0` = 当前优先级的全局环；`1..=15` = 自定义策略规则的池） |
| `mwan_dst_v4` / `mwan_dst_v6` | `LPM_TRIE(128)` | `mwan_lpm_v4_key`（8 字节）/ `mwan_lpm_v6_key`（20 字节） | `mwan_choice_v1`（8 字节：`u32 egress_id`、`u16 mode`、`u16 pool_id`） | 按目的 IPv4/IPv6 网段的策略规则 |
| `mwan_macs` | `HASH(128)` | `mwan_mac_key_v1`（8 字节） | `mwan_choice_v1`（8 字节） | 按终端源 MAC 的策略规则（IPv4 和 IPv6 都适用） |
| `mwan_src_v4` / `mwan_src_v6` | `LPM_TRIE(128)` | `mwan_lpm_v4_key`（8 字节）/ `mwan_lpm_v6_key`（20 字节） | `mwan_choice_v1`（8 字节） | 按源 IPv4/IPv6 网段的策略规则 |
| `mwan_ifaces` | `HASH(1024)` | `u32 ifindex` | `mwan_choice_v1`（8 字节） | 按入口 LAN 接口的策略规则（IPv4 和 IPv6 都适用） |

这些 map 都在 `state_maps` 里声明为 `preserve`（`0.1.8`）：热重启时内容保留，直到插件重新启动并完成同步，期间新连接仍按规则走。

### 2.4 查找顺序与粘滞哈希（IPv4 与 IPv6）

IPv4 包和 IPv6 全球单播包（`2000::/3`）进入被绑定的 LAN 接口后，依次查：
1. 目的网段（`mwan_dst_v4` / `mwan_dst_v6`，最长前缀匹配）
2. 终端的源 MAC（`mwan_macs`）
3. 源网段（`mwan_src_v4` / `mwan_src_v6`，最长前缀匹配）
4. 入口接口（`mwan_ifaces`）
5. 全局默认的当前优先级加权池（`mwan_rings[0..255]`）

选中的是池（`MWAN_CHOICE_POOL` 或默认）时，用一个没有循环、没有除法的 Murmur3 `fmix32` 哈希选格子，`slot = hash & 0xff`：
- `src_ip`（`0`，默认）：对源 IPv4/IPv6 地址加 `sticky_seed` 做哈希（推荐：会话稳定，IPv6 分片也稳定，见 `docs/EGRESS-IPV6.md` §4 和 §6）
- `src_dst`（`1`）：对 `(src_ip, dst_ip)` 做哈希
- `five_tuple`（`2`）：对 `(src_ip, dst_ip, proto/nexthdr, sport, dport)` 做哈希

---

## 3. 控制面、IPv6 出口模式与健康探测

### 3.1 IPv6 出口目标的模式（`egress_target_plans.ipv6`）

- **`off`（默认）**：不写 `ipv6`，这个目标只分流 IPv4。
- **`route`（SDK v33，`dataplane.egress_targets.ipv6_route.v1`）**：写 `{"mode": "route"}`。适合 TUN 出口，或者 LAN 用的就是该上联自己前缀的情况。Veer Core 给包打标记 `0x76650000 | egress_id`，经每个目标各自的内核路由表转发（带 `unreachable default`，故障关闭）。
- **`nptv6`（SDK v34，`dataplane.egress_targets.ipv6_nptv6.v1`）**：写 `{"mode": "nptv6", "lan_prefix": "...", "prefix": "..."}`。适合几条运营商线路共用一个 LAN 前缀、而运营商按 BCP 38 过滤源地址的情况。
  - `lan_prefix`：先取该 WAN 的 `ipv6_lan_prefix`，没有就取 `settings.ipv6_lan_prefix`，再没有就取 `lan_core/status`（`ipv6_assignment_plan.assigned_prefix` / `parent_prefix`）。
  - `prefix`：该 WAN 的 `ipv6_prefix`，或者经 `wan.adapter` 服务从 `wan_core/status` 动态跟随（`pd_prefix` / `pd_prefixes[0].prefix`）。从不写 `"auto"`；发布前检查 `prefix_len <= lan_prefix_len` 和两个前缀不相交。

### 3.2 健康探测（`net.icmp.ping`、`tcp`、`http`、`link`）

- **worker 模型**：`"worker": "shared"`（没有自己的套接字和后台线程）。探测经 `worker.dispatch("probe_<slot>", "onProbeRun", ...)` 派发，由一个挂在最早到期时刻上的一次性定时器（`mwan_probe_tick`）安排。间隔和期限不依赖系统时间准确：把时间往回调不会让探测停下。一次探测的所有目标合计最多 15 秒，始终没有回报的按失败计。
- **存什么**：探测结果放在一次性定时器的载荷里交回，计数和往返延迟只留在插件内存里（升级插件时会传给新实例）。只有线路上线或下线、手动覆盖和重置才写库，所以线路正常时探测不写盘。`status` 记录因此只有每条线路的状态，当前的探测数值由 `status` 动作给出。
- **`ping`**：调用宿主的 `net.icmp.ping`（`control.net_icmp.v1`，`net.icmp` 权限，`net_access` 里单独一条 `operations: ["icmp"]`，不带 `remote_ports`）。在 Linux worker 本地执行（`crates/veer-icmp`），只有地址族与目标一致时才传 `local_ip`。
- **`tcp`**：用 `net.dns.lookup` 解析主机名，再用 `net.socket.open` / `net.socket.close` 建立连接后立即关闭。
- **`http`**：调用 `net.http.request`（`response_body: "hex"`、`max_response_bytes: 65536`），绑定到该 WAN 的接口和可选的 `source_ip`/`resolver_ip`。
- **`link`**：只看网卡已启用而且有载波（`net.link.get` 的 `up` 和 `oper_state`）。其他探测方式也有这个前提，所以拔掉网线后线路立刻退出，不用等 `fall` 次失败。WAN Core 的线路如果从虚拟接口出去（PPPoE），下面的物理口也要有载波。载波恢复后，使用其他探测方式的线路会立刻探测一次，没通过就最多每 15 秒再试，通过之后才重新承载流量：光猫重启时，载波比上行早恢复很多。
- 每个 WAN 最多 4 个探测目标，任意一个通过就算通过；`rise` / `fall` 次数可配（回滞），往返延迟取 EWMA，可手动 `force_state`（`auto`/`up`/`down`），IPv4 切换和恢复时自动调用 `dataplane.flows.evict`。
- 宿主统计握手时延时（配置 `tcp_latency`，`dataplane.latency.read`，宿主 contract 46），WAN 表在探测结果旁边显示客户端自己的 TCP 连接经每条线路建立要多久。只用于显示，选线不参考它。

---

## 4. 打包与验证说明

之前记录的 SDK 缺口（`net.icmp.ping`，以及 IPv6 `route`/`nptv6` 出口目标）都已在 Veer SDK 契约 v34 里补上，本插件已全部采用。

- **eBPF 对象的打包**：`multiwan_steer.o` 在 Linux 打包机上用 [build.sh](../../../plugins/multiwan/build.sh) 编译（`clang -O2 -g -target bpf -mcpu=v1`），与 `plugins/vpn_core/build.sh` 一致（`.o` 产物不进 git）。
