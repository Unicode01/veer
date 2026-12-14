# IPv6 出口选择：评估与方案

状态：A（路由模式）已实现，SDK contract 33，feature `dataplane.egress_targets.ipv6_route.v1`，用法见 [PLUGIN.md](PLUGIN.md) “IPv6 路由模式”；B（NPTv6）进行中；C 不做。对应插件侧缺口 P0-2：`egress_target_plans` 与 `veer_policy_select_egress()` 原先只对 IPv4 生效，multiwan 与 vpn_core 无法做原生 IPv6 多出口分流。

## 1. 现状

- 出口选择挂在 IPv4 Egress NAT 上：pre_forward 策略 Hook 写 `tc_policy_v1.egress_id`，core 在命中 Egress NAT 规则后用 `egress_targets_v4[egress_id]` 替换出口网卡、SNAT 地址、L2 下一跳和规则 ID（`apply_tc_policy_egress_v4`），flow 记录出口目标的规则 ID，后续包按它找回出口。
- TC core 的 IPv6 路径只处理端口转发（Full NAT、透明转发）。Veer 没有 IPv6 Egress NAT：LAN 访问公网的 IPv6 包查不到规则，core 返回 `TC_ACT_UNSPEC`，由内核按路由表转发，不建 flow、不进连接缓存。IPv6 路径上 core 读策略记录时直接丢弃 `egress_id`（`take_tc_policy(skb, 0, 0, 0)`）。
- vpn_core 因此对被拉入出口的设备默认阻断公网 IPv6（`ipv6: "block"`），防止从默认 WAN 泄露；multiwan 的 IPv6 只能跟随主线路。

## 2. 需求里的两类出口

| 出口 | 例子 | 源地址能否保持不变 |
|---|---|---|
| 代理核心的 TUN | vpn_core 的 sing-box / Mihomo 出口 | 能。核心在用户态终结连接，不关心源地址；回包由核心从 TUN 写回，内核按路由送回 LAN |
| 运营商线路 | multiwan 的第二条 PPPoE / IPoE | 不能。LAN 设备的地址来自线路 1 的前缀，从线路 2 发出会被运营商的源地址过滤（BCP 38）丢弃，必须改写源地址 |

所以“IPv6 出口选择”至少要有“只换出口、不改地址”的路由模式；要支持多条运营商线路，还需要地址改写。

## 3. 三种做法

**A. 路由模式（不改地址）。** 下面是最初的设计，实现时改成了内核策略路由，见第 6 节。core 在 IPv6 forward 路径上读到 `egress_id` 后，查 `egress_targets_v6[egress_id]`，改写 L2 头后 `bpf_redirect` 到目标网卡；TUN、PPP 这类无 L2 的网卡直接重定向。下一跳由控制面准备，不在包路径上查 FIB：IPv6 的 BPF FIB 查找即使给了出接口，也只是在候选路由里优先它，并不排除别的网卡，两条线路的默认路由 metric 不同时仍可能落到主线路。所以目标记录自己的 IPv6 网关（该网卡上的默认路由或 RA 学到的路由器）和它的邻居 MAC，跟随 netlink 事件刷新，与 IPv4 目标的 `prepared_l2` 相同。不建状态。改动集中在 IPv6 forward 入口一处，约百行 BPF，加控制面为每个目标准备 IPv6 出口状态。覆盖代理核心出口；对运营商线路只在 LAN 使用该线路自己的前缀时可用。

**B. NPTv6（RFC 6296，无状态前缀转换）。** 在 A 的基础上，目标可配置一对前缀：LAN 前缀 ↔ 该线路的前缀（取线路的 DHCPv6-PD 前缀或接口 /64）。去程把源地址前缀换成线路前缀，并按 RFC 6296 改写一个 16 位字使校验和不变，四层校验和不用重算；回程在线路网卡的 TC 入口按目的前缀查表换回 LAN 前缀，再交内核路由。两个方向都只查一次前缀表，不建 flow、不分配端口，ICMPv6 差错报文里内嵌的原始包同样按前缀换回。代价：线路前缀要不短于 LAN 前缀（常见的 /56、/60 PD 对 /64 LAN 没问题）；LAN 设备的地址对外可见（只换了前缀）。

**C. NAT66 伪装（有状态，等同 IPv4 Egress NAT）。** 把 IPv4 Egress NAT 的整条路径（flow、NAT 端口、共享端口、回程、ICMP 差错、MTU、连接缓存、热重启继承）为 IPv6 再做一遍，出口选择沿用 IPv4 的语义（flow 固定出口、REBIND、驱逐）。这相当于给 Veer 新增 IPv6 Egress NAT 功能，BPF 改动数千行，5.15 上 IPv6 core 程序的校验预算是主要风险。

## 4. 建议

分两步落地 A 和 B，C 不做：

1. **A 路由模式**：`egress_target_plans` 记录新增 `ipv6` 对象，`{"mode": "route"}`；默认 `"off"`，与今天相同（IPv6 不受出口选择影响）。目标的 IPv6 状态（出口网卡有没有 IPv6 默认路由或是否为点对点网卡）单独显示在 `dataplane.egressTargets.list()` 的 `ipv6` 字段里。fail-closed：声明了路由模式的目标没有 IPv6 出口（失效、网卡消失、断开）时丢包，不回落默认路由，与 IPv4 一致。实现时 `off` 改为与今天相同、不丢包（见第 6 节）。
2. **B NPTv6**：`{"mode": "nptv6", "lan_prefix": "2001:db8:1::/64", "prefix": "auto" | "2001:db8:aa00::/56"}`。`auto` 取出口网卡上的委派前缀（wan_core 已经通过 `ipv6_assignment_plans` 拿到）。前缀变化跟随 netlink 事件刷新，与 IPv4 目标跟随地址变化相同。

约束（两步共同）：

- 零开销：只有挂了声明 `policy: ["egress"]` 的 Hook 的接口才多读一次策略记录（今天已经在读，只是丢弃）；`egress_id` 为 0 时不查 IPv6 目标表。没有策略 Hook 的接口、IPv4 路径、XDP 引擎都不变。NPTv6 的回程查找只在声明了 `nptv6` 目标的网卡上启用（加载时开关，关闭时不进这段代码）。
- 连接缓存：内核转发的 IPv6 包本来就不建 Veer flow，`flow_cache: "new_flows"` 的语义不变；这类包每个都会经过 Hook（IPv6 没有可跳过的已建立 flow）。
- 一致性：A、B 都无状态，同一连接的包走哪条出口由 Hook 每包的选择决定。按源地址、按 MAC 分流天然稳定；按连接做负载均衡的插件需要在自己的 LRU map 里记住 5 元组的选择（IPv4 仍由 core 的 flow 固定）。`VEER_POLICY_F_REBIND` 与 `dataplane.flows.evict` 对这类 IPv6 流量没有意义（没有可驱逐的 flow），切换出口后下一个包即走新出口。
- MTU：沿用目标网卡的 MTU；超长的包由内核生成 Packet Too Big（实现后由内核转发，见第 6 节）。

## 5. 工作量与验收

| 步骤 | 改动 | 验收 |
|---|---|---|
| A | IPv6 forward 入口读 `egress_id` 并重定向；`egress_targets_v6` map；控制面准备 IPv6 出口；记录字段、API、文档、SDK contract | clang 14/18/21 × 6.12 / 5.10 / 5.15.0-25 / 5.15.0-203 校验器矩阵；root 测试：双出口（一个 veth 线路、一个 TUN）按源前缀分流 IPv6，目标失效时丢包不泄露；未启用接口的每包 BPF 时间无差别 |
| B | 去程前缀改写；线路网卡 TC 入口的回程前缀表；ICMPv6 差错内嵌包改写；`auto` 前缀跟随 | 同上矩阵；root 测试：两条“运营商线路”各自做源地址过滤，LAN 单一前缀经两条线路都能通（TCP、UDP、ICMPv6 Echo、Packet Too Big）；前缀变化后自动刷新 |

A 约为 IPv4 出口目标（`dataplane.egress_targets.v1`）实现量的三分之一；B 再加相近的量。C 至少是 A+B 的三倍，且大半是 5.15 校验预算的调优，不建议在没有明确需求时做。

## 6. A 的实现：内核策略路由

最初的 A（BPF 改写 L2 后 `bpf_redirect`）要在包路径上自己处理邻居解析、MTU 和 Packet Too Big：超过出口 MTU 的包要么被静默丢弃，要么只能交还内核，而交还的包会按 main 表从默认线路发出，正好是要防的泄露。实现时改为 BPF 只打标记、转发交给内核：

- BPF：`prepare_forward_ingress_pipeline_core_v6` 的策略分支读出 `egress_id`，查 `egress_targets_v6[egress_id]`（hash map，`u32 → u32`），查到就把值写进 `skb->mark`。查不到（目标没有声明路由模式、`egress_id` 未声明）则不改，包照旧走 main 表。只有 forward 方向、声明了 `policy: ["egress"]` 的 Hook 链会执行这段代码（`forward_ingress_v4_plugin_continue` 程序，IPv4 与 IPv6 共用），多 13 条指令；其余 33 个 TC 程序的指令一条不变。
- 标记 `0x76650000 | egress_id`（掩码 `0xffff0000` 归 Veer），路由表 `0x76650000 + egress_id`。
- 规则：优先级 5200 一条共用规则 `fwmark 0x76650000/0xffff0000 lookup main suppress_prefixlength 0`，让带标记的包先用 main 表中比默认路由更具体的路由（本机地址在 local 表，更早命中），所以发往本机、LAN、直连网段和 main 表里的具体路由不受影响；优先级 5201 每个目标一条 `fwmark <标记>/0xffffffff lookup <表>`。都在 wan_core 的 IPv6 规则（10000 起）之前。
- 目标表：始终有 `unreachable default metric 2147483647`；目标可用时再加 `default via <网关> dev <出口> metric 1`。出口网卡断开时内核从表里删掉网卡上的路由，包立即碰到 unreachable，不用等控制面。
- 网关：在除 local 和 Veer 自己的表之外的所有路由表里，找经由出口网卡的 IPv6 默认路由（含多路径的下一跳），metric 最小的优先，相同时 main 表优先；所以 wan_core 分段模式下放在会话表里的默认路由也能找到。没有邻居的出口（`IFF_NOARP`、`IFF_POINTOPOINT` 或非以太网封装，如 TUN、PPP）没有默认路由时写 `default dev <出口>`。其他情况目标的 IPv6 侧失效（“no IPv6 default route leaves by …”）。网卡不存在或未 `UP` 也失效。
- `off` 不丢包：实现时选择让没有声明路由模式的目标、以及未声明的 `egress_id`，IPv6 照旧走 main 表。原因是兼容：已有插件（例如 vpn_core）已经为 IPv4 目标选择 `egress_id`，按原文的 fail-closed，这些设备的 IPv6 在升级后会被全部丢弃；需要阻断的插件仍按原来的方式自己阻断（vpn_core 的 `ipv6: "block"`）。声明了路由模式的目标失效时照样 fail-closed。
- 同步顺序（`sync_kernel_egress_routes_v6`）：先删掉不再需要的标记，再写各目标表（先写 unreachable，再写出口路由；出口路由写失败，目标记为失效），删表内旧路由，再补齐规则，最后只为规则已就位的目标写标记。中途任何一步失败，选中该目标的包要么仍走旧表，要么碰到 unreachable，不会落到 main 表的默认线路。
- 刷新：出口网卡的 link 事件（与 IPv4 目标相同）以及任何表（local 和 Veer 自己的除外）里 IPv6 默认路由的增删都会重新准备 IPv6 侧，变化时重新同步。路由事件只在有目标声明路由模式时处理。
- 生命周期：标记 map 是新 map，热重启时由新进程在挂载前写好；规则和表跨热重启保留，由新进程接管。普通停止时删除全部规则和表。启动后第一次同步会清掉上次异常退出留下的规则和表。
- 分片：IPv6 路由器不分片，内核按出口 MTU 回 Packet Too Big，客户端自行分片。非首片没有端口，按端口分类的 Hook 给不出选择，这些分片会走 main 表；按源地址、MAC 分类没有这个问题。

验收（2026-12-14）：

- 校验器：clang 14/18/21 × 6.12（本机）/ 5.10.0-32 / 5.15.0-25 / 5.15.0-203（QEMU），统计开关 × terminal 开关，以及 6.12 上的桥端口 kfunc 组合，全部 34 个程序加载通过。`forward_ingress_v4_plugin_continue` 多 13 条指令，processed 增加 0.2–0.7%（最大 548,631，5.15.0-203 + clang 14）。
- root 测试 `root_ipv6_egress_targets_route_by_their_exits_and_fail_closed`：三条“线路”在各自 netns 里提供同一个地址，按接受连接的线路判断出口。覆盖：未选择 → main 线路；目标 2 → 第二条以太网线路（网关）；目标 3 → 关闭 ARP 的以太网出口（`default dev`，代替 TUN）；未声明路由模式的目标和未声明的 `egress_id` → main 线路；main 表的具体路由和本机地址优先；出口不存在 → 立即 ICMPv6 不可达、任何线路都看不到；出口网卡断开 → 刷新前就不可达、不泄露，恢复后回到 `running`；网关变化后跟随；出口 MTU 1400 时 1452 字节 UDP 先得到 Packet Too Big，分片后整包从目标线路到达；关闭路由模式后规则和表删除；停止后不留规则和表。
