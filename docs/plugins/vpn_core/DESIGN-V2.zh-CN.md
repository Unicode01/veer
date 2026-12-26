# VPN 插件 2.0：设计与分期

[English](DESIGN-V2.md) | 简体中文

状态：第一期按本文实现，第二期是设计（未实现）。插件 ID 仍是 `vpn_core`，第一期发布为 0.15.0。

## 0. 目标与相对以前的变化

`vpn_core` 目前是一个"纯出口 VPN WAN 适配器"：把内核 WireGuard、Mihomo、sing-box 或外部 TUN 接成 WAN Core 的 WAN，用户再去出向 NAT 选它。这次要把它做成完整的 VPN 插件，能力向主流代理 GUI（Zashboard / MetaCubeXD / Nikki / HomeProxy / v2rayN）看齐：

| 能力 | 主流 GUI 的做法 | 本插件 |
| --- | --- | --- |
| 透明代理分流 | Nikki/HomeProxy：nftables + tproxy/redirect，按接口、MAC、IP 选 | 第一期：TC pre_forward 分类 Hook 写策略记录，Veer Core 按抽象出口 ID 执行（不经 netfilter，不改策略路由） |
| 入站监听 | 全部支持 SOCKS/HTTP/Mixed 及服务端协议 | 第一期：表单 + 原生配置，三种代理核心 |
| 完整内核配置 | 全部开放 rules/dns/providers | 第一期：开放，保留少数由 Veer 掌管的键 |
| 控制 API | Zashboard/MetaCubeXD 直连 external-controller | 第一期：只绑 loopback，由插件鉴权代理给 WebUI |
| WireGuard 服务端 | wg-easy 类面板 | 第一期：多 Peer、客户端配置、二维码 |
| Xray | v2rayN | 第一期：xray 驱动（官方 Release 安装、出口、入站） |
| 订阅、测速、选节点、连接、日志、规则编辑 | 全部 | 第二期（见第 4 节） |

**以前的否决与这次的变化。** 2026-11-21 用户否决过给出口加 Geo 分流和高级 DNS（理由：出口是 TUN，分流和 DNS 可以在虚拟机里自己配），插件随之把 Mihomo 的 `dns.listen`、监听端口、控制端口和 sing-box 的 `experimental`、`endpoints` 删掉或拒绝，只保留"所选节点 + direct"。这次用户明确要求放开内核的 dns / rules / providers / endpoints / route / rule_set，并提供入站和控制 API，以这次为准：

- 原生配置不再整段删除 dns、rules、listeners、endpoints、experimental；只覆盖第 2.3 节列出的保留键。
- 表单模式（分享链接）的生成结果不变，另加"叠加配置"，可在生成结果上补规则、DNS、providers。
- Geo 分流本身仍不做成表单（第二期的规则编辑器再做）；用户可在原生 / 叠加配置里自己写 rule-set、rule-providers。
- 出口仍然是 TUN + WAN 边界，原有的出口语义、修复、健康检测、链式代理和出口串联都不变。

## 1. 现状（0.14.0）

- 资源：`profiles`（≤8，出口草稿）、`status`、`hook_bindings`（≤2：`tunnel-links`、`tunnel-direct-out`）。租约（`lease_<key>`）、上次应用（`applied_<key>`）在 KV，密钥和核心配置在 Secret。
- 数据面：`tunnel_adapter` 对象在隧道接口和 WAN 边界的 pipeline 端做双向转接（veth 分段或 kfuncs direct），映射丢失即丢包。从 `0.24.4` 起，它的 map 在 `state_maps` 里声明为 `preserve`。在此之前，热重启加载对象后这张 map 是空的，要等插件重新启动才写入，出口在这段时间里不通：装有六个插件时，一条已建立的 TCP 连接停 3.4 秒，现在是 34 毫秒（`scripts/plugins-box/run.sh together`）。
- 出口要靠用户在出向 NAT 里选 `veerwgN` / `veervpnN` 边界才有流量。
- 代理核心：分享链接生成"节点 + direct"配置，或原生 JSON（删掉监听、控制、实验、endpoints）。
- 核心管理：Mihomo / sing-box 官方 Release 下载、校验、切换、回滚（宿主二进制仓库，raw / gzip / tar.gz）。

## 2. 第一期

### 2.1 出口目标与原生分流

#### 2.1.1 每个出口自动声明为出口目标

插件声明资源 `egress_target_plans`（宿主约定资源，见 PLUGIN.md"出口目标"）。出口租约生效时写一条，拆除时删除：

```json
{"egress_id": 64001, "out_interface": "veervpn1", "out_source_ip": "10.78.1.1", "redirect_mode": "prepared_l2", "remark": "VPN hk"}
```

- `egress_id = 64000 + slot`（slot 1..8，全驱动唯一），记录 key 为出口 key。这段编号（64000..64999）是 vpn_core 的约定，写进 PLUGIN.md 的编号约定；`64999` 永不声明，用作"黑洞"（见 fail-closed）。
- `out_interface` 是 WAN 边界的本机端（`veerwgN` / `veervpnN`），`out_source_ip` 是该出口的 WAN IPv4（WG 为隧道地址，代理为内部 /32）。
- 出口暂停（核心重启、TUN 重建、前级未就绪）时记录保留：边界还在，包进入边界后由 `tunnel_adapter` 因映射被撤而丢弃；边界消失时宿主把目标标为 `down` 并丢包。两种情况都不会回落到默认 WAN。
- 以前"在出向 NAT 选 VPN 边界"的用法继续可用，不迁移。

#### 2.1.2 分流规则

新资源 `steering`，只有一条记录 `plan`（整体校验、整体生效，便于一次算出驱逐集合）：

```json
{
  "interfaces": ["br-lan"],
  "bypass": ["192.168.0.0/16", "10.0.0.0/8", "fd00::/8"],
  "bypass_sets": [{"file": "geoip-cn.srs"}, {"file": "GeoIP.dat", "value": "cn"}],
  "rules": [
    {"id": "r1", "match": "mac", "value": "aa:bb:cc:dd:ee:01", "action": "exit", "exit": "hk", "ipv6": "block", "enabled": true, "remark": "电视"},
    {"id": "r2", "match": "source", "value": "192.168.1.64/27", "action": "exit", "exit": "us", "ipv6": "block", "enabled": true},
    {"id": "r3", "match": "source", "value": "192.168.1.70", "action": "direct", "enabled": true},
    {"id": "r4", "match": "interface", "value": "br-guest", "action": "exit", "exit": "hk", "ipv6": "allow", "enabled": true}
  ]
}
```

- `match`：`interface`（整个入口接口）、`mac`（源 MAC）、`source`（源 IPv4/IPv6 地址或 CIDR）。`action`：`exit`（拉入 `exit` 指定的出口）或 `direct`（排除，走原本的出向 NAT，用作绕过名单里的设备）。
- 优先级：MAC > 源地址（最长前缀）> 接口。VLAN 的帧（标签 ID 不为 0）在 VLAN 自己的接口上分流，不在它的下层接口上。命中 `direct` 即停止。接口规则之间，网桥成员口自己的规则先于网桥的规则，与先后顺序无关。
- `interfaces`：MAC / 源地址规则生效的入口接口（通常是 LAN 网桥）；接口规则的接口自动加入。有成员口的网桥在成员口上分流：网桥上的出向 NAT 由 Veer Core 展开到成员口，IPv4 在成员口就被 NAT 转发，到不了网桥本身。插件读宿主的链路列表（`master_name`）展开网桥，Hook 绑在成员口，接口规则为网桥和每个没有自己规则的成员口各写一条；成员口（包括规则或 `interfaces` 直接写明的成员口）在 `steer_ports` 里记着网桥的 MAC，Hook 只处理发往路由器（网桥 MAC）的帧，网桥在两个 LAN 设备之间交换的帧不分流、不计数、不丢 IPv6。例外是直接写明的成员口，它的网桥除链路本地地址外没有别的地址，例如 Proxmox VE 放在带防火墙的客户机前面的那个：这时路由器在网桥的另一个口后面，MAC 也不同，所以在网桥得到地址之前，Hook 处理那里的每一个帧，方案同时写了这个网桥时也一样。针对这种网桥本身的规则什么都匹配不到，应该写客户机所在的口。成员口变化触发 `net.link` 事件，下一次同步重新绑定。
- `bypass`：目的地址绕过名单，命中的包不选出口（走原本的出向 NAT）；发往本机和本地网络的包 Veer Core 本来就不换出口。
- `bypass_sets`（`0.20.0`）：内容也进绕过名单的规则集文件，例如 geoip cn，见 4.11。没有规则集时不存这个字段。
- `ipv6`：支持三种模式：
  - `block`（默认）：目的为全局单播（`2000::/3`）或 NAT64（`64:ff9b::/32`，`0.24.4` 起；有些线路上它代表 IPv4 互联网）且不在 `bypass` 里的 IPv6 包在 Hook 里首包丢弃（不建 flow/缓存），防止从默认 WAN 泄露。
  - `route`（SDK contract 33，`dataplane.egress_targets.ipv6_route.v1`）：原生 IPv6 随 TUN / 双栈出口分流。插件对支持 IPv6 的出口（Mihomo / sing-box / Xray / TUN 及带 IPv6 地址的 WireGuard）在 `egress_target_plans` 声明 `"ipv6": {"mode": "route"}`，并为托管核心 TUN 分配内部 ULA 地址（`fdfe:dcba:9876:<slot>::1/126`）；`tc_steer` 对命中 `STEER_F_ROUTE_V6` 的全局单播 IPv6 调用 `veer_policy_select_egress(egress_id, 0)`（出口缺失黑洞 `64999` 时仍首包 `TC_ACT_SHOT` 保持 fail-closed），由 Veer Core 经每出口内核路由表（含 `unreachable default` fail-closed）路由进 TUN。
  - `allow`：不阻断、不换出口，照常走主路由 IPv6。
  ND、链路本地、ULA 和发往本机的 IPv6 不受影响（本机自己的全局地址，从 `0.24.0` 起，在分流接口上的才是这样，见 4.15）。IPv6 包按源 MAC、IPv6 源前缀和入口接口找规则。
- 旧版 `group` / `next_group` 字段在升级到 `flow_cache: "new_flows"` 后不再分配（输入时兼容忽略、保存时省去），避免阻断 TC 连接缓存。
- 上限 255 条规则（比源地址 map 的容量少一条：Linux 6.13 以前，满了的 LPM trie 不接受任何修改）、64 个 bypass 前缀、16 个直连规则集、8 个入口接口、256 个网桥成员口、1024 个带接口规则的接口和成员口。新方案会漏掉现行方案没有漏掉的端口时，保存前就被拒绝（`steer_too_many_ports`）。
- 方案生效期间网桥可能长到 map 放不下。这时 Hook 仍在每个口上运行，MAC 和源地址规则到处有效，索引最小的口得到条目。在 `steer_links` 里没有条目的口，没有自己规则的客户端走默认上联；在 `steer_ports` 里没有条目的口仍然分流，但被阻断的 IPv6 在 LAN 设备之间也会被阻断。插件把这种情况记为错误日志，内容不变时只记一次；`steering_get` 列出前一种口。

动作：`steering_get`（runtime_query，返回 plan、可选接口、各出口目标状态、`flow_cache: "new_flows"`，`missing` 为不存在的接口、`missing_exits` 为规则指向但未应用的出口，`unsteered` 为接口规则在 map 里放不下的接口和成员口）、`steering_apply`（runtime_apply，校验并保存、写 map、驱逐受影响 flow）、`steering_stats`（runtime_query，返回 `flow_cache: "new_flows"` 及按出口目标汇总的双向计数）。只读模式下宿主拒绝 `steering_apply`。

#### 2.1.3 数据面：`vpn_steer` 对象（3a `flow_cache: "new_flows"`）

eBPF 对象 `vpn_steer.o`（与 `tunnel_adapter` 分开，kfuncs 变体无关），仅保留单个 `pre_forward` 程序以保持 TC 连接缓存开启（见 `docs/FLOW-CACHE-HOOKS.md`）：

| 程序 | pipeline_attach | 作用 |
| --- | --- | --- |
| `tc_steer` | `steer`：forward / ingress / priority 150 / `policy: ["egress"]` / `flow_cache: "new_flows"` / `binding_required` | 仅在新连接首包（及未缓存包）的 LAN 入口分类并写入出口目标；按规则首包丢弃泄露的 IPv6（不建 flow 也不建缓存） |

说明：原 `tc_steer_reply`（`steer-reply`、`post_reply`）与 `policy: ["accounting"]` 已移除——宿主规定 `new_flows` Hook 不能声明 `accounting`，且接口上存在任何非 `new_flows` 或 reply 方向 Hook 都会关闭该接口的 TC 连接缓存。升级时插件会自动删除旧版遗留的 `hook_bindings/steer-reply` 记录。

私有 map（插件经 `ebpf.mapTransaction` 一次性写入）：

| map | 类型 | 键 → 值 |
| --- | --- | --- |
| `steer_links`（`0.24.1`） | HASH 1024 | 接口或网桥成员口的 ifindex → choice |
| `steer_ifaces` | HASH 64 | `steer_links` 前面若干条的副本。`0.24.0` 及以前的版本只认识这个 map；`steer_links` 里查不到的接口，Hook 再查这里 |
| `steer_ports` | HASH 256 | 网桥成员口 ifindex → 网桥 MAC |
| `steer_macs` | HASH 256 | MAC → choice |
| `steer_src_v4` / `steer_src_v6` | LPM_TRIE 256 | 源前缀 → choice |
| `steer_bypass_v4` / `steer_bypass_v6` | LPM_TRIE 65536 / 32768（`0.20.0` 之前都是 64） | 目的前缀 → 1（名单里写的）或 2（来自规则集） |
| `steer_proxy_v4` / `steer_proxy_v6`（`0.21.0`） | HASH 32768，按需分配 | 地址 → 到期时刻（CLOCK_MONOTONIC 纳秒），由 dns_core 写，见 4.12 |
| `steer_own_v6`（`0.24.0`） | HASH 256 | 路由器在分流接口上的全局 IPv6 地址 → 1，见 4.15 |
| `steer_config` | ARRAY 2 | 0：控制面最后写的代数；1：直连表的指纹 |

这些 map 都在 `state_maps` 里声明为 `preserve`：对象重新加载和守护进程热重启时保留内容，不用重写几万条，中间也没有空表的时候。从 `0.24.0` 更新时 `steer_links` 是空的，插件要等对象加载后才能写它；在那之前接口规则都在 `steer_ifaces` 里，所以没有客户端绕过出口。回退到 `0.24.0` 之后，前 64 个接口和成员口同样如此；那个版本放不下更多，其余口上没有自己规则的客户端走默认上联，直到再次更新插件。`scripts/vpn-box/run.sh update` 在测试机上用一个旧版本检查更新、回退和重启。

`choice = {egress_id, reserved0, flags, reserved1}`，`flags` 有 `DIRECT`（`0x1`）、`BLOCK_V6`（`0x2`）、`ROUTE_V6`（`0x4`）。规则指向的出口不存在（被删、未应用）时，`egress_id` 写黑洞 `64999`：IPv4 由 Core 找不到目标直接丢弃，IPv6 在 `ROUTE_V6` 下由 `tc_steer` 直接返回 `TC_ACT_SHOT`，双向均不回落。

成本：没有启用的规则时 `steer` 绑定记录为禁用，Hook 不挂载，数据路径零变化。有规则时只在**新连接首包**（以及规则变更触发 `dataplane.flows.evict` 后的重建首包）执行一次 tail call 和几次 map 查找（没有规则匹配的客户端五次，最多八次）；已建立连接直接走 Veer Core 的 TC `flow_cache` 快路径，开启 VPN 分流的 LAN 口不再让出连接缓存。与 `multiwan`（priority 110、`flow_cache: "new_flows"`）共用 LAN 口时，`vpn_steer` 排在 priority 150，按后写优先覆盖指定设备的出口，且两者共同保持该 LAN 口的 TC `flow_cache` 开启。

#### 2.1.4 生效、驱逐与 fail-closed

`steering_apply` 与出口变化时：

1. 规则编译成 map 条目，与当前 map 对比后写入，每个事务最多 256 个操作：先写新、后删旧，最后写代数。新旧两份放进去后不剩空位的 map 先删旧。
2. 计算受影响的客户端：新增、删除或改变了出口 / 动作 / IPv6 策略的规则。按规则类型调用 `dataplane.flows.evict`：MAC → `{client_mac}`，源地址 → `{client_ip}`，接口 → `{in_ifindex}`（网桥连同各成员口：flow 记的是进入的成员口；`0.24.1` 起，宿主支持列表时（`dataplane.flow_evict.interfaces.v1`）全部放在一次调用里，因为每次调用都要遍历整张 flow 表）。`bypass` 变化时驱逐所有启用的 `exit` 规则的客户端。下一包按新策略重新建 flow。
   `bypass_sets` 变化和 `bypass` 一样处理；同一个规则集的内容更新不驱逐，已有连接留在原来的路上，新连接按新表走。
   分流网桥增减一个成员口时，规则的选择没有变，只驱逐这个口的 flow（`0.22.3` 起；之前会连同其他成员口一起驱逐）：新加入的口要驱逐，因为 Hook 挂上之前从这里进来的连接走了默认 WAN；离开的口也要驱逐。过滤条件一律用 `{in_ifindex}`（`0.24.0` 起）：驱逐时这个口的名字可能已经不在。MAC 和源地址规则的过滤条件还带上客户端。为此插件的 KV 记录 `steer_state` 把各规则的选择（`selectors`）和它们生效的接口（`places`，序号 → ifindex；`0.24.0` 及以前是名称 → ifindex）分开保存。`scripts/vpn-box/ports.py` 在测试机上用保持打开的连接检查这一点。
   以前写过的条目不见了时，它们的客户端也要驱逐，因为这段时间里流量绕过了出口。冷启动会清空 map，就属于这种情况。所以插件接手时，或者发现 map 是空的，先同步分流、再恢复或修复出口：出口还没起来时，它的客户端先丢包。map 完好时（例如热重启之后）只读不写，也不驱逐。
3. 出口删除、重建（目标内容变化）由宿主清理该目标的 flow；出口暂停时 flow 保留但丢包，恢复后继续。

fail-closed 汇总：出口不存在 → 黑洞；出口暂停 → 适配器丢包；边界消失 → 目标 `down` 丢包；被拉入出口设备的公网 IPv6 → Hook 丢弃。已知边界：没有命中任何出向 NAT 的包，Core 不处理、交给内核，出口选择不起作用（宿主 ABI 只在命中出向 NAT 时换出口）——设备要能上网本来就需要出向 NAT；插件停用时 Hook 随之卸下，流量回到默认 WAN（这是停用的本意）。路由器自身的 DNS（设备把路由器当 DNS）仍经路由器自己的上联解析，除非 dns_core 打开了跟随出口（4.15）。

#### 2.1.5 统计

- 按出口：`dataplane.egressTargets.list()` 里每个目标的 `bytes_in / bytes_out / active_flows`（由 Veer Core 在规则 ID `0xFFFF0000 | egress_id` 上直接维护，与 TC `flow_cache` 兼容）。
- 原按规则 per-packet 记账（`dataplane.accounting.read` + `steer-reply`）已因 `flow_cache: "new_flows"` 约束下线；`steering_stats` 返回 `flow_cache: "new_flows"`、`rules: []` 及 `targets`。
- 需要权限 `dataplane.flow_evict`（`dataplane.egressTargets.list` 接受 `dataplane.flow_evict`，不再需要 `dataplane.accounting_read`）。

#### 2.1.6 WebUI

新"分流"页签：入口接口选择、规则表（类型 / 值 / 动作 / 出口 / IPv6 / 备注 / 启用 / 去程 / 回程 / 速率）、绕过名单、直连规则集（4.11）、保存并应用。出口卡片显示其出口目标状态（`running` / `down` 及原因）与流量。只读时保存按钮锁定。

### 2.2 角色：出口、服务、WireGuard 服务端

profile 新增 `role`：

| role | 驱动 | 含义 |
| --- | --- | --- |
| `exit`（默认，旧配置不变） | 全部 | 现有 TUN/WG 出口；代理核心可同时带入站监听 |
| `service` | mihomo / sing_box / xray | 只跑核心与入站监听，没有 TUN、WAN 边界、slot 和出口目标；出站按核心配置（可选上联接口） |
| `server` | wireguard | WireGuard 服务端：多 Peer，客户端配置与二维码 |

`service` 与 `server` 不占 slot；profile 上限从 8 提到 16（出口仍最多 8 个，受 slot 限制）。宿主每个插件最多 8 个托管进程（全局 32 个），代理出口与服务各占一个（进程 ID `vpn_<key>`），所以同时运行的代理核心合计最多 8 个；WireGuard 出口和服务端不占进程。

### 2.3 入站与完整内核配置

#### 2.3.1 存储

核心配置仍加密存于 Secret `core_<key>`。分享链接模式的格式扩展为：

```json
{"veer_proxy": 1, "driver": "sing_box", "links": "...", "selected": 0, "via": [1], "options": {...},
 "inbounds": [ ... ], "overlay": {"format": "json", "text": "..."}}
```

`inbounds` 与 `overlay` 可省略，旧记录照常读取。原生模式的 Secret 就是原生配置（JSON；Mihomo 也接受 YAML），其中的监听、dns、rules 等原样保留。

#### 2.3.2 入站表单（与核心无关的描述）

```json
{"tag": "lan-mixed", "type": "mixed", "listen": "192.168.1.1", "port": 7890,
 "users": [{"name": "u1", "password": "..."}], "udp": true}
{"tag": "vless-in", "type": "vless", "listen": "::", "port": 443,
 "users": [{"name": "phone", "uuid": "...", "flow": "xtls-rprx-vision"}],
 "tls": {"mode": "reality", "server_name": "www.example.com", "handshake": "www.example.com:443",
         "private_key": "...", "short_ids": ["0123abcd"]}}
```

类型：`socks`、`http`、`mixed`、`shadowsocks`、`vmess`、`vless`、`trojan`、`anytls`、`hysteria2`、`tuic`、`wireguard`。按核心支持情况校验（如 xray 不支持 hysteria2/tuic/anytls 入站，Mihomo/sing-box 的 wireguard 入站分别生成 `listeners` 的 wireguard / `endpoints` 的 wireguard）。TLS：`none` / `tls`（证书与私钥 PEM）/ `reality`。生成器 `inbounds.rs` 为三种核心各写一份（Mihomo `listeners`、sing-box `inbounds`/`endpoints`、xray `inbounds`），入站默认走所选节点（出口角色）或 direct（服务角色无节点时）。

安全规则：

- 无认证的 socks / http / mixed 只能监听回环、私有（RFC1918 / ULA / 链路本地）地址，防止在 WAN 上开出开放代理；
- 端口 1..65535，同一 profile 内不重复，跨 profile 同地址同端口拒绝；
- Veer 面板端口由宿主占用，核心启动失败会以 `core_exited` 显示；
- 监听 0.0.0.0 / :: 时页面提示需要防火墙放行或限制。

#### 2.3.3 叠加配置与原生配置

- 叠加配置（分享链接模式）：JSON，按对象深合并到生成结果上；数组键（rules、rule_set、listeners、proxies…）把叠加的元素放到生成元素之前，用户规则优先于生成的直连规则和 `MATCH`。
- 原生配置：sing-box / xray 为 JSON；Mihomo 为 JSON 或 YAML。YAML 按顶层键分块处理：删除保留键所在的块、追加 Veer 的覆盖块（JSON 流式写法也是 YAML），其余内容（注释、锚点、合并键）原样交给 Mihomo。
- 校验：结构检查在插件内完成；动作 `core_check` 用当前已安装的核心执行它自己的配置检查（`mihomo -t`、`sing-box check`、`xray run -test`），返回首个错误行（形似密钥的内容替换为 `[redacted]`）。`core_check` 是 runtime_query：宿主的 HTTP 动作接口只为 query 动作回传结果，它不改任何东西，只读模式下也照常可用。

保留键（无论表单还是原生，Veer 都覆盖）：

| 核心 | 覆盖 | 拒绝 |
| --- | --- | --- |
| Mihomo | `tun`（出口角色由 Veer 生成，服务角色禁用）、`interface-name`（出口角色）、`external-controller*`、`secret`、`external-ui*`、`external-doh-server` | — |
| sing-box | 类型为 `tun` 的入站换成 Veer 的、`route.auto_detect_interface` / `default_interface`（出口角色）、`experimental.clash_api`；删除 `external_ui*` | `auto_route` / `auto_redirect`，`system: true` 的 endpoint（会在宿主建接口） |
| xray | 协议为 `tun` 的入站换成 Veer 的（其 `sniffing` 移到 Veer 的 TUN 上）、出站 `sockopt.interface`（出口角色，带 `dialerProxy` 的除外）；删除 `api` 段及其 dokodemo-door 入站 | 服务角色里的 `tun` 入站 |

#### 2.3.4 内核控制 API

- Mihomo：`external-controller: 127.0.0.1:<port>`、`secret: <随机>`；sing-box：`experimental.clash_api {external_controller: "127.0.0.1:<port>", secret}`。端口从 39090..39121（32 个）分配并记在租约，secret 每次应用随机生成（`crypto.randomBytes`），存 Secret `ctl_<key>`，不出现在任何资源和状态里。
- xray 的 API 是 gRPC，第一期不开放：配置里的 `api` 段被删除，xray 档案没有控制面板（第二期再接）。
- 插件 `net_access` 增加 `{"interfaces": ["lo"], "operations": ["http"], "remote_cidrs": ["127.0.0.1/32"], "remote_ports": [39090..39121]}`。
- 恢复（重启、修复）沿用租约里的端口和存档的生效配置与 secret；显式应用在同一端口上换新 secret。入站监听端口不能落在 39090..39121，从 `0.23.0` 起也不能落在 39122..39129（4.14）。
- 动作 `core_api`（runtime_query，只放行 GET）与 `core_api_call`（runtime_apply，`read_only: "plugin"`）：按白名单转发 `{key, method, path, query, body}`。白名单：`/version`、`/configs`（GET）、`/proxies`、`/proxies/<name>`（GET/PUT）、`/proxies/<name>/delay`、`/group/<name>/delay`、`/providers/proxies[/<name>[/healthcheck]]`、`/rules`、`/connections`（GET/DELETE）、`/connections/<id>`（DELETE）。只读模式下只放行 GET 和测速（测速不改配置），切换节点、断开连接被插件拒绝。响应截到 60 KiB。宿主不回传 runtime_apply 动作的结果，所以 `core_api_call` 把核心的 HTTP ≥ 400 回答变成错误（`core_api_failed`，带核心给的 `message`），界面据此提示；GET 走 `core_api`，状态码照常在结果里。同理，`wg_peer_add`、`steering_apply`、`set_core_config` 之后界面重新读取记录、`steering_get` 或 `core_form`，不依赖动作结果。
- 面板永远只和 vpn_core 说话，控制端口不对外，WebUI 拿不到 secret。

#### 2.3.5 WireGuard 服务端

profile（`driver: "wireguard", role: "server"`）：`listen_port`（必填）、`addresses`（服务端隧道地址，如 `10.66.0.1/24`）、`peers[]`（`name`、`public_key`、`allowed_ips`（客户端 /32、/128）、`preshared_key_secret`、`keepalive`）、`endpoint_host`（客户端连接用的公网地址或域名）、`client_dns`、`client_allowed_ips`（默认 `0.0.0.0/0, ::/0`）、`masquerade`（客户端经本机上网时做源地址转换）。

- 接口 `vwg<key>`，以 alias 标记归属；普通三层接口，不接 WAN Core，不挂 `tunnel_adapter`，不占 slot。
- `wg_peer_add`（runtime_apply）：插件用 `wg genkey` 生成客户端密钥，私钥存 Secret `wgc_<key>_<n>`，分配下一个空闲隧道地址；也可只填客户端提供的公钥（不存私钥）。`wg_peer_remove`、`wg_peer_config`（runtime_query，返回含私钥的客户端配置文本，同"核心日志"一样属于显式读取凭据）、`wg_peer_forget_key`（删除存档私钥）。
- 二维码在页面里用 `ui/qr.js` 生成（纯 JS，字节模式，纠错 M），不经网络。
- `masquerade`：插件维护一张自己的 nftables 表 `inet veer_vpn_<key>`（表注释为归属标记），只有 postrouting 一条对隧道网段、出接口不是本隧道的 masquerade；拆除时按注释核对后删除。
- 宿主防火墙需要放行 UDP 监听端口；页面提示。

### 2.4 xray 驱动

- 安装：`XTLS/Xray-core` 官方 Release，资产 `Xray-linux-{64|32|arm64-v8a|arm32-v5|mips32|mips32le|mips64|mips64le|riscv64|loong64}.zip`，取包内 `xray`（32 位 MIPS 取包内的 `xray_softfloat`，与另两种核心选软浮点一致），`check_args ["version"]`。zip 不支持 zip64、加密与链接，成员按中央目录的大小与 CRC-32 校验。包内的 geoip.dat / geosite.dat 不安装：原生配置里用 `geoip:` / `geosite:` 规则需要自备数据文件。宿主二进制仓库新增 `zip` 格式（只解出 `archive_path` 指定的一个常规文件，deflate / stored），feature `control.process_binaries.zip.v1`；旧宿主上安装 xray 返回 `[core_format_unsupported]`。
- 启动：`xray run -format json -c {config.json}`。Xray 只读带已知扩展名的配置文件（给了 `-format` 也一样），宿主原来写的 `config` 没有扩展名；宿主新增 `{config.json}` 占位符（`control.process.config_json.v1`，契约 23），把私有配置文件命名为 `config.json`。缺少这个 feature 的宿主上 Xray 出口报 `core_format_unsupported`。
- 出口：xray v26 起的 TUN 入站 `{"protocol":"tun","settings":{"name":"vtun<key>","mtu":1420,"gateway":["198.18.<slot>.1/30"],"autoOutboundsInterface":"<上联>"}}`，不设 `autoSystemRoutingTable`（不改宿主路由）。没有 GSO，边界走分段路径。
- 分享链接：vless / vmess / trojan / shadowsocks 生成 xray 出站（`vnext`/`servers`、`streamSettings`：tcp / ws / grpc、tls / reality）；链式代理用 `sockopt.dialerProxy`；出口角色给每个出站写 `sockopt.interface`。hysteria2 / anytls 链接、HTTP/2 传输（xray 已移除，改用 XHTTP 需写原生配置）和 aes-192-gcm 在导入时报错，页面与插件两份实现给出同样的提示。
- 直连网段 / 域名、DNS 接管生成 xray `routing.rules` 与 `dns`，与另两种核心语义一致：xray 自身的解析器（tag `veer-dns`）直连问引导 DNS，开启 DNS 接管时改为经节点问远端 DNS，客户端的 53 端口流量交给 `dns` 出站；域名直连需要嗅探，生成配置带一个只含 `sniffing` 的 `veer-vpn` 占位 TUN 入站，驱动把它移到 Veer 建的 TUN 上。
- 入站：socks / http / mixed（Xray 的 mixed 就是它的 socks 入站，同时应答 HTTP 代理）/ shadowsocks / vmess / vless（含 reality）/ trojan / wireguard。Xray 对来自 VLESS / VMess / Trojan / Shadowsocks / WireGuard 等服务端入站的连接，freedom 出站默认拦截私网和保留地址（Xray 自身的安全策略，见其 `finalRules` / `firewall`）；TUN、socks、http 入站不受影响。插件不放开这条默认：要经 Xray 服务端入站访问家里的局域网，在原生配置里给 direct 出站写允许规则。
- 控制 API：见 2.3.4。

### 2.5 清单、权限、兼容

- `compatibility.features` 增加 `dataplane.policy.v1`、`dataplane.egress_targets.v1`、`dataplane.flow_evict.v1`（迁移到 `flow_cache: "new_flows"` 后移除 `dataplane.accounting.v1`）；`control.process_binaries.zip.v1` 不列为必需（运行时判断）。
- `permissions` 增加 `dataplane.flow_evict`、`crypto`（控制 API 的密钥用 `crypto.randomBytes` 生成）；迁移到 `new_flows` 后不再需要 `dataplane.accounting_read`；`net_access` 增加 loopback 控制端口。单元测试核对源码里调用的每个宿主方法都在清单权限之内（FakeHost 不检查权限）。
- 资源：`hook_bindings` 上限 2 → 4，`profiles` 上限 8 → 16，新增 `steering`、`egress_target_plans`。
- `profiles` schema 增加 `role`、`controller`、`endpoint_host`、`client_dns`、`client_allowed_ips`、`masquerade`、peer 的 `name`，driver 增加 `xray`。
- 升级：0.14.0 的租约照常读取；首次 reconcile 为已应用的出口补写出口目标记录，不重建出口。

### 2.6 测试

| 层 | 内容 |
| --- | --- |
| Rust 单元 / FakeHost | 规则校验与编译、map 条目、驱逐集合、分组分配、出口目标记录随应用 / 拆除 / 删除变化；入站生成（三核心 × 各类型）、叠加合并、保留键覆盖、Mihomo YAML 分块；控制 API 白名单与只读；WG 服务端 peer 增删、配置文本、nft 表；xray 安装请求、配置生成；宿主 zip 解包 |
| node（`npm test`） | share.js 与 Rust 生成结果一致（含 xray）、qr.js 编码对照、分流规则页面模型 |
| Playwright | VPN 页：分流页签增删规则、只读锁定、WG 服务端 peer 与二维码、入站表单 |
| 测试机 root netns | 分流（MAC / 源 / 接口 → 出口，direct 排除，bypass）、改规则后 evict、出口删除 / 核心停止时 fail-closed（无泄露抓包）、IPv6 block、accounting 双向计数、Mihomo / sing-box 入站可用、xray 出口与入站、WG 服务端客户端连通 |

## 3. 实现拆分（第一期）

| 步骤 | 内容 |
| --- | --- |
| 1a | `vpn_steer.bpf.c`、清单、出口目标记录、分流资源与动作、map 编译、驱逐、统计 |
| 1b | 分流页签与出口卡片的目标状态 |
| 1c | 角色、入站生成、叠加 / 原生配置放开与保留键、`core_check` |
| 1d | 控制 API 分配与代理动作 |
| 1e | WireGuard 服务端、`qr.js` |
| 1f | 宿主 zip 格式、xray 驱动 |
| 1g | 测试、测试机验证、文档（README、PLUGIN.md 编号约定） |

## 4. 第二期（设计及 `0.16.0` 实现状态）

### 4.1 订阅与节点管理（`0.16.0` 已落地核心能力）

- **已实现**：
  - 资源 `subscriptions`：`{name, user_agent, interval_hours, interface?, via_exit?, filter{include, exclude, types}}`；原始订阅 URL（可能内嵌凭证）与解析后的节点凭证全部存入宿主加密 Secret（`sub_url_<key>`、`sub_nodes_<key>`），公共资源仅保留脱敏节点摘要与 `has_url` 标记。
  - 下载经宿主 `net.http.request`，可选直连物理上联或经已应用出口边界（`via_exit` 绑定 `plan.local` 与出口源 IP）；支持 Base64 / 分享链接列表 / Clash YAML `proxies:`（流式与块式）/ sing-box JSON `outbounds` 解析，并按内容生成跨改名稳定的节点 ID 及驱动兼容性标注（`mihomo` / `sing_box` / `xray`）。
  - 解析响应头 `subscription-userinfo` 得到 `upload` / `download` / `total` / `expire` 并在订阅页展示进度条与到期时间。
  - 定时更新使用一次性定时器 `vpn_sub`，失败时保留上一版节点库并按指数退避重试（1 分钟起，上限 1 小时），错误消息对 URL 脱敏。每次刷新开始前先存下次重试的时间，所以让工作进程中途退出的、或者结果存不下的刷新，都和失败一样等到退避时间再试（连续两次让工作进程退出后，页面显示为失败）。一次响应最多检查 4096 条链接，保留 128 个节点、合计 256 KiB 的链接；解析后要占用约 128 MiB 以上内存的 JSON 会被拒绝。
  - 动作 `sub_list` / `sub_save` / `sub_refresh` / `sub_delete` / `sub_apply_to_profile`（完整尊重 `read_only` 模式）；`sub_refresh` 成功后自动同步引用该订阅的受管 profile 配置，并重新应用运行中的受影响出口/服务。
  - `sub_list` 不带节点列表，只给 `node_count`：32 个订阅各 128 个节点就会超过宿主 64 KiB 的查询结果上限，整个列表读取失败。页面点“节点列表”时以 `{"nodes": <订阅 key>}` 再读一次，只有这个订阅带前 50 个节点，页面写明“显示前 N 个，共 M 个节点”。记录里也只保存这些节点，名称很长、会超出 `max_record_bytes` 的 32 KiB 时更少；全部节点的链接在 `sub_nodes_<key>` 里。
- **SDK 契约 v29 适配与边界说明**：
  - 已升级为运行时检测 `control.http_large_response.v1`（v29），支持完整 8 MiB `max_response_bytes` 并显式传 `"response_body": "text"`（旧宿主优雅回退 4 MiB + `"text"`），解除此前 1 MiB 插件侧上限。
  - 节点库更新当前通过重新应用受影响 profile 生效，尚未走 Mihomo 控制 API `PUT /configs?force=true` 热加载（避免破坏 `core_api` 白名单边界；sing-box 亦无热加载 API）。

### 4.2 策略组与批量测速（`0.16.0` 已落地 Mihomo / sing-box）

- **已实现**：
  - `coreconf::normalize_groups` 与 `generate_with_groups` 支持在 Mihomo（`select` / `url-test` / `fallback` / `load-balance`）和 sing-box（`selector` / `urltest`）生成完整策略组；Xray 明确返回 `groups_unsupported_driver` 并允许仅导入兼容节点。
  - 控制 API 面板升级为分组卡片视图：支持可调测速超时、按策略组调用 `/group/<name>/delay` 批量测速（失败时自动回退并发 8 逐节点测速）、延迟色标芯片与一键点击切换节点（只读模式锁定切换）。
- **与 `docs/PLUGIN-P2-EVAL.md` 对照说明（Xray API）**：
  - 宿主明确不做 `net.grpc`（评估见 `docs/PLUGIN-P2-EVAL.md` §3）；若后续需要 Xray 动态统计或低频管理，可直接在插件侧经 `process.exec` 调用 `xray api` 子命令，或通过 Xray 自带 HTTP `metrics` 端点以 `net.http.request` 轮询。

### 4.3 连接、规则、日志（已完成 v30/v31 契约适配）

- **已实现**：
  - 活跃连接：`GET /connections` 支持页面可见时每 2 秒自动轮询（`document.visibilityState` 感知），展示域名/IP、命中规则（`rule` / `rulePayload`）、出站链、按差值计算的实时上下行速率与关键字筛选，非只读模式下支持单条或全部断开。
  - 命中规则查看与可视化规则叠加：控制 API 面板内置可筛选的 `/rules` 查看器；表单叠加区新增可视化规则添加器（`DOMAIN-SUFFIX` / `DOMAIN` / `DOMAIN-KEYWORD` / `IP-CIDR` / `RULE-SET`），按当前核心格式（Mihomo `rules` / sing-box `route.rules` / Xray `routing.rules`）生成叠加 JSON。
  - **v30 持久工作目录（`control.process.work_dir.v1`）**：运行时检测到宿主支持后，`start_core` 为托管核心传递 `work_dir: true` 并改写参数（Mihomo `-d {work_dir}`、sing-box `-D {work_dir}`、Xray 工作目录切至持久目录），使 Mihomo `rule-providers` 与 sing-box `rule_set` / `cache_file` 跨重启与热重启持久化；`delete_profile` 删除托管配置时自动调用 `process.clearWorkDir` 释放目录配额。
  - **v31 增量日志游标（`control.process.logs_cursor.v1`）**：`core_logs` 接受可选 `since` 参数并透传至 `process.logs(id, {since})`，返回增量 `stdout`/`stderr`、新游标 `next` 与 `reset` 标志；WebUI 日志查看器原地追加增量片段（遇 `reset` 重置缓冲区）且保持筛选输入框焦点不丢失。
- **与 `docs/PLUGIN-P2-EVAL.md` 对照说明（DNS 跟随出口）**：
  - 直连公网 53 的 DNS 流量已随 `veer_policy_select_egress` 走代理出口并被核心 `dns-hijack` 接管；针对发往路由器本机 53 端口的查询，宿主评估不引入 TC 本机 DNAT（见 `docs/PLUGIN-P2-EVAL.md` §1），改由 `dns_core` 在插件侧完成：按终端匹配，并读取 `vpn_core` 公布的分配（4.15）。

### 4.4 规则集、本地核心与大列表（`0.17.0`，SDK 契约 35）

- **文件区**：`plugin.json` 声明 `control.files` 两个区：`cores`（256 MiB × 4，页面 `list/put/delete`）与 `rulesets`（128 MiB × 128，`list/get/put/delete`），两者的 `verify_action` 都是 `file_verify`（`runtime_query`）。宿主负责流式落盘、SHA-256、原子替换与配额；`file_verify`（`src/files.rs`）按名字与魔数判断内容：核心为 ELF / gzip / zip，规则集按扩展名分别检查 zstd 头、`SRS` 头、UTF-8 文本、JSON 对象、`.dat` 的 protobuf 首字节和 MaxMind 元数据标记；地理数据只接受规范文件名。删除规则集前扫描所有出口保存的配置，仍被引用则拒绝（`ruleset_in_use`）。
- **本地核心**：`core_import({driver, name, version?, member?})` 调用 `process.binaryInstall({file: "cores/<name>", ...})`，宿主解包、核对架构与版本命令；插件随后总是删除上传文件。版本号缺省为 `local-<sha256 前 12 位>`。
- **经出口下载**：`core_install` 的 `via_exit` 取该出口的本地接口与源地址（与订阅拉取共用 `exit_route`），以 `interface` / `source_ip` 交给 `process.binaryInstall`；`net_access` 的 `http` 覆盖出口的本地接口 `veervpn*` / `veerwg*`，常见的 WAN 上联（`eth*`、`en*`、`wan*`、`ppp*`、`pppoe*`、`vlan*`、`bond*`、`team*`、`br*`、`vmbr*`、`wl*`、`wwan*`、`usb*`）和 wan_core 的 `veerwan*` / `veerlocal*`（PPPoE 等分段接入时本机流量走 `veerlocal0`）；`lo` 只允许核心控制 API 的端口，不用 `*`。
- **规则集分流**：`set_core_config` 的 `rule_sets` 为 `[{file, target, value?, behavior?}]`，最多 64 行，保存在核心配置里；`PROXY` 表示最终规则的去向。生成配置时插在直连规则之后、最终规则之前：Mihomo 生成 `rule-providers`（`type: file`、`path: ./veer-rulesets/<file>`）与 `RULE-SET` / `GEOSITE` / `GEOIP` / `IP-ASN` 规则，`GeoIP.dat` 打开 `geodata-mode`；sing-box 生成 `route.rule_set`（`type: local`）与 `route` / `reject` 动作规则。缺少嗅探时自动加入。
- **下发**：`start_core` 在有持久工作目录时扫描生成后的配置，把引用的 `veer-rulesets/<name>` 和 Mihomo 用到的地理数据作为 `process.start` 的 `files` 交给宿主复制进工作目录（≤ 32）；引用了未上传的文件时报 `ruleset_missing`。
- **控制 API**：`src/api_page.rs` 把核心的整表回答裁成一页（≤ 56 KiB）：连接与规则筛选、排序、分页并保留总数，代理去掉延迟历史，长字段截断；失败分为 `core_api_unreachable` / `core_api_timeout` / `core_api_too_large` / `core_api_failed`。这些都是 handler 自己返回的业务错误，宿主不计入熔断。
- **连接列表的显示（`0.17.2`）**：连接列表是一张表（`role=table`，带表头“目标 / 来源、链路与规则 / 流量与速率 / 操作”）。列宽由整张表共用（列表是 grid，每行是它的 subgrid），所以哪一行的流量文案更长，整列一起变宽，各行左边界对齐；来源、链路与规则在自己的列里换行，不挤压其他列。流量列分两行（累计、速率），用等宽数字（`tabular-nums`）。速率按两次刷新的实际间隔算，所以是小数：小于 1 KiB/s 时取整到字节，以上保留一位小数；测速延迟也取整。手机宽度下每行竖排，不显示表头。策略组列表和 WireGuard 客户端列表用同样的共用列。测试：Playwright“VPN connection list rounds rates and lines up its columns across rows”。
- **测试**：`src/tests.rs`（规则集进配置和工作目录、原生配置引用、校验与占用保护、导入后删除上传、经出口下载）、`test-model.test.js`（文件识别、文件名、片段）、Playwright“VPN rule sets and local cores go through the plugin file areas”与“VPN control API refreshes connections in place…”。

### 4.5 卡片显示策略组实际选用的节点（`0.17.1`，热升级兼容 `0.17.2`）

- 有策略组的分享链接导入（如订阅套用 `select_auto` 生成的 Proxy / Auto），应用时 `applied_<key>` 除 `node`（`nodes[selected]`，订阅套用后为第 0 个）外还记下主策略组 `group`：`groups` 的第一个，即生成配置最终规则（Mihomo `MATCH`、sing-box `route.final`）的去向。没有策略组的导入（单节点、Xray）记 `group: ""`（`0.17.2` 起），原生配置不记，行为都不变。
- 热升级兼容（`0.17.2`）：`0.17.1` 之前的应用写下的 `applied_<key>` 没有 `group` 字段。`inspect` 遇到这种记录（有 `node`、核心是 Mihomo / sing-box / Xray）时，从运行中计划的 `config_secret` 读已保存的配置，用 `coreconf::primary_group` 解析主策略组，再照常读控制 API。所以热升级后不用重新应用，卡片也显示实时节点；下次应用写下 `group`，之后不再读配置。已保存的配置在上次应用后改过时，核心里没有这个组，控制 API 返回 404，卡片退回应用时的 `node`。策略组名可以是中文和 Emoji，百分号编码后的控制 API URL 常超过 64 字节，需要宿主按 URL 自己的上限（4096 字节）检查（v0.7.0 起的宿主）。
- `inspect` 在出口已应用、核心开了控制 API 时，从主策略组起逐级读 `GET /proxies/<name>`（每级 ≤ 1 MiB、2 s 超时，最多 8 级），沿 `now` 解析到最终节点：`{name, type, group, path, live: true}`，`path` 是经过的策略组（如 `["Proxy","Auto"]`），`type` 换成页面的协议名（`Shadowsocks` → `ss`）。`load-balance` 没有单一选择，停在该组；组间成环时停在回头的那一组。核心不可达、超时或返回非 200 时退回应用时的 `node`。
- 页面每 15 秒的 `inspect` 原地更新卡片和详情里的“节点”（`节点 · 协议 · 策略组 Proxy → Auto`）；控制 API 面板切换节点成功后立即重读一次，不等下一轮。
- 测试：`inspect_names_the_node_the_strategy_groups_chose`、`inspect_keeps_the_applied_node_without_strategy_groups`、`inspect_resolves_the_group_of_a_record_from_before_0_17_1`（`src/tests.rs`），`test-model.test.js` 的 `nodeLabel`，`dashboard.spec.js` 的 VPN 页面用例（卡片显示 PROXY → AUTO 的落点，切换后立即更新）。

### 4.6 核心管理页与规则集远端更新（`0.18.0`）

- **核心管理页**：左侧 Mihomo / sing-box / Xray 卡片直接显示状态（已安装 / 安装中 / 安装失败 / 未安装）和当前默认版本；打开页签时并行读三个核心的 `core_status`，没有手动选过时聚焦第一个已安装的核心。右侧依次是摘要（名称、状态、默认版本、上一版本、进度）、“已安装版本”区块（下拉框和“设为默认 / 回滚上一版本 / 删除版本”，没有任何版本时整块隐藏，没有上一版本时不显示回滚）、“安装新版本”区块（“在线安装 / 上传本地核心”两个平级的分段切换，各自的按钮紧跟各自的字段）。所有按钮行左对齐，不再撑满卡片宽度。
- **远端规则集**：资源 `ruleset_sources`（每插件最多 64 条，`url` 是 `secret_fields`，HTTP / 页面读到的是 `__redacted__`，页面只显示去掉查询串的 `url_display`）。字段：`name`（规则集文件名，与上传文件同一命名规则）、`url`（http / https，没有用户名密码、`#` 片段和空白，最长 2048）、`via_exit`（空为直连，或已应用出口的 key）、`interval_hours`（0–168，0 只手动更新，默认 24），以及运行结果 `state`（never / ready / error）、`last_checked_at`、`last_updated_at`、`last_error`、`bytes`、`sha256`、`next_update_at`、`consecutive_failures`。
- 动作：`ruleset_source_save`（新建或修改；URL 留空保留原 URL）、`ruleset_source_delete`（只删远端设置，文件保留；页面的“删除”先删文件再删设置）、`ruleset_update`（立即更新）。定时器 `vpn_rulesets` 每次只处理一条到期的来源。
- 下载：`net.http.request`，直连时绑默认路由所在的接口（`direct_uplink`：对公网地址做一次 UDP connect，不发包，看内核选的源地址在哪个接口上；`0.20.0` 之前是名字排第一的上联接口，可能选到 LAN 网桥），经出口时用该出口的本地接口（与经出口下载核心相同，出口没有应用时报 `ruleset_fetch_failed`）；超时 15 秒，宿主有 `control.http_large_response.v1` 时上限 8 MiB，否则 4 MiB，超过报 `ruleset_too_large`。错误信息里的 URL 一律换成 `[url]`，不会带出查询串里的令牌。
- 校验与替换：内容按扩展名做与上传相同的检查（`files::check_rule_file`），另外拒绝 HTML 页面、没有 `payload:` 的 YAML、没有规则行的文本、没有 `rules` 数组的 sing-box 源格式；通过后 `files.put` 原子替换（插件自己写的文件不经过 `verify_action`，所以检查在插件里做）。失败时保留原文件，按 60 秒起翻倍、最多 1 小时退避重试。和订阅（4.1）一样，下载开始前先存下次重试的时间，JSON 的内存限制也相同。
- 重载：内容的 SHA-256 变了（或第一次下载）时，找出配置读这个文件的已应用 Mihomo / sing-box 出口（`files::reads`），把新文件交给它们：能热加载的核心不重启，其余 `process.stop` 后由修复计时器按已应用的配置重启（`0.19.0` 起，见 4.10；之前一律重启）。内容没变时什么都不做。
- 测试：`rulesrc` 的单测（URL、下载内容检查、间隔），`vpn_remote_rule_sets_download_check_replace_and_restart_their_cores`（`src/tests.rs`），`dashboard.spec.js` 的“VPN rule sets and local cores”（远端设置、状态、令牌不出现在页面、核心管理页的状态与对齐）。

### 4.7 透明代理开关与按规则集分流 DNS（`0.18.0`）

分享链接导入的 Mihomo / sing-box 出口在“分流与高级配置 → 透明代理”里设置，存在 `options` 里；新字段只在设置后出现，旧配置读回不变。`src/tproxy.rs` 在节点、策略组和规则集规则生成之后、叠加 JSON 之前写进配置，所以叠加里的同名字段仍然优先。Xray 一项都不支持，保存时拒绝（`xrayOptions`）。

| 选项 | Mihomo | sing-box |
|---|---|---|
| `block_quic` 屏蔽 QUIC | 第一条规则 `AND,((NETWORK,UDP),(DST-PORT,443)),REJECT` | 嗅探和 DNS 劫持之后第一条路由规则 `{network: udp, port: 443, action: reject}` |
| `persist_selection` 记住节点选择 | `profile.store-selected: true`（`cache.db` 在工作目录） | `experimental.cache_file {enabled, path: "cache.db"}` |
| `ipv6_mode: "ipv4_only"` | `ipv6: false`，`dns.ipv6: false` | 路由规则 `{ip_version: 6, action: reject}`（DNS 本来就是 `ipv4_only`） |
| `ipv6_mode: "block_listed"` + `ipv6_block` | `dns.ipv6: true`，名单项在 `nameserver-policy` 里用原服务器加 `#disable-ipv6=true` | DNS `strategy: prefer_ipv4`，DNS 规则 `{query_type: [AAAA], domain_suffix / rule_set, action: predefined, rcode: NOERROR}` |
| `dns_direct` + `direct_dns` | `nameserver-policy` 的 `+.<域名>` / `rule-set:<文件>` / `geosite:<分类>` 指向直连 DNS | DNS 服务器 `local`（UDP，不经节点），DNS 规则 `{domain_suffix / rule_set, action: route, server: local}` |
| `dns_follow_rules` | 直连域名、去向为 DIRECT 的 domain 规则集和 GeoSite 规则也加入上面的名单 | 直连域名和去向为 DIRECT 的规则集也加入 |

- 名单每行一项：域名后缀（去掉前导 `.`、`*.`，转小写，不能是 IP）、`rule-set:<文件>`（扩展名要对应核心）或 `geosite:<分类>`（只有 Mihomo，需要已上传 `GeoSite.dat`），每个名单最多 128 项、去重。名单里的规则集如果路由规则没有声明，Mihomo 按 `behavior: domain` 声明 provider、sing-box 加进 `route.rule_set`；Mihomo 里已按 `ipcidr` / `classical` 声明的文件不能用于 DNS。
- `block_listed` 和 DNS 分流只在开启 DNS 劫持时有意义（核心要回答 LAN 的 DNS）：`block_listed` 没开劫持时保存被拒绝（`ipv6Hijack`），DNS 分流没开劫持时不写进配置，页面上也只在开启劫持时显示。`direct_dns` 是 IPv4，留空用引导 DNS。
- 代理 DNS（`proxy_dns`）可以是 IPv4 或 DoH 地址 `https://host[:port][/path]`（不带查询串，最长 512）：Mihomo 照常写 `<地址>#<主策略组>`；sing-box 写 `{type: https, server, server_port, path, detour}`，主机名用 `domain_resolver: bootstrap` 解析。
- 测试：`tproxy` 单测（两种核心的每个开关、名单展开、拒绝项、经 `coreconf::generate` 的完整配置），`generated_configurations_pass_the_real_core_check` 增加两组开关（CI 用真实 Mihomo / sing-box 检查），`test-share.test.js` 的选项与 DoH 用例（与 Rust 同一组期望），`dashboard.spec.js` 的“VPN WAN saves drafts…”（显隐、保存、读回）和“VPN rule sets and local cores”（插入规则集、跟随直连规则）。

### 4.8 经出口 DNS 回退、无变化不重启、页面提示（`0.18.1`，SDK 契约 36）

- **DNS 回退**：宿主 `net.http.request`、`net.dns.lookup` 和 `process.binaryInstall` 新增 `resolvers`（1–4 个 DNS 地址，`ip`、`ip:port` 或 `[v6]:port`，默认端口 53；不能和 `resolver_ip` 同时用），每台都要在 `net_access` 的 `dns` 规则内。宿主按顺序问：SERVFAIL、REFUSED 等非零 RCODE、超时和连接失败换下一台，NXDOMAIN 直接返回。错误按 RCODE 名称和 EDE（RFC 8914，如 `EDE 10 RRSIGs Missing`）写明；多台都失败时列出每一台，答案来自后面的服务器时返回 `resolver_failures`。
- 插件：`health_settings` 的 `resolvers`（默认 `[resolver_ip, 8.8.8.8, 9.9.9.9]`，去重后最多 4 个，`resolver_ip` 是第一项）。健康检测、经出口拉订阅、经出口下载规则集和核心都带上这个列表（`subs::exit_dns`）；直连的请求不带，用本机的 resolv.conf。有 `resolver_failures` 时写一条 warn 日志（不含 URL 和令牌）。
- **无变化不重启**：`sync_linked_profiles` 对每个绑定的出口先生成新的保存形式，和原来的一样就不写、不应用（`unchanged`）；保存形式变了但 `coreconf::generate` 结果相同，只写不重启（同时计入 `updated` 和 `unchanged`）；核心配置变了才写入并在出口运行时重新应用（`restarted`）。`sub_nodes_<key>` 的链接没变时不重写。结果写进订阅记录的 `last_sync {at, nodes_changed, updated, restarted, unchanged, failed, waiting}`（`failed` 是重新应用出错的出口；`waiting` 从 0.24.3 起有，是自己或前面的出口还在启动的出口，启动结束后会用新节点重新应用）（`sub_refresh` 是 runtime_apply，HTTP 不回结果），`sub_save` 保留它。
- 远端规则集：下载内容先用 `files.stat` 比大小，再用 `files.read` 分块（每块 ≤ 1 MiB）比内容，相同时不 `files.put`、不重启，记录 `changed: false`；第一次下载而文件已存在且相同时也不重启。
- **页面提示**：一次操作的结果和失败走宿主 `notify`（成功、信息 4 秒，警告、错误 8 秒）；横幅只放某个页签的列表加载失败，带“重试”，按页签记住，加载成功或关闭后消失；`index.html` 加载失败时整页显示横幅和重试。`VPNI18n.explain` 在整段错误里找第一个有说明的 `[code]`，去掉宿主的 `control handler … failed:` 前缀，原文作为补充。
- 测试：`default_broker_dns_lookup_falls_back_across_resolvers`、`default_broker_http_falls_back_across_resolvers`、`resolvers_reach_the_broker_inside_net_access`（宿主），`exit_requests_ask_the_exit_dns_list`、`health_settings_keep_an_ordered_exit_dns_list`、`sub_apply_to_profile_and_strategy_groups_for_mihomo_sing_box_and_xray`（第二次刷新不写、不重启）、`vpn_remote_rule_sets_download_check_replace_and_restart_their_cores`（插件），`test-i18n.test.js`（错误码提取、提示走向），`dashboard.spec.js` 的订阅刷新与加载失败横幅用例。

### 4.9 配置检查的规则集、策略组编辑页（`0.18.2`，SDK 契约 37）

- **配置检查**：`core_check` 用 `process.exec` 跑核心自己的检查，宿主原来让命令在 `/` 下运行，配置里的相对路径 `veer-rulesets/<name>` 解析成 `/veer-rulesets/<name>`。宿主新增 `process.exec` 的 `work_dir: true` 和 `files`（`control.exec.work_dir.v1`）：每次调用新建私有目录（0700，Linux 上在托管进程私有根目录下，Veer 被强杀后下次启动清理），按 `process.start` 的规则复制并校验文件，命令的当前目录和 argv 的 `{work_dir}` 都是它，命令结束后连同命令留下的文件一起删除（不跟随符号链接）。插件按 `start_core` 的同一条件算出文件（`files::process_files`），`service::check_request` 生成请求：配置读上传文件时 sing-box `check -c stdin -D {work_dir}`，Mihomo `-t -d {work_dir} -f /dev/stdin`；不读上传文件的检查照旧（Mihomo 仍用共享的 `/tmp/veer-vpn-check`，它下载的地理数据留给下次检查）。没有这个 feature 的宿主：配置要读文件时返回 `{checked: false, reason: "files_unsupported"}`。请求大小按宿主的算法算（整个 JSON，`<`、`>`、`&` 按 Go 的转义多算 5 字节），超过 64 KiB 返回 `too_large`。
- **编辑页**：`form.groups` 非空时，“使用节点”和链式代理换成说明（主策略组名、组数、到“控制 API”切换、到订阅改回单节点）；保存仍带原来的 `selected` / `via`，后端有策略组时不用它们。组被清空后（订阅的策略组模式选“单节点”），下次打开编辑页恢复两项。
- **折叠框**：宿主的 `<details>` 默认样式改为零权重；“分流与高级配置”这个带整圈边框的折叠框用 `.vpn-advanced.vpn-proxy-advanced { padding: 2px 16px }`、展开后底部 16 px，不再贴边。原来被宿主覆盖、从未生效的 `.vpn-advanced summary` 颜色和字号规则删除，外观保持不变。
- 测试：宿主 `exec_work_dir_holds_files_and_is_removed`、`exec_work_dir_through_the_broker`、`validates_request`；插件 `the_core_check_gets_the_rule_sets_the_configuration_reads`、`rule_set_configurations_pass_the_real_core_check_in_a_work_dir`（真实 Mihomo / sing-box，旧参数在 `/` 下应报 no such file）；`plugin_pages.spec.js` 的带边框折叠框内边距检查和“VPN editor names the strategy group…”。

### 4.10 规则集热更新（`0.19.0`）

远端更新写入新内容后，`deliver_rule_set`（`src/rulesrc.rs`）对每个配置读到该文件的已应用出口选一种方式：

- **换文件**：用正在运行的规格（`active_<key>`、`plan.core_path`、`files::process_files`，与修复路径相同）再调用一次 `process.start`。宿主对相同规格是幂等的：先把文件区里内容有变的文件逐个写临时文件再改名到 `veer-rulesets/<name>`，再返回原来的进程。所以不需要新的宿主接口，契约 32 起的宿主（v0.7.0）都能用。返回的 `started_at` 变了或状态不是 `running`，说明进程在中途退出，走重启。规格不同（例如启动之后又上传了配置会读的地理数据）时宿主报错，也走重启。
- **sing-box**（`.srs`、`.json`）：1.10 起核心用 fswatch 监视本地规则集所在的目录，改名替换后 100 ms 内重新加载，成功不写日志，失败写 `reload rule-set <tag>: …` 并保留原来的规则。1.14.8 起监视改为共用一个监视器，只加载被规则引用的规则集，行为相同。插件先确认版本（控制 API `GET /version`，没有时用路径相同的 `process.binaryStatus`，都不知道就重启）和日志里没有 `watch rule-set file` / `create rule-set file watcher` 错误，换文件后从之前的游标起读 1.5 秒日志。所有 sing-box 出口一起等，不逐个等。
- **Mihomo**（`.mrs`、`.yaml`、`.yml`、`.txt`、`.list`）：`files::rule_providers` 从运行中的配置（JSON，或块状 YAML 的 `rule-providers`）找出读该文件的 provider；`GET /providers/rules` 确认它们是 `File` 类型，换文件后逐个 `PUT /providers/rules/<name>`。204 为已加载，503 为内容无法解析（核心保留原来的规则）。文件还被别处引用（如 `proxy-providers`）、provider 不在列表里、类型不是 `File`（HTTP 类型的 PUT 会重新下载并覆盖文件）、没有控制 API 或请求失败时重启。
- **地理数据**：核心只在启动时读取，总是重启。
- **时限**：下载最多 15 秒，控制 API 的请求每个最多 3 秒，并且从更新开始 17 秒后不再发出，保证在 20 秒的 handler 期限内结束；来不及的出口走重启。
- **结果**：来源记录的 `reloaded`、`restarted`（出口 key 列表，只在内容有变时更新）和 `refused`（`{key, error, started_at}`）。核心拒绝新内容时不重启：重启会让它读同一个文件而启动失败，连接也会断。之后下载到相同内容时，`started_at` 没变的 `refused` 保留，核心重新启动过的去掉。重启的原因写进插件日志。
- 测试：`src/tests/reload.rs`，其中 `real_cores_load_a_changed_rule_set_and_keep_their_connections` 用真实 Mihomo / sing-box（CI 的 `vpn-cores`）验证一条打开的连接在更新前后不断、新连接按新规则走、无法解析的内容不改变规则、进程不变；宿主 `start_again_replaces_changed_files_of_the_running_process`；`dashboard.spec.js` 的“VPN rule sets and local cores”（四种结果的提示和卡片）。

### 4.11 内核直连表：规则集直接进分流（`0.20.0`）

选了出口的设备访问国内地址，原来有两种办法：在 `bypass` 里手写最多 64 个前缀；或者让全部流量进核心，由核心的规则选 DIRECT，每个包多走一趟 TUN 和用户态。现在可以把 geoip cn 这类地址规则集直接交给分流的直连表：命中的目的地址不选出口，走默认的出向 NAT，从第二个包起就在 TC 连接缓存里转发，不进核心。

**表**：`steer_bypass_v4` 65,536 条，`steer_bypass_v6` 32,768 条，都是按需分配内存的 LPM_TRIE。geoip cn 合并后约 IPv4 几千段、IPv6 几千段，留有余量。值 1 是方案里自己写的前缀，2 来自规则集：4.12 的代理表只能把值 2 的地址拉回出口，用户明确写下的前缀永远直连。落在自己写的前缀里面的规则集条目不写进表，否则更长的前缀会把值 1 盖成 2。IPv6 只取 `2000::/3` 里的部分，其余地址分流本来就不管。

**能用的文件**（`src/ipset.rs`，插件自己解析，不依赖核心）：

| 文件 | 取什么 |
| --- | --- |
| `.txt` `.list` `.yaml` `.yml` | 每行一个地址或 CIDR，或 `IP-CIDR` / `IP-CIDR6` 规则 |
| `.json` | sing-box 源规则集里的 `ip_cidr` |
| `.srs` | sing-box 二进制规则集，版本 1–5（zlib，用 `miniz_oxide`） |
| `.mrs` | Mihomo 二进制规则集，行为是 ipcidr 的（zstd，`src/zstd.rs` 自带的解码器） |
| `GeoIP.dat` | 一个国家代码（`value`，如 `cn`） |

只取单凭目的地址就能判断的规则。带域名、端口、进程等别的条件的规则、取反的规则、源地址规则都跳过，并把跳过的条数告诉用户，因为少直连几个地址只是绕远，多直连会漏出去。`GeoSite.dat`、`Country.mmdb` 和 ASN 库不支持。地址段去重、合并相邻的、拆成最少的前缀；一个文件最多给出表的容量那么多段，多出好几倍的文件直接拒绝，不会全部放进内存。读文件按窗口读（每次 1 MiB），`GeoIP.dat` 只读需要的国家。

**什么时候检查**：

- `steering_apply`：新加的规则集逐个读一遍，文件不存在（`steer_set_missing`）、类型不支持（`steer_set_unsupported`）、没有能用的地址（`steer_set_empty`）、没有这个国家（`steer_set_no_country`）、合在一起放不下（`steer_set_too_large`）都拒绝整个方案。方案里原来就有的规则集后来坏了，不妨碍改别的。
- 上传、在页面里改、远端更新：替换正在用的文件之前检查新内容，不能用就不替换，直连表保持原样。
- 删除：方案还在用的文件不能删（`ruleset_in_use`）。

**怎么写进内核**（`src/direct.rs` 的 `direct_sync`）：

1. 指纹由格式版本、自己写的前缀和每个规则集的文件名、国家代码、SHA-256 算出，存在 `steer_config[1]`。指纹相同就什么都不做：每次同步只花一次 `files.stat` 和一次 map 读取。
2. 不同时先把指纹写成 1（正在写），读文件、算出应有的表，再分页读内核里现在的表，只写差异：先加后删，新旧都在时多直连的只有旧表里本来就直连的地址。空位不够时先删。每个事务最多 256 条。写完再写新指纹。中途退出时指纹是 1，下次重来。
3. 结果存 KV `steer_direct`（每个规则集给了几段、跳过几条、有没有错），`steering_get` 的 `direct` 和页面用它。
4. 同步失败不影响别的：Hook 照常绑定，没进表的地址走出口；地图巡检会重试。

**跟着规则集更新**：`ruleset_update` 和定时更新在写入新文件之后、通知核心之前刷新直连表；结果里有 `direct: true`，来源记录也有。上传和编辑 1 秒后由计时器 `vpn_direct` 刷新。

**页面**：分流页“直连规则集”一节，每项选文件（只列能用的），`GeoIP.dat` 再填国家代码，下面显示给了多少段、忽略多少条或者错误，以及整个表的占用。

**边界**：

- 看的只是目的地址。同一个地址上既有国内又有海外域名时（CDN、云主机），海外域名也会直连；用 dns_core 解析的终端可以按 4.12 处理。
- 域名规则集用不上；要按域名直连，还是在核心里做或者用 dns_core。
- 直连的连接不经过核心，核心的连接列表和流量统计里没有它们。

**测试**：

- 单元测试：`src/ipset.rs`（每种格式、跳过的规则、损坏的文件）、`src/zstd.rs`（35 个参考帧）、`src/direct.rs`（优先级、差异、空位不够时先删）、`src/tests/steer.rs`（写入、更新只写差异、拒绝、删除、上限、宿主读失败时重试）。`.srs` 和 `.mrs` 的样本由 sing-box 和 Mihomo 自己的代码写出（`src/tests/data/rulesets.go`），zstd 的样本来自 Python 3.14（`src/tests/data/zstd.py`）。
- 校验器：clang 14 / 18 / 21 编译的 `vpn_steer.o` 在 5.10.0-32、5.15.0-25、5.15.0-203、6.12 上全部加载，最多 1,612 条指令。
- 测试机（`scripts/vpn-box/direct.py`，真实 daemon、WireGuard 出口，两侧各有一台应答同样地址的服务器，从应答就知道走了哪边）。

测试机结果（2026-12-18，内核 6.12，4 核）：

| 项目 | 结果 |
| --- | --- |
| 14,002 个前缀的列表（合并后 IPv4 8,846、IPv6 4,991 段） | 应用 0.3 秒，内核内存 707 KiB；没有变化时再应用一次 14 ms |
| 远端更新（换 119 段，含下载） | 0.19 秒；新连接立刻按新表走，两条已有连接各停顿不到 30 ms |
| 65,000 段 | 应用 1.7 秒，3 MiB；再加 8,846 段被拒绝，原表不变 |
| 单连接上传（veth） | 直连 18 Gbit/s，出口接口上 0 个包；经 WireGuard 出口 1.3 Gbit/s |
| 每包开销（IPv6，每个包都过分流程序） | 命中 610 → 642 ns，不命中 488 → 506 ns（一条或空表 → 整张表）；IPv4 只在新连接的首包查表 |
| 热重启 | 期间 2,540 次新连接没有一次走错路，1 次超时；已有连接最长停顿 0.23 秒；沿用同一张表，不重写 |
| 冷重启 | 恢复后同样 8,846 段 |

### 4.12 规则集里的地址，域名却该走出口（`0.21.0`，与 dns_core `0.3.0` 配合）

直连表只看地址。海外网站用着国内地址（CDN、云主机、公司的国内节点）时会被放行，谁也没法从地址上看出来；只有替终端解析域名的一方知道这个地址是哪个名字用的。所以由 dns_core 把该走出口的地址写进一张优先级更高的表。

**表**：`steer_proxy_v4`、`steer_proxy_v6`，各 32,768 项。分流程序查到目的地址命中直连表、而且值是 2（来自规则集）时，再查这张表：有没过期的项就当作没命中直连表，按规则走出口（IPv6 照规则的 `block` / `route` 处理）。用户自己写的直连前缀（值 1）不受影响。没命中直连表的包不多查一次，IPv4 只有新连接的首包才走到这里。

**到期**：值是到期时刻。dns_core 写 TTL 加 1 小时，因为程序常常比 TTL 更久地用着同一个地址。程序查到时剩余不足半小时就续到 1 小时：IPv6 每个包都经过分流，没有这一步，长连接会在中途换路。过期的项当作不存在，由 dns_core 在写入新项时清理，没有定时器。

**谁写**：宿主新增 `ebpf.mapShare`（特性 `ebpf.map_share.v1`，SDK contract 39，见 PLUGIN.md）。vpn_core 在方案里有直连规则集、分流在用时把这两张表共享给 dns_core，不用时收回，并在有变化时发布事件 `plugin.vpn_core.proxy_addresses`（`{shared, v4, v6}`，后两项是内核的 map ID）。dns_core 据此打开或放下。它也可以先于或晚于 vpn_core 启动，自己会在应用配置时试着打开。授权里没有别的插件，也只有这两张表。

**dns_core 这边**：上游组有一个开关“这些域名走 VPN 出口”，见 [dns_core 的设计](../dns_core/DESIGN.zh-CN.md)第 12 节。地址在回答发给终端之前写好，所以第一条连接就走对。

**没有的时候**：宿主没有这个特性、没装 dns_core、没有标记任何组，都和 4.11 一样，只按地址。vpn_core 不等它，也不报错。

**边界**：

- 同一个地址上别的网站在这一项有效期间也走出口：绕远，不会漏。
- 终端自己用别的 DNS（浏览器的 DoH、写死的 8.8.8.8）时 dns_core 看不到，只按地址判断。
- 冷重启会清空这两张表。终端缓存着的地址在下次查询之前按直连表走；热重启和插件重新加载保留。
- 核心自己再解析一次域名时与此无关：包已经在出口里了。

**测试**：`src/tests/steer.rs` 的 `the_proxied_addresses_are_shared_with_dns_core`；dns_core 的 `src/exits.rs`、`src/server_tests.rs`、`src/tests.rs`；宿主 `plugin_control_map_share/tests.rs`；SDK `src/maps.rs`。校验器：clang 14 / 18 / 21 的 `vpn_steer.o` 在 5.10.0-32、5.15.0-25、5.15.0-203、6.12 上全部加载，最多 1,800 条指令。测试机：`scripts/vpn-box/run.sh names`。

**实测**（测试机，内核 6.12，`names` 39 项、`direct` 40 项全过）：

| 项目 | 结果 |
|---|---|
| 同在直连表里的两个网站，海外的标记后 | 国内的 IPv4、IPv6 都直连；海外的 IPv4 走出口，IPv6 按规则拦下 |
| 去掉直连规则集，再加回来 | 仍在缓存里的回答，地址立刻回到表里 |
| vpn_core、dns_core 各停用再启用 | 重新打开表，两边的路不变 |
| 热重启期间每 20 ms 解析并连接一次（2,100 多次） | 内核里还是同一张表；没有一次走错路；DNS 空窗里有 7 次没有回答 |
| 冷重启之后 | 再解析一次就恢复 |
| 分流程序每包（IPv6，直连表 36,864 项） | 没命中直连表 494 ns，命中并直连 632–644 ns，与 4.11 相同 |
| dns_core 写 60 个新地址的一次回答 | 中位 0.5 ms（含解析往返）；表写满后 p99 6 ms，最长 10 ms |
| 表的内存 | 用多少占多少，写满 32,768 项约 2.8 MB |

### 4.13 经代理下载（`0.22.0`，SDK contract 41 和 42）

订阅、远端规则集和核心除了原有的接口或出口，还可以经 HTTP 或 SOCKS5 代理下载：`sub_save`、`ruleset_source_save` 和 `core_install` 增加 `proxy`（`http://主机:端口` 或 `socks5://主机:端口`）、`proxy_username` 和 `proxy_password`。

- **到代理的线路**：有 `via_exit` 时经出口到代理；有 `interface`（订阅）时走该接口；否则走本机路由通往代理的接口，可以是 LAN 的接口。这时按名字写的代理改用查到的地址。目标的名字由代理解析。
- **密码**不会出现在页面能读到的记录或结果里：订阅的密码和 URL 一起放在 Secret `sub_url_<key>`，规则集的是 `ruleset_sources` 的 `secret_fields` 之一，核心的放在 Secret `core_download_proxy`。记录里只有 `has_proxy_password`。不带这个字段时保留已存的密码，留空则删除；去掉代理或用户名时也一并删除。
- **核心**三种共用一个代理。`core_install` 把它留给下次下载，`core_status` 以 `download_proxy` 返回，不含密码。调用时不带 `proxy` 就直连，已存的不变；`proxy: ""` 则忘掉它。
- **本机上的代理**会被拒绝（`proxy_local`）。`net_access` 在 `lo` 上只允许核心的控制端口，这一点不变：本机的代理通常就是本插件的核心，用 `via_exit` 可以直接走它，不必绕路。
- 旧宿主会忽略 `net.http.request` 的这些字段并直接连接，所以插件先查 `control.http_proxy.v1` 和 `control.process_binaries.proxy.v1`，没有时以 `proxy_unsupported` 拒绝代理。
- 还没试过：别人运行的代理，以及经真实出口到代理的下载。

### 4.14 由内核处理 TCP（`0.23.0`，SDK contract 45）

Mihomo 和 sing-box 用自带的 TCP 协议栈（gVisor）处理从 TUN 读到的包，下载时出口的开销大部分花在这里。在出口的配置里写 `kernel_tcp: true`（默认关闭，页面上是“TCP 由内核处理”），这部分工作就交给内核的 TCP：LAN 的连接直接在核心的透明监听上建立。

- **做法**：核心在 TUN 之外多一个入站 `veer-tcp`，是 `127.0.0.1` 上只收 TCP 的 TPROXY 监听，端口为 39121 + 槽位（39122..39129，其他监听不能占用）。出口的出口目标用 `tcp_listener_port` 写明这个端口，由宿主把连接交过去（见 [PLUGIN.zh-CN.md](../../PLUGIN.zh-CN.md) 的“TCP 交给本机监听端口”）。核心看到的是终端的真实地址，而不是出口的地址，所以按源地址写的规则可以生效，连接面板也能看出是哪台设备。
- **仍走 TUN 的流量**：UDP、IPv6、ICMP，以及发往 53 端口的 TCP，因为核心是在 TUN 上代答 LAN 的 DNS 的。健康检查和本机的其他流量也走 TUN。
- **做不到时**，TCP 和原来一样走 TUN：Linux 低于 5.7、宿主没有 `dataplane.egress_targets.tcp_listener.v1`、核心还没开始监听的那几秒。出口卡片上会说明。连接不会退回默认 WAN。
- **本机防火墙**：这些包会经过本机的 `INPUT` 链。如果那里只放行已知端口，就要先放行带标记 `0x76670000/0xffff0000` 的包，否则经此出口的 TCP 连不上；插件无法把这种情况和终端自己放弃连接区分开，所以默认关闭。
- **原生配置**：JSON 配置自己的监听会和 `veer-tcp` 一起保留。Mihomo 的 YAML 文档如果已有 `listeners`，会以 `kernel_tcp_listeners` 拒绝，因为插件不改写其中的列表。写明入站 `veer-vpn` 或类型 TUN 的规则匹配不到这些连接，需要把 `veer-tcp` 也写上。
- Xray 和外部 TUN 会以 `kernel_tcp_driver` 拒绝。
- 测试：`src/tests/core.rs` 的 `kernel_tcp_adds_a_listener_next_to_the_tun_and_names_it_in_the_target` 及其后两项；生成的配置在 CI 里经过真实核心的检查；`scripts/vpn-box/run.sh tcp` 使用真实 sing-box：经 Shadowsocks 节点的单条连接，走 TUN 时下行 497、上行 1593 Mbit/s，打开此选项后为 2801 和 4084 Mbit/s（测试机，4 核，不经过物理网卡）；还包括设备的限速和断流、带着已有连接的热重启，以及杀掉核心。

### 4.15 把终端的分配公布给路由器上的解析器（`0.24.0`，与 dns_core `0.7.0` 配合）

发往路由器自己的 DNS 查询不是转发流量，分流程序没法把它送进出口。所以插件公布哪个终端走哪个出口，由 dns_core 去问该出口的 DNS 服务器（它的 [DESIGN.md](../dns_core/DESIGN.zh-CN.md) 第 16 章）。

- **记录**：资源 `steering_assignments`，key `current`，在 `resource_access` 里写明它的插件可以读：`interfaces`（Hook 在哪些接口上看终端：方案里的接口，以及接口规则里的接口）、`clients`（`match`：`mac` / `source` / `interface`，`value`，`exit`；`exit` 为空表示默认线路）、`exits`（`key`、`interface`、`dns`）。停用的规则不写；没有启用的规则指向出口时，三个列表都是空的。
- **怎么读**：和分流程序的判断一致。先看 MAC 地址，再看最长的前缀，最后看接口；“直连”结束查找。
- **没有生效的出口**没有 `interface` 也没有 `dns`：它的终端什么也到不了，读取方不能把它们的查询改走别的路。
- `dns` 是插件自己经该出口查询时用的 DNS 服务器（`health_settings` 的 `resolvers`，默认 1.1.1.1、8.8.8.8 和 9.9.9.9），经 `interface` 去问。
- **什么时候写**：每次同步分流时（方案变化，出口被应用、暂停或删除，修复），以及健康检测设置改动后，而且只在内容有变化时写：宿主随后通知 `resource.changed` 的订阅者。分流程序的 map 一写好就写它，先于 Hook 的接口和已有连接的处理；后面哪一步失败也照写。停用插件会把它清空。从没分流过终端的，没有这条记录。写入失败只记一条警告，分流本身不依赖它。写入失败或同步失败，都由 map 检查（有终端被分流时，以及在全部写好之前，每 5 秒一次）补上。无论同步是否成功，它都会核对记录是否仍是写入的内容：一轮 reconcile 失败时，哪怕是别的插件的原因，宿主也会撤回这一轮写入的全部内容，而且不通知任何人。
- **被禁止 IPv6 的终端用 IPv6 查询**：`ipv6: "block"` 的规则以前会把终端发往路由器自己全局地址的包也丢掉，而 lan_core 在 RA 里下发的 DNS 服务器正是这种地址，这些查询因此超时。现在 map `steer_own_v6` 存着路由器在各分流接口上的全局地址（2000::/3，最多 256 个），网桥的某个端口则取网桥的地址。本来要丢的包，目的地是其中之一就放行；进出口的和本来就放行的包不查这张表。查路由不行：“是路由器自己”和“没有路由”得到同一个答案，也看不到策略规则稍后给这个包的路由。地址在每次同步时读取；插件订阅 `net.addr`，只在事件真的改变这些地址时才同步，所以路由通告给地址续期时，只多一条发给插件的消息，不会同步。clang 14 / 18 / 21 编译的 `vpn_steer.o` 都能在 5.10.0-32、5.15.0-25、5.15.0-203 和 6.12 上加载，最多 1,795 条指令。
- 测试：`tests/steer.rs`（方案对应的记录、接口、最大的方案不超过一条记录的大小、后面的步骤失败或宿主撤回时的记录、路由器的地址及其事件）；`scripts/vpn-box/run.sh follow` 同时跑两个插件。

## 5. 风险

- `vpn_steer` 已升级为 `flow_cache: "new_flows"`，开启分流的 LAN 口保留 TC 连接缓存（不再全包回退慢路径）；已建立连接修改规则后依赖 `dataplane.flows.evict` 立即迁移。
- IPv6 `route` 模式由宿主内核策略路由无状态转发（不建 Veer flow），`ipv6: "block"` 仍作为新规则默认值防止未启用 IPv6 出口时的泄露；仅支持 IPv4 的 WireGuard 出口不声明 `ipv6.mode = "route"`。宿主对没有路由模式的目标按 main 表转发 IPv6，所以规则选了 `route` 而出口没有声明路由模式时（宿主没有该 feature，或出口不承载 IPv6），规则编译成 `STEER_F_BLOCK_V6`，阻断而不是从默认 WAN 发出；`steering_get` 的 `exits[].ipv6_route` 给出每个出口是否声明了路由模式。
- 放开原生配置后，用户可以写出让核心起不来的配置：`core_check` 和 `core_exited` 状态给出原因，出口照常 fail-closed。
- xray TUN 是较新的能力（v26），旧版 xray 安装后作为出口会启动失败，页面提示版本。
- 控制端口在 loopback 上，本机其他进程知道端口也需要 secret；secret 每次应用轮换。
- 开放代理只在表单入站上检查（无用户的 socks/http/mixed 不许监听非私网地址）；原生配置里核心自己开的端口（如 Mihomo `allow-lan`、`mixed-port`）原样生效，由用户负责。
