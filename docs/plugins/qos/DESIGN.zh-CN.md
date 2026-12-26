# QoS / 智能流控 设计

[English](DESIGN.md) | 简体中文

状态：2a（宿主 `net.qdisc`）已实现并验收（第 2 节按实现修订过）。插件 `qos`（2b）的设计是第 3 节，已实现并验收。按终端限速（2c）的设计在 [DEVICES.md](../../DEVICES.zh-CN.md)（第 4 节）。上行按终端平分（2d）是第 5 节，已实现。给按终端限速排队（2e）是第 6 节，已实现。

## 1. 目标与分工

- **2a**：宿主给插件一个管理接口队列的接口 `net.qdisc`。插件自己不能跑 `tc`，也不该能：队列是宿主机的全局状态，要有所有权、冲突检查和崩溃后的恢复。
- **2b**：插件 `qos`（SQM）。上行在 WAN 物理口的出口挂 cake；下行在 LAN 网桥的出口挂 cake（Veer 在 WAN 入口就把包重定向走了，IFB 接不到包，所以下行只能在 LAN 出口整形）。
- **2c**：按终端限速，用 core 数据面的终端表做令牌桶，不走 qdisc。

- **2d**：上行在 NAT 之后仍然按终端平分：转发程序在改写源地址之前给包打上终端的标记，cake 上的分类器读它。
- **2e**：超过 2c 限速的包排队等待，而不是被丢掉：在它们出去的端口上装 `fq`。

本文第 2 节是 2a，第 3 节是 2b，第 4 节指向 2c 的设计，第 5 节是 2d，第 6 节是 2e。

## 2. 宿主接口 `net.qdisc`（2a）

### 2.1 范围

只管**接口的 root qdisc**，只支持白名单里的种类：`cake`，SDK contract 44 起还有 `fq`（第 6 节）。不提供 class、filter、ingress qdisc，也不让插件传任意的 netlink 属性：能设的选项逐个列在下面，各有取值范围。以后要加种类（`fq_codel`）是在白名单里加一项和它的选项表，接口形状不变。

Veer 自己的 TC 程序挂在 `clsact` 上，和 root qdisc 互不相干。出向快路径遇到带 qdisc 的网桥会让路（b0b82f3），所以网桥上挂了 cake 之后，下行的包确实经过它。

### 2.2 方法

| 方法 | 参数 | 返回 |
|---|---|---|
| `net.qdisc.list` | `{interface?, stats?, namespace?}`（整个参数也可省略） | `{items: [...]}`，每项是一个接口的 root qdisc |
| `net.qdisc.replace` | `{interface, kind, options?, namespace?}` | 应用之后的那一项（不带 `stats`） |
| `net.qdisc.delete` | `{interface, namespace?}` | `true`（删了）或 `false`（本来就没有本插件的 qdisc） |

`list` 的每一项：

```json
{
  "namespace": "host", "interface": "eth0", "ifindex": 2,
  "kind": "cake", "handle": "8001:",
  "owned": true,
  "options": {"bandwidth_bps": 20000000, "diffserv": "diffserv3", "flow_mode": "triple-isolate", "nat": true, "overhead": 34, "...": "..."},
  "stats": {"bytes": 0, "packets": 0, "drops": 0, "overlimits": 0, "requeues": 0, "backlog_bytes": 0, "backlog_packets": 0,
            "cake": {"capacity_estimate_bps": 0, "memory_used": 0, "memory_limit": 0,
                     "tins": [{"threshold_rate_bps": 0, "sent_bytes": 0, "sent_packets": 0, "dropped_packets": 0, "ecn_marked_packets": 0,
                               "backlog_bytes": 0, "peak_delay_us": 0, "avg_delay_us": 0, "base_delay_us": 0,
                               "sparse_flows": 0, "bulk_flows": 0, "unresponsive_flows": 0}]}}
}
```

- `owned`：这个 root qdisc 是不是本插件通过 `net.qdisc.replace` 设的（本插件建的接口上，白名单种类的非默认 root 都算）。
- `handle` 是 `tc` 的写法；内核默认的 root 是 `0:`。内核 dump 里没有 root 的接口（没起来过的设备挂的是内置的 `noop`，dump 不列）报 `kind: "noop"`、`handle: "0:"`。
- `options` 只对白名单里的种类解析；别的种类（`fq_codel`、`mq`、`noqueue`……）只给 `kind` 和 `handle`。
- `stats` 只在请求里 `stats: true` 时给：通用计数来自 `TCA_STATS2`（`backlog_bytes`/`backlog_packets` 是 `gnet_stats_queue` 的 `backlog`/`qlen`，包数有 `TCA_STATS_PKT64` 时用它），`cake` 一段来自 cake 的 xstats（每个 tin 一项）。内核给的速率是 byte/s，`*_bps` 都已乘 8。页面要画延迟和丢包就靠它。
- `interface` 省略时列出 `net_access` 里有 `qdisc.read` 的所有接口（按名字排序；至少要有一条 `qdisc.read`）。
- 内核的 qdisc dump 不按接口过滤，宿主自己按 ifindex 和 `parent == TC_H_ROOT` 挑（`mq` 的子 qdisc、`clsact`/`ingress` 的 parent 不是 root）。

### 2.3 cake 的选项

没给的选项用下表的默认值（即不带选项 `tc qdisc add ... cake` 得到的状态，`cake_init`）；`replace` 是整体替换，不是合并——上一次给过、这一次没给的选项回到默认值。内核对同一种类的 root qdisc 做的是原地修改（只改报文里带的属性，计数不清零），所以宿主每次都把全部属性带上，没给的填默认值。唯一的例外是 `TCA_CAKE_NAT`：没有 `CONFIG_NF_CONNTRACK` 的内核见到这个属性就返回 `EOPNOTSUPP`，哪怕值是 0，所以只在 `nat: true` 或者现在的 root 是开着 nat 的 cake（要把它关掉）时才带；新建的 cake 本来就是 nat 关。这样“回到默认”在任何内核上都是一条消息。

`list` 给出的 `options` 包含全部选项，原样传回 `replace` 得到同样的状态。

| 选项 | 取值 | 内核属性 |
|---|---|---|
| `bandwidth_bps` | 整数，bit/s，0…10¹²；`0` 或不给 = 不限速 | `TCA_CAKE_BASE_RATE64`（换成 byte/s，向下取整） |
| `diffserv` | `besteffort` / `diffserv3` / `diffserv4` / `diffserv8` / `precedence`；默认 `diffserv3` | `TCA_CAKE_DIFFSERV_MODE` |
| `flow_mode` | `flowblind` / `srchost` / `dsthost` / `hosts` / `flows` / `dual-srchost` / `dual-dsthost` / `triple-isolate`；默认 `triple-isolate` | `TCA_CAKE_FLOW_MODE` |
| `nat` | 布尔：按 conntrack 里 NAT 之前的地址分主机；默认关（见上文） | `TCA_CAKE_NAT` |
| `veer_nat` | 布尔：按 Veer 的 NAT 之前的地址分主机（第 5 节）；默认关，只在宿主命名空间可用 | 不是 cake 的属性：cake 上名为 `veer_lan_sender` 的 cls_bpf 过滤器 |
| `ack_filter` | `off` / `on` / `aggressive`；默认 `off` | `TCA_CAKE_ACK_FILTER` |
| `overhead` | 整数 -64…256，每个包加的字节数；默认 0 | `TCA_CAKE_OVERHEAD` |
| `mpu` | 整数 0…256，最小包长；默认 0 | `TCA_CAKE_MPU` |
| `link_layer` | `none` / `atm` / `ptm`；默认 `none` | `TCA_CAKE_ATM` |
| `raw` | 布尔：不做开销补偿。不给时：给了 `overhead` 就是 false（同 `tc ... overhead N`），都没给是 true（内核默认）。`raw: true` 只能配 `overhead` 为 0 或不给 | `TCA_CAKE_RAW`（只看有没有这个属性；`OVERHEAD` 总是带，raw 时为 0） |
| `rtt_us` | 整数 1 000…1 000 000；默认 100 000 | `TCA_CAKE_RTT`，同时 `TCA_CAKE_TARGET` = rtt/20（至少 1，同 `tc`；默认 5 000） |
| `memory_limit` | 整数字节：`0` = 自动（默认），否则 64 KiB…256 MiB | `TCA_CAKE_MEMORY` |
| `wash` | 布尔：清掉 DSCP；默认关 | `TCA_CAKE_WASH` |
| `ingress` | 布尔：按入向整形的口径算丢包；默认关 | `TCA_CAKE_INGRESS` |
| `split_gso` | 布尔；默认开 | `TCA_CAKE_SPLIT_GSO` |
| `autorate_ingress` | 布尔；默认关 | `TCA_CAKE_AUTORATE` |
| `fwmark` | 整数掩码 0…4294967295：用标记里的这几位选优先级 tin。它不能用来分主机，按终端平分用 `veer_nat`；默认 0 | `TCA_CAKE_FWMARK` |

不认识的选项名、越界的值、类型不对（整数要整数，布尔要布尔，枚举要字符串），一律拒绝并指出是哪一项，不悄悄丢掉；`null` 当作没给。`kind` 不在白名单里也拒绝。

### 2.4 所有权与冲突

- `net_access` 新增两个操作：`qdisc.read`（`list`）和 `qdisc.write`（`replace` / `delete`），和别的网络操作一样按接口名模式授权，需要 `net.admin` 权限。
- `replace` 只在两种情况下动手：接口现在的 root qdisc 是**内核默认的**（handle 主号为 0：`noqueue`、`pfifo_fast`、`fq_codel`、`mq` 这些自动挂上的），或者**是本插件之前设的**。别的情况——管理员手工 `tc qdisc add` 的、别的插件设的——拒绝，错误里写明现在是什么种类、谁设的。没有“强制”选项。
- 所有权用宿主现成的“接口属性租约”（`net.link.setOffloads`、`setGSO`、`setMTU` 用的那一套，`PluginOwnedLinkMutation`）：属性名 `qdisc`，原值永远是 `"default"`（内核默认，因为只允许从默认状态接手），资源类型单独一个 `net.link.qdisc`（和 `net.link.offload` 一样按属性分流；单独的类型让 `net.lease.list` 一眼能认出来，清理顺序也和 offload 一样排在地址之后、删接口之前），键 `<接口>/qdisc`（命名 namespace 里是 `<ns>/<接口>/qdisc`）。恢复动作是删掉 root qdisc，内核自己换回默认的；只删白名单种类的非默认 root，已经是默认的就算恢复好了。**先登记租约，再改内核**；改内核失败就撤掉这次新登记的租约（之前就有的租约留着）——一次 qdisc 替换在内核里要么成功要么什么都没变，不用回滚内核。判断“是本插件之前设的”要求租约属于本插件、并且和接口现在的样子对得上（启动标识、namespace 实例、ifindex、种类、MAC，和新登记时的比较方法一样）；对不上的租约不算数。于是：
  - 插件被停用、卸载，或者 daemon 崩了之后插件已经不在：宿主清理租约时删掉它名下的 root qdisc。
  - daemon 崩了、重启后插件还在：租约还在，qdisc 留着，插件下一次 reconcile 再 `replace` 一遍就是它要的状态。单个 qdisc 的替换在内核里是一步完成的，不存在改了一半的中间状态，所以不需要路由那样的事务日志。
  - 热重启：qdisc 留在内核里不动，租约随数据库带过去。
  - 整机重启：内核里已经没有这个 qdisc，租约按启动标识作废，什么都不碰。
  - 接口被删了再建（ifindex、种类或 MAC 变了）：旧租约作废，不去碰新接口；插件收到 net 事件后重新 `replace`。
  - 接口本来就是这个插件建的：不登记租约（接口随插件一起删），`replace` 不看现在是什么；只有一个例外：别的插件在这个接口上登记了 qdisc 租约时，`replace` 拒绝（`the root qdisc of <接口> is owned by plugin <id>`），`delete` 返回 `false`，`list` 报 `owned: false`。
  - 接口是**别的插件**建的（例如 lan_core 的 LAN 网桥）：qdisc 租约和接口归谁无关，有 `qdisc.write` 授权就能设，规则和没人管的接口完全一样（只接手内核默认的或自己租约下的 root，先登记租约再改内核）。接口的主人反过来不能替换或删除这个 root。接口的其他属性（master、up、MTU、地址……）照旧只有主人能改。主人删掉接口时 qdisc 随接口一起没了，删接口不受 qdisc 租约影响；剩下的租约对不上任何接口，清理时只释放。
- `delete` 只删本插件名下的，随后释放租约；删掉之后内核自动换回默认 qdisc。租约对不上现在的接口时只释放租约、不动内核，返回 `false`。别的插件的、手工加的，返回 `false`，不报错。
- 同一接口同一时刻只有一个改动在进行（沿用现有的按接口加锁）。

### 2.5 错误

- 内核没有 `sch_cake`（模块不存在或加载失败，`RTM_NEWQDISC` 返回 `ENOENT`）：`net.qdisc.replace: the kernel has no cake qdisc (module sch_cake is not available)`。不退而求其次换别的种类，由插件决定怎么办。
- `nat: true` 而内核没有 conntrack（`EOPNOTSUPP`）：`net.qdisc.replace: cake nat needs connection tracking in the kernel: <errno 文字>`。
- root 不归本插件：`net.qdisc.replace: eth0 has a root qdisc fq_codel 8001: that this plugin did not set; refusing to replace it`；别的插件的租约：`net.qdisc.replace: the root qdisc of eth0 is owned by plugin <id>`。
- 接口不存在、没有 `qdisc.write` 授权、root qdisc 不归本插件、选项不合法：各有明确的错误文字。
- 非 Linux：方法存在，返回 `net.admin is supported only on linux`（和别的 net 方法一样）。

### 2.6 落点

- `crates/veer-sys/src/netlink/`：`RTM_NEWQDISC` / `RTM_DELQDISC` / `RTM_GETQDISC`，`tcmsg`，cake 选项的编码和解码，`TCA_STATS2` 与 cake xstats 的解码。属性编号对着内核头文件 `linux/pkt_sched.h` 核对。
- `crates/veer-app`：`plugin_control_net_qdisc.rs`（请求解析、选项校验、授权、加锁、所有权、Linux 实现）、`plugin_control_net.rs`（admin trait 的 `qdisc_admin()`）、`plugin_control_net_other.rs`（非 Linux 桩）、`plugin_control_net_scope.rs`（namespace）、`plugin_resource_ownership.rs`（`net.link.qdisc` 的登记、恢复、清理顺序）、`plugin_host_capabilities.rs`（登记方法）、`plugin_manifest.rs`（`net_access` 的两个新操作）。
- `sdk/plugin/api-contract.json`：SDK contract 升到 24，加上三个方法。没有新加 runtime feature。
- 文档：`docs/PLUGIN.md`（宿主接口与 `net_access` 操作表）。

### 2.7 测试与验收（2a）

- 单元测试：选项的校验（每一项的边界、未知项、互斥）；netlink 编码与解码（往返，和内核头文件一致的属性号）；授权（没有 `qdisc.write`、接口不匹配）；所有权（默认 qdisc 上可以设、别人的不行、自己的可以改和删）；失败时的恢复（用假的 admin 让第二步失败）。
- root 测试（测试机，netns 里的 veth）：
  - 建：`replace` 之后 `tc qdisc show` 是 cake，选项与请求一致；`list` 读回来的也一致。
  - 改：换带宽和隔离模式，内核里跟着变；没给的选项回到默认。
  - 删：`delete` 之后回到默认 qdisc；再删一次返回 `false`。
  - 冲突：先手工 `tc qdisc add ... root fq_codel`，`replace` 被拒绝，手工的那个还在。
  - 越权：manifest 里没有授权的接口被拒绝。
  - 崩溃：`replace` 之后 `kill -9` daemon。重启后插件还启用：qdisc 还在，`list` 仍然说是它的，能改能删。重启前把插件停用：启动时 root 被删掉，回到默认。租约登记之后、改内核之前失败（让内核拒绝）：租约被撤掉，接口没动。
  - 插件停用：它名下的 qdisc 被删掉。
  - 没有 `sch_cake`：让模块加载不了，错误文字如 2.5。
  - 统计：打一点流量过去，`stats` 里的字节数和包数在涨，cake 一段有 tin。

实测（2026-12-13，测试机，内核 6.12.117，iproute2 6.1.0，`sch_cake` 是模块）：

- 本机：全量 2218 项通过（比这一阶段之前多 22 项），clippy `-D clippy::correctness` 通过。
- 测试机上的 Linux 测试二进制：`netlink::qdisc` 7 项、`plugin_control_net_qdisc` 15 项、`root_qdisc_*` 4 项（建改删对照 `tc -j`、流量后的统计、手工 root 被拒、没有 `sch_cake`）全部通过；跑完后 `kernel.modprobe` 复原，主机的接口没有变化。
- `scripts/qos-box`（真实 daemon，探针插件经 HTTP 发起每一次宿主调用）：74 项全部通过，daemon 日志里没有 panic。其中：
  - 设 8 Mbit/s，4 秒内通过 4 054 090 字节（设定值是 4 000 000，多 1.4%）；`stats` 里有包数、丢包数和 3 个 tin。
  - 没给的选项回到默认：`dual-srchost` / `nat` / `rtt 50ms` / `overhead 34` 改成只给带宽之后，是 `triple-isolate` / `nonat` / `rtt 100ms` / `raw`。
  - 从没 up 过的接口（内核的转储里没有它的 root）：`list` 报 `noop`、handle `0:`，可以接管；up 之后还是 cake；删掉后是 `noqueue`。
  - 多队列接口（默认 root 是 `mq`，每个队列一个子 qdisc）：`list` 报 root 而不是子 qdisc；`replace` 之后只剩 cake 一个；删掉后 `mq` 回来。
  - 没有 `sch_cake`（`kernel.modprobe` 指到 `/bin/false`）：错误文字如 2.5，接口没动，没有留下租约；模块能加载之后再设成功。
  - daemon 被 `kill -9`：qdisc 在没有 daemon 的时候还在；插件仍启用时重启后还是它的、能改；重启前把插件目录挪走：启动时 root 被删掉。
  - 插件停用：它的 qdisc 被删，手工挂的 `fq_codel` 不动。
  - 租约期间接口被删掉重建（同名，上面是别人的 qdisc）：`list` 说不是它的，`replace` 被拒，停用插件时不碰新接口。

## 3. 插件 `qos`（2b）

### 3.1 做什么

SQM：给每条 WAN 线路一个上行整形器，给每个 LAN 网桥一个下行整形器，都是 cake。目标是线路跑满时延迟不涨：不让包在运营商那一侧的大缓冲里排队，而是在路由器上、在略低于线路速率的地方排队并做公平调度。

- **上行**：cake 挂在 WAN 的**物理口**出口（WAN Core 状态里的 `real_interface`）。PPPoE 的封装在 Veer 的数据面里完成，发到物理口时已经是 PPPoE 帧。帧的网络头仍指向里面的 IP 包（pppoe_client 1.13.13、内核模块 1.3.2 起），所以 cake 和在其他线路上一样，从那里读 DSCP、流和 ACK。
- **下行**：cake 挂在 **LAN 网桥**的出口（LAN Core 状态里的网桥）。Veer 在 WAN 入口就把包重定向走了，IFB 接不到包，所以下行在包离开路由器、进 LAN 的地方整形。这是在瓶颈之后整形，cake 开 `ingress` 模式（丢掉的包也算进速率，和 IFB 上的入向整形同一个口径）。
- 上行在 NAT 之后，cake 只看得到路由器自己的 WAN 地址，本来只能按流公平（`triple-isolate`，源主机都是同一个，实际退化成按流和按目的主机）。cake 的 `nat` 选项查的是 conntrack，Veer 的 NAT 不在 conntrack 里，用不上。宿主有 `veer_nat`（第 5 节）时上行用 `dual-srchost` 加 `veer_nat`：先在终端之间公平，再在每个终端的流之间公平；旧宿主、或内核不能在 cake 上挂 cls_bpf 时仍是 `triple-isolate`，后一种情况在状态里有一条 `upload_per_flow` 提示。
- 下行的目的地址就是终端，用 `dual-dsthost`：先在终端之间公平，再在每个终端的流之间公平。

不整形的流量，写进文档和页面说明：

- 发给路由器自己的下行（路由器本机的下载）不经过 LAN 网桥，不整形。
- LAN 内部互访不经过网桥设备的队列（网桥在端口之间直接转发），不受影响。
- 路由器自己发往 LAN 的流量（DNS 应答、管理页面）和跨 LAN 的路由流量会经过目的 LAN 的下行整形器，算在下行额度里。
- XDP 转发引擎（`kernel_engine_order` 里有 `xdp`，默认没有）直接把包交给网卡驱动，不经过 qdisc：走 XDP 的流量不被整形。插件从 `plugin.host()` 的 `kernel_engine_order` 看到 `xdp` 时在状态里给出警告。

### 3.2 配置

资源 `settings`，单条记录 `default`：

```json
{
  "enabled": true,
  "lines": [
    {
      "wan": "wan", "interface": null,
      "upload_kbps": 19000,
      "download_kbps": 95000,
      "link": "auto",
      "overhead": null, "mpu": null, "link_layer": null,
      "ack_filter": "auto"
    }
  ],
  "lan_shares": {"lan": 100},
  "pace_limits": false
}
```

- `lines[].wan`：WAN Core 的状态记录 id，上行挂在它的 `real_interface` 上，线路是否可用看它的 `usable`。没有用 WAN Core 的部署（LAN Core 直接指定出口接口的 IPoE）改写 `lines[].interface`：直接给物理口名，接口存在就算可用。两者必须有且只有一个。
- 一条线路一项；`upload_kbps` 或 `download_kbps` 为 0 表示这个方向不整形。范围 100…10 000 000（100 kbit/s 到 10 Gbit/s）。
- `link`：线路类型，决定每个包按多大算（cake 的开销补偿）。数值是 IP 包之上的开销，取自 `tc-cake(8)` 的同名关键字：

  | `link` | overhead | mpu | link_layer | 说明 |
  |---|---|---|---|---|
  | `auto` | | | | WAN Core 状态里 `driver` 是 `pppoe` 时取 `pppoe`，否则（包括直接给接口名时）`ethernet` |
  | `ethernet` | 38 | 84 | none | 以太网 / 光纤 IPoE（14 + 4 FCS + 8 前导 + 12 帧间隔） |
  | `pppoe` | 46 | 84 | none | 以太网上的 PPPoE（再加 8） |
  | `docsis` | 18 | 64 | none | 有线电视 |
  | `vdsl2` | 22 | 0 | ptm | VDSL2 桥接 |
  | `vdsl2-pppoe` | 30 | 0 | ptm | VDSL2 上的 PPPoE |
  | `adsl-pppoe` | 40 | 0 | atm | ADSL，PPPoE LLC/SNAP |
  | `raw` | | | | 不补偿，按内核看到的包长算 |
  | `custom` | 自填 | 自填 | 自填 | 用 `overhead`/`mpu`/`link_layer` |

  下行和上行用同一组数：下行的瓶颈也是这条线路，虽然整形的地方是 LAN 网桥。cake 开了开销补偿后按“网络层长度 + overhead”计费，和设备上的二层头无关。PPPoE 线路的上行也是如此：Veer 的 PPPoE 帧里，内核记的网络头就是里面 IP 包的头，所以物理口上的 `pppoe` 同样是 46，不用修正。pppoe_client 1.13.12 及以前，网络头指向 PPPoE 头，那 8 字节由 cake 自己算进去了，插件因此给上行少加 8（qos 0.2.1 及以前）。只有一边是新版时，每个包差 8 字节，约 0.5%：新 qos 配仍在运行的旧内核模块，19 Mbit/s 的设置实际放行 18.9 Mbit/s（19000 × 1538 / 1546）。
- `overhead` / `mpu` / `link_layer`：`null` 取线路类型的值；给了就覆盖预设里的那一项（`custom` 的起点是 0 / 0 / none）。`overhead` -64…256，`mpu` 0…256，`link_layer` 为 `none/atm/ptm`。`raw` 不接受这三项。
- `ack_filter`：`auto` 在下行 ≥ 上行的 10 倍时打开（很不对称的线路上，ACK 会占满上行），`on` / `off` 强制。只用于上行；同口共用的几条线路按它们的上行、下行之和比较，取第一条的 `ack_filter` 和线路类型。
- `lan_shares`：有多个 LAN 时每个 LAN 分到下行的百分比（键是 LAN Core 状态记录的 id）。没写的 LAN 平分剩下的；只有一个 LAN 时不用写；写了的加起来超过 100 在保存时拒绝。算出来不足 100 kbit/s 的按 100 算（写满 100% 后没写的 LAN 就是这样），各 LAN 分到的加起来超过下行总额时状态里给出警告 `lan_shares`。写给不存在的 LAN 的额度不占别的 LAN 的份。第一版的限制：各 LAN 的额度不能互相借用。
- 下行整形器挂在 LAN Core 状态里每一个有网桥的 LAN 上（记录启用、`phase` 为 `applied` 或 `partial`）；用的线路类型取第一条可用的、有下行速率的线路。没有可用线路时下行记 `waiting`。多条线路时，下行总额 = 各条**可用**线路的 `download_kbps` 之和（线路掉线后重新算），不看某个 LAN 绑定的是哪条线路（第一版的限制）。多条线路落在同一个物理口上时（同一网卡上的多个 PPPoE 会话），上行取它们的和，状态里注明是共用。
- `diffserv`：上行 `diffserv3`（终端自己打的 DSCP，IPv4 和 IPv6 都认，PPPoE 线路也一样），下行 `besteffort`（公网来的 DSCP 不可信）。第一版不开放成选项。

校验分两层。manifest 里的 JSON Schema（`control.resource_schema.v1`）在保存时拒绝未知字段、类型不对和越界的值，速率在 1…99 之间的空档也在这一层（HTTP 400，记录不写入）。Schema 表达不了的——`wan` / `interface` 二选一、同一线路写两次、`lan_shares` 加起来超过 100——由插件在 `onResourceApply` 里拒绝并指出是哪一项：这时记录已经写入（宿主先提交记录再应用，HTTP 500 带应用错误，所有插件都是这个约定），插件不动已经挂着的整形器和状态，直到写入一份能用的设置。页面在提交前做同样的检查。最多 8 条线路、32 个 LAN 额度。

### 3.3 应用

一次 reconcile：

1. 读 `settings`；经 `wan.adapter` 服务找到 WAN Core，用 `plugins.resources.get` 读线路的 `status`（`usable`、`driver`、`real_interface`）；经 `lan.adapter` 找到 LAN Core，用 `plugins.resources.list` 读它的 `status`（每个 LAN 的网桥名）。没有装 WAN Core 或 LAN Core 不是错误：用 `wan` 指定的线路记 `waiting`，没有 LAN 就没有下行整形器。
2. 算出期望：接口 → cake 选项。WAN 不可用、接口还不存在的先不挂，状态记 `waiting`。
3. 对每个期望的接口：`net.qdisc.list` 读现状，选项不同才 `net.qdisc.replace`（同值不重复下发；`replace` 是整体值，本身幂等）。
4. 对 `net.qdisc.list` 里 `owned: true` 而不在期望里的接口：`net.qdisc.delete`。不另记自己挂过哪些：宿主的租约就是这份账。
5. 写 `status`（见下）。

触发：`settings` 写入（`runtime_apply`）；其他插件的 `status` 记录变化（`resource.changed`，宿主只投递有读权限的，即 WAN Core 和 LAN Core）；`net.link` 事件里的接口是当前计划提到的（上行口、按名字给的线路接口、LAN 网桥，网桥重建后旧租约作废，要重新挂），或事件丢失后的 `resync`；宿主的 reconcile。记录事件和 net 事件先合并 250 ms 再做一次。**一切如愿时没有定时器**：启用后空闲唤醒不增加。只有当这一次 reconcile 里有 `net.qdisc.replace` 被宿主拒绝（状态里是 `conflict`、`unsupported`，或内核报错的 `error`）时，才另有一个 30 秒的重试定时器（`qos_retry`）：删掉别人的 qdisc、后来才加载 `sch_cake` 都不发事件，而保存同样的设置宿主不会再调 `onResourceApply`。它在 reconcile 结束时按需设定（已设定时不往后推），没有被拒的时清掉，停用 / 关闭时也清掉；`waiting` 不触发它（它有自己的触发：状态记录和链路事件），设置本身用不了的 `error`（LAN 网桥同时是某条线路的上行口）也不触发，那要等设置改了。

`enabled: false`、插件停用或卸载：自己的 qdisc 全部删掉（停用和卸载由宿主的租约清理兜底）。

错误不重试成死循环：`replace` 被拒（别人的 qdisc、内核没有 `sch_cake`）记进状态，每 30 秒重试一次，直到挂上或设置变了；重试时已经生效的整形器不重发，状态没变不重写。`delete` 失败记进 `warnings`（`remove_failed`）。

### 3.4 状态与统计

资源 `status`，单条记录 `default`：

```json
{
  "enabled": true,
  "interfaces": [
    {"interface": "eth0", "role": "upload", "line": "wan", "lines": ["wan"], "state": "active", "bandwidth_kbps": 19000, "link": "pppoe", "message": ""},
    {"interface": "br-lan", "role": "download", "lan": "lan", "state": "active", "bandwidth_kbps": 95000, "link": "pppoe", "message": ""}
  ],
  "warnings": []
}
```

`state`：`active`（已挂上）、`waiting`（WAN 没起来或接口不存在）、`conflict`（接口上有不属于本插件的 root qdisc，`message` 里是宿主的原话）、`unsupported`（内核没有 cake）、`error`（其他）。上行项的 `lines` 是挂在这个口上的所有线路（同口共用时多于一条，`message` 写 `shared by lines …`），`line` 是其中第一条。一个网桥同时是某条线路的上行口时下行项记 `error`。`warnings` 放全局提示，每项 `{code, message}`，页面按 `code` 翻译：`xdp_engine`（XDP 转发引擎）、`lan_shares`（各 LAN 分到的超过下行总额）、`remove_failed`（摘不掉的整形器）。

动作 `stats`（`runtime_query`）：调一次 `net.qdisc.list({stats: true})`，只留 `owned` 的项，返回 `{status, interfaces: [{interface, kind, handle, options, stats}], sampled_at_ms}`：`status` 是上面那条记录，`stats` 原样是宿主的计数和每个 tin 的延迟、丢包、ECN、积压。页面开着时每 2 秒取一次，速率由页面用两次计数的差算；页面关了就没有任何轮询。

### 3.5 宿主配合：快路径立即让路

下一跳在网桥后面的快路径记录直接发往成员端口，不经过网桥设备（b0b82f3）；网桥上有非默认 qdisc 时守护进程不再镜像这个网桥，记录作废，包重新走网桥。现在这个判断只在整体核对时做（reconcile 之后、链路变化时、每 30 秒），所以 cake 刚挂上的头 30 秒里，已有连接的下行还在绕过它。

改动：netlink 监视器加订阅 `RTNLGRP_TC`。收到 `RTM_NEWQDISC` / `RTM_DELQDISC`，且是 root（parent 为 `TC_H_ROOT`）、所在接口是上一次核对认识的网桥时，立刻做一次整体核对（`resync_held`）。Veer 自己的 clsact 和挂在它上面的过滤器不满足这个条件，不触发。手工 `tc qdisc add` 也因此立即生效，不只是插件挂的。

实现：`veer-sys` 的 `qdisc_subscribe_with_options` 订阅这个组，只把 `RTM_NEWQDISC` / `RTM_DELQDISC` 和挂在 qdisc 上的过滤器的消息（第 5 节用）解析成 `QdiscUpdate` 交出来，class 消息和 clsact / ingress 上的过滤器直接丢掉。监视器在自己的循环里先丢掉非 root 的 qdisc（clsact 的 parent 是 `TC_H_CLSACT`），root 的交给 `spawn_blocking` 去调运行时的 `note_bridge_qdisc`，监视器不等它；`BridgePortMirror::note_qdisc` 只取镜像自己的锁，用上一次核对留下的链路表判断这个 ifindex 是不是网桥（被镜像的和因为别的原因跳过的都算），是才调 `resync_held`，从不等 reconcile。订阅断了按其他订阅的办法重订，重订成功后做一次完整 reconcile。在 Linux 上的检查办法：daemon 运行时 `tc qdisc replace dev br-lan root cake bandwidth 100mbit`，日志在 1 秒内出现 `next hops behind br-lan are sent through the bridge: qdisc cake`（以前最长要等 30 秒）；`tc qdisc del dev br-lan root` 后立即出现 `sent straight to its member ports`。

代价写进文档：LAN 网桥挂了整形之后，下行不再走“直达成员端口”的捷径（这是整形的前提，包必须经过网桥的队列）。

### 3.6 页面

`ui/index.html`，和其他自带插件同一套样式与只读模式处理：

- 顶部状态：每个接口一行（方向、接口、速率、按设备还是按连接平分、状态、原因）。
- 表单：启用开关；每条 WAN 一行：上行 / 下行（Mbit/s，页面换算成 kbit/s）、线路类型；“高级”里是 overhead / mpu / link_layer / ACK 过滤；多个 LAN 时出现额度分配。提示“填实测速率的 90%–95%”。
- 实时：每个接口的吞吐、丢包、ECN 标记、各 tin 的平均 / 峰值排队延迟（页面可见时轮询 `stats`）。
- 警告条：XDP 引擎、cake 不可用、冲突。

### 3.7 测试与验收（2b）

- 单元测试（`FakeHost` + `Harness`）：选项计算（各 `link` 预设、`auto`、ACK 过滤的 `auto`、额度分配、多线路求和、同口合并）；reconcile（同值不重发、不在期望里的被删、WAN 掉线后重算、冲突和不支持记进状态、停用后全删）；配置校验。
- 宿主：`RTNLGRP_TC` 事件触发核对的单元测试（root + 认识的网桥才触发）。
- 页面：`test-ui.test.js` 与 Playwright 用例（表单、状态、只读）。
- 测试机（`scripts/qos-box`，部分 `sqm`）：客户端 netns — 路由器（真实 daemon，LAN Core 网桥和出向 NAT、qos；线路按接口名指定）— “运营商” netns（两个方向各一个带深缓冲的限速器，100 / 20 Mbit）— 服务器 netns。
  - 不开 qos：上行、下行各自满载（iperf3 多流）时，客户端到服务器的 ping 延迟增量是几百毫秒（确认拓扑确实有问题可治）。
  - 开 qos（95 / 19 Mbit）：同样的负载，延迟增量 < 15 ms；吞吐 ≥ 设定值的 95%。吞吐按设定值的口径算（每个包的 IP 长度加线路开销），用“运营商”一侧接口的字节数和包数计数器换算，不用 cake 自己的计数；同时给出 iperf3 的净荷速率。
  - 两个终端同时下载，一个 1 条流、一个 8 条流：各得约一半（`dual-dsthost`）。
  - cake 挂上后 1 秒内，已有的下行连接改经网桥（快路径让路，3.5）；摘掉后回到直达。
  - 改速率：原地生效，连接不断。
  - 关闭（`enabled: false`）和停用插件：两个接口回到默认 qdisc；空闲唤醒与没装插件时一样；吞吐与没装插件时一样（零开销）。
  - PPPoE（`QOS_WAN=pppoe`，对端是 accel-ppp）：确认用 3.2 的开销时上行按设定值限速。
  - `class` 部分：从 40 个端口各发一个 UDP 包，DSCP 为 0、EF、CS1，IPv4 从终端发，IPv6 从路由器自己发；它们分别从 best effort、voice、bulk 三个 tin 出去，40 条流各排各的队列。

实测（2026-12-13，2b，测试机，内核 6.12.117，iproute2 6.1.0，iperf 3.12；线路 20 / 100 Mbit/s，设置 19 000 / 95 000 kbit/s，16 条流 40 秒）：

- 本机：全量 2250 项通过、0 失败、18 项忽略；其中插件 26 项。clippy `-D clippy::correctness` 通过（`veer-plugin-qos`、`veer-sys`、`veer-app`）。插件页面测试 65 项、WebUI 测试 186 项通过；Playwright 的“QoS page”和“bundled plugin pages”6 项通过。
- 测试机上的 Linux 测试二进制：`netlink::qdisc` 8 项、`plugin_control_net_qdisc` 20 项、`kernel_tc_bridge_ports` 7 项、`procmgr_kernel_netlink` 39 项、`root_qdisc_*` 5 项（新增的一项：LAN Core 的身份建网桥，qos 的身份在上面挂 cake、删、再挂，LAN Core 删网桥，qos 清理）。2a 的 `run.sh api` 用新的 daemon 重跑，74 项通过。
- `run.sh sqm`（真实 daemon，带内核数据面；LAN Core、出向 NAT、qos，PPPoE 时加 WAN Core 和 PPPoE Client 对 accel-ppp）：IPoE 90 项、PPPoE 92 项全部通过，daemon 日志里没有 panic，跑完主机上没有留下接口和 netns。

| | IPoE | PPPoE |
|---|---|---|
| 不开 qos，上行满载时 RTT p50 | 571 ms | 502 ms |
| 不开 qos，下行满载时 RTT p50 | 172 ms | 173 ms |
| 开 qos，上行满载时 RTT 平均 / p50 / p95 / 最大 | 0.6 / 0.4 / 1.5 / 5.4 ms | 0.6 / 0.4 / 1.8 / 2.5 ms |
| 开 qos，下行满载时 RTT 平均 / p50 / p95 / 最大 | 0.1 / 0.1 / 0.3 / 0.4 ms | 0.1 / 0.1 / 0.3 / 0.5 ms |
| 上行吞吐，设定值口径（iperf3 净荷） | 18 998 kbit/s，99.99%（17 879） | 18 986 kbit/s，99.93%（17 773） |
| 下行吞吐，设定值口径（iperf3 净荷） | 91 290 kbit/s，96.1%（85 963） | 91 031 kbit/s，95.8%（85 253） |
| 两个终端同时下载，1 条流 / 8 条流 | 44 669 / 43 020 kbit/s | 44 431 / 42 692 kbit/s |
| 下行改成 50 000 kbit/s（连接不断） | 49 798 kbit/s | 49 232 kbit/s |
| 物理口 / 网桥上的 overhead | 38 / 38 | 38 / 46（2026-12-24 起 46 / 46） |

空闲时的 RTT 是 0.1 ms，所以表里的数就是延迟增量。

- 下行比设定值低 4% 左右是 `ingress` 模式的本意：被 cake 丢掉的包也算进速率（它们已经占用过线路），这一次 355 984 个包里丢了 12 807 个（3.6%）。流越少丢得越少，越接近设定值。上行没有这一项，所以贴着设定值。
- PPPoE 上行（pppoe_client 1.13.12、qos 0.2.1 及以前）：`tc -s` 报网络层偏移 14、网络层长度 16 … 1500（MTU 1492 加 8 字节 PPPoE 头），所以上行少加 8（3.2）。不减时同样的设置实测 18 901 kbit/s（99.5%，等于 19 000 × 1538 / 1546）。
- PPPoE 上行 2026-12-24 重测（pppoe_client 1.13.13、qos 0.2.2，含 `class` 部分；IPoE 109 项、PPPoE 111 项全部通过）：偏移 22，overhead 46，不用修正；18 984 kbit/s（99.9%），上行满载时 RTT 0.5 / 0.5 / 1.2 / 2.6 ms。两个终端同时上传，1 条流和 8 条流分到 8 945 / 8 843 kbit/s。DSCP 0、EF、CS1 分别从 best effort、voice、bulk 出去，IPv4 和 IPv6 都是，40 条流排在 39 个队列里。旧版把 IPv4 的 EF 和 CS1 放进 best effort，把所有 IPv6 放进 voice，40 条流挤在一个队列里。带内核模块（1.3.2，veth 和直通两种边界）做同样的测试，tin 和队列结果相同；模块 1.3.1 把所有包都放进 best effort。
- 快路径让路（3.5）：cake 挂上后的 1 秒里，正在跑的下载有 99%（PPPoE 100%）的包经过网桥；摘掉后新的下载回到直达成员口（经过网桥的 3% / 0%）。
- 同样的设置再保存一次：内核里没有 qdisc 事件（`tc monitor`）。只改下行速率：只有网桥上的 1 个事件，物理口的没有重发。
- 冲突：物理口上有手工加的 `fq_codel` 时状态是 `conflict`、原话里写着种类和 handle，网桥照常整形，手工的那个没被碰；把它删掉之后 29 秒（PPPoE 30 秒）自己恢复成 `active`。
- 被拒的设置：未知字段、1…99 的速率是 400，记录没有存；额度超过 100% 是 500、应答里写着原因，记录存了，整形器和状态没动。
- daemon 停了再起：两个 cake 一直在，起来后状态是 `active`、速率没变。LAN Core 停用再启用：网桥没了的时候状态里没有下行项、上行照旧；新的网桥（ifindex 变了）重新挂上，终端通。`enabled: false` 和停用插件：两个接口回到 `noqueue`。
- 空闲 45 秒窗口，daemon 加 worker 的唤醒：没启用插件 1.09 次/秒，启用但不整形 0.80，整形中 0.76（PPPoE：4.04 / 5.47 / 3.96，是 PPPoE 会话自己的开销）；三个窗口里插件自己的线程一次都没有被唤醒，差别来自 LAN Core 处理邻居事件。

## 4. 按终端限速（2c）

按终端计数、限速和断流不是 `qos` 插件的一部分：它在 core 的 TC 数据面里（终端表，配置 `device_table`），由宿主的 `/api/devices` 接口管理，设计、接口和验收见 [DEVICES.md](../../DEVICES.zh-CN.md)。它和 cake 互不依赖，可以同时开：终端限速在 TC 里先丢超限的包，cake 再在接口队列上调度剩下的流量。

## 5. 上行按终端平分（2d）

### 5.1 怎么做

上行的 cake 挂在 WAN 口，那里所有 IPv4 包的源地址都已经是路由器的。cake 自己有三种办法分主机，前两种用不上：按包里的地址（都一样）、按 conntrack（`nat`，Veer 的 NAT 不在里面）、按 tc 过滤器的结果。cake 的 `fwmark` 选项只选优先级 tin，和主机无关。第三种可行：root cake 上的过滤器返回的 classid，主号 1…1024 就是主机编号，次号 0 表示流照常散列（tc-cake(8) “OVERRIDING CLASSIFICATION WITH TC FILTERS”）。所以分两步：

- **标记**（`internal/app/ebpf/forward-tc-bpf.c` 的 `mark_lan_sender_v4`）：转发程序改写源地址之前写 `skb->mark = 0x76660000 + 编号`，编号是源地址折叠成 10 位再加 1，同一个 /22 里的地址编号都不同。更大的 LAN 里两台设备可能同号，它们合占一份。打标记的是：出向 NAT 的上行包（对称和全锥、完整路径和连接缓存）；端口转发的回程包（LAN 里的服务器发出去的数据也是它的上行，完整 NAT 和透明转发都算）；这些包的后续分片。下行不打。
- **分类器**（`crates/veer-app/src/lan_sender_mark_linux.rs`）：cake 上一个 9 条指令的 cls_bpf 过滤器 `veer_lan_sender`，标记高 16 位是 `0x7666` 时返回 `编号 << 16`，否则返回 0（没匹配，cake 按包里的地址散列）。

标记的高 16 位 `0x7666` 归宿主所有，插件不要使用（`0x7665` 是 IPv6 出口目标的，见 [PLUGIN.md](../../PLUGIN.zh-CN.md)）。标记在 `bpf_redirect` 和同一命名空间的 veth 里保留，所以分段模式的 PPPoE（`veerl0` → `veerp0` → 物理口）一样有效；穿过命名空间时内核会清掉它，所以 `veer_nat` 只能用在宿主命名空间。

按包里的地址就能分开的不需要标记：没有经过 NAT 的 IPv6（NPTv6 也是一对一），cake 的 `dual-srchost` 直接用源地址。

### 5.2 开关

没有 cake 读标记时不打标记，默认就是这样。开关不单独保存，以内核里的状态为准：宿主命名空间里有任何一个 root cake 带这个过滤器，标记就开。守护进程在每次 reconcile 之后、收到 root qdisc 或 qdisc 过滤器的 `RTNLGRP_TC` 消息时、带过滤器的接口被删时重新看一遍，把结果写进 `nat_config_v4` 的标志位（完整路径）和 `tc_flow_cache_state_v4.enabled` 的一位（连接缓存）；连接缓存的记录不作废。重启和热重启之后 cake 和过滤器还在，第一次 reconcile 就能找回来。日志在开关变化时各有一行（`packets to the uplinks carry a mark for their LAN sender`）。

### 5.3 接口

`net.qdisc.replace` 的 cake 选项 `veer_nat`（布尔，默认 false），`net.qdisc.list` 在 `options` 里报告它。和其他选项一样是整体值：没给就拿掉。过滤器挂不上时（内核没有 `cls_bpf`，或优先级 1 的位置已经有别的过滤器）整个 `replace` 失败，cake 恢复成原来的设置，错误里写明 `cake veer_nat`。运行时特性 `control.net_qdisc.veer_nat.v1`（SDK contract 38）。

### 5.4 边界

- 经 VPN 核心出去的流量从路由器自己的进程发出，和路由器自己的流量一起算一台设备。
- 同一台终端的 IPv4 和 IPv6 算两台（cake 按地址认主机）。
- XDP 引擎转发的包不经过 qdisc，和 3.1 一样。

### 5.5 测试与验收

- 单元测试：编号范围和同一 /22 内不重复；选项解析、往返、命名空间限制；插件在有特性、没有特性、内核挂不上过滤器三种情况下的选项和提示。
- root 测试（`lan_sender_mark_linux/tests.rs`、`plugin_control_net_linux/tests.rs`）：分类器对各种标记的返回值；真实流量逐包核对标记（对称 / 全锥 × 有无连接缓存、分片、完整 NAT 和透明转发的回程），没有 cake 要求时一个都不打；开关随 cake 增删、重启找回、接口删除；过滤器随选项增删、原地修改时保留、挂不上时恢复。
- 测试机（`scripts/qos-box`，部分 `up`）：两个客户端同时上传，一个 1 条流、一个 8 条流，应当各得约一半；去掉过滤器之后按流平分（1 条流的只得约九分之一）。IPoE 和 PPPoE 各跑一遍。
- 开销（`QOS_AB_VARIANTS="marks flows" run.sh bpftime`）：同样的 cake，一组由插件挂（有标记和过滤器），一组手工用 tc 挂（都没有），UDP 上传 200 Mbit/s，比较每个包的 TC 程序时间。
- 校验器：`forward-tc` 在 clang 14 / 18 / 21 编译、内核 5.10.0-32、5.15.0-25、5.15.0-203、6.12 上全部加载；最大的程序从 598,874 条指令涨到 648,364 条（上限 100 万）。

实测（2026-12-18，测试机，内核 6.12，线路 20 / 100 Mbit/s，上行整形到 19 Mbit/s）：

| 同时上传（kbit/s） | 1 条流的客户端 | 8 条流的客户端 |
| --- | --- | --- |
| IPoE，有过滤器 | 9,024 | 8,864 |
| IPoE，去掉过滤器 | 1,929 | 15,963 |
| PPPoE，有过滤器 | 8,918 | 8,873 |
| PPPoE，去掉过滤器 | 1,965 | 15,833 |

每个上行包的 TC 程序时间从 577 ns 涨到 668 ns（各 6 次的中位数，多出来的约 90 ns 里包括过滤器自己的一次运行）。没有整形上行、或者整形用的是没有过滤器的 cake 时不打标记，没有这笔开销。满载时的往返延迟、吞吐和空闲唤醒和 3.7 的结果一致。

## 6. 给按终端限速排队（2e）

按终端限速（2c）可以把超速的包扣到该发的时候再发，而不是丢掉（[DEVICES.md](../../DEVICES.zh-CN.md) 第 3.6 节，Linux 5.18 起），前提是它出去的端口上是 `fq`。多数发行版的默认队列不是 `fq`，所以由插件来设：`settings` 里的 `pace_limits`（默认关），页面上是“设备限速时让包排队，不丢包”。它和 `enabled` 互不相关：路由器可以只给限速排队，不给线路整形。

哪些端口（`plan.rs` 的 `pacers`）：

- 上行：WAN Core 状态里每条**可用**线路的 `real_interface`，不管它在 `lines` 里有没有写，以及 `lines` 直接给出的接口。PPPoE 时就是会话下面的物理口，daemon 看的也是它（`output_interface`）。
- 下行：每个 LAN 网桥的每个端口。网桥自己没有队列，或者挂着第 3 节的 cake，两者都可以留着：发送时间会一直带着，网桥上的整形器决定谁先走，端口把包扣到它的时间。
- 没有自己队列的 VLAN 按它的父接口算。
- 有上行整形器的端口保持不变。cake 不等发送时间就把包发出去，所以那个方向仍然丢包，状态记 `shaped`。

在这些端口上做什么：root 已经是 `fq`，或者是 `mq` 且每个队列都是 `fq`，就什么也不做，机器的默认队列就是 `fq`（`net.core.default_qdisc`）时也一样。否则用 `net.qdisc.replace` 设 `fq`，选项是：

| 选项 | 值 | 原因 |
|---|---|---|
| `limit` | 10000 | 内核默认 |
| `flow_limit` | 1000 | 一条连接可以有 50 毫秒的包在等（限速的排队上限）。用默认的 100 个包时，限速高于约 24 Mbit/s 的连接会在这里丢包 |
| `orphan_mask` | 65535 | 转发的包没有套接字，fq 用哈希的若干位区分它们，默认 10 位。和被限速的连接撞在一起的连接要排在它后面，哪怕它属于没有限速的终端；取 16 位时这很少发生 |

`status` 里这些行是 `role: "pace"`，有线路的接口或网桥、`line` 或 `lan`、`ports` 和 `state`：3.4 的那些状态，再加 `shaped`。3.3 的规则照样适用：同值不重复下发，被拒的端口每 30 秒重试，不再需要的端口还回去，一切如愿时没有定时器。有端口加入正在排队的网桥时会重新核对（链路事件里的 `master_index`）。没有 `control.net_qdisc.fq.v1` 的 Veer 记 `unsupported`。

`stats` 不含这些端口：它们的流量没有整形，而且网桥的各端口会把同一份流量算两遍。
