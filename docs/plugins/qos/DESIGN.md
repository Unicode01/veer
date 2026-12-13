# QoS / 智能流控 设计

状态：2a（宿主 `net.qdisc`）已实现（本节按实现修订过）。插件 `qos`（2b）和按终端限速（2c）的设计在各自开工前补到本文。

## 1. 目标与分工

- **2a**：宿主给插件一个管理接口队列的接口 `net.qdisc`。插件自己不能跑 `tc`，也不该能：队列是宿主机的全局状态，要有所有权、冲突检查和崩溃后的恢复。
- **2b**：插件 `qos`（SQM）。上行在 WAN 物理口的出口挂 cake；下行在 LAN 网桥的出口挂 cake（Veer 在 WAN 入口就把包重定向走了，IFB 接不到包，所以下行只能在 LAN 出口整形）。
- **2c**：按终端限速，用 core 数据面的终端表做令牌桶，不走 qdisc。

本文第 2 节是 2a。

## 2. 宿主接口 `net.qdisc`（2a）

### 2.1 范围

只管**接口的 root qdisc**，只支持白名单里的种类，第一版只有 `cake`。不提供 class、filter、ingress qdisc，也不让插件传任意的 netlink 属性：能设的选项逐个列在下面，各有取值范围。以后要加种类（`fq_codel`、`fq`）是在白名单里加一项和它的选项表，接口形状不变。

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
| `fwmark` | 整数掩码 0…4294967295（给以后按终端公平用）；默认 0 | `TCA_CAKE_FWMARK` |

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
