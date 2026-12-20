# DNS Core 插件设计

[English](DESIGN.md) | 简体中文

状态：lab。阶段 1a（转发、缓存、hosts、状态页）已验收；1b（拦截与分流上游）见第 10 节；1c（lan_core 一键下发）见第 11 节；1d（DoT/DoH 上游、查询日志）见第 15 章。

## 1. 目标

在路由器上提供一个给 LAN 用的 DNS 服务：

- 本地缓存：重复查询不再问上游。
- 自定义 hosts：本地名字直接回答，不外泄给上游。
- 域名拦截与分流上游（1b）。
- lan_core 一键把 LAN 下发的 DNS 指向本机（1c）。

约束：

- 不用的人零开销；启用后空闲时不产生定时唤醒。
- 查询不经过宿主进程：宿主重载、其他插件阻塞都不影响解析延迟。
- 崩溃只影响 DNS，不影响拨号和 WAN 插件。
- 不在 WAN 上监听。

非目标：递归解析（只做转发）、DNSSEC 校验（透传 DO/AD/CD 位和 RRSIG）、权威区。

## 2. 结论：服务跑在插件自己的 worker 进程里

`dns_core` 声明 `"worker": "dedicated"`，插件库在自己的 worker 进程里起一个服务线程，自己开 socket。主实例（handler）只做控制：读配置、把编译好的配置交给服务线程、读统计。

为什么不用宿主的 `net.socket` watch：每个 datagram 都是一次宿主 → worker 的事件加一次回写调用，同一插件的事件还是串行的，一次慢的上游会挡住所有查询。为什么不做成宿主内的服务：功能逻辑进了宿主，解析路径上多一个故障域。

代价：宿主热重启时 worker 一起重启，DNS 有约 1–2 秒空窗（与 DHCP 相同）；服务的存活靠宿主把 worker 带回来（见第 7 节）；插件库自己的 socket 不经过宿主的 `net_access` 检查，manifest 里的 `net.udp`、`net.tcp` 声明只用于让权限摘要如实显示。

## 3. 进程内结构

```
handler（主实例，串行）            服务线程（事件循环，单线程）
  onReconcile / onResourceApply      mio Poll：
    读 settings、upstreams、hosts      监听 socket（每个地址 UDP + TCP）
    读接口地址（net.link.get）         客户端 TCP 连接
    编译 Config                        上游查询（每次一个随机端口的 UDP socket，
    ── Control::Configure ──────────▶   截断时改 TCP）
  onAction status / lookup / flush     截止时间堆（没有在途查询时无限等待）
    ── Control::… ─────────────────▶  缓存、hosts、统计
  onWake（服务线程 panic 时重启）  ◀── host.post
```

- 事件循环用 `mio`（工作区已有的依赖），Linux 上是 epoll，Windows 上也能跑，所以带真实 socket 的测试在两边都能跑。
- 单线程：缓存、在途表都不加锁。测试机上一次缓存命中是一次 `recvfrom`、一次哈希查找、一次 `sendto`。
- 没有周期定时器：缓存过期在查询时判断，容量满了淘汰最久没用的；事件循环只在有在途上游查询时才带超时等待。
- F1：`veer_plugin::service::ServiceThread`（SDK）负责线程的生命周期：起线程、带唤醒地发控制消息、卸载或实例销毁时停止并等待、线程 panic 时经 `host.post` 通知主实例。UPnP 插件以后共用。

## 4. 查询处理

1. 解析头部和问题段。不是标准查询（QR=1、opcode≠0、问题数≠1）回 FORMERR / NOTIMP；解析不了的包丢弃。
2. **hosts**：名字在本地表里时本地回答。A / AAAA 返回对应地址；名字存在但没有这个族的地址，或查的是其他类型，回空的 NOERROR，不转发（本地名字不外泄）。本地地址的 PTR 也本地回答。
3. **缓存**：键是（小写名字，类型，类别，DO 位）。命中时把剩余 TTL 写回各条记录，换上客户端的 ID 后发出。
4. **转发**：同一个问题已有在途查询时挂到它上面（不重复问上游）；否则向上游组发出。
5. 上游应答校验：来源地址（已 connect 的 socket）、ID、问题段一致，才接受；接受后按 TTL 写入缓存，回给所有等待的客户端。

应答大于客户端能收的 UDP 大小（EDNS 声明值，没有 EDNS 时 512，上限 1232）时回 TC=1 的空应答，客户端改用 TCP 取。

### 缓存规则

- 正应答：TTL 取所有记录里最小的，夹在 `min_ttl..max_ttl` 之间。
- NXDOMAIN 和空的 NOERROR：按 RFC 2308 取权威段 SOA 的 `min(TTL, MINIMUM)`，上限 `negative_max_ttl`；没有 SOA 不缓存。
- 不缓存：TC=1 的应答、其他 rcode（SERVFAIL 等）。
- 容量按条数（默认 10000）和单条大小（4096 字节）限制，满了淘汰最久没用的。
- 过期的应答可以在取新应答期间先用着，常用的应答也可以提前更新；两项默认都关（0.6.0，见 15.2）。

### 上游

- 以下说的是用普通 DNS 问的服务器；经 TLS 的（0.6.0）见 15.1。
- 每次查询新开一个 UDP socket（内核分配随机源端口）并 connect 到上游，加上随机 ID，防伪造应答。
- `race`（默认）：同时问组内所有服务器，先到的有效应答胜出。`order`：按顺序问；一台服务器在 `timeout_ms`（默认 2 s）内没有应答，或者答了失败，就接着问下一台。先问的那台没有被放弃，它晚到的有效应答照样算数。
- 应答带 TC 时对同一台服务器改用 TCP 重问。
- 总期限 5 s，到期回 SERVFAIL。`timeout_ms` 只决定多久去问下一台，不提前结束查询。
- 客户端在 800 ms 之后重发同一个问题时，向还没应答的上游再发一次（第一个包可能丢了）。
- 上限：在途查询 512 个，同时打开的上游 socket 512 个，同一个问题最多 64 个客户端等待；超出的查询直接回 SERVFAIL。
- SERVFAIL / REFUSED 的应答在 `order` 下换下一台；所有服务器都这样时把最后一个应答原样回给客户端。

#### `order` 下把不回答的服务器排到后面

- 每台上游服务器有两项运行状态，和它的统计放在一起：连续记过的次数，以及排后截止时间。服务器列表或策略一改，这两项和统计一起重建。
- 一个查询开始问上游时定下自己的顺序：没被排后的服务器在前，按配置顺序；排后的在后，也按配置顺序。查询中途不再改顺序。
- 记一次过：
  - 等某台服务器的 `timeout_ms` 到了，它的这次交换还开着（一个字也没回），查询去问下一台时；
  - 查询到 5 s 总期限时还有交换开着，每台这样的服务器各记一次。
- 只在 `order` 下记过；已经在排后期内的服务器不再记（一次排后只记一次）。
- 记过后排后时长 = 30 s × 2^(次数−1)，最多 600 s：30、60、120、240、480、600 s。
- 这台服务器对我们任何一个查询的应答（有效应答、失败 rcode、带 TC 的截断应答）都会把次数清零、取消排后。连接被拒之类没有应答的失败既不记过，也不清零。
- 排后期过了，服务器回到配置里的位置；次数保留，下一次记过排得更久，直到它再应答一次。
- 不加定时器，也没有周期性工作：只在查询开始和上面几个时点看一眼时间。
- `race` 不受影响：所有服务器同时问，不记过。
- `status` 动作的每台上游统计带 `demoted`：此刻是否在排后期内。

## 5. 监听

`settings.listen_interfaces` 列出 LAN 接口（默认空 = 不监听）。插件读这些接口的地址，在每个地址上各绑一对 UDP / TCP socket（IPv6 链路本地地址带 scope），不绑通配地址：应答的源地址天然等于客户端问的地址，也不会在 WAN 地址上应答。每个 socket 还用 `SO_BINDTODEVICE` 绑在所属接口上：Linux 默认接受从任何接口进来、目的是本机任一地址的包，只绑地址的话，WAN 一侧能把包发到 LAN 地址（公网 IPv6 前缀下的 LAN 地址尤其如此）并得到应答；绑了接口之后，只有从这个 LAN 接口进来的查询才会被收下。

地址变化（`net` 事件）后 250 ms 重新对齐监听：新地址绑上，消失的关掉，没变的不动。绑不上的地址（例如还在做 DAD 的 IPv6 地址、端口被占用）记在状态里，2 s 后重试，间隔翻倍到 60 s，直到成功或地址消失；全部绑上后不再触发。

插件用到的宿主定时器只有三个，都是一次性的，空闲时一个也不挂：地址变化后的对齐（250 ms）、绑定重试（2–60 s）、服务线程结束后的重启（见第 7 节）。

客户端 TCP：两字节长度前缀，最多 64 个连接，空闲 10 s 关闭。监听的 UDP socket 向内核申请 1 MiB 接收缓冲（实际不超过 `net.core.rmem_max`），服务线程被调度走的那几毫秒里到的查询在里面等着，不被丢掉。

## 6. 资源与动作

| 资源 | 内容 |
|---|---|
| `settings`（一条，key `default`） | `enabled`、`listen_interfaces`、`port`（默认 53）、`cache_entries`、`min_ttl`、`max_ttl`、`negative_max_ttl`、`local_ttl`、`block_response`（`zero` / `nxdomain`，1b）；`stale_seconds`、`prefetch`、`query_log`（0.6.0，第 15 章） |
| `upstreams`（每组一条，最多 16 组） | `servers`（`223.5.5.5`、`119.29.29.29:53`、`[2400:3200::1]:53`）、`strategy`（`race` / `order`）、`timeout_ms`、`interface`（1b，可空）、`through_exit`（0.3.0，见第 12 节）；`bootstrap`、`proxy`、`proxy_username`、`proxy_password`，以及 `tls://` 和 `https://` 形式的服务器（0.6.0，见 15.1）；`default` 组回答没被分流的名字 |
| `hosts`（每个名字一条） | `name`、`addresses`、`enabled`；`*.` 开头表示该后缀下的所有名字 |
| `rules`（1b，每个规则集一条，最多 32 条） | `name`、`enabled`、`action`、`upstream`、`domains`、`url`、`interval_hours`、`interface`，见 10.1；`category`（0.4.0，13.4）；`file`、`proxy`、`proxy_username`、`proxy_password`（0.5.0，第 14 章） |
| `list_state`（1b，插件写，每个有订阅或文件的规则集一条，key 相同） | 见 10.6 |
| `status`（插件写） | `state`、每个监听地址的状态和错误、`upstreams`、`strategy`（这两项是 `default` 组的）、`groups`（每组的 `key`、`servers`、`strategy`、`interface`）、`rules`（生效的规则集数）、`block_response`、`hosts`（生效的本地名称数）、`problems`、`restarts`；0.2.1 起还有 `interfaces`（设置里列的监听接口）和 `port`，停用时也写。它也是服务 `dns.resolver` 1.0.0 的资源，1c 里 lan_core 读它判断某个 LAN 上有没有本机 DNS |

| 动作 | 说明 |
|---|---|
| `status`（查询） | 统计：查询数、缓存命中、本地回答、转发、上游超时、SERVFAIL、缓存条数、上游平均延迟、在途数；1b 起还有 `blocked`、每个规则集的 `entries` 和 `hits`、每个上游组各自的服务器统计（`groups`），以及各订阅的 `list_state`（`lists`，页面靠它显示订阅状态，不需要读 `list_state` 资源）；0.5.0 起还有 `updating`，见 14.4；0.6.0 起还有 `stale`、`refreshes`、`connections` 和每台服务器的 `error`，见第 15 章 |
| `lookup`（查询） | 让服务按正常流程解析一个名字，返回由哪一步回答（hosts / 缓存 / 拦截 / 上游）、rcode、地址和耗时；拦截时带 `rule`，转发时带 `upstream`（组的 key）；0.5.0 起还有 `through_exit`，见 14.5 |
| `flush_cache` | 清空缓存 |
| `refresh_lists`（1b） | 立即检查订阅；payload 可带 `key` 只查一个，这时也可以是上传的文件（0.5.0） |
| `interfaces`（查询，0.5.0） | 上游组和下载可以选的接口，见 14.1 |
| `file_verify`（查询，0.5.0） | 宿主在保存或删除上传的文件之前调用，见 14.3 |
| `query_log`（查询，0.6.0） | 最近的查询，见 15.3 |
| `clear_query_log`（0.6.0） | 清空查询日志；只读模式下拒绝 |

`status` 记录里的 `problems` 是一组人能读的句子，列出配置里没有生效的部分：被拒的本地名称（名字或地址写错、没有地址）、不存在的监听接口、还没有地址的监听接口、没设监听接口、没设上游服务器（只回答本地名称）；1b 起还有：上游组绑定的接口不存在、`forward` 规则集引用的组不存在或没有服务器、存下的订阅表读不出来（随后重新下载）。绑不上的监听地址不在 `problems` 里，而是写在该地址自己的 `error` 上。

`state` 取值：`disabled`（`enabled` 为 false，服务不跑）；`running`（配置全部生效）；`degraded`（某些配置项没有生效，例如有监听地址绑不上、有接口没有地址、有本地名称被拒，其余部分照常服务）。

## 7. 失败与降级

- 服务线程 panic 或自己返回：`ServiceThread` 捕获后 `host.post`，主实例在 `onWake` 里记一次（`status` 的 `restarts`），1 s 后按当前配置重启服务；第四次起隔 30 s。
- worker 进程结束（被杀、崩溃、内存不足，或某个 handler 超时被宿主停掉）：服务线程随进程一起没了，也没有 handler 会来把它叫起来。宿主负责带回来：独立 worker 在插件仍启用时结束，宿主约 250 ms 后启动新的 worker 并运行插件的 reconcile，`onReconcile` 重新读配置、起服务线程；两分钟内接连结束时等待翻倍到 30 s（`docs/PLUGIN.md` 的 `control.worker`）。测试机上 `kill -9` worker 后不到 0.5 s 恢复应答。
- 上游全部不可达：回 SERVFAIL；除非设了 `stale_seconds`（0.6.0，见 15.2），不拿过期缓存顶替。
- 插件停用或卸载：停止服务线程、关闭所有 socket。此时如果 LAN 还在下发本机作 DNS，终端会解析失败；1c 里 lan_core 在 dns_core 不可用时提示并可回退到上游。
- 配置无效（没有上游、地址写错）：拒绝应用，保留上一份配置继续服务。

## 8. 测试与验收（1a）

- 单元测试（Windows 和 Linux 都跑）：报文解析（压缩指针成环、越界、标签超长）、TTL 改写、缓存的过期与淘汰、负缓存、hosts 匹配、配置校验。
- 带 socket 的测试（回环地址，假上游）：转发、缓存命中后上游不再收到查询、在途合并、超时换下一台、TC 改 TCP、客户端 TCP、大应答回 TC、重新配置时监听的增删。
- handler 测试（`FakeHost`）：reconcile 写出 `status`，动作返回统计。
- 测试机（netns 里真实 daemon + 插件）：
  - `dig` 逐项验证：缓存命中、TTL 递减、TCP、hosts、空 NOERROR、PTR。
  - 压测：缓存命中 ≥ 20k qps，p99 < 1 ms。
  - 空闲：启用 DNS 且无查询时，worker 进程 60 秒内的唤醒次数与未启用时相比无增量。
- 页面：Playwright 用例（状态、设置保存、hosts 增删、解析测试）和 `npm test`。

测试机脚本在 `scripts/dns-core-box/`（`inner.sh` 在 netns 里起真实 daemon、假上游 `fakedns.py` 和客户端；压测工具是 `plugins/dns_core/examples/dnsload.rs`）。

### 实测（2026-12-13，测试机：4 vCPU 虚拟机，内核 6.12，客户端、服务和假上游在同一台机器的不同 netns 里）

功能、运行中变更和恢复共 95 项检查全部通过。

| 项 | 结果 |
|---|---|
| 缓存命中吞吐（16 个客户端连续发） | 约 80k qps，无丢失 |
| 20k qps 固定速率，10 秒 | 20 万个查询全部应答；p50 约 60 µs，p90 约 210 µs |
| 20k qps 的 p99 | 12 轮：0.77–1.34 ms，中位 0.94 ms，7 轮低于 1 ms |
| 同一路径上的对照，20k qps 的 p99 | 最小 UDP 回显 0.51–0.98 ms（中位 0.62）；dnsmasq 2.90 热缓存 0.84–1.17 ms（中位 1.02） |
| 40k qps 固定速率 | 丢 0.03–0.2%（监听 socket 的接收缓冲溢出，内核计数与丢失数一致），p99 1.5–2.0 ms |
| 服务线程 CPU（20k qps） | 每秒约 0.41 s，其中用户态 0.05 s：每个查询约 2.7 µs 花在 DNS 处理上，其余是收发的系统调用 |
| 空闲唤醒（60 秒窗口） | worker 0.00 次/秒；daemon 在未加载插件、DNS 关闭、DNS 开启时为 0.50、0.50、0.58 次/秒 |
| 内存 | worker PSS 1.8 MB，压测后 2.6 MB |
| `order` 下第一台不应答 | 第一个新名字 430 ms（`timeout_ms` 400），下一个新名字 29 ms |
| 监听跟随地址 | 新地址出现后 0.3–0.5 s 开始应答 |
| worker 被 `kill -9` | 不到 0.5 s 恢复应答，无人调用 |
| daemon 重启 | 启动后 0.3–0.4 s 恢复应答 |

p99 这一项：服务本身与同机的 dnsmasq 相当，离最小回显的差距是每个查询几微秒的处理加一次缓存查找；1 ms 附近的尾延迟来自这台小虚机上发包程序和服务线程的调度，回显程序自己的 p99 也在 0.5–1.0 ms 之间。

## 9. 后续阶段

- **1b**：见第 10 节。
- **1c**：见第 11 节。
- **1d**：DoT / DoH 上游，查询日志（默认关）：见第 15 章。

## 10. 1b：拦截与分流上游

### 10.1 规则集

新资源 `rules`，每条记录是一个规则集：一批域名加一个动作。域名来自记录里直接写的 `domains`，和（可选的）订阅地址 `url`，两者合起来算。

| 字段 | 说明 |
|---|---|
| `name` | 显示名 |
| `enabled` | 默认 true |
| `action` | `block`（拦截）、`allow`（放行，不受任何拦截规则集影响）、`forward`（交给指定上游组） |
| `upstream` | `action` 为 `forward` 时必填：`upstreams` 里一条记录的 key |
| `domains` | 最多 2000 条。`example.com` 表示这个名字和它下面的所有名字；`=host.example.com` 只表示这一个名字；`*.example.com`、`.example.com` 与 `example.com` 相同 |
| `url` | 订阅地址（`http` / `https`），可空 |
| `file`（0.5.0） | 上传的文件名，代替订阅，见 14.3；`url` 和 `file` 同时写是错误 |
| `category`（0.4.0） | 订阅的是 geosite.dat 时要用的分类，最多 16 个，逗号分隔，见 13.4；其他格式不看它 |
| `interval_hours` | 订阅多久检查一次，1–720，默认 24 |
| `interface` | 下载订阅用的接口，空 = 自动（见 10.4 和 14.1） |
| `proxy`、`proxy_username`、`proxy_password`（0.5.0） | 下载订阅用的代理，见 14.2；密码加密保存 |

最多 32 个规则集。`settings` 新增 `block_response`：`zero`（默认）或 `nxdomain`。

### 10.2 一个查询怎么走

顺序是 hosts → 缓存 → 规则 → 上游。规则放在缓存后面，缓存命中的查询不多付一次查表；规则表或上游组一变就清空缓存，所以结果与“先查规则”相同，新加的拦截立即生效。

缓存没命中时：

1. 名字命中任何一个 `allow` 规则集：不拦截，跳到第 3 步。
2. 名字命中任何一个 `block` 规则集：本地回答，不转发，不进缓存。
   - `zero`：A 回 `0.0.0.0`，AAAA 回 `::`，其他类型（包括 HTTPS / SVCB）回空的 NOERROR。
   - `nxdomain`：回 NXDOMAIN。
   - TTL 60 s。空应答和 NXDOMAIN 的权威段带一条合成的 SOA（属主是被查的名字，MINIMUM 60），客户端可以按它做负缓存。
3. 选上游组：在所有 `forward` 规则集里找这个名字最长的匹配后缀，用它指定的组；一样长时取 key 较小的规则集；都不匹配用 `default` 组。

“命中”：对名字本身，表里有它的精确项或后缀项；对它的每一级父域，表里有后缀项。一个订阅列表自带的例外（AdBlock 格式的 `@@||name^`）只对这个列表自己生效：名字命中该列表的例外时，该列表不算命中。

不处理 CNAME 链：只看客户端问的名字，不看应答里的 CNAME 目标。

### 10.3 表的形状

一个表是排好序的 `u64` 数组，一项 8 字节：域名的 64 位哈希，最低位是“后缀项”标志。哈希按标签从右往左算（`com`、`com.example`、`com.example.www`），所以查询名的各级后缀的哈希一遍就能算完；哈希函数固定（FNV-1a 加一次混合），编译好的表可以直接存盘。查一次是每级后缀一次二分。64 位哈希撞上的概率在百万条的表上约 10⁻¹³ 每次查询，撞上的后果是多拦或错分一个名字。

50 万条的列表是 4 MB。每个规则集至多两张表（记录里写的、订阅来的），不合并。表用 `Arc` 交给服务线程；换表是服务线程在两个查询之间换一个指针再清空缓存，不停服务、不丢查询；在途的转发查询按旧的决定走完。

### 10.4 订阅列表

宿主的 `net.http.request` 单个应答上限 4 MiB、超时上限 15 s，handler 一次最多 20 s，而且 handler 超时会让宿主停掉整个 worker（DNS 跟着重启）。所以下载分段做，每一步都有界：

- 下载在 `worker.dispatch` 的实例（名字 `lists`）里做，不占主实例；主实例照常处理地址变化、状态查询和配置保存。
- 每一步发一个带 `Range` 的请求取 1 MiB（请求超时 10 s），边收边解析成哈希，原文不留。超时就把段长减半（最小 64 KiB）重试，一个位置最多 3 次。
- 第一段带上次的 `ETag` / `Last-Modified` 做条件请求，304 表示没变。后面的段带 `If-Range`；服务器中途回了整份（文件变了）就从头再来一次。
- 服务器不支持 `Range` 时，不超过 4 MiB 的列表一次取完；更大的报错“列表大于 4 MiB，服务器不支持分段下载”。
- 重定向由插件自己跟（最多 5 次，可以跨域名），因为宿主只跟同源重定向。
- 不要求压缩传输；应答带 `Content-Encoding` 时报错。
- 全部收完后排序、去重，写进 `blob`（key `list-<规则集 key>`：16 字节头 + 表 + 例外表），再写 `list_state` 记录，然后用一次性定时器叫醒主实例；主实例读 blob、把新表交给服务线程。失败时旧表原样保留。
- 上限：一个列表 100 万条、64 MiB（二进制规则集是 8 MiB，见 13.5）。超出报错，不截断。
- 一条域名也没认出来的应答（错误页、登录页之类）算失败，不会拿空表顶掉上一次的好表。

接口和解析：`net.http.request` 必须指定接口。`interface` 为空时，插件在自己进程里对 `default` 组的第一台服务器做一次 UDP `connect`（不发包）看内核选的本地地址，取持有该地址的接口；没有上游服务器时对 `1.1.1.1` 做同样的事。域名由 14.1 列出的服务器解析（0.5.0 之前只用 `default` 组的第一台）；一台都没有时用宿主的系统解析。

认得的行（0.4.0 增加的格式见第 13 章）：

| 格式 | 例子 | 含义 |
|---|---|---|
| hosts | `0.0.0.0 ads.example.com`（`127.0.0.1`、`::`、`::1` 同） | 只这一个名字；一行多个名字都算；`localhost` 之类跳过 |
| 域名 | `example.com`、`*.example.com`、`.example.com` | 名字和它下面的所有名字 |
| AdBlock | `\|\|example.com^`、`\|\|example.com^$important` | 名字和它下面的所有名字；带其他修饰符、路径或通配符的行跳过 |
| AdBlock 例外 | `@@\|\|example.com^` | 这个列表的例外 |
| dnsmasq | `address=/a.com/b.com/0.0.0.0`、`server=/a.com/1.2.3.4`、`local=/a.com/` | 名字和它下面的所有名字；行里的地址或服务器不用 |

`#`、`!`、`;`、`//` 开头的行和行尾 ` #…` 是注释。名字只收 ASCII（国际化域名要写成 punycode），标签不超过 63 字节、总长不超过 253。认不出的行计数后跳过，数目写在 `list_state` 里。

时间安排：一个一次性宿主定时器 `dns_core_lists`，挂在最早到期的那个订阅上；没有订阅时不挂。检查失败后 5 分钟重试，间隔翻倍到 6 小时，成功后回到 `interval_hours`。daemon 重启后直接从 blob 装表，不需要网络；从没成功过的订阅在启动后立即取一次。

### 10.5 上游组

`upstreams` 的每条记录是一个组：`default` 回答没被分流的名字，其他 key 由 `forward` 规则集引用。新增字段 `interface`：组内所有上游 socket（UDP 和 TCP）用 `SO_BINDTODEVICE` 绑在这个接口上，用来把某些域名的解析固定走某条线路或 VPN 出口；接口不存在时该组的查询失败（SERVFAIL），并记在 `problems` 里。`race` / `order`、`timeout_ms`、`order` 的排后记忆都按组各自算。

`forward` 规则集引用的组不存在或没有服务器：规则集不生效（走 `default`），记在 `problems` 里。

### 10.6 资源、动作、状态

| 资源 | 内容 |
|---|---|
| `rules` | 见 10.1 |
| `list_state`（插件写，每个有订阅或文件的规则集一条，key 相同） | `state`（`never` / `ok` / `error`）、`format`（见 13.1）、`entries`、`exceptions`、`skipped`、`bytes`、`fetched_at`、`checked_at`、`next_at`、`error`、`failures`、`etag`、`last_modified`、`url_hash`、`revision`、`reader`（见 13.6） |

| 动作 | 说明 |
|---|---|
| `refresh_lists` | 立即检查订阅；payload 可带 `key` 只查一个 |
| `status` | 增加：`blocked`（拦截数）、每个规则集的 `entries` 和 `hits`、每个上游组各自的服务器统计 |
| `lookup` | 增加：`source` 可以是 `blocked`（带 `rule`），转发时带 `upstream`（组的 key） |

权限新增：`net.http`、`net.dns`（给订阅地址的解析指定服务器）、`blob`、`worker`；`net_access` 的操作新增 `http`、`dns`。

### 10.7 测试与验收（1b）

- 单元测试：哈希与后缀匹配、各格式的解析（含跨段的半行、超长行、非 ASCII）、例外、表的二分、动作的先后（放行压过拦截、最长后缀选组）。
- 带 socket 的测试：两个假上游按后缀分流；拦截的两种应答；换规则后缓存被清空；`lookup` 报告来源。
- handler 测试（`FakeHost`）：分段下载（206、不支持 Range 的 200、304、中途文件变化、重定向、超时减半、超限）、blob 往返、失败保留旧表、定时器的到期与退避。
- 测试机：
  - 两个假上游按后缀分流正确，其中一组绑定接口、只有那个接口能到。
  - `zero` 与 `nxdomain` 两种应答。
  - 50 万条的订阅：worker 常驻内存 < 30 MB（装表后、连续刷新 3 次后各量一次）。
  - 固定速率查询期间反复换表：查询零丢失。
  - 订阅服务器停掉后重启 daemon：从 blob 装表，拦截照常。
  - 有规则时空闲唤醒无增量。
- 页面：规则集的增删改、订阅状态、立即更新、拦截应答方式、上游组；Playwright 用例和 `npm test`。

#### 实测（2026-12-13，同一台测试机）

功能、压测、空闲、规则、运行中变更共 143 项检查全部通过。

| 项 | 结果 |
|---|---|
| 按后缀分流 | 分流的名字只到第二个上游，其余只到 `default`；绑了接口的组能到只有该接口可达的上游，没绑的组回 SERVFAIL |
| 拦截应答 | `zero`：A `0.0.0.0`、AAAA `::`、HTTPS 空应答带 SOA，TTL 60；`nxdomain`：NXDOMAIN 带 SOA；精确项不拦子域名；放行压过拦截 |
| 50 万条订阅（12.4 MB 原文） | 12 个分段请求，2.3–2.8 s 取完并生效 |
| worker 常驻内存（PSS） | 没有规则 2.0 MB；装入后 12.3 MB；连续刷新 3 次后 12.7 MB；再刷新 2 次、改 10 次规则后 12.7 MB；重启后从 blob 装入 6.0 MB |
| 没变的列表再查一次 | 一个请求，304，表不动 |
| 换表期间的查询 | 5000 qps 持续 40 s，期间刷新 2 次、改规则 10 次：20 万个查询全部应答，p99 1.0 ms，最长 7.8 ms |
| 订阅服务器停掉后重启 daemon | 从 blob 装表，拦截照常，没有发出任何下载请求 |
| 有规则时的空闲唤醒（60 秒窗口） | worker 0.00 次/秒；daemon 0.58 次/秒（没有规则时 0.70） |
| 缓存命中路径（没有规则） | 20k qps 全部应答，p99 1.23 ms；40k qps 全部应答；16 个客户端连发 87k qps |

缓存命中路径与 1a 相比没有变慢：同一脚本下 1a 与 1b 的插件库交替各跑 5 轮，20k qps 的 p99 中位是 1.11 ms 和 1.00 ms。这一天晚些时候测试机的底噪比 1a 验收时高（最小 UDP 回显的 p99 中位从 0.62 ms 到 0.76 ms，dnsmasq 从 1.02 ms 到 1.13 ms，本服务 1.12 ms），所以验收脚本里 20k qps 的检查改成 p99 < 2 ms、未应答不超过 0.05%，与回显和 dnsmasq 的对比由 `bench` 部分给出。

监听 socket 的接收缓冲向内核申请 1 MiB（实际不超过 `net.core.rmem_max`）：之前 40k qps 时丢的 0.03–0.2% 都是服务线程没在跑的那几毫秒里缓冲溢出，加大之后这一轮 40k qps 没有丢。

### 10.8 实现说明

- 下载的一步一步：`worker.dispatch` 只有主实例能调，`lists` 实例不能自己派下一步。所以每一步做完，`lists` 实例用一次性定时器 `dns_core_lists_step`（10 ms，载荷是这一步的结果）叫醒主实例，主实例再派下一步；`lists` 实例在两步之间把下载状态留在内存里。主实例在下载期间把 `dns_core_lists` 当看门狗用：60 s 没有回音就当这次失败。
- `list_state` 只由主实例写（`lists` 实例只写 blob），免得两个实例同时改一条记录。
- 规则集 key 太长、`list-<key>` 超过 blob key 的 64 字符时，blob 名是 `list-` 加 key 的前 40 个字符和 key 的 64 位哈希。页面生成的 key 不超过 40 个字符，用不到这条。
- `interface` 为空时，先用 `default` 组的 `interface`（它有的话），再按 10.4 的办法找。
- 下载用过的内存：glibc 会把释放的大块留着备用，一次 50 万条的下载之后 worker 多占约 9 MB，连续刷新后更多。一次下载结束、新表换上之后各调一次 `malloc_trim`（只在 glibc 上；musl 自己会还），测试机上刷新后的常驻内存从 21 MB 降到 12.5 MB，并且不再随刷新次数增长。

## 11. 1c：LAN 下发的 DNS 指向本机

LAN 的终端从 DHCPv4（option 6）和 RA（RDNSS）拿 DNS 地址，这两处都由 lan_core 写的 `dhcpv4_plans` / `ipv6_assignment_plans` 决定（宿主只为单地址的 IPv6 分配回答 DHCPv6，一个 /64 的 LAN 上没有）。宿主只读其中的 `dns_servers`，不看 `dns_mode`，所以这一步改的是两个插件：lan_core 1.6.0 新增 `dns_mode: "local"`，dns_core 0.2.1 把“我在给哪些接口服务”说清楚。宿主只改一处：下发的 DNS 不再排序（见 11.5）。

### 11.1 dns_core 这边（0.2.1）

- 注册服务 `dns.resolver` 1.0.0，资源 `status`。别的插件用 `plugins.services.resolve` 找它：宿主只把启用且在运行的插件算作提供者，所以插件被停用、卸载之后，这一步就找不到了，不用去猜一条留下来的旧记录还算不算数。
- `status` 新增 `interfaces`（设置里列的监听接口）和 `port`。监听项只有地址已经出现在接口上才会有，开机时网桥还没建好，监听项是空的，但 `interfaces` 已经写着这个 LAN——lan_core 靠它知道“这个 LAN 归 dns_core 管，只是还没绑上”。
- `onDeactivate` 把 `status` 写成 `disabled`（和设置里关掉时一样）。记录一变，lan_core 马上收到 `resource.changed`，不用等它 5 分钟一次的巡检。

### 11.2 lan_core 这边（1.6.0）

profile 新增：

| 字段 | 说明 |
|---|---|
| `dns_mode: "local"` | 下发本机地址，由 dns_core 应答 |
| `dns_local_backup` | 布尔，默认 `false`。开了之后在本机地址后面再附上 WAN 的 DNS；终端可能直接去问后面那几台，拦截和本地名称就不作数了 |

判断分三档，每次 reconcile 都重新算：

1. **dns_core 不管这个 LAN**——服务找不到（没装、停用）、`status.state` 是 `disabled`、`status.interfaces` 里没有这个网桥，或者 `status.port` 不是 53。这是有意为之的状态：和 `auto` 一样下发 WAN 的 DNS，并写明原因。
2. **管，而且已经在网关地址上监听**——下发本机地址。
3. **管，但网关地址上还没绑上**（刚开机、刚热重启、端口被别的程序占着）——先照样下发本机地址，最多 30 秒；30 秒后还没绑上才退回 WAN 的 DNS，并写出 dns_core 报的错误。

第 3 档是为了不抖：路由器重启时终端的网口会跟着闪一下，随即重新 DHCP，正好落在“网桥刚建好、dns_core 还没绑上”的那几百毫秒里。那一刻如果下发了 WAN 的 DNS，终端要拿着它用到续租，拦截在这期间不作数。反过来，端口一直被占着的时候也不能让整个 LAN 没有 DNS，所以有 30 秒的上限。开始等待的时刻记在 lan_core 自己的 `status` 里（`dns.local.pending_since_ms`），到点用一个一次性定时器（`lan_dns_grace`）再算一遍。

下发哪个地址：

- IPv4：这个 LAN 的 DHCPv4 网关地址（网桥上的地址，dns_core 在接口的每个地址上都监听）。
- IPv6：dns_core 在这个网桥上正在监听的非链路本地地址，优先取落在已分配 /64 里的那个（就是宿主配的网关地址），没有就取别的全局或 ULA 地址；一个都没有就不下发 IPv6 的 DNS（终端用 IPv4 那个地址照样能查 AAAA）。前缀刚到时网关地址还没配上，要等宿主配好、dns_core 绑上、它的 `status` 变了，lan_core 再算一遍才会带上，这中间大约一秒，RA 里只是暂时没有 RDNSS。宿主不接受链路本地地址作为下发的 DNS，所以不用它。
- 本机地址在前，开了 `dns_local_backup` 时 WAN 的 DNS 跟在后面。IPv6 没有本机地址时，只有开了备用才会下发 WAN 的 IPv6 DNS——不然 IPv4 走本机、IPv6 走上游，等于绕过去了。

`status.dns` 里多出一段 `local`：`state`（`active` / `pending` / `fallback`）、`reason`（给人看的原因，退回或等待时有）、`code`（`not_installed` / `disabled` / `not_listed` / `port` / `not_bound`，页面按它出提示）、`ipv4`、`ipv6`、`backup`、`pending_since_ms`。`dns.mode` 是 `local`，`dns.source` 是 `dns_core` 或退回时的 `wan_core`。

新动作 `dns_local_status`（只读查询）：给一个网桥名，回答 dns_core 现在管不管它、绑没绑上、不行的原因。页面在打开表单和改网桥名时问一次，用它决定“本机 DNS”能不能选，规则只在插件里写一遍。

要重新算的时机都已经有了：lan_core 订阅了别的插件 `status` 的 `resource.changed`，manifest 里给 `dns_core` 的 `status` 加上读权限之后，dns_core 的状态变化也会送到；另外还有 5 分钟一次的巡检兜底。dns_core 的 `status` 只在配置或监听变化时才写，查询计数不在里面，所以不会把 lan_core 拖着空转；没有 profile 处于 `local` 模式时，lan_core 收到 dns_core 的状态变化也不动（它这时根本不读 dns_core）。

已经拿到租约的终端不会被通知：在 lan_core 改了下发的地址之后，它们到续租时才换。把 dns_core 停掉之后，之前拿到本机地址的终端在续租之前解析不了域名——页面在“本机 DNS”的说明里写明这一点。

### 11.3 页面

- LAN 表单的“DNS 下发”多一项“本机 DNS（dns_core）”。dns_core 不管这个网桥时这一项选不了，下面写原因和去哪里改（“DNS 插件没有启用”“DNS 插件的监听接口里没有 br-lan”“DNS 插件用的不是 53 端口”）。选中之后出现“同时下发上游 DNS 作为备用”的勾选框，旁边写明会绕过拦截。
- LAN 的状态卡片上有一个“改用本机 DNS”按钮，一下就把这个 LAN 的 `dns_mode` 改成 `local` 并应用；不可用时按钮置灰，旁边写同样的原因。已经是 `local` 时这里显示状态：生效中、等待 dns_core、已退回上游（带原因）。
- 只读模式下按钮和表单一样不可用。

### 11.4 测试与验收（1c）

- 单元测试（`FakeHost`）：三档各自的下发结果；30 秒的等待和到点退回；IPv6 地址的挑选；备用开关；`auto` / `manual` / `disabled` 的结果与 1.5.5 相同；`dns_local_status` 的回答；dns_core 的 `status` 字段、服务注册、停用时写 `disabled`。
- 测试机（`scripts/dns-core-box` 新增 `lan` 部分，wan_core 用一条带前缀和 DNS 的静态会话，终端一侧用脚本直接发 DHCPDISCOVER 和 RS 读回选项）：
  - `local` 且 dns_core 在监听：option 6 是网关地址；RA 的 RDNSS 是 /64 里的网关地址；终端向拿到的地址查询，本地名称能解析。
  - dns_core 关掉、或者监听接口里去掉这个网桥：几秒内两处都换成 WAN 的 DNS，`status` 里写着原因；再打开后换回本机地址。量一下来回各用多久。
  - 53 端口被别的程序占着：30 秒内仍下发本机地址，之后退回。
  - 备用开关：本机地址在前，WAN 的 DNS 在后。
  - daemon 重启、dns_core 的 worker 被 `kill -9`：下发的地址自始至终是本机地址，没有闪到上游。
  - `local` 模式下空闲唤醒无增量。
- 页面：表单选项可用与置灰两种状态、卡片上的按钮、三种状态的显示；Playwright 用例和 `npm test`。

### 11.5 实现说明

- dns_core 的 manifest 多了兼容特性 `control.typed_services.v1`：宿主要求注册服务的插件声明它。
- lan_core 不需要把 dns_core 列为依赖，可选依赖也不用：`resource_access` 只是授权，宿主只查写法，不要求对方已安装；可选依赖在各项检查里都被跳过，只用来投递 `plugin.lifecycle` 事件，lan_core 不订阅它。dns_core 的 `resources.set` 发出的 `resource.changed`，宿主按订阅方对该资源有没有 `get` / `list` 权限决定投不投，所以给 `dns_core/status` 加上 `get` 之后，lan_core 已有的 `status` 订阅就能收到。
- 下发的顺序：宿主原先把下发的 DNS 按字符串排序（DHCPv4 在 `normalize_managed_network_ipv4_dns_servers`，RA 在 `normalize_plugin_ipv6_dns_servers`，是从 Go 版带过来的），开了备用时 `10.0.0.53` 会排到 `192.168.60.1` 前面，终端先问的就成了上游。RA 那边在把同一接口上几份计划的 DNS 合并时（`crates/veer-netservice/src/ipv6_runtime.rs`）还会再排一次。这一步把三处的排序都去掉，改成保持计划给的顺序（去重、上限 8 个不变）。连带的变化：`auto` 下发的是 WAN 给的顺序，`manual` 是填写的顺序，托管网络里手填的 DHCPv4 DNS 也是填写的顺序。对照 Go 的夹具里有 5 条结果因此手工改过（`crates/veer-managednet/tests/fixtures/ipv4.json` 两条，`crates/veer-app/tests/fixtures/plugin_plans/results.jsonl` 三条）。
- 等待中（`pending`）的 `code` 也是 `not_bound`，页面据此显示“等 dns_core 绑上”。dns_core 已经注册了服务但还没写过 `status` 时按 `not_installed` 处理。
- 30 秒从第一次发现没绑上算起。等待中的起点记在 `dns.local.pending_since_ms`，退回之后也保留，所以后面的 reconcile 不会重新开始等，直到绑上为止。
- `lan_dns_grace` 定时器只在有 `local` profile 处于等待时设置，到点时间是起点加 30 秒再加 50 ms。没有 `local` profile 时，lan_core 只在本实例设过这个定时器的情况下才去清它，所以别的模式不会多出任何调用；实例重启后遗留的定时器到点只会多做一次 reconcile。
- `dns_local_backup` 只在 `local` 模式或记录里本来就有这个字段时才写进 profile，其他模式的 profile 记录与 1.5.5 一字不差。
- IPv4 地址：DHCPv4 开着且有网关 CIDR 时用网关地址（`dhcpv4_gateway`，没填就是 `dhcpv4_cidr` 的地址），判断“绑上”看这个地址的监听项；没开 DHCPv4 时，网桥上任何一个地址在监听就算绑上，IPv4 也不下发。`dns_local_status` 的 `bound` 看的是网桥上有没有任何监听中的地址。
- IPv6 地址落在 /64 之外的全局或 ULA 地址也会用，只是排在 /64 内的地址之后（按 11.2）。
- 页面问 `dns_local_status` 出错时（例如旧版 lan_core），“本机 DNS”这一项不置灰，交给插件判断。原因提示只有选中 `local` 时才用警告样式，其他模式下是普通说明。
- 测试机的 `lan` 部分里 wan_core 用 `apply_session` 写一条可用的静态会话（本地接口是它自己的 dummy `veert0`），不是 `prepare_handoff`：后者写的 `status` 没有前缀和 DNS，而且是停用的，lan_core 读不到 DNS。LAN 的出口用 profile 的 `wan_egress_interface: wan0` 指定。宿主只为单地址的 IPv6 分配回答 DHCPv6，一个 /64 的 LAN 上没有 DHCPv6 回答，所以 DHCPv6 那一项只在有回答时检查。

### 11.6 实测（2026-12-13，测试机，`scripts/dns-core-box` 的 `lan` 部分；终端在网桥 `br-t` 后面的 netns 里，用脚本发 DHCPDISCOVER 和 RS 读回选项）

完整验收（`func load idle rules lan change`）191 项全过，其中 `lan` 部分 51 项；daemon 日志 325 行，没有 panic 和错误行。

| 项目 | 结果 |
|---|---|
| 切到 `local`（dns_core 在监听） | 应用后 38 ms，option 6 是网关地址；RDNSS 是 /64 里的网关地址 `2001:db8:60::1`；状态 `active` |
| 终端向拿到的地址查询 | IPv4 和 IPv6 两个地址上本地名称都能解析 |
| DHCPv6 | 没有应答（宿主不在 /64 的 LAN 上回答 DHCPv6，IPv6 的 DNS 只走 RDNSS） |
| dns_core 在设置里关掉 / 再打开 | 289 ms 后两处换成 WAN 的 DNS（`fallback` / `disabled`）；打开后 285 ms 换回 |
| dns_core 插件停用 / 再启用 | 38 ms 换走（`not_installed`）；43 ms 换回 |
| 监听接口里去掉网桥 / 加回 | 284 ms 换走（`not_listed`）；289 ms 换回 |
| 53 端口被别的程序占着 | 前 30 秒仍是网关地址（`pending` / `not_bound`）；30.4 秒时退回 WAN 的 DNS，原因里带着 dns_core 的错误（`Address already in use`） |
| 端口放开之后 | 几次运行 0.3–2.5 秒换回。这个数偏乐观：lan_core 退回时的那次应用带出一个网桥地址事件，dns_core 跟着重绑了一次。没有任何事件时要等 dns_core 自己的重试，间隔从 2 秒翻倍到最多 60 秒 |
| 备用开关 | option 6 是“网关，WAN 的 DNS”；RDNSS 是“`2001:db8:60::1`，WAN 的 DNS”，顺序与 `status` 里一致 |
| dns_core 的 worker 被 `kill -9`（每 200 ms 读一次 option 6） | 63 次全是网关地址 |
| daemon 重启（同上） | 124 次全是网关地址；API 444 ms 后恢复，状态 `active` |
| 空闲唤醒（60 秒窗口，daemon + worker） | `auto` 0.68 次/秒，`local` 0.60 次/秒 |

`auto` 的那次采样要等网桥端口加入约 15 秒之后再开始：内核那时会再报一次端口状态，lan_core 跟着应用一遍，落进窗口里读数是 6 次/秒左右，之后的窗口都是 0.6。

#### 重跑（2026-12-13，带内核数据面的 daemon）

上面这一轮所用的 daemon 编译时没有带 eBPF 对象：工作树里没有对象文件，构建只给一条警告，daemon 照常启动，日志里是 `kernel dataplane unavailable`，没有内核数据面。验收脚本现在多一项检查，daemon 没有数据面就算失败。用带数据面的 daemon 把全套重跑了一遍：192 项全过（原来的 191 项加这一项），daemon 日志 328 行，没有 panic。

与上表相比：

- 各项切换时间没有变：切到 `local` 37 ms；设置里关 / 开 289 / 286 ms；插件停用 / 启用 42 / 44 ms；去掉 / 加回网桥 298 / 292 ms；端口被占着时 30.5 秒退回，放开后 2.5 秒换回。
- daemon 重启期间每 200 ms 读一次 option 6：117 次里 116 次是网关地址，1 次没有应答（上一轮 124 次都有应答）；没有出现过 WAN 的 DNS。API 456 ms 后恢复。
- 空闲唤醒 `auto` 0.60 次/秒，`local` 0.60 次/秒。
- daemon 的 PSS 是 26–28 MB（上一轮 18–20 MB），多出来的是数据面；启动时的峰值 48 MB。
- 负载部分 20k qps 的 p99 这一轮是 1.62 ms，比前面各轮（0.9–1.4 ms）高。同一时段把没有数据面的 daemon 和有数据面的 daemon 交替各跑 3 轮负载部分：没有数据面 1.18 / 1.29 / 2.43 ms，有数据面 1.12 / 1.28 / 1.37 ms。差别在测试机当时的底噪之内，和数据面无关。

## 12. 域名走 VPN 出口（0.3.0，与 vpn_core 0.21.0 配合）

vpn_core 的直连规则集按地址放行国内目的地（它的 [DESIGN-V2.md](../vpn_core/DESIGN-V2.zh-CN.md) 4.11）。海外网站用国内地址时会被误放行，只有解析域名的一方分得清。上游组加一个开关 `through_exit`（页面上是“这些域名走 VPN 出口”，`default` 组也能开）：这一组解析出的地址写进 vpn_core 的两张内核表，分流程序据此把它们拉回出口。一般的用法是海外域名的规则集转发到一个海外上游组，给这个组勾上。

### 12.1 写什么，什么时候写

- 服务线程收到上游的回答后、发给任何终端之前写：终端拿到地址时表里已经有了。`wire::addresses` 取回答里的 A、AAAA，HTTPS / SVCB 记录的 `ipv4hint`、`ipv6hint`，以及随 HTTPS / SVCB 附带的地址；授权段的名字服务器地址不取。
- 有效期是回答的 TTL（按本插件的 TTL 上下限修正后）加 1 小时。上次写的还剩得比 TTL 加半小时多，就不再写：重复查询不产生系统调用。
- 缓存命中不写。新拿到一张表（vpn_core 刚启用规则集，或重新加载）时，把缓存里属于这些组、还没过期的回答补写一遍，终端手里的地址也就都在表里。
- 组的开关变了和组的其他改动一样清空缓存。

每项是一次 `bpf` 系统调用，在服务线程上直接执行，不经过宿主：表的描述符由宿主的 `ebpf.mapOpen(…, {plugin: "vpn_core"})` 给出（PLUGIN.md“插件之间共享 map”）。

### 12.2 满了和过期了

`src/exits.rs` 记着自己写过的地址和到期时刻。没有定时器：

- 写新地址时，如果项数到了上次清理后的两倍（最少 4,096），或者离上次清理满 1 小时，就删掉过期的，从最早到期的开始，一次最多 1,024 项（服务线程为此停几毫秒），没删完的留给下一个新地址。分流程序会给在用的项续期，所以删之前先读内核里的值。
- 内核说表满（32,768 项）时同样删掉最先到期的 1,024 项，不管到没到期。
- 重启后先读一遍表，接着用里面的项。

### 12.3 没有表的时候

解析照常，只是地址不会被拉回出口。动作 `status` 的 `exits.state` 说明原因，`stats.exits` 是项数、写入数、失败数和最近的错误：

| `exits.state` | 意思 |
|---|---|
| `off` | 没有组打开这个开关 |
| `unsupported` | 宿主没有 `ebpf.map_share.v1`，页面提示升级 |
| `waiting` | vpn_core 没有共享：没装、没启用，或方案里没有直连规则集。后一种情况下本来就都走出口，不算问题，状态仍是 `running` |
| `active` | 在写 |
| `failed` | 打开了却用不了，错误在 `exits.error`，日志里有一条警告 |

dns_core 在应用配置时自己试着打开，之后靠 vpn_core 的事件 `plugin.vpn_core.proxy_addresses` 跟上变化，两者谁先启动都可以。权限新增 `ebpf.map_read`、`ebpf.map_write`（只能用在别的插件共享给它的表上，自己没有 eBPF 对象）和 `plugin.event`。

### 12.4 边界

- 同一个地址上的其他网站在有效期内也走出口。
- 只对用 dns_core 解析的终端有效；浏览器自带 DoH 时不经过这里。
- 只影响 vpn_core 分流的设备，别的设备照常直连。

测试机结果见 vpn_core 的 DESIGN-V2.md 4.12。

## 13. 其他项目格式的规则集（0.4.0）

公开的域名列表大多是给代理核心和其他路由器发布的。规则集的订阅可以是其中任何一种；名字拿来做什么不变：拦截、放行，或者分流到上游组，上游组的域名可以走 VPN 出口（第 12 章）。

### 13.1 有哪些格式，怎么认

格式由内容决定，不看文件名、`Content-Type`，也没有设置项。所以某个项目以后在同一个地址换一种格式发布，订阅照常可用。

| `format` | 是什么 | 开头 |
|---|---|---|
| `srs` | sing-box 二进制规则集，版本 1 到 5 | `SRS` 加一个版本字节 |
| `mrs` | Mihomo 二进制规则集，behavior 为 `domain` | zstd 的魔数 |
| `geosite` | V2Ray / v2fly 的 `geosite.dat` | 第一个分类：长度、名字、第一个域名 |
| `json` | sing-box 源规则集 | `{` |
| `yaml` | Clash / Mihomo 的 rule provider | 文本，其中有一行 `payload:` 或 `rules:`；从那里起只算这个列表里的条目 |
| `text` | 其余的，按行读 | |

gzip 文件报错，与压缩传输一样（10.4）。JSON 和二进制格式能看出是否完整：截断或损坏的文件报错，上一次的好表保留。

### 13.2 文本和 YAML 的行

除了 10.4 的行，还认得下面这些，混在一个文件里也可以：

| 来源 | 例子 | 含义 |
|---|---|---|
| Clash / Mihomo 域名列表 | `+.example.com`、`.example.com`、`*.example.com` | 名字和它下面的所有名字 |
| 同上，光一个名字 | `example.com` | 在 YAML 里，或者文本文件里有 `+.` 的行时：只这一个名字。在其他文本文件里，光一个名字就是域名列表的普通一行（10.4）：名字和它下面的所有名字 |
| Clash / Mihomo / Surge 规则 | `DOMAIN,example.com`、`DOMAIN-SUFFIX,example.com,Proxy` | 只这一个名字；名字和它下面的所有名字。名字后面的内容不用 |
| Quantumult X 规则 | `HOST,example.com`、`HOST-SUFFIX,example.com,proxy` | 同上 |
| v2fly domain-list-community | `full:example.com`、`domain:example.com`、`example.com` | 只这一个名字；名字和它下面的所有名字。行尾的 `@attr` 和 `&group` 去掉，它发布文件里的写法（`domain:example.com:@ads,@cn`）也一样 |
| dnsmasq | `server=/.example.com/1.2.3.4`、`server=/*.example.com/1.2.3.4` | 名字和它下面的所有名字 |

YAML 只读一行一条的列表，带不带引号都可以；写在一行里的列表（`payload: ['a', 'b']`）不读。

### 13.3 规则集里哪些会用

表里只能查名字和后缀（10.3）。其余内容的处理原则是：除了下面第一点，一个列表覆盖的范围不会超过它自己写的。

- **后缀包括名字本身。** 有些格式能写“只要名字下面的”（`.example.com`、`*.example.com`、带点的 `DOMAIN-SUFFIX`、`.srs` 和 `.mrs` 里对应的条目），这里把名字本身也算进去，与一直以来的纯域名列表相同。
- 关键字、正则和名字中间的通配符跳过并计数，`include:` 行也一样：domain-list-community 的单个数据文件本身不完整，发布的 `geosite.dat` 才完整。
- 地址（`ip_cidr`、`IP-CIDR`）跳过。behavior 为 `ipcidr` 或 `classical` 的 `.mrs` 报错，因为里面没有能用的名字。
- sing-box 的一条规则，只有光凭名字就能决定时才算数。`domain`、`domain_suffix`、`domain_keyword`、`domain_regex`、`ip_cidr` 之间是“或”，所以这样的规则取名字，其余跳过。带其他条件（端口、进程、网络等）或 `invert` 的规则整条不用，算跳过一条。逻辑规则里，不带 `invert` 的 `or` 按同样的标准逐条取用；`and` 不用。

`list_state` 的 `skipped` 里有数目，页面上显示在格式旁边。

### 13.4 geosite.dat 的分类

一个 `geosite.dat` 有一千多个分类，合在一起的名字用途是相反的。所以文件里不止一个分类时必须写 `category`：`cn`，或者用逗号分隔的几个（`cn, geolocation-!cn`），不分大小写。`google@ads` 只取 `google` 里带 `ads` 标记的域名。前缀 `geosite:` 可写可不写。没写 `category` 时错误会说需要它；文件里没有的分类也报错，并写出是哪个。

没有要的分类直接略过，不留在内存里；要的最后一个分类读完，下载就结束。

改 `category` 与换一个地址一样会改变 `url_hash`：列表重新下载，旧表不用在新设置上。

### 13.5 上限和内存

| | 上限 |
|---|---|
| 一个列表的条目 | 100 万，重复的也算 |
| 文本、YAML、JSON、geosite.dat 文件 | 64 MiB；边收边读，不留原文 |
| `.srs`、`.mrs` 文件 | 8 MiB；收完才能读 |
| `.srs` 解开后 | 总共 64 MiB，每次解 16 KiB；一组名字最多 16 MiB |
| `.mrs` 解开后 | 16 MiB |
| 一行 | 4 KiB；更长的跳过 |
| JSON | 64 层；超过 1 KiB 的字符串跳过 |
| geosite.dat 的一个域名 | 4 KiB；更长的跳过 |

文件大小一知道就按上限报错，分段下载时是在第一段之后。文件里写的长度和个数，在数据真正到来之前不占内存；所以数字写得很大的小文件、解开后非常大的文件，结果都是一个错误，不会用光路由器的内存。

`.srs` 和 `.mrs` 里的名字是一棵倒写名字的前缀树，存成两个位图。遍历之前先查位图的节点数是否符合一棵树；遍历时每个分支只走一次，最深 256 个字符，所以对任何输入都会结束。

所有上限都用满的文件，读的时候约需 35 MiB，读完后 100 万条占 8 MiB。在台式机上用到上限的文件实测（2026-12-20，测试 `the_largest_files`）：99.9 万个名字的 `.srs`，7.0 MiB，解开 14.4 MiB，峰值 35 MiB，用时 0.9 s；100 万个名字的文本（56 MiB）是 8 MiB、0.6 s，JSON（49 MiB）是 8 MiB、0.4 s。

### 13.6 旧版本读出来的列表

`list_state` 里记着这张表是哪一版读取程序做的（`reader`，0.4.0 起是 2）。升级后旧版本的表继续用，不会马上重新下载；到下一次定期检查时整份取回，而不是带上次的 `ETag` 去问，因为现在读出来的内容可能不同（13.2 的 dnsmasq 行、与 `+.` 在一起的光名字）。

### 13.7 测试

- `src/formats/tests.rs` 把每种格式按 1 字节、7 字节、识别用的 512 字节前后、整份几种分段各读一遍。
- `src/formats/data/rulesets.txt` 里的二进制文件由 sing-box 1.14.9 和 Mihomo 1.19.34 自己的代码写出（旁边的 `rulesets.go`，geosite.dat 也由它生成），较大的几个有 1500 个名字。
- 损坏的输入：对上面每个文件在最多 400 个位置截断、改几种比特，不成树的位图，只有个数没有数据，提前结束或嵌套 10 万层的 JSON，解开后超过上限的文件，每种格式都超过 100 万条，超过本格式上限的文件。
- 下载（`list_tests.rs`）：各格式的大小上限、geosite.dat 只读到需要的地方、改了 `category`、旧版读取程序留下的表。

## 14. 经出口或代理下载、上传列表，以及页面给出的信息（0.5.0）

### 14.1 接口

公开列表所在的服务器，主线路常常访问不到。规则集和上游组的 `interface` 可以是本机的任何接口，包括 VPN 出口的接口。页面在输入框里列出可选的接口（用 `datalist`，所以也可以写别的名字：接口可能以后才出现）。可选项由动作 `interfaces` 给出：有非链路本地地址的接口，不含 `lo`，带是否启用；vpn_core 已应用的出口排在最后，带出口的名字。出口从 vpn_core 的资源 `egress_target_plans` 读出（权限 `plugin.resource`，`resource_access` 里授权 `list`）；没有 vpn_core 时只是没有出口可选。

地址里的域名从同一个接口解析，最多 4 台服务器，按这个顺序问（`net.http.request` 的 `resolvers`）：绑定到这个接口的上游组的服务器；接口是 VPN 出口时加 1.1.1.1 和 8.8.8.8，因为 LAN 用的服务器从那里可能访问不到，给出的也可能是本地的地址；最后是 `default` 组的服务器。

### 14.2 代理

`proxy` 写成 `http://主机:端口` 或 `socks5://主机:端口`（`socks5h` 相同：目标的域名总是由代理解析）。用户名和密码有单独的字段，写在地址里会被拒绝；`proxy_password` 列在 `secret_fields` 里，加密保存，页面只知道有没有密码。下载时把它们放进 `net.http.request` 的 `proxy`、`proxy_username`、`proxy_password`（见 PLUGIN.md“HTTP 和 SOCKS5 代理”）；重定向同样经过代理。

- 代理就在本机上时（`localhost`、回环地址，或本机某个接口的地址），总是走 `lo`，规则集写了接口也一样：发往自己地址的流量不会从别的接口出去。
- 其他按地址写的代理，走规则集指定的接口；没有指定时走内核会选的接口。和没有代理时不同，这里不看 `default` 组的接口。
- 按名字写的代理，按 14.1 解析。
- 宿主要有 `control.http_proxy.v1`（SDK contract 41）。旧宿主不认识这个字段，会不经代理直接下载；所以插件先查有没有这个特性，没有时这个列表报错，不发任何请求。清单里不要求这个特性，其他功能在旧宿主上照常工作。

检查失败之后，改了接口、代理、用户名或密码，马上重新下载，不等重试时间。

### 14.3 上传的文件

清单里声明了文件区 `rulesets`（`control.files.v1`）：单个文件最大 64 MiB，最多 16 个，页面可以列出、上传和删除。规则集写了 `file` 就读其中一个。格式、上限和分类与第 13 章相同。

- 宿主保存上传的文件之前先问 `file_verify`，它看前 512 字节和大小：空文件、gzip、压缩包和其他二进制数据、网页，以及超过本格式上限的文件都会被拒绝，并给出原因。其余部分能不能读，导入时才知道。
- 导入和下载走同一条路：`lists` 实例，每步 1 MiB（`files.read`），表写进 blob，状态写进 `list_state`。文件不会整个读进内存。它的 SHA-256 代替 `ETag`：两段之间变了就从头再读；记在 `list_state` 里，说明这张表是由哪份内容做的。
- 一个文件只导入一次。SHA-256 变了、插件的读取程序更新了、分类改了，或用 `refresh_lists` 带上它的 `key`，才重新导入。没有定期检查，也不重试：`next_at` 是 0，没有别的订阅时不设定时器。
- 用同一个名字再上传就是替换。宿主对此没有事件，所以 `file_verify` 接受了一个正在用的文件之后，定时器 `dns_core_files` 每 0.3 秒看一次新内容是否到位（最多 30 秒），到位后导入。新表做好之前旧表继续用；新文件读不出来时旧表保留。
- 规则集正在用的文件，`file_verify` 拒绝删除。

### 14.4 进度

动作 `status` 里有 `updating`，正在读和等着读的列表各一项，用规则集的 key：`{"state": "running", "bytes": 3250586, "total": 8388608}`（服务器不给大小时 `total` 是 0），或 `{"state": "waiting"}`。它只在内存里，资源 `list_state` 仍然每次检查写一次。页面把它显示成规则集那一行的标记；有这样的列表时每秒问一次，否则还是每 5 秒。

### 14.5 一次解析的结果

应答属于打开了 `through_exit` 的上游组（第 12 章）时，不管来自上游还是缓存，`lookup` 的结果都带 `through_exit`：`{"state", "addresses", "kept", "error"}`，给出应答里有几个地址，其中几个在 vpn_core 的表里。其他应答是 null。

| `state` | 含义 |
|---|---|
| `kept` | 全部地址都在表里 |
| `partly` | 只有一部分；表满时会先删最早到期的（12.2） |
| `no_address` | 应答里没有地址，例如 TXT 记录 |
| `waiting`、`unsupported`、`failed` | 一个都不在；原因与 12.3 的 `exits.state` 相同 |

### 14.6 页面

- “列表来源”选订阅或文件，只显示所选来源的字段。填了代理才出现代理的用户名和密码。
- 地址或上传文件的文件名里有 `geosite` 或以 `.dat` 结尾、列表读出来是 geosite.dat，或已经填了分类时，才显示 geosite 分类一栏。其他情况只有一个小按钮，点开才显示。

### 14.7 测试

`list_tests.rs` 用带网站和文件区的假宿主跑下载和导入：代理的字段和接口、解析服务器的顺序、改了线路后立即重试、文件在导入之前、之中、之后被替换、文件不在或不是列表、`file_verify`、`updating`。`tests.rs` 用假的内核表测 14.5 的各种状态。代理客户端本身在宿主里测（`plugin_control_client/tests.rs`），对着回环上的 HTTP 和 SOCKS5 代理。页面在 `plugin_pages.spec.js` 里有一个覆盖这些内容的 Playwright 用例。

还没有试过：经真实的 VPN 出口下载，经别人运行的代理下载。

## 15. 经 TLS 的上游、过期后的应答，以及查询日志（0.6.0）

### 15.1 DNS over TLS 和 DNS over HTTPS

`servers` 里的服务器可以写成 `tls://名字[:端口]`（端口 853）或 `https://名字[:端口]/路径`（端口 443，省略路径时是 `/dns-query`；末尾的 `{?dns}` 可以保留）。一组里可以混用普通和加密的服务器，`race` / `order` 与第 4 章相同。

- TLS 由插件自己完成（rustls，TLS 1.2 和 1.3），在服务线程上，不阻塞。证书按 URL 里的名字或地址和系统的 CA 证书校验；系统里没有 CA 证书（没装 `ca-certificates`）时，这类服务器以这条信息失败。没有关闭校验的设置，也不会退回普通 DNS。
- DNS over HTTPS 用 `GET`（RFC 8484），走 HTTP/2；服务器不支持时走 HTTP/1.1。每个问题的 ID 都是 0。
- 连接会保留，因为建立一条要好几个往返。一条连接同时承载最多 64 个问题（HTTP/1.1 一次一个）；每台服务器最多 4 条，全部服务器合计 64 条。没有问题的连接 60 秒后关闭，也不发任何东西来保活。连接断开时，上面的问题在该查询的 5 秒之内换一条连接再问一次。
- 卡住的步骤会放弃：查名字 2.5 秒，每个地址到 TLS 握手结束 2.5 秒，有问题未答时 5 秒没有任何回音。建立失败后这台服务器先歇 250 毫秒，逐次翻倍到 4 秒，所以服务器不可用时不会每个查询都去连一次。最近的原因在 `status` 里该服务器的 `error`。
- **引导**：按名字写的服务器，地址向 `bootstrap`（地址，普通 DNS）查询，走该组的接口。留空时依次改用：本组里的普通服务器、`default` 组的引导服务器、`default` 组的普通服务器、1.1.1.1 / 8.8.8.8 / 223.5.5.5。查到的地址按 TTL 保留，至少 60 秒；过期后没人回答时仍然使用。
- **接口和代理**：`interface` 同样绑定这些连接。`proxy` 是 `http://主机:端口` 或 `socks5://主机:端口`，账号在单独的字段里，密码加密保存。服务器的名字由代理解析，不为它发引导查询。设了代理的组只能有加密的服务器：普通 DNS 走 UDP，会绕过代理，所以直接拒绝，不会悄悄绕过。
- 宿主下载规则集时需要普通 DNS 服务器（14.1）；只有加密服务器的组，用它的引导服务器。

### 15.2 过期后仍可用的应答，以及提前更新

- `stale_seconds`（0 = 关闭，最大 604800）：缓存里的应答过了 TTL 之后，在这段时间里仍然给出，TTL 写 5 秒，同时在后台要新的。上游断了时，用过的名字在这段时间里还能解析。
- `prefetch`（默认关）：用过至少两次的应答，在 TTL 最后十分之一里又被问到时，照常给出，同时在后台更新，所以一直在用的名字不必等待。
- 两者都只由查询触发。没有定时器，也没有热门名单；没人再问的名字不会更新。
- 上限：同一条应答最多每 5 秒更新一次；同时最多 32 个更新，512 个查询位置用掉一半时不再开始新的。更新失败时，旧应答保留到 `stale_seconds` 结束。内存就是缓存的内存，条数限制不变。
- 对 `through_exit` 的组（第 12 章），给出过期应答之前会先把其中的地址重新写进 vpn_core 的表。
- `status` 里统计 `stale`（过期后给出的应答数）和 `refreshes`。

### 15.3 查询日志

`query_log`（默认关）把客户端最近的 1000 条查询保留在插件 worker 的内存里，不到半兆字节。不写磁盘；关闭日志、清空或停止服务后就没有了。关闭时每个查询只多一次比较。

每条有时间、客户端地址、名字、类型和 rcode，`source`（`hosts`、`cache`、`stale`、`blocked`、`upstream`、`failed`），起作用的规则集（`rule`）和上游组（`upstream`），回答的服务器，耗时；`through_exit` 的组还有 `exit`：地址数，以及其中多少个在 vpn_core 的表里。页面上的解析测试和 15.2 的后台更新不进日志。

动作 `query_log` 读取它，新的在前：`{"search", "rules", "result", "before", "limit"}`。`search` 是名字、客户端地址或规则集 key 的一部分；`rules` 列出的 key 也算匹配（页面知道规则集的名称，日志只有 key）；`result` 是 `all`、`blocked`、`upstream`、`cache`（包括 `stale`）、`hosts` 或 `failed`；`limit` 最多 100。结果里的 `next` 是下一页的 `before`，没有更多时为 null。

能用面板的人会看到哪台设备问了哪个名字，所以日志在有人打开之前是关着的。

### 15.4 页面

- 列表里有 `tls://` 或 `https://` 的服务器时，才出现引导服务器和代理的字段。
- “查询日志”是最后一张卡片，有开关、搜索、筛选、“刷新日志”和“更早的查询”（每次 50 条）。它不会自动刷新。
- 每行的“放行”和“拦截”把名字写进规则集 `quick_allow` 和 `quick_block`；它们在第一次使用时创建，就是上面列表里的普通规则集。名字同时从另一个里删掉。还有别的规则集放行这个名字时，页面会说明；这个规则集正在编辑或已停用时，什么也不写。

### 15.5 测试

`doh_tests.rs` 按字节检查 HTTP/2 和 HTTP/1.1；`secure_tests.rs` 对着回环上真实的 TLS 服务器运行（DNS over TLS、HTTP/2、HTTP/1.1）：连接复用、引导、HTTP 和 SOCKS5 代理、错误的证书和名字、在每一步卡住的服务器。缓存和日志有单元测试；`plugin_pages.spec.js` 里有一个 Playwright 用例覆盖日志、快速规则和加密上游。

还没试过：公共的 DoT 和 DoH 服务器、别人运行的代理，以及测试机上的负载。
