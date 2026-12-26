# pppoe_client：会话空闲时的唤醒

[English](DESIGN.md) | 简体中文

PPPoE 会话在线、没有流量时，Veer 主进程和插件 worker 合计每秒被唤醒多少次。本文是路线图第 7 项的设计与验收记录。

## 目标

- 会话稳定后的 60 秒窗口里，daemon 与 worker 进程合计不超过 1.0 次/秒。
- 对端失联的检测时间不变：仍是 `keepalive_interval_ms × keepalive_failure_threshold`，再加一次确认（`keepalive_confirm_timeout_ms`）。
- 特权门禁的 5 种 PPPoE 黑盒变体通过（plain、flowcache、ipv6、timerfence、autoredial），稳态变体（`VEER_PPPOE_BLACKBOX_STEADY_SECONDS`）的写盘和 CPU 上限不变。

## 基线

测试机（6.12，4 vCPU），dev d53deaa 的 release daemon，PPPoE 黑盒建好会话后保持空闲，keepalive 10 秒（默认），60 秒采样两轮：4.07、4.02 次/秒。按线程：

| 线程 | 次/秒 | 来源 |
|---|---|---|
| `plugin-vm-pppoe`（daemon） | 1.70 | 每次保活约 8 次跨进程调用，每次调用醒一次 |
| `veer-plugin-N`（worker 投递线程） | 1.62 | 同一批调用的另一端 |
| `veer-monitor`（daemon） | 0.50 | 巡检固定每 2 秒一轮 |
| `plugin-timers`（daemon） | 0.20 | 每次保活重设定时器都唤醒定时器线程 |

这个计数只看窗口两端都在的线程；每次宿主定时器到期新起的 `plugin-timer` 线程不在其中，新的测量另用 perf 统计 `sched_switch` 补上。

每次保活（`service_lcp_echo_timer`）的跨进程调用：读会话记录两次（确认定时器仍属当前会话），读 profile 和密码，读 L2 身份记录，读两张 map 各两次（发 echo 前后各取一次对端活动计数），清除重拨定时器，重设保活定时器；LCP echo 本身和 `net.link.get` 已经由 worker 在进程内收发。

## 设计

### 1. worker 定时器（`timer.local.*`）

worker 在插件实例的投递线程上计时，到期后直接在 worker 里调用插件的 `onLocalTimer`，不经过宿主。这是 [PLUGIN_NATIVE_DESIGN.md](../../PLUGIN_NATIVE_DESIGN.zh-CN.md) 5.5 节原本的设计；计时用 `poll` 的超时，不另开 timerfd。

- 方法：`timer.local.setInterval(name, delayMs, payload)`、`timer.local.setTimeout(name, delayMs, payload)`、`timer.local.clear(name)`、`timer.local.list()`，都由 worker 执行（列入 contract 的 `worker_methods`），调用后立即生效。
- 投递：handler `onLocalTimer`，消息类型 `TIMER`，上下文 `ctx.timer = {name, kind, delay_ms, payload, fired_at, local: true}`。投递线程空闲时用 `poll` 等实例 socket，超时取最近一个定时器的到期时间；宿主消息和本地定时器串行执行，不会并发调用插件。每执行完一个定时器，先处理已在等待的宿主消息，再执行下一个到期的；周期定时器在自己的 handler 结束时又已到期的，从结束时重新计时。
- `onLocalTimer` 里只能调用 worker 自己执行的方法（`net.link.*`、`net.l2.*`、`net.udp.*`、`crypto.*`、`timer.local.*`、已打开句柄的 map 读取）以及 `log`、`post`；调用其他宿主方法会立即失败。需要宿主的工作用 `host.post` 投递一条 wake 消息，在 `onWake` 里完成。
- 截止时间 5 秒：L2/UDP 等待受它约束。handler 出错时 worker 把错误写进插件日志，定时器照常继续；返回 `Unhandled` 时清除该定时器并记一条警告。
- 定时器只在实例内存里：不进入 handler 的 timer 事务，不出现在 `timer.list` 和宿主的定时器视图里，实例卸载、升级或 worker 退出后消失。插件在 `onReconcile` 等宿主 handler 里重新设定。每个实例最多 32 个，间隔 10 ms 到 24 小时。
- 宿主运行时特性 `control.worker_timers.v1` 表示可用；没有这个特性的宿主上插件继续用宿主定时器。

### 2. map 句柄（`ebpf.mapOpen`）

`ebpf.mapOpen(objectId, mapName)` 是宿主方法，权限和检查与 `ebpf.mapGet` 相同（`ebpf.map_read`、本插件声明并已加载的 object、非保留 map）。宿主复制这张 map 的 FD，随这次调用的结果（实例 socket 上的 `CALL_REPLY` 帧）用 `SCM_RIGHTS` 交给 worker，不加新的帧类型；调用失败时不带 FD。返回 map 的类型、键值大小、条目数和是否 per-CPU。worker 按返回值把 FD 记在实例里，同一张 map 再次打开时替换旧 FD；实例卸载时全部关闭，每个实例最多 16 个。只有原生 worker 的调用能带 FD，其他来源的调用会被拒绝。

`onLocalTimer` 里，已打开句柄的 `ebpf.mapGet` 和 `ebpf.mapGetPerCPU` 由 worker 用 `bpf(BPF_MAP_LOOKUP_ELEM)` 直接读取，参数、返回格式和错误文本与宿主一致；宿主 handler 里的这两个方法仍经宿主，读到的总是宿主当前持有的 map。句柄停在打开时的那张 map 上：object 被替换（升级、迁移、内核模块出现或消失）后插件应重新打开。这些情况在实践中都会换实例；pppoe_client 还在每次 `onReconcile` 之后第一次设定保活时重新打开。句柄过时的后果只是读到不再变化的计数，保活退回每个间隔发 echo。

worker 因此持有只读用途的 map FD；原生插件没有进程内沙箱（PLUGIN.md“进程与故障边界”），FD 交给 worker 不改变信任边界。

### 3. pppoe_client 的保活稳态在 worker 内完成

宿主路径（会话建立、重拨、`onReconcile`、宿主定时器 `lcp_echo` 到期）照旧做完整的一次保活：确认会话、读 profile、准备 L2 身份、发 echo、按结果计数和写记录。结束时（宿主有 `control.worker_timers.v1` 时；否则仍用宿主定时器）它打开两张计数 map 的句柄（每个实例一次，`onReconcile` 后重新打开），把这次的定时器 payload（有效 profile、会话标识、失败计数、对端活动计数、记录备注）设成 worker 定时器 `lcp_echo`，并清除同名的宿主定时器（旧版本升级上来时留下的）。

worker 定时器每个间隔到期一次，`onLocalTimer` 只做：

1. 用 `net.link.get` 核对出口网卡仍在、MAC 未变、自定义 MAC 时混杂模式仍开着；
2. `keepalive_adaptive` 时从两个句柄读对端活动计数（`pppoe_traffic_stats` 的收包数与 `pppoe_session_events` 的控制帧数），和上次不同就算对端在线，不发 echo；
3. 否则用存下的 profile 发一次 LCP echo 并等回复（`net.l2.exchange`，worker 内执行）。

结果正常、此前没有连续失败、健康记录也不到刷新时间（60 秒）时到此为止，只用新的对端活动计数重设 worker 定时器的 payload。其余情况（echo 超时或出错、网卡核对不通过、刚从失败中恢复、需要写记录）都用 `host.post` 把这次的结果交给宿主路径：`onWake` 用这个结果代替自己发 echo，其余与宿主定时器的保活完全相同——失败计数、宽限、确认 echo、自动重拨、写记录、重设定时器。

所以失联检测的节奏不变：每个间隔一次 echo，失败从第一次起就走宿主路径累计；第 N 次失败时确认并重拨，与原来相同。宿主定时器在 echo 结束时设下一次；交给宿主的 tick 若在实例上排了队（会话建立后 `post_session_control_ms` 内，控制帧按每片最多 500 ms 处理，`onWake` 可能排在一片后面），下一次 tick 就会晚这么久。所以 worker 在交出的内容里带上交出的时间（`posted_ms`），宿主重设 worker 定时器时扣掉排队的时间（20 ms 以下不算，最多扣到半个间隔），worker 下一次稳态 tick 再设回完整间隔。会话被替换（重拨、断开、停用）的所有路径本来就清除 `lcp_echo` 定时器，现在同时清除 worker 定时器。交给宿主的结果若属于已经不是当前的会话，宿主不写任何东西，并清掉仍挂着这份 payload 的 worker 定时器。5 分钟一次的隧道兜底检查顺便核对：当前会话在线却没有 worker 定时器（也没有宿主定时器）时，设一个 250 ms 的宿主定时器，从宿主路径重新开始。

### 4. 巡检按到期时间睡眠

`veer-monitor` 不再固定每 2 秒一轮，而是算出下一项到期的检查，睡到那时或被唤醒：

- 有到期时间的项目按各自的间隔：内核维护 10 秒、挂载检查 15 秒、退化重建检查 30 秒、内核回退重试 30 秒、内核统计只在有人查看的 15 秒窗口内每 5 秒、managed 网络漂移检查（netlink 订阅正常且无变化时 5 分钟，否则 10 秒）、插件目录的兜底扫描 5 分钟、插件包观察期（有观察中的包 5 秒，空闲 5 分钟）、插件 reconcile 重试和网络清单复查按各自排定的时间。
- 仍然每 2 秒一轮的情况：有用户态转发 worker 或共享代理、有排空中的 worker、表压力已经生效或有压力级别、插件目录没有可用的 inotify 监视或扫描正在进行。
- 唤醒（`MonitorWake`）：插件目录 inotify 有变化、managed 网络输入变化（接口地址、插件资源写入和动作、插件 reconcile 结束）、数据面 reconcile 结束（用户态 worker、内核回退都在这里变化）、网络清单复查被排上、有人开始查看内核统计、netlink 监视失去订阅、关闭。被唤醒后巡检提前，但两轮之间仍至少隔 2 秒。
- 上限：最多睡 20 秒，即表压力采样器的空闲间隔（压力采样在每轮巡检里刷新）。

## 测量方法

`scripts` 之外的临时脚本放在会话 scratchpad（`p7/`）：netns_wrap 包装里运行 `plugins/pppoe_client/test-blackbox-linux.sh`，会话建好后保持 110 秒，第 30 秒起采样 60 秒；`wakeups_tree.py` 按线程计上下文切换，perf `sched_switch` 计所有 Veer 线程（含窗口内新起又退出的线程）。失联检测时间取 autoredial 变体的 `drop_server_session` 一项（从掐断 AC 到新会话可用的毫秒数），基线和新版本交替各跑三次。

## 验收结果

测试机（6.12，4 vCPU，2026-12-14）。base 是 dev d53deaa 的 release daemon 与 pppoe_client 1.12.3，new 是本次的 daemon 与 pppoe_client 1.13.0；两棵树交替运行。

**空闲唤醒**（会话建好后空闲，keepalive 10 秒、adaptive，第 30 秒起 60 秒窗口）：

| | base | new |
|---|---|---|
| daemon + worker，窗口两端都在的线程（次/秒） | 4.02、3.92、4.07 | 0.60、0.58、0.58、0.60 |
| 含窗口内新起又退出的线程（perf `sched_switch`，次/秒） | 4.17 | 0.58、0.60 |
| CPU | 0.067–0.083% | 0.017–0.050% |

new 按线程：`veer-monitor` 0.25–0.27，worker 投递线程 0.18（每 10 秒一次保活 tick，加上每 60 秒交给宿主写一次记录），`plugin-vm-pppoe` 0.10–0.12（写记录那一次），其余 0.03。base 里每次宿主定时器到期新起的 `plugin-timer` 线程（0.10 次/秒）不再出现。

**失联检测**（autoredial 变体：keepalive 3 秒、3 次失败、确认 1 秒；从掐断到新会话可用，毫秒，base/new 交替各 3 轮）：

| 情形 | base | new |
|---|---|---|
| AC 发 Terminate-Request（session_end 环） | 1686–1948 | 1665–1686 |
| AC 静默消失（`drop_server_session`） | 11997–12019 | 11789–12070 |
| 换一台 AC（`replace_access_concentrator`） | 11859–11921 | 11818–11923 |

第一版实现在静默的两种情形慢 0.3–0.8 秒。抓 WAN 包看到：两边每次失败 echo 之间都是 4.006 秒（间隔 3 秒 + echo 等待 1 秒），只有 new 第一次失败后是 4.51 秒。计时日志显示多出的 0.5 秒在 worker 交出（`host.post`）到 `onWake` 开始之间：黑盒的 `post_session_control_ms` 是 5000，会话建立后 5 秒内控制帧按 500 ms 一片处理，而测试恰在新会话刚确认可用时掐断。加了排队补偿（设计第 3 节）后与 base 一致。两边都偶有 14.6–17.7 秒的长尾（这几次运行里 base 3 次、new 2 次），是测试原有的现象，与本改动无关。

**门禁**：5 种 PPPoE 黑盒变体（plain、flowcache、ipv6、timerfence、autoredial）在 new 上跑了两遍，全部通过；稳态变体（keepalive 2 秒，60 秒）base CPU 1.02%、new 0.92%，记录写入都是 1 次，没有网络事务和密码写入。

**测试**：Windows 上 veer-app 单元测试全部通过（两个 Go 对照夹具随 contract 升到 v27 更新了摘要），pppoe_client 78 个；测试机上 veer-app 单元测试 2044、worker crate 44、真实 worker 与 echo 插件的原生插件测试 61（新增 worker 定时器端到端一项：`onLocalTimer` 在 worker 里运行、宿主方法被拒、`host.post` 送到 `onWake`），全部 root 测试 244/244。

**限制**：

- worker 定时器不进入 handler 的 timer journal 和 `timer.list`，升级时不交接；pppoe_client 在 `onReconcile` 之后、隧道兜底检查（5 分钟）里重新设定。
- map 句柄指向打开时的 map；pppoe_client 在每次 `onReconcile` 之后重新打开。过时的后果只是保活退回每个间隔发 echo。
- worker 里的 `onLocalTimer` 与宿主消息串行，一个本地 handler 最多让宿主消息晚 5 秒。
- `ebpf.mapOpen` 只能在宿主投递的 handler 里调用（运行期）。
- 健康会话每 60 秒仍有一次交给宿主写记录。
- 巡检最长睡 20 秒，靠唤醒提前；有用户态转发 worker、表压力或插件目录监视不可用时仍每 2 秒一轮。
