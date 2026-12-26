# 只看新连接的 Hook 与连接缓存（`flow_cache: "new_flows"`）

[English](FLOW-CACHE-HOOKS.md) | 简体中文

宿主能力的设计与验收记录。插件作者要用的规则在 [PLUGIN.md](PLUGIN.zh-CN.md) 的"只看新连接的 Hook（`flow_cache`）"一节。

## 1. 问题

TC 数据面有按连接的快路径（连接缓存，顶层配置 `kernel_tc_flow_cache`，默认开启）：core 在连接表项里记下已建立连接的一个方向怎样发出，入口程序（`try_front_flow_fast_v4/v6`、`try_reply_flow_fast_v4/v6`）查到记录就直接发出，不再走完整路径。为了让插件 Hook 看到每个包，挂了插件 Hook 的接口不用缓存：core 不为从这类接口进来的包写记录，入口程序也直接进插件链、不查记录。LAN 口上只要挂一个 Hook，这个 LAN 的每个上行包都走完整路径。

只给新连接做决定的 Hook（例如按新连接选出口，`veer_policy_select_egress`）不需要后续的包。按原来的规则，它挂在 LAN 口上就让整个 LAN 失去连接缓存。

## 2. 声明

Hook 在 `pipeline_attach` 条目（或 `hooks` 条目）里声明 `"flow_cache": "new_flows"`，它就不再让缓存关闭。这类 Hook 看到的是缓存没有接手的包：

- 每条连接最初的包，直到 core 为它写下记录；
- 每个 TCP SYN、FIN、RST；
- 每条已建立连接大约每秒一个包（一条记录只在一个连接时间窗口内有效，过期后有一个包走完整路径并重新记录）；
- 缓存从不接手的包：ICMP、分片、带 VLAN 标签的帧、带扩展头的 IPv6，以及 core 不转发的连接。

其余的包它看不到，因此：

- 不能计数：`policy` 里不能有 `accounting`，插件自己的统计也不能当作总量；
- 出口选择对新连接照常生效；已建立连接上的 `VEER_POLICY_F_REBIND` 在这个连接的下一个包到达 Hook 时生效，约 1 秒之内；`dataplane.flows.evict` 仍立即生效；
- 对已建立连接的处置（丢包、重定向）同样要等到下一个到达 Hook 的包。

## 3. eBPF 一侧

`struct tc_plugin_config_v4` 末尾加一个字段 `pre_forward_new_flows_mask`（124 -> 128 字节），和 `pre_forward_policy_mask` 一样按位置编号：第 i 位是 `pre_forward` stage 第 i 个 Hook。两处用到它：

- 写记录：`tc_flow_cache_plugin_hooked()` 判断全局和按接口的掩码时，从 `pre_forward` 掩码里去掉这些位置；其他 stage 的掩码不变。所以一个接口只有在进来的包要经过的每个 Hook 都是 `new_flows` Hook 时才写记录：全局 Hook 也算，forward 和 reply 两条链都算。
- 读记录：`dispatch_forward_pipeline_v4/v6` 在进插件链之前先查一次记录，条件是这次分派要跑的 `pre_forward` Hook 全部是 `new_flows` Hook，并且没有 core 之后的 Hook（`post_lookup`、`post_apply` 需要每个包）。查到当前有效的记录就直接发出，Hook 不运行；没查到再进链。"没有 Hook"和"只有 `new_flows` Hook"两种情况共用同一处查表代码，入口程序里快路径只内联一份。

回程方向不用改：`new_flows` 只能声明在 `pre_forward`，回程入口的掩码里没有它；回程记录由回程包进来的接口决定写不写。

入口顺序（第 7 节测量后加的）：只要 TC 上挂着任何插件 Hook，每个网卡的入口程序都是 pipeline 程序，它原来先做一次分派准备（读两次链配置、清空 per-CPU 分派区、按接口作用域时再查一次接口掩码，`capture_tc_plugin_dispatch_v4/v6`），再查记录。这一步每个包大约 40 到 70 ns，被缓存发出的包也要付。现在 4 个 pipeline 入口（forward / reply，IPv4 / IPv6）先只看链配置本身：

- forward：挂在 ingress、core 开着、没有 `post_lookup` 和 `post_apply` Hook，并且 `pre_forward` 的每个位置都声明了 `new_flows`（`TC_PLUGIN_FORWARD_RECORDS_FIRST`）；
- reply：挂在 ingress、core 开着、reply 方向一个 Hook 都没有（`TC_PLUGIN_REPLY_RECORDS_FIRST`）。

满足时，不管哪个网卡，分派准备算出来的结果都允许查记录（它算出的掩码是这些按数量算的掩码的子集），所以先查记录；查到就发出，查不到再做分派准备、走原来的路径。不满足时与原来完全相同。只有一个缓存有效性的前提：记录当前有效，就说明写记录时这个网卡可写，而链配置变化时宿主两次作废所有记录（相隔 25 ms），所以先查记录不会让一个刚挂上"需要每个包"的 Hook 漏看包。

校验器预算：forward / reply pipeline 入口程序各多验证最多约 2.9 万 / 2.6 万条指令（5.15，clang 14），全对象最坏值 546,810 不变（clang 14，`forward_ingress_v4_plugin_post_lookup_continue`）。

插件链配置 map 不跨热重启继承，结构变大不影响热重启。

## 4. 用户态一侧

- 镜像结构 `KernelTCPluginConfigV4` 加同名字段；链配置按 `pre_forward` stage 的 Hook 顺序算掩码，与 `pre_forward_egress_mask` 的算法相同。
- Hook 计划带 `flow_cache`，并进入链的指纹：只改这个声明也算链变化，宿主重写链配置、作废所有缓存记录（两次，相隔 25 ms 的宽限期），从需要每个包改成 `new_flows` 或反过来都立即生效。
- manifest：可选字符串 `flow_cache`，去空格、转小写，空值不出现在任何序列化结果里，已有的 manifest、fixture 和 API 输出不变。插件状态和运行时视图的挂载项带同名字段。SDK 契约版本 25。

## 5. 校验

- 取值只能是空或 `new_flows`；
- 只用于 `engine: "tc"`；
- 不能和 `policy` 里的 `accounting` 同时声明（看不到每个包，无法记账）；
- 不能和 `packet_metadata` 同时声明（被缓存发出的包没有经过这个 Hook，后面的 Hook 读不到它写的 metadata）；
- 解析出的 stage 必须是 `pre_forward`，挂在入口（forward 方向、Veer Core 之前、`attach` 不是 `egress`）。放错 stage 时插件进入错误状态，与 `policy` 放错 stage 相同。

前四条在 manifest 规范化时检查，最后一条在编排 TC 插件链时检查（`validate_kernel_plugin_pipeline_hook_flow_cache`），因为 stage 要按 priority 解析。

## 6. vpn_core 的 `steer` Hook

写这份文档时，vpn_core 的 `steer` Hook 不符合条件：它声明了 `policy: ["egress", "accounting"]`，按规则记账，需要看到每个包；它的 `steer-reply` Hook 也在 reply 方向记账。后来记账已从 Hook 里拿出去：`steer` 声明 `policy: ["egress"]` 和 `flow_cache: "new_flows"`，`steer-reply` 不再存在，vpn_core 分流的 LAN 口和 multiwan 的一样保留连接缓存。

## 7. 验收

测试机：Debian 12，内核 6.12.117，4 核。脚本 `scripts/flow-cache-box`（`run.sh cache`），9 轮，每轮四种变体各起一个 daemon 轮流测（每轮的起点后移一位）：

- none：没有 Hook；
- elsewhere：同一个 Hook 挂在一个没有流量的网卡（idle0）上，量的是"TC 上挂着插件 Hook"本身的代价；
- newflows：Hook 挂在 LAN 口 lan0、lan1 上，声明 `flow_cache: "new_flows"`；
- plain：同一个 Hook 挂在 LAN 口上，不声明。

Hook 是 packet_observer 示例插件（每个包在 per-CPU map 里计一次数后放行）。负载是客户端经 4 条 TCP 连接先上传、再下载，两端关掉 TSO/GSO/GRO，路由器每次程序运行处理一个包：先跑满（sat，看吞吐），再定速 4 × 50 Mbit/s（paced，看每次程序运行的平均时间，取内核程序统计里各 TC 程序的合计）。

### 7.1 结果（提交的代码，含第 3 节的入口顺序）

| 变体 | 满载上行 kbit/s | 满载下行 kbit/s | 每次运行 上行 | 每次运行 下行 | 缓存发出的包 满载 上/下 |
|---|---|---|---|---|---|
| none | 4,123,424 | 4,206,533 | 352.99 ns | 344.96 ns | 100.0% / 100.0% |
| elsewhere | 4,041,955（−1.98%） | 4,001,060（−4.88%） | 420.11 ns（+19.0%） | 382.94 ns（+11.0%） | 100.0% / 100.0% |
| newflows | 4,030,497（**−2.25%**） | 4,172,970（**−0.80%**） | 377.53 ns（+7.0%） | 369.05 ns（+7.0%） | 100.0% / 100.0% |
| plain | 3,674,097（−10.90%） | 4,129,230（−1.84%） | 694.55 ns（+96.8%） | 432.60 ns（+25.4%） | 2.4% / 95.6% |

括号里是对比 none 的变化，取 9 轮的中位数。下载方向数据包从 wan0 进来，wan0 上没有 Hook；LAN 口上只有回程的 ACK，所以 plain 在下行只损失一点。

验收标准：

- 带 `new_flows` Hook 的网卡吞吐与无 Hook 相差 ≤ 3%：上行 −2.25%，下行 −0.80%，**通过**。
- `diag_flow_cache_hit` 照常增长：newflows 与 none 相同，满载时 100%、定速时 99.9% 的包由记录发出。
- Hook 仍然运行：newflows 的 Hook 每 8 秒至少看到 74 到 81 个包（新连接的包和每条连接约每秒一个的刷新包）；plain 的 Hook 看到 LAN 口进来的全部包。
- 11 项检查全部通过，daemon 日志里没有 panic，测完宿主上只剩 lo 和 ens18。

newflows 比 none 每包多约 24 ns：入口程序先读两次链配置、算一次条件。elsewhere 仍然多 40 到 67 ns，因为 idle0 上的 Hook 没有声明 `new_flows`，链配置不满足"先查记录"的条件，每个网卡的每个包都先做分派准备，与调整前相同。

### 7.2 入口顺序调整之前（第一版）

- 第 1 次（5 轮，没有 elsewhere 变体）：newflows 满载上行 +0.54%，下行 −6.63%（未达标）。下行的样本在每个变体里都分成两簇（约 3.80–3.96 和 4.12–4.21 Gbit/s），newflows 恰好 5 个里有 4 个落在慢的一簇。
- 第 2 次（9 轮，加了 elsewhere 变体）：newflows 满载上行 **−3.96%（未达标）**，下行 −2.24%。每次运行 newflows 比 none 多 79 ns（上行定速 344.98 → 424.18 ns）、59 ns（下行 345.46 → 404.05 ns），和 elsewhere（414.56、401.43 ns）几乎一样；newflows 对比 elsewhere 吞吐 +1.39%，每次运行 +1.0%。也就是说，差距不是 `new_flows` 本身造成的，是每个包先做的那次分派准备。第 3 节的入口顺序就是为此加的。

### 7.3 其他检查

- 校验器矩阵（clang 14/18/21 × 内核 6.12.117、5.10.0-32、5.15.0-25、5.15.0-203 × 流量统计开/关 × 终端表开/关）：48 项全部通过，每项 34 个程序。全对象最坏值 546,810 不变（clang 14，`forward_ingress_v4_plugin_post_lookup_continue`，上限 1,000,000）。入口顺序调整让 IPv4 forward / reply pipeline 入口程序最多多验证 28,716 / 25,570 条（5.15，clang 14），IPv6 入口 9,097 / 13,332 条，其余 24 个程序不变。
- root 测试（测试机 6.12，用入口顺序调整后的对象）：4 个新测试和 9 个相关组全部通过（flow_cache 13 项、kernel_policy_linux 3、kernel_plugin_pipeline_linux 19、plugin_dataplane 8、hot_restart 22、root_egress_nat 14、root_device_table 3、kernel_ipv6_maps 3、kernel_map_growth 3）。
  - new_flows 网卡：一秒内 42 个去程包、41 个回程包，76 个由记录发出，Hook 看到 2 个；
  - Hook 从 `new_flows` 改成需要每个包后：一秒内 39 个去程包，Hook 看到 41 个，缓存立即让开；
  - 出口选择（`dataplane.policy.v1` 的 egress，vpn_core 分流的写法，但不记账）：50 轮 echo 有 101 个包由记录发出；已建立连接上的 `VEER_POLICY_F_REBIND` 在 1.32 s 后生效，其中 0.3 s 是测试自己的 echo 超时，即约 1 秒，与第 2 节一致。
- veer_app 单元测试（测试机，Linux）1992 项通过；Windows `riir_test --workspace` 2284 项通过、0 失败。
- smoke 组的 `root_load_bundled_plugin_objects_smoke` 失败：测试机上没有放内置插件的 XDP 对象（只放了 include、lan_core、packet_observer），与本改动无关。
- 没有跑的：完整的插件 gate；带真实核心的 vpn_core 端到端测试（vpn_core 的 `steer` Hook 当时声明了 `accounting`，不能用 `new_flows`，行为没有变化；之后的变化见第 6 节）。
