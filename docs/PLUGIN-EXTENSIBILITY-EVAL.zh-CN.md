# 插件横向扩展能力评估

[English](PLUGIN-EXTENSIBILITY-EVAL.md) | 简体中文

为了让隧道、DNS、分流类插件更容易互换和配合，有人提出了三项扩展（2026-12-20）。本文记录现有机制已经覆盖到哪里、每项扩展的代价，以及什么时候应该重新考虑。

| 提议 | 结论 | 这次做了什么 |
|---|---|---|
| 1. 按服务而不是按插件 ID 授权和发现 | 暂缓，等某个服务出现第二个提供方 | 宿主不改；下面列出已有的中立做法 |
| 2. 不带接口的出口目标，直接绑定 eBPF 封装程序 | 不需要：绑定关系已经存在 | SDK 头文件加 `veer_rule_egress_id()`，加一个 root 测试（两条隧道共用一个 WAN），[PLUGIN.md](PLUGIN.zh-CN.md#不建设备的隧道) 加一节 |
| 3. 在 flow 表里放插件标记 | 暂缓：packet metadata 已经能让核心之后的 Hook 在每个包上读到 | 同一个 root 测试，[PLUGIN.md](PLUGIN.zh-CN.md#packet-metadata-abi-v1) 加一段 |

三项都不改宿主 API，SDK contract 仍是 42。

## 1. 按服务授权和发现

需求：`resource_access`、`action_access`、`event_access` 写的是插件 ID，`ebpf.mapShare` 的名单也是。想用别的插件替换 `vpn_core`，就得让 `dns_core` 改 manifest。

### 现在哪些地方绑定了 ID

内置插件有 13 份 manifest，对其他插件的授权分两类：

- **跟着依赖走的授权**（`wan_core`、`lan_core`、`pppoe_client`、`vtolocal`、`firewall`）：使用方在 `dependencies` 里也写了提供方和版本范围。要换掉提供方，只多给一份授权不够：依赖同样是按 ID 的，而且使用方读的 `status` 之类的记录，字段就是那一个插件定义的。
- **松散的授权**（没有对方也能工作）：`lan_core` 读 `dns_core` 的 `status`；`dns_core` 读 `vpn_core` 的出口目标、接收它的事件、打开它共享的分流表。

仓库里的每个类型化服务（`wan.adapter`、`lan.adapter`、`dns.resolver`、`pppoe.client`、`local.handoff`、`router.orchestrator`）都只有一个提供方。

### 新插件不改别人的 manifest 能做到什么

- **使用 WAN**：在自己的 manifest 里写 `wan_core` 即可，提供方不登记使用方。
- **带设备的隧道被选作出口**：`multiwan` 的线路可以是 `wan_core` 的会话，也可以是任意接口。所以带 TUN 或其他设备的隧道可以直接用于它按来源、MAC、接口匹配的规则，以及负载均衡、健康检查和故障切换。
- **通过 `egress_target_plans` 被选作出口**：所有插件的记录都生效。`dataplane.egressTargets.list()` 返回全部插件的目标，含 `plugin_id`、`egress_id` 和状态，不需要对方授权；任何分流 Hook 都可以选任何 `egress_id`。
- **共享 map**：`ebpf.mapShare` 是运行时调用，不在 manifest 里，所有者可以按自己的配置决定名单。

剩下的只有一处：按域名分流。`dns_core` 把应答里的地址写进 `vpn_core` 的表，第二个按域名分流的插件需要 `dns_core` 改代码。

### 为什么现在不做

- **服务名不是身份。**任何插件包都可以声明 `"services": [{"id": "pppoe.client"}]`。如果授权跟着服务走，装一个包就足以收到 `dial` 的参数（`router_wizard` 传来的 PPPoE 账号和密码）、发出别人会据此动作的事件，或拿到数据面程序的可写 map。现在一份授权只对应一个插件，管理员安装带这个 ID 的包时能看到 ID、签名和权限。所以按服务授权需要管理员明确选定由哪个插件提供某个服务，由宿主保存并显示在权限摘要里；第二个提供方绝不能自己接管，第一个停用时也不行。
- **契约只能照着一个实现画。**服务契约管的是 action 和 resource 的名字、schema 和版本，而替换插件真正难的是记录的含义（会话有哪些状态、出口什么时候算可用）。每个服务只有一个提供方时，现在定出来的接口只是当前插件换个名字，等第二个出现还得推翻。
- **牵涉面大。**manifest 解析、三处授权检查、事件、map 共享、依赖（也得接受服务）、权限摘要和分阶段更新、linter、SDK 的 `FakeHost`、面板，全部要进新的 SDK contract。

### 什么时候重新考虑，怎么做

触发条件是真的出现第二个提供方：本仓库或第三方的另一个隧道、DNS 或分流插件，需要和现有的使用方配合。届时：

1. 新增 `control.service_access: [{"service", "version", "resources", "actions", "events"}]`，与按 ID 的授权并存，后者不变。
2. 每个服务由管理员选定提供方。默认是内置插件；更换提供方属于权限变更，需要确认。
3. 检查时先把服务解析成选定的提供方，再走现在按 ID 的检查，判断只在一处进行。
4. `dependencies` 接受 `{"service", "version"}`。
5. map 共享不需要宿主新增任何东西：所有者读出选定的使用方，把它的 ID 写进名单。

对于剩下的那一处（按域名分流），先走更小的一步：等有了第二个表的所有者，让 `dns_core` 从配置里读取所有者，而不是写死。

## 2. 不带接口的出口目标

需求：纯 eBPF 的隧道在 `post_apply` 里封装，再从物理 WAN 发出。`egress_target_plans` 要求填 `out_interface`，看起来也没有什么把 `egress_id` 和封装程序联系起来，所以同一个 WAN 上的多个隧道插件只能自己商量优先级。

### 绑定关系已经存在

包选中出口目标后，核心会在 `post_lookup` 和 `post_apply` 运行之前，把目标的规则 ID（`0xFFFF0000 | egress_id`）写进 `tc_plugin_ctx_v4.rule_id`。flow 的每个包都有：首包之后直接取自 flow 本身；回包方向的各阶段也有。`egress_id` 全机唯一，隧道插件只要看这个 ID，不动别的目标的包就行，隧道之间的优先级无关紧要。

这时 `out_interface` 就是物理 WAN，封装后的包也正是从这里发出；`out_source_ip` 是隧道的内层地址，作为附加地址加在这个接口上。多个目标可以写同一个接口。

root 测试 `root_policy_egress_targets_tunnel_without_a_device` 实际运行了这种用法：一条上联上跑两条 IP-in-IP 隧道，路由器上没有 TUN 或 veth，对端是内核自带的 `ipip`。每条连接拿到自己隧道的内层地址，它的每个包都经过封装 Hook，回包在 `pre_reply` 里解封装后能找到自己的 flow，两条隧道都看不到对方的包。测试时连接缓存设置是打开的。

### 完全不填接口能多得到什么

只有一点：不必写明 WAN。代价是核心要把从接口得到的东西全部另找来源：

- 回包 flow 和 NAT 端口的键，开头就是接口索引；
- 回包程序的挂载位置，以及链路、地址、邻居事件，目标是否可用靠它们判断（fail-closed 也依赖它们）；
- SNAT 地址、MTU 和“需要分片”的应答、下一跳；
- IPv6 路由模式：内核按路由表转发，必须有设备；
- 路由器本机的流量、按接口的统计和 `tcpdump`。

为此引入虚拟接口索引，会牵动 flow 和 NAT 表、热重启的布局，以及在 5.15 内核上已经接近校验器上限的核心程序。而且结果不会比现在快：核心之后的 Hook 无论如何都会关掉连接缓存。

### 建议

- 自定义协议的隧道：出口目标写物理 WAN，用 [PLUGIN.md](PLUGIN.zh-CN.md#不建设备的隧道) 里说明的 Hook。
- 如果还要承载 IPv6、路由器本机流量，或要在连接缓存打开的情况下跑大流量：使用设备。内核自带的隧道类型用 external（`collect_md`）模式时，一个设备就能承载任意多条隧道。

**重新考虑的条件**：出现事先无法确定 WAN 的隧道插件，例如按包选择上联。

## 3. 在 flow 表里放插件标记

需求：插件 A 用首包给 flow 分类，插件 B 想在 `post_apply` 里对后续每个包都拿到结果。`packet_metadata` 是按包的，`flow_cache: "new_flows"` 又让后续包绕过 A，于是双方都得自己维护一张按连接的表。

### 缺口比看上去小

`flow_cache: "new_flows"` 只有在没有 Hook 需要看每个包时才起作用，而 `post_apply` Hook 恰恰需要看每个包：它会让所绑定接口的连接缓存保持关闭。所以只要 B 在运行，A 也会看到每个包，不管 A 怎么声明；A 写的 packet metadata 在 B 读取时就在那里。上面的 root 测试也覆盖了这一点：在连接缓存设置打开的情况下，核心之后的 Hook 在每个包上都读到了另一个插件写的标签。

flow 里的标记能省下的，只是 A 对见过的包再查一次。分类代价高的插件可以把结果放进自己的 LRU map，同样是一次查表。

### 代价

- `flow_value_v4` 没有空余字节：最后 4 个字节已经用作 LAN 设备的索引。加一个 `u32`，因为对齐每项会大 8 字节，而每条 flow 有两项。按最大的表（1,048,576 项）算是 8 MiB，无论有没有插件使用，每个安装都要付。
- 值的大小关系到热重启：新进程要转换正在使用的表，XDP 里的同名结构也得改。
- 标记必须出现在插件上下文里，而它是固定 ABI：TC pipeline 要升到第 3 版，所有插件对象重新编译。
- 核心程序要在最接近校验器上限的路径上读写它。
- 它还需要自己的规则：哪个插件可以写、两个插件都写怎么办、改动对已建立的 flow 意味着什么。

### 标记在哪里才有价值

在提议没有提到的场景：**由连接缓存发出**的包。它们不经过任何 Hook，但会经过 WAN 的队列。想看前几个包就给连接定下流量类别、之后一直有效的分类器，今天不关掉连接缓存就做不出来，而关掉缓存会损失 10.9% 的上传吞吐，单包耗时翻倍（见 [FLOW-CACHE-HOOKS.md](FLOW-CACHE-HOOKS.zh-CN.md)）。

### 给单个连接定流量类别

更窄的设计是在 `tc_policy_v1` 里加一个字段，表示只有几个 bit 的流量类别，由核心存进 flow 的 `flags`（16 位里还空着 5 位），发包时写进 `skb->priority`。它不用加大 flow 表项，不用新的上下文 ABI，校验器也还有余量（最大的程序用了 100 万条上限里的 72 万条）。2026 年 12 月实测后没有做，因为队列不是这样读这个字段的：

- **cake 不理会小数字**：只有当值的高半部分等于 cake 自己的句柄时，它才从 `skb->priority` 取 tin。句柄由内核选定，每次重建队列都会变。`qos` 给下载用的是 `besteffort`，这时 cake 完全不看这个值。
- **作为默认队列的 fq_codel 没有句柄**：小数字会直接选中它的某一条流，同一类别的所有连接就会挤进同一条。
- **没有使用者**：`qos` 没有做分类的程序；会看首包的插件（`multiwan`、`vpn_core`）选的是出口，不是类别。

**重新考虑的条件**：`qos` 或其他插件要按连接分类。有两种设计能配合现有的队列：在 cake 上挂一个过滤器，它在选 tin 之前运行，也看得到连接缓存发出的包，核心不用改；或者把类别放进核心给 WAN 包打的 `skb->mark` 里设备编号没用到的位，再配合 cake 的 `fwmark` 选项。

## 延伸阅读

- [PLUGIN.md](PLUGIN.zh-CN.md)：插件开发指南
- [PLUGIN-P2-EVAL.md](PLUGIN-P2-EVAL.zh-CN.md)：早先几项可选缺口的评估
- [FLOW-CACHE-HOOKS.md](FLOW-CACHE-HOOKS.zh-CN.md)：Hook 与连接缓存，含实测数字
- [EGRESS-IPV6.md](EGRESS-IPV6.zh-CN.md)：出口目标的 IPv6
