# VPN 插件

[English](README.md) | 简体中文

显式安装的 `lab` 插件，不默认打包。目录和插件 ID 为 `vpn_core`，WebUI 页面为 VPN。核心按管理员操作安装，不在启动时自动下载；已有 WG 的 WAN ID 和接口名保持不变。

WebUI 默认显示出口卡片，新建或编辑时按类型显示表单。支持多 Peer WireGuard 配置、粘贴导入 wg.conf、Mihomo / sing-box 分享链接导入和外部 TUN；密钥与核心配置只写入加密存储，不会回填。代理普通表单只需上联接口、分享内容和节点选择，自动生成完整核心配置；分流、DNS 和原生 JSON 收在可折叠的高级栏。核心安装、默认版本与回滚位于独立的“核心管理”页签。页面文字跟随 WebUI 语言（简体中文 / English）切换，正在编辑的内容保持不变；健康检测结果按原因代码本地化，插件直接抛出、不带原因码的错误有一部分仍为中文。远程订阅下载、共享节点目录和运行时无重启切换仍是后续方案，见 [WebUI 配置流程研究](WEBUI-DESIGN.zh-CN.md)。

| 表单类型 | 普通配置 | 高级配置 |
| --- | --- | --- |
| WireGuard | 配置文件导入，或本机 Address/PrivateKey 与远端 Peer | 监听端口、宿主访问远端内网的路由、MTU、出口位置 |
| Mihomo / sing-box | 实际出站接口（可选另一个已应用的 VPN 出口）、分享链接或 Base64 内容、节点选择、可选前置节点（链式代理） | 直连网段/域名、DNS、原生 JSON；内部 WAN 地址覆盖、MTU、出口位置 |
| 外部 TUN | 已有 TUN 接口名、匹配的接口 alias | 内部 WAN 地址覆盖、MTU、出口位置 |

WireGuard 地址须来自实际连接配置，页面不虚构默认地址。代理和外部 TUN 的内部 WAN 地址不属于节点参数，留空在首次应用时自动分配；核心自己的 TUN 地址由插件管理，外部 TUN 地址则由外部程序管理。

0.8.3 的 sing-box 表单在实际上联旁提供可选“出站 IP”（`upstream_ip`），支持所选接口上的 IPv4 / IPv6，填写时不带前缀；应用前校验地址归属。节点出站、直连出站及直连 DNS 同时写入 `bind_interface` 和对应的 `inet4_bind_address` / `inet6_bind_address`，代理链由最后一跳绑定。只约束所填地址族，另一地址族继续自动选择；留空沿用核心配置。Mihomo 没有原生源 IP 绑定参数，此项不提供给 Mihomo，不额外创建系统路由或 NAT 规则。

“拆除”保留草稿和凭据，供以后重新应用；“删除”通过 `delete_profile` 动作先拆除自有出口，再移除其 VPN / WAN 记录、专用凭据和健康检测设置。清理失败时保留草稿供重试；其他出口引用的凭据、外部 TUN 提供者以及安装的核心版本均保留。删除前应先调整引用该出口的 LAN / 出向 NAT。0.8.4 要求 `wan_core >=1.5.5`，拆除记录在重启后继续保留；兼容旧版误写成“已禁用”的完整撤回状态，核验归属与接口确实不存在后允许重新应用或切换代理核心。

0.8.2 的出口巡检同时核对 TC 双向转接映射；即使接口和核心代际不变，丢失或不匹配的映射也会自动恢复，不重新应用 WAN、不重启核心或清理 flow。WG 每 5 秒巡检，TUN / 代理核心每秒巡检。0.10.0 起每次巡检只检查核心进程和隧道接口，WAN 边界和 TC 映射约每 5 秒核对一次；在 8 个外部 TUN 出口、无流量的测试中，veer 空闲 CPU 从单核的 5.8% 降到 5.0%，其中 vpn_core 巡检部分约从 1.2% 降到 0.4%。0.12.0 起不再定时巡检：任一网络接口的链路事件，或本插件托管的核心进程状态变化（宿主提供 `control.process_events.v1` 时），会在约 250 ms 后核对全部出口的核心、隧道、WAN 边界和 TC 映射，并修复不一致的部分。核对在第一个事件时设定，后续事件（包括宿主在事件可能丢失时发出的 `resync`）不会把它往后推。TUN 仍在协商 offload 的出口每秒再查一次，修复失败的出口按各自的退避（2 秒到 60 秒）重试，另有每 5 分钟一次的完整核对兜底丢失的事件。TC 映射本身没有事件，所以每 5 秒只读核对每个出口的两个映射条目（不读接口和记录），不一致时写回上次检查或安装时的内容；这是唯一保留的固定间隔检查，保证映射被外部删改后 8 秒内恢复，没有活动出口时不设。0.13.1 起定时健康检测不再轮询：插件按最早到期的出口设一次性定时器，后台检测完成时唤醒主控制面收取结果，没有出口开启定时检测时不设定时器。WAN Core 1.7.0 同样改为按事件修复，详见插件开发文档的 WAN 自愈说明。

0.8.5 修复 WG 清理失败后、隧道已不存在时的重试异常；保留 journal 继续完成清理，不影响其他出口。多出口接口故障隔离还需要配合包含对应 TC 挂载与回滚、源地址恢复重试及 veth 双端所有权清理修复的 Veer 主程序。

0.9.1 把各驱动共用的 TC 适配器从 WireGuard 时期的名字改为中性名称：对象文件 `tunnel_adapter*.o`、map `tunnel_links`、hook `tunnel-links` / `tunnel-direct-out`、巡检定时器 `tunnel_repair`。升级后照常读取旧出口记录里的隧道 ifindex，并删除旧 hook 的绑定记录；首次 reconcile 按原接口重新填充映射和绑定，不因改名重建出口。WireGuard 驱动自己的 WAN ID（`wg_<key>`）和接口名（`vwg*`、`veerwg*`）不变，出向 NAT 无需调整。

0.10.0 起插件报错带稳定的原因码，例如 `[ownership_missing] Recorded ownership is missing; leftover: veerwg1`。WebUI 按原因码显示中英文说明和处理办法，原始英文信息作为补充显示；未知错误照常显示原文。出错时 `status` 记录保留 `error_code`、驱动、接口、WAN ID 和首次失败时间 `failed_at`，巡检重复失败不刷新这个时间。残留的接口或 WAN 记录会逐个列出名字；`ip` 命令失败时附带其第一行报错，形似密钥的内容替换为 `[redacted]`，`wg` 和 `nft` 的报错可能引用密钥，仍不显示。代理核心重启次数用完时 `status` 为 `failed`、`error_code` 为 `core_exited`，附带退出码和启动次数；核心输出仍只在“核心日志”中查看。

出口卡片显示运行信息：WireGuard 显示对端和最近握手，代理出口显示节点和核心运行时长（有策略组且开了控制 API 时显示主策略组当前实际选用的节点及经过的策略组，如“香港 01 · trojan · 策略组 Proxy → Auto”，控制 API 面板切换节点后立即更新；没有策略组时显示上次应用的节点），所有出口显示隧道收发字节和数据路径（是否保留 GSO、veth 或单口边界、eBPF 或内核扩展）。页面打开时每 15 秒读取一次 `inspect`，只原地更新这些数值，不重建卡片。“详情”列出各对端的 endpoint、最近握手和收发字节；`inspect` 返回结构化的 `peers`、`traffic`、`process`、`node`，不再返回 `wg show` 的原始文本，也从不执行会输出私钥的 `wg show dump`。应用时记录资源修订号 `profile_revision`，草稿保存后尚未应用的出口在卡片上提示“有未应用的修改”并提供“应用”；拆除、删除和核心日志收在“更多”中。

页面使用宿主的公共组件：顶部 KPI 条显示出口总数、就绪数、需处理数和隧道总流量，状态用宿主状态胶囊，接口和地址用等宽字体。代理出口的“实际出站接口”会列出本机接口作为候选（`upstream_interfaces` 查询，不含环回、VPN 隧道与边界、dummy 和虚拟机网卡），其后列出已应用出口的 WAN 边界（见下文“出口串联”，不列出正在编辑的出口自己），sing-box 的出站 IP 按所选接口给出地址候选；两者仍可手动填写，应用时照常校验。应用成功后提示应在出向 NAT 中选择的出口接口和源地址，“详情”中也列出这两项；插件页面目前不能直接跳转到出向 NAT 页面。

## 分流、入站与服务端（0.15.0）

0.15.0 起插件不只是出口适配器，设计与分期见 [VPN 插件 2.0](DESIGN-V2.zh-CN.md)。需要 Veer 提供 `dataplane.policy.v1`、`dataplane.egress_targets.v1`、`dataplane.flow_evict.v1` 和 `dataplane.accounting.v1`。

- **原生分流**：每个已应用的出口自动声明为 Veer 的出口目标（`egress_id` = 64000 + slot）。“分流”页签按入口接口、源 MAC 或源 IPv4/IPv6 地址把设备拉进某个出口，也可以设为 direct 排除；网桥成员口自己的规则先于网桥的规则；目的地址绕过名单走原来的出口。规则只改变命中出向 NAT 的 IPv4 包的出口，所以设备仍需要一条普通出向 NAT（例如 LAN 网桥 → 物理 WAN），不必再为每个出口另建出向 NAT。改规则时插件按 MAC / IP / 入口接口驱逐受影响的 flow，已建立的长连接立即换出口。有成员口的 LAN 网桥在成员口上分流（Veer 在成员口上做网桥的出向 NAT），只处理发往路由器的帧，网桥内设备之间的互访不受影响；页面上“分流接口”显示的就是这些成员口。
- **fail-closed**：规则指向的出口未应用或已删除时包被丢弃（黑洞目标 64999），出口暂停、边界消失或核心崩溃时同样丢包，从不回落到默认 WAN。被拉进出口的设备默认阻断公网 IPv6（2000::/3，绕过名单除外），可按规则改为放行；IPv6 包按 MAC、IPv6 源前缀和接口匹配，只写 IPv4 源地址规则的设备，IPv6 不受影响。
- **统计**：每条规则（设备）有去程 / 回程字节与包数，每个出口目标有收发字节和活跃 flow。计数随 Veer 重启归零。启用分流的入口接口不再走 flow cache（宿主规则），没有启用的规则时 Hook 不挂载，数据路径不变。
- **角色**：profile 的 `role` 为 `exit`（默认，原有出口）、`service`（只运行 Mihomo / sing-box / Xray 核心和入站监听，不占 slot，可选上联接口）或 `server`（WireGuard 服务端）。
- **入站监听**：socks、http、mixed、shadowsocks、vmess、vless、trojan、anytls、hysteria2、tuic、wireguard，按核心支持情况校验；入站凭据只存加密 Secret，不回填。没有用户的 socks / http / mixed 只能监听私网或环回地址。
- **完整核心配置**：表单（分享链接 + 叠加配置）或原生模式（sing-box / Xray 为 JSON，Mihomo 为 JSON 或 YAML），dns、rules、providers、route 等原样生效，只有 TUN、出站接口和控制 API 由 Veer 覆盖。“检查配置”用已安装的核心执行它自己的检查。
- **控制 API**：Mihomo / sing-box 的控制 API 只监听 127.0.0.1（39090..39121），secret 每次应用轮换、只存 Secret；页面经 vpn_core 的鉴权动作访问白名单路径，只读模式下只允许读取和测速。Xray 第一期不开放控制 API。
- **由内核处理 TCP**（0.23.0）：Mihomo 和 sing-box 出口的选项，默认关闭。LAN 的 IPv4 TCP 连接由内核的协议栈接收后交给核心在 127.0.0.1（39122..39129）上的 TPROXY 监听，不再逐包经过 TUN，下载更快、更省 CPU；UDP、IPv6 和 DNS 仍走 TUN。需要 Linux 5.7，并且本机防火墙要放行这些连接，见[设计文档 4.14](DESIGN-V2.zh-CN.md)。
- **WireGuard 服务端**：接口 `vwg<标识>`，多 Peer，插件生成客户端密钥并分配地址，客户端配置可复制或在页面生成二维码（本地生成，不经网络）；可选 masquerade 由插件自己的 nftables 表 `inet veer_vpn_<标识>` 完成。宿主防火墙需放行监听的 UDP 端口。
- **Xray**：官方 Release（zip，需要 Veer 声明 `control.process_binaries.zip.v1`；启动需要 `control.process.config_json.v1`，同属 SDK 契约 23）安装、校验、切换与回滚，支持出口、服务和入站；分享链接支持 vless / vmess / trojan / shadowsocks（tcp / ws / grpc，tls / reality）。Xray 出口需要带 TUN 入站的版本（v26 起）。包内的 geoip / geosite 数据不安装。经 Xray 的 VLESS / VMess / Trojan / Shadowsocks / WireGuard 入站进来的连接，Xray 默认不允许访问私网和保留地址（它自己的安全策略）；需要远程访问局域网时，在原生配置里为 direct 出站加允许规则。

所有新写操作（分流应用、服务端 Peer 增删、核心配置与控制 API 写调用）都遵守只读模式。

## 链路健康检测（0.8.0）

出口卡片提供一个“健康检测”按钮，点击后直接在卡片上显示检测中、结果、请求耗时、检测时间及失败原因，不打开独立面板。默认仅手动检测；内网目标、预期状态、DNS 及可选定时检测通过下方 API 设置，不重新应用出口。

请求绑定已应用的 WAN 本机边界及其源 IPv4，经过 WAN 边界、TC 适配器和实际 WG / 代理核心；域名通过同一出口访问指定 DNS。无需额外代理监听端口、curl 或宿主策略路由。后台 worker 只执行请求，主控制面管理有界任务并核验出口代际；重新应用、拆除、接口替换或核心重启后，旧结果不能成为新出口的健康证明。失败只更新检测状态，不触发重启、故障切换、撤销 WAN 或清理 flow。

| 检测设置 | 默认值 / 范围 |
| --- | --- |
| `enabled` | `false`，手动检测始终可用 |
| `url` | `https://www.gstatic.com/generate_204`；HTTP / HTTPS，不含用户凭据或片段 |
| `expected_status` | `204`；100–599，`0` 接受任意 2xx；不跟随重定向 |
| `resolver_ip` | `1.1.1.1`，IPv4 DNS；目标为数值 IP 时不解析 |
| `resolvers` | 默认 `resolver_ip` 加 `8.8.8.8`、`9.9.9.9`；1–4 个互不相同的 IPv4 DNS，按顺序尝试（0.18.1） |
| `interval_seconds` | `60`；15–3600 秒 |
| `timeout_ms` | `5000`；500–10000 毫秒，响应体最多 4 KiB |

检测地址可改为 WG 对端内网服务，并配合实际返回状态码。代理请求遵循核心自身的分流规则；要验证代理节点，请选择不命中直连例外的目标。成功只代表当前出口到该目标的 HTTP 请求可用，不覆盖全部目的地、UDP、每个 WG peer 或下游 LAN / NAT 规则。耗时包含连接、TLS、响应及必要的 DNS 解析，不是 ICMP RTT；超过 `max(120 秒, 2 × 检测间隔)` 的结果标为需重新检测。

API：`health_settings` 接收 `{key, settings}`，`health_check` 接收 `{key}` 并立即排队返回，`health_status` 返回 `{items:[{key,settings,state,result}]}`。`state` 为 `unknown` / `checking` / `healthy` / `unhealthy` / `unavailable` / `stale`。同出口并发点击合并，每个出口复用一个持久任务；所有网络等待均在独立 worker 中进行。宿主需支持 `control.http_client.v1`、`control.durable_operations.v1` 和 `control.workers`。

Linux 集成测试通过实际插件 API 验证 WG、Mihomo、sing-box 探测及后端观察到的源地址，覆盖错误 HTTP 状态、超时、错误节点认证、重新应用时的旧任务隔离、定时检测，以及探测期间普通 TC 和选中出口的 TCP / UDP 转发。

## 从 wireguard_mesh 迁移

0.6.0 将旧插件 ID `wireguard_mesh` 改为 `vpn_core`。当前 Veer 不再携带这项一次性迁移；仍在使用旧 ID 的安装先用 Veer v0.1.0 的 `veer plugin migrate-vpn` 完成迁移（步骤见 v0.1.0 中的本文档），再升级到更新版本。不能只改目录或直接修改数据库中的 ID：密钥密文的认证信息绑定了原 ID。

| driver | 数据处理 | 依赖 |
| --- | --- | --- |
| `wireguard`（旧配置默认值） | 内核 WireGuard | wireguard-tools |
| `mihomo` | Mihomo TUN / gVisor 与代理协议 | 页面安装或本机预装 Mihomo |
| `sing_box` | sing-box TUN / gVisor 与代理协议 | 页面安装或本机预装 sing-box，带 gVisor |
| `tun` | 外部 TUN 提供者 | 提供者自行运行 |

各驱动共用 WAN Core 和双向 TC L2/L3 适配，控制面不逐包转发，无需关闭 Veer 快速 NAT。

0.9.0 配合 `wan_core >=1.5.6` 自动选择两种数据路径。宿主编译了可选 helper、实际加载的模块提供 `dataplane.kfuncs.handoff_ingress.v1`，且插件含 `tunnel_adapter-direct.o` 时，本机 WAN 使用单个 dummy 边界，TC egress 送入隧道，helper 将回包送回该边界的 ingress；每个出口只有本机边界和实际隧道两个接口。未满足这些条件时使用 veth 兼容路径，旧 helper 继续使用原有交接能力。

两种路径使用相同 WAN ID 和源地址。能力变化后，正常恢复或重新应用会迁移自有边界；迁移会中断该出口的现有连接。普通接口列表、IPv6 / 托管网络表单和出口选择隐藏 WAN Core 核验归属的内部 veth peer，保留可选 WAN 边界；诊断 API 可通过 `include_internal=true` 查看完整接口，不按名称前缀隐藏管理员自己的接口。

TC 适配器要求显式动态接口绑定，只在已应用出口的自有隧道、兼容路径的 pipeline ingress 或直接路径的 WAN egress 上执行。首次启用且未应用出口时不挂载适配器，不影响普通 TC 出口；自有接口映射缺失时仍丢包，避免断链流量回退到普通上游。插件要求宿主提供 `dataplane.hook_bindings.v1`，旧宿主会拒绝加载。

出向 NAT 的出口接口或源地址暂时不可用时，Veer 保留对应下游与协议匹配条件并丢包，状态显示异常，避免流量绕到宿主机默认出口。普通 NAT 和插件提交的 NAT 均受此保护，不依赖插件转发标记。出口恢复后自动恢复正常转发；停用或删除出向 NAT 才会移除这些匹配条件。

## Mihomo / sing-box

```text
新 helper：
下游 → Veer TC 分流/NAT → veervpnN → TC/helper ↔ vtun<标识> ↔ 代理核心 → 原有上游

兼容路径：
下游 → Veer TC 分流/NAT → veervpnN ↔ veervpnpN → TC ↔ vtun<标识> ↔ 代理核心 → 原有上游
```

按下方安装步骤在主机上安装插件和 `wan_core`。在 VPN 页面的“核心管理”中选择 Mihomo 或 sing-box，点击“安装 / 更新”；版本留空时获取官方最新稳定版，也可指定发布版本。后台下载显示进度，不占用插件控制 VM；从 GitHub 官方 release 元数据读取资产 SHA256，校验压缩包、ELF 架构及版本命令后才原子切换默认版本。旧发布缺少摘要时需在“指定校验值”中填写核实过的 SHA256。amd64 使用兼容指令集构建，ARM 使用保守构建，缺少对应架构资产时明确失败。

核心统一持久保存到 `<plugins_dir>.veer-state/cores/vpn_core/<driver>/<os>-<arch>/<version>/`，与插件代码包和临时运行配置分开。每种核心最多保留 4 个版本，每插件核心文件合计上限 1 GiB；压缩包和解压出的可执行文件各最多 256 MiB。安装失败保留原默认版本并清理临时文件；Veer 崩溃遗留的下载目录在后续启动核心管理时按进程所有者清理。备份包含已安装核心及默认版本，不包含下载临时目录。

“设为默认”选择已安装版本，“回滚上一版本”切回上次默认版本，“删除版本”清理不用的版本；默认版本及仍被受管理进程引用的文件禁止删除。安装、更新、选择和回滚均不重启正在运行的出口。确认版本后，重新应用需要切换的出口；其恢复配置固定到应用时的核心路径，不会因后来切换默认版本而自行升级。重新应用会中断该出口的代理连接。版本命令通过只表示核心可运行，不等于节点或出口健康。

Veer 热重启（部署更新）时，运行中的 Mihomo / sing-box 核心交给新进程继续运行，不重启，经代理的连接保持不断；出口恢复时按核心启动时间确认是同一个核心。交接由旧实例完成，因此从不支持交接的版本升级上来的那一次热重启仍会重启核心。普通重启、停止服务或 Veer 崩溃时核心照常停止。

未填写 `core_path` 的出口优先使用此处安装的默认核心；没有受管理版本时仍使用 `/usr/local/bin/mihomo` 或 `/usr/local/bin/sing-box`。也可用 `core_path` 指定本机其他绝对路径，文件名必须对应核心；指定的文件不参与插件版本管理。插件不运行 shell。WireGuard 工具和外部 TUN 提供者仍由本机管理员安装维护。

### 经出口下载、上传本地核心（0.17.0）

本机直连 GitHub 不稳定时，在“核心管理”的“下载线路”里选一个已应用的出口：GitHub API 请求和下载都从该出口的隧道发出（宿主需支持 `control.process_binaries.interface.v1`，仅 Linux），校验方式不变。只有已应用、有本地接口的出口可选，服务和 WireGuard 服务端不行。

也可以展开“上传本地核心”，选择官方发布的可执行文件或 `.gz` / `.tar.gz` / `.zip` 包。文件直接流式上传到插件的 `cores` 文件区（单个最多 256 MiB），不经过 JSON 或 Base64；上传时检查是 ELF、gzip 或 zip，安装前宿主再解包并确认是本机架构的 Linux 可执行文件、运行版本命令，通过后作为新版本保存（版本号留空时为 `local-` 加文件摘要前 12 位）。“包内路径”留空时在压缩包任意目录下找名为 `mihomo`、`sing-box` 或 `xray` 的文件。无论安装成败，上传的文件随后都会删除，已安装版本的管理与在线安装的版本相同。

这些检查只说明文件能否在本机运行，不说明它是否可信：宿主会以 root 身份运行它，先是查询版本，之后作为核心。核心的配置也是如此。因此能使用这个页面的人（持有 API Key 或面板会话）可以在主机上以 root 身份行事，见[信任模型](../../README.zh-CN.md#信任模型)。

### 规则集（0.17.0）

“规则集”页上传和管理 Mihomo（`.mrs` `.yaml` `.yml` `.txt` `.list`）、sing-box（`.srs` `.json`）规则集，以及 `GeoSite.dat`、`GeoIP.dat`、`Country.mmdb`、`GeoLite2-ASN.mmdb`。文件流式写入插件的 `rulesets` 文件区（单个最多 128 MiB，共 128 个），上传时按扩展名检查内容（如 `.mrs` 的 zstd 头、`.srs` 的 `SRS` 头、文本必须是 UTF-8），不符时说明原因并保留原文件。文本格式可以在线编辑或新建；正在被出口使用的文件不能删除。每个文件的“如何引用”给出核心看到的路径和可直接合并的配置片段。

用分享链接导入的 Mihomo / sing-box 出口，在“分流与高级配置 → 规则集分流”里按行选择规则集和去向（代理、直连、拒绝，有策略组时还可选策略组和节点）；地理数据填分类或国家代码，Mihomo 文本 / YAML 规则集可选内容类型（domain / ipcidr / classical）。规则排在直连网段和域名之后、默认代理之前，插件生成 rule-providers / `route.rule_set` 和对应规则，并在需要时打开嗅探，不用手写路径或叠加 JSON。原生配置用 `./veer-rulesets/<文件名>`（Mihomo）或 `veer-rulesets/<文件名>`（sing-box）引用上传的文件；Mihomo 的地理数据用 `GEOSITE` / `GEOIP` / `IP-ASN` 规则即可。

核心启动前，配置用到的文件（最多 32 个）复制进核心的持久工作目录：规则集在 `veer-rulesets/` 下，Mihomo 地理数据在工作目录根下。配置引用了 `veer-rulesets/` 下没有上传的文件时，应用失败并说明缺哪个。手动替换文件后重新应用出口生效；远端更新会自动交给正在运行的出口，见下一节。需要宿主支持 `control.files.v1` 和持久工作目录；Xray 不支持规则集分流。

### 内核直连规则集（0.20.0）

“分流”页的“直连规则集”：选一个上传过或远端更新的规则集，走出口的设备访问其中的地址时不进出口，直接走默认 WAN，在内核里转发，不经过 sing-box / Mihomo 和它们的 TUN。最常见的用法是加 geoip cn：国内直连，其余走出口。

- 能用的文件：地址列表（`.txt`、`.list`、`.yaml`，每行一个地址或 CIDR，或 `IP-CIDR` 规则）、sing-box 的 `.json` 和 `.srs`、Mihomo 的 ipcidr 类型 `.mrs`、`GeoIP.dat`（再填国家代码，如 `cn`）。只取单看目的地址就能判断的规则；带域名、端口等条件的规则忽略，页面显示忽略了多少条。
- 最多 16 个规则集，合并后最多 IPv4 65,536 段、IPv6 32,768 段。手写的“直连目标”仍是最多 64 个，优先级更高。
- 规则集更新后，直连表自动跟着更新，新连接按新表走，已有连接不断开、也不换路。正在用的规则集不能删，换成用不了的内容会被拒绝，原来的表保持不变。
- 判断只看地址：同一个地址上既有国内又有海外网站时，海外网站也会直连。让 DNS Core 解析这些域名，并给它们用的上游组勾上“这些域名走 VPN 出口”，就仍走出口（`0.21.0`，需要 DNS Core 0.3.0 和支持 SDK contract 39 的 Veer）。
- 直连的连接不经过核心，不出现在核心的连接列表里。

同一版还修了直连下载选错接口的问题：下载线路选“直连”的规则集和订阅，以前固定用名字排在最前的接口，有 `br-lan` 这样的 LAN 网桥时会从 LAN 口发出而失败；现在用路由器默认路由所在的接口。

### 配置检查带上规则集、策略组时的节点（0.18.2）

“检查配置”现在和启动核心一样，把配置引用的已上传规则集（`veer-rulesets/` 下的文件，Mihomo 还有地理数据）交给检查：宿主为这次检查新建私有目录、复制文件，sing-box 用 `-D`、Mihomo 用 `-d` 指向它，检查结束后整个目录删除。以前引用了规则集的配置检查会报 `open /veer-rulesets/...: no such file or directory`，而应用正常。需要宿主支持 `control.exec.work_dir.v1`（SDK 契约 37）；旧宿主上引用了规则集的配置提示“当前 Veer 版本无法把规则集文件交给配置检查”，不再给出误导的错误，没有规则集的配置照常检查。Xray 不读上传的规则集，检查方式不变。

出口用了策略组（订阅的“策略组模式”不是“单节点”）时，编辑页不再显示“使用节点”和链式代理：生成的配置从主策略组开始，单个节点和链式代理都不用。这里改为说明“节点由主策略组「Proxy」选择”，运行中的节点在出口的“控制 API”里切换；在订阅里把策略组模式改为“单节点”并重新应用后，编辑页恢复显示这两项。

### 规则集远端更新（0.18.0）

“规则集”页的“添加远端规则集”或卡片上的“设置远端”：填文件名、下载地址、下载线路（直连或已应用的出口）和更新间隔（小时，0 为只手动更新）。插件按间隔在后台下载，内容按上传时同样的规则检查通过后原子替换文件，内容有变化时交给正在使用它的出口；失败时保留原文件并稍后重试。卡片显示上次检查和更新的时间、上次的错误，“立即更新”马上下载一次。下载地址加密保存，页面只显示去掉查询参数的地址。

### 规则集热更新，不重启出口（0.19.0）

远端更新（“立即更新”和定时更新）下载到新内容后，出口直接加载新规则，不重启核心，已有连接不断开：

| 出口 | 怎么加载 | 什么时候仍会重启 |
|---|---|---|
| sing-box | 替换核心工作目录里的文件，核心自己监视并加载 | 1.10 之前的版本（不监视文件），或核心报告无法监视文件 |
| Mihomo | 替换文件后，通过控制 API 让对应的 rule-provider 重新读取 | 没有开启控制 API 或 API 不可用；文件不是由 rule-providers 读取的 |
| 使用地理数据（`GeoSite.dat`、`GeoIP.dat`、`Country.mmdb`、`GeoLite2-ASN.mmdb`）的 Mihomo | 核心只在启动时读取 | 总是重启 |

提示和卡片写明哪些出口已加载、哪些重启了。核心不接受新内容时（例如规则集版本比核心支持的新），它继续使用原来的规则，连接不受影响，卡片显示核心给出的原因；但工作目录里已经是新文件，出口下次启动可能因此失败，应先修正下载地址再更新一次。sing-box 只在日志里报告这种错误，所以原生配置关闭了日志或把日志写到文件时，页面无法得知。

在规则集页手动上传或编辑文件不会自动交给运行中的出口，仍要重新应用。不需要新版宿主，v0.7.0 的宿主也能用。

### 经出口的 DNS 回退、订阅无变化不重启（0.18.1）

经出口发出的请求（健康检测、经出口拉取订阅、经出口下载规则集和核心）不再只问一个 DNS：按 `resolvers` 的顺序（默认 `1.1.1.1`、`8.8.8.8`、`9.9.9.9`）尝试，某台返回 SERVFAIL、REFUSED、超时或连不上时自动换下一台；NXDOMAIN 是确定答复，不再换。全部失败时，错误列出每台服务器和真实原因，例如 `1.1.1.1:53: server misbehaving (SERVFAIL, EDE 10 RRSIGs Missing); 8.8.8.8:53: i/o timeout`；前面的服务器失败、后面的答上时，插件日志记下失败的那几台。需要宿主支持 `control.dns_resolvers.v1`（SDK 契约 36）；旧宿主仍只用 `resolver_ip`。

订阅刷新后，绑定它的出口只有在生成的核心配置真的变了时才重建并重启；内容一样时不写入、不重启。刷新结果和订阅卡片写明“已更新并重建，出口 … 已重启”“已更新配置，出口未在运行”“节点已更新，出口配置无变化”或“内容无变化，未重建、未重启”。远端规则集下载到的内容和现有文件相同时，同样不写入、不重启。

页面提示统一：保存、刷新、删除这类一次操作的结果和失败用宿主通知，自动消失；页签上方的横幅只用于某个列表加载失败（带“重试”，加载成功后消失），卡片上保留持续的运行错误。带错误码的报错即使被宿主包了一层前缀，也显示该错误码的中文说明和处理建议，原文附在后面。

### 透明代理开关与 DNS 分流（0.18.0）

Mihomo / sing-box 出口的“分流与高级配置 → 透明代理”：屏蔽 QUIC（UDP 443）、记住节点选择（核心重启后不回到默认节点）、IPv6（默认 / 仅 IPv4 出口 / 按名单屏蔽 IPv6）。开启 DNS 劫持后还有“DNS 分流”：名单里的域名、规则集（`rule-set:cn.mrs`）或 GeoSite 分类（`geosite:cn`，仅 Mihomo）改由直连 DNS 解析，其余走代理 DNS；也可以让直连规则的域名一并走直连 DNS。代理 DNS 可以填 DoH 地址（如 `https://1.1.1.1/dns-query`）。Xray 不支持这些开关。

### 控制 API 的大列表（0.17.0）

核心的 `/connections`、`/rules`、`/proxies` 一次返回全部内容，连接多时可能有几 MiB。插件按宿主支持的上限读取（`control.http_large_response.v1` 时 8 MiB，否则 4 MiB），在插件里筛选、排序和分页后交给页面：连接默认按流量排序、显示前 50 条，规则每页 100 条，同时保留总数和总流量；页面写明“只显示前 N 个（共 M 个）”。控制 API 不可达、超时、回答过大或报错分别给出不同的提示。页面每 2 秒原地刷新连接列表，不重建策略组、下拉框和正在输入的筛选框；刷新失败按 2、4、8 秒……退避（最长 1 分钟），连续 6 次失败后暂停，点“刷新”或“恢复自动刷新”继续。URLTest / Fallback 等自动策略组只读显示核心当前选用的节点，提供“测当前节点”。

在 VPN 页面新建 Mihomo / sing-box 出口，填写实际上联接口，粘贴分享链接或整体 Base64 编码的分享内容。“识别节点”可预览并选择，直接保存则默认使用第一个节点；一次支持 1–128 个节点，分享内容最多 256 KiB。保存后只返回节点名称、协议、所选序号和高级设置，链接、服务器地址和密码不回填；后续可直接选择其他已导入节点。重新粘贴会替换此出口的整组节点。

| 分享协议 | 支持范围 |
| --- | --- |
| Shadowsocks `ss://` | SIP002 明文/URL-safe Base64 凭据，兼容整体 Base64 的旧 SS 链接；常用 AEAD / 2022 加密方式，不支持 SIP003 插件参数 |
| VMess `vmess://` | Base64 JSON 或 URI；仅 AEAD（alterId=0），TCP / WebSocket / gRPC / HTTP2，可选 TLS |
| VLESS `vless://` | TCP / WebSocket / gRPC / HTTP2，TLS / REALITY、Vision；不支持新式 VLESS encryption |
| Trojan `trojan://` | TLS、TCP / WebSocket / gRPC；sing-box 另支持 HTTP2 |
| Hysteria2 `hysteria2://` / `hy2://` | TLS、单端口、可选 salamander 混淆 |
| AnyTLS `anytls://` | 密码按 URL 编码，端口默认 443，支持 SNI、insecure，以及 ALPN / 指纹参数；兼容显式 `security=tls`、`type=tcp` / `raw`、`headerType=none`，不支持 REALITY 或其他传输封装 |

不支持的协议、传输或参数会在写入 Secret 前报错，不静默丢弃。其他核心功能仍可在“分流与高级配置”中切换为原生 JSON。已有原生 JSON 配置会以原生模式打开，留空继续沿用。这里只导入粘贴内容，不下载订阅 URL，也不接受 YAML；协议映射以 [Mihomo 文档](https://wiki.metacubex.one/en/config/proxies/)、[sing-box 文档](https://sing-box.sagernet.org/configuration/outbound/)、[SIP002](https://shadowsocks.org/doc/sip002.html)、[VMess/VLESS 链接提案](https://github.com/XTLS/Xray-core/discussions/716)、[Hysteria2 URI](https://v2.hysteria.network/docs/developers/URI-Scheme/) 和 [AnyTLS URI](https://github.com/anytls/anytls-go/blob/main/docs/uri_scheme.md) 为依据。

### 链式代理（0.11.0）

代理出口可以给所选节点设置最多 2 个前置节点，从同一次导入的节点中选择。连接顺序是：实际出站接口 → 第一跳 → 第二跳 → 所选节点 → 目标，表单在选择框下方显示这条路径。生成的 sing-box 配置给所选节点和第二跳写 `detour`，Mihomo 写 `dialer-proxy`；只有第一跳从实际出站接口连接，sing-box 的出站 IP 也只绑定第一跳和直连出站。直连例外仍直接从上联发出；接管下游 DNS 时，经节点的 DNS 同样走整条链。UDP 需要每一跳都能转发：后面的节点若是 Hysteria2 这类基于 UDP 的协议，前置节点必须支持 UDP。

`set_core_config` 的链接格式接受 `via`：按连接顺序排列、从 0 开始的节点序号，最多 2 项，不能重复，也不能包含所选节点。`value` 留空只调整选择时，链路按本次的 `via` 替换，省略即不使用。`core_form` 返回 `via`；出口卡片、`status.node` 和 `inspect.node` 的 `via` 列出已应用链路中各前置节点的名称和协议，不含地址和凭据。

### 出口串联（0.11.0）

代理出口（Mihomo / sing-box）的“实际出站接口”可以选另一个已应用出口的 WAN 边界（`veerwgN` / `veervpnN`），这个出口就经前一个出口连接它的节点。核心的所有连接（节点、直连例外、节点域名解析）都从前一个出口的边界发出：插件给 sing-box 写 `route.default_interface`，给 Mihomo 写 `interface-name`，前一个出口的 TC 适配器把这些包送进它的隧道。主要用于内核 WireGuard 在前、代理在后，或串联不同的核心；同一个核心内串联节点请用上一节的前置节点，更快。出口卡片在实际出站接口后注明“经出口 …”。

- 应用：前一个出口须已应用，否则报 `upstream_exit_down`，不改动网络。Veer 启动和巡检恢复按依赖顺序先恢复前级；前级未就绪时后级保持撤销状态并自动重试，不会改走物理上联。
- 限制：一个代理出口前面最多串 2 个出口（`upstream_chain_too_long`），不能成环（`upstream_cycle`），也不能选其他出口的 TUN 或 pipeline 接口（`upstream_invalid`）。WireGuard 和外部 TUN 出口只能做前级。
- 保护：被其他出口用作上联的出口不能拆除或删除（`upstream_in_use`）；先拆除后级，或把它的上联改成别的接口并重新应用。
- 反向路径过滤：回到后级核心的包从前级边界进入，而宿主到节点的最优路由走物理上联，`rp_filter=1` 会丢弃这些包。前级边界的有效值（`all` 与该接口取较大值）为 1 时，插件把该边界自己的 `net.ipv4.conf.<边界>.rp_filter` 设为 2，不改 `all` 或其他接口；需要 `/usr/sbin/sysctl`，失败报 `upstream_rp_filter`。
- 前级边界重建（例如边界被删除后由巡检恢复，或数据路径迁移）后，后级出口约 5 秒内的完整巡检发现边界 ifindex 变化，停止并重新启动核心，绑定新边界，不消耗重启次数。前级核心重启或重新应用会中断后级经它建立的连接。
- 性能：每多一级就多一次 TUN 和用户态协议栈。测试中两个 sing-box 出口串联比单个核心内的前置节点慢约 20–25%（单流上行约 1.12 对 1.42 Gbit/s）。

自动配置默认把流量发送到所选节点。高级栏可填写直连 CIDR、直连域名及子域名（依赖 HTTP/TLS/QUIC 嗅探，识别不到时仍走节点）。节点域名解析默认使用经实际上联访问的 `223.5.5.5`，可修改。下游 DNS 默认沿用；可选择接管经过此出口的 TCP/UDP 53 流量，通过节点访问指定 DNS（默认 `1.1.1.1`）。LAN 网关代发的 DNS 不一定经过此出口，DoH/DoT 也不属于 53 端口接管范围。

保存并应用出口配置：

```json
{"driver":"mihomo","slot":1,"mtu":1420,"upstream_interface":"eth0","max_restarts":3}
```

sing-box 使用 `"driver":"sing_box"`。核心配置由 `set_core_config` 加密保存，原生 JSON 最多 768 KiB；API 不指定 `name` 时沿用 `core_<标识>`，指定时写入该 Secret，并通过 profile 的 `config_secret` 引用。页面新建代理配置使用 `core_<driver>_<标识>`，切换核心类型时不会串用另一种核心的配置；已有默认或自定义 Secret 引用继续沿用。链接导入使用 `format:"links"`、`driver`、`value`、从 0 开始的 `selected` 和 `options`；`value` 留空仅调整同类型已导入节点的选择及高级设置。`core_form` 返回不含凭据的编辑摘要。重新应用后生效；恢复使用单独加密保存的已应用配置，不读取后续草稿。

插件生成独占 TUN，强制 gVisor、关闭自动路由和自动重定向，并指定实际上游。Mihomo 额外入站/控制端口及 sing-box 额外入站/experimental 控制项不沿用；不能把 VPN 自身、其他出口的 TUN 或 pipeline 作为上游；其他已应用出口的 WAN 边界可以，见“出口串联”。WAN 地址使用 `/32` 或 `/128`，不安装 `remote_routes`。相对文件和资源下载需按核心要求准备，工作目录是受管理的临时目录。

`addresses` 可省略或为空，首次应用会检查本机接口网段、非默认路由、其他出口草稿和已应用租约，从有界候选池选择内部 WAN IPv4 `/32`。优先使用 `10.78.<slot>.1/32`，冲突时尝试其他候选；无可用地址时明确失败，不修改网络或启动核心。已分配地址固定在应用租约中，重新应用和恢复时沿用，避免改变现有 LAN/NAT 选择。高级设置仍可显式填写 `addresses`，保留原 API 行为；已保存的显式地址不会被替换。最终地址发布为 `status.wan_addresses` 和 `status.egress_nat_source_ip`。

宿主按插件控制代际托管进程，提供状态、有限日志、优雅停止、超时强杀、子进程清理和指数退避重启。默认最多连续失败重启 3 次，核心稳定运行 10 分钟以上后预算恢复；耗尽后需显式重新应用，定时恢复不重置预算；TUN 丢失时通过同一预算执行受控重启，接口 DOWN/MTU 漂移在核验归属后原地修复。插件停用、控制 VM 停止及 Veer 退出会停止进程，Linux 设置父进程死亡信号。完整资源保护下，核心使用独立 cgroup，复用配置中的插件 CPU/内存/PID 和全局上限；核心拥有本地 exec 的服务权限，不属于低权限沙箱。

核心进程存在且自有 TUN 就绪后才发布可用 WAN；每秒检查状态、ifindex 和 MTU；启动后默认 30 秒仍未创建 TUN 则按同一预算重启，可用 startup_timeout_seconds 调整为 1–300 秒。失败时撤销 TC 映射和 WAN 可用状态，保留所选出口，不回退到直连。ready 只表示本机接入完成，不代表远端节点健康；核心重启会中断它持有的代理连接。WebUI 可按需读取核心日志的尾部，日志可能包含凭据，不会自动加入状态。

健康轮询优先使用宿主原生接口查询，避免每秒为各出口启动多个 `ip` 子进程；旧宿主缺少 alias/TUN 元数据时仍按单接口调用 `ip` 并核验归属。受管理 sing-box 和 Mihomo 的 TUN 确认启用 vnet header、TX checksum、SG、TSO 和 GSO 后，WAN 边界保留 GSO/GRO，避免提前逐包分段；`inspect.tun_gso` 显示本代际的决定。TUN 刚创建而 offload 尚未协商完成时，间隔 1 秒最多探测 3 次，期间出口保持未就绪。探测失败或不支持时使用逐包边界，健康轮询不重复读取 offload；核心重启会重新探测。sing-box 自行协商 offload；0.10.0 起生成的 Mihomo 配置写入 `gso: true` 和 `gso-max-size: 65536` 请求协商，不支持该项的核心照常使用逐包边界；已运行的 Mihomo 出口沿用应用时的配置，下次应用后生效。外部 TUN 保持逐包边界。

slot 1 的出口接口为 `veervpn1`，源 IPv4 使用已发布 WAN 的地址（无冲突时自动分配 `10.78.1.1`），模式为 `prepared_l2`。IPv4 NAT 后核心无法直接区分原下游 IP，设备选择留给 Veer。DNS/fake-IP、UDP/ICMP 支持受核心和代理协议约束，不等同于任意 IP 协议的双向路由 VPN；宿主代发 DNS 不自动继承设备出口。

## 外部 TUN

```json
{"driver":"tun","slot":1,"mtu":1420,"tun_interface":"tun0","tun_alias":"my-vpn-provider"}
```

提供者需创建同一网络命名空间内的 Linux TUN，设置匹配的 alias、MTU 并启用。插件核验身份后只接入 TC/WAN，不启动进程、不接管 FD、不修改或删除提供者接口。纯 SOCKS/HTTP 监听器需另配 TUN 转换。

代理核心测试在独立网络命名空间运行真实加密 Shadowsocks 对端、Veer TC NAT、两种核心的 TCP/UDP 和大包回传，并检查普通 WAN、重启和拆除：

```sh
sudo env "PATH=$PATH" sh scripts/verify-vpn-cores.sh
```

脚本下载固定版本并核验 SHA256，退出后清理；也可通过 `VEER_TEST_MIHOMO` / `VEER_TEST_SING_BOX` 提供本机核心。

同一测试门禁还运行 `TestVPNChainedExitLinuxIntegration`：宿主开严格反向路径过滤，sing-box 出口串在内核 WireGuard 后面、Mihomo 出口串在 sing-box 后面，出口节点只能经前级到达，目标只能经出口节点到达；检查只放宽前级边界、前级未应用时拒绝、被依赖时不能拆除、成环被拒、前级边界重建后后级核心重新绑定，以及 Veer 冷启动后两条链都恢复。还运行 `TestVPNMultiExitLinuxIntegration`：一个 Veer 同时承载 WG、Mihomo、sing-box 和普通 WAN，各用独立上联。逐出口注入双向 TC 映射丢失/损坏、隧道 DOWN/MTU 漂移、删除/同名外部接口替换、WAN 边界删除、上联 DOWN/重建、核心退出、清理所有权冲突和拆除后重新应用。故障出口恢复后检查实际 TCP/UDP 收发；其余三个出口始终使用原 TCP/UDP socket，逐包核对序号、内容和后端观察到的出口源地址，同时核对核心 PID、边界接口代际及最终资源清理。只在独立测试网络命名空间注入故障。

## WireGuard 驱动


显式安装的 `lab` 插件，不进入默认发布包，也不自动安装 WireGuard。一个 profile 提供一个 WAN，LAN 或下游设备通过现有 Veer 出向 NAT 选择它。

```text
新版 helper：下游 → Veer TC NAT → WAN local egress → 适配 → WG/TUN
兼容路径：下游 → Veer TC NAT → WAN local veth → pipeline veth → 适配 → WG/TUN
回包：内核 WG 解密 → TC 补回 Ethernet → WAN local ingress → Veer reply flow → 下游
```

控制面负责配置和恢复，不参与逐包转发。无需关闭 Veer 快速 NAT；不创建源地址策略规则、不安装全局默认路由，不使用 `wg-quick`。加密后的外层 UDP 使用主机原有路由，因此上游仍可为物理 WAN 或 PPPoE。

## 安装

默认使用基础 TC 适配器和 veth 分段边界。0.10.0 起基础路径的 WG 边界也保留 GSO，大包整块交给内核 WireGuard 自行分段，不再在边界上逐个 MTU 小包经过 veth 和 TC；已应用的出口在下次应用后生效。可选 [Veer 内核扩展](../../KERNEL.zh-CN.md) 支持接收注入时，插件自动选择 `tunnel_adapter-direct.o`，只创建 WAN local dummy 与实际 WG/TUN 两个接口；发送适配挂 local egress，回包补头后直接进入 local ingress。旧版 helper 使用 `tunnel_adapter-kfuncs.o` 与 veth，模块或对象不可用时保留兼容路径。切换能力后正常重载插件会迁移自有边界，保留 WAN 名称、源地址与配置；改变边界类型会中断该出口的既有连接。WireGuard 加密仍由内核 WG 完成。

`pipeline.node` / `pipeline.handoff` 只是逻辑定义，本身不创建 Linux 网卡。兼容路径的 pipeline veth 则是真实设备，属于插件内部实现，不出现在普通接口列表或规则出口选择中；诊断资源和 `/api/interfaces?include_internal=true` 仍可查看。隐藏前核验 WAN 所有权、boot ID、接口代际、MAC 与双端关系，不按名称前缀隐藏管理员的设备。

1. Linux 内核需支持 WireGuard，安装 `wireguard-tools iproute2 ethtool`，确认 `/usr/bin/wg`、`/usr/sbin/ip` 可用。主机原有路由和防火墙需允许对端 UDP。
2. 在 Linux 源码目录运行 `sh plugins/vpn_core/build.sh`，生成基础、helper 与 direct 三份适配对象。将整个插件目录复制到实际 `plugins_dir`，同时安装 `wan_core >=1.5.6 <2.0.0`。
3. 开启 `plugins_enabled=true` 和 `plugins_dataplane_enabled=true`。插件需要 Veer 的网络管理权限，不执行 shell 或用户提供的脚本。
4. 打开 VPN 页面，保存私钥，再保存并应用 profile。空插件和仅保存的草稿不更改网络。
5. 在 LAN 配置中选择此 WAN，或在出向 NAT 中设置出口接口和源 IPv4。出口边界不做 ARP，核心自动按 `prepared_l2` 用边界自己的 MAC 发送，出向 NAT 页面无需（也无法）另设重定向模式。不要填写内核 `vwg*` 接口作为核心 NAT 出口。

## 配置示例

```json
{
  "slot": 1,
  "addresses": ["10.77.0.1/32"],
  "listen_port": 51820,
  "mtu": 1420,
  "peers": [{
    "public_key": "替换为对端公钥",
    "endpoint": "192.0.2.2:51820",
    "allowed_ips": ["0.0.0.0/0"],
    "keepalive": 25
  }],
  "remote_routes": []
}
```

标识 `default`、slot `1` 对应：

| 用途 | 值 |
| --- | --- |
| WAN Core ID | `wg_default` |
| 出向 NAT 接口 | `veerwg1` |
| 出向 NAT 源地址 | `10.77.0.1` |
| 出向 NAT 重定向模式 | `prepared_l2`（LAN 选择此 WAN 时写入；手工出向 NAT 由核心自动选择） |
| pipeline veth | `veerwgp1` |
| 内核 WG 接口 | `vwgdefault` |

整个 LAN 选择这个 WAN；仅一个设备走 WG 时，为它的下游接口创建更具体的出向 NAT，父接口保持原出口。协议子集覆盖沿用 Veer 的现有编排，不在插件中另建一套设备选择规则。多个出口使用不同 profile 和 slot。走隧道的设备访问同一网桥或宿主其他网卡直连网段里的设备（例如另一个托管网络的虚拟机）时不进隧道，由宿主直接转发；出口不可用时这部分流量也照常放行，见 [Dataplane](../../README.zh-CN.md#dataplane)。

每个 profile 最多 8 个 peer，slot 为 1–8，不可重复；更换 slot 前先拆除。标识限 1–11 位小写字母、数字或下划线，以字母开头。至少提供一个 IPv4 隧道地址；它安装在 WAN local veth，WG 设备自身不重复配置该地址。MTU 默认 1420，范围 1280–9000，应按上游实际 MTU 调整。

endpoint 只接受数值 IP:port，IPv6 使用 `[2001:db8::2]:51820`。AllowedIPs 决定内核 WG 选择的 peer；每个 peer 最多 32 项，相同前缀不能重复分配。keepalive 默认 25 秒，0 关闭。`remote_routes` 可为宿主添加到远端内网的非默认路由，必须由 AllowedIPs 覆盖，且不能覆盖任何 peer endpoint；隧道地址的直连前缀同样不能覆盖 endpoint。下游选路由 Veer 出向 NAT 决定，无需在这里增加默认路由。

远端需把本端隧道源地址加入 AllowedIPs；提供互联网出口时，远端还需配置转发与 NAT。访问远端内网时，将目标 LAN 前缀加入 AllowedIPs。**当前 Veer IPv4 出向 NAT 会转换源地址**，支持下游发起连接及回包；远端主动访问下游需要另外配置端口转发。这不是保留原始 LAN 源地址的双向路由 mesh，也没有自动发现、打洞、中继或密钥分发。IPv6 地址和包可经过适配器，但下游 IPv6 路由仍需单独配置，不宣称支持 IPv6 出向 NAT。

DNS 沿用 LAN 配置。Veer 本机代发的 DNS 属于宿主流量，不会自动继承下游的 WAN 选择。被“设备分流”里的规则送到出口的设备，可以让 dns_core 0.7.0 改问该出口的 DNS 服务器：在它的设置里打开“跟随终端的 VPN 出口”（它的[设计](../dns_core/DESIGN.zh-CN.md)第 16 章）；服务器就是上面该出口健康检测的 `resolvers`。

## 密钥和生命周期

私钥保存到加密 Secret `private_<profile-key>`；`set_key` action 接受 `{"key":"default","value":"实际私钥"}`。PSK 使用同一 action 指定 `name`，再在 peer 中填 `preshared_key_secret`。密钥只通过 stdin 交给 `wg syncconf`，不出现在 argv、状态或日志；inspect 仅查询公钥、endpoint、握手和流量。配置成功不等于对端握手成功。

持久 lease、接口 alias、WAN driver 标记共同约束所有权；遇到外部接口或其他 driver 占用时拒绝接管。应用失败保留 journal 供重试或拆除，TC map 无有效出口时丢包。5 秒检查自有 WG 与 veth 的状态/ifindex，重建时清除旧映射；配置不变时不重复调用 `wg syncconf`。重启恢复上次应用的设置，不自动应用后续编辑的草稿。

拆除前先把引用此 WAN 的 LAN/出向 NAT 切到其他出口。teardown 删除自有 WG、TC 映射和 WAN 边界；不会自动改写其他插件的选择，也不会把使用此 WAN 的连接偷偷迁移到普通 WAN。Secret 和配置草稿保留，可再次应用。

旧 0.1.x 的 `bindings/masquerade/bypass_cidrs` 配置不自动转换。先使用旧 lease 拆除其专用路由/规则/nft 表，再按新 WAN 配置应用；旧资源只按完整所有权与匹配条件删除，不执行全局 flush。

## 验证

```sh
sh scripts/build-all-ebpf.sh
node --test plugins/vpn_core/test-*.test.js
sudo env "PATH=$PATH" sh scripts/verify-plugin-release.sh wireguard
```

Linux 测试在独立网络命名空间启动真实 Veer 和 WG peer，验证核心 NAT 与适配器的 TCP/UDP/ICMP 收发、下游接口覆盖、普通 WAN 不受影响、WG 重建及拆除后重新应用。显式启用时缺少权限、工具或内核能力直接失败。
