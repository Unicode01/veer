# UPnP IGD 内置插件设计文档

[English](DESIGN.md) | 简体中文

- 插件 ID：`upnp`
- 类型：`control`（原生 Rust 共享库，`worker: "dedicated"`）
- 稳定性：`lab`

## 1. 架构

`upnp` 使用 Rust SDK 的 `veer_plugin::service::ServiceThread`（配合 `mio::Poll` + `socket2`）在独立 worker 进程中运行 SSDP 与 UPnP IGD SOAP 服务，不阻塞宿主或其他插件控制面：

- **SSDP 监听**：绑定 `239.255.255.250:1900` 并在每个配置的 LAN 接口 IPv4 上加入组播组；应答 `M-SEARCH`（支持 `ssdp:all`、`upnp:rootdevice`、IGDv1/IGDv2 设备与 `WANIPConnection:1|2`），启动与周期发送 `ssdp:alive`，停用或重配时发送 `ssdp:byebye`。
- **HTTP/SOAP 监听**：只绑定在配置的 LAN 接口 IPv4 地址的指定端口（默认 `49152`），绝不监听通配地址 `0.0.0.0` 或 WAN 接口。提供 `/rootDesc.xml`、`/WANIPCn.xml`、`/WANCfg.xml` 与 `/ctl/IPConn`、`/ctl/WANCfg` SOAP 控制端点。
- **端口转发对接**：每条活跃映射通过宿主约定资源 `forward_rule_plans`（`plans.core.v1`）发布为 `upnp_<proto>_<ext_port>`，带 `apply = true` 立即下发到 Veer 核心转发引擎；租约过期、客户端 `DeletePortMapping`、UI 手动撤销或插件停用时立即删除对应 `forward_rule_plans` 记录。
- **租约自动回收**：主实例按最早到期的租约时间设置一次性 `upnp_expiry` 定时器（无临时租约时零轮询），到期后同时清理服务线程内存表、`mappings` 与 `forward_rule_plans`。

## 2. 安全边界与只读模式

- **安全模式（`secure_mode` 默认开启）**：只允许客户端为自身来源 IPv4 申请或删除映射，防止内网主机篡改其他设备的端口映射。
- **不映射到路由器自身**：无论是否开启安全模式，`NewInternalClient` 不能是路由器的 LAN 地址或回环地址（回环地址只在 LAN 子网本身就是回环网段时放行，仅测试环境如此），否则 WAN 端口会转到路由器自己的服务（面板、本机 API 等）。
- **不占用路由器自己的端口**：新映射的外部端口上若路由器本机有监听（TCP `LISTEN` 或已绑定的 UDP，地址为通配或 WAN 地址，读 `/proc/net/{tcp,udp}[6]`），返回 `718 ConflictInMappingEntry`，避免局域网主机把发往路由器面板、SSH 等的 WAN 连接劫持到自己机器上（与 miniupnpd 相同）。已有映射续租不受影响。
- **不接受网页的请求**：`Host` 是域名而不是地址，或者带有 `Origin` 的请求一律返回 `403`。否则局域网里的浏览器可能被任意网页引导，为它所在的设备打开端口。
- **单台设备的上限**：同一地址最多 8 个连接、最多占用 `max_mappings` 的一半（至少 8 条）；一个连接从建立起最多 15 秒。连续 10 次变更之后，映射的变更每 2 秒合并应用一次。
- **网段与端口白名单**：默认拒绝特权端口（白名单 `1024-65535`），客户端来源须落在 `allowed_client_cidrs`（留空则自动限制为绑定 LAN 接口所在子网）。
- **租约收敛**：默认不允许永久租约（`allow_permanent_lease=false` 时将 `NewLeaseDuration=0` 规范为 `default_lease_seconds`，并将超长租约截断为 `max_lease_seconds`）。
- **只读模式（含 SDK v32 `control.read_only_events.v1`）**：
  - 宿主只读模式自动拦截 `settings` 写操作及 `revoke_mapping` / `clear_mappings` 动作（返回 423），插件 handler 亦做防御性 `msg.request_read_only()` 校验；`status` / `interfaces` 保持可用。
  - 启动首轮 `onReconcile`（及 `status` 查询兜底）通过 `plugin.host()` 读取初始 `read_only` 与 `read_only_paused_until` 标志，并通过条件订阅 `readonly.changed`（`when.feature = "control.read_only_events.v1"`，兼容 v32 之前的宿主）实时接收 `veer readonly on/off` 以及 `veer readonly off --for` 暂停开始/到期通知。
  - `onReadOnlyChange` 通过轻量控制消息 `Control::SetHostReadOnly` **原地更新**运行中 `ServiceThread` 的 `host_read_only` 状态，无需重建 SSDP/HTTP 监听套接字；同时在 `pull_and_sync_from_service` 中防御性回滚只读切换瞬间可能竞态投递的 `mappings_changed` 唤醒，防止写入 `forward_rule_plans`。
  - 与 `settings.soap_read_only` 协同生效：`effective_read_only = host_read_only || settings.soap_read_only`；任一为真时拒绝所有局域网 SOAP `AddPortMapping` / `DeletePortMapping`（并区分返回 `"Router is in read-only mode"` 与 `"UPnP service is in read-only mode"`），而 SSDP 发现与 SOAP 只读查询（`GetExternalIPAddress`、`GetStatusInfo`、枚举映射）保持可用；`status` 资源与 WebUI 同步展示宿主只读与 SOAP 只读状态。

## 3. 宿主 SDK / 跨插件缺口记录

> 说明：原记录的「宿主只读状态通知到后台服务线程」缺口已由宿主 SDK v32（`control.read_only_events.v1`：`plugin.host().read_only` / `read_only_paused_until` 与 `readonly.changed` 系统事件）完全补齐并完成接入。

以下能力仍受限于现有防火墙插件跨插件接口，已在文档中列明且不改动 `crates/`：

1. **防火墙动态按端口临时放行**：`plugins/firewall` 的端口规则采用草稿→应用→确认/回滚模型，未暴露跨插件动态单端口临时放行 action（仅开放 IP 集合 `set_add`/`set_del`）。当前 `upnp` 通过只读检查 `firewall/snapshots/applied` 在 WAN 口存在默认拒绝策略时在状态中发出明确告警，提示管理员放行 UPnP 公网端口白名单段。
