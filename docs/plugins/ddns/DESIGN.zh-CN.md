# DDNS 内置插件设计文档

[English](DESIGN.md) | 简体中文

- 插件 ID：`ddns`
- 类型：`control`（原生 Rust 共享库，`worker: "shared"`）
- 稳定性：`lab`

## 1. 目标与边界

`ddns` 监听本机网络接口地址变化（`net.addr` / `net.link`）与 `wan_core` 状态变化（`resource.changed`），在 IPv4/IPv6 公网地址变化或到达复检周期时自动更新远端 DNS 记录。

支持的更新服务商：

1. **Cloudflare**（API v4）：支持 API Token 与 Global Key，支持自动按域名后缀反查 Zone ID、`A`/`AAAA` 自动新建或原地更新、TTL（含 `1` 自动）与 `proxied` 开关。
2. **阿里云 DNS**（Alidns RPC `2015-01-09`）：纯 Rust 实现 RFC 3986 规范编码与 `HMAC-SHA1` + Base64 POP 签名，支持 `DescribeDomainRecords` / `UpdateDomainRecord` / `AddDomainRecord`。
3. **腾讯云 DNSPod**：同时支持腾讯云 API 3.0（`dnspod.tencentcloudapi.com`，`TC3-HMAC-SHA256` 签名）与经典 DNSPod Token（`dnsapi.cn`，`id,token`）。
4. **通用 Webhook**：支持 `GET`/`POST`/`PUT`/`PATCH`，模板变量 `{ip}`、`{ip_encoded}`、`{ipv4}`、`{ipv6}`、`{domain}`、`{zone}`、`{record}`、`{fqdn}`、`{type}`、`{ttl}`、`{token}`，支持自定义 Header、Basic Auth 与响应子串校验。

## 2. 凭据与只读安全

- 所有敏感凭据（API Token、AccessKey Secret、SecretKey、Login Token、含密钥的 Webhook URL / Auth Header / Basic 密码 / `{token}`）通过 `set_credentials` 动作写入宿主加密存储 `secret.set("cred_<key>", ...)`，绝不写入 `profiles`、`status`、KV 或日志。
- 错误信息与历史记录写入前均经过 `Credentials::redact()` 脱敏，将命中长度 ≥ 4 的密文替换为 `[redacted]`。
- 只读模式（`control.read_only.v1`）：
  - `status`、`interfaces` 与 `test_profile`（干跑只读检测）声明为 `runtime_query`，只读模式下照常可用且不产生任何宿主或远端 DNS 写操作。
  - `set_credentials`、`delete_profile`、`trigger_update` 声明为 `runtime_apply` 并在 handler 入口额外校验 `msg.request_read_only()`。

## 3. 事件驱动与调度

- 订阅 `net.addr`、`net.link` 与 `resource.changed`（`wan_core/status`），通过 500 ms 一次性定时器 `ddns_event`（`arm_once`）合并突发事件。
- 后台更新通过 `worker.dispatch("ddns_sync", "onSyncWork", ...)` 派发到独立实例执行，避免慢速远端 API 阻塞主实例；完成时写 `ddns_work_done` 定时器通知主实例落盘状态与历史，并配 30 秒 `ddns_watchdog` 兜底。
- 地址“已同步”只对当时的更新目标有效（服务商、记录、区域、TTL、线路、Webhook 请求）。任务改动后，即使地址没变也会重新询问服务商；目标的摘要与状态一起保存。
- 失败采用指数退避（15 秒起翻倍至最多 15 分钟），成功后恢复正常复检间隔（可设为 `0` 仅事件触发）。

## 4. 宿主 SDK 观察与边界说明

- 现有宿主 SDK 提供 `crypto.md5` / `crypto.randomBytes` / `crypto.sha256File`，未提供 `crypto.hmacSha1` / `crypto.hmacSha256`；插件内置零外部依赖纯 Rust `SHA-1`/`SHA-256`/`HMAC` 实现（含 RFC/NIST 标准向量单测），无需改动 `crates/`。
- `net.http.request` 禁止显式传入 `Host` 头（由宿主按 URL 自动发送）；腾讯云 TC3 签名规范头在签名计算时按 URL 主机名拼入 `host:<hostname>`，请求头 map 中不重复传递 `Host`。
