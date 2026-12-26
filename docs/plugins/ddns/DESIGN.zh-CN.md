# DDNS 内置插件设计文档

[English](DESIGN.md) | 简体中文

- 插件 ID：`ddns`
- 类型：`control`（原生 Rust 共享库，`worker: "shared"`）
- 稳定性：`lab`

## 1. 目标与边界

`ddns` 监听本机网络接口地址变化（`net.addr` / `net.link`）与 `wan_core` 状态变化（`resource.changed`），在 IPv4/IPv6 公网地址变化时自动更新远端 DNS 记录。没有事件的变化由定期复检发现。地址来自 WAN 的状态、某个接口，或通过 HTTP 询问的地址查询服务。

支持的更新服务商：

1. **Cloudflare**（API v4）：支持 API Token 与 Global Key，支持自动按域名后缀反查 Zone ID（最后再试记录的完整域名）、`A`/`AAAA` 自动新建或原地更新（用 `PATCH`，不改动记录的备注和标签）、TTL（含 `1` 自动）与 `proxied` 开关。
2. **阿里云 DNS**（Alidns RPC `2015-01-09`）：纯 Rust 实现 RFC 3986 规范编码与 `HMAC-SHA1` + Base64 POP 签名，支持 `DescribeDomainRecords` / `UpdateDomainRecord` / `AddDomainRecord`。列表包含所有名称中含有该主机记录的条目，每页 100 条；插件自行比对完整名称，超过 20 页即报错放弃，避免误建第二条记录。多条线路上都有记录时，更新默认线路的那条；有多条而没有默认线路的记录时报错；只有一条时，不论线路都更新它。记录的线路保持不变。
3. **腾讯云 DNSPod**：同时支持腾讯云 API 3.0（`dnspod.tencentcloudapi.com`，`TC3-HMAC-SHA256` 签名）与经典 DNSPod Token（`dnsapi.cn`，`id,token`）。任务只更新自己线路的记录；该名称只在其他线路上有记录时，新建一条。默认线路按线路 ID `0` 或名称 `默认`、`default` 识别，没有线路信息的记录也算默认线路；名称比较不区分大小写。
4. **华为云 DNS**（API v2，`SDK-HMAC-SHA256` 签名）：自动查询公网域名的 Zone，再新建或原地更新 `A`/`AAAA` 记录集（见第 5 节）。
5. **通用 Webhook**：支持 `GET`/`POST`/`PUT`/`PATCH`，模板变量 `{ip}`、`{ip_encoded}`、`{ipv4}`、`{ipv6}`、`{domain}`、`{zone}`、`{record}`、`{fqdn}`、`{type}`、`{ttl}`、`{token}`，支持自定义 Header、Basic Auth 与响应子串校验。

未填写主机记录时，三段及以上的域名视为记录的完整域名（`home.example.com` 即 `example.com` 中的 `home`）；常见两段后缀下的单个标签除外，例如 `example.com.cn` 或 `example.co.uk`，它们本身就是主域名。更长的名称由 Cloudflare 与华为云自动找到所属主域名；阿里云与 DNSPod 的主机记录含多段时必须单独填写。未填写 TTL 时，Cloudflare 为 `1`（自动），阿里云与 DNSPod 为 600（免费版不接受更小的值），其他为 300。

## 2. 凭据与只读安全

- 所有敏感凭据（API Token、AccessKey Secret、SecretKey、Secret Access Key、Login Token、含密钥的 Webhook URL / Auth Header / Basic 密码 / `{token}`）通过 `set_credentials` 动作写入宿主加密存储 `secret.set("cred_<key>", ...)`，任务的 key 使名称超过宿主允许的 64 个字符时以摘要代替，绝不写入 `profiles`、`status`、KV 或日志。
- 错误信息与历史记录写入前均经过 `Credentials::redact()` 脱敏，将命中长度 ≥ 4 的密文（原样或百分号编码）替换为 `[redacted]`。宿主错误中的 URL 只保留 `scheme://host`，因为其余部分可能含有密钥。Webhook URL 来自凭据时，错误信息只含响应的 HTTP 状态码，不含响应内容，因为错误页面通常会重复请求路径。之后才把信息截断到 300 字节。
- 只读模式（`control.read_only.v1`）：
  - `status`、`interfaces` 与 `test_profile`（干跑只读检测）声明为 `runtime_query`，只读模式下照常可用且不产生任何宿主或远端 DNS 写操作。
  - `set_credentials`、`delete_profile`、`trigger_update` 声明为 `runtime_apply` 并在 handler 入口额外校验 `msg.request_read_only()`。

## 3. 事件驱动与调度

- 订阅 `net.addr`、`net.link` 与 `resource.changed`（`wan_core/status`），通过 500 ms 一次性定时器 `ddns_event`（`arm_once`）合并突发事件。
- 后台更新通过 `worker.dispatch("ddns_sync", "onSyncWork", ...)` 派发到独立实例执行，避免慢速远端 API 阻塞主实例；地址查询服务的结果随任务一起传过去；完成时写 `ddns_work_done` 定时器通知主实例落盘状态与历史，并配 30 秒 `ddns_watchdog` 兜底，它只会结束自己对应的那次更新。同一个任务同时只做一次更新：后台更新期间的手动更新排在它之后，期间变化的地址也在它之后再检查一次。
- 一次处理里的所有请求合计最多 16 秒，算上排在它前面的处理最多 20 秒。处理超过 20 秒（算上等待为 22 秒）时，宿主会停掉该插件，连同在同一进程里的其他插件。
- 地址“已同步”只对当时的更新目标有效（服务商、域名、记录、区域、TTL、线路、Webhook 请求及其期望响应，以及凭据的保存时间）。任务改动或更换密钥后，即使地址没变也会重新询问服务商；目标的摘要与状态一起保存。
- 主实例在内存中记住每个任务在等什么：何时再检查地址、何时再询问服务商，以及地址查询服务的上次结果。只有目标不同、地址变化、重试到期或手动更新时才启动后台更新。复检时地址没变，则不启动后台更新，也不写入任何内容；上次检查的时间由 `status` 动作从内存中给出。这些时间使用单调时钟，因此调整系统时间没有影响。新实例会把每个任务检查一次。下一轮检查用间隔定时器，每轮都会重新设置或清除它：某一轮随插件进程一起丢失时，宿主会再次触发。
- 以下情况才询问地址查询服务：任务自己的复检到期、任务或凭据改动、手动更新，以及其接口或 WAN 发生事件。通过同一接口使用同一服务的任务共用一轮的结果。16 秒内排不上的查询在一秒后进行。
- 服务商失败时采用指数退避（15 秒起翻倍至最多 15 分钟），成功后恢复正常复检间隔（可设为 `0` 仅事件触发）。地址查询失败同样退避，间隔为 `0` 时也是如此，其他情况下等待不超过复检间隔：上级路由器恢复联网时，本机没有任何事件。它不算服务商失败，且只记录第一次。
- 某个任务的读取或写入失败不会影响其他任务；该任务按同样的退避重试。
- 所有任务共用一份历史，最多 50 条。若超出宿主对存储值或 `status` 结果的 64 KiB 限制，则舍去最旧的条目。

## 4. 宿主 SDK 观察与边界说明

- 现有宿主 SDK 提供 `crypto.md5` / `crypto.randomBytes` / `crypto.sha256File`，未提供 `crypto.hmacSha1` / `crypto.hmacSha256`；插件内置零外部依赖纯 Rust `SHA-1`/`SHA-256`/`HMAC` 实现（含 RFC/NIST 标准向量单测），无需改动 `crates/`。
- `net.http.request` 禁止显式传入 `Host` 头（由宿主按 URL 自动发送）；腾讯云 TC3 签名规范头在签名计算时按 URL 主机名拼入 `host:<hostname>`，请求头 map 中不重复传递 `Host`。

## 5. 华为云 DNS

- 接口地址：`https://dns.myhuaweicloud.com`。公网域名是全局资源；官方文档指定调用的区域是 `cn-north-4`（中国站）和 `ap-southeast-3`（国际站）。需要用区域地址时，把 `https://dns.ap-southeast-3.myhuaweicloud.com` 这样的地址填到任务的 API 地址里。
- 签名：用 Secret Access Key 对规范请求的哈希做一次 HMAC-SHA256；参与签名的路径总以斜杠结尾，实际请求的路径不必如此。与华为官方 SDK 一样只签 `X-Sdk-Date`，因此接口前面的代理可以改写 `Host`，也可以给路径加前缀。本机时钟偏差超过 15 分钟时网关返回 HTTP 401，错误信息会提示检查时钟。
- Zone：`GET /v2/zones?type=public&name=<最后两级域名>` 一次查出所有候选。名称过滤是部分匹配，所以插件自己比较完整名称，取包含记录完整名称的最长一个。任务里填了 Zone ID 就省去这次请求。
- 记录集：`GET /v2/zones/{zone_id}/recordsets?type=&name=` 同样由插件比较完整名称，每页 100 条。然后用 `POST` 新建，或用 `PUT` 修改值和 TTL，两者都返回 202。含多个值的记录集会改成只有当前地址。
- 同名同类型的记录集有多条（每条解析线路一条）时报错：v2 的列表不返回线路，随便选一条可能改错线路。
- 错误有两种格式：DNS 服务返回 `{code, message}`，网关返回 `{error_code, error_msg}`。应答里没有列表时按错误处理，不当作空列表，避免误建记录。
- 子用户需要 `dns:zone:list`、`dns:recordset:list`、`dns:recordset:create` 和 `dns:recordset:update` 权限。
- 已用华为 Go SDK 的签名向量和模拟接口测试，没有用真实账号测过。
