# API 文档

[English](API.md) | 简体中文

这份文档面向需要把 Veer 接入其他系统的开发者，例如：

- 自定义运维平台
- CMDB / 资源编排系统
- 虚拟机开通脚本
- 工单系统、自动化脚本、内部控制台
- n8n / Dify / Flowise / 自建 Agent

Veer 当前不只是规则转发 API，还包含：

- 规则、站点、端口范围
- Egress NAT
- 托管网络
- 托管网络固定 DHCPv4 保留
- IPv6 Assignment
- Worker / Stats / Kernel Runtime 观测

## 基本信息

- Base URL: `http://<host>:<web_port>`
- 默认端口: `8080`
- API 前缀: `/api`
- 认证方式: `Authorization: Bearer <api_key>`（脚本与集成）；WebUI 用登录换来的会话 Cookie，见[网页登录与会话](#网页登录与会话)
- 一个密钥管全部：API Key 也覆盖插件管理和带密钥的备份，没有第二个这样的令牌
- 只读 Key: 给监控和脚本用的具名 Key，最多 64 个，可单独吊销；只能读取固定的一组接口，不能更改任何内容，见[只读 Key](#只读-key)
- 写操作默认使用 `application/json`
- 探活端点: `/healthz`、`/readyz` 不使用 `/api` 前缀
- Prometheus 端点: `/metrics` 不使用 `/api` 前缀，但仍需要 Bearer Token
- 性能剖析端点: `/debug/pprof/` 不使用 `/api` 前缀，但仍需要 Bearer Token
- 本机 API socket: 安装目录下的 `api.sock`，只服务本机 root，`veer` 命令用它，见[本机 API socket 与命令行](#本机-api-socket-与命令行)
- 只读模式: 开启后经网络的所有写操作返回 `423`，见[只读模式](#只读模式)
- 响应压缩: 客户端声明 `Accept-Encoding: gzip` 时，JSON、HTML、CSS、JavaScript 等文本响应以 gzip 返回（`Content-Encoding: gzip`）；约 1.4 KB 以下的响应和本机 API socket 不压缩

API Key 来自 `config.json`：

```json
{
  "web_port": 8080,
  "api_key": "replace-with-a-real-random-key"
}
```

注意：

- `api_key` 不能为空
- 程序会拒绝使用示例占位值 `change-me-to-a-secure-api-key` 和 `change-me-to-a-secure-token`
- `api_key` 不能包含空白或控制字符
- 以前版本的配置把它叫 `web_token` / `web_token_sha256`：照常读取（同一个密钥，客户端不用改），两个名字填了不同的密钥会被拒绝。留下的 `plugin_admin_token` / `plugin_admin_token_sha256` 不再起作用；`veer token hash`、`veer token reset` 和下次部署会把密钥写成现在的名字，并删掉它们
- 插件只在主机上安装。经 TCP 时，插件包的安装、应用、回滚、卸载，仓库、受信任发布者和代码 reload 一律返回 `403`，与配置无关，带 API Key 也一样；插件页面、资源、动作、启停、包历史和诊断照常可用。主机上的 root 通过本机 socket 使用 `veer plugin install` 等下列命令。旧版本的 `plugins_remote_install_enabled` 已退役：它不再开放任何东西，设置着时 `veer config check` 会给出警告。
- 部署脚本在新建远程监听、首次从回环监听改为远程监听，或在远程监听下显式轮换密钥时，要求 API Key 至少 24 个字符
- 升级已有远程部署时，较短的旧密钥会为兼容继续生效并产生安全告警，不会仅因升级被强制替换
- `config.json` 可以只保存密钥的 SHA-256：用 `api_key_sha256`（64 位十六进制）代替 `api_key`，二者只能用其一。客户端照样发送密钥本身，服务端对收到的密钥算 SHA-256 再比较；存的哈希值本身不能当密钥用。`deploy.sh` 新安装就这样写，已有安装保持原样
- `veer token hash` 把现有配置里的明文密钥换成 SHA-256（密钥不变）；`veer token reset` 生成新密钥、只保存它的 SHA-256 并只打印这一次。两者都在重启服务后生效，用 API Key 登录的网页会话需要重新登录

## 认证与错误约定

所有 `/api/*` 端点以及 `/metrics`、`/debug/pprof/` 都需要 Bearer Token 或有效的网页会话；`/api/auth/session`、`/api/auth/login`、`/api/auth/logout` 例外（见[网页登录与会话](#网页登录与会话)）。`/healthz` 和 `/readyz` 用于本机或负载均衡探活，不需要 Bearer Token。脚本和集成照旧只用 Bearer Token，不需要 Cookie，也不需要 CSRF 头。

认证失败按客户端限流：IPv4 按地址，IPv6 按 /64 前缀（一台主机通常拥有整个 /64），1 分钟窗口内允许 10 次失败，之后返回 `429 Too Many Requests`，并通过 `Retry-After` 告知剩余等待秒数。错误的 Bearer 密钥和失败的网页登录（系统账户或 API Key）计入同一组；网页登录在校验凭据之前就先占用一次额度、成功后清零，所以并发请求也只能校验 10 次；在校验前就被拒绝的登录（请求体错误、登录方式未启用、连接不安全、账户文件读不到）不占额度；没有凭据的请求和过期的会话 Cookie 不计入，以免页面开着过期后把自己的地址锁住。一次成功的认证会清除该客户端的失败记录。超过限制后，正确的 Bearer 密钥仍被接受，这样某个工具带错密钥时不会把同一地址后面的其他工具锁在外面；保护密钥的是它的长度，自己取的短密钥请换掉（`veer token reset`）。[只读 Key](#只读-key) 单独计数：错误的只读 Key 不占用这里的次数，有效的也不会清除任何记录。配置了 `web_trusted_proxies` 时，经可信代理的请求按代理报告的客户端地址计数。失败记录最多保存 4096 个客户端；记满时遗忘窗口开始最早的那个，不会因此拒绝新的客户端。日志里的 `client=` 始终是完整地址。

请求头示例：

```http
Authorization: Bearer your-token-here
Content-Type: application/json
```

插件运维操作（插件目录 reload，插件包 stage/apply/apply-batch/rollback/uninstall，插件启停，信任键、仓库和仓库策略，Secret 轮换，死信）和其他接口一样只需要 API Key 或会话。旧客户端仍发送 `X-Veer-Plugin-Admin` 也能用，这个头会被忽略。

```http
X-Veer-CSRF: <登录时下发的 csrf，用会话 Cookie 写入时需要>
```

常见状态码：

- `200 OK`: 成功
- `400 Bad Request`: 参数错误或请求体非法
- `401 Unauthorized`: Token 错误或缺失，或会话已失效（响应头 `X-Veer-Auth-Reason` 说明原因）
- `403 Forbidden`: 主机策略不允许该操作（例如经网络安装插件）；会话请求缺少或带错 `X-Veer-CSRF`、来源不符（`code` 为 `csrf` / `cross_origin`）；只读 Key 请求了不允许它访问的内容（`code` 为 `read_only_key`）
- `404 Not Found`: 资源不存在
- `405 Method Not Allowed`: 请求方法不支持
- `423 Locked`: 只读模式下的写操作（`code` 为 `read_only`），见[只读模式](#只读模式)
- `429 Too Many Requests`: 同一客户端的认证失败次数超过限制
- `500 Internal Server Error`: 服务端内部错误

大多数业务错误会返回 JSON，例如：

```json
{
  "error": "invalid id"
}
```

字段校验类错误通常返回：

```json
{
  "error": "create[1] out_source_ip: out_source_ip must be a valid IPv4 address",
  "issues": [
    {
      "scope": "create",
      "index": 1,
      "field": "out_source_ip",
      "message": "out_source_ip must be a valid IPv4 address"
    }
  ]
}
```

`issues` 中常见字段：

- `scope`: `create` / `update` / `toggle` / `delete` / `persist`
- `index`: 批量请求里的条目序号
- `id`: 相关对象 ID
- `field`: 出错字段
- `message`: 原始错误信息

文字长度有上限：`remark` 最多 500 个字符，规则、站点和端口范围的 `tag` 以及托管网络的 `name` 最多 100 个字符；超出时按上面的格式返回错误，不会截断。已经保存的更长内容照常生效，下次修改那一条时需要先缩短。

需要注意：

- `401` 和部分 `405` 仍可能是纯文本响应
- `Kernel Runtime` 的调试字段会随版本演进增加，外部解析时应按“已知字段尽量读取，未知字段忽略”处理

### 只读 Key

只读 Key 是另一种 Bearer Token，给只需要查看的一方使用：Prometheus、大屏、脚本。每个使用方可以有自己的 Key，吊销其中一个不影响其他 Key，也不影响 API Key。

```bash
veer token create prometheus      # 只在这一次打印 Key：veer_ro_...
veer token list
veer token revoke prometheus      # 按名称或 id
curl -H "Authorization: Bearer $VEER_READ_ONLY_KEY" http://127.0.0.1:8080/metrics
```

面板的“设置 → 常规与访问”和 [12.6](#126-只读-key) 的接口也能做同样的事。

它能读取的是一份固定清单；其他接口、其他方法以及同一路径的其他写法都返回 `403`，`"code": "read_only_key"`。以后版本新增的接口在加入清单之前也不能读取：

- `GET /metrics`、`GET /api/auth/session`
- `GET /api/workers`、`/api/rules`、`/api/rules/stats`、`/api/ranges`、`/api/ranges/stats`、`/api/sites`、`/api/sites/stats`、`/api/egress-nats`、`/api/egress-nats/stats`、`/api/stats/current-conns`
- `GET /api/managed-networks`、`/api/managed-networks/runtime-status`、`/api/managed-network-reservations`、`/api/ipv6-assignments`、`/api/devices`
- `GET /api/interfaces`、`/api/host-network`、`/api/egress-targets`、`/api/tags`、`/api/kernel/runtime`、`/api/kernel/memory`、`/api/dataplane/accounting`、`/api/dataplane/latency`
- `GET /api/settings/system`、`/api/settings/certificate`

不在清单里的包括：备份及其文件、`config.json`、插件的页面、记录、日志、文件和程序包、性能剖析，以及只读 Key 列表本身。`/api/workers` 中插件的错误文字（`last_error`）对这类 Key 留空，因为插件可能在里面写入任何内容。

能读到的内容仍然描述了整个网络：接口、地址、终端的 MAC 地址和名称、规则、主机名、Veer 和内核的版本、已安装的插件及其版本和指标、安装目录和证书路径。只把 Key 交给可以知道这些的人。

- **保存方式：** 只保存 Key 的 SHA-256，以及名称、id（该哈希的前 12 位十六进制）和时间，位于安装目录的 `auth/read-only-keys.json`（归 root 所有，`0600`）。最多 64 个 Key；名称为 1 到 64 个字符，不区分大小写时不能重复。
- **立即生效：** 新建的 Key 和吊销都在 1 秒内生效，不用重启；保持打开的连接也在每次请求时检查。
- **与 API Key 无关：** `veer token reset` 不影响只读 Key。备份（无论是否带密钥）都不包含它们，恢复既不会带回也不会删除任何一个：迁移到新主机后请重新创建。
- **不能用来登录：** `POST /api/auth/login` 对它返回 `403`，它也不会变成会话。
- **失败次数** 单独限制，每个客户端每分钟 10 次：不存在或已吊销的 Key 返回 `401` 和 `X-Veer-Auth-Reason: read_only_key_invalid`，之后返回 `429`。它们不与错误的 API Key 计在一起，这样仍在使用已吊销 Key 的监控系统不会把自己的地址锁在面板外。日志（`auth: unknown or revoked read-only key client=...`）也因此不匹配下面的 fail2ban 示例。
- **只读模式开启时，** 不能经网络创建或吊销 Key（`423`），主机上的 `veer token` 仍然可以。`X-Veer-Read-Only` 说明的是主机的模式，对这类 Key 和其他请求一样。
- **文件不可用时**（所有者或权限不对、是链接、内容无法识别），所有只读 Key 都停用，写入日志，并且文件不会被覆盖。请修复它，或删除后重新开始。
- 更早的版本不认识这类 Key：返回 `401`，并计为错误的 API Key。

## 网页登录与会话

WebUI 不保存 API Key：登录时把凭据交给服务端，换一个会话 Cookie。登录方式由 `config.json` 的 `web_auth_realms` 决定：

- `token`（API Key）：输入 API Key 登录，身份显示为 `token`。明文 HTTP 下照常可用，但日志和登录页会提示密钥以明文传输。
- `system`（系统账户）：输入宿主机账户和密码，身份显示为 `root@system`、`alice@system`。只接受 uid 0 账户（`web_root_login: false` 时不接受）和 `web_admin_groups`（默认 `sudo`、`wheel`）的成员。连接必须是 TLS（`web_tls`）、本机回环，或来自 `web_trusted_proxies` 且代理声明客户端使用 HTTPS；否则返回 `403`、`code: insecure_channel`。

老配置没有 `web_auth_realms` 时只启用 `token`，行为不变。

系统账户由守护进程直接读 `/etc/passwd`、`/etc/shadow`、`/etc/group` 校验（发布版是不链接 libpam 的静态二进制）：支持 yescrypt（`$y$`）、sha512-crypt（`$6$`）、sha256-crypt（`$5$`）、md5-crypt（`$1$`）和 bcrypt（`$2a$`、`$2b$`、`$2y$`）；锁定（`!`、`*`）、空密码、按 shadow 字段已过期的账户和密码一律拒绝。LDAP、SSSD 等 NSS 账户和 PAM 里配置的策略（faillock、二次验证、pam_access 等）都不生效。

### 会话

- Cookie `veer_session`：HttpOnly、SameSite=Strict、`Path=/`，TLS 下（含可信代理声明的 HTTPS）带 Secure；不设过期时间，关闭浏览器即丢弃。浏览器不按端口区分 Cookie：面板所用主机名下的其他服务（例如转发出去的端口、站点）也会收到它，并能在会话结束前用它读取数据。不信任的服务请换一个主机名。
- 内容是用 `auth/session.key`（安装目录下，0600，首次启动生成）签名的票据，所以重启和热重启后会话仍然有效。删除该文件并重启会让所有会话失效。
- 空闲 `web_session_idle_minutes`（默认 30）分钟没有用户操作、或登录满 `web_session_max_hours`（默认 12）小时，会话结束。带 `X-Veer-Background: 1` 的请求（WebUI 和插件页面的自动刷新）不算操作，不延长空闲时间；其他请求每分钟最多刷新一次 Cookie。
- 每个请求都重新检查：登出的会话被撤销（记录在数据库，重启后、以及之后调大 `web_session_max_hours` 时仍有效）；系统账户被锁定、过期、移出管理组或改了密码，API Key 会话在密钥轮换后，都立即失效；从 `web_auth_realms` 去掉某种登录方式，该方式的会话也失效。系统账户的会话同样只在安全连接上有效。

会话失效时，需要认证的接口返回 `401`，并在 `X-Veer-Auth-Reason` 说明原因：`session_idle`、`session_expired`、`session_revoked`、`session_credentials_changed`、`session_account_refused`、`session_realm_disabled`、`session_insecure_channel`、`session_invalid`。只读 Key 不存在或已吊销时，原因为 `read_only_key_invalid`。

### CSRF

带会话 Cookie 的 `POST`、`PUT`、`PATCH`、`DELETE` 请求必须带 `X-Veer-CSRF: <csrf_token>`（登录响应返回，用途与 PVE 的 `CSRFPreventionToken` 相同），否则返回 `403`、`code: csrf`。浏览器发了 `Origin` 时，它的主机和端口必须与请求的 `Host` 一致（经可信代理时与 `X-Forwarded-Host` 一致）；`Sec-Fetch-Site` 为 `cross-site` 或 `same-site` 的请求也被拒绝（`code: cross_origin`）。反向代理请保留 `Host` 或设置 `X-Forwarded-Host`。Bearer 请求不受这些限制。

### `GET /api/auth/session`

不需要凭据。返回当前身份（若有）、可用的登录方式和本次连接的情况：

```json
{
  "authenticated": true,
  "identity": { "realm": "system", "user": "root", "name": "root@system", "via": "session" },
  "csrf_token": "q0bY…",
  "session": { "issued_at": "2026-11-20T08:00:00Z", "expires_at": "2026-11-20T20:00:00Z", "idle_timeout_seconds": 1800 },
  "methods": {
    "realms": ["system", "token"],
    "system": { "enabled": true, "available": true, "default_user": "root" },
    "token": { "enabled": true, "available": true }
  },
  "transport": { "secure": true, "loopback": false }
}
```

- 请求自己在 `X-Veer-CSRF` 里带着这个令牌时才返回 `csrf_token`，只有 Cookie 换不到它。登录的一方保存登录响应里的令牌；WebUI 把它放在 `localStorage`，只属于这一个端口。
- 未登录时 `authenticated` 为 `false`，没有 `identity`、`csrf_token`、`session`；带着失效 Cookie 访问时 `refused` 给出上面的原因。
- `methods.system.available` 为 `false` 时 `reason` 是 `disabled`（未在 `web_auth_realms` 启用）、`insecure_channel`（需要 HTTPS 或本机访问）或 `accounts_unreadable`（读不到账户文件）。`default_user` 在禁止 root 登录时为空。
- 用 Bearer Token 调用时 `identity.via` 为 `bearer`，没有 `csrf_token`。用[只读 Key](#只读-key) 调用时 `identity.realm` 为 `read_only_key`，`read_only` 始终为 `true`。
- 已登录且处于[只读模式](#只读模式)时多一项 `"read_only": true`；未登录时不返回。
- 已登录且这个 veer 是[裁剪过的](EDITIONS.zh-CN.md)时，`missing_parts` 列出缺少的 `userspace-forward`、`sites`、`managed-networks`、`ipv6-assignments`（后两项在没有托管网络时一起出现），面板据此隐藏对应的页面；什么都不缺时没有这一项。

### `POST /api/auth/login`

请求体必须是 `application/json`；浏览器带 `Origin` 时须与本面板同源。

```json
{ "realm": "system", "username": "root", "password": "…" }
```

```json
{ "realm": "token", "token": "<api_key>" }
```

成功返回 `200`、设置 `veer_session`，响应体同 `GET /api/auth/session`，并且总带 `csrf_token`。失败：

| 状态 | `code` | 含义 |
| --- | --- | --- |
| `400` | `bad_request` | 请求体不合法或 `realm` 未知 |
| `401` | `invalid_credentials` | 用户名、密码或令牌不对。账户不存在、不是管理员、被锁定、已过期都返回同样的结果，原因只写进日志 |
| `403` | `realm_disabled` | 该登录方式没有在 `web_auth_realms` 启用 |
| `403` | `read_only_key` | [只读 Key](#只读-key) 不能登录面板，不计入失败次数 |
| `403` | `insecure_channel` | 系统账户登录需要 TLS、本机回环或可信代理的 HTTPS |
| `403` | `cross_origin` | `Origin` 与面板不一致 |
| `415` | `bad_request` | 不是 JSON 请求体 |
| `429` | — | 失败次数超过限制，见 `Retry-After` |
| `503` | `unavailable` | 读不到账户文件，或同时校验的系统账户登录过多 |

### `POST /api/auth/logout`

带会话 Cookie 和 `X-Veer-CSRF`。撤销当前会话并清除 Cookie，返回 `{"ok": true}`。没有有效会话时只清除 Cookie。来自其他来源的请求得到 `403`、`code: cross_origin`，Cookie 不受影响。

### 日志

登录结果写入服务日志，不含密码和令牌，用户名中空格、引号等字符替换为 `?`：

```text
auth: login accepted client=203.0.113.9 realm=system user=root session=Zk3x9Q2a
auth: login failed client=203.0.113.9 realm=system user=root reason=bad_password
auth: login refused client=203.0.113.9 realm=system user=root reason=insecure_channel (plain HTTP from a remote client)
auth: bearer token rejected client=203.0.113.9
auth: logout client=203.0.113.9 realm=system user=root session=Zk3x9Q2a
```

fail2ban 过滤规则示例（`client=` 写在用户名之前，用户名无法伪造它）：

```ini
[Definition]
failregex = auth: (?:login failed|bearer token rejected) client=<HOST>\b
```

经 `web_trusted_proxies` 中的代理访问时，`client=` 是代理报告的客户端地址；fail2ban 需要在代理所在主机上封禁。

## 只读模式

只读模式让面板和经网络的 API 只能读、不能改。在主机上用 root 开关：

```bash
veer readonly on              # 开启
veer readonly off --for 30m   # 临时放开 30 分钟，到时自动恢复只读（s/m/h/d，最长 7d）
veer readonly off             # 关闭
veer readonly                 # 查看状态
```

- 默认关闭，关闭时面板和 API 与以前完全一样。状态保存在安装目录的 `read-only.json`（root 所有，0600），daemon 每秒至多读一次，改动 1 秒内生效，不用重启，重启和升级后保持。文件存在但无法使用（格式错误、不是 root 所有、其他用户可写）时按开启处理并写日志。
- 开启后，已登录的请求中 `GET`/`HEAD`/`OPTIONS` 照常；其余方法返回 `423`：`{"error":"Veer is in read-only mode: ...","code":"read_only"}`。例外：`POST /api/auth/login`、`POST /api/auth/logout`、`POST /api/rules/validate`（只校验不写入）、`POST /api/settings/backup/export` 和 `POST`/`DELETE /api/diagnostics/drops`（只计数，不改任何东西）。未登录的请求照旧返回 `401`，不透露是否只读。
- 已登录请求的 `/api/*` 响应都带 `X-Veer-Read-Only: 1` 或 `0`，`GET /api/auth/session` 带 `read_only`。面板据此在左下角显示“只读”标记，写操作的报错来自服务端。
- 插件动作（`POST /api/plugins/<id>/actions/<action>`）：`runtime_query` 照常执行；manifest 里声明 `"read_only": "plugin"` 的 `runtime_apply` 动作照常转给插件，由插件根据 `ctx.request.read_only` 自己决定；其余动作返回 `423`。插件资源的增删改是宿主写操作，返回 `423`。插件页面通过 `VeerPluginHost.readOnly` 得知状态，见 [PLUGIN.md](PLUGIN.zh-CN.md#只读模式)。
- 不受影响：本机 API socket 上的 `veer` 命令，daemon 和插件自己的运行（重连、续租、定时任务等）。
- 它防的是面板会话或 API 令牌被盗用、误操作，以及“需要修改时才放开”的运维习惯；拿到主机 root 的人可以随时关掉它。

## 本机 API socket 与命令行

daemon 在安装目录下监听 `api.sock`（Unix socket，0600），提供与 TCP 相同的全部路由，只接受 root（或 daemon 自身用户）的连接（`SO_PEERCRED`），身份为 `local` 下的该用户。它不受只读模式限制，也是安装插件的唯一途径：经 TCP 时插件包、仓库、受信任发布者和 `/api/plugins/reload` 的路由一律返回 `403`。写操作在日志里记为 `local api: <方法> <路径> by root pid <pid>`。[裁剪掉网络 API](EDITIONS.zh-CN.md#没有网络-api) 的 veer 只在这里提供 API。

`veer` 命令通过它调用 API（需要 root；`--install-dir`、`--socket` 可指定位置，`--json` 输出原始 JSON）：

```bash
veer rule list                                   # 也有 site、range、egress-nat、network、reservation、ipv6
veer rule add --set in_ip=0.0.0.0 --set in_port=8080 --set out_ip=192.0.2.10 --set out_port=80
veer rule update 3 --set remark=web              # 只改给出的字段
veer rule disable 3                              # enable、toggle、delete、show 同理
veer site add --file site.json                   # 或 --data '{...}'，- 读标准输入
veer network repair                              # network status / reload / persist-bridge ID
veer plugin list                                 # show、enable、disable、logs
veer plugin action dns_core lookup --data '{"name":"example.org"}'
veer plugin records wan_core profiles            # record-set、record-delete
veer plugin install vpn_core-0.24.0.veerpkg      # 列出插件包信息后询问；--yes 不再询问
veer plugin updates                              # update ID、history ID、rollback ID HISTORY_ID、uninstall ID
veer plugin repos add official --metadata-url https://example.org/metadata/ --targets-url https://example.org/targets/ --root root.json
veer show workers                                # interfaces、runtime、kernel-memory、egress-targets、devices、latency、stats rules ...
veer flows evict --client-ip 192.168.1.0/24
veer drops --seconds 30                          # 内核丢掉了哪些包、为什么；脚本用 --json
veer api POST /api/rules/toggle?id=3             # 任意路由
```

`--set 字段=值` 对文本字段按原样取值，其他字段按 JSON 解析（`true`、`false`、数字）；`veer <命令> help` 列出每类对象的字段和一个例子，任何命令后面加 `--help` 都只显示用法。对象新增后就是启用的，所以 `add` 拒绝 `enabled=false`（IPv6 分配可以直接按停用新增）；`update ID --set enabled=false` 与 `disable ID` 效果相同。错误信息和状态码来自服务端，与 API 一致。命令失败时退出码不为 0；`veer rule validate` 校验不通过、`veer drops --json` 观察失败时也一样，它们会先输出结果再报错。

插件只能在这里安装、升级、回滚和卸载。`veer plugin install` 先暂存插件包，列出签名、权限（新增的会标出）和依赖，回答 `y`（或带 `--yes`）后应用；`--remember-publisher` 让首次见到的发布者在以后的升级中受信任。`veer plugin reload [ID...]` 应用插件源目录里的改动。受信任发布者和仓库策略没有专门命令：`veer api GET /api/plugin-trust`、`veer api PUT /api/plugin-repository-policies --data '{...}'`。

## 接口总览

### 登录与会话

- `GET /api/auth/session`（无需凭据）
- `POST /api/auth/login`（无需凭据）
- `POST /api/auth/logout`（会话 + `X-Veer-CSRF`）

### 健康检查

- `GET /healthz`
- `GET /readyz`
- `GET /metrics`（需要 Bearer Token）
- `GET /debug/pprof/`（需要 Bearer Token）

### 设置

- `GET /api/settings/system`
- `GET /api/settings/config`
- `POST /api/settings/config/check`
- `PUT /api/settings/config`
- `POST /api/settings/restart`
- `GET /api/settings/certificate`
- `GET /api/settings/certificate/download`
- `POST /api/settings/certificate/check`
- `POST /api/settings/certificate/upload`
- `POST /api/settings/certificate/self-signed`
- `GET /api/settings/backup`
- `POST /api/settings/backup/export`
- `GET /api/settings/backup/download/{id}`
- `POST /api/settings/backup/upload?name=`
- `DELETE /api/settings/backup/upload`
- `POST /api/settings/backup/restore`
- `DELETE /api/settings/backup/restore`
- `POST /api/settings/backup/saved/{name}/download`
- `POST /api/settings/backup/saved/{name}/open`
- `DELETE /api/settings/backup/saved/{name}`
- `GET /api/settings/read-only-keys`
- `POST /api/settings/read-only-keys`
- `DELETE /api/settings/read-only-keys/{id}`

### 基础发现

- `GET /api/interfaces`
- `GET /api/host-network`
- `GET /api/tags`
- `GET /api/plugins`
- `GET /api/plugin-sdk-contract`
- `POST /api/plugins/reload`
- `GET /api/plugins/<id>/logs`
- `GET /api/plugins/<id>/state`
- `POST|PUT /api/plugins/<id>/state`
- `GET|HEAD /api/plugins/<id>/assets/<path>`
- `GET /api/plugins/<id>/resources/<resource>`
- `GET /api/plugins/<id>/resources/<resource>/<key>`
- `POST /api/plugins/<id>/resources/<resource>`
- `PUT /api/plugins/<id>/resources/<resource>/<key>`
- `DELETE /api/plugins/<id>/resources/<resource>/<key>`
- `POST /api/plugins/<id>/actions/<action>`
- `GET /api/plugins/<id>/files[/<area>]`
- `GET|HEAD|PUT|DELETE /api/plugins/<id>/files/<area>/<name>`
- `GET /api/plugin-admin/status`（只有策略）
- `POST /api/plugin-packages/stage`
- `POST /api/plugin-packages/apply`
- `POST /api/plugin-packages/apply-batch`
- `GET /api/plugin-packages/history`
- `GET /api/plugin-packages/provenance`
- `GET /api/plugin-packages/probations`
- `GET /api/plugin-packages/probation-groups`
- `POST /api/plugin-packages/rollback`
- `POST /api/plugin-packages/uninstall`
- `GET /api/plugin-trust`
- `POST|DELETE /api/plugin-trust`
- `GET /api/plugin-secrets`
- `POST /api/plugin-secrets`
- `GET /api/plugin-repositories`
- `POST|DELETE /api/plugin-repositories`
- `GET /api/plugin-repositories/catalog`
- `POST /api/plugin-repositories/refresh`
- `POST /api/plugin-repositories/stage`
- `POST /api/plugin-repositories/plan`
- `GET /api/plugin-repository-policies`
- `PUT|DELETE /api/plugin-repository-policies`
- `GET /api/plugin-repositories/updates`
- `GET /api/plugin-audit`
- `GET /api/plugin-event-dead-letters`
- `POST /api/plugin-event-dead-letters/retry`
- `POST /api/plugin-event-dead-letters/discard`

[裁剪掉插件宿主](EDITIONS.zh-CN.md)的 veer 不能安装插件：在本机 socket 上 `/api/plugins/reload`、`/api/plugin-packages/…`、`/api/plugin-trust` 和 `/api/plugin-repositories…` 返回 `501`（经 TCP 与所有构建一样返回 `403`），只有 `history`、`provenance`、`probations`、`probation-groups` 四个查询照常返回空列表。`GET /api/plugins` 的 `runtime.manifest_discovery=false` 表示这种构建。

[裁剪掉站点](EDITIONS.zh-CN.md)的 veer 对所有 `/api/sites…` 请求返回 `501`，正文是 `{"error":"this build of veer has no sites: …"}`；凭据不对仍然是 `401`。[裁剪掉托管网络](EDITIONS.zh-CN.md#没有托管网络)的 veer 对 `/api/managed-networks…`、`/api/managed-network-reservations…`、`/api/managed-network-reservation-candidates` 和 `/api/ipv6-assignments` 也是这样。

### 规则

- `GET /api/rules`
- `POST /api/rules`
- `PUT /api/rules`
- `DELETE /api/rules?id=<rule_id>`
- `POST /api/rules/toggle?id=<rule_id>`
- `POST /api/rules/enabled?id=<rule_id>&enabled=<true|false>`
- `POST /api/rules/validate`
- `POST /api/rules/batch`

### 站点

- `GET /api/sites`
- `POST /api/sites`
- `PUT /api/sites`
- `DELETE /api/sites?id=<site_id>`
- `POST /api/sites/toggle?id=<site_id>`
- `POST /api/sites/enabled?id=<site_id>&enabled=<true|false>`

### 端口范围

- `GET /api/ranges`
- `POST /api/ranges`
- `PUT /api/ranges`
- `DELETE /api/ranges?id=<range_id>`
- `POST /api/ranges/toggle?id=<range_id>`

### Egress NAT

- `GET /api/egress-nats`
- `POST /api/egress-nats`
- `PUT /api/egress-nats`
- `DELETE /api/egress-nats?id=<egress_nat_id>`
- `POST /api/egress-nats/toggle?id=<egress_nat_id>`

### 托管网络

- `GET /api/managed-networks`
- `POST /api/managed-networks`
- `PUT /api/managed-networks`
- `DELETE /api/managed-networks?id=<managed_network_id>`
- `POST /api/managed-networks/toggle?id=<managed_network_id>`
- `POST /api/managed-networks/persist-bridge?id=<managed_network_id>`
- `POST /api/managed-networks/reload-runtime`
- `POST /api/managed-networks/repair`
- `GET /api/managed-networks/runtime-status`

### 托管网络固定保留

- `GET /api/managed-network-reservations`
- `POST /api/managed-network-reservations`
- `PUT /api/managed-network-reservations`
- `DELETE /api/managed-network-reservations?id=<reservation_id>`
- `GET /api/managed-network-reservation-candidates`

### IPv6 Assignment

- `GET /api/ipv6-assignments`
- `POST /api/ipv6-assignments`
- `PUT /api/ipv6-assignments`
- `DELETE /api/ipv6-assignments?id=<assignment_id>`

### Worker 与运行时

- `GET /api/workers`
- `GET /api/kernel/runtime`
- `POST /api/kernel/runtime/dismiss-note`
- `GET /api/kernel/memory`
- `GET /api/diagnostics/drops`
- `POST /api/diagnostics/drops`
- `DELETE /api/diagnostics/drops`

### 数据面策略

- `GET /api/egress-targets`：插件声明的出口目标（`egress_target_plans`）及其状态（`running`、`down`、`pending`）、出口、SNAT 地址和流量统计。
- `GET /api/dataplane/accounting?groups=1,2`：策略记账分组的 forward/reply 包数和字节数；省略 `groups` 返回所有非零分组。
- `GET /api/dataplane/latency`：最近一到两分钟出站连接的 TCP 握手时延，按出口分开（配置 `tcp_latency`，见[手册](README.zh-CN.md)“连接建立要多久”）：`{"enabled": true, "window_seconds": 97, "interfaces": [{"interface": "ppp0", "samples": 412, "late": 3, "median_us": 23400, "p90_us": 81000}]}`。`samples` 是一秒内建立的连接数，`late` 是用时更久的连接数；`median_us` 和 `p90_us` 是 `samples` 里一半和九成连接不超过的时间，单位微秒，`samples` 为 0 时没有这两项。没有连接的出口不列出。没有打开这项配置时 `enabled` 为 `false`，列表为空。
- `POST /api/dataplane/flows/evict`：按 `client_ip`、`client_mac`、`rule_id`、`egress_id`、`in_interface`、`in_ifindex`（一个索引或列表）驱逐活跃 flow，返回 `{"flows": n}`。

详见 `docs/PLUGIN.md` 的“策略记录 ABI v1”和“活跃 flow 驱逐”。

### 终端表

- `GET /api/devices`：路由器知道的 LAN 终端（按 MAC），合并终端表、邻居表、DHCPv4 租约和保留地址，带计数、限速和断流状态。
- `PUT /api/devices/{device}/policy`：设置一个终端的限速和断流。
- `DELETE /api/devices/{device}/policy`：清掉一个终端的限速和断流。
- `PUT /api/devices/{mac}/name`：给一台终端命名，或收回名称。
- `DELETE /api/devices/{mac}`：删除一台离线终端的记录（没有限速、断流和固定 IP 的）。
- `POST /api/devices/cleanup`：删除所有这样的离线终端的记录，可按离线天数筛选。
- `GET`、`PUT /api/devices/settings`：离线终端自动清理的天数（默认 30，0 为关闭）。

限速和断流需要配置 `device_table: true`，删除记录和清理不需要，见第 11 节和 [DEVICES.md](DEVICES.zh-CN.md)。

### 统计

- `GET /api/rules/stats`
- `GET /api/ranges/stats`
- `GET /api/egress-nats/stats`
- `GET /api/sites/stats`
- `GET /api/stats/current-conns`

## 常用对象

### InterfaceInfo

`GET /api/interfaces` 返回简化接口清单：

```json
[
  {
    "name": "eth0",
    "addrs": ["203.0.113.10", "2001:db8::10"],
    "kind": "device"
  },
  {
    "name": "tap100i0",
    "addrs": [],
    "parent": "vmbr0",
    "kind": "tap"
  }
]
```

### HostNetworkResponse

`GET /api/host-network` 返回更完整的宿主机接口视图：

响应还包含只读 `host` 对象：`name`（主机名）、`os`、`arch`，Linux 上另有 `kernel_release` 与 `uptime_seconds`（系统启动至今的秒数）。无法读取的字段省略；接口列表的筛选规则不变。

```json
{
  "interfaces": [
    {
      "name": "vmbr0",
      "kind": "bridge",
      "default_ipv4_route": true,
      "default_ipv6_route": true,
      "addresses": [
        {
          "family": "ipv4",
          "ip": "192.168.4.1",
          "cidr": "192.168.4.1/24",
          "prefix_len": 24
        },
        {
          "family": "ipv6",
          "ip": "2402:db8:1::1",
          "cidr": "2402:db8:1::/64",
          "prefix_len": 64
        }
      ]
    }
  ]
}
```

- `default_ipv4_route`: 该接口当前是否承载主路由表里的 IPv4 默认路由
- `default_ipv6_route`: 该接口当前是否承载主路由表里的 IPv6 默认路由

### PluginCatalog

`GET /api/plugins` 返回运行时插件目录扫描结果和内置 `veer_core` 描述：

```json
{
  "external_plugins_enabled": false,
  "directory": "plugins",
  "runtime": {
    "builtin_pipeline_id": "veer",
    "runtime_version": "1.0.0",
    "tc_pipeline_abi": 2,
    "core_priority": 1000,
    "available_features": ["control.native.v1", "dataplane.tc_pipeline.v2"],
    "feature_status": {
      "dataplane.tc_pipeline.v2": {"available": true}
    },
    "manifest_discovery": true,
    "object_validation": true,
    "protected_assets": true,
    "minimum_sandbox_level": "full",
    "require_signed_packages": true,
    "stability_levels": ["lab", "preview", "stable", "deprecated"],
    "external_dataplane_attach": false,
    "supported_engines": ["tc", "xdp", "control"],
    "supported_hook_modes": ["observe", "rewrite", "redirect", "drop", "control"],
    "tc_pipeline": {
      "program_array_entries": 111,
      "stage_hook_limit": 8,
      "direction_hook_limit": 14,
      "stage_hook_capacity": 32,
      "hook_limit_scope": "interface",
      "directions": ["forward", "reply"],
      "phases": ["around_core", "after_apply"],
      "hook_stages": ["forward", "reply", "pre_forward", "post_lookup", "post_apply", "pre_reply", "post_reply", "post_reply_apply"],
      "attaches": ["ingress", "egress", "both"]
    }
  },
  "hot_reload": {
    "enabled": true,
    "check_interval_ms": 2000,
    "update_available": true,
    "last_check_result": "update_available",
    "applied_fingerprint_short_hash": "16f6d9c9ac2a",
    "detected_fingerprint_short_hash": "b5be6406e572"
  },
  "plugins": [
    {
      "api_version": "v1",
      "id": "veer_core",
      "name": "Veer Core",
      "version": "builtin",
      "kind": "pipeline",
      "stability": "stable",
      "builtin": true,
      "status": "builtin",
      "runtime": {
        "mode": "builtin",
        "attachable": true,
        "attached": true
      },
      "capabilities": ["egress_nat", "kernel_tc", "kernel_xdp"],
      "objects": [
        {"id": "veer-tc", "path": "builtin:veer-tc"},
        {"id": "veer-xdp", "path": "builtin:veer-xdp"}
      ]
    }
  ]
}
```

字段说明：

- `enabled`: 插件级开关状态。内置 `veer_core` 固定为 `true`；只有全局 `plugins_enabled=true` 后才会发现外部插件，已发现外部插件的插件级状态默认 `true`
- `status`: `builtin` / `active` / `disabled` / `error`
- `stability`: 插件稳定性等级；`lab` 只适合实验/示例，`preview` 适合受控环境试用，`stable` 表示预期生产可用，`deprecated` 表示不建议新部署。未声明时默认为 `lab`
- `runtime`: 插件运行时状态；内置 `veer_core` 为 `mode=builtin` 且已挂载。全局默认 `plugins_enabled=false`，此时不会扫描外部插件，也不会暴露 resource/action/UI/assets/hook/object surface，也不启动插件 worker 或保留 timer。手动启用外部插件但保持 `plugins_dataplane_enabled=false` 时，外部插件为 `mode=registered`；再启用插件数据面且存在可链入的 TC `stage=forward/reply` hook 后，会变为 `mode=dataplane` 并返回 `attachments`
- `runtime.isolation`: 运行外部插件实例的 worker 进程；包含 `enabled`、`platform`、`process_count`、`pids`、`restart_count`、`rss_bytes`，以及可选的 `restart_backoff_until`、`last_error`。共享 worker 的内存计入其中每个插件。该对象只描述控制面，不表示 TC/XDP 数据面进入用户态
- `runtime.core_priority`: 内置 `Veer Core` 的排序锚点，当前固定为 `1000`
- `runtime.features`: 当前二进制实现的插件 API feature 集合；不代表当前宿主一定具备对应内核能力
- `runtime.available_features` / `runtime.feature_status`: 当前宿主实际可用 feature 及逐项状态。TC/eBPF 由 verifier、map type、clsact/netlink 探测决定，raw L2 会验证 AF_PACKET 权限；不可用项通过 `feature_status.<name>.reason` 返回原因
- `runtime.minimum_sandbox_level`: 控制插件执行前要求的最低 Host 隔离等级；默认 `full`
- `runtime.require_signed_packages`: 包管理器是否拒绝所有未签名候选；默认 `true`
- `runtime.stability_levels`: 当前服务接受的插件稳定性枚举
- `runtime.external_dataplane_attach`: 是否允许外部数据面插件。默认 `false`；为 `true` 时支持 TC `direction=forward/reply` Hook、显式接口 XDP ingress Hook 和宿主编排的原生 Netfilter Hook。没有实际 TC/XDP Hook 时，接口热路径保持原有实现；没有 Netfilter Hook 时不会创建对应 object/link
- `runtime.tc_pipeline`: 当前 TC ABI 的机器可读契约。ABI v2 使用 111-entry prog-array。`stage_hook_limit`/`direction_hook_limit` 是一个包在单个接口和挂载方向上的上限（每个 concrete stage 8 个、每个方向合计 14 个），`stage_hook_capacity` 是每个 stage 的整机容量（32），`hook_limit_scope` 为 `interface`
- `runtime.xdp_pipeline`: XDP 前置链契约。使用 24-entry prog-array，`hook_limit` 是单个接口上的上限（14），`hook_capacity` 是整机容量（32），仅支持显式接口上的 ingress `pre_forward`/pre-core `forward`
- `actions[].request_schema_version/request_schema/request_schema_digest`：Action 请求的 Draft 2020-12 JSON Schema 契约；HTTP 和插件间调用会在执行 handler 前校验。未声明 Schema 时版本默认为 `1`
- `actions[].response_schema_version/response_schema/response_schema_digest`：`runtime_query` 返回值契约；结果离开插件实例时校验。同一版本下 Schema 摘要变化会在包 stage 时被拒绝
- `services[]`：插件在 manifest `control.register.services` 中注册的 typed service；包含独立 SemVer、调用方实际获权后可见的 `actions/resources` 端点及对应完整契约。`plugins.services.list/resolve/call` 不绕过 `action_access/resource_access`，多个提供方匹配时必须显式选择
- `event_subscriptions[].schema_version/schema/schema_digest`：事件 payload 契约。发布版本不匹配或 payload 不符合 Schema 时不会入队，并计入 `runtime.event_bus.rejected`
- `objects`: 插件在 manifest `control.register.ebpf_objects`（`ebpf.loadObject()`）中注册的 eBPF 对象或内置对象；外部对象路径必须留在插件目录内，单个对象最大 16 MiB。`stable` / `preview` 外部对象的 fallback 和每个 `variants[]` artifact 都必须分别注册正确 `sha256`。服务会逐项检查路径、大小、hash、ELF、program section/type 和 state map，不会只检查当前宿主架构；`lab` 可省略 hash，但仍会计算并校验内容
- `objects[].state_maps`: 私有 map 热升级契约。`preserve` 要求同名、同 `schema_version` 且内核 map spec 兼容并复用原 FD；`reset` 明确确认丢弃旧状态；`migrate` 必须用 `migrate_from` 指向同 object 中较低版本的 `preserve` map。迁移版本必须同时保留旧/新 map，并由新数据面读旧兜底和双写；控制脚本通过 `onEBPFStateMigrate(ctx)` 分批执行 `ebpf.mapScan/mapTransaction`，返回 `{done,cursor,processed}`。任一批次或 reconcile 提交失败会保留 pending 并触发候选更新回滚。对应 feature 为 `ebpf.map_state.v1` 和 `ebpf.map_migration.v1`
- `control.library.<triple>.sha256`: 原生插件库完整性声明，声明时必须匹配该目标的库文件；省略时服务在建立已应用快照时计算摘要并在加载前复核。`control.resolved_sha256` 汇总 manifest 与各库摘要，供审计
- `ui.sha256`: manifest `control.register.ui`（`ui.register()`）注册的 UI 入口完整性值。`stable` / `preview` 插件注册 `ui.entry` 时必须提供该字段且匹配入口文件内容；`lab` 可省略，但服务仍会计算并返回 `ui.resolved_sha256` 供审计
- `asset_base_path`: 插件注册 `ui.static_dir` 后生成的静态资源路径，需要 Bearer Token
- `ui.page` / `ui.page_title`: 可选的 Web UI 顶部分页 ID 和标题，由 `ui.register({page, page_title})` 注册；前端会自动创建插件页并内嵌加载 `ui.entry`
- `hooks`: manifest `control.register.hooks`/`pipeline_attach`（`hooks.attach()`/`pipeline.attach()`）注册的 dataplane hook。开启外部数据面后，`engine=tc` 的 `stage=forward/reply` 逻辑 Hook，或显式 concrete stage Hook，会被加载到 `tc_prog_chain_v4`。`priority < runtime.core_priority` 进入 core 前链，`priority > runtime.core_priority` 进入 core 后链，等于 core priority 会被拒绝；`pipeline.attach({phase:"after_apply"})` 映射到 `post_apply/post_reply_apply`。插件程序执行后必须 tail-call 到对应 stage 的内置 continue slot，除非它明确返回最终 TC action。`engine=xdp` 只接受显式接口上的 ingress `pre_forward`/pre-core Hook，每个接口最多 14 个、整机最多 32 个，使用独立双 bank Dispatcher 和共享 `xdp_prog_chain`；插件调用 XDP continue slot 后进入下一 Hook，链尾 `XDP_PASS` 继续进入 TC。目标接口已有 XDP 程序时拒绝挂载，不会替换第三方或现有 Veer XDP Core。`engine=netfilter` 使用 `family/hook/phase/namespace` 声明原生 Netfilter placement，宿主自动持有 `bpf_link`；`family=inet` 展开成 IPv4/IPv6 两条 link，接口范围由插件程序和私有 ifindex map 判断，不接受 `interfaces` 或 TC `stage/attach`
- `hooks[].interfaces`: 可选的真实 Linux 接口名列表。留空或省略时，插件只随已有 forward/egress 规则触发的 `veer` attachment 运行；填写后，即使没有转发规则，TC runtime 也会把 pipeline 挂到这些接口上。无规则模式会禁用内置 forward/reply core，把 pipeline 作为纯插件高速链运行；core 后 Hook 仍可运行，但只能拿到按当前地址族清空的 `tc_plugin_ctx_v4/tc_plugin_ctx_v6`，不会有规则或 flow 匹配上下文。不会自动挂载所有接口；接口不存在会让该插件本轮进入 error。程序排序使用全局 chain，但运行时会按 ifindex 和 attach 方向生成阶段掩码；声明 `interfaces` 的 Hook 只会在对应白名单内执行
- `runtime.attachments[].priority`: 插件注册 Hook 的排序优先级。TC attachment 的 `stage` 是 `pre_forward/post_lookup/post_apply/pre_reply/post_reply/post_reply_apply` 之一，`chain_slot` 是实际写入 `tc_prog_chain_v4` 的 slot；Netfilter attachment 通过 `family/netfilter_hook/phase/namespace` 和 `filter_handle=bpf_link:priority=...` 描述原生 link；XDP attachment 的 `xdp_mode` 是该接口上的实际运行方式：Dispatcher 的 `driver` 或 `generic` 模式，或者 `tc`（没有原生 XDP 的接口上运行 Hook 的 `tc_fallback` 程序，排在核心之前）；XDP Hook 的 `tc_egress` 程序另报一条 `attach: "egress"`、`xdp_mode: "tc"` 的 attachment
- `hooks[].before/hooks[].after`：同一 concrete stage 内的全限定 `plugin_id/hook_id` 拓扑约束。运行时在 reconcile 阶段检测缺失目标、跨 stage 引用和循环，并把最终顺序反映到 `runtime.attachments[].order/chain_slot`；该能力不增加每包热路径开销
- `hooks[].packet_metadata[]`：可选 TC packet metadata ABI v1 binding。字段为 `slot`（object 本地 `0..15`）、`namespace`（`owner_plugin/name`）、`schema_version`、`max_bytes`（最多 64）和 `access=read|read_write`。只有 namespace owner 可写；所有读写方必须声明相同 schema/长度。宿主最多编排 32 个 namespace，并用双栈 per-CPU generation 阻止跨包陈旧读取。解析后的 binding 会同步到 `runtime.attachments[].packet_metadata`
- `hooks[].flow_cache`：可选，只能是 `new_flows`。声明的 TC `pre_forward` Hook 只看连接缓存没有接手的包，不再让入口接口的缓存关闭；不能与 `accounting` 策略或 `packet_metadata` 同时声明，见 [PLUGIN.md](PLUGIN.zh-CN.md)“只看新连接的 Hook”。声明会同步到 `runtime.attachments[].flow_cache`，没有声明时两处都省略
- core 后插件如需读取规则匹配上下文，必须在对象里同时声明共享 `tc_plugin_ctx_v4` 和 `tc_plugin_ctx_v6` per-CPU array map；服务会替换为内置稳定 map，并只让插件读取当前包地址族对应的上下文
- 当前限制：同一接口和挂载方向上，每个 concrete stage 最多 8 个外部 Hook，forward 三阶段合计最多 14 个，reply 三阶段也合计最多 14 个，以避免触发内核 tail-call 深度上限；整机每个 stage 最多 32 个。超限只拒绝放不下的插件，已运行的插件优先保留
- `forward_rule_plans`: 约定资源名。活跃的 `lab` / `preview` / `stable` 插件声明并写入 enabled plan 后，控制面会按普通 `Rule` 字段编译成 synthetic forward rule，参与 `/api/rules` effective 视图、规则统计元数据、Worker 分发和 TC/XDP 内核候选规划，但不会写入真实 `rules` 表。支持字段为 `in_interface/in_ip/in_port/out_interface/out_ip/out_source_ip/out_port/protocol/remark/tag/enabled/transparent/engine_preference`；校验、端口冲突检测和接口/source IP 检查与手工规则一致。显式核心规则、站点和端口范围优先，listener 冲突的插件 plan 会被跳过。插件 forward rule 使用当前分发周期内的正数 synthetic rule id 以兼容内核 map；该 id 是运行时视图，不应被插件持久引用。
- `egress_nat_plans`: 约定资源名。活跃的 `lab` / `preview` / `stable` 插件声明并写入 enabled plan 后，控制面会编译成负数 ID 的 synthetic Egress NAT runtime item，参与 Worker、统计元数据、内核重试和托管网络局部 reload，但不会写入真实 `egress_nats` 表。显式核心 Egress NAT 和托管网络自动 NAT 优先，scope/protocol 重叠的插件 plan 会被跳过。`deprecated` 插件不会影响核心转发。`redirect_mode=prepared_l2` 是显式高级模式，只适用于 TC veth handoff 且 peer 能在 host namespace 解析的场景；XDP、普通物理出口和 peer 位于 netns 的 veth 会拒绝该模式。未设置 `redirect_mode` 而出口是不做 ARP 的以太网设备时，TC 路径自动用出口自己的 MAC 按 `prepared_l2` 发送（见 5.2）
- `dhcpv4_plans`: 约定资源名。活跃插件写入 enabled plan 后，控制面会把它编译成负数 ID 的 synthetic managed-network DHCPv4 listener，复用现有 DHCP Discover/Offer/Request/Ack 服务，但只服务已存在的 LAN bridge，不创建 bridge、不管理网关地址，也不自动创建 Egress NAT。支持字段为 `bridge/ipv4_cidr/gateway/pool_start/pool_end/dns_servers/reservations/remark/enabled`；`dns_servers` 只接受 IPv4 地址，去重后最多 8 条，并作为 DHCPv4 Option 6 下发。`reservations` 每项包含 `mac_address/ipv4_address/remark`，MAC 与 IP 在同一 plan 内必须唯一，地址必须位于子网且不能占用网关、网络地址或广播地址。显式托管网络优先，同一 bridge 已被显式托管网络或其他插件 plan 服务时，后续 plan 会被跳过
- `ipv6_assignment_plans`: 约定资源名。活跃插件写入 enabled plan 后，控制面会把它编译成负数 ID 的 synthetic IPv6 assignment，复用现有 IPv6 路由、网关地址、RA 和 DHCPv6 runtime，但不会写入真实 `ipv6_assignments` 表。支持字段为 `parent_interface/target_interface/parent_prefix/assigned_prefix/assigned_prefix_length/subnet_index/upstream_routed/configure_gateway/reject_unassigned/dns_servers/remark/enabled`；可直接指定 `assigned_prefix`，也可由 `parent_prefix`、`assigned_prefix_length` 和 `subnet_index` 选择子网。`dns_servers` 只接受可下发的全局 IPv6 单播地址，去重后最多 8 条，并通过 RA RDNSS 与 DHCPv6 Recursive DNS 下发。显式 IPv6 assignment 优先，前缀与现有 assignment 或先编译的插件 plan 重叠时，后续 plan 会被跳过

插件控制面数据接口：

- `POST /api/plugins/reload`（只在本机 socket 上，即 `veer plugin reload [ID...]`）：手动应用插件源目录的当前候选版本。服务监视源目录，有变化时最迟约 2 秒检查目录内容指纹（无法监视时每 2 秒检查一次），变化只会在 `GET /api/plugins` 的 `hot_reload.update_available` 中标记待更新，不会自动加载候选插件库或改动数据面。手动应用会先复制稳定快照并校验 manifest、插件库、UI 和 eBPF object，再执行 reconcile 和数据面分发；失败返回 `5xx` 并保留上一份已应用快照。`hot_reload.applied_fingerprint*` 和 `detected_fingerprint*` 分别表示运行中版本与源目录候选版本，二者不同即存在待更新。常规文件使用受限 SHA256 内容 hash，超大文件只纳入路径、大小和 mtime 等元数据
- `GET /api/plugins/<id>/state`：读取外部插件的持久启用状态和当前 catalog 中的插件视图。内置 `veer_core` 不支持该接口
- `POST|PUT /api/plugins/<id>/state`：设置外部插件启用状态，两个方法语义相同。请求体为 `{"enabled":true}` 或 `{"enabled":false}`。禁用会热卸载该插件 runtime surface，停止插件实例和 timer，移除 TC pipeline hook，并停止该插件贡献的 `forward_rule_plans`、`egress_nat_plans`、`dhcpv4_plans` 和 `ipv6_assignment_plans` synthetic runtime；插件自身资源记录会保留，重新启用后继续使用
- `GET|HEAD /api/plugins/<id>/assets/<path>`：读取已启用插件注册的静态资源；两个方法都只要求普通 Bearer Token
- `GET /api/plugins/<id>/resources/<resource>`：列出插件注册且允许 `list` 的资源记录，并返回该资源的 `runtime_status`。支持 `limit` 和 `offset` 查询参数，默认 `limit=1000`，最大 `limit=5000`；响应包含 `total/limit/offset/has_more`
- `GET /api/plugins/<id>/resources/<resource>/<key>`：读取插件注册且允许 `get` 的单条记录
- `POST /api/plugins/<id>/resources/<resource>`：创建插件注册且允许 `create` 的记录，请求体为 `{"key":"optional","data":{...},"enabled":true}`；未提供 `key` 时由服务生成。成功响应包含记录本身和该资源的 `runtime_status`
- `PUT /api/plugins/<id>/resources/<resource>/<key>`：更新插件注册且允许 `update` 的记录。成功响应包含记录本身和该资源的 `runtime_status`。资源数据会按 canonical JSON 存储，字段顺序不构成变更；资源注册了 `secret_fields` 时，更新请求中缺省的 secret 字段或值为 `__redacted__` 的 secret 字段会保留旧值，显式传入空字符串才会清空该字段；如果 `data/enabled` 语义不变且当前 runtime status 不是 `error`，该请求是 no-op，不会 bump revision 或重复 runtime apply；如果当前 runtime status 是 `error`，相同 payload 仍会重试 runtime apply
- `DELETE /api/plugins/<id>/resources/<resource>/<key>`：删除插件注册且允许 `delete` 的记录。成功响应包含 `status=deleted` 和该资源的 `runtime_status`
- `control_methods`：资源可选字段，只影响本插件控制面的 `resources.*` 权限校验；HTTP/UI 资源 API 和跨插件 `plugins.resources.*` 都只看目标资源的 `methods`。未声明 `control_methods` 时按 `methods` 处理。生产插件可用它把 `status`、`egress_nat_plans` 等派生资源对外和对其他插件设为只读，同时允许自身控制脚本维护。
- `POST /api/plugins/<id>/actions/<action>`：执行插件注册的动作，请求体为 `{"payload":{...}}`。请求会先按 Action 的 `request_schema` 校验；`runtime_update=runtime_query` 的动作会把通过 `response_schema` 校验的 `onAction` handler JSON 返回值放入响应 `result`，且不写 action runtime status、不触发 core 重分发
- 插件文件区（`control.files`，feature `control.files.v1`）：插件在 manifest 声明的文件区，数据以原始请求体流式传输，不做 JSON 或 Base64 编码，不进 SQLite。名字为 `^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`。
  - `GET /api/plugins/<id>/files`：列出所有区域，响应 `{plugin_id, bytes, limit_bytes, areas}`；每个区域含 `area/description/max_bytes/max_files/extensions/verified/ui/bytes/files`，文件为 `{area, name, bytes, sha256, updated_at}`
  - `GET /api/plugins/<id>/files/<area>`：只列出一个区域
  - `GET|HEAD /api/plugins/<id>/files/<area>/<name>`：下载文件，`Content-Type: application/octet-stream`，头 `X-Veer-File-Sha256` 和 `ETag` 为内容摘要
  - `PUT /api/plugins/<id>/files/<area>/<name>`：请求体即文件内容，流式写入并计算 SHA-256；可带 `X-Veer-File-Sha256` 让宿主比对。区域声明了 `verify_action` 时，提交前由插件校验，拒绝时返回 `422 {"error": "<插件给的原因>", "code": "plugin_file_rejected"}`，旧文件不变。成功返回文件信息。超出区域大小返回 `413`，个数已满 `409`，超出 `plugins_resource_limits.plugin_file_mb`/`global_file_mb` 配额 `507`，同时上传过多 `429`
  - `DELETE /api/plugins/<id>/files/<area>/<name>`：删除前同样经过插件校验（插件可以拒绝删除正在使用的文件），成功返回 `{"deleted": true}`
  - 写入和删除记入插件审计日志（`file.put`/`file.delete`），只读模式下返回 `423`。插件页面经 `VeerPluginHost.files` 使用这些接口，能用的方法由区域的 `ui` 决定
- 上述资源 CRUD、Action 和文件区接口只要求普通 Bearer Token，并由目标资源的 `methods` 或 Action 注册 surface 决定是否允许；和所有路由一样接受 API Key 或会话
- `GET /api/plugins/<id>/logs?level=<level>&limit=<n>&before_id=<id>`：读取该插件持久化的结构化日志，最新记录优先。`level` 可选 `debug/info/warn/error`，`limit` 为 `1..500`；`before_id` 是正整数游标，用当前页最后一项的 `sequence` 读取更早记录。正常持久化部署中，响应的 `state.entries` 是当前保留记录数，`state.dropped` 是运行时速率限制丢弃量，`state.persistence_dropped` 是异步持久化队列丢弃量。日志字段会递归脱敏，异步批量写入 SQLite，服务重启后仍可查询已提交记录

插件包和运维接口：

- `GET /api/plugin-admin/status`：返回 `exec_enabled`（恒为 `true`）和 `remote_install_enabled`（恒为 `false`）：插件只在主机上安装。以前版本的 `configured`、`authorized` 随插件管理员令牌一起去掉了
- 以下固定运维路由只接受所列 `POST` 方法：`/api/plugins/reload`，`/api/plugin-packages/stage|apply|apply-batch|rollback|uninstall`，`/api/plugin-repositories/refresh|stage|plan`，以及 `/api/plugin-event-dead-letters/retry|discard`
- 其余路由读写混合：`POST|DELETE /api/plugin-trust`、`POST|DELETE /api/plugin-repositories`、`PUT|DELETE /api/plugin-repository-policies`、`POST /api/plugin-secrets` 和 `POST|PUT /api/plugins/<id>/state`；读和写都用同一个 API Key 或会话
- 包 history/provenance/probation、仓库 catalog/updates、audit、dead-letter 列表和插件 logs 也只要求普通 Bearer Token

- `POST /api/plugin-packages/stage`：上传由 `veer plugin sign` 生成的单文件 `.veerpkg`，或未签名的 `.tar.gz`，并执行有界解包、manifest/control/UI/object、兼容性、依赖、签名和权限差异预检。请求体是原始包字节，不是 JSON；payload 最大 32 MiB，`.veerpkg` 只允许固定的 `package.tar.gz` 与 `signature.json` 成员。服务端从容器内验证 payload SHA256、Ed25519 签名、signer ID 和公钥，外置的 `X-Veer-Plugin-Signer`、`X-Veer-Plugin-Public-Key`、`X-Veer-Plugin-Signature` 会被拒绝。未知、已撤销或超出授权范围的发布者不会阻止预检，但应用时需要明确批准。成功返回一次性 `stage.id`、候选版本、`signed/trusted/publisher_status`、发布者指纹、权限摘要、新增权限、依赖/冲突和运行时表面；stage 24 小时后过期，预检本身不会替换运行中插件。联合升级时传 `?defer_relationships=true`，仍会执行包、签名、权限、注册 surface 和宿主兼容性校验，但把依赖/冲突的最终判断延迟到批量应用
- `POST /api/plugin-packages/apply`：应用已预检候选，请求体为 `{"stage_id":"...","approved_privilege_digest":"...","approve_unsigned":false,"approve_publisher":false,"remember_publisher":false}`。允许未签名包的开发策略下，未签名候选必须设置 `approve_unsigned=true`；有效签名但发布者未知、已撤销或超出授权范围时必须设置 `approve_publisher=true`。`remember_publisher=true` 仅适用于首次出现且签名有效的发布者，会在同一安装操作中按当前插件 ID、权限、执行层级和稳定级别创建最小信任范围；应用失败会移除该新建记录。存在新增权限时必须原样回传本次 stage 的 `privilege_digest`。服务会再次校验源版本、候选指纹、签名和权限表面，避免 stage 后被替换
- `POST /api/plugin-packages/apply-batch`：原子应用 1 至 16 个候选，请求体为 `{"stages":[<apply request>,...]}`。服务拒绝重复插件，统一解析最终 catalog 的版本依赖、冲突、循环和宿主兼容性，再通过持久 batch journal 切换全部目录；整批只执行一次 runtime reconcile 和一次 Worker 分发。运行时、资源 migration 或任一目录切换失败会恢复整批旧版本；重启恢复会依据 journal 阶段整批回滚或完成提交。`defer_relationships` stage 不能通过单包 `/apply` 应用
- `GET /api/plugin-packages/history?plugin_id=<id>`：读取某插件最多 10 项本地包历史，用于审计和回滚
- `GET /api/plugin-packages/provenance?plugin_id=<id>`：读取已安装包的来源、仓库 target、channel、TUF metadata version 和 archive SHA256。`status` 为 `trusted/revoked/target_unavailable/repository_unavailable/metadata_unavailable` 之一；该状态用于阻止后续替换并告警，不会自动卸载运行中插件
- `GET /api/plugin-packages/probations?plugin_id=<id>`：读取候选版本观察状态。`pending=true` 表示插件尚未实际启用；运行后进入 10 分钟观察期。单包候选在隔离宿主重复崩溃或超时/OOM/协议破坏类熔断时回滚到 `previous_history_id`，首次安装没有历史时只自动禁用并保留配置。批量候选包含相同 `group_id`，任一成员触发内部致命故障时，更新成员从受校验 history 整组恢复，新安装成员从 catalog 原子移除；恢复失败会恢复整个候选组并按 1/2/4/8 分钟退避。普通线路、认证和接口错误不会触发自动回滚
- `GET /api/plugin-packages/probation-groups?group_id=<id>&plugin_id=<id>`：读取批量候选观察组、完整成员、组级恢复次数和最近失败。观察组通过或恢复前，组成员不能被单独安装、回滚或卸载，防止覆盖整组恢复依据
- `POST /api/plugin-packages/rollback`：准备历史版本回滚，请求体为 `{"plugin_id":"...","history_id":"..."}`。成功返回新的 stage；调用方仍须通过 `/api/plugin-packages/apply` 完成权限确认和应用
- `POST /api/plugin-packages/uninstall`：卸载插件，请求体为 `{"plugin_id":"...","force":false,"purge_data":false}`。默认保留插件记录和历史；`purge_data=true` 会删除插件资源、状态和 Secret 数据；存在必需依赖者时必须显式 `force=true`
- `GET /api/plugin-trust`：列出 Ed25519 发布者公钥、`active/revoked` 状态及可选 `scope`。信任用于识别后续包并免去重复的陌生发布者确认，不是安装前置条件。`POST /api/plugin-trust` 用 `{"name":"...","public_key":"base64-or-hex","replaces":"optional-old-key-id","scope":{"plugin_ids":["vendor_*"],"permissions":["plugin.register","ui"],"permissions_restricted":true,"execution_tiers":["control"],"stabilities":["stable","preview"]}}` 添加或原子轮换；范围字段为空表示该维度不限制，`permissions_restricted=true` 可把空权限列表明确限制为零权限，整个 `scope` 省略表示全局发布者。轮换省略 `scope` 时继承旧范围，显式范围只能保持或收窄。`DELETE /api/plugin-trust` 用 `{"id":"..."}` 撤销。撤销记录不会物理删除，后续签名显示为 `publisher_status=revoked` 并要求当前安装明确批准，不会自动卸载已有插件
- `GET /api/plugin-audit?plugin_id=<id>&limit=<n>&before_id=<id>`：读取持久化插件审计记录，最新记录优先。`limit` 为 `1..500`，使用当前页最后一项的 `id` 作为 `before_id` 向前翻页
- `GET /api/plugin-event-dead-letters?plugin_id=<optional>&limit=<n>&before_id=<id>`：跨插件读取 durable 事件死信，最新记录优先。`plugin_id` 为空时返回全部插件，`limit` 为 `1..500`，使用当前页最后一项的数字 `id` 作为 `before_id` 向前翻页；返回项包含原始 `delivery_id/topic/payload`、订阅、来源、尝试次数和最近错误
- `POST /api/plugin-event-dead-letters/retry`：把指定死信恢复为 pending，请求体为 `{"plugin_id":"...","delivery_id":"..."}`。该操作复用原 delivery 和 payload，不重新发布事件，并写入审计日志
- `POST /api/plugin-event-dead-letters/discard`：永久删除指定死信，请求体同 retry。该操作写入审计日志；只允许删除仍为 dead 的 delivery，不能删除 pending 投递
- `GET /api/plugin-secrets`：读取 Secret AEAD keyring 的可用性、持久化状态、活动 key ID 和 key 数量，不返回密钥材料；`POST /api/plugin-secrets` 在线生成新活动密钥并重新加密所有已声明 Secret 字段。存在未完成资源迁移时轮换会被拒绝
- `GET /api/plugin-repositories`：列出已固定初始 root 的 TUF 仓库；`POST` 用 `{"id":"...","name":"...","metadata_url":"https://.../metadata/","targets_url":"https://.../targets/","channel":"stable","root":{...}}` 添加；`DELETE` 用 `{"id":"..."}` 删除。URL 必须为 HTTPS，`root` 是原始 TUF root JSON 对象
- `GET /api/plugin-repositories/catalog?repository_id=<id>`：读取上次验证并缓存的 catalog；`POST /api/plugin-repositories/refresh` 用 `{"repository_id":"..."}` 执行完整 TUF root/timestamp/snapshot/targets 更新
- `POST /api/plugin-repositories/stage`：用 `{"repository_id":"...","plugin_id":"...","version":"optional","defer_relationships":false}` 从已验证 target 创建单个 stage
- `POST /api/plugin-repositories/plan`：用 `{"repository_id":"...","plugin_id":"...","version":"optional"}` 回溯求解完整必需依赖闭包并创建最多 16 个 stage。满足全部约束的已安装版本会列入 `reused`；最终仍需把返回 stages 的权限摘要交给 `/api/plugin-packages/apply-batch` 原子应用
- `GET /api/plugin-repository-policies`：列出每插件仓库策略；`PUT` 用 `{"plugin_id":"...","repository_id":"...","channel":"stable","pinned_version":"optional-exact-semver","hold":false}` 创建或替换，`DELETE` 用 `{"plugin_id":"..."}` 清除。pin 和 hold 同时约束根插件与依赖求解。有策略引用时对应仓库不能删除
- `GET /api/plugin-repositories/updates`：基于已验证的缓存 catalog 返回已安装插件的 `current_version/available_version/status/policy/provenance` 和 `execution_tier`。`status` 包括 `current/update_available/held/pinned/revoked/unavailable/metadata_unavailable`；该接口不联网、不下载且不自动应用
- `plugins_enabled=true` 时宿主每 `plugins_repository_refresh_minutes` 分钟在独立后台循环刷新所有 TUF 仓库，默认 360、范围 15 至 10080。刷新只更新 metadata/catalog/撤销状态，不创建 stage；插件关闭时不刷新
- 包管理全局数量和磁盘配额由主机配置中的 `plugins_max_installed`、`plugins_max_staged`、`plugins_storage_limit_mb` 控制。超限前会清理最旧且未被 probation 引用的历史；仍不足时写接口返回冲突/参数错误，不影响运行中的插件

资源和动作都必须先由插件注册。资源数据以 canonical JSON 存储在 SQLite，`max_record_bytes` 按 canonical 后的存储大小计算，`secret_fields` 会在 API 返回时脱敏，并在 HTTP update 时支持“保留脱敏旧值”的表单语义；`runtime_update=manual` 只标记 pending，`plugin_reconcile` 触发插件运行时重算，`runtime_apply` 调用宿主数据面实现的运行时更新接口。动作还可声明 `runtime_query`，用于不落 action runtime status 的瞬时结果，返回 JSON 上限为 64 KiB；它不会额外限制插件原有权限，插件仍应自行保证查询动作无副作用。运行时更新失败会写入 `runtime_status.status=error` 和 `last_error`，不会让插件 UI 直接拿到 Web Token。资源写接口会先提交 SQLite；如果随后的运行时应用失败，响应会使用 `5xx` 并返回已落库记录、`error`、`runtime_error` 和 `runtime_status`，调用方应按“配置已保存但运行时未生效”处理，避免盲目重试创建导致 key 冲突。动作执行失败同样返回 `5xx`、`error`、`runtime_error` 和 `runtime_status`，用于插件 UI 展示具体失败状态。

插件控制面默认只能访问本插件资源。每个插件在 worker 进程中持有一个实例，实例状态在 `onReconcile/onResourceApply/onAction/onTimer` 等 handler 之间保留；同一插件主控制事件串行执行，避免并发改写 KV、netlink 或 runtime status。`onEBPFStateMigrate` 也在主实例串行执行，但进入独立 `dataplane_migration` phase，仅允许本插件 `ebpf.map_read/map_write`、日志和只读 Host 信息。声明 `control.permissions=["worker"]` 后，可用 `worker.dispatch(name, handler, payload)` 把长任务异步投递到该插件的另一个实例；它只在控制面执行，不进入 TC/XDP 包热路径。原生插件不要使用同步的 `worker.call`，它只会超时。声明 `control.permissions=["resource"]` 后，可用 `resources.set(resourceID, key, data, enabled, apply)` 和 `resources.delete(resourceID, key, apply)` 写入/删除本插件已注册资源；本插件资源访问会校验 `control_methods`（未声明则按 `methods` 处理），写入/删除会更新该资源的 `runtime_status`，`apply=true` 时会按该资源的 `runtime_update` 立即应用。声明 `control.permissions=["plugin.resource"]` 后，还必须在 `control.resource_access` 中逐项声明允许访问的目标插件、资源和方法，才可使用 `plugins.resources.get(pluginID, resourceID, key)`、`plugins.resources.list(pluginID, resourceID, options)`、`plugins.resources.set(pluginID, resourceID, key, data, enabled, apply)` 和 `plugins.resources.delete(pluginID, resourceID, key, apply)` 读取、写入或删除其他插件已注册资源；跨插件访问仍会校验目标资源的公开 `methods`、`max_records` 和 `max_record_bytes`，不会因为目标资源声明了 `control_methods` 而获得额外写权限。`resources.list(resourceID, options)`、`plugins.resources.list(..., options)` 和 `kv.list(options)` 的 `options` 支持 `{limit, offset}`，默认 `limit=1000`，最大 `limit=5000`；需要全量处理大量记录时应按页循环读取。`get/list` 返回的记录结构和本插件 `resources.get/list` 一致，且跨插件目标资源必须在 `methods` 中允许对应操作；跨插件 `get/list/set` 的返回值会按目标资源 `secret_fields` 脱敏，不会把目标插件密钥原文返回给调用方；`set` 是 upsert，调用方白名单和目标资源 `methods` 都必须同时允许 `create` 与 `update`；`delete` 要求目标资源 `methods` 允许 `delete`。`plugins.services.list/resolve/call` 在这些白名单之上提供带版本的服务发现和动作调用，只返回已授权端点；服务发现本身不会产生新的权限。`apply=true` 时，会按目标资源的 `runtime_update` 使用和 HTTP API 一致的应用流程并更新目标资源的 `runtime_status`；运行时失败会写入目标资源 `runtime_status.status=error` 和 `last_error`。`apply=false` 时，相同 `data/enabled` 的 set 和缺失 key 的 delete 是 no-op，不会重复 bump record revision 或 runtime status。未声明对应权限或白名单时调用会被拒绝。声明 `crypto` 后可使用 `crypto.md5()`、`crypto.randomBytes()` 和 `crypto.sha256File(relativePath)`；`sha256File` 只能读取本插件目录内文件，适合插件校验自己随附的文件。声明 `blob` 后可使用私有、原子、受配额且纳入 backup/restore 的二进制对象存储；它不跨插件共享，也不替代加密 Secret。声明 `net.admin` 后可使用 `net.link.ensureVeth/ensureBridge/setMaster/clearMaster/delete/setUp/setMTU/getOffloads/setOffloads`、`net.addr.replace/delete`、`net.route.replace/delete`、`net.neigh.list` 和 `net.bridge.fdb.list` 管理或读取受控 Linux 网络状态；后两项分别要求 `neigh.read` 与 `bridge.fdb.read`，只返回显式接口下的有界快照。声明 `net.namespace/net.tuntap` 后可经主进程管理命名 namespace 与 TUN/TAP，但不会获得 `setns`、`/dev/net/tun` 或 FD。非 Linux 平台会返回不支持错误。每个插件最多保留 64 个命名 timer 和 16 个命名 worker，超限时本批 timer 更新或 worker 启动会被拒绝。

事件 API 使用 `event` 权限；订阅必须同时有 `worker`。自定义发布 topic 被固定为 `plugin.<本插件 ID>.*`。跨插件订阅还必须声明 `plugin.event` 和 `control.event_access=[{"plugin":"source","topic_prefixes":["plugin.source.topic"]}]`，运行时同时校验来源插件与 topic 前缀。`events.publish()` 返回 `{matched,enqueued,persisted,deferred,dropped,rejected}`；投递异步执行，`enqueued/persisted` 不等于 handler 已完成。订阅默认是进程内 `volatile`，队列满时 `resource.changed` 保留每条记录的最后一次变化（见 [PLUGIN.zh-CN.md](PLUGIN.zh-CN.md#事件与插件协作)），其他事件丢弃；设置 `delivery="durable"` 后会先写 SQLite，失败按 `retry_delay_ms` 指数退避，达到 `max_attempts` 后转为死信。插件只能管理自己的死信且不能丢弃 pending；管理员接口可跨插件查询、重试和确认丢弃并记录审计。系统事件包括 `net.link`、`net.addr`、`net.neigh`、`net.route`、`resource.changed` 和 `plugin.lifecycle`。网络事件复用 `net.admin + net_access(link.read)` 过滤；多路径路由要求所有相关接口均被授权。

`net.admin`、`net.l2`、`net.tcp`、`net.udp`、`net.icmp`、`net.http`、`net.dns` 和 `net.tuntap` 都是两段式权限。声明后，manifest 必须同时提供 `control.net_access`；每个条目包含 `interfaces` 和 `operations`。`interfaces` 支持精确接口名或 `*` 通配模式，`operations` 只允许 `addr.write`、`bridge.fdb.read`、`dns`、`http`、`icmp`、`l2`、`link.create`、`link.delete`、`link.master`、`link.offload`、`link.read`、`link.state`、`neigh.read`、`neigh.write`、`qdisc.read`、`qdisc.write`、`route.write`、`rule.write`、`tcp`、`tuntap`、`udp`。`http/dns/icmp/l2/tcp/udp/tuntap` 操作分别要求对应总权限，其它操作要求 `net.admin`。`net.namespace` 或 `net.tuntap` 还要求 `control.namespace_access`；空 namespace 规范化为 `host`，命名 namespace 最长 63 字节。运行时传入 host API 的接口名同样会被校验：最长 15 字节，且不能包含 `/`、`\` 或空白字符。`net.neigh.list()` 与 `net.bridge.fdb.list()` 都要求显式接口名，默认返回 1024 条、最大 4096 条，并用 `truncated` 标记截断；前者可用 `family=all/ipv4/ipv6`。`net.link.list()` 会过滤为当前插件拥有 `link.read` 的接口，避免插件借枚举接口绕过白名单。`net.link.getOffloads()` 读取 `rx/tx/sg/tso/ufo/gso/gro/lro` 当前状态并要求 `link.read`；`net.link.setOffloads()` 只允许调整这些特性，并要求目标接口声明 `link.offload`。单路径 `net.route.replace/delete` 必须传入 `dev`；多路径请求改用 1 至 64 个 `nexthops`，每项包含 `dev`、可选 `gateway`、`weight=1..256` 和 `onlink`，且不能再同时传顶层 `dev/gateway`。运行时会对每个下一跳逐项匹配 `route.write` 白名单，并按目标、路由表和 metric 对 FIB 槽位加互斥租约。对应宿主 feature 为 `control.net_multipath.v1`。生产插件应优先授权自己创建的 `veer*`、`wan*`、`br*` 等接口；如果需要操作 `eth*`、`vmbr*` 等物理或宿主接口，必须在 manifest 中显式声明。

`net_access` 条目可选的 `remote_hosts`、`remote_cidrs`、`remote_ports` 分别限制目标域名、解析后的 IP 和端口；字段未填写时不限制对应维度，填写后必须匹配。`remote_hosts` 仅支持精确域名、`*` 或最左侧 `*.example.com`，原始 TCP/UDP/ICMP API 因只接受 IP 而禁止配置该字段。HTTP 目标、DNS resolver、持久 socket 建连/接收/热更新和 UDP 回包都会执行 endpoint 检查，无法规范化的 endpoint 按拒绝处理。`net.http.request` 支持受限 HTTP/HTTPS、同源重定向、TLS 1.2+、私有 CA 与 mTLS；使用自定义 resolver 时还必须独立声明 `net.dns`、`operations:["dns"]` 及 resolver endpoint 范围。`net.dns.lookup` 支持 `A/AAAA/IP/TXT/MX/SRV/CNAME/PTR` 和 UDP/TCP resolver。对应 feature 为 `control.http_client.v1`、`control.dns_client.v1`。

持久 socket 可用 `net.socket.watch({handle,worker,handler,max_bytes})` 切换到事件驱动读取；宿主向 `ctx.socket` 投递 `data/accept/eof/error`，同一 socket 等前一 handler 返回后再读取下一批。watch 状态随事务式热升级转移，被 watch 的句柄拒绝手工 `read/accept`，调用 `unwatch` 后恢复拉取模式。UDP 未授权来源和 TCP 未授权 accepted child 只被丢弃，不关闭父监听口。该接口要求 `worker` 与对应 `net.tcp/net.udp` 权限，对应 feature 为 `control.socket_events.v1`。

`net.namespace.get/list/ensure/delete/release/owned` 与 `net.tuntap.ensure/close/read/write/list/owned` 仅由 Linux 父进程执行。已有但不属于插件的白名单 namespace 可以读取和使用，不能删除；插件创建的 namespace 和设备会写入 identity-aware ownership。`net.link/addr/route/rule/neigh` 以及 `net.l2/udp/socket/http/dns` 请求可用 `namespace` 指定命名空间，并同时受 `net.namespace`、`namespace_access` 和原有接口权限约束。禁用、卸载或崩溃恢复时先按 namespace identity 恢复内部网络资源，再关闭 TUN/TAP 和删除插件自建 namespace；同名 namespace 被替换时不会误清理新对象。`net.tuntap.read` 单次最多 65535 字节、最长等待 15 秒，`write` 接受单包十六进制数据；两者是控制面接口，不应承担高速逐包转发。对应 feature 为 `control.netns_provider.v1`、`control.netns_scoped.v1` 和 `control.tuntap_provider.v1`。

所有 netlink 写操作都受宿主资源租约保护。创建的 link 由插件持有；已有接口的 master、状态、MTU、ARP、promiscuous、offload、GSO、地址和路由按属性记录首次修改前状态。插件失活时自动恢复，恢复失败保留租约重试，跨 Linux boot 或接口 identity 改变时不会把旧状态写入新设备。`net.lease.list()` 返回本插件的 `{type,key,metadata,created_at,updated_at}`；`net.lease.restore(type,key)` 恢复并释放单个租约。`net.link.delete()` 仅能删除当前插件创建并持有的 link。

控制面内置存储有固定或可配置配额：每个插件最多 1024 条 `kv` 记录，单条 KV canonical JSON 最大 64 KiB；每个插件最多 128 条 `secret` 记录，单条 secret 最大 4 KiB；Blob 默认每对象 64 MiB、每插件 1024 个/256 MiB、全局 2 GiB，单次 IPC 分块最大 1 MiB；插件日志单行会截断到 4 KiB；每个插件最多 64 个命名 timer 和 16 个命名 worker，单个 timer payload 最大 16 KiB，单次 worker payload/result 最大 1 MiB。

`__kv` 和 `__secret` 是控制面内部资源名，插件不能通过 `plugin.resource()` 或 `control.resource_access` 声明它们；HTTP 插件资源 API 和插件 UI RPC 只暴露插件显式注册的业务资源。

`ebpf.mapPut/mapDelete/mapClear` 只能写插件自己的配置 map。共享运行时 map（包括 `tc_prog_chain_v4`、`tc_plugin_ctx_v4`、`tc_plugin_ctx_v6`、`tc_plugin_metrics`、`xdp_prog_chain`）被保留，即使插件声明了 `ebpf.map_write` 也不能写入、删除或清空。`mapClear` 只允许清空 `max_entries <= 16384` 的 map；array/per-CPU array 会原位清零，其他 map 删除现有 key。更大的配置表应由插件按 key 分批删除。`ebpf.mapGetPerCPU` 返回按 possible CPU 排列且移除对齐 padding 的十六进制 value 数组，供插件聚合 per-CPU 统计。`ebpf.mapScan(object, map, {cursor,limit,max_bytes})` 对普通 key/value map 提供 best-effort 游标读取，单次 `limit <= 256`、原始 key/value 合计不超过 1 MiB；完成时 `done=true` 且 `cursor=""`。

持续消费插件私有 BPF ring buffer 时，在注册阶段使用 `ebpf.ringSubscribe({id,object,map,worker,handler,...})`。该 API 要求 `ebpf.load`、`ebpf.map_read` 和 `worker`，每个 object/map 只允许一个消费者；reader 使用独立有界队列主动投递到持久 worker，队列满或插件 pending payload 达到 16 MiB 时丢弃新批次而不反压数据面。`ebpf.ringStats()` 返回读取、投递、丢弃和 handler 错误统计。按需诊断可继续用 `ebpf.ringRead(object, map, {max_records,max_bytes,timeout_ms})` 拉取最多 256 条、1 MiB、15 秒的批次；存在 push 订阅时不能对同一 map 再执行 pull。两者都不能读取 Veer 保留 map，也不会把 map FD 交给隔离子进程。对应宿主 feature 分别为 `ebpf.ring_push.v1` 和 `ebpf.bounded_reads.v1`。

插件 UI 通过宿主注入的 `VeerPluginHost` RPC bridge 调用上述 API。`VeerPluginHost.data.upsert(resource, key, data, options)` 会先执行 update，只有返回 `404` 时才 fallback 到 create；其他 runtime/API 错误会原样 reject，避免覆盖真实失败原因。RPC 失败时 Promise reject 的 Error 会包含 `payload`、`status`、`runtime_status` 和 `runtime_error` 字段，插件页面应优先展示 `runtime_error` 或 `runtime_status.last_error`，而不是只显示通用错误文本；宿主注入的 `VeerPluginHost.errorText(error)` 和 `VeerPluginHost.notifyError(error)` 已封装该优先级。

### RuleStatus

```json
{
  "id": 1,
  "in_interface": "eth0",
  "in_ip": "203.0.113.10",
  "in_port": 2222,
  "out_interface": "vmbr0",
  "out_ip": "198.51.100.10",
  "out_source_ip": "",
  "out_port": 22,
  "protocol": "tcp",
  "remark": "vm-a ssh",
  "tag": "vm",
  "enabled": true,
  "transparent": false,
  "engine_preference": "auto",
  "status": "running",
  "effective_engine": "kernel",
  "effective_kernel_engine": "tc",
  "kernel_eligible": true
}
```

运行时补充字段：

- `status`: `running` / `stopped` / `error`
- `effective_engine`: `userspace` / `kernel`；[裁剪掉用户态转发](EDITIONS.zh-CN.md)的 veer 里，内核没有承载的规则是 `none`
- `effective_kernel_engine`: `tc` / `xdp` / `mixed`
- `kernel_eligible`: 是否满足内核态接入条件
- `kernel_reason`: 不满足内核态条件时的原因
- `fallback_reason`: 满足条件但最终回退时的原因

### SiteStatus

```json
{
  "id": 1,
  "domain": "app.example.com",
  "listen_ip": "203.0.113.10",
  "listen_interface": "eth0",
  "backend_ip": "198.51.100.10",
  "backend_source_ip": "",
  "backend_http_port": 80,
  "backend_https_port": 443,
  "quic": true,
  "tag": "vm",
  "enabled": true,
  "transparent": false,
  "status": "running"
}
```

### PortRangeStatus

```json
{
  "id": 1,
  "in_interface": "eth0",
  "in_ip": "203.0.113.10",
  "start_port": 30000,
  "end_port": 30100,
  "out_interface": "vmbr0",
  "out_ip": "198.51.100.20",
  "out_source_ip": "",
  "out_start_port": 30000,
  "protocol": "tcp+udp",
  "remark": "vm-b game",
  "tag": "game",
  "enabled": true,
  "transparent": false,
  "status": "running",
  "effective_engine": "kernel",
  "effective_kernel_engine": "tc",
  "kernel_eligible": true
}
```

### EgressNATStatus

```json
{
  "id": 1,
  "parent_interface": "vmbr0",
  "child_interface": "tap100i0",
  "out_interface": "eth0",
  "out_source_ip": "203.0.113.10",
  "protocol": "tcp+udp+icmp",
  "nat_type": "symmetric",
  "enabled": true,
  "status": "running",
  "effective_engine": "kernel",
  "effective_kernel_engine": "tc",
  "kernel_eligible": true
}
```

### ManagedNetworkStatus

```json
{
  "id": 2,
  "name": "vmbr",
  "bridge_mode": "existing",
  "bridge": "vmbr0",
  "bridge_mtu": 0,
  "bridge_vlan_aware": false,
  "uplink_interface": "eno1",
  "ipv4_enabled": true,
  "ipv4_cidr": "192.168.4.1/24",
  "ipv4_gateway": "",
  "ipv4_pool_start": "192.168.4.2",
  "ipv4_pool_end": "192.168.4.254",
  "ipv4_dns_servers": "8.8.8.8",
  "ipv6_enabled": true,
  "ipv6_parent_interface": "eno1",
  "ipv6_parent_prefix": "2402:db8:1::/64",
  "ipv6_assignment_mode": "single_128",
  "auto_egress_nat": true,
  "remark": "",
  "enabled": true,
  "child_interface_count": 3,
  "generated_ipv6_assignment_count": 3,
  "generated_egress_nat": true,
  "reservation_count": 2,
  "preview_warnings": [],
  "repair_recommended": false,
  "ipv4_runtime_status": "running",
  "ipv4_runtime_detail": "listening for dhcpv4",
  "ipv6_runtime_status": "running"
}
```

补充字段：

- `bridge_mode`: `create` / `existing`
- `generated_ipv6_assignment_count`: 自动生成的 IPv6 Assignment 数量
- `generated_egress_nat`: 是否自动生成 Egress NAT
- `preview_warnings`: 基于当前接口拓扑计算出的提示
- `repair_recommended` / `repair_issues`: 是否建议执行托管网络修复
- `ipv4_*` / `ipv6_*`: 托管网络运行时状态与计数器

### ManagedNetworkReservationStatus

```json
{
  "id": 1,
  "managed_network_id": 2,
  "mac_address": "bc:24:11:84:f5:2c",
  "ipv4_address": "192.168.4.6",
  "remark": "SelfWindows / net0",
  "managed_network_name": "vmbr",
  "managed_network_bridge": "vmbr0"
}
```

### ManagedNetworkReservationCandidate

```json
{
  "managed_network_id": 1,
  "managed_network_name": "vmbr",
  "managed_network_bridge": "vmbr0",
  "pve_vmid": "104",
  "pve_guest_name": "SelfWindows",
  "pve_guest_nic": "net0",
  "child_interface": "tap104i0",
  "mac_address": "bc:24:11:84:f5:2c",
  "suggested_ipv4": "192.168.4.6",
  "ipv4_candidates": [
    "192.168.4.6",
    "192.168.4.7",
    "192.168.4.8"
  ],
  "suggested_remark": "SelfWindows / net0",
  "status": "available"
}
```

如果候选已经和现有固定保留匹配，还会附带：

- `existing_reservation_id`
- `existing_reservation_ipv4`
- `existing_reservation_remark`

### IPv6Assignment

```json
{
  "id": 1,
  "parent_interface": "eno1",
  "target_interface": "tap100i0",
  "parent_prefix": "2402:db8:100::/48",
  "assigned_prefix": "2402:db8:100:1::/64",
  "address": "2402:db8:100:1::",
  "prefix_len": 64,
  "remark": "vm-a ipv6",
  "enabled": true,
  "ra_advertisement_count": 8,
  "dhcpv6_reply_count": 0,
  "runtime_status": "running"
}
```

语义说明：

- `/128` 表示“目标侧使用这个单地址”
- `/64` 常用于目标侧子网和 SLAAC
- 其他前缀长度更适合“下游委派前缀”语义
- 这不是把该地址直接绑定到宿主机 `target_interface`

### WorkerListResponse

```json
{
  "page": 1,
  "page_size": 20,
  "total": 5,
  "binary_hash": "abc123",
  "dataplane": {
    "status": "applied",
    "desired_generation": 12,
    "applied_generation": 12,
    "pending_generations": 0
  },
  "plugins": {
    "status": "applied"
  },
  "workers": [
    {
      "kind": "kernel",
      "index": 0,
      "status": "running",
      "binary_hash": "abc123",
      "rule_count": 2,
      "rules": []
    },
    {
      "kind": "egress_nat",
      "index": 0,
      "status": "running",
      "binary_hash": "abc123",
      "egress_nat_count": 1,
      "egress_nats": []
    }
  ]
}
```

`kind` 可能值：

- `kernel`
- `rule`
- `range`
- `egress_nat`
- `shared`

`status` 常见值：

- `running`
- `stopped`
- `draining`
- `error`

`dataplane` 与 `plugins` 是鉴权后的 reconcile 诊断视图。失败时会额外返回 `retry_count`、`last_error`、`last_attempt_at` 和 `last_applied_at`；不要把这些错误详情写入匿名日志或公开状态页。

### KernelRuntimeResponse

`GET /api/kernel/runtime` 是运行时调试视图，常见关键字段：

```json
{
  "available": true,
  "available_reason": "selected tc kernel engine",
  "kernel_capabilities": {},
  "kernel_xdp_native": {
    "available": true,
    "devices": [
      {"name": "eno1", "ifindex": 3, "type": "device", "native": true, "redirect_target": false, "features": ["basic", "redirect", "xsk-zerocopy"]}
    ]
  },
  "default_engine": "auto",
  "configured_order": ["tc", "xdp"],
  "traffic_stats": true,
  "tc_diagnostics": false,
  "kernel_tc_flow_cache": true,
  "device_table": true,
  "tcp_latency": true,
  "ipv6_maps": true,
  "kernel_tcp_established_idle_timeout_seconds": 0,
  "kernel_tcp_established_idle_timeout_mode": "auto",
  "active_rule_count": 12,
  "active_range_count": 3,
  "retry_pending": false,
  "dismissed_note_keys": [],
  "engines": [
    {
      "name": "tc",
      "available": true,
      "degraded": false,
      "loaded": true,
      "ipv6_maps": true,
      "active_entries": 128,
      "attachments": 6,
      "attachment_summary": "eno1(3)/forward, eno1(3)/reply",
      "attachment_api": "tcx",
      "flow_cache": true,
      "nat_port_min": 20000,
      "nat_port_max": 32767,
      "tcp_established_idle_timeout_mode": "auto",
      "tcp_established_idle_timeout_seconds": 3600,
      "tcp_established_idle_timeout_auto_tier": "high"
    }
  ]
}
```

`nat_port_min` / `nat_port_max` 是内核 NAT 实际分配端口的范围：配置的 `kernel_nat_port_min` / `kernel_nat_port_max` 去掉宿主临时端口范围后剩下的较大一段（上例是 Linux 默认临时端口 32768–60999 下的默认值），避免 NAT 映射收走宿主自己连接的回包。

TC 连接缓存的字段同样分两层：顶层 `kernel_tc_flow_cache` 是配置值（未配置时默认 `true`）；TC 引擎的 `flow_cache` 为 `true` 表示核心程序正在写入并使用连接表项里的快路径记录（`diag_flow_cache_hit` 是直接从记录发出的包数），配置开启却未生效时 `flow_cache_disabled_by` 给出原因所在的实验特性（`kernel_tc_reply_l2_cache` 或 `kernel_tc_redirect_neigh_fast`）。流量统计不影响缓存：上例同时开启了两者，从记录发出的包也计入规则流量。

`device_table` 为 `true` 表示配置里开启了终端表（`device_table`，启动时读取，见 [DEVICES.md](DEVICES.zh-CN.md)），不代表 TC 数据面已经加载成功；关闭时省略这个字段。 `tcp_latency` 同样只说明配置里打开了握手时延统计。

引擎的 `ipv6_maps` 为 `true` 表示这个引擎的 IPv6 规则、flow 和 NAT map 已按容量建好；`kernel_ipv6_maps` 关闭（默认）且引擎还没有 IPv6 规则时这些 map 是 1 项的占位 map，字段省略。顶层 `ipv6_maps` 在任一已加载引擎为 `true` 时为 `true`，否则省略。引擎的 `ipv6_maps_growth_ready` 只在引擎已有 IPv6 规则、因 IPv6 old bank 未排空而暂时保留占位 map、且该 old bank 现已排空时为 `true`（随后的重建会按容量建好 IPv6 map），其他时候省略。见 [KERNEL.md](KERNEL.zh-CN.md#ipv6-map-按需建立)。

已建立 TCP idle timeout 的字段分两层理解：

- 顶层 `kernel_tcp_established_idle_timeout_seconds` 是配置值；`0` 表示 `auto`，正数表示固定的空闲秒数
- engine 内的 `tcp_established_idle_timeout_seconds` 是该引擎当前实际生效值；auto 模式下它会随 flow map 占用档位变化
- auto 的 `low/moderate/high/critical` 档位分别使用 24 小时、6 小时、1 小时和 10 分钟
- 以上只针对客户端完成了握手的连接；服务端已应答、客户端始终没有确认的连接（伪造源地址的 SYN、端口扫描）空闲 60 秒后删除
- 占用率达到 50%、70%、85% 时依次进入 `moderate/high/critical`；回落到 45%、65%、80% 以下才退出对应档位，避免阈值附近抖动

`kernel_helper_module` 描述可选的 `veer_kfuncs` 模块：`compiled`、`loaded`、`available`、`reason`，以及安装状态 `kernel_release`（运行中内核）、`module_path`（该内核的模块路径）、`module_installed`、`other_module_releases`（已有模块但未运行的内核，通常是升级前的版本）。二进制带模块支持、模块未加载且当前内核没有模块文件时：若已为其他内核安装过模块（通常是内核升级后），`reason` 说明缺少哪个版本，`rebuild_command` 给出主机上的 `veer kfuncs build` 命令，WebUI 内核运行时页显示可关闭的提示；从未安装过模块时 `reason` 为 `not installed`，不给重建命令也不提示。两种情况数据面都使用基础路径。模块已加载且当前内核有模块文件时，`loaded_srcversion` 与 `installed_srcversion` 是两者的 srcversion，`loaded_matches_installed` 表示是否同一份源码（任一方缺少 srcversion 时省略）；不一致时 `reload_hint` 说明热更新会保留已加载模块，需要完整重启才加载新文件。用 `veer kfuncs dkms install` 登记过 DKMS 时 `dkms_version` 是登记的包版本（这也算安装过模块，缺少当前内核的模块时同样给出 `reason` 和 `rebuild_command`）；`auto_build` 是当前内核最近一次自动构建的记录：`origin` 为 `boot`（daemon 开机后在后台构建）或 `dkms`（装内核时），`state` 为 `queued`、`building`、`built`、`checked`（DKMS 在内核启动前只能不带 BTF 地编译检查）或 `failed`，另有 `reason`、`source`（模块源码 SHA-256 前 8 位）、`headers_missing`、`started_at`、`finished_at` 和失败时构建输出的末尾 `output`。开机构建进行中或失败时 `reason` 末尾会注明（见 [KERNEL.md](KERNEL.zh-CN.md)“内核升级后自动重编”）。

`kernel_capabilities` 是进程启动时探测一次的主机能力，其中 `tc` 是 clsact + cls_bpf 挂载，`tcx_attach` 是 Linux 6.6 起的 tcx 挂载（可用时 TC 引擎优先用它，实际用的是哪种见 TC 引擎的 `attachment_api`），`xdp_generic` 是在 `lo` 上以 generic 模式试挂的结果。

native XDP 取决于每块网卡的驱动，单独放在 `kernel_xdp_native`：Linux 6.3 起通过 netdev netlink 只读获取每个接口（不含 `lo`）的 XDP 特性，不挂任何程序。`native` 表示驱动能直接运行 XDP 程序；`redirect_target` 表示其他接口上的 XDP 程序能把包重定向到它，Intel igb/ixgbe/i40e 等驱动只在自身挂上 XDP 程序后才报告这一项；`features` 是内核报告的全部标志。更早的内核 `available` 为 `false`，`reason` 说明原因，XDP 引擎仍在挂载时先试 native。XDP 引擎的 `attachment_mode` 是实际挂载结果：`driver`、`generic` 或 `mixed`。

它还会包含大量调试字段，例如：

- map 容量与占用
- `degraded` / `degraded_reason`：当前 map 容量低于期望容量时的降级状态和原因
- `flows_map_old_capacity_v4/v6`、`nat_map_old_capacity_v4/v6`：迁移期间仍保留并计入的旧 map bank 容量；非零不代表泄漏，旧 bank 里最后一条连接结束后回到 0
- `nat_map_entries`、`nat_map_entries_v4/v6`：内核 NAT 映射数，即独占端口（Full Cone 和共享端口之前建立的连接）加共享端口上的映射；`nat_map_peer_entries` 是其中共享端口上的映射数，`nat_map_shared_ports` 是被共享的端口数（含回收中的端口），后者不计入映射数。对称型 Egress NAT 和非透明端口转发按对端共享端口，见 README 的 `kernel_nat_port_min` / `kernel_nat_port_max`
- attach mode 与 attachment health
- retry / self-heal / cooldown / backoff
- netlink recover 与 attachment heal 状态
- dismissed note keys
- traffic stats / diagnostics
- 已建立 TCP idle timeout 的配置模式，以及 TC/XDP 各自当前生效值和 auto 档位
- 最近一次 reconcile / maintain / prune 信息；`last_reconcile_preserved` 表示为保活而保留的既有项数

热重启或实时更新会优先保留活动连接，因此可能暂时沿用容量较小的旧 map。此时 engine 会通过 `degraded` 和 `degraded_reason` 提示容量未达到当前期望值；旧 flow 排空后运行时可自愈，若需要立即扩容则应执行冷重启。`*_old_capacity_*` 非零表示迁移期旧 bank 仍参与容量统计；重启时什么情况会产生旧 bank，见 [KERNEL.zh-CN.md](KERNEL.zh-CN.md#flow-和-nat-map-何时继续使用)。

自愈由监控循环每 30 秒检查一次：引擎处于降级、flow 和 NAT map（含 old bank）里都没有条目时，规则没有变化也会重建一次，换上期望容量的新 map（日志 `degraded runtime is idle and eligible for fresh map growth`，随后引擎的 `last_reconcile_mode` 为 `rebuild`、`degraded` 消失）。这样的重建之后容量仍然不足时（例如内核拒绝了更大的 map，原有程序和 map 继续运行），引擎的 `map_growth_backoff` 为 `true`，10 分钟内不再为扩容而重建，规则变化引起的重建不受影响；其他时候该字段省略。

更大的 map 放不进内核当前可用的内存时（`MemAvailable`，还要留出主机内存的 1/16，至少 32 MiB、最多 512 MiB），引擎保留原有的 map：引擎的 `map_growth_memory_pressure` 为 `true`，`degraded_reason` 末尾说明更大的 map 需要多少内存、当前可用多少，监控循环在内存足够之前不再要求重建。规则变化引起的重建同样保持原大小（日志 `flow/nat maps stay at`）。其他时候该字段省略。

`kernel_maps_on_demand` 为 `true` 表示各引擎的 flow 和 NAT map 只在连接加入一项时才为它取内存（`BPF_F_NO_PREALLOC`），并且一开始就是主机内存档位允许的最大容量；这时 `kernel_flows_map_base_limit`、`kernel_nat_map_base_limit` 和 `kernel_egress_nat_auto_floor` 就是这些容量。Linux 6.6 及以上默认如此，设置了 `kernel_maps_preallocate` 时除外；其他情况下字段省略。见 [README.md](README.zh-CN.md#map-自适应容量)。

`kernel_receive_steering` 为 `true` 表示 Veer 把接收队列不够的端口收到的包分给各个 CPU（`kernel_receive_steering`，见[手册](README.zh-CN.md)的“把收到的包分给多个 CPU”）。这时 `kernel_receive_steering_ports` 每个端口一项：`interface`、`queues`（它的接收队列数）、`cpus`（它的包可以去的 CPU 数）、`state` 和 `error`。`state` 是 `on`（由 Veer 分配）、`queues`（保持原样：每个 CPU 都有队列，或只有一个 CPU）、`kept`（别人设过 CPU）或 `failed`（原因在 `error`）。设置关闭时没有这两个字段。

引擎的 `diag_map_alloc_fail` 统计因为内核分不出元素内存（`-ENOMEM`）而失败的连接 flow 记录和 NAT 端口预留。只有不预分配元素的 map 在更新时才分配内存；map 已满不计入这里。为零时该字段省略。

## 详细接口

## 1. 基础发现

### 1.0 本机探活、指标与性能剖析

`GET /healthz`

用途：

- 判断 HTTP 服务进程是否存活
- 不需要 Bearer Token

响应示例：

```json
{
  "status": "ok"
}
```

`GET /readyz`

用途：

- 判断本机 Veer 运行时是否 ready，而不只是进程是否完成启动
- 持续检查控制面 generation 是否已应用、承载有效规则和范围的 userspace worker、shared proxy，以及所有已启用 Egress NAT 是否已经进入预期的 kernel runtime
- 不探测转发后端服务，也不执行端到端转发链路健康检查
- 不需要 Bearer Token；只返回状态和 generation 计数，不返回内部错误文本。完整错误位于鉴权后的 `GET /api/workers`

启动中或必要运行时组件未就绪时返回 `503`：

```json
{
  "status": "starting",
  "ready": false,
  "dataplane": {
    "status": "pending",
    "desired_generation": 12,
    "applied_generation": 11,
    "pending_generations": 1
  },
  "plugins": {
    "status": "applied"
  }
}
```

就绪后返回 `200`：

```json
{
  "status": "ready",
  "ready": true,
  "dataplane": {
    "status": "applied",
    "desired_generation": 12,
    "applied_generation": 12,
    "pending_generations": 0
  },
  "plugins": {
    "status": "applied"
  }
}
```

`plugins.status=error` 表示已启用插件的期望状态尚未完整应用，会触发后台退避重试，并使 `/readyz` 保持 `503`，直到运行态收敛。

首个 generation 应用完成之后，后续 reconcile 进行期间（`dataplane.status=pending`）`/readyz` 仍返回 `200`，因为数据面在此期间继续按已应用的状态转发。例如 guest 启停会触发一次 reconcile，监控和负载均衡不会因此看到短暂的不健康。只有下列情况会返回 `503`：

- reconcile 失败；
- reconcile 持续 pending 超过 30 秒；
- 有 worker 出错。

进程启动或热重启后，在第一个 generation 应用完成之前，仍然返回 `503`。

`GET /metrics`

用途与约束：

- 以 Prometheus text exposition format 输出插件运行时指标
- 只支持 `GET`，并需要 Bearer Token；监控系统用[只读 Key](#只读-key) 就够了
- 响应 `Content-Type` 为 `text/plain; version=0.0.4; charset=utf-8`
- 当前只包含 `veer_plugin_*` 插件指标，不是核心规则、范围、Egress NAT 或完整转发链路的指标接口

`GET /debug/pprof/`

用途与约束：

- 路径与认证沿用 Go 版：需要 `Authorization: Bearer <api_key>`，未认证返回 `401`
- Rust 版没有 Go 运行时 profile：认证通过的请求一律返回 `501`，正文说明改用 perf 采样（docs/RIIR.md 5.1）

示例：

```bash
perf record -g -p "$(pgrep -o -x veer)" -- sleep 25
perf report
```

### 1.1 获取简化接口列表

`GET /api/interfaces`

用途：

- 给规则、范围、站点、Egress NAT 表单做接口下拉
- 返回每个接口的 IP 字符串列表
- 默认省略插件标记为内部管道、且仍由该插件持有的接口（例如 WAN 边界的 pipeline 端）；`?include_internal=true` 返回全部接口

### 1.2 获取宿主机网络拓扑

`GET /api/host-network`

用途：

- 给托管网络和 IPv6 Assignment 表单提供更完整的宿主机网络视图
- 返回按地址族拆开的 `addresses`
- 与 `GET /api/interfaces` 相同，默认省略插件内部管道接口，`?include_internal=true` 返回全部接口

### 1.3 获取标签列表

`GET /api/tags`

响应示例：

```json
["vm", "prod", "game"]
```

### 1.4 获取插件目录

`GET /api/plugins`

用途：

- 枚举内置 `veer_core` 插件及 `veer` pipeline 描述
- 枚举 `plugins_dir` 下外部插件 slim manifest 和注册 surface
- 暴露插件 manifest / 注册 surface 校验错误，避免启动失败
- 给后续插件管理 UI 或外部控制台做能力发现

说明：

- 默认外部插件目录为 `plugins`
- 外部插件目录缺失不会报错
- `plugins_enabled = false` 是默认值，只关闭外部插件扫描和运行，不隐藏内置 `veer_core`；必须手动设为 `true` 才会启动外部插件控制面
- `plugins_dataplane_enabled = false` 是默认值；同时将 `plugins_enabled` 和该项设为 `true` 后，才允许外部 TC/XDP 插件进入接口 pipeline，或由宿主加载 Netfilter 原生 Hook link
- `plugins_min_sandbox_level = "full"` 是默认值；插件托管进程（`process.start`）无法建立 cgroup 资源限制时拒绝启动。旧内核调试可显式降低该值
- `plugins_require_signed_packages = true` 是默认值（在主机配置里）；包管理器不会接受 `approve_unsigned` 覆盖，但任何携带自包含公钥且签名有效的 v2 包都可在审核发布者状态后应用，不要求预先写入 trust store；受校验历史和 TUF target 同样可应用
- 插件只能由主机上的 root 安装、升级、回滚和卸载（`veer plugin`，经本机 socket）；WebUI 没有这些入口，也没有仓库和发布者管理。`runtime.remote_install_enabled` 恒为 `false`，`runtime.exec_enabled` 恒为 `true`，与 `GET /api/plugin-admin/status` 的同名字段一致：声明 `exec` 的插件可以运行程序。旧版本的 `plugins_remote_install_enabled` 已退役，不再起任何作用
- 外部插件可通过 `POST|PUT /api/plugins/<id>/state` 热启用/禁用；禁用状态会持久化，重启后仍生效。禁用不会删除插件资源记录，但会停止插件实例、timer、UI/assets/API surface、TC/XDP/Netfilter Hook，以及插件生成的 synthetic forward、Egress NAT、DHCPv4 和 IPv6 assignment plan
- 插件源目录有变化时最迟约 2 秒扫描一次（无法监视目录时每 2 秒扫描），变化只标记待更新；在主机上运行 `veer plugin reload [ID...]` 校验并应用候选快照（重启服务也会加载）。应用失败时旧插件实例、静态资源和数据面保持运行。常规文件使用受限 SHA256 内容 hash，超大文件只纳入元数据
- 通过 `ebpf.loadObject()` 注册对象的外部插件会校验对象存在性、路径边界、可选 sha256、program section/type 和 hook 引用；校验失败时该插件返回 `status=error`
- 插件静态资源路径为 `/api/plugins/<id>/assets/`，同样需要 Bearer Token
- `runtime.external_dataplane_attach=false` 表示外部插件不会被加载进数据面；`true` 表示允许可信 TC/XDP/Netfilter object 按各自 placement 契约加载。TC ABI v2 对象必须声明共享 `tc_prog_chain_v4`，Netfilter object 则直接挂原生 `bpf_link`，不使用 TC prog-array。不会自动挂载未声明的接口、Hook 或 namespace，生产环境应只对可信对象启用

### 1.5 获取插件 SDK 契约

`GET /api/plugin-sdk-contract`

返回当前二进制生成的版本化控制 API、feature、资源限制、事件总线、持久 operation 以及 TC/XDP/Netfilter pipeline 契约。contract v9 的 `control.capabilities` 逐方法返回 `permissions`、`any_permissions`、`conditional_permissions`、`phases`、`contexts`、`max_request_bytes` 和 `max_response_bytes`；`operations` 返回 operation 状态集合与数量、字段、总存储和重试上限；`control_methods` 是由同一注册表生成的兼容列表。`tc_pipeline` 描述 ABI v2 的方向与 stage，`xdp_pipeline` 描述 24-entry prog-array、8 Hook 上限、仅 ingress 且必须显式接口的约束，`netfilter_pipeline` 描述 family、原生 Hook、语义 phase、namespace scope 和 placement 上限。该接口需要 Bearer Token，只支持 `GET`；第三方安装器可在 stage 前比较 `runtime.control_api_abi`、`runtime.tc_pipeline_abi` 和 `runtime.features`。本地 CI 可用 `veer plugin contract --check sdk/plugin/api-contract.json` 对同一结构做严格校验。

## 2. 规则接口

### 2.1 获取规则列表

`GET /api/rules`

支持过滤参数：

- `id` / `ids`
- `tag` / `tags`
- `protocol` / `protocols`
- `enabled`
- `transparent`
- `status` / `statuses`
- `in_interface`
- `out_interface`
- `in_ip`
- `out_ip`
- `out_source_ip`
- `in_port`
- `out_port`
- `q`

说明：

- `protocol` 支持 `tcp`、`udp`、`tcp+udp`
- `status` 支持 `running`、`stopped`、`error`
- `q` 会匹配 `id`、备注、标签、接口、IP、端口、协议、状态、引擎字段

### 2.2 新增规则

`POST /api/rules`

请求体示例：

```json
{
  "in_interface": "eth0",
  "in_ip": "203.0.113.10",
  "in_port": 2222,
  "out_interface": "vmbr0",
  "out_ip": "198.51.100.10",
  "out_source_ip": "",
  "out_port": 22,
  "protocol": "tcp",
  "remark": "vm-a ssh",
  "tag": "vm",
  "transparent": false,
  "engine_preference": "auto"
}
```

规则：

- 必填：`in_ip`、`in_port`、`out_ip`、`out_port`
- `protocol` 允许：`tcp`、`udp`、`tcp+udp`
- 省略 `protocol` 时默认 `tcp`
- `engine_preference` 允许：`auto`、`userspace`、`kernel`
- 省略 `engine_preference` 时默认 `auto`
- 创建后默认 `enabled = true`
- `transparent = true` 时必须省略 `out_source_ip`
- `transparent = true` 时 `out_ip` 不能是宿主自己的地址（`127.0.0.0/8` 或宿主网卡上的地址）
- `out_ip` 是宿主自己的地址时规则由用户态转发，不走内核，`fallback_reason` 说明原因
- [裁剪掉用户态转发](EDITIONS.zh-CN.md)的 veer 拒绝内核不可能转发的规则（`400`，`issues` 指明字段）：`engine_preference` 是 `userspace`、没有写明 `in_interface` 或 `out_interface`、`in_ip` 和 `out_ip` 不是同一地址族、`out_ip` 是宿主自己的地址。端口范围相同。其余暂时转发不了的规则 `status` 为 `error`，`runtime_error` 以 `not forwarded:` 开头并说明原因；这不影响 `/readyz`
- IPv6 规则可创建，但当前透明路径和内核接入条件仍主要按 IPv4 约束理解

### 2.3 更新规则

`PUT /api/rules`

请求体与新增类似，但必须包含 `id`。

说明：

- 更新时保留原有 `enabled`
- 更新成功后会触发规则重分布 / 引擎重规划

### 2.4 启用或禁用规则

`POST /api/rules/toggle?id=<rule_id>`

自动化客户端应使用 `POST /api/rules/enabled?id=<rule_id>&enabled=true` 或 `enabled=false` 设置明确状态。重复提交不会反转状态，启用时仍检查监听冲突；`enabled` 必须是单个 `true` 或 `false`。旧 `toggle` 接口保留，但不适合在超时后直接重试。

响应示例：

```json
{
  "id": 1,
  "enabled": false
}
```

### 2.5 删除规则

`DELETE /api/rules?id=<rule_id>`

成功响应：

```json
{
  "status": "deleted"
}
```

### 2.6 校验规则批量请求

`POST /api/rules/validate`

用途：

- 在真正写入前做字段校验、接口存在性校验和冲突检查

请求体字段：

- `create`
- `update`
- `delete_ids`
- `set_enabled`

成功时会返回 `valid = true` 和归一化后的内容。失败时返回 `valid = false`、`error`、`issues`。

### 2.7 批量写入规则

`POST /api/rules/batch`

请求体字段：

- `create`
- `update`
- `delete_ids`
- `set_enabled`

说明：

- 整体在一个事务内执行
- 只触发一次规则重分布

## 3. 站点接口

### 3.1 获取站点列表

`GET /api/sites`

返回 `[]SiteStatus`。

### 3.2 新增站点

`POST /api/sites`

请求体示例：

```json
{
  "domain": "app.example.com",
  "listen_ip": "203.0.113.10",
  "listen_interface": "eth0",
  "backend_ip": "198.51.100.10",
  "backend_source_ip": "",
  "backend_http_port": 80,
  "backend_https_port": 443,
  "quic": true,
  "tag": "vm",
  "transparent": false
}
```

规则：

- 必填：`domain`、`backend_ip`
- `domain` 规范化为小写 ASCII DNS 主机名（IDNA），去除末尾根域点；不接受 URL、端口或通配符。同协议的规范化域名不得重复，历史冲突记录会报告失败而不会任意覆盖路由
- `backend_http_port` 和 `backend_https_port` 至少一个非 `0`
- `quic` 默认 `false`；设为 `true` 时 `backend_https_port` 必须非 `0`
- QUIC 使用入口 UDP `443`，复用 `backend_https_port` 作为后端 UDP 端口，并与普通 UDP 规则/范围参与监听冲突校验
- QUIC 路由支持 v1/v2 Initial SNI；Veer 原样转发数据报，不终止 TLS。ECH、连接迁移，以及同一客户端端点复用多条连接时的未知 CID 轮换当前不保证可用
- `listen_ip` 为空时默认 `0.0.0.0`
- `transparent = true` 时必须省略 `backend_source_ip`
- `transparent = true` 时 `backend_ip` 不能是宿主自己的地址（`127.0.0.0/8` 或宿主网卡上的地址）
- 创建后默认 `enabled = true`
- IPv6 站点监听和回源可走普通共享代理路径；透明模式仍限 IPv4

### 3.3 更新站点

`PUT /api/sites`

必须带 `id`。

### 3.4 启用或禁用站点

`POST /api/sites/toggle?id=<site_id>`

自动化客户端应使用 `POST /api/sites/enabled?id=<site_id>&enabled=true` 或 `enabled=false` 设置明确状态，重复请求不会反转状态。返回结构与 `toggle` 相同。

### 3.5 删除站点

`DELETE /api/sites?id=<site_id>`

## 4. 端口范围接口

### 4.1 获取范围列表

`GET /api/ranges`

返回 `[]PortRangeStatus`。

### 4.2 新增范围

`POST /api/ranges`

请求体示例：

```json
{
  "in_interface": "eth0",
  "in_ip": "203.0.113.10",
  "start_port": 30000,
  "end_port": 30100,
  "out_interface": "vmbr0",
  "out_ip": "198.51.100.20",
  "out_source_ip": "",
  "out_start_port": 30000,
  "protocol": "tcp+udp",
  "remark": "vm-b game",
  "tag": "game",
  "transparent": false
}
```

规则：

- 必填：`in_ip`、`start_port`、`end_port`、`out_ip`
- `start_port <= end_port`
- `protocol` 允许：`tcp`、`udp`、`tcp+udp`
- 省略 `protocol` 时默认 `tcp`
- `out_start_port = 0` 时自动等于 `start_port`
- 目标末端 `out_start_port + end_port - start_port` 不得超过 `65535`，历史配置和 worker 收到的范围同样检查
- `transparent = true` 时必须省略 `out_source_ip`
- `transparent = true` 时 `out_ip` 不能是宿主自己的地址（`127.0.0.0/8` 或宿主网卡上的地址）
- 创建后默认 `enabled = true`

用户态 rule/range worker 共用进程级监听预算：Linux 下为 `min(1024, RLIMIT_NOFILE / 8)`（极低限制下至少 1），其他平台为 1024。TCP+UDP 每端口占两个监听名额。超过预算的范围不会启动部分监听，也不会继续占用资源；状态会返回明确的预算错误，应缩小范围或使用可用的内核转发。已部分成功的范围只重试失效监听，不重绑健康端口。

### 4.3 更新范围

`PUT /api/ranges`

必须带 `id`。

### 4.4 启用或禁用范围

`POST /api/ranges/toggle?id=<range_id>`

### 4.5 删除范围

`DELETE /api/ranges?id=<range_id>`

## 5. Egress NAT 接口

### 5.1 获取 Egress NAT 列表

`GET /api/egress-nats`

返回 `[]EgressNATStatus`。

### 5.2 新增 Egress NAT

`POST /api/egress-nats`

请求体示例：

```json
{
  "parent_interface": "vmbr0",
  "child_interface": "tap100i0",
  "out_interface": "eno1",
  "out_source_ip": "203.0.113.10",
  "protocol": "tcp+udp+icmp",
  "nat_type": "symmetric"
}
```

规则：

- 必填：`parent_interface`、`out_interface`
- `child_interface` 可选
- `child_interface` 为空表示接管该 `parent_interface` 下所有可接管子接口
- `child_interface = "*"` 会被规范化成空字符串
- `protocol` 必须包含一个或多个：`tcp`、`udp`、`icmp`
- 省略 `protocol` 时默认 `tcp+udp`
- `nat_type` 允许：`symmetric`、`full_cone`
- 省略 `nat_type` 时默认 `symmetric`
- `out_source_ip` 可选，但必须是 `out_interface` 上的本地 IPv4
- 核心 Egress NAT 不保存 `redirect_mode`。`out_interface` 是不做 ARP 的以太网设备时（VPN 插件的 `veervpn*`/`veerwg*` 边界、`veerwan`、关闭 ARP 的 veth），TC 路径自动用该设备自己的 MAC 作为源和目的 MAC 直接重定向（等同 `prepared_l2`），这与内核邻居解析对这类设备给出的结果相同，但省去逐包 FIB 查找和 `bpf_redirect_neigh`
- `parent_interface` / `child_interface` / `out_interface` 之间不能形成非法重叠
- 启用的子接口规则按协议覆盖父接口默认规则；其余子接口和协议继续继承默认出口，创建顺序不影响优先级
- 相同接口范围上不能重复配置相交协议；不同子接口或不相交协议可以共存
- 覆盖规则暂时缺少接口或出口、或无法应用时，不会由父接口默认 NAT 接管其协议；禁用或删除覆盖规则后恢复继承
- 默认规则当前所有子接口和协议均被覆盖时，状态为 `overridden`，配置仍保持启用，新增子接口后会重新生效
- 创建后默认 `enabled = true`

### 5.3 更新 Egress NAT

`PUT /api/egress-nats`

必须带 `id`，更新时保留原有 `enabled`。

### 5.4 启用或禁用 Egress NAT

`POST /api/egress-nats/toggle?id=<egress_nat_id>`

### 5.5 删除 Egress NAT

`DELETE /api/egress-nats?id=<egress_nat_id>`

## 6. 托管网络接口

### 6.1 获取托管网络列表

`GET /api/managed-networks`

返回 `[]ManagedNetworkStatus`。

### 6.2 新增托管网络

`POST /api/managed-networks`

请求体示例：

```json
{
  "name": "vmbr",
  "bridge_mode": "existing",
  "bridge": "vmbr0",
  "bridge_mtu": 0,
  "bridge_vlan_aware": false,
  "uplink_interface": "eno1",
  "ipv4_enabled": true,
  "ipv4_cidr": "192.168.4.1/24",
  "ipv4_gateway": "",
  "ipv4_pool_start": "192.168.4.2",
  "ipv4_pool_end": "192.168.4.254",
  "ipv4_dns_servers": "8.8.8.8",
  "ipv6_enabled": true,
  "ipv6_parent_interface": "eno1",
  "ipv6_parent_prefix": "2402:db8:1::/64",
  "ipv6_assignment_mode": "single_128",
  "auto_egress_nat": true,
  "remark": ""
}
```

规则：

- 必填：`name`、`bridge`
- `bridge_mode` 允许：`create`、`existing`
- 省略 `bridge_mode` 时默认 `create`
- `ipv6_assignment_mode` 允许：`single_128`、`prefix_64`
- 客户机接口消失（例如虚拟机销毁）后，Veer 删除自己为它加在 bridge 上的 `/128`（`prefix_64` 时为 `/64`）路由；每次 reconcile（包括 `reload-runtime`）还会清理 bridge 上落在 `ipv6_parent_prefix` 内、长度与分配一致、`proto static` 且没有分配在用的路由，例如热重启期间或旧版本遗留的
- `bridge_mtu` 仅在 `create` 模式生效，范围为 `0-65535`
- `existing` 模式下 `bridge_mtu` 和 `bridge_vlan_aware` 会被归零
- `existing` 模式要求目标 bridge 已存在于宿主机
- 没有端口的 bridge 在第一个端口加入前没有 MAC（全 0），DHCPv4 在这之前无法监听，状态里会提示；第一个客户机接入后自动恢复，也可以给 bridge 固定一个 MAC（例如 `/etc/network/interfaces` 里的 `hwaddress`）
- `create` 模式要求 bridge 名称不与非 bridge 接口冲突
- 创建后默认 `enabled = true`

### 6.3 更新托管网络

`PUT /api/managed-networks`

必须带 `id`，更新时保留原有 `enabled`。

### 6.4 启用或禁用托管网络

`POST /api/managed-networks/toggle?id=<managed_network_id>`

### 6.5 删除托管网络

`DELETE /api/managed-networks?id=<managed_network_id>`

### 6.6 持久化 create 模式 bridge

`POST /api/managed-networks/persist-bridge?id=<managed_network_id>`

用途：

- 把 `create` 模式下的 bridge 写入宿主机 `/etc/network/interfaces`
- 写入成功后，把该托管网络切换成 `existing` 模式

仅支持：

- Linux
- `bridge_mode = create`

成功响应示例：

```json
{
  "status": "persisted",
  "bridge": "vmbr7",
  "interfaces_path": "/etc/network/interfaces",
  "backup_path": "/etc/network/interfaces.forward.bak"
}
```

### 6.7 触发托管网络运行时重载

`POST /api/managed-networks/reload-runtime`

正常运行时会把重载异步排队，响应示例：

```json
{
  "status": "queued"
}
```

`status = queued` 只表示请求已进入本机重载队列，不表示应用已经完成。没有运行中重载循环的特殊环境可能同步返回 `success` 或 `fallback`；正常部署应通过 `/api/managed-networks/runtime-status` 观察后续结果。

### 6.8 修复托管网络宿主机状态

`POST /api/managed-networks/repair`

响应示例：

```json
{
  "status": "queued",
  "bridges": ["vmbr0"],
  "guest_links": ["tap100i0->vmbr0"]
}
```

如果只做了部分修复，还可能返回：

```json
{
  "status": "partial",
  "bridges": ["vmbr0"],
  "error": "..."
}
```

其中 `guest_links` 可能包含 PVE guest 侧链路名，例如 `fwpr100p0->vmbr0`、`tap100i0->vmbr0`、`veth101i0->vmbr0`。`firewall=1` 的 guest 只会把 `fwpr*` 接回网桥：它的 `tap*` 或 `veth*` 属于 PVE 为它建的 `fwbr*`（PVE 的 nftables 防火墙不建 `fwbr*`，此时 guest 自己的链路就是网桥端口）。已经在 `fwbr*` 里的链路，以及在 PVE 为非 VLAN aware 网桥的 VLAN 建的 `<bridge>v<tag>` 里的链路，都不会被移动。

### 6.9 获取托管网络运行时重载状态

`GET /api/managed-networks/runtime-status`

响应字段包括：

- `pending`
- `due_at`
- `last_requested_at`
- `last_request_source`
- `last_request_summary`
- `last_started_at`
- `last_completed_at`
- `last_result`
- `last_applied_summary`
- `last_error`

状态值语义：

- `last_result` 为 `success`、`partial` 或 `fallback`；重载尚未完成时可以为空
- `last_request_source` 为 `manual`、`link_change`、`addr_change` 或 `drift_check`
- 这是全局“最新一次重载”的状态快照，不包含 request ID。后续链路、地址变化或漂移检查触发的自动重载可能覆盖先前手动请求的字段，调用方不能用它关联某一次请求

## 7. 托管网络固定 DHCPv4 保留

### 7.1 获取固定保留列表

`GET /api/managed-network-reservations`

返回 `[]ManagedNetworkReservationStatus`。

### 7.2 获取保留候选

`GET /api/managed-network-reservation-candidates`

用途：

- 从托管 bridge 当前学习到的 MAC / guest 元信息里给出一键固定保留候选

常见字段：

- `suggested_ipv4`
- `ipv4_candidates`
- `suggested_remark`
- `status`
- `existing_reservation_*`

### 7.3 新增固定保留

`POST /api/managed-network-reservations`

请求体示例：

```json
{
  "managed_network_id": 1,
  "mac_address": "bc:24:11:84:f5:2c",
  "ipv4_address": "192.168.4.6",
  "remark": "SelfWindows / net0"
}
```

规则：

- `managed_network_id` 必须存在，且对应托管网络 `ipv4_enabled = true`
- `mac_address` 必须是有效以太网 MAC，写入时会归一化为小写
- `ipv4_address` 必须落在该托管网络的 `ipv4_cidr` 内
- `ipv4_address` 不能等于托管网络网关地址
- `ipv4_address` 必须是可用 host 地址
- 同一托管网络内，`mac_address` 和 `ipv4_address` 都不能与现有保留冲突

### 7.4 更新固定保留

`PUT /api/managed-network-reservations`

必须带 `id`。

### 7.5 删除固定保留

`DELETE /api/managed-network-reservations?id=<reservation_id>`

成功响应：

```json
{
  "id": 12
}
```

## 8. IPv6 Assignment 接口

### 8.1 获取 IPv6 Assignment 列表

`GET /api/ipv6-assignments`

返回 `[]IPv6Assignment`，并附带运行时计数：

- `ra_advertisement_count`
- `dhcpv6_reply_count`
- `runtime_status`
- `runtime_detail`

目标接口暂时不存在时（例如 guest 停机或重启时它的 tap 被删除），分配进入 `draining`，`runtime_detail` 说明目标接口已不存在。这时它的路由、proxy NDP、RA 和 DHCPv6 都会撤掉，但不算错误，也不影响就绪状态。同名接口重新出现时（guest 重启后），下一次 reload 会恢复这些配置：接口创建事件会触发这次 reload，每 10 秒一次的漂移检查也会兜底。托管网络的一次 reload 留下问题时，会按 5 秒起、最长 1 分钟的退避自动重试，直到成功。

### 8.2 新增 IPv6 Assignment

`POST /api/ipv6-assignments`

请求体示例：

```json
{
  "parent_interface": "eno1",
  "target_interface": "tap100i0",
  "parent_prefix": "2402:db8:100::/48",
  "assigned_prefix": "2402:db8:100:1::/64",
  "remark": "vm-a ipv6"
}
```

规则：

- 必填：`parent_interface`、`target_interface`、`parent_prefix`
- `assigned_prefix` 是当前主字段
- 兼容旧字段：也可用 `address` + `prefix_len` 提交，服务端会回填 `assigned_prefix`
- `parent_prefix` 必须是有效 IPv6 CIDR
- `assigned_prefix` 必须是有效 IPv6 CIDR 或可推导出的 IPv6 地址前缀
- `parent_prefix` 必须存在于所选 `parent_interface`
- `assigned_prefix` 必须包含在 `parent_prefix` 中
- `assigned_prefix` 不能和已有 IPv6 Assignment 重叠
- 如果 `address` 已经在宿主机存在，也会被拒绝
- 创建后默认 `enabled = true`

### 8.3 更新 IPv6 Assignment

`PUT /api/ipv6-assignments`

必须带 `id`。

### 8.4 删除 IPv6 Assignment

`DELETE /api/ipv6-assignments?id=<assignment_id>`

## 9. Worker 与运行时接口

### 9.1 获取 Worker 列表

`GET /api/workers`

查询参数：

- `page`
- `page_size`

说明：

- `page_size` 最大 `1000`
- 不传 `page_size` 时返回全部 worker
- 该接口会把规则 worker、范围 worker、共享站点 worker、kernel worker、egress_nat worker 合并返回
- 顶层 `dataplane` 与 `plugins` 返回完整 reconcile 状态和错误详情，用于确认数据库期望状态是否已经应用到运行态

### 9.2 获取内核运行时

`GET /api/kernel/runtime`

用途：

- 查看当前内核 dataplane 是否可用
- 查看 `tc` / `xdp` 当前 attach、entries、map 占用、retry、自愈和诊断信息

查询参数：

- `refresh=1`: 跳过共享快照缓存，强制刷新一次运行时视图

也可以通过请求头 `Cache-Control: no-cache` 达到同样的强制刷新效果。

对接建议：

- 适合做排障和可视化
- 不建议把所有字段当成稳定契约硬编码

### 9.3 忽略一条内核运行时提示

`POST /api/kernel/runtime/dismiss-note`

用途：

- 让前端或外部控制台隐藏一条已确认的运行时提示
- 只影响控制面展示，不会修改 dataplane 规则或内核 map

请求体示例：

```json
{
  "key": "attachment_issue|tc(active_entries=3)"
}
```

成功响应：

```json
{
  "dismissed_note_keys": [
    "attachment_issue|tc(active_entries=3)"
  ]
}
```

### 9.4 内核内存与 eBPF CPU

`GET /api/kernel/memory`

用途：

- 查看 daemon 的 eBPF map 和程序占用的内核内存，诊断页“当前内核承载”卡片使用
- 内核已在统计时，查看这些程序累计的运行时间和次数

数据来自 daemon 自己持有的文件描述符：`/proc/self/fd` 里链接为 `anon_inode:bpf-map` 或 `anon_inode:bpf-prog` 的描述符，读它的 `/proc/self/fdinfo/<fd>`（`memlock`、`map_id`/`prog_id`、key/value 大小、容量、`run_time_ns`、`run_cnt`），再对同一描述符取一次对象信息（名字、程序 JIT 长度）。同一对象的多个描述符按 id 只计一次；BPF link 跳过。只在请求时读取，结果复用 5 秒，不往任何 eBPF 程序里加东西，也不开启任何内核统计。插件 worker 进程持有的对象不在其中；只被程序引用、daemon 不持有描述符的 map 也不在其中。只读模式下照常可用。

`memlock` 的含义随内核不同，`accuracy` 给出本机适用哪一种：

- `usage`（内核 6.4 起）：map 的实际占用（`map_mem_usage`）；预分配的 hash map 按容量计，空的 LPM trie 为 0
- `footprint`（更早的内核）：5.11 到 6.3 是创建时的容量（key、value 按 8 字节取整后乘 `max_entries`，per-CPU map 再乘 CPU 数），是估算；5.11 之前是计入 map 的页数

程序的 `memlock` 是程序结构和翻译后指令所占的页（`program_translated_bytes`）；JIT 机器码另算，按 `jited_len` 向上取整到 4096 字节（`program_jited_bytes`）。

`cpu` 只在内核已经计数时有数：`kernel.bpf_stats_enabled` 为 1 时，`run_time_ns`、`run_count` 是 daemon 全部程序之和（tail call 计入入口程序），`sampled_at_ns` 是读取时的 CLOCK_MONOTONIC，两次结果之差即可算出单核占比和每秒次数。为 0 时只返回 `"bpf_stats_enabled": false`：开启这个 sysctl 会在每次程序运行时多读两次时钟，Veer 不会替用户开启。读不到这个 sysctl 时没有 `cpu`。

成功响应示例：

```json
{
  "kernel_release": "6.12.0-1-amd64",
  "accuracy": "usage",
  "total_bytes": 84775474,
  "map_count": 68,
  "map_bytes": 80237106,
  "program_count": 34,
  "program_bytes": 4538368,
  "program_translated_bytes": 2748416,
  "program_jited_bytes": 1789952,
  "scanned_fds": 149,
  "maps": [
    {"name": "flows_v4", "id": 812, "type": "Hash", "key_size": 20, "value_size": 104, "max_entries": 131072, "bytes": 25167584, "owner": "tc"},
    {"name": "reply_l2_cache_", "id": 828, "type": "LRUHash", "key_size": 20, "value_size": 12, "max_entries": 1, "bytes": 1128, "owner": "tc"}
  ],
  "cpu": {"bpf_stats_enabled": false}
}
```

示例取自内核 6.12、3.9 GB 内存、只有 TC 引擎带出口 NAT 的默认配置（`maps` 只列了前两项），与 `bpftool map show` 逐个 map 一致；读一次约 6 毫秒。`kernel.bpf_stats_enabled` 为 1 时 `cpu` 形如 `{"bpf_stats_enabled": true, "run_time_ns": 12357227, "run_count": 1507, "sampled_at_ns": 17047121588977}`。

- `maps` 包含全部 map，按 `bytes` 从大到小；`owner` 为 `tc` 或 `xdp` 时属于该引擎当前加载的对象，空表示其他对象（插件流水线、监听器等）。引擎正在 reconcile 时不等待，这一次不标 owner
- 没有 eBPF 的平台返回 `{}`
- CLI：`veer show kernel-memory`

### 9.5 丢包诊断

`GET /api/diagnostics/drops`：正在进行的诊断到目前为止的结果，或上一次的结果（保留到 daemon 重启）。

`POST /api/diagnostics/drops`：开始一次诊断。请求体：`{"seconds": 10}`，1 到 60；不写为 10。到时自动结束。

`DELETE /api/diagnostics/drops`：立即结束正在进行的诊断。

三者返回相同的内容。诊断能看到什么、看不到什么，见 [KERNEL.md](KERNEL.zh-CN.md#丢包诊断) 的“丢包诊断”。

```json
{
  "state": "finished",
  "seconds": 10,
  "elapsed_seconds": 10.0,
  "has_reasons": true,
  "has_packets": true,
  "packets": 14,
  "bytes": 1204,
  "handed_over": 0,
  "other_namespaces": 3,
  "not_recorded": 0,
  "entries_left_out": 0,
  "entries": [
    {
      "packets": 14, "bytes": 1204,
      "reason": "NO_SOCKET", "reason_code": 3, "function": "tcp_v4_rcv",
      "interface": "ppp0", "ifindex": 7, "protocol": "IPv4", "transport": "TCP",
      "example": {"length": 60, "source": "198.51.100.7", "source_port": 40112, "destination": "192.0.2.10", "destination_port": 23}
    }
  ],
  "cards": [{"interface": "eth0", "ifindex": 2, "rx_missed": 15, "rx_errors": 0, "tx_errors": 0}]
}
```

- `state`：`idle`（daemon 启动后还没有诊断过，没有其他字段）、`running` 或 `finished`。读不到计数时，由 `error` 代替它们
- `entries`：按包数从多到少，最多 200 行（其余的行数在 `entries_left_out`）；`bytes` 是包长之和。最外层的 `packets` 和 `bytes` 是所有行的合计
- `reason` 是内核的名字去掉 `SKB_DROP_REASON_`，内核没有名字的编号为空；`has_reasons` 为 `false`（Linux 5.17 之前）时没有 `reason` 和 `reason_code`
- 接口已经不在时 `interface` 为空，包没有接口时 `ifindex` 为 0。`has_packets` 为 `false`（内核没有类型信息）时没有 `example`；IPv4 和 IPv6 才有地址，TCP 和 UDP 才有端口
- `handed_over`：交给可选内核模块的包。`other_namespaces`：在其他网络命名空间里丢掉的包。`not_recorded`：表里放不下的包（最多 1024 种）
- `cards`：诊断期间自己的计数有增加的接口
- 错误：`seconds` 超出范围返回 `400`，已有诊断在进行返回 `409`，内核不接受程序返回 `500`
- 只读模式下可用。CLI：`veer drops [--seconds N] [--json]`

## 10. 统计接口

### 10.1 规则统计

`GET /api/rules/stats`

查询参数：

- `page`
- `page_size`（默认 20，最大 `5000`，超出按最大值；10.2、10.3 相同）
- `sort_key`
- `sort_asc`

`sort_key` 允许：

- `rule_id`
- `remark`
- `current_conns`
- `total_conns`
- `rejected_conns`
- `speed_in`
- `speed_out`
- `bytes_in`
- `bytes_out`

### 10.2 范围统计

`GET /api/ranges/stats`

查询参数与 `GET /api/rules/stats` 相同：

- `page`
- `page_size`
- `sort_key`
- `sort_asc`

`sort_key` 允许：

- `range_id`
- `remark`
- `current_conns`
- `total_conns`
- `rejected_conns`
- `speed_in`
- `speed_out`
- `bytes_in`
- `bytes_out`

### 10.3 Egress NAT 统计

`GET /api/egress-nats/stats`

查询参数与 `GET /api/rules/stats` 相同：

- `page`
- `page_size`
- `sort_key`
- `sort_asc`

`sort_key` 允许：

- `egress_nat_id`
- `parent_interface`
- `child_interface`
- `out_interface`
- `out_source_ip`
- `protocol`
- `nat_type`
- `current_conns`
- `total_conns`
- `speed_in`
- `speed_out`
- `bytes_in`
- `bytes_out`

响应项会补充 Egress NAT 元信息，例如：

- `parent_interface`
- `child_interface`
- `out_interface`
- `out_source_ip`
- `protocol`
- `nat_type`

插件声明的出口目标（`egress_target_plans`，例如 `vpn_core` 的出口）也在列表里，和 Egress NAT 一起排序、分页。命中 Egress NAT 后被分流到出口目标的流量只计入目标，不计入那条 Egress NAT。目标的项多这几个字段（普通 Egress NAT 没有）：

- `egress_id`：目标编号
- `plugin_id`：声明它的插件
- `remark`：目标的备注，没有时省略

目标的 `egress_nat_id` 是它的内核规则 ID（`0xFFFF0000 | egress_id`，即 `GET /api/egress-targets` 的 `rule_id`）；`parent_interface`、`child_interface`、`protocol`、`nat_type` 为空，它们取决于各条流量命中的 Egress NAT。

```json
{
  "egress_nat_id": 4294965761,
  "active_conns": 30,
  "total_conns": 1840,
  "bytes_in": 734003200,
  "bytes_out": 8589934592,
  "speed_in": 1572864,
  "speed_out": 20971520,
  "nat_table_size": 12,
  "parent_interface": "",
  "child_interface": "",
  "out_interface": "veervpn1",
  "out_source_ip": "",
  "protocol": "",
  "nat_type": "",
  "egress_id": 64001,
  "plugin_id": "vpn_core",
  "remark": "VPN exit-hk"
}
```

### 10.4 站点统计

`GET /api/sites/stats`

说明：

- 返回数组
- 不分页

### 10.5 当前连接数

`GET /api/stats/current-conns`

响应示例：

```json
{
  "rules": [
    {
      "rule_id": 1,
      "current_conns": 2
    }
  ],
  "ranges": [
    {
      "range_id": 1,
      "current_conns": 3
    }
  ],
  "sites": [
    {
      "site_id": 1,
      "current_conns": 1
    }
  ],
  "egress_nats": [
    {
      "egress_nat_id": 1,
      "current_conns": 4
    },
    {
      "egress_nat_id": 4294965761,
      "current_conns": 42,
      "egress_id": 64001
    }
  ]
}
```

带 `egress_id` 的是插件的出口目标，`egress_nat_id` 与 10.3 相同（目标的内核规则 ID）；数量是它的 TCP 连接、UDP 和 ICMP 会话之和。

用途：

- 按需拿实时连接数
- 避免每轮都重新拉整张统计表

## 11. 终端表接口

终端表按 MAC 地址记录 LAN 上的终端，在 TC 数据面里按终端计数、限速和断流，管的是经路由器上网的流量：经 Egress NAT 的 IPv4，以及 IPv6。计数、限速和断流要配置 `device_table: true`（启动时读取），列表、删除记录和清理不需要；设计、范围和限制见 [DEVICES.md](DEVICES.zh-CN.md)。读接口在只读模式下照常，写接口返回 423。错误响应和其他接口一样是 `{"error": "..."}`。

### 11.1 获取终端列表

`GET /api/devices`，`GET /api/devices?connections=1`

```json
{
  "enabled": true,
  "capacity": 4095,
  "sampled_at_ms": 1797133267123,
  "connections_sampled_at_ms": 1797133265010,
  "devices": [
    {
      "mac": "aa:bb:cc:dd:ee:ff",
      "interface": "br-lan",
      "port": "lan2",
      "addresses": ["192.168.1.50", "2001:db8:1::1234", "fe80::a8bb:ccff:fedd:eeff"],
      "online": true,
      "name": "办公室打印机",
      "hostname": "printer",
      "lease": { "interface": "br-lan", "address": "192.168.1.50", "expires_at": "2026-12-14T03:41:07Z" },
      "reservation": { "interface": "br-lan", "address": "192.168.1.50", "remark": "打印机" },
      "sources": ["table", "neighbour", "lease", "reservation"],
      "upload_bytes": 18234112,
      "download_bytes": 902113280,
      "upload_packets": 91200,
      "download_packets": 640100,
      "upload_dropped": 0,
      "download_dropped": 312,
      "upload_kbps": 0,
      "download_kbps": 10000,
      "blocked": false,
      "connections": 37,
      "first_seen": "2026-12-13T02:10:00Z",
      "last_seen": "2026-12-13T03:41:07Z",
      "removable": false
    }
  ],
  "cleanup": { "auto_cleanup_days": 30, "removable": 12 },
  "pacing": { "available": true, "upload": true, "download": false }
}
```

- 列表合并四个来源，按 MAC 排序：终端表（开启时）或数据库里存着的终端、LAN 接口的邻居表、DHCPv4 服务器已确认且未过期的租约、托管网络的 DHCPv4 保留地址。LAN 接口是 Egress NAT 的入口接口加上开了 DHCPv4 的网桥。合并规则见 [DEVICES.md](DEVICES.zh-CN.md) 第 6 节。
- `sources` 列出终端来自哪些来源，顺序固定为 `table`、`neighbour`、`lease`、`reservation`。
- `interface`、`addresses` 取自当前邻居表，终端不在线时为空。`addresses` 先 IPv4 后 IPv6，各自按地址排序。`online` 表示某个 LAN 接口的邻居表里有它。
- `port` 是 `interface` 为网桥时，网桥学到该终端所在的成员端口；不是网桥或没学到时为空串。
- `name` 是给终端起的名称（11.7），没有时为空串。
- `hostname` 是终端在 DHCPv4 请求里带的主机名（选项 12），没有时为空串。
- `lease` 是终端的 DHCPv4 租约（`interface` 是 DHCPv4 服务器所在的网桥），`reservation` 是它的保留地址；没有时省略这两个字段。
- 不在终端表里的终端计数为 0，没有策略，`first_seen`、`last_seen` 为空串。终端表开启时，LAN 接口邻居表里的终端照旧登记进终端表；只出现在租约或保留地址里的终端不登记。
- 列表时会先让内核确认 LAN 接口上过期（STALE）的邻居，整个进程 30 秒最多一次（API 和插件的 `devices.list` 一起算）。
- 计数是累计值：数据库里保存的基数加上本次运行数据面里的数。字节数是线路上的 IP 字节数（IPv4 和 IPv6 合计），包数是线路上的包数（GSO 大包按分段计）；`*_dropped` 是因断流或超限丢弃的包数。
- `upload_kbps`、`download_kbps` 为 0 表示不限速。
- `last_seen` 是最后一次在邻居事件里见到它，或读计数时发现计数动过的时间。
- 终端表关闭时 `enabled` 为 `false`，`devices` 同样列出合并后的全部终端：数据库里存着的终端带着上次保存的计数和策略，其余终端计数为 0。以前这里只列数据库里存着的终端。
- `sampled_at_ms` 是读这批计数时的 Unix 毫秒时间（终端表关闭时为 0）。算速率时用两次列表的计数差除以两次 `sampled_at_ms` 的差，不要用客户端收到响应的时间。
- `removable` 表示这台终端的记录能不能删（11.4）：有记录、离线、没有限速和断流、没有固定 IP。列表顶层的 `cleanup` 是 `{"auto_cleanup_days": 30, "removable": 12}`：自动清理的天数设置和现在能删的终端数。
- `pacing`（只在终端表开启时有）：`available` 表示数据面能不能让限速排队（Linux 5.18 及以上），`upload` 和 `download` 表示这个方向现在是否排队：超过限速的包在它出去的网卡的 fq 里等，而不是被丢掉。一个方向出去的网卡全都是 fq 时才排队（[DEVICES.zh-CN.md](DEVICES.zh-CN.md) 第 3.6 节）。
- 带 `connections=1`（或 `true`）时，终端表里的每台终端多一个 `connections`：数据面 TC 引擎 IPv4 流表里属于它的活跃连接数，口径与 Egress NAT 的当前连接数相同（一条 TCP 连接、一个 UDP 五元组、一个 ICMP echo 标识各算 1）；不在终端表里的终端没有这个字段。`connections_sampled_at_ms` 是数这些连接的时间：结果在 5 秒内复用，同时来的请求共用一次扫描。终端表关闭、或数据面没有 TC 引擎时，两个字段都省略。不带这个参数时不扫流表。XDP 引擎的连接不计。
- 打开握手时延统计（配置 `tcp_latency`）时，终端表里的每台终端多一个 `tcp_latency`：它自己的连接的 `{"samples", "late", "median_us", "p90_us"}`，含义同 `GET /api/dataplane/latency`。

### 11.2 设置终端策略

`PUT /api/devices/{device}/policy`

`{device}` 是 MAC 地址（`aa:bb:cc:dd:ee:ff`，不分大小写，也接受 `-` 分隔），或者一个 IP 地址：按当前邻居表在 LAN 接口上解析成 MAC，策略记在 MAC 上。

```json
{ "upload_kbps": 0, "download_kbps": 10000, "blocked": false }
```

整体替换：省略的字段等于 0 或 `false`。速率单位 kbit/s，0 到 10000000。立刻生效，已有连接的下一个包就按新策略处理。成功返回 200 和该终端的对象（同 11.1，带同样的合并字段）。

`blocked` 由 `false` 变成 `true` 时，标志写入后还会驱逐这台终端的连接（按邻居表取它的地址，与 `POST /api/dataplane/flows/evict` 的 `client_mac` 相同），所以解除断流后旧连接不会续上。响应里多一个 `evicted`：删掉的流表条目数。已经断流时再写断流、只改限速、解除断流都不驱逐，也没有这个字段。驱逐失败只写日志，请求照样成功，断流照样生效。见 [DEVICES.md](DEVICES.zh-CN.md) 8.2。

| 状态 | 情况 |
|---|---|
| 400 | MAC 或 IP 格式不对，速率超出范围，MAC 不是单播地址，请求体不是 JSON 对象 |
| 404 | IP 在 LAN 接口的邻居表里找不到 |
| 409 | 终端表没有开启 |
| 507 | 终端表已满，且每个终端都带策略 |

### 11.3 清除终端策略

`DELETE /api/devices/{device}/policy`

清掉该终端的限速和断流，终端和计数保留。成功返回 200 和该终端的对象。`{device}` 同 11.2；终端不在表里返回 404，终端表没有开启返回 409。

### 11.4 删除终端记录

`DELETE /api/devices/{mac}`

删掉一台终端的记录：数据库里的那一行（策略、累计计数、首次和最后见到的时间），终端表开着时还有内存里的终端和它在 eBPF map 里的条目。它再上线时重新登记，计数从 0 开始；DHCPv4 租约不动，租约到期前它仍在列表里。终端表关着时也能用，删的是数据库里的行。

只能删同时满足这几条的终端：有记录（`sources` 里有 `table`）、离线、没有限速和断流、没有 DHCPv4 保留地址。`{mac}` 只接受 MAC 地址（格式同 11.2），不接受 IP 地址。

成功返回 200：`{"removed": ["aa:bb:cc:dd:ee:ff"], "count": 1}`。

| 状态 | 情况 |
|---|---|
| 400 | MAC 格式不对、不是单播地址，或者给的是 IP 地址 |
| 404 | 这台终端没有记录 |
| 409 | 终端在线；有限速或断流；有保留地址。错误信息说明是哪一条 |

`/api/devices/{mac}` 的其他方法返回 405。

### 11.5 清理离线终端

`POST /api/devices/cleanup`

请求体可省略，或 `{"offline_days": 7}`（0 到 3650）。删掉所有能删的终端（11.4 的条件）；`offline_days` 大于 0 时只删最后见到（`last_seen`，没有时 `first_seen`）早于这么多天以前的。返回 200 和 `{"removed": [...], "count": n}`。`offline_days` 不合法、请求体不是 JSON 对象返回 400。

### 11.6 自动清理的设置

`GET /api/devices/settings` 返回 `{"auto_cleanup_days": 30}`；`PUT /api/devices/settings` 的请求体同样，字段必填，0 到 3650 的整数，返回保存后的值。

daemon 每小时（第一次在启动 10 分钟后）删掉离线超过这么多天的终端的记录，条件同 11.5。默认 30 天，0 为关闭。只读模式不影响自动清理。见 [DEVICES.md](DEVICES.zh-CN.md) 第 9 节。

### 11.7 给终端命名

`PUT /api/devices/{mac}/name`

```json
{ "name": "办公室打印机" }
```

给清单里的一台终端起名称，按 MAC 地址保存：不需要有记录，终端表关着时也能用，删掉记录后名称还在。`name` 必填，最多 64 个字符，不能有控制字符；首尾空格会去掉，空串表示收回名称。`{mac}` 只接受 MAC 地址（格式同 11.2）。成功返回 200 和该终端的对象。见 [DEVICES.md](DEVICES.zh-CN.md) 第 10 节。

| 状态 | 情况 |
|---|---|
| 400 | MAC 格式不对、不是单播地址，给的是 IP 地址，或者名称缺失、太长、有控制字符 |
| 404 | 终端不在清单里 |

## 12. 设置

WebUI“设置”页使用的接口。拒绝时返回 `error` 文本，原因明确时还有 `code`。所有路由都接受 API Key 或会话；带密钥的备份也不需要别的凭据。[只读 Key](#只读-key) 在这里只能读取 12.1 和证书状态。

### 12.1 版本与主机

`GET /api/settings/system` 返回版本、`release`（是否为打过标签的正式版）、提交、平台、版本类型（完整版为空）、主机名和内核、[内核扩展](KERNEL.zh-CN.md)的状态（`kernel_helper`）、上次升级保留的程序（`rollback`：`present`、`bytes`、`saved_at`）、`install_dir`、`service_manager`（`systemd`、`openrc` 或空）以及 `started_at`。

### 12.2 面板证书

`GET /api/settings/certificate`

```json
{
  "enabled": true,
  "origin": "generated",
  "path": "/opt/veer/tls/panel.crt",
  "certificate": {
    "sha256": "AB:CD:...",
    "common_name": "router",
    "self_signed": true,
    "dns_names": ["localhost", "router"],
    "ip_addresses": ["127.0.0.1", "192.0.2.10"],
    "not_before": "2026-12-06T08:00:00Z",
    "not_after": "2036-12-03T08:00:00Z",
    "key_type": "ECDSA P-384",
    "chain_length": 1,
    "warnings": []
  }
}
```

- `web_tls` 关闭时只有 `"enabled": false`，更改操作返回 `409`，`code` 为 `tls_off`。
- `origin`：`generated`（Veer 生成）、`uploaded`（经本接口上传）或 `files`（配置里指定的文件）。
- `warnings`：`expired`、`not_yet_valid`、`expires_soon`（30 天内）、`p256_key`、`p256_issuer`、`chain_order`。
- `GET .../download` 以 PEM 格式的 `.crt` 文件返回证书，不含私钥。
- `POST .../check` 和 `POST .../upload` 接受 `{"certificate": "<PEM 证书链>", "private_key": "<PEM>"}`，各不超过 256 KiB。`check` 不做任何更改，另外返回 `covers_host`（证书是否包含本次请求的 `host`）和 `current`（是否就是正在使用的证书）。无法使用时返回 `422` 和 `code`：`certificate_pem`、`key_pem`、`key_encrypted`、`key_unsupported`、`key_mismatch`、`switched`、`expired`、`not_yet_valid`、`not_for_servers`、`no_names`、`too_large` 或 `invalid`。
- `POST .../self-signed` 改回自签证书；带 `{"renew": true}` 时重新生成，指纹随之改变。
- 更改从下一个连接起生效，不用重启。

### 12.3 备份

`POST /api/settings/backup/export`，内容为 `{"include_secrets": false}`，生成一份备份（见[备份与恢复](README.zh-CN.md#备份与恢复)），返回 `id`、`name`、`bytes`、`sha256`、`includes_secrets` 和下载地址 `url`。文件在 10 分钟后或生成下一份时删除。只读模式下也可以导出。

```bash
curl -X POST "https://192.0.2.10:8080/api/settings/backup/export" \
  -H "Authorization: Bearer your-token-here" \
  -H "Content-Type: application/json" \
  -d '{"include_secrets": false}'
```

### 12.4 恢复

1. `POST /api/settings/backup/upload?name=<文件名>`，请求体为文件本身（`application/gzip`）。服务端解包并核对每个摘要，返回的 `candidate` 包含：来源和生成时间、现在与备份里的数量 `counts`、与已安装插件的对比 `plugins`、`panel_access` 和 `warnings`（`newer_version`、`other_host`、`lost_secrets`、`config`）。此时还没有任何改动。它保留 30 分钟，对同一路径 `DELETE` 可提前丢弃。`panel_access.available` 表示能否一并恢复面板自身的设置。可以时，`bind`、`port`、`https` 是恢复后面板所在的位置，`address_here` 表示这台主机现在是否有这个地址，`certificate_missing` 表示是否会改用自签名证书。不可以时，`error` 是原因；`code` 为 `lockout`（请求者会进不了面板）或 `port_in_use`，对应的设置在 `field`。
2. `POST /api/settings/backup/restore`，内容为 `{"id": "<candidate 的 id>", "panel_access": false}`：同样拒绝上述面板设置，保存当前状态，让恢复在下次启动时生效，并重启服务。返回 `id`、`safety_backup` 和 `restarting`；没有服务管理器会重新拉起 Veer 时 `restarting` 为 `false`，需要自行重启。
3. 轮询 `GET /readyz`，再轮询 `GET /api/settings/backup`，直到 `last_restore.id` 等于该 id。`last_restore.outcome` 为 `applied`、`failed`（没有任何改动）或 `rolled_back`（Veer 没能启动，已换回原来的状态）；原因在 `last_restore.error`。

`GET /api/settings/backup` 还有 `pending`（有恢复在等待，`DELETE /api/settings/backup/restore` 可取消）、`saved`（此前各次恢复前保存的状态）和 `upload_max_bytes`。`POST /api/settings/backup/saved/{name}/open` 把某个保存的状态作为 candidate，`.../download` 像导出一样返回 `url`，`DELETE` 删除它。

错误代码：`busy`、`restarting`、`pending`、`no_candidate`、`other_candidate`（其间有人上传了另一份）、`invalid_backup`、`too_large`、`upload_failed`、`lockout`、`port_in_use`。

### 12.5 config.json

`GET /api/settings/config` 列出面板可以修改的 `config.json` 设置，以及文件里写的值和正在运行的 Veer 使用的值。密钥及其哈希从不出现在这里；`api_key` 和配置里指定的文件在别处修改（`veer token`、上面的证书接口）。

```json
{
  "revision": "a1b2c3d4e5f60718",
  "restart": { "available": true, "hot": true, "requested": false, "restore_pending": false },
  "pending_restart": ["web_port"],
  "fields": [
    { "key": "web_port", "section": "access", "type": "int", "apply": "restart", "value": 9443, "default": 8080, "set": true, "pending": true, "min": 1, "max": 65535 },
    { "key": "kernel_flows_map_limit", "section": "dataplane", "type": "int", "apply": "restart", "value": 0, "default": 0, "set": false, "pending": false, "min": 0, "max": 16777216, "auto": true, "auto_value": 131072 }
  ]
}
```

- `section`：`access`、`dataplane` 或 `plugins`。`type`：`bool`、`int`、`choice`（`choices` 之一）、`address`、`words`（名称列表）、`networks`（地址或 CIDR）或 `subset`（`choices` 中的若干项）。`experimental_features` 和 `plugins_resource_limits` 按成员逐个列出，形如 `experimental_features.<名称>`。
- `value` 是文件里写的值；文件没写时为默认值（`set: false`）。带 `auto: true` 的 `int` 设置用 `0` 表示“由 Veer 决定”。
- `auto_value` 是交给 Veer 决定时，这台主机上当前的实际取值：`auto: true` 的设置和 `default_engine` 都有（后者为 `kernel`，内核数据面不可用时为 `userspace`）。各个表的容量和 TCP 空闲超时取自正在运行的内核数据面，会随规则和连接变化；内核引擎还没有加载，或正在运行的 Veer 仍在用指定的数值时，给出的是启动时的初始值。无论 `value` 是什么都会给出；无法得知时省略。
- `apply: live` 的设置（`web_session_idle_minutes`、`web_session_max_hours`、`tags`、`managed_network_auto_repair`）立即生效。其余的等到下次启动：`pending` 表示文件与正在运行的 Veer 不一致，`pending_restart` 列出全部这类设置。
- `locked: true`（`web_ui_enabled`）只显示，不能在这里修改；`available: false` 表示当前版本类型没有这个设置。

`PUT /api/settings/config`，内容为 `{"revision": "<GET 返回的值>", "changes": {"web_port": 9443, "tags": ["edge"], "max_workers": null}}`：只改文件里的这些成员，其他成员、成员顺序和不认识的成员都保持原样。`null` 删除该成员，即恢复默认值。写入前先按 Veer 启动时的方式加载整个文件，写入时权限为 `0600`；返回新的状态，格式同 `GET`。`POST .../check` 接受同样的内容，但不写入。只读模式下两者都返回 `423`。

拒绝时有 `code`，针对单个设置时还有 `field`：

| 状态码 | `code` | 含义 |
| --- | --- | --- |
| `409` | `changed` | 文件在 `revision` 之后被改过，请重新读取 |
| `400` | `unknown_field`、`no_change` | 这个接口不修改该设置，或者没有任何改动 |
| `403` | `locked` | `web_ui_enabled` |
| `409` | `unavailable` | 当前版本类型没有这个设置 |
| `422` | `invalid_value`、`invalid_config` | 值超出范围，或者文件改后 Veer 无法加载（例如 `kernel_nat_port_min` 大于 `kernel_nat_port_max`） |
| `422` | `port_in_use` | 面板无法监听新的 `web_port`，或无法在新的 `web_bind` 上沿用现在的端口：主机上已有别的监听占用 |
| `422` | `certificate_unreadable` | 要开启 `web_tls`，但 `web_tls_cert_file` 和 `web_tls_key_file` 指向的文件缺失或不能配对 |
| `409` | `lockout` | 改后会挡住这个请求自己的进入方式：它的登录方式、新的管理员组或 root 设置下的系统账号、它经过的代理、系统账号从其他主机登录所需的 HTTPS，或者请求来自其他主机而面板将只在本机监听。本地套接字（`veer api`）从不被拒绝 |

`POST /api/settings/restart` 重启 Veer，使等待中的设置生效：能热重启时热重启（`kind: hot`，转发不中断），否则重启服务（`cold`）。需要服务管理器（没有时返回 `409` `no_service_manager`）。之后轮询 `GET /readyz`。等待中的恢复也由这次重启完成。

### 12.6 只读 Key

这类 Key 能做什么见[只读 Key](#只读-key)。管理它们需要 API Key、会话或本机 socket。

- `GET /api/settings/read-only-keys` 返回 `{"keys": [{"id": "3f9a1c02be77", "name": "prometheus", "created_at": "2026-12-23T08:00:00Z"}], "max": 64}`。
- `POST /api/settings/read-only-keys`，内容为 `{"name": "prometheus"}`：创建一个 Key，返回 `id`、`name`、`created_at`，以及只在这一次给出的 `key`。
- `DELETE /api/settings/read-only-keys/{id}` 吊销一个 Key，返回剩下的列表。

| 状态码 | `code` | 含义 |
| --- | --- | --- |
| `400` | `key_name_invalid` | 名称为空、超过 64 个字符或含有控制字符 |
| `409` | `key_name_taken`、`key_limit` | 已有同名的 Key，或已经有 64 个 Key |
| `404` | `key_not_found` | 没有这个 id 的 Key，可能已被其他人吊销 |
| `423` | `read_only` | 只读模式已开启 |
| `500` | `keys_unusable` | `auth/read-only-keys.json` 无法使用，所有只读 Key 都不能用；错误信息说明原因 |
| `500` | `failed` | 改动没能写入，Key 与之前一样；错误信息说明原因 |
| `501` | `no_network_api` | 这个版本类型只在本机 socket 上提供 API，用不到这类 Key |

## 对接建议

- 上层系统应保存本地资源 ID 与 Veer 对象 `id` 的映射
- 写接口成功后，不要立刻假设 runtime 已完全切换完成，建议再查列表或 `workers`
- 如果依赖真实客户端源地址，启用 `transparent` 前先确认回程路由
- 非透传 full-NAT 且出口接口有多个同族地址时，建议显式传 `out_source_ip` 或 `backend_source_ip`
- 如果要消费 `kernel/runtime`，请按松耦合方式解析 JSON

## curl 示例

### 新增一条规则

```bash
curl -X POST "http://127.0.0.1:8080/api/rules" \
  -H "Authorization: Bearer your-token-here" \
  -H "Content-Type: application/json" \
  -d '{
    "in_interface": "eth0",
    "in_ip": "203.0.113.10",
    "in_port": 2222,
    "out_interface": "vmbr0",
    "out_ip": "198.51.100.10",
    "out_port": 22,
    "protocol": "tcp",
    "remark": "vm-a ssh"
  }'
```

### 新增一条 Egress NAT

```bash
curl -X POST "http://127.0.0.1:8080/api/egress-nats" \
  -H "Authorization: Bearer your-token-here" \
  -H "Content-Type: application/json" \
  -d '{
    "parent_interface": "vmbr0",
    "child_interface": "tap100i0",
    "out_interface": "eno1",
    "out_source_ip": "203.0.113.10",
    "protocol": "tcp+udp+icmp",
    "nat_type": "symmetric"
  }'
```

### 新增一个托管网络

```bash
curl -X POST "http://127.0.0.1:8080/api/managed-networks" \
  -H "Authorization: Bearer your-token-here" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "vmbr",
    "bridge_mode": "existing",
    "bridge": "vmbr0",
    "uplink_interface": "eno1",
    "ipv4_enabled": true,
    "ipv4_cidr": "192.168.4.1/24",
    "ipv4_pool_start": "192.168.4.2",
    "ipv4_pool_end": "192.168.4.254",
    "ipv6_enabled": true,
    "ipv6_parent_interface": "eno1",
    "ipv6_parent_prefix": "2402:db8:1::/64",
    "ipv6_assignment_mode": "single_128",
    "auto_egress_nat": true
  }'
```

### 查询内核运行时

```bash
curl "http://127.0.0.1:8080/api/kernel/runtime" \
  -H "Authorization: Bearer your-token-here"
```
