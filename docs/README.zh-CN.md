# Veer 使用指南

[English](README.md) | 简体中文

Veer 是一个面向虚拟机宿主机和二级路由场景的可编程 Linux 网络转发服务。它用 Rust 编写，内置 Web UI、管理 API、SQLite 持久化和 Linux 内核 dataplane，可把端口转发、共享建站、端口范围、Egress NAT、托管网络、IPv6 分发和运行时诊断统一收敛到一个服务里管理；可选的沙箱插件在此之上提供 PPPoE 拨号、VPN 出口与 LAN/WAN 编排。

开发者 API 见 [API.md](API.zh-CN.md)，安全边界见[安全建议](#安全建议)。下列源码构建、脚本与测试命令均在仓库根目录执行。

## 一键部署

Linux 服务器推荐直接使用一键引导脚本。请先进入 root shell（例如执行 `sudo -i`），并确认宿主机正在运行 systemd 或 OpenRC；容器或 chroot 中没有可用服务管理器时不能完成整套部署：

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/Unicode01/veer/refs/heads/main/bootstrap.sh)
```

如果 GitHub Raw 不通：

```bash
tmpdir="$(mktemp -d)" && \
curl -fsSL https://codeload.github.com/Unicode01/veer/tar.gz/refs/heads/main | tar -xzf - --strip-components=1 -C "$tmpdir" && \
bash "$tmpdir/bootstrap.sh"
```

Alpine 的默认 shell 是 ash，首次安装请先准备 Bash、curl 和证书，再使用不依赖进程替换的入口：

```sh
apk add --no-cache bash curl ca-certificates
bootstrap_file="$(mktemp)" && \
curl -fsSL https://raw.githubusercontent.com/Unicode01/veer/refs/heads/main/bootstrap.sh -o "$bootstrap_file" && \
bash "$bootstrap_file"
rm -f -- "$bootstrap_file"
```

常用部署参数：

```bash
VEER_VERSION=v1.2.3 bash <(curl -fsSL https://raw.githubusercontent.com/Unicode01/veer/refs/heads/main/bootstrap.sh)
VEER_REF=dev bash <(curl -fsSL https://raw.githubusercontent.com/Unicode01/veer/refs/heads/main/bootstrap.sh)
WEB_BIND=0.0.0.0 bash <(curl -fsSL https://raw.githubusercontent.com/Unicode01/veer/refs/heads/main/bootstrap.sh)
WEB_UI_ENABLED=false bash <(curl -fsSL https://raw.githubusercontent.com/Unicode01/veer/refs/heads/main/bootstrap.sh)
WEB_TLS=true bash <(curl -fsSL https://raw.githubusercontent.com/Unicode01/veer/refs/heads/main/bootstrap.sh)
WEB_AUTH_REALMS=system,token bash <(curl -fsSL https://raw.githubusercontent.com/Unicode01/veer/refs/heads/main/bootstrap.sh)
READY_TIMEOUT_SECONDS=180 bash <(curl -fsSL https://raw.githubusercontent.com/Unicode01/veer/refs/heads/main/bootstrap.sh)
VEER_INSTALL_PLUGINS=1 bash <(curl -fsSL https://raw.githubusercontent.com/Unicode01/veer/refs/heads/main/bootstrap.sh)
bash <(curl -fsSL https://raw.githubusercontent.com/Unicode01/veer/refs/heads/main/bootstrap.sh) -- --no-inherit-stats
```

`WEB_BIND=0.0.0.0` 会让管理面接受远程连接。新安装的管理面默认使用 HTTPS（`web_tls: true`，自签证书）；升级已有安装时保持原样，`config.json` 里没有 `web_tls` 的会写成 `false`，继续用明文 HTTP，需要时用 `WEB_TLS=true` 重新部署或改配置后重启开启，`WEB_TLS=false` 则关闭。明文 HTTP 的管理面仅应在受信管理网或 VPN 内使用。详见下文“管理面 HTTPS”。新安装的 `config.json` 只保存 API Key 的 SHA-256（`api_key_sha256`），密钥本身只在首次安装结束时于终端显示一次，请当场保存；没有终端（如自动化部署）时不显示，可用 `veer token reset` 重新生成。升级已有安装时密钥和写法保持不变，以前版本的 `web_token` 改名为 `api_key`，已停用的 `plugin_admin_token` 被删除，见下文“API Key 只保存 SHA-256”。`WEB_AUTH_REALMS` 选择网页登录方式：新安装默认 `system,token`（宿主机管理员账户或 API Key），升级已有安装时保持原样，没有设置过的写成 `token`，详见下文“网页登录”。对新建非回环配置、首次从回环地址改为远程监听，或在远程监听下显式更换密钥，`deploy.sh` 要求 API Key（`API_KEY`，旧名 `WEB_TOKEN` 仍可用）至少包含 24 个字符，一键部署生成的 32 字符随机密钥已满足要求。Veer 运行时为兼容既有及手工管理的配置，只会对远程监听下的短密钥输出安全警告而不会拒绝启动；应安排轮换，但不要在未同步更新 WHMCS/API 客户端时直接更换。

`bootstrap.sh` 默认下载最新 [GitHub Release](https://github.com/Unicode01/veer/releases) 中对应架构的 `veer-linux-<arch>.tar.gz`，按同一 release 的 `sha256sums.txt` 校验后，用包内的 `deploy.sh` 安装或热更新；目标机只需运行依赖，不安装 Go、clang 或 Git。安装方式由以下变量控制：

- `VEER_VERSION`：要安装的 release tag，默认 `latest`。
- `VEER_RELEASE_BASE_URL`：GitHub 访问受限时指定镜像目录。该目录需同时提供 `sha256sums.txt` 和 `veer-linux-<arch>.tar.gz`，会先于 GitHub 尝试。
- 回退规则：`VEER_VERSION=latest` 时，若还没有 release 或下载失败，回退为从源码构建 `VEER_REF`（默认 `main`）。指定了版本却下载失败、或校验不通过时，直接报错，不会回退。
- `VEER_REF`：显式设置时直接从源码构建该 ref，流程同旧版：安装构建依赖、拉取源码、执行 `release.sh`。中国大陆网络环境下会自动优先使用可用的 rustup、crates.io 与 zig 镜像。
- `VEER_INSTALL_MODE`：固定为 `release` 或 `source`，可关闭上述自动选择。
- `VEER_INSTALL_RUST`：源码构建编译插件 worker 与插件需要 Rust 1.88+、对应架构的 rustup 目标、cargo-zigbuild 与 zig。缺少时默认 `ask`：在终端列出缺少的部分、下载量与磁盘占用并询问，确认后临时安装到工作目录（中国大陆网络使用 rsproxy.cn 镜像），部署结束后随工作目录删除，不改动系统中已有的 Rust；`1` 不询问直接安装，没有终端时 `ask` 也直接安装。设为 `0` 或在终端回答否时，脚本在构建前停止：Veer 本身由 Rust 编写，没有这些工具无法构建。release 安装（`VEER_INSTALL_MODE=release`）不需要它们。

默认只安装 Veer 核心；设置 `VEER_INSTALL_PLUGINS=1` 才会安装 bundled stable 插件。支持 `apt`、`dnf/yum`、`apk` 以及 systemd/OpenRC。release 二进制带[可选内核扩展](KERNEL.zh-CN.md)支持，不带 `.ko`；需要时以 `VEER_BUILD_KERNEL_MODULE=1 VEER_INSTALL_KERNEL_MODULE=1` 部署，bootstrap 会用下载的二进制为当前内核构建模块。

从更名前的 `main` 版本升级时，`deploy.sh` 会把默认目录 `/opt/forward` 迁移到 `/opt/veer`，将服务切换为 `veer.service`，并保留 `/opt/forward`、`forward` 二进制名和 `forward.service` 兼容入口。现有 `forward.db`、内核状态目录和配置文件不会改名；旧 `FORWARD_*` 部署变量仍可使用，同时设置时 `VEER_*` 优先。

需要手动部署时，可以直接使用 release 包（其中已含 `deploy.sh`、配置模板和插件包）：

```bash
curl -fLO https://github.com/Unicode01/veer/releases/latest/download/veer-linux-amd64.tar.gz
curl -fLO https://github.com/Unicode01/veer/releases/latest/download/sha256sums.txt
sha256sum -c --ignore-missing sha256sums.txt
tar -xzf veer-linux-amd64.tar.gz && cd veer-linux-amd64 && ./deploy.sh
```

也可以自行构建后上传：

```bash
./release.sh amd64
scp veer-linux-amd64 deploy.sh config.example.json root@server:/tmp/
ssh root@server 'cd /tmp && chmod +x deploy.sh && ./deploy.sh'
```

需要插件时额外上传 `veer-plugins.tar.gz`，并以 `VEER_INSTALL_PLUGINS=1 ./deploy.sh` 部署。安装插件文件与启用插件相互独立。插件与宿主随同一个 release 发布：每次升级，已安装、且插件包里有的插件都会更新为插件包中的版本（已安装版本比插件包新的保留）；没装过的插件不会新装，插件包里没有的插件（lab 与第三方插件）保持原样。

升级前 `deploy.sh` 用新二进制检查已安装插件（`veer plugin preflight`，只读）：新版本只运行原生插件库，插件包里没有的旧版 JavaScript 插件、缺少本机平台库的插件，或新二进制不带插件 worker（自行构建时没有带上），都会让部署在替换任何文件前停止并列出原因。确认可以放弃这些插件时，设置 `VEER_ALLOW_INCOMPATIBLE_PLUGINS=1` 继续部署。

主机使用 UFW 时，新安装会放行 TCP `80` 和 `443`；面板不是只监听本机时，还会放行面板端口。升级不改动已有的 UFW 规则，只有这次运行改了面板端口，或让原来只监听本机的面板可以从外部访问时，才放行面板端口。

空间或内存紧张的设备可以自己编译一个裁剪过的 veer：去掉面板、网络 API、插件宿主、SQLite、用户态转发、站点、XDP 或托管网络，把需要的插件直接编进主程序，见[编译裁剪](EDITIONS.zh-CN.md)。

部署默认把 `/opt/veer/veer` 链接为 `/usr/local/bin/veer`，之后可直接运行 `veer help`、`veer version`、`veer kfuncs status`、`veer tls fingerprint`、`veer config check`、`veer backup create` 和 `veer plugin ...`。已有同名普通文件时不会覆盖，只给出警告；`VEER_LINK_CLI=0` 不创建链接，并移除此前为本安装创建的链接；`VEER_CLI_LINK_DIR` 可改为其他绝对路径目录。RHEL 系列 sudo 的 `secure_path` 默认不含 `/usr/local/bin`，可在 root shell 中运行或写完整路径。`plugin backup/restore` 在当前目录没有 `forward.db` 时，自动使用可执行文件所在安装目录的数据库和配置里的 `plugins_dir`。未知子命令会直接报错退出，不会误启动第二个 daemon。

部署后默认访问：

```text
http://127.0.0.1:8080
```

本机探针：

```text
http://127.0.0.1:8080/healthz
http://127.0.0.1:8080/readyz
```

## 适用场景

Veer 适合把 Linux 宿主机作为 VM/容器的默认转发器或二级路由，统一管理入口、出口和下联网络。

典型场景：

- Proxmox VE、KVM、Linux bridge、veth/tap 等宿主机网络
- 公网端口、端口段转发到 VM 或容器
- 多台 VM 共享宿主机 TCP `80/443`，并可选共享 UDP `443` 的 QUIC/HTTP/3，按域名回源
- 下联 bridge 的 IPv4 DHCP、静态保留、IPv6 分发和 Egress NAT
- `userspace / TC / XDP` 多 dataplane 转发与自动回退
- 二级路由：经可选插件进行 PPPoE 拨号、WireGuard / Mihomo / sing-box 出口及 LAN/WAN 编排

## 功能概览

核心功能：

- 单端口转发：TCP、UDP、TCP+UDP
- 共享站点：HTTP/HTTPS 共享入口，可选 QUIC/HTTP/3，按域名转发到不同后端
- 端口范围：连续端口区间映射到指定后端
- Egress NAT：按父接口、子接口、出接口、源地址管理出向 NAT；单个子接口可按协议覆盖父接口默认出口，其余接口继续继承默认出口
- 托管网络：创建或托管 existing bridge，维护 IPv4 DHCP、保留地址、自动 Egress NAT
- IPv6 分发：向目标接口下发 `/128` 或 `/64`
- 诊断页：Kernel Runtime、Worker 状态、规则/站点/范围/Egress NAT（含插件的出口目标）统计
- 设置页（分子标签页）：`config.json` 的常用设置（面板访问、数据面、插件），其余收在“高级”里，一起保存，需要时直接在页面上重启生效；完整备份与恢复；面板证书；版本与维护命令；以及打开面板时显示的页面

配套能力：

- Web UI 和 Bearer Token API
- SQLite 配置与状态持久化
- Worker 热重载和 draining
- TC/XDP 内核态热更新、状态观测和异常恢复
- 插件系统：原生控制面（C ABI 共享库，Rust SDK）在插件 worker 进程中运行，数据面支持 TC pipeline、XDP Dispatcher 与原生 Netfilter Hook；插件包签名、TUF 仓库、原子安装与回滚
- WHMCS addon 插件

共享站点的 QUIC 开关默认关闭。启用后，Veer 会监听同一入口 IP 的 UDP `443`，从 QUIC v1/v2 Initial 中解析 TLS SNI，再把原始数据报转发到 `backend_https_port`；Veer 不终止 TLS，也不替后端校验证书。`deploy.sh` 不会为这个可选功能自动开放 UDP `443`；启用前需确认防火墙允许该端口、后端在同一端口提供 QUIC/HTTP/3，且没有普通 UDP 规则或端口范围占用该监听地址。使用 UFW 时可执行：

```bash
ufw allow 443/udp
```

ECH 隐藏实际 SNI、QUIC 连接迁移，以及同一客户端端点复用多条连接时的未知 CID 轮换目前不在支持范围内。

明文 HTTP 的每个 keep-alive 请求都会重新检查 Host 并清除客户端提供的来源转发头，支持流式响应和 Upgrade。HTTPS 支持跨 TLS record 的 ClientHello，但路由缓冲总量限制为 64 KiB，单个 record 限制为 16 KiB。

## 推荐部署

生产建议：

- 运行在 Linux 上
- 默认把管理面绑定到 `127.0.0.1`
- 内核 dataplane 优先使用 `TC`
- 默认 `kernel_engine_order` 为 `["tc"]`
- `XDP` 只在目标拓扑验证通过后显式加入启用

典型 VM 宿主机拓扑：

```text
公网
  |
  | 203.0.113.10
  |
宿主机
  ├─ eth0              上联/公网接口
  └─ vmbr0             下联/VM bridge，198.51.100.1/24
       ├─ VM-A         198.51.100.10
       └─ VM-B         198.51.100.20
```

典型规则：

```text
in_interface  = eth0
in_ip         = 203.0.113.10
in_port       = 2222
out_interface = vmbr0
out_ip        = 198.51.100.10
out_port      = 22
protocol      = tcp
```

典型 Egress NAT：

```text
parent_interface = vmbr0
child_interface  = tap100i0
out_interface    = eth0
out_source_ip    = 203.0.113.10
protocol         = tcp+udp+icmp
nat_type         = symmetric
```

## 本地开发启动

本地运行：

```bash
cp config.example.json config.json
```

PowerShell：

```powershell
Copy-Item config.example.json config.json
```

修改 `config.json`：

- `api_key` 必须填写真实随机值
- 不能继续使用 `change-me-to-a-secure-api-key`
- 不想在配置里留明文时，改用 `api_key_sha256`（见下文“API Key 只保存 SHA-256”）

启动（先用 `sh scripts/build-all-ebpf.sh` 生成要嵌入的 eBPF 对象与本机插件 worker）：

```bash
cargo run --release -p veer
```

访问：

```text
http://127.0.0.1:8080
```

API 认证：

```text
Authorization: Bearer <api_key>
```

网页登录用 API Key，或在 `web_auth_realms` 加入 `system` 后用本机管理员账户（见下文“网页登录”）。

### 源码目录

| 路径 | 内容 |
| --- | --- |
| `internal/app/web` | 面板：普通的 HTML、CSS 和 JavaScript，没有构建步骤，直接嵌入可执行文件。`js/plugins.js` 还包含与插件页面通信的 bridge |
| `internal/app/web_test`、`internal/app/web_e2e` | 面板的测试：`npm run test:web`；在浏览器里配合模拟 API 运行的是 `npm run test:web:e2e` |
| `internal/app/ebpf` | 核心数据面（TC、XDP）的 C 源码，以及 veer 嵌入的其他小型 eBPF 程序 |
| `internal/app/pluginworker` | 构建输出：要嵌入的插件 worker |
| `crates/veer`、`crates/veer-app` | 可执行文件，以及守护进程的绝大部分：配置、API 与登录、`veer` 命令、内核和用户态数据面、插件宿主 |
| `crates/veer-*` | 守护进程依赖的基础库，例如 `veer-ebpf`（加载 eBPF 程序）、`veer-store`（数据库）、`veer-managednet`（托管网络）、`veer-netservice`（DHCP 与路由通告）和 `veer-sys`（netlink 等系统调用） |
| `plugins/<id>` | 一个内置插件：manifest `plugin.json`、控制面 `src`、页面 `ui`，自带数据面的还有 `*.bpf.c` |
| `sdk/` | 插件 SDK：Rust crate、C 头文件、插件 worker、API 契约和页面 bridge 的类型。见 [PLUGIN.md](PLUGIN.zh-CN.md)，给 AI 编程模型的短指南是 [PLUGIN-AI.md](PLUGIN-AI.md) |
| `kernel/veer_kfuncs` | 可选内核扩展，见 [KERNEL.md](KERNEL.zh-CN.md) |
| `release.sh`、`bootstrap.sh`、`deploy.sh` | 发布构建、一键部署，以及它调用的安装脚本 |
| `scripts/` | 构建的各个部分、打包和发布检查；`*-box` 目录是在 Linux 测试机上运行的测试；`router-bench/` 在那里把 Veer 和其他路由方案作对比 |
| `third_party/` | 两个带有少量自有补丁的 Rust crate |
| `whmcs/forward` | WHMCS addon 插件 |

`internal/app` 以前存放 Go 版本的大部分代码，删除那些代码时，上面几个目录留在了原处。`ebpf` 目前不能移动：CI 还在运行 Go 版本的测试驱动，它按这个路径查找 eBPF 对象。Rust 代码的许多注释写着它移植自哪个 Go 文件，例如 `internal/app/api.go`；这些文件在历史里：`git show d136a63:internal/app/api.go`。

## 配置

完整示例见 [config.example.json](../config.example.json)。使用指南不再复制整份 JSON，避免示例配置和实际默认值漂移。

改完配置可以先检查再重启：`veer config check`（或 `--config FILE`）按 daemon 的方式读取配置，不改动文件，也不影响正在运行的服务。daemon 无法用它启动时报错退出，包括为面板指定的证书不存在或与私钥不匹配（相对路径先在二进制所在目录里找，再在配置文件旁边找；指定了 `--install-dir` 时只在该目录里找）；能启动但有不起作用的内容时逐条列出：拼错的配置项（会提示最接近的名字）、不存在的引擎名、超出范围而被替换的数值。daemon 启动时也会把这些写进日志（`config: …`）。以前版本留下、现在已无作用的配置项（如 `plugins_isolation`）只在检查命令里列出，可以删除；重新部署时脚本会自动去掉它。

关键字段：

- `web_bind`：Web UI / API 监听地址，默认 `127.0.0.1`
- `web_ui_enabled`：是否启用静态 Web UI；关闭后仍保留 `/api/*`、`/metrics`、`/debug/pprof/`、`/healthz`、`/readyz`
- `web_port`：监听端口
- `api_key`：API Key，既是 API 的 Bearer Token，也是网页登录用的密钥，所有操作（包括插件管理）都只需要它。以前版本的配置把它叫 `web_token`，照常读取，下次部署或 `veer token hash` 会改成新名字
- `api_key_sha256`：代替 `api_key`，只保存密钥的 SHA-256（64 位十六进制）；与 `api_key` 二选一，见下文“API Key 只保存 SHA-256”
- `web_auth_realms`：网页登录方式，`system`（宿主机账户）和 / 或 `token`（API Key）；没有这一项时只有 `token`。`deploy.sh` 新安装写为 `["system", "token"]`，见下文“网页登录”
- `web_session_idle_minutes` / `web_session_max_hours`：网页会话的空闲超时（默认 30 分钟，1–1440）和最长有效期（默认 12 小时，1–720）
- `web_admin_groups`：除 uid 0 外允许用系统账户登录的组，默认 `["sudo", "wheel"]`；`[]` 表示只允许 uid 0
- `web_root_login`：是否允许 uid 0 账户直接登录，默认 `true`
- `web_trusted_proxies`：可信反向代理的地址或网段（如 `["127.0.0.1", "10.0.0.0/24"]`）。只有来自这些地址的请求，才采信 `X-Forwarded-For`、`X-Forwarded-Proto`、`X-Forwarded-Host`
- `default_engine`：`auto`、`userspace`、`kernel`
- `kernel_engine_order`：Linux 内核引擎尝试顺序；省略时默认 `["tc"]`
- `max_workers`：用户态转发进程数，`0`（默认）按 CPU 核数，最少 3 个；规则和端口范围各占其中一部分，只有实际需要用户态转发的规则才会启动进程
- `drain_timeout_hours`：配置变化后，旧的用户态转发进程为已有连接继续保留的最长时间，默认 24 小时；连接都结束后提前退出
- `managed_network_auto_repair`：托管网络链路变化后的自动修复
- `plugins_enabled`：是否扫描并运行外部插件；默认关闭，必须手动设为 `true` 才会启动外部插件控制面；内置 `veer_core` 始终可见
- `plugins_dataplane_enabled`：是否允许外部插件进入数据面；默认关闭。开启后可使用按 priority 围绕 `Veer Core` 排序的 forward/reply TC 链、XDP Dispatcher 和原生 Netfilter Hook
- `plugins_min_sandbox_level`：插件托管进程（`process.start`）的资源限制要求，允许 `none`、`minimal`、`partial`、`full`；默认 `full`，无法建立 cgroup 限制时拒绝启动进程
- `plugins_remote_install_enabled`：已退役。无论它怎么设，插件都只能在主机上用 `veer plugin` 安装、升级、回滚和卸载；设置了它的旧配置照常加载，值为 `true` 时 `veer config check` 会警告
- `plugins_require_signed_packages`：是否要求插件包带可独立验证的 Ed25519 签名；默认开启。首次出现的发布者可直接在 `veer plugin install` 的审核中确认，无需预先维护信任列表；开发环境可显式关闭后审批未签名包
- `plugins_max_installed` / `plugins_max_staged` / `plugins_storage_limit_mb`：插件安装数、暂存数和插件持久状态总量上限；`plugins_repository_refresh_minutes` 控制启用插件时 TUF 元数据的后台刷新周期
- `plugins_enabled=true` 时，`lab` / `preview` / `stable` 插件可执行控制脚本；进入外部数据面（TC/XDP/Netfilter）仍需同时开启 `plugins_dataplane_enabled`；`deprecated` 插件始终禁用
- `plugins_dir`：运行时插件目录，默认 `plugins`
- `kernel_rules_map_limit`：内核规则 map 容量，`0` 表示自适应
- `kernel_flows_map_limit`：内核 flow map 容量，`0` 表示自适应：起始容量按主机内存定，再随规则数和活动连接数增长，增长上限也按内存定，见下文“map 自适应容量”。填了具体容量就按所填的建，不受内存大小影响
- `kernel_tcp_established_idle_timeout_seconds`：内核已建立 TCP flow 的空闲超时；`0` 表示按 IPv4/IPv6 flow map 的最高利用率自动选择，正数表示固定秒数。auto 在利用率达到 50% / 70% / 85% 时依次采用 6 小时 / 1 小时 / 10 分钟，低负载采用 24 小时；回落阈值分别为 45% / 65% / 80%，避免临界点抖动
- `kernel_nat_ports_map_limit`：内核 NAT 端口 map 容量，`0` 表示自适应：取 flow map 容量的一半。每个 NAT 映射都属于一条在 flow map 里占两项（去程、回程）的连接，一半容量就装得下 flow map 能容纳的全部连接，flow map 总是先满。如果 `kernel_flows_map_limit` 填得比本机的自适应上限还大，NAT map 自动增长时只到这个上限，应把两项都填上
- `kernel_nat_port_min` / `kernel_nat_port_max`：内核 Full NAT / Egress NAT 的端口池，默认 20000–65535。NAT 地址就是宿主自己的地址，宿主连接用的临时端口（`net.ipv4.ip_local_port_range`，Linux 默认 32768–60999）若也被 NAT 占用，回包会被当作 NAT 回程转给内网主机（Full Cone 的回程不看对端），宿主那条连接只能超时。所以内核 NAT 启动时从端口池里去掉宿主的临时端口范围，取剩下较大的一段，默认配置下实际使用 20000–32767；运行时视图 TC/XDP 引擎的 `nat_port_min` / `nat_port_max` 显示实际范围。端口池整个落在临时端口范围内时按配置使用并记录警告。临时端口范围只在启动时读取，修改后重启 Veer 生效；需要更多 NAT 端口时可以调小宿主的临时端口范围，或把端口池配置到它之外
  - 端口按对端共享：对称型 Egress NAT 和非透明（Full NAT）端口转发像 Linux nf_nat 一样按五元组占用 NAT 端口，同一个端口同时服务去往不同对端的映射（Egress NAT 的对端是目的地址和端口，端口转发的对端是后端）。端口池大小因此是每个 NAT 地址、每种协议下“到同一个对端”优先使用的端口数，默认配置下是 12768 个，不是所有映射合计的上限
  - 到同一个对端的端口池用完后，这两种 NAT 的 IPv4 TCP 和 UDP 连接像 Linux nf_nat 一样改用端口池以外的端口：先沿用客户端自己的源端口，条件是它不低于 1024、宿主上也没有会收到这个对端发往该端口的报文的 socket（连接、监听或绑定了该端口的 UDP socket）；不行（比如源端口本身就在端口池里、已被占用）就在端口池上方或下方不低于 1024 的端口里（取端口多的一侧，默认是 32768–65535），从这条连接的哈希选定的位置起顺序找 16 个（XDP 引擎 8 个），用第一个空闲且宿主 socket 没占用的；都不行才丢弃这条连接。所以到同一对端的并发连接不再止于端口池大小，单条端口转发规则（只有一个后端）也是如此。代价是这些端口多半落在宿主的临时端口范围里：映射存在期间，宿主自己恰好用同一个端口连同一个对端的连接，或者绑定在出口网卡上（`SO_BINDTODEVICE`，查找时看不到）的 socket，回包会被这条映射收走。这只在端口池用完时才会发生；Full Cone 不这样做
  - Full Cone 映射对所有对端开放，仍然独占端口：有共享映射的端口不会分给 Full Cone。端口上最后一条共享映射结束后，维护任务先把端口标为回收中，下一轮仍无映射才删除记录，之后端口才能分给 Full Cone。发往其他对端的连接也可能在用同一个 Full Cone 映射，所以它不随建立它的那条 TCP 连接一起结束：经过它的连接关闭过之后，最后一个包过去约 60 秒才删除（只有客户端关闭时至少 4 分钟），否则按平常的空闲时间。因此按默认端口池，一个 Full Cone 出口能长期承受的新建 TCP 连接约为每秒 200 条；不够时请调大端口池
  - 共享映射随它的 TCP 连接结束：两端都关闭，或者服务器拒绝连接时，立刻删除。对已建立的连接，只有 Egress NAT 客户端发来的重置包会立刻结束它。其他重置包的来源都可能是外网伪造的，而 Veer 不检查序列号（两端自己会检查）：收到这样的重置包后，它所声称的发送方再发一个包，连接就照常继续；在那之前，连接静默约 60 秒就会删除。真正被重置的连接在这段时间里仍占用端口、计入活跃连接，端口转发（包括透明转发和 IPv6）和 Egress NAT 都是如此。按默认端口池，这够到同一个后端每秒约 200 条以重置结束的连接；更多时端口池会用完，处理方式见上文
  - `kernel_nat_ports_map_limit` 同时决定端口记录表和共享映射表的容量，共享映射每条连接占一项；运行时视图的 `nat_map_entries` 统计映射数（独占端口加共享映射），见 API 文档
  - 降级到不认识共享端口的旧版本（热重启回旧版本）时，旧版本的孤儿清理会删掉共享端口的记录，之后可能把仍有共享映射的端口分给 Full Cone；在这些共享连接结束前，Full Cone 映射若访问同一对端，回包可能被交给共享连接。已建立的连接本身不受影响
- `kernel_ipv6_maps`：内核 IPv6 规则、flow 和 NAT map（`rules_v6`、`flows_v6`、`nat_ports_v6`、`nat_peers_v6`）是否从启动起就按容量建好，默认 `false`（按需）。关闭时，TC、XDP 引擎各自在没有 IPv6 规则期间把这几张 map 建成 1 项的占位 map，省下内存，周期维护也只走 IPv4 map；第一条 IPv6 规则到来时引擎重建一次，按正常容量建好 IPv6 map，不重启 daemon，已建立的 IPv4 连接照常保留（过程见 [KERNEL.md](KERNEL.zh-CN.md#ipv6-map-按需建立)）。设为 `true` 时 IPv6 map 始终按容量建好（旧行为）。启动时读取
- `kernel_maps_preallocate`：内核 flow 和 NAT map 是否在创建时就占好全部表项的内存，默认 `false`。关闭时，Linux 6.6 及以上的这些 map 只在连接加入一项时才为它取内存，并且一创建就是该内存档位的最大容量，见下文“map 自适应容量”；更早的内核始终预先占好。设为 `true` 保持旧版本的做法。启动时读取
- `kernel_receive_steering`：接收队列不够的端口收到的包是否分给各个 CPU 处理，默认 `false`，见下文“把收到的包分给多个 CPU”。启动时读取
- `kernel_tc_flow_cache`：TC 连接缓存，默认开启；只跑大量短连接时可设为 `false`，取舍见下文 Dataplane 一节
- `xdp_generic`：网卡驱动没有原生 XDP 时，允许 XDP 程序（XDP 转发引擎和 XDP 插件）以 generic 模式挂载，默认开启；设为 `false` 只允许原生模式。旧配置 `experimental_features` 里的同名项不再生效，部署脚本会删除它
- `device_table`：终端表，默认关闭。开启后 TC 数据面按 LAN 终端（MAC 地址）计数、限速和断流，接口见 [API.md](API.zh-CN.md#11-终端表接口)，设计见 [DEVICES.md](DEVICES.zh-CN.md)。启动时读取，改动后重启（热重启即可）生效
- `tcp_latency`：TC 数据面是否统计经 Egress NAT 出去的 TCP 连接的握手时延，按出口和终端分开，默认 `false`，见下文“连接建立要多久”。启动时读取
- `web_tls`：管理面使用 HTTPS，`deploy.sh` 新安装写为 `true`；配置里没有这一项时按 `false` 处理，所以升级前的配置继续用明文 HTTP。`web_tls_cert_file` / `web_tls_key_file`：自备证书和私钥（PEM，相对路径相对安装目录），两项须同时设置；不设时使用自签证书。见下文“管理面 HTTPS”
- `experimental_features`：实验特性开关，默认都应保持关闭，按需验证后再开

## 管理面 HTTPS

`web_tls` 为 `true` 时，管理面端口同时接受 HTTPS 和明文 HTTP，按连接的第一个字节区分：

- HTTPS 对所有客户端开放，支持 HTTP/2，最低 TLS 1.2。
- 明文 HTTP 只服务本机发起的连接（回环地址，或来源就是本机自己的地址），所以 `deploy.sh` 的 `/readyz` 探针、本机 WHMCS、本机反向代理都不用改。
- 本机上的中转会让远程客户端看起来像本机，所以以下本机请求也按远程处理（不带令牌的 `/healthz`、`/readyz` 除外）：
  - 带转发头（`Forwarded`、`X-Forwarded-*`、`X-Real-IP`）的请求，除非转发方声明客户端用的是 HTTPS（`X-Forwarded-Proto: https` 或 `Forwarded` 里的 `proto=https`）。在本机终止 TLS 的反向代理照常可用；Veer 站点的 HTTP 路由转来的明文请求不予服务。
  - Veer 自己有启用的 TCP 规则或端口段转发到管理面端口（目标是本机地址）时的所有本机明文请求：转发只搬运字节，管理面分不出哪个连接来自远程。这时本机客户端也要改用 `https://`，日志会写明是哪条规则。
- 远程的明文请求：GET/HEAD 用 308 跳到 https，其他请求返回 400，不在网络上明文接收令牌。跳转目标只用证书覆盖的 Host；Host 不在证书里时跳到客户端实际连接的地址，那是回环地址时不跳转，直接返回 400。

没有配置 `web_tls_cert_file` 时，Veer 第一次启动在安装目录的 `tls/` 下生成自签证书（ECDSA P-384，SHA-384 签名，有效期 10 年，私钥 0600），包含 localhost、回环地址、主机名、`web_bind` 和当时各网卡的地址。证书生成后保持不变，重启和升级后指纹不变，客户端可以固定它；只在过期、文件损坏或执行 `veer tls regenerate` 时重新生成，指纹随之改变。浏览器首次访问会提示证书不受信任，请与 `veer tls fingerprint` 输出的 SHA-256 指纹（部署结束时也会打印）核对后继续。WHMCS 等远程 API 客户端改用 `https://` 地址；使用自签证书时需开启其跳过证书校验选项，或把证书导入客户端的信任库。

2026 年 12 月之前生成的自签证书是 ECDSA P-256。升级不会替换它（替换会改变指纹），启动日志会提示；要换成 P-384，执行 `veer tls regenerate` 后重启服务，再在浏览器和客户端里接受或固定新指纹。背景：2026 年 12 月 NSA 建议的曲线只保留 P-384 和 P-521，Chrome 从 2027-03-15 起不再信任使用 P-256 的 CA 密钥，并建议服务器也把自己的密钥换掉。新证书可以在旧版本（包括 v0.4.2）上照常使用。

管理面的 TLS 密钥交换只提供 X25519MLKEM768（X25519 与 ML-KEM-768 的混合方案，可抵御“先录下流量、日后再解密”）和 P-384。主流浏览器、Go 1.24 及以上、OpenSSL 3.5 及以上会用混合方案；其他客户端只要支持 P-384 即可连接（TLS 1.3 下多一次往返）。只支持 X25519 或 P-256 的客户端无法连接。

自备证书（例如 ACME 签发）时设置 `web_tls_cert_file` 和 `web_tls_key_file`；文件更新后约 30 秒内自动换用新证书，不用重启。证书链里有 ECDSA P-256 密钥时，启动和换证书时日志会提示：签发它的 CA 用 P-256 密钥时，Chrome 从 2027-03-15 起会拦截，请换用 P-384 或 RSA 密钥的 CA（例如 Let's Encrypt 的 ECDSA 中间证书是 P-384）。`veer tls regenerate` 只用于自签证书，执行后需重启服务。

WebUI 的“设置”页显示正在使用的证书（指纹、名称、签发者、到期时间），可以下载证书（不含私钥）、重新生成自签证书，也可以上传自己的 PEM 证书和私钥。上传时先检查：私钥必须与证书匹配，证书必须在有效期内且可用于服务器。通过后存到 `tls/`，并写入 `web_tls_cert_file` 和 `web_tls_key_file`。在这里做的更改对新连接立即生效，不用重启。

## 网页登录

WebUI 有两种登录方式，由 `web_auth_realms` 决定：

- **系统账户**（`system`）：用宿主机的账户和密码登录，类似 PVE 的 `root@pam`，登录后身份显示为 `root@system`、`alice@system`。
- **API Key**（`token`）：输入 API Key（`api_key` 里的那个，或 `api_key_sha256` 对应的那个密钥），身份显示为 `token`。

`deploy.sh` 新安装写入 `["system", "token"]`；升级已有安装时，没有这一项的配置写成 `["token"]`，行为和以前一样。用 `WEB_AUTH_REALMS=system,token` 重新部署，或改配置后重启，即可开启系统账户登录。脚本和集成用 `Authorization: Bearer <api_key>` 调 API，不受登录方式影响。

**系统账户**

- **谁能登录：** uid 0 的账户，以及 `web_admin_groups`（默认 `sudo`、`wheel`）的成员。组成员按 `/etc/group` 的成员列表和账户的主组判断，不解析 sudoers。`web_root_login: false` 时禁止 uid 0 账户直接登录，管理员用自己的账户登录。
- **连接要求：** 只在 HTTPS（`web_tls`）或本机回环连接上接受系统账户密码。前面有反向代理时，把代理地址写进 `web_trusted_proxies`，代理用 `X-Forwarded-Proto: https` 声明客户端用的是 HTTPS，`X-Forwarded-For` 给出客户端地址；不在列表里的来源发来的这些头一律忽略。代理到 Veer 这一段由部署者保护：放在同一台主机或受信网络里；开着 `web_tls` 时远程代理必须用 HTTPS 连 Veer。本机上的代理不在列表里时，带转发头的回环请求不算本机访问；Veer 自己有规则把管理面端口转发出去时，本机明文连接也不算。条件不满足时登录页把“系统账户”置灰并说明原因。
- **同机反向代理：** 和 Veer 在同一台主机上的反向代理必须二选一：
  - 写进 `web_trusted_proxies`，并发送 `X-Forwarded-For` 和 `X-Forwarded-Proto`；
  - 只对客户端提供 HTTPS，自己终止 TLS。

  对外用明文 HTTP、又不发转发头的本机代理（例如 nginx 默认不加 `X-Forwarded-For`），会让远程客户端在 Veer 看来是本机回环连接，系统账户密码就会经明文网络传输。Veer 无法分辨这种情况，只能由部署者避免。
- **校验方式：** 发布版是静态二进制，不链接 libpam。守护进程以 root 运行，直接读 `/etc/passwd`、`/etc/shadow`、`/etc/group`，用纯 Rust 实现校验 yescrypt（`$y$`，Debian 12 / PVE 8 / Ubuntu 22.04 起的默认）、sha512-crypt（`$6$`）、sha256-crypt（`$5$`）、md5-crypt（`$1$`，OpenWrt 常见）和 bcrypt（`$2a$`、`$2b$`、`$2y$`）。因此：
  - 只有 `/etc/shadow` 里的本地账户能登录；LDAP、SSSD、NIS 等账户不能登录。
  - PAM 里配置的策略不生效，包括 pam_faillock、pam_access、二次验证模块和密码复杂度要求。
  - 锁定的账户（`passwd -l`，哈希以 `!` 或 `*` 开头）、没有密码的账户（OpenWrt 默认的 root 就是这样）、按 shadow 字段已过期的账户（`chage -E`）和已过期或必须先修改的密码（`passwd -e`）都会被拒绝。网页不提供改密码；需要时在主机上用 `passwd` 修改。
- **RHEL 系：** `/etc/shadow` 权限为 `0000`，root 也需要 `CAP_DAC_READ_SEARCH` 才能读取。`deploy.sh` 检测到这种情况会给服务加上这项能力；它在服务冷重启后生效。读不到账户文件时，日志和登录页会说明。
- **登录失败：** 无论是密码错、账户不存在、不是管理员还是账户被锁，浏览器看到的都是同一句“用户名或密码错误”，原因只写进 Veer 日志（`journalctl -u veer`）。

**会话**

登录成功后服务端下发会话 Cookie（HttpOnly、SameSite=Strict，HTTPS 下带 Secure），浏览器不再保存密钥。浏览器会把这个 Cookie 发给同一主机名的每个端口，所以不信任的服务（转发出去的端口、站点）请用与面板不同的主机名打开，见 [API.md](API.zh-CN.md#网页登录与会话)。以前保存在浏览器里的密钥会在打开面板时自动换成会话并删除。

- **有效期：** 空闲 `web_session_idle_minutes`（默认 30）分钟没有操作，或登录满 `web_session_max_hours`（默认 12）小时，会话结束。面板的自动刷新不算操作。
- **重启：** 会话用安装目录下 `auth/session.key` 签名，重启和热重启后仍然有效。删除这个文件再重启，所有会话立即失效。
- **失效条件：** 登出会撤销会话；系统账户改了密码、被锁定、过期或移出管理组，API Key 会话在密钥轮换后，都会立即失效。
- **写操作：** 带 Cookie 的写请求要带登录时下发的 CSRF 令牌，并校验 `Origin`，详见 [API.md](API.zh-CN.md#网页登录与会话)。

**API Key 只保存 SHA-256**

`config.json` 可以不存密钥本身，只存它的 SHA-256（64 位十六进制）：`api_key_sha256` 代替 `api_key`，二选一。客户端、WHMCS 和网页登录照样使用密钥本身，服务端对收到的密钥算 SHA-256 后比较；配置里的哈希值不能当密钥用。部署脚本生成的密钥是 32 位随机字母数字，SHA-256 足以防止从哈希反推；自己指定的密钥要足够长且随机，否则配置泄露后可以被离线穷举。

- **新安装：** `deploy.sh` 只写 SHA-256，密钥在部署结束时于终端显示一次。
- **已有安装：** 升级保持原来的写法，不会自动转换。需要时在主机上执行 `veer token hash`：把配置里的明文密钥换成 SHA-256，密钥本身不变，客户端不用改；执行前确认密钥已在别处保存，之后本机不再保留它。
- **忘记密钥或需要轮换：** `veer token reset` 生成新的随机密钥，只保存它的 SHA-256，并只打印这一次；用旧密钥的客户端要换成新的。
- 两个命令默认修改 `veer` 所在目录的 `config.json`（`--install-dir`、`--config` 可改），只改密钥那一项（以前版本的 `web_token` 写成 `api_key`，残留的插件管理员令牌被删除），其余内容和顺序不变，都在 `systemctl restart veer` 后生效。改写法或换密钥后，用 API Key 登录的网页会话需要重新登录。
- 这只防止 `config.json` 单独外泄（贴出配置、截图、配置备份）时泄露密钥。同目录的 `auth/session.key` 是会话签名密钥，`*.veer-secrets.key` 是插件密文的加密密钥，它们必须能直接使用，不能换成哈希；整个安装目录的备份仍应按敏感数据保管。
- 改名之前的版本只认识 `web_token` / `web_token_sha256`，v0.4.2 及以前只认识 `web_token`。降级前把 `api_key` 改回 `web_token`（或把 `api_key_sha256` 改回 `web_token_sha256`）；`deploy.sh` 的自动回滚会自己恢复旧配置。

**只读 Key**

只需要查看的监控和脚本不必使用 API Key。`veer token create 名称`（或面板的“设置 → 常规与访问”）会创建一个 Key，它只能读取状态、统计和配置列表（包括 `/metrics`）：不能更改任何内容，不能登录面板，也拿不到备份和插件记录。每个 Key 有自己的名称，用 `veer token revoke 名称` 单独吊销；`veer token list` 列出全部。

- Key 只在创建时显示一次，主机上只在 `auth/read-only-keys.json` 保存它的 SHA-256。创建和吊销立即生效，不用重启，也与 API Key 无关。
- 备份不包含只读 Key。迁移到其他主机后请重新创建。
- 它读到的内容仍然能看出网络的情况（地址、终端、规则）。完整清单和返回值见 [API.md](API.zh-CN.md#只读-key)。

**只读模式：** `veer readonly on` 让面板和经网络的 API 只能读、不能改（写操作返回 `423`，面板左下角显示“只读”），需要修改时 `veer readonly off`，或 `veer readonly off --for 30m` 临时放开、到时自动恢复。主机上的 `veer` 命令不受影响。详见 [API.md](API.zh-CN.md#只读模式)。

**本机命令行：** daemon 在安装目录下提供只给 root 用的 `api.sock`，`veer rule|site|range|egress-nat|network|reservation|ipv6 list|show|add|update|delete|enable|disable`、`veer plugin list|enable|disable|action|logs|records`、`veer show ...`、`veer flows evict`、`veer drops` 和通用的 `veer api [METHOD] PATH` 都通过它工作，能做面板能做的大部分事情。详见 [API.md](API.zh-CN.md#本机-api-socket-与命令行)。

**限速与日志：** 网页登录失败和错误的 Bearer Token 按客户端共用一组限速（每分钟 10 次；IPv4 按地址，IPv6 按 /64 前缀），在校验之前计数，并发请求也绕不过去；错误的只读 Key 另有自己的限速。成功、失败、登出都写入日志，格式便于 fail2ban 匹配（`auth: login failed client=<地址> ...`），日志不含密码，用户名里的空格、引号等字符会被替换。过滤规则示例见 [API.md](API.zh-CN.md#日志)。

## 备份与恢复

WebUI 的“设置”页和 `veer backup` 命令可以把一台主机的全部配置存成一个文件，再恢复到本机或另一台主机。两者生成的文件相同。

```bash
veer backup create                        # 在当前目录生成 veer-backup-<主机名>-<时间>.tar.gz
veer backup create --include-secrets      # 同时包含令牌、插件密码和面板证书
veer backup restore backup.tar.gz         # 检查文件，服务下次启动时生效
veer backup status                        # 是否有恢复在等待，上一次恢复的结果
veer backup cancel                        # 取消等待中的恢复
```

- **包含什么：** `config.json`、数据库的一致副本（daemon 运行中即可生成），以及插件的文件和状态。插件程序包、主程序和受信任的发布者列表不在里面：恢复不会安装任何程序。缺少的插件事后重新安装即可，数据已经在了。只读 Key 也从不包含在内，恢复时本机已有的只读 Key 保持不变。
- **密钥需要主动勾选：** 默认会从 `config.json` 里去掉 API Key，不带面板证书和插件密码的加密密钥，插件保存的密码在别的主机上无法读出。使用 `--include-secrets`（面板上的勾选框）时，在新主机上恢复后不用重新输入任何内容。这样的文件要像密码一样保管。
- **Veer 运行时不会替换任何东西。** 面板先显示这份备份会改变什么（规则、网络、插件及版本，以及来自其他主机或更新版本等提醒），并要求确认；然后把当前状态存到安装目录的 `backups/`（保留最近三份，含密钥，可在同一页面下载或恢复），检查并解包备份，再重启服务，在打开数据库之前换上新状态。如果 Veer 连续两次用它启动不了，会自动换回原来的状态，`veer backup status` 和面板会写明原因。恢复属于冷重启，已建立的连接会中断。用命令行恢复时，要等你重启服务才生效：这段时间里对规则、网络和插件数据的改动同样会被替换，也不在保存的状态里，所以请尽快重启。
- **本机保持不变的内容：** 面板的地址、端口、登录方式、令牌和证书（可以选择一并恢复，命令行为 `--panel-access`），插件目录和插件安装策略，日志和审计日志。面板会显示恢复后的地址；会把你挡在外面、或端口已被其他程序占用的设置不会被采用。
- **恢复到接口名不同的主机：** 规则、网络和插件里写的仍是原主机的接口名，不会自动改名，恢复后请自行更正。备份之后才建立的接口和地址会保留到下次重启主机。
- **Veer 已经无法启动时：** 停止服务，在命令行恢复。这时 `config.json` 必须能读：`veer config check` 会指出问题，也可以换成一个内容只有 `{}` 的文件，再运行 `veer token reset` 生成新的 API Key（使用 `--panel-access` 时会换成备份里的）。这样的文件里没有可保留的面板设置，所以不带 `--panel-access` 时，恢复后的面板在 `127.0.0.1:8080`，走 HTTP。如果数据库已损坏，先把 `forward.db`、`forward.db-wal` 和 `forward.db-shm` 移到别处，恢复就只保存其余的当前状态。完成后再启动服务。
- 备份只能由使用同一种存储的版本读取：SQLite，或[嵌入版](EDITIONS.zh-CN.md)的文件存储。

## Dataplane

Veer 有三条主要 dataplane：

- `userspace`：兼容面最广，作为最终回退路径；[裁剪过的构建](EDITIONS.zh-CN.md)可以不带它，只由内核转发
- `tc`：当前推荐的 Linux 内核主线路径
- `xdp`：路径更短，但对网卡、bridge/veth/tap、attach mode 更敏感

引擎选择：

- `default_engine = userspace`：全部走用户态
- `default_engine = kernel`：优先内核态，失败后按规则回退
- `default_engine = auto`：自动选择可用路径
- Linux 下会按 `kernel_engine_order` 尝试内核引擎

内核暂时转发不了的规则和端口范围（例如接口被删掉、后端的地址还没学到）先由用户态进程接手。原因消失后自动回到内核：网卡或地址变化后几秒内，其他原因（例如路由）最迟约 30 秒。换到内核时，用户态进程手里的已有连接会断开，重新连接后就走内核。

用户态转发有进程级资源保护：Linux 的监听数和同时处理的 TCP 连接数分别限制为 `min(1024, RLIMIT_NOFILE / 8)`，以保留后端连接和控制通道的文件句柄空间。范围的 TCP+UDP 每端口占两个监听名额；超过预算的内核回退会报告错误，不会继续创建大量 socket。内核 flow 容量不受这一用户态限制影响。

进入内核态通常需要：

- Linux 上具备 eBPF/TC/XDP 能力
- 规则的入口接口和出口接口可解析
- 后端地址和出接口可达
- Full NAT / Egress NAT 可得到可用源地址，或显式配置 `out_source_ip`
- 规则类型在当前内核路径支持范围内

TC 与 XDP 选择建议：

- `TC` 更适合 bridge、tap、veth、PVE 等宿主机场景
- `XDP` 可用但应按目标拓扑单独验证
- `xdp_generic` 默认开启：XDP 转发引擎在 veth 和 bridge 成员口上优先用 generic 模式，其他接口先试原生模式；用了 XDP 转发引擎、网卡又没有原生 XDP 时，会以 generic 模式挂载，而不是退回 TC。只想在原生 XDP 网卡上用 XDP 时设为 `false`
- `bridge_xdp`、`kernel_tc_*` 系列开关都属于实验路径
- 开启 `device_table` 或 `tcp_latency` 时 Egress NAT 不交给 XDP 引擎，回退到 TC（两者都只在 TC 引擎上），运行时视图的回退原因里写明
- 透明端口转发回退到 TC 时，XDP 引擎把其后端所在接口的 Egress NAT 也留给 TC：后端直接回复访问者的地址，不认识这条连接的 XDP Egress NAT 会丢弃这个回包

终端表（`device_table: true`）：TC 数据面按 MAC 地址区分 LAN 终端的上网流量，包括经 Egress NAT 的 IPv4 和由内核路由的 IPv6，每个终端上行、下行各计字节、包数和丢包数，可以分别限速（超出的包丢弃）或整体断流。LAN 接口是 Egress NAT 条目的 `parent_interface`，daemon 跟着这些接口的邻居表登记终端；计数只在接口查询时读取，策略变更和 daemon 退出时写入数据库，空闲时没有周期任务和磁盘写入。端口转发、终端与路由器本机之间的流量、局域网内部的流量和 XDP 引擎上的流量不在范围内。范围、开销和限制见 [DEVICES.md](DEVICES.zh-CN.md)。

后端在 Egress NAT 之后、经用户态透明代理访问时（透明共享建站，以及走用户态的透明规则和范围），宿主会以客户端的地址去连后端，后端的回包因此发往客户端的地址。TC 路径在新建 NAT 映射之前检查本机是否已有这条连接的 socket：只有本地地址正好是该目的地址、对端正好是该来源的 socket 才算。命中时把包交给宿主协议栈，再由透明代理的策略路由送到 socket，不做转换。监听通配地址的服务（例如 `0.0.0.0:53`）不受影响，虚拟机自己的出站流量照常转换。虚拟机新建 TCP 连接的首包是 SYN，不做这次查找，只有非 SYN 的 TCP 首包和新的 UDP 流才查。XDP 路径没有这项检查。

用户态的规则、端口范围和共享站点从宿主的地址访问时：

- 监听：`in_ip` 是具体地址的规则和端口范围、`listen_ip` 是具体地址的共享站点，监听只绑定这个地址，不再绑定入口网卡，所以从任何网卡来的连接都能用，包括 Egress NAT 后的虚拟机（回环访问）、路由进来的网段和 VPN 客户端。地址为 `0.0.0.0`（站点未填 `listen_ip`）时仍只在入口网卡上监听。另一个网卡上有规则、端口范围或站点用了重叠的端口和地址（例如在别的网卡上监听 `0.0.0.0` 的同一端口）时，这条仍绑定入口网卡，因为内核只能靠网卡区分这两个监听；判断不分引擎，覆盖所有启用的条目，规则改走内核或用户态时结果不变。入口网卡是备用上行时也仍绑定：它有自己的默认路由，但从这个地址出去的默认路由走另一张网卡（例如多 WAN 按 metric 排序的第二条线路），不绑定的话回包会从主线路发出、到不了客户端；这时虚拟机不能经这个地址回环访问。配了按源地址的策略路由、回包本来就走这张网卡时则不受影响。
- 透明转发连后端：访问者和后端在出口网卡的同一网段时（例如同一网桥上的虚拟机经公网地址访问另一台），改用宿主的地址连后端，后端看到的是宿主地址，与内核的回环访问一致；否则后端会直接回复访问者，连接建立不起来。其他访问者照常以自身地址透明连接。透明连接只在到后端的路由不经过 `out_interface` 时才绑定出口网卡；绑定出口网卡的 socket 在网桥端口上查不到，后端在 Egress NAT 之后时回包会被当成虚拟机的新连接。

后端是宿主自己的地址（`127.0.0.0/8` 或宿主任一网卡上的地址）的规则和端口范围不走内核转发，自动由用户态连接本机服务；内核路径会把包从网卡发出去，到不了本机服务。这类转发不能用透明模式：本机服务会按普通路由把回包发往访问者的地址，回不到转发本身，API 拒绝这样的规则、端口范围和站点。宿主自己访问内核转发的端口、以及从没有挂内核转发的网卡进来的访问（路由网段、VPN 客户端），内核转发看不到，不支持。

Egress NAT 只转换发往外部的包。发往本机地址，以及发往本机其他网卡直连网段（例如另一个托管网络里的虚拟机）的包，交给内核按路由表转发，对方看到的是虚拟机自己的地址；TC 和 XDP 路径相同，单独选了 VPN 等出口的子接口也一样。出口网卡（任一 Egress NAT 的 `out_interface`，以及它所在的网桥或父接口）上的直连网段照常转换；同一网段同时出现在出口和其他网卡上时按出口处理，网段嵌套时以最长前缀为准。只认网卡地址对应的直连网段，经静态路由才能到达的内网仍然转换。同一网桥内的虚拟机互访由网桥二层转发，本来就不经过 NAT。出口暂时不可用、Egress NAT 保留匹配条件丢包时，发往本机和这些网段的包照常放行。网段清单和本机地址清单一起在规则同步时更新，最多 1024 个网段，写入失败时清空并记录日志，此时发往这些网段的包恢复为照常转换。这项检查只在连接的首包、FIN/RST 和每秒一次的完整处理时做，一条短连接约 3–4 次；测试机上每次多一次前缀表查询约 22 ns，约占短连接 BPF 时间的 0.5%，长连接每包开销不变。

VLAN 的帧（802.1Q 或 802.1ad，ID 不为 0）先经过下层接口，再到 VLAN 自己的接口。端口转发、Egress NAT、终端表和选出口的插件在下层接口上都不处理它们，VLAN 接口有自己的规则时在那里处理。ID 为 0 的标签只表示优先级，不影响处理。网卡已经去掉的标签（`rx-vlan-offload`，通常是开的）XDP 引擎看不到，所以在 XDP 引擎上，下层接口的规则也会处理发往它的地址和端口的 VLAN 帧；在意这一点时请用 TC 引擎。

TC 路径中，Egress NAT（对称和 Full Cone 两种类型）已建立连接的去程，以及 Egress NAT / Full NAT 的回程，在本方向 1 秒内完整处理过一次后，后续普通包（不含 SYN、FIN、RST）只做地址转换，并按本方向上次路由查找得到的下一跳直接发出，不再逐包查询反向会话和路由表。每条活动连接每秒至少完整处理一次，并重新确认下一跳和目标是否已成为本机地址，因此路由、邻居或本机地址变化最多约 1 秒后生效。

Egress NAT 的出口是不做 ARP 的以太网设备时（VPN 插件的 `veervpn*`/`veerwg*` 边界、`veerwan`、关掉 ARP 的 veth），TC 路径不再逐包查路由：这类设备发出的帧，源和目的 MAC 都是设备自己的地址，路由表里通常也没有经它通往目的地的路由。没有设置 `redirect_mode` 的规则对这类出口自动按 `prepared_l2` 发送，即用出口自己的 MAC 改写后直接重定向，与内核邻居解析的结果相同。两种 NAT 类型都适用，连接缓存也因此能记录这类出口的去程。以前这类出口的每个去程包都要做两次必然失败的 FIB 查找，再回退到 `bpf_redirect_neigh`，由内核逐包重新查路由；Full Cone 规则连显式的 `prepared_l2` 也不生效。上行长度检查也查不到经出口的路由，这一结果和下一跳一样记在 L2 缓存里，每条连接每秒完整处理时重新确认；这类出口的包照旧不按长度拦截。测试机上（MTU 1500、关闭 GRO，dummy 出口经 tc mirred 模拟隧道）长连接上传：去程每包 BPF 时间约 1320 ns → 约 300 ns，与普通 veth 出口相当；路由器每包总开销约 2710 ns → 约 1120 ns（其中约 150 ns 是模拟隧道本身），单流吞吐约 2.2 → 3.5 Gbit/s；约 8 个包的短连接 BPF 时间约 25.6 → 17.5 µs。关闭连接缓存时每包约 1360 ns → 约 490 ns（同一轮测量中普通 veth 出口约 440 ns）。普通出口的开销不变。

Egress NAT 的 `protocol` 含 `icmp` 时，ICMP 回显请求和应答以标识符代替端口做转换，30 秒没有流量即回收。不论 `protocol` 是否含 `icmp`，TC 路径都会双向转换关于已有 Egress NAT 连接的 ICMP 差错（目标不可达，含需要分片；超时；参数问题）：上游发往 NAT 地址的差错改回内网主机，包括外层目的地址、差错里引用的原始包的源地址和端口，以及各层校验和，使路径 MTU 发现、traceroute 和 UDP 端口不可达对内网主机生效；内网主机发出的差错改成 NAT 地址后从规则的出口发出。只处理不带 VLAN 标签的以太网帧；经 L3 出口（如 WireGuard）的差错和 Full NAT 端口转发的差错仍交给内核。

出口 MTU 小于 LAN（PPPoE、隧道）时，TC 路径的 Egress NAT 去程在转换之前检查包能否不分片地发出，GSO 包按分段长度算。带 DF 的包原样交还内核协议栈，由协议栈像普通路由器一样回复 ICMP“需要分片”，客户端的路径 MTU 发现因此生效，TCP 不会卡死；不带 DF 的包直接丢弃，因为 TC 无法在 NAT 之后分片，交给协议栈又会不经 NAT 发出。IPv4 数据报分片后只有首片带端口：Egress NAT 双向和 Full NAT 经 FIB 转发的包，首片照常转换并记下去向，同一数据报的后续分片（地址、协议和 IP ID 相同）5 秒内按同样的地址转换发出；首片被丢弃（包括因为出口不可用）时，后续分片一并丢弃，不会以内网地址出现在外网；首片因为太长交还协议栈时，后续分片也交给协议栈。后续分片先于首片到达时仍交给协议栈。运行时视图 TC 引擎的 `diag_pmtu_to_stack`、`diag_oversize_drop`、`diag_fragment_forwarded` 分别统计这三种情况。

在 Linux 5.11 及以上内核中，TC 程序用粗粒度单调时钟记录连接时间，精度为一个时钟节拍（通常 1–10 毫秒），省去了虚拟机中每包读取时钟源的开销；更老的内核仍使用精确时钟。

在 Linux 6.6 及以上内核中，TC 核心程序（包括插件 pipeline）通过 tcx 挂载，不再经过 clsact 下的 cls_bpf 过滤器链，每个包少一次分类器遍历。tcx 程序先于网卡上所有 cls_bpf 过滤器执行；插件直接挂载的 TC 过滤器仍是 cls_bpf，执行顺序和以前一样排在核心程序之后；XDP 插件 Hook 在没有原生 XDP 的接口上运行的 `tc_fallback` 程序例外，它跟随核心的挂载方式排在核心之前（见 [PLUGIN.md](PLUGIN.zh-CN.md)“TC 兜底”）。tcx 不支持 `TC_ACT_STOLEN`，插件接管数据包后应返回 `veer_tc_consumed()`，见 [PLUGIN.md](PLUGIN.zh-CN.md)。`experimental_features` 中的 `kernel_tc_legacy_attach` 可强制使用 cls_bpf。运行时视图中 TC 引擎的 `attachment_api` 字段显示当前挂载方式（`tcx` 或 `cls_bpf`）。热重启时新进程接管已挂载的 tcx 程序并原子替换；在两种挂载方式之间切换时，先挂上新程序，再移除旧的挂载。

顶层配置 `kernel_tc_flow_cache` 控制 TC 连接缓存，默认开启，设为 `false` 关闭：核心程序把已建立连接的一个方向怎样发出（下一跳的网卡和 MAC、可直接发出的最大长度）记在这个方向的连接表项里；之后这个方向的普通包在 TC 分派程序入口查到连接表项，就直接改写并转发，跳过规则查找、FIB 和其余处理。缓存的连接有三类：Egress NAT（对称和 Full Cone，去程和回程）；Full NAT 端口转发（IPv4 和 IPv6，去程和回程，去程的记录同时记下要转去的后端地址和端口）；透明端口转发（IPv4，去程和回程）。透明转发的一条连接只有一个按回程建的表项，记录属于回程；去程不写记录，分派程序每个包现查规则，再按规则找到这个表项，表项在 1 秒窗口内就直接改写并转发，跳过其余处理，下一跳用规则自带的，或 1 秒内由 FIB 确认过的。缓存不单独挂程序，也不另建一张表，还没有记录的包只多查一次连接表（透明转发的去程是一次规则和一次连接表）。核心程序在同一个 1 秒窗口内也复用这条连接完整处理时由 FIB 解析的下一跳，不再逐包查 FIB；关闭缓存时这一点不变。记录和该连接的 1 秒快路径窗口一起过期，所以每条连接每秒仍至少由核心程序完整处理一次，路由、邻居和本机地址变化的生效时间不变。旧配置写在 `experimental_features` 里的同名开关仍然有效（顶层配置优先），`deploy.sh` 升级配置时会把它移到顶层；两处都没有写的配置按默认开启。

- **取舍**：分派程序先为每个可缓存的包查一次连接表，还没有记录的包随后照常走完整路径。测试机上（MTU 1500、关闭 GRO），长连接每个包在路由器上的 BPF 时间从约 400 ns 降到约 260 ns；一条约 8 个包的短连接多花约 2–4% 的 BPF 时间，路由器每包的总开销和每个忙碌核心的建连速率相差都在 3% 以内，处于测量误差范围。关闭时除了连接表项多占的内存（见下）没有可测到的开销。回程程序查到的表项属于另一个方向，或没有这条连接时，包不会是回程包，直接放行，不再走完整的回程检查；LAN 口同时有端口转发时，从 LAN 出去的每个包因此少约 140 ns（回程程序约 370 → 220–270 ns）；这个口的最后一条端口转发删掉、它的连接也清掉之后，回程程序随之卸载。端口转发：已建立的 TCP 流，两种规则两个方向的包几乎都由分派程序直接发出。测试机上与去程每个包走核心程序相比，规则直接指向网桥成员端口时，Full NAT 去程每个包的 BPF 时间约 780 → 380 ns（4 条流满速约 3.3 → 3.8 Gbit/s），透明转发去程约 490 → 430 ns；下一跳要靠 FIB 的透明转发去程，每个包约 500 → 330 ns。透明转发走不了这条路的包（首包、关闭连接、每秒一次的完整处理）每个多花约 60–190 ns，所以很短的连接收益有限：按一条 UDP 连接两个方向的 BPF 时间算，一问一答时透明规则约多 7%、Full NAT 没有差别，4 个来回以上两种都少约 3–7%。下载、代理、视频等长连接大流量收益明显；只跑大量短连接时收益很小，可以关闭省下这部分开销。
- **只缓存**：不带 VLAN 标签的 IPv4 TCP/UDP 包，以及不带扩展头的 IPv6 TCP/UDP 包；SYN、FIN、RST 总是交给核心程序，FIN/RST 同时作废这条连接两个方向的记录。记录只用于和写入时从同一个网卡进来、目的 MAC 也相同、长度不超过下一跳已验证长度的包，Full Cone 的去程还要求目的地址相同；其他包交给核心程序检查，下一跳接受更长的包后记录的长度上限随之放宽。运行时视图 TC 引擎的 `diag_flow_cache_hit` 统计直接从记录发出的包数。
- **网桥后面的下一跳**：下一跳在网桥后面时（例如回程发往 `br-lan` 下的客户端），FIB 给出的出口是网桥，包发到网桥后还要走一遍网桥的发送路径才排到成员端口上。记录里写的是网桥转发表为这个 MAC 学到的成员端口，之后的包直接从端口发出。守护进程跟随内核的转发表事件维护一张（网桥，MAC）→ 端口的表（最多 16384 项，按需分配），每次 reconcile 之后、网桥或端口变化时以及每 30 秒整体核对一次；表里没有的下一跳照旧经网桥发出，客户端换到另一个端口时所有记录立即作废。端口转发发往网桥后面的后端时：规则生效时网桥已经学到后端的，规则本身就指向成员端口，去程的记录和透明转发的去程直接用规则给出的端口和 MAC，不查 FIB；生效时网桥还没学到的（例如开机时后端还没发过包），规则指向网桥，直到规则再次生效，这时 Full NAT 的去程由记录直接发往端口，透明转发的去程每个包按同一张表直接发往端口（IPv4）。测试机上这四种情况各约 1.2–1.4 万个去程包，经网桥发送路径的不超过 3 个。守护进程还订阅内核的 TC 事件：已知网桥上的 root qdisc 被添加、替换或删除时立即核对一次（不等 30 秒），Veer 自己在 clsact 上挂程序和过滤器不触发核对。只对同时满足这些条件的网桥生效：没有开启 VLAN 过滤和 STP，网桥设备上只有默认 qdisc，出口方向没有过滤器或程序（给网桥做了整形，或有插件在网桥出口挂了钩子时保持原路径）；成员端口须为 up、处于 STP 的 forwarding 状态、本身不是网桥、MTU 不小于网桥。不满足时日志写明是哪个网桥和原因。装了 veer_kfuncs 1.3.0 时，开启 VLAN 过滤或 STP 的网桥、网桥上的 802.1Q 设备也直达端口：由内核解析成员口和 VLAN 标签，只发往处于 forwarding 状态的端口，端口被阻塞或站点换口后 1 秒内改道，见 [KERNEL.md](KERNEL.zh-CN.md)“网桥路径”。直接从端口发出的包不经过网桥出口方向的 ebtables / nft bridge 规则，也不计入网桥设备自己的发送计数、在网桥设备上抓包也看不到（成员端口的计数和抓包照常），这与固定后端的端口转发一直以来的行为相同。LAN Core 的“LAN 流量”卡片因此按成员口求和（1.5.5 起）。
- **流量统计**：开启 `kernel_traffic_stats` 时缓存照常使用，从记录发出的包和核心程序处理的包一样，把 TCP/UDP 负载字节计入规则的入、出流量；新建和关闭连接的计数本来就由核心程序完成。测试机上开着流量统计时，长连接每个包在路由器上的总开销约从 790 ns 降到 630 ns，计数和线上实际的负载字节完全一致。
- **不使用缓存**：入口挂了插件钩子的网卡（进来的包不写记录，插件钩子看到每个包），声明了 `flow_cache: "new_flows"` 的钩子除外：这类钩子只看缓存没有接手的包（新连接、SYN/FIN/RST、每条连接约每秒一个包），只有它们时网卡照常使用缓存，见 [PLUGIN.md](PLUGIN.zh-CN.md)“只看新连接的 Hook”。开启了 `kernel_tc_reply_l2_cache` 或 `kernel_tc_redirect_neigh_fast` 时核心程序不写记录：两者让核心程序不经 FIB 解析下一跳，记不下下一跳。运行时视图顶层的 `kernel_tc_flow_cache` 是配置值，TC 引擎的 `flow_cache` 表示缓存是否生效，`flow_cache_disabled_by` 给出让它不生效的选项。
- **失效**：透明转发的去程每个包都现查规则和连接表项，规则变化和连接清理立即对它生效。其余方向在规则或插件钩子变化、用户态清理连接时，所有记录立即作废（递增代数即可，不遍历连接表），变化过程中正在处理的包写下的记录在 25 ms 后再作废一次。规则不变时的本机地址变化和核心程序的快路径一样，在 1 秒窗口内生效。热重启后新程序从新的代数开始，迁移过来的连接表项带的旧记录不再使用。
- **内存**：每个 IPv4 连接表项多 40 字节（64 → 104 字节），每个 IPv6 连接表项多 56 字节（112 → 168 字节）；按默认容量（每个地址族两组各 131072 项）IPv4 约多 10 MB、IPv6 约多 14 MB，不开启缓存也一样。另有两个各 16384 项的下一跳缓存（IPv4、IPv6）。从更早的版本热重启升级时，旧的连接表项按新布局复制过去，连接不断，见 [KERNEL.md](KERNEL.zh-CN.md#热更新预检)。

### map 自适应容量

`kernel_flows_map_limit` 和 `kernel_nat_ports_map_limit` 为 `0` 时，TC、XDP 引擎各自按主机内存决定 flow map 和 NAT map 的大小。起始容量较小（Linux 6.6 及以上默认一开始就是能扩到的容量，按连接取内存，见下文；设置了 `kernel_maps_preallocate` 时除外）；引擎重建时如果规则或活动连接很多，就按需成倍扩大，最多扩到该内存档位的上限：

| 主机内存 | flow map 起始容量 | flow map 最多扩到 | 此时能容纳的 NAT 连接 | 此时占用的内核内存：仅 IPv4 / 含 IPv6 |
| --- | ---: | ---: | ---: | ---: |
| 不到 384 MiB（标称 256 MB 的设备） | 16384 | 32768 | 约 1.6 万 | 9 / 22 MiB |
| 384 MiB 到不足 768 MiB（512 MB） | 32768 | 65536 | 约 3.3 万 | 18 / 43 MiB |
| 768 MiB 到不足 2 GiB | 65536 | 262144 | 约 13.1 万 | 73 / 172 MiB |
| 2 GiB 到不足 8 GiB | 131072 | 524288 | 约 26.2 万 | 146 / 344 MiB |
| 8 GiB 及以上，或内存未知 | 262144 | 1048576 | 约 52.4 万 | 292 / 688 MiB |

- Linux 6.6 及以上，flow 和 NAT map 只在连接加入一项时才为这一项取内存（`BPF_F_NO_PREALLOC`），设置了 `kernel_maps_preallocate` 时除外。这时引擎一创建就按“最多扩到”那一列的容量建 map；连接填进来之前只占哈希桶，每项 16 字节：从最小一档的 1 MiB 到最大一档的 32 MiB（仅 IPv4；在 2 到 8 GiB 这一档实测 16 MiB，预先分配的 map 起始是 36.5 MiB）。map 永远不需要靠重建扩容，也就没有新旧两份 map 同时占内存的时段。每条连接占的内存与装满的预先分配 map 相近：6.12 实测，带出口 NAT 的 IPv4 连接（两个 flow 项加一条 NAT 映射，按内核的分配尺寸向上取整）每条约 530 字节，预先分配是 584 字节；IPv6 flow 项从 272 字节取整到 512 字节，所以 IPv6 map 装满时比预先分配多占约一半。每个新表项的内存都要向内核的分配器取，所以连接的第一个包会慢一些：测试机上的 A/B，在新建的 map 上 3 万条新连接的突发，内核里每个包 7.0 µs，预先分配时是 5.0 µs（+41%），整个突发用时相同（0.14 秒）；已建立连接的包与预先分配时一样快（相差 3% 以内）；没有一项分不到内存。与预先分配的 v0.7.0 相比，处理第一个包的程序每条连接多用约 1 µs（出口 NAT 5.8 对 4.8 µs，full NAT 端口转发 5.8 对 4.9 µs），每秒新建连接数的差别在各轮的波动以内。新建连接比内存更要紧时，可以设置 `kernel_maps_preallocate` 保留更快的第一个包。内核分不出某一项的内存时，这条连接的第一个包像 map 满时一样被丢弃，并计入 `diag_map_alloc_fail`（见 [API.zh-CN.md](API.zh-CN.md)）。运行视图里有 `kernel_maps_on_demand`；`kernel_map_profile` 仍是内存档位
- 预先分配的 map（Linux 6.6 以前，或设置了 `kernel_maps_preallocate`）在创建时就占满它的内存，而不是随表项增加才占用，所以上限要按内存定：2026-12 之前所有主机的上限都是 1048576 项，大量连接涌入时可能把小内存设备的内存耗尽。表中是一个引擎的 flow map 和 NAT map 合计（内核 6.12 实测）。重建扩容后，旧 map 为其中的连接保留，两份内存同时占用；这些连接全部结束后，下一次重建或重启才释放旧 map。
- 这里的内存是内核扣除自身保留之后报告的数值：标称 256 MB 的设备约 230 MiB，512 MB 的约 480 MiB。最小的两档里规则 map 的起始容量也更小，为 2048 和 4096 项，而不是 16384：16384 项时，一个引擎的规则 map、IPv6 规则 map 和统计 map 在 4 核上合计约 9 MiB。规则变多时它们照常扩大，与其他主机相同。
- map 扩大之前，引擎会检查内核当前可用的内存（`MemAvailable`，所有内核版本都检查）：更大的 flow map 和 NAT map 放进去之后，还要剩下主机内存的 1/16（至少 32 MiB，最多 512 MiB）。放不下时 map 保持原大小，引擎显示为降级，带上 `map_growth_memory_pressure`，并说明差了多少内存（见 [API.zh-CN.md](API.zh-CN.md)），等内存够了再扩大。
- 填了具体容量就按所填的建，可以超过这些上限。主机内存够用、需要容纳更多连接时可以填大；想少占内存时，只填 `kernel_flows_map_limit` 就能让两种 map 一起变小。
- 这里的内存是内核报告的整机内存，识别不到容器或 cgroup 的更低限制，这类环境请直接填容量。
- 热重启时，flow map 和 NAT map 的大小和分配方式如果正是引擎想要的，就继续使用。否则（例如旧版本预先分配的 map，或旧版本扩到超过上限的 map）引擎另建新 map，旧的为其中的连接留在旁边（见 [KERNEL.zh-CN.md](KERNEL.zh-CN.md#flow-和-nat-map-何时继续使用)）。在那之前又重启一次时，两套 map 原样接管；等旧的一套排空后，引擎在下一次重建时或 map 空闲时重新创建（在此之前运行视图可能显示它们低于期望容量）。热重启回 v0.7.0 或更早的版本时，旧版本认为按连接取内存的 map 不兼容，会改用新建的 map（数据面冷启动），内核里的连接随之中断；那个版本的 `hot-restart check` 会给出 `cold`。

### 连接建立要多久

打开 `tcp_latency` 后，TC 数据面记下每条出站连接从 SYN 到应答它的 SYN-ACK 用了多久。这就是到服务器的往返时间，走的是连接实际用的线路，目标是用户实际访问的地方，不发任何探测包。统计按连接出去的接口分开；开着 `device_table` 时还按来源终端分开。

- 在哪里看：“终端”页面、`multiwan` 插件的 WAN 表、`GET /api/dataplane/latency` 和 `veer show latency`；其他插件用 `dataplane.latency.read` 读取。
- 显示什么：最近一到两分钟的连接数、一半连接不超过的时间（中位数），以及九成连接不超过的时间。时间按区间记录，每翻一倍分两个区间，所以数值可能差四分之一左右；它用来比较线路、发现线路变慢，不是精确测量。
- 用了一秒或更久的连接单独计数（`late`），不进入上面的时间：那时客户端已经重发过 SYN。这类连接很多，说明丢包或线路过载。被拒绝或一直没有应答的连接不计。
- 覆盖范围：经 Egress NAT 的 IPv4 TCP 连接，包括走出口目标的。IPv6、端口转发、UDP 和路由器本机的连接不统计。
- 走代理出口（`vpn_core` 的 TUN 接口）时，本机的核心自己应答 SYN，往往还没有连到服务器，所以这个时间只说明核心应答得多快，说明不了它后面那段路。由代理核心直接从内核接手的连接（`tcp_listener_port`）不统计。
- 开销：连接的第一个包用更精细的时钟，应答包加一次计数。其他包的开销不变；关闭时加载的程序与没有这项功能时相同。重启后重新开始计数，热重启也一样。

### 把收到的包分给多个 CPU

包在哪个 CPU 上收到，就在哪个 CPU 上转发。有多个接收队列的网卡会把连接分到各个队列，但只有一个队列的网卡（很多虚拟机和小主板都是）把所有的包交给一个 CPU；看不懂帧内容的网卡也一样：PPPoE 会话下面，多数网卡把所有的包放进一个队列。那个 CPU 跑满之后，别的 CPU 帮不上忙。

打开 `kernel_receive_steering` 后，Veer 在这些端口上打开内核的收包分配（RPS，`/sys/class/net/<port>/queues/rx-<n>/rps_cpus`），内核在驱动之后、转发程序运行之前按连接分包。单条连接始终在一个 CPU 上，不会变快。

- 哪些端口：有转发的接口下面的网卡，即网桥或 bond 的各端口、VLAN 的父接口，以及 `pppoe_client` 的 PPPoE 会话下面的物理口。一头通到别的网络命名空间的 veth 也算。每个 CPU 都有队列的端口保持原样，除非它在会话下面。
- 哪些 CPU：所有在线的；网卡所在内存节点的 CPU 多于一个时只用这些。
- 别人设过的掩码保留不动。Veer 自己设的，在端口不再使用时、正常停止时，以及关掉设置后的下一次启动时去掉；热重启保留。
- 代价：把包交给另一个 CPU 本身要花 CPU 时间，还要唤醒那个 CPU，所以只有一个 CPU 成为瓶颈时才划算。这就是它默认关闭的原因。
- 对驱动里的程序不起作用：native XDP 在它之前运行。TC 引擎和 generic XDP 在它之后。
- 仍有丢包、而大部分包还是一个 CPU 在收时，看 `/proc/net/softnet_stat` 的第二列：CPU 之间的队列能放 `net.core.netdev_max_backlog` 个包，默认 1000。

做了什么见 `GET /api/kernel/runtime` 的 `kernel_receive_steering_ports`（[API.md](API.zh-CN.md)）。

## 托管网络

托管网络有两种模式：

- `create`：由 Veer 动态创建 bridge
- `existing`：托管宿主机已有 bridge

当前能力：

- IPv4 DHCP
- IPv4 静态保留
- IPv6 `/128` 或 `/64` 分发
- 自动 Egress NAT；不同托管网络的虚拟机经网关互访时由内核路由，不做 NAT（见 [Dataplane](#dataplane)）
- 回环访问（hairpin / NAT loopback）：虚拟机可以通过宿主的公网地址和端口访问宿主转发出去的服务，包括转回同一网桥上另一台虚拟机的端口转发和端口范围
  - 范围：适用于 TC 内核引擎上、经 Egress NAT 出网的虚拟机，以及 IPv4 端口转发和端口范围。只要有 Egress NAT 规则就自动生效，不需要另外配置
  - 源地址：这类连接一律把源地址转换成端口转发出接口上的地址，对托管网络来说就是网关地址；透明转发也一样。否则后端会在同一网段内直接回复访问者，绕过宿主，连接建立不起来。外部访问照常保留真实来源地址
  - 虚拟机所在网桥自己的转发（入口网卡就是这个网桥，例如监听网关地址）不算回环访问，照常处理，透明转发保留虚拟机的地址
  - 计入原规则：回环连接计入原规则的统计，随原规则删除一并清理
  - 不支持的情况：XDP 引擎、IPv6。走用户态的规则、端口范围和共享站点由宿主协议栈监听，回环访问不经过这里，见 [Dataplane](#dataplane) 中的用户态说明
- 网桥学习保活：内核数据面在网桥端口上直接接管虚拟机的 IPv4 流量，网桥看不到这些帧，学不到虚拟机所在的端口，表项过了老化时间（默认 300 秒）就会失效，之后经网桥发给它的流量（Egress NAT 和回环访问的回包、转发到它的流量）会泛洪到网桥的所有端口。Veer 定期（老化时间的四分之一，最长 60 秒）让内核确认这些网桥上处于 stale 状态的邻居，内核向虚拟机发一个单播 ARP 或邻居请求，虚拟机的应答经过网桥，网桥据此重新学到端口
- 链路变更自动修复
- PVE `qemu-server` / `lxc` 配置识别
- PVE guest 链路识别与修复，覆盖 `fwpr*`、`tap*`、`veth*`；`firewall=1` 的 guest（与网桥之间隔着 `fwbr*`/`fwln*`/`fwpr*`）同样由网桥提供 DHCPv4、IPv6 路由和 RA，并且不让它的 `fwbr*` 应答网关的 ARP（`arp_ignore=1`），否则在没有开 `rp_filter` 的主机上（Debian 默认如此）guest 的 IPv4 会绕过 Veer 的 NAT

PVE 建议：

- 更推荐托管已有 bridge
- 动态创建的 bridge 不一定会被 PVE UI 当作可配置网络
- `create` 模式可以持久化到 `/etc/network/interfaces`，写入前会创建备份
- bridge 持久化面向 ifupdown/PVE 环境，不是通用网络管理器

## IPv6 分发

IPv6 分发用于给指定接口下发 `/128` 或 `/64`：

- `/128` 更适合精确分配给单个 VM 或接口
- `/64` 更适合让下游继续分发，但需要明确下游是否可信
- DHCPv6/RA 负责地址下发，不等于强制防伪造
- 如需强约束地址使用，应在链路层、bridge、hypervisor、nftables/TC 或上游路由策略上配合

## 运行时诊断

Web UI 的诊断页和 `GET /api/kernel/runtime` 可查看：

- 当前默认引擎与配置顺序
- TC/XDP active entries
- attach 状态和 attach mode
- map 占用、容量、自适应配置
- degraded / pressure / retry / self-heal 状态
- daemon 的 eBPF map 与程序占用的内核内存（`GET /api/kernel/memory`，按需读取）；内核已开启 `kernel.bpf_stats_enabled` 时还有 eBPF 程序的 CPU 占比、每秒次数和平均耗时，Veer 不替用户开启它
- Worker 状态和 runtime error
- 规则、站点、范围、Egress NAT 统计

主机上的 `veer drops` 列出内核丢掉了哪些包、为什么丢（[KERNEL.md](KERNEL.zh-CN.md#丢包诊断)）。

主进程 CPU 异常时用 `perf` 采样：`perf record -g -p "$(pgrep -o -x veer)" -- sleep 25`，再 `perf report`。内存看 `/proc/<pid>/status` 的 `VmRSS`、`RssAnon` 和 `/proc/<pid>/smaps_rollup`。`/debug/pprof/` 只是为兼容保留的路径，认证通过后返回 `501`（见 [API](API.zh-CN.md) 中的 `GET /debug/pprof/`）。

热更新与异常退出：

- `deploy.sh` 热更新时会尝试交接活动的 userspace rule/range/shared-proxy worker；无法交接的 worker 会由新进程重建
- shared-proxy 二进制更新会关闭旧 QUIC/UDP 监听和中继会话，QUIC 客户端可能需要重连；TCP 已建立连接可以排空，不能据此推断 QUIC 同样无损交接
- TC/XDP 路径会尽量继承内核 flow / NAT / stats 状态；使用 `--no-inherit-stats` 时 stats 会重新累计
- 保留的 map 布局变化时热更新会回退为冷启动；部署前可用 `veer hot-restart check` 预检，见 [KERNEL.md](KERNEL.zh-CN.md#热更新预检)
- 交接期间旧进程的 tail-call 链会被 pin 住，Full NAT、Egress NAT 和插件阶段在新进程接管前继续生效；XDP 插件 Dispatcher 在 Linux 5.7+ 上由新进程原子替换
- 新版本启动、重启或 `/readyz` 检查失败时，已有安装会自动回滚二进制、配置、服务定义和本次部署替换的 bundled plugins
- 自动回滚不恢复 SQLite 数据库，也不恢复任意外部插件产生的状态，需要保留这些内容时，升级前先做一份[备份](#备份与恢复)；部署前服务原本未运行时只回滚文件，不会自动启动旧版本
- 上述机制以尽量不断流为目标，不是绝对零中断承诺
- 如果进程被 `kill -9`、OOM kill 或异常崩溃，内核附加点可能短时间继续存在
- 下次启动会尝试识别并清理 orphan 附加点

## 插件层

`release.sh` 会把 `wan_core`、`lan_core`、`vtolocal`、`pppoe_client` 和 `firewall` 五个 stable 插件（每个带 x86_64/aarch64 的 glibc 与 musl 原生库）打成可选包 `veer-plugins.tar.gz`，放进每个架构的 release 归档；部署默认不安装插件，设置 `VEER_INSTALL_PLUGINS=1` 才会安装。安装后仍需手动设置 `plugins_enabled=true` 才会运行插件控制面，进入数据面还需设置 `plugins_dataplane_enabled=true`。`packet_observer`、`router_wizard`、[dns_core](plugins/dns_core/DESIGN.zh-CN.md)、[qos](plugins/qos/DESIGN.zh-CN.md)、[multiwan](plugins/multiwan/DESIGN.zh-CN.md)、[ddns](plugins/ddns/DESIGN.zh-CN.md)、[upnp](plugins/upnp/DESIGN.zh-CN.md) 与 [vpn_core](plugins/vpn_core/README.zh-CN.md) 仍是源码内的 lab 插件，不进入默认发布包。VPN 插件支持内核 WireGuard、Mihomo、sing-box 和外部 TUN，通过 WAN Core 边界和双向 TC 适配器接入核心：支持 ingress 交接的 helper 使用单接口边界，其余环境使用 veth 兼容路径，内部 peer 对普通界面隐藏。现有 LAN/出向 NAT 可选择隧道出口，无需关闭快速 NAT。插件架构、开发接口和边界说明见 [PLUGIN.md](PLUGIN.zh-CN.md)。

## 平台与依赖

PPPoE/WireGuard 可选择编译 [内核扩展](KERNEL.zh-CN.md)，为 TC 提供 GSO 分段和 skb 头部处理能力。默认构建与部署不加载该模块；增强构建需要匹配目标内核的 `.ko`，能力探测失败时使用基础路径。构建、生命周期和实测数据见该指南。

推荐运行环境：

- Debian 11+
- Ubuntu 22.04+
- RHEL-compatible 9+
- Fedora 38+
- Alpine 3.19+
- Proxmox VE 7+，更推荐 PVE 8+

最终以宿主机实际内核版本和 eBPF 能力为准，不只看发行版版本号。旧内核可能只能运行用户态路径，或无法稳定使用内核 dataplane。默认 full 插件沙箱还要求 cgroup v2 提供 `cpu`、`memory`、`pids` controller；不满足时核心仍可运行，但外部插件会被拒绝启动。

引导脚本同时安装 nftables 和 iptables：透明用户态转发目前仍需要 iptables 的 socket match 与 mangle MARK 支持，不能只安装 nftables。systemd 与 OpenRC 部署均设置 65535 的文件句柄上限。systemd 保留 `ProtectSystem=strict`，插件 namespace 的创建和删除由父进程进入宿主挂载空间执行，以保留跨服务重启的命名 namespace；打开该句柄需要父进程具有 `CAP_SYS_PTRACE`，插件子进程不继承此权限。

OpenRC 部署会在 cgroup 尚未挂载时启动并启用系统的 `cgroups` 服务；每次启动将 Veer 与 supervisor 分配到不同子组，供插件启用 cpu/memory/pids 资源隔离。热更新保留的 worker 不会被移动或清理；停止服务时只移除空 cgroup。已有的 cgroup 挂载与 controller 配置不会被重新挂载或替换。

两种服务管理器每次启动都会准备 `/run/netns`、bpffs 与状态目录，确保重启系统后仍可启动。systemd 用前置服务准备宿主目录与挂载，Veer 主进程继续使用上述文件系统保护。

托管网络的运行时桥使用 netlink，跨上述发行版可用；“持久化桥”目前只写 `/etc/network/interfaces`。RHEL/Fedora 默认使用 NetworkManager 时，应由 `nmcli` 或发行版网络配置管理宿主桥。

构建要求：

- Rust（stable）与 cargo；veer、插件 worker 和 bundled 原生插件都由 Rust 编译，不再需要 Go
- 交叉构建与发布：rustup 目标 `x86_64-unknown-linux-musl`、`aarch64-unknown-linux-musl`（veer）与 `x86_64-unknown-linux-gnu`、`aarch64-unknown-linux-gnu`（插件 worker 与插件），以及 `cargo-zigbuild` 和 zig（`pip install ziglang==0.15.2 cargo-zigbuild`）
- `clang`
- Debian/Ubuntu 通常需要 `linux-libc-dev`
- RHEL-compatible/Fedora 通常需要 `kernel-headers`
- `release.sh` 的发布前检查在 Linux 构建机上按本机目标编译，需要 C 编译器 `cc`

运行内核 dataplane、透明转发或低位端口可能需要：

- `CAP_NET_BIND_SERVICE`
- `CAP_NET_RAW`
- `CAP_NET_ADMIN`
- `CAP_BPF`
- `CAP_PERFMON`

## 构建与测试

本地构建（本机目标，`target/release/veer`；先用 `sh scripts/build-all-ebpf.sh` 生成要嵌入的 eBPF 对象与本机插件 worker）：

```bash
cargo build --release -p veer
```

`cargo build` 的输出目录可用 `CARGO_TARGET_DIR` 改到别处，`release.sh` 与 `scripts/build-native-plugins.sh` 同样使用它。

交叉构建 Linux 二进制：

```bash
./release.sh
```

只构建指定架构：

```bash
./release.sh amd64
./release.sh arm64
```

`release.sh` 用 `cargo zigbuild --release --target <arch>-unknown-linux-musl -p veer` 为每个架构编译一个静态链接的 musl 二进制，其中嵌入 core eBPF 对象和该架构的 glibc 与 musl 两份插件 worker（运行时按宿主 libc 选用）；`VEER_KFUNCS_SUPPORT=1` 时加 `--features veer_kfuncs`。每个二进制编译时生成随机的 `VEER_BUILD_NONCE`（16 字节 hex，即 `veer version --json` 的 `build_id`；自行 `cargo build` 不设置时为空），版本号由 `crates/veer/build.rs` 从 git 读取。没有 cargo-zigbuild 时只能编译本机架构（`VEER_BUILD_PLUGIN_BUNDLE=0`），二进制按本机工具链链接本机 libc。编译前 `release.sh` 在 Linux 构建机上校验 eBPF map ABI 与 stable 插件目录（`crates/veer/tests/release_checks.rs`）。同时生成可选的 `veer-plugins.tar.gz` 和独立开发者产物 `veer-plugin-sdk.tar.gz`：

- `internal/app/ebpf/forward-tc-bpf.o`
- `internal/app/ebpf/forward-xdp-bpf.o`
- `internal/app/ebpf/plugin-xdp-dispatcher-bpf.o`
- `internal/app/ebpf/drop-watch-bpf.o`

TC 和 XDP 各只有一个对象，开关不再各编一份。`kernel_traffic_stats` 这类设置是对象 `.rodata` 里的 `const volatile` 全局变量（如 `forward_load_traffic_stats`）：veer 加载前写入，并把每处读取直接换成这个值；加载器随后把 `.rodata` 冻结为只读，验证器就把它当常量，只走设置选中的分支，并在 JIT 之前删掉其余代码。测试机上（clang 14/18/21，内核 5.10、5.15、6.12），删完以后的代码比按设置单独编译的对象只多约 0.3%（clang 编译时不知道哪些代码会被删，寄存器分配略有不同）。四轮出口 NAT A/B 测下来，统计开、关时的每包 BPF 开销都和单独编译的对象分不出差别：同一轮内成对比较的差值在 −6 到 +7 ns（约 ±2%）之间，正负不固定，同一个二进制在不同轮次之间也相差约 9 ns。veer 二进制因此小了约 8.5 MB。

TC 与 XDP 源码完全相同的辅助函数放在 `internal/app/ebpf/include/forward_common.h`，两个 dataplane 都在各自的 map 与前置声明之后包含它；修改其中任一函数会同时影响两个对象。只在一侧需要或两侧实现不同的函数仍留在各自的 `.c` 文件中。

只重建 eBPF object 时可使用：

```bash
sh scripts/build-ebpf.sh
sh scripts/build-plugin-ebpf.sh
sh scripts/build-all-ebpf.sh
sh scripts/verify-plugin-manifests.sh
sh scripts/package-plugins.sh
```

发布构建优先使用 `release.sh`。上面的脚本仅用于开发时单独重建 eBPF、校验插件或生成插件运行时包。

### 发布版本

推送 `v*` tag 后，[Release 工作流](../.github/workflows/release.yml)以 `VEER_KFUNCS_SUPPORT=1 bash release.sh amd64 arm64` 构建，再由 `scripts/package-release.sh` 打包，产物如下：

- `veer-linux-amd64.tar.gz`、`veer-linux-arm64.tar.gz`：内含二进制、`deploy.sh`、`config.example.json`、插件包、`VERSION`、`LICENSE` 和其他许可证文件
- `veer-plugin-sdk.tar.gz`
- `sha256sums.txt`

产物先作为草稿上传，全部完成后才公开，`releases/latest` 不会指向资产不全的 release；带 `-` 的 tag（如 `v1.3.0-rc.1`）发布为预发布，不会成为 `latest`。每次推送 `main`/`dev` 时，同一工作流也会构建并打包、作为 workflow artifact 保留，但不发布。

```bash
git tag v1.2.3 <已通过 CI 的 main 提交>
git push origin v1.2.3
```

tag 只能使用 `v0.x.y` 或 `v1.x.y`：`crates/veer/build.rs` 按 Go 模块的版本规则读取 tag（模块路径没有 `/vN` 后缀），v2 及以上的 tag 不会写入二进制。工作流会检查 `veer version` 是否等于 tag，不一致时不发布。bootstrap 默认安装最新 release，因此打 tag 即对所有新部署生效；未打 tag 的 `main` 只影响显式设置 `VEER_REF` 的部署和尚无 release 时的回退构建。

常规测试：

```bash
sh scripts/build-all-ebpf.sh  # fresh clone 或清理过 .o 后先执行一次
cargo test --workspace
node --test internal/app/web_test/*.test.js
```

插件发布使用 `sh scripts/verify-plugin-release.sh portable`；root Linux 的完整验收与性能门槛见 [PLUGIN.md](PLUGIN.zh-CN.md#验收边界)。

接口状态变化下的内核连接表审计不在默认门禁内，需要 root Linux 与 python3，约 10 分钟：

```bash
sh scripts/build-all-ebpf.sh
cargo build --release -p veer
# 这项审计是 Go 基线（d136a63）的黑盒测试：由 Go 构建驱动，再对 Rust 的 veer 运行
sh crates/veer-app/tests/gocompat/go_driver_build.sh /tmp/veer-driver.test
cd internal/app && sudo env "FORWARD_PERF_BINARY=$PWD/../../target/release/veer" VEER_RUN_FLOW_CHURN_AUDIT=1 \
  /tmp/veer-driver.test -test.run '^TestKernelFlowTablesAcrossInterfaceChurn$' -test.count=1 -test.v -test.timeout=20m
```

它启动真实进程并保持 TCP/UDP 流量，对上联、网桥和子接口做 down/up、脱离与重新加入网桥、删除重建和地址变更，每一步之后读取内核 flow 与 NAT 端口表，要求没有条目指向已不存在的接口、已撤下的规则或旧的规则版本，并核对流量恢复；接口只是短暂失去载波或地址、或全 NAT 端口转发在网桥与成员口路径间变化时，还要求原有 TCP 连接不中断。`VEER_FLOW_CHURN_SCENARIO=<名称>` 只运行单个场景。

兼容性门槛包括：Debian 11、Ubuntu 22.04、Rocky Linux 9、Alpine 3.19 和当前 Fedora 容器中按 bootstrap 源码构建方式进行的真实依赖安装、Rust 工具链安装与 release 构建，以及在该镜像中启动构建出的静态二进制；Ubuntu amd64/arm64 原生 Linux 测试和 core dataplane；实际部署 unit 下命名 namespace 的创建、跨服务退出保留、重启复用和删除。容器只验证发行版用户环境与编译器。

CI 另外启动官方 Alpine 3.19.8 和 Rocky Linux 9.8 云镜像的 QEMU VM，使用各自默认内核验证实际安装、热更新、崩溃恢复、开机启动、插件沙箱与 TC/XDP 的 IPv4/IPv6 转发和 egress NAT；Alpine 验证 OpenRC 及保留 worker 时的 cgroup 隔离，Rocky 全程保持 SELinux enforcing。镜像固定版本并校验摘要，关键测试被跳过会使验收失败，串口与测试日志保留为 CI artifact。这些结果只覆盖所列镜像与默认策略，自定义内核或 SELinux 策略仍需单独验收。

在装有 QEMU、genisoimage 和 OpenSSH 的 Linux 主机上可复现 VM 验收（可用时使用 KVM，否则使用 TCG）：

```bash
VEER_NATIVE_TRIPLES="x86_64-linux-gnu x86_64-linux-musl" sh scripts/build-all-ebpf.sh
cargo zigbuild --release --target x86_64-unknown-linux-musl -p veer
cp target/x86_64-unknown-linux-musl/release/veer /tmp/veer-vm-binary
# 静态 musl 的 veer-app 测试二进制：cargo 输出的 Executable 路径
cargo-zigbuild test --no-run --lib --target x86_64-unknown-linux-musl -p veer-app
cp <上一步输出的 unittests 可执行文件> /tmp/veer-vm.test
python3 scripts/verify-qemu-platform.py alpine --binary /tmp/veer-vm-binary --test-binary /tmp/veer-vm.test
python3 scripts/verify-qemu-platform.py rocky --binary /tmp/veer-vm-binary --test-binary /tmp/veer-vm.test
```

旧内核的 eBPF verifier 比新内核更容易拒绝程序：Ubuntu 22.04 初版内核（5.15.0-25）上，TC 对象里的一次 BPF-to-BPF 调用曾使 `forward_ingress_v4_egress_nat` 超过 100 万条指令的处理上限，整个 TC 数据面因此退回用户态，而新内核照常加载。CI 因此还用 QEMU 依次启动 Debian 11（5.10.0-32）、Ubuntu 22.04 初版（5.15.0-25）、Ubuntu 22.04 更新（5.15.0-203）和 Debian 12（6.1.0-50）的发行版内核，在其中用运行时的加载方式载入嵌入的 TC、TC-stats、XDP、XDP-stats 对象和 XDP 插件 dispatcher，任一程序被拒绝或测试被跳过即失败。内核包固定版本并校验 SHA256，从会长期保留该文件的归档下载（Launchpad、archive.debian.org、snapshot.debian.org）。这项检查只证明能加载，不跑转发流量。本地需要 QEMU、busybox 和 dpkg-deb：

```bash
sh scripts/build-ebpf.sh
sh scripts/build-plugin-ebpf.sh
cargo-zigbuild test --no-run --lib --target x86_64-unknown-linux-musl -p veer-app
cp <上一步输出的 unittests 可执行文件> /tmp/veer-kernel-load.test
python3 scripts/verify-kernel-load-matrix.py --test-binary /tmp/veer-kernel-load.test
```

新建 egress NAT 连接由单独的 tail-call 程序 `forward_ingress_v4_egress_nat_new` 打开。为新连接找空闲 NAT 端口最多试 3×64 次，verifier 会对探测之后的代码按每种探测结果各走一遍，所以探测放在哪个程序，哪个程序就离上限最近。拆出后，5.15.0-25 上 `forward_ingress_v4_egress_nat` 约 8 万条，新程序约 18 万条，拆分前前者约 44 万条。dispatcher 查不到 flow 时直接 tail call 新程序，新连接首包经过的 tail call 次数不变，插件 Hook 的预算也不受影响。

最低兼容版本不代表发行版仍受上游安全维护，生产环境应选择仍在维护的版本。[Debian 11 的官方 LTS 已于 2026-08-31 结束](https://www.debian.org/releases/bullseye/)；其 CI 容器仅使用 archive.debian.org 上 LTS 结束后冻结的归档源验证旧版用户环境，安装脚本不会替用户修改 apt 源。RHEL-compatible 系统会保留已安装的 `curl-minimal` / `coreutils-single`，避免与完整版软件包冲突。

## WHMCS 插件

WHMCS addon 插件源码位于：

```text
whmcs/forward/
```

部署到 WHMCS：

```text
modules/addons/forward/
```

最少配置：

- `默认 Veer API 地址`
- `默认 Veer Bearer Token`，即 API Key（`config.json` 的 `api_key`）
- `默认入口 IP`，或按宿主机配置 `server_ip_server_map`

多宿主机场景建议配置：

- `server_ip_server_map`
- `api_server_map`
- `allowed_product_ids`
- 按产品配置端口规则和共享站点上限

客户同步、暂停、恢复和终止操作只同步已有客户/服务归属记录，不再按后端 IP 自动认领远端资源。管理员全量同步导入的未绑定资源保持无归属，后续需显式分配；历史重复绑定不会自动选择一个客户。暂停、恢复使用 `/api/rules/enabled` 和 `/api/sites/enabled` 的明确状态接口，请先升级 Veer 服务端再升级 addon；旧服务端不支持该接口时会报错，不回退到可能因重试而反转状态的 `toggle`。

## 安全建议

- 不要提交真实 `config.json`
- 不要泄露 API Key
- 系统账户登录只放管理员（uid 0 和 `web_admin_groups`），并且只在 HTTPS 或本机连接上接受密码；需要更严格时用 `web_root_login: false` 禁止 root 直接登录
- 管理面默认绑定 `127.0.0.1`，不要无保护暴露到公网
- 如需远程管理，建议放在 VPN、堡垒机、反向代理鉴权或受限管理网后面
- 部署脚本仅在首次交互安装时显示新生成的 API Key；升级或非交互执行会隐藏它，避免写入自动化日志
- WHMCS 插件里的 Veer Bearer Token 就是 API Key

本文记录 Veer 的信任模型、默认门禁和仍需由部署者承担的边界。

### 信任模型

Veer 是宿主机网络控制面，核心进程需要修改接口、路由、TC/XDP、nftables 与网络命名空间。获得 API Key 的主体，以及能用系统账户登录的主机管理员，都等同于网络管理员，也可以启停和配置插件；安装、信任和更新插件留给主机上的 root（`veer plugin`）。如果装了会运行面板所选程序的插件，这就等同于主机上的 root：vpn_core 会以 root 身份运行在面板里下载或上传的代理核心，并使用在面板里填写的配置。如果不希望持有 API Key 的人有这种权限，就不要安装 vpn_core，或保持[只读模式](API.zh-CN.md#只读模式)开启。[只读 Key](API.zh-CN.md#只读-key) 做不到这些。宿主机 root 始终在信任边界内，Veer 不试图防御 root。

默认回环监听是安全基线。远程管理必须置于受信管理网、VPN、堡垒机或启用 TLS 和访问控制的反向代理之后；能从外部访问的管理面应开启 `web_tls`。`/healthz` 与 `/readyz` 故意匿名开放，只返回最小存活状态；其余 `/api/*`、`/metrics` 与 `/debug/pprof/` 均需要 Bearer Token 或网页会话（`/api/auth/*` 登录接口除外）。

### 已有门禁

| 边界 | 门禁 | 使用影响 |
| --- | --- | --- |
| 管理面 | 默认 `127.0.0.1`、常量时间令牌比较、失败尝试限速（网页登录与 Bearer 共用，可信代理按真实客户端计数）；系统账户只放管理员、只在 HTTPS 或本机连接上接受密码；`deploy.sh` 对新建远程配置、首次从回环地址改为远程监听或在远程监听下显式轮换密钥时要求至少 24 个字符；既有远程配置的短密钥为兼容升级仅告警、不会阻断；网页会话 Cookie 为 HttpOnly + SameSite=Strict（HTTPS 下 Secure），写请求要求 CSRF 令牌并校验 Origin；无 CORS、请求体和 HTTP 超时上限 | 正常请求无感；连续输错密码或密钥会短暂返回 `429`；既有短密钥应安排轮换 |
| 浏览器 | CSP、禁止嵌套、无引用来源、能力策略；插件 UI 在无同源权限的 sandbox iframe 中运行，拿不到会话 | 浏览器只持有 HttpOnly 会话 Cookie，空闲 30 分钟或 12 小时后需重新登录；旧版保存在 `localStorage` 的密钥打开面板时自动换成会话并删除 |
| 本地文件 | 配置、SQLite/WAL/SHM、插件密钥与 IPC 默认 `0600/0700`；拒绝敏感路径符号链接 | 权限不安全时启动阶段自动收紧或拒绝 |
| 插件供应链 | 插件默认关闭；包签名、发布者审核、TUF 仓库元数据、摘要复核、原子安装/回滚与配额 | 首次发布者或权限扩张需要一次明确审核 |
| 插件运行时 | 默认独立进程、full sandbox、seccomp/cgroup/资源上限、显式权限与网络 CIDR、Host broker | 宿主机不满足 full sandbox 时拒绝外部插件，不静默降级 |
| 共享站点 | QUIC 默认关闭；UDP 443 与普通规则统一做冲突校验；只解密协议公开的 Initial 以读取 SNI，握手分片、数据报和会话均有数量/字节/空闲上限 | QUIC 仍是 TLS 透传，Veer 不持有站点私钥、不验证后端证书，也不隐藏 SNI |
| WHMCS | 登录会话、CSRF、资源归属、产品/IP/端口/协议/配额校验、输出转义；同一客户创建操作由数据库行锁串行化 | 正常操作无感，并发超额创建会按既定配额拒绝 |

共享 HTTP 按每个请求选择路由并重建来源转发头，不能通过第二个 keep-alive 请求沿用首次检查绕过校验。WHMCS 客户及服务生命周期同步只使用已有归属，后端 IP 匹配不是资源所有权证明；管理员导入的未绑定资源不会自动授予客户。自动暂停、恢复使用幂等的明确状态接口。

### 部署要求

- 使用部署脚本生成的随机 API Key，不要在别处复用。新安装的配置只保存它的 SHA-256；已有安装可用 `veer token hash` 转换（见“API Key 只保存 SHA-256”）。
- 不要把 `config.json`、`forward.db*`、`*.veer-secrets.key` 或部署输出上传到工单、日志平台和制品仓库。
- 非回环管理监听不得直接暴露在公网明文链路上。反向代理应自行限制来源并校验证书。
- 只安装来源可信的插件。签名证明发布来源与完整性，不等同于代码安全审计；外部 dataplane 插件会执行受信 eBPF 对象。
- 插件只能由主机上的 root 安装（`veer plugin install`）；面板和经网络的 API 只使用和控制已安装插件，从不改变运行哪份插件代码。这说的是插件自身的代码，不包括插件启动的程序：vpn_core 的核心是在面板里选择和配置的。插件可显式声明 `exec`，命令通过父进程以服务权限运行，不受插件沙箱、`net_access` 和单插件 cgroup 限制；须保护本地代码和可执行文件并校验远程动作参数。
- 共享站点启用 QUIC 前，应确认 UDP `443` 已放行且后端同一 HTTPS 端口确实提供 QUIC。ECH 隐藏实际 SNI、连接迁移、复用客户端端点时的未知 CID 轮换和后端 TLS 身份校验不由当前共享代理处理。
- WHMCS 的共享站点功能目前校验客户后端 IP 归属，但不证明客户拥有所填写的域名。多租户环境应在开放该功能前增加业务侧域名验证，或仅向可信客户开放。

### 保留风险与后续门禁

1. 系统账户登录直接读 `/etc/shadow`，不经过 PAM：PAM 里的锁定、二次验证和访问控制策略对网页登录不生效，LDAP/SSSD 账户不能登录；网页登录目前没有二次验证，暴力破解依靠限速和 fail2ban。API Key 仍是一个长期共享、权限完整的凭据；可以逐个吊销的具名 Key 目前只有[只读 Key](API.zh-CN.md#只读-key)。
2. 核心服务仍是高权限网络守护进程。systemd 已限制可写路径和 capability 集，但 `CAP_SYS_ADMIN` 等能力由插件命名空间与网络编排路径需要；应继续拆分可由低权限 broker 承担的操作。
3. WHMCS 域名所有权和跨进程配额分别属于业务授权与并发边界。本次已修复配额竞态；域名验证需要结合实际域名资产来源设计，不能用 DNS 解析结果冒充所有权证明。
4. 稳定性和性能测试需要 root Linux、真实内核能力和可重复的硬件基线，发布前应在专用测试机按发布风险运行 `sh scripts/verify-plugin-release.sh stability` 与 `performance`。`privileged`（插件特权集成与 PPPoE 黑盒）已在 GitHub CI 中以 root 运行，专用测试机上仍可手动复跑。

### 发布门禁

GitHub CI 执行 Rust 测试、clippy、cargo audit、Go 黑盒驱动（Go 基线的测试）的 vet 与构建、Node 单元测试、Playwright E2E、npm audit、PHP 语法、shellcheck、插件 SDK 合约与确定性打包，并以 root 运行插件特权集成测试与 PPPoE 黑盒（任何测试被跳过即失败）。任何安全门禁变更必须带回归测试，且不能通过静默降级换取通过。

## 许可证

Copyright (c) 2026 Unicode01。Veer 采用双重许可：按 [GNU Affero 通用公共许可证第 3 版（仅此版本）](../LICENSE)使用，或另行取得[商业许可](../LICENSE-COMMERCIAL.md)（`unicode@un1c0de.com`）。以下部分有自己的许可证：

| 部分 | 许可证 |
| --- | --- |
| 内核模块 `kernel/veer_kfuncs/` 及其头文件 `plugins/include/veer_kfuncs.h`；`internal/app/ebpf/` 和 `plugins/*/*.bpf.c` 里的 eBPF 程序，以及写在 Rust 文件里的 eBPF 程序；引用这些头文件的两个测试程序 `scripts/verify-flow-time.c` 和 `scripts/verify-nat-probe.c` | [`GPL-2.0-only`](../LICENSES/GPL-2.0-only.txt) |
| 插件 SDK，即 `veer-plugin-sdk.tar.gz` 里除 `veer_kfuncs.h` 之外的内容：`sdk/`（不含 `sdk/native/worker/`）、`plugins/include/veer_plugin_helpers.h` 和其中的文档；还有 `veer plugin init` 生成的文件 | [MIT](../LICENSES/MIT.txt) |
| 来自其他项目的内容：移植的代码、`third_party/` 和字体 | 该项目自己的许可证，见 [THIRD-PARTY-NOTICES.md](../THIRD-PARTY-NOTICES.md) |
| 其余全部：守护进程、面板、插件 worker 和内置插件 | `AGPL-3.0-only`，或商业许可 |

内核只把 GPL 专用的 helper 和函数开放给采用 GPL 兼容许可证的程序和模块，而 AGPL 不在它接受的范围内。eBPF 程序和内核模块作为独立的程序在内核里运行，所以两种情况下都保持 GPL，商业许可也不改变这一点。

这次变更之前已发布的全部内容（包括 v0.8.1 及更早的所有版本）仍按当时附带的 MIT 许可证授权。
