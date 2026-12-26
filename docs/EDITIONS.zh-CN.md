# 编译裁剪：完整版与嵌入式版

[English](EDITIONS.md) | 简体中文

同一份代码可以编译出不同的 veer。默认是完整版，也就是 release 里的二进制；空间和内存紧张的设备（软路由、工控盒子）可以去掉用不到的部分，只留下转发核心和需要的插件。

嵌入式版的默认组合：没有网页面板、没有插件宿主、不带 SQLite，也没有用户态转发、站点代理和 XDP，只由内核在 TC 上转发；把 `wan_core`、`lan_core`、`pppoe_client` 三个插件直接编进主程序，得到一个静态链接的可执行文件。

```bash
scripts/build-edition.sh                                  # 默认组合，本机架构
scripts/build-edition.sh --arch arm64 --plugins "wan_core lan_core qos"
scripts/build-edition.sh --webui                          # 再加上面板
scripts/build-edition.sh --userspace-forward --sites      # 再加上用户态转发和站点
```

`scripts/build-edition.sh --help` 列出全部选项。需要的工具和 `release.sh` 相同：Rust、cargo-zigbuild、zig，以及编译 eBPF 的 clang。

`veer version` 会写明这个二进制和完整版的差别；完整版没有这一行：

```text
  edition:        no webui, no plugin host, no userspace forwarding, no sites, no XDP, file store, plugins lan_core pppoe_client wan_core
```

## 开关

都是 `crates/veer` 的 Cargo feature。完整版等于默认的 `webui,net-api,plugin-host,store-sqlite,userspace-forward,sites,xdp,managed-net`。

| feature | 默认 | 去掉以后 |
|---|---|---|
| `webui` | 开 | 不含面板文件，`/` 返回 404。管理 API、登录、HTTPS 和 `veer` 命令照常。编入的插件也不带页面 |
| `net-api` | 开 | 没有经 TCP 的管理 API：Veer 不监听自己的端口，`web_bind`、`web_port`、`web_tls` 都不起作用，也没有 HTTPS、登录和会话。由本机 root 用 `veer` 命令经本机 socket `api.sock` 管理，见[没有网络 API](#没有网络-api)。`webui` 依赖它，会自动打开 |
| `plugin-host` | 开 | 不能安装、更新、加载外部插件：不读 `plugins_dir`，没有插件 worker 程序，安装类接口在本机 socket 上返回 501（经 TCP 与所有构建一样返回 403），`veer plugin` 只剩管理命令（`list`、`enable`、`action` 等） |
| `userspace-forward` | 开 | 没有用户态转发进程，规则和端口范围只由内核转发，见[只由内核转发](#只由内核转发) |
| `sites` | 开 | 没有站点的 HTTP、TLS、QUIC 代理，见[没有站点](#没有站点) |
| `xdp` | 开 | 没有 XDP 引擎，也没有 XDP 上的插件 Hook；内核数据面在 TC 上运行，见[没有 XDP](#没有-xdp)。`plugin-firewall` 会自动打开它 |
| `managed-net` | 开 | 没有托管网络、固定租约和 IPv6 分发，也就没有 Veer 自己的 DHCPv4、DHCPv6 和路由通告服务，见[没有托管网络](#没有托管网络)。`plugin-lan-core` 会自动打开它 |
| `store-sqlite` | 开 | 不含 SQLite。必须改用 `store-fs` |
| `store-fs` | 关 | 用文件存储代替 SQLite；两个都开时用 SQLite |
| `plugin-<id>` | 关 | 把这个插件编进主程序，例如 `plugin-wan-core`。`plugins/` 下的 13 个插件都有对应的开关，彼此独立 |

直接用 cargo 时：

```bash
cargo zigbuild --profile embedded --target x86_64-unknown-linux-musl -p veer \
  --no-default-features --features store-fs,plugin-wan-core,plugin-lan-core,plugin-pppoe-client
```

编出的文件在 `target/x86_64-unknown-linux-musl/embedded/`；把 `--profile embedded` 换成 `--release` 就用 release profile，见[构建配置](#构建配置)。eBPF 对象要先编好（`scripts/build-ebpf.sh`、`plugins/<id>/build.sh`）；缺少时 cargo 会给出警告。`VEER_EBPF_LINE_INFO=0` 去掉核心 eBPF 对象里的源码行号，二进制小 5 MB，内核里的程序也少占内存；代价是校验器报错时不再附带源码行。`build-edition.sh` 默认这样做，`--line-info` 保留行号。`VEER_PLUGINS_SOURCE_DIR` 可以指定从哪里读插件的清单和对象，默认是仓库的 `plugins/`。同一条 cargo 命令里不要既编译带 `plugin-<id>` 的 veer 又编译插件自己的 `.so`：前者会让插件不再导出 `.so` 需要的入口。

## 只由内核转发

完整版里，内核转发不了的规则由用户态进程接手。去掉 `userspace-forward` 以后没有这条退路：

- **内核不可能转发的规则，创建、修改和启用时直接拒绝**，错误信息指明字段：指定了 `userspace` 引擎、没有写明入接口或出接口、入站地址和目标地址不是同一地址族、目标是本机地址。端口范围相同。
- **其余转发不了的规则显示为错误**，例如接口被删掉、内核的表放不下：`status` 是 `error`，`effective_engine` 是 `none`，`runtime_error` 写明原因。网卡或地址恢复后几秒内自动重新接入，其他原因（例如路由）消失后最迟约 30 秒。其他规则不受影响，也不会启动任何进程。
- **内核的表接近满时，已有规则留在内核里。** 完整版这时会把一部分规则挪到用户态；这里挪出去就等于断流，所以不挪。表满以后新连接会失败，已有连接继续。
- 配置里的 `default_engine: userspace` 按 `auto` 处理，日志里有说明。
- `veer --worker` 和 `veer --range-worker`（平时由 daemon 自己启动）报错退出。
- 出向 NAT、托管网络、插件的数据面本来就只在内核里，没有变化。

## 没有网络 API

不带 `net-api` 的构建（`build-edition.sh --no-net-api`）只在所在目录的本机 socket `api.sock` 上提供管理 API，对端是本机的 root；`veer` 命令在所有构建里都走它。网络上没有任何途径管理这台设备，HTTPS、面板证书、登录和会话的代码也不在二进制里。

- 启动日志会写明这一点，以及 `web_bind`、`web_port`、`web_tls` 不起作用。配置里留着这些项也仍然有效；配置仍然需要 API Key，这样同一份配置在各种构建里都能用，只是没有地方检查它。
- 在 socket 上，`/api/auth/session`、`/api/auth/login`、`/api/auth/logout` 以及 `/api/settings/certificate`、`/api/settings/read-only-keys` 和它们下面的路径返回 `501`；`veer tls` 和 `veer token create`、`list`、`revoke` 报错退出。其他接口与完整版相同。
- 插件的 `net.http` 不受影响：访问其他主机（包括 HTTPS）与这个开关无关。

## 没有站点

去掉 `sites` 以后，`/api/sites` 和它下面的接口返回 `501`，面板隐藏站点页，`veer --shared-proxy` 报错退出。管理 API、HTTPS 和登录不受影响。80 和 443 端口可以给普通规则用。

站点代理按 HTTP 的 Host、TLS 的 SNI 和 QUIC 的 SNI 转发，不解密 TLS，也不申请证书，所以没有专属的 TLS 或 ACME 依赖可以去掉。它直接依赖的 `aes`、`idna` 已经随开关变成可选，但插件密钥的加密和清单校验也要用到，二进制里仍然有。省下来的是代理自己的代码。

## 没有 XDP

去掉 `xdp`（`build-edition.sh` 默认不带，`--xdp` 才加上）以后，二进制里没有 XDP 引擎、XDP 插件 Dispatcher，也没有它们的 eBPF 对象。所有版本的默认引擎都是 TC，所以默认配置的转发方式不变。

- `kernel_engine_order` 只有 TC：里面的 `xdp` 被跳过，`veer config check` 会指出。设置页不提供 `kernel_engine_order` 和 `xdp_generic`，API 拒绝修改它们（`409`）。
- 带 XDP Hook 的插件在安装或加载时被拒绝：`dataplane.xdp_pipeline.v1`、`dataplane.xdp_tc_fallback.v1`、`dataplane.xdp_tc_egress.v1` 不可用，并写明原因。防火墙有 XDP Hook，所以编入它会打开 `xdp`。
- `veer hot-restart check` 只检查 TC 引擎。
- 前一个进程留在网卡上的 XDP 程序（来自别的构建，或者顺序里有 `xdp`）在第一次 reconcile 时卸下，固定下来的状态一并丢弃；对应的规则改由 TC 转发。完整版在顺序里没有 `xdp` 时也这样做，不会留下一个用着没人更新的 map 继续转发的 XDP 程序。

默认的嵌入式版去掉它以后小 0.46 MB（17.27 MB，加上 `--xdp` 是 17.73 MB）。

## 没有托管网络

去掉 `managed-net` 以后没有托管网络、固定租约和 IPv6 分发，它们背后的 DHCPv4、DHCPv6 和路由通告服务（`veer-managednet`、`veer-netservice`）也不在二进制里。这种构建适合放在另一台路由器后面只做转发。

- `/api/managed-networks…`、`/api/managed-network-reservations…`、`/api/managed-network-reservation-candidates` 和 `/api/ipv6-assignments` 返回 `501`，`veer network`、`veer reservation`、`veer ipv6` 也一样。面板隐藏这两页，终端页不提供固定租约。设置页也不提供 `managed_network_auto_repair`。
- 带 `dhcpv4_plans` 或 `ipv6_assignment_plans` 的插件在安装或加载时被拒绝。`lan_core` 有这两项，所以编入它会打开 `managed-net`；默认的嵌入式版因此带着它。
- 出向 NAT、端口转发、终端列表（来自邻居表）和插件的出口目标不受影响。

数据库里的托管网络和分发留在原处，不再读取；换回带这个开关的构建后恢复。

## 换版本

从带用户态转发、站点或托管网络的版本换成不带的，数据不会丢：存着的规则、站点、托管网络和分发都留在数据库里。内核转发的规则在热重启期间不断流；原来由用户态转发的规则变成错误状态，可以停用或删除；站点不再生效，启动日志写明有几个。换回原来的版本后全部恢复。两个版本用的存储要相同，见[文件存储](#文件存储)。

## 构建配置

`build-edition.sh` 用工作区 `Cargo.toml` 里的 Cargo profile `embedded` 编译：在 release profile 的基础上设 `panic = "abort"`，并把 `opt-level` 从 `"s"` 换成 `"z"`。`--unwind` 改用 release profile，与完整版相同。

- **panic 会结束守护进程。** panic 是程序缺陷。用 release profile 时，API 请求或插件宿主方法里的 panic 只让这一次请求返回错误，守护进程继续运行；用 `abort` 时守护进程退出，日志里留下 panic 的信息。请把它放在会自动重启的服务管理器下运行，例如 systemd 的 `Restart=always` 或 procd 的 `respawn`。
- **更小，用户态略慢。** 转发由内核里的 eBPF 完成，三种构建完全相同。2026-12-21 在测试机上实测（x86_64，内核 6.12，默认组合；三个构建轮流运行五轮，取中位数；内存是处理完请求、有 100 条端口转发时的值）：

| | `--unwind`（release） | `abort`，`opt-level = "s"` | `embedded`（`abort`，`"z"`） |
|---|---|---|---|
| 可执行文件 | 22.6 MB | 19.5 MB | 17.7 MB |
| 用 xz 压缩后 | 6.6 MB | 5.5 MB | 5.0 MB |
| 内存（PSS） | 22.7 MB | 21.0 MB | 19.3 MB |
| 写一条端口转发 | 23.7 ms | 23.0 ms | 25.5 ms |
| `GET /api/rules`，100 条规则 | 1.12 ms | 1.11 ms | 1.27 ms |
| `GET /api/plugins` | 2.29 ms | 2.27 ms | 2.60 ms |
| `GET /api/kernel/runtime?refresh=1` | 3.98 ms | 4.05 ms | 4.16 ms |

测量脚本是 `scripts/edition-box/profile.py`（`run.sh profile`）。

### 以 gzip 存放 eBPF 对象

`--gzip-ebpf` 把三个 eBPF 对象以 gzip 形式存进可执行文件；每次构建引擎时解压，用完即释放。默认关闭。测试机实测（默认组合，`embedded` profile，`scripts/edition-box/run.sh`；解压开销用 `veer hot-restart check` 测，它把每个对象解压两次）：

| | 对象原样存放 | `--gzip-ebpf` |
|---|---|---|
| 可执行文件 | 17.7 MB | 15.1 MB |
| 用 xz 压缩后 | 5.0 MB | 5.3 MB |
| 刚启动时的内存（PSS） | 17.1 MB | 14.8 MB |
| 构建一次引擎 | | 多 12 ms，期间多占 3.3 MB 内存 |

适合可执行文件原样存放、内存又紧张的设备。如果固件镜像本来就压缩（例如 xz 压缩的 squashfs），镜像反而大 0.3 MB，因为 xz 压缩对象比 gzip 更好。原样存放时的 PSS 包含引擎从文件读入的对象页面，内存紧张时内核可以回收。

## 体积和内存

2026-12-19 在测试机上用 release profile 实测（x86_64，内核 6.12；即现在的 `--unwind`，`embedded` profile 更小，见[构建配置](#构建配置)），两边都运行 `wan_core`、`lan_core`、`pppoe_client`，刚启动、没有规则：

| | 完整版 | 嵌入式版 | 嵌入式版加 `--userspace-forward --sites` |
|---|---|---|---|
| 可执行文件 | 31.7 MB，另加三个插件库 3.0 MB | 21.7 MB | 22.6 MB |
| 用 xz 压缩后（不含插件库） | 7.8 MB | 6.3 MB | 6.6 MB |
| 进程 | 2（主程序和插件 worker） | 1 | 1 |
| 内存（PSS） | 31.1 MB | 19.7 MB | 20.4 MB |
| 其中私有内存 | 4.2 MB | 2.9 MB | 3.0 MB |
| 空闲 CPU | 0.00% | 0.00% | 0.00% |

嵌入式版加上约 160 条端口转发后是 21.9 MB。PSS 的大部分是可执行文件自身被读进内存的页，内存紧张时内核可以回收；eBPF map 的内核内存不在表里，三个版本一样：内存不到 2 GiB 的主机上，一个引擎的 flow map 和 NAT map 起始占 18 MiB（有 IPv6 规则后 43 MiB），自动扩容最多到 73 MiB（172 MiB）。Linux 6.6 及以上，这些 map 起始只占 8 MiB（有 IPv6 规则后 16 MiB），之后按连接取内存，见 [map 自适应容量](README.zh-CN.md#map-自适应容量)。512 MiB 或更小的设备可以在 `config.json` 里用 `kernel_flows_map_limit` 固定成更小的容量，例如填 `65536` 保持起始大小，见 [map 自适应容量](README.zh-CN.md#map-自适应容量)。最后一列没有算转发进程和站点代理：有规则退回用户态、或者启用了站点时，它们是另外的进程，内存另计。

## 编入的插件

编入的插件和安装的插件走同一条路：同样的清单、权限检查、动作、资源和 API，`veer plugin list` 里也一样。不同的是：

- **没有单独的进程。** 插件在主程序的线程里运行，省掉 worker 进程。代价是没有 cgroup 限制，也没有可以单独结束的进程：插件里的 panic 会被接住，但会让进程崩溃的错误会带走整个 veer；处理函数卡死时，宿主会重新启动这个插件，卡住的线程要等它自己返回才会消失。
- **默认启用。** 没有插件宿主的版本里，`plugins_enabled` 和 `plugins_dataplane_enabled` 不写就是 `true`；写了 `false` 照样关闭。完整版加 `plugin-<id>` 时仍然默认关闭。
- **可以被替换。** 完整版里，安装同一个 id 的插件以后用安装的那个，卸载后又回到编入的。
- **需要外部程序的插件仍然需要它们**，例如 `vpn_core` 的 sing-box、Mihomo。负责看护这些程序的进程由主程序自己充当。

## 文件存储

`store-fs` 把全部数据放在内存里，落盘为一个文件，仍叫 `forward.db`：每次提交在末尾追加一条带校验的记录并同步到磁盘，写到一半断电时，下次启动会丢掉不完整的那条；文件变大后自动整理。它实现的是 veer 用到的那部分 SQL，同一组测试会在两种存储上各跑一遍并比较结果。

- 和 SQLite 的文件**不能互换**。用一种存储打开另一种的 `forward.db` 会报错退出，不会改动文件。换版本时需要重新配置，或先导出配置再导入。`veer backup create` 的备份原样包含这个文件，所以同样只能由使用同一种存储的版本恢复。
- 全部数据常驻内存，所以插件日志和审计记录保留得更少：每个插件 500 条日志，总共 4000 条（SQLite 是 5000 和 50000）；审计 1000 条（SQLite 是 10000）。
- 和 SQLite 一样，daemon 与 `veer` 命令可以同时打开它，写入依次进行。

## 安装

`deploy.sh` 和 `bootstrap.sh` 只用于完整版，不要用它们安装裁剪过的二进制。嵌入式版只有一个文件，放进 `/opt/veer`，旁边准备一份最小的 `config.json`，从该目录启动即可：

```json
{
  "web_bind": "127.0.0.1",
  "web_port": 8080,
  "api_key": "换成随机的长字符串"
}
```

```bash
cd /opt/veer && ./veer --config config.json
```

`forward.db` 写在启动时所在的目录。没有面板时用[管理 API](API.zh-CN.md) 或本机的 `veer` 命令配置，例如 `veer plugin list`、`veer plugin record-set`；换了目录时给命令加上 `--install-dir`。没有网络 API 的构建只能用 `veer` 命令配置，也不在 HTTP 上回答 `/readyz`，需要检查 daemon 的服务管理器改用 `veer api /readyz`。
