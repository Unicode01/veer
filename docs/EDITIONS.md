# 编译裁剪：完整版与嵌入式版

同一份代码可以编译出不同的 veer。默认是完整版，也就是 release 里的二进制；空间和内存紧张的设备（软路由、工控盒子）可以去掉用不到的部分，只留下转发核心和需要的插件。

嵌入式版的默认组合：没有网页面板、没有插件宿主、不带 SQLite，把 `wan_core`、`lan_core`、`pppoe_client` 三个插件直接编进主程序，得到一个静态链接的可执行文件。

```bash
scripts/build-edition.sh                                  # 默认组合，本机架构
scripts/build-edition.sh --arch arm64 --plugins "wan_core lan_core qos"
scripts/build-edition.sh --webui                          # 再加上面板
```

`scripts/build-edition.sh --help` 列出全部选项。需要的工具和 `release.sh` 相同：Rust、cargo-zigbuild、zig，以及编译 eBPF 的 clang。

`veer version` 会写明这个二进制和完整版的差别；完整版没有这一行：

```text
  edition:        no webui, no plugin host, file store, plugins lan_core pppoe_client wan_core
```

## 开关

都是 `crates/veer` 的 Cargo feature。完整版等于默认的 `webui,plugin-host,store-sqlite`。

| feature | 默认 | 去掉以后 |
|---|---|---|
| `webui` | 开 | 不含面板文件，`/` 返回 404。管理 API、登录、HTTPS 和 `veer` 命令照常。编入的插件也不带页面 |
| `plugin-host` | 开 | 不能安装、更新、加载外部插件：不读 `plugins_dir`，没有插件 worker 程序，安装类接口返回 501，`veer plugin` 只剩管理命令（`list`、`enable`、`action` 等） |
| `store-sqlite` | 开 | 不含 SQLite。必须改用 `store-fs` |
| `store-fs` | 关 | 用文件存储代替 SQLite；两个都开时用 SQLite |
| `plugin-<id>` | 关 | 把这个插件编进主程序，例如 `plugin-wan-core`。`plugins/` 下的 13 个插件都有对应的开关，彼此独立 |

直接用 cargo 时：

```bash
cargo zigbuild --release --target x86_64-unknown-linux-musl -p veer \
  --no-default-features --features store-fs,plugin-wan-core,plugin-lan-core,plugin-pppoe-client
```

eBPF 对象要先编好（`scripts/build-ebpf.sh`、`plugins/<id>/build.sh`）；缺少时 cargo 会给出警告。`VEER_EBPF_LINE_INFO=0` 去掉核心 eBPF 对象里的源码行号，二进制小 5 MB，内核里的程序也少占内存；代价是校验器报错时不再附带源码行。`build-edition.sh` 默认这样做，`--line-info` 保留行号。`VEER_PLUGINS_SOURCE_DIR` 可以指定从哪里读插件的清单和对象，默认是仓库的 `plugins/`。同一条 cargo 命令里不要既编译带 `plugin-<id>` 的 veer 又编译插件自己的 `.so`：前者会让插件不再导出 `.so` 需要的入口。

## 体积和内存

2026-12-19 在测试机上用正式构建实测（x86_64，内核 6.12），两边都运行 `wan_core`、`lan_core`、`pppoe_client`，刚启动、没有规则：

| | 完整版 | 嵌入式版 |
|---|---|---|
| 可执行文件 | 31.7 MB，另加三个插件库 3.0 MB | 22.6 MB |
| 用 xz 压缩后（不含插件库） | 7.8 MB | 6.6 MB |
| 进程 | 2（主程序和插件 worker） | 1 |
| 内存（PSS） | 31.2 MB | 20.4 MB |
| 其中私有内存 | 4.3 MB | 3.0 MB |
| 空闲 CPU | 0.00% | 0.00% |

嵌入式版加上 160 条端口转发后是 22.5 MB。PSS 的大部分是可执行文件自身被读进内存的页，内存紧张时内核可以回收；eBPF map 的内核内存不在表里，两个版本一样。

## 编入的插件

编入的插件和安装的插件走同一条路：同样的清单、权限检查、动作、资源和 API，`veer plugin list` 里也一样。不同的是：

- **没有单独的进程。** 插件在主程序的线程里运行，省掉 worker 进程。代价是没有 cgroup 限制，也没有可以单独结束的进程：插件里的 panic 会被接住，但会让进程崩溃的错误会带走整个 veer；处理函数卡死时，宿主会重新启动这个插件，卡住的线程要等它自己返回才会消失。
- **默认启用。** 没有插件宿主的版本里，`plugins_enabled` 和 `plugins_dataplane_enabled` 不写就是 `true`；写了 `false` 照样关闭。完整版加 `plugin-<id>` 时仍然默认关闭。
- **可以被替换。** 完整版里，安装同一个 id 的插件以后用安装的那个，卸载后又回到编入的。
- **需要外部程序的插件仍然需要它们**，例如 `vpn_core` 的 sing-box、Mihomo。负责看护这些程序的进程由主程序自己充当。

## 文件存储

`store-fs` 把全部数据放在内存里，落盘为一个文件，仍叫 `forward.db`：每次提交在末尾追加一条带校验的记录并同步到磁盘，写到一半断电时，下次启动会丢掉不完整的那条；文件变大后自动整理。它实现的是 veer 用到的那部分 SQL，同一组测试会在两种存储上各跑一遍并比较结果。

- 和 SQLite 的文件**不能互换**。用一种存储打开另一种的 `forward.db` 会报错退出，不会改动文件。换版本时需要重新配置，或先导出配置再导入。
- 全部数据常驻内存，所以插件日志和审计记录保留得更少：每个插件 500 条日志，总共 4000 条（SQLite 是 5000 和 50000）；审计 1000 条（SQLite 是 10000）。
- 和 SQLite 一样，daemon 与 `veer` 命令可以同时打开它，写入依次进行。

## 安装

`deploy.sh` 和 `bootstrap.sh` 只用于完整版，不要用它们安装裁剪过的二进制。嵌入式版只有一个文件，放进 `/opt/veer`，旁边准备一份最小的 `config.json`，从该目录启动即可：

```json
{
  "web_bind": "127.0.0.1",
  "web_port": 8080,
  "web_token": "换成随机的长字符串",
  "plugin_admin_token": "换成另一个随机的长字符串"
}
```

```bash
cd /opt/veer && ./veer --config config.json
```

`forward.db` 写在启动时所在的目录。没有面板时用[管理 API](API.md) 或本机的 `veer` 命令配置，例如 `veer plugin list`、`veer plugin record-set`；换了目录时给命令加上 `--install-dir`。
