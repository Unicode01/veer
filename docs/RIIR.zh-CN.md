# Veer 主程序 Rust 重写（RIIR）方案

[English](RIIR.md) | 简体中文

状态：草案，2026-11-25。分支 `riir`。

## 1. 目标与范围

**基线**：Go 版 `d136a63c80431695fff77fffbe647f11cfa232a1`（本地 tag `riir-go-baseline`，即 2026-11-25 的 dev，也是 PVE 正在运行的版本）。所有对照、兼容性和 A/B 都以它为准。

**重写的部分**：`main.go` 和 `internal/`，共约 14.5 万行非测试 Go 代码（`internal/app` 占 12.8 万行），另有 13.4 万行测试。

**不重写的部分**：
- eBPF C 程序（`internal/app/ebpf/*.c`）；
- WebUI（`internal/app/web`）；
- 插件、插件 SDK、插件 worker 和 keeper（这些已经是 Rust）；
- `deploy.sh` 和 `bootstrap.sh`：只在构建方式变化的地方调整。

**完成标准**：Rust 版可以原地替换 Go 版。
- 配置文件、数据库、安装目录里的文件、HTTP API、命令行和 bpffs 上的 pin 都保持不变，现有安装不需要迁移。
- 从 Go 版热重启到 Rust 版、再从 Rust 版热重启回 Go 版，NAT 连接和规则计数都保留。这也是切换和回滚的方式。
- 通过现有的黑盒集成测试和 CI，包括多架构构建和内核矩阵。
- A/B 对照没有功能回退；性能和内存不比 Go 版差。

**为什么做**：主要是 ABI，内存是次要收益。
- Go 版手工维护了约 58 个与 C 结构对应的 eBPF map 结构，靠手写字节序编解码和大小检查保持一致。
- 不用 cgo 就无法承载 C ABI 的插件库，插件只能跑在独立 worker 里，靠 socket 协议加"worker 本地 syscall"绕开。
- netlink、ioctl、kfuncs 交接 ABI、SCM_RIGHTS 这些底层接口在 Go 里写起来都很绕。

Rust 版可以用 `#[repr(C)]` 和由头文件生成的类型对齐 eBPF 结构，宿主与 worker、SDK、插件共用类型 crate。预计主进程实际内存占用能少 20 到 30 MB；转发性能不变，因为转发全在 eBPF 里。

## 2. 必须保持不变的约定

下面每一类都单独盘点成清单，位于 `docs/riir/`。清单是重写时逐条对照的依据。

只有这些对外约定必须和 Go 版兼容。清单以外的部分不要求逐行照搬 Go（用户 2026-11-25 确认）：内部结构、算法、并发方式都可以重构和优化，只要功能一致；其余错误和日志的措辞可以改，意思不变即可；Go 版的 bug 可以顺手修。每处有意的行为差异都记进移植报告，A/B 对照时按预期差异处理。细则见 `docs/riir/CONVENTIONS.md` §1。

| 类别 | 清单 | 内容 |
|---|---|---|
| 配置与命令行 | `config-cli.md` | config.json 的每个键、默认值与校验；`veer` 的子命令、输出格式与退出码（deploy.sh 会解析）；内部进程模式；环境变量；信号；安装目录里的文件；启动与退出顺序 |
| HTTP API | `api.md` | 每个路由的请求和响应；认证（Bearer、会话、CSRF、插件管理令牌）；TLS；静态资源；WebUI 依赖的字段 |
| 存储 | `storage.md` | forward.db 的表、索引和迁移顺序；密钥文件格式；插件状态目录；回滚到 Go 版时的前向兼容 |
| 内核数据面 | `dataplane.md` | eBPF 对象、程序、tail call 布局；每个 map 的类型、键值布局与大小计算；加载时设置；挂载方式；bpffs pin 路径；reconcile 与维护循环；热重启交接 |
| 插件宿主 | `plugins.md` | manifest；宿主与 worker 的协议；宿主 API 方法；资源、事件、定时器；插件数据面；托管进程与 keeper；包、仓库与签名校验 |
| 网络服务 | `netservices.md` | 用户态转发的 worker 协议；托管网络、DHCP、RA、IPv6 分配；出向 NAT 在 eBPF 以外的部分；netlink 订阅 |

## 3. 架构

### 3.1 crate 划分

全部放进现有的 Cargo workspace，位于 `crates/` 下。

**按 Go 的包结构一一对应，不按子系统重新划分。** `internal/app` 是一个 12.7 万行、内部互相引用的大包，状态都挂在 ProcessManager 上。按子系统拆成多个 crate，就得先设计大量 Go 里不存在的跨 crate 接口，移植时也没法逐文件对照。所以：
- `internal/app` 对应一个 crate `veer-app`，每个 Go 文件（或一组紧密相关的文件）对应一个 Rust 模块，模块开头注明移植自哪些 Go 文件；
- `internal/` 下的其他小包对应各自的 crate，或合并成同一个 crate 的模块。

| crate | 对应的 Go 代码 |
|---|---|
| `veer`（可执行文件） | `main.go` |
| `veer-app` | `internal/app`（含 `kernel/source.go` 嵌入的模块源码） |
| `veer-model` | kernelcap、managednet、netinfo 这几个小包里带 JSON tag 的类型，由 `scripts/riir/typegen` 从 Go 源码生成。`internal/app` 自己的类型生成到 `veer-app` 的 `model` 模块里，这样移植代码可以像 Go 一样直接给它们写方法 |
| `veer-gocompat` | Go 标准库行为的复刻：JSON 编解码、时间格式、`log` 包的输出格式、`fmt` 的数值格式、FNV/fmix 等哈希；还有 `internal/hostvalue` |
| `veer-store` | `internal/store`，以及 `internal/app` 里的 `db_*.go` |
| `veer-sys` | `internal/netinfo`、`nlretry`、`netutil`、`ipcmd`、`ipcsec`、`socketio`、`procrun`、`tproxysetup`、`kernelcap`、`hotrestart`，各成一个模块 |
| `veer-unixcrypt` | `internal/unixcrypt` |
| `veer-netservice` | `internal/netservice` |
| `veer-managednet` | `internal/managednet` |
| `veer-ebpf` | cilium/ebpf 在 Veer 里的用法：对象加载、map 与程序的系统调用、pin、挂载、map 替换、设置值折叠（第 1 阶段已验证） |
| `third_party/aya-obj` | vendor 进来的 aya-obj 0.2.1，加上小范围修补 |

插件 worker 和 keeper 保持原样，仍按现在的方式嵌入主程序。宿主与 worker 之间的协议类型先在 Rust 宿主里实现；等两边都稳定后，再抽成共用 crate。

### 3.2 运行时与主要依赖

- **异步运行时**：tokio，负责 HTTP、定时器、netlink 订阅和子进程。阻塞的系统调用（遍历 map、加载 eBPF）放在专用线程上跑。
- **HTTP 与 TLS**：hyper/axum 和 rustls。自签名证书用 rcgen 生成。
- **SQLite**：rusqlite（bundled）。文件格式和 Go 版使用的 modernc.org/sqlite 相同，迁移逻辑逐条照搬。
- **eBPF**：aya-obj 负责 ELF/BTF 解析和重定位；加载、pin、挂载的系统调用自己写。理由见 3.3。
- **netlink**：netlink-packet-route 和 netlink-sys；genl 和特殊消息自己编码。Go 版遇到过的坑见备忘里的 netlink 笔记。
- **序列化**：serde/serde_json。字段名、`omitempty` 和 `omitzero` 的行为都要和 Go 版对齐，WebUI 依赖这些。
- **签名校验（TUF/sigstore）**：等 `plugins.md` 盘点出 Go 版的具体做法再定。Rust 生态里这部分最不成熟，必要时照 Go 的实现自己写。

### 3.3 eBPF 加载器

Go 版依赖 cilium/ebpf 的三个能力：
1. **MapReplacements**：用热重启 pin 下来的 map，替换对象里同名的 map；
2. **设置 `.rodata` 常量并冻结**：常量是 `forward_load_traffic_stats`；
3. **加载前改写指令**：`foldKernelLoadSettings` 把读取设置值的指令折叠成立即数。

aya 的高层加载器是一条固定流水线，前两项都不支持。libbpf-rs 支持替换 map，但它的重定位记录会覆盖折叠后的指令，而且要交叉编译 libbpf、libelf 和 zlib 这些 C 依赖。

所以选用 aya-obj 做解析和重定位：`relocate_maps` 可以传入我们自己给的 map fd，重定位之后的函数指令也可以直接改写。加载、pin、挂载的系统调用自己写。这样替换和折叠都能和 Go 版逐条对齐，而且是纯 Rust，可以沿用 worker 现有的 cargo-zigbuild 四目标构建。

数据面清单还列出了加载器必须原样做到的其他几点：
- 对象用 `-mcpu=v1` 编译；map 用旧式的 20 字节 `SEC("maps")` 定义；一个 `SEC("xdp")` 里有多个程序。
- 除了设置值折叠，TC 程序里所有 `ktime_get_ns` 调用都要换成 `ktime_get_coarse_ns`。
- 要处理 veer_kfuncs 模块的 kfunc 重定位：BTF id 来自模块 BTF，通过 fd_array 传入。
- map 替换要能把任意 fd 交给任意名字的 map。热重启时，前任正在用的 flows、nat_ports、nat_peers 如果正是新进程要建的 map，就按原名接管，否则以 `*_old_*` 的名字接管为旧 bank，并带有迁移标志和容量覆盖。
- 挂载交接要做到不断流：
  - cls_bpf 过滤器在同一 ifindex、parent、优先级（转发 20/21，回包 10/11）、handle（转发 10/11，回包 20/21）和协议上原地替换；
  - tcx link 是 pin 住的，按优先级锚点原地更新；
  - prog array 要 pin 住，保证 tail call 不断；
  - XDP dispatcher 用 `XDP_FLAGS_REPLACE` 替换。
- 5.10 和 5.15 的验证器预算没有余量，所以生成的指令必须和 Go 版一致。

这个设计先由第 1 阶段的加载验证来证明（结果见 `docs/riir/spike-ebpf.md`），通过之后才往下做。

**第 1 阶段结论（2026-11-25，通过）**：
- 6.12、5.15.0-25、5.10.0-32 上，TC（设置开和关）、XDP（设置开和关）、插件 XDP dispatcher 共 86 个程序与 Go 版逐个一致：原始指令数、验证器处理的指令数、翻译后的指令数和内核程序 tag 都相同。我在 6.12 上独立重跑了一遍，结论一致。
- cls_bpf、tcx 和 XDP 挂载都正常；接管真实 Go daemon pin 下来的 map 后，条目完整，连接没断。

生产版在验证版基础上要改的地方：
- **vendor aya-obj 并直接修补**：放在 `third_party/aya-obj`。修补内容包括接受 `xdp/veer_plugin_*` 和 `tc` 段名（验证版是在解析前改段名绕过去的）、识别 extern kfunc、把 `todo!()` 改成返回错误。修补尽量小，方便以后跟进上游。
- **kfunc 带模块的路径**：veer_kfuncs 模块加载时的 kfunc 路径还没测过（测试机上没有这个模块），列为第 3、4 阶段必须通过的验收项。
- **验证版没做的部分**：对象规格校验、自适应容量、布局复制、热重启的前任一侧、XDP 接管、插件对象，以及加载失败后带日志重试。这些归入第 3 阶段的 A、B 方向。

### 3.4 Go 兼容层

清单里反复出现同一类风险：数据或指纹本身就是 Go 标准库的输出。这些不交给各个子系统各自处理，统一放在 `veer-types` 的 `gocompat` 模块里，用 Go 生成的样本逐字节对比测试。

| 项目 | Go 的行为 | 用在哪里 |
|---|---|---|
| JSON 编码 | 结构体按字段声明顺序输出；map 的键排序；`<`、`>`、`&` 和 U+2028/2029 转义成 `\u003c` 这类形式；浮点数用最短表示，指数小于 -6 或不小于 21 时用 `1e+21` 这样的科学计数法；nil 切片输出 `null`，空切片输出 `[]`；`json.Encoder` 在末尾加换行 | API 响应；托管进程认领指纹（对 `json.Marshal` 的结果取 sha256）；schema 摘要；插件记录的规范 JSON |
| JSON 解码 | `DisallowUnknownFields` 严格拒绝未知字段；字段名大小写不敏感匹配；数字转换规则 | API 请求；manifest；插件协议 |
| 宿主调用的参数 | `internal/hostvalue` 按 JavaScript 规则转换类型；部分方法的含义随参数个数变化 | 插件宿主 API |
| 错误文本 | 英文消息原样返回：WebUI 按原文翻译，插件会收到原文，部分处理器靠匹配消息决定返回 404 还是 400 | API、宿主 API |
| 确定性编号 | DHCPv4 用 FNV-1a-32，IPv6 种子用 FNV-1a-64，worker 槽位用 fmix64，还有负数的合成 ID | 托管网络、用户态 worker |
| 会话票据 | HMAC 输入每段后接 `\0`；base64url 不带填充；票据 JSON 带 `v:1` | Web 认证：Go 版和 Rust 版签发的会话要能互认 |
| 规则 ID 与规则版本号 | ID 由 `meta.json` 里的 `candidate_rules` 保持稳定（基于 FNV 分配）；版本号是一段小端打包数据的 sha256 的前 8 字节，带标志掩码和网桥父接口替换 | 每条 flow 都存着这两个值；算出来不一样，接管来的 NAT flow 就失效 |
| 密钥信封 | AES-256-GCM，固定 AAD；嵌套字段路径用 `json.Marshal` 拼出来（会转义 `<>&`）；密钥轮换经 keyring 文件分两步 | 插件密钥：路径拼法不同就解不开 |

### 3.5 构建与发布

- 和 worker 一样用 cargo-zigbuild 构建四个目标：x86_64 和 aarch64，各有 gnu（glibc 2.17）和 musl。
- eBPF 对象、WebUI 和 worker 用 `include_bytes!` 嵌入，嵌入方式和 Go 版一致。
- Release 包的文件名、目录结构和 `VERSION` 都不变，`deploy.sh` 不需要知道主程序换了语言。
- `veer version` 的输出格式保持不变：`go:` 这一行改成 `rust:`，脚本只读第一行。

## 4. 阶段与退出条件

每个阶段只有在退出条件满足后才进入下一阶段。任何一步出现无法在本阶段内解决的问题，就先停下（block），把问题、证据和可选方案报告给你，等你决定。

| 阶段 | 内容 | 退出条件 |
|---|---|---|
| 0. 基线与方案 | 记录基线；盘点约定清单；写本文档 | 6 份清单齐全；本文档定稿 |
| 1. eBPF 加载验证 | Rust 加载器加载 TC、TC-stats、XDP 对象，做折叠、tail call、挂载，并接管 Go 版 pin 的 map | 6.12、5.15.0-25、5.10 上所有程序都通过验证器，处理的指令数与 Go 版一致或有合理解释；tcx 和 cls_bpf 挂载后流量正常；能接管 Go 版留下的 map，条目完整 |
| 2. 基础层 | 建好全部 crate 和移植规范（`docs/riir/CONVENTIONS.md`）；并行完成底层 crate：`veer-gocompat` 与类型生成器、`veer-model`、`veer-store`、`veer-sys`、`veer-unixcrypt`、`veer-netservice`、`veer-managednet`，以及生产版 `veer-ebpf`；集成测试改成都能指定外部二进制 | 底层 crate 的单元测试（从 Go 测试移植）全部通过；Go 生成的样本数据逐字节一致；Rust 能读写 Go 生成的数据库，Go 也能读写 Rust 写过的数据库 |
| 3. 移植 `internal/app` | 按依赖层分批，每批由多个 agent 并行移植一组 Go 文件，我负责协调和合并 | 每组都有从 Go 移植来的单元测试并通过；最后一批完成后，Rust 版能用现有安装的配置和数据库启动 |
| 4. 集成与内核矩阵 | 全量单元测试与集成测试；kernel-load-matrix；四目标构建；测试机和测试 VM 上的特权测试（盘点与分组见 `docs/riir/phase4.md`） | 现有 CI 的全部检查都改为针对 Rust 版并通过 |
| 5. A/B 对照 | 同配置同流量下对比 Go 基线和 Rust 版：功能、性能、内存、热重启；Go→Rust→Go 升级和回滚演练；churn soak | 没有功能回退；第 5 节列出的指标不比 Go 版差 |
| 6. 切换 | `riir` 完整合入 dev，dev 只保留 Rust：Go 源码、Go 工具和依赖 Go 的脚本从 dev 删除，脚本、release 和 CI 都改为不需要 Go。dev 上测试完成后，先把 main 上的 Go 代码存档到单独的分支（名称届时定），再把 main 也改成 Rust：Rust 成为主线，Go 只在存档分支里。然后发版、部署到 PVE | 第 4、5 阶段都完成后进行；合入 dev、建存档分支、合入 main、发版、部署各自需要你确认。合入 dev 前先定：门禁里作为黑盒驱动的 Go 测试，在 CI 里从 Go 存档分支或 `riir-go-baseline` 构建，还是改写成 Rust；OVH 服务器跟随 dev 部署，合入 dev 会改变它运行的版本，合入 main 和发版会改变 PVE 拿到的版本 |

### 并行方式

- **组的大小**：每个 agent 一次只负责 3 千到 6 千行 Go。太大的话单个 agent 的上下文装不下，容易做一半就失控。
- **工作目录**：agent 都在同一个 checkout 里，只改自己负责的 crate 或模块，各自用独立的 `CARGO_TARGET_DIR` 并行构建。agent 不提交，我审查后按组提交到本地 `riir`。
- **测试机**：只有一台，所有特权测试都用 flock 排队。

**第 3 阶段的分批**，按 `internal/app` 内部的依赖层：

| 批次 | 内容 | 大致规模（Go 行数） |
|---|---|---|
| 3a 基础 | 配置、模型辅助、数据库访问、日志与启动阶段、通用工具 | 约 1 万 |
| 3b 内核与网络底层 | 内核运行时的加载、reconcile、维护、统计、NAT、热重启、kfuncs 模块；网络服务；用户态 worker | 约 3.5 万 |
| 3c 插件宿主 | manifest 与目录、worker 协议、宿主 API、资源与状态、事件与定时器、插件数据面、托管进程、包、仓库与签名校验 | 约 6.3 万 |
| 3d 组装与对外接口 | ProcessManager、HTTP API 与认证、命令行、启动与退出顺序 | 约 2 万 |

每批开始前，我把这批的 Go 文件列成表，分给 agent；批内的组互相调用时，先约定好接口签名再并行写。

## 5. 验证与 A/B 方法

**功能**
- Go 版的黑盒集成测试会启动真实 daemon，通过 API 和网络命名空间来驱动它。同一套测试分别对 Go 基线和 Rust 版各跑一遍。
  - 大部分测试已经能指定外部二进制：`buildDataplanePerfBinary` 读取 `FORWARD_PERF_BINARY`，出向 NAT、IPv6 分配、规则变更、NAT peer、热重启检查等 32 处都经过它。
  - 插件集成测试有的用 `os.Executable()` 或自己构建二进制，第 2 阶段逐个改成同样能指定外部二进制。
- 审计结论（2026-11-25）：`internal/app` 的 321 个测试文件里，只有 17 个文件（65 个测试）通过 `buildDataplanePerfBinary` 启动外部 daemon，可以直接拿来跑 Rust 版。其余测试（包括 105 个插件集成测试）在测试进程里直接调用 `ProcessManager` 和 `store`，只能测 Go 实现，无法指向 Rust 二进制。这部分的覆盖靠两条路补：各组移植 `_test.go` 成 Rust 测试；再为插件宿主补一组只走 API 和插件协议的黑盒测试（PPPoE 黑盒、防火墙共存、原生 echo 延迟已经是黑盒）。
- 用同一份配置和数据库启动两个版本，把所有只读 API 的输出规范化后逐字段比较。
- WebUI 的 Playwright 测试也对 Rust 版跑一遍。

**升级与回滚**
- Go 基线热重启到 Rust 版：NAT 连接、规则计数、插件 worker、keeper 和 sing-box 都要保留，用 `veer-state.py` 前后对照。
- Rust 版热重启回 Go 基线，要求同上。
- 用上一个 release 的 `deploy.sh` 做升级演练。

**性能与资源**（测试机或测试 VM 上，同一负载）

| 指标 | 方法 |
|---|---|
| 空闲 CPU | 600 秒采样，主进程加 worker |
| 内存 | PSS、RSS、匿名内存，空闲和负载下各测一次 |
| 启动 | 冷启动到 readyz 的时间；热重启期间转发中断的时间 |
| 控制面延迟 | reconcile 用时；API 延迟（例如 `/api/kernel/runtime`、`/api/plugins`）；链路抖动时的 CPU |
| 转发 | 吞吐和每包 BPF 时间（按性能对比笔记里的拓扑）。转发路径没变，这一项用来确认没有退化 |
| 稳定性 | churn soak：规则增删、热重启、API 轮询 |

## 5.1 有意的偏差

下面几处 Rust 版不照搬 Go 版，A/B 对比时把它们排除在外：

| 位置 | Go 版 | Rust 版 | 理由 |
|---|---|---|---|
| `/debug/pprof/*` | Go 运行时的各种 profile | 保留路径和认证；通过认证的请求一律返回 501，正文说明改用 perf 采样（`perf record -g -p <pid>`）。3d-2a 定下，原先打算用 pprof-rs 输出 CPU profile，没有做；第 5 阶段如果需要内置 CPU profile 再加 | Rust 没有 Go 运行时；这是调试接口，没有脚本依赖。唯一读它的是 TestDaemonChurnSoak 的 goroutine 计数，4b 的驱动补丁在 501 时跳过这一项 |
| 插件的 `net.http.request` | Go transport 自动带 `Accept-Encoding: gzip`，收到后透明解压 | 不请求 gzip；请求头名与 Go 一样按规范大小写写出（5e 发现 hyper 原先写小写，已改） | 插件拿到的正文相同；只有服务端愿意压缩的大响应在线上多一些字节 |
| `veer version` | 第二部分有 `go:` 行；`--json` 里有 `go_version` | 文本改成 `rust:` 行，第一行格式不变；JSON 保留 `go_version` 字段，值为 `rust1.x.y` 这样的 Rust 工具链版本 | deploy.sh 只读第一行；JSON 字段不缺，读取它的程序不会出错 |
| `veer plugin contract` 的用法说明 | 提到一个并不存在的 `--types-output` | 照现状，不新增这个参数 | 这是 Go 版的已知小问题，等两边一起修 |
| `veer tls fingerprint -h`、`veer tls regenerate -h` | 空指针 panic，退出码 2（d136a63 的 bug） | 打印用法，退出码 0 | 修掉的 Go bug，5e 发现 |

静态文件服务原先也列在这里（打算不列目录、只响应 GET 和 HEAD），但实际移植照搬了 `http.FileServer` 的行为：目录列表和对其他方法的响应与 Go 版相同，5e 逐字节比对过，所以不算偏差。

## 6. 风险与停止条件

| 风险 | 怎么发现 | 应对 |
|---|---|---|
| 自研加载器与 cilium/ebpf 行为不同，导致验证器失败或 map 不兼容 | 第 1 阶段，在三个内核版本上对比 | 修加载器；修不了就停下 |
| 热重启从 Go 版接管失败 | 第 1 阶段做 map 接管；第 5 阶段做完整演练 | 必须过，过不了就停下 |
| JSON 输出细节不一致（字段缺省、零值、顺序），导致 WebUI 或脚本出错 | 第 2 阶段开始做 API 输出对比 | 用共享类型统一处理 |
| SQLite 驱动差异；回滚时 Go 版直接打开 Rust 版写过的数据库（deploy.sh 不备份 forward.db） | 第 2 阶段：用 Go 版生成的数据库读写，再交还给 Go 版读 | 切换之前，Rust 版的表结构与 Go 基线完全一致，不新增表、列或索引；时间戳文本格式照搬（SQL 写入的是毫秒加 `Z`，Go 写入的是 RFC3339Nano）；对方留下的未完成工作（包事务、资源迁移、恢复、密钥轮换）由下一个启动的程序完成，两边逻辑一致 |
| 签名校验库不成熟 | 第 3 阶段 D 方向 | 自己实现，并用 Go 版的测试数据比对 |
| 测试资源不够：测试机只有 1 GB 内存 | 第 3、4 阶段 | 需要时向你申请 PVE 测试 VM；把 CI 当作并行测试资源（推送 `riir` 分支前先问你） |
| 工作量超预期 | 每阶段结束时回顾 | 更新本文档的估计，并告诉你 |

## 7. 开发约束

- Rust 版只在 `riir` 分支上开发。对齐之前不合入 dev：OVH 那台服务器跟着 dev 部署。Go 版只修 bug。
- 提交用 Unicode01 身份，不加 AI 署名。推送分支、开 PR、部署前都先问你。
- 测试机的规则照旧：在 /dev/shm 里准备文件，用 flock 串行化，结束后清理。PVE 是生产环境，不在上面测试。

## 8. 进度

- 2026-11-25：记录基线 d136a63，建立 `riir` 分支。
- 2026-11-25：第 0 阶段完成，6 份约定清单齐全。
- 2026-11-25：第 1 阶段（eBPF 加载验证）通过，见 `docs/riir/spike-ebpf.md`。
- 2026-11-26：第 2 阶段完成，底层 crate 齐全，接口汇总见 `docs/riir/lower-crates-api.md`。
- 2026-11-30：第 3 阶段完成，`internal/app` 全部移植（各组见 `docs/riir/batches.md`）。退出检查：Go 版先建好一份安装（规则、站点、端口段、出向 NAT、托管网络和预留、IPv6 分配、带记录的原生插件），然后 Go 版、Rust 版、Go 版依次在这份安装上启动；45 个只读接口逐字段一致，经用户态规则转发正常，启动和退出日志一致，SIGTERM 后正常退出。
- 2026-11-30：第 4 阶段 4a–4g 完成（`docs/riir/phase4.md`）：发布构建、CI 门禁与 QEMU/内核矩阵都改为针对 Rust 版，Go 的黑盒测试作为驱动对 Rust 版运行，测试机与 PVE 测试 VM 上全部通过，没有发现 Rust 版的缺陷。第 5 阶段方案见 `docs/riir/phase5.md`。
- 2026-12-01：第 4 阶段完成。`riir` 改写历史去掉测试机和 PVE 地址后首次推送（用户同意），GitHub 上两个工作流在 471c3db 全部通过（plugin-release 17 个任务含 arm64，release 打包 amd64/arm64）；CI 暴露的都是测试依赖录制主机的问题，没有 Rust 版缺陷。
