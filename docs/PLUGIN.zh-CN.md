# Veer 插件开发指南

[English](PLUGIN.md) | 简体中文

仓库的 `plugins/` 目录存放随项目维护的运行时插件。Veer 默认关闭外部插件；手动设置 `plugins_enabled=true` 后扫描 `plugins/<plugin_id>/`，每个插件使用独立子目录。

插件是原生代码：控制面是一个实现 C ABI（[`sdk/native/include/veer_plugin.h`](../sdk/native/include/veer_plugin.h)）的共享库，由插件 worker 进程加载；数据面是 eBPF object。仓库提供 Rust SDK（[`sdk/native/rust/veer-plugin`](../sdk/native/rust/veer-plugin)），随仓库维护的插件都用它编写。

## 快速开始

AI 编程模型从 [PLUGIN-AI.md](PLUGIN-AI.md)（英文）开始：短短一页，讲机制怎么选、骨架、规则和检查。本文是它背后的参考手册。

Veer 支持 `control`、`pipeline` 和 `ui` 三种插件类型：`control` 用于控制面逻辑，`pipeline` 在控制面的基础上加载 eBPF 数据面，`ui` 用于注册 WebUI 页面和相关资源或动作。

控制面插件从创建到可安装包：

```text
veer plugin init --id my_plugin --kind control --directory ./my_plugin --sdk-crate <SDK>/sdk/native/rust/veer-plugin
cargo test --manifest-path ./my_plugin/Cargo.toml
bash <SDK>/sdk/native/build-plugin.sh ./my_plugin
veer plugin test --source ./my_plugin --format text
veer plugin pack --source ./my_plugin
```

`<SDK>` 是源码仓库根目录，或解开的 `veer-plugin-sdk.tar.gz` 中的 `veer-plugin-sdk/`；在 `<SDK>` 目录里运行时可省略 `--sdk-crate`（以及 `pipeline` 插件的 `--sdk-include`）。`build-plugin.sh` 按 manifest `control.library` 列出的目标（`x86_64-linux-gnu`、`x86_64-linux-musl`、`aarch64-linux-gnu`、`aarch64-linux-musl`）编译库：glibc 构建以 glibc 2.17 为下限，musl 构建动态链接 musl，两者都通过 `cargo-zigbuild`（`pip install ziglang==0.15.2 cargo-zigbuild`，再 `rustup target add` 对应目标）。没有 `cargo-zigbuild` 时只能用 `cargo` 构建本机目标；也可以在命令末尾只列出需要的目标。

UI 插件与数据面插件：

```text
veer plugin init --id my_ui --kind ui --directory ./my_ui
veer plugin init --id my_pipeline --kind pipeline --directory ./my_pipeline
veer plugin build --source ./my_pipeline --architectures all
veer plugin test --source ./my_pipeline --os linux --architecture amd64 --kernel 6.6.0 --format text
```

生成的插件直接可用：`control` 和 `ui` 应用一组记录并回答一个查询，`ui` 另带对应的页面；`pipeline` 把带 TC fallback 的 XDP Hook 绑定到设置记录里的接口，并读取它的计数器。`veer plugin build` 只编译 eBPF object；后续重建已有输出时显式加 `--force`。`plugin init` 的 JSON 结果会返回按当前插件类型生成的 `next_commands`。`lint/test` 默认输出适合自动化处理的 JSON，开发时使用 `--format text` 查看逐项检查结果。外部插件仓库可直接使用 SDK 中的 CI 模板 `sdk/plugin/templates/plugin-ci.yml` 与 `sdk/plugin/ci/verify.sh`；`VEER_PLUGIN_CFLAGS` 可追加 clang 参数，例如面向 5.12 之前内核的 `-mcpu=v1`。

## 基本结构

`plugin init` 生成的控制面插件：

```text
my_plugin/
  plugin.json
  Cargo.toml
  src/lib.rs
  lib/<triple>/libmy_plugin.so   # build-plugin.sh 的产物，打包时只带这些
  ui/index.html                  # 可选
```

`plugin.json` 是插件的全部静态契约：身份、权限、兼容范围、依赖、库的位置，以及它注册的运行时 surface（`control.register`）：

```json
{
  "api_version": "v1",
  "id": "my_plugin",
  "name": "My Plugin",
  "version": "0.1.0",
  "kind": "control",
  "stability": "lab",
  "compatibility": {
    "runtime": ">=1.0.0 <2.0.0",
    "control_api_abi": 1,
    "features": ["control.native.v1"]
  },
  "control": {
    "library": {
      "x86_64-linux-gnu": {"path": "lib/x86_64-linux-gnu/libmy_plugin.so"},
      "aarch64-linux-gnu": {"path": "lib/aarch64-linux-gnu/libmy_plugin.so"}
    },
    "worker": "shared",
    "permissions": ["plugin.register", "resource", "ui"],
    "register": {
      "resources": [{
        "id": "profiles",
        "methods": ["list", "get", "create", "update", "delete"],
        "runtime_update": "plugin_reconcile",
        "max_records": 64,
        "max_record_bytes": 4096
      }],
      "actions": [{"id": "apply", "runtime_update": "plugin_reconcile"}],
      "ui": {
        "static_dir": "ui", "entry": "index.html", "page": "my_plugin", "page_title": "My Plugin",
        "resources": [{"resource": "profiles", "methods": ["list", "get", "create", "update"]}],
        "actions": ["apply"]
      }
    }
  }
}
```

- `control.library` 按目标给出库路径，`sha256` 可选：声明时必须匹配；未声明时宿主在建立已应用快照时计算摘要，加载前校验库未被替换。`scripts/package-plugins.sh` 打包时为每个已构建的目标写入摘要，并删除未构建的目标。没有 `library` 的插件只注册 surface（声明式插件），任何需要 handler 的事件都会报错。
- `control.worker` 选择 worker：`shared`（默认，与其他插件共用一个 worker 进程）或 `dedicated`。共享 worker 中某个插件崩溃或超时后，宿主会把它降到独立 worker。共享 worker 退出后，下一次 handler 调用时才启动新的 worker 和实例，但 handler 被中断的插件例外（动作、定时器、事件、唤醒或资源应用执行到一半时 worker 结束、handler 超时或 panic）：handler 已经存下的内容保留，它设置的定时器丢失，所以不论插件在哪种 worker 里，宿主都会按下面的方式把它带回来并运行它的 reconcile。独立 worker（声明的或降级后的）在插件仍启用时结束，宿主不等下一次调用就把插件带回来：worker 自己退出（被杀、崩溃），或宿主因插件出错而停掉它（handler、加载或卸载超时，宿主调用次数超限，协议错误）时，宿主记一条日志，等待 250 ms 后启动新的 worker 和实例，并像激活时一样运行插件的 reconcile（`onReconcile` 和 `runtime_apply` 资源）；启动或 reconcile 失败时等待时间翻倍重试（最长 30 秒），直到成功或插件被停用、卸载。两分钟内接连结束的 worker，每次等待也翻倍（250 ms、500 ms … 最长 30 秒），重启成功不会让它重新变快；安静两分钟后回到 250 ms。停用、卸载、插件库更新、宿主关闭和热重启时结束的 worker 不走这条路。每次重启计入 `runtime.isolation.restart_count`。
- `control.upgrade_state: true` 表示插件实现 `onUpgradeSnapshot/onUpgradeRestore`（见下文）。
- `control.register` 的每个键对应一个注册方法，每项就是该方法接受的对象：`capabilities`（`plugin.capabilities`）、`virtual_interfaces`、`pipeline_nodes`（`pipeline.node`）、`handoffs`（`pipeline.handoff`）、`ebpf_objects`（`ebpf.loadObject`）、`ring_subscriptions`（`ebpf.ringSubscribe`）、`pipeline_attach`（`pipeline.attach`）、`hooks`（`hooks.attach`）、`resources`（`plugin.resource`）、`actions`（`plugin.action`）、`services`（`plugin.service`）、`subscriptions`（`events.subscribe`）和 `ui`（`ui.register`）。宿主按这个顺序注册，与库是否已加载无关；本文后面以 `plugin.resource({...})` 这类写法描述的注册参数，都写在对应的键下。
- 任一项可带 `"when": {"feature": "...", "not_feature": "..."}`，只在宿主 `available_features` 满足条件时注册；例如按 `dataplane.kfuncs.handoff.v1` 选择两份 eBPF object 之一。

插件 `version` 必须是完整 SemVer；`compatibility.runtime`、`compatibility.kernel` 和依赖版本使用 SemVer 约束。需要其他插件时显式声明依赖：

```json
{
  "compatibility": {
    "runtime": ">=1.0.0 <2.0.0",
    "control_api_abi": 1,
    "tc_pipeline_abi": 2,
    "os": ["linux"],
    "architectures": ["amd64", "arm64"],
    "kernel": ">=5.10.0",
    "features": ["control.native.v1", "dataplane.tc_pipeline.v2"]
  },
  "dependencies": [
    {"id": "wan_core", "version": ">=1.2.0 <2.0.0"},
    {"id": "optional_helper", "version": "^2.0.0", "optional": true}
  ],
  "conflicts": [
    {"id": "legacy_wan", "version": "<1.0.0"}
  ]
}
```

Veer 在加载插件库或 eBPF 前检查宿主 runtime、控制 API ABI、TC pipeline ABI、操作系统、架构、内核、feature、依赖版本、禁用状态、冲突和循环依赖。必需依赖按拓扑顺序注册和 reconcile，并按反向顺序 deactivate；可选依赖缺失不会阻止插件。运行时可通过 `plugin.host()` 查询 `runtime_version`、`control_api_abi`、`tc_pipeline_abi`、`os`、`arch`、`kernel_release`、`core_priority`、`features`、`available_features` 和 `feature_status`。`features` 是当前 Veer 二进制实现的稳定 API 集合；`available_features` 才表示当前内核、权限和系统能力实际可用，`feature_status[name].reason` 给出不可用原因。manifest 仍必须声明硬依赖，不能用运行时分支替代。原生插件、资源 schema、资源事务、宿主网络租约和批量网络事务分别使用 `control.native.v1`、`control.resource_schema.v1`、`control.resource_transactions.v1`、`control.net_leases.v1`、`control.net_transactions.v1` feature 标识。

`plugin.attachments()` 只读返回调用插件自己的数据面挂载状态，无需权限，只能在 runtime handler 中调用，注册、迁移和升级阶段会报错。结果为 `{mode, attached, reason, error, attachments}`：`mode`、`reason`、`error` 与 catalog 中该插件的 `runtime` 一致，Dispatcher 挂载失败（例如接口上已有其他 XDP 程序）时 `attachments` 为空、原因在 `error`，跳过不存在接口等提示在 `reason`；`attachments` 每项含 `hook_id`、`engine`、`attach`、`stage`、`interface`、`program`、`status`、`error` 和 `xdp_mode`，XDP Hook 的 `xdp_mode` 是该 Hook 在这个接口上的实际运行方式：Dispatcher 的 `driver` 或 `generic` 模式，或者 `tc`（运行 Hook 的 `tc_fallback` 程序，见“XDP 数据面插件”）；声明了 `tc_egress` 的 XDP Hook 在每个接口另有一条 `attach` 为 `egress`、`xdp_mode` 为 `tc` 的记录；其他引擎为空串，Netfilter Hook 另含 `namespace`、`family`、`netfilter_hook`、`phase`。同一 feature `control.attachment_status.v1` 还给 `plugin.host()` 增加 `kernel_engine_order`（配置的核心引擎顺序）和 `core_engine_pinned_to_tc`（最近一次核心 reconcile 是否因存在可运行的 TC/XDP 插件 Hook 而只用 TC）；`kernel_engine_order[0] == "xdp"` 且 `core_engine_pinned_to_tc` 为真时，插件可提示用户 XDP 核心因插件 Hook 退回 TC。非 Linux 宿主返回空列表、`["tc"]` 和 `false`。

`ebpf.monotonicMs()` 以毫秒（可含小数）返回 `CLOCK_MONOTONIC`，与 eBPF 程序中 `bpf_ktime_get_ns() / 1e6` 同一时钟，便于比较 map 中保存的 ktime 截止时间；无需权限，可在 runtime 与数据面状态迁移阶段使用，对应 feature `ebpf.monotonic_clock.v1`。非 Linux 宿主没有该时钟，只返回进程内单调递增的值，feature 标为不可用。

`plugin.host().resource_limits` 返回当前宿主实际采用的插件预算。宿主在加载 object 前按 program/map 数、指令数、map 类型、`max_entries` 和 possible CPU 数估算内核内存，并同时限制单 map、单插件与全局 map 占用；不受管理的 pinned map、Arena 和 StructOps map 会被拒绝。注册的 capability、resource、action、Hook、object 和逻辑接口也有数量上限。SQLite 写入在同一事务内检查单插件与全局字节预算，schema migration 超额会整体回滚。配置项集中在 `plugins_resource_limits`，catalog 的 `resource_usage` 会显示已准入的估算 map 内存、数据库实际占用及超限告警。

包 stage 会根据注册后的完整 surface 自动补充宿主要求：TC Hook 要求真实 `dataplane.tc_pipeline.v2`，XDP Hook 要求 `dataplane.xdp_pipeline.v1`（声明 `tc_fallback` 的再要求 `dataplane.xdp_tc_fallback.v1`，声明 `tc_egress` 的再要求 `dataplane.xdp_tc_egress.v1`），`state_maps` 要求 `ebpf.map_state.v1`，`net.admin/net.l2/net.tcp/net.udp` 权限分别触发 netlink、AF_PACKET 或 socket preflight，`net.namespace/net.tuntap` 还会检查 Linux namespace 与 `/dev/net/tun` provider，`net.*` 事件订阅会检查 link/address/neighbor/route netlink subscription。TC 探测复用 verifier/clsact 检测，XDP 探测检查 program type、prog-array 和接口枚举能力，bounded map read 还会检查 ring-buffer map；不满足时包在目录切换前被拒绝，而不是安装后才报错。

逻辑节点建议使用更明确的入口：

- `pipeline_nodes`（`pipeline.node({id, description})`）：声明纯 veer 逻辑链节点，不创建 Linux 接口。
- `handoffs`（`pipeline.handoff({id, type, description})`）：声明系统接入适配器，通常对应 bridge、veth、tun 或本机路由管理。
- `pipeline_attach`（`pipeline.attach({direction, attach, priority, program, interfaces})`）：声明 eBPF 程序应进入哪条 veer 逻辑链和 TC ingress/egress 挂载点；Veer 根据 core priority 自动编排 core 前后和 tail-call slot。条目还可以用 `policy` 声明写哪些策略记录字段（见“策略记录 ABI v1”），用 `flow_cache: "new_flows"` 声明 Hook 只需要看新连接（见“只看新连接的 Hook（`flow_cache`）”）。
- `virtual_interfaces` 与 `hooks`（`plugin.virtualInterface()`、`hooks.attach()`）是低层入口：`hooks` 用于 XDP 和 Netfilter，以及需要 `before`、`after` 或 `packet_metadata` 的 TC Hook，`pipeline_attach` 没有这几个字段。

### 宿主 API 的调用方式

本文用 `resources.set(resourceID, key, data, enabled, apply)` 这样的写法描述宿主方法：点分的方法名，加上按顺序的 JSON 参数。插件在 handler 里调用它们：

```rust
host.call("resources.set", json!(["profiles", "default", {"enabled": true}, true, true]))?;
let record = host.call("resources.get", json!(["profiles", "default"]))?; // 记录或 null
```

返回值是方法结果的 JSON（无返回值的方法为 `null`）；宿主拒绝调用（权限、阶段、参数校验或方法自身失败）时返回错误，错误文本就是本文所说的“抛错”内容。所有方法都经过同一张方法表、同一套权限检查和参数校验，Rust SDK 的 `Host` 为常用方法提供了带类型的封装（`host.resources_get`、`host.kv_set` 等）。方法清单、每个方法要求的权限和可调用阶段见 `GET /api/plugin-sdk-contract` 或 [`sdk/plugin/api-contract.json`](../sdk/plugin/api-contract.json)。

只是系统调用、背后没有宿主状态的方法由 worker 在插件进程内直接执行，不经过与宿主之间的连接：`net.link.get`、`net.link.list`、`net.link.getOffloads`（宿主网络命名空间内）、`net.l2.*`、`net.udp.*`、`net.icmp.ping`（宿主网络命名空间内）、`crypto.md5`、`crypto.randomBytes` 和 worker 定时器 `timer.local.*`，以及 `onLocalTimer` 里的 `ebpf.mapGet`/`ebpf.mapGetPerCPU`（清单见 contract 的 `worker_methods`，后两个见下文“worker 定时器”）。它们的参数、返回值、错误文本、权限、阶段限制和 `net_access` 检查与宿主实现一致，等待时间同样受 handler 截止时间约束；PPPoE 这类拨号插件的发现、认证、LCP/IPCP 和 keepalive 帧因此完全在插件进程内收发。指定其他网络命名空间的查询仍由宿主执行，因为这些命名空间归宿主登记。其余方法经宿主执行：存储与跨插件协调（`resources`、`kv`、`secret`、`events`、`plugins.*` 等）、网络变更（需要宿主的所有权登记、跨插件锁和崩溃回滚日志）、eBPF map 读写（map 属于宿主加载、会随升级替换的 object；只有插件用 `ebpf.mapOpen` 交给 worker 的 map 能在 `onLocalTimer` 里本地读）、`process.*`（托管进程与审计）、`net.socket.*`（宿主读取并把数据作为事件投递）以及 `net.http`/`net.dns`。`timer.*` 定时器和事件同样由宿主投递，因为 handler 的串行执行和上下文由宿主组织；只做本地工作的周期任务可以用 worker 定时器，不唤醒宿主。

注册方法（`plugin.*`、`pipeline.*`、`ebpf.loadObject`、`hooks.attach`、`ui.register`、`events.subscribe` 等）只在宿主按 manifest 注册时使用，handler 中调用会被拒绝；`kv`、`resources`、`secret`、`blob`、`timer`、`worker`、`net.*` 和 `ebpf.mapPut/mapDelete/mapClear` 这类有副作用的 API 只能在 handler 中使用。

## 控制面生命周期

控制面不进入 TC/XDP 热路径。插件库由 worker 进程（`veer-plugin-worker`，嵌在 veer 二进制中，启动时从内存文件执行；`ps`/`top` 中进程名为 `veer-plugins`，命令行为 `veer-plugin-worker <分组>`，例如 `shared`、`dedicated:<插件 ID>`）加载；每个插件在 worker 中有一个实例，实例在 handler 调用之间保持状态，同一插件的主控制事件串行执行。Veer 主进程持有数据库、Secret、网络对象的所有权与变更日志以及 eBPF object：worker 不持有 Web Token 或 SQLite 句柄，eBPF map 只持有插件用 `ebpf.mapOpen` 打开、只用来查询的句柄；只读网络查询和 L2/UDP 收发由 worker 用自己的 socket 完成（见上文）。插件只能调用 manifest 已授权且 contract 中存在的方法。

handler 收到一条消息：handler 名（`onReconcile`、`onResourceApply`、`onAction`、`onTimer`、`onEvent`、事件订阅声明的 handler 等）和上下文 JSON（`ctx.action`、`ctx.payload`、`ctx.resource`、`ctx.records`、`ctx.timer`、`ctx.event`/`ctx.events` 等）。插件不处理的 handler 返回 `Outcome::Unhandled`；返回值用于 `runtime_query` 动作、Worker 调用、升级 snapshot 和迁移结果。事件订阅的投递是批量的：一次最多 64 个事件放在 `ctx.events`，`ctx.event` 是其中最后一个，插件应按批处理以减少每事件开销。

### 进程与故障边界

worker 与主进程之间是有界的长度前缀帧：限制单帧大小、64 层 JSON 深度、单事件 4096 次 host call 和 20 秒执行时间；JSON 数字按 IEEE double 传递，需要精确表达超过 2^53 的计数或标识时应使用十进制字符串。插件 panic 由 SDK 在 ABI 边界捕获并作为错误返回，实例随后重建；handler 超时、worker 崩溃或协议错误会结束该实例（共享 worker 中的插件被降到独立 worker），不会自动重放失败事件，后续事件按 250 ms 到 30 s 的指数退避重建实例。`runtime.isolation` 报告承载插件实例的 worker 进程（PID、RSS）、重启次数与退避状态。

每个控制 handler 有独立的熔断：连续 5 次运行时故障后暂停 1 秒，之后每次翻倍、最长 1 分钟，同一时间只放一个恢复探测。只有运行时自身的故障计数：worker 崩溃或 panic、执行超时、帧或协议损坏。handler 正常运行后返回的错误（拒绝请求、上游不可达、外部 API 报错）说明运行时是好的，按完成的调用计，不会让这个 handler 或经它的其他调用被熔断。插件不必为了避免熔断而把业务错误包装成成功返回。熔断状态在 catalog 插件视图的 `runtime.control_health` 中可见。

原生插件运行在宿主授予的 worker 进程中，没有进程内沙箱：manifest 的权限、`net_access`、`resource_access` 等约束经宿主的调用和 worker 代为执行的方法；worker 的这层检查用于防止插件误操作，不构成安全边界，库自身直接执行的系统调用不受它们限制。只安装来源可信、签名验证通过的插件包。

插件管理的外部进程（`process.start` 等）放在每插件 cgroup v2 中并受 `plugins_resource_limits` 约束；`plugins_min_sandbox_level=full`（默认）时无法建立这些限制会拒绝启动进程，旧内核或开发环境可降为 `partial`、`minimal` 或 `none`。

systemd 部署保留文件系统只读保护和私有临时目录。命名 network namespace 的创建和删除由主进程在一次性锁定线程中进入宿主挂载空间执行，避免 namespace 只挂载在服务私有空间、随服务退出消失。部署通过 `VEER_HOST_MOUNT_NAMESPACE=/proc/1/ns/mnt` 指定宿主挂载空间，并为主进程增加打开该句柄所需的 `CAP_SYS_PTRACE`。直接从宿主 shell 运行时不需要设置该变量。关闭整个插件系统时不会启动 worker，也不会给 TC/XDP 每包路径增加分支或 IPC。

资源事务、插件包安装和实例热升级提供宿主可控制范围内的原子提交与失败回滚。普通 handler 内的 netlink 修改、eBPF map 写入、socket 写入、L2/UDP 发送和跨插件动作不能形成跨内核与外部对端的全局事务；插件必须使用幂等 reconcile、明确的 ownership 和补偿清理。handler 返回错误时仍会提交它已登记的 timer 变更；超时或实例退出则丢弃该未完成事件的 timer journal。插件在 handler 中写入自己 `runtime_apply` 资源并要求立即应用时，对应的 `onResourceApply` 在当前 handler 返回后执行。一轮 reconcile 中插件写过的资源会记入可回滚日志，这一轮提交或回滚之前，其他写入方写这些资源会得到 `plugin resource migration is pending`。宿主自己发起的 reconcile（失败后的重试、数据面自愈）与经 API 执行的动作、资源写入和启停互斥：后者等这一轮结束再执行，执行期间宿主推迟自己的 reconcile。插件包安装、批量安装和观察期回滚也先等正在进行的 reconcile 结束，再开启自己的资源迁移事务。

Veer 用 inotify 监视插件源目录，目录有变化时最迟约 2 秒后在独立后台任务中检查（无法监视时每 2 秒检查一次），重叠扫描会合并。文件身份、大小、mtime 和权限未变时复用内容 hash，每 30 秒重新计算完整内容指纹，因此保留大小和 mtime 的内容修改也会被发现。插件增删或 `plugin.json`、插件库、UI、eBPF object 变化只会设置 `update_available`，不会自动加载候选代码或重建数据面；在主机上运行 `veer plugin reload [ID...]` 会复制一份稳定候选快照，不使用扫描缓存，完成 manifest、库、UI 和 object 校验后再 reconcile。重启服务也会加载。校验或运行时切换失败会保留上一份已应用快照。

启动时同样先创建私有已应用快照；快照失败会保持外部控制面和数据面插件关闭，并在 catalog 中报告错误，绝不退回可变源目录直接执行。

需要在插件更新时保留实例内状态，可以设置 `control.upgrade_state: true` 并实现事务式升级钩子：

```rust
"onUpgradeSnapshot" => Ok(Outcome::Value(json!({"sequence": self.sequence}))),
"onUpgradeRestore" => {
    self.sequence = msg.ctx["upgrade"]["state"]["sequence"].as_u64().unwrap_or(0);
    Ok(Outcome::Done)
}
```

切换时 Veer 会暂停该插件的新调用，排空在途请求，在旧实例调用 `onUpgradeSnapshot`，再在候选实例调用 `onUpgradeRestore`；全部成功后才原子替换实例所有权。失败会丢弃候选并继续使用旧实例。首次启动没有可交接的状态时不调用 restore。`ctx.upgrade` 包含 `protocol_version`、`phase`、`scope`、`worker_name`、`from_version`、`to_version`、`state`、`timers` 和 `sockets`。每个 snapshot 必须是 JSON 值且不超过 256 KiB。snapshot/restore 阶段只允许 `log.*`；KV、resource、blob、timer、worker、network、注册 API 与 eBPF map API 均被禁止，避免候选失败后留下外部副作用。实现 restore 后，宿主持有的 timer 会保持原 generation 和触发时间，socket 句柄会在候选仍声明相同 `net.tcp`/`net.udp` 权限及 `net_access` 时转移。普通 reconcile 会继续持有未变化 object 的现有私有 map；object 字节变化时，只有旧、新版本都声明相同 `state_maps policy=preserve`、`schema_version` 相同且 map spec 兼容的 map 才会复用原 FD。实例 snapshot 与 dataplane map 状态是两套独立契约，不能互相替代。

声明 `worker` 权限后，`worker.dispatch(name, handler, payload)` 异步投递一个 handler。它在该插件的另一个实例中执行，所以 HTTP 探测这类阻塞工作不会挡住主实例的事件队列。原生插件不要使用同步的 `worker.call(name, handler, payload)`：它要由主实例执行，而主实例正在等这次调用，结果只会超时，工作进程随之被停止。每个插件最多同时保留 256 个 worker 请求和 16 MiB worker payload，超限调用会立即失败；`worker.stats()` 返回当前值、峰值、拒绝次数和上限。

### 服务线程（`veer_plugin::service`）

自己承载流量的插件（例如 `dns_core` 的 DNS 服务）在插件实例里起一个服务线程，用自己的 socket 和事件循环收发，查询不等 handler、也不经过宿主。Rust SDK 的 `ServiceThread` 管这个线程的生命周期：`ServiceThread::spawn(name, host, wake, body)` 起线程；丢弃 `ServiceThread`、调用 `stop()` 或实例停用时请求停止并等待线程返回（最多 5 秒，超时则留下该线程并记一条错误日志）。

- `wake` 是一个可在任意线程调用的函数，用来打断服务线程阻塞中的事件循环（`mio::Waker`、eventfd、条件变量等）；每条控制消息入队后和请求停止时都会调用它。
- `body` 收到 `Inbox`：每次被唤醒后用 `try_recv()` 取完所有控制消息，`stopping()` 为真时返回。
- `send(control)` 只投递；`request(timeout, |reply| Control::…(reply))` 投递一条带 `Reply` 的消息并等待服务线程 `reply.send(value)`，超时或服务已结束时返回错误。
- 服务线程只能调用 `Host::log`（含 `info`/`warn`/`error` 等）、`Host::post` 和 `Host::monotonic_ns`；其他宿主方法只能在 handler 所在的线程调用。
- `body` panic 或未被要求停止就返回时，SDK 用 `host.post` 给实例发一条 wake 消息（`MsgKind::Wake`），payload 为 `{"service": name, "event": "panicked" | "exited", "message": …}`，插件据此重启服务。请求停止后的返回不发消息。

### worker 定时器（`timer.local`）

宿主提供 `control.worker_timers.v1`（`plugin.host` 的 `available_features` 里有它）时，插件可以把只做本地工作的周期任务放进 worker：定时器在 worker 里计时，到期在插件实例上调用 `onLocalTimer`，不经过宿主，也不唤醒宿主进程。没有这个 feature 的宿主上应退回 `timer.*`；插件不应把它写进 `compatibility.features`，否则旧宿主会拒绝加载。

- `timer.local.setTimeout(name, delayMs, payload)`、`timer.local.setInterval(name, delayMs, payload)`、`timer.local.clear(name)`、`timer.local.list()`：需要 `timer` 权限，任何 handler 都能调用（由 worker 执行）。名字只能用字母、数字、`_`、`.`、`-`，最长 64 字节；间隔 10 ms 到 24 小时；payload 不超过 16 KiB；每个实例最多 32 个，同名再设会替换。
- 到期时 handler 名为 `onLocalTimer`，`ctx.timer` 含 `name`、`kind`（`timeout`/`interval`）、`delay_ms`、`payload`、`fired_at`（Unix 毫秒）和 `local: true`。它与宿主投递的消息在同一个实例线程上串行执行，最长 5 秒；每执行完一个定时器，先处理已在等待的宿主消息，再执行下一个到期的。周期定时器在自己的 handler 结束时又已到期的，从结束时重新计时。
- `onLocalTimer` 里只能调用 worker 自己执行的方法（`worker_methods`）以及 `log.*`、`host.post`；其他方法返回 `VEER_EPERM`。需要宿主的工作用 `host.post(payload)` 交给实例，随后在 `onWake` 里（`ctx.payload`）继续。消息按顺序逐条送达；与仍在等待的某条完全相同的会被略去，等待的消息满 64 条后新来的也会被略去。
- `ebpf.mapOpen(object, map)`：需要 `ebpf.map_read`，只能在宿主投递的 handler 里调用。宿主把该 map 的描述符随调用结果交给 worker，返回 `{object, map, id, type, key_size, value_size, max_entries, per_cpu}`（`id` 是内核里的 map ID，SDK contract 39 起有）；每个实例最多 16 个，同一 map 再打开会替换。此后 `onLocalTimer` 里的 `ebpf.mapGet(object, map, keyHex)`、`ebpf.mapGetPerCPU(...)` 由 worker 直接查询，结果和错误与宿主一致；在其他 handler 里这两个方法仍经宿主。句柄指向打开时的 map：object 重新加载（插件 reconcile、数据面重建）后要重新打开，例如在 `onReconcile` 里。
- 与 `timer.*` 的区别：worker 定时器不出现在 `timer.list` 里，不进入 handler 的 timer journal（设置和清除立即生效，handler 失败也不撤销），升级时不交接，worker 或实例重启后消失。插件应在 `onReconcile`、`onUpgradeRestore` 或第一次需要时重新设置。`onLocalTimer` 返回 `Outcome::Unhandled` 时该定时器被清除并记一条警告；返回错误只记日志，定时器保留。

Rust SDK 的 `Host` 提供 `timer_local_set_interval`、`timer_local_set_timeout`、`timer_local_clear`、`timer_local_list` 和 `ebpf_map_open`。测试里 `Harness::fire_local_timer(name)` 以 `onLocalTimer` 触发 worker 定时器（期间只放行 worker 方法），`Harness::deliver_posts()` 把 `host.post` 的内容作为 `onWake` 投递，`FakeHost::local_timers()`、`open_maps()` 用于断言。pppoe_client 的 LCP 保活就是这样做的：会话健康、没有记录要写时，保活只在 worker 里发 echo、读隧道计数；echo 失败、要计次或要刷新记录时才交给宿主。

### 插件之间共享 map（`ebpf.mapShare`）

运行时特性 `ebpf.map_share.v1`（SDK contract 39）。一个插件知道的事要进另一个插件的数据面程序，而且必须赶在包之前时用它，例如 dns_core 在回答之前把地址写进 vpn_core 的分流表。旧宿主没有这个特性，插件从 `plugin.host` 的 `available_features` 判断，不要写进 `compatibility.features`。

- `ebpf.mapShare(object, map, {plugins: ["dns_core"]})`：map 的主人调用，需要 `ebpf.map_read` 和 `ebpf.map_write`，只能在主实例里用；名单里的插件从此可以打开这一个 map，读写都行。名单整个替换上一份，给空数组就收回（已经打开的描述符仍然有效）。一个 map 最多给 8 个插件，一个插件最多共享 32 个 map。返回值与 `mapOpen` 相同。授权只在内存里，主人的实例结束就没有了，所以要在 `onReconcile` 里重新共享。
- `ebpf.mapOpen(object, map, {plugin: "vpn_core"})`：被授权的插件调用，需要 `ebpf.map_read` 和 `ebpf.map_write`。主人没有共享、没有启用或对象没有加载时报错。
- Rust SDK：`host.ebpf_map_share(object, map, &["dns_core"])`；`host.ebpf_map_open_shared("vpn_core", object, map)` 返回 `SharedMap`，它有自己的描述符，可以交给插件的任何线程，`get` / `put` / `delete` / `keys` 直接是系统调用，不经过宿主。map 满时 `put` 的系统错误是 `MAP_FULL`。测试用 `testing::MemoryMap`。
- 描述符指向打开时的那个 map。主人的对象重新加载之后可能是另一个 map（`id` 变了），主人应发一个事件让对方重新打开；vpn_core 用的是 `plugin.vpn_core.proxy_addresses`。
- 两个插件约定好 map 的格式，它就是两者之间的接口：改键或值的含义要换 map 名字。

插件库自己打开的 socket 不经过宿主的 `net_access` 检查；manifest 里的 `net.udp`、`net.tcp` 声明用于让权限摘要如实显示。带服务线程的插件应声明 `"worker": "dedicated"`，这样服务线程不与其他插件共用 worker 进程，宿主热重启时随该 worker 一起重启。独立 worker 在插件仍启用时结束（被杀、崩溃，或因 handler 超时等被宿主停掉）后，宿主不等下一次 handler 调用：约 250 ms 后启动新的 worker 和实例并运行插件的 reconcile，插件在 `onReconcile` 里重新起服务线程（见上文 `control.worker`）。

### 测试

Rust SDK 的 `testing` feature 提供 `FakeHost` 和 `Harness`：`Harness` 读取插件自己的 `plugin.json`，像宿主一样构造 handler 上下文、投递事件和 ring 记录、在 handler 之后应用本插件的 `runtime_apply` 资源；`FakeHost` 在内存中实现 resources、KV 和 timer，记录每次调用，其他方法（内核、其他插件、进程）由测试用 adapter 建模：

```rust
use veer_plugin::testing::{FakeHost, Harness};

let fake = FakeHost::new();
fake.adapter("net.link.get", |args| Ok(json!({"name": args[0], "up": true, "kind": "dummy"})));
let mut h = Harness::<Control>::load(concat!(env!("CARGO_MANIFEST_DIR"), "/plugin.json"), fake.clone());
h.reconcile()?;
h.action("apply", json!({}))?;
h.fire_timer("repair")?;
assert_eq!(fake.data("profiles", "default")["enabled"], true);
```

特权方法默认返回“未建模”错误，必须逐项提供 adapter；测试宿主不会把 netlink、raw L2、socket 或 eBPF 操作伪装成成功。它用于控制逻辑单测，不能替代 `veer plugin test` 的真实 manifest 与注册校验，也不能替代 Linux netns 和目标运营商环境验收。随仓库维护的插件的 Rust 测试用 `cargo test --workspace` 运行。

发布前使用运行时自带 conformance 命令。`test` 会执行目标环境兼容检查、两次独立注册并比较 surface digest，再完成一次确定性打包/解包回读；stable 控制插件必须显式声明当前 `control_api_abi`，stable 数据面插件还必须声明 `tc_pipeline_abi`。

```text
veer plugin test --source ./plugins/my_plugin --os linux --architecture arm64 --kernel 6.6.0 --format text
veer plugin contract --check ./sdk/plugin/api-contract.json
veer plugin contract --output ./api-contract.json
```

`GET /api/plugin-sdk-contract` 返回运行中二进制生成的同一份权威契约。契约摘要按 canonical JSON 计算；控制方法、feature、资源限制或 pipeline ABI 发生漂移时，仓库契约测试和 `contract --check` 都会失败。`control.capabilities` 为每个宿主方法声明必需/任一/条件权限、可调用阶段、主实例/Worker 范围以及请求和响应上限；`netfilter_pipeline` 声明原生 Hook placement 契约，`operations` 公开持久 operation 的状态和配额，`control_methods` 是同一注册表生成的方法名列表。

### 兼容与 ABI 演进

- `api_version` 定义 manifest 格式；`compatibility.runtime` 定义 Veer 插件运行时的 SemVer 范围；`control_api_abi` 和 `tc_pipeline_abi` 分别定义宿主 API 语义及 TC map/context/tail-call 契约；`veer_plugin.h` 的 `VEER_PLUGIN_ABI_MAJOR/MINOR` 定义库与 worker 之间的 C ABI。它们不是同一个版本号，不能互相替代。
- 当前稳定契约为 runtime `1.0.0`、control API ABI `1`、TC pipeline ABI `2`、插件 C ABI `1`。stable 控制插件必须声明当前 control ABI；带 object 或 Hook 的 stable 插件还必须声明当前 TC ABI。未声明 ABI 的 lab/preview 插件不获得跨版本兼容保证。
- 同一 ABI 内只允许增加可选方法、feature、字段和提高上限；删除方法、改变参数/返回语义、收紧既有配额，或改变共享 eBPF map、context、返回动作和 tail-call 布局都必须提升对应 ABI。
- 插件必须按 feature 探测可选能力，并忽略返回对象中的未知字段。宿主不会把缺失的内核、权限或系统工具能力伪装成可用。
- ABI 提升前必须保留旧 contract fixture 和 conformance 测试，明确兼容窗口或提升 runtime major；不能只修改 `api-contract.json` 让漂移测试通过。Control ABI 1 和 TC ABI 2 的历史边界固定在 `sdk/plugin/fixtures/`，方法改名/删除或 TC slot/map/context 漂移会直接失败。`sdk/plugin/api-contract.json`、`webui.d.ts` 和 `veer_plugin_helpers.h` 必须随同一提交更新。

## 资源、动作和持久化

插件 UI 和控制脚本都应通过注册资源表达持久化配置。资源数据存 SQLite，按 canonical JSON 比较，字段顺序不构成变更。

不适合 JSON 的证书链、协议缓存或其他二进制大对象使用独立 `blob` 权限。Blob 位于私有 `plugins.veer-state/blobs/<plugin>/`，单文件使用带长度和 SHA-256 的版本化头，提交前写入同文件系统临时区并 `fsync + atomic replace`；正式文件会进入 `veer plugin backup/restore`，未提交 upload 不进入备份。默认每对象 64 MiB、每插件 1024 个/256 MiB、全局 2 GiB，可由 `plugins_resource_limits` 收紧。

小于等于 1 MiB 的数据可直接原子写入：

```rust
host.call("blob.put", json!([{"key": "peer-cache", "payload_hex": "010203"}]))?;
let chunk = host.call("blob.read", json!([{"key": "peer-cache", "offset": 0, "max_bytes": 65536}]))?;
host.call("blob.verify", json!([{"key": "peer-cache"}]))?;
```

较大数据使用 `begin -> write -> commit`，每个 write 必须给出连续 offset，单块最大 1 MiB；可在 begin 声明 `expected_bytes` 和 `sha256`，commit 不匹配时不会替换旧对象。另有 `abort/stat/list/delete`。每插件最多 8 个、全局最多 64 个在途 upload，临时字节也受独立配额；禁用、冷替换、进程退出和 generation 切换会中止未提交 upload，已提交 Blob 保留。Blob 以 `0600` 明文存储，不应用来替代会自动加密和脱敏的 `secret` API。该能力对应 `control.blobs.v1`。

### 文件区（`control.files`）

规则集、地理数据库、要导入的程序包这类由用户上传、可能有几百 MiB 的文件放在文件区，不经过 action JSON、Base64 或 Blob。插件在 manifest 的 `control.files` 里声明区域，并申请 `files` 权限；对应 feature `control.files.v1`（SDK 契约 35）：

```json
"permissions": ["files"],
"control": {"files": [{
  "area": "rulesets",
  "description": "Rule sets and geodata",
  "max_bytes": 134217728,
  "max_files": 128,
  "extensions": [".srs", ".mrs", ".dat"],
  "verify_action": "file_verify",
  "ui": ["list", "get", "put", "delete"]
}]}
```

- `area` 为 `^[a-z0-9][a-z0-9_-]{0,31}$`，每插件最多 16 个。`max_bytes` 是单文件上限，`max_files` 为 1–4096，`extensions` 最多 16 个后缀，省略时不限。文件名是一段 `^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`，没有子目录。
- 数据流式写进 `<plugins_dir>.veer-state/files/<plugin>/`：边写边算 SHA-256，按摘要存成不可变对象，再原子替换名字指向的记录，所以同名替换提交前旧文件照常可读。SQLite 里没有这些数据。同时进行的上传每插件最多 4 个、全局最多 16 个。
- 宿主只检查身份、只读模式、名字、区域声明的大小、个数和后缀，以及管理员在 `config.json` 设的兜底配额 `plugins_resource_limits.plugin_file_mb`（默认 4096）和 `global_file_mb`（默认 16384）。文件内容能不能用由插件判断：声明了 `verify_action` 时，宿主在提交写入或删除前以 `runtime_query` 方式调用这个动作，载荷为 `{"op":"put","area","name","bytes","sha256","upload","replaces"}` 或 `{"op":"delete","area","name","bytes","sha256"}`。返回 `{"accept": false, "error": "..."}` 时拒绝，HTTP 应答 `422`、`code=plugin_file_rejected`，`error` 原样是插件给的原因；动作本身失败也按拒绝处理。校验时用 `files.read({upload, offset, max_bytes})` 读还没提交的数据。
- 控制面方法：`files.list({area})`、`files.stat({area, name})`（不存在时为 null）、`files.read({area, name | upload, offset, max_bytes, encoding})`（每次最多 1 MiB；`encoding` 为 `hex`（默认，返回 `payload_hex`）或 `text`）、`files.put({area, name, payload_hex | text})`（最多 8 MiB；插件自己写的文件不经过 `verify_action`，内容由插件写入前自己检查）、`files.delete({area, name})`。文件信息为 `{area, name, bytes, sha256, updated_at}`。
- 大文件不必经过插件：`process.binaryInstall` 的 `file: "<area>/<name>"` 直接从文件区安装程序，`process.start` 的 `files` 把文件复制进进程的工作目录（见下文 `process.start` 的 `work_dir` 说明）。
- `ui` 决定插件自己的页面能用哪些方法，页面通过 `VeerPluginHost.files` 上传、读取和删除（见“WebUI 和插件通信”）；HTTP 接口见 [API.md](API.zh-CN.md) 的“插件文件区”。
- 文件区进入 `veer plugin backup/restore`（不含进行中的上传），清除数据的卸载会删除它。

资源的 `methods` 控制 HTTP/UI 可访问能力：

```json
"resources": [{
  "id": "sessions",
  "methods": ["list", "get", "create", "update", "delete"],
  "control_methods": ["list", "get", "create", "update", "delete"],
  "runtime_update": "runtime_apply",
  "secret_fields": ["password"]
}]
```

`secret_fields` 按字段名（忽略大小写）递归保护对象及数组元素中的字段，例如 `password` 同时覆盖 `wan.pppoe.password`。宿主会加密持久化数据，并在 HTTP/UI 响应中替换为 `__redacted__`；更新时省略的密码或该占位值会保留原密码，显式空字符串则表示清空。数组只对仍存在的对应位置保留密码，删除数组或元素不会将其恢复。旧明文配置会在插件加载时迁移；已有导出文件、备份和数据库历史页不属于自动迁移范围。

`control_methods` 只影响本插件控制面的 `resources.*` 调用。HTTP/UI 和跨插件访问只看 `methods`，因此派生状态建议对外只读、对本插件控制面可写：

```json
"resources": [{
  "id": "status",
  "methods": ["list", "get"],
  "control_methods": ["list", "get", "create", "update", "delete"],
  "runtime_update": "manual"
}]
```

资源可以用 `schema` 声明记录的 JSON Schema，每次写入都会校验。`schema_version`（默认 `1`）是这份 Schema 的版本：宿主把版本和摘要与记录一起保存，同一版本不能对应两份 Schema。Schema 的任何变化，包括新增一个可选字段，都必须提升 `schema_version`；否则在已保存旧 Schema 的主机上插件无法启动（`schema changed without increasing schema_version N`），记录保持原样。版本不同时，插件的 `onResourceMigrate` handler 会收到 `ctx.migration`（`from_version`、`to_version`）和 `ctx.records`，并返回 `{"records": [{"key", "data", "enabled"}]}`。没有这个 handler 的插件，只要全部记录都符合新 Schema，记录就原样保留，所以新增可选字段只需提升版本。这项变更与插件更新一起提交，更新失败时一并撤销。内置插件的历代 Schema 列在 `crates/veer-app/tests/fixtures/plugin_schemas/history.json`，测试会逐一接管每一版留下的数据库。

`runtime_update` 语义：

- `manual`：只落库或标记 pending，不自动重算。
- `plugin_reconcile`：宿主重算该插件的数据面（object、Hook、ring 订阅）。
- `runtime_apply`：触发资源级运行时应用，进入插件的 `onResourceApply` handler 或宿主 runtime update。
- 动作可使用 `runtime_query`：执行 `onAction` handler 并把 JSON 返回值放进 HTTP 响应的 `result`，不写 action runtime status、不触发 core 重分发，适合流量、链路和设备状态快照。返回值最大 64 KiB。宿主在只读模式下也照常执行，而且不检查它做了什么，所以要由插件保证：查询不改动实例内存以外的任何东西，包括记录、kv、密钥、文件、定时器、eBPF map、网络配置和别的系统。把读到的内容留在内存里（缓存、算速率用的上次计数、检查结果）是允许的。只有文件区的 `verify_action` 例外：它是宿主在上传或删除时调用的一步，可以设一个定时器，等文件就位后再去读。

#### 只读模式

宿主开启[只读模式](API.zh-CN.md#只读模式)（`veer readonly on`）后，面板和经网络的 API 不能修改宿主的任何东西；插件自己的数据和行为由插件决定，宿主只传状态：

- `onAction` 的 `ctx.request` 是 `{"source": "api" | "cli" | "internal", "read_only": bool}`：`api` 来自面板或 API 客户端，`cli` 来自主机上的 `veer` 命令，`internal` 来自 daemon 或其他插件。`read_only` 为 `true` 时插件不应做任何修改。Rust SDK 用 `msg.request_source()`、`msg.request_read_only()` 读取。
- 只读时宿主照常执行 `runtime_query` 动作（带 `read_only: true`）；`runtime_apply` 动作默认返回 `423`，不进入插件。动作声明 `"read_only": "plugin"` 后宿主照常转给插件，由插件判断，适合“改的是外部系统或只是触发一次探测”的动作。`read_only: "plugin"` 只能用于 `runtime_apply`。
- 插件资源的增删改（`/api/plugins/<id>/resources/...`）是宿主写操作，只读时返回 `423`。
- 插件页面：`VeerPluginHost.readOnly` 为当前状态，`VeerPluginHost.onReadOnlyChange(cb)` 在切换时回调；只读时应禁用编辑控件。动作清单（`VeerPluginHost.actions`）带有每个动作的 `read_only`。
- 插件后台（自带服务线程、定时任务等不经过动作的逻辑）：`plugin.host()` 的 `read_only` 是当前状态（与面板看到的一致，暂停期间为 `false`），`read_only_paused_until` 是 `veer readonly off --for` 暂停结束的 Unix 秒数（没有暂停为 `0`）。状态变化时宿主向所有插件投递系统事件 `readonly.changed`（`{"read_only": bool, "paused_until": int}`），不需要额外权限，只要 `event` 权限订阅：`veer readonly on/off`、暂停开始和到期都会投递，同一状态重复写入不投递；状态文件无法信任时按只读投递。宿主在插件启动前就已读入状态，启动时直接读 `plugin.host()`，之后跟事件即可（feature `control.read_only_events.v1`，SDK 契约 32；事件依赖 Linux inotify）。

```json
"actions": [{"id": "probe", "runtime_update": "runtime_apply", "read_only": "plugin"}]
```

对应 feature 为 `control.read_only.v1`，SDK 契约版本 22。

自带插件的做法：页面在只读时禁用会修改东西的按钮（保存、应用、拆除、拨号/断开、探测、删除、内核安装与切换等，以及只用来新建的按钮），提示里写明用 `veer readonly off` 关闭只读；加载、刷新、查看详情、日志和翻页照常可用，表单仍可编辑但不能保存。以下动作声明了 `"read_only": "plugin"`，只读时照常执行：PPPoE Client 的 `debug_stats`（读隧道计数，写一条诊断记录）、Router Wizard 的 `refresh_status`（刷新状态快照，不改网络；只读时不能写记录，它的页面改用查询 `read_status`）、VPN 插件的 `health_check`（发起一次路径探测）和 `core_api_call`（经核心控制 API 测速；切换节点、断开连接仍被插件拒绝）；它的 `core_check`（用已安装的核心检查配置，不改运行中的出口）是 runtime_query，本来就不受只读限制。DNS Core 的查询 `lookup` 按终端查询的方式解析名字，所以可能把应答里的地址写进 VPN 插件的表（[DESIGN.md](plugins/dns_core/DESIGN.zh-CN.md) 14.5）。注意 HTTP 动作接口只为 runtime_query 动作回传插件的 `result`，runtime_apply 动作只回 `status` 与 `runtime_status`：界面要读结果的动作声明为 query，apply 之后需要的状态由界面另行查询。防火墙的“确认”只读时同样被拒，若开启只读时正有一套规则等待确认，到期后按设计恢复上一次确认的规则。

不要把 `control.read_only.v1` 写进 `compatibility.features`，除非插件离开只读模式就会做错事：没有这个 feature 的旧宿主也没有只读模式，`ctx.request` 里没有 `read_only`（Rust SDK 读出 `false`），插件照常运行；写进去之后旧宿主拒绝加载。旧宿主注册动作时也拒绝不认识的字段，所以动作的 `read_only` 要放在 `"when": {"feature": "control.read_only.v1"}` 的一项里，另写一项同 id、不带 `read_only` 的 `"when": {"not_feature": "control.read_only.v1"}`（PPPoE Client 的 `debug_stats` 就是这样）。五个 stable 自带插件因此不要求它，回退到 v0.6.1 时 `deploy.sh` 保留的新版插件仍能运行。

需要复用核心网络能力时，使用约定资源而不是直接修改 Veer 全局配置表：`forward_rule_plans` 编排端口转发，`egress_nat_plans` 编排 Egress NAT，`dhcpv4_plans` 在已有 LAN bridge 上启用 DHCPv4，`ipv6_assignment_plans` 编排 IPv6 路由、网关地址、RA 与 DHCPv6。这些记录只生成带稳定负数 ID 的 synthetic runtime，不复制到核心业务表；插件禁用或记录失活后会随下一次 runtime apply 撤销。

`egress_nat_plans` 与手工出向 NAT、托管网络自动 NAT 统一按接口范围和协议编排：`parent_interface` 不带 `child_interface` 时提供默认出口；指定子接口的启用规则覆盖该子接口上相交的协议，其余子接口和协议继续使用默认出口。同一范围上的协议重叠仍视为冲突。覆盖规则暂时缺少接口或出口、或运行失败时，不会自动恢复父接口默认出口；只有禁用或删除覆盖规则才恢复继承。接口增删会重新计算实际子集，所有子接口及协议均已覆盖的默认规则显示为 `overridden`。

`dhcpv4_plans` 支持 `bridge/ipv4_cidr/gateway/pool_start/pool_end/dns_servers/reservations/remark/enabled`。`dns_servers`（这里和 `ipv6_assignment_plans` 里的）去重后按给出的顺序下发，最多 8 个；终端通常先问第一个。固定租约写在同一 plan 内：

```rust
host.call("resources.set", json!(["dhcpv4_plans", "lan0", {
    "bridge": "br-lan",
    "ipv4_cidr": "192.168.50.1/24",
    "gateway": "192.168.50.1",
    "pool_start": "192.168.50.100",
    "pool_end": "192.168.50.200",
    "dns_servers": ["192.168.50.1"],
    "reservations": [
        {"mac_address": "02:00:00:00:00:10", "ipv4_address": "192.168.50.10", "remark": "vm"}
    ],
    "enabled": true
}, true, true]))?;
```

MAC 和 IPv4 会先规范化；租约地址必须位于 `ipv4_cidr` 内，且不能占用网关、网络地址或广播地址。同一 plan 内 MAC 与 IP 都不能重复。显式托管网络优先占用 bridge，冲突的插件 plan 会被跳过并写入 runtime warning。

Action 可以分别声明请求和响应的 Draft 2020-12 JSON Schema：

```json
"actions": [{
  "id": "lookup",
  "runtime_update": "runtime_query",
  "request_schema_version": 1,
  "request_schema": {
    "type": "object",
    "required": ["key"],
    "properties": {"key": {"type": "string"}},
    "additionalProperties": false
  },
  "response_schema_version": 1,
  "response_schema": {
    "type": "object",
    "required": ["status"],
    "properties": {"status": {"type": "string"}}
  }
}]
```

宿主会规范化 Schema 并返回对应 `*_schema_digest`。HTTP、直接 runtime 调用和 `plugins.actions.call()` 都在执行 handler 前校验请求；`runtime_query` 返回后再校验响应。同一 Schema 版本的摘要不可变化，更新契约必须提升对应 `request_schema_version` 或 `response_schema_version`。未声明 Schema 时版本仍默认为 `1`，只执行 JSON 和大小校验。

插件之间默认不能互相写数据或触发动作。需要跨插件调用时，在调用方 manifest 里声明最小权限：

```json
{
  "control": {
    "permissions": ["plugin.action"],
    "action_access": [
      {
        "plugin": "wan_core",
        "actions": ["apply_session", "teardown"]
      }
    ]
  }
}
```

handler 中使用 `plugins.actions.call(plugin, action, payload)`：

```rust
"onAction" => Ok(Outcome::Value(host.call(
    "plugins.actions.call",
    json!(["wan_core", "apply_session", {"wan_id": "default", "usable": true}]),
)?)),
```

跨插件 action 调用走目标 action 自己的 `runtime_update`、Schema 和 `max_payload_bytes` 限制；self-call 会被拒绝，避免同一个插件实例死锁。

多个实现提供同一种能力时，使用 typed service，避免消费者把端点集合写死在自己的控制逻辑里。提供方在 manifest 中把已经声明的 action/resource 组成带 SemVer 的服务：

```json
"services": [{
  "id": "wan.adapter",
  "version": "1.0.0",
  "actions": ["apply_session", "teardown"],
  "resources": ["sessions", "status"]
}]
```

消费者使用 `plugins.services.list()` 查看已授权提供方，或用 `resolve()` 要求唯一匹配；存在多个匹配项时必须显式指定 `provider`。调用仍受 manifest 的 `plugin.action`、`action_access`、`plugin.resource` 和 `resource_access` 双重授权，不会因为服务发现扩大权限：

```rust
let wan = host.call("plugins.services.resolve", json!([{
    "service": "wan.adapter", "version": "^1.0.0", "provider": "wan_core"
}]))?;
let result = host.call("plugins.services.call", json!([{
    "service": wan["service"]["id"],
    "version": "^1.0.0",
    "provider": wan["plugin_id"],
    "action": "apply_session",
    "payload": {"wan_id": "default", "usable": true}
}]))?;
```

发现结果只包含调用方实际获权的 action/resource 及其 Schema 契约。禁用、错误或未加载的提供方不会参与解析；同步调用复用跨插件循环检测。服务版本不得倒退，同 major 不能删除端点，端点契约变化必须提升服务版本，删除整个服务则必须提升插件 major。对应宿主 feature 为 `control.typed_services.v1`。

### 持久 operation 与崩溃恢复

需要编排多个插件或多次内核操作时，manifest 声明 `operation` 权限和 `control.durable_operations.v1` feature。operation API 只允许主实例调用；主实例的事件串行执行，`revision` CAS 会拒绝旧状态覆盖新进度。`input/state/result/error` 在 SQLite 中整段使用插件 Secret keyring 做 AEAD 加密，备份、恢复、密钥轮换和卸载 purge 都包含 operation 状态。

```rust
fn apply_router(host: &Host, config: &Value) -> Result<Value> {
    let mut op = host.call("operations.begin", json!([{
        "key": "router_default", "kind": "router.apply",
        "input": {"config": config}, "state": {"step": 0}, "restart": true
    }]))?;
    if op["resumable"] != true {
        return Ok(op["result"].clone());
    }
    op = host.call("operations.claim", json!([op["id"], op["revision"]]))?;
    if op["state"]["step"].as_u64().unwrap_or(0) < 1 {
        host.call("plugins.services.call", json!([{
            "service": "wan.adapter", "version": "^1.0.0", "provider": "wan_core",
            "action": "apply_session", "payload": op["input"]["config"]["wan"]
        }]))?;
        op = host.call("operations.checkpoint", json!([op["id"], op["revision"], {"phase": "wan_ready", "state": {"step": 1}}]))?;
    }
    host.call("operations.complete", json!([op["id"], op["revision"], {"status": "applied"}]))
}

// onReconcile: resume what a crash interrupted.
for op in js::array(&host.call("operations.list", json!([{"resumable": true, "limit": 32}]))?) {
    if op["kind"] == "router.apply" {
        apply_router(host, &op["input"]["config"])?;
    }
}
```

状态为 `pending`、`running`，或到达 `next_attempt_unix_ms` 的 `retry_wait` 时，`resumable=true`。`claim()` 增加 attempt 并返回新 revision；`checkpoint()` 持久化阶段和状态；`complete()`、`fail()`、`cancel()` 进入终态；`retry()` 设置下一次重试；`remove()` 只删除终态记录；`stats()` 返回数量和加密存储占用。默认每插件最多 1024 条、每字段 256 KiB、总计 64 MiB。

该契约提供 **at-least-once** 重放，不承诺跨 SQLite、netlink、eBPF map、远端协议对端的 exactly-once。进程可能在外部动作成功、checkpoint 落库前退出，因此每一步必须使用幂等 ensure/replace/action；不能幂等的步骤必须记录可验证 identity，并提供反向补偿。Router Wizard 使用相同机制恢复 `WAN -> PPPoE -> LAN` 编排。

## 事件与插件协作

订阅写在 manifest 的 `control.register.subscriptions` 中（`events.subscribe()` 的参数），事件异步投递给插件实例：同一订阅积压的事件按批交给 handler，`ctx.events` 最多 64 个，`ctx.event` 是其中最后一个。每个订阅有独立有界队列；队列满时发布方不会阻塞，容量丢弃进入 `dropped`。volatile 订阅的 `resource.changed` 例外：队列满时仍然接收，同一来源对同一条记录的较早事件由新事件代替，其他记录可以超出 `queue_size` 排队，最多再加 1024 条记录，所以自己改动很多记录的插件不会漏掉别人的改动。因此队列满时，一条记录的多次变化只会通知最后一次；记录现在的内容以读取记录为准。`events.publish()` 只能发布 `plugin.<本插件 ID>.*`，返回 `{matched,enqueued,persisted,deferred,dropped,rejected}`，其中 `rejected` 表示版本或 Schema 不兼容且事件未进入队列，`enqueued` 和 `persisted` 都不表示 handler 已执行完成。

订阅其他插件的自定义事件必须同时声明 `event`、`plugin.event` 和最小 topic 前缀白名单：

```json
{
  "control": {
    "permissions": ["event", "plugin.event"],
    "event_access": [
      {
        "plugin": "pppoe_client",
        "topic_prefixes": ["plugin.pppoe_client.session"]
      }
    ]
  }
}
```

```json
"subscriptions": [{
  "id": "pppoe_sessions",
  "topic": "plugin.pppoe_client.session",
  "match": "prefix",
  "handler": "onPPPoESession",
  "queue_size": 64,
  "schema_version": 1,
  "schema": {
    "type": "object",
    "required": ["status"],
    "properties": {"status": {"type": "string"}}
  }
}]
```

```rust
"onPPPoESession" => {
    for event in js::array(&msg.ctx["events"]) {
        host.info(&format!("{} {} {}", event["source_plugin"], event["topic"], event["payload"]));
    }
    Ok(Outcome::Done)
}
```

默认 `delivery="volatile"` 只使用内存队列，适合状态通知和可重新计算的事件。需要进程重启后继续投递时声明 `delivery="durable"`，并可设置 `max_attempts=1..16` 与 `retry_delay_ms=100..60000`；默认最多 8 次、初始退避 500 ms。durable 事件会先原子写入 SQLite，再按顺序投递给订阅 handler；handler 成功后删除，失败后指数退避，达到上限后转为 dead letter。每插件最多保留 2048 条、全局最多 16384 条 durable delivery，配额满时本次发布计入 `dropped`，不会阻塞发布方或挤掉已有记录。

持久事件在发布、完成投递和手动重试时唤醒订阅，按下一条记录的重试时间调度；队列按批次读取，空闲时每 30 秒执行恢复扫描。运行时启动会立即恢复到期记录，正常发布和重试不必等待恢复扫描。

插件只能通过 `events.deadLetters()` 查看自己的死信，通过 `events.retry(deliveryId)` 把 dead 状态恢复为 pending，或通过 `events.discard(deliveryId)` 明确丢弃；不能删除仍在等待投递的 pending 事件。管理员可在插件管理页统一筛选、重试和确认丢弃所有插件死信，也可使用 `/api/plugin-event-dead-letters` 系列接口。重试复用原 `delivery_id`、payload 和幂等上下文，不会重新发布或生成第二条事件；handler 仍应使用 `ctx.event.delivery_id` 实现下游幂等。所有管理员变更都会写入插件审计日志。

运行时同时校验 topic 命名空间和真实发布来源，不能通过伪造 `plugin.<其他插件>.*` 绕过授权。系统事件包括 `net.link`、`net.addr`、`net.neigh`、`net.route`、`net.rule`、`net.offload`、`process.state`、`resource.changed`、`plugin.lifecycle` 和 `readonly.changed`（见[只读模式](#只读模式)）。网络事件要求 `net.admin` 以及对应接口的 `net_access: link.read`；多路径路由只有在全部相关接口均获授权且接口解析完整时才会投递。`net.rule` 是策略规则的增删（payload 含 `operation`、`family`、`table`、`priority`、`action`，规则带入出接口时另含 `iif`/`oif`），授权与写规则一致：带接口的规则要求对这些接口有 `rule.write`，不带接口的要求任一 `rule.write`。`net.offload` 是设备 offload 功能的变化（`interface`、`ifindex`），无论变化来自 ethtool、ioctl 还是宿主自己；它依赖内核的 ethtool netlink（Linux 5.6 起），更早的内核不会投递。两者对应 feature `control.net_policy_events.v1`。`process.state` 在插件托管进程进入新状态时投递给启动它的插件（`id`、`state`、`pid`、`starts`、`exit_code`、`started_at`），状态包括 `exited`、`backoff`、`running`、`stopped` 和 `failed`，对应 feature `control.process_events.v1`。订阅前可用 `plugin.host().available_features` 判断宿主是否提供；旧宿主会拒绝未知的系统 topic。网络事件可能丢失时（netlink 订阅中断后重新订阅、规则或 offload 监听的缓冲区溢出、订阅队列满了丢弃了网络事件、网络订阅刚启动而错过了此前的变化），宿主会在 `net.link`（订阅具体 net topic 时为该 topic）上投递 `{"operation":"resync","reason":...}`。它不带接口名。netlink 订阅中断后重新订阅、规则或 offload 监听的缓冲区溢出时，它只在 `net.link` 上发布，所以订阅其他 net topic 的插件应同时订阅 `net.link`（或以 `match: "prefix"` 订阅 `net`）；收到后应按内核当前状态全量核对，而不是只处理某个接口。

## WebUI 和插件通信

插件 UI 通过 manifest 的 `control.register.ui`（`ui.register()` 的参数）暴露入口：

```json
"ui": {
  "static_dir": "ui",
  "entry": "index.html",
  "page": "observe",
  "page_title": "Observe",
  "resources": [{"resource": "bindings", "methods": ["list", "create", "delete"]}],
  "actions": ["apply"],
  "resource_access": [{"plugin": "wan_core", "resource": "status", "methods": ["list"]}]
}
```

`resources` 和 `actions` 是 iframe 页面可调用的本插件最小权限；省略即拒绝对应 RPC。声明必须是已注册 resource/action 的子集。`resource_access` 只允许跨插件 `list/get`，并且还必须是 manifest `control.resource_access` 的子集。该契约对应 `ui.capabilities.v1`。

侧栏里，本仓库插件的页面按固定顺序排列，从上联线路到终端；其他插件的页面排在后面，按 `page` 排序。状态为 `error` 或 `disabled` 的插件没有页面；“插件”菜单项会显示有几个插件异常。

发布方用第三个参数携带契约版本：

```rust
host.call("events.publish", json!(["plugin.pppoe_client.session.changed", {"status": "up"}, {"schema_version": 1}]))?;
```

订阅 Schema 会生成 `schema_digest`。同一订阅 ID 在同一 `schema_version` 下不能静默改变 Schema；版本不匹配或 payload 校验失败会在入队前拒绝，Worker 投递前还会防御性复核。未声明 Schema 的订阅默认版本为 `1`。

WebUI 通信链路如下：

1. 主 WebUI 调用 `GET /api/plugins` 获取插件 catalog，其中包含 `ui.entry`、`ui.page`、`ui.page_title` 和 `asset_base_path`。
2. 用户打开插件 UI 或切到插件分页时，宿主 WebUI 用自己的 Bearer Token 拉取 `/api/plugins/<id>/assets/<entry>`。
3. 宿主把插件 HTML 注入基础样式、强制 CSP 和 `window.VeerPluginHost` bridge，再通过只含 `allow-scripts` 的 sandbox iframe `srcdoc` 加载。
4. 插件页面不能拿到 Web Token；读写本插件数据时调用 `VeerPluginHost.data.*` 或 `VeerPluginHost.action()`。
5. `VeerPluginHost` 在 iframe 内用 `postMessage` 发出 `veer-plugin-rpc`。
6. 父页面校验消息来源必须是已登记的插件 iframe，并校验 `pluginId` 匹配。
7. 父页面用宿主 token 调用真实 API，例如 `/api/plugins/<id>/resources/<resource>` 或 `/api/plugins/<id>/actions/<action>`。
8. API 返回后，父页面再用 `postMessage` 回传 `veer-plugin-rpc-result`。

插件 iframe 默认禁止网络连接、远程图片/字体/媒体、子 frame、Worker、表单提交、弹窗、顶层导航和 referrer，并且没有 `allow-same-origin`。页面需要访问网络时应调用插件 action，由插件控制面在 manifest 声明的 `net_access` 范围内完成；不要从浏览器绕过 capability broker。静态资源不能依赖第三方 CDN；多文件页面通过父页面代取同插件目录内的受控资源，iframe 本身仍保持 `connect-src 'none'`。

`VeerPluginHost.assets` 提供 `text/json/style/script/dataURL`。路径必须是同一 `ui.static_dir` 下不含空段或 `..` 的相对路径；父页面携带自己的 Token 请求资源，校验 MIME 和大小后才通过 RPC 返回。文本、JSON、CSS 和 JavaScript 单文件最多 1 MiB，图片 Data URL 最多 4 MiB。`style()` 和 `script()` 会把校验后的内容以内联节点加入当前 sandbox 文档：

```html
<script>
Promise.all([
  VeerPluginHost.assets.style("assets/plugin.css"),
  VeerPluginHost.assets.script("assets/plugin.js")
]).catch(VeerPluginHost.notifyError);
</script>
```

每个 iframe 最多同时发出 32 个 RPC，请求 payload 最大 2 MiB、总待处理 payload 最大 4 MiB，并有独立短时速率限制。父页面会再次执行相同准入检查，因此插件不能通过自行构造 `postMessage` 绕过限制。对应 feature 为 `ui.assets.v1`。
9. 插件页面的 Promise resolve/reject；失败时 Error 会带 `payload`、`status`、`runtime_status` 和 `runtime_error`。

插件页面常用写法：

```html
<script>
async function saveProfile() {
  const host = window.VeerPluginHost;
  try {
    await host.data.upsert("profiles", "default", { enabled: true }, { enabled: true });
    host.notify("Saved", 4000, "success");
  } catch (error) {
    host.notifyError(error);
  }
}
</script>
```

插件 UI 使用 TypeScript 或 `// @ts-check` 时可引用 `sdk/plugin/webui.d.ts`，其中包含 `window.VeerPluginHost`、RPC 错误、record picker 和 collection editor 类型。

宿主注入的基础样式（`internal/app/web/js/plugins.js` 的 `pluginHostComponentCSS()`）同时给出页面骨架：顶部说明、KPI 条（发丝线分隔，不画卡片）、卡片标题与页脚操作栏、复选框、空状态、`.veer-route` / `.veer-port` 跳线，以及 680px 以下把 `.veer-table` 每行堆叠成卡片（`host.table()` 给单元格加 `data-label`；自建表格可给状态、操作单元格加 `veer-cell-status`、`veer-cell-actions`）。表格单元格默认不换行、表格在容器里横向滚动；报错、说明这类长文本单元格加 `veer-cell-wrap`（`host.classes.cellWrap`）就在格内折行。地址、端口、接口名和 MAC 的输入框与文字加 `veer-mono`。插件页面只写自己特有的样式；在较旧的宿主上这些骨架样式缺失，页面仍可用，只是排版回到旧样式。

可用 helper：

- `VeerPluginHost.locale`
- `VeerPluginHost.t(messages, key, params)`
- `VeerPluginHost.onLocaleChange(callback)`
- `VeerPluginHost.data.list(resource, {limit, offset})`
- `VeerPluginHost.data.get(resource, key)`
- `VeerPluginHost.data.create(resource, data, {key, enabled})`
- `VeerPluginHost.data.update(resource, key, data, {enabled})`
- `VeerPluginHost.data.upsert(resource, key, data, {enabled})`
- `VeerPluginHost.data.delete(resource, key)`
- `VeerPluginHost.plugins.resources.list(plugin, resource, {limit, offset})`
- `VeerPluginHost.plugins.resources.get(plugin, resource, key)`
- `VeerPluginHost.assets.text/json/style/script/dataURL`
- `VeerPluginHost.action(action, payload)`
- `VeerPluginHost.notify(message, timeout?, tone?)`
- `VeerPluginHost.notifyError(error, timeout?)`
- `VeerPluginHost.headerActions(buttons)`
- `VeerPluginHost.errorText(error)`
- `VeerPluginHost.confirm({title, message, confirmText, cancelText, danger})`
- `VeerPluginHost.requestResize()`
- `VeerPluginHost.tip(text)`
- `VeerPluginHost.notice(content, {tone, key, dismissible, remember, className, onClose})`
- `VeerPluginHost.patch(parent, nodes)`
- `VeerPluginHost.scrollIntoView(element, {block})`

`notify` / `notifyError` 是宿主通知，由宿主展示并标注插件名。消息最多 2000 个字符，显示时间为 1000–10000 毫秒，`tone` 为 `info`、`success`、`warning` 或 `error`。隐藏页面、参数无效或超出配额时返回 `Promise<false>`；成功返回 `Promise<true>`。`toast` / `toastError` 已废弃：它们在 iframe 里自己画提示，只为兼容旧插件保留，新代码和内置插件都不再使用。

反馈放在哪里（与宿主页面一致）：

- 宿主通知（`notify` / `notifyError`）：一次操作的结果或失败，例如保存、刷新、删除、某个按钮点了之后出错。通知自动消失。
- 页面横幅或卡片错误区（`notice`）：只放持续存在的异常或待处理状态，例如整页或某个列表加载失败（带重试按钮）、卡片上持续的运行错误、待确认的回滚倒计时、只读模式说明。状态解除后横幅消失。
- 字段下方：只放表单字段的校验错误。

同一件事只用一种方式提示，不要既弹通知又出横幅；插件不要自己画浮层通知。插件返回的错误以 `[code] ` 开头时，宿主可能再包一层前缀（如 `control handler onAction failed: [sub_fetch_failed] ...`），页面应在整段文字里找 `[code]`，显示该错误码的说明和处理建议，原文作为补充信息。

后台刷新与正在用的控件：宿主每 5 秒的刷新在有人用控件时暂停——宿主自己的输入框、下拉框、行内菜单、主题菜单、命令面板、浮层和各个弹窗打开时，刷新不开始，已发出的刷新也等它们关掉再把结果画上去，这期间保存过东西就重新请求；插件标签页的刷新只更新页头状态，不重新激活标签页，也不重载页面。宿主看不到插件页面内部，所以插件页面会在状态变化时告诉宿主自己“正在用”：焦点在下拉框、多行文本、可编辑区或文字类输入框上，或者页面里有 `dialog[open]`、未隐藏的 `[role="menu"]` / `[role="listbox"]`、`aria-expanded="true"` 的 `[aria-haspopup]` 按钮。焦点在这个插件页面上且它报告“正在用”时，宿主刷新同样暂停。插件自己的定时刷新不要重建正在用的控件：只更新状态文字，表单、下拉框和折叠框的展开状态保持原样（自带插件都按这个做）。自己画的弹出菜单请用上面的 `role` 或 `aria-haspopup`/`aria-expanded` 标出来，关闭时设 `hidden`。

没人看的页面和页面自己的刷新：浏览器切到别的标签页、面板里打开着别的标签页、或登录表单盖住面板时，插件页面的 `document.visibilityState` 和 `document.hidden` 都回答隐藏，结果变化时触发 `visibilitychange`。页面的定时器在隐藏时不应做事，重新可见时应立即读一次。页面自己的读取不会延长会话：读取（`data.list`、`data.get`、其他插件的资源、文件、`runtime_update: "runtime_query"` 的动作）只有在页面或面板里有输入、页面刚打开或一次改动得到应答之后的 10 秒内，或者是输入之后的第一个请求时，才算用户操作并在顶栏显示为进行中。改动始终算用户操作。

折叠框（`<details>`）：宿主给出默认样式——上方一条细线、44 px 高的标题行和箭头、展开后底部 16 px——全部写在 `:where()` 里，权重为零，插件给自己的折叠框写的任何规则（类名或标签选择器）都优先。只有上方细线的折叠框不需要左右内边距；插件自己加了整圈边框的折叠框要同时给出四边内边距（例如 `padding: 2px 16px`、展开后 `padding-bottom: 16px`），让标题文字和里面的控件离边框至少 8 px。`plugin_pages.spec.js` 的布局检查会量这个距离。

`tip(text)` 返回一个“?”按钮，说明文字放在它的 `aria-label` 里：鼠标悬停、键盘聚焦或轻点时在同一个浮层里显示，浮层不超出页面，窗口下方放不下时显示在按钮上方，Esc 或点别处收起。较长的字段说明和段落介绍放进这里，正文只留状态和警告。放在 `<label>` 里时，点它不会切换控件，但控件的可访问名称会带上按钮文字，所以控件要有自己的 `aria-label`，或者把“?”放在 `<label>` 外面。标题里不要放“?”，放在标题旁边。

`notice(content, options)` 返回一条轻量提示：页面自身的底色、细边框和次要文字色，语气只由行首的小圆点表示（`tone` 为 `warn`（默认）、`danger`、`info` 或 `ok`），两种主题下都和页面融为一体；`danger` 的角色是 `alert`，其余是 `status`。`content` 可以是文字、节点或它们的数组。右侧有一个画出来的关闭按钮（名称随语言切换），点击后隐藏提示并调用 `onClose`；默认记住关闭（按 `key` 和提示文字），同一页面重绘出同样的提示时保持隐藏，换了文字会再次出现。需要用户做决定的提示（例如带确认按钮的倒计时）传 `dismissible: false`；一次性的操作错误传 `remember: false` 或在 `onClose` 里清掉错误。提示文字写给用户看：说明状态和下一步，不要直接露出内部配置字段名。旧宿主没有这个方法，插件应先判断再调用（例如退回带类名的 `<p>`）。

`patch(parent, nodes)` 和 `parent.replaceChildren(...nodes)` 一样把 `nodes` 显示在 `parent` 里，但是就地更新：只改页面上已有节点里不同的地方。凡是会重绘的内容都用它，不论是定时器触发还是请求之后（刷新按钮、保存、搜索）。每隔几秒重建一次表格的页面会丢点击（按下和松开之间元素被换掉，浏览器就不产生点击），也会丢焦点和选中的文字。像第一次绘制那样建好新节点再交给它：带 `patchKey` 属性的行（`row.patchKey = record.key`）无论移到哪里都能对上；其他节点按顺序、按标签名和第一个类名对应。只写和上一次绘制不同的部分，所以展开的 `<details>` 保持展开；有焦点的输入框保留自己的值，用户所在的节点（有焦点或有选中文字）不会被移动，其他节点绕着它排；指针在 `parent` 里按住时，绘制等到松开再做。监听器写成属性（`button.onclick = …`，`button(text, onClick)` 也是这样做的），因为只有属性会转给留下来的节点；处理函数从 `event.currentTarget` 取自己的元素。不要把页面上已有的节点放进刚建好的容器：它会短暂离开页面，输入框会丢掉焦点、选中的文字和滚动位置。表单的容器要留着，每次交同一个。旧宿主没有这个方法，插件应先判断再调用，没有时退回 `replaceChildren`。

iframe 的高度跟随内容（最高 20000 px，更长的页面在框内滚动），页面自己通常不滚动，元素的 `scrollIntoView()` 带不动外层页面。重新加载的页面（面板上的刷新按钮）在长到原来的高度之前（最多 2 s）保持原来的高度，所以重新加载不会把外层页面拉回顶部；请求之后先清空再填充的部分会，`patch` 可以避免。`scrollIntoView(element, {block})` 先同步一次高度，再请宿主滚动面板，以最小距离让该元素露出在顶栏下方；元素比可视区高或 `block: "start"` 时对齐顶部；页面超过高度上限时先在框内把元素滚到可见处。只有当前可见的插件页面会滚动。这两个方法在旧宿主上不存在，插件应先判断再调用（例如退回带 `title` 的“?”和元素自身的 `scrollIntoView`）。

`headerActions([saveButton, applyButton])` 把最多两个本地按钮镜像到宿主页头，其中最多一个主按钮；次按钮使用 `.secondary`。带 `.is-danger` 的按钮在页头里同样显示为红色。按钮的文字、禁用、隐藏状态和提示（`title`，最多 300 字符）自动同步，点击仍由插件内原按钮处理。传入空数组可解除绑定。宿主不可用时保留本地按钮；卸载 iframe 会释放观察器和回调。页头与通知均走原 RPC 来源校验和限额，只有当前可见插件页面可以更新宿主 UI。它们不开放宿主 DOM、认证信息或额外控制权限。

#### 颜色、字体和尺寸（`--veer-*`）

宿主在每个插件页面绘制之前设置下面这些变量，取值就是面板自己用的值；用户切换主题时会重新设置，页面不用重新加载。颜色全部取自这些变量的页面，会自动跟随浅色和深色：

| 变量 | 用途 |
|---|---|
| `--veer-text`、`--veer-muted` | 正文和次要文字（`--veer-soft` 与 `--veer-muted` 相同，留给旧页面） |
| `--veer-surface`、`--veer-surface-soft`、`--veer-surface-tint` | 卡片和输入框的底色、较安静区域和悬停行的底色、选中行的底色 |
| `--veer-border`、`--veer-border-strong` | 分隔细线、输入框和按钮的边框 |
| `--veer-primary`、`--veer-primary-hover`、`--veer-on-primary` | 主按钮、悬停时的主按钮、主按钮上的文字 |
| `--veer-primary-soft`、`--veer-focus` | 已选项的浅底、正在使用的输入框的光晕 |
| `--veer-live`、`--veer-live-soft` | 运行中、已连接：文字或圆点，以及它下面的底色（`--veer-success-text`、`--veer-success-bg`、`--veer-success-border` 是旧名字） |
| `--veer-warn`、`--veer-warn-bg` | 需要留意：文字或圆点，以及底色 |
| `--veer-danger`、`--veer-danger-hover`、`--veer-danger-soft` | 失败、删除：文字、圆点或按钮，悬停时的按钮，以及底色 |
| `--veer-off`、`--veer-off-bg` | 已停止、已停用：圆点和底色（颜色太浅，不能用于文字，文字用 `--veer-muted`） |
| `--veer-f-blue`、`--veer-f-violet`、`--veer-f-green`、`--veer-f-brown`、`--veer-f-slate`、`--veer-f-rose` | 区分不同的线路、出口或网络；从不表示状态 |
| `--veer-sans`、`--veer-mono` | 字体；地址、端口、接口名和 MAC 用 `--veer-mono` |
| `--veer-fs-xs`、`--veer-fs-sm`、`--veer-fs-md`、`--veer-fs-base`、`--veer-fs-lg`、`--veer-fs-xl`、`--veer-fs-2xl`、`--veer-fs-kpi` | 从小到大的字号，以及关键数字的字号 |
| `--veer-radius-sm`、`--veer-radius`、`--veer-radius-lg`、`--veer-radius-pill` | 圆角 |
| `--veer-bg`、`--veer-shadow` | `transparent` 和 `none`：页面透出面板自己的底色，卡片没有阴影 |

- 不要自己写颜色；在浅色主题下清楚的十六进制颜色，到深色主题下常常看不清。例外是必须保持原色的内容，例如二维码。
- 状态色（live、warn、danger、off）只说明某样东西的状态。不要拿来做装饰，也不要只靠颜色表达状态。
- 表里没有的名字不会被设置。用到它的属性会取继承值或初始值，不报错，前面的规则设过也不算数。旧宿主可能没有的名字，要用旧宿主有的变量作后备，例如 `var(--veer-name, var(--veer-text))`。
- 页面的 `<html>` 带有 `data-theme="light"` 或 `data-theme="dark"`，供需要两个版本的图片使用；canvas 要在它变化时重画。不要依赖 `prefers-color-scheme`：不同浏览器里，它可能是系统的主题，也可能是面板里选的主题。

#### 文件区（`VeerPluginHost.files`）

manifest 区域的 `ui` 授予页面 `list/get/put/delete`。`files.areas` 列出页面可用的区域（`area/description/max_bytes/max_files/extensions/verified/methods`）。数据以 Blob 从页面直接流式上传给宿主，不做 JSON 或 Base64 编码，也不占用页面 RPC 的载荷上限：

```js
const area = await VeerPluginHost.files.list('rulesets');      // {..., bytes, files: [{name, bytes, sha256, updated_at}]}
await VeerPluginHost.files.put('rulesets', 'cn.srs', input.files[0], {
  onProgress: ({loaded, total}) => { bar.value = total ? loaded / total : 0; }
});
const {text} = await VeerPluginHost.files.text('rulesets', 'mine.json');  // 文本最多 8 MiB
await VeerPluginHost.files.remove('rulesets', 'old.srs');
```

`put` 接受 `File`、`Blob`、`ArrayBuffer` 或字符串，可带 `sha256`（宿主比对），120 秒没有进展时失败。插件的校验动作拒绝时，Promise 以插件给出的原因拒绝。`get` 返回 `{blob, sha256, bytes}`，`download` 让浏览器保存文件。只读模式下 `put` 和 `remove` 返回 `423`。

#### 深链跳转（`ui.navigate`）

插件页面可以跳到宿主页面或其他插件页面，目标必须在 `ui.register()` 参数的 `navigate` 白名单里：

```json
"ui": {
  "entry": "index.html",
  "page": "steer",
  "navigate": ["core:egress-nats", "plugin:wan_core", "plugin:firewall"]
}
```

```js
VeerPluginHost.navigate("plugin:firewall", { params: { client: "192.168.1.20" } });
VeerPluginHost.onNavigate(function (params) { /* 被别的页面带参数打开 */ });
```

- 目标写成 `core:<页面>` 或 `plugin:<插件 ID>`。`<页面>` 取 `rules`、`sites`、`ranges`、`managed-networks`、`egress-nats`、`ipv6-assignments`、`plugins`、`diagnostics`。跳到自己的页面不需要声明。目标插件必须已启用并注册了页面，否则跳转失败。
- `params` 是最多 16 个键的扁平对象，键为字母、数字、`_` 或 `-`（最长 64），值为不超过 256 个字符的字符串。宿主把它交给目标插件页面的 `onNavigate` 回调，页面刚加载时也能从 `VeerPluginHost.navigation.params` 读到；跳到宿主页面时忽略 `params`。
- 只有当前可见的插件页面可以发起跳转，每个 iframe 每秒最多一次；跳转不开放宿主 URL、DOM 或认证信息。

对应 feature 为 `ui.navigate.v1`。

只读模式下页面可读 `VeerPluginHost.readOnly`、用 `VeerPluginHost.onReadOnlyChange(function (readOnly) {})` 跟随切换，见上文“只读模式”。

#### 首页总览小组件（`ui.dashboard_widgets`）

插件可以在首页总览注册最多 4 个摘要小组件，宿主负责渲染和刷新：

```json
"ui": {
  "entry": "index.html",
  "page": "steer",
  "resources": [{"resource": "status", "methods": ["get"]}],
  "actions": ["summary"],
  "dashboard_widgets": [
    {"id": "exits", "title": "出口", "source": {"resource": "status", "key": "summary"}, "refresh_seconds": 15},
    {"id": "top", "title": "流量", "source": {"action": "summary"}, "refresh_seconds": 30}
  ]
}
```

- `source` 二选一：`{"resource", "key"}` 读本插件的一条记录（推荐：插件在状态变化时维护摘要记录，刷新不唤醒插件），或 `{"action"}` 调用一个 `runtime_query` action。两者都必须在 `ui.resources` 或 `ui.actions` 的授权范围内。
- 数据形如 `{"items": [{"label": "在线", "value": "2/3", "tone": "ok"}], "note": "..."}`（读记录时取记录的 `data`），最多显示 6 项；`tone` 为 `ok`、`warn`、`error` 或 `off`。宿主只把文本渲染为文本，不接受 HTML。
- `refresh_seconds` 取 `10..300`，默认 30。总览不可见时不刷新。点击小组件打开插件页面。
- 插件停用、出错或没有页面时小组件不显示；单个小组件读取失败只在该卡片上显示错误。

对应 feature 为 `ui.dashboard_widgets.v1`。

删除记录、拆除链路、断开会话等破坏性操作应先调用 `confirm()`。确认框由父 WebUI 的统一浮层渲染，调用会一直等到用户作答；只有当前可见的插件页面可以请求，且同一时刻最多打开一个。插件仍不能创建浏览器原生弹窗或向宿主注入 HTML。

跨插件 UI 读取只开放 `list/get`，并同时检查 `ui.register().resource_access` 与调用方 manifest 的 `control.resource_access` 白名单。iframe 不能借此访问未授权插件资源，也不开放跨插件写入；编排写操作仍由控制面通过 `plugins.resources` / `plugins.actions` 完成。

宿主还注入基础组件和 class 名，例如 `host.card()`、`host.button()`、`host.table()`、`host.recordPicker()`、`host.collectionEditor()`、`veer-card`、`veer-button`、`veer-table`。`recordPicker` 用于已有记录/新建记录切换，`collectionEditor` 用于路由等结构化数组，避免页面要求用户手写内部 key 或原始 JSON。

插件页面的 i18n 由插件自己维护 messages，不写入 manifest。宿主会把当前主 WebUI 语言注入为 `VeerPluginHost.locale`，主页面切换语言时会向已加载 iframe 发送 locale 事件：

```html
<script>
const F = window.VeerPluginHost;
const messages = {
  "zh-CN": { save: "保存配置", saved: "已保存 {{name}}" },
  "en-US": { save: "Save Profile", saved: "Saved {{name}}" }
};

const button = F.button(F.t(messages, "save"), async function () {
  F.notify(F.t(messages, "saved", { name: "default" }), 4000, "success");
});

F.onLocaleChange(function () {
  button.textContent = F.t(messages, "save");
  F.requestResize();
});
</script>
```

## TC 数据面插件

同时启用 `plugins_enabled=true` 和 `plugins_dataplane_enabled=true` 后，使用 `pipeline.attach()` 注册 TC `direction=forward` 或 `direction=reply` 的可信插件可以进入内置 `veer` pipeline。没有实际插件链时，不会给热路径增加额外 lookup。

通过 `hooks.attach()` 直接挂载到接口的 TC `observe` 插件按对象和挂载点增量更新。对象内容未变时复用程序及 Map；接口迁移、缺失挂载修复不会卸载全部观察插件。候选对象先准备完成，再修改挂载；挂载失败会回滚已经切换的过滤器，回滚失败时保留必要句柄并在后续 reconcile 重试。多个接口的切换不保证跨接口原子性；显式移除或禁用的插件不会因其他插件候选失败而继续运行。

`veer` 是逻辑 pipeline，不是 Linux netdev。它的作用是把宿主 TC dispatcher、插件 eBPF 程序和内置 Veer Core 编排成一条 tail-call chain：

- 真实接口只出现在边界：例如 `eth1` 是 TC attach 点，`br-lan` 是 LAN ingress 点。
- `pipeline.node()` / `plugin.virtualInterface()` 只描述逻辑节点或能力，不会创建系统网卡，也没有 ifindex。
- `pipeline.attach({ interfaces: [...] })` 同时定义 dispatcher 挂载目标和该 Hook 的执行白名单；即使其他规则或插件也让 dispatcher 挂在同一组接口上，该 Hook 也不会在声明范围外执行。它不会把 vtap 落成 netdev。
- 入口挂了 TC 插件 Hook 的接口默认不使用连接缓存，Hook 看到进来的每个包。只按新连接做决定的 `pre_forward` Hook 可以声明 `flow_cache: "new_flows"`，不再让缓存关闭，见下文“只看新连接的 Hook（`flow_cache`）”。
- 动态 TC/XDP 适配器可设置 `binding_required: true`，并在 `compatibility.features` 声明 `dataplane.hook_bindings.v1`。此时必须声明 `hook_bindings` 资源并提供启用、含有效非空 `interfaces` 的对应 Hook 记录才能挂载；记录缺失、禁用、损坏或读取失败时不挂载，不回退到全局或静态 `interfaces`。只要还有一个接口已挂载，绑定中不存在的接口就先跳过，出现几秒后自动挂上。绑定的接口全都不存在时，带 `apply` 的写入会失败，但记录仍会保存，之后接口出现也不会自动挂载：插件需要跟踪 `net.link` 并重新写入绑定，`veer plugin init` 的 `pipeline` 脚手架就是这样做的。未设置此标记的 Hook 保持原有语义。
- `hook_bindings` 记录可以写 `idle_maps: ["map_a", …]`（运行时特性 `dataplane.idle_maps.v1`，SDK contract 40）：列出 Hook 所在 object 里眼下没有功能用到的 map。宿主按 1 项创建它们，大表（例如 LRU 哈希，建立时就占满内存）在功能打开之前不占内存。只对 hash、LRU hash、per-CPU hash 和 LPM trie 有效，其他类型和宿主共享的 map 忽略。同一个 object 有多个 Hook 时，每个 Hook 的记录都列出它才生效。名字从记录里去掉后，宿主在同一次 reconcile 里按原来的大小重建它（从空表开始），其余 map 照常保留；反过来也一样，列进去时丢弃内容。所以先改绑定、再写用到它的配置。程序里对这些 map 的查找会落空，更新会互相挤掉：只列真的没有代码路径会用的。旧宿主忽略这个字段；带着 1 项的 map 热重启到旧宿主时，旧宿主会因为大小不符而让这个 object 的全部 map 从空表开始，由插件重新写入。
- TC Hook 的 `hook_bindings` 记录可以写 `output_interface: "eth0"`（运行时特性 `dataplane.hook_output.v1`，SDK contract 43）：Hook 把它接走的帧发往哪个接口，例如隧道或 PPPoE 会话下面的物理口。宿主判断终端限速能否排队时会顺着它看（`docs/DEVICES.md` 3.6）：挂在 veth 一端入方向的 Hook，指另一端发出的包从这个接口出去；挂在出方向的 Hook，指它所在接口发出的包。它只是对 Hook 的说明，不是指令：不改变包的去向，也不涉及任何权限。
- `vtolocal` 使用单个 dummy 接入 Linux 协议栈；`wan_core` 的 direct 模式使用 dummy，`segmented_veth` 创建 local/pipeline veth 对，`direct_gro` 使用 helper 提供的单个 `veerwan`。它们都是显式 L3/分段边界，不是逻辑 veer 节点。

因此，PPPoE、firewall、VXLAN 这类数据面插件应优先实现为逻辑 chain。只有需要让 Linux 本机看见 L3 边界或提供明确分段点时才创建 dummy/veth/tun/bridge 等系统接口；插件节点本身始终不占用 netdev。

推荐写法是在 manifest 的 `pipeline_attach` 中声明意图，具体 pre/post stage、prog-array slot 和 core 插入点由 Veer runtime 决定：

```json
"pipeline_attach": [
  {
    "id": "firewall-pre",
    "direction": "forward",
    "priority": 100,
    "program": "firewall:tc_filter",
    "mode": "drop",
    "interfaces": ["br-lan"]
  },
  {
    "id": "observe-after-core",
    "direction": "forward",
    "priority": 1100,
    "program": "observer:tc_post",
    "mode": "observe",
    "context": ["tc_plugin_ctx_v4", "tc_plugin_ctx_v6"]
  }
],
"hooks": [
  {
    "id": "firewall-after-decap",
    "engine": "tc",
    "stage": "pre_forward",
    "priority": 200,
    "after": ["pppoe_client/pppoe-ingress"],
    "before": ["packet_observer/capture"],
    "program": "firewall:tc_filter",
    "mode": "drop"
  }
]
```

`before`、`after` 和 `packet_metadata` 只能写在 `hooks` 里，它用 `stage` 指明具体阶段；`pipeline_attach` 条目带上其中任何一个，注册时都会被拒绝。

当前 TC pipeline 已覆盖：

- `pre_forward`：core 查规则前，适合 PPPoE/VXLAN decap、早期 drop、包头预处理。
- `post_lookup`：core 找到规则后、真正执行 forward rewrite 前，适合读取按地址族隔离的 `tc_plugin_ctx_v4/tc_plugin_ctx_v6` 做观测或轻量标记。
- `post_apply`：forward rewrite、校验和更新完成后且最终 redirect 前，适合依赖已改写 L3/L4 的封装或审计；通过 `phase: "after_apply"` 注册。
- `pre_reply`：reply flow lookup 前，适合 reply 方向预处理。
- `post_reply`：reply flow lookup 后、reply rewrite 前，适合读取 flow context 或做回包预处理。
- `post_reply_apply`：reply rewrite、校验和更新完成后且最终 redirect 前，适合 PPPoE/VXLAN 回包封装；通过 `direction: "reply", phase: "after_apply"` 注册。
- `attach=ingress|egress`：同一逻辑 chain 可分别绑定到真实接口的 TC ingress 或 egress，并使用独立接口作用域。

ABI v2 的共享 prog-array 固定为 111 slots，插件只会跳回其中的 continue slot；Hook 本身放在宿主私有的 `tc_plugin_hooks_v4` 中，不属于插件 ABI，插件 object 不需要为此重新编译。

Hook 上限分两层：

- **按接口计算的深度上限**：一个包在一个接口、一个挂载方向（ingress/egress）上，每个具体 stage 最多经过 8 个 Hook，forward 或 reply 方向跨三个 stage 合计最多 14 个。每个 Hook 消耗两次 tail call，这是内核每次执行 33 次 tail call 上限留下的余量。不带 `interfaces` 的全局 Hook 会计入每一个接口。
- **整机容量**：每个具体 stage 整机最多 32 个 Hook。挂在不同接口上的 Hook 互不叠加，所以 12 个插件各自绑定自己的接口时可以同时运行。

超限时按插件整体准入：已在运行的插件优先保留，其余按链顺序依次放入，放不下的插件单独报错（错误信息会指出是哪个接口、哪个 stage 超限），其他插件照常运行，链不会被截断。被拒插件被其他插件 `before/after` 引用时，引用方随后也会按排序规则报错。能力接口中 `runtime.tc_pipeline.stage_hook_limit/direction_hook_limit` 是按接口的上限，`stage_hook_capacity` 是整机容量，`hook_limit_scope` 为 `interface`。

PPPoE 路径出站使用 `local0 -> pipeline peer TC ingress -> PPPoE stage -> physical WAN`，入站使用 `physical WAN TC ingress -> PPPoE stage -> local0 ingress`。`local0` 与内部 pipeline peer 组成由 `wan_core` 管理的 veth 边界；pipeline peer 只承担数据面换向，不应作为用户可选 WAN 接口。

宿主提供 `dataplane.kfuncs.wan.v1` 且插件增强对象可用时，新 PPPoE 会话改用 `direct_gro`：`local0 TC egress -> PPPoE stage -> physical WAN`，回包解封装后直接进入 `local0` 的 GRO 接收队列，只创建一个 helper WAN 网口。WAN Core 通过 `net.link.ensureHelperWAN({name, mtu, up})` 管理此边界；该 API 沿用建口的权限、接口范围与所有权检查。旧 helper 或无 helper 时保留 veth 路径，已建立的会话保留原边界直到重拨。

动态 PPPoE 地址、对端地址和路由由 `wan_core` 发布到这个本地边界，并在重拨时替换；`vtolocal` 只用于静态本地边界，不应同时管理同一个 PPPoE 接口的动态地址。

内置 `Veer Core` priority 固定为 `1000`：

- `priority < 1000`：core 前插件。
- `priority > 1000`：core 后插件。
- `priority == 1000`：拒绝，避免和 core 抢同一排序点。

同一 concrete stage 内可用 `before/after` 声明全限定 `plugin_id/hook_id` 约束。显式约束优先于默认 priority；未参与约束的 Hook 仍按 priority、插件 ID、Hook ID 稳定排序。引用缺失、跨 stage 引用、自引用或环会让相关插件本轮进入 error 并从链中移除，依赖该插件的排序约束随后也会失败；无关插件继续运行。排序只在 reconcile 时拓扑计算，实际每包链仍是相同的 prog-array tail call，不增加热路径 map lookup。对应 feature 为 `dataplane.hook_order.v1`。

### Packet metadata ABI v1

同一包上的 TC Hook 可通过 `packet_metadata` 交换固定上限的小型结构，不必修改包或增加控制面往返：

```json
"hooks": [{
  "id": "classify",
  "engine": "tc",
  "stage": "pre_forward",
  "priority": 100,
  "program": "classifier:tc_classify",
  "packet_metadata": [{
    "slot": 0,
    "namespace": "classifier/result",
    "schema_version": 1,
    "max_bytes": 16,
    "access": "read_write"
  }]
}]
```

- `namespace` 使用 `owner_plugin/name`。只有 owner 可声明 `read_write`；消费者声明 `read`，并且版本和长度必须与 owner 完全一致。
- `slot` 是 object 内的本地 binding slot，范围 `0..15`；宿主在 reconcile 时把最多 32 个 namespace 映射到隔离的全局 slot。引用缺失、越权写入、schema 冲突或同一 object 的本地 slot 冲突会只剔除相关插件。
- object 调用 `VEER_DECLARE_PACKET_METADATA()` 声明宿主管理的 binding map 和四张共享双栈 map。写入使用 `veer_packet_metadata_write_begin_for_skb()` 后填写 `payload`，最后调用 `veer_packet_metadata_commit()`；读取使用 `veer_packet_metadata_read_for_skb()` 并检查 `payload_len`。
- 每个地址族使用独立 per-CPU generation。未在当前包写入的数据不会从上一个包泄漏；热更新后的 namespace 重排也不会复用旧包内容。
- 只有当前接口实际命中 metadata Hook 时，core 才增加一次 generation map lookup。未声明 metadata 的插件链和插件关闭路径不承担该开销。
- 核心之后的 Hook（`post_lookup`、`post_apply`）在连接的每个包上都能读到 `pre_forward` Hook 写的 metadata，不只是首包：挂了这种 Hook 的接口不使用连接缓存，两个 Hook 都会处理每个包。把标签从核心之前带到核心之后，不需要按连接建表。

packet metadata 的 namespace 防止可信插件之间误用 ABI，不是恶意 eBPF 的安全沙箱；允许进入数据面的 object 本身仍可改包、丢包或直接访问其声明的共享 map。跨插件顺序应同时用 `before/after` 明确声明。对应 feature 为 `dataplane.packet_metadata.v1`。

### 策略记录 ABI v1：出口选择与分组记账

分流、负载均衡、记账类插件只负责分类，把结论写进宿主共享的 per-CPU 策略记录 `tc_policy_v1`，由 Veer Core 执行。core 只认识两个抽象编号：出口目标 ID 和记账分组，不知道插件按 MAC、GeoIP 还是哈希分类。

```c
struct veer_tc_policy_v1 {
	__u32 egress_id;        /* 出口目标 ID 1..65535；0 = 沿用命中的 Egress NAT 出口 */
	__u32 accounting_group; /* 记账分组 1..1023；0 = 不记账 */
	__u16 flags;            /* VEER_POLICY_F_* */
	__u16 reserved0;        /* 写 0 */
	__u32 reserved1;        /* 写 0 */
};
```

在 `pipeline_attach` 条目里用 `policy` 声明 Hook 要写哪些字段：

```json
"pipeline_attach": [{
  "id": "steer",
  "direction": "forward",
  "priority": 120,
  "program": "steer:tc_steer",
  "interfaces": ["br-lan"],
  "policy": ["egress", "accounting"]
}]
```

object 调用 `VEER_DECLARE_POLICY()` 声明共享 map，再用 `veer_policy_select_egress(id, flags)` 和 `veer_policy_account(group)` 写记录，然后照常 tail-call 回 continue slot：

```c
VEER_DECLARE_PROG_CHAIN_V4();
VEER_DECLARE_POLICY();

SEC("classifier/veer/steer")
int tc_steer(struct __sk_buff *skb)
{
	__u32 *exit = lookup_exit_for_source(skb);   /* 插件自己的分类 map */

	if (exit)
		veer_policy_select_egress(*exit, 0);
	veer_policy_account(client_group(skb));
	veer_continue_pre_forward(skb);
	return TC_ACT_UNSPEC;
}
```

规则：

- 声明了 `policy` 的 Hook 在当前接口、当前方向的链里时，core 在进链前清零策略记录，在固定位置读取一次：forward 方向在 `pre_forward` 链结束后、查规则前读取，reply 方向在 `post_reply` 链结束后、回包改写前读取。reply 方向只有进入回包 core 的包（命中 flow 的回包）会被读取和记账，没进入回包 core 的包写的分组被丢弃。没有这类 Hook 的接口和插件链不增加 lookup，没有插件链的接口路径不变。
- `egress` 只能声明在 `pre_forward`（forward 方向、`priority < 1000`、不是 `after_apply`）。`accounting` 可以声明在 `pre_forward`、`pre_reply` 和 `post_reply`，分别计入 forward 和 reply 计数。写了未声明的字段，或写在不会被读取的 stage 上，core 都会忽略。`post_reply` Hook 能从 `tc_plugin_ctx_v4/v6` 读到回包对应的 LAN 客户端地址，按客户端分组记回程流量时应挂在这里。
- 出口选择作用于命中 Egress NAT 的 IPv4 包，以及选中了 IPv6 路由模式目标的 IPv6 包（见下文“IPv6 路由模式”）。端口转发、透明规则、发往本机或本地网络的包，以及其余没有命中规则的包，都忽略 `egress_id`。NAT 类型（对称或 Full Cone）和 LAN 侧检查仍取自命中的 Egress NAT；出口目标提供出口网卡、源地址、L2 下一跳和规则 ID。
- 默认只在新 flow 的首包生效。已建立的 flow 固定在建立时的出口，后续包改选不影响它：flow 记录的规则 ID 就是出口目标的规则 ID，core 按它找回出口。flags 带 `VEER_POLICY_F_REBIND` 时，本包的选择也作用于已建立的 flow。若出口不同，core 删除该 flow 的去程条目并丢弃本包，下一个包按新出口建 flow；这与 Egress NAT 规则变更时的处理相同。Hook 声明了 `flow_cache: "new_flows"` 时，已建立 flow 的包大多直接从连接缓存发出、不经过 Hook，REBIND 在这个 flow 下一个经过 Hook 的包上生效，通常在 1 秒之内。已建立的长连接要立即换出口或断开，用下文的 flow 驱逐。
- fail-closed：选中的出口不存在（未声明、已禁用、已删除）或已失效（出口网卡消失、没有 IPv4 地址）时，core 丢包；已建立在该出口上的 flow 同样丢包，不会回落到默认 WAN。
- 复用：NAT 端口分配、共享端口与 TIME_WAIT 游标、flow cache、按规则 ID 的流量统计、热重启继承都与普通 Egress NAT 相同。出口目标的规则 ID 固定为 `0xFFFF0000 | egress_id`，这段编号不会分配给其他规则；出口内容不变时 revision 也不变，热重启和升级都不打断这些 flow。
- 记账：`tc_policy_accounting_v1` 是 1024 项的 per-CPU 数组，每个分组记 forward/reply 的包数和字节数（字节为 TC 看到的 `skb->len`）。计数只增不减；守护进程重启（含热重启）后从 0 开始，读取方遇到计数变小时按重置处理。分组编号是全机共享的命名空间，多个插件共用时应约定编号。内置插件的约定：vpn_core 占用出口目标 64000..64999（64000 + 出口 slot，64999 从不声明，用来让缺失出口的规则 fail-closed）和记账分组 768..1023；multiwan 占用出口目标 63000..63999（63000 + 线路 slot，63999 从不声明，用作黑洞）。其他插件应避开这些号段。flow 结构不记录分组，所以回程记账由 reply 方向的 Hook 自己分类，不依赖 flow。

记账读取接口（只读）：插件用 `host.call("dataplane.accounting.read", [{"groups": [1, 2]}])`（需要 `dataplane.accounting_read` 权限；省略 `groups` 返回所有非零分组），HTTP 用 `GET /api/dataplane/accounting?groups=1,2`。返回 `[{group, forward_packets, forward_bytes, reply_packets, reply_bytes}]`。

握手时延（只读）：`host.call("dataplane.latency.read", [])` 返回最近经各出口的 TCP 握手用了多久，内容与 `GET /api/dataplane/latency` 相同（[API.md](API.zh-CN.md)）：`{"enabled": true, "window_seconds": 97, "interfaces": [{"interface": "ppp0", "samples": 412, "late": 3, "median_us": 23400, "p90_us": 81000}]}`。`samples` 是一秒内建立的连接数，`late` 是超过一秒的；`median_us` 和 `p90_us` 的单位是微秒，`samples` 为 0 时没有这两个字段。需要 `dataplane.flow_evict` 或 `dataplane.accounting_read` 权限。配置 `tcp_latency` 关闭时 `enabled` 为 `false`，`interfaces` 为空。单台终端的时延在 `devices.list` 里。特性 `dataplane.tcp_latency.v1`（SDK contract 46）。

对应 feature 为 `dataplane.policy.v1`、`dataplane.egress_targets.v1`、`dataplane.egress_targets.ipv6_route.v1`（IPv6 路由模式）、`dataplane.egress_targets.ipv6_nptv6.v1`（IPv6 前缀转换）、`dataplane.egress_targets.tcp_listener.v1`（TCP 交给本机监听端口）、`dataplane.accounting.v1`。

#### 出口目标：`egress_target_plans`

出口目标由插件通过约定资源 `egress_target_plans` 声明。lab、preview 和 stable 插件在启用状态下声明的记录会生效：

```json
{"egress_id": 2, "out_interface": "wan2", "out_source_ip": "", "redirect_mode": "", "enabled": true, "remark": "备用线路"}
```

- `egress_id` 取 `1..65535`，全机唯一。重复时按插件 ID、记录 key 排序，先出现的生效，其余记录报错并跳过。
- `out_interface` 必填；`out_source_ip` 可选，必须是该接口上的本地 IPv4，省略时取接口主地址。`redirect_mode` 与 Egress NAT 相同。
- `ipv6` 可选：`{"mode": "route"}` 让选中该目标的 IPv6 包也从这个出口离开（见下文“IPv6 路由模式”）；`{"mode": "nptv6", "lan_prefix": …, "prefix": …}` 在此基础上把 LAN 前缀换成线路的前缀（见下文“IPv6 前缀转换（NPTv6）”）；省略或 `{"mode": "off"}` 时目标只作用于 IPv4。
- `tcp_listener_port` 可选：本机透明监听的端口，由它接收该目标的 IPv4 TCP 连接（见下文“TCP 交给本机监听端口”）；省略或为 `0` 时 TCP 从 `out_interface` 离开。
- 宿主像准备 Egress NAT 出口一样准备出口目标：在出口接口挂回包程序、解析 SNAT 地址、对不做 ARP 的出口使用 `prepared_l2`。准备失败的目标写成失效状态，选中它的包会被丢弃。
- 目标被删除、禁用或内容变化（出口、地址、L2）时，宿主清理建立在旧目标上的 flow 和 NAT 端口。
- 目标失效（`down`）时保留建立在它上面的 flow，这些 flow 的包照常丢弃；同一出口恢复后它们继续转发，避免短暂断线打断所有连接。这些 flow 的 LAN 主机发出的 ICMP 差错（端口不可达等）同样丢弃，不会经内核默认路由发出。
- 宿主跟随出口接口的 netlink 事件刷新目标，即使没有任何规则或 Egress NAT 使用这个接口：接口的 IPv4 地址变化后目标改用新 SNAT 地址（旧地址上的 flow 被清理），地址或接口消失时目标立即失效，恢复后自动回到 `running`。接口被删除后重建（例如 PPPoE 重拨）时，目标要先在新接口上挂回包程序，宿主会为此做一次完整 reconcile，之前目标保持失效。邻居表变化不影响目标的准备，只用来重试尚未运行的目标。
- 状态：`GET /api/egress-targets` 和 `dataplane.egressTargets.list()`（需要 `dataplane.flow_evict` 或 `dataplane.accounting_read` 权限）返回每个目标的来源插件、`egress_id`、规则 ID、出口、SNAT 地址、状态（`running`、`down` 及原因、尚未应用的 `pending`）和流量统计。与其他目标 `egress_id` 重复或内容无效的记录不出现在列表里，只记录到日志。连接数和速度另见诊断页的出向 NAT 统计（`GET /api/egress-nats/stats` 和 `GET /api/stats/current-conns` 中带 `egress_id` 的项）：被分流的流量计入目标，不计入它命中的 Egress NAT。

一个插件可以既声明出口、又挂分类 Hook；也可以由一个插件维护出口、另一个插件按 `egress_id` 选择。

#### 不建设备的隧道

在 eBPF 里封装的插件不需要 TUN，也不需要 veth。每条隧道是物理 WAN 上的一个出口目标，核心会告诉 Hook 当前包属于哪个目标：

```json
{"egress_id": 2, "out_interface": "wan0", "out_source_ip": "10.91.2.2", "remark": "tunnel A"}
```

- `out_source_ip` 是隧道的内层地址，由插件作为附加地址加到 WAN 上（`10.91.2.2/32`）。多个目标可以写同一个 WAN，每条隧道一个，来自不同插件也可以。
- LAN 接口上的 `post_apply` Hook（`phase: "after_apply"`）负责封装。此时包已完成地址转换，`veer_rule_egress_id(ctx->rule_id)` 返回这个包所走目标的 `egress_id`，其他规则返回 0，flow 的每个包都有。Hook 只给自己的目标加外层头，其余的包原样放行，所以同一个 WAN 上的多个隧道插件不用商量优先级。
- WAN 上的 `pre_reply` Hook 在核心查找 flow 之前去掉外层头。回包方向后面的阶段拿到的是同一个 `rule_id`。

```c
SEC("tc/veer/post_apply")
int tc_encap(struct __sk_buff *skb)
{
	struct tc_plugin_ctx_v4 *ctx = veer_lookup_plugin_ctx_v4_for_skb(skb);
	struct tunnel *tunnel = 0;

	if (ctx && ctx->have_rule && ctx->final_action == TC_ACT_REDIRECT)
		tunnel = tunnel_of(veer_rule_egress_id(ctx->rule_id));   /* 插件自己的 map */
	if (tunnel && push_outer_header(skb, tunnel) < 0)
		return TC_ACT_SHOT;
	veer_continue_post_apply(skb);
	return TC_ACT_UNSPEC;
}
```

这种隧道需要自己处理或做不到的事：

- 核心按 WAN 的 MTU 检查包长，不知道外层头的存在。插件要自己留出空间，例如调低 TCP 连接的 MSS。
- 下一跳取自 WAN 上到内层目的地址的路由，通常就是网关，隧道对端必须能经它到达。
- 只承载转发的 IPv4。IPv6 路由模式、路由器本机流量、对内层包的 `tcpdump` 都需要设备。
- 核心之后的 Hook 要看每个包，所以会关掉所绑定接口的连接缓存。请只绑定用到隧道的 LAN 接口，不要全局挂载。

带设备的隧道（TUN，或内核隧道；后者用 external 模式时一个设备就能承载任意多条隧道）没有这些限制：把该设备写成出口目标的 `out_interface` 即可。完整的 IP-in-IP 示例见 `crates/veer-app/src/kernel_policy_linux/root_tests.rs` 里的 root 测试 `root_policy_egress_targets_tunnel_without_a_device`。出口目标为什么必须写接口，见 [PLUGIN-EXTENSIBILITY-EVAL.md](PLUGIN-EXTENSIBILITY-EVAL.zh-CN.md)。

#### TCP 交给本机监听端口

从 TUN 接口读包的代理核心要为这些包自己跑一套 TCP 协议栈。设置 `tcp_listener_port` 后由内核的 TCP 完成这项工作：选中该目标的 LAN 连接直接在代理核心的套接字上建立。

```json
{"egress_id": 2, "out_interface": "tun-exit", "tcp_listener_port": 7893}
```

- 监听端是透明入站（sing-box 和 Mihomo 的 `tproxy`），监听 `127.0.0.1`，并带 `IP_TRANSPARENT` 选项（需要 `CAP_NET_ADMIN`）。连接保留原来的地址：接受到的套接字的对端地址是客户端，本端地址是客户端要访问的目的地址。监听 `127.0.0.1` 使其他主机连不上这个端口。
- 只接收 IPv4 TCP，但不包括发往 53 端口的连接：代答 LAN DNS 的代理核心是在 TUN 上代答的。这些连接、UDP、ICMP 和 IPv6 仍然走 `out_interface`，所以目标在那里也要有可用的出口。
- 端口上没有监听者，或者客户端复用了上一条连接尚未完全结束的端口时，这条连接照旧从 `out_interface` 离开。内核不支持时（需要 Linux 5.7）所有连接都是如此。
- 连接在结束之前一直留在它的监听者上，客户端的包之后选了别的出口也不变。`VEER_POLICY_F_REBIND` 对它不起作用；`dataplane.flows.evict` 会结束它，客户端收到复位。
- 它不建立 flow。目标的统计计入它的字节数和连接数，终端表照常对它所属的终端计数、限速和断流。记账分组只计客户端发来的包，不计回包。
- core 给它的包打防火墙标记 `0x76670000`，两条 IPv4 策略路由规则（优先级 5202 和 5203）和路由表 `0x76670000` 把它们交给本机协议栈。宿主在第一个带监听端口的目标出现时添加这些规则，最后一个消失时删除；被别的程序删掉时，下一次规则同步会补回。这些包会经过本机防火墙的 `INPUT` 链：只放行已知端口的防火墙要放行带这个标记的包（`iptables -I INPUT -m mark --mark 0x76670000/0xffff0000 -j ACCEPT`）。
- 状态：这类目标在 `GET /api/egress-targets` 和 `dataplane.egressTargets.list()` 中多一个 `tcp_listener` 对象：`{"port", "status", "active_connections", "error"}`。`status` 为 `running`、`down`（原因在 `error`；此时 TCP 从 `out_interface` 离开）或 `pending`。它表示内核会移交连接，不表示有人在监听。
- 特性：`dataplane.egress_targets.tcp_listener.v1`（Linux，SDK contract 45）。

#### IPv6 路由模式

Veer 没有 IPv6 Egress NAT，LAN 发往公网的 IPv6 包由内核路由。出口目标默认不影响它们。记录带 `"ipv6": {"mode": "route"}` 时，选中该目标的 IPv6 包从目标的出口离开，地址不变：

```json
{"egress_id": 2, "out_interface": "tun-exit", "ipv6": {"mode": "route"}}
```

适合代理核心的 TUN 出口，以及 LAN 使用该线路自己前缀的运营商线路。多条运营商线路共用一个 LAN 前缀时，从非本线路发出的包会被运营商的源地址过滤丢弃，需要地址改写（见 [EGRESS-IPV6.md](EGRESS-IPV6.zh-CN.md)）。

- 转发由内核完成：core 只给选中目标的 IPv6 包打防火墙标记 `0x76650000 | egress_id`，内核按目标自己的路由表（编号 `0x76650000 + egress_id`）转发。下一跳、邻居解析、MTU 和 Packet Too Big 都与普通路由相同。宿主管理两组 IPv6 策略规则：优先级 5200 的一条共用规则让带标记的包先用 main 表中比默认路由更具体的路由（`suppress_prefixlength 0`），所以发往本机、LAN、直连网段和 main 表里具体路由的包不受影响；优先级 5201 每个目标一条，指向它的路由表。这些规则都排在 wan_core 的 IPv6 规则之前。标记的高 16 位 `0x7665` 和这段表号归宿主所有，插件不要使用（同样保留的还有 `0x7666`，见 `net.qdisc` 的 `veer_nat`；`0x7667`，见“TCP 交给本机监听端口”）。
- 下一跳：目标表里的默认路由照搬出口网卡上现有的 IPv6 默认路由（在所有路由表里找，包括 wan_core 分段模式的会话表；metric 最小的优先，相同时 main 表优先）。没有邻居的出口（TUN、PPP、关闭 ARP 的网卡）没有默认路由时直接走 `default dev <出口>`。
- fail-closed：目标表始终有一条 `unreachable` 默认路由。出口网卡不存在、未启用、断开，或出口上找不到 IPv6 默认路由时，选中这个目标的包被内核以 ICMPv6 不可达拒绝，不会回落到默认线路。出口断开时内核立即删掉表里的路由，不用等宿主刷新。
- 只对声明了路由模式的目标生效：IPv4 目标（没有 `ipv6` 或 `"mode": "off"`）和未声明的 `egress_id` 不影响 IPv6，这些包照旧按 main 表转发，与 SDK contract 33 之前相同。需要阻断 IPv6 的插件仍要自己丢包（例如 vpn_core 的 `ipv6: "block"`）。
- 无状态：IPv6 包不建 Veer flow，Hook 对每个包都执行（`flow_cache: "new_flows"` 对它们没有作用），换出口后下一个包即生效；`VEER_POLICY_F_REBIND` 和 flow 驱逐对它们没有意义。按连接分流的插件要自己记住每个连接的选择。分片：IPv6 路由器不分片，出口 MTU 较小时客户端收到 Packet Too Big 后自行分片；非首片没有端口，按端口分类的 Hook 给不出选择，这些分片会走 main 表。按源地址或 MAC 分类没有这个问题。
- 刷新：宿主跟随出口网卡的 link 事件和所有路由表中 IPv6 默认路由的变化重新准备目标表。守护进程停止时删除这些规则和表；热重启时保留，由新进程接管。
- 状态：路由模式的目标在 `GET /api/egress-targets` 和 `dataplane.egressTargets.list()` 里多一个 `ipv6` 对象：`{"mode": "route", "out_ifindex", "gateway", "table", "mark", "status", "error"}`。`status` 为 `running`、`down`（`error` 给出原因）或尚未应用的 `pending`；`gateway` 为空表示 `default dev`。IPv4 侧和 IPv6 侧相互独立：在没有 IPv4 地址的出口上，目标的 `status` 是 `down`，`ipv6.status` 可以是 `running`。
- feature：`dataplane.egress_targets.ipv6_route.v1`（Linux，SDK contract 33）。

#### IPv6 前缀转换（NPTv6）

多条运营商线路共用一个 LAN 前缀时，从非本线路发出的包会被运营商的源地址过滤丢弃。`"mode": "nptv6"` 在路由模式之外，按 RFC 6296 在出口网卡上做无状态前缀转换：出去的包把源地址的 LAN 前缀换成线路的前缀，回来的包把目的地址换回去。

```json
{"egress_id": 3, "out_interface": "wan2", "ipv6": {"mode": "nptv6", "lan_prefix": "2001:db8:1::/64", "prefix": "2001:db8:aa00::/56"}}
```

- `lan_prefix`（必填）：LAN 设备使用的前缀，/1 到 /64，主机位为 0。多个 LAN 子网可以用一个较短的前缀一起写。
- `prefix`（必填）：这条线路分到的前缀，通常是 wan_core 会话的委派前缀（`pd_prefix`）。不长于 `lan_prefix`，主机位为 0，不能包含 `lan_prefix`。转换使用的映射块由 `prefix` 的位加上 `lan_prefix` 在 `prefix` 长度之后的位组成，长度与 `lan_prefix` 相同（状态里的 `mapped_prefix`），所以 LAN 的第 k 个子网对应线路前缀的第 k 个子网。宿主不知道线路的委派前缀，不支持 `"auto"`：插件从 wan_core 的会话状态读出前缀写进记录，前缀变化时更新记录。
- 转换算法与 Linux 的 `ip6tables -j SNPT/DNPT` 相同：替换前缀位，再给一个 16 位字加上反码调整值，使地址的反码和不变，所以 TCP、UDP、ICMPv6 的校验和都不用改，分片和其他协议同样转换。`lan_prefix` 不长于 /48 时调整子网 ID（第 4 个字）；否则调整接口标识里第一个不是 `0xffff` 的字，四个字都是 `0xffff` 的地址无法转换，这些包被丢弃。
- ICMPv6 差错报文（Packet Too Big、不可达、超时等）里的原始包同样转换：出向改内层的目的地址，入向改内层的源地址。路由器自己发出的差错（外层不转换）也改内层，所以 PMTU 发现和端口不可达照常送到发送方。
- 程序：每个 NPTv6 出口的 TC 入向和出向各挂一个程序（`nptv6_ingress`、`nptv6_egress`；没有链路层头的出口，如 TUN、PPP、隧道，用 `_l3` 版本），优先级 2，在出口上其他 Veer 程序之前。它们只查 `nptv6_v1` 表（LPM，键为出口、方向和前缀，512 项），只转换源地址（出向）或目的地址（入向）落在表项前缀里的 IPv6 包，其他包原样放行。转换按出口进行，不看防火墙标记：本机从 LAN 前缀地址经这个出口发出的包也会转换。没有 NPTv6 目标的网卡不挂这些程序，转发路径没有任何额外开销。运行时视图里这些挂载的程序标签为 `nptv6`。
- 冲突与 fail-closed：以下情况目标的 IPv6 侧为 `down`（`error` 给出原因），选中它的包被内核以 ICMPv6 不可达拒绝：映射块含有本机地址（例如线路前缀已经分给了某个 LAN，或者就配在出口上）；同一出口上与另一个目标的前缀重叠（`lan_prefix` 和 `prefix` 都相同的两个目标共用一组转换）；出口上的程序挂载失败（下一次 reconcile 重试）；出口新出现、程序还没挂上（宿主自动做一次完整 reconcile 后恢复）。按 `egress_id` 从小到大处理，先处理的目标生效。路由模式的 fail-closed 规则（出口断开、没有默认路由）同样适用。
- 线路要把映射块路由到出口（委派前缀就是这样）。前缀若直接配在出口链路上，运营商会用邻居发现找映射块里的地址，宿主不代答，这种前缀不能用。
- 状态：`ipv6` 对象的 `mode` 为 `nptv6`，另有 `lan_prefix`、`prefix`、`mapped_prefix`。
- feature：`dataplane.egress_targets.ipv6_nptv6.v1`（Linux，SDK contract 34）。

### 只看新连接的 Hook（`flow_cache`）

TC 连接缓存（顶层配置 `kernel_tc_flow_cache`，见 [README.md](README.zh-CN.md)）让已建立连接的包在分派程序入口直接发出，排在插件链之前。为了让 Hook 看到每个包，入口挂了插件 Hook 的接口默认不写缓存记录：LAN 口上挂一个 Hook，这个 LAN 的每个上行包都走完整路径。

只为新连接做决定的 Hook（例如按新连接选出口，用 `veer_policy_select_egress()`）不需要后续的包。这类 Hook 在 `pipeline_attach` 条目里声明：

```json
"pipeline_attach": [{
  "id": "steer",
  "direction": "forward",
  "priority": 120,
  "program": "steer:tc_steer",
  "interfaces": ["br-lan"],
  "policy": ["egress"],
  "flow_cache": "new_flows"
}]
```

声明后它不再让接口的缓存关闭。Hook 看到的是缓存没有接手的包：

- 每条连接最初的包，直到 core 为它写下记录；
- 每个 TCP SYN、FIN、RST；
- 每条已建立连接大约每秒一个包（一条记录只在一个连接时间窗口内有效，过期后有一个包走完整路径并重新记录）；
- 缓存从不接手的包：ICMP、分片、带 VLAN 标签的帧、带扩展头的 IPv6，以及 core 不转发的连接。

其余的包它看不到。所以：

- 不能计数：`policy` 里不能有 `accounting`，插件自己的统计也不能当作总量；
- 出口选择对新连接照常生效；已建立连接上的 `VEER_POLICY_F_REBIND` 在这个连接的下一个包到达 Hook 时生效，通常在 1 秒之内；`dataplane.flows.evict` 仍立即生效；
- 对已建立连接的处置（丢包、重定向）同样要等到下一个到达 Hook 的包才生效。

校验规则：

- 取值只能是空或 `new_flows`（不区分大小写，前后空格忽略），只用于 `engine: "tc"` 的 Hook；
- 不能和 `policy` 里的 `accounting` 同时声明（这类 Hook 看不到每个包，无法记账）；
- 不能和 `packet_metadata` 同时声明（被缓存发出的包没有经过这个 Hook，后面的 Hook 读不到它写的 metadata）；
- 只能在 `pre_forward`：forward 方向、Veer Core 之前（`priority < 1000`）、挂在入口（`attach` 为 `ingress` 或 `both`，不能是 `egress`）。放在其他 stage 时插件进入错误状态，和 `policy` 放错 stage 一样。

一个接口只有在进来的包要经过的每个 Hook 都声明了 `new_flows` 时才使用缓存：全局 Hook（不带 `interfaces`）也算在内，forward 和 reply 两条链都算。只要有一个 Hook 需要每个包，这个接口的缓存仍然关闭。Hook 的声明变化时宿主重写链配置并作废所有缓存记录，从需要每个包改成 `new_flows` 或反过来都立即生效。运行时视图和插件状态里的挂载项带 `flow_cache` 字段（没有声明时省略）。

设计和实测数字见 [FLOW-CACHE-HOOKS.md](FLOW-CACHE-HOOKS.zh-CN.md)。

### 活跃 flow 驱逐

切换出口或拉黑客户端后，要让已建立的长连接立即生效，插件可以按条件驱逐活跃 flow：

```rust
host.call("dataplane.flows.evict", json!([{"client_mac": "aa:bb:cc:dd:ee:ff"}]))?;
host.call("dataplane.flows.evict", json!([{"client_ip": "192.168.1.20", "egress_id": 2}]))?;
```

- 需要 `dataplane.flow_evict` 权限。过滤条件至少一项，多项同时满足才匹配：`client_ip`（IPv4/IPv6 地址或 CIDR）、`client_mac`（按内核邻居表解析成该 MAC 当前的 IPv4/IPv6 地址）、`rule_id`（内核规则 ID）、`egress_id`（等价于对应出口目标的规则 ID）、`in_interface` 或 `in_ifindex`（flow 的入口接口）。`in_ifindex` 也可以是最多 4096 个索引的列表，flow 从其中任何一个进入都算匹配：网桥的所有成员口一次调用就够，只遍历一次连接表。
- 驱逐 `flows_v4/flows_v6`（含旧 bank）中匹配的 flow 的去程和回程条目，以及它们独占的 `nat_ports` 和 `nat_peers` 映射，并修正占用计数和规则统计。返回 `{"flows": n}`，`n` 为删除的 flow 条目数（一个 NAT 会话通常是去程和回程两条）。`client_mac` 在邻居表里查不到地址时什么也不驱逐。
- 被驱逐的连接下一个包按当前策略重新建 flow，或被插件的过滤规则丢弃；对 TCP 而言，远端会看到新的 NAT 端口，连接通常会断开重连。
- HTTP 用 `POST /api/dataplane/flows/evict`，请求体与上面的过滤条件相同，需要管理员权限。

对应 feature 为 `dataplane.flow_evict.v1`；列表形式为 `dataplane.flow_evict.interfaces.v1`（SDK contract 47）。

`hooks.attach()` 仍支持显式 `pre_forward/post_lookup/post_apply/pre_reply/post_reply/post_reply_apply`，用于底层测试或精确指定 concrete stage；新插件应优先用 `pipeline.attach()`。

没有 Veer/Egress NAT 规则时，显式声明了 `interfaces` 的 hook 仍可把 TC pipeline 挂到目标接口上；这时 Veer Core 的 forward/reply 路径会被关闭，pipeline 只执行插件链。core 后插件仍可运行，但 `tc_plugin_ctx_v4/tc_plugin_ctx_v6` 是按当前包地址族清空的上下文，不包含规则或 flow 匹配结果。

进入 `veer` pipeline 的 TC object 必须声明共享 `tc_prog_chain_v4` prog-array map，处理后应 tail-call 回对应 stage 的 continue slot，除非插件明确要返回最终 TC action。最终 action 只能是 `TC_ACT_OK`、`TC_ACT_SHOT`、`TC_ACT_UNSPEC`、重定向 helper 的返回值，或 `veer_tc_consumed()`。插件已接管数据包（例如 kfunc 已发出 clone）时返回 `veer_tc_consumed()`：TC 释放原包，并向发送方报告成功。不要返回 `TC_ACT_STOLEN`：Linux 6.6 及以上内核中核心程序通过 tcx 挂载，tcx 会把它当作“交给下一个程序”，原包会继续被发送；helper 头文件因此不再定义这个常量。eBPF tail call 是 continuation，不是普通函数调用；tail-call 成功后不会回到插件原来的栈帧。core 后插件如果要读取规则匹配上下文，需要同时声明共享 `tc_plugin_ctx_v4` 和 `tc_plugin_ctx_v6` map；只有内置 core 实际启用并匹配规则或回包 flow 时，对应地址族上下文才会带有 `have_rule` 或 `have_flow`。新插件应 include 当前版本的 `plugins/include/veer_plugin_helpers.h` 并随 ABI 版本重新编译 object，以保持共享 prog-array 规格一致，同时复用 slot、continue helper、skb 写入/校验和/redirect 包装以及 IPv4/IPv6/L4 解析 helper。

生产环境只应加载可信 eBPF object。服务会校验路径、大小、sha256、program type 和 section，但不能证明第三方程序一定不会改包或丢包。

stable/preview 插件注册 object 或 UI 入口时必须声明 sha256。包含 `variants` 时，fallback 和每一个架构 artifact 都必须存在并分别声明正确 SHA256；stage 和 `veer plugin test` 会逐项检查路径、大小、hash、ELF、program section/type 和 state map，而不是只验证当前宿主架构。manifest 中的 object 或 UI 条目省略 `sha256` 时，宿主按插件随附的文件计算摘要并在加载时复核；`variants` 的每个架构产物摘要不同，需要逐项写明。

需要跨 object 版本保留连接表或隧道状态时，必须在 object 条目（`ebpf.loadObject()` 的参数）中声明私有 map 状态契约：

```json
"ebpf_objects": [{
  "id": "dataplane",
  "path": "dataplane.o",
  "state_maps": [
    {"name": "sessions", "policy": "preserve", "schema_version": 1}
  ]
}]
```

相同 object 定义的普通 reconcile 会继续持有现有 map。object 内容变化时，只有旧、新版本都声明 `preserve`、`schema_version` 相同且内核 map spec 兼容的 Hash/Array、per-CPU、LRU 或 LPM Trie 私有 map 才会复用原 FD；复用在新程序装入和双 bank 切链前完成，不复制条目，也不会产生半迁移状态。已声明保留的 map 被移除、改版本或变得不兼容时，候选更新失败并保留旧链。确实需要丢弃旧状态时，新版本必须显式声明 `{name: "sessions", policy: "reset"}`；该变更会进入包 runtime surface/权限摘要，不能静默发生。退回插件的旧版本（回滚，或观察期失败后的恢复）是例外，因为旧版本无法声明它不认识的 map：两个版本都有且 schema 相同的状态 map 会保留，其余从空开始；剩下的仍不兼容时，全部从空开始，并由宿主记录日志。守护进程热重启时载入插件的旧版本，以及退回本身失败后再回到新版本，也按这个规则处理。prog-array、ring buffer、map-of-maps 和 socket/device 引用类 map 不允许声明 `preserve`。

声明 `preserve`（或 `migrate`）的 map 也会跨 Veer 热重启保留：旧进程在关闭任何运行时之前，把这些 map pin 到热重启目录（`<bpf state>/hot-restart/plugin-maps/`），并记录对象的 `state_maps` 契约；新进程加载同一插件的同一 object 时，把它们当作上一个 object，按上面同样的契约、schema 版本和 map spec 检查决定复用哪些。检查不通过时只记录日志，object 用空 map 加载，不会因此加载失败。启动阶段的插件 reconcile 完成后，宿主释放这些 pin，没有被任何 object 接管的状态随之丢弃。TC pipeline、XDP 和 Netfilter 插件都适用；直接挂载的 TC `observe` 插件不支持 `state_maps`。旧进程的插件链在交接期间读的就是这些 map，新链接管后继续读同一份，过滤和计数没有空档。没有声明 `preserve` 的 map 仍从空开始，需要控制面在 reconcile 时重新写入。插件定时器只存在于进程内存中，热重启后需要在 reconcile 时按剩余时间重新设置。

map schema 变化使用显式、可回滚的双 map 迁移，不能在旧 map 仍被数据面并发写入时做一次不受协调的原地复制：

```json
"ebpf_objects": [{
  "id": "dataplane",
  "path": "dataplane.o",
  "state_maps": [
    {"name": "sessions_v1", "policy": "preserve", "schema_version": 1},
    {"name": "sessions_v2", "policy": "migrate", "schema_version": 2, "migrate_from": "sessions_v1"}
  ]
}]
```

```rust
"onEBPFStateMigrate" => {
    let migration = &msg.ctx["ebpf_migration"];
    let page = host.call("ebpf.mapScan", json!([migration["object_id"], migration["source_map"], {
        "cursor": migration["cursor"], "limit": migration["max_entries"], "max_bytes": migration["max_bytes"]
    }]))?;
    let entries = js::array(&page["entries"]);
    if !entries.is_empty() {
        let operations: Vec<Value> = entries.iter().map(|entry| json!({
            "op": "put", "object": migration["object_id"], "map": migration["target_map"],
            "key": entry["key"], "value": convert_session_v1_to_v2(&entry["value"])
        })).collect();
        host.call("ebpf.mapTransaction", json!([{"operations": operations}]))?;
    }
    Ok(Outcome::Value(json!({"done": page["done"], "cursor": page["cursor"], "processed": entries.len()})))
}
```

新 object 必须在整个候选观察期保留旧 map，读取新 map 未命中时回退旧 map，并对新增、更新和删除同时写入两个 schema。宿主无法从 verifier 证明第三方 object 正确实现了双写，因此该约束仍属于可信数据面插件契约。迁移 handler 每次只处理一批，返回值必须包含 `done/cursor/processed`；未完成批次必须推进非空十六进制 cursor 并报告 `1..256` 条处理记录。宿主最多执行 65536 批、总计 5 分钟，每次调用仍受 20 秒 handler 限制。迁移阶段只开放 `ebpf.map_read`、`ebpf.map_write`、日志和 `plugin.host()`，不能修改 KV、资源、网络或 timer。

任何批次、后置资源 replay 或资源事务提交失败时，迁移保持 pending，候选更新返回失败并允许热更新事务恢复旧 catalog、旧链和仍被双写维护的 source map；只有回滚版本继续以相同 schema `preserve` source map 时，source map 的状态才会保留。迁移版本稳定后，下一版本把新 map 改为 `preserve`、旧 map 改为 `reset`；再后一个版本才能删除旧 map 定义。对应 feature 为 `ebpf.map_migration.v1`。

## XDP 数据面插件

XDP 插件使用 `engine: "xdp"`，只能注册 `pre_forward` 或 `priority < 1000` 的 `forward` Hook，并且必须声明显式 ingress 接口。XDP 没有 egress Hook，也不能读取 `tc_plugin_ctx_v4/tc_plugin_ctx_v6`；需要 core 查表结果、reply 方向或改写后的包时应使用 TC stage。

XDP 插件 object 必须声明 24-entry 的共享 `xdp_prog_chain`，处理后调用 `veer_xdp_continue(ctx)` 进入下一 Hook。链结束返回 `XDP_PASS`，随后继续进入现有 TC/系统路径。Hook 按 priority、插件 ID、Hook ID 稳定排序，放在 Dispatcher 私有的 `xdp_plugin_hooks` 中。每个接口最多 14 个 XDP Hook（每个 Hook 两次 tail call），整机最多 32 个；超限时与 TC 相同，只拒绝放不下的插件，已在运行的插件优先保留。更新使用双 bank 原子切换，每个 bank 有独立的完整配置，切换只翻转一个 `active_bank`，包不会读到两个 bank 混合的配置。

```c
#include "../include/veer_plugin_helpers.h"

VEER_DECLARE_XDP_PROG_CHAIN();

SEC("xdp/veer/filter")
int xdp_filter(struct xdp_md *xdp)
{
	struct veer_packet pkt;
	struct veer_l2_info l2;

	if (!veer_packet_from_xdp(xdp, &pkt) || !veer_parse_l2(&pkt, &l2))
		return VEER_XDP_PASS;
	if (should_drop(&pkt, &l2))
		return VEER_XDP_DROP;
	veer_xdp_continue(xdp);
	return VEER_XDP_PASS; /* 只在 continue 槽不可用时到达 */
}
```

helper 提供 `VEER_XDP_ABORTED/DROP/PASS/TX/REDIRECT`、`veer_packet_from_xdp()`、`veer_xdp_adjust_head/tail()`、`veer_xdp_redirect_map()` 和 `veer_csum_diff()/veer_csum_fold()`；L2/L3/L4 解析 helper 与 TC 共用。需要内核 UAPI 类型时可以先 include `<linux/bpf.h>`（或 `vmlinux.h`）再 include helper，此时 `__sk_buff`/`xdp_md` 使用内核定义；顺序反过来会让 helper 的 `BPF_FUNC_*` 宏与内核枚举冲突。

XDP Hook 可以用 `veer_xdp_meta_reserve(xdp, len)` 在包前的 metadata 区写入最多 32 字节、4 字节对齐的小记录，同一 ingress 上的 TC Hook 用 `veer_skb_meta(skb, len)` 读回，例如把 XDP 的分类结果交给 TC 阶段。驱动不支持 metadata 时 reserve 返回空指针，读取方必须把没有记录当作"未分类"处理。

Hook 的 `interfaces` 中有接口不存在时，只跳过该接口并在插件状态中给出提示，其余已存在接口上的 Hook 照常挂载；一个 Hook 的接口全部不存在时只移除这个 Hook，插件的所有 Hook 都无法挂载时才报错。接口出现后由 link 事件触发的 reconcile 重新挂上，不会退化成全局 Hook。

Veer 使用独立最小 Dispatcher，不改写实验性的 Forward XDP NAT object。只要 catalog 中存在可运行的 TC/XDP 插件 Hook，核心转发规则就固定走 TC，避免 XDP Core 绕过插件链；XDP 插件仍可在相同 ingress 上先于 TC 执行。目标接口已有任何 XDP 程序时会报告冲突，Veer 不替换、不接管。Dispatcher 在所有接口上都先试 driver 模式，驱动不支持时改用 generic 模式（`xdp_generic` 默认开启，设为 `false` 时只用 driver 模式）。generic 模式在 skb 分配之后、TC 之前执行，非线性的 skb（例如 GRO 聚合包）要先复制成线性缓冲区。

### TC 兜底（`tc_fallback`）

generic XDP 要求 skb 线性并留出 XDP 头部空间，所以每个 GRO 聚合包（最多约 64 KB）都要重新分配并整体复制一次，与程序做什么无关；在 veth 上大流量 TCP 因此少约 40%。XDP Hook 可以用 `tc_fallback: "object:program"` 指定同一 object 里的一个 tc 程序，没有原生 XDP 的接口就改跑它：

- 宿主在接口上先试 driver 模式；成功时整条链都在 Dispatcher 里。失败（驱动不支持、MTU 超出、接口上已有其他 XDP 程序等）时，链尾那些都声明了 `tc_fallback` 的 Hook 改在 TC ingress 跑，按 Hook 顺序直接挂上，排在 Veer 核心之前：
  - 绑定在该接口的每个 Hook 都有 `tc_fallback`：整条链都在 TC，接口上不挂 Dispatcher。
  - 链里有 Hook 没有 `tc_fallback`：generic XDP 一定先于 TC 执行，所以最后一个没有兜底的 Hook 及它之前的 Hook 留在 generic 模式的 Dispatcher 里，之后的 Hook 在 TC 跑，XDP 和 TC 同时挂在这个接口上。Dispatcher 在该接口的掩码里去掉这些 Hook，每个 Hook 只执行一次。链的最后一个 Hook 没有兜底时，整条链都用 generic。
  - 每个接口最多 8 个 TC 兜底位置，更长的尾部只把最后 8 个放到 TC。
- 挂载方式跟随核心：核心用 tcx 时（6.6+ 内核，未开启实验项 `kernel_tc_legacy_attach`），兜底程序放在 tcx 列表最前面；否则用 cls_bpf，优先级 1–8，低于核心的 10/11/20/21。不经过 Dispatcher，也没有 tail call。
- tc 程序放行时返回 `TC_ACT_UNSPEC`（-1，即 `TCX_NEXT`），丢弃时返回 `TC_ACT_SHOT`（2）。不要返回 `TC_ACT_OK`，它会让 cls_bpf 在核心之前就结束遍历。
- 它和 XDP 程序在同一个 object 里，共用这个 object 的全部 map（包括 `state_maps`），控制面只需维护一份状态。这是上文“同一个 eBPF object 不能承载多个数据面引擎”的唯一例外：tc 程序只作为 XDP Hook 的替身，不是独立的 TC Hook。
- TC ingress 上外层 VLAN 标签已在 `skb->vlan_tci` 中，L3 设备（PPP、WireGuard、tun）的数据从 IP 头开始。GRO 聚合包只在线性区里放了头部；程序需要读到更深处时要先 `bpf_skb_pull_data()`，否则会把正常包误判成截断。
- 兜底位置不计入 TC 插件 Hook，不影响连接缓存（`tc_flow_cache_plugin_hooked()`）。热重启时 tcx link 由旧进程 pin 住、cls_bpf filter 保持原位，新进程按相同位置原地替换程序，交接期间不断档；上一个进程崩溃留下的 cls_bpf filter 在新进程启动时清理。
- `experimental_features` 中的 `xdp_plugin_no_tc_fallback` 关闭兜底，没有原生 XDP 的接口回到 generic 模式，用于排查和对比。
- `plugin.attachments()` 按 Hook 和接口报告：在 TC 跑的是 `tc`，同一接口上留在 Dispatcher 里的 Hook 是 `generic`。使用此字段的插件要在 `compatibility.features` 声明 `dataplane.xdp_tc_fallback.v1`（包 stage 会自动补上）。

### TC 出口程序（`tc_egress`）

XDP Hook 只看得到进来的包。需要知道绑定接口上发出去了什么的插件（例如防火墙的连接跟踪：记下本机和 Veer 转发出去的连接，放行它们的回包），可以用 `tc_egress: "object:program"` 指定同一 object 里的另一个 tc 程序：

- 宿主把它挂在 Hook 绑定的每个接口的 TC egress 最前面，不管 Hook 在入口是由 Dispatcher（driver 或 generic）还是 `tc_fallback` 执行。挂载方式与 `tc_fallback` 相同：tcx 列表头，或 cls_bpf 优先级 3–8（egress 与 ingress 各自一张过滤器表），排在核心可能挂的 egress 程序之前。唯一的例外是 NPTv6 出口的程序：它最先运行，所以 Hook 看到的是包离开时的地址，也就是回包要送达的地址。一个接口上最多放 6 个带 `tc_egress` 的 Hook。
- 它只观察：必须返回 `TC_ACT_UNSPEC`（-1），不丢包、不改包。看到的是离开接口时的包：Veer 核心转发（包括连接缓存快路径、`bpf_redirect_neigh`）、出向 NAT 和 NPTv6 出口转换前缀之后的地址、本机协议栈发出的包都会经过；XDP_REDIRECT/XDP_TX、AF_XDP 和开启 `PACKET_QDISC_BYPASS` 的 AF_PACKET 发出的包不经过 TC egress，看不到。核心使用 XDP 转发引擎时它转发的包也看不到；只要有 XDP 插件 Hook 在运行，核心就固定走 TC，所以目前不受影响。
- 本机 TCP 发出的 skb 是 clone：程序只读头部，不要 `bpf_skb_pull_data()`，那会复制一份。头部不在线性区时跳过即可。
- 入口和出口成对：出口程序挂载失败等同 Hook 挂载失败，整次 reconcile 报错（与 `tc_fallback` 相同），不会出现只有入口在跑的状态。
- `hook_bindings` 记录可以写 `tc_egress: false`，只在这次绑定里不挂出口程序（例如防火墙关闭连接跟踪时），不写或写 `true` 时挂载；没有绑定记录的 Hook 总是挂载。
- `plugin.attachments()` 为每个接口多报一条 `attach: "egress"`、`xdp_mode: "tc"` 的记录。
- 热重启与 `tc_fallback` 相同：tcx link 由旧进程 pin 住、cls_bpf filter 保持原位，新进程原地替换程序。如果旧进程的版本还把它们放在 NPTv6 程序之前，新进程先把自己的程序挂到 NPTv6 程序后面，再摘掉旧的。**降级风险**：不认识出口位置的旧版本 Veer 接管时会忽略它们；tcx link 随 pin 释放，cls_bpf 内核（5.10/5.15/6.1）上则留下一个孤立的 egress 过滤器，直到接口删除或手动 `tc filter del`。降级前先在插件里关闭用到它的功能。
- 不用的人零开销：没有 Hook 声明 `tc_egress` 时不挂任何东西；挂上后只有绑定接口的发送路径多一个程序，其他接口不受影响。
- 需要宿主 feature `dataplane.xdp_tc_egress.v1`（SDK 契约 18）。插件可以先查 `plugin.host().available_features`，在旧宿主上不声明 `tc_egress`，照常以无出口的方式运行。

没有 XDP Hook、插件被禁用或插件系统关闭时，Dispatcher 会从接口完全卸载，不给无插件热路径增加 lookup；上一个进程留下的 Dispatcher 也会在这时卸载。接口删除后，同名接口重建会按新 ifindex 重新挂载；崩溃恢复同时核对原进程 start-time 和 XDP program ID，绝不根据旧 ifindex 盲目删除其他程序。

热更新（`deploy.sh` 热重启）时，旧进程不卸载 Dispatcher，而是 pin 住 `xdp_prog_chain` 并记录挂载点，旧插件链在进程交接期间继续处理每个包。新进程先在新 Dispatcher 中装好完整插件链，再用 `XDP_FLAGS_REPLACE` 按 program ID 原子替换旧 Dispatcher，最后释放 pin；替换中途失败会把已替换的接口恢复成旧 Dispatcher。原子替换需要 Linux 5.7+，更旧的内核仍在退出时卸载 Dispatcher，交接期间 XDP 插件不生效。对象内容更新可继承兼容的 `state_maps`，声明 `preserve` 的 map 也随热重启交给新进程（见上文 `state_maps`），新 Dispatcher 替换旧的那一刻规则已经在 map 里；Hook、模式、优先级或接口范围变化失败时不会隐形保留旧链。

同一个 eBPF object 不能同时承载 TC、XDP 或 Netfilter 中的多个数据面引擎。跨引擎插件应按引擎拆分 object，使私有 map 的 ownership 和控制面 map API 目标保持唯一；需要同步配置时由控制面使用 map transaction 分别更新。

`dataplane.xdp_pipeline.v1` 表示宿主具备 XDP program、prog-array 和接口枚举基础能力。它不保证每块网卡支持 native XDP，最终 attach mode 和冲突仍以运行时 attachment 状态为准。`dataplane.xdp_tc_fallback.v1` 表示宿主支持 XDP Hook 的 `tc_fallback`，额外要求 TC（clsact）可用。`dataplane.xdp_tc_egress.v1` 表示宿主支持 XDP Hook 的 `tc_egress`，要求相同。

## Netfilter 数据面插件

Netfilter 插件在 manifest 的 `hooks`（`hooks.attach()` 的参数）中声明原生协议栈挂载位置，由 Veer 创建和持有 `bpf_link`。它不是 vtap，也不创建 netdev、Dispatcher 或共享 tail-call map；插件不应自行执行挂载命令。

```json
"ebpf_objects": [{
  "id": "firewall",
  "path": "firewall.o",
  "programs": [{"id": "filter", "section": "netfilter/filter", "type": "netfilter"}],
  "state_maps": [{"name": "rules", "policy": "preserve", "schema_version": 1}]
}],
"hooks": [{
  "id": "forward-filter",
  "engine": "netfilter",
  "family": "inet",
  "hook": "forward",
  "phase": "filter",
  "namespace": "host",
  "priority": 100,
  "program": "firewall:filter",
  "mode": "drop"
}]
```

- `family=inet` 展开成共享同一 object/map 的 IPv4、IPv6 两条 link；也可只选 `ipv4` 或 `ipv6`。
- `hook` 支持 `prerouting/input/forward/output/postrouting`，`phase` 支持 `early/raw/mangle/dstnat/filter/security/srcnat/late`。同一 `namespace/family/hook/phase` 最多 8 个 Hook，按 `priority`、插件 ID、Hook ID 稳定排序；`before/after` 可覆盖默认顺序。
- 同一 placement 的插件通过原生 Netfilter priority 构成逻辑链。程序返回 `VEER_NF_ACCEPT` 后继续执行后续插件、nftables 和系统 Hook；返回 `VEER_NF_DROP` 立即终止。无需也不能调用 TC/XDP continue helper。
- Netfilter Hook 是 namespace 级而不是接口级。接口范围必须由 BPF 程序读取 `nf_hook_state.in/out` 的 ifindex，并结合本插件私有 map 判断；控制面可用 `ebpf.mapPut()` 或 `ebpf.mapTransaction()` 热更新范围。不要把接口名写死进 object。
- 命名 namespace Hook 还要求 manifest 声明 `net.namespace`，并由 `control.namespace_access` 精确授权名称或模式；该权限只允许注册已授权 placement，不会在注册阶段执行 namespace 操作。
- Netfilter context 应使用目标内核 BTF 和 CO-RE 声明编译。`plugins/include/veer_plugin_helpers.h` 提供 verdict 常量，但不会复制易漂移的内核结构定义。
- 没有 Netfilter Hook、插件数据面关闭或插件被禁用时，不加载 object/link，也不改变 TC/XDP 热路径。namespace 同名重建后，下一次 reconcile 会按新 namespace identity 重新挂载。
- 规则、接口和地址变更应优先通过兼容的 `state_maps` 更新，不需要换 link。内核不支持该 link 类型的原子 program update 时，object 代码更新使用 staging priority 两阶段切换；候选加载失败会保留旧 link，但成功换链的极短窗口可能同时存在旧、新程序。会做非幂等 rewrite/NAT 的插件应把频繁变化放进 map，并在维护窗口升级程序代码。

`dataplane.netfilter_pipeline.v1` 只表示宿主通过了 Netfilter program 和原生 link attach 探测，不表示能够完整复刻 nftables 的 conntrack、NAT expression 或全部 helper。需要通过 skb dynptr 读取包内容的插件还应检查 `dataplane.netfilter_skb_dynptr.v1`；不读取包体的简单 Netfilter 插件不受该 kfunc 可用性限制。生产插件仍须在目标内核上验证 verifier、BTF/kfunc 和协议行为。

## 网络管理权限

`net.admin`、`net.l2`、`net.tcp`、`net.udp`、`net.icmp`、`net.http`、`net.dns` 和 `net.tuntap` 是两段式授权：既要在 `control.permissions` 声明总权限，也要在 `control.net_access` 声明可操作接口模式和操作。命名 namespace 内的操作还必须声明 `net.namespace` 和 `control.namespace_access`；其中 `host` 表示初始 namespace，命名 namespace 支持显式名称或 `*` 通配模式。邻居表与 bridge FDB 读取分别使用 `neigh.read` 和 `bridge.fdb.read`，不会隐式获得写权限；接口 root qdisc 的读取和修改分别使用 `qdisc.read` 和 `qdisc.write`。`net.udp` 提供 `send`、`recv`、`exchange`，Linux 下会按声明接口尝试绑定设备，适合控制面探测、协商和轻量 L4 管理流量；`net.tcp` 用于下文的宿主持久 socket。数据面隧道仍应放在 TC/eBPF。

每条 `net_access` 可用 `remote_hosts`、`remote_cidrs` 和 `remote_ports` 进一步收窄 `http`、`dns`、`icmp`、`tcp` 或 `udp` 的远端（`icmp` 只能用 `remote_cidrs`：ICMP 没有端口，与带 `remote_ports` 的操作写在同一条里会被拒绝，应单独写一条）。三个字段都省略时保持“不限制远端”的兼容语义；只要填写某一字段，请求就必须同时满足该字段。域名支持精确值、`*` 或仅位于最左侧的 `*.example.com`，CIDR 同时支持 IPv4/IPv6，端口为 `1..65535`。原始 TCP/UDP/ICMP API 只接受 IP，因此不能用 `remote_hosts` 授权。宿主会在连接前、重定向、UDP 回包、TCP accept 和 socket 热更新时重新检查 endpoint；无法解析的远端地址按拒绝处理。

`net.http.request()` 提供受限 HTTP/HTTPS 客户端，支持绑定接口、namespace、源地址、请求头、有限请求体、同源重定向、TLS 1.2+、私有 CA 和双向 TLS。它不读取系统代理，也不允许覆盖 `Host` 等保留头。自定义 `resolver_ip` 时，插件除 `net.http + operations:["http"]` 外，还必须持有 `net.dns + operations:["dns"]`，resolver endpoint 也必须通过 DNS 的 `remote_cidrs/remote_ports` 范围。目标 URL 与 resolver 是两次独立授权，不能用 HTTP 权限间接访问任意 DNS 服务。

`resolvers`（feature `control.dns_resolvers.v1`，SDK 契约 36）给出 1–4 台按顺序尝试的 DNS：`"1.1.1.1"`、`"8.8.8.8:53"` 或 `"[2001:db8::53]:53"`，默认端口 53，不能和 `resolver_ip` 同时用，不能重复。`net.http.request`、`net.dns.lookup` 和 `process.binaryInstall`（带 `interface` 时）都接受；授权同 `resolver_ip`，每一台都要在 DNS 的 `net_access` 范围内，`binaryInstall` 还要求插件持有 `net.dns`。某台返回 SERVFAIL、REFUSED 等非零 RCODE、超时或连不上时换下一台，NXDOMAIN 是确定答复，直接返回。错误写明 RCODE 名称和扩展错误（RFC 8914 EDE，如 `server misbehaving (SERVFAIL, EDE 10 RRSIGs Missing)`）；几台都失败时错误列出每一台：`lookup <name>: 1.1.1.1:53: ...; 8.8.8.8:53: ...`。前面的服务器失败、后面的答上时，结果带 `resolver_failures`（`["1.1.1.1:53: ...", ...]`），插件可以记日志。不带 `resolvers` 和 `resolver_ip` 时仍用本机 resolv.conf。经 VPN 出口这类隧道发请求时，建议给出列表，不要依赖本机配置的单台 DNS。

**HTTP 和 SOCKS5 代理**（feature `control.http_proxy.v1`，SDK contract 41）：`proxy` 让请求经过代理：`"http://主机:端口"` 或 `"socks5://主机:端口"`（`socks5h` 相同）。端口必须写，不支持 `https://` 代理，地址里带用户名密码会被拒绝；`proxy_username` 和 `proxy_password`（各最长 255 字节）用 Basic 授权或 SOCKS5 的用户名方式（RFC 1929）发出。`https` 目标经 `CONNECT` 隧道，TLS 照常按目标校验；`http` 目标用完整 URL 向 HTTP 代理请求。`interface`、`source_ip` 和 `resolvers` 用于到代理的连接，超时也包括代理。目标的域名由代理解析，本机不解析。授权：代理的地址要在 `net_access` 的 `http` 范围里，目标也一样；这个范围限制了 `remote_cidrs` 时，按域名写的目标会被拒绝，因为本机不知道它的地址（同时写了 `0.0.0.0/0` 和 `::/0` 不算限制）。代理的错误以 `proxy <主机:端口>:` 开头。旧宿主会忽略这个字段并直接连接：在意这一点时，先查 `available_features`。

**多个请求共用连接**（feature `control.http_keep_alive.v1`，SDK contract 42）：带 `reuse_connection: true` 的 `GET` 或 `HEAD` 请求可以把它的 HTTP/1.1 连接留给这个插件的下一个请求，也可以使用留下的连接；用 `Range` 分段读一个文件时，只需一次 TCP 和 TLS 握手，而不是每段一次。这时结果里有 `connection_reused`。留下的连接只给同一个插件用，而且决定连接去向和信任对象的内容必须全部相同：协议、主机和端口、TLS 校验的名字、接口（连同它的编号）、命名空间、源地址、DNS 服务器、代理及其账号、CA 和客户端证书。每个请求照常检查授权。连接最多空闲 10 秒、总共保留 5 分钟，同一目标最多 2 条、整台宿主最多 8 条；插件停止或重载时，它的连接全部关闭。留下的连接如果在收到任何内容之前就已断开，请求会在同一个超时内用新连接再发一次。旧宿主忽略这个字段。

响应体整体读入内存，超过 `max_response_bytes` 时请求失败，不会截断返回。`max_response_bytes` 默认 4 MiB，最大 8 MiB（feature `control.http_large_response.v1`，SDK 契约 29；更早的宿主上限 4 MiB）。结果默认同时带 `body_hex` 和（正文是 UTF-8 时）`body_text`，用 `response_body` 只取一种：`"text"` 只返回 `body_text`（正文不是 UTF-8 时请求失败），`"hex"` 只返回 `body_hex`，`"both"` 为默认。`max_response_bytes` 超过 4 MiB 时必须选 `"text"` 或 `"hex"`，这样一次结果占的内存不超过默认上限时两种编码都带的情况。`bytes` 总是正文字节数。拉取大订阅、规则集一类数据：

```json
{"interface": "wan0", "url": "https://sub.example.com/list.yaml", "max_response_bytes": 8388608, "response_body": "text", "timeout_ms": 15000}
```

`net.dns.lookup()` 支持 `A/AAAA/IP/TXT/MX/SRV/CNAME/PTR`，可选择 UDP/TCP resolver、接口、namespace、源地址和超时。DNS 返回数量和总大小受宿主限制；HTTP/DNS 都由主进程建立 socket，插件 worker 不会获得网络 FD。对应 feature 为 `control.http_client.v1` 和 `control.dns_client.v1`。

长度按字段自己的上限检查（去掉首尾空白后的字节数）：`net.http.request` 的 `url` 最长 4096 字节，带百分号编码的中文、Emoji 节点名和订阅链接都在这个范围里；`net.dns.lookup` 的 `name` 最长 253 字节，可以再带一个结尾的 `.`，每个标签最长 63 字节；`files.*` 的 `name` 最长 128 字节。超过时报 `<字段> exceeds <上限> bytes`，缺少或为空时报 `<字段> is required`。句柄、id、版本这类标识字段最长 64 字节，接口名最长 15 字节。v0.7.0 之前的宿主把 `url`、DNS `name` 和文件 `name` 也限制在 64 字节，超出时误报 `url is required`。

```json
{
  "control": {
    "permissions": ["net.http", "net.dns"],
    "net_access": [
      {
        "interfaces": ["wan0"],
        "operations": ["http"],
        "remote_hosts": ["api.example.com"],
        "remote_cidrs": ["192.0.2.0/24"],
        "remote_ports": [443]
      },
      {
        "interfaces": ["wan0"],
        "operations": ["dns"],
        "remote_cidrs": ["192.0.2.53/32"],
        "remote_ports": [53]
      }
    ]
  }
}
```

`net.l2` 提供 `send`、`recv`、`recvMany`、`exchange` 和 `exchangeMany`。`exchange`/`exchangeMany` 默认收发相同 EtherType；需要跨协议阶段收包时可设置 `recv_ethertype`，运行时会先打开接收 socket 再发送。例如 PPPoE 断开可发送 discovery `0x8863`，同时等待 session `0x8864`，避免先发后监听导致快速响应丢失。

示例：

```json
{
  "control": {
    "permissions": ["plugin.register", "net.admin", "net.l2", "net.udp"],
    "net_access": [
      {
        "interfaces": ["veer*", "br*", "wan*"],
        "operations": ["link.create", "link.delete", "link.master", "link.offload", "link.state", "addr.write", "route.write", "l2", "udp"]
      }
    ]
  }
}
```

接口名运行时仍会校验长度和非法字符。生产插件应尽量只授权自己创建的接口前缀；物理口需要逐项显式授权。

`net.link.get()` 和 `net.link.list()` 在 Linux 下返回的 link 对象包含 `statistics`，其中有 `rx_packets/tx_packets/rx_bytes/tx_bytes/rx_errors/tx_errors/rx_dropped/tx_dropped`。读取由 netlink 完成，不会给数据面增加指令；TC redirect 到 dummy 等路径可能绕过该 netdev 的驱动计数，这类逻辑隧道应改读自己的 eBPF 计数。`net.link.getOffloads(iface)` 通过 ethtool ioctl 读取 `rx/tx/sg/tso/ufo/gso/gro/lro` 的当前布尔状态，结果与 `ethtool -k` 一致，可在修改前记录并在 teardown 时精确恢复。

`net.neigh.list({interface,family,namespace,limit})` 返回指定接口的 IPv4/IPv6 邻居，`net.bridge.fdb.list({interface,namespace,limit})` 返回指定 bridge 或 bridge port 可见的 FDB。两者都要求显式接口名，默认最多 1024 条、上限 4096 条，返回 `{items,truncated}`；达到上限时调用方应把结果视为截断快照。示例：

```rust
let neighbors = host.call("net.neigh.list", json!([{"interface": "br-lan", "family": "all", "limit": 1024}]))?;
let fdb = host.call("net.bridge.fdb.list", json!([{"interface": "br-lan", "limit": 1024}]))?;
```

邻居项包含 `namespace/interface/ip/mac/family/state/vlan/flags/flags_ext/type`，FDB 项包含 `namespace/interface/bridge/mac/state/vlan/flags/flags_ext/type`。读取使用 netlink 控制面快照，不进入数据面热路径；命名 namespace 仍需 `net.namespace` 与对应 `namespace_access`。

### 接口队列（root qdisc）

`net.qdisc.list`、`net.qdisc.replace`、`net.qdisc.delete` 管理接口的 root qdisc，只支持白名单里的种类，目前是 `cake` 和 `fq`。不提供 class、filter 和 ingress qdisc，也不接受任意 netlink 属性。三个方法要求 `net.admin`，`list` 要求接口上的 `qdisc.read`，`replace`/`delete` 要求 `qdisc.write`；命名 namespace 同样需要 `net.namespace` 与 `namespace_access`。宿主自己的 TC 程序挂在 `clsact` 上，与 root qdisc 互不影响。

- `net.qdisc.list({interface?, stats?, namespace?})` 返回 `{items}`，每项是一个接口的 root qdisc：`namespace/interface/ifindex/kind/handle/owned`，`handle` 是 `tc` 的写法（`8001:`、内核默认的为 `0:`）。`owned` 表示这是本插件设置的。白名单内的种类另有 `options`（与 `replace` 的选项同名，原样传回 `replace` 得到同样的状态）。`stats: true` 时加 `stats`：`bytes/packets/drops/overlimits/requeues/backlog_bytes/backlog_packets`，cake 另有 `stats.cake`：`capacity_estimate_bps/memory_used/memory_limit` 和每个 tin 一项的 `tins`（`threshold_rate_bps/sent_bytes/sent_packets/dropped_packets/ecn_marked_packets/backlog_bytes/peak_delay_us/avg_delay_us/base_delay_us/sparse_flows/bulk_flows/unresponsive_flows`）。省略 `interface` 时列出所有有 `qdisc.read` 的接口。
- `net.qdisc.replace({interface, kind, options?, namespace?})` 设置 root qdisc，返回设置之后的那一项。`options` 是整体值，不是合并：没给的选项回到默认值。同种类的 root 由内核原地修改（handle 和计数不变）。
- `net.qdisc.delete({interface, namespace?})` 删除本插件设置的 root qdisc，内核随后换回默认的；返回 `true`，没有本插件的 qdisc 时返回 `false`。

cake 的选项（未给的取括号里的默认值）：`bandwidth_bps` 整数 bit/s，0…10¹²（0，不限速；内核按 byte/s 保存，向下取整）；`diffserv` 为 `besteffort/diffserv3/diffserv4/diffserv8/precedence`（`diffserv3`）；`flow_mode` 为 `flowblind/srchost/dsthost/hosts/flows/dual-srchost/dual-dsthost/triple-isolate`（`triple-isolate`）；`nat` 布尔（false，需要内核有 conntrack）；`veer_nat` 布尔（false，见下）；`ack_filter` 为 `off/on/aggressive`（`off`）；`overhead` 整数 -64…256；`mpu` 整数 0…256（0）；`link_layer` 为 `none/atm/ptm`（`none`）；`raw` 布尔；`rtt_us` 整数 1000…1000000（100000，target 取它的 1/20）；`memory_limit` 字节，0 表示自动，否则 65536…268435456（0）；`wash`、`ingress`、`autorate_ingress` 布尔（false）；`split_gso` 布尔（true）；`fwmark` 整数 0…4294967295（0）。给了 `overhead` 就开启开销补偿（即 `raw: false`），两者都不给时是内核默认的 `raw`；`raw: true` 只能配 `overhead` 0 或不给。不认识的选项、类型不对、越界的值都会报错并指出是哪一项。

`veer_nat: true`（运行时特性 `control.net_qdisc.veer_nat.v1`，SDK contract 38；旧宿主会把它当作不认识的选项拒绝）让 WAN 口上的 cake 认得 Veer 的 NAT 后面的终端，配合 `flow_mode: "dual-srchost"` 就能在终端之间平分上行。`nat` 查 conntrack，Veer 的 NAT 不在里面；`fwmark` 只选优先级，两者都代替不了它。宿主在 cake 上挂一个读取标记的过滤器，转发程序随之在改写源地址之前把终端编号写进 `skb->mark`（`0x7666` 开头，归宿主所有）；没有 cake 要求时不打标记。只能用在宿主命名空间。内核没有 `cls_bpf` 时整个 `replace` 失败，原来的设置不变，错误以 `net.qdisc.replace: cake veer_nat:` 开头。细节和边界见 [qos 的设计](plugins/qos/DESIGN.zh-CN.md)第 5 节。

fq 的选项（运行时特性 `control.net_qdisc.fq.v1`，SDK contract 44）：`limit` 最多排多少个包，整数 1…1000000（10000）；`flow_limit` 一条连接最多排多少个包，1…1000000（100）；`orphan_mask` 转发的包怎样分成连接，0…16777215（1023，即取哈希的 10 位）。fq 不会早于包的发送时间发出它，设备限速靠它排队而不是丢包（[终端表](DEVICES.zh-CN.md)第 3.6 节）。接口有多个发送队列时，`replace` 把 root 设为 `mq`，再给每个队列一个带这些选项的 fq；修改和删除都当作一个 qdisc，某个队列被拒时 root 恢复原样。`list` 里 root 是 `mq` 的另有 `leaf`：它所有队列共同的种类（不一致时没有），是 fq 时还有 `options`。

所有权：`replace` 只接手内核默认的 root（handle 主号为 0，例如 `noqueue`、`pfifo_fast`、`fq_codel`、`mq`）或本插件之前设置的；管理员手工添加的、其他插件设置的一律拒绝，错误里写明现在的种类和 handle。宿主先写租约（类型 `net.link.qdisc`，键 `<接口>/qdisc`，原值“内核默认”）再改内核，内核拒绝时撤掉这次新写的租约。插件禁用、卸载或 `net.lease.restore` 时删掉它名下的 root qdisc；接口被删后重建（ifindex、种类或 MAC 变化）或跨 boot 时旧租约作废，不碰新接口。本插件创建的接口不写租约，`replace` 也不检查现有的 root，除非另一个插件持有这个接口的 qdisc 租约：那时 `replace` 被拒绝、`delete` 返回 `false`、`list` 的 `owned` 为 false。别的插件创建的接口（例如 lan_core 的网桥）同样可以设 root qdisc（需要 `qdisc.write`）：qdisc 租约与接口归谁无关，规则与没人管的接口相同；接口的主人不能替换或删除别的插件租下的 root，接口的其他属性仍只有主人能改。主人删除接口时 qdisc 随接口消失，删除不受 qdisc 租约影响，剩下的租约在清理时只被释放。网桥设备上有非默认的 root qdisc 时，核心的“网桥后下一跳直达成员端口”不对这个网桥生效（包要经过网桥的队列才被整形）；宿主订阅 TC 事件，在网桥上设置或删除 root qdisc 后立即重新判断，不等 30 秒的定期核对。内核没有 cake 时，`replace` 报 `net.qdisc.replace: the kernel has no cake qdisc (module sch_cake is not available)`。

```rust
host.call("net.qdisc.replace", json!([{"interface": "eth0", "kind": "cake",
    "options": {"bandwidth_bps": 20_000_000, "nat": true, "overhead": 18}}]))?;
let items = host.call("net.qdisc.list", json!([{"interface": "eth0", "stats": true}]))?;
let deleted = host.call("net.qdisc.delete", json!([{"interface": "eth0"}]))?;
```

### 终端清单（`devices.list`）

```rust
let list = host.call("devices.list", json!([]))?;
```

- 返回与 `GET /api/devices` 相同的对象（`enabled`、`capacity`、`sampled_at_ms`、`devices`、`cleanup`），字段见 [API.md](API.zh-CN.md) 第 11.1 节；SDK 包里没有这个文件，字段写在 [PLUGIN-AI.md](PLUGIN-AI.md#4-host-calls)（英文）的“Devices”一段（终端的 `removable`、`name` 和列表的 `cleanup` 是后来加的字段，旧宿主上没有）：合并终端表、LAN 接口邻居表、DHCPv4 租约和保留地址后的全部终端，终端表关闭时也一样。不带连接数（`connections`）：数连接要扫数据面流表，只给面板按需用。
- 需要 `devices.read` 权限。清单里有 LAN 上每台设备的 MAC、地址和名称，这个权限不随其他权限附带。
- 没有对应的事件，要跟踪变化的插件按需调用。调用会让内核确认 LAN 接口上过期的邻居，整个进程 30 秒最多一次，与 API 一起算。
- 不需要额外的 feature；SDK 契约版本 26 起提供。

### 受控 network namespace 与 TUN/TAP

插件不能直接调用 `setns`、打开 `/dev/net/tun` 或获得设备 FD。主进程提供 `net.namespace.get/list/ensure/delete/release/owned` 与 `net.tuntap.ensure/close/read/write/list/owned`；只有插件创建且持有 ownership 的 namespace 可以删除，使用白名单内已有 namespace 不会自动取得所有权。`net.link/addr/route/rule/neigh` 请求以及 `net.l2/udp/socket` 请求都可带 `namespace`；Socket 和 Raw L2 FD 在目标 namespace 内创建，之后由宿主持有。批量路由、规则或邻居事务的所有成员必须位于同一 namespace，避免伪装成跨 namespace 原子提交。

命名 namespace、TUN/TAP 和其中的网络修改按 namespace identity 写入租约。禁用、卸载和崩溃恢复会先恢复命名空间内的邻居、规则、路由、地址和链路，再关闭设备并删除插件自建 namespace；同名 namespace 被替换时只清理 ledger，不会触碰替换后的网络对象。该作用域能力对应 `control.netns_scoped.v1`。

```json
{
  "control": {
    "permissions": ["net.namespace", "net.tuntap"],
    "namespace_access": ["veer-*"],
    "net_access": [
      {"interfaces": ["tun*", "tap*"], "operations": ["tuntap"]}
    ]
  },
  "compatibility": {
    "features": ["control.netns_provider.v1", "control.netns_scoped.v1", "control.tuntap_provider.v1"]
  }
}
```

```rust
let ns = host.call("net.namespace.ensure", json!([{"name": "veer-lab", "loopback_up": true}]))?;
host.call("net.tuntap.ensure", json!([{"name": "tun0", "namespace": ns["name"], "mode": "tun", "mtu": 1400, "up": true}]))?;
let packet = host.call("net.tuntap.read", json!([{"name": "tun0", "namespace": ns["name"], "max_bytes": 65535, "timeout_ms": 1000}]))?;
if packet["timed_out"] != true {
    host.call("net.tuntap.write", json!([{"name": "tun0", "namespace": ns["name"], "data": packet["data"]}]))?;
}
host.call("net.route.replace", json!([{"namespace": ns["name"], "dst": "192.0.2.0/24", "dev": "tun0", "table": 100}]))?;
```

`read/write` 每次只处理一个最大 65535 字节的包，读取最长等待 15 秒，适合协议协商、诊断和低频控制流量。它经过插件 IPC，不应用作 VPN、PPPoE 或隧道的逐包转发路径；生产数据面应由 TC/eBPF object 处理，控制面只维护状态机和 map。宿主保留 FD，并用内部唤醒通道保证插件禁用不会等待长轮询超时。

插件创建的 bridge/veth/dummy/macvlan，以及对已有接口 master、up/down、MTU、ARP、promiscuous、offload、GSO、root qdisc、地址和路由的修改都会写入宿主资源租约。租约按属性互斥，记录首次修改前的值和 Linux boot ID；插件禁用、卸载或加载失败时按依赖顺序恢复，同名接口 identity 已变化或系统已跨 boot 时只丢弃旧租约，不会修改新设备。插件主动把属性、地址或自己新增的路由恢复到原值时租约自动释放。`net.lease.list()` 可读取本插件当前租约；`net.lease.restore(type, key)` 会恢复并释放指定租约，失败时保留记录供重试。`net.link.delete()` 只允许删除本插件通过 ensure API 创建并持有的 link，不能凭接口白名单删除宿主或其他插件的设备。

`net.link.ensureVeth()` 的 `peer_internal: true` 把 peer 端标记为内部管道（例如 WAN 边界的 pipeline 端）：只要本插件仍持有这对 veth，且接口 identity 与租约一致，WebUI 和 `GET /api/interfaces`、宿主网络拓扑接口就不列出它；`include_internal=true` 仍可查询。标记写在所有权记录里，对已存在的 veth 再次调用时按最新值更新，旧宿主会忽略该字段。宿主不读取插件自己的资源记录来判断接口用途。

需要同时切换多条路由、策略规则或静态邻居时，使用 `net.route.transaction()`、`net.rule.transaction()` 或 `net.neigh.transaction()`。每批最多 128 项；运行时先完成全部参数、权限、接口、租约冲突和内核快照预检，再按顺序应用，任一项失败会逆序恢复已经应用的项及 ownership ledger。事务只发生在控制面，不给 TC 热路径增加指令。单条 route/rule/neigh 写入也使用同一持久恢复路径；失败项保留 journal 和 ownership，阻止该表项被再次改写，无关表项继续处理。恢复按较新的事务优先、逐表项保存进度，并先核对当前属主、启动标识和接口身份，避免旧快照操作同名重建的接口。卸载前必须完成恢复，失败时保留依赖接口供重试。示例：

```rust
host.call("net.route.transaction", json!([[
    {"op": "replace", "request": {"namespace": "veer-router", "dst": "0.0.0.0/0", "gateway": "192.0.2.1", "dev": "wan0", "table": 100}},
    {"op": "delete", "request": {"namespace": "veer-router", "dst": "198.51.100.0/24", "dev": "wan0", "table": 100}}
]]))?;
```

ECMP/多拨选路使用同一 API 的 `nexthops` 字段；运行时会校验每个出口接口的 `route.write` 权限，并把全部下一跳 ifindex 写入恢复租约：

```rust
host.call("net.route.replace", json!([{
    "dst": "0.0.0.0/0",
    "table": 100,
    "metric": 10,
    "nexthops": [
        {"dev": "wan0", "gateway": "192.0.2.1", "weight": 1},
        {"dev": "wan1", "gateway": "198.51.100.1", "weight": 2, "onlink": true}
    ]
}]))?;
```

route、rule、neigh 的 replace 在表项已经就位时什么都不写：槽位里只有这一条、内容与请求一致、租约不变，就不写 journal（每次写入都是带 fsync 的数据库提交）、不调用 netlink，也就不会产生插件自己会收到的网络事件。比较按内核实际保存的值：默认路由（`default`、`0.0.0.0/0`、`::/0`）与内核导出的零前缀目的地址相同；IPv6 路由 `metric` 为 0 时内核存为 1024，且 scope 一律为 universe（请求里的 `scope` 对 IPv6 不生效）。旧版对默认路由和 IPv6 路由永远判为不一致，每次修复都会重写一遍并触发下一次修复（WAN Core 的 PPPoE 默认路由在真实环境里因此持续写盘）。

每条 route 支持 1 至 64 个下一跳，`weight` 范围是 1 至 256。`nexthops` 不能与顶层 `dev/gateway` 混用；MPLS、任意 encap/via 和原始 flags 不向插件开放。路由事务 journal 会保存并恢复原始 multipath 与内核 flags。需要该能力的插件应声明 `compatibility.features=["control.net_multipath.v1"]`。

声明 `ebpf.map_read` 后，`ebpf.mapGet(object, map, keyHex)` 返回普通 map value 的十六进制字符串；`ebpf.mapGetPerCPU(object, map, keyHex)` 返回按 possible CPU 排列的十六进制 value 数组，已经去掉每 CPU 的 8 字节对齐 padding。`ebpf.mapScan(object, map, options)` 以最后一条 key 的十六进制值作为游标，单次最多读取 256 条、1 MiB；它是并发更新下的 best-effort 快照，per-CPU map 仍应按已知 key 使用 `mapGetPerCPU`。插件可按自己的 value ABI 聚合这些值，适合无原子竞争的包数和字节数统计。

持续消费 ring buffer 时，优先在注册阶段使用 `ebpf.ringSubscribe()` 把有限批次主动投递到持久 worker：

```json
"ring_subscriptions": [{
  "id": "kernel_events",
  "object": "dataplane",
  "map": "events",
  "handler": "onKernelEvents",
  "queue_size": 16,
  "max_records": 64,
  "max_bytes": 65536,
  "poll_timeout_ms": 500
}]
```

```rust
"onKernelEvents" => {
    for record in js::array(&msg.ctx["payload"]["records"]) {
        handle_event_hex(js::text(&record["data"]));
    }
    Ok(Outcome::Done)
}
```

订阅要求同时声明 `ebpf.load`、`ebpf.map_read` 和 `worker`（原生插件不需要 `worker`，批次投递到插件实例本身）。宿主 reader 阻塞等待记录到来或订阅停止，ring 空闲时不唤醒；`poll_timeout_ms` 只在宿主无法这样等待时作为轮询间隔。reader 与 worker 队列解耦；慢 handler 不会阻塞 eBPF 数据面或 reader，但队列满、插件累计 pending payload 达到 16 MiB 时会丢弃新批次。`ebpf.ringStats()` 返回读取、投递、丢弃、handler 错误和 pending byte 统计。一个 object/map 只能有一个 push 消费者，启用订阅后不能再对同一 map 调用 `ringRead`。dataplane 重算会先停止旧 reader，object 挂载完成后再订阅当前 map FD。该能力对应 `ebpf.ring_push.v1`。

按需诊断仍可使用 pull-based `ebpf.ringRead(object, map, options)`。单次最多读取 256 条、1 MiB，等待最长 15 秒；无数据时返回 `timed_out=true`，达到记录或字节边界时返回 `limit_reached=true`。读取应通过 `worker.dispatch` 放到插件的另一个实例中，每次处理有限批次后返回，再通过 timer 或下一次 dispatch 继续，避免阻塞主实例：

```rust
// A runtime_query action that reads one batch.
let batch = host.call("ebpf.ringRead", json!(["dataplane", "events", {
    "max_records": 64, "max_bytes": 262144, "timeout_ms": 1000
}]))?;
let records = js::array(&batch["records"]);
for record in &records {
    handle_event_hex(js::text(&record["data"]));
}
Ok(Outcome::Value(json!({"records": records.len(), "pending": batch["remaining"]})))
```

宿主每次 pull 读取都会克隆当前 map FD；数据面热替换时，当前批次最多停留到本次 timeout，下一批会自动读取新 object。pull 接口不创建后台线程，push 和 pull 都不会把 eBPF map FD 暴露给插件 worker。需要这些接口的插件可在 `compatibility.features` 分别声明 `ebpf.ring_push.v1` 或 `ebpf.bounded_reads.v1`。

控制面需要一次更新多项 eBPF 配置时使用 `ebpf.mapTransaction()`。每次最多 256 个 `put/delete`、总 key/value 不超过 1 MiB；宿主先解析并快照全部槽位，在同一 runtime 锁内应用，失败时逆序恢复。可选的 `commit` 必须是 `put`，始终最后执行：插件应先把配置写入非活动 generation，再用 `commit` 更新 selector，包路径只读取 selector 指向的 generation，才能获得原子可见性。直接批量修改正在读取的活动 map 只有错误回滚，不具备包级原子可见性。

```rust
host.call("ebpf.mapTransaction", json!([{
    "operations": [
        {"op": "put", "object": "dataplane", "map": "config", "key": "01000000", "value": "0100000000000000"},
        {"op": "put", "object": "dataplane", "map": "config", "key": "02000000", "value": "0100000000000000"}
    ],
    "commit": {"object": "dataplane", "map": "config_generation", "key": "00000000", "value": "01000000"}
}]))?;
```

该能力对应 `ebpf.map_transactions.v1`。事务只支持普通 Hash/Array/LPM raw-value map，不支持 LRU、per-CPU、prog-array、map-in-map、socket/device 引用或 ring buffer。LRU 插入可能驱逐事务范围外的有效表项，无法完整回滚，因此在执行任何写入之前拒绝；其他类型需要专用 ABI。

需要为同一物理口创建独立二层身份时，可使用 `net.link.ensureMacvlan()`。调用方需要父接口的 `link.read` 和子接口的 `link.create` 权限；返回值包含接口信息和本次是否实际创建。随机 MAC 应由插件首次生成后持久化，重拨时复用，避免每次被上游识别成新终端：

```rust
let result = host.call("net.link.ensureMacvlan", json!([{
    "name": "veerppp0", "parent": "eth1", "mode": "bridge", "mac": "02:11:22:33:44:55", "up": true
}]))?;
host.info(&format!("{} created={}", result["link"]["name"], result["created"]));
```

`mac` 必须是非零单播地址。清理前应记录并校验 `created=true`，只删除插件自己创建的接口。`net.link.getOffloads()` 和 `net.link.setOffloads()` 由宿主直接调用 ethtool ioctl，不需要系统安装 `ethtool`，也不启动子进程。`setOffloads()` 的成败规则与 `ethtool -K` 相同：只有请求的状态没有达成、且设备上什么都没改变时才报错，部分生效视为成功。唯一的差别：内核已不支持 UFO（Linux 4.14 起）时，请求 `ufo: false` 视为成功，而 `ethtool -K` 会报告无法修改。`getOffloads()` 还返回 `tx_generic`：`true` 表示发送校验和卸载能算完任意包的校验和（`ethtool -k` 的 `tx-checksum-ip-generic`），`false` 表示它关着，或者只管普通的 IPv4、IPv6 包；在包前面加头的插件要看这一项。它只说所问的这个接口：VLAN、网桥、bond 不管下面的网卡怎样都返回 `true`，要去问它的父接口或端口。它只读，`setOffloads()` 不接受，旧版本不返回。需要这两个 API 的插件仍应声明 `control.net_offloads.v1`。`net.link.setGSO(iface, {max_size: mtu, max_segs: 1})` 只设置设备 GSO 上限，不能保证 TC egress 在执行前已完成分段；不支持 GSO 的封装器还必须在 ingress 侧限制 GRO/GSO，或使用显式分段边界。

`net.udp.exchange` 适合做一次请求一次响应的控制面探测：

```rust
let reply = host.call("net.udp.exchange", json!([{
    "interface": "wan0",
    "remote_ip": "198.51.100.10",
    "port": 51820,
    "payload_hex": "01020304",
    "timeout_ms": 1000
}]))?;
if reply.is_null() {
    bail!("udp probe timed out");
}
```

`exchange` 中的 `port` 是远端端口，接收侧默认按发送目标 IP 和端口过滤回包。单独使用 `net.udp.recv` 时，`port` 表示本地监听端口；如果需要避免歧义，可显式使用 `remote_port`、`local_port`。

### ICMP 探测

`net.icmp.ping({interface, remote_ip, local_ip?, count?, interval_ms?, timeout_ms?, size?, ttl?, namespace?})` 从指定接口发 ICMP echo，IPv4 和 IPv6 都支持，供多线路健康检查这类插件使用，插件不必自己开原始 socket 或为此单独起 worker。需要 `net.icmp` 权限和接口级 `icmp` 操作（feature `control.net_icmp.v1`，SDK contract 28）；该条目写了 `remote_cidrs` 时，`remote_ip` 必须落在其中。指定其他网络命名空间时还需要 `net.namespace` 与 `namespace_access`。

- `interface` 必填，探测用 `SO_BINDTODEVICE` 绑定到它；`remote_ip` 必填，必须是单播地址；`local_ip` 可选，指定源地址，必须与 `remote_ip` 同一地址族。链路本地 IPv6 地址按 `interface` 取 scope。
- `count` 为 1–10（默认 1），`interval_ms` 为两次发送的间隔 10–10000（默认 1000），`timeout_ms` 为每个探测等待回包的时间 1–30000（默认 1000），`size` 为 ICMP 头之后的负载字节数 8–1400（默认 56，与 `ping -s` 相同），`ttl` 为 1–255，不填或 0 用系统默认（IPv6 为跳数限制）。`(count - 1) * interval_ms + timeout_ms` 不得超过 30000，也不得超过当前 handler 剩余的截止时间，否则直接报错而不是悄悄缩短等待。
- 优先使用非特权 ICMP 数据报 socket（`net.ipv4.ping_group_range` 允许时，内核按 socket 分配标识符，只投递属于它的回包）；不允许时退回原始 socket。原始 socket 会看到命名空间里所有 ICMP 报文，只有同时满足以下条件的才算回包：源地址等于 `remote_ip`、类型为 echo reply 且 code 为 0、标识符是本次调用随机选的值、序号属于仍在等待的探测、负载与该探测发出的完全一致（每次调用一个 8 字节随机 cookie），IPv4 还要校验 ICMP 校验和。迟于 `timeout_ms` 到达的回包不计。
- 返回 `{namespace, interface, family, remote_ip, local_ip, socket, count, sent, received, lost, rtt_min_us?, rtt_avg_us?, rtt_max_us?, probes, error?}`。`socket` 为 `dgram` 或 `raw`；`local_ip` 为指定的源地址，未指定时为空串；`rtt_*` 以微秒计，只在收到回包时出现。`probes` 每项为 `{seq, received, rtt_us?, bytes?, error?}`，`bytes` 为回包的 ICMP 报文长度（头部加负载）。某个探测发送失败（例如没有路由）只记在该项的 `error` 里、不计入 `sent`，不会让整个调用抛错；等待期间网络报告的错误（例如 ICMP 不可达）放在顶层 `error`。socket 无法创建或绑定时调用抛错。
- 原生插件在宿主网络命名空间内的调用由 worker 在插件进程内直接执行，与宿主实现共用同一份探测代码（`crates/veer-icmp`）；指定其他命名空间时由宿主执行。

```rust
let result = host.call("net.icmp.ping", json!([{
    "interface": "wan1",
    "remote_ip": "2001:db8::53",
    "count": 3,
    "interval_ms": 200,
    "timeout_ms": 800
}]))?;
let healthy = result["received"].as_u64().unwrap_or(0) >= 2;
```

```json
{
  "control": {
    "permissions": ["net.icmp"],
    "net_access": [
      { "interfaces": ["wan*", "pppoe-*"], "operations": ["icmp"], "remote_cidrs": ["0.0.0.0/0", "::/0"] }
    ]
  }
}
```

### 持久 TCP/UDP socket

长期控制连接使用宿主持有的 `net.socket`，句柄可以跨 handler 保留。TCP 需要 `net.tcp` 权限与接口级 `tcp` 操作；UDP 沿用 `net.udp` 权限与 `udp` 操作。每个插件最多持有 32 个句柄；插件停用、冷替换或进程退出时会自动关闭，事务式热升级可以继承句柄。

```rust
let peer = host.call("net.socket.open", json!([{
    "network": "tcp4",
    "interface": "wan0",
    "local_ip": "192.0.2.10",
    "remote_ip": "198.51.100.1",
    "remote_port": 179,
    "timeout_ms": 3000,
    "no_delay": true
}]))?;
host.call("net.socket.write", json!([{"handle": peer["handle"], "payload_hex": "ffffffff", "timeout_ms": 1000}]))?;
let chunk = host.call("net.socket.read", json!([{"handle": peer["handle"], "max_bytes": 65536, "timeout_ms": 1000}]))?;
host.call("net.socket.close", json!([{"handle": peer["handle"]}]))?;
```

可用方法为 `open`、`listen`、`accept`、`read`、`write`、`status`、`list`、`close`、`watch`、`unwatch` 和 `watchList`。UDP `listen` 返回 datagram 句柄，`read` 会返回 `remote_ip`/`remote_port`，回复时将其传给 `write`。

需要长期收包或提供 TCP/UDP 服务时，使用事件驱动 watcher，避免 worker 定时轮询：

```rust
host.call("net.socket.watch", json!([{"handle": peer["handle"], "handler": "onBGPSocket", "max_bytes": 65536}]))?;

// The watched socket's handler:
"onBGPSocket" => {
    let socket = &msg.ctx["socket"];
    if socket["type"] == "data" {
        self.consume_bgp_bytes(js::text(&socket["payload_hex"]));
    } else if socket["type"] == "accept" {
        host.call("net.socket.watch", json!([{"handle": socket["accepted"]["handle"], "handler": "onBGPSocket"}]))?;
    }
    Ok(Outcome::Done)
}
```

watcher 由主进程阻塞读取，并把 `data/accept/eof/error` 事件按单 socket 顺序交给指定 handler。handler 返回前不会继续读取同一 socket，因此 TCP 会自然向内核施加背压，不会把无限数据排进插件队列；同一插件的事件串行执行。UDP 无法向发送方施加背压，内核接收缓冲区满时仍可能丢包。来源不满足 `remote_cidrs/remote_ports` 时只丢弃该 datagram 或 accepted child，不会让未授权报文关闭监听口。

被 watch 的句柄不能再手工 `read/accept`，但可继续 `write/status/close`；先调用 `unwatch` 才能恢复拉取模式。事务式热升级会在 upgrade gate 排空在途事件后连同 watcher、handler 名称和 socket 句柄一起转移；候选失去 socket 或 endpoint 权限时拒绝切换。该能力对应 `control.socket_events.v1`。

socket 生命周期不受单次 handler 结束影响，但一次拨号、手工读写或 accept 最长 15 秒，单次事件 handler 仍限制为 20 秒。watch handler 应处理一批数据后立即返回，不要使用永久 `while` 循环。

## 随仓库维护的插件

这些插件也可以不安装，而是直接编进 veer 主程序：见[编译裁剪](EDITIONS.zh-CN.md)。两种方式用同一份源码和清单。

可选 `veer_kfuncs` 模块为 TC 插件提供 `dataplane.kfuncs.handoff.v1`，按探测结果另行发布 `dataplane.kfuncs.handoff_ingress.v1` 和 `dataplane.kfuncs.wan.v1`。插件必须根据宿主实际发布的 available_features 选择独立增强对象，缺少能力时保留基础路径；其 skb 所有权、GSO/GRO、编译/部署与生命周期契约见 [KERNEL.md](KERNEL.zh-CN.md)。这项能力默认不编译、不部署。

- `wan_core`（stable）：消费标准化 WAN session；direct 模式管理本地 L3 dummy，`segmented_veth` 管理 local/pipeline veth 边界，`direct_gro` 管理可选 helper 的单口 GRO 边界。
- `lan_core`（stable）：管理 LAN bridge，并生成 Egress NAT、DHCPv4 和 IPv6 assignment plan；下发的 DNS 可以是 WAN 的（`auto`）、手填的（`manual`）、本机的（`local`，由 dns_core 应答）或不下发（`disabled`）。
- `vtolocal`（stable）：创建静态本地 L3 dummy，并管理该接口上的地址与路由。
- `pppoe_client`（stable）：raw L2 PPPoE 控制面和双向 TC 隧道插件（Rust）。`src/tests.rs` 模拟 AC 覆盖控制面，插件目录内另有 Linux 黑盒脚本，覆盖 discovery、PAP/CHAP、IPv6CP、DHCPv6-PD、keepalive/redial、disconnect 和 tunnel map 写入。生产使用前仍应在目标运营商/AC 上跑真实断线重拨、IPv4/IPv6/PD、长流稳定性和目标拓扑吞吐验收。
- `packet_observer`（lab）：TC pipeline 观测示例，需要执行 `build.sh` 生成 eBPF object。
- `router_wizard`（lab）：组合 PPPoE/WAN/LAN 资源的路由配置向导示例。
- [ddns](plugins/ddns/DESIGN.zh-CN.md)（lab）：动态域名解析（DDNS），支持 Cloudflare、阿里云 DNS、腾讯云 DNSPod、华为云 DNS 与通用 Webhook；监听 `net.addr`/`net.link` 与 `wan_core` 状态变化自动更新 IPv4/IPv6，凭据加密存宿主 `secret`，支持只读模式干跑测试与状态/历史展示。
- [dns_core](plugins/dns_core/DESIGN.zh-CN.md)（lab）：给 LAN 用的缓存 DNS 转发器，提供本地名称（含 `*.` 后缀）、上游 race/order（普通 DNS、DNS over TLS 或 DNS over HTTPS）、可选的最近查询日志（只在内存里）、域名拦截（列表可以订阅，也可以经 VPN 出口或代理下载，或者上传文件：hosts / AdBlock / dnsmasq，以及 sing-box、Mihomo / Clash、Surge、Quantumult X 和 V2Ray 的规则集）、按域名分流到别的上游组（可绑定出口接口）、只对某些终端生效的规则集、域名跟随提问终端的 VPN 出口，以及解析测试；服务跑在插件自己的 worker 进程里（`veer_plugin::service`），只在所列 LAN 接口的地址上监听。0.2.1 起注册服务 `dns.resolver`（资源 `status`，其中有 `interfaces` 和 `port`），lan_core 的 `local` 模式靠它判断某个 LAN 由它应答。
- [qos](plugins/qos/DESIGN.zh-CN.md)（lab）：智能流控（SQM），用 cake 在每条 WAN 线路的物理口上整形上行、在每个 LAN 网桥上整形下行（`ingress` 模式，`dual-dsthost`）；线路类型预设开销补偿，多个 LAN 按比例分下行。只用 `net.qdisc`，挂着的整形器以 `net.qdisc.list` 的 `owned` 为准，不另记；设置写入、WAN Core / LAN Core 状态记录变化或所涉接口的链路事件（合并 250 ms）时 reconcile；一切如愿时没有定时器，只有整形器被宿主拒绝（别人的 qdisc、内核没有 `sch_cake`、内核报错）时每 30 秒重试一次。动作 `stats`（只读）返回各整形器的计数和 cake 每个 tin 的延迟。
- [upnp](plugins/upnp/DESIGN.zh-CN.md)（lab）：UPnP IGD 端口映射服务，在独立服务线程（`veer_plugin::service`）内实现 SSDP（`239.255.255.250:1900`）与 IGD SOAP，通过 `forward_rule_plans` 对接 Veer 核心端口转发，支持租约自动到期清理、安全模式与网段/端口白名单、只读保护及活跃映射手动撤销。
- [firewall](plugins/firewall/DESIGN.zh-CN.md)（stable）：XDP 无状态来源过滤，按 TCP/UDP 目标端口（可选目标地址）配置来源 CIDR 的放行/丢弃，在 Veer 核心之前执行，不影响 TC 连接缓存；解析 VLAN、PPPoE 会话和 L3 接口，IPv4/IPv6 都支持。规则写入不活动的一代后整体切换，应用后需页面确认，超时自动回滚到上一次确认的规则；策略可能挡住管理端口或出站连接的回包时，应用前要先确认提示。策略可以按来源前缀限制 TCP 新连接（SYN）并临时封禁超限来源，封禁可查看和手动解除；丢包按每 CPU 限速抽样进内存日志。需要执行 `build.sh` 生成 eBPF object。
- [vpn_core](plugins/vpn_core/README.zh-CN.md)（lab）：把内核 WireGuard、Mihomo、sing-box 或外部 TUN 接入 WAN Core 与双向 TC 适配器；提供出口表单、WG 配置导入和核心版本管理，LAN/指定下游通过现有出向 NAT 选择出口，不默认安装。

VPN 的“拆除”保留配置，“删除”清理自有出口、配置和未被其他出口引用的凭据；已安装的核心版本保留。sing-box 可在出站接口旁指定该接口上的出站源 IP，使用核心原生绑定。WAN Core 的 `teardown` 动作支持可选 `forget:true`：仅在网络清理完整成功后移除对应 profiles / sessions / status 记录，失败时保留记录供重试。

WAN 自愈仍会检查实际接口、地址、路由、策略规则、邻居和 offload 状态；状态一致时跳过重复写入及不变的恢复租约更新，发现漂移时再补回。已有的匹配策略规则不会先删除再添加。WAN Core 1.7.0 起不再定时巡检，而是按事件修复：宿主投递 `veer*` 接口的链路、地址、路由、邻居、策略规则和 offload 事件，以及本插件记录的变化。除动态邻居的状态变化外，任何网络事件（含 `resync`）约 250 ms 后都完整应用全部会话：接口被停用再启用时内核会清掉其 IPv4 路由而不发路由事件，所以链路事件也要重放路由。profile 变化只做轻检查，读取各会话的边界接口，核对存在与身份、MTU、启用与 ARP 状态、GSO 上限、地址和记录版本，不一致的会话完整应用。修复定时器只在第一个事件时设定，后续事件不会把它往后推。未达到目标状态的会话按各自的退避（2 秒到 60 秒）重试，另有每 5 分钟一次的完整核对兜底。拆除未完成时，status 仍记录驱动身份，驱动可以直接重试拆除。自身写入引起的事件最多再触发一次不写任何东西的核对。在 8 个外部 TUN 出口、无流量的测试中，1.6.3 把 veer 空闲 CPU 从单核的约 6.0% 降到约 2.0%（含当时读取 offload 的 ethtool 子进程）；宿主随后改用 ioctl 读写 offload，1.7.0 空闲时不再有巡检开销。

LAN Core 1.5.3 起只在 bridge 及其成员口的链路、地址、offload 事件（含 `resync`）后完整应用，路由和邻居事件不再触发：这两样都不归它管，而 LAN 上终端的邻居表项一直在变（真实家庭网络里每秒都有）。它对 `veer*` 接口也有读权限，旧版因此还会跟着 WAN Core 自身写入引起的路由事件一起重放。

LAN Core 1.5.5 起“LAN 流量”卡片的合计是各成员口计数之和（`traffic_stats` 结果的 `total`，`scope` 为 `member_ports`，`ports` 列出计入的成员口），不再是 bridge 设备自己的计数。bridge 只统计经过本机协议栈的包，而内核数据面在成员口上取走上行的包、把下行的包直接发到成员口（见 [README](README.zh-CN.md) Dataplane 一节的“网桥后面的下一跳”），这些都不在 bridge 的计数里。成员口收到的记为上行，发出的记为下行，方向与原先一致；LAN 内设备之间经 bridge 交换的帧在两个方向各计一次。一个成员口都读不到时用 bridge 的计数顶上（`scope` 为 `bridge`）；结果里的 `bridge` 和 `ports` 照旧返回。

LAN Core 1.6.0 起 profile 的 `dns_mode` 可以是 `local`：DHCPv4 下发这个 LAN 的网关地址，RA 下发 dns_core 在网桥上监听的、落在分配的 /64 里的地址，由 [dns_core](plugins/dns_core/DESIGN.zh-CN.md) 应答。dns_core 没启用、监听接口里没有这个网桥或端口不是 53 时，和 `auto` 一样下发 WAN 的 DNS；它管这个网桥但还没绑上时先照样下发本机地址，30 秒后仍没绑上才退回。`dns_local_backup`（默认 `false`）在本机地址之外再下发 WAN 的 DNS。状态里的 `dns.local` 写着 `state`（`active` / `pending` / `fallback`）、`code`、`reason` 和下发的地址；只读动作 `dns_local_status`（payload `bridge` 或 `bridges`）回答 dns_core 管不管、绑没绑上某个网桥。为此 manifest 增加了对 `dns_core` `status` 的读权限（`resource_access`），dns_core 不必安装。其余三种模式的结果与 1.5.5 相同。已经拿到租约的终端到续租时才换 DNS。

PPPoE 的 TC Hook 都设置了 `binding_required`：拨号成功后插件写入 `hook_bindings`（物理口和本地边界），记录出现之前 Hook 不挂载，不会以全局 Hook 跑在每个接口上（那会关掉所有接口的连接缓存，并让核心固定走 TC）。关闭 `sync_hook_bindings` 的 profile 需要自行维护这些记录。

PPPoE Client 1.11.0 起会话期间不再轮询：AC 发来 PADT 或 LCP Terminate-Request 时，隧道除了计数还写入 `pppoe_session_end` ring，插件经 ring 订阅立即收到并重拨；物理口和本地边界的链路事件（含 `resync`）约 250 ms 后触发隧道自愈；另有每 5 分钟一次的核对兜底丢失的事件，自愈失败时从 2 秒起加倍重试到 5 分钟。为此新增 `event` 权限（升级需重新批准），内核要求 5.10 以上（ring buffer）。旧版每 2 秒的巡检和 profile 里未公开的 `tunnel_repair_interval_ms` 不再使用。

PPPoE Client 1.11.1 起，会话正常时 keepalive 记录（`sessions/keepalive`）不再每次 echo 都写：内容不变（仍是成功、同一会话和对端、同一种存活判据）时最多每 60 秒刷新一次；失败、恢复、确认和判据切换仍立即写入。旧版每 10 秒一次数据库提交（含 fsync）和发给 WAN/LAN Core 的 `resource.changed` 事件，会话期间一直持续。页面上“检测时间”因此最多落后约 60 秒。

PPPoE Client 1.11.2 起，profile 里的密码只在与已保存的不同时才写入密钥存储（`pppoe-password-<profile>`）。旧版每次加载 profile（每次 LCP echo、DHCPv6 续租和重拨）都会重写一遍，每次都是一次加密和带 fsync 的数据库提交。

PPPoE Client 1.13.11 起，拨号失败不再中断自动重拨：正在等待重拨的会话按它原来的设置和密码继续等待。带 `redial_on_failure: true` 的 `dial` 失败时，开了 `auto_redial` 的配置自己转入等待重拨，动作按成功返回。会话已经连通时，`dial` 不做任何改动；带 `replace: true` 时先结束这个会话，再用新设置拨号；拨号失败时，开了 `auto_redial` 的原会话按它自己的设置重新拨号。`disconnect` 只放开所指配置占用的东西，不动别的配置的会话，配置所用网卡已经不在时也能执行；带 `redial_only: true` 时只停止重拨，已经连通的会话不断开。运营商可能没有收到断开通知的会话（例如当时网卡已经不在），会在下次登录前补发 PADT 结束。运营商拒绝登录时会照实说明，并附上运营商给出的说明文字（如果有）。

PPPoE tunnel 自愈按接口名重新解析 ifindex，并核对 veth 配对、接口启用状态和已保存的 WAN MAC。同名 handoff 接口重建可更新 map，同时保留当前 PPP 会话的 MAC 身份和接口准备参数；接口缺失或身份不匹配时停用 map、记录 `last_repair_error`，保留配置以便重试。WAN MAC 变化需要重新拨号；旧 tunnel 记录若没有接口名，或接口变化但缺少恢复参数，也需要重新拨号。IPv4/IPv6 MSS clamp 都对双向 SYN/SYN-ACK 生效；IPv6 支持至多 6 层 Hop-by-Hop、Routing、Destination Options 扩展头，不改写分片、AH 或 ESP 报文。

`release.sh` 和 `scripts/package-plugins.sh` 默认只把 stable 插件放入 `veer-plugins.tar.gz`。

随仓库维护的插件的控制面测试是 Rust 单元测试（`src/tests.rs`，`veer_plugin::testing::Harness`），由 `cargo test --workspace` 与发布门禁的 portable 层执行；插件 UI 的 Node 测试放在插件目录内，命名为 `test-*.test.js`，由 `npm run test:plugins` 执行；宿主的 `internal/app/web_test` 只测试 WebUI 与 bridge 本身。bundled 打包会跳过 `test-` 开头的文件和 Rust 源码；`veer plugin pack` 同样不打包 Rust 源码与 `target/`，但不过滤 `test-` 文件。

`bootstrap.sh` 只在需要时构建 bundled 插件：设置了 `VEER_INSTALL_PLUGINS=1`，或源码模式下本机已安装插件。`VEER_INSTALL_PLUGINS=1` 安装插件包里的全部 stable 插件；该开关不启用插件运行时，插件控制面和数据面仍分别由 `plugins_enabled`、`plugins_dataplane_enabled` 控制。直接运行 `release.sh` 时仍默认生成插件包，可用 `VEER_BUILD_PLUGIN_BUNDLE=0` 只构建核心发布物。

插件与宿主一起发布，不保留旧版本：每次部署，`deploy.sh` 都把已安装、且插件包里有的插件（按目录名）替换为插件包中的版本，不论旧版能否运行；只有已安装版本比插件包新时保留。没装过的插件不会新装，插件包里没有的 lab 与第三方插件不动。替换前，`deploy.sh` 先用新二进制运行 `veer plugin preflight`（只读，检查 `plugins_dir` 下的每个插件目录，不区分是否已在数据库中停用）：
- 插件包里没有、新版本又无法运行的插件：旧版 JavaScript 插件（`control.main`），或没有本机平台库（`control.library` 缺少本机三元组）的插件，会让部署在替换任何文件前停止；
- 新二进制不带插件 worker（自行构建时没有带上）：部署停止。`bootstrap.sh` 的源码模式缺少 Rust 工具链时先询问是否临时安装（没有终端时直接安装，见 `VEER_INSTALL_RUST`），不安装时，构建前就会停止；
- 插件包替换后再检查一次，仍无法运行时恢复原有插件与配置并停止；
- 目录加载错误只警告，不阻止部署。

`VEER_ALLOW_INCOMPATIBLE_PLUGINS=1` 把阻止改为警告，这些插件升级后会停止工作。

## 插件包发布

正式发布同时提供独立的 `veer-plugin-sdk.tar.gz`。归档保留 `sdk/plugin/`、`plugins/include/veer_plugin_helpers.h`、本指南（英文和中文）和它自己的许可证（MIT，与 Veer 本体不同；只有可选内核模块的头文件 `plugins/include/veer_kfuncs.h` 是 GPL-2.0-only），并带逐文件 SHA256 的 `sdk-manifest.json`；第三方插件不需要克隆 Veer 主仓库即可获得 TypeScript 契约、测试宿主、ABI fixture、eBPF helper 和 CI 模板。SDK 自带的 GitHub Actions 模板通过 `VEER_REPOSITORY` 和 `VEER_REF` 检出 Veer 源码，再构建匹配的 Veer 二进制和 SDK；生产插件应把 `VEER_REF` 固定到已发布 tag 或明确 commit，避免跟随浮动分支产生未经审核的契约变化。`scripts/package-plugin-sdk.sh` 使用固定成员顺序、时间戳和权限生成确定性归档，发布门禁会生成两次比较字节，并覆盖从归档初始化、验收到打包 `pipeline`、`control` 和 `ui` 三类插件；`pipeline` 还会执行 eBPF object 构建。

SDK 和 `veer plugin init` 生成的文件采用 MIT：只要求保留其声明，插件用什么许可证由你决定。Veer 本体（包括加载插件的 worker）是 AGPL-3.0-only 或商业许可。eBPF 程序在 `SEC("license")` 里写明自己的许可证；只有写的是内核认可的 GPL 兼容许可证（例如 `GPL` 或 `Dual MIT/GPL`），内核才允许它使用 GPL 专用的 helper 和 `veer_kfuncs` 的函数。

Veer 可执行文件内置与服务端安装器共用格式和安全边界的打包工具：

```text
veer plugin pack --source ./plugins/my_plugin --output ./dist/my_plugin-1.0.0.tar.gz
veer plugin keygen --private-key ./publisher.key --public-key ./publisher.pub
veer plugin sign --archive ./dist/my_plugin-1.0.0.tar.gz --private-key ./publisher.key
veer plugin verify --package ./dist/my_plugin-1.0.0.veerpkg --public-key ./publisher.pub
veer plugin backup --database ./forward.db --plugins-dir ./plugins --output ./plugin-state.tar.gz
veer plugin restore --archive ./plugin-state.tar.gz --database ./forward.db --plugins-dir ./plugins
```

`pack` 会执行 manifest、库摘要、注册、路径、文件类型、条目数和大小校验，并生成确定性 `tar.gz`。`sign` 使用 Ed25519 对带 Veer v2 domain 的 archive SHA256 签名，默认输出同名 `.veerpkg`；该单文件容器只包含不可变的 `package.tar.gz` 和 `signature.json`，可直接发布或上传，不再生成独立 `.sig`。安装端会限制容器成员、数量、压缩方式和大小，再校验 payload 摘要、签名及发布者密钥指纹；外置签名和旧 sidecar 请求头不再接受。`verify` 要求显式提供预期公钥，用于确认包内公钥就是操作者信任的那一把；签名有效本身不等于已建立长期信任。未签名的本地 `.tar.gz` 仍可预检，但受 `plugins_require_signed_packages` 策略约束。

插件只在主机上安装。经 TCP 时，宿主拒绝插件包上传、应用、批量应用、回滚、卸载、仓库、发布者信任管理及代码 reload，与配置无关，WebUI 也没有这些入口；已安装插件的页面、资源、动作、启停、日志、包历史和审计继续可用。主机上的 root 用 `veer plugin install 文件` 或 `veer plugin install --repository 仓库 插件` 安装，用 `veer plugin update` 升级，用 `veer plugin rollback` 和 `uninstall` 回滚和卸载；签名和权限审核照旧。由于只有主机上的 root 能安装插件代码，插件可以声明 `exec` 权限。旧版本的 `plugins_remote_install_enabled` 已退役。

`plugins_require_signed_packages=true` 是默认包准入策略。此时 `approve_unsigned` 不能覆盖签名要求，但签名有效的首次发布者不需要预先进入 trust store：`veer plugin install` 会显示密钥、权限和风险，管理员确认后即可只安装当前候选。需要调试本地未签名包时必须显式关闭该策略；未签名确认和权限扩张摘要仍分别生效。

本地受信任插件可在 `control.permissions` 中声明 `"exec"`，并在运行阶段调用：

```rust
let result = host.call("process.exec", json!([{
    "command": "/usr/bin/wg",
    "args": ["show", "wg0", "dump"],
    "timeout_ms": 5000
}]))?;
if result["exit_code"] != 0 || result["timed_out"] == true || result["cancelled"] == true || result["truncated"] == true {
    bail!("{}", js::first(&[&result["stderr"], &json!("command did not complete successfully")]));
}
```

`command` 必须是可执行文件的绝对路径，`args` 最多 128 项，直接传给进程，不隐式启动 shell。可选 `stdin` 适合传递密钥等输入；请求最多 64 KiB。超时默认 5 秒、最大 15 秒，受当前 handler 剩余期限约束。返回 `stdout`、`stderr`、`exit_code`、`timed_out`、`cancelled`、`truncated`；非零退出码由插件处理，无法启动或参数无效时抛异常。stdout/stderr 合计最多 64 KiB，超限终止命令。工作目录为文件系统根目录，不继承 Veer 的环境变量或标准输入。停止插件实例会取消在途命令；Linux 使用独立进程组并在结束时清理同组子进程，不支持用该接口托管后台守护进程。

命令需要读插件文件区里的文件时（例如用核心自己的 `check` 检查引用了本地规则集的配置），请求加 `work_dir: true`（feature `control.exec.work_dir.v1`，SDK 契约 37）：宿主为这一次调用新建私有目录（0700，Linux 上位于托管进程的私有根目录下，Veer 中途被强杀时下次启动清理），把 `files: [{name, file}]` 复制进去（规则与 `process.start` 的 `files` 相同：`file` 为 `<area>/<name>`，`name` 一到两段，最多 32 个，0600，复制时校验 SHA-256），命令的当前目录改为它，argv 中的 `{work_dir}` 替换为它的路径，例如 sing-box `["check", "-c", "stdin", "-D", "{work_dir}"]`、Mihomo `["-t", "-d", "{work_dir}", "-f", "/dev/stdin"]`。命令结束（包括超时、取消和输出超限）后宿主删除整个目录，命令在里面新建的文件和符号链接一并删除，链接不跟随。复制在命令计时之前完成，但计入 handler 期限；复制失败时不运行命令并抛异常。没有 `work_dir` 时 argv 不能含 `{work_dir}`，也不能带 `files`；不带这两项的请求与之前完全相同。审计记录多一个 `files`（文件个数），不记录文件名。

常驻外部程序使用 Linux 上插件主实例的 `process.start({id, command, args, stdin, config, restart, max_restarts, stop_timeout_ms})`，对应 feature 为 `control.process.v1`，同样要求 `exec` 权限。config 最多 1 MiB，写入私有目录的 0600 文件，argv 中的 `{config}` 替换为文件路径；按文件扩展名判断格式的程序（如 Xray）改用 `{config.json}`，文件名为 `config.json`（feature `control.process.config_json.v1`，SDK 契约 23；同一请求只能用其中一种）；目录随最终退出清理；Veer 被强杀时遗留的私有目录按进程所有者区分，后续启动自动清理已退出所有者的目录，保留活跃目录和符号链接。持久配置另存加密 Secret（每条上限 2 MiB，计入数据库配额）。

需要跨重启保留文件的程序（Mihomo 的 rule-providers、sing-box 的 rule_set 与 cache_file）在请求里加 `work_dir: true`（feature `control.process.work_dir.v1`，SDK 契约 30）：程序的当前目录改为持久工作目录 `<plugins_dir>.veer-state/processes/<plugin>/<id>/`，argv 中的 `{work_dir}` 替换为它的路径，例如 `["-d", "{work_dir}", "-f", "{config}"]`（Mihomo）或 `["run", "-c", "{config.json}", "-D", "{work_dir}"]`（sing-box）。目录权限 0700，按插件和进程 ID 隔离；进程重启、插件停用和升级、Veer 热重启和机器重启都保留它，只有清除数据的卸载才删除；备份不包含它，应只放可重建的缓存。配置文件仍写在私有临时目录，不进工作目录。每次启动和重启前宿主检查该插件所有工作目录合计不超过 1 GiB，超过时启动失败，重启失败的原因写进该进程的 stderr（`process.logs` 可读）；运行期间不限制写入。`process.clearWorkDir(id)` 删除这个目录并返回 `{id, bytes}`（删除前的字节数），进程运行、退避重启或等待认领时拒绝。没有 `work_dir` 时 argv 不能含 `{work_dir}`；不带该字段的请求与之前完全相同，热重启时照常认领。

`work_dir` 的进程还可以带 `files: [{name, file}]`：`file` 为 `<area>/<name>`，指向插件文件区里的文件；`name` 是它在工作目录里的路径（一到两段，每段 `[A-Za-z0-9._-]`、最长 64 个字符）。每次 `start` 前宿主把这些文件复制进工作目录（0600，内容相同的已有文件不重写，其余原子替换），最多 32 个，名字不区分大小写不能重复。工作目录在重启时保留，复制只发生在 `start`。文件区里的文件之后变化时，用完全相同的规格再调用一次 `start`：宿主把内容有变的文件原子替换进正在运行的进程的工作目录（先写临时文件再改名，进程已经打开的旧文件不受影响，也读不到写了一半的内容），进程不停止、不重启，返回它当前的状态；之后由程序自己监视文件或插件通过它的控制接口让它重新读取。返回的 `started_at` 和之前相同才说明还是原来那个进程：进程恰好已经退出时，这次 `start` 会启动一个新的。规格有任何不同（包括 `files` 列表）时，替换文件后报错，要先 `stop`。没有 `work_dir` 时不能带 `files`。

进程 ID 按插件隔离；同代际同配置的 start 幂等，改变配置或代际需先 stop。`process.status(id)`、`list()` 返回状态、PID、启动次数、时间和退出码，不含配置和参数。`process.logs(id)` 显式读取 stdout/stderr 各自最多 64 KiB 的尾部，可能包含凭据，不能直接加入公开状态。结果另带游标 `next`，界面轮询时把它传回 `process.logs(id, {since: next})`，只拿到这之后的新输出（feature `control.process.logs_cursor.v1`，SDK 契约 31）：`truncated` 表示游标之后有输出已被挤出 64 KiB 尾部、中间有缺口；`reset` 为 `true` 表示游标不属于这个进程（进程停止后重新启动，或 Veer 热重启后由新 daemon 接管），返回的是完整尾部，界面应清空后重新显示，而不是追加。游标格式不透明，无法解析时抛异常。流里尚未写完的 UTF-8 字符留到下一次随后续字节一起返回；同一进程的自动重启和 `process.restart` 不换游标，新一轮输出接在后面。restart 默认为 never；on-failure 按 1、2、4、8、16 秒退避，最多连续重启 max_restarts 次（0–10）。一次运行持续 10 分钟以上后，之前的重启不再计入预算，退避也从 1 秒重新开始，所以偶尔崩溃的程序每次都会被拉起，而启动即崩溃的程序仍会耗尽预算；耗尽后进程保持退出，相同 start 不重置预算。`process.restart(id)` 用于健康检查发现的故障，先优雅停止再退避重启，与失败退出共用同一重启预算。热重启交接进程时，已用的预算随进程一起交给新 daemon。每插件最多 8 项，全局最多 32 项。

`process.stop(id)` 先 TERM，默认 1 秒后 KILL（可设 1–3000 ms），并清理同组子进程；这些后代退出（或超过 2 秒）后才返回，有 cgroup 时也等 cgroup 清空。插件实例停止、插件停用及运行时关闭都会停止所属进程。每个进程由一个 keeper 托管：keeper 是内嵌的插件 worker 程序以 `veer-process-keeper` 名义运行（进程名 `veer-keeper`，约 1 MB 内存），设置父进程死亡信号启动程序、转发输出并上报退出码；Veer 异常退出时 keeper 立即强杀程序，效果与原来的父进程死亡信号相同。旧版的 `veer --plugin-process-keeper` 仍可用，它直接转为这个 keeper，供升级时尚未交接的旧 Veer 使用。完整保护要求 cgroup 限额成功，并通过独立 cgroup 清理后代；keeper 与程序位于同一 cgroup，计入同一限额。CPU/内存/PID 复用插件配置；这些资源限制约束的是被托管的进程，不是插件库本身。

热重启时运行中的进程交给新 Veer，不重启：旧进程为每个 keeper 启用一次性抽象 socket 和随机令牌，写入运行状态目录下的私有交接文件，把进程移到不带控制器的 `veer-handoff/` cgroup 叶子，并关闭委托 cgroup 根上的控制器，使 systemd 能把新主进程放进根 cgroup；做不到时改为停止这些进程。没有托管进程、只有用户态 worker 留下时也会关闭控制器，做不到则停止 worker。新 Veer 只接受同用户、持有令牌的连接，接管后恢复资源限额，保留 PID、启动时间、启动次数和日志尾部。新 Veer 中的插件用完全相同的规格调用 `start` 即认领该进程，不会重启；规格不同则停止旧进程后重新启动；2 分钟内未被认领的进程会被停止。keeper 等待接管最多 90 秒，超时自行停止程序。`process.restart` 在认领前不可用。服务私有 `/tmp` 在旧实例退出后会被删除，运行中的程序不再能在原私有目录创建文件，认领时新建的私有目录供之后的重启使用。

需要管理外部可执行文件时，Linux 上插件的主实例可使用 feature `control.process_binaries.v1`：`process.binaryInstall(request)` 后台下载，`binaryStatus(id)` 查询版本与进度，`binarySelect({id, version})` 切换默认版本，`binaryRemove({id, version})` 删除未使用版本。均要求 `exec` 权限。该下载属于受信任宿主执行能力，使用宿主网络，不经过插件的 `net_access`。

安装请求提供 `id`、`executable`、`format`（`raw/gzip/tar.gz`；宿主声明 feature `control.process_binaries.zip.v1` 时还可用 `zip`），直接来源需提供 `version/url/sha256`；GitHub 发布来源提供 `release_url`（官方 API 的 latest 或 tags 路径）与 `asset`，摘要读取资产的 SHA256，缺失时需显式提供。`asset` 和 `archive_path` 支持 `{tag}` 与去掉 v 前缀的 `{version}`。tar.gz 与 zip 必须指定 `archive_path`，只读取该常规文件；不解压链接或其他目录。zip 只接受 stored / deflate 成员，不支持 zip64 和加密，按中央目录的大小与 CRC-32 校验。可用 `check_args` 执行最多 10 秒的版本检查，失败不切换默认版本。只接受 HTTPS，验证压缩包摘要、ELF 架构与文件大小，不运行 shell。

导入本地文件时（feature `control.files.v1`），请求用 `file: "<area>/<name>"` 代替下载来源，不能同时带 `url`、`release_url`、`asset` 或 `interface`。宿主在调用时打开文件区里的这个文件，必须给出 `version`；`sha256` 可选，给出时与文件比对。之后按 `format` 解包并做同样的 ELF 架构、大小和 `check_args` 检查；调用返回后插件可以立即删除该文件。导入时 `archive_path` 不含 `/` 则匹配包内任意目录下同名的成员，方便处理带版本号目录的官方包。

宿主声明 `control.process_binaries.interface.v1`（仅 Linux）时，下载请求可带 `interface`（可选 `source_ip`）：GitHub API 请求和下载都绑定到这个接口发出，例如经已应用的 VPN 出口下载。带 `interface` 的请求要求该接口在插件 `net_access` 的 `http` 范围内；不带时仍走宿主网络，不经过 `net_access`。

宿主声明 `control.process_binaries.proxy.v1`（SDK contract 42）时，下载请求还可带 `proxy`、`proxy_username` 和 `proxy_password`，含义与 `net.http.request` 相同；TLS 和摘要照常按来源校验。用代理时必须给出通往它的 `interface`，因为代理在哪里由插件决定：它的地址要在该接口的 `net_access` `http` 范围内，范围限制了 `remote_cidrs` 时，按域名写的代理会被拒绝。旧宿主会拒绝带这些字段的请求。

版本保存在 `<plugins_dir>.veer-state/cores/<plugin>/<id>/<os>-<arch>/<version>/`，重装代码包后保留。下载和可执行文件分别上限 256 MiB，每插件合计上限 1 GiB，最多 8 个二进制 ID，每 ID 最多 4 个版本。每插件最多一个下载，宿主最多四个，10 分钟超时；插件停用或运行时退出取消下载。`binaryStatus` 返回 `path/version/previous/versions/install`，安装阶段为 `resolving/downloading/verifying/ready/failed`。成功安装原子切换默认版本；正在运行的进程保持原文件，调用者决定何时重新应用。选择时重新校验可执行文件摘要；默认版本和被受管理进程引用的版本拒绝删除。回滚可将 `previous` 传给 `binarySelect`。下载残留按进程所有者清理，备份排除下载临时目录。

exec 由主进程执行，具有 Veer 服务的系统权限，不受 `net_access` 和单插件 cgroup 限制。仅应给本机管理员审核的插件授予该权限，保护插件目录和被执行文件；插件必须校验远程资源/动作传入的参数，不能将其直接交给 shell。注册、迁移、升级快照/恢复阶段不允许 exec。

信任键可以限制 `plugin_ids`（精确 ID 或尾部 `*` 前缀）、`permissions`、`execution_tiers`（`control/dataplane`）和 `stabilities`；`permissions_restricted=true` 允许把空权限列表明确锁定为零权限。有效签名位于范围内时显示为已信任；超出范围时仍可人工批准当前候选，但不会隐式扩大原范围。安装审核中的“记住发布者”会按当前候选自动生成最小范围，同一批次由同一密钥签署的包会合并各自最小范围。密钥轮换默认继承范围，显式新范围只能收窄；需要扩大长期授权时应单独审核，而不是借轮换隐式升级。

私钥由 `keygen` 以 PKCS#8 PEM 和 `0600` 权限创建。生产发布应离线保存私钥，并通过独立渠道公布公钥指纹供用户核对。用户可以在首次安装审核中选择只批准当前包，或记住该发布者对此插件的后续更新；两种路径都会重新执行完整候选校验、依赖检查和权限差异审批。

需要维护可更新插件源时使用内置 TUF 仓库工具：

```text
veer plugin repository init --directory ./private-repository
veer plugin repository add --directory ./private-repository --archive ./dist/my_plugin-1.0.0.tar.gz --channel stable
veer plugin repository publish --directory ./private-repository
veer plugin repository revoke --directory ./private-repository --plugin my_plugin --version 1.0.0 --channel stable --reason "security advisory"
veer plugin repository rotate-key --directory ./private-repository --role root
veer plugin repository status --directory ./private-repository
```

私有仓库的 target 已由 TUF 元数据签名，因此 `repository add` 继续接收 `pack` 生成的原始 `.tar.gz`；`.veerpkg` 用于不经过 TUF 仓库的单文件签名分发。

客户端为每个已安装插件提供独立仓库策略：仓库 ID、`stable/preview` channel、可选精确 SemVer pin 和 hold。pin 会同时约束直接安装和依赖求解；hold 会保留当前已安装版本，即使它只是其他插件的依赖也不能被替换。策略不会自动执行升级，`veer plugin update ID` 只生成经过完整依赖求解和权限复核的候选 stage，确认后才应用。`plugins_enabled=true` 时，宿主按 `plugins_repository_refresh_minutes`（默认 360 分钟）在独立后台循环刷新 TUF 元数据和撤销状态；插件关闭时不刷新，刷新永远不会下载或运行 target。

workspace 是 `0700` 私有发布目录，包含 Ed25519 私钥、不可变包缓存、版本状态和恢复 journal；只有其中的 `public/` 是静态 TUF 输出。不同用户运行的 nginx 无法穿透该私有父目录，生产部署应在持有 workspace 的发布进程完成 `publish` 后，把完整 `public/` 原子同步到独立 Web 根目录，不能放宽私钥目录权限或逐文件覆盖在线仓库。`add/revoke/publish/rotate-key/status` 使用跨进程独占锁；publish 和 key rotation 在进程中断后会按持久 journal 幂等恢复。

同一插件、版本和 channel 的 archive digest 不可替换，撤销也不可取消。root 轮换由旧、新 root 双签；targets/snapshot/timestamp 轮换通过新 root 授权。客户端必须以 `public/metadata/root.json` 的原始 JSON 作为初始 trust root，并分别配置以 `/metadata/`、`/targets/` 结尾的 HTTPS URL。仓库撤销只阻止后续 stage/apply 并显示来源告警，不会自动卸载正在承担网络功能的插件。

插件包安装、应用、回滚、卸载，仓库、信任密钥变更和代码热加载只能由主机上的 root 经本机 API socket 完成（`veer plugin install|update|rollback|uninstall|repos|reload`，其余用 `veer api`）；经 TCP 时这些路由带 API Key 也返回 `403`。Secret keyring 轮换和插件启停和其他写操作一样只需要 API Key（`Authorization: Bearer <api_key>`）或已登录的网页会话，没有第二个令牌。

trust store 不物理删除发布者记录。撤销后状态变为 `revoked`，该密钥签署的新包会在审核中显示高风险且不能从安装流程重新建立长期信任，但管理员仍可明确批准当前候选；添加新公钥时可设置 `replaces`，持久 rotation journal 会先确保新键存在，再把旧键写成 `revoked/replaced_by`，断电后启动恢复会幂等完成。

`backup` 使用 SQLite `VACUUM INTO` 创建一致性快照，并把数据库、Secret keyring、插件目录和 `plugins.veer-state` 写入带逐文件 SHA256 的有界归档。`restore` 只验证并暂存恢复请求，不在线替换运行中的数据库；服务下次启动会在打开 SQLite 前按 journal 切换四类状态，失败时恢复旧状态。用 `veer plugin restore --status|--retry|--cancel` 管理待处理请求。

包管理默认最多安装 128 个插件、保留 32 个 stage，插件目录与包状态合计上限 2048 MiB；可用 `plugins_max_installed`、`plugins_max_staged`、`plugins_storage_limit_mb` 调整。达到存储上限时先删除最旧的可淘汰历史，每个插件最新历史和 probation/批量恢复引用的历史不会被删除。

成功应用的候选会进入 10 分钟版本观察期。插件运行时关闭或插件本身禁用时观察期保持 pending，实际启用后才开始计时；同一候选的插件实例重启达到 3 次，或控制 handler 连续触发超时、OOM、协议破坏等内部致命熔断时，Veer 自动回滚到本次替换留下的历史版本。首次单包安装没有历史版本时只自动禁用插件，不删除插件目录和资源。正常关机会写入 clean marker，只有连续 3 次未写 marker 的服务启动才触发启动安全恢复；PPPoE 认证失败、线路超时、接口消失等外部错误不参与该判断。状态可在插件管理概览或 `GET /api/plugin-packages/probations` 查看。

批量应用会创建持久原子观察组。任一成员触发内部致命故障时，更新成员从受校验 history 恢复，新安装成员从 catalog 移除，所有目录、resource schema migration 和 runtime 只提交一次；中途失败会恢复完整候选组并按 1、2、4、8 分钟退避。组通过或恢复前不能单独替换、回滚或卸载成员，以保证恢复依据不会被覆盖。组成员和恢复状态可通过 `GET /api/plugin-packages/probation-groups` 查看。

需要同时升级依赖者与被依赖者时，用 `veer plugin install --repository 仓库 插件` 从仓库安装（依赖一并带上，最多 16 个包），或分别用 `POST /api/plugin-packages/stage?defer_relationships=true` 预检后提交 `/api/plugin-packages/apply-batch`。延迟关系校验不会跳过签名、权限、代码 surface 或宿主能力校验；最终版本图在目录切换前统一解析。批量 journal、候选和备份位于 `plugins.veer-state/batches`，整批只触发一次 runtime reconcile，失败或重启不会保留部分新版本。

## 验收边界

`scripts/verify-plugin-release.sh` 是插件 v1 的权威发布门禁，分层执行，不能用普通 `cargo test` 的环境性 skip 代替特权验收：

- `portable`：在 Linux CI 重建 core/插件 eBPF，并执行全部 Rust 测试、clippy、`cargo audit`、WebUI 单元测试与 Chromium desktop/mobile 回归、SDK、TypeScript contract 和 manifest/package round-trip；非 Linux 本地运行只校验已有插件 object，不能替代 Linux CI。GitHub Actions 对 `main`、`dev` 和 PR 强制执行这一层，分 `portable-rust`、`portable-checks`、`portable-web` 三部分并行。
- `privileged`：在 root Linux 上执行真实 netns、TUN/TAP、netlink ownership/crash recovery、原生插件 worker 的崩溃/超时/降级、cgroup、WAN/LAN/vtolocal、IPv6 plan、Egress NAT、完整双向 TC chain、XDP dispatcher、XDP-to-TC、Netfilter IPv4/IPv6 accept/drop、nftables 共存、Hook 排序、热更新回退和 namespace 重建恢复，以及 PPPoE IPv4/IPv6、手动重拨、自动重拨和 timer fence 黑盒；指定测试出现任何 skip 即失败。
- `root-tests [第几份/总份数]`：核心 crate 里其余所有名字以 `root_` 开头、带 `#[ignore]` 的测试，按名字查找，不用清单，新写的测试不必登记就会运行（所以需要 root 的测试必须叫 `root_…`）；少数需要门禁之外条件的测试列在脚本的 `root_tests_by_hand` 里并写明原因。这里出现 skip 同样算失败。
- `stability`：至少 120 秒同时维持 64 条长连接中的 16 条活跃流，并持续创建 32 条一批的新连接；任一旧流中断、新流创建失败、TC runtime 失效或测试被 skip 都失败。目标运营商上的 PPPoE 仍需额外运行 24 至 48 小时，覆盖强制断线、重拨、IPv4、IPv6CP、DHCPv6-PD 和业务长流。
- `performance`：每个 TC profile 都与紧邻执行的独立 disabled baseline 配对，逐轮交替先后顺序并取至少三组配对比值中位数，避免共享宿主的分钟级漂移污染全局 baseline。插件开启但无 Hook 相对关闭插件吞吐不得低于 95%；单个 no-op、observer 或 firewall Hook 不得低于 90%；2/4/8 个 no-op Hook 不得低于 80%。XDP Dispatcher 零 Hook 相对 plain pass 额外成本不得高于 30 ns，每个 no-op Hook 的增量不得高于 75 ns。Netfilter 使用前后 baseline 的中值验证 1/4/8 Hook，默认均不得低于 80%，可通过 `VEER_PLUGIN_RELEASE_NETFILTER_RATIO` 对目标硬件收紧。阈值可为明确记录的目标硬件基线收紧，不能在发布时临时放宽。

发布候选在特权 Linux 上执行 `sh scripts/verify-plugin-release.sh all`。脚本会主动检查 root、工具、关键 PASS 记录和所有 skip，并在结束后清理测试产物；目标运营商 PPPoE 长测结果单独进入发布记录，不伪装成可在 namespace 内证明的项目测试。

GitHub Actions（`.github/workflows/plugin-release.yml`）分两层，由 `scripts/ci-changes.sh` 按事件选择：

- **快速层**：推送到 `dev` 和 PR。包括 portable 的三部分、内核加载矩阵，以及在一次共享构建上运行的 `core-dataplane`、`privileged`、`vpn-cores` 和 `root-tests`。共享构建用 `verify-plugin-release.sh build` 编一次，其中也包括 Go 黑盒驱动（Go 基线 d136a63 的测试）的构建与 vet，各分片下载后以 `VEER_GATE_PREBUILT=1` 运行，分片为 `core-dataplane-kernel`/`-daemon`、`privileged-plugins`/`-pppoe`/`-system`、`root-tests 1/2`/`2/2`、`verify-vpn-cores.sh cores`/`multi-exit`。只改文档或 Markdown 时只跑 portable 检查；只改 WebUI 时只跑 Rust 测试和 WebUI 测试。
- **完整层**：推送到 `main` 和手动运行，在快速层之上加 flow churn、发行版源码构建、QEMU 虚拟机、ARM64 与 Ubuntu 22.04 运行时，以及两个 runner 内核上的可选内核模块。每晚定时任务在 `dev` 最新提交还没通过时，对 `dev` 启动完整层和发布打包。

`release.yml` 的 LTO 打包只在推送到 `main`、打 tag、手动运行和上述每晚任务时执行。需要 `dev` 的发布包（比如升级演练）时，运行 `gh workflow run release.yml --ref dev`。只打 tag 给完整层已经通过的提交。

## 编写建议

- 权限按最小集合声明；运行时 surface 放在 `control.register`，不要在 handler 里推断宿主会注册什么。
- 事件 handler 按批处理 `ctx.events`，把重复工作合并到一次 timer 或一次 reconcile，避免每个事件都做全量操作。
- 资源设计先区分用户配置和派生状态，派生状态对 HTTP/UI 只读。
- 需要编排核心能力时，优先生成声明式资源：`forward_rule_plans` 对应端口转发规则，`egress_nat_plans` 对应 Egress NAT，`dhcpv4_plans` 对应现有 LAN 接口上的 DHCPv4 服务，`ipv6_assignment_plans` 对应路由、网关地址、RA 与 DHCPv6；不要直接写全局配置表。
- UI 永远通过 `VeerPluginHost` 访问资源和动作，不假设能拿到 Web Token。
- 慢任务、重试、拨号状态机放 `worker.dispatch` 或 timer，不阻塞主实例。
- 热路径能力只放 eBPF object 和 map，配置更新通过控制面批量写 map，避免包路径查询 SQLite 或 HTTP。
- 默认发布包不包含 `lab` 插件。手动部署 lab 插件前必须审查 manifest 权限，并显式开启全局 `plugins_enabled`，再用插件级状态控制其控制面；进入数据面还必须显式开启 `plugins_dataplane_enabled`。
