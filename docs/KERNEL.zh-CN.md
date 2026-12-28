# 可选内核扩展

[English](KERNEL.md) | 简体中文

`veer_kfuncs.ko` 为 TC/eBPF 插件提供版本化包处理能力。GitHub Release 的二进制带模块支持（内嵌 probe 与模块源码），但不附带 `.ko`；本地 `release.sh` 默认不带支持。两种构建都不调用 kbuild，也不增加模块加载权限；没有为任何内核安装过模块的主机照常使用基础数据面，不提示重建。基础 PPPoE/WG 插件继续使用原 eBPF 路径。

## 数据路径

控制面、Veer NAT/flow/策略和插件编排保持现有分工。插件的控制面选择对象、准备接口和维护配置；逐包操作由 TC 与内核完成。

| 操作 | 模块承担的工作 |
| --- | --- |
| PPPoE 出站 | 接收 GSO skb，在 C 内分段，逐段补 PPPoE 长度和校验和，再发到物理 WAN；网络头仍指向里面的 IP 包，端口上的队列从那里读（1.3.2） |
| PPPoE 入站 | 校验会话与长度，去除 padding，调整 skb 头部，经单口 GRO cells 或兼容 veth GRO 后交给 local ingress |
| WG 出站 | 去除 Ethernet 头，把 L3 skb 交给内核 WireGuard，保留 GSO |
| WG 入站 | 补 Ethernet 头，经 WAN Core 本机边界回到核心 reply flow，允许 GRO/GSO |

新 helper 允许 VPN 与 PPPoE 使用单口 WAN 边界，兼容路径继续保留 local/pipeline veth。NAT 和接口租约统一由 WAN Core 管理。收益来自减少交接层、延后分段、减少逐段 BPF 调用和包体搬移；模块仍使用独立 skb clone，必要时 COW。

PPPoE 的增强 veth 兼容路径为 local 开启 GRO，并关闭 pipeline 的 TSO，使解封装后的 TCP 数据包经同 netns 的双向 veth peer 进入已有 NAPI/GRO。纯 ACK 保留原接收路径，避免拖慢反方向上传；UDP、ICMP、IPv4 分片和带扩展头的 IPv6 也使用原路径。GRO 未开启、peer 不符合条件或仍启用 TSO 时自动回落直接 local ingress。单口路径改用该 WAN 自身的 GRO cells，无需 peer，也保留纯 ACK 的快速接收路径。

### 内核合并的 PPPoE 包（Linux 7.2 起）

主线从 7.2 起带 PPPoE GRO/GSO（55a5d8fca836；6.18、7.0、7.1 没有，Ubuntu 的 7.0 也没有）。它由内核的 `pppoe` 模块注册：模块加载后（例如主机上有 pppd 的内核模式 PPPoE），物理网卡收到的同一会话 TCP 包在 TC 之前就被合并，一个 PPPoE 头后面最多跟 64 KB 负载。pppoe_client 1.13.5 和 helper 1.3.1 起接受这种包，更早的版本会丢掉或改坏它们，下行 TCP 只剩约 1 Mbit/s；在这样的内核上用旧版本时，`ethtool -K <物理 WAN> gro off` 可以避开。

合并包带着分段长度和只算了伪首部的校验和，两者都按缓冲区里的位置记录，所以去掉 8 字节 PPPoE 头时后面的内容不能移动：基础数据面用 `bpf_skb_vlan_push` / `bpf_skb_vlan_pop` 把 PPPoE 头当作两层 VLAN 标签剥掉，helper 直接前移 skb 头部，并按分段长度检查 MTU。`scripts/verify-kfuncs-packets.py` 的 `merged` 检查用带 virtio 头的 tap 在任何内核上构造同样的包（IPv4/IPv6，最大 64 KB），要求拆开后每一段与发送方原来的帧逐字节相同；内核自己会合并时再跑一次下载。2026-12-18 在 7.2.0 虚拟机（基础数据面）和带同一段 GRO 代码的 6.12 虚拟机（基础数据面和 helper）上验证，单流下载：

| 路径（6.12 虚拟机，物理口 GRO 合并到 64 KB） | 修复前 IPv4 / IPv6 | 修复后 IPv4 / IPv6 |
| --- | --- | --- |
| 基础 | 1 / 133 Mbit/s | 330 / 363 Mbit/s |
| helper | 1 / 1 Mbit/s | 2864 / 2723 Mbit/s |

同一虚拟机上不合并时基础路径约 390–590 Mbit/s、helper 约 1.8–2.7 Gbit/s：基础路径的发送端逐包封装，是这个拓扑的瓶颈，合并对它没有额外收益。

## 构建与部署

使用一键部署时最简单：release 二进制已带支持，在目标机准备 make、内核使用的编译器和匹配的 headers 后执行下面的命令。bootstrap 会用下载的二进制运行 `veer kfuncs build`，把模块交给 deploy 安装：

```sh
VEER_BUILD_KERNEL_MODULE=1 VEER_INSTALL_KERNEL_MODULE=1 bash <(curl -fsSL https://raw.githubusercontent.com/Unicode01/veer/refs/heads/main/bootstrap.sh)
```

自行构建时，在目标 Linux 主机或匹配的构建环境准备编译器、clang、kmod、pahole 和**精确匹配目标内核**的 headers/build tree。增强路径要求 Linux 6.1+，以及启用 BPF syscall/JIT、内核 BTF、模块、模块 BTF 和 `CONFIG_GRO_CELLS`；最终以实际 kfunc probe 为准。发行版签名策略、Secure Boot/lockdown 也可能阻止加载，需由管理员签名及信任模块。

```sh
# 原构建方式仍默认不带模块。
bash release.sh amd64

# 只要带支持的二进制、不编译 .ko（发布构建使用）；模块到目标机用 veer kfuncs build 构建。
VEER_KFUNCS_SUPPORT=1 bash release.sh amd64 arm64

# 可选：原生构建匹配当前内核的模块、probe 和带支持的二进制。
VEER_BUILD_KERNEL_MODULE=1 bash release.sh amd64

# 将二进制、部署脚本、配置和 kernel/<release>/veer_kfuncs.ko 一并上传。
VEER_INSTALL_KERNEL_MODULE=1 bash deploy.sh
```

ARM64 主机使用 `arm64`。veer 二进制可以交叉构建；`.ko` 必须匹配目标架构、内核配置、符号版本和 vermagic，不能把一台主机的模块作为通用 Linux 发布物。内核更新后的重建见下文“内核升级”。bootstrap 不自动安装构建模块所需的 headers 和工具。

单独构建及非默认 build tree：

```sh
KDIR=/lib/modules/$(uname -r)/build sh scripts/build-kernel-module.sh
cargo build --release -p veer --features veer_kfuncs   # target/release/veer
```

若 headers 包缺少 vmlinux，脚本仅在模块尚无 BTF 时，使用匹配的 base BTF、pahole 和 `resolve_btfids` 补齐，兼容工具原地更新 ELF 和输出独立 BTF 文件的两种方式。原生构建默认读取 `/sys/kernel/btf/vmlinux`；跨内核必须显式提供 `VMLINUX_BTF`。发行版没打包工具时可从对应内核源码构建 `tools/bpf/resolve_btfids`，通过 `RESOLVE_BTFIDS=/absolute/path/resolve_btfids` 指定。不能使用其他内核的 base BTF 冒充匹配版本。

Veer 加载 `<Veer 可执行文件目录>/kernel/<uname -r>/veer_kfuncs.ko`，要求 root 所有、普通文件、无 group/world 写权限。systemd 单元在任一内核版本已部署模块时增加 `CAP_SYS_MODULE`，并准备 `/run/veer-kfuncs`；默认部署不增加此权限。模块缺失、加载被拒绝、ABI/probe 不兼容时记录原因，使用基础路径。

`VEER_INSTALL_KERNEL_MODULE=1` 安装上传目录中所有 `kernel/<release>/veer_kfuncs.ko`，逐个校验目录名与 vermagic 一致；至少需要一个版本，缺少当前内核的模块时只警告。校验在修改配置/插件前完成，模块文件原子替换；更新失败回滚时恢复每个旧模块文件或删除新增的文件。已经加载的模块遵循下面的引用与卸载规则，不会强制替换运行中的代码。

### 内核升级

带 `--features veer_kfuncs` 构建的二进制内嵌了与自身 probe 匹配的模块源码。内核升级并重启后，新版本目录下没有模块，Veer 照常启动并使用基础数据面；已为其他内核安装过模块时，启动日志、`GET /api/kernel/runtime` 的 `kernel_helper_module` 和 WebUI 内核运行时页会给出缺失的内核版本、已有模块的版本和重建命令。安装新内核的 headers 后在主机上执行：

```sh
veer kfuncs status       # 未链接进 PATH 时用 /opt/veer/veer
veer kfuncs build
systemctl restart veer   # OpenRC: rc-service veer restart
```

`build` 需要 root、make、内核使用的编译器和 headers（Debian/Ubuntu `linux-headers-<release>`、Proxmox VE `proxmox-headers-<release>`、RHEL/Fedora `kernel-devel-<release>`）；headers 不带 vmlinux 时还需要 pahole 和 `resolve_btfids`（pahole 经 binutils 的 objcopy 写入 BTF，与 kbuild 相同，不需要 LLVM），并以运行中内核的 `/sys/kernel/btf/vmlinux` 生成模块 BTF，因此默认在新内核启动后执行。源码解压到私有临时目录构建，产物校验模块名、vermagic 和 BTF 后原子安装为 root 所有的 0644 文件；模块已存在时需 `--force`。重启 Veer 后新拨号的 PPPoE 会话才切到单口边界。

也可以在重启前为待启动内核预构建：`--kernel <release>` 加上该内核的 `--vmlinux-btf`（例如调试包中的 vmlinux），`--kdir` 指定非默认 build tree；或在其他主机构建后放入上传目录的 `kernel/<release>/` 交给 deploy 安装。

默认不自动编译：那需要在主机上常驻工具链和匹配 headers。需要时用下一节的 `veer kfuncs dkms install` 打开。跨大版本时编译和 probe 通过也不代表 GRO/skb 语义未变，升级大版本前仍应在测试机运行 `scripts/verify-kernel-module.sh`。

### 内核升级后自动重编（DKMS）

```sh
apt install dkms proxmox-default-headers   # Debian 用 linux-headers-amd64（cloud 内核 linux-headers-cloud-amd64），Ubuntu linux-headers-generic
veer kfuncs dkms install                   # 取消: veer kfuncs dkms remove
```

`install` 把二进制内嵌的模块源码登记到 DKMS（`/usr/src/veer_kfuncs-<版本>/`），在 Veer 目录写下 `kernel/dkms.json`，再让 DKMS 为当前内核构建一次，整条链在这时就验证过。headers 元包让每个新内核都带上自己的 headers。之后内核升级分两步：

1. **装新内核时（DKMS）**：DKMS 运行源码目录里的 `dkms-build.sh`，它调用 Veer 二进制 `veer kfuncs build --dkms-output`，用二进制内嵌的源码（与它的 ABI probe 一致）为新内核编译。新内核还没启动，拿不到它的 BTF：只有 headers 带 vmlinux，或者找得到该内核的 vmlinux（`/usr/lib/debug/boot/vmlinux-<版本>`、`/usr/lib/debug/lib/modules/<版本>/vmlinux`、`/boot/vmlinux-<版本>`）时，编出带 BTF 的模块并装进 Veer 目录，新内核一启动就能用。Debian 12/13 的 headers 带一份只含 BTF 的 vmlinux，装内核时就编好可用的模块；Proxmox VE 的 headers 不带，靠下一步。否则这次只检查源码能否在新内核上编过，结果记在 `kernel/<版本>/auto-build.json`。编译失败时装一个不会加载的占位模块，DKMS 照常完成：可选模块不应挡住内核升级。DKMS 装进 `/lib/modules/<版本>/updates/dkms/` 的那份 Veer 从不加载。
2. **开机后（主路径）**：daemon 照常启动，当前内核没有模块就用基础数据面，联网不等编译。就绪 10 秒后，若当前内核没有模块、也没有已加载的模块，daemon 在后台线程以 nice 19 运行与 `veer kfuncs build` 相同的构建（BTF 取自运行中内核），装进 Veer 目录后写热重启标记并正常退出；服务管理器（systemd `Restart=always`、OpenRC supervise-daemon）把它拉起，新进程热启动并加载模块，连接与内核 NAT 状态保留。新进程就绪后删除这次写的标记。

失败（没有 headers、编译或生成 BTF 失败）时原因写进 `kernel/<版本>/auto-build.json`，`GET /api/kernel/runtime` 的 `kernel_helper_module.auto_build`、`veer kfuncs status` 和 WebUI 内核运行时页显示它和重建命令。同一份源码在同一内核上开机构建失败过就不再自动重试，免得每次启动都编译；失败原因是缺 headers 而现在已经装上时例外。手动 `veer kfuncs build` 随时可以。

- DKMS 包名 `veer_kfuncs`，版本 `<MODULE_VERSION>-<源码 SHA-256 前 8 位>`。重新登记先移除 Veer 登记过的旧版本，只认带 `.veer` 签名文件的源码目录。`remove` 取消登记、删除源码目录和 `kernel/dkms.json`，已装进 Veer 目录的模块保留。
- `kernel/dkms.json` 存在时 deploy.sh 给服务加 `CAP_SYS_MODULE` 并准备 `/run/veer-kfuncs`；更新 Veer 后源码变了时运行 `veer kfuncs dkms install --refresh` 重新登记（不编译）。在从未装过模块的主机上第一次 `install` 后，重新部署一次服务才有加载模块的权限；在那之前 daemon 照样在后台编好模块，但不为它热重启，日志说明原因。
- 自行重启需要服务管理器在进程退出后拉起它，并配置了热重启标记（`VEER_HOT_RESTART_MARKER`，deploy.sh 的单元都有）；否则 daemon 只记录“已编好，重启 Veer 后加载”。deploy.sh 的 systemd 单元把 75 当作正常退出（`SuccessExitStatus=75`），日志里不出现失败。
- headers 元包要和实际启动的内核同一 flavour：Debian cloud 镜像装 `linux-image-amd64` 时会顺带升级 `linux-image-cloud-amd64`，GRUB 默认启动版本号相同的 cloud 内核，它没有 headers 时状态页给出要装的包名。
- Veer 二进制被移走后 `dkms-build.sh` 直接编登记时的源码（不带 BTF），仍不会让内核安装失败。
- 在开机时运行 `dkms autoinstall` 的发行版（如 Fedora 的 dkms.service），装内核时没编过的内核会在开机联网前编译一次；Debian/Ubuntu/PVE 只在装内核时运行。

验收脚本 `scripts/kfuncs-box/run.sh`（真实 dkms，netns 中的 Egress NAT 和一条 20 ms 一次的 TCP 流，服务管理器用 3 秒后拉起的循环模拟）。2026-12-14 在测试机（Debian 12，6.12.117 cloud，4 核，dkms 3.0.10）63/63 通过：

- `dkms install` 7.1 秒，为运行中内核编出带 BTF 的模块并交给 Veer；另一个已装内核 6.12.74 的 headers 带 vmlinux 时同样交给 Veer，拿掉 vmlinux 后只做编译检查（记录 `checked`，Veer 目录里没有它的模块）。去掉 Veer 二进制时 `dkms-build.sh` 编登记的源码；源码编不过或 Veer 构建失败时都装上占位模块，退出码 0。
- 开机路径：daemon 启动 5.0 秒后客户端经基础数据面的 NAT 连上；API 应答后 10.1 秒开始编译，编译 3.7 秒，随后以 75 退出；从退出到新进程 API 应答 8.4 秒（其中 3 秒是拉起延迟），模块已加载、标记已删、只编了一次。这条 TCP 连接始终是同一条，没有断开，tick 最长间隔 26 ms。
- 没有 headers：记录 `failed`、`headers_missing`，API 的 `reason` 末尾带上原因，进程不重启；下次启动不再编译并在日志说明；headers 装回后再次启动即编译、热重启、加载。
- `dkms remove` 后 dkms 中、`/usr/src`、`/lib/modules/*/updates/dkms` 都没有残留，Veer 目录里的模块保留。
- 运行中内核的 headers 不带 vmlinux、主机没有 llvm-objcopy（脚本用一个总是失败的同名程序顶替）时照样编出带 BTF 的模块。

真实升级与重启：2026-12-14 在一次性 PVE 虚拟机（Debian 13 cloud 镜像，4 核 4 GB，dkms 3.2.2，测试网络在 `veer.service` 之前建好，客户端经 Egress NAT 收一条 20 ms 一次的 TCP 流）上：

- 通用内核 6.12.117 上 `dkms install` 14.4 秒，重新部署后模块加载。
- 升级到 6.12.121（`apt-get install linux-image-amd64 linux-headers-amd64`，45 秒）：DKMS 用 headers 里的 vmlinux 编好带 BTF 的模块交给 Veer。重启后 Veer 在开机 9.1 秒启动即加载模块，客户端 15.1 秒连上，之后没有断开。
- 6.12.121 cloud，headers 的 vmlinux 用 dpkg-divert 拿掉（与 Proxmox VE 相同）：装 headers 时 DKMS 只做检查。重启后 Veer 开机 8.3 秒启动，基础数据面 8.9 秒就绪，客户端 13.9 秒连上；23.5 秒开始后台编译，4.3 秒编好，以 75 退出，3 秒后被拉起，36.8 秒热重启加载模块。这条连接始终是同一条，tick 最长间隔 21 ms。再次启动这个内核时直接加载，不再编译。
- 这一步第一次失败：pahole 默认用 llvm-objcopy 写入 BTF，主机没有 LLVM（测试机装着 LLVM，所以没暴露）。`build.sh` 现在像 kbuild 一样让 pahole 使用 objcopy。
- 没有 headers 的 6.12.100 cloud：客户端开机 13.4 秒连上，23.4 秒记录 `failed`、`headers_missing`，API 和 `veer kfuncs status` 给出要装的包名，进程没有重启（NRestarts=0）。

## 生命周期与插件契约

Veer 在启动插件之前加载并探测模块。宿主只有在 probe 实际调用成功后才发布 `dataplane.kfuncs.handoff.v1`；另行调用接收注入 probe 成功后发布 `dataplane.kfuncs.handoff_ingress.v1`，旧模块不会误报。插件通过 `plugin.host().available_features` 选择对象。VPN 有基础、`-kfuncs.o` 和 `-direct.o` 三份对象；只有新能力与 direct 对象均可用才省去 veth peer。构建插件对象本身不需要模块 headers。

能力是运行中模块实例的结果，不等同于编译标签。模块出现、移除或重新加载后，能力查询按实例重新探测。已经附加的程序不因一次查询切换对象，需正常重载/重启以协调对象和接口设置。

helper 1.2.0 增加 `veerwan` 单口边界。独立 probe 实际调用 `veer_kfuncs_wan_v1()` 成功后，宿主发布 `dataplane.kfuncs.wan.v1`。PPPoE 1.8.0 与 WAN Core 1.6.0 在新建会话时选用 `direct_gro`：本机 TC egress 封装并执行 GSO 分段，物理 WAN TC ingress 解封装后进入该口专属的 GRO cells；纯 ACK 绕过聚合队列。每个 PPPoE WAN 只新增一个接口，且保留下行 GRO。没有这项能力时继续使用原 veth 路径。已在线的 veth 会话不会因插件升级而被拆除，重新拨号才切换边界。

`net.link.ensureHelperWAN()` 使用与其他建口 API 相同的 `net.admin`、`link.create` 接口范围、所有权和回滚限制。GRO 队列与各自网口共同创建和销毁，普通 dummy/veth 不受影响；单口缺失、类型不匹配或 helper 不可用时仅停用对应隧道并保留配置重试。模块卸载会注销其所有 `veerwan`，因此仍须先正常释放活动数据面引用。

### 网桥路径（helper 1.3.0）

helper 1.3.0 增加 `veer_bridge_path_v1()`：给出网桥（或网桥上的 802.1Q 设备）的 ifindex 和目的 MAC，用 `dev_fill_forward_path`（nft flowtable 使用的同一个内核接口）读出这一帧离开网桥的成员口，以及它在该口上的 VLAN 标签（0 为不打标签）。只认 802.1Q，两层标签、802.1ad 和交换芯片代打的标签都返回 `-EOPNOTSUPP`；成员口须在运行且有载波。daemon 启动时先加载模块，再用独立 probe 实际调用它，成功后 TC 对象以加载时设置 `forward_load_bridge_kfunc=1` 加载。probe 不成功（没有模块、旧模块）时，加载前把这些调用改写成 verifier 走不到的 poison 调用，程序不引用模块，行为与没有这项功能时完全相同。daemon 运行中才加载的模块在下次启动或热更新时生效；热更新预检按即将生效的设置比对。程序引用模块期间模块无法卸载，引用随程序释放（几秒内）。

有了它，[README](README.zh-CN.md)“网桥后面的下一跳”不再只限于普通网桥：

- 开启 VLAN 过滤或 STP 的网桥，以及直达端口的网桥上的 802.1Q 设备，下一跳改由内核解析。连接缓存记录和端口转发的直达都写成员口和标签，发出前用 `bpf_skb_vlan_push` 打上标签（PCP 为 0）；该 VLAN 在端口上是 untagged 时不打。普通网桥仍查用户态镜像的（网桥，MAC）表，和没有模块时一样。
- STP 端口状态是网桥的私有数据，内核里读它要持 RTNL，kfunc 不读。守护进程从链路信息读每个成员口的状态（`IFLA_BRPORT_STATE`），把可用的端口写进 `tc_bridge_links`（最多 4096 项）：up、处于 forwarding、不是网桥、MTU 不小于网桥。程序只往这张表里的端口发，内核解析出的端口不在表里时照旧经网桥发出。端口状态变化时内核会发链路事件，守护进程立即核对；端口失去资格、网桥不再由内核解析时，所有记录立即作废。
- 内核解析的网桥不往（网桥，MAC）表写站点，守护进程仍在内存里记住每个站点（网桥，MAC，VLAN）所在的端口，站点换到别的端口时所有记录立即作废。
- 保持原路径的情况（日志写明原因）：开启了按 VLAN 生成树（MST）的网桥、802.1ad VLAN 过滤、802.1ad VLAN 设备、带出口优先级映射（`egress-qos-map`）的 VLAN 设备，以及网桥或 VLAN 设备上有非默认 qdisc、出口过滤器或程序的。

测试机（内核 6.12，4 vCPU）的 root 测试，egress NAT 的回程，每秒约 1.2–1.6 万个包，各跑 3 轮：同时开启 VLAN 过滤和 STP 的网桥、端口的 PVID 为 untagged 时，回程全部从成员口发出、不打标签，经网桥发送路径的每秒 2–3 个；客户端在 VLAN 7、路由器地址在网桥的 802.1Q 设备上时，回程从成员口带标签 7 发出（客户端只在它的 VLAN 设备上收得到），经网桥和 VLAN 设备的每秒 6–7 个；STP 还在 learning 的端口、两个端口成环时被 STP 阻塞的那个不写进表；站点换到另一个端口，0.2–0.3 ms 内记录改指新端口，之后一秒旧端口发 0–1 个包；手动禁用（`state 0`）的端口在之后的第二秒发包为 0。没有 STP 的网桥上，手动设为 blocking 的端口会被内核立即放回 forwarding（`br_port_state_selection`），所以手动阻塞要用 disabled。

校验器矩阵：clang 14/18/21 × 6.12、5.10.0-32、5.15.0-25、5.15.0-203 全部加载，6.12 上另外加载模块、以 `forward_load_bridge_kfunc=1` 加载；最大的程序在 5.15.0-203（clang 14）由 547,494 条增至 552,401 条。对象里有 62 处 kfunc 调用、162 处读取这个设置。

每包开销（`scripts/qos-box` 的 bpftime，普通网桥后两个终端，4 条 50 Mbit/s TCP，关闭分段卸载，8 轮轮换取中位数）：6a 基线下行 311.5 / 上行 312.4 ns，新版不加载模块 311.4 / 316.3 ns，加载模块 314.9 / 310.6 ns，差别都在 ±1.8% 内，与单次采样 ±4% 的波动相当。普通网桥仍走用户态镜像，模块在时只多一次 `tc_bridge_links` 查找。

限制：标签的 PCP 固定为 0；MST、802.1ad 不由内核解析；模块在 daemon 运行中才加载时，下次启动或热更新才生效。

PPPoE 保留 live session 的非秘密准备参数。恢复时若模式变化，会通过 WAN Core 的 `apply_session` 更新其持有的接口 offload 租约；不会重新拨号或把在线 WAN 标为 prepared/down。接口准备失败就清空 tunnel map，保留配置重试。路由器自己和本机虚拟机发出的包到边界时，校验和还没有算完。有模块时由模块算完；基础模式下由线路所在的网口算完。只能卸载普通 IPv4、IPv6 包校验和的网卡（`net.link.getOffloads()` 的 `tx_generic` 为 `false`）不一定能在 PPPoE 头后面找到 IP 包，遇到这种网卡就关掉边界接口的发送校验和卸载，由内核在那里算完。网口的情况变了，在线会话在下一次检查时跟上，不用重拨。WG 在 apply/repair 时同样根据实际选中的对象协调 GSO/GRO。

共享 daemon lease 避免重叠启动/升级互相卸载。只有最后一个正常退出的 Veer 才尝试卸载自己加载的模块；boot ID 与模块每次加载生成的随机 instance 共同标记所有权。手动加载或替换后的模块不由 Veer 卸载。BPF 引用仍在、权限不足等情况下保留模块并记录日志，不强制卸载。

热更新保留模块和既有 BPF/session 引用，继任进程接管生命周期。替换磁盘 `.ko` 不会热替换运行中的模块代码；需要结束旧引用并完成正常停止/卸载后，新启动才加载新模块。异常退出也不强制拆除活动数据面，继任者可通过所有权记录恢复管理。

模块带 `MODULE_VERSION`，modpost 因此记录 `srcversion`（按模块源码算出的哈希），加载后同一个值出现在 `/sys/module/veer_kfuncs/srcversion`。`veer kfuncs status` 比对已加载模块和当前内核的模块文件，显示两者的版本、srcversion 和 `same sources`；不一致时给出加载新文件的办法。`veer kfuncs build` 安装后也做同样比对：源码相同时不需要重启，模块未加载时任何启动（包括热更新）都会加载它，已加载的是其他源码时需要完整重启。完整重启指不带热更新标记的 `systemctl restart veer`，它会清空内核 NAT 与流表状态并重启插件进程；也可以重启主机。完整重启后模块仍未卸载（不是 Veer 加载的，或仍有引用）时，停止 Veer 后执行 `rmmod veer_kfuncs`。daemon 启动时沿用的模块与文件不一致会记录一行日志，`GET /api/kernel/runtime` 的 `kernel_helper_module` 也给出这两个 srcversion 和 `reload_hint`。

## 热更新预检

热更新时旧进程把 flow、NAT 和 stats map pin 到 `/sys/fs/bpf/forward/hot-restart/<engine>`，新进程用自己的对象逐个比对。任一 map 的类型、key/value 大小或 flags 与新对象不同，或兼容 token 不一致（`kernel_traffic_stats` 开关变化），新进程就放弃交接、改用新 map，日志记为 `... (cold restart)`，内核 NAT 连接和规则计数随之丢失。容量不影响结果：flow/NAT map 按保留时的大小接管（以什么身份接管见下一节），stats 容量不足时复制内容。

`device_table`（终端表）开关不进兼容 token，开或关都不改变结论：连接表布局不变，连接照常接管；开关只进对象哈希，新进程重新加载程序。终端表的三张 map 不 pin、不交接，新进程按数据库里保存的编号重新写入，旧连接在一秒内对上终端（见 [DEVICES.md](DEVICES.zh-CN.md) 第 3.1、3.3 节）。`tcp_latency`（握手时延）也是这样，它的 map 同样不交接，从空的开始。

value 只在末尾追加了字段时例外：旧 value 是新布局的前缀，新进程不接管这个 map，而是建一个新布局的 map，把条目逐个复制过去，追加部分填零，日志记为 `copied pinned tc maps: ...`。目前有 TC 的两种连接表项：`flow_value_v4` 在 64 字节之后追加了 40 字节的连接缓存记录（d9041cb），`flow_value_v6` 在 112 字节之后追加了 56 字节的 IPv6 连接缓存记录。从更早的版本升级时，旧进程的 `flows_v4`、`flows_v6` 按此复制进新进程的 old bank，连接不断。复制在新集合加载后做一次，此时旧程序仍在旧 map 上处理包；新程序挂载后再对一遍，补上这段时间旧程序新建、更新和关闭的条目，新程序已经改过的条目不覆盖。允许复制的 map 和旧 value 大小列在 `tc_layout_rule`（`crates/veer-ebpf/src/hotrestart.rs`）。以后再扩展保留 map 的 value，只能在末尾追加、零值表示“未设置”的字段，并把原大小加入该表；其他改动仍然冷重启。

### flow 和 NAT map 何时继续使用

热重启和运行中的引擎重建时，如果某个地址族现有的 flow、NAT map 正好就是引擎此刻要建的 map，就继续使用：布局、容量和分配方式（按条目分配或预先分配）都相同，而且没有一张用到 75% 以上。连接因此留在 active map 里，连接缓存对它们照常有效，也不会再建一套 map。切换 `kernel_tc_prepared_l2` 之类的实验功能后重启、换上 map 布局相同的新版本，都属于这种情况。

否则这些 map 转为该地址族的 old bank，引擎另建新的 active map：改了 `kernel_flows_map_limit` 或 `kernel_nat_ports_map_limit`、map 需要扩容、布局变了，或者有一张 map 用到 75% 以上（要给新连接留出空间）。新连接只用新 map。old bank 里的连接，其数据包走完整路径，先查新 map、再查 old bank，不会从连接缓存直接发出；不属于任何已知连接的数据包（例如路由器自身的流量）同样要查两套。old bank 排空期间，下一次热重启或重建会把两套 map 原样接管。

old bank 随其中的连接关闭或超时而排空（空闲 TCP 连接的超时见 `kernel_tcp_established_idle_timeout_seconds`）。维护连续两次发现它为空后（通常在最后一条连接结束后两分钟内），程序就不再查它（日志 `the old IPv4 flow bank is empty`），`flows_map_old_capacity_v4` 和 `nat_map_old_capacity_v4` 回到 0；空 map 本身在下一次热重启或重建时释放。连接不会从 old bank 搬到新 map：一条连接最多有四个必须保持一致的条目，程序随时会修改它们，用户态没有锁可用，搬动时可能丢掉连接结束的标记，NAT 端口也就收不回来。

### IPv6 map 按需建立

`kernel_ipv6_maps` 关闭（默认）时，TC、XDP 引擎各自决定：引擎没有 IPv6 规则期间，`rules_v6`、`flows_v6`、`nat_ports_v6`、`nat_peers_v6` 只建 1 项（与 old bank 的占位 map 相同，均为 hash map，IPv6 程序不挂载），周期维护（flow/NAT 清理、计数、占用同步、压力和孤儿清理）跳过这些占位 map，IPv4 bank 拿到全部维护预算。NAT 的 IPv6 map 和以前一样只在需要 NAT map 时才按容量建。设为 `true` 时 IPv6 map 始终按容量建好。实测（内核 6.12、3.9 GB 内存、flow/NAT 各 131072 项、TC 引擎带出口 NAT；自适应的 NAT map 后来改为 flow map 的一半，两个数字都相应更小）：四张 IPv6 map 按容量建好时占 69.6 MB 内核内存（全部 map 合计 149.8 MB），占位时合计 7 KB（全部 map 合计 80.2 MB）。

第一条 IPv6 规则到来时，引擎不在原地写入占位 map，而是重建一次（与 map 扩容同一条路径），日志和运行时视图的 `last_reconcile_mode` 为 `rebuild`，之后引擎的 `ipv6_maps` 为 `true`：

- 旧 bank 空闲时（没有迁移中的 old bank），占位 map 转为 IPv6 old bank，IPv6 map 按容量建好；IPv4 map 符合条件就继续使用（见上一节），否则转为 IPv4 old bank。两种情况下 IPv4 连接都继续命中，不断开。
- 旧 bank 仍在排空时，IPv4 map 原样保留；IPv6 old bank 空闲就把占位 map 移入 IPv6 old bank、新建按容量的 IPv6 map（日志 `sizing the IPv6 maps for IPv6 rules while the IPv4 banks drain`）。IPv6 old bank 也被占用时（只发生在先缩回占位又立即需要 IPv6 的情况）保留占位 map，引擎显示降级（`live_preserve`）；IPv6 old bank 排空后引擎视图的 `ipv6_maps_growth_ready` 变为 `true`，监控循环每 30 秒检查一次并触发重建（日志 `old IPv6 bank is empty and its IPv6 maps can be sized`），不必等 IPv4 bank 空闲，规则没有变化也会重建。这样的重建之后 IPv6 map 仍是占位时，引擎视图的 `map_growth_backoff` 为 `true`，10 分钟内不再为此重建。

运行中的 map 从不原地缩小：最后一条 IPv6 规则删除后，IPv6 map 保持原样，直到下次因其他原因重建时才换回占位 map（旧的进入 old bank 排空）。

热重启时容量仍不影响兼容结论。新进程没有 IPv6 规则、前任的 IPv6 flow/NAT map 都为空时，新进程建自己的占位 map，不接管前任的空 map（无论前任是占位还是按容量）；不为空时照常接管（转入 old bank，或在 old bank 排空中原样保留）。新进程需要按容量的 IPv6 map 而前任留下占位 map 时，占位 map 转入 old bank（old bank 排空中且 IPv6 old bank 空闲时同样移入），新进程按容量新建；IPv6 old bank 被占用时保留占位 map 并显示降级，old bank 排空后同样由监控循环触发重建补上。`hot-restart check` 按需要 IPv6 map 的新进程比对，列出所有保留的 IPv6 map。它不知道新进程会要多大的容量，所以除容量以外没有别的原因妨碍继续使用时，flow、NAT map 就按原名列出；容量不同时它们转入 old bank，连接同样保留。

重启前用即将安装的二进制预检：

```sh
./veer-linux-amd64 hot-restart check --install-dir /opt/veer
/opt/veer/veer hot-restart check     # 检查已安装的版本
```

预检需要 root，只读：按 `<install-dir>/config.json` 的设置加载本二进制内嵌的 TC/XDP 对象；daemon 运行时从它持有的 BPF 程序找出停止时会 pin 的 map，daemon 已停止而交接尚未被接管时读取 pin；再用新进程的接管规则逐个比对，列出每个 map 是接管（`ok`）、复制（`copy`，JSON 中 `copied: true`）还是不兼容及原因，最后给出 `hot`、`cold` 或 `nothing pinned`（没有需要保留的状态）。`--json` 输出同样内容，`verdict` 为 `hot`、`cold`、`none` 或 `unknown`；`--no-inherit-stats` 对应 deploy.sh 的同名参数。bootstrap.sh 在执行部署前运行预检并打印结论，不改变部署流程。

预检不加载程序，verifier 拒绝新对象这类加载阶段的失败仍会在重启时回退。daemon 自本版本起在运行时元数据中记录兼容 token；更早的 daemon 没有记录，预检假定其 `kernel_traffic_stats` 与配置一致并给出提示。XDP 插件 dispatcher 的交接不在预检范围内。

## 内核内存与 eBPF CPU

诊断页“当前内核承载”卡片显示 daemon 全部 eBPF map 和程序占用的内核内存（map、程序指令和 JIT 机器码分开），“映射明细”列出最大的 map 及所属引擎（包括上文的 IPv6 占位 map），其余折叠。数据来自 `GET /api/kernel/memory`（见 [API](API.zh-CN.md) 9.4 节），只在诊断页打开时随运行时视图读取，结果复用 5 秒，数据面没有额外开销。内核 6.4 起 map 大小是实际占用；更早的内核是创建时的容量，卡片标为“估算”。

`kernel.bpf_stats_enabled` 为 1 时，卡片再显示一行 eBPF CPU：两次刷新之间程序运行时间占单核的比例、每秒运行次数和平均每次耗时（tail call 计入入口程序）。为 0（默认）时卡片不显示这一行，“映射明细”里注明未统计和原因：开启它会让每次程序运行多读两次时钟，Veer 不会替用户开启，需要时可临时执行 `sysctl -w kernel.bpf_stats_enabled=1`，看完改回 0。软中断和整机 CPU 无法归到 Veer 头上，不显示。

## 丢包诊断

主机上的 `veer drops` 显示内核丢掉了哪些包、为什么丢：端口没人监听、防火墙规则、Veer 的限速和断网、没有路由、邻居不回应、队列满了、包比 MTU 大。一次诊断运行 10 秒，用 `--seconds` 可以指定 1 到 60 秒，到时自动结束；同一时间只有一次。数据来自 `/api/diagnostics/drops`（见 [API](API.zh-CN.md) 9.5 节）。

- 诊断期间，内核的 `kfree_skb` tracepoint 上挂着一个很小的 eBPF 程序；内核每释放一个没有送达的包，它才运行一次，在 4 核虚拟机上实测每次约 0.6 微秒。正常通过的包不会触发它，不诊断时什么都不加载。
- 每一行对应一种原因、内核函数、接口和协议，带包数和其中的第一个包（地址、端口、长度）。内核在接收时合并成一个的包（GRO）算一个。
- 原因需要 Linux 5.17。更早的内核（5.10 起）只给出内核函数，其中 `kfree_skb_list` 既可能是队列满了丢的包，也可能是正常送达的大包的各个部分。接口和地址需要内核的类型信息（`/sys/kernel/btf/vmlinux`），常见发行版都有。
- TC 程序丢掉的包，包括 Veer 自己丢的，原因是 `TC_INGRESS` 或 `TC_EGRESS`；内核不知道是哪个程序。“终端”页和防火墙插件有各自的计数。
- 其他网络命名空间（容器）里的包只计数。插件交给内核模块的包也会被内核释放，但已经发出去了：它们单独计数，不在列表里。
- 内核还没有拿到的包看不到：XDP 程序丢的，和网卡自己丢的。对网卡，诊断比较它在前后的计数：来不及收的包和错误的包。
- 内核地址不离开 daemon：函数名由它自己从 `/proc/kallsyms` 查出。

原因用的是内核给的名字。路由器上最常见的有：

| 原因 | 含义 |
| --- | --- |
| `NOT_SPECIFIED` | 内核没有给出原因，请看内核函数 |
| `NO_SOCKET` | 本机没有程序监听这个端口 |
| `SOCKET_RCVBUFF` | 接收程序来不及读，它的缓冲区满了 |
| `NETFILTER_DROP` | 被 iptables 或 nftables 规则丢弃 |
| `TC_INGRESS`、`TC_EGRESS` | 被 TC 程序丢弃：Veer 的限速、断网或防火墙规则，或其他 TC 过滤器 |
| `QDISC_DROP` | 出口队列满了，或智能队列在控制延迟 |
| `CPU_BACKLOG` | CPU 来不及收包，接收队列满了 |
| `FULL_RING` | 虚拟网卡（tun、veth）的队列满了，对端来不及读 |
| `IP_RPFILTER` | 反向路径检查没通过：来源地址不该从这个接口进来 |
| `IP_INNOROUTES`、`IP_OUTNOROUTES` | 没有到目的地址的路由 |
| `IP_INADDRERRORS` | 目的地址不能从这里到达，或没有开启转发 |
| `PKT_TOO_BIG` | 包比出口的 MTU 大，且不允许分片 |
| `NEIGH_FAILED` | 下一跳不回应 ARP/NDP：设备离线或地址不对 |
| `OTHERHOST`、`UNHANDLED_PROTO` | 目的 MAC 不是本机，或本机不处理这种协议，通常无害 |
| `TCP_OLD_DATA`、`TCP_OLD_SEQUENCE`、`TCP_OLD_ACK` | 重复或过时的 TCP 包，通常是重传，无害 |

## kfunc 开发边界

公共声明在 [plugins/include/veer_kfuncs.h](../plugins/include/veer_kfuncs.h)：`veer_kfuncs_abi_v1()`、`veer_skb_handoff_v1()`，以及可选的 `veer_skb_handoff_ingress_v1()`、`veer_bridge_path_v1()`（只读，不修改 skb，见上文“网桥路径”）。后者仅接受 `VEER_L3_TO_ETH`，补 Ethernet 后送入目标设备接收路径，执行目标 TC ingress；原函数发送语义与 ABI 保持不变。handoff 配置为 28 字节，仅含标量，当前只注册给 `BPF_PROG_TYPE_SCHED_CLS`。

handoff 不修改或释放调用方的 skb；所有修改都作用于独立 clone。调用后 **BPF 必须终止当前路径，让 TC 释放原 skb**：成功返回 `veer_tc_consumed()`（`plugins/include/veer_plugin_helpers.h`，即不带目标设备的重定向），失败返回 `TC_ACT_SHOT`，避免原包重复发送或回落宿主路由。ingress 调用方也可以在成功后返回 `TC_ACT_SHOT`，但内核和上文的“丢包诊断”会把它算作丢包；本机 egress 成功时必须返回 `veer_tc_consumed()`，否则内核会把已转交的包当作发送失败，本机 TCP 无法正确推进发送序号。不要返回 `TC_ACT_STOLEN`：核心程序通过 tcx 挂载时，tcx 把它当作“交给下一个程序”，原包会继续被发送。目标只能是同 netns 的有效、启用、类型匹配且不同于源设备的接口。模块校验参数、PPPoE 会话/长度，限制发送递归，并处理必要的 checksum/MSS。调用权限仍受宿主插件加载和 BPF 特权边界约束；这不是向不可信插件开放任意内核执行。

Veer 自己的 `v1` 约定不代表 Linux 内部 ABI 稳定。增加操作或改变所有权语义需重新审查 verifier、skb/offload 和生命周期，不能把任意 skb 修改函数直接暴露为 kfunc。

## 验证与收益

仅在独立、无已加载 veer_kfuncs 的 root Linux 测试机执行：

```sh
sh scripts/verify-kernel-module.sh
```

该门禁构建模块和两套插件对象，执行实际 ABI probe、生命周期单测、PPPoE IPv4/IPv6/TCP/UDP/UDP GSO/畸形包测试，以及真实 Veer TC NAT + 内核 WG 集成。PPPoE 还检查真实 GRO 聚合、GRO/TSO 不满足条件时的回落、纯 ACK 绕过，以及线性/非线性原始 skb 在 handoff 后逐字节不变（包含 MSS 修改）。WG 测试包含单 socket 长连接跨热更新、异常重启、接口消失、修复和拆除后重新应用。测试结束释放引用和模块；不在业务主机运行。

脚本也可按阶段分步运行（`build packets-bpf load module packets-kfuncs packets-veer wireguard vpn unload`），`VEER_KMOD_WORK` 在步骤之间保留产物，`VEER_PACKET_CHECKS` 对应 `verify-kfuncs-packets.py --checks`。CI 每个阶段一个步骤：runner 因内核崩溃失去响应时日志会丢失，但各步骤的起止时间仍在，能看出停在哪一步。要看崩溃本身，`sh scripts/verify-kfuncs-guest.sh <loader> --mode bpf --checks <check>` 在 QEMU 客户机里启动本机内核运行检查，客户机控制台（Oops、soft lockup 报告）留在输出中。已知 Ubuntu `7.0.0-1019-azure` 的 x86 JIT 在 BPF 子程序内执行 tail call 时会解引用无效的计数指针；Veer 只在程序本身中 tail call，测试也避开了这种写法。

性能复测使用 `scripts/verify-kfuncs-packets.py --loader <loader> --performance --output <json>`；loader 可用 `cargo build --release -p veer-ebpf --bin veer-kfuncs-test-loader` 构建（`target/release/veer-kfuncs-test-loader`）。WG 使用 `python3 scripts/benchmark-wireguard.py --runtime <directory>`，目录内放 `veer` 和 `plugins/{wan_core,vpn_core}`，增强模式另放匹配 `.ko`。分别用当前源码的普通/带标签二进制执行，保存 results.json；脚本使用独立 netns，WG 实际经过核心 NAT 和加解密。

PPPoE 单口使用同一脚本附加 `--direct` 复测，与原 helper + veth 路径使用相同的 IPv4/IPv6、TCP/UDP、UDP GSO、畸形包、原始 skb 不变和真实 GRO 聚合检查。单口本机 TCP 测试同时验证 TC egress 成功交接的发送完成语义。

2026-11-01 在 Linux 7.0.14-8-pve 的隔离 KVM（4 vCPU、4 GiB）中，以 `--mode kfuncs --performance` 和 `--direct --performance` 各测三轮，单流中位数由 veth 的 TX/RX 4.23/4.35 Gbps 提高到单口的 4.90/5.04 Gbps；整机忙 CPU 分别约 1.30/1.28 核和 1.31/1.32 核。这是同机 PPPoE 段的对照，不包含 Veer NAT。额外的 `--direct --veer <binary>` 检查实际 TC prepared-L2 NAT 的 TCP 双向传输和 UDP 源地址转换。恢复测试反复删除、重建 helper 网口，验证同名错误类型接口保护、所有权更新和其他 WAN 保持不变。

2026-10-31，Linux 6.12、4 vCPU、约 967 MiB 的独立虚拟机，同机 namespace 单流、每方向 3 轮中位数。下表 PPPoE 为直接隧道测试，未经过 Veer NAT；WG 包含真实核心 NAT 和加解密，不能把两种拓扑的数字直接比较：

| 路径 | 基础 | 增强 | 倍率 |
| --- | --- | --- | --- |
| PPPoE TX，MTU 1492 | 1.26 Gbps | 3.98 Gbps | 3.16× |
| PPPoE RX，MTU 1492 | 1.25 Gbps | 4.05 Gbps | 3.24× |
| WG 上传，MTU 1420 | 0.99 Gbps | 2.20 Gbps | 2.22× |
| WG 下载，MTU 1420 | 1.63 Gbps | 1.63 Gbps | 1.00× |

PPPoE 两侧 WAN veth 均关闭 TX checksum offload，模拟真实线上的 PPPoE 帧。整机忙 CPU 约 1.46–1.52 核降至 1.39–1.49 核。WG 上传忙 CPU 约 2.81 核增至 3.37 核，单位吞吐 CPU 降低；下载 CPU 与吞吐基本持平。

随后在同机完整 PPPoE + NAT 拓扑中，对 pppd、基础 BPF、原增强版和本次 GRO 优化版进行了三轮共 72 项轮换复测。原增强版 → 优化版的单流下行中位数为 2.19 → 3.41 Gbps，四流下行为 2.78 → 4.04 Gbps；上行中位数变化为 +1.2% / +0.4%。固定 1 Gbps 下行的四核整机总 CPU 从 5.42% 降至 2.42%，该口径包含 client、AC、server 和 router。

这些是同机数据面实验，包含虚拟机调度/steal 和 TCP 重传，不是公网带宽或目标物理网卡的性能保证，也不能替代运营商 PPPoE 长时间稳定性验证。当前优化主要覆盖 PPPoE 包处理与 WG 适配，WireGuard 加密本身仍消耗 CPU。

参考：[kfunc 与 verifier 契约](https://docs.kernel.org/bpf/kfuncs.html)、[外部模块构建](https://docs.kernel.org/kbuild/modules.html)、[GSO/GRO 语义](https://docs.kernel.org/networking/segmentation-offloads.html)。
