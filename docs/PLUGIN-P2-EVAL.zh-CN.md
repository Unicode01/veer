# 插件侧 P2 缺口评估：DNS 跟随出口、HMAC、gRPC

[English](PLUGIN-P2-EVAL.md) | 简体中文

插件侧开发 13 个插件时记下了三项可选缺口。三项的结论都是宿主不改：每项都有更小、更合适的做法。以下写明原因和建议做法。

## 1. tc_steer：DNS 跟随出口

需求：LAN 客户端被分流到代理出口后，它的 DNS 也应走代理核心，避免泄漏或被污染。

客户端的 DNS 有两种去向，要分开看：

- **直接发往公网解析器**（例如 `8.8.8.8:53`）。这是普通的转发流量，会命中 Egress NAT。`veer_policy_select_egress()` 对它照常生效，分流 Hook 选中的出口同样作用于这个客户端的 UDP/TCP 53。出口是代理核心的 TUN 时，核心自己的 DNS 劫持（Mihomo `dns-hijack`、sing-box `hijack-dns`）会接管这些查询。这条路径已经跟随出口，不缺东西。
- **发往路由器自己**（网关地址的 53 端口）。这是本机流量，不经过转发，core 按设计忽略 `egress_id`。回答查询的是路由器上的解析器（dns_core）。

所以缺口只在第二种：路由器上的解析器不知道这个客户端被分到了哪个出口。

**建议做法（插件侧，宿主不改）**：

- dns_core 的规则增加按客户端匹配（源地址、网段或 MAC）。命中后用一个上游组，这个组的服务器是代理核心的 DNS 入站（例如 `127.0.0.1:1053`）。dns_core 已经支持按域名选上游组、上游绑定接口，只缺客户端这个匹配维度。
- vpn_core 把“哪些客户端走哪个出口”写成一个资源。dns_core 通过 `resource_access` 读取，并订阅 `resource.changed` 跟随变化。两边不需要互相调用。

**已实现**：dns_core 0.7.0 和 vpn_core 0.24.0 按这个做法实现，只有一处不同：服务器是终端所走出口的 DNS 服务器，经出口的接口去问，而不是 `127.0.0.1` 上的 DNS 入站。这样对每种出口都有效（包括 WireGuard）；代理核心在 TUN 上接管 DNS 时仍由核心自己回答，而且核心不用再开端口。见 [dns_core 的设计](plugins/dns_core/DESIGN.zh-CN.md)第 16 章。

**宿主不做的方案**：在 TC core 里给发往本机的包加“按客户端改写目的端口”。这需要一个新的本机 DNAT 判定和回包反向改写，相当于在 core 里再加一套带状态的 NAT。core 程序在 5.15 内核上已经接近校验器上限，为一个解析器层面就能解决的问题承担这个风险不值得。

## 2. crypto.hmacSha1 / crypto.hmacSha256

结论：不加宿主方法。

- 插件都是原生 Rust，在插件里算 HMAC 只是一次本地函数调用。做成宿主方法反而多一次跨进程往返，还要把密钥传过 worker 边界。
- 现有的 `crypto.md5`、`crypto.randomBytes` 是早期 JavaScript 插件时代留下的，不代表新的方向。
- ddns 已自带纯 Rust 实现，不阻塞任何插件。
- 以后若有多个插件都要用，合适的位置是 SDK（`veer-plugin` crate 里加一个可选 feature 的 `crypto` 模块，用 `hmac` + `sha2`，这两个 crate 已在仓库的 Cargo.lock 里），而不是控制 API，也不需要升 SDK 契约。

## 3. net.grpc（Xray 的 API）

结论：不做，投入与收益不成比例。

做 gRPC 客户端，宿主要实现 HTTP/2（帧、流控、HPACK）、gRPC 帧和 protobuf 编解码。还要设计一套与具体服务无关的调用描述（服务名、方法、消息格式），并跟上 Xray 各版本的 proto 变化。整体规模远超其他控制 API。

Xray 自己就提供了不需要宿主 gRPC 的途径：

- **管理和统计**：Xray 二进制自带 `xray api` 子命令（查询统计、增删入站和用户等），它内部就是 gRPC 客户端。插件用 `process.exec`（`exec` 权限）调用 `xray api ... --server=127.0.0.1:<api 端口>`，解析输出即可。这类操作频率低，每次启动一个短进程的开销可以接受。
- **高频统计**：Xray 的 `metrics` 配置项开一个 HTTP 监听，以 JSON 输出统计计数。插件用 `net.http.request` 轮询，不需要 gRPC。

如果以后出现必须走长连接 gRPC 流的需求（例如订阅实时日志），再单独评估。届时更可能的做法是让插件自己的服务线程直接连本机端口，而不是在宿主里实现通用 gRPC。
