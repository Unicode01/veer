# Veer

[English](README.md) | 简体中文

面向虚拟机宿主机和二级路由的可编程 Linux 网络转发服务。内置 WebUI、管理 API 和 SQLite，统一管理端口转发、共享建站、端口段、Egress NAT、托管网络与 IPv6 分发；支持 userspace、TC 和 XDP 数据面。可选的沙箱插件提供 PPPoE 拨号、WireGuard / Mihomo / sing-box 出口和 LAN/WAN 编排，并可通过 TC、XDP 与 Netfilter Hook 扩展数据面。

## 安装

在使用 systemd 或 OpenRC 的 Linux 主机中，进入 root shell 后执行：

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/Unicode01/veer/refs/heads/main/bootstrap.sh)
```

默认管理地址为 `http://127.0.0.1:8080`。面板可以用宿主机的 root（或 sudo、wheel 组）账户登录，也可以用 API Key：新安装在部署结束时于终端显示一次，`config.json` 只保存它的 SHA-256，忘了用 `veer token reset` 重新生成，见[网页登录](docs/README.zh-CN.md#网页登录)。脚本会下载最新 release 的预编译包，校验 SHA-256 后安装或更新 Veer；尚无 release 或指定 `VEER_REF` 时从源码构建。插件默认不安装。Alpine、GitHub 访问受限和手动部署方式见[使用指南](docs/README.zh-CN.md#一键部署)。

## 文档

| 文档 | 内容 |
| --- | --- |
| [使用指南](docs/README.zh-CN.md) | 部署、配置、功能、系统兼容性与测试 |
| [API](docs/API.zh-CN.md) | 管理接口与集成 |
| [插件开发](docs/PLUGIN.zh-CN.md) | 控制面、数据面、WebUI bridge 与 SDK |
| [可选内核扩展](docs/KERNEL.zh-CN.md) | helper 能力、构建、部署与生命周期 |
| [VPN 插件](docs/plugins/vpn_core/README.zh-CN.md) | WireGuard、Mihomo、sing-box、Xray 出口与服务端，按设备分流 |
| [源码目录](docs/README.zh-CN.md#源码目录) | 面板、eBPF 程序、守护进程、插件和 SDK 各在哪里 |
| [安全建议](docs/README.zh-CN.md#安全建议) | 信任模型、部署要求与已知限制 |

配置示例见 [config.example.json](config.example.json)。

## 许可证

Copyright (c) 2026 Unicode01.

Veer 采用双重许可：可以按 [GNU Affero 通用公共许可证第 3 版（仅此版本）](LICENSE)（`AGPL-3.0-only`）使用，也可以另行取得[商业许可](LICENSE-COMMERCIAL.md)，联系 `unicode@un1c0de.com`。部分组件有自己的许可证：内核模块和 eBPF 程序是 `GPL-2.0-only`，插件 SDK 是 MIT，清单见[使用手册](docs/README.zh-CN.md#许可证)。这次变更之前已发布的全部内容（包括 v0.8.1 及更早的所有版本）仍按当时附带的 MIT 许可证授权。
