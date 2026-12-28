# Veer

English | [简体中文](README.zh-CN.md)

A programmable Linux network forwarder for virtual machine hosts and secondary routers. With a built-in WebUI, management API and SQLite, it manages port forwards, shared sites, port ranges, egress NAT, managed networks and IPv6 assignment in one place, on userspace, TC and XDP dataplanes. Optional sandboxed plugins add PPPoE dial-up, WireGuard / Mihomo / sing-box exits and LAN/WAN orchestration, and can extend the dataplane through TC, XDP and Netfilter hooks.

## Installation

On a Linux host running systemd or OpenRC, open a root shell and run:

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/Unicode01/veer/refs/heads/main/bootstrap.sh)
```

The panel is at `http://127.0.0.1:8080` by default. Sign in with the host's root account (or a member of the sudo or wheel group), or with the API Key: a new installation shows the key once in the terminal at the end of the deployment and `config.json` keeps only its SHA-256. If you lose it, `veer token reset` makes a new one; see [Web sign-in](docs/README.md#web-sign-in). The script downloads the prebuilt package of the latest release, checks its SHA-256 and installs or updates Veer; without a release, or when `VEER_REF` is set, it builds from source. Plugins are not installed by default. For Alpine, restricted access to GitHub and manual deployment, see the [user guide](docs/README.md#one-command-deployment).

## Documentation

| Document | Contents |
| --- | --- |
| [User guide](docs/README.md) | Deployment, configuration, features, system compatibility and tests |
| [API](docs/API.md) | Management API and integration |
| [Plugin development](docs/PLUGIN.md) | Control plane, dataplane, WebUI bridge and SDK |
| [Optional kernel extension](docs/KERNEL.md) | Helper capabilities, building, deployment and life cycle |
| [VPN plugin](docs/plugins/vpn_core/README.md) | WireGuard, Mihomo, sing-box and Xray exits and servers, steering per device |
| [Source map](docs/README.md#source-map) | Where the panel, the eBPF programs, the daemon, the plugins and the SDK are |
| [Security recommendations](docs/README.md#security-recommendations) | Trust model, deployment requirements and known limits |

An example configuration is in [config.example.json](config.example.json).

## License

Copyright (c) 2026 Unicode01.

Veer is dual-licensed: use it under the [GNU Affero General Public License, version 3 only](LICENSE) (`AGPL-3.0-only`), or under a separate [commercial license](LICENSE-COMMERCIAL.md), for which you write to `unicode@un1c0de.com`. Some parts have a license of their own: the kernel module and the eBPF programs are `GPL-2.0-only`, the plugin SDK is MIT; the [user guide](docs/README.md#license) lists them. Everything published before this change, which includes every release up to v0.8.1, stays under the MIT license it came with.
