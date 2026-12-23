# Editions: Full and Embedded

English | [简体中文](EDITIONS.zh-CN.md)

The same code can be compiled into different veers. The default is the full edition, the binary in the releases. Devices short of space and memory (small routers, industrial boxes) can leave out what they do not use and keep only the forwarding core and the plugins they need.

The default combination of the embedded edition has no web panel, no plugin host, no SQLite, no userspace forwarding, no site proxy and no XDP; only the kernel forwards, at TC. The plugins `wan_core`, `lan_core` and `pppoe_client` are linked straight into the main program, which gives a single statically linked executable.

```bash
scripts/build-edition.sh                                  # the default combination, for this host's architecture
scripts/build-edition.sh --arch arm64 --plugins "wan_core lan_core qos"
scripts/build-edition.sh --webui                          # with the panel as well
scripts/build-edition.sh --userspace-forward --sites      # with userspace forwarding and sites as well
```

`scripts/build-edition.sh --help` lists all options. It needs the same tools as `release.sh`: Rust, cargo-zigbuild, zig, and clang to compile the eBPF programs.

`veer version` states how the binary differs from the full edition; the full edition does not print this line:

```text
  edition:        no webui, no plugin host, no userspace forwarding, no sites, no XDP, file store, plugins lan_core pppoe_client wan_core
```

## Switches

They are Cargo features of `crates/veer`. The full edition is the default, `webui,net-api,plugin-host,store-sqlite,userspace-forward,sites,xdp,managed-net`.

| feature | Default | Without it |
|---|---|---|
| `webui` | on | No panel files; `/` returns 404. The management API, sign-in, HTTPS and the `veer` commands work as usual. Linked plugins have no pages either |
| `net-api` | on | No management API over TCP: Veer listens on no port of its own, `web_bind`, `web_port` and `web_tls` are not used, and there is no HTTPS, sign-in or session. It is managed by root on the host with the `veer` commands through the local socket `api.sock`, see [Without the network API](#without-the-network-api). `webui` needs it and turns it on |
| `plugin-host` | on | External plugins cannot be installed, updated or loaded: `plugins_dir` is not read, there is no plugin worker program, the installation APIs return 501 on the local socket (over TCP 403, as in every build), and `veer plugin` has only the management commands (`list`, `enable`, `action` and so on) |
| `userspace-forward` | on | No userspace forwarding processes; rules and port ranges are forwarded by the kernel only, see [Forwarding in the kernel only](#forwarding-in-the-kernel-only) |
| `sites` | on | No HTTP, TLS and QUIC proxy for sites, see [Without sites](#without-sites) |
| `xdp` | on | No XDP engine and no plugin hooks at XDP; the kernel dataplane runs at TC, see [Without XDP](#without-xdp). `plugin-firewall` turns it on |
| `managed-net` | on | No managed networks, reservations or IPv6 assignments, and so no DHCPv4, DHCPv6 or router advertisement server of Veer's own, see [Without managed networks](#without-managed-networks). `plugin-lan-core` turns it on |
| `store-sqlite` | on | No SQLite. `store-fs` must be used instead |
| `store-fs` | off | A file store in place of SQLite; with both on, SQLite is used |
| `plugin-<id>` | off | Links this plugin into the main program, for example `plugin-wan-core`. Each of the 13 plugins under `plugins/` has its switch, independent of the others |

With cargo directly:

```bash
cargo zigbuild --profile embedded --target x86_64-unknown-linux-musl -p veer \
  --no-default-features --features store-fs,plugin-wan-core,plugin-lan-core,plugin-pppoe-client
```

The binary is then in `target/x86_64-unknown-linux-musl/embedded/`; `--release` instead of `--profile embedded` gives the release profile, see [Build profile](#build-profile). The eBPF objects have to be compiled first (`scripts/build-ebpf.sh`, `plugins/<id>/build.sh`); cargo warns when they are missing. `VEER_EBPF_LINE_INFO=0` removes the source line numbers from the core eBPF objects, which makes the binary 5 MB smaller and the programs take less kernel memory; in return, verifier errors no longer come with source lines. `build-edition.sh` does this by default, and `--line-info` keeps the line numbers. `VEER_PLUGINS_SOURCE_DIR` sets where the manifests and objects of plugins are read from, the repository's `plugins/` by default. Do not compile a veer with `plugin-<id>` and the plugin's own `.so` in the same cargo command: the former makes the plugin stop exporting the entry points the `.so` needs.

## Forwarding in the kernel only

In the full edition, a userspace process takes over rules the kernel cannot forward. Without `userspace-forward` there is no such way out:

- **Rules the kernel can never forward are refused when they are created, changed or enabled**, with the field named in the error: the `userspace` engine was chosen, the ingress or egress interface is missing, the inbound and target addresses are of different address families, or the target is an address of the host. The same applies to port ranges.
- **Other rules that cannot be forwarded show as errors**, for example when an interface was deleted or the kernel's tables have no room: `status` is `error`, `effective_engine` is `none` and `runtime_error` gives the reason. They are attached again automatically, within a few seconds after the interface or address comes back and within about 30 seconds after other reasons (such as a route) are gone. Other rules are not affected, and no process is started.
- **When the kernel's tables are nearly full, existing rules stay in the kernel.** The full edition moves some rules to userspace then; here that would cut their traffic, so they are not moved. Once the tables are full new connections fail while existing ones go on.
- `default_engine: userspace` in the configuration is treated as `auto`, with a note in the log.
- `veer --worker` and `veer --range-worker` (normally started by the daemon itself) end with an error.
- Outbound NAT, managed networks and the dataplane of plugins are in the kernel anyway and do not change.

## Without the network API

A build without `net-api` (`build-edition.sh --no-net-api`) serves the management API on the local socket `api.sock` in its directory only, where the peer is root on the host; the `veer` commands use it in every build. Nothing on the network can manage the device, and the code of HTTPS, the panel's certificate, sign-in and sessions is not in the binary.

- The start-up log says so, and that `web_bind`, `web_port` and `web_tls` are not used. A configuration that has them is still valid, and it still needs its API key, so that it works with every build; nothing checks the key.
- On the socket, `/api/auth/session`, `/api/auth/login`, `/api/auth/logout`, and `/api/settings/certificate` and `/api/settings/read-only-keys` with everything under them, return `501`; `veer tls` and `veer token create`, `list` and `revoke` end with an error. Everything else answers as in the full edition.
- Plugins keep `net.http`: requests to other hosts, HTTPS included, do not depend on this switch.

## Without sites

Without `sites`, `/api/sites` and everything under it return `501`, the panel hides the sites page, and `veer --shared-proxy` ends with an error. The management API, HTTPS and sign-in are not affected. Ports 80 and 443 can be used by ordinary rules.

The site proxy forwards by the Host of HTTP and the SNI of TLS and QUIC; it does not decrypt TLS or request certificates, so there is no TLS or ACME dependency of its own to remove. Its direct dependencies `aes` and `idna` are now optional with the switch, but the encryption of plugin secrets and the manifest checks use them too, so they are still in the binary. What is saved is the proxy's own code.

## Without XDP

Without `xdp` (`build-edition.sh` leaves it out unless `--xdp` is given) the binary has no XDP engine, no XDP plugin dispatcher and none of their eBPF objects. TC is the default engine of every edition, so the default configuration forwards the same way.

- `kernel_engine_order` is TC alone: an `xdp` in it is skipped, and `veer config check` says so. The settings page does not offer `kernel_engine_order` and `xdp_generic`, and the API refuses to change them (`409`).
- A plugin with an XDP hook is refused when it is installed or loaded: `dataplane.xdp_pipeline.v1`, `dataplane.xdp_tc_fallback.v1` and `dataplane.xdp_tc_egress.v1` are unavailable, with the reason. The firewall has XDP hooks, so linking it turns `xdp` on.
- `veer hot-restart check` looks at the TC engine only.
- XDP programs that a predecessor left attached (another build, or an order with `xdp`) are detached at the first reconcile, and their pinned state is dropped; their rules move to TC. A full build with an order without `xdp` does the same, so no XDP program is left forwarding with maps nobody updates.

Without it the default embedded edition is 0.46 MB smaller (17.27 MB, against 17.73 MB with `--xdp`).

## Without managed networks

Without `managed-net` there are no managed networks, reservations or IPv6 assignments, and the DHCPv4, DHCPv6 and router advertisement servers behind them (`veer-managednet`, `veer-netservice`) are not in the binary. Such a build suits a forwarder behind another router.

- `/api/managed-networks…`, `/api/managed-network-reservations…`, `/api/managed-network-reservation-candidates` and `/api/ipv6-assignments` return `501`, and so do `veer network`, `veer reservation` and `veer ipv6`. The panel hides both pages, and the devices page offers no fixed lease. `managed_network_auto_repair` is not offered either.
- A plugin with `dhcpv4_plans` or `ipv6_assignment_plans` is refused when it is installed or loaded. `lan_core` has them, so linking it turns `managed-net` on; the default embedded edition has it for that reason.
- Outbound NAT, port forwards, the devices list (from the neighbour table) and the plugins' egress targets are not affected.

Managed networks and assignments in the database stay there and are not looked at; they come back with a build that has the switch.

## Changing editions

Changing from an edition with userspace forwarding, sites or managed networks to one without loses no data: stored rules, sites, managed networks and assignments stay in the database. Rules forwarded by the kernel are not interrupted during a hot restart. Rules that were forwarded in userspace become errors and can be disabled or deleted; sites no longer work, and the start-up log says how many there are. Everything comes back when you return to the original edition. Both editions must use the same store, see [File storage](#file-storage).

## Build profile

`build-edition.sh` compiles with the Cargo profile `embedded` of the workspace's `Cargo.toml`: the release profile with `panic = "abort"`, and `opt-level = "z"` instead of `"s"`. `--unwind` uses the release profile, as the full edition does.

- **A panic ends the daemon.** A panic is a bug. With the release profile a panic in an API request or a plugin host method fails that request with an error and the daemon goes on; with `abort` the daemon ends, with the panic's message in its log. Run it under a service manager that starts it again, such as systemd with `Restart=always` or procd with `respawn`.
- **Smaller, and a little slower in user space.** Forwarding is eBPF in the kernel and is the same in all three builds. Measured on the test machine on 2026-12-21 (x86_64, kernel 6.12, the default combination; the builds in turn, five rounds, medians; memory after the requests and 100 port forwards):

| | `--unwind` (release) | `abort`, `opt-level = "s"` | `embedded` (`abort`, `"z"`) |
|---|---|---|---|
| Executable | 22.6 MB | 19.5 MB | 17.7 MB |
| Compressed with xz | 6.6 MB | 5.5 MB | 5.0 MB |
| Memory (PSS) | 22.7 MB | 21.0 MB | 19.3 MB |
| Writing a port forward | 23.7 ms | 23.0 ms | 25.5 ms |
| `GET /api/rules`, 100 rules | 1.12 ms | 1.11 ms | 1.27 ms |
| `GET /api/plugins` | 2.29 ms | 2.27 ms | 2.60 ms |
| `GET /api/kernel/runtime?refresh=1` | 3.98 ms | 4.05 ms | 4.16 ms |

The measurement is `scripts/edition-box/profile.py` (`run.sh profile`).

### eBPF objects as gzip

`--gzip-ebpf` stores the three eBPF objects in the executable as gzip; each engine build unpacks them and lets them go when it is done. It is off by default. Measured on the test machine (the default combination, `embedded` profile, `scripts/edition-box/run.sh`; the unpacking with `veer hot-restart check`, which unpacks each object twice):

| | Objects as they are | `--gzip-ebpf` |
|---|---|---|
| Executable | 17.7 MB | 15.1 MB |
| Compressed with xz | 5.0 MB | 5.3 MB |
| Memory (PSS) right after start | 17.1 MB | 14.8 MB |
| Building an engine | | 12 ms more, and 3.3 MB of memory while it runs |

It helps where the executable is stored as it is and memory is short. In a firmware image that is compressed anyway, such as squashfs with xz, it makes the image 0.3 MB larger, because xz compresses the objects better than gzip. The plain build's PSS includes the pages of the objects that the engine read from the file; the kernel can drop those when memory runs short.

## Size and memory

Measured on the test machine on 2026-12-19 with the release profile (x86_64, kernel 6.12; `--unwind` today, the `embedded` profile is smaller, see [Build profile](#build-profile)), both running `wan_core`, `lan_core` and `pppoe_client`, right after start and without rules:

| | Full edition | Embedded edition | Embedded edition with `--userspace-forward --sites` |
|---|---|---|---|
| Executable | 31.7 MB, plus three plugin libraries of 3.0 MB | 21.7 MB | 22.6 MB |
| Compressed with xz (without the plugin libraries) | 7.8 MB | 6.3 MB | 6.6 MB |
| Processes | 2 (the main program and the plugin worker) | 1 | 1 |
| Memory (PSS) | 31.1 MB | 19.7 MB | 20.4 MB |
| Of that, private memory | 4.2 MB | 2.9 MB | 3.0 MB |
| Idle CPU | 0.00% | 0.00% | 0.00% |

With about 160 port forwards the embedded edition takes 21.9 MB. Most of the PSS is pages of the executable itself that were read into memory, which the kernel can reclaim when memory is short. The kernel memory of the eBPF maps is not in the table and is the same for all three: on a host with less than 2 GiB of memory the flow and NAT maps of an engine start at 18 MiB (43 MiB once there are IPv6 rules) and grow by themselves to 73 MiB (172 MiB) at most. On Linux 6.6 and later they take 8 MiB at first (16 MiB with IPv6 rules) and then memory for each connection as it comes, see [Adaptive map capacity](README.md#adaptive-map-capacity). On a device with 512 MiB or less, `kernel_flows_map_limit` in `config.json` can hold them at a smaller size, for example `65536` for the size at the start; see [Adaptive map capacity](README.md#adaptive-map-capacity). The last column does not include forwarding processes and the site proxy: when a rule falls back to userspace or a site is enabled, they are processes of their own with memory of their own.

## Linked plugins

Linked plugins take the same way as installed ones: the same manifests, permission checks, actions, resources and API, and they look the same in `veer plugin list`. The differences are:

- **No process of their own.** The plugins run in threads of the main program, which saves the worker process. In return there are no cgroup limits and no process that could be ended on its own: a panic in a plugin is caught, but an error that crashes a process takes the whole veer with it. When a handler hangs, the host starts the plugin again, and the hung thread goes away only when it returns by itself.
- **Enabled by default.** In an edition without the plugin host, `plugins_enabled` and `plugins_dataplane_enabled` are `true` when left out; writing `false` still turns them off. In the full edition with `plugin-<id>` they are still off by default.
- **They can be replaced.** In the full edition, after a plugin with the same id is installed the installed one is used, and after it is removed the linked one is back.
- **Plugins that need external programs still need them**, for example sing-box or Mihomo for `vpn_core`. The main program itself acts as the process that looks after these programs.

## File storage

`store-fs` keeps all data in memory and writes it to one file, still named `forward.db`. Every commit appends a record with a checksum and syncs it to disk; when the power fails halfway through a write, the next start drops the incomplete record. The file is compacted automatically when it grows. It implements the part of SQL that veer uses, and the same set of tests runs on both stores and compares the results.

- Its file and SQLite's **cannot be exchanged**. Opening the `forward.db` of one store with the other ends with an error and does not change the file. When changing editions, configure again, or export the configuration first and import it. A backup from `veer backup create` holds this file as it is, so it too can be restored only by a build with the same store.
- All data stays in memory, so fewer plugin logs and audit records are kept: 500 log lines per plugin and 4000 in total (5000 and 50000 with SQLite), and 1000 audit records (10000 with SQLite).
- As with SQLite, the daemon and the `veer` commands can have it open at the same time, and writes are made one after another.

## Installation

`deploy.sh` and `bootstrap.sh` are for the full edition only; do not install a trimmed binary with them. The embedded edition is a single file: put it into `/opt/veer`, with a minimal `config.json` next to it, and start it from that directory:

```json
{
  "web_bind": "127.0.0.1",
  "web_port": 8080,
  "api_key": "replace with a long random string"
}
```

```bash
cd /opt/veer && ./veer --config config.json
```

`forward.db` is written to the directory it is started in. Without the panel, configure it through the [management API](API.md) or with the `veer` commands on the host, such as `veer plugin list` and `veer plugin record-set`; add `--install-dir` to the command when the directory is another one. A build without the network API is configured only with the `veer` commands; it does not answer `/readyz` over HTTP either, so a service manager that checks the daemon uses `veer api /readyz`.
