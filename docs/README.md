# Veer User Guide

English | [简体中文](README.zh-CN.md)

Veer is a programmable Linux network forwarder for virtual machine hosts and secondary routers. It is written in Rust and has a built-in Web UI, management API, SQLite persistence and a Linux kernel dataplane, so port forwards, shared sites, port ranges, egress NAT, managed networks, IPv6 assignment and runtime diagnostics are all managed by one service. Optional sandboxed plugins add PPPoE dial-up, VPN exits and LAN/WAN orchestration on top.

The API for developers is described in [API.md](API.md), the security boundaries in [Security recommendations](#security-recommendations). All source build, script and test commands below are run from the repository root.

## One-command deployment

On a Linux server the bootstrap script is the recommended way. Open a root shell first (for example with `sudo -i`) and make sure the host is running systemd or OpenRC; in a container or chroot without a working service manager the deployment cannot be completed:

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/Unicode01/veer/refs/heads/main/bootstrap.sh)
```

If GitHub Raw cannot be reached:

```bash
tmpdir="$(mktemp -d)" && \
curl -fsSL https://codeload.github.com/Unicode01/veer/tar.gz/refs/heads/main | tar -xzf - --strip-components=1 -C "$tmpdir" && \
bash "$tmpdir/bootstrap.sh"
```

Alpine's default shell is ash. For a first installation, get Bash, curl and certificates ready, then use an entry that does not depend on process substitution:

```sh
apk add --no-cache bash curl ca-certificates
bootstrap_file="$(mktemp)" && \
curl -fsSL https://raw.githubusercontent.com/Unicode01/veer/refs/heads/main/bootstrap.sh -o "$bootstrap_file" && \
bash "$bootstrap_file"
rm -f -- "$bootstrap_file"
```

Common deployment parameters:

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

`WEB_BIND=0.0.0.0` makes the management interface accept remote connections. New installations use HTTPS for it by default (`web_tls: true`, self-signed certificate). Upgrading keeps an existing installation as it is: if `config.json` has no `web_tls`, it is written as `false` and plain HTTP stays in use; redeploy with `WEB_TLS=true`, or change the configuration and restart, to turn HTTPS on, and use `WEB_TLS=false` to turn it off. Use a plain HTTP management interface only inside a trusted management network or a VPN. See "HTTPS for the management interface" below. In a new installation `config.json` keeps only the SHA-256 of the API Key (`api_key_sha256`); the key itself is shown once in the terminal at the end of the first installation, so save it then. Without a terminal (automated deployment, for example) it is not shown; `veer token reset` makes a new one. Upgrading keeps the key and the way it is written, moves a `web_token` of earlier versions to `api_key` and drops the retired `plugin_admin_token`; see "Keeping only the SHA-256 of the API Key" below. `WEB_AUTH_REALMS` selects the ways to sign in on the web page: new installations default to `system,token` (an administrator account of the host, or the API Key), an upgrade keeps what is set and writes `token` where nothing was; see "Web sign-in" below. For a new configuration that does not listen on loopback, for a first change from loopback to a remote address, and for an explicit key change while listening remotely, `deploy.sh` requires the API Key (`API_KEY`; `WEB_TOKEN` is still accepted as its former name) to have at least 24 characters; the random 32 character key made by the one-command deployment satisfies this. To stay compatible with existing and hand-managed configurations, Veer itself only logs a security warning about a short key on a remote listener and does not refuse to start. Plan to rotate such a key, but do not replace it without updating WHMCS and other API clients at the same time.

By default `bootstrap.sh` downloads `veer-linux-<arch>.tar.gz` for the host's architecture from the latest [GitHub Release](https://github.com/Unicode01/veer/releases), checks it against `sha256sums.txt` of the same release, and installs or hot-updates with the `deploy.sh` in the package. The target host needs only the runtime dependencies; Go, clang and Git are not installed. These variables control the way of installation:

- `VEER_VERSION`: the release tag to install, `latest` by default.
- `VEER_RELEASE_BASE_URL`: a mirror directory for hosts with restricted access to GitHub. It must offer both `sha256sums.txt` and `veer-linux-<arch>.tar.gz`, and is tried before GitHub.
- Fallback: with `VEER_VERSION=latest`, when there is no release yet or the download fails, `VEER_REF` (`main` by default) is built from source instead. If a version was given and its download fails, or a checksum does not match, the script stops with an error and does not fall back.
- `VEER_REF`: when set explicitly, that ref is built from source directly, as older versions did: install the build dependencies, fetch the source, run `release.sh`. On networks in mainland China, working rustup, crates.io and zig mirrors are preferred automatically.
- `VEER_INSTALL_MODE`: fixed to `release` or `source`, this turns the automatic choice above off.
- `VEER_INSTALL_RUST`: a source build needs Rust 1.88+, the rustup target of the architecture, cargo-zigbuild and zig to compile the plugin worker and the plugins. When something is missing the default is `ask`: the script lists the missing parts, the download size and the disk space in the terminal and asks; after a yes they are installed temporarily in the work directory (through the rsproxy.cn mirror on networks in mainland China) and removed with it at the end of the deployment, and a Rust already on the system is not touched. `1` installs without asking, and so does `ask` without a terminal. With `0`, or a no in the terminal, the script stops before building: Veer itself is written in Rust and cannot be built without these tools. A release installation (`VEER_INSTALL_MODE=release`) needs none of them.

Only the Veer core is installed by default; `VEER_INSTALL_PLUGINS=1` also installs the bundled stable plugins. `apt`, `dnf/yum`, `apk` and systemd/OpenRC are supported. Release binaries support the [optional kernel extension](KERNEL.md) but do not include a `.ko`; deploy with `VEER_BUILD_KERNEL_MODULE=1 VEER_INSTALL_KERNEL_MODULE=1` if you want it, and bootstrap uses the downloaded binary to build the module for the running kernel.

When upgrading from a `main` version from before the rename, `deploy.sh` moves the default directory `/opt/forward` to `/opt/veer`, switches the service to `veer.service`, and keeps `/opt/forward`, the binary name `forward` and `forward.service` as compatible entries. The existing `forward.db`, kernel state directory and configuration file are not renamed; the old `FORWARD_*` deployment variables still work, and `VEER_*` wins when both are set.

For a manual deployment, use a release package (it already contains `deploy.sh`, the configuration template and the plugin package):

```bash
curl -fLO https://github.com/Unicode01/veer/releases/latest/download/veer-linux-amd64.tar.gz
curl -fLO https://github.com/Unicode01/veer/releases/latest/download/sha256sums.txt
sha256sum -c --ignore-missing sha256sums.txt
tar -xzf veer-linux-amd64.tar.gz && cd veer-linux-amd64 && ./deploy.sh
```

Or build it yourself and upload it:

```bash
./release.sh amd64
scp veer-linux-amd64 deploy.sh config.example.json root@server:/tmp/
ssh root@server 'cd /tmp && chmod +x deploy.sh && ./deploy.sh'
```

If you need plugins, upload `veer-plugins.tar.gz` as well and deploy with `VEER_INSTALL_PLUGINS=1 ./deploy.sh`. Installing the plugin files and enabling a plugin are separate steps. Plugins are released together with the host: each upgrade updates every installed plugin that is in the plugin package to the version in the package (an installed version newer than the package's is kept). Plugins that were never installed are not added, and plugins that are not in the package (lab and third-party plugins) stay as they are.

Before an upgrade `deploy.sh` checks the installed plugins with the new binary (`veer plugin preflight`, read-only). New versions run native plugin libraries only: an old JavaScript plugin that is not in the package, a plugin without a library for this platform, or a new binary without the plugin worker (a build of your own without it) stops the deployment before any file is replaced, with the reasons listed. If you can do without those plugins, set `VEER_ALLOW_INCOMPATIBLE_PLUGINS=1` to go on.

On hosts with UFW, a new installation opens TCP `80` and `443`, and the panel port unless the panel listens only on this host. An upgrade leaves the UFW rules as they are; it opens the panel port only when that run changes the port, or makes a panel that listened only on this host reachable from others.

For devices short of space or memory you can compile a trimmed veer yourself: without the panel, the network API, the plugin host, SQLite, userspace forwarding, sites, XDP or managed networks, and with the plugins you need linked straight into the main program. See [Editions](EDITIONS.md).

The deployment links `/opt/veer/veer` to `/usr/local/bin/veer` by default, so you can then run `veer help`, `veer version`, `veer kfuncs status`, `veer tls fingerprint`, `veer config check`, `veer backup create` and `veer plugin ...` directly. An existing regular file of that name is not overwritten, only warned about. `VEER_LINK_CLI=0` creates no link and removes the one made earlier for this installation; `VEER_CLI_LINK_DIR` selects another directory by absolute path. On RHEL-like systems sudo's `secure_path` does not contain `/usr/local/bin` by default; run the command in a root shell or write the full path. When there is no `forward.db` in the current directory, `plugin backup/restore` uses the database of the installation directory the executable is in and the `plugins_dir` of its configuration. An unknown subcommand ends with an error and never starts a second daemon by accident.

After the deployment the default address is:

```text
http://127.0.0.1:8080
```

Local probes:

```text
http://127.0.0.1:8080/healthz
http://127.0.0.1:8080/readyz
```

## Use cases

Veer suits a Linux host that is the default forwarder or the secondary router of its VMs and containers, and manages its ingress, its egress and the networks behind it in one place.

Typical cases:

- Host networks with Proxmox VE, KVM, Linux bridge, veth/tap and the like
- Public ports and port ranges forwarded to VMs or containers
- Several VMs sharing the host's TCP `80/443`, and optionally QUIC/HTTP/3 on UDP `443`, routed to their backends by domain
- IPv4 DHCP, fixed reservations, IPv6 assignment and egress NAT for a bridge behind the host
- Forwarding on the `userspace / TC / XDP` dataplanes with automatic fallback
- A secondary router: PPPoE dial-up, WireGuard / Mihomo / sing-box exits and LAN/WAN orchestration through optional plugins

## Features

Core features:

- Single port forwards: TCP, UDP, TCP+UDP
- Shared sites: one HTTP/HTTPS entry, optionally QUIC/HTTP/3, forwarded to different backends by domain
- Port ranges: a contiguous range of ports mapped to one backend
- Egress NAT: outbound NAT managed by parent interface, child interface, outgoing interface and source address; a single child interface can override its parent's default exit per protocol, the others keep inheriting it
- Managed networks: create a bridge or manage an existing bridge, with IPv4 DHCP, reservations and automatic egress NAT
- IPv6 assignment: hand out a `/128` or `/64` to an interface
- Diagnostics page: kernel runtime, worker state, and statistics of rules, sites, ranges and egress NAT (including the exits of plugins)
- Settings page, in sub-tabs: the common settings of `config.json` (panel access, dataplane, plugins) with the rest folded under Advanced, saved together and applied by a restart from the page where needed; full backups and restores; the certificate of the panel; the version with its maintenance commands; and the page the panel opens on

Around them:

- Web UI and Bearer token API
- Configuration and state kept in SQLite
- Hot reload and draining of workers
- Hot updates, state observation and recovery for the TC/XDP kernel dataplanes
- A plugin system: native control planes (shared libraries with a C ABI, Rust SDK) run in plugin worker processes, the dataplane supports a TC pipeline, an XDP dispatcher and native Netfilter hooks; signed plugin packages, TUF repositories, atomic installation and rollback
- A WHMCS addon

QUIC for shared sites is off by default. When it is on, Veer listens on UDP `443` of the same entry IP, reads the TLS SNI from QUIC v1/v2 Initial packets and forwards the original datagrams to `backend_https_port`; Veer does not terminate TLS and does not verify certificates for the backend. `deploy.sh` does not open UDP `443` for this optional feature. Before turning it on, make sure that the firewall allows the port, that the backend offers QUIC/HTTP/3 on the same port, and that no ordinary UDP rule or port range occupies the listen address. With UFW you can run:

```bash
ufw allow 443/udp
```

An actual SNI hidden by ECH, QUIC connection migration, and rotation of unknown CIDs when one client endpoint carries several connections are not supported at present.

With plain HTTP, every keep-alive request has its Host checked again and the forwarding headers sent by the client removed; streamed responses and Upgrade are supported. With HTTPS a ClientHello may span several TLS records, but the routing buffer is limited to 64 KiB in total and a single record to 16 KiB.

## Recommended deployment

For production:

- Run on Linux
- Keep the management interface bound to `127.0.0.1`, the default
- Prefer `TC` as the kernel dataplane
- The default `kernel_engine_order` is `["tc"]`
- Add `XDP` explicitly, and only after it has been verified on the target topology

A typical topology of a VM host:

```text
Internet
  |
  | 203.0.113.10
  |
Host
  ├─ eth0              uplink / public interface
  └─ vmbr0             downlink / VM bridge, 198.51.100.1/24
       ├─ VM-A         198.51.100.10
       └─ VM-B         198.51.100.20
```

A typical rule:

```text
in_interface  = eth0
in_ip         = 203.0.113.10
in_port       = 2222
out_interface = vmbr0
out_ip        = 198.51.100.10
out_port      = 22
protocol      = tcp
```

A typical egress NAT:

```text
parent_interface = vmbr0
child_interface  = tap100i0
out_interface    = eth0
out_source_ip    = 203.0.113.10
protocol         = tcp+udp+icmp
nat_type         = symmetric
```

## Local development

Run it locally:

```bash
cp config.example.json config.json
```

PowerShell:

```powershell
Copy-Item config.example.json config.json
```

Edit `config.json`:

- `api_key` must be a real random value
- `change-me-to-a-secure-api-key` cannot be kept
- To keep no plain text in the configuration, use `api_key_sha256` instead (see "Keeping only the SHA-256 of the API Key" below)

Start it (run `sh scripts/build-all-ebpf.sh` first to build the eBPF objects to embed and the plugin worker for this host):

```bash
cargo run --release -p veer
```

Open:

```text
http://127.0.0.1:8080
```

API authentication:

```text
Authorization: Bearer <api_key>
```

Sign in on the web page with the API Key, or with an administrator account of the host after adding `system` to `web_auth_realms` (see "Web sign-in" below).

### Source map

| Path | What is there |
| --- | --- |
| `internal/app/web` | The panel: plain HTML, CSS and JavaScript without a build step, embedded in the executable. `js/plugins.js` also holds the bridge to the pages of the plugins |
| `internal/app/web_test`, `internal/app/web_e2e` | Tests of the panel: `npm run test:web`, and in a browser with a simulated API `npm run test:web:e2e` |
| `internal/app/ebpf` | The C sources of the core dataplane (TC, XDP) and of the smaller eBPF programs veer embeds |
| `internal/app/pluginworker` | Build output: the plugin workers to embed |
| `crates/veer`, `crates/veer-app` | The executable, and nearly all of the daemon: configuration, API and sign-in, `veer` commands, kernel and userspace dataplane, plugin host |
| `crates/veer-*` | What the daemon is built on, among others `veer-ebpf` (loads eBPF programs), `veer-store` (database), `veer-managednet` (managed networks), `veer-netservice` (DHCP and router advertisements) and `veer-sys` (netlink and other system calls) |
| `plugins/<id>` | A bundled plugin: manifest `plugin.json`, control plane in `src`, page in `ui`, and `*.bpf.c` where it has a dataplane of its own |
| `sdk/` | The plugin SDK: Rust crate, C header, plugin worker, API contract and types of the page bridge. See [PLUGIN.md](PLUGIN.md), and [PLUGIN-AI.md](PLUGIN-AI.md) for AI coding models |
| `kernel/veer_kfuncs` | The optional kernel extension, see [KERNEL.md](KERNEL.md) |
| `release.sh`, `bootstrap.sh`, `deploy.sh` | The release build, the one-command deployment, and the installation it runs |
| `scripts/` | Parts of the build, packaging and release checks; the `*-box` directories hold tests for a Linux test machine, `router-bench/` compares Veer with other routers there |
| `third_party/` | Two Rust crates with small patches of our own |
| `whmcs/forward` | The WHMCS addon |

`internal/app` held most of the code of the former Go version, and the directories above were left there when that code was removed. `ebpf` has to stay for now: CI still runs that version's test driver, which looks for the eBPF objects under this path. Many comments in the Rust code name the Go file they were ported from, such as `internal/app/api.go`; those files are in the history: `git show d136a63:internal/app/api.go`.

## Configuration

The complete example is in [config.example.json](../config.example.json). This guide no longer repeats the whole JSON, so that the example and the actual defaults cannot drift apart.

You can check a changed configuration before restarting: `veer config check` (or `--config FILE`) reads it the way the daemon does, without changing the file or the running service. If the daemon could not start with it, also because the certificate named for the panel is missing or does not fit its key, the command ends with an error. A relative certificate path is looked for in the directory of the binary, then beside the file; with `--install-dir` only in that directory. If it could start but something in it has no effect, each such item is listed: a misspelled setting (with the closest known name), an engine name that does not exist, a number out of range that is replaced. The daemon also writes these to its log at start (`config: …`). Settings left by earlier versions that no longer do anything (such as `plugins_isolation`) are listed only by the check command; they can be deleted, and the script drops them on the next deployment.

Main settings:

- `web_bind`: the address the Web UI and API listen on, `127.0.0.1` by default
- `web_ui_enabled`: whether the static Web UI is served; when off, `/api/*`, `/metrics`, `/debug/pprof/`, `/healthz` and `/readyz` remain
- `web_port`: the port to listen on
- `api_key`: the API Key: the Bearer token of the API, the key for signing in on the web page, and enough for every operation, plugin administration included. Configurations of earlier versions call it `web_token`; that still loads, and the next deployment or `veer token hash` renames it
- `api_key_sha256`: instead of `api_key`, keeps only the key's SHA-256 (64 hexadecimal digits); use either this or `api_key`, see "Keeping only the SHA-256 of the API Key" below
- `web_auth_realms`: the ways to sign in on the web page, `system` (accounts of the host) and/or `token` (the API Key); without this setting only `token`. `deploy.sh` writes `["system", "token"]` in new installations, see "Web sign-in" below
- `web_session_idle_minutes` / `web_session_max_hours`: the idle timeout of a web session (30 minutes by default, 1–1440) and its longest life (12 hours by default, 1–720)
- `web_admin_groups`: the groups whose members may sign in with a system account besides uid 0, `["sudo", "wheel"]` by default; `[]` allows uid 0 only
- `web_root_login`: whether uid 0 accounts may sign in directly, `true` by default
- `web_trusted_proxies`: addresses or networks of trusted reverse proxies (such as `["127.0.0.1", "10.0.0.0/24"]`). `X-Forwarded-For`, `X-Forwarded-Proto` and `X-Forwarded-Host` are believed only in requests from these addresses
- `default_engine`: `auto`, `userspace`, `kernel`
- `kernel_engine_order`: the order in which the Linux kernel engines are tried; `["tc"]` when left out
- `max_workers`: the number of userspace forwarding processes; `0` (the default) uses the number of CPU cores, at least 3. Rules and port ranges each get a share, and a process is started only for rules that really need userspace forwarding
- `drain_timeout_hours`: how long at most an old userspace forwarding process is kept for its existing connections after a configuration change, 24 hours by default; it exits earlier once they have all ended
- `managed_network_auto_repair`: automatic repair of managed networks after a link change
- `plugins_enabled`: whether external plugins are scanned and run; off by default, and the control planes of external plugins start only after it is set to `true` by hand. The built-in `veer_core` is always visible
- `plugins_dataplane_enabled`: whether external plugins may enter the dataplane; off by default. When on, forward/reply TC chains ordered by priority around `Veer Core`, the XDP dispatcher and native Netfilter hooks are available
- `plugins_min_sandbox_level`: the resource limits required for the processes plugins run (`process.start`): `none`, `minimal`, `partial` or `full`; `full` by default, which refuses to start a process when no cgroup limits can be set up
- `plugins_remote_install_enabled`: retired. Plugins are installed, updated, rolled back and removed only on the host with `veer plugin`, whatever it says; older files that set it still load, and `veer config check` warns while it is `true`
- `plugins_require_signed_packages`: whether plugin packages need an Ed25519 signature that can be verified on its own; on by default. A publisher seen for the first time can be confirmed in the review of `veer plugin install`, so no trust list has to be kept beforehand; in a development environment it can be turned off, after which unsigned packages can be approved
- `plugins_max_installed` / `plugins_max_staged` / `plugins_storage_limit_mb`: the limits on installed plugins, staged plugins and the total persistent state of plugins; `plugins_repository_refresh_minutes` sets how often the TUF metadata is refreshed in the background while plugins are enabled
- With `plugins_enabled=true`, `lab` / `preview` / `stable` plugins can run their control scripts; entering the external dataplane (TC/XDP/Netfilter) also needs `plugins_dataplane_enabled`; `deprecated` plugins are always disabled
- `plugins_dir`: the runtime plugin directory, `plugins` by default
- `kernel_rules_map_limit`: the capacity of the kernel rule map, `0` means adaptive
- `kernel_flows_map_limit`: the capacity of the kernel flow map, `0` means adaptive: it starts by the host's memory, and grows with the number of rules and live connections up to a limit that depends on the memory too, see "Adaptive map capacity" below. A configured capacity is used as it is, whatever the memory
- `kernel_tcp_established_idle_timeout_seconds`: the idle timeout of established TCP flows in the kernel; `0` chooses it from the highest utilization of the IPv4/IPv6 flow maps, a positive number is a fixed number of seconds. Automatic means 6 hours / 1 hour / 10 minutes at 50% / 70% / 85% utilization and 24 hours at low load; it goes back at 45% / 65% / 80%, so that it does not flap at a threshold
- `kernel_nat_ports_map_limit`: the capacity of the kernel NAT port map, `0` means adaptive: half of the flow map's capacity. Every NAT mapping belongs to a connection with two entries in the flow map (forward and reply), so half the capacity holds every connection the flow map can take, and the flow map always fills up first. If `kernel_flows_map_limit` is configured above the adaptive limit of the host, the NAT map grows only to that limit by itself, so configure both
- `kernel_nat_port_min` / `kernel_nat_port_max`: the port pool of kernel full NAT and egress NAT, 20000–65535 by default. The NAT address is the host's own address. If NAT also used the ephemeral ports of the host's own connections (`net.ipv4.ip_local_port_range`, 32768–60999 by default on Linux), replies would be taken for NAT replies and handed to an internal host (the reply side of full cone does not look at the peer), and the host's connection could only time out. So at start kernel NAT removes the host's ephemeral range from the pool and uses the larger part that is left, 20000–32767 with the defaults; `nat_port_min` / `nat_port_max` of the TC/XDP engines in the runtime view show the actual range. A pool that lies entirely inside the ephemeral range is used as configured, with a warning in the log. The ephemeral range is read only at start, so restart Veer after changing it. If you need more NAT ports, shrink the host's ephemeral range or configure a pool outside it
  - Ports are shared by peer: symmetric egress NAT and port forwards that are not transparent (full NAT) occupy NAT ports by five-tuple, like Linux nf_nat, so one port serves mappings to different peers at the same time (for egress NAT the peer is the destination address and port, for a port forward it is the backend). The size of the pool is therefore the number of ports used first for "one and the same peer" per NAT address and protocol, 12768 with the defaults, and not a limit on all mappings together
  - When the pool is used up for one peer, IPv4 TCP and UDP connections of these two kinds of NAT use ports outside the pool, like Linux nf_nat. First the client's own source port is kept, provided that it is not below 1024 and that the host has no socket that would receive packets from this peer to that port (a connection, a listener or a UDP socket bound to the port). If that is not possible (for example because the source port is itself in the pool and taken), 16 ports (8 in the XDP engine) not below 1024 above or below the pool (the side with more ports, 32768–65535 by default) are tried in order, from a position chosen by the connection's hash, and the first one that is free and not used by a host socket is taken. Only when all of this fails is the connection dropped. So concurrent connections to one peer no longer stop at the size of the pool, and the same is true for a single port forward rule (which has only one backend). The price is that most of these ports lie in the host's ephemeral range: while such a mapping exists, replies to a connection of the host itself that happens to use the same port to the same peer, or to a socket bound to the exit interface (`SO_BINDTODEVICE`, invisible to the lookup), are taken by the mapping. This happens only once the pool is used up; full cone does not do it
  - A full cone mapping is open to every peer and still owns its port alone: a port with shared mappings is never given to full cone. When the last shared mapping on a port has ended, the maintenance task first marks the port as being reclaimed and deletes the record only if the next round still finds no mapping; after that the port can go to full cone. Since connections to other peers may use a full cone mapping as well, it does not end with the TCP connection that made it, but about 60 seconds after its last packet once a connection through it was closed (at least 4 minutes when only the client has closed), and otherwise after the usual idle time. With the default pool one full cone exit therefore carries about 200 new TCP connections per second for long; enlarge the pool if you need more
  - A shared mapping ends with its TCP connection, at once when both ends have closed it or the server refuses it. A reset ends an open connection at once only when it comes from the client of an egress NAT. The senders of all other resets can be forged from the Internet, and Veer does not check sequence numbers, which the two ends do: after such a reset the connection goes on as soon as the end that the reset names as its sender sends another packet; until then it is removed once it has been quiet for about 60 seconds. A connection that was really reset keeps its port and counts as active for that long, for port forwards (transparent and IPv6 ones too) as for egress NAT. With the default pool this is enough for about 200 connections per second to one backend that end with a reset; with more, the pool is used up as described above
  - `kernel_nat_ports_map_limit` sets the capacity of both the port record table and the shared mapping table; a shared mapping takes one entry per connection. `nat_map_entries` in the runtime view counts the mappings (ports owned alone plus shared mappings), see the API document
  - When downgrading to an old version that does not know shared ports (a hot restart back to it), the old version's orphan cleanup deletes the records of shared ports and may then give a port that still has shared mappings to full cone. Until those shared connections have ended, replies to a full cone mapping that talks to the same peer may be handed to a shared connection. Established connections themselves are not affected
- `kernel_ipv6_maps`: whether the kernel's IPv6 rule, flow and NAT maps (`rules_v6`, `flows_v6`, `nat_ports_v6`, `nat_peers_v6`) are created at full capacity from the start, `false` by default (on demand). When off, the TC and XDP engines each create these maps as one-entry placeholders while there are no IPv6 rules, which saves memory, and the periodic maintenance walks only the IPv4 maps. When the first IPv6 rule arrives the engine is rebuilt once with IPv6 maps of the normal capacity, without restarting the daemon, and established IPv4 connections are kept (see [KERNEL.md](KERNEL.md#ipv6-maps-on-demand) for the process). With `true` the IPv6 maps always have the full capacity (the old behaviour). Read at start
- `kernel_maps_preallocate`: whether the kernel flow and NAT maps reserve the memory of all their entries when they are created, `false` by default. When off, on Linux 6.6 and later they take the memory of an entry only when a connection adds it and are created at once at the largest size of the host's memory tier, see "Adaptive map capacity" below; older kernels always reserve it. `true` keeps the way of earlier versions. Read at start
- `kernel_receive_steering`: whether packets received on ports with too few receive queues are spread over the CPUs, `false` by default, see "Spreading received packets over the CPUs" below. Read at start
- `kernel_tc_flow_cache`: the TC flow cache, on by default; `false` can make sense when almost all traffic is short connections, see the trade-offs in the Dataplane section below
- `xdp_generic`: allows XDP programs (the XDP forwarding engine and XDP plugins) to attach in generic mode when the network driver has no native XDP, on by default; `false` allows native mode only. The entry of the same name in an old configuration's `experimental_features` no longer has any effect, and the deployment script deletes it
- `device_table`: the device table, off by default. When on, the TC dataplane counts, limits and blocks traffic per LAN device (MAC address); the API is in [API.md](API.md#11-device-table), the design in [DEVICES.md](DEVICES.md). Read at start, so a change needs a restart (a hot restart is enough)
- `tcp_latency`: whether the TC dataplane times the TCP handshakes of connections that go out through egress NAT, per exit and per device, `false` by default, see "How long connections take to open" below. Read at start
- `web_tls`: HTTPS for the management interface; `deploy.sh` writes `true` in new installations. Without the setting it counts as `false`, so configurations from before an upgrade go on with plain HTTP. `web_tls_cert_file` / `web_tls_key_file`: your own certificate and private key (PEM, relative paths start at the installation directory); set both or neither, and without them a self-signed certificate is used. See "HTTPS for the management interface" below
- `experimental_features`: switches for experimental features; keep them all off by default and turn one on only after verifying it

## HTTPS for the management interface

With `web_tls` set to `true`, the management port accepts both HTTPS and plain HTTP and tells them apart by the first byte of the connection:

- HTTPS is open to every client, with HTTP/2 and TLS 1.2 as the minimum.
- Plain HTTP serves only connections made by the host itself (loopback addresses, or a source that is one of the host's own addresses), so the `/readyz` probe of `deploy.sh`, a WHMCS on the host and a reverse proxy on the host need no change.
- A relay on the host makes remote clients look local, so these local requests are treated as remote too (except `/healthz` and `/readyz` without a token):
  - Requests with forwarding headers (`Forwarded`, `X-Forwarded-*`, `X-Real-IP`), unless the forwarder declares that the client used HTTPS (`X-Forwarded-Proto: https`, or `proto=https` in `Forwarded`). A reverse proxy on the host that terminates TLS works as usual; plain requests that come through the HTTP route of a Veer site are not served.
  - Every plain request from the host while Veer itself has an enabled TCP rule or port range that forwards to the management port (with a local address as its target): forwarding only moves bytes, so the management interface cannot tell which connection comes from outside. Local clients must then use `https://` as well; the log names the rule.
- Remote plain requests: GET/HEAD are redirected to https with 308, everything else gets 400, so that no token is accepted in plain text over the network. The redirect uses a Host only if the certificate covers it; otherwise it goes to the address the client actually connected to, and if that is a loopback address there is no redirect but a 400.

Without `web_tls_cert_file`, Veer makes a self-signed certificate in `tls/` of the installation directory at its first start (ECDSA P-384, SHA-384 signature, valid for 10 years, private key 0600). It covers localhost, the loopback addresses, the host name, `web_bind` and the addresses of the interfaces at that time. The certificate then stays the same, and so does its fingerprint across restarts and upgrades, so clients can pin it. It is made again, with a new fingerprint, only when it has expired, the file is damaged or `veer tls regenerate` is run. Browsers warn about the untrusted certificate on the first visit; compare it with the SHA-256 fingerprint from `veer tls fingerprint` (also printed at the end of the deployment) before going on. Remote API clients such as WHMCS use the `https://` address; with a self-signed certificate, turn on their option to skip certificate verification or import the certificate into their trust store.

Self-signed certificates made before December 2026 are ECDSA P-256. An upgrade does not replace them (that would change the fingerprint), but the start-up log mentions it. To change to P-384, run `veer tls regenerate`, restart the service, and accept or pin the new fingerprint in browsers and clients. Background: in December 2026 the NSA reduced its recommended curves to P-384 and P-521, and from 2027-03-15 Chrome no longer trusts CA keys on P-256 and recommends that servers replace their own keys too. The new certificates work with older versions as well (including v0.4.2).

The TLS key exchange of the management interface offers only X25519MLKEM768 (a hybrid of X25519 and ML-KEM-768 that resists "record now, decrypt later") and P-384. Major browsers, Go 1.24 and later and OpenSSL 3.5 and later use the hybrid; any other client can connect if it supports P-384 (with one more round trip under TLS 1.3). Clients that support only X25519 or P-256 cannot connect.

For your own certificate (issued through ACME, for example) set `web_tls_cert_file` and `web_tls_key_file`. After the files change, the new certificate is used within about 30 seconds without a restart. When the chain contains an ECDSA P-256 key, the log says so at start and when the certificate changes: if the issuing CA uses a P-256 key, Chrome will block it from 2027-03-15, so use a CA with a P-384 or RSA key (Let's Encrypt's ECDSA intermediates, for example, are P-384). `veer tls regenerate` is only for self-signed certificates and needs a restart of the service afterwards.

The Settings page of the WebUI shows the certificate in use (fingerprint, names, issuer, expiry), downloads it without its key, makes the self-signed certificate again and takes a certificate and key of your own as PEM. An uploaded pair is checked first: the key must belong to the certificate, which must be valid now and meant for servers. It is stored in `tls/` and entered as `web_tls_cert_file` and `web_tls_key_file`. Changes made there are used by new connections at once, without a restart.

## Web sign-in

The WebUI has two ways to sign in, chosen by `web_auth_realms`:

- **System account** (`system`): the account and password of the host, similar to `root@pam` in PVE; after signing in the identity is shown as `root@system` or `alice@system`.
- **API Key** (`token`): enter the API Key (the one in `api_key`, or the key that belongs to `api_key_sha256`); the identity is shown as `token`.

`deploy.sh` writes `["system", "token"]` in new installations; when upgrading an installation without this setting it writes `["token"]`, which behaves as before. To turn system accounts on, redeploy with `WEB_AUTH_REALMS=system,token`, or change the configuration and restart. Scripts and integrations call the API with `Authorization: Bearer <api_key>` and are not affected by the sign-in methods.

**System accounts**

- **Who can sign in:** accounts with uid 0 and members of `web_admin_groups` (`sudo` and `wheel` by default). Membership is decided by the member lists in `/etc/group` and by the account's primary group; sudoers is not parsed. `web_root_login: false` forbids uid 0 accounts to sign in directly, so administrators use their own accounts.
- **Connection:** a system account's password is accepted only over HTTPS (`web_tls`) or on a loopback connection of the host. With a reverse proxy in front, put its address into `web_trusted_proxies`; the proxy declares with `X-Forwarded-Proto: https` that the client used HTTPS, and gives the client's address in `X-Forwarded-For`. These headers are ignored from any source that is not on the list. Protecting the part between the proxy and Veer is up to whoever deploys it: keep both on one host or in a trusted network, and with `web_tls` on a remote proxy must connect to Veer over HTTPS. When a proxy on the host is not on the list, loopback requests with forwarding headers do not count as local; neither do local plain connections while one of Veer's own rules forwards the management port to the outside. When the conditions are not met, the sign-in page greys out "System account" and says why.
- **Reverse proxy on the same host:** a reverse proxy on the same host as Veer must do one of the following:
  - be listed in `web_trusted_proxies` and send `X-Forwarded-For` and `X-Forwarded-Proto`;
  - offer only HTTPS to clients and terminate TLS itself.

  A local proxy that offers plain HTTP to the outside and sends no forwarding headers (nginx, for example, does not add `X-Forwarded-For` by default) makes remote clients look like loopback connections to Veer, and system account passwords then cross the network in plain text. Veer cannot detect this; only the deployment can avoid it.
- **How passwords are checked:** the release is a static binary and does not link libpam. The daemon runs as root, reads `/etc/passwd`, `/etc/shadow` and `/etc/group` directly, and checks yescrypt (`$y$`, the default from Debian 12 / PVE 8 / Ubuntu 22.04 on), sha512-crypt (`$6$`), sha256-crypt (`$5$`), md5-crypt (`$1$`, common on OpenWrt) and bcrypt (`$2a$`, `$2b$`, `$2y$`) with a pure Rust implementation. Therefore:
  - Only local accounts in `/etc/shadow` can sign in; LDAP, SSSD and NIS accounts cannot.
  - Policies configured in PAM do not apply, including pam_faillock, pam_access, second-factor modules and password complexity rules.
  - Locked accounts (`passwd -l`, a hash that starts with `!` or `*`), accounts without a password (OpenWrt's root is one by default), accounts expired according to shadow (`chage -E`) and passwords that have expired or must be changed first (`passwd -e`) are all refused. The web page cannot change passwords; use `passwd` on the host.
- **RHEL family:** `/etc/shadow` has mode `0000`, and even root needs `CAP_DAC_READ_SEARCH` to read it. `deploy.sh` detects this and adds the capability to the service; it takes effect after a cold restart of the service. When the account files cannot be read, the log and the sign-in page say so.
- **Failed sign-ins:** whether the password is wrong, the account does not exist, is not an administrator or is locked, the browser always shows the same "wrong username or password"; the reason is written only to the Veer log (`journalctl -u veer`).

**Sessions**

After signing in the server sets a session cookie (HttpOnly, SameSite=Strict, and Secure over HTTPS), and the browser no longer stores the key. Browsers send that cookie to every port of the same host name, so open services you do not trust (a forwarded port, a site) under another name than the panel's; see [API.md](API.md#web-sign-in-and-sessions). A key stored in the browser by earlier versions is exchanged for a session and deleted when the panel is opened.

- **Life time:** a session ends after `web_session_idle_minutes` (30 by default) minutes without activity, or `web_session_max_hours` (12 by default) hours after signing in. The panel's automatic refresh does not count as activity.
- **Restarts:** sessions are signed with `auth/session.key` in the installation directory and stay valid across restarts and hot restarts. Deleting this file and restarting ends all sessions at once.
- **Invalidation:** signing out revokes the session. It also ends at once when a system account's password changes or the account is locked, expires or leaves the administrator groups, and, for API Key sessions, when the key is rotated.
- **Writes:** write requests with the cookie must carry the CSRF token given at sign-in, and their `Origin` is checked; see [API.md](API.md#web-sign-in-and-sessions).

**Keeping only the SHA-256 of the API Key**

`config.json` can do without the key itself and keep only its SHA-256 (64 hexadecimal digits): `api_key_sha256` instead of `api_key`, one of the two. Clients, WHMCS and the web sign-in still use the key itself; the server computes the SHA-256 of what it receives and compares. The hash in the configuration cannot be used as a key. The key made by the deployment script is 32 random letters and digits, for which SHA-256 is enough to prevent recovery from the hash. A key you choose yourself must be long and random enough, or it can be found by offline guessing once the configuration leaks.

- **New installations:** `deploy.sh` writes only the SHA-256; the key is shown once in the terminal at the end of the deployment.
- **Existing installations:** an upgrade keeps the way the key is written and does not convert it. To convert, run `veer token hash` on the host: it replaces the plain key in the configuration with its SHA-256. The key stays the same, so clients need no change; make sure it is saved somewhere else first, because the host no longer keeps it afterwards.
- **The key is lost or should be rotated:** `veer token reset` makes a new random key, keeps only its SHA-256 and prints it this one time; clients with the old key must change to the new one.
- Both commands change the `config.json` in the directory of `veer` by default (`--install-dir` and `--config` select another). They change only the key settings (a `web_token` of earlier versions is written as `api_key`, and a leftover plugin administrator token is deleted), keep everything else and its order, and take effect after `systemctl restart veer`. After either change, web sessions signed in with the key have to sign in again.
- This only keeps the key from leaking when `config.json` alone gets out (a pasted configuration, a screenshot, a configuration backup). In the same directory, `auth/session.key` signs the sessions and `*.veer-secrets.key` encrypts plugin secrets; they must be directly usable and cannot be replaced by hashes, so a backup of the whole installation directory is still sensitive data.
- Versions before the rename know the key only as `web_token` / `web_token_sha256`, and v0.4.2 and earlier know only `web_token`. Before downgrading, rename `api_key` back to `web_token` (or `api_key_sha256` to `web_token_sha256`); the automatic rollback of `deploy.sh` restores the old configuration by itself.

**Read-only keys**

Monitoring and scripts that only have to look do not need the API Key. `veer token create NAME` (or "Settings → General & access" in the panel) makes a key that reads status, statistics and configuration lists, `/metrics` included, and nothing else: it changes nothing, does not sign in to the panel, and gets neither backups nor plugin records. Each key has a name and is revoked on its own with `veer token revoke NAME`; `veer token list` shows them.

- The key is shown once, when it is made; the host keeps only its SHA-256, in `auth/read-only-keys.json`. Making and revoking takes effect at once, without a restart, and does not depend on the API Key.
- Read-only keys are in no backup. After moving to another host, make new ones.
- What it reads still shows the network (addresses, devices, rules). The exact list and the answers are in [API.md](API.md#read-only-keys).

**Read-only mode:** `veer readonly on` lets the panel and the API over the network read but not change anything (writes get `423`, and the panel shows "Read-only" in its lower left corner). To make changes, use `veer readonly off`, or `veer readonly off --for 30m` to open it for a while and have it restored automatically. The `veer` commands on the host are not affected. See [API.md](API.md#read-only-mode).

**Command line on the host:** the daemon offers `api.sock` in the installation directory, for root only. `veer rule|site|range|egress-nat|network|reservation|ipv6 list|show|add|update|delete|enable|disable`, `veer plugin list|enable|disable|action|logs|records`, `veer show ...`, `veer flows evict`, `veer drops` and the general `veer api [METHOD] PATH` all work through it and can do most of what the panel can. See [API.md](API.md#local-api-socket-and-command-line).

**Rate limits and logs:** failed web sign-ins and wrong Bearer tokens share one limit per client (10 per minute; per address for IPv4, per /64 prefix for IPv6), counted before the check, so concurrent requests cannot get around it; wrong read-only keys have a limit of their own. Successes, failures and sign-outs are logged in a format fail2ban can match (`auth: login failed client=<address> ...`); the log contains no passwords, and spaces, quotes and similar characters in user names are replaced. An example filter is in [API.md](API.md#logs).

## Backup and restore

The Settings page of the WebUI and the `veer backup` command save the whole configuration of a host in one file and put it back, on this host or on another. Both make the same file.

```bash
veer backup create                        # veer-backup-<host>-<time>.tar.gz in the current directory
veer backup create --include-secrets      # with tokens, plugin passwords and the panel's certificates
veer backup restore backup.tar.gz         # checks the file; applied when the service starts next
veer backup status                        # whether a restore waits, and how the last one ended
veer backup cancel                        # drops a waiting restore
```

- **What is in it:** `config.json`, a consistent copy of the database (taken while the daemon runs) and the files and state of the plugins. Plugin packages, the binary and the list of trusted publishers are not in it: restoring never installs code. Reinstall missing plugins afterwards; their data is there already. Read-only keys are never in it either, and a restore leaves those of this host as they are.
- **Keys are opt-in:** by default the API Key is cut out of `config.json`, the panel's certificates and the key of the plugin secrets stay out, and passwords saved by plugins are unreadable on another host. With `--include-secrets` (the checkbox in the panel) a restore on a new host needs nothing typed in again. Keep such a file like a password.
- **Nothing is replaced while Veer runs.** The panel first shows what a backup would change (rules, networks, plugins and versions, warnings such as another host or a newer version) and asks for confirmation. Then it saves the present state in `backups/` of the installation directory (the last three are kept, with keys, and can be downloaded or restored from the same page), checks and unpacks the backup, and restarts the service; the new state is put in place before the database is opened. If Veer does not come up with it twice in a row, the previous state is put back by itself, and `veer backup status` and the panel say why. A restore is a cold restart, so established connections are interrupted. On the command line the restore waits until you restart the service: rules, networks and plugin data changed in between are replaced as well and are not in the saved state, so restart soon.
- **What stays as it is on this host:** the address, port, sign-in, tokens and certificate of the panel, unless you choose to restore them too (`--panel-access`), the plugin directory and the installation policy of plugins, the logs and the audit log. The panel shows the address it will have, and does not take settings that would shut you out or whose port another program uses.
- **On a host with other interface names,** rules, networks and plugins still name those of the old host. Nothing renames them: correct them after the restore. Interfaces and addresses that were set up after the backup was made stay until the next reboot.
- **When Veer does not start any more,** stop the service and restore on the command line. `config.json` must be readable for that: `veer config check` says what is wrong with it, or put a file with just `{}` in its place and run `veer token reset`, which makes a new API Key (with `--panel-access` that of the backup replaces it). Such a file has no panel settings to keep, so without `--panel-access` the panel is at `127.0.0.1:8080` over HTTP afterwards. If the database is broken, move `forward.db`, `forward.db-wal` and `forward.db-shm` aside first: the restore then saves only the rest of the present state. Start the service afterwards.
- A backup is read only by builds with the same kind of store: SQLite, or the file store of the [embedded edition](EDITIONS.md).

## Dataplane

Veer has three main dataplanes:

- `userspace`: works almost everywhere and is the last fallback; [trimmed builds](EDITIONS.md) can leave it out and forward in the kernel only
- `tc`: the recommended main path in the Linux kernel at present
- `xdp`: a shorter path, but more sensitive to the network card, to bridge/veth/tap and to the attach mode

Choosing the engine:

- `default_engine = userspace`: everything runs in userspace
- `default_engine = kernel`: the kernel first, with fallback per rule when that fails
- `default_engine = auto`: choose an available path automatically
- On Linux the kernel engines are tried in the order of `kernel_engine_order`

Rules and port ranges the kernel cannot forward for the moment (because an interface was deleted, say, or the address of the backend has not been learned yet) are taken over by a userspace process first. They go back to the kernel automatically once the reason is gone: within a few seconds after an interface or address change, and within about 30 seconds for other reasons (routes, for example). The existing connections held by the userspace process are cut when this happens and use the kernel once they reconnect.

Userspace forwarding has per-process resource protection: on Linux the number of listeners and the number of TCP connections handled at once are each limited to `min(1024, RLIMIT_NOFILE / 8)`, which leaves file descriptors for backend connections and the control channel. TCP+UDP in a range takes two listeners per port. A kernel fallback that exceeds the budget reports an error and does not go on creating sockets. The kernel's flow capacity is not affected by this userspace limit.

Forwarding in the kernel usually needs:

- eBPF/TC/XDP support in the Linux kernel
- An ingress and an egress interface of the rule that can be resolved
- A reachable backend address and egress interface
- A usable source address for full NAT / egress NAT, or an explicit `out_source_ip`
- A rule type that the kernel path supports

Choosing between TC and XDP:

- `TC` fits hosts with bridge, tap, veth and PVE better
- `XDP` works, but should be verified separately on the target topology
- `xdp_generic` is on by default: the XDP forwarding engine prefers generic mode on veth and on bridge member ports and tries native mode first on other interfaces. When the XDP engine is used and the network card has no native XDP, it attaches in generic mode instead of falling back to TC. Set it to `false` to use XDP only on cards with native XDP
- `bridge_xdp` and the `kernel_tc_*` switches are experimental paths
- With `device_table` or `tcp_latency` on, egress NAT is not given to the XDP engine but falls back to TC (both exist only in the TC engine); the fallback reason in the runtime view says so
- When a transparent port forward falls back to TC, the XDP engine leaves the egress NAT of the interface its backend is behind to TC as well: the backend answers the visitor's address, and an XDP egress NAT that does not know the connection would drop the reply

The device table (`device_table: true`): the TC dataplane tells the Internet traffic of the LAN's devices apart by MAC address, IPv4 through egress NAT and IPv6 routed by the kernel. For each device it counts bytes, packets and drops for upload and download separately, and it can limit the rate of each (packets above it are dropped) or block the device altogether. The LAN interfaces are the `parent_interface` of the egress NAT entries, and the daemon follows the neighbour tables of these interfaces to register devices. Counters are read only when an API asks, and written to the database when a policy changes or the daemon exits; when idle there is no periodic task and no disk write. Port forwards, traffic between a device and the router itself, traffic within the LANs, and traffic on the XDP engine are outside its scope. Scope, cost and limits are in [DEVICES.md](DEVICES.md).

When a backend behind egress NAT is reached through the transparent userspace proxy (transparent shared sites, and transparent rules and ranges in userspace), the host connects to the backend with the client's address, so the backend's replies go to the client's address. Before it creates a NAT mapping, the TC path checks whether the host already has a socket for this connection: only a socket whose local address is exactly that destination and whose peer is exactly that source counts. On a match the packet is handed to the host's network stack and delivered to the socket by the policy routing of the transparent proxy, without translation. Services that listen on a wildcard address (such as `0.0.0.0:53`) are not affected, and a VM's own outbound traffic is translated as usual. The first packet of a new TCP connection from a VM is a SYN and skips this lookup; only a first TCP packet that is not a SYN and a new UDP flow are looked up. The XDP path does not have this check.

When userspace rules, port ranges and shared sites are reached through the host's addresses:

- Listening: a rule or port range whose `in_ip` is a specific address, and a shared site whose `listen_ip` is one, bind only to that address and no longer to the ingress interface, so connections arriving on any interface work, including VMs behind egress NAT (loopback access), routed networks and VPN clients. With `0.0.0.0` (or a site without `listen_ip`) they still listen on the ingress interface only. If a rule, range or site on another interface uses an overlapping port and address (for example `0.0.0.0` with the same port on another card), this one still binds to its ingress interface, because the interface is the only way for the kernel to tell the two listeners apart. This is decided across all enabled entries whatever their engine, so the result does not change when a rule moves between kernel and userspace. It also stays bound when the ingress interface is a secondary uplink: one that has its own default route while the default route from this address leaves through another card (the second line of a multi-WAN ordered by metric, for example). Unbound, replies would leave through the main line and never reach the client; VMs then cannot use this address for loopback access. With source-based policy routing that sends replies out of this card anyway, nothing changes.
- Transparent connections to the backend: when the visitor and the backend are in the same network on the egress interface (a VM that reaches another VM on the same bridge through the public address, for example), the host's address is used to connect to the backend. The backend sees the host, as with loopback access in the kernel; otherwise it would answer the visitor directly and the connection could not be established. Other visitors still connect transparently with their own address. A transparent connection is bound to the egress interface only when the route to the backend does not go through `out_interface`: a socket bound to the egress interface is not found on a bridge port, and with a backend behind egress NAT the replies would be taken for new connections of the VM.

Rules and port ranges whose backend is an address of the host itself (`127.0.0.0/8` or an address on any of its interfaces) are not forwarded in the kernel but connected to the local service from userspace; the kernel path would send the packet out of the card and never reach a local service. Such forwards cannot be transparent: the local service would reply to the visitor's address by ordinary routing and never come back to the forward, so the API refuses such rules, ranges and sites. Access by the host itself to ports forwarded in the kernel, and access through an interface without a kernel forward (routed networks, VPN clients), is not visible to the kernel forward and not supported.

Egress NAT translates only packets that leave for the outside. Packets to the host's own addresses, and to networks directly connected to other interfaces of the host (VMs in another managed network, for example), are left to the kernel's routing table, and the other side sees the VM's own address. TC and XDP do the same, and so do child interfaces with their own exit, such as a VPN. Directly connected networks on an exit interface (the `out_interface` of any egress NAT, and the bridge or parent it belongs to) are translated as usual. A network that is on both an exit and another interface counts as an exit, and with nested networks the longest prefix wins. Only networks that belong to an interface address count; an internal network reached through a static route is still translated. VMs on the same bridge reach each other through layer 2 forwarding and never pass NAT anyway. While an exit is unavailable and egress NAT keeps its match to drop packets, packets to the host and to these networks still pass. The lists of networks and of local addresses are updated together when rules are synchronized, 1024 networks at most; if writing fails they are emptied and the failure is logged, and packets to these networks are then translated again. The check runs only for the first packet, FIN/RST and the full processing once a second, about 3–4 times in a short connection. On the test machine each one costs one more prefix lookup of about 22 ns, about 0.5% of the BPF time of a short connection; the cost per packet of a long connection does not change.

Frames of a VLAN (802.1Q or 802.1ad with an ID other than 0) pass the interface below before they reach the VLAN's own one. Port forwards, egress NAT, the device table and the plugins that choose exits leave them alone there, and handle them on the VLAN's interface when it has rules of its own. Tags with ID 0 carry only a priority and change nothing. The XDP engine cannot see a tag that the card has taken off already (`rx-vlan-offload`, usually on), so there a rule on the interface below also takes frames of a VLAN that are sent to its address and port; where that matters, use the TC engine.

On the TC path, the forward direction of established egress NAT connections (symmetric and full cone) and the reply direction of egress NAT / full NAT take a short cut: once a direction has been processed in full within the last second, ordinary packets (without SYN, FIN, RST) are only translated and sent straight to the next hop from that direction's last route lookup, without looking up the reverse session and the routing table per packet. Every active connection is processed in full at least once a second, when the next hop and whether the target has become a local address are checked again, so changes of routes, neighbours or local addresses take effect after at most about 1 second.

When the exit of an egress NAT is an Ethernet device without ARP (the `veervpn*`/`veerwg*` borders of the VPN plugin, `veerwan`, a veth with ARP turned off), the TC path no longer looks up the route per packet: frames from such a device carry the device's own address as both source and destination MAC, and the routing table usually has no route to the destination through it. Rules without `redirect_mode` automatically send through such an exit as `prepared_l2`, that is, they rewrite the frame with the exit's own MAC and redirect it, with the same result as the kernel's neighbour resolution. This applies to both NAT types, and it lets the flow cache record the forward direction through such exits. Before, every forward packet made two FIB lookups that were bound to fail and then fell back to `bpf_redirect_neigh`, where the kernel looked the route up again per packet; with full cone even an explicit `prepared_l2` had no effect. The upload length check finds no route through the exit either; this result is kept in the L2 cache like the next hop and confirmed again in each connection's full processing once a second, and packets through such exits are still not stopped for their length. On the test machine (MTU 1500, GRO off, a dummy exit that simulates a tunnel with tc mirred), an upload on long connections went from about 1320 ns to about 300 ns of BPF time per forward packet, the same as an ordinary veth exit; the router's total cost per packet from about 2710 ns to about 1120 ns (about 150 ns of it the simulated tunnel itself), single-flow throughput from about 2.2 to 3.5 Gbit/s; and a short connection of about 8 packets from about 25.6 to 17.5 µs of BPF time. With the flow cache off it went from about 1360 ns to about 490 ns per packet (an ordinary veth exit took about 440 ns in the same round). Ordinary exits cost the same as before.

When the `protocol` of an egress NAT includes `icmp`, ICMP echo requests and replies are translated with the identifier in place of the port and reclaimed after 30 seconds without traffic. Whether or not `protocol` includes `icmp`, the TC path translates ICMP errors about existing egress NAT connections in both directions (destination unreachable, including fragmentation needed; time exceeded; parameter problem). Errors sent to the NAT address from upstream are changed back to the internal host: the outer destination, the source address and port of the original packet quoted in the error, and the checksums of every layer, so path MTU discovery, traceroute and UDP port unreachable work for internal hosts. Errors sent by internal hosts get the NAT address and leave through the rule's exit. Only Ethernet frames without a VLAN tag are handled; errors through an L3 exit (such as WireGuard) and errors about full NAT port forwards are still left to the kernel.

When the MTU of the exit is smaller than the LAN's (PPPoE, tunnels), the forward direction of egress NAT on the TC path checks before translating whether the packet can be sent without fragmentation; a GSO packet counts by its segment length. A packet with DF is handed back to the kernel's stack unchanged, which answers with ICMP "fragmentation needed" like any router, so the client's path MTU discovery works and TCP does not stall. A packet without DF is dropped, because TC cannot fragment after NAT and the stack would send it without NAT. Only the first fragment of an IPv4 datagram carries ports: for packets of egress NAT in both directions and of full NAT forwarded through the FIB, the first fragment is translated as usual and its way is remembered, and the following fragments of the datagram (same addresses, protocol and IP ID) are translated and sent the same way for 5 seconds. When the first fragment is dropped (also because its exit is down), the following ones are dropped with it and never appear outside with an internal address; when it is handed back to the stack for its length, they go there too. Fragments that arrive before the first one are still left to the stack. `diag_pmtu_to_stack`, `diag_oversize_drop` and `diag_fragment_forwarded` of the TC engine in the runtime view count these three cases.

On Linux 5.11 and later the TC programs use the coarse monotonic clock for connection times, with a resolution of one clock tick (usually 1–10 ms). This saves reading the clock source for every packet in a virtual machine; older kernels still use the precise clock.

On Linux 6.6 and later the TC core programs (including the plugin pipeline) attach through tcx and no longer pass the cls_bpf filter chain under clsact, which saves one classifier walk per packet. tcx programs run before all cls_bpf filters of the interface. TC filters attached by plugins directly are still cls_bpf and run after the core programs as before; the exception is a `tc_fallback` program, which an XDP plugin hook runs on an interface without native XDP: it follows the core's way of attaching and runs before the core (see "TC fallback" in [PLUGIN.md](PLUGIN.md)). tcx does not support `TC_ACT_STOLEN`; a plugin that takes over a packet should return `veer_tc_consumed()`, see [PLUGIN.md](PLUGIN.md). `kernel_tc_legacy_attach` in `experimental_features` forces cls_bpf. The `attachment_api` field of the TC engine in the runtime view shows the way in use (`tcx` or `cls_bpf`). In a hot restart the new process takes over the attached tcx programs and replaces them atomically; when the way of attaching changes, the new programs are attached first and the old ones removed afterwards.

The top-level setting `kernel_tc_flow_cache` controls the TC flow cache, on by default, off with `false`. The core program records in the entry of one direction of an established connection how that direction is sent out (the interface and MAC of the next hop, and the largest length that can be sent directly). When the TC dispatcher then finds the entry at its start, ordinary packets of that direction are rewritten and forwarded at once, without the rule lookup, the FIB and the rest of the processing. Three kinds of connections are cached: egress NAT (symmetric and full cone, both directions); full NAT port forwards (IPv4 and IPv6, both directions; the record of the forward direction also holds the backend address and port to translate to); and transparent port forwards (IPv4, both directions). A transparent connection has only one entry, made for the reply direction, and the record belongs to the reply. The forward direction writes no record: the dispatcher looks up the rule for each packet, finds the entry through it, and while the entry is inside its 1-second window rewrites and forwards the packet without further processing, with the next hop given by the rule or confirmed by the FIB within the last second. The cache attaches no program of its own and creates no extra table; a packet without a record costs only one more lookup in the connection table (for the forward direction of a transparent forward, one rule and one connection lookup). Inside the same 1-second window the core program also reuses the next hop that the FIB resolved in the connection's full processing and does not ask the FIB per packet; this stays the same with the cache off. A record expires together with the connection's 1-second fast path window, so every connection is still processed in full by the core program at least once a second, and changes of routes, neighbours and local addresses take effect as fast as before. The switch of the same name in an old configuration's `experimental_features` still works (the top-level setting wins), and `deploy.sh` moves it to the top level when it upgrades the configuration. Without either, the default is on.

- **Trade-offs**: the dispatcher first looks up the connection table for every packet that could be cached, and a packet without a record then takes the full path as usual. On the test machine (MTU 1500, GRO off) the BPF time per packet on the router dropped from about 400 ns to about 260 ns for long connections, while a short connection of about 8 packets took about 2–4% more; the router's total cost per packet and the connection rate per busy core differed by less than 3%, within the measuring error. When it is off there is no measurable cost except the extra memory of the connection entries (see below). When the reply program finds an entry that belongs to the other direction, or no entry at all, the packet cannot be a reply and passes without the full reply check; when a LAN port also has port forwards, every packet leaving it therefore costs about 140 ns less (the reply program about 370 → 220–270 ns), and once the last port forward of that port is deleted and its connections are gone, the reply program is detached. Port forwards: for established TCP flows almost all packets of both kinds of rules and both directions are sent by the dispatcher directly. Compared on the test machine with every forward packet going through the core program, when the rule points straight at a bridge member port, the BPF time per forward packet of full NAT went from about 780 to 380 ns (4 flows at full speed from about 3.3 to 3.8 Gbit/s), and of transparent forwards from about 490 to 430 ns; transparent forwards whose next hop needs the FIB went from about 500 to 330 ns per packet. Packets of transparent forwards that cannot take this way (the first packet, closing the connection, the full processing once a second) cost about 60–190 ns more each, so very short connections gain little: by the BPF time of both directions of one UDP connection, one question and one answer cost about 7% more with a transparent rule and the same with full NAT, and from 4 round trips on both cost about 3–7% less. Downloads, proxies, video and other long, heavy connections gain clearly; if almost all traffic is short connections the gain is small and the cache can be turned off to save its cost.
- **What is cached**: IPv4 TCP/UDP packets without a VLAN tag and IPv6 TCP/UDP packets without extension headers. SYN, FIN and RST always go to the core program, and FIN/RST also invalidate the records of both directions of the connection. A record is used only for packets that arrive on the same interface with the same destination MAC as when it was written and that are no longer than the length verified for the next hop; the forward direction of full cone also needs the same destination address. Other packets go to the core program for checking, and once the next hop has accepted a longer packet the record's length limit is raised. `diag_flow_cache_hit` of the TC engine in the runtime view counts the packets sent straight from a record.
- **Next hops behind a bridge**: when the next hop is behind a bridge (replies to a client under `br-lan`, for example), the exit given by the FIB is the bridge, and a packet sent there has to walk the bridge's transmit path before it is queued on a member port. The record holds the member port that the bridge's forwarding table has learned for this MAC, and later packets leave straight through the port. The daemon follows the kernel's forwarding table events to keep a table of (bridge, MAC) → port (16384 entries at most, allocated on demand), and compares it as a whole after every reconcile, when bridges or ports change, and every 30 seconds. A next hop that is not in the table still goes through the bridge, and when a client moves to another port all records are invalidated at once. When a port forward goes to a backend behind a bridge: if the bridge already knew the backend when the rule took effect, the rule itself points to the member port, and the records of the forward direction and transparent forward packets use the rule's port and MAC directly without the FIB. If it did not (because the backend had not sent a packet yet after booting, for example), the rule points to the bridge until it takes effect again; meanwhile the forward direction of full NAT is sent to the port from the record, and every transparent forward packet is sent to the port by the same table (IPv4). On the test machine, of about 12,000–14,000 forward packets in each of these four cases, no more than 3 took the bridge's transmit path. The daemon also subscribes to the kernel's TC events: when the root qdisc of a known bridge is added, replaced or deleted it compares at once (without waiting 30 seconds); programs and filters Veer attaches to clsact itself do not trigger this. It applies only to bridges that meet all of these conditions: VLAN filtering and STP are off, the bridge device has only its default qdisc, and there is no filter or program in its egress direction (a bridge that is shaped, or where a plugin hooked the egress, keeps the original path). The member port must be up, in the STP forwarding state, not itself a bridge, and have an MTU no smaller than the bridge's. When a condition is not met the log names the bridge and the reason. With veer_kfuncs 1.3.0 installed, bridges with VLAN filtering or STP and 802.1Q devices on a bridge also go straight to the port: the kernel resolves the member port and the VLAN tag, sends only to ports in the forwarding state, and changes over within 1 second when a port is blocked or a station moves, see "Bridge paths" in [KERNEL.md](KERNEL.md). Packets sent straight from the port do not pass the ebtables / nft bridge rules of the bridge's egress, are not counted in the bridge device's own transmit counters and are not seen by a capture on the bridge device (counters and captures on the member port work as usual). Port forwards with a fixed backend have always behaved this way. The "LAN traffic" card of LAN Core therefore adds up the member ports (since 1.5.5).
- **Traffic statistics**: with `kernel_traffic_stats` on the cache works as usual; a packet sent from a record adds its TCP/UDP payload bytes to the rule's traffic like one processed by the core program, and new and closed connections are counted by the core program anyway. On the test machine, with traffic statistics on, the router's total cost per packet of a long connection dropped from about 790 ns to 630 ns, and the counts matched the payload bytes on the wire exactly.
- **Where the cache is not used**: on interfaces with a plugin hook on their ingress (packets that arrive write no records, so that the hook sees every packet). Hooks that declare `flow_cache: "new_flows"` are the exception: such a hook only sees packets the cache did not take (new connections, SYN/FIN/RST, about one packet a second of each connection), and an interface with only such hooks uses the cache as usual, see "Hooks that only see new connections" in [PLUGIN.md](PLUGIN.md). With `kernel_tc_reply_l2_cache` or `kernel_tc_redirect_neigh_fast` on, the core program writes no records: both let it resolve the next hop without the FIB, so there is no next hop to record. `kernel_tc_flow_cache` at the top of the runtime view is the configured value, `flow_cache` of the TC engine says whether the cache is in effect, and `flow_cache_disabled_by` names the option that keeps it from working.
- **Invalidation**: the forward direction of transparent forwards looks up the rule and the entry for every packet, so rule changes and connection cleanup apply to it at once. For the other directions, all records are invalidated at once when rules or plugin hooks change or userspace cleans up connections (by raising a generation number, without walking the connection table), and records written by packets still in flight during the change are invalidated again 25 ms later. A change of local addresses without a rule change takes effect within the 1-second window, as on the core program's fast path. After a hot restart the new programs start with a new generation, and old records in the migrated entries are not used.
- **Memory**: each IPv4 connection entry takes 40 bytes more (64 → 104 bytes) and each IPv6 entry 56 bytes more (112 → 168 bytes); at the default capacity (two sets of 131072 entries per address family) that is about 10 MB more for IPv4 and about 14 MB for IPv6, also with the cache off. There are also two next hop caches of 16384 entries each (IPv4, IPv6). When hot-restarting from an earlier version, old connection entries are copied into the new layout and connections are kept, see [KERNEL.md](KERNEL.md#hot-update-preflight).

### Adaptive map capacity

With `kernel_flows_map_limit` and `kernel_nat_ports_map_limit` at `0`, the TC and XDP engines each choose the size of their flow and NAT maps by the memory of the host. They start small (on Linux 6.6 and later, unless `kernel_maps_preallocate` is set, at the size they may grow to, taking memory per connection; see below), and when an engine is rebuilt with many rules or live connections it doubles them as often as needed, up to the limit for that much memory:

| Host memory | Flow map at the start | Flow map grows to | NAT connections at that size | Kernel memory at that size: IPv4 only / with IPv6 |
| --- | ---: | ---: | ---: | ---: |
| below 384 MiB (hosts sold with 256 MB) | 16384 | 32768 | about 16,000 | 9 / 22 MiB |
| 384 MiB up to 768 MiB (512 MB) | 32768 | 65536 | about 33,000 | 18 / 43 MiB |
| 768 MiB up to 2 GiB | 65536 | 262144 | about 131,000 | 73 / 172 MiB |
| 2 GiB up to 8 GiB | 131072 | 524288 | about 262,000 | 146 / 344 MiB |
| 8 GiB and more, or unknown | 262144 | 1048576 | about 524,000 | 292 / 688 MiB |

- On Linux 6.6 and later the flow and NAT maps take the memory of an entry only when a connection adds it (`BPF_F_NO_PREALLOC`), unless `kernel_maps_preallocate` is set. An engine then creates them at the size of the column "grows to" from the start; until connections fill them they take only their hash buckets, 16 bytes per entry: from 1 MiB on the smallest tier to 32 MiB on the largest, IPv4 only (measured on the tier from 2 to 8 GiB: 16 MiB, against 36.5 MiB for the preallocated maps at the start). They never need a rebuild to grow, so there is no time in which the old and the new maps both hold memory. A connection takes about as much as in a full preallocated map: measured on 6.12, about 530 bytes per IPv4 connection with egress NAT (two flow entries and a NAT mapping, as the kernel rounds them up to its allocation sizes) against 584 bytes; an IPv6 flow entry is rounded up from 272 to 512 bytes, so full IPv6 maps take about half again as much as preallocated ones. The memory of each new entry comes from the kernel's allocator, which makes the first packet of a connection slower: in the A/B on the test machine a burst of 30000 new connections took 7.0 µs per packet in the kernel instead of 5.0 µs on fresh maps (+41%) and as long in all (0.14 s), the packets of established connections took as long as with preallocated maps (within 3%), and no entry went without memory. Against v0.7.0, which preallocates, the program that handles the first packet took about 1 µs more per connection (5.8 instead of 4.8 µs with egress NAT, 5.8 instead of 4.9 µs for a port forward with full NAT), and connections per second were the same within the spread of the runs. Where new connections matter more than memory, `kernel_maps_preallocate` keeps the faster first packet. When the kernel has no memory for an entry, the first packet of that connection is dropped as with a full map and counted in `diag_map_alloc_fail` (see [API.md](API.md)). The runtime view shows `kernel_maps_on_demand`; `kernel_map_profile` stays the tier
- A preallocated map (before Linux 6.6, or with `kernel_maps_preallocate`) takes its memory when it is created, not when it fills up. That is why the limit follows the memory: until 2026-12 it was 1048576 entries on every host, and a flood of connections could use up the memory of a small one. The numbers are for the flow and NAT maps of one engine (measured on kernel 6.12). When a rebuild enlarges the maps, the old ones stay for their connections and take their memory on top, until the first rebuild or restart after the last of these connections has ended.
- The memory is what the kernel reports, after its own reservations: about 230 MiB on a host sold with 256 MB, 480 MiB with 512 MB. On the two smallest tiers the rule maps also start smaller, at 2048 and 4096 entries instead of 16384: at 16384 the rule, IPv6 rule and statistics maps of one engine take about 9 MiB on four CPUs. They grow with the rules as on every host.
- Before the maps grow, the engine checks the memory the kernel has available (`MemAvailable`, on every kernel version): the larger flow and NAT maps have to fit, with a 16th of the host's memory left over (at least 32 MiB, at most 512 MiB). If they do not, the maps keep their size, the engine shows as degraded with `map_growth_memory_pressure` and says how much memory was short (see [API.md](API.md)), and the growth waits until the memory is there.
- A configured capacity is used as it is, also above these limits. Configure one when the host has the memory for more connections, or when it should use less: `kernel_flows_map_limit` alone is enough to make both maps smaller.
- The memory counted is that of the whole machine as the kernel reports it. A lower memory limit of a container or cgroup is not seen; configure the capacity there.
- A hot restart keeps the flow and NAT maps in use when they have the size and the allocation the engine wants. Otherwise, as with the preallocated maps of an earlier version or maps it let grow beyond the limit, the engine creates new maps, and the old ones stay beside them for their connections (see [KERNEL.md](KERNEL.md#when-the-flow-and-nat-maps-stay-in-use)). When another restart comes before that, both sets are taken over as they are, and the engine creates its maps anew at its next rebuild after the old set has drained or once they are idle (until then the runtime view may show them below the wanted size). A hot restart back to v0.7.0 or earlier finds maps that allocate per entry incompatible and falls back to fresh maps (a cold restart of the dataplane), which ends the connections in the kernel; that version's `hot-restart check` says `cold`.

### How long connections take to open

With `tcp_latency` on, the TC dataplane takes the time from the SYN of an outgoing connection to the SYN-ACK that answers it. That is the round trip to the server over the line the connection really uses, for the places the users really go to, without a single probe packet. It is counted by the interface the connection leaves on and, with `device_table` on, by the device it comes from.

- Where it is shown: the Devices page, the WAN table of the `multiwan` plugin, `GET /api/dataplane/latency` and `veer show latency`; other plugins read it with `dataplane.latency.read`.
- What is shown: the number of connections of the last one to two minutes, the time half of them stayed within (the median) and the time nine in ten stayed within. The times are kept in ranges of which each doubling has two, so a value can be off by about a quarter; it is meant for comparing lines and for seeing a line get slow, not for measuring.
- A connection that took a second or longer is counted on its own (`late`) and does not enter the times: the client has sent its SYN again by then. Many of these mean loss or an overloaded line. A connection that was refused or never answered is not counted.
- What it covers: IPv4 TCP connections through egress NAT, those of exit targets included. IPv6, port forwards, UDP and the router's own connections are not timed.
- Behind a proxy exit (a TUN interface of `vpn_core`), the core on this machine answers the SYN itself, often before it has reached the server, so the time says how fast the core answers and nothing about the way behind it. Connections that a proxy core takes from the kernel (`tcp_listener_port`) are not timed.
- The cost: a finer clock for the first packet of a connection and one counter for its answer. Every other packet costs the same as before, and with the setting off the programs are the same as without it. The counts begin again at a restart, a hot restart included.

### Spreading received packets over the CPUs

A packet is forwarded on the CPU it was received on. A card with several receive queues divides the connections among them, but a card with one queue, as many virtual machines and small boards have, hands every packet to one CPU, and so does a card that cannot see into the frames: under a PPPoE session most cards put everything into one queue. When that CPU is full, the others do not help.

With `kernel_receive_steering` on, Veer turns on the kernel's receive packet steering (RPS, `/sys/class/net/<port>/queues/rx-<n>/rps_cpus`) on those ports, and the kernel divides the packets by connection right after the driver, before the forwarding programs run. A single connection stays on one CPU and does not get faster.

- Which ports: the cards below the interfaces with forwarding, that is the ports of a bridge or bond and the parent of a VLAN, and the port under a PPPoE session of `pppoe_client`. The other end of a veth pair that leads into another network namespace counts too. A port with a queue for every CPU is left as it is, unless it is under a session.
- Which CPUs: all that are online, or those of the card's own memory node when it has more than one.
- A mask somebody else set is kept. Veer's own are taken away when the port is no longer used, at a normal stop, and at the next start with the setting off; a hot restart keeps them.
- The cost: handing a packet to another CPU takes CPU time of its own and wakes that CPU, so it pays when one CPU is the limit and not otherwise. That is why it is off by default.
- It does nothing for programs in the driver: native XDP runs before it. The TC engine and generic XDP run after it.
- When packets are lost with one CPU still receiving most of them, look at the second column of `/proc/net/softnet_stat`: the queue between the CPUs holds `net.core.netdev_max_backlog` packets, 1000 by default.

What it did is in `kernel_receive_steering_ports` of `GET /api/kernel/runtime` ([API.md](API.md)).

## Managed networks

A managed network has one of two modes:

- `create`: Veer creates the bridge dynamically
- `existing`: manages a bridge the host already has

What it can do:

- IPv4 DHCP
- Fixed IPv4 reservations
- IPv6 `/128` or `/64` assignment
- Automatic egress NAT; VMs of different managed networks that reach each other through the gateway are routed by the kernel without NAT (see [Dataplane](#dataplane))
- Loopback access (hairpin / NAT loopback): a VM can reach services forwarded by the host through the host's public address and port, including port forwards and port ranges that lead back to another VM on the same bridge
  - Scope: VMs that go out through egress NAT on the TC kernel engine, with IPv4 port forwards and port ranges. It works automatically as soon as there is an egress NAT rule and needs no further configuration
  - Source address: the source of such a connection is always translated to the address on the port forward's egress interface, which for a managed network is the gateway address, also with transparent forwards. Otherwise the backend would answer the visitor directly inside the same network, bypassing the host, and the connection could not be established. Access from outside keeps its real source address
  - Forwards of the bridge the VM is on (the ingress interface is this bridge, for example listening on the gateway address) are not loopback access; they are handled as usual, and transparent forwards keep the VM's address
  - Counted with the original rule: loopback connections are part of the original rule's statistics and are cleaned up with it
  - Not supported: the XDP engine and IPv6. Rules, port ranges and shared sites in userspace listen in the host's network stack and loopback access to them does not pass here, see the notes on userspace in [Dataplane](#dataplane)
- Keeping the bridge's learning alive: the kernel dataplane takes over the VMs' IPv4 traffic right at the bridge port, so the bridge does not see these frames and cannot learn which port a VM is on. After the ageing time (300 seconds by default) its entry expires, and traffic to it through the bridge (replies of egress NAT and loopback access, traffic forwarded to it) would be flooded to all ports. At intervals (a quarter of the ageing time, 60 seconds at most) Veer has the kernel confirm the stale neighbours on these bridges: the kernel sends the VM a unicast ARP or neighbour request, the answer passes the bridge, and the bridge learns the port again
- Automatic repair after link changes
- Recognition of PVE `qemu-server` / `lxc` configurations
- Recognition and repair of PVE guest links, covering `fwpr*`, `tap*` and `veth*`; guests with `firewall=1` (which have `fwbr*`/`fwln*`/`fwpr*` between them and the bridge) get DHCPv4, IPv6 routes and router advertisements from the bridge as well, and their `fwbr*` is kept from answering ARP for the gateway (`arp_ignore=1`), which on a host without `rp_filter` (Debian's default) would lead their IPv4 past Veer's NAT

On PVE:

- Managing an existing bridge is recommended
- A dynamically created bridge may not be treated as a configurable network by the PVE UI
- `create` mode can persist the bridge to `/etc/network/interfaces`, with a backup made before writing
- Persisting bridges is meant for ifupdown/PVE environments; it is not a general network manager

## IPv6 assignment

IPv6 assignment hands out a `/128` or `/64` to an interface:

- `/128` is better for giving a single VM or interface exactly one address
- `/64` is better when the downstream assigns addresses further, but you must know whether the downstream can be trusted
- DHCPv6/RA hands out addresses; it does not enforce anti-spoofing
- To enforce which addresses are used, combine it with the link layer, the bridge, the hypervisor, nftables/TC or upstream routing policy

## Runtime diagnostics

The diagnostics page of the Web UI and `GET /api/kernel/runtime` show:

- The current default engine and the configured order
- TC/XDP active entries
- The attach state and attach mode
- Map usage, capacity and adaptive configuration
- The degraded / pressure / retry / self-heal states
- The kernel memory used by the daemon's eBPF maps and programs (`GET /api/kernel/memory`, read on demand). If the kernel already has `kernel.bpf_stats_enabled` on, also the CPU share, runs per second and average time of the eBPF programs; Veer does not turn it on for you
- Worker state and runtime errors
- Statistics of rules, sites, ranges and egress NAT

`veer drops` on the host lists the packets the kernel drops, and why ([KERNEL.md](KERNEL.md#packet-drops)).

When the main process uses an unusual amount of CPU, sample it with `perf`: `perf record -g -p "$(pgrep -o -x veer)" -- sleep 25`, then `perf report`. For memory, see `VmRSS` and `RssAnon` in `/proc/<pid>/status` and `/proc/<pid>/smaps_rollup`. `/debug/pprof/` is only a path kept for compatibility and returns `501` after authentication (see `GET /debug/pprof/` in [API](API.md)).

Hot updates and abnormal exits:

- During a hot update `deploy.sh` tries to hand over the active userspace rule/range/shared-proxy workers; workers that cannot be handed over are started again by the new process
- Updating the shared-proxy binary closes the old QUIC/UDP listeners and relay sessions, and QUIC clients may have to reconnect; established TCP connections can drain, but do not conclude from this that QUIC is handed over without loss too
- The TC/XDP paths inherit the kernel's flow / NAT / stats state as far as possible; with `--no-inherit-stats` the statistics start again
- When the layout of a kept map changes, the hot update falls back to a cold start; `veer hot-restart check` tells you before deploying, see [KERNEL.md](KERNEL.md#hot-update-preflight)
- During the handover the old process's tail-call chains stay pinned, so full NAT, egress NAT and plugin stages keep working until the new process takes over; on Linux 5.7+ the new process replaces the XDP plugin dispatcher atomically
- If the new version fails to start, to restart or to pass the `/readyz` check, an existing installation automatically rolls back the binary, the configuration, the service definition and the bundled plugins replaced by this deployment
- The automatic rollback does not restore the SQLite database or any state made by external plugins; make a [backup](#backup-and-restore) before an upgrade if you may want those back. If the service was not running before the deployment, only the files are rolled back and the old version is not started
- All this aims at keeping connections wherever possible; it is not a promise of zero interruption
- When the process is ended by `kill -9`, an OOM kill or a crash, the kernel attachments may remain for a short time
- The next start tries to recognize and clean up orphaned attachments

## Plugin layer

`release.sh` packs the five stable plugins `wan_core`, `lan_core`, `vtolocal`, `pppoe_client` and `firewall` (each with native libraries for glibc and musl on x86_64/aarch64) into the optional package `veer-plugins.tar.gz`, which is included in the release archive of every architecture. The deployment installs no plugins by default; `VEER_INSTALL_PLUGINS=1` installs them. After that, `plugins_enabled=true` must still be set by hand before plugin control planes run, and `plugins_dataplane_enabled=true` before they enter the dataplane. `packet_observer`, `router_wizard`, [dns_core](plugins/dns_core/DESIGN.md), [qos](plugins/qos/DESIGN.md), [multiwan](plugins/multiwan/DESIGN.md), [ddns](plugins/ddns/DESIGN.md), [upnp](plugins/upnp/DESIGN.md) and [vpn_core](plugins/vpn_core/README.md) are still lab plugins in the source tree and not part of the default release package. The VPN plugin supports kernel WireGuard, Mihomo, sing-box and external TUNs, and connects to the core through the WAN Core border and a two-way TC adapter: with a helper that can hand over at ingress it uses a single-interface border, elsewhere a veth-compatible path whose internal peer is hidden from ordinary views. Existing LANs and outbound NAT can choose a tunnel as their exit without turning fast NAT off. The plugin architecture, the development interfaces and their boundaries are described in [PLUGIN.md](PLUGIN.md).

## Platforms and dependencies

PPPoE/WireGuard can optionally use a compiled [kernel extension](KERNEL.md) that gives TC GSO segmentation and skb header handling. The default build and deployment do not load this module; the enhanced build needs a `.ko` that matches the target kernel, and the basic path is used when the capability probe fails. Building, life cycle and measurements are in that guide.

Recommended environments:

- Debian 11+
- Ubuntu 22.04+
- RHEL-compatible 9+
- Fedora 38+
- Alpine 3.19+
- Proxmox VE 7+, preferably PVE 8+

What counts in the end is the host's actual kernel version and eBPF support, not only the version number of the distribution. An old kernel may be able to run only the userspace path, or not use the kernel dataplane reliably. The default full plugin sandbox also needs cgroup v2 with the `cpu`, `memory` and `pids` controllers; without them the core still runs, but external plugins are refused.

The bootstrap script installs both nftables and iptables: transparent userspace forwarding still needs the socket match and mangle MARK support of iptables, so nftables alone is not enough. Both systemd and OpenRC deployments set the limit of file descriptors to 65535. systemd keeps `ProtectSystem=strict`; plugin namespaces are created and deleted by the parent process inside the host's mount namespace, so that named namespaces survive service restarts. Opening that handle needs `CAP_SYS_PTRACE` in the parent process, and plugin child processes do not inherit it.

The OpenRC deployment starts and enables the system's `cgroups` service when cgroups are not mounted yet. Each start puts Veer and the supervisor into different subgroups, so that plugins can have cpu/memory/pids isolation. Workers kept across a hot update are not moved or cleaned up, and stopping the service removes only empty cgroups. Existing cgroup mounts and controller settings are not remounted or replaced.

With both service managers every start prepares `/run/netns`, bpffs and the state directory, so the service also starts after a reboot. systemd uses a preceding service to prepare host directories and mounts, while the main Veer process keeps the file system protection described above.

The runtime bridges of managed networks use netlink and work across the distributions above; "persist the bridge" at present writes only `/etc/network/interfaces`. Where RHEL/Fedora use NetworkManager by default, manage the host's bridge with `nmcli` or the distribution's network configuration.

Build requirements:

- Rust (stable) and cargo; veer, the plugin worker and the bundled native plugins are all compiled from Rust, and Go is no longer needed
- For cross builds and releases: the rustup targets `x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl` (veer) and `x86_64-unknown-linux-gnu` and `aarch64-unknown-linux-gnu` (plugin worker and plugins), plus `cargo-zigbuild` and zig (`pip install ziglang==0.15.2 cargo-zigbuild`)
- `clang`
- Debian/Ubuntu usually need `linux-libc-dev`
- RHEL-compatible systems and Fedora usually need `kernel-headers`
- The checks `release.sh` runs before a release are compiled for the build machine itself (Linux) and need the C compiler `cc`

Running the kernel dataplane, transparent forwarding or low ports may need:

- `CAP_NET_BIND_SERVICE`
- `CAP_NET_RAW`
- `CAP_NET_ADMIN`
- `CAP_BPF`
- `CAP_PERFMON`

## Build and test

A local build (for this host, `target/release/veer`; run `sh scripts/build-all-ebpf.sh` first to build the eBPF objects to embed and the plugin worker for this host):

```bash
cargo build --release -p veer
```

`CARGO_TARGET_DIR` moves the output directory of `cargo build` elsewhere; `release.sh` and `scripts/build-native-plugins.sh` use it too.

Cross-building Linux binaries:

```bash
./release.sh
```

Only the given architecture:

```bash
./release.sh amd64
./release.sh arm64
```

For every architecture `release.sh` compiles one statically linked musl binary with `cargo zigbuild --release --target <arch>-unknown-linux-musl -p veer`. It embeds the core eBPF objects and the plugin workers of that architecture for glibc and musl (chosen at run time by the host's libc); with `VEER_KFUNCS_SUPPORT=1` it adds `--features veer_kfuncs`. Every binary gets a random `VEER_BUILD_NONCE` at compile time (16 bytes in hex, the `build_id` of `veer version --json`; empty in your own `cargo build` unless set), and `crates/veer/build.rs` reads the version from git. Without cargo-zigbuild only this host's architecture can be compiled (`VEER_BUILD_PLUGIN_BUNDLE=0`), and the binary links this host's libc with the local toolchain. Before compiling, `release.sh` checks the eBPF map ABI and the stable plugin catalog on a Linux build machine (`crates/veer/tests/release_checks.rs`). It also makes the optional `veer-plugins.tar.gz` and the separate developer package `veer-plugin-sdk.tar.gz`:

- `internal/app/ebpf/forward-tc-bpf.o`
- `internal/app/ebpf/forward-xdp-bpf.o`
- `internal/app/ebpf/plugin-xdp-dispatcher-bpf.o`
- `internal/app/ebpf/drop-watch-bpf.o`

TC and XDP have one object each; switches no longer need a build of their own. Settings such as `kernel_traffic_stats` are `const volatile` globals in the object's `.rodata` (such as `forward_load_traffic_stats`): veer writes them before loading and replaces every read with the value, the loader then freezes `.rodata` read-only, and the verifier treats it as a constant, follows only the branch the setting selects and removes the rest before the JIT. On the test machine (clang 14/18/21, kernels 5.10, 5.15 and 6.12) the remaining code is only about 0.3% larger than an object compiled for the setting (clang does not know at compile time which code will go away, so register allocation differs a little). In four rounds of egress NAT A/B measurements the BPF cost per packet could not be told apart from separately compiled objects, with statistics on or off: paired differences within a round lay between −6 and +7 ns (about ±2%) with no fixed sign, and the same binary also differed by about 9 ns between rounds. This made the veer binary about 8.5 MB smaller.

Helper functions that are exactly the same in the TC and XDP sources are in `internal/app/ebpf/include/forward_common.h`, which both dataplanes include after their own maps and forward declarations; changing one of them affects both objects. Functions needed on one side only, or implemented differently, stay in their own `.c` file.

To rebuild only the eBPF objects:

```bash
sh scripts/build-ebpf.sh
sh scripts/build-plugin-ebpf.sh
sh scripts/build-all-ebpf.sh
sh scripts/verify-plugin-manifests.sh
sh scripts/package-plugins.sh
```

For release builds prefer `release.sh`. The scripts above are only for development: rebuilding eBPF alone, checking plugins or making runtime packages of plugins.

### Publishing a release

After a `v*` tag is pushed, the [Release workflow](../.github/workflows/release.yml) builds with `VEER_KFUNCS_SUPPORT=1 bash release.sh amd64 arm64` and packs with `scripts/package-release.sh`. The results are:

- `veer-linux-amd64.tar.gz`, `veer-linux-arm64.tar.gz`: the binary, `deploy.sh`, `config.example.json`, the plugin package, `VERSION`, `LICENSE` and the other license files
- `veer-plugin-sdk.tar.gz`
- `sha256sums.txt`

The files are first uploaded to a draft and published only when all are there, so `releases/latest` never points to an incomplete release. A tag with `-` (such as `v1.3.0-rc.1`) is published as a pre-release and does not become `latest`. On every push to `main`/`dev` the same workflow also builds and packs, and keeps the result as a workflow artifact without publishing it.

```bash
git tag v1.2.3 <a commit of main that passed CI>
git push origin v1.2.3
```

A tag must be `v0.x.y` or `v1.x.y`: `crates/veer/build.rs` reads tags by the version rules of Go modules (the module path has no `/vN` suffix), so tags of v2 and above are not written into the binary. The workflow checks that `veer version` equals the tag and does not publish otherwise. bootstrap installs the latest release by default, so tagging takes effect for every new deployment; `main` without a tag affects only deployments that set `VEER_REF` explicitly and the fallback build while there is no release.

The usual tests:

```bash
sh scripts/build-all-ebpf.sh  # run once after a fresh clone or after removing the .o files
cargo test --workspace
node --test internal/app/web_test/*.test.js
```

For plugin releases use `sh scripts/verify-plugin-release.sh portable`; the full acceptance on Linux as root and the performance gates are in [PLUGIN.md](PLUGIN.md#acceptance-boundaries).

The audit of the kernel connection tables under interface changes is not part of the default gates. It needs Linux as root and python3 and takes about 10 minutes:

```bash
sh scripts/build-all-ebpf.sh
cargo build --release -p veer
# This audit is a black-box test of the Go baseline (d136a63): a driver built with Go runs against the Rust veer
sh crates/veer-app/tests/gocompat/go_driver_build.sh /tmp/veer-driver.test
cd internal/app && sudo env "FORWARD_PERF_BINARY=$PWD/../../target/release/veer" VEER_RUN_FLOW_CHURN_AUDIT=1 \
  /tmp/veer-driver.test -test.run '^TestKernelFlowTablesAcrossInterfaceChurn$' -test.count=1 -test.v -test.timeout=20m
```

It starts real processes with steady TCP/UDP traffic, then takes the uplink, the bridge and child interfaces down and up, removes them from the bridge and adds them back, deletes and recreates them and changes addresses. After each step it reads the kernel's flow and NAT port tables and requires that no entry points to an interface that is gone, a rule that was withdrawn or an old rule version, and that traffic has recovered. When an interface loses only its carrier or address for a moment, or a full NAT port forward moves between the bridge and the member port path, it also requires that existing TCP connections survive. `VEER_FLOW_CHURN_SCENARIO=<name>` runs a single scenario.

The compatibility gates include: in containers of Debian 11, Ubuntu 22.04, Rocky Linux 9, Alpine 3.19 and the current Fedora, installing the real dependencies and the Rust toolchain and building a release the way bootstrap builds from source, and starting the resulting static binary in that image; native Linux tests and the core dataplane on Ubuntu amd64/arm64; and, under the units that are actually deployed, creating named namespaces, keeping them when the service exits, reusing them after a restart and deleting them. Containers only verify the user space and the compilers of a distribution.

CI also starts QEMU VMs from the official Alpine 3.19.8 and Rocky Linux 9.8 cloud images and, on their own default kernels, verifies the actual installation, hot updates, crash recovery, starting at boot, the plugin sandbox, and IPv4/IPv6 forwarding and egress NAT on TC/XDP. Alpine verifies OpenRC and the cgroup isolation with kept workers; Rocky keeps SELinux enforcing throughout. The image versions are fixed and their digests checked, a skipped key test fails the acceptance, and serial and test logs are kept as CI artifacts. These results cover only the listed images and their default policies; a custom kernel or SELinux policy needs its own acceptance.

The VM acceptance can be reproduced on a Linux host with QEMU, genisoimage and OpenSSH (with KVM when available, TCG otherwise):

```bash
VEER_NATIVE_TRIPLES="x86_64-linux-gnu x86_64-linux-musl" sh scripts/build-all-ebpf.sh
cargo zigbuild --release --target x86_64-unknown-linux-musl -p veer
cp target/x86_64-unknown-linux-musl/release/veer /tmp/veer-vm-binary
# The static musl test binary of veer-app: the Executable path printed by cargo
cargo-zigbuild test --no-run --lib --target x86_64-unknown-linux-musl -p veer-app
cp <the unittests executable from the previous step> /tmp/veer-vm.test
python3 scripts/verify-qemu-platform.py alpine --binary /tmp/veer-vm-binary --test-binary /tmp/veer-vm.test
python3 scripts/verify-qemu-platform.py rocky --binary /tmp/veer-vm-binary --test-binary /tmp/veer-vm.test
```

The eBPF verifier of an old kernel rejects programs more easily than that of a new one. On the first kernel of Ubuntu 22.04 (5.15.0-25), one BPF-to-BPF call in the TC object once pushed `forward_ingress_v4_egress_nat` over the limit of 1 million processed instructions, so the whole TC dataplane fell back to userspace while newer kernels loaded it as usual. CI therefore also boots the distribution kernels of Debian 11 (5.10.0-32), the first Ubuntu 22.04 (5.15.0-25), the updated Ubuntu 22.04 (5.15.0-203) and Debian 12 (6.1.0-50) in QEMU one after another, and loads the embedded TC, TC-stats, XDP and XDP-stats objects and the XDP plugin dispatcher the way the runtime does; a rejected program or a skipped test is a failure. The kernel packages have fixed versions and checked SHA256 sums and come from archives that keep them for a long time (Launchpad, archive.debian.org, snapshot.debian.org). This check only proves that the programs load; it runs no forwarding traffic. Locally it needs QEMU, busybox and dpkg-deb:

```bash
sh scripts/build-ebpf.sh
sh scripts/build-plugin-ebpf.sh
cargo-zigbuild test --no-run --lib --target x86_64-unknown-linux-musl -p veer-app
cp <the unittests executable from the previous step> /tmp/veer-kernel-load.test
python3 scripts/verify-kernel-load-matrix.py --test-binary /tmp/veer-kernel-load.test
```

New egress NAT connections are opened by a separate tail-call program, `forward_ingress_v4_egress_nat_new`. Finding a free NAT port for a new connection takes up to 3×64 attempts, and the verifier walks the code after the probes once for every kind of probe result, so the program that contains the probes is the one closest to the limit. After the split, on 5.15.0-25, `forward_ingress_v4_egress_nat` takes about 80,000 instructions and the new program about 180,000; before it, the former took about 440,000. When the dispatcher finds no flow it tail-calls the new program directly, so the first packet of a new connection passes the same number of tail calls as before and the budget for plugin hooks is not affected.

The lowest compatible version does not mean that a distribution still gets security maintenance upstream; choose a maintained version for production. [The official LTS of Debian 11 ended on 2026-08-31](https://www.debian.org/releases/bullseye/); its CI container uses only the archive frozen on archive.debian.org after the end of LTS to verify the old user space, and the installation script does not change your apt sources. RHEL-compatible systems keep an installed `curl-minimal` / `coreutils-single` to avoid conflicts with the full packages.

## WHMCS addon

The source of the WHMCS addon is in:

```text
whmcs/forward/
```

Deploy it to WHMCS:

```text
modules/addons/forward/
```

The minimum configuration:

- `默认 Veer API 地址` (the default Veer API address)
- `默认 Veer Bearer Token` (the default Veer Bearer token), which is the API Key (`api_key` in `config.json`)
- `默认入口 IP` (the default entry IP), or `server_ip_server_map` per host

Recommended with several hosts:

- `server_ip_server_map`
- `api_server_map`
- `allowed_product_ids`
- Limits for port rules and shared sites per product

Synchronizing, suspending, unsuspending and terminating a client only synchronizes records that already belong to the client or service; remote resources are no longer claimed automatically by their backend IP. Unbound resources imported by an administrator's full synchronization stay without an owner until they are assigned explicitly, and old duplicate bindings are not resolved to one client automatically. Suspending and unsuspending use the explicit state APIs `/api/rules/enabled` and `/api/sites/enabled`, so upgrade the Veer server before the addon; with an old server that lacks them the addon reports an error and does not fall back to `toggle`, which a retry could reverse.

## Security recommendations

- Do not commit your real `config.json`
- Do not leak the API Key
- Only administrators (uid 0 and `web_admin_groups`) can sign in with a system account, and the password is accepted only over HTTPS or a local connection; to be stricter, forbid root to sign in directly with `web_root_login: false`
- The management interface is bound to `127.0.0.1` by default; do not expose it to the Internet without protection
- For remote management, put it behind a VPN, a bastion host, a reverse proxy with authentication or a restricted management network
- The deployment script shows a newly made API Key only in a first, interactive installation; upgrades and non-interactive runs hide it, so that they do not end up in automation logs
- The Veer Bearer token in the WHMCS addon is the API Key

This section describes Veer's trust model, its default gates and the boundaries that remain the job of whoever deploys it.

### Trust model

Veer is a control plane for the host's network, and its core process has to change interfaces, routes, TC/XDP, nftables and network namespaces. Whoever has the API Key, and every host administrator who can sign in with a system account, is equivalent to a network administrator and can also enable, disable and configure plugins; installing, trusting and updating plugins is left to root on the host (`veer plugin`). With a plugin that runs programs chosen in the panel, this amounts to root on the host: vpn_core runs the proxy core that was downloaded or uploaded there, with the configuration entered there, as root. Where the holders of the API Key must not have that, leave vpn_core uninstalled or keep [read-only mode](API.md#read-only-mode) on. A [read-only key](API.md#read-only-keys) can do none of this. The host's root is always inside the trust boundary, and Veer does not try to defend against root.

Listening on loopback, the default, is the security baseline. Remote management must be inside a trusted management network or a VPN, behind a bastion host, or behind a reverse proxy with TLS and access control; an interface that can be reached from outside should have `web_tls` on. `/healthz` and `/readyz` are open without authentication on purpose and return only a minimal liveness state; all other `/api/*`, `/metrics` and `/debug/pprof/` need a Bearer token or a web session (except the sign-in endpoints under `/api/auth/*`).

### Gates in place

| Boundary | Gate | What it means in use |
| --- | --- | --- |
| Management interface | `127.0.0.1` by default, constant-time token comparison, rate limit on failed attempts (shared by web sign-in and Bearer, counted by the real client behind a trusted proxy); system accounts are limited to administrators and their password is accepted only over HTTPS or a local connection; `deploy.sh` requires at least 24 characters for a new remote configuration, a first change from loopback to a remote address, or an explicit key rotation on a remote listener, while a short key in an existing remote configuration only causes a warning, so that upgrades keep working; the web session cookie is HttpOnly + SameSite=Strict (Secure over HTTPS), and writes need a CSRF token and have their Origin checked; no CORS, limits on request bodies and HTTP timeouts | Normal requests notice nothing; repeated wrong passwords or keys get `429` for a short time; plan to rotate an existing short key |
| Browser | CSP, no embedding, no referrer, a permissions policy; plugin UIs run in a sandboxed iframe without same-origin rights and cannot reach the session | The browser holds only an HttpOnly session cookie and must sign in again after 30 idle minutes or 12 hours; a key kept in `localStorage` by an old version is exchanged for a session and deleted when the panel opens |
| Local files | The configuration, SQLite/WAL/SHM, plugin keys and IPC are `0600/0700` by default; symbolic links at sensitive paths are refused | Unsafe permissions are tightened at start, or the start is refused |
| Plugin supply chain | Plugins are off by default; package signatures, publisher review, TUF repository metadata, digests checked again, atomic installation/rollback and quotas | The first use of a publisher and any extension of permissions need one explicit review |
| Plugin runtime | A separate process by default, full sandbox, seccomp/cgroup/resource limits, explicit permissions and network CIDRs, a host broker | If the host cannot offer the full sandbox, external plugins are refused instead of silently degraded |
| Shared sites | QUIC is off by default; UDP 443 is checked for conflicts together with ordinary rules; only the Initial, which the protocol makes public, is decrypted to read the SNI, and handshake fragments, datagrams and sessions have limits on number, bytes and idle time | QUIC is still TLS passthrough: Veer does not hold the site's private key, does not verify the backend's certificate and does not hide the SNI |
| WHMCS | Sign-in session, CSRF, ownership of resources, checks of product/IP/port/protocol/quota, escaped output; creations by one client are serialized with a database row lock | Normal operations notice nothing; concurrent creations above the limit are refused by the quota |

Shared HTTP chooses the route per request and rebuilds the forwarding headers, so a second keep-alive request cannot slip through on the first one's check. Synchronizing WHMCS clients and the life cycle of services uses existing ownership only; a matching backend IP does not prove ownership of a resource, and unbound resources imported by an administrator are not given to a client automatically. Automatic suspending and unsuspending use idempotent APIs with explicit states.

### Deployment requirements

- Use the random API Key made by the deployment script and do not reuse it elsewhere. The configuration of a new installation keeps only its SHA-256; convert an existing one with `veer token hash` (see "Keeping only the SHA-256 of the API Key").
- Do not upload `config.json`, `forward.db*`, `*.veer-secrets.key` or the output of the deployment to tickets, log platforms or artifact repositories.
- A management listener outside loopback must not be exposed directly on a plain Internet link. A reverse proxy should limit the sources itself and verify certificates.
- Install plugins only from sources you trust. A signature proves the publisher and integrity and is not a security audit of the code; external dataplane plugins run trusted eBPF objects.
- Plugins are installed only by root on the host (`veer plugin install`); the panel and the API over the network use and control installed plugins and never change which plugin code runs. That covers the code of the plugin, not the programs a plugin starts: the cores of vpn_core are chosen and configured in the panel. A plugin can declare `exec` explicitly; its commands run through the parent process with the service's privileges and are not limited by the plugin sandbox, `net_access` or the plugin's cgroup, so protect local code and executables and check the parameters of remote actions.
- Before turning QUIC on for a shared site, make sure that UDP `443` is allowed and that the backend really offers QUIC on the same HTTPS port. An actual SNI hidden by ECH, connection migration, rotation of unknown CIDs when a client endpoint is reused, and verification of the backend's TLS identity are not handled by the shared proxy at present.
- The shared sites of WHMCS check at present that the backend IP belongs to the client, but do not prove that the client owns the domain entered. In a multi-tenant environment, add a domain verification on the business side before offering this feature, or offer it only to trusted clients.

### Remaining risks and further gates

1. Signing in with a system account reads `/etc/shadow` directly and does not go through PAM: lockout, second factors and access control policies in PAM do not apply to the web sign-in, and LDAP/SSSD accounts cannot sign in. The web sign-in has no second factor at present and relies on the rate limit and fail2ban against guessing. The API Key is still one long-lived shared credential with full access; named keys that are revoked one by one exist only as [read-only keys](API.md#read-only-keys).
2. The core service is still a network daemon with high privileges. systemd limits the writable paths and the capability set, but `CAP_SYS_ADMIN` and others are needed for plugin namespaces and network orchestration; operations that a broker with low privileges could take over should go on being split off.
3. Domain ownership and quotas across processes in WHMCS are boundaries of business authorization and of concurrency. The quota race has been fixed; domain verification has to be designed around the actual source of domain assets, and a DNS result must not be passed off as proof of ownership.
4. Stability and performance tests need Linux as root, real kernel capabilities and a repeatable hardware baseline. Before a release, run `sh scripts/verify-plugin-release.sh stability` and `performance` on a dedicated test machine according to the risk of the release. `privileged` (privileged plugin integration and the PPPoE black box) already runs as root in GitHub CI and can still be repeated by hand on a dedicated test machine.

### Release gates

GitHub CI runs the Rust tests, clippy, cargo audit, vet and build of the Go black-box drivers (the tests of the Go baseline), Node unit tests, Playwright E2E, npm audit, PHP syntax, shellcheck, the plugin SDK contract and deterministic packaging, and as root the privileged plugin integration tests and the PPPoE black box (any skipped test is a failure). Every change to a security gate must come with a regression test and must not pass by degrading silently.

## License

Copyright (c) 2026 Unicode01. Veer is dual-licensed: under the [GNU Affero General Public License, version 3 only](../LICENSE), or under a separate [commercial license](../LICENSE-COMMERCIAL.md) (`unicode@un1c0de.com`). These parts have a license of their own:

| Part | License |
| --- | --- |
| The kernel module `kernel/veer_kfuncs/` and its header `plugins/include/veer_kfuncs.h`; the eBPF programs in `internal/app/ebpf/` and `plugins/*/*.bpf.c`, and those written inside Rust files; the two test programs that include their headers, `scripts/verify-flow-time.c` and `scripts/verify-nat-probe.c` | [`GPL-2.0-only`](../LICENSES/GPL-2.0-only.txt) |
| The plugin SDK, which is what `veer-plugin-sdk.tar.gz` contains apart from `veer_kfuncs.h`: `sdk/` without `sdk/native/worker/`, `plugins/include/veer_plugin_helpers.h` and the guides in it; also the files `veer plugin init` writes | [MIT](../LICENSES/MIT.txt) |
| What comes from other projects: ported code, `third_party/` and the fonts | The license of that project, see [THIRD-PARTY-NOTICES.md](../THIRD-PARTY-NOTICES.md) |
| Everything else: the daemon, the panel, the plugin worker and the bundled plugins | `AGPL-3.0-only`, or the commercial license |

The kernel gives its GPL-only helpers and functions only to programs and modules with a GPL-compatible license, and the AGPL is not one of those it accepts. The eBPF programs and the module run in the kernel as programs of their own, so they stay under the GPL in both cases, and a commercial license does not change that.

Everything published before this change, which includes every release up to v0.8.1, stays under the MIT license it came with.
