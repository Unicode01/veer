# Optional Kernel Extension

English | [简体中文](KERNEL.zh-CN.md)

`veer_kfuncs.ko` gives TC/eBPF plugins versioned packet processing capabilities. The binaries of GitHub Releases support the module (the probe and the module sources are embedded) but do not include a `.ko`; a local `release.sh` builds without support by default. Neither build calls kbuild or adds the privilege to load modules, and a host that never had the module installed for any kernel uses the basic dataplane as usual and is not asked to rebuild. The basic PPPoE/WG plugins keep using the original eBPF path.

## Data path

The control plane, Veer's NAT/flows/policies and the plugin orchestration keep their existing division of work. The plugin's control plane chooses the object, prepares interfaces and maintains the configuration; the work per packet is done by TC and the kernel.

| Operation | What the module does |
| --- | --- |
| PPPoE egress | Takes a GSO skb, segments it in C, adds the PPPoE length and checksum to each segment and sends it to the physical WAN; the network header stays on the IP packet inside, where the queue of the port reads it (1.3.2) |
| PPPoE ingress | Checks the session and length, removes padding, adjusts the skb header, and hands the packet to local ingress through single-interface GRO cells or the compatible veth GRO |
| WG egress | Removes the Ethernet header and hands the L3 skb to the kernel's WireGuard, keeping GSO |
| WG ingress | Adds an Ethernet header and returns to the core's reply flow through WAN Core's local border, with GRO/GSO allowed |

The new helper lets VPN and PPPoE use a single-interface WAN border; the compatible path keeps the local/pipeline veth. NAT and interface leases are managed by WAN Core in both cases. The gain comes from fewer handover layers, later segmentation, and fewer BPF calls and packet moves per segment; the module still works on an skb clone of its own, with COW where needed.

The enhanced veth-compatible path of PPPoE turns GRO on for local and TSO off for pipeline, so that decapsulated TCP data packets enter the existing NAPI/GRO through the two-way veth peer in the same netns. Pure ACKs keep the original receive path, so that uploads in the other direction are not slowed down; UDP, ICMP, IPv4 fragments and IPv6 with extension headers use the original path too. When GRO is off, the peer does not qualify or TSO is still on, it falls back to direct local ingress automatically. The single-interface path uses the GRO cells of that WAN itself, needs no peer, and also keeps the fast receive path for pure ACKs.

### PPPoE packets merged by the kernel (Linux 7.2 and later)

Mainline has PPPoE GRO/GSO from 7.2 on (55a5d8fca836; 6.18, 7.0 and 7.1 do not have it, nor does Ubuntu's 7.0). It is registered by the kernel's `pppoe` module: once that is loaded (because pppd uses kernel mode PPPoE on the host, for example), TCP packets of one session that arrive on the physical card are merged before TC, with up to 64 KB of payload behind one PPPoE header. pppoe_client 1.13.5 and helper 1.3.1 and later accept such packets; earlier versions drop or damage them, and TCP downloads are left with about 1 Mbit/s. With an old version on such a kernel, `ethtool -K <physical WAN> gro off` avoids the problem.

A merged packet carries a segment length and a checksum of the pseudo-header only, both recorded by position in the buffer, so what follows the 8-byte PPPoE header must not move when the header is removed. The basic dataplane strips the PPPoE header as if it were two VLAN tags, with `bpf_skb_vlan_push` / `bpf_skb_vlan_pop`; the helper moves the skb head forward directly and checks the MTU by the segment length. The `merged` check of `scripts/verify-kfuncs-packets.py` builds the same packets on any kernel with a tap that has virtio headers (IPv4/IPv6, up to 64 KB) and requires every segment, once split again, to equal the sender's original frame byte for byte; on a kernel that merges by itself it also runs a download. Verified on 2026-12-18 in a 7.2.0 virtual machine (basic dataplane) and in a 6.12 virtual machine with the same GRO code (basic dataplane and helper), single-flow download:

| Path (6.12 virtual machine, physical port merging with GRO up to 64 KB) | IPv4 / IPv6 before the fix | IPv4 / IPv6 after the fix |
| --- | --- | --- |
| Basic | 1 / 133 Mbit/s | 330 / 363 Mbit/s |
| helper | 1 / 1 Mbit/s | 2864 / 2723 Mbit/s |

Without merging, the same virtual machine reaches about 390–590 Mbit/s on the basic path and about 1.8–2.7 Gbit/s with the helper: the sender of the basic path encapsulates packet by packet and is the bottleneck of this topology, so merging gives it nothing extra.

## Building and deployment

The one-command deployment is the easiest: release binaries already support the module. Install make, the compiler the kernel uses and matching headers on the target host, then run the command below. bootstrap runs `veer kfuncs build` with the downloaded binary and hands the module to deploy for installation:

```sh
VEER_BUILD_KERNEL_MODULE=1 VEER_INSTALL_KERNEL_MODULE=1 bash <(curl -fsSL https://raw.githubusercontent.com/Unicode01/veer/refs/heads/main/bootstrap.sh)
```

To build it yourself, prepare a compiler, clang, kmod, pahole and the headers/build tree that **match the target kernel exactly**, on the target Linux host or in a matching build environment. The enhanced path needs Linux 6.1+ with the BPF syscall/JIT, kernel BTF, modules, module BTF and `CONFIG_GRO_CELLS` enabled; what counts in the end is the actual kfunc probe. A distribution's signing policy or Secure Boot/lockdown may also prevent loading; the administrator then has to sign and trust the module.

```sh
# The original way of building still has no module by default.
bash release.sh amd64

# Only a binary with support, without compiling a .ko (used by release builds); build the module on the target host with veer kfuncs build.
VEER_KFUNCS_SUPPORT=1 bash release.sh amd64 arm64

# Optional: natively build the module for the running kernel, the probe and a binary with support.
VEER_BUILD_KERNEL_MODULE=1 bash release.sh amd64

# Upload the binary, the deployment script, the configuration and kernel/<release>/veer_kfuncs.ko together.
VEER_INSTALL_KERNEL_MODULE=1 bash deploy.sh
```

On ARM64 hosts use `arm64`. The veer binary can be cross-built; the `.ko` must match the target architecture, kernel configuration, symbol versions and vermagic, so a module built on one host is not something to distribute for Linux in general. Rebuilding after a kernel update is described in "Kernel upgrades" below. bootstrap does not install the headers and tools needed to build the module.

Building it alone, and with a build tree in another place:

```sh
KDIR=/lib/modules/$(uname -r)/build sh scripts/build-kernel-module.sh
cargo build --release -p veer --features veer_kfuncs   # target/release/veer
```

If the headers package has no vmlinux, the script uses a matching base BTF, pahole and `resolve_btfids` to add the BTF, only while the module has none; both tools that update the ELF in place and tools that write a separate BTF file are supported. A native build reads `/sys/kernel/btf/vmlinux` by default; for another kernel `VMLINUX_BTF` must be given explicitly. If the distribution does not package the tool, build `tools/bpf/resolve_btfids` from the matching kernel source and name it with `RESOLVE_BTFIDS=/absolute/path/resolve_btfids`. The base BTF of another kernel cannot stand in for the matching one.

Veer loads `<directory of the veer executable>/kernel/<uname -r>/veer_kfuncs.ko`, which must be a regular file owned by root without write permission for group or world. The systemd unit adds `CAP_SYS_MODULE` and prepares `/run/veer-kfuncs` once a module has been deployed for any kernel version; the default deployment does not add this privilege. When the module is missing, loading is refused, or the ABI/probe is incompatible, the reason is recorded and the basic path is used.

`VEER_INSTALL_KERNEL_MODULE=1` installs every `kernel/<release>/veer_kfuncs.ko` in the upload directory and checks for each that the directory name matches the vermagic. At least one version is needed; a missing module for the running kernel is only a warning. The check is done before the configuration or plugins are changed, and module files are replaced atomically; when a failed update is rolled back, every old module file is restored and added files are deleted. A module that is already loaded follows the reference and unload rules below; running code is never replaced by force.

### Kernel upgrades

A binary built with `--features veer_kfuncs` embeds the module sources that match its own probe. After a kernel upgrade and a reboot there is no module in the directory of the new version, and Veer starts as usual with the basic dataplane. If a module was installed for another kernel before, the start-up log, `kernel_helper_module` in `GET /api/kernel/runtime` and the kernel runtime page of the WebUI name the missing kernel version, the versions that have a module and the command to rebuild. Install the headers of the new kernel, then run on the host:

```sh
veer kfuncs status       # use /opt/veer/veer if it is not linked into PATH
veer kfuncs build
systemctl restart veer   # OpenRC: rc-service veer restart
```

`build` needs root, make, the compiler the kernel uses and the headers (`linux-headers-<release>` on Debian/Ubuntu, `proxmox-headers-<release>` on Proxmox VE, `kernel-devel-<release>` on RHEL/Fedora); when the headers have no vmlinux it also needs pahole and `resolve_btfids` (pahole writes the BTF through objcopy of binutils, like kbuild, so LLVM is not needed). The module BTF is made from `/sys/kernel/btf/vmlinux` of the running kernel, so by default the command is run after booting the new kernel. The sources are unpacked and built in a private temporary directory; after the module name, vermagic and BTF have been checked, the result is installed atomically as a 0644 file owned by root. `--force` is needed when the module already exists. After restarting Veer, newly dialled PPPoE sessions use the single-interface border.

You can also build for a kernel before booting it: `--kernel <release>` with that kernel's `--vmlinux-btf` (a vmlinux from a debug package, for example), and `--kdir` for a build tree in another place; or build on another host, put the result into `kernel/<release>/` of the upload directory and let deploy install it.

Nothing is compiled automatically by default, because that needs a toolchain and matching headers on the host all the time. If you want it, turn it on with `veer kfuncs dkms install` of the next section. Even when compiling and the probe succeed across major versions, this does not prove that the GRO/skb semantics are unchanged; run `scripts/verify-kernel-module.sh` on a test machine before upgrading to another major version.

### Rebuilding automatically after a kernel upgrade (DKMS)

```sh
apt install dkms proxmox-default-headers   # Debian: linux-headers-amd64 (cloud kernel: linux-headers-cloud-amd64), Ubuntu: linux-headers-generic
veer kfuncs dkms install                   # to undo: veer kfuncs dkms remove
```

`install` registers the module sources embedded in the binary with DKMS (`/usr/src/veer_kfuncs-<version>/`), writes `kernel/dkms.json` in Veer's directory, and has DKMS build once for the running kernel, so the whole chain is verified right then. The headers meta package makes every new kernel come with its headers. Later kernel upgrades have two steps:

1. **When the new kernel is installed (DKMS)**: DKMS runs `dkms-build.sh` in the source directory, which calls the Veer binary with `veer kfuncs build --dkms-output` to compile the sources embedded in the binary (the ones that match its ABI probe) for the new kernel. The new kernel is not running yet, so its BTF cannot be read from it. Only when the headers include a vmlinux, or the kernel's vmlinux can be found (`/usr/lib/debug/boot/vmlinux-<release>`, `/usr/lib/debug/lib/modules/<release>/vmlinux`, `/boot/vmlinux-<release>`), is a module with BTF built and put into Veer's directory, ready as soon as the new kernel boots. The headers of Debian 12/13 include a vmlinux that has only the BTF, so a usable module is built when the kernel is installed; those of Proxmox VE do not, which leaves it to the next step. Otherwise this run only checks that the sources compile for the new kernel and records the result in `kernel/<release>/auto-build.json`. If compiling fails, a placeholder module that is never loaded is installed and DKMS completes as usual: an optional module must not block a kernel upgrade. Veer never loads the copy that DKMS puts into `/lib/modules/<release>/updates/dkms/`.
2. **After booting (the main path)**: the daemon starts as usual and uses the basic dataplane when there is no module for the running kernel, so the network does not wait for compiling. 10 seconds after it is ready, if the running kernel has no module and none is loaded, the daemon runs the same build as `veer kfuncs build` in a background thread at nice 19 (with the BTF of the running kernel), installs the module into Veer's directory, writes the hot restart marker and exits normally. The service manager (systemd `Restart=always`, OpenRC supervise-daemon) starts it again; the new process hot-starts and loads the module, with connections and the kernel's NAT state kept. Once the new process is ready it deletes the marker written this time.

When this fails (no headers, or compiling or making the BTF fails), the reason is written to `kernel/<release>/auto-build.json`, and `kernel_helper_module.auto_build` in `GET /api/kernel/runtime`, `veer kfuncs status` and the kernel runtime page of the WebUI show it with the command to rebuild. Once the same sources have failed to build on the same kernel after booting, they are not tried again automatically, so that not every start compiles; the exception is a failure for missing headers when the headers have been installed since. `veer kfuncs build` can be run by hand at any time.

- The DKMS package is named `veer_kfuncs` with the version `<MODULE_VERSION>-<first 8 digits of the sources' SHA-256>`. Registering again first removes the old versions Veer registered, recognizing only source directories with the signature file `.veer`. `remove` unregisters, deletes the source directory and `kernel/dkms.json`, and keeps the modules already installed in Veer's directory.
- While `kernel/dkms.json` exists, deploy.sh gives the service `CAP_SYS_MODULE` and prepares `/run/veer-kfuncs`; when an update of Veer changes the sources it runs `veer kfuncs dkms install --refresh` to register them again (without compiling). After the first `install` on a host that never had the module, the service needs one more deployment before it may load modules. Until then the daemon still builds the module in the background but does not hot-restart for it, and the log says why.
- Restarting itself needs a service manager that starts the process again after it exits, and a configured hot restart marker (`VEER_HOT_RESTART_MARKER`, which all units of deploy.sh have); otherwise the daemon only records "built, restart Veer to load it". The systemd unit of deploy.sh treats 75 as a normal exit (`SuccessExitStatus=75`), so the log shows no failure.
- The headers meta package must be of the same flavour as the kernel that actually boots: on a Debian cloud image, installing `linux-image-amd64` also upgrades `linux-image-cloud-amd64`, and GRUB boots the cloud kernel of the same version by default. When that one has no headers, the status page names the package to install.
- If the Veer binary has been moved away, `dkms-build.sh` compiles the registered sources directly (without BTF) and still does not make the kernel installation fail.
- Distributions that run `dkms autoinstall` at boot (such as Fedora's dkms.service) compile once, before the network is up, for a kernel that was not built when it was installed; Debian/Ubuntu/PVE run it only when a kernel is installed.

The acceptance script `scripts/kfuncs-box/run.sh` (real dkms, egress NAT in a netns with a TCP flow that ticks every 20 ms, and a loop that restarts after 3 seconds in place of the service manager) passed 63/63 on the test machine on 2026-12-14 (Debian 12, 6.12.117 cloud, 4 cores, dkms 3.0.10):

- `dkms install` took 7.1 seconds and built a module with BTF for the running kernel and handed it to Veer. Another installed kernel, 6.12.74, was handed over as well when its headers had a vmlinux; with the vmlinux taken away only the compile check ran (recorded as `checked`, no module for it in Veer's directory). Without the Veer binary `dkms-build.sh` compiled the registered sources; when the sources did not compile or Veer's build failed, the placeholder module was installed with exit code 0.
- The path after booting: 5.0 seconds after the daemon started, the client was connected through the basic dataplane's NAT; compiling started 10.1 seconds after the API answered and took 3.7 seconds, then the process exited with 75. From the exit until the new process's API answered took 8.4 seconds (3 of them the restart delay), with the module loaded, the marker deleted and exactly one build. The TCP connection was the same one throughout and never broke; the longest gap between ticks was 26 ms.
- Without headers: `failed` and `headers_missing` are recorded, `reason` in the API ends with the cause, and the process does not restart. The next start does not compile again and says so in the log; after the headers are back, the next start compiles, hot-restarts and loads.
- After `dkms remove` nothing is left in dkms, `/usr/src` or `/lib/modules/*/updates/dkms`, and the modules in Veer's directory are kept.
- With headers of the running kernel that have no vmlinux and a host without llvm-objcopy (the script puts a program of the same name in its place that always fails), a module with BTF is still built.

A real upgrade with reboots: on 2026-12-14 in a throwaway PVE virtual machine (Debian 13 cloud image, 4 cores, 4 GB, dkms 3.2.2; the test network was set up before `veer.service`, and the client received a TCP flow ticking every 20 ms through egress NAT):

- On the generic kernel 6.12.117 `dkms install` took 14.4 seconds, and the module was loaded after redeploying.
- Upgrade to 6.12.121 (`apt-get install linux-image-amd64 linux-headers-amd64`, 45 seconds): DKMS built a module with BTF from the vmlinux in the headers and handed it to Veer. After the reboot Veer started 9.1 seconds after boot and loaded the module at once; the client connected at 15.1 seconds and was not interrupted afterwards.
- 6.12.121 cloud, with the vmlinux of the headers taken away with dpkg-divert (as on Proxmox VE): when the headers were installed DKMS only ran the check. After the reboot Veer started at 8.3 seconds, the basic dataplane was ready at 8.9 and the client connected at 13.9; the background build started at 23.5 seconds, took 4.3 seconds and the process exited with 75, was started again 3 seconds later, and at 36.8 seconds had hot-restarted with the module loaded. The connection was the same one throughout, with a longest gap between ticks of 21 ms. Starting this kernel again loads the module directly without compiling.
- This step failed the first time: pahole uses llvm-objcopy by default to write the BTF, and the host had no LLVM (the test machine has it, so the problem had not shown). `build.sh` now makes pahole use objcopy, as kbuild does.
- 6.12.100 cloud without headers: the client connected 13.4 seconds after boot, `failed` and `headers_missing` were recorded at 23.4 seconds, the API and `veer kfuncs status` named the package to install, and the process did not restart (NRestarts=0).

## Life cycle and the contract with plugins

Veer loads and probes the module before it starts plugins. The host publishes `dataplane.kfuncs.handoff.v1` only after the probe has really called the function, and `dataplane.kfuncs.handoff_ingress.v1` only after another probe has called the receive injection, so an old module is never reported wrongly. Plugins choose their object through `plugin.host().available_features`. VPN has three objects, the basic one, `-kfuncs.o` and `-direct.o`; the veth peer is left out only when both the new capability and the direct object are available. Building plugin objects does not need the module's headers.

A capability is the result of the module instance that is running, not the same as a build option. When a module appears, goes away or is loaded again, the capability query probes again for that instance. Programs that are attached do not change their object because of one query; a normal reload or restart is needed to coordinate objects and interface settings.

helper 1.2.0 adds the single-interface border `veerwan`. After a separate probe has really called `veer_kfuncs_wan_v1()`, the host publishes `dataplane.kfuncs.wan.v1`. PPPoE 1.8.0 and WAN Core 1.6.0 use `direct_gro` for new sessions: local TC egress encapsulates and segments GSO, and TC ingress of the physical WAN decapsulates into the GRO cells of that interface; pure ACKs bypass the merging queue. Each PPPoE WAN adds only one interface and keeps GRO for downloads. Without this capability the original veth path stays in use. A veth session that is online is not taken down by a plugin upgrade; the border changes only when the session is dialled again.

`net.link.ensureHelperWAN()` has the same `net.admin` and `link.create` interface scope, ownership and rollback rules as the other APIs that create interfaces. The GRO queues are created and destroyed together with their interface, and ordinary dummy/veth devices are not affected. When the interface is missing, has the wrong type or the helper is unavailable, only the tunnel concerned is disabled, and its configuration is kept and tried again. Unloading the module unregisters all its `veerwan` devices, so the references of the active dataplane must still be released normally first.

### Bridge paths (helper 1.3.0)

helper 1.3.0 adds `veer_bridge_path_v1()`: given the ifindex of a bridge (or of an 802.1Q device on a bridge) and a destination MAC, it uses `dev_fill_forward_path` (the same kernel interface nft flowtable uses) to read which member port the frame leaves the bridge through and its VLAN tag on that port (0 means untagged). Only 802.1Q is recognized; two tags, 802.1ad and tags added by a switch chip all return `-EOPNOTSUPP`. The member port must be running and have a carrier. At start the daemon first loads the module, then really calls the function with a separate probe, and after that succeeds it loads the TC object with the load-time setting `forward_load_bridge_kfunc=1`. When the probe fails (no module or an old one), these calls are rewritten before loading into poison calls the verifier can never reach, the program has no reference to the module, and the behaviour is exactly the same as without this feature. A module loaded while the daemon is running takes effect at the next start or hot update; the hot update preflight compares with the setting that is about to take effect. While programs refer to the module it cannot be unloaded; the references are released with the programs (within a few seconds).

With it, "Next hops behind a bridge" in the [README](README.md) is no longer limited to ordinary bridges:

- For bridges with VLAN filtering or STP, and for 802.1Q devices on a bridge that sends straight to its ports, the kernel resolves the next hop. Flow cache records and direct port forwards store the member port and the tag, and the tag is added with `bpf_skb_vlan_push` before sending (PCP 0); it is not added when the VLAN is untagged on the port. An ordinary bridge still uses the (bridge, MAC) table mirrored in userspace, as without the module.
- A port's STP state is private data of the bridge, and reading it in the kernel needs RTNL, so the kfunc does not read it. The daemon reads each member port's state from the link information (`IFLA_BRPORT_STATE`) and writes the usable ports into `tc_bridge_links` (4096 entries at most): up, forwarding, not a bridge, MTU no smaller than the bridge's. Programs send only to ports in this table; when the port the kernel resolved is not in it, the packet goes through the bridge as before. The kernel sends a link event when a port's state changes and the daemon compares at once; when a port no longer qualifies, or a bridge is no longer resolved by the kernel, all records are invalidated at once.
- For bridges resolved by the kernel no stations are written into the (bridge, MAC) table, but the daemon still remembers in memory which port each station (bridge, MAC, VLAN) is on, and invalidates all records at once when a station moves to another port.
- The original path is kept (with the reason in the log) for bridges with spanning trees per VLAN (MST), 802.1ad VLAN filtering, 802.1ad VLAN devices, VLAN devices with an egress priority map (`egress-qos-map`), and whenever the bridge or the VLAN device has a qdisc other than the default, an egress filter or a program.

Root tests on the test machine (kernel 6.12, 4 vCPUs), with replies of egress NAT at about 12,000–16,000 packets per second, 3 rounds each. On a bridge with both VLAN filtering and STP, with the port's PVID untagged, all replies left from the member port without a tag, with 2–3 per second through the bridge's transmit path. With the client in VLAN 7 and the router's address on an 802.1Q device of the bridge, replies left from the member port with tag 7 (the client receives them only on its VLAN device), with 6–7 per second through the bridge and the VLAN device. A port still learning under STP, and the one blocked by STP when two ports form a loop, were not written into the table. When a station moved to another port, the records pointed to the new port within 0.2–0.3 ms, and the old port sent 0–1 packets in the following second. A port disabled by hand (`state 0`) sent 0 packets from the second second on. On a bridge without STP the kernel immediately puts a port set to blocking by hand back to forwarding (`br_port_state_selection`), so use disabled to block by hand.

Verifier matrix: clang 14/18/21 × 6.12, 5.10.0-32, 5.15.0-25 and 5.15.0-203 all load, and on 6.12 also with the module loaded and `forward_load_bridge_kfunc=1`. The largest program on 5.15.0-203 (clang 14) grew from 547,494 to 552,401 instructions. The object has 62 kfunc calls and reads this setting in 162 places.

Cost per packet (bpftime of `scripts/qos-box`, two devices behind an ordinary bridge, 4 TCP flows of 50 Mbit/s, segmentation offloads off, median of 8 alternating rounds): the 6a baseline took 311.5 ns down / 312.4 ns up, the new version without the module 311.4 / 316.3 ns, with the module 314.9 / 310.6 ns. All differences are within ±1.8%, comparable to the ±4% variation of single samples. An ordinary bridge still uses the userspace mirror, and with the module present there is only one more lookup in `tc_bridge_links`.

Limits: the tag's PCP is always 0; MST and 802.1ad are not resolved by the kernel; a module loaded while the daemon is running takes effect only at the next start or hot update.

PPPoE keeps the non-secret preparation parameters of a live session. If the mode changes during recovery, the interface offload leases it holds are updated through `apply_session` of WAN Core; it does not dial again or mark an online WAN as prepared/down. When preparing an interface fails, the tunnel map is emptied and the configuration is kept and tried again. Packets of the router itself and of its guests reach the boundary with checksums that are still to be finished. The module finishes them; in the base mode the port of the line does. A network card that offloads the checksums of plain IPv4 and IPv6 packets only (`tx_generic` of `net.link.getOffloads()` is `false`) may not find the packet behind the PPPoE header, so for such a card the boundary's TX checksum offload is off and the kernel finishes the checksums there. A live session follows a change of the port at the next check, without a redial. WG likewise coordinates GSO/GRO by the object actually selected during apply/repair.

A shared daemon lease keeps overlapping starts and upgrades from unloading each other's module. Only the last Veer that exits normally tries to unload the module, and only if it loaded it itself: the boot ID and a random instance made at every load of the module mark the ownership together. A module that was loaded by hand or replaced is not unloaded by Veer. While BPF references remain or privileges are missing, the module is kept and the log says so; it is never unloaded by force.

A hot update keeps the module and the existing BPF/session references, and the successor takes over their life cycle. Replacing the `.ko` on disk does not replace the code of the running module; a new start loads the new module only after the old references have ended and the module has been stopped and unloaded normally. An abnormal exit does not take down the active dataplane by force either; the successor can resume management through the ownership record.

The module has a `MODULE_VERSION`, so modpost records `srcversion` (a hash computed from the module's sources), and after loading the same value appears in `/sys/module/veer_kfuncs/srcversion`. `veer kfuncs status` compares the loaded module with the module file of the running kernel and shows the versions and srcversions of both and `same sources`; when they differ it says how to load the new file. `veer kfuncs build` makes the same comparison after installing: with the same sources no restart is needed, when no module is loaded any start (including a hot update) loads it, and when a module from other sources is loaded a full restart is needed. A full restart is `systemctl restart veer` without the hot update marker; it clears the kernel's NAT and flow state and restarts the plugin processes. Rebooting the host works too. If the module is still loaded after a full restart (because Veer did not load it, or it still has references), stop Veer and run `rmmod veer_kfuncs`. When the module the daemon found loaded at start differs from the file, it logs one line, and `kernel_helper_module` in `GET /api/kernel/runtime` also gives both srcversions and `reload_hint`.

## Hot update preflight

During a hot update the old process pins its flow, NAT and stats maps under `/sys/fs/bpf/forward/hot-restart/<engine>`, and the new process compares them one by one with its own object. If the type, key/value size or flags of any map differ from the new object, or the compatibility token does not match (`kernel_traffic_stats` was switched), the new process gives up the handover and uses new maps, which the log records as `... (cold restart)`; the kernel's NAT connections and rule counters are lost. Capacity does not matter: flow/NAT maps are taken over at the size they had (the next section says in which role), and stats are copied when the capacity is too small.

The switch of `device_table` (the device table) is not part of the compatibility token, and turning it on or off does not change the result: the layout of the connection table stays the same and connections are taken over as usual. The switch only enters the object hash, so the new process loads the programs again. The three maps of the device table are neither pinned nor handed over; the new process writes them again with the numbers stored in the database, and old connections are matched to their devices within a second (see sections 3.1 and 3.3 of [DEVICES.md](DEVICES.md)). The same goes for `tcp_latency` (the handshake times); its map is not handed over either and starts empty.

The exception is a value that only had fields appended: the old value is then a prefix of the new layout, and instead of taking the map over the new process creates one with the new layout and copies the entries, with the appended part zero. The log records `copied pinned tc maps: ...`. At present this concerns the two kinds of TC connection entries: `flow_value_v4` had a 40-byte flow cache record appended after 64 bytes (d9041cb), and `flow_value_v6` a 56-byte IPv6 record after 112 bytes. When upgrading from an earlier version, the old process's `flows_v4` and `flows_v6` are copied this way into the new process's old bank, and connections are kept. The copy is made once after the new set is loaded, while the old programs are still processing packets on the old maps; after the new programs are attached it is compared once more to add what the old programs created, updated and closed in the meantime, without overwriting entries the new programs have changed. Which maps may be copied, and the sizes of their old values, are listed in `tc_layout_rule` (`crates/veer-ebpf/src/hotrestart.rs`). To extend the value of a kept map again, only append fields for which zero means "not set", and add the old size to this table; any other change is still a cold restart.

### When the flow and NAT maps stay in use

A hot restart, and a rebuild of a running engine, keep the flow and NAT maps of an address family in use when they are the maps the engine would create now: the same layout, capacity and allocation (per entry or in advance), and none of them more than 75% full. Connections then stay in the active maps, where the flow cache works for them, and no second set of maps is created. A restart after an experimental feature such as `kernel_tc_prepared_l2` was switched, or with a new version whose map layout is the same, takes this way.

Otherwise these maps become the old bank of the family and the engine creates new active maps: after `kernel_flows_map_limit` or `kernel_nat_ports_map_limit` was changed, when the maps grow, when the layout changed, and when a map is more than 75% full, so that new connections have room. New connections use only the new maps. Packets of the connections in the old bank take the full path, which looks there after the new maps, and are never sent from the flow cache; every packet that belongs to no connection the engine knows, such as those of the router itself, is looked up in both as well. While an old bank drains, the next hot restart or rebuild takes over both banks as they are.

An old bank drains as its connections close or time out (`kernel_tcp_established_idle_timeout_seconds` for idle TCP connections). When the maintenance has found it empty twice in a row, usually within two minutes of its last connection, the programs no longer look there (log: `the old IPv4 flow bank is empty`), and `flows_map_old_capacity_v4` and `nat_map_old_capacity_v4` return to 0. The empty maps themselves are freed at the next hot restart or rebuild. Connections are not moved from an old bank into the new maps: a connection consists of up to four entries that have to stay consistent, and the programs change them at any moment without a lock that userspace could take, so a move could lose the end of a connection and with it a NAT port.

### IPv6 maps on demand

With `kernel_ipv6_maps` off (the default) the TC and XDP engines each decide for themselves: while an engine has no IPv6 rules, `rules_v6`, `flows_v6`, `nat_ports_v6` and `nat_peers_v6` have only 1 entry (like the placeholder maps of the old bank; all are hash maps, and the IPv6 programs are not attached). The periodic maintenance (cleanup of flows/NAT, counting, usage, pressure and orphan cleanup) skips these placeholders, and the IPv4 bank gets the whole maintenance budget. As before, the IPv6 NAT maps get their capacity only when NAT maps are needed. With `true` the IPv6 maps always have the full capacity. Measured (kernel 6.12, 3.9 GB of memory, 131072 entries each for flows and NAT, TC engine with egress NAT; the adaptive NAT map was later halved to half of the flow map, so both numbers are smaller now): the four IPv6 maps at full capacity take 69.6 MB of kernel memory (149.8 MB for all maps), as placeholders 7 KB together (80.2 MB for all maps).

When the first IPv6 rule arrives, the engine does not write into the placeholders in place but rebuilds once (the same path as growing a map); the log and `last_reconcile_mode` in the runtime view say `rebuild`, and `ipv6_maps` of the engine is `true` from then on:

- When the old bank is free (nothing being migrated), the placeholders become the IPv6 old bank and IPv6 maps are created at full capacity; the IPv4 maps stay in use when they fit (see the previous section), else they become the IPv4 old bank. IPv4 connections go on matching either way and are not interrupted.
- While the old bank is still draining, the IPv4 maps stay as they are. If the IPv6 old bank is free, the placeholders move there and IPv6 maps of the full capacity are created (log: `sizing the IPv6 maps for IPv6 rules while the IPv4 banks drain`). If the IPv6 old bank is taken too (only when the maps have just shrunk back to placeholders and IPv6 is needed again at once), the placeholders stay and the engine shows as degraded (`live_preserve`). Once the IPv6 old bank has drained, `ipv6_maps_growth_ready` in the engine view becomes `true`; the monitoring loop checks every 30 seconds and triggers the rebuild (log: `old IPv6 bank is empty and its IPv6 maps can be sized`) without waiting for the IPv4 bank, even if no rule has changed. If the IPv6 maps are still placeholders after such a rebuild, `map_growth_backoff` in the engine view is `true` and no rebuild is made for this reason for 10 minutes.

A map in use never shrinks in place: after the last IPv6 rule is deleted the IPv6 maps stay as they are, and only the next rebuild for another reason goes back to placeholders (the old ones drain in the old bank).

In a hot restart the capacity still does not affect compatibility. When the new process has no IPv6 rules and the predecessor's IPv6 flow/NAT maps are all empty, it creates its own placeholders and does not take over the empty maps (whether they were placeholders or of full capacity); when they are not empty they are taken over as usual (into the old bank, or kept unchanged while the old bank drains). When the new process needs IPv6 maps of full capacity and the predecessor left placeholders, the placeholders go into the old bank (also while the old bank drains, if the IPv6 old bank is free) and the new process creates full ones. If the IPv6 old bank is taken, the placeholders stay and the engine shows as degraded, and the monitoring loop makes up for it with a rebuild once the old bank has drained. `hot-restart check` compares as a new process that needs the IPv6 maps and lists every kept IPv6 map. It does not know the capacities the new process will ask for, so it lists flow and NAT maps under their own names when nothing but the capacity could speak against keeping them in use; with other capacities they become the old bank, which keeps the connections as well.

Check beforehand with the binary that is about to be installed:

```sh
./veer-linux-amd64 hot-restart check --install-dir /opt/veer
/opt/veer/veer hot-restart check     # checks the installed version
```

The preflight needs root and only reads. It loads the TC/XDP objects embedded in this binary with the settings of `<install-dir>/config.json`. While the daemon is running it finds the maps that would be pinned on stopping from the BPF programs the daemon holds; when the daemon has stopped and the handover has not been taken yet it reads the pins. It then compares them one by one by the new process's takeover rules and lists for each map whether it is taken over (`ok`), copied (`copy`, `copied: true` in the JSON) or incompatible, with the reason, and ends with `hot`, `cold` or `nothing pinned` (there is no state to keep). `--json` prints the same, with `verdict` being `hot`, `cold`, `none` or `unknown`; `--no-inherit-stats` corresponds to the parameter of the same name of deploy.sh. bootstrap.sh runs the preflight before deploying and prints the result, which does not change the deployment.

The preflight does not load programs, so failures while loading, such as the verifier rejecting the new object, still fall back during the restart. From this version on the daemon records the compatibility token in its runtime metadata; an earlier daemon has no such record, and the preflight assumes that its `kernel_traffic_stats` matches the configuration and says so. The handover of the XDP plugin dispatcher is outside the scope of the preflight.

## Kernel memory and eBPF CPU

The card "Kernel Assignments" on the diagnostics page shows the kernel memory used by all eBPF maps and programs of the daemon (maps, program instructions and JIT machine code separately). "Maps" lists the largest maps and their engines (including the IPv6 placeholders above) and folds the rest. The data comes from `GET /api/kernel/memory` (section 9.4 of the [API](API.md)), is read with the runtime view only while the diagnostics page is open, and is reused for 5 seconds; the dataplane has no extra cost. From kernel 6.4 on a map's size is what it really uses; on earlier kernels it is the capacity it was created with, and the card says "estimated".

When `kernel.bpf_stats_enabled` is 1, the card has one more line for the eBPF CPU: the share of one core the programs ran between two refreshes, the runs per second and the average time of a run (tail calls count with the entry program). When it is 0 (the default) the card leaves the line out, and "Maps" says that nothing is counted and why: with it on, every program run reads the clock twice more, so Veer does not turn it on for you. If you need it, run `sysctl -w kernel.bpf_stats_enabled=1` for a while and set it back to 0 afterwards. Softirq and the CPU of the whole machine cannot be attributed to Veer and are not shown.

## Packet drops

`veer drops` on the host shows which packets the kernel drops, and why: closed ports, firewall rules, rate limits and blocks of Veer, missing routes, neighbours that do not answer, full queues, packets larger than the MTU. A watch runs for 10 seconds, or 1 to 60 with `--seconds`, and ends by itself; one can run at a time. The data comes from `/api/diagnostics/drops` (section 9.5 of the [API](API.md)).

- While a watch runs, a small eBPF program is on the kernel's `kfree_skb` tracepoint, which fires once for each packet the kernel frees without delivering it; a run took about 0.6 µs on a 4-core virtual machine. Packets that get through never reach it, and outside a watch nothing is loaded.
- Each line stands for one reason, kernel function, interface and protocol, with the number of packets and the first of them (addresses, ports, length). Packets the kernel merged on receipt (GRO) count as one.
- Reasons need Linux 5.17. Earlier kernels (from 5.10) give only the kernel function, and `kfree_skb_list` there stands both for packets a full queue dropped and for the parts of large packets that arrived. Interfaces and addresses need the kernel's type information (`/sys/kernel/btf/vmlinux`), which the usual distributions have.
- What a TC program drops, Veer's own included, has the reason `TC_INGRESS` or `TC_EGRESS`; the kernel does not know which program it was. The "Devices" page and the firewall plugin have their own counters.
- Packets of other network namespaces (containers) are only counted. Packets that a plugin gave to the kernel module are freed by the kernel as well, but were sent on: they are counted apart and are not in the list.
- Drops before the kernel has a packet are not seen: those of an XDP program and those of the network card itself. For the card, the watch compares its counters for packets not received in time and for errors before and after.
- Kernel addresses stay in the daemon: it looks up the function names in `/proc/kallsyms` itself.

Reasons are the kernel's names. The ones a router meets most:

| Reason | Meaning |
| --- | --- |
| `NOT_SPECIFIED` | The kernel gives no reason; see the kernel function |
| `NO_SOCKET` | No program on this host listens on the port |
| `SOCKET_RCVBUFF` | The receiving program read too slowly; its buffer was full |
| `NETFILTER_DROP` | An iptables or nftables rule |
| `TC_INGRESS`, `TC_EGRESS` | A TC program: a rate limit, a block or a firewall rule of Veer, or another TC filter |
| `QDISC_DROP` | The send queue was full, or a smart queue keeps the delay low |
| `CPU_BACKLOG` | The CPU was too slow; its receive queue was full |
| `FULL_RING` | The ring of a virtual interface (tun, veth) was full; its reader was too slow |
| `IP_RPFILTER` | The reverse path check: the source address does not belong on this interface |
| `IP_INNOROUTES`, `IP_OUTNOROUTES` | No route to the destination |
| `IP_INADDRERRORS` | The destination cannot be reached from here, or forwarding is off |
| `PKT_TOO_BIG` | Larger than the MTU of the outgoing interface, and may not be split |
| `NEIGH_FAILED` | The next hop does not answer ARP/NDP: it is offline or the address is wrong |
| `OTHERHOST`, `UNHANDLED_PROTO` | For another MAC address, or of a protocol nothing here handles; usually harmless |
| `TCP_OLD_DATA`, `TCP_OLD_SEQUENCE`, `TCP_OLD_ACK` | TCP received twice or too late, usually a retransmission; harmless |

## Boundaries for kfunc development

The public declarations are in [plugins/include/veer_kfuncs.h](../plugins/include/veer_kfuncs.h): `veer_kfuncs_abi_v1()`, `veer_skb_handoff_v1()`, and the optional `veer_skb_handoff_ingress_v1()` and `veer_bridge_path_v1()` (read-only, does not change the skb, see "Bridge paths" above). The ingress variant accepts only `VEER_L3_TO_ETH`: it adds the Ethernet header, puts the packet into the target device's receive path and runs the target's TC ingress; the sending semantics and the ABI of the original function stay the same. The handoff configuration has 28 bytes, contains only scalars, and is registered only for `BPF_PROG_TYPE_SCHED_CLS` at present.

A handoff neither changes nor frees the caller's skb; all changes are made to a separate clone. After the call **the BPF program must end its current path and let TC free the original skb**: return `veer_tc_consumed()` on success (`plugins/include/veer_plugin_helpers.h`, a redirect without a target device) and `TC_ACT_SHOT` on failure, so that the original packet is not sent twice or falls back to the host's routing. A caller on ingress may also return `TC_ACT_SHOT` after a success, but the kernel and "Packet drops" above then count the packet as dropped; on the host's own egress a success must return `veer_tc_consumed()`, or the kernel takes the packet that was handed over for a failed transmission and local TCP cannot advance its sequence numbers correctly. Do not return `TC_ACT_STOLEN`: when the core programs are attached through tcx, tcx treats it as "continue with the next program" and the original packet is still sent. The target must be a valid, enabled interface of a matching type in the same netns and different from the source device. The module checks the parameters and the PPPoE session/length, limits recursion when sending, and handles the checksum/MSS where needed. Calling it is still bound by the host's plugin loading and the BPF privilege boundary; this does not open arbitrary kernel execution to untrusted plugins.

Veer's own `v1` contract does not mean that Linux's internal ABI is stable. Adding an operation or changing the ownership semantics needs a new review of the verifier, skb/offload and life cycle aspects; a function that changes arbitrary skbs must not simply be exposed as a kfunc.

## Verification and gains

Run this only on a separate Linux test machine as root, without veer_kfuncs loaded:

```sh
sh scripts/verify-kernel-module.sh
```

The gate builds the module and both sets of plugin objects, and runs the actual ABI probe, life cycle unit tests, PPPoE tests with IPv4/IPv6/TCP/UDP/UDP GSO/malformed packets, and the integration of the real Veer TC NAT with kernel WG. For PPPoE it also checks real GRO merging, the fallback when the GRO/TSO conditions are not met, the bypass for pure ACKs, and that the linear/non-linear original skb is unchanged byte for byte after a handoff (including MSS changes). The WG tests include a long connection on one socket across a hot update, an abnormal restart, an interface that disappears, repair, and applying again after removal. References and the module are released at the end; do not run it on a production host.

The script can also be run stage by stage (`build packets-bpf load module packets-kfuncs packets-veer wireguard vpn unload`); `VEER_KMOD_WORK` keeps the results between stages, and `VEER_PACKET_CHECKS` corresponds to `verify-kfuncs-packets.py --checks`. CI has one step per stage: when a kernel crash makes the runner stop responding the logs are lost, but the start and end times of the steps remain and show where it stopped. To see the crash itself, `sh scripts/verify-kfuncs-guest.sh <loader> --mode bpf --checks <check>` boots the local kernel in a QEMU guest and runs the check there, with the guest's console (Oops and soft lockup reports) in the output. It is known that the x86 JIT of Ubuntu's `7.0.0-1019-azure` dereferences an invalid counter pointer when a BPF subprogram makes a tail call; Veer makes tail calls only in the program itself, and the tests avoid this pattern too.

To repeat the performance measurements use `scripts/verify-kfuncs-packets.py --loader <loader> --performance --output <json>`; build the loader with `cargo build --release -p veer-ebpf --bin veer-kfuncs-test-loader` (`target/release/veer-kfuncs-test-loader`). For WG use `python3 scripts/benchmark-wireguard.py --runtime <directory>`, with `veer` and `plugins/{wan_core,vpn_core}` in the directory, plus the matching `.ko` for the enhanced mode. Run each with the ordinary binary and the one with module support built from the current sources, and keep results.json; the script uses a separate netns, and WG really passes the core's NAT and the encryption.

For the PPPoE single interface, repeat the same script with `--direct`; it uses the same checks of IPv4/IPv6, TCP/UDP, UDP GSO, malformed packets, the unchanged original skb and real GRO merging as the original helper + veth path. The local TCP test on the single interface also verifies that a successful handover at TC egress completes the transmission correctly.

On 2026-11-01, in an isolated KVM guest with Linux 7.0.14-8-pve (4 vCPUs, 4 GiB), with three rounds each of `--mode kfuncs --performance` and `--direct --performance`, the single-flow median rose from 4.23/4.35 Gbps TX/RX with veth to 4.90/5.04 Gbps with the single interface; the machine was busy with about 1.30/1.28 and 1.31/1.32 cores. This compares the PPPoE segment on one machine and does not include Veer's NAT. An additional `--direct --veer <binary>` checks two-way TCP and UDP source translation through the actual TC prepared-L2 NAT. The recovery tests delete and recreate the helper interface repeatedly and verify the protection against an interface of the same name with the wrong type, the update of ownership, and that other WANs stay unchanged.

2026-10-31, Linux 6.12, a separate virtual machine with 4 vCPUs and about 967 MiB, namespaces on one machine, single flow, median of 3 rounds per direction. In the table below PPPoE is a direct tunnel test without Veer's NAT, while WG includes the real core NAT and encryption, so the numbers of the two topologies cannot be compared directly:

| Path | Basic | Enhanced | Ratio |
| --- | --- | --- | --- |
| PPPoE TX, MTU 1492 | 1.26 Gbps | 3.98 Gbps | 3.16× |
| PPPoE RX, MTU 1492 | 1.25 Gbps | 4.05 Gbps | 3.24× |
| WG upload, MTU 1420 | 0.99 Gbps | 2.20 Gbps | 2.22× |
| WG download, MTU 1420 | 1.63 Gbps | 1.63 Gbps | 1.00× |

TX checksum offload was off on the WAN veth of both PPPoE sides, to imitate PPPoE frames on a real line. The machine's busy CPU went from about 1.46–1.52 cores down to 1.39–1.49. For WG uploads it rose from about 2.81 to 3.37 cores, with less CPU per unit of throughput; for downloads CPU and throughput stayed about the same.

Afterwards, pppd, the basic BPF, the original enhanced version and this GRO-optimized version were measured again in a complete PPPoE + NAT topology on one machine, 72 alternating runs in three rounds. From the original enhanced version to the optimized one, the median single-flow download went from 2.19 to 3.41 Gbps and with four flows from 2.78 to 4.04 Gbps; the median upload changed by +1.2% / +0.4%. At a fixed 1 Gbps download the total CPU of the four-core machine fell from 5.42% to 2.42%; this includes the client, AC, server and router.

These are dataplane experiments on one machine, with virtual machine scheduling/steal and TCP retransmissions. They do not guarantee Internet bandwidth or the performance of your physical card, and they do not replace a long-term stability test with an operator's PPPoE. The current optimizations mainly cover PPPoE packet processing and the WG adapter; WireGuard's encryption itself still costs CPU.

References: [kfuncs and the verifier's contract](https://docs.kernel.org/bpf/kfuncs.html), [building external modules](https://docs.kernel.org/kbuild/modules.html), [GSO/GRO semantics](https://docs.kernel.org/networking/segmentation-offloads.html).
