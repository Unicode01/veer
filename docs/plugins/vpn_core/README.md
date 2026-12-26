# VPN Plugin

English | [简体中文](README.zh-CN.md)

A `lab` plugin that is installed explicitly and not packaged by default. The directory and the plugin ID are `vpn_core`, and the WebUI page is called VPN. Cores are installed when an administrator asks for it and never downloaded automatically at the start; the WAN IDs and interface names of existing WG exits stay as they are.

The WebUI shows exit cards by default, and creating or editing one shows a form for its type. It supports WireGuard configurations with several peers, importing a pasted wg.conf, importing Mihomo / sing-box sharing links, and external TUNs; keys and core configurations are only written into encrypted storage and never shown again. The ordinary proxy form needs only the uplink, the shared content and the choice of a node, and generates the complete core configuration; routing, DNS and native JSON are in a collapsible advanced section. Installing cores, the default version and rolling back are on the separate "Cores" tab. The texts of the page follow the language of the WebUI (Simplified Chinese / English), and what is being edited stays as it is when the language changes; results of health checks are localized by their reason codes, while some of the errors that the plugin raises without a reason code are still in Chinese. Downloading remote subscriptions, a shared node directory and switching at run time without a restart are still later plans, see the [study of the WebUI configuration flow](WEBUI-DESIGN.md).

| Type of form | Ordinary settings | Advanced settings |
| --- | --- | --- |
| WireGuard | Import of a configuration file, or the local Address/PrivateKey and the remote peers | Listening port, routes of the host to remote networks, MTU, outlet slot |
| Mihomo / sing-box | The outbound interface (optionally another applied VPN exit), sharing links or Base64 content, the node, optional front nodes (a proxy chain) | Networks/domains that go direct, DNS, native JSON; override of the internal WAN address, MTU, outlet slot |
| External TUN | The name of an existing TUN interface and the matching interface alias | Override of the internal WAN address, MTU, outlet slot |

A WireGuard address has to come from the real connection settings; the page does not invent a default address. The internal WAN address of proxies and external TUNs is not a parameter of the node, and left empty it is assigned automatically on the first apply; the core's own TUN address is managed by the plugin, and the address of an external TUN by the external program.

The sing-box form of 0.8.3 has an optional "Outbound IP" (`upstream_ip`) next to the uplink, for an IPv4 / IPv6 address on the chosen interface, entered without a prefix; before applying it is checked that the address belongs to the interface. Node outbounds, direct outbounds and direct DNS write both `bind_interface` and the matching `inet4_bind_address` / `inet6_bind_address`, and in a proxy chain the last hop is the one that is bound. Only the address family you entered is constrained, and the other goes on choosing automatically; left empty, the core's configuration applies. Mihomo has no parameter of its own to bind a source IP, so this is not offered for Mihomo, and no extra system routes or NAT rules are created.

"Tear down" keeps the draft and the credentials for a later apply; "Delete" uses the `delete_profile` action, which first tears down the plugin's own exit and then removes its VPN / WAN records, dedicated credentials and health check settings. When the clean-up fails, the draft is kept for a retry; credentials that other exits use, the provider of an external TUN and installed core versions all stay. Change the LANs / egress NATs that use the exit before deleting it. 0.8.4 needs `wan_core >=1.5.5`, and the record of a teardown survives a restart; for compatibility with a completely withdrawn state that older versions wrote as "disabled" by mistake, applying again or switching the proxy core is allowed after checking that the ownership matches and the interfaces really do not exist.

The repair check of exits in 0.8.2 also verifies the two-way TC map: even when interface and core generations have not changed, a missing or wrong map entry is restored automatically, without applying the WAN again, restarting the core or clearing flows. WG was checked every 5 seconds, TUN / proxy cores every second. Since 0.10.0 every check looked only at the core process and the tunnel interface, and the WAN boundary and the TC map were verified about every 5 seconds; in a test with 8 external TUN exits without traffic the idle CPU of veer went from 5.8% of one core to 5.0%, with the part of vpn_core's checks from about 1.2% to 0.4%. Since 0.12.0 there are no periodic checks any more: a link event of any network interface or a state change of a core process managed by this plugin (when the host offers `control.process_events.v1`) makes it verify the cores, tunnels, WAN boundaries and TC maps of all exits about 250 ms later and repair what does not match. The check is arranged by the first event, and later events (including the `resync` the host sends when events may have been lost) do not push it back. Exits whose TUN is still negotiating offloads are looked at again every second, exits whose repair failed are retried with a backoff of their own (2 to 60 seconds), and a complete check every 5 minutes is the safety net for lost events. The TC map itself has no events, so the two map entries of every exit are verified read only every 5 seconds (without reading interfaces or records), and when they do not match, the contents of the last check or install are written back; this is the only check that still has a fixed interval. It guarantees that a map changed or deleted from outside is restored within 8 seconds, and it is not set without active exits. Since 0.13.1 periodic health checks do not poll any more: the plugin sets a one-shot timer for the exit that is due first, and a finished background check wakes the main control plane to collect the result; when no exit has periodic checks, no timer is set. WAN Core 1.7.0 repairs by events in the same way, see the description of WAN self-healing in the plugin development guide.

0.8.5 fixes a failing retry when the tunnel no longer exists after a failed WG clean-up; the journal is kept so that the clean-up can finish, and other exits are not affected. Isolating interface faults between several exits also needs a Veer main program with the corresponding fixes of TC attachment and rollback, of retries when a source address comes back, and of the clean-up of ownership at both ends of a veth.

0.9.1 renames the TC adapter shared by the drivers from its names of the WireGuard period to neutral ones: the object files `tunnel_adapter*.o`, the map `tunnel_links`, the hooks `tunnel-links` / `tunnel-direct-out`, the repair timer `tunnel_repair`. After an upgrade the tunnel ifindex in old exit records is still read, and the binding records of the old hooks are deleted; the first reconcile fills the map and the bindings again by the existing interfaces, and the new names do not cause exits to be rebuilt. The WAN IDs (`wg_<key>`) and interface names (`vwg*`, `veerwg*`) of the WireGuard driver itself do not change, and egress NAT needs no adjustment.

Since 0.10.0 the plugin's errors carry stable reason codes, for example `[ownership_missing] Recorded ownership is missing; leftover: veerwg1`. The WebUI shows an explanation and what to do in Chinese or English by the reason code, with the original English message in addition; unknown errors are shown as they are. On an error the `status` record keeps `error_code`, the driver, the interface, the WAN ID and the time of the first failure, `failed_at`; repeated failures of the repair check do not change this time. Leftover interfaces or WAN records are listed by name; when an `ip` command fails, the first line of its error is included, with anything that looks like a key replaced by `[redacted]`; errors of `wg` and `nft` may quote keys and are still not shown. When the restarts of a proxy core are used up, `status` is `failed` and `error_code` is `core_exited`, with the exit code and the number of starts; the output of the core is still only under "Core logs".

Exit cards show runtime information: WireGuard shows the peer and the latest handshake, and proxy exits show the node and how long the core has been running (with strategy groups and the control API on, the node the primary strategy group really uses at present and the groups on the way, such as "HK 01 · trojan · strategy group Proxy → Auto", updated at once after the node is switched in the control API panel; without strategy groups, the node of the last apply). All exits show the bytes sent and received through the tunnel and the data path (whether GSO is kept, a veth or a single-interface boundary, eBPF or the kernel extension). While the page is open, `inspect` is read every 15 seconds and only these values are updated in place, without rebuilding the cards. "Details" lists the endpoint, the latest handshake and the bytes of every peer; `inspect` returns the structured fields `peers`, `traffic`, `process` and `node`, no longer returns the raw text of `wg show`, and never runs `wg show dump`, which would print private keys. An apply records the revision of the resource as `profile_revision`; an exit whose draft was saved but not applied yet shows "Saved changes are not applied yet" on its card with "Apply"; tearing down, deleting and the core logs are under "More".

The page uses the host's shared components: the KPI bar at the top shows the number of exits, how many are ready, how many need attention and the total tunnel traffic; states use the host's status pills, and interfaces and addresses a monospace font. "Outbound interface" of a proxy exit offers the machine's interfaces (the `upstream_interfaces` query, without loopback, VPN tunnels and boundaries, dummies and interfaces of virtual machines), followed by the WAN boundaries of applied exits (see "Chaining exits" below; the exit being edited itself is not listed), and the outbound IP of sing-box offers the addresses of the chosen interface; both can still be typed by hand and are checked as before when applying. After a successful apply a notice names the exit interface and the source address to choose in egress NAT, and "Details" lists them too; plugin pages cannot jump directly to the egress NAT page at present.

## Steering, inbounds and servers (0.15.0)

Since 0.15.0 the plugin is more than an adapter for exits; for the design and its phases see [VPN plugin 2.0](DESIGN-V2.md). It needs Veer to offer `dataplane.policy.v1`, `dataplane.egress_targets.v1`, `dataplane.flow_evict.v1` and `dataplane.accounting.v1`.

- **Steering in the kernel**: every applied exit is declared automatically as an exit target of Veer (`egress_id` = 64000 + slot). The "Steering" tab sends devices to an exit by ingress interface, source MAC or source IPv4/IPv6 address, and they can also be excluded with direct; a rule for a port of a bridge goes before the one for the bridge; destinations on the bypass list use the original exit. The rules only change the exit of IPv4 packets that match an egress NAT, so the devices still need an ordinary egress NAT (for example LAN bridge → physical WAN), but no further egress NAT for every exit. When rules change, the plugin evicts the affected flows by MAC / IP / ingress interface, and established long connections change their exit at once. A LAN bridge with member ports is steered at the member ports (Veer does the bridge's egress NAT at the member ports), only frames sent to the router are handled, and traffic between devices inside the bridge is not affected; the interfaces shown on the page as those being steered are these member ports.
- **Fail-closed**: when the exit a rule points to is not applied or has been deleted, packets are dropped (the blackhole target 64999), and also when the exit is paused, its boundary has disappeared or the core has crashed; they never fall back to the default WAN. Devices sent to an exit have public IPv6 (2000::/3, except the bypass list) blocked by default, which can be changed to allow per rule; IPv6 packets are matched by MAC, IPv6 source prefix and interface, and a device with only a rule for its IPv4 source address is not affected in IPv6.
- **Statistics**: every rule (device) has bytes and packets of the forward / reply direction, and every exit target has the bytes sent and received and the active flows. The counters start from zero when Veer restarts. Ingress interfaces with steering enabled no longer use the flow cache (a rule of the host); without enabled rules the hook is not attached and the data path does not change.
- **Roles**: the `role` of a profile is `exit` (the default, the original kind of exit), `service` (only runs a Mihomo / sing-box / Xray core with inbound listeners, takes no slot, with an optional uplink) or `server` (a WireGuard server).
- **Inbound listeners**: socks, http, mixed, shadowsocks, vmess, vless, trojan, anytls, hysteria2, tuic and wireguard, checked against what the core supports; inbound credentials are stored only in the encrypted Secret and not shown again. socks / http / mixed without users can listen only on private or loopback addresses.
- **The complete core configuration**: by form (sharing links plus configuration merged on top) or in native mode (JSON for sing-box / Xray, JSON or YAML for Mihomo); dns, rules, providers, route and so on take effect as they are, and only the TUN, the outbound interface and the control API are overridden by Veer. "Check configuration" runs the check of the installed core itself.
- **Control API**: the control API of Mihomo / sing-box listens only on 127.0.0.1 (39090..39121), its secret changes on every apply and is stored only as a Secret; the page reaches an allowlist of paths through the authenticated actions of vpn_core, and in read-only mode only reading and latency tests are allowed. Xray's control API is not opened in the first phase.
- **TCP in the kernel** (0.23.0): an option of Mihomo and sing-box exits, off by default. The kernel's TCP takes the IPv4 TCP connections of the LAN and gives them to a TPROXY listener of the core on 127.0.0.1 (39122..39129) instead of sending every packet through the TUN, which makes downloads faster and cheaper; UDP, IPv6 and DNS still use the TUN. It needs Linux 5.7 and a host firewall that lets these connections in, see [4.14 of the design](DESIGN-V2.md).
- **WireGuard server**: the interface `vwg<id>` with several peers; the plugin generates client keys and assigns addresses, and a client configuration can be copied or turned into a QR code on the page (generated locally, without the network); the optional masquerade is done in the plugin's own nftables table `inet veer_vpn_<id>`. The host's firewall has to allow the UDP port it listens on.
- **Xray**: installing, checking, switching and rolling back official releases (zip, which needs `control.process_binaries.zip.v1` from Veer; starting needs `control.process.config_json.v1`, both of SDK contract 23), for exits, services and inbounds; sharing links of vless / vmess / trojan / shadowsocks (tcp / ws / grpc, tls / reality). An Xray exit needs a version with a TUN inbound (from v26 on). The geoip / geosite data in the package is not installed. Connections that come in through VLESS / VMess / Trojan / Shadowsocks / WireGuard inbounds of Xray may not reach private and reserved addresses by default (its own security policy); for remote access to the LAN, add a rule that allows it for the direct outbound in the native configuration.

All new writes (applying steering, adding and removing peers of a server, core configurations and writes through the control API) follow read-only mode.

## Link health checks (0.8.0)

Exit cards have a "Health check" button; a click shows directly on the card that the check is running, its result, the duration of the request, the time of the check and the reason of a failure, without a separate panel. By default checks are only manual; a target in an internal network, the expected status, DNS and optional periodic checks are set through the API below, without applying the exit again.

The request is bound to the local boundary of the applied WAN and its source IPv4, and passes the WAN boundary, the TC adapter and the real WG / proxy core; names are resolved by the given DNS through the same exit. No additional proxy listener, curl or policy route of the host is needed. The background worker only executes the request, while the main control plane manages bounded tasks and verifies the generation of the exit; after applying again, a teardown, a replaced interface or a restart of the core, an old result cannot serve as proof of health for the new exit. A failure only updates the state of the check and triggers no restart, failover, withdrawal of the WAN or clearing of flows.

| Setting | Default / range |
| --- | --- |
| `enabled` | `false`; manual checks are always available |
| `url` | `https://www.gstatic.com/generate_204`; HTTP / HTTPS, without user credentials or a fragment |
| `expected_status` | `204`; 100–599, `0` accepts any 2xx; redirects are not followed |
| `resolver_ip` | `1.1.1.1`, an IPv4 DNS; not used when the target is a numeric IP |
| `resolvers` | By default `resolver_ip` plus `8.8.8.8` and `9.9.9.9`; 1–4 different IPv4 DNS servers, tried in order (0.18.1) |
| `interval_seconds` | `60`; 15–3600 seconds |
| `timeout_ms` | `5000`; 500–10000 milliseconds, with a response body of at most 4 KiB |

The address can be changed to a service in the internal network of a WG peer, with the status code it really returns. A request through a proxy follows the core's own routing rules; to verify the proxy node, choose a target that matches no direct exception. A success only means that HTTP requests from the present exit to this target work; it does not cover all destinations, UDP, every WG peer or the LAN / NAT rules downstream. The duration includes the connection, TLS, the response and any DNS resolution, and is not an ICMP RTT; a result older than `max(120 seconds, 2 × the check interval)` is marked as needing a new check.

API: `health_settings` takes `{key, settings}`, `health_check` takes `{key}`, queues the check and returns at once, and `health_status` returns `{items:[{key,settings,state,result}]}`. `state` is `unknown` / `checking` / `healthy` / `unhealthy` / `unavailable` / `stale`. Concurrent clicks for one exit are merged, and every exit reuses one persistent task; all waiting for the network happens in a separate worker. The host has to support `control.http_client.v1`, `control.durable_operations.v1` and `control.workers`.

The Linux integration tests verify through the real plugin API the probes of WG, Mihomo and sing-box and the source addresses seen by the backend. They cover wrong HTTP status codes, timeouts, wrong node credentials, keeping old tasks apart when applying again, periodic checks, and TCP / UDP forwarding of ordinary TC and of the chosen exit during a probe.

## Migrating from wireguard_mesh

0.6.0 changed the old plugin ID `wireguard_mesh` to `vpn_core`. The present Veer no longer carries this one-time migration; installations that still use the old ID first do the migration with `veer plugin migrate-vpn` of Veer v0.1.0 (for the steps see this document in v0.1.0) and then upgrade to a newer version. It is not enough to rename the directory or to change the ID in the database: the authentication data of the encrypted secrets is bound to the original ID.

| driver | Data processing | Needs |
| --- | --- | --- |
| `wireguard` (the default of old configurations) | Kernel WireGuard | wireguard-tools |
| `mihomo` | Mihomo's TUN / gVisor and proxy protocols | Mihomo, installed on the page or beforehand on the machine |
| `sing_box` | sing-box's TUN / gVisor and proxy protocols | sing-box with gVisor, installed on the page or beforehand on the machine |
| `tun` | An external TUN provider | The provider runs by itself |

The drivers share WAN Core and the two-way TC L2/L3 adaptation; the control plane does not forward single packets, and Veer's fast NAT need not be turned off.

0.9.0 with `wan_core >=1.5.6` chooses between two data paths automatically. When the host has the optional helper built, the loaded module offers `dataplane.kfuncs.handoff_ingress.v1` and the plugin contains `tunnel_adapter-direct.o`, the local WAN uses a single dummy boundary: TC egress sends packets into the tunnel, and the helper hands reply packets to the ingress of this boundary, so every exit has only two interfaces, the local boundary and the real tunnel. When these conditions are not met, the compatible veth path is used, and old helpers go on using the handover they have.

Both paths use the same WAN ID and source address. After a change of capabilities, a normal recovery or applying again migrates the plugin's own boundary; the migration interrupts the existing connections of this exit. The ordinary interface list, the IPv6 / managed network forms and the choice of exits hide the internal veth peer whose ownership WAN Core has verified and keep the WAN boundary that can be chosen; the diagnostics API shows all interfaces with `include_internal=true`, and an administrator's own interfaces are never hidden by a name prefix.

The TC adapter needs explicit dynamic interface bindings and runs only on the plugin's own tunnels of applied exits, on the pipeline ingress of the compatible path or on the WAN egress of the direct path. When the plugin has just been enabled and no exit is applied, the adapter is not attached and ordinary TC exits are not affected; when the mapping of its own interface is missing, packets are still dropped, so that traffic does not fall back to the ordinary uplink while the link is down. The plugin requires `dataplane.hook_bindings.v1` from the host, and older hosts refuse to load it.

When the exit interface or the source address of an egress NAT is temporarily unavailable, Veer keeps the match conditions for its downstream and protocols and drops the packets, with an abnormal state shown, so that traffic does not go around to the host's default exit. Both ordinary NATs and those submitted by plugins are protected in this way, independently of any forwarding mark of a plugin. Normal forwarding resumes automatically when the exit recovers; only disabling or deleting the egress NAT removes these match conditions.

## Mihomo / sing-box

```text
With the new helper:
downstream → Veer TC steering/NAT → veervpnN → TC/helper ↔ vtun<id> ↔ proxy core → original uplink

The compatible path:
downstream → Veer TC steering/NAT → veervpnN ↔ veervpnpN → TC ↔ vtun<id> ↔ proxy core → original uplink
```

Install the plugin and `wan_core` on the host by the steps below. On the VPN page choose Mihomo or sing-box under "Cores" and click "Install / update"; with an empty version the latest official stable version is fetched, and a release can also be given. The background download shows its progress and does not occupy the plugin's control VM; the SHA256 of the asset is read from the metadata of the official GitHub release, and the default version is switched atomically only after the archive, the ELF architecture and the version command have been checked. When an old release has no digest, enter a SHA256 you have verified under "Specify checksum". amd64 uses the build for a compatible instruction set and ARM a conservative build; when there is no asset for the architecture, it fails with a clear message.

All cores are stored persistently under `<plugins_dir>.veer-state/cores/vpn_core/<driver>/<os>-<arch>/<version>/`, apart from the plugin's code package and temporary runtime configurations. At most 4 versions of every core are kept, with an upper limit of 1 GiB for all core files of a plugin; the archive and the extracted executable may each have at most 256 MiB. When an installation fails, the previous default version stays and temporary files are cleaned up; download directories left behind by a crash of Veer are cleaned up by process owner at a later start of the core manager. A backup contains the installed cores and the default version, but not the temporary download directories.

"Set as default" chooses an installed version, "Roll back to previous version" switches back to the previous default version, and "Delete version" removes versions that are not needed; the default version and files still used by a managed process cannot be deleted. Installing, updating, choosing and rolling back never restart running exits. After deciding on a version, apply the exits that should switch to it again; their recovery configuration is fixed to the core path at the time of the apply and does not upgrade by itself when the default version changes later. Applying again interrupts the proxy connections of that exit. A version command that succeeds only means that the core can run, not that a node or an exit is healthy.

In a hot restart of Veer (deploying an update) running Mihomo / sing-box cores are handed to the new process and go on running without a restart, and connections through the proxy are kept; when exits are restored, the start time of the core confirms that it is the same core. The old instance does the handover, so the one hot restart that upgrades from a version without this support still restarts the cores. In an ordinary restart, when the service is stopped or when Veer crashes, the cores stop as usual.

Exits without `core_path` use the default core installed here first; without a managed version `/usr/local/bin/mihomo` or `/usr/local/bin/sing-box` is still used. `core_path` can also give another absolute path on the machine, whose file name has to match the core; such a file takes no part in the plugin's version management. The plugin runs no shell. The WireGuard tools and the providers of external TUNs are still installed and maintained by the administrator of the machine.

### Downloading through an exit, uploading a local core (0.17.0)

When the machine's direct connection to GitHub is unreliable, choose an applied exit under "Download route" in "Cores": the GitHub API requests and the download then both leave through the tunnel of this exit (the host has to support `control.process_binaries.interface.v1`, Linux only), with the same checks. Only applied exits with a local interface can be chosen, not services or WireGuard servers.

You can also open "Upload a local core" and choose an official executable or a `.gz` / `.tar.gz` / `.zip` package. The file is streamed directly into the plugin's `cores` file area (at most 256 MiB each), without JSON or Base64; during the upload it is checked to be ELF, gzip or zip, and before the installation the host unpacks it, confirms that it is a Linux executable for the machine's architecture and runs the version command, then stores it as a new version (with an empty version number it is `local-` plus the first 12 digits of the file's digest). With an empty "Path in package" a file called `mihomo`, `sing-box` or `xray` is looked for in any directory of the archive. Whether or not the installation succeeds, the uploaded file is deleted afterwards, and installed versions are managed in the same way as those installed online.

The checks tell whether the file can run here, not whether it can be trusted: the host runs it as root, first for its version and later as the core. The same goes for the configuration of a core. Whoever may use this page (the API Key or a session of the panel) can therefore act as root on the host; see the [trust model](../../README.md#trust-model).

### Rule sets (0.17.0)

The "Rule sets" page uploads and manages rule sets of Mihomo (`.mrs` `.yaml` `.yml` `.txt` `.list`) and sing-box (`.srs` `.json`) as well as `GeoSite.dat`, `GeoIP.dat`, `Country.mmdb` and `GeoLite2-ASN.mmdb`. Files are streamed into the plugin's `rulesets` file area (at most 128 MiB each, 128 files in total) and checked by their extension during the upload (such as the zstd header of `.mrs`, the `SRS` header of `.srs`, and that texts are UTF-8); when the check fails, the reason is given and the previous file stays. Text formats can be edited or created on the page; files used by an exit cannot be deleted. "How to use" of every file gives the path the core sees and a piece of configuration that can be merged directly.

For a Mihomo / sing-box exit imported from sharing links, "Routing and advanced settings → Rule-set routing" chooses row by row a rule set and where it goes (proxy, direct, reject, and with strategy groups also a group or a node); for geodata enter the category or the country code, and for Mihomo's text / YAML rule sets the type of content (domain / ipcidr / classical) can be chosen. The rules come after the direct networks and domains and before the default proxy; the plugin generates rule-providers / `route.rule_set` and the matching rules and turns on sniffing when needed, so no paths have to be written and no JSON merged by hand. Native configurations refer to uploaded files with `./veer-rulesets/<file name>` (Mihomo) or `veer-rulesets/<file name>` (sing-box); for Mihomo's geodata the rules `GEOSITE` / `GEOIP` / `IP-ASN` are enough.

Before a core starts, the files its configuration uses (at most 32) are copied into the core's persistent work directory: rule sets under `veer-rulesets/`, Mihomo's geodata in the root of the work directory. When a configuration refers to a file under `veer-rulesets/` that was not uploaded, the apply fails and says which one is missing. After replacing a file by hand, apply the exit again for it to take effect; remote updates are given to running exits automatically, see the next sections. The host has to support `control.files.v1` and persistent work directories; Xray has no rule-set routing.

### Direct rule sets in the kernel (0.20.0)

"Direct rule sets" on the "Steering" page: choose an uploaded or remotely updated rule set, and devices that use an exit reach the addresses in it without the exit, directly through the default WAN, forwarded in the kernel without sing-box / Mihomo and their TUN. The most common use is geoip cn: addresses in China go direct, everything else uses the exit.

- Usable files: address lists (`.txt`, `.list`, `.yaml`, one address or CIDR per line, or `IP-CIDR` rules), `.json` and `.srs` of sing-box, `.mrs` of Mihomo with the type ipcidr, and `GeoIP.dat` (with a country code such as `cn`). Only rules that can be decided by the destination address alone are taken; rules with conditions such as domains or ports are ignored, and the page shows how many.
- At most 16 rule sets, merged into at most 65,536 IPv4 ranges and 32,768 IPv6 ranges. The hand-written "Bypass destinations" are still at most 64 and have the higher priority.
- After a rule set is updated, the direct table follows automatically; new connections use the new table, while existing connections are neither cut nor moved. A rule set in use cannot be deleted, and replacing it with contents that cannot be used is refused, with the previous table kept.
- Only the address decides: when websites in China and abroad share an address, the one abroad also goes direct. Let DNS Core resolve such names and tick "These names use the VPN exit" for their upstream group, and they still use the exit (`0.21.0`; it needs DNS Core 0.3.0 and a Veer with SDK contract 39).
- Direct connections do not pass the core and do not appear in its list of connections.

The same version also fixes direct downloads choosing the wrong interface: rule sets and subscriptions with the download route "direct" always used the interface whose name sorts first, so with a LAN bridge such as `br-lan` they left through the LAN port and failed; now the interface of the router's default route is used.

### The configuration check with rule sets, and the node with strategy groups (0.18.2)

"Check configuration" now gives the check the uploaded rule sets the configuration refers to (the files under `veer-rulesets/`, for Mihomo also the geodata), just like starting the core: the host creates a private directory for this check and copies the files, sing-box is pointed to it with `-D` and Mihomo with `-d`, and the whole directory is deleted after the check. Before, checking a configuration that refers to rule sets reported `open /veer-rulesets/...: no such file or directory`, although applying it worked. The host has to support `control.exec.work_dir.v1` (SDK contract 37); on older hosts a configuration that refers to rule sets gets the message that this Veer version cannot give rule-set files to the configuration check instead of a misleading error, and configurations without rule sets are checked as before. Xray does not read uploaded rule sets, and its check has not changed.

When an exit uses strategy groups (the "Strategy group preset" of the subscription is not "Single node"), the edit page no longer shows "Node" and the proxy chain: the generated configuration starts from the primary strategy group and uses neither a single node nor a chain. Instead it says that the primary strategy group "Proxy" picks the node, and the running node is switched in the "Control API" of the exit; after the preset of the subscription is changed to "Single node" and the exit applied again, the edit page shows both again.

### Remote updates of rule sets (0.18.0)

"Add remote rule set" on the "Rule sets" page or "Set remote" on a card: enter the file name, the download address, the download route (direct or an applied exit) and the update interval (hours, 0 for manual updates only). The plugin downloads in the background by this interval, replaces the file atomically after the contents pass the same checks as an upload, and gives changed contents to the exits that use it; on a failure the previous file stays and it is retried later. The card shows the times of the last check and the last change and the last error, and "Update now" downloads once at once. The download address is stored encrypted, and the page shows it only without its query parameters.

### Reloading rule sets without restarting exits (0.19.0)

After a remote update ("Update now" or periodic) has downloaded new contents, exits load the new rules directly, without restarting the core, and existing connections are not cut:

| Exit | How it loads | When it still restarts |
|---|---|---|
| sing-box | The file in the core's work directory is replaced, and the core itself watches and loads it | Versions before 1.10 (which do not watch files), or when the core reports that it cannot watch them |
| Mihomo | After the file is replaced, the control API makes the rule-provider read it again | The control API is off or not available; the file is not read by rule-providers |
| Mihomo with geodata (`GeoSite.dat`, `GeoIP.dat`, `Country.mmdb`, `GeoLite2-ASN.mmdb`) | The core reads it only at its start | Always restarts |

The notice and the card say which exits have loaded the rules and which were restarted. When the core does not accept the new contents (for example because the version of the rule set is newer than the core supports), it goes on using the previous rules, connections are not affected, and the card shows the reason the core gives; but the work directory already has the new file, so the next start of the exit may fail because of it: correct the download address and update once more first. sing-box reports such errors only in its log, so the page cannot know about them when a native configuration turns the log off or writes it to a file.

Uploading or editing a file by hand on the rule-set page does not give it to running exits automatically; apply them again. No new host version is needed, and the host of v0.7.0 works too.

### DNS fallback through an exit, no restart for an unchanged subscription (0.18.1)

Requests sent through an exit (health checks, fetching subscriptions through an exit, downloading rule sets and cores through an exit) no longer ask only one DNS server: they try `resolvers` in order (by default `1.1.1.1`, `8.8.8.8`, `9.9.9.9`) and go on to the next when one returns SERVFAIL or REFUSED, times out or cannot be reached; NXDOMAIN is a definite answer and is not asked again. When all fail, the error lists every server with the real reason, for example `1.1.1.1:53: server misbehaving (SERVFAIL, EDE 10 RRSIGs Missing); 8.8.8.8:53: i/o timeout`; when the first ones fail and a later one answers, the plugin log records the failed ones. The host has to support `control.dns_resolvers.v1` (SDK contract 36); older hosts still use only `resolver_ip`.

After a subscription is refreshed, the exits bound to it are rebuilt and restarted only when the generated core configuration really changed; with the same contents nothing is written and nothing restarted. The result of the refresh and the subscription card say whether the exits were rebuilt and restarted (and which), the configuration was updated while the exit was not running, the nodes were updated without a change of any exit's configuration, or nothing changed at all. When the contents downloaded for a remote rule set are the same as the existing file, nothing is written or restarted either.

Messages on the page are uniform: the results and failures of one-time operations such as saving, refreshing and deleting use the host's notifications and disappear by themselves; the banner above the tabs is only for a list that could not be loaded (with "Retry", gone after loading succeeds), and lasting runtime errors stay on the cards. An error with a reason code shows its explanation and advice even when the host has put a prefix before it, with the original text after it.

### Transparent proxy switches and DNS split (0.18.0)

"Routing and advanced settings → Transparent proxy" of Mihomo / sing-box exits: block QUIC (UDP 443), remember the chosen node (not going back to the default node after the core restarts), and IPv6 (default / IPv4-only exit / block IPv6 for a list). With DNS hijacking on there is also "DNS split": the names, rule sets (`rule-set:cn.mrs`) or GeoSite categories (`geosite:cn`, Mihomo only) on the list are resolved by the direct DNS, everything else by the proxy DNS; the names of direct rules can use the direct DNS as well. The proxy DNS can be a DoH address (such as `https://1.1.1.1/dns-query`). Xray does not support these switches.

### Large lists of the control API (0.17.0)

`/connections`, `/rules` and `/proxies` of a core return everything at once, which can be several MiB with many connections. The plugin reads up to the limit the host supports (8 MiB with `control.http_large_response.v1`, otherwise 4 MiB), filters, sorts and pages inside the plugin and then gives the result to the page: connections are sorted by traffic by default with the first 50 shown, rules have 100 per page, and the totals of entries and traffic are kept; the page says that it shows only the first N of M. An unreachable control API, a timeout, an answer that is too large and an error each have a message of their own. The page refreshes the list of connections in place every 2 seconds, without rebuilding the strategy groups, the dropdowns or the filter box you are typing in; failed refreshes back off with 2, 4, 8 … seconds (at most 1 minute) and pause after 6 failures in a row, and "Refresh" or "Resume auto-refresh" goes on. Automatic groups such as URLTest / Fallback only show the node the core has chosen at present and offer "Test current node".

Create a Mihomo / sing-box exit on the VPN page, enter the real uplink, and paste sharing links or shared content that is Base64-encoded as a whole. "Detect nodes" previews the nodes so that you can choose one; saving directly uses the first node. One import supports 1–128 nodes and at most 256 KiB of shared content. After saving, only the names and protocols of the nodes, the chosen index and the advanced settings are returned; links, server addresses and passwords are not shown again, and other imported nodes can be chosen directly later. Pasting again replaces the whole group of nodes of this exit.

| Sharing protocol | What is supported |
| --- | --- |
| Shadowsocks `ss://` | SIP002 with plain / URL-safe Base64 credentials, and old SS links that are Base64 as a whole; the common AEAD / 2022 ciphers, without SIP003 plugin parameters |
| VMess `vmess://` | Base64 JSON or URI; only AEAD (alterId=0), TCP / WebSocket / gRPC / HTTP2, optional TLS |
| VLESS `vless://` | TCP / WebSocket / gRPC / HTTP2, TLS / REALITY, Vision; not the new VLESS encryption |
| Trojan `trojan://` | TLS, TCP / WebSocket / gRPC; sing-box also HTTP2 |
| Hysteria2 `hysteria2://` / `hy2://` | TLS, a single port, optional salamander obfuscation |
| AnyTLS `anytls://` | The password URL-encoded, the default port 443, with SNI, insecure and ALPN / fingerprint parameters; compatible with an explicit `security=tls`, `type=tcp` / `raw`, `headerType=none`; no REALITY or other transports |

Protocols, transports or parameters that are not supported give an error before the Secret is written and are never dropped silently. Other functions of a core are still available by switching to native JSON under "Routing and advanced settings". An existing native JSON configuration opens in native mode, and leaving it empty keeps it. Only pasted content is imported here: subscription URLs are not downloaded and YAML is not accepted. The mapping of the protocols is based on the [Mihomo documentation](https://wiki.metacubex.one/en/config/proxies/), the [sing-box documentation](https://sing-box.sagernet.org/configuration/outbound/), [SIP002](https://shadowsocks.org/doc/sip002.html), the [VMess/VLESS link proposal](https://github.com/XTLS/Xray-core/discussions/716), the [Hysteria2 URI](https://v2.hysteria.network/docs/developers/URI-Scheme/) and the [AnyTLS URI](https://github.com/anytls/anytls-go/blob/main/docs/uri_scheme.md).

### Proxy chains (0.11.0)

A proxy exit can have up to 2 front nodes before the chosen node, chosen from the nodes of the same import. The order of the connection is: outbound interface → first hop → second hop → chosen node → target, and the form shows this path below the select boxes. The generated sing-box configuration writes `detour` for the chosen node and the second hop, Mihomo's `dialer-proxy`; only the first hop is dialed from the outbound interface, and the outbound IP of sing-box binds only the first hop and the direct outbound. Direct exceptions still leave directly through the uplink; when downstream DNS is taken over, DNS through the node goes through the whole chain as well. UDP needs every hop to forward it: when a later node uses a protocol based on UDP such as Hysteria2, the front nodes have to support UDP.

The link format of `set_core_config` accepts `via`: indexes of nodes from 0 in the order of the connection, at most 2, without repetition and without the chosen node. When `value` is left empty to change only the choice, the chain is replaced by the `via` of this request, and leaving it out means no chain. `core_form` returns `via`; the exit card, `status.node` and `inspect.node` list in `via` the names and protocols of the front nodes of the applied chain, without addresses or credentials.

### Chaining exits (0.11.0)

The "Outbound interface" of a proxy exit (Mihomo / sing-box) can be the WAN boundary of another applied exit (`veerwgN` / `veervpnN`), and this exit then reaches its node through the exit before it. All connections of the core (nodes, direct exceptions, resolving the names of nodes) leave from the boundary of the exit before it: the plugin writes `route.default_interface` for sing-box and `interface-name` for Mihomo, and the TC adapter of the exit before it puts these packets into its tunnel. This is meant mainly for kernel WireGuard first and a proxy behind it, or for chaining different cores; to chain nodes within one core use the front nodes of the previous section, which is faster. The exit card adds "through exit …" after the outbound interface.

- Applying: the exit before it has to be applied, otherwise `upstream_exit_down` is returned and the network is not changed. At the start of Veer and in repairs the exits in front are restored first, by their dependencies; while the one in front is not ready, the one behind stays withdrawn and is retried automatically, and never moves to the physical uplink.
- Limits: at most 2 exits can be in front of a proxy exit (`upstream_chain_too_long`), there can be no cycles (`upstream_cycle`), and the TUN or pipeline interfaces of other exits cannot be chosen (`upstream_invalid`). WireGuard and external TUN exits can only be in front.
- Protection: an exit that others use as their uplink cannot be torn down or deleted (`upstream_in_use`); first tear down the one behind, or change its uplink to another interface and apply it again.
- Reverse path filtering: packets that return to the core behind enter through the boundary in front, while the host's best route to the node uses the physical uplink, so `rp_filter=1` would drop them. When the effective value of the boundary in front (the larger of `all` and this interface) is 1, the plugin sets the boundary's own `net.ipv4.conf.<boundary>.rp_filter` to 2 and changes neither `all` nor other interfaces; this needs `/usr/sbin/sysctl`, and a failure gives `upstream_rp_filter`.
- After the boundary in front is rebuilt (for example when it was deleted and then restored by a repair, or after a migration of the data path), the complete check of the exit behind notices the new ifindex within about 5 seconds, stops the core and starts it again, bound to the new boundary, without using up its restarts. Restarting or applying the core in front again interrupts the connections the exit behind has through it.
- Performance: every further level means one more TUN and one more userspace protocol stack. In tests two chained sing-box exits were about 20–25% slower than a front node within one core (about 1.12 against 1.42 Gbit/s for a single upload stream).

The automatic configuration sends traffic to the chosen node by default. The advanced section takes direct CIDRs and direct domains with their subdomains (this relies on sniffing HTTP/TLS/QUIC, and what cannot be recognized still uses the node). The names of nodes are resolved by default with `223.5.5.5` through the real uplink, which can be changed. Downstream DNS stays as it is by default; you can choose to take over TCP/UDP 53 that passes this exit and ask the given DNS (by default `1.1.1.1`) through the node. DNS that the LAN gateway sends on behalf of clients does not necessarily pass this exit, and DoH/DoT is not part of taking over port 53 either.

Save and apply an exit configuration:

```json
{"driver":"mihomo","slot":1,"mtu":1420,"upstream_interface":"eth0","max_restarts":3}
```

sing-box uses `"driver":"sing_box"`. The core configuration is stored encrypted by `set_core_config`, with at most 768 KiB of native JSON; without `name` the API goes on using `core_<id>`, with it the Secret of that name is written, and the profile refers to it with `config_secret`. Proxy configurations created on the page use `core_<driver>_<id>`, so that switching the type of core does not mix in the configuration of another; existing default or custom Secret references go on being used. Importing links uses `format:"links"`, `driver`, `value`, `selected` (from 0) and `options`; an empty `value` only changes the choice and the advanced settings of nodes of the same type that were imported already. `core_form` returns a summary for editing without credentials. Changes take effect after applying again; a recovery uses the applied configuration, which is stored encrypted separately, and does not read later drafts.

The plugin generates an exclusive TUN, forces gVisor, turns automatic routes and automatic redirects off and sets the real uplink. Additional inbounds/control ports of Mihomo and additional inbounds/experimental controls of sing-box are not carried over; neither the VPN itself nor the TUN or pipeline of another exit can be the uplink; the WAN boundary of another applied exit can, see "Chaining exits". WAN addresses use `/32` or `/128`, and `remote_routes` are not installed. Relative files and resources to download have to be prepared as the core requires; the work directory is a managed temporary directory.

`addresses` can be left out or empty; the first apply then checks the machine's interface networks, the non-default routes, the drafts of other exits and applied leases and chooses an internal WAN IPv4 `/32` from a bounded pool of candidates. `10.78.<slot>.1/32` is preferred, with other candidates on a conflict; when no address is available, it fails with a clear message and neither changes the network nor starts the core. The assigned address is fixed in the lease of the apply and used again when applying again and recovering, so that existing LAN/NAT choices do not change. `addresses` can still be given explicitly in the advanced settings, with the API behaving as before; explicit addresses that were saved are not replaced. The final addresses are published as `status.wan_addresses` and `status.egress_nat_source_ip`.

The host manages the process by the plugin's control generation and offers its state, a bounded log, a graceful stop, a forced kill after a timeout, the clean-up of child processes and restarts with an exponential backoff. By default there are at most 3 restarts after failures in a row, and the budget is restored once the core has run stably for more than 10 minutes; when it is used up, an explicit apply is needed, and periodic recovery does not reset it. When the TUN is lost, a controlled restart uses the same budget; an interface that is DOWN or has another MTU is repaired in place after its ownership is verified. Disabling the plugin, stopping the control VM and exiting Veer all stop the process, and on Linux a parent death signal is set. With full resource protection the core has a cgroup of its own with the configured plugin limits for CPU/memory/PIDs and the global limits; the core has the service permissions of a local exec and is not a low-privilege sandbox.

A usable WAN is published only after the core process exists and its TUN is ready; state, ifindex and MTU are then checked; when no TUN has been created after 30 seconds by default, the core is restarted with the same budget, and startup_timeout_seconds can change this to 1–300 seconds. On a failure the TC map and the WAN's availability are withdrawn, the chosen exit is kept, and there is no fallback to a direct connection. ready only means that the local side is connected, not that the remote node is healthy; restarting the core interrupts the proxy connections it holds. The WebUI can read the tail of the core log on demand; the log may contain credentials and is never added to the state automatically.

Checks prefer the host's native interface queries instead of starting several `ip` child processes per exit; on older hosts without the alias/TUN metadata, `ip` is still called for a single interface and the ownership verified. Once the TUN of a managed sing-box or Mihomo is confirmed to have the vnet header, TX checksum, SG, TSO and GSO enabled, the WAN boundary keeps GSO/GRO, which avoids splitting into single packets early; `inspect.tun_gso` shows the decision for this generation. When the TUN has just been created and its offloads are not negotiated yet, it is probed at most 3 times 1 second apart, and the exit stays not ready meanwhile. When the probe fails or it is not supported, the boundary works packet by packet, and later checks do not read the offloads again; a restart of the core probes again. sing-box negotiates offloads by itself; since 0.10.0 the generated Mihomo configuration has `gso: true` and `gso-max-size: 65536` to ask for them, and cores without support go on with a packet-by-packet boundary; Mihomo exits that are already running keep the configuration of their apply, and it takes effect on the next one. External TUNs keep a packet-by-packet boundary.

The exit interface of slot 1 is `veervpn1`, the source IPv4 is the address of the published WAN (`10.78.1.1` when assigned automatically without a conflict), and the mode is `prepared_l2`. After IPv4 NAT the core cannot tell the original downstream IPs apart, so choosing devices is left to Veer. DNS/fake-IP and UDP/ICMP depend on the core and the proxy protocol, which is not the same as a routed two-way VPN for any IP protocol; DNS that the host sends on behalf of clients does not inherit the exit of the device.

## External TUN

```json
{"driver":"tun","slot":1,"mtu":1420,"tun_interface":"tun0","tun_alias":"my-vpn-provider"}
```

The provider has to create a Linux TUN in the same network namespace, set the matching alias and MTU and bring it up. After verifying its identity, the plugin only connects TC/WAN; it starts no process, takes over no FD and neither changes nor deletes the provider's interface. A plain SOCKS/HTTP listener needs a TUN converter in addition.

The test of the proxy cores runs real encrypted Shadowsocks peers, Veer's TC NAT, TCP/UDP of both cores and large replies in network namespaces of their own and checks the ordinary WAN, restarts and teardown:

```sh
sudo env "PATH=$PATH" sh scripts/verify-vpn-cores.sh
```

The script downloads fixed versions, verifies their SHA256 and cleans up at the end; local cores can be given with `VEER_TEST_MIHOMO` / `VEER_TEST_SING_BOX`.

The same test gate also runs `TestVPNChainedExitLinuxIntegration`: the host has strict reverse path filtering, a sing-box exit is chained behind kernel WireGuard and a Mihomo exit behind sing-box, the exit nodes are reachable only through the exit in front, and the target only through the exit node; it checks that only the boundary in front is relaxed, that applying is refused while the one in front is not applied, that an exit others depend on cannot be torn down, that cycles are refused, that the core behind binds again after the boundary in front is rebuilt, and that both chains recover after a cold start of Veer. It also runs `TestVPNMultiExitLinuxIntegration`: one Veer carries WG, Mihomo, sing-box and an ordinary WAN at the same time, each with its own uplink. For each exit in turn it injects the loss or corruption of the two-way TC map, a tunnel that is DOWN or has another MTU, a deleted interface or one replaced by a foreign interface of the same name, a deleted WAN boundary, an uplink that is DOWN or rebuilt, an exited core, an ownership conflict during clean-up, and applying again after a teardown. After the faulty exit has recovered, real TCP/UDP is checked; the other three exits use their original TCP/UDP sockets all the time, with sequence numbers, contents and the exit source address seen by the backend checked packet by packet, along with the core PIDs, the generations of the boundary interfaces and the final clean-up of resources. Faults are injected only in the separate network namespaces of the test.

## The WireGuard driver


A `lab` plugin that is installed explicitly; it is not in the default release package and does not install WireGuard automatically. One profile provides one WAN, and LANs or downstream devices choose it through Veer's existing egress NAT.

```text
New helper: downstream → Veer TC NAT → WAN local egress → adapter → WG/TUN
Compatible path: downstream → Veer TC NAT → WAN local veth → pipeline veth → adapter → WG/TUN
Replies: kernel WG decrypts → TC restores Ethernet → WAN local ingress → Veer reply flow → downstream
```

The control plane configures and recovers but does not forward packets. Veer's fast NAT need not be turned off; no policy rules by source address are created, no global default route is installed, and `wg-quick` is not used. The encrypted outer UDP uses the host's existing routes, so the uplink can still be a physical WAN or PPPoE.

## Installation

By default the basic TC adapter and a segmented veth boundary are used. Since 0.10.0 the WG boundary of the basic path also keeps GSO, and large packets are given to kernel WireGuard as a whole, which segments them itself, instead of passing the veth and TC one MTU-sized packet at a time; for applied exits this takes effect on the next apply. When the optional [Veer kernel extension](../../KERNEL.md) supports injection into the receive path, the plugin chooses `tunnel_adapter-direct.o` automatically and creates only two interfaces, the WAN local dummy and the real WG/TUN; the sending adapter is attached to the local egress, and reply packets enter the local ingress directly after their header is restored. Older helpers use `tunnel_adapter-kfuncs.o` with a veth, and without the module or the object the compatible path stays. After a change of capabilities, reloading the plugin normally migrates its own boundary and keeps the WAN name, the source address and the settings; changing the type of boundary interrupts the existing connections of the exit. WireGuard encryption is still done by kernel WG.

`pipeline.node` / `pipeline.handoff` are only logical definitions and create no Linux interfaces. The pipeline veth of the compatible path, in contrast, is a real device and an internal detail of the plugin; it does not appear in the ordinary interface list or in the choice of exits for rules, and can still be seen in the diagnostic resources and with `/api/interfaces?include_internal=true`. Before it is hidden, the WAN ownership, the boot ID, the interface generation, the MAC and the relation of both ends are verified, and an administrator's devices are never hidden by a name prefix.

1. The Linux kernel has to support WireGuard; install `wireguard-tools iproute2 ethtool` and make sure that `/usr/bin/wg` and `/usr/sbin/ip` are available. The host's existing routes and firewall have to allow UDP to the peer.
2. Run `sh plugins/vpn_core/build.sh` in the source directory on Linux, which generates the three adapter objects basic, helper and direct. Copy the whole plugin directory into the real `plugins_dir` and install `wan_core >=1.5.6 <2.0.0` as well.
3. Turn on `plugins_enabled=true` and `plugins_dataplane_enabled=true`. The plugin needs Veer's network administration permission and runs neither a shell nor scripts provided by users.
4. Open the VPN page, save the private key, then save and apply the profile. An empty plugin and drafts that are only saved do not change the network.
5. Choose this WAN in the LAN settings, or set the exit interface and the source IPv4 in egress NAT. The exit boundary does no ARP, and the core sends automatically with the boundary's own MAC as `prepared_l2`; the egress NAT page need not (and cannot) set another redirect mode. Do not enter the kernel's `vwg*` interface as the exit of a core NAT.

## Configuration example

```json
{
  "slot": 1,
  "addresses": ["10.77.0.1/32"],
  "listen_port": 51820,
  "mtu": 1420,
  "peers": [{
    "public_key": "replace with the peer's public key",
    "endpoint": "192.0.2.2:51820",
    "allowed_ips": ["0.0.0.0/0"],
    "keepalive": 25
  }],
  "remote_routes": []
}
```

The ID `default` with slot `1` corresponds to:

| Purpose | Value |
| --- | --- |
| WAN Core ID | `wg_default` |
| Interface for egress NAT | `veerwg1` |
| Source address for egress NAT | `10.77.0.1` |
| Redirect mode of egress NAT | `prepared_l2` (written when a LAN chooses this WAN; chosen by the core automatically for a manual egress NAT) |
| pipeline veth | `veerwgp1` |
| Kernel WG interface | `vwgdefault` |

A whole LAN chooses this WAN; when only one device should use WG, create a more specific egress NAT for its downstream interface, and the parent interface keeps its exit. Subsets by protocol follow Veer's existing orchestration, and the plugin has no second set of rules to choose devices. Several exits use different profiles and slots. When a device that uses the tunnel reaches devices in the networks directly connected to the same bridge or to other interfaces of the host (for example virtual machines of another managed network), this traffic does not enter the tunnel but is forwarded by the host directly; it is also let through when the exit is not available, see [Dataplane](../../README.md#dataplane).

Every profile has at most 8 peers; slots are 1–8 and cannot repeat; tear down before changing the slot. An ID has 1–11 lowercase letters, digits or underscores and starts with a letter. Give at least one IPv4 tunnel address; it is installed on the WAN local veth, and the WG device itself does not get it a second time. The MTU is 1420 by default with a range of 1280–9000 and should follow the real MTU of the uplink.

endpoint accepts only numeric IP:port, with IPv6 as `[2001:db8::2]:51820`. AllowedIPs decide which peer kernel WG chooses; every peer has at most 32 entries, and the same prefix cannot be given twice. keepalive is 25 seconds by default, 0 turns it off. `remote_routes` can add non-default routes to remote networks for the host; they have to be covered by AllowedIPs and must not cover the endpoint of any peer, and the directly connected prefix of the tunnel address must not cover an endpoint either. Downstream routing is decided by Veer's egress NAT, so no default route has to be added here.

The remote side has to add the local tunnel source address to its AllowedIPs; when it provides an Internet exit, it also has to configure forwarding and NAT. To reach a remote network, add the prefix of that LAN to AllowedIPs. **Veer's present IPv4 egress NAT translates source addresses** and supports connections started downstream and their replies; for access from the remote side to downstream devices a port forward has to be configured in addition. This is not a routed two-way mesh that keeps the original LAN source addresses, and there is no automatic discovery, hole punching, relaying or key distribution. IPv6 addresses and packets can pass the adapter, but IPv6 routes for downstream devices still have to be configured separately, and IPv6 egress NAT is not claimed to be supported.

DNS follows the LAN settings. DNS that Veer itself sends on behalf of clients is traffic of the host and does not inherit the WAN choice of the downstream device. For devices sent to an exit by a rule of the "Steering" tab, dns_core 0.7.0 can ask the DNS servers of their exit instead: switch on "Follow the VPN exit of a client" in its settings (chapter 16 of its [design](../dns_core/DESIGN.md)); the servers are the `resolvers` of the exit's health check above.

## Keys and life cycle

The private key is stored in the encrypted Secret `private_<profile-key>`; the `set_key` action accepts `{"key":"default","value":"the real private key"}`. A PSK uses the same action with `name`, and the peer then has `preshared_key_secret`. Keys are given to `wg syncconf` only through stdin and do not appear in argv, the state or logs; inspect only queries public keys, endpoints, handshakes and traffic. A successful configuration does not mean a successful handshake with the peer.

The persistent lease, the interface alias and the driver mark of the WAN together restrict the ownership; interfaces from elsewhere or of another driver are never taken over. When applying fails, the journal is kept for a retry or a teardown, and without a valid exit in the TC map packets are dropped. The state/ifindex of the plugin's own WG and veth are checked every 5 seconds, and old map entries are removed when they are rebuilt; with an unchanged configuration `wg syncconf` is not called again. A restart restores the settings of the last apply and does not apply drafts edited later.

Before a teardown, switch the LANs/egress NATs that use this WAN to another exit. The teardown deletes the plugin's own WG, the TC map entries and the WAN boundary; it does not rewrite the choices of other plugins, nor does it quietly move connections that use this WAN to the ordinary WAN. The Secret and the draft are kept and can be applied again.

Old 0.1.x configurations with `bindings/masquerade/bypass_cidrs` are not converted automatically. First tear down their routes/rules/nft table with the old lease, then apply the new WAN configuration; old resources are deleted only when their ownership and match conditions fit completely, and no global flush is done.

## Verification

```sh
sh scripts/build-all-ebpf.sh
node --test plugins/vpn_core/test-*.test.js
sudo env "PATH=$PATH" sh scripts/verify-plugin-release.sh wireguard
```

The Linux tests start a real Veer and WG peers in network namespaces of their own and verify TCP/UDP/ICMP through the core NAT and the adapter, overriding a downstream interface, that an ordinary WAN is not affected, rebuilding WG and applying again after a teardown. When they are enabled explicitly, missing permissions, tools or kernel capabilities are a failure.
