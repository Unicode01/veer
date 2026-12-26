# Design of the Bundled UPnP IGD Plugin

English | [简体中文](DESIGN.zh-CN.md)

- Plugin ID: `upnp`
- Type: `control` (a native Rust shared library, `worker: "dedicated"`)
- Stability: `lab`

## 1. Architecture

`upnp` uses `veer_plugin::service::ServiceThread` of the Rust SDK (with `mio::Poll` + `socket2`) to run the SSDP and UPnP IGD SOAP services in a worker process of its own, without blocking the control plane of the host or of other plugins:

- **SSDP**: binds to `239.255.255.250:1900` and joins the multicast group on the IPv4 address of every configured LAN interface; answers `M-SEARCH` (for `ssdp:all`, `upnp:rootdevice`, IGDv1/IGDv2 devices and `WANIPConnection:1|2`), sends `ssdp:alive` at the start and periodically, and `ssdp:byebye` when disabled or reconfigured.
- **HTTP/SOAP**: binds only to the IPv4 addresses of the configured LAN interfaces on the given port (default `49152`), never to the wildcard address `0.0.0.0` or to WAN interfaces. It serves `/rootDesc.xml`, `/WANIPCn.xml` and `/WANCfg.xml`, and the SOAP control endpoints `/ctl/IPConn` and `/ctl/WANCfg`.
- **Port forwards**: every active mapping is published as `upnp_<proto>_<ext_port>` through the host's resource `forward_rule_plans` (`plans.core.v1`), which has a fixed meaning, with `apply = true` so that it reaches the forwarding engine of the Veer core at once; when the lease expires, a client calls `DeletePortMapping`, the mapping is revoked in the UI or the plugin is disabled, the corresponding `forward_rule_plans` record is deleted at once.
- **Automatic expiry of leases**: the main instance sets a one-shot timer `upnp_expiry` for the lease that expires first (no polling at all without temporary leases), and when it is due the table in the service thread's memory, `mappings` and `forward_rule_plans` are cleaned up together.

## 2. Security boundaries and read-only mode

- **Secure mode (`secure_mode`, on by default)**: a client can request or delete mappings only for its own source IPv4 address, so that a host on the LAN cannot tamper with the mappings of other devices.
- **No mapping to the router itself**: whether or not secure mode is on, `NewInternalClient` cannot be a LAN address of the router or a loopback address (loopback addresses are allowed only when the LAN subnet itself is a loopback range, which happens only in test environments); otherwise a WAN port would lead to services of the router itself (the panel, local APIs and so on).
- **No taking over of the router's own ports**: when something on the router listens on the external port of a new mapping (a TCP `LISTEN` or a bound UDP socket, on the wildcard or a WAN address, read from `/proc/net/{tcp,udp}[6]`), `718 ConflictInMappingEntry` is returned, so that a LAN host cannot hijack WAN connections to the router's panel, SSH and so on to its own machine (the same as miniupnpd). Renewing an existing mapping is not affected.
- **Not for web pages**: a request whose `Host` is a name instead of an address, or that carries an `Origin`, is answered with `403`. A browser on the LAN could otherwise be led by any web page to open ports for the device it runs on.
- **One device among others**: one address has at most 8 connections and half of `max_mappings` (8 at least); a connection ends 15 seconds after it began. After 10 changes in a row, changes of the mappings are applied together every 2 seconds.
- **Allowlists of networks and ports**: privileged ports are refused by default (the allowlist is `1024-65535`), and the source of a client must be in `allowed_client_cidrs` (left empty, it is limited automatically to the subnets of the bound LAN interfaces).
- **Bounded leases**: permanent leases are not allowed by default (with `allow_permanent_lease=false`, `NewLeaseDuration=0` is normalized to `default_lease_seconds`, and leases that are too long are cut to `max_lease_seconds`).
- **Read-only mode (with `control.read_only_events.v1` of SDK v32)**:
  - In read-only mode the host itself stops writes of `settings` and the actions `revoke_mapping` / `clear_mappings` (with 423), and the plugin's handlers also check `msg.request_read_only()` as a defence; `status` / `interfaces` stay available.
  - The first `onReconcile` after the start (with the `status` query as the safety net) reads the initial `read_only` and `read_only_paused_until` from `plugin.host()`, and a conditional subscription to `readonly.changed` (`when.feature = "control.read_only_events.v1"`, compatible with hosts before v32) receives `veer readonly on/off` and the start and end of a pause by `veer readonly off --for` as they happen.
  - `onReadOnlyChange` uses the small control message `Control::SetHostReadOnly` to update `host_read_only` of the running `ServiceThread` **in place**, without rebuilding the SSDP/HTTP listening sockets; `pull_and_sync_from_service` also rolls back, as a defence, a `mappings_changed` wake-up that may race with the moment of the switch, so that nothing is written to `forward_rule_plans`.
  - It works together with `settings.soap_read_only`: `effective_read_only = host_read_only || settings.soap_read_only`; when either is true, all SOAP `AddPortMapping` / `DeletePortMapping` from the LAN are refused (with the different messages `"Router is in read-only mode"` and `"UPnP service is in read-only mode"`), while SSDP discovery and read-only SOAP queries (`GetExternalIPAddress`, `GetStatusInfo`, listing mappings) stay available; the `status` resource and the WebUI show both read-only states.

## 3. Notes on gaps in the host SDK and between plugins

> Note: the gap recorded earlier, "telling the background service thread about the host's read-only state", has been closed completely by host SDK v32 (`control.read_only_events.v1`: `plugin.host().read_only` / `read_only_paused_until` and the system event `readonly.changed`), and the plugin uses it.

The following is still limited by the firewall plugin's present interface for other plugins; it is documented here, without changes to `crates/`:

1. **Opening single ports of the firewall for a time**: the port rules of `plugins/firewall` follow the model draft → apply → confirm/rollback, and there is no action for other plugins to open a single port for a time (only the IP sets, `set_add`/`set_del`). At present `upnp` checks `firewall/snapshots/applied`, read only, and when there is a default-deny policy on the WAN port it gives a clear warning in its status that asks the administrator to open the range of public ports allowed for UPnP.
