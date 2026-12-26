# Design of QoS / Smart Queue Management

English | [简体中文](DESIGN.zh-CN.md)

Status: 2a (the host's `net.qdisc`) is implemented and accepted (section 2 has been revised to match the implementation). The design of the `qos` plugin (2b) is section 3, implemented and accepted. The design of the limit per device (2c) is in [DEVICES.md](../../DEVICES.md) (section 4). Equal upload shares per device (2d) is section 5, implemented. Queueing for the limit per device (2e) is section 6, implemented.

## 1. Goals and division of work

- **2a**: the host gives plugins an interface to manage interface queues, `net.qdisc`. A plugin cannot run `tc` itself, and should not be able to: queues are global state of the host and need ownership, conflict checks and recovery after a crash.
- **2b**: the `qos` plugin (SQM). For uploads cake is attached to the egress of the physical WAN interface; for downloads to the egress of the LAN bridge (Veer redirects packets at the WAN ingress already, so an IFB never sees them, and downloads can be shaped only at the LAN egress).
- **2c**: the limit per device, with token buckets in the device table of the core dataplane, not through a qdisc.

- **2d**: uploads are shared equally by device even though they are behind NAT: the forwarding program puts a mark for the device on the packet before it rewrites the source address, and the classifier on cake reads it.
- **2e**: the packets over a limit of 2c wait instead of being dropped: `fq` on the ports they leave by.

Section 2 of this document is 2a, section 3 is 2b, section 4 points to the design of 2c, section 5 is 2d, and section 6 is 2e.

## 2. The host interface `net.qdisc` (2a)

### 2.1 Scope

It manages only the **root qdisc of an interface** and supports only the kinds on an allowlist: `cake`, and since SDK contract 44 `fq` (section 6). It offers no classes, filters or ingress qdiscs, and plugins cannot pass arbitrary netlink attributes: the options that can be set are listed one by one below, each with its range of values. Adding a kind later (`fq_codel`) means an entry in the allowlist with its table of options; the shape of the interface does not change.

Veer's own TC programs are attached to `clsact` and have nothing to do with the root qdisc. The egress fast path gives way when it meets a bridge with a qdisc (b0b82f3), so once cake is attached to the bridge, download packets really pass it.

### 2.2 Methods

| Method | Parameters | Returns |
|---|---|---|
| `net.qdisc.list` | `{interface?, stats?, namespace?}` (the whole argument can be left out) | `{items: [...]}`, each item the root qdisc of one interface |
| `net.qdisc.replace` | `{interface, kind, options?, namespace?}` | The item after applying it (without `stats`) |
| `net.qdisc.delete` | `{interface, namespace?}` | `true` (deleted) or `false` (there was no qdisc of this plugin) |

Every item of `list`:

```json
{
  "namespace": "host", "interface": "eth0", "ifindex": 2,
  "kind": "cake", "handle": "8001:",
  "owned": true,
  "options": {"bandwidth_bps": 20000000, "diffserv": "diffserv3", "flow_mode": "triple-isolate", "nat": true, "overhead": 34, "...": "..."},
  "stats": {"bytes": 0, "packets": 0, "drops": 0, "overlimits": 0, "requeues": 0, "backlog_bytes": 0, "backlog_packets": 0,
            "cake": {"capacity_estimate_bps": 0, "memory_used": 0, "memory_limit": 0,
                     "tins": [{"threshold_rate_bps": 0, "sent_bytes": 0, "sent_packets": 0, "dropped_packets": 0, "ecn_marked_packets": 0,
                               "backlog_bytes": 0, "peak_delay_us": 0, "avg_delay_us": 0, "base_delay_us": 0,
                               "sparse_flows": 0, "bulk_flows": 0, "unresponsive_flows": 0}]}}
}
```

- `owned`: whether this root qdisc was set by this plugin with `net.qdisc.replace` (on interfaces this plugin created, every non-default root of an allowed kind counts).
- `handle` is in the notation of `tc`; the kernel's default root is `0:`. Interfaces without a root in the kernel's dump (a device that was never up has the built-in `noop`, which the dump does not list) are reported with `kind: "noop"` and `handle: "0:"`.
- `options` is parsed only for kinds on the allowlist; other kinds (`fq_codel`, `mq`, `noqueue` …) have only `kind` and `handle`.
- `stats` is given only with `stats: true` in the request: the general counters come from `TCA_STATS2` (`backlog_bytes`/`backlog_packets` are `backlog`/`qlen` of `gnet_stats_queue`, and the packet count uses `TCA_STATS_PKT64` when it exists), the `cake` part from cake's xstats (one entry per tin). Rates from the kernel are in byte/s; every `*_bps` is already multiplied by 8. This is what a page needs to draw latency and loss.
- Without `interface` all interfaces with `qdisc.read` in `net_access` are listed (sorted by name; there has to be at least one `qdisc.read`).
- The kernel's qdisc dump does not filter by interface; the host itself picks by ifindex and `parent == TC_H_ROOT` (the children of `mq` and `clsact`/`ingress` do not have root as their parent).

### 2.3 Options of cake

Options that are not given take the defaults of the table below (the state that `tc qdisc add ... cake` without options gives, `cake_init`); `replace` replaces everything and does not merge: an option that was given last time and is not given this time goes back to its default. For a root qdisc of the same kind the kernel changes it in place (only the attributes in the message, and counters are not cleared), so the host always sends all attributes, with the defaults for those not given. The only exception is `TCA_CAKE_NAT`: a kernel without `CONFIG_NF_CONNTRACK` returns `EOPNOTSUPP` as soon as it sees this attribute, even with the value 0, so it is sent only with `nat: true` or when the present root is a cake with nat on (to turn it off); a new cake has nat off anyway. In this way "back to the defaults" is one message on every kernel.

The `options` that `list` gives contain all options, and passing them back to `replace` unchanged gives the same state.

| Option | Values | Kernel attribute |
|---|---|---|
| `bandwidth_bps` | Integer, bit/s, 0…10¹²; `0` or not given = unlimited | `TCA_CAKE_BASE_RATE64` (converted to byte/s, rounded down) |
| `diffserv` | `besteffort` / `diffserv3` / `diffserv4` / `diffserv8` / `precedence`; default `diffserv3` | `TCA_CAKE_DIFFSERV_MODE` |
| `flow_mode` | `flowblind` / `srchost` / `dsthost` / `hosts` / `flows` / `dual-srchost` / `dual-dsthost` / `triple-isolate`; default `triple-isolate` | `TCA_CAKE_FLOW_MODE` |
| `nat` | Boolean: tell hosts apart by the addresses before NAT in conntrack; off by default (see above) | `TCA_CAKE_NAT` |
| `veer_nat` | Boolean: tell hosts apart by the addresses before Veer's NAT (section 5); off by default, only in the host's namespace | Not an attribute of cake: the cls_bpf filter named `veer_lan_sender` on cake |
| `ack_filter` | `off` / `on` / `aggressive`; default `off` | `TCA_CAKE_ACK_FILTER` |
| `overhead` | Integer -64…256, bytes added to every packet; default 0 | `TCA_CAKE_OVERHEAD` |
| `mpu` | Integer 0…256, the smallest packet length; default 0 | `TCA_CAKE_MPU` |
| `link_layer` | `none` / `atm` / `ptm`; default `none` | `TCA_CAKE_ATM` |
| `raw` | Boolean: no overhead compensation. When not given: false if `overhead` was given (as in `tc ... overhead N`), true if neither was given (the kernel's default). `raw: true` allows only an `overhead` of 0 or none | `TCA_CAKE_RAW` (only the presence of the attribute counts; `OVERHEAD` is always sent, 0 with raw) |
| `rtt_us` | Integer 1 000…1 000 000; default 100 000 | `TCA_CAKE_RTT`, with `TCA_CAKE_TARGET` = rtt/20 (at least 1, as in `tc`; default 5 000) |
| `memory_limit` | Integer, bytes: `0` = automatic (default), otherwise 64 KiB…256 MiB | `TCA_CAKE_MEMORY` |
| `wash` | Boolean: clear DSCP; off by default | `TCA_CAKE_WASH` |
| `ingress` | Boolean: count drops the way shaping incoming traffic needs; off by default | `TCA_CAKE_INGRESS` |
| `split_gso` | Boolean; on by default | `TCA_CAKE_SPLIT_GSO` |
| `autorate_ingress` | Boolean; off by default | `TCA_CAKE_AUTORATE` |
| `fwmark` | Integer mask 0…4294967295: choose the priority tin by these bits of the mark. It cannot tell hosts apart, for equal shares per device use `veer_nat`; default 0 | `TCA_CAKE_FWMARK` |

Unknown option names, values out of range and wrong types (an integer has to be an integer, a boolean a boolean, an enumeration a string) are all refused with the name of the option and never dropped silently; `null` counts as not given. A `kind` that is not on the allowlist is refused as well.

### 2.4 Ownership and conflicts

- `net_access` gets two new operations: `qdisc.read` (`list`) and `qdisc.write` (`replace` / `delete`), granted by interface name patterns like the other network operations, with the permission `net.admin`.
- `replace` acts in only two cases: the present root qdisc of the interface is the **kernel's default** (the major number of the handle is 0: `noqueue`, `pfifo_fast`, `fq_codel`, `mq` and others attached automatically), or it **was set by this plugin before**. In other cases, when an administrator added it by hand with `tc qdisc add` or another plugin set it, it is refused, and the error says what kind it is and who set it. There is no "force" option.
- Ownership uses the host's existing "leases of interface attributes" (the same as for `net.link.setOffloads`, `setGSO` and `setMTU`, `PluginOwnedLinkMutation`): the attribute is called `qdisc`, the original value is always `"default"` (the kernel's default, because taking over is allowed only from the default state), the resource type is one of its own, `net.link.qdisc` (like `net.link.offload`, separated by attribute; with a type of its own it is recognizable at once in `net.lease.list`, and like offloads it is cleaned up after addresses and before interfaces are deleted), and the key is `<interface>/qdisc` (in a named namespace `<ns>/<interface>/qdisc`). Restoring means deleting the root qdisc, and the kernel goes back to its default by itself; only a non-default root of an allowed kind is deleted, and when it is the default already, it counts as restored. **The lease is registered first, then the kernel is changed**; when changing the kernel fails, the lease registered just now is withdrawn (a lease from before stays). Replacing a qdisc either succeeds in the kernel or changes nothing, so the kernel needs no rollback. For "was set by this plugin before" the lease has to belong to this plugin and match the interface as it is now (boot ID, namespace instance, ifindex, kind, MAC, compared in the same way as for a new registration); a lease that does not match does not count. Therefore:
  - The plugin is disabled or uninstalled, or the plugin is gone after a crash of the daemon: the host deletes the root qdiscs under its name when it cleans up leases.
  - The daemon crashed and the plugin is still there after the restart: the lease and the qdisc are still there, and the next `replace` in the plugin's reconcile gives the state it wants. Replacing one qdisc is a single step in the kernel without a half-changed state, so no transaction journal as for routes is needed.
  - Hot restart: the qdisc stays in the kernel untouched, and the lease goes along with the database.
  - Reboot of the machine: the qdisc is gone from the kernel, the lease is invalid by its boot ID, and nothing is touched.
  - The interface was deleted and created again (another ifindex, kind or MAC): the old lease is invalid and the new interface is not touched; the plugin calls `replace` again after the net event.
  - The interface was created by this plugin itself: no lease is registered (the interface is deleted with the plugin), and `replace` does not look at what is there now; with one exception: when another plugin has registered a qdisc lease on this interface, `replace` is refused (`the root qdisc of <interface> is owned by plugin <id>`), `delete` returns `false`, and `list` reports `owned: false`.
  - The interface was created by **another plugin** (for example the LAN bridge of lan_core): the qdisc lease has nothing to do with who owns the interface; with the grant `qdisc.write` it can be set by exactly the same rules as for an interface nobody manages (only a root that is the kernel's default or under its own lease is taken over, and the lease is registered before the kernel is changed). The owner of the interface in turn cannot replace or delete this root. The other attributes of the interface (master, up, MTU, addresses …) can still be changed only by the owner. When the owner deletes the interface, the qdisc goes with it, and deleting is not affected by the qdisc lease; the lease that is left matches no interface and is only released in the clean-up.
- `delete` only deletes what is under this plugin's name and then releases the lease; the kernel goes back to the default qdisc automatically. When the lease does not match the present interface, only the lease is released, the kernel is not touched and `false` is returned. For qdiscs of other plugins or added by hand it returns `false` without an error.
- Only one change is in progress on an interface at any time (with the existing lock per interface).

### 2.5 Errors

- The kernel has no `sch_cake` (the module does not exist or cannot be loaded, `RTM_NEWQDISC` returns `ENOENT`): `net.qdisc.replace: the kernel has no cake qdisc (module sch_cake is not available)`. It does not settle for another kind; the plugin decides what to do.
- `nat: true` on a kernel without conntrack (`EOPNOTSUPP`): `net.qdisc.replace: cake nat needs connection tracking in the kernel: <errno text>`.
- The root does not belong to this plugin: `net.qdisc.replace: eth0 has a root qdisc fq_codel 8001: that this plugin did not set; refusing to replace it`; a lease of another plugin: `net.qdisc.replace: the root qdisc of eth0 is owned by plugin <id>`.
- The interface does not exist, there is no grant for `qdisc.write`, the root qdisc does not belong to this plugin, an option is invalid: each has a clear error text.
- Not on Linux: the methods exist and return `net.admin is supported only on linux` (like the other net methods).

### 2.6 Where it lives

- `crates/veer-sys/src/netlink/`: `RTM_NEWQDISC` / `RTM_DELQDISC` / `RTM_GETQDISC`, `tcmsg`, encoding and decoding of cake's options, decoding of `TCA_STATS2` and cake's xstats. The attribute numbers were checked against the kernel header `linux/pkt_sched.h`.
- `crates/veer-app`: `plugin_control_net_qdisc.rs` (parsing requests, checking options, grants, locking, ownership, the Linux implementation), `plugin_control_net.rs` (`qdisc_admin()` of the admin trait), `plugin_control_net_other.rs` (the stub for other systems), `plugin_control_net_scope.rs` (namespaces), `plugin_resource_ownership.rs` (registering, restoring and the clean-up order of `net.link.qdisc`), `plugin_host_capabilities.rs` (registering the methods), `plugin_manifest.rs` (the two new operations of `net_access`).
- `sdk/plugin/api-contract.json`: the SDK contract goes up to 24 with three more methods. No new runtime feature.
- Documents: `docs/PLUGIN.md` (host interface and the table of `net_access` operations).

### 2.7 Tests and acceptance (2a)

- Unit tests: checking options (the limits of each, unknown ones, exclusions); netlink encoding and decoding (round trip, attribute numbers as in the kernel headers); grants (no `qdisc.write`, interfaces that do not match); ownership (possible on the default qdisc, not on somebody else's, own ones can be changed and deleted); recovery after a failure (a fake admin makes the second step fail).
- Root tests (on the test machine, a veth in a netns):
  - Create: after `replace`, `tc qdisc show` has cake with the requested options; what `list` reads back is the same.
  - Change: another bandwidth and isolation mode, and the kernel follows; options not given go back to their defaults.
  - Delete: after `delete` it is the default qdisc again; deleting once more returns `false`.
  - Conflict: after `tc qdisc add ... root fq_codel` by hand, `replace` is refused and the one added by hand is still there.
  - Beyond the grant: interfaces not granted in the manifest are refused.
  - Crash: `kill -9` of the daemon after `replace`. When the plugin is still enabled after the restart: the qdisc is still there, `list` still says it is the plugin's, and it can be changed and deleted. When the plugin is disabled before the restart: the root is deleted at the start and the default is back. A failure after registering the lease and before changing the kernel (the kernel is made to refuse): the lease is withdrawn and the interface was not touched.
  - Disabling the plugin: the qdiscs under its name are deleted.
  - Without `sch_cake`: the module is kept from loading, and the error text is as in 2.5.
  - Statistics: after some traffic the bytes and packets in `stats` grow, and the cake part has tins.

Measured (2026-12-13, test machine, kernel 6.12.117, iproute2 6.1.0, `sch_cake` as a module):

- On the development machine: all 2218 tests pass (22 more than before this phase), and clippy `-D clippy::correctness` passes.
- The Linux test binaries on the test machine: `netlink::qdisc` 7, `plugin_control_net_qdisc` 15 and `root_qdisc_*` 4 (create, change and delete compared with `tc -j`, statistics after traffic, a manual root refused, no `sch_cake`) all pass; afterwards `kernel.modprobe` is restored and the host's interfaces have not changed.
- `scripts/qos-box` (a real daemon, a probe plugin makes every host call through HTTP): all 74 checks pass, without a panic in the daemon log. Among them:
  - With 8 Mbit/s set, 4 054 090 bytes pass in 4 seconds (the setting gives 4 000 000, so 1.4% more); `stats` has packets, drops and 3 tins.
  - Options not given go back to their defaults: `dual-srchost` / `nat` / `rtt 50ms` / `overhead 34` changed to only a bandwidth becomes `triple-isolate` / `nonat` / `rtt 100ms` / `raw`.
  - An interface that was never up (the kernel's dump has no root for it): `list` reports `noop` with handle `0:`, and it can be taken over; after up it is still cake, and after deleting `noqueue`.
  - A multi-queue interface (the default root is `mq` with a child qdisc per queue): `list` reports the root and not a child; after `replace` only the one cake is left; after deleting `mq` is back.
  - Without `sch_cake` (`kernel.modprobe` pointing to `/bin/false`): the error text is as in 2.5, the interface was not touched and no lease is left; once the module can be loaded, setting it works.
  - The daemon is killed with `kill -9`: the qdisc is there while there is no daemon; with the plugin still enabled it is still the plugin's after the restart and can be changed; with the plugin directory moved away before the restart, the root is deleted at the start.
  - The plugin is disabled: its qdisc is deleted, and an `fq_codel` attached by hand is not touched.
  - The interface is deleted and created again during the lease (with the same name and somebody else's qdisc on it): `list` says it is not the plugin's, `replace` is refused, and disabling the plugin does not touch the new interface.

## 3. The `qos` plugin (2b)

### 3.1 What it does

SQM: an upload shaper for every WAN line and a download shaper for every LAN bridge, all of them cake. The goal is that latency does not grow when the line is full: packets do not queue in the large buffers on the provider's side but on the router, slightly below the line rate, with fair scheduling.

- **Uploads**: cake is attached to the egress of the WAN's **physical interface** (`real_interface` in WAN Core's state). PPPoE encapsulation is done in Veer's dataplane, so what reaches the physical interface is already a PPPoE frame. Its network header stays on the IP packet inside (pppoe_client 1.13.13 and the kernel module 1.3.2 on), so cake reads the DSCP, the flow and the ACKs there as on any other line.
- **Downloads**: cake is attached to the egress of the **LAN bridge** (the bridge in LAN Core's state). Veer redirects packets at the WAN ingress already and an IFB never sees them, so downloads are shaped where packets leave the router for the LAN. This is shaping behind the bottleneck, so cake runs in `ingress` mode (dropped packets count towards the rate too, the same way as shaping incoming traffic on an IFB).
- Uploads are behind NAT, where cake sees only the router's own WAN address, and by itself it could be fair only per flow (`triple-isolate` with always the same source host, which in effect means per flow and per destination host). The `nat` option of cake looks up conntrack, and Veer's NAT is not in conntrack, so it is of no use. When the host has `veer_nat` (section 5), uploads use `dual-srchost` with `veer_nat`: fair between devices first, then between the flows of each device; on older hosts or when the kernel cannot attach cls_bpf to cake it is still `triple-isolate`, and in the latter case the state has the notice `upload_per_flow`.
- The destination address of downloads is the device, so `dual-dsthost` is used: fair between devices first, then between the flows of each device.

Traffic that is not shaped, said in the documentation and on the page:

- Downloads to the router itself (the router's own downloads) do not pass the LAN bridge and are not shaped.
- Traffic between devices inside the LAN does not pass the queue of the bridge device (the bridge forwards directly between ports) and is not affected.
- Traffic from the router itself to the LAN (DNS answers, the management page) and traffic routed between LANs passes the download shaper of the destination LAN and counts towards the download rate.
- The XDP forwarding engine (with `xdp` in `kernel_engine_order`, which is not the default) gives packets directly to the network driver without a qdisc: traffic through XDP is not shaped. When the plugin sees `xdp` in `kernel_engine_order` of `plugin.host()`, its state has a warning.

### 3.2 Configuration

The resource `settings` with the single record `default`:

```json
{
  "enabled": true,
  "lines": [
    {
      "wan": "wan", "interface": null,
      "upload_kbps": 19000,
      "download_kbps": 95000,
      "link": "auto",
      "overhead": null, "mpu": null, "link_layer": null,
      "ack_filter": "auto"
    }
  ],
  "lan_shares": {"lan": 100},
  "pace_limits": false
}
```

- `lines[].wan`: the ID of a state record of WAN Core; uploads are attached to its `real_interface`, and whether the line is usable follows its `usable`. Deployments without WAN Core (IPoE with the exit interface given directly in LAN Core) use `lines[].interface` instead: the name of the physical interface, and it counts as usable when the interface exists. There has to be exactly one of the two.
- One entry per line; `upload_kbps` or `download_kbps` of 0 means that this direction is not shaped. The range is 100…10 000 000 (100 kbit/s to 10 Gbit/s).
- `link`: the type of the line, which decides how large every packet counts (cake's overhead compensation). The numbers are the overhead on top of the IP packet, taken from the keywords of the same name in `tc-cake(8)`:

  | `link` | overhead | mpu | link_layer | Note |
  |---|---|---|---|---|
  | `auto` | | | | `pppoe` when `driver` in WAN Core's state is `pppoe`, otherwise (also with an interface given directly) `ethernet` |
  | `ethernet` | 38 | 84 | none | Ethernet / fibre IPoE (14 + 4 FCS + 8 preamble + 12 interframe gap) |
  | `pppoe` | 46 | 84 | none | PPPoE over Ethernet (8 more) |
  | `docsis` | 18 | 64 | none | Cable |
  | `vdsl2` | 22 | 0 | ptm | VDSL2, bridged |
  | `vdsl2-pppoe` | 30 | 0 | ptm | PPPoE over VDSL2 |
  | `adsl-pppoe` | 40 | 0 | atm | ADSL, PPPoE LLC/SNAP |
  | `raw` | | | | No compensation, by the packet length the kernel sees |
  | `custom` | Own value | Own value | Own value | Uses `overhead`/`mpu`/`link_layer` |

  Downloads and uploads use the same numbers: the bottleneck of downloads is this line too, although they are shaped on the LAN bridge. With overhead compensation cake counts "network layer length + overhead", which is independent of the layer 2 header on the device. That holds for the uploads of a PPPoE line too: the kernel's network header of Veer's PPPoE frames is the one of the IP packet inside, so on the physical interface `pppoe` is 46 as well, without a correction. Up to pppoe_client 1.13.12 it pointed to the PPPoE header, whose 8 bytes cake then counted itself, and the plugin added 8 less for uploads (up to qos 0.2.1). Where only one side is new the setting is off by 8 bytes per packet, about 0.5%: a new qos with an older kernel module that is still loaded lets 18.9 Mbit/s through at a setting of 19 Mbit/s (19000 × 1538 / 1546).
- `overhead` / `mpu` / `link_layer`: `null` takes the value of the line type; a given value overrides that one of the preset (`custom` starts from 0 / 0 / none). `overhead` -64…256, `mpu` 0…256, `link_layer` one of `none/atm/ptm`. `raw` does not accept these three.
- `ack_filter`: `auto` turns it on when the download rate is at least 10 times the upload rate (on a very asymmetric line the ACKs would fill the upload), `on` / `off` force it. Only for uploads; lines that share an interface are compared by the sums of their upload and download rates, with the `ack_filter` and line type of the first.
- `lan_shares`: with several LANs, the percentage of the download rate for each LAN (the key is the ID of LAN Core's state record). LANs that are not listed share the rest equally; with a single LAN it is not needed; a sum over 100 is refused when saving. A result below 100 kbit/s counts as 100 (which is the case for unlisted LANs once 100% is used up); when the shares of all LANs together exceed the total download rate, the state has the warning `lan_shares`. A share for a LAN that does not exist takes nothing from the others. A limit of the first version: LANs cannot borrow from each other's share.
- Download shapers are attached to every LAN with a bridge in LAN Core's state (records that are enabled with `phase` `applied` or `partial`); the line type is that of the first usable line with a download rate. Without a usable line the download is `waiting`. With several lines the total download rate is the sum of `download_kbps` of all **usable** lines (computed again when a line goes down), regardless of which line a LAN is bound to (a limit of the first version). When several lines are on the same physical interface (several PPPoE sessions on one card), the upload takes their sum, and the state says that it is shared.
- `diffserv`: `diffserv3` for uploads (the DSCP that devices set themselves, IPv4 and IPv6, on PPPoE lines too), `besteffort` for downloads (the DSCP from the Internet cannot be trusted). Not an option in the first version.

Checks have two layers. The JSON Schema in the manifest (`control.resource_schema.v1`) refuses unknown fields, wrong types and values out of range when saving, and also rates in the gap 1…99 (HTTP 400, the record is not written). What a schema cannot express, either `wan` or `interface`, the same line twice, a sum of `lan_shares` over 100, is refused by the plugin in `onResourceApply` with the name of the entry: the record has been written by then (the host commits the record before it is applied, HTTP 500 with the apply error, a convention for all plugins), and the plugin leaves the attached shapers and the state as they are until usable settings are written. The page does the same checks before submitting. At most 8 lines and 32 LAN shares.

### 3.3 Applying

One reconcile:

1. Read `settings`; find WAN Core through the `wan.adapter` service and read the `status` of the lines with `plugins.resources.get` (`usable`, `driver`, `real_interface`); find LAN Core through `lan.adapter` and read its `status` with `plugins.resources.list` (the bridge name of every LAN). WAN Core or LAN Core not being installed is not an error: lines given with `wan` are `waiting`, and without LANs there are no download shapers.
2. Compute what is wanted: interface → cake options. Where the WAN is not usable or the interface does not exist yet, nothing is attached, and the state is `waiting`.
3. For every wanted interface: read the present state with `net.qdisc.list`, and `net.qdisc.replace` only when the options differ (the same values are not sent again; `replace` is a whole value and idempotent).
4. For interfaces with `owned: true` in `net.qdisc.list` that are not wanted: `net.qdisc.delete`. What it has attached is not recorded separately: the host's leases are this record.
5. Write `status` (see below).

Triggers: a write of `settings` (`runtime_apply`); changes of `status` records of other plugins (`resource.changed`, of which the host delivers only those with read permission, that is WAN Core and LAN Core); `net.link` events for interfaces that the present plan mentions (uplink ports, interfaces given by name for a line, LAN bridges: when a bridge is rebuilt, the old lease is invalid and it has to be attached again), or a `resync` after lost events; the host's reconcile. Record events and net events are merged for 250 ms before one run. **When everything is as wanted, there is no timer**: enabling it adds no idle wake-ups. Only when a `net.qdisc.replace` of this reconcile was refused by the host (`conflict` or `unsupported` in the state, or `error` with an error of the kernel) is there a 30-second retry timer (`qos_retry`): somebody else's qdisc being deleted or `sch_cake` being loaded later sends no event, and saving the same settings does not make the host call `onResourceApply` again. It is set as needed at the end of a reconcile (not pushed back when already set), cleared when nothing was refused, and also cleared when disabled; `waiting` does not trigger it (that has triggers of its own: state records and link events), nor does an `error` of settings that cannot work (a LAN bridge that is also the uplink port of a line), which waits for other settings.

With `enabled: false`, or when the plugin is disabled or uninstalled, all its own qdiscs are deleted (for the latter two the host's clean-up of leases is the safety net).

Errors are not retried in a tight loop: a refused `replace` (somebody else's qdisc, a kernel without `sch_cake`) goes into the state and is retried every 30 seconds until it is attached or the settings change; a retry does not send again shapers that are in effect and does not rewrite an unchanged state. A failed `delete` goes into `warnings` (`remove_failed`).

### 3.4 State and statistics

The resource `status` with the single record `default`:

```json
{
  "enabled": true,
  "interfaces": [
    {"interface": "eth0", "role": "upload", "line": "wan", "lines": ["wan"], "state": "active", "bandwidth_kbps": 19000, "link": "pppoe", "message": ""},
    {"interface": "br-lan", "role": "download", "lan": "lan", "state": "active", "bandwidth_kbps": 95000, "link": "pppoe", "message": ""}
  ],
  "warnings": []
}
```

`state`: `active` (attached), `waiting` (the WAN is not up or the interface does not exist), `conflict` (the interface has a root qdisc that does not belong to this plugin, with the host's words in `message`), `unsupported` (the kernel has no cake), `error` (anything else). `lines` of an upload entry are all lines attached to this interface (more than one when shared, with `shared by lines …` in `message`), and `line` is the first of them. When a bridge is also the uplink port of a line, the download entry is `error`. `warnings` has global notices, each `{code, message}`, which the page translates by `code`: `xdp_engine` (the XDP forwarding engine), `lan_shares` (the LAN shares exceed the total download rate), `remove_failed` (a shaper that cannot be removed).

The action `stats` (`runtime_query`): calls `net.qdisc.list({stats: true})` once, keeps only the `owned` items and returns `{status, interfaces: [{interface, kind, handle, options, stats}], sampled_at_ms}`: `status` is the record above, `stats` the host's counters as they are, with latency, drops, ECN and backlog of every tin. While the page is open it asks every 2 seconds and computes rates from the difference of two counts; with the page closed there is no polling at all.

### 3.5 Support in the host: the fast path gives way at once

Fast path records whose next hop is behind a bridge send directly to the member port, without the bridge device (b0b82f3); when the bridge has a non-default qdisc, the daemon no longer mirrors this bridge, the records become invalid, and packets go through the bridge again. This is decided only in a full comparison (after a reconcile, on link changes, every 30 seconds), so for up to 30 seconds after cake is attached, the downloads of existing connections still go around it.

The change: the netlink monitor also subscribes to `RTNLGRP_TC`. On an `RTM_NEWQDISC` / `RTM_DELQDISC` for a root (parent `TC_H_ROOT`) on an interface that the last comparison knew as a bridge, it does a full comparison at once (`resync_held`). Veer's own clsact and the filters on it do not meet this condition and trigger nothing. A manual `tc qdisc add` therefore takes effect at once too, not only what the plugin attaches.

Implementation: `qdisc_subscribe_with_options` of `veer-sys` subscribes to this group and gives out only `RTM_NEWQDISC` / `RTM_DELQDISC` and messages about filters on a qdisc (used by section 5), parsed as `QdiscUpdate`; class messages and filters on clsact / ingress are dropped directly. The monitor first drops qdiscs that are not a root in its own loop (the parent of clsact is `TC_H_CLSACT`) and gives roots to `spawn_blocking`, which calls `note_bridge_qdisc` of the runtime without the monitor waiting for it; `BridgePortMirror::note_qdisc` only takes the mirror's own lock, decides with the link table of the last comparison whether this ifindex is a bridge (a mirrored one or one skipped for another reason), calls `resync_held` only then, and never waits for a reconcile. When the subscription breaks, it is renewed like the others, followed by a complete reconcile. How to check on Linux: with the daemon running, `tc qdisc replace dev br-lan root cake bandwidth 100mbit` makes the log show `next hops behind br-lan are sent through the bridge: qdisc cake` within 1 second (it took up to 30 seconds before), and after `tc qdisc del dev br-lan root` `sent straight to its member ports` appears at once.

The price is in the documentation: once a LAN bridge is shaped, downloads no longer take the shortcut "directly to the member port" (a precondition of shaping: packets have to pass the bridge's queue).

### 3.6 The page

`ui/index.html`, with the same styles and the same handling of read-only mode as the other bundled plugins:

- State at the top: a row per interface (direction, interface, rate, shared by device or by connection, state, reason).
- Form: the enable switch; a row per WAN with upload / download (Mbit/s, converted to kbit/s by the page) and the type of line; under "Advanced" overhead / mpu / link_layer / ACK filtering; with several LANs also the shares. A hint says to enter 90%–95% of the measured rate.
- Live: throughput, drops, ECN marks of every interface and the average / peak queueing delay of every tin (`stats` is polled while the page is visible).
- Warnings: the XDP engine, cake not available, conflicts.

### 3.7 Tests and acceptance (2b)

- Unit tests (`FakeHost` + `Harness`): computing the options (every `link` preset, `auto`, `auto` of the ACK filter, the shares, sums over several lines, lines on one interface); the reconcile (the same values are not sent again, what is not wanted is deleted, recomputing after a WAN goes down, conflict and unsupported in the state, everything deleted after disabling); checks of the configuration.
- Host: unit tests for the comparison triggered by `RTNLGRP_TC` events (only a root on a known bridge triggers it).
- Page: `test-ui.test.js` and Playwright cases (form, state, read-only).
- Test machine (`scripts/qos-box`, part `sqm`): client netns — router (a real daemon with LAN Core's bridge and egress NAT, and qos; the line is given by interface name) — "provider" netns (a rate limiter with a deep buffer for each direction, 100 / 20 Mbit) — server netns.
  - Without qos: with the upload and the download saturated in turn (iperf3, several streams), the ping latency from client to server grows by hundreds of milliseconds (which confirms that the topology has a problem to solve).
  - With qos (95 / 19 Mbit): under the same load the latency grows by < 15 ms, with a throughput of ≥ 95% of the setting. Throughput is counted the way the setting is (the IP length of every packet plus the line overhead), converted from the byte and packet counters of the interfaces on the "provider" side and not from cake's own counters; iperf3's payload rate is given as well.
  - Two devices downloading at the same time, one with 1 stream and one with 8: each gets about half (`dual-dsthost`).
  - Within 1 second after cake is attached, existing download connections go through the bridge (the fast path gives way, 3.5); after it is removed they go directly again.
  - Changing the rate: in place, without cutting connections.
  - Turning it off (`enabled: false`) and disabling the plugin: both interfaces go back to the default qdisc; idle wake-ups are the same as without the plugin; so is the throughput (no cost).
  - PPPoE (`QOS_WAN=pppoe`, the peer is accel-ppp): confirm that uploads are limited to the setting with the overhead of 3.2.
  - Part `class`: 40 UDP packets from 40 ports with DSCP 0, EF and CS1, over IPv4 from a device and over IPv6 from the router: they leave in the tins best effort, voice and bulk, and 40 flows wait in queues of their own.

Measured (2026-12-13, 2b, test machine, kernel 6.12.117, iproute2 6.1.0, iperf 3.12; line 20 / 100 Mbit/s, settings 19 000 / 95 000 kbit/s, 16 streams for 40 seconds):

- On the development machine: all 2250 tests pass, 0 failed, 18 ignored; 26 of them for the plugin. clippy `-D clippy::correctness` passes (`veer-plugin-qos`, `veer-sys`, `veer-app`). 65 plugin page tests and 186 WebUI tests pass; the 6 Playwright cases "QoS page" and "bundled plugin pages" pass.
- The Linux test binaries on the test machine: `netlink::qdisc` 8, `plugin_control_net_qdisc` 20, `kernel_tc_bridge_ports` 7, `procmgr_kernel_netlink` 39, `root_qdisc_*` 5 (the new one: a bridge is created with LAN Core's identity, cake attached to it with qos's identity, deleted and attached again, LAN Core deletes the bridge, and qos cleans up). `run.sh api` of 2a was run again with the new daemon, and its 74 checks pass.
- `run.sh sqm` (a real daemon with the kernel dataplane; LAN Core, egress NAT and qos, with PPPoE also WAN Core and PPPoE Client against accel-ppp): all 90 checks for IPoE and 92 for PPPoE pass, without a panic in the daemon log and without interfaces or netns left on the host.

| | IPoE | PPPoE |
|---|---|---|
| Without qos, RTT p50 with the upload saturated | 571 ms | 502 ms |
| Without qos, RTT p50 with the download saturated | 172 ms | 173 ms |
| With qos, RTT average / p50 / p95 / maximum with the upload saturated | 0.6 / 0.4 / 1.5 / 5.4 ms | 0.6 / 0.4 / 1.8 / 2.5 ms |
| With qos, RTT average / p50 / p95 / maximum with the download saturated | 0.1 / 0.1 / 0.3 / 0.4 ms | 0.1 / 0.1 / 0.3 / 0.5 ms |
| Upload throughput, counted like the setting (iperf3 payload) | 18 998 kbit/s, 99.99% (17 879) | 18 986 kbit/s, 99.93% (17 773) |
| Download throughput, counted like the setting (iperf3 payload) | 91 290 kbit/s, 96.1% (85 963) | 91 031 kbit/s, 95.8% (85 253) |
| Two devices downloading at the same time, 1 stream / 8 streams | 44 669 / 43 020 kbit/s | 44 431 / 42 692 kbit/s |
| Download changed to 50 000 kbit/s (connections kept) | 49 798 kbit/s | 49 232 kbit/s |
| overhead on the physical interface / the bridge | 38 / 38 | 38 / 46 (46 / 46 since 2026-12-24) |

The idle RTT is 0.1 ms, so the numbers in the table are the added latency.

- Downloads being about 4% below the setting is the purpose of `ingress` mode: packets that cake drops count towards the rate too (they have already used the line), and in this run 12 807 of 355 984 packets were dropped (3.6%). The fewer the streams, the fewer the drops and the closer to the setting. Uploads have no such part and stay right at the setting.
- PPPoE uploads (pppoe_client up to 1.13.12, qos up to 0.2.1): `tc -s` reports a network layer offset of 14 and network layer lengths of 16 … 1500 (the MTU 1492 plus the 8-byte PPPoE header), so 8 less is added for uploads (3.2). Without this the same setting measured 18 901 kbit/s (99.5%, which is 19 000 × 1538 / 1546).
- PPPoE uploads again on 2026-12-24 (pppoe_client 1.13.13, qos 0.2.2, with the part `class`; IPoE 109 and PPPoE 111 checks, all pass): the offset is 22 and the overhead 46 without a correction; 18 984 kbit/s (99.9%), RTT 0.5 / 0.5 / 1.2 / 2.6 ms with the upload saturated. Two devices uploading with 1 and with 8 streams get 8 945 / 8 843 kbit/s. DSCP 0, EF and CS1 leave in best effort, voice and bulk, for IPv4 and IPv6, and 40 flows wait in 39 queues. The old versions put EF and CS1 of IPv4 in best effort, all IPv6 in voice, and the 40 flows in one queue. The same test with the kernel module (1.3.2, veth and direct boundary) gives the same tins and queues; module 1.3.1 put everything in best effort.
- The fast path gives way (3.5): within the second after cake is attached, 99% (PPPoE 100%) of the packets of running downloads pass the bridge; after it is removed, new downloads go directly to the member port again (3% / 0% pass the bridge).
- Saving the same settings again: no qdisc event in the kernel (`tc monitor`). Changing only the download rate: one event, on the bridge, and nothing sent again for the physical interface.
- Conflict: with an `fq_codel` added by hand on the physical interface the state is `conflict` with the kind and the handle in the host's words, the bridge is shaped as usual, and the one added by hand was not touched; 29 seconds (PPPoE 30 seconds) after it was deleted, the state became `active` by itself.
- Refused settings: unknown fields and rates of 1…99 give 400 and the record is not stored; shares over 100% give 500 with the reason in the response, the record is stored, and shapers and state were not touched.
- The daemon stops and starts again: both cakes are there all the time, and afterwards the state is `active` with the same rates. LAN Core is disabled and enabled again: while the bridge is gone, the state has no download entry and the upload goes on; the new bridge (another ifindex) gets its shaper again and devices can connect. `enabled: false` and disabling the plugin: both interfaces go back to `noqueue`.
- Wake-ups of daemon plus worker in a 45-second idle window: 1.09 per second without the plugin enabled, 0.80 enabled without shaping, 0.76 while shaping (PPPoE: 4.04 / 5.47 / 3.96, the cost of the PPPoE session itself); the plugin's own thread was not woken once in any of the three windows, and the difference comes from LAN Core handling neighbour events.

## 4. The limit per device (2c)

Counting, limiting and blocking per device are not part of the `qos` plugin: they are in the core's TC dataplane (the device table, configured with `device_table`) and managed through the host's `/api/devices` interface; for design, interface and acceptance see [DEVICES.md](../../DEVICES.md). It and cake are independent of each other and can both be on: the limit per device first drops excess packets in TC, and cake then schedules the remaining traffic in the interface queue.

## 5. Equal upload shares per device (2d)

### 5.1 How it works

The upload cake is attached to the WAN interface, where the source address of all IPv4 packets is already the router's. cake itself has three ways to tell hosts apart, and the first two do not help: by the addresses in the packet (all the same), by conntrack (`nat`, and Veer's NAT is not in it), and by the result of a tc filter. The `fwmark` option of cake only chooses the priority tin and has nothing to do with hosts. The third way works: for the classid returned by a filter on the root cake, the major number 1…1024 is the number of the host, and a minor number of 0 means that the flow is hashed as usual (tc-cake(8), "OVERRIDING CLASSIFICATION WITH TC FILTERS"). So there are two steps:

- **The mark** (`mark_lan_sender_v4` in `internal/app/ebpf/forward-tc-bpf.c`): before the forwarding program rewrites the source address it writes `skb->mark = 0x76660000 + number`, where the number is the source address folded into 10 bits plus 1, so that all addresses within one /22 have different numbers. In larger LANs two devices can have the same number and then share one part. Marked are: the upload packets of egress NAT (symmetric and full cone, the full path and the flow cache); the reply packets of port forwards (the data that a server in the LAN sends out is its upload too, with full NAT as well as transparent forwarding); and later fragments of these packets. Downloads are not marked.
- **The classifier** (`crates/veer-app/src/lan_sender_mark_linux.rs`): a cls_bpf filter of 9 instructions on cake, `veer_lan_sender`, returns `number << 16` when the upper 16 bits of the mark are `0x7666` and 0 otherwise (no match, cake hashes by the addresses in the packet).

The upper 16 bits `0x7666` of the mark belong to the host, and plugins must not use them (`0x7665` is for IPv6 exit targets, see [PLUGIN.md](../../PLUGIN.md)). The mark is kept in `bpf_redirect` and by a veth within the same namespace, so it works equally for segmented PPPoE (`veerl0` → `veerp0` → physical interface); the kernel clears it when a packet crosses namespaces, so `veer_nat` can be used only in the host's namespace.

What can be told apart by the addresses in the packet needs no mark: for IPv6 without NAT (NPTv6 is one to one as well) `dual-srchost` of cake uses the source address directly.

### 5.2 The switch

When no cake reads marks, none are written, and this is the default. The switch is not stored separately but follows the state of the kernel: when any root cake in the host's namespace has this filter, marks are on. The daemon looks again after every reconcile, on `RTNLGRP_TC` messages about a root qdisc or a qdisc filter, and when an interface with a filter is deleted, and writes the result into the flags of `nat_config_v4` (the full path) and one bit of `tc_flow_cache_state_v4.enabled` (the flow cache); records of the flow cache stay valid. After a restart or a hot restart cake and the filter are still there, and the first reconcile finds them again. The log has a line whenever the switch changes (`packets to the uplinks carry a mark for their LAN sender`).

### 5.3 Interface

The cake option `veer_nat` of `net.qdisc.replace` (boolean, default false), reported in `options` by `net.qdisc.list`. Like the other options it is part of a whole value: when it is not given, the filter is removed. When the filter cannot be attached (the kernel has no `cls_bpf`, or there is already another filter at priority 1), the whole `replace` fails, cake goes back to its previous settings, and the error says `cake veer_nat`. The runtime feature is `control.net_qdisc.veer_nat.v1` (SDK contract 38).

### 5.4 Limits

- Traffic through a VPN core leaves from a process on the router and counts as one device together with the router's own traffic.
- IPv4 and IPv6 of the same device count as two (cake recognizes hosts by address).
- Packets forwarded by the XDP engine do not pass a qdisc, as in 3.1.

### 5.5 Tests and acceptance

- Unit tests: the range of numbers and no repetition within a /22; parsing the option, the round trip, the restriction to the namespace; the plugin's options and notices with the feature, without it, and with a kernel that cannot attach the filter.
- Root tests (`lan_sender_mark_linux/tests.rs`, `plugin_control_net_linux/tests.rs`): what the classifier returns for all kinds of marks; marks of real traffic checked packet by packet (symmetric / full cone × with and without the flow cache, fragments, replies with full NAT and transparent forwarding), and none at all when no cake asks for them; the switch follows cake being added and removed, is found again after a restart, and follows deleted interfaces; the filter is added and removed with the option, stays in an in-place change, and is restored when it cannot be attached.
- Test machine (`scripts/qos-box`, part `up`): two clients upload at the same time, one with 1 stream and one with 8, and each should get about half; without the filter the shares are per stream (the one with 1 stream gets only about a ninth). Once with IPoE and once with PPPoE.
- Cost (`QOS_AB_VARIANTS="marks flows" run.sh bpftime`): the same cake, once attached by the plugin (with marks and filter) and once by hand with tc (with neither), a UDP upload of 200 Mbit/s, and the TC program time per packet compared.
- Verifier: `forward-tc` built with clang 14 / 18 / 21 loads on the kernels 5.10.0-32, 5.15.0-25, 5.15.0-203 and 6.12; the largest program went from 598,874 to 648,364 instructions (the limit is 1 million).

Measured (2026-12-18, test machine, kernel 6.12, line 20 / 100 Mbit/s, uploads shaped to 19 Mbit/s):

| Uploading at the same time (kbit/s) | The client with 1 stream | The client with 8 streams |
| --- | --- | --- |
| IPoE, with the filter | 9,024 | 8,864 |
| IPoE, without the filter | 1,929 | 15,963 |
| PPPoE, with the filter | 8,918 | 8,873 |
| PPPoE, without the filter | 1,965 | 15,833 |

The TC program time per upload packet went from 577 ns to 668 ns (the median of 6 runs each; the additional 90 ns or so include one run of the filter itself). When uploads are not shaped, or are shaped with a cake without the filter, no marks are written and this cost does not exist. Latency under load, throughput and idle wake-ups are the same as the results in 3.7.

## 6. Queueing for the limit per device (2e)

A limit per device (2c) can hold a packet over the rate back until its time instead of dropping it (section 3.6 of [DEVICES.md](../../DEVICES.md), Linux 5.18 or later), but only where the port it leaves by has `fq`. Few distributions have `fq` as their default, so the plugin can set it: `pace_limits` in `settings` (off by default), "Queue packets over a device limit instead of dropping them" on the page. It is independent of `enabled`: a router can pace its limits without shaping its lines.

Which ports (`pacers` in `plan.rs`):

- Uploads: the `real_interface` of every **usable** line in WAN Core's state, whether it has an entry in `lines` or not, and the interfaces `lines` gives directly. For PPPoE that is the physical port under the session, where the daemon looks for it (`output_interface`).
- Downloads: every port of every LAN bridge. The bridge itself has no queue, or has the cake of section 3, and both may stay: the departure time survives them, the shaper on the bridge decides who goes next, and the port holds the packet until its time.
- A VLAN without a queue of its own counts by its parent.
- A port with an upload shaper keeps it. cake sends a packet without waiting for its departure time, so that direction goes on dropping; the state is `shaped`.

What it does there: nothing when the root is `fq` already, or `mq` with `fq` on every queue, also when that is the default of the machine (`net.core.default_qdisc`). Otherwise `net.qdisc.replace` with `fq` and these options:

| Option | Value | Why |
|---|---|---|
| `limit` | 10000 | The kernel's default |
| `flow_limit` | 1000 | One connection may have 50 ms waiting (the horizon of a limit). At the default of 100 packets a connection limited to more than about 24 Mbit/s would lose packets here |
| `orphan_mask` | 65535 | Forwarded packets have no socket, so fq tells them apart by some bits of their hash, 10 by default. A connection that falls together with a paced one waits behind it, although it belongs to a device without a limit; with 16 bits that is rare |

The rows of `status` have `role: "pace"`, the interface of the line or the bridge, `line` or `lan`, `ports` and `state`: the states of 3.4, and `shaped`. The rules of 3.3 hold: the same values are not sent again, a refused port is tried again every 30 seconds, ports no longer wanted are given back, and there is no timer when everything is as wanted. A port that joins a paced bridge is a reason to look again (`master_index` in the link event). A Veer without `control.net_qdisc.fq.v1` gives `unsupported`.

`stats` leaves these ports out: their traffic is not shaped, and the ports of a bridge would count it twice.
