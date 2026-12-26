# Evaluation of Horizontal Extensibility Between Plugins

English | [简体中文](PLUGIN-EXTENSIBILITY-EVAL.zh-CN.md)

Three extensions were proposed so that tunnel, DNS and steering plugins can replace and complement each other more freely (2026-12-20). This document records what the current mechanisms already cover, what each extension would cost, and when to come back to it.

| Proposal | Decision | Done now |
|---|---|---|
| 1. Authorization and discovery by service instead of plugin ID | Deferred until a second provider of one service exists | Nothing in the host; the neutral ways that exist are listed below |
| 2. Exit targets without an interface, bound to an eBPF encapsulation program | Not needed: the binding exists | `veer_rule_egress_id()` in the SDK header, a root test with two tunnels on one WAN, a section in [PLUGIN.md](PLUGIN.md#tunnels-without-a-device-of-their-own) |
| 3. A plugin mark in the flow table | Deferred: the packet metadata already reaches hooks after the core for every packet | The same root test, a paragraph in [PLUGIN.md](PLUGIN.md#packet-metadata-abi-v1) |

None of the three changes the host API; the SDK contract stays at 42.

## 1. Authorization and discovery by service

The need: `resource_access`, `action_access` and `event_access` name plugin IDs, and so do the lists of `ebpf.mapShare`. A plugin that replaces `vpn_core` would need `dns_core` to change its manifest.

### What is bound to an ID today

The bundled plugins have 13 manifests. Their grants to other plugins fall into two groups:

- **Grants along a dependency** (`wan_core`, `lan_core`, `pppoe_client`, `vtolocal`, `firewall`): the consumer also has the provider in `dependencies`, with a version range. Replacing the provider needs more than another grant: the dependency is by ID as well, and the consumer reads records such as `status`, whose fields are defined by that one plugin.
- **Loose grants** (the plugin works without the other one): `lan_core` reads the `status` of `dns_core`, and `dns_core` reads the exit targets of `vpn_core`, receives its event and opens its shared steering maps.

Every typed service in the repository (`wan.adapter`, `lan.adapter`, `dns.resolver`, `pppoe.client`, `local.handoff`, `router.orchestrator`) has exactly one provider.

### What a new plugin can do without changing any other manifest

- **Use a WAN**: it names `wan_core` in its own manifest. The provider does not list its consumers.
- **Be chosen as an exit, with a device**: a line of `multiwan` is a session of `wan_core` or any interface. A tunnel with a TUN or another device is therefore available to its rules by source, MAC address and interface, to balancing, health checks and failover.
- **Be chosen as an exit, through `egress_target_plans`**: records of every plugin take effect. `dataplane.egressTargets.list()` returns the targets of all plugins with `plugin_id`, `egress_id` and state and needs no grant for their owners, and any steering hook can select any `egress_id`.
- **Share a map**: `ebpf.mapShare` is a call at run time, not part of the manifest, and the owner can build its list from its own settings.

What stays is one place: steering by domain. `dns_core` writes the addresses it answers into the maps of `vpn_core`, so a second plugin that steers by domain would need a change in `dns_core`.

### Why not now

- **A service name is not an identity.** Any package can declare `"services": [{"id": "pppoe.client"}]`. If a grant followed the service, installing a package would be enough to receive the payload of `dial` (the PPPoE account and its password, from `router_wizard`), to send events others act on, or to be given a writable map of a dataplane program. Today a grant names exactly one plugin, and the administrator sees that ID, its signature and its permissions when a package with it is installed. So authorization by service needs a decision of the administrator about which plugin provides a service, stored by the host and shown in the permission summary; a second provider must never take over by itself, not even while the first one is disabled.
- **The contract would be drawn from one implementation.** A service contract covers the names, schemas and versions of actions and resources. The hard part of replacing a plugin is what its records mean (the states of a session, when an exit counts as usable). With one provider for every service, an interface made now would be the current plugin under another name, and would have to be broken for the second one.
- **It reaches far.** Manifest parsing, the three access checks, events, map sharing, dependencies (which would have to accept a service as well), the permission summary and staged updates, the linter, the SDK's `FakeHost`, the panel, and all of it in a new SDK contract.

### When to come back, and how

The trigger is a real second provider: a second tunnel, DNS or steering plugin in this repository or from a third party that should work with an existing consumer. Then:

1. `control.service_access: [{"service", "version", "resources", "actions", "events"}]`, next to the grants by ID, which stay as they are.
2. A provider chosen by the administrator for every service. The bundled provider is the default; changing it is a permission change that has to be confirmed.
3. Checks resolve the service to the chosen provider and then apply today's checks by ID, so there is one place that decides.
4. `dependencies` accepts `{"service", "version"}`.
5. Map sharing needs nothing new in the host: the owner reads the chosen consumer and puts its ID into the list.

For the one loose end, steering by domain, the smaller step comes first: let `dns_core` take the owner of the maps from a setting instead of a constant, when there is a second owner.

## 2. Exit targets without an interface

The need: a tunnel that is only eBPF encapsulates in `post_apply` and sends through a physical WAN. `egress_target_plans` requires `out_interface`, and nothing seemed to tie an `egress_id` to the encapsulating program, so several tunnel plugins on one WAN would have to agree on priorities.

### The binding exists

When a packet has chosen an exit target, the core puts the target's rule ID, `0xFFFF0000 | egress_id`, into `tc_plugin_ctx_v4.rule_id` before `post_lookup` and `post_apply` run. It is there for every packet of the flow, taken from the flow itself after the first one, and the reply stages have it as well. `egress_id` is unique on the machine. A tunnel plugin therefore looks at the ID and leaves packets of other targets alone; priorities do not matter between tunnels.

`out_interface` is then the physical WAN, which is also where the encapsulated packets leave, and `out_source_ip` is the tunnel's inner address, added to that interface as a further address. Several targets can name the same interface.

The root test `root_policy_egress_targets_tunnel_without_a_device` runs this: two IP-in-IP tunnels over one uplink, no TUN or veth on the router, the far end is the kernel's own `ipip`. Each connection gets the inner address of its tunnel, every packet of it passes the encapsulating hook, replies are decapsulated in `pre_reply` and find their flow, and neither tunnel sees a packet of the other. The flow cache setting is on.

### What a target without any interface would add

Only that the WAN does not have to be named. In exchange the core would have to replace everything it takes from the interface:

- the key of reply flows and of NAT ports, which begins with the interface index;
- the attachment of the reply program, and link, address and neighbour events, which decide whether a target is up (fail-closed depends on them);
- the SNAT address, the MTU and the answer "fragmentation needed", the next hop;
- IPv6 route mode, where the kernel forwards through a route table and needs a device;
- local traffic of the router, statistics by interface and `tcpdump`.

A virtual interface index for this would go through the flow and NAT maps, the hot restart layout and the core programs, which are close to the verifier's limit on kernel 5.15. The result would be slower than what exists: the hook after the core keeps the flow cache off either way.

### Recommendation

- A tunnel with its own protocol: an exit target on the physical WAN and the hooks described in [PLUGIN.md](PLUGIN.md#tunnels-without-a-device-of-their-own).
- When it also has to carry IPv6, traffic of the router itself, or large transfers with the flow cache on: a device. Kernel tunnel types need only one device in external (`collect_md`) mode for any number of tunnels.

**Come back** when a tunnel plugin exists that cannot name its WAN in advance, for example because it chooses the uplink per packet.

## 3. A plugin mark in the flow table

The need: plugin A classifies a flow by its first packet, and plugin B wants the result in `post_apply` for every later packet. `packet_metadata` is per packet, `flow_cache: "new_flows"` lets later packets bypass A, so both would have to keep their own table by connection.

### The gap is smaller than it looks

`flow_cache: "new_flows"` only has an effect where no hook needs every packet. A `post_apply` hook is one that does: it keeps the flow cache off for the interfaces it is bound to. So wherever B runs, A runs for every packet as well, whatever A declared, and the packet metadata A writes is there when B reads it. The root test above covers this too: the hook after the core found the label of another plugin on every packet, with the flow cache turned on.

What a mark in the flow would save is A's own lookup for packets it has seen before. A plugin whose classification is expensive can keep the result in an LRU map of its own, at the same price of one lookup.

### The price

- `flow_value_v4` has no free bytes: the last four became the index of the LAN device. A `u32` makes every entry 8 bytes larger because of alignment, in both entries of every flow. With the largest tables (1,048,576 entries) that is 8 MiB, paid by every installation whether a plugin uses the mark or not.
- The size of the value is part of the hot restart: the successor would have to convert the running table, and the XDP copy of the structure changes as well.
- The mark has to be in the plugin context, which is a fixed ABI: version 3 of the TC pipeline, and every plugin object built again.
- The core programs would write and read it on the path that is closest to the verifier's limit.
- It needs rules of its own: which plugin may write it, what happens with two writers, and what a change means for an established flow.

### Where a mark would pay

In the case the proposal does not name: packets sent **from the flow cache**. They pass no hook, but they do pass the queue of the WAN. A classifier that looks at the first packets and gives the connection a traffic class for the rest of its life cannot be built today without turning the cache off, which costs 10.9% of the upload throughput and doubles the time per packet (see [FLOW-CACHE-HOOKS.md](FLOW-CACHE-HOOKS.md)).

### A traffic class for one connection

The narrower design is one field of `tc_policy_v1`, a traffic class of a few bits, which the core keeps in the flow's `flags` (five of its 16 bits are free) and writes to `skb->priority` when it sends the packet. It needs no larger flow entries and no new context ABI, and the verifier leaves room for it (the largest program takes 0.72 of 1 million instructions). It was measured in December 2026 and not built, because the queues do not read the field that way:

- **cake ignores a small number**: it takes a tin from `skb->priority` only when the upper half of the value is its own handle. The kernel chooses that handle, and it is another one each time the queue is built again. With `besteffort`, which `qos` sets for downloads, cake does not look at it at all.
- **fq_codel as the default queue has no handle**: there a small number selects one of its flows directly, and all connections of a class would share a single one.
- **Nothing would use it**: `qos` has no program that classifies, and the plugins that do look at first packets (`multiwan`, `vpn_core`) choose an exit, not a class.

**Come back** when `qos` or another plugin is to classify by connection. Two designs work with the queues as they are: a filter on the cake itself, which runs before the tin is chosen, sees the packets from the flow cache as well and needs no change in the core; or a class in the bits that the device number leaves free in the `skb->mark` the core sets on WAN packets, together with the `fwmark` option of cake.

## Further reading

- [PLUGIN.md](PLUGIN.md): the plugin guide
- [PLUGIN-P2-EVAL.md](PLUGIN-P2-EVAL.md): the evaluation of earlier optional gaps
- [FLOW-CACHE-HOOKS.md](FLOW-CACHE-HOOKS.md): hooks and the flow cache, with measurements
- [EGRESS-IPV6.md](EGRESS-IPV6.md): IPv6 on exit targets
