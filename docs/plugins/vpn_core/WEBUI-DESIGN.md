# Study of the Configuration Flow on the VPN Page

English | [简体中文](WEBUI-DESIGN.zh-CN.md)

`vpn_core` now has exit cards, configuration forms by type, WG configurations with several peers, importing a pasted wg.conf, and separate management of cores. 0.7.2 supports pasting SS / VMess / VLESS / Trojan / Hysteria2 / AnyTLS links and content that is Base64 as a whole, imports a group of nodes, lets you choose one of them and generates the complete Mihomo / sing-box configuration. Direct networks, domains, DNS and native JSON are in a collapsible advanced section; editing reads only names, protocols, the chosen index and the advanced settings, and credentials are not shown again. The set of nodes is stored per exit in an encrypted Secret, pasting again replaces it as a whole, and it is not a shared node directory; switching still needs an explicit apply and rebuilds the connections.

WireGuard addresses are the entered or imported values; the internal WAN address of Mihomo / sing-box and external TUNs can be left empty, and the backend then assigns and fixes one automatically that avoids the machine's networks, non-default routes, other drafts and active leases. The override of the internal WAN address, the WG listening port and the host's routes to internal networks appear only in the advanced settings of the type they belong to. Advanced exit JSON and encrypted core JSON are still supported. **What follows is a later, complete design for subscriptions and a directory**; the parts about fetching remote subscriptions, a shared node directory, choosing the uplink automatically and switching at run time are not implemented yet.

0.8.0 added asynchronous HTTP / HTTPS link checks through an applied WAN; 0.8.1 reduced the interface to one "Health check" button on the card, which checks at a click and shows the result and the duration in place. By default checks are only manual; the target and optional periodic checks can be set through the API without applying the exit again. A failed check only updates the display and neither restarts the core nor switches the exit. The target follows the routing rules of the core, and the result does not replace connectivity checks of the LAN / NAT downstream or of other targets; for details see the [README](README.md#link-health-checks-080).

## Page and main flow

The VPN home page is mainly about "exits", with "Add exit" at the top, followed by "Sources and nodes" and "Cores". Installing a core is suggested only when it is needed for the first time; version, path and checksum are in the advanced settings of the core management.

```text
Add exit
  ├─ Proxy: import a subscription / paste sharing links / add nodes by hand / import a core configuration
  │         → preview the usable nodes → choose a node → choose the real uplink → save and apply
  └─ WireGuard: import wg.conf / fill in the form
            → preview addresses, peers and AllowedIPs → save and apply

Exit card → assign in LAN / egress NAT → a whole LAN or given downstream devices use this exit
```

An exit card shows the name, the type, the current node or WG peer, the real uplink, whether the local side is ready and whether the configuration has changes that are not applied. The operations are "Choose node", "Edit", "Apply" and "Disable". A WG with several peers shows the list of peers with the handshake time of each, so that one of the peers is not mistaken for a proxy node that can be switched at will.

Do not present a running process or a ready TUN as "the node is healthy". The WG handshake time, the state of the core and the result of active probes are labelled separately; an old handshake time of an idle WG does not by itself mean that the connection is down.

## Three kinds of data

| Object | Purpose | What the public resource stores |
| --- | --- | --- |
| Source | A subscription, a set of nodes added by hand or an imported file | Name, type, update time, revision, result of the update, Secret reference |
| Node | A proxy parsed from a source that can be chosen | Stable ID, name, protocol, compatible cores, source ID, credential reference |
| Exit | A stable WAN that LAN / NAT refer to | Name, driver, slot, ID of the chosen node, uplink, draft/applied revision |

Subscription URLs (with paths and query tokens), request headers, complete imported texts, node passwords, WG private keys/PSKs all go into Secrets and not into ordinary resources, states, errors or the browser's local storage. Names and server summaries may be sensitive too and are shown only on the authorized management page; lists do not return complete configurations.

A node ID is a keyed digest of the source and the normalized connection settings without the display name; the name of a node or its position in an array cannot serve as its identity. Different nodes with the same name can be told apart, and a renamed node keeps its association; changed credentials or protocol parameters count as a new version for the user to confirm.

One source can be used by several exits, and importing a subscription does not start a core per node. The first version keeps one managed core per applied exit, limited by the present 8 slots and the resource limits. Different uplinks or DNS settings should not be forced to share a core; sharing cores later first needs a definition of route isolation, of the scope of faults and of resource accounting.

## Importing and choosing

### Proxies

Support first the JSON configurations of the two present cores and node sharing formats that are supported explicitly one by one, and Mihomo YAML subscriptions after that. The import page should show a support matrix and must not claim to convert any subscription: the fields for nodes, DNS, rules, certificates and transports of Mihomo and sing-box do not correspond one to one.

- An import first previews the number of nodes, duplicates, incompatible fields and the core they belong to, and then saves a draft.
- The table of nodes can be filtered by name/protocol, is grouped by source and marks incompatible nodes clearly; first a node is chosen, and then an installed core is suggested by compatibility.
- The first version, "an exit with a fixed node", takes only supported node configurations and generates a definite final exit; it does not silently carry over DIRECT, fallback or load-balancing groups of the subscription.
- A complete core configuration is a separate advanced mode that keeps the meaning of its rules; the page must not present one node of a rule group as the real exit of all traffic.
- References to certificates, rule sets, external providers or relative paths have to be checked as dependencies, and unsupported ones listed clearly; importing only the main JSON must not be shown as a success.
- Subscriptions are not uploaded to third-party conversion services, and commands or any scripts in a subscription are not executed.

Updating a subscription first downloads, parses and checks it completely and then publishes a new draft revision atomically. On a failure the old directory and the applied configuration stay. When the chosen node disappears, the running snapshot is kept with the notice "The source no longer has this node"; there is no automatic switch to another node or to DIRECT. Updates, also periodic ones, do not restart exits by default.

The first version switches nodes with the existing apply and process management, and the button says clearly that the existing proxy connections of this exit will be interrupted. Later the selector API is verified per core: a restricted proxy of the host binds the managed process, the exit and the allowed operations; the controller port is not exposed to the network or the browser, and arbitrary API URLs are not accepted. The present `net.http.request` has no parameter for a Unix socket, so it cannot be assumed to support this directly.

### WireGuard

The form has the tunnel address, the state of the private key, the peer's public key, endpoint, AllowedIPs, PSK and keepalive, with the MTU/listening port in the advanced settings. Several peers are supported, and the meaning of choosing the route by AllowedIPs does not change.

Importing a `wg.conf` takes only declarative fields: Address/PrivateKey/ListenPort/MTU of the Interface and PublicKey/PresharedKey/Endpoint/AllowedIPs/PersistentKeepalive of the Peers. `PostUp/PreUp/PostDown/PreDown`, `SaveConfig`, `Table` and so on have to be listed as unsupported and prevent a direct apply; they are neither executed nor silently ignored. DNS is not part of the present VPN profile, and a notice should refer to the DNS settings of the LAN.

endpoint accepts only numeric IPs at present, and the UI cannot simply let names through. Supporting names needs resolution, updates by TTL, protection against routing recursion and recovery tests. The present WG driver also has no `upstream_interface` binding like the proxy cores: to show "a given uplink" uniformly, routing in the host has to be added first; the first version should say honestly "by the host's routes" and not merely store a field without effect.

Private keys and PSKs are stored encrypted directly after the import, and editing again only shows "set", with the possibility to replace them; they are not shown again. Connecting networks over WG keeps the limits of the present abilities: IPv4 egress NAT changes the source addresses of downstream devices, and connections started by the remote side to downstream devices need additional forwarding, so the form must not be described as a complete two-way mesh.

## Automatic values and assigning exits

The ordinary mode asks only for the name of the exit, the source/node and the real uplink. At present the page assigns the profile key and a free slot, the backend checks for conflicts of active slots and assigns the `/32` address of a proxy WAN on the first apply; the address is checked against existing drafts, active leases, the machine's interface networks and non-default routes, and then fixed in the lease of the apply. WG addresses are the entered or imported values and cannot be made up. Later, reserving the key/slot of a draft can move to the backend as well, for better concurrent editing on several pages.

The uplink selector lists only suitable interfaces such as physical ones, VLANs and PPPoE, with name, address and WAN name; this exit and other VPN boundaries are filtered out, and the backend still checks to prevent recursion. A saved uplink that is unknown or temporarily down stays as an unavailable entry and must not be replaced by another exit automatically.

After a successful apply, "Assign this exit" leads to the existing edit pages of LAN / egress NAT with the stable WAN ID preselected. The existing logic for choosing a WAN fills in the interface, the source address and prepared_l2; ordinary users need not copy these three fields. Without a permission to write resources of other plugins there is only the link and a summary, and the plugin's write permissions are not widened. On submission the backend checks again that the WAN is usable.

The first version does not build a second rule engine for devices on the VPN page but reuses the default exit of LANs and NATs for subsets of downstream devices. When an old JSON configuration is edited, what can be recognized is turned into the form, what cannot be converted without loss stays in the advanced mode, and a running configuration is not rewritten automatically.

## The boundary between host and plugin

The existing `resources`, `secret`, actions, persistent leases, process management and `wan.adapter` are enough for the directory, the forms and applying a fixed node; subscriptions and nodes need no additional data path per packet.

What still has to be implemented:

| Part | Suggested implementation |
| --- | --- |
| Fetching subscriptions | A controlled `net.http` permission with an endpoint policy for the plugin, with the real uplink, TLS verification, response/decompression size, timeout and range of redirects; downloads in a worker, so that they do not occupy the control callbacks of health repair |
| Parsing formats | The existing JSON and bounded URI/Base64 parsing can be reused; YAML has no parser in the SDK at present, so either a bounded safe parser is shipped with the package or a general bounded parsing API is made; no shell conversion |
| Directory and revisions | New resources for sources and node summaries plus Secrets; separate actions for importing, updating, choosing and applying, with revision checks and idempotent recovery |
| Generating configurations | Reuse the existing generator from shared nodes to the configurations of both cores and extend the protocol matrix; keep the constraints of a forced TUN, no automatic routes/redirects and no additional control ports |
| The exit wizard | Inside the plugin's UI; the directory of uplinks and WANs uses read-only information the host allows, and missing fields are added as a general ability for UI data |
| DNS | The simple mode prefers resolving real IPs; DNS/fake-IP has to be verified together with the core and the LAN, and it cannot be assumed that DNS sent by the host inherits the downstream WAN |
| Switching nodes dynamically | A later general ability for restricted local process APIs, with adaptation per core; until that is verified, an explicit apply is used |

Subscriptions are downloaded through a physical uplink that already works, to avoid the circle "the subscription can only be downloaded through the proxy that is not configured yet". If updates through a proxy are offered later, they should be verified separately and show the dependency and the fallback on a failure. Fetching subscriptions and installing executable plugins remotely are two different abilities; subscriptions should not require remote plugin installation and do not change the present exec policy.

## Phases and acceptance

1. First the exit forms, the WG import, importing a single node/an existing core JSON, and the source summary. Verify concurrent assignment of free slots, that keys are not shown again, compatibility with old configurations, and assigning to LAN/NAT.
2. Then subscriptions in definite formats, filtering and choosing, and updates with revisions. Verify malicious YAML/URIs, oversized responses, the policies for redirects/internal networks, nodes with the same name, disappearing nodes, failed updates, concurrent editing and recovery after a restart.
3. Last, switching at run time per core, active node probes and optional automatic choice. Verify the handling of old connections, UDP, DNS/fake-IP, the scope of access to the control API, and that there is no fallback to a direct connection after a link breaks.

Every phase has to keep the regressions with real traffic for the first use of an ordinary TC WAN, for creating/restarting/deleting VPNs and for several exits side by side; the UI says "applied" only after a WAN has been published, and on a timeout or a partial failure it keeps the draft and gives a state that can be retried.
