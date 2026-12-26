# Evaluation of the Plugins' P2 Gaps: DNS Following the Exit, HMAC, gRPC

English | [简体中文](PLUGIN-P2-EVAL.zh-CN.md)

While the 13 plugins were developed, three optional gaps were written down on the plugin side. The conclusion for all three is that the host does not change: each has a smaller and more suitable solution. This document gives the reasons and the recommended way.

## 1. tc_steer: DNS following the exit

The need: when a LAN client is steered to a proxy exit, its DNS should go through the proxy core too, so that it does not leak or get poisoned.

A client's DNS goes to one of two places, which have to be looked at separately:

- **Straight to a public resolver** (`8.8.8.8:53`, for example). This is ordinary forwarded traffic and matches egress NAT. `veer_policy_select_egress()` works for it as usual, and the exit chosen by the steering hook applies to this client's UDP/TCP 53 as well. When the exit is the TUN of a proxy core, the core's own DNS hijacking (`dns-hijack` in Mihomo, `hijack-dns` in sing-box) takes these queries over. This path already follows the exit and lacks nothing.
- **To the router itself** (port 53 of the gateway address). This is local traffic that is not forwarded, and the core ignores `egress_id` by design. The query is answered by the resolver on the router (dns_core).

So the gap is only in the second case: the resolver on the router does not know which exit the client was given.

**Recommended (on the plugin side, without changing the host)**:

- Rules of dns_core learn to match by client (source address, network or MAC). A match uses an upstream group whose server is the DNS inbound of the proxy core (such as `127.0.0.1:1053`). dns_core already supports choosing an upstream group by domain and binding an upstream to an interface; only matching by client is missing.
- vpn_core writes "which clients use which exit" as a resource. dns_core reads it through `resource_access` and subscribes to `resource.changed` to follow changes. The two do not have to call each other.

**Implemented** in dns_core 0.7.0 and vpn_core 0.24.0 this way, with one difference: the servers are the DNS servers of the client's exit, asked over the exit's interface, instead of a DNS inbound on `127.0.0.1`. That works for every kind of exit (WireGuard as well), a proxy core that takes over DNS on its TUN still answers itself, and the core needs no further port. See chapter 16 of the [design of dns_core](plugins/dns_core/DESIGN.md).

**What the host will not do**: rewriting the destination port per client for packets to the host in the TC core. That needs a new DNAT decision for local traffic and the reverse rewriting of replies, in effect another stateful NAT inside the core. The core programs are already close to the verifier's limit on kernel 5.15, and it is not worth taking this risk for a problem that can be solved in the resolver.

## 2. crypto.hmacSha1 / crypto.hmacSha256

Conclusion: no host method is added.

- All plugins are native Rust, so computing an HMAC in the plugin is just a local function call. A host method would add a round trip between processes and pass the key across the worker boundary.
- The existing `crypto.md5` and `crypto.randomBytes` are left from the early days of JavaScript plugins and do not stand for a new direction.
- ddns already has a pure Rust implementation of its own, so no plugin is blocked.
- If several plugins need it later, the right place is the SDK (a `crypto` module behind an optional feature of the `veer-plugin` crate, with `hmac` + `sha2`, which are both in the repository's Cargo.lock already), not the control API, and the SDK contract does not have to be raised.

## 3. net.grpc (Xray's API)

Conclusion: not done, the effort is out of proportion to the gain.

For a gRPC client the host would have to implement HTTP/2 (frames, flow control, HPACK), gRPC framing and protobuf encoding and decoding. It would also need a way to describe calls that does not depend on a particular service (service name, method, message format), and to keep up with the proto changes of Xray's versions. All in all this is far larger than any other control API.

Xray itself offers ways that need no gRPC in the host:

- **Management and statistics**: the Xray binary has the `xray api` subcommands (query statistics, add and remove inbounds and users, and so on), which are a gRPC client inside. A plugin calls `xray api ... --server=127.0.0.1:<API port>` through `process.exec` (the `exec` permission) and parses the output. Such operations are rare, so starting a short process each time is acceptable.
- **Frequent statistics**: the `metrics` setting of Xray opens an HTTP listener that prints the counters as JSON. A plugin polls it with `net.http.request` and needs no gRPC.

If a need for a long-lived gRPC stream comes up later (subscribing to live logs, for example), it will be evaluated separately. More likely than a general gRPC in the host is then that the plugin's own service thread connects to the local port directly.
