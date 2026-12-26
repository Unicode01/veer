# Hooks That Only See New Connections, and the Flow Cache (`flow_cache: "new_flows"`)

English | [简体中文](FLOW-CACHE-HOOKS.zh-CN.md)

The design and acceptance record of a host capability. The rules plugin authors need are in "Hooks that only see new connections (`flow_cache`)" in [PLUGIN.md](PLUGIN.md).

## 1. The problem

The TC dataplane has a fast path per connection (the flow cache, top-level setting `kernel_tc_flow_cache`, on by default). The core records in the connection entry how one direction of an established connection is sent, and when the entry program (`try_front_flow_fast_v4/v6`, `try_reply_flow_fast_v4/v6`) finds a record it sends the packet straight away without the full path. For plugin hooks to see every packet, interfaces with plugin hooks did not use the cache: the core wrote no records for packets that came in through such an interface, and the entry program went into the plugin chain without looking for a record. A single hook on a LAN port put every upload packet of that LAN on the full path.

A hook that only decides about new connections (choosing an exit per new connection with `veer_policy_select_egress`, for example) does not need the packets after that. By the old rule, attaching it to a LAN port took the flow cache away from the whole LAN.

## 2. The declaration

A hook that declares `"flow_cache": "new_flows"` in its `pipeline_attach` entry (or `hooks` entry) no longer turns the cache off. Such a hook sees the packets the cache did not take:

- the first packets of every connection, until the core has written a record for it;
- every TCP SYN, FIN and RST;
- about one packet per second of every established connection (a record is valid only within one connection time window; after it expires one packet takes the full path and writes it again);
- packets the cache never takes: ICMP, fragments, frames with a VLAN tag, IPv6 with extension headers, and connections the core does not forward.

It does not see the others, and therefore:

- it cannot count: `policy` must not have `accounting`, and the plugin's own statistics cannot stand for totals;
- choosing an exit works for new connections as usual; `VEER_POLICY_F_REBIND` on an established connection takes effect when the next packet of that connection reaches the hook, within about 1 second; `dataplane.flows.evict` still takes effect at once;
- actions on established connections (dropping, redirecting) likewise wait for the next packet that reaches the hook.

## 3. The eBPF side

`struct tc_plugin_config_v4` gets a field `pre_forward_new_flows_mask` at the end (124 -> 128 bytes), numbered by position like `pre_forward_policy_mask`: bit i is the i-th hook of the `pre_forward` stage. It is used in two places:

- Writing records: when `tc_flow_cache_plugin_hooked()` looks at the global and per-interface masks, it removes these positions from the `pre_forward` mask; the masks of the other stages do not change. So an interface writes records only when every hook an incoming packet passes is a `new_flows` hook: global hooks count too, and so do both the forward and the reply chain.
- Reading records: `dispatch_forward_pipeline_v4/v6` looks for a record before entering the plugin chain, on the condition that all `pre_forward` hooks of this dispatch are `new_flows` hooks and that there are no hooks after the core (`post_lookup` and `post_apply` need every packet). When a currently valid record is found, the packet is sent directly and the hooks do not run; otherwise it enters the chain. "No hooks" and "only `new_flows` hooks" share the same lookup code, and the fast path is inlined only once in the entry program.

The reply direction needs no change: `new_flows` can only be declared for `pre_forward`, which is not in the mask of the reply entry; whether a reply record is written depends on the interface through which reply packets come in.

The order at the entry (added after the measurements of section 7): as soon as any plugin hook is attached to TC, the entry program of every interface is the pipeline program. It used to prepare the dispatch first (two reads of the chain configuration, clearing the per-CPU dispatch area, and one more lookup of the interface mask for scopes by interface, `capture_tc_plugin_dispatch_v4/v6`) and look for a record after that. This step takes about 40 to 70 ns per packet, and packets sent from the cache paid for it too. Now the 4 pipeline entries (forward / reply, IPv4 / IPv6) first look only at the chain configuration itself:

- forward: attached to ingress, the core on, no `post_lookup` or `post_apply` hooks, and `new_flows` declared for every position of `pre_forward` (`TC_PLUGIN_FORWARD_RECORDS_FIRST`);
- reply: attached to ingress, the core on, and not a single hook in the reply direction (`TC_PLUGIN_REPLY_RECORDS_FIRST`).

When this holds, the result of preparing the dispatch would allow looking for a record on every interface (the masks it computes are subsets of these masks computed by number), so the record is looked up first; when it is found the packet is sent, and otherwise the dispatch is prepared and the original path is taken. When it does not hold, nothing changes. There is only one premise for the validity of the cache: a currently valid record means that the interface could be written when the record was made, and when the chain configuration changes the host invalidates all records twice (25 ms apart), so looking up the record first does not let a newly attached hook that needs every packet miss any.

Verifier budget: the forward / reply pipeline entry programs verify at most about 29,000 / 26,000 more instructions each (5.15, clang 14), and the worst value of the whole object stays at 546,810 (clang 14, `forward_ingress_v4_plugin_post_lookup_continue`).

The configuration map of the plugin chain is not inherited across hot restarts, so the larger structure does not affect them.

## 4. The userspace side

- The mirror structure `KernelTCPluginConfigV4` gets the field of the same name; the chain configuration computes the mask by the order of hooks in the `pre_forward` stage, with the algorithm of `pre_forward_egress_mask`.
- The hook plan has `flow_cache`, and it is part of the fingerprint of the chain: changing only this declaration is a change of the chain too, so the host rewrites the chain configuration and invalidates all cache records (twice, with a grace period of 25 ms between), and a change from needing every packet to `new_flows`, or the other way round, takes effect at once.
- Manifest: an optional string `flow_cache`, trimmed and lower-cased; an empty value appears in no serialized result, so existing manifests, fixtures and API output do not change. The plugin state and the attachments of the runtime view have the field of the same name. SDK contract version 25.

## 5. Validation

- The value can only be empty or `new_flows`;
- only for `engine: "tc"`;
- not together with `accounting` in `policy` (a hook that does not see every packet cannot keep accounts);
- not together with `packet_metadata` (packets sent from the cache did not pass this hook, so later hooks could not read the metadata it writes);
- the resolved stage must be `pre_forward`, attached to the ingress (forward direction, before Veer Core, `attach` not `egress`). A wrong stage puts the plugin into the error state, as a wrong stage for `policy` does.

The first four are checked when the manifest is normalized and the last when the TC plugin chain is arranged (`validate_kernel_plugin_pipeline_hook_flow_cache`), because the stage is resolved by priority.

## 6. The `steer` hook of vpn_core

When this was written, the `steer` hook of vpn_core did not qualify: it declared `policy: ["egress", "accounting"]` and kept accounts per rule, so it needed to see every packet, and its `steer-reply` hook kept accounts in the reply direction. Since then the accounting has moved out of the hooks: `steer` declares `policy: ["egress"]` with `flow_cache: "new_flows"`, there is no `steer-reply` hook any more, and the LAN ports steered by vpn_core keep the cache, like those of multiwan.

## 7. Acceptance

Test machine: Debian 12, kernel 6.12.117, 4 cores. Script `scripts/flow-cache-box` (`run.sh cache`), 9 rounds, with a daemon of its own for each of four variants, measured in turn (starting one further in each round):

- none: no hook;
- elsewhere: the same hook attached to an interface without traffic (idle0), which measures the cost of having a plugin hook on TC at all;
- newflows: the hook attached to the LAN ports lan0 and lan1, with `flow_cache: "new_flows"` declared;
- plain: the same hook attached to the LAN ports, without the declaration.

The hook is the packet_observer example plugin (it counts every packet in a per-CPU map and lets it pass). The load is a client that first uploads and then downloads over 4 TCP connections, with TSO/GSO/GRO off at both ends so that the router handles one packet per program run: first at full speed (sat, for the throughput), then at a fixed rate of 4 × 50 Mbit/s (paced, for the average time per program run, summed over the TC programs from the kernel's program statistics).

### 7.1 Results (the committed code, with the entry order of section 3)

| Variant | Full speed, upload kbit/s | Full speed, download kbit/s | Per run, upload | Per run, download | Packets sent from the cache at full speed, up/down |
|---|---|---|---|---|---|
| none | 4,123,424 | 4,206,533 | 352.99 ns | 344.96 ns | 100.0% / 100.0% |
| elsewhere | 4,041,955 (−1.98%) | 4,001,060 (−4.88%) | 420.11 ns (+19.0%) | 382.94 ns (+11.0%) | 100.0% / 100.0% |
| newflows | 4,030,497 (**−2.25%**) | 4,172,970 (**−0.80%**) | 377.53 ns (+7.0%) | 369.05 ns (+7.0%) | 100.0% / 100.0% |
| plain | 3,674,097 (−10.90%) | 4,129,230 (−1.84%) | 694.55 ns (+96.8%) | 432.60 ns (+25.4%) | 2.4% / 95.6% |

The change against none is in parentheses, and the values are medians over 9 rounds. Download data packets come in through wan0, which has no hook; only the ACKs of the reply direction pass the LAN ports, so plain loses only a little for downloads.

Criteria:

- The throughput of an interface with a `new_flows` hook differs by ≤ 3% from one without hooks: −2.25% up, −0.80% down, **met**.
- `diag_flow_cache_hit` grows as usual: newflows is the same as none, with 100% of the packets sent from a record at full speed and 99.9% at the fixed rate.
- The hook still runs: the hook of newflows sees at least 74 to 81 packets in 8 seconds (packets of new connections, and the refreshing packet of about one per second for each connection); the hook of plain sees every packet that comes in through the LAN ports.
- All 11 checks pass, there is no panic in the daemon's log, and afterwards only lo and ens18 are left on the host.

newflows takes about 24 ns more per packet than none: the entry program first reads the chain configuration twice and evaluates the condition once. elsewhere still takes 40 to 67 ns more, because the hook on idle0 does not declare `new_flows`, so the chain configuration does not meet the condition for looking at records first, and every packet on every interface prepares the dispatch first, as before the change.

### 7.2 Before the change of the entry order (the first version)

- First run (5 rounds, without the elsewhere variant): newflows had +0.54% upload and −6.63% download at full speed (criterion not met). The download samples of every variant fell into two clusters (about 3.80–3.96 and 4.12–4.21 Gbit/s), and 4 of the 5 of newflows happened to be in the slow one.
- Second run (9 rounds, with the elsewhere variant): newflows had **−3.96% upload (criterion not met)** and −2.24% download at full speed. Per run, newflows took 79 ns more than none for upload (344.98 → 424.18 ns at the fixed rate) and 59 ns more for download (345.46 → 404.05 ns), almost the same as elsewhere (414.56 and 401.43 ns); newflows against elsewhere had +1.39% throughput and +1.0% per run. So the difference did not come from `new_flows` itself but from preparing the dispatch first for every packet. The entry order of section 3 was added for this reason.

### 7.3 Other checks

- Verifier matrix (clang 14/18/21 × kernels 6.12.117, 5.10.0-32, 5.15.0-25, 5.15.0-203 × traffic statistics on/off × device table on/off): all 48 pass, with 34 programs each. The worst value of the whole object stays at 546,810 (clang 14, `forward_ingress_v4_plugin_post_lookup_continue`, the limit is 1,000,000). With the changed entry order the IPv4 forward / reply pipeline entry programs verify at most 28,716 / 25,570 more instructions (5.15, clang 14) and the IPv6 entries 9,097 / 13,332 more; the other 24 programs do not change.
- Root tests (test machine, 6.12, with the object after the change of the entry order): 4 new tests and 9 related groups all pass (flow_cache 13, kernel_policy_linux 3, kernel_plugin_pipeline_linux 19, plugin_dataplane 8, hot_restart 22, root_egress_nat 14, root_device_table 3, kernel_ipv6_maps 3, kernel_map_growth 3).
  - An interface with new_flows: in one second 42 forward and 41 reply packets, 76 of them sent from a record, and the hook saw 2;
  - after the hook was changed from `new_flows` to needing every packet: 39 forward packets in one second, the hook saw 41, and the cache gave way at once;
  - choosing an exit (egress of `dataplane.policy.v1`, written like vpn_core's steering but without accounting): 101 packets of 50 rounds of echo were sent from a record; `VEER_POLICY_F_REBIND` on an established connection took effect after 1.32 s, 0.3 s of which are the echo timeout of the test itself, so about 1 second, as in section 2.
- 1992 unit tests of veer_app pass (test machine, Linux); on Windows `riir_test --workspace` has 2284 passing and 0 failing.
- `root_load_bundled_plugin_objects_smoke` of the smoke group fails: the XDP objects of the bundled plugins are not on the test machine (only include, lan_core and packet_observer were put there), which has nothing to do with this change.
- Not run: the full plugin gates; the end-to-end tests of vpn_core with real cores (its `steer` hook declared `accounting` then and could not use `new_flows`, so its behaviour did not change; section 6 says what has changed since).
