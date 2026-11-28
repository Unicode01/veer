# internal/app porting batches

Every non-test file of `internal/app` (288 files, ~127k lines at
`riir-go-baseline`) is assigned to exactly one group. A group is one agent's
assignment; it ports the listed Go files into `crates/veer-app` (one Rust
module per Go file or per tight file family, named after the Go file) and
their `_test.go` files. Sizes are non-test Go lines.

Cross-group rules:
- `ProcessManager` (Go `procmgr.go`, `crates/veer-app/src/procmgr.rs`) is
  defined in group 3a with every Go field; read its module docs for the
  locking rules. Methods on it may live in any module (Rust allows several
  `impl` blocks); Go `...Locked` methods go on `PmState`.
- A group calling a function of a later group writes the call against the
  Go name in snake_case, and, if it does not exist yet, adds a `todo!()`
  stub in its own module under `mod pending` with a `RIIR-NEEDS(<group>)`
  note.
- Groups run one at a time, so each group replaces the stubs and placeholder
  types that earlier groups left for it: grep `RIIR-NEEDS(<your group>)`
  across `crates/veer-app/src`, delete each stub or placeholder and use your
  real item instead (a placeholder trait or type in procmgr.rs's `pending`
  becomes a `use` of yours).
- JSON types come from `veer-model` (generated); a group may add impls but
  not change generated code.

Status: `todo` → `running` → `merged` (with commit).

## Batch 3a — base (1 group)

| Group | Go files | Lines | Status |
|---|---|---|---|
| 3a | config.go, config_web_auth.go, model.go (methods; types are generated), db.go, runtime_env.go, runtime_support.go, ip_family.go, port_validation.go, interface_visibility.go, host_summary.go, host_network.go, process_security_{linux,other}.go, listener_set.go, panel_relay.go, kernel_runtime_log.go, network_inventory_stability.go, effective_network_plan.go, plugin_json.go, plugin_paths.go, plugin_storage_limits.go, and the `ProcessManager` struct/constructor skeleton from procmgr.go | ~3.6k | merged: ba33538 (config, config_web_auth and helpers), 10791a9 (the rest and the ProcessManager skeleton); panel_relay.go moved to 3b-6, effective_network_plan.go to 3b-7 |

## Batch 3b — kernel runtime and network (8 groups)

| Group | Go files | Lines | Status |
|---|---|---|---|
| 3b-1 kernel core | kernel_runtime.go, kernel_runtime_other.go, kernel_runtime_linux.go | ~5.8k | merged: c59869c; later groups replace the stubs in kernel_runtime_linux::pending and add their `as_*` accessors to the KernelRuleRuntime trait; the non-Linux runtimes of kernel_runtime_other.go are in kernel_runtime.rs (`other`), for 3b-6/3b-7 to route their procmgr stubs to |
| 3b-2 kernel helpers | kernel_capacity{,_linux}.go, kernel_load_settings_linux.go, kernel_map_abi_linux.go, kernel_prepared_rule.go, kernel_rule_id.go, kernel_runtime_capability_linux.go, kernel_runtime_occupancy_linux.go, kernel_runtime_map_layout_copy_linux.go, kernel_dualstack_maps_linux.go, kernel_local_nets_linux.go, kernel_nat_port_window_linux.go, kernel_tc_{clock,egress_nat_new,flow_cache,fragment,icmp_error,ifindex_hints,tcx}_linux.go, kernel_tcp_idle_timeout_linux.go, kernel_hairpin_linux.go, kernel_egress_nat_redirect_linux.go, kernel_flow_purge_retry_linux.go, kernel_bridge_{neighbor_keepalive,path_hold}_linux.go, kernel_runtime_tc_bridge_linux.go, kernel_runtime_tc_flow_handoff_linux.go | ~4.5k | merged: 110aba3; stubs of later groups now also live in each module's `pending` submodule (grep RIIR-NEEDS(<group>) across src/) |
| 3b-3 kernel stats and views | kernel_runtime_stats_linux.go, kernel_runtime_view_{linux,other}.go, kernel_runtime_observability_linux.go | ~5.3k | merged: 085baa7; the engine views are as_engine_view/as_ordered_view accessors; 3b-4 adds the XDP runtime's view methods (shared pieces in kernel_runtime_view_linux.rs) |
| 3b-4 XDP engine | kernel_runtime_xdp_linux.go, kernel_runtime_xdp_bridge_linux.go, kernel_runtime_xdp_route_linux.go | ~3.6k | merged: b16bd43; XdpKernelRuleRuntime mirrors the TC runtime (XdpRuntimeState = Go mu); veer-sys cmdexec is public |
| 3b-5 hot restart and recovery | kernel_runtime_hotrestart_linux.go, kernel_runtime_handoff_linux.go, kernel_runtime_chain_linux.go, kernel_runtime_recovery{,_linux}.go, kernel_runtime_retry.go, kernel_runtime_degraded_linux.go, kernel_runtime_diag_linux.go, kernel_runtime_pressure{,_linux}.go, hot_restart_check_{linux,other}.go, hot_restart_cli.go | ~5.7k | merged: af98c3d; the ordered runtime is OrderedKernelRuleRuntime (as_* accessors incl. pressure, attachment health/heal, XDP plugin yielder); meta.json and the check report match Go fixtures; Go's flag package is veer-gocompat `flag::FlagSet` |
| 3b-6 kernel module and reconcile plumbing | kernel_module_{cli,disabled,install,linux,status}.go, procmgr_kernel_netlink{,_linux}.go, procmgr_kernel_retry_partial.go, controlplane_reconcile.go, dataplane.go, panel_relay.go (moved from 3a: needs dataplane.go) | ~5.7k | merged: ca47f89; cargo feature `veer_kfuncs` = Go build tag (build.rs embeds the probes and kernel/veer_kfuncs); the netlink monitor is a tokio task, its start reaches the 3c-10 `start_plugin_net_event_monitors` stub; most incremental retry tests wait for 3b-7/3d-1/3c; Go os/filepath/errno helpers are veer-gocompat `os`, `filepath`, `syscall` |
| 3b-7 egress NAT, IPv6, managed networks | egress_nat.go, ipv6_assignment{,_runtime,_runtime_linux}.go, managed_network_runtime{,_linux}.go, managed_network_support.go, procmgr_managed_network_reload.go, effective_network_plan.go (moved from 3a: needs this group and the plugin plans) | ~5.3k | merged: e7985b7; egress_nat.rs holds the predicates for every platform; the reload loop is a tokio task with Go's timing and log texts; 1200 Go fixture cases byte-identical; reload-loop tests wait for 3c-3, plugin plan loaders for 3c-10 (faithful while plugins are off) |
| 3b-8 user-space forwarding | worker.go, range_worker.go, userspace_*.go (13 files), shared_proxy*.go (6 files), shared_site_domain.go | ~5.3k | merged: 3673b3f; rule and range workers share worker::engine; IPC lines, handoff files, TLS/QUIC/Host parsers, site domains and listen scope match Go fixtures (3690 cases); TCP relays splice(2) on Linux; the HTTP site port runs on hyper (deviations in shared_proxy_http.rs); entry functions run_worker/run_range_worker/run_shared_proxy wait for the coordinator's CLI dispatch; whole-daemon user-space tests are phase 4 |

## Batch 3c — plugin host (13 groups)

| Group | Go files | Lines | Status |
|---|---|---|---|
| 3c-1 manifest and catalog | plugin_manifest.go, plugin_native_manifest.go, plugin_schema.go, plugin_action_schema.go, plugin_sdk_contract.go, plugin_compatibility.go, plugin_catalog_{cache,watch_linux,watch_other}.go, plugin_object.go, plugin_object_summary.go, plugin_preflight.go, plugin_assets.go, plugin_hook_{bindings,capacity,order}.go | ~5.1k | merged: ed170ff; JSON Schema on vendored boon (third_party/boon, exact decimal multipleOf), errors rendered in Go's words; 1227 Go fixture cases byte-identical (Go 1.26.11, the go.mod toolchain: Go 1.27 changes encoding/json error texts); catalog loader, enabled states and runtime capabilities stay 3c-3 stubs; veer-ebpf MapSpec lacks InnerMap (map-of-maps objects) |
| 3c-2 control runtime | plugin_control_runtime.go; moved here from 3c-3/3c-4 because the runtime is tested through them: plugin_host_{broker,protocol,capabilities}.go, plugin_control_script.go | ~6.6k | merged: 42706e0; one OS thread + 64-slot queue per VM, nested same-plugin handlers run on that thread through the remote event invoker; test-only boa JS engine (plugin_control_script/test_engine.rs, doc says how to port a Go JS test) proxies every host function to the dispatch native plugins use; 1501 Go dispatch fixture cases byte-identical on Windows and Linux; methods of later groups run their gates then panic RIIR-NEEDS (caught as Go's recover); the debug Linux lib test binary is ~390 MB: strip with rust-objcopy --strip-debug (~105 MB) before staging |
| 3c-3 runtime orchestration | plugin_runtime.go, plugin_runtime_update.go, plugin_hot_reload.go, plugin_mutation_gate.go, plugin_control.go, plugin_control_lifecycle.go, plugin_control_attachments.go, plugin_control_health.go, plugin_services.go, plugin_control_clock{,_linux,_other}.go | ~4.8k | merged: 381a08c; 354 Go catalog fixture cases (loader on generated trees and state DBs, fingerprints, updates/merge/selection, capabilities, services, runtime update) identical on Linux, Windows skips linux_only and OS-error cases; transactional control+worker upgrade; drift scan on a std thread; update pairing between directories is deterministic (Go: map order); Linux lib test run now ~76 s |
| 3c-4 native worker and host protocol | plugin_native_{engine,instance,protocol,worker,worker_embed,worker_linux,worker_other}.go, plugin_host_{environment_linux,environment_other,preflight,preflight_linux,preflight_other,runtime,sandbox_linux,sandbox_other,sandbox_windows}.go, plugin_control_client{,_api}.go, plugin_control_mountns_linux.go | ~3.5k | merged: 1636b3e; native plugins run through the 3c-2 VM seam; build.rs embeds internal/app/pluginworker/<arch>-linux-{gnu,musl} when present; workers spawn on one launcher thread (PR_SET_PDEATHSIG follows the forking thread: review found workers killed with a stopping VM thread); 161 Go native fixture cases byte-identical on Windows and Linux; host feature availability equals Go on the box (kfuncs build vs Go -tags veer_kfuncs); real-worker tests need VEER_PLUGIN_WORKER + VEER_TEST_NATIVE_ECHO (zigbuild x86_64-unknown-linux-gnu.2.17 -p veer-plugin-worker -p veer-plugin-example-echo) |
| 3c-5 events, operations, logs, metrics | plugin_control_events.go, plugin_control_operations.go, plugin_control_logs.go, plugin_control_log_persistence.go, plugin_control_metrics.go, plugin_control_ring.go, plugin_control_blob_api.go, plugin_control_ebpf_transaction.go | ~4.1k | merged: fd7dde2; event bus, durable delivery, rings and the log writer on OS threads holding the manager weakly; persisted logs are plugin_logs rows; 356 Go fixture cases byte-identical except 4 secret envelopes (random nonce; Rust decrypts them, also against a fresh Go file); blob store and key rotation stay 3c-11 (trait + keyring copy in pending) |
| 3c-6 network host methods | plugin_control_net{,_linux,_other,_offloads_linux,_locks,_scope,_batch}.go | ~4.9k | merged: fd1cd49; 371/379 Go fixture cases byte-identical (8 wait for 3c-7/3c-8 stubs); live 166-step admin sequence identical to Go in one netns (results + ip/bridge dumps); ethtool offload ioctl moved to veer-sys (netlink::ethtool_value), veer-app is #![forbid(unsafe_code)]; net locks keyed by veer_store::Db::pool_id; ownership/leases are 3c-8 stubs, journal and namespaces 3c-7 |
| 3c-7 net journal, namespaces, sockets | plugin_control_net_journal.go, plugin_control_netns{,_linux}.go, plugin_control_socket{,_api,_events,_linux,_other}.go, plugin_control_l2{,_linux,_other}.go, plugin_control_udp{,_linux,_other}.go | ~4.9k | merged: 4676b7f; 527 Go journal cases byte-identical (Windows: empty boot id); journal cross-recovery Go<->Rust in all four writer/recoverer pairings identical; 54-step socket/UDP/L2 live script identical to Go; TUNSETIFF is veer-sys netlink::tun_set_iff_fd (review); namespace work on threads that end in the namespace; root tests need a private tmpfs on /run/netns inside the wrapper; 3c-6 live test and 3b-3 prune test de-flaked; fixed-name topology helpers delete leftovers |
| 3c-8 resources and state | plugin_resource_{ownership,migration,transaction,limits,schema}.go, plugin_state_{backup,restore,map_migration,map_migration_linux}.go | ~5.7k | merged: 7de5742; 234 Go resource cases byte-identical on Linux (19 restore-journal cases hold Unix paths: generate on Linux); backup archives written by Go and by Rust restore identically under both; bounded-batch map state migration over real hash maps identical; tar + flate2 archives (entry layout, 0600, mtime 0 as Go); load_test_plugin_by_id runs the first schema migration; record encryption stays 3c-11, InnerMap stays veer-ebpf |
| 3c-9 plugin dataplane in the kernel | kernel_plugin_pipeline_linux.go, kernel_plugin_xdp_linux.go, kernel_plugin_xdp_tc_fallback_linux.go, kernel_plugin_netfilter_linux.go | ~6.0k | merged: 1d2552a; 28 Go plan cases byte-identical on Linux; live test (firewall, XDP dispatcher native and TC fallback, TC pipeline hot update/failed update/object upgrade/removal, netfilter host and named netns) Go vs Rust on one veth topology plus hot-restart handoff and SIGKILL orphan recovery in all four Go/Rust pairings: 215 comparisons identical; fingerprint of an empty plan hashed `[]` for Go's `null` (GoSlice::as_vec_mut materialises nil: sort through DerefMut); 3c-10 items are copies in kernel_plugin_pipeline_linux::pending; plugin state maps start empty after a hot restart until 3c-10's map handoff registry |
| 3c-10 plugin dataplane glue and plans | plugin_dataplane{,_linux,_other,_reconcile_linux}.go, plugin_ebpf_maps{,_linux}.go, plugin_map_handoff_{linux,other}.go, plugin_packet_metadata_linux.go, plugin_{dhcpv4,egress_nat,forward_rule,ipv6_assignment}_plan.go, procmgr_plugin_netevents_linux.go | ~5.0k | running (coordinator, alone) |
| 3c-11 processes, exec, secrets, blobs | plugin_process_{binaries,handoff_linux,keeper,keeper_linux}.go, plugin_control_process{,_linux,_other}.go, plugin_control_exec{,_linux,_other,_windows}.go, plugin_secrets.go, plugin_secret_fields.go, plugin_blob_store.go, plugin_blob_replace_{other,windows}.go | ~4.8k | todo |
| 3c-12 packages | plugin_package_{apply,archive,batch,container,lifecycle,probation,probation_group,probation_recovery,provenance,publisher,quota,stage,types}.go | ~5.0k | todo |
| 3c-13 trust, repositories, plugin CLI | plugin_package_trust.go, plugin_package_trust_rotation.go, plugin_repository*.go (11 files), plugin_package_cli.go, plugin_developer_cli.go | ~6.0k | todo |

## Batch 3d — assembly and external interfaces (3 groups + coordinator)

| Group | Go files | Lines | Status |
|---|---|---|---|
| 3d-1 process manager | procmgr.go (methods) | ~5.5k | todo |
| 3d-2 API core | api.go, api_request.go, api_enabled.go, api_pprof.go, api_validation.go, api_listener.go | ~5.6k | todo |
| 3d-3 API areas and auth | api_ipv6.go, api_managed_network{s,_reservations}.go, api_tls.go, api_plugin_*.go (8 files), web_auth.go, web_auth_api.go, system_accounts.go | ~5.4k | todo |
| coordinator | run.go, cli_main.go, tls_cli.go, main.go wiring, startup/shutdown order | ~0.6k | todo |

Order: 3a first (alone); then 3b and the independent 3c groups (3c-1, 3c-4, 3c-11, 3c-12, 3c-13) can run together, at most 6 agents at once; 3c-9/3c-10 after 3b-1/3b-2; 3d last.
