# Plugin host contracts (RIIR inventory)

Scope: every contract the Go daemon (the plugin *host*) exposes to plugins, the
plugin worker, the process keeper, plugin packages, and the predecessor or
successor daemon across a hot restart. The Rust daemon must reproduce all of
them byte-for-byte or behaviour-for-behaviour; plugins, the SDK
(`sdk/native/rust/veer-plugin`), the worker (`sdk/native/worker`) and the
keeper (`sdk/native/worker/src/keeper.rs`) stay unchanged.

Sources: the Go code in `internal/app` (verified), with `docs/PLUGIN.md` and
`docs/PLUGIN_NATIVE_DESIGN.md` used as maps only. Where those docs disagree
with the code, the code is stated and the discrepancy listed in section 12.
Citations are `file:line` relative to `internal/app/` unless a path is given.
"UNSURE" marks anything not verified end to end.

## 0. Summary

| Item | Value | Source |
|---|---|---|
| Host API methods (control methods) | 176 (13 served in the worker, 163 on the host) | `plugin_host_capabilities.go:72-158`, `sdk/plugin/api-contract.json` |
| Host <-> worker frame types | 12 | `plugin_native_protocol.go:18-29` |
| Native message kinds | 11 | `plugin_native_protocol.go:47-59`, `sdk/native/include/veer_plugin.h:70-93` |
| ABI status codes | 7 | `plugin_native_protocol.go:36-44` |
| Keeper ops / events | 4 ops (`start`,`stop`,`detach`,`attach`) / 6 events | `plugin_process_keeper.go:27-49` |
| Manifest fields | 11 top-level, 63 including static nested objects; 13 `control.register` sections whose entry schemas add ~130 fields | `plugin_runtime.go:347-577`, `plugin_native_manifest.go:52-66` |
| Control permissions | 28 | `plugin_manifest.go:1536-1543` |
| `net_access` operations | 18 | `plugin_manifest.go:1561-1568` |
| Runtime features | 63 | `plugin_compatibility.go:15-79` |

Version identifiers that are separate contracts (never conflate them):

| Name | Value | Source |
|---|---|---|
| manifest `api_version` | `"v1"` | `plugin_runtime.go:44` |
| plugin runtime version | `1.0.0` | `plugin_runtime.go:45` |
| control API ABI | `1` | `plugin_runtime.go:46` |
| TC pipeline ABI | `2` | `plugin_runtime.go:47` |
| native C ABI (`veer_plugin.h`) | major 1, minor 0 | `sdk/native/include/veer_plugin.h:37-38`, `plugin_native_manifest.go:19` |
| host protocol ABI (contract `control.host_protocol_abi`) | `1` | `plugin_host_protocol.go:16` |
| SDK contract version | `20` (PLUGIN_NATIVE_DESIGN.md still says 19) | `plugin_sdk_contract.go:14` |
| packet metadata ABI | `1` | `plugin_runtime.go:802` |
| keeper protocol | `1` | `plugin_process_keeper.go:19`, `keeper_proto.rs:8` |
| process handoff file format | `1` | `plugin_process_handoff_linux.go:25` |
| plugin map handoff format | `1` | `plugin_map_handoff_linux.go:37` |
| package format / signature file / repository format | `1` / `2` / `1` | `plugin_package_types.go:6`, `plugin_package_container.go:21`, `plugin_repository_types.go:6` |
| upgrade context `protocol_version` | `1` | `plugin_control_runtime.go:2077` |
| secret keyring / envelope | `1` / `1` | `plugin_secrets.go:25-26` |
| net transaction journal | `2` | `plugin_control_net_journal.go:18` |

## 1. Architecture as implemented

```text
veer (Go host) ── socketpair fd3 (control) ─┬─ veer-plugin-worker "shared"       (argv0 veer-plugin-worker, comm veer-plugins)
               ── socketpair per instance ──┘   instances: wan_core, lan_core, ...
               ── ... ── veer-plugin-worker "dedicated:<id>" / "group:<name>"
               ── socketpair fd3 per process ── veer-process-keeper (same binary, comm veer-keeper) ── managed program
```

* Registration is done by the host from `control.register` in the manifest,
  before any library is loaded (`plugin_native_engine.go:14-41`). The library
  is loaded lazily on the first handler that needs it
  (`plugin_native_engine.go:137-165`).
* All host API calls of a native plugin go through the same method table,
  permission checks and validation as the test-only JS plugins:
  `callPluginHostMethod` looks the dotted name up in a `hostvalue` object tree
  built by `install()` (`plugin_host_broker.go:12-73`,
  `plugin_control_runtime.go:2106-2784`).
* One `pluginControlVM` (a goroutine with a 64-slot queue) per plugin serialises
  that plugin's handlers; `worker.dispatch` gets extra VMs, each with its own
  native instance (`plugin_control_runtime.go:1161-1250`, `:1256-1277`).
* Plugin workers are **not** handed over across a hot restart: they die with
  the daemon (`Pdeathsig: SIGKILL`, `plugin_native_worker_linux.go:41`;
  worker sets `PR_SET_PDEATHSIG` itself, `worker.rs:191`) and the successor
  starts fresh ones. What *is* handed over: managed processes (keepers),
  preserved eBPF state maps, the XDP dispatcher and its `tc_fallback`/`tc_egress`
  links (section 10).

## 2. Manifest (`plugin.json`)

### 2.1 Decoding rules

* Max size 1 MiB (`plugin_runtime.go:20`), read through a rooted, no-escape
  reader (`plugin_runtime.go:990`).
* Duplicate JSON keys are rejected (`rejectPluginDuplicateJSONKeys`,
  `plugin_manifest.go:46`). Unknown top-level fields are rejected; the
  runtime-owned names `actions, builtin, capabilities, hooks, metadata,
  objects, resources, services, ui, virtual_interfaces` fail with
  `manifest field %q is runtime-owned; declare it under control.register
  instead` (`plugin_manifest.go:17-60`). Nested objects are decoded with
  `DisallowUnknownFields` (`plugin_manifest.go:62-66`).
* Normalisation is part of the contract (catalog JSON, digests, error texts):
  IDs/tokens are trimmed and lower-cased, lists de-duplicated and **sorted**
  (`normalizePluginTokens`, `plugin_manifest.go:1398-1420`).
* Patterns: plugin ID `^[a-z0-9][a-z0-9_-]{0,63}$`, token
  `^[a-z0-9][a-z0-9_.-]{0,63}$`, sha256 `^[a-f0-9]{64}$`, BPF map name
  `^[A-Za-z_][A-Za-z0-9_]{0,63}$` (`plugin_runtime.go:116-120`). IDs `veer_core`
  and `veer` are reserved (`plugin_runtime.go:81-82,111-113`).

### 2.2 Top-level fields (`plugin_runtime.go:347-359`, `plugin_manifest.go:71-138`)

| Field | Rule |
|---|---|
| `api_version` | default/only `"v1"` |
| `id` | ID pattern, not reserved |
| `name` | required, trimmed |
| `version` | strict SemVer (`Masterminds/semver/v3` `StrictNewVersion`), stored as `version.String()` (`plugin_compatibility.go:110-117`) |
| `description` | optional |
| `kind` | `pipeline` (default) \| `control` \| `ui` |
| `stability` | `lab` (default) \| `preview` \| `stable` \| `deprecated` |
| `compatibility` | see 2.3 |
| `dependencies` | `[{id, version, optional}]`, max 64, no self/reserved/duplicate; `version` is a SemVer constraint, default `*` (`plugin_compatibility.go:168-197`) |
| `conflicts` | `[{id, version}]`, max 64; an ID may not be both dependency and conflict (`plugin_compatibility.go:199-241`) |
| `control` | see 2.4; dropped (set to null) when it has no main, library, register or permissions (`plugin_manifest.go:129-136`) |

### 2.3 `compatibility` (`plugin_runtime.go:361-369`, `plugin_compatibility.go:130-166,305-343`)

`runtime` (constraint vs `1.0.0`), `control_api_abi` (0 = unset, else must
equal 1), `tc_pipeline_abi` (0 = unset, else 2), `os` (Go GOOS tokens),
`architectures` (Go GOARCH tokens: `amd64`, `arm64`), `kernel` (constraint
against the kernel release reduced to `X.Y.Z`, distribution suffix dropped,
`plugin_compatibility.go:345-361`), `features` (must all be in the static
runtime feature list, *not* `available_features`, `plugin_compatibility.go:333-341`).

### 2.4 `control` (`plugin_runtime.go:520-560`, `plugin_manifest.go:140-315`)

| Field | Rule |
|---|---|
| `main`, `sha256` | legacy JS entry point; mutually exclusive with `library`/`register` (`plugin_native_manifest.go:132-138`). Production plugins have none; `veer plugin preflight` blocks them (`plugin_preflight.go:26-27`) |
| `resolved_sha256` | output only; cleared on input |
| `permissions` | subset of: `blob, crypto, ebpf.load, ebpf.map_read, ebpf.map_write, event, exec, hook.attach, kv, metrics, net.admin, net.dns, net.http, net.l2, net.namespace, net.tcp, net.tuntap, net.udp, operation, plugin.action, plugin.event, plugin.register, plugin.resource, resource, secret, timer, ui, worker` |
| `resource_access` | `[{plugin, resource, methods[]}]`; requires `plugin.resource`; methods from `list,get,create,update,delete`; unique per plugin/resource (`plugin_manifest.go:358-424`) |
| `action_access` | `[{plugin, actions[]}]`; requires `plugin.action` |
| `event_access` | `[{plugin, topic_prefixes[]}]`, max 64 entries / 256 prefixes; requires `plugin.event` **and** `event` **and** `worker`; each prefix must be `plugin.<that plugin>` or a child; `plugin.lifecycle` reserved (`plugin_manifest.go:489-541`) |
| `net_access` | `[{interfaces[], operations[], remote_hosts[], remote_cidrs[], remote_ports[]}]`, max 128 entries, 256 items per scope list (`plugin_manifest.go:543-700`). Operations: `addr.write, bridge.fdb.read, dns, http, l2, link.create, link.delete, link.master, link.offload, link.read, link.state, neigh.read, neigh.write, qdisc.read, qdisc.write, route.write, rule.write, tcp, tuntap, udp`. `dns/http/l2/udp/tcp/tuntap` each need the matching `net.*` permission, all others need `net.admin`. Any of `net.admin, net.dns, net.http, net.l2, net.tcp, net.udp, net.tuntap` requires a non-empty `net_access`. `remote_hosts` cannot scope `tcp`/`udp`; remote scopes need one of `dns,http,tcp,udp`. Interface patterns: `*` wildcards, no `/ \ space`, ≤64 bytes, ≤15 bytes without `*`. Entries are sorted by their `json.Marshal` text (`plugin_manifest.go:592-598`) |
| `namespace_access` | patterns (`[a-z0-9_.-]` plus `*`, ≤63 bytes); required by and only allowed with `net.namespace`/`net.tuntap` (`plugin_manifest.go:265-270,317-356`) |
| `library` | map triple -> `{path, sha256?}`; triples `x86_64-linux-gnu, x86_64-linux-musl, aarch64-linux-gnu, aarch64-linux-musl` (`plugin_native_manifest.go:30-37,139-158`) |
| `worker` | `shared` (default) \| `dedicated` \| group name matching the plugin ID pattern (`plugin_native_manifest.go:160-166`) |
| `upgrade_state` | bool: plugin implements `onUpgradeSnapshot/onUpgradeRestore` |
| `register` | see 2.6 |

### 2.5 Native library selection (`plugin_native_manifest.go:103-130,341-386`)

* Host triple: `GOARCH` amd64 -> `x86_64`, arm64 -> `aarch64`, other -> none;
  libc `musl` iff `/lib/ld-musl-*.so.1` exists, else `gnu`. Non-Linux: empty
  (native plugins unsupported).
* Every declared library file is read (≤64 MiB, rooted). Missing files are
  recorded as `<triple>=missing` and skipped (the plugin still registers; its
  handlers fail). A declared `sha256` must match.
* `control.resolved_sha256 = sha256(join(sorted("<triple>=<hex>|missing"), ";"))`.
* For the host triple: `nativeLibraryPath = EvalSymlinks(root/path)` (a path
  inside the **applied catalog snapshot**, section 3.2) and
  `nativeLibrarySHA256` (sent to the worker in LOAD).

### 2.6 `control.register` (`plugin_native_manifest.go:45-66,262-333`)

Sections and the registration method each entry is passed to, **in this
order**: `capabilities` (one call `plugin.capabilities([..])`),
`virtual_interfaces` (`plugin.virtualInterface`), `pipeline_nodes`
(`pipeline.node`), `handoffs` (`pipeline.handoff`), `ebpf_objects`
(`ebpf.loadObject`), `ring_subscriptions` (`ebpf.ringSubscribe`),
`pipeline_attach` (`pipeline.attach`), `hooks` (`hooks.attach`), `resources`
(`plugin.resource`), `actions` (`plugin.action`), `services`
(`plugin.service`), `subscriptions` (`events.subscribe`), `ui`
(`ui.register`). Max 256 entries in total (`plugin_native_manifest.go:23,195`).

* Each entry is a JSON object, duplicate keys rejected, numbers converted to
  `int64` when integral else `float64` (`plugin_native_manifest.go:201-260`).
* Optional `"when": {"feature": "...", "not_feature": "..."}` (strict
  decoding, at least one field; both must hold), evaluated against
  `available_features` at registration time (`plugin_native_manifest.go:214-233,314-325`).
* Conditions on `dataplane.kfuncs.handoff.v1`, `.handoff_ingress.v1`,
  `.wan.v1` mark the plugin `nativeFollowsHostFeatures`: these can appear
  after start (kernel module load), and the instance is re-registered when
  the key `kfuncs=<0|1><0|1><0|1>` changes (`plugin_native_manifest.go:388-434`).
* `ebpf_objects` entries without `sha256` and without `variants`, and `ui`
  without `sha256`, get the sha256 of the shipped file filled in
  (`plugin_native_manifest.go:436-466`).
* The registration calls run through `callPluginHostMethod` with
  `registrationPhase=true`; every spec is decoded with
  `DisallowUnknownFields` (`exportJSONValue`, `plugin_control_runtime.go:3073-3083`).

Entry schemas (all verified against the Go structs):

| Section | Fields | Source |
|---|---|---|
| resource | `id` (token; `__kv`,`__secret` reserved), `description`, `methods` (default `["list"]`), `control_methods` (null = same as methods), `runtime_update` (`none` default, `manual`, `plugin_reconcile`, `runtime_apply`), `max_records` (default 1000, max 100000), `max_record_bytes` (default 64 KiB, max 1 MiB), `secret_fields`, `schema_version`, `schema`, `schema_digest` (output) | `plugin_runtime.go:475-487`, `plugin_manifest.go:768-848` |
| action | `id`, `description`, `runtime_update` (`none`,`plugin_reconcile`,`runtime_apply`,`runtime_query`), `max_payload_bytes` (default 64 KiB, max 1 MiB), `request_schema_version`, `request_schema`, `request_schema_digest`, `response_schema_version`, `response_schema`, `response_schema_digest` | `plugin_runtime.go:489-500`, `plugin_manifest.go:850-873` |
| service | `id`, `version` (SemVer), `description`, `actions[]`, `resources[]` | `plugin_runtime.go:502-508` |
| virtual interface / pipeline node / handoff | `id`, `type` (defaults `logical` / `pipeline` / `handoff`), `description` | `plugin_runtime.go:382-386`, `plugin_control_runtime.go:2874-2905` |
| ebpf object | `id`, `path` (or `builtin:` prefix), `sha256`, `variants[{architecture,path,sha256}]` (≤16, arch aliases x86_64/x64->amd64, aarch64->arm64, armv*->arm), `description`, `programs[{id,section,type(tc default|xdp|netfilter|control),attach_type,instruction_count}]`, `state_maps[{name,policy(preserve\|reset\|migrate),schema_version,migrate_from}]` (≤128); one object may not mix dataplane engines except xdp+tc; output fields `selected_architecture,status,error,resolved_sha256,program_count,map_count,resource_usage` | `plugin_runtime.go:388-437`, `plugin_manifest.go:875-1072` |
| hook | `id`, `engine` (`tc`,`xdp`,`netfilter`,`control`), `attach` (`ingress` default, `egress`,`both`,`none`), `stage` (`forward,reply,pre_forward,post_lookup,post_apply,pre_reply,post_reply,post_reply_apply`), `family`/`hook`/`phase`/`namespace` (netfilter only), `priority` (±100000), `before[]`, `after[]` (`plugin/hook`), `program` (`object:program`, ≤160), `mode` (`observe` default, `rewrite`,`redirect`,`drop`,`control`), `context[]` (`tc_plugin_ctx_v4/v6`, tc only), `interfaces[]`, `binding_required` (tc/xdp), `packet_metadata[{slot 0..15, namespace "plugin/name", schema_version, max_bytes 1..64, access read\|read_write}]` (tc only, ≤16), `tc_fallback`, `tc_egress` (xdp only, `object:program`) | `plugin_runtime.go:439-473`, `plugin_manifest.go:1090-1319` |
| pipeline.attach | `id`, `pipeline` (only `veer`), `direction` (`forward`\|`reply`), `phase` (`around_core`\|`after_apply`), `engine` (tc only), `attach` (ingress/egress/both), `priority` (≠1000 unless after_apply), `program`, `mode`, `context`, `interfaces`, `binding_required` — **no** `before`/`after`/`packet_metadata` (unknown field error) | `plugin_control_runtime.go:2947-3031` |
| event subscription | `id`, `topic`, `match` (`exact` default \| `prefix`), `worker` (default `events`), `handler` (default `onEvent`), `queue_size` (default 64, max 256), `delivery` (`volatile` default \| `durable`; not for net topics), `max_attempts` (1..16, default 8), `retry_delay_ms` (100..60000, default 500), `schema_version`, `schema`, `schema_digest` | `plugin_control_events.go:19-69,350-410` |
| ring subscription | `id`, `object`, `map`, `worker`, `handler`, `queue_size` (default 16, max 64), `max_records` (64/128), `max_bytes` (64 KiB/256 KiB), `poll_timeout_ms` (10..1000, default 500); max 16 per plugin | `plugin_control_ring.go:18-42` |
| ui | `static_dir`, `entry`, `sha256`, `page` (ID pattern, not `plugins`/`diagnostics`), `page_title` (≤64), `resources[{resource,methods}]`, `actions[]`, `resource_access[{plugin,resource,methods list/get only}]`; `static_dir` required when `entry` set | `plugin_runtime.go:562-577`, `plugin_manifest.go:1321-1371`, `plugin_control_runtime.go:3033-3071` |

Registration-time budgets (`plugin_control_runtime.go:3085-3099`, contract
`runtime.resource_limits`): objects 16, capabilities 128, programs 128, maps
128, hooks 128, resources 64, actions 64, services 64, virtual interfaces 64
per plugin; instructions 262144/program, 1048576/plugin; map memory 64 MiB/map,
256 MiB/plugin, 1 GiB global; DB 256 MiB/plugin, 2 GiB global; blob 1024
objects, 64 MiB/object, 256 MiB/plugin, 2 GiB global; control memory 512 MiB
per cgroup, 2 GiB global, process RSS 224 MiB, 64 PIDs, 512 PIDs global, CPU
200 % (`sdk/plugin/api-contract.json` `runtime.resource_limits`;
configurable via `plugins_resource_limits`, `config.go:65`).

### 2.7 Stability levels (`plugin_control.go:154-182`)

`lab`, `preview`, `stable` may register and run; `deprecated` (and unknown)
registers as `registered` with reason `plugin stability is deprecated;
control execution is disabled`. Stability does **not** choose the worker
group in the code (the design doc's "lab -> dedicated" is not implemented,
`plugin_native_worker.go:64-79`). Stability is used by package trust scopes
and by `veer plugin test` (stable plugins must declare `control_api_abi`, and
`tc_pipeline_abi` when they have objects/hooks).

### 2.8 SDK contract (`plugin_sdk_contract.go`)

`GET /api/plugin-sdk-contract` returns `currentPluginSDKAPIContract()`
(`api.go:332-338`); `veer plugin contract --output/--check` writes/compares
the same document. Its canonical form is Go `json.Marshal` of the struct, in
struct field order (`plugin_sdk_contract.go:16-33,176-191`); the digest is
sha256 of that compact text. Top-level keys: `version, runtime, tc_pipeline,
packet_metadata, xdp_pipeline, netfilter_pipeline, event_bus, schemas,
ring_buffers, operations, control, control_methods, worker_methods, webui`.
`control.capabilities[]` holds per-method `method, permissions,
any_permissions, conditional_permissions, phases, contexts,
max_request_bytes (20 MiB), max_response_bytes (72 MiB)`
(`plugin_host_capabilities.go:18-27`). The repository copy
`sdk/plugin/api-contract.json` must stay byte-identical; fixtures for control
ABI 1 / TC ABI 2 live in `sdk/plugin/fixtures/`.

## 3. Catalog

### 3.1 Loading (`plugin_runtime.go:620-655,933-1028`)

* External plugins are scanned only when `plugins_enabled` is true. The
  built-in `veer_core` entry (`plugin_runtime.go:888-931`) is always first.
* Scan = direct child directories of the plugins dir that contain
  `plugin.json` (Lstat); the directory name is `source`. Root resolved with
  `EvalSymlinks`. Errors become entries `invalid-<n>` with status `error`.
  Duplicate IDs: second one gets `duplicate plugin id`.
* External plugins sorted by `(id, source)`, then relationships resolved
  (3.6).
* Status values: `active, builtin, disabled, error`. Runtime modes:
  `builtin, dataplane, control, disabled, error, registered, invalid`
  (`plugin_runtime.go:24-35`). Default runtime state for an active external
  plugin is `registered` with a fixed reason text (`plugin_runtime.go:861-868`).
* The catalog is the JSON of `GET /api/plugins` (`PluginCatalog`,
  `plugin_runtime.go:122-128`, `api.go:321-331`); `LoadedPlugin` embeds the
  manifest and adds the registered surface, `enabled`, `status`, `runtime`,
  `error`, `source`, `asset_base_path`, `resource_usage`
  (`plugin_runtime.go:579-618`). `runtime` capabilities report
  (`plugin_runtime.go:749-851`) is part of the catalog and the contract.

### 3.2 Applied snapshot, drift detection (`plugin_hot_reload.go`)

* At start the daemon copies the whole plugins dir into a private temp dir
  `$TMPDIR/veer-plugin-catalog-*` (up to 3 attempts, fingerprint before and
  after must match) and **runs plugins only from that copy**
  (`plugin_hot_reload.go:221-252,597-625`). If the snapshot fails, external
  plugins are disabled until a manual reload succeeds
  (`plugin_hot_reload.go:681-690`).
* Fingerprint: sha256 over lines `root=.`, then per walked entry
  `path=<rel> mode=<mode> type=dir|symlink|file|other`, symlink targets,
  `content-sha256 path=.. sha256=..` for files ≤16 MiB, `content-skip` for
  bigger ones (`plugin_hot_reload.go:110-219`). Only drift detection uses
  this text; it is not persisted, so the Rust format may differ as long as
  semantics match.
* Drift check: every 2 s (`procmgr.go:106`) a background scan (never
  overlapping) compares against the applied fingerprint. With an inotify
  watch (`plugin_catalog_watch_linux.go`) a full re-hash only after a change,
  otherwise a stat-trusting scan every 5 min; without a watch, a stat-trusting
  scan every 2 s and a full re-hash every 30 s; a failed watch is retried
  after 1 min (`plugin_hot_reload.go:18,47-70,706-745`).
* Drift only sets `hot_reload.update_available` and `updates[]`
  (`added/modified/removed` per plugin, `plugin_hot_reload.go:378-466`); it
  never loads code.
* Apply (`POST /api/plugins/reload`, optional body = list of plugin IDs,
  admin token, `api.go:339`): new snapshot; with a selection, the selected
  plugin dirs are merged onto the previous snapshot; the candidate catalog is
  validated with registration (any plugin in `error` fails it); then the
  applied dir is swapped and a full reconcile runs; on failure the previous
  dir is restored and reconciled again (`plugin_hot_reload.go:894-1004`).

### 3.3 Catalog cache (`plugin_catalog_cache.go:14-95`)

Two layers: the scan of a fixed source (key = dir, external enabled,
resource limits) and the scan with enabled states applied, revalidated when
`store.PluginStateGeneration()` changes or after 1 min. Callers get deep
copies. Invalidated on every applied-snapshot change.

### 3.4 Enabled/disabled (`plugin_runtime.go:669-747`)

`plugin_states` table (`plugin_id`, `enabled`). Missing row = enabled.
Disabling strips the registered surface (`disableLoadedPlugin`). Enable and
disable are plugin-admin API calls and run under the mutation gate (3.7).

### 3.5 Relationships and order (`plugin_compatibility.go:243-563`)

1. Compatibility check for enabled active plugins (2.3).
2. Conflicts: both sides get `conflicts with <id> <version>` (sorted, `; `).
3. Required dependencies resolved to a fixpoint: not installed / disabled /
   unavailable / version mismatch each produce a fixed message.
4. Cycles among required dependencies (DFS in sorted ID order) mark every
   member `required dependency cycle: a -> b -> a`.
5. Execution order (`pluginCatalogExecutionIndexes`): DFS post-order over
   sorted IDs, visiting satisfied dependencies (optional ones too) first.
   Registration and reconcile follow this order; deactivation uses the
   reverse (`pluginMapExecutionOrder(..., true)`).

### 3.6 Reconcile passes

Full pass `reconcilePluginsForRuntimeWithError` (`plugin_dataplane.go:483-623`),
under `pluginReconcileMu`:

1. Begin (or join) the resource migration transaction.
2. Control runtime `Reconcile` (`plugin_control_runtime.go:487-717`):
   recover pending net transactions; for each executable plugin in order:
   stability gate, dependency-failure propagation, registration (`register`
   event; on failure the previous runtime is preserved if there was one),
   stability, secret migration, resource schema migration. Then
   `deactivate` (`onDeactivate`, reason `plugin disabled, removed, or no
   longer loadable`) for plugins no longer active in reverse order, close
   their processes/sockets/blob uploads, clean up owned network resources,
   stop inactive VMs, then `reconcile` (`onReconcile`) for each registered
   plugin; plugins without objects also apply `runtime_apply` resources.
   Commit or roll back the implicit migration transaction; reconcile event
   subscriptions; stop ring readers; publish `plugin.lifecycle`.
3. Re-read enabled states, apply hook bindings from the DB, reconcile the
   dataplane (TC/XDP via the kernel runtime, netfilter via the plugin
   runtime, `plugin_dataplane.go:431-457`).
4. Run pending eBPF state migrations (`onEBPFStateMigrate`), then the
   post-dataplane replay of runtime resources and ring readers.
5. No issues: commit, mark `plugin_reconcile` resources applied. Issues:
   roll back, error `plugin runtime update failed: <id>: <msg>; ...`.
6. Retry: `nextDataplaneReconcileRetryDelay` 250 ms doubling to 1 min
   (`controlplane_reconcile.go:90-104`, `procmgr.go:69,80`).

Targeted pass for a `plugin_reconcile` resource write
(`ApplyPluginResourceReconcileFromControl`, `plugin_dataplane.go:671-704`):
dataplane only, plus ring readers.

### 3.7 Mutation gate (`plugin_mutation_gate.go`)

Not reentrant. `enterMutation` (API actions, resource writes, enable/disable,
catalog reload, probation rollback) waits while another change **or** a
background pass runs; `tryEnterPass` (retry after failure, dataplane self
heal) is refused while either runs, and the caller tries later. Passes a
change triggers belong to it. Package installs open their resource
migration transaction only after any running pass ends
(`beginPluginResourceMigrationAfterPass`, `plugin_mutation_gate.go:93-102`).
While a pass's migration transaction is open, writes by others to journaled
resources fail with `plugin resource migration is pending`.

Per-plugin upgrade gate (`plugin_control_lifecycle.go:11-172`): every request
takes a shared lease; installing a new control instance takes it
exclusively (timeout 22 s = 20 s + 2 s, `plugin_control_runtime.go:44`).

## 4. Host <-> worker protocol

### 4.1 Worker groups (`plugin_native_worker.go:42-178`)

* Group key: `shared`; `dedicated:<plugin id>` for `worker:"dedicated"` or a
  demoted plugin; `group:<name>` otherwise. One process per group, started
  on demand, forgotten when it dies.
* Demotion: in memory only (`pool.demoted`), never persisted; a plugin is
  demoted when its handler times out, exceeds the call limit, or its shared
  worker fails while that plugin's message is in flight
  (`plugin_native_instance.go:464-500,524-529`). Note: the plugin that was
  running when another plugin crashed the worker is demoted too.
* Load: up to 2 attempts; LOADED with status `-4` (ESHUTDOWN) means "a
  library at this path changed after this worker mapped it" -> stop the
  worker and retry (`plugin_native_worker.go:99-124`, `worker.rs:436-447`).

### 4.2 Spawning the worker

Executable resolution (`plugin_native_instance.go:133-150`): `$VEER_PLUGIN_WORKER`;
else the embedded build `pluginworker/<triple>/veer-plugin-worker`
(`plugin_native_worker_embed.go:17-60`) written into a sealed memfd
(`MFD_CLOEXEC|MFD_ALLOW_SEALING`, seals write/shrink/grow/seal, dup'ed to a
fd ≥ 64, run as `/proc/self/fd/N`; refused when
`/proc/sys/vm/memfd_noexec` = 2), falling back to files
`<exe dir>/.veer-plugin-worker/veer-plugin-worker-<sha256[:8] hex>`,
`/var/lib/veer/plugin-worker/...`, `$TMPDIR/veer-plugin-worker/...` (mode 0700,
must pass `access(X_OK)`); else `<exe dir>/veer-plugin-worker`.

Spawn (`plugin_native_worker_linux.go:24-62`):

| Item | Value |
|---|---|
| argv | `["veer-plugin-worker", "<group>"]` (worker ignores args) |
| env | exactly `VEER_PLUGIN_WORKER_FD=3` plus `LANG`, `LC_ALL`, `TZ`, `PATH` if set in the daemon |
| fds | fd 3 = one end of `socketpair(AF_UNIX, SOCK_STREAM\|SOCK_CLOEXEC)`; stdin null; stdout null; stderr piped |
| attrs | `Setpgid`, `Pdeathsig=SIGKILL` |
| stderr | logged as `plugin worker <group>: <line>`, first 256 lines, lines ≤64 KiB |
| start timeout | HELLO within 10 s or the handler deadline (`plugin_native_worker.go:15`) |
| stop | SHUTDOWN frame, 500 ms grace, then SIGKILL (`plugin_native_instance.go:376-391`) |
| cgroup | `<delegated root>/veer-plugins-<daemon pid>/worker-<group with ':' -> '-'>` with `memory.max`, `pids.max`, `cpu.max`, `memory.oom.group=1`; failure only logs once (`plugin_native_instance.go:74-99`, `plugin_host_sandbox_linux.go:32-100`) |

The worker itself sets `PR_SET_PDEATHSIG(SIGKILL)`, `PR_SET_NO_NEW_PRIVS`, and
comm `veer-plugins` (`worker.rs:188-195`).

### 4.3 Framing (`plugin_native_protocol.go:10-160`, `sdk/native/worker/src/frame.rs`)

```text
u32 LE length (bytes after this field, ≥ 32)
u8  type   u8 flags (0)   u16 reserved (0)
u32 instance
u64 id         sender-chosen request/call id
u64 ref        id answered; on MSG: handler deadline in Unix ms (0 = none)
i32 status     status code | message kind | log level
u32 name_len   (must be ≤ length-32)
name bytes, then payload bytes
```

Limits: frames *to* the worker ≤ 72 MiB (`pluginHostMaxParentFrameBytes`,
`worker.rs:24`); frames *from* the worker ≤ 20 MiB
(`pluginHostMaxChildFrameBytes`, `plugin_host_protocol.go:17-18`). Each frame
is written with one `write`.

Two kinds of sockets: the **control socket** (fd 3) carries LOAD, SHUTDOWN
(host->worker) and HELLO, POST, LOG (worker->host). Each plugin instance has
its own **instance socket** (a new socketpair per LOAD; the worker end is
passed as `SCM_RIGHTS` on the LOAD frame's first byte,
`plugin_native_worker_linux.go:82-97`); it carries MSG, CALL_REPLY, UNLOAD
(host->worker) and LOADED, RESULT, CALL, UNLOADED (worker->host). The worker
pairs descriptors with LOAD frames in arrival order (`recvmsg` with
`MSG_CMSG_CLOEXEC`) and closes strays beyond 64 (`worker.rs:104-186,237-242`).

### 4.4 Frame types

| # | Name | Dir / socket | Fields |
|---|---|---|---|
| 1 | HELLO | W->H control | payload JSON `{"abi_major":1,"abi_minor":0,"version":"<crate>","pid":N}`; host only checks `abi_major==1` (`plugin_native_instance.go:112-122`) |
| 2 | LOAD | H->W control + fd | instance=new id (per-worker counter from 1), id=per-worker request id, name=library path, payload=config JSON (4.5) |
| 3 | LOADED | W->H instance | ref=LOAD id, status `0` ok / `-4` restart worker / other error, payload=error text |
| 4 | MSG | H->W instance | id=per-instance request id (from 1), ref=deadline ms, status=message kind, name=handler, payload=context JSON |
| 5 | RESULT | W->H instance | ref=MSG id, status, payload=reply (JSON on 0, error text otherwise) |
| 6 | CALL | W->H instance | id=per-instance call id (from 1), ref=current MSG id, name=method, payload=JSON array of arguments |
| 7 | CALL_REPLY | H->W instance | ref=CALL id, status, payload=JSON result or error text |
| 8 | UNLOAD | H->W instance | id=next request id; host waits ≤2 s for UNLOADED (`plugin_native_engine.go:167-174`) |
| 9 | UNLOADED | W->H instance | ref=UNLOAD id |
| 10 | POST | W->H control | instance, payload JSON -> host dispatches a `wake` event (`onWake`), invalid JSON becomes `null` (`plugin_native_engine.go:230-247`) |
| 11 | LOG | W->H control | instance, status=level 0 debug/1 info/2 warn/3 error, payload=text (`plugin_native_engine.go:249-262`) |
| 12 | SHUTDOWN | H->W control | worker exits 0 |

Status codes (`veer_plugin.h:42-55`): `0 OK, 1 UNHANDLED, -1 ERROR, -2 EINVAL,
-3 EPERM, -4 ESHUTDOWN, -5 ENOMEM`.

### 4.5 LOAD config (`plugin_native_instance.go:311-324`)

```json
{"plugin":{"id":"..","name":"..","version":".."},
 "root":"<plugin dir in the applied snapshot>",
 "instance":N,
 "library_sha256":"<hex of the host triple's library>",
 "permissions":[..], "net_access":[..], "namespace_access":[..],
 "worker_methods":[..]}
```

The worker refuses a library whose `veer_plugin_v1.id` differs from
`plugin.id` (EINVAL) and passes the whole object to `create()` as its
config (`worker.rs:484-542`). `worker_methods` absent = the worker serves all
13 local methods (older hosts, `local/mod.rs:51-53,108-110`).

### 4.6 Messages: kinds, handlers, context

Kind mapping (`plugin_native_protocol.go:72-100`) and handler names
(`plugin_control_runtime.go:1896-1944`):

| Event kind | Msg kind | Handler |
|---|---|---|
| `reconcile` (and default) | 1 RECONCILE | `onReconcile` |
| `deactivate` | 2 DEACTIVATE | `onDeactivate` (ctx `reason`) |
| `event`, `socket`, `worker` (ring batches, worker.dispatch) | 3 EVENT | subscription/watch/worker handler name |
| `timer` | 4 TIMER | `onTimer` |
| `action` | 5 ACTION | `onAction` |
| `resource_apply` | 6 RESOURCE_APPLY | `onResourceApply` |
| `resource_migrate` | 7 | `onResourceMigrate` |
| `ebpf_state_migrate` | 8 | `onEBPFStateMigrate` |
| `upgrade_snapshot` | 9 | `onUpgradeSnapshot` |
| `upgrade_restore` | 10 | `onUpgradeRestore` |
| `wake` | 11 WAKE | `onWake` |

Context JSON (`pluginControlContextWith`, `plugin_control_runtime.go:1982-2092`):
always `kind`, `plugin{id,name,version}`; plus, when present:
`resource{id,runtime_update}` + `records[{key,data,enabled,revision,updated_at}]`;
`migration{from_version,to_version,from_digest,to_digest}`;
`ebpf_migration{protocol_version,object_id,source_map,target_map,from_schema_version,to_schema_version,batch,cursor,max_entries,max_bytes}`;
`action{id,runtime_update,request_schema_version,response_schema_version}` + `payload`;
`timer{name,kind,delay_ms,payload,next_fire,fired_at}` (RFC3339Nano UTC);
`worker{name,handler}` + `payload`; `payload` for `wake`;
`event` (last of the batch) and `events[]` (≤64, `plugin_control_events.go:720-721`),
each `{topic,subscription,sequence,published_at,source_plugin,target_plugin,resource,schema_version,payload,delivery:"volatile"|"durable",delivery_id?,attempt?}`;
`socket{type,occurred_at,socket{..},accepted?,payload_hex?,bytes?,remote_*?,error?}`
(`plugin_control_socket_events.go:439-458`);
`upgrade{protocol_version:1,phase,scope,from_version,to_version,state,timers,sockets,worker_name?}`.
Payloads are passed as raw JSON when valid (`pluginControlRawJSON`).

Ring batches arrive as kind `worker` with payload
`{subscription,object,map,records[{data(hex),..}],bytes,dropped_records,..}`
(`plugin_control_ring.go:377,410-411`).

Results that are captured (`plugin_host_broker.go:182-187`): `upgrade_snapshot`
(≤256 KiB), `resource_migrate`, `ebpf_state_migrate` (must return
`{done,cursor,processed}`), `worker` (≤1 MiB), `runtime_query` actions
(≤64 KiB). An empty RESULT payload with status 0 means "undefined".

### 4.7 Exchange rules (`plugin_native_instance.go:448-522`, `plugin_native_engine.go:88-209`)

* One message per instance at a time; the host never nests (the worker
  answers a nested MSG with RESULT EPERM `nested messages are not supported`,
  `worker.rs:384-387`).
* Host loop until RESULT with `ref==id`: a CALL whose ref is not the running
  MSG gets CALL_REPLY EPERM `host call does not belong to the running
  handler`; more than 4096 calls per message -> demote + stop worker; any
  other frame type -> stop worker (protocol violation); read deadline =
  handler deadline -> demote + stop worker. A host-call result larger than
  72 MiB - 32 fails the call (status -1), not the exchange
  (`plugin_native_instance.go:503-509`).
* Host-call handling (`nativeCallHandler`, `plugin_native_engine.go:178-209`):
  unknown method -> EINVAL `unknown host method %q`; arguments must decode as
  a JSON array (empty payload = no args) -> else EINVAL; JSON depth ≤64 and
  object keys ≤1024 bytes (`plugin_host_protocol.go:139-163`); method error ->
  ERROR with text truncated to 16 KiB + `...<truncated>`
  (`plugin_host_runtime.go:37-46`); undefined/nil result -> OK `null`.
* RESULT status: 0 -> handled (empty payload = undefined); 1 -> not
  handled (error `does not handle <h>` unless optional); -4 -> instance
  dropped, fatal error; other -> `control handler <h> failed: <text>`.
* Handler deadline 20 s (`plugin_control_runtime.go:33`), capped by the
  request deadline. Timer operations made by a handler are applied after it
  returns even on handler error, discarded on fatal error
  (`plugin_host_broker.go:133-146`).
* Own `runtime_apply` resource writes with `apply=true` inside a native
  handler are queued and run after the handler (`plugin_native_engine.go:33-71`).
* Nested event depth ≤16, recursion on the same event key rejected
  (`plugin_host_broker.go:83-93`).

### 4.8 Instance lifecycle, crashes, backoff

* Create on first need; no `onReconcile` is sent automatically to a
  re-created instance (verified in `plugin_native_engine.go:137-165`; the next
  queued message just runs).
* After a fatal error (worker exit, timeout, protocol error, ESHUTDOWN from a
  panic) the instance is dropped; the next creation waits
  `250 ms * 2^(failures-1)` capped at 30 s, reset by a success
  (`plugin_host_runtime.go:13-16,52-96`).
* Every re-creation after the first counts in `isolation.restart_count`,
  which feeds package probation (3 restarts -> rollback,
  `plugin_package_probation.go:61-88`).
* Per-handler circuit breaker: 5 consecutive failures open it for 1 s
  doubling to 1 min (`plugin_control_health.go:10-14,174-188`).
* `runtime.isolation`: `{enabled, platform "linux/amd64", process_count,
  pids, restart_count, rss_bytes, restart_backoff_until, last_error}`
  (`plugin_runtime.go:285-294`). Worker RSS is read from `/proc/<pid>`.

### 4.9 Worker-served methods (`plugin_native_worker.go:22-40,227-252`)

`crypto.md5, crypto.randomBytes, net.l2.exchange, net.l2.exchangeMany,
net.l2.recv, net.l2.recvMany, net.l2.send, net.link.get, net.link.getOffloads,
net.link.list, net.udp.exchange, net.udp.recv, net.udp.send`. The host sends
the list in LOAD (`worker_methods`) filtered by whether its own
implementation is the plain system one (`workerCanReplace`); in production
all 13 are sent. The worker (`sdk/native/worker/src/local/`) reproduces the
host's argument parsing, permission and `net_access` checks
(`local/policy.rs:66-133`), phase refusals (kinds 7/9/10 refuse every
permission, kind 8 everything except `ebpf.map_*`), and bounds waits by the
MSG deadline. Requests naming a namespace other than `host` return to the
host. Host-served calls are counted per `plugin:method`
(`plugin_native_engine.go:211-228`).

### 4.10 Upgrades and `upgrade_state` (`plugin_control_lifecycle.go:174-342`)

A control instance is replaced when its VM key changes
(`pluginControlVMKey`, includes the control digest). First start or neither
side implementing the hooks -> cold replacement (timers cleared, sockets
closed, blob uploads aborted). Otherwise, under the exclusive upgrade
lease: probe (native: answered from `control.upgrade_state` without a worker
round trip, `plugin_native_engine.go:90-92`), `onUpgradeSnapshot` on the old
instance (≤256 KiB JSON), `onUpgradeRestore` on the candidate with
`upgrade.state`, timer metadata and socket metadata; timers keep generation
and fire time; sockets and watchers move to the candidate generation; old
snapshot without new restore is an error. Only `log.*` (and `plugin.host`) is
allowed in these phases (`plugin_control_runtime.go:4306-4322`).

### 4.11 C ABI (`sdk/native/include/veer_plugin.h`)

Unchanged by the rewrite, but the host must respect what the worker relies
on: `veer_host_v1` has `call, log, post, buf_reserve, monotonic_ns` only (no
map fast path, no attachments; the design doc's `map_*` functions do not
exist). `call` is valid only on the dispatch thread inside `handle()`
(`worker.rs:346-351`).

### 4.12 Design doc vs code

Not implemented: worker-local timers/log batching, FD passing of L2/UDP/
socket FDs to plugins (the worker opens its own sockets instead), the shared
memory page naming the running instance, lab -> dedicated default, worker
handoff across hot restart, persisted demotion.

## 5. Host API surface

### 5.1 Dispatch rules

* The method set is fixed at 176 names, checked at init against the
  capability table (`plugin_host_protocol.go:44-91`).
* Phases: `registration, runtime, migration, dataplane_migration, upgrade`;
  contexts: `main` (the plugin's control instance) and `worker`
  (`worker.dispatch` instances) (`plugin_host_capabilities.go:8-16`).
* Permission check order (`plugin_control_runtime.go:4306-4322`): migration
  phase refuses all (`permission X is unavailable during plugin resource
  migration`), upgrade phase refuses all, eBPF migration allows only
  `ebpf.map_read/write`, registration allows only `plugin.register,
  ebpf.load, event, hook.attach, ui`; then the declared permission. Methods
  without a permission (`plugin.host`, `plugin.attachments`,
  `ebpf.monotonicMs`, `net.prefix.subnet`, `log.*`) skip it.
* Argument coercion follows `internal/hostvalue` (JavaScript rules):
  native JSON numbers arrive as float64, `ToInteger` truncates, `ToBoolean`
  is JS truthiness (`"false"` is true), objects stringify as
  `[object Object]` (`internal/hostvalue/value.go:125-216,448-454,510-590`).
  Error texts are `<method>: <reason>` and reach plugins verbatim.
* Several methods are arity-overloaded: `ebpf.mapPut` takes 3 or 4 args
  (object optional), `mapGet/mapGetPerCPU/mapDelete` 2 or 3, `mapScan/ringRead`
  2 or 3 (`plugin_control_runtime.go:4680-4732`).

### 5.2 Method catalogue

`W` = served in the worker; `R` = registration phase only; `M` = main
context only. Default phase is runtime, default contexts main+worker.
Records are `{key,data,enabled,revision,created_at,updated_at}`
(`plugin_control_runtime.go:4646-4655`).

| Group (count) | Methods, arguments -> result | Permission | Source |
|---|---|---|---|
| plugin (11) | `plugin.host()` -> `{runtime_version, control_api_abi, tc_pipeline_abi, os, arch, kernel_release, core_priority, features[], available_features[], feature_status{}, resource_limits{}, kernel_engine_order[], core_engine_pinned_to_tc}` (all phases; `os`/`arch` are Go names); `plugin.attachments()` -> `{mode,attached,reason,error,attachments[]}`; R: `plugin.capabilities(string[])`, `plugin.resource(spec)`, `plugin.action(spec)`, `plugin.service(spec)`, `plugin.virtualInterface(spec)`, `plugin.pipelineNode(spec)`, `plugin.handoff(spec)` | none / `plugin.register` | `plugin_control_runtime.go:2786-2905`, `plugin_control_attachments.go:77`, `plugin_services.go:222` |
| pipeline (3), hooks (1), ui (1) | R: `pipeline.node`, `pipeline.handoff` (aliases), `pipeline.attach(spec)`, `hooks.attach(spec)`, `ui.register(spec)` | `plugin.register` / `hook.attach` / `ui` | `plugin_control_runtime.go:2925-3071` |
| ebpf (12) | R: `ebpf.loadObject(spec)`, `ebpf.ringSubscribe(spec)` (needs `ebpf.load,ebpf.map_read,worker`); `mapPut([obj,]map,keyHex,valueHex)`; `mapGet([obj,]map,keyHex)`->hex; `mapGetPerCPU(..)`->hex[] (8-byte padding stripped); `mapDelete(..)`; `mapClear([obj,]map)`; `mapScan([obj,]map,{cursor,limit≤256 (64),max_bytes≤1 MiB (256 KiB)})`->`{entries[{key,value}],cursor,done}`; `mapTransaction({operations[{op:put\|delete,object,map,key,value}],commit?})` (≤256 ops, ≤1 MiB, plain hash/array/LPM only); `ringRead([obj,]map,{max_records≤256 (64),max_bytes≤1 MiB (256 KiB),timeout_ms 1..15000 (1000)})`->`{records[{data,size,remaining}],bytes,dropped_records,remaining,timed_out,limit_reached}`; `ringStats()`; `monotonicMs()` (no permission). Map/ring methods also run in `dataplane_migration`. Reserved map names (`tc_prog_chain_v4`, `tc_plugin_hooks_v4`, ..., `xdp_plugin_hooks`) are refused | `ebpf.map_write`/`ebpf.map_read` | `plugin_control_runtime.go:66-83,3708-3900`, `plugin_control_ebpf_transaction.go:10`, `plugin_control_ring.go:115-148`, `plugin_control_clock.go:11`, `plugin_ebpf_maps.go:6-13` |
| kv (4) | `kv.get(key)`->record\|null; `kv.set(key,value)` (≤64 KiB, ≤1024 keys); `kv.delete(key)`; `kv.list({limit,offset}?)` | `kv` | `plugin_control_runtime.go:3146-3208` |
| resources (5) | `resources.get(res,key)`; `resources.set(res,key,data,enabled=true,apply=false)` (no-op when unchanged and `apply` false); `resources.delete(res,key,apply=false)`; `resources.list(res,{limit≤5000 (1000),offset}?)`; `resources.transaction([{op:set\|delete,resource,key,data?,enabled?}], {apply}?)` (≤128 ops, ≤1 MiB) | `resource` | `plugin_control_runtime.go:3210-3349`, `plugin_resource_transaction.go:15-31,49-` |
| plugins.resources (5) | `get(plugin,res,key)`, `list(plugin,res,page?)`, `set(plugin,res,key,data,enabled?,apply?)`, `delete(plugin,res,key,apply?)`, `transaction(ops with plugin,opts)`; checked against `resource_access` and the target's `methods` | `plugin.resource` | `plugin_control_runtime.go:3351-3512` |
| plugins.actions (1) | `plugins.actions.call(plugin,action,payload)` -> result; self-calls and call cycles rejected | `plugin.action` | `plugin_control_runtime.go:3513`, `plugin_control_lifecycle.go:626-710` |
| plugins.services (3) | `list({service?,version?,provider?}?)`, `resolve({..})`, `call({service,version?,provider?,action,payload})` | any of `plugin.action,plugin.resource` / `plugin.action` | `plugin_services.go:14-28,240-300` |
| operations (12, M) | `begin({key,kind,input?,state?,restart?})`; `get(id)`; `getByKey(key)`; `list({kind?,status?,resumable?,limit≤500 (100)}?)`; `claim(id,rev)`; `checkpoint(id,rev,{phase?,state})`; `complete(id,rev,result?)`; `retry(id,rev,{phase?,state?,error,delay_ms≤7 d})`; `fail(id,rev,{phase?,state?,error})`; `cancel(id,rev,{..}?)`; `remove(id)` (terminal only); `stats()` | `operation` | `plugin_control_operations.go:17-350` |
| net.l2 (5, W) | `send({interface,ethertype,dst_mac,src_mac?,payload(hex ≤64 KiB),namespace?})`; `recv({interface,ethertype,timeout_ms 1..5000 (100),max_bytes 64..65550 (2048),recv_src_mac?,recv_dst_mac?,pppoe_code?,pppoe_session_id?})`; `recvMany(+max_frames 1..64 (8), idle_timeout_ms 1..5000 (10))`; `exchange(send+recv fields, recv_ethertype?)`; `exchangeMany` | `net.l2` + `l2` access | `plugin_control_runtime.go:3996-4072`, `sdk/native/worker/src/local/l2.rs:15-140` |
| net.udp (3, W) | `send/recv/exchange({interface?,local_ip\|bind_ip\|source_ip,local_port..,remote_ip\|dst_ip\|target_ip,remote_port\|dst_port\|target_port\|port,payload\|payload_hex,timeout_ms ≤30000 (1000),max_bytes})`; `exchange` returns `null` on timeout | `net.udp` + `udp` endpoint access | `plugin_control_runtime.go:4074-4123`, `local/udp.rs:12-275` |
| net.socket (11) | `open({network tcp4/tcp6/udp4/udp6,interface,local_ip?,remote_ip,remote_port,local_port?,timeout_ms,no_delay?})`; `listen({network,interface,local_ip?,local_port})`; `accept/read({handle,max_bytes?,timeout_ms?})`; `write({handle,payload_hex,remote_ip?,remote_port?,timeout_ms?})`; `close/status({handle})`; `list()`; `watch({handle,worker,handler,max_bytes ≤1 MiB})` (needs `worker`); `unwatch({handle})`; `watchList()`. 32 handles/plugin, waits ≤15 s | any of `net.tcp,net.udp` | `plugin_control_socket_api.go:14-290`, `plugin_control_socket.go:18-23` |
| net.http (1), net.dns (1) | `http.request({interface,method,url,source_ip?,resolver_ip?,resolver_port?,dns_transport?,server_name?,follow_redirects?,max_redirects (3),headers?,body_text\|body_hex,ca_pem?,client_cert_pem?,client_key_pem?,max_response_bytes?})`; `dns.lookup({interface,name,type A/AAAA/IP/TXT/MX/SRV/CNAME/PTR,service?,protocol?,source_ip?,resolver_ip?,resolver_port (53),transport?})`. Sockets are opened by the host | `net.http` (+`net.dns` for custom resolver) / `net.dns` | `plugin_control_client_api.go:13-90`, `plugin_control_client.go` |
| net.prefix (1) | `subnet({prefix,index})` (phases registration, runtime, migration; no permission) | none | `plugin_control_net.go:1423` |
| net.lease (2) | `list()`, `restore(type,key)` -> `{restored,type,key}` | `net.admin` | `plugin_control_net.go:454-521` |
| net.namespace (6) | `get(name)`, `list()`, `ensure({name,loopback_up})`, `delete(name)`, `release(name)`, `owned()` | `net.namespace` | `plugin_control_netns.go:188-362` |
| net.tuntap (6) | `ensure({name,namespace,mode tun\|tap,mtu,up})`, `close`, `read({..,max_bytes ≤65535,timeout_ms ≤15000})`, `write({..,data})`, `list`, `owned` | `net.tuntap` | `plugin_control_netns.go:363-510` |
| net.link (21) | `get(name,ns?)` W, `list(ns?)` W (filtered by `link.read`), `getOffloads(name)` W, `ensureBridge`, `ensureVeth({host,peer,mtu,up,peer_internal})`, `ensureDummy`, `ensureHelperWAN({name,mtu,up})`, `ensureMacvlan({name,parent,mode,mac,mtu,up})`, `ensureVLAN({name,parent,vlan_id,protocol,mtu,up})`, `ensureVRF({name,table,up})`, `delete(name)`, `release(name)`, `owned()`, `setMaster({link,master,up})`, `clearMaster(name)`, `setUp(name,bool)`, `setMTU(name,n)`, `setARP(name,bool)`, `setPromiscuous(name,bool)`, `setOffloads(name,{rx,tx,sg,tso,ufo,gso,gro,lro})`, `setGSO(name,{max_size,max_segs})`. Link object fields: `namespace,name,alias,created,ifindex,kind,tun_mode,tun_vnet_hdr,parent,mtu,mac,up,arp,oper_state,addresses,peer_name,peer_ifindex,master_name,master_ifindex,promiscuous,gso_max_size,gso_max_segs,vlan_id,vlan_protocol,vrf_table,statistics{rx/tx packets/bytes/errors/dropped}` | `net.admin` + per-op access | `plugin_control_net.go:65-341,442-1384`, `local/net.rs:54-95` |
| net.addr (2), route (3), rule (3), neigh (4), bridge.fdb (1) | `addr.replace/delete({interface,cidr,namespace?})`; `route.replace/delete({dst,gateway?,dev?,src?,table (254),metric?,scope?,nexthops[{dev,gateway,weight 1..256,onlink}] ≤64,namespace?})`; `rule.replace/delete({family,priority,table,src?,dst?,mark?,mask?,iif?,oif?,invert?})`; `neigh.replace/delete({interface,ip,mac,state,vlan})`; `neigh.list({interface,family,namespace,limit ≤4096 (1024)})`->`{items,truncated}`; `bridge.fdb.list(..)`; `route/rule/neigh.transaction([{op:replace\|delete,request}])` ≤128 items, one namespace | `net.admin` | `plugin_control_net.go:187-297,1385-1600`, `plugin_control_net_batch.go:47-260` |
| timer (4) | `setTimeout(name,delayMs,payload?)`, `setInterval(name,delayMs,payload?)` (10 ms..24 h, payload ≤16 KiB, ≤64 timers), `clear(name)`, `list()` | `timer` | `plugin_control_runtime.go:39-43,3902-3934,4734-4757` |
| worker (4) | M: `worker.call(name,handler,payload)` (native: runs on the main instance), `worker.dispatch(name,handler,payload)` -> `{queued,worker,handler}` (native: separate instance, ≤16 workers); `worker.list()`, `worker.stats()` | `worker` | `plugin_control_runtime.go:3936-3994` |
| events (6) | R: `events.subscribe(spec)`; `publish(topic "plugin.<self>.*", payload ≤64 KiB, {schema_version}?)` -> `{matched,enqueued,persisted?,deferred?,dropped,rejected}`; `stats()` (registration+runtime); `deadLetters({limit ≤100 (50)}?)`; `retry(deliveryId)`; `discard(deliveryId)` -> bool | `event` (+`worker`) | `plugin_control_events.go:175-336` |
| metrics (5) | `counter(name,delta?,labels?)`, `gauge(name,value,labels?)`, `delete(name,labels?)`, `clear()`, `list()` (64 names, 256 series, 8 labels, 128-byte values) | `metrics` | `plugin_control_metrics.go:17-120` |
| crypto (3) | `md5(...values)` W -> hex; `randomBytes(n 1..1024)` W -> hex; `sha256File(path)` (registration+runtime, rooted in plugin dir, ≤16 MiB) | `crypto` | `plugin_control_runtime.go:4125-4195` |
| secret (3) | `get(key)`, `set(key,value ≤2 MiB)` (≤128 keys), `delete(key)` | `secret` | `plugin_control_runtime.go:4230-4285` |
| blob (10) | `begin({key,expected_bytes?,sha256?})`, `write({upload_id,offset,payload_hex ≤1 MiB})`, `commit({upload_id})`, `abort({upload_id})`, `put({key,payload_hex ≤1 MiB,sha256?})`, `read({key,offset,max_bytes})`, `stat({key})`, `list({after,limit}?)`, `delete({key})`, `verify({key})` | `blob` | `plugin_control_blob_api.go:12-238`, `plugin_blob_store.go:21-32` |
| process (11) | `exec({command,args≤128,stdin?,timeout_ms ≤15000 (5000)})` -> `{stdout,stderr,exit_code,timed_out,cancelled,truncated}`; M: `start/status/stop/restart/list/logs`, `binaryInstall/binaryStatus/binarySelect/binaryRemove` (section 7) | `exec` | `plugin_control_exec.go:43`, `plugin_control_process.go:201-289`, `plugin_process_binaries.go:837-888` |
| log (4) | `info/warn/error/debug(message, fields?)` (all phases, ≤4096 bytes) | none | `plugin_control_runtime.go:4286-4304` |

### 5.3 Global limits

| Limit | Value | Source |
|---|---|---|
| handler timeout | 20 s | `plugin_control_runtime.go:33` |
| queue/lock timeout | 22 s | `plugin_control_runtime.go:44` |
| control VM queue / worker VM queue | 64 / 64 | `:45-46` |
| workers per plugin | 16 | `:47` |
| worker payload / pending requests / pending bytes | 1 MiB / 256 / 16 MiB | `:48-50` |
| runtime_query result | 64 KiB | `:51` |
| upgrade snapshot | 256 KiB | `:52` |
| nested events | 16 | `:54` |
| host calls per handler | 4096 | `plugin_host_protocol.go:20` |
| JSON depth / key length | 64 / 1024 | `plugin_host_protocol.go:21,145` |
| error text | 16 KiB | `plugin_host_protocol.go:19` |
| request / response frame | 20 MiB / 72 MiB | `plugin_host_protocol.go:17-18` |

### 5.4 Events (`plugin_control_events.go`)

* System topics: `net.link, net.addr, net.neigh, net.route, net.rule,
  net.offload, process.state, resource.changed, plugin.lifecycle`; custom
  topics `plugin.<id>.*` may only be published by `<id>` (`:19-53,200-237`).
  Other plugins' topics need `event_access`.
* Net events need `net.admin` and `link.read` on the interface (all
  interfaces of a multipath route); `net.rule` follows `rule.write`. Lost
  events produce `{"operation":"resync","reason":..}` on the subscribed net
  topic (`pluginEventNetResync`, `:49-51`).
* `process.state` payload `{id,state,pid,starts,exit_code,started_at}` to the
  owning plugin (`plugin_control_process.go:47-50`, `plugin_control_runtime.go:433-435`).
* Volatile: per-subscription bounded channel, publisher never blocks,
  overflow counts `dropped`. Native delivery batches ≤64 events per MSG.
* Durable: written to `plugin_event_deliveries` before delivery; per
  subscription ordered; retry with exponential backoff from
  `retry_delay_ms`; dead after `max_attempts`; quotas 2048/plugin,
  16384 global; poll 250 ms, recovery scan 30 s (`:30-40`). Dead letters
  are listed/retried/discarded by plugins (own only) and by admins
  (`/api/plugin-event-dead-letters[/retry|/discard]`, `api.go:426-434`).
* Schemas: Draft 2020-12 via `santhosh-tekuri/jsonschema/v6`, no external
  refs, format assertion on (`plugin_schema.go:94-137`).

### 5.5 Timers

Host-owned, in memory only (lost on daemon restart; plugins re-arm in
`onReconcile`). Operations are journaled per handler and committed after it
(`plugin_host_broker.go:95-146`). Kinds `timeout`/`interval`; key
`(plugin, name)` with a generation.

### 5.6 Resources, schemas, migrations, transactions

* Storage: `plugin_records(plugin_id, resource_id, record_key, data_json,
  enabled, revision, created_at, updated_at)`; KV uses resource `__kv`,
  secrets `__secret`, operations `$operations`. Other plugin tables:
  `plugin_states, plugin_runtime_status, plugin_resource_schemas,
  plugin_resource_migrations, plugin_owned_resources,
  plugin_net_transactions, plugin_event_deliveries, plugin_operations,
  plugin_audit_logs, plugin_logs` (`internal/store/db.go:293-459`).
* Schema digests: `sha256(Go json.Marshal(decoded schema))` — Go map key
  order, HTML escaping, numbers kept as literal text (`plugin_schema.go:32-71`).
  Stored digests are compared on every load; a change without a version bump
  is an error, a version bump triggers `onResourceMigrate`
  (`plugin_resource_schema.go`, `plugin_resource_migration.go`, max 16 MiB of
  JSON per migration).
* `secret_fields`: AES-256-GCM envelopes `{"$veer_secret":{"v":1,"kid":..,
  "nonce":..,"ciphertext":..}}`, AAD = `"veer-plugin-secret-v1\0" + plugin +
  "\0" + resource + "\0" + key + "\0" + path`; key ID = hex(sha256(key)[:16]);
  keyring file `<db path>.veer-secrets.key` (`{version,active_key,keys{},
  updated_at}`, ≤8 keys) (`plugin_secrets.go:24-49,269-378`). HTTP/UI
  responses replace secrets with `__redacted__`.
* Resource migration transaction: one ID per pass or package install; every
  record written in it is journaled (`plugin_resource_migrations`) and
  restored on rollback.

### 5.7 Network ownership journal (leases)

* `plugin_owned_resources(resource_type, resource_key, plugin_id,
  metadata_json)`; types `net.link, net.link.state, net.link.offload,
  net.addr, net.route, net.rule, net.neigh, net.tuntap, net.namespace`
  (`plugin_resource_ownership.go:16-26,1597-1606`); Rust adds
  `net.link.qdisc` (`net.qdisc.replace`, not in Go).
* Persisted keys (must be reproduced exactly): scoped key = `<ns>/<key>`
  unless ns is `host` (`:138-145`); route `dst|table|metric` (table 0 ->
  254), rule `family|priority|table|src|dst|mark|mask|has_mask|iif|oif|invert`,
  neigh `interface|ip|vlan` (`:545-548,724-728,782-785`).
* Claims record boot ID, namespace identity, ifindex, MAC and the original
  values; identity or boot mismatch drops the claim without touching the
  device. `peer_internal` hides veth peers from user interface lists.
* Route/rule/neigh writes go through `plugin_net_transactions` with a journal
  (version 2: `{version, boot_id, entries[{resolved, link_identities,
  present, resource_type, resource_key, lease_before, namespace_identity,
  route_request|rule_request|neigh_request, *_original}]}`, ≤2 MiB) that is
  replayed newest first on start and before every reconcile
  (`plugin_control_net_journal.go:17-62`, `plugin_control_runtime.go:490`).
* Deactivation/uninstall restore leases in dependency order
  (`cleanupPluginOwnedResources`, `plugin_resource_ownership.go:1612`).

### 5.8 Metrics, logs, audit, health

Logs: ring of 500 entries per plugin, 100/s rate limit, fields ≤8 KiB,
persisted to `plugin_logs` in batches of 64 every 250 ms (queue 2048)
(`plugin_control_logs.go:17-24`, `plugin_control_log_persistence.go:14-19`);
served at `/api/plugins/<id>/logs`. Metrics are in memory and appear in
`runtime.metrics`. Audit rows (`recordPluginAudit`) are written for process
operations, package/trust/repository changes, dead-letter admin actions.

## 6. Plugin dataplane

* `ebpf.loadObject` only declares objects; the kernel runtime loads them
  with `cilium/ebpf` during the dataplane reconcile, after validating path,
  size (≤16 MiB), sha256, ELF, sections and program types, and budgeting map
  memory (`plugin_object.go`, `plugin_dataplane_linux.go`,
  `plugin_resource_limits.go`).
* Engines: TC pipeline (`kernel_plugin_pipeline_linux.go`), XDP dispatcher
  (`kernel_plugin_xdp_linux.go`), XDP-to-TC fallback/egress
  (`kernel_plugin_xdp_tc_fallback_linux.go`), netfilter `bpf_link`s
  (`kernel_plugin_netfilter_linux.go`).
* TC ABI 2 (plugin-visible, fixed): shared prog array `tc_prog_chain_v4`
  with 111 entries; continue slots pre_forward 8, post_lookup 9, pre_reply
  27, post_reply 28, post_apply 77, reply_apply 78
  (`plugins/include/veer_plugin_helpers.h:167-181`). Hooks live in the
  host-private `tc_plugin_hooks_v4`, slot
  `bank*192 + stage*32 + position` (stage capacity 32, 6 stages, 2 banks,
  384 slots) with stages pre_forward 0, post_lookup 1, post_apply 2,
  pre_reply 3, post_reply 4, reply_apply 5; slots 10-25, 29-76 and 79-110 of
  the shared chain stay reserved so the plugin-visible layout keeps ABI 2
  (`kernel_runtime_linux.go:118-131`). `tc_plugin_config_v4`
  key 0 = header (active bank), keys 1/2 = bank configs
  (`kernel_plugin_pipeline_linux.go:33-67`); interface masks keyed
  `{ifindex, bank, attach}`.
* Limits: per interface and attach point 8 hooks per stage, 14 per
  direction; 32 per stage host-wide; core priority 1000 (equal rejected)
  (`plugin_runtime.go:49-61`). Admission is per plugin, running plugins
  first.
* XDP: shared `xdp_prog_chain` with 24 entries, continue slot 7; hooks in
  `xdp_plugin_hooks` at `bank*32 + position`; config key 0 header, 1/2
  banks; dispatcher object embedded (`ebpf/plugin-xdp-dispatcher-bpf.o`);
  driver mode first, generic fallback (`xdp_generic`), `tc_fallback` at TC
  ingress (tcx head or cls_bpf prio 1-8), `tc_egress` at TC egress
  (`kernel_plugin_xdp_linux.go:27-55`).
* Netfilter: per `namespace/family/hook/phase` ≤8 hooks, 64 groups
  (`plugin_runtime.go:60-61`).
* Packet metadata ABI 1: 16 local slots per object, 32 namespaces, 64-byte
  payload, host-managed binding map `tc_packet_meta_bindings_v1`
  (`plugin_runtime.go:101-103`).
* Ring buffers: push readers per `ring_subscriptions` (pending bytes ≤16 MiB
  per plugin, read retry 100 ms..5 s) delivered as `worker` events; pull via
  `ebpf.ringRead` clones the map FD per call. No map FD ever reaches the
  worker (`plugin_control_ring.go:18-30`).
* Hook bindings: hooks with `binding_required` attach only where an enabled
  `hook_bindings` record lists interfaces (`applyPluginHookBindingsFromDB`,
  `plugin_hook_bindings.go`).
* kfuncs features exposed to plugins: `dataplane.kfuncs.handoff.v1`,
  `dataplane.kfuncs.handoff_ingress.v1`, `dataplane.kfuncs.wan.v1`, available
  only when the optional `veer_kfuncs` module is loaded
  (`plugin_host_preflight.go:24-26`); they can flip at run time (2.6).
* `state_maps`: `preserve`/`migrate` maps are reused across object reloads
  when spec and schema match; migration runs `onEBPFStateMigrate` in batches
  (≤65536 batches, 5 min total, 1..256 records per non-final batch).

## 7. Managed processes and the keeper

### 7.1 `process.*` (`plugin_control_process.go`)

* Require `exec`, `plugins_remote_install_enabled=false`, Linux, main
  instance, unexpired deadline (`:178-199`).
* `start({id ^[a-z][a-z0-9_-]{0,31}$, command (absolute), args ≤128, stdin,
  config ≤1 MiB, restart never|on-failure, max_restarts 0..10,
  stop_timeout_ms 1..3000 (1000)})` decoded strictly; `{config}` in args ->
  `<private dir>/config` (0600). Limits 8 per plugin, 32 global (`:378-447`).
* Fingerprint = `sha256(Go json.Marshal(pluginProcessRequest))` after
  normalisation (`:26-35,373-376`): field order `id, command, args, stdin,
  config, restart, max_restarts, stop_timeout_ms`; `args` absent -> `null`;
  Go HTML escaping. Same generation + same fingerprint = idempotent;
  otherwise error until stopped.
* Status `{id,state,pid,starts,exit_code,started_at(ms)}`; states
  `starting, running, restarting, backoff, exited, stopped, failed`. Restart
  backoff 1,2,4,8,16 s; budget reset after 10 min of stable run
  (`:22,327-335`). `logs` -> `{stdout,stderr,truncated}` (64 KiB tails).
* `process.binary*`: downloads into
  `<plugins_dir>.veer-state/cores/<plugin>/<id>/<os>-<arch>/<version>/`
  (HTTPS only, ELF arch check, 256 MiB caps) (`plugin_process_binaries.go`).

### 7.2 Keeper launch (`plugin_process_keeper_linux.go:33-93`)

Executable = the plugin worker binary (same resolution as 4.2), argv
`["veer-process-keeper"]`, env `PATH=/usr/sbin:/usr/bin:/sbin:/bin LANG=C
LC_ALL=C` (`plugin_control_exec_linux.go:10-12`), cwd `/`, fd 3 = socketpair
end, `Setpgid` (no parent-death signal on the keeper itself; it watches fd
3). The keeper is placed in its cgroup
`<root>/veer-plugins-<pid>/managed-<hex(sha256("owner/id")[:24])>` **before**
`start` is sent, so the program inherits the limits.

### 7.3 Keeper protocol (`plugin_process_keeper.go:18-49`, `keeper_proto.rs`)

One JSON object per line, ≤4 MiB per line; every message has
`"version":1`; byte fields are standard base64 with padding; Go encodes
`code` always and the rest `omitempty`.

| Message | Fields |
|---|---|
| op `start` (D->K) | `command, args, env, dir, stdin` |
| op `stop` (D->K) | `timeout_ms` (TERM, then KILL of the group) |
| op `detach` (D->K) | `name` (`veer-keeper-<32 hex>`), `token` (64 hex), `timeout_ms` (90000) |
| op `attach` (successor->K, on the abstract socket) | `token` (attach line ≤4096 bytes) |
| event `started` | `pid, started_at` (Unix ms) |
| event `error` | `error` |
| event `output` | `stream` (`stdout`\|`stderr`), `data` |
| event `detached` | ack within 1 s |
| event `attached` | `pid, started_at, running, code, stdout, stderr, truncated` (64 KiB tails) |
| event `exited` | `code` |

Timeouts: start 10 s, stop grace 2 s, write 2 s, adoption wait 90 s
(`plugin_process_keeper.go:20-24`). Keeper side: 8 pending attach candidates,
same-UID peers only (`SO_PEERCRED`), constant-time token compare, output
queue 1024 lines/8 MiB (`keeper.rs:33-50`, `keeper_proto.rs:222-227`).

### 7.4 Handoff across hot restart (`plugin_process_handoff_linux.go`)

Predecessor (`procmgr.go:4870-4881`, before closing the control runtime):

1. For each running process (sorted keys): `detach` with a random name and
   token; mark handed off.
2. Write `<metadata root>/plugin-processes/handoff.json` (dir 0700, file
   0600, atomic rename): `{format_version:1, owner_pid, created_at,
   processes[{owner,id,fingerprint(hex),command,restart,max_restarts,
   stop_timeout_ms,starts,started_at,keeper_pid,keeper_start_ticks,socket,
   token,limit_owner,restarts}]}` (`:36-61,164-201`). `<metadata root>` is
   `$VEER_RUNTIME_STATE_DIR` (or the legacy env), else
   `<dir of hot-restart marker>/.kernel-state`, else `<exe dir>/.kernel-state`
   (`kernel_runtime_hotrestart_linux.go:517-528`).
3. After closing: move each keeper tree into
   `<delegated root>/veer-handoff/<limit_owner>`, remove
   `veer-plugins-<pid>`, write `-memory -pids -cpu` to the root's
   `cgroup.subtree_control` so systemd can place the new main process; on
   failure kill all handed-off processes and delete the file (`:203-288`).

Successor (`newPluginProcessRegistry` -> `adoptHandedOffProcesses`, `:328-456`):
read and delete the file (must be a regular 0600 file owned by the euid,
≤1 MiB, ≤32 processes); validate patterns; check `keeper_start_ticks`
(`/proc/<pid>/stat`); dial `@<socket>`, send `attach`, expect `attached`
within 5 s with `running=true`; re-apply limits (move tree into the new
`veer-plugins-<pid>/managed-*`, remove the handoff leaf); keep the process
unclaimed for 2 min. A `process.start` with the same fingerprint claims it
(keeping PID, start time, `starts`, restart budget); a different spec stops
it and starts fresh; unclaimed processes are stopped. `process.restart` is
refused while unclaimed.

Compatibility obligation: the Rust binary must still accept
`veer --plugin-process-keeper` (it execs the worker binary as
`veer-process-keeper`, `plugin_process_keeper_linux.go:247-258`, `run.go:73`)
for older daemons that start keepers from their executable path.

### 7.5 cgroups (`plugin_host_sandbox_linux.go:23-188`)

Controllers `memory pids cpu`. If the delegated root lacks them, every
process in it must descend from Veer; Veer moves itself and its children to
`<root>/veer-main-<pid>` and enables the controllers. Parent
`veer-plugins-<pid>` gets global `memory.max`/`pids.max`; leaves get
`memory.max`, `pids.max`, `cpu.max "<pct*1000> 100000"`, `memory.oom.group`.
Orphan `veer-plugins-*` and `veer-main-*` of dead PIDs are removed.
`plugins_min_sandbox_level` (`none|minimal|partial|full`, default `full`)
decides whether missing cgroups fail `process.start`.

## 8. Packages and supply chain

### 8.1 State layout

`<plugins_dir>.veer-state/` (`plugin_package_types.go:14`) with
`staging/, history/, transactions/, batches/, probation/,
probation-groups/, provenance/, trust/, trust-rotations/, repositories/,
repository-policies/, blobs/, blob-uploads/, cores/`. All JSON written
atomically with `MarshalIndent` (2 spaces).

### 8.2 Archives and signatures

* Archive: deterministic `tar.gz`, ≤32 MiB compressed, ≤128 MiB extracted,
  ≤16 MiB per entry, ≤2048 entries, strict names (`plugin_package_types.go:6-10`,
  `plugin_package_archive.go`).
* `.veerpkg`: a ZIP (magic `PK`) with exactly `package.tar.gz` and
  `signature.json` (stored), signature JSON
  `{version:2, signer_id, public_key, archive_sha256, signature, created_at}`
  ≤16 KiB (`plugin_package_container.go:18-33`).
* Signature: Ed25519 over `"veer-plugin-package-v2\0" || sha256(archive)`;
  key and signature accepted as base64, raw base64 or hex; signer ID =
  hex(sha256(pubkey)[:16]) (`plugin_package_trust.go:536-628`). Keys from
  `veer plugin keygen` are PKCS#8 PEM, 0600.
* Trust store: `trust/<signer_id>.json` `{id,name,public_key,status
  active|revoked,created_at,revoked_at,replaced_by,scope{plugin_ids,
  permissions,permissions_restricted,execution_tiers,stabilities}}`
  (`plugin_package_types.go:203-227`); never deleted, revocation and
  rotation are journaled (`plugin_package_trust_rotation.go`).

### 8.3 Stage, apply, batch, rollback, uninstall

* `POST /api/plugin-packages/stage[?defer_relationships=true]` (admin) ->
  `PluginPackageStage` (`plugin_package_types.go:40-81`): extracts, loads,
  registers and validates the candidate (including host preflight of
  required features), computes `privilege_digest`, `privilege_additions`,
  `runtime_surface_digest`, publisher status
  (`none|unknown|trusted|revoked|scope_mismatch`), execution tier
  (`control|dataplane`). Stages expire after 24 h; ≤32 staged
  (`plugin_package_quota.go`).
* Apply `{stage_id, approved_privilege_digest, approve_unsigned,
  approve_publisher, remember_publisher}`: source approval rules in
  `plugin_package_publisher.go:25-51` (`trust_source` `tuf`/`history` need no
  signature; unsigned requires `plugins_require_signed_packages=false` plus
  `approve_unsigned`). The install transaction (`transactions/<id>.json`,
  phases journaled) moves the old dir aside, installs, opens a resource
  migration, applies the runtime change, then writes history (≤10 per
  plugin) or rolls back (`plugin_package_apply.go:14-320`). Recovery of
  interrupted transactions runs at start (`:454-545`).
* Batch: ≤16 stages, one transaction in `batches/<id>`, one reconcile,
  probation group (`plugin_package_batch.go`).
* Rollback prepares a stage from history; uninstall `{plugin_id, force,
  purge_data}` restores owned network resources first.
* Quotas: ≤128 installed, ≤32 staged, 2048 MiB total; oldest unprotected
  history pruned first.

### 8.4 Probation (`plugin_package_probation.go`)

Record per plugin `probation/<id>.json` (`plugin_package_types.go:144-160`):
10 min once the plugin is running; fails on ≥3 instance restarts above the
baseline, a fatal control error (timeout, OOM, protocol), or 3 unclean daemon
starts (`clean_shutdown` written at shutdown, `procmgr.go:4854`). Failure
restores the previous history or disables a first install. Checked every
5 s. Groups (`probation-groups/<id>.json`) recover all members atomically
with backoff 1,2,4,8 min.

### 8.5 Repositories (TUF)

* Library: `github.com/theupdateframework/go-tuf/v2` (`metadata`,
  `trustedmetadata`, `updater`, `config`); `github.com/sigstore/sigstore`
  only as the Ed25519 signer for the publisher CLI
  (`plugin_repository.go:22-25`, `plugin_repository_cli.go:24,1250`). There
  is no Fulcio/Rekor/cosign verification.
* Trust root: the admin supplies the raw `root.json` (≤512 KiB, unexpired,
  version ≥1) with HTTPS `metadata_url` and `targets_url`; stored as
  `repositories/<id>/root.json` + `repository.json`
  (`plugin_repository.go:30-105`).
* Targets carry custom metadata `{format_version:1, kind:"veer-plugin",
  plugin_id, name, description, version, channel stable|preview, stability,
  compatibility, dependencies, conflicts, revoked, revocation_reason}`
  (`plugin_repository.go:479-575`); ≤4096 targets, 4 MiB catalog, 30 s HTTP
  timeout (`plugin_repository_types.go:6-14`).
* Background refresh every `plugins_repository_refresh_minutes` (360)
  only when plugins and remote install are enabled; refresh never
  downloads targets. Per-plugin policies: repository, channel, exact pin,
  hold (`plugin_repository_policy.go`).
* Publisher workspace (`veer plugin repository ...`): root 365 d, targets
  30 d, snapshot 7 d, timestamp 1 d expiries, cross-process lock, journaled
  publish/rotation (`plugin_repository_cli.go:33-36`).

### 8.6 Secrets, provenance, audit, backup

* `/api/plugin-secrets` rotates the keyring (5.6).
* Provenance per plugin (`provenance/`), exposed at
  `/api/plugin-packages/provenance`.
* `veer plugin backup` (SQLite `VACUUM INTO` + keyring + plugins dir +
  state, per-file SHA256 manifest `backup.json`, ≤32768 entries) and
  `restore` (staged, applied at next start before SQLite opens, journal
  `<db>.veer-restore.json`; `--status|--retry|--cancel`)
  (`plugin_state_backup.go:21-40`, `plugin_state_restore.go:24-45`).

### 8.7 Policy switches (`config.go:45-65`)

`plugin_admin_token` (header `X-Veer-Plugin-Admin`, must differ from the web
token, `api.go:802`), `plugins_enabled`, `plugins_dataplane_enabled`,
`plugins_min_sandbox_level`, `plugins_require_signed_packages` (default
true), `plugins_remote_install_enabled` (default false; when true `exec` and
`process.*` are disabled), `plugins_dir`, `plugins_max_installed`,
`plugins_max_staged`, `plugins_storage_limit_mb`,
`plugins_repository_refresh_minutes`, `plugins_resource_limits`.

## 9. Other external surfaces

* HTTP (`api.go:321-450`): `/api/plugins` (catalog), `/api/plugins/reload`,
  `/api/plugins/<id>/{state,resources[/<res>[/<key>]],actions/<action>,logs,assets/<path>}`
  (`api_plugin_data.go:92-110`), `/api/plugin-sdk-contract`,
  `/api/plugin-packages/{stage,apply,apply-batch,history,provenance,probations,probation-groups,rollback,uninstall}`,
  `/api/plugin-trust`, `/api/plugin-repositories[/catalog|/refresh|/stage|/plan|/updates]`,
  `/api/plugin-repository-policies`, `/api/plugin-audit`,
  `/api/plugin-event-dead-letters[/retry|/discard]`, `/api/plugin-secrets`,
  `/api/plugin-admin/status`. Mutating endpoints use the plugin admin
  middleware.
* CLI `veer plugin <init|lint|test|contract|build|pack|backup|restore|keygen|sign|verify|repository|preflight>`
  (`plugin_package_cli.go:55-81`); `repository <init|add|revoke|publish|rotate-key|status>`
  (`plugin_repository_cli.go:91-103`). `preflight --json` is consumed by
  `deploy.sh:1127-1150`: report `{verdict ok|blocked, config,
  plugins_enabled, plugins_dir, host_triple, worker, notes,
  plugins[{id,version,dir,status ok|blocked|warning,problem
  control_script|no_library|no_worker|catalog_error,reason}]}`
  (`plugin_preflight.go:21-58`).

## 10. Hot restart: what a Rust successor must accept from the Go daemon

| State | Predecessor action | Successor action | Source |
|---|---|---|---|
| plugin workers | killed (pdeathsig / SHUTDOWN) | spawn new; RECONCILE via the startup pass | 1, 4.2 |
| managed processes | detach keepers, `handoff.json`, cgroup leaves | adopt, claim by fingerprint within 2 min | 7.4 |
| preserved state maps | pinned under `<bpf state>/hot-restart/plugin-maps/` as `map-<hex(sha256(plugin\0object\0map\0)[:20])>` with metadata `{format_version:1, owner_pid, owner_start_ticks, objects[{plugin_id,object_id,object_sha256,state_maps,maps[{name,pin,descriptor}]}]}` | offered as "previous object" to loaders; pins released after the startup reconcile (`run.go:182`) | `plugin_map_handoff_linux.go:20-110,321` |
| XDP dispatcher | left attached; `xdp_prog_chain` and `xdp_plugin_hooks` pinned; metadata lists XDP attachments (ifindex, flags, program ID) and TC fallback/egress positions; needs Linux ≥5.7 | build new chain, `XDP_FLAGS_REPLACE` by program ID, replace TC programs in place, release pins | `kernel_plugin_xdp_linux.go:1683-1720` |
| TC pipeline | shared with the core hot restart (other document) | | `kernel_runtime_hotrestart_linux.go` |
| timers, volatile events, sockets, blob uploads | lost | plugins re-arm in `onReconcile` | 5.5 |
| durable events, operations, leases, net journal, resources | in SQLite | replayed / resumed | 5.4-5.7 |
| probation records | `clean_shutdown` marked | unclean-start counting | 8.4 |

## 11. Riskiest contracts to reproduce

1. **Managed-process handoff and claim** (7.4): abstract-socket attach to
   keepers started by Go, `handoff.json` format, cgroup v2 controller
   juggling (`veer-handoff` leaves, `subtree_control`, `veer-main-<pid>`),
   start-tick identity checks, and the claim fingerprint, which is
   `sha256` of *Go's* `json.Marshal` of the request struct (field order,
   `null` vs `[]`, HTML escaping). A mismatch silently restarts sing-box /
   mihomo on every Go -> Rust upgrade.
2. **Host-call semantics through `hostvalue`** (5.1): JS-style coercion of
   native JSON arguments, arity overloads, 4096-call cap, strict
   `DisallowUnknownFields` decoding with Go's error texts, phase and
   permission ordering, the exact result shapes of 176 methods. The SDK and
   plugins depend on the shapes; plugins parse some error texts.
3. **Persisted canonical forms**: schema digests (Go `json.Marshal` of
   decoded documents), lease keys (route/rule/neigh formats), net journal v2,
   secret envelopes and AAD, SDK contract byte layout and digest. Any drift
   invalidates stored state on first start of the Rust daemon.
4. **Mutation gate / reconcile / migration-transaction interplay** (3.6, 3.7):
   ordering of registration, deactivation, reconcile, dataplane, eBPF state
   migration and post-dataplane replay, the non-reentrant gate, upgrade
   leases, and rollback on any issue. Subtle deadlocks and
   `plugin resource migration is pending` regressions are likely.
5. **Worker protocol edge cases** (4.3-4.8): per-instance sockets created
   with `SCM_RIGHTS`, ref/deadline semantics, demotion and whole-worker
   restart on timeout, ESHUTDOWN "restart required" retry, restart
   accounting that feeds package probation, the memfd/embedded worker that
   also serves as the keeper.

## 12. Discrepancies and UNSURE items

* `docs/PLUGIN.md` shows `pipeline_attach` entries with `before`, `after`,
  `packet_metadata`, but `pluginControlPipelineAttachment` lacks those
  fields and decoding is strict, so they fail with an unknown-field error
  (`plugin_control_runtime.go:2947-2960,3073-3083`). Ordering and metadata
  are only available through `hooks.attach`.
* `docs/PLUGIN.md` shows `net.socket.watch({handle, handler})`; the code
  requires a `worker` field too (`plugin_control_socket_api.go:236`).
* SDK contract version is 20, not 19 as the design doc says
  (`plugin_sdk_contract.go:14`).
* UNSURE: exact `hostvalue.ToValue` handling of integral float64 (int vs
  float value) and its effect on `String()` of numbers in error texts; see
  `internal/hostvalue/value.go:448-454,576-590`.
* UNSURE: argument shapes of `plugins.services.list/resolve` results,
  `metrics.list`, `worker.list`, `net.namespace.*` and `net.tuntap.*`
  results were taken from field names, not from full reads.
* UNSURE: whether any path other than a later reconcile re-sends
  `onReconcile` to plugins whose shared worker was restarted because of a
  neighbour; none found in `plugin_native_engine.go`.
* UNSURE: object validation and kernel loading internals
  (`plugin_object.go`, `plugin_dataplane_linux.go`,
  `kernel_plugin_*_linux.go`) were inventoried at the level of limits and
  layouts only; the kernel/dataplane inventory should cover them in depth.
