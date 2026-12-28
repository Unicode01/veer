# Veer Plugin Development Guide

English | [简体中文](PLUGIN.zh-CN.md)

The repository's `plugins/` directory holds the runtime plugins maintained with the project. Veer keeps external plugins off by default; after `plugins_enabled=true` is set by hand it scans `plugins/<plugin_id>/`, with one subdirectory per plugin.

Plugins are native code: the control plane is a shared library that implements a C ABI ([`sdk/native/include/veer_plugin.h`](../sdk/native/include/veer_plugin.h)) and is loaded by the plugin worker process; the dataplane is an eBPF object. The repository has a Rust SDK ([`sdk/native/rust/veer-plugin`](../sdk/native/rust/veer-plugin)), and all plugins maintained in the repository are written with it.

## Quick start

AI coding models start with [PLUGIN-AI.md](PLUGIN-AI.md): one short page with the choice of the mechanism, a skeleton, the rules and the checks. This document is the reference behind it.

Veer supports three kinds of plugins, `control`, `pipeline` and `ui`: `control` is for control plane logic, `pipeline` loads an eBPF dataplane on top of the control plane, and `ui` registers WebUI pages with their resources or actions.

A control plugin from creation to an installable package:

```text
veer plugin init --id my_plugin --kind control --directory ./my_plugin --sdk-crate <SDK>/sdk/native/rust/veer-plugin
cargo test --manifest-path ./my_plugin/Cargo.toml
bash <SDK>/sdk/native/build-plugin.sh ./my_plugin
veer plugin test --source ./my_plugin --format text
veer plugin pack --source ./my_plugin
```

`<SDK>` is the root of the source repository, or `veer-plugin-sdk/` from the unpacked `veer-plugin-sdk.tar.gz`; `--sdk-crate` (and `--sdk-include` of a `pipeline` plugin) can be left out when running in `<SDK>`. `build-plugin.sh` compiles the library for the targets listed in the manifest's `control.library` (`x86_64-linux-gnu`, `x86_64-linux-musl`, `aarch64-linux-gnu`, `aarch64-linux-musl`): glibc builds have glibc 2.17 as their lower limit, musl builds link musl dynamically, and both go through `cargo-zigbuild` (`pip install ziglang==0.15.2 cargo-zigbuild`, then `rustup target add` for the target). Without `cargo-zigbuild` only the host's own target can be built, with `cargo`; the wanted targets can also be listed at the end of the command.

UI plugins and dataplane plugins:

```text
veer plugin init --id my_ui --kind ui --directory ./my_ui
veer plugin init --id my_pipeline --kind pipeline --directory ./my_pipeline
veer plugin build --source ./my_pipeline --architectures all
veer plugin test --source ./my_pipeline --os linux --architecture amd64 --kernel 6.6.0 --format text
```

The generated plugin works as it is: `control` and `ui` apply a list of records and answer a query, `ui` with a page for it; `pipeline` binds an XDP hook with a TC fallback to the interfaces of a settings record and reads its counters. `veer plugin build` compiles only the eBPF objects; add `--force` explicitly to rebuild over existing output. The JSON result of `plugin init` returns `next_commands`, made for the type of the plugin. `lint/test` print JSON suited to automation by default; during development use `--format text` to see the result of each check. Repositories of external plugins can use the CI template `sdk/plugin/templates/plugin-ci.yml` and `sdk/plugin/ci/verify.sh` of the SDK directly; `VEER_PLUGIN_CFLAGS` adds flags for clang, such as `-mcpu=v1` for kernels before 5.12.

## Basic structure

A control plugin made by `plugin init`:

```text
my_plugin/
  plugin.json
  Cargo.toml
  src/lib.rs
  lib/<triple>/libmy_plugin.so   # output of build-plugin.sh; a package carries only these
  ui/index.html                  # optional
```

`plugin.json` is the whole static contract of the plugin: its identity, permissions, compatibility range, dependencies, the location of its library, and the runtime surface it registers (`control.register`):

```json
{
  "api_version": "v1",
  "id": "my_plugin",
  "name": "My Plugin",
  "version": "0.1.0",
  "kind": "control",
  "stability": "lab",
  "compatibility": {
    "runtime": ">=1.0.0 <2.0.0",
    "control_api_abi": 1,
    "features": ["control.native.v1"]
  },
  "control": {
    "library": {
      "x86_64-linux-gnu": {"path": "lib/x86_64-linux-gnu/libmy_plugin.so"},
      "aarch64-linux-gnu": {"path": "lib/aarch64-linux-gnu/libmy_plugin.so"}
    },
    "worker": "shared",
    "permissions": ["plugin.register", "resource", "ui"],
    "register": {
      "resources": [{
        "id": "profiles",
        "methods": ["list", "get", "create", "update", "delete"],
        "runtime_update": "plugin_reconcile",
        "max_records": 64,
        "max_record_bytes": 4096
      }],
      "actions": [{"id": "apply", "runtime_update": "plugin_reconcile"}],
      "ui": {
        "static_dir": "ui", "entry": "index.html", "page": "my_plugin", "page_title": "My Plugin",
        "resources": [{"resource": "profiles", "methods": ["list", "get", "create", "update"]}],
        "actions": ["apply"]
      }
    }
  }
}
```

- `control.library` gives the path of the library per target. `sha256` is optional: when declared it has to match; when not, the host computes the digest while it takes the applied snapshot and checks before loading that the library has not been replaced. When packaging, `scripts/package-plugins.sh` writes the digest for every target that was built and removes targets that were not. A plugin without `library` only registers its surface (a declarative plugin), and any event that needs a handler is an error.
- `control.worker` chooses the worker: `shared` (the default, one worker process together with other plugins) or `dedicated`. When a plugin in the shared worker crashes or times out, the host moves it to a worker of its own. After the shared worker has exited, a new worker and instances are started only at the next handler call, except for a plugin whose handler was cut off (the worker ended, or the handler timed out or panicked, during an action, a timer, an event, a wake or a resource apply): what the handler had stored stays and the timers it set are lost, so the host brings that plugin back and runs its reconcile the way described next, whichever worker it ran in. When a dedicated worker (declared, or given after a move) ends while the plugin is still enabled, the host brings the plugin back without waiting for the next call: whether the worker exited by itself (killed, crashed) or was stopped by the host because of a fault of the plugin (a handler, load or unload that timed out, too many host calls, a protocol error), the host writes one log line, starts a new worker and instance after 250 ms, and runs the plugin's reconcile as on activation (`onReconcile` and the `runtime_apply` resources); if the start or the reconcile fails, it tries again with the wait doubled (at most 30 seconds) until it succeeds or the plugin is disabled or uninstalled. For workers that end again and again within two minutes the wait doubles each time as well (250 ms, 500 ms … at most 30 seconds), and a successful restart does not make it fast again; after two quiet minutes it goes back to 250 ms. A worker that ends because of disabling, uninstalling, an update of the plugin library, a shutdown of the host or a hot restart does not take this path. Every restart is counted in `runtime.isolation.restart_count`.
- `control.upgrade_state: true` says that the plugin implements `onUpgradeSnapshot/onUpgradeRestore` (see below).
- Every key of `control.register` corresponds to one registration method, and every item is the object that method accepts: `capabilities` (`plugin.capabilities`), `virtual_interfaces`, `pipeline_nodes` (`pipeline.node`), `handoffs` (`pipeline.handoff`), `ebpf_objects` (`ebpf.loadObject`), `ring_subscriptions` (`ebpf.ringSubscribe`), `pipeline_attach` (`pipeline.attach`), `hooks` (`hooks.attach`), `resources` (`plugin.resource`), `actions` (`plugin.action`), `services` (`plugin.service`), `subscriptions` (`events.subscribe`) and `ui` (`ui.register`). The host registers them in this order, whether or not the library is loaded; registration parameters that the rest of this document describes in the form `plugin.resource({...})` are all written under the corresponding key.
- Any item can have `"when": {"feature": "...", "not_feature": "..."}` and is then registered only when the host's `available_features` meet the condition, for example to choose one of two eBPF objects by `dataplane.kfuncs.handoff.v1`.

A plugin's `version` must be a full SemVer; `compatibility.runtime`, `compatibility.kernel` and the versions of dependencies use SemVer constraints. Declare dependencies explicitly when other plugins are needed:

```json
{
  "compatibility": {
    "runtime": ">=1.0.0 <2.0.0",
    "control_api_abi": 1,
    "tc_pipeline_abi": 2,
    "os": ["linux"],
    "architectures": ["amd64", "arm64"],
    "kernel": ">=5.10.0",
    "features": ["control.native.v1", "dataplane.tc_pipeline.v2"]
  },
  "dependencies": [
    {"id": "wan_core", "version": ">=1.2.0 <2.0.0"},
    {"id": "optional_helper", "version": "^2.0.0", "optional": true}
  ],
  "conflicts": [
    {"id": "legacy_wan", "version": "<1.0.0"}
  ]
}
```

Before loading a plugin library or eBPF, Veer checks the host runtime, the control API ABI, the TC pipeline ABI, the operating system, architecture, kernel, features, dependency versions, disabled state, conflicts and circular dependencies. Required dependencies are registered and reconciled in topological order and deactivated in the reverse order; a missing optional dependency does not stop the plugin. At run time `plugin.host()` gives `runtime_version`, `control_api_abi`, `tc_pipeline_abi`, `os`, `arch`, `kernel_release`, `core_priority`, `features`, `available_features` and `feature_status`. `features` is the set of stable APIs the current Veer binary implements; only `available_features` says what the current kernel, permissions and system really make available, and `feature_status[name].reason` gives the reason when something is not. The manifest still has to declare hard dependencies; a branch at run time is no substitute. Native plugins, resource schemas, resource transactions, host network leases and batched network transactions are identified by the features `control.native.v1`, `control.resource_schema.v1`, `control.resource_transactions.v1`, `control.net_leases.v1` and `control.net_transactions.v1`.

`plugin.attachments()` returns the calling plugin's own dataplane attachment state, read only and without a permission. It can be called only in runtime handlers; during registration, migration and upgrade it is an error. The result is `{mode, attached, reason, error, attachments}`: `mode`, `reason` and `error` are the same as in the plugin's `runtime` in the catalog; when attaching the Dispatcher failed (another XDP program is already on the interface, for example) `attachments` is empty and the reason is in `error`, and hints such as a skipped interface that does not exist are in `reason`. Every item of `attachments` has `hook_id`, `engine`, `attach`, `stage`, `interface`, `program`, `status`, `error` and `xdp_mode`. The `xdp_mode` of an XDP hook is how that hook really runs on this interface: the `driver` or `generic` mode of the Dispatcher, or `tc` (it runs the hook's `tc_fallback` program, see "XDP dataplane plugins"); an XDP hook that declares `tc_egress` has another record per interface with `attach` set to `egress` and `xdp_mode` to `tc`; for other engines it is an empty string, and Netfilter hooks also have `namespace`, `family`, `netfilter_hook` and `phase`. The same feature, `control.attachment_status.v1`, also adds to `plugin.host()` the fields `kernel_engine_order` (the configured order of core engines) and `core_engine_pinned_to_tc` (whether the last core reconcile used only TC because there are runnable TC/XDP plugin hooks); when `kernel_engine_order[0] == "xdp"` and `core_engine_pinned_to_tc` is true, a plugin can tell the user that the XDP core went back to TC because of plugin hooks. Hosts other than Linux return an empty list, `["tc"]` and `false`.

`ebpf.monotonicMs()` returns `CLOCK_MONOTONIC` in milliseconds (possibly with decimals), the same clock as `bpf_ktime_get_ns() / 1e6` in eBPF programs, which makes it easy to compare ktime deadlines stored in maps; it needs no permission, can be used at run time and while dataplane state is migrated, and corresponds to the feature `ebpf.monotonic_clock.v1`. Hosts other than Linux do not have this clock; they return only a value that increases within the process, and the feature is marked unavailable.

`plugin.host().resource_limits` returns the plugin budgets the current host really uses. Before loading an object the host estimates the kernel memory from the number of programs and maps, the number of instructions, the map types, `max_entries` and the number of possible CPUs, and limits the maps per map, per plugin and globally at the same time; pinned maps it does not manage, Arena maps and StructOps maps are refused. The numbers of registered capabilities, resources, actions, hooks, objects and logical interfaces are limited as well. SQLite writes check the byte budgets per plugin and globally in the same transaction, and a schema migration that exceeds them is rolled back as a whole. The settings are together in `plugins_resource_limits`, and `resource_usage` in the catalog shows the estimated map memory that was admitted, the real size in the database and warnings about exceeded limits.

Staging a package adds requirements on the host automatically from the whole surface after registration: a TC hook requires a real `dataplane.tc_pipeline.v2`; an XDP hook requires `dataplane.xdp_pipeline.v1` (with `tc_fallback` also `dataplane.xdp_tc_fallback.v1`, with `tc_egress` also `dataplane.xdp_tc_egress.v1`); `state_maps` require `ebpf.map_state.v1`; the permissions `net.admin/net.l2/net.tcp/net.udp` trigger a preflight of netlink, AF_PACKET or sockets; `net.namespace/net.tuntap` also check for Linux namespaces and a provider of `/dev/net/tun`; and subscriptions to `net.*` events check the link/address/neighbor/route netlink subscriptions. The TC probe reuses the verifier/clsact detection, the XDP probe checks the program type, prog-arrays and the ability to list interfaces, and bounded map reads also check for ring buffer maps. When something is missing, the package is refused before the directories are switched, not with an error after installation.

For logical nodes the more explicit entries are recommended:

- `pipeline_nodes` (`pipeline.node({id, description})`): declares a node of the purely logical veer chain, without a Linux interface.
- `handoffs` (`pipeline.handoff({id, type, description})`): declares an adapter to the system, usually a bridge, veth, tun or the management of local routes.
- `pipeline_attach` (`pipeline.attach({direction, attach, priority, program, interfaces})`): declares which logical veer chain and which TC ingress/egress attach point an eBPF program belongs to; Veer arranges before and after the core and the tail call slots by the core priority. An entry can also declare with `policy` which fields of the policy record it writes (see "Policy record ABI v1"), and with `flow_cache: "new_flows"` that the hook only needs to see new connections (see "Hooks that only see new connections (`flow_cache`)").
- `virtual_interfaces` and `hooks` (`plugin.virtualInterface()`, `hooks.attach()`) are the low-level entries: `hooks` is for XDP and Netfilter, and for TC hooks with `before`, `after` or `packet_metadata`, which `pipeline_attach` does not have.

### How host APIs are called

This document describes host methods in the form `resources.set(resourceID, key, data, enabled, apply)`: a method name with dots and its JSON arguments in order. Plugins call them in handlers:

```rust
host.call("resources.set", json!(["profiles", "default", {"enabled": true}, true, true]))?;
let record = host.call("resources.get", json!(["profiles", "default"]))?; // a record or null
```

The return value is the JSON of the method's result (`null` for methods without one); when the host refuses a call (permission, phase, argument checks or a failure of the method itself) an error is returned, and its text is what this document calls the thrown error. All methods go through the same method table, the same permission checks and the same argument checks; the `Host` of the Rust SDK has typed wrappers for the common ones (`host.resources_get`, `host.kv_set` and so on). For the list of methods, the permission each one needs and the phases it can be called in, see `GET /api/plugin-sdk-contract` or [`sdk/plugin/api-contract.json`](../sdk/plugin/api-contract.json).

Methods that are only system calls, without state of the host behind them, are executed by the worker directly in the plugin's process and do not go over the connection to the host: `net.link.get`, `net.link.list` and `net.link.getOffloads` (in the host's network namespace), `net.l2.*`, `net.udp.*`, `net.icmp.ping` (in the host's network namespace), `crypto.md5`, `crypto.randomBytes` and the worker timers `timer.local.*`, as well as `ebpf.mapGet`/`ebpf.mapGetPerCPU` inside `onLocalTimer` (the list is in `worker_methods` of the contract; for the last two see "Worker timers" below). Their arguments, return values, error texts, permissions, phase limits and `net_access` checks are the same as in the host's implementation, and waiting is bounded by the handler's deadline in the same way; the discovery, authentication, LCP/IPCP and keepalive frames of a dialling plugin such as PPPoE are therefore sent and received entirely in the plugin's process. Queries that name another network namespace are still executed by the host, because those namespaces are registered by it. The other methods are executed through the host: storage and coordination between plugins (`resources`, `kv`, `secret`, `events`, `plugins.*` and so on), network changes (they need the host's register of owners, the lock across plugins and the journal for rolling back after a crash), reading and writing eBPF maps (a map belongs to an object that the host loaded and that an upgrade replaces; only maps the plugin gave to the worker with `ebpf.mapOpen` can be read locally inside `onLocalTimer`), `process.*` (managed processes and auditing), `net.socket.*` (the host reads and delivers the data as events), and `net.http`/`net.dns`. `timer.*` timers and events are delivered by the host as well, because the host arranges the serial execution and the context of handlers; periodic work that is purely local can use worker timers, which do not wake the host.

Registration methods (`plugin.*`, `pipeline.*`, `ebpf.loadObject`, `hooks.attach`, `ui.register`, `events.subscribe` and so on) are used only when the host registers by the manifest, and calls from handlers are refused; APIs with side effects such as `kv`, `resources`, `secret`, `blob`, `timer`, `worker`, `net.*` and `ebpf.mapPut/mapDelete/mapClear` can only be used in handlers.

## Control plane life cycle

The control plane never enters the TC/XDP hot path. Plugin libraries are loaded by a worker process (`veer-plugin-worker`, embedded in the veer binary and executed from a memory file at start; in `ps`/`top` the process is called `veer-plugins` and its command line is `veer-plugin-worker <group>`, for example `shared` or `dedicated:<plugin ID>`); every plugin has one instance in the worker, the instance keeps its state between handler calls, and the main control events of one plugin run one after another. The main Veer process holds the database, secrets, the ownership and change journal of network objects, and the eBPF objects: a worker holds no web token and no SQLite handle, and of eBPF maps only the handles the plugin opened with `ebpf.mapOpen`, which are only for lookups; read-only network queries and L2/UDP traffic are done by the worker with its own sockets (see above). A plugin can only call methods that its manifest authorizes and that exist in the contract.

A handler receives one message: the name of the handler (`onReconcile`, `onResourceApply`, `onAction`, `onTimer`, `onEvent`, the handler declared by an event subscription, and so on) and the context as JSON (`ctx.action`, `ctx.payload`, `ctx.resource`, `ctx.records`, `ctx.timer`, `ctx.event`/`ctx.events` and so on). For handlers a plugin does not handle it returns `Outcome::Unhandled`; return values are used for `runtime_query` actions, worker calls, upgrade snapshots and migration results. Event subscriptions are delivered in batches: at most 64 events at a time are in `ctx.events`, and `ctx.event` is the last of them; plugins should work through the batch to keep the cost per event low.

### Processes and fault boundaries

Between the worker and the main process there are bounded, length-prefixed frames, with limits on the size of a frame, 64 levels of JSON depth, 4096 host calls per event and 20 seconds of execution; JSON numbers are passed as IEEE doubles, so counters or identifiers above 2^53 that have to be exact should be decimal strings. The SDK catches a plugin panic at the ABI boundary and returns it as an error, and the instance is then rebuilt; a handler timeout, a worker crash or a protocol error ends the instance (a plugin in the shared worker is moved to a worker of its own), failed events are not replayed automatically, and the instance is rebuilt for later events with an exponential backoff from 250 ms to 30 s. `runtime.isolation` reports the worker process that carries the instance (PID, RSS), the number of restarts and the backoff.

Every control handler has its own circuit breaker: after 5 runtime faults in a row it pauses for 1 second, doubled each time up to 1 minute, with only one recovery probe at a time. Only faults of the runtime itself count: a worker crash or panic, an execution timeout, a damaged frame or protocol. An error that a handler returns after running normally (a refused request, an unreachable upstream, an error of an external API) shows that the runtime is fine, so it counts as a completed call and does not open the breaker for this handler or for other calls that go through it. Plugins need not wrap business errors as successes to avoid the breaker. The state of the breaker is in `runtime.control_health` of the plugin view in the catalog.

Native plugins run in a worker process granted by the host, without a sandbox inside the process: the permissions, `net_access`, `resource_access` and so on of the manifest bind calls made through the host and methods the worker executes on the plugin's behalf; the checks in the worker guard against mistakes of a plugin and are not a security boundary, and system calls that the library makes itself are not bound by them. Install only plugin packages from a trusted source whose signature has been verified.

External processes managed by a plugin (`process.start` and so on) run in a cgroup v2 per plugin and are bound by `plugins_resource_limits`; with `plugins_min_sandbox_level=full` (the default) a process is not started when these limits cannot be set up, and old kernels or development environments can lower it to `partial`, `minimal` or `none`.

A systemd deployment keeps the read-only protection of the file system and the private temporary directory. Creating and deleting named network namespaces is done by the main process in a locked one-off thread that enters the host's mount namespace, so that a namespace is not mounted only in the private space of the service, where it would disappear when the service exits. The deployment names the host's mount namespace with `VEER_HOST_MOUNT_NAMESPACE=/proc/1/ns/mnt` and gives the main process the extra `CAP_SYS_PTRACE` needed to open this handle. When run directly from a shell of the host, the variable is not needed. With the whole plugin system off no worker is started, and the TC/XDP path per packet gets no extra branch or IPC.

Resource transactions, the installation of plugin packages and hot upgrades of instances give atomic commits and rollback on failure within what the host can control. Netlink changes, eBPF map writes, socket writes, L2/UDP sends and actions across plugins made in an ordinary handler cannot form a global transaction across the kernel and external peers; plugins must use an idempotent reconcile, clear ownership and compensating clean-up. When a handler returns an error, the timer changes it registered are still committed; on a timeout or an exit of the instance, the timer journal of that unfinished event is dropped. When a plugin writes one of its own `runtime_apply` resources in a handler and asks for it to be applied at once, the corresponding `onResourceApply` runs after the current handler has returned. Resources a plugin writes during a reconcile go into a journal that can be rolled back; until that round is committed or rolled back, other writers of these resources get `plugin resource migration is pending`. A reconcile started by the host itself (a retry after a failure, the self-healing of the dataplane) and actions, resource writes, enabling and disabling through the API exclude each other: the latter wait for the round to end, and while they run the host postpones its own reconcile. The installation of a package, a batch installation and the rollback from an observation period also wait for a running reconcile to end before they open their own resource migration transaction.

Veer watches the plugin source directory with inotify and, when something in it changes, checks it in a separate background task at most about 2 seconds later (every 2 seconds when it cannot be watched); overlapping scans are merged. While a file's identity, size, mtime and permissions have not changed its content hash is reused, and every 30 seconds the full content fingerprint is computed again, so a change of content that keeps size and mtime is found too. Adding or removing plugins, or changes to `plugin.json`, a plugin library, the UI or an eBPF object, only set `update_available`; candidate code is never loaded and the dataplane never rebuilt automatically. `veer plugin reload [ID...]` on the host copies a stable candidate snapshot, without the scan cache, and reconciles after the manifest, library, UI and objects have been checked. A restart of the service loads them too. When the checks or the switch at run time fail, the last applied snapshot stays.

At start Veer likewise first makes a private applied snapshot; when this fails, external control plane and dataplane plugins stay off and the catalog reports the error, and Veer never falls back to running from the source directory, which can change.

To keep state inside the instance across a plugin update, set `control.upgrade_state: true` and implement the transactional upgrade hooks:

```rust
"onUpgradeSnapshot" => Ok(Outcome::Value(json!({"sequence": self.sequence}))),
"onUpgradeRestore" => {
    self.sequence = msg.ctx["upgrade"]["state"]["sequence"].as_u64().unwrap_or(0);
    Ok(Outcome::Done)
}
```

For the switch Veer pauses new calls to the plugin, drains the requests in flight, calls `onUpgradeSnapshot` in the old instance and then `onUpgradeRestore` in the candidate; only when everything succeeded is ownership of the instance switched atomically. On failure the candidate is dropped and the old instance goes on. Restore is not called when there is no state to hand over, as at the first start. `ctx.upgrade` contains `protocol_version`, `phase`, `scope`, `worker_name`, `from_version`, `to_version`, `state`, `timers` and `sockets`. Every snapshot must be a JSON value of at most 256 KiB. In the snapshot and restore phases only `log.*` is allowed; KV, resource, blob, timer, worker, network, registration and eBPF map APIs are all forbidden, so that a failed candidate leaves no side effects outside. Once restore is implemented, timers held by the host keep their generation and their time of firing, and socket handles are transferred when the candidate still declares the same `net.tcp`/`net.udp` permissions and `net_access`. An ordinary reconcile keeps the private maps of objects that have not changed; when the bytes of an object change, a map keeps its FD only when the old and the new version both declare the same `state_maps policy=preserve`, the `schema_version` is the same and the map spec is compatible. The snapshot of the instance and the state of dataplane maps are two separate contracts, and neither replaces the other.

With the `worker` permission, `worker.dispatch(name, handler, payload)` delivers a call of a handler asynchronously. It runs in another instance of the plugin, so blocking work such as HTTP probes does not hold up the event queue of the main instance. Native plugins must not use the synchronous `worker.call(name, handler, payload)`: it is meant for the main instance, which is waiting for the call itself, so it ends in a timeout and the worker process is stopped. A plugin can have at most 256 worker requests and 16 MiB of worker payload at a time, and calls beyond that fail at once; `worker.stats()` returns the current values, the peaks, the number of refusals and the limits.

### Service threads (`veer_plugin::service`)

A plugin that carries traffic itself (such as the DNS service of `dns_core`) starts a service thread in the plugin instance and sends and receives with its own sockets and event loop; queries do not wait for handlers and do not pass through the host. `ServiceThread` of the Rust SDK manages the life cycle of this thread: `ServiceThread::spawn(name, host, wake, body)` starts it; when the `ServiceThread` is dropped, `stop()` is called or the instance is deactivated, it is asked to stop and waited for (at most 5 seconds; on a timeout the thread is left behind and an error is logged).

- `wake` is a function that can be called from any thread to interrupt the blocking event loop of the service thread (`mio::Waker`, an eventfd, a condition variable and so on); it is called after every control message is queued and when a stop is requested.
- `body` gets an `Inbox`: after every wake-up it takes all control messages with `try_recv()`, and it returns when `stopping()` is true.
- `send(control)` only delivers; `request(timeout, |reply| Control::…(reply))` delivers a message with a `Reply` and waits for the service thread to call `reply.send(value)`, returning an error on a timeout or when the service has ended.
- The service thread can only call `Host::log` (with `info`/`warn`/`error` and so on), `Host::post` and `Host::monotonic_ns`; other host methods can only be called on the thread of the handler.
- When `body` panics or returns without having been asked to stop, the SDK sends the instance a wake message with `host.post` (`MsgKind::Wake`) whose payload is `{"service": name, "event": "panicked" | "exited", "message": …}`, and the plugin restarts the service on it. A return after a stop request sends no message.

### Worker timers (`timer.local`)

When the host provides `control.worker_timers.v1` (it is in `available_features` of `plugin.host`), a plugin can put periodic work that is purely local into the worker: the timer runs in the worker and calls `onLocalTimer` on the plugin instance when it is due, without going through the host and without waking the host process. On hosts without this feature fall back to `timer.*`; a plugin should not put it into `compatibility.features`, or older hosts refuse to load it.

- `timer.local.setTimeout(name, delayMs, payload)`, `timer.local.setInterval(name, delayMs, payload)`, `timer.local.clear(name)` and `timer.local.list()`: need the `timer` permission and can be called by any handler (the worker executes them). A name can contain only letters, digits, `_`, `.` and `-`, at most 64 bytes; the interval is 10 ms to 24 hours; the payload is at most 16 KiB; an instance has at most 32, and setting the same name again replaces it.
- When one is due the handler is `onLocalTimer`, and `ctx.timer` has `name`, `kind` (`timeout`/`interval`), `delay_ms`, `payload`, `fired_at` (Unix milliseconds) and `local: true`. It runs on the same instance thread as messages delivered by the host, one after another, for at most 5 seconds; after each timer a waiting message of the host is handled first, before the next one that is due. An interval that is due again when its own handler ends starts over from there.
- Inside `onLocalTimer` only methods the worker itself executes (`worker_methods`), `log.*` and `host.post` can be called; others return `VEER_EPERM`. Work that needs the host is handed to the instance with `host.post(payload)` and continues in `onWake` (`ctx.payload`). Messages arrive in order, one at a time; one that equals a message still waiting is left out, and so is any beyond 64 that wait.
- `ebpf.mapOpen(object, map)`: needs `ebpf.map_read` and can be called only in handlers delivered by the host. The host passes the map's descriptor to the worker with the result and returns `{object, map, id, type, key_size, value_size, max_entries, per_cpu}` (`id` is the map ID in the kernel, present from SDK contract 39 on); an instance has at most 16, and opening the same map again replaces it. After that, `ebpf.mapGet(object, map, keyHex)` and `ebpf.mapGetPerCPU(...)` inside `onLocalTimer` are looked up directly by the worker, with the same results and errors as the host; in other handlers these two methods still go through the host. The handle refers to the map as it was when opened: after the object is loaded again (a plugin reconcile, a rebuild of the dataplane) it has to be opened again, for example in `onReconcile`.
- Differences from `timer.*`: worker timers do not appear in `timer.list` and are not in the handler's timer journal (setting and clearing take effect at once and are not undone when the handler fails), are not handed over in an upgrade, and are gone after a restart of the worker or the instance. Plugins should set them again in `onReconcile`, in `onUpgradeRestore` or when first needed. When `onLocalTimer` returns `Outcome::Unhandled`, the timer is cleared and a warning logged; when it returns an error, that is only logged and the timer stays.

The `Host` of the Rust SDK has `timer_local_set_interval`, `timer_local_set_timeout`, `timer_local_clear`, `timer_local_list` and `ebpf_map_open`. In tests `Harness::fire_local_timer(name)` triggers a worker timer as `onLocalTimer` (allowing only worker methods meanwhile), `Harness::deliver_posts()` delivers the contents of `host.post` as `onWake`, and `FakeHost::local_timers()` and `open_maps()` are for assertions. The LCP keepalive of pppoe_client works this way: while the session is healthy and there is no record to write, the keepalive only sends echoes and reads the tunnel counters in the worker; it is handed to the host only when an echo fails, a count has to be recorded or a record refreshed.

### Sharing maps between plugins (`ebpf.mapShare`)

Runtime feature `ebpf.map_share.v1` (SDK contract 39). Use it when something one plugin knows has to get into the dataplane program of another plugin, and has to be there before the packet; for example, dns_core writes addresses into the steering table of vpn_core before it answers. Older hosts do not have this feature; a plugin finds out from `available_features` of `plugin.host`, and it should not be written into `compatibility.features`.

- `ebpf.mapShare(object, map, {plugins: ["dns_core"]})`: called by the owner of the map; needs `ebpf.map_read` and `ebpf.map_write` and can only be used in the main instance. The plugins in the list can from then on open this one map, for reading and writing. The list replaces the previous one as a whole, and an empty array takes the access back (descriptors already open stay valid). A map can be given to at most 8 plugins, and a plugin can share at most 32 maps. The return value is the same as that of `mapOpen`. The grant is only in memory and ends with the owner's instance, so share again in `onReconcile`.
- `ebpf.mapOpen(object, map, {plugin: "vpn_core"})`: called by the plugin that was given access; needs `ebpf.map_read` and `ebpf.map_write`. It is an error when the owner has not shared the map, is not enabled or its object is not loaded.
- Rust SDK: `host.ebpf_map_share(object, map, &["dns_core"])`; `host.ebpf_map_open_shared("vpn_core", object, map)` returns a `SharedMap` with a descriptor of its own, which can be given to any thread of the plugin; `get` / `put` / `delete` / `keys` are plain system calls and do not go through the host. When the map is full, the system error of `put` is `MAP_FULL`. For tests use `testing::MemoryMap`.
- The descriptor refers to the map as it was when opened. After the owner's object is loaded again it may be another map (the `id` has changed), and the owner should send an event so that the other side opens it again; vpn_core uses `plugin.vpn_core.proxy_addresses`.
- The two plugins agree on the format of the map, which is then the interface between them: to change the meaning of a key or a value, change the name of the map.

Sockets a plugin library opens itself do not go through the `net_access` checks of the host; `net.udp` and `net.tcp` in the manifest are declared so that the permission summary tells the truth. Plugins with a service thread should declare `"worker": "dedicated"`, so that the service thread does not share a worker process with other plugins and restarts with that worker in a hot restart of the host. When a dedicated worker ends while the plugin is still enabled (killed, crashed, or stopped by the host because of a handler timeout, for example), the host does not wait for the next handler call: after about 250 ms it starts a new worker and instance and runs the plugin's reconcile, and the plugin starts its service thread again in `onReconcile` (see `control.worker` above).

### Tests

The `testing` feature of the Rust SDK has `FakeHost` and `Harness`: `Harness` reads the plugin's own `plugin.json`, builds handler contexts as the host does, delivers events and ring records, and applies the plugin's `runtime_apply` resources after a handler; `FakeHost` implements resources, KV and timers in memory and records every call, and other methods (the kernel, other plugins, processes) are modelled by the test with adapters:

```rust
use veer_plugin::testing::{FakeHost, Harness};

let fake = FakeHost::new();
fake.adapter("net.link.get", |args| Ok(json!({"name": args[0], "up": true, "kind": "dummy"})));
let mut h = Harness::<Control>::load(concat!(env!("CARGO_MANIFEST_DIR"), "/plugin.json"), fake.clone());
h.reconcile()?;
h.action("apply", json!({}))?;
h.fire_timer("repair")?;
assert_eq!(fake.data("profiles", "default")["enabled"], true);
```

Privileged methods return a "not modelled" error by default, and each one needs an adapter; the test host does not pretend that netlink, raw L2, socket or eBPF operations succeed. It is for unit tests of control logic and replaces neither the checks of the real manifest and registration by `veer plugin test` nor acceptance in a Linux netns and in the environment of the target ISP. The Rust tests of the plugins maintained in the repository run with `cargo test --workspace`.

Before publishing, use the conformance command that comes with the runtime. `test` checks compatibility with the target environment, registers twice independently and compares the surface digests, and then does one deterministic pack and unpack with a read-back; stable control plugins must declare the current `control_api_abi` explicitly, and stable dataplane plugins also `tc_pipeline_abi`.

```text
veer plugin test --source ./plugins/my_plugin --os linux --architecture arm64 --kernel 6.6.0 --format text
veer plugin contract --check ./sdk/plugin/api-contract.json
veer plugin contract --output ./api-contract.json
```

`GET /api/plugin-sdk-contract` returns the same authoritative contract, generated by the running binary. The contract digest is computed over canonical JSON; when control methods, features, resource limits or the pipeline ABI drift, both the contract tests of the repository and `contract --check` fail. `control.capabilities` declares for every host method the required, alternative and conditional permissions, the phases it can be called in, whether it is for the main instance or workers, and the limits of request and response; `netfilter_pipeline` declares the placement contract of native hooks, `operations` publishes the states and quotas of durable operations, and `control_methods` is the list of method names made from the same register.

### Compatibility and the evolution of ABIs

- `api_version` defines the format of the manifest; `compatibility.runtime` defines the SemVer range of the Veer plugin runtime; `control_api_abi` and `tc_pipeline_abi` define the semantics of the host API and the TC map/context/tail call contract; `VEER_PLUGIN_ABI_MAJOR/MINOR` in `veer_plugin.h` defines the C ABI between library and worker. These are not one version number, and none replaces another.
- The current stable contracts are runtime `1.0.0`, control API ABI `1`, TC pipeline ABI `2` and plugin C ABI `1`. A stable control plugin must declare the current control ABI; a stable plugin with objects or hooks must also declare the current TC ABI. Lab and preview plugins that declare no ABI get no guarantee of compatibility across versions.
- Within one ABI only optional methods, features and fields can be added and limits raised; removing a method, changing the meaning of arguments or results, tightening existing quotas, or changing shared eBPF maps, contexts, return actions or the tail call layout all require a new version of the ABI.
- Plugins must probe optional capabilities by feature and ignore unknown fields in returned objects. The host does not present missing kernel, permission or system tool capabilities as available.
- Before an ABI is raised, the old contract fixtures and conformance tests must be kept, with a stated compatibility window or a new runtime major; changing only `api-contract.json` so that the drift test passes is not enough. The historical boundaries of control ABI 1 and TC ABI 2 are fixed in `sdk/plugin/fixtures/`, and a renamed or removed method or a drift of TC slots, maps or contexts fails directly. `sdk/plugin/api-contract.json`, `webui.d.ts` and `veer_plugin_helpers.h` must be updated in the same commit.

## Resources, actions and persistence

Plugin UIs and control code should both express persistent configuration through registered resources. Resource data is stored in SQLite and compared as canonical JSON; the order of fields is not a change.

Certificate chains, protocol caches and other large binary objects that do not suit JSON use the separate `blob` permission. Blobs are in the private `plugins.veer-state/blobs/<plugin>/`; every file has a versioned header with length and SHA-256, and before a commit it is written to a temporary area on the same file system and put in place with `fsync + atomic replace`; committed files are part of `veer plugin backup/restore`, uncommitted uploads are not in backups. The defaults are 64 MiB per object, 1024 objects/256 MiB per plugin and 2 GiB globally, which `plugins_resource_limits` can tighten.

Data of at most 1 MiB can be written atomically in one go:

```rust
host.call("blob.put", json!([{"key": "peer-cache", "payload_hex": "010203"}]))?;
let chunk = host.call("blob.read", json!([{"key": "peer-cache", "offset": 0, "max_bytes": 65536}]))?;
host.call("blob.verify", json!([{"key": "peer-cache"}]))?;
```

Larger data uses `begin -> write -> commit`; every write must give a consecutive offset, with at most 1 MiB per piece; `expected_bytes` and `sha256` can be declared in begin, and when commit does not match, the old object is not replaced. There are also `abort/stat/list/delete`. At most 8 uploads per plugin and 64 globally can be in flight, and temporary bytes have a quota of their own; disabling, a cold replacement, the exit of the process and a change of generation abort uncommitted uploads, while committed blobs stay. Blobs are stored in plain text with mode `0600` and should not be used in place of the `secret` API, which encrypts and redacts automatically. This capability corresponds to `control.blobs.v1`.

### File areas (`control.files`)

Files uploaded by users that may be several hundred MiB, such as rule sets, geo databases or program packages to import, go into a file area instead of action JSON, Base64 or blobs. A plugin declares the areas in `control.files` of its manifest and requests the `files` permission; the corresponding feature is `control.files.v1` (SDK contract 35):

```json
"permissions": ["files"],
"control": {"files": [{
  "area": "rulesets",
  "description": "Rule sets and geodata",
  "max_bytes": 134217728,
  "max_files": 128,
  "extensions": [".srs", ".mrs", ".dat"],
  "verify_action": "file_verify",
  "ui": ["list", "get", "put", "delete"]
}]}
```

- `area` is `^[a-z0-9][a-z0-9_-]{0,31}$`, at most 16 per plugin. `max_bytes` is the limit per file, `max_files` is 1–4096, and `extensions` has at most 16 suffixes, with no limit when left out. A file name is one segment `^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`, without subdirectories.
- The data is streamed into `<plugins_dir>.veer-state/files/<plugin>/`: the SHA-256 is computed while writing, the file is stored as an immutable object under its digest, and then the record the name points to is replaced atomically, so the old file stays readable until a replacement of the same name is committed. None of this data is in SQLite. At most 4 uploads per plugin and 16 globally can run at a time.
- The host only checks identity, read-only mode, the name, the size, number and suffixes declared by the area, and the overall quotas the administrator sets in `config.json`, `plugins_resource_limits.plugin_file_mb` (default 4096) and `global_file_mb` (default 16384). Whether the contents are usable is up to the plugin: when `verify_action` is declared, the host calls this action as a `runtime_query` before a write or a delete is committed, with the payload `{"op":"put","area","name","bytes","sha256","upload","replaces"}` or `{"op":"delete","area","name","bytes","sha256"}`. When it returns `{"accept": false, "error": "..."}` the operation is refused; the HTTP reply is `422` with `code=plugin_file_rejected`, and `error` is the plugin's reason as it is; a failure of the action itself also counts as a refusal. During the check, data not yet committed is read with `files.read({upload, offset, max_bytes})`.
- Control plane methods: `files.list({area})`, `files.stat({area, name})` (null when it does not exist), `files.read({area, name | upload, offset, max_bytes, encoding})` (at most 1 MiB at a time; `encoding` is `hex` (the default, returns `payload_hex`) or `text`), `files.put({area, name, payload_hex | text})` (at most 8 MiB; files the plugin writes itself do not go through `verify_action`, so the plugin checks the contents before writing) and `files.delete({area, name})`. File information is `{area, name, bytes, sha256, updated_at}`.
- Large files need not pass through the plugin: `file: "<area>/<name>"` of `process.binaryInstall` installs a program directly from a file area, and `files` of `process.start` copies files into the working directory of the process (see `work_dir` of `process.start` below).
- `ui` decides which methods the plugin's own pages can use; pages upload, read and delete through `VeerPluginHost.files` (see "WebUI and plugin communication"). For the HTTP interface see "Plugin file areas" in [API.md](API.md).
- File areas are part of `veer plugin backup/restore` (without uploads in progress), and an uninstall that clears data deletes them.

The `methods` of a resource control what HTTP/UI can access:

```json
"resources": [{
  "id": "sessions",
  "methods": ["list", "get", "create", "update", "delete"],
  "control_methods": ["list", "get", "create", "update", "delete"],
  "runtime_update": "runtime_apply",
  "secret_fields": ["password"]
}]
```

`secret_fields` protects fields by name (ignoring case), recursively through objects and array elements; `password`, for example, also covers `wan.pppoe.password`. The host encrypts the persisted data and replaces the values by `__redacted__` in HTTP/UI responses; a password left out in an update, or this placeholder, keeps the old password, and an explicit empty string clears it. In arrays only positions that still exist keep their password; after the array or an element has been deleted it does not come back. Old plain text configuration is migrated when the plugin is loaded; existing export files, backups and old pages of the database are outside the automatic migration.

`control_methods` affects only the `resources.*` calls of the plugin's own control plane. HTTP/UI and access from other plugins look only at `methods`, so derived state should be read only from outside and writable for the plugin's own control plane:

```json
"resources": [{
  "id": "status",
  "methods": ["list", "get"],
  "control_methods": ["list", "get", "create", "update", "delete"],
  "runtime_update": "manual"
}]
```

A resource can declare the JSON Schema of its records with `schema`; every write is checked against it. `schema_version` (`1` by default) names the schema: the host stores the version and digest with the records, and one version cannot have two schemas. Every change of the schema, an added optional field too, needs a higher `schema_version`; without it the plugin fails to start on a host that has the earlier schema (`schema changed without increasing schema_version N`), and the records stay as they are. When the version differs, the plugin's handler `onResourceMigrate` gets `ctx.migration` (`from_version`, `to_version`) and `ctx.records` and returns `{"records": [{"key", "data", "enabled"}]}`. A plugin without this handler keeps its records as they are, as long as all of them match the new schema, so an added optional field needs only the higher version. The change is committed together with the update of the plugin and undone when that fails. For the bundled plugins, `crates/veer-app/tests/fixtures/plugin_schemas/history.json` lists every schema so far, and the tests take over a database of each one.

The meaning of `runtime_update`:

- `manual`: only stores the data or marks it pending, without recomputing automatically.
- `plugin_reconcile`: the host recomputes the plugin's dataplane (objects, hooks, ring subscriptions).
- `runtime_apply`: triggers the runtime apply of the resource, which goes to the plugin's `onResourceApply` handler or to a runtime update of the host.
- Actions can use `runtime_query`: it runs the `onAction` handler and puts the JSON it returns into `result` of the HTTP response, without writing a runtime status for the action or redistributing the core; it suits snapshots of traffic, links and device states. The return value is at most 64 KiB. The host runs it in read-only mode too and does not check what it does, so the plugin has to see to it that a query changes nothing outside the memory of its instance: no record, kv entry, secret, file, timer, eBPF map or network setting, and nothing on another system. Keeping what it read in memory (a cache, the last counters for a rate, the result of a check) is allowed. Only the `verify_action` of a file area, which the host calls as a step of an upload or a delete, may set a timer to look for the file once it is in place.

#### Read-only mode

With the host's [read-only mode](API.md#read-only-mode) on (`veer readonly on`), the panel and the API over the network cannot change anything on the host; what happens to a plugin's own data and behaviour is up to the plugin, and the host only passes on the state:

- `ctx.request` of `onAction` is `{"source": "api" | "cli" | "internal", "read_only": bool}`: `api` is the panel or an API client, `cli` the `veer` command on the host, and `internal` the daemon or another plugin. When `read_only` is `true` the plugin should not change anything. In the Rust SDK, read them with `msg.request_source()` and `msg.request_read_only()`.
- In read-only mode the host still runs `runtime_query` actions (with `read_only: true`); `runtime_apply` actions return `423` by default and do not reach the plugin. When an action declares `"read_only": "plugin"`, the host passes it on to the plugin as usual and the plugin decides, which suits actions that change an external system or only trigger a probe. `read_only: "plugin"` can only be used with `runtime_apply`.
- Adding, changing and deleting plugin resources (`/api/plugins/<id>/resources/...`) are writes of the host and return `423` in read-only mode.
- Plugin pages: `VeerPluginHost.readOnly` is the current state, and `VeerPluginHost.onReadOnlyChange(cb)` is called back when it changes; editing controls should be disabled while it is read only. The list of actions (`VeerPluginHost.actions`) has the `read_only` of every action.
- Plugin background work (logic that does not go through actions, such as a service thread or timers): `read_only` of `plugin.host()` is the current state (the same as the panel shows, `false` during a pause), and `read_only_paused_until` is the Unix second at which a pause by `veer readonly off --for` ends (`0` without a pause). When the state changes, the host delivers the system event `readonly.changed` (`{"read_only": bool, "paused_until": int}`) to all plugins; it needs no extra permission, only a subscription with the `event` permission: `veer readonly on/off` and the start and end of a pause are all delivered, writing the same state again is not; when the state file cannot be trusted, read only is delivered. The host reads the state before plugins start, so read `plugin.host()` at start and follow the events afterwards (feature `control.read_only_events.v1`, SDK contract 32; the events depend on inotify of Linux).

```json
"actions": [{"id": "probe", "runtime_update": "runtime_apply", "read_only": "plugin"}]
```

The corresponding feature is `control.read_only.v1`, SDK contract version 22.

What the bundled plugins do: in read-only mode their pages disable buttons that change something (save, apply, tear down, dial/disconnect, probe, delete, installing and switching cores and so on, and buttons that only create something), and the tooltip says to turn read-only mode off with `veer readonly off`; loading, refreshing, details, logs and paging work as usual, and forms can still be edited but not saved. The following actions declare `"read_only": "plugin"` and still run in read-only mode: `debug_stats` of PPPoE Client (reads the tunnel counters and writes one diagnostic record), `refresh_status` of Router Wizard (refreshes the status snapshot and does not change the network; in read-only mode, when nothing may be stored, its page asks the query `read_status` instead), and `health_check` (starts one path probe) and `core_api_call` (measures delays through the core's control API; switching nodes and closing connections are still refused by the plugin) of the VPN plugin; its `core_check` (checks a configuration with the installed core, without touching a running exit) is a runtime_query and is not bound by read-only mode anyway. The query `lookup` of DNS Core resolves a name the way a client's query is resolved, so it may write the addresses of the answer into the VPN plugin's tables ([DESIGN.md](plugins/dns_core/DESIGN.md) 14.5). Note that the HTTP action interface returns the plugin's `result` only for runtime_query actions, and for runtime_apply actions only `status` and `runtime_status`: an action whose result the page has to read should be declared as a query, and the state needed after an apply is queried separately by the page. "Confirm" in the firewall is refused in read-only mode as well; when read-only mode is turned on while a rule set is waiting for confirmation, the last confirmed rules are restored on expiry, as designed.

Do not write `control.read_only.v1` into `compatibility.features` unless the plugin would do something wrong without read-only mode: an old host without this feature has no read-only mode either, `ctx.request` has no `read_only` (the Rust SDK reads `false`), and the plugin runs as usual; with the entry, old hosts refuse to load it. Old hosts also refuse unknown fields when registering actions, so `read_only` of an action has to be in an item with `"when": {"feature": "control.read_only.v1"}`, next to another item with the same id, without `read_only`, and with `"when": {"not_feature": "control.read_only.v1"}` (as `debug_stats` of PPPoE Client does it). The five stable bundled plugins therefore do not require it, and the newer plugins that `deploy.sh` keeps after going back to v0.6.1 still run.

To reuse the core's network features, use the resources with a fixed meaning instead of changing Veer's global configuration tables directly: `forward_rule_plans` arranges port forwards, `egress_nat_plans` egress NAT, `dhcpv4_plans` turns on DHCPv4 on an existing LAN bridge, and `ipv6_assignment_plans` arranges IPv6 routes, gateway addresses, RA and DHCPv6. These records only generate a synthetic runtime with stable negative IDs and are not copied into the core's business tables; after a plugin is disabled or a record becomes inactive they are withdrawn at the next runtime apply.

`egress_nat_plans`, egress NAT set up by hand and the automatic NAT of managed networks are all arranged by interface range and protocol: a `parent_interface` without `child_interface` gives the default exit; an enabled rule that names a child interface overrides the protocols it has in common on that child interface, and the other child interfaces and protocols keep the default exit. Overlapping protocols on the same range still count as a conflict. When an overriding rule lacks its interface or exit for the moment, or fails at run time, the default exit of the parent interface is not restored automatically; only disabling or deleting the overriding rule brings inheritance back. Adding or removing interfaces recomputes the actual subset, and a default rule whose child interfaces and protocols are all overridden is shown as `overridden`.

`dhcpv4_plans` supports `bridge/ipv4_cidr/gateway/pool_start/pool_end/dns_servers/reservations/remark/enabled`. `dns_servers` (here and in `ipv6_assignment_plans`) are handed out in the given order without duplicates, at most 8; a device usually asks the first one first. Fixed leases are written in the same plan:

```rust
host.call("resources.set", json!(["dhcpv4_plans", "lan0", {
    "bridge": "br-lan",
    "ipv4_cidr": "192.168.50.1/24",
    "gateway": "192.168.50.1",
    "pool_start": "192.168.50.100",
    "pool_end": "192.168.50.200",
    "dns_servers": ["192.168.50.1"],
    "reservations": [
        {"mac_address": "02:00:00:00:00:10", "ipv4_address": "192.168.50.10", "remark": "vm"}
    ],
    "enabled": true
}, true, true]))?;
```

MAC and IPv4 are normalized first; a leased address must be inside `ipv4_cidr` and must not be the gateway, the network address or the broadcast address. Within one plan neither a MAC nor an IP can repeat. An explicit managed network takes the bridge first; a conflicting plugin plan is skipped and a runtime warning written.

An action can declare a JSON Schema (Draft 2020-12) for its request and one for its response:

```json
"actions": [{
  "id": "lookup",
  "runtime_update": "runtime_query",
  "request_schema_version": 1,
  "request_schema": {
    "type": "object",
    "required": ["key"],
    "properties": {"key": {"type": "string"}},
    "additionalProperties": false
  },
  "response_schema_version": 1,
  "response_schema": {
    "type": "object",
    "required": ["status"],
    "properties": {"status": {"type": "string"}}
  }
}]
```

The host normalizes the schemas and returns the corresponding `*_schema_digest`. HTTP, direct runtime calls and `plugins.actions.call()` all check the request before the handler runs; the response is checked after a `runtime_query` returns. The digest of one schema version cannot change, so an updated contract must raise `request_schema_version` or `response_schema_version`. Without a declared schema the version is `1` by default, and only JSON and size are checked.

By default plugins cannot write each other's data or trigger each other's actions. When a call across plugins is needed, declare the least permission in the caller's manifest:

```json
{
  "control": {
    "permissions": ["plugin.action"],
    "action_access": [
      {
        "plugin": "wan_core",
        "actions": ["apply_session", "teardown"]
      }
    ]
  }
}
```

In a handler use `plugins.actions.call(plugin, action, payload)`:

```rust
"onAction" => Ok(Outcome::Value(host.call(
    "plugins.actions.call",
    json!(["wan_core", "apply_session", {"wan_id": "default", "usable": true}]),
)?)),
```

An action call across plugins follows the `runtime_update`, schemas and `max_payload_bytes` limit of the target action; a call to itself is refused, so that a plugin instance cannot deadlock.

When several implementations provide the same capability, use a typed service, so that consumers do not have the set of endpoints fixed in their own control logic. The provider combines actions/resources it has already declared into a service with a SemVer in its manifest:

```json
"services": [{
  "id": "wan.adapter",
  "version": "1.0.0",
  "actions": ["apply_session", "teardown"],
  "resources": ["sessions", "status"]
}]
```

Consumers use `plugins.services.list()` to see the authorized providers, or `resolve()` to require a single match; when there are several matches, `provider` has to be given explicitly. Calls are still bound by both `plugin.action`, `action_access` and `plugin.resource`, `resource_access` of the manifest; service discovery does not widen permissions:

```rust
let wan = host.call("plugins.services.resolve", json!([{
    "service": "wan.adapter", "version": "^1.0.0", "provider": "wan_core"
}]))?;
let result = host.call("plugins.services.call", json!([{
    "service": wan["service"]["id"],
    "version": "^1.0.0",
    "provider": wan["plugin_id"],
    "action": "apply_session",
    "payload": {"wan_id": "default", "usable": true}
}]))?;
```

The result contains only actions/resources the caller is really authorized for, with their schema contracts. Providers that are disabled, in error or not loaded do not take part; synchronous calls reuse the loop detection across plugins. A service version cannot go backwards, endpoints cannot be removed within a major version, a change of an endpoint's contract must raise the service version, and removing a whole service must raise the plugin's major version. The corresponding host feature is `control.typed_services.v1`.

### Durable operations and crash recovery

When several plugins or several kernel operations have to be orchestrated, declare the `operation` permission and the feature `control.durable_operations.v1` in the manifest. The operation API can only be called by the main instance; the main instance's events run one after another, and the compare-and-swap on `revision` refuses to let old state overwrite newer progress. `input/state/result/error` are encrypted as a whole with AEAD in SQLite, using the plugin secret keyring; backup, restore, key rotation and the purge of an uninstall all include the state of operations.

```rust
fn apply_router(host: &Host, config: &Value) -> Result<Value> {
    let mut op = host.call("operations.begin", json!([{
        "key": "router_default", "kind": "router.apply",
        "input": {"config": config}, "state": {"step": 0}, "restart": true
    }]))?;
    if op["resumable"] != true {
        return Ok(op["result"].clone());
    }
    op = host.call("operations.claim", json!([op["id"], op["revision"]]))?;
    if op["state"]["step"].as_u64().unwrap_or(0) < 1 {
        host.call("plugins.services.call", json!([{
            "service": "wan.adapter", "version": "^1.0.0", "provider": "wan_core",
            "action": "apply_session", "payload": op["input"]["config"]["wan"]
        }]))?;
        op = host.call("operations.checkpoint", json!([op["id"], op["revision"], {"phase": "wan_ready", "state": {"step": 1}}]))?;
    }
    host.call("operations.complete", json!([op["id"], op["revision"], {"status": "applied"}]))
}

// onReconcile: resume what a crash interrupted.
for op in js::array(&host.call("operations.list", json!([{"resumable": true, "limit": 32}]))?) {
    if op["kind"] == "router.apply" {
        apply_router(host, &op["input"]["config"])?;
    }
}
```

`resumable=true` when the state is `pending`, `running`, or `retry_wait` whose `next_attempt_unix_ms` has come. `claim()` increases the attempt and returns a new revision; `checkpoint()` persists phase and state; `complete()`, `fail()` and `cancel()` go to a final state; `retry()` sets the next retry; `remove()` deletes only records in a final state; `stats()` returns the number and the size of the encrypted storage. The defaults are at most 1024 operations per plugin, 256 KiB per field and 64 MiB in total.

The contract gives **at-least-once** replay and does not promise exactly-once across SQLite, netlink, eBPF maps and remote protocol peers. The process may exit after an external action has succeeded and before the checkpoint is stored, so every step must be an idempotent ensure/replace/action; steps that cannot be idempotent must record an identity that can be verified and provide a compensation in the reverse direction. Router Wizard uses the same mechanism to resume its `WAN -> PPPoE -> LAN` orchestration.

## Events and cooperation between plugins

Subscriptions are written in `control.register.subscriptions` of the manifest (the arguments of `events.subscribe()`), and events are delivered to the plugin instance asynchronously: events that have piled up in one subscription are given to the handler in batches, with at most 64 in `ctx.events`, and `ctx.event` is the last of them. Every subscription has its own bounded queue; the publisher does not block when it is full, and events dropped for lack of room are counted in `dropped`. `resource.changed` is an exception for volatile subscriptions: a full queue still takes the event, in place of an earlier one about the same record from the same source, or beyond `queue_size` for up to 1024 more records, so a plugin that changes many records itself does not miss what others change. When the queue is full, only the last of several changes to a record is therefore told; what the record holds now is read from the record. `events.publish()` can only publish `plugin.<own plugin ID>.*` and returns `{matched,enqueued,persisted,deferred,dropped,rejected}`; `rejected` means that the version or schema is incompatible and the event did not enter the queue, and neither `enqueued` nor `persisted` means that the handler has finished.

To subscribe to custom events of other plugins, `event`, `plugin.event` and a minimal allowlist of topic prefixes have to be declared together:

```json
{
  "control": {
    "permissions": ["event", "plugin.event"],
    "event_access": [
      {
        "plugin": "pppoe_client",
        "topic_prefixes": ["plugin.pppoe_client.session"]
      }
    ]
  }
}
```

```json
"subscriptions": [{
  "id": "pppoe_sessions",
  "topic": "plugin.pppoe_client.session",
  "match": "prefix",
  "handler": "onPPPoESession",
  "queue_size": 64,
  "schema_version": 1,
  "schema": {
    "type": "object",
    "required": ["status"],
    "properties": {"status": {"type": "string"}}
  }
}]
```

```rust
"onPPPoESession" => {
    for event in js::array(&msg.ctx["events"]) {
        host.info(&format!("{} {} {}", event["source_plugin"], event["topic"], event["payload"]));
    }
    Ok(Outcome::Done)
}
```

By default `delivery="volatile"` uses only the queue in memory, which suits notifications of state and events that can be computed again. When delivery has to continue after a restart of the process, declare `delivery="durable"`, optionally with `max_attempts=1..16` and `retry_delay_ms=100..60000`; the defaults are at most 8 attempts and an initial backoff of 500 ms. A durable event is first written to SQLite atomically and then delivered to the subscribed handler in order; after success it is deleted, after a failure it backs off exponentially, and at the limit it becomes a dead letter. At most 2048 durable deliveries per plugin and 16384 globally are kept; when a quota is full the publication counts as `dropped`, without blocking the publisher or pushing out existing records.

Durable events wake the subscription when they are published, when a delivery completes and on a manual retry, and are scheduled by the retry time of the next record; the queue is read in batches, and when idle a recovery scan runs every 30 seconds. At a start of the runtime records that are due are resumed at once, and normal publishing and retries do not wait for the recovery scan.

A plugin can only see its own dead letters with `events.deadLetters()`, put a dead one back to pending with `events.retry(deliveryId)` or explicitly discard it with `events.discard(deliveryId)`; it cannot delete pending events that still wait for delivery. Administrators can filter, retry and discard (after a confirmation) the dead letters of all plugins on the plugin management page, or use the `/api/plugin-event-dead-letters` endpoints. A retry reuses the original `delivery_id`, payload and idempotency context and does not publish again or create a second event; handlers should still use `ctx.event.delivery_id` for idempotency downstream. All changes by administrators are written to the plugin audit log.

The runtime checks both the topic namespace and the real source of a publication, so authorization cannot be bypassed by forging `plugin.<other plugin>.*`. The system events are `net.link`, `net.addr`, `net.neigh`, `net.route`, `net.rule`, `net.offload`, `process.state`, `resource.changed`, `plugin.lifecycle` and `readonly.changed` (see [Read-only mode](#read-only-mode)). Network events require `net.admin` and `net_access: link.read` for the interface; a multipath route is delivered only when all interfaces involved are authorized and resolved completely. `net.rule` is the addition or removal of policy rules (the payload has `operation`, `family`, `table`, `priority` and `action`, and also `iif`/`oif` when the rule has input or output interfaces), with the same authorization as writing rules: a rule with interfaces requires `rule.write` on them, and one without requires any `rule.write`. `net.offload` is a change of a device's offload features (`interface`, `ifindex`), whether it comes from ethtool, from an ioctl or from the host itself; it depends on the kernel's ethtool netlink (from Linux 5.6 on), and older kernels do not deliver it. Both correspond to the feature `control.net_policy_events.v1`. `process.state` is delivered to the plugin that started a managed process when the process enters a new state (`id`, `state`, `pid`, `starts`, `exit_code`, `started_at`); the states are `exited`, `backoff`, `running`, `stopped` and `failed`, and the feature is `control.process_events.v1`. Before subscribing, `plugin.host().available_features` tells whether the host provides them; older hosts refuse unknown system topics. When network events may have been lost (a new subscription after the netlink subscription was interrupted, an overflow of the buffer of the rule or offload listener, a network event dropped because the subscription queue was full, a network subscription that has just started and missed earlier changes), the host delivers `{"operation":"resync","reason":...}` on `net.link` (or on the concrete net topic that was subscribed to). It has no interface name. After an interrupted netlink subscription and an overflow of the rule or offload listener it is published on `net.link` only, so a plugin that follows another net topic should subscribe to `net.link` as well (or to `net` with `match: "prefix"`); on receiving it, compare everything with the current state of the kernel instead of handling only one interface.

## WebUI and plugin communication

A plugin UI exposes its entry through `control.register.ui` of the manifest (the arguments of `ui.register()`):

```json
"ui": {
  "static_dir": "ui",
  "entry": "index.html",
  "page": "observe",
  "page_title": "Observe",
  "resources": [{"resource": "bindings", "methods": ["list", "create", "delete"]}],
  "actions": ["apply"],
  "resource_access": [{"plugin": "wan_core", "resource": "status", "methods": ["list"]}]
}
```

`resources` and `actions` are the least permissions of this plugin that the iframe page can call; what is left out is refused. They must be a subset of the registered resources/actions. `resource_access` allows only `list/get` across plugins and must also be a subset of `control.resource_access` of the manifest. This contract corresponds to `ui.capabilities.v1`.

In the sidebar the pages of the plugins in this repository stand in a fixed order, from the uplink to the clients; the pages of other plugins follow, sorted by `page`. A plugin whose status is `error` or `disabled` has no page. The entry "Plugins" says how many failed.

The publisher gives the contract version in the third argument:

```rust
host.call("events.publish", json!(["plugin.pppoe_client.session.changed", {"status": "up"}, {"schema_version": 1}]))?;
```

The schema of a subscription gets a `schema_digest`. One subscription ID cannot silently change its schema within the same `schema_version`; a version that does not match or a payload that fails the check is refused before it is queued, and the worker checks it once more before delivery as a defence. A subscription without a declared schema has version `1` by default.

The communication path of the WebUI is:

1. The main WebUI calls `GET /api/plugins` for the plugin catalog, which contains `ui.entry`, `ui.page`, `ui.page_title` and `asset_base_path`.
2. When the user opens a plugin UI or switches to a plugin tab, the host WebUI fetches `/api/plugins/<id>/assets/<entry>` with its own bearer token.
3. The host injects base styles, an enforced CSP and the `window.VeerPluginHost` bridge into the plugin's HTML and loads it through the `srcdoc` of a sandboxed iframe that has only `allow-scripts`.
4. Plugin pages cannot get the web token; to read and write the plugin's own data they call `VeerPluginHost.data.*` or `VeerPluginHost.action()`.
5. `VeerPluginHost` sends `veer-plugin-rpc` from inside the iframe with `postMessage`.
6. The parent page checks that the message comes from a registered plugin iframe and that the `pluginId` matches.
7. The parent page calls the real API with the host token, for example `/api/plugins/<id>/resources/<resource>` or `/api/plugins/<id>/actions/<action>`.
8. After the API has returned, the parent page sends back `veer-plugin-rpc-result` with `postMessage`.

By default a plugin iframe cannot make network connections, load remote images/fonts/media, open child frames or workers, submit forms, open pop-ups, navigate the top level or send a referrer, and it has no `allow-same-origin`. A page that needs the network should call a plugin action, and the plugin's control plane does it within the `net_access` declared in the manifest; do not go around the capability broker from the browser. Static resources cannot depend on a third-party CDN; a page with several files gets controlled resources of the same plugin directory through the parent page, and the iframe itself keeps `connect-src 'none'`.

`VeerPluginHost.assets` has `text/json/style/script/dataURL`. The path must be a relative path under the same `ui.static_dir`, without empty segments or `..`; the parent page requests the resource with its own token and returns it over RPC only after checking MIME type and size. Text, JSON, CSS and JavaScript files are at most 1 MiB each, image data URLs at most 4 MiB. `style()` and `script()` add the checked contents to the current sandbox document as an inline node:

```html
<script>
Promise.all([
  VeerPluginHost.assets.style("assets/plugin.css"),
  VeerPluginHost.assets.script("assets/plugin.js")
]).catch(VeerPluginHost.notifyError);
</script>
```

An iframe can have at most 32 RPCs in flight, with a request payload of at most 2 MiB and at most 4 MiB of pending payload in total, and there is a separate rate limit over short periods. The parent page repeats the same admission checks, so a plugin cannot get around the limits with a `postMessage` of its own making. The corresponding feature is `ui.assets.v1`.
9. The Promise of the plugin page resolves or rejects; on failure the Error has `payload`, `status`, `runtime_status` and `runtime_error`.

Common patterns in a plugin page:

```html
<script>
async function saveProfile() {
  const host = window.VeerPluginHost;
  try {
    await host.data.upsert("profiles", "default", { enabled: true }, { enabled: true });
    host.notify("Saved", 4000, "success");
  } catch (error) {
    host.notifyError(error);
  }
}
</script>
```

A plugin UI that uses TypeScript or `// @ts-check` can reference `sdk/plugin/webui.d.ts`, which contains the types of `window.VeerPluginHost`, RPC errors, the record picker and the collection editor.

The base styles the host injects (`pluginHostComponentCSS()` in `internal/app/web/js/plugins.js`) also give the skeleton of a page: the introduction at the top, the KPI strip (separated by hairlines, without cards), card titles and footer action bars, checkboxes, empty states, the `.veer-route` / `.veer-port` patch lines, and below 680px the stacking of every row of a `.veer-table` into a card (`host.table()` adds `data-label` to cells; tables you build yourself can add `veer-cell-status` and `veer-cell-actions` to status and action cells). Table cells do not wrap by default, and a table scrolls sideways inside its container; cells with long text such as errors and explanations wrap inside the cell with `veer-cell-wrap` (`host.classes.cellWrap`). Give inputs and text for addresses, ports, interface names and MACs the class `veer-mono`. A plugin page only writes the styles that are its own; on older hosts these skeleton styles are missing, and the page still works, only with the old layout.

Available helpers:

- `VeerPluginHost.locale`
- `VeerPluginHost.t(messages, key, params)`
- `VeerPluginHost.onLocaleChange(callback)`
- `VeerPluginHost.data.list(resource, {limit, offset})`
- `VeerPluginHost.data.get(resource, key)`
- `VeerPluginHost.data.create(resource, data, {key, enabled})`
- `VeerPluginHost.data.update(resource, key, data, {enabled})`
- `VeerPluginHost.data.upsert(resource, key, data, {enabled})`
- `VeerPluginHost.data.delete(resource, key)`
- `VeerPluginHost.plugins.resources.list(plugin, resource, {limit, offset})`
- `VeerPluginHost.plugins.resources.get(plugin, resource, key)`
- `VeerPluginHost.assets.text/json/style/script/dataURL`
- `VeerPluginHost.action(action, payload)`
- `VeerPluginHost.notify(message, timeout?, tone?)`
- `VeerPluginHost.notifyError(error, timeout?)`
- `VeerPluginHost.headerActions(buttons)`
- `VeerPluginHost.errorText(error)`
- `VeerPluginHost.confirm({title, message, confirmText, cancelText, danger})`
- `VeerPluginHost.requestResize()`
- `VeerPluginHost.tip(text)`
- `VeerPluginHost.notice(content, {tone, key, dismissible, remember, className, onClose})`
- `VeerPluginHost.patch(parent, nodes)`
- `VeerPluginHost.scrollIntoView(element, {block})`

`notify` / `notifyError` are notifications of the host, shown by the host with the name of the plugin. A message has at most 2000 characters and is shown for 1000–10000 ms; `tone` is `info`, `success`, `warning` or `error`. For a hidden page, invalid arguments or an exceeded quota they return `Promise<false>`, and `Promise<true>` on success. `toast` / `toastError` are deprecated: they draw a message inside the iframe and are kept only for old plugins; new code and the bundled plugins no longer use them.

Where feedback goes (the same as on the host's own pages):

- Host notification (`notify` / `notifyError`): the result or the failure of one operation, such as saving, refreshing, deleting, or an error after a button was pressed. Notifications disappear by themselves.
- Page banner or error area of a card (`notice`): only for a problem or pending state that lasts, such as a whole page or a list that could not be loaded (with a retry button), a lasting runtime error on a card, the countdown of a rollback waiting for confirmation, or the explanation of read-only mode. The banner disappears when the state is over.
- Under a field: only validation errors of that form field.

Report one thing in one way only, not as a notification and a banner together; a plugin should not draw floating notifications of its own. When an error returned by a plugin starts with `[code] `, the host may wrap it in another prefix (such as `control handler onAction failed: [sub_fetch_failed] ...`), so a page should look for `[code]` in the whole text, show the explanation and advice for that code, and give the original text as additional information.

Background refreshes and controls in use: the refresh of the host every 5 seconds pauses while somebody is using a control. While one of the host's own input fields, select boxes, inline menus, the theme menu, the command palette, popovers or dialogs is open, a refresh does not start, and one already sent waits for them to close before it draws its result, and asks again when something was saved meanwhile; the refresh of a plugin tab only updates the status in the page header and neither activates the tab again nor reloads the page. The host cannot see inside a plugin page, so plugin pages tell the host when they are "in use", whenever that changes: the focus is in a select box, a textarea, an editable area or a text-like input, or the page has a `dialog[open]`, a `[role="menu"]` / `[role="listbox"]` that is not hidden, or an `[aria-haspopup]` button with `aria-expanded="true"`. While the focus is in that plugin page and it reports being in use, the host's refresh pauses too. A plugin's own periodic refresh should not rebuild controls in use: update only status texts and leave forms, select boxes and the open state of disclosures as they are (all bundled plugins do it this way). Mark pop-up menus of your own with the `role` or `aria-haspopup`/`aria-expanded` above, and set `hidden` when closing them.

A page nobody sees, and a page's own refresh: `document.visibilityState` and `document.hidden` of a plugin page answer hidden while the browser shows another tab, while another tab of the panel is open and while the sign-in form covers the panel, and `visibilitychange` fires whenever the answer changes. The timers of a page should do nothing while it is hidden, and the page should read once when it is visible again. What a page reads by itself does not keep the session alive: a read (`data.list`, `data.get`, resources of other plugins, files, an action with `runtime_update: "runtime_query"`) counts as activity, and shows as running in the top bar, only within 10 seconds of input on the page or in the panel, of opening the page or of the answer to a change, or when it is the first request after input. Changes always count.

Disclosures (`<details>`): the host gives a default style, a thin line above, a title row of 44 px with an arrow, and 16 px at the bottom when open, all written inside `:where()` with a specificity of zero, so any rule a plugin writes for its own disclosures (by class or tag) wins. A disclosure with only the line above needs no padding at the sides; one to which the plugin adds a full border has to give padding on all four sides (for example `padding: 2px 16px`, and `padding-bottom: 16px` when open), so that the title and the controls inside are at least 8 px from the border. The layout check in `plugin_pages.spec.js` measures this distance.

`tip(text)` returns a "?" button whose explanation is in its `aria-label`: it is shown in one shared popover on hover, on keyboard focus or on a tap; the popover does not leave the page, opens above the button when the window has no room below it, and Esc or a click elsewhere closes it. Put longer explanations of fields and introductions of sections in here and keep only status and warnings in the text. Inside a `<label>`, clicking it does not toggle the control, but the control's accessible name then includes the button's text, so the control needs an `aria-label` of its own, or the "?" goes outside the `<label>`. Do not put the "?" inside a heading; put it next to it.

`notice(content, options)` returns a quiet notice: the page's own background, a thin border and secondary text colour, with the tone shown only by a small dot at the start of the line (`tone` is `warn` (the default), `danger`, `info` or `ok`), so that it blends into the page in both themes; the role of `danger` is `alert`, of the others `status`. `content` can be text, a node or an array of them. On the right is a drawn close button (its name follows the language), which hides the notice and calls `onClose`; closing is remembered by default (by `key` and the text), so when the same page draws the same notice again it stays hidden, and with another text it appears again. For notices that need a decision of the user (such as a countdown with a confirm button) pass `dismissible: false`; for one-off errors of an operation pass `remember: false` or clear the error in `onClose`. Write the text for the user: say what the state is and what to do next, and do not show internal names of settings. Older hosts do not have this method, so a plugin should check before calling it (and fall back, for example, to a `<p>` with a class).

`patch(parent, nodes)` shows `nodes` in `parent` like `parent.replaceChildren(...nodes)`, but in place: it changes the nodes already on the page only where they differ. Use it for everything that is drawn again, by a timer or after a request (a refresh button, a save, a search). A page that rebuilds a table every few seconds loses clicks (a browser drops a click whose element is replaced between press and release), the focus and selected text. Build the new nodes as for a first drawing and hand them over: a row with a `patchKey` property (`row.patchKey = record.key`) is found again wherever it went; other nodes are matched in order, by tag and first class name. Only differences to the last drawing are written, so an opened `<details>` stays open; a field that has the focus keeps its value, and the node a person is in (the focus or selected text) is not moved, the others go around it; while the pointer is held down inside `parent` the drawing waits for the release. Set listeners as properties (`button.onclick = …`, which `button(text, onClick)` does too), because only those go over to the node that stays; a handler reads its element from `event.currentTarget`. Do not put a node that is on the page into a container you have just built: it leaves the page for a moment, and a text field loses its focus, its selection and its scroll position. Keep the container of a form and hand the same one over each time. Older hosts do not have this method, so a plugin should check before calling it and fall back to `replaceChildren`.

The height of the iframe follows its contents (up to 20000 px, longer pages scroll inside the frame), so the page itself usually does not scroll, and the `scrollIntoView()` of an element does not move the outer page. A page loaded again (the Refresh button of the panel) keeps the old height until it is as tall, or for 2 s, so a reload does not pull the outer page up; a part that is emptied and filled after a request does, which `patch` avoids. `scrollIntoView(element, {block})` first synchronizes the height once and then asks the host to scroll the panel by the smallest distance that shows the element below the top bar; when the element is taller than the visible area, or with `block: "start"`, its top is aligned; when the page exceeds the height limit, the element is first scrolled into view inside the frame. Only the plugin page that is currently visible scrolls. These two methods do not exist on older hosts, so a plugin should check before calling them (and fall back, for example, to a "?" with a `title` and the element's own `scrollIntoView`).

`headerActions([saveButton, applyButton])` mirrors at most two local buttons into the header of the host page, at most one of them a primary button; the secondary one uses `.secondary`. A button with `.is-danger` is red in the header as well. The text, disabled and hidden state and tooltip (`title`, at most 300 characters) of the buttons are synchronized automatically, and clicks are still handled by the original button in the plugin. An empty array releases the binding. Keep the local buttons for the case that the host does not offer this; unloading the iframe frees observers and callbacks. Header and notifications go through the same RPC source checks and limits, and only the plugin page currently visible can update the host's UI. They do not open up the host's DOM, credentials or any further control.

#### Colours, fonts and sizes (`--veer-*`)

The host sets the variables below on every plugin page before it is drawn, with the values the panel itself uses, and sets them again without a reload when somebody changes the theme. A page that takes all its colours from them follows light and dark by itself:

| Variables | For |
|---|---|
| `--veer-text`, `--veer-muted` | main and secondary text (`--veer-soft` is the same as `--veer-muted`, for old pages) |
| `--veer-surface`, `--veer-surface-soft`, `--veer-surface-tint` | the ground of cards and fields, of quieter areas and rows that are pointed at, and of selected rows |
| `--veer-border`, `--veer-border-strong` | hairlines between things, the edge of fields and buttons |
| `--veer-primary`, `--veer-primary-hover`, `--veer-on-primary` | the main button, the same under the pointer, the text on it |
| `--veer-primary-soft`, `--veer-focus` | the quiet ground of a chosen item, the halo of the field in use |
| `--veer-live`, `--veer-live-soft` | runs, connected: text or dot, and the ground under it (`--veer-success-text`, `--veer-success-bg` and `--veer-success-border` are older names) |
| `--veer-warn`, `--veer-warn-bg` | needs a look: text or dot, and ground |
| `--veer-danger`, `--veer-danger-hover`, `--veer-danger-soft` | failed, deletes: text, dot or button, the button under the pointer, and ground |
| `--veer-off`, `--veer-off-bg` | stopped, disabled: dot and ground (too faint for text, which is `--veer-muted`) |
| `--veer-f-blue`, `--veer-f-violet`, `--veer-f-green`, `--veer-f-brown`, `--veer-f-slate`, `--veer-f-rose` | telling lines, exits or networks apart; they never stand for a state |
| `--veer-sans`, `--veer-mono` | the typefaces; `--veer-mono` for addresses, ports, interface names and MACs |
| `--veer-fs-xs`, `--veer-fs-sm`, `--veer-fs-md`, `--veer-fs-base`, `--veer-fs-lg`, `--veer-fs-xl`, `--veer-fs-2xl`, `--veer-fs-kpi` | font sizes from small to large, and that of a key figure |
| `--veer-radius-sm`, `--veer-radius`, `--veer-radius-lg`, `--veer-radius-pill` | rounded corners |
| `--veer-bg`, `--veer-shadow` | `transparent` and `none`: the panel's own ground shows through the page, and cards cast no shadow |

- Do not write colours of your own; a hexadecimal colour that reads well in the light theme is often unreadable in the dark one. The exception is what has to keep its colours, such as a QR code.
- Colours of a state (live, warn, danger, off) only say how something is. Do not use them as decoration, and do not say it with the colour alone.
- A name that is not in the table is not set. A property that uses it takes its inherited or initial value, without an error and even if an earlier rule sets it. Give a name that older hosts may lack a fallback they have, for example `var(--veer-name, var(--veer-text))`.
- The page's `<html>` has `data-theme="light"` or `data-theme="dark"`, for a picture that needs two versions and for a canvas, which has to be drawn again when it changes. Do not rely on `prefers-color-scheme`: depending on the browser it tells the theme of the system or the one chosen in the panel.

#### File areas (`VeerPluginHost.files`)

`ui` of an area in the manifest gives pages `list/get/put/delete`. `files.areas` lists the areas the page can use (`area/description/max_bytes/max_files/extensions/verified/methods`). Data is streamed from the page to the host as a Blob, without JSON or Base64 encoding, and does not count against the payload limit of page RPCs:

```js
const area = await VeerPluginHost.files.list('rulesets');      // {..., bytes, files: [{name, bytes, sha256, updated_at}]}
await VeerPluginHost.files.put('rulesets', 'cn.srs', input.files[0], {
  onProgress: ({loaded, total}) => { bar.value = total ? loaded / total : 0; }
});
const {text} = await VeerPluginHost.files.text('rulesets', 'mine.json');  // text of at most 8 MiB
await VeerPluginHost.files.remove('rulesets', 'old.srs');
```

`put` accepts a `File`, `Blob`, `ArrayBuffer` or string, optionally with `sha256` (compared by the host), and fails after 120 seconds without progress. When the plugin's verify action refuses, the Promise rejects with the reason the plugin gave. `get` returns `{blob, sha256, bytes}`, and `download` makes the browser save the file. In read-only mode `put` and `remove` return `423`.

#### Deep links (`ui.navigate`)

A plugin page can navigate to a page of the host or of another plugin; the target must be in the `navigate` allowlist of the `ui.register()` arguments:

```json
"ui": {
  "entry": "index.html",
  "page": "steer",
  "navigate": ["core:egress-nats", "plugin:wan_core", "plugin:firewall"]
}
```

```js
VeerPluginHost.navigate("plugin:firewall", { params: { client: "192.168.1.20" } });
VeerPluginHost.onNavigate(function (params) { /* opened by another page with parameters */ });
```

- A target is written `core:<page>` or `plugin:<plugin ID>`. `<page>` is one of `rules`, `sites`, `ranges`, `managed-networks`, `egress-nats`, `ipv6-assignments`, `plugins` and `diagnostics`. Going to the plugin's own page needs no declaration. The target plugin must be enabled and have a registered page, otherwise the navigation fails.
- `params` is a flat object of at most 16 keys; keys are letters, digits, `_` or `-` (at most 64 long), and values are strings of at most 256 characters. The host gives it to the `onNavigate` callback of the target plugin page, and a page that has just loaded can read it from `VeerPluginHost.navigation.params`; for host pages `params` is ignored.
- Only the plugin page currently visible can start a navigation, at most once per second per iframe; it does not open up the host's URL, DOM or credentials.

The corresponding feature is `ui.navigate.v1`.

In read-only mode a page can read `VeerPluginHost.readOnly` and follow changes with `VeerPluginHost.onReadOnlyChange(function (readOnly) {})`, see "Read-only mode" above.

#### Widgets on the overview page (`ui.dashboard_widgets`)

A plugin can register at most 4 summary widgets on the overview page; the host draws and refreshes them:

```json
"ui": {
  "entry": "index.html",
  "page": "steer",
  "resources": [{"resource": "status", "methods": ["get"]}],
  "actions": ["summary"],
  "dashboard_widgets": [
    {"id": "exits", "title": "Exits", "source": {"resource": "status", "key": "summary"}, "refresh_seconds": 15},
    {"id": "top", "title": "Traffic", "source": {"action": "summary"}, "refresh_seconds": 30}
  ]
}
```

- `source` is one of two: `{"resource", "key"}` reads one record of this plugin (recommended: the plugin maintains a summary record when its state changes, and a refresh does not wake the plugin), or `{"action"}` calls a `runtime_query` action. Both must be within the grants of `ui.resources` or `ui.actions`.
- The data looks like `{"items": [{"label": "Online", "value": "2/3", "tone": "ok"}], "note": "..."}` (for a record, its `data`), with at most 6 items shown; `tone` is `ok`, `warn`, `error` or `off`. The host renders text only as text and accepts no HTML.
- `refresh_seconds` is `10..300`, 30 by default. There is no refresh while the overview is not visible. Clicking a widget opens the plugin page.
- Widgets are not shown when the plugin is disabled, in error or has no page; when a single widget cannot be read, the error is shown only on its card.

The corresponding feature is `ui.dashboard_widgets.v1`.

Destructive operations such as deleting a record, tearing down a link or disconnecting a session should call `confirm()` first. The confirmation is drawn by the shared dialog of the parent WebUI, and the call waits until the person answers; only the plugin page currently visible can ask for it, and only one can be open at a time. A plugin still cannot create native browser pop-ups or inject HTML into the host.

Reading other plugins from a UI allows only `list/get` and checks both `ui.register().resource_access` and the `control.resource_access` allowlist of the caller's manifest. An iframe cannot use it to reach resources of plugins it has no grant for, and there is no writing across plugins; writes for orchestration are still done by the control plane through `plugins.resources` / `plugins.actions`.

The host also injects basic components and class names, such as `host.card()`, `host.button()`, `host.table()`, `host.recordPicker()`, `host.collectionEditor()`, `veer-card`, `veer-button` and `veer-table`. `recordPicker` switches between existing records and a new one, and `collectionEditor` is for structured arrays such as routes, so that a page does not ask users to write internal keys or raw JSON by hand.

A plugin page maintains its own i18n messages, which are not written into the manifest. The host injects the current language of the main WebUI as `VeerPluginHost.locale`, and when the language is switched in the main page, iframes already loaded get a locale event:

```html
<script>
const F = window.VeerPluginHost;
const messages = {
  "zh-CN": { save: "保存配置", saved: "已保存 {{name}}" },
  "en-US": { save: "Save Profile", saved: "Saved {{name}}" }
};

const button = F.button(F.t(messages, "save"), async function () {
  F.notify(F.t(messages, "saved", { name: "default" }), 4000, "success");
});

F.onLocaleChange(function () {
  button.textContent = F.t(messages, "save");
  F.requestResize();
});
</script>
```

## TC dataplane plugins

With both `plugins_enabled=true` and `plugins_dataplane_enabled=true`, trusted plugins that register TC `direction=forward` or `direction=reply` with `pipeline.attach()` can enter the built-in `veer` pipeline. Without an actual plugin chain, the hot path gets no extra lookup.

TC `observe` plugins attached directly to interfaces with `hooks.attach()` are updated incrementally by object and attach point. When the contents of an object have not changed, its programs and maps are reused; moving an interface or repairing a missing attachment does not unload all observe plugins. The candidate object is prepared completely before any attachment is changed; when attaching fails, filters already switched are rolled back, and when the rollback fails, the handles needed are kept and it is tried again in a later reconcile. Switching several interfaces is not guaranteed to be atomic across them; a plugin that was explicitly removed or disabled does not go on running because the candidate of another plugin failed.

`veer` is a logical pipeline, not a Linux netdev. It arranges the host's TC dispatcher, the eBPF programs of plugins and the built-in Veer Core into one chain of tail calls:

- Real interfaces appear only at the edges: `eth1`, for example, is a TC attach point, and `br-lan` a LAN ingress point.
- `pipeline.node()` / `plugin.virtualInterface()` only describe logical nodes or capabilities; they create no network interface and have no ifindex.
- `pipeline.attach({ interfaces: [...] })` defines both where the dispatcher is attached and the allowlist on which the hook runs; even when other rules or plugins attach the dispatcher to the same group of interfaces, the hook does not run outside its declared range. It does not turn a vtap into a netdev.
- By default an interface with a TC plugin hook on its ingress does not use the flow cache, and the hook sees every packet that comes in. A `pre_forward` hook that only decides about new connections can declare `flow_cache: "new_flows"` and then no longer turns the cache off, see "Hooks that only see new connections (`flow_cache`)" below.
- Dynamic TC/XDP adapters can set `binding_required: true` and declare `dataplane.hook_bindings.v1` in `compatibility.features`. Then the `hook_bindings` resource has to be declared, and the hook is attached only with an enabled record for it that has a valid, non-empty `interfaces`; when the record is missing, disabled, damaged or cannot be read, the hook is not attached and does not fall back to global or to the static `interfaces`. Bound interfaces that do not exist are skipped as long as another one is attached, and are attached a few seconds after they appear. When none of them exists, a write with `apply` fails, the record is stored all the same, and nothing is attached when one appears: the plugin has to follow `net.link` and write the binding again, as the `pipeline` scaffold of `veer plugin init` does. Hooks without this flag keep their old meaning.
- A `hook_bindings` record can have `idle_maps: ["map_a", …]` (runtime feature `dataplane.idle_maps.v1`, SDK contract 40): it lists maps of the hook's object that no feature uses at the moment. The host creates them with 1 entry, so a large table (an LRU hash, for example, takes all its memory when it is created) takes no memory until the feature is turned on. It works only for hash, LRU hash, per-CPU hash and LPM trie; other types and maps shared by the host are ignored. When an object has several hooks, the record of every hook has to list the map. After a name is removed from the record, the host rebuilds the map with its original size in the same reconcile (starting empty) and keeps the other maps as usual; the other way round it is the same, and the contents are dropped when a name is added. So change the binding first and write the configuration that uses the map afterwards. Lookups of these maps in a program find nothing, and updates push each other out: list only maps that really no code path uses. Older hosts ignore this field; in a hot restart to an older host with maps of 1 entry, the older host finds that the sizes do not match and starts all maps of the object empty, and the plugin writes them again.
- A `hook_bindings` record of a TC hook can have `output_interface: "eth0"` (runtime feature `dataplane.hook_output.v1`, SDK contract 43): the interface the hook sends the frames it takes to, such as the physical port under a tunnel or a PPPoE session. The host follows it when it decides whether device limits can wait in a queue (`docs/DEVICES.md` 3.6): for an ingress hook on one end of a veth pair, what the other end sends leaves by this interface; for an egress hook, what its own interface sends. It is a statement about the hook, not an instruction: it changes neither where packets go nor any permission.
- `vtolocal` uses a single dummy to connect to the Linux network stack; the direct mode of `wan_core` uses a dummy, `segmented_veth` creates a local/pipeline veth pair, and `direct_gro` uses the single `veerwan` from the helper. All of these are explicit L3 or segmentation boundaries, not logical veer nodes.

Dataplane plugins such as PPPoE, firewall or VXLAN should therefore be implemented as a logical chain first. Create system interfaces such as dummy/veth/tun/bridge only when Linux itself has to see the L3 boundary or an explicit segmentation point is needed; the plugin node itself never takes a netdev.

The recommended way is to declare the intent in `pipeline_attach` of the manifest; the concrete pre/post stage, the prog-array slot and the insertion point in the core are decided by the Veer runtime:

```json
"pipeline_attach": [
  {
    "id": "firewall-pre",
    "direction": "forward",
    "priority": 100,
    "program": "firewall:tc_filter",
    "mode": "drop",
    "interfaces": ["br-lan"]
  },
  {
    "id": "observe-after-core",
    "direction": "forward",
    "priority": 1100,
    "program": "observer:tc_post",
    "mode": "observe",
    "context": ["tc_plugin_ctx_v4", "tc_plugin_ctx_v6"]
  }
],
"hooks": [
  {
    "id": "firewall-after-decap",
    "engine": "tc",
    "stage": "pre_forward",
    "priority": 200,
    "after": ["pppoe_client/pppoe-ingress"],
    "before": ["packet_observer/capture"],
    "program": "firewall:tc_filter",
    "mode": "drop"
  }
]
```

`before`, `after` and `packet_metadata` exist only in `hooks`, which names the concrete stage with `stage`; an entry of `pipeline_attach` with one of them is refused at registration.

The current TC pipeline covers:

- `pre_forward`: before the core looks up rules; for PPPoE/VXLAN decapsulation, early drops and preparing headers.
- `post_lookup`: after the core has found a rule and before the forward rewrite is done; for reading `tc_plugin_ctx_v4/tc_plugin_ctx_v6`, which are separate per address family, to observe or to set light marks.
- `post_apply`: after the forward rewrite and checksum update and before the final redirect; for encapsulation or auditing that depends on the rewritten L3/L4; registered with `phase: "after_apply"`.
- `pre_reply`: before the lookup of the reply flow; for preparing the reply direction.
- `post_reply`: after the lookup of the reply flow and before the reply rewrite; for reading the flow context or preparing replies.
- `post_reply_apply`: after the reply rewrite and checksum update and before the final redirect; for encapsulating PPPoE/VXLAN replies; registered with `direction: "reply", phase: "after_apply"`.
- `attach=ingress|egress`: one logical chain can be bound to the TC ingress or egress of real interfaces separately, each with its own interface scope.

The shared prog-array of ABI v2 has a fixed size of 111 slots, and plugins only jump back to the continue slots in it; the hooks themselves are in the host's private `tc_plugin_hooks_v4`, which is not part of the plugin ABI, so plugin objects need no recompilation for it.

The limits on hooks have two levels:

- **Depth per interface**: on one interface and one attach direction (ingress/egress), a packet passes at most 8 hooks in each concrete stage and at most 14 over the three stages of the forward or the reply direction. Every hook takes two tail calls; this is what the kernel's limit of 33 tail calls per run leaves. Global hooks without `interfaces` count on every interface.
- **Capacity of the machine**: at most 32 hooks per concrete stage on the whole machine. Hooks on different interfaces do not add up, so 12 plugins, each bound to its own interface, can run at the same time.

Beyond the limits, plugins are admitted as a whole: plugins already running are kept first, the others are placed in the order of the chain, a plugin that does not fit gets an error of its own (which names the interface and the stage over the limit), the other plugins go on running, and the chain is never cut off. When a plugin that was refused is named by another plugin's `before/after`, that plugin then also gets an error by the ordering rules. In the capability interface, `runtime.tc_pipeline.stage_hook_limit/direction_hook_limit` are the limits per interface, `stage_hook_capacity` is the capacity of the machine, and `hook_limit_scope` is `interface`.

Outgoing PPPoE traffic takes `local0 -> pipeline peer TC ingress -> PPPoE stage -> physical WAN`, incoming traffic `physical WAN TC ingress -> PPPoE stage -> local0 ingress`. `local0` and the internal pipeline peer form the veth boundary managed by `wan_core`; the pipeline peer only does dataplane switching and should not be offered to users as a WAN interface.

When the host provides `dataplane.kfuncs.wan.v1` and the plugin's enhanced object is available, new PPPoE sessions use `direct_gro` instead: `local0 TC egress -> PPPoE stage -> physical WAN`; replies go directly into the GRO receive queue of `local0` after decapsulation, and only one WAN interface of the helper is created. WAN Core manages this boundary with `net.link.ensureHelperWAN({name, mtu, up})`, which keeps the permission, interface range and ownership checks for creating interfaces. With an old helper or none the veth path stays, and sessions already established keep their boundary until the next dial.

The dynamic PPPoE address, the peer address and the routes are published on this local boundary by `wan_core` and replaced on a redial; `vtolocal` is only for static local boundaries and should not manage the dynamic addresses of the same PPPoE interface.

The priority of the built-in `Veer Core` is fixed at `1000`:

- `priority < 1000`: plugins before the core.
- `priority > 1000`: plugins after the core.
- `priority == 1000`: refused, so that nothing competes with the core for the same place.

Within one concrete stage, `before/after` can declare constraints by the fully qualified `plugin_id/hook_id`. Explicit constraints come before the default priority; hooks without constraints are still ordered stably by priority, plugin ID and hook ID. A missing reference, a reference across stages, a reference to itself or a cycle puts the plugins involved into error for this round and takes them out of the chain, and the constraints of plugins that depend on them then fail as well; unrelated plugins go on running. The order is computed topologically only in a reconcile; the chain per packet is still the same prog-array tail calls, without additional map lookups in the hot path. The corresponding feature is `dataplane.hook_order.v1`.

### Packet metadata ABI v1

TC hooks on the same packet can exchange small structures of a fixed maximum size through `packet_metadata`, without changing the packet or adding a round trip to the control plane:

```json
"hooks": [{
  "id": "classify",
  "engine": "tc",
  "stage": "pre_forward",
  "priority": 100,
  "program": "classifier:tc_classify",
  "packet_metadata": [{
    "slot": 0,
    "namespace": "classifier/result",
    "schema_version": 1,
    "max_bytes": 16,
    "access": "read_write"
  }]
}]
```

- `namespace` is `owner_plugin/name`. Only the owner can declare `read_write`; consumers declare `read`, and version and length must match the owner's exactly.
- `slot` is the local binding slot inside the object, in the range `0..15`; in a reconcile the host maps at most 32 namespaces to separate global slots. A missing reference, a write without permission, a schema conflict or a conflict of local slots inside one object removes only the plugins involved.
- The object declares the binding map managed by the host and the four shared dual-stack maps with `VEER_DECLARE_PACKET_METADATA()`. For writing, fill in `payload` after `veer_packet_metadata_write_begin_for_skb()` and then call `veer_packet_metadata_commit()`; for reading, use `veer_packet_metadata_read_for_skb()` and check `payload_len`.
- Every address family uses its own per-CPU generation. Data not written for the current packet does not leak from the previous one, and a rearrangement of namespaces after a hot update does not reuse the contents of old packets.
- The core does one more lookup of the generation map only when the current interface really has a metadata hook. Plugin chains without metadata, and paths with plugins off, do not carry this cost.
- A hook after the core (`post_lookup`, `post_apply`) finds the metadata a `pre_forward` hook wrote on every packet of a connection, not only on the first one: an interface with such a hook does not use the flow cache, so both hooks run for every packet. No table by connection is needed to carry a label across the core.

The namespaces of packet metadata guard against mistakes between trusted plugins and are not a security sandbox against malicious eBPF; an object allowed into the dataplane can still change and drop packets or access the shared maps it declares. The order across plugins should also be declared explicitly with `before/after`. The corresponding feature is `dataplane.packet_metadata.v1`.

### Policy record ABI v1: exit selection and accounting by group

Plugins for steering, load balancing and accounting only classify: they write their conclusion into the host's shared per-CPU policy record `tc_policy_v1`, and Veer Core carries it out. The core knows only two abstract numbers, the ID of an exit target and the accounting group, and not whether the plugin classified by MAC, by GeoIP or by a hash.

```c
struct veer_tc_policy_v1 {
	__u32 egress_id;        /* ID of an exit target, 1..65535; 0 = the exit of the matching egress NAT */
	__u32 accounting_group; /* accounting group, 1..1023; 0 = no accounting */
	__u16 flags;            /* VEER_POLICY_F_* */
	__u16 reserved0;        /* write 0 */
	__u32 reserved1;        /* write 0 */
};
```

In the `pipeline_attach` entry, `policy` declares which fields the hook writes:

```json
"pipeline_attach": [{
  "id": "steer",
  "direction": "forward",
  "priority": 120,
  "program": "steer:tc_steer",
  "interfaces": ["br-lan"],
  "policy": ["egress", "accounting"]
}]
```

The object declares the shared maps with `VEER_DECLARE_POLICY()`, writes the record with `veer_policy_select_egress(id, flags)` and `veer_policy_account(group)`, and then tail calls back to the continue slot as usual:

```c
VEER_DECLARE_PROG_CHAIN_V4();
VEER_DECLARE_POLICY();

SEC("classifier/veer/steer")
int tc_steer(struct __sk_buff *skb)
{
	__u32 *exit = lookup_exit_for_source(skb);   /* the plugin's own classification map */

	if (exit)
		veer_policy_select_egress(*exit, 0);
	veer_policy_account(client_group(skb));
	veer_continue_pre_forward(skb);
	return TC_ACT_UNSPEC;
}
```

Rules:

- When a hook that declared `policy` is in the chain of the current interface and direction, the core clears the policy record before the chain and reads it once at a fixed place: in the forward direction after the `pre_forward` chain and before the rule lookup, in the reply direction after the `post_reply` chain and before the replies are rewritten. In the reply direction only packets that reach the reply core (replies that match a flow) are read and accounted; a group written by a packet that does not reach it is dropped. Interfaces and plugin chains without such hooks get no additional lookup, and the path of interfaces without a plugin chain does not change.
- `egress` can only be declared in `pre_forward` (forward direction, `priority < 1000`, not `after_apply`). `accounting` can be declared in `pre_forward`, `pre_reply` and `post_reply`, which count into the forward and reply counters respectively. The core ignores a field that was written without being declared, or written in a stage where it is not read. A `post_reply` hook can read the LAN client address of the reply from `tc_plugin_ctx_v4/v6`, so accounting of reply traffic by client belongs there.
- Exit selection applies to IPv4 packets that match an egress NAT, and to IPv6 packets that chose a target in IPv6 route mode (see "IPv6 route mode" below). Port forwards, transparent rules, packets to the host or local networks and all other packets without a matching rule ignore `egress_id`. The NAT type (symmetric or full cone) and the checks on the LAN side are still taken from the matching egress NAT; the exit target gives the exit interface, the source address, the L2 next hop and the rule ID.
- By default it takes effect only for the first packet of a new flow. An established flow stays on the exit it was created with, and a different choice for later packets does not affect it: the rule ID recorded in the flow is the rule ID of the exit target, by which the core finds the exit again. When the flags have `VEER_POLICY_F_REBIND`, the choice of this packet also applies to the established flow. If the exit differs, the core deletes the forward entry of the flow and drops this packet, and the next packet creates a flow with the new exit, the same handling as when an egress NAT rule changes. When the hook has declared `flow_cache: "new_flows"`, most packets of established flows are sent directly from the flow cache without passing the hook, and REBIND takes effect with the next packet of the flow that does pass it, usually within 1 second. To move or cut established long connections at once, use the eviction of flows described below.
- Fail-closed: when the chosen exit does not exist (not declared, disabled, deleted) or is down (its interface is gone, or it has no IPv4 address), the core drops the packet; flows already established on this exit are dropped as well and do not fall back to the default WAN.
- Reuse: the allocation of NAT ports, shared ports and the TIME_WAIT cursor, the flow cache, traffic statistics by rule ID and the inheritance in hot restarts are all the same as for ordinary egress NAT. The rule ID of an exit target is always `0xFFFF0000 | egress_id`, a range that is not given to other rules; as long as the contents of the exit do not change the revision does not change either, and neither hot restarts nor upgrades interrupt these flows.
- Accounting: `tc_policy_accounting_v1` is a per-CPU array of 1024 entries, with the packets and bytes per group for forward and reply (bytes are `skb->len` as seen by TC). The counters only grow; after a restart of the daemon (hot restarts included) they begin at 0, and readers treat a counter that became smaller as a reset. Group numbers are one namespace shared by the whole machine, so several plugins should agree on them. The convention of the bundled plugins: vpn_core takes the exit targets 64000..64999 (64000 + the exit slot; 64999 is never declared and makes rules without an exit fail closed) and the accounting groups 768..1023; multiwan takes the exit targets 63000..63999 (63000 + the line slot; 63999 is never declared and is used as a black hole). Other plugins should stay out of these ranges. The flow structure does not record the group, so accounting of replies is classified by the hooks of the reply direction themselves and does not depend on flows.

Reading the accounting (read only): a plugin uses `host.call("dataplane.accounting.read", [{"groups": [1, 2]}])` (needs the permission `dataplane.accounting_read`; without `groups` it returns all groups that are not zero), and HTTP uses `GET /api/dataplane/accounting?groups=1,2`. The result is `[{group, forward_packets, forward_bytes, reply_packets, reply_bytes}]`.

Handshake times (read only): `host.call("dataplane.latency.read", [])` returns how long the TCP handshakes over each exit took lately, the object of `GET /api/dataplane/latency` ([API.md](API.md)): `{"enabled": true, "window_seconds": 97, "interfaces": [{"interface": "ppp0", "samples": 412, "late": 3, "median_us": 23400, "p90_us": 81000}]}`. `samples` counts the connections that opened within a second and `late` those that took longer; `median_us` and `p90_us` are microseconds and are left out while `samples` is 0. It needs the permission `dataplane.flow_evict` or `dataplane.accounting_read`. While config `tcp_latency` is off, `enabled` is `false` and `interfaces` is empty. A device's own times are in `devices.list`. Feature `dataplane.tcp_latency.v1` (SDK contract 46).

The corresponding features are `dataplane.policy.v1`, `dataplane.egress_targets.v1`, `dataplane.egress_targets.ipv6_route.v1` (IPv6 route mode), `dataplane.egress_targets.ipv6_nptv6.v1` (IPv6 prefix translation), `dataplane.egress_targets.tcp_listener.v1` (TCP for a listener on this host) and `dataplane.accounting.v1`.

#### Exit targets: `egress_target_plans`

Plugins declare exit targets through the resource `egress_target_plans`, which has a fixed meaning. Records declared by enabled lab, preview and stable plugins take effect:

```json
{"egress_id": 2, "out_interface": "wan2", "out_source_ip": "", "redirect_mode": "", "enabled": true, "remark": "backup line"}
```

- `egress_id` is `1..65535` and unique on the whole machine. With duplicates, the order is by plugin ID and record key; the first one takes effect, and the others get an error and are skipped.
- `out_interface` is required; `out_source_ip` is optional and must be a local IPv4 address on this interface, by default its primary address. `redirect_mode` is the same as for egress NAT.
- `ipv6` is optional: `{"mode": "route"}` makes IPv6 packets that chose this target leave by the same exit (see "IPv6 route mode" below); `{"mode": "nptv6", "lan_prefix": …, "prefix": …}` also replaces the LAN prefix by that of the line (see "IPv6 prefix translation (NPTv6)" below); when left out, or with `{"mode": "off"}`, the target applies only to IPv4.
- `tcp_listener_port` is optional: the port of a transparent listener on this host that takes the target's IPv4 TCP connections (see "TCP for a listener on this host" below); when left out, or with `0`, TCP leaves by `out_interface`.
- The host prepares exit targets as it prepares the exit of an egress NAT: it attaches the reply program to the exit interface, resolves the SNAT address and uses `prepared_l2` for exits that do no ARP. A target that could not be prepared is written in the down state, and packets that choose it are dropped.
- When a target is deleted, disabled or changes its contents (exit, address, L2), the host clears the flows and NAT ports that were established on the old one.
- While a target is `down`, the flows established on it are kept and their packets dropped as usual; when the same exit comes back, they go on forwarding, so that a short interruption does not cut all connections. ICMP errors (port unreachable and so on) that the LAN hosts of these flows send are dropped as well and do not leave by the kernel's default route.
- The host follows netlink events of the exit interface to refresh targets, even when no rule or egress NAT uses the interface: after its IPv4 address changes the target uses the new SNAT address (flows on the old one are cleared), when the address or the interface disappears the target is down at once, and after it returns the target goes back to `running` by itself. When an interface is deleted and created again (a PPPoE redial, for example), the target first needs the reply program on the new interface; the host does a full reconcile for that, and the target stays down until then. Changes of the neighbour table do not affect how targets are prepared and are only used to retry targets that are not running yet.
- State: `GET /api/egress-targets` and `dataplane.egressTargets.list()` (needs the permission `dataplane.flow_evict` or `dataplane.accounting_read`) return for every target the plugin it comes from, `egress_id`, rule ID, exit, SNAT address, status (`running`, `down` with the reason, or `pending` when not applied yet) and traffic statistics. Records whose `egress_id` duplicates another target or whose contents are invalid do not appear in the list and are only logged. For connections and speed see the egress NAT statistics on the diagnostics page (the items with `egress_id` in `GET /api/egress-nats/stats` and `GET /api/stats/current-conns`): steered traffic counts for the target and not for the egress NAT it matched.

One plugin can both declare exits and attach a classification hook, or one plugin can maintain the exits and another choose them by `egress_id`.

#### Tunnels without a device of their own

A plugin that encapsulates in eBPF needs neither a TUN nor a veth. Every tunnel is an exit target on the physical WAN, and the core tells the hooks which target a packet belongs to:

```json
{"egress_id": 2, "out_interface": "wan0", "out_source_ip": "10.91.2.2", "remark": "tunnel A"}
```

- `out_source_ip` is the tunnel's inner address. The plugin adds it to the WAN as a further address (`10.91.2.2/32`). Several targets can name the same WAN, one per tunnel, also from different plugins.
- A `post_apply` hook (`phase: "after_apply"`) on the LAN interfaces encapsulates. The packet is translated already, and `veer_rule_egress_id(ctx->rule_id)` returns the `egress_id` the packet leaves by, or 0 for any other rule. It is set on every packet of the flow. The hook pushes the outer header for its own targets and passes every other packet on, so tunnel plugins on one WAN need not agree on priorities.
- A `pre_reply` hook on the WAN takes the outer header off before the core looks for the flow. The later reply stages have the same `rule_id`.

```c
SEC("tc/veer/post_apply")
int tc_encap(struct __sk_buff *skb)
{
	struct tc_plugin_ctx_v4 *ctx = veer_lookup_plugin_ctx_v4_for_skb(skb);
	struct tunnel *tunnel = 0;

	if (ctx && ctx->have_rule && ctx->final_action == TC_ACT_REDIRECT)
		tunnel = tunnel_of(veer_rule_egress_id(ctx->rule_id));   /* the plugin's own map */
	if (tunnel && push_outer_header(skb, tunnel) < 0)
		return TC_ACT_SHOT;
	veer_continue_post_apply(skb);
	return TC_ACT_UNSPEC;
}
```

What such a tunnel has to do itself, or cannot do:

- The core checks packets against the MTU of the WAN and does not know the outer header. The plugin has to leave room for it, for example by lowering the MSS of TCP connections.
- The next hop is the one the WAN's route gives for the inner destination, normally the gateway. The tunnel endpoint has to be reachable through it.
- It carries forwarded IPv4 only. IPv6 route mode, traffic of the router itself and `tcpdump` of the inner packets need a device.
- A hook after the core sees every packet and therefore keeps the flow cache off for the interfaces it is bound to. Bind it to the LAN interfaces that use the tunnel, not globally.

A tunnel with a device (a TUN, or a kernel tunnel, which needs only one device in external mode for any number of tunnels) has none of these limits: it is an exit target with that device as `out_interface`. The root test `root_policy_egress_targets_tunnel_without_a_device` in `crates/veer-app/src/kernel_policy_linux/root_tests.rs` has a complete IP-in-IP example. For why targets keep naming an interface see [PLUGIN-EXTENSIBILITY-EVAL.md](PLUGIN-EXTENSIBILITY-EVAL.md).

#### TCP for a listener on this host

A proxy core that reads packets from a TUN interface runs a TCP stack of its own for them. With `tcp_listener_port` the kernel's TCP does that work: the LAN's connections that chose the target open directly on a socket of the proxy core.

```json
{"egress_id": 2, "out_interface": "tun-exit", "tcp_listener_port": 7893}
```

- The listener is a transparent inbound (`tproxy` in sing-box and Mihomo) that listens on `127.0.0.1` with the option `IP_TRANSPARENT`, which needs `CAP_NET_ADMIN`. The connection keeps its addresses: the peer address of the accepted socket is the client, its local address is the destination the client asked for. `127.0.0.1` keeps the port closed to other hosts.
- It takes IPv4 TCP only, except connections to port 53: proxy cores that answer the DNS of the LAN do it on the TUN. These, UDP, ICMP and IPv6 go on to `out_interface`, so the target needs a working exit there as well.
- A connection leaves by `out_interface` as before when nobody listens on the port, or when the client uses a port again whose last connection has not run out yet. The same goes for all connections when the kernel cannot do it (it needs Linux 5.7).
- A connection stays with its listener until it ends, also when the client's packets choose another exit later. `VEER_POLICY_F_REBIND` has no effect on it; `dataplane.flows.evict` ends it with a reset to the client.
- It creates no flow. The statistics of the target count its bytes and connections, and the device table counts, limits and blocks its device as usual. An accounting group counts the packets from the client but not the replies.
- The core gives its packets the firewall mark `0x76670000`, and two IPv4 policy rules (priorities 5202 and 5203) with the routing table `0x76670000` deliver them to the local stack. The host adds these with the first target that has a listener and removes them with the last one; when something else removed them, it puts them back the next time it synchronizes its rules. They go through the `INPUT` chain of the host's firewall: a firewall that accepts only known ports there has to accept packets with this mark (`iptables -I INPUT -m mark --mark 0x76670000/0xffff0000 -j ACCEPT`).
- State: such targets have an additional `tcp_listener` object in `GET /api/egress-targets` and `dataplane.egressTargets.list()`: `{"port", "status", "active_connections", "error"}`. `status` is `running`, `down` (with the reason in `error`; TCP then leaves by `out_interface`) or `pending`. It says that the kernel hands connections over, not that somebody listens.
- Feature: `dataplane.egress_targets.tcp_listener.v1` (Linux, SDK contract 45).

#### IPv6 route mode

Veer has no IPv6 egress NAT; IPv6 packets from the LAN to the Internet are routed by the kernel. By default exit targets do not affect them. When a record has `"ipv6": {"mode": "route"}`, IPv6 packets that chose this target leave by its exit, with their addresses unchanged:

```json
{"egress_id": 2, "out_interface": "tun-exit", "ipv6": {"mode": "route"}}
```

It suits the TUN exits of proxy cores, and ISP lines where the LAN uses the prefix of that line. When several ISP lines share one LAN prefix, packets sent by another line are dropped by the ISP's source address filter and need address rewriting (see [EGRESS-IPV6.md](EGRESS-IPV6.md)).

- The kernel does the forwarding: the core only gives IPv6 packets that chose a target the firewall mark `0x76650000 | egress_id`, and the kernel forwards them by the target's own routing table (number `0x76650000 + egress_id`). Next hop, neighbour resolution, MTU and Packet Too Big are the same as with ordinary routing. The host manages two groups of IPv6 policy rules: one shared rule at priority 5200 lets marked packets first use routes of the main table that are more specific than the default route (`suppress_prefixlength 0`), so packets to the host, the LAN, connected networks and specific routes of the main table are not affected; at priority 5201 one rule per target points to its routing table. All these rules come before the IPv6 rules of wan_core. The upper 16 bits of the mark, `0x7665`, and this range of table numbers belong to the host, and plugins must not use them (`0x7666`, see `veer_nat` of `net.qdisc`, and `0x7667`, see "TCP for a listener on this host", are reserved as well).
- Next hop: the default route in the target's table copies the existing IPv6 default route on the exit interface (looked for in all routing tables, including the session tables of wan_core's segmented mode; the smallest metric wins, and with equal metrics the main table). An exit without neighbours (TUN, PPP, an interface with ARP off) gets `default dev <exit>` when it has no default route.
- Fail-closed: the target's table always has an `unreachable` default route. When the exit interface does not exist, is not up or has no link, or when there is no IPv6 default route on the exit, the kernel refuses packets that chose this target with an ICMPv6 unreachable, and they do not fall back to the default line. When the exit loses its link, the kernel deletes the route from the table at once, without waiting for a refresh by the host.
- It applies only to targets that declare route mode: IPv4 targets (without `ipv6`, or with `"mode": "off"`) and an `egress_id` that is not declared do not affect IPv6, and these packets go by the main table as before, the same as before SDK contract 33. Plugins that need to block IPv6 still have to drop packets themselves (for example `ipv6: "block"` of vpn_core).
- Stateless: IPv6 packets create no Veer flow, the hook runs for every packet (`flow_cache: "new_flows"` has no effect on them), and a change of exit takes effect with the next packet; `VEER_POLICY_F_REBIND` and the eviction of flows have no meaning for them. A plugin that steers by connection has to remember the choice for each connection itself. Fragments: IPv6 routers do not fragment, and when the exit's MTU is smaller the client gets a Packet Too Big and fragments itself; fragments after the first have no ports, so a hook that classifies by port cannot choose and these fragments go by the main table. Classifying by source address or MAC does not have this problem.
- Refreshing: the host follows link events of the exit interface and changes of IPv6 default routes in all routing tables and prepares the target's table again. When the daemon stops, these rules and tables are deleted; in a hot restart they are kept and taken over by the new process.
- State: targets in route mode have an additional `ipv6` object in `GET /api/egress-targets` and `dataplane.egressTargets.list()`: `{"mode": "route", "out_ifindex", "gateway", "table", "mark", "status", "error"}`. `status` is `running`, `down` (with the reason in `error`) or `pending` when not applied yet; an empty `gateway` means `default dev`. The IPv4 side and the IPv6 side are independent: on an exit without an IPv4 address the target's `status` is `down`, while `ipv6.status` can be `running`.
- Feature: `dataplane.egress_targets.ipv6_route.v1` (Linux, SDK contract 33).

#### IPv6 prefix translation (NPTv6)

When several ISP lines share one LAN prefix, packets sent by another line are dropped by the ISP's source address filter. On top of route mode, `"mode": "nptv6"` does stateless prefix translation on the exit interface by RFC 6296: outgoing packets get the LAN prefix in their source address replaced by the prefix of the line, and incoming packets get the destination address changed back.

```json
{"egress_id": 3, "out_interface": "wan2", "ipv6": {"mode": "nptv6", "lan_prefix": "2001:db8:1::/64", "prefix": "2001:db8:aa00::/56"}}
```

- `lan_prefix` (required): the prefix the LAN devices use, /1 to /64, with the host bits 0. Several LAN subnets can be written together as one shorter prefix.
- `prefix` (required): the prefix this line was given, usually the delegated prefix of the wan_core session (`pd_prefix`). It is not longer than `lan_prefix`, its host bits are 0, and it cannot contain `lan_prefix`. The mapped block used for the translation consists of the bits of `prefix` and then the bits of `lan_prefix` after the length of `prefix`, with the same length as `lan_prefix` (`mapped_prefix` in the state), so the k-th subnet of the LAN corresponds to the k-th subnet of the line's prefix. The host does not know the delegated prefix of the line and does not support `"auto"`: the plugin reads the prefix from the session state of wan_core, writes it into the record, and updates the record when the prefix changes.
- The algorithm is the same as `ip6tables -j SNPT/DNPT` of Linux: the prefix bits are replaced, and then a one's complement adjustment is added to one 16-bit word so that the one's complement sum of the address does not change; the checksums of TCP, UDP and ICMPv6 therefore need no change, and fragments and other protocols are translated as well. When `lan_prefix` is not longer than /48, the subnet ID (the 4th word) is adjusted; otherwise it is the first word of the interface identifier that is not `0xffff`, and an address whose four words are all `0xffff` cannot be translated, so these packets are dropped.
- The original packet inside ICMPv6 errors (Packet Too Big, unreachable, time exceeded and so on) is translated as well: the inner destination address on the way out, the inner source address on the way in. Errors sent by the router itself (whose outer address is not translated) also have the inner packet changed, so PMTU discovery and port unreachable reach the sender as usual.
- Programs: every NPTv6 exit has one program on its TC ingress and one on its egress (`nptv6_ingress`, `nptv6_egress`; exits without a link-layer header, such as TUN, PPP and tunnels, use the `_l3` versions), with priority 2, before Veer's other programs on the exit. They only look up the `nptv6_v1` table (LPM, the key is exit, direction and prefix, 512 entries) and translate only IPv6 packets whose source address (outgoing) or destination address (incoming) is in the prefix of an entry; other packets pass unchanged. The translation is by exit and does not look at the firewall mark: packets the host itself sends from an address of the LAN prefix through this exit are translated too. Interfaces without an NPTv6 target do not get these programs, and the forwarding path has no additional cost at all. In the runtime view these attached programs have the label `nptv6`.
- Conflicts and fail-closed: in the following cases the IPv6 side of the target is `down` (with the reason in `error`), and the kernel refuses packets that chose it with an ICMPv6 unreachable: the mapped block contains an address of the host (the line's prefix was already given to a LAN, for example, or is configured on the exit itself); the prefix overlaps that of another target on the same exit (two targets with the same `lan_prefix` and `prefix` share one set of translations); attaching the programs to the exit failed (tried again in the next reconcile); the exit has just appeared and does not have the programs yet (it recovers after a full reconcile, which the host does by itself). Targets are handled by increasing `egress_id`, and the one handled first takes effect. The fail-closed rules of route mode (no link on the exit, no default route) apply as well.
- The line has to route the mapped block to the exit (a delegated prefix is routed that way). When the prefix is configured directly on the link of the exit, the ISP looks for addresses of the mapped block by neighbour discovery; the host does not answer for them, so such a prefix cannot be used.
- State: `mode` of the `ipv6` object is `nptv6`, and there are also `lan_prefix`, `prefix` and `mapped_prefix`.
- Feature: `dataplane.egress_targets.ipv6_nptv6.v1` (Linux, SDK contract 34).

### Hooks that only see new connections (`flow_cache`)

The TC flow cache (top-level setting `kernel_tc_flow_cache`, see [README.md](README.md)) lets packets of established connections be sent directly at the entry of the dispatcher, before the plugin chain. So that hooks see every packet, interfaces with a plugin hook on their ingress write no cache records by default: with one hook on a LAN port, every upload packet of that LAN takes the full path.

Hooks that only decide about new connections (choosing an exit per new connection with `veer_policy_select_egress()`, for example) do not need the later packets. Such a hook declares in its `pipeline_attach` entry:

```json
"pipeline_attach": [{
  "id": "steer",
  "direction": "forward",
  "priority": 120,
  "program": "steer:tc_steer",
  "interfaces": ["br-lan"],
  "policy": ["egress"],
  "flow_cache": "new_flows"
}]
```

After that it no longer turns the interface's cache off. The hook sees the packets the cache did not take:

- the first packets of every connection, until the core has written a record for it;
- every TCP SYN, FIN and RST;
- about one packet per second of every established connection (a record is valid only within one connection time window; after it expires one packet takes the full path and writes it again);
- packets the cache never takes: ICMP, fragments, frames with a VLAN tag, IPv6 with extension headers, and connections the core does not forward.

It does not see the others. Therefore:

- it cannot count: `policy` must not have `accounting`, and the plugin's own statistics cannot stand for totals;
- choosing an exit works for new connections as usual; `VEER_POLICY_F_REBIND` on an established connection takes effect when the next packet of that connection reaches the hook, usually within 1 second; `dataplane.flows.evict` still takes effect at once;
- actions on established connections (dropping, redirecting) likewise take effect only with the next packet that reaches the hook.

Validation rules:

- the value can only be empty or `new_flows` (case does not matter, spaces around it are ignored), and only for hooks with `engine: "tc"`;
- it cannot be declared together with `accounting` in `policy` (such a hook does not see every packet and cannot keep accounts);
- it cannot be declared together with `packet_metadata` (packets sent from the cache did not pass this hook, so later hooks could not read the metadata it writes);
- only in `pre_forward`: forward direction, before Veer Core (`priority < 1000`), attached to the ingress (`attach` is `ingress` or `both`, not `egress`). In another stage the plugin goes into the error state, as with `policy` in the wrong stage.

An interface uses the cache only when every hook an incoming packet passes has declared `new_flows`: global hooks (without `interfaces`) count too, and so do both the forward and the reply chain. A single hook that needs every packet keeps the cache of the interface off. When the declaration of a hook changes, the host rewrites the chain configuration and invalidates all cache records, so a change from needing every packet to `new_flows`, or the other way round, takes effect at once. The attachments in the runtime view and in the plugin state have the field `flow_cache` (left out when not declared).

For the design and the measured numbers see [FLOW-CACHE-HOOKS.md](FLOW-CACHE-HOOKS.md).

### Evicting active flows

After switching an exit or blocking a client, a plugin can evict active flows by condition so that established long connections are affected at once:

```rust
host.call("dataplane.flows.evict", json!([{"client_mac": "aa:bb:cc:dd:ee:ff"}]))?;
host.call("dataplane.flows.evict", json!([{"client_ip": "192.168.1.20", "egress_id": 2}]))?;
```

- It needs the permission `dataplane.flow_evict`. At least one filter is required, and several must all match: `client_ip` (an IPv4/IPv6 address or CIDR), `client_mac` (resolved through the kernel's neighbour table to the current IPv4/IPv6 addresses of this MAC), `rule_id` (the kernel rule ID), `egress_id` (the same as the rule ID of that exit target), and `in_interface` or `in_ifindex` (the interface through which the flow comes in). `in_ifindex` also takes a list of up to 4096 indexes, and a flow that came in through any of them matches: one call for the ports of a bridge walks the connection table once instead of once per port.
- It evicts the forward and reply entries of the matching flows in `flows_v4/flows_v6` (the old bank included) and the `nat_ports` and `nat_peers` mappings that only they use, and corrects the usage counters and rule statistics. It returns `{"flows": n}`, where `n` is the number of flow entries deleted (one NAT session is usually two, forward and reply). When `client_mac` has no address in the neighbour table, nothing is evicted.
- The next packet of an evicted connection creates a flow again by the current policy, or is dropped by the plugin's filter rules; for TCP the remote end sees a new NAT port, and the connection usually breaks and is set up again.
- Over HTTP use `POST /api/dataplane/flows/evict`, with the same filters as above in the request body; administrator permission is needed.

The corresponding feature is `dataplane.flow_evict.v1`; the list is `dataplane.flow_evict.interfaces.v1` (SDK contract 47).

`hooks.attach()` still supports explicit `pre_forward/post_lookup/post_apply/pre_reply/post_reply/post_reply_apply`, for low-level tests or to name the concrete stage exactly; new plugins should prefer `pipeline.attach()`.

Without any Veer or egress NAT rule, hooks that explicitly declare `interfaces` can still attach the TC pipeline to the target interfaces; the forward and reply paths of Veer Core are then off, and the pipeline runs only the plugin chain. Plugins after the core still run, but `tc_plugin_ctx_v4/tc_plugin_ctx_v6` is a context cleared for the address family of the current packet, without the result of a rule or flow lookup.

A TC object that enters the `veer` pipeline must declare the shared prog-array map `tc_prog_chain_v4`, and after its work it should tail call back to the continue slot of its stage, unless the plugin explicitly returns a final TC action. A final action can only be `TC_ACT_OK`, `TC_ACT_SHOT`, `TC_ACT_UNSPEC`, the return value of a redirect helper, or `veer_tc_consumed()`. Return `veer_tc_consumed()` when the plugin has taken over the packet (a kfunc has sent a clone, for example): TC frees the original packet and reports success to the sender. Do not return `TC_ACT_STOLEN`: in Linux 6.6 and later the core programs are attached through tcx, which treats it as "go to the next program", so the original packet would still be sent; the helper header therefore no longer defines this constant. An eBPF tail call is a continuation and not an ordinary function call; after a successful tail call nothing returns to the plugin's old stack frame. A plugin after the core that wants to read the context of the matched rule has to declare both shared maps, `tc_plugin_ctx_v4` and `tc_plugin_ctx_v6`; only when the built-in core is really on and has matched a rule or a reply flow does the context of that address family have `have_rule` or `have_flow`. New plugins should include the current `plugins/include/veer_plugin_helpers.h` and recompile their objects with the ABI version, so that the shared prog-array has the same spec, and at the same time reuse the slots, the continue helpers, the wrappers for writing the skb, checksums and redirects, and the IPv4/IPv6/L4 parsing helpers.

Only trusted eBPF objects should be loaded in production. The service checks path, size, sha256, program type and section, but cannot prove that a third-party program never changes or drops packets.

When a stable or preview plugin registers an object or a UI entry, it must declare the sha256. With `variants`, the fallback and the artifact of every architecture must exist and each must declare its own correct SHA256; staging and `veer plugin test` check the path, size, hash, ELF, program section/type and state maps of every one, not only of the host's architecture. When an object or UI entry of the manifest leaves out `sha256`, the host computes the digest from the file that comes with the plugin and checks it again when loading; the artifacts of `variants` have a digest per architecture and have to be written out.

To keep connection tables or tunnel state across versions of an object, a state contract for its private maps has to be declared in the object's entry (the arguments of `ebpf.loadObject()`):

```json
"ebpf_objects": [{
  "id": "dataplane",
  "path": "dataplane.o",
  "state_maps": [
    {"name": "sessions", "policy": "preserve", "schema_version": 1}
  ]
}]
```

An ordinary reconcile with the same object definition keeps the existing maps. When the contents of the object change, a private Hash/Array, per-CPU, LRU or LPM trie map keeps its FD only when the old and the new version both declare `preserve`, the `schema_version` is the same and the kernel map spec is compatible; the reuse happens before the new programs are loaded and the double-bank chain is switched, without copying entries and without a half-migrated state. When a map declared as preserved is removed, gets another version or becomes incompatible, the candidate update fails and the old chain stays. When old state really has to be dropped, the new version must explicitly declare `{name: "sessions", policy: "reset"}`; this change goes into the package's runtime surface and permission summary and cannot happen silently. A step back to an older version of the plugin (a rollback, or the recovery after a failed observation period) is the exception, since the older version cannot declare anything about maps it does not know: it keeps the state maps that both versions have in the same schema and starts with the others empty; when what is left does not fit either, all of them start empty. The host logs that last case. The same goes for a hot restart of the daemon that loads an older version of a plugin, and for the return to the newer version when the step back itself fails. Prog-arrays, ring buffers, maps of maps and maps that refer to sockets or devices cannot declare `preserve`.

Maps that declare `preserve` (or `migrate`) are also kept across a hot restart of Veer: before it closes any runtime, the old process pins these maps in the hot restart directory (`<bpf state>/hot-restart/plugin-maps/`) and records the `state_maps` contract of the object; when the new process loads the same object of the same plugin, it treats them as the previous object and decides what to reuse by the same checks of contract, schema version and map spec as above. When a check fails, that is only logged and the object is loaded with empty maps, so loading does not fail because of it. After the plugin reconcile of the start phase, the host releases these pins, and state that no object has taken over is dropped with them. This applies to TC pipeline, XDP and Netfilter plugins; TC `observe` plugins attached directly do not support `state_maps`. During the handover the old process's plugin chain reads these very maps, and after the new chain takes over it goes on reading them, so filtering and counting have no gap. Maps that do not declare `preserve` still start empty, and the control plane has to write them again in its reconcile. Plugin timers exist only in the memory of the process and have to be set again in the reconcile after a hot restart, with the time that remains.

A change of a map's schema uses an explicit migration with two maps that can be rolled back; a one-time copy in place, not coordinated with the dataplane that still writes the old map, is not possible:

```json
"ebpf_objects": [{
  "id": "dataplane",
  "path": "dataplane.o",
  "state_maps": [
    {"name": "sessions_v1", "policy": "preserve", "schema_version": 1},
    {"name": "sessions_v2", "policy": "migrate", "schema_version": 2, "migrate_from": "sessions_v1"}
  ]
}]
```

```rust
"onEBPFStateMigrate" => {
    let migration = &msg.ctx["ebpf_migration"];
    let page = host.call("ebpf.mapScan", json!([migration["object_id"], migration["source_map"], {
        "cursor": migration["cursor"], "limit": migration["max_entries"], "max_bytes": migration["max_bytes"]
    }]))?;
    let entries = js::array(&page["entries"]);
    if !entries.is_empty() {
        let operations: Vec<Value> = entries.iter().map(|entry| json!({
            "op": "put", "object": migration["object_id"], "map": migration["target_map"],
            "key": entry["key"], "value": convert_session_v1_to_v2(&entry["value"])
        })).collect();
        host.call("ebpf.mapTransaction", json!([{"operations": operations}]))?;
    }
    Ok(Outcome::Value(json!({"done": page["done"], "cursor": page["cursor"], "processed": entries.len()})))
}
```

For the whole observation period of the candidate, the new object has to keep the old map, fall back to it when a lookup in the new map finds nothing, and write additions, updates and deletions in both schemas. The host cannot prove with the verifier that a third-party object really does the double writing, so this remains part of the contract for trusted dataplane plugins. The migration handler works on one batch at a time, and its return value must contain `done/cursor/processed`; an unfinished batch must advance a non-empty hexadecimal cursor and report `1..256` records processed. The host runs at most 65536 batches and 5 minutes in total, and every call is still bound by the 20 seconds of a handler. In the migration phase only `ebpf.map_read`, `ebpf.map_write`, logging and `plugin.host()` are available; KV, resources, network and timers cannot be changed.

When any batch, the replay of resources afterwards or the commit of the resource transaction fails, the migration stays pending, the candidate update returns a failure, and the hot update transaction restores the old catalog, the old chain and the source map, which the double writing has kept up to date; the source map keeps its state only when the version rolled back to still declares `preserve` for it with the same schema. Once the version with the migration is stable, the next version changes the new map to `preserve` and the old one to `reset`; only the version after that can delete the definition of the old map. The corresponding feature is `ebpf.map_migration.v1`.

## XDP dataplane plugins

XDP plugins use `engine: "xdp"`, can only register `pre_forward` hooks or `forward` hooks with `priority < 1000`, and must declare explicit ingress interfaces. XDP has no egress hooks and cannot read `tc_plugin_ctx_v4/tc_plugin_ctx_v6`; use a TC stage when the result of the core's lookup, the reply direction or the rewritten packet is needed.

The object of an XDP plugin must declare the shared `xdp_prog_chain` with 24 entries and call `veer_xdp_continue(ctx)` after its work to go to the next hook. The end of the chain returns `XDP_PASS`, and the packet goes on into the existing TC and system path. Hooks are ordered stably by priority, plugin ID and hook ID and are in the Dispatcher's private `xdp_plugin_hooks`. An interface has at most 14 XDP hooks (two tail calls each) and the machine at most 32; beyond that only the plugins that do not fit are refused, as with TC, and plugins already running are kept first. Updates switch atomically between two banks; every bank has a complete configuration of its own, and the switch only flips one `active_bank`, so a packet never reads a mixture of two banks.

```c
#include "../include/veer_plugin_helpers.h"

VEER_DECLARE_XDP_PROG_CHAIN();

SEC("xdp/veer/filter")
int xdp_filter(struct xdp_md *xdp)
{
	struct veer_packet pkt;
	struct veer_l2_info l2;

	if (!veer_packet_from_xdp(xdp, &pkt) || !veer_parse_l2(&pkt, &l2))
		return VEER_XDP_PASS;
	if (should_drop(&pkt, &l2))
		return VEER_XDP_DROP;
	veer_xdp_continue(xdp);
	return VEER_XDP_PASS; /* reached only when the continue slot is not available */
}
```

The helpers include `VEER_XDP_ABORTED/DROP/PASS/TX/REDIRECT`, `veer_packet_from_xdp()`, `veer_xdp_adjust_head/tail()`, `veer_xdp_redirect_map()` and `veer_csum_diff()/veer_csum_fold()`; the L2/L3/L4 parsing helpers are shared with TC. When kernel UAPI types are needed, include `<linux/bpf.h>` (or `vmlinux.h`) first and the helper afterwards, and `__sk_buff`/`xdp_md` then use the kernel's definitions; in the other order the helper's `BPF_FUNC_*` macros collide with the kernel's enum.

An XDP hook can write a small record of at most 32 bytes, aligned to 4 bytes, into the metadata area in front of the packet with `veer_xdp_meta_reserve(xdp, len)`, and a TC hook on the same ingress reads it back with `veer_skb_meta(skb, len)`, for example to pass the result of an XDP classification to the TC stage. When the driver does not support metadata, reserve returns a null pointer, and the reader must treat a missing record as "not classified".

When one of a hook's `interfaces` does not exist, only this interface is skipped, with a hint in the plugin state, and the hook is attached on the others as usual; when none of a hook's interfaces exists, only this hook is removed, and there is an error only when no hook of the plugin can be attached. After the interface appears, the reconcile triggered by the link event attaches the hook again; it never turns into a global hook.

Veer uses a separate, minimal Dispatcher and does not change the experimental forward XDP NAT object. As long as there is a runnable TC/XDP plugin hook in the catalog, the core forwarding rules always use TC, so that the XDP core does not go around the plugin chain; XDP plugins can still run before TC on the same ingress. When the target interface already has an XDP program, a conflict is reported, and Veer neither replaces it nor takes it over. On all interfaces the Dispatcher first tries driver mode and uses generic mode when the driver does not support it (`xdp_generic` is on by default; with `false` only driver mode is used). Generic mode runs after the skb has been allocated and before TC, and a non-linear skb (a GRO aggregate, for example) first has to be copied into a linear buffer.

### TC fallback (`tc_fallback`)

Generic XDP needs a linear skb with room for the XDP headers, so every GRO aggregate (up to about 64 KB) is allocated again and copied as a whole, whatever the program does; bulk TCP over veth loses about 40% through this. With `tc_fallback: "object:program"` an XDP hook can name a tc program in the same object, which runs instead on interfaces without native XDP:

- The host first tries driver mode on the interface; when that works, the whole chain is in the Dispatcher. When it fails (no driver support, an MTU that is too large, another XDP program already on the interface and so on), the hooks at the end of the chain that all declare `tc_fallback` run on TC ingress instead, attached directly in the order of the hooks, before the Veer core:
  - Every hook bound to the interface has `tc_fallback`: the whole chain is in TC, and no Dispatcher is attached to the interface.
  - A hook in the chain has no `tc_fallback`: generic XDP always runs before TC, so the last hook without a fallback and the hooks before it stay in the Dispatcher in generic mode, the hooks after it run in TC, and XDP and TC are both attached to the interface. The Dispatcher removes these hooks from its mask for the interface, so each hook runs only once. When the last hook of the chain has no fallback, the whole chain uses generic.
  - An interface has at most 8 TC fallback positions; of a longer tail only the last 8 go to TC.
- The way of attaching follows the core: when the core uses tcx (kernel 6.6+, without the experimental item `kernel_tc_legacy_attach`), the fallback programs are at the very front of the tcx list; otherwise they use cls_bpf with priority 1–8, below the core's 10/11/20/21. They do not go through the Dispatcher and use no tail calls.
- The tc program returns `TC_ACT_UNSPEC` (-1, which is `TCX_NEXT`) to let a packet pass and `TC_ACT_SHOT` (2) to drop it. Do not return `TC_ACT_OK`: it makes cls_bpf end the traversal before the core.
- It is in the same object as the XDP program and shares all maps of the object (`state_maps` included), so the control plane maintains only one state. This is the only exception to "one eBPF object cannot carry several dataplane engines" below: the tc program is only a stand-in for the XDP hook and not a TC hook of its own.
- On TC ingress the outer VLAN tag is already in `skb->vlan_tci`, and the data of L3 devices (PPP, WireGuard, tun) starts at the IP header. A GRO aggregate has only the headers in its linear area; a program that has to read deeper must call `bpf_skb_pull_data()` first, or it mistakes normal packets for truncated ones.
- Fallback positions do not count as TC plugin hooks and do not affect the flow cache (`tc_flow_cache_plugin_hooked()`). In a hot restart the old process pins the tcx links and leaves the cls_bpf filters in place, and the new process replaces the programs in the same positions, so there is no gap during the handover; cls_bpf filters left by a process that crashed are cleaned up when a new process starts.
- `xdp_plugin_no_tc_fallback` in `experimental_features` turns the fallback off, and interfaces without native XDP go back to generic mode; this is for troubleshooting and comparison.
- `plugin.attachments()` reports by hook and interface: a hook that runs in TC has `tc`, and hooks that stay in the Dispatcher on the same interface have `generic`. A plugin that uses this field has to declare `dataplane.xdp_tc_fallback.v1` in `compatibility.features` (staging a package adds it automatically).

### TC egress programs (`tc_egress`)

An XDP hook only sees packets that come in. A plugin that has to know what was sent on its interfaces (the connection tracking of a firewall, for example, which remembers the connections opened by the host and by Veer's forwarding and lets their replies in) can name another tc program in the same object with `tc_egress: "object:program"`:

- The host attaches it at the very front of the TC egress of every interface the hook is bound to, whether the hook runs on the ingress in the Dispatcher (driver or generic) or through `tc_fallback`. It is attached in the same way as `tc_fallback`: at the head of the tcx list, or as cls_bpf with priority 3–8 (egress and ingress each have their own filter table), before the egress programs the core may attach. The one exception is the program of an NPTv6 exit: it runs first, so the hook sees the address the packet leaves with, the same that a reply comes back to. At most 6 hooks with `tc_egress` fit on one interface.
- It only observes: it must return `TC_ACT_UNSPEC` (-1) and must not drop or change packets. It sees packets as they leave the interface: what the Veer core forwards (including the fast path of the flow cache and `bpf_redirect_neigh`), addresses after egress NAT and after the prefix translation of an NPTv6 exit, and packets of the host's own stack all pass it; packets sent by XDP_REDIRECT/XDP_TX, AF_XDP, or AF_PACKET with `PACKET_QDISC_BYPASS` do not pass TC egress and cannot be seen. Packets forwarded by the core's XDP engine cannot be seen either; but while an XDP plugin hook is running the core always uses TC, so this has no effect at present.
- The skb of TCP sent by the host is a clone: the program should only read the headers and not call `bpf_skb_pull_data()`, which would make a copy. When the headers are not in the linear area, skip the packet.
- Ingress and egress come as a pair: when attaching the egress program fails, that counts as a failure to attach the hook and the whole reconcile reports an error (as with `tc_fallback`), so there is no state in which only the ingress runs.
- A `hook_bindings` record can have `tc_egress: false` to leave out the egress program for this binding only (when a firewall turns connection tracking off, for example); it is attached when the field is missing or `true`, and always for hooks without a binding record.
- `plugin.attachments()` reports one more record per interface, with `attach: "egress"` and `xdp_mode: "tc"`.
- Hot restarts work as for `tc_fallback`: the old process pins the tcx links, cls_bpf filters stay in place, and the new process replaces the programs where they are. When the predecessor is a version that ran them ahead of the NPTv6 program, the new process attaches its own behind that program first and then takes the old ones off. **Risk when downgrading**: an older version of Veer that does not know the egress position ignores them when it takes over; tcx links are released with their pins, while on cls_bpf kernels (5.10/5.15/6.1) an orphaned egress filter stays until the interface is deleted or `tc filter del` is run by hand. Before a downgrade, turn off the feature that uses it in the plugin.
- It costs nothing to those who do not use it: without a hook that declares `tc_egress` nothing is attached, and with one only the transmit path of the bound interfaces has one more program, while other interfaces are not affected.
- It needs the host feature `dataplane.xdp_tc_egress.v1` (SDK contract 18). A plugin can look at `plugin.host().available_features` first and, on older hosts, leave `tc_egress` undeclared and run as usual without the egress side.

Without XDP hooks, with the plugin disabled or with the plugin system off, the Dispatcher is removed from the interface completely and adds no lookup to the hot path without plugins; a Dispatcher left by a previous process is removed at this point too. After an interface has been deleted, one created again under the same name is attached by its new ifindex; crash recovery checks both the start time of the original process and the XDP program ID and never blindly deletes other programs by an old ifindex.

In a hot update (the hot restart of `deploy.sh`) the old process does not remove the Dispatcher but pins `xdp_prog_chain` and records the attach points, and the old plugin chain goes on handling every packet during the handover. The new process first loads the complete plugin chain into a new Dispatcher, then replaces the old Dispatcher atomically by program ID with `XDP_FLAGS_REPLACE`, and last releases the pins; when the replacement fails midway, interfaces already replaced get the old Dispatcher back. The atomic replacement needs Linux 5.7+; on older kernels the Dispatcher is still removed on exit, and XDP plugins have no effect during the handover. An update of the object's contents can inherit compatible `state_maps`, and maps that declare `preserve` are handed to the new process in a hot restart as well (see `state_maps` above), so at the moment the new Dispatcher replaces the old one the rules are already in the maps; when a change of hooks, mode, priority or interface range fails, the old chain is not kept in secret.

One eBPF object cannot carry several of the dataplane engines TC, XDP and Netfilter at once. A plugin across engines should split its objects by engine, so that private maps have one owner and the control plane's map API has one target; when configuration has to be synchronized, the control plane updates each with a map transaction.

`dataplane.xdp_pipeline.v1` says that the host has the basic abilities for XDP programs, prog-arrays and listing interfaces. It does not promise that every network card supports native XDP; the final attach mode and conflicts are still given by the runtime attachment state. `dataplane.xdp_tc_fallback.v1` says that the host supports `tc_fallback` for XDP hooks, which also requires TC (clsact) to be available. `dataplane.xdp_tc_egress.v1` says that it supports `tc_egress` for XDP hooks, with the same requirement.

## Netfilter dataplane plugins

A Netfilter plugin declares its places in the native network stack in `hooks` of the manifest (the arguments of `hooks.attach()`), and Veer creates and holds the `bpf_link`. This is not a vtap, and it creates no netdev, Dispatcher or shared tail call map; plugins should not run attach commands themselves.

```json
"ebpf_objects": [{
  "id": "firewall",
  "path": "firewall.o",
  "programs": [{"id": "filter", "section": "netfilter/filter", "type": "netfilter"}],
  "state_maps": [{"name": "rules", "policy": "preserve", "schema_version": 1}]
}],
"hooks": [{
  "id": "forward-filter",
  "engine": "netfilter",
  "family": "inet",
  "hook": "forward",
  "phase": "filter",
  "namespace": "host",
  "priority": 100,
  "program": "firewall:filter",
  "mode": "drop"
}]
```

- `family=inet` expands into two links, IPv4 and IPv6, that share the same object and maps; `ipv4` or `ipv6` can also be chosen alone.
- `hook` supports `prerouting/input/forward/output/postrouting`, and `phase` supports `early/raw/mangle/dstnat/filter/security/srcnat/late`. One `namespace/family/hook/phase` has at most 8 hooks, ordered stably by `priority`, plugin ID and hook ID; `before/after` can override the default order.
- Plugins in the same placement form a logical chain through native Netfilter priorities. After a program returns `VEER_NF_ACCEPT`, the later plugins, nftables and system hooks go on; `VEER_NF_DROP` ends it at once. The TC/XDP continue helpers are not needed and cannot be called.
- A Netfilter hook is per namespace and not per interface. The range of interfaces must be decided by the BPF program from the ifindex in `nf_hook_state.in/out` together with a private map of the plugin; the control plane can update the range at run time with `ebpf.mapPut()` or `ebpf.mapTransaction()`. Do not write interface names into the object.
- Hooks in a named namespace also require the manifest to declare `net.namespace`, with the exact names or patterns granted in `control.namespace_access`; this permission only allows registering the granted placement, and no namespace operation is done during registration.
- The Netfilter context should be compiled with the BTF of the target kernel and CO-RE declarations. `plugins/include/veer_plugin_helpers.h` has the verdict constants but does not copy kernel structure definitions that drift easily.
- Without a Netfilter hook, with the plugin dataplane off or the plugin disabled, no object or link is loaded and the TC/XDP hot path does not change. After a namespace has been created again under the same name, the next reconcile attaches again by the new identity of the namespace.
- Changes of rules, interfaces and addresses should be made through compatible `state_maps` first, without replacing the link. When the kernel does not support atomic program updates for this type of link, an update of the object's code switches in two phases with a staging priority; a candidate that fails to load leaves the old link in place, but in the very short window of a successful switch the old and the new program may both exist. Plugins that do non-idempotent rewrites or NAT should put frequent changes into maps and upgrade the program code in a maintenance window.

`dataplane.netfilter_pipeline.v1` only says that the host passed the probes for Netfilter programs and native link attachment, not that conntrack, NAT expressions or all helpers of nftables can be reproduced. A plugin that has to read packet contents through an skb dynptr should also check `dataplane.netfilter_skb_dynptr.v1`; simple Netfilter plugins that do not read the packet body are not limited by this kfunc. Production plugins still have to verify the verifier, BTF/kfuncs and protocol behaviour on the target kernel.

## Network administration permissions

`net.admin`, `net.l2`, `net.tcp`, `net.udp`, `net.icmp`, `net.http`, `net.dns` and `net.tuntap` are granted in two parts: the general permission is declared in `control.permissions`, and the interface patterns and operations in `control.net_access`. Operations in a named namespace also have to declare `net.namespace` and `control.namespace_access`; there `host` is the initial namespace, and named namespaces are given as explicit names or patterns with `*`. Reading the neighbour table and the bridge FDB uses `neigh.read` and `bridge.fdb.read` and does not bring write permission with it; reading and changing the root qdisc of an interface use `qdisc.read` and `qdisc.write`. `net.udp` has `send`, `recv` and `exchange`; on Linux it tries to bind to the device of the declared interface, and it suits probes of the control plane, negotiation and light L4 management traffic; `net.tcp` is for the persistent sockets of the host described below. Dataplane tunnels still belong in TC/eBPF.

Every `net_access` entry can narrow the remote end of `http`, `dns`, `icmp`, `tcp` or `udp` with `remote_hosts`, `remote_cidrs` and `remote_ports` (`icmp` can only use `remote_cidrs`: ICMP has no ports, so it is refused in one entry together with operations that have `remote_ports` and needs an entry of its own). When all three fields are left out, the compatible meaning is "no limit on the remote end"; as soon as one is given, a request must satisfy it. Host names support exact values, `*`, or `*.example.com` with the wildcard only at the far left; CIDRs support IPv4 and IPv6; ports are `1..65535`. The raw TCP/UDP/ICMP APIs accept only IPs, so `remote_hosts` cannot authorize them. The host checks the endpoint again before connecting, on redirects, on UDP replies, on TCP accept and in a hot update of sockets; a remote address that cannot be parsed is treated as refused.

`net.http.request()` is a limited HTTP/HTTPS client with support for binding to an interface, a namespace, a source address, request headers, a bounded request body, redirects within the same origin, TLS 1.2+, private CAs and mutual TLS. It does not read the system proxy and does not allow reserved headers such as `Host` to be overridden. With a custom `resolver_ip`, the plugin needs `net.dns + operations:["dns"]` besides `net.http + operations:["http"]`, and the resolver endpoint must also be within the `remote_cidrs/remote_ports` range for DNS. The target URL and the resolver are two separate grants, and the HTTP permission cannot be used to reach an arbitrary DNS service indirectly.

`resolvers` (feature `control.dns_resolvers.v1`, SDK contract 36) gives 1–4 DNS servers that are tried in order: `"1.1.1.1"`, `"8.8.8.8:53"` or `"[2001:db8::53]:53"`, with port 53 by default; it cannot be used together with `resolver_ip` and cannot have duplicates. `net.http.request`, `net.dns.lookup` and `process.binaryInstall` (with `interface`) all accept it; the authorization is the same as for `resolver_ip`, every server must be within the DNS range of `net_access`, and `binaryInstall` also requires the plugin to have `net.dns`. When a server returns a non-zero RCODE such as SERVFAIL or REFUSED, times out or cannot be reached, the next one is tried; NXDOMAIN is a definite answer and is returned directly. Errors give the name of the RCODE and the extended error (RFC 8914 EDE, such as `server misbehaving (SERVFAIL, EDE 10 RRSIGs Missing)`); when all servers fail, the error lists each one: `lookup <name>: 1.1.1.1:53: ...; 8.8.8.8:53: ...`. When earlier servers fail and a later one answers, the result has `resolver_failures` (`["1.1.1.1:53: ...", ...]`), which the plugin can log. Without `resolvers` and `resolver_ip` the resolv.conf of the host is used as before. For requests through a tunnel such as a VPN exit, giving a list is recommended instead of depending on the single DNS server configured on the host.

**HTTP and SOCKS5 proxies** (feature `control.http_proxy.v1`, SDK contract 41): `proxy` sends the request through a proxy: `"http://host:port"` or `"socks5://host:port"` (`socks5h` is the same). The port is required, `https://` proxies are not supported, and a URL with credentials is refused; `proxy_username` and `proxy_password` (at most 255 bytes each) are sent as Basic authorization or by the user name method of SOCKS5 (RFC 1929). An `https` target goes through a `CONNECT` tunnel and TLS is checked against the target as usual; an `http` target is requested from an HTTP proxy with its absolute URL. `interface`, `source_ip` and `resolvers` apply to the connection to the proxy, and the timeout covers the proxy as well. The proxy resolves the target's name, so this host never does. Authorization: the proxy's address must be within the `http` range of `net_access`, and so must the target; a target given by name is refused when that range limits `remote_cidrs`, because its address is not known here (`0.0.0.0/0` together with `::/0` is no limit). Errors of the proxy start with `proxy <host:port>:`. Older hosts ignore the field and connect directly: check `available_features` first when that matters.

**Connections for several requests** (feature `control.http_keep_alive.v1`, SDK contract 42): with `reuse_connection: true`, a `GET` or `HEAD` request may keep its HTTP/1.1 connection for the next request of the plugin, and may use one that was kept, so that a file read in parts with `Range` needs one TCP and TLS handshake instead of one per part. The result then has `connection_reused`. A kept connection is used only by the same plugin and only when everything that decides where the connection goes and what it trusts is the same: scheme, host and port, the name that TLS checks, interface (with its index), namespace, source address, DNS servers, proxy with its login, CA and client certificate. The authorization is checked for every request as usual. A connection is kept for at most 10 s without a request and 5 minutes in all, at most 2 for the same target and 8 on the host; all of a plugin's end when it is stopped or reloaded. When a kept connection turns out to be closed before anything was received, the request is sent once more over a new one within the same timeout. Older hosts ignore the field.

The response body is read into memory as a whole, and a request fails when it exceeds `max_response_bytes`; it is never returned cut off. `max_response_bytes` is 4 MiB by default and at most 8 MiB (feature `control.http_large_response.v1`, SDK contract 29; the limit of earlier hosts is 4 MiB). By default the result has both `body_hex` and (when the body is UTF-8) `body_text`; `response_body` selects one of them: `"text"` returns only `body_text` (the request fails when the body is not UTF-8), `"hex"` only `body_hex`, and `"both"` is the default. With `max_response_bytes` above 4 MiB, `"text"` or `"hex"` must be chosen, so that one result never takes more memory than both encodings at the default limit. `bytes` is always the number of bytes of the body. To fetch data such as large subscriptions and rule sets:

```json
{"interface": "wan0", "url": "https://sub.example.com/list.yaml", "max_response_bytes": 8388608, "response_body": "text", "timeout_ms": 15000}
```

`net.dns.lookup()` supports `A/AAAA/IP/TXT/MX/SRV/CNAME/PTR` and lets you choose a UDP/TCP resolver, interface, namespace, source address and timeout. The number and total size of DNS answers are limited by the host; for both HTTP and DNS the main process opens the socket, and a plugin worker never gets a network FD. The corresponding features are `control.http_client.v1` and `control.dns_client.v1`.

Lengths are checked against the limit of each field (in bytes, after removing spaces at both ends): `url` of `net.http.request` is at most 4096 bytes, which covers percent-encoded Chinese, node names with emoji and subscription links; `name` of `net.dns.lookup` is at most 253 bytes, optionally with one more `.` at the end, and every label at most 63 bytes; `name` of `files.*` is at most 128 bytes. Beyond that the error is `<field> exceeds <limit> bytes`, and for a missing or empty field `<field> is required`. Identifier fields such as handles, ids and versions are at most 64 bytes, interface names 15. Hosts before v0.7.0 also limited `url`, the DNS `name` and the file `name` to 64 bytes and wrongly reported `url is required` beyond that.

```json
{
  "control": {
    "permissions": ["net.http", "net.dns"],
    "net_access": [
      {
        "interfaces": ["wan0"],
        "operations": ["http"],
        "remote_hosts": ["api.example.com"],
        "remote_cidrs": ["192.0.2.0/24"],
        "remote_ports": [443]
      },
      {
        "interfaces": ["wan0"],
        "operations": ["dns"],
        "remote_cidrs": ["192.0.2.53/32"],
        "remote_ports": [53]
      }
    ]
  }
}
```

`net.l2` has `send`, `recv`, `recvMany`, `exchange` and `exchangeMany`. By default `exchange`/`exchangeMany` send and receive the same EtherType; when the answer comes in another protocol phase, set `recv_ethertype`, and the runtime opens the receiving socket before it sends. A PPPoE disconnect, for example, can send discovery `0x8863` while it waits for session `0x8864`, so that a fast answer is not lost by sending first and listening afterwards.

Example:

```json
{
  "control": {
    "permissions": ["plugin.register", "net.admin", "net.l2", "net.udp"],
    "net_access": [
      {
        "interfaces": ["veer*", "br*", "wan*"],
        "operations": ["link.create", "link.delete", "link.master", "link.offload", "link.state", "addr.write", "route.write", "l2", "udp"]
      }
    ]
  }
}
```

Interface names are still checked for length and illegal characters at run time. Production plugins should grant only the prefixes of interfaces they create themselves as far as possible; physical ports need to be granted explicitly, one by one.

On Linux, the link objects returned by `net.link.get()` and `net.link.list()` contain `statistics` with `rx_packets/tx_packets/rx_bytes/tx_bytes/rx_errors/tx_errors/rx_dropped/tx_dropped`. They are read over netlink and add no instructions to the dataplane; a path such as a TC redirect to a dummy can go around the driver counters of that netdev, and such logical tunnels should read their own eBPF counters instead. `net.link.getOffloads(iface)` reads the current boolean states of `rx/tx/sg/tso/ufo/gso/gro/lro` through the ethtool ioctl, with the same result as `ethtool -k`; record them before a change and restore them exactly on teardown.

`net.neigh.list({interface,family,namespace,limit})` returns the IPv4/IPv6 neighbours of an interface, and `net.bridge.fdb.list({interface,namespace,limit})` the FDB visible on a bridge or bridge port. Both require an explicit interface name, return at most 1024 entries by default and 4096 at most, as `{items,truncated}`; when the limit is reached the caller should treat the result as a truncated snapshot. Example:

```rust
let neighbors = host.call("net.neigh.list", json!([{"interface": "br-lan", "family": "all", "limit": 1024}]))?;
let fdb = host.call("net.bridge.fdb.list", json!([{"interface": "br-lan", "limit": 1024}]))?;
```

A neighbour has `namespace/interface/ip/mac/family/state/vlan/flags/flags_ext/type`, an FDB entry `namespace/interface/bridge/mac/state/vlan/flags/flags_ext/type`. Reading uses a netlink snapshot of the control plane and does not enter the dataplane hot path; a named namespace still needs `net.namespace` and the corresponding `namespace_access`.

### Interface queues (root qdisc)

`net.qdisc.list`, `net.qdisc.replace` and `net.qdisc.delete` manage the root qdisc of an interface and support only the kinds on an allowlist, at present `cake` and `fq`. There are no classes, filters or ingress qdiscs, and arbitrary netlink attributes are not accepted. All three methods require `net.admin`; `list` requires `qdisc.read` on the interface, `replace`/`delete` require `qdisc.write`; a named namespace needs `net.namespace` and `namespace_access` here too. The host's own TC programs are attached to `clsact` and do not interfere with the root qdisc, nor it with them.

- `net.qdisc.list({interface?, stats?, namespace?})` returns `{items}`, each item being the root qdisc of one interface: `namespace/interface/ifindex/kind/handle/owned`; `handle` is written as `tc` does (`8001:`, and `0:` for the kernel's default). `owned` says that this plugin set it. Kinds on the allowlist also have `options` (with the same names as the options of `replace`; passing them back to `replace` as they are gives the same state). With `stats: true` there is `stats`: `bytes/packets/drops/overlimits/requeues/backlog_bytes/backlog_packets`, and for cake also `stats.cake`: `capacity_estimate_bps/memory_used/memory_limit` and `tins` with one item per tin (`threshold_rate_bps/sent_bytes/sent_packets/dropped_packets/ecn_marked_packets/backlog_bytes/peak_delay_us/avg_delay_us/base_delay_us/sparse_flows/bulk_flows/unresponsive_flows`). Without `interface`, all interfaces with `qdisc.read` are listed.
- `net.qdisc.replace({interface, kind, options?, namespace?})` sets the root qdisc and returns the item as it is afterwards. `options` is the whole value and not a merge: options that are not given go back to their defaults. A root of the same kind is changed in place by the kernel (handle and counters stay).
- `net.qdisc.delete({interface, namespace?})` deletes the root qdisc this plugin set, and the kernel then puts its default back; it returns `true`, or `false` when there is no qdisc of this plugin.

The options of cake (defaults in parentheses): `bandwidth_bps`, an integer in bit/s, 0…10¹² (0, no limit; the kernel stores bytes/s, rounded down); `diffserv`, one of `besteffort/diffserv3/diffserv4/diffserv8/precedence` (`diffserv3`); `flow_mode`, one of `flowblind/srchost/dsthost/hosts/flows/dual-srchost/dual-dsthost/triple-isolate` (`triple-isolate`); `nat`, boolean (false; the kernel needs conntrack); `veer_nat`, boolean (false, see below); `ack_filter`, `off/on/aggressive` (`off`); `overhead`, an integer -64…256; `mpu`, an integer 0…256 (0); `link_layer`, `none/atm/ptm` (`none`); `raw`, boolean; `rtt_us`, an integer 1000…1000000 (100000, target is 1/20 of it); `memory_limit` in bytes, 0 for automatic, otherwise 65536…268435456 (0); `wash`, `ingress` and `autorate_ingress`, boolean (false); `split_gso`, boolean (true); `fwmark`, an integer 0…4294967295 (0). Giving `overhead` turns on overhead compensation (that is, `raw: false`); with neither, the kernel's default `raw` applies; `raw: true` goes only with `overhead` 0 or none. Unknown options, wrong types and values out of range are errors that name the option.

`veer_nat: true` (runtime feature `control.net_qdisc.veer_nat.v1`, SDK contract 38; older hosts refuse it as an unknown option) makes cake on a WAN port recognize the devices behind Veer's NAT, and together with `flow_mode: "dual-srchost"` it divides the upload evenly among them. `nat` looks in conntrack, where Veer's NAT is not recorded, and `fwmark` only selects the priority, so neither replaces it. The host attaches a filter to cake that reads a mark, and the forwarding programs then write a device number into `skb->mark` before they rewrite the source address (it starts with `0x7666` and belongs to the host); without a cake that asks for it no mark is set. It can only be used in the host's namespace. When the kernel has no `cls_bpf`, the whole `replace` fails, the previous setting stays, and the error starts with `net.qdisc.replace: cake veer_nat:`. For details and limits see section 5 of [the qos design](plugins/qos/DESIGN.md).

The options of fq (runtime feature `control.net_qdisc.fq.v1`, SDK contract 44): `limit`, the packets it may hold, an integer 1…1000000 (10000); `flow_limit`, the packets of one connection, 1…1000000 (100); `orphan_mask`, how forwarded packets are divided into connections, 0…16777215 (1023, that is 10 bits of the hash). fq sends a packet no earlier than its departure time, which is what lets a device limit pace instead of drop (section 3.6 of [the device table](DEVICES.md)). On an interface with several transmit queues `replace` sets `mq` as the root and an fq with these options on every queue; it is changed and deleted like one qdisc, and when a queue refuses, the root is put back. In `list` a root `mq` has `leaf`, the kind all its queues have (missing when they differ), and `options` when that is fq.

Ownership: `replace` only takes over a default root of the kernel (major number 0 in the handle, such as `noqueue`, `pfifo_fast`, `fq_codel` or `mq`) or one this plugin set before; those added by an administrator or set by other plugins are always refused, with the present kind and handle in the error. The host writes the lease first (type `net.link.qdisc`, key `<interface>/qdisc`, original value "kernel default") and then changes the kernel, and withdraws a newly written lease when the kernel refuses. When the plugin is disabled or uninstalled, or with `net.lease.restore`, its root qdiscs are deleted; when an interface was deleted and created again (a change of ifindex, kind or MAC) or after a reboot, old leases are void and the new interface is not touched. Interfaces created by this plugin get no lease, and `replace` does not check the existing root, unless another plugin holds a qdisc lease on the interface: then `replace` is refused, `delete` returns `false`, and `owned` in `list` is false. Root qdiscs can also be set on interfaces created by other plugins (the bridge of lan_core, for example; `qdisc.write` is needed): the qdisc lease has nothing to do with who owns the interface, and the rules are the same as for an interface nobody manages; the owner of the interface cannot replace or delete a root that another plugin has leased, while its other properties can still only be changed by the owner. When the owner deletes the interface, the qdisc disappears with it; the deletion is not affected by the qdisc lease, and the lease that remains is only released in a clean-up. When a bridge device has a root qdisc other than the default, the core's direct path to the member port for next hops behind a bridge does not apply to this bridge (packets have to pass the queue of the bridge to be shaped); the host subscribes to TC events and decides again at once after a root qdisc is set on or deleted from a bridge, without waiting for the periodic check every 30 seconds. When the kernel has no cake, `replace` reports `net.qdisc.replace: the kernel has no cake qdisc (module sch_cake is not available)`.

```rust
host.call("net.qdisc.replace", json!([{"interface": "eth0", "kind": "cake",
    "options": {"bandwidth_bps": 20_000_000, "nat": true, "overhead": 18}}]))?;
let items = host.call("net.qdisc.list", json!([{"interface": "eth0", "stats": true}]))?;
let deleted = host.call("net.qdisc.delete", json!([{"interface": "eth0"}]))?;
```

### The device list (`devices.list`)

```rust
let list = host.call("devices.list", json!([]))?;
```

- Returns the same object as `GET /api/devices` (`enabled`, `capacity`, `sampled_at_ms`, `devices`, `cleanup`), with the fields described in section 11.1 of [API.md](API.md) and, for the SDK archive, which does not contain that file, under "Devices" in [PLUGIN-AI.md](PLUGIN-AI.md#4-host-calls) (`removable` and `name` of a device and `cleanup` of the list were added later and are missing on older hosts): all devices, combined from the device table, the neighbour tables of the LAN interfaces, the DHCPv4 leases and the reserved addresses, also when the device table is off. It has no connection counts (`connections`): counting connections means scanning the dataplane's flow table and is done only for the panel, on demand.
- It needs the permission `devices.read`. The list has the MAC, addresses and names of every device on the LAN, and this permission does not come with any other.
- There is no corresponding event; plugins that want to follow changes call it when they need it. A call makes the kernel confirm expired neighbours on the LAN interfaces, at most once in 30 seconds for the whole process, counted together with the API.
- It needs no additional feature; it is available from SDK contract version 26 on.

### Controlled network namespaces and TUN/TAP

A plugin cannot call `setns`, open `/dev/net/tun` or get a device FD itself. The main process provides `net.namespace.get/list/ensure/delete/release/owned` and `net.tuntap.ensure/close/read/write/list/owned`; only namespaces created and owned by the plugin can be deleted, and using an existing namespace from the allowlist does not give ownership of it. Requests of `net.link/addr/route/rule/neigh` and of `net.l2/udp/socket` can all have a `namespace`; sockets and raw L2 FDs are created in the target namespace and then held by the host. All members of a batch of routes, rules or neighbours must be in the same namespace, so that nothing pretends to be an atomic commit across namespaces.

Named namespaces, TUN/TAP devices and the network changes inside them are written into leases by the identity of the namespace. Disabling, uninstalling and crash recovery first restore the neighbours, rules, routes, addresses and links inside the namespace, then close the devices and delete namespaces the plugin created; when a namespace of the same name was replaced, only the ledger is cleaned and the new network objects are not touched. This scoped capability corresponds to `control.netns_scoped.v1`.

```json
{
  "control": {
    "permissions": ["net.namespace", "net.tuntap"],
    "namespace_access": ["veer-*"],
    "net_access": [
      {"interfaces": ["tun*", "tap*"], "operations": ["tuntap"]}
    ]
  },
  "compatibility": {
    "features": ["control.netns_provider.v1", "control.netns_scoped.v1", "control.tuntap_provider.v1"]
  }
}
```

```rust
let ns = host.call("net.namespace.ensure", json!([{"name": "veer-lab", "loopback_up": true}]))?;
host.call("net.tuntap.ensure", json!([{"name": "tun0", "namespace": ns["name"], "mode": "tun", "mtu": 1400, "up": true}]))?;
let packet = host.call("net.tuntap.read", json!([{"name": "tun0", "namespace": ns["name"], "max_bytes": 65535, "timeout_ms": 1000}]))?;
if packet["timed_out"] != true {
    host.call("net.tuntap.write", json!([{"name": "tun0", "namespace": ns["name"], "data": packet["data"]}]))?;
}
host.call("net.route.replace", json!([{"namespace": ns["name"], "dst": "192.0.2.0/24", "dev": "tun0", "table": 100}]))?;
```

`read/write` handle one packet of at most 65535 bytes at a time, and a read waits at most 15 seconds; they suit protocol negotiation, diagnostics and control traffic at a low rate. They go through the plugin's IPC and should not be used as the path per packet of a VPN, PPPoE or a tunnel; a production dataplane should be done by TC/eBPF objects, with the control plane only maintaining the state machine and the maps. The host keeps the FD and uses an internal wake-up channel, so that disabling a plugin does not wait for a long poll to time out.

Bridges, veths, dummies and macvlans created by a plugin, and changes to master, up/down, MTU, ARP, promiscuous mode, offloads, GSO, the root qdisc, addresses and routes of existing interfaces, are all written into leases of host resources. Leases are exclusive per property and record the value before the first change and the Linux boot ID; when the plugin is disabled, uninstalled or fails to load, they are restored in the order of their dependencies, and when the identity of an interface with the same name has changed or the system has rebooted, the old lease is only dropped and the new device is not changed. When the plugin itself puts a property, an address or a route it added back to the original value, the lease is released automatically. `net.lease.list()` reads the plugin's current leases; `net.lease.restore(type, key)` restores and releases one, and keeps the record for a retry when it fails. `net.link.delete()` can only delete links that this plugin created through the ensure APIs and still holds; an allowlist of interfaces does not allow deleting devices of the host or of other plugins.

`peer_internal: true` of `net.link.ensureVeth()` marks the peer end as an internal pipe (the pipeline end of the WAN boundary, for example): as long as this plugin still holds the veth pair and the identity of the interface matches the lease, the WebUI, `GET /api/interfaces` and the host's network topology interface do not list it; it can still be queried with `include_internal=true`. The mark is in the ownership record and is updated to the latest value when the method is called again for an existing veth; older hosts ignore the field. The host does not read a plugin's own resource records to find out what an interface is for.

To switch several routes, policy rules or static neighbours together, use `net.route.transaction()`, `net.rule.transaction()` or `net.neigh.transaction()`. A batch has at most 128 items; the runtime first does all checks of arguments, permissions, interfaces, lease conflicts and the kernel snapshot, then applies the items in order, and when any of them fails it restores the items already applied and the ownership ledger in reverse order. Transactions happen only in the control plane and add no instructions to the TC hot path. Single writes of routes, rules and neighbours use the same durable recovery path; a failed item keeps its journal and ownership, so that this entry is not written again, while unrelated entries go on. Recovery handles newer transactions first, stores its progress entry by entry, and first checks the current owner, the boot ID and the identity of the interface, so that an old snapshot does not act on an interface created again under the same name. Recovery must be complete before an uninstall; when it fails, the interfaces it depends on are kept for a retry. Example:

```rust
host.call("net.route.transaction", json!([[
    {"op": "replace", "request": {"namespace": "veer-router", "dst": "0.0.0.0/0", "gateway": "192.0.2.1", "dev": "wan0", "table": 100}},
    {"op": "delete", "request": {"namespace": "veer-router", "dst": "198.51.100.0/24", "dev": "wan0", "table": 100}}
]]))?;
```

ECMP and routing over several dial-up lines use the `nexthops` field of the same API; the runtime checks the `route.write` permission of every exit interface and writes the ifindexes of all next hops into the recovery lease:

```rust
host.call("net.route.replace", json!([{
    "dst": "0.0.0.0/0",
    "table": 100,
    "metric": 10,
    "nexthops": [
        {"dev": "wan0", "gateway": "192.0.2.1", "weight": 1},
        {"dev": "wan1", "gateway": "198.51.100.1", "weight": 2, "onlink": true}
    ]
}]))?;
```

A replace of a route, rule or neighbour writes nothing when the entry is already in place: when the slot has only this entry, its contents match the request and the lease has not changed, no journal is written (every write is a database commit with fsync) and netlink is not called, so no network event is produced that the plugin itself would receive. The comparison uses the values the kernel really stores: a default route (`default`, `0.0.0.0/0`, `::/0`) equals the destination with a zero prefix that the kernel dumps; an IPv6 route with `metric` 0 is stored as 1024 by the kernel, and its scope is always universe (`scope` in the request has no effect for IPv6). Older versions always judged default routes and IPv6 routes to be different, so every repair wrote them again and triggered the next repair (the PPPoE default route of WAN Core kept writing to disk in a real environment because of this).

A route supports 1 to 64 next hops, with a `weight` of 1 to 256. `nexthops` cannot be mixed with the top-level `dev/gateway`; MPLS, arbitrary encap/via and raw flags are not open to plugins. The journal of a route transaction stores and restores the original multipath and the kernel flags. Plugins that need this should declare `compatibility.features=["control.net_multipath.v1"]`.

With `ebpf.map_read` declared, `ebpf.mapGet(object, map, keyHex)` returns the value of an ordinary map as a hexadecimal string; `ebpf.mapGetPerCPU(object, map, keyHex)` returns an array of hexadecimal values by possible CPU, with the 8-byte alignment padding of each CPU already removed. `ebpf.mapScan(object, map, options)` uses the hexadecimal value of the last key as its cursor and reads at most 256 entries and 1 MiB at a time; under concurrent updates it is a best-effort snapshot, and per-CPU maps should still be read by known keys with `mapGetPerCPU`. The plugin can add these values up by its own value ABI, which suits packet and byte counters without atomic contention.

To consume a ring buffer continuously, prefer `ebpf.ringSubscribe()` in the registration phase, which delivers bounded batches actively to a persistent worker:

```json
"ring_subscriptions": [{
  "id": "kernel_events",
  "object": "dataplane",
  "map": "events",
  "handler": "onKernelEvents",
  "queue_size": 16,
  "max_records": 64,
  "max_bytes": 65536,
  "poll_timeout_ms": 500
}]
```

```rust
"onKernelEvents" => {
    for record in js::array(&msg.ctx["payload"]["records"]) {
        handle_event_hex(js::text(&record["data"]));
    }
    Ok(Outcome::Done)
}
```

A subscription requires `ebpf.load`, `ebpf.map_read` and `worker` together (native plugins do not need `worker`, and batches are delivered to the plugin instance itself). The reader in the host blocks until records arrive or the subscription stops, and does not wake up while the ring is idle; `poll_timeout_ms` is only the polling interval for the case that the host cannot wait in this way. The reader is decoupled from the worker queue; a slow handler blocks neither the eBPF dataplane nor the reader, but when the queue is full or the plugin's pending payload reaches 16 MiB, new batches are dropped. `ebpf.ringStats()` returns statistics of reads, deliveries, drops, handler errors and pending bytes. An object/map can have only one push consumer, and with a subscription `ringRead` can no longer be called on the same map. A recomputation of the dataplane first stops the old reader and subscribes to the FD of the current map after the object has been attached. This capability corresponds to `ebpf.ring_push.v1`.

For diagnostics on demand, the pull-based `ebpf.ringRead(object, map, options)` still works. It reads at most 256 records and 1 MiB at a time and waits at most 15 seconds; without data it returns `timed_out=true`, and at the limit of records or bytes `limit_reached=true`. Do the reading in another instance of the plugin with `worker.dispatch`, return after a bounded batch and continue with a timer or the next dispatch, so that the main instance is not blocked:

```rust
// A runtime_query action that reads one batch.
let batch = host.call("ebpf.ringRead", json!(["dataplane", "events", {
    "max_records": 64, "max_bytes": 262144, "timeout_ms": 1000
}]))?;
let records = js::array(&batch["records"]);
for record in &records {
    handle_event_hex(js::text(&record["data"]));
}
Ok(Outcome::Value(json!({"records": records.len(), "pending": batch["remaining"]})))
```

The host clones the FD of the current map for every pull read; when the dataplane is hot-replaced, the current batch stays at most until its timeout, and the next batch reads the new object automatically. The pull interface creates no background thread, and neither push nor pull exposes the FD of an eBPF map to the plugin worker. Plugins that need these interfaces can declare `ebpf.ring_push.v1` or `ebpf.bounded_reads.v1` in `compatibility.features`.

When the control plane has to update several items of eBPF configuration at once, use `ebpf.mapTransaction()`. At most 256 `put/delete` and at most 1 MiB of keys and values in total per call; the host first resolves and snapshots all slots, applies them under one runtime lock and restores them in reverse order on failure. The optional `commit` must be a `put` and always runs last: the plugin should first write the configuration into the inactive generation and then update the selector with `commit`, and the packet path reads only the generation the selector points to; only this gives atomic visibility. Changing an active map in bulk while it is read only has the rollback on errors and no atomic visibility per packet.

```rust
host.call("ebpf.mapTransaction", json!([{
    "operations": [
        {"op": "put", "object": "dataplane", "map": "config", "key": "01000000", "value": "0100000000000000"},
        {"op": "put", "object": "dataplane", "map": "config", "key": "02000000", "value": "0100000000000000"}
    ],
    "commit": {"object": "dataplane", "map": "config_generation", "key": "00000000", "value": "01000000"}
}]))?;
```

This capability corresponds to `ebpf.map_transactions.v1`. Transactions support only ordinary Hash/Array/LPM maps with raw values, not LRU, per-CPU, prog-array, map-in-map, socket/device references or ring buffers. An insertion into an LRU map may push out valid entries outside the transaction and cannot be rolled back completely, so it is refused before anything is written; the other types need an ABI of their own.

To create a separate layer 2 identity for one physical port, use `net.link.ensureMacvlan()`. The caller needs `link.read` on the parent interface and `link.create` on the child; the return value has the interface information and whether it was really created this time. A random MAC should be generated by the plugin once, persisted and reused on a redial, so that the upstream does not see a new device every time:

```rust
let result = host.call("net.link.ensureMacvlan", json!([{
    "name": "veerppp0", "parent": "eth1", "mode": "bridge", "mac": "02:11:22:33:44:55", "up": true
}]))?;
host.info(&format!("{} created={}", result["link"]["name"], result["created"]));
```

`mac` must be a non-zero unicast address. Before cleaning up, record and check `created=true` and delete only interfaces the plugin created itself. `net.link.getOffloads()` and `net.link.setOffloads()` call the ethtool ioctl directly from the host; the system needs no `ethtool` installed and no child process is started. Whether `setOffloads()` succeeds follows the same rule as `ethtool -K`: it is an error only when the requested state was not reached and nothing at all changed on the device; a partial effect counts as success. The only difference: when the kernel no longer supports UFO (from Linux 4.14 on), a request with `ufo: false` counts as success, while `ethtool -K` reports that it cannot be changed. `getOffloads()` also returns `tx_generic`: `true` means that the TX checksum offload finishes the checksum of any packet (`tx-checksum-ip-generic` of `ethtool -k`), `false` that it is off or covers plain IPv4 and IPv6 packets only, which matters to a plugin that puts a header in front of them. It is about the named interface alone: a VLAN, a bridge or a bond says `true` whatever the card below it does, so ask its parent or its ports. It is read only, `setOffloads()` does not take it, and older versions leave it out. Plugins that need these two APIs should still declare `control.net_offloads.v1`. `net.link.setGSO(iface, {max_size: mtu, max_segs: 1})` only sets the GSO limits of the device and does not guarantee that segmentation is done before TC egress runs; an encapsulator without GSO support also has to limit GRO/GSO on the ingress side or use an explicit segmentation boundary.

`net.udp.exchange` suits probes of the control plane with one request and one answer:

```rust
let reply = host.call("net.udp.exchange", json!([{
    "interface": "wan0",
    "remote_ip": "198.51.100.10",
    "port": 51820,
    "payload_hex": "01020304",
    "timeout_ms": 1000
}]))?;
if reply.is_null() {
    bail!("udp probe timed out");
}
```

`port` in `exchange` is the remote port, and the receiving side by default filters replies by the IP and port of the target. When `net.udp.recv` is used alone, `port` is the local port to listen on; to avoid ambiguity, use `remote_port` and `local_port` explicitly.

### ICMP probes

`net.icmp.ping({interface, remote_ip, local_ip?, count?, interval_ms?, timeout_ms?, size?, ttl?, namespace?})` sends ICMP echoes from an interface, for both IPv4 and IPv6. It is for plugins such as health checks over several lines, which then need no raw socket of their own and no separate worker for it. It needs the `net.icmp` permission and the `icmp` operation on the interface (feature `control.net_icmp.v1`, SDK contract 28); when that entry has `remote_cidrs`, `remote_ip` must be inside. Another network namespace also needs `net.namespace` and `namespace_access`.

- `interface` is required, and the probe is bound to it with `SO_BINDTODEVICE`; `remote_ip` is required and must be a unicast address; `local_ip` is an optional source address of the same address family as `remote_ip`. Link-local IPv6 addresses take their scope from `interface`.
- `count` is 1–10 (default 1), `interval_ms` is the time between two probes, 10–10000 (default 1000), `timeout_ms` is the time each probe waits for its reply, 1–30000 (default 1000), `size` is the number of payload bytes after the ICMP header, 8–1400 (default 56, the same as `ping -s`), and `ttl` is 1–255, with the system default when missing or 0 (the hop limit for IPv6). `(count - 1) * interval_ms + timeout_ms` must not exceed 30000 nor the time left until the current handler's deadline; otherwise it is an error, and the wait is not silently shortened.
- An unprivileged ICMP datagram socket is preferred (when `net.ipv4.ping_group_range` allows it, the kernel assigns the identifier per socket and delivers only replies that belong to it); when it is not allowed, a raw socket is used. A raw socket sees all ICMP messages in the namespace, and only those that meet all of these conditions count as replies: the source address equals `remote_ip`, the type is echo reply with code 0, the identifier is the one chosen at random for this call, the sequence number belongs to a probe still waiting, and the payload is exactly what that probe sent (with an 8-byte random cookie per call); for IPv4 the ICMP checksum is checked as well. Replies that arrive after `timeout_ms` do not count.
- The result is `{namespace, interface, family, remote_ip, local_ip, socket, count, sent, received, lost, rtt_min_us?, rtt_avg_us?, rtt_max_us?, probes, error?}`. `socket` is `dgram` or `raw`; `local_ip` is the source address given, or an empty string; `rtt_*` are in microseconds and appear only when replies were received. Every item of `probes` is `{seq, received, rtt_us?, bytes?, error?}`, where `bytes` is the length of the ICMP message of the reply (header and payload). When sending a probe fails (no route, for example), that is recorded only in the `error` of its item and not counted in `sent`, and the call as a whole does not throw; errors the network reports while waiting (ICMP unreachable, for example) are in the top-level `error`. When the socket cannot be created or bound, the call throws.
- Calls of native plugins in the host's network namespace are executed by the worker directly in the plugin's process, with the same probe code as the host's implementation (`crates/veer-icmp`); for another namespace the host executes them.

```rust
let result = host.call("net.icmp.ping", json!([{
    "interface": "wan1",
    "remote_ip": "2001:db8::53",
    "count": 3,
    "interval_ms": 200,
    "timeout_ms": 800
}]))?;
let healthy = result["received"].as_u64().unwrap_or(0) >= 2;
```

```json
{
  "control": {
    "permissions": ["net.icmp"],
    "net_access": [
      { "interfaces": ["wan*", "pppoe-*"], "operations": ["icmp"], "remote_cidrs": ["0.0.0.0/0", "::/0"] }
    ]
  }
}
```

### Persistent TCP/UDP sockets

Long-lived control connections use `net.socket`, held by the host, whose handles can be kept across handlers. TCP needs the `net.tcp` permission and the `tcp` operation on the interface; UDP uses the `net.udp` permission and the `udp` operation as before. A plugin holds at most 32 handles; they are closed automatically when the plugin is disabled, replaced cold or the process exits, and a transactional hot upgrade can inherit them.

```rust
let peer = host.call("net.socket.open", json!([{
    "network": "tcp4",
    "interface": "wan0",
    "local_ip": "192.0.2.10",
    "remote_ip": "198.51.100.1",
    "remote_port": 179,
    "timeout_ms": 3000,
    "no_delay": true
}]))?;
host.call("net.socket.write", json!([{"handle": peer["handle"], "payload_hex": "ffffffff", "timeout_ms": 1000}]))?;
let chunk = host.call("net.socket.read", json!([{"handle": peer["handle"], "max_bytes": 65536, "timeout_ms": 1000}]))?;
host.call("net.socket.close", json!([{"handle": peer["handle"]}]))?;
```

The methods are `open`, `listen`, `accept`, `read`, `write`, `status`, `list`, `close`, `watch`, `unwatch` and `watchList`. `listen` for UDP returns a datagram handle whose `read` returns `remote_ip`/`remote_port`; pass them to `write` for the reply.

To receive for a long time or to offer a TCP/UDP service, use an event-driven watcher instead of polling with a timer in a worker:

```rust
host.call("net.socket.watch", json!([{"handle": peer["handle"], "handler": "onBGPSocket", "max_bytes": 65536}]))?;

// The watched socket's handler:
"onBGPSocket" => {
    let socket = &msg.ctx["socket"];
    if socket["type"] == "data" {
        self.consume_bgp_bytes(js::text(&socket["payload_hex"]));
    } else if socket["type"] == "accept" {
        host.call("net.socket.watch", json!([{"handle": socket["accepted"]["handle"], "handler": "onBGPSocket"}]))?;
    }
    Ok(Outcome::Done)
}
```

A watcher reads in the main process, blocking, and gives `data/accept/eof/error` events to the named handler in order per socket. It does not read the same socket again until the handler has returned, so TCP naturally puts back pressure on the kernel and unlimited data never piles up in the plugin's queue; events of one plugin run one after another. UDP cannot put back pressure on the sender, and packets can still be lost when the kernel's receive buffer is full. When the source does not match `remote_cidrs/remote_ports`, only that datagram or accepted child is dropped; an unauthorized packet does not close the listening port.

A watched handle can no longer be used for manual `read/accept`, but `write/status/close` still work; call `unwatch` first to go back to pulling. A transactional hot upgrade transfers watchers, handler names and socket handles together after the upgrade gate has drained the events in flight; the switch is refused when the candidate has lost the permission for the socket or endpoint. This capability corresponds to `control.socket_events.v1`.

The life of a socket does not depend on the end of a single handler, but one dial, manual read or write, or accept takes at most 15 seconds, and one event handler is still limited to 20 seconds. A watch handler should process one batch of data and return at once; do not use an endless `while` loop.

## Plugins maintained in the repository

These plugins can also be compiled directly into the veer binary instead of being installed, see [Editions](EDITIONS.md). Both ways use the same sources and manifests.

The optional `veer_kfuncs` module provides `dataplane.kfuncs.handoff.v1` for TC plugins and, depending on what the probes find, `dataplane.kfuncs.handoff_ingress.v1` and `dataplane.kfuncs.wan.v1`. A plugin must choose a separate enhanced object by the available_features the host really publishes and keep its basic path when they are missing; for the contract on skb ownership, GSO/GRO, building and deploying, and the life cycle, see [KERNEL.md](KERNEL.md). By default this is neither built nor deployed.

- `wan_core` (stable): consumes standardized WAN sessions; direct mode manages a local L3 dummy, `segmented_veth` the local/pipeline veth boundary, and `direct_gro` the GRO boundary with one interface of the optional helper.
- `lan_core` (stable): manages LAN bridges and generates egress NAT, DHCPv4 and IPv6 assignment plans; the DNS it hands out can be that of the WAN (`auto`), entered by hand (`manual`), that of this machine (`local`, answered by dns_core) or none (`disabled`).
- `vtolocal` (stable): creates a static local L3 dummy and manages the addresses and routes on it.
- `pppoe_client` (stable): a raw L2 PPPoE control plane and a TC tunnel in both directions (Rust). `src/tests.rs` simulates the AC and covers the control plane, and the plugin directory also has Linux black-box scripts that cover discovery, PAP/CHAP, IPv6CP, DHCPv6-PD, keepalive/redial, disconnect and the tunnel map writes. Before production use, acceptance on the target ISP or AC is still needed: real disconnects and redials, IPv4/IPv6/PD, stability of long flows and throughput in the target topology.
- `packet_observer` (lab): an example that observes the TC pipeline; run its `build.sh` to make the eBPF object.
- `router_wizard` (lab): an example of a router setup wizard that combines PPPoE/WAN/LAN resources.
- [ddns](plugins/ddns/DESIGN.md) (lab): dynamic DNS for Cloudflare, Alibaba Cloud DNS, Tencent Cloud DNSPod, Huawei Cloud DNS and generic webhooks; it follows `net.addr`/`net.link` and changes of the `wan_core` state to update IPv4/IPv6 automatically, keeps credentials encrypted in the host's `secret`, and supports a dry run in read-only mode and a view of state and history.
- [dns_core](plugins/dns_core/DESIGN.md) (lab): a caching DNS forwarder for LANs with local names (including the `*.` suffix), race/order upstreams over plain DNS, DNS over TLS or DNS over HTTPS, an optional log of the last queries in memory, blocking of domains (with lists from a subscription, also over a VPN exit or a proxy, or from an uploaded file: hosts / AdBlock / dnsmasq and the rule sets of sing-box, Mihomo / Clash, Surge, Quantumult X and V2Ray), upstream groups by domain (which can be bound to an exit interface), rule sets for certain clients, names that follow the VPN exit of the client that asks, and a resolution test; the service runs in the plugin's own worker process (`veer_plugin::service`) and listens only on the addresses of the listed LAN interfaces. From 0.2.1 on it registers the service `dns.resolver` (resource `status`, with `interfaces` and `port`), by which the `local` mode of lan_core knows whether it answers for a LAN.
- [qos](plugins/qos/DESIGN.md) (lab): smart queue management (SQM) with cake, which shapes uploads on the physical port of every WAN line and downloads on every LAN bridge (`ingress` mode, `dual-dsthost`); overhead compensation is preset by line type, and several LANs share the download by ratio. It uses only `net.qdisc`, and the shapers in place are those with `owned` in `net.qdisc.list`, without a record of its own; it reconciles when settings are written, the state records of WAN Core / LAN Core change or a link event of an interface involved arrives (merged over 250 ms); when all is as wanted there is no timer, and only when the host refuses a shaper (somebody else's qdisc, no `sch_cake` in the kernel, an error of the kernel) does it retry every 30 seconds. The action `stats` (read only) returns the counters of every shaper and the delay of each cake tin.
- [upnp](plugins/upnp/DESIGN.md) (lab): a UPnP IGD port mapping service with SSDP (`239.255.255.250:1900`) and IGD SOAP in its own service thread (`veer_plugin::service`), connected to the core's port forwards through `forward_rule_plans`; it supports automatic clean-up of expired leases, a secure mode, allowlists of networks and ports, protection in read-only mode and revoking active mappings by hand.
- [firewall](plugins/firewall/DESIGN.md) (stable): stateless XDP source filtering that allows or drops source CIDRs by TCP/UDP destination port (optionally by destination address), runs before the Veer core and does not affect the TC flow cache; it parses VLAN, PPPoE sessions and L3 interfaces and supports IPv4 and IPv6. Rules are written into the inactive generation and switched as a whole; after applying they have to be confirmed on the page, and without that the last confirmed rules are restored after a timeout; when a policy might block the management port or the replies of outgoing connections, a warning has to be confirmed before it is applied. Policies can limit new TCP connections (SYN) per source prefix and block sources over the limit for a while; blocks can be viewed and lifted by hand; drops are sampled into a log in memory with a rate limit per CPU. Run its `build.sh` to make the eBPF object.
- [vpn_core](plugins/vpn_core/README.md) (lab): connects kernel WireGuard, Mihomo, sing-box or an external TUN to WAN Core and the TC adapter in both directions; it has forms for exits, import of WireGuard configurations and management of core versions; LANs or chosen downstreams select an exit through the existing egress NAT; it is not installed by default.

"Tear down" of a VPN exit keeps the configuration; "Delete" clears its own exit, configuration and credentials that no other exit refers to; installed core versions are kept. For sing-box, an outbound source IP on the chosen interface can be given next to the outbound interface, using the core's native binding. The `teardown` action of WAN Core supports an optional `forget:true`: only after the network clean-up has succeeded completely does it remove the corresponding profiles / sessions / status records; on failure the records are kept for a retry.

The self-healing of WAN still checks the real interfaces, addresses, routes, policy rules, neighbours and offload states; when they match, it skips repeated writes and unchanged updates of recovery leases, and it fixes a drift when it finds one. A policy rule that already matches is not deleted and added again. From 1.7.0 on, WAN Core no longer checks on a timer but repairs by events: the host delivers link, address, route, neighbour, policy rule and offload events of `veer*` interfaces, and changes of the plugin's own records. Except for state changes of dynamic neighbours, every network event (`resync` included) applies all sessions in full after about 250 ms: when an interface is disabled and enabled again, the kernel clears its IPv4 routes without sending route events, so link events have to replay the routes too. A change of a profile only does a light check: it reads the boundary interface of each session and compares existence and identity, MTU, up and ARP state, GSO limits, addresses and the record version, and sessions that do not match are applied in full. The repair timer is set only by the first event, and later events do not push it back. Sessions that have not reached their target state retry with a backoff of their own (2 seconds to 60 seconds), and a full check every 5 minutes is the safety net. While a teardown is not complete, status still records the identity of the driver, and the driver can simply retry the teardown. Events caused by its own writes trigger at most one more check, which writes nothing. In a test with 8 external TUN exits and no traffic, 1.6.3 reduced the idle CPU of veer from about 6.0% to about 2.0% of one core (including the ethtool child processes that read offloads at that time); the host then changed to the ioctl for reading and writing offloads, and from 1.7.0 on there is no checking at all when idle.

From 1.5.3 on, LAN Core applies in full only after link, address and offload events (`resync` included) of the bridge and its member ports; route and neighbour events no longer trigger it: neither is its responsibility, and the neighbour entries of devices on the LAN change all the time (every second in a real home network). It also has read permission for `veer*` interfaces, so older versions replayed along with the route events that WAN Core's own writes caused.

From 1.5.5 on, the total of LAN Core's "LAN Traffic" card is the sum of the counters of the member ports (`total` in the result of `traffic_stats`, with `scope` set to `member_ports` and the ports counted in `ports`) and no longer the counter of the bridge device itself. A bridge counts only packets that pass the host's network stack, while the kernel dataplane takes uploads on the member port and sends downloads directly to the member port (see "Next hops behind a bridge" under Dataplane in the [README](README.md)), and none of these are in the bridge's counters. What the member ports receive counts as upload and what they send as download, the same directions as before; frames exchanged between devices of the LAN through the bridge count once in each direction. When no member port can be read, the bridge's counter is used instead (`scope` is `bridge`); `bridge` and `ports` in the result are returned as before.

From LAN Core 1.6.0 on, `dns_mode` of a profile can be `local`: DHCPv4 hands out the gateway address of this LAN, and RA hands out the address inside the assigned /64 on which dns_core listens on the bridge, and [dns_core](plugins/dns_core/DESIGN.md) answers. When dns_core is not enabled, this bridge is not among its interfaces or the port is not 53, the DNS of the WAN is handed out as with `auto`; when it is responsible for the bridge but has not bound yet, the local address is handed out first as usual, and only when it has still not bound after 30 seconds does LAN Core fall back. `dns_local_backup` (default `false`) hands out the DNS of the WAN in addition to the local address. `dns.local` in the status has the `state` (`active` / `pending` / `fallback`), `code`, `reason` and the addresses handed out; the read-only action `dns_local_status` (payload `bridge` or `bridges`) tells whether dns_core is responsible for a bridge and has bound to it. For this the manifest got read permission for `status` of `dns_core` (`resource_access`); dns_core need not be installed. The results of the other three modes are the same as in 1.5.5. Devices that already have a lease change their DNS only when they renew it.

All TC hooks of PPPoE set `binding_required`: after a successful dial the plugin writes `hook_bindings` (the physical port and the local boundary), and until the records appear the hooks are not attached and do not run as global hooks on every interface (which would turn the flow cache off for all interfaces and force the core to TC). A profile with `sync_hook_bindings` off has to maintain these records itself.

From 1.11.0 on, PPPoE Client no longer polls during a session: when the AC sends a PADT or an LCP Terminate-Request, the tunnel counts it and also writes into the `pppoe_session_end` ring, and the plugin gets it at once through the ring subscription and redials; link events of the physical port and the local boundary (`resync` included) trigger the self-healing of the tunnel after about 250 ms; and a check every 5 minutes covers lost events, with retries that double from 2 seconds to 5 minutes when the repair fails. This added the `event` permission (the upgrade has to be approved again) and requires kernel 5.10 or later (ring buffer). The older check every 2 seconds and the undocumented `tunnel_repair_interval_ms` of the profile are no longer used.

From 1.11.1 on, PPPoE Client no longer writes the keepalive record (`sessions/keepalive`) on every echo while a session is healthy: when the contents do not change (still a success, the same session and peer, the same kind of evidence) it is refreshed at most every 60 seconds; failures, recoveries, confirmations and changes of the evidence are still written at once. Older versions made a database commit (with fsync) every 10 seconds and sent a `resource.changed` event to WAN/LAN Core, for the whole session. "Last Check" on the page can therefore be up to about 60 seconds behind.

From 1.11.2 on, PPPoE Client writes the password of a profile to the secret store (`pppoe-password-<profile>`) only when it differs from the stored one. Older versions wrote it again every time the profile was loaded (on every LCP echo, DHCPv6 renewal and redial), each time one encryption and one database commit with fsync.

From 1.13.11 on, the redial timer of PPPoE Client survives a dial that fails: a session that waits to be dialed again goes on waiting as it was, with its own settings and password. With `redial_on_failure: true` a failed `dial` of a profile with `auto_redial` starts to wait itself and is answered as done. A `dial` for a session that is up changes nothing; with `replace: true` it ends that session first and dials with the new settings, and when that fails a session with `auto_redial` is dialed again with its own. `disconnect` gives up what the profile it names holds and nothing of another profile's session, and it works when the network interface of the profile is gone; with `redial_only: true` it stops a redial and leaves a session that is up alone. A session whose end the provider may not have heard of, as when the interface was gone, is ended with a PADT before the next login. A login that is refused is told as such, with the words of the provider when it sent any.

The self-healing of the PPPoE tunnel resolves the ifindex again by interface name and checks the pairing of the veth, whether the interfaces are up and the stored WAN MAC. When a handoff interface is created again under the same name, the maps can be updated while the MAC identity of the current PPP session and the preparation parameters of the interface are kept; when an interface is missing or its identity does not match, the maps are disabled, `last_repair_error` is recorded and the configuration is kept for a retry. A change of the WAN MAC needs a new dial, and so does an old tunnel record without an interface name, or a changed interface without recovery parameters. The IPv4 and IPv6 MSS clamps work on SYN/SYN-ACK in both directions; for IPv6 up to 6 levels of Hop-by-Hop, Routing and Destination Options extension headers are supported, and fragments, AH and ESP packets are not changed.

By default `release.sh` and `scripts/package-plugins.sh` put only stable plugins into `veer-plugins.tar.gz`.

The control plane tests of the plugins maintained in the repository are Rust unit tests (`src/tests.rs`, `veer_plugin::testing::Harness`), run by `cargo test --workspace` and the portable level of the release gate; the Node tests of plugin UIs are in the plugin directories, named `test-*.test.js`, and run by `npm run test:plugins`; `internal/app/web_test` of the host tests only the WebUI and the bridge themselves. Packaging the bundle skips files that start with `test-` and the Rust sources; `veer plugin pack` also leaves out the Rust sources and `target/` but does not filter `test-` files.

`bootstrap.sh` builds the bundled plugins only when needed: when `VEER_INSTALL_PLUGINS=1` is set, or in source mode when plugins are already installed on the machine. `VEER_INSTALL_PLUGINS=1` installs all stable plugins in the bundle; the switch does not turn the plugin runtime on, and the control plane and dataplane of plugins are still governed by `plugins_enabled` and `plugins_dataplane_enabled`. Running `release.sh` directly still makes the plugin bundle by default; `VEER_BUILD_PLUGIN_BUNDLE=0` builds only the core release files.

Plugins are released together with the host, and old versions are not kept: on every deployment `deploy.sh` replaces the installed plugins that are in the bundle (by directory name) with the version from the bundle, whether or not the old version would run; only an installed version newer than the bundle is kept. Plugins that were not installed are not added, and lab and third-party plugins that are not in the bundle are not touched. Before replacing anything, `deploy.sh` runs `veer plugin preflight` with the new binary (read only; it checks every plugin directory under `plugins_dir`, whether or not the plugin is disabled in the database):
- plugins that are not in the bundle and cannot run on the new version, that is, old JavaScript plugins (`control.main`) or plugins without a library for this platform (`control.library` lacks the triple of the machine), stop the deployment before any file is replaced;
- when the new binary has no plugin worker (a build of your own without it), the deployment stops. When the Rust toolchain is missing in the source mode of `bootstrap.sh`, it first asks whether to install it temporarily (without a terminal it installs it, see `VEER_INSTALL_RUST`); when it is not installed, it stops before the build;
- after the plugins have been replaced the check runs once more, and when something still cannot run, the previous plugins and configuration are restored and the deployment stops;
- errors while loading directories are only warnings and do not stop the deployment.

`VEER_ALLOW_INCOMPATIBLE_PLUGINS=1` turns the stops into warnings; those plugins stop working after the upgrade.

## Publishing plugin packages

A release also contains a separate `veer-plugin-sdk.tar.gz`. The archive has `sdk/plugin/`, `plugins/include/veer_plugin_helpers.h`, this guide in English and Chinese, and its licenses (MIT, unlike Veer itself; only the header of the optional kernel module, `plugins/include/veer_kfuncs.h`, is GPL-2.0-only), with a `sdk-manifest.json` that gives the SHA256 of every file; a third-party plugin gets the TypeScript contract, the test host, the ABI fixtures, the eBPF helpers and the CI template without cloning the main Veer repository. The GitHub Actions template in the SDK checks out the Veer sources by `VEER_REPOSITORY` and `VEER_REF` and builds the matching Veer binary and SDK; production plugins should fix `VEER_REF` to a published tag or an explicit commit, so that a moving branch does not bring contract changes nobody has reviewed. `scripts/package-plugin-sdk.sh` makes a deterministic archive with a fixed order of members, timestamps and permissions; the release gate makes it twice and compares the bytes, and covers the path from the archive through initialization and acceptance to a package for the three kinds `pipeline`, `control` and `ui`, with a build of the eBPF object for `pipeline`.

The SDK and the files `veer plugin init` writes are MIT: they ask only that their notice is kept, and leave the license of your plugin to you. Veer itself, with the worker that loads a plugin, is AGPL-3.0-only or under a commercial license. An eBPF program names its license in `SEC("license")`; the kernel gives GPL-only helpers and the functions of `veer_kfuncs` only to programs that name one it takes as GPL-compatible, such as `GPL` or `Dual MIT/GPL`.

The Veer executable has packaging tools built in that share the format and the security boundary with the installer on the server:

```text
veer plugin pack --source ./plugins/my_plugin --output ./dist/my_plugin-1.0.0.tar.gz
veer plugin keygen --private-key ./publisher.key --public-key ./publisher.pub
veer plugin sign --archive ./dist/my_plugin-1.0.0.tar.gz --private-key ./publisher.key
veer plugin verify --package ./dist/my_plugin-1.0.0.veerpkg --public-key ./publisher.pub
veer plugin backup --database ./forward.db --plugins-dir ./plugins --output ./plugin-state.tar.gz
veer plugin restore --archive ./plugin-state.tar.gz --database ./forward.db --plugins-dir ./plugins
```

`pack` checks the manifest, library digests, registration, paths, file types, the number of entries and sizes, and makes a deterministic `tar.gz`. `sign` signs the SHA256 of the archive with Ed25519 in the Veer v2 domain and by default writes a `.veerpkg` of the same name; this single-file container holds only the immutable `package.tar.gz` and `signature.json`, can be published or uploaded directly, and no separate `.sig` is made any more. The installing side limits the members, number, compression and size of the container and then checks the payload digest, the signature and the fingerprint of the publisher's key; external signatures and the old sidecar request headers are no longer accepted. `verify` requires the expected public key to be given explicitly, to confirm that the key in the package is the one the operator trusts; a valid signature alone does not mean that long-term trust has been established. Unsigned local `.tar.gz` files can still be preflighted but are subject to the policy `plugins_require_signed_packages`.

Plugins are installed only on the host. Over TCP the host refuses uploading, applying, batch applying, rolling back and uninstalling packages, repositories, managing publisher trust and reloading code, whatever the configuration, and the WebUI has no such entries; pages, resources, actions, enabling and disabling, logs, the package history and auditing of installed plugins stay available. Root on the host installs with `veer plugin install FILE` or `veer plugin install --repository REPO PLUGIN`, updates with `veer plugin update`, and rolls back and removes with `veer plugin rollback` and `uninstall`; signatures and the permission review apply as before. Since only root on the host installs plugin code, a plugin may declare the `exec` permission. `plugins_remote_install_enabled` of earlier versions is retired.

`plugins_require_signed_packages=true` is the default admission policy for packages. `approve_unsigned` then cannot override the signature requirement, but a publisher seen for the first time with a valid signature need not be in the trust store beforehand: `veer plugin install` shows the key, the permissions and the risks, and after the administrator's confirmation only the current candidate is installed. To debug local unsigned packages this policy has to be turned off explicitly; the confirmation for unsigned packages and the summary of widened permissions still apply separately.

A trusted local plugin can declare `"exec"` in `control.permissions` and call at run time:

```rust
let result = host.call("process.exec", json!([{
    "command": "/usr/bin/wg",
    "args": ["show", "wg0", "dump"],
    "timeout_ms": 5000
}]))?;
if result["exit_code"] != 0 || result["timed_out"] == true || result["cancelled"] == true || result["truncated"] == true {
    bail!("{}", js::first(&[&result["stderr"], &json!("command did not complete successfully")]));
}
```

`command` must be the absolute path of an executable, and `args` has at most 128 items that are passed to the process directly, without a shell in between. The optional `stdin` suits input such as keys; a request is at most 64 KiB. The timeout is 5 seconds by default and at most 15 seconds, bound by the time left of the current handler. It returns `stdout`, `stderr`, `exit_code`, `timed_out`, `cancelled` and `truncated`; a non-zero exit code is handled by the plugin, and a process that cannot be started or invalid arguments throw. stdout and stderr together are at most 64 KiB, and the command is terminated beyond that. The working directory is the root of the file system, and neither Veer's environment nor its standard input is inherited. Stopping the plugin instance cancels commands in flight; on Linux a process group of its own is used and child processes in it are cleaned up at the end, so this interface cannot be used to keep background daemons.

When a command needs files from the plugin's file areas (checking a configuration that refers to local rule sets with the core's own `check`, for example), add `work_dir: true` to the request (feature `control.exec.work_dir.v1`, SDK contract 37): for this one call the host creates a private directory (0700; on Linux under the private root of managed processes, cleaned up at the next start when Veer was killed in between), copies `files: [{name, file}]` into it (by the same rules as `files` of `process.start`: `file` is `<area>/<name>`, `name` has one or two segments, at most 32 files, 0600, with the SHA-256 checked while copying), makes it the command's current directory and replaces `{work_dir}` in argv by its path, for example `["check", "-c", "stdin", "-D", "{work_dir}"]` for sing-box and `["-t", "-d", "{work_dir}", "-f", "/dev/stdin"]` for Mihomo. After the command has ended (timeouts, cancellation and too much output included) the host deletes the whole directory with any files and symbolic links the command created in it, without following links. Copying is done before the command's time starts but counts towards the handler's deadline; when copying fails, the command is not run and the call throws. Without `work_dir`, argv cannot contain `{work_dir}` and `files` cannot be given; requests without these two items are exactly as before. The audit record has an additional `files` (the number of files) and does not record their names.

Long-running external programs use `process.start({id, command, args, stdin, config, restart, max_restarts, stop_timeout_ms})` in the main instance of a plugin on Linux; the feature is `control.process.v1`, and it also needs the `exec` permission. config is at most 1 MiB, written as a 0600 file in a private directory, and `{config}` in argv is replaced by its path; programs that judge the format by the file extension (such as Xray) use `{config.json}` instead, and the file is then called `config.json` (feature `control.process.config_json.v1`, SDK contract 23; one request can use only one of the two); the directory is cleaned up on the final exit; private directories left when Veer was killed are told apart by the process that owned them, and a later start removes those of owners that have exited and keeps active directories and symbolic links. Keep a lasting configuration separately in an encrypted secret (at most 2 MiB each, counted in the database quota).

Programs that have to keep files across restarts (the rule-providers of Mihomo, the rule_set and cache_file of sing-box) add `work_dir: true` to the request (feature `control.process.work_dir.v1`, SDK contract 30): the current directory of the program is then the persistent working directory `<plugins_dir>.veer-state/processes/<plugin>/<id>/`, and `{work_dir}` in argv is replaced by its path, for example `["-d", "{work_dir}", "-f", "{config}"]` (Mihomo) or `["run", "-c", "{config.json}", "-D", "{work_dir}"]` (sing-box). The directory has mode 0700 and is separate per plugin and process ID; it is kept when the process restarts, the plugin is disabled or upgraded, Veer does a hot restart or the machine reboots, and only an uninstall that clears data deletes it; it is not part of backups, so only caches that can be rebuilt belong in it. The configuration file is still written in the private temporary directory and not in the working directory. Before every start and restart the host checks that all working directories of the plugin together are not over 1 GiB; beyond that the start fails, and the reason for a failed restart is written to the stderr of the process (readable with `process.logs`); writing while it runs is not limited. `process.clearWorkDir(id)` deletes the directory and returns `{id, bytes}` (the number of bytes before the deletion); it is refused while the process runs, waits for a restart or waits to be claimed. Without `work_dir`, argv cannot contain `{work_dir}`; requests without this field are exactly as before and are claimed as usual in a hot restart.

A process with `work_dir` can also have `files: [{name, file}]`: `file` is `<area>/<name>` and refers to a file in the plugin's file areas; `name` is its path in the working directory (one or two segments, each `[A-Za-z0-9._-]` with at most 64 characters). Before every `start` the host copies these files into the working directory (0600; existing files with the same contents are not written again, the others are replaced atomically), at most 32, with names that must not repeat regardless of case. The working directory is kept on restarts, and copying happens only in `start`. When files in the file area change later, call `start` once more with exactly the same specification: the host replaces the files whose contents changed atomically in the working directory of the running process (a temporary file is written first and then renamed, so an old file the process has open is not affected and half-written contents are never read), the process is neither stopped nor restarted, and its current state is returned; afterwards the program watches the files itself, or the plugin makes it read them again through its control interface. Only when the returned `started_at` is the same as before is it still the same process: when the process happened to have exited, this `start` starts a new one. When the specification differs in anything (the `files` list included), the call fails after the files have been replaced, and `stop` is needed first. Without `work_dir`, `files` cannot be given.

Process IDs are separate per plugin; start with the same generation and configuration is idempotent, and a change of configuration or generation needs a stop first. `process.status(id)` and `list()` return the state, PID, number of starts, times and exit code, without configuration and arguments. `process.logs(id)` explicitly reads the tail of stdout and of stderr, at most 64 KiB each; it may contain credentials and must not simply be put into public state. The result also has a cursor `next`; a polling page passes it back with `process.logs(id, {since: next})` and gets only the new output after it (feature `control.process.logs_cursor.v1`, SDK contract 31): `truncated` says that output after the cursor has already been pushed out of the 64 KiB tail, so there is a gap; `reset` set to `true` says that the cursor does not belong to this process (it was stopped and started again, or a new daemon took over in a hot restart of Veer) and the complete tail is returned, which the page should show after clearing what it had, instead of appending. The format of the cursor is opaque, and one that cannot be parsed throws. A UTF-8 character that is not complete in the stream stays until the next time and is returned with its remaining bytes; automatic restarts and `process.restart` of the same process do not change the cursor, and the output of the new run follows the old. restart is never by default; on-failure backs off 1, 2, 4, 8 and 16 seconds and restarts at most max_restarts times in a row (0–10). After a run of 10 minutes or more, earlier restarts no longer count towards the budget and the backoff starts at 1 second again, so a program that crashes now and then is always started again, while one that crashes at its start still uses up the budget; after that the process stays exited, and the same start does not reset the budget. `process.restart(id)` is for faults found by a health check: it stops gracefully first and then restarts with the backoff, sharing the budget with failed exits. When processes are handed over in a hot restart, the budget already used goes to the new daemon with them. At most 8 per plugin and 32 globally.

`process.stop(id)` sends TERM first and KILL after 1 second by default (1–3000 ms can be set) and cleans up child processes of the same group; it returns only after these descendants have exited (or after 2 seconds), and with a cgroup it also waits for the cgroup to be empty. Stopping the plugin instance, disabling the plugin and closing the runtime all stop its processes. Every process is looked after by a keeper: the keeper is the embedded plugin worker program running under the name `veer-process-keeper` (process name `veer-keeper`, about 1 MB of memory); it sets the parent death signal, starts the program, forwards the output and reports the exit code; when Veer exits abnormally the keeper kills the program at once, with the same effect as the original parent death signal. The older `veer --plugin-process-keeper` still works, it simply becomes this keeper, for an old Veer that has not handed over yet during an upgrade. Full protection requires the cgroup limits to succeed, and descendants are cleaned up through a cgroup of their own; keeper and program are in the same cgroup and count towards the same limit. CPU, memory and PIDs reuse the plugin configuration; these limits bind the managed process and not the plugin library itself.

In a hot restart, running processes are handed to the new Veer without restarting them: for every keeper the old process enables a one-time abstract socket and a random token, writes a private handover file in the runtime state directory, moves the process into a cgroup leaf `veer-handoff/` without controllers and turns off the controllers on the root of the delegated cgroup, so that systemd can put the new main process into the root cgroup; when that is not possible, these processes are stopped instead. Without managed processes, when only userspace workers stay, the controllers are turned off as well, and the workers are stopped when that is not possible. The new Veer accepts only connections of the same user with the token; after taking over it restores the resource limits and keeps the PID, start time, number of starts and tail of the logs. A plugin in the new Veer claims the process by calling `start` with exactly the same specification, and it is not restarted; with a different specification the old process is stopped and started again; a process that is not claimed within 2 minutes is stopped. The keeper waits at most 90 seconds to be taken over and stops the program by itself after that. `process.restart` is not available before the claim. The private `/tmp` of the service is deleted after the old instance has exited, so a running program can no longer create files in its old private directory; the private directory created when it is claimed is used for later restarts.

To manage external executables, the main instance of a plugin on Linux can use the feature `control.process_binaries.v1`: `process.binaryInstall(request)` downloads in the background, `binaryStatus(id)` gives versions and progress, `binarySelect({id, version})` switches the default version and `binaryRemove({id, version})` deletes an unused one. All of them need the `exec` permission. This download is part of the trusted ability to execute on the host; it uses the host's network and does not go through the plugin's `net_access`.

An installation request gives `id`, `executable` and `format` (`raw/gzip/tar.gz`; also `zip` when the host declares the feature `control.process_binaries.zip.v1`); a direct source needs `version/url/sha256`, and a GitHub release gives `release_url` (the latest or tags path of the official API) and `asset`, with the digest read from the SHA256 of the asset, which has to be given explicitly when it is missing. `asset` and `archive_path` support `{tag}` and `{version}`, the latter without the v prefix. tar.gz and zip must have `archive_path`, and only this regular file is read; links and other directories are not unpacked. zip accepts only stored / deflate members, supports neither zip64 nor encryption, and is checked by the size and CRC-32 of the central directory. `check_args` can run a version check of at most 10 seconds, and on failure the default version is not switched. Only HTTPS is accepted; the digest of the archive, the ELF architecture and the file size are verified, and no shell is run.

To import a local file (feature `control.files.v1`), the request has `file: "<area>/<name>"` in place of a download source and cannot have `url`, `release_url`, `asset` or `interface` at the same time. The host opens this file of the file area at the time of the call; `version` must be given; `sha256` is optional and compared with the file when given. Then it is unpacked by `format` with the same checks of ELF architecture, size and `check_args`; once the call has returned, the plugin can delete the file at once. For an import, an `archive_path` without `/` matches a member of that name in any directory of the package, which makes official packages with a version directory easy to handle.

When the host declares `control.process_binaries.interface.v1` (Linux only), a download request can have `interface` (optionally `source_ip`): both the GitHub API request and the download are bound to this interface, for example to download through a VPN exit that has been applied. A request with `interface` requires the interface to be within the `http` range of the plugin's `net_access`; without it, the host's network is still used and `net_access` is not involved.

When the host declares `control.process_binaries.proxy.v1` (SDK contract 42), a download request can also have `proxy`, `proxy_username` and `proxy_password`, with the meaning they have in `net.http.request`; TLS and digests are checked against the source as usual. A proxy needs `interface`, the one that leads to it, because the plugin chooses where the proxy is: its address must be within the `http` range of `net_access` on that interface, and one given by name is refused when the range limits `remote_cidrs`. Older hosts refuse a request with these fields.

Versions are kept in `<plugins_dir>.veer-state/cores/<plugin>/<id>/<os>-<arch>/<version>/` and stay when the code package is installed again. Downloads and executables are each limited to 256 MiB, all together to 1 GiB per plugin, with at most 8 binary IDs and at most 4 versions per ID. A plugin has at most one download at a time and the host at most four, with a timeout of 10 minutes; disabling the plugin or the exit of the runtime cancels a download. `binaryStatus` returns `path/version/previous/versions/install`, and the stages of an installation are `resolving/downloading/verifying/ready/failed`. A successful installation switches the default version atomically; a running process keeps its old file, and the caller decides when to apply again. Selecting a version checks the digest of the executable again; the default version and versions used by a managed process cannot be deleted. To roll back, pass `previous` to `binarySelect`. Remains of downloads are cleaned up by the process that owned them, and backups leave out the temporary download directory.

exec is run by the main process with the system permissions of the Veer service and is not bound by `net_access` or the cgroup of the plugin. Grant this permission only to plugins reviewed by the local administrator, and protect the plugin directory and the files that are executed; a plugin must validate arguments that come from remote resources or actions and must not pass them to a shell. exec is not allowed during registration, migration and the snapshot and restore phases of an upgrade.

A trusted key can be limited by `plugin_ids` (exact IDs or a prefix with `*` at the end), `permissions`, `execution_tiers` (`control/dataplane`) and `stabilities`; `permissions_restricted=true` allows an empty permission list to be locked explicitly to no permissions. A valid signature within the scope is shown as trusted; outside the scope the current candidate can still be approved by hand, which does not widen the original scope implicitly. "Remember the publisher" in the installation review makes the smallest scope from the current candidate automatically, and packages of one batch signed by the same key combine their smallest scopes. Key rotation inherits the scope by default, and an explicit new scope can only be narrower; to widen a long-term grant, review it separately instead of upgrading implicitly through a rotation.

The private key is created by `keygen` as PKCS#8 PEM with mode `0600`. For production releases keep it offline and publish the fingerprint of the public key through a separate channel so that users can compare it. In the review of a first installation a user can approve only the current package or remember the publisher for later updates of this plugin; both paths run the full validation of the candidate, the dependency check and the approval of permission changes again.

To maintain a plugin source that can be updated, use the built-in TUF repository tool:

```text
veer plugin repository init --directory ./private-repository
veer plugin repository add --directory ./private-repository --archive ./dist/my_plugin-1.0.0.tar.gz --channel stable
veer plugin repository publish --directory ./private-repository
veer plugin repository revoke --directory ./private-repository --plugin my_plugin --version 1.0.0 --channel stable --reason "security advisory"
veer plugin repository rotate-key --directory ./private-repository --role root
veer plugin repository status --directory ./private-repository
```

The targets of a private repository are already signed by the TUF metadata, so `repository add` still takes the original `.tar.gz` made by `pack`; `.veerpkg` is for distributing a signed single file without a TUF repository.

The client has a separate repository policy for every installed plugin: the repository ID, the `stable/preview` channel, an optional exact SemVer pin and hold. A pin binds both a direct installation and dependency resolution; hold keeps the installed version, which then cannot be replaced even as a dependency of another plugin. The policy never runs an upgrade by itself; `veer plugin update ID` only creates candidate stages that have gone through full dependency resolution and permission review, and applies them after confirmation. With `plugins_enabled=true`, the host refreshes TUF metadata and revocations in a separate background loop every `plugins_repository_refresh_minutes` (360 minutes by default); with plugins off there is no refresh, and a refresh never downloads or runs a target.

The workspace is a private `0700` publishing directory with Ed25519 private keys, an immutable package cache, the state of versions and a recovery journal; only `public/` in it is the static TUF output. An nginx running as another user cannot pass through this private parent directory; in production, the publishing process that holds the workspace should, after `publish`, synchronize the complete `public/` atomically to a separate web root, and neither relax the permissions of the private key directory nor overwrite an online repository file by file. `add/revoke/publish/rotate-key/status` use an exclusive lock across processes; after an interruption, publish and key rotation resume idempotently from the durable journal.

The archive digest of one plugin, version and channel cannot be replaced, and a revocation cannot be undone. A root rotation is signed by the old and the new root; rotations of targets/snapshot/timestamp are authorized through a new root. The client must use the original JSON of `public/metadata/root.json` as its initial trust root and configure the HTTPS URLs that end in `/metadata/` and `/targets/` separately. A revocation in the repository only stops later stage/apply and shows a warning about the source; it does not uninstall a plugin that carries network functions.

Installing, applying, rolling back and uninstalling plugin packages, repositories, changing trusted keys and hot-loading code are done only by root on the host, through the local API socket (`veer plugin install|update|rollback|uninstall|repos|reload`, or `veer api` for the rest); over TCP these routes answer `403` even with the API Key. Rotating the secret keyring and enabling and disabling plugins need the API Key (`Authorization: Bearer <api_key>`) or a signed-in web session, like every other write; there is no second token.

The trust store never physically deletes a publisher's record. After a revocation its state is `revoked`; new packages signed with that key are shown as high risk in the review and cannot establish long-term trust again from the installation flow, but an administrator can still explicitly approve the current candidate; when adding a new public key, `replaces` can be set, and a durable rotation journal first makes sure that the new key exists and then writes the old one as `revoked/replaced_by`; after a power failure the recovery at start completes it idempotently.

`backup` uses SQLite's `VACUUM INTO` for a consistent snapshot and writes the database, the secret keyring, the plugin directory and `plugins.veer-state` into a bounded archive with the SHA256 of every file. `restore` only verifies and stages a restore request and does not replace the running database online; at its next start the service switches the four kinds of state by a journal before it opens SQLite and restores the old state on failure. Manage a pending request with `veer plugin restore --status|--retry|--cancel`.

By default package management installs at most 128 plugins and keeps 32 stages, with at most 2048 MiB for plugin directories and package state together; change them with `plugins_max_installed`, `plugins_max_staged` and `plugins_storage_limit_mb`. At the storage limit, the oldest history that can be dropped is deleted first; the latest history of every plugin and history that a probation or a batch recovery refers to are not deleted.

A candidate that was applied successfully goes into a version observation period of 10 minutes. While the plugin runtime is off or the plugin itself is disabled, the period stays pending and starts only when the plugin is really enabled; when the plugin instance of one candidate restarts 3 times, or a control handler repeatedly trips the internal fatal breaker by timeouts, OOM, protocol damage and the like, Veer rolls back automatically to the version from before the replacement. For the first installation of a single package there is no earlier version, so the plugin is only disabled automatically, and neither its directory nor its resources are deleted. A normal shutdown writes a clean marker, and only 3 service starts in a row without one trigger the safe recovery at start; external errors such as failed PPPoE authentication, line timeouts or a vanished interface play no part in this decision. The state is in the overview of the plugin management page or in `GET /api/plugin-packages/probations`.

A batch application creates a durable, atomic observation group. When any member triggers an internal fatal fault, updated members are restored from verified history, newly installed members are removed from the catalog, and all directories, resource schema migrations and the runtime are committed only once; a failure midway restores the complete candidate group and backs off 1, 2, 4 and 8 minutes. Until the group has passed or been restored, members cannot be replaced, rolled back or uninstalled alone, so that what the recovery is based on is not overwritten. The members and the recovery state are in `GET /api/plugin-packages/probation-groups`.

To upgrade a dependent plugin and its dependency together, install from a repository with `veer plugin install --repository REPO PLUGIN` (its dependencies come along, up to 16 packages), or preflight them separately with `POST /api/plugin-packages/stage?defer_relationships=true` and submit `/api/plugin-packages/apply-batch`. Deferring the check of relationships does not skip the checks of signatures, permissions, the code surface or host capabilities; the final graph of versions is resolved as a whole before the directories are switched. The journal, candidates and backups of a batch are in `plugins.veer-state/batches`; the whole batch triggers only one runtime reconcile, and neither a failure nor a restart leaves some of the new versions behind.

## Acceptance boundaries

`scripts/verify-plugin-release.sh` is the authoritative release gate of plugins v1. It runs in levels, and the environment-dependent skips of an ordinary `cargo test` are no substitute for privileged acceptance:

- `portable`: in Linux CI, rebuilds the core and plugin eBPF and runs all Rust tests, clippy, `cargo audit`, the WebUI unit tests and the Chromium desktop/mobile regression, the SDK, the TypeScript contract and the manifest/package round trip; a local run on a system other than Linux only checks existing plugin objects and does not replace Linux CI. GitHub Actions enforces this level for `main`, `dev` and PRs, in the three parallel parts `portable-rust`, `portable-checks` and `portable-web`.
- `privileged`: on Linux as root, runs real netns, TUN/TAP, netlink ownership and crash recovery, crashes, timeouts and moves of native plugin workers, cgroups, WAN/LAN/vtolocal, IPv6 plans, egress NAT, the complete TC chain in both directions, the XDP dispatcher, XDP-to-TC, Netfilter IPv4/IPv6 accept/drop, coexistence with nftables, the order of hooks, rollback of hot updates and recovery after a namespace is rebuilt, and the black-box tests of PPPoE IPv4/IPv6, manual redial, automatic redial and the timer fence; any skip in the named tests is a failure.
- `root-tests [PART/PARTS]`: every other test of the core crate whose name starts with `root_` and which is `#[ignore]`d, found by that name and not by a list, so that a new one runs without being registered (a test that needs root must be called `root_…`); the few that need more than the gate gives them stand in `root_tests_by_hand` in the script, with the reason. A skip is a failure here too.
- `stability`: for at least 120 seconds keeps 16 active flows among 64 long connections while new connections are created continuously in batches of 32; an interrupted old flow, a new flow that cannot be created, a failed TC runtime or a skipped test is a failure. PPPoE on the target ISP still has to run for another 24 to 48 hours, covering forced disconnects, redials, IPv4, IPv6CP, DHCPv6-PD and long business flows.
- `performance`: every TC profile is paired with a separate disabled baseline that runs right next to it, the order alternates from round to round, and the median of at least three paired ratios is taken, so that the drift of a shared host over minutes does not spoil a global baseline. With plugins on but without hooks, throughput must not be below 95% of that with plugins off; with a single no-op, observer or firewall hook not below 90%; with 2/4/8 no-op hooks not below 80%. The XDP Dispatcher without hooks must not cost more than 30 ns over a plain pass, and every no-op hook not more than 75 ns. Netfilter checks 1/4/8 hooks against the median of baselines before and after, by default none below 80%, which `VEER_PLUGIN_RELEASE_NETFILTER_RATIO` can tighten for the target hardware. Thresholds can be tightened for a clearly recorded baseline of the target hardware and must not be relaxed ad hoc for a release.

Run `sh scripts/verify-plugin-release.sh all` for a release candidate on a privileged Linux. The script actively checks for root, the tools, the key PASS lines and all skips, and cleans up the test output at the end; the results of long PPPoE tests on the target ISP go into the release record separately and are not presented as a project test that a namespace could prove.

GitHub Actions (`.github/workflows/plugin-release.yml`) has two tiers, chosen by `scripts/ci-changes.sh` from the event:

- **Fast tier**: pushes to `dev` and PRs. It has the three parts of portable, the kernel load matrix, and `core-dataplane`, `privileged`, `vpn-cores` and `root-tests` running on one shared build. The shared build is made once with `verify-plugin-release.sh build`, which also builds and vets the Go black-box driver (the tests of the Go baseline d136a63); the shards download it and run with `VEER_GATE_PREBUILT=1`; the shards are `core-dataplane-kernel`/`-daemon`, `privileged-plugins`/`-pppoe`/`-system`, `root-tests 1/2`/`2/2` and `verify-vpn-cores.sh cores`/`multi-exit`. A change of documents or Markdown only runs the portable checks; a change of the WebUI only runs the Rust tests and the WebUI tests.
- **Full tier**: pushes to `main` and manual runs. On top of the fast tier it has the flow churn, source builds on distributions, QEMU virtual machines, the ARM64 and Ubuntu 22.04 runtimes, and the optional kernel module on the kernels of two runners. A nightly job starts the full tier and the release packaging for `dev` when its latest commit has not passed yet.

The LTO packaging of `release.yml` runs only on pushes to `main`, on tags, on manual runs and in the nightly job above. When a release package of `dev` is needed (for an upgrade rehearsal, for example), run `gh workflow run release.yml --ref dev`. Tag only commits for which the full tier has passed.

## Advice for writing plugins

- Declare the smallest set of permissions; put the runtime surface into `control.register` and do not infer in a handler what the host will register.
- Event handlers should process `ctx.events` as a batch and merge repeated work into one timer or one reconcile, instead of doing a full run for every event.
- When designing resources, first separate user configuration from derived state, and make derived state read only for HTTP/UI.
- To orchestrate features of the core, prefer to generate declarative resources: `forward_rule_plans` for port forwards, `egress_nat_plans` for egress NAT, `dhcpv4_plans` for the DHCPv4 service on an existing LAN interface, and `ipv6_assignment_plans` for routes, gateway addresses, RA and DHCPv6; do not write the global configuration tables directly.
- A UI always accesses resources and actions through `VeerPluginHost` and never assumes that it can get the web token.
- Put slow tasks, retries and dialling state machines into `worker.dispatch` or timers and do not block the main instance.
- Only eBPF objects and maps belong in the hot path; configuration updates are written to maps in bulk by the control plane, so that the packet path never queries SQLite or HTTP.
- The default release package contains no `lab` plugins. Before deploying a lab plugin by hand, review the permissions in its manifest, turn on the global `plugins_enabled` explicitly and control its control plane through the state of the plugin; entering the dataplane also needs `plugins_dataplane_enabled` to be turned on explicitly.
