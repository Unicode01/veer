# Native Plugin System Design (Plugin System v2)

English | [简体中文](PLUGIN_NATIVE_DESIGN.zh-CN.md)

Status: implemented (phases 0–4, 2026-11-22). All plugins maintained in the repository are now native Rust plugins; the goja runtime, the isolated plugin host process (`--plugin-host`), the module loader and the JS SDK have been deleted, and the production binary no longer links goja. The binding of the host API now uses the value model of `internal/hostvalue`, and native plugins and the JS plugins of the host tests go through the same `callPluginHostMethod`; JS plugins are driven by goja only in tests (`plugin_control_script_test.go`). For the developer documentation see [PLUGIN.md](PLUGIN.md). Differences from this document:

- The host tests still cover the host API with small JS plugins (hundreds of cases), and the JS engine is compiled only into the test binary.
- The SDK contract file (`sdk/plugin/api-contract.json`) stays as a method catalog independent of the language, and the contract version went up to 19.
- `veer-plugin-test` is implemented by the `testing` feature of the Rust SDK (`FakeHost`, `Harness`) and is not a package of its own.
- Host methods that are only system calls (reading links in the host's namespace, `net.l2.*`, `net.udp.*`, `net.icmp.ping` in the host's namespace, `crypto.md5/randomBytes`) are executed by the worker in the plugin's process (`worker_methods` of the contract, tested item by item against the host's implementation); timers, events, network changes, eBPF maps, managed processes, `net.socket` and `net.http/dns` are still executed by the host, for the reasons given under "How host APIs are called" in [PLUGIN.md](PLUGIN.md).

The original design follows.

## 1. Background

Plugins are JavaScript at present and run in the goja interpreter. The main VM of every plugin and every named worker each take an isolated plugin host process (`veer --plugin-host`), and all host APIs go back to the main process over JSON RPC. Measured on PVE on 2026-11-21 (with the two plugins wan_core and vpn_core):

| Item | Data |
|---|---|
| Processes | The main process, the keeper, and 4 plugin host processes (a main VM and an event worker for each of the two plugins) |
| Memory (PSS) | About 129 MB; every plugin host process has 8–10 MB of its own plus its part of 20 MB of shared program files |
| Host API | 176 methods in 35 groups, 64 capability flags, SDK contract version 17 |
| Plugin code | 8 plugins with about 13,000 lines of JS control code and 5300 lines of tests; about 8200 lines of WebUI |
| Host code | About 68,000 lines of Go for plugins, of which goja, the isolated host and the control layer are about 27,000 |

The cost is in three places: interpretation (one full apply of wan_core takes about 10 ms, most of it JS and RPC), one process per VM, and a whole set of contracts for a JS sandbox (the registration phase, the SDK contract, keeping the test host in line with the real host, worker VMs, snapshot/restore for hot upgrades). Events can only be handled in a worker VM and have to be moved back to the main VM with a timer, which is one of the complications this model brings.

## 2. Goals and non-goals

Goals:

1. A plugin is a native Linux shared library (`.so`) that talks to the host through one C ABI. C, C++, Rust and Zig implement it directly; Go through cgo (for the limits see section 9.3); Python and others are connected through an adapter `.so`.
2. Process model: the veer host plus plugin workers. Stable plugins share one worker, and plugins whose reliability is uncertain go into a worker of their own. The keeper for managed external programs stays.
3. Entirely event driven: a plugin declares the table of events it subscribes to, and the host filters at the source before it delivers; plugins do not poll, and timers are used only for real timeouts and backoffs.
4. Less complexity: resources, actions, services, pages, eBPF objects, hooks and subscriptions of a plugin are all declared statically in the manifest, and the "registration phase" goes away; the ABI has one exported symbol and one table of host functions.
5. The WebUI stays: plugin pages, the HTTP API for resources and actions, and the host methods in the pages do not change.
6. Plugins are rewritten step by step in Rust/C++; the ABI does not depend on the language of the host, which could become C++ later as well.

Non-goals:

- Native code is not isolated inside a process. A native plugin has all abilities of its worker process, and the unit of isolation is the worker.
- Hot unloading of a `.so` is not supported (`dlclose` is not reliable). Reloading a plugin means restarting its worker.
- Plugins support only Linux.

## 3. Process model

```text
veer host ──┬── unix socket ── veer-plugin-worker "shared"   wan_core lan_core pppoe_client firewall vtolocal ...
           ├── unix socket ── veer-plugin-worker "vpn_core" (a worker of its own)
           └── keeper ── sing-box / mihomo / other programs managed by plugins
```

| Process | Responsibility |
|---|---|
| veer host | Configuration, the database (resources, KV, secrets, blobs, network leases and transaction journals), loading and attaching eBPF objects, hooks and pipelines, event sources (netlink, processes, resources, dataplane), WebUI and API, permission checks, supervision of workers |
| Plugin worker | A small native runtime (Rust recommended): `dlopen`s plugins, gives every plugin instance the table of host functions, delivers messages one after another per instance, and forwards host calls to the veer host |
| keeper | Managed processes are not interrupted by a hot restart of the host or a restart of a worker. Implemented as another way of running the worker program (argv[0] is `veer-process-keeper`, `sdk/native/worker/src/keeper.rs`), with the same protocol as the original Go keeper |

### 3.1 Grouping into workers

The manifest declares `worker`: `shared` (the default group), `dedicated` (a process of its own) or the name of a group (several plugins share a named worker). The host's configuration can override it. The default policy:

- Plugins with `stability: stable` and a valid signature: `shared`.
- `lab` plugins and plugins of unknown origin: `dedicated`.
- Go plugins: always `dedicated` (section 9.3).
- Automatic moves: when a plugin crashes or blocks the shared worker (section 6.3), the host moves it to a worker of its own when it restarts the worker and gives the reason in the plugin's state; it goes back after an administrator has confirmed.

### 3.2 Permissions of a worker

All privileged operations are executed by the host (network configuration, eBPF, managed processes, secrets), and a worker itself needs neither root nor any capability. A dedicated worker can also have a cgroup of its own (limits on memory, CPU and pids), a seccomp allowlist, and an empty network namespace when it needs no network. The shared worker has one shared cgroup.

### 3.3 Expected memory

The host about 47 MB (the private memory of the main process now), the shared worker an estimated 5–15 MB (the Rust runtime plus several plugins), every dedicated worker an estimated 3–8 MB, and the keeper, once it is a small program of its own, an estimated 1–3 MB. The present combination on PVE is expected to go from about 129 MB down to 60–75 MB. These are estimates, to be measured after the first phase.

## 4. Plugin packages

```text
plugins/wan_core/
  plugin.json             manifest (v2)
  lib/x86_64-linux-gnu/libwan_core.so
  lib/x86_64-linux-musl/libwan_core.so
  lib/aarch64-linux-gnu/libwan_core.so
  lib/aarch64-linux-musl/libwan_core.so
  wan_core.o              optional: eBPF object, still loaded by the host
  ui/                     optional: static files of the page, still served by the host
```

- The `.so` files are in directories by target triple; a worker loads only libraries of its own triple. Veer publishes both glibc and musl builds, and plugins have to offer both as well (or declare that they support only one).
- The manifest records the sha256 of every library; the host checks it before it lets the worker load it, and the library files are in a directory owned by the host that the worker can only read. Package signatures use the existing mechanism.

### 4.1 manifest v2

The existing manifest gets static declarations that replace registration calls such as `plugin.resource`, `plugin.action`, `plugin.service`, `ui.register`, `pipeline.*`, `hooks.attach`, `ebpf.loadObject` and `events.subscribe`:

```json
{
  "abi": 1,
  "id": "wan_core",
  "version": "2.0.0",
  "stability": "stable",
  "worker": "shared",
  "library": {"x86_64-linux-gnu": {"path": "lib/x86_64-linux-gnu/libwan_core.so", "sha256": "..."}},
  "permissions": ["net.admin", "resource", "timer", "ui"],
  "net_access": [{"interfaces": ["veer*"], "operations": ["link.create", "addr.write", "route.write", "rule.write", "neigh.write", "link.offload"]}],
  "resources": [{"id": "sessions", "methods": ["list", "get", "create", "update", "delete"], "runtime_update": "runtime_apply", "schema": "schemas/session.json"}],
  "actions": [{"id": "apply_session", "schema": "schemas/apply_session.json"}],
  "services": [{"id": "wan.adapter", "version": "1.0.0", "actions": ["apply_session", "prepare_handoff", "teardown"]}],
  "subscriptions": [
    {"topic": "net", "match": "prefix", "interfaces": ["veer*"], "neigh_states": ["permanent", "noarp"]},
    {"topic": "resource.changed", "resources": ["profiles"]}
  ],
  "ui": {"static_dir": "ui", "entry": "index.html", "page": "wan"},
  "objects": [],
  "hooks": []
}
```

The fields of eBPF objects, TC/XDP hooks, `tc_fallback`, `tc_egress` and `state_maps` are the same as now; they only move from JS registration calls into the manifest.

## 5. The ABI contract

### 5.1 Principles

- A plain C ABI. C++ exceptions and Rust panics must not cross the boundary; the SDK catches them there and turns them into error codes.
- Only one exported symbol, `veer_plugin_entry`. The first field of both the plugin descriptor and the host function table is `struct_size`: new functions are added at the end and raise the minor version, and old plugins and new hosts can be used together; a change of the major version means incompatible.
- Data across the boundary: structured contents are UTF-8 JSON (resource records, configuration and action requests are JSON anyway, so cJSON for C, serde for Rust and json for Python are enough); binary contents (eBPF map keys and values, ring buffer records) go into a separate attachment, without hex/base64 conversion. Control plane calls are infrequent, so the cost of JSON can be ignored; if measurements show a bottleneck later, CBOR can be introduced as an optional encoding.
- Memory: input is owned by the caller and valid only during the call; output is written into the `veer_buf` the caller gives and allocated by the host function `buf_reserve`, so no allocator frees the memory of another.

### 5.2 Draft of the header

```c
/* sdk/native/include/veer_plugin.h */
#include <stddef.h>
#include <stdint.h>

#define VEER_PLUGIN_ABI_MAJOR 1
#define VEER_PLUGIN_ABI_MINOR 0

typedef struct veer_slice { const uint8_t *data; size_t len; } veer_slice;
typedef struct veer_buf { uint8_t *data; size_t len; size_t cap; } veer_buf;

typedef enum veer_msg_kind {
  VEER_MSG_RECONCILE = 1,      /* bring everything back to the desired state, from the persistent state */
  VEER_MSG_DEACTIVATE = 2,     /* the plugin is disabled or uninstalled: clean up its own resources */
  VEER_MSG_EVENT = 3,          /* a subscribed event; name is the topic */
  VEER_MSG_TIMER = 4,          /* a timer set by the plugin; name is the name of the timer */
  VEER_MSG_ACTION = 5,         /* an action request; reply is the result of the action */
  VEER_MSG_QUERY = 6,          /* a read-only query (status, inspect) */
  VEER_MSG_RESOURCE_APPLY = 7, /* a record of a runtime_update resource changed */
  VEER_MSG_WAKE = 8,           /* a message the plugin itself delivered with post */
  VEER_MSG_SNAPSHOT = 9,       /* optional: export the state in memory before an upgrade */
  VEER_MSG_RESTORE = 10        /* optional: import the state in memory after an upgrade */
} veer_msg_kind;

typedef struct veer_msg {
  uint32_t struct_size;
  uint32_t kind;
  uint64_t sequence;
  veer_slice name;
  veer_slice payload;          /* JSON */
  veer_slice attachment;       /* raw bytes, can be empty */
} veer_msg;

typedef struct veer_host_v1 {
  uint32_t struct_size;
  uint16_t abi_major, abi_minor;
  void *ctx;
  /* Host API: method is e.g. "net.route.replace", "resources.set", "timer.set"; request is JSON. */
  int32_t (*call)(void *ctx, veer_slice method, veer_slice request, veer_slice attachment,
                  veer_buf *reply, veer_buf *reply_attachment);
  void (*log)(void *ctx, int32_t level, veer_slice message);
  /* Thread safe: delivers a VEER_MSG_WAKE to this instance; the plugin's own threads use it to return to the serial queue. */
  int32_t (*post)(void *ctx, veer_slice payload);
  int32_t (*buf_reserve)(void *ctx, veer_buf *buf, size_t len);
  uint64_t (*monotonic_ns)(void *ctx);
  /* Fast path for eBPF maps; map is the handle that the create configuration gives for a map declared in the manifest. */
  int32_t (*map_lookup)(void *ctx, uint32_t map, veer_slice key, veer_buf *value);
  int32_t (*map_update)(void *ctx, uint32_t map, veer_slice key, veer_slice value, uint64_t flags);
  int32_t (*map_delete)(void *ctx, uint32_t map, veer_slice key);
} veer_host_v1;

typedef struct veer_plugin_v1 {
  uint32_t struct_size;
  uint16_t abi_major, abi_minor;
  const char *id;              /* must equal the id of the manifest */
  void *(*create)(const veer_host_v1 *host, veer_slice config);   /* config is JSON */
  void (*destroy)(void *instance);
  /* Returns 0 on success; a negative number is an error code, with the details in reply as {"error":..., "code":...}. */
  int32_t (*handle)(void *instance, const veer_msg *msg, veer_buf *reply);
} veer_plugin_v1;

const veer_plugin_v1 *veer_plugin_entry(uint16_t host_abi_major);
```

### 5.3 Threads and timeouts

- The worker gives every plugin instance a delivery thread, and `handle` of one instance never runs concurrently. A plugin that blocks in the shared worker does not affect the others.
- Host functions called in `handle` are all synchronous. A plugin can start threads of its own for blocking work and return to its serial queue with `post` when done.
- Every `handle` has a timeout (by default the same as the present execution timeout). After a timeout the host marks the plugin as stuck; a thread cannot be killed, so its worker is restarted and the plugin is moved as described in section 3.1.

### 5.4 The catalog of host APIs

The method names and meanings of `call` follow the existing 176 methods as far as possible (`net.*`, `resources.*`, `kv.*`, `secret.*`, `blob.*`, `timer.*`, `process.*`, `plugins.services.call`, `plugins.resources.*`, `events.publish`, `metrics.*`, `operations.*`, `log.*`), and the implementation and checks on the host side are reused directly. What served only JS is removed: `worker.*` (replaced by the grouping into workers and the plugin's own threads), `crypto.*` (native code has its own) and registration methods (moved into the manifest). `net.http` and `net.dns` stay as an option: requests sent through the host are bound by `net_access`; a plugin can also make network requests itself, but those are not bound by the host (section 8).

Phase 0 generates a method catalog from `sdk/plugin/api-contract.json`: the JSON schemas of request and result, the permission needed and the error codes of every method. The typed interfaces of the SDKs for each language are generated from this catalog.

The real use by the existing plugins (counted by call sites) decides which methods come first and need a fast path:

| Plugin | Host APIs mainly used |
|---|---|
| pppoe_client | `resources` 62, `timer` 44, `net.l2` 17, `crypto` 14, `net.link` 13, `ebpf` 10 |
| vpn_core | `resources` 34, `kv` 24, `process` 23, `secret` 13, `timer` 13, `operations` 9 |
| wan_core | `resources` 21, `net.link` 10, `timer` 8, `net.route/rule/neigh/addr` 2 each |
| firewall | `ebpf` 22 (set and rule maps), `kv` 10, `timer` 8, `resources` 8 |
| router_wizard | `operations` 11, `resources` 4, `plugins.services` 2 |
| lan_core, vtolocal | `net.link`, `resources`, `net.addr/route/prefix`, `plugins.services` |

### 5.5 Calls handled locally by the worker

Some calls need no round trip to the host, and the worker runtime handles them itself:

- `timer.*`: implemented by the worker with timerfd; when due, a `VEER_MSG_TIMER` is delivered to the plugin. Timers are only in memory, and a plugin sets them again in `RECONCILE` (as the plugins already do).
  - Present state: `timer.*` is still timed and delivered by the host (the handler's timer journal and the handover in an upgrade depend on it); in addition there is `timer.local.*`, timed by the worker, which calls `onLocalTimer` when due; the worker uses the timeout of its poll and opens no timerfd (see "Worker timers" in PLUGIN.md).
- `log.*`, `metrics.*`: buffered by the worker first and sent to the host in batches.
- `crypto.*`: no longer offered; plugins use what their language has or link a library.

### 5.6 Handing file descriptors to plugins

For `net.l2` (raw layer 2 sockets), `net.tuntap`, `net.udp` and `net.socket` the host holds the FD at present, and every read or write of a plugin is one RPC. In the new design:

- The host creates the FD after checking the permission by `net_access` (operations that need privileges such as `CAP_NET_RAW` stay in the host) and passes it to the worker with `SCM_RIGHTS` over the unix socket; the plugin does `recv`/`send` directly, and its own thread uses `epoll` and then `post` to return to the serial queue.
- The host keeps a dup and the record of ownership; when the plugin is disabled or the worker exits, the host closes and cleans up; in a hot restart of the host FDs are still handed over as now.
- The present `net.socket.watch` and its events are no longer needed. The discovery frames and LCP traffic of pppoe_client then no longer pass through the host.
- The same for eBPF maps: the first version uses the `map_*` fast path of section 5.2 (still through the host); later the FD of a map can be given to the worker too, and the plugin reads and writes directly with `bpf()`.
  - Present state: `ebpf.mapOpen` passes the FD of a map to the worker with the result of the call (SCM_RIGHTS on CALL_REPLY), and the worker uses it only for lookups inside `onLocalTimer`; writes still go through the host.

### 5.7 Calls between plugins

`plugins.services.call` and `plugins.resources.*` are still routed by the host: it checks `service_access`/`resource_access` of the caller and then delivers the request to the target plugin (in whichever worker that is). Calls within one worker can later take a local shortcut once the host has authorized them.

## 6. Life cycle

### 6.1 Loading

1. The host reads the manifest and checks the signature and sha256, the required capabilities and the declared permissions.
2. The host loads eBPF objects, attaches hooks and prepares resources as before.
3. The host decides which worker the plugin belongs to (and starts it when it does not exist) and sends the load request: the path of the library, its sha256 and the instance configuration (map handles, the list of resources, the plugin's private directory).
4. The worker checks the sha256, calls `dlopen`, calls `veer_plugin_entry` to check the ABI version, and then `create`.
5. The host sends `RECONCILE` and then begins to deliver the subscribed events (first an event for a full synchronization such as `net.resync`, see section 7.3).

### 6.2 Upgrades

- By default: replace the `.so`, restart its worker, and the plugin does a `RECONCILE` from its persistent state. All persistent state of a plugin is in the host (resources, KV, eBPF maps), so a restart is cheap.
- Optional: for plugins that implement `SNAPSHOT`/`RESTORE` the host takes the state in memory before the restart and gives it back afterwards.
- Upgrading one plugin in the shared worker restarts all plugins of the group; plugins that are upgraded often can go into a worker of their own.
- Hot restart of the host: in the first version workers restart with it (all state is in the host and the eBPF maps, and the keeper protects the managed processes). If the cost of a new `RECONCILE` becomes a problem later, handing workers over to the new host as the keeper does can be considered.

### 6.3 Crashes

- When a worker exits, the host restarts it with a backoff and loads the plugins of the group again.
- Before every `handle` the worker writes the ID of the instance into a page of memory shared with the host; after a crash the host knows from it which plugin it was and moves it as described in section 3.1.
- When the same plugin crashes again and again in a worker of its own, it is disabled by the present circuit breaker rules, with a notice on the page.

## 7. The event table

### 7.1 topic

| topic | Contents | Filter fields |
|---|---|---|
| `net.link` | Links added, removed or changed (including MTU, MAC and GSO) | Interface name with wildcards, type |
| `net.addr` | Addresses added or removed | Interface, address family |
| `net.neigh` | Neighbours added, removed or changed | Interface, address family, NUD state |
| `net.route` | Routes added or removed | Interface, table, address family |
| `net.rule` | Policy rules added or removed | Interface, table, range of priorities |
| `net.offload` | Changes of a device's offloads | Interface |
| `net.resync` | Events may have been lost, a full comparison is needed | — |
| `process.state` | State changes of processes managed by this plugin | Process ID |
| `dataplane.rebuilt` | New: the dataplane was rebuilt and the plugin's eBPF maps were created again | Object |
| `resource.changed` | Resource records changed | Plugin, resource |
| `plugin.lifecycle` | Plugins started or stopped | Plugin |
| `ebpf.ring` | Records of an eBPF ring buffer (in batches, with the raw bytes as attachment) | Object, map |
| `net.socket` | Data, connections and closing of sockets held by the host | Handle |
| `plugin.<id>.*` | Custom events of plugins | Prefix |

`net.resync` becomes a topic of its own instead of the present `operation: "resync"` on `net.link`. With the new `dataplane.rebuilt`, vpn_core no longer needs its check of the maps every 5 seconds and is entirely event driven.

### 7.2 Filtering in the host

Subscriptions have filters in the manifest, and the host matches them at the source of the event before it delivers. At present vpn_core, which subscribes to `net.link`, receives the events of all interfaces and filters in its worker; in the new design it receives only those of its own tunnels, boundaries and chained front exits. The interface grant (`link.read` of `net_access`) is intersected with the filter.

### 7.3 Delivery semantics

- Every subscription has one ordered queue. Topics about states can declare merging (only the latest event per interface is kept), so bursts do not pile up.
- When a queue overflows, netlink is subscribed again, the rule or offload listener loses messages, or a subscription has just started, the host delivers `net.resync`, as the present implementation does.
- Custom topics can choose durable delivery (with the present durable semantics).

## 8. Permissions and trust

- Native plugins are trusted code. The host API still checks permissions and `net_access` by the manifest, but the host cannot stop a plugin that goes around it with system calls of its own; the real restriction is the process permissions of the worker (section 3.2).
- Signature, origin and stability decide the default worker. Plugins of unknown origin can only go into a worker of their own, by default without a network.
- The documentation says clearly: a plugin placed in the shared worker can affect the other plugins of the group.

## 9. SDKs and languages

### 9.1 C and C++

- `sdk/native/include/veer_plugin.h` is the only authoritative definition.
- C++ gets a header-only wrapper: buffers managed with RAII, exceptions caught at the boundary, typed host calls.

### 9.2 Rust

- `veer-plugin-sys`: bindings generated from the header.
- `veer-plugin`: the safe wrapper. It has the `veer_plugin!` macro to export the entry, `catch_unwind` at the boundary, and host APIs generated from the method catalog with serde types.
- The plan is to rewrite the plugins in Rust first, and Rust is recommended for the worker runtime too.

### 9.3 Go

- Implements the C ABI with cgo and is compiled as a `c-shared` library.
- Limit: every Go `c-shared` library has a Go runtime of its own, and one process cannot hold two, so Go plugins always go into a worker of their own.
- The `plugin` package of the Go standard library is not used (it requires exactly the same toolchain and dependency versions as the host and cannot unload).

### 9.4 Python and other interpreted languages

- There is an adapter library `libveer_python.so`: it is an ordinary plugin that embeds CPython and turns messages into Python calls. A Python plugin is a manifest plus `.py` files, and `library` of the manifest points to the adapter.
- A worker can have only one CPython interpreter, which is also bound by the GIL, so Python plugins should go into a worker of their own.
- Other languages (Lua, JS) can be connected in the same way.

### 9.5 Tests

- `veer-plugin-test`: loads the `.so` in the test process and has a programmable fake host (like the present `test-host.cjs`) and a model of the kernel state, in place of the existing node tests.
- ABI conformance tests: a minimal plugin each in C, Rust and Go verifies loading, delivery of messages, timeouts, moves after a crash and upgrades.
- The existing Go integration tests (WAN, VPN, firewall, PPPoE) load the new plugins and run as before.

## 10. Changes in the host (Go)

| Removed | Kept and reused | New |
|---|---|---|
| The goja runtime and the registration phase | Plugin catalog, packages, signatures | Supervision of workers (start, backoff, moves) |
| The isolated plugin host process (`--plugin-host`) | Storage of resources, KV, secrets and blobs | IPC service: framing, JSON plus attachments, later the passing of map FDs |
| The JS SDK, `test-host.cjs`, the SDK contract file | Network leases, transaction journals, the fast path without changes | Method dispatch: method names are mapped to the existing implementation with permission checks |
| Worker VMs, the JS hot upgrade snapshot | eBPF objects, hooks, the pipeline, the XDP/TC fallback | Parsing and validation of manifest v2 |
| | Event sources, filtering, resync | Event routing: filtering at the source, merging, delivery per subscription |
| | The register of processes and the keeper, the WebUI | A small keeper program |

The checks of arguments and permissions in `pluginControlHost` are tied to `goja.Value` at present; they have to be taken apart into functions that take a JSON request, shared by the IPC dispatch and the tests. Expected: about 27,000 lines deleted and 5,000–8,000 added.

## 11. Migration plan

| Phase | Contents | Done when |
|---|---|---|
| 0 Specification | `veer_plugin.h` v1, the method catalog (with schemas and permissions), the event table, the schema of manifest v2 | Header and documents have passed review; a skeleton of the conformance tests |
| 1 Runtime | The Rust worker runtime; supervision of workers, IPC, method dispatch and event routing on the host side; example plugins in C, Rust and Go; a prototype of the Python adapter | The conformance tests pass; memory and call latency are measured |
| 2 First plugin | wan_core rewritten in Rust, with its tests moved to `veer-plugin-test`; the Go integration tests of WAN and VPN pass | Old and new compared on PVE |
| 3 Other plugins | vpn_core (management of cores, generating configurations, health checks), lan_core, vtolocal, router_wizard, the control plane of the firewall (formerly `compile.js`), pppoe_client (the largest, about 4600 lines of control code), packet_observer | The integration tests of every plugin pass |
| 4 Clean-up | The goja system, the JS SDK and the isolated host process are deleted; PLUGIN.md is rewritten | CI has only the new system |
| 5 Optional | The host in C++ | Evaluated as a project of its own |

Phases 2 and 3 can run in parallel with the old system: the host supports both kinds of plugins, and they are switched one by one. Phase 5 should wait until v2 is stable: the Go host has a lot of well-tested code for managing the dataplane, netlink, the API and the database, and rewriting it is a large project of its own; the ABI is designed to be independent of the host's language, which keeps this possible.

## 12. Risks and open questions

Risks:

- A process can hold only one Go `c-shared`, so a Go plugin always needs a worker to itself.
- The target triples (x86_64/aarch64 × glibc/musl) mean four builds of every plugin, and CI and packaging have to keep up.
- Memory corruption in the shared worker affects all plugins of the group; Rust reduces this risk considerably, and C/C++ plugins should first run in a worker of their own on trial.
- Native plugins have no sandbox inside the process, and `net_access` binds only calls through the host; documentation and pages have to say this clearly.
- Migration work: about 13,000 lines of control code and 5300 lines of tests have to be rewritten.

Open:

1. JSON or CBOR for structured data (leaning towards JSON in the first version).
2. Whether workers may do netlink directly for network operations (leases and transaction journals are in the host's database, so the first version leans towards everything through the host).
3. Whether workers are handed over in a hot restart of the host instead of being restarted.
4. JSON or TOML for the manifest (leaning towards JSON, which the WebUI and the tools already have).
5. The priority of the Python adapter.
