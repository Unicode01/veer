# RIIR inventory: user-space forwarding and network service contracts

Scope: everything outside the kernel eBPF dataplane that touches the network or
the host's network configuration: the `--worker`, `--range-worker` and
`--shared-proxy` processes and their control protocol, transparent mode,
sites (HTTP/HTTPS/QUIC), managed networks (bridges, DHCPv4), IPv6 assignments
(routes, proxy NDP, RA, DHCPv6), the FDB keepalive, sysctls, shell-outs,
netlink subscriptions and dumps, `/proc` and `/sys` access, and the data
sources of `/api/interfaces` and `/api/host-network`.

Not covered here (other inventories): eBPF maps/programs and their attach
logic, kernel NAT, the plugin host APIs (`net.*`, L2/PPPoE, UDP, process
keeper), the HTTP API surface in general, the database schema.

Conventions:

- Paths are relative to `internal/`. `file:line` refers to the Go source at
  branch `riir`, commit `d136a63`.
- "Contract" = something observable on the wire, on the host, in files, or by
  another process (including an older/newer Veer binary across a hot
  restart). "Impl" = an internal choice that a Rust port may change freely.
- **UNSURE** marks statements derived from library behaviour
  (`github.com/vishvananda/netlink v1.3.1`, Go runtime/stdlib) or otherwise
  not verified against a running host.
- A Go daemon and a Rust daemon may meet across a hot restart in either
  direction (upgrade Go -> Rust, rollback Rust -> Go). Every IPC/handoff
  contract below must therefore be bit-compatible in both directions.

---

## 1. Process model

### 1.1 Entry points and argv

One binary, dispatched in `app/run.go` `Main` (`app/run.go:49-119`):

| Mode | Flags (Go `flag` package) | Entry |
|---|---|---|
| daemon | `[--config FILE]` (default `config.json`) | `app/run.go:121-207` |
| rule worker | `--worker --id N --sock PATH` | `runWorker` `app/worker.go:335` |
| range worker | `--range-worker --id N --sock PATH` | `runRangeWorker` `app/range_worker.go:108` |
| shared proxy | `--shared-proxy --sock PATH` | `runSharedProxy` `app/shared_proxy.go:29` |
| plugin process keeper | `--plugin-process-keeper` | out of scope (plugin inventory) |

- Subcommands (`help`, `version`, `plugin`, `kfuncs`, `hot-restart`, `tls`)
  are matched first on `os.Args[1]` (`app/run.go:51-70`).
- Flags are parsed with Go's `flag` package: `-worker`, `--worker`,
  `--id 3`, `--id=3` are all accepted (**contract**: a Go daemon spawning a
  Rust worker, or vice versa after rollback, uses exactly
  `--worker --id N --sock PATH`). Internal flags are hidden from usage
  (`app/run.go:79-80`).
- A stray positional argument prints `veer: unknown command "X"` + usage and
  exits 2 (`app/run.go:84-88`).
- Missing `--sock` in a worker mode: `log.Fatal("worker mode requires --sock")`
  (exit 1) (`app/run.go:98-100,106-108,114-116`).

### 1.2 Spawning (daemon side)

`startRuleWorker` (`app/procmgr.go:3389-3465`), `startRangeWorker`
(`app/procmgr.go:3630-3706`), `startSharedProxy` (`app/procmgr.go:3780-3857`):

- Executable: `os.Executable()` (i.e. `/proc/self/exe` target) of the daemon.
- argv exactly: `[exe, "--worker", "--id", "<idx>", "--sock", <sockPath>]`;
  range: `"--range-worker"`; proxy: `[exe, "--shared-proxy", "--sock", <sockPath>]`
  (`app/procmgr.go:3414-3418,3655-3659,3806-3809`).
- stdout/stderr inherited from the daemon (`cmd.Stdout = os.Stdout`), so worker
  log lines land in the same journal unit. Environment inherited (notably
  `VEER_HOT_RESTART_MARKER`/`FORWARD_HOT_RESTART_MARKER`).
- `SysProcAttr{Setpgid: true}`: each worker is its own process-group leader
  (`procrun/procattr_linux.go:10`). Together with the systemd unit's
  `KillMode=process` (`deploy.sh:493`) this is what lets workers survive a
  daemon restart. **Contract.**
- The daemon `Wait()`s on its own children (`app/procmgr.go:3450-3462`).
  Adopted workers (from a previous daemon) are not children and are watched
  via `/proc/<pid>/stat` start time (section 6).
- A worker is started only when the slot has work (`len(rules) > 0` etc.),
  the daemon is `ready`, there is no process and no control connection, and
  more than `userspaceWorkerReconnectGrace` = 3 s passed since `lastStart`
  (`app/userspace_hotrestart.go:124-129`, `app/procmgr.go:76`). `setReady(true)`
  resets `lastStart` for every idle slot (`app/procmgr.go:466-489`), so the
  first workers start 3-5 s after the API is up (monitor tick is 2 s,
  `app/procmgr.go:5057`). The initial reconcile runs before `ready`, so
  freshly spawned workers come from `monitorLoop`, while adopted ones just
  reconnect.

### 1.3 Worker counts and slot assignment

- Total budget `T = cfg.MaxWorkers`, or `runtime.NumCPU()` when `<= 0`, then
  `max(T, 3)` (`app/procmgr.go:2657-2662`). `max_workers` < 0 is clamped to 0
  (`app/config.go:136-138`).
- `computeWorkerCounts(T)`: one slot each for rule worker, range worker and
  shared proxy; the rest alternate rule, range, rule...:
  `rule = 1 + (T-3+1)/2`, `range = 1 + (T-3)/2` (`app/procmgr.go:2569-2586`).
  A kind with no enabled userspace items gets 0 slots
  (`app/procmgr.go:2664-2669`).
- Only enabled rules/ranges whose dataplane plan is not `kernel` go to
  userspace (`app/procmgr.go:2634-2655`).
- Slot of an item: `stableWorkerSlotForID(id, slots)` = MurmurHash3 `fmix64`
  of `uint64(id)` mod slots (`app/procmgr.go:2700-2711`):
  `u ^= u>>33; u *= 0xff51afd7ed558ccd; u ^= u>>33; u *= 0xc4ceb9fe1a85ec53; u ^= u>>33`.
  Items within a slot are sorted by ID. **Contract** for hot-restart adoption
  (an adopted worker is matched by `(kind, index)`).
- **Go runtime subtlety:** `runtime.NumCPU()` counts the CPUs in the process
  affinity mask (`sched_getaffinity`), not cgroup quotas. Rust's
  `std::thread::available_parallelism` honours cgroup quotas and can differ.
  Use `sched_getaffinity` to reproduce slot counts.

### 1.4 Stopping

- `killWorkerInfo` (`app/procmgr.go:4040-4072`): set a 250 ms write deadline,
  send `{"type":"stop"}` (`workerControlStopWriteTimeout`,
  `app/procmgr.go:73,3974-3976`), close the connection, wait up to 3 s for the
  child to exit, then `SIGKILL`. For an adopted process:
  `stopUserspaceHandoffProcess` (SIGTERM, poll `/proc/<pid>/stat` every 25 ms
  for 3 s, then SIGKILL) (`app/userspace_hotrestart_linux.go:209-224`).
- Workers handle SIGINT/SIGTERM via `signal.NotifyContext`: close the control
  connection, close all listeners, return from main (exit 0)
  (`app/worker.go:336,388-398`).
- A worker that receives `stop` closes its listeners and returns (exit 0)
  (`app/worker.go:611-613`, `app/range_worker.go:384-386`,
  `app/shared_proxy.go:237-241`).
- Daemon shutdown order relevant here (`app/procmgr.go:4852-4957`): stop
  netlink monitor, close IPv6 assignment runtime, close managed network
  runtime, ..., close the control listener and remove socket + directory
  (`cleanupSecureIPCListener`), then either hand off workers (marker present)
  or stop them all. Draining workers are always stopped.
- Edge (existing behaviour, keep or fix deliberately): after a daemon crash
  without a handoff file, orphaned workers keep their listeners and keep
  reconnecting every 2 s; the new daemon rejects them ("process not running")
  and its own new workers then fail to bind. UNSURE whether anything else
  reaps them.

---

## 2. Control socket and IPC protocol

### 2.1 Socket

- Path: `<dir of daemon executable>/.forward-run/forward-ctl.sock`
  (`ipcsec/ipc_security_linux.go:15-30`). With the standard install that is
  `/opt/veer/.forward-run/forward-ctl.sock`. **Contract** (workers of both
  implementations dial it; the handoff file lives next to it).
- Directory created `0700` and re-`chmod`ed `0700`; stale socket removed;
  `listen("unix")` (SOCK_STREAM); socket `chmod 0600`
  (`ipcsec/ipc_security_linux.go:20-42`).
- Cleanup removes the socket, then the directory only if its basename is
  `.forward-run` (fails silently if not empty) (`ipcsec/ipc_security_linux.go:44-53`).

### 2.2 Framing

- Newline-delimited JSON, one `IPCMessage` per line, both directions
  (`app/procmgr.go:3933-3959`). Encoder: Go `encoding/json` (struct field
  order, `omitempty` as tagged, HTML-safe escaping of `<>&`, map keys sorted).
- Reader: `bufio.Scanner` with a 1 MiB buffer and max token 1 MiB on both
  sides (`app/procmgr.go:709-710`, `app/worker.go:581-582`,
  `app/range_worker.go:354-355`, `app/shared_proxy.go:203-204`). A line
  longer than 1 MiB ends the scan and therefore the connection. **Contract**:
  a Rust daemon must never send a line > 1 MiB to a (possibly Go) worker;
  roughly 3,000+ rules per slot fit.
- Lines that fail to parse are skipped (`continue`), unknown `type`s are
  ignored on both sides.
- Every write uses a 5 s write deadline (`workerControlWriteTimeout`,
  `app/procmgr.go:74,3929-3931`). Writes are serialized per connection by a
  mutex on both sides. A failed write closes the connection.

### 2.3 Message schema

`IPCMessage` (`app/model.go:67-90`), JSON keys and omitempty:

| key | Go type | omitempty | used by |
|---|---|---|---|
| `type` | string | no | all |
| `generation` | uint64 | yes | config*, status |
| `rule_id` | int64 | yes | unused |
| `worker_index` | int | yes | register, register_range |
| `rule` | *Rule | yes | unused |
| `rules` | []Rule | yes | config |
| `sites` | []Site | yes | sites_config |
| `port_range` | *PortRange | yes | unused |
| `port_ranges` | []PortRange | yes | range_config |
| `status` | string | yes | status |
| `error` | string | yes | status |
| `failed_rule_ids` | []int64 | yes | status (rule) |
| `rule_errors` | map[int64]string | yes | status (rule); keys are decimal strings |
| `failed_range_ids` | []int64 | yes | status (range) |
| `range_errors` | map[int64]string | yes | status (range) |
| `failed_site_ids` | []int64 | yes | status (proxy) |
| `active_rule_ids` | []int64 | yes | status draining (rule) |
| `active_range_ids` | []int64 | yes | status draining (range) |
| `stats` | []RuleStatsReport | yes | stats |
| `range_stats` | []RangeStatsReport | yes | range_stats |
| `site_stats` | []SiteStatsReport | yes | site_stats |
| `binary_hash` | string | yes | register*, config* |

Payload structs (all fields always present, no omitempty):

- `Rule` (`app/model.go:10-33`): `id, in_interface, in_ip, in_port,
  out_interface, out_ip, out_source_ip, out_port, protocol, remark, tag,
  enabled, transparent, engine_preference`. Hidden kernel fields are not
  serialized.
- `PortRange` (`app/model.go:50-65`): `id, in_interface, in_ip, start_port,
  end_port, out_interface, out_ip, out_source_ip, out_start_port, protocol,
  remark, tag, enabled, transparent`.
- `Site` (`app/model.go:35-48`): `id, domain, listen_ip, listen_interface,
  backend_ip, backend_source_ip, backend_http_port, backend_https_port, quic,
  tag, enabled, transparent`.
- `RuleStatsReport` (`app/model.go:330-341`): `rule_id, active_conns,
  total_conns, rejected_conns, bytes_in, bytes_out, speed_in, speed_out,
  nat_table_size` (`ICMPNatSize` is `json:"-"`).
- `RangeStatsReport` (`app/model.go:348-359`): same with `range_id`.
- `SiteStatsReport` (`app/model.go:418-427`): `site_id, domain, active_conns,
  total_conns, bytes_in, bytes_out, speed_in, speed_out`.

Note: Go's decoder matches keys case-insensitively; serde does not. Both
implementations emit exactly the lowercase names above, so this only matters
for hand-written test fixtures.

### 2.4 Message flow

Worker -> daemon, first line after connect (`app/worker.go:576`,
`app/range_worker.go:349`, `app/shared_proxy.go:198`):

```
{"type":"register","worker_index":2,"binary_hash":"<sha256 hex>"}
{"type":"register_range","worker_index":0,"binary_hash":"..."}
{"type":"register_proxy","binary_hash":"..."}
```

(`worker_index` 0 is omitted by omitempty; the daemon reads it as 0.)

Daemon -> worker (`app/procmgr.go:3708-3778`):

```
{"type":"config","generation":7,"rules":[...],"binary_hash":"..."}
{"type":"range_config","generation":7,"port_ranges":[...],"binary_hash":"..."}
{"type":"sites_config","generation":7,"sites":[...],"binary_hash":"..."}
{"type":"stop"}
```

Worker -> daemon:

```
{"type":"status","generation":7,"status":"running|idle|error|draining",
 "error":"...","failed_rule_ids":[...],"rule_errors":{"12":"..."},
 "active_rule_ids":[...]}            (range: failed_range_ids/range_errors/active_range_ids;
                                      proxy: failed_site_ids)
{"type":"stats","stats":[RuleStatsReport...]}
{"type":"range_stats","range_stats":[RangeStatsReport...]}
{"type":"site_stats","site_stats":[SiteStatsReport...]}
```

Worker behaviour:

- On connect: send register, then process lines (`app/worker.go:556-633`).
  On EOF/error: log `worker[N]: disconnected from master, reconnecting...`,
  wait 2 s, dial again; dial failures retry every 2 s. Listeners keep running
  while disconnected. (Same in range worker `app/range_worker.go:329-405` and
  proxy `app/shared_proxy.go:178-261`.)
- `config` / `range_config` / `sites_config`:
  - if `binary_hash` is non-empty and differs from the worker's own hash, the
    worker enters *pending upgrade* once: closes all listeners but keeps stats
    and live connections (`stopBindings(false)`) (`app/worker.go:591-596`).
  - while pending upgrade, every config is answered with
    `{"type":"status","generation":G,"status":"draining","active_rule_ids":[ids with active_conns>0 or nat_table_size>0]}`
    and ignored (`app/worker.go:597-604`). The shared proxy sends
    `draining` without IDs (`app/shared_proxy.go:219-223`).
  - empty rule list: stop everything, reply `status idle` (`app/worker.go:605-609`).
  - otherwise diff and apply (2.6), reply `status` with the generation,
    then one `stats` message (`app/worker.go:400-470`).
- Periodic (`app/worker.go:472-524`): a "speed" timer (1 s while any rule has
  `active_conns>0 || nat_table_size>0`, else 5 s) recomputes speeds; a "send"
  timer (2 s active / 10 s idle, `app/listener_set.go:17-20,111-123`) sends,
  when connected: `status running` with `currentGeneration` and the current
  binding failures (only if it has rules and is not pending upgrade), then
  `stats` if non-empty. The shared proxy sends `status` (`running`, or
  `error` when no listener is up) and always `site_stats`
  (`app/shared_proxy.go:109-149`).
- Drain exit: every 2 s, if pending upgrade and the sum of
  `active_conns + nat_table_size` (proxy: `active_conns`) is 0, or there are
  no rules, log and `os.Exit(0)` (`app/worker.go:526-554`,
  `app/range_worker.go:299-327`, `app/shared_proxy.go:152-175`). Rust: the
  2 s ticker starts only once an upgrade is pending, on the same grid from
  the worker's start, so an idle worker does not wake every 2 s.

Daemon behaviour (`app/procmgr.go:708-1123,3467-3628`):

- Accept loop starts only after the initial reconcile (`startAccepting`,
  `app/procmgr.go:693-706`); connections queue in the backlog meanwhile.
- First line must be a register; registration is authorized (2.5), then the
  slot's `WorkerInfo.conn` is replaced (an older conn for the slot is closed)
  and the current config is sent immediately.
- `status` with non-zero `generation` != slot's `desiredGeneration` is
  ignored except for liveness (`app/procmgr.go:858-862`).
- `status draining` on the active slot: the slot's process/conn/stats move to
  a new *draining* `WorkerInfo` in `pm.drainingWorkers`, the slot is cleared
  and a replacement worker is spawned immediately if the slot has work
  (`app/procmgr.go:864-901,936-941`). Its stats keep being aggregated.
- Other statuses: `running` sets `running`; `failed_*_ids` replace the failed
  set; `status=="error"` or any failed ID => issue: record error text
  (default text `"%d rule binding(s) unavailable"` /
  `"%d port range binding(s) unavailable"` / `"%d site listener(s) unavailable"`),
  schedule retry (2.7). Otherwise reset retry state. Generation is marked
  applied only when `running`/`idle` and no failures
  (`noteWorkerGenerationStatusLocked`, `app/controlplane_reconcile.go:160-168`).
- `stats` / `range_stats` merge per ID into the slot's map; `site_stats`
  replaces the slot's list (`app/procmgr.go:945-958,1096-1104`).
- When the reader ends, the slot's `conn` is cleared (or the draining entry
  removed) (`app/procmgr.go:962-977`).

### 2.5 Registration authorization

`authorizeIPCRegistration` (`app/procmgr.go:739-809`):

1. The slot must exist and have a known process (`process not running`
   otherwise). For `register_proxy` a shared proxy must be expected.
2. `SO_PEERCRED` pid of the connection must equal the slot's pid
   (`ipcsec/ipc_security_linux.go:55-91`).
3. If the slot's process was adopted (start ticks known), the pid's current
   `/proc/<pid>/stat` start time must equal the recorded one
   (`app/userspace_hotrestart_linux.go:191-203`); 0 skips the check (own
   children).
4. Any failure: log `control socket: rejected <type> registration: ...`,
   close, and mark `lastWorkerRegistrationFailureAt`, which makes `/readyz`
   unready for 10 s (`app/procmgr.go:509`, `workerRegistrationFailureUnhealthyFor`
   `app/procmgr.go:77`).

### 2.6 Generations, ACKs, staleness, retries

- `desiredGeneration` per slot is advanced on every reconcile
  (`advanceWorkerGenerationLocked`, `app/controlplane_reconcile.go:143-158`);
  a config is re-sent only when the rule set changed, or the slot was not
  fully applied.
- Config ACK timeout: 15 s after sending, if `desired > applied`, the slot is
  marked errored with `configuration generation %d ACK timed out` and retried
  (`app/procmgr.go:75,4008-4021`).
- Stale control: if a connected, non-draining slot sent nothing for 30 s, the
  monitor closes the connection to force a reconnect, at most every 30 s
  (`app/procmgr.go:71-72,178-190,5177-5188,5461-5476`).
  Workers therefore must emit something at least every 10 s.
- Retry backoff: 1 s, then doubling up to 60 s (`nextWorkerRetryDelay`,
  `app/procmgr.go:68-69,114-129`). On retry the monitor re-sends config if
  connected, else (re)starts the process if allowed (`app/procmgr.go:5189-5208`).
- Issue logs are rate limited to once per 10 min per identical text
  (`app/procmgr.go:70,162-176`).
- Draining slot cleanup (`app/procmgr.go:5279-5314`): stopped when the worker
  reported `draining` with no active IDs and is not running, or when it is
  neither draining nor running, or after `drain_timeout_hours` (default 24,
  `app/config.go:139-141`) since it entered draining.
- Readiness (`app/procmgr.go:500-547`): every slot with work must have a
  control connection and have applied the desired generation (or, while a
  reconcile settles for < 30 s, not be errored).

---

## 3. Rule and range workers

### 3.1 Applying a configuration

- Diff by ID against the running set; an item is kept iff all of `id,
  in_interface, in_ip, in_port, out_interface, out_ip, out_source_ip,
  out_port, protocol, transparent` are equal (`app/procmgr.go:3195-3206`)
  (ranges: `start_port, end_port, out_start_port` instead of ports,
  `app/procmgr.go:3208-3220`). `remark`, `tag`, `enabled`,
  `engine_preference` changes do not rebind.
- Kept bindings get `Repair()`: endpoints whose serve loop ended are reopened
  (`app/worker.go:635-652`, `app/userspace_binding.go:43-98`).
- Stats objects are reused for IDs that stay, so counters survive config
  changes; removed IDs lose their counters (`app/worker.go:34-46`).
- Result: `idle` (no rules), `error` + `"all %d rule bindings failed"` /
  `"all %d port range bindings failed"` (nothing bound), else `running` with
  `failed_*_ids` + per-ID error text (`app/worker.go:450-466`).
- Per-ID error text is a Go error string, e.g.
  `1/2 listeners unavailable: tcp listen 0.0.0.0:80: listen tcp4 0.0.0.0:80: bind: address already in use`
  (`app/userspace_binding.go:122-124`, `app/worker.go:660-664`). It reaches the
  API as `runtime_error` (`app/api.go:893-900`, `app/api.go:998-1031`).
  **Risk**: black-box tests may match on substrings of Go's error format.

### 3.2 Listeners

- `protocol` `tcp+udp` expands to one TCP and one UDP endpoint
  (`app/userspace_binding.go:153-160`); any other value than `tcp`/`udp`
  fails that endpoint with `unsupported userspace protocol "x"`.
- A range expands to one endpoint per port (and protocol); out port =
  `out_start_port + (port - start_port)` (`app/range_worker.go:29-56`).
- Budget: `userspaceListenerBudget` per worker process = min(1024,
  RLIMIT_NOFILE.cur/8) (1 if cur < 8) (`app/userspace_limits_linux.go:7-16`,
  `app/userspace_binding.go:12,31-33`). Exceeding it fails the whole rule/range:
  `userspace listener budget exceeded: requested %d, process limit %d`
  (range adds `; use the kernel dataplane or a smaller range`,
  `app/range_worker.go:34-37`).
- **Go runtime subtlety:** Go raises the RLIMIT_NOFILE soft limit to the hard
  limit at startup, so under systemd (hard 524288) the budget is 1024. A Rust
  binary must do the same (`setrlimit(cur=max)`) or budgets drop to 128.
- Address family (`netutil/ip.go:114-142`): literal IPv4 -> `tcp4`/`udp4`
  (AF_INET); literal IPv6 -> `tcp6`/`udp6` (AF_INET6 with `IPV6_V6ONLY=1`,
  Go default for `*6` networks, UNSURE but standard Go behaviour); empty host
  -> `tcp`/`udp` (AF_INET6 dual stack, `IPV6_V6ONLY=0`).
- `SO_BINDTODEVICE <in_interface>` only when `in_interface` survives
  "interface release" (3.3) (`socketio/socketio_linux.go:14-25`).
- Implicit Go defaults that a Rust port must reproduce (UNSURE on exact
  values, they are Go-version defaults): `SO_REUSEADDR` on listeners; listen
  backlog = `/proc/sys/net/core/somaxconn`; accepted and dialled TCP sockets get
  `TCP_NODELAY=1` and `SO_KEEPALIVE` with 15 s idle/interval (Go >= 1.23 also
  count 9); all sockets `CLOEXEC|NONBLOCK`.
- UDP listeners: `IP_PKTINFO` (AF_INET) or `IPV6_RECVPKTINFO` (AF_INET6)
  enabled (failure fails the endpoint), `SO_RCVBUF`/`SO_SNDBUF` = 4 MiB
  (best effort) (`app/worker.go:744-766`, `socketio/socketio_linux.go:45-71`,
  `app/listener_set.go:14`).
- Accept errors that are "temporary" (incl. EMFILE/ENFILE) are retried with
  5 ms doubling backoff capped at 1 s (`app/userspace_accept.go:12-36`).

### 3.3 Interface release (which listeners keep SO_BINDTODEVICE)

Computed per reconcile in the daemon before configs are sent
(`app/userspace_listen_scope.go:1-208`, `app/procmgr.go:1500-1508`); the
cleared `in_interface`/`listen_interface` is what the worker receives.
A listener keeps its interface iff any of:

1. its IP is not a literal or is a wildcard (`0.0.0.0`, `::`)
   (`app/userspace_listen_scope.go:84-103`);
2. another enabled rule/range/site (any engine) on a *different* non-empty
   interface overlaps in protocol, port range and IP (sites contribute TCP 80,
   TCP 443 and UDP 443 with QUIC; empty site IP counts as `0.0.0.0` and `::`)
   (`app/userspace_listen_scope.go:34-80`);
3. the interface is a *secondary uplink* for the IP: it has a unicast default
   route in any table (dump all routes of the family once per reconcile,
   `RT_TABLE_UNSPEC` + `RT_FILTER_TABLE`, multipath hops included), and
   `ip route get 1.1.1.1 from <ip>` (`2606:4700:4700::1111` for v6) leaves by
   another interface, or fails (`app/userspace_listen_scope_linux.go:15-81`).

Sites keep `listen_interface` iff TCP 80 or TCP/UDP 443 needs it
(`app/userspace_listen_scope.go:170-186`).

### 3.4 TCP relay

`serveTCP`/`handleTCPConn` (`app/worker.go:668-742`):

- Concurrency budget per process `userspaceTCPBudget` = same formula as the
  listener budget (min(1024, nofile/8)) (`app/userspace_accept.go:10`).
  Over budget: close the accepted socket immediately, `rejected_conns++`.
- Dial: timeout 10 s (`app/worker.go:694`).
  Non-transparent: optional local bind `out_source_ip:0`, optional
  `SO_BINDTODEVICE out_interface`, network `tcp` (family from target)
  (`socketio/socketio.go:69-82`). Transparent: section 4.
- Dial failure: `rejected_conns++`, log `tcp dial <target>: <err>`, close client.
- On success: `total_conns++`, `active_conns++` (decremented at end).
- Copy: two goroutines, client->backend counts `bytes_in`, backend->client
  counts `bytes_out` (bytes actually written) (`app/worker.go:112-203`). When
  one direction hits EOF (or error), `shutdown(SHUT_WR)` on the other side's
  socket (half-close propagation); both sockets close only when both
  directions finished. No idle timeout, no PROXY protocol, no header.
- Buffer: 128 KiB pooled buffer for the generic path
  (`app/listener_set.go:12`); Go uses `splice(2)` for TCP->TCP copies (impl,
  performance only).

### 3.5 UDP relay

`serveUDP` (`app/worker.go:792-967`):

- Session key: `src.String() + "|" + <local dst IP from pktinfo, canonical> +
  ["|" + ifindex]` (`socketio/socketio.go:15-30`). Local dst IP: from
  `IP_PKTINFO.ipi_addr` (header destination), else `ipi_spec_dst`, else the
  listener's bound IP (`socketio/socketio_linux.go:83-124`).
- New session: per-process NAT budget 1024 entries
  (`app/listener_set.go:15,34`); over budget -> drop + `rejected_conns++`.
  Dial a connected UDP socket to the backend (non-transparent: optional
  `out_source_ip`, `SO_BINDTODEVICE out_interface`, 4 MiB buffers; transparent:
  section 4). `total_conns++`, `nat_table_size++`.
- Client packets: `bytes_in += n` counted on receipt (before budget/dial
  checks); forwarded with `write()` on the session socket; a write error
  removes the session and counts `rejected_conns`.
- Backend replies: read with deadline `now+120 s` re-armed after each reply;
  `bytes_out += n`; sent back with `sendmsg` carrying `IP_PKTINFO`
  (`ipi_spec_dst` = local IP, `ipi_ifindex`) or `IPV6_PKTINFO`
  (`socketio/socketio_linux.go:126-167`) so the reply leaves from the address
  and interface the request arrived on.
- Expiry: `udpNatIdleTimeout` = 120 s, `udpCleanupInterval` = 30 s
  (`app/listener_set.go:10-11`). Two mechanisms: the cleanup scan removes a
  session whose last activity (either direction) is > 120 s old; and the reply
  reader ends the session when no **backend** packet arrived for 120 s, even if
  the client kept sending (next client packet opens a new session with a new
  source port). **Contract** to reproduce exactly. Rust: the scan timer runs
  only while the table has sessions (first scan 30 s after the first
  session), so an idle UDP listener sleeps on its socket alone; Go's 30 s
  ticker ran per listener always (500 UDP rules: about 17 wakeups/s idle).
- Packet buffer 65535 bytes (`app/listener_set.go:13`).

### 3.6 Per-rule stats semantics

- Counters: `active_conns` (TCP sessions open), `total_conns` (TCP sessions
  established + UDP sessions created), `rejected_conns`, `bytes_in`
  (client->backend), `bytes_out` (backend->client), `nat_table_size` (UDP
  sessions open).
- `speed_in`/`speed_out` = byte delta since the previous speed tick, **not
  normalized per second**: the tick is 1 s while the worker has activity and
  5 s otherwise (`app/worker.go:81-96,481-489`). A ranged rule's endpoints share
  one counter set keyed by range ID.
- Daemon aggregation (`app/procmgr.go:4074-4120`): active slots' maps are
  merged by ID (last writer wins between active slots), draining workers' maps
  are **added**, kernel stats are added on top. Same for ranges and for the
  current-connections view (`app/procmgr.go:4237-4324`), where datagram
  counts come from `nat_table_size`.
- Sites: `collectSiteStats` concatenates the active proxy's list and draining
  proxies' lists (duplicates possible) (`app/procmgr.go:4801-4814`).
- Counters reset when the worker process is replaced (upgrade, crash) or the
  rule is removed; they are not persisted.

---

## 4. Transparent mode

### 4.1 Dial plan

`planUserspaceTransparentDial(client, backend, outIface)`
(`app/userspace_transparent_dial.go:39-60`):

- `routeIface` = interface of `ip route get <backend>` (main routing
  decision, `netlink.RouteGet`) (`app/userspace_transparent_dial_linux.go:13-23`).
- `via = outIface` or `routeIface`. If any IPv4/IPv6 network on `via`
  (addresses masked, from `net.InterfaceByName(...).Addrs()`) contains both
  client and backend -> **not transparent**: dial from the host, binding to
  `outIface` (hairpin within the backend's own network).
- Else transparent; `SO_BINDTODEVICE outIface` only when `outIface != ""` and
  `routeIface != outIface`.
- Lookups cached 5 s, cache reset when it reaches 4096 entries
  (`app/userspace_transparent_dial.go:31,85-146`).

### 4.2 Transparent socket

- TCP: local addr `<client IPv4>:0`, `setsockopt(SOL_IP, IP_TRANSPARENT=19, 1)`
  before bind, optional `SO_BINDTODEVICE`; network `tcp4`
  (`app/userspace_transparent_dial.go:64-83`, `socketio/socketio_linux.go:27-43`).
  The client IP is converted with `To4()`; IPv6 clients effectively get an
  IPv6 local addr on a `tcp4` dial, which fails (UNSURE: IPv6 transparent is
  not supported).
- UDP: same with `udp4` (`app/worker.go:770-790`).
- Shared proxy: HTTPS passthrough and QUIC use the same plan with
  `outIface=""`; HTTP requires an IPv4 client and otherwise fails the dial
  with `transparent HTTP requires an IPv4 client`
  (`app/shared_proxy_http.go:148-161`).

### 4.3 Host routing for transparent mode (`tproxysetup`)

Triggered on every reconcile, before configs are dispatched
(`app/procmgr.go:1503-1505,4816-4850`): needed iff any enabled **userspace**
rule or range is transparent, or any enabled site is transparent.

`EnsureRouting` (`tproxysetup/setup_linux.go:40-96`), IPv4 only, constants
table `198`, mark `0x1/0x1`:

| Check | Action if missing | Owned flag |
|---|---|---|
| `ip rule show` has a line containing `fwmark`, `0x1/0x1`, `lookup 198` | `ip rule add fwmark 0x1/0x1 lookup 198` | rule |
| `ip route show table 198` has a line with `local`, `dev lo` and `default` or `0.0.0.0/0` | `ip route replace local 0.0.0.0/0 dev lo table 198` | route |
| `iptables -t mangle -C PREROUTING -p tcp -m socket --transparent -j MARK --set-mark 0x1/0x1` | same with `-A` | tcp |
| same for `-p udp` | same with `-A` | udp |

- `ip` candidates: `ip, /sbin/ip, /usr/sbin/ip, /bin/ip, /usr/bin/ip`; first
  that runs successfully wins (`ipcmd/ipcmd.go:24,81-99`).
- iptables candidates: `iptables, iptables-nft, iptables-legacy,
  /sbin/iptables, /usr/sbin/iptables, /bin/iptables, /usr/bin/iptables`;
  `-C` is tried with each candidate until one succeeds; `-A` with the first
  that succeeds (`tproxysetup/setup_linux.go:34,146-161,218-236`).
- Commands run with `CombinedOutput`; errors formatted
  `<basename> <args>: <output> (<err>)`.
- Any failure: record `transparentLastError`, roll back what this call
  added, return the error (surfaced as `runtime_error` of transparent rules,
  `app/api.go:894-900`). Success sets `transparentSetupDone`; later calls are
  no-ops.
- `CleanupRouting` (`tproxysetup/setup_linux.go:98-108,163-192`): only removes
  what this process added (`iptables -D ...`, `ip route del local 0.0.0.0/0
  dev lo table 198`, `ip rule del fwmark 0x1/0x1 lookup 198`). Entries that
  existed at startup (e.g. left by a previous daemon) are never removed.
  Shutdown does **not** clean up. **Contract**: Rust must keep the same
  ownership semantics.
- No ip6tables / IPv6 rule; no `nft` usage anywhere.

---

## 5. Shared proxy (sites)

### 5.1 Configuration

`applySites` (`app/shared_proxy.go:534-752`):

- Domain normalized: IDNA `Lookup.ToASCII`, lowercase, trailing dot removed,
  <= 253 chars, labels 1-63 of `[a-z0-9-]` not starting/ending with `-`
  (`app/shared_site_domain.go:10-30`). Invalid -> site in `failed_site_ids`.
- Duplicate `(http|https, domain)` among sites -> both sites failed.
- Routes: `http` if `backend_http_port > 0` (backend `backend_ip:port`),
  `https` if `backend_https_port > 0`, `quic` if `quic && backend_https_port > 0`
  (QUIC goes to the HTTPS backend port).
- Listeners keyed by `(listen_interface, listen_ip:port)`: TCP `:80` for
  HTTP, TCP `:443` for HTTPS, UDP `:443` for QUIC. Empty `listen_ip` ->
  `":80"` -> network `tcp` -> dual-stack `[::]` listener.
  `SO_BINDTODEVICE` when `listen_interface` kept (3.3).
- Unneeded listeners closed; a listener whose serve loop ended is reopened on
  the next apply. Bind failure marks all sites of that listener failed.
- Status reply: `running` if no failures; with failures `running` (some
  listener up) or `error` (none up) plus summary
  (`listener unavailable: <addr>[ via <iface>]` or
  `N listeners unavailable: a, b`); `idle` for zero sites
  (`app/shared_proxy.go:225-236,327-338`). Periodic status uses
  `listenerStatusLocked` with entries prefixed `TCP `/`UDP `
  (`app/shared_proxy_health.go:17-47`).
- Site stats survive config changes per site ID; a removed site with active
  connections keeps reporting until idle (`app/shared_proxy.go:624-629`).

### 5.2 HTTP (TCP 80)

Go `net/http` server + `httputil.ReverseProxy` (`app/shared_proxy_http.go:38-204`):

- Server: `ReadHeaderTimeout` 15 s, `IdleTimeout` 120 s, `MaxHeaderBytes`
  64 KiB (Go adds 4096 bytes of slack, UNSURE), TCP concurrency budget
  applied to accepts (`budgetTCPListener`, over budget = immediate close).
- Host routing: `Host` normalized (reject empty, whitespace, `,`, `/`,
  multi-colon without brackets; brackets stripped; port stripped; lowercase;
  trailing dot removed) (`app/shared_proxy.go:396-424`).
  - invalid host or `CONNECT` -> `400` body `invalid request\n`
  - unknown host -> `421` body `unknown host\n`
  (Go `http.Error`: `Content-Type: text/plain; charset=utf-8`,
  `X-Content-Type-Options: nosniff`.)
- Upstream: one `http.Transport` per client connection (re-created if the
  route changes), `MaxIdleConns(PerHost)=1`, `IdleConnTimeout` 120 s,
  `ExpectContinueTimeout` 1 s, `DisableCompression` (no added
  `Accept-Encoding`). Idle backend conns closed when the client conn closes.
- Rewrite: scheme `http`, URL host = backend, `Host` header preserved;
  `X-Real-IP` deleted then set; set `X-Forwarded-For: <client>`,
  `X-Real-IP: <client>`, `Forwarded: for=<client>` (IPv6:
  `for="[<client>]"`) (`app/shared_proxy.go:426-440`). Go's Rewrite mode also
  strips inbound `X-Forwarded-For/-Host/-Proto` and `Forwarded`, removes
  hop-by-hop headers, keeps an absent `User-Agent` absent, adds no `Via` and no
  `X-Forwarded-Proto` (UNSURE: Go stdlib behaviour, must be replicated).
- Backend errors -> Go default `502 Bad Gateway`, empty body, log
  `http: proxy error: ...` (UNSURE).
- WebSocket/`Upgrade` supported (hijack, bytes relayed both ways).
- Stats count **backend connections**: `total_conns++`/`active_conns++` per
  successful dial, `bytes_in` = bytes written to backend, `bytes_out` = bytes
  read from backend (`app/shared_proxy_http.go:166-204`).

### 5.3 HTTPS (TCP 443, SNI passthrough)

`handleHTTPSConn` (`app/shared_proxy.go:783-845`), `peekSharedProxyClientHello`
(`app/shared_proxy_tls.go:10-49`):

- 15 s deadline to receive the ClientHello; read buffer 64 KiB.
- Records must be type `0x16`, major version 3, length 1..16384; the
  handshake may span records; total must fit 64 KiB; first handshake type must
  be 1 (ClientHello). Anything else -> close silently.
- SNI extracted (`server_name` ext type 0, name type 0), lowercased, trailing
  dot removed; exact-match lookup (no wildcards). No match -> close silently.
- Dial backend (10 s; transparent or `backend_source_ip`), then relay with
  the buffered bytes forwarded verbatim (TLS not terminated). Stats per
  client connection after successful dial; half-close as in 3.4.

### 5.4 QUIC (UDP 443)

`app/shared_proxy_quic.go`, `app/shared_proxy_quic_initial.go`:

- Accepts QUIC v1 (`0x00000001`) and v2 (`0x6b3343cf`) Initial packets;
  derives Initial keys (RFC 9001 / RFC 9369 salts, HKDF-SHA256), removes header
  protection, decrypts, reassembles CRYPTO frames (PING, ACK, ACK_ECN, CRYPTO,
  CONNECTION_CLOSE, PADDING allowed) and extracts SNI
  (`app/shared_proxy_quic_initial.go:18-41,126-608`).
- Pending handshakes keyed by `(endpoint key, DCID)` aliases; limits: 256
  pending, 64 datagrams / 128 KiB each, 8 MiB total, 15 s handshake timeout
  (`app/shared_proxy_quic.go:15-22`).
- On SNI match: one connected UDP socket per session (NAT budget shared with
  workers' UDP, 1024), buffered datagrams flushed, backend replies sent back
  with pktinfo. Session lookup: long header -> DCID alias; short header ->
  try DCID lengths 1..20; else the only session of that endpoint. Up to 16
  CIDs learned from backend SCIDs per session. Idle 120 s, cleanup scan 30 s.
  Stats: `total_conns`/`active_conns` per session, bytes counted per datagram.

---

## 6. Hot restart of user-space workers

### 6.1 Trigger

- Marker file path from env `VEER_HOT_RESTART_MARKER` (else
  `FORWARD_HOT_RESTART_MARKER`), trimmed; preserve iff the path is set and
  `stat` succeeds (`app/kernel_runtime_hotrestart_linux.go:24-27,387-389`,
  `hotrestart/preserve_linux.go:10-16`, `app/runtime_env.go:8-13`).
- The installer writes the unit with both env vars pointing at
  `${INSTALL_DIR}/.hot-restart-kernel`, `KillMode=process`, `Delegate=yes`
  (`deploy.sh:133,482-493`), creates the marker before `systemctl restart`
  and removes it after `/readyz` passes (`deploy.sh:1985,2016`).

### 6.2 Handoff file

`<socket dir>/userspace-workers.json`
(`app/userspace_hotrestart.go:13-14,39-44`), written on shutdown when
preserving (`app/userspace_hotrestart_linux.go:17-111`):

```json
{"format_version":1,"owner_pid":1234,"created_at":"2026-11-25T10:00:00.123456789Z",
 "workers":[{"kind":"range","index":0,"pid":2222,"start_ticks":123456,"binary_hash":"..."},
            {"kind":"rule","index":0,"pid":2221,"start_ticks":123450,"binary_hash":"..."},
            {"kind":"shared","index":0,"pid":2223,"start_ticks":123460,"binary_hash":"..."}]}
```

- `kind` in `rule|range|shared`; `shared` always index 0; sorted by kind then
  index; `binary_hash` omitempty; `created_at` Go RFC 3339 nano UTC.
- Only active slots with a process; `start_ticks` = field 22 of
  `/proc/<pid>/stat` (parsed after the last `)`, index 19 of the remainder)
  (`app/kernel_runtime_hotrestart_linux.go:666-688`). A reused pid (adopted
  ticks mismatch) aborts the handoff.
- Write: dir `0700`, temp `.userspace-workers-*` mode `0600`, write, fsync,
  rename. Failure -> remove file and stop all workers.
- Preserved workers are detached: the daemon closes their connection
  without sending `stop` (`app/procmgr.go:4930-4938`).
- Without the marker the file is removed at shutdown and at startup.

### 6.3 Adoption

`loadUserspaceWorkerHandoff` (`app/userspace_hotrestart_linux.go:113-183`) in
`newProcessManager` (`app/procmgr.go:662-668`):

- Rejected wholesale if: not a regular file (lstat), any group/other
  permission bit, owner uid != euid, size > 1 MiB, unparsable JSON,
  `format_version != 1`, > 4096 workers, duplicate slot, invalid kind or
  pid/ticks <= 0.
- Records whose pid's current start ticks differ are silently dropped.
- When a slot is (re)created for `(kind, index)` it claims the record:
  `process = pid`, `adopted = true`, ticks and hash recorded
  (`app/userspace_hotrestart.go:60-79`). Liveness of adopted processes is
  re-checked every monitor tick via start ticks
  (`app/userspace_hotrestart.go:107-118`).
- After the initial reconcile, unclaimed records are stopped (SIGTERM, 3 s,
  SIGKILL) and the accept loop starts (`app/procmgr.go:693-696`,
  `app/userspace_hotrestart.go:81-105`). The file itself is not removed at
  load time.
- The adopted worker reconnects (2 s loop) and registers; it receives
  `config` with the new daemon's `binary_hash`. Same hash: keeps running, no
  listener gap. Different hash (every Go<->Rust swap): it closes its
  listeners, reports `draining`, the daemon spawns a replacement in the same
  slot, the old process exits when its connections end (or after
  `drain_timeout_hours`). There is a short window where neither binds.
- `binary_hash` = lowercase hex SHA-256 of the executable file contents
  (`app/run.go:29-47`).

---

## 7. Managed networks

### 7.1 Inputs

- DB managed networks + reservations, plus plugin DHCPv4 plans compiled into
  synthetic managed networks (`bridge_mode=existing`,
  `skipIPv4AddressManagement=true`, no IPv6, no auto NAT)
  (`app/effective_network_plan.go:41-66`, `app/plugin_dhcpv4_plan.go:110-160`).
- `bridge_mode`: `""`/`create` -> `create`; `existing`; for `existing`
  `bridge_mtu`/`bridge_vlan_aware` are zeroed (`managednet/types.go:147-176`).

### 7.2 IPv4 reconcile

`IPv4Runtime.Reconcile` (`managednet/runtime.go:174-392`), networks sorted by ID:

1. Every enabled network with a bridge contributes an interface spec. For
   IPv4-enabled networks a plan is built (7.3); plan errors and bridge
   conflicts (two networks, one bridge) mark status `error`.
2. `EnsureManagedNetworkInterface` per bridge
   (`managednet/runtime_linux.go:56-112`):
   - missing + `existing` -> error `interface "x" does not exist`;
   - missing + `create` -> `RTM_NEWLINK` kind `bridge`, `IFLA_MTU` if
     `bridge_mtu > 0`, `IFLA_BR_VLAN_FILTERING = bridge_vlan_aware`
     (library always sends it, UNSURE); no STP/forward-delay settings, no MAC;
   - `create` on an existing non-bridge -> error;
   - `create`: fix MTU and VLAN filtering if they differ;
   - set link `UP` if not admin up.
   Bridges are **never deleted** (not on removal, not on shutdown).
3. If any network has an uplink: sysctls `net.ipv4.ip_forward=1`,
   `conf/all/forwarding=1`, `conf/default/forwarding=1`, and
   `conf/<bridge>/forwarding=1`, `conf/<uplink>/forwarding=1`, plus the
   `forwarding` of each one's master if enslaved
   (`managednet/runtime_linux.go:27-54`). Written only when the current value
   differs; never reverted.
4. Gateway address: `RTM_NEWADDR` with replace (`netlink.AddrReplace`) of
   `<server ip>/<prefix>` on the bridge unless already present (compared as
   `ip/prefix` over the link's IPv4 addresses). The netlink library adds an
   `IFA_BROADCAST` for prefixes < /31 (UNSURE, library v1.3.1). Skipped for
   plugin-provided networks.
5. DHCPv4 server ensured per bridge (7.4).
6. Removed DHCPv4 servers stopped; removed addresses deleted (`RTM_DELADDR`,
   absent = ESRCH/ENOENT/ENODEV/EADDRNOTAVAIL ignored), except on interfaces
   whose ensure failed this round.
7. Status per network: `error` (+detail) / DHCP state / `draining` with
   `waiting for dhcpv4 runtime apply` or `waiting for dhcpv4 listener`.

`Close` (`managednet/runtime.go:442-481`): stops all DHCPv4 servers (in
parallel) and deletes the gateway addresses unless the hot-restart marker is
present (`app/managed_network_runtime_linux.go:17-24`). Leases are lost either
way.

### 7.3 IPv4 plan validation

`managednet/reservation_ipv4.go:36-140`, `managednet/runtime.go:106-156,512-547`:
`ipv4_cidr` must be an IPv4 host address with prefix (not network/broadcast;
`ipv4_cidr must use a usable host address`); gateway must be empty or equal
to that address; pool defaults to the subnet's host range minus the server
address (largest side), must stay in the subnet, exclude the gateway, use
usable host addresses, start <= end, <= 65536 addresses
(`netservice/types.go:5`); DNS servers split on `, ; \n \r \t space`,
IPv4 only, deduped, max 8, **sorted**.

### 7.4 DHCPv4 server (wire contract)

`netservice/dhcpv4_linux.go`. One server per bridge (`DHCPv4Manager`,
`:99-176`); config changes are applied in place (leases kept).

Listening sockets (`:541-747`):

- Listen interfaces = bridge ports whose `Parent` is the bridge, excluding
  the uplink and excluding plain devices (`kind` `device`) and bridges
  (`managednet/helpers.go:103-155` logic, duplicated in
  `netservice/dhcpv4_helpers.go`), plus "sticky" dynamic guest links already
  open (names `tap<digits>i<digits>`, `veth<digits>i<digits>`,
  `fwpr<digits>p<digits>`, `fwln<digits>i<digits>`, or any `tap*`,
  `netservice/dhcpv4_helpers.go:54-89`) that still exist and are unparented or
  on this bridge. No ports -> listen on the bridge itself.
- The bridge must have a non-zero MAC, else error `bridge "x" has no usable
  ethernet address yet: ...` (retried every 2 s; Rust: while netlink link+addr
  monitoring is up, after 2 s doubling to 30 s, and at once on a link or
  address change).
- Socket per interface: `AF_PACKET, SOCK_RAW, ETH_P_ALL`, `SO_RCVTIMEO` 2 s,
  `PACKET_ADD_MEMBERSHIP` `PACKET_MR_ALLMULTI` **and** `PACKET_MR_PROMISC`
  (the port's promiscuity count rises while open, visible in `ip -d link`),
  bound to the ifindex, classic BPF filter accepting only
  ethertype `0x0800`, byte@23 = 17, half@34 = 68, half@36 = 67 (assumes
  IHL 5), snaplen `0xffff` (`netservice/packet_linux.go:77-188`,
  `netservice/dhcpv4_linux.go:623-630`).
- Poll loop with an eventfd waker, 2 s timeout; sockets reopened when the
  listen set, an ifindex, the bridge ifindex or the bridge MAC changes
  (checked after each timeout/read; skipped while netlink link+addr
  monitoring is up and nothing changed, at least every 60 s,
  `netservice/iface_events.go:8-53`). Rust, while that monitoring is up:
  no 2 s timeout; every link or address change wakes the DHCPv4, DHCPv6 and
  RS listeners through an eventfd each (`InterfaceWatch`), checks are at
  least 250 ms apart, and the wait ends at the next due check (60 s safety).

Request handling (`:752-862,902-973`):

- Frame: IPv4, UDP 68->67, total/UDP lengths consistent, payload >= 240,
  <= 2048 bytes, magic cookie `63 82 53 63`.
- Ignored: `op != 1`, `htype != 1`, `hlen != 6`, `giaddr != 0` (no relay
  support), INFORM and every other type except below.
- Client key: `id:` + raw option 61 bytes, else `mac:` + lowercase chaddr.
- DISCOVER -> OFFER (lease held 60 s). REQUEST -> ACK (24 h) or NAK; a
  REQUEST whose option 54 names another server is ignored. RELEASE and
  DECLINE delete the client's lease (no quarantine). No reply counted for
  those.
- Allocation (`:1191-1298`): reservation by chaddr (case-insensitive) wins
  (NAK if a REQUEST asks for another IP); existing lease reused if still in
  pool and not reserved (REQUEST may move to the requested IP if free, in
  pool, unreserved, else NAK); requested IP (option 50, else ciaddr) honoured
  if valid; else linear probe from `FNV-1a-32(clientKey) % poolSize`,
  skipping reserved and owned addresses. Pool exhausted: DISCOVER error
  (no reply), REQUEST NAK. Max 65536 active leases. Leases live only in
  memory; expiry scan at most once per second.
- Because the probe start is a hash of the client key, the same client gets
  the same address after a restart if the pool is unchanged. **Contract**
  (guests keep their address across a Go->Rust upgrade).

Reply (`:975-1146`):

- BOOTP: op 2, htype 1, hlen 6, hops 0, xid echoed, secs 0, flags echoed,
  ciaddr 0, yiaddr = lease (OFFER/ACK), siaddr = server IP, giaddr 0,
  chaddr echoed, sname/file zero, magic cookie.
- Options in order: 53 (type), 54 (server id); unless NAK: 1 (mask from the
  server CIDR), 3 (gateway), 6 (DNS, only if configured), 51 = 86400,
  58 = 43200, 59 = 75600; then 255; zero-padded to 300 bytes.
- Destination: NAK and OFFER always broadcast; ACK with broadcast flag
  (0x8000) broadcast; ACK with non-zero ciaddr unicast to
  `ciaddr`/chaddr; every other ACK broadcast.
  Broadcast = `255.255.255.255` / `ff:ff:ff:ff:ff:ff`.
- Frame: Ethernet src = **bridge MAC**, IPv4 header `0x45`, TOS 0, ID 0,
  flags/frag 0, TTL 64, proto 17, src = server IP; UDP 67->68 with checksum
  (0 mapped to 0xffff). Sent on a fresh `AF_PACKET, SOCK_RAW, ETH_P_IP`
  socket to the ifindex the request came in on (the bridge port).
- Status: `error` (last issue newer than last listen/receive/reply),
  `running` with `listening for dhcpv4 (replies=N)`, else `draining`
  `waiting for dhcpv4 listener` (`:864-900`). Trouble logs at most every
  5 min; "recv on" lines at most every second.

### 7.5 Reservation candidates (read-only discovery)

`managednet/reservation_candidates_linux.go`: FDB dump
`RTM_GETNEIGH` family `AF_BRIDGE` (not retried), skipping `NTF_SELF`
entries and host MACs; IPv4 neighbours of the bridge
(`NeighList(bridge, AF_INET)` plus all-links dump) ranked by state
(PERMANENT 60 > REACHABLE 50 > PROBE 40 > DELAY 30 > STALE 20 > NOARP 10);
Proxmox guest configs from `/etc/pve/qemu-server/*.conf` and
`/etc/pve/lxc/*.conf` (`managednet/repair_linux.go:19-21`): every
`net<slot>: ...` line (comments after `#` stripped; snapshot sections are not
distinguished) gives `bridge=` and the MAC (`managednet/pve.go:8-60`).

### 7.6 Repair

`RepairHostState` (`managednet/repair_linux.go:53-108,226-318`): for each
enabled network (unique bridge), if the bridge is missing, not a bridge in
create mode, or admin down, run the same ensure as 7.2. Then for every PVE
NIC bound to a managed bridge, the first existing of `fwpr<vmid>p<slot>`,
`tap<vmid>i<slot>`, `veth<vmid>i<slot>` is re-enslaved
(`LinkSetNoMaster` then `LinkSetMaster`) if on another master, and set up.
Logs `managed network repair: reattached guest link X to B`. Runs on
`POST /api/managed-networks/repair` and automatically before a reload
triggered by a link change when `managed_network_auto_repair` is not false
(`app/procmgr_managed_network_reload.go:760-771,1697-1708`, `app/config.go:293-298`).

### 7.7 Persisting a bridge into ifupdown

`POST /api/managed-networks/persist-bridge?id=N`
(`app/api_managed_networks.go:595-655`), `managednet/persist_bridge*.go`:

- Only `create` mode, bridge must exist and be kind `bridge`.
- If the bridge has no MAC, a random locally administered unicast MAC is
  generated and set (`RTM_SETLINK`) first (`managednet/persist_bridge_linux.go:100-136`).
- `/etc/network/interfaces` (`managednet/types.go:14`): if it already has a
  non-comment line `iface <bridge> ...` -> `already_present`. Every file
  reached by `source <glob>` (relative to the file's dir, sorted) and
  `source-directory <dir>` (non-hidden regular files, sorted) is read; a
  definition there -> 400 issue.
- Appended block (after trimming trailing newlines and adding one blank line):

```
# BEGIN forward managed bridge <name>
auto <name>
iface <name> inet manual
	bridge-ports none
	bridge-stp off
	bridge-fd 0
	hwaddress ether <lowercase mac>
	mtu <mtu>                 (only if bridge_mtu > 0)
	bridge-vlan-aware yes     (only if vlan aware)
# END forward managed bridge <name>
```

  (tab-indented, `managednet/persist_bridge.go:12-38`).
- Backup of the old file to `<path>.forward.bak.<unix nanos>` with the old
  mode; new content written to a temp file `<base>.forward-*` in the same
  directory (mode preserved, default 0644), fsync, rename
  (`managednet/persist_bridge_linux.go:153-212`).
- On success the network's `bridge_mode` is changed to `existing` in the DB.
- Response JSON: `{"status":"persisted|already_present","bridge":...,
  "interfaces_path":...,"backup_path":...,"message":...}`
  (`managednet/types.go:105-111`).

### 7.8 IPv6 for managed networks

`app/managed_network_runtime.go:170-315,670-894`:

- Targets: children of the bridge (inventory, excluding the uplink); a
  Proxmox firewall port `fwpr<vmid>p<slot>`/`fwln<vmid>i<slot>` resolves to
  `tap<vmid>i<slot>` or `veth<vmid>i<slot>` if that exists and is not a
  bridge/device (`:508-596`).
- Explicitly assigned targets and targets claimed by an earlier network are
  skipped with warnings.
- Allocation seed = `FNV-1a-64(decimal(networkID) + "\x00" + childName)`
  (`:888-894`); probe `seed+0..4095` until no overlap with used prefixes
  (`managednet/ipv6_allocator.go:159-189`):
  - `single_128`: low `128-parentLen` bits of the value (if <= 64 bits; value
    0 becomes 1 when host bits > 1) OR-ed into the parent prefix
    (`managednet/ipv6_allocator.go:191-210,273-316`);
  - `prefix_64`: low `64-parentLen` bits written into bits
    `parentLen..63`, bit i of the value at bit position `63-i`
    (`managednet/ipv6_allocator.go:212-227,318-329`); parent must be shorter
    than /64.
  Synthetic assignment ID = `-(FNV-1a-64(id, "ipv6:"+child) & 0x3fff...ff)`
  (`:879-886`). **Contract**: guests' IPv6 addresses must not change across
  the rewrite.
- Generated assignment: parent interface/prefix from the network, remark
  `<network name> / <child>`, then handled as in section 8.
- Auto egress NAT: synthetic egress NAT `{parent: bridge, out: uplink,
  protocol: tcp+udp+icmp, type: symmetric}` with ID
  `managedNetworkSyntheticID("egress_nat", id, bridge)`, skipped when it
  overlaps an enabled one (`:847-877`). Applied by the eBPF dataplane only.

### 7.9 Reload loop, timers and grace periods

| Constant | Value | Where |
|---|---|---|
| reload debounce for link/addr events | 1 s | `app/procmgr.go:95` |
| drift check (no netlink, or after a change) | 10 s | `app/procmgr.go:96` |
| drift safety net while netlink watched | 5 min | `app/procmgr.go:101` |
| self-event suppression per touched interface | 2 s | `app/procmgr.go:102` |
| post-apply suppression after a link-change reload | 10 s | `app/procmgr.go:103` |
| retry after a reload with issues | 5 s doubling to 60 s | `app/procmgr.go:104-105`, `app/procmgr_managed_network_reload.go:385-410` |
| interface missing grace | 10 s and >= 2 confirmations | `app/network_inventory_stability.go:10,114-124` |
| inventory retry after dump error | 1 s | `app/network_inventory_stability.go:11` |

- Sources: `link_change`, `addr_change`, `drift_check`, `retry`,
  `netlink_resubscribe`, `manual` (`app/procmgr_managed_network_reload.go:1658-1695`).
  Suppression applies to link/addr sources only; auto repair to link only.
- Relevance: an event triggers a reload only for interfaces that are managed
  bridges/uplinks/IPv6 parents, IPv6 targets, any dynamic guest link name, or
  when the name is unknown (`:1630-1656,1853-1873`).
- Address-triggered reloads are skipped when every IPv4 gateway address is
  present and the effective-state fingerprint is unchanged (`:864-884`,
  `managednet/addr_reload_linux.go:15-41`).
- A failed targeted reload falls back to a full reconcile.
- Inventory stability: an interface that disappears or loses its parent stays
  in the effective inventory until missing for 10 s and seen missing in two
  dumps (`app/network_inventory_stability.go:51-161`); this is why a restarted
  guest's tap does not churn IPv6/NAT state.
- `GET /api/managed-networks/runtime-status` exposes the reload bookkeeping
  (`app/procmgr_managed_network_reload.go:1710-1730`).

---

## 8. IPv6 assignments runtime

### 8.1 Plans

`app/ipv6_assignment_runtime.go:163-279`, `netservice/ipv6_runtime.go:156-451`:

- Enabled assignments are resolved against the current host prefix of the
  parent interface (prefix rebasing after a delegation change), then planned:
  - `/128` -> single address: proxy NDP of the address on the parent, DHCPv6
    on the target, RA with `M` flag and a Route Information option for the
    parent prefix;
  - `/64` -> RA with a PIO (SLAAC);
  - other lengths -> route only (manual delegation).
  - Always: route `assigned_prefix dev <target or its bridge>`, IPv6
    forwarding.
  - Plugin plans may add a gateway address (`first address of assigned
    prefix`/parent length, `IFA_F_NOPREFIXROUTE`), a reject route for the
    parent prefix, DNS servers, and delegation lifetimes
    (`app/plugin_ipv6_assignment_plan.go:166-200,278-298`).
- A target that no longer exists (definite `LinkNotFound`) makes the
  assignment *dormant* instead of failing (route/proxy/services removed);
  the drift check re-queues a reload when it returns
  (`netservice/ipv6_runtime.go:179-220`, `app/procmgr_managed_network_reload.go:505-514`).

### 8.2 Host changes (netlink)

`app/ipv6_assignment_runtime_linux.go`:

| Item | Netlink message | Details |
|---|---|---|
| route | `RTM_NEWROUTE` replace | dst = assigned prefix, oif = target or **its master bridge** if enslaved, proto `static` (4), main table, no gateway, default metric (`:140-166,351-377,417-436`) |
| route removal | `RTM_DELROUTE` | on the remembered link; ESRCH ok; orphan cleanup scans main-table static unicast gatewayless routes of exactly that prefix (`:168-242`) |
| stale route sweep | dump + `RTM_DELROUTE` | on each enabled IPv6 managed bridge: routes inside the parent prefix with the mode's length not used by any enabled assignment are deleted (`:247-281`, `app/ipv6_assignment_runtime.go:93-148`) |
| gateway address | `RTM_NEWADDR` replace | `IFA_F_NOPREFIXROUTE` (`:283-304,379-394`) |
| reject route | `RTM_NEWROUTE` replace | type `unreachable`, dev `lo`, main, proto static, metric 2147483647 (`:306-323,396-415`) |
| proxy NDP | `RTM_NEWNEIGH` (NeighSet) | parent ifindex, `NTF_PROXY`, `NUD_PERMANENT` (`:325-349,438-461`) |
| sysctls | file writes | see section 10 (`:95-138,463-469`) |

- Order within a reconcile: addresses, routes, reject routes, proxy NDP
  (+`proxy_ndp` sysctls) per plan; then global forwarding; per-interface
  forwarding; `accept_ra=2` on parents; RA and DHCPv6 ensure; then removals
  of routes, reject routes, addresses, proxies, RA, DHCPv6 no longer desired
  (`netservice/ipv6_runtime.go:210-437`).
- `Close`: with the hot-restart marker, everything is left in place (logged
  `preserving applied state for hot restart (...)`); otherwise proxies,
  routes, reject routes, addresses removed and RA/DHCPv6 stopped
  (`netservice/ipv6_runtime.go:572-619`). No "goodbye" RA is sent.

### 8.3 Router advertisements (wire contract)

`netservice/router_advertisement_linux.go`, one advertiser per target
interface (`netservice/ipv6_manager_linux.go:30-79`):

- Identity: if the target is enslaved, the **master's** MAC and first
  link-local address, else the target's own; error if no link-local yet
  (`netservice/packet_linux.go:32-75`).
- Unsolicited RA immediately on start and every 30 s; on a Router
  Solicitation (packet socket on the target, filter ethertype `0x86dd`,
  next header 58 at byte 20, hop limit 255 at byte 21, ICMPv6 type 133 at
  byte 54; i.e. no extension headers) an RA is sent, but at most one per 3 s
  after the previous attempt (`:23-52,300-470,663-717`). Config changes also
  trigger an immediate RA.
- Frame: dst MAC `33:33:00:00:00:01`, src MAC = identity MAC, IPv6 src =
  identity link-local, dst `ff02::1`, hop limit 255, sent with
  `AF_PACKET, SOCK_RAW, ETH_P_IPV6` on the **target** ifindex (`:802-842`).
- ICMPv6 RA body (`:736-800`): cur hop limit 64, flags `M` (0x80) iff the
  interface serves DHCPv6, `O` never; router lifetime 1800; reachable 0;
  retrans 0. Options in order:
  1. PIO (type 3, len 4, prefix len 64, flags L|A `0xc0`) per advertised /64
     (sorted, deduped), valid 5400 s, preferred 2700 s, both capped by the
     remaining delegation lifetime (truncated to seconds, floor 0) and
     preferred <= valid;
  2. PIO with 0/0 lifetimes for each *stale* prefix (removed from this
     interface < 4 h ago; max 16 kept, oldest dropped; carried across a
     delete/re-create of the advertiser within the process, lost on daemon
     restart);
  3. RIO (type 24) per route (the parent prefix for /128 assignments),
     preference medium, lifetime 1800, prefix bytes 0/8/16 by length;
  4. RDNSS (type 25) with the first 8 DNS servers, lifetime 1800;
  5. Source link-layer address (type 1);
  6. MTU (type 5) = target interface MTU.
- Non-/64 prefix in the PIO list -> error
  `router advertisements require /64 prefixes`.
- Status strings: `error`, `draining` (RS listener issue or not started),
  `running` `router advertisements active (sent=N)` (`:552-591`).

### 8.4 DHCPv6 (wire contract)

`netservice/dhcpv6_linux.go`, one server per target interface:

- Socket: packet socket on the target with filter ethertype `0x86dd`, next
  header 17 at byte 20, UDP sport 546 / dport 547 at bytes 54/56; frames
  accepted only with dst `ff02::1:2`, consistent lengths (`:342-373,454-507`).
- Server DUID = DUID-LL: `00 03 00 01` + identity MAC (master's MAC if the
  target is a bridge port) (`:625-631`).
- Ignored: no client ID; server ID present and not ours; message types other
  than SOLICIT(1) -> ADVERTISE(2) and REQUEST(3)/CONFIRM(4)/RENEW(5)/REBIND(6)
  -> REPLY(7). RELEASE, DECLINE and INFORMATION-REQUEST get no answer.
  Parse errors (duplicate client/server ID, DUID > 128 bytes, IA_NA < 12,
  duplicate IAID, > 16 IA_NA, message > 2048) drop the message.
- Response (`:539-607`): type, xid; options in order SERVERID, CLIENTID,
  DNS_SERVERS (23) if any, then one IA_NA per requested IAID (or IAID 0 if
  none) with T1 3600, T2 7200 and one IAADDR (preferred 14400, valid 86400)
  for **every** configured /128 on that interface (sorted). No status code,
  preference, rapid commit or reconfigure options. Max 1232 bytes.
- Frame: unicast to the request's source IP and source MAC (fallback:
  neighbour table, then MAC inside a DUID-LLT/LL client ID), IPv6 hop limit
  64, UDP 547 -> 546 with checksum, sent on the target ifindex
  (`:633-774`).

---

## 9. FDB / neighbour keepalive

`app/kernel_bridge_neighbor_keepalive_linux.go` (driven by the kernel
dataplane maintenance pass, `app/kernel_runtime_linux.go:1814`,
`app/kernel_runtime_xdp_linux.go:1070`):

- For every bridge among the dataplane's attached links or their masters
  (kind `bridge`), read `/sys/class/net/<br>/bridge/ageing_time`
  (centiseconds; default 300 s if unreadable; 0 = never ages -> skipped).
- Period = ageing/4 clamped to [1 s, 60 s]; the next run uses the smallest
  period of all bridges.
- For IPv4 and IPv6 neighbours **of the bridge device** in state `STALE`
  with an IP and lladdr (max 4096 per bridge and pass): `RTM_NEWNEIGH`
  (NeighSet) with the same state, lladdr and `NTF_USE` (plus the entry's
  `NTF_ROUTER`), i.e. `ip neigh change ... use`; the kernel then probes and the
  answer re-teaches the bridge FDB (`:146-170`).

---

## 10. Host networking outside the eBPF maps

### 10.1 Sysctls (all writes are "write `<v>\n` if trimmed current value differs", never reverted)

| Path | Value | When | Where |
|---|---|---|---|
| `/proc/sys/net/ipv4/ip_forward` | 1 | managed network with uplink | `managednet/runtime_linux.go:27-35` |
| `/proc/sys/net/ipv4/conf/{all,default}/forwarding` | 1 | same | same |
| `/proc/sys/net/ipv4/conf/<bridge|uplink|their master>/forwarding` | 1 | same | `managednet/runtime_linux.go:37-54` |
| `/proc/sys/net/ipv6/conf/{all,default}/forwarding` | 1 | any IPv6 assignment | `app/ipv6_assignment_runtime_linux.go:95-100` |
| `/proc/sys/net/ipv6/conf/<parent|target|master>/forwarding` | 1 | same | `app/ipv6_assignment_runtime_linux.go:102-119` |
| `/proc/sys/net/ipv6/conf/<parent>/accept_ra` | 2 | same | `app/ipv6_assignment_runtime_linux.go:121-127` |
| `/proc/sys/net/ipv6/conf/all/proxy_ndp`, `conf/<parent>/proxy_ndp` | 1 | /128 assignments | `app/ipv6_assignment_runtime_linux.go:129-138` |

No other sysctl is touched by this part of the daemon (no rp_filter,
route_localnet, conntrack or bridge-nf settings). Interface names are used
verbatim in the path.

### 10.2 Read-only host values

| Source | Use | Where |
|---|---|---|
| `/proc/sys/net/ipv4/ip_local_port_range` | kernel NAT port window = pool minus host ephemeral range (larger remaining side, lower on tie; pool fully inside -> kept + warning); default pool 20000-65535 | `app/kernel_nat_port_window_linux.go:14-49`, `netutil/nat.go:5-62` |
| `/proc/sys/kernel/osrelease`, `/proc/uptime`, hostname | `/api/host-network` `host` | `app/host_summary.go:11-28` |
| `/proc/<pid>/stat` field 22 | worker identity | `app/kernel_runtime_hotrestart_linux.go:666-688` |
| `/sys/class/net/<br>/bridge/ageing_time` | FDB keepalive | `app/kernel_bridge_neighbor_keepalive_linux.go:132-142` |
| `/sys/class/net/<if>/iflink` | egress NAT redirect (dataplane inventory) | `app/kernel_egress_nat_redirect_linux.go:78` |
| `/etc/pve/qemu-server/*.conf`, `/etc/pve/lxc/*.conf` | repair / candidates | `managednet/repair_linux.go:19-21` |
| `/etc/network/interfaces` + sourced files | persist bridge | 7.7 |
| ioctl `SIOCGIFINDEX`/`SIOCGIFHWADDR` | DHCP/RA/DHCPv6 interface lookups (MAC reported only for ARPHRD_ETHER, zero MAC = none) | `netservice/iface_lookup_linux.go:38-70` |

### 10.3 What is NOT done (explicit non-contracts)

- Egress NAT (explicit, plugin and managed-network auto NAT) is implemented
  entirely in eBPF: no iptables/nftables MASQUERADE/SNAT, no netfilter
  conntrack access (no `NETLINK_NETFILTER`, no `/proc/net/nf_conntrack`)
  (`app/egress_nat.go` builds kernel candidates only).
- No MPTCP sockets, no PROXY protocol, no `SO_REUSEPORT`, no `SO_MARK`, no
  `SO_ORIGINAL_DST`/TPROXY listeners (transparent mode is outbound
  `IP_TRANSPARENT` only).
- `ip rule`/`ip route` are touched by this part only for transparent mode
  (4.3) and IPv6 assignment routes (8.2); plugins can add rules/routes through
  their own APIs (plugin inventory).

### 10.4 Shell-outs (complete list outside plugins/kernel module build)

| Command | Purpose | Where |
|---|---|---|
| `ip rule show`, `ip rule add/del fwmark 0x1/0x1 lookup 198` | tproxy | `tproxysetup/setup_linux.go:49,116-127,180` |
| `ip route show table 198`, `ip route replace/del local 0.0.0.0/0 dev lo table 198` | tproxy | `tproxysetup/setup_linux.go:60,129-144,177` |
| `iptables -t mangle -C/-A/-D PREROUTING -p tcp|udp -m socket --transparent -j MARK --set-mark 0x1/0x1` | tproxy | `tproxysetup/setup_linux.go:146-167` |
| `ip rule show`, `ip route show` | capability probe (`/api/...` kernel capabilities) | `ipcmd/ipcmd.go:40-63`, `kernelcap/detect_linux.go:396-404` |
| `ethtool -K <if> <feat> off` / `ip netns exec <ns> ethtool -K ...` for `rx tx sg tso gso gro lro ufo` | generic-XDP offload guard (dataplane) | `app/kernel_runtime_xdp_linux.go:2401-2452` |
| `sh build.sh` | kernel helper module build | `app/kernel_module_install.go:385` |

---

## 11. Netlink

### 11.1 Subscriptions (daemon)

`app/procmgr_kernel_netlink_linux.go:77-327`, started in
`newProcessManager` (`app/procmgr.go:688`):

| Subscription | Groups (library, UNSURE) | Channel | Use |
|---|---|---|---|
| link | `RTNLGRP_LINK` | 16 | managed-network/IPv6 reload triggers, dataplane recovery, plugin `net.link` events, DHCP/RA socket checks |
| address | `RTNLGRP_IPV4_IFADDR`, `RTNLGRP_IPV6_IFADDR` | 16 | reload triggers (visible addresses only), plugin `net.addr`, DHCP/RA checks |
| neighbour | `RTNLGRP_NEIGH` (incl. `AF_BRIDGE` FDB) | 32 | dataplane recovery (`neighbor`/`fdb`), plugin `net.neigh` |
| route | `RTNLGRP_IPV4_ROUTE`, `RTNLGRP_IPV6_ROUTE` | 32 | plugin `net.route` events only |

- Each with `SO_RCVBUFFORCE` 4 MiB (`ReceiveBufferForceSize`) and an error
  callback that logs `kernel dataplane netlink: <kind> monitor error: ...`.
- A subscription whose channel closes (e.g. ENOBUFS ends it inside the
  library) is re-opened with backoff 1 s doubling to 30 s; one unavailable
  from the start is never retried. When any is restored: full reconcile,
  managed-network reload (`netlink_resubscribe`), interface generation bump,
  plugin `net.resync` (`:188-249`).
- "Inventory watched" (link and address both open) disables periodic
  interface polling in DHCP/RA servers and in the drift check (section 7.9,
  `netservice/iface_events.go`).
- Additional raw sockets for plugins (`app/procmgr_plugin_netevents_linux.go`):
  `NETLINK_ROUTE` groups `RTNLGRP_IPV4_RULE`+`RTNLGRP_IPV6_RULE`, and generic
  netlink `ethtool` family group `monitor` (looked up by name), `SO_RCVBUF`
  1 MiB, non-blocking; ENOBUFS on read -> plugin `net.resync`
  (`<kind>_events_lost`), other errors reopen with 1-30 s backoff; a family
  that cannot be opened ends that monitor.
- Dataplane recovery debounce: a netlink-triggered incremental retry runs at
  most every 3 s unless forced by an address or dynamic egress-NAT parent
  change (`app/procmgr.go:90`, `app/procmgr_kernel_netlink.go:511-522,825-894`).

### 11.2 Dumps and the retry wrapper (`nlretry`)

- Every link/route/neigh/rule/addr dump goes through `nlretry.Do`: on
  `NLM_F_DUMP_INTR` (library `ErrDumpInterrupted`) retry up to 8 attempts with
  sleeps 1,2,4,...,64 ms; other errors return at once
  (`nlretry/nlretry_linux.go:22-82`). The last interrupted result is not used.
  **Contract-ish**: without it the API returned 500 under guest churn.
- Per-link address dump: own `NETLINK_ROUTE` socket with
  `NETLINK_GET_STRICT_CHK=1`, `RTM_GETADDR` dump with `ifa_index` set;
  ENODEV -> empty; EINVAL/EOPNOTSUPP or failure to set the option ->
  remember "refused" process-wide and use the library's full dump filtered in
  user space (`nlretry/addr_linux.go:16-117`). Address parsing mirrors the
  library: IPv4 with `IFA_LOCAL != IFA_ADDRESS` -> address = local /32,
  peer = address; IPv6 uses `IFA_ADDRESS` unless a local exists
  (`nlretry/addr_linux.go:121-172`).
- Full address map: one `RTM_GETADDR` dump of all links grouped by index
  (`nlretry/addr_linux.go:52-62`).
- Route dumps with filter mask 0 return main-table routes only, cloned routes
  skipped (library behaviour, UNSURE) (`netinfo/host_network_linux.go:80-86`).

### 11.3 Generic netlink quirks

`kernelcap/xdp_native_linux.go:19-163` (feeds XDP capability reporting):

- `netdev` family resolved by name via `CTRL_CMD_GETFAMILY`; ENOENT ->
  "needs Linux 6.3 or later".
- `NETDEV_CMD_DEV_GET` dump: the genl header is written by hand as
  `[cmd=1, version=1, 0, 0]` because the library's `Genlmsg` serializes a
  garbage reserved field that the netdev family rejects with EINVAL.
- The reply is read until `NLMSG_DONE`/`NLMSG_ERROR` matching seq and pid,
  because 6.12 sends dump parts without `NLM_F_MULTI` (the library stops
  after the first, loopback). `NLM_F_DUMP_INTR` -> retry via `nlretry.Do`.
  2 s receive timeout. Attributes: `NETDEV_A_DEV_IFINDEX` (1, u32),
  `NETDEV_A_DEV_XDP_FEATURES` (3, u64).

### 11.4 Kind strings (`link.Type()`)

The APIs expose the library's `Type()`: `IFLA_INFO_KIND` passed through for
most kinds (`bridge`, `veth`, `vlan`, `bond`, `dummy`, `macvlan`, `vxlan`,
`wireguard`, ...), `tun` reported as `tuntap`, no link info reported as
`device`; GRE/VTI-style kinds depend on the address family (`gre`/`ip6gre`,
`gretap`/`ip6gretap`, `vti`/`vti6`); unknown kinds pass through (UNSURE:
list from library v1.3.1, verify per kind). Code relies on `bridge`,
`device`, `veth` and on `tap*`/`veth*` names.

---

## 12. `/api/interfaces` and `/api/host-network` data sources

Both `GET` only (else `405 method not allowed`); JSON errors
`{"error":"..."}` with 500 when the link dump fails
(`app/api.go:240-245,863-878`, `app/api_ipv6.go:11-29`).

### 12.1 `/api/interfaces` -> `[]InterfaceInfo`

`netinfo/interface_inventory_linux.go:13-81`, `netinfo/types.go:3-11`:

- One `RTM_GETLINK` dump + one `RTM_GETADDR` dump (all families).
- Item: `{"name","addrs","parent"?,"kind"?}`; `addrs` has **no omitempty**:
  `null` when the interface has none. `parent` = master's name if enslaved,
  else the `IFLA_LINK` (parent index) name (a veth's peer, a VLAN's lower
  device); omitted when empty.
- Addresses: IPv4 and IPv6 except unspecified, multicast and IPv6
  link-local (IPv4 link-local, loopback, ULA kept); canonical text
  (IPv4-mapped shown as IPv4), deduped, sorted as strings. An address dump
  failure yields items without addresses, not an error.
- Sorted by name.
- Hidden unless `?include_internal=true`: links a plugin claimed as
  `internal` in the plugin-owned-resources table, with matching boot ID,
  namespace `host`, ifindex, kind and MAC (veth pairs must match both ends
  and peer indexes) (`app/interface_visibility.go:14-77`).

### 12.2 `/api/host-network` -> `{"interfaces":[...],"host":{...}}`

`netinfo/host_network_linux.go:15-143`, `app/host_summary.go:11-28`:

- Interface item: `{"name","kind"?,"parent"?,"default_ipv4_route"?,
  "default_ipv6_route"?,"addresses"?}` (all but name omitempty).
- `default_ipv4_route`/`default_ipv6_route`: the link (or a multipath next
  hop) carries a main-table route with no destination or a /0 destination.
- `addresses[]`: `{"family":"ipv4|ipv6","ip","cidr","prefix_len"}`; same
  visibility filter; `cidr` is the **network** (`192.168.1.0/24`); deduped on
  `cidr|ip`; sorted by family, ip, cidr, prefix_len (string order).
- `host`: `{"name"?,"os":"linux","arch":<GOARCH>,"kernel_release"?,
  "uptime_seconds"?}`; `arch` is Go's spelling (`amd64`, `arm64`, ...), not
  `uname -m` (**contract**).
- Same internal-link hiding as 12.1.

---

## 13. Go runtime and library behaviours the port must replicate

| Behaviour | Go source of truth | Rust risk |
|---|---|---|
| RLIMIT_NOFILE soft raised to hard at start; listener/TCP budgets derive from it | Go runtime (1.19+) | budgets 8x smaller without `setrlimit` |
| `NumCPU` = affinity mask | `runtime.NumCPU` | slot count differs under cgroup quotas |
| `tcp6`/`udp6` wildcard => `IPV6_V6ONLY=1`; empty host => dual stack | Go `net` | different bind conflicts |
| `SO_REUSEADDR` on listeners, backlog = somaxconn, `TCP_NODELAY`, keepalive 15 s | Go `net` | latency/keepalive differences visible to peers |
| `io.Copy` half-close via `CloseWrite` | `app/worker.go:171-203` | must use `shutdown(SHUT_WR)` per direction |
| JSON: `omitempty`, `map[int64]string` keys as strings, `null` for nil slices without omitempty | `encoding/json` | API/IPC shape diffs (`addrs: null`) |
| `net/http` server + `ReverseProxy` header handling, 400/421/502 bodies | stdlib | header-level diffs at backends |
| Error strings in `rule_errors`/`runtime_error` (`listen tcp4 ...: bind: address already in use`) | `net.OpError` | text visible in API |
| `log` format `YYYY/MM/DD HH:MM:SS msg` on stderr from workers | `log` | journal parsing |

---

## 14. Riskiest contracts (ranked)

1. **Mixed-implementation hot restart of workers** (sections 2, 6): IPC JSON
   framing (1 MiB lines), message types, generation/ACK semantics,
   `binary_hash` drain handshake, handoff file schema and validation, SO_PEERCRED
   + `/proc` start-tick identity, `KillMode=process`/`setpgid`. Any mismatch
   drops live user-space connections or leaves orphan listeners on an upgrade
   or rollback.
2. **Deterministic address assignment**: DHCPv4 FNV-1a-32 probe start and
   lease rules (7.4), IPv6 FNV-1a-64 seeds and bit placement (7.8),
   synthetic negative IDs, worker slot fmix64 (1.3). A difference renumbers
   guests or reshuffles workers.
3. **Raw-frame network services**: DHCPv4/RA/DHCPv6 frames built by hand on
   `AF_PACKET` with exact option order, lifetimes, MAC/identity selection
   (bridge MAC on ports), PROMISC/ALLMULTI membership and BPF filters
   (7.4, 8.3, 8.4).
4. **Shared proxy HTTP semantics**: reproducing Go `net/http` +
   `ReverseProxy` behaviour (timeouts, header stripping/adding, error
   statuses, upgrades, per-connection transports) and SNI/QUIC-Initial
   parsing limits (section 5).
5. **Implicit Go runtime defaults** (section 13), especially the
   RLIMIT_NOFILE raise, `IPV6_V6ONLY` choice, UDP session expiry tied to
   backend silence (3.5), and non-normalized `speed_*` values (3.6).

### Open questions (UNSURE)

- Exact vishvananda v1.3.1 behaviours relied on implicitly: automatic IPv4
  `IFA_BROADCAST`, `IFLA_BR_VLAN_FILTERING` always sent on bridge create,
  main-table-only route dumps with mask 0, link kind strings, subscription
  groups, closing a subscription on ENOBUFS.
- Go defaults: keepalive count, `MaxHeaderBytes` slack, ReverseProxy header
  details, 502 body.
- Whether orphaned workers after a daemon crash are meant to be reaped.
- IPv6 transparent forwarding (dial is `tcp4`/`udp4`; appears unsupported).
- PVE config parsing reads snapshot sections too (may be intended).
