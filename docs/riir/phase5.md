# Phase 5 — A/B against the Go baseline

Exit condition (docs/RIIR.md §4): under the same configuration and the
same traffic, the Rust release has no functional regression against the
Go baseline, and none of the measures in RIIR.md §5 is worse than Go's.
It starts once phase 4 has exited (4h: every CI check green on the Rust
build). Any step that fails and cannot be fixed within the phase blocks:
the problem, the evidence and the options go to the user.

## 1. What is compared

- **Go**: the baseline d136a63 (tag `riir-go-baseline`), its release build
  (release.sh at the tag: static Go binary, kfuncs support, embedded glibc
  and musl workers), as PVE runs it today.
- **Rust**: release.sh at the `riir` tip, the shipped profile (LTO, one
  codegen unit, opt-level "s"), kfuncs support.
- **Plugins**: one bundle for both. `plugins/` and `sdk/` are identical
  between the tag and `riir`, so the plugin libraries and the worker
  sources are the same; only the daemon differs.
- **Excluded**: the intended deviations of RIIR.md §5.1 (pprof 501, static
  file methods, the `rust:` version line, the contract usage text).

Already known from earlier phases (to confirm, not to rediscover):
- 4a (box, kfuncs release builds): size 42.6 -> 30.2 MB (amd64);
  `veer version` 12.6 -> 1.3 ms; readyz on an existing install 8.4 ->
  8.2 s; PSS daemon 50-68 -> 21.5-23.4 MB, children 35-44 -> 6.9-7.0 MB;
  **idle CPU daemon 0.09-0.10 % -> 0.19-0.20 %** (children 0.03-0.05 ->
  0.01-0.02 %). The idle gap is a regression against the exit condition:
  4a traced it to the native plugin VM thread and runtime wakeups, not
  codegen. It is the first item of 5c.
- 4b: every Go black-box gate test passes against both daemons; the
  firewall throughput ratio tcp_native_protected_vs_noop straddles its
  gate (0.88) for both on a 4-core VM.

## 2. Hosts

| Host | Used for | Notes |
|---|---|---|
| test box (4 vCPU, 967 MB, Debian 12, 6.12.117 cloud) | functional checks, upgrade and rollback, idle CPU, memory, start-up, control-plane latency, churn soak | earlier A/Bs ran here (.tmp/native/ab_plugins.py); one daemon at a time under flock; stage in /dev/shm or /var/tmp |
| PVE test VM (asked for each time, deleted after) | forwarding throughput and per-packet BPF time, the perf matrix, and any measure the box is too noisy or too small for | 4 cores like the GitHub runners; same kernel for both daemons |

## 3. Method

- Same host, same kernel, same configuration and database, same plugin
  bundle. Each version starts from the same snapshot of the install
  (config.json, forward.db, plugin dirs), so neither sees the other's
  state, except in 5b where the hand-over is the test.
- Rounds alternate Go, Rust, Go, Rust... (at least 3 rounds per version, 5
  for noisy measures), and the result is the median per version.
- **Judgement** per measure: Rust passes when its median is no worse than
  Go's by more than the larger of 5 % and Go's own round-to-round spread
  (max - min). A failing measure is rerun once with fresh rounds. If it
  still fails, it gets a profile (perf record -g on both), and is fixed or
  blocked.
- Every run records the host's network state before and after (as the
  test wrapper does), and leaves nothing behind.

## 4. Groups (in order; one implementing agent at a time, the coordinator reruns and judges)

| Group | Content | Pass condition |
|---|---|---|
| 5a tooling and inputs | build both release packages and the shared plugin bundle; extend ab_plugins.py into a Go/Rust harness (`ab_riir.py`: same workload: firewall, wan_core, lan_core, vpn_core with N WireGuard exits, rules, a port forward, egress NAT; one daemon at a time as a Delegate=yes transient service in its own namespace); a state snapshot tool for 5b (veer-state.py's `snap`: interfaces, rules, NAT tables, counters, plugin and process state) | both packages build from their trees; the harness runs one round of each version end to end |
| 5b upgrade and rollback | Go -> Rust hot restart with live traffic (long TCP through the port forward and egress NAT, a UDP stream for the gap), then Rust -> Go back; the previous release's deploy.sh upgrading to the Rust candidate and rolling back to it (the release-upgrade rehearsal method) | NAT connections kept (no reset, no stall over 1 s), rule and NAT counters keep counting, the plugin workers, keeper and sing-box survive as Go's hand-over keeps them, snapshots before and after equal but for counters and timestamps, no cold restart in either direction, no error in either log |
| 5c resources and control plane | first: the idle CPU gap (perf record on both, wakeup counts per thread; fix in the Rust runtime or plugin host); then on the 5a workload: idle CPU over 600 s (daemon, workers, keeper), PSS/RSS/anonymous memory idle and under load, cold start to readyz, the forwarding gap during a hot restart, reconcile time, API latency p50/p95 (`/api/kernel/runtime`, `/api/plugins`, `/api/rules`), CPU per WAN link flap, plugin action latency | each measure passes the §3 judgement |
| 5d forwarding | on the PVE test VM: TestDataplanePerfMatrix absolute throughput (not only the gate's ratios) for both daemons, per-packet BPF time from bpf_stats (run_time_ns / run_cnt per program), the firewall throughput cases; the perf-vs-netfilter topology (ip_forward on) | throughput and per-packet time pass the §3 judgement (the eBPF objects are the same, so a difference means a setup or attach difference) |
| 5e functional and stability | normalized read-only API outputs of both on the 5a workload, field by field (phase 3 compared 45 endpoints on a plugin-free install); the WebUI against a live Rust daemon (the Playwright suite if it can target a live server, else a scripted smoke: sign in, every page renders, no console error) and the same against Go; CLI outputs (`version --json`, `help`, `plugin preflight`, `hot-restart check --json`); TestDaemonChurnSoak with 30 cycles and a one-hour soak (rules, flaps, API polling, hot restarts) for both | outputs equal but for §5.1 and run-dependent values; no failed request, no growth in descriptors, threads or RSS beyond Go's |

Each group's results go into this file (a table per group: measure, Go,
Rust, verdict) with the commands to rerun them, as phase4.md does.

## 5. Needs from the user

- A PVE test VM for 5d (and for 5c if the box is too noisy): asked when
  5d starts.
- Downloads beyond what the scripts already pin (none planned).
- Nothing in this phase touches PVE production; the cutover (phase 6) is
  separate and needs the user's confirmation.

## 6. 5a: the A/B tooling and inputs (2026-12-01)

**Note (§11)**: the Rust packages of §6-§10 are GitHub Release builds
made with zig 0.17.1 (CI installed the latest ziglang). From zig 0.16
zig's C library supplies Zig's SmpAllocator as malloc, not musl's
mallocng, so where these sections say "musl's malloc" of a CI package,
the allocator was SmpAllocator. Only the local builds named in §10
(veer-heap-musl, veer-musl-nothp) ran mallocng.

**Inputs** (nothing rebuilt):

| Input | What | Identity |
|---|---|---|
| Go | the baseline release package PVE runs (release.sh at d136a63, kfuncs support) | veer-linux-amd64.tar.gz sha256 54fefbc4...828f; `veer d136a63c8043`, binary 41.6 MB |
| Rust | GitHub's Release workflow package of 471c3db (the riir tip; a761c11 after it changes docs only) | sha256 f7267faf...62c6, as its sha256sums.txt says; `veer 471c3db2cc3a`, binary 29.2 MB |
| Plugins | one bundle for both: firewall 1.2.0, wan_core 1.8.1, lan_core 1.5.2, vpn_core 0.13.0 from the 4a release clone (native libraries and workers for x86_64 gnu and musl). The release packages' own bundle has no vpn_core | plugins.tgz, 7.1 MB |
| sing-box 1.14.4 | the archive scripts/verify-vpn-cores.sh pins, one vpn_core exit, so a process keeper and a managed process exist (5b needs them) | SHA-256 checked by the runner; `AB_NO_SINGBOX=1` leaves it out |

**Tools** (crates/veer-app/tests/gocompat/, new):

- `ab_riir_box.sh <stage dir> <rounds> [versions]`: the runner on the box
  (root, under `flock /root/.veer-fw.lock`). It unpacks the two packages,
  the plugin bundle and sing-box into /var/tmp/veer-ab-<pid>, runs
  `ab_riir.py prepare` once, then the rounds alternating Go and Rust, each
  run in its own `netns_wrap.sh` namespaces, and `ab_riir.py summary`. It
  compares the host's links, default routes (gateway masked), rules and
  named namespaces before and after every wrapper run. An exit handler
  always runs, on failure too: it stops leftover `veer-ab-*` units, kills
  leftover processes, keeps the results in `<stage>/results-<date>.tgz`,
  removes the work directory and any new /tmp/veer-*, /var/tmp/veer-* or
  /dev/shm/bpffs-* entry, and fails the run if any of these were needed or
  the host state changed.
- `ab_riir.py` (box side; refuses to run in PID 1's network or mount
  namespace). `prepare` builds the install once, with Go by default
  (`AB_PREPARE_VERSION`), through the API. `run VERSION ROUND` is one
  measured run on a fresh copy of that install. `summary` prints the
  medians, Go's spread and the §3 verdict, marking n < 3. `kit` holds the
  traffic helpers.
  - The daemon runs as a transient unit (`systemd-run`, Delegate=yes,
    KillMode=process, as the deployed unit) whose command is
    `nsenter --target <harness> --net --mount --wdns=<install>`. So it has
    its own cgroup, but the wrapper's network namespace, sysfs, cgroup2 and
    private bpffs. Use `--wdns`, not `--wd`: `--wd` opens the directory
    before entering the namespace, which leaves the daemon's cwd unreachable
    and makes Go exit at once with `getwd: no such file or directory`.
  - Topology: the wrapper's namespace is the router (`wan` 192.0.2.1/24 and
    a lan_core port). Inside it, the namespace `abl` holds a LAN client and
    `abx` holds the outside: the WAN peer, one WireGuard peer per exit, and
    an HTTP server for the health checks.
  - Workload: lan_core network `lan` (bridge on the port, auto egress NAT
    out of wan); vpn_core with `AB_EXITS` (4) WireGuard exits and the
    sing-box exit, each health-checked every 30 s; port forwards wan:7080,
    7081, 5201 and a spare 7090 to the client; the firewall on wan dropping
    TCP 7081.
  - Traffic: one long TCP stream through the 7080 forward and one through
    the egress NAT for the whole run, plus iperf3 through both
    (2 x `AB_LOAD_RATE`) during the load phase.
  - Phases of a run: cold start (systemd-run to /readyz 200 and to all
    four plugins active); convergence (handshakes, health, forward,
    firewall drop and NAT checked; the apply actions once if it does not
    converge within `AB_SELF_CONVERGE` s); `AB_SETTLE` s, then the idle
    window of `AB_IDLE` s; load; `AB_FLAPS` WAN link flaps; stop.
  - What it measures: idle CPU of the service cgroup, per role (daemon,
    worker, keeper, managed, from /proc ticks), per sub-cgroup, and the
    daemon's busiest threads. Memory (Rss, Pss, Pss_Anon, Anonymous,
    VmHWM) per role, idle and as the peak under load (sampled each second).
    API p50/p95 of `/api/kernel/runtime`, `/api/plugins`, `/api/rules` and
    `/api/egress-nats` (`AB_API_N` each, keep-alive). Action p50/p95 of
    vpn_core inspect, health_status and apply, lan_core traffic_stats and
    apply_network, and firewall status. Reconcile: `AB_RECONCILE_N` toggles
    of the spare rule, timed until the tc engine's `last_reconcile_at`
    moves, plus its `last_reconcile_ms`. CPU beyond the idle rate per flap,
    overall and per role. Also stop time, processes left in the cgroup,
    and the error and panic lines of the daemon log.
  - Defaults: `AB_IDLE` 600, `AB_SETTLE` 60, `AB_FLAPS` 20, `AB_API_N`
    200, `AB_ACTION_N` 50, `AB_APPLY_N` 20, `AB_RECONCILE_N` 20,
    `AB_LOAD_RATE` 100M.
  - Each run leaves in the results: one JSON per run, the daemon logs,
    and state snapshots at the start and end of the measured part.
- `ab_state.py` (for 5b):
  - `snap` records links with ifindex, MAC and addresses; the routes of
    every table; policy rules; permanent neighbours; the XDP, tc and tcx
    attachments (bpftool net); WireGuard; the kernel runtime's map entry
    counts per engine; rules, egress NATs and their counters; plugins and
    the firewall status; the service's processes by role with PID and
    start time; and the bpffs pins.
  - `diff A B` ignores timestamps, program IDs and the daemon's PID. It
    lets counters grow, including the firewall's hit counters, and reports
    a counter only when it goes down and a gauge only when it falls to
    zero; everything else must be equal. In the first round below, the
    snapshots at the start and end of the same run differ in nothing, for
    both versions. Compared in reverse order, the diff reports every
    counter that was reset (25 lines).
  - The pins list is empty while a daemon runs: Go and Rust pin only for a
    hot restart.

**How to run** (N rounds of each version):

1. Stage these in /var/tmp/veer-ab-stage on the box, checking each file's
   size after scp and copying again if it differs (scp can truncate):
   - veer-go.tar.gz and veer-rust.tar.gz (the release packages);
   - plugins.tgz, made with `tar --owner=0 --group=0 -czf plugins.tgz
     plugins/firewall plugins/wan_core plugins/lan_core plugins/vpn_core`
     in a release clone with the plugin libraries built, leaving out
     `src/`, `target/` and `Cargo.toml`;
   - sing-box.tar.gz, if wanted;
   - ab_riir_box.sh, ab_riir.py, ab_state.py and netns_wrap.sh.
2. Run it as root, detached:
   `cd /var/tmp/veer-ab-stage && AB_IDLE=600 setsid nohup sh ab_riir_box.sh /var/tmp/veer-ab-stage N > runner.log 2>&1 < /dev/null &`.
   Pass any other `AB_*` variable the same way.
3. Watch runner.log. It ends with `done, failed=0|1`.
4. Fetch `results-<date>.tgz`, then delete the stage dir and check the host:
   - `ip -br link` shows lo and ens18 only;
   - one default route, three rules, no named namespace;
   - no veer-ab unit and no Veer process;
   - nothing left in /tmp/veer-*, /var/tmp/veer-* or /dev/shm/bpffs-*.

One version's round takes about 8.5 minutes with a 120 s idle window, or
16.5 minutes at the default 600 s. Prepare takes about 30 s, so 3 rounds at
the defaults take about 1 h 40 min.

**First round** (`AB_IDLE=120`, everything else at the defaults; box:
Debian 12, 6.12.117 cloud kernel, 4 vCPU, 967 MB; prepare by Go; 01:00
local time; numbers only, not judged: one round each)

| Measure | Go | Rust |
|---|---|---|
| cold start: to /readyz, to all plugins active (s) | 17.47, 17.48 | 17.41, 17.42 |
| converged by itself after that (s); since the start | 10.94; 28.43 | 10.86; 28.29 |
| idle CPU, service cgroup (% of a core, 120 s) | 1.529 | 1.432 |
| idle CPU: daemon / workers / keeper / managed | 1.175 / 0.350 / 0 / 0.008 | 1.100 / 0.317 / 0 / 0.008 |
| idle: the daemon's busiest threads (ticks in 120 s) | veer 30, 28, 23, 19, 15 | plugin-vm-vpn_c 45, plugin-vm-lan_c 10, plugin-vm-vpn_c 8, 8, 7 |
| memory idle, Pss / Rss / Anonymous (MB): daemon | 62.7 / 63.0 / 27.6 | 43.3 / 43.5 / 20.3 |
| ... workers | 6.87 / 8.49 / 3.38 | 6.95 / 8.71 / 3.43 |
| ... keeper | 0.52 / 2.04 / 0.17 | 0.52 / 2.09 / 0.17 |
| ... managed (sing-box) | 56.1 / 57.0 / 10.8 | 58.3 / 59.3 / 12.8 |
| ... total | 126.3 / 130.6 / 41.9 | 109.0 / 113.6 / 36.7 |
| daemon VmHWM (MB) | 88.1 | 45.0 |
| memory peak under load, Pss / Rss / Anonymous (MB): daemon | 65.0 / 65.3 / 29.7 | 47.3 / 47.5 / 24.3 |
| ... workers | 7.04 / 8.67 / 3.56 | 7.08 / 8.84 / 3.57 |
| ... keeper | 0.52 / 2.04 / 0.17 | 0.52 / 2.09 / 0.17 |
| ... managed (sing-box) | 59.1 / 60.0 / 13.7 | 60.9 / 61.8 / 15.3 |
| ... total | 131.6 / 135.9 / 47.1 | 115.7 / 120.3 / 43.4 |
| CPU over the load phase (% of a core, 54 s): cgroup / daemon / workers | 32.1 / 28.3 / 3.5 | 22.4 / 19.1 / 3.1 |
| iperf3 through the forward / the NAT (Mbit/s, 200 offered) | 200 / 200 | 200 / 200 |
| API p50 / p95 (ms): /api/kernel/runtime | 0.58 / 2.60 | 0.50 / 2.26 |
| ... /api/plugins | 6.58 / 10.53 | 5.67 / 7.28 |
| ... /api/rules | 0.69 / 1.44 | 0.43 / 0.67 |
| ... /api/egress-nats | 0.88 / 2.01 | 0.96 / 1.39 |
| service CPU per /api/plugins call (ms) | 8.19 | 4.79 |
| action p50 / p95 (ms): vpn_core.inspect | 17.6 / 25.9 | 18.0 / 25.8 |
| ... vpn_core.health_status | 22.0 / 27.9 | 15.1 / 25.8 |
| ... lan_core.traffic_stats | 6.59 / 10.81 | 4.95 / 7.52 |
| ... firewall.status | 10.6 / 28.6 | 8.59 / 17.5 |
| ... vpn_core.apply (20) | 999 / 1017 | 1003 / 1015 |
| ... lan_core.apply_network (20) | 34.2 / 39.0 | 33.0 / 51.2 |
| reconcile: the rule toggle call p50 / p95 (ms) | 64.0 / 80.2 | 65.6 / 72.0 |
| reconcile: toggle until last_reconcile_at moves p50 / p95 / max (ms) | 506 / 519 / 1006 | 507 / 521 / 1003 |
| reconcile: reported last_reconcile_ms p50 / p95 | 45.5 / 55 | 46 / 50 |
| WAN flap: CPU beyond idle per flap, all / daemon / workers / managed (ms) | 126.3 / 91.4 / 19.5 / 15.2 | 81.3 / 54.9 / 13.8 / 13.2 |
| WAN flap: the exits checked healthy again after the last flap (s) | 2.28 | 2.29 |
| long TCP streams, forward / NAT: largest gap before the load / over the whole run, flaps included (ms) | 26.8, 26.5 / 1253, 1708 | 32.5, 29.3 / 1056, 1710 |
| stop (s); processes left in the cgroup | 1.21; none | 1.19; none |
| daemon log: error lines; panics | 2; 0 | 2; 0 |

Notes on this round:

- The two error lines are the same in both logs, a second or so before
  the API comes up: vpn_core's onReconcile fails with `plugin resource
  migration is pending: wan_core/status` ("VPN suspension failed").
  The plugin runtime's retry applies the desired state about 11 s later
  (`plugin runtime retry: desired state applied`), and /readyz waits for
  it. That is why readyz takes 17.4 s on this install: the API listens
  after 6.3 s. On a fresh install (prepare) readyz takes 1.1 s.
- The time from a rule toggle until `last_reconcile_at` moves comes in
  steps of about 500 ms in both. It shows when the engine's reconcile runs
  after the change, not how long it takes; `last_reconcile_ms` is how long
  it takes.
- The keeper's idle CPU is 0: under one /proc tick (10 ms) in 120 s.
- The streams' largest gaps over the whole run (1.0-1.7 s) are the WAN link
  flaps (each takes the link down for 1 s). Every probe and stream checked
  out in both.
- The other numbers of each run (per sub-cgroup CPU, threads, fds, the CPU
  per API call and per action, the flap phase's busiest threads, the NAT's
  peers) are in the round JSONs. The results of this round are
  scratchpad g5a/out/results-20261201-004647.tgz (not in the repository).

**Box state.** Before and after the round, and around every wrapper run
the runner checked: links lo and ens18 only, one default route, the three
default rules, no named namespace. Afterwards there was no veer-ab unit, no
veer, worker, keeper, sing-box or iperf3 process, and no /tmp/veer-*,
/var/tmp/veer-* or /dev/shm/bpffs-* entry. The stage directory was deleted.

**Fixed on the way** (harness only, no Rust change):
- The first launch used `nsenter --wd`, and Go exited at once (above).
- A daemon that exits before /readyz now fails the run at once with its
  log tail, instead of after 180 s.
- The runner keeps the results and runs its checks when prepare fails.

## 7. 5b: upgrade and rollback (2026-12-01)

**Inputs**: the 5a packages and plugin bundle (§6). The rehearsal also
uses:
- the v0.4.2 GitHub release assets (`gh release download v0.4.2 -R
  Unicode01/veer -p veer-linux-amd64.tar.gz -p sha256sums.txt`; SHA-256
  86372b61...858b, as its sha256sums.txt says; `veer v0.4.2`) and v0.4.2's
  own bootstrap.sh (`git show v0.4.2:bootstrap.sh`);
- the candidate's sha256sums.txt and bootstrap.sh (riir).

The release bundles of v0.4.2, d136a63 and the Rust candidate carry the
same plugin versions: firewall 1.2.0, lan_core 1.5.2, pppoe_client 1.10.2,
vtolocal 1.3.0, wan_core 1.8.1. `plugins/` is unchanged between them.

**Tools** (crates/veer-app/tests/gocompat/, 0eafdeb):

- **`ab_riir.py handover FROM TO`** (one wrapper run per hand-over).
  - Setup: a fresh copy of the prepared install; FROM is started and
    converged as in a 5a run.
  - Live traffic:
    - the long TCP streams through the 7080 forward and through the
      egress NAT;
    - a UDP stream through the NAT: `kit udp` sends one datagram every
      10 ms from one socket; `kit udpecho` records every source
      address:port it sees, so a kept NAT mapping shows as one peer.
    - Every gap of 150 ms or more is recorded with its time.
  - After `AB_HO_SETTLE` (20) s, an ab_state.py snapshot. `--resources`
    (new) adds the plugins' configuration records.
  - Then the hot restart as deploy.sh does it:
    1. TO's `veer hot-restart check --json`;
    2. `install -m 755` of TO over the binary;
    3. the marker set;
    4. `systemctl restart` of the unit (Delegate=yes, KillMode=process);
    5. /readyz, the marker removed, convergence.
  - After the restart: a snapshot after `AB_HO_AFTER` (20) s, and another
    after `AB_HO_COUNT` (15) s and one dropped probe to 7081.
  - What it records:
    - the restart, readyz and convergence times;
    - the streams;
    - the daemon log split into FROM's run, the hand-over, TO's run and
      the stop, with error, panic, adopted and cold lines;
    - the process fates per role;
    - the counters that went down, and whether the 7080 rule, the NAT and
      the firewall's 7081 drop keep counting;
    - the diff, and the state and pins left.
- **`ab_riir.py handover-summary`**: the table below, and every
  difference of each hand-over from go -> go.
- **`ab_riir.py rehearsal`**: the release upgrade method, inside the
  wrapper.
  - Isolation:
    - private tmpfs over /opt, /etc/systemd/system, /etc/sysctl.d,
      /usr/local/bin and /tmp, so nothing deploy.sh writes reaches the
      host;
    - a `systemctl` shim (`ab_riir.py shim-systemctl`) runs deploy.sh's
      unit `veer` as the transient unit veer-ab-rel, with the unit file's
      Environment, Delegate, KillMode, limits and ExecStart, the start
      entering the wrapper's namespaces;
    - VEER_HOST_MOUNT_NAMESPACE names the wrapper's mount namespace;
    - enable, disable and daemon-reload are only logged;
    - the unit's sandboxing (ProtectSystem, ReadWritePaths, capabilities)
      is not reproduced.
  - Steps:
    1. v0.4.2's bootstrap.sh installs v0.4.2 in release mode from a
       file:// mirror (`VEER_INSTALL_PLUGINS=1`, `VEER_SKIP_DEPS=1`, no
       kernel module).
    2. Setup: the 5a plugin and kernel settings, vpn_core 0.13.0 copied
       in, one plain restart, every plugin enabled, the 5a workload, live
       traffic.
    3. The candidate's bootstrap.sh upgrades from a file:// mirror of the
       candidate package.
    4. The same bootstrap.sh with `VEER_VERSION=v0.4.2` rolls back.
  - Each step records: bootstrap's exit code and pre-check verdict;
    /readyz every 100 ms; the plugin directories replaced or kept; the
    daemon log; snapshots and diff; process fates; counters; stream gaps.
- **`ab_riir_box.sh <stage> handover [pairs]`** (default `go:go rust:rust
  go:rust rust:go`) and **`ab_riir_box.sh <stage> rehearsal`**: the same
  lock, host checks and cleanup as the rounds. Stage directories
  (`*-stage`) are no longer treated as leftovers: the first attempt lost
  its stage that way to the A/B runner's cleanup.

**How to run**: stage in /var/tmp/veer-5b-stage what §6 lists, plus
veer-v042.tar.gz, sha256sums-v042.txt, sha256sums-rust.txt,
bootstrap-v042.sh and bootstrap.sh. Then, as root and detached:
`cd /var/tmp/veer-5b-stage && setsid nohup sh -c 'sh ab_riir_box.sh /var/tmp/veer-5b-stage handover > runner-handover.log 2>&1; sh ab_riir_box.sh /var/tmp/veer-5b-stage rehearsal > runner-rehearsal.log 2>&1' > /dev/null 2>&1 < /dev/null &`.
The hand-overs take about 8 min and the rehearsal about 3 min. Clean up as
in §6. For a control run with Go as the candidate, stage the Go package as
veer-rust.tar.gz with its sha256sums.txt and riir-go-baseline's
bootstrap.sh.

**Hand-overs** (box as in §6, 02:52 local time, one run each; Go is
d136a63, Rust is 471c3db):

| Hand-over | UDP gap ms (lost) | TCP gap ms: forward / NAT | restart returned / readyz / converged (s) | old daemon's background-loop wait | adopted / cold lines | keeper, sing-box, worker | counters reset / still counting | diff lines | error lines: FROM / hand-over / TO / stop |
|---|---|---|---|---|---|---|---|---|---|
| go -> go | 82.1 (0) | 3371 / 28 | 0.48 / 11.18 / 13.6 | 0 s | 4 / 0 | kept, kept, replaced | 0 / yes | 3 | 2 / 0 / 0 / 0 |
| rust -> rust | 14.9 (0) | 1694 / 26 | 2.26 / 12.25 / 14.6 | **2 s** | 4 / 0 | kept, kept, replaced | 0 / yes | 3 | 2 / 0 / 0 / 0 |
| go -> rust | 13.9 (0) | 1705 / 99 | 0.19 / 10.19 / 12.5 | 0 s | 4 / 0 | kept, kept, replaced | 0 / yes | 3 | 2 / 0 / 0 / 0 |
| rust -> go | 43.2 (0) | 3370 / 70 | 2.14 / 12.51 / 14.8 | **2 s** | 4 / 0 | kept, kept, replaced | 0 / yes | 3 | 2 / 0 / 0 / 0 |

- handover-summary finds no difference from go -> go in the other three:
  process fates, normalized diff, error, panic, cold and adoption lines,
  state left.
- The three diff lines are the same in all four:
  - the `hot-restart` pin left in bpffs;
  - the worker's new PID and start time.
- The two error lines are FROM's startup vpn_core line (§6).
- The UDP stream kept one NAT peer and lost nothing.
- Every check passed except "stream-fwd no stall over 1 s", which fails
  in all four (finding 2).

**Release rehearsal** (03:00; run twice with the Rust candidate, once with
Go d136a63 as the candidate for control):

| Step | Rust candidate (both runs) | Go d136a63 as candidate |
|---|---|---|
| 1. v0.4.2 install (bootstrap, release mode) | rc 0, 3.3 s | rc 0, 3.3 s |
| 2. setup | all 7 plugins active, converged by itself in 11 s | same |
| 3. upgrade: bootstrap | rc 0, 13.1-13.4 s, verdict hot | rc 0, 13.2 s, verdict hot |
| ... unready / old daemon's background-loop wait | 10.25-10.64 s / 0 s | 10.65 s / 0 s |
| ... plugins | 5 bundled plugins reinstalled (same version, different files); vpn_core kept | all kept (files identical) |
| ... processes | keeper and sing-box kept, worker replaced, maps and processes adopted | same |
| ... streams | no gap over 1 s, no UDP loss | same |
| ... diff | brlan's reply_ingress programs detached (tc attachments 30 -> 28), the pin, the worker | same |
| ... checks | 20/20 | 20/20 |
| 4. rollback to v0.4.2: bootstrap | rc 0, 13.7-14.8 s, verdict hot | rc 0, 13.7 s, verdict hot |
| ... unready | 10.65 s | 10.65 s |
| ... diff; checks | the worker only; 20/20 | same |
| error lines; panics; cold lines | 0; 0; 0 | same |

**Findings**:

1. **Rust: the hot-restart stop can stall 2 s in the monitor loop.**
   - Rust is FROM in four hot restarts here. In both hand-overs, its
     stop_all logs `background loop monitor did not exit within 2s`, so
     `systemctl restart` returns after 2.1-2.3 s instead of Go's
     0.19-0.48 s, and the API is unready that much longer.
   - In both rehearsal rollbacks it logs 0 s. Go logs 0 s in every stop.
   - **Cause.** The plugin catalog watch woke its reader thread by closing
     a pipe's write end. That pipe had no O_CLOEXEC, so every worker and
     the process keeper forked after the watch opened held a copy, and
     POLLHUP never came while one of them lived.
     - On a hot restart the keeper outlives the daemon. The monitor loop's
       drop guard then blocks joining the reader, and stop_all waits its
       2 s limit for the loop.
     - On a cold stop the workers and the keeper are killed before the
       wait, so it never shows.
     - In the rehearsal the keeper had been started by Go v0.4.2, so no
       surviving process held a Rust pipe.
   - **Evidence**, taken from /proc during the 2 s:
     - the watch thread sits in ppoll on the inotify fd and the pipe;
     - a tokio worker waits in a futex on the join;
     - the keeper holds both ends of the pipe, and the daemon no longer
       holds any.
   - **Fix** (6b6f626):
     - the pipe is close-on-exec, as every descriptor Go creates;
     - `close` writes a byte, so the wake no longer depends on who holds
       the write end.
     - Two Linux tests fail without it: a forked child gets no copy and
       `close` returns at once; and `stop_all` ends the monitor loop while
       a forked process survives.
     - It was the daemon's only non-stdio descriptor without O_CLOEXEC.
   - **Verified** with a candidate built from the fix (the §8 package):
     - Windows `riir_test -p veer-app`, plain and kfuncs: 1405 passed.
     - The box unit suite, plain 1832 passed and kfuncs 1840 passed,
       none failed.
     - The four hand-overs again (04:20):

| Hand-over | restart returned / readyz / converged (s) | background-loop wait | UDP gap ms | TCP gap ms: forward / NAT |
|---|---|---|---|---|
| go -> go | 0.56 / 10.87 / 13.2 | 0 s | 14.9 | 1699 / 32.5 |
| rust -> rust | 0.20 / 10.43 / 12.8 | 0 s | 13.6 | 1712 / 25.4 |
| go -> rust | 0.15 / 10.26 / 12.6 | 0 s | 16.0 | 1699 / 24.2 |
| rust -> go | 0.52 / 10.88 / 13.2 | 0 s | 16.8 | 3361 / 27.4 |

     handover-summary finds no difference from go -> go in any pair:
     - 4 adopted lines and no cold line;
     - 3 diff lines, and no counter reset;
     - only the known startup error lines;
     - keeper and sing-box kept, the worker replaced.
     Only "stream-fwd no stall over 1 s" fails, in every pair
     (finding 2). **5b passes.**
2. **Baseline (Go too): the port forward's TCP stream stalls across a hot
   restart in the hand-over harness.**
   - It fails in all four hand-overs, go -> go included: 3.4 s when TO is
     Go, 1.7 s when TO is Rust. Those look like TCP retransmission
     backoff steps, so Rust's packet drop window is shorter.
   - The NAT's TCP and UDP streams stay under 100 ms. The rehearsal's
     forward shows no stall.
   - Not a Rust regression. It is recorded as a follow-up for after RIIR.
3. **Baseline: a hot restart from v0.4.2 detaches reply_ingress from the
   LAN bridge.**
   - Both candidates do it, Go d136a63 as well as Rust. brlan loses its
     tcx reply_ingress programs, and they stay detached after the
     rollback.
   - Every forwarding check passes. A follow-up for after RIIR: which
     daemon should attach them, and whether a LAN-side backend needs
     them.
4. **Expected: deploy.sh reinstalls same-version plugins whose files
   differ.**
   - The Rust package's bundled plugins are separate builds of the same
     sources. deploy.sh reports `[重装] ... 插件包中的同版本文件不同` and
     installs them. Go d136a63's bundle is byte-identical to v0.4.2's and
     is kept.
   - The workers restart on every hot restart either way.

**Box state**: every wrapper run left the host as it found it: links lo
and ens18, one default route, three rules, no named namespace. No unit,
process or /tmp/veer-*, /var/tmp/veer-*, /dev/shm/bpffs-* entry was left.
The stage directories were deleted after fetching the results (scratchpad
g5b/out, not in the repository).

**The rehearsal since v0.8.0** (2026-12-25). An update is hot, but the way
back to an older release is a cold restart: v0.8.0 creates its connection
tables with `BPF_F_NO_PREALLOC`, and an older release cannot take over a map
whose flags differ from its own. `config.json` also changes: `web_token`
becomes `api_key`, and an older `deploy.sh` that finds no `web_token` makes
up a new key. `ab_riir.py rehearsal` therefore goes the whole way:

| Step | What it does | What has to hold |
|---|---|---|
| 1 | the old release's bootstrap.sh installs it | rc 0 |
| 2 | update to the candidate | hot; the key of the install still works, the former administrator token is refused, no former key name is left in config.json |
| 3 | `api_key` named `web_token` again, as the release notes ask, then back to the old release | verdict cold, and announced as such; new connections work; the same key |
| 4 | update again | as step 2 |
| 5 | back to the old release without renaming the key | the old release runs, with a key of its own |
| 6 | update with both keys in config.json | refused with a message that names them; the old release keeps running |
| 7 | the new `web_token` deleted, as the message asks, and the update once more | as step 2, with the key of the install |

- `AB_REL_OLD` is the tag of the old release (default v0.4.2, whose way back
  was hot: set `AB_REL_COLD_BACK=0` for such a pair). Its package goes into
  the stage as veer-v042.tar.gz with sha256sums-v042.txt and
  bootstrap-v042.sh, whatever its version.
- A package made on Windows loses the executable bit of the daemon in the
  archive. `deploy.sh` sets it on install, but bootstrap.sh's pre-check runs
  the binary before that and is then skipped in silence: restore the bit in
  the archive, or the run fails at "hot-restart check: hot".
- v0.5.0 to v0.7.0 can stop sing-box while they hand it over: a health check
  of vpn_core that ends in the closing daemon makes it load the plugin
  catalog, and whoever registered a catalog took the hand-over file. The run
  names it "started again (a fault of ...)" and passes. A later release that
  does it fails at "keeper kept".

Result of v0.7.0 (a build of its source) -> candidate of 2026-12-25 on 6.12:
all seven steps passed.

| Step | Script | API away | Longest pause of the TCP streams |
|---|---|---|---|
| 2 update | 13.1 s | 9.1 s | 0.66 s, no reset; the UDP mapping kept |
| 3 back, prepared | 11.8 s | 9.0 s | started again (cold) |
| 4 update again | 13.1 s | 9.7 s | none seen |
| 5 back, not prepared | 12.1 s | not measured | started again (cold) |
| 6 refused update | 1.1 s | 0 | none |
| 7 update after the message | 11.2 s | 8.4 s | none seen |

The keeper and its sing-box were kept in steps 2, 3, 4 and 7. The bundled
plugins stay at the newer version after the way back, and v0.7.0 runs them.
vpn_core is not in the package and stayed at 0.18.2 throughout. An
earlier run of the day failed at step 7: the closing daemon took its own
hand-over file and stopped sing-box. The candidate no longer does that.

## 8. 5c (part): the A/B rounds on the 5a workload (2026-12-01)

**Note (§11)**: the Rust packages of §6-§10 are GitHub Release builds
made with zig 0.17.1 (CI installed the latest ziglang). From zig 0.16
zig's C library supplies Zig's SmpAllocator as malloc, not musl's
mallocng, so where these sections say "musl's malloc" of a CI package,
the allocator was SmpAllocator. Only the local builds named in §10
(veer-heap-musl, veer-musl-nothp) ran mallocng.

Three rounds of each version at the defaults (`AB_IDLE=600`), run 01:08 to
02:47 local time on the box, alternating Go and Rust. Inputs as in §6.
The table shows the medians of three rounds each.
- **Go spread** is Go's max - min.
- **Allowed** is how much worse Rust may be: the larger of 5 % and Go's
  spread (§3).

The judgement is lower-is-better for every row.

| Measure | Go | Rust | Go spread | Allowed | Verdict |
|---|---|---|---|---|---|
| cold start to /readyz (s) | 17.59 | 17.31 | 0.39 | 0.88 | pass |
| idle CPU, service cgroup (% of a core, 600 s) | 1.633 | 1.478 | 0.128 | 0.128 | pass |
| ... daemon / worker / keeper / managed | 1.223 / 0.398 / 0 / 0.012 | 1.100 / 0.362 / 0 / 0.015 | 0.072 / 0.051 / 0 / 0.007 | same | pass (each) |
| memory idle, Pss (MB): daemon / worker / keeper / managed / total | 61.5 / 7.12 / 0.56 / 58.1 / 127.3 | 44.1 / 7.07 / 0.54 / 55.4 / 107.1 | | | pass (each, Rss and Anonymous too) |
| memory peak under load, Pss (MB): daemon / total | 64.2 / 133.3 | 50.2 / 116.9 | | | pass (each, Rss and Anonymous too) |
| API p50 / p95 (ms): /api/kernel/runtime | 0.49 / 1.08 | 0.48 / 0.84 | 0.03 / 0.49 | | pass / pass |
| ... /api/plugins | 6.51 / 9.99 | 5.92 / 8.53 | 0.52 / 2.21 | | pass / pass |
| ... /api/rules | 0.60 / 0.95 | 0.48 / 0.80 | 0.04 / 0.15 | | pass / pass |
| ... /api/egress-nats | 0.87 / 1.80 | **1.00** / 1.61 | 0.08 / 1.27 | 0.08 / 1.27 | **fail** / pass |
| action p50 / p95 (ms): vpn_core.inspect | 18.1 / 27.4 | 17.9 / 23.6 | | | pass / pass |
| ... vpn_core.health_status | 22.7 / 39.0 | 15.3 / 29.0 | | | pass / pass |
| ... lan_core.traffic_stats | 6.48 / 10.9 | 5.29 / 7.03 | | | pass / pass |
| ... firewall.status | 11.2 / 17.3 | 8.59 / 11.7 | | | pass / pass |
| ... vpn_core.apply | 1001 / 1021 | 1003 / 1037 | 4.9 / 5.0 | 50 / 51 | pass / pass |
| ... lan_core.apply_network | 35.8 / 44.8 | 33.9 / 44.9 | 4.9 / 7.4 | | pass / pass |
| reconcile: toggle until reconciled p50 / p95 (ms) | 507 / 514 | 510 / 517 | 2.1 / 4.3 | 25 / 26 | pass / pass |
| reconcile: reported last_reconcile_ms p50 | 50 | 46 | | | pass |
| WAN flap: CPU beyond idle per flap (ms): all / daemon / worker | 124 / 90 / 19 | 74 / 53 / 6 | | | pass (each) |

61 of 62 measures pass (the full table is the runner's summary in
results-20261201-010850.tgz). Notes:

- **/api/egress-nats p50 is the only failure.**
  - Rust is 0.06-0.33 ms slower in every round: 1.16 / 1.00 / 0.97 ms
    against Go's 0.83 / 0.87 / 0.91 ms.
  - Its p95 is lower, and so is the service CPU per call: 1.06 / 1.03 /
    0.85 ms against 1.11 / 1.08 / 1.50 ms.
  - The handler is the same as Go's: one link dump and one address dump
    (veer-sys netinfo, a port of Go's netlink calls), then the stored NATs
    with the plan status.
  - It was rerun as §3 says, then profiled. Both are below.
- **Round 1's Rust cold start took 24.3 s** (the others 17.3 and 17.0;
  Go's 17.3-17.7). Its startup plugin reconcile took 12.2 s instead of
  5.2 s: vpn_core's onReconcile returned its startup error (§6) 7 s later
  than in the other rounds. Its idle CPU was also the highest of all six
  runs (1.84 %). Both still pass on the medians. The 5-round rerun below
  measures the cold start again.
- The runner reported `failed=1` only because its cleanup deleted the 5b
  agent's stage directory, staged while this run held the lock. The host
  state was unchanged. The cleanup no longer touches `*-stage`
  directories (§7).

**Rerun** (03:15-03:43; 5 rounds of each version, `AB_IDLE=30
AB_SETTLE=20 AB_FLAPS=3 AB_ACTION_N=5 AB_APPLY_N=3 AB_RECONCILE_N=3
AB_API_N=1000`, for the API latencies and the cold start; its idle and
flap numbers use windows too short to judge):

| Measure | Go (5) | Rust (5) | Go spread | Allowed | Verdict |
|---|---|---|---|---|---|
| /api/egress-nats p50 / p95 (ms) | 0.76 / 1.34 | **0.96** / 1.46 | 0.02 / 0.24 | 0.038 / 0.24 | **fail** / pass |
| /api/kernel/runtime p50 / p95 | 0.43 / 0.65 | 0.46 / 0.71 | 0.03 / 0.30 | | pass / pass |
| /api/plugins p50 / p95 | 5.63 / 9.10 | 5.52 / 7.45 | | | pass / pass |
| /api/rules p50 / p95 | 0.57 / 0.79 | 0.45 / 0.67 | | | pass / pass |
| cold start to /readyz (s) | 17.07 | 16.88 (16.83-16.91) | 0.24 | 0.85 | pass |

- The failure holds: Rust was 0.19-0.21 ms slower in every round.
- Round 1's long Rust cold start did not come back.
- One idle row "failed": the managed process (the same sing-box binary
  for both), 0 against 0.033 % of a core. Over a 30 s window that is one
  10 ms tick, not a measurement.

**Profile** (`ab_riir.py probe-api VERSION`, new; `ab_riir_box.sh <stage>
probe`):
- Setup: each daemon converged on the 5a workload, without load.
- Per path: 1000 timed calls; 1000 under `perf stat -p <daemon>`;
  300 under `strace -c -f`; 10 under `strace -f -tt -T`.
- Results for /api/egress-nats:

| | Go | Rust |
|---|---|---|
| p50 / p95 (ms), 1000 calls | 0.73 / 1.20 | 0.92 / 1.29 |
| service CPU per call (ms) | 0.93 | 0.80 |
| context switches / CPU migrations / page faults per call (perf stat) | 15.4 / 2.4 / 0.25 | 6.3 / 0.37 / **85** |
| mmap + munmap per call (strace -c) | 0.07 | **10.6** |

The request thread's trace shows the cause:
- Each `recvfrom` of the link dump (three datagrams) and of the address
  dump (two) is preceded by `mmap(NULL, 69632, ...)` and followed by
  `munmap`.
- `NetlinkSocket::receive` (veer-sys) allocated a fresh zeroed 64 KiB
  buffer for every datagram. musl's malloc serves that size with a new
  mapping, so every datagram cost:
  - an mmap;
  - 16 page faults while zeroing it;
  - an munmap with its TLB shootdown, in a process with dozens of
    threads.
- Go's heap reuses the buffer.
- Every netlink dump of the daemon paid this. /api/egress-nats is the
  only API path measured here that dumps.

**Fix** (working tree):
- `NetlinkSocket::receive` and veer-ebpf's netlink `execute` keep one
  receive buffer per thread and reuse it, in a `thread_local`, taken and
  put back, so a nested call gets its own.
- The alignment padding past a datagram is zeroed, as it was in a fresh
  buffer.

**With the fix** (probe at 04:31, both versions, candidate
`v0.0.0-0eafdebffdf7`):
- Built with release.sh, `VEER_KFUNCS_SUPPORT=1`.
- It also carries the 5b fix (§7).
- scratchpad p5/rust-fix, sha256 a623c800...2848.

| /api/egress-nats | Go | Rust before | Rust with the fix |
|---|---|---|---|
| p50 / p95 (ms) | 0.72 / 1.17 | 0.92 / 1.29 | 0.73 / 0.90 |
| service CPU per call (ms) | 0.90 | 0.80 | 0.59 |
| page faults per call | 0.7 | 85 | 7 |
| mmap + munmap per call | 0.07 | 10.6 | 2.2 |

About one mmap/munmap pair per call is left: some other allocation large
enough for musl to map it. That is a lead for 5c's idle CPU work
(allocator churn), not a failing measure.

**Rerun with the netlink fix** (04:33-05:01; 5 rounds, the same short
settings, candidate p5/rust-fix): 62 of 63 measures pass.
- /api/egress-nats p50 now passes: 0.77 ms against Go's 0.78; p95 1.19
  against 1.53.
- **/api/kernel/runtime p50 fails**: 0.49 ms against Go's 0.44, where
  Go's spread allows 0.04.
  - Rust was 0.04-0.07 ms slower in every round, at a lower CPU per call
    (0.26-0.32 ms against 0.30-0.39).
  - The two batches before passed, but only just: 0.48 against 0.49 at
    the 600 s settings, and 0.46 against 0.43 in the first rerun
    (allowed 0.03).

**Profile of /api/kernel/runtime** (probe, 2000 calls each, no load):

| | Go | Rust (netlink fix) |
|---|---|---|
| p50 / p95 (ms) | 0.42 / 0.68 | 0.51 / 0.72 |
| service CPU per call (ms) | 0.32 | 0.30 |
| page faults per call | 0.2 | 3.6 |
| mmap + munmap per call | 0.04 | 2.6 |
| futex calls per call | 5 | 11 |

The trace of one request shows where the time goes:
1. A tokio worker reads the request and wakes a blocking-pool thread
   (spawn_blocking).
2. That thread runs the handler and maps a fresh 28 KiB block for the
   JSON body (musl gives it its own mapping).
3. It wakes a tokio worker, which writes the response and unmaps the
   block.

So it is the same musl allocation churn as the netlink buffer, now for
the response body, plus the two thread hand-offs of every request. Go
does all of it on one goroutine with a heap that keeps its memory.
/api/rules pays the same hand-offs, and Rust is still faster there,
because its handler work is cheaper than Go's.

**Allocator experiment** (not committed; patch in scratchpad
g5bfix/mimalloc-experiment.patch): mimalloc 3.3.2 (crate mimalloc 0.1.52)
as the global allocator on Linux. The binary grows by 126 KB.
- **mimalloc's defaults** (5 short rounds, 05:41-06:08):
  - every API latency passes and is lower than Go's: p50 kernel/runtime
    0.46 against 0.44, plugins 4.47 against 5.67, rules 0.46 against
    0.58, egress-nats 0.66 against 0.77;
  - CPU per call is 25-50 % below Go's;
  - but the daemon's idle memory fails: Pss 89.6 MB against Go's 61.3
    and Rust-musl's 44; Anonymous 65.6 against 25.9. mimalloc keeps
    freed memory for a second and keeps per-thread pages across the
    daemon's 42 threads (Go: 13).
- **Its options**, set through the environment (MIMALLOC_*), on the
  daemon only, measured after the API probe:

| mimalloc options | daemon Pss / Anonymous / AnonHugePages (MB) | kernel/runtime p50 | egress-nats p50 |
|---|---|---|---|
| defaults | 81.1 / 56.6 / 10.0 | 0.42 | 0.61 |
| purge_delay=0 | 56.6 / 32.2 / 4.0 | 0.46 | 0.63 |
| purge_delay=0, page_full_retain=0 | 57.0 / 32.5 / 4.0 | 0.43 | 0.62 |
| the above, allow_thp=0, arena_eager_commit=0 | 50.1 / 25.7 / 0 | 0.44 | 0.61 |
| (Go, same probe) | 68.1 / 32.1 / 4.0 | 0.42 | 0.74 |

`allow_thp=0` turns transparent huge pages off for the process with
`prctl(PR_SET_THP_DISABLE)`. Children inherit that across exec: the
plugin workers, the keeper and the managed sing-box/mihomo. The box (like
Debian hosts) runs THP in `always` mode.

**Status: blocked on a decision** (§3: a failing measure is fixed or
blocked). The options:
1. Keep musl's malloc. Accept /api/kernel/runtime's p50 gap of about
   0.03-0.07 ms (Rust's CPU per call is lower).
2. Adopt mimalloc with purge_delay=0 and page_full_retain=0, set in
   code, THP left alone. Every API latency at or below Go's; the
   daemon's Pss below Go's, its Anonymous about 6 MB above.
3. Option 2 plus THP off for the daemon and, through inheritance, its
   children.

**Decision** (the user, 2026-12-01): first option 3, with THP off for the
daemon only (4b67ed5: the worker and the keeper clear the inherited flag).
§10's churn soak then showed mimalloc keeping about 110 KB for every
thread that exits, and with THP off musl's growth under the same churn was
small, so the question was asked again: the user chose **musl's malloc
with THP off** (5e11326). The /api/kernel/runtime gap is addressed in the
HTTP server instead (bbf0488, §11).

## 9. 5e (part 1): functional comparison (2026-12-01)

Part 1 is the allocator-independent half of 5e: the read-only API, the
CLI and the WebUI of both daemons on the 5a workload. The soaks
(TestDaemonChurnSoak with 30 cycles, the one-hour soak) wait for the
allocator decision (§8).

**Inputs**:
- Go: the §6 package (`veer d136a63c8043`).
- Rust: the §8 candidate with the netlink fix and the 5b fix, musl's malloc
  (scratchpad p5/rust-fix, sha256 a623c800...2848; `veer
  0eafdebffdf7-dirty`). The mimalloc experiment package that was staged
  before was replaced.
- Plugins and sing-box as in §6.

**Tools** (crates/veer-app/tests/gocompat/):

- **`ab_riir.py apidump VERSION TAG`** (one wrapper run).
  - Setup: a fresh copy of the prepared install; VERSION starts and
    converges as in a 5a run, then `AB_DUMP_SETTLE` (20) s.
  - API: every read-only route the WebUI and the CLI use, once each, raw
    (status, headers, body) into `apidump-VERSION-TAG.json`:
    - the core panel's GETs and the plugin manager's, with the WebUI's
      query strings (stats pages, audit and dead-letter limits), with the
      web token and the plugin admin header;
    - some again with less authentication (no credentials; the token
      without the admin header);
    - per plugin, from the catalog: state, logs, package history and
      probations, every resource list and record, the UI entry with the
      files it loads (redirects followed as a browser does), and every
      `runtime_query` action with the payloads the plugin pages send
      (firewall status, interfaces, check, bans, events; lan_core
      traffic_stats; vpn_core health_status, upstream_interfaces, inspect,
      core_form and core_logs per profile, core_status per driver);
    - the panel's own files (index.html, the scripts, styles and fonts it
      loads);
    - probes of the §5.1 deviations and of the 404 paths.
  - Health probes: the outside's HTTP server is `kit httpd`, which logs each
    request head; tcpdump records the probes' TCP packets in `abx`.
  - CLI (`clidump-VERSION-TAG.json`): with the daemon running, then stopped,
    `hot-restart check` (text and `--json`), `plugin preflight` (both),
    `kfuncs status` (both), `tls fingerprint` (both) and `plugin restore
    --status`; then version, help, every subcommand's `-h`, the usage
    errors, `plugin contract`, and `plugin lint`/`test` on the four
    installed plugins.
  - WebUI hold (`AB_UI_WAIT` > 0, runs in `AB_UI_TAGS`, default `go-1
    rust-1`): a socat relay from a Unix socket in the run directory to the
    daemon's 127.0.0.1:18080, inside the wrapper's namespace. It is
    announced in `<stage>/ui-ready-<run>`, and the run waits for
    `<stage>/ui-done-<run>`. The host's network is not touched: an `ssh -L
    <port>:<socket>` reaches the socket.
- **`ab_apicompare.py RESULTS_DIR [MORE...]`**: normalizes and compares
  go-1 with rust-1; every other run (of every directory given) is a
  control.
  - Normalization: phase 3's own (`startup_driver.normalize`, imported):
    the volatile keys, `*_ms`/`*_ns`, run times, durations, the retry
    history, plugin logs as distinct lines, `/metrics` values. Plus the
    response headers (Date, Content-Length and connection headers left
    out), large text compared line by line, and in CLI text the run
    directory, `pid N` and durations.
  - Each remaining difference is a **deviation** (a §5.1 rule), or
    **run-dependent** when it has a reason:
    - two Go runs, or two Rust runs ("Rust only"), differ in the same
      field;
    - another Go/Rust pair agrees there;
    - or a stated rule covers it: build identity, or a `*_ms` duration
      that Go omits when it is 0.
  - Anything else is a **finding**: all Go runs agree, all Rust runs agree,
    and they differ.
  - Writes `apicompare.md` and `apicompare.json`.
- **`ab_webui_smoke.cjs`** (Windows host, the repository's Playwright with
  `channel: chrome`). Playwright's own suite (internal/app/web_e2e) mocks
  every API route, so it cannot target a live daemon; this is the scripted
  smoke.
  - `run`:
    1. sign in with the token;
    2. open every sidebar page: the six core pages, plugins, diagnostics
       and the four plugin pages with their frames;
    3. sign out (with the confirmation).
  - It records every console error and warning, page error, failed request
    and response >= 400, with the step it came in, and per page what
    rendered (headings, rows, buttons, inputs, error notices, the frame's
    content) and a screenshot.
  - Two things are counted apart, not as failures:
    - Chrome's own `/favicon.ico` request (the panel declares none; both
      daemons answer 404);
    - a 401 for a plugin frame's poll that left after the sign-out click.
  - `compare A.json B.json`: the pages side by side.
- **`ab_riir_box.sh <stage> apidump [versions]`** (default `go rust go
  rust`: runs go-1, rust-1, go-2, rust-2): prepare once, one wrapper run
  per version, then `ab_apicompare.py`. Same lock, host checks and cleanup
  as the other modes, plus socat relays and the `ui-*` files.

**How to run**:

1. Stage what §6 lists in /var/tmp/veer-ab-stage, plus ab_apicompare.py
   and startup_driver.py.
2. Run as root, detached:
   `cd /var/tmp/veer-ab-stage && AB_UI_WAIT=1200 setsid nohup sh ab_riir_box.sh /var/tmp/veer-ab-stage apidump > runner-5e.log 2>&1 < /dev/null &`.
3. For the WebUI, on the Windows host, for each of go-1 and rust-1:
   - wait for `ui-ready-<run>` in the stage (it names the socket);
   - `ssh -N -L 127.0.0.1:18080:<socket> root@<box> &`;
   - from the repository:
     `AB_UI_TOKEN=<TOKEN of ab_riir.py> VEER_PLAYWRIGHT_CHANNEL=chrome node crates/veer-app/tests/gocompat/ab_webui_smoke.cjs run --url http://127.0.0.1:18080 --label <run> --out <dir>`;
   - stop the forward and write the smoke's last line to `ui-done-<run>`.
   Then `node .../ab_webui_smoke.cjs compare <dir>/go-1.json <dir>/rust-1.json`.
   (scratchpad g5e/run.sh `ui` does these steps.)
4. A run of four takes about 7 min, plus about 1.5 min per WebUI smoke.
   Fetch `results-<date>.tgz`, then clean up as in §6.
   `ab_apicompare.py` also runs locally on fetched results; several
   result directories pool their runs as controls.

**Runs** (07:01-07:43 local time; box as in §6):
- Five runner runs of `go rust go rust`: 10 dumps of each version, every
  one on a fresh copy of the same prepared install.
- The tables come from the last run (go-1 against rust-1), with the other
  nine runs of each version as controls.
- The tool grew between the runs: the health evidence from the second, the
  followed redirects and plugin asset scripts from the fourth and fifth.
  An entry is compared only where both runs have it.
- WebUI smokes in the second and third runs. The first run's Go smoke used
  a script that did not confirm the sign-out and counted a hidden frame;
  both are fixed.
- Every dump converged by itself (readyz 16.4-17.6 s).
- Each daemon log had the 2 known startup error lines (§6) and no panic.
- Stop took 0.9-1.3 s with nothing left in the cgroup.

**API** (191 requests per run, plus the 2 health-probe entries):

| group | entries | equal | deviation | run-dependent | finding |
|---|---|---|---|---|---|
| auth (no credentials, token only) | 8 | 8 | 0 | 0 | 0 |
| core (panel and plugin manager GETs) | 42 | 38 | 0 | 4 | 0 |
| plugin firewall: state, logs, packages, resources | 14 | 13 | 0 | 1 | 0 |
| ... actions (status, interfaces, check, bans, events) | 5 | 4 | 0 | 1 | 0 |
| plugin lan_core | 14 | 11 | 0 | 3 | 0 |
| ... actions (traffic_stats) | 1 | 0 | 0 | 1 | 0 |
| plugin vpn_core | 19 | 8 | 0 | 11 | 0 |
| ... actions (health_status, upstream_interfaces, inspect, core_form, core_logs, core_status) | 19 | 14 | 0 | 5 | 0 |
| plugin wan_core | 22 | 7 | 0 | 15 | 0 |
| plugin UI assets (all four) | 13 | 13 | 0 | 0 | 0 |
| static (the panel's files) | 25 | 25 | 0 | 0 | 0 |
| probes (§5.1, 404 paths) | 9 | 7 | 2 | 0 | 0 |
| health probes (request heads, packet sizes) | 2 | 0 | 0 | 0 | 2 |
| **total** | **193** | **148** | **2** | **41** | **2** |

- **Deviations**: `/debug/pprof/` and `/debug/pprof/heap?debug=1` answer
  501 with the perf text. Go answers 200 with its index and a 3.6 MB heap
  profile. Without credentials both answer 401.
- **Run-dependent** (260 fields; every one also differs between two Go
  runs, except 5):
  - **Times** a run writes: `updated_at` of status records, leases and
    hook bindings (68), and `created_at` of the plugin audit entries (42).
  - **Counters** that move with the probes, keepalives and timers up to
    the dump:
    - plugin control health (calls, successes, which circuits exist);
    - the event bus (enqueued, delivered);
    - worker queue peaks;
    - WireGuard rx/tx bytes and packets and the handshake time;
    - bridge statistics, firewall hook metrics and drop counts.
  - **Randomly chosen values**: the source ports in the firewall's drop
    log, and the MACs of the links the plugins create in each run.
  - **vpn_core's last log line**: the startup error of §6, whose text
    varies.
  - **Rust only, Go stable (4)**: the circuits of lan_core's control
    health. See finding 3.
  - **Rule (1)**: `last_maintain_ms` of the tc engine, a duration (phase 3
    masks `*_ms`). Go omits it when it is 0. Rust reports 1 ms in all 10
    runs and Go under 1 ms in all 10: a timing, not an output, noted for
    5c.

**Findings**:

1. **The plugin host's HTTP client sends other request headers**
   (`net.http.request`, here vpn_core's health probes).
   - The request head the health server got:
     - Go: `Host`, `User-Agent: Go-http-client/1.1`, `Accept-Encoding:
       gzip`, `Connection: close`;
     - Rust: `host`, `user-agent: Go-http-client/1.1`, `connection: close`.
     So Rust has lower-case names and no Accept-Encoding.
   - The client's payload in the trace is 116 bytes in Go and 93 in Rust,
     on all five probe paths (`outside` for sing-box, `wgp1`-`wgp4`), in
     every run.
   - The same bytes show in vpn_core inspect: WireGuard tx 804 against 788
     bytes in runs with the same number of probes (the 16-byte padding
     step of the 23-byte header).
   - plugin_control_client.rs lists the missing gzip request as a Go
     deviation ("bodies are the same"); the header case is not listed.
     Neither is in §5.1.
   - HTTP header names are case-insensitive, so a conforming server sees
     the same request. A server that compresses only when asked sends
     Rust an uncompressed body.
   - **Resolved** (coordinator):
     - Header names: fixed. The HTTP/1 client now writes them title-case
       as Go canonicalizes them (`title_case_headers`,
       plugin_control_client/http.rs). The test
       `default_broker_http_writes_canonical_header_names` reads the head
       on the wire; it fails without the fix.
     - gzip: kept as a deviation, now in RIIR.md §5.1. The plugin gets the
       same body either way.
     - ab_apicompare.py classifies exactly that as the deviation: Go's
       extra `Accept-Encoding: gzip` line and 116 against 93 payload
       bytes. Any other difference in the probe request stays a finding.
     - Not yet seen on the box: the next box run with the final candidate
       (after the allocator decision) confirms it.
2. **Go d136a63 crashes on `veer tls fingerprint -h` and `veer tls
   regenerate -h`.**
   - Go prints the usage, then `panic: runtime error: invalid memory
     address or nil pointer dereference` and exits 2.
   - Rust prints the same usage and exits 0, like every other `-h` (Go
     included).
   - This is a Go bug, not a Rust regression. It is now listed in RIIR.md
     §5.1.
3. **lan_core sees fewer `net.offload` events in Rust** (intermittent;
   classified "Rust only" by the tool; the counts are from all 20 dumps).
   - Runs whose lan_core had no `event:net.offload:lan_net` call by the
     dump: Rust 5 of 10, Go 0 of 10.
   - wan_core's `event:net.offload:wan_net` was missing in 2 of 10 Rust
     runs and 1 of 10 Go runs.
   - Events lan_core's `net` subscription got: 16 in 7 of 10 Go runs, but
     in only 2 of 10 Rust runs; 15 otherwise.
   - Every event enqueued was delivered: nothing dropped, rejected or in
     error.
   - In the Rust runs without an offload event, lan_core's `net.link`
     calls are 6 against 4-5.
   - Everything converged, and the WebUI renders the same.
   - **Explained** (coordinator, from the same 20 dumps): **not a Rust
     difference**.
     - A circuit counts handler calls, not events. The worker hands a
       plugin its queued events in batches. An offload event that arrives
       together with link events is handled in a `net.link` call, so no
       offload circuit appears. That is why its absence goes with 6
       `net.link` calls.
     - The missing event is a neighbour event, not an offload event. In
       all 20 runs, 16 events go with two `net.neigh` calls and 15 with
       one.
     - **Timing**: the 15th event comes 31 s before the dump in every run.
       The 16th, when there is one, comes 3-11 s before it, 20-28 s after
       the 15th. That fits a neighbour going from REACHABLE to STALE: the
       kernel draws that time at random between 15 and 45 s.
     - Whether the dump comes before or after that transition is the
       kernel's random draw against a fixed dump time. It happens in both
       versions: Go had 15 events in 3 of 10 runs. 7 of 10 against 2 of 10
       is within chance for 10 runs (Fisher's exact test, p ≈ 0.07).
     - Startup order is the same in both: the rule and offload monitors
       start in `start_kernel_netlink_monitor` at the end of the process
       manager's setup, as in Go's `startKernelNetlinkMonitor`, before
       any plugin starts.
     - No change.
4. **§5.1 is out of date on static files.** The candidate's file server
   is a full port of Go's: `GET /js/` lists the directory and `POST /`
   returns the page, the same as Go. No difference was found. RIIR.md
   §5.1 no longer lists it as a deviation, and ab_apicompare.py has no
   rule for it.

**CLI** (74 commands per run):

| phase | commands | equal | deviation | finding |
|---|---|---|---|---|
| daemon running: hot-restart check (text, --json), plugin preflight (both), kfuncs status (both), tls fingerprint (both), plugin restore --status | 9 | 9 | 0 | 0 |
| daemon stopped: the same 9 | 9 | 9 | 0 | 0 |
| static: version (text, --json, -h), help, -h, usage errors (`bogus`, `plugin`, `plugin bogus`, `kfuncs`, `hot-restart`, `tls`, `plugin repository` and their `bogus`), every subcommand's -h (24), plugin contract, plugin lint (json, text) and test on 4 plugins | 56 | 52 | 2 | 2 |

- Equal after normalization: the run directory, PIDs and durations in text.
  - `hot-restart check`: verdict `hot` (tc running daemon, every map ok)
    while running, `nothing` after the stop.
  - `plugin preflight`: ok for the four plugins with the worker.
  - `kfuncs status`: support yes, module not installed.
  - `tls fingerprint`: the same "does not exist yet" error, exit 1.
  - Also equal: every exit code and usage text but the two of finding 2,
    and `plugin contract`, lint and test output byte for byte.
- Deviations:
  - `version`: the `rust:` line;
  - `version --json`: `go_version` is `rust1.100.0`. The version line,
    revision, commit time, build id, module version and `modified` differ
    by build identity.
- Findings: `tls fingerprint -h` and `tls regenerate -h` (finding 2).

**WebUI** (scripted smoke, Chrome through Playwright, 1440x1000, en-US):

| | Go | Rust |
|---|---|---|
| sign-in (token), sign-out (confirmed) | ok, ok | ok, ok |
| pages rendered (6 core, plugins, diagnostics, 4 plugin pages with frames) | 12 of 12 | 12 of 12 |
| same structure per page (headings, rows, buttons, inputs, frame content) | - | 12 of 12 same as Go |
| console errors / page errors / failed requests / responses >= 400 | 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 |
| counted apart: Chrome's `/favicon.ico` 404 | 1 | 1 |
| counted apart: 401 for a frame poll after sign-out (health_status, traffic_stats) | 1-2 | 2 |
| requests | 133-135 | 132-133 |

Both versions are the same in both passes (second and third runner runs).

**Verdict for part 1**:
- The WebUI passes.
- The API and the CLI are equal but for the §5.1 deviations and
  run-dependent values, except findings 1-3:
  - Finding 1: header case fixed; gzip documented in §5.1.
  - Finding 2: Go's bug, documented in §5.1.
  - Finding 3: kernel timing, the same in Go.
- **Part 1 passes.** The header fix is still to be seen on the box: the
  next apidump with the final candidate checks it.

**Box state**:
- Around every wrapper run and at the end of each runner run, the host was
  unchanged: links lo and ens18, one default route, three rules, no named
  namespace.
- Afterwards there was:
  - no veer-ab unit;
  - no Veer, worker, keeper, sing-box, iperf3, socat or tcpdump process;
  - no /tmp/veer-*, /dev/shm/bpffs-* or new /var/tmp/veer-* entry.
- /var/tmp/veer-ab-stage keeps the inputs, with veer-rust.tar.gz now the
  p5/rust-fix candidate. 5e's results and logs were removed from it.

The results are in scratchpad g5e/out (`results-*.tgz`, r1-r5) and
g5e/ui-r1..r3 (the smoke JSON and screenshots), not in the repository.
The final comparison:
`python3 ab_apicompare.py r5/... r4/... r3/... r2/... r1/...` (12 s
locally).

## 10. 5e (part 2): the soaks (2026-12-01)

**Note (§11)**: the Rust packages of §6-§10 are GitHub Release builds
made with zig 0.17.1 (CI installed the latest ziglang). From zig 0.16
zig's C library supplies Zig's SmpAllocator as malloc, not musl's
mallocng, so where these sections say "musl's malloc" of a CI package,
the allocator was SmpAllocator. Only the local builds named in §10
(veer-heap-musl, veer-musl-nothp) ran mallocng.

Part 2 is the stability half of 5e: TestDaemonChurnSoak with 30 cycles and
a one-hour soak on the 5a workload, both daemons, plus a recheck of part
1's finding 1 (the plugin HTTP client's request head) with the final
candidate.

**Inputs**:
- Go: the §6 package (`veer d136a63c8043`).
- Rust for the recheck (step 1): GitHub's Release workflow package of
  riir f011c9f (the netlink fix of §8, the 5b fix of §7, the plugin HTTP
  header fix of §9; musl's malloc): veer-linux-amd64.tar.gz sha256
  598750f8...fda34, as its sha256sums.txt says, the same on the box after
  the copy; `veer f011c9fad323`, binary 29.2 MB.
- Rust for the soaks (steps 2 and 3): the Release workflow package of riir
  4b67ed5 ("perf(riir): mimalloc for the daemon, tuned, with THP off"):
  mimalloc is the global allocator with purge_delay 0 and
  page_full_retain 0 set in main; the daemon turns transparent huge pages
  off for itself (PR_SET_THP_DISABLE), and the embedded plugin worker and
  the process keeper clear that flag at start. veer-linux-amd64.tar.gz
  sha256 7196fc80...deb2, 19,581,109 bytes, the same on the box; `veer
  4b67ed5f3b2a`, binary 29.3 MB.
- Plugins and sing-box as in §6.
- The Go black-box driver: go_driver_build.sh on this tree (f011c9f; its Go
  sources are riir-go-baseline's) with blackbox_driver.patch, GOOS=linux,
  GOTOOLCHAIN=go1.26.11; driver.test sha256 9cde5f71...6f7e, 82.0 MB.
- Box as in §6 (Debian 12, 6.12.117 cloud kernel, 4 vCPU, 967 MB).

**The input change.** The allocator was decided while the soaks ran
(mimalloc, §8 option 2 with THP off for the daemon only), so the
Rust runs of steps 2 and 3 were done again with 4b67ed5, after every Go
run: the alternation became Go, Go, Rust, Rust (and the Go soak, then the
Rust soak, in two runner runs with a prepare each). **The Rust memory
figures of the judged runs are for mimalloc** (purge_delay 0,
page_full_retain 0, THP disabled for the daemon, re-enabled for its
workers and keeper). The f011c9f churn and soak runs made before the
change are kept as musl context at the end of this section. Descriptors,
threads and failed requests do not depend on the allocator.

**Tools** (crates/veer-app/tests/gocompat/):

- **`churn_soak_sampler.py`**, new: a resource sampler for
  TestDaemonChurnSoak, which checks descriptors itself, only logs threads
  and does not look at memory.
  - It is blackbox_run.sh's observer for the churn group
    (`BLACKBOX_OBSERVER="python3 -I churn_soak_sampler.py"`), so it starts
    with the test inside the group's namespace and ends when blackbox_run.sh
    writes its stop file (or after `CHURN_SAMPLER_MAX_S`, 3600 s).
  - Every second, for each daemon the test runs (its copy of
    FORWARD_PERF_BINARY, `.../forward --config ...`): PID, VmRSS, RssAnon,
    RssFile, VmHWM, Pss, Pss_Anon, LazyFree, THP_enabled, the descriptor
    and thread counts and the CPU ticks.
  - Every 0.25 s the new lines of the test's `-test.v` log, timed as they
    appear: the hot-restart shutdowns, the leak phase's `baseline:` and
    `after N cycles:` samples, the poller's results and the verdict.
  - At the test's two leak-phase samples (the daemon settled): the
    daemon's descriptors by kind (socket, pipe, anon_inode:[...], paths)
    and its mappings by kind (anonymous, [heap], [stack], files: count,
    Rss, Anonymous, LazyFree), with the raw fd list and smaps. The test
    stops its daemon within a fraction of a second of its "after" sample,
    so a snapshot is also taken every 2 s and the latest one (at most 6 s
    old, from the settle) stands in when the daemon is gone.
  - Its summary per run: the daemon PIDs, the test's own numbers, the
    sampler's nearest samples at the start and end of the leak phase and
    its settled values there (the medians of the 8 s before each of the
    test's samples: the churn swings the memory widely in between, Go's
    heap by 40 MB within a cycle), the minimum, maximum and least-squares
    slope over the leak phase, the descriptor and mapping kinds that
    changed, the shutdown times and the poller's failed and slow
    requests. `churn_soak_sampler.py summary <results>` puts the runs
    side by side.
- **`ab_riir_box.sh <stage> churn [versions]`** (default `go rust go rust`):
  for each version, blackbox_run.sh's churn group with the Go driver and
  FORWARD_PERF_BINARY = that version's veer, `AB_CHURN_RESTART_CYCLES` and
  `AB_CHURN_LEAK_CYCLES` (default 30 and 30), the sampler as observer;
  the host state around each run, /tmp/fwenat-* leftovers checked; then
  the summary. Same lock, checks and cleanup as the other modes (the run's
  netns_wrap.sh takes no second lock). The stage also needs driver.test.gz
  and churn-tree.tgz (go.mod and internal/app/ebpf with the two built
  objects: the test checks that they exist and are newer than their
  sources), and blackbox_run.sh, bridge_mac_pin.sh and
  churn_soak_sampler.py next to the runner.
- **`ab_riir.py soak VERSION TAG`**, new (one wrapper run), on a fresh copy
  of the prepared install, VERSION started and converged as in a run:
  - for `AB_SOAK_S` (3600) s:
    - the long TCP streams through the 7080 forward and the egress NAT;
    - API polling: about one request a second (`AB_SOAK_POLL_S`), each on
      its own connection with no retry, round robin over
      /api/kernel/runtime, /api/plugins, /api/rules, /api/egress-nats,
      /api/interfaces, /api/stats/current-conns and the four plugins'
      state; every answer recorded (time, status, latency);
    - every 60 s (`AB_SOAK_CHURN_S`) a rule churn: create a forward
      (wan:7100-7149), disable it, enable it, delete it, 2 s apart, with
      the calls prepare and the reconcile measure use;
    - every 300 s (`AB_SOAK_FLAP_S`, from 150 s) a WAN link flap as a run's,
      then the convergence checks;
    - every 900 s (`AB_SOAK_RESTART_S`) a hot restart to the same version
      as 5b's hand-over does it (`hot-restart check`, `install -m 755`, the
      marker, `systemctl restart`, /readyz, convergence), with the
      streams' gaps across it, the processes kept or replaced per role,
      and the adopted, cold, error and panic lines of its log segment;
    - with the defaults no two events fall on the same second (churn at
      20 + 60k s, flaps at 150 + 300k, hot restarts at 900k);
    - every 10 s (`AB_SOAK_SAMPLE_S`), per process of the service: role,
      PID, start time, CPU ticks, Rss, Pss, Pss_Anon, Anonymous, LazyFree
      and THP_enabled (both added for the Rust 4b67ed5 soak), descriptors,
      threads; and the daemon's PID.
  - At the end: a run's convergence checks, a state snapshot, the daemon
    log scanned (whole and per daemon PID), stop and cleanup.
  - Results: soak-VERSION-TAG.json, and the requests, samples and churn
    calls as .jsonl.gz.
  - The analysis cuts the samples into one segment per daemon PID (between
    hot restarts), from `AB_SOAK_WARMUP_S` (600) s after the start and
    `AB_SOAK_SEGMENT_SETTLE_S` (60) s after each hand-over window (the new
    worker doubles its descriptors and threads in its first seconds);
    samples taken during a hot restart are left out. Per segment and
    role: the first and last sample, end - start, the least-squares slope
    per hour, the mean and the CPU. A request is inside a hand-over
    window when it overlaps the time from `systemctl restart` to /readyz
    200.
- **`ab_riir.py soak-summary`**: the versions side by side (the analysis
  is computed again from the saved samples), with verdicts for
  `AB_SOAK_CANDIDATE` (default rust) against go: failed requests outside
  and inside the hand-over windows; latencies;
  the churn; the flaps; per hot restart the check verdict, times, log
  lines, process fates and stream gaps; THP_enabled per role; and per
  role and metric the segments' end - start and slope, judged by the §3
  rule with the segments as rounds (Rust's median no more than the larger
  of 5 % and Go's spread above Go's median).
- **`ab_riir_box.sh <stage> soak [versions]`** (default `go rust`): prepare
  once, one soak per version, then soak-summary. The runner now also
  unpacks the version prepare uses (`AB_PREPARE_VERSION`, go) when it is
  not among the versions run (a `soak rust` run failed at prepare without
  it).

**How to run**:

1. Stage what §6 lists in /var/tmp/veer-ab-stage (the candidate as
   veer-rust.tar.gz, size and sha256 checked on the box), plus
   ab_apicompare.py and startup_driver.py (§9), blackbox_run.sh,
   bridge_mac_pin.sh, churn_soak_sampler.py, driver.test.gz and
   churn-tree.tgz:
   - `GOOS=linux GOARCH=amd64 GOTOOLCHAIN=go1.26.11 sh
     crates/veer-app/tests/gocompat/go_driver_build.sh <dir>/driver.test`,
     then `gzip`;
   - churn-tree.tgz: `git archive HEAD go.mod internal/app/ebpf`, plus
     internal/app/ebpf/forward-tc-bpf.o and forward-xdp-bpf.o, touched
     after the sources.
2. As root, detached, one runner at a time (each holds the lock), e.g.
   `cd /var/tmp/veer-ab-stage && AB_UI_WAIT=0 setsid nohup sh ab_riir_box.sh /var/tmp/veer-ab-stage apidump > runner-apidump.log 2>&1 < /dev/null &`
   (about 5 min), then the same with `churn` (about 5.5 min per run;
   `AB_CHURN_RESTART_CYCLES=5 AB_CHURN_LEAK_CYCLES=120` about 9 min) and
   `soak` (about 62 min per version, plus prepare). A version list as the
   third argument (`churn "go go"`, `soak rust`) runs only those.
   scratchpad g5e2/run.sh (`upload`, `start MODE [versions]`, `poll`,
   `fetch`, `clean`, `state`) does these steps from the Windows host.
3. Fetch each `results-<date>.tgz`, then clean up as in §6. Locally:
   - the recheck against part 1's runs:
     `python3 ab_apicompare.py <new results> <the five §9 result dirs>`;
   - soaks of separate runner runs side by side: copy their
     `soak-<version>-<n>.json` and `-api/-samples/-calls.jsonl.gz` into
     one `<dir>/results` (rename a version to compare it as another, e.g.
     soak-rustmusl-1) and run `AB_DIR=<dir> AB_SOAK_CANDIDATE=<version>
     python3 ab_riir.py soak-summary` (on Windows through a wrapper that
     stubs ctypes.CDLL; scratchpad g5e2/selftest/run_summary.py);
   - churn runs side by side: `python3 churn_soak_sampler.py summary
     <dir with churn-<version>-<n>/>`.

**1. Recheck of part 1's finding 1** (08:57-09:02 local time; `apidump`,
`go rust go rust`, `AB_UI_WAIT=0`; box as in §6):
- `veer version`: `veer f011c9fad323` (29,185,440 bytes); every dump
  converged by itself (readyz 16.7-17.5 s), 2 known startup error lines
  (§6) in each log, no panic, stop 1.0-1.5 s with nothing left.
- The health servers' request heads, all 5 probe paths, all 4 runs:
  - Go: `Host`, `User-Agent: Go-http-client/1.1`, `Accept-Encoding: gzip`,
    `Connection: close`;
  - Rust: `Host`, `User-Agent: Go-http-client/1.1`, `Connection: close`.
  The names are title-case now, as Go writes them; the only difference is
  Go's gzip line, and the payload is 116 against 93 bytes. ab_apicompare.py
  classifies both as the §5.1 deviation.
- `ab_apicompare.py <new> <the five §9 result dirs>` (go-1 against
  rust-1; the other 11 runs of each version as controls, 10 of the Rust
  ones with part 1's candidate):

| | entries | equal | deviation | run-dependent | finding |
|---|---|---|---|---|---|
| API | 193 | 148 | 4 (pprof 2, health probes 2) | 41 | **0** |
| CLI | 74 | 70 | 4 (`version`, `version --json`, `tls fingerprint -h`, `tls regenerate -h`) | 0 | **0** |

- The runner's own comparison (the four new dumps only, no controls)
  reported 4 findings and `failed=1`; with the controls all four are
  run-dependent:
  - lan_core's event bus 16 against 15 events (part 1's finding 3: a
    neighbour's REACHABLE -> STALE timer, both versions);
  - vpn_core `inspect` WireGuard bytes, rx 652/684 against 588 and tx
    804/900 against 852. These come from a race at the end of each health
    probe's TCP connection: who sends the first FIN, the health server
    (which writes its log line between the response and the close) or the
    plugin host's client. When the client closes first it sends one more
    empty segment and receives one fewer: 64 bytes (one padded WireGuard
    payload) move from rx to tx. In the 20 dumps with packet traces the
    client closed first in 23 of 44 Rust probes and 6 of 44 Go probes
    (Go's 588/868 values), part 1's Rust candidate included. Rust's
    client closes sooner after a complete `Connection: close` body; that
    is timing, not a different request or answer.
- **The recheck passes**: finding 1 is resolved as the coordinator
  described (header case fixed, gzip a §5.1 deviation), 0 findings.

**2. TestDaemonChurnSoak, 30 restart and 30 leak cycles.** Go at
09:06-09:22 (results-20261201-090606, Go's two runs of that runner) and
Rust 4b67ed5 at 11:56-12:07 (results-20261201-115645), so Go, Go, Rust,
Rust (the input change). A third Go run (11:42, results-20261201-114254,
"go-3") has the descriptor and mapping snapshots the first two lack; it
is shown, and the judgement is given with and without it.

| Measure | go-1 | go-2 | go-3 | rust-1 | rust-2 |
|---|---|---|---|---|---|
| result, test time (s) | PASS 321.4 | PASS 318.7 | PASS 321.2 | PASS 303.9 | PASS 307.4 |
| hot-restart shutdowns (ms, 6 each) | 41, 41, 41, 3518, 62, 41 | 327, 41, 42, 3408, 41, 41 | 41, 42, 41, 3457, 42, 41 | 41, 62, 63, 3201, 41, 41 | 61, 63, 41, 3577, 41, 62 |
| leak phase (s) | 126 | 125 | 126 | 119 | 122 |
| descriptors, the test's samples: start -> end | 177 -> 181 (+4) | 178 -> 183 (+5) | 171 -> 182 (+11) | 155 -> 157 (+2) | 154 -> 159 (+5) |
| threads, the test's: start -> end (sampler's max) | 15 -> 36 (36) | 23 -> 31 (31) | 26 -> 31 (31) | 51 -> 55 (64) | 52 -> 55 (64) |
| VmRSS = Pss, settled, start -> end (MB) | 52.8 -> 55.4 (+2.6) | 54.5 -> 56.6 (+2.1) | 52.8 -> 55.2 (+2.4) | 58.8 -> 109.5 (**+50.7**) | 59.5 -> 111.6 (**+52.1**) |
| RssAnon, settled, start -> end (MB) | 20.5 -> 22.2 (+1.7) | 22.1 -> 23.6 (+1.5) | 20.5 -> 22.1 (+1.6) | 38.6 -> 89.2 (**+50.6**) | 39.3 -> 91.3 (**+52.1**) |
| VmRSS min / max in the leak phase (MB) | 51.8 / 93.8 | 53.3 / 96.1 | 52.4 / 92.3 | 64.8 / 132.8 | 65.6 / 126.3 |
| RssAnon slope over the leak phase (KB/min) | -1075 | -1104 | -1158 | +11403 | +12127 |
| LazyFree | - | - | 0 | 0 | 0 |
| daemon THP_enabled | - | - | - | 0 | 0 |
| daemon CPU over the leak phase (% of a core) | 42.6 | 42.4 | 43.2 | 37.7 | 39.8 |
| poller: requests, failed outside hot restarts | 9500, 0 | 9462, 0 | 9576, 0 | 8968, 0 | 8968, 0 |
| poller: slowest (s); requests of 3 s or more | 2.72; 0 | 2.64; 0 | 2.93; 0 | 2.54; 0 | 2.54; 0 |

"Settled" is the median of the sampler's values over the 8 s before each
of the test's two samples (the test settles for the drift check interval
plus 3 s first); in between, the churn swings the memory (Go's heap by 40
MB within a cycle).

- The test's own checks pass in all five runs: descriptor growth under
  12, no failed poll, no degraded engine, no log fault, no cold restart.
  The sampler saw one daemon at a time, 7 PIDs per run.
- **Shutdown**: the fourth hot restart of every run takes 3.2-3.6 s, the
  others 41-63 ms (one Go 327 ms). That restart follows cycle 19, which
  also turned the managed network off and on half a second before. Go
  and Rust alike, under the test's 5 s limit: a shared baseline.
- **Descriptors**: Rust +2 and +5, Go +4, +5 and +11. The snapshots show
  what moves: SQLite connections to forward.db (Go 16 -> 27, Rust 23 ->
  25 and 22 -> 27) and sockets (the poller's connections; their count at
  a sample depends on its timing), one bpf link replaced. No kind grows
  in Rust that does not in Go.
- **Threads**: Rust +3 and +4 (its blocking pool's threads come and go: up
  to 64), Go +5 to +21 (the runtime keeps the threads it started).
- **Memory** (mimalloc, purge_delay 0, page_full_retain 0, THP off for the
  daemon): see finding 1. Each Rust daemon of phase A goes from 13-20 MB
  of anonymous memory to 66-79 MB within its five cycles; the leak
  phase's daemon from 39 to about 90 MB within its first 45 s, then more
  slowly (RssAnon per 15 s, minimum / maximum, rust-1: 41/71, 72/90,
  91/106, 97/113, 88/113, 90/106, 82/102, 86/93 MB; the 120-cycle run of
  finding 1 shows it still rising after 8 minutes). Go's settled heap
  stays at 21-24 MB (VmRSS 55 MB, peaks 92-96 MB with its GC). LazyFree
  is 0: the memory is resident, not pages released lazily. The daemon's
  anonymous mappings grow from 224 to 242-245, their Rss from 42 to 89-93
  MB.

| §3 judgement | Go (go-1, go-2; go-3) | Rust | allowed (n = 2; with go-3) | verdict |
|---|---|---|---|---|
| descriptor growth | 4, 5; 11 | 2, 5 | 1; 7 | pass |
| thread growth | 21, 8; 5 | 4, 3 | 13; 16 | pass |
| RssAnon growth, settled (MB) | 1.67, 1.51; 1.55 | 50.6, 52.1 | 0.16; 0.16 | **fail** (finding 1) |
| VmRSS / Pss growth, settled (MB) | 2.61, 2.07; 2.43 | 50.7, 52.1 | 0.54; 0.54 | **fail** (finding 1) |
| VmRSS at the end of the leak phase (MB) | 55.4, 56.6; 55.2 | 109.5, 111.6 | 2.8 | **fail** (finding 1) |
| failed poll requests | 0, 0; 0 | 0, 0 | | pass |
| slowest poll request (s) | 2.72, 2.64; 2.93 | 2.54, 2.54 | | pass |
| slowest hot-restart shutdown (s) | 3.52, 3.41; 3.46 | 3.20, 3.58 | 0.17 | pass |

**3. The one-hour soak.** Go at 09:29-10:30 (results-20261201-092836),
Rust 4b67ed5 at 12:09-13:10 (results-20261201-120915), each after its
runner's prepare (by Go, the same workload; the WireGuard keys differ).
Both converged by themselves at the start (readyz 17.7 / 17.1 s,
converged 29.0 / 28.4 s). The table is `soak-summary` over the two
(segments: after the 600 s warm-up and 60 s after each hand-over; the
segment values are listed in order, and the §3 rule takes the four
segments as rounds).

| Measure | Go | Rust 4b67ed5 | Verdict |
|---|---|---|---|
| soak; events late by more than 1 s | 3600 s; 0 | 3600 s; 0 | |
| API requests; failed outside the hand-over windows | 3600; 0 | 3600; 0 | pass |
| ... failed inside the hand-over windows (per hot restart) | 32 (11, 11, 10) | 30 (10, 10, 10) | shared baseline |
| ... requests of 1 s or more | 0 | 0 | pass |
| ... latency outside the windows p50 / p95 / max (ms) | 5.62 / 69.3 / 164.8 | 4.38 / 53.4 / 92.9 | pass |
| ... /api/kernel/runtime p50 / p95 (ms) | 2.34 / 7.00 | 2.61 / 8.79 | **worse** (finding 3) |
| ... /api/plugins, /api/rules, /api/egress-nats p50 (ms) | 6.79, 1.43, 1.72 | 5.04, 1.25, 1.56 | pass |
| ... /api/interfaces, /api/stats/current-conns p50 (ms) | 3.79, 69.3 | 2.66, 53.4 | pass |
| ... plugin state (4 plugins) p50 (ms) | 6.2-6.6 | 4.6-5.0 | pass |
| rule churn: cycles; failed calls | 60; 0 | 60; 0 | pass |
| ... create / disable / enable / delete p50 (ms) | 67.3 / 64.4 / 63.0 / 62.6 | 54.4 / 51.9 / 53.1 / 51.9 | pass |
| WAN flaps: recovered (of 12); recovery (s) | 12; 18.4-18.5 | 12; 18.4 | pass |
| ... stream gaps per flap, max forward / NAT (ms) | 1054 / 1708 | 1051 / 1705 | pass |
| hot restarts: `hot-restart check` | hot, hot, hot | hot, hot, hot | pass |
| ... restart returned / readyz / converged (s) | 0.57, 0.25, 0.14 / 11.7, 11.4, 10.6 / 14.1, 13.8, 13.0 | 0.51, 0.19, 0.54 / 10.6, 10.3, 10.6 / 13.0, 12.7, 13.0 | pass |
| ... adopted / cold / error / panic lines (each) | 4 / 0 / 0 / 0 | 4 / 0 / 0 / 0 | pass |
| ... worker, keeper, sing-box | replaced, kept, kept (each) | replaced, kept, kept (each) | pass |
| ... the forward stream's gap across it (ms) | 3351, 3371, 3380 | 1693, 1686, 3351 | shared baseline (5b finding 2), not worse |
| ... the NAT stream's gap (ms) | under 150 | under 150 | pass |
| streams at the end: alive; longest gap (ms) | yes; 3380 / 1708 | yes; 3351 / 1705 | pass |
| converged at the end (s) | 2.42 | 2.40 | pass |
| THP_enabled (/proc status) | - | daemon 0 (4 PIDs); workers 1 (4), keeper 1, sing-box 1 | as expected |
| daemon log: error lines; panics | 2; 0 | 2; 0 | pass (the §6 startup lines) |
| stop (s); left in the cgroup | 1.18; none | 1.15; none | pass |
| daemon Rss = Pss, end - start per segment (MB) | 1.97, 2.08, 0.64, 4.40 | 0.20, 0.34, 2.73, 0.02 | pass (allowed +3.77) |
| ... slope per segment (MB/h) | 4.6, 11.9, 0.2, 4.9 | -0.2, 5.7, 22.8, 10.6 | pass (allowed +11.6) |
| ... mean per segment (MB) | 61.8, 63.9, 63.8, 63.7 | 54.7, 52.6, 52.6, 53.5 | |
| daemon Anonymous, end - start (MB); slope (MB/h) | 1.97, 1.65, 0.45, 3.96; 4.6, 9.6, -0.7, 3.5 | 0.20, 0.34, 2.73, 0.02; -0.2, 5.7, 22.8, 10.6 | pass; pass |
| ... mean per segment (MB) | 26.0, 28.3, 28.0, 28.0 | 31.2, 29.2, 29.1, 30.0 | |
| daemon descriptors, end - start; mean | 0, -1, -1, -1; 241-242 | 0, -1, -1, -1; 244-247 | pass |
| daemon threads, end - start; mean | 0, 0, 1, 1; 12-14 | 0, 1, 1, 1; 40-43 | pass |
| daemon CPU (% of a core, per segment) | 3.5-3.8 | 2.2-2.4 | |
| workers: Rss end - start (MB); descriptors, threads | 0.06-0.48; 0, 0 | 0.06-0.50; 0, 0 | pass |
| keeper: Rss, descriptors, threads | no growth | no growth | pass |
| sing-box: Rss end - start (MB) | 0.16, -4.38, -2.50, -0.37 | -0.34, 0.29, -0.07, 0.34 | pass |

- Every request that failed was refused while no daemon listened: a
  hot restart's new daemon opens its API about 10 s after `systemctl
  restart` (the last refusal 9.6-10.9 s after it, the first answer 10.6-
  11.9 s, /readyz 10.3-11.7 s), in Go and Rust alike. Outside those
  windows no request failed in either.
- The forward stream's stall across a hot restart is 5b's finding 2 (TCP
  retransmission steps: 1.7 or 3.4 s); Go stalled 3.4 s in all three,
  Rust 1.7, 1.7 and 3.4 s.
- The Rust soak's segments show no growth beyond Go's for any role or
  measure; the daemon stays at 52-55 MB (Go 62-64 MB) under the soak's
  light churn (one rule a minute, polling, flaps).
- Latencies: 360 requests per path, each on a new connection, one run per
  version (the §3 rule needs rounds; 5c measures API latency properly).
  Rust is faster on every path but /api/kernel/runtime (finding 3).

**Findings**:

1. **Rust 4b67ed5 (mimalloc): the daemon's memory grows under the churn
   soak's churn; Go's does not.** The test does not check memory, so it
   passes; the §3 comparison fails.
   - 30 leak cycles: anonymous memory, settled, 38.6 -> 89.2 and 39.3 ->
     91.3 MB (+50.6, +52.1) against Go's +1.5 to +1.7 (VmRSS at the end
     110-112 against 55-57 MB). Each phase-A daemon goes from 13-20 to
     66-79 MB within its five cycles.
   - 120 leak cycles (`AB_CHURN_RESTART_CYCLES=5 AB_CHURN_LEAK_CYCLES=120`,
     one run each, 11:31 Go and 13:11 Rust; results-20261201-113153 and
     -131113): Rust 35.3 -> 116.1 MB anonymous (VmRSS 55.5 -> 136.4,
     peak 154), Go 21.3 -> 24.3 (VmRSS 53.6 -> 57.7, peaks 97 with its
     GC). The minimum per 30 s keeps rising after the first jump: Rust
     39, 84, 81, 80, 97, 96, 96, 109, 103, 105, 96, 104, 93, 110, 115 MB;
     Go 20-24 throughout. So it is not only a high-water mark reached in
     the first cycles.
   - The memory is resident (LazyFree 0) and lives in the daemon's
     existing anonymous mappings: 224-225 of them at the baseline and
     240-245 at the end, their Rss 40-42 -> 89-117 MB. THP is off for the
     daemon (THP_enabled 0), so it is not huge pages either.
   - The one-hour soak, with lighter churn (one rule a minute, one
     request a second, a flap every 5 min), shows no growth: its segments
     pass against Go's. The churn soak adds what the soak lacks: guest
     taps deleted and created, extra bridge ports, the managed network
     toggled, kernel and user-space rules, and the panel poller's 19
     paths from 2 tabs every second (about 9000 requests in 5 min), with
     the blocking pool's threads coming and going (51-64).
   - musl's malloc (f011c9f, context below) grew under the same churn too,
     a quarter as fast in the churn test (+12 to +14 MB over 30 cycles)
     but also in the soak (10-13 MB per 15-minute segment, where mimalloc
     grows 0-3 MB).
   - Not done (no Rust change here, box time): which part of the churn
     drives it (the poller alone, or the link and rule churn alone),
     mimalloc's own statistics (`MIMALLOC_SHOW_STATS=1` at exit, or
     `mi_stats_print`), and a longer run to see whether it levels off.
2. **Shared baselines** (Go the same, not findings):
   - a hot restart's new daemon opens its API about 10 s after `systemctl
     restart`: the soak's poller had 10-11 refused requests per hot
     restart in both (Go 32, Rust 30 in all);
   - the port forward's TCP stream stalls 1.7 or 3.4 s across a hot
     restart (5b finding 2): Go 3.4 s three times, Rust 1.7, 1.7, 3.4 s;
   - the churn soak's fourth hot restart (right after the managed network
     was toggled) shuts down in 3.2-3.6 s, the others in about 41-63 ms.
3. **Rust 4b67ed5: /api/kernel/runtime p50 under the soak 2.61 against
   Go's 2.34 ms** (p95 8.79 against 7.00), one run each, 360 requests,
   every other path faster than Go's. This is the path §8 found 0.03-0.07
   ms slower in Rust (the blocking-pool hand-offs); here, with a new
   connection per request under the soak's load, the gap is 0.27 ms
   (musl's f011c9f had 1.92 ms in its soak). Not judged by §3 (n = 1); a
   case for 5c's method on the final candidate.
4. **The recheck passes** (finding 1 of part 1 resolved): only Go's
   `Accept-Encoding: gzip` line differs in the health probes' request
   heads. The WireGuard byte counters move with a TCP close race in both
   versions (above).

**Finding 1 investigated** (coordinator, 13:57-15:25, results in
scratchpad heapdiag/out):

- **Tools**:
  - A diagnostic build feature, `heap-stats` (veer_sys::alloc::heap_stats,
    never in a release): the global allocator counts live bytes and
    allocations, in total and per power-of-two size, and with
    `VEER_HEAP_STATS_DIR` set writes them every 5 s, with mimalloc's
    commit.
  - A second feature, `system-alloc`, built the same binary on musl's
    malloc (removed in 5e11326, where musl's malloc is the default
    again).
  - `ab_riir_box.sh churn` with `AB_HEAP_STATS=1` points the daemons at
    the run's results.
  - churn_soak_sampler.py now also records thread turnover: every thread
    ID seen, and new threads by name.
- **Runs**: TestDaemonChurnSoak with 5 restart cycles and 60 leak cycles,
  on the 4b67ed5 tree built with `heap-stats`, one run each:

| build | live Rust heap over the leak phase | daemon RssAnon, settled, leak phase |
|---|---|---|
| mimalloc (as 4b67ed5) | 3.6-4.2 MB, about 2,700 allocations, flat (16.8 MB during start-up) | 34.7 -> 93.7 MB (+59) |
| mimalloc, `MIMALLOC_PAGE_RECLAIM_ON_FREE=1` | the same | 33.2 -> 84.7 MB (+51) |
| mimalloc, `mi_collect(true)` every 5 s | the same | 34.4 -> 104.0 MB (+70) |
| musl's malloc, THP off | the same (3.4-4.1 MB) | 7.5 -> 9.9 MB (+2.4) |

- **So nothing in the daemon is kept**: its live heap is flat and the
  same with either allocator. The growth is mimalloc's.
  - The growth lies inside mimalloc's 1 GiB arena mapping, whose
    resident part went from 34.6 to 113 MB, under a few thousand live
    allocations.
  - Neither reclaiming abandoned pages on free nor a forced collect gives
    it back.
- **Thread turnover drives it**:
  - 612 thread IDs were seen in 250 s, with 57-66 threads alive at a time.
  - By name:
    - `veer-ra`, `veer-ra-rs` and `veer-dhcpv6`, 137 each: the managed
      network's IPv6 services, one set per bridge port, which start and
      stop with each guest port;
    - `veer-worker-reaper` and `veer-worker-conn`, 61 each: two per
      user-space worker;
    - the tokio blocking pool, 40;
    - `veer-dhcpv4`, 15.
  - That is about 110 KB resident for every thread that exited.
    mimalloc keeps per-thread heaps, and the pages of an exited thread's
    heap are not handed back. musl has none.
  - On a PVE host, guests that start and stop turn the same IPv6 service
    threads over, only more slowly.
- **musl's growth in the runs above (f011c9f) was transparent huge
  pages**: f011c9f ran with THP on (the box: `always`). With THP off, the
  same churn grows 2.4 MB in 60 cycles. **Withdrawn (§11)**: f011c9f is a
  CI build with SmpAllocator and the THP-off run a local build with
  mallocng, so the comparison changed the allocator, not only THP. The
  CI build with THP off (bbf0488) grew as much as f011c9f.
- **musl with THP off on the 5a workload**: one A/B round
  (AB_IDLE=300) and the API probe, 14:49-15:16, results-20261201-144923
  and -151230, candidate heapdiag/veer-musl-nothp.tar.gz (4b67ed5 tree,
  `--features system-alloc`):
  - daemon idle Pss 34.9 MB against Go's 64.1; Anonymous 10.9 against
    28.7;
  - total idle Pss 98.9 against 129.3;
  - every API and action latency at or below Go's, but **/api/kernel/runtime
    p50 0.54 against 0.46 ms** (p95 1.62 against 1.27): §8's musl gap;
  - n = 1, so it is not a §3 verdict.
- **The test's descriptor check** failed twice at 60 cycles (+15 and +32)
  and passed in the other runs. This is not a leak:
  - the baseline is sampled at a low (138-145) and the end at a high;
  - 120 cycles: 152 -> 159;
  - Go's baselines vary as much (171-178).
  - The gate runs 10 cycles.
- **Status: blocked on the allocator decision again.** The choice made
  for 4b67ed5 (mimalloc, THP off) rested on §8's data, which had neither
  a musl run with THP off nor the churn. The options:
  1. **musl's malloc with THP off for the daemon.** mimalloc is no longer
     the default; the THP prctl and the worker's reset stay.
     - Lowest memory, flat under churn.
     - /api/kernel/runtime p50 0.05-0.08 ms above Go's. Either accept
       that as a deviation, or fix the HTTP path: the two blocking-pool
       hand-offs and the per-response block musl maps.
  2. **Keep mimalloc and remove the thread turnover.**
     - The IPv6 port services and the worker connection and reaper
       threads move to reused threads; the blocking pool gets a long
       keep-alive.
     - Any per-event thread added later leaks again.
  - **Decided** (the user, 2026-12-01): option 1 (5e11326), with the HTTP
    path changed for the /api/kernel/runtime gap (bbf0488). The final
    candidate's runs are in §11.

**Verdict for part 2**:
- Recheck: passes.
- TestDaemonChurnSoak: passes for both (descriptors, threads, failed
  requests, shutdowns), except the daemon's memory growth with mimalloc
  (finding 1): **blocked on the allocator decision** (finding 1
  investigated above).
- One-hour soak: **passes** (no failed request outside the hand-over
  windows; the refusals inside them as Go's; no growth beyond Go's for any
  role). Its /api/kernel/runtime latency is finding 3 (one run, not
  judged).

**Context: the same runs with musl's malloc** (f011c9f, before the
allocator decision; not judged, kept as evidence for the allocator
question). The churn ran Go, Rust f011c9f, Go, Rust f011c9f at 09:06-09:27
(results-20261201-090606: go-1 and go-2 above are its Go runs), and the
one-hour soak Go, then Rust f011c9f at 09:28-11:30
(results-20261201-092836: its Go soak is the one in the table below).

| Measure | Go (the judged runs) | Rust f011c9f, musl |
|---|---|---|
| churn: result; descriptors; threads | PASS; +4, +5; +21, +8 | PASS 303.6 s, 305.3 s; +8, +6; +4, +3 |
| churn: RssAnon settled over the leak phase (MB) | 20.5 -> 22.2, 22.1 -> 23.6 | 14.2 -> 28.1 (+13.9), 15.1 -> 27.3 (+12.2) |
| churn: VmRSS settled at the end; maximum (MB) | 55.4, 56.6; 94-96 | 48.2, 47.5; 56-57 |
| churn: shutdowns, poller | as above | the same pattern (3.18-3.27 s at the 4th restart), 0 failed |
| soak: failed requests outside / inside the hand-over windows | 0 / 32 | 0 / 31 |
| soak: daemon Anonymous, end - start per segment (MB) | 1.97, 1.65, 0.45, 3.96 | 2.41, 9.88, 10.43, 12.65 |
| soak: daemon Anonymous, slope per segment (MB/h) | 4.6, 9.6, -0.7, 3.5 | 34.2, 36.6, 36.9, 54.4 |
| soak: daemon Rss, mean per segment (MB) | 61.8-63.9 | 45.8-56.5 |
| soak: everything else (latencies, churn, flaps, hot restarts, streams, workers, keeper, sing-box, descriptors, threads) | | as Go's, passes |

With musl the daemon's anonymous memory also climbs under churn, about a
quarter as fast as with mimalloc, from a lower floor: its RSS stays below
Go's through the whole soak, but grows within each daemon (10-13 MB per 15
min under the soak's light churn, so the §3 comparison of those segments
fails, where mimalloc's passes; per 15 s minima in the churn: 14.5, 19.2,
22.1, 23.5, 25.1, 26.1, 26.9, 27.7 MB, slowing down).

**Box state**:
- Around every wrapper run and at the end of each runner run, the host was
  unchanged: links lo and ens18, one default route, three rules, no named
  namespace; no /tmp/fwenat-* left by a churn run.
- Afterwards: no veer-ab unit; no Veer, worker, keeper, sing-box, iperf3,
  driver or test daemon process; no /tmp/veer-*, /dev/shm/bpffs-* or new
  /var/tmp/veer-* entry; /dev/shm empty.
- /var/tmp/veer-ab-stage keeps the inputs and the four harness files,
  with veer-rust.tar.gz now the 4b67ed5 candidate; part 2's results, logs,
  the driver and the churn tree were removed from it.
- Box time 08:43-13:20 (with two short tooling smoke runs at the start and
  the Rust reruns after the input change).

The results are in scratchpad g5e2/out, not in the repository:
results-20261201-085733 (recheck), -090606 (churn, Go and musl), -092836
(soak, Go and musl), -113153 and -131113 (120-cycle churn, Go and Rust),
-114254 (go-3), -115645 (churn, Rust), -120915 (soak, Rust); the combined
soak summary: g5e2/tmp/final (`soak-summary` over soak-go-1, soak-rust-1
and soak-rustmusl-1).

## 11. The final candidate (2026-12-01)

The allocator decision (§8, §10: musl's malloc, THP off for the daemon)
and the HTTP change for /api/kernel/runtime, judged by the full set: the
API probe, 5c's three rounds at `AB_IDLE=600`, TestDaemonChurnSoak 30/30
(Go, Rust, Go, Rust) and the one-hour soak against §10's Go soak. The
runner script (scratchpad heapdiag/final.sh) runs them one after another
under the lock.

**The HTTP change** (bbf0488): an API handler whose request has no body
still to read (and every HTTP/2 stream) runs in place on the connection's
tokio worker (`block_in_place`), which hands the worker's core to another
thread for the duration; a request whose body still streams from an
HTTP/1 connection keeps the blocking pool, since the connection task feeds
that body and would wait on itself. This removes the two blocking-pool
hand-offs per request that §8 found behind /api/kernel/runtime's gap.

### Run 1: bbf0488 (16:19-19:26)

Inputs: Go as in §6; Rust the Release workflow package of riir bbf0488
(veer-linux-amd64.tar.gz sha256 f69c9a16...a2b, `veer bbf04880dc33`,
binary 29.2 MB); plugins and sing-box as in §6.

| Stage | Result |
|---|---|
| API probe (results-20261201-161943) | Rust at or below Go on all four paths; /api/kernel/runtime p50 0.41 against 0.46 ms, p95 0.69 against 1.47 |
| 5c, 3 rounds (-162504) | 57 of 63 rows pass, among them /api/kernel/runtime p50 (0.45 against 0.52), every other API and action latency, CPU, the daemon's memory, WAN flaps (60 against 145 ms per flap). **Fail**: the managed process (sing-box) idle Pss 61.9 against 57.8 MB, Rss, Anonymous 16.4 against 11.1; at the load peak its Pss and Anonymous, and the total Anonymous (53.4 against 49.5) |
| churn 30/30 (-180330) | All four runs PASS (descriptors, threads, 0 failed requests, the same 3.5-3.7 s shutdown at the 4th restart). **The daemon's RssAnon over the leak phase: Rust +15.5 and +13.0 MB, Go +2.2 and +0.8** |
| soak, Rust (-182518), judged against §10's Go soak | 0 failed requests outside the hand-over windows, latencies at or below Go's, flaps, hot restarts, streams pass. **Fail: the daemon's Anonymous memory grows 7.7, 13.1, 9.1, 9.5 MB per segment** (Go 2.0, 1.6, 0.4, 4.0), as f011c9f's did in §10 |

So the daemon's growth that §10 put down to transparent huge pages was
still there with THP off (THPeligible 0 and AnonHugePages 0 in its smaps).

### Diagnosis

**The managed process.** sing-box is the same binary for both and runs
with the system's THP setting under both (THP_enabled 1: the keeper
clears the daemon's flag). Sampled during the Rust soak it had 8 MB of
AnonHugePages, four 2 MiB pages, in its Go heap and data segment; the
rounds' Anonymous gaps (6.7, 4.1, 4.1 MB) are about two to three such
pages. In a sampled extra round of each (scratchpad heapdiag/sbsample.sh
every 15 s, results-20261201-192728) neither sing-box got a huge page and
every memory row passed: managed Anonymous 9.7 against 10.3 MB. Whether
the kernel backs a fault with a huge page depends on the free memory at
that moment, so this row moves with the box, not with Veer. The A/B now
records AnonHugePages per role (`MEM_KEYS`), so the next rounds show it.

**The daemon's growth.** TestDaemonChurnSoak 30/30 with the counting
allocator (`--features heap-stats`, built locally), one run each, against
the CI package's runs above:

| build | the daemon's RssAnon over the leak phase | live heap |
|---|---|---|
| CI package bbf0488 (zig 0.17.1) | 13.2 -> 28.7 MB (+15.5); 13.5 -> 26.6 (+13.0) | (not counted) |
| local bbf0488, heap-stats (zig 0.15.2) | 8.8 -> 11.6 (+2.8) | median 4.2 MB, 3.0 at the start, 3.8 at the end |
| local bbf0488 without `block_in_place`, heap-stats | 7.4 -> 9.2 (+1.8) | median 3.9, end 3.4 |
| local bbf0488 with `veer_kfuncs` (as release.sh builds), heap-stats | 7.8 -> 10.6 (+2.8) | median 4.0, end 3.5 |

- The live heap does not grow in any run (bursts to about 17 MB while a
  churn cycle runs, back to 3.5-4 MB), so the daemon keeps nothing; the
  growth is the allocator's, and only the CI package grows.
- `block_in_place` is not the cause: the thread turnover is the same
  without it (281 new tokio worker threads against 262 locally, 287 and
  293 in the CI runs), and so is the memory.
- The difference between the builds is zig. cargo-zigbuild links zig's C
  library into the static musl binary, and CI installed the latest
  ziglang (0.17.1). From zig 0.16, zig's C library no longer carries
  musl's src/malloc; lib/c/malloc.zig exports malloc and free over Zig's
  `std.heap.SmpAllocator`. Local builds use zig 0.15.2, with musl's
  mallocng. Every riir Release package from 471c3db on was built with
  zig 0.17.1.
- In the CI package's smaps the growth is anonymous mappings of 128 KB
  to 1 MB (27 -> 59) and smaller ones (46 -> 92), none of them thread
  stacks; mallocng's runs return them.
- The same holds for idle memory: the local mallocng build of §10 had a
  daemon Anonymous of 10.9 MB in its A/B round, the CI package 20-24.

**Fix** (361304f): CI installs ziglang 0.15.2 and cargo-zigbuild 0.24.1
(release, gates, the plugin CI template); bootstrap.sh already pinned zig
0.15.2. release.sh refuses any zig but 0.15.x, read in cargo-zigbuild's
own lookup order, so a release cannot change its allocator silently. THP
stays off for the daemon, as decided; with mallocng it is not needed
against growth, and costs nothing.

### Run 2: 361304f (20:30-23:37)

Inputs: Rust the Release workflow package of riir 361304f
(veer-linux-amd64.tar.gz sha256 0f5cbd60...0042, `veer 361304f1154d`,
built with zig 0.15.2: the gates' log shows `[OK] zig: 0.15.2`); Go,
plugins and sing-box as in run 1. The harness now records AnonHugePages
per role.

| Stage | Result |
|---|---|
| API probe (results-20261201-203049) | /api/rules 0.44 against 0.61 ms, /api/egress-nats 0.79 against 0.77, /api/plugins 6.08 against 6.28 (CPU per call 5.3 against 8.2 ms); /api/kernel/runtime p50 0.51 against 0.43 (run 1's package: 0.41 against 0.46) |
| 5c, 3 rounds (-203605) | 59 of 63 rows pass, among them /api/kernel/runtime p50 (0.50 against 0.49) and every daemon, worker, keeper and total memory row (daemon idle Anonymous 10.9 against 27.0 MB, total Pss 100.4 against 126.9). **Fail**: the managed process (sing-box) idle and load-peak Anonymous (12.65 against 9.94, 16.16 against 13.46 MB), its idle CPU (0.017 against 0.013 % of a core; run 1 had the same medians and passed on Go's spread of 0.004), and lan_core.traffic_stats p50 (6.59 against 5.93 ms; Rust's rounds 8.66, 6.59, 5.45) |
| churn 30/30 (-221428) | All four runs PASS (descriptors, threads, 0 failed requests, the 4th restart's 3.4-3.8 s shutdown). The daemon's RssAnon, settled, over the leak phase: Rust 7.9 -> 10.4 (+2.5) and 8.5 -> 10.8 (+2.2) MB, Go 20.8 -> 21.6 (+0.8) and 20.9 -> 22.3 (+1.5) |
| soak, Rust (-223626), judged against §10's Go soak | Every judged row passes: 0 failed requests outside the hand-over windows (32 inside, as Go's), rule churn, 12 flaps recovered, three hot restarts adopted 4/0/0/0, streams, the same two log error lines as Go's (vpn_core during a hand-over). The daemon's Anonymous memory grows 0.03, 1.1, 1.1, 0.8 MB per segment (Go 2.0, 1.6, 0.4, 4.0), its mean 10.5-11.0 MB (Go 26-28) |

What run 2 shows next to run 1:

- **The daemon's growth is gone.** In the soak it is within Go's, and in
  the churn it is a single step: the 60-cycle mallocng run of §10
  (results-20261201-142721) grew 2.4 MB, as much as the 30-cycle runs
  (2.2-2.8 MB, five runs), and ends at 10-11 MB, half of Go's start.
- **The managed process's rows are huge pages.** With AnonHugePages
  recorded, sing-box's Anonymous minus its huge pages is 9.9, 9.9, 9.4 MB
  under Go and 10.6, 4.7, 9.8 under Rust; the rounds in which neither got
  a huge page give 9.89 and 9.94 (Go) against 9.76 (Rust). Rust's
  sing-box got 6 and 8 MB of them in two rounds, Go's 2 MB in one. The
  binary and its THP setting are the same for both (THP_enabled 1); the
  idle CPU row is 2-3 clock ticks over 600 s.
- **The soak's API latencies were the box's.** Run 2's soak served every
  API path slower than every earlier soak: overall p50 7.8 ms against
  4.4-5.7, /api/plugins 12.9 against 5.0-6.8, the plugin state paths
  8-12 against 4.6-6.6, the whole hour through. A diagnosis an hour later
  (results-20261201-234345: soaks of 1200 s, 361304f then Go, with a
  read-only `perf stat` sampler, 20 s windows on the daemon and the worker
  in turn,
  scratchpad heapdiag/diag3.sh) gave the same package at or below Go on
  every path: overall p50 5.68 against 5.75 ms, /api/plugins 6.42
  against 6.89, the state paths 5.9-6.4 against 6.1-7.0, the daemon's CPU
  2.9 against 4.0 % of a core.
  - In the slow hour sing-box, the same binary idling in both, used
    0.023-0.032 % of a core per segment, against 0.014-0.022 in every
    other soak: the box ran slower then, for a process Veer does not
    touch.
  - mallocng gives memory back where Go keeps it: the Rust daemon took
    774 page faults and 38 mmap and 40 munmap calls a second, Go's 444
    faults and 42 madvise calls. That is well under a millisecond of CPU
    a second, and the Rust daemon's CPU in total (24.9 ms/s) stayed under
    Go's (37.1 ms/s).
  - The diagnosis's soaks are too short to judge memory (three judged
    segments of five minutes); their daemon Rss row reads +1.25 MB for
    Rust in one segment against -0.28 for Go. The one-hour soak above is
    the memory verdict.
- **The gates on 361304f** (Plugin release gates run 46643459920) passed
  on the second attempt. The first failed one test once:
  optional-kernel-module (ubuntu-24.04), VPN cores on the kfuncs path,
  TestVPNCoreLinuxIntegration/mihomo, where a TCP probe timed out (dial
  and the backend's accept both at 30 s) right after the step "ordinary
  NAT updates preserve adapter maps; injected map loss recovers". The
  sing-box subtest of the same run, the ubuntu-26.04 job and every earlier
  gate run on riir passed it. Not reproduced; recorded as intermittent,
  not as a proven flake.

### Follow-ups: 3 more rounds and a 90-cycle churn (2026-12-02 00:28-01:37)

Run 2 left two rows failing by the letter: lan_core.traffic_stats p50 and
the churn's RssAnon step. scratchpad heapdiag/diag4.sh ran 3 more rounds
of "go rust" with `AB_IDLE=120` (results-20261202-002839: the idle rows
are shorter than 5c's, the latencies the same) and TestDaemonChurnSoak
with 30 restart and 90 leak cycles, Go then Rust
(results-20261202-011857).

- **lan_core.traffic_stats p50 passes.** The new rounds: Go 6.25, 5.99,
  6.58 ms, Rust 6.28, 5.97, 5.29 (a pass on their own: 5.97 against
  6.25). With run 2's, six rounds each: Go's median 5.96 (spread 0.71),
  Rust's 6.13, inside the allowance. Run 2's first Rust round (p50 8.66,
  p95 20.1) was the outlier. Every other latency, CPU, daemon, worker,
  keeper and total memory row of the 3 rounds passes too; sing-box's
  memory is below.
- **The churn step stops.** Both runs PASS (descriptors, threads, 0
  failed requests; the poller saw 4 requests of 3 s under Go, none
  under Rust). The daemon's RssAnon, settled, over the 90-cycle leak phase:
  Rust 8.35 -> 11.37 MB (+3.02), Go 20.32 -> 23.90 (+3.58). The lowest
  RssAnon per 30 s window: Rust 8.8, 10.4, 11.0, then 11.1-11.4 MB for
  the last 4.5 minutes (about 65 cycles); Go 19.2 rising to 21.7 at the
  end. 30 cycles grew Rust 2.2-2.8 MB, 60 cycles 2.4, 90 cycles 3.0: the
  step is the allocator filling to its working set in the first 25 or so
  cycles, not a per-cycle cost. Threads end at 55 (63-64 at most), as in
  the 30-cycle runs (53-55, at most 62): the tokio pools' size. The
  forward.db descriptors end at 27 (30-cycle runs 19-26, Go 25-27).

### sing-box's huge pages (2026-12-02 01:40-02:30)

Across run 2 and the follow-ups, Rust's sing-box had 2 MiB pages in 4 of
6 rounds and Go's in 1, and Rust always ran second in a round. To tell
order from cause, scratchpad heapdiag/diag5.sh ran 3 rounds of "rust go"
(`AB_IDLE=120`, results-20261202-014020) with two read-only samplers:
every 2 s sing-box's Anonymous and AnonHugePages, MemFree and the free
blocks of 2 MiB and up (/proc/buddyinfo); every 5 s khugepaged's
counters and thp_fault_alloc / thp_collapse_alloc.

- Order is not it: Rust's sing-box got 2, 6 and 8 MB of huge pages
  running first, Go's none.
- They come at fault time, within 2 s of sing-box starting (the first
  sample already has them; thp_fault_alloc rises by 5 as one appears).
  khugepaged collapsed one page in the 50 minutes. The box runs THP
  `always` with defrag `madvise`, so a fault outside an madvised range
  gets a huge page only if a free 2 MiB block is there at that moment
  (one or two at any sample: the box has 1 GB).
- Whoever faults first with THP on takes them. Go's daemon (THP on,
  started before sing-box) had 2-4 MB of huge pages in 8 of its 9
  rounds (run 2, diag4, diag5), and in 7 of those 8 its sing-box got
  none. Rust's daemon runs with THP off (§10's decision), takes none, and
  its sing-box got 0-8 MB in 9 rounds (7 with some). Huge pages per
  service (daemon and sing-box): Go median 4 MB, Rust 6.
- The binary, its THP setting (THP_enabled 1 under both: the keeper
  clears the daemon's flag for what it starts, as Go's keeper leaves it)
  and its memory without huge pages are the same: in the rounds where
  neither sing-box got one, Go 9.73-10.20 MB (eight rounds, median 9.92,
  spread 0.47), Rust 9.76 and 10.34.

So the managed memory rows show where the system hands out its free
huge pages, which the daemon's THP-off decision moves from the daemon to
sing-box. Judged on sing-box's rounds without huge pages they pass; the
service's totals pass in every set (diag5: total Pss 101.5 against
129.4 MB, total Anonymous 27.9 against 42.7).

Two more rows failed by the letter in diag5's three rounds and pass on
the candidate's rounds pooled (run 2, diag4, diag5):

- sing-box's idle CPU (Rust 0.017, 0.008, 0.017 against 0.008, 0, 0.008:
  one or two clock ticks in 120 s). The six 120 s rounds each: Go median
  0.008 % of a core (spread 0.017), Rust 0.017, a pass; with run 2's
  600 s rounds, nine each, Go 0.012, Rust 0.017, a pass. Rust's sit at
  the top of Go's range: on the 600 s rounds of run 1, run 2 and §8's
  last set (same sing-box, three daemon packages) Go's median is 0.013,
  Rust's 0.017, about two ticks (20 ms) more in 10 minutes, and the
  1191 s diagnosis soaks give 26 ticks against 22. It does not follow
  sing-box's huge pages (Rust rounds without them read 0.017 and 0.018).
  Not explained; 0.004 % of a core.
- The worker's CPU per WAN flap (Rust 5.5, 19.5, 17.8 against 9.5, 12.0,
  8.6 ms). Over the nine rounds each: Go 12.0, Rust 13.3, spread 31.3, a
  pass (with run 1's rounds, 12 each: Go 13.0, Rust 12.7). The flap in
  total stays well under Go's (diag5 87.8 against 106.2 ms, the daemon
  55.7 against 82.7).

### Verdict on 361304f

| Group | Verdict |
|---|---|
| 5c resources and control plane | Pass. Pooled over the candidate's nine rounds (run 2, diag4, diag5), 61 of 63 rows pass; the two that do not are sing-box's idle and load-peak Anonymous memory (9.94 against 13.01, 13.11 against 16.14 MB), judged on its rounds without huge pages (above). Pooled medians: the daemon's idle Anonymous memory 10.9 against 28.9 MB, the service's total idle Pss 101.0 against 128.8 MB, /api/kernel/runtime p50 0.50 against 0.49 ms, CPU per WAN flap 86 against 115 ms |
| 5e churn | Pass. 30/30 four runs, 30/90 one run each: descriptors, threads and failed requests as Go's, the daemon's RssAnon a step that stops at about 11 MB (Go 21-24) |
| 5e soak | Pass. The one-hour soak's judged rows, and the latencies on the diagnosis soaks (the slow hour was the box's) |
| gates | Pass on the second attempt; one intermittent mihomo TCP probe timeout in the first (above) |

Left for phase 5 then: 5d (forwarding), done in §12. Not explained and not
blocking: sing-box's 0.004 % of a core.

## 12. 5d: forwarding (2026-12-02)

Inputs: the two release daemons of §11 (Go d136a63's package as in §6,
Rust 361304f's) and the riir-go-baseline driver (`app.test`,
go_driver_build.sh with blackbox_driver.patch) with its tree, the same
driver.test.gz and churn-tree.tgz as the churn runs.

Tooling: blackbox_run.sh's new `forward` group runs, inside netns_wrap.sh's
namespaces, port forward TCP bulk (16 x 1 GiB uploads), 1 KiB TCP echo
connections (100000; transparent and full NAT) and UDP 64 B (8 s), each
in userspace, tc and xdp, and egress NAT bulk (64 x 128 MiB),
connections and UDP in tc: the perf-vs-netfilter topology with ip_forward
on. kernel.bpf_stats_enabled is on for the pass and `bpftool prog show`
is sampled every second. `ab_riir_box.sh <stage> forward` runs
AB_FWD_ROUNDS of it alternating the daemons, and ab_forward.py judges
every rate, the userspace daemon's payload per CPU second and each BPF
program's ns per run (over the middle 60 % of its active samples) by §3.

### On the test box (02:54-03:39, results-20261202-025438)

5 rounds, Go then Rust in each, on the test box (4 cores, 967 MB, Debian
6.12.117 cloud kernel; scratchpad heapdiag/fwd.sh). Every run passed, the
host state unchanged. **All 33 rows pass.**

| scenario | mode | Go median | Rust median | Go spread |
|---|---|---|---|---|
| port forward bulk (MiB/s) | userspace | 3018 | 3060 | 303 |
| | tc | 4241 | 4355 | 702 |
| | xdp | 645 | 668 | 104 |
| port forward 1 KiB conns (/s) | userspace | 5259 | 5226 | 378 |
| | tc | 11200 | 10810 | 911 |
| | xdp | 10820 | 11020 | 1400 |
| full NAT 1 KiB conns (/s) | userspace | 5421 | 5811 | 177 |
| | tc | 10840 | 10570 | 395 |
| | xdp | 10620 | 10610 | 747 |
| port forward UDP (pps) | userspace | 29590 | 33730 | 3090 |
| | tc | 83410 | 83290 | 11600 |
| | xdp | 79170 | 81120 | 9840 |
| egress NAT bulk (MiB/s) | tc | 2278 | 2276 | 260 |
| egress NAT 1 KiB conns (/s) | tc | 10640 | 10530 | 654 |
| egress NAT UDP (pps) | tc | 81360 | 82150 | 6790 |

- The userspace forwarder, the daemon's own code: the same rate or higher
  (UDP +14 %, full-NAT connections +7 %) for less CPU: payload per CPU
  second bulk 4323 against 3715 MiB, UDP 1.77 against 1.36, full-NAT
  connections 4.12 against 3.45, connections 3.43 against 3.34.
- tc and xdp: the rates within 4 % of Go's (the box swings 8-17 %
  between rounds), and the BPF time per run within 4 % on every program
  sampled: port forward connections forward_ingress 1833 against 1813 ns,
  reply_ingress 1422 against 1390, forward_xdp 1219 against 1260; full NAT
  forward_ingress_dispatch 2676 against 2661, reply 1848 against 1924,
  forward_xdp 1862 against 1815; UDP forward_ingress 1230 against 1188,
  reply 501 against 490, forward_xdp 714 against 705; egress NAT
  connections 2680 against 2687 and 1870 against 1835, UDP 607 against 601
  and 497 against 515; bulk forward_xdp 681 against 683. The objects are
  the same, so this is the attach and map setup matching.
- Not sampled: the TC programs in the two bulk scenarios (GRO makes their
  runs few and the tc bulk runs last about 4 s, under the 5 active
  samples the judgement needs). xdp bulk on veth is slow for both alike
  (645 against 668 MiB/s), a property of the topology.

### The release gate's perf group on the test box (05:01-06:47)

Phase 4 expected the perf group to need more than the box's 1 GB; it
does not (the box as above). The group, `blackbox_box.sh run <work>
<bin> "go rust" perf` (TestDataplanePerfMatrix's 7 TC plugin pairs, 3
rounds each, values in perf-tc.status; TestFirewallPluginThroughput
with the gate's minimum ratios; the SYN and established floods), ran
from the riir-go-baseline driver and its tree (blackbox_build.sh, the
plugins' native libraries built for x86_64 gnu and musl) against the
two release daemons, Go's whole group first, then Rust's (scratchpad
perfgrp/perfgrp.sh). The host state was unchanged after the run.

First pass (05:01-06:07): Go passed everything. Rust passed the TC
pairs' gate ratios and both floods, and failed one gate ratio:
TestFirewallPluginThroughput's tcp_native_protected_vs_noop, median
0.856 against the minimum 0.88 (rounds 0.856, 0.943, 0.840; Go 0.959,
0.996, 0.972). Rust's absolute TC rates were 5.3 % lower pooled
(216.4 against 228.6 MiB/s, 42 samples each), the no-plugin baseline
included (221.4 against 235.2). Both measures were rerun alternating the
daemons, since Go's group ran entirely before Rust's:

- **Firewall (06:10-06:39):** tcp_native_protected_vs_noop and
  tcp_native_unprotected_vs_noop alone (VEER_FIREWALL_PERF_CASES),
  5 rounds per run, two runs per daemon in the order go, rust / rust,
  go, with kernel.bpf_stats_enabled on and `bpftool prog show` sampled
  every second and `bpftool map show` every 10 s.

  | case | Go runs | Rust runs | Go median of 10 pairs | Rust median of 10 pairs |
  |---|---|---|---|---|
  | protected vs noop | 0.861, 0.868 | 0.938, 0.929 | 0.865 | 0.934 |
  | unprotected vs noop | 0.905, 0.967 | 1.000, 0.954 | 0.911 | 0.977 |

  The firewall's XDP program (veer_xdp_plugin_dispatch) costs the same
  per run under both daemons: protected 448 and 449 ns under Go against
  446 and 448 under Rust, unprotected 220 and 224 against 217 and 217;
  the noop program 59-60 ns under both. The firewall's 24 maps are
  created alike (type, flags, key and value size, max_entries). The
  case swings with the box (single pairs 0.83-0.99 for both): the first
  pass was a low draw, and Go falls under the 0.88 gate minimum on this
  box too (both rerun runs). **Pass.**
- **TC (06:39-06:47):** the perf group's TC sample (64 echo connections
  of 1 MiB, 6 s steady) without plugins and with one noop plugin, 8
  iterations alternating the daemons.

  | sample | Go median (range) | Rust median (range) | delta | allowed |
  |---|---|---|---|---|
  | no plugins | 224.3 (211.1-235.4) | 225.3 (220.8-238.6) | +0.5 % | 24.4 |
  | one noop plugin | 217.1 (211.4-224.0) | 209.6 (189.4-222.5) | -3.4 % | 12.7 |

  The first pass's offset came from the order. **Pass.** (The rerun
  also tried to sample the daemon's CPU by process name and found no
  process: the test starts the daemon under another name. 5c measured
  the daemon's CPU.)
- **Floods (first pass):** the same or better under Rust. SYN flood, xdp
  generator to the forwarded port: native XDP drops 1.80 M against 1.75 M
  pps at 536 against 600 busy ns per packet; the tc fallback drops
  1.01 M against 1.00 M at 994 against 1088 ns; packet generator native
  XDP 352 k against 335 k pps. Established flood: fw_ct delivers 769 k
  against 761 k pps (xdp generator) and 204.5 k against 203.6 k (packet
  generator); fw_ct_new drops every packet under both.
- The rest of TestFirewallPluginThroughput's first pass is within the
  box's swing: tcp_tc_unprotected 1.034 against 0.975, tcp_tc_protected
  1.125 against 1.074, tcp_generic_unprotected 0.635 against 0.529, the
  UDP cases 0.98-1.01 against 0.97-1.03.

**5d passes on 361304f.** Left from the gates' coverage for a PVE test
VM: only the bootstrap from source (phase6.md step 1).
