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

## 8. 5c (part): the A/B rounds on the 5a workload (2026-12-01)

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
