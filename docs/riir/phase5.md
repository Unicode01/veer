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
