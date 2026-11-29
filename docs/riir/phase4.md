# Phase 4 — integration and the kernel matrix

Exit condition (docs/RIIR.md §4): every check of today's CI runs against
the Rust build and passes. Phase 3 left the Rust daemon complete; this
phase moves the gates, ports the integration tests that the Go suite ran
in-process, and fixes what they find.

## 1. What CI runs today

Two workflows, both Go-centred (`.github/workflows/`):

| Job | What it runs | Go-specific parts |
|---|---|---|
| release.yml `package` | `release.sh amd64 arm64` (static Go binary per arch embedding the glibc and musl plugin worker, kfuncs support), `scripts/package-release.sh`, `veer version` checks (first line equals the tag) | `go build -ldflags -X main.buildNonce`, `debug.ReadBuildInfo` stamping |
| `portable` | deploy script checks, WebUI npm audit + e2e, `verify-plugin-release.sh portable`: `cargo test --workspace`, `go mod verify/tidy`, `go test ./...`, `go test -race ./...`, `go vet`, govulncheck, staticcheck | the Go test/vet/race/vuln steps |
| `core-dataplane` | `verify-plugin-release.sh core-dataplane`: 23 bundled plugin tests and 32 core TC/XDP/NAT tests from the Go test binary | Go test binary |
| `privileged` | 79 plugin integration tests (pattern), PPPoE black box (5 variants, `VEER_BINARY`), 8 firewall system tests (`FORWARD_PERF_BINARY`), netservice stop test | Go test binary, Go-built daemon |
| `flow-churn` | 20 flow purge / rule mutation tests, `TestDaemonChurnSoak` | Go test binary |
| `platform-build` | builds from source in debian 11, ubuntu 22.04, rocky 9, fedora, alpine 3.19 with the distro's toolchain (`verify-distro-build.sh`) | Go build in containers |
| `platform-runtime` | x86_64 and arm64 runners: eBPF build, `go test ./internal/app ...`, WireGuard WAN test, `verify-service-platform.sh`, core-dataplane gate | Go tests |
| `vpn-cores` | `verify-vpn-cores.sh` (real Mihomo and sing-box WANs) | Go-built daemon |
| `platform-vm` | QEMU alpine/rocky: deploy, plugin worker, reboot (`verify-qemu-platform.py --binary --test-binary`) | Go binary and Go test binary |
| `kernel-load-matrix` | QEMU distribution kernels + the runner's: load the embedded collections and plugin objects (`verify-kernel-load-matrix.py --test-binary`, Go `-test.run`) | Go test binary flags |
| `optional-kernel-module` | ubuntu-24.04/26.04: build veer_kfuncs, PPPoE packets plain/kfuncs, TC NAT through Veer, WireGuard, VPN cores (`verify-kernel-module.sh`) | Go binaries |

## 2. Inventory of the gate tests (scratchpad p4-inventory.py, 2026-11-30)

The gates name 164 Go tests. 34 drive an external daemon through its API
and network namespaces (FORWARD_PERF_BINARY, VEER_BINARY, or helpers that
reach buildDataplanePerfBinary): they can run unchanged against the Rust
binary. The other 130 call Go internals in-process: Rust has ported 47 of
them (some as `#[ignore]` root tests), 83 are not ported yet. Grouped by
Go file, the large ones are
kernel_runtime_plugin_pipeline_linux_test.go (15, 4.5k lines),
plugin_integration_linux_test.go (17, 1.7k), egress_nat_integration
(9, 3.1k), the firewall program/system tests (14, 2.8k), xdp fullnat (4),
kernel_runtime_stats (4), ipv6 assignment integration (4), rule mutation
(3), flow cache (5), and singles; about 25k lines of Go test code in all.

Go-driven black-box tests (34): core TC/XDP/egress NAT integration (16),
firewall system and coexistence (8, plus TestFirewallPluginLinuxIntegration),
LAN core generated egress NAT (2), TC rule mutation with an established
connection (2), the perf matrix, plugin pipeline stability and three
firewall perf/flood tests (5).

## 3. Approach

1. **Black-box first.** A Go test binary built from riir-go-baseline is a
   driver: pointed at the Rust `veer` (FORWARD_PERF_BINARY, VEER_BINARY),
   it exercises the Rust daemon through the same API, netns topology and
   packets as it does Go's. This is the fastest way to find behaviour
   differences and is the base of the phase 5 A/B. The same goes for the
   shell and Python gates (PPPoE black box, VPN cores, service platform,
   QEMU platform): they take a binary.
2. **Port the in-process tests** to Rust (`#[ignore]` root tests or
   env-gated like Go, run from scp'd scripts in a private netns on the
   box), in groups of 3-6k Go lines, one implementing agent at a time.
3. **Move the gates**: release.sh and package-release.sh build with cargo
   (zigbuild, x86_64/aarch64, the daemon static on musl, the worker for
   glibc 2.17 and musl, kfuncs feature), release.yml and
   plugin-release.yml run cargo test/clippy/audit instead of go
   test/vet/vuln, the Python matrix scripts call libtest filters instead of
   `-test.run`, the platform jobs install and boot the Rust binary.
4. **Run the real CI**: the workflows only run on GitHub (arm64 runner,
   azure kernels, QEMU on KVM). That needs the `riir` branch pushed and
   the workflows triggered on it: ask first, and scrub the test box and
   PVE addresses from the docs before any push.

Open decision for later (phase 6): whether the Go-built drivers stay as
black-box tests after the cutover (they need the Go sources) or are
rewritten in Rust.

## 4. Groups (in order; one implementing agent at a time)

| Group | Content | Status |
|---|---|---|
| 4a build and release | release.sh / package-release.sh / build-native-plugins.sh on cargo for amd64 and arm64 (static musl daemon embedding the glibc and musl workers, kfuncs feature, VEER_BUILD_NONCE, version stamping from the tag), release.yml, a release-mode size/startup check, the four plugin worker targets; platform-build retargeted (the static binary on each distro image instead of a distro toolchain build, or rustup in the image: decide and say why) | done: 64dcfb7 (agent, coordinator review): release.sh builds veer with `cargo zigbuild --locked --release --target <arch>-unknown-linux-musl -p veer` (static non-PIE ELF embedding the eBPF objects and the gnu and musl workers of its architecture; `--features veer_kfuncs` for VEER_KFUNCS_SUPPORT=1; a random VEER_BUILD_NONCE per binary; `--remap-path-prefix` for Go's -trimpath; `cargo fetch --locked` for `go mod download`; without cargo-zigbuild the host architecture only, linked against the host libc); its two `go test` checks are crates/veer/tests/release_checks.rs (`--ignored`, built for the Linux build host), verify-plugin-manifests.sh builds a host veer with cargo, build-native-plugins.sh and release.sh follow CARGO_TARGET_DIR; nothing in the release flow calls Go (bootstrap's source build still installs Go and treats Rust as optional: follow-up). release.yml: no setup-go, timeout 90 min, the arm64 binary checked with `file` and qemu (first `version` line equal to amd64's). platform-build: bootstrap's source build in each image (its own Rust installer, release.sh amd64), then the static binary it built started there (version, help, plugin preflight finding the worker of the image's libc), the BPF weak-inline header check and the Rust ports of the Go tests the job ran; checked in a Debian 11 chroot on the box with a prebuilt binary (VEER_PLATFORM_BINARY), the source build itself only on GitHub. Box, kfuncs release builds, Go -> Rust: size amd64 42.6 -> 30.2 MB, arm64 39.8 -> 27.9 MB; `veer version` median 12.6 -> 1.3 ms; readyz on an existing install (startup harness, release binaries, identical results) 8.4 -> 8.2 s; idle CPU over 120 s daemon 0.09-0.10 -> 0.19-0.20 % (children 0.03-0.05 -> 0.01-0.02 %), daemon PSS 50-68 -> 21.5-23.4 MB, children PSS 35-44 -> 6.9-7.0 MB. opt-level 3 instead of "s": idle CPU 0.15-0.16 %, +21 % size, +4.5 MB PSS, +50 % build time, so the profile stays; the idle gap is the native plugin VM thread and runtime wakeups, not codegen (phase 5). Local release.sh amd64 arm64: 33 min on 8 cores, about 14 min per daemon (one codegen unit). Left for 4g/4h: both jobs on GitHub, the five source builds, arm64 on the arm64 runner |
| 4b black-box retarget | the 34 Go-driven tests, PPPoE black box (5 variants), churn soak, VPN cores, service platform against the Rust binary on the box (perf matrix and floods on the PVE test VM, ask first); fix the Rust bugs found; scripts take the binary to test | done (agent; the coordinator reran every group on the box), §5: the riir-go-baseline test binary drove the Go baseline daemon and the Rust release daemon (both kfuncs release builds, same tree, same kernel, alternating per group): core 16, firewall 9, LAN core 2, rule mutation 2, churn soak, PPPoE 5 variants, plugin pipeline stability, service platform. No Rust-only failure, so no Rust fix. Two core tests fail on the box for both daemons alike (subset overrides: 1 of 4 runs passed each; loopback matrix: Go 0 of 6, Rust 2 of 6, its hairpin cells; with its 4 uplink rules alone they pass), a shared behaviour for a follow-up. The churn soak's goroutine sample is a Go internal (Rust answers /debug/pprof with 501): a one-hunk driver patch (blackbox_driver.patch) skips it, fds are still checked. Not run: verify-vpn-cores.sh (needs the user's OK to download Mihomo 1.19.33 and sing-box 1.14.4), the perf matrix and the three firewall perf/flood tests (perf group, a test VM with several cores and 4 GB) |
| 4c plugin integration (in-process) | plugin_integration_linux_test.go and the rest of the privileged pattern's plugin tests (native plugins, host isolation, control net, net policy, tun/tap, crash recovery, WAN/LAN core, action apply) | todo |
| 4d kernel plugin pipeline | kernel_runtime_plugin_pipeline_linux_test.go (the TC pipeline traffic tests 3c-9 deferred), XDP chain/fallback/egress, map handoff, netfilter plugin integration, ordered XDP->TC chain | todo |
| 4e core dataplane (in-process) | egress NAT in-process tests, flow cache, fragments, hairpin, map layout copy, kernel_runtime_stats, the 18 flow purge/churn tests, the bundled plugin dataplane tests | todo |
| 4f firewall plugin | the firewall program and ext-program tests (test_run on the plugin objects), benches and perf tests, the system tests' in-process parts | todo |
| 4g gates and matrix | plugin-release.yml jobs on Rust (portable: cargo test/clippy/audit, WebUI e2e against the Rust daemon; the privileged, core-dataplane and flow-churn gates on the Rust test binaries and binary; kernel-load-matrix, platform-vm and optional-kernel-module scripts on libtest filters and the Rust binary) | todo |
| 4h CI on GitHub | push `riir` (ask), run both workflows, fix until green | todo |

Leftovers from phase 3 that land here: 3c-3's four runtime-applier fake
tests (4c), the lan_core bundled-tree cases of plugin_runtime_test.go
(4c), BenchmarkBuildManagedNetworkStatuses (4e), the half of
TestBackgroundReconcilePassDefersToAPIMutation without HTTP (4c), tests
that leave directories under TMPDIR (userspace_hotrestart, procmgr_ipc,
plugin_control_process), the one-off handoff_file_follows_go failure.

Leftovers from 4b: TestEgressNATTCSubsetOverridesIntegration and
TestLoopbackAccessMatrix fail on the box for both daemons (§5), to be
looked at on the PVE test VM and in CI (4g/4h); verify-vpn-cores.sh (needs
the two cores downloaded) and the perf group (a test VM); the phase 3
harnesses startup_existing_install.sh and api_core_netns.sh do not mount
sysfs again in their namespace, so their daemons read the host's
/sys/class/net (reads only, and both daemons alike; fix when 4g moves
them).

## 5. 4b: the Go black-box tests against the Rust daemon (2026-11-30)

**Setup.** A `go test -c ./internal/app` binary of riir-go-baseline is the
driver; every daemon it starts is `FORWARD_PERF_BINARY` (the PPPoE black
box: `VEER_BINARY`). Each group ran against the Go baseline daemon and the
Rust daemon in turn, on the test box (Debian 12, 6.12.117 cloud kernel, 4
vCPU, 967 MB), both release builds with kfuncs support from the same tree
(Go: `go build -tags veer_kfuncs -ldflags=-s -w -trimpath`, 42.6 MB; Rust:
the 4a release binary of 64dcfb7, 30.2 MB) with the same eBPF objects,
plugin workers, bundled plugin libraries (x86_64 gnu) and plugin eBPF
objects (clang-18 on the box). Every group runs in its own private network
and mount namespace (`blackbox_run.sh`): /run/netns on a tmpfs, sysfs
mounted again (without it /sys/class/net lists the host's links and every
test fails in its topology setup within 0.3 s), cgroup2 and a fresh bpffs
over /sys/fs/bpf. The PPPoE black box runs with
`VEER_PPPOE_BLACKBOX_SYSTEMD=0`: its default transient systemd unit would
start Veer in the host's namespaces. The kernel has no CONFIG_PPP: the
runner loads the box's out-of-tree PPP modules and makes /dev/ppp for the
run, and removes both afterwards. The host's links, default route, rules
and named namespaces were the same before and after every run.

**Results** (seconds as the tests print them; a group's tests run in one
driver process, as the CI gates run them):

| Test or script | Go | Rust |
|---|---|---|
| core: TestTCKernelIPv6Integration, ...IPv6RangeIntegration | PASS 14.3, 14.4 | PASS 13.7, 13.6 |
| core: the 4 TestXDPKernelIPv4FullNAT* tests, TestXDPKernelIPv6Integration | PASS 7.4, 4.6, 12.0, 12.2, 6.7 | PASS 7.4, 4.6, 12.0, 11.9, 6.7 |
| core: TestTCKernel/TestXDPKernelTransparentRejectsACKOnlyNewSession | PASS 11.1, 11.6 | PASS 10.9, 11.5 |
| core: TestEgressNATTCIntegration, ...XDPIntegration, ...UDPMappingRespectsNATType, ...KernelWildcardForwardCoexists, ...TCPathMTUAndFragments | PASS 7.1, 4.2, 14.0, 7.1, 7.0 | PASS 6.8, 4.1, 13.5, 6.9, 6.8 |
| core: TestEgressNATTCSubsetOverridesIntegration | flaky, 1 of 4 runs passed | flaky, 1 of 4 runs passed |
| core: TestLoopbackAccessMatrix | fails: 0 of 6 runs passed; its 4 uplink->guest rules alone 3 of 4 | flaky: 2 of 6 passed; the 4 rules alone 4 of 4 |
| firewall: the 6 TestFirewallSystem* tests | PASS 11.5, 13.3, 8.0, 10.7, 18.0, 22.4 | PASS 11.2, 13.2, 7.9, 10.7, 19.1, 21.8 |
| firewall: TestFirewallCoexistPPPoE, ...CoexistVPNCore, TestFirewallPluginLinuxIntegration | PASS 24.6, 13.1, 36.9 | PASS 27.1, 12.1, 36.8 |
| TestPluginLANCoreGeneratedEgressNATTCIntegration, ...ResolvesWANCoreEgressNATTCIntegration | PASS 7.8, 7.9 | PASS 7.4, 7.5 |
| TestTCKernelRuleMutationEstablishedTCPConnection, ...BridgeMemberChurnKeepsEstablishedTCPConnection | PASS 39.0, 44.6 | PASS 38.4, 44.4 |
| TestDaemonChurnSoak, gate profile 10/10 cycles (driver patch) | PASS 130.6 | PASS 126.5 |
| TestDaemonChurnSoak 5/30 cycles (driver patch) | PASS 172.8 | PASS 167.2 |
| TestDaemonChurnSoak, unpatched driver | - | FAIL at the first sample: `GET /debug/pprof/goroutine?debug=1: status 501` |
| PPPoE black box: plain, flow cache, IPv6, timer fence, auto redial | PASS 45.2, 31.6, 34.7, 21.0, 64.0 | PASS 43.6, 31.2, 33.9, 20.6, 58.6 |
| TestDataplanePluginPipelineStability (120 s, release gate profile) | PASS 127.6 | PASS 127.4 |
| verify-service-platform.sh (namespace lifecycle, worker launch in the unit) | passed (Go test binary) | passed (veer-app test binary, `VEER_PLATFORM_TEST_FORMAT=rust`) |
| verify-vpn-cores.sh | not run | not run |
| TestDataplanePerfMatrix, TestFirewallPluginThroughput, ...SYNFlood, ...EstablishedFlood | not run | not run |

No test failed on Rust that passed on Go in the same conditions, so 4b has
no Rust fix.

**Coordinator rerun** (same day, inputs from the committed
`blackbox_build.sh` with `BLACKBOX_RUST_VEER=<the 4a release binary>` and
`BLACKBOX_ARTIFACTS=<the 4a release clone>`; all seven groups once per
daemon, 06:20-06:48): every result as above, timings within a few percent.
TestEgressNATTCSubsetOverridesIntegration and TestLoopbackAccessMatrix
failed on Go and passed on Rust this time, with the same messages (backend
saw 198.18.0.2; the two uplink->guest hairpin cells refused): over all runs
the subset test passed Go 1 of 5, Rust 2 of 5, the matrix Go 0 of 7, Rust
3 of 7. verify-service-platform.sh passed with the Go test binary and with
the veer-app test binary (`VEER_PLATFORM_TEST_FORMAT=rust`). The host
state, cgroups and bpffs were the same before and after.

**Measured, for the phase 5 A/B** (Go / Rust; box numbers, one run each
unless said):

- Churn soak 10/10: shutdown for a hot restart 41 / 41 ms (both
  restarts); poller 3952 / 3838 requests, none failed; slowest
  /api/kernel/runtime and /api/stats/current-conns 2.70 / 2.54 s (they wait
  for the reconcile); descriptors 184 -> 184 / 158 -> 165, threads 39 -> 39
  / 49 -> 51, goroutines 30 -> 30 / -. With 30 leak cycles: descriptors
  176 -> 179 / 155 -> 158, threads 17 -> 29 / 51 -> 54, shutdown 123 / 41
  ms, slowest 3.02 / 2.52 s: no descriptor leak.
- Plugin pipeline stability (64 long flows, 16 active, new flows every 500
  ms, 120 s): long-flow payload 27.54 / 27.39 GB, 215 / 216 new-flow
  batches, 6880 / 6912 new connections.
- PPPoE black box iperf3 (3 streams of 8 or 4 s): plain 341, 333, 279 /
  346, 340, 290 Mbit/s; flow cache 348, 341, 283 / 337, 355, 287; IPv6 332,
  350, 269 / 344, 338, 276; LAN download through the flow cache 137037 /
  138677 packets from fast-path records; auto redial, new session after the
  event: AC terminate 1121 / 1115 ms, dropped session 11727 / 11699 ms,
  replaced access concentrator 17270 / 11559 ms.
- TestFirewallSystemFlowCacheUnaffected, packets left from fast-path
  records over 5 rounds: transparent 23863-24107 / 24002-24132 of about
  31000-32000, NAT 31292-32272 / 31310-31936 (all but a few).
- The first egress NAT on a fresh daemon takes 4 s to apply in both (the
  TC collection loads then).

**The two flaky core tests.** TestEgressNATTCSubsetOverridesIntegration's
first probe, right after the bridge-wide egress NAT reports `running`,
reaches the backend untranslated (`backend saw 198.18.0.2, want
198.19.0.1`). In TestLoopbackAccessMatrix the `uplink->guest` fullnat and
transparent kernel rules refuse the guest behind egress NAT (the hairpin
cells) while every other cell holds; the test's packet captures
(`FORWARD_LOOPBACK_MATRIX_DEBUG=1`) show the guest's SYN to
198.19.0.1:25001 passing the bridge port and the bridge unchanged and the
host answering RST, so the port's TC hook did not hairpin it. With the four
`uplink->guest` rules alone (`FORWARD_LOOPBACK_MATRIX_ONLY=uplink->guest`)
the hairpin works (Go 3 of 4 runs, Rust 4 of 4); with all 15 rules, which
this box reconciles one in-place update at a time (2, 4, 5, ... entries,
some with `attach=4` on the bridge ports), it mostly does not. Both daemons
fail the same way, with the same daemon log sequence and the same 4 s
first apply. On 2026-11-19 the matrix passed on this box in the host
namespace (Go c990824), and CI requires both tests: the box's timing
exposes a behaviour both share (planner or eBPF), not something the port
changed. Follow-up for Go and Rust alike, on the PVE test VM and in CI
(4g/4h); `BLACKBOX_OBSERVER="python3 blackbox_observe.py"` records the
daemon logs, the API state and every TC attachment during such a run.

**Test assumptions about Go internals.**
- TestDaemonChurnSoak reads the daemon's goroutine count from
  `/debug/pprof/goroutine?debug=1`; the Rust daemon answers every
  `/debug/pprof/` route 501 (api_pprof.rs). The driver patch
  (`crates/veer-app/tests/gocompat/blackbox_driver.patch`, applied by
  blackbox_build.sh) returns the sample without goroutines when the answer
  is 501, so the descriptor check still runs and threads are logged; the Go
  run is unchanged. RIIR.md §5.1 now says so (it had promised a pprof-rs
  CPU profile, which 3d-2a did not build: perf profiles the Rust daemon).
- Error wording seen in passing tests (allowed, CONVENTIONS §1): a plugin
  object that is not ELF is `parse eBPF object: parse ELF: Invalid ELF
  header size or alignment` in Rust, `parse eBPF object: bad magic number
  '[116 104 105 115]' in record at byte 0x0` in Go
  (TestFirewallSystemBrokenObjectFailsOpen logs it, nothing matches it).

**Scripts.** `verify-service-platform.sh` takes
`VEER_PLATFORM_TEST_FORMAT=rust` with `VEER_PLATFORM_TEST_BINARY=<veer-app
library test binary>` (libtest filters for
`plugin_control_netns_linux::tests::plugin_host_mount_namespace_service_lifecycle`
and `plugin_native_engine::tests::linux::root_plugin_native_worker_service_launch`;
an `--exact` filter that matches nothing is rejected first, since libtest
passes it). `verify-vpn-cores.sh` takes `VEER_VPN_TEST_BINARY=<go test
binary>` (for a test host without Go, cargo or node) and the daemon-driving
VPN tests start `FORWARD_PERF_BINARY` when it is set; it still downloads
the two cores unless `VEER_TEST_MIHOMO` and `VEER_TEST_SING_BOX` are given.

**Not run.**
- verify-vpn-cores.sh: Mihomo 1.19.33 and sing-box 1.14.4 are neither on
  the box nor on this host, and downloading them (the GitHub releases the
  script names, SHA-256 pinned) needs the user's OK. Its daemon-driving
  tests are TestVPNCoreLinuxIntegration, TestVPNMultiExit* and
  TestVPNChainedExitLinuxIntegration; TestPluginManagedProcess* and
  TestPluginBinary* are in-process Go tests (their Rust ports are 4c's).
  Run inside the namespace wrapper, once per daemon, from a tree with the
  built vpn_core plugin: `env FORWARD_PERF_BINARY=<veer>
  VEER_VPN_TEST_BINARY=<app.test> VEER_TEST_MIHOMO=<mihomo>
  VEER_TEST_SING_BOX=<sing-box> sh scripts/verify-vpn-cores.sh` (its last
  step, the delegated-cgroup limits test, is in-process Go under
  systemd-run).
- The perf group: TestDataplanePerfMatrix in the release gate's TC plugin
  pairs (each profile against a no-plugin baseline), then
  TestFirewallPluginThroughput, ...SYNFlood and ...EstablishedFlood with
  the gate's ratios. It needs a test VM with 4+ cores, 4 GB, iperf3 and
  nft: `blackbox_box.sh run <work> <bin> "go rust" "perf"`
  (`BLACKBOX_PERF_SAMPLES` and `BLACKBOX_PERF_SECONDS`, default 3 and 6 as
  in the gate); blackbox_compare.py prints the paired medians.

**Rerun.** On the development host, from the riir checkout:

```sh
source scripts/riir/env.sh
export CARGO_TARGET_DIR=/d/DevCache/cargo-target/veer-riir
# app.test, veer-go, veer-rust (release, kfuncs; BLACKBOX_RUST_VEER=<file>
# reuses a binary), tree.tgz and a .gz of each binary; BLACKBOX_ARTIFACTS=
# <release.sh clone> takes the plugin workers and libraries from there
bash crates/veer-app/tests/gocompat/blackbox_build.sh <out>
```

Copy `<out>/tree.tgz` and `<out>/{app.test,veer-go,veer-rust}.gz` (unpack
the binaries into one directory, /dev/shm on the box) and
`crates/veer-app/tests/gocompat/blackbox_{box,run}.sh` and
`blackbox_compare.py` to the test host, then as root:

```sh
sh blackbox_box.sh setup <work> <work>/tree.tgz    # plugin eBPF objects with clang-18
BLACKBOX_PPP_MODULES=<dir of the PPP .ko, kernels without CONFIG_PPP> \
  sh blackbox_box.sh run <work> <bin dir> "go rust" \
  "core firewall lancore mutation churn pppoe stability"
cat <work>/results/compare-rust.md               # pass/fail and timings, Go vs Rust
```

A group takes 2-3 minutes per daemon; `BLACKBOX_RUN` and `BLACKBOX_COUNT`
repeat single tests, `BLACKBOX_TAG` names a separate results directory.
The service platform check runs outside the namespace wrapper (it needs
systemd): `VEER_PLATFORM_TEST_BINARY=<app.test> bash
scripts/verify-service-platform.sh`, then the same with
`VEER_PLATFORM_TEST_FORMAT=rust` and the veer-app test binary
(`cargo zigbuild --tests --target x86_64-unknown-linux-musl -p veer-app`,
debug info stripped), under `flock /root/.veer-fw.lock`. Delete the work
and binary directories afterwards.
