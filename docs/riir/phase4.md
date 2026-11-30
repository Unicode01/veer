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
| 4c plugin integration (in-process) | plugin_integration_linux_test.go and the rest of the privileged pattern's plugin tests (native plugins, host isolation, control net, net policy, tun/tap, crash recovery, WAN/LAN core, action apply) | done (agent; the coordinator reran every run on the box), §6: the 15 tests of plugin_integration_linux_test.go (17 Rust tests and 2 helper processes), the IPv6 plan integration test, the host isolation service test, the four applier-fake API cases (and three more plugin_runtime_test.go cases with that fake), the three lan_core bundled-tree cases and the second half of TestBackgroundReconcilePassDefersToAPIMutation ported; owned-link MAC, interface fault recovery, local calls and relative modules were already ported (checked; one manifest aligned). On the box all 33 Go originals and all Rust ports pass (plain and kfuncs, root and the whole unit suite): no Rust bug, no fix. A small seam (`as_plugin_runtime_data_applier` on the kernel and dataplane runtime traits) and test-only cleanups (nothing left under TMPDIR); the box runner masks /run/udev for Go's udev trigger. Scripts: plugin_integration_{build,run}.sh |
| 4d kernel plugin pipeline | kernel_runtime_plugin_pipeline_linux_test.go (the TC pipeline traffic tests 3c-9 deferred), XDP chain/fallback/egress, map handoff, netfilter plugin integration, ordered XDP->TC chain | done (agent; the coordinator reran every run on the box), §7: the 15 privileged TC pipeline tests (kernel_plugin_pipeline_linux/tests/root.rs over a port of Go's dataplane perf topology and probes, dataplane_perf_test_support.rs), the 3 TC egress tests, the TC fallback and XDP hot-restart handoffs, the orphan recovery after SIGKILL and the ordered XDP->TC chain (the "named" ones the live differential test covered, now their own tests with helper processes), TestPluginXDPDetachOwnershipLinuxIntegration and BenchmarkKernelXDPPluginChain (a timing test) ported; the netfilter, map handoff, sync/pin and chain/fallback ports checked and finished (an nft chain, a missing counter wait, Go's map-controller reads, env vars put back). On the box all 34 Go originals (and the benchmark) and all 40 Rust root tests pass (plain and kfuncs, twice each), and the unit suite (plain 1826, kfuncs 1834): no Rust bug, no fix. Scripts: plugin_pipeline_{build,run}.sh |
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
The 4c items and the TMPDIR leftovers are done (§6).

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

## 6. 4c: the in-process plugin integration tests (2026-11-30)

**Setup.** The Go originals ran from a `go test -c ./internal/app` binary of
riir-go-baseline, the Rust ports from the veer-app library test binary
(x86_64 musl, debug, plain and `--features veer_kfuncs`), on the test box
(Debian 12, 6.12.117 cloud kernel) with the same inputs: the bundled
wan_core, lan_core and vtolocal plugins with their x86_64 libraries and the
gnu plugin worker from the 4a release clone, and the echo example's
library. Every run is one private network and mount namespace
(`plugin_integration_run.sh`): /run/netns on a tmpfs, sysfs, cgroup2 and a
bpffs mounted again, loopback up, /run/udev masked (the host's udevd never
sees the namespace's devices, so Go's `udevadm trigger --settle` in
assertPluginOwnedLinkMACStable waited forever; without
/run/udev/control Go skips it, as the Rust port does), and TMPDIR a fresh
directory whose leftovers are listed. The host's links, default route,
rules and named namespaces were the same before and after every run.

**Where the ports live.** The net admin cases in
plugin_control_net_linux/tests.rs, namespaces and TUN/TAP in
plugin_control_netns_linux/tests.rs, the journal's crash recovery in
plugin_control_net_journal/linux_tests.rs, the control-runtime and bundled
plugin cases in plugin_control_runtime/integration_linux_tests.rs, the IPv6
plan in ipv6_assignment_runtime_linux/tests.rs, the lan_core bundled-tree
cases of plugin_runtime_test.go in plugin_runtime/bundled_tests.rs, the
applier-fake cases in api/plugin_tests.rs and plugin_runtime_update/tests.rs
(the fake in plugin_runtime_update/test_support.rs). Shared helpers:
plugin_integration_test_support.rs. Root tests are `#[ignore]`d `root_*`.
The net admin works in the calling thread's namespace, so those tests run
on a thread with a namespace of its own; the tests that run a control
runtime (threads, worker processes) re-run the test binary for themselves
under `unshare --net --mount` (Go's runPluginIntegrationInIsolatedNetNS,
which Go used for two of them), one at a time; the two crash recovery
tests start an `#[ignore]`d `helper_*` test of the same binary
(`current_exe() --exact <name> --ignored`, with Go's environment variables)
and SIGKILL it.

**Results** (Go: the baseline's test binary; Rust: plain and kfuncs, the
same results):

| Go test | Rust test | Go | Rust |
|---|---|---|---|
| TestPluginNetPolicyProviderLinuxIntegration | plugin_control_net_linux::tests::root_plugin_net_policy_provider_linux_integration | PASS 0.09 | PASS |
| TestPluginNetPolicyTransactionsLinuxIntegration | plugin_control_runtime::integration_linux_tests::root_plugin_net_policy_transactions_linux_integration | PASS 0.06 | PASS |
| TestPluginMultipathRouteLinuxIntegration | plugin_control_net_linux::tests::root_plugin_multipath_route_linux_integration | PASS 0.05 | PASS |
| TestPluginNamespaceTunTapLinuxIntegration | plugin_control_netns_linux::tests::root_plugin_namespace_tuntap_linux_integration | PASS 0.02 | PASS |
| TestPluginNamespaceTunTapCrashRecoveryLinuxIntegration (+HelperProcess) | plugin_control_netns_linux::tests::root_plugin_namespace_tuntap_crash_recovery_linux_integration (+helper_plugin_namespace_tuntap_crash_recovery_process) | PASS 0.08 | PASS |
| TestPluginNetTransactionCrashRecoveryLinuxIntegration (+HelperProcess) | plugin_control_net_journal::linux_tests::root_plugin_net_transaction_crash_recovery_linux_integration (+helper_plugin_net_transaction_crash_recovery_process) | PASS 0.13 | PASS |
| TestPluginWANCoreLinuxIntegration (with shared_ipv4_peer) | plugin_control_runtime::integration_linux_tests::root_plugin_wan_core_linux_integration | PASS 0.52 | PASS |
| TestPluginVToLocalLinuxIntegration | ...::root_plugin_vtolocal_linux_integration | PASS 0.14 | PASS |
| TestPluginLANCoreLinuxIntegration | ...::root_plugin_lan_core_linux_integration | PASS 0.19 | PASS |
| TestPluginActionApplyPersistsAndRepairsLinuxIntegration (3 subtests) | ...::root_plugin_action_apply_persists_and_repairs_{wan_core,vtolocal,lan_core} | PASS 0.44 | PASS |
| TestPluginLANCoreResolvesWANCoreStatusLinuxIntegration | ...::root_plugin_lan_core_resolves_wan_core_status_linux_integration | PASS 0.17 | PASS |
| TestPluginControlNetEnsureVethRejectsMismatchedExistingPeersLinuxIntegration | plugin_control_net_linux::tests::root_plugin_control_net_ensure_veth_rejects_mismatched_existing_peers | PASS 0.04 | PASS |
| TestPluginControlNetEnsureMacvlanLinuxIntegration | ...::root_plugin_control_net_ensure_macvlan | PASS 0.03 | PASS |
| TestPluginControlNetSetGSOLinuxIntegration | ...::root_plugin_control_net_set_gso | PASS 0.03 | PASS |
| TestPluginControlNetAddrReplaceIdempotentLinuxIntegration | ...::root_plugin_control_net_addr_replace_idempotent | PASS 0.32 | PASS |
| TestPluginControlNetOwnedLinkMACLinuxIntegration | plugin_control_net_linux::tests::root_owned_link_mac_is_stable (3c) | PASS 0.12 (with /run/udev visible: hangs in `udevadm trigger --settle`, killed after 749 s) | PASS |
| TestPluginNetRecoveryInterfaceFaultsLinuxIntegration | plugin_control_net_journal::linux_tests::root_plugin_net_recovery_interface_faults (3c) | PASS 0.76 | PASS |
| TestPluginIPv6AssignmentPlanLinuxIntegration | ipv6_assignment_runtime_linux::tests::root_plugin_ipv6_assignment_plan_linux_integration | PASS 0.09 | PASS |
| TestNativePluginLocalCallsMatchHost | plugin_native_engine::tests::linux::native_plugin_local_{crypto,link,l2_udp}_calls_match_host (3c) | PASS 0.38 | PASS |
| TestNativePluginLocalL2FramesMatchHost | ...::root_native_plugin_local_l2_frames_match_host (3c) | PASS 0.56 | PASS |
| TestPluginHostIsolationBrokersTypedServiceDiscoveryAndCall | plugin_services::tests::host_isolation_brokers_typed_service_discovery_and_call | PASS 0.02 | PASS |
| TestPluginHostIsolationLoadsRelativeControlModulesInMainAndWorker | plugin_control_runtime::tests::host_isolation_loads_relative_control_modules_in_main_and_worker (3c, now with Go's manifest) | PASS 0.04 | PASS |
| TestPluginResourceAPIAllowsPrivilegedLabRuntimeApplyByDefault | api::plugin_tests::plugin_resource_api_allows_privileged_lab_runtime_apply_by_default | PASS 0.15 | PASS |
| TestPluginActionAPIAllowsPrivilegedLabRuntimeApplyByDefault | api::plugin_tests::plugin_action_api_allows_privileged_lab_runtime_apply_by_default | PASS 0.02 | PASS |
| TestPluginActionRuntimeApplyReportsError | api::plugin_tests::plugin_action_runtime_apply_reports_error | PASS 0.02 | PASS |
| TestPluginRuntimeApplyStatusPreservesAppliedRevision | api::plugin_tests::plugin_runtime_apply_status_preserves_applied_revision | PASS 0.04 | PASS |
| TestApplyPluginActionRuntimeUpdateRuntimeApplyMarksRuntimeError | plugin_runtime_update::tests::apply_plugin_action_runtime_update_runtime_apply_marks_runtime_error | PASS 0.03 | PASS |
| TestPluginGojaControlResourceSetApplyUsesProcessApplierWhenHandlerMissing | plugin_runtime_update::tests::control_resource_set_apply_uses_process_applier_when_handler_missing | PASS 0.04 | PASS |
| TestPluginGojaControlPluginResourceSetUsesProcessApplierChain | plugin_runtime_update::tests::control_plugin_resource_set_uses_process_applier_chain | PASS 0.04 | PASS |
| TestPluginEgressNATPlanAppearsInEffectiveEgressNATItems | plugin_runtime::bundled_tests::plugin_egress_nat_plan_appears_in_effective_egress_nat_items | PASS 0.04 | PASS (also Windows) |
| TestPluginEgressNATPlanRequiresActivePluginAndNoOverlap | plugin_runtime::bundled_tests::plugin_egress_nat_plan_requires_active_plugin_and_no_overlap | PASS 0.03 | PASS (also Windows) |
| TestBundledLANCoreApplyNetworkCreatesBridgeAndEgressPlan | plugin_runtime::bundled_tests::bundled_lan_core_apply_network_creates_bridge_and_egress_plan | PASS 0.07 | PASS |
| TestBackgroundReconcilePassDefersToAPIMutation | plugin_mutation_gate::tests::background_reconcile_pass_defers_to_api_mutation (now with the pass that runs) | PASS 0.05 | PASS |

No Go test failed, no Rust port failed before or after (the first run of
every port passed), so 4c has no Rust behaviour fix. The suites of the
final tree: box root tests of the touched modules 28 of 28 (plain and
kfuncs), box unit suite 1826 (plain) and 1834 (kfuncs) passed, Windows
`riir_test -p veer-app` green plain and kfuncs (library 1377 passed). Go's
first run hung in TestPluginControlNetOwnedLinkMACLinuxIntegration
(`udevadm trigger --settle` on a device of the private namespace, killed
after 749 s); with /run/udev masked it passes.

The coordinator rebuilt every input from the tree and reran every run on
the box: Go 33 of 33, Rust root 28 of 28 (plain and kfuncs), the same
results. One plain unit run failed
userspace_binding::tests::rule_binding_reports_degraded_tcp_udp_listener
(3b-8, seen once before): the TCP port it had just found free was taken a
moment later (`bind: address already in use` on both listeners) by a
child another test forked, which holds a copy of the reserving socket
until it execs, or as another test's ephemeral port. Go runs these tests
one at a time. The test now reserves another port when the TCP listener
fails; the rebuilt binaries passed the whole unit suite plain (1826) and
kfuncs (1834).

**Changes besides the tests.**
- A seam for Go's `pm.kernelRuntime.(pluginRuntimeDataApplier)` and
  `pm.pluginRuntime.(pluginRuntimeDataApplier)`:
  `KernelRuleRuntime::as_plugin_runtime_data_applier` and
  `PluginDataplaneRuntime::as_plugin_runtime_data_applier` (default None;
  no production runtime is an applier, none was in Go), which
  `kernel_and_dataplane_appliers` now consults. It unblocked the four API
  cases 3c-3 left and three more plugin_runtime_test.go cases that used
  the same fake (TestApplyPluginActionRuntimeUpdateRuntimeApplyMarksRuntimeError,
  TestPluginGojaControlResourceSetApplyUsesProcessApplierWhenHandlerMissing,
  TestPluginGojaControlPluginResourceSetUsesProcessApplierChain).
- Tests no longer leave directories under TMPDIR: procmgr_ipc and
  userspace_hotrestart use removed directories; the managed process tests'
  lock guard removes the shared `veer-plugin-processes-<euid>` root when it
  is empty; the test TempDir also removes the `<dir>.veer-state` its
  plugins directory gets; the API corpus's plugins profile removes the
  applied catalog snapshot. Box unit suite and Windows suite: TMPDIR empty
  afterwards (before: 10 entries on the box, 3 on Windows).
- TestPluginHostIsolationLoadsRelativeControlModulesInMainAndWorker's port
  uses Go's manifest (a lab plugin `isolated_modules`).

**Not ported, and what no longer applies.** Every check of the Go tests is
kept, with these differences of harness: the Rust OwnedLinkMAC port reads
`addr_assign_type` from a sysfs mounted in a child of the test's namespace
and does not trigger udev (udev does not see a private namespace); Go's
subtests of TestPluginActionApplyPersistsAndRepairsLinuxIntegration are
three Rust tests; WAN core's `shared_ipv4_peer` subtest runs after the main
part in the same test, as Go's ran. The two plugin_host_test.go tests no
longer test a separate isolated host: production plugins are native and
reach the host through its method dispatch, which the test JS engine uses
too (Go's `isolatedPluginsTestConfig` is already the plain test config);
both run through the test engine. Nothing else was dropped.

**Rerun.** On the development host:

```sh
source scripts/riir/env.sh
export CARGO_TARGET_DIR=/d/DevCache/cargo-target/veer-riir
PLUGIN_ITEST_ARTIFACTS=<release.sh clone> PLUGIN_ITEST_ECHO=<libnative_echo.so> \
  bash crates/veer-app/tests/gocompat/plugin_integration_build.sh <out>
```

Copy `<out>/tree.tgz`, one binary `.gz` at a time (`app.test`,
`veer-app-plain`, `veer-app-kfuncs`; about 60 and 190 MB unpacked) and
`plugin_integration_run.sh` to /dev/shm on the test host, unpack, then as
root:

```sh
sh plugin_integration_run.sh <tree> go <app.test> <out>          # the Go originals
sh plugin_integration_run.sh <tree> rust-root <veer-app> <out>   # the Rust root tests of 4c's modules
sh plugin_integration_run.sh <tree> rust-unit <veer-app> <out>   # the whole Rust unit suite
```

`PLUGIN_ITEST_FILTER` selects tests (a Go `-test.run` pattern or libtest
filters, `--nocapture --exact <name>` for one). Go and the Rust root tests
take under a minute each, the unit suite about 400 s. Delete the binaries,
tree and output afterwards.

## 7. 4d: the kernel plugin pipeline tests (2026-11-30)

**Setup.** The Go originals ran from a `go test -c ./internal/app` binary of
riir-go-baseline with their gates set (`FORWARD_RUN_PLUGIN_PIPELINE_TEST`,
`VEER_RUN_XDP_PLUGIN_TESTS`, `VEER_RUN_NETFILTER_PLUGIN_TEST`,
`FORWARD_RUN_PLUGIN_INTEGRATION_TEST`, and `VEER_RUN_XDP_PLUGIN_BENCH` for
the benchmark), the Rust ports from the veer-app library test binary (x86_64
musl, debug, plain and `--features veer_kfuncs`, `--ignored --test-threads=1`),
on the test box (Debian 12, 6.12.117 cloud kernel) with the same inputs:
plugins/packet_observer with its x86_64 libraries and the gnu plugin worker
from the 4a release clone, plugins/include, and clang-18 and llvm-strip-19
as `clang` and `llvm-strip` on PATH (both sides compile their test objects
at run time; the box's plain clang is 14). Every run is one private network
and mount namespace (`plugin_pipeline_run.sh`, 4c's wrapper: /run/netns on a
tmpfs for the topologies' named namespaces, sysfs, cgroup2 and bpffs mounted
again, /run/udev masked, TMPDIR and the kernel metadata directory fresh and
listed afterwards). `VEER_TEST_REQUIRE_CLANG=1` turns a test's clang skip
into a failure and the root run prints every `skipped:` line, so neither
side passes by skipping. The host's links, default route, rules and named
namespaces were the same before and after every run.

**Where the ports live.** The 15 TC pipeline tests in
kernel_plugin_pipeline_linux/tests/root.rs, with Go's plugin writers (the
control scripts run on the test JS engine, as Go's did; the C sources are
Go's). The part of dataplane_perf_linux_test.go they use is
dataplane_perf_test_support.rs (cfg(test), Linux): the topology (two named
namespaces, veth pairs, IPv4 forwarding on and restored, Go's names, the
cleanup on drop), the IPv4 and IPv6 neighbour seeding, the ping and
forwarding helpers, and the socket helpers Go ran as processes under `ip
netns exec` (the full-NAT probe's TCP backend and client, the IPv6 probe,
the perf echo backend and steady client): here they are threads that
entered the named namespace, where their sockets live. The XDP cases (chain
hot update, orphan recovery after SIGKILL, hot-restart handoff, ordered
XDP->TC chain, detach ownership, the benchmark) are in
kernel_plugin_xdp_linux/tests/root.rs, the TC fallback and TC egress cases
in kernel_plugin_xdp_tc_fallback_linux/tests/root.rs; the netfilter cases
stay in plugin_dataplane_linux/tests.rs and the map handoff and sync/pin
cases where 3c put them. Go's helper processes (`TestKernelXDPPluginCrashHelper`
and the three handoff helpers) are `#[ignore]`d `helper_*` tests that the
parent runs as `current_exe() --exact <name> --ignored` with Go's
environment variables (the root run leaves them out with `--skip helper_`).

**Results** (Go: the first of two runs, 34 of 34 both times, seconds as Go
prints them; Rust: two root runs per variant, about 120 s
for all 40 tests each; the first run of every port
passed, and every run after it):

| Go test | Rust test | Go | Rust plain / kfuncs |
|---|---|---|---|
| TestKernelPluginPipelineRuntimeChainsPreForwardPlugin | kernel_plugin_pipeline_linux::tests::root::root_kernel_plugin_pipeline_runtime_chains_pre_forward_plugin | PASS 5.47 | PASS / PASS |
| ...PreservesDeclaredMapAcrossObjectUpgrade | ...::root_kernel_plugin_pipeline_runtime_preserves_declared_map_across_object_upgrade | PASS 4.67 | PASS / PASS |
| ...MigratesStateMapAndRollsBackToPreservedSource | ...::root_kernel_plugin_pipeline_runtime_migrates_state_map_and_rolls_back_to_preserved_source | PASS 5.81 | PASS / PASS |
| ...IPv6PostApplyForwardsTraffic | ...::root_kernel_plugin_pipeline_runtime_ipv6_post_apply_forwards_traffic | PASS 4.99 | PASS / PASS |
| ...PacketMetadataAcrossPluginsDualStack | ...::root_kernel_plugin_pipeline_runtime_packet_metadata_across_plugins_dual_stack | PASS 5.04 | PASS / PASS |
| ...AttachesExplicitInterfaceWithoutRules | ...::root_kernel_plugin_pipeline_runtime_attaches_explicit_interface_without_rules | PASS 4.47 | PASS / PASS |
| ...AttachesExplicitEgressInterfaceWithoutRules | ...::root_kernel_plugin_pipeline_runtime_attaches_explicit_egress_interface_without_rules | PASS 4.21 | PASS / PASS |
| ...ReconcilePluginsBootstrapsExplicitInterfaceWithoutRules | ...::root_kernel_plugin_pipeline_runtime_reconcile_plugins_bootstraps_explicit_interface_without_rules | PASS 4.59 | PASS / PASS |
| ...NoRulePostLookupPluginAttachesWithCoreDisabled | ...::root_kernel_plugin_pipeline_runtime_no_rule_post_lookup_plugin_attaches_with_core_disabled | PASS 4.41 | PASS / PASS |
| ...NoRulePreCorePluginCanDropTraffic | ...::root_kernel_plugin_pipeline_runtime_no_rule_pre_core_plugin_can_drop_traffic | PASS 6.37 | PASS / PASS |
| ...ScopesHooksPerInterface | ...::root_kernel_plugin_pipeline_runtime_scopes_hooks_per_interface | PASS 6.50 | PASS / PASS |
| ...NoRulePreCorePluginCanRedirectBetweenInterfaces | ...::root_kernel_plugin_pipeline_runtime_no_rule_pre_core_plugin_can_redirect_between_interfaces | PASS 6.42 | PASS / PASS |
| ...ChainsPostLookupPlugin | ...::root_kernel_plugin_pipeline_runtime_chains_post_lookup_plugin | PASS 4.54 | PASS / PASS |
| ...ChainsPostReplyPlugin | ...::root_kernel_plugin_pipeline_runtime_chains_post_reply_plugin | PASS 4.44 | PASS / PASS |
| ...PersistsReplyFlowSnapshotState (transparent, full-nat) | ...::root_kernel_plugin_pipeline_runtime_persists_reply_flow_snapshot_state (both cases in turn) | PASS 21.13 (10.59, 10.54) | PASS / PASS |
| TestKernelXDPPluginTCEgressAttachesOnBoundInterfaces (tcx, cls_bpf) | kernel_plugin_xdp_tc_fallback_linux::tests::root::root_kernel_xdp_plugin_tc_egress_attaches_on_bound_interfaces | PASS 1.37 | PASS / PASS |
| TestKernelXDPPluginTCEgressBesideNativeXDP | ...::root_kernel_xdp_plugin_tc_egress_beside_native_xdp | PASS 0.29 | PASS / PASS |
| TestKernelXDPPluginTCEgressHotRestartHandsOffInPlace (tcx, cls_bpf; +HandoffHelper) | ...::root_kernel_xdp_plugin_tc_egress_hot_restart_hands_off_in_place (+helper_kernel_xdp_plugin_tc_egress_handoff) | PASS 0.69 | PASS / PASS |
| TestKernelXDPPluginTCFallbackRunsAheadOfCore (tcx, cls_bpf) | ...::root_kernel_xdp_plugin_tc_fallback_runs_ahead_of_core (3c-9, finished) | PASS 1.37 | PASS / PASS |
| TestKernelXDPPluginTCFallbackHotRestartHandsOffInPlace (tcx, cls_bpf; +HandoffHelper) | ...::root_kernel_xdp_plugin_tc_fallback_hot_restart_hands_off_in_place (+helper_kernel_xdp_plugin_tc_fallback_handoff) | PASS 0.94 | PASS / PASS |
| TestKernelXDPPluginPipelineChainHotUpdateAndConflict | kernel_plugin_xdp_linux::tests::root::root_kernel_xdp_plugin_pipeline_chain_hot_update_and_conflict (3c-9, finished) | PASS 0.48 | PASS / PASS |
| TestKernelXDPPluginPipelineHotRestartHandsOffInPlace (+HandoffHelper) | ...::root_kernel_xdp_plugin_pipeline_hot_restart_hands_off_in_place (+helper_kernel_xdp_plugin_handoff) | PASS 1.50 | PASS / PASS |
| TestKernelXDPPluginPipelineRecoversOrphanAfterSIGKILL (+CrashHelper) | ...::root_kernel_xdp_plugin_pipeline_recovers_orphan_after_sigkill (+helper_kernel_xdp_plugin_crash) | PASS 0.35 | PASS / PASS |
| TestOrderedKernelRuntimeChainsXDPIntoTCPlugin | ...::root_ordered_kernel_runtime_chains_xdp_into_tc_plugin | PASS 4.52 | PASS / PASS |
| TestPluginXDPDetachOwnershipLinuxIntegration | ...::root_plugin_xdp_detach_ownership_linux_integration | PASS 0.22 | PASS / PASS |
| TestPinKernelHotRestartTailCallsKeepsChainAfterLastFD | kernel_plugin_xdp_linux::tests::root_pin_kernel_hot_restart_tail_calls_keeps_chain_after_last_fd (3c) | PASS 0.10 | PASS / PASS |
| TestSyncKernelPluginConfigsWriteBankBeforeHeader | kernel_plugin_xdp_linux::tests::root_sync_kernel_plugin_configs_write_bank_before_header (3c) | PASS 0.00 | PASS / PASS |
| TestKernelNetfilterPluginPipelineIntegration | plugin_dataplane_linux::tests::root_kernel_netfilter_plugin_pipeline_integration (3c, finished) | PASS 5.97 | PASS / PASS |
| TestKernelNetfilterPluginPriorityIntegration | ...::root_kernel_netfilter_plugin_priority_integration (3c) | PASS 3.29 | PASS / PASS |
| TestKernelNetfilterPluginNamespaceRecreateIntegration | ...::root_kernel_netfilter_plugin_namespace_recreate_integration (3c) | PASS 0.16 | PASS / PASS |
| TestKernelNetfilterPluginInitialMissingNamespaceRecoversIntegration | ...::root_kernel_netfilter_plugin_initial_missing_namespace_recovers_integration (3c) | PASS 0.14 | PASS / PASS |
| TestPluginMapHandoffKeepsPreservedMaps, ...SkipsMapsThatDoNotMatchTheirRecord, ...NeedsHotRestart | plugin_map_handoff_linux::tests::root_plugin_map_handoff_{keeps_preserved_maps,skips_maps_that_do_not_match_their_record,needs_hot_restart} (3c) | PASS 0.00 each | PASS / PASS |
| BenchmarkKernelXDPPluginChain | kernel_plugin_xdp_linux::tests::root::root_benchmark_kernel_xdp_plugin_chain (a timing test) | ns/op: plain 29.0; dispatcher with 0, 1, 2, 4, 8 hooks 33.3, 68.2, 94.1, 145.0, 249.4 | PASS / PASS; kernel ns/op plain 27 / 27, dispatcher with 0, 1, 2, 4, 8 hooks 33, 70, 97, 153, 274 / 32, 66, 91, 140, 241 (the same dispatcher object: the box's run-to-run spread) |

The root run also passed the other root tests of the touched modules (the
four 3c pipeline map and rebuild cases and
root_plugin_dataplane_runtime_attaches_tc_observe_plugin): 40 tests. No Go
test failed and no Rust port failed, so 4d has no Rust behaviour fix. The
whole unit suite on the box passed plain (1826) and kfuncs (1834), TMPDIR
empty afterwards (a first run lacked the bundled plugins in the tree and
failed the two lan_core bundled-tree cases; the tree now has 4c's plugins
too); Windows `riir_test -p veer-app`
green plain and kfuncs (library 1377 passed).

**Checked and finished** (the ports 3c-9 and 3c-10 had made): the netfilter
pipeline case adds Go's nftables output chain in the namespace; the TC
fallback case waits for the dispatcher's plain counter after the drop frame
as Go does; the XDP chain case reads its counters through the runtime's map
controller (Go's `GetPluginMapValue`) and waits as Go's
`waitKernelXDPPluginCounterAdvance` does; the chain and fallback cases put
`VEER_RUNTIME_STATE_DIR` back afterwards (they had left it pointing at a
removed directory) and close their runtimes on failure; the map handoff
case removes its marker directory (the one entry the root run left under
TMPDIR). The XDP-to-TC chain needed no 3c-10 work after all: the ordered
runtime's plugin snapshot and map controller are reached through the
`KernelRuleRuntime` trait, as production code reaches them.

**Changes besides the tests.** `XdpPluginState::attachments_healthy_locked`
is `pub(crate)` (the TC egress case calls it, as Go's did); lib.rs declares
the test-support module.

**Not ported, and what differs.** Every check of the Go tests is kept, with
these differences of harness: the socket helpers are threads in the named
namespaces instead of processes under `ip netns exec`; Go's full-NAT probe
started tcpdump captures it only printed on failure (dropped); Go's subtests
(tcx and cls_bpf, transparent and full-nat) run one after the other in one
Rust test; the probe helpers drive TCP only (all these tests probe TCP);
BenchmarkKernelXDPPluginChain is a timing test with a fixed repeat count
(`VEER_XDP_PLUGIN_BENCH_REPEAT`, default 1000000) that prints the kernel's
ns/op per case instead of Go's adaptive b.N. TestKernelNetfilterPluginPerformance
belongs to the perf group and is not ported.

**Coordinator rerun** (same day, every input rebuilt from the tree with
`plugin_pipeline_build.sh`; the Rust binaries byte-identical in size to the
agent's): the 34 Go originals pass and the benchmark gives the same ns/op
within 2 %; the 40 Rust root tests pass plain and kfuncs, no test skipped;
the whole unit suite passes plain (1826) and kfuncs (1834), run through 4c's
`plugin_integration_run.sh` over 4c's tree (`VEER_TEST_NATIVE_ECHO` and
`VEER_REQUIRE_NATIVE_PLUGINS=1` set, so no native-plugin case skips).
TMPDIR empty after every run; the host's links, default route, rules and
named namespaces the same before and after. Windows `riir_test -p
veer-app` green plain and kfuncs (library 1377).

**Rerun.** On the development host:

```sh
source scripts/riir/env.sh
export CARGO_TARGET_DIR=/d/DevCache/cargo-target/veer-riir
PLUGIN_PIPELINE_ARTIFACTS=<release.sh clone> \
  bash crates/veer-app/tests/gocompat/plugin_pipeline_build.sh <out>
```

Copy `<out>/tree.tgz`, one binary `.gz` at a time (`app.test`,
`veer-app-plain`, `veer-app-kfuncs`; about 60 and 190 MB unpacked; the root
disk has room for one, /dev/shm does not) and `plugin_pipeline_run.sh` to
the test host, unpack, then as root:

```sh
sh plugin_pipeline_run.sh <tree> go <app.test> <out>          # the Go originals
sh plugin_pipeline_run.sh <tree> go-bench <app.test> <out>    # BenchmarkKernelXDPPluginChain
sh plugin_pipeline_run.sh <tree> rust-root <veer-app> <out>   # the Rust root tests of 4d's modules
sh plugin_pipeline_run.sh <tree> rust-unit <veer-app> <out>   # the whole Rust unit suite
```

`PLUGIN_PIPELINE_FILTER` selects tests (a Go `-test.run` pattern or libtest
filters, `--exact <name>` for one). Go and the Rust root tests take about
two minutes each (a topology case about 5 s), the unit suite about 400 s.
Delete the binaries, tree and output afterwards.
