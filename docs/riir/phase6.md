# Phase 6 — cutover (draft, 2026-12-02)

The user's plan (2026-11-30): when phases 4 and 5 are done, `riir` goes
into dev in full and dev keeps only Rust: the Go sources, Go tools and
Go-only scripts leave it, and scripts, release and CI work without Go.
After testing on dev, main's Go code is archived in a branch of its own
and main becomes Rust too: Rust is the mainline, Go lives only in the
archive branch. Every step below needs the user's OK at the time.

## Where things stand

- origin/dev is the Go baseline itself (d136a63, no commits since), and
  `riir` contains it (124 commits on top), so riir -> dev is a
  fast-forward; no Go fix made after the baseline needs porting.
- The packaging is already Go-free: release.sh builds the Rust daemon
  (cargo-zigbuild, zig 0.15), bootstrap.sh and deploy.sh only use
  `GOARCH` as the name of the architecture suffix, and the release
  package's names and layout are Go's (RIIR.md §3.5). The Release
  workflow on riir builds without Go.
- Go is left in: the Go daemon (internal/, main.go, go.mod, go.sum),
  kernel/source.go (the Go build's embed of the kfuncs module source; the
  Rust build embeds it through crates/veer-app/build.rs), two generators
  whose output is committed (scripts/riir/typegen for model.rs and the
  round-trip tests, crates/veer-gocompat/tests/fixtures/gen for the gocompat
  tables and fixtures), and the gates: plugin-release.yml sets up Go (8
  setup-go steps) to build the black-box driver (go_driver_build.sh: the
  checkout's Go test sources with blackbox_driver.patch) and runs it
  against the Rust daemon, through verify-plugin-release.sh and the
  verify-*.sh platform scripts. The gates' in-process Go tests were
  ported in 4c-4g (verify-plugin-release.sh runs the Rust ports by
  libtest name); only the black-box tests still need Go.

## Decisions before the dev merge

1. **The black-box driver.** The gates drive the Rust daemon with 34 Go
   black-box tests (and the PPPoE black box), built from the checkout's Go
   sources. On a Go-free dev:
   - (a) build the driver in CI from a fixed Go source, the tag
     `riir-go-baseline` or the archive branch: go_driver_build.sh checks
     that ref out next to the tree. Coverage stays as it is; the driver
     stays at the baseline, so behaviour added after the cutover needs
     Rust tests. Needs the tag pushed (today it is local only), or the
     archive branch made before the dev merge.
   - (b) port the black-box tests to Rust (cargo integration tests that
     start the binary). Removes Go from CI entirely; the larger job.
   Proposal: (a) now, (b) as later work.
   What (b) takes, test by test: [go-driver.md](go-driver.md).
2. **The archive branch's name** (for example `go-archive`), and whether
   `riir-go-baseline` is pushed.

Decided 2026-12-02 (by the coordinator, under the user's delegation of the
steps that leave main alone): 1 is (a), with the commit hash d136a63
instead of a tag, so `riir-go-baseline` stays local; 2 is `go-archive`,
created from main right before dev -> main.

## Steps

1. **On riir, no merge yet:** remove internal/, main.go, go.mod, go.sum,
   kernel/source.go and its test, and the two generators (their sources
   stay in the archive; the generated files' headers name it); the gates
   build the driver as decided in 1; the verify-*.sh scripts and the
   README and docs lose their Go build paths. Pass: both workflows green
   on riir, and a bootstrap from source on the test box.

   Done on riir (2026-12-02, 5233b71..d5691ac, pushed; riir is not dev,
   so nothing deployed changes): the Go files of internal/ (its eBPF, web, web_test, web_e2e
   and pluginworker stay), main.go, go.mod, go.sum, kernel/source.go and
   its test, scripts/riir/typegen and crates/veer-gocompat/tests/fixtures/gen
   are gone. The generators were never in the Go baseline (riir added
   them), so they live in this history before the removal, not in d136a63
   or an archive of main; crates/veer-model/README.md says how to run them.
   The driver follows 1(a) with the commit instead of the tag:
   crates/veer-app/tests/gocompat/go_source.sh puts d136a63 (git archive,
   `git fetch --depth 1 origin <hash>` in a shallow checkout; origin/dev
   has it, so nothing needs pushing) or VEER_GO_SRC in a directory;
   go_driver_build.sh and the A/B build scripts build from it.
   blackbox_driver.patch also lets findRepoRoot take a Cargo.toml next to
   internal/app/ebpf (the gates run the driver in this tree). CI pins Go
   1.26.11 (the baseline's go.mod); the jobs that build the driver as root
   fetch the baseline as the runner user first (git refuses a checkout
   root does not own). The platform scripts' Go test binary option is
   gone. Checked locally (driver build and vet, cargo check of the
   workspace, the Windows tests of veer-app, veer-gocompat and
   veer-model, the WebUI Node tests) and on the test box (the driver's
   mutation group from a tree without go.mod against the 361304f Rust
   binary: both tests pass). Both workflows pass on d5691ac: Plugin
   release gates run 46737779048 (17 of 17 jobs; each fetched d136a63 by
   hash and built the driver from it) and Release run 46737786809. The
   gate perf group ran on the test box after all and passes (phase5.md
   §12).

   Bootstrap from source (2026-12-02, a throwaway PVE VM: Debian 13
   template, 4 cores, 8 GB, generic kernel 6.12.118 with headers; deleted
   afterwards), `bootstrap.sh` with VEER_REF=riir from a bundle of riir,
   VEER_DOWNLOAD_REGION=cn, VEER_INSTALL_RUST=1:
   - The default run failed after 650 s with "No space left on device":
     /tmp is a 3.9 GB tmpfs and the build peaked at 6.3 GB (Rust
     toolchain 1.7 GB, repository 4.5 GB, most of it the dev-profile
     build of release.sh's release checks with debug info and
     incremental state). With the work directory on disk the same run
     passed (869 s; service, readyz, WebUI, API, no journal errors).
   - Fixed in 1316fde (the VM ran it as 0f5ded7, whose space figures
     were then set from these measurements): release.sh builds the checks without debug info
     and incremental state; without VEER_WORKDIR a source build takes the
     first of /tmp and /var/tmp that has the room and is not a tmpfs; a
     source build stops before installing anything when the work
     directory is too small (scripts/verify-platform-behavior.py tests
     both; on the VM a 1 GB work directory stopped in 3 s, saying how
     much it needs).
   - Then the default path again, over the running install with five
     bundled plugins enabled and VEER_BUILD_KERNEL_MODULE=1
     VEER_INSTALL_KERNEL_MODULE=1 (PVE's deploy): /var/tmp chosen, peak
     3.35 GB (toolchain 1.69, repository 1.72), the plugin bundle built
     for the installed plugins, veer_kfuncs built and loaded, hot restart
     through readyz, the five plugins active, no journal errors (757 s).
     The first attempt stopped at `make: not found`: make is a stated
     requirement of the module build that bootstrap does not install, as
     in the Go baseline.

   CI on 26d900e: Release passed; the gates' portable job failed
   `plugin_process_handoff_linux::tests::handoff_file_follows_go`
   (NotFound reading the handoff file it had just written; the same test
   failed once on 2026-11-30). The test's StateDir declared the ENV_LOCK
   guard before its HotRestartTestEnv, and struct fields drop in
   declaration order: the lock was released before the environment was
   put back, so a test that took the lock next could have its state roots
   reset under it. Fixed in f0aa93e (the env field first); the other
   guards that hold ENV_LOCK restore the environment in a Drop impl,
   which runs before any field is dropped. Reproduced on the test box
   (2026-12-02) only with a delay added at the start of
   HotRestartTestEnv's drop, 30 runs of the module each: at 300 us the
   old order failed 8 times, every time this test at the same line with
   the same NotFound, and the new order never; at 0, 2000 and 8000 us
   neither failed (new order 0 of 120 in all). Without the delay neither
   order failed in 150 runs, nor in 200 pinned to one busy CPU. Both
   workflows pass on
   f0aa93e: Plugin release gates run 46813735867 (17 of 17 jobs) and
   Release run 46813741252.
2. **riir -> dev** (OK). Tell the OVH session first: the OVH server deploys
   dev, so its next update moves it from Go to Rust by hot restart (the
   path 5b verified).

   Done 2026-12-02 (the user delegated the steps that leave main alone):
   the OVH session was told, then dev was fast-forwarded d136a63 ->
   598761e and pushed; main is unchanged. CI on dev 598761e: Release run
   46816325464 passes; Plugin release gates run 46816325524 passes on
   attempt 2 (attempt 1 lost only platform-runtime on arm64, to a
   half-synced ports.ubuntu.com index in apt-get update).
3. **Test on dev** (OVH runs it; how long is the user's call). Started
   2026-12-02; the user chose one week, to 2026-12-09. OVH updated the
   same day by deploy.sh hot restarts, 0745351 -> Go d136a63 -> Rust
   7f400f1 (reported by the OVH session; both pre-checks "hot", the probe
   through the server answered 139/139 and 152/152, the held idle TCP
   stream was not cut; the port-forward TCP stall of 5b was not measured,
   the stream sent no data). Two findings it reported, both seen on Go
   versions too:
   - After each hot restart "plugin worker resource limits unavailable:
     delegated cgroup contains a process outside the Veer process tree".
     The check runs once per daemon and its error is kept for the rest of
     the run (plugin_host_sandbox_linux.rs, as in Go): the worker and its
     managed processes run without limits, and with the default
     plugins_min_sandbox_level a new managed process is refused. Fixed
     below.
   - The TC attachments went from 12 to 11 after a hot restart on
     2026-11-29: enp5s0f0 (a port of vmbr0) has no forward hook any more,
     only reply. Forward hooks follow the rules' resolved in-interfaces,
     and OVH's backups from 11-19 to 12-02 name only vmbr0 there, so no
     rule asks for a forward hook on enp5s0f0 today. That restart kept
     version 0745351 and turned plugins on; the 12 was logged by the old
     process, whose config had them off. What the extra one was stays
     open: the log gives only a count. Go d136a63 and Rust 7f400f1 both
     hold 11, so it is not a Rust difference.

   **A/B of the Rust on dev against the Go baseline** (2026-12-02, test box
   as in phase5.md §12). The CI package of dev 598761e (`veer
   598761ec0d63`) against the d136a63 package (`veer d136a63c8043`), with
   phase5.md's harness, inputs and judgement (§3). Between 361304f, the
   candidate phase 5 passed, and 598761e no product source changed; this
   is the check of the package dev actually ships.
   - Control plane (15:32-17:10, results-20261202-153229): 3 rounds of
     "go rust", `AB_IDLE=600`. 57 of 63 rows pass. The daemon's idle Pss is
     33.9 MB against 64.6, its Anonymous 10.8 against 29.2, the service's
     total Pss 102.3 against 129.9; a WAN flap costs the service 81 ms of
     CPU against 112 and the daemon 54 against 86; idle CPU is 1.64 % of a
     core against 1.62 (Go's spread 0.25). No panic in any round, two log
     error lines in every round of both, the host state unchanged.
   - The six rows that do not pass are sing-box's memory (managed: idle and
     load peak, Pss, Rss and Anonymous), 60.8 against 56.8 MB idle Pss.
     The process had 6 MB of huge pages in each Rust round and 2 MB in each
     Go round. Without the huge pages the rows pass: idle Pss 54.76 against
     54.77, Rss 55.74 against 55.68, Anonymous 9.02 against 9.21; load peak
     58.12 against 57.79, 59.10 against 58.70, 12.05 against 12.18. It is
     the same binary with the same THP setting under both; phase5.md §11
     shows why Rust's gets the pages (the Rust daemon runs with THP off and
     takes none). The same cause as phase 5's finding. By §3 these rows
     have to be rerun; see the rerun below.
   - Forwarding (17:10-17:39, results-20261202-171045): 3 rounds of "go
     rust". 33 of 33 judged rows pass; the other two (the TC programs of
     the bulk port forward) were not sampled, as in phase5.md §12. The
     userspace forwarder's payload per daemon CPU second is higher for
     Rust (bulk 3641 against 2844 MiB, UDP 1.63 against 1.19).
   - **Rerun by §3** (2026-12-02 20:49 to 2026-12-03 02:26; Rust is the CI
     package of dev 4ec7025, after 598761e only the cgroup fixes and
     deploy.sh). Every row that failed has passed in fresh rounds; the rows
     that failed on the way and passed on their rerun are listed too.
     - Control plane, first rerun (results-20261202-204933): 61 of 63. All
       six sing-box rows pass, but with a wider Go spread than before (idle
       Pss 2.68 MB). New: keeper Pss, idle and load peak, 0.52 against 0.55
       MB (allowed 0.026).
     - Control plane, second rerun (results-20261203-004737): 63 of 63, the
       sing-box rows 56.90 against 56.96 MB idle Pss, 9.74 against 9.88
       Anonymous, the keeper rows 0.54 against 0.54.
     - Forwarding, all scenarios (results-20261202-231755): 32 of 33. New:
       egress NAT bulk under tc, 2225 against 1996 MiB/s (Go's spread 52).
       Fresh rounds of that scenario (results-20261203-000405): 1949 against
       1941, pass.
     - The two TC rows of the bulk port forward, sampled with 4 GiB a
       connection: reply_ingress passes; forward_ingress 1532 against 1696
       ns (allowed 77) and the tc rate 4141 against 3619 MiB/s (allowed 307)
       failed (results-20261202-234454). Fresh rounds
       (results-20261203-000623): 1976 against 1780 ns, 3107 against 3397
       MiB/s, pass. In those and in the order control the xdp subtest
       failed in 4 of 6 rounds of each version: 64 GiB took longer than the
       harness's 120 s per connection (the box was slower then). It is the
       enlarged test's limit, not a result; the xdp row passes at 1 GiB.
     - The program tags are the same in both versions and no source of the
       data path changed since 598761e. The failed bulk rows did not
       repeat, and neither did the faster Go: over 12 rounds each of NAT
       bulk the medians are 2019 (Go) and 1972 MiB/s (Rust), over 9 of the
       4 GiB port forward 3745 and 3572, over 6 of the 1 GiB one 3679 and
       3933. One order control ("rust go", 3 rounds) gives no sign of an
       order effect; its last round was far slower for both (NAT bulk 1156
       Go, 1820 Rust), so the box itself was moving.
     - Not settled: a diagnostic with sing-box's THP off for both
       (AB_SB_NOTHP, results-20261202-222741) has sing-box's idle Anonymous
       at 10.1 against 11.19 MB (allowed 0.5). The regular runs show it
       equal, and the load peak is equal there too; it is one run of a
       non-§3 setup and was not repeated.
   **Plugin cgroups and hot restarts** (2026-12-02; Go has the same code).
   A hot restart leaves the userspace workers (shared proxy, rule and range
   workers) running in the unit's cgroup. Reproduced on the test box with
   the hand-over harness, plus a site so that a shared proxy runs, and the
   CI package of dev:
   - rust -> rust with a managed process: the successor's preparation fails
     on "cleanup orphan Veer main cgroup veer-main-<old>: ... device or
     resource busy" (the proxy is in there) and the limits never apply. The
     text OVH reports is the other form, for a process in the root cgroup;
     there it would be the proxy of a daemon that had no limits itself
     (go -> dev leaves the proxy in the root; the next restart was not run
     on the unfixed package).
   - The first design of the fix, retrying the "outside" failure, did not
     help: this failure is another one, and rust -> rust keeps the proxy for
     good.
   - Worse, with limits applied, a userspace worker and **no** managed
     process (no sing-box), the hot restart fails: systemd cannot place the
     successor in a root whose controllers are enabled ("Failed to attach to
     cgroup ...: Device or resource busy", 219/CGROUP), on go -> go and rust
     -> rust alike. The shutdown gave the controllers back only when it
     handed off managed processes.
   Fixed:
   1. Busy `veer-main-<pid>` leaves stay instead of failing the
      preparation; a later daemon removes them once empty.
   2. The handed-over processes (userspace-workers.json and the keepers of
      handoff.json, by pid and start time) count as the daemon's own, with
      what they started. userspace-workers.json is now read before the
      control runtime starts.
   3. Every hot-restart shutdown gives the controllers back
      (plugin_process_handoff_linux.rs); if it cannot, it stops the
      userspace workers so that the successor can start. It turns off the
      plugin tree's own controllers first instead of removing the leaves of
      workers that are still exiting (the second try failed on that: without
      a managed process the close takes 60 ms and the worker's leaf was
      busy, so the proxy was stopped; the managed-process path ran the same
      code and kills the handed-off processes on that error).
   Verified on the test box with a local build (zig 0.15.2; its eBPF
   objects are not the CI's) and the CI dev package as the old side:
   - root_delegated_cgroup_with_handed_over_workers (new, in a delegated
     scope of its own) passes.
   - go -> dev -> fixed: the dev daemon has the limits unavailable, the
     fixed one applies them to the worker and the managed process (17/17).
   - rust -> rust and go -> rust with sing-box: limits kept, the proxy kept
     on rust -> rust, 17/17 checks each.
   - rust -> rust without sing-box, twice: restarts, limits applied, proxy
     and streams kept (the two failing checks are "keeper kept" and
     "managed kept", which do not apply).
   A daemon that dies without its shutdown (crash, kill -9) leaves the
   controllers enabled, and so does one without this fix: with a left-over
   userspace worker the unit then cannot restart (219/CGROUP on every try).
   deploy.sh's unit now has `ExecStopPost=-+.../veer-runtime-prepare
   --release-cgroup`, which turns them off; systemd runs it in the unit's
   `.control` leaf (systemd 252), and elsewhere it does nothing. Test box,
   local build, no sing-box unless noted:
   - kill -9 without it: 219/CGROUP, as before. With it the unit starts
     again, with and without sing-box, and go -> go alike.
   - go -> fixed hot restart with limits, a userspace worker and no managed
     process: restarts, limits applied, streams kept (failing checks:
     "keeper kept" and "managed kept", which do not apply).
   Then open, and the same on Go (go -> go gives the same log lines; fixed
   below): after a kill -9 the dead daemon's shared proxy lives on. It keeps port 80 and
   asks the new daemon to register every 2 s, which rejects it
   ("unexpected peer pid"); the new daemon's own proxy cannot listen, and
   /readyz stays 503 (180 s). Kernel rules are back. Ending the old proxy
   by hand should clear it (not run).

   **OVH on 4ec7025** (2026-12-02, reported by the OVH session; not
   checked here): hot restart by deploy.sh, limits applied, the
   ExecStopPost in the unit, no 219. /readyz unavailable for about 16 s
   (the initial dataplane reconcile took 15.2 s), kernel forwarding 180 of
   180, new connections 1 of 181 refused on 80 and 0 of 105 on 443. Not
   tested there: VM egress, RDP, QUIC, a new managed process, kill -9.
   The kept 80/443 connections ended about 2 s after the old proxy began
   to drain: the daemon's 2 s check stops a draining shared proxy that does
   not count as running (crates/veer-app/src/procmgr_monitor.rs:268-295),
   so drain_timeout_hours has no effect across a version change. Go has the
   same code. A restart of the same binary keeps the proxy.

   **Both proxy faults fixed** (2026-12-03, be44b83; the user chose to fix
   them on dev). Go had both.
   - Crash: a worker that registers although it started before this
     daemon and is in none of its slots, draining entries or hand-over
     records was left by a daemon that died; it is stopped (SIGTERM, then
     SIGKILL after 3 s) instead of rejected every 2 s, and its
     registration does not count as a failure (which kept the daemon
     unready).
   - Upgrade: a draining shared proxy is no longer stopped by the
     monitor; it exits by itself after its last connection (its drain
     check, every 2 s), and the drain timeout (default 24 h) stops one
     that does not. A later hot restart still stops a proxy that is
     draining, as before.
   Test box, the hand-over harness with no sing-box and two shared-proxy
   sites, a 45 s download through one of them across the restart (harness
   b768abe: AB_HO_STOP_POST, AB_HO_KILL, AB_HO_MID). Old side Go d136a63;
   "dev" is the CI package of 4ec7025, "fixed" a local build of be44b83:
   | run | restart | /readyz after | site answers after | download |
   |---|---|---|---|---|
   | dev, kill -9 | crash, unit restart | none in 180 s ("unexpected peer pid" every 2 s) | - | - |
   | fixed, kill -9 | crash, unit restart | 15.3 s, the old proxy stopped as "left by a previous daemon" | 17.8 s | cut by the crash |
   | go -> dev | hot restart | 9.4 s | 12.1 s | cut 2 s after draining began ("stopping stale draining shared worker") |
   | go -> fixed | hot restart | 9.8 s | 12.3 s | complete; the old Go proxy exited 1 s after it |
   | go -> dev -> fixed | hot restarts | 10.2 s | 12.8 s | complete; the old dev proxy exited when it ended |
   The upgrade runs need the unit's ExecStopPost: without it go -> dev and
   go -> fixed fail alike (the Go daemon leaves the controllers enabled
   with a userspace worker and no managed process, 219/CGROUP, as above).
   In every run the checks that do not apply without sing-box ("keeper
   kept", "managed kept") fail, and after a kill -9 those of a hot restart
   (kept streams and maps). Windows: veer-app and veer-sys tests pass.
   CI on riir b768abe: Release run 47046987604 and Plugin release gates
   run 47046994464 (17 of 17 jobs) pass.

   **The churn soak's descriptor check on dev 894537f.** Plugin release
   gates run 47049625787 failed flow-churn twice: TestDaemonChurnSoak's
   descriptors grew by 13 over the 10 leak cycles (140 -> 153, 144 ->
   157; the limit is 12). The same code passed on riir b768abe (+5), and
   before the fixes the gate saw +12 (361304f), +10 (598761e), +8
   (d5691ac), 0 and +4. The end counts are steady (153-159); the
   baselines are not (140-154), and a low baseline is a failure. Test
   box, the gate's 10/10 cycles, the CI packages of 598761e and 894537f
   alternating, three runs each, descriptors by kind (sockets by
   protocol and state): all pass, 598761e +4, 0, +3, 894537f 0, 0, +5.
   What grows is the same in both: SQLite connections to forward.db (+3
   to +5) and 2 packet sockets. The baseline daemon was started by the
   phase's second hot restart and has run one cycle. The managed network
   goes off and on only in cycles 11, 15 and 19, so it has not done that
   yet, and the poller's keep-alive connections are 2 at both samples.
   Not a leak and not the fixes: the failed job was rerun, and passed
   (144 -> 150), so run 47049625787 is green.

   **The check leaves the database out since 2026-12-09.** It failed
   again on unchanged code (+16 on f4b360b, +22 on main 842a4c4) and on
   dev 647898a (144 -> 162). The SQLite descriptors are why: in WAL
   mode every connection holds a shared lock on forward.db, so the unix
   VFS parks a closed connection's descriptor for reuse while any other
   connection is open, and their number is the high-water mark of
   concurrent connections (13 to 29 at the same point in both builds,
   also with the poller paused). The driver patch now counts
   descriptors on forward.db* apart and only logs them. Test box, 10/10
   cycles, ae0246a and 647898a alternating, three runs each: the other
   descriptors grew by 0 in all six, the database's by 0 to +12.

   **Later dev commits on OVH.** f4b360b (panel tokens kept as SHA-256
   on new installs) from 2026-12-04 08:59 UTC and fd47dd0 (P-384 panel
   certificates, X25519MLKEM768 or P-384 key exchange) from 2026-12-06
   06:13 UTC, both by hot restart. Config byte-identical, tokens still
   plaintext, keep-alive connections kept; OVH serves the panel over
   plain HTTP, so the TLS change does not apply there. A read-only check
   on 2026-12-05 found no restart, no error line and no growth (RSS 43.7
   MB, 173 descriptors, 72 threads). Not tested on OVH: VM egress and
   recovery from a kill -9.

   **The test ended on 2026-12-08**, a day early, by the user's decision.

   **Release rehearsal of dev fd47dd0** (2026-12-08, test box, the 5b
   method of phase5.md §7: `ab_riir_box.sh <stage> rehearsal`). Inputs:
   the dev Release run 47613961805's package (`v0.0.0-fd47dd069836`), the
   v0.4.2 release assets and v0.4.2's bootstrap.sh, fd47dd0's
   bootstrap.sh, the 5a plugin bundle and sing-box. Since the 5b
   candidate, bootstrap.sh and deploy.sh have changed (cgroup
   ExecStopPost, token hashing for new installs, the source-build work
   directory); plugins/ has not.
   | Step | Result |
   |---|---|
   | 1. v0.4.2 install (bootstrap, release mode) | rc 0, 3.3 s |
   | 2. setup | all 7 plugins active, converged by itself in 11.3 s |
   | 3. upgrade to fd47dd0: bootstrap | rc 0, 14.3 s, verdict hot; unready 10.64 s |
   | ... plugins; processes | 5 bundled plugins reinstalled (same versions, different files), vpn_core kept; keeper and sing-box kept, worker replaced, 4 adopted lines, no cold line |
   | ... config.json; counters | unchanged (tokens stay plaintext); none went down, all still counting |
   | ... streams | largest gap: forward 28.7 ms, NAT 23.6 ms, UDP 18.6 ms with 0 of 7419 lost and one NAT peer |
   | ... diff; checks | brlan's reply_ingress detached (tc attachments 30 -> 28), the pin, the worker; 20/20 |
   | 4. rollback to v0.4.2: bootstrap | rc 0, 15.0 s, verdict hot; unready 10.95 s |
   | ... streams | largest gap 112 ms (all three at the same instant), UDP 0 of 12919 lost |
   | ... diff; checks | the worker only; 20/20 |
   | error lines; panics; cold lines | 0; 0; 0 |
   The same as 5b, including the baseline detach of brlan's reply_ingress
   (phase5.md §7, finding 3). The host was unchanged after the run; the
   stage directories were deleted.

4. **The archive branch** from main (Go), pushed (OK).
5. **dev -> main** (OK), then a release with hand-written notes
   (release-process), then the PVE deploy (OK each).
