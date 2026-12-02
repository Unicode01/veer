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
     takes none). The same cause as phase 5's finding, not a new
     difference; by the letter of §3 the rows still fail.
   - Forwarding (17:10-17:39, results-20261202-171045): 3 rounds of "go
     rust". 33 of 33 judged rows pass; the other two (the TC programs of
     the bulk port forward) were not sampled, as in phase5.md §12. The
     userspace forwarder's payload per daemon CPU second is higher for
     Rust (bulk 3641 against 2844 MiB, UDP 1.63 against 1.19).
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
   Open, and the same on Go (go -> go gives the same log lines): after a
   kill -9 the dead daemon's shared proxy lives on. It keeps port 80 and
   asks the new daemon to register every 2 s, which rejects it
   ("unexpected peer pid"); the new daemon's own proxy cannot listen, and
   /readyz stays 503 (180 s). Kernel rules are back. Ending the old proxy
   by hand should clear it (not run).

4. **The archive branch** from main (Go), pushed (OK).
5. **dev -> main** (OK), then a release with hand-written notes
   (release-process), then the PVE deploy (OK each).
