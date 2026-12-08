# Spike: a Rust eBPF loader with Go-loader parity

Question: can a Rust loader load Veer's existing eBPF objects exactly the way
the Go daemon does (github.com/cilium/ebpf v0.22), on the kernels Veer
supports, and adopt the maps a Go daemon pinned for a hot restart?

Answer: yes. On 6.12, 5.10.0-32 and 5.15.0-25 every program the Go loader
loads also loads from the Rust loader, with the **same kernel program tag**
(a hash of the instructions, map fds zeroed) and the same verifier counts for
all 86 programs per kernel. The TC programs attach and detach cleanly through
cls_bpf and tcx, XDP through the netlink XDP attribute, and the Rust loader
adopted the maps a real Go daemon (`riir-go-baseline`, d136a63) pinned while
a TCP connection kept running, with every entry intact.

Snapshot: branch `riir` at 5d50322 (Go code identical to `riir-go-baseline`
d136a63), objects `internal/app/ebpf/{forward-tc-bpf,forward-xdp-bpf,
plugin-xdp-dispatcher-bpf,veer-kfuncs-*-probe-bpf}.o` from the working tree
(the ones a Go build embeds; the stale `-stats.o` files are not used).
Test box <test-box> (Debian 12, 6.12.117+deb12-cloud-amd64), run 2026-11-25.

| Item | Result | Key numbers |
|---|---|---|
| 1. Load parity on 6.12 | **pass** | 86/86 programs identical to Go (raw insns, `processed N insns`, xlated insns, prog tag); TC s0 1,588,075 / s1 1,615,514 verified insns in total, worst program 164,163 |
| 2. 5.10 and 5.15.0-25 | **pass** | both kernels 86/86 identical to Go; worst 208,264 (5.10) and 487,322 (5.15.0-25, `forward_ingress_v4_plugin_post_lookup_continue`, stats on) |
| 3. Attach | **pass** | cls_bpf and tcx with the Go priorities/handles/anchors, legacy and pipeline program sets, XDP driver mode on veth; IPv4+IPv6 ping passes, every attached program ran (run_cnt 6-8), nothing left after detach |
| 4. Adoption from Go | **pass** | 7 pinned maps adopted under the successor names (active -> `*_old_*` banks, `stats_v4`), same map IDs, same key sets before and after the load, each referenced by 12-27 of the new programs; the Go daemon's TCP client survived |

## 1. The loader (`crates/veer-ebpf`)

New workspace member, library plus a spike driver binary
(`veer-ebpf-spike`), 860 KB static musl build.

- **aya-obj 0.2.1** (no `std` feature, so the crate also builds on Windows)
  parses the ELF and BTF, patches `.rodata`, fixes up and sanitizes BTF for
  the running kernel, relocates maps (fed with our fds, so any fd can stand
  in for any map name), and links BPF-to-BPF calls. aya's high-level loader
  is not used.
- **Own syscall layer** (`sys.rs`, libc): MAP_CREATE/FREEZE/LOOKUP/UPDATE/
  DELETE/GET_NEXT_KEY, OBJ_PIN/OBJ_GET, OBJ_GET_INFO_BY_FD, BTF_LOAD,
  PROG_LOAD (log buffer, func_info, line_info, fd_array), LINK_CREATE (tcx,
  with `BPF_F_AFTER|BPF_F_ID|BPF_F_LINK` anchors), LINK_DETACH, PROG_QUERY,
  ENABLE_STATS, PROG_TEST_RUN, BTF_GET_NEXT_ID/FD_BY_ID; feature probes for
  BTF kinds, mmapable maps and `bpf_ktime_get_coarse_ns`.
- **Own netlink** (`netlink.rs`): clsact QdiscReplace, cls_bpf
  FilterReplace/FilterDel (direct-action, `ETH_P_ALL`, name), and
  `IFLA_XDP` set/clear, byte-compatible with vishvananda/netlink.
- **Ported from Go**: `foldKernelLoadSettings` (`fold.rs`, on the linked raw
  instructions after relocation: a read is a `ld_imm64` with
  `BPF_PSEUDO_MAP_VALUE`, the `.rodata` fd and the setting's offset),
  `useKernelCoarseClock`, `ApplyMapCapacitiesWithOccupancy` for decided
  capacities (`capacity.rs`; profiles `smoke` 64/128/64, `small`
  16384/65536/65536, `default` 16384/262144/262144), the tail-call targets of
  `configureTCKernelProgramChain` (+ egress NAT new, ICMP error, fragment
  chains) and `configureXDPProgramChain` (`chains.rs`), and the hot restart
  pieces (`hotrestart.rs`): state/metadata paths and env vars, metadata
  validation (strict and ABI mode), `buildTCKernelHotRestartMapState`,
  `compareKernelHotRestartMapReplacement` with the flexible-capacity list and
  the flow layout-copy rule, and `kernelCollectionSpecWithReplacementMapCapacities`.
- **cilium semantics reproduced**: program type and expected attach type from
  the section name (`xdp*` gets `BPF_XDP`), kernel object names sanitized and
  cut to 15 bytes, data sections created with `BPF_F_MMAPABLE` when
  supported, `.rodata` filled and frozen before any program is verified,
  replacement maps checked like `MapSpec.Compatible` (type, key, value,
  max_entries, flags) and dup'ed, EAGAIN retried on PROG_LOAD.

### What aya-obj did not do, and how the spike covers it

1. **Section names.** aya-obj refuses the whole object for sections cilium
   accepts: `xdp/veer_plugin_dispatch` and `xdp/veer_plugin_continue` (only
   `xdp/cpumap|devmap` may follow `xdp/`) and `tc` (kfunc probes). `elf.rs`
   renames them in place before parsing, to a same-length name aya accepts
   (`xdp/` -> `lsm/`, `tc` -> `tp`), in `.shstrtab` and in the `.BTF` strings
   that `.BTF.ext` uses to find their func/line info; the program type comes
   from the real name, never from aya's `ProgramSection`.
2. **Extern kfuncs (`.ksyms`).** aya-obj treats the call to an extern as a
   local call and fails. `elf.rs` finds the call sites from the relocations
   (undefined symbol named as a FUNC in the `.ksyms` DATASEC);
   `collection.rs` turns them into `BPF_PSEUDO_KFUNC_CALL` before aya links
   calls and resolves them after linking like cilium's `fixupKfuncs`:
   vmlinux BTF first, then each module's split BTF in load order; a module's
   BTF fd goes into the program's `fd_array` (index 0 reserved) and the index
   into `off`; a missing weak kfunc becomes a call of cilium's poison helper,
   a missing strong one fails. The object BTF is made loadable as libbpf does
   it (`btf_scan.rs`): extern FUNCs become static, the `.ksyms` DATASEC becomes
   an anonymous struct of ints.
3. **Settings, clock, capacities, replacements** are Veer's own steps, applied
   between aya's parse and relocation (see above).

## 2. Load parity on 6.12 (item 1)

Method: the Go numbers come from a scratch test in a `git archive` copy of
`riir-go-baseline` (`crates/veer-ebpf/spike/zz_riir_spike_linux_test.go.txt`,
not added to the repo's Go code): it prepares each spec exactly like
`loadEmbeddedKernelCollectionSpec` / `loadEmbeddedXDPCollectionSpec` (and
checks the instructions equal those functions' output), sizes it like
`TestLoadEmbeddedKernelCollectionsSmoke` (64/128/64), and loads with
`kernelCollectionOptions(nil)` plus `LogLevelStats`. The Rust driver
(`veer-ebpf-spike load`) does the same with `log_level = BPF_LOG_STATS`, then
installs the tail-call targets (20 TC with the plugin pipeline, 7 XDP).
`spike/cmp.sh` joins the two outputs per program.

| Case | Programs | Maps | Folded reads (Rust = Go) | Coarse clock calls (Rust = Go) | Identical programs | Same tag |
|---|--:|--:|--:|--:|--:|--:|
| TC, stats off | 34 | 58 | 356 | 212 | 34 | 34 |
| TC, stats on | 34 | 58 | 356 | 212 | 34 | 34 |
| XDP, stats off | 8 | 36 | 24 | 0 | 8 | 8 |
| XDP, stats on | 8 | 36 | 24 | 0 | 8 | 8 |
| XDP plugin dispatcher | 2 | 6 | 0 | 0 | 2 | 2 |

Load time is the same as Go's (TC 3.8-4.0 s, XDP 0.25 s per collection on
6.12). Same tags mean byte-identical instruction streams apart from map fds,
so folding and the clock switch rewrite exactly the instructions Go rewrites.

What folding saves (Rust with folding turned off, `VEER_SPIKE_NO_FOLD=1`, vs
on; xlated = instructions after the verifier):

| Case | xlated, no fold | xlated, folded | processed, no fold | processed, folded |
|---|--:|--:|--:|--:|
| TC, stats off | 332,425 | 332,178 | 1,587,902 | 1,588,075 |
| TC, stats on | 338,905 | 338,561 | 1,622,273 | 1,615,514 |
| XDP, stats off | 27,598 | 27,581 | 144,461 | 144,490 |
| XDP, stats on | 28,032 | 28,008 | 145,820 | 145,675 |

The folded numbers are Go's numbers (identical per program, above).

**kfunc probes**: the `veer_kfuncs` module is not on the box (no
`/sys/kernel/btf/veer_kfuncs`; modules were not loaded, as instructed), so
only the "module absent" path was tested: both loaders parse the probes,
load their BTF and fail with the same error, kfunc `veer_skb_handoff_v1` /
`veer_kfuncs_wan_v1` / `veer_skb_handoff_ingress_v1` "not supported". The
module path (split BTF lookup, `fd_array`, `PROG_TEST_RUN` result 1) is
implemented but **untested**.

## 3. Older kernels (item 2)

`spike/verify-kernel-load-matrix-riir.py` is a scratch copy of
`scripts/verify-kernel-load-matrix.py`: same busybox initramfs and QEMU
invocation (KVM, `-m 512`), but it takes the vmlinuz files already on the box
(`/root/shortfail/verify/vmlinuz-{5.10.0-32,5.15.0-25}`), runs the Go scratch
test and then `veer-ebpf-spike load` on the same objects in each guest, and
tries the kfunc probes with the Rust loader. Both guests passed in ~22 s.

| Kernel | BTF features probed | Coarse clock | Identical / same tag | Worst program (verified insns) |
|---|---|---|--:|---|
| 6.12.117 | all | yes (212 calls) | 86 / 86 | 164,163 `forward_ingress_v4_plugin_post_lookup_continue` (s1) |
| 5.10.0-32 | func, func_global, datasec | no (helper is 5.11+, Go agrees) | 86 / 86 | 208,264 same program (s1) |
| 5.15.0-25 | + float | yes (212 calls) | 86 / 86 | 487,322 same program (s1) |

On 5.10 the first Rust run failed only in the kfunc probe path: iterating
BTF objects returned E2BIG because 5.10's `bpf_btf_info` has no name fields
(module BTF arrived in 5.11). Fixed by treating E2BIG as "no module BTF"
(not re-run in the 5.10 guest; 5.15.0-25 and 6.12 already ended in the
expected "not supported"); the core objects were unaffected.

Verified instructions per program (Rust and Go identical everywhere; s0/s1 =
`forward_load_traffic_stats` 0/1):

| object | program | raw insns | 6.12 s0 | 6.12 s1 | 5.10 s0 | 5.10 s1 | 5.15.0-25 s0 | 5.15.0-25 s1 |
|---|---|--:|--:|--:|--:|--:|--:|--:|
| tc | forward_egress_pipeline | 20951 | 89699 | 92360 | 124053 | 133408 | 288422 | 404076 |
| tc | forward_egress_v6_pipeline | 14118 | 101903 | 102470 | 120636 | 122415 | 177642 | 181718 |
| tc | forward_ingress | 2569 | 10347 | 11019 | 16998 | 18534 | 17619 | 19969 |
| tc | forward_ingress_dispatch | 10664 | 43371 | 45046 | 68167 | 73773 | 175957 | 272956 |
| tc | forward_ingress_pipeline | 20955 | 89687 | 92348 | 124041 | 133396 | 288399 | 404053 |
| tc | forward_ingress_v4_core | 22324 | 135852 | 137484 | 177684 | 182770 | 335665 | 428935 |
| tc | forward_ingress_v4_egress_nat | 6881 | 28740 | 29658 | 47319 | 49940 | 128062 | 171612 |
| tc | forward_ingress_v4_egress_nat_new | 16906 | 61124 | 61329 | 75509 | 75777 | 123304 | 123463 |
| tc | forward_ingress_v4_fullnat | 250 | 513 | 513 | 513 | 513 | 513 | 513 |
| tc | forward_ingress_v4_fullnat_existing | 2457 | 11497 | 11742 | 10940 | 11784 | 27216 | 32961 |
| tc | forward_ingress_v4_fullnat_new | 9143 | 41137 | 41657 | 32615 | 33657 | 49234 | 50546 |
| tc | forward_ingress_v4_plugin_continue | 23478 | 137243 | 138783 | 171167 | 176214 | 300363 | 355433 |
| tc | forward_ingress_v4_plugin_post_apply_continue | 1146 | 1314 | 1314 | 1314 | 1314 | 1314 | 1314 |
| tc | forward_ingress_v4_plugin_post_lookup_continue | 21796 | 162552 | 164163 | 203603 | 208264 | 390338 | 487322 |
| tc | forward_ingress_v4_transparent | 1819 | 4828 | 5107 | 8108 | 8866 | 8377 | 9497 |
| tc | forward_ingress_v6 | 12832 | 92197 | 92786 | 69584 | 70810 | 118310 | 122140 |
| tc | forward_ingress_v6_pipeline | 14122 | 101890 | 102457 | 120623 | 122402 | 177633 | 181709 |
| tc | fragment_forward_v4 | 300 | 397 | 397 | 397 | 397 | 397 | 397 |
| tc | fragment_reply_v4 | 300 | 397 | 397 | 397 | 397 | 397 | 397 |
| tc | icmp_error_forward_v4 | 935 | 1896 | 1896 | 1877 | 1877 | 2017 | 2017 |
| tc | icmp_error_reply_v4 | 861 | 2545 | 2545 | 1863 | 1863 | 1863 | 1863 |
| tc | reply_egress_pipeline | 13642 | 71292 | 73395 | 66898 | 73894 | 83519 | 95204 |
| tc | reply_egress_v6_pipeline | 8989 | 36842 | 37326 | 34631 | 38496 | 62556 | 69278 |
| tc | reply_ingress | 3222 | 13471 | 14278 | 12506 | 14299 | 14035 | 17531 |
| tc | reply_ingress_dispatch | 6929 | 37147 | 37917 | 33680 | 37717 | 37794 | 44356 |
| tc | reply_ingress_pipeline | 13646 | 71271 | 73377 | 66880 | 73876 | 83505 | 95193 |
| tc | reply_ingress_v4_core | 10211 | 51839 | 52873 | 47729 | 52095 | 60411 | 66308 |
| tc | reply_ingress_v4_fullnat | 3482 | 22857 | 23404 | 11789 | 12927 | 27261 | 29484 |
| tc | reply_ingress_v4_plugin_continue | 11348 | 53051 | 54033 | 49009 | 53289 | 60831 | 66923 |
| tc | reply_ingress_v4_plugin_post_apply_continue | 1146 | 1314 | 1314 | 1314 | 1314 | 1314 | 1314 |
| tc | reply_ingress_v4_plugin_post_reply_continue | 9244 | 45927 | 47008 | 34514 | 38214 | 55264 | 62654 |
| tc | reply_ingress_v4_transparent | 1702 | 7195 | 7510 | 4952 | 5492 | 6444 | 7277 |
| tc | reply_ingress_v6 | 4609 | 19911 | 20295 | 22399 | 24755 | 30191 | 34355 |
| tc | reply_ingress_v6_pipeline | 8993 | 36829 | 37313 | 34618 | 38483 | 62547 | 69271 |
| xdp | forward_xdp | 24 | 52 | 52 | 52 | 52 | 52 | 52 |
| xdp | forward_xdp_v4 | 791 | 1403 | 1401 | 1403 | 1401 | 1403 | 1401 |
| xdp | forward_xdp_v4_fullnat_forward | 9762 | 69274 | 69680 | 106084 | 106580 | 142562 | 146714 |
| xdp | forward_xdp_v4_fullnat_reply | 2028 | 10585 | 10826 | 9924 | 12825 | 12359 | 16783 |
| xdp | forward_xdp_v4_transparent | 2426 | 8208 | 8449 | 10463 | 15041 | 15382 | 22627 |
| xdp | forward_xdp_v6 | 752 | 1480 | 1525 | 1480 | 1525 | 1480 | 1525 |
| xdp | forward_xdp_v6_fullnat_forward | 7125 | 42516 | 42651 | 50252 | 58118 | 155266 | 177908 |
| xdp | forward_xdp_v6_fullnat_reply | 2223 | 10972 | 11091 | 15190 | 15317 | 20722 | 20883 |
| dispatcher | veer_xdp_plugin_continue | 986 | 1097 | | 1097 | | 1097 | |
| dispatcher | veer_xdp_plugin_dispatch | 78 | 102 | | 102 | | 102 | |

## 4. Attach (item 3)

`spike/attach.sh`: two throwaway netns joined by a veth pair; the Rust driver
(`veer-ebpf-spike attach`, run inside the second netns) loads the TC object
(stats off, coarse clock, smoke sizing), installs the tail-call targets,
turns on run statistics with BPF_ENABLE_STATS, attaches, runs an IPv4 and an
IPv6 ping from the first netns, prints each program's run_cnt and detaches.

| Mode | Programs (position) | Ping | run_cnt | After detach |
|---|---|---|---|---|
| cls_bpf, legacy set | reply_ingress (prio 10, handle 20), reply_ingress_v6 (11/21), forward_ingress (20/10), forward_ingress_v6 (21/11) on clsact ingress | ok | 8 each | no filters |
| cls_bpf, pipeline set | the `*_pipeline` programs at the same positions on ingress and egress (8 filters) | ok | 7 each | no filters |
| tcx, legacy set | same 4 programs, each anchored after the previous link (`AfterLinkByID`), query order reply, reply_v6, forward, forward_v6 | ok | 7 each | tcx lists empty |
| tcx, pipeline set | 8 links on tcx ingress and egress | ok | 6 each | tcx lists empty |
| XDP | forward_xdp (+ 7 chain targets), `XDP_FLAGS_DRV_MODE` on veth | ok | 6 | no XDP on the link |

`tc filter show` printed the filters exactly as the Go daemon creates them
(`bpf ... handle 0x14 reply_ingress direct-action`, kernel name cut to 15
bytes). Equal run counts across a hook show every program passes the packet
on (TC_ACT_UNSPEC / tcx next) as with Go.

## 5. Adoption from the Go daemon (item 4)

`spike/adopt.sh` runs the scratch test `TestRIIRSpikeAdoptionFromGo` from
the existing TC rule-mutation harness: the real daemon (`veer` cross-built
from `riir-go-baseline` with `GOOS=linux`) forwards a full-NAT TCP rule
between two netns (attached through tcx on 6.12), five probes and a steady
TCP client run, the hot restart marker is written and the daemon is stopped.
It pins `flows_v4/v6`, `nat_ports_v4/v6`, `nat_peers_v4/v6`, `stats_v4`
(plus `programs/`, `tail-calls/`, `tcx-links/`) and writes `meta.json`
(format 2, compat mode `abi`, token `tc:base:v1`). Then
`veer-ebpf-spike adopt --profile small` (the daemon's profile on this 967 MB
host) reads the same state through the Go env vars and paths:

1. Metadata validated in ABI mode (token `tc:base:v1`).
2. `build_tc_state`: no old banks pinned, so the predecessor's active banks
   become the successor's old banks, as in Go: plan `flows_old_v4/v6`,
   `nat_ports_old_v4/v6`, `nat_peers_old_v4/v6` from the active pins,
   `stats_v4` as is, migration flags `0x3`.
3. Every replacement compared with the successor's spec (all ok; the old
   banks are flexible-capacity: pinned 65536 vs placeholder 1).
4. Spec max_entries set from the pinned maps, collection loaded with the 7
   replacements (58 maps, 34 programs, 4.6 s), tail-call targets and
   `tc_flow_migration_state = 0x3` installed.

| Successor map | Pinned as | Map ID before = after | Entries before / after | Key set before = after | Programs using it |
|---|---|---|--:|---|--:|
| flows_old_v4 | flows_v4 | 1296 | 2 / 2 | yes | 24 |
| flows_old_v6 | flows_v6 | 1306 | 0 / 0 | yes | 12 |
| nat_ports_old_v4 | nat_ports_v4 | 1282 | 6 / 6 | yes | 17 |
| nat_ports_old_v6 | nat_ports_v6 | 1300 | 0 / 0 | yes | 12 |
| nat_peers_old_v4 | nat_peers_v4 | 1318 | 1 / 1 | yes | 17 |
| nat_peers_old_v6 | nat_peers_v6 | 1309 | 0 / 0 | yes | 12 |
| stats_v4 | stats_v4 | 1315 | 1 / 1 | yes | 27 |

The fresh active banks (`flows_v4` 65536, `nat_ports_v4` 65536) are new maps.
"Programs using it" counts loaded programs whose `bpf_prog_info.map_ids`
contain the pinned map's ID. The Go daemon's steady TCP client ran through
the whole sequence (its programs stay attached on the pinned maps); the test
then detached them and dropped the pins with the Go cleanup
(`cleanupStaleTCKernelHotRestartState`). The spike did not attach its own
programs in place of the predecessor's; that switch is item 3's mechanics
(`FilterReplace` at the same position, or a tcx link update).

## 6. What the production loader still needs

- **Spec validation and ABI checks**: `validateKernelCollectionSpec`,
  `validateXDPCollectionSpec`, `validatePresentKernelMapABIContracts` (the
  spike only fails when a chain piece is missing).
- **Adaptive sizing**: `DesiredMapCapacitiesWithOccupancy` (memory profile
  detection, occupancy-driven growth, egress NAT floors, XDP without NAT).
- **The rest of hot restart**: layout copies (two-pass copy into grown flow
  values; the spike only detects them), the undersized stats map copy, XDP
  adoption (`buildXDPKernelHotRestartMapState`), in-process rebuilds from the
  live collection, the predecessor side (pinning maps, tail-call maps,
  programs, tcx links; writing `meta.json` with owner PID and start ticks),
  strict-mode object hash (sha256 of object + settings tag), cleanup paths,
  `veer hot-restart check`.
- **Attachment management**: tcx anchors from the kernel's query and the
  other daemon's links, `BPF_LINK_UPDATE` on adopted/pinned tcx links, XDP
  mode order and generic-offload guard, `XDP_FLAGS_REPLACE` for the plugin
  dispatcher, capability probes (`internal/kernelcap`).
- **kfuncs**: test with the `veer_kfuncs` module loaded (split BTF lookup,
  `fd_array`, probe result), and port cilium's FUNC_PROTO compatibility check
  (`btf.CheckTypeCompatibility`), which the spike skips.
- **Plugin objects** (TC plugin pipeline objects, XDP plugin objects behind
  the dispatcher, netfilter): load with replacements of the core's shared
  maps; their section names need the alias pre-pass or an aya-obj patch.
- **Verifier logs like Go**: load with the log off and retry with a log on
  failure (cilium's `retryLogAttrs`), print the log, classify EPERM /
  "hit verifier bug" errors.
- **Map BTF**: cilium creates `.rodata` with its DATASEC as value BTF; the
  spike creates data maps without BTF (no verifier effect, but bpftool and
  any tool reading map BTF see a difference).
- **Typed map API**: per-CPU values, batch operations, the encodings in
  docs/riir/dataplane.md.
- **Program BTF**: the spike loads the whole object's BTF once (libbpf/aya
  style) where cilium builds a minimal BTF per program. It worked on all
  three kernels; a kernel that rejects some object BTF kind aya does not
  sanitize would fail where Go would not.
- **aya-obj robustness**: `relocate_calls` panics (`todo!()`) on unexpected
  relocation kinds and its line_info `num_info` bookkeeping is wrong for
  linked functions (the spike does not use it); keep fuzz/regression tests on
  every object.

## 7. Recommendation

Keep the design. aya-obj handled every ELF/BTF/relocation step for Veer's
objects (legacy 20-byte `maps` definitions, several programs per `SEC("xdp")`,
a `.text` subprogram, `.rodata` globals), and the Go-specific steps fit
between its parse and relocation without touching its internals; the result
is instruction-for-instruction what the Go daemon loads on 5.10, 5.15.0-25
and 6.12. The two gaps it has (section names, extern kfuncs) are handled in
about 300 lines of our own code. For production, either keep the alias
pre-pass or carry a small patch to aya-obj's `ProgramSection` parsing (and
offer it upstream), and keep a regression test that compares program tags
with the Go loader on every object change until the Go daemon is retired.

## Reproduce

Scratch helpers are kept in `crates/veer-ebpf/spike/`:

- Build: `source /d/DevTools/rustenv.sh && cargo zigbuild --release --target
  x86_64-unknown-linux-musl -p veer-ebpf`; Go: `git archive
  riir-go-baseline`, copy `internal/app/ebpf/*.o` in, add
  `zz_riir_spike_linux_test.go.txt` as `internal/app/zz_riir_spike_linux_test.go`,
  `GOOS=linux CGO_ENABLED=0 go test -c -ldflags="-s -w" ./internal/app` and
  `go build .` for the daemon (with the x86_64 plugin workers copied into
  `internal/app/pluginworker/`).
- On the box (stage in `/dev/shm`, under `flock /root/.veer-fw.lock`):
  `veer-ebpf-spike load --tc ... --xdp ... --dispatcher ... --stats both`,
  `RIIR_SPIKE=1 ./veer.test -test.run '^TestRIIRSpikeLoadStats$' -test.v`,
  `sh cmp.sh rust.txt go.txt`; `python3 verify-kernel-load-matrix-riir.py
  --vmlinuz 5.10.0-32=... --vmlinuz 5.15.0-25=...`; `sh attach.sh`;
  `sh adopt.sh`.
- `veer-ebpf-spike inspect OBJ` (any host) lists the sections, maps,
  programs and kfunc calls aya-obj sees.
