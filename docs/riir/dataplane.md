# Kernel dataplane and hot-restart contracts (Go daemon)

Inventory of everything the Go daemon does towards the kernel for the TC/XDP
dataplane, and everything a hot restart hands from one process to the next.
The Rust daemon must reproduce these byte for byte so that a running Go daemon
can hot-restart into it, and back, without dropping NAT state.

Snapshot: branch `riir`, HEAD `d136a63`. All paths are relative to the repo
root. `file:line` citations point at the definition or the decisive line.
Anything not verified from source is marked **UNSURE**.

Conventions used below:

- "Go writes / BPF reads" describes the steady-state ownership of a map.
- "Preserved" means the map is pinned for a hot-restart successor.
- Sizes are bytes. Offsets are C offsets with natural alignment on a
  little-endian 64-bit BPF target (the objects are built `-target bpf` on an
  x86_64 host, i.e. `bpfel`; see 1.2).

---

## 0. Summary of counts

| Item | Count | Source |
| --- | --- | --- |
| BPF programs, TC core object | 34 | `internal/app/ebpf/forward-tc-bpf.c:7969-8636` |
| BPF programs, XDP core object | 8 | `internal/app/ebpf/forward-xdp-bpf.c:4033-4081` |
| BPF programs, XDP plugin dispatcher | 2 | `internal/app/ebpf/plugin-xdp-dispatcher-bpf.c:194,227` |
| BPF programs, kfunc probes | 3 objects x 1 (`veer_kfuncs_probe`) | `internal/app/ebpf/veer-kfuncs-*.c` |
| Maps declared, TC object | 59 (+ `.rodata`) | `forward-tc-bpf.c:761-1335` |
| Maps declared, XDP object | 37 (+ `.rodata`) | `forward-xdp-bpf.c:447-719` |
| Maps declared, dispatcher | 6 | `plugin-xdp-dispatcher-bpf.c:61-100` |
| Load-time `.rodata` settings | 1 (`forward_load_traffic_stats`) | `forward-tc-bpf.c:404`, `forward-xdp-bpf.c:307` |
| Load-time instruction rewrites | 2 (setting fold, coarse clock) | `internal/app/kernel_load_settings_linux.go:53`, `internal/app/kernel_tc_clock_linux.go:27` |

---

## 1. eBPF objects

### 1.1 Sources

| Object | Source | Embedded by | Notes |
| --- | --- | --- | --- |
| `forward-tc-bpf.o` | `internal/app/ebpf/forward-tc-bpf.c` (8595 lines) | `//go:embed` `internal/app/kernel_runtime_linux.go:198-199` (`embeddedForwardTCObject`) | TC core: forwarding, full NAT, egress NAT, plugin pipeline, ICMP-error and IPv4 later-fragment translators |
| `forward-xdp-bpf.o` | `internal/app/ebpf/forward-xdp-bpf.c` (4039 lines) | `internal/app/kernel_runtime_xdp_linux.go:175-176` (`embeddedForwardXDPObject`) | XDP core |
| `plugin-xdp-dispatcher-bpf.o` | `internal/app/ebpf/plugin-xdp-dispatcher-bpf.c` | `internal/app/kernel_plugin_xdp_linux.go:60-61` | XDP plugin hook dispatcher |
| `veer-kfuncs-probe-bpf.o` | `internal/app/ebpf/veer-kfuncs-probe-bpf.c` | `internal/app/kernel_module_linux.go:25-26` (only with `-tags veer_kfuncs`) | probes `veer_skb_handoff_v1` + `veer_kfuncs_abi_v1` |
| `veer-kfuncs-ingress-probe-bpf.o` | `.../veer-kfuncs-ingress-probe-bpf.c` | `kernel_module_linux.go:28-29` | probes `veer_skb_handoff_ingress_v1` |
| `veer-kfuncs-wan-probe-bpf.o` | `.../veer-kfuncs-wan-probe-bpf.c` | `kernel_module_linux.go:31-32` | probes `veer_kfuncs_wan_v1` |

Shared headers (`internal/app/ebpf/include/`):

- `bpf_helpers.h`: own `SEC()` macro, forces `__always_inline`, declares
  legacy `struct bpf_map_def {type,key_size,value_size,max_entries,map_flags}`
  (5 x u32 = 20 bytes) and helper pointers by `BPF_FUNC_*` id
  (`include/bpf_helpers.h:6-47`). No libbpf headers, no BTF-defined maps.
- `forward_common.h`: helpers shared by TC and XDP, including the flow
  copy/session protocol (`include/forward_common.h:815-1012`), NAT peer
  reservation (`:560-640`), occupancy counters (`:474-523`), NAT port window
  from `nat_config_v4` (`:341-356`).
- `forward_flow_time.h`: `forward_flow_idle_expired` (`include/forward_flow_time.h:9-12`).
- `forward_nat_probe.h`: `nat_probe_stride` (`include/forward_nat_probe.h:4-11`).
- `forward_addr_helpers.h`, `bpf_endian.h`.

The kfunc probes include `plugins/include/veer_plugin_helpers.h` and
`plugins/include/veer_kfuncs.h` (`internal/app/ebpf/veer-kfuncs-probe-bpf.c:1-2`).

Stale artifacts: `internal/app/ebpf/forward-tc-bpf-stats.o` and
`forward-xdp-bpf-stats.o` exist in the working tree but are git-ignored
(`.gitignore:23` `internal/app/ebpf/*.o`) and referenced by nothing; the
per-setting "-stats" objects were replaced by the `.rodata` load-time setting
(section 3.1). Only one object per engine is built and embedded.

### 1.2 Build

`scripts/build-ebpf.sh` (dev/test) and `release.sh` (release) compile the
three core objects; `scripts/build-kfuncs-probes.sh` compiles the probes.

| Flag | build-ebpf.sh | release.sh | build-kfuncs-probes.sh |
| --- | --- | --- | --- |
| compiler | `${BPF_CLANG:-clang}` (`scripts/build-ebpf.sh:5`) | `${BPF_CLANG:-clang}` (`release.sh:110`) | `${BPF_CLANG:-clang}` (`scripts/build-kfuncs-probes.sh:7`) |
| opt | `-O2` | `-O${BPF_OLEVEL:-2}` (`release.sh:143,238`) | `-O2` |
| debug | `-g` then `llvm-strip -g` if present (`build-ebpf.sh:69-72`) | `-g` then `llvm-strip -g` (`release.sh:268-270`) | `-g`, not stripped |
| target | `-target bpf` | `-target bpf` | `-target bpf` |
| CPU | `-mcpu=${BPF_CPU:-v1}` (`build-ebpf.sh:10,69`) | `-mcpu=${BPF_CPU:-v1}` (`release.sh:113,241`) | `-mcpu=${BPF_CPU:-v1}` (`build-kfuncs-probes.sh:10`) |
| arch define | `-D__TARGET_ARCH_<x86/arm64/...>` (`build-ebpf.sh:12-22,69`) | none | none |
| includes | `-I internal/app/ebpf/include` + `/usr/include/<triplet>` dirs (`build-ebpf.sh:24-57`) | `-I include` + one multiarch dir (`release.sh:243-247`) | none (relative `#include`) |
| extra | `$BPF_EXTRA_CFLAGS` | `$BPF_EXTRA_CFLAGS` | - |

`-mcpu=v1` is load-bearing: clang up to 19 defaults to v1, newer clang to v3;
"5.10 rejects its atomics, and the code it emits for the larger programs no
longer passes the 5.15.0-25 verifier" (`scripts/build-ebpf.sh:7-10`). The
`forward_common.h` NAT reservation relies on BPF v1 semantics (no CAS, only
`BPF_NOEXIST` inserts order mappings; `include/forward_common.h:672-675`).

Clang versions: CI installs the distro `clang` on `ubuntu-latest`
(`.github/workflows/release.yml:22,34`; `plugin-release.yml:30,70,86,...`), so
the clang major drifts with the runner image. Project notes record objects
verified with clang 14, 18 and 21 against kernels 5.10/5.15/6.12. **UNSURE**:
the exact clang of any given release is not recorded in the repo.

The release pipeline then runs `go test ./internal/app -run
'^TestEmbeddedKernelMapABIs$'` (`release.sh:276-278`;
`internal/app/kernel_map_abi_linux_test.go:30`), which checks every map's
key/value size in the built objects against the Go mirror types (section 2.3).

The same `.o` bytes are embedded into the amd64 and arm64 binaries
(`.github/workflows/release.yml:46` builds both from one host), so the objects
must be little-endian; big-endian targets are not supported.

### 1.3 Embedding and selection at runtime

- Engines: `tc` and `xdp` (`internal/app/kernel_runtime.go:101-102`). Order
  from config `kernel_engine_order` (`internal/app/config.go:67`), default
  `["tc"]` (`kernel_runtime.go:105-107`). `newOrderedKernelRuleRuntime`
  builds one runtime per engine plus the XDP plugin pipeline runtime
  (`internal/app/kernel_runtime_chain_linux.go:45-63`).
- Each reconcile reloads the embedded spec with
  `ebpf.LoadCollectionSpecFromReader` (`kernel_runtime_linux.go:3624-3639`,
  `kernel_runtime_xdp_linux.go:1689-1701`), applies the load-time setting and
  rewrites (section 3), sizes maps (2.4), and validates
  (`validateKernelCollectionSpec`, `kernel_runtime_linux.go:3880-4128`;
  `validateXDPCollectionSpec`, `kernel_runtime_xdp_linux.go:1703`).
- kfunc probes and module source are only compiled in with `-tags veer_kfuncs`
  (`internal/app/kernel_module_linux.go:1`, `internal/app/kernel_module_disabled.go:1`,
  `kernel/source.go:14`).
- TC attach-program mode per reconcile (`kernelTCAttachmentProgramMode`,
  `kernel_runtime_linux.go:190-196`):
  - `legacy`: attach `forward_ingress` / `reply_ingress` (+ `_v6`) directly.
  - `dispatch_v4`: any full-NAT/egress rule (`preparedKernelRulesNeedDispatchV4`,
    `kernel_runtime_linux.go:2764`) attaches `forward_ingress_dispatch` /
    `reply_ingress_dispatch`, which tail-call through `tc_prog_chain_v4`.
  - `pipeline_v4`: plugin hooks active attaches the `*_pipeline` programs on
    ingress and egress for v4 and v6 (`kernelAttachmentProgramsFromPieces`,
    `kernel_runtime_linux.go:3673-3700`).

### 1.4 Programs

TC object, `SEC("classifier/<name>")`, program type `BPF_PROG_TYPE_SCHED_CLS`.
The Go code addresses programs by function name, which equals the section
suffix (`kernel_runtime_linux.go:26-54`, `kernel_tc_icmp_error_linux.go:14-16`,
`kernel_tc_fragment_linux.go:13-18`, `kernel_tc_egress_nat_new_linux.go:13-16`).

| # | Program | Line | Role |
| --- | --- | --- | --- |
| 1 | `forward_ingress` | 7922 | legacy forward entry |
| 2 | `forward_ingress_dispatch` | 7928 | dispatch_v4 forward entry |
| 3 | `forward_ingress_pipeline` | 7934 | pipeline ingress, v4 |
| 4 | `forward_egress_pipeline` | 7942 | pipeline egress, v4 |
| 5 | `forward_ingress_v6_pipeline` | 7950 | pipeline ingress, v6 |
| 6 | `forward_egress_v6_pipeline` | 7958 | pipeline egress, v6 |
| 7 | `forward_ingress_v4_core` | 7966 | chain slot 7 |
| 8 | `forward_ingress_v4_plugin_continue` | 7974 | chain slot 8 |
| 9 | `forward_ingress_v4_plugin_post_lookup_continue` | 7982 | chain slot 9 |
| 10 | `forward_ingress_v4_plugin_post_apply_continue` | 7990 | chain slot 77 |
| 11 | `reply_ingress_pipeline` | 7998 | pipeline reply ingress v4 |
| 12 | `reply_egress_pipeline` | 8006 | pipeline reply egress v4 |
| 13 | `reply_ingress_v6_pipeline` | 8014 | pipeline reply ingress v6 |
| 14 | `reply_egress_v6_pipeline` | 8022 | pipeline reply egress v6 |
| 15 | `reply_ingress_v4_core` | 8030 | chain slot 26 |
| 16 | `reply_ingress_v4_plugin_continue` | 8038 | chain slot 27 |
| 17 | `reply_ingress_v4_plugin_post_reply_continue` | 8046 | chain slot 28 |
| 18 | `reply_ingress_v4_plugin_post_apply_continue` | 8054 | chain slot 78 |
| 19 | `forward_ingress_v4_transparent` | 8062 | chain slot 0 |
| 20 | `forward_ingress_v4_fullnat` | 8068 | chain slot 1 |
| 21 | `forward_ingress_v4_fullnat_existing` | 8074 | chain slot 5 |
| 22 | `forward_ingress_v4_fullnat_new` | 8080 | chain slot 6 |
| 23 | `forward_ingress_v4_egress_nat` | 8086 | chain slot 2 |
| 24 | `forward_ingress_v4_egress_nat_new` | 8092 | `tc_egress_nat_new_chain_v4[0]` |
| 25 | `forward_ingress_v6` | 8098 | legacy/dispatch v6 forward entry |
| 26 | `reply_ingress` | 8127 | legacy reply entry |
| 27 | `reply_ingress_dispatch` | 8137 | dispatch_v4 reply entry |
| 28 | `reply_ingress_v4_transparent` | 8143 | chain slot 3 |
| 29 | `reply_ingress_v4_fullnat` | 8149 | chain slot 4 |
| 30 | `reply_ingress_v6` | 8155 | v6 reply entry |
| 31 | `icmp_error_reply_v4` | 8406 | `tc_icmp_error_chain_v4[1]` |
| 32 | `icmp_error_forward_v4` | 8456 | `tc_icmp_error_chain_v4[0]` |
| 33 | `fragment_forward_v4` | 8583 | `tc_fragment_chain_v4[0]` |
| 34 | `fragment_reply_v4` | 8589 | `tc_fragment_chain_v4[1]` |

License section `"GPL"` (`forward-tc-bpf.c:8642`).

XDP object: all eight programs are in `SEC("xdp")` (one ELF section, several
functions), type `BPF_PROG_TYPE_XDP` (`forward-xdp-bpf.c:4033-4081`); names in
`kernel_runtime_xdp_linux.go:32-39`:

| Program | Line | `xdp_prog_chain` slot |
| --- | --- | --- |
| `forward_xdp` (attached entry; splits by ethertype) | 3985 | - |
| `forward_xdp_v4` | 3997 | 0 |
| `forward_xdp_v6` | 4003 | 1 |
| `forward_xdp_v4_transparent` | 4009 | 2 |
| `forward_xdp_v4_fullnat_forward` | 4015 | 3 |
| `forward_xdp_v4_fullnat_reply` | 4021 | 4 |
| `forward_xdp_v6_fullnat_forward` | 4027 | 5 |
| `forward_xdp_v6_fullnat_reply` | 4033 | 6 |

Slot enum: `forward-xdp-bpf.c:722-730`; Go: `kernel_runtime_xdp_linux.go:52-58`.

Dispatcher: `veer_xdp_plugin_continue` in `SEC("xdp/veer_plugin_continue")`
(`plugin-xdp-dispatcher-bpf.c:194`) and `veer_xdp_plugin_dispatch` in
`SEC("xdp/veer_plugin_dispatch")` (`:227`); Go names
`kernel_plugin_xdp_linux.go:34-35`.

kfunc probes: one program `veer_kfuncs_probe` in `SEC("tc")` per object
(`veer-kfuncs-probe-bpf.c:3`), calling module kfuncs declared
`__attribute__((section(".ksyms")))` (`plugins/include/veer_kfuncs.h:18-23`,
`veer-kfuncs-wan-probe-bpf.c:2`), i.e. module-BTF kfunc relocations.

### 1.5 Tail-call (prog-array) layout

`tc_prog_chain_v4` — `PROG_ARRAY`, 111 entries (`forward-tc-bpf.c:970-975`;
`pluginTCPipelineProgramArrayEntries = 111`, `internal/app/plugin_runtime.go:49`).
The 111-entry layout is plugin ABI v2: plugin objects receive this map by
replacement and tail-call its continue slots (`forward-tc-bpf.c:954-962`).

| Slot | Program | Installed when |
| --- | --- | --- |
| 0 | `forward_ingress_v4_transparent` | dispatch or pipeline mode |
| 1 | `forward_ingress_v4_fullnat` | same |
| 2 | `forward_ingress_v4_egress_nat` | same |
| 3 | `reply_ingress_v4_transparent` | same |
| 4 | `reply_ingress_v4_fullnat` | same |
| 5 | `forward_ingress_v4_fullnat_existing` | same, if the split programs exist |
| 6 | `forward_ingress_v4_fullnat_new` | same |
| 7 | `forward_ingress_v4_core` | pipeline only |
| 8 | `forward_ingress_v4_plugin_continue` | pipeline only (plugin "pre_forward continue") |
| 9 | `forward_ingress_v4_plugin_post_lookup_continue` | pipeline only |
| 10-25 | reserved (ABI v2 hook slots, unused) | never |
| 26 | `reply_ingress_v4_core` | pipeline only |
| 27 | `reply_ingress_v4_plugin_continue` | pipeline only |
| 28 | `reply_ingress_v4_plugin_post_reply_continue` | pipeline only |
| 29-76 | reserved | never |
| 77 | `forward_ingress_v4_plugin_post_apply_continue` | pipeline only |
| 78 | `reply_ingress_v4_plugin_post_apply_continue` | pipeline only |
| 79-110 | reserved | never |

Enum `forward-tc-bpf.c:1337-1356`; Go constants `kernel_runtime_linux.go:103-139`;
installed by `configureTCKernelProgramChain` (`kernel_runtime_linux.go:3750-3813`).

Other TC chains (separate so plugins keep the 111-slot layout):

| Map | Entries | Slot -> program | Installer |
| --- | --- | --- | --- |
| `tc_icmp_error_chain_v4` | 2 (`forward-tc-bpf.c:983-988`) | 0 `icmp_error_forward_v4`, 1 `icmp_error_reply_v4` | `kernel_tc_icmp_error_linux.go:24-34` (skipped if absent) |
| `tc_fragment_chain_v4` | 2 (`:1021-1026`) | 0 `fragment_forward_v4`, 1 `fragment_reply_v4` | `kernel_tc_fragment_linux.go:45-57` (skipped if absent) |
| `tc_egress_nat_new_chain_v4` | 1 (`:980-985`) | 0 `forward_ingress_v4_egress_nat_new` | `kernel_tc_egress_nat_new_linux.go:21-29` (required) |
| `tc_plugin_hooks_v4` | 384 = 2 banks x 6 stages x 32 (`:947-952,1028-1033`) | `slot = bank*192 + stage*32 + position`; stages: pre_forward 0, post_lookup 1, post_apply 2, pre_reply 3, post_reply 4, reply_apply 5 (`:1342-1349`) | plugin pipeline reconcile (`kernel_plugin_pipeline_linux.go`) |

Per-interface hook limit is 8 per stage (`FORWARD_TC_PLUGIN_STAGE_INTERFACE_MAX`,
`forward-tc-bpf.c:964`), bounded by the kernel's 33 tail-call limit on the
plugin path (project note: the plugin path uses exactly 33 tail calls; do not
add hops).

XDP core `xdp_prog_chain`: 7 entries (`forward-xdp-bpf.c:603-608`), installed
by `configureXDPProgramChain` (`kernel_runtime_xdp_linux.go:1874-1907`).

XDP dispatcher `xdp_prog_chain`: 24 entries (plugin ABI), only slot 7 =
`veer_xdp_plugin_continue` is used by the host
(`plugin-xdp-dispatcher-bpf.c:6-19`; `kernel_plugin_xdp_linux.go:36`);
`xdp_plugin_hooks`: 64 entries, `slot = bank*32 + position`, per-interface max
14 hooks (`plugin-xdp-dispatcher-bpf.c:15-19,68-73`).

Note (project note, Ubuntu `7.0.0-1019-azure`): the JIT mis-handles a tail call
inside a BPF subprogram; Veer only tail-calls from the program body
(`docs/KERNEL.md`, "验证与收益" paragraph).

---

## 2. Maps

### 2.1 Encoding rules (load-bearing)

- **Go encoding is `encoding/binary`-style packed, no implicit padding.**
  cilium/ebpf marshals Go structs field by field; the ABI check compares
  `binary.Size(GoType)` with the C `key_size`/`value_size`
  (`internal/app/kernel_map_abi_linux.go:37-51`). Every C hole therefore has an
  explicit `Pad` field in the Go mirror (e.g. `tcFlowValueV4.Pad` at C offset
  28, `kernel_runtime_linux.go:251`; `kernelOccupancyValueV4.PadEnd`,
  `kernel_runtime_occupancy_linux.go:12-19`). A Rust `#[repr(C)]` struct with
  implicit padding has the same size, but padding bytes must be zeroed:
  keys are hashed byte-wise by the kernel.
- **Native endianness** (little-endian) for all integer fields.
- **IPv4 addresses in rule/flow/NAT/hairpin/local-ip maps are host-order
  `u32`** (`a<<24|b<<16|c<<8|d`), e.g. `kernelPreparedAddr.ipv4Uint32`
  (`internal/app/kernel_prepared_rule.go:46-51`); BPF compares against
  `bpf_ntohl(ctx->dst_addr)` (`forward-tc-bpf.c:2795-2802`).
- **Ports are host-order `u16`** (`bpf_ntohs`, `forward-tc-bpf.c:2452-2453`).
  ICMP echo uses `id` as `src_port` and `dst_port = 0` (`:2477-2478`).
- **IPv6 addresses are 16-byte arrays in network order**
  (`kernel_prepared_rule.go:20-31`).
- Exceptions: `local_net_key_v4.addr` is network order (LPM trie;
  `forward-tc-bpf.c:1275-1279`, `internal/app/kernel_local_nets_linux.go:14-19`);
  `tc_fragment_key_v4` addresses and IP id are network order, its value
  addresses host order (`forward-tc-bpf.c:1003-1025`,
  `internal/app/kernel_tc_fragment_linux.go:21-41`).
- Protocol numbers: TCP 6 (default), UDP 17, ICMP 1
  (`kernelRuleProtocol`, `kernel_runtime_linux.go:5282-5291`).

### 2.2 TC object map inventory

`T` = BPF map type; `max` = compiled `max_entries` (runtime sizing in 2.4);
flags are 0 unless shown. Key/value struct layouts are in 2.3.

| Map | Line | T | max | Key / Value | Writer -> Reader | Preserved |
| --- | --- | --- | --- | --- | --- | --- |
| `rules_v4` | 761 | HASH | 16384 -> rules cap | `rule_key_v4`(12) / `rule_value_v4`(56) | Go -> BPF | no |
| `flows_v4` | 773 | HASH | 131072 -> flows cap | `flow_key_v4`(20) / `flow_value_v4`(104) | BPF (create/update/delete); Go reads, prunes, purges, layout-copies | yes |
| `flows_old_v4` | 780 | HASH | 131072 -> 1 placeholder or adopted | same | same (old bank) | if non-empty |
| `nat_ports_v4` | 787 | HASH | 131072 -> nat cap | `nat_port_key_v4`(12) / `nat_port_value_v4`(16) | BPF reserves; Go deletes orphans, flips SHARED/DRAINING | yes |
| `nat_ports_old_v4` | 794 | HASH | -> 1 or adopted | same | same | if old bank |
| `nat_peers_v4` | 805 | HASH | 131072 -> nat cap | `nat_peer_key_v4`(20) / `nat_peer_value`(16) | BPF; Go deletes orphans | yes (if present) |
| `nat_peers_old_v4` | 812 | HASH | -> 1 or adopted | same | same | if old bank |
| `nat_port_cursor` | 820 | ARRAY | 1 | u32 / u64 | BPF only (where shared NAT reservations start probing; `forward_common.h`; also in the XDP object) | no |
| `nat_port_retry` | 828 | LRU_HASH | 8192 | u32 (flow hash) / u32 (port, time) | BPF only (the port a shared NAT reservation took, for its SYN sent again after a reset; `forward_common.h`; also in the XDP object) | no |
| `reply_l2_cache_v4` | 835 | LRU_HASH | 131072, 1 unless `kernel_tc_reply_l2_cache` is on (Rust) | `flow_key_v4` / `reply_l2_value_v4`(12) | BPF only | no |
| `tc_l2_cache_v4` | 849 | LRU_HASH | 16384 | `tc_l2_key_v4`(12) / `tc_l2_value_v4`(32) | BPF only | no |
| `tc_l2_cache_v6` | 867 | LRU_HASH | 16384 | `tc_l2_key_v6`(36) / `tc_l2_value_v4`(32) | BPF only | no |
| `tc_flow_cache_state_v4` | 883 | ARRAY | 1 | u32 / `tc_flow_cache_state_v4`(8) | Go -> BPF | no |
| `tc_ifindex_hints` | 912 | ARRAY | 65536 | u32 ifindex / u32 hints | Go -> BPF | no |
| `scratch_flow_v4` | 919 | PERCPU_ARRAY | 1 | u32 / `flow_value_v4` | BPF scratch | no |
| `scratch_flow_aux_v4` | 926 | PERCPU_ARRAY | 1 | u32 / `flow_value_v4` | BPF scratch | no |
| `scratch_ctx_v4` | 933 | PERCPU_ARRAY | 1 | u32 / `packet_ctx` | BPF scratch | no |
| `scratch_fib_v4` | 940 | PERCPU_ARRAY | 1 | u32 / `bpf_fib_lookup`(64) | BPF scratch | no |
| `scratch_flow_key_v4` | 947 | PERCPU_ARRAY | 1 | u32 / `flow_key_v4` | BPF scratch | no |
| `scratch_keys` | 1023 | PERCPU_ARRAY | 1 | u32 / `tc_scratch_keys` | BPF scratch: map keys the NAT paths and the next-hop cache keep off the stack for 5.15 verifiers | no |
| `tc_prog_chain_v4` | 970 | PROG_ARRAY | 111 | u32 / prog fd | Go (+plugins share) -> BPF | pinned as tail-call holder |
| `tc_icmp_error_chain_v4` | 983 | PROG_ARRAY | 2 | u32 / prog fd | Go | pinned as tail-call holder |
| `tc_egress_nat_new_chain_v4` | 996 | PROG_ARRAY | 1 | u32 / prog fd | Go | pinned as tail-call holder |
| `tc_fragments_v4` | 1027 | LRU_HASH | 4096 | `tc_fragment_key_v4`(16) / `tc_fragment_value_v4`(24) | BPF only | no |
| `tc_fragment_chain_v4` | 1037 | PROG_ARRAY | 2 | u32 / prog fd | Go | pinned as tail-call holder |
| `tc_plugin_hooks_v4` | 1044 | PROG_ARRAY | 384 | u32 / prog fd | Go (plugin pipeline) | pinned as tail-call holder |
| `tc_dispatch_scratch_v4` | 1051 | PERCPU_ARRAY | 1 | u32 / `tc_dispatch_ctx_v4` | BPF | no |
| `tc_plugin_config_v4` | 1068 | ARRAY | 3 | u32 / `tc_plugin_config_v4`(108) | Go -> BPF | no |
| `tc_plugin_interfaces_v4` | 1075 | HASH | 4096 | `tc_plugin_if_key_v4`(12) / `tc_plugin_if_value_v4`(24) | Go -> BPF | no |
| `tc_plugin_ctx_v4` | 1082 | PERCPU_ARRAY | 1 | u32 / `tc_plugin_ctx_v4`(64) | BPF (core + plugins, shared) | no |
| `tc_dispatch_scratch_v6` | 1089 | PERCPU_ARRAY | 1 | u32 / `tc_dispatch_ctx_v6` | BPF | no |
| `tc_plugin_ctx_v6` | 1096 | PERCPU_ARRAY | 1 | u32 / `tc_plugin_ctx_v6` | BPF (shared with plugins) | no |
| `tc_packet_meta_generation_v4` | 1103 | PERCPU_ARRAY | 1 | u32 / u64 | BPF (shared with plugins) | no |
| `tc_packet_meta_generation_v6` | 1110 | PERCPU_ARRAY | 1 | u32 / u64 | BPF | no |
| `tc_packet_meta_v4` | 1117 | PERCPU_ARRAY | 32 | u32 / `tc_packet_metadata_value_v1`(80) | BPF | no |
| `tc_packet_meta_v6` | 1124 | PERCPU_ARRAY | 32 | u32 / same | BPF | no |
| `tc_plugin_metrics` | 1131 | PERCPU_ARRAY | 192 | u32 / `tc_plugin_metric_value`(64) | BPF -> Go | no |
| `rules_v6` | 1138 | HASH | 16384 -> rules cap | `rule_key_v6`(24) / `rule_value_v6`(64) | Go -> BPF | no |
| `flows_v6` | 1145 | HASH | 131072 -> flows cap | `flow_key_v6`(44) / `flow_value_v6`(168) | as `flows_v4` | yes (if present) |
| `flows_old_v6` | 1152 | HASH | -> 1 or adopted | same | old bank | if non-empty |
| `nat_ports_v6` | 1159 | HASH | -> nat cap | `nat_port_key_v6`(24) / `nat_port_value_v6`(16) | as v4 | yes (if present) |
| `nat_ports_old_v6` | 1166 | HASH | -> 1 or adopted | same | | if old bank |
| `nat_peers_v6` | 1173 | HASH | -> nat cap | `nat_peer_key_v6`(44) / `nat_peer_value`(16) | | yes (if present) |
| `nat_peers_old_v6` | 1180 | HASH | -> 1 or adopted | same | | if old bank |
| `scratch_flow_v6` .. `scratch_flow_key_v6` | 1171-1204 | PERCPU_ARRAY | 1 | u32 / v6 equivalents (`fib` = `bpf_fib_lookup`) | BPF | no |
| `if_parent_v4` | 1222 | HASH | 4096 | u32 child ifindex / u32 parent (bridge) ifindex | Go -> BPF | no |
| `local_ipv4s_v4` | 1229 | HASH | 4096 | u32 host-order addr / u8 | Go -> BPF | no |
| `hairpin_v4` | 1260 | HASH, `BPF_F_NO_PREALLOC` | 65536 | `hairpin_key_v4`(8) / `rule_value_v4`(56) | Go -> BPF | no |
| `hairpin_addrs_v4` | 1268 | ARRAY | 1 | u32 / `hairpin_addrs_v4`(36) | Go -> BPF | no |
| `local_nets_v4` | 1287 | LPM_TRIE, `BPF_F_NO_PREALLOC` | 1024 | `local_net_key_v4`(8) / u8 | Go -> BPF | no |
| `local_macs` | 1295 | HASH | 4096 | u32 ifindex / `local_mac_value`(8) | Go -> BPF | no |
| `nat_config_v4` | 1302 | ARRAY | 1 | u32 / `kernel_nat_config_value_v4`(16) | Go -> BPF | no |
| `stats_v4` | 1309 | PERCPU_HASH | 16384 -> rules cap | u32 rule_id / `rule_stats_value_v4`(48) | BPF -> Go | yes (unless skip-stats) |
| `diag_v4` | 1316 | PERCPU_ARRAY | 1 | u32 / `kernel_diag_value_v4`(200) | BPF -> Go | no |
| `occupancy_v4` | 1323 | ARRAY | 1 | u32 / `kernel_occupancy_value_v4`(32) | both (BPF atomic +-1; Go writes exact counts/capacities) | no |
| `tc_flow_migration_state` | 1330 | ARRAY | 1 | u32 / u32 flags | Go -> BPF | no |
| `.rodata` | - | ARRAY (frozen) | 1 | `forward_load_traffic_stats` u32 | Go at load | no |

Maps the core object shares with TC plugin objects by `MapReplacements`
(plugin ABI): always `tc_prog_chain_v4`; with plugin context
`tc_plugin_ctx_v4`/`_v6`; with packet metadata the four `tc_packet_meta*`
maps (`internal/app/kernel_plugin_pipeline_linux.go:1694-1710`). Plugin
objects must also declare `tc_packet_meta_bindings_v1` (ARRAY, key 4, value 12,
`kernelTCPluginMetadataBindingV1`; `internal/app/plugin_packet_metadata_linux.go:23-28,231-261`).

The Go code never touches `reply_l2_cache_v4`, `tc_l2_cache_v4/v6` or
`tc_fragments_v4` outside tests (grep of `internal/app/*.go`).

### 2.3 Struct layouts and Go mirrors

TC structs (`forward-tc-bpf.c`), Go mirrors in `internal/app/kernel_runtime_linux.go`
unless noted. Offsets in brackets.

```c
struct rule_key_v4 {            /* 12; Go tcRuleKeyV4 (kernel_runtime_linux.go:201) */
  u32 ifindex[0]; u32 dst_addr[4] /* host order, 0 = any */;
  u16 dst_port[8] /* 0 = any */; u8 proto[10]; u8 pad[11];
};
struct rule_value_v4 {          /* TC: 56; Go tcRuleValueV4 (:209) */
  u32 rule_id[0]; u32 backend_addr[4]; u16 backend_port[8]; u16 flags[10];
  u32 out_ifindex[12]; u32 nat_addr[16];
  u8 src_mac[6][20]; u8 dst_mac[6][26];
  u8 egress_src_mac[6][32]; u8 egress_dst_mac[6][38];
  u32 hairpin_in_ifindex[44];   /* hairpin_v4 values only */
  u64 revision[48];
};
struct flow_key_v4 {            /* 20; Go tcFlowKeyV4 (:231) */
  u32 ifindex[0]; u32 src_addr[4]; u32 dst_addr[8];
  u16 src_port[12]; u16 dst_port[14]; u8 proto[16]; u8 pad[3][17];
};
struct flow_fast_v4 {           /* 40; Go tcFlowFastV4 (:262) */
  u32 stamp[0]; u32 out_ifindex[4]; u32 in_ifindex[8]; u32 dst_addr[12];
  u16 max_len[16]; u8 dmac[6][18]; u8 smac[6][24]; u8 in_dmac[6][30];
  u16 dst_port[36]; u8 pad[2][38];
};
struct flow_value_v4 {          /* 104 (64 before d9041cb); Go tcFlowValueV4 (:241) */
  u32 rule_id[0]; u32 front_addr[4]; u32 client_addr[8]; u32 nat_addr[12];
  u32 in_ifindex[16]; u16 front_port[20]; u16 client_port[22];
  u16 nat_port[24]; u16 flags[26]; /* hole 28..31 = Go Pad uint32 */
  u64 last_seen_ns[32]; u64 front_close_seen_ns[40];
  u64 rule_revision[48]; u64 session_id[56];
  struct flow_fast_v4 fast[64];
};
struct nat_port_key_v4 { u32 ifindex[0]; u32 nat_addr[4]; u16 nat_port[8]; u8 proto[10]; u8 pad[11]; }; /* 12; tcNATPortKeyV4 (:305) */
struct nat_port_value_v4 { u32 rule_id[0]; u32 mode[4]; u64 session_id[8]; };                         /* 16; tcNATPortValue (:276) */
struct nat_peer_key_v4 { struct nat_port_key_v4 port[0]; u32 peer_addr[12]; u16 peer_port[16]; u8 pad[2][18]; }; /* 20; tcNATPeerKeyV4 (:285) */
struct nat_peer_value { u32 rule_id[0]; u32 pad[4]; u64 session_id[8]; };                              /* 16; tcNATPeerValue (:299) */
struct reply_l2_value_v4 { u8 front_mac[6][0]; u8 client_mac[6][6]; };                                 /* 12 */
struct tc_l2_key_v4 { u32 ifindex; u32 src_addr; u32 dst_addr; };                                      /* 12 */
struct tc_l2_key_v6 { u32 ifindex; u8 src_addr[16]; u8 dst_addr[16]; };                                /* 36 */
struct tc_l2_value_v4 { u8 dmac[6][0]; u8 smac[6][6]; u32 out_ifindex[12]; u32 max_len[16]; };          /* 20 */
struct tc_flow_cache_state_v4 { u32 generation[0]; u32 enabled[4]; };   /* 8; tcFlowCacheStateV4 (kernel_tc_flow_cache_linux.go:35) */

struct rule_key_v6 { u32 ifindex[0]; u8 dst_addr[16][4]; u16 dst_port[20]; u8 proto[22]; u8 pad[23]; };  /* 24; tcRuleKeyV6 (kernel_dualstack_maps_linux.go:45) */
struct rule_value_v6 {          /* 64; tcRuleValueV6 (kernel_dualstack_maps_linux.go:53) */
  u32 rule_id[0]; u8 backend_addr[16][4]; u16 backend_port[20]; u16 flags[22];
  u32 out_ifindex[24]; u8 nat_addr[16][28]; u8 src_mac[6][44]; u8 dst_mac[6][50];
  u64 revision[56];
};
struct flow_key_v6 { u32 ifindex[0]; u8 src_addr[16][4]; u8 dst_addr[16][20]; u16 src_port[36]; u16 dst_port[38]; u8 proto[40]; u8 pad[3][41]; }; /* 44; tcFlowKeyV6 (:65) */
struct flow_fast_v6 {           /* 56; tcFlowFastV6 (kernel_dualstack_maps_linux.go:101) */
  u32 stamp[0]; u32 out_ifindex[4]; u32 in_ifindex[8]; u16 max_len[12]; u16 dst_port[14];
  u8 dmac[6][16]; u8 smac[6][22]; u8 in_dmac[6][28]; u8 pad[2][34];
  u8 dst_addr[16][36]; u32 pad2[52];
};
struct flow_value_v6 {          /* TC 168 (112 before the v6 flow cache); tcFlowValueV6 (kernel_dualstack_maps_linux.go:79) */
  u32 rule_id[0]; u8 front_addr[16][4]; u8 client_addr[16][20]; u8 nat_addr[16][36];
  u32 in_ifindex[52]; u16 front_port[56]; u16 client_port[58]; u16 nat_port[60]; u16 flags[62];
  u8 front_mac[6][64]; u8 client_mac[6][70]; u32 pad[76];
  u64 last_seen_ns[80]; u64 front_close_seen_ns[88]; u64 rule_revision[96]; u64 session_id[104];
  struct flow_fast_v6 fast[112];
};
struct nat_port_key_v6 { u32 ifindex[0]; u8 nat_addr[16][4]; u16 nat_port[20]; u8 proto[22]; u8 pad[23]; }; /* 24; tcNATPortKeyV6 (kernel_dualstack_maps_linux.go:157) */
struct nat_port_value_v6 { u32 rule_id; u32 mode; u64 session_id; };                                    /* 16 */
struct nat_peer_key_v6 { struct nat_port_key_v6 port[0]; u8 peer_addr[16][24]; u16 peer_port[40]; u8 pad[2][42]; }; /* 44; tcNATPeerKeyV6 (:292) */

struct rule_stats_value_v4 { u64 total_conns, tcp_active_conns, udp_nat_entries, icmp_nat_entries, bytes_in, bytes_out; }; /* 48; kernelStatsValueV4 (kernel_runtime_stats_linux.go:105) */
struct kernel_diag_value_v4 { u64 x25; };    /* 200 (map_alloc_fail added after Go); field order forward-tc-bpf.c:316-345; kernelDiagValueV4 (kernel_runtime_diag_linux.go:12) */
struct kernel_occupancy_value_v4 { s64 flow_entries[0]; s64 nat_entries[8]; u32 flow_capacity[16]; u32 nat_capacity[20]; u32 pad[24]; }; /* 32 (tail pad 28..31); kernelOccupancyValueV4 (kernel_runtime_occupancy_linux.go:12) */
struct kernel_nat_config_value_v4 { u32 port_min[0]; u32 port_max[4]; u32 pad0[8] /* = flags! */; u32 pad1[12]; }; /* 16; tcNATConfigValueV4 (:313) */
struct local_mac_value { u8 mac[6]; u8 pad[2]; };                       /* 8; kernelLocalMACValue (:226) */
struct local_net_key_v4 { u32 prefixlen[0]; u32 addr[4] /* network order */; }; /* 8; kernelLocalNetKeyV4 (kernel_local_nets_linux.go:16) */
struct hairpin_key_v4 { u32 dst_addr[0]; u16 dst_port[4]; u8 proto[6]; u8 pad[7]; }; /* 8; tcHairpinKeyV4 (kernel_hairpin_linux.go:24) */
struct hairpin_addrs_v4 { u32 count[0]; u32 addrs[8][4]; };              /* 36; tcHairpinAddrsV4 (kernel_hairpin_linux.go:31) */
struct tc_fragment_key_v4 { u32 ifindex[0]; be32 src_addr[4]; be32 dst_addr[8]; be16 id[12]; u8 proto[14]; u8 pad[15]; }; /* 16; tcFragmentKeyV4 */
struct tc_fragment_value_v4 { u64 expires_ns[0]; u32 out_ifindex[8]; u32 src_addr[12]; u32 dst_addr[16]; u32 action[20]; }; /* 24 */
struct tc_plugin_config_v4 { u32 x27; };    /* 108; field order forward-tc-bpf.c:484-512; kernelTCPluginConfigV4 (kernel_plugin_pipeline_linux.go:40) */
struct tc_plugin_if_key_v4 { u32 ifindex; u32 bank; u32 attach /* 0 ingress, 1 egress */; }; /* 12 */
struct tc_plugin_if_value_v4 { u32 pre_forward_mask, post_lookup_mask, pre_reply_mask, post_reply_mask, post_apply_mask, reply_apply_mask; }; /* 24 */
struct tc_plugin_metric_value { u64 packets_v4, bytes_v4, continued_v4, tail_call_misses_v4, packets_v6, bytes_v6, continued_v6, tail_call_misses_v6; }; /* 64 */
struct tc_packet_metadata_value_v1 { u64 generation[0]; u32 schema_version[8]; u16 payload_len[12]; u16 capacity[14]; u8 payload[64][16]; }; /* 80 */
```

`tc_plugin_ctx_v4` (64 bytes, `forward-tc-bpf.c:529-554`) and
`tc_plugin_ctx_v6` (`:579-604`) are plugin ABI (plugins read them); Go never
reads or writes them. `packet_ctx`, `tc_dispatch_ctx_v4/v6` are internal
per-CPU scratch.

XDP structs differ from TC (`forward-xdp-bpf.c`):

```c
struct rule_value_v4 {          /* XDP: 40; Go xdpRuleValueV4 (kernel_runtime_xdp_linux.go:86) */
  u32 rule_id[0]; u32 backend_addr[4]; u16 backend_port[8]; u16 flags[10];
  u32 out_ifindex[12]; u32 nat_addr[16]; u8 src_mac[6][20]; u8 dst_mac[6][26]; u64 revision[32];
};
struct flow_value_v4 {          /* XDP: 72; Go xdpFlowValueV4 (kernel_runtime_xdp_linux.go:110) */
  u32 rule_id[0]; u32 front_addr[4]; u32 client_addr[8]; u32 nat_addr[12]; u32 in_ifindex[16];
  u16 front_port[20]; u16 client_port[22]; u16 nat_port[24]; u16 flags[26];
  u8 front_mac[6][28]; u8 client_mac[6][34];
  u64 last_seen_ns[40]; u64 front_close_seen_ns[48]; u64 rule_revision[56]; u64 session_id[64];
};
/* rule_value_v6: same 64-byte layout as TC (xdpRuleValueV6, :98).
   flow_value_v6: the TC layout without `fast`: 112 (xdpFlowValueV6, kernel_dualstack_maps_linux.go:117).
   Keys, NAT, stats, diag, occupancy, nat_config, local_* : identical to TC. */
```

Go reads IPv6 flows of either object into `tcFlowValueV6` via a custom
`UnmarshalBinary` that accepts 168 or 112 bytes (`kernel_dualstack_maps_linux.go:140-150`).

Dispatcher structs (`plugin-xdp-dispatcher-bpf.c:31-59`; Go
`kernel_plugin_xdp_linux.go:63-84`): `xdp_plugin_config {count, active_bank,
global_mask, generation}` (16), `xdp_plugin_if_key {ifindex, bank}` (8),
`xdp_plugin_if_value {mask}` (4), `xdp_plugin_dispatch` (16, scratch),
`xdp_plugin_metric {packets, bytes, continued, tail_call_misses}` (32).

ABI contracts checked against the spec at load (`validatePresentKernelMapABIContracts`):
TC list `kernel_map_abi_linux.go:58-106`, XDP list `:108-141`.
Extra hard-coded checks: `tc_plugin_metrics` value 64, `tc_packet_meta_*` value
80 / generation value 8, plugin hook array >= 384, plugin config >= 3 entries,
prog chain >= 111 (`kernel_runtime_linux.go:3989-4090`).

### 2.4 Flag and enum constants

TC rule flags (`forward-tc-bpf.c:670-676,743`; Go `kernel_runtime_linux.go:169-178`):
`FULL_NAT 0x1, BRIDGE_L2 0x2, TRAFFIC_STATS 0x4, EGRESS_NAT 0x8,
PASSTHROUGH 0x10, FULL_CONE 0x20, PREPARED_L2 0x40, DROP 0x80`.

XDP rule flags are a **different bit layout** (`forward-xdp-bpf.c:381-387`;
Go `kernel_runtime_xdp_linux.go:61-69`): `FULL_NAT 0x1, BRIDGE_L2 0x2,
BRIDGE_INGRESS_L2 0x4, TRAFFIC_STATS 0x8, PREPARED_L2 0x10, EGRESS_NAT 0x20,
FULL_CONE 0x40`. Go normalizes XDP flags to TC bits for statistics
(`normalizeXDPKernelRuleFlags`, `kernel_runtime_stats_linux.go:2659`) and for
revision hashing (`kernelRuleFlowContractFlagsFromXDP`, `kernel_dualstack_maps_linux.go:328`).

Flow flags (both objects; `forward-tc-bpf.c:656-669,742`; Go
`kernel_runtime_linux.go:142-155`): `FRONT_CLOSING 0x1, REPLY_SEEN 0x2,
FULL_NAT 0x4, FRONT_ENTRY 0x8, EGRESS_NAT 0x10, COUNTED 0x20,
TRAFFIC_STATS 0x40, FULL_CONE 0x80, REPLY_CLOSING 0x100, NAT_PEER 0x200`.

NAT port `mode` (`forward-tc-bpf.c:709-711`; Go `kernel_runtime_linux.go:163-167`):
`EXCLUSIVE 0` (one mapping; full cone and pre-sharing entries),
`SHARED 1` (one mapping per peer in `nat_peers_*`, no session), `DRAINING 2`
(user space marked an unused shared port; new mappings skip it).

`nat_config_v4.pad0` flags (`forward-tc-bpf.c:714-715`; Go `kernel_runtime_linux.go:185-188`,
written at `:5545-5564`): `TC_REDIRECT_NEIGH_FAST 0x1`
(`kernel_tc_redirect_neigh_fast`), `TC_REPLY_L2_CACHE 0x2` (`kernel_tc_reply_l2_cache`).
BPF reads `cfg->pad0` (`forward-tc-bpf.c:3763-3770`).

Migration flags (`tc_flow_migration_state`, `xdp_flow_migration_state`):
`V4_OLD 0x1, V6_OLD 0x2` (`forward-tc-bpf.c:718-719`, `forward-xdp-bpf.c:422-423`;
Go `kernel_runtime_linux.go:180-183`, `kernel_runtime_xdp_linux.go:76-79`).
Bank ids `ACTIVE 0, OLD 1`; `FORWARD_TC_FLOW_BANK_DISPATCH_SNAPSHOT 0x80`
is an internal marker (`forward-tc-bpf.c:712-717`).

`tc_ifindex_hints` bits (`forward-tc-bpf.c:898-910`; Go
`internal/app/kernel_tc_ifindex_hints_linux.go:12-24`): v4 rule forms
`EXACT 0x1, ANY_ADDR 0x2, ANY_PORT 0x4, ANY 0x8` (v6 forms shifted by 4),
`HAS_PARENT 0x100, FULL_CONE 0x200, HAIRPIN 0x400, KNOWN 0x80000000`, and
where an IPv4 packet's flow can be: `TRANSPARENT 0x800` (a transparent port
forward receives packets there), `FRONT 0x1000` (a full NAT or egress NAT rule
does, whose flows have front entries). An entry
without `KNOWN` (fresh map, ifindex >= 65536) makes BPF try every form
(`forward-tc-bpf.c:2712-2731`). Go writes all 65536 entries each sync
(`kernel_tc_ifindex_hints_linux.go:100-116`), widening before map changes and
narrowing after (`:118-158`). Rust writes all of a map once, then only the
entries whose hints change (keyed by the map's kernel ID; a failed write
forgets the record, so the next sync writes all again). It also clears an
inactive plugin hook chain once per hook map instead of on every reconcile,
and while the planner runs over the rules, supports_rule shares one prepare
context (interface, address and route lookups) between rules. With 1000
kernel rules this took a rule write through the API from about 205 ms
(210 ms daemon CPU) to about 78 ms (80-100 ms).

### 2.5 Map sizing (map_profile)

Code: `internal/kernelcap/capacity.go`, `capacity_linux.go`; wrappers
`internal/app/kernel_capacity.go`, `kernel_capacity_linux.go`.

- Constants (`internal/kernelcap/capacity.go:5-21`): rules base 16384, rules
  max 262144; flows base 262144, max 1048576, factor 4; NAT base 262144, max
  1048576, factor 4; egress-NAT auto floor 262144; target usage 75%;
  memory tiers small < 2 GiB, large >= 8 GiB.
- Profile from `sysinfo(2)` `totalram*unit` (`internal/kernelcap/detect_linux.go:23-38`),
  computed once per process (`kernel_capacity.go:53-61`):
  `< 2 GiB` -> flows/NAT base and egress floor 65536 ("small");
  `< 8 GiB` -> 131072 ("medium"); else 262144 ("large"/"default")
  (`capacity.go:47-61,63-90`).
- Configured limits: `kernel_rules_map_limit`, `kernel_flows_map_limit`,
  `kernel_nat_ports_map_limit` (`internal/app/config.go:68-71`); `>0` is fixed,
  `0` adaptive.
- Effective limits (`capacity.go:138-208`):
  rules = configured or `AdaptiveMapLimit(requested, 16384, 262144)` (doubling);
  flows/NAT = configured or `AdaptiveMapLimit(max(requested*4, base), base, max)`;
  with egress NAT rules present, an unconfigured flows/NAT limit becomes the
  profile floor first (`EgressNATAutoMapFloors`, `capacity.go:122-136`;
  `tcKernelRuntimeConfiguredMapLimits`, `kernel_runtime_degraded_linux.go:53-56`).
  When adaptive, live occupancy can raise it to `entries*100/75` rounded up
  (`AdaptiveMapLimitForLiveEntries`, `capacity.go:224-233`;
  `DesiredMapCapacitiesWithOccupancy`, `capacity_linux.go:45-65`).
- Applied to the spec (`ApplyMapCapacitiesWithOccupancy`, `capacity_linux.go:67-162`):
  `rules_v4`, `stats_v4`, `rules_v6` = rules cap;
  `flows_v4`, `flows_v6` = flows cap; `nat_ports_v4/v6`, `nat_peers_v4/v6` =
  NAT cap (TC always `includeNAT=true`, `kernel_runtime_linux.go:1105-1115`);
  every old bank (`flows_old_*`, `nat_ports_old_*`, `nat_peers_old_*`) = 1
  (`OldBankPlaceholderEntries`, `capacity_linux.go:43`); when NAT is not
  needed (XDP without NAT rules) all NAT maps = 1.
- Rust, since 2026-12-18: an adaptive NAT limit is half of the flows cap
  (`effective_nat_map_limit`, `crates/veer-sys/src/kernelcap/capacity.rs`),
  never more than the formula above gave. A NAT mapping always belongs to a
  flow with two `flows` entries (a full-cone mapping to one wildcard front
  and one reply entry, however many remotes it has), so half holds every
  flow the flow map has room for, and the flow map fills up first. Shared
  ports whose last mapping went stay in `nat_ports` until the second full
  maintenance pass; while an active `nat_ports` map is more than half full
  every pass is a full one (`nat_ports_crowded`). Per address family this
  saves 13.1 MB (IPv4) and 15.2 MB (IPv6) of kernel memory at 131072 flow
  entries, twice that at 262144. The adopted banks of a hot restart keep
  their sizes until they drained. `reply_l2_cache_v4` has 1 entry unless
  `kernel_tc_reply_l2_cache` is on (13.6 MB less).
- Adopted maps override `MaxEntries` with the preserved map's value
  (`kernelCollectionSpecWithReplacementMapCapacities`,
  `kernel_runtime_hotrestart_linux.go:1115-1143`).
- Hard-coded sizes not resized: `hairpin_v4` 65536, `tc_ifindex_hints` 65536,
  `local_nets_v4` 1024, `if_parent_v4`/`local_ipv4s_v4`/`local_macs`/
  `tc_plugin_interfaces_v4` 4096, LRU caches as declared.

---

## 3. Load-time settings, rewrites, probing

### 3.1 `.rodata` setting `forward_load_traffic_stats`

- Declared `volatile const __u32 forward_load_traffic_stats = 0;` in both core
  objects (`forward-tc-bpf.c:404-405`, `forward-xdp-bpf.c:307-308`). Gates
  byte counting and the `TRAFFIC_STATS` flag tests (`forward-tc-bpf.c:737-759`;
  `include/forward_common.h:559-561`).
- Go sets it via `CollectionSpec.Variables[...].Set(u32)` and refuses to load
  if the variable is missing or not constant (`internal/app/kernel_load_settings_linux.go:18-39`).
  cilium/ebpf freezes `.rodata` (`BPF_MAP_FREEZE`) after load, so the verifier
  treats it as a constant and prunes the off branch (`forward-tc-bpf.c:395-403`).
- Value: `1` iff config `experimental.kernel_traffic_stats`
  (`experimentalFeatureKernelTraffic`, `internal/app/config.go:15`;
  `kernel_runtime_linux.go:729`, `kernel_runtime_xdp_linux.go:237-239`).
  The Go side also sets the rule flag `TRAFFIC_STATS` only then
  (`kernel_runtime_linux.go:4380-4382`).
- Instruction folding (`foldKernelLoadSettings`, `kernel_load_settings_linux.go:41-99`):
  every `LD_IMM64 r, map_value(.rodata+off)` immediately followed by
  `LDX_W r?, [r+0]` (and not a jump target) is rewritten: same register ->
  `LD_IMM64 r, value` + `JA +0`; different register -> the load becomes
  `MOV r?, value`. This is a performance optimization (removes the residual
  loads); correctness does not depend on it. **UNSURE** whether the Rust
  loader needs it to stay within verifier budgets on 5.10/5.15 (project notes
  say no measurable per-packet cost; budget effect not recorded).
- Settings tag for the object hash: `"forward_load_traffic_stats=0|1"`
  (`kernelLoadSettingsTag`, `kernel_load_settings_linux.go:101-109`).
- The XDP plugin dispatcher and kfunc probes have no settings.

### 3.2 Coarse clock rewrite (TC only)

`useKernelCoarseClock` rewrites every helper call `bpf_ktime_get_ns` (id 5)
to `bpf_ktime_get_coarse_ns` (id 160) in **all** TC programs when
`features.HaveProgramHelper(SchedCLS, FnKtimeGetCoarseNs)` succeeds (5.11+)
(`internal/app/kernel_tc_clock_linux.go:14-38`; applied in
`loadEmbeddedKernelCollectionSpec`, `kernel_runtime_linux.go:3635-3637`). All
TC programs share flow maps and must use the same clock. User space compares
`last_seen_ns` against `CLOCK_MONOTONIC` (`kernelMonotonicNowNS`,
`kernel_runtime_linux.go:5274-5280`); BPF tolerates a newer `last_seen` than
`now` (`include/forward_flow_time.h:6-12`). The XDP object is not rewritten
(`kernel_runtime_xdp_linux.go:1689-1701`).

### 3.3 Other load options

- `ebpf.CollectionOptions{Programs.LogSizeStart: 4 MiB, MapReplacements}`
  (`kernelCollectionOptions`, `kernel_runtime_linux.go:2046-2053`;
  `kernelVerifierLogSize`, `:95`). Verifier log printed line by line on
  failure (`:2055-2065`).
- `rlimit.RemoveMemlock()` once per runtime (`ensureMemlock`, `:1778-1783`).
- Load error classification: EPERM / "prohibited for !root" / "hit verifier
  bug" (`:2028-2044,2086-2103`); a verifier rejection disables the engine
  (`disableLocked`, `:2105-2111`).

### 3.4 Feature probing (`internal/kernelcap`)

`DetectKernelCapabilities` runs once per process (`internal/kernelcap/capabilities.go:64-69`):

- Map types: ARRAY, HASH, LRU_HASH, PERCPU_HASH, PERCPU_ARRAY, PROG_ARRAY,
  DEVMAP_HASH, RINGBUF via `features.HaveMapType` (`detect_linux.go:47-54`).
- Program types: SCHED_CLS, XDP, NETFILTER (`:55-57`); kfunc
  `bpf_dynptr_from_skb` via vmlinux BTF (`:58-60,94-107`).
- TC attach probe: on `lo`, `QdiscReplace` clsact (removed afterwards if it was
  not there), `FilterReplace` cls_bpf prio/handle `0x7ffe`, protocol
  `ETH_P_ALL`, direct-action, then `FilterDel` (`detect_linux.go:227-302`).
- TCX probe: `link.AttachTCX(Interface=MaxInt32, AttachTCXIngress)` with a
  2-insn program returning `TCX_NEXT (-1)`; `ENODEV` means tcx is supported
  (`detect_linux.go:190-225`).
- XDP generic attach probe on `lo` (`:146-188`), netfilter attach probe
  (`:109-144`), netlink sockets/subscriptions (`:363-428`), `ip` command (`:396-404`).
- TC dataplane available = all of the above TC checks + netlink route socket,
  link list, route list (`detect_linux.go:66-79`). Exposed as
  `tcKernelRuntimeCapabilityUnavailableReason` (`kernel_runtime_capability_linux.go:9-18`).
- XDP native device detection: `internal/kernelcap/xdp_native_linux.go`.

### 3.5 BTF / CO-RE

None of the core objects uses CO-RE (`__builtin_preserve_access_index`,
`bpf_core_*`, `vmlinux.h`, `__ksym`: 0 occurrences in the three core `.c`
files). Maps are legacy `SEC("maps")` `bpf_map_def` (20 bytes) with no BTF
key/value types. Objects are built with `-g` then `llvm-strip -g`, so `.BTF`
/`.BTF.ext` are present for program BTF (func info, line info) — **UNSURE**
whether any loader feature depends on them. The kfunc probes (and plugin
`-kfuncs.o` objects) depend on module BTF kfunc resolution (`.ksyms` externs).

### 3.6 Verifier constraints the loader must not disturb

These live in the C; the Rust loader must hand the kernel the same
instructions (plus only the rewrites in 3.1/3.2):

- No BPF-to-BPF calls on forwarding paths: before 6.x precision tracking at a
  call boundary defeats pruning and `forward_ingress_v4_egress_nat` exceeds
  1M insns on 5.15.0-25 (`forward-tc-bpf.c:4037-4044`).
- New egress-NAT flows are a separate program/chain so NAT port probes do not
  multiply the verifier walk (`forward-tc-bpf.c:7888-7895`;
  `kernel_tc_egress_nat_new_linux.go:5-11`).
- NAT peer probe rounds limited to 1 to keep inlined probe code in budget
  (`forward-tc-bpf.c:693-701`); XDP manually unrolls 32 probe attempts
  (`forward-xdp-bpf.c:396-408`).
- `asm volatile("" : "+r"(ptr))` barriers to hide condition-picked pointers
  before null tests for 5.10/5.15/<6.10 verifiers (e.g. `forward-tc-bpf.c:2840-2842,
  4800-4808, 6635`).

### 3.7 Map-side runtime state written right after load (TC rebuild)

Order in `reconcileWithPluginCatalog` after `NewCollectionWithOptions`
(`kernel_runtime_linux.go`):

1. plugin pipeline reconcile into the new pieces (`:1445`);
2. tail-call chains + attach-program mode (`configureKernelAttachmentPrograms`, `:1451`);
3. `tc_flow_migration_state = flags` (`:1465`);
4. stats copy from a too-small preserved/previous `stats_v4` (`:1477-1486`);
5. stats correction from live flows after hot restart (`:1487-1493`);
6. `occupancy_v4` exact recount (`:1494`);
7. `tc_flow_cache_state_v4 = {random u32 generation, enabled}` (`:1497`;
   `configureKernelTCFlowCache`, `kernel_tc_flow_cache_linux.go:90-100`);
8. `nat_config_v4` (`:1500`);
9. `rules_v4`/`rules_v6` batch upsert (`:1513`; batch size 4096 with per-key
   fallback, `:4895-4918`);
10. `if_parent_v4` (`:1525`); 11. hairpin maps (`:1537`); 12. ifindex hints
    narrow (`:1540`); 13. `local_ipv4s_v4` + `local_nets_v4` (`:1543`);
    14. `local_macs` (`:1555`);
15. then attach (section 4).

---

## 4. Attachment

### 4.1 TC positions

Plans: `desiredKernelAttachmentPlansForRuleSets` (`kernel_runtime_linux.go:2378-2461`).
Four target sets per ifindex: `ForwardIngress`, `ReplyIngress`,
`ForwardEgress`, `ReplyEgress` (egress only for the plugin pipeline). Each
target gets a v4 position and, if a v6 program is selected, a v6 position.

| Position | parent | priority | handle (`0:minor`) | filter name (`TCA_BPF_NAME`) |
| --- | --- | --- | --- | --- |
| forward v4 | ingress `0xFFFFFFF2` | 20 | 10 | `forward_ingress` |
| forward v6 | ingress | 21 | 11 | `forward_ingress_v6` |
| reply v4 | ingress | 10 | 20 | `reply_ingress` |
| reply v6 | ingress | 11 | 21 | `reply_ingress_v6` |
| forward egress v4 | egress `0xFFFFFFF3` | 20 | 10 | `forward_egress_pipeline` |
| forward egress v6 | egress | 21 | 11 | `forward_egress_v6_pipeline` |
| reply egress v4 | egress | 10 | 20 | `reply_egress_pipeline` |
| reply egress v6 | egress | 11 | 21 | `reply_egress_v6_pipeline` |

Constants `kernel_runtime_linux.go:87-94` (note priority and handle are
swapped between forward and reply). The filter *name* is the plan name, not
the attached program: in dispatch mode `forward_ingress_dispatch` is attached
under the name `forward_ingress` (`:2387-2405`). Plans are sorted by
(ifindex, parent, priority, handle) (`:2449-2460`).

Legacy flow-cache position (earlier releases): ingress prio 5 handle 5
(`kernel_tc_flow_cache_linux.go:26-32`); any such filter found is dropped
(`withoutUnplannedFlowCache`, `:68-85`).

XDP-plugin `tc_fallback`/`tc_egress` positions: priorities 1..8
(`kernelXDPPluginTCFallbackPriorityBase = 1`, max 8 per interface), handles
`0xfa00 + position` (`internal/app/kernel_plugin_xdp_tc_fallback_linux.go:49-55,160-181`),
ahead of the core's priority 10.

### 4.2 cls_bpf filters (default before 6.6, or `kernel_tc_legacy_attach`)

`attachProgramLocked` (`kernel_runtime_linux.go:3574-3610`):

1. `QdiscReplace` clsact: handle `ffff:0`, parent `HANDLE_CLSACT (0xFFFFFFF1)`
   (`ensureClsactQdisc`, `:3612-3622`). Veer never deletes the qdisc
   (only the capability probe does: `internal/kernelcap/detect_linux.go:278`).
2. `FilterReplace` (RTM_NEWTFILTER with NLM_F_CREATE|NLM_F_REPLACE) of a
   `BpfFilter{LinkIndex, Handle: MakeHandle(0, minor), Parent, Priority,
   Protocol: ETH_P_ALL (htons on the wire), Fd: prog fd, Name: plan.name,
   DirectAction: true}`. Replacing in place swaps the program atomically.
3. Detach: `FilterDel` with the same (link, parent, priority, handle,
   protocol) (`deleteKernelAttachment`, `:3562-3569`).
4. Rollback after a failed pass restores each replaced slot's previous filter
   (`discardAttachmentsLocked`, `:3497-3536`).

### 4.3 tcx links (Linux 6.6+, default when available)

`internal/app/kernel_tc_tcx_linux.go`:

- Selected when `!kernel_tc_legacy_attach && TCXAttach.Available`
  (`kernel_runtime_linux.go:737,766,773-775`; `kernel_tc_tcx_linux.go:28-30`).
  Fixed for the life of a runtime.
- Attach type `AttachTCXIngress`/`AttachTCXEgress` by parent (`:49-54`).
- Existing link for the position: `link.Update(prog)` (BPF_LINK_UPDATE),
  atomic swap (`:124-135`). Otherwise `link.AttachTCX` with an anchor that
  reproduces cls_bpf priority order: before the nearest live link with a
  higher priority, else after the nearest with a lower one
  (`BeforeLinkByID`/`AfterLinkByID`, `:75-119,136-147`). Result: reply before
  forward, v4 before v6, plugin tc positions first.
- tcx has no `TC_ACT_STOLEN` (it means "next program"); plugins return a
  redirect without device (`veer_tc_consumed`) instead (`:17-24`).
- Detach: `link.Detach()`, `Unpin()`, `Close()` (`:171-182`).
- Hot restart pins each link at
  `<bpffs>/hot-restart/tc/tcx-links/<ifindex>-<parent %x>-<priority>-<handle %x>`
  (`:230-261`), e.g. `7-fffffff2-20-a`.
- Rust, since 2026-12-18 (`kernel_idle_reply_linux.rs`): an in-place
  reconcile keeps the positions it does not plan, because connections of
  the replaced rules may still need them (as in Go). A core reply program
  among them is detached at the end of that reconcile if no reply entry of
  any flow bank is keyed on its interface (or on the parent
  `if_parent_v4` gives it); one that still had connections is tried again
  at every full maintenance pass, which then rewrites the runtime metadata
  for a hot restart. Nothing is detached by the reconcile while a flow
  purge is still owed or flows wait for their rule to return.

### 4.4 Observation, health, healing

- Observation: cls_bpf positions via filter dump per (link, parent);
  tcx positions via `link.QueryPrograms` and the slot's link id
  (`kernelAttachmentObservations`, `kernel_runtime_view_linux.go:985+`;
  `observeKernelTCXAttachments`, `kernel_tc_tcx_linux.go:186-228`).
- Match = present, BPF, direct-action, program id equal (if known), name equal
  (if both known) (`kernelAttachmentObservationMatchesExpectation`,
  `kernel_runtime_view_linux.go:958-969`).
- Heal (`healAttachments`, `internal/app/kernel_runtime_recovery_linux.go:89-164`):
  re-attaches unhealthy positions only, deletes unplanned ones, rewrites
  runtime metadata. Scheduled by the monitor every 15 s
  (`kernelAttachmentCheckEvery`, `internal/app/procmgr.go:88,5129`) with a
  30 s heal backoff (`kernelAttachmentHealBackoff`, `procmgr.go:89`;
  `nextKernelAttachmentHealState`, `kernel_runtime_recovery.go:203-222`).
  A failure schedules a full redistribute.
- Vanished interfaces are dropped from the plan instead of failing the pass
  (`kernel_runtime_linux.go:1596-1606`).

### 4.5 XDP core attachment

- Netlink `IFLA_XDP` (`netlink.LinkSetXdpFdWithFlags`), not bpf_link
  (`kernel_runtime_xdp_linux.go:1575-1640`). Attached program: `forward_xdp`.
- Modes: `XDP_FLAGS_DRV_MODE (4)` / `XDP_FLAGS_SKB_MODE (2)`. Order: driver
  then generic; generic first for veth or bridge ports (`MasterIndex > 0`);
  keep the current mode of an existing attachment; generic only if
  `xdp_generic` is enabled (`xdpAttachOrder`, `:2193-2217`;
  `xdpPreferGenericAttach`, `:2246-2256`; config `internal/app/config.go:75`).
- On mode-switch failure: detach the old mode, retry, roll back to the old
  program on failure (`:1601-1634`).
- Generic mode on veth disables unsafe offloads (GRO/LRO etc.) on the device
  and its peer (`disableXDPGenericUnsafeOffloads`, `:2258-2460`).
- Detach: `LinkSetXdpFdWithFlags(link, -1, flags)` (`detachXDPAttachment`, `:2541-2547`).
- Health: `IFLA_XDP` attached + mode + prog id, else `QueryPrograms`
  (`xdpAttachmentExists`, `:2494-2539`).
- `xdp_redirect_map` (DEVMAP_HASH, `forward-xdp-bpf.c:596-601`) holds
  `ifindex -> ifindex` for every required egress interface (`syncXDPRedirectMap`,
  `kernel_runtime_xdp_linux.go:2097-2137`).
- veth NAT redirect requires kernel >= 5.11 (`:72-73,3038-3052`).

### 4.6 XDP plugin dispatcher

- Attaches `veer_xdp_plugin_dispatch` per interface with XDP hooks; plugin
  objects receive the dispatcher's `xdp_prog_chain` by replacement
  (`kernel_plugin_xdp_linux.go:1095-1107`).
- `xdp_plugin_config` key 0 = header (active bank), keys 1/2 = bank configs;
  Go writes the inactive bank then flips the header
  (`plugin-xdp-dispatcher-bpf.c:20-29`; `kernel_plugin_xdp_linux.go:46-50`).
  Same two-bank scheme for `tc_plugin_config_v4` (`forward-tc-bpf.c:1058-1073`;
  `kernel_plugin_pipeline_linux.go:33-37`), with a 25 ms update grace
  (`kernelPluginPipelineUpdateGrace`, `kernel_plugin_pipeline_linux.go:29`).
- Hot-restart takeover uses a raw `RTM_SETLINK` with `IFLA_XDP_FD`,
  `IFLA_XDP_FLAGS = mode|XDP_FLAGS_REPLACE` and `IFLA_XDP_EXPECTED_FD`
  (predecessor program opened by id) (`replaceXDPProgram`,
  `kernel_plugin_xdp_linux.go:1658-1670`; `adopt`, `:1875-1905`); needs
  kernel >= 5.7 (`:52-57,1672-1678`).

---

## 5. Reconcile model

### 5.1 From config objects to kernel entries

1. The process manager builds kernel candidates from rules, port ranges,
   egress NATs and sites, and assigns stable kernel rule IDs
   (`stabilizeKernelCandidateRuleIDs`, `internal/app/kernel_rule_id.go:89-185`;
   called at `procmgr.go:1376`, `procmgr_kernel_retry_partial.go:638`,
   `procmgr_managed_network_reload.go:1228`):
   - previous IDs are kept for identical candidate identities (identity =
     kind, owner id/key, interfaces, IPs, ports, protocol, transparent, kernel
     mode/NAT type/redirect mode; `kernel_rule_id.go:11-27,42-66`);
   - a primary rule-worker candidate keeps `rule.ID == owner.id` if free;
   - others get `fnv64a(sortKey)` truncated to u32 (0 -> 1), linear probe with
     step `(hash>>32)|1` (`allocateStableKernelCandidateRuleID`, `:213-232`);
     sort key = the 15 identity fields joined by `\x00`
     (`kernelCandidateIdentitySortKey`, `:193-211`).
   - The "previous" set after a hot restart is read from the predecessor's
     `candidate_rules` in `meta.json` when the runtime has no prepared rules
     (`kernel_runtime_handoff_linux.go:72-96`).
2. `prepareKernelRuleRef` resolves interfaces, NAT source IP, outbound path
   and reply attachments and produces one `preparedKernelRule` per inbound
   link (`kernel_runtime_linux.go:4296-4481`); egress NAT
   (`:4483-4581`: key `{in ifindex, 0, 0, proto}`, flags
   `FULL_NAT|EGRESS_NAT[|FULL_CONE][|TRAFFIC_STATS][|PREPARED_L2]`),
   egress NAT drop guard (`:4583-4611`, `|DROP`), passthrough guard
   (`:4613-4664`, `PASSTHROUGH`).
3. **Rule revision** (stored in `rule_value.revision`, copied into every flow
   as `rule_revision`; BPF requires `flow.rule_id == rule.rule_id &&
   flow.rule_revision == rule.revision`, `include/forward_common.h:22-30`):
   `sha256(binary.LittleEndian(contract))[0:8]` as LE u64, 0 -> 1
   (`hashKernelRuleFlowContract`, `kernel_dualstack_maps_linux.go:264-275`).
   Contract V4 (28 bytes, packed): `rule_key_v4 (12) | backend_addr u32 |
   backend_port u16 | flags&(FULL_NAT|EGRESS_NAT|PASSTHROUGH|FULL_CONE) u16 |
   out_ifindex u32 | nat_addr u32` (`:27-34,242-251`; mask `:25`).
   Contract V6 (64 bytes): `rule_key_v6 (24) | backend_addr[16] | backend_port |
   flags | out_ifindex | nat_addr[16]` (`:36-43,253-262`).
   For transparent rules `out_ifindex` is replaced by the bridge parent when
   the out interface is a bridge port (`preparedKernelRuleFlowOutIfIndex`,
   `:302-316`). XDP flags are first mapped to TC bits (`:328-356`).

### 5.2 Reconcile paths (TC)

Entry: `reconcileWithPluginCatalog` (`kernel_runtime_linux.go:903-1776`).

- **steady**: prepared set and attachment targets unchanged
  (`samePreparedRulesLocked`, `:1000`, `:4769`) -> only refresh local IPv4/net
  maps, local MACs, plugin pipeline (`:1014-1038`).
- **cleared**: no prepared rules -> delete rule keys, keep flows (deferred
  30 s, `kernelDeferredFlowGrace`, `kernel_flow_purge_retry_linux.go:20`),
  keep attachments (`clearActiveRulesLockedPreserveFlows`, `:3172-3226`).
- **in_place**: collection exists, rules/stats maps large enough
  (`canReconcileInPlaceLocked`, `:3144-3170`) and no idle-growth rebuild
  preferred (`:1057-1063`): invalidate flow cache, plugin pipeline, attach
  missing/unhealthy positions, write nat config, widen hints, apply rule diff
  (snapshot + rollback per key; `applyKernelRuleMapDiff`, `:5106`), parents,
  hairpin, narrow hints, local maps; purge flows of changed revisions
  (`reconcileInPlaceLocked`, `:3228-3476`).
- **rebuild**: new collection from the embedded spec. If a collection
  already exists its flow/NAT maps are carried over by `MapReplacements`
  (live preserve): with no migration in progress the current active maps
  become the new collection's old banks (`flows_v4 -> flows_old_v4`,
  `nat_ports_v4 -> nat_ports_old_v4`, `nat_peers_v4 -> nat_peers_old_v4`, v6
  likewise only if both v6 maps exist) and the migration flags are set
  (`:1243-1268`); with a migration still draining, both banks are kept as is
  at their current capacity (`:1171-1242`). `stats_v4` is reused if large
  enough, else copied (`:1269-1283`). Without a collection, the hot-restart
  state is loaded instead (section 6.5).
- Rust, since 2026-12-28: with no migration in progress, a family's active
  maps stay the active maps of the new collection when that would create the
  same ones (`bank_stays`, `crates/veer-ebpf/src/hotrestart.rs`): each map
  has the descriptor of the sized spec, capacity and `BPF_F_NO_PREALLOC`
  included, and is at most 75 % full. Both generations of programs then use
  the same maps while the attachments are switched. Only a family that does
  not fit becomes the old bank. The XDP engine decides by the flow map alone
  while no NAT entry exists.
- Rust, since 2026-12-28: a rebuild starts over with empty maps to grow them
  only while no flow exists (`kernel_runtime_can_grow_maps_when_idle`). Go
  asked only the map that was to grow, so larger NAT maps without an entry
  dropped the connections of transparent forwards, which have none.
- On any failure after the old collection existed, the old rules that still
  match are retained and reported running (`applyRetainedRulesOnFailureLocked`,
  `:2293-2315`).
- A rule is Running only if its inbound ifindex has a forward position and its
  outbound ifindex a reply position (`:1654-1670`).

### 5.3 Banks and migration

- BPF looks a flow up in the active bank, then in the old bank only if the
  family's migration flag is set (`lookup_flow_v4_active_or_old`,
  `forward-tc-bpf.c:2013-2028`). New flows always go to the active bank; NAT
  ports and peers live in the bank of their flow; a port the old bank holds
  exclusively is skipped by new reservations (`include/forward_common.h:660-708`).
- Flags are written only at rebuild (`configureTCFlowMigrationState`,
  `kernel_runtime_linux.go:3815-3824`, `configureXDPFlowMigrationState`,
  `kernel_runtime_xdp_linux.go:1909-1918`) and never cleared in between; an
  old bank that pruning emptied is simply ignored at the next rebuild/hot
  restart (`tcOldFlowMigrationFlagsFromRuntimeMapRefs` counts entries,
  `kernel_runtime_linux.go:3837-3858`).
- Rust, since 2026-12-28: the maintenance clears a family's flag after two
  passes in a row found its old flow bank empty (`KernelOldBanks::settle`,
  `kernel_old_banks_linux.rs`). That is safe because the programs add to an
  old bank only for a flow they just found there. Entries are never moved
  from an old bank to the active one: BPF has no compare-and-swap on the
  entry between the two lookups, and a flow's front, reply, `nat_peers` and
  `nat_ports` entries would have to move together.
- When adopted banks are smaller than desired the runtime is "degraded"
  (`hot_restart` or `live_preserve`, `kernel_runtime_degraded_linux.go:17-21`;
  set at `kernel_runtime_linux.go:1748-1754`); an idle degraded runtime is
  rebuilt with fresh maps, checked at most every 30 s
  (`kernelDegradedRebuildCooldown`, `procmgr.go:79,5043-5051`;
  `kernelRuntimeIdleDegradedRebuildReason`, `kernel_runtime_degraded_linux.go:203-214`).

### 5.4 Retries, cooldowns, fallback

| Mechanism | Value | Source |
| --- | --- | --- |
| Monitor tick | 2 s (Rust: on its own `veer-monitor` thread, not a runtime timer plus a blocking task) | `procmgr.go:5057` |
| Kernel maintenance | 10 s, env `VEER_KERNEL_MAINTENANCE_INTERVAL_MS` (legacy `FORWARD_...`) | `procmgr.go:85,110-111,224-233` |
| Stats refresh | 5 s (demand window 15 s) | `procmgr.go:81-82` |
| Attachment check / heal backoff | 15 s / 30 s | `procmgr.go:88-89` |
| Retry of kernel->userspace fallbacks | 30 s | `procmgr.go:86,5162` |
| Degraded idle rebuild check | 30 s | `procmgr.go:79` |
| Netlink-triggered retry debounce | 3 s; owner retry cooldown 6 s..30 s | `procmgr.go:90-92` |
| Deferred flows grace | 30 s | `kernel_flow_purge_retry_linux.go:20` |
| Pressure watermarks (flows/NAT use) | hold 92 %, shed 96 %, full 99 %, release 85 % | `kernel_runtime_pressure_linux.go:13-18` |

A rule the kernel cannot run falls back to a userspace worker; transient
fallbacks are retried every 30 s; pressure-triggered fallbacks are re-evaluated
once pressure clears (`procmgr.go:5400-5410`). **UNSURE**: the exact
classification of "transient" vs permanent failures (`procmgr_kernel_retry_partial.go`)
was not inventoried.

### 5.5 Maintenance loop (`Maintain`, every 10 s)

`kernel_runtime_linux.go:1812-2015`:

1. Bridge neighbour keepalive (`NTF_USE` on stale neighbours, 1-60 s cadence,
   <= 4096 per bridge; `internal/app/kernel_bridge_neighbor_keepalive_linux.go:17-42`).
2. Expire deferred rules, check bridge path holds, retry pending flow purges.
3. TCP idle timeout: configured `kernel_tcp_established_idle_timeout_seconds`
   or auto tiers by flow-map usage: 24 h; >= 50 % -> 6 h; >= 70 % -> 1 h;
   >= 85 % -> 10 min (release 5 points lower)
   (`internal/app/kernel_tcp_idle_timeout_linux.go:10-46`).
4. Incremental prune of each bank: budget = `ceil(capacity/8)` clamped to
   [4096, 65536], split v4/v6 and active/old; batch lookups of 2048
   (`kernel_runtime_stats_linux.go:16-21,1712-1724`). Delete reasons
   (`kernelFlowDeleteReasonWithTCPIdleTimeout`, `:2249-2302`):
   front entry without FULL_NAT; FULL_NAT without nat addr/port; full-NAT
   front entries are never aged directly (their reply entry is);
   `last_seen == 0`; UDP > 300 s, ICMP > 30 s; TCP without REPLY_SEEN > 30 s;
   both CLOSING > 15 s after `front_close_seen_ns`; TCP idle > tier timeout.
   Constants `kernel_runtime_linux.go:96-101`.
   Deletion re-reads the entry and requires the same rule id, revision and
   session id (exact value for prune), deletes the paired front entry with the
   same session (full-cone front key has `dst=0, dport=0`), releases the NAT
   port (exclusive: delete if session matches) or the peer entry, and
   records a stats correction for COUNTED flows
   (`deleteKernelFlowSessionWithError`, `kernel_runtime_stats_linux.go:2361-2423`;
   `releaseStaleKernelFlowNATV4`, `:2724-2738`).
5. Full pass every `fullScanEvery` cycles: default 6, adaptive 3..12
   (drift/failure -> 3, clean pass -> +1), forced after any reconcile or while
   under pressure (`kernel_runtime_recovery.go:12-16,145-201`):
   - live snapshot of all banks; stats correction against `stats_v4`;
   - orphan front entries (no reply) deleted after confirmation; TCP fronts
     idle > 10 min (`kernelTCPOrphanFrontIdleTimeout`, `kernel_runtime_linux.go:98`;
     `kernel_runtime_stats_linux.go:1062-1073`);
   - orphan NAT reservations deleted when unused on two consecutive passes
     (`pruneOrphanKernelNATReservations`, `:1304`);
   - shared port reclaim: `SHARED` + unused -> `DRAINING` (UPDATE_EXIST);
     `DRAINING` + used -> `SHARED`; `DRAINING` + unused and marked by this
     process in the previous pass -> delete; a `DRAINING` port it did not mark
     waits one pass (`reclaimKernelSharedNATPorts`, `:1606-1661`);
   - `occupancy_v4` rewritten with exact counts and current capacities
     (`syncKernelOccupancyMap`, `kernel_runtime_occupancy_linux.go:174-201`).
6. Maintenance runs on a snapshot of map handles and discards its result if
   the collection changed meanwhile (`kernel_runtime_linux.go:1998-2000`).

### 5.6 NAT port pools and `ip_local_port_range`

- Config `kernel_nat_port_min/max` (`internal/app/config.go:72-73`), default
  20000-65535, allowed 1024-65535 (`internal/netutil/nat.go:5-36`).
- At runtime construction the pool is reduced by the host's ephemeral range
  read once from `/proc/sys/net/ipv4/ip_local_port_range`: keep the larger
  side of the overlap (lower on a tie); a pool fully inside the range is kept
  and logged (`effectiveKernelNATPortWindow`,
  `internal/app/kernel_nat_port_window_linux.go:33-49`;
  `KernelNATPortWindow`, `internal/netutil/nat.go:38-62`).
- Written to `nat_config_v4 {port_min, port_max, pad0=flags, 0}`; BPF uses
  `port_min` if in [1024, 65535] and `port_max` if in [port_min, 65535], else
  20000/65535 (`include/forward_common.h:441-456`).
- BPF reservation: exclusive (full cone) ports from a hashed start with a
  stride from `nat_probe_stride`, 3 rounds x 64-port window
  (`include/forward_nat_probe.h`). Shared ports (symmetric egress NAT, full
  NAT forwards) keep the client's port if it is in the window, else give a
  SYN sent again within 1 s the port its flow took (`nat_port_retry`), else
  probe upwards from `nat_port_cursor`, which moves past each port taken, so
  ports are taken in turn (`include/forward_common.h`, the comment before
  `lookup_nat_port_cursor`): TC 48 ports, XDP 24. When none is free, IPv4
  TCP and UDP map outside the window, as netfilter does
  (`reserve_nat_peer_outside`): to the client's own port if it is >= 1024
  and no host socket would receive the peer's packets to it
  (`bpf_sk_lookup_tcp/udp` in the receiving device's namespace), otherwise
  to the first free of consecutive ports (TC 16, XDP 8) from a point the
  flow's hash picks in the larger run of ports >= 1024 the window leaves
  (32768-65535 by default), given back if a host socket holds it; only then
  is the packet dropped. Window and outside probes together are as long as
  the window probe was before (64, XDP 32): on 5.15 the verifier pays for
  the whole chain of inlined attempts.

### 5.7 Flow cache

`kernel_tc_flow_cache` (default via `KernelTCFlowCacheSetting`,
`internal/app/config.go:74`; legacy experimental key `:33-35,269`). The core
records `flow_fast_v4/v6` in flow entries; dispatchers send later packets from
the record until the entry's 1 s fast-path window ends
(`forward-tc-bpf.c:83-113,858-866`). Disabled when `kernel_tc_reply_l2_cache`
or `kernel_tc_redirect_neigh_fast` is on (`kernelTCFlowCacheDisabledBy`,
`kernel_tc_flow_cache_linux.go:42-51`). Go writes a random generation at
each new collection, bumps it under a mutex on every in-place change and
again after 25 ms (`settleKernelTCFlowCache`, `:102-147`).

Full NAT forward records also cover rules that name their next hop
(`BRIDGE_L2`, `PREPARED_L2`). Forward packets of IPv4 transparent port
forwards have no entry of their own to record in, only the one keyed by the
reply. The dispatchers, and `forward_ingress`, the program for rule sets that
are all transparent, find it through the rule
(`try_transparent_forward_fast_v4`, on interfaces with the `TRANSPARENT` hint)
and send a packet inside the entry's fast-path window with the rule's next
hop, or with one in `tc_l2_cache_v4` that the FIB confirmed less than a window
ago (`confirmed_ns`). The reply direction's fast path asks for the same
confirmation: both directions renew one entry, so the window alone no longer
says when a direction's next hop was looked up.

### 5.8 Hairpin

For each IPv4 port forward, when any egress NAT rule exists, Go writes
`hairpin_v4[{dst_addr, dst_port, proto}] = rule_value_v4` forced to FULL_NAT
(transparent forwards get the out-interface source address) with
`hairpin_in_ifindex = inbound ifindex`; wildcard-address forwards are listed
under every IPv4 address of the inbound interface. `hairpin_addrs_v4` lists up
to 8 addresses (count > 8 means "always look up"). Entries are added before
the address list and stale ones removed after
(`internal/app/kernel_hairpin_linux.go:37-158`; BPF `forward-tc-bpf.c:1236-1273,2716-2777`).
Best effort: failures are logged only (`:199-219`).

### 5.9 Other per-reconcile maps

- `if_parent_v4`: bridge-port child -> bridge ifindex for reply interfaces
  and bridge-port inbound links (`kernel_runtime_tc_bridge_linux.go:204-256`;
  sync `kernel_runtime_linux.go:4920-4955`).
- `local_ipv4s_v4` (u8 value) and `local_nets_v4` (value 1 = routed around the
  NAT, 0 = NAT uplink network); NAT networks added first and removed last
  (`internal/app/kernel_local_nets_linux.go:21-60+`).
- `local_macs`: inbound ifindex -> MAC for wildcard-address rules
  (`buildKernelLocalMACMap`, `kernel_runtime_linux.go:4869-4884`).

### 5.10 XDP engine differences

- No dispatch/pipeline modes, no plugin hooks in the core; one entry program,
  7-slot chain (1.4/1.5). No ICMP-error, fragment, hairpin, flow-cache,
  ifindex-hint or L2-cache maps.
- Separate rule flag bits; 72-byte IPv4 / 112-byte IPv6 flow values with MACs
  in the flow.
- NAT maps are sized and preserved only when NAT rules or NAT entries exist
  (`includeNAT`, `keepNAT`; `kernel_runtime_hotrestart_linux.go:1212-1243`;
  `kernel_runtime_xdp_linux.go:449,540-640`).
- No layout copy; hot-restart maps must match exactly
  (`validateKernelHotRestartMapReplacements`, `kernel_runtime_xdp_linux.go:686`).
- No coarse clock rewrite.
- Bridge support behind `experimental.bridge_xdp` (`config.go:14`;
  `kernel_runtime_xdp_linux.go:234-236`).

---

## 6. Hot restart

### 6.1 Trigger and environment

| Name | Meaning | Default | Source |
| --- | --- | --- | --- |
| `VEER_HOT_RESTART_MARKER` (legacy `FORWARD_HOT_RESTART_MARKER`) | path of the marker file; hot restart is requested iff the file exists when the daemon closes | unset (deploy.sh: `${INSTALL_DIR}/.hot-restart-kernel`) | `kernel_runtime_hotrestart_linux.go:24,387-389,483-490`; `deploy.sh:133,482,486` |
| marker + `.skip-stats` | do not preserve `stats_v4` (`deploy.sh --no-inherit-stats`) | - | `kernel_runtime_hotrestart_linux.go:31,492-507`; `deploy.sh:134,1985-1991` |
| `VEER_BPF_STATE_DIR` (legacy `FORWARD_BPF_STATE_DIR`) | bpffs root | `/sys/fs/bpf/forward` | `:25,28,30,509-515` |
| `VEER_RUNTIME_STATE_DIR` (legacy `FORWARD_RUNTIME_STATE_DIR`) | JSON metadata root | `dir(marker)/.kernel-state`, else `dir(exe)/.kernel-state`, else `$TMPDIR/forward-kernel-state`; deploy.sh: `${INSTALL_DIR}/.kernel-state` | `:26,29,517-528`; `deploy.sh:132,484` |

Env lookup: `VEER_*` wins whenever it is set, even empty (`os.LookupEnv`;
`internal/app/runtime_env.go:8-13`).

Sequence (`deploy.sh:1983-2027`): create marker (and skip-stats marker) ->
`systemctl restart` (old process gets SIGTERM, runs `stopAll`, exits; then the
new process starts) -> wait for `/readyz` -> remove markers. On failure the
rollback restarts the previous binary with the markers kept
(`deploy.sh:1796,1811`). Old and new processes never run their dataplane
concurrently; the handoff is entirely through bpffs pins, JSON files and
kernel objects left attached.

Shutdown order (`ProcessManager.stopAll`, `internal/app/procmgr.go:4852-4935`):
netlink monitor -> IPv6 runtime -> managed network runtime (kept on hot
restart, `managed_network_runtime_linux.go:27`) -> **plugin state map
handoff** -> plugin runtime -> plugin control runtime (managed processes
handed off) -> **kernel runtime Close** (TC/XDP/xdp-plugin hot-restart prep)
-> control listener -> userspace worker handoff.

### 6.2 Paths left behind

`<B>` = bpffs root (`/sys/fs/bpf/forward`), `<S>` = runtime state dir.

| Path | Kind | Written by | Content |
| --- | --- | --- | --- |
| `<B>/hot-restart/tc/<map>` | map pins | `pinKernelHotRestartMaps` (`kernel_runtime_hotrestart_linux.go:801-823`) | `flows_v4`, `nat_ports_v4` always; `nat_peers_v4`, `flows_v6`, `nat_ports_v6`, `nat_peers_v6` if present; `flows_old_v4`, `nat_ports_old_v4`, `nat_peers_old_v4` if the v4 old bank has flows; same for v6; `stats_v4` unless skip-stats (`kernelTCHotRestartPreservedMapNames`, `:1188-1208`) |
| `<B>/hot-restart/tc/tail-calls/{tc_prog_chain_v4, tc_egress_nat_new_chain_v4, tc_plugin_hooks_v4, tc_icmp_error_chain_v4, tc_fragment_chain_v4}` | prog-array pins | `pinKernelHotRestartTailCalls` (`:831-845`), called `kernel_runtime_linux.go:2177-2195` | keep the kernel from emptying prog arrays when the last fd closes |
| `<B>/hot-restart/tc/programs/<name>` | program pins (dispatch/pipeline modes only) | `pinKernelHotRestartPrograms` (`:847-869`), list `kernel_runtime_linux.go:2196-2211` | `forward_ingress_v4_transparent`, `_fullnat`, `_fullnat_existing`, `_fullnat_new`, `_egress_nat`, `_egress_nat_new`, `reply_ingress_v4_transparent`, `reply_ingress_v4_fullnat`; pipeline mode adds `forward_ingress_v4_core`, `forward_ingress_v4_plugin_continue`, `forward_ingress_v4_plugin_post_lookup_continue` |
| `<B>/hot-restart/tc/tcx-links/<ifindex>-<parent%x>-<prio>-<handle%x>` | bpf_link pins | `pinKernelTCXAttachments` (`kernel_tc_tcx_linux.go:239-261`) | tcx positions |
| `<B>/hot-restart/xdp/<map>` | map pins | `kernel_runtime_xdp_linux.go:1279-1362` | `flows_v4`, `flows_v6` (if present); NAT maps (`nat_ports_v4` + `nat_peers_v4`, `nat_ports_v6`, `nat_peers_v6`) only if any NAT map has an entry; `flows_old_v4` (+ `nat_ports_old_v4`, `nat_peers_old_v4` if NAT) if the old bank has flows; v6 likewise; `stats_v4` unless skip-stats (`kernelXDPHotRestartPreservedMapNames`, `kernel_runtime_hotrestart_linux.go:1212-1243`) |
| `<B>/hot-restart/xdp/tail-calls/xdp_prog_chain` | prog-array pin | `kernel_runtime_xdp_linux.go:1321-1326` | |
| `<B>/hot-restart/xdp-plugin/{xdp_prog_chain, xdp_plugin_hooks}` | prog-array pins | `kernel_plugin_xdp_linux.go:1700-1708` | dispatcher chain |
| `<B>/hot-restart/xdp-plugin/tc-fallback-links/<ifindex>-<pos>` and `<ifindex>-e<pos>` | bpf_link pins | `pinKernelXDPPluginTCFallbacks` (`kernel_plugin_xdp_tc_fallback_linux.go:571-600`) | tcx tc_fallback / tc_egress positions |
| `<B>/hot-restart/plugin-maps/map-<40 hex>` | map pins | `handOffPluginStateMaps` (`internal/app/plugin_map_handoff_linux.go:107-190`) | plugin state maps with policy preserve/migrate; name = `"map-" + hex(sha256(plugin\0object\0map\0)[:20])` (`:79-87`) |
| `<S>/hot-restart/<engine>/meta.json` | JSON 0644 | `writeKernelHotRestartMetadata` (`kernel_runtime_hotrestart_linux.go:584-598`) | engines `tc`, `xdp`, `xdp-plugin`, `plugin-maps` (different schema, 6.4) |
| `<S>/runtime/<engine>/meta.json` | JSON 0644 | `writeKernelRuntimeMetadata` (`:600-614`) | written after every successful reconcile/heal; used for crash cleanup and by `hot-restart check` |
| `<install>/.hot-restart-kernel[.skip-stats]` | marker | deploy.sh | |
| `dir(sockPath)/userspace-workers.json` | JSON 0600, dir 0700 | `prepareUserspaceWorkerHandoff` (`internal/app/userspace_hotrestart_linux.go:17-111`) | userspace worker processes left running |
| `/run/veer-kfuncs/{lock, init.lock, owner.json}` | flock files, JSON 0600 | `manageOptionalKernelModule` (`kernel_module_linux.go:213-303`) | kfunc module lease/ownership (section 7) |

Directories are created 0755 (`kernel_runtime_hotrestart_linux.go:803,836,849`).

Kernel objects left behind that are not files: cls_bpf filters (persist
without any process), XDP netlink attachments (persist), the TC collection's
programs and non-pinned maps (kept alive by the attached programs; the TC
predecessor keeps its collection open until exit,
`kernel_runtime_linux.go:2257-2260`; the XDP one closes it,
`kernel_runtime_xdp_linux.go:1356-1359`), the loaded `veer_kfuncs` module.

### 6.3 Metadata JSON schema (`kernelHotRestartMetadata`)

`kernel_runtime_hotrestart_linux.go:89-148` (Go `encoding/json`, omitempty as marked):

```json
{
  "format_version": 2,            // 1 = strict (object hash), 2 = ABI mode
  "engine": "tc",                 // "tc" | "xdp" | "xdp-plugin"
  "object_hash": "<sha256 hex>",  // omitempty
  "compat_mode": "abi",           // omitempty
  "compat_token": "tc:base:v1",   // omitempty
  "owner_pid": 1234,              // omitempty
  "owner_start_ticks": 5678,      // omitempty; field 22 of /proc/<pid>/stat
  "tc_attachments": [ {"link_index": 7, "parent": 4294967282, "priority": 20, "handle": 10, "tcx": true} ],
  "xdp_attachments": [ {"ifindex": 7, "flags": 4, "program_id": 99} ],   // program_id omitempty (xdp-plugin only)
  "candidate_rules": [ {"rule_id":1, "owner_kind":"rule", "owner_id":1, "owner_key":"", "in_interface":"", "in_ip":"",
                        "in_port":0, "out_interface":"", "out_ip":"", "out_source_ip":"", "out_port":0, "protocol":"tcp",
                        "transparent":false, "kernel_mode":"", "kernel_nat_type":"", "kernel_redirect_mode":""} ],
  "pending_flow_purges": [ {"rule_id": 1, "rule_revision": 2, "ifindex": 3} ]
}
```

- Owner: `os.Getpid()` and start ticks parsed after the last `)` in
  `/proc/<pid>/stat`, index 19 of the remaining fields (`:658-688`). Alive =
  pid exists and ticks match (`:690-702`).
- `candidate_rules` sorted by `rule_id`, deduplicated; `pending_flow_purges`
  sorted by (rule_id, revision, ifindex) (`:275-331`).
- Hot-restart metadata for TC/XDP is written with `format_version: 2`,
  `compat_mode: "abi"` and the compat token (`:246-261`); runtime metadata
  likewise but without object hash and rule state (`:266-273`). The
  xdp-plugin metadata uses `format_version: 1` without object hash and is not
  validated against a hash (`kernel_plugin_xdp_linux.go:1713-1722,1792-1812`).
- `plugin-maps` metadata (`pluginMapHandoffMetadata`,
  `plugin_map_handoff_linux.go:43-63`): `{"format_version":1, "owner_pid",
  "owner_start_ticks", "objects":[{"plugin_id","object_id","object_sha256",
  "state_maps":[...], "maps":[{"name","pin","descriptor":{"Type","KeySize",
  "ValueSize","MaxEntries","Flags"}}]}]}` (the descriptor has no JSON tags,
  so field names are Go names and `Type` is the numeric map type).

### 6.4 Compatibility check

`validateKernelHotRestartMetadataWithOptions` (`kernel_runtime_hotrestart_linux.go:424-481`):

1. `engine` must equal the successor's engine.
2. `format_version` 1, or 2 without `compat_mode`: strict, `object_hash` must
   equal the successor's.
3. `format_version` 2 with `compat_mode == "abi"`: `compat_token` must equal
   the successor's token; object hash ignored.
4. Any other format: incompatible.

Compat tokens (`:214-226`):

| Engine | traffic stats off | traffic stats on |
| --- | --- | --- |
| tc | `tc:base:v1` | `tc:traffic_stats:v1` |
| xdp | `xdp:base:v5` | `xdp:traffic_stats:v5` |

Object hash = `hex(sha256(embedded object bytes || 0x00 || settings tag))`,
settings tag `forward_load_traffic_stats=0|1` (`:398-415`). It is still
recorded but only consulted in strict mode.

Then the map set is checked map by map, against the successor's spec
(`validateKernelHotRestartMapCompatibility`, `:921-942`): type, key size,
value size, flags must be equal; `max_entries` may be smaller only for the
"flexible capacity" maps (all flow/NAT/peer maps of both banks,
`:1248-1282`); `stats_v4` smaller than the rules capacity is not adopted but
copied into a new map (`:1419-1432`). Map info comes from
`BPF_OBJ_GET_INFO_BY_FD` of the pinned map (`:901-919`).

Completeness rules (TC, `buildTCKernelHotRestartMapState`, `:1310-1534`):
`flows_v6` iff `nat_ports_v6`; old flows iff old NAT per family; active
`flows_v4` and `nat_ports_v4` required; stats required unless skip-stats.
XDP (`:1612-1838`): NAT/old maps require their flow banks; `flows_v4` or
`flows_v6` and stats required.

Any incompatibility -> log `... (cold restart)`, detach the predecessor's
positions (`cleanupStale*KernelHotRestartState`, `:756-799`), remove the
state, load with fresh maps (`kernel_runtime_linux.go:1293-1323,1388-1404`).

### 6.5 Successor adoption (TC)

1. First reconcile with `rt.coll == nil` and `<B>/hot-restart/tc` non-empty:
   queue `pending_flow_purges` (`kernel_runtime_linux.go:907-909`); rule IDs
   are stabilized against `candidate_rules` (5.1).
2. Build the desired spec and capacities, then `loadTCKernelHotRestartState`
   (`kernel_runtime_hotrestart_linux.go:1284-1305`): read and validate
   `meta.json`, open pins, build replacements:
   - if the predecessor had **no** old bank (`migration flags == 0`), its
     active maps are adopted as the successor's **old** bank
     (`flows_v4 -> flows_old_v4`, `nat_ports_v4 -> nat_ports_old_v4`,
     `nat_peers_v4 -> nat_peers_old_v4`, v6 likewise) and the successor gets
     fresh, full-size active maps; migration flags = old banks present
     (`:1482-1500`);
   - if it **had** an old bank, both banks are adopted under their own names
     at their preserved capacities (`:1501-1512`), runtime marked degraded if
     smaller than desired;
   - Rust, since 2026-12-28: without an old bank, the active maps of a family
     are adopted under their own names when they fit (5.2), also by the XDP
     engine. The desired capacities are those for the predecessor's live
     counts when its maps grew to just that size
     (`kernel_hot_restart_map_capacities`).
   - predecessor attachments from `tc_attachments`: cls_bpf positions become
     filter keys; tcx positions are opened from their link pins
     (`kernelAttachmentsFromHotRestartMetadata`, `:173-196`;
     `loadKernelTCXPredecessorAttachment`, `kernel_tc_tcx_linux.go:263-286`).
3. `planLayoutCopies` (6.6), then load the collection with
   `MapReplacements` and `MaxEntries` of every adopted/copied map set to the
   preserved value (`kernel_runtime_linux.go:1365-1376`). If the load fails,
   abandon the handoff and load fresh (`:1388-1404`).
4. First layout-copy pass (`:1377-1387`).
5. Program chains, migration flags, stats copy/correction, occupancy, flow
   cache, NAT config, rule maps, parents, hairpin, hints, local maps (3.7).
6. Stage legacy transparent flow aliases for bridge-path changes
   (`stageTCHotRestartTransparentFlowAliases`,
   `kernel_runtime_tc_flow_handoff_linux.go`; called `kernel_runtime_linux.go:1566-1582`).
7. Attach every plan; the predecessor's positions are passed as "live" so the
   same (ifindex,parent,prio,handle) is **replaced in place**
   (`FilterReplace` / tcx `link.Update`) without a gap (`:1584-1633`).
8. Second layout-copy pass (catch-up) (`:1684-1692`), finalize aliases.
9. Flow purges for changed revisions (`:1697-1721`).
10. Delete predecessor positions not re-planned (`:1735`), write runtime
    metadata (`:1769`), remove `<B>/hot-restart/tc` and `<S>/hot-restart/tc`
    (`clearKernelHotRestartState`, `:1772-1774`; `kernel_runtime_hotrestart_linux.go:567-574`).
    Removing the tcx link pins is safe: the successor holds the link fds.

If the successor has no TC rules at all, it detaches the predecessor's
positions and drops the state (`clearActiveRulesLockedPreserveFlows`,
`kernel_runtime_linux.go:3172-3184`).

XDP successor: same validation and bank logic
(`kernel_runtime_xdp_linux.go:669-740`); attaches `forward_xdp` with
`LinkSetXdpFdWithFlags`, which replaces the predecessor program atomically in
the same mode. **UNSURE**: predecessor XDP attachments on interfaces the
successor no longer plans do not appear in `oldAttachments` on the rebuild
path (`kernel_runtime_xdp_linux.go:913-921,994`), so they look to be left
attached until a later cleanup.

XDP plugin successor: reads `xdp-plugin` metadata (predecessor must be dead),
opens the predecessor dispatcher by `program_id`, and swaps per interface with
`XDP_FLAGS_REPLACE` + expected fd; tcx tc_fallback positions are adopted from
their pins (`kernel_plugin_xdp_linux.go:1738-1765,1792-1905`).

Plugin state maps: the successor's plugin loaders use the pinned maps as the
"previous object" when the recorded descriptor still matches, and release the
pins after the startup reconcile (`plugin_map_handoff_linux.go:20-35,231-260`).

### 6.6 Layout copy (grown value layouts)

`kernelTCMapLayoutRules` (`internal/app/kernel_runtime_map_layout_copy_linux.go:34-43`):

| Successor map | Accepted older value sizes | Banks checked on catch-up |
| --- | --- | --- |
| `flows_v4`, `flows_old_v4` | 64 | `flows_v4`, `flows_old_v4` |
| `flows_v6`, `flows_old_v6` | 112 | `flows_v6`, `flows_old_v6` |

- Applies when the preserved value size is in the list and smaller than the
  successor's, type/key/flags equal, not per-CPU (`copies`, `:47-55`).
  The rule is applied to the *successor* name, i.e. after the active->old
  renaming, so an older predecessor's `flows_v4` is copied into the
  successor's fresh `flows_old_v4` (sized to the preserved capacity).
- Pass 1 after load: iterate the preserved map, zero-extend each value,
  `UPDATE_ANY` into the successor map, remember `fnv64a(extended value)` per
  key (`copyInto`, `:128-150`).
- Pass 2 after attach (predecessor programs detached): for keys not copied
  before, insert with `NOEXIST` unless any bank already has the key; for
  copied keys whose preserved value changed, update only if the successor's
  entry still hashes to what pass 1 wrote; delete keys the predecessor closed
  if untouched (`catchUp`, `:156-246`). Then close the preserved maps.
- `hot-restart check` reports these maps as `copy`.
- Growing any preserved value again must append zero-means-unset fields and
  add the old size here; any other change makes the hot restart cold
  (`forward-tc-bpf.c:115-121,248-253`; `docs/KERNEL.md`, "热更新预检").

### 6.7 `veer hot-restart check`

CLI `internal/app/hot_restart_cli.go:83-151`; logic `internal/app/hot_restart_check_linux.go`:

- `veer hot-restart check [--json] [--install-dir DIR] [--config FILE] [--no-inherit-stats]`;
  root required; sets `VEER_RUNTIME_STATE_DIR=<install>/.kernel-state` if no
  state-dir env is set (`hot_restart_check_linux.go:45-55`).
- Reads `experimental.kernel_traffic_stats` from the config without
  `loadConfig` (`:83-104`), loads both embedded specs with that setting, and
  computes hashes/tokens (`:106-127`).
- Per engine: if `runtime/<engine>/meta.json` has a live owner, discover the
  daemon's maps from `/proc/<pid>/fd` -> `fdinfo` `prog_id` -> program info
  map ids -> maps whose kernel name (truncated to 15 chars) is a preservable
  name (`:488-626`), resolve active/old bank pairs by id order and key size
  (`resolveHotRestartLiveMaps`, `:648-716`), and evaluate exactly what
  shutdown would pin; else evaluate a pinned handoff; else "none"
  (`:129-150`).
- Verdict per engine `hot` / `cold` / `none` / `unknown`, overall `cold` if
  any engine is cold (`hot_restart_cli.go:153-170`). The XDP plugin
  dispatcher handoff is not checked.

### 6.8 Orphan and crash cleanup

- Startup with no collection and no hot-restart state: if the TC runtime
  metadata's owner is dead, delete its recorded **cls_bpf** positions (tcx
  links died with the process) and remove the metadata
  (`cleanupOrphanTCKernelRuntimeState`, `kernel_runtime_hotrestart_linux.go:704-735`;
  called `kernel_runtime_linux.go:917-922`). XDP: detach recorded attachments
  (`:737-754`). XDP plugin: `cleanupOrphanXDPPluginRuntimeState`
  (`kernel_plugin_xdp_linux.go:2027`).
- Cold close (no marker): delete every position, close the collection,
  remove runtime metadata (`cleanupLocked`, `kernel_runtime_linux.go:2263-2291`).
- The XDP plugin runtime keeps its runtime metadata on a hot restart on
  purpose, so a successor that predates the handoff treats it as a crashed
  owner and detaches (`kernel_plugin_xdp_linux.go:1728-1730`).

### 6.9 State keyed to the Go binary

| Item | Value | Consumer | Source |
| --- | --- | --- | --- |
| Compat token | `tc:base:v1`, `tc:traffic_stats:v1`, `xdp:base:v5`, `xdp:traffic_stats:v5` | successor validation, `hot-restart check` | `kernel_runtime_hotrestart_linux.go:214-226` |
| Object hash | sha256(embedded `.o` bytes, 0x00, settings tag) | strict-mode validation only | `:398-415` |
| Binary hash | sha256 of `/proc/self/exe` file bytes | sent in IPC `config` to userspace workers; a worker that sees another hash closes its listeners for a new worker; recorded in `userspace-workers.json` | `internal/app/run.go:29-47,161-162`; `internal/app/worker.go:591-596`; `userspace_hotrestart.go:22-29` |
| Plugin object sha256 | per plugin object | plugin map handoff, xdp hook plans | `plugin_map_handoff_linux.go:50-56` |
| kfunc probes + module source | embedded with `-tags veer_kfuncs` | ABI probe, `veer kfuncs build` | `kernel_module_linux.go:25-40`; `kernel/source.go:14-25` |
| Rule IDs / revisions | deterministic functions of config and interfaces | flow continuity | 5.1 |

---

## 7. Optional kfuncs module (`veer_kfuncs`)

- Source `kernel/veer_kfuncs/veer_kfuncs.c` (`MODULE_VERSION("1.2.0")`,
  `:493`), `Kbuild` (`obj-m += veer_kfuncs.o`, `-Werror`), `Makefile`,
  `build.sh`. Registers the `veerwan` rtnl link type and a kfunc set for
  `BPF_PROG_TYPE_SCHED_CLS` (`:463-488`). Kfuncs: `veer_kfuncs_abi_v1()` and
  `veer_kfuncs_wan_v1()` return 1; `veer_skb_handoff_v1(skb, cfg)`,
  `veer_skb_handoff_ingress_v1(skb, cfg)` (`:57-61,453-461`).
- Handoff ABI v1 struct (28 bytes, `plugins/include/veer_kfuncs.h:4-13`):
  `u32 output[0]; u32 mtu[4]; u16 session[8]; u16 operation[10];
  u8 source[6][12]; u8 destination[6][18]; u16 mss_v4[24]; u16 mss_v6[26]`.
  Operations: `PPPOE_ENCAP 1, PPPOE_DECAP 2, L3_TO_ETH 3, ETH_TO_L3 4`.
- Module parameter `instance` (u64, 0444) = random per load (`:472-478`).
- Load (`loadOptionalKernelModule`, `internal/app/kernel_module_linux.go:148-175`):
  `<dir(exe)>/kernel/<uname -r>/veer_kfuncs.ko`, opened `O_RDONLY|O_CLOEXEC|
  O_NOFOLLOW`, must be a root-owned regular file without group/world write,
  `finit_module(fd, "", 0)`.
- Lease (`manageOptionalKernelModule`, `:213-303`; `lockKernelModuleInitialization`, `:306-317`), dir `/run/veer-kfuncs`
  (0700): `init.lock` exclusive flock during startup/teardown; `lock` shared
  flock held for the daemon lifetime; if no module is loaded, load it and
  write `owner.json` (0600) = `{"boot":"<raw /proc/sys/kernel/random/boot_id,
  including the trailing newline>","instance":<u64>}` (`:120-146`). Probe
  even if not loaded by us. On close: skip if hot restart requested; else try
  `LOCK_EX|LOCK_NB`, compare owner identity with the current one, and
  `delete_module("veer_kfuncs", O_NONBLOCK)` up to 30 x 100 ms on
  EBUSY/EWOULDBLOCK; never forced.
- Probe (`probeKernelModuleHandoff`, `:44-61`): load the probe object, run
  `veer_kfuncs_probe` with `BPF_PROG_TEST_RUN` on a 64-byte buffer, require
  return 1 (the probe first expects `-22` from a zero config). Feature flags
  published to plugins: `dataplane.kfuncs.handoff.v1`,
  `dataplane.kfuncs.handoff_ingress.v1`, `dataplane.kfuncs.wan.v1`
  (`plugin_host_preflight.go:24-26`; `plugin_compatibility.go:56-58`); the
  probe result is cached per module identity (`:64-109`).
- Started before plugins (`internal/app/run.go:156-160`).
- `veer kfuncs status|build` (`internal/app/kernel_module_cli.go:15-55`;
  install/build `internal/app/kernel_module_install.go`): `srcversion` from
  `/sys/module/veer_kfuncs/srcversion` (`kernelHelperSysModuleDir`,
  `kernel_module_install.go:166`) compared with the installed file.
- Hot restart keeps the module and its references; a new `.ko` only loads
  after a full stop (`docs/KERNEL.md`, "生命周期与插件契约").

---

## 8. Notes for the Rust port

Direct consequences of the contracts above, for whichever loader is chosen
(aya or libbpf-rs):

1. **Map reuse by fd under another name.** Adoption needs "use this existing
   map fd for spec map X" where X differs from the pin name (active -> old
   bank), plus `max_entries` overrides from the adopted map. libbpf exposes
   `bpf_map__reuse_fd` / `bpf_map__set_max_entries`; **UNSURE** whether aya's
   public API can replace a map with an arbitrary fd before load (its pinning
   support is by name/path).
2. **Instruction rewrites before load**: `ktime_get_ns -> ktime_get_coarse_ns`
   in every TC program (required for consistent clocks only if the Go side
   ever runs the same maps with the coarse clock; both daemons must agree,
   since flows are shared across the handoff), and optionally the `.rodata`
   fold. Both can also be done by patching the ELF `.text` call immediates
   (`imm 5 -> 160`, `src_reg 0`) before handing the object to the loader.
3. **Object features the loader must accept unchanged**: legacy
   `SEC("maps")` 20-byte `bpf_map_def`; several programs in one `SEC("xdp")`;
   `classifier/<name>` and `tc` section names; `.rodata` frozen globals set
   by name; `.ksyms` module kfuncs (probes and plugin objects). **UNSURE** for
   aya on the last point and on 20-byte legacy map defs.
4. **Kernel object names** are the ELF map/program names truncated to 15
   bytes; `hot-restart check` of a Go binary discovering a Rust daemon's maps
   relies on that (`hot_restart_check_linux.go:26,488-493`). Pin file names
   use the full names.
5. **Byte-exact encodings**: explicit zero padding; host-order IPv4 integers;
   flags in `nat_config_v4.pad0`; XDP rule flag bits differ from TC.
6. **Filter attributes**: same (ifindex, parent, priority, handle,
   protocol ETH_P_ALL, direct-action) so `FilterReplace` swaps in place; same
   filter names to keep health checks of the other daemon green; tcx anchors
   and `BPF_LINK_UPDATE` on pinned links.
7. **JSON metadata** field names, `format_version: 2`, `compat_mode: "abi"`,
   compat tokens, owner start ticks, `owner.json` boot string including its
   newline.

### Riskiest contracts to reproduce

1. Rule ID stabilization and the rule revision hash (sha256 of the packed LE
   contract, flag mask, bridge-parent substitution): any difference makes
   every adopted flow mismatch its rule and breaks live NAT connections even
   though the maps were adopted.
2. The bank-swap adoption protocol (active -> old renaming, migration flags,
   capacity overrides, completeness rules, exact type/key/value/flags match)
   through a loader that can reuse arbitrary map fds.
3. Gapless attachment handoff: in-place cls_bpf replace at identical
   positions, tcx link pin/update with priority-ordered anchors, prog-array
   pins that keep tail calls alive while no process owns them, XDP
   `XDP_FLAGS_REPLACE` for the plugin dispatcher.
4. Loading the same verifier-tuned `-mcpu=v1` objects with identical
   instructions (legacy map defs, `.rodata` constant freezing, coarse-clock
   rewrite, multi-program `SEC("xdp")`, module kfunc relocations) on
   5.10/5.15/6.x.
5. The two-pass layout copy and the shared-NAT-port draining protocol
   (SHARED -> DRAINING -> delete across passes, session-id-checked deletes),
   which interleave with live BPF writers and must keep the same ordering
   guarantees.
