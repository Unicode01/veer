#!/bin/sh
# The live differential test of the plugin dataplane in the kernel, Go
# (tests/gocompat/kernel_plugin_live_test.go.txt) against Rust
# (kernel_plugin_xdp_linux::live_tests::root_kernel_plugin_live).
#
# Run it as root inside the test-box wrapper of docs/riir/CONVENTIONS.md
# section 6 (private network and mount namespace, private /run/netns and
# bpffs, VEER_TEST_BPFFS set), from a directory holding:
#   app.test        the Go test binary (see the .go.txt header)
#   rust.test       the Rust lib test binary of veer-app
#   firewall.o      plugins/firewall/firewall.o of the checkout
#   objects.txt     tests/fixtures/kernel_plugin_live/objects.txt
# with clang (and llvm-strip) on PATH and bpftool and python3 installed:
#   sh run.sh <that directory>
# It writes <dir>/out/{go,rust}-*.json and the bpftool dumps, and prints
# the comparison; the exit status is 0 when Go and Rust agree.
set -eu
D=$(cd "$1" && pwd)
OUT=$D/out
rm -rf "$OUT" && mkdir -p "$OUT/objects"
: "${VEER_TEST_BPFFS:?run inside the wrapper}"

# The test objects.
awk -v dir="$OUT/objects" '/^== /{file=dir "/" $2; next} file{print > file}' "$D/objects.txt"
for name in tc_chain tc_chain_v2 xdp_fallback; do
	clang -O2 -target bpf -D__TARGET_ARCH_x86 -c "$OUT/objects/$name.bpf.c" -o "$OUT/objects/$name.o"
done
clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -c "$OUT/objects/netfilter_chain.bpf.c" -o "$OUT/objects/netfilter_chain.o"
export RIIR_LIVE_FIREWALL="$D/firewall.o"
export RIIR_LIVE_TC_OBJECT="$OUT/objects/tc_chain.o"
export RIIR_LIVE_TC_OBJECT_V2="$OUT/objects/tc_chain_v2.o"
export RIIR_LIVE_FB_OBJECT="$OUT/objects/xdp_fallback.o"
export RIIR_LIVE_NF_OBJECT="$OUT/objects/netfilter_chain.o"

# The topology: rva (native XDP), rvb and rvd (MTU 9000: no native XDP on
# veth for programs without frags support), rvc (the TC pipeline), and the
# named namespace of the netfilter hook.
for pair in "rva rvap 1500" "rvb rvbp 9000" "rvc rvcp 1500" "rvd rvdp 9000"; do
	set -- $pair
	ip link add "$1" mtu "$3" type veth peer name "$2" mtu "$3"
	for name in "$1" "$2"; do
		echo 1 > "/proc/sys/net/ipv6/conf/$name/disable_ipv6"
		ip link set "$name" up
	done
done
ip netns add rvns
ip -br link

run_go() {
	(cd "$D" && ./app.test -test.run '^TestRIIRKernelPluginLive$' -test.v -test.count=1) > "$OUT/$1.log" 2>&1
}
run_rust() {
	(cd "$D" && ./rust.test --ignored --exact kernel_plugin_xdp_linux::live_tests::root_kernel_plugin_live --test-threads=1 --nocapture) > "$OUT/$1.log" 2>&1
}

dump() {
	bpftool -j net show > "$OUT/$1-net-$2.json" 2>/dev/null || echo '[]' > "$OUT/$1-net-$2.json"
}

# Runs one side's "state" phase, dumping bpftool at its pauses.
state() {
	side=$1
	pause=$OUT/pause-$side
	mkdir -p "$pause"
	export RIIR_LIVE_PHASE=state RIIR_LIVE_OUT=$OUT/$side-state.json RIIR_LIVE_PAUSE=$pause
	export VEER_BPF_STATE_DIR=$VEER_TEST_BPFFS/state-$side VEER_RUNTIME_STATE_DIR=$OUT/runtime-$side
	unset VEER_HOT_RESTART_MARKER || true
	mkdir -p "$VEER_BPF_STATE_DIR"
	"run_$side" "$side-state" &
	pid=$!
	for step in attached updated closed; do
		until [ -e "$pause/ready-$step" ] || ! kill -0 $pid 2>/dev/null; do sleep 0.1; done
		[ -e "$pause/ready-$step" ] || break
		dump "$side" "$step"
		touch "$pause/go-$step"
	done
	wait $pid || echo "$side state phase failed (see $OUT/$side-state.log)"
	unset RIIR_LIVE_PAUSE
}

# One hot-restart handoff: $1 pins, $2 adopts.
handoff() {
	from=$1 to=$2
	export VEER_BPF_STATE_DIR=$VEER_TEST_BPFFS/handoff-$from-$to VEER_RUNTIME_STATE_DIR=$OUT/runtime-$from-$to
	mkdir -p "$VEER_BPF_STATE_DIR"
	export VEER_HOT_RESTART_MARKER=$OUT/marker-$from-$to
	touch "$VEER_HOT_RESTART_MARKER"
	export RIIR_LIVE_PHASE=pin RIIR_LIVE_OUT=$OUT/pin-$from-$to.json
	"run_$from" "pin-$from-$to" || echo "$from pin phase failed (see $OUT/pin-$from-$to.log)"
	dump "$from-$to" pinned
	rm -f "$VEER_HOT_RESTART_MARKER"
	export RIIR_LIVE_PHASE=adopt RIIR_LIVE_OUT=$OUT/adopt-$from-$to.json RIIR_LIVE_PREDECESSOR=$OUT/pin-$from-$to.json
	"run_$to" "adopt-$from-$to" || echo "$to adopt phase failed (see $OUT/adopt-$from-$to.log)"
	dump "$from-$to" adopted-closed
	unset VEER_HOT_RESTART_MARKER RIIR_LIVE_PREDECESSOR
}

# A crash: $1 attaches the XDP plugins and is killed with SIGKILL (the
# phase writes its own pid: run_* wraps the binary in a subshell); $2
# recovers the orphaned dispatcher and its TC positions.
crash() {
	from=$1 to=$2
	pause=$OUT/pause-crash-$from-$to
	mkdir -p "$pause"
	export VEER_BPF_STATE_DIR=$VEER_TEST_BPFFS/crash-$from-$to VEER_RUNTIME_STATE_DIR=$OUT/runtime-crash-$from-$to
	mkdir -p "$VEER_BPF_STATE_DIR"
	unset VEER_HOT_RESTART_MARKER RIIR_LIVE_PREDECESSOR || true
	export RIIR_LIVE_PHASE=crash RIIR_LIVE_OUT=$OUT/crash-$from-$to.json RIIR_LIVE_PAUSE=$pause
	"run_$from" "crash-$from-$to" &
	pid=$!
	until [ -e "$pause/ready-crashed" ] || ! kill -0 $pid 2>/dev/null; do sleep 0.1; done
	if [ -e "$pause/ready-crashed" ]; then
		kill -9 "$(cat "$pause/pid")"
	else
		echo "$from crash phase failed (see $OUT/crash-$from-$to.log)"
	fi
	wait $pid || true
	unset RIIR_LIVE_PAUSE
	dump "$from-$to" crashed
	export RIIR_LIVE_PHASE=recover RIIR_LIVE_OUT=$OUT/recover-$from-$to.json RIIR_LIVE_PREDECESSOR=$OUT/crash-$from-$to.json
	"run_$to" "recover-$from-$to" || echo "$to recover phase failed (see $OUT/recover-$from-$to.log)"
	dump "$from-$to" recovered-closed
	unset RIIR_LIVE_PREDECESSOR
}

state go
state rust
handoff go go
handoff rust rust
handoff go rust
handoff rust go
crash go go
crash rust rust
crash go rust
crash rust go

ip netns del rvns
for name in rva rvb rvc rvd; do ip link del "$name" 2>/dev/null || true; done

python3 - "$OUT" <<'PY'
import json, os, re, sys
out = sys.argv[1]
MASK = {"id", "prog_id", "map_ids", "btf_id", "loaded_at", "uid", "pids", "run_time_ns", "run_cnt", "link_id"}
def load(name):
    with open(os.path.join(out, name)) as f:
        return json.load(f)
def norm(value):
    if isinstance(value, dict):
        return {k: norm(v) for k, v in sorted(value.items()) if k not in MASK}
    if isinstance(value, list):
        items = [norm(v) for v in value]
        if all(isinstance(v, dict) for v in items):
            items.sort(key=lambda v: json.dumps(v, sort_keys=True))
        return items
    return value
failures = 0
def compare(label, a, b):
    global failures
    if a != b:
        failures += 1
        print("DIFF", label)
        print("  go:  ", json.dumps(a, sort_keys=True)[:4000])
        print("  rust:", json.dumps(b, sort_keys=True)[:4000])
    else:
        print("same", label)
# Each side's temporary plugin root (in object paths and error texts).
ROOTS = re.compile(r"/tmp/(TestRIIRKernelPluginLive[0-9]+/[0-9]+|veer-app-test-[0-9-]+)")
def mask_report(report):
    # The kernel keeps 15 bytes of a program's name, which the Rust helper
    # shows; cilium's ProgramInfo reads the full name from the BTF.
    for step in report.get("steps") or []:
        for entry in (step.get("attach") or {}).values():
            if not isinstance(entry, dict):
                continue
            if "xdp_prog" in entry:
                entry["xdp_prog"] = entry["xdp_prog"][:15]
            for key in ("tcx_ingress", "tcx_egress"):
                if key in entry:
                    entry[key] = [name[:15] for name in entry[key]]
    masked = json.loads(ROOTS.sub("<root>", json.dumps(report)))
    report.clear()
    report.update(masked)
def compare_reports(go_name, rust_name):
    try:
        go, rust = load(go_name), load(rust_name)
    except Exception as err:
        global failures
        failures += 1
        print("MISSING", go_name, rust_name, err)
        return
    for report in (go, rust):
        mask_report(report)
    if go.get("phase") in ("pin", "crash"):
        # Kernel IDs differ between runs: keep what was handed off.
        for report in (go, rust):
            h = report.get("handoff") or {}
            report["handoff"] = {"handed_off": h.get("handed_off"), "tc_links": sorted((h.get("tc_links") or {}).keys())}
    for key in ("traffic", "handoff", "metadata"):
        compare(f"{go_name} {key}", go.get(key), rust.get(key))
    gs, rs = go.get("steps") or [], rust.get("steps") or []
    compare(f"{go_name} step names", [s["name"] for s in gs], [s["name"] for s in rs])
    for g, r in zip(gs, rs):
        for key in ("snapshots", "maps", "attach", "pins", "extra"):
            compare(f"{go_name} {g['name']} {key}", g.get(key), r.get(key))
# The state phases; Go and Rust pinning (their successor aside); Rust
# adopting Go's handoff against Go adopting Go's, and Go adopting Rust's
# against Rust adopting Rust's.
compare_reports("go-state.json", "rust-state.json")
compare_reports("pin-go-go.json", "pin-rust-rust.json")
compare_reports("pin-go-rust.json", "pin-rust-go.json")
compare_reports("adopt-go-go.json", "adopt-go-rust.json")
compare_reports("adopt-rust-rust.json", "adopt-rust-go.json")
compare_reports("adopt-go-go.json", "adopt-rust-rust.json")
# The crashes alike; each crash recovered by Go and by Rust alike.
compare_reports("crash-go-go.json", "crash-rust-rust.json")
compare_reports("crash-go-rust.json", "crash-rust-go.json")
compare_reports("recover-go-go.json", "recover-go-rust.json")
compare_reports("recover-rust-rust.json", "recover-rust-go.json")
compare_reports("recover-go-go.json", "recover-rust-rust.json")
pairs = [(f"go-net-{s}.json", f"rust-net-{s}.json") for s in ("attached", "updated", "closed")]
pairs += [(f"go-go-net-{s}.json", f"rust-rust-net-{s}.json") for s in ("pinned", "adopted-closed", "crashed", "recovered-closed")]
pairs += [(f"go-go-net-adopted-closed.json", f"go-rust-net-adopted-closed.json"), (f"rust-rust-net-adopted-closed.json", f"rust-go-net-adopted-closed.json")]
pairs += [(f"go-go-net-recovered-closed.json", f"go-rust-net-recovered-closed.json"), (f"rust-rust-net-recovered-closed.json", f"rust-go-net-recovered-closed.json")]
for a, b in pairs:
    try:
        compare(f"bpftool net show {a} {b}", norm(load(a)), norm(load(b)))
    except FileNotFoundError as err:
        failures += 1
        print("MISSING", err)
print("failures:", failures)
sys.exit(1 if failures else 0)
PY
