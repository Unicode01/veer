#!/usr/bin/env sh
# Requires root, matching headers, clang, pahole, kmod and network test tools.
#
# usage: verify-kernel-module.sh [PHASE...]
# Without arguments every phase runs in order. CI runs one phase per workflow
# step, because GitHub keeps each step's start and end time even when a
# runner stops responding and its log is lost. VEER_KMOD_WORK then keeps the
# binaries between the steps, and the module stays loaded from the load
# phase to the unload phase.
#
# Every step has a time limit well inside the CI job's. A step that runs past
# it is shown with its processes, their kernel stacks and the kernel log, and
# then stopped; one that cannot be killed (stuck in the kernel) is abandoned.
# Steps write to a file that is streamed here, so a stuck process never holds
# the CI log open, and the job fails with its log instead of being cancelled
# at the job timeout without one.
#
# Everything runs against the Rust build (docs/riir/phase4.md §11): the
# daemon is `cargo build --release -p veer --features veer_kfuncs` (without
# LTO, as the release gates build it), the packet checks' loader veer-ebpf's
# veer-kfuncs-test-loader, the module phase the Rust ports of Go's
# TestOptionalKernelModule.* and TestPluginControlNetOwnedLinkMACLinuxIntegration
# from the veer-app kfuncs library test binary (by exact libtest name), and
# TestVPNWireGuardLinuxIntegration the Go original as a black-box driver
# (crates/veer-app/tests/gocompat/go_driver_build.sh) against the Rust veer.
# The test runs go through the root test wrapper
# (crates/veer-app/tests/gocompat/netns_wrap.sh); a skip fails the step.
#
# Inputs. The build phase builds them with cargo and go (the driver from the
# Go baseline's sources: git, or VEER_GO_SRC). A host without them
# passes prebuilt Linux builds of this tree, copied into the work directory:
#   VEER_KMOD_VEER        the daemon with the veer_kfuncs feature
#   VEER_KMOD_LOADER      veer-kfuncs-test-loader (cargo build --release -p
#                         veer-ebpf --bin veer-kfuncs-test-loader)
#   VEER_KMOD_APP_TEST    veer-app library test binary with the veer_kfuncs
#                         feature (cargo test --no-run --lib -p veer-app
#                         --features veer_kfuncs)
#   VEER_KMOD_GO_DRIVER   the Go black-box driver
#   VEER_KMOD_PREBUILT=1  the tree already holds the plugin eBPF objects, the
#                         native plugin libraries and the plugin worker (no
#                         scripts/build-all-ebpf.sh)
# The module itself is always built here, for the running kernel.
set -eu
ROOT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
# shellcheck source=/dev/null
. "$ROOT_DIR/scripts/rust-env.sh"
WRAP="$ROOT_DIR/crates/veer-app/tests/gocompat/netns_wrap.sh"
all_phases="build packets-bpf load module packets-kfuncs packets-veer wireguard vpn unload"
phases=${*:-$all_phases}
for phase in $phases; do
    case " $all_phases " in
    *" $phase "*) ;;
    *) echo "unknown phase $phase; phases: $all_phases" >&2; exit 2 ;;
    esac
done
[ "$(id -u)" -eq 0 ] || { echo "kernel module integration requires root" >&2; exit 1; }
case " $phases " in
*" load "*) [ ! -d /sys/module/veer_kfuncs ] || { echo "use an isolated test host without an existing veer_kfuncs module" >&2; exit 1; } ;;
esac
# A run that unloads the module owns it: it also unloads it when it fails.
case " $phases " in
*" unload "*) keep_module=0 ;;
*) keep_module=1 ;;
esac
if [ -n "${VEER_KMOD_WORK:-}" ]; then
    work=$VEER_KMOD_WORK
    keep_work=1
    mkdir -p "$work"
else
    work=$(mktemp -d)
    keep_work=0
fi
# The wrapper's TMPDIR and tool directories: a short path (tests make Unix
# sockets under TMPDIR, 108 bytes at most).
scratch=$(mktemp -d /tmp/veer-kmod.XXXXXX)
loaded=0
stuck=0
steps=0
step_pid=
tail_pid=
# shellcheck disable=SC2016 # expanded by the sh -c that runs it
unload='attempts=0
while [ -d /sys/module/veer_kfuncs ] && ! rmmod veer_kfuncs; do
    attempts=$((attempts + 1))
    [ "$attempts" -lt 50 ] || exit 1
    sleep 0.2
done'
cleanup() {
    if [ -n "$step_pid" ]; then
        # Pass an interrupt on, as Ctrl-C reached the tests before steps had
        # a session of their own, so they can remove what they set up.
        kill -s INT -- "-$step_pid" 2>/dev/null || true
        waited=0
        while step_running "$step_pid" && [ "$waited" -lt 10 ]; do
            sleep 1
            waited=$((waited + 1))
        done
        signal_step KILL
    fi
    [ -z "$tail_pid" ] || kill "$tail_pid" 2>/dev/null || true
    if [ "$stuck" = 1 ]; then
        echo "leaving veer_kfuncs loaded: a step is stuck in the kernel" >&2
    elif [ "$loaded" = 1 ] && [ "$keep_module" = 0 ]; then
        sh -c "$unload" || true
    fi
    [ "$keep_work" = 1 ] || rm -rf -- "$work"
    rm -rf -- "$scratch"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# A step is over once its first process has exited; a zombie counts as over.
step_running() {
    state=$(sed 's/.*) //' "/proc/$1/stat" 2>/dev/null | cut -d' ' -f1)
    [ -n "$state" ] && [ "$state" != Z ] && [ "$state" != X ]
}

# Signals every process in the step's session, one at a time so that the
# stacks they print do not interleave.
signal_step() {
    for pid in $(ps -s "$step_pid" -o pid= 2>/dev/null); do
        kill -s "$1" "$pid" 2>/dev/null || true
        [ "$1" = KILL ] || sleep 0.2
    done
}

diagnose() {
    echo "--- processes of the step"
    ps -s "$1" -o pid=,stat=,etimes=,wchan:32=,args= 2>/dev/null || true
    for pid in $(ps -s "$1" -o pid= 2>/dev/null); do
        echo "--- kernel stack of $pid"
        cat "/proc/$pid/stack" 2>/dev/null || true
    done
    echo "--- load"
    top -b -n 1 2>/dev/null | head -n 15 || true
    echo "--- network namespaces"
    ip netns list 2>/dev/null || true
    echo "--- veer_kfuncs references: $(cat /sys/module/veer_kfuncs/refcnt 2>/dev/null || echo none)"
    echo "--- kernel log"
    dmesg 2>/dev/null | tail -n 80 || true
}

# step NAME SECONDS SIGNAL COMMAND...
# The command runs in a session of its own, with INT and QUIT at their
# defaults (a background command of a non-interactive shell starts with both
# ignored). SIGNAL is sent to it at the limit and makes it show where it
# waits: QUIT dumps the goroutines of the Go driver, ABRT the stacks of
# every Python thread (with PYTHONFAULTHANDLER). Python's fault handler prints
# at once and in every process, where a KeyboardInterrupt traceback would wait
# for finally blocks that may be what hangs. KILL follows 30 seconds later.
# The step's output stays in $log.
step() {
    name=$1 limit=$2 signal=$3
    shift 3
    steps=$((steps + 1))
    log="$work/step-$steps.log"
    : > "$log"
    echo "==> $(date -u +%T) $name (limit ${limit}s)"
    started=$(date +%s)
    setsid env --default-signal=INT,QUIT "$@" < /dev/null > "$log" 2>&1 &
    step_pid=$!
    tail -n +1 -f "$log" &
    tail_pid=$!
    waited=0
    timed_out=0
    while step_running "$step_pid"; do
        if [ "$waited" -eq "$limit" ]; then
            timed_out=1
            echo "::error::$name did not finish within ${limit}s"
            diagnose "$step_pid"
            signal_step "$signal"
        elif [ "$waited" -eq $((limit + 30)) ]; then
            signal_step KILL
        elif [ "$waited" -ge $((limit + 40)) ]; then
            break
        fi
        sleep 1
        waited=$((waited + 1))
    done
    status=0
    if step_running "$step_pid"; then
        stuck=1
        status=124
        echo "::error::$name cannot be killed; abandoning it"
        diagnose "$step_pid"
    else
        wait "$step_pid" || status=$?
    fi
    # Children may still be writing what they print on their way out.
    sleep 1
    kill "$tail_pid" 2>/dev/null || true
    wait "$tail_pid" 2>/dev/null || true
    tail_pid=
    elapsed=$(( $(date +%s) - started ))
    if [ "$timed_out" = 1 ] && [ "$status" = 0 ]; then
        status=124
    fi
    if [ "$status" != 0 ]; then
        echo "::error::$name failed with status $status after ${elapsed}s"
        return "$status"
    fi
    step_pid=
    echo "==> $name passed in ${elapsed}s"
}

need_module() {
    [ -d /sys/module/veer_kfuncs ] || { echo "veer_kfuncs is not loaded; run the load phase first" >&2; exit 1; }
}

target_dir() {
    case "${CARGO_TARGET_DIR:-}" in
        '') printf '%s\n' "$ROOT_DIR/target" ;;
        /*) printf '%s\n' "$CARGO_TARGET_DIR" ;;
        *) printf '%s\n' "$ROOT_DIR/$CARGO_TARGET_DIR" ;;
    esac
}

need_binaries() {
    for name in "$@"; do
        [ -x "$work/$name" ] || { echo "missing $work/$name; run the build phase first" >&2; exit 1; }
    done
}

# A prebuilt input (VEER_KMOD_*) into the work directory.
take_prebuilt() {
    install -m 0755 "$2" "$work/$1"
    echo "==> prebuilt $1: $2"
}

# reject_skips LOG: a skipped test fails the step (Go's --- SKIP:, the Rust
# tests' skip:/skipped: lines).
reject_skips() {
    if grep -F -- '--- SKIP:' "$1" >/dev/null || grep -E '^skip(ped)?([: ]|$)' "$1" >/dev/null; then
        echo "::error::skipped tests are rejected:"
        grep -F -- '--- SKIP:' "$1" || true
        grep -E '^skip(ped)?([: ]|$)' "$1" || true
        exit 1
    fi
}

# The Rust ports the module phase runs: Go's TestOptionalKernelModule.*
# (Lifecycle's seven subtests, ActualAPI, EmbeddedSourceExtracts,
# WANRecovery) and TestPluginControlNetOwnedLinkMACLinuxIntegration.
module_tests='kernel_module_linux::tests::lifecycle_owned_normal_stop_and_idempotence
kernel_module_linux::tests::lifecycle_hot_restart_successor_and_crash_recovery_ownership
kernel_module_linux::tests::lifecycle_simultaneous_daemon_leases
kernel_module_linux::tests::lifecycle_externally_loaded_module
kernel_module_linux::tests::lifecycle_replaced_module_incarnation
kernel_module_linux::tests::lifecycle_failed_abi_probe_cleans_owned_module
kernel_module_linux::tests::lifecycle_lock_symlink_is_rejected
kernel_module_linux::tests::kfuncs_optional_kernel_module_actual_api
kernel_module_linux::tests::optional_kernel_module_embedded_source_extracts
kernel_module_linux::tests::root_optional_kernel_module_wan_recovery
plugin_control_net_linux::tests::root_owned_link_mac_is_stable'

case "$(uname -m)" in
x86_64|amd64) host_triple=x86_64-linux-gnu ;;
aarch64|arm64) host_triple=aarch64-linux-gnu ;;
*) host_triple=unsupported ;;
esac
worker=${VEER_PLUGIN_WORKER:-$ROOT_DIR/internal/app/pluginworker/$host_triple/veer-plugin-worker}

cd "$ROOT_DIR"
tests="$ROOT_DIR/internal/app"
# The packet phases run every check unless VEER_PACKET_CHECKS names some
# (see --checks in verify-kfuncs-packets.py).
packet_checks=${VEER_PACKET_CHECKS:-all}
for phase in $phases; do
    case $phase in
    build)
        # The module and the kfuncs probes the daemon embeds.
        step "build kernel module" 300 TERM sh scripts/build-kernel-module.sh
        if [ "${VEER_KMOD_PREBUILT:-0}" != 1 ]; then
            step "build eBPF objects, native plugins and plugin worker" 900 TERM sh scripts/build-all-ebpf.sh
        fi
        if [ -n "${VEER_KMOD_VEER:-}" ]; then
            take_prebuilt veer "$VEER_KMOD_VEER"
        else
            step "build daemon" 1500 TERM env CARGO_PROFILE_RELEASE_LTO="${CARGO_PROFILE_RELEASE_LTO:-false}" \
                CARGO_PROFILE_RELEASE_CODEGEN_UNITS="${CARGO_PROFILE_RELEASE_CODEGEN_UNITS:-16}" \
                cargo build --locked --release -p veer --features veer_kfuncs
            install -m 0755 "$(target_dir)/release/veer" "$work/veer"
        fi
        if [ -n "${VEER_KMOD_LOADER:-}" ]; then
            take_prebuilt loader "$VEER_KMOD_LOADER"
        else
            step "build loader" 600 TERM cargo build --locked --release -p veer-ebpf --bin veer-kfuncs-test-loader
            install -m 0755 "$(target_dir)/release/veer-kfuncs-test-loader" "$work/loader"
        fi
        if [ -n "${VEER_KMOD_APP_TEST:-}" ]; then
            take_prebuilt kfuncs.test "$VEER_KMOD_APP_TEST"
        else
            # The executable's path comes from cargo's JSON messages.
            # shellcheck disable=SC2016 # expanded by the sh -c that runs it
            step "build tests" 1500 TERM sh -c 'cargo test --locked --no-run --lib -p veer-app --features veer_kfuncs \
                --message-format=json-render-diagnostics > "$1"' sh "$work/kfuncs-test.json"
            built=$(python3 -c 'import json, sys
found = [m["executable"] for m in (json.loads(l) for l in open(sys.argv[1]) if l.startswith("{"))
         if m.get("reason") == "compiler-artifact" and m.get("executable") and m.get("profile", {}).get("test")]
print(found[-1] if found else "")' "$work/kfuncs-test.json")
            [ -n "$built" ] || { echo "::error::cargo did not report the veer-app test binary"; exit 1; }
            install -m 0755 "$built" "$work/kfuncs.test"
        fi
        if [ -n "${VEER_KMOD_GO_DRIVER:-}" ]; then
            take_prebuilt driver.test "$VEER_KMOD_GO_DRIVER"
        else
            step "build driver" 600 TERM sh crates/veer-app/tests/gocompat/go_driver_build.sh "$work/driver.test"
        fi
        ;;
    load)
        step "load module" 60 TERM insmod "kernel/$(uname -r)/veer_kfuncs.ko"
        loaded=1
        ;;
    module)
        need_module
        need_binaries kfuncs.test
        [ -x "$worker" ] || { echo "no plugin worker at $worker (set VEER_PLUGIN_WORKER)" >&2; exit 1; }
        # Every name must exist: libtest passes an --exact filter that
        # matches nothing.
        # shellcheck disable=SC2086
        listed=$("$work/kfuncs.test" --list --include-ignored --exact $module_tests 2>/dev/null | grep -c ': test$' || true)
        count=$(printf '%s\n' "$module_tests" | wc -l | tr -d ' ')
        [ "$listed" -eq "$count" ] || { echo "::error::$listed of the $count module tests exist in $work/kfuncs.test"; exit 1; }
        # shellcheck disable=SC2086
        step "module tests" 300 TERM sh "$WRAP" --tag kmod-module --mask-udev --scratch "$scratch/tmp-module" \
            --state "$scratch/state-module" -- env VEER_RUN_KFUNCS_TESTS=1 VEER_REQUIRE_NATIVE_PLUGINS=1 \
            "VEER_PLUGIN_WORKER=$worker" "VEER_TEST_PLUGINS_DIR=$ROOT_DIR/plugins" \
            "$work/kfuncs.test" --include-ignored --exact --test-threads=1 --show-output $module_tests
        reject_skips "$log"
        # The last summary (the WAN recovery test re-runs the binary and
        # prints its child's first) must count every test as passed.
        summary=$(grep '^test result: ' "$log" | tail -n 1)
        case "$summary" in
        "test result: ok. $count passed; 0 failed;"*) ;;
        *) echo "::error::the module tests did not all pass ($count expected): ${summary:-no test summary}"; exit 1 ;;
        esac
        ;;
    packets-bpf)
        # Plain BPF needs no module; run before the load phase, a failure
        # here does not involve veer_kfuncs. The packet script stops its
        # namespace child after 300 seconds itself.
        need_binaries loader
        step "packets through the loader, plain BPF ($packet_checks)" 360 ABRT env PYTHONUNBUFFERED=1 PYTHONFAULTHANDLER=1 \
            python3 scripts/verify-kfuncs-packets.py --loader "$work/loader" --mode bpf --checks "$packet_checks"
        ;;
    packets-kfuncs)
        need_module
        need_binaries loader
        step "packets through the loader, kfuncs ($packet_checks)" 360 ABRT env PYTHONUNBUFFERED=1 PYTHONFAULTHANDLER=1 \
            python3 scripts/verify-kfuncs-packets.py --loader "$work/loader" --mode kfuncs --checks "$packet_checks"
        ;;
    packets-veer)
        need_module
        need_binaries loader veer
        step "packets through veer ($packet_checks)" 360 ABRT env PYTHONUNBUFFERED=1 PYTHONFAULTHANDLER=1 \
            python3 scripts/verify-kfuncs-packets.py --loader "$work/loader" --direct --veer "$work/veer" --checks "$packet_checks"
        ;;
    wireguard)
        need_module
        need_binaries driver.test veer
        # The Go original drives the Rust kfuncs veer through its API (it
        # runs in its package directory, as go test runs it). A TMPDIR of
        # its own: the driver leaves its plugin catalog copy there.
        step "WireGuard" 360 QUIT sh "$WRAP" --tag kmod-wireguard --pin-bridges --scratch "$scratch/tmp-wireguard" \
            --clang "$scratch/tools-wireguard" -- \
            env -C "$tests" VEER_RUN_KFUNCS_TESTS=1 VEER_RUN_WIREGUARD_TESTS=1 FORWARD_PERF_BINARY="$work/veer" \
            "$work/driver.test" -test.run '^TestVPNWireGuardLinuxIntegration$' -test.count=1 -test.v -test.timeout=5m
        reject_skips "$log"
        grep -F -- '--- PASS: TestVPNWireGuardLinuxIntegration' "$log" >/dev/null ||
            { echo "::error::TestVPNWireGuardLinuxIntegration did not pass"; exit 1; }
        ;;
    vpn)
        need_module
        need_binaries driver.test veer kfuncs.test
        # verify-vpn-cores.sh with this build's binaries: the Rust kfuncs
        # veer, the veer-app kfuncs test binary and the driver.
        step "VPN cores" 600 QUIT env FORWARD_PERF_BINARY="$work/veer" VEER_VPN_APP_TEST="$work/kfuncs.test" \
            VEER_VPN_TEST_BINARY="$work/driver.test" VEER_VPN_EXPECT_DIRECT=1 sh scripts/verify-vpn-cores.sh
        ;;
    unload)
        step "unload module" 60 TERM sh -c "$unload"
        loaded=0
        ;;
    esac
done
