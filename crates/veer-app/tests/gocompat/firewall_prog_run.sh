#!/bin/sh
# Phase 4f (docs/riir/phase4.md): the firewall plugin program tests
# (BPF_PROG_TEST_RUN against plugins/firewall's firewall.o), Go's originals
# and their Rust ports, on the test host (Linux, root). Inputs from
# firewall_prog_build.sh; the runner's layout is core_dataplane_run.sh's.
#
# usage (absolute paths):
#   firewall_prog_run.sh <tree> setup
#   firewall_prog_run.sh <tree> <kind> <test binary> <out dir>
# <tree>: fw-tree.tgz unpacked (go.mod, internal/app/, plugins/include,
#   plugins/firewall's sources)
# setup        builds <tree>/plugins/firewall/firewall.o with the plugin's
#              build.sh, clang-18 and llvm-strip-19 (the clang of 4b-4e),
#              capped at 720 MB under systemd-run, under the lock; Go and
#              Rust then load the same object
# <kind>:
#   go         the 10 Go originals (no env gate: they need root and the
#              built object)
#   go-bench   BenchmarkFirewallProgram and BenchmarkFirewallProgramStages
#              (VEER_RUN_XDP_PLUGIN_BENCH=1, -benchtime=1s as the release
#              gate; FIREWALL_PROG_BENCH_COUNT runs, default 1)
#   rust-root  the Rust ports (`--include-ignored`: the root tests and the
#              two key tests; one at a time) except the two benchmarks;
#              the root tests of the other modules 4f touched
#              need 4e's tree: core_dataplane_run.sh rust-root over
#              core-tree.tgz, with kernel_plugin_xdp_linux::tests::root
#              added to its filter
#   rust-bench the two Rust benchmark ports (VEER_XDP_PLUGIN_BENCH_REPEAT,
#              default 1000000)
#   ebpf       the veer-ebpf library tests, its kernel tests included
#              (`--include-ignored`)
# The bench kinds add a dummy interface fwbench0 with a default route
# through it and IPv4 forwarding on, in the run's private namespace, and
# name it in VEER_FIREWALL_BENCH_IFINDEX (the reverse-path cases), as
# verify-plugin-release.sh does in its scratch namespace.
# FIREWALL_PROG_FILTER replaces the test selection (a Go -test.run or
# -test.bench pattern, or libtest filters separated by spaces).
#
# Each run is one private network and mount namespace under flock
# /root/.veer-fw.lock, as core_dataplane_run.sh: /run/netns on a tmpfs,
# sysfs mounted again, cgroup2, a fresh bpffs over /sys/fs/bpf and
# VEER_TEST_BPFFS, /run/udev on a tmpfs, loopback up, bridges given a fixed
# MAC (bridge_mac_pin.sh next to this script; VEER_TEST_PIN_BRIDGE_MAC=0
# turns it off), TMPDIR a fresh directory whose leftovers are listed
# afterwards (and removed), clang/llvm-strip on PATH as
# clang-18/llvm-strip-19, VEER_TEST_REQUIRE_CLANG=1 and every skip listed.
# The host's network is not touched; its links, default route, rules and
# named namespaces are printed before and after.
#
# Output: <out dir>/<kind>.log (the test output) and <out dir>/<kind>.status
# (the exit code), a summary on stdout.
set -u
TREE=$1
KIND=$2
BIN=${3:-}
OUT=${4:-}

go_tests='TestFirewallMapKeysMatchCompiler TestFirewallExtMapKeysMatchCompiler TestFirewallProgramVerdicts TestFirewallProgramWithoutConfigPasses TestFirewallProgramSynLimit TestFirewallProgramProtocolsAndCatchAll TestFirewallProgramBaseline TestFirewallProgramSets TestFirewallProgramNewOnly TestFirewallProgramConnectionTracking'
rust_root='plugin_firewall_prog_linux_tests::'

host_state() {
	echo "host $1: links=[$(ip -br link | awk '{print $1}' | tr '\n' ' ')] default=[$(ip route show default | sed 's/via [^ ]*/via <gw>/' | tr '\n' ' ')] rules=$(ip rule | wc -l) netns=[$(ip netns list | tr '\n' ' ')]"
}

if [ "$KIND" = setup ]; then
	TOOLS=$TREE/.tools
	mkdir -p "$TOOLS"
	ln -sf "$(command -v clang-18)" "$TOOLS/clang"
	ln -sf "$(command -v llvm-strip-19 || command -v llvm-strip)" "$TOOLS/llvm-strip"
	cap=""
	if command -v systemd-run >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
		cap="systemd-run --scope -q -p MemoryMax=720M -p MemorySwapMax=0"
	fi
	# shellcheck disable=SC2086
	(cd "$TREE/plugins/firewall" && PATH="$TOOLS:$PATH" flock /root/.veer-fw.lock $cap sh ./build.sh) || exit 1
	rm -rf "$TOOLS"
	ls -la "$TREE/plugins/firewall/firewall.o"
	exit 0
fi

if [ "${FIREWALL_PROG_INNER:-}" != 1 ]; then
	mkdir -p "$OUT"
	host_state before
	flock /root/.veer-fw.lock unshare --net --mount env FIREWALL_PROG_INNER=1 sh "$0" "$TREE" "$KIND" "$BIN" "$OUT"
	code=$?
	host_state after
	exit $code
fi

mount --make-rprivate /
mount -t sysfs sysfs /sys
mount -t cgroup2 cgroup2 /sys/fs/cgroup 2>/dev/null || true
mount -t bpf bpf /sys/fs/bpf
mkdir -p /run/netns
mount -t tmpfs tmpfs /run/netns
[ -d /run/udev ] && mount -t tmpfs tmpfs /run/udev
BPFFS=/dev/shm/bpffs-firewall-prog-$$
mkdir -p "$BPFFS"
mount -t bpf bpf "$BPFFS"
export VEER_TEST_BPFFS="$BPFFS"
ip link set lo up
pin_pid=
if [ "${VEER_TEST_PIN_BRIDGE_MAC:-1}" = 1 ]; then
	# udev never sees this namespace's devices: give its bridges a fixed
	# MAC as udev does on a host (bridge_mac_pin.sh).
	pin=$(cd "$(dirname "$0")" && pwd)/bridge_mac_pin.sh
	if [ -f "$pin" ]; then
		sh "$pin" &
		pin_pid=$!
	else
		echo "warning: no $pin: bridges keep a MAC that follows their ports" >&2
	fi
fi
SCRATCH=$OUT/tmp-$KIND
STATE=$OUT/kernel-state-$KIND
TOOLS=$OUT/tools
rm -rf "$SCRATCH" "$STATE"
mkdir -p "$SCRATCH" "$STATE" "$TOOLS"
ln -sf "$(command -v clang-18)" "$TOOLS/clang"
ln -sf "$(command -v llvm-strip-19 || command -v llvm-strip)" "$TOOLS/llvm-strip"
cleanup() {
	[ -z "${pin_pid:-}" ] || { pkill -P "$pin_pid" 2>/dev/null; kill "$pin_pid" 2>/dev/null; }
	umount "$BPFFS" 2>/dev/null || true
	rmdir "$BPFFS" 2>/dev/null || true
	left=$(cd "$SCRATCH" && ls -A)
	if [ -n "$left" ]; then
		echo "left in TMPDIR after $KIND:"
		(cd "$SCRATCH" && ls -A | sed 's/^/  /')
	else
		echo "TMPDIR after $KIND: empty"
	fi
	state_left=$(cd "$STATE" && find . -mindepth 1 | head -20)
	[ -n "$state_left" ] && { echo "left in the kernel state dir after $KIND:"; echo "$state_left" | sed 's/^/  /'; }
	rm -rf "$SCRATCH" "$STATE" "$TOOLS"
}
trap cleanup EXIT
export TMPDIR="$SCRATCH"
export PATH="$TOOLS:$PATH"
export VEER_RUNTIME_STATE_DIR="$STATE"
export VEER_TEST_PLUGINS_DIR="$TREE/plugins"
export VEER_TEST_REQUIRE_CLANG=1
chmod +x "$BIN"
echo "clang: $(clang --version | head -1)"
if [ -f "$TREE/plugins/firewall/firewall.o" ]; then
	echo "firewall.o: $(sha256sum "$TREE/plugins/firewall/firewall.o" | cut -c1-16)"
else
	echo "firewall.o: not built (the Rust tests compile firewall.bpf.c; Go skips)"
fi
case "$KIND" in
go-bench | rust-bench)
	ip link add fwbench0 type dummy
	ip link set fwbench0 up
	ip route add default dev fwbench0
	sysctl -qw net.ipv4.ip_forward=1
	VEER_FIREWALL_BENCH_IFINDEX=$(cat /sys/class/net/fwbench0/ifindex)
	export VEER_FIREWALL_BENCH_IFINDEX
	;;
esac

log=$OUT/$KIND.log
case "$KIND" in
go)
	pattern=${FIREWALL_PROG_FILTER:-^($(printf '%s' "$go_tests" | tr ' ' '|'))\$}
	cd "$TREE/internal/app" || exit 1
	"$BIN" -test.v -test.run "$pattern" -test.count=1 -test.timeout=10m > "$log" 2>&1
	code=$?
	grep -E '^(--- |ok|FAIL|PASS)' "$log" || true
	echo "subtests passed: $(grep -c '^ *--- PASS' "$log"), failed: $(grep -c '^ *--- FAIL' "$log")"
	if grep -q -- '--- SKIP' "$log"; then grep -n -A1 -- '--- SKIP' "$log" | sed 's/^/SKIP /'; else echo "no test skipped"; fi
	;;
go-bench)
	pattern=${FIREWALL_PROG_FILTER:-^BenchmarkFirewallProgram(Stages)?\$}
	cd "$TREE/internal/app" || exit 1
	env VEER_RUN_XDP_PLUGIN_BENCH=1 "$BIN" -test.v -test.run '^$' -test.bench "$pattern" -test.benchtime=1s \
		-test.count="${FIREWALL_PROG_BENCH_COUNT:-1}" -test.timeout=20m > "$log" 2>&1
	code=$?
	grep -E '^Benchmark|^(--- |ok|FAIL|PASS)' "$log" || true
	if grep -q -- '--- SKIP' "$log"; then grep -n -A1 -- '--- SKIP' "$log" | sed 's/^/SKIP /'; else echo "no test skipped"; fi
	;;
rust-root | rust-bench)
	if [ "$KIND" = rust-root ]; then
		filter=${FIREWALL_PROG_FILTER:-$rust_root}
		select="--include-ignored --skip root_benchmark_firewall"
	else
		filter=${FIREWALL_PROG_FILTER:-plugin_firewall_prog_linux_tests::bench::}
		select="--ignored"
	fi
	cd "$SCRATCH" || exit 1
	# shellcheck disable=SC2086
	"$BIN" $select --test-threads=1 --show-output $filter --skip helper_ > "$log" 2>&1
	code=$?
	grep -E '^test .* \.\.\. |^test result|^Benchmark' "$log" || true
	if grep -q '^skipped:' "$log"; then grep -n '^skipped:' "$log" | sed 's/^/SKIP /'; else echo "no test skipped"; fi
	;;
ebpf)
	cd "$SCRATCH" || exit 1
	# shellcheck disable=SC2086
	"$BIN" --include-ignored --test-threads=1 ${FIREWALL_PROG_FILTER:-} > "$log" 2>&1
	code=$?
	grep -E '^test .* \.\.\. |^test result' "$log" || true
	;;
*)
	echo "unknown kind $KIND" >&2
	exit 2
	;;
esac
echo "$KIND $code" > "$OUT/$KIND.status"
echo "$KIND: exit $code"
exit $code
