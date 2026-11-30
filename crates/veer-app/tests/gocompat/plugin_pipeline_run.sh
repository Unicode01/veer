#!/bin/sh
# Phase 4d (docs/riir/phase4.md): the kernel plugin pipeline tests that
# call the daemon's internals in-process, Go's originals and their Rust
# ports, on the test host (Linux, root). Inputs from plugin_pipeline_build.sh.
#
# usage (absolute paths):
#   plugin_pipeline_run.sh <tree> <kind> <test binary> <out dir>
# <tree>: tree.tgz unpacked (go.mod, internal/app/, plugins/include,
#   plugins/packet_observer with its native libraries, veer-plugin-worker)
# <kind>:
#   go         the Go originals of group 4d (Go's env gates set)
#   go-bench   BenchmarkKernelXDPPluginChain of the Go binary
#   rust-root  the Rust root tests of the modules 4d touched (`--ignored`,
#              one at a time; the helper_* tests run only as helpers)
#   rust-unit  the whole Rust unit suite (not ignored)
# PLUGIN_PIPELINE_FILTER replaces the test selection (a Go -test.run
# pattern, or libtest filters separated by spaces; add --exact for exact
# names); PLUGIN_PIPELINE_COUNT repeats Go tests (-test.count).
#
# Each run is one private network and mount namespace under flock
# /root/.veer-fw.lock: /run/netns on a tmpfs (the topologies' named
# namespaces), sysfs mounted again (so /sys/class/net shows the private
# namespace's links), cgroup2, a fresh bpffs over /sys/fs/bpf and
# VEER_TEST_BPFFS, /run/udev on a tmpfs, loopback up, TMPDIR a fresh
# directory whose leftovers are listed afterwards (and removed), and
# clang/llvm-strip on PATH as clang-18/llvm-strip-19 (both sides compile
# their test objects with them). The host's network is not touched; its
# links, default route, rules and named namespaces are printed before and
# after.
#
# Output: <out dir>/<kind>.log (the test output) and <out dir>/<kind>.status
# (the exit code), a summary on stdout.
set -u
TREE=$1
KIND=$2
BIN=$3
OUT=$4

go_tests='TestKernelPluginPipelineRuntimeChainsPreForwardPlugin TestKernelPluginPipelineRuntimePreservesDeclaredMapAcrossObjectUpgrade TestKernelPluginPipelineRuntimeMigratesStateMapAndRollsBackToPreservedSource TestKernelPluginPipelineRuntimeIPv6PostApplyForwardsTraffic TestKernelPluginPipelineRuntimePacketMetadataAcrossPluginsDualStack TestKernelPluginPipelineRuntimeAttachesExplicitInterfaceWithoutRules TestKernelPluginPipelineRuntimeAttachesExplicitEgressInterfaceWithoutRules TestKernelPluginPipelineRuntimeReconcilePluginsBootstrapsExplicitInterfaceWithoutRules TestKernelPluginPipelineRuntimeNoRulePostLookupPluginAttachesWithCoreDisabled TestKernelPluginPipelineRuntimeNoRulePreCorePluginCanDropTraffic TestKernelPluginPipelineRuntimeScopesHooksPerInterface TestKernelPluginPipelineRuntimeNoRulePreCorePluginCanRedirectBetweenInterfaces TestKernelPluginPipelineRuntimeChainsPostLookupPlugin TestKernelPluginPipelineRuntimeChainsPostReplyPlugin TestKernelPluginPipelineRuntimePersistsReplyFlowSnapshotState TestKernelXDPPluginTCEgressAttachesOnBoundInterfaces TestKernelXDPPluginTCEgressBesideNativeXDP TestKernelXDPPluginTCEgressHotRestartHandsOffInPlace TestKernelNetfilterPluginPipelineIntegration TestKernelNetfilterPluginPriorityIntegration TestKernelNetfilterPluginNamespaceRecreateIntegration TestKernelNetfilterPluginInitialMissingNamespaceRecoversIntegration TestKernelXDPPluginPipelineChainHotUpdateAndConflict TestKernelXDPPluginPipelineHotRestartHandsOffInPlace TestKernelXDPPluginPipelineRecoversOrphanAfterSIGKILL TestKernelXDPPluginTCFallbackRunsAheadOfCore TestKernelXDPPluginTCFallbackHotRestartHandsOffInPlace TestOrderedKernelRuntimeChainsXDPIntoTCPlugin TestPinKernelHotRestartTailCallsKeepsChainAfterLastFD TestSyncKernelPluginConfigsWriteBankBeforeHeader TestPluginMapHandoffKeepsPreservedMaps TestPluginMapHandoffSkipsMapsThatDoNotMatchTheirRecord TestPluginMapHandoffNeedsHotRestart TestPluginXDPDetachOwnershipLinuxIntegration'
rust_root='kernel_plugin_pipeline_linux::tests::root kernel_plugin_xdp_linux::tests::root kernel_plugin_xdp_tc_fallback_linux::tests::root plugin_dataplane_linux::tests::root_ plugin_map_handoff_linux::tests::root_'

host_state() {
	echo "host $1: links=[$(ip -br link | awk '{print $1}' | tr '\n' ' ')] default=[$(ip route show default | sed 's/via [^ ]*/via <gw>/' | tr '\n' ' ')] rules=$(ip rule | wc -l) netns=[$(ip netns list | tr '\n' ' ')]"
}

if [ "${PLUGIN_PIPELINE_INNER:-}" != 1 ]; then
	mkdir -p "$OUT"
	host_state before
	flock /root/.veer-fw.lock unshare --net --mount env PLUGIN_PIPELINE_INNER=1 sh "$0" "$TREE" "$KIND" "$BIN" "$OUT"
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
BPFFS=/dev/shm/bpffs-plugin-pipeline-$$
mkdir -p "$BPFFS"
mount -t bpf bpf "$BPFFS"
export VEER_TEST_BPFFS="$BPFFS"
ip link set lo up
SCRATCH=$OUT/tmp-$KIND
STATE=$OUT/kernel-state-$KIND
TOOLS=$OUT/tools
rm -rf "$SCRATCH" "$STATE"
mkdir -p "$SCRATCH" "$STATE" "$TOOLS"
ln -sf "$(command -v clang-18)" "$TOOLS/clang"
ln -sf "$(command -v llvm-strip-19 || command -v llvm-strip)" "$TOOLS/llvm-strip"
cleanup() {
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
	rm -rf "$SCRATCH" "$STATE"
}
trap cleanup EXIT
export TMPDIR="$SCRATCH"
export PATH="$TOOLS:$PATH"
# The kernel runtimes keep their metadata here (Go and the root tests;
# the unit suite keeps its defaults).
[ "$KIND" = rust-unit ] || export VEER_RUNTIME_STATE_DIR="$STATE"
export VEER_PLUGIN_WORKER="$TREE/veer-plugin-worker"
export VEER_TEST_PLUGINS_DIR="$TREE/plugins"
[ "$KIND" = rust-unit ] || export VEER_TEST_REQUIRE_CLANG=1
chmod +x "$VEER_PLUGIN_WORKER" "$BIN"
echo "clang: $(clang --version | head -1)"

log=$OUT/$KIND.log
case "$KIND" in
go)
	pattern=${PLUGIN_PIPELINE_FILTER:-^($(printf '%s' "$go_tests" | tr ' ' '|'))\$}
	cd "$TREE/internal/app" || exit 1
	env FORWARD_RUN_PLUGIN_PIPELINE_TEST=1 VEER_RUN_XDP_PLUGIN_TESTS=1 VEER_RUN_NETFILTER_PLUGIN_TEST=1 FORWARD_RUN_PLUGIN_INTEGRATION_TEST=1 \
		"$BIN" -test.v -test.run "$pattern" -test.count="${PLUGIN_PIPELINE_COUNT:-1}" -test.timeout=30m > "$log" 2>&1
	code=$?
	grep -E '^(--- |ok|FAIL|PASS)|^    --- ' "$log" || true
	;;
go-bench)
	cd "$TREE/internal/app" || exit 1
	env VEER_RUN_XDP_PLUGIN_BENCH=1 "$BIN" -test.run '^$' -test.bench '^BenchmarkKernelXDPPluginChain$' -test.benchmem > "$log" 2>&1
	code=$?
	grep -E '^Benchmark|^ok|^FAIL|^PASS' "$log" || true
	;;
rust-root)
	cd "$SCRATCH" || exit 1
	# shellcheck disable=SC2086
	"$BIN" --ignored --test-threads=1 --show-output ${PLUGIN_PIPELINE_FILTER:-$rust_root} --skip helper_ > "$log" 2>&1
	code=$?
	grep -E '^test .* \.\.\. |^test result|^BenchmarkKernelXDPPluginChain' "$log" || true
	if grep -q '^skipped:' "$log"; then grep -n '^skipped:' "$log" | sed 's/^/SKIP /'; else echo "no test skipped"; fi
	;;
rust-unit)
	cd "$SCRATCH" || exit 1
	# shellcheck disable=SC2086
	"$BIN" ${PLUGIN_PIPELINE_FILTER:-} > "$log" 2>&1
	code=$?
	grep -E '^test .* \.\.\. FAILED|^test result|^failures:' "$log" || true
	;;
*)
	echo "unknown kind $KIND" >&2
	exit 2
	;;
esac
echo "$KIND $code" > "$OUT/$KIND.status"
echo "$KIND: exit $code"
exit $code
