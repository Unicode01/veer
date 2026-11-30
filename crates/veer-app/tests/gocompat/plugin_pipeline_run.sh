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
# /root/.veer-fw.lock (netns_wrap.sh next to this script): /run/netns on a
# tmpfs (the topologies' named namespaces), sysfs mounted again (so
# /sys/class/net shows the private namespace's links), cgroup2, a fresh
# bpffs over /sys/fs/bpf and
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

if [ "${PLUGIN_PIPELINE_INNER:-}" != 1 ]; then
	mkdir -p "$OUT"
	# The kernel runtimes keep their metadata in a fresh directory (Go and
	# the root tests; the unit suite keeps its defaults).
	state=
	[ "$KIND" = rust-unit ] || state="--state $OUT/kernel-state-$KIND"
	# shellcheck disable=SC2086
	exec sh "$(cd "$(dirname "$0")" && pwd)/netns_wrap.sh" --tag "$KIND" --mask-udev --scratch "$OUT/tmp-$KIND" $state --clang "$OUT/tools" -- \
		env PLUGIN_PIPELINE_INNER=1 sh "$0" "$TREE" "$KIND" "$BIN" "$OUT"
fi

# Inside the wrapper's namespaces; TMPDIR is the fresh scratch directory.
SCRATCH=$TMPDIR
export VEER_PLUGIN_WORKER="$TREE/veer-plugin-worker"
export VEER_TEST_PLUGINS_DIR="$TREE/plugins"
[ "$KIND" = rust-unit ] || export VEER_TEST_REQUIRE_CLANG=1
chmod +x "$VEER_PLUGIN_WORKER" "$BIN"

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
