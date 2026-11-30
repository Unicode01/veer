#!/bin/sh
# Phase 4e (docs/riir/phase4.md): the core dataplane tests that call the
# daemon's internals in-process, Go's originals and their Rust ports, on
# the test host (Linux, root). Inputs from core_dataplane_build.sh.
#
# usage (absolute paths):
#   core_dataplane_run.sh <tree> <kind> <test binary> <out dir>
# <tree>: tree.tgz unpacked (go.mod, internal/app/ with the eBPF sources and
#   objects, plugins/include, plugins/packet_observer with its native
#   libraries, plugins/pppoe_client, veer-plugin-worker)
# <kind>:
#   go         the Go originals of group 4e (Go's env gates set)
#   rust-root  the Rust root tests of the modules 4e touched (`--ignored`,
#              one at a time; the helper_* tests run only as helpers)
#   rust-unit  the whole Rust unit suite (not ignored; for the native
#              plugin cases use plugin_integration_run.sh over a 4c tree)
# CORE_DATAPLANE_FILTER replaces the test selection (a Go -test.run
# pattern, or libtest filters separated by spaces; add --exact for exact
# names); CORE_DATAPLANE_COUNT repeats Go tests (-test.count).
#
# Each run is one private network and mount namespace under flock
# /root/.veer-fw.lock (netns_wrap.sh next to this script): /run/netns on a
# tmpfs (the topologies' named namespaces), sysfs mounted again (so
# /sys/class/net shows the private namespace's links), cgroup2, a fresh
# bpffs over /sys/fs/bpf and
# VEER_TEST_BPFFS, /run/udev on a tmpfs, loopback up, every bridge created
# there given a fixed MAC as udev would give it on a host (bridge_mac_pin.sh;
# VEER_TEST_PIN_BRIDGE_MAC=0 turns it off), TMPDIR a fresh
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

go_tests='TestTCFlowCacheServesOnlyMatchingPackets TestTCFlowCacheV6ServesOnlyMatchingPackets TestEgressNATTCFlowCacheServesEstablishedTCP TestEgressNATTCFlowCacheSkipsPluginHookedInterface TestPortForwardTCFlowCacheServesEstablishedTCP TestEgressNATTCFlowCacheYieldsToHookAddedMidStream TestTCReplyDispatchIgnoresFlowEntryOfAnotherFlow TestTCLaterFragmentsFollowTheirFirstFragment TestKernelMapLayoutCopyCopiesThenCatchesUp TestPlanLayoutCopiesMovesListedPrefixesOutOfReplacements TestHotRestartEngineCheckLiveListedValueGrowthIsCopied TestLoadEmbeddedKernelCollectionsSmoke TestKernelTCHairpinReachesForwardFromGuest TestEgressNATTCLeavesTransparentProxyRepliesToTheHost TestEgressNATTCActiveTCPRefreshesBothFlowEntries TestEgressNATTCFullConeSYNRetryKeepsNATPort TestEgressNATTCNextHopCacheFollowsNeighbourChange TestBridgeNeighborKeepaliveKeepsGuestsLearned TestXDPGenericOffloadTargetsFindPeerInItsNamespace TestKernelFlowPrunePreservesRefreshAfterScanStart TestPurgeKernelFlowsForTargetsScopesTransparentBridgeMemberWithoutDeletingParent TestPurgeKernelFlowsForTargetsScopesInterfaceAcrossTCBanksAndFamilies TestPurgeKernelFlowsForTargetsHandlesMixedScopedAndFullRevisionTargets TestPurgeKernelFlowsForTargetsDoesNotPairZeroSessionFullNATEntries TestTCRuleMutationMapIDFromFDInfo TestPluginDirectTCIncrementalReconcile TestPluginDirectTCCleanupRetainsFailures TestPluginMapTransactionLinuxRejectsLRUBeforeMutation TestBundledPPPoEMSSClampLinux'
# The root tests of the modules 4e ported into or touched (and 4d's
# pipeline cases, whose helpers moved into the shared test support).
rust_root='kernel_tc_flow_cache_linux:: kernel_tc_fragment_linux:: kernel_runtime_map_layout_copy_linux:: hot_restart_check::tests::root_ kernel_runtime_linux::tests::root_ kernel_hairpin_linux:: egress_nat:: kernel_bridge_neighbor_keepalive_linux:: kernel_runtime_xdp_linux::tests::root_ kernel_runtime_stats_linux:: plugin_dataplane_reconcile_linux:: plugin_dataplane_linux::tests::root_ plugin_ebpf_maps_linux:: plugin_control_l2_linux:: kernel_plugin_pipeline_linux::tests::root'

if [ "${CORE_DATAPLANE_INNER:-}" != 1 ]; then
	mkdir -p "$OUT"
	# The kernel runtimes keep their metadata in a fresh directory (Go and
	# the root tests; the unit suite keeps its defaults).
	state=
	[ "$KIND" = rust-unit ] || state="--state $OUT/kernel-state-$KIND"
	# shellcheck disable=SC2086
	exec sh "$(cd "$(dirname "$0")" && pwd)/netns_wrap.sh" --tag "$KIND" --pin-bridges --mask-udev --scratch "$OUT/tmp-$KIND" $state --clang "$OUT/tools" -- \
		env CORE_DATAPLANE_INNER=1 sh "$0" "$TREE" "$KIND" "$BIN" "$OUT"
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
	pattern=${CORE_DATAPLANE_FILTER:-^($(printf '%s' "$go_tests" | tr ' ' '|'))\$}
	cd "$TREE/internal/app" || exit 1
	env FORWARD_RUN_EGRESS_NAT_TEST=1 FORWARD_RUN_TC_RULE_MUTATION_TEST=1 FORWARD_RUN_KERNEL_LOAD_SMOKE=1 FORWARD_RUN_PLUGIN_DATAPLANE_TEST=1 \
		"$BIN" -test.v -test.run "$pattern" -test.count="${CORE_DATAPLANE_COUNT:-1}" -test.timeout=30m > "$log" 2>&1
	code=$?
	grep -E '^(--- |ok|FAIL|PASS)|^    --- ' "$log" || true
	if grep -q -- '--- SKIP' "$log"; then grep -n -A1 -- '--- SKIP' "$log" | sed 's/^/SKIP /'; else echo "no test skipped"; fi
	;;
rust-root)
	cd "$SCRATCH" || exit 1
	# shellcheck disable=SC2086
	"$BIN" --ignored --test-threads=1 --show-output ${CORE_DATAPLANE_FILTER:-$rust_root} --skip helper_ > "$log" 2>&1
	code=$?
	grep -E '^test .* \.\.\. |^test result' "$log" || true
	if grep -q '^skipped:' "$log"; then grep -n '^skipped:' "$log" | sed 's/^/SKIP /'; else echo "no test skipped"; fi
	;;
rust-unit)
	cd "$SCRATCH" || exit 1
	# shellcheck disable=SC2086
	"$BIN" ${CORE_DATAPLANE_FILTER:-} > "$log" 2>&1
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
