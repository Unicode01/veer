#!/bin/sh
# Phase 4c (docs/riir/phase4.md): the plugin integration tests that call
# the daemon's internals in-process, Go's originals and their Rust ports, on
# the test host (Linux, root). Inputs from plugin_integration_build.sh.
#
# usage (absolute paths):
#   plugin_integration_run.sh <tree> <kind> <test binary> <out dir>
# <tree>: tree.tgz unpacked (go.mod, internal/app/, plugins/<id> with their
#   native libraries, veer-plugin-worker, libnative_echo.so)
# <kind>:
#   go         the Go originals of group 4c (Go's FORWARD_RUN_* gates set)
#   rust-root  the Rust root tests of the modules 4c touched (`--ignored`)
#   rust-unit  the whole Rust unit suite (not ignored)
# PLUGIN_ITEST_FILTER replaces the test selection (a Go -test.run pattern,
# or libtest filters separated by spaces; for rust-root add --exact if the
# names are exact); PLUGIN_ITEST_COUNT repeats Go tests (-test.count).
#
# Each run is one private network and mount namespace under flock
# /root/.veer-fw.lock (netns_wrap.sh next to this script): /run/netns on a
# tmpfs, sysfs mounted again (so /sys/class/net shows the private
# namespace's links), cgroup2, a fresh bpffs over /sys/fs/bpf and
# VEER_TEST_BPFFS, /run/udev on a tmpfs (the host's udevd never sees this
# namespace's devices: Go's assertPluginOwnedLinkMACStable would wait
# forever in `udevadm trigger --settle`; without /run/udev/control it skips
# the trigger, as CI's host namespace never needed), loopback up, and TMPDIR
# a fresh directory whose leftovers are listed afterwards (and removed). The
# host's network is not touched; its links, default route, rules and named
# namespaces are printed before and after.
#
# Output: <out dir>/<kind>.log (the test output) and <out dir>/<kind>.status
# (the exit code), a summary on stdout.
set -u
TREE=$1
KIND=$2
BIN=$3
OUT=$4

go_tests='TestPluginNetPolicyProviderLinuxIntegration TestPluginNetPolicyTransactionsLinuxIntegration TestPluginMultipathRouteLinuxIntegration TestPluginNamespaceTunTapLinuxIntegration TestPluginNamespaceTunTapCrashRecoveryLinuxIntegration TestPluginNetTransactionCrashRecoveryLinuxIntegration TestPluginWANCoreLinuxIntegration TestPluginVToLocalLinuxIntegration TestPluginLANCoreLinuxIntegration TestPluginActionApplyPersistsAndRepairsLinuxIntegration TestPluginLANCoreResolvesWANCoreStatusLinuxIntegration TestPluginControlNetEnsureVethRejectsMismatchedExistingPeersLinuxIntegration TestPluginControlNetEnsureMacvlanLinuxIntegration TestPluginControlNetSetGSOLinuxIntegration TestPluginControlNetAddrReplaceIdempotentLinuxIntegration TestPluginControlNetOwnedLinkMACLinuxIntegration TestPluginNetRecoveryInterfaceFaultsLinuxIntegration TestPluginIPv6AssignmentPlanLinuxIntegration TestNativePluginLocalCallsMatchHost TestNativePluginLocalL2FramesMatchHost TestPluginHostIsolationBrokersTypedServiceDiscoveryAndCall TestPluginHostIsolationLoadsRelativeControlModulesInMainAndWorker TestPluginResourceAPIAllowsPrivilegedLabRuntimeApplyByDefault TestPluginActionAPIAllowsPrivilegedLabRuntimeApplyByDefault TestPluginActionRuntimeApplyReportsError TestPluginRuntimeApplyStatusPreservesAppliedRevision TestPluginEgressNATPlanAppearsInEffectiveEgressNATItems TestPluginEgressNATPlanRequiresActivePluginAndNoOverlap TestBundledLANCoreApplyNetworkCreatesBridgeAndEgressPlan TestBackgroundReconcilePassDefersToAPIMutation TestApplyPluginActionRuntimeUpdateRuntimeApplyMarksRuntimeError TestPluginGojaControlResourceSetApplyUsesProcessApplierWhenHandlerMissing TestPluginGojaControlPluginResourceSetUsesProcessApplierChain'
rust_root='plugin_control_net_linux::tests::root_ plugin_control_netns_linux::tests::root_ plugin_control_net_journal::linux_tests::root_ plugin_control_runtime::integration_linux_tests::root_ ipv6_assignment_runtime_linux::tests::root_ plugin_native_engine::tests::linux::root_native_plugin_local_l2_frames_match_host'

if [ "${PLUGIN_ITEST_INNER:-}" != 1 ]; then
	mkdir -p "$OUT"
	exec sh "$(cd "$(dirname "$0")" && pwd)/netns_wrap.sh" --tag "$KIND" --mask-udev --scratch "$OUT/tmp-$KIND" -- \
		env PLUGIN_ITEST_INNER=1 sh "$0" "$TREE" "$KIND" "$BIN" "$OUT"
fi

# Inside the wrapper's namespaces; TMPDIR is the fresh scratch directory.
SCRATCH=$TMPDIR
export VEER_PLUGIN_WORKER="$TREE/veer-plugin-worker"
export VEER_TEST_NATIVE_ECHO="$TREE/libnative_echo.so"
export VEER_TEST_PLUGINS_DIR="$TREE/plugins"
export VEER_REQUIRE_NATIVE_PLUGINS=1
chmod +x "$VEER_PLUGIN_WORKER" "$BIN"

log=$OUT/$KIND.log
case "$KIND" in
go)
	pattern=${PLUGIN_ITEST_FILTER:-^($(printf '%s' "$go_tests" | tr ' ' '|'))\$}
	cd "$TREE/internal/app" || exit 1
	env FORWARD_RUN_PLUGIN_INTEGRATION_TEST=1 FORWARD_RUN_PLUGIN_IPV6_PLAN_TEST=1 \
		"$BIN" -test.v -test.run "$pattern" -test.count="${PLUGIN_ITEST_COUNT:-1}" -test.timeout=30m > "$log" 2>&1
	code=$?
	grep -E '^(--- |ok|FAIL|PASS)' "$log" | grep -v '^    ' || true
	;;
rust-root)
	cd "$SCRATCH" || exit 1
	# shellcheck disable=SC2086
	"$BIN" --ignored ${PLUGIN_ITEST_FILTER:-$rust_root} > "$log" 2>&1
	code=$?
	grep -E '^test .* \.\.\. |^test result' "$log" || true
	;;
rust-unit)
	cd "$SCRATCH" || exit 1
	# shellcheck disable=SC2086
	"$BIN" ${PLUGIN_ITEST_FILTER:-} > "$log" 2>&1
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
