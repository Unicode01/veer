#!/bin/sh
# Phase 4b (docs/riir/phase4.md): the Go integration tests that drive a
# daemon from outside (its HTTP API, network namespaces and packets) run
# against a given veer binary, the Go baseline's or the Rust one. The Go
# test binary is only the driver: every daemon it starts is
# FORWARD_PERF_BINARY, the PPPoE black box takes VEER_BINARY.
#
# usage (Linux, root, absolute paths):
#   blackbox_run.sh <tree> <go test binary> <veer> <out dir> <group>...
#
# <tree>: the tree the tests read: its root (a go.mod, or for the patched
#   driver a Cargo.toml), internal/app with the built eBPF objects newer
#   than their sources, plugins/ with the bundled plugins' eBPF objects and
#   native libraries; blackbox_build.sh packs the Go baseline's, a Rust
#   checkout serves as well.
# <go test binary>: GOOS=linux CGO_ENABLED=0 go test -c ./internal/app of
#   the Go baseline (blackbox_build.sh, go_driver_build.sh).
# groups (the FORWARD_RUN_* gates are the ones verify-plugin-release.sh sets):
#   core      the 16 core TC/XDP/IPv6/NAT/session guard/loopback tests of
#             the core-dataplane gate that start a daemon
#   firewall  the 8 firewall system and coexistence tests of the privileged
#             gate and TestFirewallPluginLinuxIntegration (pppoe-server,
#             pppd with /dev/ppp, wg, ethtool)
#   lancore   the two LAN core generated egress NAT tests
#   mutation  the two TC rule mutation tests with an established TCP
#             connection (flow-churn gate)
#   churn     TestDaemonChurnSoak (BLACKBOX_CHURN_RESTART_CYCLES and
#             BLACKBOX_CHURN_LEAK_CYCLES, default 10 and 10 as in the gate)
#   pppoe     plugins/pppoe_client/test-blackbox-linux.sh, the five variants
#             of the privileged gate (needs clang for the plugin object,
#             pppoe-server, pppd with /dev/ppp, iperf3)
#   stability TestDataplanePluginPipelineStability (release gate profile,
#             BLACKBOX_STABILITY_SECONDS, default 120)
#   perf      the release gate's performance tests that start a daemon:
#             TestDataplanePerfMatrix in the TC plugin pairs of
#             run_tc_performance (each profile against a no-plugin baseline,
#             BLACKBOX_PERF_SAMPLES rounds, default 3, of
#             BLACKBOX_PERF_SECONDS, default 6; values in perf-tc.status),
#             then TestFirewallPluginThroughput, TestFirewallPluginSYNFlood
#             and TestFirewallPluginEstablishedFlood with the gate's ratios
#             (BLACKBOX_PERF_TC=0: the firewall tests alone).
#             Needs several cores, iperf3 and nft; the 4-core 1 GB test
#             box runs it (phase5.md §12).
#   forward   phase 5d (docs/riir/phase5.md): absolute forwarding numbers
#             of the daemon, one pass of each scenario in
#             $BLACKBOX_FWD_SCENARIOS (default all): port forward TCP bulk
#             upload (pf-bulk), 1 KiB TCP echo connections (pf-conns),
#             the same through a full-NAT rule (pf-fullnat), UDP 64 B
#             (pf-udp), each in modes userspace, tc and xdp; egress NAT
#             in mode tc, bulk, connections and UDP (nat-bulk, nat-conns,
#             nat-udp). kernel.bpf_stats_enabled is on for the pass (and
#             put back), and `bpftool prog show` is sampled every second
#             into forward-<pass>-<scenario>-bpf.txt. <pass> is the pass's
#             start time, so a group named again adds a round; ab_forward.py
#             summarizes the rounds of two output directories. Same host
#             needs as perf, and bpftool.
# BLACKBOX_RUN=<regexp> replaces a Go group's test pattern (one group);
# BLACKBOX_COUNT=<n> runs each test n times (-test.count).
# BLACKBOX_OBSERVER=<program> starts a debugging observer inside the
# namespace next to the group: <program> <out dir>/<group>-observe <stop
# file>; it should end when the stop file appears (blackbox_observe.py:
# daemon logs, egress NAT state, TC attachments).
#
# Each group runs in its own private network and mount namespace under
# flock /root/.veer-fw.lock (netns_wrap.sh, the wrapper the release gates
# use too): /run/netns on a tmpfs for the tests' named namespaces, sysfs
# mounted again so /sys/class/net shows the private namespace's links (the
# tests and the daemons read it), cgroup2 and a fresh bpffs over
# /sys/fs/bpf (pins never reach the host's), loopback up, and every bridge
# created there gets a fixed MAC as udev would give it on a host
# (bridge_mac_pin.sh; VEER_TEST_PIN_BRIDGE_MAC=0 turns it off). The tests
# set ip_forward themselves, inside that namespace. The host's network is
# not touched.
#
# Output: <out dir>/<group>.log (the -test.v output, or each PPPoE
# variant's output in <out dir>/pppoe-<variant>.log) and
# <out dir>/<group>.status (exit codes); blackbox_compare.py compares two
# output directories.
set -u
TREE=$1
TEST_BIN=$2
VEER=$3
OUT=$4
shift 4

core_tests='TestTCKernelIPv6Integration TestTCKernelIPv6RangeIntegration TestXDPKernelIPv4FullNATIntegration TestXDPKernelIPv4FullNATTransparentCoexists TestXDPKernelIPv4FullNATToggleDisableReenableRestoresConnectivity TestXDPKernelIPv4FullNATDeleteRecreateRestoresConnectivity TestXDPKernelIPv6Integration TestTCKernelTransparentRejectsACKOnlyNewSession TestXDPKernelTransparentRejectsACKOnlyNewSession TestEgressNATTCIntegration TestEgressNATTCSubsetOverridesIntegration TestEgressNATXDPIntegration TestEgressNATUDPMappingRespectsNATType TestEgressNATKernelWildcardForwardCoexists TestEgressNATTCPathMTUAndFragments TestLoopbackAccessMatrix'
firewall_tests='TestFirewallSystemPortForwardAllowlist TestFirewallSystemFlowCacheUnaffected TestFirewallSystemXDPEnginePinning TestFirewallSystemDisableDetaches TestFirewallSystemBrokenObjectFailsOpen TestFirewallSystemConnectionTracking TestFirewallCoexistVPNCore TestFirewallCoexistPPPoE TestFirewallPluginLinuxIntegration'
lancore_tests='TestPluginLANCoreGeneratedEgressNATTCIntegration TestPluginLANCoreResolvesWANCoreEgressNATTCIntegration'
mutation_tests='TestTCKernelRuleMutationEstablishedTCPConnection TestTCKernelRuleMutationBridgeMemberChurnKeepsEstablishedTCPConnection'

if [ "${BLACKBOX_INNER:-}" != 1 ]; then
	mkdir -p "$OUT"
	status=0
	for group in "$@"; do
		start=$(date +%s)
		sh "$(cd "$(dirname "$0")" && pwd)/netns_wrap.sh" --tag blackbox --pin-bridges --no-host-state -- \
			env BLACKBOX_INNER=1 sh "$0" "$TREE" "$TEST_BIN" "$VEER" "$OUT" "$group"
		code=$?
		echo "group $group: exit $code after $(( $(date +%s) - start )) s"
		[ "$code" = 0 ] || status=1
	done
	exit $status
fi

# Inside the wrapper's namespaces.
group=$1
STOP=/dev/shm/blackbox-observe-stop-$$
cleanup() {
	touch "$STOP"
	[ -z "${observer_pid:-}" ] || wait "$observer_pid" 2>/dev/null
	rm -f "$STOP"
}
trap cleanup EXIT
observer_pid=
if [ -n "${BLACKBOX_OBSERVER:-}" ]; then
	$BLACKBOX_OBSERVER "$OUT/$group-observe" "$STOP" > /dev/null 2>&1 &
	observer_pid=$!
fi

export FORWARD_PERF_BINARY="$VEER"
export TMPDIR="${BLACKBOX_TMPDIR:-/tmp}"
cd "$TREE/internal/app" || exit 1
# Go wants the embedded objects newer than their sources; an unpacked
# tree may have them in any order.
touch "$TREE"/internal/app/ebpf/*.o

pattern() { # default test list
	if [ -n "${BLACKBOX_RUN:-}" ]; then printf '%s' "$BLACKBOX_RUN"; else printf '^(%s)$' "$(printf '%s' "$1" | tr ' ' '|')"; fi
}
run_go() { # log, timeout, test list, env...
	log=$1 timeout=$2 list=$3
	shift 3
	env "$@" "$TEST_BIN" -test.v -test.run "$(pattern "$list")" -test.count="${BLACKBOX_COUNT:-1}" -test.timeout="$timeout" > "$OUT/$log.log" 2>&1
	code=$?
	echo "$log $code" > "$OUT/$log.status"
	grep -E '^(--- |ok|FAIL|PASS)' "$OUT/$log.log" | grep -v '^    ' || true
	return $code
}

case "$group" in
core)
	run_go core 20m "$core_tests" FORWARD_RUN_KERNEL_LOAD_SMOKE=1 FORWARD_RUN_TC_IPV6_TEST=1 \
		FORWARD_RUN_XDP_FULLNAT_TEST=1 FORWARD_RUN_XDP_IPV6_TEST=1 \
		FORWARD_RUN_TCP_SESSION_GUARD_TEST=1 FORWARD_RUN_EGRESS_NAT_TEST=1 \
		FORWARD_RUN_EGRESS_NAT_XDP_TEST=1
	;;
firewall)
	[ -e /dev/ppp ] || echo "warning: no /dev/ppp, TestFirewallCoexistPPPoE will fail"
	run_go firewall 15m "$firewall_tests" FORWARD_RUN_PLUGIN_INTEGRATION_TEST=1 FORWARD_RUN_PLUGIN_DATAPLANE_TEST=1
	;;
lancore)
	run_go lancore 10m "$lancore_tests" FORWARD_RUN_EGRESS_NAT_TEST=1 FORWARD_RUN_PLUGIN_INTEGRATION_TEST=1
	;;
mutation)
	run_go mutation 10m "$mutation_tests" FORWARD_RUN_TC_RULE_MUTATION_TEST=1
	;;
churn)
	run_go churn 30m TestDaemonChurnSoak FORWARD_RUN_CHURN_SOAK_TEST=1 \
		FORWARD_CHURN_SOAK_RESTART_CYCLES="${BLACKBOX_CHURN_RESTART_CYCLES:-10}" \
		FORWARD_CHURN_SOAK_LEAK_CYCLES="${BLACKBOX_CHURN_LEAK_CYCLES:-10}"
	;;
stability)
	run_go stability 20m TestDataplanePluginPipelineStability FORWARD_RUN_PLUGIN_STABILITY_TEST=1 \
		FORWARD_PLUGIN_STABILITY_SECONDS="${BLACKBOX_STABILITY_SECONDS:-120}" \
		FORWARD_PLUGIN_STABILITY_LONG_CONNECTIONS=64 FORWARD_PLUGIN_STABILITY_LONG_ACTIVE=16 \
		FORWARD_PLUGIN_STABILITY_NEW_CONNECTIONS=32 FORWARD_PLUGIN_STABILITY_NEW_CONCURRENCY=8 \
		FORWARD_PLUGIN_STABILITY_NEW_INTERVAL_MS=500 FORWARD_PERF_BYTES_PER_CONN=1048576 \
		FORWARD_PERF_WARMUP_BYTES_PER_CONN=65536 FORWARD_PERF_IO_CHUNK_BYTES=16384
	;;
perf)
	samples=${BLACKBOX_PERF_SAMPLES:-3}
	seconds=${BLACKBOX_PERF_SECONDS:-6}
	: > "$OUT/perf-tc.status"
	: > "$OUT/perf-tc.log"
	status=0
	round=1
	while [ "${BLACKBOX_PERF_TC:-1}" = 1 ] && [ "$round" -le "$samples" ]; do
		for pair in "enabled 1 0 noop" "noop 1 1 noop" "observer 1 1 observer" "firewall 1 1 firewall" "noop2 1 2 noop" "noop4 1 4 noop" "noop8 1 8 noop"; do
			set -- $pair
			for side in baseline profile; do
				if [ "$side" = baseline ]; then plugins=0 count=0 workload=noop; else plugins=$2 count=$3 workload=$4; fi
				pipeline=0
				[ "$count" -gt 0 ] && pipeline=1
				env FORWARD_RUN_PERF_TEST=1 FORWARD_PERF_PLUGIN_SOURCE_DIR="$TREE/plugins/packet_observer" \
					FORWARD_PERF_MODES=tc FORWARD_PERF_PROTOCOL=tcp FORWARD_PERF_TCP_MODE=echo \
					FORWARD_PERF_CONNECTIONS=64 FORWARD_PERF_CONCURRENCY=16 FORWARD_PERF_BYTES_PER_CONN=1048576 \
					FORWARD_PERF_IO_CHUNK_BYTES=16384 FORWARD_PERF_WARMUP_CONNECTIONS=8 \
					FORWARD_PERF_WARMUP_BYTES_PER_CONN=65536 FORWARD_PERF_STEADY_SECONDS="$seconds" \
					FORWARD_PERF_PLUGINS_ENABLED="$plugins" FORWARD_PERF_PLUGIN_PIPELINE="$pipeline" \
					FORWARD_PERF_PLUGIN_PIPELINE_COUNT="$count" FORWARD_PERF_PLUGIN_WORKLOAD="$workload" \
					"$TEST_BIN" -test.v -test.run '^TestDataplanePerfMatrix$' -test.count=1 -test.timeout=10m > "$OUT/perf-sample.log" 2>&1 || status=1
				cat "$OUT/perf-sample.log" >> "$OUT/perf-tc.log"
				value=$(sed -n 's/.*tc payload=\([0-9][0-9.]*\) MiB\/s.*/\1/p' "$OUT/perf-sample.log" | tail -n 1)
				echo "tc $1 $side $round ${value:-none}" >> "$OUT/perf-tc.status"
				echo "tc $1 $side round $round: ${value:-none} MiB/s"
			done
		done
		round=$((round + 1))
	done
	rm -f "$OUT/perf-sample.log"
	fw="$TREE/plugins/firewall"
	run_go perf-firewall 60m TestFirewallPluginThroughput VEER_RUN_FIREWALL_PERF=1 VEER_FIREWALL_PERF_PLUGIN_DIR="$fw" \
		VEER_FIREWALL_PERF_ROUNDS="$samples" VEER_FIREWALL_PERF_SECONDS="$seconds" \
		VEER_FIREWALL_PERF_MIN_RATIOS="udp_native_unprotected=0.95,udp_native_protected=0.93,tcp_native_unprotected_vs_noop=0.88,tcp_native_protected_vs_noop=0.88,tcp_tc_unprotected=0.85,udp_tc_unprotected=0.93,tcp_generic_unprotected=0.45" || status=1
	run_go perf-synflood 30m TestFirewallPluginSYNFlood VEER_RUN_FIREWALL_PERF=1 VEER_FIREWALL_PERF_PLUGIN_DIR="$fw" \
		VEER_FIREWALL_PERF_ROUNDS="$samples" || status=1
	run_go perf-ctflood 30m TestFirewallPluginEstablishedFlood VEER_RUN_FIREWALL_PERF=1 VEER_FIREWALL_PERF_PLUGIN_DIR="$fw" \
		VEER_FIREWALL_PERF_ROUNDS="$samples" || status=1
	exit $status
	;;
forward)
	pass=$(date +%Y%m%d-%H%M%S)
	old_stats=$(sysctl -n kernel.bpf_stats_enabled)
	sysctl -qw kernel.bpf_stats_enabled=1 || echo "warning: kernel.bpf_stats_enabled not set, no BPF times"
	stop=/dev/shm/blackbox-fwd-stop-$$
	status=0
	for sc in ${BLACKBOX_FWD_SCENARIOS:-pf-bulk pf-conns pf-fullnat pf-udp nat-bulk nat-conns nat-udp}; do
		pf="TestDataplanePerfMatrix FORWARD_RUN_PERF_TEST=1 FORWARD_PERF_MODES=userspace,tc,xdp"
		nat="TestEgressNATPerfMatrix FORWARD_RUN_EGRESS_NAT_PERF_TEST=1 FORWARD_EGRESS_NAT_PERF_MODES=tc"
		# 100000 connections: about 10 s at the TC rate, long enough for
		# the BPF samples.
		conns="FORWARD_PERF_PROTOCOL=tcp FORWARD_PERF_TCP_MODE=echo FORWARD_PERF_BYTES_PER_CONN=1024 FORWARD_PERF_CONNECTIONS=100000"
		case $sc in
		# Bulk: 16 GiB (port forward) and 8 GiB (egress NAT) a mode, so a
		# rate is several seconds long; the test's defaults are 4 and 2.
		pf-bulk) set -- $pf FORWARD_PERF_PROTOCOL=tcp FORWARD_PERF_TCP_MODE=upload FORWARD_PERF_BYTES_PER_CONN=1073741824 ;;
		pf-conns) set -- $pf $conns ;;
		pf-fullnat) set -- $pf $conns FORWARD_PERF_FULLNAT=1 ;;
		pf-udp) set -- $pf FORWARD_PERF_PROTOCOL=udp ;;
		nat-bulk) set -- $nat FORWARD_PERF_PROTOCOL=tcp FORWARD_PERF_TCP_MODE=upload FORWARD_PERF_BYTES_PER_CONN=134217728 ;;
		nat-conns) set -- $nat $conns ;;
		nat-udp) set -- $nat FORWARD_PERF_PROTOCOL=udp ;;
		*) echo "unknown forward scenario $sc" >&2; status=1; continue ;;
		esac
		tests=$1
		shift
		rm -f "$stop"
		(
			while [ ! -f "$stop" ]; do
				echo "t $(date +%s.%N)"
				bpftool prog show 2>/dev/null | grep run_cnt
				sleep 1
			done
		) > "$OUT/forward-$pass-$sc-bpf.txt" &
		sampler=$!
		run_go "forward-$pass-$sc" 30m "$tests" "$@" || status=1
		touch "$stop"
		wait "$sampler"
		rm -f "$stop"
	done
	sysctl -qw kernel.bpf_stats_enabled="$old_stats"
	exit $status
	;;
pppoe)
	[ -e /dev/ppp ] || echo "warning: no /dev/ppp, pppoe-server's pppd will fail"
	blackbox="$TREE/plugins/pppoe_client/test-blackbox-linux.sh"
	: > "$OUT/pppoe.status"
	status=0
	# The script would start Veer as a transient systemd service, which runs
	# in the host's namespaces: VEER_PPPOE_BLACKBOX_SYSTEMD=0 keeps it here.
	for variant in plain flowcache ipv6 timerfence autoredial; do
		case $variant in
		plain) set -- VEER_PPPOE_BLACKBOX_SECONDS=8 ;;
		flowcache) set -- VEER_PPPOE_BLACKBOX_SECONDS=4 VEER_PPPOE_BLACKBOX_FLOW_CACHE=1 ;;
		ipv6) set -- VEER_PPPOE_BLACKBOX_SECONDS=4 VEER_PPPOE_BLACKBOX_TEST_IPV6=1 ;;
		timerfence) set -- VEER_PPPOE_BLACKBOX_RUN_IPERF=0 VEER_PPPOE_BLACKBOX_TEST_TIMER_FENCE=1 ;;
		autoredial) set -- VEER_PPPOE_BLACKBOX_RUN_IPERF=0 VEER_PPPOE_BLACKBOX_TEST_AUTO_REDIAL=1 ;;
		esac
		start=$(date +%s%N)
		# The daemon keeps its runtime state next to its binary unless told
		# otherwise; one directory per daemon under test, shared by the
		# variants as CI's single binary shares it.
		env VEER_BINARY="$VEER" VEER_PPPOE_BLACKBOX_SYSTEMD=0 VEER_RUNTIME_STATE_DIR="$OUT/pppoe-kernel-state" "$@" sh "$blackbox" > "$OUT/pppoe-$variant.log" 2>&1
		code=$?
		ms=$(( ($(date +%s%N) - start) / 1000000 ))
		echo "pppoe-$variant $code $ms" >> "$OUT/pppoe.status"
		echo "pppoe $variant: exit $code after $ms ms"
		[ "$code" = 0 ] || status=1
	done
	rm -rf "$OUT/pppoe-kernel-state"
	exit $status
	;;
*)
	echo "unknown group $group" >&2
	exit 2
	;;
esac
