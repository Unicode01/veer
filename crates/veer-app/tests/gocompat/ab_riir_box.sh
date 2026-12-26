#!/bin/sh
# Test-box side of the phase 5 Go/Rust A/B (docs/riir/phase5.md §6 and §7;
# Linux, root). Holds /root/.veer-fw.lock for the whole run, unpacks the two
# release packages, the plugin bundle and the optional sing-box core into
# /var/tmp/veer-ab-<pid> (5b modes: /var/tmp/veer-5b-<pid>), and then:
#   rounds     builds the shared install once (ab_riir.py prepare), runs N
#              rounds alternating the versions, prints the summary;
#   handover   builds the shared install once, runs one hot restart per
#              FROM:TO pair (ab_riir.py handover), prints handover-summary;
#   rehearsal  the release upgrade rehearsal (ab_riir.py rehearsal):
#              old release -> the candidate -> old release -> the
#              candidate with bootstrap.sh;
#   apidump    5e: builds the shared install once, then one ab_riir.py
#              apidump per version in [versions] (default "go rust go
#              rust": tags go-1 rust-1 go-2 rust-2), and ab_apicompare.py
#              over them (apicompare.md/.json in the results);
#   soak       5e part 2: builds the shared install once, then one
#              ab_riir.py soak per version in [versions] (default "go
#              rust"; AB_SOAK_S, default 3600 s, each), and soak-summary;
#   churn      5e part 2: TestDaemonChurnSoak through blackbox_run.sh's
#              churn group (the Go driver, FORWARD_PERF_BINARY = each
#              version's veer) per version in [versions] (default "go rust
#              go rust"), AB_CHURN_RESTART_CYCLES and AB_CHURN_LEAK_CYCLES
#              (default 30 and 30), with churn_soak_sampler.py as the
#              group's observer; then the sampler's summary table;
#   forward    5d on this host: AB_FWD_ROUNDS (default 3) rounds of
#              blackbox_run.sh's forward group, the versions alternating
#              within a round ([versions], default "go rust"), scenarios
#              AB_FWD_SCENARIOS (blackbox_run.sh's default: all), then
#              ab_forward.py of the first version against the second
#              (forward-summary.md); the same driver and tree as churn;
# each wrapped run in its own netns_wrap.sh namespaces; then it cleans up.
#
# usage: ab_riir_box.sh <stage dir> <rounds> [versions]
#        ab_riir_box.sh <stage dir> handover [pairs]
#        ab_riir_box.sh <stage dir> rehearsal
#        ab_riir_box.sh <stage dir> probe [versions]   (ab_riir.py probe-api)
#        ab_riir_box.sh <stage dir> apidump [versions]
#        ab_riir_box.sh <stage dir> soak [versions]
#        ab_riir_box.sh <stage dir> churn [versions]
#        ab_riir_box.sh <stage dir> forward [versions]
#   <stage dir>  veer-go.tar.gz and veer-rust.tar.gz (release packages:
#                veer-linux-amd64/veer-linux-amd64 inside), plugins.tgz
#                (plugins/<id>/... of firewall, wan_core, lan_core,
#                vpn_core), optionally sing-box.tar.gz (the pinned
#                sing-box 1.14.4 release of scripts/verify-vpn-cores.sh,
#                SHA-256 checked); ab_riir.py, ab_state.py and
#                netns_wrap.sh next to this script. The rehearsal also
#                needs veer-v042.tar.gz with sha256sums-v042.txt (the
#                v0.4.2 GitHub release assets) and sha256sums-rust.txt
#                (the candidate's, for veer-rust.tar.gz), bootstrap-v042.sh
#                (git show v0.4.2:bootstrap.sh) and bootstrap.sh (the
#                candidate's); veer-go.tar.gz is not used there. churn
#                needs driver.test.gz (go_driver_build.sh), churn-tree.tgz
#                (a go.mod, or Cargo.toml for the patched driver, and
#                internal/app/ebpf with the sources and built objects: the
#                test finds the tree by them and checks the objects) and,
#                next to this script,
#                blackbox_run.sh, bridge_mac_pin.sh and
#                churn_soak_sampler.py; it does not use the plugins.
#                forward needs the same driver and tree, and
#                blackbox_run.sh, bridge_mac_pin.sh, netns_wrap.sh and
#                ab_forward.py next to this script, and bpftool
#   <rounds>     rounds of each version
#   [versions]   default "go rust" (the order within a round)
#   [pairs]      default "go:go rust:rust go:rust rust:go"
# environment: AB_IDLE, AB_SETTLE, AB_FLAPS, AB_EXITS, AB_API_N, AB_ACTION_N,
#   AB_APPLY_N, AB_RECONCILE_N, AB_LOAD_RATE, AB_SELF_CONVERGE,
#   AB_PREPARE_VERSION, AB_HO_SETTLE, AB_HO_AFTER, AB_HO_COUNT,
#   AB_HO_STOP_POST, AB_HO_MID, AB_HO_KILL,
#   AB_DUMP_SETTLE, AB_UI_WAIT, AB_UI_TAGS, AB_SOAK_* (see ab_riir.py),
#   AB_CHURN_RESTART_CYCLES, AB_CHURN_LEAK_CYCLES; AB_NO_SINGBOX=1
#   leaves the sing-box exit (and with it the process keeper) out even when
#   its archive is staged. apidump also needs ab_apicompare.py and
#   startup_driver.py next to this script; with AB_UI_WAIT > 0 it offers the
#   WebUI of the runs in AB_UI_TAGS through <stage dir>/ui-ready-<run>.
# Results: <stage dir>/results-<date>.tgz (run JSONs, daemon logs, state
# snapshots, summaries; the rehearsal's bootstrap/deploy output and shim
# log); the progress goes to stdout.
#
# The host's links, default routes (gateway masked), rules and named
# namespaces are compared before and after every wrapper run and at the
# end; /tmp/veer-*, /var/tmp/veer-* and /dev/shm/bpffs-* entries the run
# creates are removed, and no veer, plugin worker, keeper, sing-box or
# iperf3 process may be left.
set -u
SINGBOX_TGZ_SHA256=699a1b510aa4396b2176d32d1181920399ebf1e267835da6f3b598d0f7c24968
if [ "${AB_INNER:-}" != 1 ]; then
	[ "$(id -u)" = 0 ] || { echo "ab_riir_box.sh: needs root" >&2; exit 2; }
	exec env AB_INNER=1 flock /root/.veer-fw.lock sh "$0" "$@"
fi
STAGE=$(cd "$1" && pwd)
MODE=rounds
ROUNDS=$2
VERSIONS=${3:-go rust}
W=/var/tmp/veer-ab-$$
case "$2" in
handover) MODE=handover; ROUNDS=0; PAIRS=${3:-go:go rust:rust go:rust rust:go}; VERSIONS="go rust"; W=/var/tmp/veer-5b-$$ ;;
probe) MODE=probe; ROUNDS=0; VERSIONS=${3:-go rust} ;;
apidump) MODE=apidump; ROUNDS=0; VERSIONS=${3:-go rust go rust} ;;
soak) MODE=soak; ROUNDS=0; VERSIONS=${3:-go rust} ;;
churn) MODE=churn; ROUNDS=0; VERSIONS=${3:-go rust go rust} ;;
forward) MODE=forward; ROUNDS=0; VERSIONS=${3:-go rust} ;;
rehearsal) MODE=rehearsal; ROUNDS=0; VERSIONS=""; W=/var/tmp/veer-5b-$$ ;;
esac
HERE=$(cd "$(dirname "$0")" && pwd)
STAMP=$(date +%Y%m%d-%H%M%S)
OUT=$STAGE/results-$STAMP
mkdir -p "$OUT"

host_state() {
	echo "links=[$(ip -br link | awk '{print $1}' | tr '\n' ' ')] default=[$(ip route show default | sed 's/\(via\|src\) [^ ]*/\1 <addr>/g' | tr '\n' ' ')] rules=[$(ip rule | sed 's/[0-9a-f.:]*\/[0-9]*/<net>/g' | tr '\n' ';')] netns=[$(ip netns list | tr '\n' ' ')]"
}
# Stage directories (*-stage) are not run state: another runner may stage
# its inputs while this one holds the lock, so they are never leftovers.
leftover_entries() {
	ls -d /tmp/veer-* /var/tmp/veer-* /dev/shm/bpffs-* 2>/dev/null | grep -v -e "^$STAGE\$" -e '-stage$' | sort
}
leftover_processes() {
	pgrep -fa '[v]eer-plugin-worker|[v]eer-process-keeper|/[i]nstall/veer --config|/[o]pt/veer/veer|[s]ing-box/sing-box run|^[i]perf3 |^[s]ocat UNIX-LISTEN:/var/tmp/veer-|/[f]wenat-[^ ]*/forward --config|[d]river\.test -test\.|/[f]orward-perf --config' | grep -v "ab_riir_box" || true
}

HOST0=$(host_state)
ENTRIES0=$(leftover_entries)
case $MODE in
rounds) echo "== $(date +%T) ab_riir_box: $ROUNDS round(s) of [$VERSIONS] in $W" ;;
probe) echo "== $(date +%T) ab_riir_box: traced API probe of [$VERSIONS] in $W" ;;
apidump) echo "== $(date +%T) ab_riir_box: API/CLI dumps of [$VERSIONS] in $W (WebUI wait ${AB_UI_WAIT:-0} s for ${AB_UI_TAGS:-go-1 rust-1})" ;;
soak) echo "== $(date +%T) ab_riir_box: soaks of [$VERSIONS], ${AB_SOAK_S:-3600} s each, in $W" ;;
churn) echo "== $(date +%T) ab_riir_box: TestDaemonChurnSoak ${AB_CHURN_RESTART_CYCLES:-30}/${AB_CHURN_LEAK_CYCLES:-30} cycles of [$VERSIONS] in $W" ;;
forward) echo "== $(date +%T) ab_riir_box: ${AB_FWD_ROUNDS:-3} forward round(s) of [$VERSIONS] in $W" ;;
handover) echo "== $(date +%T) ab_riir_box: hand-overs [$PAIRS] in $W" ;;
rehearsal) echo "== $(date +%T) ab_riir_box: release upgrade rehearsal in $W" ;;
esac
echo "host before: $HOST0"
[ -z "$(leftover_processes)" ] || { echo "refusing to run: Veer A/B processes already running:"; leftover_processes; exit 1; }
if systemctl list-units --all --no-legend 'veer-ab-*' | grep -q .; then
	echo "refusing to run: veer-ab-* units exist:"; systemctl list-units --all --no-legend 'veer-ab-*'; exit 1
fi

FAILED=0
HOST_CHANGED=0
# On every exit: stop what is left, keep the results, remove the work
# directory and new leftovers, compare the host's state with the start.
finish() {
	code=$?
	[ "$code" = 0 ] || FAILED=1
	for u in $(systemctl list-units --all --no-legend --plain 'veer-ab-*' | awk '{print $1}'); do
		echo "stopping leftover unit $u"; systemctl stop "$u"; systemctl reset-failed "$u" 2>/dev/null; FAILED=1
	done
	left=$(leftover_processes)
	if [ -n "$left" ]; then
		echo "LEFT PROCESSES (killed):"; echo "$left"; FAILED=1
		echo "$left" | awk '{print $1}' | xargs -r kill -KILL
	fi
	[ -d "$W/results" ] && cp -a "$W/results/." "$OUT/"
	rm -rf "$W"
	rm -f "$STAGE"/ui-ready-* "$STAGE"/ui-done-*
	for e in $(leftover_entries); do
		case " $(echo $ENTRIES0) " in *" $e "*) ;; *) echo "removing leftover $e"; umount "$e" 2>/dev/null; rm -rf "$e"; FAILED=1 ;; esac
	done
	HOST1=$(host_state)
	echo "host after: $HOST1"
	if [ "$HOST0" != "$HOST1" ] || [ "$HOST_CHANGED" = 1 ]; then echo "HOST STATE CHANGED"; FAILED=1; else echo "host state unchanged"; fi
	(cd "$STAGE" && tar -czf "results-$STAMP.tgz" "results-$STAMP" && rm -rf "results-$STAMP")
	echo "== $(date +%T) done, failed=$FAILED"
	exit $FAILED
}
trap finish EXIT
trap 'exit 130' INT TERM

fail() { echo "ab_riir_box: $*"; exit 1; }
mkdir -p "$W/bin" "$W/results"
df -h / /var/tmp /dev/shm | sed 's/^/  /'
NEEDED=
case $MODE in rehearsal|churn|forward) ;; *) NEEDED=${AB_PREPARE_VERSION:-go} ;; esac
for v in go rust; do
	# The versions run, and the one prepare builds the install with.
	case " $VERSIONS $NEEDED " in *" $v "*) ;; *) continue ;; esac
	[ -f "$STAGE/veer-$v.tar.gz" ] || fail "missing $STAGE/veer-$v.tar.gz"
	mkdir -p "$W/pkg-$v" "$W/bin/$v"
	tar --no-same-owner -xzf "$STAGE/veer-$v.tar.gz" -C "$W/pkg-$v" || fail "unpack veer-$v.tar.gz"
	mv "$W/pkg-$v"/veer-linux-amd64/veer-linux-amd64 "$W/bin/$v/veer" || fail "no binary in veer-$v.tar.gz"
	rm -rf "$W/pkg-$v"
	chmod 755 "$W/bin/$v/veer"
	echo "$v: $("$W/bin/$v/veer" version | head -1) ($(stat -c %s "$W/bin/$v/veer") bytes)"
done
if [ "$MODE" != churn ] && [ "$MODE" != forward ]; then
	tar --no-same-owner -xzf "$STAGE/plugins.tgz" -C "$W" || fail "unpack plugins.tgz"
	chmod -R go-w "$W/plugins"
	for p in firewall wan_core lan_core vpn_core; do
		[ -f "$W/plugins/$p/plugin.json" ] || fail "plugin bundle has no $p"
		echo "plugin $p $(sed -n 's/^  "version": "\(.*\)",/\1/p' "$W/plugins/$p/plugin.json")"
	done
fi
SINGBOX=
if [ -f "$STAGE/sing-box.tar.gz" ] && [ "${AB_NO_SINGBOX:-}" != 1 ] && [ "$MODE" != churn ] && [ "$MODE" != forward ]; then
	echo "$SINGBOX_TGZ_SHA256  $STAGE/sing-box.tar.gz" | sha256sum -c - >/dev/null || fail "sing-box.tar.gz: SHA-256 mismatch"
	mkdir -p "$W/sing-box"
	tar --no-same-owner -xzf "$STAGE/sing-box.tar.gz" -C "$W/sing-box" --strip-components=1 sing-box-1.14.4-linux-amd64/sing-box \
		|| fail "unpack sing-box.tar.gz"
	chmod 755 "$W/sing-box/sing-box"
	SINGBOX=$W/sing-box/sing-box
	echo "sing-box: $("$SINGBOX" version | head -1)"
fi
if [ "$MODE" = rehearsal ]; then
	# The two release mirrors bootstrap.sh downloads from (file://), each
	# checked against its sha256sums.txt here as bootstrap.sh does again.
	for r in v042 rust; do
		mkdir -p "$W/rel-$r"
		[ -f "$STAGE/sha256sums-$r.txt" ] || fail "missing $STAGE/sha256sums-$r.txt"
		[ -f "$STAGE/veer-$r.tar.gz" ] || fail "missing $STAGE/veer-$r.tar.gz"
		cp "$STAGE/sha256sums-$r.txt" "$W/rel-$r/sha256sums.txt"
		ln "$STAGE/veer-$r.tar.gz" "$W/rel-$r/veer-linux-amd64.tar.gz" 2>/dev/null \
			|| cp "$STAGE/veer-$r.tar.gz" "$W/rel-$r/veer-linux-amd64.tar.gz"
		(cd "$W/rel-$r" && grep ' veer-linux-amd64.tar.gz$' sha256sums.txt | sha256sum -c -) || fail "veer-$r.tar.gz: SHA-256 mismatch"
		echo "$r: $(tar -xzOf "$W/rel-$r/veer-linux-amd64.tar.gz" veer-linux-amd64/VERSION)"
	done
	for f in bootstrap-v042.sh bootstrap.sh; do
		[ -f "$STAGE/$f" ] || fail "missing $STAGE/$f"
		cp "$STAGE/$f" "$W/$f"
	done
fi
cp "$HERE/ab_riir.py" "$HERE/ab_state.py" "$W/"
if [ "$MODE" = apidump ]; then
	cp "$HERE/ab_apicompare.py" "$HERE/startup_driver.py" "$W/" || fail "apidump needs ab_apicompare.py and startup_driver.py"
	command -v tcpdump >/dev/null || apt-get install -y -q tcpdump >/dev/null || fail "tcpdump missing"
	command -v socat >/dev/null || [ "${AB_UI_WAIT:-0}" = 0 ] || apt-get install -y -q socat >/dev/null || fail "socat missing"
fi
lsmod | grep -q '^veer_kfuncs' && echo "veer_kfuncs module: loaded" || echo "veer_kfuncs module: not loaded"
df -h /var/tmp | tail -1 | sed 's/^/  /'
free -m | sed 's/^/  /'

export AB_DIR="$W" AB_SINGBOX="$SINGBOX" AB_STAGE="$STAGE"
# One run inside the wrapper (the lock is already held), host state compared.
wrapped() { # tag args...
	tag=$1; shift
	before=$(host_state)
	VEER_TEST_LOCK= sh "$HERE/netns_wrap.sh" --no-host-state --tag "$tag" -- python3 -I "$W/ab_riir.py" "$@"
	code=$?
	after=$(host_state)
	if [ "$before" != "$after" ]; then
		echo "HOST STATE CHANGED by $tag:"; echo "  before: $before"; echo "  after:  $after"; HOST_CHANGED=1
	fi
	return $code
}
if [ "$MODE" = churn ]; then
	# The Go driver runs TestDaemonChurnSoak against each version's veer in
	# blackbox_run.sh's namespace wrapper (no second lock: this runner holds
	# it), the sampler as the group's observer.
	for f in blackbox_run.sh bridge_mac_pin.sh churn_soak_sampler.py; do
		[ -f "$HERE/$f" ] || fail "churn needs $f next to this script"
	done
	gunzip -c "$STAGE/driver.test.gz" > "$W/driver.test" && chmod 755 "$W/driver.test" || fail "unpack driver.test.gz"
	mkdir -p "$W/tree" && tar --no-same-owner -xzf "$STAGE/churn-tree.tgz" -C "$W/tree" || fail "unpack churn-tree.tgz"
	echo "driver: sha256 $(sha256sum "$W/driver.test" | cut -c1-16) ($(stat -c %s "$W/driver.test") bytes)"
	for v in $VERSIONS; do
		eval "n=\$((\${count_$v:-0} + 1)); count_$v=\$n"
		echo "== $(date +%T) churn $v-$n"
		before=$(host_state)
		tmp0=$(ls -d /tmp/fwenat-* 2>/dev/null | tr '\n' ' ')
		# AB_HEAP_STATS=1: a veer built with --features heap-stats writes its
		# live heap counts there (veer_sys::alloc::heap_stats).
		if [ "${AB_HEAP_STATS:-}" = 1 ]; then
			export VEER_HEAP_STATS_DIR="$W/results/churn-$v-$n/heap"
			mkdir -p "$VEER_HEAP_STATS_DIR"
		fi
		VEER_TEST_LOCK= BLACKBOX_OBSERVER="python3 -I $HERE/churn_soak_sampler.py" \
			BLACKBOX_CHURN_RESTART_CYCLES="${AB_CHURN_RESTART_CYCLES:-30}" BLACKBOX_CHURN_LEAK_CYCLES="${AB_CHURN_LEAK_CYCLES:-30}" \
			sh "$HERE/blackbox_run.sh" "$W/tree" "$W/driver.test" "$W/bin/$v/veer" "$W/results/churn-$v-$n" churn \
			|| { echo "churn $v-$n failed"; FAILED=1; }
		unset VEER_HEAP_STATS_DIR
		after=$(host_state)
		if [ "$before" != "$after" ]; then
			echo "HOST STATE CHANGED by churn $v-$n:"; echo "  before: $before"; echo "  after:  $after"; HOST_CHANGED=1
		fi
		tmp1=$(ls -d /tmp/fwenat-* 2>/dev/null | tr '\n' ' ')
		[ "$tmp0" = "$tmp1" ] || { echo "churn $v-$n left in /tmp: $tmp1"; FAILED=1; }
		grep -E '^(=== RUN|--- |ok|FAIL|PASS)|baseline:|after [0-9]+ cycles:|poller:|shut down for a hot restart' \
			"$W/results/churn-$v-$n/churn.log" | sed 's/^/  /'
		sleep 10
	done
	echo "== $(date +%T) churn summary"
	python3 -I "$HERE/churn_soak_sampler.py" summary "$W/results" || FAILED=1
	exit $FAILED
fi
if [ "$MODE" = forward ]; then
	# Rounds of blackbox_run.sh's forward group, the versions alternating;
	# each version's passes go to one output directory (a pass per round).
	for f in blackbox_run.sh bridge_mac_pin.sh netns_wrap.sh ab_forward.py; do
		[ -f "$HERE/$f" ] || fail "forward needs $f next to this script"
	done
	command -v bpftool > /dev/null || fail "forward needs bpftool"
	gunzip -c "$STAGE/driver.test.gz" > "$W/driver.test" && chmod 755 "$W/driver.test" || fail "unpack driver.test.gz"
	mkdir -p "$W/tree" && tar --no-same-owner -xzf "$STAGE/churn-tree.tgz" -C "$W/tree" || fail "unpack churn-tree.tgz"
	echo "driver: sha256 $(sha256sum "$W/driver.test" | cut -c1-16) ($(stat -c %s "$W/driver.test") bytes)"
	r=1
	while [ "$r" -le "${AB_FWD_ROUNDS:-3}" ]; do
		for v in $VERSIONS; do
			echo "== $(date +%T) forward round $r $v"
			before=$(host_state)
			VEER_TEST_LOCK= BLACKBOX_FWD_SCENARIOS="${AB_FWD_SCENARIOS:-}" \
				sh "$HERE/blackbox_run.sh" "$W/tree" "$W/driver.test" "$W/bin/$v/veer" "$W/results/forward-$v" forward \
				|| { echo "forward round $r $v failed"; FAILED=1; }
			after=$(host_state)
			if [ "$before" != "$after" ]; then
				echo "HOST STATE CHANGED by forward round $r $v:"; echo "  before: $before"; echo "  after:  $after"; HOST_CHANGED=1
			fi
			grep -h -E '^\s*\S+\.go:[0-9]+: \S+ payload=|^(--- |ok|FAIL)' "$W/results/forward-$v"/forward-*.log 2>/dev/null \
				| tail -n 30 | sed 's/^ */  /' > "$W/last-forward.txt"
			sed -n '1,30p' "$W/last-forward.txt"
			sleep 10
		done
		r=$((r + 1))
	done
	set -- $VERSIONS
	echo "== $(date +%T) forward summary"
	python3 -I "$HERE/ab_forward.py" "$W/results/forward-$1" "$W/results/forward-$2" "$1 $2" | tee "$W/results/forward-summary.md" || FAILED=1
	exit $FAILED
fi
if [ "$MODE" = rehearsal ]; then
	echo "== $(date +%T) rehearsal"
	wrapped ab-rel rehearsal || { echo "rehearsal failed"; FAILED=1; }
	exit $FAILED
fi
echo "== $(date +%T) prepare (${AB_PREPARE_VERSION:-go})"
wrapped ab-prep prepare || fail "prepare failed"
if [ "$MODE" = probe ]; then
	command -v strace >/dev/null || apt-get install -y -q strace >/dev/null || fail "strace missing"
	for v in $VERSIONS; do
		echo "== $(date +%T) probe $v"
		wrapped "ab-probe-$v" probe-api "$v" || { echo "probe $v failed"; FAILED=1; }
	done
	exit $FAILED
fi
if [ "$MODE" = apidump ]; then
	for v in $VERSIONS; do
		eval "n=\$((\${count_$v:-0} + 1)); count_$v=\$n"
		echo "== $(date +%T) dump $v-$n"
		wrapped "ab-dump-$v-$n" apidump "$v" "$n" || { echo "dump $v-$n failed"; FAILED=1; }
		sleep 5
	done
	echo "== $(date +%T) compare"
	python3 -I "$W/ab_apicompare.py" "$W/results" || FAILED=1
	exit $FAILED
fi
if [ "$MODE" = soak ]; then
	for v in $VERSIONS; do
		eval "n=\$((\${count_$v:-0} + 1)); count_$v=\$n"
		echo "== $(date +%T) soak $v-$n"
		wrapped "ab-soak-$v-$n" soak "$v" "$n" || { echo "soak $v-$n failed"; FAILED=1; }
		sleep 10
	done
	echo "== $(date +%T) soak summary"
	python3 -I "$W/ab_riir.py" soak-summary || FAILED=1
	exit $FAILED
fi
if [ "$MODE" = handover ]; then
	for pair in $PAIRS; do
		from=${pair%%:*}; to=${pair#*:}
		echo "== $(date +%T) hand-over $from -> $to"
		wrapped "ab-ho-$from-$to" handover "$from" "$to" || { echo "hand-over $from -> $to failed"; FAILED=1; }
		sleep 10
	done
	echo "== $(date +%T) hand-over summary"
	python3 -I "$W/ab_riir.py" handover-summary || FAILED=1
	exit $FAILED
fi
r=1
while [ "$r" -le "$ROUNDS" ]; do
	for v in $VERSIONS; do
		echo "== $(date +%T) round $r: $v"
		wrapped "ab-$v" run "$v" "$r" || { echo "round $r $v failed"; FAILED=1; }
		sleep 10
	done
	r=$((r + 1))
done
echo "== $(date +%T) summary"
python3 -I "$W/ab_riir.py" summary || FAILED=1
exit $FAILED
