#!/bin/sh
# Test-box side of the phase 5 Go/Rust A/B (docs/riir/phase5.md §5a; Linux,
# root). Holds /root/.veer-fw.lock for the whole run, unpacks the two
# release packages, the plugin bundle and the optional sing-box core into
# /var/tmp/veer-ab-<pid>, builds the shared install once (ab_riir.py
# prepare), runs N rounds alternating the versions (each run in its own
# netns_wrap.sh namespaces), prints the summary and cleans up.
#
# usage: ab_riir_box.sh <stage dir> <rounds> [versions]
#   <stage dir>  veer-go.tar.gz and veer-rust.tar.gz (release packages:
#                veer-linux-amd64/veer-linux-amd64 inside), plugins.tgz
#                (plugins/<id>/... of firewall, wan_core, lan_core,
#                vpn_core), optionally sing-box.tar.gz (the pinned
#                sing-box 1.14.4 release of scripts/verify-vpn-cores.sh,
#                SHA-256 checked); ab_riir.py, ab_state.py and
#                netns_wrap.sh next to this script
#   <rounds>     rounds of each version
#   [versions]   default "go rust" (the order within a round)
# environment: AB_IDLE, AB_SETTLE, AB_FLAPS, AB_EXITS, AB_API_N, AB_ACTION_N,
#   AB_APPLY_N, AB_RECONCILE_N, AB_LOAD_RATE, AB_SELF_CONVERGE,
#   AB_PREPARE_VERSION (see ab_riir.py); AB_NO_SINGBOX=1 leaves the sing-box
#   exit (and with it the process keeper) out even when its archive is staged.
# Results: <stage dir>/results-<date>.tgz (round JSONs, daemon logs, state
# snapshots, summary.md, summary.json); the progress goes to stdout.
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
ROUNDS=$2
VERSIONS=${3:-go rust}
HERE=$(cd "$(dirname "$0")" && pwd)
W=/var/tmp/veer-ab-$$
STAMP=$(date +%Y%m%d-%H%M%S)
OUT=$STAGE/results-$STAMP
mkdir -p "$OUT"

host_state() {
	echo "links=[$(ip -br link | awk '{print $1}' | tr '\n' ' ')] default=[$(ip route show default | sed 's/\(via\|src\) [^ ]*/\1 <addr>/g' | tr '\n' ' ')] rules=[$(ip rule | sed 's/[0-9a-f.:]*\/[0-9]*/<net>/g' | tr '\n' ';')] netns=[$(ip netns list | tr '\n' ' ')]"
}
leftover_entries() {
	ls -d /tmp/veer-* /var/tmp/veer-* /dev/shm/bpffs-* 2>/dev/null | grep -v "^$STAGE\$" | sort
}
leftover_processes() {
	pgrep -fa '[v]eer-plugin-worker|[v]eer-process-keeper|/[i]nstall/veer --config|[s]ing-box/sing-box run|^[i]perf3 ' | grep -v "ab_riir_box" || true
}

HOST0=$(host_state)
ENTRIES0=$(leftover_entries)
echo "== $(date +%T) ab_riir_box: $ROUNDS round(s) of [$VERSIONS] in $W"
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
for v in go rust; do
	case " $VERSIONS " in *" $v "*) ;; *) continue ;; esac
	[ -f "$STAGE/veer-$v.tar.gz" ] || fail "missing $STAGE/veer-$v.tar.gz"
	mkdir -p "$W/pkg-$v" "$W/bin/$v"
	tar --no-same-owner -xzf "$STAGE/veer-$v.tar.gz" -C "$W/pkg-$v" || fail "unpack veer-$v.tar.gz"
	mv "$W/pkg-$v"/veer-linux-amd64/veer-linux-amd64 "$W/bin/$v/veer" || fail "no binary in veer-$v.tar.gz"
	rm -rf "$W/pkg-$v"
	chmod 755 "$W/bin/$v/veer"
	echo "$v: $("$W/bin/$v/veer" version | head -1) ($(stat -c %s "$W/bin/$v/veer") bytes)"
done
tar --no-same-owner -xzf "$STAGE/plugins.tgz" -C "$W" || fail "unpack plugins.tgz"
chmod -R go-w "$W/plugins"
for p in firewall wan_core lan_core vpn_core; do
	[ -f "$W/plugins/$p/plugin.json" ] || fail "plugin bundle has no $p"
	echo "plugin $p $(sed -n 's/^  "version": "\(.*\)",/\1/p' "$W/plugins/$p/plugin.json")"
done
SINGBOX=
if [ -f "$STAGE/sing-box.tar.gz" ] && [ "${AB_NO_SINGBOX:-}" != 1 ]; then
	echo "$SINGBOX_TGZ_SHA256  $STAGE/sing-box.tar.gz" | sha256sum -c - >/dev/null || fail "sing-box.tar.gz: SHA-256 mismatch"
	mkdir -p "$W/sing-box"
	tar --no-same-owner -xzf "$STAGE/sing-box.tar.gz" -C "$W/sing-box" --strip-components=1 sing-box-1.14.4-linux-amd64/sing-box \
		|| fail "unpack sing-box.tar.gz"
	chmod 755 "$W/sing-box/sing-box"
	SINGBOX=$W/sing-box/sing-box
	echo "sing-box: $("$SINGBOX" version | head -1)"
fi
cp "$HERE/ab_riir.py" "$HERE/ab_state.py" "$W/"
lsmod | grep -q '^veer_kfuncs' && echo "veer_kfuncs module: loaded" || echo "veer_kfuncs module: not loaded"
df -h /var/tmp | tail -1 | sed 's/^/  /'

export AB_DIR="$W" AB_SINGBOX="$SINGBOX"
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
echo "== $(date +%T) prepare (${AB_PREPARE_VERSION:-go})"
wrapped ab-prep prepare || fail "prepare failed"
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
