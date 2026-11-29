#!/bin/sh
# Test-host side of the phase 4b black-box runs (Linux, root): unpacks the
# tree blackbox_build.sh packed, builds the bundled plugins' eBPF objects,
# runs blackbox_run.sh groups for each daemon and compares the results.
#
# usage:
#   blackbox_box.sh setup <work dir> <tree.tgz>
#       unpacks <work dir>/tree and builds the plugins' eBPF objects with
#       $BLACKBOX_CLANG (default clang-18; llvm-strip from
#       $BLACKBOX_LLVM_STRIP, default llvm-strip-19), memory-capped through
#       systemd-run when it is there, under flock /root/.veer-fw.lock.
#   blackbox_box.sh run <work dir> <bin dir> "<labels>" "<groups>"
#       <bin dir> holds app.test and veer-<label> for each label (or their
#       .gz, unpacked next to them); for each group, each label in turn
#       (so drift hits all alike); results in <work dir>/results/<label>
#       ($BLACKBOX_TAG: results-$BLACKBOX_TAG), then blackbox_compare.py of
#       the first label against each other one into <dir>/compare-<label>.md.
#       The host's links, default routes, rules and named namespaces are
#       printed before and after.
#   blackbox_box.sh compare <results dir> <label a> <label b>
#
# Kernels built without CONFIG_PPP (the test box's cloud kernel): set
# BLACKBOX_PPP_MODULES to a directory with slhc.ko, ppp_generic.ko,
# ppp_async.ko and ppp_synctty.ko built for the running kernel; they are
# loaded for the run and /dev/ppp made, and both undone afterwards.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
cmd=$1
WORK=$2

host_state() {
	echo "host $1: links=[$(ip -br link | awk '{print $1}' | tr '\n' ' ')] default=[$(ip route show default | tr '\n' ' ')] rules=$(ip rule | wc -l) netns=[$(ip netns list | tr '\n' ' ')]"
}

case "$cmd" in
setup)
	TGZ=$3
	mkdir -p "$WORK/bin"
	rm -rf "$WORK/tree"
	tar -xzf "$TGZ" -C "$WORK"
	ln -sf "$(command -v "${BLACKBOX_CLANG:-clang-18}")" "$WORK/bin/clang"
	ln -sf "$(command -v "${BLACKBOX_LLVM_STRIP:-llvm-strip-19}")" "$WORK/bin/llvm-strip"
	PATH=$WORK/bin:$PATH
	export PATH
	cap=""
	if command -v systemd-run >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
		cap="systemd-run --scope -q -p MemoryMax=720M -p MemorySwapMax=0"
	fi
	for p in packet_observer pppoe_client vpn_core firewall; do
		(cd "$WORK/tree/plugins/$p" && flock /root/.veer-fw.lock $cap sh ./build.sh) || exit 1
	done
	touch "$WORK"/tree/internal/app/ebpf/*.o
	;;
run)
	BIN=$3
	LABELS=$4
	TEST_GROUPS=$5
	PATH=$WORK/bin:$PATH
	export PATH
	host_state before
	for f in app.test $(for l in $LABELS; do echo "veer-$l"; done); do
		if [ ! -x "$BIN/$f" ] && [ -f "$BIN/$f.gz" ]; then
			gunzip -c "$BIN/$f.gz" > "$BIN/$f" && chmod +x "$BIN/$f"
		fi
		[ -x "$BIN/$f" ] || { echo "missing $BIN/$f" >&2; exit 1; }
	done
	loaded=""
	made_ppp=0
	if [ -n "${BLACKBOX_PPP_MODULES:-}" ] && ! lsmod | grep -q '^ppp_generic'; then
		for m in slhc ppp_generic ppp_async ppp_synctty; do
			insmod "$BLACKBOX_PPP_MODULES/$m.ko" && loaded="$m $loaded"
		done
	fi
	[ -e /dev/ppp ] || { mknod /dev/ppp c 108 0 && made_ppp=1; }
	RES=$WORK/results${BLACKBOX_TAG:+-$BLACKBOX_TAG}
	for group in $TEST_GROUPS; do
		for label in $LABELS; do
			echo "== $group / $label $(date +%T)"
			sh "$HERE/blackbox_run.sh" "$WORK/tree" "$BIN/app.test" "$BIN/veer-$label" "$RES/$label" "$group"
		done
	done
	for m in $loaded; do rmmod "$m"; done
	[ "$made_ppp" = 1 ] && rm -f /dev/ppp
	first=${LABELS%% *}
	for label in $LABELS; do
		[ "$label" = "$first" ] && continue
		python3 "$HERE/blackbox_compare.py" "$RES/$first" "$RES/$label" "$first" "$label" > "$RES/compare-$label.md"
		echo "compare $first vs $label: exit $? ($RES/compare-$label.md)"
	done
	host_state after
	;;
compare)
	python3 "$HERE/blackbox_compare.py" "$WORK/$3" "$WORK/$4" "$3" "$4"
	;;
*)
	echo "usage: $0 setup|run|compare ..." >&2
	exit 2
	;;
esac
