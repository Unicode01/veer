#!/bin/sh
# Starts the A/B run of the flow and NAT map allocation detached, inside the
# private-namespace wrapper, on a test machine with Linux 6.6 or later. Run
# it as root from the directory it is staged in.
#
#   alloc  mapalloc.sh: maps that take memory per entry (the default from
#          6.6) against maps that reserve every entry (config
#          kernel_maps_preallocate): new-connection bursts and the time per
#          packet of established flows; about 8 minutes with 5 rounds
#
# Staged next to this file:
#
#   mapalloc.sh, burst.py    this directory's files
#   netns_wrap.sh            crates/veer-app/tests/gocompat/netns_wrap.sh
#   bridge_mac_pin.sh        crates/veer-app/tests/gocompat/bridge_mac_pin.sh
#   veer                     the daemon (static musl build, with its eBPF
#                            objects: VEER_EBPF_OBJECT_DIR at build time)
#   plugins/lan_core/        plugin.json, ui/, lib/<host triple>/
#
# The machine needs python3, curl, iperf3, ping, ethtool and bpftool. The run
# switches kernel.bpf_stats_enabled on and puts it back when it ends.
#
# usage: run.sh [alloc]
# The log is run-<run>.log in this directory; run-<run>.done holds the exit
# status once the run has finished. The last line of the log is
# "RESULT pass=N fail=N".
D=$(cd "$(dirname "$0")" && pwd)
cd "$D" || exit 1
RUN=${1:-alloc}
case $RUN in
alloc) SCRIPT=mapalloc.sh ;;
*)
	echo "usage: run.sh [alloc]"
	exit 2
	;;
esac
rm -f "run-$RUN.log" "run-$RUN.done"
MA_VEER=${MA_VEER:-$D/veer}
MA_WRAP=${MA_WRAP:-$D/netns_wrap.sh}
export MA_VEER MA_WRAP D RUN SCRIPT
setsid nohup sh -c 'sh "$MA_WRAP" --tag "ma$RUN" --pin-bridges --mask-udev --scratch "$D/tmp" --state "$D/state" -- sh "$D/$SCRIPT" >"$D/run-$RUN.log" 2>&1; echo $? >"$D/run-$RUN.done"' >/dev/null 2>&1 &
echo "started: $RUN"
