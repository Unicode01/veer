#!/bin/sh
# Starts the acceptance run of flow_cache: "new_flows" detached, inside the
# private-namespace wrapper, on a test machine. Run it as root from the
# directory it is staged in.
#
#   cache  flowcache.sh: a LAN whose ports carry a pre_forward hook, with the
#          hook declared flow_cache: "new_flows", declared plainly, attached
#          elsewhere, and with no hook (docs/FLOW-CACHE-HOOKS.md, section 7);
#          about 16 minutes with 5 rounds
#
# Staged next to this file:
#
#   flowcache.sh             this directory's files
#   netns_wrap.sh            crates/veer-app/tests/gocompat/netns_wrap.sh
#   veer                     the daemon (static musl build, with its eBPF
#                            objects: VEER_EBPF_OBJECT_DIR at build time)
#   plugins/lan_core/        plugin.json, ui/, lib/<host triple>/
#   tp/packet_observer/      plugins/packet_observer with lib/<host triple>/
#                            and packet_observer.o built on the machine
#                            (BPF_CLANG=clang-18 sh build.sh; it includes
#                            ../include, so stage plugins/include as
#                            tp/include)
#
# The machine needs python3, curl, iperf3, ping, ethtool and bpftool. The run
# switches kernel.bpf_stats_enabled on and puts it back when it ends.
#
# usage: run.sh [cache]
# The log is run-<run>.log in this directory; run-<run>.done holds the exit
# status once the run has finished. The last line of the log is
# "RESULT pass=N fail=N".
D=$(cd "$(dirname "$0")" && pwd)
cd "$D" || exit 1
RUN=${1:-cache}
case $RUN in
cache) SCRIPT=flowcache.sh ;;
*)
	echo "usage: run.sh [cache]"
	exit 2
	;;
esac
rm -f "run-$RUN.log" "run-$RUN.done"
FC_VEER=${FC_VEER:-$D/veer}
FC_WRAP=${FC_WRAP:-$D/netns_wrap.sh}
export FC_VEER FC_WRAP D RUN SCRIPT
setsid nohup sh -c 'sh "$FC_WRAP" --tag "fc$RUN" --scratch "$D/tmp" --state "$D/state" -- sh "$D/$SCRIPT" >"$D/run-$RUN.log" 2>&1; echo $? >"$D/run-$RUN.done"' >/dev/null 2>&1 &
echo "started: $RUN"
