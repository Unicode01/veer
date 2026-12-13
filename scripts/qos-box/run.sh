#!/bin/sh
# Starts a QoS acceptance run detached, inside the private-namespace
# wrapper, on a test machine. Run it as root from the directory it is
# staged in. Two runs:
#
#   api   inner.sh: the host API net.qdisc through a probe plugin
#         (docs/plugins/qos/DESIGN.md, section 2)
#   sqm   sqm.sh: the qos plugin on a rate-limited line (section 3)
#
# Staged next to this file:
#
#   inner.sh sqm.sh          this directory's files
#   netns_wrap.sh            crates/veer-app/tests/gocompat/netns_wrap.sh
#   veer                     the daemon (static musl build, with its eBPF
#                            objects: VEER_EBPF_OBJECT_DIR at build time)
#   libnative_echo.so        api: sdk/native/examples/echo built for the
#                            machine's triple (x86_64-unknown-linux-gnu.2.17)
#   plugins/lan_core/        sqm: plugin.json, ui/, lib/<host triple>/
#   plugins/qos/
#   wakeups_tree.py          sqm: scripts/dns-core-box/wakeups_tree.py
#
# The machine needs tc (iproute2), python3 and curl; api needs sch_cake as
# a module for the "no sch_cake" check (it is skipped when cake is built
# in): that check points kernel.modprobe at /bin/false for one call and
# puts it back, so do not run it on a machine that loads modules for other
# work. sqm needs iperf3 and ping.
#
# usage: run.sh [api|sqm] ["parts"]
#   api parts: api (default)
#   sqm parts: base sqm fair path rate state idle (default: all, about 8
#              minutes); QOS_WAN=pppoe runs it over PPPoE
# The log is run-<run>.log in this directory; run-<run>.done holds the exit
# status once the run has finished. The last line of the log is
# "RESULT pass=N fail=N".
D=$(cd "$(dirname "$0")" && pwd)
cd "$D" || exit 1
RUN=${1:-api}
case $RUN in
api) SCRIPT=inner.sh ;;
sqm) SCRIPT=sqm.sh ;;
*)
	echo "usage: run.sh [api|sqm] [\"parts\"]"
	exit 2
	;;
esac
rm -f "run-$RUN.log" "run-$RUN.done"
[ -z "${2:-}" ] || QOS_PARTS=$2
QOS_VEER=${QOS_VEER:-$D/veer}
QOS_WRAP=${QOS_WRAP:-$D/netns_wrap.sh}
export QOS_VEER QOS_WRAP D RUN SCRIPT
[ -z "${QOS_PARTS:-}" ] || export QOS_PARTS
setsid nohup sh -c 'sh "$QOS_WRAP" --tag "qos$RUN" --scratch "$D/tmp" --state "$D/state" -- sh "$D/$SCRIPT" >"$D/run-$RUN.log" 2>&1; echo $? >"$D/run-$RUN.done"' >/dev/null 2>&1 &
echo "started: $RUN ${QOS_PARTS:-}"
