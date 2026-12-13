#!/bin/sh
# Starts the acceptance run of the device inventory detached, inside the
# private-namespace wrapper, on a test machine. Run it as root from the
# directory it is staged in.
#
#   inventory  inventory.sh: leases with host names, reservations,
#              neighbours and bridge ports merged by MAC with the terminal
#              table off and on, leases kept across a cold and a hot
#              restart, devices.list through a plugin, a device that leaves
#              (docs/DEVICES.md 6.9); about 4 minutes
#
# Staged next to this file:
#
#   inventory.sh, dhcpclient.py  this directory's files
#   netns_wrap.sh                crates/veer-app/tests/gocompat/netns_wrap.sh
#   veer                         the daemon (static musl build, with its eBPF
#                                objects: VEER_EBPF_OBJECT_DIR at build time)
#   plugins/lan_core/            plugin.json, ui/, lib/<host triple>/
#   libnative_echo.so            sdk/native/examples/echo built for the
#                                machine's triple (the probe plugin)
#
# The machine needs python3 (with sqlite3), curl and ping.
#
# usage: run.sh [inventory]
# The log is run-<run>.log in this directory; run-<run>.done holds the exit
# status once the run has finished. The last line of the log is
# "RESULT pass=N fail=N".
D=$(cd "$(dirname "$0")" && pwd)
cd "$D" || exit 1
RUN=${1:-inventory}
case $RUN in
inventory) SCRIPT=inventory.sh ;;
*)
	echo "usage: run.sh [inventory]"
	exit 2
	;;
esac
rm -f "run-$RUN.log" "run-$RUN.done"
INV_VEER=${INV_VEER:-$D/veer}
INV_WRAP=${INV_WRAP:-$D/netns_wrap.sh}
export INV_VEER INV_WRAP D RUN SCRIPT
setsid nohup sh -c 'sh "$INV_WRAP" --tag "inv$RUN" --scratch "$D/tmp" --state "$D/state" -- sh "$D/$SCRIPT" >"$D/run-$RUN.log" 2>&1; echo $? >"$D/run-$RUN.done"' >/dev/null 2>&1 &
echo "started: $RUN"
