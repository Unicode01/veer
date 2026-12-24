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
#   rates      rates.sh: connection counts against connections held open,
#              the page's rates against the wire, the daemon's CPU while
#              the page polls (docs/DEVICES.md 7.7); about 9 minutes
#   block      block.sh: a block cuts live TCP and UDP within a second and
#              tears the connections down, an unblock lets new ones in at
#              once, a 10 Mbit/s limit set through the API (docs/DEVICES.md
#              8.6); about 2 minutes
#   reserve    reserve.sh: fixed IPs of a lan_core LAN, set and deleted
#              through its actions, as DHCPv4 clients see them
#              (docs/DEVICES.md 8.7); about 1 minute
#   ipv6       ipv6.sh: IPv6 routed by the kernel counted, cut off and
#              limited, what stays within the LAN left alone, over a hot
#              restart and with the table off (docs/DEVICES.md 2.8); about
#              1 minute
#
# Staged next to this file:
#
#   inventory.sh, dhcpclient.py, this directory's files
#   rates.sh, rates.py, flows.py, block.sh,
#   reserve.sh, ipv6.sh
#   netns_wrap.sh                crates/veer-app/tests/gocompat/netns_wrap.sh
#   veer                         the daemon (static musl build, with its eBPF
#                                objects: VEER_EBPF_OBJECT_DIR at build time)
#   plugins/lan_core/            plugin.json, ui/, lib/<host triple>/
#   libnative_echo.so            inventory: sdk/native/examples/echo built
#                                for the machine's triple (the probe plugin)
#
# The machine needs python3 (with sqlite3), curl and ping; rates also
# iperf3 and ethtool; block and ipv6 iperf3.
#
# usage: run.sh [inventory|rates|block|reserve|ipv6]
# The log is run-<run>.log in this directory; run-<run>.done holds the exit
# status once the run has finished. The last line of the log is
# "RESULT pass=N fail=N".
D=$(cd "$(dirname "$0")" && pwd)
cd "$D" || exit 1
RUN=${1:-inventory}
case $RUN in
inventory) SCRIPT=inventory.sh ;;
rates) SCRIPT=rates.sh ;;
block) SCRIPT=block.sh ;;
reserve) SCRIPT=reserve.sh ;;
ipv6) SCRIPT=ipv6.sh ;;
*)
	echo "usage: run.sh [inventory|rates|block|reserve|ipv6]"
	exit 2
	;;
esac
rm -f "run-$RUN.log" "run-$RUN.done"
INV_VEER=${INV_VEER:-$D/veer}
INV_WRAP=${INV_WRAP:-$D/netns_wrap.sh}
RT_VEER=${RT_VEER:-$INV_VEER}
export INV_VEER INV_WRAP RT_VEER D RUN SCRIPT
setsid nohup sh -c 'sh "$INV_WRAP" --tag "inv$RUN" --scratch "$D/tmp" --state "$D/state" -- sh "$D/$SCRIPT" >"$D/run-$RUN.log" 2>&1; echo $? >"$D/run-$RUN.done"' >/dev/null 2>&1 &
echo "started: $RUN"
