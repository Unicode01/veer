#!/bin/sh
# Starts an acceptance run of the router's plugins together, detached, inside
# the private-namespace wrapper, on a test machine. Run it as root from the
# directory it is staged in.
#
#   together  lan_core, wan_core, multiwan, firewall, qos, vpn_core and the
#             device table on two lines: every client's way in IPv4 and IPv6,
#             limits and blocks, lines that fail, a redial with another
#             IPv6 prefix, a hot restart, a backup and its restore; about 4
#             minutes
#   pppoe     the same with line two dialled over PPPoE, its IPv6 prefix
#             delegated by DHCPv6; about 5 minutes
#   upgrade   the same configuration made by an earlier release, then a hot
#             restart to this tree; about 3 minutes
#
# Staged next to this file:
#
#   together.py        this directory's file
#   netns_wrap.sh      crates/veer-app/tests/gocompat/netns_wrap.sh
#   veer               the daemon (static musl build, with its eBPF objects:
#                      VEER_EBPF_OBJECT_DIR at build time)
#   plugins/<id>/      the plugins named above, for pppoe also pppoe_client:
#                      plugin.json, ui/, lib/<host triple>/ and the eBPF
#                      objects (build.sh)
#   old/               veer and plugins/ of an earlier release; for upgrade
#                      only
#
# The machine needs python3, iperf3, wg, tc with cake and the wireguard
# module; for pppoe also accel-ppp and the PPP modules
# (scripts/qos-box/ppp-setup.sh).
#
# usage: run.sh [together|pppoe|upgrade]
# The log is run-<run>.log in this directory; run-<run>.done holds the exit
# status once the run has finished. The log ends with "RESULT pass=N fail=N"
# and what the wrapper has to say after it.
D=$(cd "$(dirname "$0")" && pwd)
cd "$D" || exit 1
RUN=${1:-together}
case $RUN in
together | pppoe | upgrade) ;;
*)
	echo "usage: run.sh [together|pppoe|upgrade]"
	exit 2
	;;
esac
rm -f "run-$RUN.log" "run-$RUN.done"
PB_WRAP=${PB_WRAP:-$D/netns_wrap.sh}
export PB_WRAP D RUN
setsid nohup sh -c 'sh "$PB_WRAP" --tag "plugins$RUN" --scratch "$D/tmp" --state "$D/state" -- python3 "$D/together.py" "$RUN" >"$D/run-$RUN.log" 2>&1; echo $? >"$D/run-$RUN.done"' >/dev/null 2>&1 &
echo "started: $RUN"
