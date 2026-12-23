#!/bin/sh
# Starts an acceptance run of VPN Core detached, inside the
# private-namespace wrapper, on a test machine. Run it as root from the
# directory it is staged in.
#
#   direct  direct.py: rule sets with thousands of prefixes in the kernel's
#           direct table: what they decide, updates, hot and cold restarts,
#           the table's limit, what a packet costs
#           (docs/plugins/vpn_core/DESIGN-V2.md 4.11); about 2 minutes
#   names   names.py: names resolved by DNS Core that use the exit although
#           their addresses are in a direct rule set, through restarts of
#           the plugins and the daemon (4.12); about 2 minutes
#   ports   ports.py: open connections of a steered bridge while a port of
#           it comes and goes (2.1.4); about 1 minute
#   tcp     tcp.py: a sing-box exit whose TCP the kernel hands over (4.14):
#           rates against the TUN, devices, restarts, a killed core;
#           about 1 minute
#   follow  follow.py: names that DNS Core asks of the DNS servers of the
#           client's exit, and rule sets for clients
#           (docs/plugins/dns_core/DESIGN.md 16); about 2 minutes
#   update  update.py: an update of the plugin from an earlier release, a
#           step back and restarts under steered clients (2.1.3); about 3
#           minutes
#
# Staged next to this file:
#
#   direct.py names.py ports.py tcp.py follow.py update.py
#                      this directory's files
#   netns_wrap.sh      crates/veer-app/tests/gocompat/netns_wrap.sh
#   veer               the daemon (static musl build, with its eBPF objects:
#                      VEER_EBPF_OBJECT_DIR at build time)
#   plugins/wan_core/  plugin.json, ui/, lib/<host triple>/
#   plugins/vpn_core/  the same and its eBPF objects (build.sh)
#   plugins/dns_core/  as wan_core; for names and follow
#   sing-box           a release of sing-box; for tcp only
#   old/               plugins/vpn_core/ of an earlier release; for update
#                      only
#
# The machine needs python3, wg, bpftool and the wireguard module.
#
# usage: run.sh [direct|names|ports|tcp|follow|update]
# The log is run-<run>.log in this directory; run-<run>.done holds the exit
# status once the run has finished. The last line of the log is
# "RESULT pass=N fail=N".
D=$(cd "$(dirname "$0")" && pwd)
cd "$D" || exit 1
RUN=${1:-direct}
case $RUN in
direct | names | ports | tcp | follow | update) ;;
*)
	echo "usage: run.sh [direct|names|ports|tcp|follow|update]"
	exit 2
	;;
esac
rm -f "run-$RUN.log" "run-$RUN.done"
VPN_VEER=${VPN_VEER:-$D/veer}
VPN_WRAP=${VPN_WRAP:-$D/netns_wrap.sh}
export VPN_VEER VPN_WRAP D RUN
setsid nohup sh -c 'sh "$VPN_WRAP" --tag "vpn$RUN" --scratch "$D/tmp" --state "$D/state" -- python3 "$D/$RUN.py" >"$D/run-$RUN.log" 2>&1; echo $? >"$D/run-$RUN.done"' >/dev/null 2>&1 &
echo "started: $RUN"
