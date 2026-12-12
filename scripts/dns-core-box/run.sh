#!/bin/sh
# Starts the dns_core acceptance run (inner.sh) detached, inside the
# private-namespace wrapper, on a test machine. Run it as root from the
# directory it is staged in, next to:
#
#   inner.sh fakedns.py fakehttp.py       this directory's files
#   wakeups_tree.py lanclient.py
#   netns_wrap.sh                         crates/veer-app/tests/gocompat/netns_wrap.sh
#   veer                                  the daemon (static musl build)
#   dnsload                               cargo build --release -p veer-plugin-dns-core
#                                         --example dnsload (musl)
#   plugins/dns_core/                     plugin.json, ui/, lib/<host triple>/libdns_core.so
#   plugins/wan_core/ plugins/lan_core/   the same, for the lan part (lan_core 1.6.0
#                                         or later, the version that has dns_mode local)
#
# The machine needs dig (bind9-dnsutils) and python3; the load part also
# uses dnsperf and the bench part dnsmasq when they are installed.
#
# usage: run.sh ["parts"]   parts: func load idle rules lan change bench
#                           (default: func load idle rules lan change)
# The log is run.log in this directory; run.done holds the exit status
# once the run has finished. The last line of the log is
# "RESULT pass=N fail=N". A full run takes about 28 minutes; the rules
# part (blocking, split upstream groups, a 500,000-name subscribed list
# served by fakehttp.py) about 5 of them, the lan part (what a LAN's
# DHCPv4 and RA hand out as DNS) about 6.
D=$(cd "$(dirname "$0")" && pwd)
cd "$D" || exit 1
rm -f run.log run.done
DNS_PARTS=${1:-func load idle rules lan change}
DNS_VEER=${DNS_VEER:-$D/veer}
DNS_WRAP=${DNS_WRAP:-$D/netns_wrap.sh}
export DNS_PARTS DNS_VEER DNS_WRAP D
setsid nohup sh -c 'sh "$DNS_WRAP" --tag dns --scratch "$D/tmp" --state "$D/state" -- sh "$D/inner.sh" >"$D/run.log" 2>&1; echo $? >"$D/run.done"' >/dev/null 2>&1 &
echo "started: $DNS_PARTS"
