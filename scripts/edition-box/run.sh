#!/bin/sh
# Starts the acceptance run of a trimmed veer (docs/EDITIONS.md) detached,
# inside the private-namespace wrapper, on a test machine. Run it as root
# from the directory it is staged in, next to:
#
#   edition.py                   this directory's file
#   dhcpclient.py                scripts/devices-box/dhcpclient.py
#   netns_wrap.sh                crates/veer-app/tests/gocompat/netns_wrap.sh
#   veer                         the trimmed build: scripts/build-edition.sh
#                                with its default options
#   veer-workers                 optional: the same with --userspace-forward
#                                --sites, to upgrade from
#   veer-full                    optional: a full build (static musl) to
#                                compare memory and stores with; without it
#                                those checks are left out
#   plugins/{wan_core,lan_core,pppoe_client}/
#                                optional, for veer-full: plugin.json, ui/,
#                                lib/<host triple>/ and the eBPF objects
#
# The machine needs python3 and ping. About 3 minutes.
#
# usage: run.sh
# The log is run.log in this directory; run.done holds the exit status once
# the run has finished. The last line of the log is "RESULT pass=N fail=N".
D=$(cd "$(dirname "$0")" && pwd)
cd "$D" || exit 1
rm -f run.log run.done
EDITION_WRAP=${EDITION_WRAP:-$D/netns_wrap.sh}
export EDITION_WRAP D
setsid nohup sh -c 'sh "$EDITION_WRAP" --tag edition --scratch "$D/tmp" --state "$D/state" -- python3 -u "$D/edition.py" >"$D/run.log" 2>&1; echo $? >"$D/run.done"' >/dev/null 2>&1 &
echo "started"
