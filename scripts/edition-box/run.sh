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
#   veer-xdp                     optional: the same with --xdp, to go from
#                                its XDP engine to the build without
#   veer-bare                    optional: --plugins "wan_core pppoe_client",
#                                a build without managed networks and XDP
#   veer-full                    optional: a full build (static musl) to
#                                compare memory and stores with; without it
#                                those checks are left out
#   plugins/{wan_core,lan_core,pppoe_client}/
#                                optional, for veer-full: plugin.json, ui/,
#                                lib/<host triple>/ and the eBPF objects
#
# The machine needs python3 and ping. About 3 minutes.
#
# "run.sh profile" compares builds of the edition that differ only in their
# Cargo profile instead (profile.py, next to veer-s, veer-z and veer-unwind:
# build-edition.sh with CARGO_PROFILE_EMBEDDED_OPT_LEVEL=s, without it, and
# with --unwind); about 4 minutes.
#
# "run.sh local" checks a build without the network API (localonly.py, next
# to veer-local: build-edition.sh --no-net-api; and veer for the sizes);
# about 20 seconds.
#
# usage: run.sh [profile | local]
# The log is run.log (run-profile.log, run-local.log) in this directory;
# run.done (run-profile.done, run-local.done) holds the exit status once the
# run has finished. The last line of the log is "RESULT pass=N fail=N".
D=$(cd "$(dirname "$0")" && pwd)
cd "$D" || exit 1
case ${1:-} in
"") SCRIPT=edition.py LOG=run ;;
profile) SCRIPT=profile.py LOG=run-profile ;;
local) SCRIPT=localonly.py LOG=run-local ;;
*)
	echo "usage: run.sh [profile | local]"
	exit 2
	;;
esac
rm -f "$LOG.log" "$LOG.done"
EDITION_WRAP=${EDITION_WRAP:-$D/netns_wrap.sh}
export EDITION_WRAP D SCRIPT LOG
setsid nohup sh -c 'sh "$EDITION_WRAP" --tag edition --scratch "$D/tmp" --state "$D/state" -- python3 -u "$D/$SCRIPT" >"$D/$LOG.log" 2>&1; echo $? >"$D/$LOG.done"' >/dev/null 2>&1 &
echo "started"
