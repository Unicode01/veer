#!/bin/sh
# Starts the QoS acceptance run (inner.sh) detached, inside the
# private-namespace wrapper, on a test machine. Run it as root from the
# directory it is staged in, next to:
#
#   inner.sh                 this directory's file
#   netns_wrap.sh            crates/veer-app/tests/gocompat/netns_wrap.sh
#   veer                     the daemon (static musl build)
#   libnative_echo.so        sdk/native/examples/echo built for the machine's
#                            triple (x86_64-unknown-linux-gnu.2.17 here)
#
# The machine needs tc (iproute2), python3 and curl, and sch_cake as a
# module for the "no sch_cake" check (it is skipped when cake is built in).
# That check points kernel.modprobe at /bin/false for one call and puts it
# back: do not run it on a machine that loads modules for other work.
#
# usage: run.sh ["parts"]   parts: api (default)
# The log is run.log in this directory; run.done holds the exit status once
# the run has finished. The last line of the log is "RESULT pass=N fail=N".
D=$(cd "$(dirname "$0")" && pwd)
cd "$D" || exit 1
rm -f run.log run.done
QOS_PARTS=${1:-api}
QOS_VEER=${QOS_VEER:-$D/veer}
QOS_WRAP=${QOS_WRAP:-$D/netns_wrap.sh}
export QOS_PARTS QOS_VEER QOS_WRAP D
setsid nohup sh -c 'sh "$QOS_WRAP" --tag qos --scratch "$D/tmp" --state "$D/state" -- sh "$D/inner.sh" >"$D/run.log" 2>&1; echo $? >"$D/run.done"' >/dev/null 2>&1 &
echo "started: $QOS_PARTS"
