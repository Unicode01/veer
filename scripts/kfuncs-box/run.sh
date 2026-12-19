#!/bin/sh
# Starts the acceptance run of veer_kfuncs with DKMS and the daemon's build
# after a kernel upgrade (kfuncs.sh, docs/KERNEL.md "Rebuilding automatically
# after a kernel upgrade") detached, inside the private-namespace wrapper, on
# a test machine. Run it as root from the directory it is staged in; about
# 4 minutes.
#
# It registers the module with the machine's real dkms, builds it for the
# installed kernels and removes the registration at the end. It needs dkms
# (apt install --no-install-recommends dkms) and the running kernel's
# headers; nothing may have veer_kfuncs loaded.
#
# Staged next to this file:
#
#   kfuncs.sh
#   flows.py                     scripts/devices-box/flows.py
#   netns_wrap.sh                crates/veer-app/tests/gocompat/netns_wrap.sh
#   bridge_mac_pin.sh            crates/veer-app/tests/gocompat/bridge_mac_pin.sh
#   veer                         the daemon built with --features veer_kfuncs
#                                (static musl build, with its eBPF objects:
#                                VEER_EBPF_OBJECT_DIR at build time)
#
# usage: run.sh
# The log is run-kfuncs.log in this directory; run-kfuncs.done holds the
# exit status once the run has finished. The last line of the log is
# "RESULT pass=N fail=N".
D=$(cd "$(dirname "$0")" && pwd)
cd "$D" || exit 1
rm -f run-kfuncs.log run-kfuncs.done
WRAP=${KF_WRAP:-$D/netns_wrap.sh}
RT_VEER=${RT_VEER:-$D/veer}
export WRAP RT_VEER D
setsid nohup sh -c 'sh "$WRAP" --tag kfuncs --pin-bridges --mask-udev --scratch "$D/tmp" --state "$D/state" -- sh "$D/kfuncs.sh" >"$D/run-kfuncs.log" 2>&1; echo $? >"$D/run-kfuncs.done"' >/dev/null 2>&1 &
echo "started: kfuncs"
