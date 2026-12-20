#!/bin/sh
# Starts a run of a managed network on a Proxmox VE host's links, detached,
# inside the private-namespace wrapper, on a test machine. Run it as root
# from the directory it is staged in.
#
#   guests.py  guests with and without firewall=1 (containers and VMs) on
#              vmbr0 with DHCPv4, a /64 for each guest and automatic egress
#              NAT: what a starting guest gets and how soon, also while
#              Proxmox VE is still plugging it in and while a failed reload
#              waits to be tried again; about 2 minutes
#
# Staged next to this file:
#
#   guests.py      this directory's file
#   netns_wrap.sh  crates/veer-app/tests/gocompat/netns_wrap.sh
#   veer           the daemon (static musl build, with its eBPF objects:
#                  VEER_EBPF_OBJECT_DIR at build time); PVE_VEER names
#                  another one
#
# The machine needs python3, iproute2 and /dev/net/tun. No Proxmox VE: the
# guests' configs are in a private /etc/pve.
#
# The log is run.log in this directory; run.done holds the exit status once
# the run has finished. The last line of the log is "RESULT pass=N fail=N".
D=$(cd "$(dirname "$0")" && pwd)
cd "$D" || exit 1
rm -f run.log run.done
PVE_VEER=${PVE_VEER:-$D/veer}
PVE_WRAP=${PVE_WRAP:-$D/netns_wrap.sh}
export PVE_VEER PVE_WRAP D
setsid nohup sh -c 'sh "$PVE_WRAP" --tag pve --scratch "$D/tmp" --state "$D/state" -- python3 "$D/guests.py" >"$D/run.log" 2>&1; echo $? >"$D/run.done"' >/dev/null 2>&1 &
echo "started"
