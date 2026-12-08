#!/bin/sh
# Gives every bridge created in this network namespace a fixed MAC, as udev
# does on a host (systemd's MACAddressPolicy=persistent). The devices of a
# private network namespace never reach udev, so a new bridge keeps
# addr_assign_type 1 and follows its lowest port's MAC: it changes whenever a
# port with a lower MAC joins, after a test may have pinned a guest's
# neighbour entry for the gateway to the old one. Each bridge that appears
# gets its current address set explicitly (addr_assign_type 3), after which
# it stays.
#
# usage: sh bridge_mac_pin.sh &   (runs until its children are killed:
#   pkill -P <its pid>; kill <its pid>)
ip -o monitor link | while read -r _ name _; do
	name=${name%:}
	name=${name%@*}
	[ -d "/sys/class/net/$name/bridge" ] || continue
	[ "$(cat "/sys/class/net/$name/addr_assign_type" 2>/dev/null)" = 3 ] && continue
	ip link set dev "$name" address "$(cat "/sys/class/net/$name/address")" 2>/dev/null || true
done
