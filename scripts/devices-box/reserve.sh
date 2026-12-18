#!/bin/sh
# Fixed IPs of a lan_core LAN on a test machine (docs/DEVICES.md 8.7): the
# actions set_reservation and delete_reservation change which address a
# device leases, GET /api/devices shows the reservation, and nothing else
# moves: the other device keeps its lease, the LAN its links.
# Runs as root inside netns_wrap.sh. run.sh starts it ("run.sh reserve").
#
#   c0 02:..:01:0a -- lan0 \
#                           [br-lan 192.168.1.1]  lan_core, DHCPv4
#   c1 02:..:01:0b -- lan1 /   pool 192.168.1.100-150
#
# usage: reserve.sh
# environment: INV_VEER (the daemon), INV_PLUGINS (a directory with
# lan_core/), INV_OUT. Every check prints PASS or FAIL; the last line is
# "RESULT pass=N fail=N".
set -u
D=$(cd "$(dirname "$0")" && pwd)
VEER=${INV_VEER:-$D/veer}
PLUGINS=${INV_PLUGINS:-$D/plugins}
OUT=${INV_OUT:-$D/out-reserve}
W=${TMPDIR:-/dev/shm}/devres
PORT=18182
URL=http://127.0.0.1:$PORT
TOKEN=res-box-token-0123456789abcdef
ADMIN=res-box-admin-0123456789abcdef
M0=02:00:00:00:01:0a
M1=02:00:00:00:01:0b

rm -rf "$W" "$OUT"
mkdir -p "$W/d/plugins" "$OUT" || exit 1
pass=0
fail=0
ok() { pass=$((pass + 1)); echo "PASS $*"; }
bad() { fail=$((fail + 1)); echo "FAIL $*"; }
check() { # what got want
	if [ "$2" = "$3" ]; then ok "$1: $2"; else bad "$1: got $2, want $3"; fi
}
contains() { # what text wanted
	case $2 in *"$3"*) ok "$1: $3" ;; *) bad "$1: $(echo "$2" | cut -c1-240) does not name $3" ;; esac
}
api() { # method path [json]: the body on stdout, the status in $W/code
	if [ $# -ge 3 ]; then
		curl -sS --max-time 30 -o "$W/body" -w '%{http_code}' -X "$1" -H "Authorization: Bearer $TOKEN" \
			-H "X-Veer-Plugin-Admin: $ADMIN" -H "Content-Type: application/json" -d "$3" "$URL$2" >"$W/code" 2>"$W/curl.err"
	else
		curl -sS --max-time 30 -o "$W/body" -w '%{http_code}' -X "$1" -H "Authorization: Bearer $TOKEN" \
			-H "X-Veer-Plugin-Admin: $ADMIN" "$URL$2" >"$W/code" 2>"$W/curl.err"
	fi
	cat "$W/body" 2>/dev/null
}
py() { # expression over d (the JSON on stdin)
	python3 -c "import json,sys
d=json.load(sys.stdin)
print($1)" 2>/dev/null
}

VEER_PID=
# shellcheck disable=SC2317 # called by the EXIT trap
cleanup() {
	[ -z "$VEER_PID" ] || { kill "$VEER_PID" 2>/dev/null; wait "$VEER_PID" 2>/dev/null; }
	echo "panic lines in the daemon log: $(grep -ci panic "$OUT/veer.log" 2>/dev/null)"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

# --- network, daemon -------------------------------------------------------------
for pair in "lan0 c0 $M0" "lan1 c1 $M1"; do
	# shellcheck disable=SC2086 # three words
	set -- $pair
	ip netns add "$2"
	ip link add "$1" type veth peer name eth0 netns "$2"
	ip link set "$1" up
	ip netns exec "$2" ip link set lo up
	ip netns exec "$2" ip link set eth0 address "$3"
	ip netns exec "$2" ip link set eth0 up
done
ip link add wan0 type dummy
ip link set wan0 up
ip addr add 203.0.113.2/24 dev wan0
cp -R "$PLUGINS/lan_core" "$W/d/plugins/"
cat >"$W/d/config.json" <<EOT
{
  "web_bind": "127.0.0.1",
  "web_port": $PORT,
  "web_token": "$TOKEN",
  "plugin_admin_token": "$ADMIN",
  "plugins_enabled": true,
  "plugins_dataplane_enabled": true,
  "plugins_dir": "$W/d/plugins",
  "default_engine": "auto"
}
EOT
start_daemon() {
	(cd "$W/d" && VEER_HOT_RESTART_MARKER="$W/d/.hot-restart-kernel" exec "$VEER" -config "$W/d/config.json" >>"$OUT/veer.log" 2>&1) &
	VEER_PID=$!
	i=0
	until api GET /api/plugins >/dev/null 2>&1 && [ "$(cat "$W/code")" = 200 ]; do
		i=$((i + 1))
		if [ $i -gt 150 ] || ! kill -0 "$VEER_PID" 2>/dev/null; then
			echo "the daemon did not come up"
			tail -20 "$OUT/veer.log" | cut -c1-240
			exit 1
		fi
		sleep 0.2
	done
}
# What the page sends: a field left out keeps its stored value, so the subnet
# goes along with the address.
apply() { # address cidr, pool start, pool end: lan_core's apply_network, the HTTP status
	api POST /api/plugins/lan_core/actions/apply_network '{"payload":{
  "lan_id": "home", "bridge": "br-lan", "ports": ["lan0", "lan1"], "addresses": ["'"$1"'"], "mtu": 1500,
  "wan_egress_interface": "wan0", "protocol": "tcp+udp+icmp", "auto_egress_nat": true,
  "dhcpv4_enabled": true, "dhcpv4_cidr": "'"$1"'", "dhcpv4_pool_start": "'"$2"'", "dhcpv4_pool_end": "'"$3"'"
}}' >/dev/null
	cat "$W/code"
}
act() { # action payload: the HTTP status, then the answer
	api POST "/api/plugins/lan_core/actions/$1" "{\"payload\":$2}" >"$W/act.json"
	echo "$(cat "$W/code") $(cat "$W/act.json")"
}
reserve() { # mac address remark
	act set_reservation "{\"lan_id\":\"home\",\"mac_address\":\"$1\",\"ipv4_address\":\"$2\",\"remark\":\"$3\"}"
}
lease() { # ns: the address a new DISCOVER gets, retried while the server comes up
	n=0
	while [ $n -lt 25 ]; do
		a=$(ip netns exec "$1" python3 "$D/dhcpclient.py" lease eth0 --timeout 2 --hostname "$1" 2>/dev/null | py "d.get('address', '')")
		[ -n "$a" ] && { echo "$a"; return 0; }
		n=$((n + 1))
		sleep 0.4
	done
	echo none
}
renew() { # ns address: what a renewal of the address gets
	ip netns exec "$1" ip addr flush dev eth0
	ip netns exec "$1" ip addr add "$2/24" dev eth0
	ip netns exec "$1" python3 "$D/dhcpclient.py" renew eth0 "$2" --timeout 3 2>/dev/null | py "d.get('address') or ('NAK' if 'DHCPNAK' in d.get('error', '') else d.get('error'))"
	ip netns exec "$1" ip addr flush dev eth0
}
plan() { # expression over p (the LAN's DHCPv4 plan)
	api GET /api/plugins/lan_core/resources/dhcpv4_plans | py "(lambda p: $1)(d['records'][0]['data'])"
}
device() { # mac expression over x (its entry in the device list)
	api GET /api/devices | py "(lambda x: $2)(next((i for i in d['devices'] if i['mac'] == '$1'), {}))"
}

echo "--- a LAN without reservations"
start_daemon
api POST /api/plugins/lan_core/state '{"enabled":true}' >/dev/null
check "apply_network" "$(apply 192.168.1.1/24 192.168.1.100 192.168.1.150)" 200
A0=$(lease c0)
A1=$(lease c1)
contains "c0 leases from the pool" "$A0" 192.168.1.1
contains "c1 leases from the pool" "$A1" 192.168.1.1
check "the plan has no reservations field" "$(plan "'reservations' in p")" False
LINKS=$(ip -o link show | awk '{print $1 $2}' | tr '\n' ' ')

echo "--- the address c0 has now"
check "set_reservation" "$(reserve $M0 "$A0" laptop | cut -d' ' -f1)" 200
check "the device list shows it" "$(device $M0 "((x.get('reservation') or {}).get('address'), (x.get('reservation') or {}).get('remark'))")" "('$A0', 'laptop')"
check "c0 renews the same address" "$(renew c0 "$A0")" "$A0"

echo "--- another address, outside the pool"
check "set_reservation replaces it" "$(reserve 02-00-00-00-01-0A 192.168.1.50 laptop | cut -d' ' -f1)" 200
check "one entry in the plan" "$(plan "[(i['mac_address'], i['ipv4_address']) for i in p['reservations']]")" "[('$M0', '192.168.1.50')]"
check "c0's old address is refused at the renewal" "$(renew c0 "$A0")" NAK
check "c0 leases the reserved address" "$(lease c0)" 192.168.1.50
check "c1 renews its own lease" "$(renew c1 "$A1")" "$A1"
check "the links did not change" "$(ip -o link show | awk '{print $1 $2}' | tr '\n' ' ')" "$LINKS"

echo "--- refusals change nothing"
contains "another device cannot take the address" "$(reserve $M1 192.168.1.50 phone)" "already reserved for $M0"
contains "outside the subnet" "$(reserve $M1 192.168.2.50 phone)" "outside the LAN's subnet"
contains "the router's own address" "$(reserve $M1 192.168.1.1 phone)" "router's own address"
contains "a group MAC" "$(reserve 33:33:00:00:00:01 192.168.1.51 phone)" "MAC address of one device"
contains "an unknown LAN" "$(act set_reservation "{\"lan_id\":\"none\",\"mac_address\":\"$M1\",\"ipv4_address\":\"192.168.1.51\"}")" "there is no LAN"
check "still one entry" "$(plan "len(p['reservations'])")" 1

echo "--- an apply keeps them; another subnet leaves them out until it is back"
check "apply_network" "$(apply 192.168.1.1/24 192.168.1.100 192.168.1.150)" 200
check "c0 leases the reserved address" "$(lease c0)" 192.168.1.50
check "apply_network on 10.8.0.1/24" "$(apply 10.8.0.1/24 10.8.0.100 10.8.0.150)" 200
check "the plan leaves it out" "$(plan "'reservations' in p")" False
contains "c0 leases from the new pool" "$(lease c0)" 10.8.0.1
check "it stays stored" "$(api GET /api/plugins/lan_core/resources/reservations | py "d['records'][0]['data']['items'][0]['ipv4_address']")" 192.168.1.50
check "apply_network on the old subnet" "$(apply 192.168.1.1/24 192.168.1.100 192.168.1.150)" 200
check "c0 leases the reserved address again" "$(lease c0)" 192.168.1.50

echo "--- a restart"
kill "$VEER_PID"
wait "$VEER_PID" 2>/dev/null
start_daemon
check "c0 leases the reserved address after it" "$(lease c0)" 192.168.1.50
check "the device list shows it" "$(device $M0 "(x.get('reservation') or {}).get('address')")" 192.168.1.50

echo "--- delete"
check "delete_reservation" "$(act delete_reservation "{\"lan_id\":\"home\",\"mac_address\":\"$M0\"}" | cut -d' ' -f1)" 200
check "the plan has no reservations field again" "$(plan "'reservations' in p")" False
check "the device list shows none" "$(device $M0 "x.get('reservation')")" None
contains "c0 leases from the pool" "$(lease c0)" 192.168.1.1
check "deleting it again is not an error" "$(act delete_reservation "{\"lan_id\":\"home\",\"mac_address\":\"$M0\"}" | cut -d' ' -f1)" 200
check "lan_core is still active" "$(api GET /api/plugins | py "[i['status'] for i in d['plugins'] if i['id'] == 'lan_core'][0]")" active

echo "RESULT pass=$pass fail=$fail"
[ "$fail" = 0 ]
