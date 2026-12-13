#!/bin/sh
# The device inventory on a test machine (docs/DEVICES.md 6.9): GET
# /api/devices and devices.list merge the DHCPv4 leases (with host names),
# the reservations, the neighbour tables and the bridge ports into one entry
# per MAC, with the terminal table off and on; the leases and their host
# names survive a cold and a hot restart; a device that left goes offline.
# Runs as root inside netns_wrap.sh. run.sh starts it ("run.sh inventory").
#
#   c0 02:..:01:0a -- lan0 \
#   c1 02:..:01:0b -- lan1  [br-lan 192.168.1.1, 2001:db8:1::1]  lan_core, DHCPv4
#   c3 02:..:01:0d -- lan3 /                                      wan0 -- srv
#   c2 02:..:01:0c -- lan2 -- [br-m 192.168.50.1]  core managed network, DHCPv4,
#                                                  reservations for c2 and 02:..:01:0e
#
# c0 leases with host name laptop-a and holds two more IPv6 addresses; c1
# leases with host name phone-b and a client id that is not its MAC; c3 only
# sends DISCOVER (an offer is not a lease); c2 leases its reserved address
# with host name printer-c; 02:..:01:0e has a reservation and nothing else.
# The probe plugin is the SDK's echo example (its id is compiled in, so it is
# native_echo): its action host_call relays devices.list.
#
# usage: inventory.sh
# environment: INV_VEER (the daemon), INV_PLUGINS (a directory with
# lan_core/), INV_ECHO_LIB (libnative_echo.so for the machine's triple),
# INV_OUT. Every check prints PASS or FAIL; the last line is
# "RESULT pass=N fail=N".
set -u
D=$(cd "$(dirname "$0")" && pwd)
VEER=${INV_VEER:-$D/veer}
PLUGINS=${INV_PLUGINS:-$D/plugins}
ECHO_LIB=${INV_ECHO_LIB:-$D/libnative_echo.so}
OUT=${INV_OUT:-$D/out-inventory}
W=${TMPDIR:-/dev/shm}/devinv
PORT=18181
URL=http://127.0.0.1:$PORT
TOKEN=inv-box-token-0123456789abcdef
ADMIN=inv-box-admin-0123456789abcdef
ID=native_echo
M0=02:00:00:00:01:0a
M1=02:00:00:00:01:0b
M2=02:00:00:00:01:0c
M3=02:00:00:00:01:0d
MA=02:00:00:00:01:0e

rm -rf "$W" "$OUT"
mkdir -p "$W/d/plugins" "$OUT" || exit 1
pass=0
fail=0
ok() { pass=$((pass + 1)); echo "PASS $*"; }
bad() { fail=$((fail + 1)); echo "FAIL $*"; }
check() { # what got want
	if [ "$2" = "$3" ]; then ok "$1: $2"; else bad "$1: got $2, want $3"; fi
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
client() { # namespace args...: the DHCPv4 test client
	ns=$1
	shift
	ip netns exec "$ns" python3 "$D/dhcpclient.py" "$@" 2>/dev/null
}

VEER_PID=
SRV_PID=
# shellcheck disable=SC2317 # called by the EXIT trap
cleanup() {
	[ -z "$VEER_PID" ] || { kill "$VEER_PID" 2>/dev/null; wait "$VEER_PID" 2>/dev/null; }
	[ -z "$SRV_PID" ] || kill "$SRV_PID" 2>/dev/null
	echo "panic lines in the daemon log: $(grep -ci panic "$OUT/veer.log" 2>/dev/null)"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

# --- network -------------------------------------------------------------------
for n in c0 c1 c2 c3 srv; do
	ip netns add $n
	ip netns exec $n ip link set lo up
done
i=0
for pair in "lan0 c0 $M0" "lan1 c1 $M1" "lan2 c2 $M2" "lan3 c3 $M3"; do
	# shellcheck disable=SC2086 # three words
	set -- $pair
	ip link add "$1" type veth peer name eth0 netns "$2"
	sysctl -qw "net.ipv6.conf.$1.accept_dad=0"
	ip link set "$1" up
	ip netns exec "$2" ip link set eth0 address "$3"
	ip netns exec "$2" sysctl -qw net.ipv6.conf.eth0.accept_dad=0
	ip netns exec "$2" sysctl -qw net.ipv6.conf.eth0.accept_ra=0
	ip netns exec "$2" ip link set eth0 up
done
ip link add wan0 type veth peer name eth0 netns srv
ip link set wan0 up
ip netns exec srv ip link set eth0 up
ip netns exec srv ip addr add 203.0.113.1/24 dev eth0
ip netns exec srv ip addr add 8.8.8.8/32 dev lo
ip addr add 203.0.113.2/24 dev wan0
ip route add default via 203.0.113.1
sysctl -qw net.ipv4.ip_forward=1
echo "tools: kernel $(uname -r); $(python3 --version 2>&1)"

# --- probe plugin, daemon --------------------------------------------------------
cp -R "$PLUGINS/lan_core" "$W/d/plugins/"
TRIPLE=$(uname -m)-linux-gnu
mkdir -p "$W/d/plugins/$ID/lib"
cp "$ECHO_LIB" "$W/d/plugins/$ID/lib/libnative_echo.so" || exit 1
cat >"$W/d/plugins/$ID/plugin.json" <<EOF
{
  "api_version": "v1",
  "id": "$ID",
  "name": "Inventory Probe",
  "version": "1.0.0",
  "kind": "control",
  "stability": "lab",
  "control": {
    "library": {"$TRIPLE": {"path": "lib/libnative_echo.so", "sha256": "$(sha256sum "$ECHO_LIB" | cut -d' ' -f1)"}},
    "worker": "shared",
    "permissions": ["kv", "plugin.register", "devices.read"],
    "register": {
      "actions": [{"id": "host_call", "runtime_update": "runtime_query"}]
    }
  }
}
EOF
config() { # device_table (true/false)
	cat >"$W/d/config.json" <<EOF
{
  "web_bind": "127.0.0.1",
  "web_port": $PORT,
  "web_token": "$TOKEN",
  "plugin_admin_token": "$ADMIN",
  "plugins_enabled": true,
  "plugins_dataplane_enabled": true,
  "plugins_dir": "$W/d/plugins",
  "default_engine": "auto",
  "device_table": $1
}
EOF
}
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
stop_daemon() {
	kill "$VEER_PID" 2>/dev/null
	wait "$VEER_PID" 2>/dev/null
	VEER_PID=
}
plugin_on() { # id
	api POST "/api/plugins/$1/state" '{"enabled":true}' >/dev/null
	echo "  $1 enable: HTTP $(cat "$W/code")"
}
host_call() { # method args-json: the probe's answer
	api POST "/api/plugins/$ID/actions/host_call" "{\"payload\":{\"method\":\"$1\",\"args\":$2}}"
}
# The managed network's bridge has no ports of its own: lan2 joins it again
# whenever the daemon has (re)made it.
attach_lan2() {
	i=0
	until ip link show br-m >/dev/null 2>&1; do
		i=$((i + 1))
		[ $i -lt 75 ] || { echo "br-m did not appear"; exit 1; }
		sleep 0.2
	done
	ip link set lan2 master br-m
	ip link set lan2 up
}
lan_apply() {
	api POST /api/plugins/lan_core/actions/apply_network '{"payload":{
  "lan_id": "inv", "bridge": "br-lan", "ports": ["lan0", "lan1", "lan3"],
  "addresses": ["192.168.1.1/24", "2001:db8:1::1/64"], "mtu": 1500, "wan_egress_interface": "wan0",
  "protocol": "tcp+udp+icmp", "auto_egress_nat": true,
  "dhcpv4_enabled": true, "dhcpv4_pool_start": "192.168.1.100", "dhcpv4_pool_end": "192.168.1.150"
}}' >/dev/null
	cat "$W/code"
}
# A lease for a client namespace, retried while the LAN's DHCPv4 server comes
# up: the leased address, or "none".
lease_of() { # ns args...
	ns=$1
	shift
	n=0
	while [ $n -lt 25 ]; do
		a=$(client "$ns" lease eth0 --timeout 2 "$@" | py "d.get('address', '')")
		[ -n "$a" ] && { echo "$a"; return 0; }
		n=$((n + 1))
		sleep 0.4
	done
	echo none
}
list_to() { # file: GET /api/devices into it, the HTTP status on stdout
	api GET /api/devices >"$1"
	cat "$W/code"
}

# What a list must show. Arguments: list file, phase (off, on, cold, hot),
# the leased addresses of c0, c1, c2.
cat >"$W/check.py" <<'EOF'
import json, sys
path, phase, a0, a1, a2 = sys.argv[1:6]
M0, M1, M2, M3, MA = "02:00:00:00:01:0a", "02:00:00:00:01:0b", "02:00:00:00:01:0c", "02:00:00:00:01:0d", "02:00:00:00:01:0e"
d = json.load(open(path))
devs = {x["mac"]: x for x in d.get("devices", [])}
table = phase != "off"
def check(what, got, want):
    if got == want:
        print("PASS %s: %s: %s" % (phase, what, json.dumps(got)))
    else:
        print("FAIL %s: %s: got %s, want %s" % (phase, what, json.dumps(got), json.dumps(want)))
def dev(mac):
    return devs.get(mac, {})
check("enabled", d.get("enabled"), table)
check("one entry per known MAC, sorted (the DISCOVER-only c3 absent)", list(devs), sorted([M0, M1, M2, MA]))
head = ["table"] if table else []
c0 = dev(M0)
check("c0 online on br-lan behind lan0", [c0.get("online"), c0.get("interface"), c0.get("port")], [True, "br-lan", "lan0"])
addrs = c0.get("addresses", [])
check("c0 addresses: IPv4, then its IPv6 addresses in order", addrs[:3], [a0, "2001:db8:1::a", "2001:db8:1::b"])
check("c0 addresses after those are link-local only", all(x.startswith("fe80:") for x in addrs[3:]), True)
check("c0 host name and lease", [c0.get("hostname"), (c0.get("lease") or {}).get("interface"), (c0.get("lease") or {}).get("address"), bool((c0.get("lease") or {}).get("expires_at"))], ["laptop-a", "br-lan", a0, True])
check("c0 sources, no reservation", [c0.get("sources"), "reservation" in c0], [head + ["neighbour", "lease"], False])
c1 = dev(M1)
check("c1 (client id not its MAC) online behind lan1 with its lease", [c1.get("online"), c1.get("port"), c1.get("hostname"), (c1.get("lease") or {}).get("address"), (c1.get("addresses") or [""])[0]], [True, "lan1", "phone-b", a1, a1])
check("c1 sources", c1.get("sources"), head + ["neighbour", "lease"])
c2 = dev(M2)
check("c2 online on br-m behind lan2, leased its reserved address", [c2.get("online"), c2.get("interface"), c2.get("port"), a2, (c2.get("lease") or {}).get("address")], [True, "br-m", "lan2", "192.168.50.20", "192.168.50.20"])
check("c2 host name, reservation, sources", [c2.get("hostname"), c2.get("reservation"), c2.get("sources")], ["printer-c", {"interface": "br-m", "address": "192.168.50.20", "remark": "printer"}, head + ["neighbour", "lease", "reservation"]])
ma = dev(MA)
check("reservation-only device: offline, not in the table, zero counters", [ma.get("online"), ma.get("interface"), ma.get("addresses"), ma.get("port"), ma.get("hostname"), "lease" in ma, ma.get("sources"), ma.get("upload_bytes"), ma.get("first_seen")], [False, "", [], "", "", False, ["reservation"], 0, ""])
check("reservation-only device: its reservation", ma.get("reservation"), {"interface": "br-m", "address": "192.168.50.21", "remark": "absent"})
if table:
    check("table on: neighbour devices are registered (first_seen set)", [bool(dev(m).get("first_seen")) for m in (M0, M1, M2)], [True, True, True])
EOF

# Runs check.py and counts its PASS and FAIL lines with the others.
list_check() { # file phase
	python3 "$W/check.py" "$1" "$2" "$A0" "$A1" "$A2" >"$W/check.out" 2>&1
	cat "$W/check.out"
	p=$(grep -c '^PASS ' "$W/check.out")
	f=$(grep -c '^FAIL ' "$W/check.out")
	pass=$((pass + p))
	fail=$((fail + f))
	[ "$p" -gt 0 ] || bad "$2: check.py printed no result"
}

# --- phase 1: the table off --------------------------------------------------------
echo "--- table off"
config false
start_daemon
plugin_on lan_core
plugin_on "$ID"
echo "  lan_core apply_network: HTTP $(lan_apply)"
# The managed network with its reservations, and its one port.
api POST /api/managed-networks '{"name": "inv-m", "bridge_mode": "create", "bridge": "br-m", "bridge_mtu": 0,
  "bridge_vlan_aware": false, "uplink_interface": "wan0", "ipv4_enabled": true, "ipv4_cidr": "192.168.50.1/24",
  "ipv4_gateway": "", "ipv4_pool_start": "192.168.50.100", "ipv4_pool_end": "192.168.50.150", "ipv4_dns_servers": "",
  "ipv6_enabled": false, "auto_egress_nat": true, "remark": ""}' >"$W/mn.json"
echo "  managed network: HTTP $(cat "$W/code")"
MN=$(py "d.get('id') or (d.get('item') or {}).get('id') or ''" <"$W/mn.json")
[ -n "$MN" ] || { echo "no managed network id: $(cut -c1-300 "$W/mn.json")"; exit 1; }
attach_lan2
api POST /api/managed-network-reservations "{\"managed_network_id\": $MN, \"mac_address\": \"$M2\", \"ipv4_address\": \"192.168.50.20\", \"remark\": \"printer\"}" >/dev/null
echo "  reservation for c2: HTTP $(cat "$W/code")"
api POST /api/managed-network-reservations "{\"managed_network_id\": $MN, \"mac_address\": \"$MA\", \"ipv4_address\": \"192.168.50.21\", \"remark\": \"absent\"}" >/dev/null
echo "  reservation for the absent device: HTTP $(cat "$W/code")"
i=0
until ip link show br-lan >/dev/null 2>&1; do
	i=$((i + 1))
	[ $i -lt 50 ] || { echo "br-lan did not appear"; tail -5 "$OUT/veer.log" | cut -c1-240; exit 1; }
	sleep 0.2
done
if ! ip -6 addr show dev br-lan | grep -q "2001:db8:1::1/64"; then
	echo "  NOTE lan_core did not put 2001:db8:1::1 on br-lan; added by hand"
	ip -6 addr add 2001:db8:1::1/64 dev br-lan nodad
fi

A0=$(lease_of c0 --hostname laptop-a)
A1=$(lease_of c1 --hostname phone-b --client-id ff00112233)
A2=$(lease_of c2 --hostname printer-c)
O3=$(client c3 discover eth0 --hostname offer-only --timeout 3 | py "d.get('offered', 'none')")
echo "  leases: c0 $A0, c1 $A1, c2 $A2; c3 was offered ${O3:-none}"
[ "$A0" != none ] && [ "$A1" != none ] && [ "$A2" != none ] || { echo "a client got no lease"; tail -8 "$OUT/veer.log" | cut -c1-240; exit 1; }
ip netns exec c0 ip addr add "$A0/24" dev eth0
ip netns exec c0 ip route add default via 192.168.1.1
ip netns exec c0 ip -6 addr add 2001:db8:1::a/64 dev eth0 nodad
ip netns exec c0 ip -6 addr add 2001:db8:1::b/64 dev eth0 nodad
ip netns exec c1 ip addr add "$A1/24" dev eth0
ip netns exec c1 ip route add default via 192.168.1.1
ip netns exec c2 ip addr add "$A2/24" dev eth0
ip netns exec c2 ip route add default via 192.168.50.1
# The router's neighbour entries (and the bridges' learned ports) come from
# these exchanges.
touch_clients() {
	ip netns exec c0 ping -c1 -W1 192.168.1.1 >/dev/null 2>&1
	ip netns exec c0 ping -6 -c1 -W1 -I 2001:db8:1::a 2001:db8:1::1 >/dev/null 2>&1
	ip netns exec c0 ping -6 -c1 -W1 -I 2001:db8:1::b 2001:db8:1::1 >/dev/null 2>&1
	ip netns exec c1 ping -c1 -W1 192.168.1.1 >/dev/null 2>&1
	ip netns exec c2 ping -c1 -W1 192.168.50.1 >/dev/null 2>&1
}
touch_clients
check "list (table off): HTTP" "$(list_to "$W/off.json")" 200
list_check "$W/off.json" off

# --- phase 2: saved at stop, the table on after a cold start --------------------------
echo "--- stop, then the table on (cold start)"
stop_daemon
saved=$(python3 -c "
import sqlite3
c = sqlite3.connect('$W/d/forward.db')
print(' '.join(sorted('%s/%s/%s' % r for r in c.execute('SELECT bridge, mac, hostname FROM dhcpv4_leases'))))" 2>&1)
check "leases saved at stop" "$saved" "br-lan/$M0/laptop-a br-lan/$M1/phone-b br-m/$M2/printer-c"
config true
start_daemon
lan_apply >/dev/null
attach_lan2
i=0
until grep -q "dhcpv4 on br-lan: restored" "$OUT/veer.log" && grep -q "dhcpv4 on br-m: restored" "$OUT/veer.log"; do
	i=$((i + 1))
	[ $i -lt 100 ] || break
	sleep 0.2
done
grep "restored .* saved lease" "$OUT/veer.log" | sed 's/^[0-9/ :]*/  log: /' | cut -c1-200
check "restored at the cold start" "$(grep -c 'restored [0-9]* of [0-9]* saved lease' "$OUT/veer.log")" 2
touch_clients
check "list (table on, before any renewal): HTTP" "$(list_to "$W/cold.json")" 200
list_check "$W/cold.json" cold
# A renewal without a host name keeps the address and the name.
R0=$(client c0 renew eth0 "$A0" --timeout 3 | py "d.get('address', d.get('error', ''))")
check "c0 renews without a host name: same address" "$R0" "$A0"
list_to "$W/renew.json" >/dev/null
check "c0 keeps its host name after that renewal" "$(py "[x['hostname'] for x in d['devices'] if x['mac'] == '$M0']" <"$W/renew.json")" "['laptop-a']"

# devices.list through a plugin: the same devices as the API.
host_call devices.list '[]' >"$W/plugin.json"
check "devices.list through the probe: HTTP" "$(cat "$W/code")" 200
api GET /api/devices >"$W/api.json"
same=$(python3 -c "
import json
p = json.load(open('$W/plugin.json'))
p = p.get('result', p)
p = p.get('value', p)
a = json.load(open('$W/api.json'))
key = lambda l: [(x['mac'], x['hostname'], x['interface'], x['port'], x['sources'], x.get('lease', {}).get('address'), x.get('reservation')) for x in l['devices']]
print('same' if key(p) == key(a) and p.get('enabled') == a.get('enabled') else 'differs: %s' % json.dumps(p)[:300])" 2>&1)
check "devices.list returns what GET /api/devices does" "$same" same

# What one list call costs, after the stale-neighbour confirmation of the
# first one (at most every 30 s).
: >"$W/times"
n=0
while [ $n -lt 20 ]; do
	curl -sS -o /dev/null -w '%{time_total}\n' -H "Authorization: Bearer $TOKEN" "$URL/api/devices" >>"$W/times"
	n=$((n + 1))
done
echo "NOTE one GET /api/devices (4 devices, 2 LAN bridges): $(sort -n "$W/times" | awk '{v[NR]=$1} END {printf "median %.2f ms, max %.2f ms over %d calls", v[int((NR+1)/2)]*1000, v[NR]*1000, NR}')"

# --- phase 3: a hot restart -----------------------------------------------------------
echo "--- hot restart"
: >"$W/d/.hot-restart-kernel"
stop_daemon
start_daemon
# The marker belongs to whoever asks for the hot restart; the daemon leaves
# it, and the last stop below is an ordinary one.
rm -f "$W/d/.hot-restart-kernel"
lan_apply >/dev/null
attach_lan2
i=0
until [ "$(grep -c 'restored [0-9]* of [0-9]* saved lease' "$OUT/veer.log")" -ge 4 ]; do
	i=$((i + 1))
	[ $i -lt 100 ] || break
	sleep 0.2
done
check "restored again after the hot restart" "$(grep -c 'restored [0-9]* of [0-9]* saved lease' "$OUT/veer.log")" 4
grep -c "hot restart" "$OUT/veer.log" | sed 's/^/  hot restart lines in the log: /'
touch_clients
check "list (after the hot restart): HTTP" "$(list_to "$W/hot.json")" 200
list_check "$W/hot.json" hot

# --- phase 4: a device that leaves goes offline ------------------------------------------
echo "--- c1 leaves"
ip netns exec c1 ip link set eth0 down
t0=$(date +%s)
gone=
while [ $(($(date +%s) - t0)) -lt 150 ]; do
	list_to "$W/gone.json" >/dev/null
	if [ "$(py "[x['online'] for x in d['devices'] if x['mac'] == '$M1']" <"$W/gone.json")" = "[False]" ]; then
		gone=$(($(date +%s) - t0))
		break
	fi
	sleep 2
done
if [ -n "$gone" ]; then
	ok "c1 shows offline ${gone} s after it left (the list polled every 2 s)"
else
	bad "c1 still online 150 s after it left: $(py "[x for x in d['devices'] if x['mac'] == '$M1']" <"$W/gone.json" | cut -c1-300)"
fi
check "c1 keeps its lease entry while offline" "$(py "[(x['online'], x['hostname'], x['sources']) for x in d['devices'] if x['mac'] == '$M1']" <"$W/gone.json")" "[(False, 'phone-b', ['table', 'lease'])]"
stop_daemon

echo "RESULT pass=$pass fail=$fail"
