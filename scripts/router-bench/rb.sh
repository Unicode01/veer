#!/bin/sh
# Router comparison, one router under test (DUT) on one WAN type, run inside
# netns_wrap.sh's private network/mount namespace, which is the router:
#
#   cli netns            router (this netns)                     srv netns
#   eth0 192.168.1.100 -- lan0 [br-lan 192.168.1.1]  wan0 ------ eth0
#                                                    ipoe:  203.0.113.2/24 <-> 203.0.113.1/24, 8.8.8.8 on lo
#                                                    pppoe: PPPoE client <-> accel-ppp (kernel-mode BRAS),
#                                                           198.18.0.2 <-> 8.8.8.8 (the AC's ppp address)
#
# Every generator (iperf3, netperf, the Go perf helper) talks from cli to
# 8.8.8.8 in srv, so all traffic crosses the router and its NAT.
#
# usage: rb.sh <dut> <wan> <out dir>
#   dut: plain   routing only, no NAT (reference floor)
#        ipt     iptables-legacy MASQUERADE + stateful FORWARD (x_tables)
#        iptnft  the same rules through iptables-nft (Debian 12's default iptables)
#        nft     nftables masquerade + stateful forward chain
#        nftft   nft + software flowtable (flow offload)
#        owrt    OpenWrt 25.12 (official rootfs: procd, netifd, fw4, pppd 2.5) default firewall
#        owrtft  OpenWrt with software flow offloading on (fw4 flowtable)
#        veer    Veer (RB_VEER) with lan_core egress NAT; PPPoE through pppoe_client
#        veerk   the same with the veer_kfuncs module (RB_VEERK: a veer binary
#                whose directory holds kernel/<uname -r>/veer_kfuncs.ko);
#                PPPoE through the module's direct_gro boundary
#   wan: ipoe | pppoe
# environment: RB_VEER, RB_PLUGINS, RB_GODRV, RB_OWRT_TGZ, RB_ROUND, RB_TESTS,
#   RB_SECONDS, RB_IDLE_SECONDS, RB_CONNS, RB_FIXED_PPS (see rbmeasure.py)
#   RB_VEER_CFG: extra fields for Veer's config.json, each with its comma,
#     e.g. '"kernel_flows_map_limit": 262144, "kernel_nat_map_limit": 262144,'
#     (on a 1 GB host the adaptive flow table holds 65536 entries, two per
#     flow: enough for one 40000-flow test per router, not for several)
set -u
DUT=$1 WAN=$2 OUT=$3
D=$(cd "$(dirname "$0")" && pwd)
: "${RB_VEER:=/dev/shm/rb/veer}"
: "${RB_VEERK:=/dev/shm/rb/k/veer}"
: "${RB_PLUGINS:=/dev/shm/rb/plugins}"
: "${RB_OWRT_TGZ:=/root/owrt/rootfs.tar.gz}"
: "${RB_ROUND:=1}"
if [ "$DUT" = veerk ]; then
	RB_VEER=$RB_VEERK
	: "${RB_PPPOE_HANDOFF:=direct_gro}"
fi
: "${RB_PPPOE_HANDOFF:=segmented_veth}"
W=/dev/shm/rb/work-$DUT-$WAN
OWROOT=/dev/shm/rb/owrt-root
TOKEN=rb-bench-token
PORT=18980
VEER_PID=
PPPD_PID=
mkdir -p "$OUT"
rm -rf "$W"; mkdir -p "$W"
LOG=$OUT/setup-$DUT-$WAN-r$RB_ROUND.log
exec 3>&1
exec >>"$LOG" 2>&1
say() { echo "[$(date +%T)] $*"; echo "[$(date +%T)] $DUT/$WAN r$RB_ROUND: $*" >&3; }
fail() { say "FAIL: $*"; echo "{\"dut\":\"$DUT\",\"wan\":\"$WAN\",\"round\":$RB_ROUND,\"test\":\"setup\",\"error\":\"$*\"}" >>"$OUT/results.jsonl"; exit 1; }

MYNS=$(readlink /proc/self/ns/net)
# Every process in this test's namespaces dies at the end: the router netns
# (this one), cli and srv. Our own shell and its ancestors are spared.
kill_ns_procs() {
	spare=" $$ "
	p=$$
	while [ "$p" -gt 1 ] 2>/dev/null; do
		p=$(awk '{print $4}' "/proc/$p/stat" 2>/dev/null || echo 1)
		spare="$spare$p "
	done
	nss="$MYNS"
	for n in cli srv; do
		[ -e "/run/netns/$n" ] && nss="$nss $(ip netns exec "$n" readlink /proc/self/ns/net)"
	done
	for sig in TERM KILL; do
		for pd in /proc/[0-9]*; do
			pid=${pd#/proc/}
			case "$spare" in *" $pid "*) continue ;; esac
			ns=$(readlink "$pd/ns/net" 2>/dev/null) || continue
			for n in $nss; do
				if [ "$ns" = "$n" ]; then kill -"$sig" "$pid" 2>/dev/null; break; fi
			done
		done
		[ "$sig" = TERM ] && sleep 1
	done
}
cleanup() {
	set +e
	say "cleanup"
	if [ -n "$VEER_PID" ]; then
		kill "$VEER_PID" 2>/dev/null
		i=0
		while kill -0 "$VEER_PID" 2>/dev/null && [ $i -lt 30 ]; do sleep 0.5; i=$((i + 1)); done
		sleep 1
	fi
	# Veer unloads the module it loaded; make sure the next case starts without it
	if lsmod | grep -q '^veer_kfuncs '; then say "veer_kfuncs still loaded, rmmod"; rmmod veer_kfuncs; fi
	case $DUT in owrt*) sh "$D/owrt.sh" stop "$OWROOT" ;; esac
	kill_ns_procs
	iptables-legacy -t nat -F 2>/dev/null; iptables-legacy -F 2>/dev/null; iptables-legacy -t mangle -F 2>/dev/null
	nft flush ruleset 2>/dev/null
	ip netns del cli 2>/dev/null; ip netns del srv 2>/dev/null
	mkdir -p "$OUT/work-$DUT-$WAN-r$RB_ROUND"; cp "$W"/*.log "$W"/*.json "$W"/*.conf "$W"/*.nft "$OUT/work-$DUT-$WAN-r$RB_ROUND/" 2>/dev/null
	rm -rf "$W"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

topology() {
	ip netns add cli
	ip netns add srv
	ip link add lan0 type veth peer name eth0 netns cli
	ip link add wan0 type veth peer name eth0 netns srv
	for n in cli srv; do
		ip netns exec "$n" ip link set lo up
		ip netns exec "$n" ip link set eth0 up
		ip netns exec "$n" ip link set eth0 txqueuelen 10000
	done
	ip link set lan0 txqueuelen 10000
	ip link set wan0 txqueuelen 10000
	ip link set lan0 up
	ip link set wan0 up
	ip netns exec cli ip addr add 192.168.1.100/24 dev eth0
	ip netns exec cli ip route add default via 192.168.1.1
	# 40k+ short connections in a few seconds from one client address
	ip netns exec cli sysctl -qw net.ipv4.ip_local_port_range="1024 65000" net.ipv4.tcp_tw_reuse=1
	ip netns exec srv sysctl -qw net.ipv4.tcp_tw_reuse=1 net.core.somaxconn=4096 net.ipv4.tcp_max_syn_backlog=4096
	sysctl -qw net.ipv4.ip_forward=1
	case $WAN in
	ipoe)
		ip netns exec srv ip addr add 203.0.113.1/24 dev eth0
		ip netns exec srv ip addr add 8.8.8.8/32 dev lo
		;;
	pppoe)
		# accel-ppp: a kernel-mode PPPoE BRAS (Debian 12's pppoe-server has
		# no kernel mode: its user-space relay caps a session near 0.3 Gbit/s).
		# The AC's own address 8.8.8.8 also sits on lo so the servers' sockets
		# outlive a session.
		ip netns exec srv ip addr add 8.8.8.8/32 dev lo
		printf 'rb * rb 198.18.0.2\n' >"$W/chap-secrets"
		cat >"$W/accel-ppp.conf" <<EOF
[modules]
log_file
pppoe
auth_pap
auth_chap_md5
auth_mschap_v2
chap-secrets
ippool

[core]
log-error=$W/accel-core.log
thread-count=2

[common]
single-session=replace

[ppp]
verbose=1
min-mtu=1280
mtu=1492
mru=1492
ipv4=require
ipv6=deny
lcp-echo-interval=10
lcp-echo-failure=6
unit-cache=0

[pppoe]
verbose=1
interface=eth0
ac-name=rb-ac

[ip-pool]
gw-ip-address=8.8.8.8
198.18.0.2-9

[chap-secrets]
gw-ip-address=8.8.8.8
chap-secrets=$W/chap-secrets

[log]
log-file=$W/accel-ppp.log
log-emerg=$W/accel-emerg.log
copy=1
level=${RB_ACCEL_LOG:-3}
EOF
		ip netns exec srv /opt/accel-ppp/sbin/accel-pppd -c "$W/accel-ppp.conf" -d -p "$W/accel.pid" ||
			fail "accel-pppd did not start"
		;;
	esac
	if [ "${RB_CAPTURE:-0}" = 1 ]; then
		tcpdump -i wan0 -nn -e -vv -s 256 -l 'pppoed or pppoes' >"$W/capture.log" 2>&1 &
		sleep 0.5
	fi
}

# The LAN bridge as every non-Veer, non-OpenWrt DUT has it.
lan_bridge() {
	ip link add br-lan type bridge
	ip link set lan0 master br-lan
	ip addr add 192.168.1.1/24 dev br-lan
	ip link set br-lan up
}

# Linux pppd (2.4.9, kernel-mode PPPoE through rp-pppoe.so) as the WAN.
pppd_up() {
	pppd plugin rp-pppoe.so nic-wan0 unit 0 noauth noipdefault defaultroute nodetach \
		persist maxfail 0 mtu 1492 mru 1492 lcp-echo-interval 10 lcp-echo-failure 3 \
		user rb password rb >"$W/pppd.log" 2>&1 &
	PPPD_PID=$!
	wait_wan ppp0
}

static_wan() {
	ip addr add 203.0.113.2/24 dev wan0
	ip route add default via 203.0.113.1
}

# Waits for an IPv4 address on $1 and a path to 8.8.8.8 from the router.
wait_wan() {
	i=0
	while [ $i -lt 300 ]; do
		if ip -4 addr show dev "$1" 2>/dev/null | grep -q inet && ping -c1 -W1 8.8.8.8 >/dev/null 2>&1; then
			return 0
		fi
		i=$((i + 1)); sleep 0.1
	done
	fail "WAN $1 did not come up"
}

wan_if() { if [ "$WAN" = pppoe ]; then echo ppp0; else echo wan0; fi; }

ipt_rules() { # $1: iptables binary
	I=$1; o=$(wan_if)
	$I -P FORWARD DROP
	$I -A FORWARD -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
	$I -A FORWARD -i br-lan -o "$o" -j ACCEPT
	$I -t nat -A POSTROUTING -o "$o" -j MASQUERADE
	[ "$WAN" = pppoe ] && $I -t mangle -A FORWARD -o "$o" -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
	$I -S; $I -t nat -S; $I -t mangle -S
}

nft_rules() { # $1: with flowtable
	o=$(wan_if)
	ft='' ftrule=''
	if [ "$1" = 1 ]; then
		# Software flow offload over the ingress devices: lan0 (bridge port)
		# and wan0 (PPPoE frames are parsed there), as fw4 does.
		ft="flowtable ft { hook ingress priority filter; devices = { lan0, wan0 }; }"
		ftrule="meta l4proto { tcp, udp } flow add @ft"
	fi
	mss=
	[ "$WAN" = pppoe ] && mss="oifname \"$o\" tcp flags syn tcp option maxseg size set rt mtu"
	cat >"$W/rules.nft" <<EOF
table inet rb {
	$ft
	chain forward {
		type filter hook forward priority filter; policy drop;
		$mss
		$ftrule
		ct state established,related accept
		iifname "br-lan" oifname "$o" accept
	}
	chain postrouting {
		type nat hook postrouting priority srcnat; policy accept;
		oifname "$o" masquerade
	}
}
EOF
	nft -f "$W/rules.nft" || fail "nft rules"
	nft list ruleset
}

# OpenWrt network/firewall configuration written before its first boot.
owrt_setup() {
	cat >"$W/uci.sh" <<EOF
r=\$1
cat >\$r/etc/config/network <<N
config interface 'loopback'
	option device 'lo'
	option proto 'static'
	option ipaddr '127.0.0.1'
	option netmask '255.0.0.0'
config globals 'globals'
	option packet_steering '0'
config device
	option name 'br-lan'
	option type 'bridge'
	list ports 'lan0'
config interface 'lan'
	option device 'br-lan'
	option proto 'static'
	option ipaddr '192.168.1.1'
	option netmask '255.255.255.0'
N
if [ "$WAN" = pppoe ]; then
cat >>\$r/etc/config/network <<N
config interface 'wan'
	option device 'wan0'
	option proto 'pppoe'
	option username 'rb'
	option password 'rb'
	option ipv6 '0'
N
else
cat >>\$r/etc/config/network <<N
config interface 'wan'
	option device 'wan0'
	option proto 'static'
	option ipaddr '203.0.113.2'
	option netmask '255.255.255.0'
	option gateway '203.0.113.1'
N
fi
if [ "$DUT" = owrtft ]; then
	sed -i "/^config defaults/a\\\\	option flow_offloading '1'" \$r/etc/config/firewall
fi
# no internet in the test: sysntpd would only retry its DNS lookups
rm -f \$r/etc/rc.d/S98sysntpd \$r/etc/rc.d/K*sysntpd
EOF
	sh "$D/owrt.sh" start "$RB_OWRT_TGZ" "$OWROOT" "$W/uci.sh" || fail "OpenWrt start"
	if [ "$WAN" = pppoe ]; then wait_wan pppoe-wan; else wait_wan wan0; fi
	# let fw4's reload after ifup settle
	sleep 5
	sh "$D/owrt.sh" exec "$OWROOT" nft list ruleset >"$W/owrt-ruleset.log" 2>&1
	grep -n "flowtable\|flow add\|masquerade\|maxseg" "$W/owrt-ruleset.log"
	sh "$D/owrt.sh" exec "$OWROOT" logread >"$W/owrt-logread-boot.log" 2>&1
}

api() { # method path [json]
	if [ $# -ge 3 ]; then
		curl -sS --fail-with-body --max-time 120 -X "$1" -H "Authorization: Bearer $TOKEN" \
			-H "Content-Type: application/json" -d "$3" "http://127.0.0.1:$PORT$2"
	else
		curl -sS --fail-with-body --max-time 60 -X "$1" -H "Authorization: Bearer $TOKEN" "http://127.0.0.1:$PORT$2"
	fi
}
action() { api POST "/api/plugins/$1/actions/$2" "{\"payload\":$3}"; }

veer_setup() {
	if [ "$DUT" = veer ] && lsmod | grep -q '^veer_kfuncs '; then
		rmmod veer_kfuncs || fail "veer_kfuncs is loaded"
	fi
	mkdir -p "$W/veer/plugins" "$W/veer/state"
	for p in pppoe_client wan_core lan_core; do cp -R "$RB_PLUGINS/$p" "$W/veer/plugins/"; done
	cat >"$W/veer/config.json" <<EOF
{
  "web_bind": "127.0.0.1",
  "web_port": $PORT,
  "web_token": "$TOKEN",
  "plugins_enabled": true,
  "plugins_dataplane_enabled": true,
  "plugins_dir": "$W/veer/plugins",
  ${RB_VEER_CFG:-}
  "default_engine": "auto"
}
EOF
	[ "$WAN" = ipoe ] && static_wan
	(cd "$W/veer" && exec env VEER_RUNTIME_STATE_DIR="$W/veer/state" "$RB_VEER" -config "$W/veer/config.json" >"$W/veer.log" 2>&1) &
	VEER_PID=$!
	i=0
	until api GET /api/plugins >/dev/null 2>&1; do
		i=$((i + 1)); [ $i -lt 150 ] || fail "Veer API not ready"
		kill -0 "$VEER_PID" 2>/dev/null || fail "Veer exited"
		sleep 0.2
	done
	egress=wan0
	wanref=
	if [ "$WAN" = pppoe ]; then
		egress=veerl0
		wanref='"wan_ref": "rb",'
		# RB_PPPOE_HANDOFF=direct_gro: the single veerwan boundary of the
		# veer_kfuncs module (dataplane.kfuncs.wan.v1); no pipeline veth.
		pipe='"pipeline_interface": "veerp0",'
		[ "$RB_PPPOE_HANDOFF" = direct_gro ] && pipe=
		action wan_core prepare_handoff '{
  "wan_id": "rb", "profile_key": "rb", "driver": "pppoe", "driver_plugin": "pppoe_client",
  "state": "prepared", "usable": false,
  "real_interface": "wan0", "local_interface": "veerl0", '"$pipe"'
  "handoff_mode": "'"$RB_PPPOE_HANDOFF"'", "mtu": 1492, "addresses": ["198.18.0.2/32"],
  "install_default_route": true,
  "routes": [{"dst":"8.8.8.8/32","dev":"veerl0","src":"198.18.0.2"}]
}' >"$W/wan-prepare.json" || fail "wan_core prepare_handoff"
		# pppoe_client's own timeouts, as a router would dial. Until fa6582e
		# the bench used "timeout_ms": 4000, "max_frames": 8 here: accel-ppp
		# sends its LCP Configure-Request about 20 ms after PADS, and older
		# clients missed it. Between fa6582e and cf3717e a window that long
		# could hang the first dial (the client resent its request only
		# after a silent window, never while accel kept talking); cf3717e
		# resends on the restart timer, so both settings dial first time.
		# RB_PPPOE_OPTS adds profile fields, e.g. '"timeout_ms": 4000,'.
		ok=
		for attempt in 1 2 3 4 5; do
			if action pppoe_client traffic_probe '{
  "interface": "wan0", "wan_interface": "wan0", "local_interface": "veerl0", '"$pipe"'
  "wan_id": "rb", "profile_key": "rb",
  "username": "rb", "password": "rb", '"${RB_PPPOE_OPTS:-}"'
  "negotiate_ipv4": true, "negotiate_ipv6": false,
  "request_ipv6_address": false, "request_ipv6_router": false, "request_pd": false,
  "prepare_interfaces": true, "sync_hook_bindings": true, "apply_hook_bindings": true,
  "send_padt": false, "post_session_control_ms": 5000,
  "decap_mode": "auto", "wan_core_sync": true, "wan_core_required": true, "wan_core_apply": true
}' >"$W/pppoe-dial-$attempt.json"; then ok=1; break; fi
			sleep 2
		done
		[ -n "$ok" ] || fail "pppoe_client traffic_probe"
		# actions return no result over HTTP: WAN Core's status names the boundary
		api GET /api/plugins/wan_core/resources/status/rb >"$W/wan-status.json"
		grep -q "\"handoff_mode\": *\"$RB_PPPOE_HANDOFF\"" "$W/wan-status.json" || fail "PPPoE handoff is not $RB_PPPOE_HANDOFF"
	fi
	action lan_core apply_network "{
  \"lan_id\": \"rb\", \"bridge\": \"br-lan\", \"ports\": [\"lan0\"], \"addresses\": [\"192.168.1.1/24\"],
  \"mtu\": 1500, $wanref \"wan_egress_interface\": \"$egress\",
  \"protocol\": \"tcp+udp+icmp\", \"auto_egress_nat\": true, \"dhcpv4_enabled\": ${RB_VEER_DHCP:-true},
  \"dhcpv4_pool_start\": \"192.168.1.100\", \"dhcpv4_pool_end\": \"192.168.1.200\"
}" >"$W/lan-apply.json" || fail "lan_core apply_network"
	wait_wan "$egress"
	api GET /api/egress-nats >"$W/egress-nats.json"
	api GET /api/kernel/runtime >"$W/kernel-runtime.json"
	helper=$(python3 -c 'import json,sys; m=json.load(open(sys.argv[1])).get("kernel_helper_module") or {}; print("loaded" if m.get("loaded") and m.get("available") else "absent", m.get("reason", ""))' "$W/kernel-runtime.json")
	say "veer_kfuncs: $helper"
	case "$DUT:$helper" in veerk:loaded*|veer:absent*) ;; *) fail "veer_kfuncs $helper for $DUT" ;; esac
	api GET /api/plugins/lan_core/resources/status/rb >"$W/lan-status.json"
}

say "setup ($(uname -r))"
t0=$(date +%s.%N)
topology
case $DUT in
plain)
	lan_bridge
	if [ "$WAN" = pppoe ]; then pppd_up; else static_wan; fi
	# no NAT: the server routes the LAN back
	if [ "$WAN" = pppoe ]; then
		sp=$(ip netns exec srv ip -o link show | sed -n 's/^[0-9]*: \(ppp[0-9]*\):.*/\1/p' | head -1)
		ip netns exec srv ip route add 192.168.1.0/24 dev "$sp"
	else
		ip netns exec srv ip route add 192.168.1.0/24 via 203.0.113.2
	fi
	;;
ipt | iptnft)
	lan_bridge
	if [ "$WAN" = pppoe ]; then pppd_up; else static_wan; fi
	if [ "$DUT" = ipt ]; then ipt_rules iptables-legacy; else ipt_rules iptables-nft; fi
	;;
nft | nftft)
	lan_bridge
	if [ "$WAN" = pppoe ]; then pppd_up; else static_wan; fi
	if [ "$DUT" = nftft ]; then nft_rules 1; else nft_rules 0; fi
	;;
owrt | owrtft)
	owrt_setup
	;;
veer | veerk)
	veer_setup
	;;
*) fail "unknown DUT $DUT" ;;
esac
t1=$(date +%s.%N)
ip netns exec cli ping -c 2 -W 1 8.8.8.8 >/dev/null || fail "no path from the LAN to 8.8.8.8"
say "up after $(awk -v a="$t0" -v b="$t1" 'BEGIN{printf "%.1f", b-a}') s"
ip -br link; ip -br addr; ip route

case $DUT in
veer | veerk) PIDS="tree:$VEER_PID" ;;
owrt*) PIDS="sh $D/owrt.sh pids $OWROOT" ;;
*) if [ -n "$PPPD_PID" ]; then PIDS="echo $PPPD_PID"; else PIDS="true"; fi ;;
esac

# RB_HOOK: a script run instead of rbmeasure.py, in this namespace with the
# router up (profiling, ad hoc tests); it may run rbmeasure.py itself.
if [ -n "${RB_HOOK:-}" ]; then
	say "hook $RB_HOOK"
	env RB_DUT="$DUT" RB_WAN="$WAN" RB_ROUND="$RB_ROUND" RB_OUT="$OUT" RB_DUT_PIDS="$PIDS" RB_WORK="$W" RB_D="$D" \
		RB_VEER_PID="$VEER_PID" RB_PORT="$PORT" RB_TOKEN="$TOKEN" sh "$RB_HOOK" 2>&1
	rc=$?
else
env RB_DUT="$DUT" RB_WAN="$WAN" RB_ROUND="$RB_ROUND" RB_OUT="$OUT" RB_SETUP_SECONDS="$(awk -v a="$t0" -v b="$t1" 'BEGIN{printf "%.1f", b-a}')" \
	RB_DUT_PIDS="$PIDS" RB_WORK="$W" python3 "$D/rbmeasure.py" 2>&1
rc=$?
fi
case $DUT in
veer | veerk)
	api GET /api/kernel/runtime >"$W/kernel-runtime-after.json" 2>/dev/null
	;;
owrt*)
	sh "$D/owrt.sh" exec "$OWROOT" logread >"$W/owrt-logread.log" 2>&1
	;;
esac
cat /proc/sys/net/netfilter/nf_conntrack_count 2>/dev/null | sed 's/^/conntrack entries at end: /'
say "done rc=$rc"
exit $rc
