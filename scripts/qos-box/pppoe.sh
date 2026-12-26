# shellcheck shell=sh disable=SC2154 # W, OUT, act, check and plugin_state are the caller's
# A PPPoE line for the runs of this directory, sourced by sqm.sh and
# limit.sh: accel-ppp (/opt/accel-ppp, as ppp-setup.sh builds it) in
# the server's namespace, and a dial of pppoe_client through wan_core over
# wan0, with veerl0 as the interface egress NAT sends to.
pppoe_needs() {
	[ -x /opt/accel-ppp/sbin/accel-pppd ] && [ -d /sys/module/pppoe ] || {
		echo "pppoe needs /opt/accel-ppp and the PPP modules (scripts/qos-box/ppp-setup.sh)"
		return 1
	}
}
pppoe_server() { # namespace interface
	printf 'rb * rb 198.18.0.2\n' >"$W/chap-secrets"
	cat >"$W/accel-ppp.conf" <<CONF
[modules]
log_file
pppoe
auth_pap
auth_chap_md5
auth_mschap_v2
chap-secrets
ippool

[core]
log-error=$OUT/accel-core.log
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
interface=$2
ac-name=qos-ac

[ip-pool]
gw-ip-address=8.8.8.8
198.18.0.2-9

[chap-secrets]
gw-ip-address=8.8.8.8
chap-secrets=$W/chap-secrets

[log]
log-file=$OUT/accel-ppp.log
log-emerg=$OUT/accel-emerg.log
copy=1
level=3
CONF
	ip netns exec "$1" /opt/accel-ppp/sbin/accel-pppd -c "$W/accel-ppp.conf" -d -p "$W/accel.pid" || {
		echo "accel-pppd did not start"
		return 1
	}
}
pppoe_server_stop() {
	if [ -s "$W/accel.pid" ]; then
		# accel-pppd ends its sessions before it exits: wait for it, so the
		# run leaves no process behind.
		a_pid=$(cat "$W/accel.pid")
		kill "$a_pid" 2>/dev/null
		i=0
		while kill -0 "$a_pid" 2>/dev/null && [ $i -lt 50 ]; do
			sleep 0.2
			i=$((i + 1))
		done
		kill -9 "$a_pid" 2>/dev/null
	fi
}
pppoe_dial() {
	plugin_state wan_core true
	plugin_state pppoe_client true
	sleep 1
	check "wan_core prepare_handoff" "$(act wan_core prepare_handoff '{
  "wan_id": "rb", "profile_key": "rb", "driver": "pppoe", "driver_plugin": "pppoe_client",
  "state": "prepared", "usable": false,
  "real_interface": "wan0", "local_interface": "veerl0", "pipeline_interface": "veerp0",
  "handoff_mode": "segmented_veth", "mtu": 1492, "addresses": ["198.18.0.2/32"],
  "install_default_route": true,
  "routes": [{"dst":"8.8.8.8/32","dev":"veerl0","src":"198.18.0.2"}]
}')" 200
	dialled=
	for attempt in 1 2 3 4 5; do
		if [ "$(act pppoe_client traffic_probe '{
  "interface": "wan0", "wan_interface": "wan0", "local_interface": "veerl0", "pipeline_interface": "veerp0",
  "wan_id": "rb", "profile_key": "rb",
  "username": "rb", "password": "rb",
  "negotiate_ipv4": true, "negotiate_ipv6": false,
  "request_ipv6_address": false, "request_ipv6_router": false, "request_pd": false,
  "prepare_interfaces": true, "sync_hook_bindings": true, "apply_hook_bindings": true,
  "send_padt": false, "post_session_control_ms": 5000,
  "decap_mode": "auto", "wan_core_sync": true, "wan_core_required": true, "wan_core_apply": true
}')" = 200 ]; then
			dialled=$attempt
			break
		fi
		sleep 2
	done
	check "pppoe_client dialled (attempt)" "${dialled:-none}" 1
}
