#!/usr/bin/env python3
"""Ports that join and leave a steered LAN bridge, on a test machine
(docs/plugins/vpn_core/DESIGN-V2.md 2.1.4): the connections of the devices
on the other ports go on. Runs as root inside netns_wrap.sh; run.sh starts
it. The network is direct.py's, with the LAN on a bridge:

  c0 (192.168.1.10) -- lan0 --+
  c2 (192.168.1.12) -- lan2 --+-- vmbr0 [router] wan0 -- up
  c9 (192.168.1.19) -- veth_dp0, comes and goes

A connection whose flow is evicted gets another NAT port and ends, so the
open connections of c0 and c2 show an eviction that reached too far.

environment: as direct.py. Every check prints PASS or FAIL; the last line is
"RESULT pass=N fail=N".
"""
import json
import os
import re
import shutil
import subprocess
import sys
import time

import direct as rig
from direct import OTHER4, W, act, api, check, sh, wait

PORT = "veth_dp0"
FAR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "direct.py")


def there(ns, *words, background=False):
    command = ["ip", "netns", "exec", ns, sys.executable, FAR, "client", *words]
    return subprocess.Popen(command, stdout=subprocess.PIPE, text=True) if background else sh(*command).strip()


def attach(dev, ns, host):
    """A port of the bridge with a client behind it, and its ifindex."""
    if ns not in sh("ip", "netns", "list"):
        sh("ip", "netns", "add", ns)
    sh("ip", "link", "add", dev, "type", "veth", "peer", "name", "eth0", "netns", ns)
    sh("ip", "-n", ns, "link", "set", "eth0", "address", f"02:00:00:00:02:{host:02x}")
    sh("ip", "-n", ns, "addr", "add", f"192.168.1.{host}/24", "dev", "eth0")
    sh("ip", "-n", ns, "link", "set", "eth0", "up")
    sh("ip", "-n", ns, "route", "add", "default", "via", "192.168.1.1")
    sh("ip", "link", "set", dev, "master", "vmbr0", "up")
    return int(open(f"/sys/class/net/{dev}/ifindex").read())


def network():
    keys = rig.network()
    sh("ip", "link", "add", "vmbr0", "type", "bridge", "forward_delay", "0")
    # A bridge takes the address of one of its ports: not the one that goes.
    sh("ip", "link", "set", "vmbr0", "address", "02:00:00:00:01:01", "up")
    sh("ip", "addr", "flush", "dev", "lan0")
    sh("ip", "link", "set", "lan0", "master", "vmbr0")
    sh("ip", "addr", "add", "192.168.1.1/24", "dev", "vmbr0")
    attach("lan2", "c2", 12)
    return keys


def log():
    return open(rig.OUT + "/veer.log").read()


def evicted(since):
    """The filters of the evictions that found flows."""
    return re.findall(r"evicted \d+ flow entr\(ies\) matching (\{.*?\})", log()[since:])


def steered():
    """Where the hook is bound; steering_get says where it belongs now."""
    return api("GET", "/api/plugins/vpn_core/resources/hook_bindings/steer")[1]["data"]["interfaces"]


def rules(*rows):
    return act("steering_apply", plan={"interfaces": ["vmbr0"], "bypass": [], "rules": [
        {"match": match, "value": value, "action": "exit", "exit": "box", "ipv6": "block", "enabled": True} for match, value in rows]})[0]


def cycles(what, count, leave):
    """Open connections of c0 and c2 while a port comes and goes."""
    print(f"--- {what}")
    stop = f"{W}/stop-{what.replace(' ', '-')}"
    held = {ns: there(ns, "held", stop, OTHER4, background=True) for ns in ("c0", "c2")}
    loop = there("c0", "loop", stop, OTHER4, background=True)
    cycles.background += [*held.values(), loop]
    time.sleep(1)
    since, indexes, came, gone = len(log()), [], [], []
    for n in range(count):
        indexes.append(attach(PORT, "c9", 19))
        # Until the hook runs there, the port uses the default uplink.
        came.append(wait(lambda: PORT in steered() and there("c9", "way", OTHER4) == "exit", 15))
        if n == 0:
            cycles.background.append(there("c9", "held", stop, OTHER4, background=True))
            time.sleep(0.5)
        leave()
        gone.append(wait(lambda: PORT not in steered(), 15))
        if os.path.exists("/sys/class/net/" + PORT):
            sh("ip", "link", "del", PORT)
    time.sleep(1)
    open(stop, "w").close()
    check("the port's device uses the exit while it is there", (came, gone), ([True] * count,) * 2)
    for ns, process in held.items():
        result = json.loads(process.communicate(timeout=20)[0])
        check(f"the open connection of {ns} went on", (result["way"], result["error"]), ("exit", ""))
        print(f"     {result['beats']} beats, longest gap {result['gap_ms']} ms")
    seen = json.loads(loop.communicate(timeout=20)[0])
    print(f"     new connections of c0 meanwhile: {seen}")
    check("none took the default uplink", {k: v for k, v in seen.items() if k.endswith("direct")}, {})
    filters = [json.loads(text) for text in evicted(since)]
    print(f"     evictions that found flows: {filters}")
    check("only flows of the port were evicted", [f for f in filters if f.get("in_interface") != PORT and f.get("in_ifindex") not in indexes], [])
    check("the open connection of the port was, once it had left", any(f.get("in_ifindex") == indexes[0] for f in filters), True)
    failed = log()[since:].count("Steering flow eviction failed")
    check("no eviction failed", failed, 0)


cycles.background = []


def main():
    for path in (W, rig.OUT):
        shutil.rmtree(path, ignore_errors=True)
    for path in (W + "/plugins", W + "/www", rig.OUT):
        os.makedirs(path)
    for name in ("wan_core", "vpn_core"):
        shutil.copytree(f"{rig.PLUGINS}/{name}", f"{W}/plugins/{name}")
    router_key, vps_public = network()
    json.dump({"web_bind": "127.0.0.1", "web_port": rig.PORT, "web_token": rig.TOKEN, "plugin_admin_token": rig.ADMIN, "plugins_enabled": True,
               "plugins_dataplane_enabled": True, "plugins_min_sandbox_level": "none", "plugins_dir": W + "/plugins", "default_engine": "auto"}, open(W + "/config.json", "w"))
    sides = [subprocess.Popen(["ip", "netns", "exec", ns, sys.executable, FAR, "far", name]) for ns, name in (("up", "direct"), ("vps", "exit"))]
    try:
        rig.start()
        print("plugins:", {p["id"]: f'{p["version"]} {p["status"]}' for p in api("GET", "/api/plugins")[1]["plugins"] if p["id"] in ("wan_core", "vpn_core")})
        check("egress NAT", api("POST", "/api/egress-nats", {"parent_interface": "vmbr0", "out_interface": "wan0", "protocol": "tcp+udp+icmp"})[0] < 300, True)
        api("POST", "/api/plugins/vpn_core/resources/profiles", {"key": "box", "enabled": True, "data": {
            "driver": "wireguard", "slot": 1, "mtu": 1420, "addresses": ["10.77.0.1/32"],
            "peers": [{"public_key": vps_public, "endpoint": "198.51.100.2:51820", "allowed_ips": ["0.0.0.0/0"], "keepalive": 5}]}})
        act("set_key", key="box", value=router_key)
        check("the exit applies", act("apply", key="box")[0] < 300, True)
        check("a rule for the bridge", rules(("interface", "vmbr0")), 200)
        check("its ports are steered", wait(lambda: steered() == ["lan0", "lan2"], 10), True)
        check("both devices use the exit", wait(lambda: [there(ns, "way", OTHER4) for ns in ("c0", "c2")] == ["exit"] * 2, 20), True)

        cycles("an interface deleted", 4, lambda: sh("ip", "link", "del", PORT))
        cycles("a port taken out of the bridge", 2, lambda: sh("ip", "link", "set", PORT, "nomaster"))
        check("rules for the devices", rules(("mac", rig.MAC), ("source", "192.168.1.12"), ("source", "192.168.1.19")), 200)
        cycles("rules for devices", 3, lambda: sh("ip", "link", "del", PORT))

        print("--- another choice still moves the bridge")
        stop = W + "/stop-choice"
        held = there("c0", "held", stop, OTHER4, background=True)
        cycles.background.append(held)
        time.sleep(1)
        check("no rules", rules(), 200)
        time.sleep(1)
        open(stop, "w").close()
        result = json.loads(held.communicate(timeout=20)[0])
        check("the open connection was moved off the exit", result["error"] != "", True)
        check("new ones use the default uplink", there("c0", "way", OTHER4), "direct")
    finally:
        for process in cycles.background:
            if process.poll() is None:
                process.kill()
        if rig.daemon and rig.daemon.poll() is None:
            rig.daemon.terminate()
            rig.daemon.wait(60)
        for process in sides:
            process.kill()
        print("panic lines in the daemon log:", log().lower().count("panic"))
        shutil.rmtree(W, ignore_errors=True)
    print(f"RESULT pass={rig.passed} fail={rig.failed}")
    sys.exit(bool(rig.failed))


if __name__ == "__main__":
    main()
