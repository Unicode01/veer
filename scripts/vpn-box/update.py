#!/usr/bin/env python3
"""VPN Core updated and stepped back under steered clients, on a test machine
(docs/plugins/vpn_core/DESIGN-V2.md 2.1.3 and 2.1.4): nobody uses the default
uplink meanwhile, and open connections go on. Runs as root inside
netns_wrap.sh; run.sh starts it. The network is ports.py's.

  old/  the plugin directory of an earlier release, with its library

From old/ to the plugin of this tree, a hot and a cold restart of the daemon,
back to old/ and forward again, under a rule for the bridge and one for a
device; then back and forward once more under a single rule for one port,
which is the only entry of its map.

environment: as direct.py. Every check prints PASS or FAIL; the last line is
"RESULT pass=N fail=N".
"""
import json
import os
import shutil
import signal
import subprocess
import sys
import time

import direct as rig
from direct import OTHER4, W, act, api, check, wait
from ports import FAR, evicted, log, network, rules, steered, there

NEW = f"{rig.PLUGINS}/vpn_core"
OLD = os.path.join(rig.HERE, "old")
MAPS = ("steer_links", "steer_ifaces", "steer_macs", "steer_ports", "steer_config")


def running():
    return next(f'{p["version"]} {p["status"]}' for p in api("GET", "/api/plugins")[1]["plugins"] if p["id"] == "vpn_core")


def version(directory):
    return json.load(open(f"{directory}/plugin.json"))["version"] + " active"


def swap(source):
    """The whole directory at once, as `veer plugin update` does."""
    shutil.copytree(source, W + "/vpn_core.new")
    os.rename(W + "/plugins/vpn_core", W + "/vpn_core.gone")
    os.rename(W + "/vpn_core.new", W + "/plugins/vpn_core")
    shutil.rmtree(W + "/vpn_core.gone")
    out = subprocess.run([rig.VEER, "plugin", "reload", "vpn_core", "--socket", W + "/api.sock"], capture_output=True, text=True)
    check("the reload is accepted", (out.returncode, (out.stdout + out.stderr).strip()[-300:] if out.returncode else ""), (0, ""))


def restart(hot):
    if hot:
        open(rig.MARKER, "w").close()
    rig.daemon.send_signal(signal.SIGTERM)
    rig.daemon.wait(60)
    rig.start()


def during(what, change, want, clients=("c0", "c2"), goes_on=True):
    print(f"--- {what}")
    during.count += 1
    stop = f"{W}/stop-{during.count}"
    loops = {ns: there(ns, "loop", stop, OTHER4, background=True) for ns in clients}
    held = {ns: there(ns, "held", stop, OTHER4, background=True) for ns in clients}
    during.background += [*loops.values(), *held.values()]
    time.sleep(1.5)
    since = len(log())
    change()
    check("the version", (wait(lambda: running() == want, 40), running()), (True, want))
    check("the devices use the exit", wait(lambda: all(there(ns, "way", OTHER4) == "exit" for ns in clients), 40), True)
    # Past the map check, which writes what the first sync could not.
    time.sleep(7)
    open(stop, "w").close()
    for ns, loop in loops.items():
        seen = json.loads(loop.communicate(timeout=20)[0])
        print(f"     {ns}: {seen}")
        check(f"no new connection of {ns} took the default uplink", {k: v for k, v in seen.items() if k.endswith("direct")}, {})
    for ns, process in held.items():
        result = json.loads(process.communicate(timeout=20)[0])
        print(f"     open connection of {ns}: {result}")
        if goes_on:
            check(f"the open connection of {ns} went on", (result["way"], result["error"]), ("exit", ""))
    print("     evictions that found flows:", evicted(since))
    print("     entries:", {name: rig.kernel_count(name) for name in MAPS})


during.background, during.count = [], 0


def main():
    for path in (W, rig.OUT):
        shutil.rmtree(path, ignore_errors=True)
    for path in (W + "/plugins", W + "/www", rig.OUT):
        os.makedirs(path)
    shutil.copytree(f"{rig.PLUGINS}/wan_core", f"{W}/plugins/wan_core")
    shutil.copytree(OLD, f"{W}/plugins/vpn_core")
    router_key, vps_public = network()
    json.dump({"web_bind": "127.0.0.1", "web_port": rig.PORT, "web_token": rig.TOKEN, "plugin_admin_token": rig.ADMIN, "plugins_enabled": True,
               "plugins_dataplane_enabled": True, "plugins_min_sandbox_level": "none", "plugins_dir": W + "/plugins", "default_engine": "auto"}, open(W + "/config.json", "w"))
    sides = [subprocess.Popen(["ip", "netns", "exec", ns, sys.executable, FAR, "far", name]) for ns, name in (("up", "direct"), ("vps", "exit"))]
    try:
        rig.start()
        check("the old version runs", running(), version(OLD))
        check("egress NAT", api("POST", "/api/egress-nats", {"parent_interface": "vmbr0", "out_interface": "wan0", "protocol": "tcp+udp+icmp"})[0] < 300, True)
        api("POST", "/api/plugins/vpn_core/resources/profiles", {"key": "box", "enabled": True, "data": {
            "driver": "wireguard", "slot": 1, "mtu": 1420, "addresses": ["10.77.0.1/32"],
            "peers": [{"public_key": vps_public, "endpoint": "198.51.100.2:51820", "allowed_ips": ["0.0.0.0/0"], "keepalive": 5}]}})
        act("set_key", key="box", value=router_key)
        check("the exit applies", act("apply", key="box")[0] < 300, True)
        check("a rule for the bridge and one for c0", rules(("interface", "vmbr0"), ("mac", rig.MAC)), 200)
        check("its ports are steered", wait(lambda: steered() == ["lan0", "lan2"], 10), True)
        check("both devices use the exit", wait(lambda: [there(ns, "way", OTHER4) for ns in ("c0", "c2")] == ["exit"] * 2, 20), True)

        during("an update", lambda: swap(NEW), version(NEW))
        during("a hot restart", lambda: restart(True), version(NEW))
        during("a cold restart", lambda: restart(False), version(NEW), goes_on=False)
        during("a step back", lambda: swap(OLD), version(OLD))
        during("the update again", lambda: swap(NEW), version(NEW))

        check("one rule for one port", rules(("interface", "lan2")), 200)
        check("only its device uses the exit", wait(lambda: [there(ns, "way", OTHER4) for ns in ("c0", "c2")] == ["direct", "exit"], 20), True)
        during("a step back with one entry", lambda: swap(OLD), version(OLD), ("c2",))
        during("the update with one entry", lambda: swap(NEW), version(NEW), ("c2",))

        check("no rules", rules(), 200)
        check("both use the default uplink", wait(lambda: [there(ns, "way", OTHER4) for ns in ("c0", "c2")] == ["direct"] * 2, 20), True)
    finally:
        for process in during.background:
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
