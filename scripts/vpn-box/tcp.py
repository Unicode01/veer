#!/usr/bin/env python3
"""TCP of a proxy core's exit in the kernel, on a test machine
(docs/plugins/vpn_core/DESIGN-V2.md 4.14): a real sing-box takes the LAN's
connections from a transparent listener instead of its TUN. Runs as root
inside netns_wrap.sh; run.sh starts it. The network is direct.py's, with the
LAN on a bridge as in ports.py:

  c0 (192.168.1.10) -- lan0 --+
  c2 (192.168.1.12) -- lan2 --+-- vmbr0 [router] wan0 -- up -- vps

The exit is a sing-box with a Shadowsocks node, whose server is another
sing-box in vps. As in direct.py the answer of a connection says which way
it went.

environment: as direct.py, and VPN_SING_BOX (the sing-box binary). Every
check prints PASS or FAIL; the last line is "RESULT pass=N fail=N".
"""
import base64
import json
import os
import shutil
import signal
import socket
import socketserver
import subprocess
import sys
import threading
import time

import direct as rig
import ports
from direct import OTHER4, W, act, api, check, sh, wait

HERE = os.path.dirname(os.path.abspath(__file__))
SELF = os.path.abspath(__file__)
SING_BOX = os.environ.get("VPN_SING_BOX", HERE + "/sing-box")
KEY = "box-node-password"
LISTENER = 39122  # of slot 1


# --- the far side: direct.py's, and what only this run needs --------------------
def far(name):
    class Udp(socketserver.BaseRequestHandler):
        def handle(self):
            self.request[1].sendto(name.encode(), self.client_address)

    class Dns(socketserver.BaseRequestHandler):  # only says who answers
        def handle(self):
            self.request.sendall(name.encode())

    class Source(socketserver.BaseRequestHandler):  # sends until the client leaves
        def handle(self):
            try:
                while True:
                    self.request.sendall(b"x" * 262144)
            except OSError:
                pass

    class Tcp(socketserver.ThreadingTCPServer):
        allow_reuse_address = daemon_threads = True

    for server in (socketserver.ThreadingUDPServer((OTHER4, 7777), Udp), Tcp((OTHER4, 53), Dns), Tcp((OTHER4, 7778), Source)):
        threading.Thread(target=server.serve_forever, daemon=True).start()
    rig.far_side(name)


# --- the client: runs inside c0 and c2 --------------------------------------------
def client(command, *args):
    if command == "udp":
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(1.5)
        try:
            s.sendto(b"who", (OTHER4, 7777))
            print(s.recv(64).decode())
        except OSError:
            print("none")
    elif command == "dns":
        try:
            with socket.create_connection((OTHER4, 53), 1.5) as s:
                print(s.recv(64).decode())
        except OSError:
            print("none")
    elif command == "receive":
        # Download for some seconds after a second of warming up: Mbit/s.
        with socket.create_connection((OTHER4, 7778), 3) as s:
            s.settimeout(5)
            warm, end = time.time() + 1, time.time() + 1 + float(args[0])
            got = 0
            while (now := time.time()) < end:
                n = len(s.recv(1 << 20))
                got += n if now >= warm else 0
        print(round(got * 8 / float(args[0]) / 1e6))
    elif command == "refused":
        # How long a connection to a closed port takes to fail.
        started = time.time()
        try:
            with socket.create_connection((OTHER4, 7999), 3) as s:
                s.settimeout(3)
                print("closed" if s.recv(1) == b"" else "data", round(time.time() - started, 1))
        except OSError as err:
            print(type(err).__name__, round(time.time() - started, 1))


def there(ns, *words):
    return sh("ip", "netns", "exec", ns, sys.executable, SELF, "client", *words).strip()


# --- the rig ----------------------------------------------------------------------
def target():
    return next(iter(act("steering_get")[1]["result"]["targets"]), {})


def listener():
    side = target().get("tcp_listener") or {}
    return side.get("status"), side.get("port")


def connections():
    """What the core says about its connections to the echo server."""
    reply = act("core_api", key="box", method="GET", path=["connections"])[1]["result"]["data"]
    return sorted((c["metadata"]["type"], c["metadata"]["sourceIP"]) for c in reply.get("connections") or [] if str(c["metadata"]["destinationPort"]) == "7777")


def device(mac):
    return next((d for d in api("GET", "/api/devices?connections=1")[1]["devices"] if d["mac"] == mac), {})


def core_pid():
    out = subprocess.run(["pgrep", "-f", "sing-box.* run"], capture_output=True, text=True).stdout.split()
    server = str(server_process.pid)
    return [int(pid) for pid in out if pid != server and "vtunbox" in open(f"/proc/{pid}/net/dev").read() and open(f"/proc/{pid}/comm").read().strip() == "sing-box"]


def left():
    """What the listener needs in the kernel."""
    rules = [line for line in sh("ip", "-4", "rule").splitlines() if "7667" in line]
    filters = [line for line in sh("tc", "filter", "show", "dev", "vmbr0", "egress").splitlines() if "listener" in line]
    return len(rules), len(filters)


def profile(kernel_tcp):
    data = {"driver": "sing_box", "slot": 1, "mtu": 1420, "upstream_interface": "wan0", "core_path": SING_BOX, "kernel_tcp": kernel_tcp}
    path = "/api/plugins/vpn_core/resources/profiles"
    code = api("PUT", path + "/box", {"enabled": True, "data": data})[0]
    return (api("POST", path, {"key": "box", "enabled": True, "data": data})[0] if code == 404 else code) < 300


def applied():
    code = act("apply", key="box")[0]
    return code < 300 and wait(lambda: api("GET", "/api/plugins/vpn_core/resources/status/box")[1]["data"].get("phase") == "applied", 30)


def held(ns, name):
    stop = f"{W}/stop-{name}"
    process = ports.there(ns, "held", stop, OTHER4, background=True)
    background.append(process)
    time.sleep(1)

    def finish():
        open(stop, "w").close()
        return json.loads(process.communicate(timeout=20)[0])
    return finish


def looped(name):
    stop = f"{W}/stop-{name}"
    process = ports.there("c0", "loop", stop, OTHER4, background=True)
    background.append(process)
    time.sleep(0.5)

    def finish():
        open(stop, "w").close()
        return json.loads(process.communicate(timeout=20)[0])
    return finish


background, server_process = [], None


def main():
    global server_process
    for path in (W, rig.OUT):
        shutil.rmtree(path, ignore_errors=True)
    for path in (W + "/plugins", W + "/www", rig.OUT):
        os.makedirs(path)
    for name in ("wan_core", "vpn_core"):
        shutil.copytree(f"{rig.PLUGINS}/{name}", f"{W}/plugins/{name}")
    ports.network()
    json.dump({"web_bind": "127.0.0.1", "web_port": rig.PORT, "web_token": rig.TOKEN, "plugin_admin_token": rig.ADMIN, "plugins_enabled": True, "device_table": True,
               "plugins_dataplane_enabled": True, "plugins_min_sandbox_level": "none", "plugins_dir": W + "/plugins", "default_engine": "auto"}, open(W + "/config.json", "w"))
    json.dump({"log": {"level": "error"}, "inbounds": [{"type": "shadowsocks", "listen": "198.51.100.2", "listen_port": 8388, "method": "aes-128-gcm", "password": KEY}],
               "outbounds": [{"type": "direct"}]}, open(W + "/server.json", "w"))
    sides = [subprocess.Popen(["ip", "netns", "exec", ns, sys.executable, SELF, "far", name]) for ns, name in (("up", "direct"), ("vps", "exit"))]
    server_process = subprocess.Popen(["ip", "netns", "exec", "vps", SING_BOX, "run", "-c", W + "/server.json"])
    try:
        rig.start()
        print("plugins:", {p["id"]: f'{p["version"]} {p["status"]}' for p in api("GET", "/api/plugins")[1]["plugins"] if p["id"] in ("wan_core", "vpn_core")})
        check("egress NAT", api("POST", "/api/egress-nats", {"parent_interface": "vmbr0", "out_interface": "wan0", "protocol": "tcp+udp+icmp"})[0] < 300, True)
        check("the profile", profile(False), True)
        link = "ss://" + base64.urlsafe_b64encode(f"aes-128-gcm:{KEY}".encode()).decode().rstrip("=") + "@198.51.100.2:8388#node"
        check("the node", act("set_core_config", key="box", format="links", driver="sing_box", value=link)[0] < 300, True)

        print("--- the TUN")
        check("the exit applies", applied(), True)
        check("a rule for the bridge", ports.rules(("interface", "vmbr0")), 200)
        check("both devices use the exit", wait(lambda: [ports.there(ns, "way", OTHER4) for ns in ("c0", "c2")] == ["exit"] * 2, 20), True)
        finish = held("c0", "tun")
        check("the core has it from the TUN", connections(), [("tun/veer-vpn", target()["nat_addr"])])
        finish()
        check("no listener", (listener(), left()), ((None, None), (0, 0)))
        tun = int(there("c0", "receive", "3")), int(ports.there("c0", "send", OTHER4, "3"))
        print(f"     one connection, down {tun[0]} and up {tun[1]} Mbit/s")

        print("--- the kernel")
        check("the profile", profile(True), True)
        check("the exit applies", applied(), True)
        check("the listener", (wait(lambda: listener()[0] == "running", 20), listener()), (True, ("running", LISTENER)))
        check("both devices use the exit", wait(lambda: [ports.there(ns, "way", OTHER4) for ns in ("c0", "c2")] == ["exit"] * 2, 20), True)
        first, second = held("c0", "a"), held("c2", "b")
        check("the core has them from the listener, with their addresses", connections(), [("tproxy/veer-tcp", "192.168.1.10"), ("tproxy/veer-tcp", "192.168.1.12")])
        now = {"tcp_listener": {"active_connections": 0}, **target()}
        check("the target counts them", (now["tcp_listener"]["active_connections"] >= 2, now["active_flows"] >= 2), (True, True))
        check("a device has its own", device(rig.MAC).get("connections", 0) >= 1, True)
        check("UDP and DNS over TCP still use the TUN", (there("c0", "udp"), there("c0", "dns")), ("exit", "exit"))
        check("a port nobody listens on fails", there("c0", "refused").split()[0] in ("closed", "ConnectionResetError"), True)
        kernel = int(there("c0", "receive", "3")), int(ports.there("c0", "send", OTHER4, "3"))
        print(f"     one connection, down {kernel[0]} and up {kernel[1]} Mbit/s")
        check("downloads are faster than through the TUN", kernel[0] > tun[0], True)

        print("--- a device")
        check("limits", api("PUT", f"/api/devices/{rig.MAC}/policy", {"upload_kbps": 20000, "download_kbps": 40000})[0], 200)
        limited = int(there("c0", "receive", "3")), int(ports.there("c0", "send", OTHER4, "3"))
        check(f"they hold for down and up ({limited[0]} and {limited[1]} Mbit/s)", (30 <= limited[0] <= 41, 14 <= limited[1] <= 24), (True, True))
        check("the block", api("PUT", f"/api/devices/{rig.MAC}/policy", {"blocked": True})[0], 200)
        check("only the other device goes on", [ports.there(ns, "way", OTHER4) for ns in ("c0", "c2")], ["none", "exit"])
        check("its open connection ended", first()["error"] != "", True)
        check("no more limits", api("DELETE", f"/api/devices/{rig.MAC}/policy")[0], 200)
        check("it is back", wait(lambda: ports.there("c0", "way", OTHER4) == "exit", 10), True)
        result = second()
        check("the other's connection went on", (result["way"], result["error"]), ("exit", ""))

        print("--- a hot restart")
        before, open_one, loop = left(), held("c0", "hot"), looped("hot-loop")
        open(rig.MARKER, "w").close()
        rig.daemon.send_signal(signal.SIGTERM)
        rig.daemon.wait(60)
        rig.start()
        wait(lambda: not os.path.exists(rig.MARKER), 20)
        time.sleep(3)
        check("the listener", (wait(lambda: listener()[0] == "running", 20), left()), (True, before))
        check("the core still has the connection", ("tproxy/veer-tcp", "192.168.1.10") in connections(), True)
        result, seen = open_one(), loop()
        check("the open connection went on", (result["way"], result["error"]), ("exit", ""))
        print(f"     longest gap {result['gap_ms']} ms; new connections meanwhile: {seen}")
        check("all new ones used the exit", list(seen), [OTHER4 + " exit"])

        print("--- the core ends")
        pids, loop = core_pid(), looped("crash")
        check("one core", len(pids), 1)
        os.kill(pids[0], signal.SIGKILL)
        time.sleep(1)
        check("a new core takes connections from the listener",
              wait(lambda: ports.there("c0", "way", OTHER4) == "exit" and listener()[0] == "running", 30), True)
        time.sleep(1)
        seen = loop()
        print(f"     new connections meanwhile: {seen}")
        check("none left by the default uplink", OTHER4 + " direct" in seen, False)
        finish = held("c0", "again")
        check("the core has it from the listener", connections(), [("tproxy/veer-tcp", "192.168.1.10")])

        print("--- another choice, and off again")
        check("no rules", ports.rules(), 200)
        time.sleep(1)
        check("the open connection was moved off the exit", finish()["error"] != "", True)
        check("new ones use the default uplink", ports.there("c0", "way", OTHER4), "direct")
        check("the rule again", ports.rules(("interface", "vmbr0")), 200)
        check("the profile without it", (profile(False), applied()), (True, True))
        check("both devices use the exit", wait(lambda: [ports.there(ns, "way", OTHER4) for ns in ("c0", "c2")] == ["exit"] * 2, 20), True)
        check("nothing of the listener is left", (listener(), left()), ((None, None), (0, 0)))
    finally:
        for process in background:
            if process.poll() is None:
                process.kill()
        if rig.daemon and rig.daemon.poll() is None:
            rig.daemon.terminate()
            rig.daemon.wait(60)
        for process in [server_process, *sides]:
            process.kill()
        print("panic lines in the daemon log:", ports.log().lower().count("panic"))
        shutil.rmtree(W, ignore_errors=True)
    print(f"RESULT pass={rig.passed} fail={rig.failed}")
    sys.exit(bool(rig.failed))


if __name__ == "__main__":
    if len(sys.argv) > 2 and sys.argv[1] == "far":
        far(sys.argv[2])
    elif len(sys.argv) > 2 and sys.argv[1] == "client":
        client(*sys.argv[2:])
    else:
        main()
