#!/usr/bin/env python3
"""Names that belong behind the exit although their addresses are in a direct
rule set (docs/plugins/vpn_core/DESIGN-V2.md 4.12), on a test machine: DNS
Core resolves them for the client and writes their addresses into VPN Core's
steering maps. Runs as root inside netns_wrap.sh; run.sh starts it. The
network is direct.py's, with two DNS servers next to the uplink: one for
names at home and one for names abroad, whose addresses are all in the
listed prefixes.

environment: as direct.py; VPN_PLUGINS holds dns_core/ as well. Every check
prints PASS or FAIL; the last line is "RESULT pass=N fail=N".
"""
import ipaddress
import json
import os
import shutil
import signal
import socket
import socketserver
import struct
import subprocess
import sys
import threading
import time

import direct as rig
from direct import CN4, CN6, MARKER, OTHER4, W, act, api, c0, check, kernel_count, maps, put, sh, wait

# The site abroad on addresses inside the listed prefixes.
ABROAD4, ABROAD6 = "36.0.0.2", "2400:3200::2"
NAMES = {"cn.example": (CN4, CN6), "site.abroad.example": (ABROAD4, ABROAD6), "far.abroad.example": (OTHER4, None)}
ME = os.path.abspath(__file__)
A, AAAA, HTTPS = 1, 28, 65


# --- the DNS servers: in the namespace of the uplink ------------------------------
def question(message):
    labels, at = [], 12
    while message[at]:
        labels.append(message[at + 1:at + 1 + message[at]].decode())
        at += 1 + message[at]
    return ".".join(labels).lower(), struct.unpack("!H", message[at + 1:at + 3])[0], at + 5


def records(name, qtype, ttl):
    v4, v6 = NAMES.get(name, (None, None))
    if name.startswith("bulk-"):
        # 60 addresses of its own in 36.64.0.0/10.
        first = int(ipaddress.ip_address("36.64.0.0")) + int(name[5:name.index(".")]) * 60
        found = [ipaddress.ip_address(first + n).packed for n in range(60)] if qtype == A else []
    elif qtype == HTTPS and v4 and v6:
        hints = struct.pack("!HH", 4, 4) + socket.inet_aton(v4) + struct.pack("!HH", 6, 16) + socket.inet_pton(socket.AF_INET6, v6)
        found = [struct.pack("!HB", 1, 0) + hints]
    else:
        found = [ipaddress.ip_address(a).packed for a in (v4 if qtype == A else v6 if qtype == AAAA else None,) if a]
    return [b"\xc0\x0c" + struct.pack("!HHIH", qtype, 1, ttl, len(data)) + data for data in found]


def dns_server(port, ttl):
    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            message, sock = self.request
            name, qtype, end = question(message)
            found = records(name, qtype, ttl)
            head = message[:2] + struct.pack("!HHHHH", 0x8180, 1, len(found), 0, 0)
            sock.sendto(head + message[12:end] + b"".join(found), self.client_address)

    server = socketserver.ThreadingUDPServer(("203.0.113.1", port), Handler)
    server.daemon_threads = True
    server.serve_forever()


# --- the client: runs inside c0 ----------------------------------------------------
def resolve(name, qtype, sock):
    ask = struct.pack("!HHHHHH", 7, 0x0100, 1, 0, 0, 0) + b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + struct.pack("!BHH", 0, qtype, 1)
    sock.send(ask)
    reply = sock.recv(4096)
    _, _, at = question(reply)
    found = []
    for _ in range(struct.unpack("!H", reply[6:8])[0]):
        size = struct.unpack("!H", reply[at + 10:at + 12])[0]
        data = reply[at + 12:at + 12 + size]
        found.append(str(ipaddress.ip_address(data)) if size in (4, 16) else data.hex())
        at += 12 + size
    return found


def client(command, *args):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(5)
    sock.connect(("192.168.1.1", 53))
    if command == "name":
        # Resolve and connect, as a program does: which way did it go?
        found = resolve(args[0], int(args[1]), sock)
        print(rig.way(found[0]) if found else "no address")
    elif command == "ask":
        print(len(resolve(args[0], int(args[1]), sock)))
    elif command == "names":
        # Over and over until the file appears; a new question each time.
        stop, seen = args[0], {}
        while not os.path.exists(stop):
            for name in args[1:]:
                try:
                    answer = rig.way(resolve(name, A, sock)[0], 1)
                except OSError:
                    answer = "no answer"
                seen[f"{name} {answer}"] = seen.get(f"{name} {answer}", 0) + 1
            time.sleep(0.02)
        print(json.dumps(seen))
    elif command == "bulk":
        # Many names with many addresses: milliseconds each took.
        times = []
        for n in range(int(args[0]), int(args[1])):
            started = time.perf_counter()
            resolve(f"bulk-{n}.abroad.example", A, sock)
            times.append((time.perf_counter() - started) * 1000)
        times.sort()
        print(json.dumps({"names": len(times), "median_ms": round(times[len(times) // 2], 3), "p99_ms": round(times[len(times) * 99 // 100], 3), "max_ms": round(times[-1], 3)}))


def here(*words, background=False):
    command = ["ip", "netns", "exec", "c0", sys.executable, ME, "names-client", *words]
    return subprocess.Popen(command, stdout=subprocess.PIPE, text=True) if background else sh(*command).strip()


def ways():
    return " ".join(here("name", name, str(qtype)) for name in ("cn.example", "site.abroad.example") for qtype in (A, AAAA))


def exits():
    result = api("POST", "/api/plugins/dns_core/actions/status", {"payload": {}})[1]["result"]
    return result["exits"], result["stats"]["exits"] or {}


def state():
    return exits()[0]["state"]


def main():
    for path in (W, rig.OUT):
        shutil.rmtree(path, ignore_errors=True)
    for path in (W + "/plugins", W + "/www", rig.OUT):
        os.makedirs(path)
    for name in ("wan_core", "vpn_core", "dns_core"):
        shutil.copytree(f"{rig.PLUGINS}/{name}", f"{W}/plugins/{name}")
    router_key, vps_public = rig.network()
    for ns in ("up", "vps"):
        for address, bits in ((ABROAD4, 32), (ABROAD6, 128)):
            sh("ip", "-n", ns, "addr", "add", f"{address}/{bits}", "dev", "lo", *(["nodad"] if bits == 128 else []))
    json.dump({"web_bind": "127.0.0.1", "web_port": rig.PORT, "web_token": rig.TOKEN, "plugin_admin_token": rig.ADMIN, "plugins_enabled": True,
               "plugins_dataplane_enabled": True, "plugins_min_sandbox_level": "none", "plugins_dir": W + "/plugins", "default_engine": "auto"}, open(W + "/config.json", "w"))
    far = os.path.join(os.path.dirname(ME), "direct.py")
    sides = [subprocess.Popen(["ip", "netns", "exec", ns, sys.executable, far, "far", name]) for ns, name in (("up", "direct"), ("vps", "exit"))]
    sides += [subprocess.Popen(["ip", "netns", "exec", "up", sys.executable, ME, "dns", port, ttl]) for port, ttl in (("5301", "300"), ("5302", "30"))]
    background = []
    put_record = lambda plugin, resource, key, data: api("POST", f"/api/plugins/{plugin}/resources/{resource}", {"key": key, "enabled": True, "data": data})[0]
    edit_record = lambda plugin, resource, key, data: api("PUT", f"/api/plugins/{plugin}/resources/{resource}/{key}", {"key": key, "enabled": True, "data": data})[0]
    abroad = {"servers": ["203.0.113.1:5302"], "through_exit": True}
    try:
        rig.start()
        print("plugins:", {p["id"]: f'{p["version"]} {p["status"]}' for p in api("GET", "/api/plugins")[1]["plugins"] if p["id"] in ("vpn_core", "dns_core")})
        check("egress NAT", api("POST", "/api/egress-nats", {"parent_interface": "lan0", "out_interface": "wan0", "protocol": "tcp+udp+icmp"})[0] < 300, True)
        put_record("vpn_core", "profiles", "box", {
            "driver": "wireguard", "slot": 1, "mtu": 1420, "addresses": ["10.77.0.1/32"],
            "peers": [{"public_key": vps_public, "endpoint": "198.51.100.2:51820", "allowed_ips": ["0.0.0.0/0"], "keepalive": 5}]})
        act("set_key", key="box", value=router_key)
        check("the exit applies", act("apply", key="box")[0] < 300, True)
        for resource, key, data in (("upstreams", "default", {"servers": ["203.0.113.1:5301"]}),
                                    ("upstreams", "abroad", dict(abroad, through_exit=False)),
                                    ("rules", "abroad", {"name": "abroad", "action": "forward", "upstream": "abroad", "domains": ["abroad.example"]}),
                                    ("settings", "default", {"enabled": True, "listen_interfaces": ["lan0"], "port": 53})):
            check(f"dns_core {resource} {key}", put_record("dns_core", resource, key, data) < 300, True)
        check("the client resolves", wait(lambda: here("ask", "cn.example", str(A)) == "1", 10), True)
        check("upload", put("cn.txt", ["36.0.0.0/8", "2400:3200::/32"])[0], 200)
        check("steering_apply", rig.plan({"file": "cn.txt"})[0], 200)
        wait(lambda: c0("way", OTHER4) == "exit", 20)

        print("--- by address alone")
        check("home v4, home v6, abroad v4, abroad v6", ways(), "direct direct direct direct")
        check("no group is marked", exits(), ({"state": "off", "error": ""}, {}))

        print("--- the group's names use the exit")
        check("mark the group", edit_record("dns_core", "upstreams", "abroad", abroad), 200)
        check("the maps are there", wait(lambda: state() == "active", 5), True)
        # The exit carries no IPv6 and the rule blocks it: none, not direct.
        check("home v4, home v6, abroad v4, abroad v6", ways(), "direct direct exit none")
        check("the kernel holds them", (kernel_count("steer_proxy_v4"), kernel_count("steer_proxy_v6")), (1, 1))
        check("an address outside the list", here("name", "far.abroad.example", str(A)), "exit")
        here("ask", "site.abroad.example", str(HTTPS))
        print(f"     {exits()[1]}")
        check("a site at home", c0("way", CN4), "direct")

        print("--- without rule sets, and with them again")
        # vpn_core without rule sets has nothing to take back.
        check("without rule sets", rig.plan()[0], 200)
        check("dns_core knows", wait(lambda: state() == "waiting", 5), True)
        check("home v4, home v6, abroad v4, abroad v6", ways(), "exit none exit none")
        check("with them again", rig.plan({"file": "cn.txt"})[0], 200)
        check("dns_core knows", wait(lambda: state() == "active", 5), True)
        check("the addresses of answers still in the cache are back", (c0("way", ABROAD4), c0("way", CN4)), ("exit", "direct"))

        print("--- the plugins start anew")
        for plugin in ("vpn_core", "dns_core"):
            for verb in ("disable", "enable"):
                code, body = api("POST", f"/api/plugins/{plugin}/state", {"enabled": verb == "enable"})
                check(f"{verb} {plugin}", code < 300, True)
                if code >= 300:
                    print("    ", body)
            act("apply", key="box")
            check("the maps are there", wait(lambda: state() == "active", 20), True)
            check("home v4, home v6, abroad v4, abroad v6", (wait(lambda: ways() == "direct direct exit none", 20), ways()), (True, "direct direct exit none"))

        print("--- a hot restart and a cold one")
        ids = [m["id"] for m in maps("steer_proxy_v4")]
        stop = W + "/stop"
        loop = here("names", stop, "cn.example", "site.abroad.example", background=True)
        fixed = c0("loop", stop, CN4, ABROAD4, background=True)
        background += [loop, fixed]
        time.sleep(1)
        open(MARKER, "w").close()
        rig.daemon.send_signal(signal.SIGTERM)
        rig.daemon.wait(60)
        rig.start()
        wait(lambda: not os.path.exists(MARKER), 20)
        check("the maps are there", wait(lambda: state() == "active", 20), True)
        time.sleep(3)
        open(stop, "w").close()
        seen = json.loads(loop.communicate(timeout=20)[0])
        print(f"     by name: {seen}")
        check("no name took the other way", {k: v for k, v in seen.items() if k in ("cn.example exit", "site.abroad.example direct")}, {})
        seen = json.loads(fixed.communicate(timeout=20)[0])
        print(f"     by address: {seen}")
        check("no address took the other way", {k: v for k, v in seen.items() if k in (f"{CN4} exit", f"{ABROAD4} direct")}, {})
        check("the same maps went on", [m["id"] for m in maps("steer_proxy_v4")], ids)
        rig.daemon.send_signal(signal.SIGTERM)
        rig.daemon.wait(60)
        rig.start()
        check("after a cold restart", (wait(lambda: state() == "active" and ways() == "direct direct exit none", 30), ways()), (True, "direct direct exit none"))

        print("--- cost and limit")
        print(f"     TC programs per IPv6 packet: {rig.packet_ns(CN6):.0f} ns direct, {rig.packet_ns(ABROAD6):.0f} ns on a proxied address and dropped")
        print(f"     500 names with 60 new addresses each: {here('bulk', '0', '500')}")
        print(f"     500 more, through the full map: {here('bulk', '500', '1000')}")
        held = exits()[1]
        check("the map stays within its size, and nothing failed", (held["held"] <= 32768 + 1, held["failed"], kernel_count("steer_proxy_v4") <= 32768), (True, 0, True))
        print(f"     {held}, {(rig.memlock('steer_proxy_v4')) // 1024} KiB")
        check("the last one uses the exit", c0("way", str(ipaddress.ip_address(int(ipaddress.ip_address('36.64.0.0')) + 59999))), "none")
        edit_record("dns_core", "upstreams", "abroad", {"servers": ["203.0.113.1:5302"], "through_exit": False})
        check("unmark the group", (state(), exits()[1]), ("off", {}))
    finally:
        for process in background:
            if process.poll() is None:
                process.kill()
        if rig.daemon and rig.daemon.poll() is None:
            rig.daemon.terminate()
            rig.daemon.wait(60)
        for process in sides:
            process.kill()
        log = open(rig.OUT + "/veer.log").read()
        print("panic lines in the daemon log:", log.lower().count("panic"))
        shutil.rmtree(W, ignore_errors=True)
    print(f"RESULT pass={rig.passed} fail={rig.failed}")
    sys.exit(bool(rig.failed))


if len(sys.argv) > 3 and sys.argv[1] == "dns":
    dns_server(int(sys.argv[2]), int(sys.argv[3]))
elif len(sys.argv) > 2 and sys.argv[1] == "names-client":
    client(*sys.argv[2:])
elif __name__ == "__main__":
    main()
