#!/usr/bin/env python3
"""Names that follow the VPN exit of the client that asks, on a test machine
(docs/plugins/dns_core/DESIGN.md 16): VPN Core steers a client into an exit,
and DNS Core asks the DNS servers of that exit for it. Runs as root inside
netns_wrap.sh; run.sh starts it. The network is ports.py's, two clients on a
bridge:

  c0 (192.168.1.10, 2001:db8:1::10) -- lan0 --+-- vmbr0 [router] wan0 -- up
  c2 (192.168.1.12, 2001:db8:1::12) -- lan2 --+             |            |
                                                         veerwg1 ~~~~~ vps

Every DNS server answers any name with an address of its own, so an answer
says who was asked: "home" next to the uplink; "exit" behind the exit; "leak"
for the exit's server address when it is asked over the uplink; "family" for
a rule set. Each writes down who asked it for what.

environment: as direct.py; VPN_PLUGINS holds dns_core/ as well. Every check
prints PASS or FAIL; the last line is "RESULT pass=N fail=N".
"""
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
from direct import MARKER, W, act, api, check, sh, wait
from names import A, question
from ports import FAR, network, there

ME = os.path.abspath(__file__)
EXIT_DNS, SECOND_DNS = "10.53.0.53", "10.53.0.54"
ANSWERS = {"home": "192.0.2.1", "exit": "192.0.2.2", "leak": "192.0.2.3", "family": "192.0.2.4"}
SAYS = {address: name for name, address in ANSWERS.items()} | {"0.0.0.0": "blocked", "192.168.1.5": "local"}
SITE = "site.example"
MAC2 = "02:00:00:00:02:0c"
ROUTER6, UP6 = "2001:db8:1::1", "2001:db8:2::1"
# A host only a policy rule for the bridge has a route to, and an address the
# router gets later.
FAR6, LATER6 = "2001:db8:9::1", "2001:db8:5::1"


# --- the DNS servers ----------------------------------------------------------------
def dns_server(name, address, port):
    log = open(f"{W}/dns-{name}.log", "a", buffering=1)

    def answer(message, client):
        asked, qtype, end = question(message)
        log.write(f"{asked} {client}\n")
        data = [socket.inet_aton(ANSWERS[name])] if qtype == A else []
        return message[:2] + struct.pack("!HHHHH", 0x8180, 1, len(data), 0, 0) + message[12:end] + b"".join(
            b"\xc0\x0c" + struct.pack("!HHIH", A, 1, 300, len(d)) + d for d in data)

    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            message, sock = self.request
            sock.sendto(answer(message, self.client_address[0]), self.client_address)

    server = socketserver.ThreadingUDPServer((address, port), Handler)
    server.daemon_threads = True
    server.serve_forever()


def asked(server):
    """The names a server was asked for, and by which addresses."""
    try:
        rows = [line.split() for line in open(f"{W}/dns-{server}.log")]
    except FileNotFoundError:
        rows = []
    return [row[0] for row in rows], {row[1] for row in rows}


# --- the clients: run inside c0 and c2 ------------------------------------------------
def ask(sock, name):
    sock.send(struct.pack("!HHHHHH", os.getpid() & 0xffff, 0x0100, 1, 0, 0, 0) + b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + struct.pack("!BHH", 0, A, 1))
    while True:
        reply = sock.recv(4096)
        got, _, at = question(reply)
        if got == name:  # else a late answer to an earlier question
            break
    if reply[3] & 15:
        return {2: "SERVFAIL", 3: "NXDOMAIN"}.get(reply[3] & 15, "error")
    if not struct.unpack("!H", reply[6:8])[0]:
        return "empty"
    address = socket.inet_ntoa(reply[at + 12:at + 16])
    return SAYS.get(address, address)


def client(command, server, *args):
    sock = socket.socket(socket.AF_INET6 if ":" in server else socket.AF_INET, socket.SOCK_DGRAM)
    if command == "from":
        sock.bind((args[0], 0))
        args = args[1:]
    sock.settimeout(0.5 if command == "loop" else 6)
    sock.connect((server, 53))
    if command in ("ask", "from"):
        out = []
        for name in args:
            try:
                out.append(ask(sock, name))
            except OSError:
                out.append("timeout")
        print(" ".join(out))
    elif command == "loop":
        # A new name each time, and a cached one, until the file appears.
        stop, tag, seen, n = args[0], args[1], {}, 0
        while not os.path.exists(stop):
            for name in (f"n{n}.{tag}.example", SITE):
                try:
                    answer = ask(sock, name)
                except OSError:
                    answer = "none"
                    time.sleep(0.05)
                seen[answer] = seen.get(answer, 0) + 1
            n += 1
            time.sleep(0.01)
        print(json.dumps(seen))
    elif command == "time":
        # Answers from the cache: the median and p99 in microseconds.
        times = []
        for _ in range(int(args[0])):
            started = time.perf_counter()
            ask(sock, SITE)
            times.append((time.perf_counter() - started) * 1e6)
        times.sort()
        print(round(times[len(times) // 2]), round(times[len(times) * 99 // 100]))


def at(ns, command, *words, server="192.168.1.1", background=False):
    line = ["ip", "netns", "exec", ns, sys.executable, ME, "follow-client", command, server, *words]
    return subprocess.Popen(line, stdout=subprocess.PIPE, text=True) if background else sh(*line).strip()


def first(ns, address, server):
    """What a client is told once the neighbour table is read again, right
    after the kernel has forgotten one of its addresses; and that entry."""
    time.sleep(11)
    sh("ip", "neigh", "del", address, "dev", "vmbr0")
    told = at(ns, "ask", SITE, server=server)
    return told, sh("ip", "neigh", "show", address, "dev", "vmbr0").strip()


def ping(ns, to):
    return subprocess.run(["ip", "netns", "exec", ns, "ping", "-c1", "-W1", to], capture_output=True).returncode == 0


def answers(name=SITE):
    """What c0 and c2 are told for a name."""
    return at("c0", "ask", name), at("c2", "ask", name)


# --- the router -------------------------------------------------------------------------
def record(plugin, resource, key, data):
    path = f"/api/plugins/{plugin}/resources/{resource}"
    code, _ = api("PUT", f"{path}/{key}", {"key": key, "enabled": True, "data": data})
    if code == 404:
        code, _ = api("POST", path, {"key": key, "enabled": True, "data": data})
    return code < 300


def settings(follow):
    return record("dns_core", "settings", "default", {"enabled": True, "listen_interfaces": ["vmbr0"], "port": 53, "follow_exits": follow})


def status():
    return api("POST", "/api/plugins/dns_core/actions/status", {"payload": {}})[1]["result"]["status"]


def follow():
    """The state, and the interface, servers and rules of every exit."""
    seen = status()["follow"]
    return seen["state"], [(exit["key"], exit["interface"], exit["servers"], exit["clients"]) for exit in seen["exits"]]


def steer(*rows, interfaces=("vmbr0",)):
    started = time.time()
    code = act("steering_apply", plan={"interfaces": list(interfaces), "bypass": [], "rules": [
        {"match": match, "value": value, "action": "exit" if exit else "direct", "exit": exit, "ipv6": "block", "enabled": True} for match, value, exit in rows]})[0]
    steer.at = time.time()
    steer.ms = round((steer.at - started) * 1000)
    return code


def becomes(what, want, got=answers):
    """How long after steer() the clients are told what they should be."""
    ok = wait(lambda: got() == want, 10)
    late = round((time.time() - steer.at) * 1000)
    check(what, got(), want)
    if ok:
        print(f"     {late} ms after the plan was applied ({steer.ms} ms)")


def restart(hot):
    if hot:
        open(MARKER, "w").close()
    rig.daemon.send_signal(signal.SIGTERM)
    rig.daemon.wait(60)
    rig.start()


def main():
    for path in (W, rig.OUT):
        shutil.rmtree(path, ignore_errors=True)
    for path in (W + "/plugins", W + "/www", rig.OUT):
        os.makedirs(path)
    for name in ("wan_core", "vpn_core", "dns_core"):
        shutil.copytree(f"{rig.PLUGINS}/{name}", f"{W}/plugins/{name}")
    router_key, vps_public = network()
    sh("ip", "addr", "add", ROUTER6 + "/64", "dev", "vmbr0", "nodad")
    sh("ip", "-n", "c2", "addr", "add", "2001:db8:1::12/64", "dev", "eth0", "nodad")
    sh("ip", "-n", "c2", "route", "add", "default", "via", ROUTER6)
    for ns, address in (("vps", EXIT_DNS), ("vps", SECOND_DNS), ("up", EXIT_DNS), ("up", SECOND_DNS)):
        sh("ip", "-n", ns, "addr", "add", address + "/32", "dev", "lo")
    sh("ip", "-n", "c0", "addr", "add", "192.168.1.110/24", "dev", "eth0")
    json.dump({"web_bind": "127.0.0.1", "web_port": rig.PORT, "web_token": rig.TOKEN, "plugin_admin_token": rig.ADMIN, "plugins_enabled": True,
               "plugins_dataplane_enabled": True, "plugins_min_sandbox_level": "none", "plugins_dir": W + "/plugins", "default_engine": "auto"}, open(W + "/config.json", "w"))
    sides = [subprocess.Popen(["ip", "netns", "exec", ns, sys.executable, FAR, "far", name]) for ns, name in (("up", "direct"), ("vps", "exit"))]
    sides += [subprocess.Popen(["ip", "netns", "exec", ns, sys.executable, ME, "follow-dns", name, address, port]) for ns, name, address, port in (
        ("up", "home", "203.0.113.1", "5301"), ("up", "family", "203.0.113.1", "5303"), ("up", "leak", EXIT_DNS, "53"), ("up", "leak", SECOND_DNS, "53"),
        ("vps", "exit", EXIT_DNS, "53"), ("vps", "exit", SECOND_DNS, "53"))]
    background = []
    applied = [("box", "veerwg1", [EXIT_DNS + ":53"], 1)]
    try:
        rig.start()
        print("plugins:", {p["id"]: f'{p["version"]} {p["status"]}' for p in api("GET", "/api/plugins")[1]["plugins"] if p["id"] in ("vpn_core", "dns_core")})
        check("egress NAT", api("POST", "/api/egress-nats", {"parent_interface": "vmbr0", "out_interface": "wan0", "protocol": "tcp+udp+icmp"})[0] < 300, True)
        profile = {"driver": "wireguard", "slot": 1, "mtu": 1420, "addresses": ["10.77.0.1/32"],
                   "peers": [{"public_key": vps_public, "endpoint": "198.51.100.2:51820", "allowed_ips": ["0.0.0.0/0"], "keepalive": 5}]}
        record("vpn_core", "profiles", "box", profile)
        act("set_key", key="box", value=router_key)
        check("the exit applies", act("apply", key="box")[0] < 300, True)
        check("the exit's DNS server", act("health_settings", key="box", settings={"enabled": False, "resolvers": [EXIT_DNS]})[0], 200)
        for resource, key, data in (("upstreams", "default", {"servers": ["203.0.113.1:5301"]}), ("upstreams", "family", {"servers": ["203.0.113.1:5303"]}),
                                    ("hosts", "nas.lan", {"name": "nas.lan", "addresses": ["192.168.1.5"]})):
            check(f"dns_core {resource} {key}", record("dns_core", resource, key, data), True)
        check("dns_core settings", settings(False), True)
        check("the clients resolve", wait(lambda: answers() == ("home", "home"), 10), True)
        check("nothing published before the first rule", api("GET", "/api/plugins/vpn_core/resources/steering_assignments/current")[0], 404)

        print("--- steered, not followed")
        check("a rule for c0's MAC", steer(("mac", rig.MAC, "box")), 200)
        check("c0's connections use the exit", wait(lambda: (there("c0", "way", rig.OTHER4), there("c2", "way", rig.OTHER4)) == ("exit", "direct"), 20), True)
        check("its names do not", (answers(), follow()), (("home", "home"), ("off", [])))

        print("--- followed")
        check("dns_core settings", settings(True), True)
        steer.at = time.time()
        becomes("c0 is told by the exit, c2 as before", ("exit", "home"))
        check("the status names the exit", follow(), ("active", applied))
        check("the same name again, from the cache", (answers(), asked("exit")[0].count(SITE)), (("exit", "home"), 1))
        check("the exit's server was asked through the tunnel", asked("exit")[1], {"10.77.0.1"})
        # c0 has the router's MAC already, so nothing told the router whose the
        # new address is; it asks when it answers.
        check("another address of the same device, once the router knows it", wait(lambda: at("c0", "from", "192.168.1.110", SITE) == "exit", 3), True)
        check("over IPv6", at("c0", "ask", "six.example", server=ROUTER6), "exit")
        check("c0's IPv6 is blocked but for the router", (ping("c0", ROUTER6), ping("c0", UP6)), (True, False))
        check("c2's is not", (ping("c2", ROUTER6), ping("c2", UP6)), (True, True))
        sh("ip", "-n", "up", "addr", "add", FAR6 + "/128", "dev", "lo")
        sh("ip", "-6", "route", "add", FAR6 + "/128", "via", UP6, "table", "100")
        sh("ip", "-6", "rule", "add", "iif", "vmbr0", "lookup", "100")
        check("nor by a route the main table does not have", (ping("c2", FAR6), ping("c0", FAR6)), (True, False))
        sh("ip", "-6", "rule", "del", "iif", "vmbr0", "lookup", "100")
        sh("ip", "addr", "add", LATER6 + "/64", "dev", "vmbr0", "nodad")
        for ns in ("c0", "c2"):
            sh("ip", "-n", ns, "route", "add", LATER6 + "/128", "via", ROUTER6)
        check("an address the router got later", wait(lambda: (at("c0", "ask", "later.example", server=LATER6), at("c2", "ask", "later.example", server=LATER6)) == ("exit", "home"), 10), True)
        sh("ip", "addr", "del", LATER6 + "/64", "dev", "vmbr0")
        check("a local name", answers("nas.lan"), ("local", "local"))
        lookups = [api("POST", "/api/plugins/dns_core/actions/lookup", {"payload": {"name": "lookup.example", "type": "A", **who}})[1]["result"]["upstream"] for who in ({"client": "192.168.1.10"}, {"client": "192.168.1.12"}, {})]
        check("a lookup as c0, as c2 and as nobody", lookups, ["vpn:box", "default", "default"])

        print("--- the plan changes")
        check("c2 by its address instead", steer(("source", "192.168.1.12/32", "box")), 200)
        becomes("c2 is told by the exit", ("home", "exit"))
        check("c0 by its IPv4 address", steer(("source", "192.168.1.10/32", "box")), 200)
        becomes("over IPv6, too", ("exit", "home"), lambda: tuple(at(ns, "ask", SITE, server=ROUTER6) for ns in ("c0", "c2")))
        check("and when the kernel has forgotten that address", first("c0", "192.168.1.10", ROUTER6), ("exit", ""))
        check("c0 by its IPv6 address", steer(("source", "2001:db8:1::10/128", "box")), 200)
        becomes("over IPv4, too", ("exit", "home"))
        check("c0 by its MAC again", steer(("mac", rig.MAC, "box")), 200)
        becomes("c0 is told by the exit", ("exit", "home"))
        check("at its first query after the kernel has forgotten it", first("c0", "192.168.1.10", "192.168.1.1")[0], "exit")
        check("another way for one of the LAN", steer(("interface", "vmbr0", "box"), ("source", "192.168.1.110/32", "")), 200)
        becomes("a device with an address of either kind uses the exit over IPv6", "exit", lambda: at("c0", "ask", "either.example", server=ROUTER6))
        check("settings that cannot be used", record("dns_core", "upstreams", "wrong", {"servers": ["192.168.1.1"]}), False)
        check("c2 instead, all the same", steer(("source", "192.168.1.12/32", "box")), 200)
        becomes("c2 is told by the exit", ("home", "exit"), lambda: answers("wrong.example"))
        check("the status says so", (status()["state"], "own address" in " ".join(status()["problems"])), ("degraded", True))
        api("DELETE", "/api/plugins/dns_core/resources/upstreams/wrong")
        check("and no more", (wait(lambda: status()["state"] == "running", 5), follow()), (True, ("active", applied)))
        check("the LAN, but not c0", steer(("source", "192.168.1.0/24", "box"), ("mac", rig.MAC, "")), 200)
        becomes("c0 is not", ("home", "exit"), lambda: answers("two.example"))
        check("the LAN, but not c0's address", steer(("source", "192.168.1.0/24", "box"), ("source", "192.168.1.10/32", "")), 200)
        becomes("nor by the longer prefix", ("home", "exit"), lambda: answers("three.example"))
        check("everyone on the bridge", steer(("interface", "vmbr0", "box")), 200)
        becomes("both", ("exit", "exit"), lambda: answers("four.example"))
        check("nobody", steer(), 200)
        becomes("neither", ("home", "home"))
        check("the status is idle", follow(), ("idle", []))
        check("a rule for a port of the bridge", steer(("interface", "lan2", "box")), 200)
        check("the status says it does not show", wait(lambda: any("lan2" in problem for problem in status()["problems"]), 5), True)
        check("its names stay", answers("five.example"), ("home", "home"))

        print("--- rule sets for clients")
        check("c0 by its MAC again", steer(("mac", rig.MAC, "box")), 200)
        becomes("c0 is told by the exit", ("exit", "home"))
        check("a group for every name of c2", record("dns_core", "rules", "kids", {"name": "Kids", "action": "forward", "upstream": "family", "clients": [MAC2], "domains": []}), True)
        check("c2 has it", (wait(lambda: answers() == ("exit", "family"), 10), answers("nas.lan")), (True, ("local", "local")))
        check("a name blocked for c0", record("dns_core", "rules", "ads", {"name": "Ads", "action": "block", "clients": ["192.168.1.10"], "domains": ["ads.example"]}), True)
        check("only for c0", (wait(lambda: answers("ads.example") == ("blocked", "family"), 10), at("c0", "ask", "www.ads.example", server=ROUTER6)), (True, "blocked"))
        check("a rule set comes before the exit", record("dns_core", "rules", "work", {"name": "Work", "action": "forward", "upstream": "family", "domains": ["work.example"]}), True)
        check("for everyone", wait(lambda: answers("work.example") == ("family", "family"), 10), True)
        for key in ("kids", "ads", "work"):
            api("DELETE", f"/api/plugins/dns_core/resources/rules/{key}")

        print("--- the exit's DNS servers and the exit")
        check("another server", act("health_settings", key="box", settings={"enabled": False, "resolvers": [SECOND_DNS]})[0], 200)
        check("the status has it", wait(lambda: follow() == ("active", [("box", "veerwg1", [SECOND_DNS + ":53"], 1)]), 5), True)
        check("c0 is told by it", answers("six.example"), ("exit", "home"))
        check("the exit is taken down", act("teardown", key="box")[0], 200)
        check("the status has no server", wait(lambda: follow() == ("active", [("box", "", [], 1)]), 15), True)
        check("c0's names fail, c2's do not", answers("seven.example"), ("SERVFAIL", "home"))
        check("as its connections do", (there("c0", "way", rig.OTHER4), there("c2", "way", rig.OTHER4)), ("none", "direct"))
        act("apply", key="box")
        check("on again", wait(lambda: answers("eight.example") == ("exit", "home"), 20), True)

        print("--- the plugins and the daemon start anew")
        for plugin in ("dns_core", "vpn_core"):
            for verb in ("disable", "enable"):
                check(f"{verb} {plugin}", api("POST", f"/api/plugins/{plugin}/state", {"enabled": verb == "enable"})[0] < 300, True)
                if (plugin, verb) == ("vpn_core", "disable"):
                    check("nobody is steered: c0's names go home", (wait(lambda: answers("nine.example")[0] == "home", 10), follow()[0] in ("idle", "waiting")), (True, True))
            act("apply", key="box")
            check("c0 is told by the exit", wait(lambda: answers(f"{plugin.replace('_', '-')}.example") == ("exit", "home"), 20), True)
        for hot in (True, False):
            name = "hot" if hot else "cold"
            stop = f"{W}/stop-{name}"
            loops = [at(ns, "loop", stop, f"{name}-{ns}", background=True) for ns in ("c0", "c2")]
            background += loops
            time.sleep(1)
            restart(hot)
            check(f"after a {name} restart", wait(lambda: answers(f"{name}.example") == ("exit", "home"), 30), True)
            time.sleep(3)
            open(stop, "w").close()
            seen = [json.loads(loop.communicate(timeout=20)[0]) for loop in loops]
            print(f"     c0 {seen[0]}, c2 {seen[1]}")
            check("no answer of the other way", ([k for k in seen[0] if k in ("home", "leak")], [k for k in seen[1] if k in ("exit", "leak")]), ([], []))
        check("the exit's servers were never asked over the uplink", asked("leak")[0], [])
        check("c0's names never went home", [name for name in asked("home")[0] if "-c0." in name], [])

        print("--- cost")
        rows = {}
        for on in (False, True, False, True):
            settings(on)
            wait(lambda: answers() == ("exit" if on else "home", "home"), 10)
            for ns in ("c0", "c2"):
                rows.setdefault((on, ns), []).append(at(ns, "time", "4000"))
        for (on, ns), values in rows.items():
            print(f"     cached answers for {ns}, following {'on' if on else 'off'}: median and p99 in us {values}")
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


if len(sys.argv) > 4 and sys.argv[1] == "follow-dns":
    dns_server(sys.argv[2], sys.argv[3], int(sys.argv[4]))
elif len(sys.argv) > 2 and sys.argv[1] == "follow-client":
    client(*sys.argv[2:])
elif __name__ == "__main__":
    main()
