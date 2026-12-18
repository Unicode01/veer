#!/usr/bin/env python3
"""The direct table of VPN Core's steering on a test machine
(docs/plugins/vpn_core/DESIGN-V2.md 4.11): rule sets with thousands of
prefixes decide in the kernel which destinations skip a client's exit.
Runs as root inside netns_wrap.sh; run.sh starts it.

  c0 (192.168.1.10, 2001:db8:1::10) -- lan0 [router] wan0 -- up
                                              |               |
                                              veerwg1 ~~~~~~ vps

Both up and vps own every destination and answer with their name, so the
answer of a connection says which way it went: "direct" through the default
uplink, "exit" through the WireGuard exit.

environment: VPN_VEER (the daemon), VPN_PLUGINS (a directory with wan_core/
and vpn_core/), VPN_OUT. Every check prints PASS or FAIL; the last line is
"RESULT pass=N fail=N".
"""
import http.server
import ipaddress
import json
import os
import random
import shutil
import signal
import socket
import socketserver
import struct
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
VEER = os.environ.get("VPN_VEER", HERE + "/veer")
PLUGINS = os.environ.get("VPN_PLUGINS", HERE + "/plugins")
OUT = os.environ.get("VPN_OUT", HERE + "/out-direct")
W = os.environ.get("TMPDIR", "/dev/shm") + "/vpndirect"
MARKER = W + "/.hot-restart-kernel"
TOKEN, ADMIN, PORT = "vpn-box-token-0123456789abcdef", "vpn-box-admin-0123456789abcdef", 18183
CN4, OTHER4, CN6, OTHER6 = "36.0.0.1", "8.8.8.8", "2400:3200::1", "2606:4700::1"
MAC = "02:00:00:00:02:0a"
passed = failed = 0


# --- the far side: one echo server per namespace --------------------------------
def far_side(name):
    class Echo(socketserver.BaseRequestHandler):
        def handle(self):
            self.request.sendall(name.encode() + b"\n")
            try:
                while True:
                    data = self.request.recv(65536)
                    if not data:
                        return
                    if data[:1] != b"#":  # "#": sink the rest, for load
                        self.request.sendall(data)
            except OSError:
                pass

    class Server(socketserver.ThreadingTCPServer):
        address_family = socket.AF_INET6
        allow_reuse_address = daemon_threads = True
        request_queue_size = 256

    threading.Thread(target=Server(("::", 7777), Echo).serve_forever, daemon=True).start()
    if name == "direct":
        handler = lambda *a: http.server.SimpleHTTPRequestHandler(*a, directory=W + "/www")
        http.server.SimpleHTTPRequestHandler.log_message = lambda *a: None
        http.server.ThreadingHTTPServer(("203.0.113.1", 8080), handler).serve_forever()
    signal.pause()


# --- the client: runs inside c0 -------------------------------------------------
def way(address, timeout=1.5):
    """Which side answers a new connection: direct, exit or none."""
    try:
        with socket.create_connection((address, 7777), timeout) as s:
            s.settimeout(timeout)
            return s.recv(64).decode().strip() or "none"
    except OSError:
        return "none"


def client(command, *args):
    if command == "way":
        print(way(args[0]))
    elif command == "loop":
        # New connections to the named addresses until the file appears.
        stop, addresses = args[0], args[1:]
        seen = {}
        while not os.path.exists(stop):
            for address in addresses:
                answer = way(address, 1)
                seen[f"{address} {answer}"] = seen.get(f"{address} {answer}", 0) + 1
            time.sleep(0.02)
        print(json.dumps(seen))
    elif command == "held":
        # One connection that talks until the file appears.
        stop, address = args
        s = socket.create_connection((address, 7777), 3)
        s.settimeout(10)
        name = s.recv(64).decode().strip()
        beats, gap, last = 0, 0.0, time.time()
        try:
            while not os.path.exists(stop):
                s.sendall(b"beat")
                if s.recv(4) != b"beat":
                    raise OSError("closed")
                now = time.time()
                gap, last, beats = max(gap, now - last), now, beats + 1
                time.sleep(0.02)
            print(json.dumps({"way": name, "beats": beats, "gap_ms": round(gap * 1000), "error": ""}))
        except OSError as err:
            print(json.dumps({"way": name, "beats": beats, "gap_ms": round(gap * 1000), "error": repr(err)}))
    elif command == "flood":
        # n small datagrams: how many went out.
        s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
        s.connect((args[0], 9))
        sent = 0
        for _ in range(int(args[1])):
            try:
                s.send(b"x" * 64)
                sent += 1
            except OSError:
                pass
        print(sent)
    elif command == "send":
        # Upload for some seconds: Mbit/s.
        s = socket.create_connection((args[0], 7777), 3)
        s.recv(64)
        block, sent, end = b"#" * 65536, 0, time.time() + float(args[1])
        while time.time() < end:
            s.sendall(block)
            sent += len(block)
        print(round(sent * 8 / float(args[1]) / 1e6))


# --- the rig ----------------------------------------------------------------------
def sh(*words, **more):
    return subprocess.run(words, check=True, capture_output=True, text=True, **more).stdout


def check(what, got, want):
    global passed, failed
    if got == want:
        passed += 1
        print(f"PASS {what}: {got}", flush=True)
    else:
        failed += 1
        print(f"FAIL {what}: got {got}, want {want}", flush=True)


def api(method, path, body=None, raw=None):
    data = raw if raw is not None else None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(f"http://127.0.0.1:{PORT}{path}", method=method, data=data, headers={
        "Authorization": "Bearer " + TOKEN, "X-Veer-Plugin-Admin": ADMIN,
        "Content-Type": "application/octet-stream" if raw is not None else "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=60) as reply:
            return reply.status, json.loads(reply.read() or b"null")
    except urllib.error.HTTPError as err:
        return err.code, err.read().decode()[:600]


def act(action, **payload):
    started = time.time()
    code, body = api("POST", "/api/plugins/vpn_core/actions/" + action, {"payload": payload})
    act.ms = round((time.time() - started) * 1000)
    if code >= 300:
        print(f"     {action}: {code} {body[body.find('last_error'):] if isinstance(body, str) else body}")
    return code, body


def c0(*words, background=False):
    command = ["ip", "netns", "exec", "c0", sys.executable, os.path.abspath(__file__), "client", *words]
    return subprocess.Popen(command, stdout=subprocess.PIPE, text=True) if background else sh(*command).strip()


def ways():
    return " ".join(c0("way", address) for address in (CN4, OTHER4, CN6, OTHER6))


def update():
    """Downloads cn.txt again: the HTTP status and what the page shows."""
    code, _ = act("ruleset_update", name="cn.txt")
    return code, api("GET", "/api/plugins/vpn_core/resources/ruleset_sources/cn.txt")[1]["data"]


def steering():
    return act("steering_get")[1]["result"]


def direct():
    return steering()["direct"]


def maps(name):
    return [m for m in json.loads(sh("bpftool", "-j", "map", "show")) if m.get("name") == name[:15]]


def kernel_count(name):
    return sum(len(json.loads(sh("bpftool", "-j", "map", "dump", "id", str(m["id"])))) for m in maps(name))


def memlock(name):
    return sum(int(m.get("bytes_memlock", 0)) for m in maps(name))


def packet_ns(address, count=150000):
    """ns all TC programs spend on a datagram c0 sends to an IPv6 address,
    the median of three floods. IPv6 has no flow cache, so every packet runs
    the steering program; tail-called programs have no statistics of their
    own."""
    def spent():
        return sum(p.get("run_time_ns", 0) for p in json.loads(sh("bpftool", "-j", "prog", "show")) if p.get("type") == "sched_cls")
    sh("sysctl", "-qw", "kernel.bpf_stats_enabled=1")
    runs = []
    for _ in range(3):
        before = spent()
        sent = int(c0("flood", address, str(count)))
        time.sleep(0.2)
        runs.append((spent() - before) / sent)
    sh("sysctl", "-qw", "kernel.bpf_stats_enabled=0")
    return sorted(runs)[1]


def prefixes(rng, v4, v6):
    """A list with the shape of a country's: mostly /20../24 and /32../48,
    scattered, never the destinations the checks use."""
    keep = [ipaddress.ip_network(n) for n in ("8.0.0.0/8", "10.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "192.168.0.0/16", "203.0.113.0/24", "36.0.0.0/8", "2606::/16", "2400::/16", "2001:db8::/32")]
    out = set()
    while len(out) < v4:
        bits = rng.choice((16, 18, 19, 20, 20, 21, 22, 22, 22, 23, 23, 24, 24, 24, 24))
        net = ipaddress.ip_network((rng.randrange(1 << 24, 223 << 24) >> (32 - bits) << (32 - bits), bits))
        if not any(net.version == k.version and net.overlaps(k) for k in keep):
            out.add(net)
    six = set()
    while len(six) < v6:
        bits = rng.choice((32, 32, 32, 36, 40, 44, 48, 48, 48))
        value = (rng.choice((0x2001, 0x2402, 0x2403, 0x2404, 0x2405, 0x2406, 0x2407, 0x2408, 0x2409, 0x240a, 0x240e)) << 112) | rng.randrange(1 << 32) << 80
        net = ipaddress.ip_network((value >> (128 - bits) << (128 - bits), bits))
        if not any(net.version == k.version and net.overlaps(k) for k in keep):
            six.add(net)
    return [str(n) for n in sorted(out)] + [str(n) for n in sorted(six)]


def varint(value):
    out = b""
    while True:
        out += bytes([value & 127 | (128 if value > 127 else 0)])
        value >>= 7
        if not value:
            return out


def geoip_dat(countries):
    """GeoIP.dat: repeated GeoIP{country_code, repeated CIDR{ip, prefix}}."""
    def field(number, data):
        return varint(number << 3 | 2) + varint(len(data)) + data
    out = b""
    for code, nets in countries.items():
        body = field(1, code.encode())
        for net in map(ipaddress.ip_network, nets):
            body += field(2, field(1, net.network_address.packed) + varint(2 << 3) + varint(net.prefixlen))
        out += field(1, body)
    return out


def put(name, data):
    return api("PUT", "/api/plugins/vpn_core/files/rulesets/" + name, raw=data if isinstance(data, bytes) else "\n".join(data).encode())


def plan(*sets, bypass=()):
    body = {"interfaces": ["lan0"], "bypass": list(bypass), "rules": [
        {"id": "r1", "match": "mac", "value": MAC, "action": "exit", "exit": "box", "ipv6": "block", "enabled": True}]}
    if sets:
        body["bypass_sets"] = list(sets)
    return act("steering_apply", plan=body)


daemon = None


def start():
    global daemon
    daemon = subprocess.Popen([VEER, "-config", W + "/config.json"], cwd=W, env=dict(os.environ, VEER_HOT_RESTART_MARKER=MARKER),
                              stdout=open(OUT + "/veer.log", "a"), stderr=subprocess.STDOUT)
    for _ in range(200):
        try:
            if api("GET", "/api/plugins/vpn_core/resources/profiles")[0] == 200:
                return
        except OSError:
            pass
        if daemon.poll() is not None:
            break
        time.sleep(0.2)
    sys.exit("the daemon did not come up:\n" + open(OUT + "/veer.log").read()[-2000:])


def wait(what, seconds=30):
    end = time.time() + seconds
    while time.time() < end:
        if what():
            return True
        time.sleep(0.2)
    return False


def network():
    for name in ("c0", "up", "vps"):
        sh("ip", "netns", "add", name)
        sh("ip", "-n", name, "link", "set", "lo", "up")
    for dev, ns in (("lan0", "c0"), ("wan0", "up")):
        sh("ip", "link", "add", dev, "type", "veth", "peer", "name", "eth0", "netns", ns)
        sh("ip", "link", "set", dev, "up")
    sh("ip", "-n", "c0", "link", "set", "eth0", "address", MAC)
    sh("ip", "-n", "up", "link", "add", "vps0", "type", "veth", "peer", "name", "eth0", "netns", "vps")
    rows = [("", "addr add 192.168.1.1/24 dev lan0"), ("", "addr add 2001:db8:1::1/64 dev lan0 nodad"),
            ("", "addr add 203.0.113.2/24 dev wan0"), ("", "addr add 2001:db8:2::2/64 dev wan0 nodad"),
            ("c0", "link set eth0 up"), ("c0", "addr add 192.168.1.10/24 dev eth0"), ("c0", "addr add 2001:db8:1::10/64 dev eth0 nodad"),
            ("c0", "route add default via 192.168.1.1"), ("c0", "route add default via 2001:db8:1::1"),
            ("up", "link set eth0 up"), ("up", "addr add 203.0.113.1/24 dev eth0"), ("up", "addr add 2001:db8:2::1/64 dev eth0 nodad"),
            ("up", "route add 2001:db8:1::/64 via 2001:db8:2::2"),
            ("up", "link set vps0 up"), ("up", "addr add 198.51.100.1/24 dev vps0"),
            ("vps", "link set eth0 up"), ("vps", "addr add 198.51.100.2/24 dev eth0"), ("vps", "route add default via 198.51.100.1"),
            ("", "route add default via 203.0.113.1"), ("", "route add default via 2001:db8:2::1")]
    rows += [(ns, f"addr add {address}/{bits} dev lo nodad" if bits == 128 else f"addr add {address}/{bits} dev lo")
             for ns in ("up", "vps") for address, bits in ((CN4, 32), (OTHER4, 32), (CN6, 128), (OTHER6, 128))]
    for ns, words in rows:
        sh("ip", *(["-n", ns] if ns else []), *words.split())
    sh("sysctl", "-qw", "net.ipv4.ip_forward=1", "net.ipv6.conf.all.forwarding=1")
    sh("ip", "netns", "exec", "up", "sysctl", "-qw", "net.ipv4.ip_forward=1")
    router, vps = (sh("wg", "genkey").strip() for _ in range(2))
    public = [sh("wg", "pubkey", input=key + "\n").strip() for key in (router, vps)]
    with open(W + "/vps.key", "w", opener=lambda p, f: os.open(p, f, 0o600)) as f:
        f.write(vps + "\n")
    sh("ip", "-n", "vps", "link", "add", "wg0", "type", "wireguard")
    sh("ip", "netns", "exec", "vps", "wg", "set", "wg0", "listen-port", "51820", "private-key", W + "/vps.key", "peer", public[0], "allowed-ips", "10.77.0.1/32")
    sh("ip", "-n", "vps", "addr", "add", "10.77.0.2/24", "dev", "wg0")
    sh("ip", "-n", "vps", "link", "set", "wg0", "up")
    return router, public[1]


def main():
    shutil.rmtree(W, ignore_errors=True)
    shutil.rmtree(OUT, ignore_errors=True)
    os.makedirs(W + "/plugins")
    os.makedirs(W + "/www")
    os.makedirs(OUT)
    for name in ("wan_core", "vpn_core"):
        shutil.copytree(f"{PLUGINS}/{name}", f"{W}/plugins/{name}")
    router_key, vps_public = network()
    json.dump({"web_bind": "127.0.0.1", "web_port": PORT, "web_token": TOKEN, "plugin_admin_token": ADMIN, "plugins_enabled": True,
               "plugins_dataplane_enabled": True, "plugins_min_sandbox_level": "none", "plugins_dir": W + "/plugins", "default_engine": "auto"}, open(W + "/config.json", "w"))
    sides = [subprocess.Popen(["ip", "netns", "exec", ns, sys.executable, os.path.abspath(__file__), "far", name]) for ns, name in (("up", "direct"), ("vps", "exit"))]
    rng = random.Random(1)
    base = prefixes(rng, 9000, 5000)
    listed = ["36.0.0.0/8", "2400:3200::/32"]
    background = []
    try:
        start()
        print("plugins:", {p["id"]: f'{p["version"]} {p["status"]}' for p in api("GET", "/api/plugins")[1]["plugins"] if p["id"] in ("wan_core", "vpn_core")})
        check("egress NAT", api("POST", "/api/egress-nats", {"parent_interface": "lan0", "out_interface": "wan0", "protocol": "tcp+udp+icmp"})[0] < 300, True)
        api("POST", "/api/plugins/vpn_core/resources/profiles", {"key": "box", "enabled": True, "data": {
            "driver": "wireguard", "slot": 1, "mtu": 1420, "addresses": ["10.77.0.1/32"],
            "peers": [{"public_key": vps_public, "endpoint": "198.51.100.2:51820", "allowed_ips": ["0.0.0.0/0"], "keepalive": 5}]}})
        act("set_key", key="box", value=router_key)
        check("the exit applies", act("apply", key="box")[0] < 300, True)

        print("--- own prefixes only")
        check("steering_apply", plan()[0], 200)
        wait(lambda: c0("way", OTHER4) == "exit", 20)
        check("listed, other, listed v6, other v6", ways(), "exit exit none none")
        small = [packet_ns(OTHER6)]
        check("one own IPv6 prefix", plan(bypass=["2400:3200::/32"])[0], 200)
        small.append(packet_ns(CN6))
        plan()

        print(f"--- a rule set of {len(base) + len(listed)} prefixes")
        check("upload", put("cn.txt", base + listed)[0], 200)
        free = memlock("steer_bypass_v4") + memlock("steer_bypass_v6")
        check("steering_apply", plan({"file": "cn.txt"})[0], 200)
        apply_ms = act.ms
        view = direct()
        print(f"     applied in {apply_ms} ms: {view['v4']} IPv4 and {view['v6']} IPv6 prefixes, {(memlock('steer_bypass_v4') + memlock('steer_bypass_v6') - free) // 1024} KiB")
        check("the kernel holds what the page shows", (kernel_count("steer_bypass_v4"), kernel_count("steer_bypass_v6")), (view["v4"], view["v6"]))
        check("listed, other, listed v6, other v6", ways(), "direct exit direct none")
        check("an apply without changes", plan({"file": "cn.txt"})[0], 200)
        print(f"     in {act.ms} ms")

        print("--- cost")
        print(f"     TC programs per IPv6 packet, no match and dropped: {small[0]:.0f} ns with an empty table, {packet_ns(OTHER6):.0f} ns with the full one")
        print(f"     TC programs per IPv6 packet, match and direct: {small[1]:.0f} ns with one entry, {packet_ns(CN6):.0f} ns with the full one")
        wg = "/sys/class/net/veerwg1/statistics/tx_packets"
        for name, address in (("direct", CN4), ("exit", OTHER4)):
            before = int(open(wg).read())
            rate = int(c0("send", address, "4"))
            into = int(open(wg).read()) - before
            print(f"     upload {name}: {rate} Mbit/s, {into} packets into the exit")
            check(f"packets of a long {name} connection went through the exit", into > 1000, name == "exit")

        print("--- a remote update")
        open(W + "/www/cn.txt", "w").write("\n".join(base + listed))
        act("ruleset_source_save", name="cn.txt", url="http://203.0.113.1:8080/cn.txt", interval_hours=0)
        check("the same content changes nothing", [update()[1][k] for k in ("state", "changed")], ["ready", False])
        stop = W + "/stop1"
        held = [c0("held", stop, CN4, background=True), c0("held", stop, OTHER4, background=True)]
        background += held
        time.sleep(1)
        changed = base[50:9000] + prefixes(rng, 60, 0) + base[9000:] + [OTHER4 + "/32", "2606:4700::/32"]
        open(W + "/www/cn.txt", "w").write("\n".join(changed))
        code, record = update()
        check("the update reports the direct table", (code, record["changed"], record["direct"]), (200, True, True))
        print(f"     in {act.ms} ms")
        check("new connections follow it: listed, other, listed v6, other v6", ways(), "exit direct none direct")
        view = direct()
        check("the kernel holds what the page shows", (kernel_count("steer_bypass_v4"), kernel_count("steer_bypass_v6")), (view["v4"], view["v6"]))
        time.sleep(0.5)
        open(stop, "w").close()
        for process, name in zip(held, ("direct", "exit")):
            result = json.loads(process.communicate(timeout=20)[0])
            check(f"the open {name} connection went on", (result["way"], result["error"]), (name, ""))
            print(f"     {result['beats']} beats, longest gap {result['gap_ms']} ms")

        print("--- refusals keep the table")
        before = kernel_count("steer_bypass_v4")
        open(W + "/www/cn.txt", "w").write("DOMAIN-SUFFIX,cn\n")
        check("an update without addresses", update()[0] >= 400, True)
        check("an upload of a web page", put("cn.txt", b"<html>not found</html>")[0], 422)
        check("deleting the file in use", api("DELETE", "/api/plugins/vpn_core/files/rulesets/cn.txt")[0] >= 400, True)
        check("the table is as before", (kernel_count("steer_bypass_v4"), ways()), (before, "exit direct none direct"))

        print("--- an upload of the first list, GeoIP.dat and an own prefix")
        check("upload", put("cn.txt", base + listed)[0], 200)
        check("the table follows an upload", wait(lambda: c0("way", CN4) == "direct" and c0("way", OTHER4) == "exit", 10), True)
        check("upload of GeoIP.dat", put("GeoIP.dat", geoip_dat({"CN": ["1.0.1.0/24"], "US": ["8.8.8.0/24", "2606:4700::/32"]}))[0], 200)
        check("a country it does not have", plan({"file": "GeoIP.dat", "value": "zz"})[0] >= 400, True)
        check("steering_apply", plan({"file": "cn.txt"}, {"file": "GeoIP.dat", "value": "US"})[0], 200)
        check("both sets count", ways(), "direct direct direct direct")
        check("steering_apply", plan({"file": "cn.txt"}, bypass=["36.0.0.0/8"])[0], 200)
        check("back to one", ways(), "direct exit direct none")

        print("--- a hot restart and a cold one")
        version = [(m["id"]) for m in maps("steer_bypass_v4")]
        count = kernel_count("steer_bypass_v4")
        stop = W + "/stop2"
        loop = c0("loop", stop, CN4, OTHER4, background=True)
        held = c0("held", stop, OTHER4, background=True)
        background += [loop, held]
        time.sleep(1)
        open(MARKER, "w").close()
        daemon.send_signal(signal.SIGTERM)
        daemon.wait(60)
        start()
        wait(lambda: not os.path.exists(MARKER), 20)
        time.sleep(3)
        open(stop, "w").close()
        seen = json.loads(loop.communicate(timeout=20)[0])
        wrong = {k: v for k, v in seen.items() if k in (f"{CN4} exit", f"{OTHER4} direct")}
        print(f"     new connections through the hot restart: {seen}")
        check("none took the other way", wrong, {})
        result = json.loads(held.communicate(timeout=20)[0])
        check("the open exit connection went on", result["error"], "")
        print(f"     longest gap {result['gap_ms']} ms")
        check("the same table went on", ([m["id"] for m in maps("steer_bypass_v4")], kernel_count("steer_bypass_v4")), (version, count))
        daemon.send_signal(signal.SIGTERM)
        daemon.wait(60)
        start()
        check("after a cold restart", (wait(lambda: ways() == "direct exit direct none", 30), kernel_count("steer_bypass_v4")), (True, count))

        print("--- the limit")
        # Every second /24: nothing to merge.
        big = [f"{40 + n // 32768}.{n % 32768 // 128}.{n % 128 * 2}.0/24" for n in range(65000)]
        check("upload of 65,000 prefixes", put("big.txt", big)[0], 200)
        code, body = plan({"file": "big.txt"})
        big_ms, view = act.ms, direct()
        print(f"     applied in {big_ms} ms: {view['v4']} IPv4 prefixes, {memlock('steer_bypass_v4') // 1024} KiB")
        check("it fits", (code, kernel_count("steer_bypass_v4"), view["v4"]), (200, 65000, 65000))
        code, body = plan({"file": "big.txt"}, {"file": "cn.txt"})
        check("with 9,000 more it is refused", (code >= 400, "steer_set_too_large" in str(body)), (True, True))
        check("the plan before goes on", kernel_count("steer_bypass_v4"), 65000)
        check("without sets the table empties", (plan()[0], kernel_count("steer_bypass_v4"), kernel_count("steer_bypass_v6")), (200, 0, 0))
        print(f"     in {act.ms} ms")
        check("listed, other, listed v6, other v6", ways(), "exit exit none none")
    finally:
        for process in background:
            if process.poll() is None:
                process.kill()
        if daemon and daemon.poll() is None:
            daemon.terminate()
            daemon.wait(60)
        for process in sides:
            process.kill()
        log = open(OUT + "/veer.log").read()
        print("panic lines in the daemon log:", log.lower().count("panic"))
        shutil.rmtree(W, ignore_errors=True)
    print(f"RESULT pass={passed} fail={failed}")
    sys.exit(bool(failed))


if __name__ != "__main__":
    pass  # names.py uses the rig
elif len(sys.argv) > 2 and sys.argv[1] == "far":
    far_side(sys.argv[2])
elif len(sys.argv) > 2 and sys.argv[1] == "client":
    client(*sys.argv[2:])
else:
    main()
